//! Stateless Dead-Quorum L1 Swap adjudication with 30-day Claim Window and
//! "deepest chain wins" + SST V4 fraud exposure (`CORE-021`, Concept §5.7).

use crate::error::{ValidationError, VoucherCoreError};
use crate::models::conflict::ProofOfDoubleSpend;
use crate::models::profile::UserIdentity;
use crate::models::voucher::{Transaction, Voucher};
use crate::models::voucher_standard_definition::VoucherStandardDefinition;
use crate::services::{conflict_manager, crypto, l2_gateway, trap_manager, voucher_validation};
use humoco_proto::{AnchorManifest, DEAD_QUORUM_CLAIM_WINDOW_SECS, QuorumCertificate, derive_slot};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::str::FromStr;

/// Domain-separation tag for signed [`DeadQuorumSwapOffer`] announcements.
pub const DEAD_SWAP_OFFER_DOMAIN: &[u8] = b"HUMOCO_DEAD_SWAP_OFFER_V1";

/// Domain-separation tag for anti-spam PoW tickets attached to swap claims.
pub const DEAD_SWAP_POW_DOMAIN: &[u8] = b"HUMOCO_DEAD_SWAP_POW_V1";

fn swap_err(msg: impl Into<String>) -> VoucherCoreError {
    VoucherCoreError::Validation(ValidationError::SecurityViolation(msg.into()))
}

/// Signed offer published into `post`-inbox / anchor channels to exchange vouchers anchored on a
/// permanently dead Sync Lock committee (`dead_anchor_id`) into `replacement_anchor_id` (Concept §5.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadQuorumSwapOffer {
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub dead_anchor_id: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub replacement_anchor_id: [u8; 32],
    pub issuer_did: String,
    pub opened_at_secs: u64,
    pub claim_window_ends_at_secs: u64,
    pub swap_ticket_pow_bits: u32,
    #[serde(with = "humoco_proto::types::serde_hex_64")]
    pub sig: [u8; 64],
}

impl DeadQuorumSwapOffer {
    /// Computes the canonical `HUMOCO_DEAD_SWAP_OFFER_V1` digest covered by `sig`.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(DEAD_SWAP_OFFER_DOMAIN);
        hasher.update(self.dead_anchor_id);
        hasher.update(self.replacement_anchor_id);
        let did_b = self.issuer_did.as_bytes();
        hasher.update((did_b.len() as u32).to_le_bytes());
        hasher.update(did_b);
        hasher.update(self.opened_at_secs.to_le_bytes());
        hasher.update(self.claim_window_ends_at_secs.to_le_bytes());
        hasher.update(self.swap_ticket_pow_bits.to_le_bytes());
        hasher.finalize().into()
    }

    /// Creates and signs a `DeadQuorumSwapOffer`, enforcing at least a 30-day (`2_592_000 s`) claim window.
    pub fn create_and_sign(
        issuer_identity: &UserIdentity,
        dead_anchor_id: [u8; 32],
        replacement_anchor_id: [u8; 32],
        opened_at_secs: u64,
        claim_window_secs: u64,
        swap_ticket_pow_bits: u32,
    ) -> Result<Self, VoucherCoreError> {
        if dead_anchor_id == replacement_anchor_id {
            return Err(swap_err(
                "replacement_anchor_id must differ from dead_anchor_id",
            ));
        }
        if opened_at_secs == 0 || claim_window_secs < DEAD_QUORUM_CLAIM_WINDOW_SECS {
            return Err(swap_err(format!(
                "dead quorum swap claim window must be >= {DEAD_QUORUM_CLAIM_WINDOW_SECS} seconds"
            )));
        }
        let mut offer = Self {
            dead_anchor_id,
            replacement_anchor_id,
            issuer_did: issuer_identity.user_id.clone(),
            opened_at_secs,
            claim_window_ends_at_secs: opened_at_secs.saturating_add(claim_window_secs),
            swap_ticket_pow_bits,
            sig: [0; 64],
        };
        let digest = offer.digest();
        offer.sig = crypto::sign_ed25519(&issuer_identity.signing_key, &digest).to_bytes();
        Ok(offer)
    }

    /// Verifies syntactic bounds, window length (>= 30 days), and `issuer_did` Ed25519 signature.
    pub fn verify(&self) -> Result<[u8; 32], VoucherCoreError> {
        if self.dead_anchor_id == self.replacement_anchor_id || self.opened_at_secs == 0 {
            return Err(swap_err("invalid DeadQuorumSwapOffer identifiers"));
        }
        if self
            .claim_window_ends_at_secs
            .saturating_sub(self.opened_at_secs)
            < DEAD_QUORUM_CLAIM_WINDOW_SECS
        {
            return Err(swap_err("claim window shorter than 30 days"));
        }
        let vk = crypto::get_pubkey_from_user_id(&self.issuer_did)?;
        let digest = self.digest();
        humoco_proto::crypto::verify_ed25519_strict(vk.as_bytes(), &digest, &self.sig)
            .then_some(digest)
            .ok_or_else(|| swap_err("invalid DeadQuorumSwapOffer signature"))
    }
}

fn swap_pow_hash(
    offer_digest: &[u8; 32],
    voucher_id: &str,
    tip_t_id: &str,
    claimant_did: &str,
    nonce: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DEAD_SWAP_POW_DOMAIN);
    hasher.update(offer_digest);
    hasher.update((voucher_id.len() as u32).to_le_bytes());
    hasher.update(voucher_id.as_bytes());
    hasher.update((tip_t_id.len() as u32).to_le_bytes());
    hasher.update(tip_t_id.as_bytes());
    hasher.update((claimant_did.len() as u32).to_le_bytes());
    hasher.update(claimant_did.as_bytes());
    hasher.update(nonce.to_le_bytes());
    hasher.finalize().into()
}

fn count_leading_zero_bits(bytes: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for b in bytes {
        if *b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits
}

/// Solves an anti-spam PoW nonce for [`DeadQuorumClaimSubmission`].
pub fn solve_swap_ticket_pow(
    offer_digest: &[u8; 32],
    voucher_id: &str,
    tip_t_id: &str,
    claimant_did: &str,
    required_bits: u32,
    start_nonce: u64,
    max_iters: u64,
) -> Result<u64, VoucherCoreError> {
    if required_bits == 0 {
        return Ok(start_nonce);
    }
    for i in 0..max_iters {
        let nonce = start_nonce.saturating_add(i);
        let h = swap_pow_hash(offer_digest, voucher_id, tip_t_id, claimant_did, nonce);
        if count_leading_zero_bits(&h) >= required_bits {
            return Ok(nonce);
        }
    }
    Err(swap_err("swap ticket PoW search exhausted max_iters"))
}

/// Verifies an anti-spam PoW ticket attached to [`DeadQuorumClaimSubmission`].
pub fn verify_swap_ticket_pow(
    offer_digest: &[u8; 32],
    voucher_id: &str,
    tip_t_id: &str,
    claimant_did: &str,
    required_bits: u32,
    nonce: u64,
) -> bool {
    let h = swap_pow_hash(offer_digest, voucher_id, tip_t_id, claimant_did, nonce);
    count_leading_zero_bits(&h) >= required_bits
}

/// One holder's swap claim submitted during the 30-day claim window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeadQuorumClaimSubmission {
    pub voucher: Voucher,
    pub claimant_did: String,
    pub quorum_certificates: Vec<QuorumCertificate>,
    pub swap_pow_nonce: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeadQuorumSwapStatus {
    AwaitingGuarantorSignatures,
    PendingL2Lock,
    Completed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovedSwapClaim {
    pub claimant_did: String,
    pub voucher_id: String,
    pub tip_t_id: String,
    pub approved_amount: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_voucher_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_local_instance_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_bundle_bytes: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replacement_intent_local_id: Option<String>,
    pub status: DeadQuorumSwapStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadQuorumSwapRecord {
    pub claimant_did: String,
    pub old_voucher_id: String,
    pub tip_t_id: String,
    pub approved_amount: String,
    pub replacement_voucher_id: String,
    pub replacement_local_instance_id: String,
    pub replacement_bundle_id: Option<String>,
    pub replacement_bundle_bytes: Option<Vec<u8>>,
    pub replacement_intent_local_id: Option<String>,
    pub status: DeadQuorumSwapStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RejectedSwapClaim {
    pub claimant_did: String,
    pub voucher_id: String,
    pub tip_t_id: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeadQuorumAdjudication {
    pub approved: Vec<ApprovedSwapClaim>,
    pub rejected: Vec<RejectedSwapClaim>,
    pub double_spend_proofs: Vec<ProofOfDoubleSpend>,
}

fn is_settlement_tx(tx: &Transaction) -> bool {
    tx.t_type == "redeem" || tx.t_type == "claim"
}

fn pre_settlement_slice(v: &Voucher) -> &[Transaction] {
    if v.transactions.last().is_some_and(is_settlement_tx) {
        &v.transactions[..v.transactions.len() - 1]
    } else {
        &v.transactions[..]
    }
}

fn same_did_pubkey(a: &str, b: &str) -> bool {
    match (
        crypto::get_pubkey_from_user_id(a),
        crypto::get_pubkey_from_user_id(b),
    ) {
        (Ok(ka), Ok(kb)) => ka == kb,
        _ => a == b,
    }
}

fn has_qc_for_tip(
    v: &Voucher,
    dead_anchor_id: &[u8; 32],
    retain_quarter: u16,
    committees: &[humoco_proto::LockCommittee],
    qcs: &[QuorumCertificate],
) -> bool {
    let Some(last) = v.transactions.last() else {
        return false;
    };
    let Ok(ds) = l2_gateway::derive_challenge_tag_bytes(last) else {
        return false;
    };
    let slot = derive_slot(dead_anchor_id, &ds);
    let Ok(child) = crypto::decode_bs58_fixed::<32>(&last.t_id, "last.t_id") else {
        return false;
    };
    qcs.iter().any(|qc| {
        qc.slot == slot
            && qc.child_lock == child
            && committees.iter().any(|c| {
                qc.verify_with_anchor(c, dead_anchor_id, retain_quarter)
                    .is_ok()
            })
    })
}

fn try_extract_sst_proof(
    tx_a: &Transaction,
    tx_b: &Transaction,
    voucher: &Voucher,
    reporter_identity: &UserIdentity,
) -> Option<(String, ProofOfDoubleSpend)> {
    let fp_a = conflict_manager::create_fingerprint_for_transaction(tx_a, voucher).ok()?;
    let fp_b = conflict_manager::create_fingerprint_for_transaction(tx_b, voucher).ok()?;
    if fp_a.ds_tag != fp_b.ds_tag || tx_a.prev_hash != tx_b.prev_hash {
        return None;
    }
    let eph_pub_str = tx_a.sender_ephemeral_pub.as_deref()?;
    let eph_pub = crypto::decode_bs58_fixed::<32>(eph_pub_str, "sender_ephemeral_pub").ok()?;
    let x_hat = trap_manager::extract_sst_identity(&fp_a.ds_tag, &eph_pub, &fp_a, &fp_b).ok()?;
    let offender_pk = x_hat.compress().to_bytes();
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&offender_pk).ok()?;
    let offender_did = crypto::create_user_id(&vk, None).ok()?;
    let deletable_at = voucher
        .transactions
        .first()
        .and_then(|t| t.deletable_at.clone())
        .unwrap_or_else(|| voucher.valid_until.clone());
    let proof = conflict_manager::create_proof_of_double_spend(
        offender_did.clone(),
        tx_a.prev_hash.clone(),
        vec![tx_a.clone(), tx_b.clone()],
        deletable_at,
        reporter_identity,
        voucher.non_redeemable_test_voucher,
    )
    .ok()?;
    Some((offender_did, proof))
}

fn shorter_chain_competes_with_longer(
    shorter: &DeadQuorumClaimSubmission,
    lcp: usize,
    longer: &Voucher,
) -> bool {
    if shorter.voucher.transactions.len() > lcp {
        // Both chains execute a transaction at `lcp`; they only compete along the
        // same branch if both transactions spend the exact same ephemeral output key.
        let tx_s = &shorter.voucher.transactions[lcp];
        let tx_l = &longer.transactions[lcp];
        return match (&tx_s.sender_ephemeral_pub, &tx_l.sender_ephemeral_pub) {
            (Some(a), Some(b)) => a == b,
            _ => true,
        };
    }

    // `shorter` is an unsettled pre-settlement tip `[..., parent]` at index `lcp - 1`.
    // Only avoid superseding when `longer[lcp]` spent `parent`'s `change` branch while
    // `shorter` is claiming the distinct `receiver` branch of a split transaction.
    if lcp > 0 {
        let parent = &shorter.voucher.transactions[lcp - 1];
        let longer_next = &longer.transactions[lcp];
        if let (Some(ch_hash), Some(sender_pub)) = (
            parent.change_ephemeral_pub_hash.as_deref(),
            longer_next.sender_ephemeral_pub.as_deref(),
        ) && let Ok(pk) = crypto::decode_bs58_fixed::<32>(sender_pub, "sender_pub")
        {
            let sender_hash =
                bs58::encode(humoco_proto::crypto::hash_pubkey_sha3(&pk)).into_string();
            if sender_hash == ch_hash
                && !same_did_pubkey(
                    &shorter.claimant_did,
                    parent.sender_id.as_deref().unwrap_or(""),
                )
            {
                return false;
            }
        }
    }
    true
}

/// Deterministically adjudicates all submitted claims after the 30-day claim window closes:
/// - Rejects execution before `offer.claim_window_ends_at_secs`.
/// - Enforces strict prefix ("deepest chain wins") dominance per `voucher_id`.
/// - Extracts SST V4 offender DIDs + `ProofOfDoubleSpend` whenever conflicting spends share `ds_tag`.
/// - Approves independent split branches neutrally while capping per-voucher total <= nominal amount.
pub fn adjudicate_dead_quorum_claims(
    offer: &DeadQuorumSwapOffer,
    dead_manifest: Option<&AnchorManifest>,
    standard: &VoucherStandardDefinition,
    submissions: &[DeadQuorumClaimSubmission],
    reporter_identity: &UserIdentity,
    now_secs: u64,
) -> Result<DeadQuorumAdjudication, VoucherCoreError> {
    let offer_digest = offer.verify()?;
    if now_secs < offer.claim_window_ends_at_secs {
        return Err(swap_err(format!(
            "30-day dead quorum swap claim window is still open until {}",
            offer.claim_window_ends_at_secs
        )));
    }
    let committees = match dead_manifest {
        Some(m) => {
            m.verify_anchor_id(&offer.dead_anchor_id)
                .map_err(swap_err)?;
            Some((
                m.verified_committees().map_err(swap_err)?,
                m.retain_until_quarter,
            ))
        }
        None => None,
    };

    let mut approved = Vec::new();
    let mut rejected = Vec::new();
    let mut double_spend_proofs = Vec::new();
    let mut seen_proof_ids = HashSet::new();

    // Group syntactically valid submissions by voucher_id
    let mut by_voucher: BTreeMap<String, Vec<(usize, &DeadQuorumClaimSubmission, Decimal)>> =
        BTreeMap::new();

    for (idx, sub) in submissions.iter().enumerate() {
        let vid = sub.voucher.voucher_id.clone();
        let tip_id = sub
            .voucher
            .transactions
            .last()
            .map(|t| t.t_id.clone())
            .unwrap_or_default();

        if sub.voucher.layer2_anchor != Some(offer.dead_anchor_id) {
            rejected.push(RejectedSwapClaim {
                claimant_did: sub.claimant_did.clone(),
                voucher_id: vid,
                tip_t_id: tip_id,
                reason: "voucher.layer2_anchor does not match dead_anchor_id".to_string(),
            });
            continue;
        }
        if !verify_swap_ticket_pow(
            &offer_digest,
            &vid,
            &tip_id,
            &sub.claimant_did,
            offer.swap_ticket_pow_bits,
            sub.swap_pow_nonce,
        ) {
            rejected.push(RejectedSwapClaim {
                claimant_did: sub.claimant_did.clone(),
                voucher_id: vid,
                tip_t_id: tip_id,
                reason: "invalid swap ticket PoW nonce".to_string(),
            });
            continue;
        }
        if let Err(e) =
            voucher_validation::validate_voucher_against_standard(&sub.voucher, standard)
        {
            rejected.push(RejectedSwapClaim {
                claimant_did: sub.claimant_did.clone(),
                voucher_id: vid,
                tip_t_id: tip_id,
                reason: format!("standard validation failed: {e}"),
            });
            continue;
        }

        // Extract claimed amount (last transaction amount on this branch)
        let amt = sub
            .voucher
            .transactions
            .last()
            .and_then(|tx| Decimal::from_str(&tx.amount).ok())
            .unwrap_or(Decimal::ZERO);
        if amt <= Decimal::ZERO {
            rejected.push(RejectedSwapClaim {
                claimant_did: sub.claimant_did.clone(),
                voucher_id: vid,
                tip_t_id: tip_id,
                reason: "claim amount must be positive".to_string(),
            });
            continue;
        }

        by_voucher.entry(vid).or_default().push((idx, sub, amt));
    }

    for (vid, entries) in by_voucher {
        let mut disqualified: HashMap<usize, String> = HashMap::new();
        let mut offender_dids: HashSet<String> = HashSet::new();

        for i in 0..entries.len() {
            for j in (i + 1)..entries.len() {
                let (idx_a, sub_a, _) = entries[i];
                let (idx_b, sub_b, _) = entries[j];
                let pre_a = pre_settlement_slice(&sub_a.voucher);
                let pre_b = pre_settlement_slice(&sub_b.voucher);

                // Find longest common prefix over pre-settlement L1 history
                let mut lcp = 0usize;
                let min_pre = pre_a.len().min(pre_b.len());
                while lcp < min_pre && pre_a[lcp].t_id == pre_b[lcp].t_id {
                    lcp += 1;
                }

                // Exact duplicate branch (same tip / identical chain): keep first, dedup second
                if sub_a.voucher.transactions.len() == sub_b.voucher.transactions.len()
                    && sub_a
                        .voucher
                        .transactions
                        .iter()
                        .zip(&sub_b.voucher.transactions)
                        .all(|(x, y)| x.t_id == y.t_id)
                {
                    disqualified
                        .entry(idx_b)
                        .or_insert_with(|| "duplicate claim submission".to_string());
                    continue;
                }

                // Case 1: Strict prefix dominance (one chain's pre-settlement history strictly extends the other)
                if lcp == pre_a.len()
                    && pre_b.len() > pre_a.len()
                    && shorter_chain_competes_with_longer(sub_a, lcp, &sub_b.voucher)
                {
                    if sub_a.voucher.transactions.len() > pre_a.len() {
                        let tx_a_ret = &sub_a.voucher.transactions[pre_a.len()];
                        let tx_b_fwd = &sub_b.voucher.transactions[lcp];
                        if let Some((off_did, proof)) = try_extract_sst_proof(
                            tx_a_ret,
                            tx_b_fwd,
                            &sub_b.voucher,
                            reporter_identity,
                        ) {
                            offender_dids.insert(off_did);
                            if seen_proof_ids.insert(proof.proof_id.clone()) {
                                double_spend_proofs.push(proof);
                            }
                        }
                    }
                    disqualified.entry(idx_a).or_insert_with(|| {
                        "superseded by deeper descendant chain (oldest chain loses)".to_string()
                    });
                    continue;
                }
                if lcp == pre_b.len()
                    && pre_a.len() > pre_b.len()
                    && shorter_chain_competes_with_longer(sub_b, lcp, &sub_a.voucher)
                {
                    if sub_b.voucher.transactions.len() > pre_b.len() {
                        let tx_b_ret = &sub_b.voucher.transactions[pre_b.len()];
                        let tx_a_fwd = &sub_a.voucher.transactions[lcp];
                        if let Some((off_did, proof)) = try_extract_sst_proof(
                            tx_b_ret,
                            tx_a_fwd,
                            &sub_a.voucher,
                            reporter_identity,
                        ) {
                            offender_dids.insert(off_did);
                            if seen_proof_ids.insert(proof.proof_id.clone()) {
                                double_spend_proofs.push(proof);
                            }
                        }
                    }
                    disqualified.entry(idx_b).or_insert_with(|| {
                        "superseded by deeper descendant chain (oldest chain loses)".to_string()
                    });
                    continue;
                }

                // Case 2: Equal prefix up to `lcp` where both chains continue beyond `lcp`.
                // Compare transactions at `lcp`:
                //   - Same `ds_tag` (same input output spent twice) => DOUBLE-SPEND FORK!
                //   - Distinct `ds_tag`s (split receiver vs change outputs) => INDEPENDENT SPLIT BRANCHES!
                if lcp < sub_a.voucher.transactions.len() && lcp < sub_b.voucher.transactions.len()
                {
                    let tx_a = &sub_a.voucher.transactions[lcp];
                    let tx_b = &sub_b.voucher.transactions[lcp];
                    let ds_a = tx_a.trap_data.as_ref().map(|t| t.ds_tag.as_str());
                    let ds_b = tx_b.trap_data.as_ref().map(|t| t.ds_tag.as_str());
                    if ds_a.is_some() && ds_a == ds_b && tx_a.t_id != tx_b.t_id {
                        if let Some((off_did, proof)) =
                            try_extract_sst_proof(tx_a, tx_b, &sub_a.voucher, reporter_identity)
                        {
                            offender_dids.insert(off_did);
                            if seen_proof_ids.insert(proof.proof_id.clone()) {
                                double_spend_proofs.push(proof);
                            }
                        }
                        // Check historical QC preference if available
                        let a_has_qc = committees.as_ref().is_some_and(|(comms, rq)| {
                            has_qc_for_tip(
                                &sub_a.voucher,
                                &offer.dead_anchor_id,
                                *rq,
                                comms,
                                &sub_a.quorum_certificates,
                            )
                        });
                        let b_has_qc = committees.as_ref().is_some_and(|(comms, rq)| {
                            has_qc_for_tip(
                                &sub_b.voucher,
                                &offer.dead_anchor_id,
                                *rq,
                                comms,
                                &sub_b.quorum_certificates,
                            )
                        });
                        match (a_has_qc, b_has_qc) {
                            (true, false) => {
                                disqualified.entry(idx_b).or_insert_with(|| {
                                    "double-spend fork lost to historical QuorumCertificate"
                                        .to_string()
                                });
                            }
                            (false, true) => {
                                disqualified.entry(idx_a).or_insert_with(|| {
                                    "double-spend fork lost to historical QuorumCertificate"
                                        .to_string()
                                });
                            }
                            _ => {
                                let a_is_off = offender_dids
                                    .iter()
                                    .any(|o| same_did_pubkey(o, &sub_a.claimant_did));
                                let b_is_off = offender_dids
                                    .iter()
                                    .any(|o| same_did_pubkey(o, &sub_b.claimant_did));
                                if a_is_off && !b_is_off {
                                    disqualified.entry(idx_a).or_insert_with(|| {
                                        "SST V4 exposed claimant as double-spend offender"
                                            .to_string()
                                    });
                                } else if b_is_off && !a_is_off {
                                    disqualified.entry(idx_b).or_insert_with(|| {
                                        "SST V4 exposed claimant as double-spend offender"
                                            .to_string()
                                    });
                                } else {
                                    disqualified.entry(idx_a).or_insert_with(|| {
                                        "contested double-spend fork without decisive QC"
                                            .to_string()
                                    });
                                    disqualified.entry(idx_b).or_insert_with(|| {
                                        "contested double-spend fork without decisive QC"
                                            .to_string()
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        // Also disqualify any remaining submission whose claimant matches a proven offender DID
        for &(idx, sub, _) in &entries {
            if offender_dids
                .iter()
                .any(|off| same_did_pubkey(off, &sub.claimant_did))
            {
                disqualified
                    .entry(idx)
                    .or_insert_with(|| "claimant exposed as SST V4 offender".to_string());
            }
        }

        let nominal = entries
            .first()
            .and_then(|(_, s, _)| Decimal::from_str(&s.voucher.nominal_value.amount).ok())
            .unwrap_or(Decimal::ZERO);
        let mut total_approved = Decimal::ZERO;

        for (idx, sub, amt) in entries {
            let tip_id = sub
                .voucher
                .transactions
                .last()
                .map(|t| t.t_id.clone())
                .unwrap_or_default();
            if let Some(reason) = disqualified.remove(&idx) {
                rejected.push(RejectedSwapClaim {
                    claimant_did: sub.claimant_did.clone(),
                    voucher_id: vid.clone(),
                    tip_t_id: tip_id,
                    reason,
                });
                continue;
            }
            if total_approved + amt > nominal {
                rejected.push(RejectedSwapClaim {
                    claimant_did: sub.claimant_did.clone(),
                    voucher_id: vid.clone(),
                    tip_t_id: tip_id,
                    reason: "claim exceeds remaining unredeemed nominal voucher supply".to_string(),
                });
                continue;
            }
            total_approved += amt;
            approved.push(ApprovedSwapClaim {
                claimant_did: sub.claimant_did.clone(),
                voucher_id: vid.clone(),
                tip_t_id: tip_id,
                approved_amount: amt.to_string(),
                replacement_voucher_id: None,
                replacement_local_instance_id: None,
                replacement_bundle_id: None,
                replacement_bundle_bytes: None,
                replacement_intent_local_id: None,
                status: DeadQuorumSwapStatus::Completed,
            });
        }
    }

    Ok(DeadQuorumAdjudication {
        approved,
        rejected,
        double_spend_proofs,
    })
}
