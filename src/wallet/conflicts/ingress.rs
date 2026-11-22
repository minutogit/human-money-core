//! # src/wallet/conflicts/ingress.rs
//!
//! Ingress-related Wallet methods for fingerprint and proof handling.
//! Contains scanning, double-spend checks, foreign fingerprint import,
//! proof import with all security gates, and conflict resolution helpers.

use crate::archive::FileVoucherArchive;
use crate::error::{ValidationError, VoucherCoreError};
use crate::models::conflict::{ProofOfDoubleSpend, TransactionFingerprint};
use crate::models::profile::{TransactionBundleHeader, UserIdentity, VoucherStore};
use crate::models::voucher::Voucher;
use crate::services::conflict_manager;
use crate::wallet::conflicts::proofs::{EndorsementInsertOutcome, insert_verified_endorsement};
use crate::wallet::instance::VoucherStatus;
use crate::wallet::{DoubleSpendCheckResult, ProofImportOutcome, Wallet};
use std::collections::HashMap;

/// Decrypts a transaction's `privacy_guard` as victim and verifies an SST V4
/// `VictimWitnessDisclosure` against `fingerprints`, returning `(did, disclosure)` on match.
pub(crate) fn extract_victim_witness_from_tx(
    tx: &crate::models::voucher::Transaction,
    fingerprint_index: usize,
    fingerprints: &[TransactionFingerprint],
    identity: &UserIdentity,
) -> Result<Option<(String, crate::models::conflict::VictimWitnessDisclosure)>, VoucherCoreError> {
    let Some(guard) = tx.privacy_guard.as_deref() else {
        return Ok(None);
    };
    let Ok(plaintext) = crate::services::crypto::decrypt_recipient_payload(
        guard,
        &identity.signing_key,
        &identity.user_id,
    ) else {
        return Ok(None);
    };
    let Ok(mut payload) =
        serde_json::from_slice::<crate::models::voucher::RecipientPayload>(&plaintext)
    else {
        return Ok(None);
    };
    let (
        Some(r_sig),
        Some(s_sig),
        Some(m_r),
        Some(m_s),
        Some(k_trap),
        Some(dleq_c),
        Some(dleq_s),
        Some(input_seed),
    ) = (
        payload.trap_r_sig.take(),
        payload.trap_s_sig.take(),
        payload.trap_m_r.take(),
        payload.trap_m_s.take(),
        payload.trap_k_point.take(),
        payload.dleq_c.take(),
        payload.dleq_s.take(),
        payload.input_key_seed.take(),
    )
    else {
        return Ok(None);
    };
    let disclosure = crate::models::conflict::VictimWitnessDisclosure {
        fingerprint_index,
        sender_permanent_did: std::mem::take(&mut payload.sender_permanent_did),
        witness: crate::models::voucher::TrapWitness {
            r_sig,
            s_sig,
            m_r,
            m_s,
            k_trap,
            dleq_c,
            dleq_s,
            input_seed,
        },
    };
    if let Ok(point) =
        crate::services::trap_manager::verify_victim_witness_disclosure(&disclosure, fingerprints)
    {
        let pk = ed25519_dalek::VerifyingKey::from_bytes(&point.compress().to_bytes())
            .map_err(|e| VoucherCoreError::Crypto(e.to_string()))?;
        let did = crate::services::crypto::create_user_id(&pk, None)?;
        return Ok(Some((did, disclosure)));
    }
    Ok(None)
}

fn is_placeholder_proof(proof: &ProofOfDoubleSpend) -> bool {
    proof
        .conflicting_transactions
        .iter()
        .any(|tx| tx.t_type == "gossip_soft_placeholder")
}

fn merge_verified_endorsements<F>(
    target: &mut Option<Vec<crate::models::conflict::ResolutionEndorsement>>,
    verified: Vec<(
        crate::models::conflict::ResolutionEndorsement,
        ed25519_dalek::VerifyingKey,
    )>,
    own_pk: Option<ed25519_dalek::VerifyingKey>,
    is_trusted: &F,
) -> usize
where
    F: Fn(&str) -> bool,
{
    let resolutions = target.get_or_insert_with(Vec::new);
    let mut added_endorsements = 0usize;
    for (endorsement, endorser_pk) in verified {
        if matches!(
            insert_verified_endorsement(resolutions, endorsement, endorser_pk, own_pk, is_trusted),
            EndorsementInsertOutcome::Added | EndorsementInsertOutcome::ReplacedLowerPriority
        ) {
            added_endorsements += 1;
        }
    }
    if target.as_ref().is_some_and(Vec::is_empty) {
        *target = None;
    }
    added_endorsements
}

impl Wallet {
    pub(crate) fn collect_local_input_keys(
        &self,
    ) -> HashMap<String, std::collections::HashSet<String>> {
        let mut local_input_keys: HashMap<String, std::collections::HashSet<String>> =
            HashMap::new();
        let mut record_local_key = |tag: &str, eph_pub: &str| {
            local_input_keys
                .entry(tag.to_string())
                .or_default()
                .insert(eph_pub.to_string());
        };
        for instance in self.voucher_store.vouchers.values() {
            for tx in &instance.voucher.transactions {
                if let Some(trap) = &tx.trap_data
                    && let Some(eph) = &tx.sender_ephemeral_pub
                {
                    record_local_key(&trap.ds_tag, eph);
                }
            }
        }
        for source in [
            &self.own_fingerprints.history,
            &self.known_fingerprints.local_history,
        ] {
            for (tag, fps) in source.iter() {
                for fp in fps {
                    record_local_key(tag, &fp.sender_ephemeral_pub);
                }
            }
        }
        local_input_keys
    }

    /// Admits a verified foreign fingerprint under local-key binding, global/per-bucket caps,
    /// and `same_spend_evidence` dedup.
    pub(crate) fn admit_foreign_fingerprint(&mut self, fp: TransactionFingerprint) -> bool {
        let local_keys = self.collect_local_input_keys();
        if let Some(keys) = local_keys.get(&fp.ds_tag)
            && !keys.contains(&fp.sender_ephemeral_pub)
        {
            return false;
        }
        let total_foreign: usize = self
            .known_fingerprints
            .foreign_fingerprints
            .values()
            .map(Vec::len)
            .sum();
        if total_foreign >= conflict_manager::MAX_TOTAL_FOREIGN_FINGERPRINTS {
            return false;
        }
        let entry = self
            .known_fingerprints
            .foreign_fingerprints
            .entry(fp.ds_tag.clone())
            .or_default();
        if entry.len() >= conflict_manager::MAX_FOREIGN_BUCKET_CAP {
            return false;
        }
        if entry
            .iter()
            .any(|existing| conflict_manager::same_spend_evidence(existing, &fp))
        {
            return false;
        }
        entry.push(fp);
        true
    }

    /// Inserts or merges a locally derived `ProofStoreEntry`, enforcing `MAX_PROOFS` eviction
    /// while keeping existing `local_override`, `local_note`, and `resolutions` immutable.
    pub(crate) fn insert_or_merge_local_proof(
        &mut self,
        mut entry: crate::models::conflict::ProofStoreEntry,
    ) {
        if let Some(existing) = self.proof_store.proofs.get(&entry.proof.proof_id) {
            entry.local_override = existing.local_override;
            entry.local_note = existing.local_note.clone();
            entry.proof.resolutions = existing.proof.resolutions.clone();
            if entry.proof.victim_witnesses.is_empty()
                && !existing.proof.victim_witnesses.is_empty()
            {
                entry.proof.victim_witnesses = existing.proof.victim_witnesses.clone();
            }
        }
        self.insert_proof_entry_with_cap(entry);
    }

    /// Inserts a `ProofStoreEntry` while enforcing `MAX_PROOFS` tiered chronological eviction.
    pub(crate) fn insert_proof_entry_with_cap(
        &mut self,
        entry: crate::models::conflict::ProofStoreEntry,
    ) {
        const MAX_PROOFS: usize = 1000;
        if self.proof_store.proofs.len() >= MAX_PROOFS
            && !self.proof_store.proofs.contains_key(&entry.proof.proof_id)
        {
            let tier = |e: &crate::models::conflict::ProofStoreEntry| -> u8 {
                if e.conflict_role != crate::models::conflict::ConflictRole::Witness {
                    return 3;
                }
                if crate::services::crypto::get_pubkey_from_user_id(&e.proof.offender_id).is_err() {
                    return 0; // Ephemeral / non-DID soft proof
                }
                if e.local_override { 1 } else { 2 }
            };
            let ts_key = |ts: &str| -> (i64, u32) {
                chrono::DateTime::parse_from_rfc3339(ts)
                    .map(|dt| (dt.timestamp(), dt.timestamp_subsec_nanos()))
                    .unwrap_or((i64::MIN, 0))
            };

            let new_key = (tier(&entry), ts_key(&entry.proof.report_timestamp));
            let oldest_victim = self
                .proof_store
                .proofs
                .iter()
                .min_by(|(id_a, a), (id_b, b)| {
                    (tier(a), ts_key(&a.proof.report_timestamp), id_a.as_str()).cmp(&(
                        tier(b),
                        ts_key(&b.proof.report_timestamp),
                        id_b.as_str(),
                    ))
                })
                .map(|(k, v)| (k.clone(), (tier(v), ts_key(&v.proof.report_timestamp))));
            if let Some((id, victim_key)) = oldest_victim {
                if new_key <= victim_key {
                    return;
                }
                self.proof_store.proofs.remove(&id);
            }
        }

        let proof_id = entry.proof.proof_id.clone();
        self.proof_store.proofs.insert(proof_id, entry);
    }

    /// Scans all own vouchers and updates the `own_fingerprints` store.
    /// IMPORTANT: This function preserves already imported `foreign_fingerprints`.
    ///
    /// # Load-Time Purge
    /// Persisted foreign fingerprints that fail the V4 signature gate (invalid
    /// or tampered data) are dropped during the scan so they can never
    /// participate in instant-proof conflict resolution.
    pub fn scan_and_rebuild_fingerprints(&mut self) -> Result<(), VoucherCoreError> {
        let (mut own, mut known) = conflict_manager::scan_and_rebuild_fingerprints(
            &self.voucher_store,
            &self.profile.user_id,
        )?;
        // Preserve existing histories, as these cannot be (fully) reconstructed from the
        // local `voucher_store` (e.g. after archiving).
        let mut preserved_foreign =
            std::mem::take(&mut self.known_fingerprints.foreign_fingerprints);
        conflict_manager::purge_unauthenticated_foreign_fingerprints(&mut preserved_foreign);
        known.foreign_fingerprints = preserved_foreign;

        let old_own_history = std::mem::take(&mut self.own_fingerprints.history);
        for (hash, fps) in old_own_history {
            let entry = own.history.entry(hash).or_default();
            for fp in fps {
                if !entry
                    .iter()
                    .any(|e| conflict_manager::same_spend_evidence(e, &fp))
                {
                    entry.push(fp);
                }
            }
        }

        // NEW: Also preserve/merge local_history
        let old_local_history = std::mem::take(&mut self.known_fingerprints.local_history);
        for (hash, fps) in old_local_history {
            let entry = known.local_history.entry(hash).or_default();
            for fp in fps {
                if !entry
                    .iter()
                    .any(|e| conflict_manager::same_spend_evidence(e, &fp))
                {
                    entry.push(fp);
                }
            }
        }

        self.own_fingerprints = own;
        self.known_fingerprints = known;
        Ok(())
    }

    /// Performs a full double-spend check.
    pub fn check_for_double_spend(&self) -> DoubleSpendCheckResult {
        conflict_manager::check_for_double_spend(&self.own_fingerprints, &self.known_fingerprints)
    }

    /// Imports and merges foreign fingerprints into storage.
    pub fn import_foreign_fingerprints(&mut self, data: &[u8]) -> Result<usize, VoucherCoreError> {
        let local_input_keys = self.collect_local_input_keys();
        conflict_manager::import_foreign_fingerprints_with_local_keys(
            &mut self.known_fingerprints,
            data,
            Some(&local_input_keys),
        )
    }

    /// Imports an external proof into the ProofStore.
    ///
    /// # Security (authenticated import)
    /// Every import passes strict verification gates BEFORE any state change:
    /// 1. **Structural collision check** — at least two transactions sharing the
    ///    fork point, distinct t_ids and one identical recomputed ds_tag.
    /// 2. **Reporter signature** — must verify over `proof_id` with the key of
    ///    `reporter_id`.
    /// 3. **Proof-ID consistency** — `proof_id` is re-derived from
    ///    `(offender_id, fork_point_prev_hash)`.
    /// 4. **Attribution consistency (AUDIT-01-F05)** — if `offender_id` is a
    ///    did:key identity, the stored SST trap shards must verify against
    ///    it. Prevents forged attribution claims (framing).
    /// 5. **Canonical transaction verification** — complete transaction bodies
    ///    with local voucher context must pass integrity and signature checks.
    ///    Fingerprint-only evidence never authorizes transaction-state changes.
    ///
    /// If no local voucher context allows full cryptographic verification,
    /// the proof is stored as an *unverified witness note* WITHOUT any
    /// status mutation (no quarantine, no activation).
    ///
    /// # Immunity & Endorsement Merging:
    /// If `proof_id` already exists locally, core proof data (`offender_id`,
    /// `fork_point_prev_hash`, `conflicting_transactions`, `fingerprints`, `victim_witnesses`)
    /// and local decisions (`local_override`, `local_note`, `conflict_role`) stay completely
    /// immune, while new cryptographically verified resolution endorsements are atomically
    /// verified against `existing.proof` and merged up to `MAX_RESOLUTION_ENDORSEMENTS`.
    pub fn import_proof(&mut self, proof: ProofOfDoubleSpend) -> Result<(), VoucherCoreError> {
        self.import_proof_with_priority(proof, |_| false)
            .map(|_| ())
    }

    /// Imports an external proof (or merges new endorsements into an existing proof) using
    /// `is_trusted` for WoT-prioritized endorsement eviction when `MAX_RESOLUTION_ENDORSEMENTS`
    /// is reached.
    pub fn import_proof_with_priority<F>(
        &mut self,
        mut proof: ProofOfDoubleSpend,
        is_trusted: F,
    ) -> Result<ProofImportOutcome, VoucherCoreError>
    where
        F: Fn(&str) -> bool,
    {
        let is_upgrade = self
            .proof_store
            .proofs
            .get(&proof.proof_id)
            .is_some_and(|existing| {
                (is_placeholder_proof(&existing.proof) && !is_placeholder_proof(&proof))
                    || (existing.proof.victim_witnesses.is_empty()
                        && !proof.victim_witnesses.is_empty())
            });

        if self.proof_store.proofs.contains_key(&proof.proof_id) && !is_upgrade {
            let proof_id = proof.proof_id.clone();
            let incoming = proof.resolutions.take().unwrap_or_default();
            if incoming.is_empty() {
                return Ok(ProofImportOutcome {
                    proof_id,
                    already_known: true,
                    added_endorsements: 0,
                });
            }
            if incoming.len() > conflict_manager::MAX_RESOLUTION_ENDORSEMENTS {
                return Err(VoucherCoreError::ProofImport(
                    "Proof evidence exceeds the admission limit".into(),
                ));
            }

            // Atomically verify ALL incoming endorsements against the already-verified local
            // `existing.proof` (never against untrusted incoming core fields) before mutating state.
            let verified: Vec<_> = {
                let existing = &self.proof_store.proofs[&proof_id];
                let mut out = Vec::with_capacity(incoming.len());
                for endorsement in incoming {
                    let endorser_pk =
                        conflict_manager::verify_resolution_endorsement_for_proof_key(
                            &existing.proof,
                            &endorsement,
                        )?;
                    out.push((endorsement, endorser_pk));
                }
                out
            };

            let own_pk =
                crate::services::crypto::get_pubkey_from_user_id(&self.profile.user_id).ok();
            let existing = self
                .proof_store
                .proofs
                .get_mut(&proof_id)
                .expect("checked contains_key above");
            let added_endorsements = merge_verified_endorsements(
                &mut existing.proof.resolutions,
                verified,
                own_pk,
                &is_trusted,
            );

            return Ok(ProofImportOutcome {
                proof_id,
                already_known: true,
                added_endorsements,
            });
        }

        // --- SECURITY GATE 0 (HMSEC-SA06-12): neutralize unverifiable L2 verdicts ---
        //
        // --- SECURITY GATE 0b (HMSEC-SA06-13): bind or neutralize the advisory ---
        //
        // `suspected_identity` is advisory metadata that is NOT covered by
        // `reporter_signature` (which signs only `proof_id`). For proofs with
        // `ephemeral:`/anonymous offenders the attribution gate below is
        // skipped entirely, so an in-transit attacker could otherwise inject
        // an arbitrary innocent third-party DID into the trusted conflict UI.
        // Documented semantics: the advisory may only mirror the offender_id
        // upon cryptographically verified extraction. Anything else in
        // transit is untrustworthy and is neutralized to `None`.
        if let Some(suspect) = &proof.suspected_identity
            && *suspect != proof.offender_id
        {
            log::warn!(
                "Imported proof '{}': neutralizing unbound advisory suspected_identity (not covered by reporter_signature).",
                proof.proof_id
            );
            proof.suspected_identity = None;
        }

        if proof.fingerprints.len() > conflict_manager::MAX_FOREIGN_BUCKET_CAP
            || proof.conflicting_transactions.len() > conflict_manager::MAX_FOREIGN_BUCKET_CAP
            || proof.victim_witnesses.len() > 1
            || proof
                .resolutions
                .as_ref()
                .is_some_and(|r| r.len() > conflict_manager::MAX_RESOLUTION_ENDORSEMENTS)
        {
            return Err(VoucherCoreError::ProofImport(
                "Proof evidence exceeds the admission limit".into(),
            ));
        }
        for disclosure in &proof.victim_witnesses {
            crate::services::trap_manager::verify_victim_witness_disclosure(
                disclosure,
                &proof.fingerprints,
            )?;
        }

        // --- SECURITY GATE 1-3: structure, reporter signature, proof id ---
        conflict_manager::verify_proof_structure(&proof)?;
        conflict_manager::verify_reporter_signature(&proof)?;
        let expected_proof_id =
            conflict_manager::derive_proof_id(&proof.offender_id, &proof.fork_point_prev_hash)?;
        if expected_proof_id != proof.proof_id {
            return Err(crate::Error::Wallet(crate::error::WalletError::InvariantViolation { message:
                "Cannot import proof: proof_id is inconsistent with offender/fork-point data."
                    .to_string(),
             }));
        }

        let sanitized_offender: String = proof
            .offender_id
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if sanitized_offender.starts_with("ephemeral:") && proof.offender_id != sanitized_offender {
            return Err(crate::Error::Wallet(
                crate::error::WalletError::InvariantViolation {
                    message:
                        "Cannot import proof: ephemeral offender_id must not contain whitespace."
                            .to_string(),
                },
            ));
        }

        // --- SECURITY GATE 3a (S01-F1 / S01-Q1): verify & collect embedded endorsements ---
        // Always enforce endorsement integrity, bounds, proof binding, non-self-forgiveness,
        // and 1-per-endorser_pk deduplication regardless of signature-bypass flags.
        let own_pk = crate::services::crypto::get_pubkey_from_user_id(&self.profile.user_id).ok();
        let mut verified_incoming = Vec::new();
        if let Some(resolutions) = proof.resolutions.take() {
            verified_incoming.reserve(resolutions.len());
            for endorsement in resolutions {
                let endorser_pk = conflict_manager::verify_resolution_endorsement_for_proof_key(
                    &proof,
                    &endorsement,
                )?;
                verified_incoming.push((endorsement, endorser_pk));
            }
        }

        // --- SECURITY GATE 3b (AUDIT-01-F05): attribution-consistency check ---
        //
        // Definitive DID claims require a checked victim receipt binding the
        // input E to that permanent identity and two conflicting E signatures.
        // Interpolation by itself authenticates only a signature candidate.
        #[cfg(feature = "test-utils")]
        let bypass_active = crate::is_signature_bypass_active();
        #[cfg(not(feature = "test-utils"))]
        let bypass_active = false;

        if !bypass_active {
            if let Ok(validated) =
                crate::services::crypto::ValidatedUserId::parse_exact(&proof.offender_id)
            {
                let offender_pk = *validated.public_key();
                use curve25519_dalek::edwards::CompressedEdwardsY;
                let claimed_point = CompressedEdwardsY::from_slice(offender_pk.as_bytes())
                    .ok()
                    .and_then(|c| c.decompress())
                    .ok_or_else(|| {
                        crate::Error::Wallet(crate::error::WalletError::InvariantViolation { message:
                            "Cannot import proof: offender identity point is not a valid curve point."
                                .to_string(),
                         })
                    })?;
                // Prefix aliases compare through the decoded permanent point.
                let verified = proof.victim_witnesses.iter().any(|disclosure| {
                    crate::services::trap_manager::verify_victim_witness_disclosure(
                        disclosure,
                        &proof.fingerprints,
                    )
                    .is_ok_and(|point| point == claimed_point)
                });
                if !verified {
                    return Err(crate::Error::Wallet(
                        crate::error::WalletError::InvariantViolation {
                            message: "Cannot import proof: did:key offender claim failed trap-proof verification (missing or invalid victim ownership disclosure).".into(),
                        },
                    ));
                }
            } else if let Some(claimed_eph) = proof.offender_id.strip_prefix("ephemeral:") {
                if claimed_eph.chars().any(char::is_whitespace) {
                    return Err(crate::Error::Wallet(
                        crate::error::WalletError::InvariantViolation {
                            message: "Cannot import proof: ephemeral offender_id must not contain whitespace."
                                .to_string(),
                        },
                    ));
                }
                // SECURITY GATE 3c (AUDIT-W4-TRAP-201): ephemeral attribution gate.
                // When a proof claims an ephemeral key as offender, all conflicting
                // transactions under that claim must carry valid V4 layer2_signatures
                // under the claimed ephemeral public key. Unverified claims must never
                // gain persistent offender linkage.
                let eph_pub_bytes =
                    crate::services::crypto::decode_bs58_fixed::<32>(claimed_eph, "claimed_eph")
                        .map_err(|_| {
                            crate::Error::Wallet(crate::error::WalletError::InvariantViolation {
                        message:
                            "Cannot import proof: invalid ephemeral pubkey encoding in offender_id."
                                .to_string(),
                    })
                        })?;
                let ephem_key =
                    ed25519_dalek::VerifyingKey::from_bytes(&eph_pub_bytes).map_err(|_| {
                        crate::Error::Wallet(crate::error::WalletError::InvariantViolation {
                            message:
                                "Cannot import proof: invalid ephemeral pubkey in offender_id."
                                    .to_string(),
                        })
                    })?;

                for tx in &proof.conflicting_transactions {
                    if !proof.fingerprints.is_empty()
                        && proof.fingerprints.iter().any(|fp| {
                            fp.sender_ephemeral_pub == claimed_eph
                                && !conflict_manager::is_init_fingerprint(fp)
                                && conflict_manager::fingerprint_matches_transaction(fp, tx)
                                && conflict_manager::verify_fingerprint_signature(fp)
                        })
                    {
                        continue;
                    }
                    if tx.sender_ephemeral_pub.as_deref() != Some(claimed_eph) {
                        return Err(crate::Error::Wallet(crate::error::WalletError::InvariantViolation { message:
                        "Cannot import proof: conflicting transaction sender_ephemeral_pub does not match claimed ephemeral offender.".to_string(),
                     }));
                    }
                    let sig_str = tx.layer2_signature.as_ref().ok_or_else(|| {
                        crate::Error::Wallet(crate::error::WalletError::MissingLayer2Signature)
                    })?;
                    let sig_bytes = crate::services::crypto::decode_bs58_fixed::<64>(
                        sig_str,
                        "layer2_signature",
                    )
                    .map_err(|_| {
                        crate::Error::Wallet(crate::error::WalletError::InvariantViolation {
                            message: "Cannot import proof: invalid layer2_signature encoding."
                                .to_string(),
                        })
                    })?;
                    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
                    let t_id_32 =
                        crate::services::crypto::decode_bs58_fixed::<32>(&tx.t_id, "t_id")
                            .map_err(|_| {
                                crate::Error::Wallet(
                                    crate::error::WalletError::InvariantViolation {
                                        message: "Cannot import proof: invalid t_id encoding."
                                            .to_string(),
                                    },
                                )
                            })?;
                    let ephem_pub_32: [u8; 32] = eph_pub_bytes;

                    let challenge_ds_tag = if tx.t_type == "init" {
                        tx.t_id.clone()
                    } else if let Some(td) = &tx.trap_data {
                        td.ds_tag.clone()
                    } else {
                        tx.prev_hash.clone()
                    };
                    let (trap_r_str, trap_s_str) = match &tx.trap_data {
                        Some(td) => (td.trap_r.as_str(), td.trap_s.as_str()),
                        None => (
                            crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
                            crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
                        ),
                    };
                    let encrypted_timestamp = if let Ok(raw_ts) = tx.t_time.parse::<u128>() {
                        raw_ts
                    } else {
                        crate::services::conflict_manager::encrypt_transaction_timestamp(tx)?
                    };
                    let deletable_at = if tx.t_type == "init" {
                        tx.deletable_at.as_deref()
                    } else {
                        None
                    };
                    let guard_commitment = crate::services::l2_gateway::privacy_guard_commitment(
                        tx.privacy_guard.as_deref(),
                    );
                    let created_at_ms =
                        crate::services::utils::parse_timestamp_ms(&tx.t_time).unwrap_or(0);

                    let candidates = ["", "none"];
                    let valid = candidates.iter().any(|&vid| {
                        let payload_hash =
                            crate::services::l2_gateway::calculate_l2_payload_hash_raw(
                                if tx.t_type == "init" { "none" } else { vid },
                                &challenge_ds_tag,
                                &t_id_32,
                                &ephem_pub_32,
                                trap_r_str,
                                trap_s_str,
                                encrypted_timestamp,
                                created_at_ms,
                                deletable_at,
                                &guard_commitment,
                            );
                        crate::services::crypto::verify_ed25519(
                            &ephem_key,
                            &payload_hash,
                            &signature,
                        )
                    });

                    if !valid {
                        return Err(crate::Error::Wallet(crate::error::WalletError::InvariantViolation { message:
                        "Cannot import proof: conflicting transaction failed layer2_signature verification under claimed ephemeral offender.".to_string(),
                     }));
                    }
                }
            } else {
                return Err(crate::Error::Wallet(
                    crate::error::WalletError::InvariantViolation {
                        message: "Cannot import proof: offender_id must be a canonical did:key or ephemeral:<base58-pubkey>."
                            .to_string(),
                    },
                ));
            }
        }

        if !proof.fingerprints.is_empty() {
            if proof.fingerprints.len() != proof.conflicting_transactions.len()
                || proof.fingerprints.iter().any(|fp| {
                    conflict_manager::is_init_fingerprint(fp)
                        || !conflict_manager::verify_fingerprint_signature(fp)
                })
                || proof
                    .conflicting_transactions
                    .iter()
                    .zip(&proof.fingerprints)
                    .any(|(tx, fp)| !conflict_manager::fingerprint_matches_transaction(fp, tx))
            {
                return Err(VoucherCoreError::ProofImport(
                    "Invalid or mismatched original fingerprint evidence".into(),
                ));
            }
        }

        // --- SECURITY GATE 4: cryptographically verify conflicting transactions ---
        let mut layer2_voucher_id: Option<String> = None;
        for tx in &proof.conflicting_transactions {
            if let Ok(Some(voucher)) = self.find_voucher_for_transaction(&tx.t_id, None)
                && let Ok(vid) = crate::services::l2_gateway::extract_layer2_voucher_id(&voucher)
            {
                layer2_voucher_id = Some(vid);
                break;
            }
        }

        enum VerificationOutcome {
            FullyVerified,
            NoLocalContext,
            FingerprintOnly,
        }
        let outcome = match &layer2_voucher_id {
            Some(_)
                if proof
                    .conflicting_transactions
                    .iter()
                    .any(|tx| tx.t_type.contains("placeholder")) =>
            {
                // Signed fingerprints establish spend/owner evidence, but their
                // synthetic timestamps and IDs are not full canonical bodies.
                // They must not drive transaction-ID-based state mutations.
                VerificationOutcome::FingerprintOnly
            }
            Some(vid) => {
                for tx in &proof.conflicting_transactions {
                    if crate::services::voucher_validation::verify_transaction_integrity_and_signature(tx, vid).is_err() {
                        // A locally verifiable transaction that fails its
                        // integrity/L2 checks proves tampering -> hard reject.
                        return Err(crate::Error::Wallet(crate::error::WalletError::InvariantViolation { message:
                            "Cannot import proof: conflicting transaction failed integrity/L2-signature verification.".to_string(),
                         }));
                    }
                }
                VerificationOutcome::FullyVerified
            }
            None => {
                if proof.fingerprints.is_empty()
                    && crate::services::crypto::get_pubkey_from_user_id(&proof.offender_id).is_ok()
                {
                    return Err(VoucherCoreError::ProofImport("Identity attribution requires authenticated fingerprint evidence without local voucher context".into()));
                }
                log::warn!(
                    "Imported proof '{}': no local voucher context for cryptographic verification; storing as unverified witness note (no status mutation).",
                    proof.proof_id
                );
                VerificationOutcome::NoLocalContext
            }
        };

        // --- Conflict resolution (determine offline winner and quarantine losers) ---
        // Only executed for fully verified proofs; unverified witness notes
        // must never mutate local voucher states.
        let tx_ids: std::collections::HashSet<_> = proof
            .conflicting_transactions
            .iter()
            .map(|tx| &tx.t_id)
            .collect();

        // SECURITY (AUDIT-01-V051-03): Determine predecessor floor timestamp from local voucher chain
        let mut predecessor_floor_dt: Option<chrono::DateTime<chrono::FixedOffset>> = None;
        for instance in self.voucher_store.vouchers.values() {
            if let Some(pos) = instance
                .voucher
                .transactions
                .iter()
                .position(|tx| tx_ids.contains(&tx.t_id))
            {
                let floor_str = if pos > 0 {
                    &instance.voucher.transactions[pos - 1].t_time
                } else {
                    &instance.voucher.creation_date
                };
                if let Ok(f_dt) = chrono::DateTime::parse_from_rfc3339(floor_str) {
                    predecessor_floor_dt = Some(f_dt);
                    break;
                }
            }
        }

        let mut winner_tx_id: Option<String> = None;
        let mut earliest_dt: Option<chrono::DateTime<chrono::FixedOffset>> = None;

        for tx in &proof.conflicting_transactions {
            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&tx.t_time) {
                // SECURITY (AUDIT-01-V051-03): Disqualify epoch-backdated siblings earlier than the predecessor floor
                if let Some(floor_dt) = predecessor_floor_dt {
                    if dt < floor_dt {
                        continue;
                    }
                }
                match earliest_dt {
                    None => {
                        earliest_dt = Some(dt);
                        winner_tx_id = Some(tx.t_id.clone());
                    }
                    Some(e_dt)
                        if dt < e_dt
                            || (dt == e_dt
                                && winner_tx_id.as_ref().is_some_and(|curr| tx.t_id < *curr)) =>
                    {
                        earliest_dt = Some(dt);
                        winner_tx_id = Some(tx.t_id.clone());
                    }
                    _ => {}
                }
            }
        }

        let mut quarantined_events = Vec::new();

        if let (VerificationOutcome::FullyVerified, Some(winner_id)) =
            (&outcome, winner_tx_id.as_ref())
        {
            for instance in self.voucher_store.vouchers.values_mut() {
                if let Some(tx) = instance
                    .voucher
                    .transactions
                    .iter()
                    .find(|tx| tx_ids.contains(&tx.t_id))
                {
                    let prev_status = instance.status.clone();
                    let is_winner = tx.t_id == *winner_id;

                    // SECURITY (AUDIT-01-V051-03): Monotonic status transition:
                    // Only Active vouchers can be quarantined by a lost race.
                    // Proof import MUST NEVER resurrect a Quarantined or Archived voucher to Active.
                    if matches!(prev_status, VoucherStatus::Active) && !is_winner {
                        instance.status = VoucherStatus::Quarantined {
                            reason: "Lost race in imported proof".to_string(),
                        };
                    }
                    if !matches!(prev_status, VoucherStatus::Quarantined { .. })
                        && matches!(instance.status, VoucherStatus::Quarantined { .. })
                    {
                        let bff_data = crate::models::wallet_event::EventBffData {
                            display_currency: super::super::format_bff_name(
                                instance
                                    .voucher
                                    .nominal_value
                                    .abbreviation
                                    .as_deref()
                                    .unwrap_or(&instance.voucher.nominal_value.unit),
                                instance.voucher.non_redeemable_test_voucher,
                            ),
                            amount: instance.voucher.nominal_value.amount.clone(),
                            is_test_voucher: instance.voucher.non_redeemable_test_voucher,
                            counterparty_id: None,
                            counterparty_name: None,
                        };
                        quarantined_events.push((
                            instance.local_instance_id.clone(),
                            instance.voucher.voucher_id.clone(),
                            bff_data,
                        ));
                    }
                }
            }
        }

        // Record emitted VoucherQuarantined events into pending_events.
        for (local_id, voucher_id, bff_data) in quarantined_events {
            self.emit_event(
                crate::models::wallet_event::WalletEventType::VoucherQuarantined,
                &local_id,
                &voucher_id,
                bff_data,
            );
        }

        // --- Role determination (victim vs. witness) ---
        // REFINEMENT: We are only a victim if we have NO active voucher for this
        // conflict tag, but at least one exists (which is now in quarantine).
        let mut has_active = false;
        let mut has_quarantined = false;

        for tx in &proof.conflicting_transactions {
            for instance in self.voucher_store.vouchers.values() {
                let same_input = instance.voucher.transactions.iter().any(|local| {
                    local.t_id == tx.t_id
                        && local.sender_ephemeral_pub == tx.sender_ephemeral_pub
                        && local
                            .trap_data
                            .as_ref()
                            .zip(tx.trap_data.as_ref())
                            .is_some_and(|(a, b)| a.ds_tag == b.ds_tag)
                });
                if !same_input {
                    continue;
                }
                if matches!(instance.status, VoucherStatus::Active) {
                    has_active = true;
                } else if matches!(instance.status, VoucherStatus::Quarantined { .. }) {
                    has_quarantined = true;
                }
            }
        }

        let conflict_role = if has_quarantined && !has_active {
            crate::models::conflict::ConflictRole::Victim
        } else {
            crate::models::conflict::ConflictRole::Witness
        };

        // AUDIT-01-V051-04: Clamp unauthenticated report_timestamp to now if it is in the future or invalid
        let now_utc = chrono::Utc::now();
        if let Ok(ts) = chrono::DateTime::parse_from_rfc3339(&proof.report_timestamp) {
            let max_allowed = now_utc + chrono::Duration::minutes(5);
            if ts > max_allowed {
                proof.report_timestamp = now_utc.to_rfc3339();
            }
        } else {
            proof.report_timestamp = now_utc.to_rfc3339();
        }

        let proof_id = proof.proof_id.clone();
        if is_upgrade && let Some(existing) = self.proof_store.proofs.get_mut(&proof_id) {
            proof.resolutions = existing.proof.resolutions.take();
            let added_endorsements = merge_verified_endorsements(
                &mut proof.resolutions,
                verified_incoming,
                own_pk,
                &is_trusted,
            );
            if proof.victim_witnesses.is_empty() && !existing.proof.victim_witnesses.is_empty() {
                proof.victim_witnesses = std::mem::take(&mut existing.proof.victim_witnesses);
            }
            if matches!(conflict_role, crate::models::conflict::ConflictRole::Victim) {
                existing.conflict_role = conflict_role;
            }
            existing.proof = proof;
            return Ok(ProofImportOutcome {
                proof_id,
                already_known: true,
                added_endorsements,
            });
        }

        let added_endorsements = merge_verified_endorsements(
            &mut proof.resolutions,
            verified_incoming,
            own_pk,
            &is_trusted,
        );
        let entry = crate::models::conflict::ProofStoreEntry {
            proof,
            local_override: false,
            local_note: None,
            conflict_role,
        };

        self.insert_proof_entry_with_cap(entry);
        Ok(ProofImportOutcome {
            proof_id,
            already_known: false,
            added_endorsements,
        })
    }

    /// Verifies a conflict and creates a proof. Internal method.
    pub(crate) fn verify_and_create_proof(
        &self,
        identity: &UserIdentity,
        fingerprints: &[TransactionFingerprint],
        archive: Option<&FileVoucherArchive>,
    ) -> Result<Option<crate::models::conflict::ProofOfDoubleSpend>, VoucherCoreError> {
        let mut selected: Vec<TransactionFingerprint> = fingerprints
            .iter()
            .filter(|fp| {
                !conflict_manager::is_init_fingerprint(fp)
                    && conflict_manager::verify_fingerprint_signature(fp)
            })
            .cloned()
            .collect();
        conflict_manager::sort_and_dedup_fingerprints(&mut selected);
        let mut local_anchor = None;
        for fp in &selected {
            if let Some(tx) = self.find_transaction_in_stores(&fp.t_id, archive)? {
                if conflict_manager::fingerprint_matches_transaction(fp, &tx) {
                    local_anchor = Some(fp.clone());
                    break;
                }
            }
        }
        let context = local_anchor.as_ref().or_else(|| {
            selected.iter().find(|a| {
                selected
                    .iter()
                    .any(|b| crate::services::trap_manager::fingerprints_conflict(a, b))
            })
        });
        let Some(context) = context else {
            return Ok(None);
        };
        let context = (context.ds_tag.clone(), context.sender_ephemeral_pub.clone());
        selected.retain(|fp| fp.ds_tag == context.0 && fp.sender_ephemeral_pub == context.1);
        if selected.len() > conflict_manager::MAX_FOREIGN_BUCKET_CAP {
            if let Some(anchor) = local_anchor {
                if let Some(index) = selected.iter().position(|fp| fp == &anchor) {
                    selected.swap(0, index);
                }
            }
            selected.truncate(conflict_manager::MAX_FOREIGN_BUCKET_CAP);
            conflict_manager::sort_and_dedup_fingerprints(&mut selected);
        }
        let fingerprints = selected.as_slice();
        if !fingerprints.iter().any(|a| {
            fingerprints
                .iter()
                .any(|b| crate::services::trap_manager::fingerprints_conflict(a, b))
        }) {
            return Ok(None);
        }
        let mut conflicting_transactions = Vec::new();
        for fp in fingerprints {
            if let Some(tx) = self.find_transaction_in_stores(&fp.t_id, archive)? {
                if conflict_manager::fingerprint_matches_transaction(fp, &tx) {
                    conflicting_transactions.push(tx);
                    continue;
                }
            }
            conflicting_transactions.push(crate::models::voucher::Transaction {
                t_id: fp.t_id.clone(),
                t_type: "gossip_soft_placeholder".into(),
                prev_hash: fp.ds_tag.clone(),
                amount: "0.00 (Gossip)".into(),
                sender_ephemeral_pub: Some(fp.sender_ephemeral_pub.clone()),
                layer2_signature: Some(fp.layer2_signature.clone()),
                trap_data: Some(crate::models::voucher::TrapData {
                    ds_tag: fp.ds_tag.clone(),
                    trap_r: fp.trap_r.clone(),
                    trap_s: fp.trap_s.clone(),
                }),
                t_time: fp.encrypted_timestamp.to_string(),
                ..Default::default()
            });
        }
        let fork = conflicting_transactions
            .iter()
            .find(|tx| !tx.t_type.contains("placeholder"))
            .map(|tx| tx.prev_hash.clone())
            .unwrap_or_else(|| fingerprints[0].ds_tag.clone());
        for tx in &mut conflicting_transactions {
            if tx.t_type.contains("placeholder") {
                tx.prev_hash = fork.clone();
            }
        }
        let mut offender_id = format!("ephemeral:{}", fingerprints[0].sender_ephemeral_pub);

        let mut voucher_valid_until = "unknown".to_string();
        let mut affected_voucher_name = None;
        let mut voucher_standard_uuid = None;
        let mut is_test_voucher = false;

        let context_voucher = conflicting_transactions.iter().find_map(|tx| {
            self.find_voucher_for_transaction(&tx.t_id, archive)
                .ok()
                .flatten()
        });

        if let Some(voucher) = &context_voucher {
            voucher_valid_until = voucher.valid_until.clone();
            affected_voucher_name = Some(voucher.voucher_standard.name.clone());
            voucher_standard_uuid = Some(voucher.voucher_standard.uuid.clone());
            is_test_voucher = voucher.non_redeemable_test_voucher;
        }

        // Self-verifying interpolation supplies an advisory signature candidate.
        // Only a verified local receipt below can establish ownership of E.
        let mut suspected_identity: Option<String> = None;
        if fingerprints.len() >= 2 {
            // SECURITY (AUDIT-01-F16): deterministic pair evaluation. The
            // bucket order is canonical (sorted by t_id in
            // check_for_double_spend); attribution tries every colliding
            // pair in that canonical order and takes the FIRST successful
            // extraction instead of relying on positional members [0]/[1].
            // With >= 3 members (genuine forks + attacker-broadcast off-line
            // shards) the outcome is now a deterministic function of the
            // evidence set. Genuine multi-fork collisions (all shards on one
            // line) yield the same identity for every pair, so first-match
            // remains exact there.
            'extraction: for i in 0..fingerprints.len() {
                for j in (i + 1)..fingerprints.len() {
                    let f1 = &fingerprints[i];
                    let f2 = &fingerprints[j];
                    // Only genuine spend shards participate (genesis/legacy
                    // entries excluded); a genuine fork shares one input key,
                    // so diverging or missing ephemeral keys disqualify the
                    // pair (they make any linkage claim ambiguous).
                    if conflict_manager::is_init_fingerprint(f1)
                        || conflict_manager::is_init_fingerprint(f2)
                        || f1.sender_ephemeral_pub.is_empty()
                        || f1.sender_ephemeral_pub != f2.sender_ephemeral_pub
                    {
                        continue;
                    }
                    // mu derives from fingerprint data alone (ds_tag binds
                    // prev_hash), enabling fully autonomous extraction from
                    // gossip without transaction chains.
                    let Ok(eph) = crate::services::crypto::decode_bs58_fixed::<32>(
                        &f1.sender_ephemeral_pub,
                        "sender_ephemeral_pub",
                    ) else {
                        continue;
                    };
                    if let Ok(point) = crate::services::trap_manager::extract_sst_identity(
                        &f1.ds_tag, &eph, f1, f2,
                    ) {
                        let pk_bytes = point.compress().to_bytes();
                        if let Ok(pk) = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
                            && let Ok(did_id) = crate::services::crypto::create_user_id(&pk, None)
                        {
                            suspected_identity = Some(did_id);
                            break 'extraction;
                        }
                    }
                }
            }
        }

        let mut victim_witnesses = Vec::new();
        for (index, tx) in conflicting_transactions.iter().enumerate() {
            if let Some((did, disclosure)) =
                extract_victim_witness_from_tx(tx, index, fingerprints, identity)?
            {
                offender_id = did.clone();
                suspected_identity = Some(did);
                victim_witnesses.push(disclosure);
                break;
            }
        }

        let fork_point_prev_hash = conflicting_transactions[0].prev_hash.clone();

        // Every proof retains the original authenticated collision evidence.
        // Private receipt data is included only after its public verifier passed.
        if conflicting_transactions.len() < 2 {
            return Ok(None);
        }

        let mut proof = conflict_manager::create_proof_of_double_spend(
            offender_id,
            fork_point_prev_hash,
            conflicting_transactions,
            voucher_valid_until,
            identity,
            is_test_voucher,
        )?;

        proof.fingerprints = fingerprints.to_vec();
        proof.victim_witnesses = victim_witnesses;

        // Set metadata
        proof.affected_voucher_name = affected_voucher_name;
        proof.voucher_standard_uuid = voucher_standard_uuid;
        proof.suspected_identity = suspected_identity;

        // If we already know the proof and have resolutions, adopt them!
        if let Some(existing_entry) = self.proof_store.proofs.get(&proof.proof_id) {
            proof.resolutions = existing_entry.proof.resolutions.clone();
        }

        Ok(Some(proof))
    }

    /// Internal helper function for Layer 2 replay protection.
    ///
    /// Checks the fingerprints of the latest transactions of all incoming vouchers
    /// in a bundle against the entire known fingerprint history of the wallet.
    ///
    /// # Errors
    /// Returns `VoucherCoreError::TransactionFingerprintAlreadyKnown` if
    /// an exact spend match (`same_spend_evidence`) is already present in
    /// `own_fingerprints` or `known_fingerprints` (both `local_history` and
    /// `foreign_fingerprints`).
    ///
    /// Both new-`t_id` double spends and same-`t_id` equivocations (diverging
    /// `privacy_guard_hash` / trap shards / timestamp / container id) are
    /// *intentionally permitted* so downstream conflict detection and offline
    /// quarantine ("Earliest Wins") can handle them.
    pub(crate) fn check_bundle_fingerprints_against_history(
        &self,
        vouchers: &[Voucher],
    ) -> Result<(), VoucherCoreError> {
        for voucher in vouchers {
            let last_tx = voucher.transactions.last().ok_or_else(|| {
                VoucherCoreError::Validation(ValidationError::ReceivedVoucherHasNoTransactions)
            })?;

            // Calculate the relevant fingerprint (the "collision ID")
            let fingerprint =
                conflict_manager::create_fingerprint_for_transaction(last_tx, voucher)?;

            let is_exact_replay = self
                .fingerprints_for_tag(&fingerprint.ds_tag)
                .any(|known_fp| conflict_manager::same_spend_evidence(known_fp, &fingerprint));

            if is_exact_replay {
                return Err(VoucherCoreError::TransactionFingerprintAlreadyKnown {
                    fingerprint_hash: fingerprint.ds_tag,
                });
            }
        }

        Ok(())
    }

    /// Processes received fingerprints (active and implicit) and updates gossip queues and archives.
    pub fn process_received_fingerprints(
        &mut self,
        _bundle_header: &TransactionBundleHeader,
        vouchers: &[Voucher],
        forwarded_fingerprints: &[TransactionFingerprint],
        quarantine_pairs: &[[TransactionFingerprint; 2]],
    ) -> Result<(), VoucherCoreError> {
        // --- Ingress Firewall: Hard rejection if quarantine pairs exceed V * 3 ---
        let max_allowed_q_pairs = vouchers.len().max(1) * 3;
        if quarantine_pairs.len() > max_allowed_q_pairs {
            return Err(VoucherCoreError::Validation(
                ValidationError::SecurityViolation(format!(
                    "Ingress rejected: quarantine pairs ({}) exceed maximum allowed ratio of 3 pairs per voucher ({})",
                    quarantine_pairs.len(),
                    max_allowed_q_pairs
                )),
            ));
        }

        // --- Phase 1: Incoming Vouchers (DirectQueue for Tx_N, Archive for predecessors) ---
        for voucher in vouchers {
            let tx_count = voucher.transactions.len();
            if tx_count == 0 {
                continue;
            }
            // Tip transaction Tx_N -> DirectQueue
            let last_tx = &voucher.transactions[tx_count - 1];
            let tip_fp = conflict_manager::create_fingerprint_for_transaction(last_tx, voucher)?;
            if !conflict_manager::is_init_fingerprint(&tip_fp) {
                // Deduplicate in direct_queue by full spend evidence (preserving same-t_id equivocation siblings)
                if !self
                    .active_gossip
                    .direct_queue
                    .iter()
                    .any(|d| conflict_manager::same_spend_evidence(&d.fingerprint, &tip_fp))
                {
                    const MAX_DIRECT_QUEUE: usize = 1000;
                    if self.active_gossip.direct_queue.len() >= MAX_DIRECT_QUEUE {
                        self.active_gossip.direct_queue.pop_front();
                    }
                    self.active_gossip.direct_queue.push_back(
                        crate::models::conflict::DirectEntry {
                            fingerprint: tip_fp.clone(),
                            sent_to: Vec::new(),
                        },
                    );
                }
            }

            // All transactions (Tip + older) are added to local_history archive
            for tx in &voucher.transactions {
                let fp = conflict_manager::create_fingerprint_for_transaction(tx, voucher)?;
                let entry = self
                    .known_fingerprints
                    .local_history
                    .entry(fp.ds_tag.clone())
                    .or_default();
                if !entry
                    .iter()
                    .any(|e| conflict_manager::same_spend_evidence(e, &fp))
                {
                    entry.push(fp);
                }
            }
        }

        // --- Phase 2: Foreign Gossip -> FreshGossipPool ---
        let local_input_keys = self.collect_local_input_keys();

        let mut current_total_foreign: usize = self
            .known_fingerprints
            .foreign_fingerprints
            .values()
            .map(|v| v.len())
            .sum();

        for fp in forwarded_fingerprints {
            if conflict_manager::is_init_fingerprint(fp)
                || !conflict_manager::verify_fingerprint_signature(fp)
                || fp.trap_r == conflict_manager::VOID_SPEND_SHARD_MARKER
                || fp.trap_s == conflict_manager::VOID_SPEND_SHARD_MARKER
            {
                continue;
            }
            if let Some(keys) = local_input_keys.get(&fp.ds_tag) {
                if !keys.contains(&fp.sender_ephemeral_pub) {
                    continue;
                }
            }

            let mut fp_admitted = fp.clone();
            conflict_manager::assign_local_retention_to_wire_entry(&mut fp_admitted);

            // Push to FreshGossipPool for 70% lottery on future payments (bounded FIFO)
            const MAX_FRESH_GOSSIP_POOL: usize = 3000;
            while self.active_gossip.fresh_gossip_pool.len() >= MAX_FRESH_GOSSIP_POOL {
                self.active_gossip.fresh_gossip_pool.pop_front();
            }
            self.active_gossip
                .fresh_gossip_pool
                .push_back(fp_admitted.clone());

            // Also persist to foreign_fingerprints archive under caps
            if current_total_foreign < conflict_manager::MAX_TOTAL_FOREIGN_FINGERPRINTS {
                let entry = self
                    .known_fingerprints
                    .foreign_fingerprints
                    .entry(fp_admitted.ds_tag.clone())
                    .or_default();
                if entry.len() < conflict_manager::MAX_FOREIGN_BUCKET_CAP {
                    let is_exact_duplicate = entry.iter().any(|existing| {
                        conflict_manager::same_spend_evidence(existing, &fp_admitted)
                    });
                    if !is_exact_duplicate {
                        entry.push(fp_admitted);
                        current_total_foreign += 1;
                    }
                }
            }
        }

        // --- Phase 3: Quarantine Pairs -> QuarantineRelayPool & Double-Spend Verification ---
        for pair in quarantine_pairs {
            let f1 = &pair[0];
            let f2 = &pair[1];
            if conflict_manager::is_init_fingerprint(f1)
                || conflict_manager::is_init_fingerprint(f2)
                || !crate::services::trap_manager::fingerprints_conflict(f1, f2)
            {
                continue;
            }
            if !conflict_manager::verify_fingerprint_signature(f1)
                || !conflict_manager::verify_fingerprint_signature(f2)
            {
                continue;
            }
            if crate::services::crypto::decode_bs58_fixed::<32>(
                &f1.sender_ephemeral_pub,
                "sender_ephemeral_pub",
            )
            .is_err()
            {
                continue;
            }
            if let Some(keys) = local_input_keys.get(&f1.ds_tag) {
                if !keys.contains(&f1.sender_ephemeral_pub) {
                    continue;
                }
            }

            let mut p0 = f1.clone();
            let mut p1 = f2.clone();
            conflict_manager::assign_local_retention_to_wire_entry(&mut p0);
            conflict_manager::assign_local_retention_to_wire_entry(&mut p1);

            let is_duplicate_pair = self.active_gossip.quarantine_relay_pool.iter().any(|e| {
                (conflict_manager::same_spend_evidence(&e[0], f1)
                    && conflict_manager::same_spend_evidence(&e[1], f2))
                    || (conflict_manager::same_spend_evidence(&e[0], f2)
                        && conflict_manager::same_spend_evidence(&e[1], f1))
            });
            if !is_duplicate_pair {
                const MAX_QUARANTINE_RELAY_POOL: usize = 500;
                while self.active_gossip.quarantine_relay_pool.len() >= MAX_QUARANTINE_RELAY_POOL {
                    self.active_gossip.quarantine_relay_pool.pop_front();
                }
                self.active_gossip
                    .quarantine_relay_pool
                    .push_back([p0.clone(), p1.clone()]);
            }

            // AUDIT-01-V051-05: Record in foreign fingerprints archive under caps & dedup
            for p in [p0, p1] {
                if current_total_foreign < conflict_manager::MAX_TOTAL_FOREIGN_FINGERPRINTS {
                    let entry = self
                        .known_fingerprints
                        .foreign_fingerprints
                        .entry(p.ds_tag.clone())
                        .or_default();
                    if entry.len() < conflict_manager::MAX_FOREIGN_BUCKET_CAP {
                        let is_duplicate = entry
                            .iter()
                            .any(|existing| conflict_manager::same_spend_evidence(existing, &p));
                        if !is_duplicate {
                            entry.push(p);
                            current_total_foreign += 1;
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

/// Encapsulated offline conflict resolution via "Earliest Wins" heuristic.
///
/// # V4 SST Protocol — Instant Quarantine via Self-Authenticating Fingerprints
///
/// ## Threat Model Boundary (accepted residual risk)
/// Admission of FOREIGN fingerprints into the winner race is restricted to
/// entries carrying a valid `layer2_signature` over the canonical
/// `HMC_TX_AUTH_V4` digest. This strictly reduces the attacker class from
/// "any external peer in the P2P network" (AUDIT-01-F01) to **"actors who at
/// some point possessed the private ephemeral one-time key for this output"**
/// (e.g. the issuer or a previous holder). A former key holder can
/// technically produce signed sibling fingerprints, since they know the
/// signing secret. This is mathematically indistinguishable from a genuine
/// double spend (possession of the key = disposal authority) and matches the
/// core paradigm *„Fraud Detection, Not Prevention“*.
///
/// ARCHITECTURAL INVARIANT: Signed gossip collisions MUST immediately
/// quarantine the losing branch in real-time (milliseconds) without waiting
/// for megabyte-heavy transaction chains to arrive.
pub(crate) fn resolve_conflict_offline(
    voucher_store: &mut VoucherStore,
    fingerprints: &[crate::models::conflict::TransactionFingerprint],
) {
    let mut groups: std::collections::BTreeMap<
        (&str, &str),
        Vec<&crate::models::conflict::TransactionFingerprint>,
    > = std::collections::BTreeMap::new();
    for fp in fingerprints {
        if fp.ds_tag.is_empty() || fp.sender_ephemeral_pub.is_empty() {
            continue;
        }
        groups
            .entry((fp.ds_tag.as_str(), fp.sender_ephemeral_pub.as_str()))
            .or_default()
            .push(fp);
    }

    fn is_local_fp(
        fp: &crate::models::conflict::TransactionFingerprint,
        conflicting_txs: &[&crate::models::voucher::Transaction],
    ) -> bool {
        conflicting_txs
            .iter()
            .any(|tx| conflict_manager::fingerprint_matches_transaction(fp, tx))
    }

    fn reproduces_local_tag(
        fp: &crate::models::conflict::TransactionFingerprint,
        prev_hash: &str,
        conflicting_txs: &[&crate::models::voucher::Transaction],
    ) -> bool {
        let prev_ok =
            crate::services::crypto::decode_bs58_fixed::<32>(prev_hash, "prev_hash").is_ok();
        if !prev_ok {
            return false;
        }
        let Ok(eph_bytes) = crate::services::crypto::decode_bs58_fixed::<32>(
            &fp.sender_ephemeral_pub,
            "sender_ephemeral_pub",
        ) else {
            return false;
        };
        let expected_tag_ok =
            crate::services::crypto::get_ds_tag(prev_hash, &fp.sender_ephemeral_pub)
                .is_ok_and(|t| t == fp.ds_tag);
        if !expected_tag_ok {
            return false;
        }
        conflicting_txs.iter().any(|tx| {
            tx.prev_hash == prev_hash
                && tx
                    .sender_ephemeral_pub
                    .as_deref()
                    .and_then(|eph| {
                        crate::services::crypto::decode_bs58_fixed::<32>(
                            eph,
                            "sender_ephemeral_pub",
                        )
                        .ok()
                    })
                    .is_some_and(|p| p == eph_bytes)
        })
    }

    fn winner_tie_key(
        fp: &crate::models::conflict::TransactionFingerprint,
    ) -> (&str, &str, &str, &str) {
        (
            fp.t_id.as_str(),
            fp.privacy_guard_hash.as_str(),
            fp.trap_r.as_str(),
            fp.trap_s.as_str(),
        )
    }

    let now_nanos = chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default() as u128;
    const CLOCK_SKEW_NANOS: u128 = 24 * 3600 * 1_000_000_000;
    let max_plausible_nanos = now_nanos.saturating_add(CLOCK_SKEW_NANOS);
    const DEFAULT_LOOKBACK_NANOS: u128 = 365 * 24 * 3600 * 1_000_000_000;

    for ((group_ds_tag, group_eph), group_fps) in groups {
        // --- 1. Read phase: Find the winner without mutating the store ---
        let conflicting_txs: Vec<_> = voucher_store
            .vouchers
            .values()
            .flat_map(|inst| &inst.voucher.transactions)
            .filter(|tx| {
                tx.trap_data
                    .as_ref()
                    .is_some_and(|td| td.ds_tag == group_ds_tag)
                    && tx.sender_ephemeral_pub.as_deref() == Some(group_eph)
            })
            .collect();

        if conflicting_txs.is_empty() {
            continue;
        }

        let prev_hash = &conflicting_txs[0].prev_hash;

        let mut winner_fp: Option<&crate::models::conflict::TransactionFingerprint> = None;
        let mut earliest_time = u128::MAX;

        let earliest_local_tx_nanos = conflicting_txs
            .iter()
            .filter_map(|tx| {
                chrono::DateTime::parse_from_rfc3339(&tx.t_time)
                    .ok()
                    .and_then(|dt| dt.timestamp_nanos_opt())
                    .map(|n| n as u128)
            })
            .min();
        let earliest_local_creation_nanos = voucher_store
            .vouchers
            .values()
            .filter(|inst| {
                inst.voucher.transactions.iter().any(|tx| {
                    tx.trap_data
                        .as_ref()
                        .is_some_and(|td| td.ds_tag == group_ds_tag)
                        && tx.sender_ephemeral_pub.as_deref() == Some(group_eph)
                })
            })
            .filter_map(|inst| {
                chrono::DateTime::parse_from_rfc3339(&inst.voucher.creation_date)
                    .ok()
                    .and_then(|dt| dt.timestamp_nanos_opt())
                    .map(|n| n as u128)
            })
            .min();
        let dynamic_baseline_nanos = earliest_local_tx_nanos
            .or(earliest_local_creation_nanos)
            .map(|t| t.min(now_nanos))
            .unwrap_or(now_nanos);
        let min_plausible_nanos = dynamic_baseline_nanos.saturating_sub(DEFAULT_LOOKBACK_NANOS);

        for &fp in group_fps.iter().filter(|fp| {
            is_local_fp(fp, &conflicting_txs)
                || (!conflict_manager::is_init_fingerprint(fp)
                    && conflict_manager::verify_fingerprint_signature(fp)
                    && reproduces_local_tag(fp, prev_hash, &conflicting_txs))
        }) {
            let tx = crate::models::voucher::Transaction {
                t_id: fp.t_id.clone(),
                prev_hash: prev_hash.clone(),
                ..Default::default()
            };

            if let Ok(decrypted_nanos) =
                conflict_manager::decrypt_transaction_timestamp(&tx, fp.encrypted_timestamp)
            {
                let is_local = is_local_fp(fp, &conflicting_txs);
                if !is_local
                    && (decrypted_nanos == 0
                        || decrypted_nanos > max_plausible_nanos
                        || decrypted_nanos < min_plausible_nanos)
                {
                    log::warn!(
                        "Ignoring gossip fingerprint '{}': implausible timestamp (outside plausible window).",
                        fp.t_id
                    );
                    continue;
                }
                if decrypted_nanos < earliest_time
                    || (decrypted_nanos == earliest_time
                        && winner_fp.is_some_and(|curr| winner_tie_key(fp) < winner_tie_key(curr)))
                {
                    earliest_time = decrypted_nanos;
                    winner_fp = Some(fp);
                }
            }
        }

        // --- 2. Write phase: Update status based on winning fingerprint ---
        if let Some(winner_fp) = winner_fp {
            let winner_id = &winner_fp.t_id;
            let winner_is_local = is_local_fp(winner_fp, &conflicting_txs);
            let winner_has_cryptographic_proof = group_fps.iter().any(|fp| {
                conflict_manager::same_spend_evidence(fp, winner_fp)
                    && !conflict_manager::is_init_fingerprint(fp)
                    && conflict_manager::verify_fingerprint_signature(fp)
                    && reproduces_local_tag(fp, prev_hash, &conflicting_txs)
            });
            drop(conflicting_txs);

            for instance in voucher_store.vouchers.values_mut() {
                if let Some(tx) = instance.voucher.transactions.iter().find(|tx| {
                    tx.trap_data
                        .as_ref()
                        .is_some_and(|td| td.ds_tag == group_ds_tag)
                        && tx.sender_ephemeral_pub.as_deref() == Some(group_eph)
                }) {
                    let is_winner =
                        conflict_manager::fingerprint_matches_transaction(winner_fp, tx);
                    let prev_status = instance.status.clone();

                    if !winner_is_local
                        && !winner_has_cryptographic_proof
                        && matches!(prev_status, VoucherStatus::Active)
                    {
                        log::warn!(
                            "Possession priority: local active voucher '{}' retained; unconfirmed foreign gossip fingerprint '{}' cannot quarantine active voucher without verified double-spend proof.",
                            instance.voucher.voucher_id,
                            winner_id
                        );
                        continue;
                    }

                    let mutation_allowed = match &prev_status {
                        VoucherStatus::Active => true,
                        VoucherStatus::Quarantined { .. } => !is_winner,
                        _ => false,
                    };
                    if mutation_allowed {
                        instance.status = if is_winner {
                            VoucherStatus::Active
                        } else {
                            VoucherStatus::Quarantined {
                                reason: "Lost offline race".to_string(),
                            }
                        };
                    }
                }
            }
        }
    }
}
