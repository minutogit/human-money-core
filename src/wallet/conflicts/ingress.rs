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
    /// while keeping existing `local_override`, `local_note`, `ConflictRole::Victim`, and prior
    /// conflicting branches/resolutions intact.
    pub(crate) fn insert_or_merge_local_proof(
        &mut self,
        entry: crate::models::conflict::ProofStoreEntry,
    ) {
        if self.proof_store.proofs.contains_key(&entry.proof.proof_id) {
            let local_t_ids: std::collections::HashSet<String> = self
                .voucher_store
                .vouchers
                .values()
                .flat_map(|inst| inst.voucher.transactions.iter().map(|tx| tx.t_id.clone()))
                .collect();
            if let Some(existing) = self.proof_store.proofs.get_mut(&entry.proof.proof_id) {
                if matches!(entry.conflict_role, crate::models::conflict::ConflictRole::Victim) {
                    existing.conflict_role = crate::models::conflict::ConflictRole::Victim;
                }
                let _ = conflict_manager::merge_proof_of_double_spend(
                    &mut existing.proof,
                    entry.proof,
                    &local_t_ids,
                );
            }
            return;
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
    /// Persisted foreign fingerprints that fail the V5 signature gate (invalid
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
        conflict_manager::check_for_double_spend(
            &self.own_fingerprints,
            &self.known_fingerprints,
            &self.proof_store,
        )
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
    /// `fork_point_prev_hash`, `conflicting_transactions`, `fingerprints`, `relay_evidence`)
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
        let existing_entry_opt = self.proof_store.proofs.get(&proof.proof_id);
        let is_existing_entry = existing_entry_opt.is_some();
        let needs_proof_merge = if let Some(existing) = existing_entry_opt {
            let has_upgrade =
                is_placeholder_proof(&existing.proof) && !is_placeholder_proof(&proof);
            let has_new_branch = proof.conflicting_transactions.iter().any(|in_tx| {
                match existing
                    .proof
                    .conflicting_transactions
                    .iter()
                    .find(|ex| ex.t_id == in_tx.t_id)
                {
                    None => true,
                    Some(ex) => {
                        ex.t_type == "gossip_soft_placeholder"
                            && in_tx.t_type != "gossip_soft_placeholder"
                    }
                }
            });
            let has_new_fp = proof.fingerprints.iter().any(|fp| {
                !existing
                    .proof
                    .fingerprints
                    .iter()
                    .any(|ex| conflict_manager::same_spend_evidence(ex, fp))
            });
            let has_newer_deletable =
                chrono::DateTime::parse_from_rfc3339(&proof.deletable_at).is_ok_and(|in_dt| {
                    chrono::DateTime::parse_from_rfc3339(&existing.proof.deletable_at)
                        .map_or(true, |ex_dt| in_dt > ex_dt)
                });
            has_upgrade || has_new_branch || has_new_fp || has_newer_deletable
        } else {
            false
        };

        if is_existing_entry && !needs_proof_merge {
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

        if proof.fingerprints.len() > conflict_manager::MAX_FOREIGN_BUCKET_CAP
            || proof.conflicting_transactions.len() > conflict_manager::MAX_FOREIGN_BUCKET_CAP
            || proof
                .resolutions
                .as_ref()
                .is_some_and(|r| r.len() > conflict_manager::MAX_RESOLUTION_ENDORSEMENTS)
        {
            return Err(VoucherCoreError::ProofImport(
                "Proof evidence exceeds the admission limit".into(),
            ));
        }

        // --- SECURITY GATE 1-3: structure, reporter signature, proof id ---
        conflict_manager::verify_proof_structure(&proof)?;
        conflict_manager::verify_reporter_signature(&proof)?;
        let expected_proof_id =
            conflict_manager::derive_proof_id(&proof.offender_id, &proof.ds_tag)?;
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
                if let Some(existing) = self.proof_store.proofs.get(&proof.proof_id) {
                    let _ = conflict_manager::verify_resolution_endorsement_for_proof_key(
                        &existing.proof,
                        &endorsement,
                    )?;
                }
                verified_incoming.push((endorsement, endorser_pk));
            }
        }

        // --- SECURITY GATE 3b (SST V5): autonomous attribution-consistency check ---
        //
        // Definitive did:key claims require two colliding non-init fingerprints matching
        // `proof.conflicting_transactions` whose publicly verifiable SST V5 extraction
        // uniquely recovers `offender_id`'s permanent curve point X.
        #[cfg(feature = "test-utils")]
        let bypass_active = crate::is_signature_bypass_active();
        #[cfg(not(feature = "test-utils"))]
        let bypass_active = false;

        if !bypass_active {
            if let Ok(validated) =
                crate::services::crypto::ValidatedUserId::parse_exact(&proof.offender_id)
            {
                let offender_pk = validated.public_key();
                let claimed_point =
                    crate::services::crypto::ed25519_pk_to_curve_point(offender_pk).map_err(
                        |_| {
                            crate::Error::Wallet(crate::error::WalletError::InvariantViolation {
                                message:
                                    "Cannot import proof: offender identity point is not a valid curve point."
                                        .to_string(),
                            })
                        },
                    )?;
                // Autonomously verify permanent identity via SST V5 extraction over colliding
                // fingerprints backed by `proof.conflicting_transactions`.
                let mut verified = false;
                'ext: for i in 0..proof.fingerprints.len() {
                    let fp_i = &proof.fingerprints[i];
                    if !proof
                        .conflicting_transactions
                        .iter()
                        .any(|tx| conflict_manager::fingerprint_matches_transaction(fp_i, tx))
                    {
                        continue;
                    }
                    for j in (i + 1)..proof.fingerprints.len() {
                        let fp_j = &proof.fingerprints[j];
                        if !proof
                            .conflicting_transactions
                            .iter()
                            .any(|tx| conflict_manager::fingerprint_matches_transaction(fp_j, tx))
                        {
                            continue;
                        }
                        if let Ok(point) =
                            crate::services::trap_manager::extract_sst_v5_identity(fp_i, fp_j)
                            && point == claimed_point
                        {
                            verified = true;
                            break 'ext;
                        }
                    }
                }
                if !verified {
                    return Err(crate::Error::Wallet(
                        crate::error::WalletError::InvariantViolation {
                            message: "Cannot import proof: did:key offender claim failed autonomous SST V5 trap extraction."
                                .into(),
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
                // transactions under that claim must carry valid V5 layer2_signatures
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
                    let (c_str, p_str, sc_str, zx_str, zh_str) = match &tx.trap_data {
                        Some(td) => (
                            td.commitment_c.as_str(),
                            td.trap_p.as_str(),
                            td.sigma_c.as_str(),
                            td.sigma_z_x.as_str(),
                            td.sigma_z_h.as_str(),
                        ),
                        None => (
                            crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
                            crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
                            crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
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

                    if let Some(trap) = &tx.trap_data {
                        crate::services::trap_manager::verify_sst_v5_proof(
                            trap,
                            &ephem_pub_32,
                            &trap.ds_tag,
                            &tx.t_id,
                            &guard_commitment,
                        )
                        .map_err(|e| {
                            crate::Error::Wallet(crate::error::WalletError::InvariantViolation {
                                message: format!(
                                    "Cannot import proof: conflicting transaction failed SST V5 Sigma verification: {e}"
                                ),
                            })
                        })?;
                    }

                    let candidates = ["", "none"];
                    let valid = candidates.iter().any(|&vid| {
                        let payload_hash =
                            crate::services::l2_gateway::calculate_l2_payload_hash_raw(
                                if tx.t_type == "init" { "none" } else { vid },
                                &challenge_ds_tag,
                                &t_id_32,
                                &ephem_pub_32,
                                c_str,
                                p_str,
                                sc_str,
                                zx_str,
                                zh_str,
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

        let shared_eph = proof.conflicting_transactions[0]
            .sender_ephemeral_pub
            .as_deref()
            .unwrap_or("");
        let tx_ids_set: std::collections::HashSet<&str> = proof
            .conflicting_transactions
            .iter()
            .map(|tx| tx.t_id.as_str())
            .collect();
        let matches_local_tx_or_fork = |local_tx: &crate::models::voucher::Transaction| -> bool {
            tx_ids_set.contains(local_tx.t_id.as_str())
                || (local_tx.sender_ephemeral_pub.as_deref() == Some(shared_eph)
                    && (local_tx
                        .trap_data
                        .as_ref()
                        .is_some_and(|td| td.ds_tag == proof.ds_tag)
                        || crate::services::crypto::get_ds_tag(&local_tx.prev_hash, shared_eph)
                            .is_ok_and(|t| t == proof.ds_tag)))
        };

        if !proof.fingerprints.is_empty() {
            if proof.fingerprints.len() < proof.conflicting_transactions.len()
                || proof.fingerprints.iter().any(|fp| {
                    conflict_manager::is_init_fingerprint(fp)
                        || !conflict_manager::verify_fingerprint_signature(fp)
                })
                || proof.fingerprints.iter().any(|fp| {
                    !proof
                        .conflicting_transactions
                        .iter()
                        .any(|tx| conflict_manager::fingerprint_matches_transaction(fp, tx))
                })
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
        if layer2_voucher_id.is_none() {
            for instance in self.voucher_store.vouchers.values() {
                if instance
                    .voucher
                    .transactions
                    .iter()
                    .any(&matches_local_tx_or_fork)
                    && let Ok(vid) =
                        crate::services::l2_gateway::extract_layer2_voucher_id(&instance.voucher)
                {
                    layer2_voucher_id = Some(vid);
                    break;
                }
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
                .position(&matches_local_tx_or_fork)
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

        let mut quarantined_events = Vec::new();

        match outcome {
            VerificationOutcome::FullyVerified => {
                let mut winner_tx_id: Option<String> = None;
                let mut earliest_dt: Option<chrono::DateTime<chrono::FixedOffset>> = None;

                let mut candidate_txs: Vec<&crate::models::voucher::Transaction> =
                    proof.conflicting_transactions.iter().collect();
                for instance in self.voucher_store.vouchers.values() {
                    for local_tx in &instance.voucher.transactions {
                        if matches_local_tx_or_fork(local_tx) && !tx_ids.contains(&local_tx.t_id) {
                            candidate_txs.push(local_tx);
                        }
                    }
                }

                for tx in candidate_txs {
                    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(&tx.t_time) {
                        if let Some(floor_dt) = predecessor_floor_dt
                            && dt < floor_dt
                        {
                            continue;
                        }
                        match earliest_dt {
                            None => {
                                earliest_dt = Some(dt);
                                winner_tx_id = Some(tx.t_id.clone());
                            }
                            Some(e_dt)
                                if dt < e_dt
                                    || (dt == e_dt
                                        && winner_tx_id
                                            .as_ref()
                                            .is_some_and(|curr| tx.t_id < *curr)) =>
                            {
                                earliest_dt = Some(dt);
                                winner_tx_id = Some(tx.t_id.clone());
                            }
                            _ => {}
                        }
                    }
                }

                if let Some(winner_id) = winner_tx_id.as_ref() {
                    for instance in self.voucher_store.vouchers.values_mut() {
                        if let Some(tx) = instance
                            .voucher
                            .transactions
                            .iter()
                            .find(|tx| matches_local_tx_or_fork(tx))
                        {
                            let prev_status = instance.status.clone();
                            let is_winner = tx.t_id == *winner_id;

                            if matches!(
                                prev_status,
                                VoucherStatus::Active
                                    | VoucherStatus::Endorsed { .. }
                                    | VoucherStatus::PendingReconciliation { .. }
                            ) && !is_winner
                            {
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
            }
            VerificationOutcome::FingerprintOnly => {
                let mut fp_candidates = proof.fingerprints.clone();
                if fp_candidates.is_empty() {
                    for tx in &proof.conflicting_transactions {
                        if let (Some(eph), Some(sig), Some(trap)) = (
                            &tx.sender_ephemeral_pub,
                            &tx.layer2_signature,
                            &tx.trap_data,
                        ) {
                            fp_candidates.push(TransactionFingerprint {
                                ds_tag: trap.ds_tag.clone(),
                                t_id: tx.t_id.clone(),
                                commitment_c: trap.commitment_c.clone(),
                                trap_p: trap.trap_p.clone(),
                                sigma_c: trap.sigma_c.clone(),
                                sigma_z_x: trap.sigma_z_x.clone(),
                                sigma_z_h: trap.sigma_z_h.clone(),
                                sender_ephemeral_pub: eph.clone(),
                                layer2_signature: sig.clone(),
                                privacy_guard_hash:
                                    crate::services::l2_gateway::privacy_guard_commitment(
                                        tx.privacy_guard.as_deref(),
                                    ),
                                layer2_voucher_id: layer2_voucher_id.clone().unwrap_or_default(),
                                encrypted_timestamp: tx.t_time.parse::<u128>().unwrap_or(0),
                                created_at_ms: crate::services::utils::parse_timestamp_ms(
                                    &tx.t_time,
                                )
                                .unwrap_or(0),
                                deletable_at: proof.deletable_at.clone(),
                            });
                        }
                    }
                }
                for instance in self.voucher_store.vouchers.values() {
                    for local_tx in &instance.voucher.transactions {
                        if matches_local_tx_or_fork(local_tx)
                            && let Ok(local_fp) = conflict_manager::create_fingerprint_for_transaction(
                                local_tx,
                                &instance.voucher,
                            )
                            && !fp_candidates.iter().any(|existing| {
                                conflict_manager::same_spend_evidence(existing, &local_fp)
                            })
                        {
                            fp_candidates.push(local_fp);
                        }
                    }
                }
                Self::apply_offline_resolution_and_collect(
                    &mut self.voucher_store,
                    &fp_candidates,
                    &mut quarantined_events,
                );
            }
            VerificationOutcome::NoLocalContext => {}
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
        let mut has_quarantined = false;

        for instance in self.voucher_store.vouchers.values() {
            if matches!(instance.status, VoucherStatus::Quarantined { .. })
                && instance
                    .voucher
                    .transactions
                    .iter()
                    .any(&matches_local_tx_or_fork)
            {
                has_quarantined = true;
                break;
            }
        }

        let conflict_role = if has_quarantined {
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
        if is_existing_entry {
            let local_t_ids: std::collections::HashSet<String> = self
                .voucher_store
                .vouchers
                .values()
                .flat_map(|inst| inst.voucher.transactions.iter().map(|tx| tx.t_id.clone()))
                .collect();
            let existing = self
                .proof_store
                .proofs
                .get_mut(&proof_id)
                .expect("checked contains_key above");
            if matches!(conflict_role, crate::models::conflict::ConflictRole::Victim) {
                existing.conflict_role = crate::models::conflict::ConflictRole::Victim;
            }
            let _ = conflict_manager::merge_proof_of_double_spend(
                &mut existing.proof,
                proof,
                &local_t_ids,
            )?;
            let added_endorsements = merge_verified_endorsements(
                &mut existing.proof.resolutions,
                verified_incoming,
                own_pk,
                &is_trusted,
            );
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
                    commitment_c: fp.commitment_c.clone(),
                    trap_p: fp.trap_p.clone(),
                    sigma_c: fp.sigma_c.clone(),
                    sigma_z_x: fp.sigma_z_x.clone(),
                    sigma_z_h: fp.sigma_z_h.clone(),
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

        // Autonomous third-party verifiable SST V5 permanent identity extraction
        // over any colliding spend fingerprint pair (requires no VictimWitnessDisclosure).
        if fingerprints.len() >= 2 {
            'extraction: for i in 0..fingerprints.len() {
                for j in (i + 1)..fingerprints.len() {
                    let f1 = &fingerprints[i];
                    let f2 = &fingerprints[j];
                    if conflict_manager::is_init_fingerprint(f1)
                        || conflict_manager::is_init_fingerprint(f2)
                        || f1.sender_ephemeral_pub.is_empty()
                        || f1.sender_ephemeral_pub != f2.sender_ephemeral_pub
                    {
                        continue;
                    }
                    if let Ok(point) =
                        crate::services::trap_manager::extract_sst_v5_identity(f1, f2)
                    {
                        let pk_bytes = point.compress().to_bytes();
                        if let Ok(pk) = ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes)
                            && let Ok(did_id) = crate::services::crypto::create_user_id(&pk, None)
                        {
                            offender_id = did_id;
                            break 'extraction;
                        }
                    }
                }
            }
        }

        let fork_point_prev_hash = conflicting_transactions[0].prev_hash.clone();
        let ds_tag = fingerprints[0].ds_tag.clone();

        if conflicting_transactions.len() < 2 {
            return Ok(None);
        }

        let mut proof = conflict_manager::create_proof_of_double_spend(
            offender_id,
            fork_point_prev_hash,
            ds_tag,
            conflicting_transactions,
            voucher_valid_until,
            identity,
            is_test_voucher,
        )?;

        proof.fingerprints = fingerprints.to_vec();
        proof.affected_voucher_name = affected_voucher_name;
        proof.voucher_standard_uuid = voucher_standard_uuid;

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

        // --- Phase 1: Incoming Vouchers (Tip + Randomized Predecessor Gossip [Baustein A] -> DirectQueue, Full Chain -> local_history) ---
        use rand::seq::SliceRandom;
        const MAX_DIRECT_QUEUE: usize = 1000;
        const MAX_PREDECESSORS_PER_VOUCHER: usize = 8;
        const MAX_PREDECESSORS_PER_BUNDLE: usize = 32;
        let mut remaining_pred_budget = MAX_PREDECESSORS_PER_BUNDLE;

        for voucher in vouchers {
            let tx_count = voucher.transactions.len();
            if tx_count == 0 {
                continue;
            }
            // Tip transaction Tx_N -> DirectQueue
            let last_tx = &voucher.transactions[tx_count - 1];
            let tip_fp = conflict_manager::create_fingerprint_for_transaction(last_tx, voucher)?;
            if !conflict_manager::is_init_fingerprint(&tip_fp) {
                if !self
                    .active_gossip
                    .direct_queue
                    .iter()
                    .any(|d| conflict_manager::same_spend_evidence(&d.fingerprint, &tip_fp))
                {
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

            // Baustein A: collect unseen non-init predecessor hops (before updating local_history),
            // shuffle via OsRng, enqueue up to K = 8 per voucher (capped at 32 per bundle).
            if tx_count > 2 && remaining_pred_budget > 0 {
                let mut unseen_preds = Vec::new();
                for pred_tx in &voucher.transactions[1..tx_count - 1] {
                    let pred_fp =
                        conflict_manager::create_fingerprint_for_transaction(pred_tx, voucher)?;
                    if conflict_manager::is_init_fingerprint(&pred_fp) {
                        continue;
                    }
                    let already_in_history = self
                        .known_fingerprints
                        .local_history
                        .get(&pred_fp.ds_tag)
                        .is_some_and(|bucket| {
                            bucket
                                .iter()
                                .any(|e| conflict_manager::same_spend_evidence(e, &pred_fp))
                        });
                    let already_queued =
                        self.active_gossip.direct_queue.iter().any(|d| {
                            conflict_manager::same_spend_evidence(&d.fingerprint, &pred_fp)
                        });
                    if !already_in_history && !already_queued {
                        unseen_preds.push(pred_fp);
                    }
                }
                if !unseen_preds.is_empty() {
                    let mut rng = rand::rngs::OsRng;
                    unseen_preds.shuffle(&mut rng);
                    let take_n = unseen_preds
                        .len()
                        .min(MAX_PREDECESSORS_PER_VOUCHER)
                        .min(remaining_pred_budget);
                    for pred_fp in unseen_preds.into_iter().take(take_n) {
                        if !self.active_gossip.direct_queue.iter().any(|d| {
                            conflict_manager::same_spend_evidence(&d.fingerprint, &pred_fp)
                        }) {
                            if self.active_gossip.direct_queue.len() >= MAX_DIRECT_QUEUE {
                                self.active_gossip.direct_queue.pop_front();
                            }
                            self.active_gossip.direct_queue.push_back(
                                crate::models::conflict::DirectEntry {
                                    fingerprint: pred_fp,
                                    sent_to: Vec::new(),
                                },
                            );
                            remaining_pred_budget = remaining_pred_budget.saturating_sub(1);
                        }
                    }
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
/// # V5 SST Protocol — Instant Quarantine via Self-Authenticating Fingerprints
///
/// ## Threat Model Boundary (accepted residual risk)
/// Admission of FOREIGN fingerprints into the winner race is restricted to
/// entries carrying a valid `layer2_signature` over the canonical
/// `HMC_TX_AUTH_V5` digest and a valid SST V5 Sigma proof. This strictly reduces the attacker class from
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
            fp.commitment_c.as_str(),
            fp.trap_p.as_str(),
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
                        && matches!(
                            prev_status,
                            VoucherStatus::Active | VoucherStatus::PendingReconciliation { .. }
                        )
                    {
                        log::warn!(
                            "Possession priority: local active/pending voucher '{}' retained; unconfirmed foreign gossip fingerprint '{}' cannot quarantine without verified double-spend proof.",
                            instance.voucher.voucher_id,
                            winner_id
                        );
                        continue;
                    }

                    let next_status = match &prev_status {
                        VoucherStatus::Active => Some(if is_winner {
                            VoucherStatus::Active
                        } else {
                            VoucherStatus::Quarantined {
                                reason: "Lost offline race".to_string(),
                            }
                        }),
                        VoucherStatus::PendingReconciliation { .. }
                        | VoucherStatus::Endorsed { .. }
                        | VoucherStatus::Quarantined { .. }
                            if !is_winner =>
                        {
                            Some(VoucherStatus::Quarantined {
                                reason: "Lost offline race".to_string(),
                            })
                        }
                        _ => None,
                    };
                    if let Some(status) = next_status {
                        instance.status = status;
                    }
                }
            }
        }
    }
}
