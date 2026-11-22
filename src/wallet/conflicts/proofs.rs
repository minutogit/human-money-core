//! # src/wallet/conflicts/proofs.rs
//!
//! Proof handling for double-spend conflicts:
//! listing, retrieval, endorsement creation and validation.

use super::super::Wallet;
use crate::error::VoucherCoreError;
use crate::models::conflict::{ProofOfDoubleSpend, ResolutionEndorsement};
use crate::models::profile::UserIdentity;
use crate::services::conflict_manager;
use crate::wallet::ProofOfDoubleSpendSummary;
use crate::wallet::format_bff_name;
use ed25519_dalek::VerifyingKey;

pub(crate) enum EndorsementInsertOutcome {
    Added,
    ReplacedLowerPriority,
    DuplicateIgnored,
    CapacityFullIgnored,
}

fn parse_endorsement_ts_key(ts: &str) -> (i64, u32) {
    chrono::DateTime::parse_from_rfc3339(ts)
        .map(|dt| (dt.timestamp(), dt.timestamp_subsec_nanos()))
        .unwrap_or((i64::MIN, 0))
}

/// Inserts a cryptographically verified endorsement into `resolutions` enforcing:
/// - First-Seen-Immutable deduplication per decoded Ed25519 public key (`endorser_pk`)
/// - `MAX_RESOLUTION_ENDORSEMENTS` capacity with `OwnIdentity (2) > Trusted (1) > Unknown (0)` eviction
pub(crate) fn insert_verified_endorsement(
    resolutions: &mut Vec<ResolutionEndorsement>,
    endorsement: ResolutionEndorsement,
    endorser_pk: VerifyingKey,
    own_pk: Option<VerifyingKey>,
    is_trusted: &dyn Fn(&str) -> bool,
) -> EndorsementInsertOutcome {
    let new_pk_bytes = endorser_pk.to_bytes();

    if resolutions.iter().any(|existing| {
        crate::services::crypto::get_pubkey_from_user_id(&existing.endorser_id)
            .ok()
            .map(|pk| pk.to_bytes())
            == Some(new_pk_bytes)
    }) {
        return EndorsementInsertOutcome::DuplicateIgnored;
    }

    if resolutions.len() < conflict_manager::MAX_RESOLUTION_ENDORSEMENTS {
        resolutions.push(endorsement);
        return EndorsementInsertOutcome::Added;
    }

    let own_pk_bytes = own_pk.map(|pk| pk.to_bytes());
    let priority_of = |did: &str, pk_bytes: Option<[u8; 32]>| -> u8 {
        if own_pk_bytes.is_some() && pk_bytes == own_pk_bytes {
            2
        } else if is_trusted(did) {
            1
        } else {
            0
        }
    };

    let new_prio = priority_of(&endorsement.endorser_id, Some(new_pk_bytes));
    let min_entry = resolutions.iter().enumerate().min_by_key(|(_, existing)| {
        let existing_pk_bytes =
            crate::services::crypto::get_pubkey_from_user_id(&existing.endorser_id)
                .ok()
                .map(|pk| pk.to_bytes());
        (
            priority_of(&existing.endorser_id, existing_pk_bytes),
            parse_endorsement_ts_key(&existing.resolution_timestamp),
            std::cmp::Reverse(existing.endorsement_id.as_str()),
        )
    });

    if let Some((min_idx, existing)) = min_entry {
        let min_pk_bytes = crate::services::crypto::get_pubkey_from_user_id(&existing.endorser_id)
            .ok()
            .map(|pk| pk.to_bytes());
        let min_prio = priority_of(&existing.endorser_id, min_pk_bytes);
        if new_prio > min_prio {
            resolutions[min_idx] = endorsement;
            return EndorsementInsertOutcome::ReplacedLowerPriority;
        }
    }

    EndorsementInsertOutcome::CapacityFullIgnored
}

impl Wallet {
    /// Returns a list of summaries of all known double-spend conflicts.
    ///
    /// This method iterates through the `proof_store` and creates a simplified
    /// `ProofOfDoubleSpendSummary` for each `ProofStoreEntry`.
    pub fn list_conflicts(&self) -> Vec<ProofOfDoubleSpendSummary> {
        self.proof_store
            .proofs
            .values()
            .map(|entry| {
                let proof = &entry.proof;
                ProofOfDoubleSpendSummary {
                    proof_id: proof.proof_id.to_string(),
                    offender_id: proof.offender_id.clone(),
                    fork_point_prev_hash: proof.fork_point_prev_hash.clone(),
                    report_timestamp: proof.report_timestamp.clone(),
                    local_override: entry.local_override,
                    endorsement_count: proof.resolutions.as_ref().map_or(0, Vec::len),
                    local_note: entry.local_note.clone(),
                    conflict_role: entry.conflict_role,
                    affected_voucher_name: proof.affected_voucher_name.clone(),
                    display_affected_voucher_name: proof
                        .affected_voucher_name
                        .as_ref()
                        .map(|n| format_bff_name(n, proof.non_redeemable_test_voucher)),
                    voucher_standard_uuid: proof.voucher_standard_uuid.clone(),
                    is_test_voucher: proof.non_redeemable_test_voucher,
                }
            })
            .collect()
    }

    /// Retrieves a complete `ProofOfDoubleSpend` by its ID.
    ///
    /// # Arguments
    /// * `proof_id` - The deterministic ID of the proof to search for.
    pub fn get_proof_of_double_spend(
        &self,
        proof_id: &str,
    ) -> Result<ProofOfDoubleSpend, VoucherCoreError> {
        self.proof_store
            .proofs
            .get(proof_id)
            .map(|entry| entry.proof.clone())
            .ok_or_else(|| {
                crate::Error::Wallet(crate::error::WalletError::ProofNotFound {
                    proof_id: proof_id.to_string(),
                })
            })
    }

    /// Finds the associated double-spend conflict proof ID for a voucher using cascading match strategies.
    ///
    /// [INTENTIONAL DESIGN REQUIREMENT / READ-ONLY UI HELPER]
    /// 1. This function is strictly read-only (`&self`) and serves as a UI lookup helper to find
    ///    relevant conflict details when a user inspects a voucher in the GUI.
    /// 2. It DOES NOT mutate state and NEVER moves vouchers into quarantine. Quarantine
    ///    (`VoucherStatus::Quarantined`) is enforced strictly in `ingress.rs` / `transactions.rs`
    ///    requiring full cryptographic double-spend proofs with matching DS-tags and signatures.
    pub fn get_proof_id_for_voucher(&self, local_id: &str) -> Option<String> {
        // Direct lookup of the voucher instance
        let instance = self.voucher_store.vouchers.get(local_id)?;
        let voucher_txs = &instance.voucher.transactions;

        let mut entries: Vec<_> = self.proof_store.proofs.values().collect();
        entries.sort_by(|a, b| a.proof.proof_id.cmp(&b.proof.proof_id));

        // Match 1: Direct transaction ID match (Checks all transactions in the voucher)
        for entry in &entries {
            let proof = &entry.proof;
            if proof
                .conflicting_transactions
                .iter()
                .any(|tx| voucher_txs.iter().any(|vtx| vtx.t_id == tx.t_id))
            {
                log::info!("  ✅ Match 1 (t_id) found!");
                return Some(proof.proof_id.to_string());
            }
        }

        // Match 2: DS-Tag match (Very robust)
        for entry in &entries {
            let proof = &entry.proof;
            let proof_ds_tags: Vec<&str> = proof
                .conflicting_transactions
                .iter()
                .filter_map(|tx| tx.trap_data.as_ref().map(|td| td.ds_tag.as_str()))
                .collect();
            if voucher_txs.iter().any(|vtx| {
                vtx.trap_data
                    .as_ref()
                    .is_some_and(|td| proof_ds_tags.contains(&td.ds_tag.as_str()))
            }) {
                log::info!("  ✅ Match 2 (ds_tag) found!");
                return Some(proof.proof_id.to_string());
            }
        }

        // Match 3: Deep Fork Point match (Scans entire chain)
        for entry in &entries {
            let proof = &entry.proof;
            if voucher_txs.iter().any(|vtx| {
                vtx.prev_hash == proof.fork_point_prev_hash
                    || vtx.t_id == proof.fork_point_prev_hash
            }) {
                log::info!("  ✅ Match 3 (fork_point) found!");
                return Some(proof.proof_id.to_string());
            }
        }

        // Match 4: Recipient match (Targeted at the victim; exclude anonymous/empty Stealth placeholders)
        let voucher_last_recipient = voucher_txs
            .last()
            .map(|tx| tx.recipient_id.as_str())
            .filter(|r| !r.is_empty() && *r != crate::models::voucher::ANONYMOUS_ID);
        if let Some(recipient) = voucher_last_recipient {
            for entry in &entries {
                let proof = &entry.proof;
                if proof
                    .conflicting_transactions
                    .iter()
                    .any(|tx| tx.recipient_id == recipient)
                {
                    log::info!("  ✅ Match 4 (recipient_id) found!");
                    return Some(proof.proof_id.to_string());
                }
            }
        }

        log::warn!(
            "=== No proof found for quarantined voucher {} after checking {} conflicts ===",
            local_id,
            self.proof_store.proofs.len()
        );
        None
    }

    /// Creates a signed resolution endorsement (`ResolutionEndorsement`) for a conflict.
    ///
    /// This method does not mutate the wallet state, but only creates the
    /// signed object which can then be transmitted to other parties.
    ///
    /// # Arguments
    /// * `identity` - The identity of the wallet owner confirming the resolution.
    /// * `proof_id` - The ID of the conflict being resolved.
    /// * `notes` - An optional human-readable note (max 512 UTF-8 bytes).
    pub fn create_resolution_endorsement(
        &self,
        identity: &UserIdentity,
        proof_id: &str,
        notes: Option<String>,
    ) -> Result<ResolutionEndorsement, VoucherCoreError> {
        let entry = self.proof_store.proofs.get(proof_id).ok_or_else(|| {
            crate::Error::Wallet(crate::error::WalletError::ProofNotFound {
                proof_id: proof_id.to_string(),
            })
        })?;
        let is_offender =
            crate::services::crypto::get_pubkey_from_user_id(&entry.proof.offender_id).ok()
                == Some(identity.public_key)
                || entry
                    .proof
                    .suspected_identity
                    .as_deref()
                    .and_then(|s| crate::services::crypto::get_pubkey_from_user_id(s).ok())
                    == Some(identity.public_key);
        if is_offender {
            return Err(VoucherCoreError::Validation(
                crate::error::ValidationError::SecurityViolation(
                    "Cannot add endorsement: offender cannot endorse their own conflict resolution"
                        .to_string(),
                ),
            ));
        }
        conflict_manager::create_and_sign_resolution_endorsement(proof_id, identity, notes)
    }

    /// Adds an (externally received) resolution endorsement to an existing conflict proof.
    ///
    /// Enforces integrity (`endorsement_id`, `notes <= 512` bytes, RFC3339 timestamp, Ed25519
    /// signature), proof linkage, non-self-forgiveness, 1 endorsement per `endorser_pk`
    /// (First-Seen-Immutable), and `MAX_RESOLUTION_ENDORSEMENTS` capacity.
    /// Note: Endorsements are advisory WoT evidence only and NEVER flip `KnownOffender`
    /// to `Resolved` without explicit `local_override`.
    pub fn add_resolution_endorsement(
        &mut self,
        endorsement: ResolutionEndorsement,
    ) -> Result<(), VoucherCoreError> {
        self.add_resolution_endorsement_with_priority(endorsement, |_| false)
            .map(|_| ())
    }

    /// Adds a verified resolution endorsement using `is_trusted` for Sybil-resistant
    /// priority eviction (`OwnIdentity > Trusted > Unknown`) when the proof already
    /// holds `MAX_RESOLUTION_ENDORSEMENTS` entries.
    ///
    /// Returns `Ok(true)` if inserted or replacing a lower-priority entry, `Ok(false)` if
    /// ignored because an endorsement from the same public key is already present, or `Err`
    /// if validation failed or capacity is full with equal/higher priority entries.
    pub fn add_resolution_endorsement_with_priority<F>(
        &mut self,
        endorsement: ResolutionEndorsement,
        is_trusted: F,
    ) -> Result<bool, VoucherCoreError>
    where
        F: Fn(&str) -> bool,
    {
        // Verify content hash, field bounds, and endorser signature before looking up state.
        let endorser_pk = conflict_manager::verify_resolution_endorsement_integrity(&endorsement)?;

        let own_pk = crate::services::crypto::get_pubkey_from_user_id(&self.profile.user_id).ok();
        let entry = self
            .proof_store
            .proofs
            .get_mut(&endorsement.proof_id)
            .ok_or_else(|| {
                crate::Error::Wallet(crate::error::WalletError::ProofNotFound {
                    proof_id: endorsement.proof_id.clone(),
                })
            })?;

        conflict_manager::verify_resolution_endorsement_authorization(
            &entry.proof,
            &endorsement,
            &endorser_pk,
        )?;

        let resolutions = entry.proof.resolutions.get_or_insert_with(Vec::new);
        match insert_verified_endorsement(
            resolutions,
            endorsement,
            endorser_pk,
            own_pk,
            &is_trusted,
        ) {
            EndorsementInsertOutcome::Added | EndorsementInsertOutcome::ReplacedLowerPriority => {
                Ok(true)
            }
            EndorsementInsertOutcome::DuplicateIgnored => Ok(false),
            EndorsementInsertOutcome::CapacityFullIgnored => Err(VoucherCoreError::Wallet(
                crate::error::WalletError::EndorsementError {
                    reason: "Resolution endorsement capacity reached for this proof".to_string(),
                },
            )),
        }
    }

    /// Sets the local override for a conflict.
    /// This allows the user to locally re-trust an offender despite an existing proof.
    pub fn set_conflict_local_override(
        &mut self,
        proof_id: &str,
        value: bool,
        note: Option<String>,
    ) -> Result<(), VoucherCoreError> {
        let entry = self.proof_store.proofs.get_mut(proof_id).ok_or_else(|| {
            crate::Error::Wallet(crate::error::WalletError::ProofNotFound {
                proof_id: proof_id.to_string(),
            })
        })?;
        entry.local_override = value;
        entry.local_note = note;
        Ok(())
    }
}
