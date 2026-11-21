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
                    is_resolved: proof.resolutions.as_ref().is_some_and(|v| !v.is_empty()),
                    local_override: entry.local_override,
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

        for entry in self.proof_store.proofs.values() {
            let proof = &entry.proof;

            // Match 1: Direct transaction ID match (Checks all transactions in the voucher)
            let has_tx_match = proof
                .conflicting_transactions
                .iter()
                .any(|tx| voucher_txs.iter().any(|vtx| vtx.t_id == tx.t_id));
            if has_tx_match {
                log::info!("  ✅ Match 1 (t_id) found!");
                return Some(proof.proof_id.to_string());
            }

            // Match 2: DS-Tag match (Very robust)
            let proof_ds_tags: Vec<&str> = proof
                .conflicting_transactions
                .iter()
                .filter_map(|tx| tx.trap_data.as_ref().map(|td| td.ds_tag.as_str()))
                .collect();
            let has_ds_tag_match = voucher_txs.iter().any(|vtx| {
                vtx.trap_data
                    .as_ref()
                    .map(|td| proof_ds_tags.contains(&td.ds_tag.as_str()))
                    .unwrap_or(false)
            });
            if has_ds_tag_match {
                log::info!("  ✅ Match 2 (ds_tag) found!");
                return Some(proof.proof_id.to_string());
            }

            // Match 3: Deep Fork Point match (Scans entire chain)
            let has_deep_fork_match = voucher_txs.iter().any(|vtx| {
                vtx.prev_hash == proof.fork_point_prev_hash
                    || vtx.t_id == proof.fork_point_prev_hash
            });
            if has_deep_fork_match {
                log::info!("  ✅ Match 3 (fork_point) found!");
                return Some(proof.proof_id.to_string());
            }

            // Match 4: Recipient match (Targeted at the victim; exclude anonymous/empty Stealth placeholders)
            let voucher_last_recipient = voucher_txs
                .last()
                .map(|tx| tx.recipient_id.as_str())
                .filter(|r| !r.is_empty() && *r != crate::models::voucher::ANONYMOUS_ID);
            let has_recipient_match = voucher_last_recipient.is_some_and(|r| {
                proof
                    .conflicting_transactions
                    .iter()
                    .any(|tx| tx.recipient_id == r)
            });
            if has_recipient_match {
                log::info!("  ✅ Match 4 (recipient_id) found!");
                return Some(proof.proof_id.to_string());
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
    /// * `identity` - The identity of the wallet owner (the victim) signing the resolution.
    /// * `proof_id` - The ID of the conflict being resolved.
    /// * `notes` - An optional human-readable note.
    pub fn create_resolution_endorsement(
        &self,
        identity: &UserIdentity,
        proof_id: &str,
        notes: Option<String>,
    ) -> Result<ResolutionEndorsement, VoucherCoreError> {
        // Ensure that the proof exists before creating an endorsement.
        if !self.proof_store.proofs.contains_key(proof_id) {
            return Err(crate::Error::Wallet(
                crate::error::WalletError::ProofNotFound {
                    proof_id: proof_id.to_string(),
                },
            ));
        }
        conflict_manager::create_and_sign_resolution_endorsement(proof_id, identity, notes)
    }

    /// Adds an (externally received) resolution endorsement to an existing conflict proof.
    ///
    /// # Security (HMSEC-SA06-12)
    /// The endorsement's `victim_signature` MUST verify over `endorsement_id`
    /// with the permanent identity key referenced by `victim_id` before the
    /// endorsement is accepted. Without this gate anyone holding a proof ID
    /// could attach a self-signed endorsement while CLAIMING a real victim
    /// identity, flipping `check_reputation` from `KnownOffender` to
    /// `Resolved` (network-wide reputation laundering through unverified
    /// signatures).
    ///
    /// # Security (HMSEC-SA04: endorsement replay / cross-proof attachment)
    /// The `endorsement_id` MUST equal the canonical content hash of the
    /// endorsement's own fields (`proof_id`, `victim_id`,
    /// `resolution_timestamp`, `notes`). Without this integrity gate a
    /// validly signed endorsement minted for one conflict could be replayed
    /// verbatim onto a DIFFERENT proof (cross-proof attachment), since the
    /// signature only binds `endorsement_id` itself and never re-derives it.
    pub fn add_resolution_endorsement(
        &mut self,
        endorsement: ResolutionEndorsement,
    ) -> Result<(), VoucherCoreError> {
        // Verify content hash and victim signature before mutating or looking up state.
        let victim_pk = conflict_manager::verify_resolution_endorsement_integrity(&endorsement)?;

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
            &victim_pk,
        )?;

        let resolutions = entry.proof.resolutions.get_or_insert_with(Vec::new);
        if !resolutions
            .iter()
            .any(|e| e.endorsement_id == endorsement.endorsement_id)
        {
            resolutions.push(endorsement);
        }
        Ok(())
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
