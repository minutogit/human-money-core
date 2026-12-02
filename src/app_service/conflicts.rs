//! # src/app_service/conflicts.rs
//!
//! Contains all `AppService` functions related to double-spend conflicts,
//! proof management, resolution endorsements, VIP-gossip and the L2 facade.
//! Consolidates the former `conflict_handler.rs` and `l2_facade.rs`.

use super::{AccessMode, AppService, AppState, TransactionOutcome};
use crate::Error;
use crate::app_service::orchestrator::{ReloadPolicy, TransactionOrchestrator};
use crate::models::conflict::{ProofOfDoubleSpend, ResolutionEndorsement};
use crate::models::layer2_api::{
    AnchorManifest, CheckoutReleaseVerdict, L2ProcessingOutcome, LockPubKey, LockReceipt,
    ObservedSlotState, VoucherReconciliationResult,
};
use crate::services::l2_gateway;
use crate::wallet::{CleanupReport, ProofImportOutcome, ProofOfDoubleSpendSummary};
use std::collections::HashMap;

impl AppService {
    // --- Conflict Management (from conflict_handler) ---

    /// Returns a list of summaries of all known double-spend conflicts.
    ///
    /// # Errors
    /// Fails if the wallet is locked (`Locked`).
    pub fn list_conflicts(&self) -> Result<Vec<ProofOfDoubleSpendSummary>, Error> {
        self.with_unlocked_ref(|wallet, _, _| Ok(wallet.list_conflicts()))
    }

    /// Retrieves a complete `ProofOfDoubleSpend` by its ID.
    ///
    /// Ideal for displaying the details of a conflict or exporting it for
    /// manual exchange.
    ///
    /// # Errors
    /// Fails if the wallet is locked or no proof with this ID exists.
    pub fn get_proof_of_double_spend(&self, proof_id: &str) -> Result<ProofOfDoubleSpend, Error> {
        self.with_unlocked_ref(|wallet, _, _| wallet.get_proof_of_double_spend(proof_id))
    }

    /// Checks the reputation / trust status of a user identity based on the local proof store.
    ///
    /// # Errors
    /// Fails if the wallet is locked (`Locked`).
    pub fn check_reputation(
        &self,
        offender_id: &str,
    ) -> Result<crate::models::conflict::TrustStatus, Error> {
        self.with_unlocked_ref(|wallet, _, _| Ok(wallet.check_reputation(offender_id)))
    }

    /// Creates a signed resolution endorsement (`ResolutionEndorsement`) for a conflict.
    ///
    /// This operation does not change the wallet state. It generates a
    /// signed object that can be sent to other parties to signal that
    /// the conflict has been resolved from the perspective of the wallet owner.
    ///
    /// # Errors
    /// Fails if the wallet is locked, the session lacks `AccessMode::Full`, or the referenced
    /// proof does not exist.
    pub fn create_resolution_endorsement(
        &self,
        proof_id: &str,
        notes: Option<String>,
        password: Option<&str>,
    ) -> Result<ResolutionEndorsement, Error> {
        self.require_access_mode(AccessMode::Full, password)?;
        self.with_unlocked_ref(|wallet, identity, _| {
            wallet.create_resolution_endorsement(identity, proof_id, notes)
        })
    }

    /// Creates a signed resolution endorsement, attaches it locally to the proof, and
    /// optionally sets `local_override = true` in a single atomic transaction.
    ///
    /// # Errors
    /// Fails if the wallet is locked, lacks `AccessMode::Full`, the proof is missing,
    /// the wallet owner is the offender, or persistence fails.
    pub fn endorse_conflict_resolution(
        &mut self,
        proof_id: &str,
        notes: Option<String>,
        also_set_local_override: bool,
        password: Option<&str>,
    ) -> Result<ResolutionEndorsement, Error> {
        self.require_access_mode(AccessMode::Full, password)?;
        self.with_transactional_mut(password, |temp_wallet, identity, _, _| {
            let endorsement = match temp_wallet.create_resolution_endorsement(
                identity,
                proof_id,
                notes.clone(),
            ) {
                Ok(e) => e,
                Err(e) => return TransactionOutcome::Rollback(e),
            };
            if let Err(e) =
                temp_wallet.add_resolution_endorsement_with_priority(endorsement.clone(), |_| false)
            {
                return TransactionOutcome::Rollback(e);
            }
            if also_set_local_override
                && let Err(e) = temp_wallet.set_conflict_local_override(proof_id, true, notes)
            {
                return TransactionOutcome::Rollback(e);
            }
            TransactionOutcome::Commit(endorsement)
        })
    }

    /// Sets the local override for a specific conflict.
    ///
    /// # Errors
    /// Fails if the wallet is locked, the session lacks `AccessMode::Full`, or the proof does not
    /// exist.
    pub fn set_conflict_local_override(
        &mut self,
        proof_id: &str,
        value: bool,
        note: Option<String>,
        password: Option<&str>,
    ) -> Result<(), Error> {
        self.require_access_mode(AccessMode::Full, password)?;
        self.with_transactional_mut(password, |temp_wallet, _, _, _| {
            match temp_wallet.set_conflict_local_override(proof_id, value, note) {
                Ok(()) => TransactionOutcome::Commit(()),
                Err(e) => TransactionOutcome::Rollback(e),
            }
        })
    }

    /// Imports a proof directly as an object (or merges new endorsements into an existing proof).
    pub fn import_proof(
        &mut self,
        proof: ProofOfDoubleSpend,
        password: Option<&str>,
    ) -> Result<(), Error> {
        self.import_proof_with_trust_check(proof, |_| false, password)
            .map(|_| ())
    }

    /// Imports a proof (or merges new endorsements) using `is_trusted` for WoT-prioritized
    /// endorsement retention when capacity is reached.
    pub fn import_proof_with_trust_check<F>(
        &mut self,
        proof: ProofOfDoubleSpend,
        is_trusted: F,
        password: Option<&str>,
    ) -> Result<ProofImportOutcome, Error>
    where
        F: Fn(&str) -> bool,
    {
        self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        self.with_transactional_mut(password, |temp_wallet, _, _, _| {
            match temp_wallet.import_proof_with_priority(proof, &is_trusted) {
                Ok(outcome) => TransactionOutcome::Commit(outcome),
                Err(e) => TransactionOutcome::Rollback(e),
            }
        })
    }

    /// Imports a proof from a bs58-encoded JSON string (plain text export).
    pub fn import_proof_from_json(
        &mut self,
        json_bs58: &str,
        password: Option<&str>,
    ) -> Result<(), Error> {
        const MAX_PROOF_JSON_BS58_LEN: usize = 2 * 1024 * 1024;
        if json_bs58.len() > MAX_PROOF_JSON_BS58_LEN {
            return Err(Error::InvalidPayload(
                "Proof JSON payload exceeds maximum allowed size".into(),
            ));
        }
        self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        let json_bytes = bs58::decode(json_bs58)
            .into_vec()
            .map_err(|e| Error::Bs58Decode(e.to_string()))?;
        let proof: ProofOfDoubleSpend = serde_json::from_slice(&json_bytes).map_err(Error::from)?;

        self.import_proof(proof, password)
    }

    /// Imports a proof from a `SecureContainer` (secure exchange).
    pub fn import_proof_from_container(
        &mut self,
        container_bytes: &[u8],
        password: Option<&str>,
    ) -> Result<(), Error> {
        if container_bytes.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES {
            return Err(Error::InvalidPayload(
                "Proof container exceeds maximum allowed size".into(),
            ));
        }
        self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        let proof = {
            if let AppState::Unlocked { identity, .. } = &self.state {
                let container: crate::models::secure_container::SecureContainer =
                    serde_json::from_slice(container_bytes).map_err(Error::from)?;

                if container.c != crate::models::secure_container::PayloadType::ProofOfDoubleSpend {
                    return Err(Error::App(
                        crate::error::AppError::ContainerDoesNotContainDoubleSpendProof,
                    ));
                }

                // Verify container integrity (header signature and payload binding)
                container.verify_integrity()?;

                // Wallet identity is required to open the container
                let decrypted_payload = container.open(Some(identity), None)?;

                let parsed_proof: ProofOfDoubleSpend =
                    serde_json::from_slice(&decrypted_payload).map_err(Error::from)?;

                parsed_proof
            } else {
                return Err(Error::WalletLocked);
            }
        };

        self.import_proof(proof, password)
    }

    /// Performs storage cleanup for fingerprints and their metadata.
    ///
    /// This method implements the logic defined in the architecture specification:
    /// 1. Delete all expired fingerprints (past `deletable_at`).
    /// 2. If the storage limit (`MAX_FINGERPRINTS`) is still exceeded,
    ///    fingerprints with the oldest `deletable_at` retention deadline
    ///    are deleted until the limit is no longer exceeded.
    ///
    /// # Returns
    /// A `Result` with a `CleanupReport` containing details about the cleanup,
    /// or an error if the process fails.
    pub fn run_storage_cleanup(&mut self, password: Option<&str>) -> Result<CleanupReport, Error> {
        self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        self.with_transactional_mut(password, |wallet, _, _, _| {
            match wallet.run_storage_cleanup(None, super::DEFAULT_ARCHIVE_GRACE_PERIOD_YEARS) {
                Ok(report) => {
                    if report.expired_fingerprints_removed > 0
                        || report.limit_based_fingerprints_removed > 0
                        || report.archived_items_removed > 0
                    {
                        TransactionOutcome::Commit(report)
                    } else {
                        TransactionOutcome::Abort(report)
                    }
                }
                Err(e) => TransactionOutcome::Rollback(e),
            }
        })
    }

    /// Finds the associated double-spend conflict proof ID for a voucher using cascading match strategies.
    ///
    /// # Errors
    /// Returns an error if the wallet is locked.
    pub fn get_proof_id_for_voucher(&self, local_id: &str) -> Result<Option<String>, Error> {
        self.with_unlocked_ref(|wallet, _, _| Ok(wallet.get_proof_id_for_voucher(local_id)))
    }

    // --- Sync Lock Facade (CORE-020) ---

    /// Generates serialized `SyncLockBatchRequest` payloads (`Vec<(ServerEntry, SyncLockBatchRequest)>`)
    /// for all committee members of an anchored voucher.
    pub fn generate_l2_batch_requests(
        &self,
        local_instance_id: &str,
        recipient_nonce: &[u8; 32],
        pow_base_bits: u32,
        known_head_receipts: &HashMap<LockPubKey, LockReceipt>,
    ) -> Result<Vec<u8>, Error> {
        let (wallet, _identity) = match &self.state {
            AppState::Unlocked {
                wallet, identity, ..
            } => (wallet, identity),
            _ => return Err(Error::WalletLocked),
        };
        let instance = wallet
            .get_voucher_instance(local_instance_id)
            .ok_or_else(|| Error::VoucherNotFound(local_instance_id.to_string()))?;
        let anchor_id = instance.voucher.layer2_anchor.ok_or_else(|| {
            Error::Validation(crate::error::ValidationError::SecurityViolation(
                "offline voucher (N=0) has no Sync Lock committee".into(),
            ))
        })?;
        let anchor_hex = hex::encode(anchor_id);
        let manifest = wallet
            .profile
            .l2_anchor_manifests
            .get(&anchor_hex)
            .ok_or_else(|| {
                Error::Validation(crate::error::ValidationError::SecurityViolation(
                    "missing AnchorManifest for voucher".into(),
                ))
            })?;
        let tickets = wallet
            .profile
            .l2_genesis_tickets
            .get(&anchor_hex)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let root = instance
            .voucher
            .transactions
            .first()
            .ok_or_else(|| Error::App(crate::error::AppError::NoTransactionsFoundInVoucher))?;
        let qcs = wallet
            .profile
            .l2_quorum_certificates
            .get(&root.t_id)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let first_unconfirmed =
            l2_gateway::first_unconfirmed_hop_index(&instance.voucher, manifest, qcs)?;
        let batch_start = first_unconfirmed.min(instance.voucher.transactions.len().saturating_sub(1));
        let root_mig_sig = if batch_start == 0 {
            wallet
                .profile
                .l2_root_mig_sigs
                .get(&root.t_id)
                .map(|h| humoco_proto::types::decode_hex_fixed::<64>(h))
                .transpose()
                .map_err(|e| Error::Crypto(e.into()))?
        } else {
            None
        };
        let entries = l2_gateway::build_voucher_lock_batch(
            &instance.voucher,
            batch_start,
            &wallet.profile.l2_causal_outputs,
            root_mig_sig,
            pow_base_bits,
        )?;
        let reqs = l2_gateway::build_committee_batch_requests(
            &anchor_id,
            manifest,
            tickets,
            &entries,
            recipient_nonce,
            known_head_receipts,
        )?;
        serde_json::to_vec(&reqs).map_err(Error::from)
    }

    /// Generates chunked (`<= 64`-entry) serialized `Vec<Vec<(ServerEntry, SyncLockBatchRequest)>>`
    /// waves covering all unconfirmed hops for arbitrarily deep chains.
    pub fn generate_l2_batch_request_chunks(
        &self,
        local_instance_id: &str,
        recipient_nonce: &[u8; 32],
        pow_base_bits: u32,
        known_head_receipts: &HashMap<LockPubKey, LockReceipt>,
    ) -> Result<
        Vec<Vec<(humoco_proto::ServerEntry, crate::models::layer2_api::SyncLockBatchRequest)>>,
        Error,
    > {
        let (wallet, _identity) = match &self.state {
            AppState::Unlocked {
                wallet, identity, ..
            } => (wallet, identity),
            _ => return Err(Error::WalletLocked),
        };
        let instance = wallet
            .get_voucher_instance(local_instance_id)
            .ok_or_else(|| Error::VoucherNotFound(local_instance_id.to_string()))?;
        let anchor_id = instance.voucher.layer2_anchor.ok_or_else(|| {
            Error::Validation(crate::error::ValidationError::SecurityViolation(
                "offline voucher (N=0) has no Sync Lock committee".into(),
            ))
        })?;
        let anchor_hex = hex::encode(anchor_id);
        let manifest = wallet
            .profile
            .l2_anchor_manifests
            .get(&anchor_hex)
            .ok_or_else(|| {
                Error::Validation(crate::error::ValidationError::SecurityViolation(
                    "missing AnchorManifest for voucher".into(),
                ))
            })?;
        let tickets = wallet
            .profile
            .l2_genesis_tickets
            .get(&anchor_hex)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let root = instance
            .voucher
            .transactions
            .first()
            .ok_or_else(|| Error::App(crate::error::AppError::NoTransactionsFoundInVoucher))?;
        let qcs = wallet
            .profile
            .l2_quorum_certificates
            .get(&root.t_id)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);
        let first_unconfirmed =
            l2_gateway::first_unconfirmed_hop_index(&instance.voucher, manifest, qcs)?;
        let batch_start = first_unconfirmed.min(instance.voucher.transactions.len().saturating_sub(1));
        let root_mig_sig = if batch_start == 0 {
            wallet
                .profile
                .l2_root_mig_sigs
                .get(&root.t_id)
                .map(|h| humoco_proto::types::decode_hex_fixed::<64>(h))
                .transpose()
                .map_err(|e| Error::Crypto(e.into()))?
        } else {
            None
        };
        let entries = l2_gateway::build_voucher_lock_batch(
            &instance.voucher,
            batch_start,
            &wallet.profile.l2_causal_outputs,
            root_mig_sig,
            pow_base_bits,
        )?;
        l2_gateway::build_chunked_committee_batch_requests(
            &anchor_id,
            manifest,
            tickets,
            &entries,
            recipient_nonce,
            known_head_receipts,
        )
    }

    /// Computes relative static read URLs (`<read_url>/<YYYY-QN>/<bucket>/<file_S>.lock`)
    /// for the next outgoing spend slot of an anchored voucher.
    pub fn generate_l2_read_urls(&self, local_instance_id: &str) -> Result<Vec<String>, Error> {
        let (wallet, identity) = match &self.state {
            AppState::Unlocked {
                wallet, identity, ..
            } => (wallet, identity),
            _ => return Err(Error::WalletLocked),
        };
        let target = wallet.build_voucher_read_targets(identity, local_instance_id, None)?;
        Ok(target
            .server_paths
            .into_iter()
            .map(|(srv, rel)| format!("{}/{}", srv.read_url.trim_end_matches('/'), rel))
            .collect())
    }

    /// Reconciles an individual voucher's status against an observed Sync Lock slot state
    /// read from its outgoing spend slot.
    pub fn reconcile_voucher_state(
        &mut self,
        local_instance_id: &str,
        observed_slot: ObservedSlotState<'_>,
        anchor_manifest: Option<&AnchorManifest>,
        pow_base_bits: u32,
        password: Option<&str>,
    ) -> Result<VoucherReconciliationResult, Error> {
        self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        let local_id = local_instance_id.to_string();
        TransactionOrchestrator::execute_with_policy(
            self,
            password,
            ReloadPolicy::ReconcileReload,
            move |temp_wallet, identity, _storage, _auth| match temp_wallet.reconcile_voucher_state(
                identity,
                &local_id,
                observed_slot,
                anchor_manifest,
                pow_base_bits,
            ) {
                Ok(result) => TransactionOutcome::Commit(result),
                Err(e) => TransactionOutcome::Rollback(e),
            },
        )
    }

    /// Reconciles a historical hop against an observed Sync Lock slot state.
    pub fn reconcile_voucher_hop_entry(
        &mut self,
        local_instance_id: &str,
        hop_index: usize,
        observed_slot: ObservedSlotState<'_>,
        anchor_manifest: Option<&AnchorManifest>,
        pow_base_bits: u32,
        password: Option<&str>,
    ) -> Result<VoucherReconciliationResult, Error> {
        self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        let local_id = local_instance_id.to_string();
        TransactionOrchestrator::execute_with_policy(
            self,
            password,
            ReloadPolicy::ReconcileReload,
            move |temp_wallet, identity, _storage, _auth| match temp_wallet
                .reconcile_voucher_hop_entry(
                    identity,
                    &local_id,
                    hop_index,
                    observed_slot,
                    anchor_manifest,
                    pow_base_bits,
                ) {
                Ok(result) => TransactionOutcome::Commit(result),
                Err(e) => TransactionOutcome::Rollback(e),
            },
        )
    }

    /// Evaluates goods release for a verified Sync Lock outcome under the Z01 fail-closed contract.
    pub fn evaluate_checkout_release(
        &self,
        outcome: L2ProcessingOutcome,
        explicit_merchant_approval: bool,
    ) -> CheckoutReleaseVerdict {
        CheckoutReleaseVerdict::new(outcome, explicit_merchant_approval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::layer2_api::DurablePurchaseBinding;

    #[test]
    fn z01_confirmed_observation_requires_durable_binding_for_auto_release() {
        let obs = CheckoutReleaseVerdict::new(
            L2ProcessingOutcome::Confirmed {
                quorum_certificates: Vec::new(),
            },
            true,
        );
        assert!(!obs.can_release_goods_automatically);
        assert!(obs.requires_merchant_approval);
        assert!(!obs.is_goods_release_authorized);

        let bound = obs.with_durable_purchase_binding(DurablePurchaseBinding::backend_verified());
        assert!(bound.can_release_goods_automatically);
        assert!(bound.is_goods_release_authorized);
        assert!(!bound.requires_merchant_approval);
    }

    #[test]
    fn yellow_and_offline_require_explicit_merchant_approval() {
        let yellow_no = CheckoutReleaseVerdict::new(
            L2ProcessingOutcome::Yellow {
                reason: "quorum incomplete".into(),
            },
            false,
        );
        assert!(!yellow_no.is_goods_release_authorized);
        assert!(yellow_no.requires_merchant_approval);

        let yellow_yes = CheckoutReleaseVerdict::new(
            L2ProcessingOutcome::Yellow {
                reason: "quorum incomplete".into(),
            },
            true,
        );
        assert!(yellow_yes.is_goods_release_authorized);
        assert!(!yellow_yes.can_release_goods_automatically);

        let offline_yes = CheckoutReleaseVerdict::new(L2ProcessingOutcome::OfflineOnly, true);
        assert!(!offline_yes.can_release_goods_automatically);
        assert!(offline_yes.requires_merchant_approval);
        assert!(offline_yes.is_goods_release_authorized);
        assert_eq!(
            offline_yes.merchant_warning.as_deref(),
            Some(
                "Offline-only voucher (N = 0). Goods release requires explicit personal trust approval."
            )
        );

        let confirmed = CheckoutReleaseVerdict::new(
            L2ProcessingOutcome::Confirmed {
                quorum_certificates: vec![],
            },
            true,
        );
        assert!(!confirmed.can_release_goods_automatically);
        assert!(confirmed.requires_merchant_approval);
        assert!(!confirmed.is_goods_release_authorized);
        assert!(
            confirmed
                .merchant_warning
                .as_deref()
                .is_some_and(|w| w.contains("durable purchase binding"))
        );

        let bound_confirmed = confirmed.with_durable_purchase_binding(
            crate::models::layer2_api::DurablePurchaseBinding::backend_verified(),
        );
        assert!(bound_confirmed.can_release_goods_automatically);
        assert!(!bound_confirmed.requires_merchant_approval);
        assert!(bound_confirmed.is_goods_release_authorized);
        assert_eq!(bound_confirmed.merchant_warning, None);

        let bound_offline = CheckoutReleaseVerdict::new(L2ProcessingOutcome::OfflineOnly, false)
            .with_durable_purchase_binding(
                crate::models::layer2_api::DurablePurchaseBinding::backend_verified(),
            );
        assert!(!bound_offline.can_release_goods_automatically);
        assert!(bound_offline.requires_merchant_approval);
        assert!(!bound_offline.is_goods_release_authorized);

        let bound_quarantined = CheckoutReleaseVerdict::new(
            L2ProcessingOutcome::Quarantined {
                reason: "double-spend".to_string(),
            },
            true,
        )
        .with_durable_purchase_binding(
            crate::models::layer2_api::DurablePurchaseBinding::backend_verified(),
        );
        assert!(!bound_quarantined.can_release_goods_automatically);
        assert!(!bound_quarantined.requires_merchant_approval);
        assert!(!bound_quarantined.is_goods_release_authorized);
    }

    #[test]
    fn quarantined_never_authorizes_release_even_with_merchant_approval() {
        let quarantined = CheckoutReleaseVerdict::new(
            L2ProcessingOutcome::Quarantined {
                reason: "ConflictSeen".into(),
            },
            true,
        )
        .with_durable_purchase_binding(DurablePurchaseBinding::backend_verified());
        assert!(!quarantined.can_release_goods_automatically);
        assert!(!quarantined.is_goods_release_authorized);
        assert!(!quarantined.requires_merchant_approval);
    }
}
