//! # src/app_service/storage_ops.rs
//!
//! Contains the `AppService` operations for storage-related concerns:
//! seals, storage integrity, standard-container import/export/delete,
//! and generic encrypted data storage.
//! Consolidates the former `seal_handler.rs`, `standard_container_handler.rs`
//! and `data_encryption.rs`.

use super::{AppService, AppState, TransactionOutcome};
use crate::Error;
use crate::app_service::orchestrator::TransactionOrchestrator;
use crate::models::seal::{LocalSealRecord, SealSyncState, SyncStatus, WalletSeal};
use crate::models::secure_container::{ContainerConfig, PayloadType, SecureContainer};
use crate::models::storage_integrity::StorageIntegrityRecord;
use crate::models::voucher_standard_definition::VoucherStandardDefinition;
use crate::storage::{AccessMode, AuthMethod, FileStorage, WalletLockGuard};
use std::fs;
use std::path::Path;

impl AppService {
    // --- Seal & Integrity (from seal_handler) ---

    /// Checks the integrity of all storage items against the Storage Integrity Record.
    ///
    /// # Arguments
    /// * `password` - Optional, for authentication.
    pub fn check_integrity(
        &mut self,
        password: Option<&str>,
    ) -> Result<crate::models::storage_integrity::IntegrityReport, Error> {
        match &self.state {
            AppState::Unlocked {
                storage,
                identity,
                session_cache,
                base_access_mode,
                ..
            } => {
                let auth = Self::resolve_auth_method_for_state(
                    password,
                    session_cache,
                    *base_access_mode,
                    storage,
                )?;

                let integrity_record = storage.load_integrity()?;
                let seal_record = storage.load_seal(&auth)?;

                match (integrity_record, seal_record) {
                    (Some(ir), Some(s)) => {
                        let actual_hashes = storage.get_all_item_hashes()?;
                        ir.verify(&s.seal, actual_hashes, &identity.user_id)
                    }
                    (None, Some(_)) => Ok(
                        crate::models::storage_integrity::IntegrityReport::MissingIntegrityRecord,
                    ),
                    (Some(_), None) => Ok(crate::models::storage_integrity::IntegrityReport::Valid), // Should not happen
                    (None, None) => Ok(crate::models::storage_integrity::IntegrityReport::Valid), // Migration
                }
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Repairs the Storage Integrity Record by accepting the current state of the files as "correct".
    ///
    /// This method should only be called if the user has explicitly confirmed the integrity
    /// warning (e.g., "OK, I accept these changes").
    /// Creates a new, signed Integrity Record for all currently existing records.
    ///
    /// # Arguments
    /// * `password` - Optional, for authentication.
    pub fn repair_integrity(&mut self, password: Option<&str>) -> Result<(), Error> {
        self.require_access_mode(AccessMode::Full, password)?;
        match &mut self.state {
            AppState::Unlocked {
                storage,
                wallet: _,
                identity,
                session_cache,
                base_access_mode,
                ..
            } => {
                let auth = Self::resolve_auth_method_for_state(
                    password,
                    session_cache,
                    *base_access_mode,
                    storage,
                )?;

                // 1. Load current seal (base point for the integrity record)
                let record = storage.load_seal(&auth)?.ok_or_else(|| {
                    Error::App(crate::error::AppError::MissingSealForIntegrityRepair)
                })?;

                // 2. Read current hashes from disk
                let hashes = storage.get_all_item_hashes()?;

                // 3. Create a new integrity record
                let integrity_record =
                    StorageIntegrityRecord::create_record(identity, &record.seal, hashes)?;

                // 4. Save
                storage.save_integrity(&integrity_record)?;

                Ok(())
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    // --- B) Local Sync Tracking (Upload Workflow for Client Apps) ---

    /// Returns the current sync status of the local seal.
    #[allow(unused_variables)]
    pub fn get_seal_sync_status(&self) -> Result<SyncStatus, Error> {
        match &self.state {
            AppState::Unlocked {
                storage,
                identity,
                session_cache,
                ..
            } => {
                let auth = self.get_read_auth(session_cache)?;
                let record = storage.load_seal(&auth)?;

                match record {
                    Some(r) => Ok(r.sync_status),
                    None => Err(Error::App(crate::error::AppError::MissingSealForRecovery)),
                }
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Returns the raw `WalletSeal` (without metadata!) as a JSON byte array for upload.
    #[allow(unused_variables)]
    pub fn get_seal_for_upload(&self) -> Result<Option<Vec<u8>>, Error> {
        match &self.state {
            AppState::Unlocked {
                storage,
                identity,
                session_cache,
                ..
            } => {
                let auth = self.get_read_auth(session_cache)?;
                let record = storage.load_seal(&auth)?;

                match record {
                    Some(r) => match r.sync_status {
                        SyncStatus::PendingUpload => {
                            let seal_bytes = serde_json::to_vec(&r.seal)?;
                            Ok(Some(seal_bytes))
                        }
                        SyncStatus::Synced => Ok(None),
                    },
                    None => Ok(None),
                }
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Returns the current local `WalletSeal` regardless of upload status.
    pub fn get_current_seal(&self) -> Result<Option<WalletSeal>, Error> {
        match &self.state {
            AppState::Unlocked {
                storage,
                identity,
                session_cache,
                ..
            } => {
                let auth = match self.get_read_auth(session_cache) {
                    Ok(a) => a,
                    Err(Error::SessionNotActive(_)) => AuthMethod::RecoveryIdentity(identity),
                    Err(e) => return Err(e),
                };
                Ok(storage.load_seal(&auth)?.map(|r| r.seal))
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Acknowledges the successful upload of a seal to the server.
    ///
    /// Standardized via [`TransactionOrchestrator`]:
    /// only `storage.save_seal` is performed without a wallet generation bump,
    /// under the same fork-lock, file-lock and seal-gate discipline as all
    /// other mutating commands.
    pub fn acknowledge_seal_sync(
        &mut self,
        uploaded_seal_hash: &str,
        password: Option<&str>,
    ) -> Result<(), Error> {
        let uploaded = uploaded_seal_hash.to_string();
        TransactionOrchestrator::execute_seal_only(
            self,
            password,
            |storage, auth, _wallet, _identity| {
                let record_opt = storage.load_seal(auth)?;
                match record_opt {
                    Some(mut record) => {
                        let current_hash = record.seal.compute_hash()?;
                        if current_hash != uploaded {
                            return Err(Error::SealSyncRaceCondition);
                        }
                        record.sync_status = SyncStatus::Synced;
                        storage.save_seal(auth, &record)?;
                        Ok(())
                    }
                    None => Err(Error::RequiresSealRecovery),
                }
            },
        )
    }

    // --- C) Remote Sync Check & Hard Lock ---

    /// Compares a seal downloaded from the server with the local seal.
    pub fn compare_remote_seal(
        &mut self,
        remote_seal_bytes: &[u8],
        password: Option<&str>,
    ) -> Result<SealSyncState, Error> {
        let remote_seal: WalletSeal = serde_json::from_slice(remote_seal_bytes)?;
        self.compare_remote_seal_inner(&remote_seal, None, password)
    }

    /// Compares a verified remote seal and its bounded history chain against the local seal.
    pub fn compare_remote_seal_with_history(
        &mut self,
        remote_seal: &WalletSeal,
        remote_history: &[String],
        password: Option<&str>,
    ) -> Result<SealSyncState, Error> {
        self.compare_remote_seal_inner(remote_seal, Some(remote_history), password)
    }

    fn compare_remote_seal_inner(
        &mut self,
        remote_seal: &WalletSeal,
        remote_history: Option<&[String]>,
        password: Option<&str>,
    ) -> Result<SealSyncState, Error> {
        let remote_seal = remote_seal.clone();
        let remote_history_owned = remote_history.map(|h| h.to_vec());
        TransactionOrchestrator::execute_seal_only(
            self,
            password,
            |storage, auth, wallet, identity| {
                match remote_seal.verify_integrity(
                    &identity.user_id,
                    &identity.user_id,
                    &wallet.local_instance_id,
                ) {
                    Ok(crate::models::seal::SealValidationResult::Valid) => {}
                    Ok(crate::models::seal::SealValidationResult::DeviceMismatch { .. }) => {
                        // Remote seal from other device is OK for comparison (indicator for fork check)
                    }
                    Ok(other) => {
                        return Err(Error::App(
                            crate::error::AppError::RemoteSealIntegrityFailed {
                                details: format!("{:?}", other),
                            },
                        ));
                    }
                    Err(e) => return Err(e),
                }

                let record = match storage.load_seal(auth)? {
                    Some(r) => r,
                    None => return Err(Error::App(crate::error::AppError::MissingLocalSeal)),
                };

                let sync_state = match remote_history_owned.as_deref() {
                    Some(hist) => WalletSeal::compare_seals_with_history(
                        &record.seal,
                        &record.recent_seal_hashes,
                        &remote_seal,
                        hist,
                    ),
                    None => record.seal.compare_with(&remote_seal),
                };

                if sync_state == SealSyncState::ForkDetected {
                    let mut locked_record = record;
                    locked_record.lock_reason =
                        Some(crate::models::seal::SealLockReason::ForkDetected);
                    storage.save_seal(auth, &locked_record)?;
                }

                Ok(sync_state)
            },
        )
    }

    /// Persists an explicit lock reason into the local seal record on disk.
    pub fn persist_seal_lock_reason(
        &mut self,
        reason: crate::models::seal::SealLockReason,
        password: Option<&str>,
    ) -> Result<bool, Error> {
        TransactionOrchestrator::execute_seal_only(
            self,
            password,
            |storage, auth, _wallet, _identity| {
                if let Some(mut record) = storage.load_seal(auth)? {
                    record.lock_reason = Some(reason);
                    storage.save_seal(auth, &record)?;
                    return Ok(true);
                }
                Ok(false)
            },
        )
    }

    /// Reads the active seal lock reason from storage, if any.
    pub fn get_seal_lock_reason(
        &self,
        password: Option<&str>,
    ) -> Result<Option<crate::models::seal::SealLockReason>, Error> {
        match &self.state {
            AppState::Unlocked {
                storage,
                session_cache,
                identity,
                base_access_mode,
                ..
            } => {
                let auth = match Self::resolve_auth_method_for_state(
                    password,
                    session_cache,
                    *base_access_mode,
                    storage,
                ) {
                    Ok(a) => a,
                    Err(_) => crate::storage::AuthMethod::RecoveryIdentity(identity),
                };
                let r = storage.load_seal(&auth)?;
                Ok(r.and_then(|rec| rec.lock_reason))
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Explicitly archives a voucher and marks the state for debounced anchor update.
    pub fn archive_voucher(
        &mut self,
        local_instance_id: &str,
        password: Option<&str>,
    ) -> Result<(), Error> {
        self.require_access_mode(AccessMode::DailyPay, password)?;
        let local_id = local_instance_id.to_string();
        self.with_transactional_mut(password, |temp_wallet, _, _, _| {
            temp_wallet
                .update_voucher_status(&local_id, crate::wallet::instance::VoucherStatus::Archived);
            TransactionOutcome::Commit(())
        })
    }

    /// Explicitly triggers a transaction rollback for testing failure paths and state merge.
    #[doc(hidden)]
    pub fn rollback_transaction_for_test(&mut self, password: Option<&str>) -> Result<(), Error> {
        self.with_transactional_mut(password, |_temp_wallet, _, _, _| {
            TransactionOutcome::Rollback(Error::App(crate::error::AppError::ReloadFailed {
                reason: "Simulated test rollback".to_string(),
            }))
        })
    }

    /// Reconciles local wallet state after an L2 rollback is detected.
    ///
    /// Scans vouchers, quarantines/archives already-spent vouchers on L2, retains unspent
    /// vouchers, advances local nonce to match L2 reality, and consolidates the state hash.
    pub fn reconcile_rollback(
        &mut self,
    ) -> Result<crate::models::seal::RollbackReconciliationReport, Error> {
        self.reconcile_rollback_with_diagnostics(&[], None, None)
    }

    /// Reconciles local wallet state with explicit diagnostics / spent voucher list and remote nonce.
    pub fn reconcile_rollback_with_diagnostics(
        &mut self,
        spent_voucher_ids: &[String],
        remote_nonce: Option<u64>,
        password: Option<&str>,
    ) -> Result<crate::models::seal::RollbackReconciliationReport, Error> {
        self.require_access_mode(AccessMode::Full, password)?;
        let spent_ids = spent_voucher_ids.to_vec();
        TransactionOrchestrator::execute_reconciliation(
            self,
            password,
            move |temp_wallet, identity, storage, auth| {
                let mut archived = Vec::new();
                let mut retained = Vec::new();
                let mut quarantined = Vec::new();

                for (id, instance) in &mut temp_wallet.voucher_store.vouchers {
                    if matches!(
                        instance.status,
                        crate::wallet::instance::VoucherStatus::Quarantined { .. }
                    ) {
                        quarantined.push(id.clone());
                    } else if spent_ids.contains(id)
                        || spent_ids.contains(&instance.voucher.voucher_id)
                    {
                        instance.status = crate::wallet::instance::VoucherStatus::Archived;
                        archived.push(id.clone());
                    } else if matches!(
                        instance.status,
                        crate::wallet::instance::VoucherStatus::Active
                    ) {
                        retained.push(id.clone());
                    }
                }

                // Load existing seal to advance nonce and chain
                let record_opt = storage.load_seal(auth)?;
                let (epoch, next_nonce, prev_hash) = match &record_opt {
                    Some(r) => {
                        let ep = r.seal.payload.epoch as u64;
                        let target_nonce = match remote_nonce {
                            Some(n) => n,
                            None => r.seal.payload.tx_nonce.checked_add(1).ok_or_else(|| {
                                Error::Storage(crate::StorageError::IntegrityViolation(
                                    "WalletSeal tx_nonce overflow during reconciliation".to_string(),
                                ))
                            })?,
                        };
                        let h = r.seal.compute_hash()?;
                        (ep, target_nonce, h)
                    }
                    None => (0, remote_nonce.unwrap_or(0), "".to_string()),
                };

                let merkle_root = crate::models::seal::calculate_voucher_merkle_root(
                    &temp_wallet.voucher_store.vouchers,
                );
                let of_hash = crate::storage::seal_service::SealService::calculate_state_hash(
                    &temp_wallet.own_fingerprints,
                )?;
                let consolidated_hash =
                    crate::storage::seal_service::SealService::calculate_comprehensive_state_hash(
                        epoch,
                        next_nonce,
                        &merkle_root,
                        &of_hash,
                    );

                // Create updated seal matching L2 reality
                let (updated_seal, mut recent_seal_hashes) = match record_opt {
                    Some(record) => {
                        let mut s = record.seal.clone();
                        s.payload.tx_nonce = next_nonce;
                        s.payload.state_hash = consolidated_hash.clone();
                        s.payload.timestamp = crate::services::utils::get_current_timestamp();
                        s.payload.prev_seal_hash = prev_hash;
                        // Re-sign with updated payload
                        let canonical = crate::services::utils::to_canonical_json(&s.payload)?;
                        let hash = crate::services::crypto::get_hash(canonical.as_bytes());
                        let sig = crate::services::crypto::sign_ed25519(
                            &identity.signing_key,
                            hash.as_bytes(),
                        );
                        s.signature = bs58::encode(sig.to_bytes()).into_string();
                        (s, record.recent_seal_hashes)
                    }
                    None => {
                        let mut s = crate::models::seal::WalletSeal::create_initial(
                            &identity.user_id,
                            identity,
                            &consolidated_hash,
                            &temp_wallet.local_instance_id,
                        )?;
                        if s.payload.tx_nonce != next_nonce {
                            s.payload.tx_nonce = next_nonce;
                            let canonical = crate::services::utils::to_canonical_json(&s.payload)?;
                            let hash = crate::services::crypto::get_hash(canonical.as_bytes());
                            let sig = crate::services::crypto::sign_ed25519(
                                &identity.signing_key,
                                hash.as_bytes(),
                            );
                            s.signature = bs58::encode(sig.to_bytes()).into_string();
                        }
                        (s, Vec::new())
                    }
                };

                let mut new_record = crate::models::seal::LocalSealRecord {
                    seal: updated_seal.clone(),
                    sync_status: SyncStatus::Synced,
                    lock_reason: None,
                    recent_seal_hashes: Vec::new(),
                };
                new_record.recent_seal_hashes = std::mem::take(&mut recent_seal_hashes);
                new_record.push_seal_hash(updated_seal.compute_hash()?);
                storage.save_seal(auth, &new_record)?;

                let item_hashes = storage.get_all_item_hashes()?;
                let integrity_record =
                    StorageIntegrityRecord::create_record(identity, &updated_seal, item_hashes)?;
                storage.save_integrity(&integrity_record)?;

                let report = crate::models::seal::RollbackReconciliationReport {
                    quarantined_voucher_ids: quarantined,
                    archived_voucher_ids: archived.clone(),
                    retained_voucher_ids: retained,
                    new_tx_nonce: next_nonce,
                    consolidated_state_hash: consolidated_hash,
                    message: format!(
                        "Backup successfully reconciled with network: {} spent voucher(s) archived, remaining balance secured.",
                        archived.len()
                    ),
                };

                Ok(report)
            },
        )
    }

    // --- Internal helper methods (Seal) ---

    fn get_read_auth(
        &self,
        session_cache: &Option<super::SessionCache>,
    ) -> Result<AuthMethod<'_>, Error> {
        match session_cache {
            Some(cache) => {
                if cache.is_expired() {
                    Err(Error::SessionExpired(
                        "Session timed out. Please provide password.".to_string(),
                    ))
                } else if cache.is_secondary() {
                    Ok(AuthMethod::SecondarySessionKey(cache.session_key))
                } else {
                    Ok(AuthMethod::SessionKey(cache.session_key))
                }
            }
            None => Err(Error::SessionNotActive(
                "Password required. Please use 'unlock_session'.".to_string(),
            )),
        }
    }

    pub(super) fn verify_seal_on_login(
        storage: &FileStorage,
        password: &str,
        local_instance_id: &str,
    ) -> Result<(), Error> {
        let auth = AuthMethod::Password(password);
        Self::verify_seal_on_login_with_auth(storage, &auth, local_instance_id)
    }

    pub(super) fn verify_seal_on_login_with_auth(
        storage: &FileStorage,
        auth: &AuthMethod<'_>,
        local_instance_id: &str,
    ) -> Result<(), Error> {
        let seal_record = storage.load_seal(auth)?;

        if let Some(record) = &seal_record {
            // Check fork / handover / concurrent clone lock
            if record.is_locked() {
                if let Some(reason) = &record.lock_reason {
                    match reason {
                        crate::models::seal::SealLockReason::SupersededByHandover {
                            target_epoch,
                            ..
                        } => {
                            return Err(Error::WalletSupersededByHandover {
                                target_epoch: *target_epoch,
                                is_seed_recovery: false,
                            });
                        }
                        crate::models::seal::SealLockReason::ConcurrentCloneDetected { .. } => {
                            return Err(Error::WalletConcurrentCloneDetected);
                        }
                        crate::models::seal::SealLockReason::ForkDetected => {
                            return Err(Error::WalletLockedDueToFork);
                        }
                    }
                }
                return Err(Error::WalletLockedDueToFork);
            }

            // Check seal integrity and instance ID
            let validation = record.seal.verify_integrity(
                &record.seal.payload.user_id,
                &record.seal.payload.user_id,
                local_instance_id,
            )?;

            match validation {
                crate::models::seal::SealValidationResult::Valid => {}
                crate::models::seal::SealValidationResult::DeviceMismatch { expected, actual } => {
                    let err_msg = format!(
                        "Device Mismatch: This wallet is bound to device '{}', but you are on '{}'. \
                        To prevent double-spending and permanent reputation loss, a wallet profile (specific User Prefix) \
                        must only be active on ONE device at a time.\n\n\
                        - OPTION A (Move): Perform a 'Device Handover' to permanently move the wallet here. \
                        IMPORTANT: Once handed over, you MUST NOT use this profile on the old device anymore. Please delete the wallet folder on the old device to prevent accidental usage.\n\
                        - OPTION B (Concurrent): Create a NEW profile on this device \
                        with the same Seed Phrase but a DIFFERENT 'User Prefix', then transfer vouchers between them.",
                        expected, actual
                    );
                    return Err(Error::App(crate::error::AppError::DeviceMismatch {
                        message: err_msg,
                    }));
                }
                other => {
                    return Err(Error::App(crate::error::AppError::SealIntegrityFailed {
                        details: format!("{:?}", other),
                    }));
                }
            }

            // Load the RAW own_fingerprints store directly from storage
            let raw_own_fingerprints = storage.load_own_fingerprints(auth)?;

            let own_fp_hash = crate::storage::seal_service::SealService::calculate_state_hash(
                &raw_own_fingerprints,
            )?;

            let (_, voucher_store, _) = storage.load_wallet(auth)?;
            let merkle_root =
                crate::models::seal::calculate_voucher_merkle_root(&voucher_store.vouchers);
            let comp_hash =
                crate::storage::seal_service::SealService::calculate_comprehensive_state_hash(
                    record.seal.payload.epoch as u64,
                    record.seal.payload.tx_nonce,
                    &merkle_root,
                    &own_fp_hash,
                );

            if record.seal.payload.state_hash != comp_hash {
                return Err(Error::StateRollbackDetected);
            }
        }
        Ok(())
    }

    pub(super) fn initialize_seal_if_missing(
        storage: &mut FileStorage,
        wallet: &crate::wallet::Wallet,
        identity: &crate::models::profile::UserIdentity,
        password: &str,
    ) -> Result<(), Error> {
        let auth = AuthMethod::Password(password);
        Self::initialize_seal_if_missing_with_auth(storage, wallet, identity, &auth)
    }

    pub(super) fn initialize_seal_if_missing_with_auth(
        storage: &mut FileStorage,
        wallet: &crate::wallet::Wallet,
        identity: &crate::models::profile::UserIdentity,
        auth: &AuthMethod<'_>,
    ) -> Result<(), Error> {
        let seal_record = storage.load_seal(auth)?;

        if seal_record.is_none() {
            let merkle_root =
                crate::models::seal::calculate_voucher_merkle_root(&wallet.voucher_store.vouchers);
            let own_fp_hash = crate::storage::seal_service::SealService::calculate_state_hash(
                &wallet.own_fingerprints,
            )?;

            let genesis_hash =
                crate::storage::seal_service::SealService::calculate_comprehensive_state_hash(
                    0,
                    0,
                    &merkle_root,
                    &own_fp_hash,
                );
            // Completely new seal (Genesis)
            let new_seal = WalletSeal::create_initial(
                &identity.user_id,
                identity,
                &genesis_hash,
                &wallet.local_instance_id,
            )?;
            let new_seal_hash = new_seal.compute_hash()?;

            let new_record = LocalSealRecord {
                seal: new_seal.clone(),
                sync_status: SyncStatus::PendingUpload,
                lock_reason: None,
                recent_seal_hashes: vec![new_seal_hash],
            };
            storage.save_seal(auth, &new_record)?;

            // Initialize integrity for the new seal
            let hashes = storage.get_all_item_hashes().unwrap_or_default();
            if let Ok(ir) = StorageIntegrityRecord::create_record(identity, &new_seal, hashes) {
                let _ = storage.save_integrity(&ir);
            }
        }
        Ok(())
    }

    #[allow(unused_variables)]
    pub(crate) fn get_epoch_info(
        &self,
        password: Option<&str>,
    ) -> Result<Option<(String, u32)>, Error> {
        match &self.state {
            AppState::Unlocked {
                storage,
                identity,
                session_cache,
                base_access_mode,
                ..
            } => {
                let auth = Self::resolve_auth_method_for_state(
                    password,
                    session_cache,
                    *base_access_mode,
                    storage,
                )?;
                let record = storage.load_seal(&auth)?;

                match record {
                    Some(r) => Ok(Some((
                        r.seal.payload.epoch_start_time.clone(),
                        r.seal.payload.epoch,
                    ))),
                    None => Ok(None),
                }
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    pub fn update_seal_after_state_change(&mut self, password: Option<&str>) -> Result<(), Error> {
        match &mut self.state {
            AppState::Unlocked {
                storage,
                wallet,
                identity,
                session_cache,
                base_access_mode,
                ..
            } => {
                let auth = Self::resolve_auth_method_for_state(
                    password,
                    session_cache,
                    *base_access_mode,
                    storage,
                )?;
                let tx = storage.begin_wallet_transaction(&auth)?;
                let step = (|| -> Result<(), Error> {
                    storage.commit_wallet_atomic(wallet, identity, &auth)?;
                    crate::storage::seal_service::SealService::persist_seal_for_wallet_state(
                        storage, identity, &auth, wallet,
                    )?;
                    Ok(())
                })();
                if let Err(e) = step {
                    let _ = tx.abort(storage);
                    return Err(e);
                }
                tx.commit(storage)?;
                Ok(())
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    // --- Standard Container Handler (from standard_container_handler) ---

    /// Exports a `VoucherStandardDefinition` (TOML content) as a serialized `SecureContainer` (`.standard` file).
    pub fn export_voucher_standard(
        &self,
        standard_toml: &str,
        config: ContainerConfig,
    ) -> Result<Vec<u8>, Error> {
        // 1. Verify that the TOML content is a valid, signed standard definition.
        let _ = VoucherStandardDefinition::from_toml(standard_toml)?;

        // 2. Ensure wallet is unlocked to get sender identity.
        let identity = self.get_identity()?;

        // 3. Create the secure container with VoucherStandardDefinition payload type.
        let container = SecureContainer::seal(
            identity,
            &config,
            standard_toml.as_bytes(),
            PayloadType::VoucherStandardDefinition,
        )?;

        // 4. Serialize container to JSON bytes.
        serde_json::to_vec(&container).map_err(Error::from)
    }

    /// Inspects a `.standard` container file (`SecureContainer` JSON bytes) without saving it.
    pub fn inspect_voucher_standard_container(
        &self,
        container_bytes: &[u8],
        password: Option<&str>,
    ) -> Result<VoucherStandardDefinition, Error> {
        if container_bytes.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES {
            return Err(Error::Validation(
                crate::error::ValidationError::InvalidTransaction(format!(
                    "Container exceeds maximum size ({} > {} bytes)",
                    container_bytes.len(),
                    crate::services::bundle_processor::MAX_CONTAINER_BYTES
                )),
            ));
        }
        let toml_str = match serde_json::from_slice::<SecureContainer>(container_bytes) {
            Ok(container) => {
                if container.c != PayloadType::VoucherStandardDefinition {
                    return Err(Error::App(
                        crate::error::AppError::InvalidPayloadTypeVoucherStandardDefinition,
                    ));
                }

                container.verify_integrity()?;

                let identity = match &self.state {
                    AppState::Unlocked { identity, .. } => Some(identity),
                    AppState::Locked => None,
                };

                let payload_bytes = container.open(identity, password)?;

                String::from_utf8(payload_bytes).map_err(|e| {
                    Error::App(crate::error::AppError::InvalidUtf8InContainerPayload {
                        reason: e.to_string(),
                    })
                })?
            }
            Err(_) => String::from_utf8(container_bytes.to_vec()).map_err(|e| {
                Error::App(crate::error::AppError::InvalidUtf8InStandardFile {
                    reason: e.to_string(),
                })
            })?,
        };

        let (verified_standard, _) = VoucherStandardDefinition::from_toml(&toml_str)?;
        Ok(verified_standard)
    }

    /// Imports a `.standard` container file or a raw `standard.toml` file into `voucher_standards/`.
    pub fn import_voucher_standard(
        &self,
        container_bytes: &[u8],
        password: Option<&str>,
        wallet_password: Option<&str>,
        target_dir: &Path,
    ) -> Result<String, Error> {
        if self.is_wallet_unlocked() {
            // `password` decrypts the standard container; `wallet_password` authorizes Full access.
            self.require_access_mode(AccessMode::Full, wallet_password)?;
        }
        // SECURITY (AUDIT-00-WILDCARD-39): Validate target_dir does not contain relative path traversal
        if target_dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(Error::Validation(
                crate::error::ValidationError::InvalidTransaction(
                    "target_dir contains relative path traversal (..)".to_string(),
                ),
            ));
        }
        if container_bytes.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES {
            return Err(Error::Validation(
                crate::error::ValidationError::InvalidTransaction(format!(
                    "Container exceeds maximum size ({} > {} bytes)",
                    container_bytes.len(),
                    crate::services::bundle_processor::MAX_CONTAINER_BYTES
                )),
            ));
        }
        let toml_str = match serde_json::from_slice::<SecureContainer>(container_bytes) {
            Ok(container) => {
                if container.c != PayloadType::VoucherStandardDefinition {
                    return Err(Error::App(
                        crate::error::AppError::InvalidPayloadTypeVoucherStandardDefinition,
                    ));
                }

                container.verify_integrity()?;

                let identity = match &self.state {
                    AppState::Unlocked { identity, .. } => Some(identity),
                    AppState::Locked => None,
                };

                let payload_bytes = container.open(identity, password)?;

                String::from_utf8(payload_bytes).map_err(|e| {
                    Error::App(crate::error::AppError::InvalidUtf8InContainerPayload {
                        reason: e.to_string(),
                    })
                })?
            }
            Err(_) => String::from_utf8(container_bytes.to_vec()).map_err(|e| {
                Error::App(crate::error::AppError::InvalidUtf8InStandardFile {
                    reason: e.to_string(),
                })
            })?,
        };

        let (verified_standard, _) = VoucherStandardDefinition::from_toml(&toml_str)?;
        let standard_uuid = verified_standard.immutable.identity.uuid;

        if standard_uuid.is_empty()
            || standard_uuid.contains('/')
            || standard_uuid.contains('\\')
            || standard_uuid.contains("..")
        {
            return Err(Error::App(crate::error::AppError::InvalidStandardUuid {
                uuid: standard_uuid,
            }));
        }

        let standard_folder = target_dir.join(&standard_uuid);
        fs::create_dir_all(&standard_folder).map_err(Error::from)?;

        let file_path = standard_folder.join("standard.toml");

        if file_path.exists() {
            let existing_content = fs::read_to_string(&file_path).map_err(|e| {
                crate::storage::StorageError::Io(format!(
                    "Installed standard.toml for uuid '{}' exists but cannot be read: {}",
                    standard_uuid, e
                ))
            })?;
            if existing_content != toml_str {
                return Err(Error::App(
                    crate::error::AppError::StandardAlreadyInstalled {
                        uuid: standard_uuid.clone(),
                    },
                ));
            }
            return Ok(standard_uuid);
        }

        let temp_path = standard_folder.join("standard.toml.tmp");
        fs::write(&temp_path, &toml_str).map_err(Error::from)?;
        fs::rename(&temp_path, &file_path).map_err(Error::from)?;

        Ok(standard_uuid)
    }

    /// Deletes a voucher standard directory if no vouchers referencing it exist in the wallet.
    pub fn delete_voucher_standard(
        &self,
        standard_id: &str,
        wallet_password: Option<&str>,
        target_dir: &Path,
    ) -> Result<(), Error> {
        self.require_access_mode(AccessMode::Full, wallet_password)?;
        // SECURITY (AUDIT-00-WILDCARD-39): Validate target_dir does not contain relative path traversal
        if target_dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(Error::Validation(
                crate::error::ValidationError::InvalidTransaction(
                    "target_dir contains relative path traversal (..)".to_string(),
                ),
            ));
        }

        // 1. Path-traversal validation
        if standard_id.is_empty()
            || standard_id.contains('/')
            || standard_id.contains('\\')
            || standard_id.contains("..")
        {
            return Err(Error::App(
                crate::error::AppError::InvalidStandardIdForDeletion,
            ));
        }

        let standard_folder = target_dir.join(standard_id);
        if !standard_folder.exists() {
            return Ok(());
        }

        // 2. Enforce wallet unlock to verify active vouchers
        let wallet = self.get_wallet()?;
        let identity = self.get_identity()?;

        // 3. Determine standard UUIDs to check
        let mut uuid_to_check = vec![standard_id.to_string()];
        let toml_file = standard_folder.join("standard.toml");
        if toml_file.exists()
            && let Ok(toml_str) = fs::read_to_string(&toml_file)
            && let Ok((def, _)) = VoucherStandardDefinition::from_toml(&toml_str)
        {
            let parsed_uuid = def.immutable.identity.uuid;
            if parsed_uuid != standard_id {
                uuid_to_check.push(parsed_uuid);
            }
        }

        // 4. Query wallet vouchers matching resolved UUIDs
        let matching_vouchers =
            wallet.list_vouchers(Some(identity), Some(&uuid_to_check), None, None);

        if !matching_vouchers.is_empty() {
            return Err(Error::App(crate::error::AppError::StandardInUse {
                count: matching_vouchers.len(),
            }));
        }

        // 5. Delete directory
        fs::remove_dir_all(&standard_folder).map_err(Error::from)?;

        Ok(())
    }

    // --- Generic Data Encryption (from data_encryption) ---

    /// Saves an arbitrary byte slice encrypted on the disk atomically alongside the wallet seal.
    ///
    /// Regular blocks route through the undo-journaled [`Self::save_encrypted_batch`] transaction
    /// so a seal failure cannot leave an orphaned or torn blob update on disk. The internal
    /// `"__storage_session_anchor"` bootstrap marker is excluded from `WalletSeal` and uses the
    /// direct write path.
    pub fn save_encrypted_data(
        &mut self,
        name: &str,
        data: &[u8],
        password: Option<&str>,
    ) -> Result<(), Error> {
        if name != "__storage_session_anchor" {
            return self.save_encrypted_batch(&[(name, data)], password);
        }
        let mut session_auth_override: Option<AuthMethod<'static>> = None;
        if password.is_none() {
            session_auth_override = Some(self.get_session_auth_method()?);
        }
        match &mut self.state {
            AppState::Unlocked {
                storage,
                session_cache,
                base_access_mode,
                ..
            } => {
                let auth_method = match session_auth_override {
                    Some(a) => a,
                    None => Self::resolve_auth_method_for_state(
                        password,
                        session_cache,
                        *base_access_mode,
                        storage,
                    )?,
                };
                let _lock_guard = WalletLockGuard::new(storage)?;
                storage.save_arbitrary_data(&auth_method, name, data)?;
                Ok(())
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Persists multiple named encrypted data blocks (`generic_<name>.enc`) atomically under a
    /// single undo-journaled `WalletTransaction` and one seal update.
    ///
    /// Either every block in `items` commits or none are left written on disk.
    pub fn save_encrypted_batch(
        &mut self,
        items: &[(&str, &[u8])],
        password: Option<&str>,
    ) -> Result<(), Error> {
        self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        if items.is_empty() {
            if password.is_none() {
                self.refresh_session_activity()?;
            }
            return Ok(());
        }
        let owned_blobs: Vec<(String, Vec<u8>)> = items
            .iter()
            .map(|(name, data)| ((*name).to_string(), data.to_vec()))
            .collect();
        self.with_transactional_mut(password, |_, _, _, _| {
            TransactionOutcome::CommitWithCompanionBlobs((), owned_blobs)
        })?;
        if password.is_none() {
            self.refresh_session_activity()?;
        }
        Ok(())
    }

    /// Loads and decrypts a previously saved, arbitrary data block.
    #[allow(unused_variables)]
    pub fn load_encrypted_data(
        &mut self,
        name: &str,
        password: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        let mut session_auth_override: Option<AuthMethod<'static>> = None;
        if password.is_none() {
            session_auth_override = Some(self.get_session_auth_method()?);
        }
        match &self.state {
            AppState::Unlocked {
                storage,
                session_cache,
                base_access_mode,
                ..
            } => {
                let auth_method = match session_auth_override {
                    Some(a) => a,
                    None => Self::resolve_auth_method_for_state(
                        password,
                        session_cache,
                        *base_access_mode,
                        storage,
                    )?,
                };
                storage
                    .load_arbitrary_data(&auth_method, name)
                    .map_err(Error::from)
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Saves device-local encrypted sidecar data (`.local_<name>.enc`) without triggering
    /// `update_seal_after_state_change` or backup dirtying.
    pub fn save_local_sidecar_data(
        &mut self,
        name: &str,
        data: &[u8],
        password: Option<&str>,
    ) -> Result<(), Error> {
        let mut session_auth_override: Option<AuthMethod<'static>> = None;
        if password.is_none() {
            session_auth_override = Some(self.get_session_auth_method()?);
        }
        match &mut self.state {
            AppState::Unlocked {
                storage,
                session_cache,
                base_access_mode,
                ..
            } => {
                let auth_method = match session_auth_override {
                    Some(a) => a,
                    None => Self::resolve_auth_method_for_state(
                        password,
                        session_cache,
                        *base_access_mode,
                        storage,
                    )?,
                };
                let _lock_guard = WalletLockGuard::new(storage)?;
                storage
                    .save_local_sidecar_data(&auth_method, name, data)
                    .map_err(Error::from)
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Loads device-local encrypted sidecar data (`.local_<name>.enc`).
    pub fn load_local_sidecar_data(
        &mut self,
        name: &str,
        password: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        let mut session_auth_override: Option<AuthMethod<'static>> = None;
        if password.is_none() {
            session_auth_override = Some(self.get_session_auth_method()?);
        }
        match &self.state {
            AppState::Unlocked {
                storage,
                session_cache,
                base_access_mode,
                ..
            } => {
                let auth_method = match session_auth_override {
                    Some(a) => a,
                    None => Self::resolve_auth_method_for_state(
                        password,
                        session_cache,
                        *base_access_mode,
                        storage,
                    )?,
                };
                storage
                    .load_local_sidecar_data(&auth_method, name)
                    .map_err(Error::from)
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    // --- Web-of-Trust Container Helpers ---

    /// Seals and signs a .wot trust container payload.
    /// Trust containers MUST be encrypted (TargetDid, TargetDids, or Password);
    /// Cleartext configuration is rejected (CWE-311/CWE-347 prevention).
    pub fn seal_trust_container(
        &self,
        payload: &[u8],
        config: ContainerConfig,
    ) -> Result<Vec<u8>, Error> {
        if matches!(config, ContainerConfig::Cleartext) {
            return Err(Error::PlaintextNotAllowedForFinancialPayload);
        }

        let identity = self.get_identity()?;
        let container =
            SecureContainer::seal(identity, &config, payload, PayloadType::TrustAssertion)?;

        serde_json::to_vec(&container).map_err(Error::from)
    }

    /// Opens, decrypts, and cryptographically authenticates a .wot trust container.
    ///
    /// CWE-347 Prevention: SecureContainer::open only decrypts the AEAD ciphertext;
    /// this function additionally verifies container integrity and validates
    /// the container's Ed25519 envelope signature against the extracted sender ID.
    pub fn open_trust_container<F>(
        &self,
        container_bytes: &[u8],
        password: Option<&str>,
        extract_sender_id: F,
    ) -> Result<Vec<u8>, Error>
    where
        F: FnOnce(&[u8]) -> Result<String, Error>,
    {
        if container_bytes.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES {
            return Err(Error::Validation(
                crate::error::ValidationError::InvalidTransaction(format!(
                    "Container exceeds maximum size ({} > {} bytes)",
                    container_bytes.len(),
                    crate::services::bundle_processor::MAX_CONTAINER_BYTES
                )),
            ));
        }

        let identity = self.get_identity()?;
        let container: SecureContainer = serde_json::from_slice(container_bytes)?;

        if container.c != PayloadType::TrustAssertion {
            return Err(Error::InvalidPayloadType);
        }

        if container.et == crate::models::secure_container::EncryptionType::None {
            return Err(Error::PlaintextNotAllowedForFinancialPayload);
        }

        container.verify_integrity()?;

        let plaintext = container.open(Some(identity), password)?;

        let sender_id = extract_sender_id(&plaintext)?;

        if container.signature.is_empty() {
            return Err(Error::Validation(
                crate::error::ValidationError::InvalidContainerSignature,
            ));
        }

        container.verify_container_signature(&sender_id)?;

        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MnemonicLanguage;
    use std::path::PathBuf;

    fn setup_test_app(dir_name: &str) -> (AppService, PathBuf) {
        let temp_dir = std::env::temp_dir().join(dir_name);
        if temp_dir.exists() {
            let _ = fs::remove_dir_all(&temp_dir);
        }
        let _ = fs::create_dir_all(&temp_dir);

        let mut app = AppService::new(&temp_dir).unwrap();
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        app.create_profile(
            "Test Profile",
            mnemonic,
            None,
            Some("test"),
            "password123",
            MnemonicLanguage::English,
            "device-id".to_string(),
            true,
        )
        .unwrap();
        app.unlock_session("password123", 3600).unwrap();

        (app, temp_dir)
    }

    const SAMPLE_TOML: &str = r#"
[immutable.identity]
uuid = "test-standard-uuid-12345"
name = "Test Currency Standard"
abbreviation = "TCS"
issuer_id = "0:riw@did:key:z6Mki8QqVMb66hjtTwcceVXbZuSHTk61jqiprRvEhuotZmSA"

[immutable.blueprint]
unit = "TestUnit"
primary_redemption_type = "goods_or_services"
collateral_type = "personal_guarantee"

[immutable.features]
allow_partial_transfers = true
balances_are_summable = true
amount_decimal_places = 2
privacy_mode = "public"
allowed_t_types = ["init", "transfer"]

[immutable.issuance]
validity_duration_range = ["P1M", "P1Y"]
issuance_minimum_validity_duration = "P1M"
additional_signatures_range = [0, 1]
allowed_signature_roles = ["issuer"]

[mutable.metadata]
issuer_name = "Test Issuer"

[signature]
signature = "5aomSjj76rEb4VVjhAd6p6qvmU79wkkTpj84AnY3D9p8xRDNfxBqKL4EbEHTKfPevggafJeJuzhgYV4rvhLgMs5m"
"#;

    #[test]
    fn test_export_inspect_import_standard_cleartext() {
        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(true);

        let (app, temp_dir) = setup_test_app("test_standard_cleartext");
        let target_standards_dir = temp_dir.join("voucher_standards");

        let container_bytes = app
            .export_voucher_standard(SAMPLE_TOML, ContainerConfig::Cleartext)
            .expect("Export cleartext standard failed");
        assert!(!container_bytes.is_empty());

        let def = app
            .inspect_voucher_standard_container(&container_bytes, None)
            .expect("Inspect standard failed");
        assert_eq!(def.immutable.identity.uuid, "test-standard-uuid-12345");
        assert_eq!(def.immutable.identity.name, "Test Currency Standard");

        let uuid = app
            .import_voucher_standard(&container_bytes, None, None, &target_standards_dir)
            .expect("Import standard failed");
        assert_eq!(uuid, "test-standard-uuid-12345");

        let saved_file = target_standards_dir
            .join("test-standard-uuid-12345")
            .join("standard.toml");
        assert!(saved_file.exists());
        let content = fs::read_to_string(&saved_file).unwrap();
        assert!(content.contains("test-standard-uuid-12345"));

        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(false);
    }

    #[test]
    fn test_export_inspect_import_standard_password() {
        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(true);

        let (app, temp_dir) = setup_test_app("test_standard_password");
        let target_standards_dir = temp_dir.join("voucher_standards");

        let password = "SecretStandardPassword123";
        let container_bytes = app
            .export_voucher_standard(SAMPLE_TOML, ContainerConfig::Password(password.to_string()))
            .expect("Export password standard failed");

        let wrong_inspect =
            app.inspect_voucher_standard_container(&container_bytes, Some("WrongPassword"));
        assert!(wrong_inspect.is_err());

        let def = app
            .inspect_voucher_standard_container(&container_bytes, Some(password))
            .expect("Inspect with correct password failed");
        assert_eq!(def.immutable.identity.uuid, "test-standard-uuid-12345");

        let uuid = app
            .import_voucher_standard(
                &container_bytes,
                Some(password),
                None,
                &target_standards_dir,
            )
            .expect("Import with correct password failed");
        assert_eq!(uuid, "test-standard-uuid-12345");

        let saved_file = target_standards_dir
            .join("test-standard-uuid-12345")
            .join("standard.toml");
        assert!(saved_file.exists());

        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(false);
    }

    #[test]
    fn test_inspect_invalid_payload_type() {
        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(true);

        let (app, _) = setup_test_app("test_standard_invalid_payload");
        let identity = app.get_identity().unwrap();

        let container = SecureContainer::seal(
            identity,
            &ContainerConfig::Cleartext,
            SAMPLE_TOML.as_bytes(),
            PayloadType::VoucherForSigning,
        )
        .unwrap();
        let bytes = serde_json::to_vec(&container).unwrap();

        let result = app.inspect_voucher_standard_container(&bytes, None);
        assert!(result.is_err());
        let err_str = result.unwrap_err().to_string();
        assert!(
            err_str.contains("Invalid payload type"),
            "Expected error containing 'Invalid payload type', got: {}",
            err_str
        );

        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(false);
    }

    #[test]
    fn test_inspect_import_raw_toml() {
        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(true);

        let (app, temp_dir) = setup_test_app("test_standard_raw_toml");
        let target_standards_dir = temp_dir.join("voucher_standards");

        let raw_toml_bytes = SAMPLE_TOML.as_bytes();

        let def = app
            .inspect_voucher_standard_container(raw_toml_bytes, None)
            .expect("Inspect raw TOML failed");
        assert_eq!(def.immutable.identity.uuid, "test-standard-uuid-12345");

        let uuid = app
            .import_voucher_standard(raw_toml_bytes, None, None, &target_standards_dir)
            .expect("Import raw TOML failed");
        assert_eq!(uuid, "test-standard-uuid-12345");

        let saved_file = target_standards_dir
            .join("test-standard-uuid-12345")
            .join("standard.toml");
        assert!(saved_file.exists());

        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(false);
    }

    #[test]
    fn test_delete_standard_success_when_no_vouchers() {
        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(true);

        let (app, temp_dir) = setup_test_app("test_delete_standard_success");
        let target_standards_dir = temp_dir.join("voucher_standards");

        let uuid = app
            .import_voucher_standard(SAMPLE_TOML.as_bytes(), None, None, &target_standards_dir)
            .expect("Import standard failed");
        let standard_folder = target_standards_dir.join(&uuid);
        assert!(standard_folder.exists());

        let result = app.delete_voucher_standard(&uuid, None, &target_standards_dir);
        assert!(result.is_ok());
        assert!(!standard_folder.exists());

        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(false);
    }

    #[test]
    fn test_delete_standard_fails_when_vouchers_exist() {
        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(true);

        let (mut app, temp_dir) = setup_test_app("test_delete_standard_vouchers_exist");
        let target_standards_dir = temp_dir.join("voucher_standards");

        let uuid = app
            .import_voucher_standard(SAMPLE_TOML.as_bytes(), None, None, &target_standards_dir)
            .expect("Import standard failed");
        assert!(target_standards_dir.join(&uuid).exists());

        let (def, def_hash) = VoucherStandardDefinition::from_toml(SAMPLE_TOML).unwrap();
        let identity = app.get_identity().unwrap();
        let creator_profile = crate::models::profile::PublicProfile {
            id: Some(identity.user_id.clone()),
            ..Default::default()
        };
        let voucher_data =
            crate::test_utils::voucher_setup::create_minuto_voucher_data(creator_profile);
        let voucher = crate::test_utils::voucher_setup::create_voucher_for_manipulation(
            voucher_data,
            &def,
            &def_hash,
            &identity.signing_key,
        );

        {
            let (wallet, _) = app.get_unlocked_mut_for_test();
            wallet.add_voucher_instance(
                "test_inst_1".to_string(),
                voucher,
                crate::wallet::instance::VoucherStatus::Active,
            );
        }

        let result = app.delete_voucher_standard(&uuid, None, &target_standards_dir);
        assert!(result.is_err());
        let err_str = result.unwrap_err().to_string();
        assert!(
            err_str.contains("still in use"),
            "Expected error containing 'still in use', got: {}",
            err_str
        );

        assert!(target_standards_dir.join(&uuid).exists());

        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(false);
    }

    #[test]
    fn test_delete_standard_fails_when_folder_name_differs_from_uuid() {
        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(true);

        let (mut app, temp_dir) = setup_test_app("test_delete_standard_folder_mismatch");
        let target_standards_dir = temp_dir.join("voucher_standards");

        let custom_folder = target_standards_dir.join("minuto_v1");
        fs::create_dir_all(&custom_folder).unwrap();
        fs::write(custom_folder.join("standard.toml"), SAMPLE_TOML).unwrap();

        let (def, def_hash) = VoucherStandardDefinition::from_toml(SAMPLE_TOML).unwrap();
        let identity = app.get_identity().unwrap();
        let creator_profile = crate::models::profile::PublicProfile {
            id: Some(identity.user_id.clone()),
            ..Default::default()
        };
        let voucher_data =
            crate::test_utils::voucher_setup::create_minuto_voucher_data(creator_profile);
        let voucher = crate::test_utils::voucher_setup::create_voucher_for_manipulation(
            voucher_data,
            &def,
            &def_hash,
            &identity.signing_key,
        );

        {
            let (wallet, _) = app.get_unlocked_mut_for_test();
            wallet.add_voucher_instance(
                "test_inst_2".to_string(),
                voucher,
                crate::wallet::instance::VoucherStatus::Active,
            );
        }

        let result = app.delete_voucher_standard("minuto_v1", None, &target_standards_dir);
        assert!(result.is_err());
        let err_str = result.unwrap_err().to_string();
        assert!(
            err_str.contains("still in use"),
            "Expected error containing 'still in use', got: {}",
            err_str
        );

        assert!(custom_folder.exists());

        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(false);
    }

    #[test]
    fn test_delete_standard_fails_when_wallet_locked() {
        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(true);

        let (mut app, temp_dir) = setup_test_app("test_delete_standard_locked");
        let target_standards_dir = temp_dir.join("voucher_standards");

        let uuid = app
            .import_voucher_standard(SAMPLE_TOML.as_bytes(), None, None, &target_standards_dir)
            .expect("Import standard failed");

        app.logout();

        let result = app.delete_voucher_standard(&uuid, None, &target_standards_dir);
        assert!(matches!(result, Err(Error::WalletLocked)));

        #[cfg(feature = "test-utils")]
        crate::set_signature_bypass(false);
    }

    #[test]
    fn test_delete_standard_rejects_path_traversal() {
        let (app, temp_dir) = setup_test_app("test_delete_standard_traversal");
        let target_standards_dir = temp_dir.join("voucher_standards");

        let result = app.delete_voucher_standard("../other_dir", None, &target_standards_dir);
        let err_str = result.unwrap_err().to_string();
        assert!(
            err_str.contains("Invalid standard ID"),
            "Expected error containing 'Invalid standard ID', got: {}",
            err_str
        );
    }

    #[test]
    fn test_delete_non_existent_standard() {
        let (app, temp_dir) = setup_test_app("test_delete_non_existent");
        let target_standards_dir = temp_dir.join("voucher_standards");

        let result = app.delete_voucher_standard("non_existent_id", None, &target_standards_dir);
        assert!(result.is_ok());
    }

    #[test]
    fn test_seal_open_trust_container_target_did() {
        let (alice, _alice_dir) = setup_test_app("test_wot_target_did_alice");
        let dir_bob = std::env::temp_dir().join("test_wot_target_did_bob");
        if dir_bob.exists() {
            let _ = fs::remove_dir_all(&dir_bob);
        }
        let _ = fs::create_dir_all(&dir_bob);
        let mut bob = AppService::new(&dir_bob).unwrap();
        let bob_mnemonic =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";
        bob.create_profile(
            "Bob Profile",
            bob_mnemonic,
            None,
            Some("bob"),
            "password123",
            MnemonicLanguage::English,
            "device-bob".to_string(),
            true,
        )
        .unwrap();

        let alice_id = alice.get_identity().unwrap().user_id.clone();
        let bob_id = bob.get_identity().unwrap().user_id.clone();

        let payload = br#"{"version":1,"claims":[{"sub":"did:key:z123","level":2}]}"#;

        let container_bytes = alice
            .seal_trust_container(
                payload,
                ContainerConfig::TargetDid(
                    bob_id.clone(),
                    crate::models::secure_container::PrivacyMode::TrialDecryption,
                ),
            )
            .expect("Alice seal trust container must succeed");

        let decrypted = bob
            .open_trust_container(&container_bytes, None, |_| Ok(alice_id.clone()))
            .expect("Bob open trust container must succeed");

        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_seal_open_trust_container_password() {
        let (alice, _alice_dir) = setup_test_app("test_wot_pwd_alice");
        let dir_bob = std::env::temp_dir().join("test_wot_pwd_bob");
        if dir_bob.exists() {
            let _ = fs::remove_dir_all(&dir_bob);
        }
        let _ = fs::create_dir_all(&dir_bob);
        let mut bob = AppService::new(&dir_bob).unwrap();
        let bob_mnemonic =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";
        bob.create_profile(
            "Bob Profile",
            bob_mnemonic,
            None,
            Some("bob"),
            "password123",
            MnemonicLanguage::English,
            "device-bob".to_string(),
            true,
        )
        .unwrap();

        let alice_id = alice.get_identity().unwrap().user_id.clone();
        let payload = br#"{"symmetric_wot_sync":true}"#;
        let password = "WotContainerPassword999";

        let container_bytes = alice
            .seal_trust_container(payload, ContainerConfig::Password(password.to_string()))
            .expect("Alice seal trust container with password must succeed");

        // Wrong password fails
        let wrong_open = bob.open_trust_container(&container_bytes, Some("WrongPassword"), |_| {
            Ok(alice_id.clone())
        });
        assert!(wrong_open.is_err());

        // Correct password succeeds
        let decrypted = bob
            .open_trust_container(&container_bytes, Some(password), |_| Ok(alice_id.clone()))
            .expect("Bob open trust container with correct password must succeed");

        assert_eq!(decrypted, payload);
    }

    #[test]
    fn test_seal_open_trust_container_spoofed_sender_rejected() {
        let (alice, _alice_dir) = setup_test_app("test_wot_spoof_alice");
        let dir_bob = std::env::temp_dir().join("test_wot_spoof_bob");
        if dir_bob.exists() {
            let _ = fs::remove_dir_all(&dir_bob);
        }
        let _ = fs::create_dir_all(&dir_bob);
        let mut bob = AppService::new(&dir_bob).unwrap();
        let bob_mnemonic =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";
        bob.create_profile(
            "Bob Profile",
            bob_mnemonic,
            None,
            Some("bob"),
            "password123",
            MnemonicLanguage::English,
            "device-bob".to_string(),
            true,
        )
        .unwrap();

        let bob_id = bob.get_identity().unwrap().user_id.clone();
        let payload = br#"{"claimed_sender":"did:key:zBob","payload":"tampered"}"#;
        let password = "WotContainerPassword999";

        // Alice seals container
        let container_bytes = alice
            .seal_trust_container(payload, ContainerConfig::Password(password.to_string()))
            .expect("Alice seal container must succeed");

        // Bob opens container, but extract_sender_id claims the sender was Bob!
        // Signature verification MUST fail because container was signed by Alice!
        let result =
            bob.open_trust_container(&container_bytes, Some(password), |_| Ok(bob_id.clone()));
        assert!(
            result.is_err(),
            "Spoofed sender DID must fail signature verification"
        );
        let err = result.unwrap_err();
        assert!(
            matches!(
                err,
                Error::Validation(crate::error::ValidationError::InvalidContainerSignature)
            ),
            "Expected InvalidContainerSignature, got: {:?}",
            err
        );
    }

    #[test]
    fn test_seal_trust_container_rejects_cleartext() {
        let (alice, _alice_dir) = setup_test_app("test_wot_cleartext");
        let result = alice.seal_trust_container(b"cleartext_data", ContainerConfig::Cleartext);
        assert!(result.is_err());
        assert!(matches!(
            result.unwrap_err(),
            Error::PlaintextNotAllowedForFinancialPayload
        ));
    }

    #[test]
    fn test_atomic_save_encrypted_batch_and_companion_rollback() {
        let (mut app, temp_dir) = setup_test_app("test_atomic_batch_and_rollback");

        // 1. Happy path batch commit + load roundtrip
        app.save_encrypted_batch(&[("alpha", b"v1"), ("beta", b"v2")], None)
            .unwrap();
        assert_eq!(app.load_encrypted_data("alpha", None).unwrap(), b"v1");
        assert_eq!(app.load_encrypted_data("beta", None).unwrap(), b"v2");

        // 2. Partial batch failure (2nd item invalid key) must roll back 1st item AND new 3rd key
        let rollback_err = app
            .save_encrypted_batch(
                &[
                    ("alpha", b"mutated"),
                    ("gamma", b"should-not-exist"),
                    ("../traversal", b"boom"),
                ],
                None,
            )
            .unwrap_err();
        assert!(matches!(rollback_err, Error::Storage(_)));
        assert_eq!(app.load_encrypted_data("alpha", None).unwrap(), b"v1");
        assert!(matches!(
            app.load_encrypted_data("gamma", None),
            Err(Error::Storage(crate::StorageError::NotFound))
        ));

        // 3. Oversized companion batch (>16 MiB) rejects cleanly before mutating existing data
        let oversized = vec![0x55u8; 16 * 1024 * 1024 + 64];
        let cap_err = app
            .save_encrypted_batch(&[("alpha", b"too-big"), ("huge", &oversized)], None)
            .unwrap_err();
        assert!(matches!(cap_err, Error::Storage(_)));
        assert_eq!(app.load_encrypted_data("alpha", None).unwrap(), b"v1");

        // 4. update_public_profile_with_companions rolls back both profile and earlier companions on failure
        let mut bad_profile = app.with_wallet(|w| w.profile.to_public_profile()).unwrap();
        let orig_name = bad_profile.first_name.clone();
        bad_profile.first_name = Some("ShouldRollback".to_string());
        let profile_err = app
            .update_public_profile_with_companions(
                bad_profile,
                vec![
                    ("alpha".to_string(), b"prof-mutated".to_vec()),
                    ("../bad_companion".to_string(), b"x".to_vec()),
                ],
                None,
            )
            .unwrap_err();
        assert!(matches!(profile_err, Error::Storage(_)));
        assert_eq!(
            app.with_wallet(|w| w.profile.first_name.clone()).unwrap(),
            orig_name
        );
        assert_eq!(app.load_encrypted_data("alpha", None).unwrap(), b"v1");

        // 5. Happy-path update_public_profile_with_companions commits both atomically
        let mut ok_profile = app.with_wallet(|w| w.profile.to_public_profile()).unwrap();
        ok_profile.first_name = Some("AtomicUpdated".to_string());
        app.update_public_profile_with_companions(
            ok_profile,
            vec![("alpha".to_string(), b"v2".to_vec())],
            None,
        )
        .unwrap();
        assert_eq!(
            app.with_wallet(|w| w.profile.first_name.clone())
                .unwrap()
                .as_deref(),
            Some("AtomicUpdated")
        );
        assert_eq!(app.load_encrypted_data("alpha", None).unwrap(), b"v2");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_save_encrypted_data_rolls_back_on_seal_failure() {
        let (mut app, temp_dir) = setup_test_app("test_save_encrypted_data_seal_rollback");
        app.save_encrypted_data("alpha", b"v1", None).unwrap();

        // F1 regression: orphaned legacy `.tmp` directory/file must NEVER block atomic writes.
        let profiles = app.list_profiles().unwrap();
        let legacy_seal_tmp = temp_dir.join(&profiles[0].folder_name).join("seal.enc.tmp");
        fs::create_dir_all(&legacy_seal_tmp).unwrap();
        app.save_encrypted_data("alpha", b"v1b", None).unwrap();
        assert_eq!(app.load_encrypted_data("alpha", None).unwrap(), b"v1b");
        let _ = fs::remove_dir(&legacy_seal_tmp);

        crate::storage::file_storage::inject_write_fault_once("seal.enc");

        let err = app
            .save_encrypted_data("alpha", b"mutated", None)
            .unwrap_err();
        assert!(matches!(err, Error::Storage(_)));

        assert_eq!(app.load_encrypted_data("alpha", None).unwrap(), b"v1b");

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
