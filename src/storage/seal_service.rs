//! # src/storage/seal_service.rs
//!
//! Centralized cryptographic seal operations for wallet state integrity.
//!
//! Bundles all seal-related pure storage logic that was previously scattered
//! across `AppService` handlers. This module is stateless and storage-oriented:
//! it operates on `FileStorage`, `UserIdentity` and `Wallet` without holding
//! any `AppService` state.

use crate::Error;
use crate::models::profile::UserIdentity;
use crate::models::seal::{LocalSealRecord, SyncStatus, WalletSeal};
use crate::models::storage_integrity::StorageIntegrityRecord;
use crate::services::crypto::get_hash;
use crate::services::utils::to_canonical_json;
use crate::storage::{AuthMethod, FileStorage};
use crate::wallet::Wallet;

/// Stateless service for cryptographic wallet seals.
pub struct SealService;

impl SealService {
    /// Calculates the SHA3-256 state hash over the canonical JSON representation
    /// of `own_fingerprints`.
    ///
    /// This is the single canonical definition of the wallet state anchor that
    /// is signed inside `WalletSeal.payload.state_hash`. All call sites must
    /// use this function to avoid divergent hash computations.
    pub fn calculate_state_hash(
        own_fingerprints: &crate::models::conflict::OwnFingerprints,
    ) -> Result<String, Error> {
        let canonical = to_canonical_json(own_fingerprints)?;
        Ok(get_hash(canonical.as_bytes()))
    }

    /// Calculates the comprehensive Blake3 state hash binding
    /// `(epoch, tx_nonce, voucher_merkle_root, own_fingerprints_hash)`.
    ///
    /// Formula:
    /// `Blake3("HMC_WALLET_STATE_V1" || epoch || tx_nonce || voucher_merkle_root || own_fingerprints_hash)`
    ///
    /// Ensures strict time-insensitivity: expired vouchers remain in the active
    /// Merkle root until an explicit archive/cleanup mutation occurs.
    pub fn calculate_comprehensive_state_hash(
        epoch: u64,
        tx_nonce: u64,
        voucher_merkle_root: &str,
        own_fingerprints_hash: &str,
    ) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"HMC_WALLET_STATE_V1");
        hasher.update(&epoch.to_le_bytes());
        hasher.update(&tx_nonce.to_le_bytes());
        hasher.update(voucher_merkle_root.as_bytes());
        hasher.update(own_fingerprints_hash.as_bytes());
        hex::encode(hasher.finalize().as_bytes())
    }

    /// Verifies that a freshly loaded wallet state is covered by the current
    /// cryptographic seal before it may be operated on.
    ///
    /// If no seal exists (legacy wallet before seal migration) the check is
    /// skipped and `Ok(())` is returned. Otherwise the current state hash
    /// (via [`Self::calculate_state_hash`] or [`Self::calculate_comprehensive_state_hash`])
    /// is compared against `seal.payload.state_hash`; a mismatch is treated as
    /// a rollback attack and returns [`Error::StateRollbackDetected`].
    pub fn verify_state_matches_seal(
        storage: &FileStorage,
        auth: &AuthMethod<'_>,
        wallet: &Wallet,
    ) -> Result<(), Error> {
        let record_opt = storage.load_seal(auth)?;

        if let Some(record) = record_opt {
            let merkle_root =
                crate::models::seal::calculate_voucher_merkle_root(&wallet.voucher_store.vouchers);
            let own_fp_hash = Self::calculate_state_hash(&wallet.own_fingerprints)?;

            let comp_hash = Self::calculate_comprehensive_state_hash(
                record.seal.payload.epoch as u64,
                record.seal.payload.tx_nonce,
                &merkle_root,
                &own_fp_hash,
            );

            if record.seal.payload.state_hash == comp_hash {
                return Ok(());
            }

            return Err(Error::StateRollbackDetected);
        }
        Ok(())
    }

    /// Persists the `WalletSeal` and the `StorageIntegrityRecord` for the given
    /// wallet state without touching the `AppService`'s in-memory state.
    ///
    /// 1. Loads the current seal (if any).
    /// 2. Computes the comprehensive state hash via [`Self::calculate_comprehensive_state_hash`].
    /// 3. Either updates the existing seal (`seal.update`) or creates the
    ///    genesis seal (`WalletSeal::create_initial`).
    /// 4. Saves the new `LocalSealRecord` with `SyncStatus::PendingUpload`.
    /// 5. Recomputes all item hashes and creates/saves a new
    ///    `StorageIntegrityRecord` bound to the updated seal.
    pub fn persist_seal_for_wallet_state(
        storage: &mut FileStorage,
        identity: &UserIdentity,
        auth: &AuthMethod<'_>,
        wallet: &Wallet,
    ) -> Result<(), Error> {
        let record_opt = storage.load_seal(auth)?;

        let merkle_root =
            crate::models::seal::calculate_voucher_merkle_root(&wallet.voucher_store.vouchers);
        let own_fp_hash = Self::calculate_state_hash(&wallet.own_fingerprints)?;

        let updated_seal = match record_opt {
            Some(mut record) => {
                let next_epoch = record.seal.payload.epoch as u64;
                let next_nonce = record.seal.payload.tx_nonce.checked_add(1).ok_or_else(|| {
                    crate::error::VoucherCoreError::Validation(
                        crate::error::ValidationError::InvalidTransaction(
                            "Seal tx_nonce overflow: counter at u64::MAX, wallet requires recovery"
                                .to_string(),
                        ),
                    )
                })?;
                let comp_hash = Self::calculate_comprehensive_state_hash(
                    next_epoch,
                    next_nonce,
                    &merkle_root,
                    &own_fp_hash,
                );

                let seal = record
                    .seal
                    .update(identity, &comp_hash, &wallet.local_instance_id)?;

                if record.recent_seal_hashes.is_empty() && !seal.payload.prev_seal_hash.is_empty() {
                    record.push_seal_hash(seal.payload.prev_seal_hash.clone());
                }
                record.push_seal_hash(seal.compute_hash()?);
                record.seal = seal.clone();
                record.sync_status = SyncStatus::PendingUpload;

                storage.save_seal(auth, &record)?;
                seal
            }
            None => {
                let genesis_hash =
                    Self::calculate_comprehensive_state_hash(0, 0, &merkle_root, &own_fp_hash);

                let seal = WalletSeal::create_initial(
                    &identity.user_id,
                    identity,
                    &genesis_hash,
                    &wallet.local_instance_id,
                )?;
                let seal_hash = seal.compute_hash()?;

                let new_record = LocalSealRecord {
                    seal: seal.clone(),
                    sync_status: SyncStatus::PendingUpload,
                    lock_reason: None,
                    recent_seal_hashes: vec![seal_hash],
                };
                storage.save_seal(auth, &new_record)?;
                seal
            }
        };

        // --- INTEGRITY UPDATE ---
        let item_hashes = storage.get_all_item_hashes()?;
        let integrity_record =
            StorageIntegrityRecord::create_record(identity, &updated_seal, item_hashes)?;

        storage.save_integrity(&integrity_record)?;

        Ok(())
    }

    /// Compensates a half-committed transaction whose seal update failed
    /// AFTER the wallet data files were durably persisted.
    ///
    /// Re-persists the PRE-transaction wallet state (with the generation
    /// counter aligned to the value the aborted commit wrote) so that the
    /// on-disk data matches the untouched seal again. `save_seal` writes via
    /// tmp+rename, therefore a failed seal update always leaves the previous,
    /// fully intact seal behind - restoring the matching data re-establishes
    /// the invariant checked by `verify_seal_on_login` and keeps the wallet
    /// loginable.
    ///
    /// Best effort: if the compensating write itself fails (active I/O
    /// breakdown), the divergence remains and the next login will require
    /// recovery - nothing more can be done at this point.
    pub fn compensate_failed_seal_phase(
        storage: &mut FileStorage,
        pre_tx_wallet: &Wallet,
        identity: &UserIdentity,
        auth: &AuthMethod<'_>,
    ) -> Wallet {
        let mut rollback_wallet = pre_tx_wallet.clone();
        if let Ok(disk_gen) = storage.read_generation() {
            rollback_wallet.loaded_generation = disk_gen;
        }
        // Decoupled: use FileStorage atomic commit directly
        if let Err(e) = storage.commit_wallet_atomic(&mut rollback_wallet, identity, auth) {
            eprintln!(
                "Wallet seal compensation failed; manual recovery may be required: {}",
                e
            );
        }
        rollback_wallet
    }
}
