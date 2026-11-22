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
use crate::models::seal::SyncStatus;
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
    /// Fails closed with [`Error::App(AppError::MissingLocalSeal)`] if no local seal
    /// exists. Otherwise the current state hash (via
    /// [`Self::calculate_comprehensive_state_hash`]) is compared against
    /// `seal.payload.state_hash`; a mismatch is treated as a rollback attack and
    /// returns [`Error::StateRollbackDetected`].
    pub fn verify_state_matches_seal(
        storage: &FileStorage,
        auth: &AuthMethod<'_>,
        wallet: &Wallet,
    ) -> Result<(), Error> {
        let record = storage
            .load_seal(auth)?
            .ok_or(Error::App(crate::error::AppError::MissingLocalSeal))?;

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

        Err(Error::StateRollbackDetected)
    }

    /// Persists the `WalletSeal` and the `StorageIntegrityRecord` for the given
    /// wallet state without touching the `AppService`'s in-memory state.
    ///
    /// 1. Loads the existing seal (failing closed with `MissingLocalSeal` if absent).
    /// 2. Computes the comprehensive state hash via [`Self::calculate_comprehensive_state_hash`].
    /// 3. Updates the existing seal (`seal.update`) with monotonic nonce increment.
    /// 4. Saves the new `LocalSealRecord` with `SyncStatus::PendingUpload`.
    /// 5. Recomputes all item hashes and creates/saves a new
    ///    `StorageIntegrityRecord` bound to the updated seal.
    pub fn persist_seal_for_wallet_state(
        storage: &mut FileStorage,
        identity: &UserIdentity,
        auth: &AuthMethod<'_>,
        wallet: &Wallet,
    ) -> Result<(), Error> {
        let mut record = storage
            .load_seal(auth)?
            .ok_or(Error::App(crate::error::AppError::MissingLocalSeal))?;

        let merkle_root =
            crate::models::seal::calculate_voucher_merkle_root(&wallet.voucher_store.vouchers);
        let own_fp_hash = Self::calculate_state_hash(&wallet.own_fingerprints)?;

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

        let updated_seal = record
            .seal
            .update(identity, &comp_hash, &wallet.local_instance_id)?;

        if record.recent_seals.is_empty() {
            record.push_seal(record.seal.clone());
        }
        record.push_seal(updated_seal.clone());
        record.seal = updated_seal.clone();
        record.sync_status = SyncStatus::PendingUpload;

        storage.save_seal(auth, &record)?;

        // --- INTEGRITY UPDATE ---
        let item_hashes = storage.get_all_item_hashes()?;
        let integrity_record =
            StorageIntegrityRecord::create_record(identity, &updated_seal, item_hashes)?;

        storage.save_integrity(&integrity_record)?;

        Ok(())
    }
}
