//! # src/app_service/lifecycle.rs
//!
//! Contains all functions controlling the lifecycle of `AppService`,
//! such as initialization, login/logout, and recovery.
//! Also bundles profile management (public profile updates).

use super::{AppFacadeError, AppService, AppState, ProfileInfo, TransactionOutcome};
use crate::Error;
use crate::models::profile::PublicProfile;
use crate::models::seal::{LocalSealRecord, SyncStatus, WalletSeal};
use crate::models::storage_integrity::StorageIntegrityRecord;
use crate::services::crypto::{generate_mnemonic, validate_mnemonic_phrase};
use crate::services::mnemonic::MnemonicLanguage;
use crate::storage::{AccessMode, AuthMethod, FileStorage, SecondaryScope, WalletLockGuard};
use crate::wallet::Wallet;
use rand_core::{OsRng, RngCore};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{Duration, Instant};

const PROFILES_INDEX_FILE: &str = "profiles.json";

fn write_profiles_index_atomic(base_dir: &Path, json: &str) -> Result<(), Error> {
    let index_path = base_dir.join(PROFILES_INDEX_FILE);
    let mut nonce_bytes = [0u8; 16];
    OsRng.fill_bytes(&mut nonce_bytes);
    let tmp_path = base_dir.join(format!(
        "{}.tmp.{}",
        PROFILES_INDEX_FILE,
        hex::encode(nonce_bytes)
    ));
    {
        let mut tmp_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        tmp_file.write_all(json.as_bytes())?;
        #[cfg(not(target_arch = "wasm32"))]
        tmp_file.sync_all()?;
    }
    fs::rename(&tmp_path, &index_path)?;
    #[cfg(unix)]
    fs::File::open(base_dir)?.sync_all()?;
    Ok(())
}

impl AppService {
    // --- Lifecycle Management ---

    /// Replaces `self.state` with a newly unlocked profile state without letting the previous
    /// `FileStorage::drop` unlink the live `.wallet.lock` when re-authenticating the same profile.
    fn install_unlocked_state(&mut self, new_state: AppState) {
        let new_lock_path = match &new_state {
            AppState::Unlocked { storage, .. } => Some(storage.get_lock_file_path().clone()),
            AppState::Locked => None,
        };
        if let AppState::Unlocked {
            storage: old_storage,
            ..
        } = &self.state
        {
            if new_lock_path.as_ref() == Some(old_storage.get_lock_file_path()) {
                old_storage.disarm_session_lock();
            }
        }
        self.state = new_state;
    }

    /// Initializes a new `AppService` in the `Locked` state.
    ///
    /// # Arguments
    /// * `base_storage_path` - The path to the base directory where all
    ///   profile subdirectories and `profiles.json` are stored.
    pub fn new(base_storage_path: &Path) -> Result<Self, Error> {
        fs::create_dir_all(base_storage_path).map_err(Error::from)?;
        Ok(AppService {
            base_storage_path: base_storage_path.to_path_buf(),
            state: AppState::Locked,
        })
    }

    /// Returns true if the service is in the `Unlocked` state.
    pub fn is_wallet_unlocked(&self) -> bool {
        matches!(self.state, AppState::Unlocked { .. })
    }

    /// Returns true if the currently unlocked session belongs to `folder_name`.
    pub fn is_active_profile(&self, folder_name: &str) -> bool {
        let target = self.base_storage_path.join(folder_name);
        match &self.state {
            AppState::Unlocked { storage, .. } => {
                if storage.user_storage_path == target {
                    return true;
                }
                match (
                    storage.user_storage_path.canonicalize(),
                    target.canonicalize(),
                ) {
                    (Ok(a), Ok(b)) => a == b,
                    _ => false,
                }
            }
            AppState::Locked => false,
        }
    }

    /// Lists all available profiles configured in the base directory.
    ///
    /// Reads the central `profiles.json` file and returns a list of `ProfileInfo`
    /// objects suitable for display in a login screen.
    ///
    /// # Returns
    /// A `Result` containing a vector of `ProfileInfo` or an error message
    /// if the index file cannot be read or parsed.
    pub fn list_profiles(&self) -> Result<Vec<ProfileInfo>, Error> {
        let index_path = self.base_storage_path.join(PROFILES_INDEX_FILE);
        if !index_path.exists() {
            return Ok(Vec::new()); // No profiles exist, not an error.
        }

        let content = fs::read_to_string(index_path).map_err(Error::from)?;
        if content.trim().is_empty() {
            return Ok(Vec::new());
        }

        serde_json::from_str(&content).map_err(Error::from)
    }

    /// Generates a new BIP-39 mnemonic phrase (seed words).
    ///
    /// This method is static and can be called without a loaded wallet.
    pub fn generate_mnemonic(word_count: u32, language: MnemonicLanguage) -> Result<String, Error> {
        generate_mnemonic(word_count as usize, language).map_err(|e| Error::Crypto(e.to_string()))
    }

    /// Returns the word list for a specific language.
    pub fn get_mnemonic_wordlist(language: MnemonicLanguage) -> Vec<&'static str> {
        crate::services::mnemonic::MnemonicProcessor::get_wordlist(language)
    }

    /// Validates a BIP-39 mnemonic phrase entered by the user.
    ///
    /// This method is static and can be called without a loaded wallet.
    pub fn validate_mnemonic(mnemonic: &str, language: MnemonicLanguage) -> Result<(), Error> {
        validate_mnemonic_phrase(mnemonic, language).map_err(|e| Error::Crypto(e.to_string()))
    }

    /// Creates a completely new user profile and wallet and stores it encrypted.
    ///
    /// This function derives an anonymous folder name from secrets, stores
    /// the wallet in this folder, and adds an entry to the central `profiles.json`.
    /// On success, the service transitions to the `Unlocked` state.
    ///
    /// # Arguments
    /// * `profile_name` - The human-readable name for the new profile. Must be unique.
    /// * `mnemonic` - The BIP-39 mnemonic phrase for generating master keys.
    /// * `passphrase` - An optional additional passphrase for the mnemonic.
    /// * `user_prefix` - An optional prefix for the `did:key`-based user ID.
    /// * `password` - The password used to encrypt the new wallet.
    #[allow(clippy::too_many_arguments)]
    pub fn create_profile(
        &mut self,
        profile_name: &str,
        mnemonic: &str,
        passphrase: Option<&str>,
        user_prefix: Option<&str>,
        password: &str,
        language: MnemonicLanguage,
        local_instance_id: String,
        retain_mnemonic: bool,
    ) -> Result<(), Error> {
        let mut profiles = self.list_profiles()?;
        if profiles.iter().any(|p| p.profile_name == profile_name) {
            return Err(Error::ProfileAlreadyExists(format!(
                "A profile with the name '{}' already exists.",
                profile_name
            )));
        }

        let folder_name = Self::derive_folder_name(mnemonic, passphrase, user_prefix);
        let profile_path = self.base_storage_path.join(&folder_name);

        // --- SECURITY GUARD: Detect bad instance_id storage ---
        self.check_instance_id_trap(&profile_path)?;

        if profile_path.exists() {
            return Err(Error::ProfileAlreadyExists(
                "A profile with these secrets already exists (folder collision).".to_string(),
            ));
        }

        let mut storage = FileStorage::new(profile_path);
        let mut create_guard = crate::storage::WalletLockGuard::new(&storage)?;

        let (mut wallet, identity) = Wallet::new_from_mnemonic(
            mnemonic,
            passphrase,
            user_prefix,
            language,
            local_instance_id.clone(),
            retain_mnemonic,
        )?;

        wallet.save(&mut storage, &identity, &AuthMethod::Password(password))?;

        // --- WALLET SEAL: Create initial seal (Epoch 0) ---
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
        let initial_seal = WalletSeal::create_initial(
            &identity.user_id,
            &identity,
            &genesis_hash,
            &local_instance_id,
        )?;

        let initial_hash = initial_seal.compute_hash()?;
        let seal_record = LocalSealRecord {
            seal: initial_seal,
            sync_status: SyncStatus::PendingUpload,
            lock_reason: None,
            recent_seal_hashes: vec![initial_hash],
        };
        storage.save_seal(&AuthMethod::Password(password), &seal_record)?;
        let initial_hashes = storage.get_all_item_hashes()?;
        let initial_integrity =
            StorageIntegrityRecord::create_record(&identity, &seal_record.seal, initial_hashes)?;
        storage.save_integrity(&initial_integrity)?;
        // --- WALLET SEAL END ---

        // Acquire lock
        storage.lock()?;
        create_guard.keep_session_lock();
        storage.adopt_session_lock();
        drop(create_guard);

        // Add the new profile to the index file
        profiles.push(ProfileInfo {
            profile_name: profile_name.to_string(),
            folder_name,
        });
        let updated_index = serde_json::to_string_pretty(&profiles)?;
        write_profiles_index_atomic(&self.base_storage_path, &updated_index)?;

        self.install_unlocked_state(AppState::Unlocked {
            storage,
            wallet,
            identity,
            session_cache: None,
            base_access_mode: AccessMode::Full,
        });

        // BUG-FIX: Initialize the "session anchor" (excluded from WalletSeal/StorageIntegrityRecord).
        self.save_encrypted_data("__storage_session_anchor", b"init", Some(password))?;

        Ok(())
    }

    /// Unlocks an existing wallet and loads it into memory.
    ///
    /// # Arguments
    /// * `folder_name` - The anonymous folder name of the profile to load.
    /// * `password` - The password to decrypt the wallet.
    ///
    /// # Errors
    /// Fails if the profile does not exist, password is incorrect, or
    /// wallet files cannot be read.
    fn validate_profile_folder_name(folder_name: &str) -> Result<(), Error> {
        if folder_name.is_empty()
            || folder_name == "."
            || folder_name.contains('/')
            || folder_name.contains('\\')
            || folder_name.contains("..")
            || folder_name.contains('\0')
        {
            return Err(Error::ProfileNotFound(
                "Invalid profile folder name.".to_string(),
            ));
        }
        Ok(())
    }

    pub fn login(
        &mut self,
        folder_name: &str,
        password: &str,
        cleanup_on_login: bool,
        local_instance_id: String,
    ) -> Result<(), Error> {
        Self::validate_profile_folder_name(folder_name)?;
        let profile_path = self.base_storage_path.join(folder_name);
        if !profile_path.exists() {
            return Err(Error::ProfileNotFound(
                "Profile directory not found.".to_string(),
            ));
        }

        // --- SECURITY GUARD: Detect bad instance_id storage ---
        self.check_instance_id_trap(&profile_path)?;

        let mut storage = FileStorage::new(profile_path);

        // Lock before recovery, authentication gates, or wallet reads.
        let mut login_guard = crate::storage::WalletLockGuard::new(&storage)?;
        storage.recover_wallet_transaction(&AuthMethod::Password(password))?;

        let (mut wallet, identity) = Wallet::load(
            &storage,
            &AuthMethod::Password(password),
            local_instance_id.clone(),
        )
        .map_err(|e| Error::Crypto(format!("Login failed (check password): {}", e)))?;

        // --- WALLET SEAL: Load seal and verify RAW state hash ---
        Self::verify_seal_on_login(&storage, password, &local_instance_id)?;
        // --- WALLET SEAL: Pre-Check END ---

        // --- EVENT FLUSH ---
        if !wallet.pending_events.is_empty() {
            wallet.save(&mut storage, &identity, &AuthMethod::Password(password))?;
        }

        if cleanup_on_login {
            // Before cleaning up, check integrity.
            let auth = AuthMethod::Password(password);
            let integrity_record = storage.load_integrity().unwrap_or(None);
            let seal_record = storage.load_seal(&auth).unwrap_or(None);
            let hashes = storage.get_all_item_hashes().unwrap_or_default();

            let is_valid = match (integrity_record, seal_record) {
                (Some(ir), Some(ref s)) => {
                    matches!(
                        ir.verify(&s.seal, hashes, &identity.user_id),
                        Ok(crate::models::storage_integrity::IntegrityReport::Valid)
                    )
                }
                (None, _) => true, // Migration: we allow cleanup.
                _ => false,
            };

            if is_valid {
                let report =
                    wallet.run_storage_cleanup(None, super::DEFAULT_ARCHIVE_GRACE_PERIOD_YEARS)?;

                if report.expired_fingerprints_removed > 0
                    || report.limit_based_fingerprints_removed > 0
                    || report.archived_items_removed > 0
                {
                    wallet.save(&mut storage, &identity, &auth)?;

                    let new_hashes = storage.get_all_item_hashes().unwrap_or_default();
                    let seal = storage.load_seal(&auth).unwrap_or(None).map(|s| s.seal);
                    if let Some(s) = seal
                        && let Ok(ir) =
                            StorageIntegrityRecord::create_record(&identity, &s, new_hashes)
                    {
                        storage.save_integrity(&ir)?;
                    }
                }
            } else {
                eprintln!(
                    "Skipping storage cleanup during login because integrity is compromised."
                );
            }
        }

        // --- WALLET SEAL: Initialize seal for new wallets if not present ---
        Self::initialize_seal_if_missing(&mut storage, &wallet, &identity, password)?;
        // --- WALLET SEAL END ---

        // Acquire lock
        storage.lock()?;
        login_guard.keep_session_lock();
        storage.adopt_session_lock();
        drop(login_guard);

        self.install_unlocked_state(AppState::Unlocked {
            storage,
            wallet,
            identity,
            session_cache: None,
            base_access_mode: AccessMode::Full,
        });

        // BUG-FIX: Initialize the "session anchor". (See create_profile)
        // This ensures that Mode A / Mode B operations work after a
        // login.
        let _ = self.save_encrypted_data("__storage_session_anchor", b"init", Some(password));

        Ok(())
    }

    /// Recovers a wallet using the mnemonic phrase and sets a new password.
    ///
    /// # Arguments
    /// * `folder_name` - The anonymous folder name of the profile to recover.
    /// * `mnemonic` - The mnemonic phrase for wallet recovery.
    /// * `passphrase` - Optional passphrase used during creation.
    /// * `new_password` - The new password with which to encrypt the wallet.
    pub fn recover_wallet_and_set_new_password(
        &mut self,
        folder_name: &str,
        mnemonic: &str,
        passphrase: Option<&str>,
        new_password: &str,
        language: MnemonicLanguage,
        local_instance_id: String,
    ) -> Result<(), Error> {
        Self::validate_profile_folder_name(folder_name)?;
        let profile_path = self.base_storage_path.join(folder_name);
        if !profile_path.exists() {
            return Err(Error::ProfileNotFound(
                "Profile directory not found.".to_string(),
            ));
        }

        // --- SECURITY GUARD: Detect bad instance_id storage ---
        self.check_instance_id_trap(&profile_path)?;

        let mut storage = FileStorage::new(profile_path);

        let mut recovery_guard = crate::storage::WalletLockGuard::new(&storage)?;
        let recovery_auth = AuthMethod::Mnemonic(mnemonic, passphrase, language);
        storage.recover_wallet_transaction(&recovery_auth)?;

        // 1. Load the wallet with the mnemonic phrase (opens the "second lock").
        let auth_method = AuthMethod::Mnemonic(mnemonic, passphrase, language);
        let (mut wallet, identity) =
            Wallet::load(&storage, &auth_method, local_instance_id.clone()).map_err(|e| {
                Error::Crypto(format!(
                    "Recovery failed (check mnemonic phrase and passphrase): {}",
                    e
                ))
            })?;

        // --- EVENT FLUSH ---
        if !wallet.pending_events.is_empty() {
            // Note: We still use mnemonic auth here because the new password
            // is only set in the next step.
            wallet.save(&mut storage, &identity, &auth_method)?;
        }

        // 2. Reset the password by opening the mnemonic lock and rewriting the password lock.
        Wallet::reset_password(&mut storage, &identity, new_password)?;

        // --- WALLET SEAL: Initiate new epoch (Recovery) ---
        {
            let auth_for_seal = AuthMethod::Password(new_password);
            let existing_seal = storage.load_seal(&auth_for_seal).ok().flatten();

            let merkle_root =
                crate::models::seal::calculate_voucher_merkle_root(&wallet.voucher_store.vouchers);
            let own_fp_hash = crate::storage::seal_service::SealService::calculate_state_hash(
                &wallet.own_fingerprints,
            )?;
            let next_epoch = existing_seal
                .as_ref()
                .map_or(1, |r| (r.seal.payload.epoch as u64) + 1);
            let comp_hash =
                crate::storage::seal_service::SealService::calculate_comprehensive_state_hash(
                    next_epoch,
                    0,
                    &merkle_root,
                    &own_fp_hash,
                );

            let recovered_seal = WalletSeal::recover_epoch(
                existing_seal.as_ref().map(|r| &r.seal),
                &identity.user_id,
                &identity,
                &comp_hash,
                &local_instance_id,
            )?;
            let mut recent_seal_hashes = existing_seal
                .as_ref()
                .map(|r| r.recent_seal_hashes.clone())
                .unwrap_or_default();

            let mut new_record = LocalSealRecord {
                seal: recovered_seal.clone(),
                sync_status: SyncStatus::PendingUpload,
                lock_reason: None, // Recovery lifts any fork/lock reason!
                recent_seal_hashes: Vec::new(),
            };
            new_record.recent_seal_hashes = std::mem::take(&mut recent_seal_hashes);
            if new_record.recent_seal_hashes.is_empty() {
                if let Some(prev) = existing_seal.as_ref() {
                    new_record.push_seal_hash(prev.seal.compute_hash()?);
                }
            }
            new_record.push_seal_hash(recovered_seal.compute_hash()?);
            storage.save_seal(&auth_for_seal, &new_record)?;

            // --- INTEGRITY UPDATE ---
            // After recovering the seal, we must update the Integrity Record,
            // since seal.enc has changed. Otherwise, the next login will warn of tampering.
            let item_hashes = storage.get_all_item_hashes()?;
            let integrity_record =
                StorageIntegrityRecord::create_record(&identity, &new_record.seal, item_hashes)?;

            storage.save_integrity(&integrity_record)?;
        }
        // --- WALLET SEAL END ---

        // Acquire lock
        storage.lock()?;
        recovery_guard.keep_session_lock();
        storage.adopt_session_lock();
        drop(recovery_guard);

        self.install_unlocked_state(AppState::Unlocked {
            storage,
            wallet,
            identity,
            session_cache: None,
            base_access_mode: AccessMode::Full,
        });

        Ok(())
    }

    /// Locks the wallet and removes sensitive data (private key, session key) from memory.
    ///
    /// Resets state back to `Locked`. This operation cannot fail.
    pub fn logout(&mut self) {
        if let AppState::Unlocked { storage, .. } = &self.state {
            let _ = storage.unlock(); // Ignore errors during unlock
        }
        self.state = AppState::Locked;
    }

    /// Activates the "remember password" feature for a specified duration (in seconds).
    ///
    /// Verifies the password, derives the storage key, and keeps it in memory.
    /// This is the prerequisite for performing actions without re-entering password.
    ///
    /// # Arguments
    /// * `password` - Password for verification and key derivation.
    /// * `duration_seconds` - Session duration in seconds.
    pub fn unlock_session(&mut self, password: &str, duration_seconds: u64) -> Result<(), Error> {
        match &mut self.state {
            AppState::Unlocked {
                storage,
                wallet: _,
                identity: _,
                session_cache,
                base_access_mode,
            } => {
                if *base_access_mode != AccessMode::Full {
                    return Err(Error::App(crate::error::AppError::InsufficientAccessMode {
                        required: AccessMode::Full.as_str().to_string(),
                        current: base_access_mode.as_str().to_string(),
                    }));
                }
                // Verify the password by trying to derive the session key
                let session_key = storage.derive_key_for_session(password)?;

                // Test whether the derived key is valid by using it
                // to decrypt the encrypted file key.
                // This validates that the password was correct.
                storage.test_session_key(&session_key)?;

                if duration_seconds == 0 {
                    *session_cache = None;
                } else {
                    *session_cache = Some(super::SessionCache {
                        session_key,
                        granted_mode: AccessMode::Full,
                        session_duration: Duration::from_secs(duration_seconds),
                        last_activity: Instant::now(),
                    });
                }

                Ok(())
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Unlocks a secondary session cache (e.g. for PIN-authenticated `DailyPay` or `ReceiveOnly` sessions).
    pub fn unlock_secondary_session(
        &mut self,
        secondary_secret: &str,
        duration_seconds: u64,
    ) -> Result<(), Error> {
        match &mut self.state {
            AppState::Unlocked {
                storage,
                identity,
                session_cache,
                base_access_mode,
                ..
            } => {
                if *base_access_mode == AccessMode::Full {
                    return Err(Error::App(crate::error::AppError::InsufficientAccessMode {
                        required: AccessMode::Full.as_str().to_string(),
                        current: AccessMode::DailyPay.as_str().to_string(),
                    }));
                }
                let session_key = storage.derive_secondary_key_for_session(secondary_secret)?;
                storage.test_secondary_session_key(&session_key)?;
                let scope = storage.load_secondary_scope(
                    &AuthMethod::SecondarySessionKey(session_key),
                    &identity.user_id,
                )?;
                let granted_mode = AccessMode::from(scope);
                if *base_access_mode != AccessMode::Full {
                    identity.clear_mnemonic_cache();
                }
                if duration_seconds == 0 {
                    *session_cache = None;
                } else {
                    *session_cache = Some(super::SessionCache {
                        session_key,
                        granted_mode,
                        session_duration: Duration::from_secs(duration_seconds),
                        last_activity: Instant::now(),
                    });
                }
                Ok(())
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Returns `true` if a secondary auth slot (`.secondary_auth.json`) exists for `folder_name`.
    pub fn has_secondary_auth(&self, folder_name: &str) -> Result<bool, Error> {
        Self::validate_profile_folder_name(folder_name)?;
        let profile_path = self.base_storage_path.join(folder_name);
        if !profile_path.exists() {
            return Err(Error::ProfileNotFound(
                "Profile directory not found.".to_string(),
            ));
        }
        Ok(FileStorage::new(profile_path).has_secondary_slot())
    }

    /// Configures or replaces the secondary authentication secret and permission scope.
    /// Requires the profile to be unlocked and freshly verifies `master_password` against disk.
    pub fn enable_secondary_auth(
        &mut self,
        master_password: &str,
        secondary_secret: &str,
        scope: SecondaryScope,
    ) -> Result<(), Error> {
        match &mut self.state {
            AppState::Unlocked {
                storage, identity, ..
            } => storage
                .enable_secondary_auth(master_password, secondary_secret, scope, &identity.user_id)
                .map_err(Error::from),
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Removes the local secondary authentication slot after freshly verifying `master_password`.
    pub fn disable_secondary_auth(&mut self, master_password: &str) -> Result<(), Error> {
        if let AppState::Unlocked {
            storage,
            session_cache,
            base_access_mode,
            ..
        } = &mut self.state
        {
            storage.disable_secondary_auth(master_password)?;
            *base_access_mode = AccessMode::Full;
            if session_cache.as_ref().is_some_and(|c| c.is_secondary()) {
                *session_cache = None;
            }
            Ok(())
        } else {
            Err(Error::WalletLocked)
        }
    }

    /// Unconditionally wipes the local secondary authentication slot (`.secondary_auth.json`)
    /// for `folder_name` (e.g. after 5 failed PIN attempts while locked).
    pub fn wipe_secondary_auth_slot(&mut self, folder_name: &str) -> Result<bool, Error> {
        Self::validate_profile_folder_name(folder_name)?;
        let profile_path = self.base_storage_path.join(folder_name);
        if !profile_path.exists() {
            return Err(Error::ProfileNotFound(
                "Profile directory not found.".to_string(),
            ));
        }
        let mut storage = FileStorage::new(profile_path);
        let _guard = crate::storage::WalletLockGuard::new(&storage)?;
        storage.wipe_secondary_auth_slot().map_err(Error::from)
    }

    /// Unlocks an existing wallet using the secondary authentication credential (e.g. PIN secret).
    /// Returns the granted [`AccessMode`] (`DailyPay` or `ReceiveOnly`). Mnemonic entropy stays
    /// cryptographically inaccessible on disk (`identity.mnemonic_entropy == None`).
    pub fn login_with_secondary(
        &mut self,
        folder_name: &str,
        secondary_secret: &str,
        cleanup_on_login: bool,
        local_instance_id: String,
    ) -> Result<AccessMode, Error> {
        Self::validate_profile_folder_name(folder_name)?;
        let profile_path = self.base_storage_path.join(folder_name);
        if !profile_path.exists() {
            return Err(Error::ProfileNotFound(
                "Profile directory not found.".to_string(),
            ));
        }

        self.check_instance_id_trap(&profile_path)?;

        let mut storage = FileStorage::new(profile_path);
        let mut login_guard = crate::storage::WalletLockGuard::new(&storage)?;
        let auth = AuthMethod::Secondary(secondary_secret);
        storage.recover_wallet_transaction(&auth)?;

        let (mut wallet, identity) = Wallet::load(&storage, &auth, local_instance_id.clone())
            .map_err(|e| Error::Crypto(format!("Secondary login failed: {}", e)))?;

        Self::verify_seal_on_login_with_auth(&storage, &auth, &local_instance_id)?;

        let scope = storage.load_secondary_scope(&auth, &identity.user_id)?;
        let granted_mode = AccessMode::from(scope);

        if !wallet.pending_events.is_empty() {
            wallet.save(&mut storage, &identity, &auth)?;
        }

        if cleanup_on_login {
            let integrity_record = storage.load_integrity().unwrap_or(None);
            let seal_record = storage.load_seal(&auth).unwrap_or(None);
            let hashes = storage.get_all_item_hashes().unwrap_or_default();

            let is_valid = match (integrity_record, seal_record) {
                (Some(ir), Some(ref s)) => matches!(
                    ir.verify(&s.seal, hashes, &identity.user_id),
                    Ok(crate::models::storage_integrity::IntegrityReport::Valid)
                ),
                (None, _) => true,
                _ => false,
            };

            if is_valid {
                let report =
                    wallet.run_storage_cleanup(None, super::DEFAULT_ARCHIVE_GRACE_PERIOD_YEARS)?;

                if report.expired_fingerprints_removed > 0
                    || report.limit_based_fingerprints_removed > 0
                    || report.archived_items_removed > 0
                {
                    wallet.save(&mut storage, &identity, &auth)?;

                    let new_hashes = storage.get_all_item_hashes().unwrap_or_default();
                    let seal = storage.load_seal(&auth).unwrap_or(None).map(|s| s.seal);
                    if let Some(s) = seal
                        && let Ok(ir) =
                            StorageIntegrityRecord::create_record(&identity, &s, new_hashes)
                    {
                        storage.save_integrity(&ir)?;
                    }
                }
            } else {
                eprintln!(
                    "Skipping storage cleanup during secondary login because integrity is compromised."
                );
            }
        }

        Self::initialize_seal_if_missing_with_auth(&mut storage, &wallet, &identity, &auth)?;

        storage.lock()?;
        login_guard.keep_session_lock();
        storage.adopt_session_lock();
        drop(login_guard);

        self.install_unlocked_state(AppState::Unlocked {
            storage,
            wallet,
            identity,
            session_cache: None,
            base_access_mode: granted_mode,
        });

        let _ =
            self.save_encrypted_data("__storage_session_anchor", b"init", Some(secondary_secret));

        Ok(granted_mode)
    }

    /// Validates `master_password` freshly against `profile.enc` and optionally grants a timed
    /// `AccessMode::Full` session cache (`duration_seconds > 0`).
    ///
    /// Never overwrites `base_access_mode` and never keeps `mnemonic_entropy` cached in RAM for
    /// secondary sessions (`export_mnemonic` loads freshly from disk). When `duration_seconds == 0`,
    /// any existing session cache is cleared (`None`) so privileged actions must pass `Some(password)`.
    pub fn elevate_session(
        &mut self,
        master_password: &str,
        duration_seconds: u64,
    ) -> Result<(), Error> {
        match &mut self.state {
            AppState::Unlocked {
                storage,
                identity,
                session_cache,
                base_access_mode,
                ..
            } => {
                storage.verify_password(master_password)?;
                if *base_access_mode != AccessMode::Full {
                    identity.clear_mnemonic_cache();
                }

                if duration_seconds > 0 {
                    let session_key = storage.derive_key_for_session(master_password)?;
                    storage.test_session_key(&session_key)?;
                    *session_cache = Some(super::SessionCache {
                        session_key,
                        granted_mode: AccessMode::Full,
                        session_duration: Duration::from_secs(duration_seconds),
                        last_activity: Instant::now(),
                    });
                } else {
                    *session_cache = None;
                }
                Ok(())
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    /// Deactivates the "remember password" feature immediately and clears the cached storage key from RAM.
    ///
    /// `AppService` remains `Unlocked` (read access works), demotes any temporary `Full` step-up back to
    /// `base_access_mode`, and clears any cached mnemonic entropy on secondary sessions.
    pub fn lock_session(&mut self) {
        if let AppState::Unlocked {
            session_cache,
            identity,
            base_access_mode,
            ..
        } = &mut self.state
        {
            *session_cache = None;
            if *base_access_mode != AccessMode::Full {
                identity.clear_mnemonic_cache();
            }
        }
    }

    /// Resets the inactivity timer of the "remember password" session.
    ///
    /// Ideal to call on UI activity (clicks, mouse movement) so the session does not expire while the user is active.
    ///
    /// # Returns
    /// * `Ok(())` - If the session was active and was successfully extended.
    /// * `Err(...)` - If the session was already expired (will be locked), no session is active, or wallet is locked.
    pub fn refresh_session_activity(&mut self) -> Result<(), Error> {
        if let AppState::Unlocked {
            session_cache,
            identity,
            base_access_mode,
            ..
        } = &mut self.state
        {
            // Check if a session exists at all
            if let Some(cache) = session_cache {
                // BUGFIX: Validate if the session is physically expired
                if cache.is_expired() {
                    // Session expired: Clear cache, wipe any secondary mnemonic cache, and return error
                    *session_cache = None;
                    if *base_access_mode != AccessMode::Full {
                        identity.clear_mnemonic_cache();
                    }
                    return Err(Error::SessionExpired("Session expired.".to_string()));
                } else {
                    // Session valid: Renew timer.
                    cache.last_activity = Instant::now();
                    return Ok(());
                }
            }
            return Err(Error::SessionNotActive(
                "No active session to refresh.".to_string(),
            ));
        }
        Err(Error::WalletLocked)
    }

    /// Forces binding of the wallet to the current device (handover).
    /// Called when login fails due to `DeviceMismatch`.
    pub fn handover_to_this_device(
        &mut self,
        folder_name: &str,
        password: &str,
        local_instance_id: String,
    ) -> Result<(), Error> {
        Self::validate_profile_folder_name(folder_name)?;
        let profile_path = self.base_storage_path.join(folder_name);
        if !profile_path.exists() {
            return Err(Error::ProfileNotFound(
                "Profile directory not found.".to_string(),
            ));
        }

        self.check_instance_id_trap(&profile_path)?;

        let mut storage = FileStorage::new(profile_path);
        let mut handover_guard = crate::storage::WalletLockGuard::new(&storage)?;
        let auth = AuthMethod::Password(password);
        storage.recover_wallet_transaction(&auth)?;

        // 1. Load wallet
        let (mut wallet, identity) = Wallet::load(&storage, &auth, local_instance_id.clone())
            .map_err(|e| Error::Crypto(format!("Loading for handover failed: {}", e)))?;

        if !wallet.pending_events.is_empty() {
            wallet.save(&mut storage, &identity, &auth)?;
        }

        // 2. Perform handover – pure in-memory, persistence owned by FileStorage
        let old_record = storage
            .load_seal(&auth)
            .map_err(|e| Error::Crypto(format!("Loading seal for handover failed: {}", e)))?
            .ok_or(Error::RequiresSealRecovery)?;
        let new_seal = wallet.force_device_handover(&identity, Some(&old_record.seal))?;
        let new_seal_hash = new_seal.compute_hash()?;

        let mut new_record = crate::models::seal::LocalSealRecord {
            seal: new_seal.clone(),
            sync_status: crate::models::seal::SyncStatus::PendingUpload,
            lock_reason: None,
            recent_seal_hashes: old_record.recent_seal_hashes,
        };
        if new_record.recent_seal_hashes.is_empty() {
            new_record.push_seal_hash(old_record.seal.compute_hash()?);
        }
        new_record.push_seal_hash(new_seal_hash);
        storage
            .save_seal(&auth, &new_record)
            .map_err(|e| Error::Crypto(format!("Saving new seal failed: {}", e)))?;

        // --- INTEGRITY UPDATE ---
        let item_hashes = storage.get_all_item_hashes()?;
        let integrity_record =
            StorageIntegrityRecord::create_record(&identity, &new_seal, item_hashes)?;

        storage.save_integrity(&integrity_record)?;

        // 3. Perform login
        storage.lock()?;
        handover_guard.keep_session_lock();
        storage.adopt_session_lock();
        drop(handover_guard);

        self.install_unlocked_state(AppState::Unlocked {
            storage,
            wallet,
            identity,
            session_cache: None,
            base_access_mode: AccessMode::Full,
        });

        let _ = self.save_encrypted_data("__storage_session_anchor", b"init", Some(password));

        Ok(())
    }

    /// Checks whether the app developer stored `instance_id` insecurely as a file.
    /// Also check the parent directory to catch typical Tauri/Electron AppData folders.
    fn check_instance_id_trap(&self, profile_path: &Path) -> Result<(), Error> {
        let mut bad_paths = vec![
            self.base_storage_path.join("instance_id"),
            profile_path.join("instance_id"),
        ];

        // Also check the parent directory
        if let Some(parent) = self.base_storage_path.parent() {
            bad_paths.push(parent.join("instance_id"));
        }

        for path in bad_paths {
            if path.exists() {
                return Err(crate::Error::App(
                    crate::error::AppError::SecurityViolation {
                        reason: "CRITICAL SECURITY VIOLATION: instance_id stored in wallet dir"
                            .to_string(),
                    },
                ));
            }
        }
        Ok(())
    }

    /// Permanently deletes a user profile from the device.
    /// Requires password confirmation and holds `WalletLockGuard` across the entire operation.
    pub fn delete_profile(&mut self, folder_name: &str, password: &str) -> Result<(), Error> {
        Self::validate_profile_folder_name(folder_name)?;
        let profile_path = self.base_storage_path.join(folder_name);
        if !profile_path.exists() {
            return Err(Error::ProfileNotFound(
                "Profile directory not found.".to_string(),
            ));
        }

        let was_active = self.is_active_profile(folder_name);

        // 1. Acquire exclusive wallet lock before password verification, index update, or deletion.
        let storage = FileStorage::new(profile_path.clone());
        let wallet_lock = WalletLockGuard::new(&storage)?;
        let auth = AuthMethod::Password(password);

        // 2. Verify password against encrypted wallet files on disk.
        let _ = Wallet::load(&storage, &auth, "password_check".to_string()).map_err(|e| {
            Error::Crypto(format!(
                "Password verification failed (check password): {}",
                e
            ))
        })?;

        // 3. Remove profile from the index (profiles.json) atomically.
        let mut profiles = self.list_profiles()?;
        let original_len = profiles.len();
        profiles.retain(|p| p.folder_name != folder_name);

        if profiles.len() == original_len {
            return Err(Error::ProfileNotFound(
                "Profile not found in index.".to_string(),
            ));
        }

        let updated_index = serde_json::to_string_pretty(&profiles)?;
        write_profiles_index_atomic(&self.base_storage_path, &updated_index)?;

        // 4. Physically delete directory while holding lock (Windows drops handle before dir removal).
        #[cfg(not(windows))]
        {
            fs::remove_dir_all(&profile_path).map_err(Error::from)?;
            drop(wallet_lock);
        }
        #[cfg(windows)]
        {
            for entry in fs::read_dir(&profile_path).map_err(Error::from)? {
                let entry = entry.map_err(Error::from)?;
                if entry.file_name() == ".wallet.transaction.lock" {
                    continue;
                }
                let path = entry.path();
                if path.is_dir() {
                    fs::remove_dir_all(&path).map_err(Error::from)?;
                } else {
                    fs::remove_file(&path).map_err(Error::from)?;
                }
            }
            drop(wallet_lock);
            fs::remove_dir_all(&profile_path).map_err(Error::from)?;
        }

        if was_active {
            self.state = AppState::Locked;
        }

        Ok(())
    }

    /// Verifies profile password and returns the user ID (DID).
    /// Useful for security confirmations before critical actions (such as deletion).
    pub fn get_profile_id_with_password(
        &self,
        folder_name: &str,
        password: &str,
    ) -> Result<String, Error> {
        Self::validate_profile_folder_name(folder_name)?;
        let profile_path = self.base_storage_path.join(folder_name);
        if !profile_path.exists() {
            return Err(Error::ProfileNotFound(
                "Profile directory not found.".to_string(),
            ));
        }

        let storage = FileStorage::new(profile_path);
        let auth = AuthMethod::Password(password);

        // Try to load the wallet to get the identity.
        let (_, identity) = Wallet::load(&storage, &auth, "password_check".to_string())
            .map_err(|e| Error::Crypto(format!("Password verification failed: {}", e)))?;

        Ok(identity.user_id.clone())
    }

    /// Loads the event history of the wallet (BFF query).
    ///
    /// **Note Architecture/API:** Since this query updates the session timer (sliding window),
    /// it requires a mutable reference (`&mut self`). If the `AppService`
    /// is behind an `RwLock`, a write lock must be requested for this query!
    pub fn get_event_history(
        &mut self,
        offset: usize,
        limit: usize,
        password: Option<&str>,
    ) -> Result<Vec<crate::models::wallet_event::WalletEvent>, Error> {
        let session_auth = if password.is_none() {
            Some(self.get_session_auth_method()?)
        } else {
            None
        };

        match &self.state {
            AppState::Unlocked {
                storage,
                wallet,
                session_cache,
                base_access_mode,
                ..
            } => {
                let auth = match session_auth {
                    Some(a) => a,
                    None => Self::resolve_auth_method_for_state(
                        password,
                        session_cache,
                        *base_access_mode,
                        storage,
                    )?,
                };
                wallet.get_event_history(storage, &auth, offset, limit)
            }
            AppState::Locked => Err(Error::WalletLocked),
        }
    }

    // --- Profile Management (from app_profile_handler) ---

    /// Updates the public profile of the wallet owner.
    ///
    /// The update is followed by an automatic save. To allow this, either an active
    /// session must be present, or a password must be provided.
    pub fn update_public_profile(
        &mut self,
        profile: PublicProfile,
        password: Option<&str>,
    ) -> Result<(), AppFacadeError> {
        self.update_public_profile_with_companions(profile, Vec::new(), password)
    }

    /// Atomically updates the wallet's `PublicProfile` together with companion encrypted blobs
    /// inside a single undo-journaled transaction and seal update.
    pub fn update_public_profile_with_companions(
        &mut self,
        profile: PublicProfile,
        companion_blobs: Vec<(String, Vec<u8>)>,
        password: Option<&str>,
    ) -> Result<(), AppFacadeError> {
        self.require_access_mode(AccessMode::Full, password)?;
        self.with_transactional_mut(password, |temp_wallet, _, _, _| {
            temp_wallet.profile.first_name = profile.first_name;
            temp_wallet.profile.last_name = profile.last_name;
            temp_wallet.profile.organization = profile.organization;
            temp_wallet.profile.community = profile.community;
            temp_wallet.profile.address = profile.address;
            temp_wallet.profile.gender = profile.gender;
            temp_wallet.profile.email = profile.email;
            temp_wallet.profile.phone = profile.phone;
            temp_wallet.profile.coordinates = profile.coordinates;
            temp_wallet.profile.url = profile.url;
            temp_wallet.profile.service_offer = profile.service_offer;
            temp_wallet.profile.needs = profile.needs;
            temp_wallet.profile.picture_url = profile.picture_url;

            if companion_blobs.is_empty() {
                TransactionOutcome::Commit(())
            } else {
                TransactionOutcome::CommitWithCompanionBlobs((), companion_blobs)
            }
        })
    }

    /// Exports the retained mnemonic phrase after freshly validating the supplied password
    /// against the on-disk encrypted profile container.
    ///
    /// # Security Invariant
    /// Verifies `password` freshly against `profile.enc` on disk rather than trusting
    /// cached session state alone.
    ///
    /// # Returns
    /// - `Ok(Some((phrase, language, has_bip39_passphrase)))` if mnemonic entropy was retained.
    /// - `Ok(None)` if `retain_mnemonic` was set to false during profile creation.
    /// - `Err(Error::WalletLocked)` if wallet is not currently unlocked.
    /// - `Err(Error::Storage(StorageError::AuthenticationFailed))` if password verification fails.
    pub fn export_mnemonic(
        &self,
        password: &str,
    ) -> Result<Option<(String, MnemonicLanguage, bool)>, Error> {
        let storage = match &self.state {
            AppState::Unlocked { storage, .. } => storage,
            AppState::Locked => return Err(Error::WalletLocked),
        };

        // Freshly verify master password against profile.enc and decrypt isolated vault.
        // Secondary credentials (PINs) can never decrypt this vault.
        let vault = storage.load_mnemonic_vault_with_password(password)?;

        match (&vault.mnemonic_entropy, vault.mnemonic_language) {
            (Some(entropy), Some(lang)) => {
                let phrase =
                    crate::services::mnemonic::MnemonicProcessor::from_entropy(entropy, lang)
                        .map_err(|e| Error::Crypto(e.to_string()))?;
                Ok(Some((phrase, lang, vault.has_bip39_passphrase)))
            }
            _ => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{ACTORS, setup_service_with_profile};
    use tempfile::tempdir;

    #[test]
    fn test_k2_and_h2_delete_profile_locks_and_resets_active_session() {
        let dir = tempdir().unwrap();
        let (mut app, profile) =
            setup_service_with_profile(dir.path(), &ACTORS.alice, "DelActive", "pw123");
        assert!(app.is_wallet_unlocked());
        assert!(app.is_active_profile(&profile.folder_name));

        // 1. K2: Contended transaction lock on target folder blocks delete_profile.
        let tx_lock_path = dir
            .path()
            .join(&profile.folder_name)
            .join(".wallet.transaction.lock");
        let held_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&tx_lock_path)
            .unwrap();
        held_file.try_lock().unwrap();

        let lock_err = app
            .delete_profile(&profile.folder_name, "pw123")
            .unwrap_err();
        assert!(matches!(lock_err, Error::Storage(_)));
        assert!(dir.path().join(&profile.folder_name).exists());
        assert!(app.is_wallet_unlocked());
        drop(held_file);

        // 2. H2: Deleting the active profile removes dir/index and transitions Core to Locked.
        app.delete_profile(&profile.folder_name, "pw123").unwrap();
        assert!(!dir.path().join(&profile.folder_name).exists());
        assert!(app.list_profiles().unwrap().is_empty());
        assert!(!app.is_wallet_unlocked());
        assert!(!app.is_active_profile(&profile.folder_name));
    }
}
