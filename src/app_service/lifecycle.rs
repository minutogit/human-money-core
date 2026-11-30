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
use crate::services::mnemonic::MnemonicLanguage;
use crate::storage::{AccessMode, AuthMethod, FileStorage, SecondaryScope, WalletLockGuard};
use crate::wallet::Wallet;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

const PROFILES_INDEX_FILE: &str = "profiles.json";
#[cfg(not(target_arch = "wasm32"))]
const PROFILES_INDEX_LOCK_FILE: &str = ".profiles.lock";
const MAX_PROFILE_NAME_CHARS: usize = 80;

#[cfg(not(target_arch = "wasm32"))]
static PROFILES_INDEX_PROCESS_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl AppService {
    /// Serializes read-modify-write operations on `profiles.json` across threads and processes.
    pub(crate) fn with_profiles_index_lock<T>(
        &self,
        f: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            use std::io::ErrorKind;
            let _proc_guard = PROFILES_INDEX_PROCESS_MUTEX
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());

            crate::storage::file_storage::create_dir_all_restricted(&self.base_storage_path)
                .map_err(Error::from)?;
            let lock_path = self.base_storage_path.join(PROFILES_INDEX_LOCK_FILE);
            match fs::symlink_metadata(&lock_path) {
                Ok(meta) if !meta.file_type().is_file() => {
                    return Err(crate::storage::StorageError::IntegrityViolation(format!(
                        "Refusing non-regular profiles lock file or symlink at {}",
                        lock_path.display()
                    ))
                    .into());
                }
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(Error::from(err)),
            }

            let mut opts = fs::OpenOptions::new();
            opts.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let lock_file = opts.open(&lock_path).map_err(Error::from)?;
            #[cfg(target_os = "android")]
            if let Err(err) = lock_file.lock() {
                if err.kind() != ErrorKind::Unsupported {
                    return Err(Error::from(err));
                }
            }
            #[cfg(not(target_os = "android"))]
            lock_file.lock().map_err(Error::from)?;
            // Hold `lock_file` and `_proc_guard` until `f()` completes.
            let res = f();
            drop(lock_file);
            res
        }
        #[cfg(target_arch = "wasm32")]
        {
            f()
        }
    }
    fn persist_lifecycle_wallet_and_seal(
        storage: &mut FileStorage,
        wallet: &mut Wallet,
        identity: &crate::models::profile::UserIdentity,
        auth: &AuthMethod<'_>,
    ) -> Result<(), Error> {
        let tx = storage.begin_wallet_transaction(auth)?;
        let res = (|| -> Result<(), Error> {
            wallet.save(storage, identity, auth)?;
            crate::storage::seal_service::SealService::persist_seal_for_wallet_state(
                storage, identity, auth, wallet,
            )?;
            tx.commit(storage)?;
            Ok(())
        })();
        if let Err(ref err) = res
            && !err.is_uncertain_outcome()
        {
            let _ = tx.abort(storage);
        }
        res
    }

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
        crate::storage::file_storage::create_dir_all_restricted(base_storage_path)
            .map_err(Error::from)?;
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
        crate::services::mnemonic::MnemonicProcessor::generate(word_count as usize, language)
    }

    /// Returns the word list for a specific language.
    pub fn get_mnemonic_wordlist(language: MnemonicLanguage) -> Vec<&'static str> {
        crate::services::mnemonic::MnemonicProcessor::get_wordlist(language)
    }

    /// Validates a BIP-39 mnemonic phrase entered by the user.
    ///
    /// This method is static and can be called without a loaded wallet.
    pub fn validate_mnemonic(mnemonic: &str, language: MnemonicLanguage) -> Result<(), Error> {
        crate::services::mnemonic::MnemonicProcessor::validate(mnemonic, language)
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
        if password.is_empty() {
            return Err(crate::storage::StorageError::EmptyPassword.into());
        }
        if local_instance_id.trim().is_empty() {
            return Err(Error::App(crate::error::AppError::InvariantViolation {
                message: "local_instance_id must not be empty".to_string(),
            }));
        }

        let profiles = self.list_profiles()?;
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

        let (mut wallet, identity) = Wallet::new_from_mnemonic(
            mnemonic,
            passphrase,
            user_prefix,
            language,
            local_instance_id.clone(),
            retain_mnemonic,
        )?;

        let mut storage = FileStorage::new(profile_path.clone());
        let mut create_guard = crate::storage::WalletLockGuard::new(&storage)?;

        let persist_res = (|| -> Result<(), Error> {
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

            let seal_record = LocalSealRecord {
                seal: initial_seal.clone(),
                sync_status: SyncStatus::PendingUpload,
                lock_reason: None,
                recent_seals: vec![initial_seal],
            };
            storage.save_seal(&AuthMethod::Password(password), &seal_record)?;
            let initial_hashes = storage.get_all_item_hashes()?;
            let initial_integrity = StorageIntegrityRecord::create_record(
                &identity,
                &seal_record.seal,
                initial_hashes,
            )?;
            storage.save_integrity(&initial_integrity)?;
            // --- WALLET SEAL END ---

            // Add the new profile to the index file under the profiles index lock.
            self.with_profiles_index_lock(|| {
                let mut current_profiles = self.list_profiles()?;
                if current_profiles
                    .iter()
                    .any(|p| p.profile_name == profile_name)
                {
                    return Err(Error::ProfileAlreadyExists(format!(
                        "A profile with the name '{}' already exists.",
                        profile_name
                    )));
                }
                current_profiles.push(ProfileInfo {
                    profile_name: profile_name.to_string(),
                    folder_name,
                });
                let updated_index = serde_json::to_string_pretty(&current_profiles)?;
                FileStorage::new(self.base_storage_path.clone())
                    .write_atomic(PROFILES_INDEX_FILE, updated_index.as_bytes())?;
                Ok(())
            })?;

            Ok(())
        })();

        if let Err(err) = persist_res {
            drop(create_guard);
            drop(storage);
            let _ = fs::remove_dir_all(&profile_path);
            return Err(err);
        }

        // Acquire lock
        storage.lock()?;
        create_guard.keep_session_lock();
        storage.adopt_session_lock();
        drop(create_guard);

        self.install_unlocked_state(AppState::Unlocked {
            storage,
            wallet,
            identity,
            session_cache: None,
            base_access_mode: AccessMode::Full,
        });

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
        let derived_pk = zeroize::Zeroizing::new(
            storage
                .derive_key_for_session(password)
                .map_err(|e| Error::Crypto(format!("Login failed (check password): {}", e)))?,
        );
        let auth = AuthMethod::SessionKey(*derived_pk);
        storage.recover_wallet_transaction(&auth)?;

        let (mut wallet, identity) = Wallet::load(&storage, &auth, local_instance_id.clone())
            .map_err(|e| Error::Crypto(format!("Login failed (check password): {}", e)))?;

        // --- WALLET SEAL: Load seal and verify RAW state hash ---
        Self::verify_seal_on_login_with_auth(&storage, &auth, &local_instance_id)?;
        // --- WALLET SEAL: Pre-Check END ---

        // --- EVENT FLUSH ---
        if !wallet.pending_events.is_empty() {
            Self::persist_lifecycle_wallet_and_seal(&mut storage, &mut wallet, &identity, &auth)?;
        }

        if cleanup_on_login {
            // Before cleaning up, verify integrity fail-closed.
            let is_valid = match (
                storage.load_integrity(),
                storage.load_seal(&auth),
                storage.get_all_item_hashes(),
            ) {
                (Ok(Some(ir)), Ok(Some(ref s)), Ok(hashes)) => matches!(
                    ir.verify(&s.seal, hashes, &identity.user_id),
                    Ok(crate::models::storage_integrity::IntegrityReport::Valid)
                ),
                _ => false,
            };

            if is_valid {
                let report =
                    wallet.run_storage_cleanup(None, super::DEFAULT_ARCHIVE_GRACE_PERIOD_YEARS)?;

                if report.expired_fingerprints_removed > 0
                    || report.limit_based_fingerprints_removed > 0
                    || report.archived_items_removed > 0
                {
                    Self::persist_lifecycle_wallet_and_seal(
                        &mut storage,
                        &mut wallet,
                        &identity,
                        &auth,
                    )?;
                }
            } else {
                eprintln!(
                    "Skipping storage cleanup during login because integrity is compromised."
                );
            }
        }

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

        Ok(())
    }

    /// Recovers a wallet using the mnemonic phrase and sets a new password, clearing any lock reason
    /// and advancing the seal epoch.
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
        self.recover_wallet_and_set_new_password_inner(
            folder_name,
            mnemonic,
            passphrase,
            new_password,
            language,
            local_instance_id,
            false,
        )
        .map(|_| ())
    }

    /// Resets the local profile password using mnemonic credentials inside an atomic wallet
    /// transaction while preserving any pre-existing `SealLockReason` (such as `ForkDetected` or
    /// `SupersededByHandover`) and its seal epoch without unlocking the wallet into memory.
    ///
    /// Returns `Ok(Some(lock_reason))` if a pre-existing seal lock was preserved on disk, or
    /// `Ok(None)` if no lock existed (in which case the profile is recovered and unlocked).
    pub fn reset_local_password_with_mnemonic(
        &mut self,
        folder_name: &str,
        mnemonic: &str,
        passphrase: Option<&str>,
        new_password: &str,
        language: MnemonicLanguage,
        local_instance_id: String,
    ) -> Result<Option<crate::models::seal::SealLockReason>, Error> {
        self.recover_wallet_and_set_new_password_inner(
            folder_name,
            mnemonic,
            passphrase,
            new_password,
            language,
            local_instance_id,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn recover_wallet_and_set_new_password_inner(
        &mut self,
        folder_name: &str,
        mnemonic: &str,
        passphrase: Option<&str>,
        new_password: &str,
        language: MnemonicLanguage,
        local_instance_id: String,
        preserve_lock_reason: bool,
    ) -> Result<Option<crate::models::seal::SealLockReason>, Error> {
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

        // 2. Load any pre-existing seal fail-closed BEFORE mutating password/profile so a corrupt
        // or tampered seal.enc cannot silently reset the epoch counter or drop a seal lock.
        let existing_seal = storage.load_seal(&auth_method)?;
        let preserved_lock_reason = if preserve_lock_reason {
            existing_seal.as_ref().and_then(|r| r.lock_reason.clone())
        } else {
            None
        };

        // 3. Wrap multi-file password reset, seal update, and integrity update in an
        // undo-journaled WalletTransaction.
        let initial_gen = storage.read_generation()?;
        let tx = storage.begin_wallet_transaction(&auth_method)?;
        let recovery_res = (|| -> Result<(), Error> {
            if !wallet.pending_events.is_empty() {
                wallet.save(&mut storage, &identity, &auth_method)?;
            }

            Wallet::reset_password(&mut storage, &identity, new_password)?;

            let auth_for_seal = AuthMethod::Password(new_password);
            let sealed_record = if preserved_lock_reason.is_some() {
                // Keep the locked seal, epoch, recent_seals, and lock_reason completely intact,
                // re-encrypted under the new password within the same atomic transaction.
                let existing_record = existing_seal
                    .as_ref()
                    .expect("preserved_lock_reason implies existing_seal");
                storage.save_seal(&auth_for_seal, existing_record)?;
                existing_record.seal.clone()
            } else {
                let merkle_root = crate::models::seal::calculate_voucher_merkle_root(
                    &wallet.voucher_store.vouchers,
                );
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
                let mut recent_seals = existing_seal
                    .as_ref()
                    .map(|r| r.recent_seals.clone())
                    .unwrap_or_default();

                let mut new_record = LocalSealRecord {
                    seal: recovered_seal.clone(),
                    sync_status: SyncStatus::PendingUpload,
                    lock_reason: None, // Explicit recovery lifts any fork/lock reason!
                    recent_seals: Vec::new(),
                };
                new_record.recent_seals = std::mem::take(&mut recent_seals);
                if new_record.recent_seals.is_empty()
                    && let Some(prev) = existing_seal.as_ref()
                {
                    new_record.push_seal(prev.seal.clone());
                }
                new_record.push_seal(recovered_seal.clone());
                storage.save_seal(&auth_for_seal, &new_record)?;
                new_record.seal
            };

            // --- INTEGRITY UPDATE ---
            let item_hashes = storage.get_all_item_hashes()?;
            let integrity_record =
                StorageIntegrityRecord::create_record(&identity, &sealed_record, item_hashes)?;
            storage.save_integrity(&integrity_record)?;

            if storage.read_generation()? == initial_gen {
                let new_gen = storage.advance_generation(initial_gen)?;
                wallet.loaded_generation = new_gen;
            }
            tx.commit(&storage)?;
            Ok(())
        })();
        if let Err(err) = recovery_res {
            if !err.is_uncertain_outcome() {
                let _ = tx.abort(&storage);
            }
            return Err(err);
        }

        if let Some(lock_reason) = preserved_lock_reason {
            drop(recovery_guard);
            self.logout();
            return Ok(Some(lock_reason));
        }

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

        Ok(None)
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
                storage,
                identity,
                session_cache,
                base_access_mode,
                ..
            } => {
                let _guard = crate::storage::WalletLockGuard::new(storage)?;
                storage.enable_secondary_auth(
                    master_password,
                    secondary_secret,
                    scope,
                    &identity.user_id,
                )?;
                if session_cache.as_ref().is_some_and(|c| c.is_secondary()) {
                    *session_cache = None;
                }
                if *base_access_mode != AccessMode::Full {
                    *base_access_mode = AccessMode::from(scope);
                }
                Ok(())
            }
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
            let _guard = crate::storage::WalletLockGuard::new(storage)?;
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
        let is_active = self.is_active_profile(folder_name);
        let wiped = {
            let mut storage = FileStorage::new(profile_path);
            let _guard = crate::storage::WalletLockGuard::new(&storage)?;
            storage.wipe_secondary_auth_slot().map_err(Error::from)?
        };
        if wiped && is_active {
            let should_logout = match &mut self.state {
                AppState::Unlocked {
                    session_cache,
                    base_access_mode,
                    ..
                } => {
                    if session_cache.as_ref().is_some_and(|c| c.is_secondary()) {
                        *session_cache = None;
                    }
                    *base_access_mode != AccessMode::Full
                }
                AppState::Locked => false,
            };
            if should_logout {
                self.logout();
            }
        }
        Ok(wiped)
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
        let derived_sk = zeroize::Zeroizing::new(
            storage
                .derive_secondary_key_for_session(secondary_secret)
                .map_err(|e| Error::Crypto(format!("Secondary login failed: {}", e)))?,
        );
        let auth = AuthMethod::SecondarySessionKey(*derived_sk);
        storage.recover_wallet_transaction(&auth)?;

        let (mut wallet, identity) = Wallet::load(&storage, &auth, local_instance_id.clone())
            .map_err(|e| Error::Crypto(format!("Secondary login failed: {}", e)))?;

        Self::verify_seal_on_login_with_auth(&storage, &auth, &local_instance_id)?;

        let scope = storage.load_secondary_scope(&auth, &identity.user_id)?;
        let granted_mode = AccessMode::from(scope);

        if !wallet.pending_events.is_empty() {
            Self::persist_lifecycle_wallet_and_seal(&mut storage, &mut wallet, &identity, &auth)?;
        }

        if cleanup_on_login {
            let is_valid = match (
                storage.load_integrity(),
                storage.load_seal(&auth),
                storage.get_all_item_hashes(),
            ) {
                (Ok(Some(ir)), Ok(Some(ref s)), Ok(hashes)) => matches!(
                    ir.verify(&s.seal, hashes, &identity.user_id),
                    Ok(crate::models::storage_integrity::IntegrityReport::Valid)
                ),
                _ => false,
            };

            if is_valid {
                let report =
                    wallet.run_storage_cleanup(None, super::DEFAULT_ARCHIVE_GRACE_PERIOD_YEARS)?;

                if report.expired_fingerprints_removed > 0
                    || report.limit_based_fingerprints_removed > 0
                    || report.archived_items_removed > 0
                {
                    Self::persist_lifecycle_wallet_and_seal(
                        &mut storage,
                        &mut wallet,
                        &identity,
                        &auth,
                    )?;
                }
            } else {
                eprintln!(
                    "Skipping storage cleanup during secondary login because integrity is compromised."
                );
            }
        }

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

        // 1. Load and verify wallet & existing seal fail-closed BEFORE any mutations.
        let (mut wallet, identity) = Wallet::load(&storage, &auth, local_instance_id.clone())
            .map_err(|e| Error::Crypto(format!("Loading for handover failed: {}", e)))?;

        let old_record = storage
            .load_seal(&auth)
            .map_err(|e| Error::Crypto(format!("Loading seal for handover failed: {}", e)))?
            .ok_or(Error::RequiresSealRecovery)?;
        if old_record.is_locked() {
            if let Some(reason) = &old_record.lock_reason {
                return Err(reason.to_error());
            }
            return Err(Error::WalletLockedDueToFork);
        }
        match old_record.seal.verify_integrity(
            &identity.user_id,
            &identity.user_id,
            &old_record.seal.payload.instance_id,
        )? {
            crate::models::seal::SealValidationResult::Valid => {}
            other => {
                return Err(Error::App(crate::error::AppError::SealIntegrityFailed {
                    details: format!("{:?}", other),
                }));
            }
        }
        Self::verify_raw_state_matches_seal(&storage, &auth, &old_record.seal)?;

        // 2. Wrap conditional pending_events flush, handover seal, and integrity update in an
        // undo-journaled WalletTransaction.
        let initial_gen = storage.read_generation()?;
        let tx = storage.begin_wallet_transaction(&auth)?;
        let handover_res = (|| -> Result<(), Error> {
            if !wallet.pending_events.is_empty() {
                wallet.save(&mut storage, &identity, &auth)?;
            }

            let new_seal = wallet.force_device_handover(&identity, Some(&old_record.seal))?;

            let mut new_record = LocalSealRecord {
                seal: new_seal.clone(),
                sync_status: SyncStatus::PendingUpload,
                lock_reason: None,
                recent_seals: old_record.recent_seals.clone(),
            };
            if new_record.recent_seals.is_empty() {
                new_record.push_seal(old_record.seal.clone());
            }
            new_record.push_seal(new_seal.clone());
            storage
                .save_seal(&auth, &new_record)
                .map_err(|e| Error::Crypto(format!("Saving new seal failed: {}", e)))?;

            let item_hashes = storage.get_all_item_hashes()?;
            let integrity_record =
                StorageIntegrityRecord::create_record(&identity, &new_seal, item_hashes)?;
            storage.save_integrity(&integrity_record)?;

            if storage.read_generation()? == initial_gen {
                let new_gen = storage.advance_generation(initial_gen)?;
                wallet.loaded_generation = new_gen;
            }
            tx.commit(&storage)?;
            Ok(())
        })();
        if let Err(err) = handover_res {
            if !err.is_uncertain_outcome() {
                let _ = tx.abort(&storage);
            }
            return Err(err);
        }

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

        // 3. Remove profile from the index (profiles.json) atomically under the index lock.
        self.with_profiles_index_lock(|| {
            let mut profiles = self.list_profiles()?;
            let original_len = profiles.len();
            profiles.retain(|p| p.folder_name != folder_name);

            if profiles.len() == original_len {
                return Err(Error::ProfileNotFound(
                    "Profile not found in index.".to_string(),
                ));
            }

            let updated_index = serde_json::to_string_pretty(&profiles)?;
            FileStorage::new(self.base_storage_path.clone())
                .write_atomic(PROFILES_INDEX_FILE, updated_index.as_bytes())?;
            Ok(())
        })?;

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

    /// Renames a local profile display name in `profiles.json` without changing its
    /// anonymous folder or touching encrypted wallet files.
    pub fn rename_profile(
        &self,
        folder_name: &str,
        new_profile_name: &str,
    ) -> Result<ProfileInfo, Error> {
        Self::validate_profile_folder_name(folder_name)?;
        let trimmed = new_profile_name.trim();
        if trimmed.is_empty() {
            return Err(Error::ValidationFailed(
                "Profile name must not be empty.".to_string(),
            ));
        }
        if trimmed.chars().count() > MAX_PROFILE_NAME_CHARS {
            return Err(Error::ValidationFailed(format!(
                "Profile name must not exceed {} characters.",
                MAX_PROFILE_NAME_CHARS
            )));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(Error::ValidationFailed(
                "Profile name must not contain control characters.".to_string(),
            ));
        }

        self.with_profiles_index_lock(|| {
            let mut profiles = self.list_profiles()?;
            if profiles
                .iter()
                .any(|p| p.folder_name != folder_name && p.profile_name == trimmed)
            {
                return Err(Error::ProfileAlreadyExists(format!(
                    "A profile with the name '{}' already exists.",
                    trimmed
                )));
            }

            let entry = profiles
                .iter_mut()
                .find(|p| p.folder_name == folder_name)
                .ok_or_else(|| Error::ProfileNotFound("Profile not found in index.".to_string()))?;
            entry.profile_name = trimmed.to_string();
            let updated = entry.clone();

            let updated_index = serde_json::to_string_pretty(&profiles)?;
            FileStorage::new(self.base_storage_path.clone())
                .write_atomic(PROFILES_INDEX_FILE, updated_index.as_bytes())?;
            Ok(updated)
        })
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
        profile.validate_geo().map_err(crate::Error::Validation)?;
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
            temp_wallet.profile.geo = profile.geo;
            temp_wallet.profile.url = profile.url;
            temp_wallet.profile.service_offer = profile.service_offer;
            temp_wallet.profile.needs = profile.needs;
            temp_wallet.profile.picture_url = profile.picture_url;

            if companion_blobs.is_empty() {
                TransactionOutcome::Commit(())
            } else {
                TransactionOutcome::CommitWithCompanionChanges {
                    value: (),
                    writes: companion_blobs,
                    deletes: Vec::new(),
                }
            }
        })
    }

    /// Atomically updates the wallet's `PublicProfile`, comfort-layer `coordinates`, and companion
    /// encrypted blobs inside a single undo-journaled transaction and seal update.
    pub fn update_profile_with_coordinates_and_companions(
        &mut self,
        profile: PublicProfile,
        coordinates: Option<String>,
        companion_blobs: Vec<(String, Vec<u8>)>,
        password: Option<&str>,
    ) -> Result<(), AppFacadeError> {
        profile.validate_geo().map_err(crate::Error::Validation)?;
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
            temp_wallet.profile.coordinates = coordinates;
            temp_wallet.profile.geo = profile.geo;
            temp_wallet.profile.url = profile.url;
            temp_wallet.profile.service_offer = profile.service_offer;
            temp_wallet.profile.needs = profile.needs;
            temp_wallet.profile.picture_url = profile.picture_url;

            if companion_blobs.is_empty() {
                TransactionOutcome::Commit(())
            } else {
                TransactionOutcome::CommitWithCompanionChanges {
                    value: (),
                    writes: companion_blobs,
                    deletes: Vec::new(),
                }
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
                    crate::services::mnemonic::MnemonicProcessor::from_entropy(entropy, lang)?;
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
    use std::fs::OpenOptions;
    use tempfile::tempdir;

    fn backdate_session(app: &mut AppService, by: Duration) {
        match &mut app.state {
            AppState::Unlocked {
                session_cache: Some(cache),
                ..
            } => {
                cache.last_activity = cache
                    .last_activity
                    .checked_sub(by)
                    .expect("monotonic clock uptime sufficient to backdate session");
            }
            _ => panic!("expected active unlocked session cache"),
        }
    }

    fn current_session_activity(app: &AppService) -> Instant {
        match &app.state {
            AppState::Unlocked {
                session_cache: Some(cache),
                ..
            } => cache.last_activity,
            _ => panic!("expected active unlocked session cache"),
        }
    }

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

    #[test]
    fn test_refresh_session_activity_advances_sliding_window() {
        let dir = tempdir().unwrap();
        let (mut app, _) =
            setup_service_with_profile(dir.path(), &ACTORS.alice, "RefreshWin", "pw123");
        app.unlock_session("pw123", 3).unwrap();

        backdate_session(&mut app, Duration::from_secs(2));
        let backdated_1 = current_session_activity(&app);
        assert!(app.is_session_active());
        app.refresh_session_activity()
            .expect("refresh within 3s window must succeed");
        assert!(current_session_activity(&app) > backdated_1);
        assert!(app.is_session_active());

        // Another 2s elapsed (4s total > 3s) still succeeds because window slid forward
        backdate_session(&mut app, Duration::from_secs(2));
        assert!(app.is_session_active());
        assert!(matches!(
            app.load_blob(crate::StorageTier::Sealed, "missing_key", None),
            Err(Error::Storage(crate::storage::StorageError::NotFound))
        ));

        // Past 3s window: refresh fails with SessionExpired and clears cache
        backdate_session(&mut app, Duration::from_secs(4));
        assert!(!app.is_session_active());
        assert!(matches!(
            app.refresh_session_activity(),
            Err(Error::SessionExpired(ref msg)) if msg == "Session expired."
        ));
        assert!(matches!(
            app.load_blob(crate::StorageTier::Sealed, "missing_key", None),
            Err(Error::SessionNotActive(_))
        ));
    }

    #[test]
    fn test_session_action_advances_sliding_window() {
        let dir = tempdir().unwrap();
        let (mut app, _) =
            setup_service_with_profile(dir.path(), &ACTORS.alice, "ActionWin", "pw123");
        app.unlock_session("pw123", 3).unwrap();

        backdate_session(&mut app, Duration::from_secs(2));
        let backdated_1 = current_session_activity(&app);
        app.save_blob(crate::StorageTier::Sealed, "k", b"v", None)
            .expect("save within 3s window must succeed");
        assert!(current_session_activity(&app) > backdated_1);
        assert!(app.is_session_active());

        // Advancing another 2s (4s total) stays valid thanks to save sliding the window
        backdate_session(&mut app, Duration::from_secs(2));
        assert!(app.is_session_active());
        assert_eq!(
            app.load_blob(crate::StorageTier::Sealed, "k", None)
                .unwrap(),
            b"v"
        );
    }

    #[test]
    fn test_validate_mnemonic_german_no_double_crypto_prefix() {
        let valid = AppService::generate_mnemonic(12, MnemonicLanguage::German)
            .expect("German 12-word mnemonic generation must succeed");
        AppService::validate_mnemonic(&valid, MnemonicLanguage::German)
            .expect("Freshly generated German mnemonic must validate");

        let mut words: Vec<&str> = valid.split_whitespace().collect();
        words[0] = "ungueltig";
        let broken = words.join(" ");

        let err = AppService::validate_mnemonic(&broken, MnemonicLanguage::German)
            .expect_err("Invalid German word must fail validation");
        assert!(
            matches!(&err, Error::Crypto(msg) if msg == "Ungültiges Wort Nummer 1"),
            "Expected exact single-wrapped Error::Crypto, got: {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "Cryptography error: Ungültiges Wort Nummer 1",
            "Formatted error must not duplicate 'Cryptography error:' prefix"
        );
    }

    #[test]
    fn test_login_with_secondary_accepts_valid_and_rejects_wrong_secret() {
        let dir = tempdir().unwrap();
        let (mut app, _) =
            setup_service_with_profile(dir.path(), &ACTORS.alice, "SecLogin", "pw123");
        let folder = app.list_profiles().unwrap()[0].folder_name.clone();
        let device_id = "test-id".to_string();

        app.enable_secondary_auth(
            "pw123",
            "sec-pin-ok",
            crate::storage::SecondaryScope::DailyPay,
        )
        .expect("enabling secondary auth must succeed");
        app.logout();

        let granted = app
            .login_with_secondary(&folder, "sec-pin-ok", true, device_id.clone())
            .expect("valid secondary credential must unlock DailyPay");
        assert_eq!(granted, AccessMode::DailyPay);
        assert_eq!(app.get_access_mode().unwrap(), AccessMode::DailyPay);

        app.logout();
        let err = app
            .login_with_secondary(&folder, "sec-pin-wrong", true, device_id)
            .expect_err("wrong secondary credential must fail closed");
        assert!(
            matches!(&err, Error::Crypto(msg) if msg.contains("Secondary login failed")),
            "Expected Secondary login failed Crypto error, got: {err:?}"
        );
        assert!(matches!(app.state, AppState::Locked));
    }

    #[test]
    fn test_rename_profile_validation_and_persistence() {
        let dir = tempdir().unwrap();
        let (app, _) = setup_service_with_profile(dir.path(), &ACTORS.alice, "Alice", "pw123");
        let mut bob_app = AppService::new(dir.path()).unwrap();
        bob_app
            .create_profile(
                "Bob",
                &ACTORS.bob.mnemonic,
                None,
                Some("bo"),
                "pw456",
                MnemonicLanguage::English,
                "test-id".to_string(),
                true,
            )
            .unwrap();
        drop(bob_app);

        let profiles_before = app.list_profiles().unwrap();
        let alice_folder = profiles_before
            .iter()
            .find(|p| p.profile_name == "Alice")
            .unwrap()
            .folder_name
            .clone();

        // Happy path + trimming
        let renamed = app
            .rename_profile(&alice_folder, "  Alice Renamed  ")
            .expect("valid rename must succeed");
        assert_eq!(renamed.profile_name, "Alice Renamed");
        assert_eq!(renamed.folder_name, alice_folder);

        // Persists across reload and leaves folder/wallet intact
        let mut reloaded = AppService::new(dir.path()).unwrap();
        let listed = reloaded.list_profiles().unwrap();
        assert!(
            listed
                .iter()
                .any(|p| p.folder_name == alice_folder && p.profile_name == "Alice Renamed")
        );
        reloaded
            .login(&alice_folder, "pw123", false, "test-id".to_string())
            .expect("wallet login still works after profile rename");
        reloaded.logout();

        // Exact max boundary (80 chars) must succeed
        let exact_max = "a".repeat(80);
        let renamed_max = app
            .rename_profile(&alice_folder, &exact_max)
            .expect("exact 80-char profile name must succeed");
        assert_eq!(renamed_max.profile_name, exact_max);

        // Reject empty / whitespace / overlong / control chars / duplicate / missing
        assert!(matches!(
            app.rename_profile(&alice_folder, "   "),
            Err(Error::ValidationFailed(_))
        ));
        let overlong = "a".repeat(81);
        assert!(matches!(
            app.rename_profile(&alice_folder, &overlong),
            Err(Error::ValidationFailed(_))
        ));
        assert!(matches!(
            app.rename_profile(&alice_folder, "Alice\nBad"),
            Err(Error::ValidationFailed(_))
        ));
        assert!(matches!(
            app.rename_profile(&alice_folder, "Bob"),
            Err(Error::ProfileAlreadyExists(_))
        ));
        assert!(matches!(
            app.rename_profile("nonexistent_folder", "NewName"),
            Err(Error::ProfileNotFound(_))
        ));

        #[cfg(unix)]
        {
            let lock_path = dir.path().join(PROFILES_INDEX_LOCK_FILE);
            fs::remove_file(&lock_path).expect("remove profiles lock before symlink test");
            std::os::unix::fs::symlink(dir.path().join("profiles.json"), &lock_path).unwrap();
            assert!(matches!(
                app.rename_profile(&alice_folder, "AfterSymlink"),
                Err(Error::Storage(
                    crate::storage::StorageError::IntegrityViolation(_)
                ))
            ));
        }
    }

    #[test]
    fn test_profiles_index_lock_concurrent_updates() {
        let dir = tempdir().unwrap();
        let (app_a, _) = setup_service_with_profile(dir.path(), &ACTORS.alice, "Alpha", "pw123");
        let mut app_b = AppService::new(dir.path()).unwrap();
        app_b
            .create_profile(
                "Beta",
                &ACTORS.bob.mnemonic,
                None,
                Some("bo"),
                "pw456",
                MnemonicLanguage::English,
                "test-id".to_string(),
                true,
            )
            .unwrap();

        let profiles = app_a.list_profiles().unwrap();
        let folder_a = profiles
            .iter()
            .find(|p| p.profile_name == "Alpha")
            .unwrap()
            .folder_name
            .clone();
        let folder_b = profiles
            .iter()
            .find(|p| p.profile_name == "Beta")
            .unwrap()
            .folder_name
            .clone();
        drop(app_a);
        drop(app_b);

        let path_a = dir.path().to_path_buf();
        let path_b = dir.path().to_path_buf();
        let fa = folder_a.clone();
        let fb = folder_b.clone();

        let t1 = std::thread::spawn(move || {
            let svc = AppService::new(&path_a).unwrap();
            for i in 0..10 {
                svc.rename_profile(&fa, &format!("Alpha-{i}")).unwrap();
            }
        });
        let t2 = std::thread::spawn(move || {
            let svc = AppService::new(&path_b).unwrap();
            for i in 0..10 {
                svc.rename_profile(&fb, &format!("Beta-{i}")).unwrap();
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();

        let checker = AppService::new(dir.path()).unwrap();
        let final_profiles = checker.list_profiles().unwrap();
        assert_eq!(final_profiles.len(), 2);
        assert!(
            final_profiles
                .iter()
                .any(|p| p.folder_name == folder_a && p.profile_name == "Alpha-9")
        );
        assert!(
            final_profiles
                .iter()
                .any(|p| p.folder_name == folder_b && p.profile_name == "Beta-9")
        );
    }
}
