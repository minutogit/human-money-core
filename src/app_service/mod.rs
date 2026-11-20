//! # src/app_service/mod.rs
//!
//! Defines the `AppService`, a facade over the `Wallet` to simplify
//! the core logic for client applications (e.g., GUIs).
//!
//! This layer manages the application state (Locked/Unlocked), encapsulates
//! the `UserIdentity`, and ensures that state changes in the wallet
//! are automatically saved.
//!
//! ## Concept: Profile Management
//!
//! The `AppService` supports multiple, separate user profiles.
//! Each profile is stored in its own, anonymously named subdirectory.
//! A central `profiles.json` file in the base directory maps user-friendly
//! profile names to the anonymous folders to facilitate login.
//!
//! ## Example: Typical Lifecycle
//!
//! ```no_run
//! use human_money_core::app_service::AppService;
//! use human_money_core::MnemonicLanguage;
//! use std::path::Path;
//! # use human_money_core::NewVoucherData;
//! # use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;
//!
//! // 1. Initialize the service with a base storage path.
//! let storage_path = Path::new("/tmp/my_wallets");
//! let mut app = AppService::new(storage_path).expect("Service could not be created.");
//!
//! // 2. Create a new profile (this unlocks the wallet).
//! let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
//! app.create_profile("My Wallet", &mnemonic, None, Some("user"), "secure-password-123", MnemonicLanguage::English, "device-id".to_string(), true)
//!    .expect("Profile could not be created.");
//!
//! // 3. Perform an action (e.g., check balance).
//! let balance = app.with_wallet_and_identity(|wallet, identity| {
//!     wallet.get_total_balance_by_currency(Some(identity))
//! }).unwrap();
//! assert!(balance.is_empty());
//!
//! // 4. Lock the wallet (Logout).
//! app.logout();
//!
//! // 5. Retrieve profiles for the login screen.
//! let profiles = app.list_profiles().expect("Profiles could not be loaded.");
//! let profile_to_load = profiles.first().unwrap();
//!
//! // 6. Log in again using the profile's folder name and password.
//! app.login(&profile_to_load.folder_name, "secure-password-123", false, "device-id".to_string())
//!    .expect("Login failed.");
//!
//! // 7. Retrieve the User ID.
//! let user_id = app.with_wallet(|wallet| wallet.get_user_id().to_string()).unwrap();
//! println!("Logged in as: {}", user_id);
//! ```

use crate::models::profile::UserIdentity;
use crate::services::crypto;
use crate::services::crypto::constants::ARGON2_PROFILE_FOLDER_SALT;
use crate::storage::{AccessMode, FileStorage};
use crate::wallet::Wallet;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const DEFAULT_ARCHIVE_GRACE_PERIOD_YEARS: i64 = 2;

pub use crate::error::Error as AppFacadeError;

// Declaration of the consolidated domain modules as public sub-modules.
// Each file contains `impl AppService` blocks for its specific domain.
pub mod backup_ops;
pub mod checkout;
pub mod conflicts;
pub mod l2_intents;
pub mod lifecycle;
pub mod orchestrator;
pub mod storage_ops;
pub mod transactions;

pub use crate::models::l2_intent::IntentTerminalResolution;
pub use checkout::{CheckoutCompletion, CheckoutPurchase};

/// Represents the publicly visible information of a profile.
/// Used to pass a list of available profiles to the frontend.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ProfileInfo {
    /// The user-chosen, human-readable name of the profile.
    #[serde(rename = "profileName")]
    pub profile_name: String,
    /// The anonymous, derived name of the folder where the profile data is stored.
    #[serde(rename = "folderName")]
    pub folder_name: String,
}

/// Cache for the "Remember password" (or "Remember secondary secret") function.
#[derive(zeroize::ZeroizeOnDrop)]
pub struct SessionCache {
    /// The derived storage key (wraps `password_wrapped_key` or `secondary.wrapped_file_key`).
    session_key: [u8; 32],
    /// Effective `AccessMode` granted for this cached session key (`Full`, `DailyPay`, or `ReceiveOnly`).
    #[zeroize(skip)]
    granted_mode: AccessMode,
    /// The configured duration of inactivity (e.g., 900 sec).
    #[zeroize(skip)]
    session_duration: Duration,
    /// The time of the last detected activity (for "Sliding Window").
    #[zeroize(skip)]
    last_activity: Instant,
}

impl SessionCache {
    pub(super) fn is_secondary(&self) -> bool {
        self.granted_mode != AccessMode::Full
    }

    pub(super) fn is_expired(&self) -> bool {
        self.last_activity.elapsed() > self.session_duration
    }
}

/// Represents the core state of the application.
#[allow(clippy::large_enum_variant)]
pub enum AppState {
    /// No wallet is loaded and no `UserIdentity` is in memory.
    Locked,
    /// A wallet is loaded and the `UserIdentity` (including private key)
    /// is available for operations.
    Unlocked {
        storage: FileStorage,
        wallet: Wallet,
        identity: UserIdentity,
        /// The cache for the "Remember password" function.
        /// If Some(...), actions without password entry are possible.
        session_cache: Option<SessionCache>,
        /// Immutable baseline permission level established at login (`Full`, `DailyPay`, `ReceiveOnly`).
        base_access_mode: AccessMode,
    },
}

/// The `AppService` facade.
///
/// Serves as the primary interface for client applications. It simplifies
/// interaction with the `human_money_core` library by encapsulating state management
/// and persistence processes.
pub struct AppService {
    /// The base path where the anonymous wallet directories are stored.
    base_storage_path: PathBuf,
    /// The current state of the service (Locked or Unlocked).
    state: AppState,
}

/// Represents the result of a mutating transaction, instructing the orchestrator
/// on how to finalize the state changes.
pub(super) enum TransactionOutcome<T, E> {
    /// Indicates a successful operation. The temporary wallet state is saved to disk,
    /// the cryptographic seal is updated, the main memory state is updated, and the successful
    /// value `T` is returned.
    Commit(T),
    /// Commits both the wallet state and a set of named companion encrypted blobs (`generic_<name>.enc`)
    /// within the same undo-journaled transaction and seal update.
    CommitWithCompanionBlobs(T, Vec<(String, Vec<u8>)>),
    /// Indicates an error occurred, but the modified wallet state must still be persisted.
    /// This is used for self-healing, garbage-collection, or database maintenance tasks
    /// where an error needs to be reported to the caller, but the structural updates (e.g., fixing integrity
    /// issues or marking state transitions) must not be rolled back. The state is saved to disk,
    /// seal is updated, and the error `E` is returned.
    CommitAndReturnError(E),
    /// Indicates a successful no-op. Any modifications made to the temporary wallet
    /// state are discarded, no files are written, and no seals are updated, but the
    /// successful value `T` is returned. The memory state remains unchanged.
    Abort(T),
    /// Indicates the transaction must be aborted. All modifications made to the temporary
    /// wallet state are discarded. No files are written, no seals are updated, and the error `E`
    /// is returned. The memory state remains unchanged.
    Rollback(E),
}

impl AppService {
    /// Derives the anonymous folder name from user secrets.
    ///
    /// This method encapsulates the logic for generating a cryptographically secure,
    /// anonymous, and unique folder name for a new profile.
    fn derive_folder_name(
        mnemonic: &str,
        passphrase: Option<&str>,
        prefix: Option<&str>,
    ) -> String {
        // 1. Create the unique, secret string for this account with domain separation.
        let secret_string = format!(
            "{}\0{}\0{}",
            mnemonic,
            passphrase.unwrap_or(""),
            prefix.unwrap_or("")
        );

        // 2. Use Argon2id key stretching for the anonymous folder name (Mobile/WASM tuned).
        // This provides significantly higher protection against brute-force attacks on the folder name.
        crypto::derive_argon2_id(secret_string.as_bytes(), ARGON2_PROFILE_FOLDER_SALT)
            .unwrap_or_else(|_| crypto::get_hash(secret_string.as_bytes()))
    }

    /// Computes the effective access mode from the immutable login `base_access_mode`
    /// and any active (unexpired) elevated `session_cache`.
    pub(super) fn effective_access_mode_for_state(
        base_access_mode: AccessMode,
        session_cache: &Option<SessionCache>,
    ) -> AccessMode {
        if base_access_mode == AccessMode::Full {
            return AccessMode::Full;
        }
        if let Some(cache) = session_cache {
            if !cache.is_expired() && cache.granted_mode.satisfies(base_access_mode) {
                return cache.granted_mode;
            }
        }
        base_access_mode
    }

    /// Resolves the authentication method (password, secondary secret, or cached session key).
    /// Also checks the session timeout.
    pub(super) fn resolve_auth_method_for_state<'a>(
        password: Option<&'a str>,
        session_cache: &Option<SessionCache>,
        base_access_mode: AccessMode,
        storage: &FileStorage,
    ) -> Result<crate::storage::AuthMethod<'a>, crate::Error> {
        match password {
            Some(pwd) => {
                if base_access_mode == AccessMode::Full || storage.verify_password(pwd).is_ok() {
                    Ok(crate::storage::AuthMethod::Password(pwd))
                } else {
                    Ok(crate::storage::AuthMethod::Secondary(pwd))
                }
            }
            None => match session_cache {
                Some(cache) => {
                    // Panic-free deadline check: elapsed() cannot overflow, unlike
                    // `last_activity + session_duration` for host-supplied durations.
                    if cache.is_expired() {
                        Err(crate::Error::App(crate::error::AppError::SessionExpired {
                            reason: "Session timed out. Please provide password.".to_string(),
                        }))
                    } else if cache.is_secondary() {
                        Ok(crate::storage::AuthMethod::SecondarySessionKey(
                            cache.session_key,
                        ))
                    } else {
                        Ok(crate::storage::AuthMethod::SessionKey(cache.session_key))
                    }
                }
                None => Err(crate::Error::App(
                    crate::error::AppError::SessionNotActive {
                        reason: "Password required. Please use 'unlock_session'.".to_string(),
                    },
                )),
            },
        }
    }

    /// Ensures the current unlocked session satisfies `required` either via an active unexpired
    /// `SessionCache` or an explicit `secret_override` credential.
    ///
    /// Fails closed when no active session cache exists (`SessionNotActive`), when it has expired
    /// (`SessionExpired`), or when an explicit credential is wrong (`AuthenticationFailed`) or has
    /// insufficient privilege (`InsufficientAccessMode`). Never falls back to `base_access_mode`
    /// without an active session or freshly verified credential.
    pub fn require_access_mode(
        &self,
        required: AccessMode,
        secret_override: Option<&str>,
    ) -> Result<(), crate::Error> {
        let (storage, identity, session_cache, base_access_mode) = match &self.state {
            AppState::Unlocked {
                storage,
                identity,
                session_cache,
                base_access_mode,
                ..
            } => (storage, identity, session_cache, *base_access_mode),
            AppState::Locked => return Err(crate::Error::WalletLocked),
        };

        if let Some(pwd) = secret_override.filter(|p| !p.is_empty()) {
            if storage.verify_password(pwd).is_ok() {
                return Ok(());
            }
            if base_access_mode == AccessMode::Full {
                return Err(crate::Error::Storage(
                    crate::storage::StorageError::AuthenticationFailed,
                ));
            }
            if required == AccessMode::Full {
                let current =
                    Self::effective_access_mode_for_state(base_access_mode, session_cache);
                return Err(crate::Error::App(
                    crate::error::AppError::InsufficientAccessMode {
                        required: required.as_str().to_string(),
                        current: current.as_str().to_string(),
                    },
                ));
            }
            let scope = storage.verify_secondary_secret(pwd, &identity.user_id)?;
            let granted = AccessMode::from(scope);
            if granted.satisfies(required) {
                return Ok(());
            }
            return Err(crate::Error::App(
                crate::error::AppError::InsufficientAccessMode {
                    required: required.as_str().to_string(),
                    current: granted.as_str().to_string(),
                },
            ));
        }

        let effective_mode = Self::effective_access_mode_for_state(base_access_mode, session_cache);
        if !effective_mode.satisfies(required) {
            return Err(crate::Error::App(
                crate::error::AppError::InsufficientAccessMode {
                    required: required.as_str().to_string(),
                    current: effective_mode.as_str().to_string(),
                },
            ));
        }

        match session_cache {
            Some(cache) if cache.is_expired() => Err(crate::Error::App(
                crate::error::AppError::SessionExpired {
                    reason: "Session timed out. Please provide password.".to_string(),
                },
            )),
            Some(cache) if cache.granted_mode.satisfies(required) => Ok(()),
            Some(cache) => Err(crate::Error::App(
                crate::error::AppError::InsufficientAccessMode {
                    required: required.as_str().to_string(),
                    current: cache.granted_mode.as_str().to_string(),
                },
            )),
            None => Err(crate::Error::App(
                crate::error::AppError::SessionNotActive {
                    reason: "Password required. Please use 'unlock_session'.".to_string(),
                },
            )),
        }
    }

    /// Returns the effective active session access mode (`Full`, `DailyPay`, or `ReceiveOnly`).
    pub fn get_access_mode(&self) -> Result<AccessMode, crate::Error> {
        match &self.state {
            AppState::Unlocked {
                session_cache,
                base_access_mode,
                ..
            } => Ok(Self::effective_access_mode_for_state(
                *base_access_mode,
                session_cache,
            )),
            AppState::Locked => Err(crate::Error::WalletLocked),
        }
    }

    /// Returns the immutable baseline access mode established at login (`Full`, `DailyPay`, or `ReceiveOnly`).
    pub fn get_base_access_mode(&self) -> Result<AccessMode, crate::Error> {
        match &self.state {
            AppState::Unlocked {
                base_access_mode, ..
            } => Ok(*base_access_mode),
            AppState::Locked => Err(crate::Error::WalletLocked),
        }
    }

    /// Helper method for read-only access to the wallet.
    pub(super) fn get_wallet(&self) -> Result<&Wallet, crate::Error> {
        match &self.state {
            AppState::Unlocked { wallet, .. } => Ok(wallet),
            AppState::Locked => Err(crate::Error::WalletLocked),
        }
    }

    /// Helper method for access to the identity.
    pub(super) fn get_identity(&self) -> Result<&UserIdentity, crate::Error> {
        match &self.state {
            AppState::Unlocked { identity, .. } => Ok(identity),
            AppState::Locked => Err(crate::Error::WalletLocked),
        }
    }

    /// Encapsulates read access to the unlocked wallet.
    pub(super) fn with_unlocked_ref<F, R>(&self, f: F) -> Result<R, crate::Error>
    where
        F: FnOnce(&Wallet, &UserIdentity, &FileStorage) -> Result<R, crate::Error>,
    {
        match &self.state {
            AppState::Unlocked {
                storage,
                wallet,
                identity,
                ..
            } => f(wallet, identity, storage),
            AppState::Locked => Err(crate::Error::WalletLocked),
        }
    }

    /// Provides safe, read-only access to the internal `Wallet` instance.
    pub fn with_wallet<F, R>(&self, f: F) -> Result<R, crate::Error>
    where
        F: FnOnce(&Wallet) -> R,
    {
        self.with_unlocked_ref(|wallet, _, _| Ok(f(wallet)))
    }

    /// Provides safe, read-only access to both the internal `Wallet` and `UserIdentity` instances.
    pub fn with_wallet_and_identity<F, R>(&self, f: F) -> Result<R, crate::Error>
    where
        F: FnOnce(&Wallet, &UserIdentity) -> R,
    {
        self.with_unlocked_ref(|wallet, identity, _| Ok(f(wallet, identity)))
    }

    /// Executes `f` with the unlocked `Wallet` and `UserIdentity` ONLY after enforcing `required`
    /// access (active unexpired session or freshly verified credential override).
    ///
    /// Use this instead of `with_wallet_and_identity` for all authorization-sensitive in-memory
    /// signing operations that do not read from encrypted disk storage.
    pub fn with_authorized_identity<F, R>(
        &self,
        required: AccessMode,
        password_override: Option<&str>,
        f: F,
    ) -> Result<R, crate::Error>
    where
        F: FnOnce(&Wallet, &UserIdentity) -> R,
    {
        self.require_access_mode(required, password_override)?;
        self.with_unlocked_ref(|wallet, identity, _| Ok(f(wallet, identity)))
    }

    /// Orchestrates the lifecycle of a mutating transaction on the wallet state.
    ///
    /// This method is the central safety boundary for state changes in the `AppService`.
    /// It coordinates concurrent access control, memory isolation, file persistence,
    /// cryptographic signing (sealing), and automatic rollback in case of execution errors.
    ///
    /// # Architecture & Transaction Security Model
    ///
    /// In an offline-first system, preventing local database corruption, double-spends,
    /// or race conditions during multi-threaded UI events is critical. `with_transactional_mut`
    /// enforces transactional safety through a multi-layered verification and state isolation sequence.
    ///
    /// # The 7-Step Transaction Lifecycle
    ///
    /// 1. **Fork-Lock Verification:**
    ///    Ensures that the local wallet state is not running on an invalid or outdated epoch chain.
    ///    This checks if any fork or epoch mismatch occurred on the device to prevent double-spending
    ///    or out-of-sync writes.
    ///
    /// 2. **State Isolation (Unpacking):**
    ///    To satisfy Rust's strict mutability borrowing rules and prevent poisoned states in case of panics,
    ///    the `state` of the `AppService` is temporarily replaced with `AppState::Locked`. If a panic occurs
    ///    during execution, the wallet remains safely locked instead of leaving behind a corrupted memory reference.
    ///
    /// 3. **Physical File Locking:**
    ///    Acquires an exclusive, process-wide RAII file lock (`WalletLockGuard`) on the underlying profile storage.
    ///    This prevents concurrent database modifications from another thread or separate application process.
    ///
    /// 4. **Authentication & Generation Verification (Reload-Before-Write):**
    ///    Resolves the `AuthMethod` (either via explicit password or valid session key). It then reads the wallet's
    ///    generation number directly from storage and compares it to the memory-loaded version. If the disk generation
    ///    differs (e.g. because another process wrote to it), the wallet is reloaded from disk into memory before
    ///    continuing, preventing the clobbering of concurrent changes.
    ///
    /// 5. **Atomic Isolation (Cloning):**
    ///    Clones the current `Wallet` state. The closure `f` operates exclusively on this isolated, temporary clone.
    ///    If the transaction is aborted or rolls back, the original state is preserved and restored.
    ///
    /// 6. **Closure Execution:**
    ///    Invokes the provided closure `f`, yielding a [`TransactionOutcome`].
    ///
    /// 7. **Outcome Evaluation:**
    ///    - [`TransactionOutcome::Commit`]: Saves the mutated clone to disk, updates the active memory state,
    ///      recomputes/updates the cryptographic `WalletSeal` to guarantee integrity, and returns the result.
    ///      If persistence fails during the save operation, it safely rolls back to the original unmodified state.
    ///      
    ///    - [`TransactionOutcome::CommitAndReturnError`]: Saves the mutated clone to disk and updates the active
    ///      memory state/seal, but still returns the application-level error. This is crucial for self-healing
    ///      actions where we want to persist structural corrections even if a specific logic query failed.
    ///      If save fails, it also falls back to the original memory state.
    ///      
    ///    - [`TransactionOutcome::Abort`]: Discards the mutated clone without writing any files,
    ///      restores the original memory state, and returns the successful value unchanged.
    ///
    ///    - [`TransactionOutcome::Rollback`]: Instantly discards the mutated clone, restores the original
    ///      unmodified state in memory, and returns the error without writing any changes to disk or updating the seal.
    ///
    /// # Errors
    ///
    /// Returns an [`crate::Error`] if:
    /// - The wallet is locked ([`crate::Error::WalletLocked`])
    /// - The fork-lock check fails
    /// - Authentication fails (e.g. session expired or wrong password)
    /// - Reloading or saving the wallet storage fails
    /// - The closure itself returns a failure outcome
    pub(super) fn with_transactional_mut<F, R>(
        &mut self,
        password: Option<&str>,
        f: F,
    ) -> Result<R, crate::Error>
    where
        F: FnOnce(
            &mut Wallet,
            &UserIdentity,
            &mut FileStorage,
            &crate::storage::AuthMethod,
        ) -> TransactionOutcome<R, crate::Error>,
    {
        crate::app_service::orchestrator::TransactionOrchestrator::execute(self, password, f)
    }

    /// Checks the "Remember password" session, manages the timeout
    /// and the "sliding window" (resets 'last_activity').
    /// Note: prefer `get_session_auth_method` when handling both primary and secondary sessions.
    pub fn get_session_key(&mut self) -> Result<[u8; 32], crate::Error> {
        match &mut self.state {
            AppState::Unlocked {
                session_cache,
                identity,
                base_access_mode,
                ..
            } => {
                if let Some(cache) = session_cache {
                    // Panic-free deadline check (see resolve_auth_method).
                    if cache.is_expired() {
                        // --- Timeout! ---
                        *session_cache = None; // Clear key
                        if *base_access_mode != AccessMode::Full {
                            identity.clear_mnemonic_cache();
                        }
                        Err(crate::Error::SessionExpired(
                            "Session timed out. Please provide password.".to_string(),
                        ))
                    } else {
                        // --- OK, activity detected ---
                        cache.last_activity = Instant::now(); // "Sliding Window"
                        Ok(cache.session_key)
                    }
                } else {
                    Err(crate::Error::SessionNotActive(
                        "Password required. Please use 'unlock_session'.".to_string(),
                    ))
                }
            }
            AppState::Locked => Err(crate::Error::WalletLocked),
        }
    }

    /// Returns the active session `AuthMethod` (preserving `SessionKey` vs `SecondarySessionKey`),
    /// managing timeout and sliding window activity.
    pub(super) fn get_session_auth_method(
        &mut self,
    ) -> Result<crate::storage::AuthMethod<'static>, crate::Error> {
        match &mut self.state {
            AppState::Unlocked {
                session_cache,
                identity,
                base_access_mode,
                ..
            } => {
                if let Some(cache) = session_cache {
                    if cache.is_expired() {
                        *session_cache = None;
                        if *base_access_mode != AccessMode::Full {
                            identity.clear_mnemonic_cache();
                        }
                        Err(crate::Error::SessionExpired(
                            "Session timed out. Please provide password.".to_string(),
                        ))
                    } else {
                        cache.last_activity = Instant::now();
                        if cache.is_secondary() {
                            Ok(crate::storage::AuthMethod::SecondarySessionKey(
                                cache.session_key,
                            ))
                        } else {
                            Ok(crate::storage::AuthMethod::SessionKey(cache.session_key))
                        }
                    }
                } else {
                    Err(crate::Error::SessionNotActive(
                        "Password required. Please use 'unlock_session'.".to_string(),
                    ))
                }
            }
            AppState::Locked => Err(crate::Error::WalletLocked),
        }
    }

    /// Checks if a "Remember password" session is currently active,
    /// without resetting the inactivity timer.
    pub fn is_session_active(&self) -> bool {
        match &self.state {
            AppState::Unlocked {
                session_cache: Some(cache),
                ..
            } => {
                // Panic-free deadline check (see resolve_auth_method).
                !cache.is_expired()
            }
            _ => false,
        }
    }
}

// --- Internal helper methods for tests ---
// `#[cfg(debug_assertions)]`, so that these functions are visible for integration tests
// (e.g., in `tests/wallet_api/`), but not in release builds.
#[cfg(debug_assertions)]
impl AppService {
    /// Adds a voucher *directly* to the in-memory wallet state and
    /// ONLY FOR TESTS.
    pub fn get_wallet_for_test(&self) -> Option<&crate::wallet::Wallet> {
        if let AppState::Unlocked { wallet, .. } = &self.state {
            Some(wallet)
        } else {
            None
        }
    }

    /// Returns a mutable reference to the internal wallet.
    /// ONLY FOR TESTS.
    pub fn get_wallet_mut(&mut self) -> Option<&mut crate::wallet::Wallet> {
        if let AppState::Unlocked { wallet, .. } = &mut self.state {
            Some(wallet)
        } else {
            None
        }
    }

    /// A helper method only for tests to get access to the internal identity.
    #[doc(hidden)]
    pub fn get_unlocked_mut_for_test(&mut self) -> (&mut Wallet, &UserIdentity) {
        match &mut self.state {
            AppState::Unlocked {
                wallet, identity, ..
            } => (wallet, identity),
            _ => panic!("Service must be unlocked for this test helper"),
        }
    }

    /// A helper method only for tests to get immutable access to the internal wallet and identity.
    #[doc(hidden)]
    pub fn get_unlocked_for_test(&self) -> (&Wallet, &UserIdentity) {
        match &self.state {
            AppState::Unlocked {
                wallet, identity, ..
            } => (wallet, identity),
            _ => panic!("Service must be unlocked for this test helper"),
        }
    }
}
