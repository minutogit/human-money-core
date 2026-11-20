//! # src/storage/mod.rs
//!
//! Concrete persistence layer for wallet data.
//!
//! The core library is **not** abstracted behind a generic `Storage` trait.
//! Instead, `FileStorage` is the single, concrete, encrypted-file backend used
//! by `Wallet` and `AppService`. All file I/O is target-gated via
//! `cfg(not(target_arch = "wasm32"))`, so the crate remains WASM-compatible.
//! The former "trait abstraction" wording in older docs is obsolete.
//!
//! Streamline Phase-2 splits `FileStorage` into focused submodules
//! (`key_manager`, `encrypted_store`, `event_store`, `lock`, `integrity`) that
//! are orchestrated by the slim `file_storage` facade. The public API remains
//! identical; submodules are `pub(crate)` implementation detail re-exported
//! where needed for backward compatibility.

use crate::models::profile::UserIdentity;
use serde::{Deserialize, Serialize};
pub mod encrypted_store;
pub mod event_store;
pub mod file_storage;
pub mod integrity;
pub mod key_manager;
pub mod lock;
pub mod seal_service;
pub(crate) mod wallet_transaction;
// Re-export StorageError from the centralized error module (Phase 3).
pub use crate::error::storage::StorageError;

/// Permission scope granted to a secondary authentication credential (e.g. Quick-PIN or Cashier-PIN).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SecondaryScope {
    /// Allows day-to-day transfers, signatures, and receiving, while blocking mnemonic export,
    /// new voucher issuance, profile edits, and security-critical recovery operations.
    DailyPay,
    /// Cashier / receive-only mode: allows viewing balance/status and receiving bundles/PoS payments,
    /// while blocking outgoing transfers and all security-critical actions.
    ///
    /// Intentionally retained in `human-money-core` even if the standard desktop wallet UI does not
    /// currently expose it, so specialized host applications (e.g., POS / cashier terminals) can
    /// enforce strict receive-only sessions.
    ReceiveOnly,
}

/// Active session access mode enforced by `AppService`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum AccessMode {
    /// Full master-password / mnemonic access.
    Full,
    /// Secondary day-to-day payment access.
    DailyPay,
    /// Secondary receive-only / cashier access.
    ///
    /// Intentionally retained in `human-money-core` so host applications (e.g., POS terminals) can
    /// opt into a session-level receive-only mode.
    ReceiveOnly,
}

impl AccessMode {
    /// Returns true if `self` satisfies `required`.
    pub fn satisfies(self, required: AccessMode) -> bool {
        match required {
            AccessMode::Full => self == AccessMode::Full,
            AccessMode::DailyPay => matches!(self, AccessMode::Full | AccessMode::DailyPay),
            AccessMode::ReceiveOnly => true,
        }
    }

    /// Returns the canonical camelCase identifier for error payloads and UI bridging.
    pub fn as_str(self) -> &'static str {
        match self {
            AccessMode::Full => "full",
            AccessMode::DailyPay => "dailyPay",
            AccessMode::ReceiveOnly => "receiveOnly",
        }
    }
}

impl From<SecondaryScope> for AccessMode {
    fn from(scope: SecondaryScope) -> Self {
        match scope {
            SecondaryScope::DailyPay => AccessMode::DailyPay,
            SecondaryScope::ReceiveOnly => AccessMode::ReceiveOnly,
        }
    }
}

/// Authentication method for storage access.
///
/// This enum is the single entry point for all credential types. Each variant
/// is self-contained and panic-free: helpers return `StorageError` instead of
/// unwrapping, and key derivation failures surface as typed errors.
pub enum AuthMethod<'a> {
    /// The master password of the user (used for key derivation).
    Password(&'a str),
    /// An already derived primary session key (skips key derivation).
    SessionKey([u8; 32]),
    /// A secondary credential (e.g. device-peppered PIN secret) unlocking `.secondary_auth.json`.
    Secondary(&'a str),
    /// An already derived secondary session key (skips secondary key derivation).
    SecondarySessionKey([u8; 32]),
    /// Authentication via a mnemonic phrase (for recovery).
    Mnemonic(
        &'a str,
        Option<&'a str>,
        crate::services::mnemonic::MnemonicLanguage,
    ),
    /// Authentication via the cryptographic identity (for recovery).
    RecoveryIdentity(&'a UserIdentity),
}

impl<'a> AuthMethod<'a> {
    /// Extracts the password as `&str` if the method is `Password`.
    pub fn get_password(&self) -> Result<&'a str, StorageError> {
        match self {
            AuthMethod::Password(p) => Ok(p),
            _ => Err(StorageError::InvalidAuthMethod {
                reason: "Password not available for this auth method".to_string(),
            }),
        }
    }

    /// Extracts the session key if the method is `SessionKey` or `SecondarySessionKey`.
    pub fn get_session_key(&self) -> Result<[u8; 32], StorageError> {
        match self {
            AuthMethod::SessionKey(key) | AuthMethod::SecondarySessionKey(key) => Ok(*key),
            _ => Err(StorageError::InvalidAuthMethod {
                reason: "Session key not available for this auth method".to_string(),
            }),
        }
    }
}

pub use file_storage::FileStorage;
pub use lock::WalletLockGuard;
