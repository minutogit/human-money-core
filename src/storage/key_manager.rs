//! # src/storage/key_manager.rs
//!
//! Key derivation and file-key unwrapping for [`FileStorage`](crate::storage::FileStorage).
//!
//! Extracted from `file_storage.rs` as part of the Streamline Phase-2
//! refactoring. All cryptographic material handling preserves 100% wire
//! compatibility with on-disk containers. The module is stateless; every
//! function is a thin, auditable wrapper around the underlying KDF or AEAD.

use super::{AuthMethod, StorageError};
use crate::services::crypto;
use crate::storage::file_storage::{ProfileStorageContainer, SecondaryKeySlot};
use ed25519_dalek::SigningKey;

#[cfg(not(any(test, feature = "test-utils")))]
use argon2::Argon2;

/// Size of the per-container KDF salt (bytes).
pub(crate) const SALT_SIZE: usize = 16;
/// Size of the derived master file key (bytes).
pub(crate) const KEY_SIZE: usize = 32;

/// Hardened Argon2id defaults for secondary credentials (e.g. device-peppered PIN).
pub const SECONDARY_KDF_M_KIB_DEFAULT: u32 = 131_072; // 128 MiB
pub const SECONDARY_KDF_T_COST_DEFAULT: u32 = 8;
pub const SECONDARY_KDF_P_COST_DEFAULT: u32 = 1;

pub const SECONDARY_KDF_M_KIB_MIN: u32 = 8;
pub const SECONDARY_KDF_M_KIB_MAX: u32 = 262_144; // 256 MiB OOM guard
pub const SECONDARY_KDF_T_COST_MIN: u32 = 1;
pub const SECONDARY_KDF_T_COST_MAX: u32 = 32;
pub const SECONDARY_KDF_P_COST_MIN: u32 = 1;
pub const SECONDARY_KDF_P_COST_MAX: u32 = 4;

/// Derives the authenticated store binding commitment (HMSEC-SA05-04/-07).
///
/// SHA3-256 over the secret file key concatenated with the exact serialized
/// `VoucherStorageContainer` bytes (length-prefixed via
/// `crypto::get_hash_from_slices`). Mixing in the file key makes the value a
/// keyed commitment: an attacker with disk write access (but without the
/// wallet credentials) cannot recompute it over a rolled-back store, and the
/// fixed 32-byte key length rules out concatenation ambiguity (SHA3 is not
/// susceptible to length-extension anyway).
pub(crate) fn derive_store_binding_hash(
    file_key: &[u8; KEY_SIZE],
    store_container_bytes: &[u8],
) -> String {
    crypto::get_hash_from_slices(&[file_key.as_slice(), store_container_bytes])
}

/// Decrypts the master file key (`file_key`) using primary or mnemonic authentication methods.
/// Secondary auth slots are intentionally NOT accepted here unless provided via
/// `get_file_key_with_secondary` (so backup repackaging cannot unwrap via secondary credentials).
#[cfg(test)]
pub(crate) fn get_file_key(
    auth: &AuthMethod,
    container: &ProfileStorageContainer,
) -> Result<zeroize::Zeroizing<Vec<u8>>, StorageError> {
    get_file_key_with_secondary(auth, container, None)
}

/// Decrypts the master file key (`file_key`) using any supported authentication method,
/// including an optional on-disk [`SecondaryKeySlot`].
pub(crate) fn get_file_key_with_secondary(
    auth: &AuthMethod,
    container: &ProfileStorageContainer,
    secondary_slot: Option<&SecondaryKeySlot>,
) -> Result<zeroize::Zeroizing<Vec<u8>>, StorageError> {
    match auth {
        AuthMethod::Password(password) => {
            let password_key = zeroize::Zeroizing::new(derive_key_from_password(
                password,
                &container.password_kdf_salt,
            )?);
            crypto::decrypt_data(&password_key, &container.password_wrapped_key_with_nonce)
                .map(zeroize::Zeroizing::new)
                .map_err(|_| StorageError::AuthenticationFailed)
        }
        AuthMethod::SessionKey(session_key) => {
            crypto::decrypt_data(session_key, &container.password_wrapped_key_with_nonce)
                .map(zeroize::Zeroizing::new)
                .map_err(|_| StorageError::AuthenticationFailed)
        }
        AuthMethod::Secondary(secret) => {
            if secret.is_empty() {
                return Err(StorageError::EmptyPassword);
            }
            let slot = secondary_slot.ok_or(StorageError::AuthenticationFailed)?;
            let sec_key = zeroize::Zeroizing::new(derive_secondary_key(
                secret,
                &slot.kdf_salt,
                slot.m_kib,
                slot.t_cost,
                slot.p_cost,
            )?);
            crypto::decrypt_data(&sec_key, &slot.wrapped_file_key_with_nonce)
                .map(zeroize::Zeroizing::new)
                .map_err(|_| StorageError::AuthenticationFailed)
        }
        AuthMethod::SecondarySessionKey(session_key) => {
            let slot = secondary_slot.ok_or(StorageError::AuthenticationFailed)?;
            crypto::decrypt_data(session_key, &slot.wrapped_file_key_with_nonce)
                .map(zeroize::Zeroizing::new)
                .map_err(|_| StorageError::AuthenticationFailed)
        }
        AuthMethod::Mnemonic(mnemonic, passphrase, language) => {
            let (_, signing_key) = crypto::derive_ed25519_keypair(mnemonic, *passphrase, *language)
                .map_err(|e| StorageError::KeyDerivationFailed {
                    method: "mnemonic".to_string(),
                    reason: e.to_string(),
                })?;
            let mnemonic_key = zeroize::Zeroizing::new(derive_key_from_signing_key(
                &signing_key,
                &container.mnemonic_kdf_salt,
            )?);
            crypto::decrypt_data(&mnemonic_key, &container.mnemonic_wrapped_key_with_nonce)
                .map(zeroize::Zeroizing::new)
                .map_err(|_| StorageError::AuthenticationFailed)
        }
        AuthMethod::RecoveryIdentity(identity) => {
            let mnemonic_key = zeroize::Zeroizing::new(derive_key_from_signing_key(
                &identity.signing_key,
                &container.mnemonic_kdf_salt,
            )?);
            crypto::decrypt_data(&mnemonic_key, &container.mnemonic_wrapped_key_with_nonce)
                .map(zeroize::Zeroizing::new)
                .map_err(|_| StorageError::AuthenticationFailed)
        }
    }
}

/// Validates secondary Argon2id KDF parameters against strict OOM/DoS bounds.
pub(crate) fn validate_secondary_kdf_params(
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<(), StorageError> {
    if !(SECONDARY_KDF_M_KIB_MIN..=SECONDARY_KDF_M_KIB_MAX).contains(&m_kib)
        || !(SECONDARY_KDF_T_COST_MIN..=SECONDARY_KDF_T_COST_MAX).contains(&t_cost)
        || !(SECONDARY_KDF_P_COST_MIN..=SECONDARY_KDF_P_COST_MAX).contains(&p_cost)
    {
        return Err(StorageError::KeyDerivationFailed {
            method: "secondary".to_string(),
            reason: format!(
                "Secondary KDF parameters out of bounds (m_kib={}, t_cost={}, p_cost={})",
                m_kib, t_cost, p_cost
            ),
        });
    }
    Ok(())
}

/// Derives a secondary slot wrapping key using explicit Argon2id parameters (even in test builds).
pub fn derive_secondary_key_argon2(
    secret: &str,
    salt: &[u8; SALT_SIZE],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; KEY_SIZE], StorageError> {
    if secret.is_empty() {
        return Err(StorageError::EmptyPassword);
    }
    validate_secondary_kdf_params(m_kib, t_cost, p_cost)?;
    let params = argon2::Params::new(m_kib, t_cost, p_cost, Some(KEY_SIZE)).map_err(|e| {
        StorageError::KeyDerivationFailed {
            method: "secondary".to_string(),
            reason: e.to_string(),
        }
    })?;
    let argon2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; KEY_SIZE];
    argon2
        .hash_password_into(secret.as_bytes(), salt, &mut key)
        .map_err(|e| StorageError::KeyDerivationFailed {
            method: "secondary".to_string(),
            reason: e.to_string(),
        })?;
    Ok(key)
}

/// Derives a secondary slot wrapping key (Argon2id in release; bounded fast SHA-256 in test-utils).
pub(crate) fn derive_secondary_key(
    secret: &str,
    salt: &[u8; SALT_SIZE],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; KEY_SIZE], StorageError> {
    if secret.is_empty() {
        return Err(StorageError::EmptyPassword);
    }
    validate_secondary_kdf_params(m_kib, t_cost, p_cost)?;
    #[cfg(any(test, feature = "test-utils"))]
    {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"HMC_SEC_TEST_V1");
        hasher.update(secret.as_bytes());
        hasher.update(salt);
        hasher.update(m_kib.to_le_bytes());
        hasher.update(t_cost.to_le_bytes());
        hasher.update(p_cost.to_le_bytes());
        let result = hasher.finalize();
        let mut key = [0u8; KEY_SIZE];
        key.copy_from_slice(&result[..KEY_SIZE]);
        Ok(key)
    }
    #[cfg(not(any(test, feature = "test-utils")))]
    {
        derive_secondary_key_argon2(secret, salt, m_kib, t_cost, p_cost)
    }
}

/// Helper to get Argon2 instance with appropriate parameters for the environment.
#[cfg(not(any(test, feature = "test-utils")))]
fn get_argon2() -> Argon2<'static> {
    Argon2::default()
}

/// Derives a cryptographic key from a password and salt.
///
/// In release builds this uses Argon2id (via `argon2::Argon2::default`);
/// under `test` or `test-utils` a fast SHA-256 fallback is used to keep
/// the test suite responsive. The branching and error messages are preserved
/// verbatim from the original `file_storage.rs` implementation to maintain
/// binary and behavioural compatibility.
pub(crate) fn derive_key_from_password(
    password: &str,
    salt: &[u8; SALT_SIZE],
) -> Result<[u8; KEY_SIZE], StorageError> {
    #[cfg(any(test, feature = "test-utils"))]
    {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(password.as_bytes());
        hasher.update(salt);
        let result = hasher.finalize();
        let mut key = [0u8; KEY_SIZE];
        key.copy_from_slice(&result[..KEY_SIZE]);
        Ok(key)
    }
    #[cfg(not(any(test, feature = "test-utils")))]
    {
        let mut key = [0u8; KEY_SIZE];
        get_argon2()
            .hash_password_into(password.as_bytes(), salt, &mut key)
            .map_err(|e| StorageError::KeyDerivationFailed {
                method: "password".to_string(),
                reason: e.to_string(),
            })?;
        Ok(key)
    }
}

/// Derives a cryptographic key from the private key of the identity.
///
/// Mirrors `derive_key_from_signing_key` from `file_storage.rs` with identical
/// cfg-gating and error handling.
pub(crate) fn derive_key_from_signing_key(
    signing_key: &SigningKey,
    salt: &[u8; SALT_SIZE],
) -> Result<[u8; KEY_SIZE], StorageError> {
    let signing_bytes = zeroize::Zeroizing::new(signing_key.to_bytes());
    #[cfg(any(test, feature = "test-utils"))]
    {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(signing_bytes.as_slice());
        hasher.update(salt);
        let result = hasher.finalize();
        let mut key = [0u8; KEY_SIZE];
        key.copy_from_slice(&result[..KEY_SIZE]);
        Ok(key)
    }
    #[cfg(not(any(test, feature = "test-utils")))]
    {
        let mut key = [0u8; KEY_SIZE];
        get_argon2()
            .hash_password_into(signing_bytes.as_slice(), salt, &mut key)
            .map_err(|e| StorageError::KeyDerivationFailed {
                method: "identity".to_string(),
                reason: e.to_string(),
            })?;
        Ok(key)
    }
}

/// Derives the mnemonic-vault wrapping key directly from raw BIP-39 entropy (never from signing_key).
pub(crate) fn derive_key_from_entropy(entropy: &[u8], salt: &[u8; SALT_SIZE]) -> [u8; KEY_SIZE] {
    let mut key = [0u8; KEY_SIZE];
    hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), entropy)
        .expand(b"HMC_VAULT_ENTROPY_WRAP_V1", &mut key)
        .expect("32 bytes is a valid HKDF output length");
    key
}

/// Derives the AEAD key authenticating `.secondary_auth.json` scope binding from `file_key`.
pub(crate) fn derive_scope_auth_key(file_key: &[u8; KEY_SIZE]) -> [u8; KEY_SIZE] {
    let mut key = [0u8; KEY_SIZE];
    hkdf::Hkdf::<sha2::Sha256>::new(None, file_key)
        .expand(b"HMC_SECONDARY_SCOPE_AUTH_V1", &mut key)
        .expect("32 bytes is a valid HKDF output length");
    key
}

/// Derives a domain-separated per-file AEAD subkey from the master `file_key` and
/// normalized wallet-relative path (`HMC_FILE_KEY_V1:<rel_path>`), preventing cross-file
/// ciphertext substitution attacks.
pub(crate) fn derive_file_subkey(
    master_file_key: &[u8; KEY_SIZE],
    rel_path: &str,
) -> zeroize::Zeroizing<[u8; KEY_SIZE]> {
    let mut subkey = zeroize::Zeroizing::new([0u8; KEY_SIZE]);
    let normalized = rel_path.replace('\\', "/");
    let info = format!("HMC_FILE_KEY_V1:{normalized}");
    hkdf::Hkdf::<sha2::Sha256>::new(None, master_file_key)
        .expand(info.as_bytes(), subkey.as_mut_slice())
        .expect("32 bytes is a valid HKDF output length");
    subkey
}

/// Derives the account-specific, domain-separated backup recovery key.
pub fn derive_backup_envelope_key_from_identity(
    identity: &crate::models::profile::UserIdentity,
) -> [u8; 32] {
    let mut key = [0; 32];
    let signing_bytes = zeroize::Zeroizing::new(identity.signing_key.to_bytes());
    hkdf::Hkdf::<sha2::Sha256>::new(None, signing_bytes.as_slice())
        .expand(b"HMC_BACKUP_ENVELOPE_KEY_V1", &mut key)
        .expect("32 bytes is a valid HKDF output length");
    key
}

/// Backup repackaging supporting an optional local `SecondaryKeySlot` when exporting
/// `MnemonicOnly` backups during an unlocked `DailyPay` or `ReceiveOnly` session.
pub(crate) fn repackage_profile_for_backup_with_slot(
    bytes: &[u8],
    auth: &AuthMethod,
    protection: &crate::models::backup::BackupProtection<'_>,
    secondary_slot: Option<&SecondaryKeySlot>,
) -> Result<Vec<u8>, StorageError> {
    use crate::models::backup::BackupProtection;
    use rand_core::{OsRng, RngCore};
    let mut container: ProfileStorageContainer = serde_json::from_slice(bytes)?;
    let key = get_file_key_with_secondary(auth, &container, secondary_slot)?;
    let old_pw_salt = container.password_kdf_salt;
    OsRng.fill_bytes(&mut container.password_kdf_salt);
    match protection {
        BackupProtection::MnemonicOnly => {
            OsRng.fill_bytes(&mut container.password_wrapped_key_with_nonce);
            OsRng.fill_bytes(&mut container.password_wrapped_vault_key_with_nonce);
        }
        BackupProtection::CustomBackupPassword(password) => {
            if password.is_empty() {
                return Err(StorageError::EmptyPassword);
            }
            let old_pw_key = zeroize::Zeroizing::new(match auth {
                AuthMethod::Password(p) => derive_key_from_password(p, &old_pw_salt)?,
                AuthMethod::SessionKey(sk) => *sk,
                _ => {
                    return Err(StorageError::InvalidAuthMethod {
                        reason: "Master password or primary session key required for custom backup password".to_string(),
                    });
                }
            });
            let vault_key = zeroize::Zeroizing::new(
                crypto::decrypt_data(
                    &old_pw_key,
                    &container.password_wrapped_vault_key_with_nonce,
                )
                .map_err(|_| StorageError::AuthenticationFailed)?,
            );
            let wrapping = zeroize::Zeroizing::new(derive_key_from_password(
                password,
                &container.password_kdf_salt,
            )?);
            container.password_wrapped_key_with_nonce = crypto::encrypt_data(&wrapping, &key)
                .map_err(|e| StorageError::EncryptionFailed {
                    reason: e.to_string(),
                })?;
            container.password_wrapped_vault_key_with_nonce =
                crypto::encrypt_data(&wrapping, &vault_key).map_err(|e| {
                    StorageError::EncryptionFailed {
                        reason: e.to_string(),
                    }
                })?;
        }
    }
    Ok(serde_json::to_vec(&container)?)
}
