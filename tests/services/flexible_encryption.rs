// tests/flexible_encryption.rs
//!
//! Tests for flexible container encryption (Asymmetric, Symmetric, Cleartext).

use human_money_core::{
    VoucherCoreError,
    models::{
        profile::UserIdentity,
        secure_container::{ContainerConfig, EncryptionType, PayloadType, SecureContainer},
    },
    services::crypto::{self, encrypt_symmetric_password},
};

/// Tests that plaintext containers are blocked for financial payloads.
#[test]
#[cfg(feature = "test-utils")]
fn test_plaintext_blocked_for_financial_payloads() {
    let (pk, sk) =
        human_money_core::services::crypto::generate_ed25519_keypair_for_tests(Some("alice"));

    let alice_identity = UserIdentity {
        user_id: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_string(),
        signing_key: sk,
        public_key: pk,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };

    let payload = b"test financial payload";
    let result = SecureContainer::seal(
        &alice_identity,
        &ContainerConfig::Cleartext,
        payload,
        PayloadType::TransactionBundle,
    );

    assert!(
        matches!(
            result,
            Err(VoucherCoreError::PlaintextNotAllowedForFinancialPayload)
        ),
        "Expected PlaintextNotAllowedForFinancialPayload, got: {result:?}"
    );
}

/// Tests that plaintext is allowed for non-financial payloads.
#[test]
#[cfg(feature = "test-utils")]
fn test_plaintext_allowed_for_non_financial_payloads() {
    let (pk, sk) =
        human_money_core::services::crypto::generate_ed25519_keypair_for_tests(Some("alice"));

    let alice_identity = UserIdentity {
        user_id: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_string(),
        signing_key: sk,
        public_key: pk,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };

    let payload = b"test voucher for signing";
    let container = SecureContainer::seal(
        &alice_identity,
        &ContainerConfig::Cleartext,
        payload,
        PayloadType::VoucherForSigning,
    )
    .expect("Cleartext seal must succeed for non-financial payload");
    assert_eq!(
        container.open(Some(&alice_identity), None).unwrap(),
        payload
    );
    assert_eq!(container.et, EncryptionType::None);
    assert!(container.salt.is_none());
}

/// Tests symmetric encryption with password.
#[test]
#[cfg(feature = "test-utils")]
fn test_symmetric_encryption() {
    let (pk, sk) =
        human_money_core::services::crypto::generate_ed25519_keypair_for_tests(Some("alice"));

    let alice_identity = UserIdentity {
        user_id: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_string(),
        signing_key: sk,
        public_key: pk,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };

    let payload = b"secret payload";
    let password = "test123";

    let container = SecureContainer::seal(
        &alice_identity,
        &ContainerConfig::Password(password.to_string()),
        payload,
        PayloadType::VoucherForSigning,
    )
    .unwrap();

    assert_eq!(container.et, EncryptionType::Symmetric);
    let salt = container
        .salt
        .as_ref()
        .expect("Symmetric container must contain a salt");
    assert!(!salt.is_empty());

    let decrypted = container
        .open(Some(&alice_identity), Some(password))
        .unwrap();

    assert_eq!(decrypted, payload);

    let wrong_pw = container.open(Some(&alice_identity), Some("wrong"));
    assert!(
        matches!(wrong_pw, Err(VoucherCoreError::SymmetricEncryption(_))),
        "Wrong password must fail AEAD decryption, got: {wrong_pw:?}"
    );
}

/// Tests PBKDF2 key derivation functions.
#[test]
fn test_pbkdf2_key_derivation() {
    let payload = b"test payload";
    let password = "test123";

    let (ciphertext, salt) = encrypt_symmetric_password(payload, password).unwrap();
    let decrypted = crypto::decrypt_symmetric_password(&ciphertext, password, &salt).unwrap();
    assert_eq!(decrypted, payload);

    let result = crypto::decrypt_symmetric_password(&ciphertext, "wrong", &salt);
    assert!(
        matches!(result, Err(VoucherCoreError::SymmetricEncryption(_))),
        "Wrong PBKDF2 password must yield SymmetricEncryption error, got: {result:?}"
    );
}
