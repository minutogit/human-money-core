//! # tests/recovery_mnemonic_retention.rs
//!
//! Verification tests for Stage 1 (CORE-015):
//! Encrypted BIP-39 mnemonic entropy retention in ProfilePayload and password-verified export_mnemonic.

use human_money_core::app_service::AppService;
use human_money_core::models::backup::{BackupProtection, BackupRestoreCredentials};
use human_money_core::models::storage_integrity::IntegrityReport;
use human_money_core::models::voucher::ValueDefinition;
use human_money_core::services::mnemonic::{MnemonicLanguage, MnemonicProcessor};
use human_money_core::{Error, NewVoucherData, StorageError};
use tempfile::tempdir;

const MINUTO_STANDARD_TOML: &str = include_str!("../voucher_standards/minuto_v1/standard.toml");

/// Test 1: 12w & 24w English + German to_entropy / from_entropy roundtrips and error checks.
#[test]
fn test_mnemonic_entropy_conversion_roundtrip() {
    // 12 words (16 bytes) and 24 words (32 bytes) for English
    for byte_len in [16, 32] {
        let mut entropy = vec![0u8; byte_len];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut entropy);

        let phrase = MnemonicProcessor::from_entropy(&entropy, MnemonicLanguage::English)
            .expect("English from_entropy failed");
        let expected_words = if byte_len == 16 { 12 } else { 24 };
        assert_eq!(phrase.split_whitespace().count(), expected_words);

        let recovered = MnemonicProcessor::to_entropy(&phrase, MnemonicLanguage::English)
            .expect("English to_entropy failed");
        assert_eq!(recovered, entropy);
    }

    // 12 words (16 bytes) and 24 words (32 bytes) for German
    for byte_len in [16, 32] {
        let mut entropy = vec![0u8; byte_len];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut entropy);

        let phrase = MnemonicProcessor::from_entropy(&entropy, MnemonicLanguage::German)
            .expect("German from_entropy failed");
        let expected_words = if byte_len == 16 { 12 } else { 24 };
        assert_eq!(phrase.split_whitespace().count(), expected_words);

        let recovered = MnemonicProcessor::to_entropy(&phrase, MnemonicLanguage::German)
            .expect("German to_entropy failed");
        assert_eq!(recovered, entropy);
    }

    // Error check: Invalid entropy lengths (e.g. 15 bytes, 33 bytes)
    for invalid_len in [15usize, 33] {
        let en_res =
            MnemonicProcessor::from_entropy(&vec![0u8; invalid_len], MnemonicLanguage::English);
        assert!(
            matches!(en_res, Err(Error::Crypto(ref msg)) if msg.contains("Invalid entropy")),
            "Expected Crypto Invalid entropy error for {invalid_len}B English, got: {:?}",
            en_res
        );
        let de_res =
            MnemonicProcessor::from_entropy(&vec![0u8; invalid_len], MnemonicLanguage::German);
        assert!(
            matches!(de_res, Err(Error::Crypto(ref msg)) if msg.contains("Invalid entropy length")),
            "Expected Crypto Invalid entropy length error for {invalid_len}B German, got: {:?}",
            de_res
        );
    }

    // Error check: Invalid checksum in German phrase
    let bad_checksum_german =
        "abbau abbau abbau abbau abbau abbau abbau abbau abbau abbau abbau abbau";
    let res = MnemonicProcessor::to_entropy(bad_checksum_german, MnemonicLanguage::German);
    assert!(
        matches!(res, Err(Error::Crypto(ref msg)) if msg.contains("checksum mismatch")),
        "Expected Crypto checksum mismatch error, got: {:?}",
        res
    );

    // Error check: Invalid word in German phrase (CWE-209 safe message)
    let bad_word_german =
        "abbau abbau abbau abbau abbau abbau abbau abbau abbau abbau abbau invalidgermanword";
    let res = MnemonicProcessor::to_entropy(bad_word_german, MnemonicLanguage::German);
    match res {
        Err(Error::Crypto(msg)) => {
            assert!(
                msg.contains("Nummer"),
                "Expected word-index diagnostic, got: {msg}"
            );
            assert!(
                !msg.contains("invalidgermanword"),
                "CWE-209 leak: error echoed invalid word: {msg}"
            );
        }
        other => panic!(
            "Expected Err(Error::Crypto(_)) for invalid German word, got: {:?}",
            other
        ),
    }
}

/// Test 2: create_profile(..., retain_mnemonic = true, human_money_core::ProfileCreationOrigin::Fresh) -> export_mnemonic
/// (valid password succeeds, wrong password fails, empty password fails, has_bip39_passphrase accurate while passphrase never stored)
#[test]
fn test_create_profile_retain_mnemonic_and_password_verified_export() {
    let dir = tempdir().unwrap();
    let mut app = AppService::new(dir.path()).unwrap();
    let mnemonic = AppService::generate_mnemonic(12, MnemonicLanguage::English).unwrap();
    let password = "correct-password-42";
    let secret_passphrase = "my-secret-25th-word";

    app.create_profile(
        "Alice Retained",
        &mnemonic,
        Some(secret_passphrase),
        Some("al"),
        password,
        MnemonicLanguage::English,
        "device-a".into(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .expect("Profile creation must succeed");

    // 1. Correct password exports the mnemonic
    let export_result = app
        .export_mnemonic(password)
        .expect("export_mnemonic must succeed with correct password");
    let (exported_phrase, exported_lang, has_passphrase) =
        export_result.expect("export_mnemonic must return Some when retain_mnemonic is true");
    assert_eq!(exported_phrase, mnemonic);
    assert_eq!(exported_lang, MnemonicLanguage::English);
    assert!(
        has_passphrase,
        "has_bip39_passphrase must be true when passphrase was provided"
    );
    // CRITICAL: The 25th-word passphrase must NEVER be included in the phrase
    assert!(!exported_phrase.contains(secret_passphrase));

    // 2. Wrong password fails
    let wrong_res = app.export_mnemonic("wrong-password");
    assert!(
        matches!(
            wrong_res,
            Err(Error::Storage(StorageError::AuthenticationFailed))
        ),
        "Expected AuthenticationFailed, got: {:?}",
        wrong_res
    );

    // 3. Empty password fails
    let empty_res = app.export_mnemonic("");
    assert!(
        matches!(empty_res, Err(Error::Storage(StorageError::EmptyPassword))),
        "Expected EmptyPassword, got: {:?}",
        empty_res
    );

    // 4. Locked wallet fails
    app.logout();
    let locked_res = app.export_mnemonic(password);
    assert!(
        matches!(locked_res, Err(Error::WalletLocked)),
        "Expected WalletLocked, got: {:?}",
        locked_res
    );
}

/// Test 3: Silent-Wipe protection test
/// create_profile(..., true, human_money_core::ProfileCreationOrigin::Fresh) -> create_new_voucher (triggers wallet.save()) -> logout -> login -> export_mnemonic
/// still returns exact original words and language.
#[test]
fn test_silent_wipe_protection_after_voucher_mutation_and_relogin() {
    let dir = tempdir().unwrap();
    let mut app = AppService::new(dir.path()).unwrap();
    let mnemonic = AppService::generate_mnemonic(12, MnemonicLanguage::German).unwrap();
    let password = "secure-password-german";

    app.create_profile(
        "Bob German",
        &mnemonic,
        None,
        Some("bg"),
        password,
        MnemonicLanguage::German,
        "device-bob".into(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .expect("Profile creation must succeed");

    let folder_name = app.list_profiles().unwrap()[0].folder_name.clone();
    let user_id = app.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    // Trigger wallet mutation and save by creating a new voucher
    let voucher_data = NewVoucherData {
        validity_duration: Some("P3Y".to_string()),
        non_redeemable_test_voucher: true,
        nominal_value: ValueDefinition {
            amount: "50".to_string(),
            unit: "Minuto".to_string(),
            ..Default::default()
        },
        collateral: None,
        creator_profile: human_money_core::models::profile::PublicProfile {
            id: Some(user_id),
            first_name: Some("Bob".to_string()),
            ..Default::default()
        },
        layer2_anchor: None,
        required_signatures: std::collections::BTreeMap::new(),
    };

    let _voucher = app
        .create_new_voucher(MINUTO_STANDARD_TOML, voucher_data, Some(password))
        .expect("Voucher creation must succeed");

    // Logout and relogin
    app.logout();
    assert!(!app.is_wallet_unlocked());

    app.login(&folder_name, password, false, "device-bob".into())
        .expect("Login must succeed");

    // export_mnemonic must still return the exact original phrase and German language
    let export_result = app
        .export_mnemonic(password)
        .expect("export_mnemonic must succeed after relogin")
        .expect("Mnemonic must still be present");

    assert_eq!(
        export_result.0, mnemonic,
        "Original German mnemonic must survive wallet.save and relogin without silent wipe"
    );
    assert_eq!(export_result.1, MnemonicLanguage::German);
    assert!(
        !export_result.2,
        "has_bip39_passphrase must be false when no passphrase was given"
    );
}

/// Test 4: Backup roundtrip test
/// create_differential_backup -> restore_backup preserves mnemonic_entropy, mnemonic_language,
/// has_bip39_passphrase inside profile.enc and allows export_mnemonic after restore.
#[test]
fn test_backup_roundtrip_preserves_mnemonic_retention() {
    let dir = tempdir().unwrap();
    let mut app = AppService::new(dir.path()).unwrap();
    let mnemonic = AppService::generate_mnemonic(12, MnemonicLanguage::English).unwrap();
    let local_password = "alice-local-pw";

    app.create_profile(
        "Alice Backup",
        &mnemonic,
        Some("backup-passphrase"),
        Some("ab"),
        local_password,
        MnemonicLanguage::English,
        "device-alpha".into(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .expect("Profile creation must succeed");

    // Create a differential MnemonicOnly backup
    let backup = app
        .create_differential_backup(None, BackupProtection::MnemonicOnly, Some(local_password))
        .expect("Backup creation must succeed");

    let restore_credentials = BackupRestoreCredentials::Mnemonic {
        phrase: &mnemonic,
        passphrase: Some("backup-passphrase"),
        prefix: Some("ab"),
        language: MnemonicLanguage::English,
    };

    // Restore into a completely fresh AppService instance on another device
    let target_dir = tempdir().unwrap();
    let mut restored_app = AppService::new(target_dir.path()).unwrap();
    let new_password = "brand-new-device-password";
    let restore_result = restored_app
        .restore_backup(
            &backup.encrypted_manifest_bytes,
            &backup.put_blobs,
            restore_credentials,
            new_password,
            "device-beta".into(),
        )
        .expect("Restore backup must succeed");

    // Immediately export with the new password
    let export_res = restored_app
        .export_mnemonic(new_password)
        .expect("export_mnemonic on restored wallet must succeed")
        .expect("Mnemonic must be retained in restored wallet");

    assert_eq!(
        export_res.0, mnemonic,
        "Restored phrase must match original phrase exactly"
    );
    assert_eq!(export_res.1, MnemonicLanguage::English);
    assert!(export_res.2, "has_bip39_passphrase must still be true");

    // Relogin check on restored device
    restored_app.logout();
    restored_app
        .login(
            &restore_result.folder_name,
            new_password,
            false,
            "device-beta".into(),
        )
        .expect("Login on restored device must succeed");

    let post_relogin_export = restored_app
        .export_mnemonic(new_password)
        .expect("export_mnemonic after relogin on restored device must succeed")
        .expect("Mnemonic must still be retained");

    assert_eq!(post_relogin_export.0, mnemonic);
    assert_eq!(post_relogin_export.1, MnemonicLanguage::English);
    assert!(post_relogin_export.2);
}

/// Test 5: retain_mnemonic = false test
/// create_profile(..., false, human_money_core::ProfileCreationOrigin::Fresh) -> export_mnemonic returns Ok(None) and check_integrity() passes cleanly.
#[test]
fn test_retain_mnemonic_false_expert_mode() {
    let dir = tempdir().unwrap();
    let mut app = AppService::new(dir.path()).unwrap();
    let mnemonic = AppService::generate_mnemonic(12, MnemonicLanguage::English).unwrap();
    let password = "zero-knowledge-expert-pw";

    app.create_profile(
        "Expert Zero Knowledge",
        &mnemonic,
        None,
        Some("zk"),
        password,
        MnemonicLanguage::English,
        "device-zk".into(),
        false, // Do NOT retain mnemonic,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .expect("Profile creation must succeed");

    let folder_name = app.list_profiles().unwrap()[0].folder_name.clone();

    // 1. export_mnemonic returns Ok(None)
    let export_res = app.export_mnemonic(password).expect("Call must succeed");
    assert!(
        export_res.is_none(),
        "export_mnemonic must return None when retain_mnemonic is false"
    );

    // 2. Integrity check passes cleanly
    let integrity = app
        .check_integrity(Some(password))
        .expect("check_integrity must succeed");
    assert_eq!(integrity, IntegrityReport::Valid);

    // 3. Logout and login
    app.logout();
    app.login(&folder_name, password, false, "device-zk".into())
        .expect("Login must succeed");

    let post_login_export = app.export_mnemonic(password).expect("Call must succeed");
    assert!(post_login_export.is_none());

    let post_login_integrity = app
        .check_integrity(Some(password))
        .expect("check_integrity must succeed");
    assert_eq!(post_login_integrity, IntegrityReport::Valid);
}
