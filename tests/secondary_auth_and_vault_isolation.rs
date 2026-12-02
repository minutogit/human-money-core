//! Integration tests for `CORE-017`:
//! - Secondary auth slots (`.secondary_auth.json`) with `DailyPay` & `ReceiveOnly` scopes
//! - Cryptographic isolation of BIP-39 mnemonic entropy from `ProfilePayload`
//! - `AccessMode` enforcement, `elevate_session`, `wipe_secondary_auth_slot`, and backup isolation

use human_money_core::app_service::AppService;
use human_money_core::error::AppError;
use human_money_core::models::backup::{BackupProtection, BackupRestoreCredentials};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::storage_integrity::IntegrityReport;
use human_money_core::models::voucher::ValueDefinition;
use human_money_core::services::crypto;
use human_money_core::services::mnemonic::MnemonicLanguage;
use human_money_core::storage::key_manager::derive_secondary_key_argon2;
use human_money_core::wallet::MultiTransferRequest;
use human_money_core::{AccessMode, Error, NewVoucherData, SecondaryScope, StorageError};
use std::collections::HashMap;
use tempfile::tempdir;

const MINUTO_STANDARD_TOML: &str = include_str!("../voucher_standards/minuto_v1/standard.toml");

fn setup_creator_profile(
    dir: &std::path::Path,
    master_pw: &str,
    device_id: &str,
) -> (AppService, String, String) {
    let mut app = AppService::new(dir).unwrap();
    let mnemonic = AppService::generate_mnemonic(12, MnemonicLanguage::English).unwrap();
    app.create_profile(
        "Alice Creator",
        &mnemonic,
        None,
        Some("al"),
        master_pw,
        MnemonicLanguage::English,
        device_id.into(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .unwrap();
    let folder = app.list_profiles().unwrap()[0].folder_name.clone();
    (app, mnemonic, folder)
}

#[test]
fn test_cryptographic_mnemonic_vault_isolation_and_elevate_session() {
    let dir = tempdir().unwrap();
    let master_pw = "Master-Secret-99!";
    let pin_secret = "derived-pepper-pin-secret-01";
    let (mut app, mnemonic, folder) = setup_creator_profile(dir.path(), master_pw, "dev-alice");

    assert_eq!(app.get_access_mode().unwrap(), AccessMode::Full);
    assert!(!app.has_secondary_auth(&folder).unwrap());

    app.enable_secondary_auth(master_pw, pin_secret, SecondaryScope::DailyPay)
        .unwrap();
    assert!(app.has_secondary_auth(&folder).unwrap());

    // Log out and log in via secondary credential
    app.logout();
    let granted = app
        .login_with_secondary(&folder, pin_secret, false, "dev-alice".into())
        .unwrap();
    assert_eq!(granted, AccessMode::DailyPay);
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::DailyPay);

    // 1. Mnemonic entropy must NOT be loaded in RAM during secondary login
    let in_ram_entropy = app
        .with_wallet_and_identity(|_, id| id.mnemonic_entropy.is_some())
        .unwrap();
    assert!(
        !in_ram_entropy,
        "mnemonic_entropy must remain None in RAM during secondary sessions"
    );

    // 2. export_mnemonic with PIN must fail cryptographically
    let export_pin_err = app.export_mnemonic(pin_secret);
    assert!(matches!(
        export_pin_err,
        Err(Error::Storage(StorageError::AuthenticationFailed))
    ));

    // 3. On-disk `encrypted_profile_payload` must NOT contain `mnemonic_entropy`
    let profile_enc_bytes = std::fs::read(dir.path().join(&folder).join("profile.enc")).unwrap();
    let profile_json: serde_json::Value = serde_json::from_slice(&profile_enc_bytes).unwrap();
    assert!(profile_json.get("encrypted_mnemonic_vault").is_some());
    assert!(
        profile_json
            .get("password_wrapped_vault_key_with_nonce")
            .is_some()
    );

    // 4. Critical `Full`-only operations are blocked in `DailyPay`
    let new_voucher_err = app.create_new_voucher(
        MINUTO_STANDARD_TOML,
        NewVoucherData {
            creator_profile: PublicProfile::default(),
            nominal_value: ValueDefinition {
                amount: "60".into(),
                unit: "Minuten".into(),
                ..Default::default()
            },
            validity_duration: None,
            non_redeemable_test_voucher: true,
            collateral: None,
            layer2_anchor: None,
            required_signatures: std::collections::BTreeMap::new(),
        },
        None,
    );
    assert!(matches!(
        new_voucher_err,
        Err(Error::App(AppError::InsufficientAccessMode { .. }))
    ));

    let profile_update_err = app.update_public_profile(PublicProfile::default(), None);
    assert!(matches!(
        profile_update_err,
        Err(Error::App(AppError::InsufficientAccessMode { .. }))
    ));

    // 5. Unlock secondary session and perform a storage write (save_blob) ->
    // MUST NOT wipe the isolated mnemonic vault on disk!
    app.unlock_secondary_session(pin_secret, 300).unwrap();
    app.save_blob(
        human_money_core::StorageTier::Sealed,
        "ui_prefs",
        b"{\"theme\":\"light\"}",
        None,
    )
    .unwrap();
    assert_eq!(
        app.load_blob(human_money_core::StorageTier::Sealed, "ui_prefs", None)
            .unwrap(),
        b"{\"theme\":\"light\"}"
    );

    // 6. Elevate session with Master Password -> restores Full access + mnemonic vault
    app.elevate_session(master_pw, 300).unwrap();
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::Full);
    let exported = app.export_mnemonic(master_pw).unwrap().unwrap();
    assert_eq!(exported.0, mnemonic);
    assert_eq!(exported.1, MnemonicLanguage::English);
}

#[test]
fn test_receive_only_and_daily_pay_access_enforcement() {
    let alice_dir = tempdir().unwrap();
    let bob_dir = tempdir().unwrap();

    let alice_pw = "Alice-Master-123!";
    let bob_pw = "Bob-Master-123!";
    let bob_pin = "bob-cashier-pin";
    let bob_pay_pin = "bob-daily-pin";

    let (mut alice, _, _) = setup_creator_profile(alice_dir.path(), alice_pw, "dev-alice");
    let alice_id = alice
        .with_wallet_and_identity(|_, id| id.user_id.clone())
        .unwrap();

    let (mut bob, _, bob_folder) = setup_creator_profile(bob_dir.path(), bob_pw, "dev-bob");
    let bob_id = bob
        .with_wallet_and_identity(|_, id| id.user_id.clone())
        .unwrap();

    // Alice creates an active test voucher using freetaler_v1 (no external guarantors needed)
    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let voucher = alice
        .create_new_voucher(
            &freetaler_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id.clone()),
                    first_name: Some("Alice".into()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100".into(),
                    ..Default::default()
                },
                validity_duration: None,
                non_redeemable_test_voucher: true,
                collateral: None,
                layer2_anchor: None,
                required_signatures: std::collections::BTreeMap::new(),
            },
            Some(alice_pw),
        )
        .unwrap();

    let mut standards = HashMap::new();
    standards.insert(voucher.voucher_standard.uuid.clone(), freetaler_toml);

    let alice_local_id =
        human_money_core::Wallet::calculate_local_instance_id(&voucher, &alice_id).unwrap();
    let bundle_to_bob = alice
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: bob_id.clone(),
                sources: vec![human_money_core::wallet::SourceTransfer {
                    local_instance_id: alice_local_id,
                    amount_to_send: "100".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: None,
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(alice_pw),
        )
        .unwrap();

    // Bob enables ReceiveOnly cashier PIN
    bob.enable_secondary_auth(bob_pw, bob_pin, SecondaryScope::ReceiveOnly)
        .unwrap();
    bob.logout();

    let mode = bob
        .login_with_secondary(&bob_folder, bob_pin, false, "dev-bob".into())
        .unwrap();
    assert_eq!(mode, AccessMode::ReceiveOnly);
    bob.unlock_secondary_session(bob_pin, 300).unwrap();

    // Receiving a bundle succeeds in ReceiveOnly mode!
    let recv_res = bob
        .receive_bundle(&bundle_to_bob.bundle_bytes, &standards, None, None, false)
        .unwrap();
    assert!(!recv_res.involved_vouchers.is_empty());

    // Sending back to Alice MUST fail in ReceiveOnly mode
    let bob_local_id = recv_res.involved_vouchers[0].clone();
    let send_err = bob.create_transfer_bundle(
        MultiTransferRequest {
            recipient_id: alice_id.clone(),
            sources: vec![human_money_core::wallet::SourceTransfer {
                local_instance_id: bob_local_id.clone(),
                amount_to_send: "40".into(),
            }],
            notes: None,
            sender_profile_name: None,
            use_privacy_mode: None,
            wot_sync_json: None,
            contact_card_json: None,
        },
        &standards,
        None,
        None,
    );
    assert!(matches!(
        send_err,
        Err(Error::App(AppError::InsufficientAccessMode { .. }))
    ));

    // Elevate -> switch to DailyPay PIN -> sending works while new voucher creation stays blocked
    bob.elevate_session(bob_pw, 300).unwrap();
    bob.enable_secondary_auth(bob_pw, bob_pay_pin, SecondaryScope::DailyPay)
        .unwrap();
    bob.logout();

    let pay_mode = bob
        .login_with_secondary(&bob_folder, bob_pay_pin, false, "dev-bob".into())
        .unwrap();
    assert_eq!(pay_mode, AccessMode::DailyPay);
    bob.unlock_secondary_session(bob_pay_pin, 300).unwrap();

    let send_ok = bob.create_transfer_bundle(
        MultiTransferRequest {
            recipient_id: alice_id,
            sources: vec![human_money_core::wallet::SourceTransfer {
                local_instance_id: bob_local_id,
                amount_to_send: "40".into(),
            }],
            notes: None,
            sender_profile_name: None,
            use_privacy_mode: None,
            wot_sync_json: None,
            contact_card_json: None,
        },
        &standards,
        None,
        None,
    );
    assert!(send_ok.is_ok(), "DailyPay must allow outgoing transfers");
}

#[test]
fn test_wipe_secondary_auth_slot_preserves_integrity_and_backups_exclude_secondary() {
    let dir = tempdir().unwrap();
    let master_pw = "Master-Backup-Pass-77!";
    let pin_secret = "device-peppered-pin-xyz";
    let (mut app, mnemonic, folder) = setup_creator_profile(dir.path(), master_pw, "dev-alice");

    app.enable_secondary_auth(master_pw, pin_secret, SecondaryScope::DailyPay)
        .unwrap();
    app.logout();

    // Login in DailyPay, unlock secondary session, and export MnemonicOnly backup
    app.login_with_secondary(&folder, pin_secret, false, "dev-alice".into())
        .unwrap();
    app.unlock_secondary_session(pin_secret, 300).unwrap();

    // CustomBackupPassword must be rejected without Full access
    let custom_err = app.create_differential_backup(
        None,
        BackupProtection::CustomBackupPassword("AnotherPass!"),
        None,
    );
    assert!(matches!(
        custom_err,
        Err(Error::App(AppError::InsufficientAccessMode { .. }))
    ));

    // MnemonicOnly auto-backup must succeed even from DailyPay session!
    let backup = app
        .create_differential_backup(None, BackupProtection::MnemonicOnly, None)
        .unwrap();
    // Ensure .secondary_auth.json is NOT in backup manifest
    let inspect = app
        .inspect_backup(
            &backup.encrypted_manifest_bytes,
            &BackupRestoreCredentials::Mnemonic {
                phrase: &mnemonic,
                passphrase: None,
                prefix: Some("al"),
                language: MnemonicLanguage::English,
            },
        )
        .unwrap();
    assert!(
        !inspect
            .manifest
            .blob_map
            .values()
            .any(|p| p.contains("secondary_auth"))
    );

    // Restore backup to new location -> secondary auth must be absent, mnemonic vault intact!
    let restore_dir = tempdir().unwrap();
    let mut restored = AppService::new(restore_dir.path()).unwrap();
    let outcome = restored
        .restore_backup(
            &backup.encrypted_manifest_bytes,
            &backup.put_blobs,
            BackupRestoreCredentials::Mnemonic {
                phrase: &mnemonic,
                passphrase: None,
                prefix: Some("al"),
                language: MnemonicLanguage::English,
            },
            "Restored-Master-99",
            "dev-restored".into(),
        )
        .unwrap();
    assert!(!restored.has_secondary_auth(&outcome.folder_name).unwrap());
    let exported = restored
        .export_mnemonic("Restored-Master-99")
        .unwrap()
        .unwrap();
    assert_eq!(exported.0, mnemonic);

    // Back in original wallet: wipe secondary auth slot while locked -> integrity stays Valid!
    app.logout();
    assert!(app.wipe_secondary_auth_slot(&folder).unwrap());
    assert!(!app.has_secondary_auth(&folder).unwrap());
    let wiped_login_err = app
        .login_with_secondary(&folder, pin_secret, false, "dev-alice".into())
        .unwrap_err();
    assert!(
        matches!(
            wiped_login_err,
            Error::Crypto(ref msg) if msg.contains("Secondary login failed")
        ),
        "login_with_secondary after wipe must fail closed, got: {wiped_login_err:?}"
    );

    app.login(&folder, master_pw, false, "dev-alice".into())
        .unwrap();
    assert_eq!(
        app.check_integrity(Some(master_pw)).unwrap(),
        IntegrityReport::Valid
    );
}

#[test]
fn test_real_argon2_secondary_kdf_and_bounds_check() {
    let salt = [7u8; 16];
    // Bounds rejections
    for (m_kib, t_cost, p_cost) in [(4, 1, 1), (512_000, 1, 1), (64, 0, 1), (64, 1, 0)] {
        let err = derive_secondary_key_argon2("secret", &salt, m_kib, t_cost, p_cost).unwrap_err();
        assert!(
            matches!(
                err,
                StorageError::KeyDerivationFailed { ref method, ref reason }
                    if method == "secondary" && reason.contains("out of bounds")
            ),
            "out-of-bounds Argon2 params ({m_kib}, {t_cost}, {p_cost}) must fail with KeyDerivationFailed, got: {err:?}"
        );
    }

    // Valid real Argon2id execution
    let k1 = derive_secondary_key_argon2("pepper-pin-123456", &salt, 1024, 2, 1).unwrap();
    let k2 = derive_secondary_key_argon2("pepper-pin-123456", &salt, 1024, 2, 1).unwrap();
    let k3 = derive_secondary_key_argon2("pepper-pin-123457", &salt, 1024, 2, 1).unwrap();
    assert_eq!(k1, k2);
    assert_ne!(k1, k3);
}

#[test]
fn test_hash_smoke() {
    let h1 = crypto::get_hash(b"smoke");
    let h2 = crypto::get_hash(b"smoke");
    let h_other = crypto::get_hash(b"other");
    assert_eq!(h1, h2, "hash output must be deterministic");
    assert_ne!(h1, h_other, "distinct inputs must produce distinct hashes");
    assert_eq!(
        bs58::decode(&h1)
            .into_vec()
            .expect("valid base58 hash")
            .len(),
        32
    );
}

#[test]
fn test_elevate_session_zero_duration_keeps_base_mode_and_no_ram_entropy() {
    let dir = tempdir().unwrap();
    let master_pw = "Master-Zero-99!";
    let pin_secret = "pin-secret-zero-01";
    let (mut app, _, folder) = setup_creator_profile(dir.path(), master_pw, "dev-zero");
    app.enable_secondary_auth(master_pw, pin_secret, SecondaryScope::DailyPay)
        .unwrap();
    app.logout();

    let granted = app
        .login_with_secondary(&folder, pin_secret, false, "dev-zero".into())
        .unwrap();
    assert_eq!(granted, AccessMode::DailyPay);
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::DailyPay);
    assert_eq!(app.get_base_access_mode().unwrap(), AccessMode::DailyPay);

    // Wrong password must fail
    assert!(matches!(
        app.elevate_session("Wrong-Master", 0),
        Err(Error::Storage(StorageError::AuthenticationFailed))
    ));

    // Valid master password with duration_seconds == 0 validates without elevating persistent session
    // or loading mnemonic entropy into RAM.
    app.elevate_session(master_pw, 0).unwrap();
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::DailyPay);
    assert_eq!(app.get_base_access_mode().unwrap(), AccessMode::DailyPay);
    assert!(!app.is_session_active());
    assert!(
        !app.with_wallet_and_identity(|_, id| id.mnemonic_entropy.is_some())
            .unwrap()
    );

    // Per-call master password override works for Full-protected operations without mutating mode.
    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let standards_dir = dir.path().join("voucher_standards");
    let imported_uuid = app
        .import_voucher_standard(
            freetaler_toml.as_bytes(),
            None,
            Some(master_pw),
            &standards_dir,
        )
        .unwrap();
    let alice_id = app
        .with_wallet_and_identity(|_, id| id.user_id.clone())
        .unwrap();
    let created = app.create_new_voucher(
        &freetaler_toml,
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(alice_id),
                first_name: Some("Alice".into()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "50".into(),
                ..Default::default()
            },
            validity_duration: None,
            non_redeemable_test_voucher: true,
            collateral: None,
            layer2_anchor: None,
            required_signatures: std::collections::BTreeMap::new(),
        },
        Some(master_pw),
    );
    assert!(created.is_ok());
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::DailyPay);

    // Deleting a standard still in use returns StandardInUse, but deleting an unused one needs Full override.
    let unused_std_dir = dir.path().join("unused_standards");
    let minuto_toml = human_money_core::test_utils::generate_signed_standard_toml(
        "voucher_standards/minuto_v1/standard.toml",
    );
    let unused_uuid = app
        .import_voucher_standard(
            minuto_toml.as_bytes(),
            None,
            Some(master_pw),
            &unused_std_dir,
        )
        .unwrap();
    assert!(matches!(
        app.delete_voucher_standard(&unused_uuid, None, &unused_std_dir),
        Err(Error::App(AppError::InsufficientAccessMode { .. }))
    ));
    app.delete_voucher_standard(&unused_uuid, Some(master_pw), &unused_std_dir)
        .unwrap();
    assert!(!unused_std_dir.join(&unused_uuid).exists());
    assert!(standards_dir.join(&imported_uuid).exists());
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::DailyPay);
}

#[test]
fn test_elevate_session_timed_reverts_on_lock_and_expiry() {
    let dir = tempdir().unwrap();
    let master_pw = "Master-Timed-99!";
    let pin_secret = "pin-secret-timed-01";
    let (mut app, _, folder) = setup_creator_profile(dir.path(), master_pw, "dev-timed");
    app.enable_secondary_auth(master_pw, pin_secret, SecondaryScope::DailyPay)
        .unwrap();
    app.logout();

    app.login_with_secondary(&folder, pin_secret, false, "dev-timed".into())
        .unwrap();
    assert_eq!(app.get_base_access_mode().unwrap(), AccessMode::DailyPay);

    // Timed elevation grants effective Full access without caching mnemonic_entropy or changing base mode.
    app.elevate_session(master_pw, 60).unwrap();
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::Full);
    assert_eq!(app.get_base_access_mode().unwrap(), AccessMode::DailyPay);
    assert!(app.is_session_active());
    assert!(
        !app.with_wallet_and_identity(|_, id| id.mnemonic_entropy.is_some())
            .unwrap()
    );

    // lock_session() immediately demotes effective access_mode back to base_access_mode.
    app.lock_session();
    assert!(!app.is_session_active());
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::DailyPay);
    assert_eq!(app.get_base_access_mode().unwrap(), AccessMode::DailyPay);

    // Short 1s elevation expires deterministically and blocks Full-only ops again.
    app.elevate_session(master_pw, 1).unwrap();
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::Full);
    app.expire_session_cache_for_test();
    assert!(!app.is_session_active());
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::DailyPay);

    let full_err = app.update_public_profile(PublicProfile::default(), None);
    assert!(matches!(
        full_err,
        Err(Error::App(AppError::InsufficientAccessMode { .. }))
    ));
}

#[test]
fn test_unlock_secondary_session_renews_expired_pin_session() {
    let dir = tempdir().unwrap();
    let master_pw = "Master-Renew-99!";
    let pin_secret = "pin-secret-renew-01";
    let (mut app, _, folder) = setup_creator_profile(dir.path(), master_pw, "dev-renew");
    app.enable_secondary_auth(master_pw, pin_secret, SecondaryScope::DailyPay)
        .unwrap();
    app.logout();

    app.login_with_secondary(&folder, pin_secret, false, "dev-renew".into())
        .unwrap();

    // Unlock secondary session for 1s and let it expire
    app.unlock_secondary_session(pin_secret, 1).unwrap();
    assert!(app.is_session_active());
    app.expire_session_cache_for_test();
    assert!(!app.is_session_active());

    // Renew secondary session directly with secondary_secret (no master password needed)
    app.unlock_secondary_session(pin_secret, 300).unwrap();
    assert!(app.is_session_active());
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::DailyPay);
    app.save_blob(
        human_money_core::StorageTier::Sealed,
        "pin_renewed",
        b"ok",
        None,
    )
    .unwrap();
    assert_eq!(
        app.load_blob(human_money_core::StorageTier::Sealed, "pin_renewed", None)
            .unwrap(),
        b"ok"
    );

    // duration_seconds == 0 validates secondary_secret without caching a key
    app.unlock_secondary_session(pin_secret, 0).unwrap();
    assert!(!app.is_session_active());
    let no_session_err = app
        .load_blob(human_money_core::StorageTier::Sealed, "pin_renewed", None)
        .unwrap_err();
    assert!(
        matches!(no_session_err, Error::SessionNotActive(_)),
        "cleared session must reject load_blob with SessionNotActive, got: {no_session_err:?}"
    );
}

#[test]
fn test_pin_session_unlock_blocked_on_full_baseline_and_wrong_override_rejected() {
    let dir = tempdir().unwrap();
    let master_pw = "Master-Full-Baseline-99!";
    let pin_secret = "pin-secret-full-block-01";
    let (mut app, _, _) = setup_creator_profile(dir.path(), master_pw, "dev-full-block");
    app.enable_secondary_auth(master_pw, pin_secret, SecondaryScope::DailyPay)
        .unwrap();

    // Logged in with Master Password (`base_access_mode == Full`), no cached session (e.g., locked/timeout=0)
    app.lock_session();
    assert!(!app.is_session_active());
    assert_eq!(app.get_base_access_mode().unwrap(), AccessMode::Full);

    // Secondary PIN cannot unlock/populate session cache on a Full-baseline session
    let pin_err = app.unlock_secondary_session(pin_secret, 300).unwrap_err();
    assert!(matches!(
        pin_err,
        Error::App(AppError::InsufficientAccessMode { .. })
    ));
    assert!(!app.is_session_active());

    // Wrong master password override fails closed even when `base_access_mode == Full` has no cache
    let wrong_pw_err = app
        .require_access_mode(AccessMode::Full, Some("wrong-master"))
        .unwrap_err();
    assert!(
        matches!(
            wrong_pw_err,
            Error::Storage(StorageError::AuthenticationFailed)
        ),
        "wrong master override must fail with AuthenticationFailed, got: {wrong_pw_err:?}"
    );
    app.require_access_mode(AccessMode::Full, Some(master_pw))
        .expect("correct master password override must authorize Full mode");
}

#[test]
fn test_h2_require_access_mode_and_authorized_identity_fail_closed() {
    let dir = tempdir().unwrap();
    let master_pw = "Master-H2-FailClosed-99!";
    let pin_secret = "pin-h2-fail-closed-01";
    let (mut app, _mnemonic, folder) =
        setup_creator_profile(dir.path(), master_pw, "dev-h2-fail-closed");
    let user_id = app.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    app.enable_secondary_auth(master_pw, pin_secret, SecondaryScope::DailyPay)
        .unwrap();

    // 1. Locked / missing session cache (`lock_session()`) must fail closed for None override.
    app.lock_session();
    assert!(!app.is_session_active());
    assert!(matches!(
        app.require_access_mode(AccessMode::Full, None),
        Err(Error::App(AppError::SessionNotActive { .. }))
    ));
    assert!(matches!(
        app.require_access_mode(AccessMode::DailyPay, None),
        Err(Error::App(AppError::SessionNotActive { .. }))
    ));

    let mut invoked = false;
    let auth_id_err = app
        .with_authorized_identity(AccessMode::Full, None, |_, _| {
            invoked = true;
        })
        .unwrap_err();
    assert!(!invoked);
    assert!(matches!(
        auth_id_err,
        Error::App(AppError::SessionNotActive { .. })
    ));

    // 2. Expired session cache must fail closed with SessionExpired for None override.
    app.unlock_session(master_pw, 1).unwrap();
    app.expire_session_cache_for_test();
    assert!(matches!(
        app.require_access_mode(AccessMode::Full, None),
        Err(Error::App(AppError::SessionExpired { .. }))
    ));
    assert!(matches!(
        app.require_access_mode(AccessMode::DailyPay, None),
        Err(Error::App(AppError::SessionExpired { .. }))
    ));

    // Explicit valid master password authorizes `with_authorized_identity`.
    let resolved_id = app
        .with_authorized_identity(AccessMode::Full, Some(master_pw), |_, id| {
            id.user_id.clone()
        })
        .unwrap();
    assert_eq!(resolved_id, user_id);

    // 3. Secondary DailyPay session with timeout=0 verifies PIN vs wrong PIN & master override.
    app.logout();
    let granted = app
        .login_with_secondary(&folder, pin_secret, false, "dev-h2-fail-closed".to_string())
        .unwrap();
    assert_eq!(granted, AccessMode::DailyPay);
    assert!(matches!(
        app.require_access_mode(AccessMode::DailyPay, None),
        Err(Error::App(AppError::SessionNotActive { .. }))
    ));
    assert!(matches!(
        app.require_access_mode(AccessMode::DailyPay, Some("wrong-pin")),
        Err(Error::Storage(StorageError::AuthenticationFailed))
    ));
    assert!(
        app.require_access_mode(AccessMode::DailyPay, Some(pin_secret))
            .is_ok()
    );
    assert!(matches!(
        app.require_access_mode(AccessMode::Full, Some(pin_secret)),
        Err(Error::App(AppError::InsufficientAccessMode { .. }))
    ));
    assert_eq!(
        app.with_authorized_identity(AccessMode::Full, Some(master_pw), |_, id| id
            .user_id
            .clone())
            .unwrap(),
        user_id
    );
}
