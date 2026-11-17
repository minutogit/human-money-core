use human_money_core::app_service::AppService;
use human_money_core::test_utils::ACTORS;
use tempfile::tempdir;

#[test]
fn test_wallet_cloning_protection_and_handover() {
    let dir = tempdir().unwrap();
    let alice = &ACTORS.alice;
    let password = "correct-password-123";
    let instance_a = "device-a".to_string();
    let instance_b = "device-b".to_string();

    // 1. Create wallet on device A
    let mut service_a = AppService::new(dir.path()).unwrap();
    service_a
        .create_profile(
            "Alice",
            &alice.mnemonic,
            alice.passphrase,
            alice.prefix,
            password,
            human_money_core::services::mnemonic::MnemonicLanguage::English,
            instance_a.clone(),
            true,
        )
        .unwrap();

    let folder_name = service_a.list_profiles().unwrap()[0].folder_name.clone();

    // Login on device A succeeds
    service_a
        .login(&folder_name, password, false, instance_a.clone())
        .unwrap();
    service_a.logout();

    // 2. Simulate cloning: Login on device B using the same directory
    let mut service_b = AppService::new(dir.path()).unwrap();
    let login_result = service_b.login(&folder_name, password, false, instance_b.clone());

    assert!(
        login_result.is_err(),
        "Login on device B should fail due to device mismatch"
    );
    assert!(
        login_result
            .unwrap_err()
            .to_string()
            .contains("Device Mismatch"),
        "Error message should mention device mismatch"
    );

    // 3. Force handover to device B
    service_b
        .handover_to_this_device(&folder_name, password, instance_b.clone())
        .expect("Handover to device B should succeed");

    // Wallet on device B is now ready to use
    assert!(service_b.is_wallet_unlocked());
    let id_b = service_b
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    assert_eq!(id_b, alice.user_id);

    // 4. Back to device A: Device A should now be locked (since epoch was incremented on B)
    let mut service_a_again = AppService::new(dir.path()).unwrap();
    let login_a_result = service_a_again.login(&folder_name, password, false, instance_a.clone());

    assert!(
        login_a_result.is_err(),
        "Login on device A should now fail because it's bound to B"
    );
    assert!(
        login_a_result
            .unwrap_err()
            .to_string()
            .contains("Device Mismatch"),
        "Error message should mention device mismatch"
    );
}

#[test]
fn test_legacy_wallet_migration() {
    let dir = tempdir().unwrap();
    let alice = &ACTORS.alice;
    let password = "correct-password-123";
    let instance_new = "device-new".to_string();

    // 1. Create a wallet with a temporary instance_id, then simulate legacy on-disk state
    let folder_name = {
        let mut service = AppService::new(dir.path()).unwrap();
        service
            .create_profile(
                "Legacy Alice",
                &alice.mnemonic,
                alice.passphrase,
                alice.prefix,
                password,
                human_money_core::services::mnemonic::MnemonicLanguage::English,
                "temp-device-id".to_string(),
                true,
            )
            .unwrap();
        service.list_profiles().unwrap()[0].folder_name.clone()
    };

    // Overwrite seal with empty instance_id to simulate a legacy seal on disk
    {
        use human_money_core::services::crypto::{get_hash, sign_ed25519};
        use human_money_core::services::utils::to_canonical_json;
        let auth = human_money_core::storage::AuthMethod::Password(password);
        let mut storage = human_money_core::storage::file_storage::FileStorage::new(
            dir.path().join(&folder_name),
        );
        let mut seal_record = storage.load_seal(&auth).unwrap().unwrap();
        seal_record.seal.payload.instance_id = "".to_string();

        let (_public_key, signing_key) =
            human_money_core::services::crypto::derive_ed25519_keypair(
                &alice.mnemonic,
                alice.passphrase,
                human_money_core::services::mnemonic::MnemonicLanguage::English,
            )
            .unwrap();
        let payload_canonical = to_canonical_json(&seal_record.seal.payload).unwrap();
        let payload_hash = get_hash(payload_canonical.as_bytes());
        let signature = sign_ed25519(&signing_key, payload_hash.as_bytes());
        seal_record.seal.signature = bs58::encode(signature.to_bytes()).into_string();
        storage.save_seal(&auth, &seal_record).unwrap();
    }

    let mut service_new = AppService::new(dir.path()).unwrap();

    // 2. Zero-Compat Fail-Closed: Wallets without instance_id must NOT be silently migrated;
    // they are strictly rejected with DeviceMismatch.
    let login_result = service_new.login(&folder_name, password, false, instance_new);
    assert!(
        login_result.is_err(),
        "Login on wallet with empty instance_id must fail closed"
    );
    assert!(
        login_result
            .unwrap_err()
            .to_string()
            .contains("Device Mismatch"),
        "Error message should mention device mismatch"
    );
}
