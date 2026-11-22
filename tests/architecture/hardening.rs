// tests/architecture/hardening.rs
// cargo test --test architecture_tests
//!
//! Contains "hardening tests" that verify the robustness of the architecture in
//! edge cases and consistency checks.

#[cfg(test)]
mod tests {
    use chrono::{Duration, Utc};
    use human_money_core::NewVoucherData;
    use human_money_core::models::conflict::TransactionFingerprint;
    use human_money_core::test_utils::{self, ACTORS, FREETALER_STANDARD};
    use tempfile::tempdir;

    const PASSWORD: &str = "test-password-123";

    #[test]
    fn test_cleanup_synchronizes_stores() {
        // GIVEN: A wallet with an expired fingerprint present in both stores.
        let dir = tempdir().unwrap();
        let (mut service, profile) = test_utils::setup_service_with_profile(
            dir.path(),
            &ACTORS.bob,
            "HardeningTest1",
            PASSWORD,
        );
        // Clean up any existing lock file
        let wallet_path = dir.path().join(&profile.folder_name);
        let lock_file = wallet_path.join(".wallet.lock");
        if lock_file.exists() {
            std::fs::remove_file(&lock_file).unwrap();
        }
        service
            .login(&profile.folder_name, PASSWORD, false, "test-id".to_string())
            .unwrap();

        let wallet = service.get_unlocked_mut_for_test().0;
        let expired_date = (Utc::now() - Duration::days(1)).to_rfc3339();
        let key = "expired_key".to_string();

        let expired_fp = TransactionFingerprint {
            ds_tag: key.clone(),
            trap_r: String::new(),
            trap_s: String::new(),
            deletable_at: expired_date,
            t_id: String::new(),
            encrypted_timestamp: 0,
            created_at_ms: 0,
            layer2_signature: String::new(),
            sender_ephemeral_pub: String::new(),
            layer2_voucher_id: String::new(),
            privacy_guard_hash: String::new(),
        };

        // Add the fingerprint to history
        wallet
            .known_fingerprints
            .local_history
            .insert(key.clone(), vec![expired_fp]);

        assert!(
            wallet.known_fingerprints.local_history.contains_key(&key),
            "Pre-condition: Fingerprint must be in history"
        );

        // WHEN: Storage cleanup is executed.
        service.run_storage_cleanup(Some(PASSWORD)).unwrap();

        // THEN: The fingerprint was removed from history.
        let final_wallet = service.get_unlocked_mut_for_test().0;
        assert!(
            !final_wallet
                .known_fingerprints
                .local_history
                .contains_key(&key),
            "Fingerprint should be removed from history"
        );

        service.logout();
    }

    #[test]
    fn test_recovery_handles_split_transaction_chain() {
        // GIVEN: A wallet with a voucher that was split.
        let dir = tempdir().unwrap();
        let (mut alice_service, alice_profile) = test_utils::setup_service_with_profile(
            dir.path(),
            &ACTORS.alice,
            "RecoveryTest3",
            PASSWORD,
        );
        // Clean up any existing lock file
        let wallet_path = dir.path().join(&alice_profile.folder_name);
        let lock_file = wallet_path.join(".wallet.lock");
        if lock_file.exists() {
            std::fs::remove_file(&lock_file).unwrap();
        }
        alice_service
            .login(
                &alice_profile.folder_name,
                PASSWORD,
                false,
                "test-id".to_string(),
            )
            .unwrap();

        // Create a voucher with 100 units
        let new_voucher_data = NewVoucherData {
            nominal_value: human_money_core::models::voucher::ValueDefinition {
                amount: "100".to_string(),
                ..Default::default()
            },
            creator_profile: human_money_core::models::profile::PublicProfile {
                id: Some(ACTORS.alice.user_id.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let voucher = alice_service
            .create_new_voucher(
                &toml::to_string(&FREETALER_STANDARD.0).unwrap(),
                new_voucher_data,
                Some(PASSWORD),
            )
            .unwrap();
        let local_id = alice_service
            .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
            .unwrap()[0]
            .local_instance_id
            .clone();

        let wallet_path = dir.path().join(&alice_profile.folder_name);
        alice_service.logout(); // Saves the state
        // Manually remove lock file
        let lock_file = wallet_path.join(".wallet.lock");
        if lock_file.exists() {
            std::fs::remove_file(&lock_file).unwrap();
        }

        // Perform a split (send 40 to Bob, keep 60)
        alice_service
            .login(
                &alice_profile.folder_name,
                PASSWORD,
                false,
                "test-id".to_string(),
            )
            .unwrap();
        let request = human_money_core::wallet::MultiTransferRequest {
            recipient_id: ACTORS.bob.user_id.clone(),
            sources: vec![human_money_core::wallet::SourceTransfer {
                local_instance_id: local_id.clone(),
                amount_to_send: "40".to_string(),
            }],
            notes: None,
            sender_profile_name: None,
            use_privacy_mode: None,
            wot_sync_json: None,
            contact_card_json: None,
        };
        let mut standards_toml = std::collections::HashMap::new();
        standards_toml.insert(
            FREETALER_STANDARD.0.immutable.identity.uuid.clone(),
            toml::to_string(&FREETALER_STANDARD.0).unwrap(),
        );
        alice_service
            .create_transfer_bundle(request, &standards_toml, None, Some(PASSWORD))
            .unwrap();

        alice_service.logout(); // Saves state with 2 transactions
        // Manually remove lock file
        if lock_file.exists() {
            std::fs::remove_file(&lock_file).unwrap();
        }

        // WHEN: Local seal is removed, login must fail closed with MissingLocalSeal,
        // while Wallet::load directly rebuilds derived stores from vouchers.
        let seal_path = wallet_path.join("seal.enc");
        if seal_path.exists() {
            std::fs::remove_file(seal_path).unwrap();
        }
        let login_err = alice_service
            .login(
                &alice_profile.folder_name,
                PASSWORD,
                false,
                "test-id".to_string(),
            )
            .unwrap_err();
        assert!(matches!(
            login_err,
            human_money_core::Error::App(human_money_core::error::AppError::MissingLocalSeal)
        ));

        let storage = human_money_core::storage::FileStorage::new(&wallet_path);
        let auth = human_money_core::storage::AuthMethod::Password(PASSWORD);
        let (wallet, _identity) =
            human_money_core::wallet::Wallet::load(&storage, &auth, "test-id".to_string()).unwrap();
        let voucher_instance = wallet
            .voucher_store
            .vouchers
            .values()
            .find(|v| v.voucher.voucher_id == voucher.voucher_id)
            .unwrap();
        assert_eq!(
            voucher_instance.voucher.transactions.len(),
            2,
            "Voucher should have two transactions"
        );
        assert!(
            !wallet.own_fingerprints.history.is_empty(),
            "own_fingerprints must be reconstructed from vouchers"
        );
    }

    #[test]
    fn test_operations_on_empty_wallet_do_not_panic() {
        // GIVEN: A brand new, empty wallet.
        let dir = tempdir().unwrap();
        let (mut service, profile) = test_utils::setup_service_with_profile(
            dir.path(),
            &ACTORS.alice,
            "EmptyWalletTest",
            PASSWORD,
        );
        // Clean up any existing lock file
        let wallet_path = dir.path().join(&profile.folder_name);
        let lock_file = wallet_path.join(".wallet.lock");
        if lock_file.exists() {
            std::fs::remove_file(&lock_file).unwrap();
        }
        service
            .login(&profile.folder_name, PASSWORD, false, "test-id".to_string())
            .unwrap();

        assert!(
            service
                .get_unlocked_mut_for_test()
                .0
                .voucher_store
                .vouchers
                .is_empty(),
            "Pre-condition: Wallet must be empty"
        );

        // WHEN: Maintenance operations are executed.
        // THEN: The operations run without errors or panics.
        let cleanup_report = service
            .run_storage_cleanup(Some(PASSWORD))
            .expect("Cleanup on empty wallet should not fail");
        assert_eq!(cleanup_report.expired_fingerprints_removed, 0);
        assert_eq!(cleanup_report.limit_based_fingerprints_removed, 0);

        // Calling rebuild_derived_stores is part of `login` and was already tested implicitly.
        // An explicit call confirms that it is also safe during ongoing operation.
        service
            .get_unlocked_mut_for_test()
            .0
            .rebuild_derived_stores()
            .expect("Rebuild on empty wallet should not fail");

        // Check state afterwards
        let final_wallet = service.get_unlocked_mut_for_test().0;
        assert!(final_wallet.active_gossip.direct_queue.is_empty());
        assert!(final_wallet.own_fingerprints.history.is_empty());

        service.logout();
    }

    #[test]
    fn test_security_trap_detects_bad_instance_id_storage() {
        use human_money_core::app_service::AppService;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let tauri_app_dir = dir.path();

        // We simulate that the Core works in a "wallets" subfolder
        let base_storage_path = tauri_app_dir.join("wallets");

        // The careless app developer writes the file to the Tauri app folder (one level above)
        std::fs::write(tauri_app_dir.join("instance_id"), "dummy-device-123").unwrap();

        let mut service = AppService::new(&base_storage_path).unwrap();

        // Attempting to create a profile should immediately trigger the trap!
        let result = service.create_profile(
            "Trap Test",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            None,
            None,
            "password",
            human_money_core::services::mnemonic::MnemonicLanguage::English,
            "dummy-device-123".to_string(),
            true,
        );

        assert!(result.is_err(), "Die Falle hat nicht zugeschnappt!");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("CRITICAL SECURITY VIOLATION"),
            "Falsche Fehlermeldung!"
        );
    }
}
