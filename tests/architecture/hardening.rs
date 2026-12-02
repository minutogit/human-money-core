// tests/architecture/hardening.rs
// cargo test --test architecture_tests
//!
//! Contains "hardening tests" that verify the robustness of the architecture in
//! edge cases and consistency checks.

#[cfg(test)]
mod tests {
    use chrono::{Duration, Utc};
    use human_money_core::NewVoucherData;
    use human_money_core::test_utils::{self, ACTORS, REGULAR_TEST_STANDARD};
    use tempfile::tempdir;

    const PASSWORD: &str = "test-password-123";

    #[test]
    fn test_cleanup_synchronizes_stores() {
        // Invariant: Phase 1 run_storage_cleanup must evict expired fingerprints from
        // known_fingerprints.foreign_fingerprints while preserving unexpired entries and local_history.
        let dir = tempdir().unwrap();
        let (mut service, profile) = test_utils::setup_service_with_profile(
            dir.path(),
            &ACTORS.bob,
            "HardeningTest1",
            PASSWORD,
        );
        let wallet_path = dir.path().join(&profile.folder_name);
        let lock_file = wallet_path.join(".wallet.lock");

        let wallet = service.get_unlocked_mut_for_test().0;
        let expired_date = (Utc::now() - Duration::days(1)).to_rfc3339();
        let fresh_date = (Utc::now() + Duration::days(30)).to_rfc3339();
        let expired_key = "expired_key".to_string();
        let fresh_key = "fresh_key".to_string();
        let expired_local_key = "expired_local_key".to_string();

        let make_foreign_fp = |key: &str, deletable_at: String| {
            let mut fp = test_utils::make_signed_fingerprint(key, "", 0);
            fp.deletable_at = deletable_at;
            fp
        };

        wallet.known_fingerprints.foreign_fingerprints.insert(
            expired_key.clone(),
            vec![make_foreign_fp(&expired_key, expired_date.clone())],
        );
        wallet.known_fingerprints.foreign_fingerprints.insert(
            fresh_key.clone(),
            vec![make_foreign_fp(&fresh_key, fresh_date)],
        );
        let mut expired_local_fp = test_utils::make_signed_fingerprint(&expired_local_key, "", 0);
        expired_local_fp.deletable_at = expired_date;
        wallet
            .known_fingerprints
            .local_history
            .insert(expired_local_key.clone(), vec![expired_local_fp]);

        assert!(
            wallet
                .known_fingerprints
                .foreign_fingerprints
                .contains_key(&expired_key)
                && wallet
                    .known_fingerprints
                    .foreign_fingerprints
                    .contains_key(&fresh_key),
            "Pre-condition: both expired and fresh fingerprints must be in foreign_fingerprints"
        );

        // WHEN: Storage cleanup is executed.
        let report = service.run_storage_cleanup(Some(PASSWORD)).unwrap();

        // THEN: Only the expired foreign fingerprint is removed; fresh foreign and Phase-1 local_history remain.
        assert_eq!(report.expired_fingerprints_removed, 1);
        let final_wallet = service.get_unlocked_mut_for_test().0;
        assert!(
            !final_wallet
                .known_fingerprints
                .foreign_fingerprints
                .contains_key(&expired_key),
            "Expired foreign fingerprint should be removed by Phase 1 cleanup"
        );
        assert!(
            final_wallet
                .known_fingerprints
                .foreign_fingerprints
                .contains_key(&fresh_key),
            "Unexpired foreign fingerprint must be preserved by cleanup"
        );
        assert!(
            final_wallet
                .known_fingerprints
                .local_history
                .contains_key(&expired_local_key),
            "Phase 1 cleanup must preserve local_history for replay/dedup defense"
        );

        service.logout();
        assert!(!lock_file.exists(), "logout() must release .wallet.lock");
    }

    #[test]
    fn test_recovery_handles_split_transaction_chain() {
        // Invariant: Deleting seal.enc must cause AppService::login to fail closed with
        // MissingLocalSeal, while Wallet::load still reconstructs derived own_fingerprints
        // from the persisted split voucher chain.
        let dir = tempdir().unwrap();
        let (mut alice_service, alice_profile) = test_utils::setup_service_with_profile(
            dir.path(),
            &ACTORS.alice,
            "RecoveryTest3",
            PASSWORD,
        );
        let wallet_path = dir.path().join(&alice_profile.folder_name);
        let lock_file = wallet_path.join(".wallet.lock");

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
                &toml::to_string(&REGULAR_TEST_STANDARD.0).unwrap(),
                new_voucher_data,
                Some(PASSWORD),
            )
            .unwrap();
        let local_id = alice_service
            .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
            .unwrap()[0]
            .local_instance_id
            .clone();

        alice_service.logout(); // Saves state and releases lock
        assert!(!lock_file.exists(), "logout() must release .wallet.lock");

        // Positive baseline: login succeeds while seal.enc is intact, then split (send 40, keep 60)
        alice_service
            .login(
                &alice_profile.folder_name,
                PASSWORD,
                false,
                "test-id".to_string(),
            )
            .expect("Positive baseline: login with valid seal.enc must succeed");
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
            REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
            toml::to_string(&REGULAR_TEST_STANDARD.0).unwrap(),
        );
        alice_service
            .create_transfer_bundle(request, &standards_toml, None, Some(PASSWORD))
            .unwrap();

        alice_service.logout(); // Saves state with 2 transactions
        assert!(!lock_file.exists(), "logout() must release .wallet.lock");

        // WHEN: Local seal is removed, login must fail closed with MissingLocalSeal,
        // while Wallet::load directly rebuilds derived stores from vouchers.
        let seal_path = wallet_path.join("seal.enc");
        assert!(
            seal_path.exists(),
            "Pre-condition: seal.enc must exist before deletion"
        );
        std::fs::remove_file(&seal_path).expect("failed to delete seal.enc");

        let login_err = alice_service
            .login(
                &alice_profile.folder_name,
                PASSWORD,
                false,
                "test-id".to_string(),
            )
            .unwrap_err();
        assert!(
            matches!(
                login_err,
                human_money_core::Error::App(human_money_core::error::AppError::MissingLocalSeal)
            ),
            "Expected MissingLocalSeal when seal.enc is deleted, got: {:?}",
            login_err
        );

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
        // Invariant: Maintenance operations on an empty wallet succeed deterministically with
        // zero spurious removals or queued entries, and logout releases .wallet.lock.
        let dir = tempdir().unwrap();
        let (mut service, profile) = test_utils::setup_service_with_profile(
            dir.path(),
            &ACTORS.alice,
            "EmptyWalletTest",
            PASSWORD,
        );
        let wallet_path = dir.path().join(&profile.folder_name);
        let lock_file = wallet_path.join(".wallet.lock");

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
        assert!(!lock_file.exists(), "logout() must release .wallet.lock");
    }

    #[test]
    fn test_security_trap_detects_bad_instance_id_storage() {
        // Invariant: AppService::create_profile must fail closed with AppError::SecurityViolation
        // if an insecure `instance_id` file exists in the parent directory or base_storage_path,
        // and succeed once no trap file is present.
        use human_money_core::app_service::AppService;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let tauri_app_dir = dir.path();
        let base_storage_path = tauri_app_dir.join("wallets");
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        // 1. Parent directory trap (typical Tauri/Electron AppData folder)
        let parent_trap = tauri_app_dir.join("instance_id");
        std::fs::write(&parent_trap, "dummy-device-123").unwrap();

        let mut service = AppService::new(&base_storage_path).unwrap();
        let parent_res = service.create_profile(
            "Trap Test",
            mnemonic,
            None,
            None,
            "password",
            human_money_core::services::mnemonic::MnemonicLanguage::English,
            "dummy-device-123".to_string(),
            true,
            human_money_core::ProfileCreationOrigin::Fresh,
        );
        assert!(
            matches!(
                parent_res,
                Err(human_money_core::Error::App(
                    human_money_core::error::AppError::SecurityViolation { ref reason }
                )) if reason.contains("CRITICAL SECURITY VIOLATION")
            ),
            "Expected SecurityViolation for parent instance_id trap, got: {:?}",
            parent_res
        );

        // 2. base_storage_path trap
        std::fs::remove_file(&parent_trap).unwrap();
        std::fs::create_dir_all(&base_storage_path).unwrap();
        let base_trap = base_storage_path.join("instance_id");
        std::fs::write(&base_trap, "dummy-device-123").unwrap();

        let base_res = service.create_profile(
            "Trap Test",
            mnemonic,
            None,
            None,
            "password",
            human_money_core::services::mnemonic::MnemonicLanguage::English,
            "dummy-device-123".to_string(),
            true,
            human_money_core::ProfileCreationOrigin::Fresh,
        );
        assert!(
            matches!(
                base_res,
                Err(human_money_core::Error::App(
                    human_money_core::error::AppError::SecurityViolation { ref reason }
                )) if reason.contains("CRITICAL SECURITY VIOLATION")
            ),
            "Expected SecurityViolation for base_storage_path instance_id trap, got: {:?}",
            base_res
        );

        // 3. Positive baseline: once trap files are removed, profile creation succeeds
        std::fs::remove_file(&base_trap).unwrap();
        service
            .create_profile(
                "Trap Test",
                mnemonic,
                None,
                None,
                "password",
                human_money_core::services::mnemonic::MnemonicLanguage::English,
                "dummy-device-123".to_string(),
                true,
                human_money_core::ProfileCreationOrigin::Fresh,
            )
            .expect(
                "Positive baseline: create_profile must succeed without insecure instance_id file",
            );
    }
}
