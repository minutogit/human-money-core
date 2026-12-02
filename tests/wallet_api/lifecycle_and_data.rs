// tests/wallet_api/lifecycle_and_data.rs
// cargo test --test wallet_api_tests
//!
//! Contains robustness tests for critical `AppService` functions
//! in the areas of lifecycle (creation, login, recovery) and
//! generic data encryption.

#[cfg(test)]
mod tests {

    use human_money_core::MnemonicLanguage;
    use human_money_core::NewVoucherData;
    use human_money_core::app_service::{AppService, ProfileInfo};
    use human_money_core::error::{AppError, Error};
    use human_money_core::storage::StorageError;
    use human_money_core::test_utils;
    use human_money_core::test_utils::{ACTORS, generate_signed_standard_toml};
    use tempfile::tempdir;
    // ADDED: Imports for new test plan
    use human_money_core::wallet::MultiTransferRequest;
    use std::collections::HashMap;

    const PASSWORD: &str = "correct-password-123";
    const WRONG_PASSWORD: &str = "wrong-password-!@#";

    // --- Internal test helper functions ---

    /// Creates a dummy transfer request for testing.
    /// Requires a service that already has a voucher.
    fn create_dummy_transfer_request(service: &mut AppService) -> MultiTransferRequest {
        let summary = service
            .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
            .unwrap()
            .pop()
            .expect("Service has no vouchers to transfer");
        MultiTransferRequest {
            recipient_id: "did:key:z6MkhXrm1Rvwj3veuaDtiN2o22uVQdWKkXEkK84vEgJtB7Ti".to_string(),
            sources: vec![human_money_core::wallet::SourceTransfer {
                local_instance_id: summary.local_instance_id,
                amount_to_send: "1.0".to_string(),
            }],
            notes: None,
            sender_profile_name: None,
            use_privacy_mode: None,
            wot_sync_json: None,
            contact_card_json: None,
        }
    }

    /// Helper function that creates a service AND creates a voucher within it.
    /// Required for all tests that want to call `create_transfer_bundle`.
    /// Also returns TempDir to ensure it exists during the test.
    fn setup_service_with_voucher(
        password: &str,
    ) -> (AppService, ProfileInfo, String, tempfile::TempDir) {
        let dir = tempdir().unwrap();
        let (mut service, profile) = test_utils::setup_service_with_profile(
            dir.path(),
            &ACTORS.test_user,
            "Voucher User",
            password,
        );

        let voucher_data = NewVoucherData {
            creator_profile: human_money_core::models::profile::PublicProfile {
                id: Some(
                    service
                        .with_wallet(|w| w.get_user_id().to_string())
                        .unwrap(),
                ),
                ..Default::default()
            },
            nominal_value: human_money_core::models::voucher::ValueDefinition {
                amount: "100.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".to_string()),
            non_redeemable_test_voucher: true,
            ..Default::default()
        };
        let signed_standard =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");

        // NOTE: This call MUST use Some(password) (Mode A), as setup_service_with_profile
        // (and the anchor fix contained within) does NOT start a Mode B session.
        let _voucher = service
            .create_new_voucher(&signed_standard, voucher_data, Some(password))
            .expect("Voucher creation in setup_service_with_voucher failed");
        let local_id = service
            .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
            .unwrap()
            .pop()
            .unwrap()
            .local_instance_id;

        (service, profile, local_id, dir)
    }

    // --- Part 1: Guarding the Yellow Area (data_encryption.rs) ---

    /// **Test 1: test_data_encryption_workflow()** (Adapted for Mode B)
    ///
    /// Verifies the complete "Happy Path" of generic data storage
    /// in "remember password" mode (Mode B).
    #[test]
    fn test_data_encryption_workflow() {
        // 1. Create profile and unlock
        let dir = tempdir().unwrap();
        let (mut service, _) = test_utils::setup_service_with_profile(
            dir.path(),
            &ACTORS.test_user,
            "Data User",
            PASSWORD,
        );

        // 2. Save data (with Mode B)
        let data_name = "user_settings";
        let original_data = b"some secret application data".to_vec();
        service
            .save_blob(
                human_money_core::StorageTier::Sealed,
                data_name,
                &original_data,
                Some(PASSWORD),
            )
            .expect("Saving data should succeed");

        // 3. Load data (with Mode B)
        let loaded_data = service
            .load_blob(
                human_money_core::StorageTier::Sealed,
                data_name,
                Some(PASSWORD),
            )
            .expect("Loading data should succeed");

        // 4. Assert: Loaded data must match original data
        assert_eq!(original_data, loaded_data);
    }

    /// **Test 2: test_data_encryption_fails_when_locked()**
    ///
    /// Ensures that no access to sensitive data is possible in the `Locked` state.
    #[test]
    fn test_data_encryption_fails_when_locked() {
        let dir = tempdir().unwrap();
        // 1. Create profile (service is unlocked afterwards)
        let (mut service, _) = test_utils::setup_service_with_profile(
            dir.path(),
            &ACTORS.test_user,
            "Lock User",
            PASSWORD,
        );
        // 2. Lock service
        service.logout();

        // 3. Attempt to save and load (with Mode A or B - all must fail with WalletLocked)
        let save_none = service.save_blob(
            human_money_core::StorageTier::Sealed,
            "any_data",
            &[1, 2, 3],
            None,
        );
        let load_none = service.load_blob(human_money_core::StorageTier::Sealed, "any_data", None);
        let save_pw = service.save_blob(
            human_money_core::StorageTier::Sealed,
            "any_data",
            &[1, 2, 3],
            Some(PASSWORD),
        );
        let load_pw = service.load_blob(
            human_money_core::StorageTier::Sealed,
            "any_data",
            Some(PASSWORD),
        );

        assert!(matches!(save_none, Err(Error::WalletLocked)));
        assert!(matches!(load_none, Err(Error::WalletLocked)));
        assert!(matches!(save_pw, Err(Error::WalletLocked)));
        assert!(matches!(load_pw, Err(Error::WalletLocked)));
    }

    /// **Test 3: test_data_encryption_fails_with_wrong_password()** (Adapted for Mode A)
    ///
    /// Verifies password checking for data storage in "always ask" mode (Mode A).
    #[test]
    fn test_data_encryption_fails_with_wrong_password() {
        let dir = tempdir().unwrap();
        // 1. Create profile
        let (mut service, _) = test_utils::setup_service_with_profile(
            dir.path(),
            &ACTORS.test_user,
            "Wrong Pass User",
            PASSWORD,
        );

        let data_name = "user_settings";
        let original_data = b"some config".to_vec();
        // Save with Mode A (Some(PASSWORD))
        service
            .save_blob(
                human_money_core::StorageTier::Sealed,
                data_name,
                &original_data,
                Some(PASSWORD),
            )
            .expect("Saving data with correct password should work");

        // 2. Assert: Attempting to load with wrong password (Mode A) fails
        let load_res = service.load_blob(
            human_money_core::StorageTier::Sealed,
            data_name,
            Some(WRONG_PASSWORD),
        );
        assert!(matches!(
            load_res,
            Err(Error::Storage(StorageError::AuthenticationFailed))
        ));

        // 3. Assert: Attempting to write with wrong password (Mode A) fails
        let save_res = service.save_blob(
            human_money_core::StorageTier::Sealed,
            "other_data",
            &[0],
            Some(WRONG_PASSWORD),
        );
        assert!(matches!(
            save_res,
            Err(Error::Storage(StorageError::AuthenticationFailed))
        ));
    }

    // --- Part 2: Guarding the Red Area (lifecycle.rs) ---

    /// **Test 4: test_create_profile_fails_with_invalid_mnemonic()**
    /// (Unchanged because `create_profile` does not use session logic)
    #[test]
    fn test_create_profile_fails_with_invalid_mnemonic() {
        let dir = tempdir().unwrap();
        let mut service = AppService::new(dir.path()).unwrap();
        let invalid_mnemonic = "this is not a valid bip39 phrase";
        let create_err = service.create_profile(
            "Invalid Mnemonic Profile",
            invalid_mnemonic,
            None,
            Some("test"),
            PASSWORD,
            MnemonicLanguage::English,
            "test-id".to_string(),
            true,
            human_money_core::ProfileCreationOrigin::Fresh,
        );
        assert!(matches!(
            create_err,
            Err(Error::Crypto(ref msg)) if msg.to_lowercase().contains("mnemonic")
        ));
        assert!(matches!(
            service.with_wallet(|w| w.get_user_id().to_string()),
            Err(Error::WalletLocked)
        ));
    }

    /// **Test 4.2: Passphrase affects key derivation** (Plan C)
    #[test]
    fn test_passphrase_affects_keypair() {
        use human_money_core::Wallet;
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let (_, id1) = Wallet::new_from_mnemonic(
            mnemonic,
            None,
            Some("test"),
            MnemonicLanguage::English,
            "test-id".to_string(),
            true,
        )
        .unwrap();
        let (_, id2) = Wallet::new_from_mnemonic(
            mnemonic,
            Some("secret-passphrase"),
            Some("test"),
            MnemonicLanguage::English,
            "test-id".to_string(),
            true,
        )
        .unwrap();

        assert_ne!(
            id1.user_id, id2.user_id,
            "Different passphrases must result in different UserIDs"
        );
    }

    /// **Test 5: test_login_fails_with_wrong_password()**
    /// (Unchanged because `login` does not use session logic)
    #[test]
    fn test_login_fails_with_wrong_password() {
        let dir = tempdir().unwrap();
        let (mut service, profile_info) = test_utils::setup_service_with_profile(
            dir.path(),
            &ACTORS.test_user,
            "Login Test",
            PASSWORD,
        );
        service.logout();
        let login_err = service.login(
            &profile_info.folder_name,
            WRONG_PASSWORD,
            false,
            "test-id".to_string(),
        );
        assert!(
            matches!(login_err, Err(Error::Crypto(ref msg)) if msg.contains("Login failed (check password)"))
        );
        assert!(matches!(
            service.with_wallet(|w| w.get_user_id().to_string()),
            Err(Error::WalletLocked)
        ));
    }

    /// **Test 6: test_recovery_preserves_wallet_data()** (Adapted for Mode B)
    ///
    /// Ensures that password recovery preserves existing wallet contents.
    #[test]
    fn test_recovery_preserves_wallet_data() {
        let dir = tempdir().unwrap();
        let test_user = &ACTORS.test_user;
        // 1. Create profile
        let (mut service, profile_info) = test_utils::setup_service_with_profile(
            dir.path(),
            test_user,
            "Recovery Test",
            PASSWORD,
        );

        // 2. Create a test voucher (requires Mode B)
        let user_id = service
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();

        let voucher_data = NewVoucherData {
            creator_profile: human_money_core::models::profile::PublicProfile {
                id: Some(user_id.clone()),
                ..Default::default()
            },
            nominal_value: human_money_core::models::voucher::ValueDefinition {
                amount: "100.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".to_string()),
            non_redeemable_test_voucher: true,
            ..Default::default()
        };

        let signed_standard =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
        let created_voucher = service
            // FIX: Login (via setup_service_with_profile) does not start a session.
            // We MUST use Mode A (Some(PASSWORD)).
            .create_new_voucher(&signed_standard, voucher_data, Some(PASSWORD))
            .expect("Voucher creation should succeed");

        // 3. Check if the voucher is present
        let summaries_before = service
            .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
            .unwrap();
        assert_eq!(summaries_before.len(), 1);
        let local_id = summaries_before[0].local_instance_id.clone();

        // 4. Lock service
        service.logout();

        // 5. Recover wallet and set new password
        service
            .recover_wallet_and_set_new_password(
                &profile_info.folder_name,
                &test_user.mnemonic,
                test_user.passphrase,
                "new_password",
                MnemonicLanguage::English,
                "test-id".to_string(),
            )
            .expect("Recovery should succeed");

        // 6. Assert: Voucher must still be present after recovery
        let details_after = service
            .with_wallet(|w| w.get_voucher_details(&local_id).unwrap())
            .unwrap();
        assert_eq!(details_after.local_instance_id, local_id);
        assert_eq!(details_after.voucher.voucher_id, created_voucher.voucher_id);

        // 7. Assert: Storage Integrity is Valid after recovery (prevents "ManipulatedItems" bug on next login)
        let integrity_report = service
            .check_integrity(Some("new_password"))
            .expect("Integrity check should not error");
        assert_eq!(
            integrity_report,
            human_money_core::models::storage_integrity::IntegrityReport::Valid,
            "Integrity must be Valid after recovery"
        );
    }

    #[test]
    fn test_reset_local_password_with_mnemonic_preserves_fork_lock_and_epoch_while_unlocked_recovers()
     {
        let dir = tempdir().unwrap();

        // Positive control: unlocked profile (no lock_reason) resets password, advances epoch, and unlocks.
        let unlocked_dir = dir.path().join("unlocked");
        let (mut unlocked_service, unlocked_profile) = test_utils::setup_service_with_profile(
            &unlocked_dir,
            &ACTORS.test_user,
            "Unlocked",
            PASSWORD,
        );
        unlocked_service.logout();
        let unlocked_res = unlocked_service
            .reset_local_password_with_mnemonic(
                &unlocked_profile.folder_name,
                &ACTORS.test_user.mnemonic,
                ACTORS.test_user.passphrase,
                "new_password_unlocked",
                MnemonicLanguage::English,
                "test-id".to_string(),
            )
            .expect("unlocked password reset must succeed");
        assert_eq!(unlocked_res, None);
        assert!(
            unlocked_service.is_wallet_unlocked(),
            "unlocked profile must remain unlocked after reset without prior lock"
        );
        assert_eq!(
            unlocked_service
                .check_integrity(Some("new_password_unlocked"))
                .unwrap(),
            human_money_core::models::storage_integrity::IntegrityReport::Valid
        );

        // Security invariant: fork-locked profile resets password atomically while keeping lock_reason,
        // seal epoch unchanged, and leaving AppService locked.
        let locked_dir = dir.path().join("locked");
        let (mut locked_service, locked_profile) =
            test_utils::setup_service_with_profile(&locked_dir, &ACTORS.alice, "Locked", PASSWORD);
        locked_service
            .persist_seal_lock_reason(
                human_money_core::models::seal::SealLockReason::ForkDetected,
                Some(PASSWORD),
            )
            .unwrap();
        let storage_before = human_money_core::storage::FileStorage::new(
            locked_dir.join(&locked_profile.folder_name),
        );
        let seal_before = storage_before
            .load_seal(&human_money_core::storage::AuthMethod::Password(PASSWORD))
            .unwrap()
            .expect("seal before reset must exist");
        locked_service.logout();

        let locked_res = locked_service
            .reset_local_password_with_mnemonic(
                &locked_profile.folder_name,
                &ACTORS.alice.mnemonic,
                ACTORS.alice.passphrase,
                "new_password_locked",
                MnemonicLanguage::English,
                "test-id".to_string(),
            )
            .expect("lock-preserving password reset must persist new password and return lock");
        assert_eq!(
            locked_res,
            Some(human_money_core::models::seal::SealLockReason::ForkDetected)
        );
        assert!(
            !locked_service.is_wallet_unlocked(),
            "fork-locked profile must NOT remain unlocked in memory"
        );

        let seal_after = storage_before
            .load_seal(&human_money_core::storage::AuthMethod::Password(
                "new_password_locked",
            ))
            .unwrap()
            .expect("seal must be readable with new password");
        assert_eq!(
            seal_after.lock_reason,
            Some(human_money_core::models::seal::SealLockReason::ForkDetected),
            "SealLockReason::ForkDetected must remain latched after password reset"
        );
        assert_eq!(
            seal_after.seal.payload.epoch, seal_before.seal.payload.epoch,
            "seal epoch must NOT advance when lock_reason is preserved"
        );

        let login_old_err = locked_service
            .login(
                &locked_profile.folder_name,
                PASSWORD,
                false,
                "test-id".to_string(),
            )
            .unwrap_err();
        assert!(
            matches!(
                login_old_err,
                human_money_core::Error::Crypto(_)
                    | human_money_core::Error::SymmetricEncryption(_)
                    | human_money_core::Error::Storage(_)
            ),
            "old password must no longer decrypt profile; got {login_old_err:?}"
        );

        let login_new_err = locked_service
            .login(
                &locked_profile.folder_name,
                "new_password_locked",
                false,
                "test-id".to_string(),
            )
            .unwrap_err();
        assert!(
            matches!(
                login_new_err,
                human_money_core::Error::WalletLockedDueToFork
            ),
            "login with new password must fail with WalletLockedDueToFork; got {login_new_err:?}"
        );
    }

    /* * START: New test section (from Test Plan 5)
     * NOTE: Tests 1-3 are already covered above (test_data_encryption_...).
     * We add the new tests for session management here.
     */

    /// # 5. Tests for Session Management and Flexible Authentication
    ///
    /// These tests verify the "Secure password remembering" feature (Plan B),
    /// which covers both modes: "Always ask" (Mode A) and "Remember password" (Mode B).

    /// --- 5.1 Basic Session Management ---

    #[test]
    fn test_session_unlock_session_success() {
        let dir = tempdir().unwrap();
        let (mut service, _) =
            test_utils::setup_service_with_profile(dir.path(), &ACTORS.test_user, "Test", PASSWORD);
        // NOTE: setup_service_with_profile leaves the service in the Unlocked state.
        // This test checks whether unlock_session works with the correct PW in the Unlocked state.
        let result = service.unlock_session(PASSWORD, 60);
        assert!(result.is_ok());
    }

    #[test]
    fn test_session_unlock_session_fail() {
        let dir = tempdir().unwrap();
        let (mut service, _) =
            test_utils::setup_service_with_profile(dir.path(), &ACTORS.test_user, "Test", PASSWORD);
        let unlock_err = service.unlock_session(WRONG_PASSWORD, 60);
        assert!(matches!(
            unlock_err,
            Err(Error::Storage(StorageError::AuthenticationFailed))
        ));
    }

    /// --- 5.2 Mode A: "Always ask" (Argument `Some(password)`) ---

    #[test]
    fn test_session_mode_a_action_succeeds_with_password_only() {
        let (mut service, _profile, _local_id, _dir) = setup_service_with_voucher(PASSWORD);
        // setup_service_with_voucher leaves the service in the Unlocked state,
        // but WITHOUT active session (since lock_session() was removed).
        let request = create_dummy_transfer_request(&mut service);

        // Load the standard definition for a1b2c3d4-e5f6-4789-8012-3456789abcde
        let signed_standard =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
        let mut standard_definitions = HashMap::new();
        standard_definitions.insert(
            "b8f3c6a2-4d91-4f7a-9b2e-1c5d8a3f6e90".to_string(),
            signed_standard,
        );

        let result =
            service.create_transfer_bundle(request, &standard_definitions, None, Some(PASSWORD));
        assert!(result.is_ok());
    }

    #[test]
    fn test_session_mode_a_action_fails_with_wrong_password() {
        let (mut service, _profile, _local_id, _dir) = setup_service_with_voucher(PASSWORD);
        let request = create_dummy_transfer_request(&mut service);

        // Load the standard definition for a1b2c3d4-e5f6-4789-8012-3456789abcde
        let signed_standard =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
        let mut standard_definitions = HashMap::new();
        standard_definitions.insert(
            "b8f3c6a2-4d91-4f7a-9b2e-1c5d8a3f6e90".to_string(),
            signed_standard,
        );

        let auth_err = service.create_transfer_bundle(
            request,
            &standard_definitions,
            None,
            Some(WRONG_PASSWORD),
        );
        assert!(matches!(
            auth_err,
            Err(Error::Storage(StorageError::AuthenticationFailed))
        ));
    }

    /// --- 5.3 Mode B: "Remember password" (Argument `None` + Active Session) ---

    #[test]
    fn test_session_mode_b_action_fails_without_session() {
        let (mut service, _profile, _local_id, _dir) = setup_service_with_voucher(PASSWORD);
        // Service is Unlocked, but Session is Locked (since setup_service_with_voucher removed lock_session())
        // The call with `None` must fail.
        let request = create_dummy_transfer_request(&mut service);

        // Load the standard definition for a1b2c3d4-e5f6-4789-8012-3456789abcde
        let signed_standard =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
        let mut standard_definitions = HashMap::new();
        standard_definitions.insert(
            "b8f3c6a2-4d91-4f7a-9b2e-1c5d8a3f6e90".to_string(),
            signed_standard,
        );

        let transfer_err =
            service.create_transfer_bundle(request, &standard_definitions, None, None);
        assert!(matches!(
            transfer_err,
            Err(Error::App(AppError::SessionNotActive { ref reason }))
                if reason.contains("Password required.")
        ));
    }

    #[test]
    fn test_session_mode_b_action_succeeds_with_session() {
        let (mut service, _profile, _local_id, _dir) = setup_service_with_voucher(PASSWORD);
        // Explicitly unlock session for this test
        service.unlock_session(PASSWORD, 60).unwrap();
        let request = create_dummy_transfer_request(&mut service);

        // Load the standard definition for a1b2c3d4-e5f6-4789-8012-3456789abcde
        let signed_standard =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
        let mut standard_definitions = HashMap::new();
        standard_definitions.insert(
            "b8f3c6a2-4d91-4f7a-9b2e-1c5d8a3f6e90".to_string(),
            signed_standard,
        );

        let result = service.create_transfer_bundle(request, &standard_definitions, None, None);
        assert!(result.is_ok());
    }

    #[test]
    fn test_session_mode_b_timeout() {
        let (mut service, _profile, _local_id, _dir) = setup_service_with_voucher(PASSWORD);
        service.unlock_session(PASSWORD, 1).unwrap();
        service.expire_session_cache_for_test();
        let request = create_dummy_transfer_request(&mut service);

        let signed_standard =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
        let mut standard_definitions = HashMap::new();
        standard_definitions.insert(
            "b8f3c6a2-4d91-4f7a-9b2e-1c5d8a3f6e90".to_string(),
            signed_standard,
        );

        let expired_err =
            service.create_transfer_bundle(request, &standard_definitions, None, None);
        assert!(matches!(
            expired_err,
            Err(Error::App(AppError::SessionExpired { ref reason }))
                if reason.contains("Session timed out.")
        ));
    }

    #[test]
    fn test_session_mode_b_refresh_activity_sliding_window() {
        let (mut service, _profile, _local_id, _dir) = setup_service_with_voucher(PASSWORD);
        service.unlock_session(PASSWORD, 3).unwrap();
        service
            .refresh_session_activity()
            .expect("Refresh must succeed while session is active");
        let request = create_dummy_transfer_request(&mut service);

        let signed_standard =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
        let mut standard_definitions = HashMap::new();
        standard_definitions.insert(
            "b8f3c6a2-4d91-4f7a-9b2e-1c5d8a3f6e90".to_string(),
            signed_standard,
        );

        let bundle_res = service.create_transfer_bundle(request, &standard_definitions, None, None);
        assert!(
            bundle_res.is_ok(),
            "Session must allow transfer after refresh_session_activity: {:?}",
            bundle_res.err()
        );

        service.expire_session_cache_for_test();
        assert!(matches!(
            service.refresh_session_activity(),
            Err(Error::SessionExpired(ref msg)) if msg == "Session expired."
        ));
    }

    #[test]
    fn test_refresh_fails_on_expired_session() {
        let (mut service, _profile, _local_id, _dir) = setup_service_with_voucher(PASSWORD);

        // 1. Start session with short timeout and expire deterministically
        service.unlock_session(PASSWORD, 1).unwrap();
        service.expire_session_cache_for_test();

        // 2. Refreshing expired session must fail with SessionExpired and clear cache
        let refresh_err = service.refresh_session_activity();
        assert!(matches!(
            refresh_err,
            Err(Error::SessionExpired(ref msg)) if msg == "Session expired."
        ));

        // 3. Subsequent access without password fails with SessionNotActive (cache cleared)
        let load_err = service.load_blob(human_money_core::StorageTier::Sealed, "test_data", None);
        assert!(matches!(
            load_err,
            Err(Error::SessionNotActive(ref msg)) if msg.contains("Password required")
        ));
    }

    #[test]
    fn test_logout_clears_active_session_immediately() {
        let (mut service, _profile, _local_id, _dir) = setup_service_with_voucher(PASSWORD);

        service.unlock_session(PASSWORD, 60).unwrap();
        service
            .save_blob(
                human_money_core::StorageTier::Sealed,
                "pre_logout",
                b"data",
                None,
            )
            .expect("Session should work");

        service.logout();

        let load_err = service.load_blob(human_money_core::StorageTier::Sealed, "pre_logout", None);
        assert!(matches!(load_err, Err(Error::WalletLocked)));
    }

    #[test]
    fn test_session_mode_b_action_refreshes_session() {
        let dir = tempdir().unwrap();
        let (mut service, _profile) =
            test_utils::setup_service_with_profile(dir.path(), &ACTORS.test_user, "Test", PASSWORD);
        service.unlock_session(PASSWORD, 3).unwrap();
        service
            .save_blob(
                human_money_core::StorageTier::Sealed,
                "test1",
                b"data",
                None,
            )
            .unwrap();
        let loaded = service
            .load_blob(human_money_core::StorageTier::Sealed, "test1", None)
            .expect("Active session must allow load after save");
        assert_eq!(loaded, b"data");

        service.expire_session_cache_for_test();
        assert!(matches!(
            service.load_blob(human_money_core::StorageTier::Sealed, "test1", None),
            Err(Error::SessionExpired(ref msg)) if msg.contains("Session timed out.")
        ));
    }

    #[test]
    fn test_session_mode_b_lock_session_works() {
        let (mut service, _profile, _local_id, _dir) = setup_service_with_voucher(PASSWORD);
        service.unlock_session(PASSWORD, 60).unwrap();
        service.lock_session();
        let request = create_dummy_transfer_request(&mut service);

        let signed_standard =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
        let mut standard_definitions = HashMap::new();
        standard_definitions.insert(
            "b8f3c6a2-4d91-4f7a-9b2e-1c5d8a3f6e90".to_string(),
            signed_standard,
        );

        let locked_err = service.create_transfer_bundle(request, &standard_definitions, None, None);
        assert!(matches!(
            locked_err,
            Err(Error::App(AppError::SessionNotActive { ref reason }))
                if reason.contains("Password required.")
        ));
    }

    /// --- 5.4 Edge Cases: Overriding the Session ---

    #[test]
    fn test_session_mode_a_overrides_mode_b_succeeds() {
        let (mut service, _profile, _local_id, _dir) = setup_service_with_voucher(PASSWORD);
        // Explicitly unlock session for this test
        service.unlock_session(PASSWORD, 60).unwrap(); // Mode B is active
        let request = create_dummy_transfer_request(&mut service);

        // Load the standard definition for a1b2c3d4-e5f6-4789-8012-3456789abcde
        let signed_standard =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
        let mut standard_definitions = HashMap::new();
        standard_definitions.insert(
            "b8f3c6a2-4d91-4f7a-9b2e-1c5d8a3f6e90".to_string(),
            signed_standard,
        );

        let result =
            service.create_transfer_bundle(request, &standard_definitions, None, Some(PASSWORD));
        assert!(
            result.is_ok(),
            "Mode A (Some(pass)) should take precedence over Mode B (Session)."
        );
    }

    #[test]
    fn test_session_mode_a_wrong_password_fails_even_if_mode_b_is_active() {
        let (mut service, _profile, _local_id, _dir) = setup_service_with_voucher(PASSWORD);
        service.unlock_session(PASSWORD, 60).unwrap();
        let request = create_dummy_transfer_request(&mut service);

        let signed_standard =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
        let mut standard_definitions = HashMap::new();
        standard_definitions.insert(
            "b8f3c6a2-4d91-4f7a-9b2e-1c5d8a3f6e90".to_string(),
            signed_standard,
        );

        let wrong_pw_err = service.create_transfer_bundle(
            request,
            &standard_definitions,
            None,
            Some(WRONG_PASSWORD),
        );
        assert!(matches!(
            wrong_pw_err,
            Err(Error::Storage(StorageError::AuthenticationFailed))
        ));
    }

    /* END: New test section */
}
