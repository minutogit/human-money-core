#[cfg(test)]
mod tests {
    use human_money_core::app_service::AppService;
    use human_money_core::models::backup::{BackupProtection, BackupRestoreCredentials};
    use human_money_core::models::profile::PublicProfile;
    use human_money_core::models::voucher::{
        NewVoucherData, ValueDefinition, Voucher, VoucherSignature,
    };
    use human_money_core::services::bundle_processor::create_and_encrypt_bundle;
    use human_money_core::services::crypto::{
        decode_bs58_fixed, derive_ephemeral_key_pair, get_hash, get_hash_from_slices,
        get_prefix_from_user_id, sign_ed25519,
    };
    use human_money_core::services::utils::to_canonical_json;
    use human_money_core::services::voucher_validation::validate_voucher_against_standard;
    use human_money_core::storage::AuthMethod;
    use human_money_core::test_utils::{self, ACTORS, REGULAR_TEST_STANDARD};
    use human_money_core::{Error, FileStorage};
    use std::collections::HashMap;
    use tempfile::TempDir;

    const PASSWORD: &str = "test-password-123";

    #[test]
    fn test_fork_lock_prevents_state_changes() {
        human_money_core::set_signature_bypass(false);
        let dir = TempDir::new().unwrap();

        let (mut app, profile) =
            test_utils::setup_service_with_profile(dir.path(), &ACTORS.alice, "Alice", PASSWORD);
        let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
        let standards = HashMap::from([(
            REGULAR_TEST_STANDARD.0.immutable.identity.uuid.to_owned(),
            freetaler_toml,
        )]);

        // Prepare a valid bundle addressed to Alice before locking the seal
        let alice_id = app.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        let (standard, standard_hash) = &*REGULAR_TEST_STANDARD;
        let voucher = Voucher::create_with_key(
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(ACTORS.bob.user_id.to_owned()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "20.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                ..Default::default()
            },
            standard,
            standard_hash,
            &ACTORS.bob.signing_key,
        )
        .unwrap();
        let bob_holder = test_utils::derive_holder_key(&voucher, &ACTORS.bob.signing_key);
        let (spent, _) = voucher
            .create_transaction(
                standard,
                &ACTORS.bob.user_id,
                &ACTORS.bob.signing_key,
                &bob_holder,
                &alice_id,
                "20.00",
                Some(false),
            )
            .unwrap();
        let (bundle_bytes, _) = create_and_encrypt_bundle(
            &ACTORS.bob.identity,
            vec![spent],
            &alice_id,
            None,
            Vec::new(),
            Vec::new(),
            None,
        )
        .unwrap();

        // Write a ForkDetected lock seal directly to storage while session is open
        {
            let mut storage = FileStorage::new(dir.path().join(&profile.folder_name));
            let auth = AuthMethod::Password(PASSWORD);
            let mut seal_record = storage.load_seal(&auth).unwrap().unwrap();
            seal_record.lock_reason =
                Some(human_money_core::models::seal::SealLockReason::ForkDetected);
            storage.save_seal(&auth, &seal_record).unwrap();
        }

        // 1. Even an active session MUST fail state-mutating bundle ingress under ForkDetected
        let live_res = app.receive_bundle(&bundle_bytes, &standards, None, Some(PASSWORD), false);
        assert!(
            matches!(live_res, Err(Error::WalletLockedDueToFork)),
            "Active session under ForkDetected lock must reject receive_bundle with WalletLockedDueToFork, got {live_res:?}"
        );
        let voucher_count = app.with_wallet(|w| w.voucher_store.vouchers.len()).unwrap();
        assert_eq!(
            voucher_count, 0,
            "Rejected bundle under ForkDetected lock must leave wallet empty"
        );

        // 2. Reloading and logging into the same folder MUST refuse with WalletLockedDueToFork
        drop(app);
        let mut reloaded = AppService::new(dir.path()).unwrap();
        let login_res =
            reloaded.login(&profile.folder_name, PASSWORD, false, "test-id".to_string());
        assert!(
            matches!(login_res, Err(Error::WalletLockedDueToFork)),
            "Login with ForkDetected seal must fail with WalletLockedDueToFork, got {login_res:?}"
        );
    }

    #[test]
    fn test_zone_2_soft_rejection_and_override() {
        human_money_core::set_signature_bypass(false);
        let dir = TempDir::new().unwrap();
        let (mut bob_service, _) = test_utils::setup_service_with_profile(
            &dir.path().join("bob"),
            &ACTORS.bob,
            "Bob",
            PASSWORD,
        );
        let bob_id = bob_service
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();
        let backup = bob_service
            .create_differential_backup(
                None,
                BackupProtection::CustomBackupPassword(PASSWORD),
                Some(PASSWORD),
            )
            .unwrap();

        let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
        let standards = HashMap::from([(
            REGULAR_TEST_STANDARD.0.immutable.identity.uuid.to_owned(),
            freetaler_toml,
        )]);
        let bundle_bytes = build_backdated_freetaler_bundle(&bob_id);

        let restored_dir = TempDir::new().unwrap();
        let mut restored = AppService::new(restored_dir.path()).unwrap();
        restored
            .restore_backup(
                &backup.encrypted_manifest_bytes,
                &backup.put_blobs,
                BackupRestoreCredentials::BackupPassword(PASSWORD),
                PASSWORD,
                "dev-bob-restored".into(),
            )
            .unwrap();

        // 1. Without force_accept_tolerance_bundle -> MUST reject with BundleInRecoveryToleranceZone
        let soft_err =
            restored.receive_bundle(&bundle_bytes, &standards, None, Some(PASSWORD), false);
        assert!(
            matches!(soft_err, Err(Error::BundleInRecoveryToleranceZone)),
            "Zone-2 tolerance bundle must soft-reject without override, got {soft_err:?}"
        );
        let before_count = restored
            .with_wallet(|w| w.voucher_store.vouchers.len())
            .unwrap();
        assert_eq!(
            before_count, 0,
            "Soft-rejected tolerance bundle must not credit voucher"
        );

        // 2. With force_accept_tolerance_bundle = true -> MUST succeed and credit the voucher
        let accepted = restored
            .receive_bundle(&bundle_bytes, &standards, None, Some(PASSWORD), true)
            .expect(
                "Zone-2 tolerance bundle must succeed when force_accept_tolerance_bundle = true",
            );
        assert_eq!(accepted.involved_vouchers.len(), 1);
        let (after_count, amount) = restored
            .with_wallet(|w| {
                let len = w.voucher_store.vouchers.len();
                let amt = w
                    .voucher_store
                    .vouchers
                    .values()
                    .next()
                    .unwrap()
                    .voucher
                    .transactions
                    .last()
                    .unwrap()
                    .amount
                    .to_owned();
                (len, amt)
            })
            .unwrap();
        assert_eq!(after_count, 1);
        assert_eq!(amount, "30.00");
    }

    fn build_backdated_freetaler_bundle(bob_id: &str) -> Vec<u8> {
        let (standard, standard_hash) = &*REGULAR_TEST_STANDARD;
        let t_init = (chrono::Utc::now() - chrono::Duration::hours(3))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let t_spend = (chrono::Utc::now() - chrono::Duration::hours(2))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let alice_id = ACTORS.alice.user_id.as_str();

        let mut voucher = Voucher::create_with_key(
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id.to_owned()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "30.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                ..Default::default()
            },
            standard,
            standard_hash,
            &ACTORS.alice.signing_key,
        )
        .unwrap();

        voucher.creation_date = t_init.to_owned();
        let mut header = voucher.to_owned();
        header.voucher_id.clear();
        header.transactions.clear();
        header.signatures.clear();
        voucher.voucher_id = get_hash(to_canonical_json(&header).unwrap());

        let nonce_bytes = bs58::decode(&voucher.voucher_nonce).into_vec().unwrap();
        let (genesis_sk, _) = derive_ephemeral_key_pair(
            &ACTORS.alice.signing_key,
            &nonce_bytes,
            "genesis",
            get_prefix_from_user_id(alice_id),
        )
        .unwrap();

        let mut init_tx = voucher.transactions[0].to_owned();
        init_tx.t_time = t_init.to_owned();
        init_tx.prev_hash = get_hash_from_slices(&[
            &decode_bs58_fixed::<32>(&voucher.voucher_id, "voucher_id").unwrap(),
            &nonce_bytes,
        ]);
        voucher.transactions[0] = test_utils::resign_transaction_ext(
            init_tx,
            &ACTORS.alice.signing_key,
            "",
            Some(&genesis_sk),
        );
        let init_tx_hash = get_hash(to_canonical_json(&voucher.transactions[0]).unwrap());
        let mut creator_sig = VoucherSignature {
            voucher_id: voucher.voucher_id.to_owned(),
            signature_id: String::new(),
            signer_id: alice_id.to_owned(),
            signature: String::new(),
            signature_time: t_init,
            role: "creator".to_string(),
            details: None,
            statement: None,
        };
        creator_sig.signature_id = creator_sig.calculate_signature_id(&init_tx_hash).unwrap();
        let csig_bytes = sign_ed25519(
            &ACTORS.alice.signing_key,
            creator_sig.signature_id.as_bytes(),
        );
        creator_sig.signature = bs58::encode(csig_bytes.to_bytes()).into_string();
        voucher.signatures = vec![creator_sig];

        let holder_key = test_utils::derive_holder_key(&voucher, &ACTORS.alice.signing_key);
        let (mut spent, _) = voucher
            .create_transaction(
                standard,
                alice_id,
                &ACTORS.alice.signing_key,
                &holder_key,
                bob_id,
                "30.00",
                Some(false),
            )
            .unwrap();
        let mut tx1 = spent.transactions[1].to_owned();
        tx1.t_time = t_spend;
        let ds_tag_str = tx1.trap_data.as_ref().unwrap().ds_tag.to_owned();
        let eph_pub_32 = holder_key.verifying_key().to_bytes();
        let guard_hash = human_money_core::services::l2_gateway::privacy_guard_commitment(
            tx1.privacy_guard.as_deref(),
        );
        let mut tx1_for_id = tx1.to_owned();
        tx1_for_id.trap_data = None;
        tx1_for_id.privacy_guard = None;
        tx1_for_id.t_id.clear();
        tx1_for_id.layer2_signature = None;
        tx1_for_id.sender_identity_signature = None;
        let new_tx1_id = get_hash(to_canonical_json(&tx1_for_id).unwrap());
        let input_seed = holder_key.input_seed().unwrap();
        let (new_trap, _) = human_money_core::services::trap_manager::generate_sst_trap(
            &ACTORS.alice.signing_key,
            &ds_tag_str,
            &eph_pub_32,
            &new_tx1_id,
            &guard_hash,
            &input_seed,
        )
        .unwrap();
        tx1.trap_data = Some(new_trap);
        let l2_v_id =
            human_money_core::services::l2_gateway::extract_layer2_voucher_id(&spent).unwrap();
        spent.transactions[1] = test_utils::resign_transaction_ext(
            tx1,
            &ACTORS.alice.signing_key,
            &l2_v_id,
            Some(&holder_key),
        );
        validate_voucher_against_standard(&spent, standard).unwrap();

        let (bundle_bytes, _) = create_and_encrypt_bundle(
            &ACTORS.alice.identity,
            vec![spent],
            bob_id,
            None,
            Vec::new(),
            Vec::new(),
            None,
        )
        .unwrap();
        bundle_bytes
    }
}
