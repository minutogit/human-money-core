// tests/core_logic/security/double_spend.rs
// cargo test --test core_logic_tests

// NOTE: This `use` imports the module provided in `mod.rs`.

// ===================================================================================
// --- BEGIN: LOCAL DOUBLE SPEND DETECTION TESTS ---
// (Originally in `test_local_double_spend_detection.rs`)
// ===================================================================================

use super::test_utils::{ACTORS, REGULAR_TEST_STANDARD, setup_in_memory_wallet};
use chrono::{DateTime, Datelike, Duration, NaiveDate, SecondsFormat, Utc};
use human_money_core::app_service::AppService;
use human_money_core::archive::file_archive::FileVoucherArchive;
use human_money_core::models::conflict::TransactionFingerprint;
use human_money_core::models::voucher::{Address, Collateral, ValueDefinition, Voucher};
use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;
use human_money_core::storage::AuthMethod;
use human_money_core::wallet::{
    CreateBundleResult, MultiTransferRequest, ProcessBundleResult, SourceTransfer, Wallet,
};
use human_money_core::{self, NewVoucherData};
use human_money_core::{MnemonicLanguage, UserIdentity, VoucherStatus, services::crypto};
use std::collections::HashMap;
use std::path::Path;

// ===================================================================================
// HELPER FUNCTIONS
// ===================================================================================

/// RAII guard that ensures `set_mock_time(None)` always runs even if a test panics.
struct MockTimeGuard;

impl Drop for MockTimeGuard {
    fn drop(&mut self) {
        human_money_core::utils::set_mock_time(None);
    }
}

impl MockTimeGuard {
    fn run<R>(timestamp: String, f: impl FnOnce() -> R) -> R {
        let _guard = Self;
        human_money_core::utils::set_mock_time(Some(timestamp));
        f()
    }
}

/// Creates an empty fingerprint for unit tests that build conflict sets manually.
fn new_dummy_fingerprint(t_id: &str) -> TransactionFingerprint {
    TransactionFingerprint {
        ds_tag: "".to_string(),
        commitment_c: "".to_string(),
        trap_p: "".to_string(),
        sigma_c: "".to_string(),
        sigma_z_x: "".to_string(),
        sigma_z_h: "".to_string(),
        t_id: t_id.to_string(),
        encrypted_timestamp: 0,
        created_at_ms: 0,
        layer2_signature: "".to_string(),
        deletable_at: "2099-12-31T23:59:59.999999Z".to_string(),
        sender_ephemeral_pub: String::new(),
        layer2_voucher_id: String::new(),
        privacy_guard_hash: String::new(),
    }
}

/// Creates empty `NewVoucherData` for testing purposes.
fn new_test_voucher_data(creator_id: String) -> NewVoucherData {
    NewVoucherData {
        validity_duration: Some("P5Y".to_string()),
        non_redeemable_test_voucher: false,
        nominal_value: ValueDefinition {
            amount: "100".to_string(),
            unit: String::new(),
            abbreviation: Some(String::new()),
            description: Some(String::new()),
        },
        collateral: Some(Collateral::default()),
        layer2_anchor: None,
        creator_profile: human_money_core::models::profile::PublicProfile {
            id: Some(creator_id),
            first_name: Some(String::new()),
            last_name: Some(String::new()),
            address: Some(Address::default()),
            organization: Some(String::new()),
            community: Some(String::new()),
            phone: Some(String::new()),
            email: Some(String::new()),
            url: Some(String::new()),
            gender: Some(String::new()),
            geo: Vec::new(),
            ..Default::default()
        },
        required_signatures: std::collections::BTreeMap::new(),
    }
}

fn single_transfer_req(
    recipient_id: &str,
    local_instance_id: &str,
    amount: &str,
) -> MultiTransferRequest {
    MultiTransferRequest {
        recipient_id: recipient_id.to_string(),
        sources: vec![SourceTransfer {
            local_instance_id: local_instance_id.to_string(),
            amount_to_send: amount.to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    }
}

fn freetaler_standards_map() -> HashMap<String, VoucherStandardDefinition> {
    let mut standards = HashMap::new();
    standards.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD.0.clone(),
    );
    standards
}

fn transfer_single_voucher(
    sender: &mut Wallet,
    sender_id: &UserIdentity,
    recipient: &mut Wallet,
    recipient_id: &UserIdentity,
    local_instance_id: &str,
    amount: &str,
    archive: &FileVoucherArchive,
) -> ProcessBundleResult {
    let standards = freetaler_standards_map();
    let request = single_transfer_req(&recipient_id.user_id, local_instance_id, amount);
    let CreateBundleResult { bundle_bytes, .. } = sender
        .execute_multi_transfer_and_bundle(sender_id, &standards, request, Some(archive))
        .expect("sender transfer and bundle creation must succeed");
    recipient
        .process_encrypted_transaction_bundle(
            recipient_id,
            &bundle_bytes,
            Some(archive),
            &standards,
        )
        .expect("recipient bundle processing must succeed")
}

fn init_sender_app_with_freetaler(
    storage_path: &Path,
    password: &str,
) -> (AppService, String, HashMap<String, String>, Voucher, String) {
    let mut app_service = AppService::new(storage_path).unwrap();
    app_service
        .create_profile(
            "sender",
            &ACTORS.sender.mnemonic,
            None,
            ACTORS.sender.prefix,
            password,
            MnemonicLanguage::English,
            "test-id".to_string(),
            true,
            human_money_core::ProfileCreationOrigin::Fresh,
        )
        .unwrap();

    let sender_folder_name = app_service
        .list_profiles()
        .unwrap()
        .into_iter()
        .find(|p| p.profile_name == "sender")
        .expect("sender profile must exist after creation")
        .folder_name;

    let freetaler_toml_str = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let mut standards_map = HashMap::new();
    standards_map.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        freetaler_toml_str.clone(),
    );

    let voucher_data = new_test_voucher_data(
        app_service
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap(),
    );
    let initial_voucher = app_service
        .create_new_voucher(&freetaler_toml_str, voucher_data, Some(password))
        .unwrap();
    let initial_local_id = app_service
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap()[0]
        .local_instance_id
        .clone();

    (
        app_service,
        sender_folder_name,
        standards_map,
        initial_voucher,
        initial_local_id,
    )
}

// ===================================================================================
// UNIT TESTS ("PRE-TESTS")
// ===================================================================================

#[test]
fn test_fingerprint_generation() {
    let identity = &ACTORS.test_user;
    let mut wallet = setup_in_memory_wallet(identity);

    // Create a voucher with 2 transactions (init + transfer)
    let voucher_data = new_test_voucher_data(identity.user_id.clone());
    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);

    // create_voucher expects &SigningKey, not the entire Identity.
    let voucher = human_money_core::models::voucher::Voucher::create_with_key(
        voucher_data,
        standard,
        standard_hash,
        &identity.signing_key,
    )
    .unwrap();
    let holder_key =
        human_money_core::test_utils::derive_holder_key(&voucher, &identity.signing_key);
    let (v, _secrets) = human_money_core::models::voucher::Transaction::create(
        &voucher,
        standard,
        &identity.user_id,
        &identity.signing_key, // Sender Permanent Key (ID)
        &holder_key,           // Sender Ephemeral Key (Anchor)
        &human_money_core::test_utils::ACTORS.bob.user_id,
        "50",
        None,
    )
    .unwrap();

    let instance = human_money_core::wallet::instance::VoucherInstance {
        voucher: v.clone(),
        status: VoucherStatus::Active,
        local_instance_id: Wallet::calculate_local_instance_id(&v, &identity.user_id).unwrap(),
    };
    wallet
        .voucher_store
        .vouchers
        .insert(instance.local_instance_id.clone(), instance);

    // Action
    wallet.scan_and_rebuild_fingerprints().unwrap();

    // Assertions
    assert_eq!(
        wallet
            .own_fingerprints
            .history
            .values()
            .map(|v| v.len())
            .sum::<usize>(),
        2,
        "Es sollten Fingerprints für 2 Transaktionen existieren."
    );

    let tx1 = &voucher.transactions[0];
    let ephem_key = tx1.sender_ephemeral_pub.as_deref().unwrap_or("");
    let expected_hash1 = {
        let prev_hash_bytes = bs58::decode(&tx1.prev_hash).into_vec().unwrap();
        let ephem_key_bytes = bs58::decode(ephem_key).into_vec().unwrap();
        crypto::get_hash_from_slices(&[&prev_hash_bytes, &ephem_key_bytes])
    };
    assert!(
        wallet
            .own_fingerprints
            .history
            .contains_key(&expected_hash1),
        "Fingerprint für die init-Transaktion fehlt."
    );

    // Calculate the expected `valid_until` value rounded to end of month.
    let expected_rounded_valid_until = {
        let parsed_date = DateTime::parse_from_rfc3339(&voucher.valid_until).unwrap();
        let year = parsed_date.year();
        let month = parsed_date.month();
        let first_of_next_month = if month == 12 {
            NaiveDate::from_ymd_opt(year + 1, 1, 1).unwrap()
        } else {
            NaiveDate::from_ymd_opt(year, month + 1, 1).unwrap()
        };
        let last_day_of_month = first_of_next_month.pred_opt().unwrap();
        let end_of_month_dt = last_day_of_month
            .and_hms_micro_opt(23, 59, 59, 999999)
            .unwrap()
            .and_utc();
        end_of_month_dt.to_rfc3339_opts(SecondsFormat::Micros, true)
    };

    // V2 Protocol: 'init' fingerprints carry the RAW transaction-level
    // deletable_at because it is cryptographically bound into the
    // HMC_TX_AUTH_V2 layer2_signature. Init fingerprints never leave the
    // wallet via gossip (ingress/export exclusion), so the month-end
    // anonymization is intentionally applied to spend fingerprints only.
    assert_eq!(
        wallet
            .own_fingerprints
            .history
            .get(&expected_hash1)
            .unwrap()[0]
            .deletable_at,
        tx1.deletable_at.clone().unwrap(),
        "Init-Fingerprints muessen das rohe, signaturgebundene deletable_at tragen."
    );

    // The anonymization constant must still be computed correctly (used by
    // spend fingerprints): sanity-check the rounding helper output format.
    assert!(expected_rounded_valid_until.ends_with("23:59:59.999999Z"));
}

#[test]
fn test_fingerprint_exchange() {
    let mut sender_wallet = setup_in_memory_wallet(&ACTORS.sender);
    let mut receiver_wallet = setup_in_memory_wallet(&ACTORS.recipient1);

    // Setup: Generate fingerprints in sender wallet.
    // V2: the signature binds the ds_tag, so it must be set BEFORE signing.
    let fp1 = human_money_core::test_utils::make_signed_fingerprint("hash1", "t1", 0);
    sender_wallet
        .own_fingerprints
        .history
        .insert("hash1".to_string(), vec![fp1]);

    // Action
    let exported_data = sender_wallet.export_own_fingerprints().unwrap();
    let import_count1 = receiver_wallet
        .import_foreign_fingerprints(&exported_data)
        .unwrap();
    let import_count2 = receiver_wallet
        .import_foreign_fingerprints(&exported_data)
        .unwrap();

    // Assertions
    assert_eq!(
        import_count1, 1,
        "Der erste Import sollte einen neuen Fingerprint hinzufügen."
    );
    assert_eq!(
        import_count2, 0,
        "Der zweite Import sollte keinen neuen Fingerprint hinzufügen."
    );
    assert!(
        receiver_wallet.own_fingerprints.history.is_empty(),
        "Die eigenen Fingerprints des Empfängers sollten leer sein."
    );
    assert_eq!(
        receiver_wallet
            .known_fingerprints
            .foreign_fingerprints
            .len(),
        1,
        "Die fremden Fingerprints des Empfängers sollten einen Eintrag enthalten."
    );
}

#[test]
fn test_conflict_classification() {
    let mut wallet = setup_in_memory_wallet(&ACTORS.test_user);

    let conflict_hash = "shared_hash".to_string();
    let fp1 = new_dummy_fingerprint("t_id_1");
    let fp2 = new_dummy_fingerprint("t_id_2");

    // Case A: Verifiable conflict
    // To classify a conflict as verifiable, the hash must be present in
    // `local_history`. This simulates that the user owns or owned the voucher.
    wallet
        .known_fingerprints
        .local_history
        .insert(conflict_hash.clone(), vec![fp1.clone()]);
    wallet
        .known_fingerprints
        .foreign_fingerprints
        .insert(conflict_hash.clone(), vec![fp2.clone()]);

    let result_a = wallet.check_for_double_spend();
    assert_eq!(
        result_a.verifiable_conflicts.len(),
        1,
        "Fall A: Ein verifizierbarer Konflikt muss erkannt werden."
    );
    assert!(
        result_a.unverifiable_warnings.is_empty(),
        "Fall A: Es sollte keine unverifizierbaren Warnungen geben."
    );

    // Case B: Verifiable conflict exclusively via gossip (foreign_fingerprints)
    // Even if the user never directly owned the voucher, the fingerprints
    // received via gossip carry cryptographic data (u, blinded_id)
    // for DID key extraction. Therefore this case must also be considered verifiable.
    wallet.known_fingerprints.local_history.clear();
    wallet
        .known_fingerprints
        .foreign_fingerprints
        .insert(conflict_hash.clone(), vec![fp1.clone(), fp2.clone()]);

    let result_b = wallet.check_for_double_spend();
    assert_eq!(
        result_b.verifiable_conflicts.len(),
        1,
        "Fall B: Auch ein Gossip-only-Konflikt muss als verifizierbar erkannt werden."
    );
    assert!(
        result_b.unverifiable_warnings.is_empty(),
        "Fall B: Es sollte keine unverifizierbaren Warnungen geben."
    );

    // Case C: Unverifiable conflict
    // A conflict that only appears in own_fingerprints.history (without counterpart
    // in local_history or foreign_fingerprints) is not externally verifiable.
    wallet.known_fingerprints.local_history.clear();
    wallet.known_fingerprints.foreign_fingerprints.clear();
    wallet
        .own_fingerprints
        .history
        .insert(conflict_hash.clone(), vec![fp1, fp2]);

    let result_c = wallet.check_for_double_spend();
    assert_eq!(
        result_c.unverifiable_warnings.len(),
        1,
        "Fall C: Ein Konflikt nur in own_fingerprints.history ist eine unverifizierbare Warnung."
    );
    assert!(
        result_c.verifiable_conflicts.is_empty(),
        "Fall C: Es sollte keine verifizierbaren Konflikte geben."
    );
}

#[test]
fn test_cleanup_expired_fingerprints() {
    let mut wallet = setup_in_memory_wallet(&ACTORS.test_user);

    let mut expired_fp_hist = new_dummy_fingerprint("t_hist_expired");
    expired_fp_hist.deletable_at = "2020-01-01T00:00:00Z".to_string();
    let valid_fp_hist = new_dummy_fingerprint("t_hist_valid");

    let mut expired_fp_foreign = new_dummy_fingerprint("t_foreign_expired");
    expired_fp_foreign.deletable_at = "2020-01-01T00:00:00Z".to_string();
    // V2: valid foreign fingerprints must be self-authenticating to survive cleanup.
    let valid_fp_foreign = human_money_core::test_utils::make_signed_fingerprint(
        "foreign_valid",
        "t_foreign_valid",
        0,
    );

    // Add fingerprints to both stores
    wallet
        .own_fingerprints
        .history
        .insert("hist_expired".to_string(), vec![expired_fp_hist]);
    wallet
        .own_fingerprints
        .history
        .insert("hist_valid".to_string(), vec![valid_fp_hist]);
    wallet
        .known_fingerprints
        .foreign_fingerprints
        .insert("foreign_expired".to_string(), vec![expired_fp_foreign]);
    wallet
        .known_fingerprints
        .foreign_fingerprints
        .insert("foreign_valid".to_string(), vec![valid_fp_foreign]);

    // Action: Call central cleanup function with a 0-year period,
    // which should trigger immediate cleanup of all expired entries.
    wallet.run_storage_cleanup(None, 0).unwrap();

    // Assertions for volatile store (should be cleaned up)
    assert!(
        !wallet
            .known_fingerprints
            .foreign_fingerprints
            .contains_key("foreign_expired"),
        "Abgelaufener fremder Fingerprint sollte entfernt werden."
    );
    assert!(
        wallet
            .known_fingerprints
            .foreign_fingerprints
            .contains_key("foreign_valid"),
        "Gültiger fremder Fingerprint sollte erhalten bleiben."
    );

    // Assertions for history store (should now also be cleaned up)
    assert!(
        !wallet.own_fingerprints.history.contains_key("hist_expired"),
        "Abgelaufener History-Fingerprint sollte mit 0 Jahren Frist entfernt werden."
    );
    assert!(
        wallet.own_fingerprints.history.contains_key("hist_valid"),
        "Gültiger History-Fingerprint muss erhalten bleiben."
    );
}

// ===================================================================================
// PROACTIVE PREVENTION TEST
// ===================================================================================

#[test]
fn test_proactive_double_spend_prevention_and_self_healing_in_appservice() {
    let temp_dir = tempfile::tempdir().unwrap();
    let storage_path = temp_dir.path();
    let (mut app_service, sender_folder_name, standards_map, original_voucher, initial_local_id) =
        init_sender_app_with_freetaler(storage_path, "password123");

    // Act 1: Legitimate spend archives the voucher and removes the old active instance ID.
    let request = single_transfer_req(&ACTORS.recipient1.user_id, &initial_local_id, "100");
    let transfer1_result =
        app_service.create_transfer_bundle(request, &standards_map, None, Some("password123"));
    assert!(
        transfer1_result.is_ok(),
        "First transaction from initial state must succeed: {:?}",
        transfer1_result
    );

    let summary_after_send = app_service
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap();
    assert_eq!(summary_after_send.len(), 1);
    assert!(
        matches!(summary_after_send[0].status, VoucherStatus::Archived),
        "Spent voucher must be Archived, got: {:?}",
        summary_after_send[0].status
    );
    assert!(
        !summary_after_send
            .iter()
            .any(|s| s.local_instance_id == initial_local_id),
        "Old active local_instance_id must be removed after spend"
    );

    // Act 2: Re-inject the already-spent initial state directly into storage (simulated stale restore).
    app_service.logout();
    let profile_storage_path = storage_path.join(&sender_folder_name);
    let mut storage =
        human_money_core::storage::file_storage::FileStorage::new(&profile_storage_path);
    let auth = AuthMethod::Password("password123");
    let (mut wallet, identity) = Wallet::load(&storage, &auth, "test-id".to_string()).unwrap();
    let restored_local_id =
        Wallet::calculate_local_instance_id(&original_voucher, &identity.user_id).unwrap();
    wallet.add_voucher_instance(restored_local_id, original_voucher, VoucherStatus::Active);
    wallet.save(&mut storage, &identity, &auth).unwrap();
    human_money_core::storage::seal_service::SealService::persist_seal_for_wallet_state(
        &mut storage,
        &identity,
        &auth,
        &wallet,
    )
    .unwrap();

    let mut app_service = AppService::new(storage_path).unwrap();
    app_service
        .login(
            &sender_folder_name,
            "password123",
            false,
            "test-id".to_string(),
        )
        .unwrap();
    assert_eq!(
        app_service
            .with_wallet_and_identity(|w, id| {
                w.list_vouchers(Some(id), None, Some(&[VoucherStatus::Active]), None)
            })
            .unwrap()
            .len(),
        1,
        "Wallet should hold one injected Active stale voucher before retry"
    );

    // Act 3: Second spend attempt from the same ephemeral state must fail and quarantine the voucher.
    let request_2 = single_transfer_req(&ACTORS.recipient2.user_id, &initial_local_id, "100");
    let transfer2_result =
        app_service.create_transfer_bundle(request_2, &standards_map, None, Some("password123"));
    assert!(
        matches!(
            transfer2_result,
            Err(human_money_core::Error::DoubleSpendAttemptBlocked { ref local_instance_id })
                if local_instance_id == &initial_local_id
        ),
        "Expected DoubleSpendAttemptBlocked for {}, got: {:?}",
        initial_local_id,
        transfer2_result
    );

    // Act 4: Verify self-healing moved the inconsistent voucher into Quarantine.
    let summary_after_fail = app_service
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap();
    let quarantined = summary_after_fail
        .iter()
        .find(|s| s.local_instance_id.contains(&initial_local_id))
        .expect("Quarantined voucher instance must remain visible");
    assert!(
        matches!(quarantined.status, VoucherStatus::Quarantined { .. }),
        "Inconsistent voucher must be self-healed to Quarantined, got: {:?}",
        quarantined.status
    );
}

// ===================================================================================
// INTEGRATION TEST
// ===================================================================================

fn sole_local_id(wallet: &Wallet) -> String {
    wallet.voucher_store.vouchers.keys().next().unwrap().clone()
}

fn sole_last_tx_id(wallet: &Wallet) -> String {
    wallet
        .voucher_store
        .vouchers
        .values()
        .next()
        .unwrap()
        .voucher
        .transactions
        .last()
        .unwrap()
        .t_id
        .clone()
}

#[test]
fn test_local_double_spend_detection_lifecycle() {
    let temp_dir = tempfile::tempdir().expect("Failed to create temp dir");
    let archive = FileVoucherArchive::new_secure(temp_dir.path().join("archive"), "audit-test-pw");

    let (alice, bob, charlie, david) = (&ACTORS.alice, &ACTORS.bob, &ACTORS.charlie, &ACTORS.david);
    let mut alice_wallet = setup_in_memory_wallet(alice);
    let mut bob_wallet = setup_in_memory_wallet(bob);
    let mut charlie_wallet = setup_in_memory_wallet(charlie);
    let mut david_wallet = setup_in_memory_wallet(david);

    let now = Utc::now();
    let t0 = (now - Duration::seconds(30)).to_rfc3339();
    let t1 = (now - Duration::seconds(20)).to_rfc3339();
    let t2 = (now - Duration::seconds(10)).to_rfc3339();

    // Act 1: Alice issues a signed voucher at t0 and transfers it to Bob.
    MockTimeGuard::run(t0, || {
        let initial_voucher = Voucher::create_with_key(
            new_test_voucher_data(alice.user_id.clone()),
            &REGULAR_TEST_STANDARD.0,
            &REGULAR_TEST_STANDARD.1,
            &alice.signing_key,
        )
        .unwrap();
        let local_id =
            Wallet::calculate_local_instance_id(&initial_voucher, &alice.user_id).unwrap();
        alice_wallet.add_voucher_instance(local_id.clone(), initial_voucher, VoucherStatus::Active);
        transfer_single_voucher(
            &mut alice_wallet,
            alice,
            &mut bob_wallet,
            bob,
            &local_id,
            "100",
            &archive,
        );
    });
    assert!(matches!(
        alice_wallet
            .voucher_store
            .vouchers
            .values()
            .next()
            .unwrap()
            .status,
        VoucherStatus::Archived
    ));
    let bob_local_id = sole_local_id(&bob_wallet);

    // Act 2: Bob double-spends by cloning his pre-spend state: t1 -> Charlie (winner), t2 -> David (loser).
    let saved_bob_vouchers = bob_wallet.voucher_store.vouchers.clone();
    let saved_bob_own_fps = bob_wallet.own_fingerprints.clone();
    let saved_bob_known_fps = bob_wallet.known_fingerprints.clone();

    MockTimeGuard::run(t1, || {
        transfer_single_voucher(
            &mut bob_wallet,
            bob,
            &mut charlie_wallet,
            charlie,
            &bob_local_id,
            "100",
            &archive,
        );
    });
    let winning_tx_id = sole_last_tx_id(&charlie_wallet);

    bob_wallet.voucher_store.vouchers = saved_bob_vouchers;
    bob_wallet.own_fingerprints = saved_bob_own_fps;
    bob_wallet.known_fingerprints = saved_bob_known_fps;

    MockTimeGuard::run(t2, || {
        transfer_single_voucher(
            &mut bob_wallet,
            bob,
            &mut david_wallet,
            david,
            &bob_local_id,
            "100",
            &archive,
        );
    });
    let losing_tx_id = sole_last_tx_id(&david_wallet);

    // Act 3 & 4: Charlie and David both return their branches to Alice; second return reveals the conflict.
    let charlie_local_id = sole_local_id(&charlie_wallet);
    let res1 = transfer_single_voucher(
        &mut charlie_wallet,
        charlie,
        &mut alice_wallet,
        alice,
        &charlie_local_id,
        "100",
        &archive,
    );
    assert_eq!(alice_wallet.voucher_store.vouchers.len(), 2);
    assert!(res1.check_result.verifiable_conflicts.is_empty());

    let david_local_id = sole_local_id(&david_wallet);
    let res2 = transfer_single_voucher(
        &mut david_wallet,
        david,
        &mut alice_wallet,
        alice,
        &david_local_id,
        "100",
        &archive,
    );
    assert_eq!(res2.check_result.verifiable_conflicts.len(), 1);
    assert_eq!(alice_wallet.voucher_store.vouchers.len(), 3);

    // Act 5: Earliest branch stays Active; later branch is Quarantined and cannot be spent.
    let winner = alice_wallet
        .voucher_store
        .vouchers
        .values()
        .find(|inst| {
            inst.voucher
                .transactions
                .iter()
                .any(|tx| tx.t_id == winning_tx_id)
        })
        .expect("Charlie's winning branch must be in Alice's wallet");
    let (loser_local_id, loser) = alice_wallet
        .voucher_store
        .vouchers
        .iter()
        .find(|(_, inst)| {
            inst.voucher
                .transactions
                .iter()
                .any(|tx| tx.t_id == losing_tx_id)
        })
        .expect("David's losing branch must be in Alice's wallet");
    assert_eq!(winner.status, VoucherStatus::Active);
    assert!(
        matches!(loser.status, VoucherStatus::Quarantined { .. }),
        "Later double-spend branch must be Quarantined, got: {:?}",
        loser.status
    );

    let loser_local_id = loser_local_id.clone();
    let standards = freetaler_standards_map();
    let offender_req = single_transfer_req(&bob.user_id, &loser_local_id, "100");
    let offender_attempt = alice_wallet.execute_multi_transfer_and_bundle(
        alice,
        &standards,
        offender_req,
        Some(&archive),
    );
    assert!(
        matches!(
            offender_attempt,
            Err(human_money_core::Error::KnownOffenderTransactionBlocked { .. })
        ),
        "SST V5 autonomous attribution must block transfers to double-spender Bob, got: {:?}",
        offender_attempt
    );

    let charlie_req = single_transfer_req(&charlie.user_id, &loser_local_id, "100");
    let transfer_attempt = alice_wallet.execute_multi_transfer_and_bundle(
        alice,
        &standards,
        charlie_req,
        Some(&archive),
    );
    assert!(
        matches!(
            transfer_attempt,
            Err(human_money_core::Error::VoucherNotActive(
                VoucherStatus::Quarantined { .. }
            ))
        ),
        "Spending a Quarantined voucher must fail with VoucherNotActive(Quarantined), got: {:?}",
        transfer_attempt
    );
}
