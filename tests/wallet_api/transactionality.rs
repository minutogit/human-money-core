// tests/wallet_api/transactionality.rs
// cargo test --test wallet_api_tests
//!
//! Contains integration tests ensuring that all state-modifying
//! operations of `AppService` are atomic. An operation must either
//! succeed completely (including storage) or leave the in-memory state
//! as if it had never been executed.

use std::collections::HashMap;
use tempfile::tempdir;

use chrono::{Duration, Utc};

use human_money_core::test_utils;
use human_money_core::{
    Error, NewVoucherData, StorageError, ValidationError, VoucherStatus,
    app_service::AppService,
    error::WalletError,
    models::{
        conflict::{ProofOfDoubleSpend, ResolutionEndorsement},
        profile::PublicProfile,
        secure_container::{ContainerConfig, PrivacyMode, SecureContainer},
        voucher::ValueDefinition,
        voucher_standard_definition::VoucherStandardDefinition,
    },
    services::crypto,
    test_utils::{
        ACTORS, REGULAR_TEST_STANDARD, create_custom_standard, generate_signed_standard_toml,
    },
};

fn setup_flexible_freetaler() -> (VoucherStandardDefinition, String) {
    let (flexible_standard, _) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.features.privacy_mode =
            human_money_core::models::voucher_standard_definition::PrivacyMode::Flexible;
    });
    let flexible_toml =
        toml::to_string(&flexible_standard).expect("Failed to serialize flexible standard");
    (flexible_standard, flexible_toml)
}

fn create_simple_voucher(
    service: &mut AppService,
    standard_toml: &str,
    amount: &str,
    pw: &str,
) -> String {
    let user_id = service
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    service
        .create_new_voucher(
            standard_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(user_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: amount.to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    service
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap()[0]
        .local_instance_id
        .clone()
}

fn relogin_clean(service: &mut AppService, password: &str) {
    service.logout();
    let profile = service.list_profiles().unwrap().remove(0);
    service
        .login(&profile.folder_name, password, false, "test-id".into())
        .unwrap();
}

fn build_request(
    recipient_id: &str,
    local_id: &str,
    amount: &str,
) -> human_money_core::wallet::MultiTransferRequest {
    human_money_core::wallet::MultiTransferRequest {
        recipient_id: recipient_id.to_string(),
        sources: vec![human_money_core::wallet::SourceTransfer {
            local_instance_id: local_id.to_string(),
            amount_to_send: amount.to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    }
}

fn create_detached_sig_for_voucher(
    service_creator: &mut AppService,
    service_signer: &mut AppService,
    local_id: &str,
    id_creator: &str,
    id_signer: &str,
    creator_pw: &str,
    signer_pw: &str,
) -> Vec<u8> {
    let bundle_req = service_creator
        .create_signing_request_bundle(
            local_id,
            ContainerConfig::TargetDid(id_signer.to_string(), PrivacyMode::TrialDecryption),
            None,
            Some(creator_pw),
        )
        .unwrap();
    let (_, signer_identity_ref) = service_signer.get_unlocked_mut_for_test();
    let signer_identity = signer_identity_ref.to_owned();
    let request_container: SecureContainer = serde_json::from_slice(&bundle_req).unwrap();
    let payload = request_container
        .open(Some(&signer_identity), None)
        .unwrap();
    let req_bundle: human_money_core::SigningRequestBundle =
        serde_json::from_slice(&payload).unwrap();
    let signer_details = service_signer
        .with_wallet(|w| w.profile.to_public_profile_with_id(false))
        .unwrap();
    service_signer
        .create_detached_signature_response_bundle(
            &req_bundle.voucher,
            "guarantor",
            None,
            Some(signer_details),
            ContainerConfig::TargetDid(id_creator.to_string(), PrivacyMode::TrialDecryption),
            Some(signer_pw),
        )
        .unwrap()
}

/// Local test helper function to generate a mock `ProofOfDoubleSpend`.
/// NOTE: Copied from `state_management.rs` to avoid import issues.
fn create_mock_proof_of_double_spend(
    offender_id: &str,
    victim_id: &str,
    resolutions: Option<Vec<ResolutionEndorsement>>,
) -> ProofOfDoubleSpend {
    ProofOfDoubleSpend {
        fingerprints: Vec::new(),
        relay_evidence: None,
        proof_id: crypto::get_hash(offender_id),
        offender_id: offender_id.to_string(),
        conflicting_transactions: vec![],
        reporter_id: victim_id.to_string(),
        resolutions,
        fork_point_prev_hash: "dummy_hash".to_string(),
        ds_tag: "dummy_ds_tag".to_string(),
        deletable_at: (Utc::now() + Duration::days(365)).to_rfc3339(),
        report_timestamp: Utc::now().to_rfc3339(),
        reporter_signature: "dummy_sig".to_string(),
        affected_voucher_name: None,
        voucher_standard_uuid: None,
        non_redeemable_test_voucher: false,
    }
}

/// Test 7.1: Ensures that `create_transfer_bundle` does not modify
/// the in-memory state of the wallet on a storage failure.
#[test]
fn test_transfer_bundle_is_transactional_on_save_failure() {
    // 1. ARRANGE: Prepare wallet with an active voucher of 100 units.
    let dir = tempdir().unwrap();
    let correct_password = "correct_password";
    let test_user = &ACTORS.test_user;
    let (mut service, _) = test_utils::setup_service_with_profile(
        dir.path(),
        test_user,
        "Test User",
        correct_password,
    );

    let (flex_standard, flex_toml) = setup_flexible_freetaler();
    let voucher_id = create_simple_voucher(&mut service, &flex_toml, "100", correct_password);
    assert!(!voucher_id.is_empty());
    let recipient = &ACTORS.recipient1;
    let (service_recipient, _) =
        test_utils::setup_service_with_profile(dir.path(), recipient, "Recipient", "pwd");
    let rcpt_id = service_recipient
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let mut standards_toml = HashMap::new();
    standards_toml.insert(flex_standard.immutable.identity.uuid.to_owned(), flex_toml);
    let transfer_req = build_request(&rcpt_id, &voucher_id, "40");

    // Assert transfer bundle failed with AuthenticationFailed and left state untouched
    let fail_err = service
        .create_transfer_bundle(
            transfer_req,
            &standards_toml,
            None,
            Some("WRONG_PASSWORD_TO_FORCE_SAVE_FAILURE"),
        )
        .expect_err("Operation must fail due to wrong password");
    let fail_msg = match &fail_err {
        Error::Storage(StorageError::AuthenticationFailed) => fail_err.to_string(),
        other => panic!("Expected StorageError::AuthenticationFailed, got: {other:?}"),
    };
    assert!(
        fail_msg.contains("Authentication failed"),
        "Unexpected auth msg: {fail_msg}"
    );
    assert!(!fail_msg.is_empty());

    // Rejecting a wrong step-up password pre-flight leaves both the live wallet and disk untouched.
    let live_summaries = service
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap();
    assert_eq!(live_summaries.len(), 1);
    assert_eq!(live_summaries[0].current_amount, "100.00");
    relogin_clean(&mut service, correct_password);
    let summaries_after = service
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap();
    assert_eq!(
        summaries_after.len(),
        1,
        "Wallet should contain exactly one voucher instance after failed transfer"
    );

    assert_eq!(
        summaries_after[0].current_amount, "100.00",
        "Voucher amount should be rolled back to 100"
    );

    // Also verify create_transfer_bundle_with_l2_intents_and_companions rolls back L1 spend
    // AND companion blobs when companion persistence fails mid-transaction.
    let request_comp = build_request(&rcpt_id, &voucher_id, "30");
    let comp_err = service
        .create_transfer_bundle_with_l2_intents_and_companions(
            request_comp,
            &standards_toml,
            None,
            Some(correct_password),
            10,
            |res, _| {
                assert!(!res.bundle_id.is_empty());
                Ok(vec![
                    ("outgoing_bundles".to_string(), b"written-first".to_vec()),
                    ("../invalid_companion".to_string(), b"fail".to_vec()),
                ])
            },
        )
        .unwrap_err();
    assert!(matches!(comp_err, Error::Storage(_)));
    let summaries_comp_after = service
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap();
    assert_eq!(summaries_comp_after.len(), 1);
    assert_eq!(summaries_comp_after[0].current_amount, "100.00");
    assert!(matches!(
        service.load_blob(
            human_money_core::StorageTier::Sealed,
            "outgoing_bundles",
            Some(correct_password),
        ),
        Err(Error::Storage(StorageError::NotFound))
    ));
}

/// Test 7.2: Ensures that `receive_bundle` does not retain the new
/// voucher in the in-memory state of the wallet on a storage failure.
#[test]
fn test_receive_bundle_is_transactional_on_save_failure() {
    // 1. ARRANGE: Prepare an empty recipient wallet and a valid bundle.
    let dir_sender = tempdir().unwrap();
    let sender = &ACTORS.sender;
    let dir_recipient = tempdir().unwrap();
    let recipient = &ACTORS.recipient1;
    let correct_password = "correct_password";
    let (mut service_sender, _) =
        test_utils::setup_service_with_profile(dir_sender.path(), sender, "Sender", "pwd");
    let (mut service_recipient, _) = test_utils::setup_service_with_profile(
        dir_recipient.path(),
        recipient,
        "Recipient",
        correct_password,
    );

    let (flex_standard, flex_toml) = setup_flexible_freetaler();
    let rcpt_id = service_recipient
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let voucher_id = create_simple_voucher(&mut service_sender, &flex_toml, "100", "pwd");
    let standards_map =
        HashMap::from([(flex_standard.immutable.identity.uuid.to_owned(), flex_toml)]);
    let send_req = build_request(&rcpt_id, &voucher_id, "100");
    let bundle = service_sender
        .create_transfer_bundle(send_req, &standards_map, None, Some("pwd"))
        .expect("sender transfer bundle creation must succeed")
        .bundle_bytes;

    // Assert receive bundle failed with AuthenticationFailed and wallet stayed empty
    let receive_err = service_recipient
        .receive_bundle(
            &bundle,
            &standards_map,
            None,
            Some("WRONG_PASSWORD_TO_FORCE_SAVE_FAILURE"),
            false,
        )
        .expect_err("Receive operation must fail with wrong password");
    let receive_msg = match &receive_err {
        Error::Storage(StorageError::AuthenticationFailed) => receive_err.to_string(),
        other => panic!("Expected StorageError::AuthenticationFailed, got: {other:?}"),
    };
    assert!(
        receive_msg.contains("Authentication failed"),
        "Unexpected msg: {receive_msg}"
    );
    assert!(!receive_msg.is_empty());

    // H9: Pre-mutation auth failure preserves live unlocked wallet and leaves both RAM & disk untouched.
    let live_summaries = service_recipient
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap();
    assert!(
        live_summaries.is_empty(),
        "Recipient's live wallet should remain empty after a failed receive"
    );
    relogin_clean(&mut service_recipient, correct_password);
    let summaries_after = service_recipient
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap();
    assert!(
        summaries_after.is_empty(),
        "Recipient's wallet should remain empty after a failed receive"
    );
}

/// Test 7.3: Ensures that `process_and_attach_signature` does not modify
/// voucher state (status, signature count) in-memory on a storage failure.
#[test]
fn test_attach_signature_is_transactional_on_save_failure() {
    // 1. ARRANGE: Prepare wallet with a voucher (FreeTaler standard, requires no guarantors).
    let dir_creator = tempdir().unwrap();
    let correct_password = "correct_password";
    let creator = &ACTORS.alice;
    let (mut service_creator, _) = test_utils::setup_service_with_profile(
        dir_creator.path(),
        creator,
        "Creator",
        correct_password,
    );
    let id_creator = service_creator
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let (freetaler_standard, _) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let mut standards_map = HashMap::new();
    standards_map.insert(
        freetaler_standard.immutable.identity.uuid.clone(),
        freetaler_toml.clone(),
    );

    let signer = &ACTORS.guarantor1;
    let dir_signer = tempdir().unwrap();
    let (mut service_signer, _) =
        test_utils::setup_service_with_profile(dir_signer.path(), signer, "Signer", "pwd");
    let id_signer = service_signer
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    // Create voucher -> Status: Active (since no guarantors are required)
    // FIX: Use explicit voucher data instead of Default::default() to avoid panic.
    service_creator
        .create_new_voucher(
            &freetaler_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(id_creator.clone()),
                    first_name: Some("Test".to_string()),
                    last_name: Some("Creator".to_string()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100".to_string(),
                    unit: freetaler_standard.immutable.blueprint.unit.clone(),
                    ..Default::default()
                },
                validity_duration: Some("P1Y".to_string()),
                ..Default::default()
            },
            Some(correct_password),
        )
        .unwrap();

    let local_id = service_creator
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap()[0]
        .local_instance_id
        .clone();
    let details_before = service_creator
        .with_wallet(|w| w.get_voucher_details(&local_id).unwrap())
        .unwrap();
    // FIX: After refactoring, the voucher already contains
    // the creator's signature (role: "creator") upon creation.
    //
    assert_eq!(details_before.voucher.signatures.len(), 1);
    assert!(matches!(
        details_before.status, // The voucher should be Active
        VoucherStatus::Active
    ));

    // 1. Attach signature from external signer (Additional Signature)
    let detached_sig1 = create_detached_sig_for_voucher(
        &mut service_creator,
        &mut service_signer,
        &local_id,
        &id_creator,
        &id_signer,
        correct_password,
        "pwd",
    );

    service_creator
        .process_and_attach_signature(&detached_sig1, &standards_map, None, Some(correct_password))
        .expect("First signature attachment failed.");

    let details_mid = service_creator
        .with_wallet(|w| w.get_voucher_details(&local_id).unwrap())
        .unwrap();
    assert_eq!(
        details_mid.voucher.signatures.len(),
        2, // creator + sig 1
        "Should have 2 signatures (creator + signer 1) after first attachment"
    );
    assert!(matches!(details_mid.status, VoucherStatus::Active));

    // 2. Prepare second signature from external signer & attempt with wrong password
    let detached_sig2 = create_detached_sig_for_voucher(
        &mut service_creator,
        &mut service_signer,
        &local_id,
        &id_creator,
        &id_signer,
        correct_password,
        "pwd",
    );

    let attach_err = service_creator
        .process_and_attach_signature(&detached_sig2, &standards_map, None, Some("WRONG_PASSWORD"))
        .expect_err("Signature attachment with wrong password must fail");

    // 3. ASSERT: Operation fails, state remains unchanged.
    assert!(
        matches!(
            attach_err,
            Error::Storage(StorageError::AuthenticationFailed)
        ),
        "Expected StorageError::AuthenticationFailed on wrong password, got: {attach_err:?}"
    );

    // Rejecting a wrong step-up password pre-flight leaves both the live wallet and disk untouched.
    let live_details = service_creator
        .with_wallet(|w| w.get_voucher_details(&local_id).unwrap())
        .unwrap();
    assert_eq!(live_details.voucher.signatures.len(), 2);
    relogin_clean(&mut service_creator, correct_password);
    let details_after = service_creator
        .with_wallet(|w| w.get_voucher_details(&local_id).unwrap())
        .unwrap();
    assert_eq!(
        details_after.voucher.signatures.len(),
        2, // creator + sig 1
        "Signature count should remain 2 (creator + signer 1) after failed attachment"
    );
    assert!(
        matches!(details_after.status, VoucherStatus::Active), // Must remain Active
        "Status should remain Active after failed attachment"
    );
}

/// Test 7.4: Ensures that `import_resolution_endorsement` does not modify
/// the in-memory conflict proof on a storage failure.
#[test]
fn test_import_endorsement_is_transactional_on_save_failure() {
    // 1. ARRANGE: Prepare wallet with an unresolved conflict proof.
    let dir_reporter = tempdir().unwrap();
    let correct_password = "correct_password";
    let reporter = &ACTORS.reporter;
    let dir_victim = tempdir().unwrap();
    let victim = &ACTORS.victim;
    let (mut service_reporter, _) = test_utils::setup_service_with_profile(
        dir_reporter.path(),
        reporter,
        "Reporter",
        correct_password,
    );
    let (mut service_victim, _) =
        test_utils::setup_service_with_profile(dir_victim.path(), victim, "Victim", "pwd");
    let id_victim = service_victim
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    // Manually add proof and save via another operation
    let proof = create_mock_proof_of_double_spend("offender-xyz", &id_victim, None);
    let proof_id = proof.proof_id.clone();
    use human_money_core::models::conflict::{ConflictRole, ProofStoreEntry};
    {
        let (wallet, _identity) = service_reporter.get_unlocked_mut_for_test();
        wallet.proof_store.proofs.insert(
            proof.proof_id.clone(),
            ProofStoreEntry {
                proof: proof.clone(),
                local_override: false,
                local_note: None,
                conflict_role: ConflictRole::Witness,
            },
        );
    }
    // Flush the manually mutated in-memory wallet (`proof_store`) via a FullWallet seal update.
    service_reporter
        .update_seal_after_state_change(Some(correct_password))
        .unwrap();

    let conflicts_before = service_reporter.list_conflicts().unwrap();
    assert_eq!(
        conflicts_before[0].endorsement_count, 0,
        "Conflict should initially have no endorsements"
    );
    assert!(!conflicts_before[0].local_override);

    // Have victim create a valid settlement
    let (wallet_victim, _) = service_victim.get_unlocked_mut_for_test();
    let proof_for_victim = create_mock_proof_of_double_spend("offender-xyz", &id_victim, None);
    wallet_victim.proof_store.proofs.insert(
        proof_for_victim.proof_id.clone(),
        ProofStoreEntry {
            proof: proof_for_victim,
            local_override: false,
            local_note: None,
            conflict_role: ConflictRole::Witness,
        },
    );
    let endorsement = service_victim
        .create_resolution_endorsement(&proof_id, Some("We settled this.".to_string()), Some("pwd"))
        .unwrap();

    // 2. ACT: Attempt to import settlement with wrong password.
    let import_err = service_reporter
        .import_resolution_endorsement(endorsement, Some("WRONG_PASSWORD"))
        .expect_err("Endorsement import with wrong password must fail");

    // 3. ASSERT: Operation fails, conflict remains untouched.
    assert!(
        matches!(
            import_err,
            Error::Storage(StorageError::AuthenticationFailed)
        ),
        "Expected StorageError::AuthenticationFailed on wrong password, got: {import_err:?}"
    );

    // H9: Pre-mutation auth failure preserves live unlocked wallet and leaves both RAM & disk untouched.
    let live_conflicts = service_reporter.list_conflicts().unwrap();
    assert_eq!(live_conflicts.len(), 1);
    assert_eq!(live_conflicts[0].endorsement_count, 0);
    assert!(!live_conflicts[0].local_override);
    relogin_clean(&mut service_reporter, correct_password);
    let conflicts_after = service_reporter.list_conflicts().unwrap();
    assert_eq!(conflicts_after.len(), 1);
    assert_eq!(
        conflicts_after[0].endorsement_count, 0,
        "Conflict should have no endorsements after failed import"
    );

    let proof_details = service_reporter
        .get_proof_of_double_spend(&proof_id)
        .unwrap();
    assert!(
        proof_details.resolutions.is_none()
            || proof_details.resolutions.as_ref().unwrap().is_empty(),
        "Proof should have no endorsements after failed import"
    );
}

fn build_signed_conflict_bundles_for_david(
    service_alice: &mut AppService,
    freetaler_toml: &str,
    id_david: &str,
) -> (Vec<u8>, Vec<u8>) {
    let id_alice = service_alice
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let identity_alice = &ACTORS.alice.identity;
    let voucher_v1 = service_alice
        .create_new_voucher(
            freetaler_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(id_alice.to_owned()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100".to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
            Some("pwd"),
        )
        .unwrap();
    let alice_holder_key = test_utils::derive_holder_key(&voucher_v1, &identity_alice.signing_key);

    let make_conflict_bundle = || {
        let (voucher_spent, _) = human_money_core::models::voucher::Transaction::create(
            &voucher_v1,
            &REGULAR_TEST_STANDARD.0,
            &id_alice,
            &identity_alice.signing_key,
            &alice_holder_key,
            id_david,
            "100.00",
            None,
        )
        .unwrap();
        test_utils::create_test_bundle(identity_alice, vec![voucher_spent], id_david, None).unwrap()
    };
    (make_conflict_bundle(), make_conflict_bundle())
}

/// Test 7.5: Ensures that `receive_bundle` completely resets state on a conflict
/// followed by a storage failure.
#[test]
fn test_receive_bundle_is_transactional_on_conflict_and_save_failure() {
    // 1. ARRANGE: David receives a voucher (Path A). A second,
    // conflicting voucher (Path B) is prepared.
    let dir_alice = tempdir().unwrap();
    let dir_david = tempdir().unwrap();
    let alice = &ACTORS.alice;
    let correct_password = "correct_password";
    let david = &ACTORS.david;
    let (mut service_alice, _) =
        test_utils::setup_service_with_profile(dir_alice.path(), alice, "Alice", "pwd");
    let (mut service_david, _) =
        test_utils::setup_service_with_profile(dir_david.path(), david, "David", correct_password);
    let id_david = service_david
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let mut standards_map = HashMap::new();
    standards_map.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        freetaler_toml.clone(),
    );

    let (bundle_a, bundle_b) =
        build_signed_conflict_bundles_for_david(&mut service_alice, &freetaler_toml, &id_david);

    // David receives Path A successfully with authentic V4 signatures
    service_david
        .receive_bundle(
            &bundle_a,
            &standards_map,
            None,
            Some(correct_password),
            false,
        )
        .unwrap();
    assert_eq!(
        service_david
            .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
            .unwrap()
            .len(),
        1
    );
    assert!(service_david.list_conflicts().unwrap().is_empty());

    // 2. ACT: David attempts to receive the conflicting bundle B with wrong password.
    let err = service_david
        .receive_bundle(
            &bundle_b,
            &standards_map,
            None,
            Some("WRONG_PASSWORD"),
            false,
        )
        .expect_err("Receive must fail on wrong password save error");

    // 3. ASSERT: Operation fails, state is completely rolled back.
    assert!(
        matches!(err, Error::Storage(StorageError::AuthenticationFailed)),
        "Expected StorageError::AuthenticationFailed on conflict + wrong password, got: {err:?}"
    );

    // H9: Pre-mutation auth failure preserves live unlocked wallet and leaves both RAM & disk untouched.
    let live_summaries = service_david
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap();
    assert_eq!(live_summaries.len(), 1);
    assert_eq!(live_summaries[0].status, VoucherStatus::Active);
    assert!(service_david.list_conflicts().unwrap().is_empty());
    relogin_clean(&mut service_david, correct_password);
    let summaries_after = service_david
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap();
    assert_eq!(
        summaries_after.len(),
        1,
        "Should only contain the original voucher from path A"
    );
    assert_eq!(
        summaries_after[0].status,
        VoucherStatus::Active,
        "Original voucher should remain active"
    );

    let conflicts_after = service_david.list_conflicts().unwrap();
    assert!(
        conflicts_after.is_empty(),
        "No conflict proof should be left in memory after failed operation"
    );
}

/// Test 7.6: Verifies that the `balances_are_summable` flag in the standard correctly
/// affects aggregation in `TransferSummary`.
#[test]
fn test_balances_are_summable_behavior() {
    let dir_recipient = tempdir().unwrap();
    let dir_sender = tempdir().unwrap();

    let test_user = &ACTORS.test_user;
    let sender_user = &ACTORS.sender;

    let (mut service, _) =
        test_utils::setup_service_with_profile(dir_recipient.path(), test_user, "Recipient", "pwd");
    let (mut service_sender, _) =
        test_utils::setup_service_with_profile(dir_sender.path(), sender_user, "Sender", "pwd");

    let user_id = service
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let sender_id = service_sender
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    // 1. Create summable standard (balances_are_summable = true)
    let (summable_standard, _) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.identity.uuid = "SUMMABLE-V1".to_string();
        s.immutable.identity.name = "Summable Standard".to_string();
        s.immutable.blueprint.abbreviation = Some("EUR".to_string());
        s.immutable.blueprint.unit = "EUR".to_string();
        s.immutable.features.balances_are_summable = true;
        s.immutable.features.test_only = false;
    });
    let summable_toml = toml::to_string(&summable_standard).unwrap();

    // 2. Create non-summable standard (balances_are_summable = false)
    let (non_summable_standard, _) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.identity.uuid = "NON-SUMMABLE-V1".to_string();
        s.immutable.identity.name = "Non-Summable Standard".to_string();
        s.immutable.blueprint.abbreviation = Some("ITEM".to_string());
        s.immutable.blueprint.unit = "ITEM".to_string();
        s.immutable.features.balances_are_summable = false;
        s.immutable.features.test_only = false;
    });
    let non_summable_toml = toml::to_string(&non_summable_standard).unwrap();

    let mut standards_map = HashMap::new();
    standards_map.insert("SUMMABLE-V1".to_string(), summable_toml.clone());
    standards_map.insert("NON-SUMMABLE-V1".to_string(), non_summable_toml.clone());

    // 3. Create vouchers for both standards in SENDER wallet
    // Summable: 2x 10.0
    for _ in 0..2 {
        service_sender
            .create_new_voucher(
                &summable_toml,
                NewVoucherData {
                    creator_profile: PublicProfile {
                        id: Some(sender_id.clone()),
                        ..Default::default()
                    },
                    nominal_value: ValueDefinition {
                        amount: "10.0".to_string(),
                        unit: "EUR".to_string(),
                        abbreviation: None,
                        description: None,
                    },
                    ..Default::default()
                },
                Some("pwd"),
            )
            .unwrap();
    }

    // Non-Summable: 2x 1.0
    for _ in 0..2 {
        service_sender
            .create_new_voucher(
                &non_summable_toml,
                NewVoucherData {
                    creator_profile: PublicProfile {
                        id: Some(sender_id.clone()),
                        ..Default::default()
                    },
                    nominal_value: ValueDefinition {
                        amount: "1.0".to_string(),
                        unit: "ITEM".to_string(),
                        abbreviation: None,
                        description: None,
                    },
                    ..Default::default()
                },
                Some("pwd"),
            )
            .unwrap();
    }

    // 4. Sender transfers all vouchers to Recipient
    let source_vouchers = service_sender
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap();
    let sources = source_vouchers
        .into_iter()
        .map(|s| human_money_core::wallet::SourceTransfer {
            local_instance_id: s.local_instance_id,
            amount_to_send: s.current_amount,
        })
        .collect::<Vec<_>>();

    let request = human_money_core::wallet::MultiTransferRequest {
        recipient_id: user_id.clone(),
        sources,
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };

    let bundle_res = service_sender
        .create_transfer_bundle(request, &standards_map, None, Some("pwd"))
        .unwrap();

    // 5. Process bundle in Recipient wallet
    let result = service
        .receive_bundle(
            &bundle_res.bundle_bytes,
            &standards_map,
            None,
            Some("pwd"),
            false,
        )
        .unwrap();

    // 6. ASSERT TransferSummary
    // Summable (EUR): 10.0 + 10.0 = 20.0 (in summable_amounts)
    // Note: current_amount in summaries is formatted with 4 decimal places, hence "20.00"
    assert_eq!(
        result.transfer_summary.summable_amounts.get("EUR").unwrap(),
        "20.00"
    );
    assert!(!result.transfer_summary.countable_items.contains_key("EUR"));

    // Non-Summable (ITEM): 2 items (in countable_items)
    assert_eq!(
        *result.transfer_summary.countable_items.get("ITEM").unwrap(),
        2
    );
    assert!(
        !result
            .transfer_summary
            .summable_amounts
            .contains_key("ITEM")
    );
}

#[test]
fn test_process_and_attach_signature_selects_exact_standard_and_rolls_back_mismatch() {
    use human_money_core::test_utils::MINUTO_STANDARD;

    let creator = &ACTORS.alice;
    let dir_creator = tempdir().unwrap();
    let (mut service_creator, _) =
        test_utils::setup_service_with_profile(dir_creator.path(), creator, "Creator", "pwd");
    let creator_id = service_creator
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let dir_g1 = tempdir().unwrap();
    let (mut service_g1, _) =
        test_utils::setup_service_with_profile(dir_g1.path(), &ACTORS.guarantor1, "G1", "pwd");

    let minuto_toml = generate_signed_standard_toml("voucher_standards/minuto_v1/standard.toml");
    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let minuto_uuid = MINUTO_STANDARD.0.immutable.identity.uuid.clone();
    let freetaler_uuid = REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone();

    service_creator
        .create_new_voucher(
            &minuto_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(creator_id.clone()),
                    first_name: Some("Alice".to_string()),
                    last_name: Some("Creator".to_string()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "60".to_string(),
                    unit: MINUTO_STANDARD.0.immutable.blueprint.unit.clone(),
                    ..Default::default()
                },
                validity_duration: Some("P5Y".to_string()),
                ..Default::default()
            },
            Some("pwd"),
        )
        .unwrap();

    let (local_id, voucher) = service_creator
        .with_wallet(|w| {
            let (lid, inst) = w.voucher_store.vouchers.iter().next().unwrap();
            (lid.clone(), inst.voucher.clone())
        })
        .unwrap();
    assert!(matches!(
        service_creator
            .with_wallet(|w| w.voucher_store.vouchers[&local_id].status.clone())
            .unwrap(),
        VoucherStatus::Incomplete { .. }
    ));

    let g1_details = service_g1
        .with_wallet(|w| w.profile.to_public_profile_with_id(false))
        .unwrap();
    let sig_bytes = service_g1
        .create_detached_signature_response_bundle(
            &voucher,
            "guarantor",
            None,
            Some(g1_details),
            ContainerConfig::TargetDid(creator_id, PrivacyMode::TrialDecryption),
            Some("pwd"),
        )
        .unwrap();

    // 1. Mismatched / missing standard in map must rollback cleanly without attaching signature
    let wrong_map = HashMap::from([(freetaler_uuid.clone(), freetaler_toml.clone())]);
    let missing_err = service_creator
        .process_and_attach_signature(&sig_bytes, &wrong_map, None, Some("pwd"))
        .expect_err("missing standard UUID must fail with rollback");
    assert!(
        matches!(
            missing_err,
            Error::Wallet(WalletError::StandardNotFound { ref uuid }) if uuid == &minuto_uuid
        ),
        "Expected WalletError::StandardNotFound for Minuto UUID, got: {missing_err:?}"
    );

    let swapped_map = HashMap::from([(minuto_uuid.clone(), freetaler_toml.clone())]);
    let mismatch_err = service_creator
        .process_and_attach_signature(&sig_bytes, &swapped_map, None, Some("pwd"))
        .expect_err("mismatched standard UUID must fail with rollback");
    assert!(
        matches!(
            mismatch_err,
            Error::Validation(ValidationError::StandardUuidMismatch { .. })
        ),
        "Expected ValidationError::StandardUuidMismatch for swapped standard, got: {mismatch_err:?}"
    );
    let sig_count_after_rollback = service_creator
        .with_wallet(|w| w.voucher_store.vouchers[&local_id].voucher.signatures.len())
        .unwrap();
    assert_eq!(
        sig_count_after_rollback, 1,
        "rollback must not leave detached signature attached"
    );

    // 2. Full map containing both standards (even with Freetaler present) selects Minuto cleanly
    let full_map = HashMap::from([(freetaler_uuid, freetaler_toml), (minuto_uuid, minuto_toml)]);
    let attached_id = service_creator
        .process_and_attach_signature(&sig_bytes, &full_map, None, Some("pwd"))
        .expect("retry with full standards map must succeed without already-attached error");
    assert_eq!(attached_id, local_id);
    let sig_count_after_ok = service_creator
        .with_wallet(|w| w.voucher_store.vouchers[&local_id].voucher.signatures.len())
        .unwrap();
    assert_eq!(sig_count_after_ok, 2);
}
