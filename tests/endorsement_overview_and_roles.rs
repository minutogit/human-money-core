use human_money_core::app_service::AppService;
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::secure_container::{ContainerConfig, PrivacyMode};
use human_money_core::models::signature::{
    DetachedSignature, KnownSignatureRole, MAX_SIGNATURE_STATEMENT_BYTES,
    MAX_SIGNATURE_STATEMENT_CHARS, RoleCategory, SignatureRoleMetadata,
    validate_and_normalize_signature_statement,
};
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition, Voucher, VoucherSignature};
use human_money_core::services::voucher_validation::verify_signatures;
use human_money_core::test_utils::{
    ACTORS, REGULAR_TEST_STANDARD, REGULAR_TEST_STANDARD_TOML, create_custom_standard,
    setup_service_with_profile,
};
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::types::{EndorsementDirection, EndorsementStatus};
use std::collections::{BTreeMap, HashMap};
use tempfile::tempdir;

fn make_voucher_for_actor(
    service: &mut AppService,
    standard_toml: &str,
    amount: &str,
    validity: &str,
    is_test: bool,
    required_signatures: BTreeMap<String, u32>,
    pw: &str,
) -> Voucher {
    let uid = service.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    service
        .create_new_voucher(
            standard_toml,
            NewVoucherData {
                validity_duration: Some(validity.to_string()),
                non_redeemable_test_voucher: is_test,
                nominal_value: ValueDefinition {
                    amount: amount.to_string(),
                    ..Default::default()
                },
                creator_profile: PublicProfile {
                    id: Some(uid),
                    first_name: Some("Creator".to_string()),
                    ..Default::default()
                },
                required_signatures,
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap()
}

fn attach_detached_sig(
    creator: &mut AppService,
    signer: &mut AppService,
    voucher: &Voucher,
    role: &str,
    statement: Option<&str>,
    standards_map: &HashMap<String, String>,
    pw: &str,
) {
    let creator_uid = creator.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let resp = signer
        .create_detached_signature_response_bundle(
            voucher,
            role,
            statement,
            true,
            ContainerConfig::TargetDid(creator_uid, PrivacyMode::TrialDecryption),
            Some(pw),
        )
        .unwrap();
    creator
        .process_and_attach_signature(&resp, standards_map, None, Some(pw))
        .unwrap();
}

#[test]
fn known_signature_roles_metadata_and_custom_fallback() {
    let all = KnownSignatureRole::all_additional();
    let role_names: Vec<&str> = all.iter().map(|r| r.as_str()).collect();
    assert_eq!(
        role_names,
        vec![
            "guarantor",
            "approver",
            "witness",
            "auditor",
            "trustee",
            "notary"
        ]
    );

    let guarantor = SignatureRoleMetadata::for_role("guarantor");
    assert_eq!(guarantor.category, RoleCategory::Liability);
    assert!(guarantor.carries_liability);
    assert!(guarantor.allows_claim);

    for non_liable in ["approver", "witness", "auditor", "trustee", "notary"] {
        let meta = SignatureRoleMetadata::for_role(non_liable);
        assert!(
            !meta.carries_liability && !meta.allows_claim,
            "role {non_liable} must not carry financial liability or claim permission"
        );
    }

    let custom = SignatureRoleMetadata::for_role("guild_master");
    assert_eq!(custom.role, "guild_master");
    assert_eq!(custom.category, RoleCategory::Custom);
    assert!(!custom.carries_liability);
    assert!(!custom.allows_claim);
}

#[test]
fn signature_statement_validation_bounds_bidi_and_tamper_binding() {
    // Positive baseline: trims whitespace, collapses empty/whitespace to None
    assert_eq!(
        validate_and_normalize_signature_statement(None).unwrap(),
        None
    );
    assert_eq!(
        validate_and_normalize_signature_statement(Some("   \t ")).unwrap(),
        None
    );
    assert_eq!(
        validate_and_normalize_signature_statement(Some("  Reg-2026-01  ")).unwrap(),
        Some("Reg-2026-01".to_string())
    );

    // Exact boundary: 200 ASCII chars passes; 201 chars fails
    let ok_200 = "a".repeat(MAX_SIGNATURE_STATEMENT_CHARS);
    assert_eq!(
        validate_and_normalize_signature_statement(Some(&ok_200))
            .unwrap()
            .unwrap()
            .chars()
            .count(),
        MAX_SIGNATURE_STATEMENT_CHARS
    );

    let too_many_chars = "a".repeat(MAX_SIGNATURE_STATEMENT_CHARS + 1);
    assert!(matches!(
        validate_and_normalize_signature_statement(Some(&too_many_chars)).unwrap_err(),
        VoucherCoreError::Validation(ValidationError::InvalidSignatureStatement(_))
    ));

    // UTF-8 byte boundary: 129 two-byte chars = 258 bytes > 256 bytes even though chars < 200
    let too_many_bytes = "ä".repeat((MAX_SIGNATURE_STATEMENT_BYTES / 2) + 1);
    assert!(matches!(
        validate_and_normalize_signature_statement(Some(&too_many_bytes)).unwrap_err(),
        VoucherCoreError::Validation(ValidationError::InvalidSignatureStatement(_))
    ));

    // Control and BiDi override characters must be rejected
    for bad in ["line1\nline2", "tab\there", "bidi\u{202E}evil", "rli\u{2067}x"] {
        assert!(
            matches!(
                validate_and_normalize_signature_statement(Some(bad)).unwrap_err(),
                VoucherCoreError::Validation(ValidationError::InvalidSignatureStatement(_))
            ),
            "statement {bad:?} must fail with InvalidSignatureStatement"
        );
    }

    // Attached-signature validation must fail closed on unnormalized whitespace or tampered statement
    let (mut std_def, std_hash) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.issuance.allowed_signature_roles = vec!["approver".to_string()];
        s.immutable.issuance.additional_signatures_range = vec![0, 5];
    });
    std_def.immutable.custom_rules.clear();
    let mut voucher = Voucher::create(
        &ACTORS.alice.identity,
        &std_def,
        &std_hash,
        NewVoucherData {
            validity_duration: Some("P2Y".to_string()),
            nominal_value: ValueDefinition {
                unit: std_def.immutable.blueprint.unit.clone(),
                amount: "50.00".to_string(),
                ..Default::default()
            },
            creator_profile: PublicProfile {
                id: Some(ACTORS.alice.user_id.clone()),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();

    let signed = DetachedSignature::Signature(VoucherSignature {
        role: "approver".to_string(),
        statement: Some("Kontingent #7".to_string()),
        ..Default::default()
    })
    .complete_and_sign(
        &ACTORS.bob.identity,
        None,
        &voucher.voucher_id,
        &voucher.transactions[0].t_id,
    )
    .unwrap();
    voucher.signatures.push(signed.into_inner());
    verify_signatures(&voucher, &std_def).expect("valid attached statement must verify");

    // Mutating statement invalidates signature_id binding
    let mut tampered_stmt = voucher.clone();
    tampered_stmt.signatures[1].statement = Some("Kontingent #8".to_string());
    assert!(matches!(
        verify_signatures(&tampered_stmt, &std_def).unwrap_err(),
        VoucherCoreError::Validation(ValidationError::InvalidSignatureId(_))
    ));

    // Unnormalized statement fails validation before signature check
    let mut unnormalized = voucher;
    unnormalized.signatures[1].statement = Some(" Kontingent #7 ".to_string());
    assert!(matches!(
        verify_signatures(&unnormalized, &std_def).unwrap_err(),
        VoucherCoreError::Validation(ValidationError::InvalidSignatureStatement(_))
    ));
}

#[test]
fn endorsed_archive_stores_own_signature_and_statement() {
    let dir = tempdir().unwrap();
    let pw = "pw-endorsed-sig";
    let (mut alice, _) = setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);

    let v = make_voucher_for_actor(
        &mut alice,
        &REGULAR_TEST_STANDARD_TOML,
        "40.00",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    let alice_uid = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    bob.create_detached_signature_response_bundle(
        &v,
        "guarantor",
        Some("  Ref-B-42 "),
        true,
        ContainerConfig::TargetDid(alice_uid, PrivacyMode::TrialDecryption),
        Some(pw),
    )
    .unwrap();

    let overview = bob.get_endorsement_overview().unwrap();
    assert_eq!(overview.groups.len(), 1);
    let entry = &overview.groups[0].all_entries[0];
    assert_eq!(entry.direction, EndorsementDirection::Given);
    assert_eq!(entry.statement.as_deref(), Some("Ref-B-42"));
    assert!(
        entry.signature_time.is_some(),
        "Endorsed copy must persist own signed VoucherSignature including signature_time"
    );
}

#[test]
fn endorsement_overview_reciprocity_role_separation_and_draft_classification() {
    let dir = tempdir().unwrap();
    let pw = "pw-overview-reciprocity";
    let (mut alice, _) = setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let (mut charlie, _) =
        setup_service_with_profile(&dir.path().join("c"), &ACTORS.charlie, "Charlie", pw);

    // Build two properly signed standards using ACTORS.issuer
    let std_map = HashMap::from([(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD_TOML.clone(),
    )]);

    // 1. Alice creates an active 100.00 voucher guaranteed by Bob (Received = 100)
    let v_a1 = make_voucher_for_actor(
        &mut alice,
        &REGULAR_TEST_STANDARD_TOML,
        "100.00",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    attach_detached_sig(
        &mut alice,
        &mut bob,
        &v_a1,
        "guarantor",
        Some("Bürge für Alice"),
        &std_map,
        pw,
    );

    // 2. Alice creates an Incomplete draft voucher guaranteed by Bob (2 guarantors required, only Bob signed)
    let v_a_draft = make_voucher_for_actor(
        &mut alice,
        &REGULAR_TEST_STANDARD_TOML,
        "250.00",
        "P2Y",
        false,
        BTreeMap::from([("guarantor".to_string(), 2)]),
        pw,
    );
    attach_detached_sig(
        &mut alice,
        &mut bob,
        &v_a_draft,
        "guarantor",
        None,
        &std_map,
        pw,
    );

    // 3. Bob creates a 60.00 voucher guaranteed by Alice (Given = 60 -> net for Bob = 100 - 60 = 40)
    let v_b1 = make_voucher_for_actor(
        &mut bob,
        &REGULAR_TEST_STANDARD_TOML,
        "60.00",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    attach_detached_sig(&mut bob, &mut alice, &v_b1, "guarantor", None, &std_map, pw);

    // 4. Charlie creates a TEST voucher guaranteed by Alice -> MUST stay in separate is_test_voucher=true group
    let v_c_test = make_voucher_for_actor(
        &mut charlie,
        &REGULAR_TEST_STANDARD_TOML,
        "500.00",
        "P2Y",
        true,
        BTreeMap::new(),
        pw,
    );
    attach_detached_sig(
        &mut charlie,
        &mut alice,
        &v_c_test,
        "guarantor",
        None,
        &std_map,
        pw,
    );

    // 5. Charlie also creates a real voucher where Alice signs as "notary" (non-liability role)
    let v_c_notary = make_voucher_for_actor(
        &mut charlie,
        &REGULAR_TEST_STANDARD_TOML,
        "120.00",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    attach_detached_sig(
        &mut charlie,
        &mut alice,
        &v_c_notary,
        "notary",
        Some("UR-Nr. 99/2026"),
        &std_map,
        pw,
    );

    let now = human_money_core::services::utils::get_current_timestamp();
    let overview = alice.with_wallet(|w| w.get_endorsement_overview(&now)).unwrap().unwrap();

    assert_eq!(overview.own_incomplete_drafts_count, 1);
    assert_eq!(
        overview.groups.len(),
        3,
        "real guarantor, real notary, and test guarantor must stay in 3 distinct groups"
    );

    let real_group = overview
        .groups
        .iter()
        .find(|g| !g.is_test_voucher && g.role == "guarantor")
        .expect("real guarantor group present");
    assert_eq!(real_group.role, "guarantor");
    assert!(real_group.carries_liability);
    assert_eq!(real_group.given_active_total, "60");
    assert_eq!(real_group.given_active_count, 1);
    assert_eq!(real_group.received_active_total, "100");
    assert_eq!(real_group.received_active_count, 1);
    assert_eq!(real_group.draft_count, 1);

    assert_eq!(real_group.counterparties.len(), 1);
    let bob_cp = &real_group.counterparties[0];
    assert_eq!(bob_cp.given_active_amount, "60");
    assert_eq!(bob_cp.received_active_amount, "100");
    assert_eq!(bob_cp.net_active_balance, "40");
    assert_eq!(bob_cp.draft_count, 1);
    assert!(bob_cp.entries.iter().any(|e| e.status == EndorsementStatus::Draft));

    let notary_group = overview
        .groups
        .iter()
        .find(|g| !g.is_test_voucher && g.role == "notary")
        .expect("real notary group present");
    assert!(!notary_group.carries_liability);
    assert_eq!(notary_group.given_active_total, "120");
    assert_eq!(notary_group.given_active_count, 1);
    assert_eq!(
        notary_group.all_entries[0].statement.as_deref(),
        Some("UR-Nr. 99/2026")
    );

    let test_group = overview
        .groups
        .iter()
        .find(|g| g.is_test_voucher)
        .expect("test group present");
    assert_eq!(test_group.given_active_total, "500");
    assert_eq!(test_group.received_active_total, "0");
}

#[test]
fn endorsement_overview_deduplicates_splits_and_tracks_partial_vs_full_redeem() {
    let dir = tempdir().unwrap();
    let pw = "pw-split-redeem";
    let (mut alice, _) = setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let (mut charlie, _) =
        setup_service_with_profile(&dir.path().join("c"), &ACTORS.charlie, "Charlie", pw);

    let std_map = HashMap::from([(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD_TOML.clone(),
    )]);

    let v = make_voucher_for_actor(
        &mut alice,
        &REGULAR_TEST_STANDARD_TOML,
        "100.00",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    attach_detached_sig(&mut alice, &mut bob, &v, "guarantor", None, &std_map, pw);

    let send_and_recv = |sender: &mut AppService,
                         receiver: &mut AppService,
                         lid: String,
                         amount: &str|
     -> String {
        let rec_uid = receiver.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        let tx = sender
            .create_transfer_bundle(
                human_money_core::wallet::types::MultiTransferRequest {
                    recipient_id: rec_uid,
                    sources: vec![human_money_core::wallet::types::SourceTransfer {
                        local_instance_id: lid,
                        amount_to_send: amount.to_string(),
                    }],
                    ..Default::default()
                },
                &std_map,
                None,
                Some(pw),
            )
            .unwrap();
        receiver
            .receive_bundle(&tx.bundle_bytes, &std_map, None, Some(pw), false)
            .unwrap();
        receiver
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .values()
                    .find(|inst| inst.status == VoucherStatus::Active)
                    .unwrap()
                    .local_instance_id
                    .clone()
            })
            .unwrap()
    };

    // Split 40.00 to Charlie and partially redeem 40.00 back -> 60.00 remains in circulation
    let alice_lid1 = alice
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();
    let charlie_lid1 = send_and_recv(&mut alice, &mut charlie, alice_lid1, "40.00");
    let alice_uid = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let redeem_to_alice = |holder: &mut AppService, lid: &str, amt: &str| -> Voucher {
        let (w_h, id_h) = holder.get_unlocked_mut_for_test();
        let v_h = w_h.voucher_store.vouchers[lid].voucher.clone();
        let eph = w_h.rederive_secret_seed(&v_h, id_h).unwrap();
        let (redeemed_v, _) = v_h
            .create_redeem_transaction(
                &REGULAR_TEST_STANDARD.0,
                &id_h.user_id,
                &id_h.signing_key,
                &eph,
                &alice_uid,
                amt,
                Some(false),
            )
            .unwrap();
        redeemed_v
    };

    let redeemed_partial = redeem_to_alice(&mut charlie, &charlie_lid1, "40.00");
    {
        let (w_a, _) = alice.get_unlocked_mut_for_test();
        w_a.add_voucher_instance(
            "redeem-partial-1".to_string(),
            redeemed_partial,
            VoucherStatus::Archived,
        );
    }

    let now = human_money_core::services::utils::get_current_timestamp();
    let after_partial = alice.with_wallet(|w| w.get_endorsement_overview(&now)).unwrap().unwrap();
    assert_eq!(after_partial.groups[0].received_active_total, "100");
    assert_eq!(after_partial.groups[0].received_active_count, 1);
    assert!(!after_partial.groups[0].all_entries[0].is_fully_redeemed);

    // Full redeem of remaining 60.00 -> transitions to ExpiredOrSettled (is_fully_redeemed = true)
    let alice_change_lid = alice
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .values()
                .find(|inst| {
                    inst.voucher.voucher_id == v.voucher_id && inst.status == VoucherStatus::Active
                })
                .unwrap()
                .local_instance_id
                .clone()
        })
        .unwrap();
    let charlie_lid2 = send_and_recv(&mut alice, &mut charlie, alice_change_lid, "60.00");
    let redeemed_rest = redeem_to_alice(&mut charlie, &charlie_lid2, "60.00");
    {
        let (w_a, _) = alice.get_unlocked_mut_for_test();
        w_a.add_voucher_instance(
            "redeem-full-2".to_string(),
            redeemed_rest,
            VoucherStatus::Archived,
        );
    }

    let after_full = alice.with_wallet(|w| w.get_endorsement_overview(&now)).unwrap().unwrap();
    let frg = &after_full.groups[0];
    assert_eq!(frg.received_active_total, "0");
    assert_eq!(frg.received_active_count, 0);
    assert_eq!(frg.all_entries[0].status, EndorsementStatus::ExpiredOrSettled);
    assert!(frg.all_entries[0].is_fully_redeemed);
}

#[test]
fn endorsement_overview_merges_sai_counterparties_and_classifies_expiry() {
    let dir = tempdir().unwrap();
    let pw = "pw-sai-expiry";
    let (mut alice, _) = setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let std_map = HashMap::from([(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD_TOML.clone(),
    )]);

    let v1 = make_voucher_for_actor(
        &mut alice,
        &REGULAR_TEST_STANDARD_TOML,
        "100.00",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    attach_detached_sig(&mut alice, &mut bob, &v1, "guarantor", None, &std_map, pw);

    let v2 = make_voucher_for_actor(
        &mut alice,
        &REGULAR_TEST_STANDARD_TOML,
        "25.00",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    let mut bob_prefixed_id = bob.get_unlocked_mut_for_test().1.clone();
    bob_prefixed_id.user_id = human_money_core::crypto::create_user_id(
        &bob_prefixed_id.signing_key.verifying_key(),
        Some("alt"),
    )
    .unwrap();
    let sig_prefixed = DetachedSignature::Signature(VoucherSignature {
        role: "guarantor".to_string(),
        ..Default::default()
    })
    .complete_and_sign(&bob_prefixed_id, None, &v2.voucher_id, &v2.transactions[0].t_id)
    .unwrap();
    {
        let (w_a, _) = alice.get_unlocked_mut_for_test();
        let lid2 = w_a
            .voucher_store
            .vouchers
            .values()
            .find(|inst| inst.voucher.voucher_id == v2.voucher_id)
            .unwrap()
            .local_instance_id
            .clone();
        w_a.voucher_store
            .vouchers
            .get_mut(&lid2)
            .unwrap()
            .voucher
            .signatures
            .push(sig_prefixed.into_inner());
        w_a.voucher_store.vouchers.get_mut(&lid2).unwrap().status = VoucherStatus::Active;
    }

    let now = human_money_core::services::utils::get_current_timestamp();
    let overview = alice.with_wallet(|w| w.get_endorsement_overview(&now)).unwrap().unwrap();
    let g = &overview.groups[0];
    assert_eq!(g.received_active_total, "125");
    assert_eq!(g.received_active_count, 2);
    assert_eq!(
        g.counterparties.len(),
        1,
        "same 32-byte key with different SAI prefixes must merge into one counterparty"
    );

    let expired_overview = alice
        .with_wallet(|w| w.get_endorsement_overview("2099-01-01T00:00:00Z"))
        .unwrap()
        .unwrap();
    let eg = &expired_overview.groups[0];
    assert_eq!(eg.received_active_total, "0");
    assert_eq!(eg.received_active_count, 0);
    assert!(
        eg.all_entries
            .iter()
            .all(|e| e.status == EndorsementStatus::ExpiredOrSettled)
    );
}
