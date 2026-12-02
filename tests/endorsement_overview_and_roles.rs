use human_money_core::app_service::AppService;
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::secure_container::{ContainerConfig, PrivacyMode};
use human_money_core::models::signature::{
    DetachedSignature, KnownSignatureRole, MAX_SIGNATURE_STATEMENT_BYTES,
    MAX_SIGNATURE_STATEMENT_CHARS, RoleCategory, SignatureRoleMetadata,
    validate_and_normalize_signature_statement,
};
use human_money_core::models::voucher::{
    NewVoucherData, ValueDefinition, Voucher, VoucherSignature,
};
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
    let uid = service
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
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
    let creator_uid = creator
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let signer_details = signer
        .with_wallet(|w| w.profile.to_public_profile_with_id(false))
        .unwrap();
    let resp = signer
        .create_detached_signature_response_bundle(
            voucher,
            role,
            statement,
            Some(signer_details),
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
    for bad in [
        "line1\nline2",
        "tab\there",
        "bidi\u{202E}evil",
        "rli\u{2067}x",
    ] {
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
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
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

    let bob_details = bob
        .with_wallet(|w| w.profile.to_public_profile_with_id(false))
        .unwrap();
    bob.create_detached_signature_response_bundle(
        &v,
        "guarantor",
        Some("  Ref-B-42 "),
        Some(bob_details),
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
fn endorsement_overview_reciprocity_and_draft_classification() {
    let dir = tempdir().unwrap();
    let pw = "pw-overview-reciprocity";
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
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

    let now = human_money_core::services::utils::get_current_timestamp();
    let overview = alice
        .with_wallet(|w| w.get_endorsement_overview(&now))
        .unwrap()
        .unwrap();

    assert_eq!(overview.own_incomplete_drafts_count, 1);
    assert_eq!(overview.groups.len(), 1);

    let real_group = &overview.groups[0];
    assert_eq!(real_group.role, "guarantor");
    assert!(real_group.carries_liability);
    assert_eq!(real_group.given_active_total, "60");
    assert_eq!(real_group.given_active_count, 1);
    assert_eq!(real_group.received_active_total, "100");
    assert_eq!(real_group.received_active_count, 1);
    assert_eq!(real_group.draft_count, 1);

    let bob_cp = &real_group.counterparties[0];
    assert_eq!(bob_cp.given_active_amount, "60");
    assert_eq!(bob_cp.received_active_amount, "100");
    assert_eq!(bob_cp.net_active_balance, "40");
    assert_eq!(bob_cp.draft_count, 1);
    assert!(
        bob_cp
            .entries
            .iter()
            .any(|e| e.status == EndorsementStatus::Draft)
    );
}

#[test]
fn endorsement_overview_separates_roles_and_test_vouchers() {
    let dir = tempdir().unwrap();
    let pw = "pw-role-test-isolation";
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut charlie, _) =
        setup_service_with_profile(&dir.path().join("c"), &ACTORS.charlie, "Charlie", pw);
    let (notary_std, _) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.issuance.allowed_signature_roles =
            vec!["guarantor".to_string(), "notary".to_string()];
    });
    let notary_std_toml = toml::to_string(&notary_std).unwrap();
    let std_map = HashMap::from([(notary_std.immutable.identity.uuid.clone(), notary_std_toml.clone())]);

    // Charlie creates a TEST guarantor voucher for Alice
    let v_c_test = make_voucher_for_actor(
        &mut charlie,
        &notary_std_toml,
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

    // Charlie creates a real notary voucher for Alice (non-liability role)
    let v_c_notary = make_voucher_for_actor(
        &mut charlie,
        &notary_std_toml,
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
    let overview = alice
        .with_wallet(|w| w.get_endorsement_overview(&now))
        .unwrap()
        .unwrap();

    assert_eq!(
        overview.groups.len(),
        2,
        "real notary and test guarantor must stay in distinct groups"
    );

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
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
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

    let send_and_recv =
        |sender: &mut AppService, receiver: &mut AppService, lid: String, amount: &str| -> String {
            let rec_uid = receiver
                .with_wallet(|w| w.get_user_id().to_string())
                .unwrap();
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
        w_h.voucher_store.vouchers.get_mut(lid).unwrap().status = VoucherStatus::Archived;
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
    let after_partial = alice
        .with_wallet(|w| w.get_endorsement_overview(&now))
        .unwrap()
        .unwrap();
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

    let after_full = alice
        .with_wallet(|w| w.get_endorsement_overview(&now))
        .unwrap()
        .unwrap();
    let frg = &after_full.groups[0];
    assert_eq!(frg.received_active_total, "0");
    assert_eq!(frg.received_active_count, 0);
    assert_eq!(
        frg.all_entries[0].status,
        EndorsementStatus::ExpiredOrSettled
    );
    assert!(frg.all_entries[0].is_fully_redeemed);
}

#[test]
fn endorsement_overview_merges_sai_counterparties_and_classifies_expiry() {
    let dir = tempdir().unwrap();
    let pw = "pw-sai-expiry";
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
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
    .complete_and_sign(
        &bob_prefixed_id,
        None,
        &v2.voucher_id,
        &v2.transactions[0].t_id,
    )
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
    let overview = alice
        .with_wallet(|w| w.get_endorsement_overview(&now))
        .unwrap()
        .unwrap();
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

#[test]
fn signing_request_bundle_rejects_bidi_and_oversized_statement_on_ingress() {
    use human_money_core::models::signature::SigningRequestBundle;

    let dir = tempdir().unwrap();
    let pw = "pw-ask-ingress";
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let mut base_voucher = make_voucher_for_actor(
        &mut alice,
        &REGULAR_TEST_STANDARD_TOML,
        "100.00",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );

    // Positive baseline: valid attached statement succeeds
    let mut ok_voucher = base_voucher.clone();
    ok_voucher.signatures[0].statement = Some("Checked identity document".to_string());
    let mut ok_bundle = SigningRequestBundle {
        voucher: ok_voucher,
        anchor_manifest: None,
        anchor_delegations_json: None,
    };
    assert!(ok_bundle.validate_and_normalize().is_ok());

    // Malicious BiDi override in pre-attached voucher signature must fail closed on .ask ingress
    base_voucher.signatures[0].statement = Some("safe\u{202E}evil".to_string());
    let mut bidi_bundle = SigningRequestBundle {
        voucher: base_voucher.clone(),
        anchor_manifest: None,
        anchor_delegations_json: None,
    };
    let bidi_err = bidi_bundle
        .validate_and_normalize()
        .expect_err("SigningRequestBundle with BiDi statement must fail validation");
    assert!(
        matches!(
            bidi_err,
            VoucherCoreError::Validation(ValidationError::InvalidSignatureStatement(_))
        ),
        "unexpected BiDi error: {:?}",
        bidi_err
    );

    // Oversized statement (> MAX_SIGNATURE_STATEMENT_CHARS) must fail closed on .ask ingress
    base_voucher.signatures[0].statement = Some("x".repeat(MAX_SIGNATURE_STATEMENT_CHARS + 1));
    let mut len_bundle = SigningRequestBundle {
        voucher: base_voucher,
        anchor_manifest: None,
        anchor_delegations_json: None,
    };
    let len_err = len_bundle
        .validate_and_normalize()
        .expect_err("SigningRequestBundle with oversized statement must fail validation");
    assert!(
        matches!(
            len_err,
            VoucherCoreError::Validation(ValidationError::InvalidSignatureStatement(_))
        ),
        "unexpected oversized error: {:?}",
        len_err
    );
}

#[test]
fn detached_signature_validate_rejects_untrimmed_bidi_and_tampered_statement() {
    let dir = tempdir().unwrap();
    let pw = "pw-detached-validate";
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let v = make_voucher_for_actor(
        &mut alice,
        &REGULAR_TEST_STANDARD_TOML,
        "50.00",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    let bob_id = &bob.get_unlocked_for_test().1;
    let init_tid = v.transactions[0].t_id.clone();

    let valid = DetachedSignature::Signature(VoucherSignature {
        role: "witness".to_string(),
        statement: Some("Confirmed in person".to_string()),
        ..Default::default()
    })
    .complete_and_sign(bob_id, None, &v.voucher_id, &init_tid)
    .unwrap();
    assert!(valid.validate(&init_tid).is_ok());

    let mut bidi_tampered = valid.clone();
    let DetachedSignature::Signature(ref mut sig) = bidi_tampered;
    sig.statement = Some("ok\u{202E}bad".to_string());
    let bidi_err = bidi_tampered
        .validate(&init_tid)
        .expect_err("BiDi statement on detached signature must be rejected");
    assert!(matches!(
        bidi_err,
        VoucherCoreError::Validation(ValidationError::InvalidSignatureStatement(_))
    ));

    let mut whitespace_tampered = valid;
    let DetachedSignature::Signature(ref mut sig) = whitespace_tampered;
    sig.statement = Some("  Confirmed in person  ".to_string());
    let ws_err = whitespace_tampered
        .validate(&init_tid)
        .expect_err("Untrimmed statement on detached signature must be rejected");
    assert!(matches!(
        ws_err,
        VoucherCoreError::Validation(ValidationError::InvalidSignatureStatement(_))
    ));
}

#[test]
fn endorsement_overview_ignores_quarantined_redeem_and_deduplicates_multi_guarantor_group_total() {
    use human_money_core::models::voucher::Transaction;

    let dir = tempdir().unwrap();
    let pw = "pw-quarantine-dedup";
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let (mut carol, _) =
        setup_service_with_profile(&dir.path().join("c"), &ACTORS.guarantor1, "Carol", pw);
    let std_map = HashMap::from([(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD_TOML.clone(),
    )]);

    // One 100.00 own voucher with two guarantors plus a mixed-case Endorsed voucher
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
    attach_detached_sig(&mut alice, &mut carol, &v, "guarantor", None, &std_map, pw);

    // Also add an Endorsed instance using mixed-case "Guarantor" under the same standard:
    // it must normalize and merge into the same "guarantor" group (`given_active_total = 40`).
    let v_foreign = make_voucher_for_actor(
        &mut bob,
        &REGULAR_TEST_STANDARD_TOML,
        "40.00",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    {
        let (w_a, _) = alice.get_unlocked_mut_for_test();
        w_a.add_voucher_instance(
            "endorsed-mixed-case-role".to_string(),
            v_foreign,
            VoucherStatus::Endorsed {
                role: "  Guarantor ".to_string(),
            },
        );
    }

    // Inject a Quarantined duplicate instance of the same voucher_id carrying a bogus full `redeem`
    {
        let (w_a, _) = alice.get_unlocked_mut_for_test();
        let active_own = w_a
            .voucher_store
            .vouchers
            .values()
            .find(|inst| inst.voucher.voucher_id == v.voucher_id)
            .unwrap()
            .clone();
        let mut quarantined = active_own;
        quarantined.local_instance_id = "quarantined-losing-branch".to_string();
        quarantined.status = VoucherStatus::Quarantined {
            reason: "L2 double-spend losing branch".to_string(),
        };
        quarantined.voucher.transactions.push(Transaction {
            t_id: "tx-quarantined-redeem".to_string(),
            t_type: "redeem".to_string(),
            amount: "100.00".to_string(),
            ..Default::default()
        });
        w_a.voucher_store
            .vouchers
            .insert(quarantined.local_instance_id.clone(), quarantined);
    }

    let now = human_money_core::services::utils::get_current_timestamp();
    let overview = alice
        .with_wallet(|w| w.get_endorsement_overview(&now))
        .unwrap()
        .unwrap();
    assert_eq!(
        overview.groups.len(),
        1,
        "mixed-case 'Guarantor' and 'guarantor' must merge into one group"
    );
    let g = &overview.groups[0];
    assert_eq!(g.role, "guarantor");
    assert_eq!(
        g.received_active_total, "100",
        "group total must deduplicate a multi-guarantor single voucher"
    );
    assert_eq!(g.received_active_count, 1);
    assert_eq!(g.given_active_total, "40");
    assert_eq!(g.given_active_count, 1);
    assert_eq!(g.counterparties.len(), 2);
    for cp in &g.counterparties {
        assert_eq!(cp.received_active_amount, "100");
        assert_eq!(cp.received_active_count, 1);
    }
    assert!(
        g.all_entries
            .iter()
            .all(|e| e.status == EndorsementStatus::Active && !e.is_fully_redeemed),
        "quarantined redeem branch must not mark active liability as settled"
    );
}

#[test]
fn endorsement_overview_all_totals_deduplicate_multi_guarantor_drafts() {
    let dir = tempdir().unwrap();
    let pw = "pw-all-dedup";
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let (mut carol, _) =
        setup_service_with_profile(&dir.path().join("c"), &ACTORS.guarantor1, "Carol", pw);
    let std_map = HashMap::from([(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD_TOML.clone(),
    )]);

    // 1. Active received voucher (from Bob): 25.123456789 (9 decimals)
    let v_active_rx = make_voucher_for_actor(
        &mut alice,
        &REGULAR_TEST_STANDARD_TOML,
        "25.12",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    attach_detached_sig(
        &mut alice,
        &mut bob,
        &v_active_rx,
        "guarantor",
        None,
        &std_map,
        pw,
    );
    {
        let (w_a, _) = alice.get_unlocked_mut_for_test();
        let inst = w_a
            .voucher_store
            .vouchers
            .values_mut()
            .find(|i| i.voucher.voucher_id == v_active_rx.voucher_id)
            .unwrap();
        inst.voucher.nominal_value.amount = "25.123456789".to_string();
        inst.status = VoucherStatus::Active;
    }

    // 2. Draft (Incomplete) received voucher signed by BOTH Bob and Carol: 100.000000001 (9 decimals)
    // Must count ONCE in group.received_all_total / received_all_count, and once per counterparty.
    let v_draft_rx = make_voucher_for_actor(
        &mut alice,
        &REGULAR_TEST_STANDARD_TOML,
        "100.00",
        "P2Y",
        false,
        BTreeMap::from([("guarantor".to_string(), 3)]),
        pw,
    );
    attach_detached_sig(
        &mut alice,
        &mut bob,
        &v_draft_rx,
        "guarantor",
        None,
        &std_map,
        pw,
    );
    attach_detached_sig(
        &mut alice,
        &mut carol,
        &v_draft_rx,
        "guarantor",
        None,
        &std_map,
        pw,
    );
    {
        let (w_a, _) = alice.get_unlocked_mut_for_test();
        let inst = w_a
            .voucher_store
            .vouchers
            .values_mut()
            .find(|i| i.voucher.voucher_id == v_draft_rx.voucher_id)
            .unwrap();
        inst.voucher.nominal_value.amount = "100.000000001".to_string();
        assert!(matches!(inst.status, VoucherStatus::Incomplete { .. }));
    }

    let now = human_money_core::services::utils::get_current_timestamp();
    let overview = alice
        .with_wallet(|w| w.get_endorsement_overview(&now))
        .unwrap()
        .unwrap();
    assert_eq!(overview.groups.len(), 1);
    let g = &overview.groups[0];

    assert_eq!(g.received_active_total, "25.123456789");
    assert_eq!(g.received_active_count, 1);
    assert_eq!(g.received_all_total, "125.12345679");
    assert_eq!(g.received_all_count, 2);

    let bob_uid = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let carol_uid = carol.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let bob_cp = g
        .counterparties
        .iter()
        .find(|c| c.counterparty_did == bob_uid)
        .expect("Bob counterparty missing");
    assert_eq!(bob_cp.received_all_amount, "125.12345679");
    assert_eq!(bob_cp.received_all_count, 2);
    assert_eq!(bob_cp.net_all_balance, "125.12345679");

    let carol_cp = g
        .counterparties
        .iter()
        .find(|c| c.counterparty_did == carol_uid)
        .expect("Carol counterparty missing");
    assert_eq!(carol_cp.received_active_amount, "0");
    assert_eq!(carol_cp.net_active_balance, "0");
    assert_eq!(carol_cp.received_all_amount, "100.000000001");
    assert_eq!(carol_cp.received_all_count, 1);
    assert_eq!(carol_cp.net_all_balance, "100.000000001");
}

#[test]
fn endorsement_overview_all_totals_track_expired_given_and_negative_net_balance() {
    let dir = tempdir().unwrap();
    let pw = "pw-all-negative";
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let std_map = HashMap::from([(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD_TOML.clone(),
    )]);

    // 1. Active received voucher (from Bob): 25.123456789
    let v_active_rx = make_voucher_for_actor(
        &mut alice,
        &REGULAR_TEST_STANDARD_TOML,
        "25.12",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    attach_detached_sig(
        &mut alice,
        &mut bob,
        &v_active_rx,
        "guarantor",
        None,
        &std_map,
        pw,
    );
    {
        let (w_a, _) = alice.get_unlocked_mut_for_test();
        let inst = w_a
            .voucher_store
            .vouchers
            .values_mut()
            .find(|i| i.voucher.voucher_id == v_active_rx.voucher_id)
            .unwrap();
        inst.voucher.nominal_value.amount = "25.123456789".to_string();
        inst.status = VoucherStatus::Active;
    }

    // 2. Given active (10.000000003) + given expired (140.500000002) from Bob
    let mut v_given_active = make_voucher_for_actor(
        &mut bob,
        &REGULAR_TEST_STANDARD_TOML,
        "10.00",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    v_given_active.nominal_value.amount = "10.000000003".to_string();

    let mut v_given_expired = make_voucher_for_actor(
        &mut bob,
        &REGULAR_TEST_STANDARD_TOML,
        "40.50",
        "P2Y",
        false,
        BTreeMap::new(),
        pw,
    );
    v_given_expired.nominal_value.amount = "140.500000002".to_string();
    v_given_expired.valid_until = "2020-01-01T00:00:00Z".to_string();

    {
        let (w_a, _) = alice.get_unlocked_mut_for_test();
        w_a.add_voucher_instance(
            "given-active-1".to_string(),
            v_given_active,
            VoucherStatus::Endorsed {
                role: "guarantor".to_string(),
            },
        );
        w_a.add_voucher_instance(
            "given-expired-1".to_string(),
            v_given_expired,
            VoucherStatus::Endorsed {
                role: "guarantor".to_string(),
            },
        );
    }

    let now = human_money_core::services::utils::get_current_timestamp();
    let overview = alice
        .with_wallet(|w| w.get_endorsement_overview(&now))
        .unwrap()
        .unwrap();
    assert_eq!(overview.groups.len(), 1);
    let g = &overview.groups[0];

    assert_eq!(g.given_active_total, "10.000000003");
    assert_eq!(g.given_active_count, 1);
    assert_eq!(g.given_all_total, "150.500000005");
    assert_eq!(g.given_all_count, 2);

    let bob_uid = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let bob_cp = g
        .counterparties
        .iter()
        .find(|c| c.counterparty_did == bob_uid)
        .expect("Bob counterparty missing");
    assert_eq!(bob_cp.given_active_amount, "10.000000003");
    assert_eq!(bob_cp.net_active_balance, "15.123456786");
    assert_eq!(bob_cp.given_all_amount, "150.500000005");
    assert_eq!(bob_cp.given_all_count, 2);
    assert_eq!(bob_cp.received_all_amount, "25.123456789");
    assert_eq!(bob_cp.received_all_count, 1);
    assert_eq!(bob_cp.net_all_balance, "-125.376543216");
}
