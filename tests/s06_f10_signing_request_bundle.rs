//! Security & Privacy Regression Suite for `S06-F10` (`SigningRequestBundle`).
//!
//! Verifies that `.ask` (`PayloadType::VoucherForSigning`) signing requests embed
//! `voucher`, optional `anchor_manifest`, and optional `anchor_delegations_json`
//! strictly INSIDE the AEAD-encrypted and creator-signed `SecureContainer`, with
//! fail-closed validation on both creation and opening and zero legacy fallback.

use ed25519_dalek::SigningKey;
use human_money_core::Error;
use human_money_core::app_service::AppService;
use human_money_core::error::ValidationError;
use human_money_core::humoco_proto::{
    AnchorAuthority, AnchorManifest, NominatedBy, ServerEntry, encode_quarter,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::secure_container::{
    ContainerConfig, PayloadType, PrivacyMode, SecureContainer,
};
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition};
use human_money_core::services::utils::to_canonical_json;
use human_money_core::test_utils::{ACTORS, setup_service_with_profile};
use human_money_core::{MAX_ANCHOR_DELEGATIONS_JSON_BYTES, SigningRequestBundle, Wallet};
use tempfile::TempDir;

fn freetaler_toml() -> String {
    human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone()
}

fn make_manifest(seed_base: u8, url_tag: &str) -> (AnchorManifest, [u8; 32], String) {
    let s1_sk = SigningKey::from_bytes(&[seed_base; 32]);
    let s2_sk = SigningKey::from_bytes(&[seed_base + 1; 32]);
    let creator_mig_sk = SigningKey::from_bytes(&[seed_base + 2; 32]);
    let guar_mig_sk = SigningKey::from_bytes(&[seed_base + 3; 32]);
    let creator_mig_pub = creator_mig_sk.verifying_key().to_bytes();
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            ServerEntry {
                write_url: format!("https://{}-a.example/sync.php", url_tag),
                read_url: format!("https://{}-a.example/d", url_tag),
                admin_pub: s1_sk.verifying_key().to_bytes(),
                lock_pub: s1_sk.verifying_key().to_bytes(),
                nominated_by: NominatedBy::Creator,
            },
            ServerEntry {
                write_url: format!("https://{}-b.example/sync.php", url_tag),
                read_url: format!("https://{}-b.example/d", url_tag),
                admin_pub: s2_sk.verifying_key().to_bytes(),
                lock_pub: s2_sk.verifying_key().to_bytes(),
                nominated_by: NominatedBy::Guarantor(0),
            },
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub,
            guarantor_mig_pubs: vec![guar_mig_sk.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: encode_quarter(2035, 4).unwrap(),
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    (manifest, anchor_id, hex::encode(creator_mig_pub))
}

fn create_test_voucher(
    service: &mut AppService,
    pw: &str,
    layer2_anchor: Option<[u8; 32]>,
) -> (human_money_core::Voucher, String) {
    let creator_id = service
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let voucher = service
        .create_new_voucher(
            &freetaler_toml(),
            NewVoucherData {
                validity_duration: Some("P1Y".to_string()),
                nominal_value: ValueDefinition {
                    amount: "50.00".to_string(),
                    unit: "FT".to_string(),
                    abbreviation: Some("FT".to_string()),
                    description: None,
                },
                non_redeemable_test_voucher: false,
                creator_profile: PublicProfile {
                    id: Some(creator_id.clone()),
                    ..Default::default()
                },
                collateral: None,
                layer2_anchor,
                required_signatures: std::collections::BTreeMap::new(),
            },
            Some(pw),
        )
        .unwrap();
    let local_id = Wallet::calculate_local_instance_id(&voucher, &creator_id).unwrap();
    (voucher, local_id)
}

#[test]
fn s06_f10_encrypted_ask_hides_manifest_and_delegations_and_roundtrips() {
    let dir = TempDir::new().unwrap();
    let pw = "pw-s06-f10-core";

    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let (manifest, anchor_id, creator_mig_pub_hex) = make_manifest(51, "secret-anchor-srv");
    alice
        .update_l2_anchor_manifest(manifest.clone(), Some(pw))
        .unwrap();

    let (voucher, local_id) = create_test_voucher(&mut alice, pw, Some(anchor_id));
    let delegations_json =
        r#"[{"lock_pub":"aa","write_url":"https://delegated-secret.example/sync.php"}]"#;
    let padded_delegations = format!("  {} \n ", delegations_json);

    let forbidden_plaintext = [
        "secret-anchor-srv-a.example",
        "secret-anchor-srv-b.example",
        "delegated-secret.example",
        "anchor_manifest_json",
        "anchor_manifest",
        "anchor_delegations_json",
        creator_mig_pub_hex.as_str(),
    ];

    // 1. TargetDid (TrialDecryption): zero plaintext leakage + exact round-trip
    let target_bytes = alice
        .create_signing_request_bundle(
            &local_id,
            ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
            Some(&padded_delegations),
            Some(pw),
        )
        .unwrap();
    let target_str = String::from_utf8_lossy(&target_bytes);
    for needle in forbidden_plaintext {
        assert!(
            !target_str.contains(needle),
            "TargetDid .ask container leaked '{}' in plaintext",
            needle
        );
    }
    let opened_target = bob
        .open_voucher_signing_request(&target_bytes, None)
        .unwrap();
    assert_eq!(opened_target.voucher.voucher_id, voucher.voucher_id);
    assert_eq!(opened_target.anchor_manifest.as_ref(), Some(&manifest));
    assert_eq!(
        opened_target.anchor_delegations_json.as_deref(),
        Some(delegations_json)
    );

    // 2. Password (Symmetric): zero plaintext leakage + exact round-trip
    let ask_pw = "ephemeral-ask-pass-123";
    let pw_bytes = alice
        .create_signing_request_bundle(
            &local_id,
            ContainerConfig::Password(ask_pw.to_string()),
            Some(delegations_json),
            Some(pw),
        )
        .unwrap();
    let pw_str = String::from_utf8_lossy(&pw_bytes);
    for needle in forbidden_plaintext {
        assert!(
            !pw_str.contains(needle),
            "Password .ask container leaked '{}' in plaintext",
            needle
        );
    }
    let opened_pw = bob
        .open_voucher_signing_request(&pw_bytes, Some(ask_pw))
        .unwrap();
    assert_eq!(opened_pw, opened_target);

    // 3. Cleartext (Public): exact round-trip
    let cleartext_bytes = alice
        .create_signing_request_bundle(
            &local_id,
            ContainerConfig::Cleartext,
            Some(delegations_json),
            Some(pw),
        )
        .unwrap();
    let opened_clear = bob
        .open_voucher_signing_request(&cleartext_bytes, None)
        .unwrap();
    assert_eq!(opened_clear, opened_target);

    // 4. Whitespace-only delegations normalize to None
    let ws_bytes = alice
        .create_signing_request_bundle(
            &local_id,
            ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
            Some("   \t\n  "),
            Some(pw),
        )
        .unwrap();
    let opened_ws = bob.open_voucher_signing_request(&ws_bytes, None).unwrap();
    assert_eq!(opened_ws.anchor_manifest.as_ref(), Some(&manifest));
    assert_eq!(opened_ws.anchor_delegations_json, None);

    // 5. Anchored voucher without local manifest in wallet embeds anchor_manifest: None
    let (_, missing_anchor_id, _) = make_manifest(71, "missing-local-manifest");
    let (_, missing_local_id) = create_test_voucher(&mut alice, pw, Some(missing_anchor_id));
    let missing_bytes = alice
        .create_signing_request_bundle(
            &missing_local_id,
            ContainerConfig::TargetDid(bob_did, PrivacyMode::TrialDecryption),
            Some(delegations_json),
            Some(pw),
        )
        .unwrap();
    let opened_missing = bob
        .open_voucher_signing_request(&missing_bytes, None)
        .unwrap();
    assert_eq!(opened_missing.anchor_manifest, None);
    assert_eq!(
        opened_missing.anchor_delegations_json.as_deref(),
        Some(delegations_json)
    );
}

#[test]
fn s06_f10_n0_voucher_rejects_anchor_metadata_on_create_and_open() {
    let dir = TempDir::new().unwrap();
    let pw = "pw-s06-f10-n0";

    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let (n0_voucher, n0_local_id) = create_test_voucher(&mut alice, pw, None);
    let (manifest, _, _) = make_manifest(81, "illegal-n0");

    // N=0 with None or whitespace delegations succeeds cleanly
    let ok_bytes = alice
        .create_signing_request_bundle(
            &n0_local_id,
            ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
            Some("   "),
            Some(pw),
        )
        .unwrap();
    let opened = bob.open_voucher_signing_request(&ok_bytes, None).unwrap();
    assert_eq!(opened.voucher.voucher_id, n0_voucher.voucher_id);
    assert_eq!(opened.anchor_manifest, None);
    assert_eq!(opened.anchor_delegations_json, None);

    // N=0 with non-empty delegations MUST fail closed on create
    let err_n0_del_create = alice.create_signing_request_bundle(
        &n0_local_id,
        ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
        Some("[{\"lock_pub\":\"aa\"}]"),
        Some(pw),
    );
    assert!(
        matches!(
            err_n0_del_create,
            Err(Error::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("unanchored (N=0)")
        ),
        "N=0 voucher must reject non-empty anchor_delegations_json on create, got: {err_n0_del_create:?}"
    );

    // Manually crafted signed SigningRequestBundle with anchor_manifest on N=0 MUST fail closed on open
    let alice_id = alice.with_wallet_and_identity(|_, id| id.clone()).unwrap();
    let bad_manifest_bundle = SigningRequestBundle {
        voucher: n0_voucher.clone(),
        anchor_manifest: Some(manifest),
        anchor_delegations_json: None,
    };
    let bad_manifest_container = SecureContainer::seal(
        &alice_id,
        &ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
        to_canonical_json(&bad_manifest_bundle).unwrap().as_bytes(),
        PayloadType::VoucherForSigning,
    )
    .unwrap();
    let err_n0_manifest_open = bob
        .open_voucher_signing_request(&serde_json::to_vec(&bad_manifest_container).unwrap(), None);
    assert!(
        matches!(
            err_n0_manifest_open,
            Err(Error::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("anchor_manifest for unanchored (N=0)")
        ),
        "N=0 voucher carrying anchor_manifest must fail closed on open, got: {err_n0_manifest_open:?}"
    );

    // Manually crafted signed SigningRequestBundle with anchor_delegations_json on N=0 MUST fail closed on open
    let bad_del_bundle = SigningRequestBundle {
        voucher: n0_voucher,
        anchor_manifest: None,
        anchor_delegations_json: Some("[{\"lock_pub\":\"bb\"}]".to_string()),
    };
    let bad_del_container = SecureContainer::seal(
        &alice_id,
        &ContainerConfig::TargetDid(bob_did, PrivacyMode::TrialDecryption),
        to_canonical_json(&bad_del_bundle).unwrap().as_bytes(),
        PayloadType::VoucherForSigning,
    )
    .unwrap();
    let err_n0_del_open =
        bob.open_voucher_signing_request(&serde_json::to_vec(&bad_del_container).unwrap(), None);
    assert!(
        matches!(
            err_n0_del_open,
            Err(Error::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("anchor_delegations_json for unanchored (N=0)")
        ),
        "N=0 voucher carrying anchor_delegations_json must fail closed on open, got: {err_n0_del_open:?}"
    );
}

#[test]
fn s06_f10_fail_closed_on_tampering_and_manifest_mismatch() {
    let dir = TempDir::new().unwrap();
    let pw = "pw-s06-f10-sec";

    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let (manifest_a, anchor_a, _) = make_manifest(91, "anchor-a");
    let (manifest_b, _anchor_b, _) = make_manifest(101, "anchor-b");
    alice
        .update_l2_anchor_manifest(manifest_a.clone(), Some(pw))
        .unwrap();
    let (voucher_a, local_id_a) = create_test_voucher(&mut alice, pw, Some(anchor_a));

    let valid_bytes = alice
        .create_signing_request_bundle(
            &local_id_a,
            ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
            Some("[{\"lock_pub\":\"cc\"}]"),
            Some(pw),
        )
        .unwrap();

    // 1. Tampered ciphertext fails integrity / AEAD verification
    let mut tampered_container: SecureContainer = serde_json::from_slice(&valid_bytes).unwrap();
    let mut ct_chars: Vec<char> = tampered_container.ciphertext.chars().collect();
    ct_chars[0] = if ct_chars[0] == 'A' { 'B' } else { 'A' };
    tampered_container.ciphertext = ct_chars.into_iter().collect();
    let err_tamper =
        bob.open_voucher_signing_request(&serde_json::to_vec(&tampered_container).unwrap(), None);
    assert!(
        matches!(
            err_tamper,
            Err(Error::Validation(
                ValidationError::InvalidContainerSignature
            )) | Err(Error::SymmetricEncryption(_))
        ),
        "Tampered ciphertext must fail AEAD/integrity verification, got: {err_tamper:?}"
    );

    // 2. Mismatched anchor_manifest for different anchor_id fails closed on open
    let alice_id = alice.with_wallet_and_identity(|_, id| id.clone()).unwrap();
    let mismatched_bundle = SigningRequestBundle {
        voucher: voucher_a.clone(),
        anchor_manifest: Some(manifest_b.clone()),
        anchor_delegations_json: None,
    };
    let mismatched_container = SecureContainer::seal(
        &alice_id,
        &ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
        to_canonical_json(&mismatched_bundle).unwrap().as_bytes(),
        PayloadType::VoucherForSigning,
    )
    .unwrap();
    let err_mismatch_open =
        bob.open_voucher_signing_request(&serde_json::to_vec(&mismatched_container).unwrap(), None);
    assert!(
        matches!(
            err_mismatch_open,
            Err(Error::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("verify_anchor_id")
        ),
        "Mismatched anchor_manifest for a different anchor_id must fail closed, got: {err_mismatch_open:?}"
    );

    // 2b. Corrupted local manifest in wallet under anchor_a fails closed on create
    {
        let (wallet, _) = alice.get_unlocked_mut_for_test();
        wallet
            .profile
            .l2_anchor_manifests
            .insert(hex::encode(anchor_a), manifest_b);
    }
    let err_mismatch_create = alice.create_signing_request_bundle(
        &local_id_a,
        ContainerConfig::TargetDid(bob_did, PrivacyMode::TrialDecryption),
        None,
        Some(pw),
    );
    assert!(
        matches!(
            err_mismatch_create,
            Err(Error::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("verify_anchor_id")
        ),
        "Corrupted local manifest failing verify_anchor_id must fail closed on create, got: {err_mismatch_create:?}"
    );
}

#[test]
fn s06_f10_fail_closed_on_oversize_legacy_and_outer_keys() {
    let dir = TempDir::new().unwrap();
    let pw = "pw-s06-f10-oversize";

    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let (manifest_a, anchor_a, _) = make_manifest(91, "anchor-a");
    alice
        .update_l2_anchor_manifest(manifest_a.clone(), Some(pw))
        .unwrap();
    let (voucher_a, local_id_a) = create_test_voucher(&mut alice, pw, Some(anchor_a));
    let valid_bytes = alice
        .create_signing_request_bundle(
            &local_id_a,
            ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
            Some("[{\"lock_pub\":\"cc\"}]"),
            Some(pw),
        )
        .unwrap();
    let alice_id = alice.with_wallet_and_identity(|_, id| id.clone()).unwrap();

    // 3. Oversized anchor_delegations_json (> 65_536 B) fails closed on create AND open
    let oversized = "x".repeat(MAX_ANCHOR_DELEGATIONS_JSON_BYTES + 1);
    let oversized_ws = " ".repeat(MAX_ANCHOR_DELEGATIONS_JSON_BYTES + 1);
    let err_oversized_create = alice.create_signing_request_bundle(
        &local_id_a,
        ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
        Some(&oversized),
        Some(pw),
    );
    assert!(
        matches!(
            err_oversized_create,
            Err(Error::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("exceeds maximum size")
        ),
        "Oversized anchor_delegations_json must fail closed on create, got: {err_oversized_create:?}"
    );
    let err_oversized_ws_create = alice.create_signing_request_bundle(
        &local_id_a,
        ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
        Some(&oversized_ws),
        Some(pw),
    );
    assert!(
        matches!(
            err_oversized_ws_create,
            Err(Error::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("exceeds maximum size")
        ),
        "Oversized whitespace anchor_delegations_json must fail closed on create, got: {err_oversized_ws_create:?}"
    );
    let oversized_bundle = SigningRequestBundle {
        voucher: voucher_a.clone(),
        anchor_manifest: Some(manifest_a.clone()),
        anchor_delegations_json: Some(oversized),
    };
    let oversized_container = SecureContainer::seal(
        &alice_id,
        &ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
        to_canonical_json(&oversized_bundle).unwrap().as_bytes(),
        PayloadType::VoucherForSigning,
    )
    .unwrap();
    let err_oversized_open =
        bob.open_voucher_signing_request(&serde_json::to_vec(&oversized_container).unwrap(), None);
    assert!(
        matches!(
            err_oversized_open,
            Err(Error::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("exceeds maximum size")
        ),
        "Oversized anchor_delegations_json must fail closed on open, got: {err_oversized_open:?}"
    );

    // 4. Bare legacy Voucher payload (no SigningRequestBundle wrapper) fails closed on open
    let legacy_bare_container = SecureContainer::seal(
        &alice_id,
        &ContainerConfig::TargetDid(bob_did, PrivacyMode::TrialDecryption),
        to_canonical_json(&voucher_a).unwrap().as_bytes(),
        PayloadType::VoucherForSigning,
    )
    .unwrap();
    let err_legacy_open = bob
        .open_voucher_signing_request(&serde_json::to_vec(&legacy_bare_container).unwrap(), None);
    assert!(
        matches!(err_legacy_open, Err(Error::Json(_))),
        "Legacy bare Voucher payload inside VoucherForSigning must fail closed with Json error, got: {err_legacy_open:?}"
    );

    // 5. Bogus outer JSON keys appended to SecureContainer fail closed under strict v1 schema
    let mut with_outer: serde_json::Value = serde_json::from_slice(&valid_bytes).unwrap();
    with_outer.as_object_mut().unwrap().insert(
        "anchor_manifest_json".to_string(),
        serde_json::Value::String("{\"evil\":true}".to_string()),
    );
    with_outer.as_object_mut().unwrap().insert(
        "anchor_delegations_json".to_string(),
        serde_json::Value::String("[{\"evil\":true}]".to_string()),
    );
    let err_outer = bob
        .open_voucher_signing_request(&serde_json::to_vec(&with_outer).unwrap(), None)
        .expect_err("Bogus outer JSON keys on SecureContainer must fail closed");
    assert!(
        matches!(err_outer, Error::Json(ref msg) if msg.contains("unknown field")),
        "Expected Json unknown field error, got: {err_outer:?}"
    );
}
