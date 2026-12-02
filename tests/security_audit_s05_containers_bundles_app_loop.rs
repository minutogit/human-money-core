#![cfg(not(target_arch = "wasm32"))]

use std::collections::HashMap;

use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use human_money_core::error::{AppError, ValidationError, VoucherCoreError, WalletError};
use human_money_core::models::layer2_api::{
    AnchorManifest, GenesisTicket, LockReceipt, LockReceiptKind, QuorumCertificate,
    ReceiveL2Evidence,
};
use human_money_core::models::profile::{PublicProfile, UserIdentity};
use human_money_core::models::secure_container::{
    ContainerConfig, EncryptionType, JweRecipient, PayloadType, PrivacyMode, SecureContainer,
};
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition};
use human_money_core::services::bundle_processor::{
    MAX_CONTAINER_BYTES, create_and_encrypt_bundle_with_sync_locks, open_and_verify_bundle,
};
use human_money_core::services::crypto::{
    create_user_id, ed25519_pub_to_x25519, encode_base64, encrypt_data, encrypt_data_with_aad,
    generate_ed25519_keypair_for_tests, get_hash, sign_ed25519,
};
use human_money_core::services::jws_profile_service::{
    export_profile_as_jws, verify_and_import_jws_profile,
};
use human_money_core::services::utils::to_canonical_json;
use human_money_core::storage::{AccessMode, SecondaryScope};
use human_money_core::test_utils::{ACTORS, REGULAR_TEST_STANDARD, setup_service_with_profile};
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use human_money_core::{Error, MnemonicLanguage};
use humoco_proto::{AnchorAuthority, NominatedBy, derive_bucket, encode_quarter};
use sha2::Sha256;
use tempfile::TempDir;

fn test_identity(seed: &str, prefix: Option<&str>) -> UserIdentity {
    let (public_key, signing_key) = generate_ed25519_keypair_for_tests(Some(seed));
    let user_id = create_user_id(&public_key, prefix).expect("create user_id");
    UserIdentity {
        user_id,
        signing_key,
        public_key,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    }
}

fn freetaler_map() -> HashMap<String, String> {
    let toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let mut map = HashMap::new();
    map.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        toml,
    );
    map
}

fn build_forged_jwe_with_header(
    sender: &UserIdentity,
    recipient: &UserIdentity,
    payload: &[u8],
    header_json: serde_json::Value,
    content_type: PayloadType,
) -> SecureContainer {
    let esk_sk = x25519_dalek::StaticSecret::from([0x42u8; 32]);
    let esk_pub = x25519_dalek::PublicKey::from(&esk_sk);
    let mut full_header = header_json;
    full_header["epk"] = serde_json::Value::String(encode_base64(esk_pub.as_bytes()));
    let protected_json = serde_json::to_string(&full_header).unwrap();
    let protected_b64 = encode_base64(protected_json.as_bytes());

    let recipient_x = ed25519_pub_to_x25519(&recipient.public_key);
    let ss = esk_sk.diffie_hellman(&recipient_x);
    let mut kek = [0u8; 32];
    Hkdf::<Sha256>::new(None, ss.as_bytes())
        .expand(b"secure-container-kek", &mut kek)
        .unwrap();
    let cek = [0x24u8; 32];
    let wrapped = encrypt_data(&kek, &cek).unwrap();
    let (iv, ct, tag) = encrypt_data_with_aad(&cek, payload, protected_b64.as_bytes()).unwrap();

    let mut c = SecureContainer {
        schema_version: 1,
        protected: protected_b64,
        unprotected: None,
        recipients: vec![JweRecipient {
            header: None,
            encrypted_key: encode_base64(&wrapped),
        }],
        iv: encode_base64(&iv),
        ciphertext: encode_base64(&ct),
        tag: encode_base64(&tag),
        signature: String::new(),
        et: EncryptionType::Asymmetric,
        salt: None,
        i: String::new(),
        c: content_type,
    };
    c.i = get_hash(to_canonical_json(&c).unwrap());
    let sig = sign_ed25519(&sender.signing_key, c.i.as_bytes());
    c.signature = encode_base64(&sig.to_bytes());
    c
}

#[test]
fn s05_f1_container_open_validates_payload_type_jwe_headers_and_plaintext_financial_rejection() {
    let alice = test_identity("s05-f1-alice", Some("minuto"));
    let bob = test_identity("s05-f1-bob", Some("minuto"));

    // 1. Hand-crafted EncryptionType::None + TransactionBundle must be rejected on open()
    let mut plaintext_bundle = SecureContainer::seal(
        &alice,
        &ContainerConfig::Cleartext,
        b"{}",
        PayloadType::Generic("ok".into()),
    )
    .expect("cleartext generic seals");
    plaintext_bundle.c = PayloadType::TransactionBundle;
    let err = plaintext_bundle
        .open(None, None)
        .expect_err("open() must reject plaintext TransactionBundle");
    assert!(
        matches!(
            err,
            VoucherCoreError::PlaintextNotAllowedForFinancialPayload
        ),
        "expected PlaintextNotAllowedForFinancialPayload, got {err:?}"
    );

    // 2. Deserialized container with invalid PayloadType::Generic("../bad") must be rejected on open()
    let mut bad_generic = SecureContainer::seal(
        &alice,
        &ContainerConfig::Cleartext,
        b"payload",
        PayloadType::Generic("valid_name".into()),
    )
    .unwrap();
    bad_generic.c = PayloadType::Generic("../bad".into());
    let err = bad_generic
        .open(None, None)
        .expect_err("open() must reject malformed Generic payload type");
    assert!(
        matches!(err, VoucherCoreError::ContainerValidation(_)),
        "expected ContainerValidation, got {err:?}"
    );

    // 3. Asymmetric JWE header with tampered alg / enc / typ must be rejected on open()
    let expected_typ = PayloadType::VoucherForSigning.to_didcomm_uri();
    for tampered_header in [
        serde_json::json!({ "alg": "none", "enc": "C20P", "typ": expected_typ }),
        serde_json::json!({ "alg": "ECDH-ES+A256KW", "enc": "A128GCM", "typ": expected_typ }),
        serde_json::json!({
            "alg": "ECDH-ES+A256KW",
            "enc": "C20P",
            "typ": PayloadType::TrustAssertion.to_didcomm_uri()
        }),
    ] {
        let forged = build_forged_jwe_with_header(
            &alice,
            &bob,
            b"{\"test\":1}",
            tampered_header.clone(),
            PayloadType::VoucherForSigning,
        );
        let err = forged
            .open(Some(&bob), None)
            .expect_err(&format!("tampered JWE header {tampered_header} must fail"));
        assert!(
            matches!(err, VoucherCoreError::ContainerValidation(_)),
            "expected ContainerValidation for tampered header {tampered_header}, got {err:?}"
        );
    }
}

#[test]
fn s05_f2_container_signature_integrity_and_bounds_and_debug_redaction() {
    let alice = test_identity("s05-f2-alice", Some("minuto"));
    let bob = test_identity("s05-f2-bob", Some("minuto"));

    // 1. ContainerConfig::Password Debug redaction
    let cfg = ContainerConfig::Password("super-secret-password-123".to_string());
    let dbg = format!("{cfg:?}");
    assert!(
        !dbg.contains("super-secret-password-123") && dbg.contains("REDACTED"),
        "Debug output leaked password: {dbg}"
    );

    // 2. verify_container_signature rejects oversized signature and tampered metadata failing verify_integrity
    let mut sealed = SecureContainer::seal(
        &alice,
        &ContainerConfig::TargetDid(bob.user_id.clone(), PrivacyMode::TrialDecryption),
        b"hello",
        PayloadType::TrustAssertion,
    )
    .unwrap();
    let mut tampered_salt = sealed.clone();
    tampered_salt.salt = Some("extra-salt".to_string());
    assert!(
        matches!(
            tampered_salt.verify_container_signature(&alice.user_id),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidContainerSignature
            ))
        ),
        "verify_container_signature must check verify_integrity() first"
    );

    sealed.signature = "A".repeat(129);
    assert!(
        matches!(
            sealed.verify_container_signature(&alice.user_id),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidContainerSignature
            ))
        ),
        "oversized container.signature must be rejected before decode"
    );

    // 3. open() rejects oversized iv / tag / encrypted_key / salt
    let mut long_iv = SecureContainer::seal(
        &alice,
        &ContainerConfig::TargetDid(bob.user_id.clone(), PrivacyMode::TrialDecryption),
        b"hello",
        PayloadType::TrustAssertion,
    )
    .unwrap();
    long_iv.iv = "A".repeat(33);
    assert!(matches!(
        long_iv.open(Some(&bob), None),
        Err(VoucherCoreError::ContainerValidation(_))
    ));

    let mut long_ek = SecureContainer::seal(
        &alice,
        &ContainerConfig::TargetDid(bob.user_id.clone(), PrivacyMode::TrialDecryption),
        b"hello",
        PayloadType::TrustAssertion,
    )
    .unwrap();
    long_ek.recipients[0].encrypted_key = "A".repeat(129);
    assert!(matches!(
        long_ek.open(Some(&bob), None),
        Err(VoucherCoreError::ContainerValidation(_))
    ));

    let mut long_salt = SecureContainer::seal(
        &alice,
        &ContainerConfig::Password("pw".to_string()),
        b"hello",
        PayloadType::TrustAssertion,
    )
    .unwrap();
    long_salt.salt = Some("A".repeat(33));
    assert!(matches!(
        long_salt.open(None, Some("pw")),
        Err(VoucherCoreError::ContainerValidation(_))
    ));
}

#[test]
fn s05_f3_bundle_processor_caps_tickets_qcs_and_requires_container_sig_on_non_anonymous_bundle() {
    let alice = test_identity("s05-f3-alice", Some("minuto"));
    let bob = test_identity("s05-f3-bob", Some("minuto"));

    // 1. Send-side cap: > 5 genesis_tickets rejected
    let dummy_ticket = GenesisTicket {
        anchor_id: [1u8; 32],
        retain_until_quarter: encode_quarter(2035, 1).unwrap(),
        issued_at: 1_760_000_000,
        lock_pub: [2u8; 32],
        bound_root_slot: None,
        sig: [3u8; 64],
    };
    let err = create_and_encrypt_bundle_with_sync_locks(
        &alice,
        Vec::new(),
        &bob.user_id,
        None,
        Vec::new(),
        Vec::new(),
        None,
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
        vec![dummy_ticket; 6],
        std::collections::BTreeMap::new(),
        Vec::new(),
        None,
        None,
    )
    .expect_err("send-side >5 genesis tickets must fail");
    assert!(matches!(
        err,
        VoucherCoreError::Validation(ValidationError::InvalidL2Proof)
    ));

    // 2. Receive-side requires non-empty container.signature on non-anonymous bundles
    let (container_bytes, _bundle) = create_and_encrypt_bundle_with_sync_locks(
        &alice,
        Vec::new(),
        &bob.user_id,
        None,
        Vec::new(),
        Vec::new(),
        None,
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
        Vec::new(),
        std::collections::BTreeMap::new(),
        Vec::new(),
        None,
        None,
    )
    .expect("empty non-anonymous bundle creates cleanly");

    let mut unsigned_container: SecureContainer = serde_json::from_slice(&container_bytes).unwrap();
    unsigned_container.signature = String::new();
    unsigned_container.i = String::new();
    unsigned_container.i = get_hash(to_canonical_json(&unsigned_container).unwrap());
    let unsigned_bytes = serde_json::to_vec(&unsigned_container).unwrap();

    let err = open_and_verify_bundle(&bob, &unsigned_bytes)
        .expect_err("non-anonymous bundle with stripped container.signature must be rejected");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::InvalidContainerSignature)
        ),
        "expected InvalidContainerSignature, got {err:?}"
    );
}

#[test]
fn s05_f4_jws_profile_bounds_strict_header_and_exact_did_key() {
    let alice = test_identity("s05-f4-alice", None);
    let profile = PublicProfile {
        id: Some(alice.user_id.clone()),
        first_name: Some("Alice".to_string()),
        ..Default::default()
    };

    // Valid roundtrip still works
    let valid_jws = export_profile_as_jws(&alice.signing_key, &profile).unwrap();
    verify_and_import_jws_profile(&valid_jws).expect("valid JWS imports cleanly");

    let sign_parts = |header_json: serde_json::Value, prof: &PublicProfile| -> String {
        let h_b64 = encode_base64(serde_json::to_string(&header_json).unwrap().as_bytes());
        let p_b64 = encode_base64(serde_json::to_string(prof).unwrap().as_bytes());
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig = sign_ed25519(&alice.signing_key, signing_input.as_bytes());
        let s_b64 = encode_base64(&sig.to_bytes());
        format!("{signing_input}.{s_b64}")
    };

    // 1. Unknown header field (e.g. "crit") rejected by deny_unknown_fields
    let unknown_hdr = sign_parts(
        serde_json::json!({ "alg": "EdDSA", "cty": "application/json", "typ": "JWT", "crit": ["b64"] }),
        &profile,
    );
    let err_unknown = verify_and_import_jws_profile(&unknown_hdr);
    assert!(
        matches!(err_unknown, Err(VoucherCoreError::Json(ref msg)) if msg.contains("unknown field")),
        "unknown JWS header field must be rejected by deny_unknown_fields, got: {err_unknown:?}"
    );

    // 2. Wrong cty rejected
    let wrong_cty = sign_parts(
        serde_json::json!({ "alg": "EdDSA", "cty": "text/plain", "typ": "JWT" }),
        &profile,
    );
    let err_cty = verify_and_import_jws_profile(&wrong_cty);
    assert!(
        matches!(
            err_cty,
            Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("Unsupported content-type header")
        ),
        "wrong JWS cty must be rejected with Crypto error, got: {err_cty:?}"
    );

    // 3. Whitespace-padded did:key rejected by ValidatedUserId::parse_exact
    let mut padded_profile = profile.clone();
    padded_profile.id = Some(format!(" {} ", alice.user_id));
    let padded_did_jws = sign_parts(
        serde_json::json!({ "alg": "EdDSA", "cty": "application/json", "typ": "JWT" }),
        &padded_profile,
    );
    let err_padded = verify_and_import_jws_profile(&padded_did_jws);
    assert!(
        matches!(
            err_padded,
            Err(VoucherCoreError::KeyOrId(ref msg)) if msg.to_lowercase().contains("whitespace")
        ),
        "whitespace-padded did:key must be rejected with KeyOrId whitespace error, got: {err_padded:?}"
    );

    // 4. Oversized JWS rejected (> 65_536)
    let huge_jws = format!("a.b.{}", "c".repeat(65_540));
    let err_huge = verify_and_import_jws_profile(&huge_jws);
    assert!(
        matches!(
            err_huge,
            Err(VoucherCoreError::Wallet(WalletError::JwsError { ref reason }))
                if reason.contains("exceeds maximum size")
        ),
        "oversized JWS must be rejected with WalletError::JwsError, got: {err_huge:?}"
    );
}

fn create_ft_voucher(
    svc: &mut human_money_core::app_service::AppService,
    toml_str: &str,
    pw: &str,
) -> human_money_core::Voucher {
    svc.create_new_voucher(
        toml_str,
        NewVoucherData {
            validity_duration: Some("P1Y".to_string()),
            nominal_value: ValueDefinition {
                amount: "100.00".to_string(),
                unit: "FT".to_string(),
                abbreviation: Some("FT".to_string()),
                description: None,
            },
            non_redeemable_test_voucher: false,
            creator_profile: PublicProfile::default(),
            collateral: None,
            layer2_anchor: None,
            required_signatures: std::collections::BTreeMap::new(),
        },
        Some(pw),
    )
    .unwrap()
}

#[test]
fn s05_f5_receive_bundle_access_mode_detached_sig_gating_and_fail_closed_seal() {
    let dir = TempDir::new().unwrap();
    let alice_pw = "pw-alice-f5";
    let bob_pw = "pw-bob-f5";
    let bob_pin = "112233";
    let standards = freetaler_map();

    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("alice"), &ACTORS.alice, "Alice", alice_pw);
    let (mut bob, bob_prof) =
        setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", bob_pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    // Bob logs in with ReceiveOnly secondary PIN
    bob.enable_secondary_auth(bob_pw, bob_pin, SecondaryScope::ReceiveOnly)
        .unwrap();
    bob.logout();
    let mode = bob
        .login_with_secondary(&bob_prof.folder_name, bob_pin, false, "test-id".into())
        .unwrap();
    assert_eq!(mode, AccessMode::ReceiveOnly);

    // Alice creates an unsigned voucher and sends a signing request -> Bob signs (creates DetachedSignature)
    let toml_str = standards.values().next().unwrap().clone();
    let voucher = create_ft_voucher(&mut alice, &toml_str, alice_pw);
    let alice_local = alice
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();

    // Even simpler: have Alice also act in DailyPay/Full vs ReceiveOnly on Bob receiving a DetachedSignature
    // Alice creates a detached signature response container addressed to Bob (whose wallet wouldn't even need the voucher to hit the access gate first!).
    let detached_bytes = SecureContainer::seal(
        &ACTORS.alice.identity,
        &ContainerConfig::TargetDid(bob_did.clone(), PrivacyMode::TrialDecryption),
        b"{}",
        PayloadType::DetachedSignature,
    )
    .and_then(|c| Ok(serde_json::to_vec(&c)?))
    .unwrap();

    // 1. Under ReceiveOnly, DetachedSignature MUST be rejected by AccessMode::DailyPay gate
    let err = bob
        .receive_bundle_with_companions(
            &detached_bytes,
            &standards,
            None,
            Some(bob_pin),
            false,
            None,
            |_, _| Ok(Vec::new()),
        )
        .expect_err("ReceiveOnly session must reject DetachedSignature bundle");
    assert!(
        matches!(err, Error::App(AppError::InsufficientAccessMode { .. })),
        "expected InsufficientAccessMode, got {err:?}"
    );

    // 2. Under Alice's Full session, passing non-empty l2_evidence with DetachedSignature must return InvalidL2Proof
    let dummy_qc = QuorumCertificate {
        slot: [1u8; 32],
        child_lock: [2u8; 32],
        receipts: Vec::new(),
    };
    let qcs_slice = [(voucher.transactions[0].t_id.clone(), vec![dummy_qc])];
    let bad_ev = ReceiveL2Evidence {
        quorum_certificates: &qcs_slice,
        competing_entries: &[],
        outgoing_slot_states: &[],
    };
    let err = alice
        .receive_bundle_with_companions(
            &detached_bytes,
            &standards,
            None,
            Some(alice_pw),
            false,
            Some(&bad_ev),
            |_, _| Ok(Vec::new()),
        )
        .expect_err("DetachedSignature with non-empty l2_evidence must fail");
    assert!(
        matches!(err, Error::Validation(ValidationError::InvalidL2Proof)),
        "expected InvalidL2Proof, got {err:?}"
    );

    // 3. Oversized bundle_data rejected before deserializing
    let huge = vec![b' '; MAX_CONTAINER_BYTES + 1];
    let huge_err = alice
        .receive_bundle_with_companions(
            &huge,
            &standards,
            None,
            Some(alice_pw),
            false,
            None,
            |_, _| Ok(Vec::new()),
        )
        .expect_err("Oversized bundle_data must fail closed");
    assert!(
        matches!(
            huge_err,
            Error::Validation(ValidationError::InvalidTransaction(_))
        ),
        "expected InvalidTransaction on oversized bundle_data, got {huge_err:?}"
    );

    // 4. Corrupt seal.enc must fail closed inside receive_bundle_with_companions (no silent fallback)
    let seal_path = dir
        .path()
        .join("bob")
        .join(&bob_prof.folder_name)
        .join("seal.enc");
    let orig_seal = std::fs::read(&seal_path).unwrap();
    std::fs::write(&seal_path, b"corrupt-seal").unwrap();
    let transfer_bytes = alice
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: bob_did.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: alice_local,
                    amount_to_send: "10.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(alice_pw),
        )
        .unwrap()
        .bundle_bytes;
    let err = bob
        .receive_bundle_with_companions(
            &transfer_bytes,
            &standards,
            None,
            Some(bob_pin),
            false,
            None,
            |_, _| Ok(Vec::new()),
        )
        .expect_err("corrupt seal.enc must fail closed");
    assert!(
        matches!(err, Error::Storage(_)),
        "expected Storage error, got {err:?}"
    );
    std::fs::write(&seal_path, orig_seal).unwrap();
}

#[test]
fn s05_f6_open_voucher_signing_request_requires_non_empty_container_signature() {
    let dir = TempDir::new().unwrap();
    let alice_pw = "pw-alice-f6";
    let bob_pw = "pw-bob-f6";
    let standards = freetaler_map();
    let toml_str = standards.values().next().unwrap().clone();

    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("alice"), &ACTORS.alice, "Alice", alice_pw);
    let (bob, _) = setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", bob_pw);

    let voucher = create_ft_voucher(&mut alice, &toml_str, alice_pw);

    // Seal a cleartext VoucherForSigning container and strip signature (recomputing i so verify_integrity passes)
    let sign_req_bundle = human_money_core::SigningRequestBundle {
        voucher,
        anchor_manifest: None,
        anchor_delegations_json: None,
    };
    let mut cleartext = SecureContainer::seal(
        &test_identity("unsigned-cleartext", Some("minuto")),
        &ContainerConfig::Cleartext,
        serde_json::to_string(&sign_req_bundle).unwrap().as_bytes(),
        PayloadType::VoucherForSigning,
    )
    .unwrap();
    cleartext.signature = String::new();
    cleartext.i = String::new();
    cleartext.i = get_hash(to_canonical_json(&cleartext).unwrap());
    let cleartext_bytes = serde_json::to_vec(&cleartext).unwrap();

    let err = bob
        .open_voucher_signing_request(&cleartext_bytes, None)
        .expect_err("unsigned cleartext signing request must be rejected");
    assert!(
        matches!(
            err,
            Error::Validation(ValidationError::InvalidContainerSignature)
        ),
        "expected InvalidContainerSignature, got {err:?}"
    );
}

fn make_test_manifest_and_tickets(
    server_keys: &[SigningKey; 3],
    creator_mig_pub: [u8; 32],
    guarantor_mig_pub: [u8; 32],
    retain_q: u16,
    host_suffix: &str,
) -> (AnchorManifest, [u8; 32], Vec<GenesisTicket>) {
    let servers = server_keys
        .iter()
        .enumerate()
        .map(|(i, sk)| {
            human_money_core::test_utils::signed_server_entry(
                format!("https://s{i}.{host_suffix}/sync.php"),
                format!("https://s{i}.{host_suffix}/locks"),
                sk,
                sk.verifying_key().to_bytes(),
                if i == 0 {
                    NominatedBy::Creator
                } else {
                    NominatedBy::Cosigner(0)
                },
            )
        })
        .collect();
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers,
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub,
            cosigner_mig_pubs: vec![guarantor_mig_pub],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let tickets = server_keys
        .iter()
        .map(|sk| {
            let mut t = GenesisTicket {
                anchor_id,
                retain_until_quarter: retain_q,
                issued_at: 1_760_000_000,
                lock_pub: sk.verifying_key().to_bytes(),
                bound_root_slot: None,
                sig: [0u8; 64],
            };
            t.sig = sk.sign(&t.digest()).to_bytes();
            t
        })
        .collect();
    (manifest, anchor_id, tickets)
}

fn build_signed_rev2_manifest(
    anchor_id: [u8; 32],
    prev: &AnchorManifest,
    server_keys: &[SigningKey; 3],
    mig_sk: &SigningKey,
    retain_q: u16,
    ts_secs: u64,
) -> AnchorManifest {
    let mut servers_b = prev.servers.clone();
    servers_b[0] = human_money_core::test_utils::signed_server_entry(
        format!("https://s0.rot{ts_secs}/sync.php"),
        servers_b[0].read_url.clone(),
        &server_keys[0],
        servers_b[0].lock_pub,
        servers_b[0].nominated_by,
    );
    let proposal = human_money_core::services::l2_rotation::build_creator_rotation_proposal(
        anchor_id,
        prev,
        prev.threshold,
        servers_b,
        vec![],
        ts_secs,
        mig_sk,
    )
    .unwrap();
    let prop_hash = proposal.core_digest().unwrap();
    let empty_state_hash =
        humoco_proto::compute_import_union_state_hash(&anchor_id, 2, None, &Default::default())
            .unwrap();
    let acks: Vec<humoco_proto::ImportAck> = server_keys
        .iter()
        .map(|sk| {
            let mut ack = humoco_proto::ImportAck {
                anchor_id,
                proposal_hash: prop_hash,
                to_rev: 2,
                imported_state_hash: empty_state_hash,
                retain_until_quarter: retain_q,
                lock_pub: sk.verifying_key().to_bytes(),
                acked_at: ts_secs,
                sig: [0; 64],
            };
            ack.sig = sk.sign(&ack.digest()).to_bytes();
            ack
        })
        .collect();
    let commit_digest =
        humoco_proto::MigrationCert::commit_digest(&anchor_id, &prop_hash, 2, &empty_state_hash);
    let commit_sigs: Vec<humoco_proto::CommitteeSignature> = server_keys
        .iter()
        .take(2)
        .map(|sk| humoco_proto::CommitteeSignature {
            lock_pub: sk.verifying_key().to_bytes(),
            committed_at: ts_secs,
            sig: sk.sign(&commit_digest).to_bytes(),
        })
        .collect();
    human_money_core::services::l2_rotation::assemble_migrated_manifest(
        prev,
        &anchor_id,
        proposal,
        empty_state_hash,
        acks,
        commit_sigs,
    )
    .unwrap()
    .0
}

#[test]
fn s05_f7_l2_qc_verification_and_anchor_manifest_conflict_at_same_revision() {
    let dir = TempDir::new().unwrap();
    let pw = "pw-f7";
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("alice"), &ACTORS.alice, "Alice", pw);

    let (_, alice_sk) = human_money_core::services::crypto::derive_ed25519_keypair(
        &ACTORS.alice.mnemonic,
        ACTORS.alice.passphrase,
        MnemonicLanguage::English,
    )
    .unwrap();
    let mig_seed = humoco_proto::derive_anchor_mig_seed(&alice_sk.to_bytes(), b"f7-nonce").unwrap();
    let mig_sk = SigningKey::from_bytes(&mig_seed);
    let server_keys = [
        SigningKey::from_bytes(&[21u8; 32]),
        SigningKey::from_bytes(&[22u8; 32]),
        SigningKey::from_bytes(&[23u8; 32]),
    ];
    let retain_q = encode_quarter(2035, 4).unwrap();
    let (manifest, anchor_id, tickets) = make_test_manifest_and_tickets(
        &server_keys,
        mig_sk.verifying_key().to_bytes(),
        SigningKey::from_bytes(&[7u8; 32])
            .verifying_key()
            .to_bytes(),
        retain_q,
        "example",
    );
    alice
        .register_l2_anchor_template(manifest.clone(), tickets, Some(pw))
        .unwrap();

    // 1. Forged QC must be rejected by record_l2_quorum_certificates
    let bogus_qc = QuorumCertificate {
        slot: [0x11; 32],
        child_lock: [0x22; 32],
        receipts: vec![LockReceipt {
            kind: LockReceiptKind::FirstWrite,
            lock_pub: server_keys[0].verifying_key().to_bytes(),
            bucket: derive_bucket(&anchor_id, &server_keys[0].verifying_key().to_bytes()),
            slot: [0x11; 32],
            child_lock: [0x22; 32],
            entry_hash: [0x33; 32],
            retain_until_quarter: retain_q,
            manifest_revision: 1,
            write_seq: 1,
            bucket_head: [0x44; 32],
            recipient_nonce: [0x55; 32],
            sig: [0x99; 64], // invalid sig!
        }],
    };
    let err = alice
        .record_l2_quorum_certificates("some-init-t-id", vec![bogus_qc], Some(pw))
        .expect_err("forged QC must be rejected");
    assert!(
        matches!(err, Error::Validation(ValidationError::InvalidL2Proof)),
        "expected InvalidL2Proof, got {err:?}"
    );

    // 2. Identical manifest at same revision succeeds cleanly; conflicting manifest at same revision (rev 2) is rejected
    assert_eq!(
        alice
            .update_l2_anchor_manifest(manifest.clone(), Some(pw))
            .unwrap(),
        anchor_id
    );

    let rev2_a = build_signed_rev2_manifest(
        anchor_id,
        &manifest,
        &server_keys,
        &mig_sk,
        retain_q,
        1_760_000_100,
    );
    let rev2_b = build_signed_rev2_manifest(
        anchor_id,
        &manifest,
        &server_keys,
        &mig_sk,
        retain_q,
        1_760_000_200,
    );
    assert_eq!(
        alice
            .update_l2_anchor_manifest(rev2_a.clone(), Some(pw))
            .unwrap(),
        anchor_id
    );
    assert_eq!(
        alice.update_l2_anchor_manifest(rev2_a, Some(pw)).unwrap(),
        anchor_id
    );
    let err = alice
        .update_l2_anchor_manifest(rev2_b, Some(pw))
        .expect_err("conflicting manifest at identical revision must be rejected");
    assert!(
        matches!(
            err,
            Error::Validation(ValidationError::SecurityViolation(_))
        ),
        "expected SecurityViolation, got {err:?}"
    );
}

#[test]
fn s05_q1_access_mode_gates_and_root_mig_sig_verification() {
    let dir = TempDir::new().unwrap();
    let pw = "s05-q1-master";
    let pin = "s05-q1-pin";
    let (mut alice, prof) =
        setup_service_with_profile(&dir.path().join("alice"), &ACTORS.alice, "Alice", pw);

    let (minuto_def, _) = &*human_money_core::test_utils::MINUTO_STANDARD;
    let minuto_toml = toml::to_string(minuto_def).unwrap();
    let srv_keys = [
        SigningKey::from_bytes(&[81; 32]),
        SigningKey::from_bytes(&[82; 32]),
        SigningKey::from_bytes(&[83; 32]),
    ];
    let mig_sk = SigningKey::from_bytes(&[84; 32]);
    let retain_q = encode_quarter(2035, 4).unwrap();
    let servers = srv_keys
        .iter()
        .enumerate()
        .map(|(i, sk)| {
            human_money_core::test_utils::signed_server_entry(
                format!("https://s{i}.example/sync.php"),
                format!("https://s{i}.example/locks"),
                sk,
                sk.verifying_key().to_bytes(),
                if i == 0 {
                    NominatedBy::Creator
                } else {
                    NominatedBy::Cosigner(0)
                },
            )
        })
        .collect();
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers,
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: mig_sk.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![SigningKey::from_bytes(&[85; 32]).verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let tickets: Vec<GenesisTicket> = srv_keys
        .iter()
        .map(|sk| {
            let mut t = GenesisTicket {
                anchor_id,
                retain_until_quarter: retain_q,
                issued_at: 1_760_000_000,
                lock_pub: sk.verifying_key().to_bytes(),
                bound_root_slot: None,
                sig: [0; 64],
            };
            t.sig = sk.sign(&t.digest()).to_bytes();
            t
        })
        .collect();

    alice
        .register_l2_anchor_template(manifest, tickets, Some(pw))
        .unwrap();
    let v = alice
        .create_new_voucher(
            &minuto_toml,
            NewVoucherData {
                nominal_value: ValueDefinition {
                    amount: "50.00".into(),
                    unit: minuto_def.immutable.blueprint.unit.clone(),
                    ..Default::default()
                },
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let init_t_id = v.transactions[0].t_id.clone();
    let local_id = alice
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();

    // Forged root_mig_sig against known AnchorManifest must be rejected fail-closed.
    let err_forged = alice
        .register_l2_root_mig_sig(&init_t_id, [0x99; 64], Some(pw))
        .expect_err("forged root_mig_sig must be rejected when manifest is registered");
    assert!(matches!(
        err_forged,
        Error::Validation(ValidationError::SecurityViolation(_))
    ));

    // Switch to ReceiveOnly secondary session.
    alice
        .enable_secondary_auth(pw, pin, SecondaryScope::ReceiveOnly)
        .unwrap();
    alice.logout();
    let mode = alice
        .login_with_secondary(&prof.folder_name, pin, false, "test-id".into())
        .unwrap();
    assert_eq!(mode, AccessMode::ReceiveOnly);

    // register_l2_root_mig_sig requires Full access mode.
    let err_ro_mig = alice
        .register_l2_root_mig_sig(&init_t_id, [0x11; 64], Some(pin))
        .expect_err("ReceiveOnly must block register_l2_root_mig_sig");
    assert!(matches!(
        err_ro_mig,
        Error::App(AppError::InsufficientAccessMode { .. })
    ));

    // create_signing_request_bundle requires DailyPay (blocked under ReceiveOnly, allowed with master override).
    let req_cfg =
        ContainerConfig::TargetDid(ACTORS.bob.user_id.clone(), PrivacyMode::TrialDecryption);
    let err_ro_req = alice
        .create_signing_request_bundle(&local_id, req_cfg.clone(), None, Some(pin))
        .expect_err("ReceiveOnly must block create_signing_request_bundle");
    assert!(matches!(
        err_ro_req,
        Error::App(AppError::InsufficientAccessMode { .. })
    ));
    alice
        .create_signing_request_bundle(&local_id, req_cfg, None, Some(pw))
        .expect("master password override must allow create_signing_request_bundle");
}

#[test]
fn s05_q3_secure_container_kek_binds_epk_and_recipient_transcript() {
    let alice = test_identity("s05-q3-alice", None);
    let bob = test_identity("s05-q3-bob", None);
    let carol = test_identity("s05-q3-carol", None);

    let honest = SecureContainer::seal(
        &alice,
        &ContainerConfig::TargetDid(bob.user_id.clone(), PrivacyMode::TrialDecryption),
        b"payload",
        PayloadType::VoucherForSigning,
    )
    .unwrap();
    assert_eq!(honest.open(Some(&bob), None).unwrap(), b"payload");

    // Re-wrap a CEK using Bob's DH secret + epk, but bind the HKDF info to Carol's x25519 pubkey:
    // Bob's open() must NOT unwrap that slot (verifies recipient_x25519_pub transcript binding).
    let protected_raw =
        human_money_core::services::crypto::decode_base64(&honest.protected).unwrap();
    let protected_json: serde_json::Value = serde_json::from_slice(&protected_raw).unwrap();
    let epk_bytes: [u8; 32] =
        human_money_core::services::crypto::decode_base64(protected_json["epk"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    let bob_x_sk = human_money_core::services::crypto::ed25519_sk_to_x25519_sk(&bob.signing_key);
    let shared = bob_x_sk.diffie_hellman(&x25519_dalek::PublicKey::from(epk_bytes));
    let wrong_pub_x = ed25519_pub_to_x25519(&carol.public_key);

    let mut mismatched_kek = [0u8; 32];
    Hkdf::<Sha256>::new(None, shared.as_bytes())
        .expand_multi_info(
            &[
                b"secure-container-kek-v2",
                epk_bytes.as_slice(),
                wrong_pub_x.as_bytes().as_slice(),
            ],
            &mut mismatched_kek,
        )
        .unwrap();
    let cek = [0x42u8; 32];
    let wrapped_cek = encrypt_data(&mismatched_kek, &cek).unwrap();
    let (iv, ct, tag) =
        encrypt_data_with_aad(&cek, b"tampered", honest.protected.as_bytes()).unwrap();

    let mut crafted = SecureContainer {
        schema_version: 1,
        protected: honest.protected.clone(),
        unprotected: None,
        recipients: vec![JweRecipient {
            header: None,
            encrypted_key: encode_base64(&wrapped_cek),
        }],
        iv: encode_base64(&iv),
        ciphertext: encode_base64(&ct),
        tag: encode_base64(&tag),
        signature: String::new(),
        et: EncryptionType::Asymmetric,
        salt: None,
        c: PayloadType::VoucherForSigning,
        i: String::new(),
    };
    let canon = to_canonical_json(&crafted).unwrap();
    crafted.i = get_hash(canon);
    crafted.signature =
        encode_base64(&sign_ed25519(&alice.signing_key, crafted.i.as_bytes()).to_bytes());

    let err = crafted
        .open(Some(&bob), None)
        .expect_err("KEK bound to another recipient X25519 pubkey must not decrypt for Bob");
    assert!(matches!(err, VoucherCoreError::NotAnIntendedRecipient));
}
