use human_money_core::VoucherCoreError;
use human_money_core::error::ValidationError;
use human_money_core::models::voucher::{ANONYMOUS_ID, Transaction, Voucher};
use human_money_core::models::voucher_standard_definition::{PrivacyMode, VoucherStandardDefinition};
use human_money_core::services::crypto::EphemeralKey;
use human_money_core::services::l2_gateway::extract_layer2_voucher_id;
use human_money_core::services::voucher_validation::validate_voucher_against_standard;
use human_money_core::test_utils::{
    ACTORS, MINUTO_STANDARD as BASE_STANDARD, create_custom_standard, create_minuto_voucher_data,
    derive_holder_key, derive_recipient_holder_key, resign_transaction_ext,
};

// --- Helper: Signed Standard and Valid 1-Hop / 2-Hop Chains ---

fn setup_standard(mode: &str) -> (VoucherStandardDefinition, String) {
    let privacy_mode = match mode {
        "public" => PrivacyMode::Public,
        "private" => PrivacyMode::Stealth,
        "flexible" => PrivacyMode::Flexible,
        _ => panic!("Unknown privacy mode: {}", mode),
    };
    create_custom_standard(&BASE_STANDARD.0, |s| {
        s.immutable.features.privacy_mode = privacy_mode;
    })
}

fn create_valid_voucher(standard: &VoucherStandardDefinition, standard_hash: &str) -> Voucher {
    let identity = &ACTORS.issuer;
    let creator = human_money_core::models::profile::PublicProfile {
        id: Some(identity.user_id.clone()),
        ..Default::default()
    };
    let voucher_data = create_minuto_voucher_data(creator);

    let mut voucher = Voucher::create_with_key(
        voucher_data,
        standard,
        standard_hash,
        &identity.signing_key,
    )
    .unwrap();

    voucher
        .signatures
        .push(human_money_core::test_utils::create_guarantor_signature(
            &voucher,
            &ACTORS.guarantor1,
            "G1",
            "guarantor",
            "1",
        ));
    voucher
        .signatures
        .push(human_money_core::test_utils::create_guarantor_signature(
            &voucher,
            &ACTORS.guarantor2,
            "G2",
            "guarantor",
            "2",
        ));

    voucher
}

/// Builds a cryptographically valid 1-hop chain (`init -> tx1 (issuer -> bob)`) for testing
/// targeted tampering without any global signature bypass.
fn build_signed_1hop_voucher(
    standard: &VoucherStandardDefinition,
    standard_hash: &str,
    privacy: Option<bool>,
) -> (Voucher, EphemeralKey, String) {
    let base = create_valid_voucher(standard, standard_hash);
    let holder_key = derive_holder_key(&base, &ACTORS.issuer.signing_key);
    let (voucher, secrets) = Transaction::create(
        &base,
        standard,
        &ACTORS.issuer.user_id,
        &ACTORS.issuer.signing_key,
        &holder_key,
        &ACTORS.bob.user_id,
        "60",
        privacy,
    )
    .expect("1-hop transaction creation must succeed");
    validate_voucher_against_standard(&voucher, standard)
        .expect("baseline 1-hop voucher must validate cleanly");
    (voucher, holder_key, secrets.recipient_seed.clone())
}

/// Builds a cryptographically valid 2-hop chain (`init -> issuer->bob -> bob->charlie`).
fn build_signed_2hop_voucher(
    standard: &VoucherStandardDefinition,
    standard_hash: &str,
    hop1_privacy: Option<bool>,
    hop2_privacy: Option<bool>,
) -> (Voucher, EphemeralKey, EphemeralKey) {
    let (v1, issuer_eph, recipient_seed) =
        build_signed_1hop_voucher(standard, standard_hash, hop1_privacy);
    let bob_eph = derive_recipient_holder_key(&ACTORS.bob.identity, &recipient_seed);
    let (v2, _) = Transaction::create(
        &v1,
        standard,
        &ACTORS.bob.user_id,
        &ACTORS.bob.signing_key,
        &bob_eph,
        &ACTORS.charlie.user_id,
        "60",
        hop2_privacy,
    )
    .expect("2-hop transaction creation must succeed");
    validate_voucher_against_standard(&v2, standard)
        .expect("baseline 2-hop voucher must validate cleanly");
    (v2, issuer_eph, bob_eph)
}

// 1. Test: detect_silent_signature_leak_in_private_mode
#[test]
fn detect_silent_signature_leak_in_private_mode() {
    let (standard, standard_hash) = setup_standard("private");
    let (mut voucher, _, _) = build_signed_1hop_voucher(&standard, &standard_hash, Some(true));

    voucher
        .transactions
        .last_mut()
        .unwrap()
        .sender_identity_signature = Some("leaked_sig".to_string());

    let err = validate_voucher_against_standard(&voucher, &standard)
        .expect_err("Private mode must reject transaction with sender_identity_signature");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::PrivateSignatureLeak { .. })
        ),
        "Expected PrivateSignatureLeak, got {:?}",
        err
    );
}

// 2. Test: enforce_identity_consistency_in_flexible_mode
#[test]
fn enforce_identity_consistency_in_flexible_mode() {
    let (standard, standard_hash) = setup_standard("flexible");
    let (mut voucher, _, _) = build_signed_1hop_voucher(&standard, &standard_hash, Some(true));

    // Inconsistency: anonymous sender (sender_id = None) carrying sender_identity_signature
    voucher
        .transactions
        .last_mut()
        .unwrap()
        .sender_identity_signature = Some("orphan_sig".to_string());

    let err = validate_voucher_against_standard(&voucher, &standard)
        .expect_err("Flexible mode must reject orphan signature without sender_id");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::FlexibleModeIdentityInconsistency { .. })
        ),
        "Expected FlexibleModeIdentityInconsistency, got {:?}",
        err
    );
}

// 3. Test: prevent_trapezoidal_identity_leak
#[test]
fn prevent_trapezoidal_identity_leak() {
    let (standard, standard_hash) = setup_standard("private");
    let (mut voucher, holder_key, _) =
        build_signed_1hop_voucher(&standard, &standard_hash, Some(true));
    let l2_vid = extract_layer2_voucher_id(&voucher).unwrap();

    let mut tx = voucher.transactions.pop().unwrap();
    tx.trap_data.as_mut().unwrap().trap_s = "creator:fY7@did:key:z6Mk...".to_string();
    voucher.transactions.push(resign_transaction_ext(
        tx,
        &ACTORS.issuer.signing_key,
        &l2_vid,
        Some(&holder_key),
    ));

    let err = validate_voucher_against_standard(&voucher, &standard)
        .expect_err("Validator must reject cleartext DID markers inside trap shard fields");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::TrapDataInvalid { .. })
        ),
        "Expected TrapDataInvalid, got {:?}",
        err
    );
}

// 4. Test: detect_whitespace_obfuscation_in_public_mode
#[test]
fn detect_whitespace_obfuscation_in_public_mode() {
    let (standard, standard_hash) = setup_standard("public");
    let (mut voucher, _, _) = build_signed_1hop_voucher(&standard, &standard_hash, Some(false));

    let last_tx = voucher.transactions.last_mut().unwrap();
    last_tx.recipient_id = format!(" {}", last_tx.recipient_id);

    let err = validate_voucher_against_standard(&voucher, &standard)
        .expect_err("Public mode must reject whitespace-padded recipient_id");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg))
                if msg.contains("whitespace") || msg.contains("obfuscation")
        ),
        "Expected InvalidTransaction mentioning whitespace, got {:?}",
        err
    );
}

// 5. Test: prevent_trap_data_replay
#[test]
fn prevent_trap_data_replay() {
    let (standard, standard_hash) = setup_standard("private");
    let (mut voucher, _, bob_eph) =
        build_signed_2hop_voucher(&standard, &standard_hash, Some(true), Some(true));
    let l2_vid = extract_layer2_voucher_id(&voucher).unwrap();

    // Replay Tx1's valid TrapData verbatim into Tx2 and re-sign with Bob's ephemeral key.
    let tx1_trap = voucher.transactions[1].trap_data.clone().unwrap();
    let mut tx2 = voucher.transactions.pop().unwrap();
    tx2.trap_data = Some(tx1_trap);
    voucher.transactions.push(resign_transaction_ext(
        tx2,
        &ACTORS.bob.signing_key,
        &l2_vid,
        Some(&bob_eph),
    ));

    let err = validate_voucher_against_standard(&voucher, &standard)
        .expect_err("Validator must reject TrapData replayed from a prior hop");
    assert!(
        matches!(
            err,
            VoucherCoreError::Crypto(ref msg) if msg.contains("Trap DS-Tag")
        ),
        "Expected Crypto Trap DS-Tag mismatch error, got {:?}",
        err
    );
}

// 6. Test: enforce_ephemeral_key_uniqueness
#[test]
fn enforce_ephemeral_key_uniqueness() {
    let (standard, standard_hash) = setup_standard("private");
    let (mut voucher, issuer_eph, _) =
        build_signed_2hop_voucher(&standard, &standard_hash, Some(true), Some(true));
    let l2_vid = extract_layer2_voucher_id(&voucher).unwrap();

    // Re-sign Tx2 with Tx1's ephemeral key to violate forward-only P2PKH chain progression.
    let tx1_eph_pub = voucher.transactions[1].sender_ephemeral_pub.clone();
    let mut tx2 = voucher.transactions.pop().unwrap();
    tx2.sender_ephemeral_pub = tx1_eph_pub;
    voucher.transactions.push(resign_transaction_ext(
        tx2,
        &ACTORS.issuer.signing_key,
        &l2_vid,
        Some(&issuer_eph),
    ));

    let err = validate_voucher_against_standard(&voucher, &standard)
        .expect_err("Validator must reject reused sender_ephemeral_pub across hops");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg))
                if msg.contains("P2PKH chain broken")
        ),
        "Expected InvalidTransaction(P2PKH chain broken), got {:?}",
        err
    );
}

// 7. Test: verify_encryption_padding_constancy
// Attack: Analyze length of encrypted payload to guess content.
// Expectation: Encrypted blobs should imply padding (length bucketed).
// MARKED AS SHOULD PANIC because the fix is not yet implemented.
#[test]
#[should_panic(expected = "Encryption leakage detected")]
fn verify_encryption_padding_constancy() {
    use human_money_core::services::crypto::encrypt_data;

    let key = [0u8; 32]; // Dummy key

    let short_payload = vec![0u8; 50];
    let encrypted_short = encrypt_data(&key, &short_payload).expect("Encryption failed");

    let long_payload = vec![0u8; 150];
    let encrypted_long = encrypt_data(&key, &long_payload).expect("Encryption failed");

    if encrypted_short.len() != encrypted_long.len() {
        panic!(
            "Encryption leakage detected! Different payload sizes produced different ciphertext lengths. Padding missing."
        );
    }
}

// 8. Test: prevent_private_and_public_input_mixing
#[test]
fn prevent_private_and_public_input_mixing() {
    let (standard, standard_hash) = setup_standard("flexible");
    let (baseline, _, _) =
        build_signed_2hop_voucher(&standard, &standard_hash, Some(true), Some(false));

    // Attack 1: Mix an explicit public DID as recipient_id in Flexible mode (must fail PrivacyModeViolation).
    let mut leak_recipient = baseline.clone();
    leak_recipient.transactions[2].recipient_id = ACTORS.charlie.user_id.clone();
    let err_recv = validate_voucher_against_standard(&leak_recipient, &standard)
        .expect_err("Flexible mode must forbid public DID in recipient_id");
    assert!(
        matches!(
            err_recv,
            VoucherCoreError::Validation(ValidationError::PrivacyModeViolation { ref reason, .. })
                if reason.contains("Identity leak")
        ),
        "Expected PrivacyModeViolation(Identity leak), got {:?}",
        err_recv
    );

    // Attack 2: Mix explicit ANONYMOUS_ID in sender_id in Flexible mode.
    let mut leak_anon_sender = baseline;
    leak_anon_sender.transactions[2].sender_id = Some(ANONYMOUS_ID.to_string());
    let err_sender = validate_voucher_against_standard(&leak_anon_sender, &standard)
        .expect_err("Flexible mode must forbid explicit ANONYMOUS_ID sender_id");
    assert!(
        matches!(
            err_sender,
            VoucherCoreError::Validation(ValidationError::PrivacyModeViolation { ref reason, .. })
                if reason.contains("anonymous")
        ),
        "Expected PrivacyModeViolation(anonymous sender_id), got {:?}",
        err_sender
    );
}
