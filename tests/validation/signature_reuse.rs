use chrono::Duration;
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::services::crypto::{derive_ephemeral_key_pair, get_hash, sign_ed25519};
use human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER;
use human_money_core::services::utils::to_canonical_json;
use human_money_core::services::voucher_validation::validate_voucher_against_standard;
use human_money_core::set_signature_bypass;
use human_money_core::test_utils::{
    ACTORS, MINUTO_STANDARD as BASE_STANDARD, create_guarantor_signature,
    create_minuto_voucher_data, resign_transaction_ext,
};

/// Attack invariant: `verify_signatures` accepts an untampered multi-guarantor voucher
/// (baseline) and rejects guarantor signatures copied onto a modified `init` transaction
/// (`InvalidSignatureId`) even when the creator validly re-signs the `creator` signature.
#[test]
fn test_prevent_signature_reuse_in_init() {
    set_signature_bypass(false);

    let (standard, standard_hash) = (BASE_STANDARD.0.clone(), BASE_STANDARD.1.clone());

    // Create first valid voucher instance
    let identity = &ACTORS.issuer;
    let creator = human_money_core::models::profile::PublicProfile {
        id: Some(identity.user_id.clone()),
        ..Default::default()
    };
    let voucher_data1 = create_minuto_voucher_data(creator.clone());

    let mut voucher1 = human_money_core::models::voucher::Voucher::create_with_key(
        voucher_data1,
        &standard,
        &standard_hash,
        &identity.signing_key,
    )
    .unwrap();

    let g1 = &ACTORS.guarantor1;
    let g2 = &ACTORS.guarantor2;
    voucher1.signatures.push(create_guarantor_signature(
        &voucher1,
        g1,
        "G1",
        "guarantor",
        "1",
    ));
    voucher1.signatures.push(create_guarantor_signature(
        &voucher1,
        g2,
        "G2",
        "guarantor",
        "2",
    ));

    validate_voucher_against_standard(&voucher1, &standard)
        .expect("honest voucher1 baseline must pass");

    // Attacker creates a modified copy with shifted init timestamp, validly re-signing both
    // the init transaction and the creator signature, while keeping stolen guarantor signatures
    // from voucher1.
    let mut voucher2 = voucher1.clone();
    let mut bad_tx = voucher2.transactions[0].clone();
    let shifted_dt =
        chrono::DateTime::parse_from_rfc3339(&bad_tx.t_time).unwrap() + Duration::seconds(1);
    bad_tx.t_time = shifted_dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

    let nonce_bytes = bs58::decode(&voucher2.voucher_nonce).into_vec().unwrap();
    let creator_prefix = identity.user_id.split(':').next().unwrap();
    let (genesis_secret, _) = derive_ephemeral_key_pair(
        &identity.signing_key,
        &nonce_bytes,
        "genesis",
        Some(creator_prefix),
    )
    .unwrap();
    bad_tx = resign_transaction_ext(
        bad_tx,
        &identity.signing_key,
        TRAP_NONE_PLACEHOLDER,
        Some(&genesis_secret),
    );
    voucher2.transactions[0] = bad_tx;

    let new_init_tx_hash = get_hash(to_canonical_json(&voucher2.transactions[0]).unwrap());
    let creator_sig = &mut voucher2.signatures[0];
    assert_eq!(creator_sig.role, "creator");
    creator_sig.signature_id = creator_sig
        .calculate_signature_id(&new_init_tx_hash)
        .unwrap();
    let re_sig = sign_ed25519(&identity.signing_key, creator_sig.signature_id.as_bytes());
    creator_sig.signature = bs58::encode(re_sig.to_bytes()).into_string();

    assert_ne!(voucher1.transactions[0].t_id, voucher2.transactions[0].t_id);

    let stolen_g1_sig_id = voucher1.signatures[1].signature_id.clone();
    match validate_voucher_against_standard(&voucher2, &standard) {
        Err(VoucherCoreError::Validation(ValidationError::InvalidSignatureId(ref sig_id)))
            if sig_id == &stolen_g1_sig_id => {}
        other => panic!(
            "Expected ValidationError::InvalidSignatureId for stolen guarantor signature g1 ('{}'), got: {:?}",
            stolen_g1_sig_id, other
        ),
    }
}

/// Attack invariant: `verify_signatures` accepts distinct keys (baseline) and rejects a
/// guarantor sharing the creator's public key under a different prefix with `DuplicateIdentityDetected`.
#[test]
fn test_reject_same_key_different_prefix() {
    set_signature_bypass(false);
    let (standard, standard_hash) = (BASE_STANDARD.0.clone(), BASE_STANDARD.1.clone());

    let identity = &ACTORS.issuer;
    let creator = human_money_core::models::profile::PublicProfile {
        id: Some(identity.user_id.clone()),
        ..Default::default()
    };
    let voucher_data = create_minuto_voucher_data(creator.clone());

    let mut voucher = human_money_core::models::voucher::Voucher::create_with_key(
        voucher_data,
        &standard,
        &standard_hash,
        &identity.signing_key,
    )
    .unwrap();

    let g1 = &ACTORS.guarantor1;
    let g2 = &ACTORS.guarantor2;
    voucher.signatures.push(create_guarantor_signature(
        &voucher,
        g1,
        "G1",
        "guarantor",
        "1",
    ));
    voucher.signatures.push(create_guarantor_signature(
        &voucher,
        g2,
        "G2",
        "guarantor",
        "2",
    ));
    validate_voucher_against_standard(&voucher, &standard)
        .expect("distinct creator/guarantor keys baseline must pass");

    voucher.signatures.pop();
    let mut fake_g2 = identity.clone();
    fake_g2.identity.user_id = human_money_core::services::crypto::create_user_id(
        &fake_g2.identity.public_key,
        Some("private-fake"),
    )
    .unwrap();

    voucher.signatures.push(create_guarantor_signature(
        &voucher,
        &fake_g2,
        "G2",
        "guarantor",
        "2",
    ));

    match validate_voucher_against_standard(&voucher, &standard) {
        Err(VoucherCoreError::Validation(ValidationError::DuplicateIdentityDetected {
            ref signer_id,
        })) if signer_id == &fake_g2.identity.user_id => {}
        other => panic!(
            "Expected ValidationError::DuplicateIdentityDetected for '{}', got {:?}",
            fake_g2.identity.user_id, other
        ),
    }
}

/// Attack invariant: `verify_signatures` accepts distinct guarantor keys (baseline) and
/// rejects a second guarantor reusing the first guarantor's public key under a different
/// prefix with `DuplicateIdentityDetected`.
#[test]
fn test_reject_two_guarantors_same_key() {
    set_signature_bypass(false);
    let (standard, standard_hash) = (BASE_STANDARD.0.clone(), BASE_STANDARD.1.clone());

    let identity = &ACTORS.issuer;
    let creator = human_money_core::models::profile::PublicProfile {
        id: Some(identity.user_id.clone()),
        ..Default::default()
    };
    let voucher_data = create_minuto_voucher_data(creator.clone());

    let mut voucher = human_money_core::models::voucher::Voucher::create_with_key(
        voucher_data,
        &standard,
        &standard_hash,
        &identity.signing_key,
    )
    .unwrap();

    let g1 = &ACTORS.guarantor1;
    let g2 = &ACTORS.guarantor2;
    voucher.signatures.push(create_guarantor_signature(
        &voucher,
        g1,
        "G1",
        "guarantor",
        "1",
    ));
    voucher.signatures.push(create_guarantor_signature(
        &voucher,
        g2,
        "G2",
        "guarantor",
        "2",
    ));
    validate_voucher_against_standard(&voucher, &standard)
        .expect("distinct guarantor keys baseline must pass");

    voucher.signatures.pop();
    let mut fake_g2 = g1.clone();
    fake_g2.identity.user_id = human_money_core::services::crypto::create_user_id(
        &fake_g2.identity.public_key,
        Some("private-fake"),
    )
    .unwrap();

    voucher.signatures.push(create_guarantor_signature(
        &voucher,
        &fake_g2,
        "G2",
        "guarantor",
        "2",
    ));

    match validate_voucher_against_standard(&voucher, &standard) {
        Err(VoucherCoreError::Validation(ValidationError::DuplicateIdentityDetected {
            ref signer_id,
        })) if signer_id == &fake_g2.identity.user_id => {}
        other => panic!(
            "Expected ValidationError::DuplicateIdentityDetected for '{}', got {:?}",
            fake_g2.identity.user_id, other
        ),
    }
}
