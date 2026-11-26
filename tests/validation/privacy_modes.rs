use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{
    ANONYMOUS_ID, NewVoucherData, Transaction, ValueDefinition, Voucher,
};
use human_money_core::models::voucher_standard_definition::{
    PrivacyMode, VoucherStandardDefinition,
};
use human_money_core::services::crypto::EphemeralKey;
use human_money_core::services::l2_gateway::extract_layer2_voucher_id;
use human_money_core::services::voucher_validation::validate_voucher_against_standard;
use human_money_core::test_utils::{
    ACTORS, REGULAR_TEST_STANDARD, create_custom_standard, derive_holder_key,
    resign_transaction_ext,
};

fn create_signed_voucher_for_mode(
    mode: PrivacyMode,
) -> (VoucherStandardDefinition, Voucher, EphemeralKey) {
    let (standard, standard_hash) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.features.privacy_mode = mode;
    });
    let alice = &ACTORS.alice;
    let base = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P4Y".to_string()),
            ..Default::default()
        },
        &standard,
        &standard_hash,
        &alice.identity.signing_key,
    )
    .expect("base voucher creation failed");
    let holder = derive_holder_key(&base, &alice.identity.signing_key);
    (standard, base, holder)
}

#[test]
fn test_public_mode_enforcement() {
    let (standard, base, holder) = create_signed_voucher_for_mode(PrivacyMode::Public);
    let alice = &ACTORS.alice;

    let voucher = Transaction::create(
        &base,
        &standard,
        &alice.user_id,
        &alice.identity.signing_key,
        holder.clone(),
        &ACTORS.bob.user_id,
        "100.00",
        Some(false),
    )
    .expect("valid public transfer must succeed")
    .0;

    validate_voucher_against_standard(&voucher, &standard)
        .expect("Public mode must accept valid signed transfer with sender_id");

    let l2_vid = extract_layer2_voucher_id(&voucher).expect("extract layer2_voucher_id");
    let mut missing_sender = voucher;
    let mut tx = missing_sender.transactions.pop().unwrap();
    tx.sender_id = None;
    tx.sender_identity_signature = None;
    missing_sender.transactions.push(resign_transaction_ext(
        tx,
        &alice.identity.signing_key,
        &l2_vid,
        Some(&holder),
    ));

    let res = validate_voucher_against_standard(&missing_sender, &standard);
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::PrivacyModeViolation { ref reason, .. }
            )) if reason.contains("Missing sender_id in 'public' mode")
        ),
        "Public mode must reject missing sender_id with PrivacyModeViolation, got: {res:?}"
    );
}

#[test]
fn test_private_mode_enforcement() {
    let (standard, base, holder) = create_signed_voucher_for_mode(PrivacyMode::Stealth);
    let alice = &ACTORS.alice;

    let voucher = Transaction::create(
        &base,
        &standard,
        &alice.user_id,
        &alice.identity.signing_key,
        holder.clone(),
        &ACTORS.bob.user_id,
        "100.00",
        Some(true),
    )
    .expect("valid stealth transfer must succeed")
    .0;

    validate_voucher_against_standard(&voucher, &standard)
        .expect("Stealth mode must accept valid anonymous transfer");

    let l2_vid = extract_layer2_voucher_id(&voucher).expect("extract layer2_voucher_id");
    let mut leaked_sender = voucher;
    let mut tx = leaked_sender.transactions.pop().unwrap();
    tx.sender_id = Some(alice.user_id.clone());
    leaked_sender.transactions.push(resign_transaction_ext(
        tx,
        &alice.identity.signing_key,
        &l2_vid,
        Some(&holder),
    ));

    let res = validate_voucher_against_standard(&leaked_sender, &standard);
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::PrivacyModeViolation { ref reason, .. }
            )) if reason.contains("Explicit sender_id in 'stealth' mode")
        ),
        "Stealth mode must reject cleartext sender_id with PrivacyModeViolation, got: {res:?}"
    );
}

#[test]
fn test_flexible_mode_hybrid_behavior() {
    let (standard, base, holder) = create_signed_voucher_for_mode(PrivacyMode::Flexible);
    let alice = &ACTORS.alice;

    // Hybrid case 1: Public sender + anonymous recipient (explicit privacy_mode = false)
    let v_pub = Transaction::create(
        &base,
        &standard,
        &alice.user_id,
        &alice.identity.signing_key,
        holder.clone(),
        &ACTORS.bob.user_id,
        "100.00",
        Some(false),
    )
    .expect("flexible public-sender transfer must succeed")
    .0;
    assert_eq!(
        v_pub.transactions[1].sender_id.as_deref(),
        Some(alice.user_id.as_str())
    );
    assert_eq!(v_pub.transactions[1].recipient_id, ANONYMOUS_ID);
    validate_voucher_against_standard(&v_pub, &standard)
        .expect("Flexible mode must accept public sender with anonymous recipient");

    // Hybrid case 2: Anonymous sender + anonymous recipient (explicit privacy_mode = true)
    let v_anon = Transaction::create(
        &base,
        &standard,
        &alice.user_id,
        &alice.identity.signing_key,
        holder.clone(),
        &ACTORS.bob.user_id,
        "100.00",
        Some(true),
    )
    .expect("flexible anonymous transfer must succeed")
    .0;
    assert_eq!(v_anon.transactions[1].sender_id, None);
    assert_eq!(v_anon.transactions[1].recipient_id, ANONYMOUS_ID);
    validate_voucher_against_standard(&v_anon, &standard)
        .expect("Flexible mode must accept anonymous sender with anonymous recipient");

    // Negative check: Flexible mode rejects cleartext recipient_id with PrivacyModeViolation
    let l2_vid = extract_layer2_voucher_id(&v_pub).expect("extract layer2_voucher_id");
    let mut leaked_recipient = v_pub;
    let mut tx = leaked_recipient.transactions.pop().unwrap();
    tx.recipient_id = ACTORS.bob.user_id.clone();
    leaked_recipient.transactions.push(resign_transaction_ext(
        tx,
        &alice.identity.signing_key,
        &l2_vid,
        Some(&holder),
    ));

    let res = validate_voucher_against_standard(&leaked_recipient, &standard);
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::PrivacyModeViolation { ref reason, .. }
            )) if reason.contains("recipient_id") && reason.contains("'flexible' mode")
        ),
        "Flexible mode must reject cleartext recipient_id with PrivacyModeViolation, got: {res:?}"
    );
}
