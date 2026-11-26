// tests/core_logic/privacy_modes.rs
// cargo test --test core_logic_tests privacy_modes

use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::voucher::{ANONYMOUS_ID, NewVoucherData, Transaction, Voucher};
use human_money_core::models::voucher_standard_definition::{
    PrivacyMode, VoucherStandardDefinition,
};
use human_money_core::services::voucher_validation;
use human_money_core::test_utils::{self, ACTORS, REGULAR_TEST_STANDARD};

// --- Helper: Create cryptographically valid voucher + spend under specific privacy mode ---
fn create_privacy_test_voucher(mode: PrivacyMode) -> (Voucher, VoucherStandardDefinition) {
    let (standard, std_hash) = test_utils::create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.features.privacy_mode = mode;
    });
    let data = NewVoucherData {
        creator_profile: human_money_core::models::profile::PublicProfile {
            id: Some(ACTORS.issuer.user_id.to_owned()),
            ..Default::default()
        },
        nominal_value: human_money_core::models::voucher::ValueDefinition {
            amount: "100.00".to_string(),
            ..Default::default()
        },
        validity_duration: Some("P1Y".to_string()),
        ..Default::default()
    };
    let voucher =
        Voucher::create_with_key(data, &standard, &std_hash, &ACTORS.issuer.signing_key).unwrap();
    (voucher, standard)
}

fn create_spent_privacy_voucher(
    mode: PrivacyMode,
    use_privacy: Option<bool>,
) -> (Voucher, VoucherStandardDefinition) {
    let (voucher, standard) = create_privacy_test_voucher(mode);
    let holder_key = test_utils::derive_holder_key(&voucher, &ACTORS.issuer.signing_key);
    let (spent, _) = Transaction::create(
        &voucher,
        &standard,
        &ACTORS.issuer.user_id,
        &ACTORS.issuer.signing_key,
        &holder_key,
        &ACTORS.alice.user_id,
        "10.00",
        use_privacy,
    )
    .expect("valid transaction creation must succeed");
    voucher_validation::validate_voucher_against_standard(&spent, &standard)
        .expect("untampered spent voucher baseline must pass validation");
    (spent, standard)
}

#[test]
fn test_privacy_mode_public_success() {
    human_money_core::set_signature_bypass(false);
    let (spent, standard) = create_spent_privacy_voucher(PrivacyMode::Public, Some(false));
    let tx = &spent.transactions[1];
    assert_eq!(
        tx.sender_id.as_deref(),
        Some(ACTORS.issuer.user_id.as_str())
    );
    assert_eq!(tx.recipient_id, ACTORS.alice.user_id);
    assert!(
        voucher_validation::validate_voucher_against_standard(&spent, &standard).is_ok(),
        "valid public transaction must pass full validation"
    );
}

#[test]
fn test_privacy_mode_public_fails_missing_sender() {
    human_money_core::set_signature_bypass(false);
    let (mut voucher, standard) = create_spent_privacy_voucher(PrivacyMode::Public, Some(false));
    voucher.transactions[1].sender_id = None;

    let result = voucher_validation::validate_voucher_against_standard(&voucher, &standard);
    assert!(
        matches!(result, Err(VoucherCoreError::Validation(ValidationError::PrivacyModeViolation { ref reason, .. })) if reason.contains("Missing sender_id")),
        "Should fail due to missing sender_id in public mode, got {result:?}"
    );
}

#[test]
fn test_privacy_mode_public_fails_anonymous_recipient() {
    human_money_core::set_signature_bypass(false);
    let (mut voucher, standard) = create_spent_privacy_voucher(PrivacyMode::Public, Some(false));
    voucher.transactions[1].recipient_id = ANONYMOUS_ID.to_string();

    let result = voucher_validation::validate_voucher_against_standard(&voucher, &standard);
    assert!(
        matches!(result, Err(VoucherCoreError::Validation(ValidationError::PrivacyModeViolation { ref reason, .. })) if reason.contains("Anonymous recipient_id")),
        "Should fail due to anonymous recipient in public mode, got {result:?}"
    );
}

#[test]
fn test_privacy_mode_stealth_success() {
    human_money_core::set_signature_bypass(false);
    let (spent, standard) = create_spent_privacy_voucher(PrivacyMode::Stealth, Some(true));
    let tx = &spent.transactions[1];
    assert_eq!(tx.sender_id, None);
    assert_eq!(tx.recipient_id, ANONYMOUS_ID);
    assert!(
        voucher_validation::validate_voucher_against_standard(&spent, &standard).is_ok(),
        "valid stealth transaction must pass full validation"
    );
}

#[test]
fn test_privacy_mode_stealth_fails_with_sender_id() {
    human_money_core::set_signature_bypass(false);
    let (mut voucher, standard) = create_spent_privacy_voucher(PrivacyMode::Stealth, Some(true));
    voucher.transactions[1].sender_id = Some("did:example:123".to_string());

    let result = voucher_validation::validate_voucher_against_standard(&voucher, &standard);
    assert!(
        matches!(result, Err(VoucherCoreError::Validation(ValidationError::PrivacyModeViolation { ref reason, .. })) if reason.contains("Explicit sender_id")),
        "Should fail if sender_id is present in stealth mode, got {result:?}"
    );
}

#[test]
fn test_privacy_mode_stealth_fails_with_did_recipient() {
    human_money_core::set_signature_bypass(false);
    let (mut voucher, standard) = create_spent_privacy_voucher(PrivacyMode::Stealth, Some(true));
    voucher.transactions[1].recipient_id = "did:key:zABC".to_string();

    let result = voucher_validation::validate_voucher_against_standard(&voucher, &standard);
    assert!(
        matches!(result, Err(VoucherCoreError::Validation(ValidationError::PrivacyModeViolation { ref reason, .. })) if reason.contains("Non-anonymous recipient_id")),
        "Should fail if recipient is NOT anonymous in stealth mode, got {result:?}"
    );
}

#[test]
fn test_privacy_mode_flexible_requires_anonymous_recipient() {
    human_money_core::set_signature_bypass(false);
    let (mut voucher, standard) = create_spent_privacy_voucher(PrivacyMode::Flexible, Some(false));
    voucher.transactions[1].recipient_id = "did:example:recipient".to_string();

    let result = voucher_validation::validate_voucher_against_standard(&voucher, &standard);
    assert!(
        matches!(result, Err(VoucherCoreError::Validation(ValidationError::PrivacyModeViolation { ref reason, .. })) if reason.contains("Identity leak detected")),
        "Flexible mode must forbid plaintext recipients, got {result:?}"
    );
}

#[test]
fn test_privacy_mode_flexible_success_with_anonymous_recipient() {
    human_money_core::set_signature_bypass(false);
    let (public_sender_tx, standard) =
        create_spent_privacy_voucher(PrivacyMode::Flexible, Some(false));
    assert_eq!(
        public_sender_tx.transactions[1].sender_id.as_deref(),
        Some(ACTORS.issuer.user_id.as_str())
    );
    assert_eq!(public_sender_tx.transactions[1].recipient_id, ANONYMOUS_ID);
    assert!(
        voucher_validation::validate_voucher_against_standard(&public_sender_tx, &standard).is_ok(),
        "Flexible mode with explicit sender and anonymous recipient must pass"
    );

    let (private_sender_tx, _) = create_spent_privacy_voucher(PrivacyMode::Flexible, Some(true));
    assert_eq!(private_sender_tx.transactions[1].sender_id, None);
    assert_eq!(private_sender_tx.transactions[1].recipient_id, ANONYMOUS_ID);
    assert!(
        voucher_validation::validate_voucher_against_standard(&private_sender_tx, &standard)
            .is_ok(),
        "Flexible mode with hidden sender and anonymous recipient must also pass"
    );
}

#[test]
fn test_privacy_mode_public_fails_explicit_anonymous_sender() {
    human_money_core::set_signature_bypass(false);
    let (mut voucher, standard) = create_spent_privacy_voucher(PrivacyMode::Public, Some(false));
    voucher.transactions[1].sender_id = Some(ANONYMOUS_ID.to_string());

    let result = voucher_validation::validate_voucher_against_standard(&voucher, &standard);
    assert!(
        matches!(result, Err(VoucherCoreError::Validation(ValidationError::PrivacyModeViolation { ref reason, .. })) if reason.contains("Explicit anonymous sender_id")),
        "Public mode must reject explicit anonymous sender_id, got {result:?}"
    );
}

#[test]
fn test_privacy_mode_flexible_fails_explicit_anonymous_sender() {
    human_money_core::set_signature_bypass(false);
    let (mut voucher, standard) = create_spent_privacy_voucher(PrivacyMode::Flexible, Some(false));
    voucher.transactions[1].sender_id = Some(ANONYMOUS_ID.to_string());

    let result = voucher_validation::validate_voucher_against_standard(&voucher, &standard);
    assert!(
        matches!(result, Err(VoucherCoreError::Validation(ValidationError::PrivacyModeViolation { ref reason, .. })) if reason.contains("Explicit anonymous sender_id")),
        "Flexible mode must reject explicit anonymous sender_id, got {result:?}"
    );
}
