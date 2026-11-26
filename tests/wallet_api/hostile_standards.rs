// tests/wallet_api/hostile_standards.rs
// cargo test --test wallet_api_tests
//!
//! Contains tests that harden the system against hostile or logically inconsistent
//! voucher standard definitions.

use human_money_core::{
    NewVoucherData,
    models::{profile::PublicProfile, voucher::ValueDefinition},
    test_utils::{self, ACTORS, REGULAR_TEST_STANDARD, create_custom_standard},
};
use tempfile::tempdir;

/// Test 1.1: Ensures that a transfer fails when the transaction type
/// (`split`) is not allowed according to the standard.
#[test]
fn test_disallowed_transaction_type() {
    // 1. ARRANGE: Create standard that prohibits "split"
    let (hostile_standard, _) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.features.allow_partial_transfers = false;
    });
    let hostile_standard_toml = toml::to_string(&hostile_standard).unwrap();

    let dir = tempdir().unwrap();
    let password = "password";
    let (mut service, _) =
        test_utils::setup_service_with_profile(dir.path(), &ACTORS.alice, "Test User", password);
    let user_id = service
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let voucher = service
        .create_new_voucher(
            &hostile_standard_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(user_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100".to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
            Some(password),
        )
        .unwrap();
    let local_id = service
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap()[0]
        .local_instance_id
        .clone();
    assert_eq!(
        voucher.voucher_standard.uuid,
        hostile_standard.immutable.identity.uuid
    );

    // 2. ACT: Attempt a split transfer
    let request = human_money_core::wallet::MultiTransferRequest {
        recipient_id: ACTORS.recipient1.identity.user_id.clone(),
        sources: vec![human_money_core::wallet::SourceTransfer {
            local_instance_id: local_id.clone(),
            amount_to_send: "40".to_string(), // Partial amount -> "split"
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };

    let mut standards_toml = std::collections::HashMap::new();
    standards_toml.insert(
        hostile_standard.immutable.identity.uuid.clone(),
        hostile_standard_toml.clone(),
    );

    let result = service.create_transfer_bundle(request, &standards_toml, None, Some(password));

    // 3. ASSERT: Operation must fail with VoucherPartialTransferNotAllowed
    let Err(err) = result else {
        panic!("Partial transfer on non-split standard must fail, got Ok");
    };
    assert!(
        matches!(
            err,
            human_money_core::VoucherCoreError::VoucherPartialTransferNotAllowed
        ),
        "Expected VoucherPartialTransferNotAllowed, got: {err:?}"
    );
    assert!(
        err.to_string().contains("allow partial transfers"),
        "Error message should indicate that 'split' is not allowed. Got: {}",
        err
    );
}

/// Test 1.2: Ensures that creating a voucher fails when the
/// specified validity duration exceeds the maximum duration defined in the standard.
#[test]
fn test_violation_of_max_creation_validity() {
    // 1. ARRANGE: Create standard with maximum validity of 1 year
    let (hostile_standard, _) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.issuance.validity_duration_range = vec!["P0M".to_string(), "P1Y".to_string()];
    });
    let hostile_standard_toml = toml::to_string(&hostile_standard).unwrap();

    let dir = tempdir().unwrap();
    let password = "password";
    let (mut service, _) =
        test_utils::setup_service_with_profile(dir.path(), &ACTORS.alice, "Test User", password);
    let user_id = service
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    // 2. ACT: Attempt to create a voucher with validity of 2 years
    let result = service.create_new_voucher(
        &hostile_standard_toml,
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(user_id),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".to_string()), // Longer than allowed
            ..Default::default()
        },
        Some(password),
    );

    // 3. ASSERT: Operation must fail with InvalidValidityDuration
    let Err(err) = result else {
        panic!("Creating P2Y voucher on P1Y max standard must fail, got Ok");
    };
    assert!(
        matches!(
            err,
            human_money_core::VoucherCoreError::InvalidValidityDuration(_)
        ),
        "Expected InvalidValidityDuration, got: {err:?}"
    );
    assert!(
        err.to_string()
            .contains("exceeds the maximum allowed standard validity"),
        "Error message should indicate that validity is too long. Got: {}",
        err
    );
}
