// tests/core_logic/math.rs
// cargo test --test core_logic_tests

//! # Integration test for numerical robustness of transactions
//!
//! This test suite verifies the correct arithmetic processing
//! of `Decimal` values in the `create_transaction` function.
//!
//! ## Covered scenarios:
//!
//! - **Integer transactions:** Correct subtraction and scaling.
//! - **Decimal transactions:** Processing with maximum and lower precision.
//! - **Mixed transactions:** Correct arithmetic during interactions between
//!   integer and decimal balances.
//! - **Rule compliance:** Ensuring that the `amount_decimal_places` rule
//!   of the standard is applied correctly (scaling and validation).
//! - **Error case:** Rejection of transactions whose amount exceeds precision
//!   allowed by the standard.
//! - **Full transfer:** Correct creation of a transaction without remaining amount
//!   when the entire balance is transferred.

use human_money_core::test_utils::{
    ACTORS, REGULAR_TEST_STANDARD, create_custom_standard, derive_recipient_holder_key,
};
use human_money_core::{
    // Structs/Enums from the crate root (or re-exported there)
    NewVoucherData,
    VoucherCoreError,
    // Structs from specific modules
    models::voucher::ValueDefinition,
    services::voucher_validation::validate_voucher_against_standard,
};
use rust_decimal_macros::dec;

// --- TEST CASES ---

fn setup_scaled_public_voucher() -> (
    human_money_core::models::voucher_standard_definition::VoucherStandardDefinition,
    human_money_core::models::voucher::Voucher,
) {
    let (standard, standard_hash) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.features.amount_decimal_places = 4;
        s.immutable.features.privacy_mode =
            human_money_core::models::voucher_standard_definition::PrivacyMode::Public;
    });
    let alice = &ACTORS.alice;
    let voucher_data = NewVoucherData {
        creator_profile: human_money_core::models::profile::PublicProfile {
            id: Some(alice.user_id.to_owned()),
            ..Default::default()
        },
        nominal_value: ValueDefinition {
            amount: "100".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let voucher = human_money_core::models::voucher::Voucher::create_with_key(
        voucher_data,
        &standard,
        &standard_hash,
        &alice.signing_key,
    )
    .unwrap();
    validate_voucher_against_standard(&voucher, &standard).unwrap();
    let alice_bal = voucher
        .spendable_balance_for_user(&alice.user_id, &standard, None)
        .unwrap();
    let bob_bal = voucher
        .spendable_balance_for_user(&ACTORS.bob.user_id, &standard, None)
        .unwrap();
    assert_eq!(alice_bal, dec!(100));
    assert_eq!(bob_bal, dec!(0));
    (standard, voucher)
}

#[test]
fn test_chained_transaction_math_and_scaling() {
    let (standard_obj, mut current_voucher) = setup_scaled_public_voucher();
    let standard = &standard_obj;
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;

    // --- 2. CASE: INTEGER SPLIT FROM INTEGER BALANCE ---
    // Alice (100) sends "40" to Bob.
    let holder_key =
        human_money_core::test_utils::derive_holder_key(&current_voucher, &alice.signing_key);
    let (v, secrets_1) = human_money_core::models::voucher::Transaction::create(
        &current_voucher,
        standard,
        &alice.user_id,
        &alice.signing_key,
        &holder_key, // Init->Tx1
        &bob.user_id,
        "40",
        None,
    )
    .unwrap();
    current_voucher = v;

    validate_voucher_against_standard(&current_voucher, standard).unwrap();
    assert_eq!(
        current_voucher
            .spendable_balance_for_user(&alice.user_id, standard, None)
            .unwrap(),
        dec!(60)
    );
    assert_eq!(
        current_voucher
            .spendable_balance_for_user(&bob.user_id, standard, None)
            .unwrap(),
        dec!(40)
    );
    let tx1 = current_voucher.transactions.last().unwrap();
    assert_eq!(tx1.amount, "40.0000"); // Correctly scaled
    assert_eq!(tx1.sender_remaining_amount, Some("60.0000".to_string()));

    // --- 3. CASE: DECIMAL SPLIT (MAX PRECISION) FROM INTEGER BALANCE ---
    // Alice (60) sends "10.1234" to Bob.
    // Use change seed from Tx1 for Tx2
    let change_seed_1 = secrets_1
        .change_seed
        .as_deref()
        .expect("Tx1 should have change");
    let change_key_1 = derive_recipient_holder_key(&alice.identity, change_seed_1);

    let (v, secrets_2) = human_money_core::models::voucher::Transaction::create(
        &current_voucher,
        standard,
        &alice.user_id,
        &alice.signing_key,
        &change_key_1,
        &bob.user_id,
        "10.1234",
        None,
    )
    .unwrap();
    current_voucher = v;
    validate_voucher_against_standard(&current_voucher, standard).unwrap();
    assert_eq!(
        current_voucher
            .spendable_balance_for_user(&alice.user_id, standard, None)
            .unwrap(),
        dec!(49.8766)
    );
    assert_eq!(
        current_voucher
            .spendable_balance_for_user(&bob.user_id, standard, None)
            .unwrap(),
        dec!(10.1234) // Balance is only the amount of the last transaction
    );

    // --- 4. CASE: INTEGER SPLIT FROM DECIMAL BALANCE ---
    // Alice (49.8766) sends "9" to Bob.
    // Use change seed from Tx2 for Tx3
    let change_seed_2 = secrets_2
        .change_seed
        .as_deref()
        .expect("Tx2 should have change");
    let change_key_2 = derive_recipient_holder_key(&alice.identity, change_seed_2);

    let (v, secrets_3) = human_money_core::models::voucher::Transaction::create(
        &current_voucher,
        standard,
        &alice.user_id,
        &alice.signing_key,
        &change_key_2,
        &bob.user_id,
        "9",
        None,
    )
    .unwrap();
    current_voucher = v;
    validate_voucher_against_standard(&current_voucher, standard).unwrap();
    assert_eq!(
        current_voucher
            .spendable_balance_for_user(&alice.user_id, standard, None)
            .unwrap(),
        dec!(40.8766)
    );
    assert_eq!(
        current_voucher
            .spendable_balance_for_user(&bob.user_id, standard, None)
            .unwrap(),
        dec!(9.0000) // Balance is only the amount of the last transaction
    );
    let tx3 = current_voucher.transactions.last().unwrap();
    assert_eq!(tx3.amount, "9.0000"); // Correctly scaled

    let _ = secrets_3;
}

#[test]
fn test_chained_fewer_decimals_and_full_transfer() {
    let (standard_obj, voucher) = setup_scaled_public_voucher();
    let standard = &standard_obj;
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let holder_key = human_money_core::test_utils::derive_holder_key(&voucher, &alice.signing_key);

    // Seed Alice with 40.8766 change by sending 59.1234
    let (v, secrets_seed) = human_money_core::models::voucher::Transaction::create(
        &voucher,
        standard,
        &alice.user_id,
        &alice.signing_key,
        &holder_key,
        &bob.user_id,
        "59.1234",
        None,
    )
    .unwrap();

    // --- 5. CASE: SPLIT WITH FEWER DECIMAL PLACES THAN ALLOWED ---
    // Alice (40.8766) sends "0.87" (2 instead of 4 decimal places) to Bob.
    let change_seed_3 = secrets_seed
        .change_seed
        .as_deref()
        .expect("Seed tx should have change");
    let change_key_3 = derive_recipient_holder_key(&alice.identity, change_seed_3);

    let (current_voucher, secrets_4) = human_money_core::models::voucher::Transaction::create(
        &v,
        standard,
        &alice.user_id,
        &alice.signing_key,
        &change_key_3,
        &bob.user_id,
        "0.87",
        None,
    )
    .unwrap();
    validate_voucher_against_standard(&current_voucher, standard).unwrap();
    assert_eq!(
        current_voucher
            .spendable_balance_for_user(&alice.user_id, standard, None)
            .unwrap(),
        dec!(40.0066)
    );
    assert_eq!(
        current_voucher
            .spendable_balance_for_user(&bob.user_id, standard, None)
            .unwrap(),
        dec!(0.8700)
    );
    let tx4 = current_voucher.transactions.last().unwrap();
    assert_eq!(tx4.amount, "0.8700");

    // --- 6. CASE: FULL TRANSFER OF REMAINING BALANCE ---
    // Alice (40.0066) sends her complete remaining balance "40.0066" to Bob.
    let change_seed_4 = secrets_4
        .change_seed
        .as_deref()
        .expect("Tx4 should have change");
    let change_key_4 = derive_recipient_holder_key(&alice.identity, change_seed_4);

    let (final_voucher, _secrets_5) = human_money_core::models::voucher::Transaction::create(
        &current_voucher,
        standard,
        &alice.user_id,
        &alice.signing_key,
        &change_key_4,
        &bob.user_id,
        "40.0066",
        None,
    )
    .unwrap();
    validate_voucher_against_standard(&final_voucher, standard).unwrap();
    assert_eq!(
        final_voucher
            .spendable_balance_for_user(&alice.user_id, standard, None)
            .unwrap(),
        dec!(0)
    );
    assert_eq!(
        final_voucher
            .spendable_balance_for_user(&bob.user_id, standard, None)
            .unwrap(),
        dec!(40.0066)
    );
    let tx5 = final_voucher.transactions.last().unwrap();
    assert_eq!(tx5.t_type, "transfer");
    assert!(tx5.sender_remaining_amount.is_none());
    assert_eq!(tx5.amount, "40.0066");
}

#[test]
fn test_chained_return_transactions_from_recipient() {
    let (standard_obj, voucher) = setup_scaled_public_voucher();
    let standard = &standard_obj;
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let holder_key = human_money_core::test_utils::derive_holder_key(&voucher, &alice.signing_key);
    let (v_bob, secrets_to_bob) = human_money_core::models::voucher::Transaction::create(
        &voucher,
        standard,
        &alice.user_id,
        &alice.signing_key,
        &holder_key,
        &bob.user_id,
        "40.0066",
        None,
    )
    .unwrap();
    validate_voucher_against_standard(&v_bob, standard).unwrap();
    let bob_key = derive_recipient_holder_key(&bob.identity, &secrets_to_bob.recipient_seed);
    let (mut ret_voucher, secrets_6) = human_money_core::models::voucher::Transaction::create(
        &v_bob,
        standard,
        &bob.user_id,
        &bob.signing_key,
        &bob_key,
        &alice.user_id,
        "10",
        None,
    )
    .unwrap();
    validate_voucher_against_standard(&ret_voucher, standard).unwrap();
    assert_eq!(
        ret_voucher
            .spendable_balance_for_user(&bob.user_id, standard, None)
            .unwrap(),
        dec!(30.0066)
    );
    assert_eq!(
        ret_voucher
            .spendable_balance_for_user(&alice.user_id, standard, None)
            .unwrap(),
        dec!(10.0000)
    );
    let bob_change_key = derive_recipient_holder_key(
        &bob.identity,
        secrets_6
            .change_seed
            .as_deref()
            .expect("Tx must have change"),
    );
    ret_voucher = human_money_core::models::voucher::Transaction::create(
        &ret_voucher,
        standard,
        &bob.user_id,
        &bob.signing_key,
        &bob_change_key,
        &alice.user_id,
        "0.0066",
        None,
    )
    .unwrap()
    .0;
    validate_voucher_against_standard(&ret_voucher, standard).unwrap();
    assert_eq!(
        ret_voucher
            .spendable_balance_for_user(&bob.user_id, standard, None)
            .unwrap(),
        dec!(30.0000)
    );
    assert_eq!(
        ret_voucher
            .spendable_balance_for_user(&alice.user_id, standard, None)
            .unwrap(),
        dec!(0.0066)
    );
}

#[test]
fn test_transaction_fails_on_excess_precision() {
    // --- SETUP ---
    // Re-signed mutated clone (see AUDIT-M03-010 note above).
    let (standard_obj, standard_hash_val) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.features.amount_decimal_places = 4;
        s.immutable.features.privacy_mode =
            human_money_core::models::voucher_standard_definition::PrivacyMode::Public;
    });
    let standard = &standard_obj;
    let standard_hash = &standard_hash_val;
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;

    let alice_creator_info = human_money_core::models::profile::PublicProfile {
        id: Some(alice.user_id.clone()),
        ..Default::default()
    };
    let voucher_data = NewVoucherData {
        creator_profile: alice_creator_info,
        nominal_value: ValueDefinition {
            amount: "100".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };

    let voucher = human_money_core::models::voucher::Voucher::create_with_key(
        voucher_data,
        standard,
        standard_hash,
        &alice.signing_key,
    )
    .unwrap();

    // --- ACTION & VERIFICATION ---
    // Alice attempts to send "0.12345" (5 decimal places), but only 4 are allowed.
    let result = human_money_core::models::voucher::Transaction::create(
        &voucher,
        standard,
        &alice.user_id,
        &alice.signing_key,
        &alice.signing_key,
        &bob.user_id,
        "0.12345",
        None,
    );

    let err = result.expect_err("5 decimal places must fail against 4-decimal standard");
    assert!(
        matches!(
            err,
            VoucherCoreError::AmountPrecisionExceeded {
                allowed: 4,
                found: 5
            }
        ),
        "Expected AmountPrecisionExceeded(4, 5), got {err:?}"
    );
    assert!(
        err.to_string().contains("Allowed: 4, Found: 5"),
        "Error string must preserve precision counts: {err}"
    );
}
