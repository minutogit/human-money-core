// tests/wallet_api/local_ids.rs
// cargo test --test wallet_api_tests wallet_api::local_ids
//!
//! Verifies the logic for computing local voucher instance IDs.
//! These IDs must be path-dependent and owner-specific to
//! prevent collisions in splits and bounce-backs.

use bs58;
use human_money_core::NewVoucherData;
use human_money_core::VoucherCoreError;
use human_money_core::Wallet;
use human_money_core::models::{profile::PublicProfile, voucher::ValueDefinition};
use human_money_core::test_utils::{self, ACTORS};

#[test]
fn test_correct_id_after_split_and_uniqueness() {
    let (_, _, alice, bob, voucher_after_split, _) = test_utils::setup_voucher_with_one_tx();
    let split_tx = voucher_after_split.transactions.last().unwrap();

    let alice_local_id =
        Wallet::calculate_local_instance_id(&voucher_after_split, &alice.user_id).unwrap();
    let bob_local_id =
        Wallet::calculate_local_instance_id(&voucher_after_split, &bob.user_id).unwrap();

    let expected_alice_id = human_money_core::services::crypto::get_hash(format!(
        "{}{}{}",
        voucher_after_split.voucher_id, split_tx.t_id, alice.user_id
    ));
    let expected_bob_id = human_money_core::services::crypto::get_hash(format!(
        "{}{}{}",
        voucher_after_split.voucher_id, split_tx.t_id, bob.user_id
    ));

    assert_eq!(alice_local_id, expected_alice_id);
    assert_eq!(bob_local_id, expected_bob_id);
    assert_ne!(alice_local_id, bob_local_id);
}

#[test]
fn test_path_dependency_long_chain() {
    let (standard, _, _, bob, voucher_after_tx1, secrets) = test_utils::setup_voucher_with_one_tx();
    let charlie = &ACTORS.charlie;

    let bob_ephemeral_key = test_utils::derive_recipient_holder_key(bob, &secrets.recipient_seed);

    let (voucher_after_tx2, _) = human_money_core::models::voucher::Transaction::create(
        &voucher_after_tx1,
        standard,
        &bob.user_id,
        &bob.signing_key,
        &bob_ephemeral_key,
        &charlie.user_id,
        "40.00",
        None,
    )
    .unwrap();
    let final_tx = voucher_after_tx2.transactions.last().unwrap();

    let charlie_local_id =
        Wallet::calculate_local_instance_id(&voucher_after_tx2, &charlie.user_id).unwrap();

    let expected_charlie_id = human_money_core::services::crypto::get_hash(format!(
        "{}{}{}",
        voucher_after_tx2.voucher_id, final_tx.t_id, charlie.user_id
    ));
    assert_eq!(charlie_local_id, expected_charlie_id);
}

#[test]
fn test_path_dependency_bounce_back() {
    let (standard, _, alice, bob, voucher_after_tx1, secrets) =
        test_utils::setup_voucher_with_one_tx();

    let bob_ephemeral_key = test_utils::derive_recipient_holder_key(bob, &secrets.recipient_seed);

    let (voucher_after_tx2, _) = human_money_core::models::voucher::Transaction::create(
        &voucher_after_tx1,
        standard,
        &bob.user_id,
        &bob.signing_key,
        &bob_ephemeral_key,
        &alice.user_id,
        "40.00",
        None,
    )
    .unwrap();
    let final_tx = voucher_after_tx2.transactions.last().unwrap();

    let alice_final_local_id =
        Wallet::calculate_local_instance_id(&voucher_after_tx2, &alice.user_id).unwrap();

    let expected_alice_id = human_money_core::services::crypto::get_hash(format!(
        "{}{}{}",
        voucher_after_tx2.voucher_id, final_tx.t_id, alice.user_id
    ));
    assert_eq!(alice_final_local_id, expected_alice_id);
}

#[test]
fn test_correct_id_for_archived_state() {
    let (standard, _, alice, bob, initial_voucher, secrets) =
        test_utils::setup_voucher_with_one_tx();

    let alice_change_seed = secrets
        .change_seed
        .as_deref()
        .expect("Alice should have received change from split");
    let alice_change_key_bytes = bs58::decode(alice_change_seed).into_vec().unwrap();
    let alice_ephemeral_key = human_money_core::services::crypto::derive_owned_ephemeral_key(
        &alice.signing_key,
        &alice_change_key_bytes.try_into().unwrap(),
    )
    .unwrap();

    let (voucher_after_full_transfer, _) = human_money_core::models::voucher::Transaction::create(
        &initial_voucher,
        standard,
        &alice.user_id,
        &alice.signing_key,
        &alice_ephemeral_key,
        &bob.user_id,
        "60.00",
        None,
    )
    .unwrap();
    let final_tx = voucher_after_full_transfer.transactions.last().unwrap();

    let alice_archived_id =
        Wallet::calculate_local_instance_id(&voucher_after_full_transfer, &alice.user_id).unwrap();

    let expected_alice_id = human_money_core::services::crypto::get_hash(format!(
        "{}{}{}",
        voucher_after_full_transfer.voucher_id, final_tx.t_id, alice.user_id
    ));
    assert_eq!(alice_archived_id, expected_alice_id);
}

#[test]
fn test_error_when_user_has_no_balance_or_history() {
    // We use an explicitly public standard here so DIDs can be compared.
    let (standard, standard_hash) = (
        &test_utils::REGULAR_TEST_STANDARD.0,
        &test_utils::REGULAR_TEST_STANDARD.1,
    );
    let mut public_standard = standard.clone();
    public_standard.immutable.features.privacy_mode =
        human_money_core::models::voucher_standard_definition::PrivacyMode::Public;

    let creator = &test_utils::ACTORS.alice.identity;
    let voucher_data = NewVoucherData {
        creator_profile: PublicProfile {
            id: Some(creator.user_id.clone()),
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
        &public_standard,
        standard_hash,
        &creator.signing_key,
    )
    .unwrap();

    let charlie = &ACTORS.charlie;

    let Err(VoucherCoreError::VoucherOwnershipNotFound(msg)) =
        Wallet::calculate_local_instance_id(&voucher, &charlie.user_id)
    else {
        panic!("expected VoucherOwnershipNotFound for Charlie who has no history");
    };
    assert!(msg.contains(&charlie.user_id), "missing user_id in: {msg}");
    assert!(
        msg.contains(&voucher.voucher_id),
        "missing voucher_id in: {msg}"
    );
}
