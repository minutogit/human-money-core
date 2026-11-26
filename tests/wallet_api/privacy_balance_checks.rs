// tests/wallet_api/privacy_balance_checks.rs

use human_money_core::VoucherStatus;
use human_money_core::models::profile::UserIdentity;
use human_money_core::models::voucher_standard_definition::{
    PrivacyMode, VoucherStandardDefinition,
};
use human_money_core::test_utils::{self, ACTORS, REGULAR_TEST_STANDARD};
use human_money_core::wallet::Wallet;
use human_money_core::wallet::types::{CreateBundleResult, MultiTransferRequest, SourceTransfer};
use std::collections::HashMap;

/// Helper function to configure a signed standard with a specific Privacy Mode
fn setup_standard(
    mode: PrivacyMode,
) -> (
    VoucherStandardDefinition,
    String,
    HashMap<String, VoucherStandardDefinition>,
) {
    let (standard_def, standard_hash) =
        test_utils::create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
            s.immutable.features.privacy_mode = mode;
        });

    let mut standards_map = HashMap::new();
    standards_map.insert(
        standard_def.immutable.identity.uuid.clone(),
        standard_def.clone(),
    );

    (standard_def, standard_hash, standards_map)
}

/// Helper to get active summaries
fn list_active(
    wallet: &Wallet,
    identity: &UserIdentity,
) -> Vec<human_money_core::wallet::VoucherSummary> {
    wallet.list_vouchers(Some(identity), None, Some(&[VoucherStatus::Active]), None)
}

/// Helper to get the total spendable balance for an identity
fn get_balance(wallet: &Wallet, identity: &UserIdentity) -> f64 {
    let active = list_active(wallet, identity);
    active
        .iter()
        .map(|v| v.current_amount.parse::<f64>().unwrap_or(0.0))
        .sum()
}

/// Helper to execute a single stealth split/transfer step and process it by the recipient.
fn send_stealth_step(
    sender: &mut Wallet,
    sender_id: &UserIdentity,
    recipient: &mut Wallet,
    recipient_id: &UserIdentity,
    standards_map: &HashMap<String, VoucherStandardDefinition>,
    local_instance_id: String,
    amount: &str,
) {
    let req = MultiTransferRequest {
        recipient_id: recipient_id.user_id.clone(),
        sources: vec![SourceTransfer {
            local_instance_id,
            amount_to_send: amount.to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: Some(true),
        wot_sync_json: None,
        contact_card_json: None,
    };
    let CreateBundleResult { bundle_bytes, .. } = sender
        .execute_multi_transfer_and_bundle(sender_id, standards_map, req, None)
        .expect("Stealth transfer failed");
    recipient
        .process_encrypted_transaction_bundle(recipient_id, &bundle_bytes, None, standards_map)
        .unwrap();
}

#[test]
fn test_deep_privacy_balance_calculation() {
    let (standard_def, _standard_hash, standards_map) = setup_standard(PrivacyMode::Stealth);
    let mut alice = test_utils::setup_in_memory_wallet(&ACTORS.alice.identity);
    let mut bob = test_utils::setup_in_memory_wallet(&ACTORS.bob.identity);
    let mut charlie = test_utils::setup_in_memory_wallet(&ACTORS.charlie.identity);
    let mut dave = test_utils::setup_in_memory_wallet(&ACTORS.david.identity);

    // Step 0: Alice creates a voucher for 1000.
    let start_id = test_utils::add_voucher_to_wallet(
        &mut alice,
        &ACTORS.alice.identity,
        "1000",
        &standard_def,
        true,
    )
    .expect("Voucher creation failed");
    assert!(!start_id.is_empty());
    assert_eq!(
        get_balance(&alice, &ACTORS.alice.identity),
        1000.0,
        "init Alice"
    );
    assert_eq!(get_balance(&bob, &ACTORS.bob.identity), 0.0, "init Bob");
    assert_eq!(
        get_balance(&charlie, &ACTORS.charlie.identity),
        0.0,
        "init Charlie"
    );
    assert_eq!(get_balance(&dave, &ACTORS.david.identity), 0.0, "init Dave");

    // Step 1: Alice sends 300 to Bob (Privacy Mode).
    let alice_source_id_1 = list_active(&alice, &ACTORS.alice.identity)
        .into_iter()
        .next()
        .unwrap()
        .local_instance_id;
    assert_eq!(alice_source_id_1, start_id);
    send_stealth_step(
        &mut alice,
        &ACTORS.alice.identity,
        &mut bob,
        &ACTORS.bob.identity,
        &standards_map,
        alice_source_id_1,
        "300",
    );
    assert_eq!(
        get_balance(&alice, &ACTORS.alice.identity),
        700.0,
        "step 1 Alice"
    );
    assert_eq!(get_balance(&bob, &ACTORS.bob.identity), 300.0, "step 1 Bob");
    assert_eq!(
        get_balance(&charlie, &ACTORS.charlie.identity),
        0.0,
        "step 1 Charlie"
    );
    assert_eq!(
        get_balance(&dave, &ACTORS.david.identity),
        0.0,
        "step 1 Dave"
    );

    // Step 2: Bob sends 100 of his 300 to Charlie.
    let bob_source_id = list_active(&bob, &ACTORS.bob.identity)
        .into_iter()
        .next()
        .unwrap()
        .local_instance_id;
    send_stealth_step(
        &mut bob,
        &ACTORS.bob.identity,
        &mut charlie,
        &ACTORS.charlie.identity,
        &standards_map,
        bob_source_id,
        "100",
    );
    assert_eq!(
        get_balance(&alice, &ACTORS.alice.identity),
        700.0,
        "step 2 Alice"
    );
    assert_eq!(get_balance(&bob, &ACTORS.bob.identity), 200.0, "step 2 Bob");
    assert_eq!(
        get_balance(&charlie, &ACTORS.charlie.identity),
        100.0,
        "step 2 Charlie"
    );
    assert_eq!(
        get_balance(&dave, &ACTORS.david.identity),
        0.0,
        "step 2 Dave"
    );

    // Step 3: Alice sends 250 of her remaining 700 to Dave.
    let alice_source_id_3 = list_active(&alice, &ACTORS.alice.identity)
        .into_iter()
        .find(|v| v.current_amount == "700.00")
        .expect("Alice must have her 700 voucher")
        .local_instance_id;
    send_stealth_step(
        &mut alice,
        &ACTORS.alice.identity,
        &mut dave,
        &ACTORS.david.identity,
        &standards_map,
        alice_source_id_3,
        "250",
    );
    assert_eq!(
        get_balance(&alice, &ACTORS.alice.identity),
        450.0,
        "step 3 Alice"
    );
    assert_eq!(get_balance(&bob, &ACTORS.bob.identity), 200.0, "step 3 Bob");
    assert_eq!(
        get_balance(&charlie, &ACTORS.charlie.identity),
        100.0,
        "step 3 Charlie"
    );
    assert_eq!(
        get_balance(&dave, &ACTORS.david.identity),
        250.0,
        "step 3 Dave"
    );

    // Step 4: Charlie sends his entire 100 to Dave (Full Transfer, no split).
    let charlie_source_id = list_active(&charlie, &ACTORS.charlie.identity)
        .into_iter()
        .next()
        .unwrap()
        .local_instance_id;
    send_stealth_step(
        &mut charlie,
        &ACTORS.charlie.identity,
        &mut dave,
        &ACTORS.david.identity,
        &standards_map,
        charlie_source_id,
        "100",
    );
    assert_eq!(
        get_balance(&alice, &ACTORS.alice.identity),
        450.0,
        "step 4 Alice"
    );
    assert_eq!(get_balance(&bob, &ACTORS.bob.identity), 200.0, "step 4 Bob");
    assert_eq!(
        get_balance(&charlie, &ACTORS.charlie.identity),
        0.0,
        "step 4 Charlie"
    );
    assert_eq!(
        get_balance(&dave, &ACTORS.david.identity),
        350.0,
        "step 4 Dave"
    );
}
