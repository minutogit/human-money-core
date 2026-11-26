use human_money_core::error::ValidationError;
use human_money_core::models::profile::PublicProfile;
use human_money_core::test_utils::{
    ACTORS, REGULAR_TEST_STANDARD, create_minuto_voucher_data, derive_recipient_holder_key,
};
use human_money_core::{VoucherCoreError, validate_voucher_against_standard};

#[test]
fn test_init_transfer_split_chain() {
    // 1. INIT: Create Voucher (Alice)
    // ----------------------------
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let charlie = &ACTORS.charlie;

    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);

    let creator = PublicProfile {
        id: Some(alice.user_id.clone()),
        ..Default::default()
    };
    let mut voucher_data = create_minuto_voucher_data(creator);
    voucher_data.nominal_value.amount = "50.0".to_string(); // FreeTaler is allow_partial_transfers

    let voucher_0 = human_money_core::models::voucher::Voucher::create_with_key(
        voucher_data,
        standard,
        standard_hash,
        &alice.signing_key,
    )
    .expect("Voucher creation failed");

    // Verify Prev Hash of first transaction (Genesis)
    let genesis_tx = &voucher_0.transactions[0];
    // Genesis prev_hash is usually derived from Nonce/Random since there is no previous transaction.
    // Spec says: prev_hash = Hash(VoucherID + Nonce) or similar for Genesis.
    // Let's just assert it exists.
    assert!(
        !genesis_tx.prev_hash.is_empty(),
        "Genesis prev_hash must be present"
    );

    // 2. TRANSFER: Alice -> Bob (Full Amount)
    // ---------------------------------------
    // Alice needs to derive the ephemeral key for the first Spend.
    // For Genesis, the "holder" key is derived from the Voucher Seed (which Alice has).
    let holder_key_0 =
        human_money_core::test_utils::derive_holder_key(&voucher_0, &alice.signing_key);

    let (voucher_1, secrets_1) = human_money_core::models::voucher::Transaction::create(
        &voucher_0,
        standard,
        &alice.user_id,
        &alice.signing_key,
        &holder_key_0,
        &bob.user_id,
        "50.0", // Full transfer
        None,
    )
    .expect("Transfer Alice->Bob failed");

    assert_eq!(voucher_1.transactions.len(), 2);
    let tx_1 = &voucher_1.transactions[1];
    assert_eq!(tx_1.t_type, "transfer");
    assert_eq!(tx_1.amount, "50.00");
    assert_eq!(
        tx_1.recipient_id,
        human_money_core::models::voucher::ANONYMOUS_ID
    );
    assert!(!tx_1.prev_hash.is_empty());
    assert!(
        tx_1.receiver_ephemeral_pub_hash
            .as_deref()
            .is_some_and(|h| !h.is_empty())
    );
    validate_voucher_against_standard(&voucher_1, standard)
        .expect("transfer voucher must validate");

    // 3. SPLIT: Bob -> Charlie (10) + Bob (40 Change)
    // -----------------------------------------------
    let holder_key_bob = derive_recipient_holder_key(&bob.identity, &secrets_1.recipient_seed);

    // Bob sends 10 to Charlie.
    let (voucher_2, _) = human_money_core::models::voucher::Transaction::create(
        &voucher_1,
        standard,
        &bob.user_id,
        &bob.signing_key,
        holder_key_bob, // Use derived key
        &charlie.user_id,
        "10.0",
        None,
    )
    .expect("Split Bob->Charlie failed");

    assert_eq!(voucher_2.transactions.len(), 3); // genesis, transfer, split
    let tx_2 = &voucher_2.transactions[2];
    assert_eq!(tx_2.t_type, "split");
    assert_eq!(tx_2.amount, "10.00");
    assert_eq!(tx_2.sender_remaining_amount.as_deref(), Some("40.00"));
    assert_eq!(
        tx_2.recipient_id,
        human_money_core::models::voucher::ANONYMOUS_ID
    );
    assert!(!tx_2.prev_hash.is_empty());
    assert!(
        tx_2.receiver_ephemeral_pub_hash
            .as_deref()
            .is_some_and(|h| !h.is_empty())
    );
    assert!(
        tx_2.change_ephemeral_pub_hash
            .as_deref()
            .is_some_and(|h| !h.is_empty())
    );
    assert_ne!(
        tx_2.receiver_ephemeral_pub_hash,
        tx_2.change_ephemeral_pub_hash
    );

    validate_voucher_against_standard(&voucher_2, standard).expect("split voucher must validate");

    // Negative check: mutating split transaction amount invalidates the bound t_id hash
    let expected_tx2_id = tx_2.t_id.to_owned();
    let mut tampered = voucher_2;
    tampered.transactions[2].amount = "11.00".to_string();
    assert!(matches!(
        validate_voucher_against_standard(&tampered, standard),
        Err(VoucherCoreError::Validation(ValidationError::MismatchedTransactionId { t_id }))
            if t_id == expected_tx2_id
    ));
}
