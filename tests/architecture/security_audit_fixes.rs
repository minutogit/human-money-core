use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::voucher::Transaction;
use human_money_core::services::crypto::{get_hash, get_hash_from_slices};
use human_money_core::services::l2_gateway::extract_layer2_voucher_id;
use human_money_core::services::utils::to_canonical_json;
use human_money_core::services::voucher_validation::{
    verify_transaction_integrity_and_signature, verify_transactions,
};
use human_money_core::test_utils::setup_voucher_with_one_tx;

fn compute_canonical_tid(tx: &Transaction) -> String {
    let mut tmp = tx.clone();
    tmp.t_id = String::new();
    tmp.layer2_signature = None;
    tmp.sender_identity_signature = None;
    tmp.trap_data = None;
    tmp.privacy_guard = None;
    get_hash(to_canonical_json(&tmp).unwrap())
}

#[test]
fn test_ds_tag_malleability_regression() {
    // This test ensures that the DS-Tag is NOT vulnerable to string concatenation malleability.
    // Case: prev_hash="A", ephem_pub="BC" vs prev_hash="AB", ephem_pub="C"
    // If we used format!("{}{}", prev_hash, ephem_pub), both would result in "ABC".

    // Base58 strings that collide when concatenated: "26" + "4" = "264" and "2" + "64" = "264"
    let part1_a = "26";
    let part1_b = "4";
    let part2_a = "2";
    let part2_b = "64";

    // Verify they collude as strings
    assert_eq!(
        format!("{}{}", part1_a, part1_b),
        format!("{}{}", part2_a, part2_b)
    );

    // Verify they DO NOT collude with our new hashing logic because we decode them first
    let hash1 = get_hash_from_slices(&[
        &bs58::decode(part1_a).into_vec().unwrap(),
        &bs58::decode(part1_b).into_vec().unwrap(),
    ]);

    let hash2 = get_hash_from_slices(&[
        &bs58::decode(part2_a).into_vec().unwrap(),
        &bs58::decode(part2_b).into_vec().unwrap(),
    ]);

    assert_ne!(
        hash1, hash2,
        "Hashing MUST be resistant to concatenation malleability"
    );
}

/// Attack invariant: `verify_transactions` passes on a valid chain (baseline) and
/// rejects an empty `transactions` vector cleanly with `InvalidTransaction` (no panic).
#[test]
fn test_verify_transactions_empty_list_no_panic() {
    let (standard, _, _, _, mut voucher, _) = setup_voucher_with_one_tx();
    verify_transactions(&voucher, standard).expect("valid non-empty voucher baseline must pass");

    voucher.transactions.clear();

    match verify_transactions(&voucher, standard) {
        Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
            if msg.contains("Transaction list is empty") => {}
        other => panic!(
            "Expected ValidationError::InvalidTransaction('Transaction list is empty.'), got {:?}",
            other
        ),
    }
}

/// Attack invariant: with canonical `t_id` matching the transaction content, malformed
/// Base58 in `sender_ephemeral_pub` reaches `decode_bs58_fixed::<32>` and returns
/// `SignatureDecodeError` rather than failing earlier or panicking.
#[test]
fn test_verify_integrity_malformed_base58_no_panic() {
    let (_standard, _, _, _, voucher, _) = setup_voucher_with_one_tx();
    let l2_vid = extract_layer2_voucher_id(&voucher).expect("valid l2 voucher id");
    verify_transaction_integrity_and_signature(&voucher.transactions[0], &l2_vid)
        .expect("valid signed transaction baseline must pass");

    let mut tx = Transaction::default();
    tx.sender_ephemeral_pub = Some("Invalid Base58!O0Il".to_string());
    tx.layer2_signature = Some(bs58::encode(vec![0u8; 64]).into_string());
    tx.t_id = compute_canonical_tid(&tx);

    match verify_transaction_integrity_and_signature(&tx, "dummy_v_id") {
        Err(VoucherCoreError::Validation(ValidationError::SignatureDecodeError(ref msg)))
            if msg.contains("sender_ephemeral_pub") => {}
        other => panic!(
            "Expected ValidationError::SignatureDecodeError for malformed sender_ephemeral_pub, got {:?}",
            other
        ),
    }
}

/// Attack invariant: with canonical `t_id` matching the transaction content, an
/// under-length `sender_ephemeral_pub` reaches `decode_bs58_fixed::<32>` and returns
/// `SignatureDecodeError` reporting the byte-length mismatch instead of panicking.
#[test]
fn test_verify_integrity_wrong_length_no_panic() {
    let mut tx = Transaction::default();
    tx.sender_ephemeral_pub = Some(bs58::encode(vec![1u8, 2, 3]).into_string());
    tx.layer2_signature = Some(bs58::encode(vec![0u8; 64]).into_string());
    tx.t_id = compute_canonical_tid(&tx);

    match verify_transaction_integrity_and_signature(&tx, "dummy_v_id") {
        Err(VoucherCoreError::Validation(ValidationError::SignatureDecodeError(ref msg)))
            if msg.contains("sender_ephemeral_pub") && msg.contains("32 bytes, got 3") => {}
        other => panic!(
            "Expected ValidationError::SignatureDecodeError for short sender_ephemeral_pub, got {:?}",
            other
        ),
    }
}
