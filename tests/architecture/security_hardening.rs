use human_money_core::VoucherCoreError;
use human_money_core::error::ValidationError;
use human_money_core::models::voucher::RecipientPayload;
use human_money_core::services::crypto::{
    create_user_id, decode_base64, decode_bs58_fixed, decrypt_recipient_payload,
    derive_stealth_ephemeral_point, encode_base64, encrypt_recipient_payload,
    generate_ed25519_keypair_for_tests, get_hash,
};
use human_money_core::services::voucher_validation::validate_voucher_against_standard;
use human_money_core::test_utils::setup_voucher_with_one_tx;

#[test]
fn test_privacy_guard_tampering() {
    // Invariant: Tampering with any ciphertext byte of an encrypted privacy_guard must fail
    // both public V4 chain validation (`layer2_signature` over privacy_guard commitment) and
    // recipient ChaCha20-Poly1305 AEAD verification (`SymmetricEncryption`), while untampered
    // inputs pass both checks cleanly.
    let (standard, _hash, creator, recipient, mut voucher, _secrets) = setup_voucher_with_one_tx();

    // Positive baselines before tampering: public validation passes AND recipient decrypts.
    validate_voucher_against_standard(&voucher, standard)
        .expect("Positive baseline: untampered voucher must pass validation");
    let orig_guard = voucher
        .transactions
        .last()
        .expect("spend transaction missing")
        .privacy_guard
        .as_deref()
        .expect("precondition: spend carries a privacy guard");
    let baseline_bytes =
        decrypt_recipient_payload(orig_guard, &recipient.signing_key, &recipient.user_id)
            .expect("Positive baseline: untampered privacy_guard must decrypt");
    let baseline_payload: RecipientPayload =
        serde_json::from_slice(&baseline_bytes).expect("RecipientPayload JSON must parse");
    assert_eq!(baseline_payload.sender_permanent_did, creator.user_id);

    // Tamper at the raw ciphertext byte level (avoid mutating Base64 padding chars).
    let mut raw_bytes = decode_base64(orig_guard).expect("valid Base64 privacy guard");
    *raw_bytes.last_mut().expect("non-empty privacy guard bytes") ^= 0x01;
    voucher
        .transactions
        .last_mut()
        .expect("spend transaction missing")
        .privacy_guard = Some(encode_base64(&raw_bytes));

    // V4 public validation binds privacy_guard_commitment into layer2_signature (HMSEC-SA04-08).
    let chain_res = validate_voucher_against_standard(&voucher, standard);
    assert!(
        matches!(
            chain_res,
            Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref m)))
                if m.contains("Invalid layer2_signature")
        ),
        "Expected Invalid layer2_signature on tampered privacy_guard, got: {:?}",
        chain_res
    );

    // Independently, recipient AEAD decryption fails at the ChaCha20-Poly1305 tag check.
    let tampered_guard = voucher
        .transactions
        .last()
        .expect("spend transaction missing")
        .privacy_guard
        .as_deref()
        .expect("tampered privacy guard missing");
    let decrypt_result =
        decrypt_recipient_payload(tampered_guard, &recipient.signing_key, &recipient.user_id);
    assert!(
        matches!(
            decrypt_result,
            Err(VoucherCoreError::SymmetricEncryption(_))
        ),
        "Expected SymmetricEncryption AEAD error on tampered privacy guard, got: {:?}",
        decrypt_result
    );
}

#[test]
fn test_context_prefix_spoofing() {
    // Invariant: A privacy_guard encrypted for one SAI prefix (`minuto:did:key:...`) must never
    // decrypt under a different SAI prefix (`regiob:did:key:...`) sharing the same Ed25519
    // keypair, failing closed with VoucherCoreError::SymmetricEncryption via HKDF context binding.
    let (bob_pub, bob_sk) = generate_ed25519_keypair_for_tests(Some("prefix_spoof_bob"));
    let bob_minuto = create_user_id(&bob_pub, Some("minuto")).unwrap();
    let bob_regio = create_user_id(&bob_pub, Some("regiob")).unwrap();
    assert_ne!(bob_minuto, bob_regio);

    let plaintext = b"{\"ctx\":\"minuto\"}";
    let guard = encrypt_recipient_payload(plaintext, &bob_pub, &bob_minuto)
        .expect("encrypt_recipient_payload must succeed");

    // Positive baseline: decryption succeeds under the exact bound SAI user_id.
    let baseline = decrypt_recipient_payload(&guard, &bob_sk, &bob_minuto)
        .expect("Positive baseline: matching SAI prefix must decrypt");
    assert_eq!(baseline.as_slice(), plaintext);

    // Attack: spoofing another SAI prefix with the same root keypair must fail AEAD auth.
    let spoof_res = decrypt_recipient_payload(&guard, &bob_sk, &bob_regio);
    assert!(
        matches!(spoof_res, Err(VoucherCoreError::SymmetricEncryption(_))),
        "Expected SymmetricEncryption when decrypting with mismatched SAI prefix, got: {:?}",
        spoof_res
    );
}

#[test]
fn test_premature_reveal() {
    // Invariant: A serialized spend transaction must never expose the recipient's derived
    // ephemeral public key or blinding seed in cleartext; it exposes only the hash commitment
    // `receiver_ephemeral_pub_hash` while sealing `next_key_seed` inside `privacy_guard`.
    let (_standard, _hash, _creator, recipient, voucher, secrets) = setup_voucher_with_one_tx();
    let tx = voucher
        .transactions
        .last()
        .expect("voucher must have a spend transaction");
    assert_eq!(tx.t_type, "split");

    let seed_arr = decode_bs58_fixed::<32>(&secrets.recipient_seed, "recipient_seed").unwrap();
    let eph_point = derive_stealth_ephemeral_point(&recipient.public_key, &seed_arr).unwrap();
    let eph_bytes = eph_point.compress().to_bytes();
    let recipient_eph_b58 = bs58::encode(&eph_bytes).into_string();
    let expected_hash = get_hash(&eph_bytes);

    let json = serde_json::to_string(tx).unwrap();
    assert!(
        !json.contains(&recipient_eph_b58),
        "Recipient ephemeral public key must not appear in cleartext transaction JSON"
    );
    assert!(
        !json.contains(&secrets.recipient_seed),
        "Recipient blinding seed must not appear in cleartext transaction JSON"
    );

    let val: serde_json::Value = serde_json::from_str(&json).unwrap();
    let obj = val
        .as_object()
        .expect("Transaction must serialize as a JSON object");
    assert!(
        obj.get("receiver_ephemeral_pub").is_none(),
        "Cleartext receiver_ephemeral_pub field must not exist"
    );
    assert_eq!(
        obj.get("receiver_ephemeral_pub_hash")
            .and_then(|v| v.as_str()),
        Some(expected_hash.as_str()),
        "receiver_ephemeral_pub_hash must commit to the recipient's derived ephemeral public key"
    );

    // Positive baseline: the sealed privacy_guard carries the matching next_key_seed for Bob.
    let guard = tx
        .privacy_guard
        .as_deref()
        .expect("spend transaction must carry privacy_guard");
    let decrypted = decrypt_recipient_payload(guard, &recipient.signing_key, &recipient.user_id)
        .expect("Recipient must decrypt sealed privacy_guard");
    let payload: RecipientPayload =
        serde_json::from_slice(&decrypted).expect("RecipientPayload must deserialize");
    assert_eq!(payload.next_key_seed, secrets.recipient_seed);
}
