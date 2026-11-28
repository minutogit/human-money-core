// tests/validation/logic_integrity.rs
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::services::crypto::get_hash_from_slices;
use human_money_core::services::voucher_validation::{
    validate_transaction_types, validate_voucher_against_standard, verify_signatures,
    verify_transactions,
};
use human_money_core::test_utils::{
    ACTORS, create_custom_standard, derive_recipient_holder_key, setup_voucher_with_one_tx,
};

struct SignatureBypassGuard;

impl SignatureBypassGuard {
    fn run<F: FnOnce() -> R, R>(f: F) -> R {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                human_money_core::set_signature_bypass(false);
            }
        }
        human_money_core::set_signature_bypass(true);
        let reset = Reset;
        let out = f();
        drop(reset);
        out
    }
}

/// Attack invariant: equal timestamps `valid_until == creation_date` must satisfy
/// the `<` date-order check (pass when standard min-duration is empty), while
/// `valid_until < creation_date` (even by 1 second) must fail with `InvalidDateLogic`.
#[test]
fn test_valid_until_matches_creation_date() {
    let (standard, _standard_hash, _, _, mut voucher, _) = setup_voucher_with_one_tx();

    // Keep only init transaction so the chain itself stays self-contained after re-hashing.
    voucher.transactions.truncate(1);

    let (modified_std, mod_std_hash) = create_custom_standard(standard, |s| {
        s.immutable.issuance.issuance_minimum_validity_duration = String::new();
        s.immutable.issuance.validity_duration_range = Vec::new();
    });
    voucher.voucher_standard.standard_definition_hash = mod_std_hash;

    let rebuild_init_hashes = |v: &mut human_money_core::models::voucher::Voucher| {
        let mut voucher_to_hash = v.clone();
        voucher_to_hash.voucher_id = String::new();
        voucher_to_hash.transactions.clear();
        voucher_to_hash.signatures.clear();
        v.voucher_id = human_money_core::crypto::get_hash(
            human_money_core::to_canonical_json(&voucher_to_hash).unwrap(),
        );

        let v_id_bytes = bs58::decode(&v.voucher_id).into_vec().unwrap();
        let nonce_bytes = bs58::decode(&v.voucher_nonce).into_vec().unwrap();
        v.transactions[0].prev_hash = get_hash_from_slices(&[&v_id_bytes, &nonce_bytes]);

        let trap = v.transactions[0].trap_data.take();
        let guard = v.transactions[0].privacy_guard.take();
        let l2_sig = v.transactions[0].layer2_signature.take();
        let id_sig = v.transactions[0].sender_identity_signature.take();
        v.transactions[0].t_id = String::new();
        v.transactions[0].t_id = human_money_core::crypto::get_hash(
            human_money_core::to_canonical_json(&v.transactions[0]).unwrap(),
        );
        v.transactions[0].trap_data = trap;
        v.transactions[0].privacy_guard = guard;
        v.transactions[0].layer2_signature = l2_sig;
        v.transactions[0].sender_identity_signature = id_sig;
    };

    // Positive equality boundary: valid_until == creation_date must validate cleanly.
    voucher.valid_until = voucher.creation_date.clone();
    rebuild_init_hashes(&mut voucher);

    SignatureBypassGuard::run(|| validate_voucher_against_standard(&voucher, &modified_std))
        .expect("equal valid_until == creation_date must pass validation");

    // Negative control: 1 second earlier must trigger ValidationError::InvalidDateLogic.
    let creation_dt = chrono::DateTime::parse_from_rfc3339(&voucher.creation_date).unwrap();
    let mut earlier_voucher = voucher;
    earlier_voucher.valid_until = (creation_dt - chrono::Duration::seconds(1)).to_rfc3339();
    rebuild_init_hashes(&mut earlier_voucher);

    let neg_res = SignatureBypassGuard::run(|| {
        validate_voucher_against_standard(&earlier_voucher, &modified_std)
    });
    assert!(
        matches!(
            neg_res,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidDateLogic { .. }
            ))
        ),
        "Expected InvalidDateLogic when valid_until < creation_date, got: {:?}",
        neg_res
    );
}

/// Attack invariant: allowed transaction types pass (baseline), whereas an unknown type
/// must be rejected with `ValidationError::TransactionTypeNotAllowed`.
#[test]
fn test_transaction_type_validation() {
    let (standard, _, _, _, mut voucher, _) = setup_voucher_with_one_tx();

    // Valid case
    voucher.transactions[0].t_type = "init".to_string();
    validate_transaction_types(&voucher, standard)
        .expect("Valid transaction type 'init' was incorrectly rejected.");

    // Invalid case
    voucher.transactions[0].t_type = "fake_type".to_string();
    let res = validate_transaction_types(&voucher, standard);
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::TransactionTypeNotAllowed { ref t_type, .. }
            )) if t_type == "fake_type"
        ),
        "Expected TransactionTypeNotAllowed for 'fake_type', got: {:?}",
        res
    );
}

/// Attack invariant: `verify_signatures` accepts signature counts within `[min, max]`
/// (baseline) and rejects excess non-creator roles with `ValidationError::CountOutOfBounds`.
#[test]
fn test_signature_count_limits() {
    let (standard, _, _, _, mut voucher, _) = setup_voucher_with_one_tx();

    let mut standard_clone = standard.clone();
    standard_clone
        .immutable
        .issuance
        .additional_signatures_range = vec![0, 0];

    SignatureBypassGuard::run(|| verify_signatures(&voucher, &standard_clone))
        .expect("baseline voucher within [0, 0] additional signatures must pass");

    // In FreeTaler standard max_sigs is 0; adding a guarantor signature must exceed bounds.
    let (vk, _) = human_money_core::crypto::generate_ed25519_keypair_for_tests(Some("dummy"));
    let dummy_id = human_money_core::crypto::create_user_id(&vk, Some("dummy")).unwrap();

    let dummy_sig = human_money_core::models::voucher::VoucherSignature {
        voucher_id: "".to_string(),
        signature_id: "s2".to_string(),
        signer_id: dummy_id,
        signature: "sig1".to_string(),
        signature_time: voucher.creation_date.clone(),
        role: "guarantor".to_string(), // A non-exempt (non-"creator") role
        details: None,
        statement: None,
    };
    voucher.signatures.push(dummy_sig);

    let res = SignatureBypassGuard::run(|| verify_signatures(&voucher, &standard_clone));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::CountOutOfBounds {
                    ref field,
                    min: 0,
                    max: 0,
                    found: 1,
                }
            )) if field == "additional_signatures"
        ),
        "Expected CountOutOfBounds for excess additional signature, got: {:?}",
        res
    );
}

/// Attack invariant: `verify_transactions` permits valid precision (baseline) and rejects
/// exceeding decimal places in either `amount` or `sender_remaining_amount` with
/// `ValidationError::InvalidAmountPrecision`.
#[test]
fn test_transaction_amount_precision() {
    let (standard, _, _, _, mut voucher, _) = setup_voucher_with_one_tx();

    verify_transactions(&voucher, standard)
        .expect("baseline 2-decimal amounts must pass verify_transactions");

    // Case 1: tx1 amount exceeds allowed decimal places
    voucher.transactions[1].t_type = "split".to_string();
    voucher.transactions[1].amount = "10.12345".to_string();
    voucher.transactions[1].sender_remaining_amount = Some("89.87655".to_string());
    voucher.transactions[1].trap_data = None;

    let old_l2 = voucher.transactions[1].layer2_signature.clone();
    let old_id = voucher.transactions[1].sender_identity_signature.clone();

    voucher.transactions[1].t_id = "".to_string();
    voucher.transactions[1].layer2_signature = None;
    voucher.transactions[1].sender_identity_signature = None;
    voucher.transactions[1].t_id = human_money_core::crypto::get_hash(
        human_money_core::to_canonical_json(&voucher.transactions[1]).unwrap(),
    );
    voucher.transactions[1].layer2_signature = old_l2;
    voucher.transactions[1].sender_identity_signature = old_id;

    let res = SignatureBypassGuard::run(|| verify_transactions(&voucher, standard));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidAmountPrecision {
                    ref path,
                    max_places: 2,
                    found: 5,
                }
            )) if path == "transactions[1].amount"
        ),
        "Expected InvalidAmountPrecision on transactions[1].amount, got: {:?}",
        res
    );

    // Case 2: Only sender_remaining_amount has too many decimal places
    voucher.transactions[1].amount = "10.00".to_string(); // Valid (2 digits)
    voucher.transactions[1].sender_remaining_amount = Some("90.00001".to_string()); // Invalid (5 digits)

    voucher.transactions[1].t_id = "".to_string();
    voucher.transactions[1].layer2_signature = None;
    voucher.transactions[1].sender_identity_signature = None;
    voucher.transactions[1].t_id = human_money_core::crypto::get_hash(
        human_money_core::to_canonical_json(&voucher.transactions[1]).unwrap(),
    );
    voucher.transactions[1].layer2_signature = Some("dummy".to_string());

    let res = SignatureBypassGuard::run(|| verify_transactions(&voucher, standard));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidAmountPrecision {
                    ref path,
                    max_places: 2,
                    found: 5,
                }
            )) if path == "transactions[1].sender_remaining_amount"
        ),
        "Expected InvalidAmountPrecision on transactions[1].sender_remaining_amount, got: {:?}",
        res
    );
}

/// Attack invariant: strictly monotonic timestamps pass (baseline), while identical
/// timestamps in consecutive transactions must fail with `ValidationError::InvalidTimeOrder`.
#[test]
fn test_transaction_monotonic_time() {
    let (standard, _, _, _, voucher, secrets) = setup_voucher_with_one_tx();

    // Create a second transaction
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let bob_signing_key = derive_recipient_holder_key(&bob.identity, &secrets.recipient_seed);

    // Create a valid subsequent transfer
    let (mut next_voucher, _next_secrets) = human_money_core::models::voucher::Transaction::create(
        &voucher,
        standard,
        &bob.user_id,
        &bob.signing_key,
        &bob_signing_key,
        &alice.user_id,
        "10",
        None,
    )
    .unwrap();

    verify_transactions(&next_voucher, standard)
        .expect("baseline monotonic transaction chain must pass");

    // Set timestamp of tx[2] EXACTLY to the same as tx[1]
    next_voucher.transactions[2].t_time = next_voucher.transactions[1].t_time.clone();

    let res = SignatureBypassGuard::run(|| verify_transactions(&next_voucher, standard));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidTimeOrder { .. }
            ))
        ),
        "Expected InvalidTimeOrder for non-monotonic timestamp, got: {:?}",
        res
    );
}

/// Attack invariant: spending a recipient output requires a matching ephemeral key;
/// a mismatched `sender_ephemeral_pub` must be rejected with `P2PKH chain broken`.
#[test]
fn test_p2pkh_recipient_match() {
    let (standard, _, _, _, voucher, _secrets) = setup_voucher_with_one_tx();
    verify_transactions(&voucher, standard).expect("baseline intact voucher must pass");

    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;

    let mut bad_voucher = voucher.clone();
    let mut tx1 = bad_voucher.transactions[0].clone();

    let old_l2 = tx1.layer2_signature.clone();
    let old_id = tx1.sender_identity_signature.clone();

    tx1.layer2_signature = None;
    tx1.sender_identity_signature = None;
    tx1.recipient_id = alice.user_id.clone();
    tx1.receiver_ephemeral_pub_hash = Some(bs58::encode([0x11u8; 32]).into_string());
    tx1.t_id = "".to_string();
    tx1.t_id =
        human_money_core::crypto::get_hash(human_money_core::to_canonical_json(&tx1).unwrap());
    tx1.layer2_signature = old_l2.clone();
    tx1.sender_identity_signature = old_id.clone();
    bad_voucher.transactions[0] = tx1.clone();

    let mut tx2 = tx1.clone();
    tx2.deletable_at = None;
    tx2.layer2_signature = None;
    tx2.sender_identity_signature = None;
    tx2.t_id = "".to_string();
    tx2.prev_hash =
        human_money_core::crypto::get_hash(human_money_core::to_canonical_json(&tx1).unwrap());
    tx2.t_type = "transfer".to_string();
    tx2.t_time = (chrono::DateTime::parse_from_rfc3339(&tx1.t_time).unwrap()
        + chrono::Duration::seconds(10))
    .to_rfc3339();
    tx2.sender_id = Some(alice.user_id.clone());
    tx2.recipient_id = bob.user_id.clone();
    tx2.sender_ephemeral_pub = Some(bs58::encode([0x22u8; 32]).into_string());
    tx2.t_id =
        human_money_core::crypto::get_hash(human_money_core::to_canonical_json(&tx2).unwrap());
    tx2.layer2_signature = old_l2;
    tx2.sender_identity_signature = old_id;

    bad_voucher.transactions.truncate(1);
    bad_voucher.transactions.push(tx2);

    let res = SignatureBypassGuard::run(|| verify_transactions(&bad_voucher, standard));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("P2PKH chain broken")
        ),
        "Expected P2PKH chain broken error, got: {:?}",
        res
    );
}

/// Attack invariant: spending change requires a matching `change_ephemeral_pub_hash`;
/// a mismatched key must be rejected with `P2PKH chain broken`.
#[test]
fn test_p2pkh_change_output_verification() {
    let (standard, _, _, _, voucher, _secrets) = setup_voucher_with_one_tx();

    let old_l2 = voucher.transactions[0].layer2_signature.clone();
    let old_id = voucher.transactions[0].sender_identity_signature.clone();

    let alice = &human_money_core::test_utils::ACTORS.alice;
    let bob = &human_money_core::test_utils::ACTORS.bob;
    let bob_ephemeral_key = derive_recipient_holder_key(&bob.identity, &_secrets.recipient_seed);

    let (voucher, _secrets) = human_money_core::models::voucher::Transaction::create(
        &voucher,
        standard,
        &bob.user_id,
        &bob.signing_key,
        &bob_ephemeral_key,
        &alice.user_id,
        "10",
        None,
    )
    .unwrap();

    verify_transactions(&voucher, standard).expect("baseline split chain must pass");

    let mut bad_voucher = voucher.clone();
    let mut tx1 = bad_voucher.transactions[1].clone();
    tx1.trap_data = None;
    tx1.layer2_signature = None;
    tx1.sender_identity_signature = None;
    tx1.receiver_ephemeral_pub_hash = Some(bs58::encode([0x11u8; 32]).into_string());
    tx1.change_ephemeral_pub_hash = Some(bs58::encode([0x22u8; 32]).into_string());
    tx1.t_id = "".to_string();
    tx1.t_id =
        human_money_core::crypto::get_hash(human_money_core::to_canonical_json(&tx1).unwrap());
    tx1.layer2_signature = old_l2.clone();
    tx1.sender_identity_signature = old_id.clone();
    bad_voucher.transactions[1] = tx1.clone();

    let mut tx2 = tx1.clone();
    tx2.trap_data = None;
    tx2.layer2_signature = None;
    tx2.sender_identity_signature = None;
    tx2.sender_remaining_amount = None;
    tx2.t_id = "".to_string();
    tx2.prev_hash =
        human_money_core::crypto::get_hash(human_money_core::to_canonical_json(&tx1).unwrap());
    tx2.t_type = "transfer".to_string();
    tx2.t_time = (chrono::DateTime::parse_from_rfc3339(&tx1.t_time).unwrap()
        + chrono::Duration::seconds(10))
    .to_rfc3339();
    tx2.sender_id = Some(bob.user_id.clone());
    tx2.recipient_id = alice.user_id.clone();
    tx2.sender_ephemeral_pub = Some(bs58::encode([0x33u8; 32]).into_string());
    tx2.t_id =
        human_money_core::crypto::get_hash(human_money_core::to_canonical_json(&tx2).unwrap());
    tx2.layer2_signature = old_l2;
    tx2.sender_identity_signature = old_id;

    bad_voucher.transactions.truncate(2);
    bad_voucher.transactions.push(tx2);

    let res = SignatureBypassGuard::run(|| verify_transactions(&bad_voucher, standard));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("P2PKH chain broken")
        ),
        "Expected P2PKH chain broken on change output spend, got: {:?}",
        res
    );
}

/// Attack invariant: even in Public mode with explicit DIDs, a mismatched
/// `sender_ephemeral_pub` must fail with `P2PKH chain broken`.
#[test]
fn test_p2pkh_recipient_id_fallback() {
    let (standard, _, _, _, voucher, _) = human_money_core::test_utils::setup_voucher_with_one_tx();
    verify_transactions(&voucher, standard).expect("baseline chain must pass");

    let mut bad_voucher = voucher.clone();
    let mut tx2 = bad_voucher.transactions[0].clone();
    tx2.deletable_at = None;
    tx2.layer2_signature = None;
    tx2.sender_identity_signature = None;
    tx2.t_id = "".to_string();
    tx2.prev_hash = human_money_core::crypto::get_hash(
        human_money_core::to_canonical_json(&bad_voucher.transactions[0]).unwrap(),
    );
    tx2.t_type = "transfer".to_string();
    tx2.t_time = (chrono::DateTime::parse_from_rfc3339(&bad_voucher.transactions[0].t_time)
        .unwrap()
        + chrono::Duration::seconds(10))
    .to_rfc3339();
    tx2.sender_id = Some(ACTORS.charlie.user_id.clone());
    tx2.recipient_id = ACTORS.bob.user_id.clone();
    tx2.sender_ephemeral_pub = Some(bs58::encode([0x44u8; 32]).into_string());
    tx2.t_id =
        human_money_core::crypto::get_hash(human_money_core::to_canonical_json(&tx2).unwrap());
    tx2.layer2_signature = Some("dummy".to_string());
    tx2.sender_identity_signature = Some("dummy".to_string());

    bad_voucher.transactions.truncate(1);
    bad_voucher.transactions.push(tx2);

    let res = SignatureBypassGuard::run(|| verify_transactions(&bad_voucher, standard));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("P2PKH chain broken")
        ),
        "Expected P2PKH chain broken error, got: {:?}",
        res
    );
}

/// Attack invariant: spending an output whose anchor hash belongs to Alice while claiming
/// `sender_id = Charlie` must fail with `"Public sender differs from the spent output owner"`.
#[test]
fn test_p2pkh_sender_id_fallback() {
    let (standard, _, _, _, voucher, _) = human_money_core::test_utils::setup_voucher_with_one_tx();
    verify_transactions(&voucher, standard)
        .expect("baseline voucher with matching output owner must pass");

    let mut bad_voucher = voucher;
    // Keep tx[1]'s valid sender_ephemeral_pub (matching Alice's init output),
    // but spoof tx[1].sender_id as Charlie so pubkey(owner=Alice) != pubkey(sender=Charlie).
    bad_voucher.transactions[1].sender_id = Some(ACTORS.charlie.user_id.clone());
    bad_voucher.transactions[1].trap_data = None;
    let l2_sig = bad_voucher.transactions[1].layer2_signature.take();
    let id_sig = bad_voucher.transactions[1].sender_identity_signature.take();
    let guard = bad_voucher.transactions[1].privacy_guard.take();
    bad_voucher.transactions[1].t_id = String::new();
    bad_voucher.transactions[1].t_id = human_money_core::crypto::get_hash(
        human_money_core::to_canonical_json(&bad_voucher.transactions[1]).unwrap(),
    );
    bad_voucher.transactions[1].layer2_signature = l2_sig;
    bad_voucher.transactions[1].sender_identity_signature = id_sig;
    bad_voucher.transactions[1].privacy_guard = guard;

    let res = SignatureBypassGuard::run(|| verify_transactions(&bad_voucher, standard));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("Public sender differs from the spent output owner")
        ),
        "Expected 'Public sender differs from the spent output owner', got: {:?}",
        res
    );
}

/// Attack invariant: when `sender_id` is omitted (`None`, anonymous spend), P2PKH
/// verification relies solely on the ephemeral pubkey hash and rejects mismatches with
/// `"P2PKH chain broken"`.
#[test]
fn test_p2pkh_hash_fallback_match() {
    let (standard, _, _, _, voucher, _) = human_money_core::test_utils::setup_voucher_with_one_tx();
    verify_transactions(&voucher, standard).expect("baseline chain must pass");

    let mut bad_voucher = voucher.clone();
    let mut tx2 = bad_voucher.transactions[0].clone();
    tx2.deletable_at = None;
    tx2.layer2_signature = None;
    tx2.sender_identity_signature = None;
    tx2.t_id = "".to_string();
    tx2.prev_hash = human_money_core::crypto::get_hash(
        human_money_core::to_canonical_json(&bad_voucher.transactions[0]).unwrap(),
    );
    tx2.t_type = "transfer".to_string();
    tx2.t_time = (chrono::DateTime::parse_from_rfc3339(&bad_voucher.transactions[0].t_time)
        .unwrap()
        + chrono::Duration::seconds(10))
    .to_rfc3339();

    tx2.sender_id = None;
    tx2.recipient_id = "anonymous".to_string();
    tx2.sender_ephemeral_pub = Some(bs58::encode([0x55u8; 32]).into_string());

    tx2.t_id =
        human_money_core::crypto::get_hash(human_money_core::to_canonical_json(&tx2).unwrap());
    tx2.layer2_signature = Some("dummy".to_string());

    bad_voucher.transactions.truncate(1);
    bad_voucher.transactions.push(tx2);

    let res = SignatureBypassGuard::run(|| verify_transactions(&bad_voucher, standard));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("P2PKH chain broken")
        ),
        "Expected P2PKH chain broken when anonymous ephemeral pub mismatches, got: {:?}",
        res
    );
}

/// Attack invariant: clean `TrapData` passes (baseline), whereas DID markers (`:` / `@`)
/// injected into trap shards must fail with `ValidationError::TrapDataInvalid`.
#[test]
fn test_trap_data_privacy_validation() {
    let (standard, _, _, _, voucher, secrets) =
        human_money_core::test_utils::setup_voucher_with_one_tx();

    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let bob_signing_key = derive_recipient_holder_key(&bob.identity, &secrets.recipient_seed);

    let (mut next_voucher, _) = human_money_core::models::voucher::Transaction::create(
        &voucher,
        standard,
        &bob.user_id,
        &bob.signing_key,
        &bob_signing_key,
        &alice.user_id,
        "10",
        None,
    )
    .unwrap();

    verify_transactions(&next_voucher, standard)
        .expect("baseline voucher with honest trap_data must pass");

    next_voucher.transactions[2].trap_data = Some(human_money_core::models::voucher::TrapData {
        ds_tag: "tag123".to_string(),
        trap_s: "user@domain.com".to_string(),
        ..Default::default()
    });

    let res = SignatureBypassGuard::run(|| verify_transactions(&next_voucher, standard));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::TrapDataInvalid { .. }
            ))
        ),
        "Expected TrapDataInvalid for '@' injection in trap_s, got: {:?}",
        res
    );
}

/// Attack invariant: unspent split/transfer funds are attributed accurately to the
/// legitimate holder and verify cleanly without signature bypass.
#[test]
fn test_balance_attribution_logic() {
    let (standard, _, _, _, voucher, secrets) =
        human_money_core::test_utils::setup_voucher_with_one_tx();

    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let bob_signing_key = derive_recipient_holder_key(&bob.identity, &secrets.recipient_seed);

    let (next_voucher, _) = human_money_core::Transaction::create(
        &voucher,
        standard,
        &bob.user_id,
        &bob.signing_key,
        &bob_signing_key,
        &alice.user_id,
        "10",
        None,
    )
    .unwrap();

    let res = verify_transactions(&next_voucher, standard);
    assert!(
        res.is_ok(),
        "Balance attribution logic failed on real signed chain: {:?}",
        res
    );
}

/// Attack invariant: intact `init` party rules pass (baseline), whereas setting `init`
/// `recipient_id != creator_profile.id` must fail with `ValidationError::InitPartyMismatch`.
#[test]
fn test_init_transaction_party_rules() {
    let (standard, _, _, _, voucher, _) = human_money_core::test_utils::setup_voucher_with_one_tx();
    verify_transactions(&voucher, standard)
        .expect("baseline voucher with valid init party rules must pass");

    let mut bad_voucher = voucher;
    bad_voucher.transactions[0].recipient_id = ACTORS.bob.user_id.clone();

    let old_l2 = bad_voucher.transactions[0].layer2_signature.clone();
    let old_id = bad_voucher.transactions[0]
        .sender_identity_signature
        .clone();

    bad_voucher.transactions[0].layer2_signature = None;
    bad_voucher.transactions[0].sender_identity_signature = None;
    bad_voucher.transactions[0].t_id = "".to_string();
    bad_voucher.transactions[0].t_id = human_money_core::crypto::get_hash(
        human_money_core::to_canonical_json(&bad_voucher.transactions[0]).unwrap(),
    );
    bad_voucher.transactions[0].layer2_signature = old_l2;
    bad_voucher.transactions[0].sender_identity_signature = old_id;

    bad_voucher.transactions.truncate(1);

    let res = SignatureBypassGuard::run(|| verify_transactions(&bad_voucher, standard));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::InitPartyMismatch { .. }
            ))
        ),
        "Expected InitPartyMismatch when init recipient != creator, got: {:?}",
        res
    );
}

/// Attack invariant: matching `sender_id` alone MUST NOT bypass cryptographic P2PKH
/// anchor verification when spending a change output; spending with the real change
/// ephemeral key passes (baseline), whereas substituting another ephemeral key fails
/// with `"P2PKH chain broken"`.
#[test]
fn test_p2pkh_identity_match_isolation() {
    let (standard, _, _, _, voucher, secrets) = setup_voucher_with_one_tx();
    let alice = &ACTORS.alice;
    let charlie = &ACTORS.charlie;

    let alice_change_seed = secrets
        .change_seed
        .as_deref()
        .expect("setup_voucher_with_one_tx produces a split with change_seed");
    let alice_change_key = derive_recipient_holder_key(&alice.identity, alice_change_seed);

    let (valid_voucher, _) = human_money_core::models::voucher::Transaction::create(
        &voucher,
        standard,
        &alice.user_id,
        &alice.signing_key,
        &alice_change_key,
        &charlie.user_id,
        "60.00",
        None,
    )
    .unwrap();

    verify_transactions(&valid_voucher, standard)
        .expect("baseline change spend with matching ephemeral key must pass");

    let mut bad_voucher = valid_voucher;
    let tx2 = bad_voucher.transactions.last_mut().unwrap();
    tx2.sender_id = Some(alice.user_id.clone());
    tx2.sender_ephemeral_pub = Some(bs58::encode([0x99u8; 32]).into_string());
    tx2.trap_data = None;
    let l2_sig = tx2.layer2_signature.take();
    let id_sig = tx2.sender_identity_signature.take();
    let guard = tx2.privacy_guard.take();
    tx2.t_id = String::new();
    tx2.t_id =
        human_money_core::crypto::get_hash(human_money_core::to_canonical_json(&*tx2).unwrap());
    tx2.layer2_signature = l2_sig;
    tx2.sender_identity_signature = id_sig;
    tx2.privacy_guard = guard;

    let res = SignatureBypassGuard::run(|| verify_transactions(&bad_voucher, standard));
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
                if msg.contains("P2PKH chain broken")
        ),
        "Expected P2PKH chain broken when change key mismatches despite matching sender_id, got: {:?}",
        res
    );
}
