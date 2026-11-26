use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::signature::DetachedSignature;
use human_money_core::models::voucher::{Address, NewVoucherData, ValueDefinition, Voucher};
use human_money_core::services::crypto::get_hash;
use human_money_core::services::utils::to_canonical_json;
use human_money_core::services::voucher_validation::validate_voucher_against_standard;
use human_money_core::set_signature_bypass;
use human_money_core::test_utils::{
    ACTORS, MINUTO_STANDARD, REGULAR_TEST_STANDARD, create_guarantor_signature_data,
    create_minuto_voucher_data,
};

fn build_signed_minuto_voucher(layer2_anchor: Option<[u8; 32]>) -> Voucher {
    set_signature_bypass(false);
    let creator = &ACTORS.alice.identity;
    let (standard, standard_hash) = &*MINUTO_STANDARD;

    let mut data = create_minuto_voucher_data(PublicProfile {
        id: Some(creator.user_id.clone()),
        first_name: Some("Alice".to_string()),
        last_name: Some("Creator".to_string()),
        gender: Some("2".to_string()),
        address: Some(Address::default()),
        coordinates: Some("52.52,13.40".to_string()),
        ..Default::default()
    });
    data.layer2_anchor = layer2_anchor;

    let mut voucher = Voucher::create_with_key(data, standard, standard_hash, &creator.signing_key)
        .expect("creating Minuto voucher must succeed");

    let sig_data1 =
        create_guarantor_signature_data(&ACTORS.guarantor1.identity, "1", &voucher.voucher_id);
    let sig_data2 =
        create_guarantor_signature_data(&ACTORS.guarantor2.identity, "2", &voucher.voucher_id);
    let details1 = match &sig_data1 {
        DetachedSignature::Signature(s) => s.details.clone(),
    };
    let details2 = match &sig_data2 {
        DetachedSignature::Signature(s) => s.details.clone(),
    };
    let init_t_id = &voucher.transactions[0].t_id;

    let DetachedSignature::Signature(s1) = sig_data1
        .complete_and_sign(
            &ACTORS.guarantor1.identity,
            details1,
            &voucher.voucher_id,
            init_t_id,
        )
        .expect("signing guarantor 1 signature must succeed");
    let DetachedSignature::Signature(s2) = sig_data2
        .complete_and_sign(
            &ACTORS.guarantor2.identity,
            details2,
            &voucher.voucher_id,
            init_t_id,
        )
        .expect("signing guarantor 2 signature must succeed");

    voucher.signatures.push(s1);
    voucher.signatures.push(s2);

    validate_voucher_against_standard(&voucher, standard)
        .expect("freshly created and guarantor-signed Minuto voucher must validate");
    voucher
}

#[test]
fn test_layer2_anchor_explicit_json_and_zero_compat_deserialization() {
    let (standard, standard_hash) = &*REGULAR_TEST_STANDARD;
    let creator = &ACTORS.alice.identity;

    // 1. N = 0 must serialize explicit `"layer2_anchor": null` (never omitted).
    let unanchored = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(creator.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "25.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".to_string()),
            layer2_anchor: None,
            ..Default::default()
        },
        standard,
        standard_hash,
        &creator.signing_key,
    )
    .expect("creating unanchored voucher must succeed");

    let mut json_val = serde_json::to_value(&unanchored).expect("voucher must serialize to JSON");
    let obj = json_val
        .as_object_mut()
        .expect("voucher JSON must be an object");
    assert_eq!(
        obj.get("layer2_anchor"),
        Some(&serde_json::Value::Null),
        "N=0 voucher must explicitly serialize `layer2_anchor: null`"
    );

    // 2. Omitting `layer2_anchor` completely MUST fail deserialization (Zero-Compat).
    obj.remove("layer2_anchor");
    let missing_err = serde_json::from_value::<Voucher>(serde_json::Value::Object(obj.to_owned()))
        .expect_err("deserializing Voucher without `layer2_anchor` field must fail");
    assert!(
        missing_err.to_string().contains("layer2_anchor"),
        "expected missing field `layer2_anchor` error, got: {missing_err}"
    );

    // 3. Uppercase hex MUST fail deserialization.
    let anchor = [0xABu8; 32];
    let anchored = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(creator.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "25.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".to_string()),
            layer2_anchor: Some(anchor),
            ..Default::default()
        },
        standard,
        standard_hash,
        &creator.signing_key,
    )
    .expect("creating anchored voucher must succeed");

    assert_ne!(
        anchored.voucher_id, unanchored.voucher_id,
        "voucher_id must commit to layer2_anchor"
    );

    let anchored_json = serde_json::to_value(&anchored).expect("anchored voucher must serialize");
    let expected_hex = "ab".repeat(32);
    assert_eq!(
        anchored_json.get("layer2_anchor"),
        Some(&serde_json::Value::String(expected_hex.clone()))
    );

    let mut uppercase_obj = anchored_json
        .as_object()
        .expect("voucher JSON must be object")
        .clone();
    uppercase_obj.insert(
        "layer2_anchor".to_string(),
        serde_json::Value::String(expected_hex.to_uppercase()),
    );
    let upper_err = serde_json::from_value::<Voucher>(serde_json::Value::Object(uppercase_obj))
        .expect_err("uppercase hex in `layer2_anchor` must fail deserialization");
    assert!(
        upper_err.to_string().contains("hex must be lowercase"),
        "expected lowercase hex error, got: {upper_err}"
    );

    // 4. Truncated or non-hex strings MUST fail deserialization.
    for invalid in ["ab", "zz".repeat(32).as_str(), "ab".repeat(33).as_str()] {
        let mut invalid_obj = anchored_json.as_object().unwrap().to_owned();
        invalid_obj.insert(
            "layer2_anchor".to_string(),
            serde_json::Value::String(invalid.to_string()),
        );
        let invalid_err = serde_json::from_value::<Voucher>(serde_json::Value::Object(invalid_obj))
            .expect_err("invalid hex must fail deserialization");
        assert!(
            invalid_err.to_string().contains("layer2_anchor")
                || invalid_err.to_string().contains("hex")
                || invalid_err.to_string().contains("64"),
            "invalid hex `{invalid}` returned unexpected error: {invalid_err}"
        );
    }

    // 5. Valid 64 lowercase hex roundtrips identically.
    let roundtrip: Voucher = serde_json::from_value(anchored_json)
        .expect("valid lowercase 64-hex layer2_anchor must roundtrip");
    assert_eq!(roundtrip.layer2_anchor, Some(anchor));
    assert_eq!(roundtrip.voucher_id, anchored.voucher_id);
}

#[test]
fn test_layer2_anchor_mutation_breaks_voucher_id_and_guarantor_signatures() {
    let (standard, _) = &*MINUTO_STANDARD;
    let anchor_a = [0x11u8; 32];
    let anchor_b = [0x22u8; 32];

    let voucher_none = build_signed_minuto_voucher(None);
    let voucher_a = build_signed_minuto_voucher(Some(anchor_a));

    assert_ne!(
        voucher_none.voucher_id, voucher_a.voucher_id,
        "changing layer2_anchor must change voucher_id"
    );

    // Case 1: None -> Some(anchor_a) without re-signing breaks voucher validation.
    let mut mutated_none_to_a = voucher_none;
    mutated_none_to_a.layer2_anchor = Some(anchor_a);
    let err_none_to_a = validate_voucher_against_standard(&mutated_none_to_a, standard);
    assert!(
        matches!(
            err_none_to_a,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidVoucherHash
            ))
        ),
        "mutating layer2_anchor None -> Some(A) must fail with InvalidVoucherHash, got {err_none_to_a:?}"
    );

    // Case 2: Some(anchor_a) -> None without re-signing breaks voucher validation.
    let mut mutated_a_to_none = voucher_a.to_owned();
    mutated_a_to_none.layer2_anchor = None;
    let err_a_to_none = validate_voucher_against_standard(&mutated_a_to_none, standard);
    assert!(
        matches!(
            err_a_to_none,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidVoucherHash
            ))
        ),
        "mutating layer2_anchor Some(A) -> None must fail with InvalidVoucherHash, got {err_a_to_none:?}"
    );

    // Case 3: Some(anchor_a) -> Some(anchor_b) AND even if an attacker recalculates `voucher_id`,
    // the existing guarantor signatures MUST reject because guarantors signed the original `voucher_id`.
    let mut mutated_a_to_b = voucher_a.to_owned();
    mutated_a_to_b.layer2_anchor = Some(anchor_b);
    let err_a_to_b = validate_voucher_against_standard(&mutated_a_to_b, standard);
    assert!(
        matches!(
            err_a_to_b,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidVoucherHash
            ))
        ),
        "mutating layer2_anchor Some(A) -> Some(B) must fail with InvalidVoucherHash, got {err_a_to_b:?}"
    );

    // Explicitly recompute `voucher_id` over the mutated `layer2_anchor`:
    // Even if an attacker recomputes `voucher_id` matching `anchor_b`, existing guarantor
    // signatures MUST still be rejected because guarantors signed the original `voucher_id`.
    let mut header_for_id = mutated_a_to_b.to_owned();
    header_for_id.voucher_id = String::new();
    header_for_id.transactions.clear();
    header_for_id.signatures.clear();
    let recomputed_id = get_hash(to_canonical_json(&header_for_id).unwrap());
    assert_ne!(recomputed_id, voucher_a.voucher_id);
    mutated_a_to_b.voucher_id = recomputed_id;
    let err_recomputed = validate_voucher_against_standard(&mutated_a_to_b, standard);
    assert!(
        matches!(
            err_recomputed,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction(ref msg)
            )) if msg.contains("Initial transaction has invalid prev_hash")
        ),
        "recomputing voucher_id without updating init prev_hash must fail init prev_hash check, got {err_recomputed:?}"
    );

    // Stronger creator-forgery attack: creator even rewrites tx[0] (prev_hash + ephemeral sig) for anchor_b.
    // Existing guarantor signatures MUST still reject with MismatchedVoucherIdInSignature.
    let creator = &ACTORS.alice.identity;
    let nonce_bytes = bs58::decode(&mutated_a_to_b.voucher_nonce)
        .into_vec()
        .unwrap();
    let prefix = human_money_core::services::crypto::get_prefix_from_user_id(&creator.user_id);
    let (genesis_sk, _) = human_money_core::services::crypto::derive_ephemeral_key_pair(
        &creator.signing_key,
        &nonce_bytes,
        "genesis",
        prefix,
    )
    .unwrap();
    let mut forged_init = mutated_a_to_b.transactions[0].to_owned();
    forged_init.prev_hash = human_money_core::services::crypto::get_hash_from_slices(&[
        &human_money_core::services::crypto::decode_bs58_fixed::<32>(
            &mutated_a_to_b.voucher_id,
            "voucher_id",
        )
        .unwrap(),
        &nonce_bytes,
    ]);
    mutated_a_to_b.transactions[0] = human_money_core::test_utils::resign_transaction_ext(
        forged_init,
        &creator.signing_key,
        "",
        Some(&genesis_sk),
    );
    let err_forged_init = validate_voucher_against_standard(&mutated_a_to_b, standard);
    assert!(
        matches!(
            err_forged_init,
            Err(VoucherCoreError::Validation(
                ValidationError::MismatchedVoucherIdInSignature { .. }
            ))
        ),
        "even with rewritten tx[0], mismatched guarantor voucher_id must fail with MismatchedVoucherIdInSignature, got {err_forged_init:?}"
    );
}
