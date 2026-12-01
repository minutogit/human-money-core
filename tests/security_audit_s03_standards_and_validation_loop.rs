//! # Security Audit Loop — Slice `S03` (Voucher Standards, CEL Policy Engine & Validation)
//!
//! Fail-First TDD regression tests for Slice `S03` findings (`S03-F1`–`S03-F8`).

use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey as EdPublicKey};
use human_money_core::error::{
    StandardDefinitionError, ValidationError, VoucherCoreError, WalletError,
};
use human_money_core::models::profile::{PublicProfile, TransactionBundle};
use human_money_core::models::voucher::{
    ANONYMOUS_ID, NewVoucherData, RecipientPayload, Transaction, ValueDefinition, Voucher,
    VoucherSignature,
};
use human_money_core::models::voucher_standard_definition::{DynamicRule, PrivacyMode};
use human_money_core::services::conflict_manager::encrypt_transaction_timestamp;
use human_money_core::services::crypto::{
    EphemeralKey, decode_bs58_fixed, derive_ephemeral_key_pair, derive_stealth_output_pair,
    encrypt_recipient_payload, get_ds_tag, get_hash, get_hash_from_slices, get_prefix_from_user_id,
    sign_ed25519,
};
use human_money_core::services::dynamic_policy_engine::{DynamicPolicyEngine, PolicyEngineError};
use human_money_core::services::l2_gateway::{
    TRAP_NONE_PLACEHOLDER, calculate_l2_payload_hash_raw, extract_layer2_voucher_id,
    privacy_guard_commitment,
};
use human_money_core::services::trap_manager::generate_sst_v5_proof;
use human_money_core::services::utils::{parse_timestamp_ms, to_canonical_json};
use human_money_core::services::voucher_validation::{
    StandardRegistry, ValidationPipeline, get_failing_custom_rules, validate_privacy_mode,
    validate_transaction_types, validate_voucher_against_standard, verify_anti_spoofing,
    verify_transaction_basics, verify_transactions,
};
use human_money_core::test_utils::{
    ACTORS, REGULAR_TEST_STANDARD, create_custom_standard, create_voucher_for_manipulation,
    derive_holder_key, derive_recipient_holder_key, setup_voucher_with_one_tx,
};
use serde_json::json;
use std::collections::HashMap;

// ===========================================================================
// S03-F1: Lexer-accurate CEL static budget scan & tightened AST recursion depth
// ===========================================================================

#[test]
fn s03_f1_budget_scan_blocks_comment_raw_triple_string_and_ternary_nesting_bypasses() {
    let voucher = json!({
        "nominal_value": { "unit": "Minuto" }
    });

    // 1. Line comment containing an unmatched single quote previously put the
    //    scanner into string-literal mode until EOF, skipping all bracket checks.
    //    Use depth 10 (> MAX_RULE_NESTING_DEPTH = 8, safely below parser crash cliff).
    let comment_bypass = format!("// '\n{}true{}", "(".repeat(10), ")".repeat(10));
    let res_comment = DynamicPolicyEngine::evaluate_rule(&comment_bypass, &voucher);
    assert!(
        matches!(&res_comment, Err(PolicyEngineError::CompilationError(msg)) if msg.contains("maximum nesting depth")),
        "S03-F1 FAIL: line comment with unmatched quote bypassed nesting budget; got {:?}",
        res_comment
    );

    // 2. Raw string ending with backslash (`r'\'`) is valid CEL for a 1-backslash
    //    string; naive escape handling treated `\'` as escaped and stayed in string mode.
    let raw_backslash_bypass = format!(r#"r'\' == '' || {}true{}"#, "(".repeat(10), ")".repeat(10));
    let res_raw = DynamicPolicyEngine::evaluate_rule(&raw_backslash_bypass, &voucher);
    assert!(
        matches!(&res_raw, Err(PolicyEngineError::CompilationError(msg)) if msg.contains("maximum nesting depth")),
        "S03-F1 FAIL: raw string ending in backslash bypassed nesting budget; got {:?}",
        res_raw
    );

    // 3. Triple-quoted string containing an odd quote char desynchronized the naive
    //    toggle scanner so following brackets were skipped.
    let triple_quote_bypass = format!(
        "\"\"\"a\"b\"\"\" == '' || {}true{}",
        "(".repeat(10),
        ")".repeat(10)
    );
    let res_triple = DynamicPolicyEngine::evaluate_rule(&triple_quote_bypass, &voucher);
    assert!(
        matches!(&res_triple, Err(PolicyEngineError::CompilationError(msg)) if msg.contains("maximum nesting depth")),
        "S03-F1 FAIL: triple-quoted string bypassed nesting budget; got {:?}",
        res_triple
    );

    // 4. Unparenthesized ternary chain builds deep AST without brackets.
    let ternary_bypass = format!("{}true", "true ? true : ".repeat(10));
    let res_ternary = DynamicPolicyEngine::evaluate_rule(&ternary_bypass, &voucher);
    assert!(
        matches!(&res_ternary, Err(PolicyEngineError::CompilationError(msg)) if msg.contains("maximum nesting depth")),
        "S03-F1 FAIL: unparenthesized ternary chain bypassed nesting budget; got {:?}",
        res_ternary
    );

    // 5. Left-skewed binary operator chain exceeding tightened MAX_AST_RECURSION_DEPTH (64).
    let deep_arith = format!("{}1 == 81", "1 + ".repeat(80));
    let res_arith = DynamicPolicyEngine::evaluate_rule(&deep_arith, &voucher);
    assert!(
        matches!(
            res_arith,
            Err(PolicyEngineError::EvaluationError(_))
                | Err(PolicyEngineError::CompilationError(_))
        ),
        "S03-F1 FAIL: deep unbracketed operator chain (depth > 64) was accepted; got {:?}",
        res_arith
    );

    // Controls: legitimate strings with '?', '(', '//', escaped quotes, and raw strings stay green.
    assert_eq!(
        DynamicPolicyEngine::evaluate_rule(
            "'hello? (world) // \\'test\\'' != '' && Voucher.nominal_value.unit == 'Minuto'",
            &voucher,
        ),
        Ok(true)
    );
    assert_eq!(
        DynamicPolicyEngine::evaluate_rule(r#"r'a\b' == 'a\\b'"#, &voucher),
        Ok(true)
    );
    assert_eq!(
        DynamicPolicyEngine::evaluate_rule("\"\"\"multi\nline\"\"\" == 'multi\\nline'", &voucher,),
        Ok(true)
    );
    // `cel-parser` lexes `// ...` on the default channel as an extraneous token and recovers
    // to parse subsequent expressions, so our budget scan MUST still skip `//` comments
    // (proven by `res_comment` hitting "maximum nesting depth" above) while `Program::compile`
    // rejects standalone `//` syntax errors cleanly.
    assert!(matches!(
        DynamicPolicyEngine::evaluate_rule(
            "// comment with ' ? ( [ {\nVoucher.nominal_value.unit == 'Minuto'",
            &voucher,
        ),
        Err(PolicyEngineError::CompilationError(_))
    ));
}

// ===========================================================================
// S03-F2: Eliminate deterministic panics & wasm32 index truncation in DynamicPolicyEngine
// ===========================================================================

#[test]
fn s03_f2_cel_arithmetic_overflow_and_zero_arg_method_calls_must_not_panic() {
    let voucher = json!({
        "nominal_value": { "amount": "50.00", "unit": "Minuto" },
        "arr": ["a", "b"]
    });

    let cases = [
        "(-9223372036854775807 - 1) / -1 == 0",
        "(-9223372036854775807 - 1) % -1 == 0",
        "'abc'.matches()",
        "'abc'.contains()",
        "'abc'.startsWith()",
        "'abc'.endsWith()",
        "'abc'.matches('a', 'b')",
        "'abc'.size(1)",
        "Voucher.check_decimals('1', 2)",
    ];

    for expr in cases {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            DynamicPolicyEngine::evaluate_rule(expr, &voucher)
        }));
        match res {
            Err(payload) => panic!(
                "S03-F2 PANIC on expression `{}`: {:?}",
                expr,
                payload
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| payload.downcast_ref::<&str>().copied())
                    .unwrap_or("<opaque>")
            ),
            Ok(Ok(val)) => panic!(
                "S03-F2 FAIL-OPEN on expression `{}`: expected Err, got Ok({})",
                expr, val
            ),
            Ok(Err(_)) => {}
        }
    }

    // Also test huge u64 array index (on 32-bit targets `u as usize` truncates 2^32 to 0).
    let res_oob_idx =
        DynamicPolicyEngine::evaluate_rule("Voucher.arr[4294967296u] != ''", &voucher);
    assert!(
        matches!(res_oob_idx, Err(PolicyEngineError::EvaluationError(_))),
        "S03-F2 FAIL: huge u64 index must fail closed with EvaluationError, got {:?}",
        res_oob_idx
    );

    // Controls: normal division, modulo, and arity-valid calls continue to work.
    assert_eq!(
        DynamicPolicyEngine::evaluate_rule("10 / -2 == -5 && 10 % 3 == 1", &voucher),
        Ok(true)
    );
    assert_eq!(
        DynamicPolicyEngine::evaluate_rule(
            "'abc'.matches('^a') && 'abc'.contains('b') && 'abc'.startsWith('a') && 'abc'.endsWith('c') && 'abc'.size() == 3 && check_decimals(Voucher.nominal_value.amount, 2)",
            &voucher,
        ),
        Ok(true)
    );
}

// ===========================================================================
// S03-F3: Eliminate short-circuit pre-check vs. cel-interpreter semantic divergences
// ===========================================================================

#[test]
fn s03_f3_short_circuit_divergences_must_not_bypass_security_guards() {
    let voucher = json!({
        "nominal_value": { "amount": "50.00", "unit": "Minuto" },
        "transactions": [{
            "t_type": "transfer",
            "amount": "15"
        }],
        "signatures": [
            { "role": "creator" },
            { "role": "guarantor", "details": { "gender": "1" } },
            { "role": "guarantor", "details": { "gender": "2" } }
        ]
    });

    let bypass_cases = [
        // 1. Int vs Float equality divergence (`1 != 1.0` was true in JSON, false in CEL)
        "(1 != 1.0) || Voucher['valid_until'] != ''",
        // 2. Same divergence reaching dead-branch `todo!("Support structs!")` panic in cel-interpreter
        "(1 != 1.0) || Foo{a: 'x'} == Foo{a: 'x'}",
        // 3. Same divergence bypassing AUDIT-M03-003 string ordering guard
        "(1 != 1.0) || Voucher.transactions[0].amount < '9'",
        // 4. `_in_` String substring divergence
        "!('a' in 'abc') || Voucher['valid_until'] != ''",
        // 5. `contains` Map key divergence
        "!{'a': 1}.contains('a') || Voucher['valid_until'] != ''",
        // 6. Non-string map literal key dropped silently in pre-check
        "(size({1: 'a'}) == 0) || Voucher['valid_until'] != ''",
        // 7. u64 > u64 precision loss via f64 fallback in pre-check ordering
        "!(18446744073709551615u > 18446744073709551614u) || Voucher['valid_until'] != ''",
        // 8. Non-boolean truthiness divergence in `&&`
        "(('x' && true) == false) || Voucher['valid_until'] != ''",
        // 9. Val::Bytes array conflation divergence
        "(b'a' == [97]) || Voucher['valid_until'] != ''",
        // 10. Static rejection of unsupported Expr::Struct even inside false short-circuit branch
        "false && Foo{a: 'x'} == Foo{a: 'x'}",
    ];

    for expr in bypass_cases {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            DynamicPolicyEngine::evaluate_rule(expr, &voucher)
        }));
        match res {
            Err(payload) => panic!(
                "S03-F3 PANIC on bypass expression `{}`: {:?}",
                expr,
                payload
                    .downcast_ref::<String>()
                    .map(String::as_str)
                    .or_else(|| payload.downcast_ref::<&str>().copied())
                    .unwrap_or("<opaque>")
            ),
            Ok(Ok(val)) => panic!(
                "S03-F3 FAIL-OPEN on bypass expression `{}`: expected Err, got Ok({})",
                expr, val
            ),
            Ok(Err(_)) => {}
        }
    }

    // Controls: legitimate aligned CEL expressions evaluate cleanly to Ok(true).
    for ok_expr in [
        "1 == 1.0",
        "'a' in 'abc'",
        "{'a': 1}.contains('a')",
        "18446744073709551615u > 18446744073709551614u",
        "Voucher.signatures.filter(s, s.role != 'creator' && has(s.details.gender) && s.details.gender == '1').size() == 1",
    ] {
        assert_eq!(
            DynamicPolicyEngine::evaluate_rule(ok_expr, &voucher),
            Ok(true),
            "Control expression failed: {}",
            ok_expr
        );
    }
}

// ===========================================================================
// S03-F4: Standard integrity, StandardRegistry verification, allow_partial_transfers,
//         name binding & deterministic rule failure ordering
// ===========================================================================

#[test]
fn s03_f4_standard_registry_from_definitions_and_insert_enforce_signature_and_invariants() {
    let (_standard, _hash, creator, recipient, voucher, _secrets) = setup_voucher_with_one_tx();
    let bundle = TransactionBundle {
        sender_id: creator.user_id.clone(),
        recipient_id: recipient.user_id.clone(),
        vouchers: vec![voucher],
        ..Default::default()
    };

    // 1. StandardRegistry::from_definitions with stripped signature must fail closed
    let mut unsigned_std = REGULAR_TEST_STANDARD.0.clone();
    unsigned_std.signature = None;
    let mut map = HashMap::new();
    map.insert(unsigned_std.immutable.identity.uuid.clone(), unsigned_std);
    let res_from_defs = StandardRegistry::from_definitions(&map);
    assert!(
        matches!(
            res_from_defs,
            Err(VoucherCoreError::Standard(
                StandardDefinitionError::MissingSignatureBlock
            ))
        ),
        "S03-F4 FAIL: StandardRegistry::from_definitions skipped signature verification; got {:?}",
        res_from_defs
    );

    // 2. StandardRegistry::insert with tampered [mutable] zone must fail closed
    let mut tampered_mutable = REGULAR_TEST_STANDARD.0.clone();
    tampered_mutable.mutable.metadata.issuer_name = "Phishing Issuer".to_string();
    let mut registry_inserted = StandardRegistry::new();
    let res_insert = registry_inserted.insert(
        tampered_mutable.immutable.identity.uuid.clone(),
        tampered_mutable,
    );
    assert!(
        matches!(
            res_insert,
            Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidSignature
            ))
        ),
        "S03-F4 FAIL: StandardRegistry::insert bypassed mutable-zone signature check; got {:?}",
        res_insert
    );

    // Unused bundle guard stays ready for direct pipeline control check:
    let valid_registry = StandardRegistry::from_definitions(&HashMap::from([(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD.0.clone(),
    )]))
    .expect("signed standard should load into registry");
    assert!(
        ValidationPipeline::validate_incoming_bundle(
            &bundle,
            recipient,
            &valid_registry,
            None,
            0,
            false,
        )
        .is_ok()
    );

    // 3. Direct validate_voucher_against_standard must enforce standard invariants
    let (bad_decimals_std, bad_decimals_hash) =
        create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
            s.immutable.features.amount_decimal_places = 19;
        });
    let voucher_bad_dec = create_voucher_for_manipulation(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(creator.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "10".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".to_string()),
            ..Default::default()
        },
        &bad_decimals_std,
        &bad_decimals_hash,
        &creator.signing_key,
    );
    let res_dec = validate_voucher_against_standard(&voucher_bad_dec, &bad_decimals_std);
    assert!(
        matches!(
            res_dec,
            Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(_)
            ))
        ),
        "S03-F4 FAIL: amount_decimal_places = 19 bypassed from_toml invariant check; got {:?}",
        res_dec
    );

    let (bad_min_std, bad_min_hash) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.features.min_transfer_amount = Some("-1".to_string());
    });
    let voucher_bad_min = create_voucher_for_manipulation(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(creator.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "10.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".to_string()),
            ..Default::default()
        },
        &bad_min_std,
        &bad_min_hash,
        &creator.signing_key,
    );
    let res_min = validate_voucher_against_standard(&voucher_bad_min, &bad_min_std);
    assert!(
        matches!(
            res_min,
            Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidMinTransferAmount(_)
            ))
        ),
        "S03-F4 FAIL: negative min_transfer_amount bypassed from_toml invariant check; got {:?}",
        res_min
    );
}

#[test]
fn s03_f4_standard_verify_signature_rejects_whitespace_issuer_id_and_oversized_signature() {
    let mut ws_std = REGULAR_TEST_STANDARD.0.clone();
    let orig_issuer = ws_std.immutable.identity.issuer_id.clone();
    ws_std.immutable.identity.issuer_id = format!(" {} ", orig_issuer);
    let res_ws = ws_std.verify_signature();
    assert!(
        matches!(res_ws, Err(VoucherCoreError::KeyOrId(ref msg)) if msg.to_lowercase().contains("whitespace")),
        "S03-F4 FAIL: expected KeyOrId whitespace rejection, got {:?}",
        res_ws
    );

    let mut huge_sig_std = REGULAR_TEST_STANDARD.0.clone();
    huge_sig_std.signature.as_mut().unwrap().signature = "1".repeat(512);
    let res_huge = huge_sig_std.verify_signature();
    assert!(
        matches!(
            res_huge,
            Err(VoucherCoreError::Standard(
                StandardDefinitionError::SignatureDecode(_)
            ))
        ),
        "S03-F4 FAIL: verify_signature did not reject oversized signature with SignatureDecode; got {:?}",
        res_huge
    );
}

#[test]
fn s03_f4_validation_enforces_allow_partial_transfers_and_rejects_empty_t_type() {
    let (_standard, _hash, _creator, _recipient, voucher, _secrets) = setup_voucher_with_one_tx();

    // Even if `allowed_t_types` still lists "split", `allow_partial_transfers = false` must reject splits.
    let (no_partial_std, _) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.features.allow_partial_transfers = false;
    });
    let res_split = validate_transaction_types(&voucher, &no_partial_std);
    assert!(
        matches!(
            res_split,
            Err(VoucherCoreError::Validation(
                ValidationError::VoucherPartialTransferNotAllowed
            ))
        ),
        "S03-F4 FAIL: split accepted despite allow_partial_transfers = false; got {:?}",
        res_split
    );

    // Empty t_type must not skip `allowed_t_types` membership.
    let mut empty_type_voucher = voucher.clone();
    empty_type_voucher.transactions[1].t_type = "".to_string();
    let res_empty = validate_transaction_types(&empty_type_voucher, &REGULAR_TEST_STANDARD.0);
    assert!(
        matches!(
            res_empty,
            Err(VoucherCoreError::Validation(
                ValidationError::TransactionTypeNotAllowed { .. }
            ))
        ),
        "S03-F4 FAIL: empty t_type skipped allowed_t_types validation; got {:?}",
        res_empty
    );
}

#[test]
fn s03_f4_validation_rejects_spoofed_standard_name_and_whitespace_test_prefix() {
    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let creator = &ACTORS.alice.identity;
    let mut voucher = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(creator.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".to_string()),
            ..Default::default()
        },
        standard,
        standard_hash,
        &creator.signing_key,
    )
    .unwrap();

    // Spoof `voucher_standard.name` while keeping valid voucher_id and init/creator signatures.
    voucher.voucher_standard.name = "Euro Gold".to_string();
    let mut v_hash_tmp = voucher.clone();
    v_hash_tmp.voucher_id.clear();
    v_hash_tmp.transactions.clear();
    v_hash_tmp.signatures.clear();
    voucher.voucher_id = get_hash(to_canonical_json(&v_hash_tmp).unwrap());

    let vid_bytes = decode_bs58_fixed::<32>(&voucher.voucher_id, "voucher_id").unwrap();
    let nonce_bytes = decode_bs58_fixed::<16>(&voucher.voucher_nonce, "voucher_nonce").unwrap();
    voucher.transactions[0].prev_hash = get_hash_from_slices(&[&vid_bytes, &nonce_bytes]);
    let mut tx_id_tmp = voucher.transactions[0].clone();
    tx_id_tmp.t_id.clear();
    tx_id_tmp.layer2_signature = None;
    tx_id_tmp.sender_identity_signature = None;
    voucher.transactions[0].t_id = get_hash(to_canonical_json(&tx_id_tmp).unwrap());
    let t_id_32 = decode_bs58_fixed::<32>(&voucher.transactions[0].t_id, "t_id").unwrap();
    let (genesis_secret, genesis_pub) = derive_ephemeral_key_pair(
        &creator.signing_key,
        &nonce_bytes,
        "genesis",
        get_prefix_from_user_id(&creator.user_id),
    )
    .unwrap();
    let enc_ts = encrypt_transaction_timestamp(&voucher.transactions[0]).unwrap();
    let created_ms = parse_timestamp_ms(&voucher.transactions[0].t_time).unwrap();
    let l2_hash = calculate_l2_payload_hash_raw(
        TRAP_NONE_PLACEHOLDER,
        &voucher.transactions[0].t_id,
        &t_id_32,
        &genesis_pub.to_bytes(),
        TRAP_NONE_PLACEHOLDER,
        TRAP_NONE_PLACEHOLDER,
        TRAP_NONE_PLACEHOLDER,
        TRAP_NONE_PLACEHOLDER,
        TRAP_NONE_PLACEHOLDER,
        enc_ts,
        created_ms,
        voucher.transactions[0].deletable_at.as_deref(),
        "",
    );
    voucher.transactions[0].layer2_signature =
        Some(bs58::encode(sign_ed25519(&genesis_secret, &l2_hash).to_bytes()).into_string());
    voucher.transactions[0].sender_identity_signature =
        Some(bs58::encode(sign_ed25519(&creator.signing_key, &t_id_32).to_bytes()).into_string());
    let init_tx_hash = get_hash(to_canonical_json(&voucher.transactions[0]).unwrap());
    let mut csig = VoucherSignature {
        voucher_id: voucher.voucher_id.clone(),
        signature_id: String::new(),
        signer_id: creator.user_id.clone(),
        signature: String::new(),
        signature_time: voucher.creation_date.clone(),
        role: "creator".to_string(),
        details: None,
        statement: None,
    };
    csig.signature_id = csig.calculate_signature_id(&init_tx_hash).unwrap();
    csig.signature =
        bs58::encode(sign_ed25519(&creator.signing_key, csig.signature_id.as_bytes()).to_bytes())
            .into_string();
    voucher.signatures = vec![csig];

    let res_name = validate_voucher_against_standard(&voucher, standard);
    assert!(
        matches!(
            &res_name,
            Err(VoucherCoreError::Validation(ValidationError::FieldValueMismatch { field, .. }))
                if field == "voucher_standard.name"
        ),
        "S03-F4 FAIL: spoofed voucher_standard.name was not rejected; got {:?}",
        res_name
    );

    // Leading-whitespace TEST spoofing in unit and standard name
    let mut ws_unit_voucher = Voucher::default();
    ws_unit_voucher.non_redeemable_test_voucher = false;
    ws_unit_voucher.nominal_value.unit = " TEST-Euro".to_string();
    assert!(
        matches!(
            verify_anti_spoofing(&ws_unit_voucher),
            Err(VoucherCoreError::Validation(
                ValidationError::DeceptiveNaming { .. }
            ))
        ),
        "S03-F4 FAIL: leading whitespace hid TEST prefix in unit"
    );

    let mut ws_std_voucher = Voucher::default();
    ws_std_voucher.non_redeemable_test_voucher = false;
    ws_std_voucher.voucher_standard.name = "\tTEST-Minuto".to_string();
    assert!(
        matches!(
            verify_anti_spoofing(&ws_std_voucher),
            Err(VoucherCoreError::Validation(
                ValidationError::DeceptiveNaming { .. }
            ))
        ),
        "S03-F4 FAIL: leading whitespace hid TEST prefix in standard name"
    );
}

#[test]
fn s03_f4_get_failing_custom_rules_is_deterministic_across_multiple_failures() {
    let (std_multi, _) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        for key in ["r_e", "r_b", "r_d", "r_a", "r_c"] {
            s.immutable.custom_rules.insert(
                key.to_string(),
                DynamicRule {
                    expression: "false".to_string(),
                    message: format!("fail-{key}"),
                },
            );
        }
    });
    let voucher = Voucher::default();
    let expected = vec![
        "fail-r_a".to_string(),
        "fail-r_b".to_string(),
        "fail-r_c".to_string(),
        "fail-r_d".to_string(),
        "fail-r_e".to_string(),
    ];
    for _ in 0..32 {
        let got =
            get_failing_custom_rules(&voucher, &std_multi).expect("rule evaluation must succeed");
        assert_eq!(
            got, expected,
            "S03-F4 FAIL: get_failing_custom_rules order is non-deterministic"
        );
    }
}

// ===========================================================================
// S03-F5: Chain & pipeline security hardening (P2PKH anchors, anonymous redeem,
//         Option::eq, fail-closed valid_until, bounds & deduplication)
// ===========================================================================

#[allow(clippy::too_many_arguments)]
fn build_signed_crafted_tx(
    voucher: &Voucher,
    sender_id: &str,
    sender_perm_sk: &SigningKey,
    sender_eph_key: &EphemeralKey,
    recipient_id: &str,
    recipient_pk: &EdPublicKey,
    t_type: &str,
    amount: &str,
    sender_remaining_amount: Option<&str>,
    receiver_ephemeral_pub_hash: Option<String>,
    change_ephemeral_pub_hash: Option<String>,
    use_anonymous_recipient: bool,
) -> Transaction {
    let prev_tx = voucher.transactions.last().unwrap();
    let prev_hash = get_hash(to_canonical_json(prev_tx).unwrap());
    let prev_dt = DateTime::parse_from_rfc3339(&prev_tx.t_time)
        .unwrap()
        .with_timezone(&Utc);
    let t_time =
        (prev_dt + Duration::seconds(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

    let eph_pub_bytes = sender_eph_key.verifying_key().to_bytes();
    let eph_pub_b58 = bs58::encode(eph_pub_bytes).into_string();
    let ds_tag = get_ds_tag(&prev_hash, &eph_pub_b58).unwrap();

    let mut tx = Transaction {
        t_id: String::new(),
        prev_hash,
        t_type: t_type.to_string(),
        t_time,
        sender_id: if use_anonymous_recipient {
            None
        } else {
            Some(sender_id.to_string())
        },
        recipient_id: if use_anonymous_recipient {
            ANONYMOUS_ID.to_string()
        } else {
            recipient_id.to_string()
        },
        amount: amount.to_string(),
        sender_remaining_amount: sender_remaining_amount.map(str::to_string),
        receiver_ephemeral_pub_hash: receiver_ephemeral_pub_hash.clone(),
        receiver_commitment_hash: receiver_ephemeral_pub_hash
            .as_ref()
            .map(|_| get_hash(b"crafted-recv-c")),
        sender_ephemeral_pub: Some(eph_pub_b58),
        privacy_guard: None,
        trap_data: None,
        layer2_signature: None,
        deletable_at: None,
        change_ephemeral_pub_hash: change_ephemeral_pub_hash.clone(),
        change_commitment_hash: change_ephemeral_pub_hash
            .as_ref()
            .map(|_| get_hash(b"crafted-chg-c")),
        genesis_blinding_scalar: None,
        sender_identity_signature: None,
    };

    tx.t_id = get_hash(to_canonical_json(&tx).unwrap());
    let t_id_32 = decode_bs58_fixed::<32>(&tx.t_id, "t_id").unwrap();
    let blinding_h = sender_eph_key.blinding_scalar().unwrap();
    let e_point = sender_eph_key.public_point().unwrap();
    let c_point = sender_eph_key.commitment_point().unwrap();

    let payload = RecipientPayload {
        sender_permanent_did: sender_id.to_string(),
        target_prefix: recipient_id.split(':').next().unwrap_or("").to_string(),
        timestamp: 1,
        next_key_seed: bs58::encode([0x5Au8; 32]).into_string(),
        input_key_seed: Some(bs58::encode(sender_eph_key.input_seed().unwrap()).into_string()),
    };
    let guard_bytes = to_canonical_json(&payload).unwrap().into_bytes();
    tx.privacy_guard =
        Some(encrypt_recipient_payload(&guard_bytes, recipient_pk, recipient_id).unwrap());

    let guard_hash = privacy_guard_commitment(tx.privacy_guard.as_deref());
    let trap = generate_sst_v5_proof(
        sender_perm_sk,
        &blinding_h,
        &e_point,
        &c_point,
        &ds_tag,
        &tx.t_id,
        &guard_hash,
    )
    .unwrap();
    tx.trap_data = Some(trap);

    let l2_vid = extract_layer2_voucher_id(voucher).unwrap();
    let trap = tx.trap_data.as_ref().unwrap();
    let payload_hash = calculate_l2_payload_hash_raw(
        &l2_vid,
        &ds_tag,
        &t_id_32,
        &eph_pub_bytes,
        &trap.commitment_c,
        &trap.trap_p,
        &trap.sigma_c,
        &trap.sigma_z_x,
        &trap.sigma_z_h,
        encrypt_transaction_timestamp(&tx).unwrap(),
        parse_timestamp_ms(&tx.t_time).unwrap(),
        tx.deletable_at.as_deref(),
        &guard_hash,
    );
    tx.layer2_signature =
        Some(bs58::encode(sender_eph_key.sign(&payload_hash).to_bytes()).into_string());
    if tx.sender_id.is_some() {
        tx.sender_identity_signature =
            Some(bs58::encode(sign_ed25519(sender_perm_sk, &t_id_32).to_bytes()).into_string());
    }
    tx
}

#[test]
fn s03_f5_missing_p2pkh_output_anchors_and_unexpected_change_anchor_rejected() {
    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let creator = &ACTORS.alice.identity;
    let recipient = &ACTORS.bob.identity;

    let base_voucher = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(creator.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P4Y".to_string()),
            ..Default::default()
        },
        standard,
        standard_hash,
        &creator.signing_key,
    )
    .unwrap();
    let holder_key = derive_holder_key(&base_voucher, &creator.signing_key);

    let mut registry = StandardRegistry::new();
    registry
        .insert(standard.immutable.identity.uuid.clone(), standard.clone())
        .unwrap();

    // 1. Genuinely signed transfer with `receiver_ephemeral_pub_hash: None`
    let mut v_missing_recv = base_voucher.clone();
    let tx_missing_recv = build_signed_crafted_tx(
        &base_voucher,
        &creator.user_id,
        &creator.signing_key,
        &holder_key,
        &recipient.user_id,
        &recipient.public_key,
        "transfer",
        "100.00",
        None,
        None,
        None,
        true,
    );
    v_missing_recv.transactions.push(tx_missing_recv);

    let res_l1_missing_recv = validate_voucher_against_standard(&v_missing_recv, standard);
    assert!(
        matches!(res_l1_missing_recv, Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg))) if msg.contains("receiver_ephemeral_pub_hash")),
        "S03-F5 FAIL: expected InvalidTransaction(missing receiver_ephemeral_pub_hash), got {:?}",
        res_l1_missing_recv
    );

    let bundle_missing_recv = TransactionBundle {
        sender_id: creator.user_id.clone(),
        recipient_id: recipient.user_id.clone(),
        vouchers: vec![v_missing_recv],
        ..Default::default()
    };
    let res_pipe_missing_recv = ValidationPipeline::validate_incoming_bundle(
        &bundle_missing_recv,
        recipient,
        &registry,
        None,
        0,
        false,
    );
    assert!(
        matches!(res_pipe_missing_recv, Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg))) if msg.contains("receiver_ephemeral_pub_hash")),
        "S03-F5 FAIL: expected pipeline InvalidTransaction(missing receiver_ephemeral_pub_hash), got {:?}",
        res_pipe_missing_recv
    );

    // Compute valid 32-byte receiver pair for B and C
    let (recv_pt, _recv_c) =
        derive_stealth_output_pair(&recipient.public_key, &[0x5Au8; 32]).unwrap();
    let valid_recv_hash = get_hash(recv_pt.compress().as_bytes());
    let valid_change_hash = get_hash([0x33u8; 32]);

    // 2. Genuinely signed split with `change_ephemeral_pub_hash: None`
    let mut v_split_no_change = base_voucher.clone();
    let tx_split_no_change = build_signed_crafted_tx(
        &base_voucher,
        &creator.user_id,
        &creator.signing_key,
        &holder_key,
        &recipient.user_id,
        &recipient.public_key,
        "split",
        "40.00",
        Some("60.00"),
        Some(valid_recv_hash.clone()),
        None,
        true,
    );
    v_split_no_change.transactions.push(tx_split_no_change);
    let res_split_no_change = validate_voucher_against_standard(&v_split_no_change, standard);
    assert!(
        matches!(res_split_no_change, Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg))) if msg.contains("change_ephemeral_pub_hash")),
        "S03-F5 FAIL: expected InvalidTransaction(missing change_ephemeral_pub_hash), got {:?}",
        res_split_no_change
    );

    // 3. Genuinely signed transfer with spurious `change_ephemeral_pub_hash: Some(...)`
    let mut v_transfer_spurious_change = base_voucher;
    let tx_transfer_spurious_change = build_signed_crafted_tx(
        &v_transfer_spurious_change,
        &creator.user_id,
        &creator.signing_key,
        &holder_key,
        &recipient.user_id,
        &recipient.public_key,
        "transfer",
        "100.00",
        None,
        Some(valid_recv_hash),
        Some(valid_change_hash),
        true,
    );
    v_transfer_spurious_change
        .transactions
        .push(tx_transfer_spurious_change);
    let res_spurious_change =
        validate_voucher_against_standard(&v_transfer_spurious_change, standard);
    assert!(
        matches!(
            res_spurious_change,
            Err(VoucherCoreError::Validation(ValidationError::ChangeCommitmentHashMismatch { ref reason, .. }))
                if reason.contains("must not carry change anchors")
        ),
        "S03-F5 FAIL: expected ChangeCommitmentHashMismatch(spurious change anchor), got {:?}",
        res_spurious_change
    );
}

#[test]
fn s03_f5_pipeline_rejects_anonymous_redeem_to_non_creator() {
    let (standard, _hash, alice, bob, voucher_at_bob, secrets) = setup_voucher_with_one_tx();
    let charlie = &ACTORS.charlie.identity;
    let bob_eph = derive_recipient_holder_key(bob, &secrets.recipient_seed);

    let mut registry = StandardRegistry::new();
    registry
        .insert(standard.immutable.identity.uuid.clone(), standard.clone())
        .unwrap();

    // Bob creates a Flexible-mode (anonymous) `redeem` addressed to Charlie (non-creator!).
    // Direct creation via `create_redeem_transaction` must now fail closed (S04-Q3).
    assert!(matches!(
        voucher_at_bob.create_redeem_transaction(
            standard,
            &bob.user_id,
            &bob.signing_key,
            &bob_eph,
            &charlie.user_id,
            "40.00",
            Some(true),
        ),
        Err(VoucherCoreError::Validation(
            ValidationError::InvalidRedeemRecipient { .. }
        ))
    ));

    // Craft the spoofed non-creator redeem by creating an honest anonymous transfer to Charlie,
    // switching `t_type` to "redeem", and re-signing so `ValidationPipeline` is still tested.
    let (mut spoofed_redeem_voucher, _) = voucher_at_bob
        .create_transaction(
            standard,
            &bob.user_id,
            &bob.signing_key,
            &bob_eph,
            &charlie.user_id,
            "40.00",
            Some(true),
        )
        .expect("base transfer tx creation");
    let l2_v_id =
        human_money_core::services::l2_gateway::extract_layer2_voucher_id(&spoofed_redeem_voucher)
            .expect("extract l2 voucher id");
    let mut forged_tx = spoofed_redeem_voucher.transactions.pop().unwrap();
    forged_tx.t_type = "redeem".to_string();
    let mut preimage = forged_tx.clone();
    preimage.t_id = String::new();
    preimage.trap_data = None;
    preimage.layer2_signature = None;
    preimage.sender_identity_signature = None;
    preimage.privacy_guard = None;
    forged_tx.t_id = human_money_core::services::crypto::get_hash(
        human_money_core::services::utils::to_canonical_json(&preimage).unwrap(),
    );
    let ds_tag = forged_tx.trap_data.as_ref().unwrap().ds_tag.clone();
    let guard_hash = human_money_core::services::l2_gateway::privacy_guard_commitment(
        forged_tx.privacy_guard.as_deref(),
    );
    forged_tx.trap_data = Some(
        human_money_core::services::trap_manager::generate_sst_v5_proof(
            &bob.signing_key,
            &bob_eph.blinding_scalar().unwrap(),
            &bob_eph.public_point().unwrap(),
            &bob_eph.commitment_point().unwrap(),
            &ds_tag,
            &forged_tx.t_id,
            &guard_hash,
        )
        .unwrap(),
    );
    let forged_tx = human_money_core::test_utils::resign_transaction_ext(
        forged_tx,
        &bob.signing_key,
        &l2_v_id,
        Some(&bob_eph),
    );
    spoofed_redeem_voucher.transactions.push(forged_tx);

    let bundle_to_charlie = TransactionBundle {
        sender_id: bob.user_id.clone(),
        recipient_id: charlie.user_id.clone(),
        vouchers: vec![spoofed_redeem_voucher],
        ..Default::default()
    };

    let res_charlie = ValidationPipeline::validate_incoming_bundle(
        &bundle_to_charlie,
        charlie,
        &registry,
        None,
        0,
        false,
    );
    assert!(
        matches!(
            res_charlie,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidRedeemRecipient { .. }
            ))
        ),
        "S03-F5 FAIL: anonymous redeem to non-creator Charlie passed ValidationPipeline; got {:?}",
        res_charlie
    );

    // Control: legitimate Flexible-mode `redeem` sent to creator Alice must pass.
    let (legit_redeem_voucher, _) = voucher_at_bob
        .create_redeem_transaction(
            standard,
            &bob.user_id,
            &bob.signing_key,
            &bob_eph,
            &alice.user_id,
            "40.00",
            Some(true),
        )
        .expect("legit redeem tx creation");

    let bundle_to_alice = TransactionBundle {
        sender_id: bob.user_id.clone(),
        recipient_id: alice.user_id.clone(),
        vouchers: vec![legit_redeem_voucher],
        ..Default::default()
    };
    assert_eq!(
        ValidationPipeline::validate_incoming_bundle(
            &bundle_to_alice,
            alice,
            &registry,
            None,
            0,
            false,
        ),
        Ok(())
    );
}

#[test]
fn s03_f5_chain_option_eq_and_fail_closed_valid_until_and_flexible_sender_hygiene() {
    let (standard, _hash, alice, bob, voucher_at_bob, _secrets) = setup_voucher_with_one_tx();

    // 1. `verify_transaction_basics` redeem Option::eq `(None == None)` bug + missing creator_profile.id
    let mut redeem_tx = Transaction {
        t_type: "redeem".to_string(),
        amount: "40.00".to_string(),
        sender_id: Some(bob.user_id.clone()),
        recipient_id: "bad:2".to_string(),
        ..Default::default()
    };
    let mut v_bad_creator = Voucher::default();
    v_bad_creator.creator_profile.id = Some("bad:1".to_string());
    assert!(
        matches!(
            verify_transaction_basics(&redeem_tx, &v_bad_creator, false),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidRedeemRecipient { .. }
            ))
        ),
        "S03-F5 FAIL: Option::eq treated two invalid colon-containing IDs as creator match"
    );

    let v_no_creator = Voucher::default();
    redeem_tx.recipient_id = alice.user_id.clone();
    assert!(
        matches!(
            verify_transaction_basics(&redeem_tx, &v_no_creator, false),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidRedeemRecipient { .. }
            ))
        ),
        "S03-F5 FAIL: redeem accepted when creator_profile.id was None"
    );

    // 2. `verify_transactions` with malformed `valid_until` on transfer back to creator must fail closed
    let (pub_min_dur_std, pub_min_dur_hash) = create_custom_standard(standard, |s| {
        s.immutable.features.privacy_mode = PrivacyMode::Public;
        s.immutable.issuance.issuance_minimum_validity_duration = "P1Y".to_string();
    });
    let pub_voucher = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P4Y".to_string()),
            ..Default::default()
        },
        &pub_min_dur_std,
        &pub_min_dur_hash,
        &alice.signing_key,
    )
    .unwrap();
    let alice_eph = derive_holder_key(&pub_voucher, &alice.signing_key);
    let (pub_at_bob, pub_secrets) = pub_voucher
        .create_transfer_transaction(
            &pub_min_dur_std,
            &alice.user_id,
            &alice.signing_key,
            &alice_eph,
            &bob.user_id,
            "100.00",
            None,
        )
        .unwrap();
    let bob_pub_eph = derive_recipient_holder_key(bob, &pub_secrets.recipient_seed);
    let (mut v_to_creator, _) = pub_at_bob
        .create_transfer_transaction(
            &pub_min_dur_std,
            &bob.user_id,
            &bob.signing_key,
            &bob_pub_eph,
            &alice.user_id,
            "100.00",
            None,
        )
        .unwrap();
    assert_eq!(v_to_creator.transactions.last().unwrap().t_type, "transfer");
    assert_eq!(
        v_to_creator.transactions.last().unwrap().recipient_id,
        alice.user_id
    );
    v_to_creator.valid_until = "not-a-date".to_string();
    let res_malformed_vu = verify_transactions(&v_to_creator, &pub_min_dur_std);
    assert!(
        matches!(
            res_malformed_vu,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidDateLogic { .. }
            ))
        ),
        "S03-F5 FAIL: malformed voucher.valid_until skipped issuance check instead of failing closed; got {:?}",
        res_malformed_vu
    );

    // 3. `validate_privacy_mode` in Flexible mode rejects `Some("anonymous")` and whitespace `sender_id`
    let mut v_anon_sender = voucher_at_bob.clone();
    v_anon_sender.transactions[1].sender_id = Some(ANONYMOUS_ID.to_string());
    let res_anon_sender = validate_privacy_mode(&v_anon_sender, &PrivacyMode::Flexible);
    assert!(
        matches!(res_anon_sender, Err(VoucherCoreError::Validation(ValidationError::PrivacyModeViolation { ref reason, .. })) if reason.contains("anonymous")),
        "S03-F5 FAIL: expected PrivacyModeViolation for explicit anonymous sender_id, got {:?}",
        res_anon_sender
    );

    let mut v_ws_sender = voucher_at_bob;
    v_ws_sender.transactions[1].sender_id = Some(format!(" {} ", alice.user_id));
    let res_ws_sender = validate_privacy_mode(&v_ws_sender, &PrivacyMode::Flexible);
    assert!(
        matches!(res_ws_sender, Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg))) if msg.contains("sender_id")),
        "S03-F5 FAIL: expected InvalidTransaction for whitespace-padded sender_id, got {:?}",
        res_ws_sender
    );

    // 4. `verify_transaction_basics` rejects oversized `voucher_nonce` before decoding
    let mut v_oversized_nonce = Voucher::default();
    v_oversized_nonce.voucher_nonce = "1".repeat(512);
    let init_tx = Transaction {
        t_type: "init".to_string(),
        ..Default::default()
    };
    assert!(
        matches!(
            verify_transaction_basics(&init_tx, &v_oversized_nonce, true),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction(_)
            ))
        ),
        "S03-F5 FAIL: oversized voucher_nonce should fail closed cleanly"
    );
}

#[test]
fn s03_f5_pipeline_step2_rejects_malformed_epoch_start_time_even_on_empty_bundle() {
    let res = ValidationPipeline::validate_incoming_bundle(
        &TransactionBundle::default(),
        &ACTORS.bob.identity,
        &StandardRegistry::new(),
        Some("not-a-timestamp"),
        1,
        false,
    );
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Wallet(
                WalletError::InvalidTimestamp { .. }
            ))
        ),
        "S03-F5 FAIL: malformed epoch_start_time ignored on empty bundle; got {:?}",
        res
    );
}

// ===========================================================================
// S03-F6 / S03-F7 / S03-F8: Single-root CEL, immutable issuer/rounding & issuance invariants
// ===========================================================================

#[test]
fn s03_f6_cel_engine_has_single_voucher_root_only() {
    let voucher = json!({
        "nominal_value": { "amount": "50.00", "unit": "Minuto" },
        "transactions": [
            { "t_type": "init", "amount": "50.00" },
            { "t_type": "transfer", "amount": "15" }
        ]
    });

    assert_eq!(
        DynamicPolicyEngine::evaluate_rule(
            "Voucher.transactions.exists(t, t.amount == '15')",
            &voucher,
        ),
        Ok(true)
    );

    let unbound_tx = DynamicPolicyEngine::evaluate_rule("Transaction.amount == '15'", &voucher);
    assert!(
        matches!(unbound_tx, Err(PolicyEngineError::EvaluationError(_))),
        "S03-F6 FAIL: Transaction root must no longer be bound in CEL; got {:?}",
        unbound_tx
    );
}

#[test]
fn s03_f7_standard_issuer_id_and_rounding_bound_to_immutable_hash() {
    let (orig_std, orig_hash, alice, _bob, voucher, _secrets) = setup_voucher_with_one_tx();

    // 1. Re-signing mutable zone under foreign key while keeping immutable.identity.issuer_id fails.
    let mut forged = orig_std.clone();
    forged.mutable.metadata.issuer_name = "Forged Name".to_string();
    forged.signature = None;
    let hash_to_sign = get_hash(to_canonical_json(&forged).unwrap());
    let foreign_sig = sign_ed25519(&alice.signing_key, hash_to_sign.as_bytes());
    forged.signature = Some(
        human_money_core::models::voucher_standard_definition::SignatureBlock {
            signature: bs58::encode(foreign_sig.to_bytes()).into_string(),
        },
    );
    assert_eq!(
        forged.verify_signature().ok(),
        Some(false),
        "S03-F7 FAIL: foreign signature accepted without altering immutable.identity.issuer_id"
    );
    let forged_toml = toml::to_string(&forged).unwrap();
    assert!(
        matches!(
            human_money_core::models::voucher_standard_definition::VoucherStandardDefinition::from_toml(&forged_toml),
            Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidSignature
            ))
        ),
        "S03-F7 FAIL: from_toml accepted foreign signature"
    );

    // 2. Replacing immutable.identity.issuer_id or round_up_validity_to changes logic_hash.
    let mut swapped_issuer = orig_std.clone();
    swapped_issuer.immutable.identity.issuer_id = alice.user_id.clone();
    swapped_issuer.signature = None;
    let swapped_sign_hash = get_hash(to_canonical_json(&swapped_issuer).unwrap());
    let alice_sig = sign_ed25519(&alice.signing_key, swapped_sign_hash.as_bytes());
    swapped_issuer.signature = Some(
        human_money_core::models::voucher_standard_definition::SignatureBlock {
            signature: bs58::encode(alice_sig.to_bytes()).into_string(),
        },
    );
    let swapped_hash = swapped_issuer.compute_logic_hash().unwrap();
    assert_ne!(swapped_hash, orig_hash);
    assert!(
        matches!(
            human_money_core::services::voucher_validation::verify_standard_identity(
                &voucher,
                &swapped_issuer,
            ),
            Err(VoucherCoreError::Standard(
                StandardDefinitionError::StandardHashMismatch
            ))
        ),
        "S03-F7 FAIL: swapped immutable.identity.issuer_id matched original voucher logic_hash"
    );

    let (_rounded_std, rounded_hash) = create_custom_standard(orig_std, |s| {
        s.immutable.issuance.round_up_validity_to = Some("P1Y".to_string());
    });
    assert_ne!(
        rounded_hash, orig_hash,
        "S03-F7 FAIL: round_up_validity_to must participate in immutable logic_hash"
    );

    // 3. Explicit issuer pin rejects foreign issuer_id on TOML import and accepts matching pin.
    let swapped_toml = toml::to_string(&swapped_issuer).unwrap();
    let pin_res = human_money_core::models::voucher_standard_definition::VoucherStandardDefinition::from_toml_with_issuer_pin(
        &swapped_toml,
        Some(&orig_std.immutable.identity.issuer_id),
    );
    assert!(
        matches!(
            pin_res,
            Err(VoucherCoreError::Standard(
                StandardDefinitionError::IssuerPinViolation
            ))
        ),
        "S03-F7 FAIL: issuer pin did not reject mismatched issuer_id; got {:?}",
        pin_res
    );
    assert!(
        human_money_core::models::voucher_standard_definition::VoucherStandardDefinition::from_toml_with_issuer_pin(
            &swapped_toml,
            Some(&alice.user_id),
        )
        .is_ok(),
        "S03-F7 FAIL: explicit issuer pin rejected matching signer"
    );
}

#[test]
fn s03_f8_standard_validate_invariants_rejects_malformed_issuance_config() {
    type StandardMutator =
        fn(&mut human_money_core::models::voucher_standard_definition::VoucherStandardDefinition);
    let base = REGULAR_TEST_STANDARD.0.clone();

    let invalid_cases: Vec<(&str, StandardMutator)> = vec![
        ("reversed validity_duration_range", |s| {
            s.immutable.issuance.validity_duration_range =
                vec!["P5Y".to_string(), "P1Y".to_string()];
        }),
        ("single-element validity_duration_range", |s| {
            s.immutable.issuance.validity_duration_range = vec!["P1Y".to_string()];
        }),
        ("malformed issuance_minimum_validity_duration", |s| {
            s.immutable.issuance.issuance_minimum_validity_duration = "NOT-ISO".to_string();
        }),
        ("unsupported round_up_validity_to", |s| {
            s.immutable.issuance.round_up_validity_to = Some("P99D".to_string());
        }),
        ("reversed additional_signatures_range", |s| {
            s.immutable.issuance.additional_signatures_range = vec![3, 1];
        }),
        ("single-element additional_signatures_range", |s| {
            s.immutable.issuance.additional_signatures_range = vec![1];
        }),
        ("whitespace role in allowed_signature_roles", |s| {
            s.immutable.issuance.allowed_signature_roles = vec![" guarantor ".to_string()];
        }),
        ("reserved creator role in allowed_signature_roles", |s| {
            s.immutable.issuance.allowed_signature_roles = vec!["Creator".to_string()];
        }),
        ("empty allowed_signature_roles when sigs required", |s| {
            s.immutable.issuance.additional_signatures_range = vec![1, 2];
            s.immutable.issuance.allowed_signature_roles.clear();
        }),
    ];

    for (label, mutate) in invalid_cases {
        let mut candidate = base.clone();
        mutate(&mut candidate);
        let res = candidate.validate_invariants();
        assert!(
            matches!(
                res,
                Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidFormat(_)
                ))
            ),
            "S03-F8 FAIL: expected InvalidFormat for invalid config ({label}), got {:?}",
            res
        );
    }

    // Even when properly signed, StandardRegistry::insert must reject invalid invariants fail-closed.
    let (bad_signed, _) = create_custom_standard(&base, |s| {
        s.immutable.issuance.additional_signatures_range = vec![4, 2];
    });
    let mut registry = StandardRegistry::new();
    let res_insert = registry.insert(bad_signed.immutable.identity.uuid.clone(), bad_signed);
    assert!(
        matches!(
            res_insert,
            Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(_)
            ))
        ),
        "S03-F8 FAIL: StandardRegistry::insert accepted signed invalid issuance config; got {:?}",
        res_insert
    );
}
