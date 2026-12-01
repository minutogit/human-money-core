// tests/core_logic/security/identity_trap_audit.rs
//!
//! SST V5 (Publicly Verifiable Pedersen-VRF Sigma Proof) lifecycle audit:
//! generation determinism -> public ZK Sigma verification on every hop ->
//! autonomous collision extraction -> framing & malleability resistance.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{SigningKey, VerifyingKey};
use human_money_core::VoucherCoreError;
use human_money_core::error::ValidationError;
use human_money_core::models::conflict::TransactionFingerprint;
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{
    NewVoucherData, Transaction, TrapData, ValueDefinition, Voucher,
};
use human_money_core::services::conflict_manager::{
    create_fingerprint_for_transaction, encrypt_transaction_timestamp,
};
use human_money_core::services::crypto::{
    create_user_id, decode_bs58_fixed, derive_owned_ephemeral_key, ed25519_pk_to_curve_point,
    generate_ed25519_keypair_for_tests, get_ds_tag, get_hash, get_hash_from_slices, sign_ed25519,
};
use human_money_core::services::l2_gateway::{
    calculate_l2_payload_hash_raw, extract_layer2_voucher_id, privacy_guard_commitment,
};
use human_money_core::services::trap_manager::{
    extract_sst_v5_identity, generate_sst_v5_proof, verify_sst_v5_proof,
};
use human_money_core::services::utils::parse_timestamp_ms;
use human_money_core::test_utils::{
    ACTORS, MINUTO_STANDARD, REGULAR_TEST_STANDARD, add_voucher_to_wallet, derive_holder_key,
    setup_in_memory_wallet, sign_proof_fingerprints,
};
use rand::rngs::OsRng;
use std::collections::HashMap;

// Helper function to add two little-endian 32-byte arrays representing large integers
fn add_bytes_le(a: &[u8; 32], b: &[u8; 32]) -> Option<[u8; 32]> {
    let mut result = [0u8; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        result[i] = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    if carry > 0 {
        None // overflowed 256 bits
    } else {
        Some(result)
    }
}

/// Builds a signed SST V5 gossip fingerprint carrying the full Sigma proof.
fn make_signed_fp(
    t_id: &str,
    trap: &TrapData,
    key: &human_money_core::services::crypto::EphemeralKey,
) -> TransactionFingerprint {
    let mut tx = [Transaction {
        t_id: t_id.to_string(),
        prev_hash: trap.ds_tag.clone(),
        t_type: "gossip_soft_placeholder".into(),
        trap_data: Some(trap.clone()),
        ..Default::default()
    }];
    sign_proof_fingerprints(&mut tx, key)
        .into_iter()
        .next()
        .unwrap()
}

/// Derives the collision context using canonical Base58 32-byte encodings.
fn sst_context(prev_hash: &str, eph32: &[u8; 32]) -> String {
    get_hash_from_slices(&[prev_hash.as_bytes(), eph32])
}

/// Test 1: test_fabricated_shards_do_not_reveal_or_frame_identity
#[test]
fn test_fabricated_shards_do_not_reveal_or_frame_identity() {
    let sk = SigningKey::generate(&mut OsRng);
    let input = derive_owned_ephemeral_key(&sk, &[0x11u8; 32]).unwrap();
    let eph = input.verifying_key().to_bytes();
    let eph_b58 = bs58::encode(eph).into_string();
    let ds_tag = sst_context("prev_hash_test_1", &eph);
    let c_pt_b58 = bs58::encode(input.commitment_bytes().unwrap()).into_string();

    let p_fake = || {
        bs58::encode(
            (Scalar::random(&mut OsRng) * ED25519_BASEPOINT_POINT)
                .compress()
                .as_bytes(),
        )
        .into_string()
    };
    let s_fake = || bs58::encode(Scalar::random(&mut OsRng).to_bytes()).into_string();
    let fp1 = TransactionFingerprint {
        ds_tag: ds_tag.clone(),
        t_id: bs58::encode([0xA1u8; 32]).into_string(),
        sender_ephemeral_pub: eph_b58.clone(),
        commitment_c: c_pt_b58.clone(),
        trap_p: p_fake(),
        sigma_c: s_fake(),
        sigma_z_x: s_fake(),
        sigma_z_h: s_fake(),
        ..Default::default()
    };
    let fp2 = TransactionFingerprint {
        ds_tag: ds_tag.clone(),
        t_id: bs58::encode([0xB2u8; 32]).into_string(),
        sender_ephemeral_pub: eph_b58,
        commitment_c: c_pt_b58,
        trap_p: p_fake(),
        sigma_c: s_fake(),
        sigma_z_x: s_fake(),
        sigma_z_h: s_fake(),
        ..Default::default()
    };

    // Positive precondition: proof fields are valid 32-byte Base58 encodings.
    decode_bs58_fixed::<32>(&fp1.commitment_c, "commitment_c").unwrap();
    decode_bs58_fixed::<32>(&fp1.trap_p, "trap_p").unwrap();
    decode_bs58_fixed::<32>(&fp2.trap_p, "trap_p").unwrap();
    decode_bs58_fixed::<32>(&fp2.sigma_c, "sigma_c").unwrap();

    let extract_res = extract_sst_v5_identity(&fp1, &fp2);
    assert!(
        matches!(
            extract_res,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidSstProof { .. }
            ))
        ),
        "Fabricated proofs must fail closed at Sigma verification, got: {:?}",
        extract_res
    );
}

/// Test 2: test_honest_double_spend_identity_always_recovered
#[test]
fn test_honest_double_spend_identity_always_recovered() {
    let sk = SigningKey::generate(&mut OsRng);
    let original_ver_key = sk.verifying_key();
    let id_point = ed25519_pk_to_curve_point(&original_ver_key).unwrap();

    let input = derive_owned_ephemeral_key(&sk, &[0x22u8; 32]).unwrap();
    let eph = input.verifying_key().to_bytes();
    let ds_tag = sst_context("prev_hash_test_2", &eph);
    let t_a = bs58::encode([0x10u8; 32]).into_string();
    let t_b = bs58::encode([0x20u8; 32]).into_string();

    let trap1 = generate_sst_v5_proof(
        &sk,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &ds_tag,
        &t_a,
        "",
    )
    .unwrap();
    let trap2 = generate_sst_v5_proof(
        &sk,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &ds_tag,
        &t_b,
        "",
    )
    .unwrap();

    assert_eq!(trap1.ds_tag, trap2.ds_tag, "same input => identical ds_tag");
    assert_eq!(trap1.commitment_c, trap2.commitment_c);
    assert_ne!(trap1.trap_p, trap2.trap_p, "distinct t_ids => distinct P_i");

    let fp1 = make_signed_fp(&t_a, &trap1, &input);
    let fp2 = make_signed_fp(&t_b, &trap2, &input);
    let recovered_id = extract_sst_v5_identity(&fp1, &fp2).unwrap();
    assert_eq!(recovered_id, id_point);

    let compressed_bytes = recovered_id.compress().to_bytes();
    let ver_key = VerifyingKey::from_bytes(&compressed_bytes)
        .expect("recovered point must decompress to a valid VerifyingKey");
    assert_eq!(ver_key, original_ver_key);

    let expected_user_id = create_user_id(&original_ver_key, None).unwrap();
    let reconstructed_user_id = create_user_id(&ver_key, None).unwrap();
    assert_eq!(reconstructed_user_id, expected_user_id);
}

/// Test 3: test_trap_replay_rejected_by_shard_mismatch
#[test]
fn test_trap_replay_rejected_by_shard_mismatch() {
    let sk = SigningKey::generate(&mut OsRng);
    let input = derive_owned_ephemeral_key(&sk, &[0x33u8; 32]).unwrap();
    let eph = input.verifying_key().to_bytes();
    let ds_tag = sst_context("prev_hash_test_3", &eph);
    let t_a = bs58::encode([0x31u8; 32]).into_string();
    let t_b = bs58::encode([0x32u8; 32]).into_string();

    let trap_a = generate_sst_v5_proof(
        &sk,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &ds_tag,
        &t_a,
        "",
    )
    .unwrap();

    // Positive baseline: honest proof verifies cleanly for tx_A.
    verify_sst_v5_proof(&trap_a, &eph, &ds_tag, &t_a, "")
        .expect("Positive baseline: honest proof must verify for tx_A");

    // 1. Direct public ZK check rejects replaying trap_a onto tx_B.
    let result = verify_sst_v5_proof(&trap_a, &eph, &ds_tag, &t_b, "");
    assert!(
        matches!(
            result,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidSstProof { .. }
            ))
        ),
        "Expected InvalidSstProof for replayed trap_data, got: {:?}",
        result
    );

    // 2. Autonomous collision path also rejects replayed proof under tx_B.
    let fp_copy = make_signed_fp(&t_b, &trap_a, &input);
    let fp_a = make_signed_fp(&t_a, &trap_a, &input);
    assert_eq!(fp_copy.trap_p, fp_a.trap_p);
    assert_eq!(fp_copy.sigma_c, fp_a.sigma_c);
    let replay_result = extract_sst_v5_identity(&fp_a, &fp_copy);
    assert!(
        matches!(
            replay_result,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidSstProof { .. }
            ))
        ),
        "Expected InvalidSstProof rejection on replayed proof, got: {:?}",
        replay_result
    );
}

/// Test 4: test_forged_witness_without_key_knowledge_rejected
#[test]
fn test_forged_witness_without_key_knowledge_rejected() {
    let sk = SigningKey::generate(&mut OsRng);
    let input = derive_owned_ephemeral_key(&sk, &[0x44u8; 32]).unwrap();
    let eph = input.verifying_key().to_bytes();
    let ds_tag = sst_context("prev_hash_test_4", &eph);
    let honest_tid = bs58::encode([0x40u8; 32]).into_string();

    let honest_trap = generate_sst_v5_proof(
        &sk,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &ds_tag,
        &honest_tid,
        "",
    )
    .unwrap();

    // Positive baseline: honest proof passes verification.
    verify_sst_v5_proof(&honest_trap, &eph, &ds_tag, &honest_tid, "")
        .expect("Positive baseline: genuine SST V5 proof must pass verification");

    // Attacker tries to forge a Sigma proof over 200 random attempts without knowing x.
    for _ in 0..200 {
        let fake_trap = TrapData {
            ds_tag: ds_tag.clone(),
            commitment_c: honest_trap.commitment_c.clone(),
            trap_p: bs58::encode(
                (Scalar::random(&mut OsRng) * ED25519_BASEPOINT_POINT)
                    .compress()
                    .as_bytes(),
            )
            .into_string(),
            sigma_c: bs58::encode(Scalar::random(&mut OsRng).to_bytes()).into_string(),
            sigma_z_x: bs58::encode(Scalar::random(&mut OsRng).to_bytes()).into_string(),
            sigma_z_h: bs58::encode(Scalar::random(&mut OsRng).to_bytes()).into_string(),
        };

        let verify_result = verify_sst_v5_proof(&fake_trap, &eph, &ds_tag, &honest_tid, "");
        assert!(
            matches!(
                verify_result,
                Err(VoucherCoreError::Validation(
                    ValidationError::InvalidSstProof { .. }
                ))
            ),
            "Expected InvalidSstProof rejection for forged Sigma proof, got: {:?}",
            verify_result
        );
    }
}

/// Test 5: test_ds_tag_prefix_independent
#[test]
fn test_ds_tag_prefix_independent() {
    let (root_pub, root_sk) = generate_ed25519_keypair_for_tests(Some("sai_ds_tag_root"));
    let mobile_id = create_user_id(&root_pub, Some("mobile")).unwrap();
    let pc_id = create_user_id(&root_pub, Some("pc")).unwrap();
    let expected_point = ed25519_pk_to_curve_point(&root_pub).unwrap();

    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let voucher = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(mobile_id.clone()),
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
        &root_sk,
    )
    .unwrap();

    let holder_key = derive_holder_key(&voucher, &root_sk);

    // Spend the exact same input under two different SAI prefixes for the same root keypair.
    let (v_mobile, _) = Transaction::create(
        &voucher,
        standard,
        &mobile_id,
        &root_sk,
        &holder_key,
        &ACTORS.bob.identity.user_id,
        "40.00",
        Some(false),
    )
    .unwrap();
    let (v_pc, _) = Transaction::create(
        &voucher,
        standard,
        &pc_id,
        &root_sk,
        &holder_key,
        &ACTORS.charlie.identity.user_id,
        "50.00",
        Some(false),
    )
    .unwrap();

    let tx_mobile = v_mobile.transactions.last().unwrap();
    let tx_pc = v_pc.transactions.last().unwrap();
    let trap_mobile = tx_mobile.trap_data.as_ref().unwrap();
    let trap_pc = tx_pc.trap_data.as_ref().unwrap();

    assert_eq!(
        trap_mobile.ds_tag, trap_pc.ds_tag,
        "Double-spends across distinct SAI prefixes must yield the exact same ds_tag"
    );
    assert_eq!(
        trap_mobile.ds_tag,
        get_ds_tag(
            &tx_mobile.prev_hash,
            tx_mobile.sender_ephemeral_pub.as_deref().unwrap()
        )
        .unwrap(),
        "ds_tag must commit exclusively to Base58-decoded (prev_hash, sender_ephemeral_pub)"
    );

    let fp_mobile = create_fingerprint_for_transaction(tx_mobile, &v_mobile).unwrap();
    let fp_pc = create_fingerprint_for_transaction(tx_pc, &v_pc).unwrap();
    assert_eq!(
        extract_sst_v5_identity(&fp_mobile, &fp_pc).unwrap(),
        expected_point,
        "Autonomous collision extraction must recover the permanent root key across SAI prefixes"
    );
}

/// Test 6: test_scalar_malleability_no_bypass
/// Scalar Malleability via from_bytes_mod_order — SST V5 parses proof scalars
/// strictly canonically, so malleated encodings are rejected outright.
#[test]
fn test_scalar_malleability_no_bypass() {
    const L_BYTES: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    let sk = SigningKey::generate(&mut OsRng);
    let expected_point = ed25519_pk_to_curve_point(&sk.verifying_key()).unwrap();
    let input = derive_owned_ephemeral_key(&sk, &[0x66u8; 32]).unwrap();
    let eph = input.verifying_key().to_bytes();
    let ds_tag = sst_context("prev_hash_test_6", &eph);
    let t1 = bs58::encode([0x61u8; 32]).into_string();
    let t2 = bs58::encode([0x62u8; 32]).into_string();

    let trap1 = generate_sst_v5_proof(
        &sk,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &ds_tag,
        &t1,
        "",
    )
    .unwrap();
    let trap2 = generate_sst_v5_proof(
        &sk,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &ds_tag,
        &t2,
        "",
    )
    .unwrap();
    let fp1 = make_signed_fp(&t1, &trap1, &input);
    let fp2 = make_signed_fp(&t2, &trap2, &input);

    // Positive baseline: canonical encodings extract the expected identity point.
    assert_eq!(
        extract_sst_v5_identity(&fp1, &fp2)
            .expect("Positive baseline: canonical proofs must extract identity"),
        expected_point
    );

    let s2_bytes: [u8; 32] = bs58::decode(&trap2.sigma_z_x).into_vec().unwrap()[..32]
        .try_into()
        .unwrap();

    // Modify sigma_z_x by adding curve order l
    let s_plus_l_bytes = add_bytes_le(&s2_bytes, &L_BYTES).expect("s < l implies no overflow");
    assert_eq!(
        Scalar::from_bytes_mod_order(s2_bytes),
        Scalar::from_bytes_mod_order(s_plus_l_bytes),
        "Scalar must be identical after modular reduction"
    );

    let mut fp_attack = make_signed_fp(&t2, &trap2, &input);
    fp_attack.sigma_z_x = bs58::encode(s_plus_l_bytes).into_string();

    let verify_result = extract_sst_v5_identity(&fp1, &fp_attack);
    assert!(
        matches!(
            verify_result,
            Err(VoucherCoreError::Validation(ValidationError::InvalidSstProof { ref reason, .. }))
                if reason.contains("Non-canonical scalar encoding")
        ),
        "Expected non-canonical scalar rejection, got: {:?}",
        verify_result
    );

    // Over-long Base58 (> 44 chars) is caught by parse_scalar_bs58 DoS guard.
    let mut over_long_bytes = s2_bytes.to_vec();
    over_long_bytes.push(0x00);
    let mut fp_over_long = make_signed_fp(&t2, &trap2, &input);
    fp_over_long.sigma_z_x = bs58::encode(over_long_bytes).into_string();

    let b58_dos_result = extract_sst_v5_identity(&fp1, &fp_over_long);
    assert!(
        matches!(
            b58_dos_result,
            Err(VoucherCoreError::Validation(ValidationError::InvalidSstProof { ref reason, .. }))
                if reason.contains("exceeds maximum Base58 length")
        ),
        "Expected Base58 length DoS guard error, got: {:?}",
        b58_dos_result
    );

    // 33 leading-zero bytes encode to 33 '1' Base58 chars (<= 44), caught by invalid length check.
    let mut fp_raw_over_long = make_signed_fp(&t2, &trap2, &input);
    fp_raw_over_long.sigma_z_x = bs58::encode(vec![0u8; 33]).into_string();
    assert!(fp_raw_over_long.sigma_z_x.len() <= 44);

    let length_result = extract_sst_v5_identity(&fp1, &fp_raw_over_long);
    assert!(
        matches!(
            length_result,
            Err(VoucherCoreError::Validation(ValidationError::InvalidSstProof { ref reason, .. }))
                if reason.contains("must be 32 bytes")
        ),
        "Expected invalid scalar length error, got: {:?}",
        length_result
    );
}

/// Test 7a: test_degenerate_and_invalid_extraction_handling
#[test]
fn test_degenerate_and_invalid_extraction_handling() {
    let sk = SigningKey::generate(&mut OsRng);
    let expected_point = ed25519_pk_to_curve_point(&sk.verifying_key()).unwrap();
    let input = derive_owned_ephemeral_key(&sk, &[0x77u8; 32]).unwrap();
    let eph = input.verifying_key().to_bytes();
    let ds_tag = sst_context("prev_hash_test_7", &eph);
    let t_a = bs58::encode([0x71u8; 32]).into_string();
    let t_b = bs58::encode([0x72u8; 32]).into_string();
    let t_c = bs58::encode([0x73u8; 32]).into_string();

    let trap1 = generate_sst_v5_proof(
        &sk,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &ds_tag,
        &t_a,
        "",
    )
    .unwrap();

    // 1. Replaying the same proof under different t_id must fail Sigma verification.
    let fp1 = make_signed_fp(&t_a, &trap1, &input);
    let fp_degenerate = make_signed_fp(&t_b, &trap1, &input);
    let degenerate_result = extract_sst_v5_identity(&fp1, &fp_degenerate);
    assert!(
        matches!(
            degenerate_result,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidSstProof { .. }
            ))
        ),
        "Expected InvalidSstProof rejection on copied proof, got: {:?}",
        degenerate_result
    );

    // Positive baseline: genuine pair extracts expected identity point.
    let genuine_trap2 = generate_sst_v5_proof(
        &sk,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &ds_tag,
        &t_c,
        "",
    )
    .unwrap();
    let fp_c = make_signed_fp(&t_c, &genuine_trap2, &input);
    let recovered_point = extract_sst_v5_identity(&fp1, &fp_c)
        .expect("Positive baseline: genuine pair must recover identity point");
    assert_eq!(recovered_point, expected_point);
}

/// Test 7b: Real Wallet conflict ingestion drops E-signed junk gossip and unmasks valid collisions.
#[test]
fn test_wallet_gossip_drops_junk_proofs_and_unmasks_valid_conflict() {
    let sender = &ACTORS.alice.identity;
    let observer = &ACTORS.charlie.identity;
    let mut alice_wallet = setup_in_memory_wallet(sender);
    let mut observer_wallet = setup_in_memory_wallet(observer);

    let eph_key = derive_owned_ephemeral_key(&sender.signing_key, &[99u8; 32]).unwrap();
    let eph_raw = eph_key.verifying_key().to_bytes();
    let eph_b58 = bs58::encode(&eph_raw).into_string();
    let junk_ds_tag = get_hash_from_slices(&[b"junk_prev_hash", &eph_raw]);
    let c_b58 = bs58::encode(eph_key.commitment_bytes().unwrap()).into_string();

    let build_signed_junk_fp = |tag: &str, p_mult: u64, s_val: u64, guard_label: &str| {
        let t_id = get_hash(tag.as_bytes());
        let t_id_raw = decode_bs58_fixed::<32>(&t_id, "t_id").unwrap();
        let trap_p = bs58::encode(
            (Scalar::from(p_mult) * ED25519_BASEPOINT_POINT)
                .compress()
                .as_bytes(),
        )
        .into_string();
        let s_str = bs58::encode(Scalar::from(s_val).to_bytes()).into_string();
        let guard_hash = get_hash(guard_label.as_bytes());
        let digest = calculate_l2_payload_hash_raw(
            "none",
            &junk_ds_tag,
            &t_id_raw,
            &eph_raw,
            &c_b58,
            &trap_p,
            &s_str,
            &s_str,
            &s_str,
            100,
            100,
            None,
            &guard_hash,
        );
        let sig = sign_ed25519(&eph_key, &digest);
        TransactionFingerprint {
            ds_tag: junk_ds_tag.clone(),
            t_id,
            commitment_c: c_b58.clone(),
            trap_p,
            sigma_c: s_str.clone(),
            sigma_z_x: s_str.clone(),
            sigma_z_h: s_str,
            deletable_at: "2099-12-31T23:59:59Z".to_string(),
            encrypted_timestamp: 100,
            created_at_ms: 100,
            layer2_signature: bs58::encode(sig.to_bytes()).into_string(),
            sender_ephemeral_pub: eph_b58.clone(),
            layer2_voucher_id: "none".to_string(),
            privacy_guard_hash: guard_hash,
        }
    };

    let fp_j1 = build_signed_junk_fp("junk_tx_1", 7, 11, "guard_1");
    let fp_j2 = build_signed_junk_fp("junk_tx_2", 17, 23, "guard_2");
    assert!(matches!(
        extract_sst_v5_identity(&fp_j1, &fp_j2),
        Err(VoucherCoreError::Validation(
            ValidationError::InvalidSstProof { .. }
        ))
    ));

    let (junk_bundle, _) = alice_wallet
        .create_and_encrypt_transaction_bundle(
            sender,
            vec![],
            &observer.user_id,
            None,
            vec![fp_j1, fp_j2],
            vec![],
            None,
        )
        .unwrap();

    let mut standards = HashMap::new();
    standards.insert(
        MINUTO_STANDARD.0.immutable.identity.uuid.clone(),
        MINUTO_STANDARD.0.clone(),
    );
    observer_wallet
        .process_encrypted_transaction_bundle(observer, &junk_bundle, None, &standards)
        .expect("Bundle processing must cleanly drop unverified junk gossip");
    assert!(
        observer_wallet.list_conflicts().is_empty(),
        "Junk gossip must be dropped at the SST V5 ingress gate"
    );

    // Genuine colliding SST V5 gossip fingerprints autonomously expose permanent DID.
    let valid_t1 = get_hash(b"valid_v5_1");
    let valid_t2 = get_hash(b"valid_v5_2");
    let g1 = generate_sst_v5_proof(
        &sender.signing_key,
        &eph_key.blinding_scalar().unwrap(),
        &eph_key.public_point().unwrap(),
        &eph_key.commitment_point().unwrap(),
        &junk_ds_tag,
        &valid_t1,
        "",
    )
    .unwrap();
    let g2 = generate_sst_v5_proof(
        &sender.signing_key,
        &eph_key.blinding_scalar().unwrap(),
        &eph_key.public_point().unwrap(),
        &eph_key.commitment_point().unwrap(),
        &junk_ds_tag,
        &valid_t2,
        "",
    )
    .unwrap();
    let fp_v1 = make_signed_fp(&valid_t1, &g1, &eph_key);
    let fp_v2 = make_signed_fp(&valid_t2, &g2, &eph_key);
    let (valid_bundle, _) = alice_wallet
        .create_and_encrypt_transaction_bundle(
            sender,
            vec![],
            &observer.user_id,
            None,
            vec![fp_v1, fp_v2],
            vec![],
            None,
        )
        .unwrap();
    observer_wallet
        .process_encrypted_transaction_bundle(observer, &valid_bundle, None, &standards)
        .expect("Genuine SST V5 conflict bundle must ingest cleanly");

    let conflicts = observer_wallet.list_conflicts();
    assert_eq!(conflicts.len(), 1);
    let proof = observer_wallet
        .get_proof_of_double_spend(&conflicts[0].proof_id)
        .unwrap();
    assert_eq!(
        proof.offender_id,
        create_user_id(&sender.public_key, None).unwrap()
    );
}

/// Test 8: test_manipulated_shard_rejected_by_recipient_witness_check
#[test]
fn test_manipulated_shard_rejected_by_recipient_witness_check() {
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;

    let mut alice_wallet = setup_in_memory_wallet(&alice.identity);
    let mut bob_baseline_wallet = setup_in_memory_wallet(&bob.identity);
    let mut bob_wallet = setup_in_memory_wallet(&bob.identity);

    let alice_local_id = add_voucher_to_wallet(
        &mut alice_wallet,
        &alice.identity,
        "100",
        &MINUTO_STANDARD.0,
        true,
    )
    .unwrap();

    let voucher = alice_wallet
        .voucher_store
        .vouchers
        .get(&alice_local_id)
        .unwrap()
        .voucher
        .clone();
    let holder_key = derive_holder_key(&voucher, &alice.identity.signing_key);

    let (mut voucher_for_bob, _secrets) = Transaction::create(
        &voucher,
        &MINUTO_STANDARD.0,
        &alice.identity.user_id,
        &alice.identity.signing_key,
        &holder_key,
        &bob.identity.user_id,
        "100",
        None,
    )
    .unwrap();

    let mut standards = HashMap::new();
    standards.insert(
        MINUTO_STANDARD.0.immutable.identity.uuid.clone(),
        MINUTO_STANDARD.0.clone(),
    );

    // Positive baseline: untampered voucher bundle succeeds at recipient Bob.
    let (baseline_bytes, _) = alice_wallet
        .create_and_encrypt_transaction_bundle(
            &alice.identity,
            vec![voucher_for_bob.clone()],
            &bob.identity.user_id,
            None,
            vec![],
            vec![],
            None,
        )
        .unwrap();
    let baseline_res = bob_baseline_wallet
        .process_encrypted_transaction_bundle(&bob.identity, &baseline_bytes, None, &standards)
        .expect("Positive baseline: untampered handover bundle must succeed");
    assert_eq!(baseline_res.involved_vouchers.len(), 1);

    let l2_voucher_id = extract_layer2_voucher_id(&voucher_for_bob).unwrap();

    // Tamper with trap_data: generate a proof for a different t_id ("manipulated_evaluation_point")
    let last_tx = voucher_for_bob.transactions.last_mut().unwrap();
    let original_trap = last_tx.trap_data.clone().unwrap();
    let fake_trap = generate_sst_v5_proof(
        &alice.identity.signing_key,
        &holder_key.blinding_scalar().unwrap(),
        &holder_key.public_point().unwrap(),
        &holder_key.commitment_point().unwrap(),
        &original_trap.ds_tag,
        "manipulated_evaluation_point",
        "",
    )
    .unwrap();
    last_tx.trap_data = Some(fake_trap.clone());

    let t_id_raw: [u8; 32] = bs58::decode(&last_tx.t_id)
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap();
    let sender_raw: [u8; 32] = bs58::decode(last_tx.sender_ephemeral_pub.as_deref().unwrap())
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap();
    let encrypted_timestamp = encrypt_transaction_timestamp(last_tx).unwrap();
    let created_at_ms = parse_timestamp_ms(&last_tx.t_time).unwrap();
    let payload_hash = calculate_l2_payload_hash_raw(
        &l2_voucher_id,
        &fake_trap.ds_tag,
        &t_id_raw,
        &sender_raw,
        &fake_trap.commitment_c,
        &fake_trap.trap_p,
        &fake_trap.sigma_c,
        &fake_trap.sigma_z_x,
        &fake_trap.sigma_z_h,
        encrypted_timestamp,
        created_at_ms,
        last_tx.deletable_at.as_deref(),
        &privacy_guard_commitment(last_tx.privacy_guard.as_deref()),
    );
    let l2_sig = sign_ed25519(&holder_key, &payload_hash);
    last_tx.layer2_signature = Some(bs58::encode(l2_sig.to_bytes()).into_string());

    let (bundle_bytes, _header) = alice_wallet
        .create_and_encrypt_transaction_bundle(
            &alice.identity,
            vec![voucher_for_bob],
            &bob.identity.user_id,
            None,
            vec![],
            vec![],
            None,
        )
        .unwrap();

    let process_result = bob_wallet.process_encrypted_transaction_bundle(
        &bob.identity,
        &bundle_bytes,
        None,
        &standards,
    );

    assert!(
        matches!(
            process_result,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidSstProof { .. }
            ))
        ),
        "Expected ValidationError::InvalidSstProof for manipulated SST V5 proof, got: {:?}",
        process_result
    );
}
