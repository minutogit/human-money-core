// tests/core_logic/security/identity_trap_audit.rs
//!
//! V3 (Shared-Signature Trap / SST) lifecycle audit:
//! generation determinism -> L1 witness verification -> autonomous collision
//! extraction -> framing resistance.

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
    TrapWitness, extract_sst_identity, generate_sst_trap, verify_sst_witness,
};
use human_money_core::services::utils::parse_timestamp_ms;
use human_money_core::test_utils::{
    ACTORS, MINUTO_STANDARD, REGULAR_TEST_STANDARD, add_voucher_to_wallet, derive_holder_key,
    setup_in_memory_wallet,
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

/// Builds a gossip fingerprint carrying the SST shard pair.
fn make_fp(t_id: &str, trap: &TrapData) -> TransactionFingerprint {
    TransactionFingerprint {
        ds_tag: trap.ds_tag.clone(),
        t_id: t_id.to_string(),
        trap_r: trap.trap_r.clone(),
        trap_s: trap.trap_s.clone(),
        ..Default::default()
    }
}

/// Derives the collision context exactly like production code.
fn sst_context(prev_hash: &str, ephem_pub_bytes: &[u8]) -> (String, [u8; 32]) {
    let eph = eph32_of(ephem_pub_bytes);
    let ds_tag = get_hash_from_slices(&[prev_hash.as_bytes(), &eph]);
    (ds_tag, eph)
}

/// Zero-pads an arbitrary tag into a 32-byte ephemeral key placeholder.
fn eph32_of(tag: &[u8]) -> [u8; 32] {
    let mut e = [0u8; 32];
    let n = tag.len().min(32);
    e[..n].copy_from_slice(&tag[..n]);
    e
}

/// Test 1: test_fabricated_shards_do_not_reveal_or_frame_identity
/// Attack Vector 1 (V3 analogue of the random-slope attack): an attacker
/// publishes arbitrarily fabricated shard material instead of honestly
/// participating in the shared-signature protocol. The reconstruction then
/// yields SOME point, but the attacker cannot steer it — neither to their own
/// real identity nor to any chosen victim identity.
#[test]
fn test_fabricated_shards_do_not_reveal_or_frame_identity() {
    // Invariant: Fabricated shards that pass syntactic subgroup/scalar parsing must still
    // fail closed at the self-verifying mask check in extract_sst_identity before any
    // identity attribution can happen.
    let prev_hash = "prev_hash_test_1";
    let ephem_pub_bytes = *b"ephem_pub_test_1_32_bytes_long___";
    let (ds_tag, eph) = sst_context(prev_hash, &ephem_pub_bytes);

    // Fabricate two syntactically valid shards with arbitrary content
    // (random valid curve points and canonical scalars, distinct t_ids so
    // every degenerate-case guard is passed deliberately).
    let r_fake = || {
        bs58::encode(
            (Scalar::random(&mut OsRng) * ED25519_BASEPOINT_POINT)
                .compress()
                .as_bytes(),
        )
        .into_string()
    };
    let s_fake = || bs58::encode(Scalar::random(&mut OsRng).as_bytes()).into_string();
    let fp1 = TransactionFingerprint {
        ds_tag: ds_tag.clone(),
        t_id: "fabricated_tx_A".to_string(),
        trap_r: r_fake(),
        trap_s: s_fake(),
        ..Default::default()
    };
    let fp2 = TransactionFingerprint {
        ds_tag: ds_tag.clone(),
        t_id: "fabricated_tx_B".to_string(),
        trap_r: r_fake(),
        trap_s: s_fake(),
        ..Default::default()
    };

    // Positive precondition: shards are valid 32-byte Base58 curve points and canonical scalars.
    decode_bs58_fixed::<32>(&fp1.trap_r, "trap_r").unwrap();
    decode_bs58_fixed::<32>(&fp1.trap_s, "trap_s").unwrap();
    decode_bs58_fixed::<32>(&fp2.trap_r, "trap_r").unwrap();
    decode_bs58_fixed::<32>(&fp2.trap_s, "trap_s").unwrap();

    let extract_res = extract_sst_identity(&ds_tag, &eph, &fp1, &fp2);
    assert!(
        matches!(
            extract_res,
            Err(VoucherCoreError::Crypto(ref m)) if m.contains("reconstructed signature masks do not match")
        ),
        "Fabricated shards must fail closed at mask verification, got: {:?}",
        extract_res
    );
}

/// Test 2: test_honest_double_spend_identity_always_recovered
/// Counterpart to Test 1: Proves that honest SST generation always recovers
/// the signer identity autonomously from two colliding gossip fingerprints.
#[test]
fn test_honest_double_spend_identity_always_recovered() {
    // Invariant: Honest SST generation over two distinct forks of the same input always
    // deterministically shares ds_tag, produces distinct shards, and recovers the exact
    // permanent Ed25519 VerifyingKey and root DID via extract_sst_identity.
    let sk = SigningKey::generate(&mut OsRng);
    let original_ver_key = sk.verifying_key();
    let id_point = ed25519_pk_to_curve_point(&original_ver_key).unwrap();

    // Same prev_hash (Double-Spend condition), two distinct fork t_ids.
    let prev_hash = "prev_hash_test_2";
    let ephem_pub_bytes = *b"ephem_pub_test_2_32_bytes_long____";
    let (ds_tag, _) = sst_context(prev_hash, &ephem_pub_bytes);
    let eph = human_money_core::test_utils::bound_test_point(&sk);

    let (trap1, _) = generate_sst_trap(&sk, &ds_tag, &eph, "tx_A", "", &[0u8; 32]).unwrap();
    let (trap2, _) = generate_sst_trap(&sk, &ds_tag, &eph, "tx_B", "", &[0u8; 32]).unwrap();

    // 1. Generation is deterministic and fork-distinct at the same time.
    assert_eq!(trap1.ds_tag, trap2.ds_tag, "same input => identical ds_tag");
    assert_ne!(
        trap1.trap_r, trap2.trap_r,
        "distinct t_ids => distinct shards"
    );

    // 2. extract_sst_identity(...) == id_point
    let fp1 = make_fp("tx_A", &trap1);
    let fp2 = make_fp("tx_B", &trap2);
    let recovered_id = extract_sst_identity(&ds_tag, &eph, &fp1, &fp2).unwrap();
    assert_eq!(recovered_id, id_point);

    // 3. Compressed point is a valid VerifyingKey matching the signer.
    let compressed_bytes = recovered_id.compress().to_bytes();
    let ver_key = VerifyingKey::from_bytes(&compressed_bytes)
        .expect("recovered point must decompress to a valid VerifyingKey");
    assert_eq!(ver_key, original_ver_key);

    // 4. create_user_id() reconstructs the correct user DID (root did:key).
    let expected_user_id = create_user_id(&original_ver_key, None).unwrap();
    let reconstructed_user_id = create_user_id(&ver_key, None).unwrap();
    assert_eq!(reconstructed_user_id, expected_user_id);
}

/// Test 3: test_trap_replay_rejected_by_shard_mismatch
/// Attack Vector 2: Attacker copies valid TrapData from Tx_A into Tx_B.
#[test]
fn test_trap_replay_rejected_by_shard_mismatch() {
    // Invariant: Replaying valid TrapData from tx_A onto tx_B must fail both L1 witness
    // verification (shard does not match witness) and autonomous collision extraction
    // (identical trap shards).
    let sk = SigningKey::generate(&mut OsRng);

    let prev_hash = "prev_hash_test_3";
    let ephem_pub_bytes = *b"ephem_pub_test_3_32_bytes_long____";
    let (ds_tag, _) = sst_context(prev_hash, &ephem_pub_bytes);
    let eph = human_money_core::test_utils::bound_test_point(&sk);

    // Create valid TrapData + witness for Tx_A.
    let (trap_a, witness_a) =
        generate_sst_trap(&sk, &ds_tag, &eph, "tx_A", "", &[0u8; 32]).unwrap();
    let payer_did = create_user_id(&sk.verifying_key(), None).unwrap();

    // Positive baseline: honest witness verifies cleanly for tx_A.
    verify_sst_witness(&witness_a, &trap_a, &payer_did, &ds_tag, &eph, "tx_A", "")
        .expect("Positive baseline: honest witness must verify for tx_A");

    // Tx_B reuses the copied shard under a different transaction id.
    let t_id_b = "tx_B";

    // 1. L1 witness check rejects the replayed shard.
    let result = verify_sst_witness(&witness_a, &trap_a, &payer_did, &ds_tag, &eph, t_id_b, "");
    assert!(
        matches!(
            result,
            Err(VoucherCoreError::Crypto(ref m)) if m.contains("trap shard does not match witness")
        ),
        "Expected shard/witness mismatch error for replayed trap, got: {:?}",
        result
    );

    // 2. Autonomous collision path rejects identical replayed shards.
    let fp_copy = make_fp(t_id_b, &trap_a);
    let fp_a = make_fp("tx_A", &trap_a);
    assert_eq!(fp_copy.trap_r, fp_a.trap_r);
    assert_eq!(fp_copy.trap_s, fp_a.trap_s);
    let replay_result = extract_sst_identity(&ds_tag, &eph, &fp_a, &fp_copy);
    assert!(
        matches!(
            replay_result,
            Err(VoucherCoreError::Crypto(ref m)) if m.contains("identical trap shards")
        ),
        "Expected identical trap shards rejection on replay, got: {:?}",
        replay_result
    );
}

/// Test 4: test_forged_witness_without_key_knowledge_rejected
/// Attack Vector 3: Attacker does not know the payer secret and constructs
/// forged witnesses at random.
#[test]
fn test_forged_witness_without_key_knowledge_rejected() {
    // Invariant: A genuine TrapWitness passes verify_sst_witness (positive baseline), while
    // forged witnesses constructed without knowledge of the payer secret are strictly rejected
    // by verify_sst_witness with Crypto("SST witness rejected...").
    let sk = SigningKey::generate(&mut OsRng);
    let payer_did = create_user_id(&sk.verifying_key(), None).unwrap();

    let prev_hash = "prev_hash_test_4";
    let ephem_pub_bytes = *b"ephem_pub_test_4_32_bytes_long____";
    let (ds_tag, _) = sst_context(prev_hash, &ephem_pub_bytes);
    let eph = human_money_core::test_utils::bound_test_point(&sk);

    let (honest_trap, honest_witness) =
        generate_sst_trap(&sk, &ds_tag, &eph, "honest_t_id", "", &[0u8; 32]).unwrap();

    // Positive baseline: honest witness passes verification.
    verify_sst_witness(
        &honest_witness,
        &honest_trap,
        &payer_did,
        &ds_tag,
        &eph,
        "honest_t_id",
        "",
    )
    .expect("Positive baseline: genuine SST witness must pass verification");

    // Attacker tries to forge a witness over 1000 random attempts
    for _ in 0..1000 {
        let s_fake = Scalar::random(&mut OsRng);
        let r_fake = Scalar::random(&mut OsRng) * ED25519_BASEPOINT_POINT;
        let m_r_fake = Scalar::random(&mut OsRng) * ED25519_BASEPOINT_POINT;
        let m_s_fake = Scalar::random(&mut OsRng);
        let k_fake = Scalar::random(&mut OsRng) * ED25519_BASEPOINT_POINT;
        let dleq_c_fake = Scalar::random(&mut OsRng);
        let dleq_s_fake = Scalar::random(&mut OsRng);

        let fake_witness = TrapWitness {
            r_sig: bs58::encode(r_fake.compress().as_bytes()).into_string(),
            s_sig: bs58::encode(s_fake.as_bytes()).into_string(),
            m_r: bs58::encode(m_r_fake.compress().as_bytes()).into_string(),
            m_s: bs58::encode(m_s_fake.as_bytes()).into_string(),
            k_trap: bs58::encode(k_fake.compress().as_bytes()).into_string(),
            dleq_c: bs58::encode(dleq_c_fake.as_bytes()).into_string(),
            dleq_s: bs58::encode(dleq_s_fake.as_bytes()).into_string(),
            input_seed: bs58::encode([0u8; 32]).into_string(),
        };

        let verify_result = verify_sst_witness(
            &fake_witness,
            &honest_trap,
            &payer_did,
            &ds_tag,
            &eph,
            "honest_t_id",
            "",
        );
        assert!(
            matches!(
                verify_result,
                Err(VoucherCoreError::Crypto(ref m)) if m.contains("SST witness rejected")
            ),
            "Expected SST witness rejection for forged witness, got: {:?}",
            verify_result
        );
    }
}

/// Test 5: test_ds_tag_prefix_independent
/// Historical Vulnerability A: ds_tag must NOT depend on the SAI prefix so
/// double-spending the same input across different SAI prefixes still collides
/// and exposes the permanent root key.
#[test]
fn test_ds_tag_prefix_independent() {
    // Invariant: Production Transaction::create must compute ds_tag solely from
    // (prev_hash, sender_ephemeral_pub) independent of the sender's SAI prefix, so conflicting
    // spends from "mobile:did:key:..." and "pc:did:key:..." collide on identical ds_tag and
    // reveal the root identity point via extract_sst_identity.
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
    let eph_bytes = holder_key.verifying_key().to_bytes();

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
        extract_sst_identity(&trap_mobile.ds_tag, &eph_bytes, &fp_mobile, &fp_pc).unwrap(),
        expected_point,
        "Autonomous collision extraction must recover the permanent root key across SAI prefixes"
    );
}

/// Test 6: test_scalar_malleability_no_bypass
/// Scalar Malleability via from_bytes_mod_order — V3 parses shard scalars
/// strictly canonically, so malleated encodings are rejected outright.
#[test]
fn test_scalar_malleability_no_bypass() {
    // Invariant: Canonical shard scalars allow autonomous identity extraction (positive
    // baseline), while non-canonical (s + l) or wrong-length (> 32 byte) encodings are
    // strictly rejected by parse_canonical_scalar before reconstruction.
    const L_BYTES: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    let sk = SigningKey::generate(&mut OsRng);
    let expected_point = ed25519_pk_to_curve_point(&sk.verifying_key()).unwrap();
    let prev_hash = "prev_hash_test_6";
    let ephem_pub_bytes = *b"ephem_pub_test_6_32_bytes_long____";
    let (ds_tag, _) = sst_context(prev_hash, &ephem_pub_bytes);
    let eph = human_money_core::test_utils::bound_test_point(&sk);

    // Generate an honest shard pair over two distinct forks.
    let (trap1, _) = generate_sst_trap(&sk, &ds_tag, &eph, "tx_one", "", &[0u8; 32]).unwrap();
    let (trap2, _) = generate_sst_trap(&sk, &ds_tag, &eph, "tx_two", "", &[0u8; 32]).unwrap();
    let fp1 = make_fp("tx_one", &trap1);
    let fp2 = make_fp("tx_two", &trap2);

    // Positive baseline: canonical encodings extract the expected identity point.
    assert_eq!(
        extract_sst_identity(&ds_tag, &eph, &fp1, &fp2)
            .expect("Positive baseline: canonical shards must extract identity"),
        expected_point
    );

    let s2_bytes: [u8; 32] = bs58::decode(&trap2.trap_s).into_vec().unwrap()[..32]
        .try_into()
        .unwrap();

    // Modify the serialized s value by adding the curve order l
    let s_plus_l_bytes = add_bytes_le(&s2_bytes, &L_BYTES).expect("s < l implies no overflow");
    assert_eq!(
        Scalar::from_bytes_mod_order(s2_bytes),
        Scalar::from_bytes_mod_order(s_plus_l_bytes),
        "Scalar must be identical after modular reduction"
    );

    let mut fp_attack = make_fp("tx_two", &trap2);
    fp_attack.trap_s = bs58::encode(s_plus_l_bytes).into_string();

    let verify_result = extract_sst_identity(&ds_tag, &eph, &fp1, &fp_attack);
    assert!(
        matches!(
            verify_result,
            Err(VoucherCoreError::Crypto(ref m)) if m.contains("Non-canonical scalar encoding")
        ),
        "Expected non-canonical scalar rejection, got: {:?}",
        verify_result
    );

    // Over-long Base58 (> 44 chars) is caught by the parse_scalar_bs58 DoS guard.
    let mut over_long_bytes = s2_bytes.to_vec();
    over_long_bytes.push(0x00); // 33 non-zero bytes -> 45 Base58 chars
    let mut fp_over_long = make_fp("tx_two", &trap2);
    fp_over_long.trap_s = bs58::encode(over_long_bytes).into_string();

    let b58_dos_result = extract_sst_identity(&ds_tag, &eph, &fp1, &fp_over_long);
    assert!(
        matches!(
            b58_dos_result,
            Err(VoucherCoreError::Crypto(ref m))
                if m.contains("Scalar exceeds maximum Base58 length")
        ),
        "Expected Base58 length DoS guard error, got: {:?}",
        b58_dos_result
    );

    // 33 leading-zero bytes encode to 33 '1' Base58 chars (<= 44), reaching parse_canonical_scalar.
    let mut fp_raw_over_long = make_fp("tx_two", &trap2);
    fp_raw_over_long.trap_s = bs58::encode(vec![0u8; 33]).into_string();
    assert!(fp_raw_over_long.trap_s.len() <= 44);

    let length_result = extract_sst_identity(&ds_tag, &eph, &fp1, &fp_raw_over_long);
    assert!(
        matches!(
            length_result,
            Err(VoucherCoreError::Crypto(ref m))
                if m.contains("Invalid Scalar") && m.contains("length")
        ),
        "Expected invalid scalar length error, got: {:?}",
        length_result
    );
}

/// Test 7: test_degenerate_and_invalid_extraction_handling
/// Verifies that degenerate identical shards are rejected as replays, and that
/// real wallet conflict ingestion (`process_encrypted_transaction_bundle`) creates
/// an `ephemeral:<E>` proof with `suspected_identity = None` when conflicting
/// fingerprints carry junk SST shards that fail autonomous extraction.
#[test]
fn test_degenerate_and_invalid_extraction_handling() {
    // Invariant: Identical trap shards fail closed with Crypto("identical trap shards"), and
    // conflicting signed fingerprints carrying non-reconstructible junk shards still create a
    // Wallet ProofOfDoubleSpend bound to `ephemeral:<E>` with `suspected_identity == None`
    // (never promoting junk points to a fabricated did:key attribution).
    let sk = SigningKey::generate(&mut OsRng);
    let expected_point = ed25519_pk_to_curve_point(&sk.verifying_key()).unwrap();
    let prev_hash = "prev_hash_test_7";
    let ephem_pub_bytes = *b"ephem_pub_test_7_32_bytes_long____";
    let (ds_tag, _) = sst_context(prev_hash, &ephem_pub_bytes);
    let eph = human_money_core::test_utils::bound_test_point(&sk);

    let (trap1, _) = generate_sst_trap(&sk, &ds_tag, &eph, "tx_A", "", &[0u8; 32]).unwrap();

    // 1. Same shards under different t_id must be rejected as degenerate replay.
    let fp1 = make_fp("tx_A", &trap1);
    let fp_degenerate = TransactionFingerprint {
        ds_tag: ds_tag.clone(),
        t_id: "tx_B".to_string(),
        trap_r: trap1.trap_r.clone(),
        trap_s: trap1.trap_s.clone(),
        ..Default::default()
    };
    let degenerate_result = extract_sst_identity(&ds_tag, &eph, &fp1, &fp_degenerate);
    assert!(
        matches!(
            degenerate_result,
            Err(VoucherCoreError::Crypto(ref m)) if m.contains("identical trap shards")
        ),
        "Expected identical trap shards rejection, got: {:?}",
        degenerate_result
    );

    // Positive baseline: genuine pair extracts expected identity point and valid VerifyingKey.
    let genuine_pair_trap2 = generate_sst_trap(&sk, &ds_tag, &eph, "tx_C", "", &[0u8; 32])
        .unwrap()
        .0;
    let fp_c = make_fp("tx_C", &genuine_pair_trap2);
    let recovered_point = extract_sst_identity(&ds_tag, &eph, &fp1, &fp_c)
        .expect("Positive baseline: genuine pair must recover identity point");
    assert_eq!(recovered_point, expected_point);

    // 2. Real Wallet conflict ingestion with validly E-signed junk shards:
    //    must record ProofOfDoubleSpend with ephemeral offender and suspected_identity = None.
    let sender = &ACTORS.alice.identity;
    let observer = &ACTORS.charlie.identity;
    let mut alice_wallet = setup_in_memory_wallet(sender);
    let mut observer_wallet = setup_in_memory_wallet(observer);

    let eph_key = derive_owned_ephemeral_key(&sender.signing_key, &[99u8; 32]).unwrap();
    let eph_raw = eph_key.verifying_key().to_bytes();
    let eph_b58 = bs58::encode(&eph_raw).into_string();
    let junk_ds_tag = get_hash_from_slices(&[b"junk_prev_hash", &eph_raw]);

    let build_signed_junk_fp = |tag: &str, r_mult: u64, s_val: u64, guard_label: &str| {
        let t_id = get_hash(tag.as_bytes());
        let t_id_raw = decode_bs58_fixed::<32>(&t_id, "t_id").unwrap();
        let trap_r = bs58::encode(
            (Scalar::from(r_mult) * ED25519_BASEPOINT_POINT)
                .compress()
                .as_bytes(),
        )
        .into_string();
        let trap_s = bs58::encode(Scalar::from(s_val).as_bytes()).into_string();
        let guard_hash = get_hash(guard_label.as_bytes());
        let digest = calculate_l2_payload_hash_raw(
            "none",
            &junk_ds_tag,
            &t_id_raw,
            &eph_raw,
            &trap_r,
            &trap_s,
            100,
            100,
            None,
            &guard_hash,
        );
        let sig = sign_ed25519(&eph_key, &digest);
        TransactionFingerprint {
            ds_tag: junk_ds_tag.clone(),
            t_id,
            trap_r,
            trap_s,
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
    let junk_extract = extract_sst_identity(&junk_ds_tag, &eph_raw, &fp_j1, &fp_j2);
    assert!(
        matches!(
            junk_extract,
            Err(VoucherCoreError::Crypto(ref m)) if m.contains("reconstructed signature masks do not match")
        ),
        "Precondition: junk shards must fail autonomous SST extraction, got: {:?}",
        junk_extract
    );

    let (bundle_bytes, _) = alice_wallet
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
        .process_encrypted_transaction_bundle(observer, &bundle_bytes, None, &standards)
        .expect("Conflict gossip bundle must ingest cleanly");

    let conflicts = observer_wallet.list_conflicts();
    assert_eq!(conflicts.len(), 1);
    let proof = observer_wallet
        .get_proof_of_double_spend(&conflicts[0].proof_id)
        .unwrap();
    assert_eq!(proof.offender_id, format!("ephemeral:{}", eph_b58));
    assert!(
        proof.suspected_identity.is_none(),
        "Junk shards must never yield a fabricated suspected_identity, got: {:?}",
        proof.suspected_identity
    );
}

/// Test 8: test_manipulated_shard_rejected_by_recipient_witness_check
/// Intercepts a private payment and replaces the trap shard with shards from
/// a manipulated derivation. The recipient wallet must reject the bundle because
/// the private SST witness from the privacy guard no longer matches the shard.
#[test]
fn test_manipulated_shard_rejected_by_recipient_witness_check() {
    // Invariant: Untampered handover bundles verify cleanly at the recipient (positive baseline),
    // whereas replacing trap_data with shards off the witness line (even with valid L2
    // re-signing) is strictly rejected with ValidationError::SstWitnessVerificationFailed.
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

    // 1. Create a legitimate transaction (SST trap + private witness inside privacy_guard).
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

    // 2. Tamper with the trap: regenerate the public shards for a DIFFERENT
    //    evaluation point while leaving the honest witness inside privacy_guard.
    let last_tx = voucher_for_bob.transactions.last_mut().unwrap();
    let original_trap = last_tx.trap_data.clone().unwrap();
    let eph: [u8; 32] = bs58::decode(last_tx.sender_ephemeral_pub.as_deref().unwrap())
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap();

    let (fake_trap, _) = generate_sst_trap(
        &alice.identity.signing_key,
        &original_trap.ds_tag,
        &eph,
        "manipulated_evaluation_point",
        "",
        &holder_key.input_seed().unwrap(),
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
        &fake_trap.trap_r,
        &fake_trap.trap_s,
        encrypted_timestamp,
        created_at_ms,
        last_tx.deletable_at.as_deref(),
        &privacy_guard_commitment(last_tx.privacy_guard.as_deref()),
    );
    let l2_sig = sign_ed25519(&holder_key, &payload_hash);
    last_tx.layer2_signature = Some(bs58::encode(l2_sig.to_bytes()).into_string());

    // 3. Encrypt tampered bundle and attempt to process at recipient (Bob)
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

    // 4. Assert exact SST witness failure rejection
    assert!(
        matches!(
            process_result,
            Err(VoucherCoreError::Validation(
                ValidationError::SstWitnessVerificationFailed { ref reason }
            )) if reason.contains("trap shard does not match witness")
        ),
        "Expected ValidationError::SstWitnessVerificationFailed, got: {:?}",
        process_result
    );
}
