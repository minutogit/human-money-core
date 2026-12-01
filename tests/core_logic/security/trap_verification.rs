use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::SigningKey;
use human_money_core::VoucherCoreError;
use human_money_core::error::ValidationError;
use human_money_core::services::crypto::{
    derive_owned_ephemeral_key, ed25519_pk_to_curve_point, get_hash_from_slices,
};
use human_money_core::services::l2_gateway::extract_layer2_voucher_id;
use human_money_core::services::trap_manager::{
    compute_tau_v5, generate_sst_v5_proof_with_rng, parse_point_bs58, verify_sst_v5_proof,
};
use human_money_core::services::voucher_validation::validate_voucher_against_standard;
use human_money_core::test_utils::{
    derive_holder_key, resign_transaction_ext, setup_voucher_with_one_tx,
};
use rand::rngs::OsRng;

/// Mirrors the production ds_tag derivation: H(prev_hash || revealed eph key).
/// Test fixture labels are Base58-encoded here so they match on-chain formats.
fn ds_tag_of(prev_fixture: &[u8], eph_b58: &str) -> String {
    let prev_b58 = bs58::encode(prev_fixture).into_string();
    get_hash_from_slices(&[
        &bs58::decode(prev_b58).into_vec().unwrap(),
        &bs58::decode(eph_b58).into_vec().unwrap(),
    ])
}

#[test]
fn test_sst_generation_determinism() {
    let sk = SigningKey::generate(&mut OsRng);
    let input = derive_owned_ephemeral_key(&sk, &[0u8; 32]).unwrap();
    let eph = input.verifying_key().to_bytes();
    let eph_b58 = bs58::encode(eph).into_string();
    let blinding_h = input.blinding_scalar().unwrap();
    let e_pt = input.public_point().unwrap();
    let c_pt = input.commitment_point().unwrap();
    let fixed_rng = [0x5Au8; 32];

    // 1. Fixed hedged rng32 + fixed context => 100% deterministic output across 100 runs.
    let ds_tag = ds_tag_of(b"prev_hash_123456789", &eph_b58);
    let first_trap = generate_sst_v5_proof_with_rng(
        &sk,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        "fixed_t_id",
        "",
        &fixed_rng,
    )
    .unwrap();

    for _ in 0..100 {
        let trap = generate_sst_v5_proof_with_rng(
            &sk,
            &blinding_h,
            &e_pt,
            &c_pt,
            &ds_tag,
            "fixed_t_id",
            "",
            &fixed_rng,
        )
        .unwrap();
        assert_eq!(first_trap, trap);
    }

    // 2. Avalanche effect: changing ds_tag mutates P_i and Sigma scalars.
    let ds_tag_modified = ds_tag_of(b"prev_hash_123456788", &eph_b58);
    let second_trap = generate_sst_v5_proof_with_rng(
        &sk,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag_modified,
        "fixed_t_id",
        "",
        &fixed_rng,
    )
    .unwrap();

    assert_ne!(
        first_trap.trap_p, second_trap.trap_p,
        "Avalanche effect missing!"
    );
    assert_ne!(first_trap.sigma_c, second_trap.sigma_c);
}

#[test]
fn test_sst_collision_math_reconstruction() {
    // Mathematical core of SST V5:
    //   P_i = x * (G + tau_i * H_mu) = X + tau_i * M  (with M = x * H_mu)
    // Two colliding proofs recover M = (P_1 - P_2)(tau_1 - tau_2)^-1 and X = P_1 - tau_1 * M.
    let sk = SigningKey::generate(&mut OsRng);
    let id_point = ed25519_pk_to_curve_point(&sk.verifying_key()).unwrap();
    let input = derive_owned_ephemeral_key(&sk, &[0x11u8; 32]).unwrap();
    let eph = input.verifying_key().to_bytes();
    let eph_b58 = bs58::encode(eph).into_string();
    let ds_tag = ds_tag_of(b"prev_hash_collision_math", &eph_b58);

    let blinding_h = input.blinding_scalar().unwrap();
    let e_pt = input.public_point().unwrap();
    let c_pt = input.commitment_point().unwrap();

    let trap_a = generate_sst_v5_proof_with_rng(
        &sk,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        "tx_A",
        "",
        &[0u8; 32],
    )
    .unwrap();
    let trap_b = generate_sst_v5_proof_with_rng(
        &sk,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        "tx_B",
        "",
        &[0u8; 32],
    )
    .unwrap();
    assert_eq!(trap_a.ds_tag, trap_b.ds_tag);
    assert_eq!(trap_a.commitment_c, trap_b.commitment_c);

    let p1 = parse_point_bs58(&trap_a.trap_p, "trap_p_1").unwrap();
    let p2 = parse_point_bs58(&trap_b.trap_p, "trap_p_2").unwrap();
    let tau1 = compute_tau_v5(&ds_tag, "tx_A").unwrap();
    let tau2 = compute_tau_v5(&ds_tag, "tx_B").unwrap();
    assert_ne!(
        tau1, tau2,
        "distinct t_ids must yield distinct evaluation points"
    );

    let delta_tau_inv = (tau1 - tau2).invert();
    let m_hat = (p1 - p2) * delta_tau_inv;
    let x_hat = p1 - tau1 * m_hat;

    let h_mu = human_money_core::services::trap_manager::vrf_base_point(&ds_tag, &eph).unwrap();
    let m_expected = human_money_core::services::crypto::get_secret_scalar(&sk) * h_mu;
    assert_eq!(m_hat, m_expected);
    assert_eq!(x_hat, id_point);
    assert_eq!(x_hat + tau1 * m_hat, p1);
    assert_eq!(x_hat + tau2 * m_hat, p2);
}

#[test]
fn test_sst_random_mask_substitution_is_futile() {
    // In SST V5, substituting a random P_i fails the public zero-knowledge Sigma proof
    // on EVERY hop, and distinct forks with the same (ds_tag, E, C) force distinct tau_i.
    let sk = SigningKey::generate(&mut OsRng);
    let input = derive_owned_ephemeral_key(&sk, &[0x22u8; 32]).unwrap();
    let eph = input.verifying_key().to_bytes();
    let eph_b58 = bs58::encode(eph).into_string();
    let ds_tag = ds_tag_of(b"tag_1", &eph_b58);

    let blinding_h = input.blinding_scalar().unwrap();
    let e_pt = input.public_point().unwrap();
    let c_pt = input.commitment_point().unwrap();

    let trap_real = generate_sst_v5_proof_with_rng(
        &sk,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        "tx_id",
        "",
        &[0x33u8; 32],
    )
    .unwrap();
    verify_sst_v5_proof(&trap_real, &eph, &ds_tag, "tx_id", "")
        .expect("honest baseline SST V5 proof must verify");

    // Case 1: Substituting a random trap_p fails public ZK verification immediately.
    let fake_p = Scalar::random(&mut OsRng) * ED25519_BASEPOINT_POINT;
    let forged = human_money_core::models::voucher::TrapData {
        trap_p: bs58::encode(fake_p.compress().as_bytes()).into_string(),
        ..generate_sst_v5_proof_with_rng(
            &sk,
            &blinding_h,
            &e_pt,
            &c_pt,
            &ds_tag,
            "tx_id",
            "",
            &[0x33u8; 32],
        )
        .unwrap()
    };
    let err = verify_sst_v5_proof(&forged, &eph, &ds_tag, "tx_id", "");
    assert!(
        matches!(
            err,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidSstProof { .. }
            ))
        ),
        "arbitrary trap_p substitution must fail InvalidSstProof, got: {err:?}"
    );

    // Case 2: a fork (different t_id) keeps (ds_tag, C) and changes P_i on the line to X.
    let trap_fork = generate_sst_v5_proof_with_rng(
        &sk,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        "tx_id_fork",
        "",
        &[0x33u8; 32],
    )
    .unwrap();
    assert_eq!(trap_real.ds_tag, trap_fork.ds_tag);
    assert_eq!(trap_real.commitment_c, trap_fork.commitment_c);
    assert_ne!(trap_real.trap_p, trap_fork.trap_p);
}

/// Attack invariant: manipulating `trap_data.ds_tag` on an otherwise validly signed
/// transaction (no signature bypass) must be rejected by the semantic DS-Tag binding check.
#[test]
fn test_sst_ds_tag_manipulation_detected_with_valid_signature() {
    let (standard, _hash, creator, _recipient, mut voucher, _secrets) = setup_voucher_with_one_tx();
    validate_voucher_against_standard(&voucher, standard)
        .expect("untampered spend baseline must pass validation");

    let holder_key = derive_holder_key(&voucher, &creator.signing_key);
    let l2_vid = extract_layer2_voucher_id(&voucher).expect("valid layer2 voucher id");

    let wrong_ds_tag = get_hash_from_slices(&[b"totally_unrelated_context"]);
    let mut tx = voucher.transactions.pop().expect("spend transaction");
    tx.trap_data.as_mut().expect("Trap data missing").ds_tag = wrong_ds_tag.clone();
    voucher.transactions.push(resign_transaction_ext(
        tx,
        &creator.signing_key,
        &l2_vid,
        Some(&holder_key),
    ));

    match validate_voucher_against_standard(&voucher, standard) {
        Err(VoucherCoreError::Crypto(ref msg))
            if msg.contains("Trap DS-Tag does not match expected input")
                && msg.contains(&wrong_ds_tag) => {}
        other => panic!(
            "Expected VoucherCoreError::Crypto DS-Tag mismatch for manipulated ds_tag, got: {:?}",
            other
        ),
    }
}

#[test]
fn test_hash_to_curve_not_default() {
    // This test ensures that `hash_to_curve` does not simply return the
    // default value of the EdwardsPoint curve. A trivial point on the curve
    // completely undermines the security of Elliptic Curve Cryptography.
    let point = human_money_core::services::crypto::hash_to_curve(b"test_input");
    let default_point = curve25519_dalek::edwards::EdwardsPoint::default();
    assert_ne!(
        point, default_point,
        "hash_to_curve must not return the default identity point"
    );
}

/// Attack invariant: `verify_sst_v5_proof` accepts an honest proof for the same
/// `(sk, ds_tag, eph)` (baseline) and rejects a zero-challenge (`sigma_c = 0`) Sigma forgery
/// strictly with `ValidationError::InvalidSstProof`.
#[test]
fn test_sst_zero_challenge_forgery_rejected() {
    let victim_sk = SigningKey::generate(&mut OsRng);
    let input = derive_owned_ephemeral_key(&victim_sk, &[0x44u8; 32]).unwrap();
    let eph = input.verifying_key().to_bytes();
    let eph_b58 = bs58::encode(eph).into_string();
    let ds_tag = ds_tag_of(b"zero_challenge_tag", &eph_b58);

    // Positive baseline: honest proof for the same input parameters verifies cleanly.
    let honest_trap = generate_sst_v5_proof_with_rng(
        &victim_sk,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &ds_tag,
        "some_t_id",
        "",
        &[0u8; 32],
    )
    .unwrap();
    verify_sst_v5_proof(&honest_trap, &eph, &ds_tag, "some_t_id", "")
        .expect("honest SST V5 proof baseline must verify");

    // Forged zero-challenge Sigma proof (`sigma_c = 0`).
    let mut forged_zero_challenge = honest_trap;
    forged_zero_challenge.sigma_c = bs58::encode(Scalar::ZERO.to_bytes()).into_string();

    let verify_result = verify_sst_v5_proof(&forged_zero_challenge, &eph, &ds_tag, "some_t_id", "");

    match verify_result {
        Err(VoucherCoreError::Validation(ValidationError::InvalidSstProof {
            ref reason, ..
        })) if reason.contains("non-zero") => {}
        other => panic!(
            "Expected ValidationError::InvalidSstProof for zero-challenge forgery, got: {:?}",
            other
        ),
    }
}
