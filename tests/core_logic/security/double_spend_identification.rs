use human_money_core::models::conflict::TransactionFingerprint;
use human_money_core::models::voucher::{Transaction, TrapData};
use human_money_core::services::crypto::{self, EphemeralKey};
use human_money_core::services::trap_manager::{self, generate_sst_v5_proof};
use human_money_core::test_utils::{ACTORS, TestUser, sign_proof_fingerprints};

fn setup_trap_data(
    prev_hash: &str,
    sender: &TestUser,
    t_id_bytes: [u8; 32],
) -> (TrapData, String, EphemeralKey) {
    let input = crypto::derive_owned_ephemeral_key(&sender.signing_key, &[0u8; 32]).unwrap();
    let eph32 = input.verifying_key().to_bytes();
    let ds_tag = crypto::get_hash_from_slices(&[prev_hash.as_bytes(), &eph32]);
    let t_id = bs58::encode(t_id_bytes).into_string();

    let trap = generate_sst_v5_proof(
        &sender.signing_key,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &ds_tag,
        &t_id,
        "",
    )
    .unwrap();
    (trap, t_id, input)
}

#[test]
fn test_sst_identity_recovery_from_conflicting_fingerprints() {
    let alice = &ACTORS.alice;
    let prev_hash = "prev_hash_123";

    // 1. Transaction A (Alice -> Bob) & Transaction B (Alice -> Charlie)
    let (trap_a, t_id_a, input) = setup_trap_data(prev_hash, alice, [0xA1u8; 32]);
    let (trap_b, t_id_b, _) = setup_trap_data(prev_hash, alice, [0xB2u8; 32]);

    assert_eq!(trap_a.ds_tag, trap_b.ds_tag, "DS Tags must match");
    assert_eq!(
        trap_a.commitment_c, trap_b.commitment_c,
        "Pedersen commitment C must match"
    );
    assert_ne!(
        trap_a.trap_p, trap_b.trap_p,
        "Trap points must differ across forks"
    );
    assert_ne!(
        trap_a.sigma_c, trap_b.sigma_c,
        "Sigma challenges must differ across forks"
    );

    let mut txs = vec![
        Transaction {
            t_id: t_id_a,
            prev_hash: trap_a.ds_tag.clone(),
            t_type: "gossip_soft_placeholder".into(),
            trap_data: Some(trap_a),
            ..Default::default()
        },
        Transaction {
            t_id: t_id_b,
            prev_hash: trap_b.ds_tag.clone(),
            t_type: "gossip_soft_placeholder".into(),
            trap_data: Some(trap_b),
            ..Default::default()
        },
    ];
    let fps = sign_proof_fingerprints(&mut txs, &input);
    let fp_a = &fps[0];
    let fp_b = &fps[1];

    // Autonomous reconstruction via SST V5 Lagrange interpolation
    let recovered_id_point = trap_manager::extract_sst_v5_identity(fp_a, fp_b).unwrap();

    let alice_id_point = crypto::ed25519_pk_to_curve_point(&alice.public_key).unwrap();
    let bob_id_point = crypto::ed25519_pk_to_curve_point(&ACTORS.bob.public_key).unwrap();
    assert_eq!(
        recovered_id_point, alice_id_point,
        "Recovered Identity Point must match Alice's Public Key Point!"
    );
    assert_ne!(
        recovered_id_point, bob_id_point,
        "Recovered Identity Point must not match an uninvolved actor"
    );

    // Negative path: fingerprints with mismatched ds_tag must fail closed
    let mut fp_wrong_tag = fp_b.clone();
    fp_wrong_tag.ds_tag = "wrong_ds_tag".to_string();
    assert!(matches!(
        trap_manager::extract_sst_v5_identity(fp_a, &fp_wrong_tag),
        Err(human_money_core::VoucherCoreError::Crypto(msg))
            if msg.contains("Fingerprint ds_tag mismatch")
    ));

    // Negative path: identical evaluation point (same t_id) must fail closed
    assert!(matches!(
        trap_manager::extract_sst_v5_identity(fp_a, fp_a),
        Err(human_money_core::VoucherCoreError::Crypto(msg))
            if msg.contains("Identical t_id across fingerprints is not a double spend")
    ));

    assert_eq!(
        trap_manager::extract_sst_v5_identity(fp_a, fp_b).unwrap(),
        alice_id_point
    );
    let fp_wrong_eph = TransactionFingerprint {
        sender_ephemeral_pub: bs58::encode([0xFFu8; 32]).into_string(),
        ..fp_b.clone()
    };
    assert!(matches!(
        trap_manager::extract_sst_v5_identity(fp_a, &fp_wrong_eph),
        Err(human_money_core::VoucherCoreError::Crypto(msg))
            if msg.contains("do not share the same ephemeral key E")
    ));
}
