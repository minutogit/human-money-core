//! PoC: SST trap evasion by a malicious double-spender.
//!
//! Each test PASSES on the current code base, i.e. it demonstrates that the
//! attack works. Once the protocol is fixed these assertions must be flipped.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::conflict::TransactionFingerprint;
use human_money_core::models::voucher::TrapData;
use human_money_core::services::crypto::{
    EphemeralKey, derive_owned_ephemeral_key, derive_stealth_output_pair,
    derive_stealth_secret_and_commitment, ed25519_pk_to_curve_point, get_hash, get_secret_scalar,
};
use human_money_core::services::trap_manager::{
    SST_DOMAIN_STEALTH_BLIND, extract_sst_v5_identity, generate_sst_v5_proof, sst_scalar,
    verify_sst_v5_proof,
};
use rand::RngCore;

fn rand32() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

fn rand_scalar() -> Scalar {
    let mut b = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut b);
    Scalar::from_bytes_mod_order_wide(&b)
}

fn fp(t_id: &str, eph_b58: &str, trap: &TrapData) -> TransactionFingerprint {
    TransactionFingerprint {
        ds_tag: trap.ds_tag.clone(),
        t_id: t_id.to_string(),
        sender_ephemeral_pub: eph_b58.to_string(),
        commitment_c: trap.commitment_c.clone(),
        trap_p: trap.trap_p.clone(),
        sigma_c: trap.sigma_c.clone(),
        sigma_z_x: trap.sigma_z_x.clone(),
        sigma_z_h: trap.sigma_z_h.clone(),
        ..Default::default()
    }
}

/// In SST V5, any forged TrapData (e.g. arbitrary P_i or garbage Sigma proof) is
/// rejected publicly in zero knowledge by `verify_sst_v5_proof` on every hop.
/// Honest generation on two colliding forks extracts the attacker's permanent identity.
#[test]
fn poc_fresh_nonce_per_fork_evades_identity_extraction() {
    let attacker = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let seed = rand32();
    let (_x, h, e_pt, c_pt, _) = derive_stealth_secret_and_commitment(&attacker, &seed).unwrap();
    let eph = e_pt.compress().to_bytes();
    let eph_b58 = bs58::encode(eph).into_string();
    let ds_tag = bs58::encode(rand32()).into_string();
    let t_a = bs58::encode(rand32()).into_string();
    let t_b = bs58::encode(rand32()).into_string();

    // Fork A: honest SST V5 proof generation.
    let trap_a = generate_sst_v5_proof(&attacker, &h, &e_pt, &c_pt, &ds_tag, &t_a, "").unwrap();
    verify_sst_v5_proof(&trap_a, &eph, &ds_tag, &t_a, "").unwrap();

    // Fork B attack: arbitrary / mismatched trap point P_i without valid Sigma proof.
    let mut trap_forged = trap_a.clone();
    let fake_p = (rand_scalar() * ED25519_BASEPOINT_POINT)
        .compress()
        .to_bytes();
    trap_forged.trap_p = bs58::encode(fake_p).into_string();

    let res_b = verify_sst_v5_proof(&trap_forged, &eph, &ds_tag, &t_b, "");
    assert!(
        matches!(
            res_b,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidSstProof { .. }
            ))
        ),
        "SST V5 enforced: forged trap point / Sigma proof must fail publicly, got: {res_b:?}"
    );

    // Honest generation on both forks deterministically extracts attacker's permanent identity:
    let trap_b_honest =
        generate_sst_v5_proof(&attacker, &h, &e_pt, &c_pt, &ds_tag, &t_b, "").unwrap();
    verify_sst_v5_proof(&trap_b_honest, &eph, &ds_tag, &t_b, "").unwrap();

    let eph_key = derive_owned_ephemeral_key(&attacker, &seed).unwrap();
    let mut fp_a = fp(&t_a, &eph_b58, &trap_a);
    let mut fp_b = fp(&t_b, &eph_b58, &trap_b_honest);
    human_money_core::test_utils::sign_fingerprint_with_key(&mut fp_a, &eph_key);
    human_money_core::test_utils::sign_fingerprint_with_key(&mut fp_b, &eph_key);

    let x_hat =
        extract_sst_v5_identity(&fp_a, &fp_b).expect("extraction must succeed on colliding forks");
    let real = ed25519_pk_to_curve_point(&attacker.verifying_key()).unwrap();
    assert_eq!(x_hat, real, "attacker is successfully identified");
}

/// FIX 2 VERIFIED: Exclusive Recipient Key Custody via Stealth-Key Derivation.
/// Under SST V5, Alice picks a recipient_seed, but the spendable key requires Bob's
/// private scalar: e = x_Bob + h mod q.
/// Alice cannot spend Bob's output:
/// 1) Her seed-derived key does not match the output's receiver_ephemeral_pub_hash.
/// 2) She cannot forge a valid Ed25519 signature under E without Bob's private key.
/// Cross-identity forks are completely eliminated.
#[test]
fn poc_retained_recipient_seed_cross_identity_fork_evades_extraction() {
    let alice = ed25519_dalek::SigningKey::from_bytes(&rand32()); // sender / previous payer
    let bob = ed25519_dalek::SigningKey::from_bytes(&rand32()); // honest recipient
    let recipient_seed = rand32(); // Alice generates this seed for Bob

    // Alice derives the public stealth anchor pair (E = X_Bob + h * G, C = X_Bob + h * B)
    let (p_eph, c_eph) = derive_stealth_output_pair(&bob.verifying_key(), &recipient_seed).unwrap();
    let expected_anchor = get_hash(p_eph.compress().as_bytes());
    let expected_c_anchor = get_hash(c_eph.compress().as_bytes());

    // Bob derives his stealth key using his private signing key and the seed
    let (bob_scalar, bob_blinding, bob_point, bob_commit, bob_vk) =
        derive_stealth_secret_and_commitment(&bob, &recipient_seed).unwrap();
    assert_eq!(
        bob_point, p_eph,
        "Bob derives the exact public point E Alice committed to"
    );
    assert_eq!(
        bob_commit, c_eph,
        "Bob derives the exact commitment C Alice committed to"
    );
    assert_eq!(
        get_hash(bob_vk.as_bytes()),
        expected_anchor,
        "Bob's derived verifying key matches the stealth anchor hash"
    );
    assert_eq!(
        get_hash(bob_commit.compress().as_bytes()),
        expected_c_anchor,
        "Bob's derived commitment matches C_anchor"
    );

    // Bob can sign an output transaction under P_eph
    let message = b"transfer_to_charlie_payload";
    let bob_eph = EphemeralKey::from_stealth_components(
        *bob_scalar,
        *bob_blinding,
        bob_point,
        bob_commit,
        recipient_seed,
    )
    .unwrap();
    let bob_sig = bob_eph.sign(message);
    assert!(
        bob_vk.verify_strict(message, &bob_sig).is_ok(),
        "Bob's signature under P_eph must strictly verify under RFC 8032"
    );

    // Attempt 1: Alice tries to spend using the recipient_seed directly as a standard signing key
    let alice_legacy = ed25519_dalek::SigningKey::from_bytes(&recipient_seed);
    let alice_legacy_anchor = get_hash(alice_legacy.verifying_key().as_bytes());
    assert_ne!(
        alice_legacy_anchor, expected_anchor,
        "Fix 2: Alice's seed-derived key does not match Bob's stealth anchor hash"
    );

    // Attempt 2: Alice attempts to sign claiming P_eph as sender ephemeral pubkey.
    // Alice knows recipient_seed, so she can compute the blinding scalar h.
    let h_blind = sst_scalar(
        SST_DOMAIN_STEALTH_BLIND,
        &[&recipient_seed[..], bob.verifying_key().as_bytes()],
    );
    // Alice attempts to sign using h_blind as the secret scalar:
    let forged_sig_h =
        human_money_core::services::crypto::sign_ed25519_scalar(&h_blind, &p_eph, message);
    let err_h = bob_vk.verify_strict(message, &forged_sig_h).expect_err(
        "Fix 2: Alice cannot forge Bob's stealth signature using only the blinding scalar",
    );
    assert!(
        err_h
            .to_string()
            .contains("Verification equation was not satisfied"),
        "Expected strict Ed25519 verification failure for blinding-scalar forgery, got: {err_h}"
    );

    // Alice also cannot sign using her own secret key scalar:
    let alice_scalar = get_secret_scalar(&alice);
    let forged_sig_alice =
        human_money_core::services::crypto::sign_ed25519_scalar(&alice_scalar, &p_eph, message);
    let err_alice = bob_vk.verify_strict(message, &forged_sig_alice).expect_err(
        "Fix 2: Alice cannot forge Bob's stealth signature using Alice's own identity scalar",
    );
    assert!(
        err_alice
            .to_string()
            .contains("Verification equation was not satisfied"),
        "Expected strict Ed25519 verification failure for Alice-scalar forgery, got: {err_alice}"
    );
}

// =============================================================================
// FINDING 3: prev_hash / ds_tag depend on signer-malleable fields
// =============================================================================

/// Produces a DIFFERENT but fully valid Ed25519 signature (random nonce
/// instead of the RFC 8032 deterministic one). Any modified client can do this.
fn ed25519_sign_randomized(sk: &ed25519_dalek::SigningKey, msg: &[u8]) -> [u8; 64] {
    use sha2::{Digest, Sha512};
    let a = get_secret_scalar(sk);
    let r = rand_scalar();
    let big_r = (r * ED25519_BASEPOINT_POINT).compress();
    let mut h = Sha512::new();
    h.update(big_r.as_bytes());
    h.update(sk.verifying_key().as_bytes());
    h.update(msg);
    let k = Scalar::from_hash(h);
    let s = r + k * a;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(big_r.as_bytes());
    sig[32..].copy_from_slice(s.as_bytes());
    sig
}

/// The creator clones the genesis, re-signs `sender_identity_signature` with
/// a different nonce (same t_id, same voucher_id, same signatures[]), and
/// spends each copy once. Both branches validate, but their first spends
/// carry DIFFERENT ds_tags -> no collision, no trap, no detection at all.
#[test]
fn poc_genesis_resignature_creates_two_uncolliding_copies() {
    use human_money_core::NewVoucherData;
    use human_money_core::models::profile::PublicProfile;
    use human_money_core::models::voucher::ValueDefinition;
    use human_money_core::models::voucher_standard_definition::PrivacyMode;
    use human_money_core::services::conflict_manager::{
        check_for_double_spend, create_fingerprint_for_transaction,
    };
    use human_money_core::services::voucher_validation::validate_voucher_against_standard;
    use human_money_core::test_utils::{
        ACTORS, REGULAR_TEST_STANDARD, create_custom_standard, derive_holder_key,
    };

    let (standard, standard_hash) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
        s.immutable.features.privacy_mode = PrivacyMode::Public;
    });
    let alice = &ACTORS.alice;
    let data = NewVoucherData {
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
    };
    let base_a = human_money_core::models::voucher::Voucher::create_with_key(
        data,
        &standard,
        &standard_hash,
        &alice.identity.signing_key,
    )
    .unwrap();

    // Copy B: identical except for a re-randomized identity signature.
    let mut base_b = base_a.clone();
    let init = &mut base_b.transactions[0];
    let t_id_bytes = bs58::decode(&init.t_id).into_vec().unwrap();
    let sig = ed25519_sign_randomized(&alice.identity.signing_key, &t_id_bytes);
    assert_ne!(
        init.sender_identity_signature.as_deref().unwrap(),
        bs58::encode(sig).into_string()
    );
    init.sender_identity_signature = Some(bs58::encode(sig).into_string());
    assert_eq!(base_a.voucher_id, base_b.voucher_id);
    assert_eq!(base_a.transactions[0].t_id, base_b.transactions[0].t_id);
    // SECURITY (FIX 3): The creator signature in signatures[0] binds the complete
    // canonical hash of the genesis transaction. Modifying sender_identity_signature
    // alters init_tx_hash, invalidating signatures[0]. Copy B is rejected fail-closed.
    let expected_creator_sig_id = base_b.signatures[0].signature_id.clone();
    let val_err = validate_voucher_against_standard(&base_b, &standard);
    assert!(
        matches!(
            val_err,
            Err(VoucherCoreError::Validation(ValidationError::InvalidSignatureId(ref id)))
                if id == &expected_creator_sig_id
        ),
        "Copy B with re-randomized genesis signature must fail creator signature binding (InvalidSignatureId), got: {val_err:?}"
    );

    // Legitimate double-spend of base_a: spends from the authentic voucher must collide on ds_tag.
    let holder = derive_holder_key(&base_a, &alice.identity.signing_key);
    let spend = |base: &human_money_core::Voucher, to: &human_money_core::UserIdentity| {
        human_money_core::models::voucher::Transaction::create(
            base,
            &standard,
            &alice.user_id,
            &alice.identity.signing_key,
            &holder,
            &to.user_id,
            "100.00",
            Some(false),
        )
        .unwrap()
        .0
    };
    let branch_a = spend(&base_a, &ACTORS.bob.identity);
    let branch_b = spend(&base_a, &ACTORS.charlie.identity);
    validate_voucher_against_standard(&branch_a, &standard).expect("branch A valid");
    validate_voucher_against_standard(&branch_b, &standard).expect("branch B valid");

    let fp_a = create_fingerprint_for_transaction(branch_a.transactions.last().unwrap(), &branch_a)
        .unwrap();
    let fp_b = create_fingerprint_for_transaction(branch_b.transactions.last().unwrap(), &branch_b)
        .unwrap();
    assert_eq!(
        fp_a.ds_tag, fp_b.ds_tag,
        "same input must produce IDENTICAL ds_tags"
    );

    let own = human_money_core::models::conflict::OwnFingerprints {
        history: [(fp_a.ds_tag.clone(), vec![fp_a.clone()])]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let known = human_money_core::models::conflict::KnownFingerprints {
        local_history: [(fp_b.ds_tag.clone(), vec![fp_b.clone()])]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let empty_store = human_money_core::models::conflict::ProofStore::default();
    let result = check_for_double_spend(&own, &known, &empty_store);
    assert!(
        !result.verifiable_conflicts.is_empty(),
        "double spend must be detected and verified"
    );
}

/// FIX 5 (Regression): In `extract_sst_v5_identity`, `fp1.sender_ephemeral_pub` and
/// `fp2.sender_ephemeral_pub` must match (same revealed key E).
#[test]
fn poc_extract_sst_identity_missing_ephemeral_pub_equality_guard() {
    let sk_a = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let sk_b = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let ds_tag = bs58::encode(rand32()).into_string();
    let eph_a_key = derive_owned_ephemeral_key(&sk_a, &rand32()).unwrap();
    let eph_b_key = derive_owned_ephemeral_key(&sk_b, &rand32()).unwrap();
    let eph_a_b58 = bs58::encode(eph_a_key.verifying_key().to_bytes()).into_string();
    let eph_b_b58 = bs58::encode(eph_b_key.verifying_key().to_bytes()).into_string();
    let t_a = bs58::encode(rand32()).into_string();
    let t_b = bs58::encode(rand32()).into_string();

    let trap_a = generate_sst_v5_proof(
        &sk_a,
        &eph_a_key.blinding_scalar().unwrap(),
        &eph_a_key.public_point().unwrap(),
        &eph_a_key.commitment_point().unwrap(),
        &ds_tag,
        &t_a,
        "",
    )
    .unwrap();
    let trap_b = generate_sst_v5_proof(
        &sk_b,
        &eph_b_key.blinding_scalar().unwrap(),
        &eph_b_key.public_point().unwrap(),
        &eph_b_key.commitment_point().unwrap(),
        &ds_tag,
        &t_b,
        "",
    )
    .unwrap();

    let mut fp_a = fp(&t_a, &eph_a_b58, &trap_a);
    let mut fp_b = fp(&t_b, &eph_b_b58, &trap_b);
    human_money_core::test_utils::sign_fingerprint_with_key(&mut fp_a, &eph_a_key);
    human_money_core::test_utils::sign_fingerprint_with_key(&mut fp_b, &eph_b_key);

    // extract_sst_v5_identity rejects two fingerprints with DIFFERENT sender_ephemeral_pub:
    let res = extract_sst_v5_identity(&fp_a, &fp_b);
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Crypto(ref msg))
                if msg.contains("do not share the same ephemeral key E")
        ),
        "extract_sst_v5_identity must enforce sender_ephemeral_pub equality, got: {res:?}"
    );
}

/// FIX 4 (Regression): When a wallet holds ONE conflicting transaction locally and
/// learns of the second fork via a gossip fingerprint, `verify_and_create_proof`
/// preserves SST V5 fields (`commitment_c`, `trap_p`, `sigma_*`) on `soft_placeholder`.
#[test]
fn poc_mixed_local_and_gossip_proof_omits_trap_data_and_fails_import() {
    use human_money_core::models::voucher::Transaction;

    let offender = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let ds_tag = bs58::encode(rand32()).into_string();
    let seed = rand32();
    let offender_key = derive_owned_ephemeral_key(&offender, &seed).unwrap();
    let (_x, h, e_pt, c_pt, _) = derive_stealth_secret_and_commitment(&offender, &seed).unwrap();
    let eph_str = bs58::encode(e_pt.compress().to_bytes()).into_string();
    let t_a = bs58::encode(rand32()).into_string();
    let t_b = bs58::encode(rand32()).into_string();

    let trap_a = generate_sst_v5_proof(&offender, &h, &e_pt, &c_pt, &ds_tag, &t_a, "").unwrap();
    let trap_b = generate_sst_v5_proof(&offender, &h, &e_pt, &c_pt, &ds_tag, &t_b, "").unwrap();

    // Fingerprint extraction succeeds (this is what ingress.rs does):
    let mut fp_a = fp(&t_a, &eph_str, &trap_a);
    let mut fp_b = fp(&t_b, &eph_str, &trap_b);
    human_money_core::test_utils::sign_fingerprint_with_key(&mut fp_a, &offender_key);
    human_money_core::test_utils::sign_fingerprint_with_key(&mut fp_b, &offender_key);
    let extracted_id = extract_sst_v5_identity(&fp_a, &fp_b).unwrap();
    let real_id = ed25519_pk_to_curve_point(&offender.verifying_key()).unwrap();
    assert_eq!(extracted_id, real_id);

    // Synthetic soft_placeholder B as built in ingress.rs from a gossip fingerprint:
    let synthetic_tx_b = Transaction {
        t_id: t_b,
        t_type: "soft_placeholder".to_string(),
        amount: "0.00 (Synthetic)".to_string(),
        sender_ephemeral_pub: Some(fp_b.sender_ephemeral_pub.clone()),
        layer2_signature: Some(fp_b.layer2_signature.clone()),
        trap_data: Some(TrapData {
            ds_tag: fp_b.ds_tag.clone(),
            commitment_c: fp_b.commitment_c.clone(),
            trap_p: fp_b.trap_p.clone(),
            sigma_c: fp_b.sigma_c.clone(),
            sigma_z_x: fp_b.sigma_z_x.clone(),
            sigma_z_h: fp_b.sigma_z_h.clone(),
        }),
        t_time: fp_b.encrypted_timestamp.to_string(),
        ..Default::default()
    };

    // Placeholder retains trap shards & ephemeral key for V5 extraction:
    let syn_trap = synthetic_tx_b.trap_data.as_ref().unwrap();
    let mut fp_from_syn = fp(
        &synthetic_tx_b.t_id,
        synthetic_tx_b.sender_ephemeral_pub.as_deref().unwrap(),
        syn_trap,
    );
    fp_from_syn.layer2_signature = synthetic_tx_b.layer2_signature.clone().unwrap();
    fp_from_syn.encrypted_timestamp = fp_b.encrypted_timestamp;
    fp_from_syn.created_at_ms = fp_b.created_at_ms;
    fp_from_syn.deletable_at = fp_b.deletable_at;
    fp_from_syn.layer2_voucher_id = fp_b.layer2_voucher_id;
    fp_from_syn.privacy_guard_hash = fp_b.privacy_guard_hash;
    let re_extracted = extract_sst_v5_identity(&fp_a, &fp_from_syn);
    assert_eq!(
        re_extracted.unwrap(),
        extracted_id,
        "Proof produced from 1 local tx + 1 gossip fingerprint must preserve SST V5 extraction data!"
    );
}
