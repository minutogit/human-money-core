//! Regression tests for SST security properties upgraded to SST V5.

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use human_money_core::error::{ValidationError, VoucherCoreError, WalletError};
use human_money_core::models::conflict::TransactionFingerprint;
use human_money_core::models::voucher::{Transaction, TrapData};
use human_money_core::services::crypto::{
    derive_owned_ephemeral_key, derive_stealth_output_pair, ed25519_pk_to_curve_point,
};
use human_money_core::services::trap_manager::{
    compute_tau_v5, extract_sst_v5_identity, generate_sst_v5_proof, verify_sst_v5_proof,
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

fn fp(t_id: &str, trap: &TrapData, eph: &[u8; 32]) -> TransactionFingerprint {
    TransactionFingerprint {
        ds_tag: trap.ds_tag.clone(),
        t_id: t_id.to_string(),
        commitment_c: trap.commitment_c.clone(),
        trap_p: trap.trap_p.clone(),
        sigma_c: trap.sigma_c.clone(),
        sigma_z_x: trap.sigma_z_x.clone(),
        sigma_z_h: trap.sigma_z_h.clone(),
        sender_ephemeral_pub: bs58::encode(eph).into_string(),
        ..Default::default()
    }
}

fn pt(sk: &ed25519_dalek::SigningKey) -> EdwardsPoint {
    ed25519_pk_to_curve_point(&sk.verifying_key()).unwrap()
}

fn gen_proof(
    sk: &ed25519_dalek::SigningKey,
    key: &human_money_core::services::crypto::EphemeralKey,
    ds_tag: &str,
    t_id: &str,
) -> Result<TrapData, VoucherCoreError> {
    generate_sst_v5_proof(
        sk,
        &*key.blinding_scalar()?,
        &key.public_point()?,
        &key.commitment_point()?,
        ds_tag,
        t_id,
        "",
    )
}

/// FINDING A: trap identity is bound to both E = (x+h)G and C = xG + hB.
///
/// The owner of the stealth output (Bob) cannot generate a Sigma proof for
/// a throwaway DID Z under Bob's (E, C), and if Z uses its own (E', C') it
/// fails L1 verification on Bob's E and fails autonomous extraction.
#[test]
fn poc_identity_swap_between_forks_evades_extraction() {
    let bob = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let throwaway = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let ds_tag = bs58::encode(rand32()).into_string();
    let input_seed = rand32();
    let bob_key = derive_owned_ephemeral_key(&bob, &input_seed).unwrap();
    let eph = bob_key.verifying_key().to_bytes();
    let t_a = bs58::encode(rand32()).into_string();
    let t_b = bs58::encode(rand32()).into_string();

    let trap_a = gen_proof(&bob, &bob_key, &ds_tag, &t_a).unwrap();
    verify_sst_v5_proof(&trap_a, &eph, &ds_tag, &t_a, "").unwrap();
    let err_swap = gen_proof(&throwaway, &bob_key, &ds_tag, &t_b).unwrap_err();
    assert!(
        matches!(
            err_swap,
            VoucherCoreError::Crypto(ref m) if m.contains("does not open claimed (E, C)")
        ),
        "expected owner opening rejection for throwaway identity, got: {err_swap:?}"
    );

    // Even if Z constructs a proof under its own stealth key derived from the same seed,
    // verification under Bob's E and autonomous extraction reject it.
    let fake_key = derive_owned_ephemeral_key(&throwaway, &input_seed).unwrap();
    let trap_b = gen_proof(&throwaway, &fake_key, &ds_tag, &t_b).unwrap();
    let err_wit = verify_sst_v5_proof(&trap_b, &eph, &ds_tag, &t_b, "").unwrap_err();
    assert!(
        matches!(
            err_wit,
            VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
        ),
        "expected SST V5 proof verification failure under mismatched E, got: {err_wit:?}"
    );
    let err_extract =
        extract_sst_v5_identity(&fp(&t_a, &trap_a, &eph), &fp(&t_b, &trap_b, &eph)).unwrap_err();
    assert!(
        matches!(
            err_extract,
            VoucherCoreError::Validation(ValidationError::CommitmentMismatchInConflict { .. })
        ),
        "expected commitment mismatch when identities swapped across forks, got: {err_extract:?}"
    );
}

/// Constructs a forged shard for `t_junk` whose trap point `P_j` algebraically
/// steers `(P_h - P_j)/(tau_h - tau_j)` toward `scapegoat`, paired with unprovable
/// Sigma components. SST V5 rejects it at both verification and extraction.
fn steer_junk_shard(
    scapegoat: &ed25519_dalek::SigningKey,
    ds_tag: &str,
    _eph: &[u8; 32],
    t_honest: &str,
    trap_h: &TrapData,
    t_junk: &str,
) -> TrapData {
    let p_h = curve25519_dalek::edwards::CompressedEdwardsY::from_slice(
        &bs58::decode(&trap_h.trap_p).into_vec().unwrap(),
    )
    .unwrap()
    .decompress()
    .unwrap();
    let tau_h = compute_tau_v5(ds_tag, t_honest).unwrap();
    let tau_j = compute_tau_v5(ds_tag, t_junk).unwrap();
    let m_honest = (p_h - pt(scapegoat)) * tau_h.invert();
    // P_j on line through (0, X_scapegoat) with slope (p_h - X_scapegoat)/tau_h
    // guarantees (p_h - p_j)/(tau_h - tau_j) recovers X_scapegoat, while Sigma cannot hold.
    let p_j = pt(scapegoat) + m_honest * tau_j;
    let slope_check = (p_h - p_j) * (tau_h - tau_j).invert();
    assert_eq!(p_h - tau_h * slope_check, pt(scapegoat));
    TrapData {
        ds_tag: ds_tag.to_string(),
        commitment_c: trap_h.commitment_c.clone(),
        trap_p: bs58::encode(p_j.compress().as_bytes()).into_string(),
        sigma_c: bs58::encode(rand_scalar().as_bytes()).into_string(),
        sigma_z_x: bs58::encode(rand_scalar().as_bytes()).into_string(),
        sigma_z_h: bs58::encode(rand_scalar().as_bytes()).into_string(),
    }
}

/// FINDING B (closed in SST V5): a steered junk shard with matching (E, C) and
/// algebraically steered P_j cannot forge the zero-knowledge Sigma proof, so
/// both hop verification and autonomous extraction reject it.
#[test]
fn poc_junk_shard_steers_attribution_to_attacker_chosen_key() {
    let bob = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let scapegoat = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let ds_tag = bs58::encode(rand32()).into_string();
    let seed = rand32();
    let bob_key = derive_owned_ephemeral_key(&bob, &seed).unwrap();
    let eph = bob_key.verifying_key().to_bytes();
    let t_a = bs58::encode(rand32()).into_string();
    let t_j = bs58::encode(rand32()).into_string();

    let trap_a = gen_proof(&bob, &bob_key, &ds_tag, &t_a).unwrap();
    let trap_j = steer_junk_shard(&scapegoat, &ds_tag, &eph, &t_a, &trap_a, &t_j);
    let fp_a = fp(&t_a, &trap_a, &eph);
    let fp_j = fp(&t_j, &trap_j, &eph);

    let err_verify = verify_sst_v5_proof(&trap_j, &eph, &ds_tag, &t_j, "").unwrap_err();
    assert!(
        matches!(
            err_verify,
            VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
        ),
        "steered junk shard must fail SST V5 Sigma verification, got: {err_verify:?}"
    );

    let err_steer = extract_sst_v5_identity(&fp_a, &fp_j).unwrap_err();
    assert!(
        matches!(
            err_steer,
            VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
        ),
        "steered junk shard must fail autonomous extraction with InvalidSstProof, got: {err_steer:?}"
    );
}

/// FINDING B (import gate): two honest forks still extract Bob autonomously
/// while any steered junk shard is rejected with InvalidSstProof.
#[test]
fn poc_import_gate_accepts_contradicting_identities() {
    let bob = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let scapegoat = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let ds_tag = bs58::encode(rand32()).into_string();
    let seed = rand32();
    let bob_key = derive_owned_ephemeral_key(&bob, &seed).unwrap();
    let eph = bob_key.verifying_key().to_bytes();
    let t_a = bs58::encode(rand32()).into_string();
    let t_b = bs58::encode(rand32()).into_string();
    let t_j = bs58::encode(rand32()).into_string();

    let trap_a = gen_proof(&bob, &bob_key, &ds_tag, &t_a).unwrap();
    let trap_b = gen_proof(&bob, &bob_key, &ds_tag, &t_b).unwrap();
    let trap_j = steer_junk_shard(&scapegoat, &ds_tag, &eph, &t_a, &trap_a, &t_j);

    let mut fp_a = fp(&t_a, &trap_a, &eph);
    let mut fp_b = fp(&t_b, &trap_b, &eph);
    let mut fp_j = fp(&t_j, &trap_j, &eph);
    human_money_core::test_utils::sign_fingerprint_with_key(&mut fp_a, &bob_key);
    human_money_core::test_utils::sign_fingerprint_with_key(&mut fp_b, &bob_key);
    human_money_core::test_utils::sign_fingerprint_with_key(&mut fp_j, &bob_key);

    assert_eq!(extract_sst_v5_identity(&fp_a, &fp_b).unwrap(), pt(&bob));
    assert!(matches!(
        extract_sst_v5_identity(&fp_a, &fp_j),
        Err(VoucherCoreError::Validation(
            ValidationError::InvalidSstProof { .. }
        ))
    ));
    assert!(matches!(
        extract_sst_v5_identity(&fp_b, &fp_j),
        Err(VoucherCoreError::Validation(
            ValidationError::InvalidSstProof { .. }
        ))
    ));
}

#[test]
fn spent_output_cannot_be_reassigned_to_a_throwaway_identity() {
    use human_money_core::test_utils::{
        ACTORS, derive_recipient_holder_key, setup_voucher_with_one_tx,
    };
    let (standard, _, _, bob, voucher, secrets) = setup_voucher_with_one_tx();
    let key = derive_recipient_holder_key(bob, &secrets.recipient_seed);
    let fake = &ACTORS.charlie.identity;
    let err = voucher
        .create_transaction(
            standard,
            &fake.user_id,
            &fake.signing_key,
            &key,
            &ACTORS.alice.identity.user_id,
            "40",
            Some(true),
        )
        .unwrap_err();
    assert!(
        matches!(
            err,
            VoucherCoreError::Crypto(ref m) if m.contains("does not open claimed (E, C)")
        ),
        "knowing the input key must not permit swapping its owner DID, got: {err:?}"
    );
}

#[test]
fn legacy_recipient_seed_does_not_confer_output_ownership() {
    use human_money_core::test_utils::{setup_in_memory_wallet, setup_voucher_with_one_tx};
    let (_, _, _, bob, mut voucher, secrets) = setup_voucher_with_one_tx();
    let seed: [u8; 32] = bs58::decode(&secrets.recipient_seed)
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap();
    let legacy_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    voucher
        .transactions
        .last_mut()
        .unwrap()
        .receiver_ephemeral_pub_hash = Some(human_money_core::services::crypto::get_hash(
        legacy_key.verifying_key().to_bytes(),
    ));
    let wallet = setup_in_memory_wallet(bob);
    let err = wallet.rederive_secret_seed(&voucher, bob).unwrap_err();
    assert!(
        matches!(
            err,
            VoucherCoreError::Wallet(WalletError::SeedDerivationFailed { ref reason })
                if reason.contains("Could not rederive secret seed")
        ),
        "raw seed keys known by the payer must never be recovered as recipient keys, got: {err:?}"
    );
    assert_eq!(
        voucher.spendable_balance(None, Some(bob)),
        rust_decimal::Decimal::ZERO
    );
}

#[test]
fn same_transaction_id_with_distinct_guards_is_valid_conflict_evidence() {
    use human_money_core::services::{conflict_manager, crypto};
    let eph = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    let eph_s = bs58::encode(eph.verifying_key().as_bytes()).into_string();
    let prev_hash = crypto::get_hash(b"fork");
    let ds_tag = crypto::get_ds_tag(&prev_hash, &eph_s).unwrap();
    let tx = Transaction {
        t_id: crypto::get_hash(b"same id"),
        prev_hash: prev_hash.clone(),
        sender_ephemeral_pub: Some(eph_s),
        privacy_guard: Some("guard A".into()),
        trap_data: Some(TrapData {
            ds_tag: ds_tag.clone(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut other = tx.clone();
    other.privacy_guard = Some("guard B".into());
    let mut proof = conflict_manager::create_proof_of_double_spend(
        "anonymous".into(),
        prev_hash,
        ds_tag,
        vec![tx.clone(), other],
        String::new(),
        &human_money_core::test_utils::ACTORS.alice.identity,
        false,
    )
    .unwrap();
    // SST V5: identical t_id with distinct guards is rejected as duplicate t_id (re-encryption
    // is not a double spend), while distinct t_id conflict structure passes.
    let err = conflict_manager::verify_proof_structure(&proof).unwrap_err();
    assert!(
        matches!(err, VoucherCoreError::ProofImport(ref m) if m.contains("duplicate t_id")),
        "same t_id guard re-encryption must be rejected as non-conflict, got: {err:?}"
    );
    proof.conflicting_transactions[1].t_id = crypto::get_hash(b"distinct id");
    conflict_manager::verify_proof_structure(&proof)
        .expect("distinct t_id collision on the same (ds_tag, E) is valid conflict structure");
}

#[test]
fn same_id_signed_metadata_equivocation_survives_proof_import() {
    use human_money_core::services::{conflict_manager, crypto};
    use human_money_core::test_utils::{ACTORS, setup_in_memory_wallet, sign_proof_fingerprints};
    let owner = &ACTORS.bob.identity;
    let seed = [29; 32];
    let input = crypto::derive_owned_ephemeral_key(&owner.signing_key, &seed).unwrap();
    let eph = input.verifying_key().to_bytes();
    let tag = crypto::get_hash(b"metadata equivocation input");
    let id_a = crypto::get_hash(b"spend id A");
    let id_b = crypto::get_hash(b"spend id B");
    let trap_a = gen_proof(&owner.signing_key, &input, &tag, &id_a).unwrap();
    let trap_b = gen_proof(&owner.signing_key, &input, &tag, &id_b).unwrap();
    let tx_a = Transaction {
        t_id: id_a,
        prev_hash: tag.clone(),
        t_type: "gossip_soft_placeholder".into(),
        sender_ephemeral_pub: Some(bs58::encode(eph).into_string()),
        trap_data: Some(trap_a),
        ..Default::default()
    };
    let mut tx_b = tx_a.clone();
    tx_b.t_id = id_b;
    tx_b.trap_data = Some(trap_b);
    let mut txs = vec![tx_a, tx_b];
    let fps = sign_proof_fingerprints(&mut txs, &input);
    let mut proof = conflict_manager::create_proof_of_double_spend(
        owner.user_id.clone(),
        tag.clone(),
        tag,
        txs,
        "2099-01-01T00:00:00Z".into(),
        &ACTORS.alice.identity,
        false,
    )
    .unwrap();
    proof.fingerprints = fps;
    let mut receiver = setup_in_memory_wallet(&ACTORS.charlie.identity);
    receiver
        .import_proof(proof)
        .expect("distinct signed double-spend forks must pass autonomous SST V5 proof import");
    assert_eq!(receiver.proof_store.proofs.len(), 1);
}

fn build_foreign_gossip_placeholders(
    victim: &human_money_core::models::profile::UserIdentity,
    ds_tag: &str,
) -> (
    Vec<Transaction>,
    human_money_core::services::crypto::EphemeralKey,
) {
    let foreign_seed = [37; 32];
    let foreign_key = human_money_core::services::crypto::derive_owned_ephemeral_key(
        &victim.signing_key,
        &foreign_seed,
    )
    .unwrap();
    let foreign_eph = foreign_key.verifying_key().to_bytes();
    let txs = [b"foreign A", b"foreign B"]
        .into_iter()
        .map(|id| {
            let id = human_money_core::services::crypto::get_hash(id);
            let trap = gen_proof(&victim.signing_key, &foreign_key, ds_tag, &id).unwrap();
            Transaction {
                t_id: id,
                prev_hash: ds_tag.to_string(),
                t_type: "gossip_soft_placeholder".into(),
                sender_ephemeral_pub: Some(bs58::encode(foreign_eph).into_string()),
                trap_data: Some(trap),
                ..Default::default()
            }
        })
        .collect();
    (txs, foreign_key)
}

fn setup_sockpuppet_poisoned_fork(
    standard: &human_money_core::models::voucher_standard_definition::VoucherStandardDefinition,
    alice: &human_money_core::models::profile::UserIdentity,
    bob: &human_money_core::models::profile::UserIdentity,
    base: &human_money_core::models::voucher::Voucher,
    recipient_seed: &str,
) -> (
    human_money_core::models::voucher::Voucher,
    TransactionFingerprint,
    TransactionFingerprint,
    TransactionFingerprint,
    human_money_core::services::crypto::EphemeralKey,
    VoucherCoreError,
) {
    use human_money_core::models::profile::TransactionBundle;
    use human_money_core::services::{
        l2_gateway,
        voucher_validation::{StandardRegistry, ValidationPipeline},
    };
    use human_money_core::test_utils::{
        ACTORS, derive_recipient_holder_key, resign_transaction_ext,
    };

    let bob_input = derive_recipient_holder_key(bob, recipient_seed);
    let (honest, _) = base
        .create_transaction(
            standard,
            &bob.user_id,
            &bob.signing_key,
            &bob_input,
            &alice.user_id,
            "40",
            Some(true),
        )
        .unwrap();
    let sock = &ACTORS.charlie.identity;
    let victim = &ACTORS.david.identity;
    let (poisoned_clean, sock_secrets) = base
        .create_transaction(
            standard,
            &bob.user_id,
            &bob.signing_key,
            &bob_input,
            &sock.user_id,
            "40",
            Some(true),
        )
        .unwrap();
    let valid_fork_fp =
        human_money_core::services::conflict_manager::create_fingerprint_for_transaction(
            poisoned_clean.transactions.last().unwrap(),
            &poisoned_clean,
        )
        .unwrap();
    let sock_input = derive_recipient_holder_key(sock, &sock_secrets.recipient_seed);
    let mut forwarded = poisoned_clean
        .create_transaction(
            standard,
            &sock.user_id,
            &sock.signing_key,
            &sock_input,
            &victim.user_id,
            "40",
            Some(true),
        )
        .expect("raw tx builder produces forwarded voucher for validation check")
        .0;
    let l2_id = l2_gateway::extract_layer2_voucher_id(&poisoned_clean).unwrap();
    let hist_idx = forwarded.transactions.len() - 2;
    let hist_tx = &mut forwarded.transactions[hist_idx];
    let mut bytes = bs58::decode(&hist_tx.trap_data.as_ref().unwrap().sigma_z_h)
        .into_vec()
        .unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    hist_tx.trap_data.as_mut().unwrap().sigma_z_h = bs58::encode(bytes).into_string();
    *hist_tx = resign_transaction_ext(hist_tx.clone(), &bob.signing_key, &l2_id, Some(&bob_input));
    let poisoned_fp =
        human_money_core::services::conflict_manager::create_fingerprint_for_transaction(
            hist_tx, &honest,
        )
        .unwrap();
    // Re-link the tip transaction onto the tampered historical transaction with a valid SST V5 proof
    // so failure at validation comes strictly from the tampered historical hop.
    let new_prev_hash = human_money_core::services::crypto::get_hash(
        human_money_core::services::utils::to_canonical_json(&forwarded.transactions[hist_idx])
            .unwrap(),
    );
    let tip_idx = forwarded.transactions.len() - 1;
    let fwd_l2_id = l2_gateway::extract_layer2_voucher_id(&forwarded).unwrap();
    let tip = &mut forwarded.transactions[tip_idx];
    tip.prev_hash = new_prev_hash.clone();
    tip.t_id = String::new();
    tip.trap_data = None;
    tip.layer2_signature = None;
    let mut preimage = tip.clone();
    preimage.privacy_guard = None;
    tip.t_id = human_money_core::services::crypto::get_hash(
        human_money_core::services::utils::to_canonical_json(&preimage).unwrap(),
    );
    let tip_ds = human_money_core::services::crypto::get_ds_tag(
        &new_prev_hash,
        tip.sender_ephemeral_pub.as_deref().unwrap(),
    )
    .unwrap();
    let tip_gh = l2_gateway::privacy_guard_commitment(tip.privacy_guard.as_deref());
    tip.trap_data = Some(
        human_money_core::services::trap_manager::generate_sst_v5_proof(
            &sock.signing_key,
            &sock_input.blinding_scalar().unwrap(),
            &sock_input.public_point().unwrap(),
            &sock_input.commitment_point().unwrap(),
            &tip_ds,
            &tip.t_id,
            &tip_gh,
        )
        .unwrap(),
    );
    *tip = resign_transaction_ext(
        tip.clone(),
        &sock.signing_key,
        &fwd_l2_id,
        Some(&sock_input),
    );
    let bundle = TransactionBundle {
        sender_id: sock.user_id.clone(),
        recipient_id: victim.user_id.clone(),
        vouchers: vec![forwarded],
        ..Default::default()
    };
    let mut registry = StandardRegistry::new();
    registry
        .insert(standard.immutable.identity.uuid.clone(), standard.clone())
        .unwrap();
    // SST V5 closes the historical-hop blind spot: downstream recipient rejects poisoned prior hop.
    let forward_err =
        ValidationPipeline::validate_incoming_bundle(&bundle, victim, &registry, None, 0, false)
            .unwrap_err();
    let honest_fp =
        human_money_core::services::conflict_manager::create_fingerprint_for_transaction(
            honest.transactions.last().unwrap(),
            &honest,
        )
        .unwrap();
    (
        honest,
        honest_fp,
        poisoned_fp,
        valid_fork_fp,
        bob_input,
        forward_err,
    )
}

#[test]
fn historical_junk_shard_must_not_evade_attribution_through_a_sockpuppet() {
    use human_money_core::services::crypto;
    use human_money_core::test_utils::{ACTORS, setup_voucher_with_one_tx};
    let (standard, _, alice, bob, base, secrets) = setup_voucher_with_one_tx();
    let victim = &ACTORS.david.identity;
    let (honest, honest_fp, poisoned_fp, valid_fork_fp, bob_input, forward_err) =
        setup_sockpuppet_poisoned_fork(standard, alice, bob, &base, &secrets.recipient_seed);
    let eph = bob_input.verifying_key().to_bytes();
    assert!(
        matches!(
            forward_err,
            VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
        ),
        "historical hop with tampered SST V5 proof must be rejected on forward, got: {forward_err:?}"
    );
    let recovered = extract_sst_v5_identity(&honest_fp, &poisoned_fp);
    assert!(
        matches!(
            recovered,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidSstProof { .. }
            ))
        ),
        "manipulated shard must fail autonomous extraction with InvalidSstProof, got: {recovered:?}"
    );
    let mut wallet = human_money_core::test_utils::setup_in_memory_wallet(alice);
    let local_id =
        human_money_core::Wallet::calculate_local_instance_id(&honest, &alice.user_id).unwrap();
    wallet.add_voucher_instance(local_id, honest, human_money_core::VoucherStatus::Active);
    wallet.scan_and_rebuild_fingerprints().unwrap();

    let (mut foreign_txs, foreign_key) =
        build_foreign_gossip_placeholders(victim, &honest_fp.ds_tag);
    let mut forwarded =
        human_money_core::test_utils::sign_proof_fingerprints(&mut foreign_txs, &foreign_key);
    forwarded.push(valid_fork_fp);
    let (wire, _) = human_money_core::services::bundle_processor::create_and_encrypt_bundle(
        victim,
        vec![],
        &alice.user_id,
        None,
        forwarded,
        vec![],
        None,
    )
    .unwrap();
    let standards = std::collections::HashMap::from([(
        standard.immutable.identity.uuid.clone(),
        standard.clone(),
    )]);
    wallet
        .process_encrypted_transaction_bundle(alice, &wire, None, &standards)
        .unwrap();
    let proof = wallet
        .proof_store
        .proofs
        .values()
        .find(|entry| {
            crypto::get_pubkey_from_user_id(&entry.proof.offender_id)
                .is_ok_and(|pk| pk == bob.public_key)
        })
        .expect("autonomous SST V5 extraction must attribute Bob without disclosure")
        .proof
        .clone();
    assert_eq!(
        crypto::get_pubkey_from_user_id(&proof.offender_id).unwrap(),
        bob.public_key
    );
    assert!(proof.fingerprints.len() >= 2);
    assert!(
        proof
            .fingerprints
            .iter()
            .all(|fp| fp.sender_ephemeral_pub == bs58::encode(eph).into_string())
    );
    let mut mixed = proof.clone();
    mixed
        .fingerprints
        .extend(human_money_core::test_utils::sign_proof_fingerprints(
            &mut foreign_txs,
            &foreign_key,
        ));
    mixed.conflicting_transactions.extend(foreign_txs);
    mixed.fork_point_prev_hash = honest_fp.ds_tag.clone();
    for tx in &mut mixed.conflicting_transactions {
        tx.t_type = "gossip_soft_placeholder".into();
        tx.prev_hash = mixed.fork_point_prev_hash.clone();
    }
    mixed.proof_id = human_money_core::services::conflict_manager::derive_proof_id(
        &mixed.offender_id,
        &mixed.fork_point_prev_hash,
    )
    .unwrap();
    mixed.reporter_signature = bs58::encode(
        crypto::sign_ed25519(&alice.signing_key, mixed.proof_id.as_bytes()).to_bytes(),
    )
    .into_string();
    let mut mixed_receiver = human_money_core::test_utils::setup_in_memory_wallet(victim);
    let error = mixed_receiver.import_proof(mixed).unwrap_err();
    assert!(error.to_string().contains("share one ephemeral input key"));
    let mut independent = human_money_core::test_utils::setup_in_memory_wallet(victim);
    let encoded = serde_json::to_vec(&proof).unwrap();
    let imported = serde_json::from_slice(&encoded).unwrap();
    independent
        .import_proof(imported)
        .expect("a third party must verify autonomous SST V5 attribution");
    let mut tampered = proof;
    tampered.offender_id = victim.user_id.clone();
    let mut clean = human_money_core::test_utils::setup_in_memory_wallet(victim);
    let err_tampered = clean.import_proof(tampered).unwrap_err();
    assert!(
        matches!(
            err_tampered,
            VoucherCoreError::ProofImport(_)
                | VoucherCoreError::Wallet(WalletError::InvariantViolation { .. })
        ),
        "tampered offender_id must not pass SST V5 import verification, got: {err_tampered:?}"
    );
    assert!(clean.proof_store.proofs.is_empty());
}

#[test]
fn private_handover_witness_does_not_authorize_fabricated_double_spend_reports() {
    use human_money_core::services::{conflict_manager, crypto};
    use human_money_core::test_utils::{ACTORS, setup_in_memory_wallet};
    let owner = &ACTORS.bob.identity;
    let seed = [14; 32];
    let input = crypto::derive_owned_ephemeral_key(&owner.signing_key, &seed).unwrap();
    let eph = input.verifying_key().to_bytes();
    let previous = crypto::get_hash(b"previous");
    let tag = crypto::get_ds_tag(&previous, &bs58::encode(eph).into_string()).unwrap();
    let transactions = [b"a", b"b"]
        .into_iter()
        .map(|id| {
            let id = crypto::get_hash(id);
            let trap = gen_proof(&owner.signing_key, &input, &tag, &id).unwrap();
            Transaction {
                t_id: id,
                prev_hash: previous.clone(),
                sender_ephemeral_pub: Some(bs58::encode(eph).into_string()),
                trap_data: Some(trap),
                ..Default::default()
            }
        })
        .collect();
    let reporter = &ACTORS.alice.identity;
    let proof = conflict_manager::create_proof_of_double_spend(
        owner.user_id.clone(),
        previous,
        tag,
        transactions,
        "2099-01-01T00:00:00Z".into(),
        reporter,
        false,
    )
    .unwrap();
    let mut wallet = setup_in_memory_wallet(&ACTORS.charlie.identity);
    let err = wallet.import_proof(proof).unwrap_err();
    assert!(
        matches!(
            err,
            VoucherCoreError::Wallet(WalletError::InvariantViolation { ref message })
                if message.contains("failed autonomous SST V5 trap extraction")
        ),
        "trap proofs alone do not prove that E signed two spends, got: {err:?}"
    );
    assert!(wallet.proof_store.proofs.is_empty());
}

#[test]
fn stealth_history_keeps_prior_senders_and_receipts_private() {
    use human_money_core::models::profile::TransactionBundle;
    use human_money_core::services::{
        crypto,
        voucher_validation::{StandardRegistry, ValidationPipeline},
    };
    use human_money_core::test_utils::{
        ACTORS, derive_holder_key, derive_recipient_holder_key, setup_voucher_with_one_tx,
    };
    let (standard, _, alice, bob, mut genesis, _) = setup_voucher_with_one_tx();
    genesis.transactions.truncate(1);
    let holder = derive_holder_key(&genesis, &alice.signing_key);
    let (first, first_secrets) = genesis
        .create_transaction(
            standard,
            &alice.user_id,
            &alice.signing_key,
            &holder,
            &bob.user_id,
            "40",
            Some(true),
        )
        .unwrap();
    let bob_input = derive_recipient_holder_key(bob, &first_secrets.recipient_seed);
    let charlie = &ACTORS.charlie.identity;
    let david = &ACTORS.david.identity;
    let (second, second_secrets) = first
        .create_transaction(
            standard,
            &bob.user_id,
            &bob.signing_key,
            &bob_input,
            &charlie.user_id,
            "40",
            Some(true),
        )
        .unwrap();
    let charlie_input = derive_recipient_holder_key(charlie, &second_secrets.recipient_seed);
    let (third, _) = second
        .create_transaction(
            standard,
            &charlie.user_id,
            &charlie.signing_key,
            &charlie_input,
            &david.user_id,
            "40",
            Some(true),
        )
        .unwrap();
    let wire = serde_json::to_string(&third).unwrap();
    for prior in [bob, charlie] {
        let root = crypto::create_user_id(&prior.public_key, None).unwrap();
        assert!(
            !wire.contains(&root),
            "prior sender identities must stay inside encrypted handovers"
        );
    }
    assert!(!wire.contains("victim_witnesses"));
    assert!(!wire.contains("input_key_seed"));
    let bundle = TransactionBundle {
        sender_id: charlie.user_id.clone(),
        recipient_id: david.user_id.clone(),
        vouchers: vec![third],
        ..Default::default()
    };
    let mut registry = StandardRegistry::new();
    registry
        .insert(standard.immutable.identity.uuid.clone(), standard.clone())
        .unwrap();
    ValidationPipeline::validate_incoming_bundle(&bundle, david, &registry, None, 0, false)
        .unwrap();
}

#[test]
fn all_output_types_have_the_same_unambiguous_owner_binding() {
    use human_money_core::services::crypto;
    use human_money_core::test_utils::ACTORS;
    let owner = &ACTORS.bob.identity;
    let fake = &ACTORS.charlie.identity;
    let keys = [
        crypto::derive_owned_ephemeral_key(&owner.signing_key, &[41; 32]).unwrap(),
        crypto::derive_deterministic_change_key(&owner.signing_key, &owner.user_id, "previous")
            .unwrap(),
        crypto::derive_holder_ephemeral_key(&owner.signing_key, &[42; 16], Some("bob")).unwrap(),
    ];
    for key in keys {
        let seed = key.input_seed().unwrap();
        let (expected_e, expected_c) =
            derive_stealth_output_pair(&owner.public_key, &seed).unwrap();
        assert_eq!(expected_e, key.public_point().unwrap());
        assert_eq!(expected_c, key.commitment_point().unwrap());
        let (fake_e, fake_c) = derive_stealth_output_pair(&fake.public_key, &seed).unwrap();
        assert_ne!(fake_e, expected_e);
        assert_ne!(fake_c, expected_c);
        let err = gen_proof(&fake.signing_key, &key, "ds", "tid").unwrap_err();
        assert!(
            matches!(
                err,
                VoucherCoreError::Crypto(ref m) if m.contains("does not open claimed (E, C)")
            ),
            "fake DID must fail SST V5 opening, got: {err:?}"
        );
    }
}

#[test]
fn synthetic_signed_evidence_cannot_quarantine_an_unrelated_transaction_id() {
    use human_money_core::services::{conflict_manager, crypto};
    use human_money_core::test_utils::{
        ACTORS, setup_in_memory_wallet, setup_voucher_with_one_tx, sign_proof_fingerprints,
    };
    let (_, _, _, recipient, unrelated, _) = setup_voucher_with_one_tx();
    let unrelated_id = unrelated.transactions.last().unwrap().t_id.clone();
    let offender = &ACTORS.charlie.identity;
    let seed = [47; 32];
    let input = crypto::derive_owned_ephemeral_key(&offender.signing_key, &seed).unwrap();
    let eph = input.verifying_key().to_bytes();
    let tag = crypto::get_hash(b"unrelated proof context");
    let ids = [
        crypto::get_hash(b"early spend"),
        crypto::get_hash(b"later spend"),
        unrelated_id,
    ];
    let mut txs: Vec<Transaction> = ids
        .into_iter()
        .enumerate()
        .map(|(index, id)| {
            let trap = gen_proof(&offender.signing_key, &input, &tag, &id).unwrap();
            Transaction {
                t_id: id,
                prev_hash: tag.clone(),
                t_type: "gossip_soft_placeholder".into(),
                t_time: format!("2026-01-0{}T00:00:00Z", index + 1),
                sender_ephemeral_pub: Some(bs58::encode(eph).into_string()),
                trap_data: Some(trap),
                ..Default::default()
            }
        })
        .collect();
    let fps = sign_proof_fingerprints(&mut txs, &input);
    let mut proof = conflict_manager::create_proof_of_double_spend(
        offender.user_id.clone(),
        tag.clone(),
        tag,
        txs,
        "2099-01-01T00:00:00Z".into(),
        &ACTORS.alice.identity,
        false,
    )
    .unwrap();
    proof.fingerprints = fps;
    let mut wallet = setup_in_memory_wallet(recipient);
    wallet.add_voucher_instance(
        "unrelated".into(),
        unrelated,
        human_money_core::VoucherStatus::Active,
    );
    wallet.import_proof(proof).unwrap();
    assert_eq!(
        wallet.voucher_store.vouchers["unrelated"].status,
        human_money_core::VoucherStatus::Active,
        "synthetic IDs and timestamps must not authorize quarantine of an unrelated input"
    );
}
