//! Security Audit Regression Suite — S01 Conflict & Trap Loop
//!
//! Fail-First regression tests for Slice S01 findings (`S01-F1` through `S01-F9`).

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use human_money_core::app_service::AppService;
use human_money_core::error::{AppError, ValidationError, WalletError};
use human_money_core::models::conflict::{
    ConflictRole, ProofOfDoubleSpend, ProofStoreEntry, TransactionFingerprint, TrustStatus,
};
use human_money_core::models::profile::{PublicProfile, TransactionBundleHeader};
use human_money_core::models::voucher::{
    ANONYMOUS_ID, NewVoucherData, Transaction, TrapData, ValueDefinition, Voucher,
};
use human_money_core::services::bundle_processor::MAX_CONTAINER_BYTES;
use human_money_core::services::conflict_manager::{
    MAX_RESOLUTION_ENDORSEMENTS, create_and_sign_resolution_endorsement,
    create_fingerprint_for_transaction, create_proof_of_double_spend,
    encrypt_transaction_timestamp, import_foreign_fingerprints, verify_fingerprint_signature,
};
use human_money_core::services::crypto;
use human_money_core::services::l2_gateway::{
    calculate_l2_payload_hash_raw, extract_layer2_voucher_id,
};
use human_money_core::services::mnemonic::MnemonicLanguage;
use human_money_core::services::trap_manager::{fingerprints_conflict, generate_sst_v5_proof};
use human_money_core::services::utils::{parse_timestamp_ms, to_canonical_json};
use human_money_core::test_utils::{
    ACTORS, REGULAR_TEST_STANDARD, add_voucher_to_wallet, create_voucher_for_manipulation,
    setup_in_memory_wallet, setup_service_with_profile, sign_proof_fingerprints,
};
use human_money_core::{AccessMode, Error, SecondaryScope, VoucherInstance, VoucherStatus};
use std::collections::HashMap;
use tempfile::tempdir;

fn build_verified_sst_proof(
    seed_byte: u8,
    offender: &human_money_core::UserIdentity,
    victim: &human_money_core::UserIdentity,
) -> ProofOfDoubleSpend {
    let seed = [seed_byte; 32];
    let input_key = crypto::derive_owned_ephemeral_key(&offender.signing_key, &seed).unwrap();
    let blinding_h = input_key.blinding_scalar().unwrap();
    let e_pt = input_key.public_point().unwrap();
    let c_pt = input_key.commitment_point().unwrap();
    let eph = e_pt.compress().to_bytes();
    let eph_b58 = bs58::encode(eph).into_string();
    let fork = crypto::get_hash(format!("s01-fork-{seed_byte}"));
    let ds_tag = crypto::get_ds_tag(&fork, &eph_b58).unwrap();
    let id1 = crypto::get_hash(format!("s01-tx1-{seed_byte}"));
    let id2 = crypto::get_hash(format!("s01-tx2-{seed_byte}"));

    let trap1 = generate_sst_v5_proof(
        &offender.signing_key,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        &id1,
        "",
    )
    .unwrap();
    let trap2 = generate_sst_v5_proof(
        &offender.signing_key,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        &id2,
        "",
    )
    .unwrap();

    let mut txs = vec![
        Transaction {
            t_id: id1,
            prev_hash: fork.clone(),
            t_type: "transfer".into(),
            t_time: "2026-06-01T10:00:00Z".into(),
            recipient_id: victim.user_id.clone(),
            sender_ephemeral_pub: Some(eph_b58.clone()),
            trap_data: Some(trap1),
            ..Default::default()
        },
        Transaction {
            t_id: id2,
            prev_hash: fork.clone(),
            t_type: "transfer".into(),
            t_time: "2026-06-01T11:00:00Z".into(),
            recipient_id: ACTORS.bob.user_id.clone(),
            sender_ephemeral_pub: Some(eph_b58),
            trap_data: Some(trap2),
            ..Default::default()
        },
    ];

    let fps = sign_proof_fingerprints(&mut txs, &input_key);
    let mut proof = create_proof_of_double_spend(
        offender.user_id.clone(),
        fork,
        ds_tag,
        txs,
        "2099-01-01T00:00:00Z".into(),
        victim,
        false,
    )
    .unwrap();
    proof.fingerprints = fps;
    proof
}

#[test]
fn s01_f1_import_proof_rejects_forged_self_signed_and_cross_proof_resolutions() {
    let offender = &ACTORS.hacker.identity;
    let victim = &ACTORS.victim.identity;

    // (a) Bogus signature endorsement embedded inside imported proof
    {
        let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
        let mut proof = build_verified_sst_proof(11, offender, victim);
        let mut bogus_endorsement =
            create_and_sign_resolution_endorsement(&proof.proof_id, victim, Some("ok".into()))
                .unwrap();
        bogus_endorsement.endorser_signature = bs58::encode([0x55u8; 64]).into_string();
        proof.resolutions = Some(vec![bogus_endorsement]);

        let err = wallet.import_proof(proof.clone()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Wallet(WalletError::InvariantViolation { ref message })
                    if message.contains("endorser_signature does not verify")
            ),
            "S01-F1: expected InvariantViolation for bogus endorsement sig, got: {err:?}"
        );
        assert!(
            !wallet.proof_store.proofs.contains_key(&proof.proof_id),
            "Rejected proof must not be stored"
        );
        assert_eq!(
            wallet.check_reputation(&offender.user_id),
            TrustStatus::Clean
        );
    }

    // (b) Offender self-signed endorsement embedded inside imported proof
    {
        let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
        let mut proof = build_verified_sst_proof(12, offender, victim);
        let self_endorsement =
            create_and_sign_resolution_endorsement(&proof.proof_id, offender, Some("self".into()))
                .unwrap();
        proof.resolutions = Some(vec![self_endorsement]);

        let err = wallet.import_proof(proof.clone()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Validation(ValidationError::SecurityViolation(ref msg))
                    if msg.contains("offender cannot endorse")
            ),
            "S01-F1: expected SecurityViolation for offender self-endorsement, got: {err:?}"
        );
        assert!(!wallet.proof_store.proofs.contains_key(&proof.proof_id));
    }

    // (c) Cross-proof endorsement (signed for foreign proof_id) embedded inside imported proof
    {
        let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
        let mut proof = build_verified_sst_proof(13, offender, victim);
        let foreign_proof = build_verified_sst_proof(14, offender, victim);
        let foreign_endorsement = create_and_sign_resolution_endorsement(
            &foreign_proof.proof_id,
            victim,
            Some("cross".into()),
        )
        .unwrap();
        proof.resolutions = Some(vec![foreign_endorsement]);

        let err = wallet.import_proof(proof.clone()).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Wallet(WalletError::InvariantViolation { ref message })
                    if message.contains("proof_id does not match")
            ),
            "S01-F1: expected InvariantViolation for cross-proof endorsement, got: {err:?}"
        );
        assert!(!wallet.proof_store.proofs.contains_key(&proof.proof_id));
    }

    // (d) Over-cap resolutions list (> MAX_RESOLUTION_ENDORSEMENTS)
    {
        let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
        let mut proof = build_verified_sst_proof(15, offender, victim);
        let legit =
            create_and_sign_resolution_endorsement(&proof.proof_id, victim, Some("ok".into()))
                .unwrap();
        proof.resolutions = Some(vec![legit; MAX_RESOLUTION_ENDORSEMENTS + 1]);

        let err = wallet.import_proof(proof).unwrap_err();
        assert!(
            matches!(err, Error::ProofImport(ref msg) if msg.contains("admission limit")),
            "S01-F1: expected ProofImport admission limit error, got: {err:?}"
        );
    }

    // (e) Valid victim endorsement imports cleanly while keeping KnownOffender (subjective WoT);
    //     empty Some(vec![]) normalizes to None
    {
        let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
        let mut proof_valid = build_verified_sst_proof(16, offender, victim);
        let legit = create_and_sign_resolution_endorsement(
            &proof_valid.proof_id,
            victim,
            Some("settled".into()),
        )
        .unwrap();
        proof_valid.resolutions = Some(vec![legit]);
        wallet
            .import_proof(proof_valid.clone())
            .expect("Legitimate victim endorsement must import cleanly");
        assert!(matches!(
            wallet.check_reputation(&offender.user_id),
            TrustStatus::KnownOffender(_)
        ));
        assert_eq!(
            wallet
                .get_proof_of_double_spend(&proof_valid.proof_id)
                .unwrap()
                .resolutions
                .as_ref()
                .map(Vec::len),
            Some(1)
        );

        let mut wallet2 = setup_in_memory_wallet(&ACTORS.alice.identity);
        let mut proof_empty = build_verified_sst_proof(17, offender, victim);
        proof_empty.resolutions = Some(Vec::new());
        wallet2
            .import_proof(proof_empty.clone())
            .expect("Empty resolutions Some(vec![]) must normalize and import");
        assert!(
            wallet2
                .get_proof_of_double_spend(&proof_empty.proof_id)
                .unwrap()
                .resolutions
                .is_none(),
            "Empty resolutions Some(vec![]) must normalize to None"
        );
    }
}

#[test]
fn s01_f8_app_service_import_proof_rejects_oversized_json_and_container() {
    let dir = tempdir().unwrap();
    let password = "pw-s01-f8";
    let (mut service, _) = setup_service_with_profile(dir.path(), &ACTORS.alice, "S01F8", password);
    service.unlock_session(password, 60).unwrap();

    let oversized_bs58 = "1".repeat(2 * 1024 * 1024 + 1);
    let err_json = service
        .import_proof_from_json(&oversized_bs58, Some(password))
        .unwrap_err();
    assert!(
        matches!(err_json, Error::InvalidPayload(_)),
        "S01-F8: oversized JSON import must return Error::InvalidPayload, got {err_json:?}"
    );

    let oversized_container = vec![b'a'; MAX_CONTAINER_BYTES + 1];
    let err_container = service
        .import_proof_from_container(&oversized_container, Some(password))
        .unwrap_err();
    assert!(
        matches!(err_container, Error::InvalidPayload(_)),
        "S01-F8: oversized container import must return Error::InvalidPayload, got {err_container:?}"
    );
}

#[test]
fn s01_f2_init_fingerprint_cannot_forge_double_spend_proof_or_alias_voucher_id() {
    let creator = &ACTORS.alice.identity;
    let voucher = create_voucher_for_manipulation(
        NewVoucherData {
            validity_duration: Some("P1Y".into()),
            creator_profile: PublicProfile {
                id: Some(creator.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "50".into(),
                ..Default::default()
            },
            ..Default::default()
        },
        &REGULAR_TEST_STANDARD.0,
        &REGULAR_TEST_STANDARD.1,
        &creator.signing_key,
    );

    let fp_a = create_fingerprint_for_transaction(&voucher.transactions[0], &voucher).unwrap();
    let mut fp_b = fp_a.clone();
    fp_b.layer2_voucher_id = String::new();

    assert!(
        !verify_fingerprint_signature(&fp_b),
        "S01-F2: init fingerprint with empty layer2_voucher_id must not alias \"none\""
    );
    assert!(
        !fingerprints_conflict(&fp_a, &fp_b),
        "S01-F2: init fingerprints must never satisfy fingerprints_conflict"
    );

    let tx_from_fp =
        |fp: &human_money_core::models::conflict::TransactionFingerprint| Transaction {
            t_id: fp.t_id.clone(),
            t_type: "gossip_soft_placeholder".into(),
            prev_hash: fp.ds_tag.clone(),
            sender_ephemeral_pub: Some(fp.sender_ephemeral_pub.clone()),
            layer2_signature: Some(fp.layer2_signature.clone()),
            trap_data: Some(TrapData {
                ds_tag: fp.ds_tag.clone(),
                commitment_c: fp.commitment_c.clone(),
                trap_p: fp.trap_p.clone(),
                sigma_c: fp.sigma_c.clone(),
                sigma_z_x: fp.sigma_z_x.clone(),
                sigma_z_h: fp.sigma_z_h.clone(),
            }),
            ..Default::default()
        };

    let mut forged_proof = create_proof_of_double_spend(
        format!("ephemeral:{}", fp_a.sender_ephemeral_pub),
        fp_a.ds_tag.clone(),
        fp_a.ds_tag.clone(),
        vec![tx_from_fp(&fp_a), tx_from_fp(&fp_b)],
        "2099-01-01T00:00:00Z".into(),
        &ACTORS.bob.identity,
        false,
    )
    .unwrap();
    forged_proof.fingerprints = vec![fp_a, fp_b];

    let mut wallet = setup_in_memory_wallet(&ACTORS.bob.identity);
    let err = wallet.import_proof(forged_proof).unwrap_err();
    assert!(
        matches!(
            err,
            Error::ProofImport(ref msg) if msg.contains("init placeholder cannot prove a spend collision")
        ),
        "S01-F2: expected ProofImport for init placeholder fingerprints, got: {err:?}"
    );
}

#[test]
fn s01_f3_whitespace_obfuscated_ephemeral_offender_cannot_bypass_gate_3c() {
    let eph_b58 = bs58::encode([0x44u8; 32]).into_string();
    let fork = bs58::encode([0x33u8; 32]).into_string();
    let ds_tag = crypto::get_ds_tag(&fork, &eph_b58).unwrap();

    let tx1 = Transaction {
        t_id: bs58::encode([0x01u8; 32]).into_string(),
        prev_hash: fork.clone(),
        t_type: "transfer".into(),
        sender_ephemeral_pub: Some(eph_b58.clone()),
        layer2_signature: Some("invalid_sig".into()),
        trap_data: Some(TrapData {
            ds_tag: ds_tag.clone(),
            commitment_c: "c1".into(),
            trap_p: "p1".into(),
            sigma_c: "sc1".into(),
            sigma_z_x: "zx1".into(),
            sigma_z_h: "zh1".into(),
        }),
        ..Default::default()
    };
    let tx2 = Transaction {
        t_id: bs58::encode([0x02u8; 32]).into_string(),
        prev_hash: fork.clone(),
        t_type: "transfer".into(),
        sender_ephemeral_pub: Some(eph_b58.clone()),
        layer2_signature: Some("invalid_sig".into()),
        trap_data: Some(TrapData {
            ds_tag,
            commitment_c: "c2".into(),
            trap_p: "p2".into(),
            sigma_c: "sc2".into(),
            sigma_z_x: "zx2".into(),
            sigma_z_h: "zh2".into(),
        }),
        ..Default::default()
    };

    let proof = create_proof_of_double_spend(
        format!(" ephemeral:{eph_b58}"),
        fork,
        crypto::get_ds_tag(&bs58::encode([0x33u8; 32]).into_string(), &eph_b58).unwrap(),
        vec![tx1, tx2],
        "2099-01-01T00:00:00Z".into(),
        &ACTORS.victim.identity,
        false,
    )
    .unwrap();
    let proof_id = proof.proof_id.clone();

    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    let err = wallet.import_proof(proof).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Wallet(WalletError::InvariantViolation { ref message })
                if message.contains("must not contain whitespace")
        ),
        "S01-F3: expected InvariantViolation for whitespace-obfuscated ephemeral offender_id, got: {err:?}"
    );
    assert!(!wallet.proof_store.proofs.contains_key(&proof_id));
}

fn build_canonical_spend_tx(
    signer: &human_money_core::UserIdentity,
    eph_key: &crypto::EphemeralKey,
    _seed: &[u8; 32],
    prev_hash: &str,
    l2_voucher_id: &str,
    recipient_id: &str,
    t_time: &str,
) -> Transaction {
    let eph_pub = eph_key.verifying_key().to_bytes();
    let eph_b58 = bs58::encode(eph_pub).into_string();
    let ds_tag = crypto::get_ds_tag(prev_hash, &eph_b58).unwrap();
    let blinding_h = eph_key.blinding_scalar().unwrap();
    let e_pt = eph_key.public_point().unwrap();
    let c_pt = eph_key.commitment_point().unwrap();

    let mut tx = Transaction {
        t_id: String::new(),
        prev_hash: prev_hash.to_string(),
        t_type: "transfer".to_string(),
        t_time: t_time.to_string(),
        sender_id: Some(signer.user_id.clone()),
        recipient_id: recipient_id.to_string(),
        amount: "50.00".to_string(),
        sender_ephemeral_pub: Some(eph_b58),
        ..Default::default()
    };
    tx.t_id = crypto::get_hash(to_canonical_json(&tx).unwrap());

    let trap = generate_sst_v5_proof(
        &signer.signing_key,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        &tx.t_id,
        "",
    )
    .unwrap();
    tx.trap_data = Some(trap.clone());

    let t_id_32 = crypto::decode_bs58_fixed::<32>(&tx.t_id, "t_id").unwrap();
    let enc_ts = encrypt_transaction_timestamp(&tx).unwrap();
    let created_ms = parse_timestamp_ms(&tx.t_time).unwrap();
    let payload_hash = calculate_l2_payload_hash_raw(
        l2_voucher_id,
        &ds_tag,
        &t_id_32,
        &eph_pub,
        &trap.commitment_c,
        &trap.trap_p,
        &trap.sigma_c,
        &trap.sigma_z_x,
        &trap.sigma_z_h,
        enc_ts,
        created_ms,
        None,
        "",
    );
    tx.layer2_signature =
        Some(bs58::encode(crypto::sign_ed25519(eph_key, &payload_hash).to_bytes()).into_string());
    tx.sender_identity_signature = Some(
        bs58::encode(crypto::sign_ed25519(&signer.signing_key, &t_id_32).to_bytes()).into_string(),
    );
    tx
}

#[test]
fn s01_f4_import_proof_equal_timestamp_tie_breaker_is_order_independent() {
    let alice = &ACTORS.alice.identity;
    let mut base_voucher = create_voucher_for_manipulation(
        NewVoucherData {
            validity_duration: Some("P1Y".into()),
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "50".into(),
                ..Default::default()
            },
            ..Default::default()
        },
        &REGULAR_TEST_STANDARD.0,
        &REGULAR_TEST_STANDARD.1,
        &alice.signing_key,
    );
    let vid = extract_layer2_voucher_id(&base_voucher).unwrap();
    let fork = crypto::get_hash(to_canonical_json(&base_voucher.transactions[0]).unwrap());
    let seed = [0x51u8; 32];
    let eph_key = crypto::derive_owned_ephemeral_key(&alice.signing_key, &seed).unwrap();
    let eph_b58 = bs58::encode(eph_key.verifying_key().to_bytes()).into_string();

    let t_time = "2030-06-01T12:00:00Z";
    let tx_a = build_canonical_spend_tx(
        alice,
        &eph_key,
        &seed,
        &fork,
        &vid,
        &ACTORS.bob.user_id,
        t_time,
    );
    let tx_b = build_canonical_spend_tx(
        alice,
        &eph_key,
        &seed,
        &fork,
        &vid,
        &ACTORS.charlie.user_id,
        t_time,
    );
    let (tx_low, tx_high) = if tx_a.t_id < tx_b.t_id {
        (tx_a, tx_b)
    } else {
        (tx_b, tx_a)
    };

    base_voucher.transactions.push(tx_low.clone());
    let local_id = "inst_low".to_string();

    let mk_proof = |txs: Vec<Transaction>| {
        let fps: Vec<TransactionFingerprint> = txs
            .iter()
            .map(|tx| create_fingerprint_for_transaction(tx, &base_voucher).unwrap())
            .collect();
        let mut p = create_proof_of_double_spend(
            format!("ephemeral:{eph_b58}"),
            fork.clone(),
            fps[0].ds_tag.clone(),
            txs,
            "2099-01-01T00:00:00Z".into(),
            &ACTORS.victim.identity,
            false,
        )
        .unwrap();
        p.fingerprints = fps;
        p
    };

    let mut wallet_low_first = setup_in_memory_wallet(&ACTORS.bob.identity);
    wallet_low_first.add_voucher_instance(
        local_id.clone(),
        base_voucher.clone(),
        VoucherStatus::Active,
    );
    wallet_low_first
        .import_proof(mk_proof(vec![tx_low.clone(), tx_high.clone()]))
        .unwrap();

    let mut wallet_high_first = setup_in_memory_wallet(&ACTORS.bob.identity);
    wallet_high_first.add_voucher_instance(
        local_id.clone(),
        base_voucher.clone(),
        VoucherStatus::Active,
    );
    wallet_high_first
        .import_proof(mk_proof(vec![tx_high, tx_low]))
        .unwrap();

    assert_eq!(
        wallet_low_first.voucher_store.vouchers[&local_id].status,
        VoucherStatus::Active
    );
    assert_eq!(
        wallet_high_first.voucher_store.vouchers[&local_id].status,
        VoucherStatus::Active,
        "S01-F4: equal-timestamp tie-breaker must deterministically keep lowest t_id Active regardless of input order"
    );
}

#[test]
fn s01_f4_import_proof_does_not_quarantine_when_all_candidates_disqualified() {
    let alice = &ACTORS.alice.identity;
    let mut voucher = create_voucher_for_manipulation(
        NewVoucherData {
            validity_duration: Some("P1Y".into()),
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "50".into(),
                ..Default::default()
            },
            ..Default::default()
        },
        &REGULAR_TEST_STANDARD.0,
        &REGULAR_TEST_STANDARD.1,
        &alice.signing_key,
    );
    voucher.creation_date = "2030-01-01T00:00:00Z".into();
    voucher.transactions[0].t_time = "2030-01-01T00:00:00Z".into();

    let vid = extract_layer2_voucher_id(&voucher).unwrap();
    let fork = crypto::get_hash(to_canonical_json(&voucher.transactions[0]).unwrap());
    let seed = [0x52u8; 32];
    let eph_key = crypto::derive_owned_ephemeral_key(&alice.signing_key, &seed).unwrap();
    let eph_b58 = bs58::encode(eph_key.verifying_key().to_bytes()).into_string();

    // Both candidates precede the predecessor floor (2030-01-01), leaving winner_tx_id == None
    let tx_1 = build_canonical_spend_tx(
        alice,
        &eph_key,
        &seed,
        &fork,
        &vid,
        &ACTORS.bob.user_id,
        "2020-01-01T00:00:00Z",
    );
    let tx_2 = build_canonical_spend_tx(
        alice,
        &eph_key,
        &seed,
        &fork,
        &vid,
        &ACTORS.charlie.user_id,
        "2020-01-02T00:00:00Z",
    );

    voucher.transactions.push(tx_1.clone());
    let fp_1 = create_fingerprint_for_transaction(&tx_1, &voucher).unwrap();
    let fp_2 = create_fingerprint_for_transaction(&tx_2, &voucher).unwrap();
    let local_id = "inst_disqualified".to_string();
    let mut wallet = setup_in_memory_wallet(&ACTORS.bob.identity);
    wallet.add_voucher_instance(local_id.clone(), voucher, VoucherStatus::Active);

    let mut proof = create_proof_of_double_spend(
        format!("ephemeral:{eph_b58}"),
        fork,
        fp_1.ds_tag.clone(),
        vec![tx_1, tx_2],
        "2099-01-01T00:00:00Z".into(),
        &ACTORS.victim.identity,
        false,
    )
    .unwrap();
    proof.fingerprints = vec![fp_1, fp_2];
    wallet.import_proof(proof).unwrap();

    assert_eq!(
        wallet.voucher_store.vouchers[&local_id].status,
        VoucherStatus::Active,
        "S01-F4: when winner_tx_id is None, Active vouchers must not be quarantined"
    );
}

#[test]
fn s01_f9_get_proof_id_for_voucher_does_not_false_match_anonymous_stealth_vouchers() {
    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);

    let unrelated_voucher = Voucher {
        voucher_id: "unrelated_stealth_voucher".into(),
        transactions: vec![Transaction {
            t_id: "unrelated_tx_id".into(),
            prev_hash: "unrelated_prev".into(),
            recipient_id: ANONYMOUS_ID.to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    wallet.voucher_store.vouchers.insert(
        "stealth_lid".into(),
        VoucherInstance {
            voucher: unrelated_voucher,
            status: VoucherStatus::Quarantined {
                reason: "unrelated".into(),
            },
            local_instance_id: "stealth_lid".into(),
        },
    );

    let proof_fork = bs58::encode([0x77u8; 32]).into_string();
    let proof = create_proof_of_double_spend(
        "anonymous".into(),
        proof_fork.clone(),
        proof_fork.clone(),
        vec![
            Transaction {
                t_id: "proof_tx_1".into(),
                prev_hash: proof_fork.clone(),
                recipient_id: ANONYMOUS_ID.to_string(),
                ..Default::default()
            },
            Transaction {
                t_id: "proof_tx_2".into(),
                prev_hash: proof_fork,
                recipient_id: ANONYMOUS_ID.to_string(),
                ..Default::default()
            },
        ],
        "2099-01-01T00:00:00Z".into(),
        &ACTORS.victim.identity,
        false,
    )
    .unwrap();
    wallet.proof_store.proofs.insert(
        proof.proof_id.clone(),
        ProofStoreEntry {
            proof,
            local_override: false,
            local_note: None,
            conflict_role: ConflictRole::Witness,
        },
    );

    assert_eq!(
        wallet.get_proof_id_for_voucher("stealth_lid"),
        None,
        "S01-F9: unrelated Stealth voucher must not false-match on recipient_id == \"anonymous\""
    );
}

fn sign_fp_with_eph_key(
    fp: &mut TransactionFingerprint,
    eph_key: &crypto::EphemeralKey,
    randomized_nonce: Option<Scalar>,
) {
    let t_id_32 = crypto::decode_bs58_fixed::<32>(&fp.t_id, "t_id").unwrap();
    let eph_pub = eph_key.verifying_key().to_bytes();
    fp.sender_ephemeral_pub = bs58::encode(eph_pub).into_string();
    let digest = calculate_l2_payload_hash_raw(
        &fp.layer2_voucher_id,
        &fp.ds_tag,
        &t_id_32,
        &eph_pub,
        &fp.commitment_c,
        &fp.trap_p,
        &fp.sigma_c,
        &fp.sigma_z_x,
        &fp.sigma_z_h,
        fp.encrypted_timestamp,
        fp.created_at_ms,
        None,
        &fp.privacy_guard_hash,
    );
    let sig_bytes = if let Some(r) = randomized_nonce {
        use sha2::{Digest, Sha512};
        let a = crypto::get_secret_scalar(&ACTORS.alice.signing_key)
            + *eph_key.blinding_scalar().unwrap();
        let big_r = (r * ED25519_BASEPOINT_POINT).compress();
        let mut h = Sha512::new();
        h.update(big_r.as_bytes());
        h.update(eph_pub);
        h.update(digest);
        let k = Scalar::from_hash(h);
        let s = r + k * a;
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(big_r.as_bytes());
        sig[32..].copy_from_slice(s.as_bytes());
        sig
    } else {
        eph_key.sign(&digest).to_bytes()
    };
    fp.layer2_signature = bs58::encode(sig_bytes).into_string();
}

#[test]
fn s01_f5_quarantine_pairs_propagate_junk_shard_and_fresh_nonce_conflicts() {
    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    let dummy_voucher = create_voucher_for_manipulation(
        NewVoucherData {
            validity_duration: Some("P1Y".into()),
            creator_profile: PublicProfile {
                id: Some(ACTORS.bob.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "10".into(),
                ..Default::default()
            },
            ..Default::default()
        },
        &REGULAR_TEST_STANDARD.0,
        &REGULAR_TEST_STANDARD.1,
        &ACTORS.bob.signing_key,
    );

    // Build two valid SST V5 proofs sharing E_1 == E_2 via distinct commitment C_1 != C_2
    // (non-extractable via extract_sst_v5_identity -> quarantine relay must still propagate!).
    let ds_tag = bs58::encode([0x61u8; 32]).into_string();
    let t1 = bs58::encode([0x62u8; 32]).into_string();
    let t2 = bs58::encode([0x63u8; 32]).into_string();

    let eph_1 =
        crypto::derive_owned_ephemeral_key(&ACTORS.hacker.signing_key, &[0x64u8; 32]).unwrap();
    let e_1 = eph_1.public_point().unwrap();
    let c_1 = eph_1.commitment_point().unwrap();
    let h_1 = eph_1.blinding_scalar().unwrap();
    let trap_1 = generate_sst_v5_proof(
        &ACTORS.hacker.signing_key,
        &h_1,
        &e_1,
        &c_1,
        &ds_tag,
        &t1,
        "",
    )
    .unwrap();

    // Construct a second keypair sharing E_1 = (x_2 + h_2) * G with distinct commitment C_2 != C_1.
    let eph_2_sk = ed25519_dalek::SigningKey::from_bytes(&[0x65u8; 32]);
    let x_2 = crypto::get_secret_scalar(&eph_2_sk);
    let e_scalar = crypto::get_secret_scalar(&ACTORS.hacker.signing_key) + *h_1;
    let h_2 = e_scalar - x_2;
    let c_2 = ED25519_BASEPOINT_POINT * x_2
        + human_money_core::services::trap_manager::pedersen_generator_b() * h_2;
    let trap_2 = generate_sst_v5_proof(&eph_2_sk, &h_2, &e_1, &c_2, &ds_tag, &t2, "").unwrap();

    let mut fp_honest = TransactionFingerprint {
        ds_tag: ds_tag.clone(),
        t_id: t1,
        commitment_c: trap_1.commitment_c,
        trap_p: trap_1.trap_p,
        sigma_c: trap_1.sigma_c,
        sigma_z_x: trap_1.sigma_z_x,
        sigma_z_h: trap_1.sigma_z_h,
        layer2_voucher_id: "none".into(),
        deletable_at: "2099-01-01T00:00:00Z".into(),
        ..Default::default()
    };
    sign_fp_with_eph_key(&mut fp_honest, &eph_1, None);

    let mut fp_distinct_commit = TransactionFingerprint {
        ds_tag: ds_tag.clone(),
        t_id: t2,
        commitment_c: trap_2.commitment_c,
        trap_p: trap_2.trap_p,
        sigma_c: trap_2.sigma_c,
        sigma_z_x: trap_2.sigma_z_x,
        sigma_z_h: trap_2.sigma_z_h,
        layer2_voucher_id: "none".into(),
        deletable_at: "2099-01-01T00:00:00Z".into(),
        ..Default::default()
    };
    sign_fp_with_eph_key(&mut fp_distinct_commit, &eph_1, None);

    wallet
        .process_received_fingerprints(
            &TransactionBundleHeader::default(),
            &[dummy_voucher],
            &[],
            &[[fp_honest, fp_distinct_commit]],
        )
        .unwrap();

    assert_eq!(
        wallet
            .known_fingerprints
            .foreign_fingerprints
            .get(&ds_tag)
            .map(|v| v.len())
            .unwrap_or(0),
        2,
        "S01-F5: junk-shard conflict pair must still be stored in foreign_fingerprints"
    );
    assert_eq!(
        wallet.active_gossip.quarantine_relay_pool.len(),
        1,
        "S01-F5: non-extractable conflict pair must still propagate via quarantine_relay_pool"
    );
}

#[test]
fn s01_f5_quarantine_pairs_reject_foreign_ephemeral_key_poisoning_local_ds_tag() {
    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    let dummy_voucher = create_voucher_for_manipulation(
        NewVoucherData {
            validity_duration: Some("P1Y".into()),
            creator_profile: PublicProfile {
                id: Some(ACTORS.bob.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "10".into(),
                ..Default::default()
            },
            ..Default::default()
        },
        &REGULAR_TEST_STANDARD.0,
        &REGULAR_TEST_STANDARD.1,
        &ACTORS.bob.signing_key,
    );

    let ds_tag = bs58::encode([0x71u8; 32]).into_string();
    wallet.known_fingerprints.local_history.insert(
        ds_tag.clone(),
        vec![TransactionFingerprint {
            ds_tag: ds_tag.clone(),
            t_id: bs58::encode([0x72u8; 32]).into_string(),
            sender_ephemeral_pub: bs58::encode([0x73u8; 32]).into_string(),
            ..Default::default()
        }],
    );

    // Attacker sends a cleanly extractable pair under an UNRELATED ephemeral key for the same ds_tag
    let attacker = &ACTORS.hacker.identity;
    let seed = [0x74u8; 32];
    let attacker_eph = crypto::derive_owned_ephemeral_key(&attacker.signing_key, &seed).unwrap();
    let blinding_h = attacker_eph.blinding_scalar().unwrap();
    let e_pt = attacker_eph.public_point().unwrap();
    let c_pt = attacker_eph.commitment_point().unwrap();
    let id1 = bs58::encode([0x75u8; 32]).into_string();
    let id2 = bs58::encode([0x76u8; 32]).into_string();
    let trap1 = generate_sst_v5_proof(
        &attacker.signing_key,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        &id1,
        "",
    )
    .unwrap();
    let trap2 = generate_sst_v5_proof(
        &attacker.signing_key,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        &id2,
        "",
    )
    .unwrap();
    let mut txs = vec![
        Transaction {
            t_id: id1,
            prev_hash: ds_tag.clone(),
            trap_data: Some(trap1),
            ..Default::default()
        },
        Transaction {
            t_id: id2,
            prev_hash: ds_tag.clone(),
            trap_data: Some(trap2),
            ..Default::default()
        },
    ];
    let fps = sign_proof_fingerprints(&mut txs, &attacker_eph);

    wallet
        .process_received_fingerprints(
            &TransactionBundleHeader::default(),
            &[dummy_voucher],
            &[],
            &[[fps[0].clone(), fps[1].clone()]],
        )
        .unwrap();

    assert!(
        wallet
            .known_fingerprints
            .foreign_fingerprints
            .get(&ds_tag)
            .is_none(),
        "S01-F5: foreign ephemeral key must not poison local ds_tag bucket via quarantine_pairs"
    );
    assert!(
        wallet.active_gossip.quarantine_relay_pool.is_empty(),
        "S01-F5: poisoned quarantine pair must not enter quarantine_relay_pool"
    );
}

#[test]
fn s01_f5_same_id_trap_equivocation_preserved_across_rebuild_and_dedup() {
    let dummy_voucher = create_voucher_for_manipulation(
        NewVoucherData {
            validity_duration: Some("P1Y".into()),
            creator_profile: PublicProfile {
                id: Some(ACTORS.bob.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "10".into(),
                ..Default::default()
            },
            ..Default::default()
        },
        &REGULAR_TEST_STANDARD.0,
        &REGULAR_TEST_STANDARD.1,
        &ACTORS.bob.signing_key,
    );

    let eph_key =
        crypto::derive_owned_ephemeral_key(&ACTORS.alice.signing_key, &[0x80u8; 32]).unwrap();
    let blinding_h = eph_key.blinding_scalar().unwrap();
    let e_pt = eph_key.public_point().unwrap();
    let c_pt = eph_key.commitment_point().unwrap();
    let ds_tag = bs58::encode([0x81u8; 32]).into_string();
    let t_id_1 = bs58::encode([0x82u8; 32]).into_string();
    let t_id_2 = bs58::encode([0x83u8; 32]).into_string();

    let trap_1 = generate_sst_v5_proof(
        &ACTORS.alice.signing_key,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        &t_id_1,
        "same_guard",
    )
    .unwrap();
    let trap_2 = generate_sst_v5_proof(
        &ACTORS.alice.signing_key,
        &blinding_h,
        &e_pt,
        &c_pt,
        &ds_tag,
        &t_id_2,
        "same_guard",
    )
    .unwrap();

    let mut fp_1 = TransactionFingerprint {
        ds_tag: ds_tag.clone(),
        t_id: t_id_1,
        commitment_c: trap_1.commitment_c,
        trap_p: trap_1.trap_p,
        sigma_c: trap_1.sigma_c,
        sigma_z_x: trap_1.sigma_z_x,
        sigma_z_h: trap_1.sigma_z_h,
        layer2_voucher_id: "none".into(),
        privacy_guard_hash: "same_guard".into(),
        ..Default::default()
    };
    sign_fp_with_eph_key(&mut fp_1, &eph_key, None);

    let mut fp_2 = TransactionFingerprint {
        ds_tag: ds_tag.clone(),
        t_id: t_id_2,
        commitment_c: trap_2.commitment_c,
        trap_p: trap_2.trap_p,
        sigma_c: trap_2.sigma_c,
        sigma_z_x: trap_2.sigma_z_x,
        sigma_z_h: trap_2.sigma_z_h,
        layer2_voucher_id: "none".into(),
        privacy_guard_hash: "same_guard".into(),
        ..Default::default()
    };
    sign_fp_with_eph_key(&mut fp_2, &eph_key, None);

    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    wallet
        .known_fingerprints
        .local_history
        .insert(ds_tag.clone(), vec![fp_1.clone(), fp_2.clone()]);
    wallet.scan_and_rebuild_fingerprints().unwrap();
    assert_eq!(
        wallet
            .known_fingerprints
            .local_history
            .get(&ds_tag)
            .map(|v| v.len())
            .unwrap_or(0),
        2,
        "S01-F5: scan_and_rebuild_fingerprints must preserve distinct conflicting t_id entries"
    );

    let mut gossip_wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    gossip_wallet
        .process_received_fingerprints(
            &TransactionBundleHeader::default(),
            &[dummy_voucher],
            &[],
            &[[fp_1.clone(), fp_2]],
        )
        .unwrap();
    assert_eq!(
        gossip_wallet
            .known_fingerprints
            .foreign_fingerprints
            .get(&ds_tag)
            .map(|v| v.len())
            .unwrap_or(0),
        2,
        "S01-F5: Phase 3 foreign_fingerprints must retain colliding double-spend pair"
    );

    let mut fp_1_rerand = fp_1.clone();
    sign_fp_with_eph_key(&mut fp_1_rerand, &eph_key, Some(Scalar::from(777u64)));
    assert_ne!(fp_1.layer2_signature, fp_1_rerand.layer2_signature);
    let blob = serde_json::to_vec(&HashMap::from([(ds_tag, vec![fp_1, fp_1_rerand])])).unwrap();
    let mut known = human_money_core::models::conflict::KnownFingerprints::default();
    let admitted = import_foreign_fingerprints(&mut known, &blob).unwrap();
    assert_eq!(
        admitted, 1,
        "S01-F5: re-randomized signature replay of identical spend content must deduplicate to 1"
    );
}

#[test]
fn s01_f6_expired_foreign_fingerprint_must_not_wipe_non_expired_own_or_local_history() {
    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    let shared_tag = "shared_tag_f6".to_string();

    let non_expired_own = TransactionFingerprint {
        ds_tag: shared_tag.clone(),
        t_id: "own_non_expired".into(),
        deletable_at: "2035-01-01T00:00:00Z".into(),
        ..Default::default()
    };
    let non_expired_local = TransactionFingerprint {
        ds_tag: shared_tag.clone(),
        t_id: "local_non_expired".into(),
        deletable_at: "2035-01-01T00:00:00Z".into(),
        ..Default::default()
    };
    let expired_foreign = TransactionFingerprint {
        ds_tag: shared_tag.clone(),
        t_id: "foreign_expired".into(),
        deletable_at: "2020-01-01T00:00:00Z".into(),
        ..Default::default()
    };

    wallet
        .own_fingerprints
        .history
        .insert(shared_tag.clone(), vec![non_expired_own]);
    wallet
        .known_fingerprints
        .local_history
        .insert(shared_tag.clone(), vec![non_expired_local]);
    wallet
        .known_fingerprints
        .foreign_fingerprints
        .insert(shared_tag.clone(), vec![expired_foreign]);

    let report = wallet.run_storage_cleanup(None, 2).unwrap();

    assert_eq!(report.expired_fingerprints_removed, 1);
    assert!(
        wallet
            .known_fingerprints
            .foreign_fingerprints
            .get(&shared_tag)
            .is_none(),
        "Expired foreign entry must be removed"
    );
    assert_eq!(
        wallet
            .own_fingerprints
            .history
            .get(&shared_tag)
            .map(|v| v.len())
            .unwrap_or(0),
        1,
        "S01-F6: expired foreign fingerprint must not wipe non-expired own_fingerprints.history"
    );
    assert_eq!(
        wallet
            .known_fingerprints
            .local_history
            .get(&shared_tag)
            .map(|v| v.len())
            .unwrap_or(0),
        1,
        "S01-F6: expired foreign fingerprint must not wipe non-expired known_fingerprints.local_history"
    );
}

#[test]
fn s01_f7_rebuild_derived_stores_populates_own_history_local_history_and_purges_forged_foreign() {
    let alice = &ACTORS.alice.identity;
    let mut wallet = setup_in_memory_wallet(alice);
    add_voucher_to_wallet(&mut wallet, alice, "100", &REGULAR_TEST_STANDARD.0, true).unwrap();

    wallet.known_fingerprints.foreign_fingerprints.insert(
        "forged_foreign_tag".into(),
        vec![TransactionFingerprint {
            ds_tag: "forged_foreign_tag".into(),
            t_id: "forged_tid".into(),
            layer2_signature: "not_a_valid_sig".into(),
            deletable_at: "2099-01-01T00:00:00Z".into(),
            ..Default::default()
        }],
    );

    let valid_foreign = human_money_core::test_utils::make_signed_fingerprint(
        "valid_foreign_tag",
        "valid_tid",
        1000,
    );
    wallet
        .known_fingerprints
        .foreign_fingerprints
        .insert("valid_foreign_tag".into(), vec![valid_foreign]);

    wallet.rebuild_derived_stores().unwrap();

    assert!(
        !wallet.own_fingerprints.history.is_empty(),
        "S01-F7: rebuild_derived_stores must populate own_fingerprints.history for Active vouchers"
    );
    assert!(
        !wallet.known_fingerprints.local_history.is_empty(),
        "S01-F7: rebuild_derived_stores must include own transactions in known_fingerprints.local_history"
    );
    assert!(
        !wallet
            .known_fingerprints
            .foreign_fingerprints
            .contains_key("forged_foreign_tag"),
        "S01-F7: rebuild_derived_stores must purge forged/unsigned foreign fingerprints"
    );
    assert_eq!(
        wallet
            .known_fingerprints
            .foreign_fingerprints
            .get("valid_foreign_tag")
            .map(|v| v.len())
            .unwrap_or(0),
        1,
        "S01-F7: rebuild_derived_stores must preserve validly signed non-init foreign fingerprints"
    );
}

#[test]
fn s01_f7_scan_and_rebuild_fingerprints_preserves_archived_own_history_and_deduplicates() {
    let alice = &ACTORS.alice.identity;
    let mut wallet = setup_in_memory_wallet(alice);
    let lid =
        add_voucher_to_wallet(&mut wallet, alice, "100", &REGULAR_TEST_STANDARD.0, true).unwrap();
    let v = wallet.voucher_store.vouchers[&lid].voucher.clone();
    let active_fp = create_fingerprint_for_transaction(&v.transactions[0], &v).unwrap();
    let active_tag = active_fp.ds_tag.clone();

    // Seed archived own spend not present in voucher_store, plus an already-recorded copy of active_fp
    let archived_tag = "archived_own_tag".to_string();
    wallet.own_fingerprints.history.insert(
        archived_tag.clone(),
        vec![TransactionFingerprint {
            ds_tag: archived_tag.clone(),
            t_id: "archived_tid".into(),
            deletable_at: "2099-01-01T00:00:00Z".into(),
            ..Default::default()
        }],
    );
    wallet
        .own_fingerprints
        .history
        .insert(active_tag.clone(), vec![active_fp]);

    wallet.scan_and_rebuild_fingerprints().unwrap();

    assert_eq!(
        wallet
            .own_fingerprints
            .history
            .get(&archived_tag)
            .map(|v| v.len())
            .unwrap_or(0),
        1,
        "S01-F7: scan_and_rebuild_fingerprints must preserve archived own_fingerprints.history entries"
    );
    assert_eq!(
        wallet
            .own_fingerprints
            .history
            .get(&active_tag)
            .map(|v| v.len())
            .unwrap_or(0),
        1,
        "S01-F7: scan_and_rebuild_fingerprints must deduplicate own_fingerprints.history entries"
    );
}

#[test]
fn s01_q2_conflict_app_service_enforces_access_mode_tiers() {
    let dir = tempdir().unwrap();
    let master_pw = "Master-Conflict-Pass-42!";
    let receive_pin = "pin-receive-only-01";
    let daily_pin = "pin-daily-pay-01";

    let mut app = AppService::new(dir.path()).unwrap();
    let mnemonic = AppService::generate_mnemonic(12, MnemonicLanguage::English).unwrap();
    app.create_profile(
        "Alice Q2",
        &mnemonic,
        None,
        Some("al"),
        master_pw,
        MnemonicLanguage::English,
        "dev-q2".into(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .unwrap();
    let folder = app.list_profiles().unwrap()[0].folder_name.clone();
    let app_identity = app.with_wallet_and_identity(|_, id| id.clone()).unwrap();

    let proof = build_verified_sst_proof(77, &ACTORS.charlie.identity, &app_identity);
    let proof_id = proof.proof_id.clone();

    app.enable_secondary_auth(master_pw, receive_pin, SecondaryScope::ReceiveOnly)
        .unwrap();
    app.logout();

    let granted = app
        .login_with_secondary(&folder, receive_pin, false, "dev-q2".into())
        .unwrap();
    assert_eq!(granted, AccessMode::ReceiveOnly);
    app.unlock_secondary_session(receive_pin, 300).unwrap();

    // ReceiveOnly session MUST allow passive proof import and storage cleanup.
    app.import_proof(proof.clone(), None)
        .expect("S01-Q2: ReceiveOnly session must allow import_proof");
    app.run_storage_cleanup(None)
        .expect("S01-Q2: ReceiveOnly session must allow run_storage_cleanup");

    // ReceiveOnly session MUST reject Full-only endorsement creation and local override.
    let err_endorse_ro = app.create_resolution_endorsement(&proof_id, None, None);
    assert!(
        matches!(
            err_endorse_ro,
            Err(Error::App(AppError::InsufficientAccessMode { ref required, .. }))
                if required == AccessMode::Full.as_str()
        ),
        "S01-Q2: ReceiveOnly session must reject create_resolution_endorsement, got {err_endorse_ro:?}"
    );
    let err_override_ro = app.set_conflict_local_override(&proof_id, true, None, None);
    assert!(
        matches!(
            err_override_ro,
            Err(Error::App(AppError::InsufficientAccessMode { ref required, .. }))
                if required == AccessMode::Full.as_str()
        ),
        "S01-Q2: ReceiveOnly session must reject set_conflict_local_override, got {err_override_ro:?}"
    );

    // Master password override must still allow Full operations.
    let endorsement = app
        .create_resolution_endorsement(&proof_id, Some("settled".into()), Some(master_pw))
        .expect("S01-Q2: Master password override must authorize create_resolution_endorsement");
    app.set_conflict_local_override(&proof_id, false, None, Some(master_pw))
        .expect("S01-Q2: Master password override must authorize set_conflict_local_override");

    // Reconfigure secondary auth to DailyPay and verify Full-only methods stay blocked
    // while ReceiveOnly-tier endorsement/proof import stays permitted.
    app.logout();
    app.login(&folder, master_pw, false, "dev-q2".into())
        .unwrap();
    app.wipe_secondary_auth_slot(&folder).unwrap();
    app.enable_secondary_auth(master_pw, daily_pin, SecondaryScope::DailyPay)
        .unwrap();
    app.logout();

    let granted_daily = app
        .login_with_secondary(&folder, daily_pin, false, "dev-q2".into())
        .unwrap();
    assert_eq!(granted_daily, AccessMode::DailyPay);
    app.unlock_secondary_session(daily_pin, 300).unwrap();

    app.import_resolution_endorsement(endorsement, None)
        .expect("S01-Q2: DailyPay session satisfies ReceiveOnly for import_resolution_endorsement");

    let err_endorse_dp = app.create_resolution_endorsement(&proof_id, None, None);
    assert!(
        matches!(
            err_endorse_dp,
            Err(Error::App(AppError::InsufficientAccessMode { ref required, .. }))
                if required == AccessMode::Full.as_str()
        ),
        "S01-Q2: DailyPay session must reject create_resolution_endorsement, got {err_endorse_dp:?}"
    );
    let err_override_dp = app.set_conflict_local_override(&proof_id, true, None, None);
    assert!(
        matches!(
            err_override_dp,
            Err(Error::App(AppError::InsufficientAccessMode { ref required, .. }))
                if required == AccessMode::Full.as_str()
        ),
        "S01-Q2: DailyPay session must reject set_conflict_local_override, got {err_override_dp:?}"
    );
}

// =============================================================================
// S01-Q1 Fail-First Regression Tests: Subjective WoT Endorsements (6 Invariants)
// =============================================================================

fn make_synthetic_identity(label: &str, prefix: Option<&str>) -> human_money_core::UserIdentity {
    let (public_key, signing_key) = crypto::generate_ed25519_keypair_for_tests(Some(label));
    let user_id = crypto::create_user_id(&public_key, prefix).unwrap();
    human_money_core::UserIdentity {
        signing_key,
        public_key,
        user_id,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    }
}

fn sign_endorsement_with_custom_timestamp(
    proof_id: &str,
    endorser: &human_money_core::UserIdentity,
    resolution_timestamp: &str,
    notes: Option<String>,
) -> human_money_core::models::conflict::ResolutionEndorsement {
    let payload = serde_json::json!({
        "proof_id": proof_id,
        "endorser_id": endorser.user_id,
        "resolution_timestamp": resolution_timestamp,
        "notes": notes,
    });
    let endorsement_id = crypto::get_hash(to_canonical_json(&payload).unwrap());
    let sig = crypto::sign_ed25519(&endorser.signing_key, endorsement_id.as_bytes());
    human_money_core::models::conflict::ResolutionEndorsement {
        endorsement_id,
        proof_id: proof_id.to_string(),
        endorser_id: endorser.user_id.clone(),
        resolution_timestamp: resolution_timestamp.to_string(),
        notes,
        endorser_signature: bs58::encode(sig.to_bytes()).into_string(),
    }
}

#[test]
fn s01_q1_invariant_1_and_3_local_override_is_sole_truth_for_resolved() {
    let offender = &ACTORS.hacker.identity;
    let victim = &ACTORS.victim.identity;
    let witness = &ACTORS.charlie.identity;

    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    let mut proof = build_verified_sst_proof(101, offender, victim);
    let proof_id = proof.proof_id.clone();

    let victim_endorsement =
        create_and_sign_resolution_endorsement(&proof_id, victim, Some("Victim settled".into()))
            .unwrap();
    proof.resolutions = Some(vec![victim_endorsement]);

    let import_outcome = wallet
        .import_proof_with_priority(proof, |_| true)
        .expect("Proof with valid endorsement must import");
    assert!(!import_outcome.already_known);
    assert_eq!(import_outcome.added_endorsements, 1);

    // Invariant 1: Foreign endorsement NEVER automatically switches KnownOffender -> Resolved.
    assert_eq!(
        wallet.check_reputation(&offender.user_id),
        TrustStatus::KnownOffender(proof_id.clone()),
        "Invariant 1: embedded endorsement must NOT flip KnownOffender to Resolved"
    );

    // Attaching a second endorsement via add_resolution_endorsement also keeps KnownOffender.
    let witness_endorsement = create_and_sign_resolution_endorsement(
        &proof_id,
        witness,
        Some("Witness saw payback".into()),
    )
    .unwrap();
    wallet
        .add_resolution_endorsement(witness_endorsement)
        .expect("Third-party witness endorsement must be stored");
    assert_eq!(
        wallet.check_reputation(&offender.user_id),
        TrustStatus::KnownOffender(proof_id.clone()),
        "Invariant 1: add_resolution_endorsement must NOT flip KnownOffender to Resolved"
    );

    // Invariant 3: Summary reflects local_override=false and endorsement_count=2 (no is_resolved).
    let summaries = wallet.list_conflicts();
    assert_eq!(summaries.len(), 1);
    assert!(!summaries[0].local_override);
    assert_eq!(summaries[0].endorsement_count, 2);

    // Only explicit set_conflict_local_override(_, true, _) turns status into Resolved.
    wallet
        .set_conflict_local_override(&proof_id, true, Some("Verified via trusted Bob".into()))
        .unwrap();
    assert_eq!(
        wallet.check_reputation(&offender.user_id),
        TrustStatus::Resolved {
            proof_id: proof_id.clone(),
            note: Some("Verified via trusted Bob".into()),
        }
    );
    let summaries_after = wallet.list_conflicts();
    assert!(summaries_after[0].local_override);
    assert_eq!(summaries_after[0].endorsement_count, 2);

    // Revoking local_override returns status to KnownOffender.
    wallet
        .set_conflict_local_override(&proof_id, false, None)
        .unwrap();
    assert_eq!(
        wallet.check_reputation(&offender.user_id),
        TrustStatus::KnownOffender(proof_id)
    );
}

#[test]
fn s01_q1_invariant_2_eviction_priority_independent_of_foreign_endorsements() {
    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    let victim = &ACTORS.victim.identity;
    let mut endorsed_id = String::new();
    let mut overridden_id = String::new();

    // Fill proof_store up to MAX_PROOFS (1000) with did:key witness proofs.
    for idx in 0..1000usize {
        let offender_id = make_synthetic_identity(&format!("evict-off-{idx}"), None)
            .user_id
            .clone();
        let fork = crypto::get_hash(format!("evict-fork-{idx}"));
        let mut proof = create_proof_of_double_spend(
            offender_id,
            fork.clone(),
            fork,
            vec![Transaction::default(), Transaction::default()],
            "2099-01-01T00:00:00Z".into(),
            victim,
            false,
        )
        .unwrap();
        proof.report_timestamp = format!("2026-01-01T{:02}:{:02}:00Z", idx / 60, idx % 60);

        if idx == 0 {
            // Oldest unresolved proof carries a foreign endorsement -> MUST stay Tier 2!
            let e = create_and_sign_resolution_endorsement(
                &proof.proof_id,
                &ACTORS.bob.identity,
                Some("foreign note".into()),
            )
            .unwrap();
            proof.resolutions = Some(vec![e]);
            endorsed_id = proof.proof_id.clone();
        } else if idx == 1 {
            overridden_id = proof.proof_id.clone();
        }

        wallet.proof_store.proofs.insert(
            proof.proof_id.clone(),
            ProofStoreEntry {
                proof,
                local_override: idx == 1,
                local_note: None,
                conflict_role: ConflictRole::Witness,
            },
        );
    }
    assert_eq!(wallet.proof_store.proofs.len(), 1000);

    // Import one new proof to trigger eviction.
    let new_proof = build_verified_sst_proof(202, &ACTORS.hacker.identity, victim);
    wallet
        .import_proof(new_proof.clone())
        .expect("Import at capacity must evict lowest-tier entry");

    assert_eq!(wallet.proof_store.proofs.len(), 1000);
    assert!(
        wallet.proof_store.proofs.contains_key(&endorsed_id),
        "Invariant 2: foreign-endorsed unresolved proof must keep Tier 2 priority and NOT be evicted first"
    );
    assert!(
        !wallet.proof_store.proofs.contains_key(&overridden_id),
        "Invariant 2: locally overridden proof (Tier 1) must be evicted before unresolved foreign-endorsed proof"
    );
    assert!(wallet.proof_store.proofs.contains_key(&new_proof.proof_id));
}

fn with_user_prefix(
    base: &human_money_core::UserIdentity,
    prefix: &str,
) -> human_money_core::UserIdentity {
    human_money_core::UserIdentity {
        signing_key: base.signing_key.clone(),
        public_key: base.public_key,
        user_id: crypto::create_user_id(&base.public_key, Some(prefix)).unwrap(),
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    }
}

#[test]
fn s01_q1_invariant_4_open_auth_stealth_gossip_non_self_and_field_bounds() {
    let offender = &ACTORS.hacker.identity;
    let victim_b3 = &ACTORS.victim.identity;
    let third_party = &ACTORS.charlie.identity;
    let offender_alias = make_synthetic_identity("s01-offender-alias", Some("alias"));

    // (a) Stealth proof (ANONYMOUS_ID recipients) + third-party witness X + victim B3
    {
        let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
        let mut stealth_proof = build_verified_sst_proof(104, offender, victim_b3);
        stealth_proof.conflicting_transactions[0].recipient_id = ANONYMOUS_ID.to_string();
        stealth_proof.conflicting_transactions[1].recipient_id = ANONYMOUS_ID.to_string();
        wallet.import_proof(stealth_proof.clone()).unwrap();

        let e_b3 = create_and_sign_resolution_endorsement(
            &stealth_proof.proof_id,
            victim_b3,
            Some("B3 settled".into()),
        )
        .unwrap();
        let e_x = create_and_sign_resolution_endorsement(
            &stealth_proof.proof_id,
            third_party,
            Some("Witness X confirms".into()),
        )
        .unwrap();
        wallet.add_resolution_endorsement(e_b3).unwrap();
        wallet.add_resolution_endorsement(e_x).unwrap();
        assert_eq!(
            wallet
                .get_proof_of_double_spend(&stealth_proof.proof_id)
                .unwrap()
                .resolutions
                .unwrap()
                .len(),
            2
        );
    }

    // (b) Offender self-endorsement rejected for offender_id (including prefix alias) AND suspected_identity
    {
        let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
        let proof = build_verified_sst_proof(105, offender, victim_b3);
        wallet.import_proof(proof.clone()).unwrap();

        // Prefix alias of the exact same offender signing key
        let offender_prefixed = with_user_prefix(offender, "alias");
        let self_endorse = create_and_sign_resolution_endorsement(
            &proof.proof_id,
            &offender_prefixed,
            Some("self alias".into()),
        )
        .unwrap();
        let err = wallet.add_resolution_endorsement(self_endorse).unwrap_err();
        assert!(
            matches!(
                err,
                human_money_core::VoucherCoreError::Validation(
                    human_money_core::ValidationError::SecurityViolation(_)
                )
            ),
            "Invariant 4: offender self-forgiveness (even via prefix alias) must be rejected, got {err:?}"
        );

        // Ephemeral proof self-endorsement check uses `offender_id`; a non-offender witness endorsement succeeds cleanly
        let suspect_fork = crypto::get_hash("suspect-fork");
        let suspect_proof = create_proof_of_double_spend(
            format!("ephemeral:{}", bs58::encode([7u8; 32]).into_string()),
            suspect_fork.clone(),
            suspect_fork,
            vec![Transaction::default(), Transaction::default()],
            "2099-01-01T00:00:00Z".into(),
            victim_b3,
            false,
        )
        .unwrap();
        wallet.proof_store.proofs.insert(
            suspect_proof.proof_id.clone(),
            ProofStoreEntry {
                proof: suspect_proof.clone(),
                local_override: false,
                local_note: None,
                conflict_role: ConflictRole::Witness,
            },
        );
        let witness_endorse = create_and_sign_resolution_endorsement(
            &suspect_proof.proof_id,
            &offender_alias,
            Some("third-party check".into()),
        )
        .unwrap();
        let res_ephemeral = wallet.add_resolution_endorsement(witness_endorse);
        assert!(
            res_ephemeral.is_ok(),
            "non-offender endorsement on ephemeral proof must succeed cleanly, got: {res_ephemeral:?}"
        );
    }

    // (c) Notes > 512 UTF-8 bytes & invalid RFC3339 timestamp rejected
    {
        let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
        let proof = build_verified_sst_proof(106, offender, victim_b3);
        wallet.import_proof(proof.clone()).unwrap();

        let over_notes = "ä".repeat(257); // 514 UTF-8 bytes
        let err_create_notes = create_and_sign_resolution_endorsement(
            &proof.proof_id,
            third_party,
            Some(over_notes.clone()),
        )
        .unwrap_err();
        assert!(
            matches!(
                err_create_notes,
                Error::Wallet(WalletError::EndorsementError { ref reason })
                    if reason.contains("exceed maximum length")
            ),
            "Invariant 4: expected EndorsementError for >512B notes on create, got: {err_create_notes:?}"
        );
        let crafted_over_notes = sign_endorsement_with_custom_timestamp(
            &proof.proof_id,
            third_party,
            "2026-06-02T12:00:00Z",
            Some(over_notes),
        );
        let err_add_notes = wallet
            .add_resolution_endorsement(crafted_over_notes)
            .unwrap_err();
        assert!(
            matches!(
                err_add_notes,
                Error::Wallet(WalletError::EndorsementError { ref reason })
                    if reason.contains("exceed maximum length")
            ),
            "Invariant 4: expected EndorsementError for >512B notes on add, got: {err_add_notes:?}"
        );

        let bad_ts = sign_endorsement_with_custom_timestamp(
            &proof.proof_id,
            third_party,
            "not-a-timestamp",
            Some("ok".into()),
        );
        let err_bad_ts = wallet.add_resolution_endorsement(bad_ts).unwrap_err();
        assert!(
            matches!(
                err_bad_ts,
                Error::Wallet(WalletError::EndorsementError { ref reason })
                    if reason.contains("RFC3339")
            ),
            "Invariant 4: expected EndorsementError for non-RFC3339 timestamp, got: {err_bad_ts:?}"
        );
    }
}

#[test]
fn s01_q1_invariant_5_single_per_pk_immutable_cap_and_wot_priority_eviction() {
    use human_money_core::services::conflict_manager::MAX_RESOLUTION_ENDORSEMENTS;

    assert_eq!(MAX_RESOLUTION_ENDORSEMENTS, 32);
    let offender = &ACTORS.hacker.identity;
    let victim = &ACTORS.victim.identity;
    let alice = &ACTORS.alice.identity;
    let mut wallet = setup_in_memory_wallet(alice);
    let proof = build_verified_sst_proof(107, offender, victim);
    let proof_id = proof.proof_id.clone();
    wallet.import_proof(proof.clone()).unwrap();

    // (a) Single Sybil DID (including prefix alias) gets max 1 slot & stays First-Seen-Immutable
    let sybil = make_synthetic_identity("single-sybil", None);
    let sybil_prefixed = with_user_prefix(&sybil, "alias2");
    let e_first = sign_endorsement_with_custom_timestamp(
        &proof_id,
        &sybil,
        "2026-06-01T00:00:01Z",
        Some("first".into()),
    );
    let e_second = sign_endorsement_with_custom_timestamp(
        &proof_id,
        &sybil_prefixed,
        "2026-06-01T00:00:02Z",
        Some("second".into()),
    );
    assert!(
        wallet
            .add_resolution_endorsement_with_priority(e_first.clone(), |_| false)
            .unwrap()
    );
    assert!(
        !wallet
            .add_resolution_endorsement_with_priority(e_second, |_| false)
            .unwrap(),
        "Invariant 5: duplicate endorsement from same Ed25519 pubkey (even with prefix alias) must be ignored"
    );
    let stored = wallet.get_proof_of_double_spend(&proof_id).unwrap();
    let res = stored.resolutions.unwrap();
    assert_eq!(res.len(), 1);
    assert_eq!(res[0].endorsement_id, e_first.endorsement_id);

    // (b) Over-cap incoming proof (> MAX_RESOLUTION_ENDORSEMENTS) rejected before verification
    {
        let mut oversized_proof = build_verified_sst_proof(108, offender, victim);
        let sybil_e = create_and_sign_resolution_endorsement(
            &oversized_proof.proof_id,
            &sybil,
            Some("spam".into()),
        )
        .unwrap();
        oversized_proof.resolutions = Some(vec![sybil_e; MAX_RESOLUTION_ENDORSEMENTS + 1]);
        let err_oversized = wallet.import_proof(oversized_proof).unwrap_err();
        assert!(
            matches!(err_oversized, Error::ProofImport(ref msg) if msg.contains("admission limit")),
            "Invariant 5: expected ProofImport admission limit error, got: {err_oversized:?}"
        );
    }

    // (c) Fill remaining 31 slots with unknown Sybils (total = 32), then test priority eviction:
    //     Own (Alice) and Trusted (Bob) evict oldest unknown Sybils; further unknown Sybil is rejected.
    for i in 0..31usize {
        let s = make_synthetic_identity(&format!("flood-sybil-{i}"), None);
        let e = sign_endorsement_with_custom_timestamp(
            &proof_id,
            &s,
            &format!("2026-06-02T00:{:02}:00Z", i),
            None,
        );
        wallet
            .add_resolution_endorsement_with_priority(e, |_| false)
            .unwrap();
    }
    assert_eq!(
        wallet
            .get_proof_of_double_spend(&proof_id)
            .unwrap()
            .resolutions
            .unwrap()
            .len(),
        32
    );

    let trusted_bob = &ACTORS.bob.identity;
    let e_bob = sign_endorsement_with_custom_timestamp(
        &proof_id,
        trusted_bob,
        "2026-06-03T00:00:00Z",
        Some("Bob trusted".into()),
    );
    assert!(
        wallet
            .add_resolution_endorsement_with_priority(e_bob.clone(), |did| {
                did == trusted_bob.user_id
            })
            .expect("Trusted contact must evict an unknown Sybil at full capacity")
    );

    let e_own = sign_endorsement_with_custom_timestamp(
        &proof_id,
        alice,
        "2026-06-03T00:01:00Z",
        Some("Own confirmation".into()),
    );
    assert!(
        wallet
            .add_resolution_endorsement_with_priority(e_own.clone(), |did| {
                did == trusted_bob.user_id
            })
            .expect("Own identity must evict an unknown Sybil even without is_trusted callback")
    );

    let extra_sybil = make_synthetic_identity("extra-sybil-33", None);
    let e_extra = sign_endorsement_with_custom_timestamp(
        &proof_id,
        &extra_sybil,
        "2026-06-04T00:00:00Z",
        None,
    );
    let err_cap = wallet
        .add_resolution_endorsement_with_priority(e_extra, |did| did == trusted_bob.user_id)
        .unwrap_err();
    assert!(
        matches!(
            err_cap,
            Error::Wallet(WalletError::EndorsementError { ref reason })
                if reason.contains("capacity reached")
        ),
        "Invariant 5: expected EndorsementError when cap is full, got: {err_cap:?}"
    );

    let final_res = wallet
        .get_proof_of_double_spend(&proof_id)
        .unwrap()
        .resolutions
        .unwrap();
    assert_eq!(final_res.len(), 32);
    assert!(
        final_res
            .iter()
            .any(|r| r.endorsement_id == e_bob.endorsement_id)
    );
    assert!(
        final_res
            .iter()
            .any(|r| r.endorsement_id == e_own.endorsement_id)
    );
    assert!(
        !final_res
            .iter()
            .any(|r| r.endorsement_id == e_first.endorsement_id),
        "Oldest unknown Sybil must have been evicted first"
    );
}

#[test]
fn s01_q1_invariant_6_immune_atomic_endorsement_merging_and_app_service_full_access() {
    let offender = &ACTORS.hacker.identity;
    let victim = &ACTORS.victim.identity;
    let witness_bob = &ACTORS.bob.identity;
    let witness_charlie = &ACTORS.charlie.identity;

    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    let base_proof = build_verified_sst_proof(109, offender, victim);
    let proof_id = base_proof.proof_id.clone();

    wallet.import_proof(base_proof.clone()).unwrap();
    wallet
        .proof_store
        .proofs
        .get_mut(&proof_id)
        .unwrap()
        .conflict_role = ConflictRole::Victim;
    wallet
        .set_conflict_local_override(&proof_id, true, Some("my local decision".into()))
        .unwrap();

    // (a) Re-import same proof_id with 2 new valid endorsements -> merged cleanly without mutating local fields!
    let mut incoming_with_two = base_proof.clone();
    let e_bob =
        create_and_sign_resolution_endorsement(&proof_id, witness_bob, Some("Bob ok".into()))
            .unwrap();
    let e_charlie = create_and_sign_resolution_endorsement(
        &proof_id,
        witness_charlie,
        Some("Charlie ok".into()),
    )
    .unwrap();
    incoming_with_two.resolutions = Some(vec![e_bob.clone(), e_charlie.clone()]);
    // Attempt to tamper reporter metadata in incoming proof — must preserve local metadata!
    incoming_with_two.reporter_id = ACTORS.david.user_id.clone();

    let merge_outcome = wallet
        .import_proof_with_priority(incoming_with_two, |d| d == witness_bob.user_id)
        .expect("Merging new endorsements into existing proof must succeed");
    assert!(merge_outcome.already_known);
    assert_eq!(merge_outcome.added_endorsements, 2);

    let entry = wallet.proof_store.proofs.get(&proof_id).unwrap();
    assert!(entry.local_override);
    assert_eq!(entry.local_note.as_deref(), Some("my local decision"));
    assert_eq!(entry.conflict_role, ConflictRole::Victim);
    assert_eq!(entry.proof.offender_id, base_proof.offender_id);
    assert_eq!(entry.proof.reporter_id, base_proof.reporter_id);
    assert_eq!(entry.proof.resolutions.as_ref().unwrap().len(), 2);

    // (b) Re-import with attacker-altered incoming offender_id carrying offender self-endorsement -> REJECTED!
    let mut forged_merge = base_proof.clone();
    forged_merge.offender_id = ACTORS.david.user_id.clone();
    let offender_self =
        create_and_sign_resolution_endorsement(&proof_id, offender, Some("sneaky self".into()))
            .unwrap();
    forged_merge.resolutions = Some(vec![offender_self]);
    let err_forged_merge = wallet.import_proof(forged_merge).unwrap_err();
    assert!(
        matches!(
            err_forged_merge,
            Error::Validation(ValidationError::SecurityViolation(ref msg))
                if msg.contains("offender cannot endorse")
        ),
        "Invariant 6: expected SecurityViolation on forged merge self-endorsement, got: {err_forged_merge:?}"
    );

    // (c) Atomic rejection: 1 valid new endorsement + 1 forged endorsement -> NEITHER added!
    let mut partial_invalid = base_proof.clone();
    let e_david = create_and_sign_resolution_endorsement(
        &proof_id,
        &ACTORS.david.identity,
        Some("David".into()),
    )
    .unwrap();
    let mut forged = create_and_sign_resolution_endorsement(
        &proof_id,
        &ACTORS.reporter.identity,
        Some("bad".into()),
    )
    .unwrap();
    forged.endorser_signature = bs58::encode([0x44u8; 64]).into_string();
    partial_invalid.resolutions = Some(vec![e_david.clone(), forged]);
    let err_partial = wallet.import_proof(partial_invalid).unwrap_err();
    assert!(
        matches!(
            err_partial,
            Error::Wallet(WalletError::InvariantViolation { ref message })
                if message.contains("endorser_signature does not verify")
        ),
        "Invariant 6: expected InvariantViolation on forged signature in merge, got: {err_partial:?}"
    );
    let stored_after_err = wallet.get_proof_of_double_spend(&proof_id).unwrap();
    assert_eq!(
        stored_after_err.resolutions.as_ref().unwrap().len(),
        2,
        "Invariant 6: failed merge must be atomic and leave existing endorsements untouched"
    );
    assert!(
        !stored_after_err
            .resolutions
            .unwrap()
            .iter()
            .any(|r| r.endorsement_id == e_david.endorsement_id)
    );

    // (d) AppService::endorse_conflict_resolution enforces AccessMode::Full and attaches atomically
    let dir = tempdir().unwrap();
    let master_pw = "Master-Endorse-42!";
    let daily_pin = "pin-daily-42";
    let (mut app, _) =
        setup_service_with_profile(dir.path(), &ACTORS.alice, "AliceEndorse", master_pw);
    app.unlock_session(master_pw, 60).unwrap();
    app.import_proof(base_proof.clone(), None).unwrap();
    let folder = app.list_profiles().unwrap()[0].folder_name.clone();
    app.enable_secondary_auth(master_pw, daily_pin, SecondaryScope::DailyPay)
        .unwrap();
    app.logout();
    app.login_with_secondary(&folder, daily_pin, false, "test-id".into())
        .unwrap();
    app.unlock_secondary_session(daily_pin, 300).unwrap();

    assert!(
        matches!(
            app.endorse_conflict_resolution(&proof_id, Some("settled".into()), true, None),
            Err(Error::App(AppError::InsufficientAccessMode { ref required, .. }))
                if required == AccessMode::Full.as_str()
        ),
        "endorse_conflict_resolution must require AccessMode::Full"
    );

    let created = app
        .endorse_conflict_resolution(&proof_id, Some("settled".into()), true, Some(master_pw))
        .expect("Master password must authorize endorse_conflict_resolution");
    assert_eq!(created.proof_id, proof_id);
    assert_eq!(
        app.check_reputation(&offender.user_id).unwrap(),
        TrustStatus::Resolved {
            proof_id: proof_id.clone(),
            note: Some("settled".into()),
        }
    );
    let summary = app.list_conflicts().unwrap();
    assert_eq!(summary[0].endorsement_count, 1);
    assert!(summary[0].local_override);
}

#[test]
fn s01_r2_double_victim_keeps_active_survivor_spendable_and_blocks_quarantined_branch() {
    let offender = &ACTORS.hacker.identity;
    let victim = &ACTORS.victim.identity;
    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);

    let proof = build_verified_sst_proof(211, offender, victim);
    let tx_a = proof.conflicting_transactions[0].clone();
    let tx_b = proof.conflicting_transactions[1].clone();

    let mut active_voucher = Voucher::default();
    active_voucher.voucher_id = "double-victim-voucher-1".into();
    active_voucher.transactions.push(tx_a.clone());

    let mut quarantined_voucher = Voucher::default();
    quarantined_voucher.voucher_id = "double-victim-voucher-1".into();
    quarantined_voucher.transactions.push(tx_b.clone());

    wallet.voucher_store.vouchers.insert(
        "lid-active".into(),
        VoucherInstance {
            voucher: active_voucher.clone(),
            status: VoucherStatus::Active,
            local_instance_id: "lid-active".into(),
        },
    );
    wallet.voucher_store.vouchers.insert(
        "lid-quarantined".into(),
        VoucherInstance {
            voucher: quarantined_voucher.clone(),
            status: VoucherStatus::Quarantined {
                reason: "Double-spend fork duplicate".into(),
            },
            local_instance_id: "lid-quarantined".into(),
        },
    );

    wallet
        .import_proof(proof.clone())
        .expect("Importing SST proof for double-victim wallet must succeed");

    let stored = wallet
        .proof_store
        .proofs
        .get(&proof.proof_id)
        .expect("Imported proof must be stored");
    assert_eq!(
        stored.conflict_role,
        ConflictRole::Victim,
        "Wallet holding both Active survivor and Quarantined duplicate must be classified as Victim, not Witness"
    );

    wallet
        .assert_no_upstream_conflict(&active_voucher)
        .expect("Earliest-Wins Active survivor must remain spendable for double-victim");

    let q_err = wallet.assert_no_upstream_conflict(&quarantined_voucher);
    assert!(
        matches!(
            q_err,
            Err(human_money_core::error::VoucherCoreError::VoucherInQuarantine)
        ),
        "Quarantined branch must remain blocked, got {q_err:?}"
    );

    // An unrelated branch sharing only ds_tag (not on the Active Earliest-Wins t_id) must remain blocked.
    let mut foreign_sibling = Voucher::default();
    foreign_sibling.voucher_id = "double-victim-voucher-1".into();
    foreign_sibling.transactions.push(Transaction {
        t_id: "tx-unrecorded-third-fork".into(),
        prev_hash: proof.fork_point_prev_hash.clone(),
        t_type: "transfer".into(),
        trap_data: tx_a.trap_data.clone(),
        ..Default::default()
    });
    let sib_err = wallet.assert_no_upstream_conflict(&foreign_sibling);
    assert!(
        matches!(
            sib_err,
            Err(human_money_core::error::VoucherCoreError::VoucherInQuarantine)
        ),
        "Unrecognized fork branch sharing ds_tag must remain blocked, got {sib_err:?}"
    );
}
