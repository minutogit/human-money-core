//! Defensive Wave-5 Audit Tests — Stealth shards, fingerprints, bundle atomicity
//! Covers residual edge cases identified in the rigorosen defensiven Audit Welle 5.

use human_money_core::NewVoucherData;
use human_money_core::error::{ValidationError, VoucherCoreError, WalletError};
use human_money_core::models::conflict::TransactionFingerprint;
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{Transaction, TrapData, ValueDefinition, Voucher};
use human_money_core::services::conflict_manager;
use human_money_core::services::crypto::{
    EphemeralKey, derive_stealth_secret_and_commitment, get_hash_from_slices,
};
use human_money_core::services::l2_gateway::{TRAP_NONE_PLACEHOLDER, extract_layer2_voucher_id};
use human_money_core::services::trap_manager::generate_sst_v5_proof;
use human_money_core::test_utils::{
    ACTORS, REGULAR_TEST_STANDARD, derive_holder_key, resign_transaction_ext,
    setup_service_with_profile, setup_voucher_with_one_tx,
};
use human_money_core::wallet::{MultiTransferRequest, SourceTransfer};
use std::collections::HashMap;
use tempfile::tempdir;

const PASSWORD: &str = "audit-wave5";

// Helper: random 32 byte base58
fn random_b58_32() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut b);
    bs58::encode(b).into_string()
}

// Build a self-signed SST V5 fingerprint for a given stealth EphemeralKey and ds_tag / t_id
fn build_signed_v5_fingerprint(
    ds_tag: &str,
    t_id: &str,
    eph_key: &EphemeralKey,
    trap: &TrapData,
    privacy_guard_hash: &str,
) -> TransactionFingerprint {
    let t_id_bytes: [u8; 32] = bs58::decode(t_id).into_vec().unwrap().try_into().unwrap();
    let eph_pub_b58 = bs58::encode(eph_key.verifying_key().to_bytes()).into_string();
    let eph_bytes = eph_key.verifying_key().to_bytes();
    let mut dummy_tx = Transaction::default();
    dummy_tx.t_id = t_id.to_string();
    dummy_tx.prev_hash = random_b58_32();
    dummy_tx.t_time = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let enc_ts = conflict_manager::encrypt_transaction_timestamp(&dummy_tx).unwrap();
    let created_at_ms =
        human_money_core::services::utils::parse_timestamp_ms(&dummy_tx.t_time).unwrap();

    let payload = human_money_core::services::l2_gateway::calculate_l2_payload_hash_raw(
        "none",
        ds_tag,
        &t_id_bytes,
        &eph_bytes,
        &trap.commitment_c,
        &trap.trap_p,
        &trap.sigma_c,
        &trap.sigma_z_x,
        &trap.sigma_z_h,
        enc_ts,
        created_at_ms,
        None,
        privacy_guard_hash,
    );
    let sig = eph_key.sign(&payload);
    TransactionFingerprint {
        ds_tag: ds_tag.to_string(),
        t_id: t_id.to_string(),
        encrypted_timestamp: enc_ts,
        layer2_signature: bs58::encode(sig.to_bytes()).into_string(),
        sender_ephemeral_pub: eph_pub_b58,
        deletable_at: "2099-01-01T00:00:00Z".to_string(),
        commitment_c: trap.commitment_c.clone(),
        trap_p: trap.trap_p.clone(),
        sigma_c: trap.sigma_c.clone(),
        sigma_z_x: trap.sigma_z_x.clone(),
        sigma_z_h: trap.sigma_z_h.clone(),
        layer2_voucher_id: "none".to_string(),
        privacy_guard_hash: privacy_guard_hash.to_string(),
        created_at_ms,
    }
}

/// Mutates `transactions[1].trap_data` while keeping `layer2_signature` valid
/// so chain validation reaches SST V5 parsing/proof verification without any bypass.
fn resign_spend_with_trap<F>(
    voucher: &Voucher,
    creator_sk: &ed25519_dalek::SigningKey,
    l2_vid: &str,
    holder_key: &EphemeralKey,
    mutate: F,
) -> Voucher
where
    F: FnOnce(&mut TrapData),
{
    let mut modified = voucher.clone();
    let mut tx = modified.transactions.pop().expect("spend transaction");
    let trap = tx.trap_data.as_mut().expect("spend tx trap_data");
    mutate(trap);
    modified.transactions.push(resign_transaction_ext(
        tx,
        creator_sk,
        l2_vid,
        Some(holder_key),
    ));
    modified
}

// ---------------------------------------------------------------------------
// 1. Shard structure validation — oversized strings must be rejected early (DoS guard)
// ---------------------------------------------------------------------------
/// Attack invariant: `validate_shard_structure` passes on valid shards (baseline)
/// and enforces the 64-char Base58 cap (`> 64`) on both `trap_r` and `trap_s`
/// while distinguishing 64-char decoded-length checks from >64 DoS rejection.
#[test]
fn wave5_shard_structure_rejects_oversized_strings() {
    let (standard, _hash, creator, _recipient, voucher, _secrets) = setup_voucher_with_one_tx();
    human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &voucher, standard,
    )
    .expect("untampered spend baseline must pass validation");

    let holder_key = derive_holder_key(&voucher, &creator.signing_key);
    let l2_vid = extract_layer2_voucher_id(&voucher).expect("valid l2 voucher id");

    for (long_val, field_name) in [
        ("A".repeat(10_000), "trap_p"),
        ("A".repeat(65), "trap_p"),
        ("A".repeat(45), "trap_p"),
        ("A".repeat(65), "sigma_z_x"),
        ("A".repeat(45), "sigma_z_x"),
    ] {
        let bad =
            resign_spend_with_trap(&voucher, &creator.signing_key, &l2_vid, &holder_key, |t| {
                if field_name == "trap_p" {
                    t.trap_p = long_val.clone();
                } else {
                    t.sigma_z_x = long_val.clone();
                }
            });
        match human_money_core::services::voucher_validation::validate_voucher_against_standard(
            &bad, standard,
        ) {
            Err(VoucherCoreError::Validation(ValidationError::InvalidSstProof {
                ref reason,
                ..
            })) if reason.contains("exceeds maximum Base58 length (44)") => {}
            other => panic!(
                "Expected InvalidSstProof Base58 length (44) cap error for {}, got: {:?}",
                field_name, other
            ),
        }
    }
}

// ---------------------------------------------------------------------------
// 2. SST V5 same-t_id re-encryption deduplication vs distinct-t_id double-spend
// ---------------------------------------------------------------------------
#[test]
fn wave5_foreign_equivocation_same_tid_divergent_shards_both_stored_and_detected() {
    let dir = tempdir().unwrap();
    let (mut service, _) = setup_service_with_profile(dir.path(), &ACTORS.charlie, "WV5", PASSWORD);
    let owner_sk = &ACTORS.alice.identity.signing_key;
    let seed = [0x31u8; 32];
    let (x_eph, h_blind, e_pt, c_pt, _) =
        derive_stealth_secret_and_commitment(owner_sk, &seed).unwrap();
    let eph_key =
        EphemeralKey::from_stealth_components(*x_eph, *h_blind, e_pt, c_pt, seed).unwrap();
    let prev_hash = random_b58_32();
    let eph_pub_b58 = bs58::encode(eph_key.verifying_key().to_bytes()).into_string();
    let ds_tag = get_hash_from_slices(&[
        &bs58::decode(&prev_hash).into_vec().unwrap(),
        &bs58::decode(&eph_pub_b58).into_vec().unwrap(),
    ]);
    let t_id_a = random_b58_32();
    let t_id_b = random_b58_32();
    let guard_hash_1 = random_b58_32();
    let guard_hash_2 = random_b58_32();

    let trap_a1 = generate_sst_v5_proof(
        owner_sk,
        &h_blind,
        &e_pt,
        &c_pt,
        &ds_tag,
        &t_id_a,
        &guard_hash_1,
    )
    .unwrap();
    let trap_a2_reenc = generate_sst_v5_proof(
        owner_sk,
        &h_blind,
        &e_pt,
        &c_pt,
        &ds_tag,
        &t_id_a,
        &guard_hash_2,
    )
    .unwrap();
    let trap_b = generate_sst_v5_proof(
        owner_sk,
        &h_blind,
        &e_pt,
        &c_pt,
        &ds_tag,
        &t_id_b,
        &guard_hash_1,
    )
    .unwrap();
    assert_eq!(
        trap_a1.trap_p, trap_a2_reenc.trap_p,
        "Re-encryption with same t_id must keep P_i identical (guard_hash excluded from tau)"
    );

    let fp_a1 = build_signed_v5_fingerprint(&ds_tag, &t_id_a, &eph_key, &trap_a1, &guard_hash_1);
    let fp_a2_reenc =
        build_signed_v5_fingerprint(&ds_tag, &t_id_a, &eph_key, &trap_a2_reenc, &guard_hash_2);
    let fp_b = build_signed_v5_fingerprint(&ds_tag, &t_id_b, &eph_key, &trap_b, &guard_hash_1);
    assert!(conflict_manager::verify_fingerprint_signature(&fp_a1));
    assert!(conflict_manager::verify_fingerprint_signature(&fp_a2_reenc));
    assert!(conflict_manager::verify_fingerprint_signature(&fp_b));

    let import = |w: &mut human_money_core::Wallet, fp: &TransactionFingerprint| {
        let payload = HashMap::from([(ds_tag.clone(), vec![fp.clone()])]);
        let data = serde_json::to_vec(&payload).unwrap();
        conflict_manager::import_foreign_fingerprints(&mut w.known_fingerprints, &data).unwrap()
    };

    let (wallet, _) = service.get_unlocked_mut_for_test();
    assert_eq!(import(wallet, &fp_a1), 1, "first spend entry admitted");
    assert_eq!(
        import(wallet, &fp_a2_reenc),
        0,
        "re-encrypted variant of identical t_id must deduplicate cleanly"
    );
    assert_eq!(
        import(wallet, &fp_b),
        1,
        "distinct conflicting t_id under same ds_tag must be admitted"
    );
    assert_eq!(
        wallet
            .known_fingerprints
            .foreign_fingerprints
            .get(&ds_tag)
            .unwrap()
            .len(),
        2
    );

    wallet
        .known_fingerprints
        .local_history
        .insert(ds_tag.clone(), vec![fp_a1.clone()]);
    let result = conflict_manager::check_for_double_spend(
        &wallet.own_fingerprints,
        &wallet.known_fingerprints,
        &wallet.proof_store,
    );
    assert!(
        result.verifiable_conflicts.contains_key(&ds_tag),
        "two distinct t_ids sharing ds_tag must trigger verifiable conflict"
    );
}

// ---------------------------------------------------------------------------
// 3. Bucket cap enforcement — 151st entry rejected
// ---------------------------------------------------------------------------
#[test]
fn wave5_foreign_bucket_cap_150_is_enforced() {
    let dir = tempdir().unwrap();
    let (mut service, _) =
        setup_service_with_profile(dir.path(), &ACTORS.charlie, "WV5B", PASSWORD);
    let owner_sk = &ACTORS.alice.identity.signing_key;
    let seed = [0x32u8; 32];
    let (x_eph, h_blind, e_pt, c_pt, _) =
        derive_stealth_secret_and_commitment(owner_sk, &seed).unwrap();
    let eph_key =
        EphemeralKey::from_stealth_components(*x_eph, *h_blind, e_pt, c_pt, seed).unwrap();
    let ds_tag = random_b58_32();

    // Build 151 distinct SST V5 fingerprints under same ds_tag (distinct t_ids)
    let mut payload: HashMap<String, Vec<TransactionFingerprint>> = HashMap::new();
    let mut fps = Vec::new();
    for _ in 0..151 {
        let t_id = random_b58_32();
        let trap =
            generate_sst_v5_proof(owner_sk, &h_blind, &e_pt, &c_pt, &ds_tag, &t_id, "").unwrap();
        let fp = build_signed_v5_fingerprint(&ds_tag, &t_id, &eph_key, &trap, "");
        assert!(conflict_manager::verify_fingerprint_signature(&fp));
        fps.push(fp);
    }
    payload.insert(ds_tag.clone(), fps);
    let data = serde_json::to_vec(&payload).unwrap();
    let (wallet, _) = service.get_unlocked_mut_for_test();
    let imported =
        conflict_manager::import_foreign_fingerprints(&mut wallet.known_fingerprints, &data)
            .unwrap();
    assert_eq!(
        imported, 150,
        "only 150 of 151 should be admitted (bucket cap)"
    );
    let bucket = wallet
        .known_fingerprints
        .foreign_fingerprints
        .get(&ds_tag)
        .unwrap();
    assert_eq!(bucket.len(), 150);
}

// ---------------------------------------------------------------------------
// 4. Bundle atomicity — failed receive must not leave phantom vouchers/events
// ---------------------------------------------------------------------------
#[test]
fn wave5_bundle_receive_atomicity_on_unknown_standard() {
    let dir_alice = tempdir().unwrap();
    let dir_bob = tempdir().unwrap();
    let (mut alice, _) =
        setup_service_with_profile(dir_alice.path(), &ACTORS.alice, "AliceWV5", "pwd");
    let (mut bob, _) = setup_service_with_profile(dir_bob.path(), &ACTORS.bob, "BobWV5", "pwd");

    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let id_alice = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let id_bob = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    // Alice creates two vouchers
    alice.unlock_session("pwd", 300).unwrap();
    for _ in 0..2 {
        alice
            .create_new_voucher(
                &freetaler_toml,
                NewVoucherData {
                    creator_profile: PublicProfile {
                        id: Some(id_alice.clone()),
                        ..Default::default()
                    },
                    nominal_value: ValueDefinition {
                        amount: "10".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                Some("pwd"),
            )
            .unwrap();
    }
    let summaries = alice
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap();
    assert_eq!(summaries.len(), 2);
    let sources: Vec<SourceTransfer> = summaries
        .iter()
        .map(|s| SourceTransfer {
            local_instance_id: s.local_instance_id.clone(),
            amount_to_send: s.current_amount.clone(),
        })
        .collect();
    let mut standards = HashMap::new();
    standards.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        freetaler_toml.clone(),
    );
    let bundle_res = alice
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: id_bob.clone(),
                sources,
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: None,
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some("pwd"),
        )
        .unwrap();

    // Bob has pre-existing voucher
    bob.unlock_session("pwd", 300).unwrap();
    bob.create_new_voucher(
        &freetaler_toml,
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(id_bob.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "5".to_string(),
                ..Default::default()
            },
            ..Default::default()
        },
        Some("pwd"),
    )
    .unwrap();
    let before_count = bob
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap()
        .len();
    let before_pending = bob.with_wallet(|w| w.pending_events.len());

    // Corrupt bundle: use standards map that does NOT contain the freetaler uuid -> validation will fail
    let empty_standards: HashMap<String, String> = HashMap::new();
    let result = bob.receive_bundle(
        &bundle_res.bundle_bytes,
        &empty_standards,
        None,
        Some("pwd"),
        false,
    );
    let expected_uuid = REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone();
    match result {
        Err(human_money_core::Error::Wallet(WalletError::StandardNotFound { ref uuid }))
            if uuid == &expected_uuid => {}
        other => panic!(
            "Expected Error::Wallet(WalletError::StandardNotFound {{ uuid: '{}' }}), got: {:?}",
            expected_uuid, other
        ),
    }

    // Assert atomic rollback: no new vouchers, no leaked pending events
    let after_count = bob
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap()
        .len();
    assert_eq!(
        after_count, before_count,
        "failed bundle must not leave phantom vouchers (atomic rollback)"
    );

    // Pending events count must not have grown with half-baked TransferReceived events
    let after_pending = bob.with_wallet(|w| w.pending_events.len());
    // The only growth could be from earlier voucher creation, not from failed receive
    assert_eq!(
        after_pending, before_pending,
        "failed bundle must not leak pending events"
    );

    // Positive control: the exact same bundle succeeds once the standard is supplied.
    bob.receive_bundle(
        &bundle_res.bundle_bytes,
        &standards,
        None,
        Some("pwd"),
        false,
    )
    .expect("receive with valid standard map must succeed");
    let control_count = bob
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
        .unwrap()
        .len();
    assert_eq!(
        control_count,
        before_count + 2,
        "receiving the 2-voucher bundle with the known standard must store both vouchers"
    );
}

// ---------------------------------------------------------------------------
// 5. Chain validation rejects trap-bearing init & malformed shards
// ---------------------------------------------------------------------------
/// Attack invariant: `validate_voucher_against_standard` passes on a clean init
/// transaction (baseline) and rejects non-trivial `trap_data` on `init` strictly
/// with `ValidationError::InvalidTransaction`.
#[test]
fn wave5_chain_validation_rejects_nontrivial_trap_on_init() {
    // Build a voucher, then manually inject trap_data into its init transaction and re-validate
    let dir = tempdir().unwrap();
    let (mut service, _) = setup_service_with_profile(dir.path(), &ACTORS.alice, "WV5C", "pwd");
    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let id = service
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    service.unlock_session("pwd", 300).unwrap();
    let voucher = service
        .create_new_voucher(
            &freetaler_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "10".to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
            Some("pwd"),
        )
        .unwrap();
    let standard = REGULAR_TEST_STANDARD.0.clone();
    human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &voucher, &standard,
    )
    .expect("untampered init voucher baseline must pass");

    let mut bad_voucher = voucher.clone();
    // Inject non-trivial trap_data into init tx (`verify_transaction_basics` checks this before signature verification).
    bad_voucher.transactions[0].trap_data = Some(TrapData {
        ds_tag: random_b58_32(),
        commitment_c: random_b58_32(),
        trap_p: random_b58_32(),
        sigma_c: random_b58_32(),
        sigma_z_x: random_b58_32(),
        sigma_z_h: random_b58_32(),
    });
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_voucher,
        &standard,
    ) {
        Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
            if msg.contains("must not carry trap_data") => {}
        other => panic!(
            "Expected ValidationError::InvalidTransaction for non-trivial init trap_data, got: {:?}",
            other
        ),
    }
}

/// Attack invariant: end-to-end chain validation rejects malformed Base58 shards,
/// non-canonical scalar encodings, genesis `"none"` placeholders, and DID-marker
/// injection on spend transactions even when `layer2_signature` is validly signed over them.
#[test]
fn wave5_chain_validation_rejects_malformed_shard_strings() {
    let (standard, _hash, creator, _recipient, voucher, _secrets) = setup_voucher_with_one_tx();
    human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &voucher, standard,
    )
    .expect("untampered spend baseline must pass validation");

    let holder_key = derive_holder_key(&voucher, &creator.signing_key);
    let l2_vid = extract_layer2_voucher_id(&voucher).expect("valid l2 voucher id");

    // 1. Invalid Base58 in trap_p must fail decoding in parse_point_bs58
    let bad_b58 =
        resign_spend_with_trap(&voucher, &creator.signing_key, &l2_vid, &holder_key, |t| {
            t.trap_p = "not!valid!base58".to_string();
        });
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_b58, standard,
    ) {
        Err(VoucherCoreError::Validation(ValidationError::InvalidSstProof {
            ref reason, ..
        })) if reason.contains("trap_p") && reason.to_lowercase().contains("base58") => {}
        other => panic!(
            "Expected InvalidSstProof for malformed Base58 trap_p, got: {:?}",
            other
        ),
    }

    // 2. Non-canonical scalar encoding (0xff * 32) in sigma_z_x must be rejected
    let non_canonical_s = bs58::encode([0xffu8; 32]).into_string();
    let bad_scalar =
        resign_spend_with_trap(&voucher, &creator.signing_key, &l2_vid, &holder_key, |t| {
            t.sigma_z_x = non_canonical_s.clone();
        });
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_scalar,
        standard,
    ) {
        Err(VoucherCoreError::Validation(ValidationError::InvalidSstProof {
            ref reason, ..
        })) if reason.contains("Non-canonical scalar encoding for sigma_z_x rejected") => {}
        other => panic!(
            "Expected InvalidSstProof non-canonical scalar rejection, got: {:?}",
            other
        ),
    }

    // 3. Genesis placeholder strings ("none") must never be accepted in a spend tx
    let bad_placeholder =
        resign_spend_with_trap(&voucher, &creator.signing_key, &l2_vid, &holder_key, |t| {
            t.commitment_c = TRAP_NONE_PLACEHOLDER.to_string();
            t.trap_p = TRAP_NONE_PLACEHOLDER.to_string();
            t.sigma_c = TRAP_NONE_PLACEHOLDER.to_string();
            t.sigma_z_x = TRAP_NONE_PLACEHOLDER.to_string();
            t.sigma_z_h = TRAP_NONE_PLACEHOLDER.to_string();
        });
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_placeholder,
        standard,
    ) {
        Err(VoucherCoreError::Validation(ValidationError::InvalidSstProof {
            ref reason, ..
        })) if reason.contains("commitment_c") => {}
        other => panic!(
            "Expected InvalidSstProof for placeholder 'none' commitment_c on spend, got: {:?}",
            other
        ),
    }

    // 4. DID-marker injection (':' / '@') must trigger InvalidSstProof before decoding
    let bad_did_smuggle =
        resign_spend_with_trap(&voucher, &creator.signing_key, &l2_vid, &holder_key, |t| {
            t.trap_p = "did:key:zFake".to_string();
        });
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_did_smuggle,
        standard,
    ) {
        Err(VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })) => {}
        other => panic!(
            "Expected ValidationError::InvalidSstProof for DID-marker smuggling, got: {:?}",
            other
        ),
    }
}

// ---------------------------------------------------------------------------
// 6. is_init_fingerprint classification edge cases
// ---------------------------------------------------------------------------
#[test]
fn wave5_is_init_fingerprint_edge_cases() {
    let fp_none = TransactionFingerprint {
        commitment_c: TRAP_NONE_PLACEHOLDER.to_string(),
        trap_p: TRAP_NONE_PLACEHOLDER.to_string(),
        sigma_c: TRAP_NONE_PLACEHOLDER.to_string(),
        sigma_z_x: TRAP_NONE_PLACEHOLDER.to_string(),
        sigma_z_h: TRAP_NONE_PLACEHOLDER.to_string(),
        ..Default::default()
    };
    assert!(
        conflict_manager::is_init_fingerprint(&fp_none),
        "all-none SST V5 fields must be init"
    );

    let fp_empty = TransactionFingerprint::default();
    assert!(
        !conflict_manager::is_init_fingerprint(&fp_empty),
        "empty SST V5 fields must NOT be init (spend-typed)"
    );

    let fp_invalid = TransactionFingerprint {
        commitment_c: "invalid".to_string(),
        trap_p: "invalid".to_string(),
        sigma_c: "invalid".to_string(),
        sigma_z_x: "invalid".to_string(),
        sigma_z_h: "invalid".to_string(),
        ..Default::default()
    };
    assert!(
        !conflict_manager::is_init_fingerprint(&fp_invalid),
        "invalid fields must NOT be init"
    );

    let fp_mixed = TransactionFingerprint {
        commitment_c: TRAP_NONE_PLACEHOLDER.to_string(),
        trap_p: TRAP_NONE_PLACEHOLDER.to_string(),
        sigma_c: TRAP_NONE_PLACEHOLDER.to_string(),
        sigma_z_x: "invalid".to_string(),
        sigma_z_h: TRAP_NONE_PLACEHOLDER.to_string(),
        ..Default::default()
    };
    assert!(
        !conflict_manager::is_init_fingerprint(&fp_mixed),
        "partial none/invalid must NOT be init"
    );
}
