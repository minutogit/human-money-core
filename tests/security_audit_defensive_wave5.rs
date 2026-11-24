//! Defensive Wave-5 Audit Tests — Stealth shards, fingerprints, bundle atomicity
//! Covers residual edge cases identified in the rigorosen defensiven Audit Welle 5.

use human_money_core::NewVoucherData;
use human_money_core::error::{ValidationError, VoucherCoreError, WalletError};
use human_money_core::models::conflict::TransactionFingerprint;
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{Transaction, TrapData, ValueDefinition, Voucher};
use human_money_core::services::conflict_manager;
use human_money_core::services::crypto::{EphemeralKey, get_hash_from_slices, sign_ed25519};
use human_money_core::services::l2_gateway::extract_layer2_voucher_id;
use human_money_core::services::trap_manager::generate_sst_trap;
use human_money_core::test_utils::{
    ACTORS, FREETALER_STANDARD, derive_holder_key, generate_signed_standard_toml,
    resign_transaction_ext, setup_service_with_profile, setup_voucher_with_one_tx,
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

// Build a self-signed fingerprint for a given eph key and ds_tag / t_id
fn build_signed_fingerprint(
    ds_tag: &str,
    t_id: &str,
    eph_sk: &ed25519_dalek::SigningKey,
    eph_pub_b58: &str,
    trap_r: String,
    trap_s: String,
) -> TransactionFingerprint {
    // Need to produce valid layer2_signature over HMC_TX_AUTH_V3 digest.
    // Digest inputs: layer2_voucher_id placeholder ("none" for test), challenge=ds_tag,
    // t_id 32, eph 32, trap_r/s, encrypted_timestamp, deletable_at None, privacy_guard_hash ""
    let t_id_bytes: [u8; 32] = bs58::decode(t_id).into_vec().unwrap().try_into().unwrap();
    let eph_bytes: [u8; 32] = bs58::decode(eph_pub_b58)
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap();
    // encrypted_timestamp derived from dummy tx with t_time now and prev_hash = ds_tag context
    // For simplicity use 0 as encrypted timestamp - but we need consistent value.
    // We'll compute encrypted_timestamp via conflict_manager::encrypt_transaction_timestamp using synthetic tx.
    let mut dummy_tx = Transaction::default();
    dummy_tx.t_id = t_id.to_string();
    // use ds_tag bytes as prev_hash placeholder? We need 32 bytes base58 prev_hash.
    // Use random valid prev_hash for timestamp encryption key derivation
    let prev_hash = random_b58_32();
    dummy_tx.prev_hash = prev_hash;
    dummy_tx.t_time = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let enc_ts = conflict_manager::encrypt_transaction_timestamp(&dummy_tx).unwrap();
    let created_at_ms =
        human_money_core::services::utils::parse_timestamp_ms(&dummy_tx.t_time).unwrap();

    let payload = human_money_core::services::l2_gateway::calculate_l2_payload_hash_raw(
        "none",
        ds_tag,
        &t_id_bytes,
        &eph_bytes,
        &trap_r,
        &trap_s,
        enc_ts,
        created_at_ms,
        None,
        "",
    );
    let sig = sign_ed25519(eph_sk, &payload);
    TransactionFingerprint {
        ds_tag: ds_tag.to_string(),
        t_id: t_id.to_string(),
        encrypted_timestamp: enc_ts,
        layer2_signature: bs58::encode(sig.to_bytes()).into_string(),
        sender_ephemeral_pub: eph_pub_b58.to_string(),
        deletable_at: "2099-01-01T00:00:00Z".to_string(),
        trap_r,
        trap_s,
        layer2_voucher_id: "none".to_string(),
        privacy_guard_hash: String::new(),
        created_at_ms,
    }
}

/// Mutates `transactions[1].trap_data` shards while keeping the signature valid
/// so chain validation reaches `validate_shard_structure` without any bypass.
fn resign_spend_with_shards(
    voucher: &Voucher,
    creator_sk: &ed25519_dalek::SigningKey,
    l2_vid: &str,
    holder_key: &EphemeralKey,
    trap_r: String,
    trap_s: String,
) -> Voucher {
    let mut modified = voucher.clone();
    let mut tx = modified.transactions.pop().expect("spend transaction");
    let trap = tx.trap_data.as_mut().expect("spend tx trap_data");
    trap.trap_r = trap_r;
    trap.trap_s = trap_s;
    modified
        .transactions
        .push(resign_transaction_ext(tx, creator_sk, l2_vid, Some(holder_key)));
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
    let orig_trap = voucher.transactions[1]
        .trap_data
        .as_ref()
        .expect("spend trap_data");
    let valid_r = orig_trap.trap_r.clone();
    let valid_s = orig_trap.trap_s.clone();

    for (trap_r, trap_s, label) in [
        ("A".repeat(10_000), valid_s.clone(), "huge trap_r"),
        ("A".repeat(65), valid_s.clone(), "65-char trap_r"),
        (valid_r.clone(), "A".repeat(65), "65-char trap_s"),
    ] {
        let bad = resign_spend_with_shards(
            &voucher,
            &creator.signing_key,
            &l2_vid,
            &holder_key,
            trap_r,
            trap_s,
        );
        match human_money_core::services::voucher_validation::validate_voucher_against_standard(
            &bad, standard,
        ) {
            Err(VoucherCoreError::Crypto(ref msg))
                if msg.contains("Shard string exceeds maximum Base58 length (64)") => {}
            other => panic!(
                "Expected 64-char DoS guard error for {}, got: {:?}",
                label, other
            ),
        }
    }

    // Boundary: exactly 64 chars passes the >64 DoS guard and hits the 44-char point/scalar cap.
    let bad_64_r = resign_spend_with_shards(
        &voucher,
        &creator.signing_key,
        &l2_vid,
        &holder_key,
        "A".repeat(64),
        valid_s,
    );
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_64_r, standard,
    ) {
        Err(VoucherCoreError::Crypto(ref msg))
            if msg.contains("Point trap_r exceeds maximum Base58 length") => {}
        other => panic!(
            "Expected point length error at 64-char boundary, got: {:?}",
            other
        ),
    }

    let bad_64_s = resign_spend_with_shards(
        &voucher,
        &creator.signing_key,
        &l2_vid,
        &holder_key,
        valid_r,
        "A".repeat(64),
    );
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_64_s, standard,
    ) {
        Err(VoucherCoreError::Crypto(ref msg))
            if msg.contains("Scalar exceeds maximum Base58 length") => {}
        other => panic!(
            "Expected scalar length error at 64-char boundary, got: {:?}",
            other
        ),
    }
}

// ---------------------------------------------------------------------------
// 2. Equivocation evidence must survive foreign ingress (same t_id, divergent shards)
// ---------------------------------------------------------------------------
#[test]
fn wave5_foreign_equivocation_same_tid_divergent_shards_both_stored_and_detected() {
    let dir = tempdir().unwrap();
    let (mut service, _) = setup_service_with_profile(dir.path(), &ACTORS.charlie, "WV5", PASSWORD);
    let _standard_toml =
        generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
    // Setup: generate ephemeral keypair for signing fingerprints
    use rand::RngCore;
    let mut eph_sk_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph_sk_bytes);
    let eph_sk = ed25519_dalek::SigningKey::from_bytes(&eph_sk_bytes);
    let eph_pub_b58 = bs58::encode(eph_sk.verifying_key().to_bytes()).into_string();
    // Choose a ds_tag that simulates a real input: hash(prev_hash||eph)
    let prev_hash = random_b58_32();
    let ds_tag = get_hash_from_slices(&[
        &bs58::decode(&prev_hash).into_vec().unwrap(),
        &bs58::decode(&eph_pub_b58).into_vec().unwrap(),
    ]);
    let t_id_shared = random_b58_32();

    // Two distinct shard pairs for SAME t_id (equivocation: same fork, different guards/traps)
    // We need valid-format shards (32 bytes base58) but divergent.
    let trap_a = {
        let mut sk_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk_bytes);
        let sk = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
        let eph = human_money_core::test_utils::bound_test_point(&sk);
        let td = format!("equiv-a-{}", &t_id_shared[..8]);
        let (trap, _) = generate_sst_trap(&sk, &ds_tag, &eph, &td, "", &[0u8; 32]).unwrap();
        trap
    };
    // For second shard use different eph-derived trap (guaranteed divergent)
    let trap_b = {
        let mut sk_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk_bytes);
        let sk = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
        let eph = human_money_core::test_utils::bound_test_point(&sk);
        let td = format!("equiv-b-{}", &t_id_shared[..8]);
        let (trap, _) = generate_sst_trap(&sk, &ds_tag, &eph, &td, "", &[0u8; 32]).unwrap();
        trap
    };
    assert_ne!(
        trap_a.trap_r, trap_b.trap_r,
        "shards must diverge for equivocation"
    );

    // Build two fingerprints sharing ds_tag + t_id but diverging trap shards, both self-signed under eph_sk
    let fp_a = build_signed_fingerprint(
        &ds_tag,
        &t_id_shared,
        &eph_sk,
        &eph_pub_b58,
        trap_a.trap_r.clone(),
        trap_a.trap_s.clone(),
    );
    let fp_b = build_signed_fingerprint(
        &ds_tag,
        &t_id_shared,
        &eph_sk,
        &eph_pub_b58,
        trap_b.trap_r.clone(),
        trap_b.trap_s.clone(),
    );
    // Verify both individually pass fingerprint signature gate
    assert!(
        conflict_manager::verify_fingerprint_signature(&fp_a),
        "fp_a must be self-authenticating"
    );
    assert!(
        conflict_manager::verify_fingerprint_signature(&fp_b),
        "fp_b must be self-authenticating"
    );
    assert!(!conflict_manager::is_init_fingerprint(&fp_a));
    assert!(!conflict_manager::is_init_fingerprint(&fp_b));

    // Import both via foreign fingerprint import (same ds_tag bucket, same t_id)
    let mut payload: HashMap<String, Vec<TransactionFingerprint>> = HashMap::new();
    payload.insert(ds_tag.clone(), vec![fp_a.clone()]);
    let data_a = serde_json::to_vec(&payload).unwrap();
    let (wallet, _) = service.get_unlocked_mut_for_test();
    let imported_a =
        conflict_manager::import_foreign_fingerprints(&mut wallet.known_fingerprints, &data_a)
            .unwrap();
    assert_eq!(
        imported_a, 1,
        "first equivocation member should be admitted"
    );

    let mut payload2: HashMap<String, Vec<TransactionFingerprint>> = HashMap::new();
    payload2.insert(ds_tag.clone(), vec![fp_b.clone()]);
    let data_b = serde_json::to_vec(&payload2).unwrap();
    let (wallet2, _) = service.get_unlocked_mut_for_test();
    let imported_b =
        conflict_manager::import_foreign_fingerprints(&mut wallet2.known_fingerprints, &data_b)
            .unwrap();
    // With fix, divergent same-t_id entry must be admitted (equivocation evidence)
    assert_eq!(
        imported_b, 1,
        "second equivocation member with same t_id but divergent shards must be admitted, not deduped"
    );

    // Check that bucket now holds 2 entries and check_for_double_spend sees equivocation -> conflict
    let (wallet3, _) = service.get_unlocked_mut_for_test();
    let bucket_len = wallet3
        .known_fingerprints
        .foreign_fingerprints
        .get(&ds_tag)
        .unwrap()
        .len();
    assert_eq!(
        bucket_len, 2,
        "bucket must retain both equivocation members"
    );

    // Also verify that check_for_double_spend reports a conflict for that ds_tag
    // We need also an own/local entry to make it verifiable? Fill own_history with one of them to make verifiable
    let (wallet4, _) = service.get_unlocked_mut_for_test();
    wallet4
        .known_fingerprints
        .local_history
        .insert(ds_tag.clone(), vec![fp_a.clone()]);
    let result = conflict_manager::check_for_double_spend(
        &wallet4.own_fingerprints,
        &wallet4.known_fingerprints,
    );
    assert!(
        result.verifiable_conflicts.contains_key(&ds_tag)
            || result.unverifiable_warnings.contains_key(&ds_tag),
        "equivocation bucket should be classified as conflict"
    );

    // Exact duplicate should still be deduped (re-import fp_a again -> 0 new)
    let data_dup = serde_json::to_vec(&payload).unwrap();
    let (wallet5, _) = service.get_unlocked_mut_for_test();
    let imported_dup =
        conflict_manager::import_foreign_fingerprints(&mut wallet5.known_fingerprints, &data_dup)
            .unwrap();
    assert_eq!(
        imported_dup, 0,
        "exact duplicate (same t_id + same shards/sig) must be deduped"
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
    use rand::RngCore;
    let mut eph_sk_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph_sk_bytes);
    let eph_sk = ed25519_dalek::SigningKey::from_bytes(&eph_sk_bytes);
    let eph_pub_b58 = bs58::encode(eph_sk.verifying_key().to_bytes()).into_string();
    let ds_tag = random_b58_32();

    // Build 151 distinct fingerprints under same ds_tag (distinct t_ids)
    let mut payload: HashMap<String, Vec<TransactionFingerprint>> = HashMap::new();
    let mut fps = Vec::new();
    for _ in 0..151 {
        let t_id = random_b58_32();
        // Need valid shards format: generate via trap_manager
        let mut sk_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sk_bytes);
        let sk = ed25519_dalek::SigningKey::from_bytes(&sk_bytes);
        let eph = human_money_core::test_utils::bound_test_point(&sk);
        let (trap, _) = generate_sst_trap(&sk, &ds_tag, &eph, &t_id, "", &[0u8; 32]).unwrap();
        let fp = build_signed_fingerprint(
            &ds_tag,
            &t_id,
            &eph_sk,
            &eph_pub_b58,
            trap.trap_r,
            trap.trap_s,
        );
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

    let freetaler_toml =
        generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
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
        FREETALER_STANDARD.0.immutable.identity.uuid.clone(),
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
    let expected_uuid = FREETALER_STANDARD.0.immutable.identity.uuid.clone();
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
    let freetaler_toml =
        generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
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
    let standard = FREETALER_STANDARD.0.clone();
    human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &voucher, &standard,
    )
    .expect("untampered init voucher baseline must pass");

    let mut bad_voucher = voucher.clone();
    // Inject non-trivial trap_data into init tx (`verify_transaction_basics` checks this before signature verification).
    bad_voucher.transactions[0].trap_data = Some(TrapData {
        ds_tag: random_b58_32(),
        trap_r: random_b58_32(),
        trap_s: random_b58_32(),
    });
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_voucher,
        &standard,
    ) {
        Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
            if msg.contains("must not contain non-trivial trap_data") => {}
        other => panic!(
            "Expected ValidationError::InvalidTransaction for non-trivial init trap_data, got: {:?}",
            other
        ),
    }
}

/// Attack invariant: end-to-end chain validation rejects malformed Base58 shards,
/// non-canonical scalar encodings, genesis `"none"/"none"` placeholders, and DID-marker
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
    let orig_trap = voucher.transactions[1]
        .trap_data
        .as_ref()
        .expect("spend trap_data");
    let valid_r = orig_trap.trap_r.clone();
    let valid_s = orig_trap.trap_s.clone();

    // 1. Invalid Base58 in trap_r must fail decoding in parse_point_bs58
    let bad_b58 = resign_spend_with_shards(
        &voucher,
        &creator.signing_key,
        &l2_vid,
        &holder_key,
        "not!valid!base58".to_string(),
        valid_s.clone(),
    );
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_b58, standard,
    ) {
        Err(VoucherCoreError::InvalidHashFormat(ref msg)) if msg.contains("trap_r") => {}
        other => panic!(
            "Expected InvalidHashFormat for malformed Base58 trap_r, got: {:?}",
            other
        ),
    }

    // 2. Non-canonical scalar encoding (0xff * 32) in trap_s must be rejected
    let non_canonical_s = bs58::encode([0xffu8; 32]).into_string();
    let bad_scalar = resign_spend_with_shards(
        &voucher,
        &creator.signing_key,
        &l2_vid,
        &holder_key,
        valid_r.clone(),
        non_canonical_s,
    );
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_scalar,
        standard,
    ) {
        Err(VoucherCoreError::Crypto(ref msg))
            if msg.contains("Non-canonical scalar encoding for trap_s rejected") => {}
        other => panic!(
            "Expected Crypto non-canonical scalar rejection, got: {:?}",
            other
        ),
    }

    // 3. Genesis placeholder pair ("none"/"none") must never be accepted in a spend tx
    let bad_placeholder = resign_spend_with_shards(
        &voucher,
        &creator.signing_key,
        &l2_vid,
        &holder_key,
        "none".to_string(),
        "none".to_string(),
    );
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_placeholder,
        standard,
    ) {
        Err(VoucherCoreError::InvalidHashFormat(ref msg)) if msg.contains("trap_r") => {}
        other => panic!(
            "Expected InvalidHashFormat for placeholder 'none' shard on spend, got: {:?}",
            other
        ),
    }

    // 4. DID-marker injection (':' / '@') must trigger TrapDataInvalid before decoding
    let bad_did_smuggle = resign_spend_with_shards(
        &voucher,
        &creator.signing_key,
        &l2_vid,
        &holder_key,
        "did:key:zFake".to_string(),
        valid_s,
    );
    match human_money_core::services::voucher_validation::validate_voucher_against_standard(
        &bad_did_smuggle,
        standard,
    ) {
        Err(VoucherCoreError::Validation(ValidationError::TrapDataInvalid { .. })) => {}
        other => panic!(
            "Expected ValidationError::TrapDataInvalid for DID-marker shard smuggling, got: {:?}",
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
        trap_r: "none".to_string(),
        trap_s: "none".to_string(),
        ..Default::default()
    };
    assert!(
        conflict_manager::is_init_fingerprint(&fp_none),
        "none/none must be init"
    );

    let fp_empty = TransactionFingerprint {
        trap_r: "".to_string(),
        trap_s: "".to_string(),
        ..Default::default()
    };
    assert!(
        !conflict_manager::is_init_fingerprint(&fp_empty),
        "empty/empty must NOT be init (spend-typed)"
    );

    let fp_invalid = TransactionFingerprint {
        trap_r: "invalid".to_string(),
        trap_s: "invalid".to_string(),
        ..Default::default()
    };
    assert!(
        !conflict_manager::is_init_fingerprint(&fp_invalid),
        "invalid/invalid must NOT be init"
    );

    let fp_mixed = TransactionFingerprint {
        trap_r: "none".to_string(),
        trap_s: "invalid".to_string(),
        ..Default::default()
    };
    assert!(
        !conflict_manager::is_init_fingerprint(&fp_mixed),
        "mixed none/invalid must NOT be init"
    );
}
