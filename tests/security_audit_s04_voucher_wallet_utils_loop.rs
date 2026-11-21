//! # Security Audit Loop — Slice `S04` (Voucher Model, Wallet Transactions, Coin Selection & Utils)
//!
//! Fail-First TDD regression tests for Slice `S04` findings (`S04-F1`–`S04-F7`).

use std::collections::HashMap;

use chrono::{Datelike, Duration, TimeZone, Utc};
use ed25519_dalek::{Signer, SigningKey};
use human_money_core::UserIdentity;
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::conflict::{ConflictRole, ProofOfDoubleSpend, ProofStoreEntry};
use human_money_core::models::l2_intent::L2SendIntent;
use human_money_core::models::layer2_api::{
    AnchorManifest, GenesisTicket, LockReceipt, LockReceiptKind, QuorumCertificate,
};
use human_money_core::models::profile::{PublicProfile, TransactionBundle};
use human_money_core::models::secure_container::{
    ContainerConfig, PayloadType, PrivacyMode, SecureContainer,
};
use human_money_core::models::signature::DetachedSignature;
use human_money_core::models::voucher::{
    ANONYMOUS_ID, NewVoucherData, RecipientPayload, Transaction, ValueDefinition, Voucher,
    VoucherSignature,
};
use human_money_core::services::bundle_processor::MAX_CONTAINER_BYTES;
use human_money_core::services::conflict_manager::encrypt_transaction_timestamp;
use human_money_core::services::crypto::{
    EphemeralKey, decode_bs58_fixed, derive_stealth_ephemeral_point, derive_stealth_secret_key,
    ed25519_pk_to_curve_point, ed25519_pub_to_x25519, encode_base64, encrypt_data,
    generate_ephemeral_x25519_keypair, get_ds_tag, get_hash, perform_diffie_hellman, sign_ed25519,
};
use human_money_core::services::l2_gateway::{
    calculate_l2_payload_hash_raw, derive_anchor_mig_signing_key, derive_challenge_tag_bytes,
    extract_layer2_voucher_id, privacy_guard_commitment,
};
use human_money_core::services::trap_manager::{generate_sst_trap, shard_from_witness};
use human_money_core::services::utils::{
    add_iso8601_duration, parse_timestamp_ms, round_up_date, set_mock_time, to_canonical_json,
};
use human_money_core::services::voucher_validation::{StandardRegistry, ValidationPipeline};
use human_money_core::test_utils::{
    ACTORS, FREETALER_STANDARD, create_voucher_for_manipulation, derive_holder_key,
    generate_signed_standard_toml, setup_in_memory_wallet, setup_service_with_profile,
};
use human_money_core::wallet::coin_selection::{rank_vouchers_with_context, score_voucher};
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::routing_memory::RoutingMemoryStore;
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use humoco_proto::{
    AnchorAuthority, NominatedBy, ServerEntry, derive_bucket, derive_slot, encode_quarter,
};
use rust_decimal_macros::dec;
use tempfile::tempdir;

struct MockTimeGuard;
impl Drop for MockTimeGuard {
    fn drop(&mut self) {
        set_mock_time(None);
    }
}

fn freetaler_toml_map() -> HashMap<String, String> {
    let toml = generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
    HashMap::from([(FREETALER_STANDARD.0.immutable.identity.uuid.clone(), toml)])
}

fn append_flexible_transfer_hop(
    voucher: &mut Voucher,
    sender: &UserIdentity,
    sender_eph: &EphemeralKey,
    recipient: &UserIdentity,
    amount_str: &str,
    t_time: String,
) -> EphemeralKey {
    let last_tx = voucher.transactions.last().unwrap().clone();
    let prev_hash = get_hash(to_canonical_json(&last_tx).unwrap());
    let sender_ephemeral_pub = bs58::encode(sender_eph.verifying_key().to_bytes()).into_string();

    let mut recipient_seed = [0u8; 32];
    recipient_seed[0..8].copy_from_slice(&(voucher.transactions.len() as u64).to_le_bytes());
    recipient_seed[8] = 0x5A;
    let recipient_ed_pk = recipient.public_key;
    let p_eph = derive_stealth_ephemeral_point(&recipient_ed_pk, &recipient_seed).unwrap();
    let receiver_ephemeral_pub_hash = Some(get_hash(p_eph.compress().as_bytes()));

    let ds_tag = get_ds_tag(&prev_hash, &sender_ephemeral_pub).unwrap();
    let eph_pub_32 =
        decode_bs58_fixed::<32>(&sender_ephemeral_pub, "sender_ephemeral_pub").unwrap();

    let mut new_tx = Transaction {
        t_id: String::new(),
        prev_hash: prev_hash.clone(),
        t_type: "transfer".to_string(),
        t_time: t_time.clone(),
        sender_id: Some(sender.user_id.clone()),
        recipient_id: ANONYMOUS_ID.to_string(),
        amount: amount_str.to_string(),
        sender_remaining_amount: None,
        receiver_ephemeral_pub_hash,
        sender_ephemeral_pub: Some(sender_ephemeral_pub.clone()),
        privacy_guard: None,
        trap_data: None,
        layer2_signature: None,
        deletable_at: None,
        change_ephemeral_pub_hash: None,
        sender_identity_signature: None,
    };
    new_tx.t_id = get_hash(to_canonical_json(&new_tx).unwrap());

    let (_, sst_witness) = generate_sst_trap(
        &sender.signing_key,
        &ds_tag,
        &eph_pub_32,
        &new_tx.t_id,
        "",
        &sender_eph.input_seed().unwrap(),
    )
    .unwrap();

    let encoded_recipient_seed = bs58::encode(recipient_seed).into_string();
    let created_at_ms = parse_timestamp_ms(&t_time).unwrap();
    let payload = RecipientPayload {
        sender_permanent_did: sender.user_id.clone(),
        target_prefix: recipient.user_id.split(':').next().unwrap().to_string(),
        timestamp: created_at_ms / 1000,
        next_key_seed: encoded_recipient_seed,
        trap_k_point: Some(sst_witness.k_trap.clone()),
        dleq_c: Some(sst_witness.dleq_c.clone()),
        dleq_s: Some(sst_witness.dleq_s.clone()),
        input_key_seed: Some(sst_witness.input_seed.clone()),
        trap_r_sig: Some(sst_witness.r_sig.clone()),
        trap_s_sig: Some(sst_witness.s_sig.clone()),
        trap_m_r: Some(sst_witness.m_r.clone()),
        trap_m_s: Some(sst_witness.m_s.clone()),
    };
    let (epk, esk) = generate_ephemeral_x25519_keypair();
    let rec_x_pk = ed25519_pub_to_x25519(&recipient_ed_pk);
    let shared = perform_diffie_hellman(esk, &rec_x_pk, &recipient.user_id).unwrap();
    let enc = encrypt_data(&shared, to_canonical_json(&payload).unwrap().as_bytes()).unwrap();
    let mut pg = Vec::with_capacity(32 + enc.len());
    pg.extend_from_slice(epk.as_bytes());
    pg.extend_from_slice(&enc);
    new_tx.privacy_guard = Some(encode_base64(&pg));

    let guard_hash = privacy_guard_commitment(new_tx.privacy_guard.as_deref());
    let id_point = ed25519_pk_to_curve_point(&sender.public_key).unwrap();
    new_tx.trap_data = Some(
        shard_from_witness(
            &sst_witness,
            &id_point,
            &ds_tag,
            &eph_pub_32,
            &new_tx.t_id,
            &guard_hash,
        )
        .unwrap(),
    );

    let t_id_32 = decode_bs58_fixed::<32>(&new_tx.t_id, "t_id").unwrap();
    let enc_ts = encrypt_transaction_timestamp(&new_tx).unwrap();
    let l2_vid = extract_layer2_voucher_id(voucher).unwrap();
    let trap = new_tx.trap_data.as_ref().unwrap();
    let payload_hash = calculate_l2_payload_hash_raw(
        &l2_vid,
        &ds_tag,
        &t_id_32,
        &eph_pub_32,
        &trap.trap_r,
        &trap.trap_s,
        enc_ts,
        created_at_ms,
        new_tx.deletable_at.as_deref(),
        &guard_hash,
    );
    new_tx.layer2_signature =
        Some(bs58::encode(sender_eph.sign(&payload_hash).to_bytes()).into_string());
    new_tx.sender_identity_signature =
        Some(bs58::encode(sign_ed25519(&sender.signing_key, &t_id_32).to_bytes()).into_string());

    voucher.transactions.push(new_tx);

    let (x_eph, p_eph2, vk) =
        derive_stealth_secret_key(&recipient.signing_key, &recipient_seed).unwrap();
    EphemeralKey::Stealth {
        secret_scalar: x_eph,
        public_point: p_eph2,
        verifying_key: vk,
        input_seed: recipient_seed,
    }
}

fn build_test_committee(
    creator_mig_pub: [u8; 32],
    server_keys: &[SigningKey; 3],
    retain_until_quarter: u16,
) -> (AnchorManifest, Vec<GenesisTicket>, [u8; 32]) {
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            ServerEntry {
                write_url: "https://s1.example/sync.php".into(),
                read_url: "https://s1.example/locks".into(),
                admin_pub: server_keys[0].verifying_key().to_bytes(),
                lock_pub: server_keys[0].verifying_key().to_bytes(),
                nominated_by: NominatedBy::Creator,
            },
            ServerEntry {
                write_url: "https://s2.example/sync.php".into(),
                read_url: "https://s2.example/locks".into(),
                admin_pub: server_keys[1].verifying_key().to_bytes(),
                lock_pub: server_keys[1].verifying_key().to_bytes(),
                nominated_by: NominatedBy::Guarantor(0),
            },
            ServerEntry {
                write_url: "https://s3.example/sync.php".into(),
                read_url: "https://s3.example/locks".into(),
                admin_pub: server_keys[2].verifying_key().to_bytes(),
                lock_pub: server_keys[2].verifying_key().to_bytes(),
                nominated_by: NominatedBy::Guarantor(0),
            },
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub,
            guarantor_mig_pubs: vec![SigningKey::from_bytes(&[99; 32]).verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let tickets = server_keys
        .iter()
        .map(|sk| {
            let mut ticket = GenesisTicket {
                anchor_id,
                retain_until_quarter,
                issued_at: 1_760_000_000,
                lock_pub: sk.verifying_key().to_bytes(),
                sig: [0; 64],
            };
            ticket.sig = sk.sign(&ticket.digest()).to_bytes();
            ticket
        })
        .collect();
    (manifest, tickets, anchor_id)
}

// ===========================================================================
// S04-F1: Panic-free ISO 8601 duration parsing, date arithmetic & rounding
// ===========================================================================

#[test]
fn s04_f1_duration_and_rounding_reject_utf8_signs_and_overflows_without_panicking() {
    let dt = Utc.with_ymd_and_hms(2026, 5, 15, 10, 30, 0).unwrap();

    // 1. Multi-byte UTF-8 trailing characters must not panic on split_at; '+' sign must be rejected.
    for bad in ["P1ä", "P€", "P+1Y", "P+10D"] {
        let res = std::panic::catch_unwind(|| add_iso8601_duration(dt, bad));
        assert!(
            matches!(res, Ok(Err(_))),
            "S04-F1 FAIL: add_iso8601_duration({bad:?}) must return Ok(Err(_)) without panicking; got {:?}",
            res
        );
    }

    // 2. Out-of-range year / day / month overflows must fail closed cleanly, never panic.
    for huge in [
        "P300000Y",
        "P2147483647Y",
        "P100000000D",
        "P4294967295D",
        "P4294967295M",
    ] {
        let res = std::panic::catch_unwind(|| add_iso8601_duration(dt, huge));
        assert!(
            matches!(res, Ok(Err(_))),
            "S04-F1 FAIL: add_iso8601_duration({huge:?}) must return Ok(Err(_)) without panicking; got {:?}",
            res
        );
    }

    // 3. December in DateTime<Utc>::MAX_UTC year + P0M must succeed without overflowing next_year.
    let max_dt = chrono::DateTime::<Utc>::MAX_UTC;
    let max_year = max_dt.year();
    let dec_max = Utc.with_ymd_and_hms(max_year, 12, 15, 0, 0, 0).unwrap();
    let res_p0m = add_iso8601_duration(dec_max, "P0M");
    assert_eq!(
        res_p0m.expect("S04-F1 FAIL: MAX_UTC-year-12-15 + P0M must succeed"),
        dec_max
    );

    // 4. round_up_date on max year December for all supported intervals must return
    //    <max_year>-12-31T23:59:59.999999999Z without panicking on next_year.
    let expected_max_eoy = Utc
        .with_ymd_and_hms(max_year, 12, 31, 23, 59, 59)
        .unwrap()
        .checked_add_signed(chrono::Duration::nanoseconds(999_999_999))
        .unwrap();
    for unit in ["P1D", "P1M", "P3M", "P6M", "P1Y"] {
        let res = std::panic::catch_unwind(|| round_up_date(dec_max, unit));
        assert!(
            res.is_ok(),
            "S04-F1 FAIL: round_up_date(max-year-12-15, {unit:?}) panicked: {:?}",
            res
        );
        let rounded = res.unwrap().expect("rounding in max year must succeed");
        if unit == "P1D" {
            assert_eq!(
                rounded,
                Utc.with_ymd_and_hms(max_year, 12, 15, 23, 59, 59)
                    .unwrap()
                    .checked_add_signed(chrono::Duration::nanoseconds(999_999_999))
                    .unwrap()
            );
        } else {
            assert_eq!(rounded, expected_max_eoy);
        }
    }
}

// ===========================================================================
// S04-F2: Issuance firewall Option::eq, consolidation off-by-one, mock-time
//         expired-issuance auto_redeem, and fail-closed deletable_at
// ===========================================================================

#[test]
fn s04_f2_issuance_firewall_rejects_malformed_option_eq_and_deletable_at_fails_closed() {
    let (standard, std_hash) = &*FREETALER_STANDARD;
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;

    let mut voucher = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "50.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".to_string()),
            ..Default::default()
        },
    )
    .expect("valid freetaler voucher creation");

    // 1. Both IDs carry colons and fail DID parsing (None == None previously returned true).
    voucher.valid_until = "2020-01-01T00:00:00.000000Z".to_string();
    voucher.creator_profile.id = Some("bad:1".to_string());
    let fw_res = voucher.validate_issuance_firewall(standard, "bad:2", &bob.user_id);
    assert!(
        fw_res.is_ok(),
        "S04-F2 FAIL: two distinct malformed colon IDs falsely matched as creator via Option::eq: {:?}",
        fw_res
    );

    // 2. Malformed server_history_retention must fail closed instead of dropping deletable_at.
    let mut bad_ret_std = standard.clone();
    bad_ret_std.mutable.app_config.server_history_retention = Some("INVALID".to_string());
    let create_res = Voucher::create(
        alice,
        &bad_ret_std,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "50.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".to_string()),
            ..Default::default()
        },
    );
    assert!(
        create_res.is_err(),
        "S04-F2 FAIL: invalid server_history_retention silently produced deletable_at: {:?}",
        create_res
            .ok()
            .and_then(|v| v.transactions[0].deletable_at.clone())
    );
}

#[test]
fn s04_f2_consolidation_zone_hop_512_and_mock_time_expired_issuance_auto_redeem() {
    let _guard = MockTimeGuard;
    human_money_core::set_signature_bypass(false);

    let (standard, std_hash) = &*FREETALER_STANDARD;
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let charlie = &ACTORS.charlie.identity;
    let registry = StandardRegistry::from_definitions(&HashMap::from([(
        standard.immutable.identity.uuid.clone(),
        standard.clone(),
    )]))
    .unwrap();

    // --- Part A: Consolidation zone off-by-one at transactions.len() == 512 ---
    let base_time = Utc::now() - Duration::seconds(600);
    set_mock_time(Some(
        base_time.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    ));
    let mut voucher = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "100.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let mut holder_key = derive_holder_key(&voucher, &alice.signing_key);
    let mut current_holder = alice;
    for idx in 1..512usize {
        let next_holder = if idx % 2 == 1 { bob } else { charlie };
        let ts = (base_time + Duration::seconds(idx as i64))
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        holder_key = append_flexible_transfer_hop(
            &mut voucher,
            current_holder,
            &holder_key,
            next_holder,
            "100.00",
            ts,
        );
        current_holder = next_holder;
    }
    assert_eq!(voucher.transactions.len(), 512);
    set_mock_time(Some(
        (base_time + Duration::seconds(520)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    ));

    // At len == 512 (next tx index == 512 == CONSOLIDATION_ZONE_THRESHOLD), returning to creator
    // MUST auto-select "redeem" and pass ValidationPipeline.
    let (redeemed_512, _) = voucher
        .create_transaction(
            standard,
            &current_holder.user_id,
            &current_holder.signing_key,
            &holder_key,
            &alice.user_id,
            "100.00",
            Some(false),
        )
        .expect("hop 512 return to creator must build cleanly");
    assert_eq!(
        redeemed_512.transactions.last().unwrap().t_type,
        "redeem",
        "S04-F2 FAIL: tx index 512 back to creator must auto-select 'redeem'"
    );
    let bundle_512 = TransactionBundle {
        sender_id: current_holder.user_id.clone(),
        recipient_id: alice.user_id.clone(),
        vouchers: vec![redeemed_512],
        ..Default::default()
    };
    ValidationPipeline::validate_incoming_bundle(&bundle_512, alice, &registry, None, 0, false)
        .expect("hop 512 auto-redeem must pass ValidationPipeline");

    // --- Part B: Mock-time expired issuance consistency ---
    // P1Y validity from now, then mock time to 15 days before valid_until (< P1M minimum).
    let t0 = Utc::now();
    set_mock_time(Some(
        t0.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    ));
    let v_exp = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "100.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".to_string()),
            ..Default::default()
        },
    )
    .unwrap();
    let alice_eph = derive_holder_key(&v_exp, &alice.signing_key);
    set_mock_time(Some(
        (t0 + Duration::seconds(1)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    ));
    let (mut v_at_bob, bob_sec) = v_exp
        .create_transaction(
            standard,
            &alice.user_id,
            &alice.signing_key,
            &alice_eph,
            &bob.user_id,
            "100.00",
            Some(false),
        )
        .unwrap();
    let bob_seed: [u8; 32] = bs58::decode(&bob_sec.recipient_seed)
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap();
    let (bx, bp, bvk) = derive_stealth_secret_key(&bob.signing_key, &bob_seed).unwrap();
    let bob_eph = EphemeralKey::Stealth {
        secret_scalar: bx,
        public_point: bp,
        verifying_key: bvk,
        input_seed: bob_seed,
    };

    let vu_dt = chrono::DateTime::parse_from_rfc3339(&v_at_bob.valid_until)
        .unwrap()
        .with_timezone(&Utc);
    let t1 = vu_dt - Duration::days(15);
    set_mock_time(Some(
        t1.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    ));
    let (returned, _) = v_at_bob
        .create_transaction(
            standard,
            &bob.user_id,
            &bob.signing_key,
            &bob_eph,
            &alice.user_id,
            "100.00",
            Some(false),
        )
        .expect("return to creator in mock time must succeed");
    assert_eq!(
        returned.transactions.last().unwrap().t_type,
        "redeem",
        "S04-F2 FAIL: mock-time expired issuance must auto-select 'redeem'"
    );
    v_at_bob = returned;
    let bundle_exp = TransactionBundle {
        sender_id: bob.user_id.clone(),
        recipient_id: alice.user_id.clone(),
        vouchers: vec![v_at_bob],
        ..Default::default()
    };
    ValidationPipeline::validate_incoming_bundle(&bundle_exp, alice, &registry, None, 0, false)
        .expect("mock-time expired-issuance auto-redeem must pass ValidationPipeline");
}

// ===========================================================================
// S04-F3: process_bundle_with_registry_inner DetachedSignature size cap,
//         AUDIT-W4-WC-003 Endorsed->Active block, and fatal validation rollback
// ===========================================================================

#[test]
fn s04_f3_process_bundle_detached_signature_enforces_size_cap_w4_wc_003_and_fatal_rollback() {
    human_money_core::set_signature_bypass(false);

    let (standard, std_hash) = &*FREETALER_STANDARD;
    let standards_toml = freetaler_toml_map();
    let standards_map =
        HashMap::from([(standard.immutable.identity.uuid.clone(), standard.clone())]);

    let minter = &ACTORS.bob.identity;
    let victim = &ACTORS.alice.identity;
    let third_signer = &ACTORS.charlie.identity;
    let pw = "s04-f3-password";

    // 1. Size cap check BEFORE JSON deserialization on process_encrypted_transaction_bundle.
    let mut wallet_only = setup_in_memory_wallet(victim);
    let mut oversized = vec![b' '; MAX_CONTAINER_BYTES + 1];
    oversized[0] = b'{';
    let size_err = wallet_only
        .process_encrypted_transaction_bundle(victim, &oversized, None, &standards_map)
        .expect_err("oversized payload must be rejected");
    assert!(
        matches!(
            &size_err,
            VoucherCoreError::Validation(ValidationError::InvalidTransaction(msg))
                if msg.contains("maximum") || msg.contains("size")
        ),
        "S04-F3 FAIL: expected explicit size-cap rejection before serde, got {:?}",
        size_err
    );

    // 2. AUDIT-W4-WC-003 via AppService::receive_bundle and direct Wallet call:
    //    Victim endorses minter's voucher (Endorsed). Attacker delivers DetachedSignature via receive_bundle.
    let dir = tempdir().unwrap();
    let (mut app_victim, _) = setup_service_with_profile(dir.path(), &ACTORS.alice, "Victim", pw);
    let victim_did = app_victim
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let phantom = create_voucher_for_manipulation(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(minter.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".to_string()),
            ..Default::default()
        },
        standard,
        std_hash,
        &minter.signing_key,
    );

    let sign_req = SecureContainer::seal(
        minter,
        &ContainerConfig::TargetDid(victim_did.clone(), PrivacyMode::TrialDecryption),
        to_canonical_json(&phantom).unwrap().as_bytes(),
        PayloadType::VoucherForSigning,
    )
    .unwrap();
    let preview = app_victim
        .open_voucher_signing_request(&serde_json::to_vec(&sign_req).unwrap(), None)
        .unwrap();
    assert_eq!(preview.voucher_id, phantom.voucher_id);
    app_victim
        .create_detached_signature_response_bundle(
            &phantom,
            "guarantor",
            false,
            ContainerConfig::TargetDid(minter.user_id.clone(), PrivacyMode::TrialDecryption),
            Some(pw),
        )
        .unwrap();

    // Build an honestly-signed third-party guarantor DetachedSignature for the same voucher_id.
    let sig_data = DetachedSignature::Signature(VoucherSignature {
        voucher_id: phantom.voucher_id.clone(),
        signer_id: third_signer.user_id.clone(),
        role: "guarantor".to_string(),
        ..Default::default()
    });
    let signed_sig = sig_data
        .complete_and_sign(
            third_signer,
            None,
            &phantom.voucher_id,
            &phantom.transactions[0].t_id,
        )
        .unwrap();
    let detached_container = SecureContainer::seal(
        third_signer,
        &ContainerConfig::TargetDid(victim_did.clone(), PrivacyMode::TrialDecryption),
        to_canonical_json(&signed_sig).unwrap().as_bytes(),
        PayloadType::DetachedSignature,
    )
    .unwrap();
    let detached_bytes = serde_json::to_vec(&detached_container).unwrap();

    // Test direct Wallet::process_encrypted_transaction_bundle on cloned wallet first.
    let mut direct_wallet = app_victim.get_wallet_for_test().unwrap().clone();
    let direct_res = direct_wallet.process_encrypted_transaction_bundle(
        victim,
        &detached_bytes,
        None,
        &standards_map,
    );
    assert!(direct_res.is_ok());
    let direct_inst = direct_wallet
        .voucher_store
        .vouchers
        .values()
        .find(|i| i.voucher.voucher_id == phantom.voucher_id)
        .unwrap();
    assert!(
        matches!(direct_inst.status, VoucherStatus::Endorsed { .. }),
        "S04-F3 FAIL: direct Wallet::process_encrypted_transaction_bundle flipped Endorsed to {:?}",
        direct_inst.status
    );

    // Test AppService::receive_bundle path as well.
    app_victim
        .receive_bundle(&detached_bytes, &standards_toml, None, Some(pw), false)
        .unwrap();
    let app_inst = app_victim
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .values()
                .find(|i| i.voucher.voucher_id == phantom.voucher_id)
                .cloned()
        })
        .unwrap()
        .unwrap();
    assert!(
        matches!(app_inst.status, VoucherStatus::Endorsed { .. }),
        "S04-F3 FAIL: AppService::receive_bundle flipped Endorsed to {:?}",
        app_inst.status
    );

    // 3. Fatal validation error (DuplicateIdentityDetected: creator signing again as guarantor)
    //    on receive_bundle must return Err and roll back.
    let sig_count_before = app_inst.voucher.signatures.len();
    let mut bad_sig = VoucherSignature {
        voucher_id: phantom.voucher_id.clone(),
        signer_id: minter.user_id.clone(),
        role: "guarantor".to_string(),
        ..Default::default()
    };
    bad_sig.signature_id = bad_sig
        .calculate_signature_id(&phantom.transactions[0].t_id)
        .unwrap();
    let bad_detached = DetachedSignature::Signature(bad_sig)
        .complete_and_sign(
            minter,
            None,
            &phantom.voucher_id,
            &phantom.transactions[0].t_id,
        )
        .unwrap();
    let bad_container = SecureContainer::seal(
        minter,
        &ContainerConfig::TargetDid(victim_did, PrivacyMode::TrialDecryption),
        to_canonical_json(&bad_detached).unwrap().as_bytes(),
        PayloadType::DetachedSignature,
    )
    .unwrap();
    let bad_err = app_victim
        .receive_bundle(
            &serde_json::to_vec(&bad_container).unwrap(),
            &standards_toml,
            None,
            Some(pw),
            false,
        )
        .expect_err("fatal invalid role in DetachedSignature must fail closed");
    let _ = bad_err;
    let sig_count_after = app_victim
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .values()
                .find(|i| i.voucher.voucher_id == phantom.voucher_id)
                .unwrap()
                .voucher
                .signatures
                .len()
        })
        .unwrap();
    assert_eq!(
        sig_count_after, sig_count_before,
        "S04-F3 FAIL: fatal DetachedSignature was not rolled back"
    );
}

// ===========================================================================
// S04-F4: DeadQuorumSwap `swap:<old_voucher_id>` equivalence & status guards
// ===========================================================================

#[test]
fn s04_f4_swap_auto_archive_blocks_dust_test_same_anchor_offline_and_quarantined_wipes() {
    human_money_core::set_signature_bypass(false);

    let (standard, std_hash) = &*FREETALER_STANDARD;
    let standards_map =
        HashMap::from([(standard.immutable.identity.uuid.clone(), standard.clone())]);

    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;

    let anchor_old = [0x11; 32];
    let anchor_new = [0x22; 32];

    // Helper: mint & transfer a voucher from Alice -> Bob as an encrypted container bytes.
    let make_creator_bundle = |amount: &str,
                               is_test: bool,
                               anchor: Option<[u8; 32]>,
                               notes: Option<String>|
     -> (Voucher, Vec<u8>) {
        let mut alice_wallet = setup_in_memory_wallet(alice);
        let v = Voucher::create(
            alice,
            standard,
            std_hash,
            NewVoucherData {
                nominal_value: ValueDefinition {
                    amount: amount.to_string(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".to_string()),
                non_redeemable_test_voucher: is_test,
                layer2_anchor: anchor,
                ..Default::default()
            },
        )
        .unwrap();
        let lid = format!("alice-{}", v.voucher_id);
        alice_wallet.add_voucher_instance(lid.clone(), v.clone(), VoucherStatus::Active);
        let res = alice_wallet
            .execute_multi_transfer_and_bundle(
                alice,
                &standards_map,
                MultiTransferRequest {
                    recipient_id: bob.user_id.clone(),
                    sources: vec![SourceTransfer {
                        local_instance_id: lid,
                        amount_to_send: amount.to_string(),
                    }],
                    notes,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                None,
            )
            .unwrap();
        (v, res.bundle_bytes)
    };

    // Build Bob's initial wallet containing 3 vouchers from Alice.
    let mut bob_wallet = setup_in_memory_wallet(bob);
    let (v_real, b_real) = make_creator_bundle("100.00", false, Some(anchor_old), None);
    let (v_off, b_off) = make_creator_bundle("100.00", false, None, None);
    let (v_quar, b_quar) = make_creator_bundle("100.00", false, Some(anchor_old), None);

    let r1 = bob_wallet
        .process_encrypted_transaction_bundle(bob, &b_real, None, &standards_map)
        .unwrap();
    let r2 = bob_wallet
        .process_encrypted_transaction_bundle(bob, &b_off, None, &standards_map)
        .unwrap();
    let r3 = bob_wallet
        .process_encrypted_transaction_bundle(bob, &b_quar, None, &standards_map)
        .unwrap();
    let lid_real = r1.involved_vouchers[0].clone();
    let lid_off = r2.involved_vouchers[0].clone();
    let lid_quar = r3.involved_vouchers[0].clone();
    bob_wallet.update_voucher_status(
        &lid_quar,
        VoucherStatus::Quarantined {
            reason: "double spend evidence".into(),
        },
    );

    // Attack 1: 0.01 dust voucher on new anchor targeting v_real.
    let (_, b_dust) = make_creator_bundle(
        "0.01",
        false,
        Some(anchor_new),
        Some(format!("swap:{}", v_real.voucher_id)),
    );
    bob_wallet
        .process_encrypted_transaction_bundle(bob, &b_dust, None, &standards_map)
        .unwrap();
    assert_eq!(
        bob_wallet.get_voucher_instance(&lid_real).unwrap().status,
        VoucherStatus::Active,
        "S04-F4 FAIL: 0.01 dust swap archived 100.00 voucher"
    );

    // Attack 2: 100.00 non_redeemable_test_voucher targeting v_real.
    let (_, b_test) = make_creator_bundle(
        "100.00",
        true,
        Some(anchor_new),
        Some(format!("swap:{}", v_real.voucher_id)),
    );
    bob_wallet
        .process_encrypted_transaction_bundle(bob, &b_test, None, &standards_map)
        .unwrap();
    assert_eq!(
        bob_wallet.get_voucher_instance(&lid_real).unwrap().status,
        VoucherStatus::Active,
        "S04-F4 FAIL: test-voucher swap archived real voucher"
    );

    // Attack 3: 100.00 real voucher on the SAME anchor targeting v_real.
    let (_, b_same) = make_creator_bundle(
        "100.00",
        false,
        Some(anchor_old),
        Some(format!("swap:{}", v_real.voucher_id)),
    );
    bob_wallet
        .process_encrypted_transaction_bundle(bob, &b_same, None, &standards_map)
        .unwrap();
    assert_eq!(
        bob_wallet.get_voucher_instance(&lid_real).unwrap().status,
        VoucherStatus::Active,
        "S04-F4 FAIL: same-anchor swap archived old voucher"
    );

    // Attack 4: 100.00 real voucher targeting offline (layer2_anchor == None) voucher.
    let (_, b_offline_target) = make_creator_bundle(
        "100.00",
        false,
        Some(anchor_new),
        Some(format!("swap:{}", v_off.voucher_id)),
    );
    bob_wallet
        .process_encrypted_transaction_bundle(bob, &b_offline_target, None, &standards_map)
        .unwrap();
    assert_eq!(
        bob_wallet.get_voucher_instance(&lid_off).unwrap().status,
        VoucherStatus::Active,
        "S04-F4 FAIL: swap archived offline voucher"
    );

    // Attack 5: 100.00 real voucher targeting Quarantined voucher.
    let (_, b_quar_target) = make_creator_bundle(
        "100.00",
        false,
        Some(anchor_new),
        Some(format!("swap:{}", v_quar.voucher_id)),
    );
    bob_wallet
        .process_encrypted_transaction_bundle(bob, &b_quar_target, None, &standards_map)
        .unwrap();
    assert!(
        matches!(
            bob_wallet.get_voucher_instance(&lid_quar).unwrap().status,
            VoucherStatus::Quarantined { .. }
        ),
        "S04-F4 FAIL: swap wiped Quarantined status"
    );

    // Control: valid 100.00 real replacement on distinct anchor archives lid_real.
    let (_, b_legit) = make_creator_bundle(
        "100.00",
        false,
        Some(anchor_new),
        Some(format!("swap:{}", v_real.voucher_id)),
    );
    bob_wallet
        .process_encrypted_transaction_bundle(bob, &b_legit, None, &standards_map)
        .unwrap();
    assert_eq!(
        bob_wallet.get_voucher_instance(&lid_real).unwrap().status,
        VoucherStatus::Archived,
        "valid replacement must still auto-archive old dead-anchor voucher"
    );
}

// ===========================================================================
// S04-F5: Heterogeneous multi-anchor bundles & slot-scoped QC storage
// ===========================================================================

#[test]
fn s04_f5_heterogeneous_multi_anchor_bundle_accepted_and_qcs_scoped_by_slot() {
    human_money_core::set_signature_bypass(false);

    let (standard, std_hash) = &*FREETALER_STANDARD;
    let standards_map =
        HashMap::from([(standard.immutable.identity.uuid.clone(), standard.clone())]);

    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;

    let srv_keys = [
        SigningKey::from_bytes(&[11; 32]),
        SigningKey::from_bytes(&[12; 32]),
        SigningKey::from_bytes(&[13; 32]),
    ];
    let mig_pub = derive_anchor_mig_signing_key(alice, b"s04-f5-nonce")
        .unwrap()
        .verifying_key()
        .to_bytes();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let (manifest_a, tickets_a, anchor_a) = build_test_committee(mig_pub, &srv_keys, retain_q);

    // 1. Mixed anchored + offline bundle from Alice -> Bob MUST be accepted.
    let mut alice_w = setup_in_memory_wallet(alice);
    alice_w
        .profile
        .l2_anchor_manifests
        .insert(hex::encode(anchor_a), manifest_a.clone());
    alice_w
        .profile
        .l2_genesis_tickets
        .insert(hex::encode(anchor_a), tickets_a.clone());

    let v_anchored = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "50.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            layer2_anchor: Some(anchor_a),
            ..Default::default()
        },
    )
    .unwrap();
    let v_offline = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "50.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            layer2_anchor: None,
            ..Default::default()
        },
    )
    .unwrap();
    let lid_a = format!("a-{}", v_anchored.voucher_id);
    let lid_off = format!("o-{}", v_offline.voucher_id);
    alice_w.add_voucher_instance(lid_a.clone(), v_anchored.clone(), VoucherStatus::Active);
    alice_w.add_voucher_instance(lid_off.clone(), v_offline.clone(), VoucherStatus::Active);

    let mixed_res = alice_w
        .execute_multi_transfer_and_bundle(
            alice,
            &standards_map,
            MultiTransferRequest {
                recipient_id: bob.user_id.clone(),
                sources: vec![
                    SourceTransfer {
                        local_instance_id: lid_a,
                        amount_to_send: "50.00".into(),
                    },
                    SourceTransfer {
                        local_instance_id: lid_off,
                        amount_to_send: "50.00".into(),
                    },
                ],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .unwrap();

    let mut bob_w = setup_in_memory_wallet(bob);
    let recv_mixed = bob_w
        .process_encrypted_transaction_bundle(bob, &mixed_res.bundle_bytes, None, &standards_map)
        .expect("S04-F5 FAIL: mixed anchored + offline multi-voucher bundle must be accepted");
    assert_eq!(recv_mixed.involved_vouchers.len(), 2);

    // 2. Two same-anchor vouchers: a QC for v1a must NOT leak into v1b's l2_quorum_certificates.
    let mut alice_w2 = setup_in_memory_wallet(alice);
    alice_w2
        .profile
        .l2_anchor_manifests
        .insert(hex::encode(anchor_a), manifest_a.clone());
    alice_w2
        .profile
        .l2_genesis_tickets
        .insert(hex::encode(anchor_a), tickets_a);

    let v1a = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "25.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            layer2_anchor: Some(anchor_a),
            ..Default::default()
        },
    )
    .unwrap();
    let v1b = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "25.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            layer2_anchor: Some(anchor_a),
            ..Default::default()
        },
    )
    .unwrap();
    let v1a_init = v1a.transactions[0].t_id.clone();
    let v1b_init = v1b.transactions[0].t_id.clone();
    let lid_1a = format!("1a-{}", v1a.voucher_id);
    let lid_1b = format!("1b-{}", v1b.voucher_id);
    alice_w2.add_voucher_instance(lid_1a.clone(), v1a, VoucherStatus::Active);
    alice_w2.add_voucher_instance(lid_1b.clone(), v1b, VoucherStatus::Active);

    let res_same = alice_w2
        .execute_multi_transfer_and_bundle(
            alice,
            &standards_map,
            MultiTransferRequest {
                recipient_id: bob.user_id.clone(),
                sources: vec![
                    SourceTransfer {
                        local_instance_id: lid_1a.clone(),
                        amount_to_send: "25.00".into(),
                    },
                    SourceTransfer {
                        local_instance_id: lid_1b,
                        amount_to_send: "25.00".into(),
                    },
                ],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .unwrap();

    // Build a valid QuorumCertificate strictly for v1a's init slot.
    let mut bundle_obj = human_money_core::services::bundle_processor::open_and_verify_bundle(
        bob,
        &res_same.bundle_bytes,
    )
    .unwrap();
    let v1a_init_tx = &bundle_obj.vouchers[0].transactions[0];
    let v1a_slot = derive_slot(&anchor_a, &derive_challenge_tag_bytes(v1a_init_tx).unwrap());
    let child_lock = [0x33; 32];
    let eh = [0x44; 32];
    let receipts: Vec<LockReceipt> = srv_keys[..2]
        .iter()
        .map(|sk| {
            let lock_pub = sk.verifying_key().to_bytes();
            let mut r = LockReceipt {
                kind: LockReceiptKind::FirstWrite,
                lock_pub,
                bucket: derive_bucket(&anchor_a, &lock_pub),
                slot: v1a_slot,
                child_lock,
                entry_hash: eh,
                retain_until_quarter: retain_q,
                write_seq: 1,
                bucket_head: [0x22; 32],
                recipient_nonce: [0x51; 32],
                sig: [0; 64],
            };
            r.sig = sk.sign(&r.digest()).to_bytes();
            r
        })
        .collect();
    let qc_1a = QuorumCertificate {
        slot: v1a_slot,
        child_lock,
        receipts,
    };

    // Re-seal the bundle with only qc_1a attached.
    bundle_obj.quorum_certificates = vec![qc_1a];
    let re_sealed =
        human_money_core::services::bundle_processor::create_and_encrypt_bundle_with_sync_locks(
            alice,
            bundle_obj.vouchers,
            &bob.user_id,
            None,
            vec![],
            vec![],
            None,
            bundle_obj.causal_outputs,
            bundle_obj.anchor_manifests,
            bundle_obj.genesis_tickets,
            bundle_obj.root_mig_sigs,
            bundle_obj.quorum_certificates,
            None,
            None,
        )
        .unwrap()
        .0;

    let mut bob_w2 = setup_in_memory_wallet(bob);
    bob_w2
        .process_encrypted_transaction_bundle(bob, &re_sealed, None, &standards_map)
        .unwrap();
    assert_eq!(
        bob_w2
            .profile
            .l2_quorum_certificates
            .get(&v1a_init)
            .map(|v| v.len())
            .unwrap_or(0),
        1
    );
    assert!(
        bob_w2
            .profile
            .l2_quorum_certificates
            .get(&v1b_init)
            .is_none_or(|v| v.is_empty()),
        "S04-F5 FAIL: v1a's QC leaked into v1b's l2_quorum_certificates"
    );

    // 3. Control: unrelated manifest matching 0 vouchers in bundle must still be rejected.
    let (_manifest_c, _, _) = build_test_committee([0x77; 32], &srv_keys, retain_q);
    let mut foreign_manifest = _manifest_c;
    // Ensure distinct anchor_id by altering issued_at_ms
    foreign_manifest.issued_at_ms += 1;
    let foreign_anchor_hex = hex::encode(foreign_manifest.rev1_anchor_id().unwrap());
    let mut bundle_bad_m = human_money_core::services::bundle_processor::open_and_verify_bundle(
        bob,
        &mixed_res.bundle_bytes,
    )
    .unwrap();
    bundle_bad_m.anchor_manifests.clear();
    bundle_bad_m
        .anchor_manifests
        .insert(foreign_anchor_hex, foreign_manifest);
    let (bad_m_bytes, _) =
        human_money_core::services::bundle_processor::create_and_encrypt_bundle_with_sync_locks(
            alice,
            bundle_bad_m.vouchers,
            &bob.user_id,
            None,
            vec![],
            vec![],
            None,
            bundle_bad_m.causal_outputs,
            bundle_bad_m.anchor_manifests,
            vec![],
            Default::default(),
            vec![],
            None,
            None,
        )
        .unwrap();
    let mut bob_w3 = setup_in_memory_wallet(bob);
    let err_foreign = bob_w3
        .process_encrypted_transaction_bundle(bob, &bad_m_bytes, None, &standards_map)
        .expect_err("unrelated manifest matching 0 vouchers must fail");
    assert!(matches!(
        err_foreign,
        VoucherCoreError::Validation(ValidationError::SecurityViolation(_))
    ));
}

#[test]
fn s04_q5_multi_anchor_bundle_delivers_all_manifests_tickets_sigs_and_qcs() {
    use ed25519_dalek::{Signer, SigningKey};
    use human_money_core::services::l2_gateway::{
        derive_anchor_mig_signing_key, derive_challenge_tag_bytes, sign_root_mig_auth,
    };
    use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
    use humoco_proto::{derive_slot, encode_quarter};

    human_money_core::set_signature_bypass(false);

    let (standard, std_hash) = &*FREETALER_STANDARD;
    let std_uuid = standard.immutable.identity.uuid.clone();
    let standards_map = HashMap::from([(std_uuid.clone(), standard.clone())]);

    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;

    let srv_keys = [
        SigningKey::from_bytes(&[71u8; 32]),
        SigningKey::from_bytes(&[72u8; 32]),
        SigningKey::from_bytes(&[73u8; 32]),
    ];
    let retain_q = encode_quarter(2035, 4).unwrap();
    let mig_sk_a = derive_anchor_mig_signing_key(alice, b"s04-q5-a").unwrap();
    let mig_sk_b = derive_anchor_mig_signing_key(alice, b"s04-q5-b").unwrap();
    let (manifest_a, tickets_a, anchor_a) =
        build_test_committee(mig_sk_a.verifying_key().to_bytes(), &srv_keys, retain_q);
    let (mut manifest_b, _, _) =
        build_test_committee(mig_sk_b.verifying_key().to_bytes(), &srv_keys, retain_q);
    manifest_b.issued_at_ms += 1000;
    let anchor_b = manifest_b.rev1_anchor_id().unwrap();
    let tickets_b: Vec<humoco_proto::GenesisTicket> = srv_keys
        .iter()
        .map(|sk| {
            let mut t = humoco_proto::GenesisTicket {
                anchor_id: anchor_b,
                retain_until_quarter: retain_q,
                issued_at: manifest_b.issued_at_ms / 1000,
                lock_pub: sk.verifying_key().to_bytes(),
                sig: [0; 64],
            };
            t.sig = sk.sign(&t.digest()).to_bytes();
            t
        })
        .collect();

    let v_a = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "20.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            layer2_anchor: Some(anchor_a),
            ..Default::default()
        },
    )
    .unwrap();
    let v_b = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "30.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            layer2_anchor: Some(anchor_b),
            ..Default::default()
        },
    )
    .unwrap();

    let mut alice_w = setup_in_memory_wallet(alice);
    alice_w
        .profile
        .l2_anchor_manifests
        .insert(hex::encode(anchor_a), manifest_a.clone());
    alice_w
        .profile
        .l2_anchor_manifests
        .insert(hex::encode(anchor_b), manifest_b.clone());
    alice_w
        .profile
        .l2_genesis_tickets
        .insert(hex::encode(anchor_a), tickets_a.clone());
    alice_w
        .profile
        .l2_genesis_tickets
        .insert(hex::encode(anchor_b), tickets_b.clone());

    for (v, anchor, sk) in [(&v_a, anchor_a, &mig_sk_a), (&v_b, anchor_b, &mig_sk_b)] {
        let init = &v.transactions[0];
        let ds = derive_challenge_tag_bytes(init).unwrap();
        let root_slot = derive_slot(&anchor, &ds);
        let gen_pub: [u8; 32] = bs58::decode(init.sender_ephemeral_pub.as_deref().unwrap())
            .into_vec()
            .unwrap()
            .try_into()
            .unwrap();
        let sig = sign_root_mig_auth(sk, &anchor, &root_slot, &gen_pub);
        alice_w
            .profile
            .l2_root_mig_sigs
            .insert(init.t_id.clone(), hex::encode(sig));
    }

    let lid_a = format!("qa-{}", v_a.voucher_id);
    let lid_b = format!("qb-{}", v_b.voucher_id);
    alice_w.add_voucher_instance(lid_a.clone(), v_a.clone(), VoucherStatus::Active);
    alice_w.add_voucher_instance(lid_b.clone(), v_b.clone(), VoucherStatus::Active);

    let sent = alice_w
        .execute_multi_transfer_and_bundle(
            alice,
            &standards_map,
            MultiTransferRequest {
                recipient_id: bob.user_id.clone(),
                sources: vec![
                    SourceTransfer {
                        local_instance_id: lid_a,
                        amount_to_send: "20.00".into(),
                    },
                    SourceTransfer {
                        local_instance_id: lid_b,
                        amount_to_send: "30.00".into(),
                    },
                ],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .unwrap();

    let opened = human_money_core::services::bundle_processor::open_and_verify_bundle(
        bob,
        &sent.bundle_bytes,
    )
    .unwrap();
    assert_eq!(opened.anchor_manifest_for(&anchor_a), Some(&manifest_a));
    assert_eq!(opened.anchor_manifest_for(&anchor_b), Some(&manifest_b));
    assert!(opened.root_mig_sig_for(&v_a.transactions[0].t_id).is_some());
    assert!(opened.root_mig_sig_for(&v_b.transactions[0].t_id).is_some());

    let mut bob_w = setup_in_memory_wallet(bob);
    bob_w
        .process_encrypted_transaction_bundle(bob, &sent.bundle_bytes, None, &standards_map)
        .unwrap();
    assert!(
        bob_w
            .profile
            .l2_anchor_manifests
            .contains_key(&hex::encode(anchor_a))
    );
    assert!(
        bob_w
            .profile
            .l2_anchor_manifests
            .contains_key(&hex::encode(anchor_b))
    );
    assert!(
        bob_w
            .profile
            .l2_genesis_tickets
            .contains_key(&hex::encode(anchor_a))
    );
    assert!(
        bob_w
            .profile
            .l2_genesis_tickets
            .contains_key(&hex::encode(anchor_b))
    );
    assert!(
        bob_w
            .profile
            .l2_root_mig_sigs
            .contains_key(&v_a.transactions[0].t_id)
    );
    assert!(
        bob_w
            .profile
            .l2_root_mig_sigs
            .contains_key(&v_b.transactions[0].t_id)
    );
}

// ===========================================================================
// S04-F6: Coin selection spendability parity, boomerang fix & overflow guard
// ===========================================================================

#[test]
fn s04_f6_coin_selection_excludes_unspendable_vouchers_fixes_boomerang_and_overflow() {
    human_money_core::set_signature_bypass(false);

    let (standard, std_hash) = &*FREETALER_STANDARD;
    let std_uuid = standard.immutable.identity.uuid.clone();
    let standards_map = HashMap::from([(std_uuid.clone(), standard.clone())]);

    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let charlie = &ACTORS.charlie.identity;
    let mut wallet = setup_in_memory_wallet(alice);

    // 1. Overflow guard in score_voucher when chain_len = usize::MAX.
    let (_score, bd_max) = score_voucher(
        dec!(10),
        dec!(10),
        false,
        true,
        0,
        0.5,
        usize::MAX,
        &std_uuid,
        &bob.user_id,
    );
    assert_eq!(bd_max.s_chain, 500);

    // 2. Redeem and claim terminal vouchers stored as Active must be excluded.
    let mut v_redeem = Voucher::create(
        charlie,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            ..Default::default()
        },
    )
    .unwrap();
    v_redeem.transactions.push(Transaction {
        t_id: "tx-redeem-1".into(),
        t_type: "redeem".into(),
        t_time: Utc::now().to_rfc3339(),
        amount: "10.00".into(),
        ..Default::default()
    });
    wallet.add_voucher_instance("v_redeem".into(), v_redeem, VoucherStatus::Active);

    let mut v_claim = Voucher::create(
        charlie,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            ..Default::default()
        },
    )
    .unwrap();
    v_claim.transactions.push(Transaction {
        t_id: "tx-claim-1".into(),
        t_type: "claim".into(),
        t_time: Utc::now().to_rfc3339(),
        amount: "10.00".into(),
        ..Default::default()
    });
    wallet.add_voucher_instance("v_claim".into(), v_claim, VoucherStatus::Active);

    // 3. Blocking L2SendIntent + its split-change child must be excluded.
    let v_l2 = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            ..Default::default()
        },
    )
    .unwrap();
    wallet.add_voucher_instance("v_l2_blocked".into(), v_l2.clone(), VoucherStatus::Active);
    wallet.add_voucher_instance("v_l2_change".into(), v_l2, VoucherStatus::Active);
    let dummy_manifest = AnchorManifest {
        revision: 1,
        threshold: 1,
        servers: vec![],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: [1; 32],
            guarantor_mig_pubs: vec![],
        },
        migration_chain: vec![],
        issued_at_ms: 0,
        retain_until_quarter: 0,
    };
    wallet.profile.l2_send_intents.insert(
        "v_l2_blocked".into(),
        L2SendIntent {
            local_instance_id: "v_l2_blocked".into(),
            anchor_id: [1; 32],
            entries: vec![],
            manifest: dummy_manifest,
            genesis_tickets: vec![],
            transaction_bytes: vec![],
            created_at_ms: 0,
            root_valid_until_ms: 0,
            collected_receipts: vec![],
            created_change_local_id: Some("v_l2_change".into()),
            terminal_resolution: None,
        },
    );

    // 4. Unresolved Victim double-spend proof must exclude v_victim_conflict.
    let mut v_victim = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            ..Default::default()
        },
    )
    .unwrap();
    v_victim.transactions[0].t_id = "victim-conflicting-tx".into();
    wallet.add_voucher_instance("v_victim".into(), v_victim, VoucherStatus::Active);
    wallet.proof_store.proofs.insert(
        "proof-victim".into(),
        ProofStoreEntry {
            proof: ProofOfDoubleSpend {
                proof_id: "proof-victim".into(),
                offender_id: charlie.user_id.clone(),
                suspected_identity: None,
                fork_point_prev_hash: "prev".into(),
                conflicting_transactions: vec![Transaction {
                    t_id: "victim-conflicting-tx".into(),
                    ..Default::default()
                }],
                fingerprints: vec![],
                victim_witnesses: vec![],
                deletable_at: "2099-01-01T00:00:00Z".into(),
                reporter_id: alice.user_id.clone(),
                report_timestamp: "2026-01-01T00:00:00Z".into(),
                reporter_signature: "sig".into(),
                affected_voucher_name: None,
                voucher_standard_uuid: None,
                resolutions: None,
                non_redeemable_test_voucher: false,
            },
            local_override: false,
            local_note: None,
            conflict_role: ConflictRole::Victim,
        },
    );

    // 5. KnownOffender creator must be excluded.
    let v_offender_creator = Voucher::create(
        charlie,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            ..Default::default()
        },
    )
    .unwrap();
    wallet.add_voucher_instance(
        "v_offender_creator".into(),
        v_offender_creator,
        VoucherStatus::Active,
    );

    // 6. Future-locked last_tx.t_time and non-empty malformed valid_until must be excluded.
    let mut v_future = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            ..Default::default()
        },
    )
    .unwrap();
    v_future.transactions[0].t_time = (Utc::now() + Duration::days(30)).to_rfc3339();
    wallet.add_voucher_instance("v_future".into(), v_future, VoucherStatus::Active);

    let mut v_bad_vu = Voucher::create(
        alice,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            ..Default::default()
        },
    )
    .unwrap();
    v_bad_vu.valid_until = "not-a-valid-date".into();
    wallet.add_voucher_instance("v_bad_vu".into(), v_bad_vu, VoucherStatus::Active);

    // Ensure NONE of the 7 unspendable vouchers are ranked.
    let mem = RoutingMemoryStore::new();
    let ranked_none = rank_vouchers_with_context(
        &wallet,
        Some(alice),
        dec!(10),
        Some(&std_uuid),
        None,
        &bob.user_id,
        &mem,
        None,
    );
    assert!(
        ranked_none.is_empty(),
        "S04-F6 FAIL: unspendable vouchers leaked into ranking: {:?}",
        ranked_none
            .iter()
            .map(|r| &r.local_instance_id)
            .collect::<Vec<_>>()
    );

    // 7. Real Flexible voucher transferred from Bob -> Alice (has privacy_guard = Some(...) AND
    //    signed sender_id = Some(bob.user_id)) MUST trigger Boomerang (+10_000) when paying Bob.
    let mut bob_w = setup_in_memory_wallet(bob);
    let v_bob = Voucher::create(
        bob,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            ..Default::default()
        },
    )
    .unwrap();
    bob_w.add_voucher_instance("v_bob".into(), v_bob, VoucherStatus::Active);
    let b_bob = bob_w
        .execute_multi_transfer_and_bundle(
            bob,
            &standards_map,
            MultiTransferRequest {
                recipient_id: alice.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: "v_bob".into(),
                    amount_to_send: "10.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .unwrap();
    // Wait: let's also add one intermediate hop from Bob -> Alice after Charlie -> Bob so it's
    // non-creator Boomerang (creator == Charlie, sender == Bob) — note Charlie is KnownOffender in `wallet`,
    // so use a fresh wallet for Alice!
    let mut alice_clean = setup_in_memory_wallet(alice);
    let mut bob_clean = setup_in_memory_wallet(bob);
    // Let's have Alice create -> send to Bob? No, non-creator Boomerang: dave (or setup_voucher_with_one_tx)
    // Setup: test with Bob's transfer to Alice where creator_profile is Bob? No, in `is_creator_return` creator is Bob too.
    // To specifically test the non-creator Boomerang loop (`else` branch at line 392), mint with guarantor1 -> send to Bob -> send to Alice!
    let dave = &ACTORS.guarantor1.identity;
    let mut dave_w = setup_in_memory_wallet(dave);
    let v_dave = Voucher::create(
        dave,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            ..Default::default()
        },
    )
    .unwrap();
    dave_w.add_voucher_instance("v_dave".into(), v_dave, VoucherStatus::Active);
    let b_dave_bob = dave_w
        .execute_multi_transfer_and_bundle(
            dave,
            &standards_map,
            MultiTransferRequest {
                recipient_id: bob.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: "v_dave".into(),
                    amount_to_send: "10.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .unwrap();
    let recv_bob = bob_clean
        .process_encrypted_transaction_bundle(bob, &b_dave_bob.bundle_bytes, None, &standards_map)
        .unwrap();
    let b_bob_alice = bob_clean
        .execute_multi_transfer_and_bundle(
            bob,
            &standards_map,
            MultiTransferRequest {
                recipient_id: alice.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: recv_bob.involved_vouchers[0].clone(),
                    amount_to_send: "10.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .unwrap();
    alice_clean
        .process_encrypted_transaction_bundle(
            alice,
            &b_bob_alice.bundle_bytes,
            None,
            &standards_map,
        )
        .unwrap();
    let _ = b_bob;

    let ranked_boom = rank_vouchers_with_context(
        &alice_clean,
        Some(alice),
        dec!(10),
        Some(&std_uuid),
        None,
        &bob.user_id,
        &mem,
        None,
    );
    assert_eq!(ranked_boom.len(), 1);
    assert_eq!(
        ranked_boom[0].breakdown.s_boomerang, 10_000,
        "S04-F6 FAIL: non-creator Flexible voucher with privacy_guard skipped Boomerang loop"
    );
}
