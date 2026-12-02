//! Regression tests for every systemic vulnerability remediated in the `/audit-loop` pass
//! (Clusters 1–7).
//!
//! Run with:
//! `cargo nextest run --test security_audit_loop_regressions --offline`

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use chrono::{Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use human_money_core::MnemonicLanguage;
use human_money_core::app_service::AppService;
use human_money_core::app_service::checkout::CheckoutChallengeContext;
use human_money_core::error::{AppError, Error, ValidationError, VoucherCoreError, WalletError};
use human_money_core::models::conflict::{ConflictRole, ProofOfDoubleSpend, ProofStoreEntry};
use human_money_core::models::l2_intent::IntentTerminalResolution;
use human_money_core::models::layer2_api::{
    AnchorManifest, GenesisTicket, L2ProcessingOutcome, LockPubKey, LockReceipt, LockReceiptKind,
    ObservedSlotState, VoucherReconciliationResult,
};
use human_money_core::models::profile::{PublicProfile, TransactionBundleHeader};
use human_money_core::models::seal::SealLockReason;
use human_money_core::models::storage_integrity::IntegrityReport;
use human_money_core::models::voucher::{NewVoucherData, Transaction, TrapData, ValueDefinition};
use human_money_core::services::conflict_manager::{
    create_proof_of_double_spend, derive_proof_id, encrypt_transaction_timestamp,
};
use human_money_core::services::crypto::{
    decode_bs58_fixed, get_ds_tag, get_hash_from_slices, sign_ed25519,
};
use human_money_core::services::dynamic_policy_engine::{DynamicPolicyEngine, PolicyEngineError};
use human_money_core::services::l2_causality::create_output_proof;
use human_money_core::services::l2_gateway::{
    build_hop_lock_entry, calculate_l2_payload_hash_raw, evaluate_bundle_checkout,
    sign_root_mig_auth,
};
use human_money_core::services::l2_rotation::evaluate_cosigner_veto_reason;
use human_money_core::services::latency_router::{PeerLatencyInfo, select_best_peer};
use human_money_core::services::utils::parse_timestamp_ms;
use human_money_core::services::voucher_validation::verify_transactions;
use human_money_core::test_utils::{
    self, ACTORS, REGULAR_TEST_STANDARD, setup_in_memory_wallet, setup_service_with_profile,
};
use human_money_core::wallet::coin_selection::SelectionReason;
use human_money_core::wallet::instance::{VoucherInstance, VoucherStatus};
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use humoco_proto::{
    AnchorAuthority, LockEntry, MigrationProposal, NominatedBy, ProposalInitiator, derive_bucket,
    derive_slot, encode_quarter,
};
use rust_decimal_macros::dec;
use serde_json::json;
use tempfile::tempdir;

const PW: &str = "audit-loop-pw-123";

struct SignatureBypassGuard;

impl SignatureBypassGuard {
    fn run<R>(f: impl FnOnce() -> R) -> R {
        human_money_core::set_signature_bypass(true);
        let _guard = Self;
        f()
    }
}

impl Drop for SignatureBypassGuard {
    fn drop(&mut self) {
        human_money_core::set_signature_bypass(false);
    }
}

fn make_test_committee_manifest(
    key_seeds: [u8; 3],
    cmig_seed: u8,
    gmig_seed: u8,
) -> (
    AnchorManifest,
    Vec<GenesisTicket>,
    [SigningKey; 3],
    SigningKey,
) {
    let keys = [
        SigningKey::from_bytes(&[key_seeds[0]; 32]),
        SigningKey::from_bytes(&[key_seeds[1]; 32]),
        SigningKey::from_bytes(&[key_seeds[2]; 32]),
    ];
    let cmig = SigningKey::from_bytes(&[cmig_seed; 32]);
    let gmig = SigningKey::from_bytes(&[gmig_seed; 32]);
    let retain_q = encode_quarter(2035, 4).unwrap();
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            human_money_core::test_utils::signed_server_entry(
                "https://s1.example/sync.php",
                "https://s1.example/locks",
                &keys[0],
                keys[0].verifying_key().to_bytes(),
                NominatedBy::Creator,
            ),
            human_money_core::test_utils::signed_server_entry(
                "https://s2.example/sync.php",
                "https://s2.example/locks",
                &keys[1],
                keys[1].verifying_key().to_bytes(),
                NominatedBy::Cosigner(0),
            ),
            human_money_core::test_utils::signed_server_entry(
                "https://s3.example/sync.php",
                "https://s3.example/locks",
                &keys[2],
                keys[2].verifying_key().to_bytes(),
                NominatedBy::Cosigner(0),
            ),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: cmig.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![gmig.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let tickets: Vec<GenesisTicket> = keys
        .iter()
        .map(|sk| {
            let mut t = GenesisTicket {
                anchor_id,
                retain_until_quarter: retain_q,
                issued_at: 1_760_000_000,
                lock_pub: sk.verifying_key().to_bytes(),
                bound_root_slot: None,
                sig: [0; 64],
            };
            t.sig = sk.sign(&t.digest()).to_bytes();
            t
        })
        .collect();
    (manifest, tickets, keys, cmig)
}

#[allow(clippy::too_many_arguments)]
fn build_sequential_dummy_lock_entries(anchor_id: &[u8; 32], count: u32) -> Vec<LockEntry> {
    use humoco_proto::causal::HOP_ENCRYPTED_PAYLOAD_LEN;

    let mut prev_slot = [0u8; 32];
    (0..count)
        .map(|depth| {
            let slot = derive_slot(anchor_id, &[depth as u8; 32]);
            let entry = LockEntry {
                slot,
                parent_slot: prev_slot,
                output_branch: 0,
                depth,
                child_lock: [(depth + 1) as u8; 32],
                sender_pubkey: [0x33; 32],
                receiver_pubkey_hash: [0x44; 32],
                change_pubkey_hash: None,
                causal_sig: [0x55; 64],
                root_mig_sig: if depth == 0 { Some([0x66; 64]) } else { None },
                encrypted_payload: [0x77; HOP_ENCRYPTED_PAYLOAD_LEN],
                pow_nonce: 0,
            };
            prev_slot = slot;
            entry
        })
        .collect()
}

fn sign_first_write_receipts_for_entries(
    anchor_id: &[u8; 32],
    keys: &[SigningKey; 3],
    retain_until_quarter: u16,
    entries: &[LockEntry],
    start_write_seq: u64,
    bucket_head: [u8; 32],
    recipient_nonce: [u8; 32],
) -> Vec<LockReceipt> {
    let mut receipts = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        let eh = entry.entry_hash().unwrap();
        for sk in keys {
            let lock_pub = sk.verifying_key().to_bytes();
            let mut r = LockReceipt {
                kind: LockReceiptKind::FirstWrite,
                lock_pub,
                bucket: derive_bucket(anchor_id, &lock_pub),
                slot: entry.slot,
                child_lock: entry.child_lock,
                entry_hash: eh,
                retain_until_quarter,
                manifest_revision: 1,
                write_seq: start_write_seq + idx as u64,
                bucket_head,
                recipient_nonce,
                sig: [0; 64],
            };
            r.sig = sk.sign(&r.digest()).to_bytes();
            receipts.push(r);
        }
    }
    receipts
}

struct LocalPoSFixture {
    receiver: AppService,
    receiver_pw: &'static str,
    bundle_bytes: Vec<u8>,
    manifest: AnchorManifest,
    keys: [SigningKey; 3],
    now: u64,
}

impl LocalPoSFixture {
    fn trusted_all(&self) -> Vec<LockPubKey> {
        self.keys
            .iter()
            .map(|k| k.verifying_key().to_bytes())
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_receipt(
        &self,
        key_idx: usize,
        ctx: &CheckoutChallengeContext,
        kind: LockReceiptKind,
        child_lock: [u8; 32],
        retain_until_quarter: u16,
        recipient_nonce: [u8; 32],
        write_seq: u64,
    ) -> LockReceipt {
        let sk = &self.keys[key_idx];
        let lp = sk.verifying_key().to_bytes();
        let mut r = LockReceipt {
            kind,
            lock_pub: lp,
            bucket: derive_bucket(&ctx.anchor_id, &lp),
            slot: ctx.target_slot,
            child_lock,
            entry_hash: [0x55; 32],
            retain_until_quarter,
            manifest_revision: ctx.manifest.revision,
            write_seq,
            bucket_head: [0x66; 32],
            recipient_nonce,
            sig: [0; 64],
        };
        r.sig = sk.sign(&r.digest()).to_bytes();
        r
    }
}

fn setup_local_pos_fixture(dir: &Path) -> LocalPoSFixture {
    let sender_pw = "sender-pw-loop";
    let receiver_pw = "receiver-pw-loop";
    let (mut sender, _) =
        setup_service_with_profile(&dir.join("sender"), &ACTORS.alice, "Sender", sender_pw);
    let (receiver, _) =
        setup_service_with_profile(&dir.join("receiver"), &ACTORS.bob, "Receiver", receiver_pw);

    let sender_id = sender.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let recipient_id = receiver
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let (manifest, tickets, keys, cmig) = make_test_committee_manifest([61, 62, 63], 64, 65);
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    sender
        .register_l2_anchor_template(manifest.clone(), tickets, Some(sender_pw))
        .unwrap();

    let standard_str = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let mut standards = HashMap::new();
    standards.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        standard_str.clone(),
    );

    let voucher = sender
        .create_new_voucher(
            &standard_str,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(sender_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(sender_pw),
        )
        .unwrap();
    let init = &voucher.transactions[0];
    let root_slot = derive_slot(
        &anchor_id,
        &decode_bs58_fixed::<32>(&init.t_id, "id").unwrap(),
    );
    let gen_pub =
        decode_bs58_fixed::<32>(init.sender_ephemeral_pub.as_deref().unwrap(), "gp").unwrap();
    let rms = sign_root_mig_auth(&cmig, &anchor_id, &root_slot, &gen_pub);
    sender
        .register_l2_root_mig_sig(&init.t_id, rms, Some(sender_pw))
        .unwrap();

    let local_id = sender
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, i)| i.voucher.voucher_id == voucher.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();

    let res = sender
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id,
                sources: vec![SourceTransfer {
                    local_instance_id: local_id,
                    amount_to_send: "40".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(sender_pw),
            0,
        )
        .unwrap();

    LocalPoSFixture {
        receiver,
        receiver_pw,
        bundle_bytes: res.bundle_bytes,
        manifest,
        keys,
        now: 1_760_000_000_000,
    }
}

fn build_signed_ephemeral_proof(
    reporter: &human_money_core::models::profile::UserIdentity,
    fork_seed: u8,
    report_timestamp: &str,
) -> ProofOfDoubleSpend {
    let fork_point = get_hash_from_slices(&[&[fork_seed]]);
    let owner_sk = SigningKey::from_bytes(&[fork_seed.wrapping_add(11); 32]);
    let eph_key =
        human_money_core::services::crypto::derive_owned_ephemeral_key(&owner_sk, &[fork_seed; 32])
            .unwrap();
    let eph_pub_32 = eph_key.verifying_key().to_bytes();
    let shared_eph = bs58::encode(eph_pub_32).into_string();
    let ds_tag = get_ds_tag(&fork_point, &shared_eph).unwrap();
    let offender_id = format!("ephemeral:{shared_eph}");
    let blinding_h = eph_key.blinding_scalar().unwrap();
    let e_pt = eph_key.public_point().unwrap();
    let c_pt = eph_key.commitment_point().unwrap();

    let mk_tx = |idx: u8| {
        let t_id_32 = [fork_seed.wrapping_mul(2).wrapping_add(idx); 32];
        let t_id = bs58::encode(t_id_32).into_string();
        let trap = human_money_core::services::trap_manager::generate_sst_v5_proof(
            &owner_sk,
            &blinding_h,
            &e_pt,
            &c_pt,
            &ds_tag,
            &t_id,
            "",
        )
        .unwrap();
        let mut tx = Transaction {
            t_id,
            t_type: "transfer".to_string(),
            prev_hash: fork_point.clone(),
            sender_ephemeral_pub: Some(shared_eph.clone()),
            t_time: "2026-08-24T12:00:00Z".to_string(),
            amount: "5.00".to_string(),
            recipient_id: "did:key:zSomeRecipient".to_string(),
            trap_data: Some(trap.clone()),
            ..Default::default()
        };
        let enc_ts = encrypt_transaction_timestamp(&tx).unwrap();
        let created_ms = parse_timestamp_ms(&tx.t_time).unwrap();
        let payload_hash = calculate_l2_payload_hash_raw(
            "",
            &ds_tag,
            &t_id_32,
            &eph_pub_32,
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
            Some(bs58::encode(eph_key.sign(&payload_hash).to_bytes()).into_string());
        tx
    };

    let txs = vec![mk_tx(1), mk_tx(2)];
    let mut proof = create_proof_of_double_spend(
        offender_id,
        fork_point,
        ds_tag,
        txs,
        "2099-01-01T00:00:00Z".to_string(),
        reporter,
        false,
    )
    .unwrap();
    proof.report_timestamp = report_timestamp.to_string();
    proof
}

#[test]
fn a1_1_reject_non_init_deletable_at() {
    let (standard, _, _, bob, voucher, _) = test_utils::setup_voucher_with_one_tx();
    verify_transactions(&voucher, standard)
        .expect("intact voucher must pass baseline verification");

    let mut bad = voucher.clone();
    let mut tx2 = bad.transactions[0].clone();
    tx2.t_type = "transfer".to_string();
    tx2.prev_hash = human_money_core::crypto::get_hash(
        human_money_core::to_canonical_json(&bad.transactions[0]).unwrap(),
    );
    tx2.recipient_id = bob.user_id.clone();
    tx2.deletable_at = Some("2099-01-01T00:00:00Z".to_string());
    tx2.t_id = String::new();
    tx2.t_id =
        human_money_core::crypto::get_hash(human_money_core::to_canonical_json(&tx2).unwrap());
    bad.transactions.push(tx2);

    let err = SignatureBypassGuard::run(|| verify_transactions(&bad, standard)).unwrap_err();

    match err {
        VoucherCoreError::Validation(ValidationError::InvalidTransaction(msg)) => {
            assert!(
                msg.contains("Non-init transaction must not carry deletable_at"),
                "Unexpected error: {msg}"
            );
        }
        other => panic!("Expected InvalidTransaction for non-init deletable_at, got: {other:?}"),
    }
}

#[test]
fn a1_2_cross_tag_tid_injection_immune() {
    let mut wallet = setup_in_memory_wallet(&ACTORS.bob.identity);

    // Healthy local voucher B under completely unrelated ds_tag_b / eph_b.
    let eph_b_sk = SigningKey::from_bytes(&[0xB1; 32]);
    let eph_b_pub = bs58::encode(eph_b_sk.verifying_key().to_bytes()).into_string();
    let prev_b = bs58::encode([0xB2; 32]).into_string();
    let ds_tag_b = get_ds_tag(&prev_b, &eph_b_pub).unwrap();
    let healthy_tid = bs58::encode([0xB3; 32]).into_string();
    let healthy_tx = Transaction {
        t_id: healthy_tid.clone(),
        t_type: "transfer".to_string(),
        prev_hash: prev_b,
        sender_ephemeral_pub: Some(eph_b_pub),
        t_time: "2026-08-24T12:00:00Z".to_string(),
        trap_data: Some(TrapData {
            ds_tag: ds_tag_b,
            commitment_c: bs58::encode([0x11; 32]).into_string(),
            trap_p: bs58::encode([0x12; 32]).into_string(),
            sigma_c: bs58::encode([0x13; 32]).into_string(),
            sigma_z_x: bs58::encode([0x14; 32]).into_string(),
            sigma_z_h: bs58::encode([0x15; 32]).into_string(),
        }),
        ..Default::default()
    };
    let mut v_b = human_money_core::Voucher::default();
    v_b.voucher_id = "healthy-b".to_string();
    v_b.valid_until = "2099-01-01T00:00:00Z".to_string();
    v_b.transactions.push(healthy_tx);
    wallet.add_voucher_instance("healthy-b".into(), v_b, VoucherStatus::Active);

    // Attacker sends two conflicting fingerprints under (ds_tag_a, eph_a),
    // where the losing fingerprint intentionally spoofs healthy_tid!
    let eph_a_sk = SigningKey::from_bytes(&[0xA1; 32]);
    let eph_a_pub_32 = eph_a_sk.verifying_key().to_bytes();
    let eph_a_pub = bs58::encode(eph_a_pub_32).into_string();
    let prev_a = bs58::encode([0xA2; 32]).into_string();
    let ds_tag_a = get_ds_tag(&prev_a, &eph_a_pub).unwrap();
    let now_nanos = Utc::now().timestamp_nanos_opt().unwrap() as u128;

    let build_fp = |t_id_str: String, ts: u128, tag_label: &str| {
        let t_id_32 = decode_bs58_fixed::<32>(&t_id_str, "t_id").unwrap();
        let c = format!("c_{tag_label}");
        let p = format!("p_{tag_label}");
        let sc = format!("sc_{tag_label}");
        let zx = format!("zx_{tag_label}");
        let zh = format!("zh_{tag_label}");
        let hash = calculate_l2_payload_hash_raw(
            "",
            &ds_tag_a,
            &t_id_32,
            &eph_a_pub_32,
            &c,
            &p,
            &sc,
            &zx,
            &zh,
            ts,
            0,
            None,
            "",
        );
        let sig = bs58::encode(sign_ed25519(&eph_a_sk, &hash).to_bytes()).into_string();
        human_money_core::models::conflict::TransactionFingerprint {
            ds_tag: ds_tag_a.clone(),
            t_id: t_id_str,
            encrypted_timestamp: ts,
            layer2_signature: sig,
            sender_ephemeral_pub: eph_a_pub.clone(),
            deletable_at: "2099-01-01T00:00:00Z".to_string(),
            commitment_c: c,
            trap_p: p,
            sigma_c: sc,
            sigma_z_x: zx,
            sigma_z_h: zh,
            ..Default::default()
        }
    };
    let fp_early = build_fp(
        bs58::encode([0xA3; 32]).into_string(),
        now_nanos - 10_000_000,
        "1",
    );
    let fp_spoofed = build_fp(healthy_tid, now_nanos - 1_000_000, "2");

    let header = TransactionBundleHeader {
        bundle_id: "cross-tag-test".into(),
        sender_id: ACTORS.alice.user_id.clone(),
        recipient_id: ACTORS.bob.user_id.clone(),
        timestamp: Utc::now().to_rfc3339(),
        ..Default::default()
    };
    wallet
        .process_received_fingerprints(
            &header,
            &[],
            &[fp_early.clone(), fp_spoofed.clone()],
            &[[fp_early, fp_spoofed]],
        )
        .unwrap();

    assert_eq!(
        wallet.voucher_store.vouchers["healthy-b"].status,
        VoucherStatus::Active,
        "Healthy voucher with a different (ds_tag, sender_ephemeral_pub) must never be quarantined via spoofed t_id"
    );
}

#[test]
fn a1_3_import_proof_fail_closed_and_tier_eviction() {
    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);

    for (bad_id, expected_substr) in [
        ("anonymous".to_string(), "canonical did:key or ephemeral"),
        (
            format!(" {}", ACTORS.bob.user_id),
            "canonical did:key or ephemeral",
        ),
        (
            format!("{} ", ACTORS.bob.user_id),
            "canonical did:key or ephemeral",
        ),
        (
            "ephemeral:not-valid-base58!".to_string(),
            "invalid ephemeral pubkey encoding",
        ),
        (
            "ephemeral: 11111111111111111111111111111111".to_string(),
            "must not contain whitespace",
        ),
    ] {
        let mut proof =
            build_signed_ephemeral_proof(&ACTORS.alice.identity, 1, "2026-01-01T00:00:00Z");
        proof.offender_id = bad_id.clone();
        proof.proof_id =
            derive_proof_id(&bad_id, &proof.ds_tag).unwrap_or_else(|_| "bad".into());
        let sig = sign_ed25519(
            &ACTORS.alice.identity.signing_key,
            proof.proof_id.as_bytes(),
        );
        proof.reporter_signature = bs58::encode(sig.to_bytes()).into_string();
        let res = wallet.import_proof_with_priority(proof, |_| false);
        match res {
            Err(VoucherCoreError::Wallet(WalletError::InvariantViolation { ref message })) => {
                assert!(
                    message.contains(expected_substr),
                    "Unexpected error message for '{bad_id}': {message}"
                );
            }
            other => panic!(
                "import_proof_with_priority must reject malformed offender_id '{bad_id}' with InvariantViolation, got: {other:?}"
            ),
        }
    }

    // Fill proof_store to MAX_PROOFS (1000) with higher-tier Victim proofs.
    for i in 0..1000u16 {
        let fork = get_hash_from_slices(&[&i.to_le_bytes()]);
        let mut high_proof = build_signed_ephemeral_proof(
            &ACTORS.alice.identity,
            (i % 200) as u8,
            "2020-01-01T00:00:00Z",
        );
        high_proof.fork_point_prev_hash = fork.clone();
        high_proof.offender_id = ACTORS.bob.user_id.clone();
        high_proof.proof_id = format!("high-{i}");
        wallet.proof_store.proofs.insert(
            high_proof.proof_id.clone(),
            ProofStoreEntry {
                proof: high_proof,
                local_override: false,
                local_note: None,
                conflict_role: ConflictRole::Victim,
            },
        );
    }
    assert_eq!(wallet.proof_store.proofs.len(), 1000);

    // Incoming ephemeral proof (tier 0) with far-future timestamp must NOT evict higher-tier proofs.
    let low_proof =
        build_signed_ephemeral_proof(&ACTORS.alice.identity, 250, "2099-01-01T00:00:00Z");
    let low_id = low_proof.proof_id.clone();
    wallet
        .import_proof_with_priority(low_proof, |_| false)
        .unwrap();

    assert_eq!(wallet.proof_store.proofs.len(), 1000);
    assert!(
        !wallet.proof_store.proofs.contains_key(&low_id),
        "Lower-tier incoming proof must never evict higher-tier stored proofs"
    );
}

#[test]
fn a1_4_cel_dos_and_oom_vectors_rejected() {
    let big_str = "A".repeat(40_000);
    let big_arr: Vec<i64> = (0..600).collect();
    let state = json!({
        "nominal_value": { "unit": "Minuto" },
        "big": big_str,
        "arr": big_arr,
        "small": [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
    });

    // 1. Backtick validation: empty/malformed backtick rejected.
    let err_bad_ident = DynamicPolicyEngine::evaluate_rule("Voucher.`bad$ident` == 'x'", &state);
    assert!(
        matches!(
            err_bad_ident,
            Err(PolicyEngineError::CompilationError(ref msg)) if msg.contains("Invalid character in backtick identifier")
        ),
        "Expected CompilationError for bad$ident, got: {err_bad_ident:?}"
    );
    let err_empty_ident = DynamicPolicyEngine::evaluate_rule("Voucher.`` == 'x'", &state);
    assert!(
        matches!(
            err_empty_ident,
            Err(PolicyEngineError::CompilationError(ref msg)) if msg.contains("Empty backtick identifier")
        ),
        "Expected CompilationError for empty backtick, got: {err_empty_ident:?}"
    );

    // 2. Escape validation & r'' raw literals (malformed escapes & unknown prefixes fail cleanly).
    let err_escape = DynamicPolicyEngine::evaluate_rule(r"'bad\qescape' == 'x'", &state);
    assert!(
        matches!(
            err_escape,
            Err(PolicyEngineError::CompilationError(ref msg)) if msg.contains("Invalid escape sequence")
        ),
        "Expected CompilationError for invalid escape, got: {err_escape:?}"
    );
    assert!(DynamicPolicyEngine::evaluate_rule(r"size(r'\q') == 2", &state).unwrap());
    assert!(DynamicPolicyEngine::evaluate_rule(r"r'\q' == '\\q'", &state).unwrap());

    // 3. Operator chain > 64 rejected.
    let ops_chain = vec!["1"; 67].join(" + ");
    let err_ops = DynamicPolicyEngine::evaluate_rule(&format!("({ops_chain}) > 0"), &state);
    assert!(
        matches!(
            err_ops,
            Err(PolicyEngineError::CompilationError(ref msg)) if msg.contains("maximum operator count")
        ),
        ">64 operator chain must be rejected with CompilationError, got: {err_ops:?}"
    );

    // 4. Runtime composite growth OOM guards (string >64KiB, array >1024, map/list/comprehension).
    let err_big_str =
        DynamicPolicyEngine::evaluate_rule("(Voucher.big + Voucher.big) != ''", &state);
    assert!(
        matches!(
            err_big_str,
            Err(PolicyEngineError::EvaluationError(ref msg)) if msg.contains("CEL concatenated string exceeds maximum size")
        ),
        "Oversized concatenated string must be rejected with EvaluationError, got: {err_big_str:?}"
    );
    let err_big_arr =
        DynamicPolicyEngine::evaluate_rule("size(Voucher.arr + Voucher.arr) > 0", &state);
    assert!(
        matches!(
            err_big_arr,
            Err(PolicyEngineError::EvaluationError(ref msg)) if msg.contains("CEL concatenated array exceeds maximum length")
        ),
        "Oversized concatenated array (>1024) must be rejected with EvaluationError, got: {err_big_arr:?}"
    );
    let err_big_list = DynamicPolicyEngine::evaluate_rule(
        "[Voucher.big, Voucher.big, Voucher.big, Voucher.big, Voucher.big, Voucher.big, Voucher.big].size() > 0",
        &state,
    );
    assert!(
        matches!(
            err_big_list,
            Err(PolicyEngineError::EvaluationError(ref msg)) if msg.contains("exceeds maximum allowed byte budget")
        ),
        "Oversized list literal >256KiB must be rejected with EvaluationError, got: {err_big_list:?}"
    );
    let err_comp = DynamicPolicyEngine::evaluate_rule(
        "Voucher.small.exists(i, size(Voucher.big + Voucher.big) > 0)",
        &state,
    );
    assert!(
        matches!(
            err_comp,
            Err(PolicyEngineError::EvaluationError(ref msg)) if msg.contains("CEL concatenated string exceeds maximum size")
        ),
        "Comprehension body exceeding value budget must fail closed with EvaluationError, got: {err_comp:?}"
    );
}

#[test]
fn a2_1_checkout_cross_nonce_equivocation_and_conflict_seen() {
    let dir = tempdir().unwrap();
    let mut pos = setup_local_pos_fixture(dir.path());
    let ctx = pos
        .receiver
        .begin_checkout_purchase(
            "p-cross-nonce",
            &pos.bundle_bytes,
            pos.now,
            Some(pos.receiver_pw),
        )
        .unwrap();
    let rec_identity = pos.receiver.get_unlocked_mut_for_test().1.clone();
    let rec_id = rec_identity.user_id.clone();
    let bundle = human_money_core::services::bundle_processor::open_and_verify_bundle(
        &rec_identity,
        &pos.bundle_bytes,
    )
    .unwrap();
    let received_v = &bundle.vouchers[0];

    let r0 = pos.sign_receipt(
        0,
        &ctx,
        LockReceiptKind::FirstWrite,
        ctx.target_child_lock,
        pos.manifest.retain_until_quarter,
        ctx.recipient_nonce,
        1,
    );
    let r1 = pos.sign_receipt(
        1,
        &ctx,
        LockReceiptKind::FirstWrite,
        ctx.target_child_lock,
        pos.manifest.retain_until_quarter,
        ctx.recipient_nonce,
        1,
    );
    let wrong_nonce = [0xEE; 32];

    // Cross-nonce ConflictSeen on slot must Quarantine even alongside 2 valid matching receipts.
    let conflict_r2 = pos.sign_receipt(
        2,
        &ctx,
        LockReceiptKind::ConflictSeen,
        ctx.target_child_lock,
        pos.manifest.retain_until_quarter,
        wrong_nonce,
        1,
    );
    let out1 = evaluate_bundle_checkout(
        received_v,
        &pos.manifest,
        &ctx.target_slot,
        &ctx.target_child_lock,
        &ctx.recipient_nonce,
        &[r0.clone(), r1.clone(), conflict_r2],
        &rec_id,
        &pos.trusted_all(),
        &[],
    );
    assert!(matches!(out1, L2ProcessingOutcome::Quarantined { .. }));

    // Cross-nonce wrong child_lock must Quarantine.
    let wrong_child_r2 = pos.sign_receipt(
        2,
        &ctx,
        LockReceiptKind::FirstWrite,
        [0x99; 32],
        pos.manifest.retain_until_quarter,
        wrong_nonce,
        1,
    );
    let out2 = evaluate_bundle_checkout(
        received_v,
        &pos.manifest,
        &ctx.target_slot,
        &ctx.target_child_lock,
        &ctx.recipient_nonce,
        &[r0.clone(), r1.clone(), wrong_child_r2],
        &rec_id,
        &pos.trusted_all(),
        &[],
    );
    assert!(matches!(out2, L2ProcessingOutcome::Quarantined { .. }));

    // Cross-nonce retention mismatch must Quarantine.
    let bad_ret_r2 = pos.sign_receipt(
        2,
        &ctx,
        LockReceiptKind::FirstWrite,
        ctx.target_child_lock,
        pos.manifest.retain_until_quarter - 1,
        wrong_nonce,
        1,
    );
    let out3 = evaluate_bundle_checkout(
        received_v,
        &pos.manifest,
        &ctx.target_slot,
        &ctx.target_child_lock,
        &ctx.recipient_nonce,
        &[r0.clone(), r1.clone(), bad_ret_r2],
        &rec_id,
        &pos.trusted_all(),
        &[],
    );
    assert!(matches!(out3, L2ProcessingOutcome::Quarantined { .. }));

    // Cross-nonce server equivocation by key 1 (divergent entry_hash) must Quarantine.
    let mut eq_r1 = pos.sign_receipt(
        1,
        &ctx,
        LockReceiptKind::FirstWrite,
        ctx.target_child_lock,
        pos.manifest.retain_until_quarter,
        wrong_nonce,
        2,
    );
    eq_r1.entry_hash = [0xAA; 32];
    eq_r1.sig = pos.keys[1].sign(&eq_r1.digest()).to_bytes();
    let out4 = evaluate_bundle_checkout(
        received_v,
        &pos.manifest,
        &ctx.target_slot,
        &ctx.target_child_lock,
        &ctx.recipient_nonce,
        &[r0, r1, eq_r1],
        &rec_id,
        &pos.trusted_all(),
        &[],
    );
    assert!(matches!(out4, L2ProcessingOutcome::Quarantined { .. }));
}

#[test]
fn a2_2_begin_checkout_does_not_persist_manifest_on_error() {
    let dir = tempdir().unwrap();
    let mut pos = setup_local_pos_fixture(dir.path());

    // Add a soon-to-expire purchase first so pruning runs during the failing call.
    let first_ctx = pos
        .receiver
        .begin_checkout_purchase("p-short", &pos.bundle_bytes, pos.now, Some(pos.receiver_pw))
        .unwrap();
    // Clear cached manifest from p-short so we verify the second call doesn't re-cache on error.
    pos.receiver
        .get_unlocked_mut_for_test()
        .0
        .profile
        .l2_anchor_manifests
        .clear();
    pos.receiver
        .update_seal_after_state_change(Some(pos.receiver_pw))
        .unwrap();

    // Advance past voucher valid_until -> expired purchase pruned AND new purchase fails
    // AFTER manifest_to_cache was staged in begin_checkout_purchase!
    let past_expiry = first_ctx.l2_deadline_ms + 1_000;
    let err = pos
        .receiver
        .begin_checkout_purchase(
            "p-expired",
            &pos.bundle_bytes,
            past_expiry,
            Some(pos.receiver_pw),
        )
        .unwrap_err();
    assert!(
        err.to_string().contains("expired"),
        "Unexpected error: {err}"
    );

    let cached_len = pos
        .receiver
        .with_wallet(|w| w.profile.l2_anchor_manifests.len())
        .unwrap();
    assert_eq!(
        cached_len, 0,
        "Failing begin_checkout_purchase must not persist staged manifest_to_cache"
    );
}

#[test]
fn a2_3_prefixed_sai_self_clone_detected_in_reconciliation() {
    let dir = tempdir().unwrap();
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    let mut cafe_app = AppService::new(&dir.path().join("cafe")).unwrap();
    cafe_app
        .create_profile(
            "Cafe",
            mnemonic,
            None,
            Some("cafe"),
            PW,
            MnemonicLanguage::English,
            "dev-cafe".into(),
            true,
            human_money_core::ProfileCreationOrigin::Fresh,
        )
        .unwrap();
    let mut shop_app = AppService::new(&dir.path().join("shop")).unwrap();
    shop_app
        .create_profile(
            "Shop",
            mnemonic,
            None,
            Some("shop"),
            PW,
            MnemonicLanguage::English,
            "dev-shop".into(),
            true,
            human_money_core::ProfileCreationOrigin::Fresh,
        )
        .unwrap();

    let cafe_id = cafe_app
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let (manifest, tickets, _, _) = make_test_committee_manifest([71, 72, 73], 74, 75);
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    cafe_app
        .register_l2_anchor_template(manifest.clone(), tickets, Some(PW))
        .unwrap();

    let standard_str = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let v = cafe_app
        .create_new_voucher(
            &standard_str,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(cafe_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(PW),
        )
        .unwrap();
    let lid = cafe_app
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();
    let holder_key = cafe_app
        .with_wallet_and_identity(|_, id| test_utils::derive_holder_key(&v, &id.signing_key))
        .unwrap();

    let (spent_hop1, spent_competing) = cafe_app
        .with_wallet_and_identity(|w, id| {
            let mut w1 = w.clone();
            let v1 = w1
                ._execute_single_transfer(
                    id,
                    &REGULAR_TEST_STANDARD.0,
                    &lid,
                    &ACTORS.bob.user_id,
                    "100.00",
                    None,
                    None,
                    None,
                )
                .unwrap();
            let mut w2 = w.clone();
            let v2 = w2
                ._execute_single_transfer(
                    id,
                    &REGULAR_TEST_STANDARD.0,
                    &lid,
                    &ACTORS.charlie.user_id,
                    "100.00",
                    None,
                    None,
                    None,
                )
                .unwrap();
            (v1, v2)
        })
        .unwrap();

    let proof2 = create_output_proof(&spent_competing, &holder_key).unwrap();
    let mut outputs = BTreeMap::new();
    outputs.insert(
        spent_competing.transactions.last().unwrap().t_id.clone(),
        proof2,
    );
    let competing_entry = build_hop_lock_entry(&spent_competing, 1, &outputs, None, 0).unwrap();

    // Put `spent_hop1` into `shop_app`'s wallet WITHOUT `own_fingerprints` so only `same_root_identity`
    // recognizes that `cafe_app` and `shop_app` share the same permanent Ed25519 root key!
    let rec = {
        let (shop_w, shop_id) = shop_app.get_unlocked_mut_for_test();
        shop_w.add_voucher_instance("cloned-hop".into(), spent_hop1, VoucherStatus::Active);
        shop_w
            .reconcile_voucher_hop_entry(
                shop_id,
                "cloned-hop",
                1,
                ObservedSlotState::Entry(&competing_entry),
                Some(&manifest),
                0,
            )
            .unwrap()
    };
    assert!(matches!(
        rec,
        VoucherReconciliationResult::ConflictDetected { .. }
    ));

    shop_app
        .with_wallet(|w| {
            assert!(matches!(
                w.voucher_store.vouchers["cloned-hop"].status,
                VoucherStatus::Quarantined { .. }
            ));
            assert!(
                w.proof_store.proofs.is_empty(),
                "Prefixed SAI sibling must be recognized via same_root_identity and must NOT store a self-accusing ProofStoreEntry"
            );
        })
        .unwrap();
}

#[test]
fn a2_4_guarantor_veto_rejects_threshold_reduction() {
    let keys: [SigningKey; 4] = [
        SigningKey::from_bytes(&[81; 32]),
        SigningKey::from_bytes(&[82; 32]),
        SigningKey::from_bytes(&[83; 32]),
        SigningKey::from_bytes(&[84; 32]),
    ];
    let cmig = SigningKey::from_bytes(&[85; 32]);
    let gmig = SigningKey::from_bytes(&[86; 32]);
    let retain_q = encode_quarter(2035, 4).unwrap();
    let mk_srv = |idx: usize, nom: NominatedBy| {
        human_money_core::test_utils::signed_server_entry(
            format!("https://s{idx}.example/sync.php"),
            format!("https://s{idx}.example/locks"),
            &keys[idx],
            keys[idx].verifying_key().to_bytes(),
            nom,
        )
    };
    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 3,
        servers: vec![
            mk_srv(0, NominatedBy::Creator),
            mk_srv(1, NominatedBy::Creator),
            mk_srv(2, NominatedBy::Cosigner(0)),
            mk_srv(3, NominatedBy::Cosigner(0)),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: cmig.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![gmig.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();
    let mut prop = MigrationProposal {
        anchor_id,
        from_rev: 1,
        to_rev: 2,
        new_threshold: 2, // Reduction below prev_manifest.threshold (3)
        new_servers: rev1.servers.clone(),
        new_successors: vec![],
        retain_until_quarter: retain_q,
        proposed_at: 1_760_000_100,
        initiator: ProposalInitiator::Creator,
        proposer_sig: None,
        cosigner_cosigs: Vec::new(),
    };
    prop.proposer_sig = Some(cmig.sign(&prop.core_digest().unwrap()).to_bytes());

    let veto = evaluate_cosigner_veto_reason(&rev1, &prop, 0);
    assert!(
        veto.is_some_and(|r| r.contains("threshold")),
        "Un-cosigned threshold reduction must trigger guarantor veto reason, got: {veto:?}"
    );
}

#[test]
fn a2_8_app_service_coin_selection_and_balance_on_stealth_split() {
    let dir = tempdir().unwrap();
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("alice"), &ACTORS.alice, "Alice", PW);
    let (bob, _) = setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", PW);

    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let std_str = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let std_uuid = REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone();
    let mut standards = HashMap::new();
    standards.insert(std_uuid.clone(), std_str.clone());

    alice
        .create_new_voucher(
            &std_str,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                ..Default::default()
            },
            Some(PW),
        )
        .unwrap();
    let lid = alice
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();

    alice
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: bob_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: lid,
                    amount_to_send: "30".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(true),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(PW),
        )
        .unwrap();

    let ranked = alice
        .rank_vouchers("70.00", Some(&std_uuid), &bob_id)
        .unwrap();
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].amount, dec!(70.00));

    let plan = alice
        .prepare_transfer("70.00", Some(&std_uuid), &bob_id)
        .unwrap();
    assert_eq!(plan.total_selected, dec!(70.00));
    assert!(!plan.needs_split);
    assert_eq!(plan.plan_reason, SelectionReason::ExactMatch);

    // Without identity, Wallet::get_aggregated_balances() must fail closed on the anonymous split
    // rather than misreporting `tx.amount` (30.00) as own balance.
    let identityless_balances = alice.with_wallet(|w| w.get_aggregated_balances()).unwrap();
    assert!(
        identityless_balances.is_empty(),
        "get_aggregated_balances without identity must fail closed on anonymous split, got: {identityless_balances:?}"
    );
}

#[test]
fn a3_f1_handover_rejects_locked_and_rolled_back_seal() {
    // Subcase A: Locked seal must block handover_to_this_device.
    let dir_a = tempdir().unwrap();
    let (mut app_a, prof_a) = setup_service_with_profile(dir_a.path(), &ACTORS.alice, "Alice", PW);
    assert!(
        app_a
            .persist_seal_lock_reason(SealLockReason::ForkDetected, Some(PW))
            .unwrap()
    );
    drop(app_a);

    let mut handover_a = AppService::new(dir_a.path()).unwrap();
    let err_locked = handover_a
        .handover_to_this_device(&prof_a.folder_name, PW, "dev-2".into())
        .unwrap_err();
    assert!(
        matches!(err_locked, Error::WalletLockedDueToFork),
        "handover must reject ForkDetected seal lock, got: {err_locked:?}"
    );

    // Subcase B: Rolled-back seal / mismatched raw state hash must fail handover cleanly.
    let dir_b = tempdir().unwrap();
    let (mut app_b, prof_b) = setup_service_with_profile(dir_b.path(), &ACTORS.bob, "Bob", PW);
    let seal_path = dir_b.path().join(&prof_b.folder_name).join("seal.enc");
    let old_seal_bytes = fs::read(&seal_path).unwrap();

    let std_str = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let bob_id = app_b.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    app_b
        .create_new_voucher(
            &std_str,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(bob_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "50".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                ..Default::default()
            },
            Some(PW),
        )
        .unwrap();
    drop(app_b);

    // Overwrite seal.enc with the earlier snapshot's seal.
    fs::write(&seal_path, old_seal_bytes).unwrap();
    let mut handover_b = AppService::new(dir_b.path()).unwrap();
    let err_rollback = handover_b
        .handover_to_this_device(&prof_b.folder_name, PW, "dev-2".into())
        .unwrap_err();
    assert!(
        matches!(err_rollback, Error::StateRollbackDetected),
        "handover must reject rolled-back seal with StateRollbackDetected, got: {err_rollback:?}"
    );
}

#[test]
fn a3_f3_login_flushes_expired_pending_events_preserving_integrity() {
    let dir = tempdir().unwrap();
    let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "Alice", PW);

    let mut expired_v = human_money_core::Voucher::default();
    expired_v.voucher_id = "exp-voucher-1".to_string();
    expired_v.valid_until = (Utc::now() - Duration::days(2)).to_rfc3339();
    expired_v.nominal_value.amount = "25".to_string();
    expired_v.nominal_value.unit = "Minuto".to_string();
    expired_v.voucher_standard.uuid = "minuto-uuid".to_string();

    {
        let (w, _) = svc.get_unlocked_mut_for_test();
        w.voucher_store.vouchers.insert(
            "exp-1".into(),
            VoucherInstance {
                voucher: expired_v,
                status: VoucherStatus::Active,
                local_instance_id: "exp-1".into(),
            },
        );
    }
    svc.update_seal_after_state_change(Some(PW)).unwrap();
    svc.logout();

    // login() detects expiration -> creates VoucherExpired pending_event -> flushes via
    // persist_lifecycle_wallet_and_seal -> integrity and seal must stay Valid.
    svc.login(&prof.folder_name, PW, false, "test-id".into())
        .unwrap();
    let report = svc.check_integrity(Some(PW)).unwrap();
    assert_eq!(report, IntegrityReport::Valid);

    let status = svc
        .with_wallet(|w| w.voucher_store.vouchers["exp-1"].status.clone())
        .unwrap();
    assert_eq!(status, VoucherStatus::Expired);
}

#[test]
fn a3_f4_delete_voucher_standard_rejects_dot_and_traversal() {
    let dir = tempdir().unwrap();
    let (svc, _) = setup_service_with_profile(dir.path(), &ACTORS.alice, "Alice", PW);
    let target_dir = dir.path().join("standards");
    fs::create_dir_all(&target_dir).unwrap();
    let sentinel = target_dir.join("keep_me.txt");
    fs::write(&sentinel, b"important").unwrap();

    for bad in [".", "..", "a/b", "a\\b", ""] {
        let err = svc
            .delete_voucher_standard(bad, Some(PW), &target_dir)
            .unwrap_err();
        assert!(
            matches!(err, Error::App(AppError::InvalidStandardIdForDeletion)),
            "Expected InvalidStandardIdForDeletion for '{bad}', got: {err:?}"
        );
    }
    assert!(
        sentinel.exists(),
        "target_dir contents must remain untouched"
    );
}

#[test]
fn a2_15_latency_router_select_best_peer_unsorted() {
    let peers = vec![
        PeerLatencyInfo {
            url: "https://offline-fast.example".into(),
            median_latency_ms: 5,
            is_offline: true,
        },
        PeerLatencyInfo {
            url: "https://slow.example".into(),
            median_latency_ms: 250,
            is_offline: false,
        },
        PeerLatencyInfo {
            url: "https://fastest-online.example".into(),
            median_latency_ms: 40,
            is_offline: false,
        },
        PeerLatencyInfo {
            url: "https://medium.example".into(),
            median_latency_ms: 120,
            is_offline: false,
        },
    ];
    let best = select_best_peer(&peers).expect("must find online peer");
    assert_eq!(best.url, "https://fastest-online.example");
    assert_eq!(best.median_latency_ms, 40);
}

#[test]
fn audit_p2_fork_lock_latch_leaves_no_wedged_journal() {
    use human_money_core::models::seal::{SealSyncState, WalletSeal};

    let dir = tempdir().unwrap();
    let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "P2", PW);
    let profile_dir = dir.path().join(&prof.folder_name);
    let local_seal = svc.get_current_seal().unwrap().expect("local seal present");

    // Different state_hash and device ID at same epoch/nonce triggers ForkDetected.
    let forked_remote = WalletSeal::create_initial(
        &local_seal.payload.user_id,
        &ACTORS.alice.identity,
        &"b".repeat(64),
        "forked-remote-device",
    )
    .unwrap();
    let remote_bytes = serde_json::to_vec(&forked_remote).unwrap();

    let sync_state = svc.compare_remote_seal(&remote_bytes, Some(PW)).unwrap();
    assert_eq!(sync_state, SealSyncState::ForkDetected);
    assert_eq!(
        svc.get_seal_lock_reason(Some(PW)).unwrap(),
        Some(SealLockReason::ForkDetected)
    );
    assert!(
        !profile_dir.join(".wallet.tx.journal.enc").exists(),
        "Locking seal.enc must not leave behind an unlocked-seal undo journal"
    );

    // Reconciliation must succeed without being wedged by a dangling journal.
    svc.reconcile_rollback_with_diagnostics(&[], None, Some(PW))
        .unwrap();
    assert_eq!(svc.get_seal_lock_reason(Some(PW)).unwrap(), None);
}

#[test]
fn audit_p4_missing_seal_fails_closed_on_login_and_persist() {
    use human_money_core::storage::{AuthMethod, FileStorage, seal_service::SealService};
    use human_money_core::wallet::Wallet;

    let dir = tempdir().unwrap();
    let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "P4", PW);
    let wallet_dir = dir.path().join(&prof.folder_name);
    svc.logout();

    fs::remove_file(wallet_dir.join("seal.enc")).unwrap();

    let login_err = svc
        .login(&prof.folder_name, PW, false, "test-id".to_string())
        .unwrap_err();
    assert!(
        matches!(login_err, Error::App(AppError::MissingLocalSeal)),
        "Expected MissingLocalSeal on login without seal.enc, got: {login_err:?}"
    );

    let mut storage = FileStorage::new(&wallet_dir);
    let auth = AuthMethod::Password(PW);
    let (wallet, identity) = Wallet::load(&storage, &auth, "test-id".to_string()).unwrap();

    assert!(matches!(
        SealService::verify_state_matches_seal(&storage, &auth, &wallet),
        Err(Error::App(AppError::MissingLocalSeal))
    ));
    assert!(matches!(
        SealService::persist_seal_for_wallet_state(&mut storage, &identity, &auth, &wallet),
        Err(Error::App(AppError::MissingLocalSeal))
    ));
}

#[test]
fn audit_p5_placeholder_proof_upgrades_to_full_proof_preserving_local_override() {
    let mut wallet = setup_in_memory_wallet(&ACTORS.bob.identity);
    let reporter = &ACTORS.alice.identity;
    let fork_seed = 42u8;
    let full_proof = build_signed_ephemeral_proof(reporter, fork_seed, "2026-08-25T10:00:00Z");

    let fork_point = get_hash_from_slices(&[&[fork_seed]]);
    let owner_sk = SigningKey::from_bytes(&[fork_seed.wrapping_add(11); 32]);
    let eph_key =
        human_money_core::services::crypto::derive_owned_ephemeral_key(&owner_sk, &[fork_seed; 32])
            .unwrap();
    let eph_pub_32 = eph_key.verifying_key().to_bytes();
    let shared_eph = bs58::encode(eph_pub_32).into_string();
    let ds_tag = get_ds_tag(&fork_point, &shared_eph).unwrap();
    let blinding_h = eph_key.blinding_scalar().unwrap();
    let e_pt = eph_key.public_point().unwrap();
    let c_pt = eph_key.commitment_point().unwrap();

    let mk_placeholder_tx = |idx: u8| {
        let t_id_32 = [fork_seed.wrapping_mul(2).wrapping_add(idx); 32];
        let t_id = bs58::encode(t_id_32).into_string();
        let trap = human_money_core::services::trap_manager::generate_sst_v5_proof(
            &owner_sk,
            &blinding_h,
            &e_pt,
            &c_pt,
            &ds_tag,
            &t_id,
            "",
        )
        .unwrap();
        let mut tx = Transaction {
            t_id,
            t_type: "gossip_soft_placeholder".to_string(),
            prev_hash: fork_point.clone(),
            sender_ephemeral_pub: Some(shared_eph.clone()),
            t_time: "2026-08-24T12:00:00Z".to_string(),
            amount: "0".to_string(),
            recipient_id: "did:key:zPlaceholder".to_string(),
            trap_data: Some(trap.clone()),
            ..Default::default()
        };
        let enc_ts = encrypt_transaction_timestamp(&tx).unwrap();
        let created_ms = parse_timestamp_ms(&tx.t_time).unwrap();
        let payload_hash = calculate_l2_payload_hash_raw(
            "",
            &ds_tag,
            &t_id_32,
            &eph_pub_32,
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
            Some(bs58::encode(eph_key.sign(&payload_hash).to_bytes()).into_string());
        tx
    };

    let placeholder_txs = vec![mk_placeholder_tx(1), mk_placeholder_tx(2)];
    let placeholder_proof = create_proof_of_double_spend(
        format!("ephemeral:{shared_eph}"),
        fork_point,
        ds_tag,
        placeholder_txs,
        "2099-01-01T00:00:00Z".to_string(),
        reporter,
        false,
    )
    .unwrap();
    assert_eq!(placeholder_proof.proof_id, full_proof.proof_id);

    let first = wallet
        .import_proof_with_priority(placeholder_proof, |_| false)
        .unwrap();
    assert!(!first.already_known);

    {
        let entry = wallet
            .proof_store
            .proofs
            .get_mut(&full_proof.proof_id)
            .unwrap();
        entry.local_override = true;
        entry.local_note = Some("kept".to_string());
    }

    let upgraded = wallet
        .import_proof_with_priority(full_proof.clone(), |_| false)
        .unwrap();
    assert!(upgraded.already_known);

    let stored = &wallet.proof_store.proofs[&full_proof.proof_id];
    assert!(
        stored
            .proof
            .conflicting_transactions
            .iter()
            .all(|tx| tx.t_type == "transfer"),
        "Placeholder proof must upgrade to full verified conflicting transactions"
    );
    assert!(stored.local_override, "local_override must be preserved");
    assert_eq!(stored.local_note.as_deref(), Some("kept"));
}

#[test]
fn audit_p6_storage_cleanup_preserves_own_fingerprints_during_grace_period() {
    use human_money_core::models::conflict::TransactionFingerprint;

    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    let ten_days_ago = (Utc::now() - Duration::days(10)).to_rfc3339();

    let own_expired_fp = TransactionFingerprint {
        ds_tag: "own-expired-tag".to_string(),
        commitment_c: "c_own".to_string(),
        trap_p: "p_own".to_string(),
        sigma_c: "sc_own".to_string(),
        sigma_z_x: "zx_own".to_string(),
        sigma_z_h: "zh_own".to_string(),
        deletable_at: ten_days_ago.clone(),
        t_id: "tid_own".to_string(),
        ..Default::default()
    };
    let foreign_expired_fp = TransactionFingerprint {
        ds_tag: "foreign-expired-tag".to_string(),
        commitment_c: "c_for".to_string(),
        trap_p: "p_for".to_string(),
        sigma_c: "sc_for".to_string(),
        sigma_z_x: "zx_for".to_string(),
        sigma_z_h: "zh_for".to_string(),
        deletable_at: ten_days_ago,
        t_id: "tid_for".to_string(),
        ..Default::default()
    };

    wallet
        .own_fingerprints
        .history
        .insert("own-expired-tag".to_string(), vec![own_expired_fp]);
    wallet
        .known_fingerprints
        .foreign_fingerprints
        .insert("foreign-expired-tag".to_string(), vec![foreign_expired_fp]);

    let report_1y = wallet.run_storage_cleanup(None, 1).unwrap();
    assert_eq!(report_1y.expired_fingerprints_removed, 1);
    assert!(
        !wallet
            .known_fingerprints
            .foreign_fingerprints
            .contains_key("foreign-expired-tag")
    );
    assert!(
        wallet
            .own_fingerprints
            .history
            .contains_key("own-expired-tag"),
        "own_fingerprints.history must stay intact within archive_grace_period_years"
    );

    let report_0y = wallet.run_storage_cleanup(None, 0).unwrap();
    assert!(report_0y.archived_items_removed >= 1);
    assert!(
        !wallet
            .own_fingerprints
            .history
            .contains_key("own-expired-tag"),
        "Phase 3 must purge expired own_fingerprints once grace period is exhausted"
    );
}

#[test]
fn audit_p8_coin_selection_enforces_allow_partial_transfers_and_min_transfer_amount() {
    use human_money_core::wallet::coin_selection::{
        StandardSelectionRules, prepare_transfer_with_rules,
    };

    let recipient_id = ACTORS.bob.identity.user_id.clone();
    let mk_voucher = |id: &str, amount: &str| -> human_money_core::Voucher {
        let mut v = human_money_core::Voucher::default();
        v.voucher_id = id.to_string();
        v.voucher_standard.uuid = "std-rules".to_string();
        v.nominal_value.amount = amount.to_string();
        v.creation_date = "2024-01-01T00:00:00Z".to_string();
        v.valid_until = "2099-01-01T00:00:00Z".to_string();
        v
    };

    // 1. allow_partial_transfers = false
    let mut w_no_split = setup_in_memory_wallet(&ACTORS.alice.identity);
    w_no_split.add_voucher_instance(
        "inst-100".into(),
        mk_voucher("v100", "100"),
        VoucherStatus::Active,
    );

    let mut no_split_rules = HashMap::new();
    no_split_rules.insert(
        "std-rules".to_string(),
        StandardSelectionRules {
            allow_partial_transfers: false,
            min_transfer_amount: None,
            issuance_minimum_validity_duration: None,
        },
    );
    let err_no_split = prepare_transfer_with_rules(
        &w_no_split,
        None,
        dec!(50),
        Some("std-rules"),
        None,
        &recipient_id,
        None,
        Some(&no_split_rules),
        None,
    )
    .unwrap_err();
    match err_no_split {
        VoucherCoreError::Wallet(WalletError::InvalidAmount { ref reason }) => {
            assert!(
                reason.contains("No active vouchers"),
                "Unexpected reason when split disallowed: {reason}"
            );
        }
        other => panic!("Expected InvalidAmount when split disallowed, got: {other:?}"),
    }

    w_no_split.add_voucher_instance(
        "inst-25a".into(),
        mk_voucher("v25a", "25"),
        VoucherStatus::Active,
    );
    w_no_split.add_voucher_instance(
        "inst-25b".into(),
        mk_voucher("v25b", "25"),
        VoucherStatus::Active,
    );
    let plan = prepare_transfer_with_rules(
        &w_no_split,
        None,
        dec!(50),
        Some("std-rules"),
        None,
        &recipient_id,
        None,
        Some(&no_split_rules),
        None,
    )
    .unwrap();
    assert!(!plan.needs_split);
    assert_eq!(plan.plan_reason, SelectionReason::SubsetExact);
    assert_eq!(plan.total_selected, dec!(50));

    // 2. min_transfer_amount = Some(5)
    let mut w_min = setup_in_memory_wallet(&ACTORS.alice.identity);
    w_min.add_voucher_instance(
        "inst-a-10".into(),
        mk_voucher("v10", "10"),
        VoucherStatus::Active,
    );
    w_min.add_voucher_instance(
        "inst-b-08".into(),
        mk_voucher("v8", "8"),
        VoucherStatus::Active,
    );
    w_min.add_voucher_instance(
        "inst-c-12".into(),
        mk_voucher("v12", "12"),
        VoucherStatus::Active,
    );

    let mut min_rules = HashMap::new();
    min_rules.insert(
        "std-rules".to_string(),
        StandardSelectionRules {
            allow_partial_transfers: true,
            min_transfer_amount: Some(dec!(5)),
            issuance_minimum_validity_duration: None,
        },
    );
    let min_plan = prepare_transfer_with_rules(
        &w_min,
        None,
        dec!(14),
        Some("std-rules"),
        None,
        &recipient_id,
        None,
        Some(&min_rules),
        None,
    )
    .unwrap();
    let chosen_ids: Vec<&str> = min_plan
        .selected
        .iter()
        .map(|rv| rv.local_instance_id.as_str())
        .collect();
    assert_eq!(chosen_ids, vec!["inst-b-08", "inst-c-12"]);

    // Single voucher below min_transfer_amount is excluded.
    let mut w_dust = setup_in_memory_wallet(&ACTORS.alice.identity);
    w_dust.add_voucher_instance(
        "inst-3".into(),
        mk_voucher("v3", "3"),
        VoucherStatus::Active,
    );
    let err_dust = prepare_transfer_with_rules(
        &w_dust,
        None,
        dec!(3),
        Some("std-rules"),
        None,
        &recipient_id,
        None,
        Some(&min_rules),
        None,
    )
    .unwrap_err();
    match err_dust {
        VoucherCoreError::Wallet(WalletError::InvalidAmount { ref reason }) => {
            assert!(
                reason.contains("No active vouchers"),
                "Unexpected reason for dust exclusion: {reason}"
            );
        }
        other => panic!("Expected InvalidAmount when only dust voucher exists, got: {other:?}"),
    }
}

#[test]
fn audit_p10_reputation_provider_surfaces_new_offense_despite_local_resolved_override() {
    use human_money_core::models::conflict::TrustStatus;

    let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    let bob_id = &ACTORS.bob.user_id;

    let mut proof_p1 =
        build_signed_ephemeral_proof(&ACTORS.alice.identity, 77, "2026-08-24T12:00:00Z");
    proof_p1.proof_id = "proof-p1".to_string();
    proof_p1.offender_id = bob_id.clone();

    wallet.proof_store.proofs.insert(
        "proof-p1".to_string(),
        ProofStoreEntry {
            proof: proof_p1,
            local_override: true,
            local_note: Some("settled P1".to_string()),
            conflict_role: ConflictRole::Witness,
        },
    );

    let new_offense_provider = |_: &str| TrustStatus::KnownOffender("proof-p2".to_string());
    assert_eq!(
        wallet.check_reputation_with_provider(bob_id, Some(&new_offense_provider)),
        TrustStatus::KnownOffender("proof-p2".to_string())
    );

    let same_offense_provider = |_: &str| TrustStatus::KnownOffender("proof-p1".to_string());
    assert_eq!(
        wallet.check_reputation_with_provider(bob_id, Some(&same_offense_provider)),
        TrustStatus::Resolved {
            proof_id: "proof-p1".to_string(),
            note: Some("settled P1".to_string()),
        }
    );
}

#[test]
fn audit_p1_l2_chunking_handles_over_64_offline_hops_within_256_depth() {
    use human_money_core::models::l2_intent::L2SendIntent;
    use human_money_core::services::l2_gateway::{
        build_chunked_committee_batch_requests, build_committee_batch_requests,
    };
    use human_money_core::storage::{AuthMethod, FileStorage, seal_service::SealService};
    use human_money_core::wallet::Wallet;
    let dir = tempdir().unwrap();
    let (mut app, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "P1", PW);
    let (manifest, _, keys, _) = make_test_committee_manifest([21, 22, 23], 29, 30);
    let anchor_id = manifest.rev1_anchor_id().unwrap();

    // Build 70 sequential entries (> 64 PHP request bound, well within MAX_PATH_DEPTH = 256).
    let entries = build_sequential_dummy_lock_entries(&anchor_id, 70);

    let nonce = [0x99; 32];
    let err_over_cap = build_committee_batch_requests(
        &anchor_id,
        &manifest,
        &[],
        &entries,
        &nonce,
        &HashMap::new(),
    )
    .unwrap_err();
    assert!(
        matches!(
            err_over_cap,
            VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg))
                if msg.contains("MAX_SYNC_LOCK_ENTRIES_PER_REQUEST")
        ),
        "Single packet > 64 entries must reject with SecurityViolation, got: {err_over_cap:?}"
    );
    let waves = build_chunked_committee_batch_requests(
        &anchor_id,
        &manifest,
        &[],
        &entries,
        &nonce,
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(waves.len(), 2);
    assert_eq!(waves[0][0].1.entries.len(), 64);
    assert_eq!(waves[1][0].1.entries.len(), 6);

    // Stage the 70-entry intent in wallet storage and verify sequential wave progression via AppService.
    app.logout();
    let wallet_dir = dir.path().join(&prof.folder_name);
    {
        let mut storage = FileStorage::new(&wallet_dir);
        let auth = AuthMethod::Password(PW);
        let (mut wallet, identity) = Wallet::load(&storage, &auth, "test-id".to_string()).unwrap();
        wallet.profile.l2_send_intents.insert(
            "deep-intent".to_string(),
            L2SendIntent {
                local_instance_id: "deep-intent".to_string(),
                anchor_id,
                entries: entries.clone(),
                manifest: manifest.clone(),
                genesis_tickets: Vec::new(),
                transaction_bytes: b"{}".to_vec(),
                created_at_ms: 1_760_000_000_000,
                root_valid_until_ms: 1_900_000_000_000,
                collected_receipts: Vec::new(),
                created_change_local_id: None,
                terminal_resolution: None,
            },
        );
        wallet.save(&mut storage, &identity, &auth).unwrap();
        SealService::persist_seal_for_wallet_state(&mut storage, &identity, &auth, &wallet)
            .unwrap();
    }
    app.login(&prof.folder_name, PW, false, "test-id".to_string())
        .unwrap();

    let all_chunks = app
        .build_intent_committee_request_chunks("deep-intent", &nonce, &HashMap::new(), true)
        .unwrap();
    assert_eq!(all_chunks.len(), 2);
    assert_eq!(all_chunks[0].len(), 3);
    assert_eq!(all_chunks[0][0].1.entries.len(), 64);
    assert_eq!(all_chunks[1][0].1.entries.len(), 6);

    // Execute Wave 1 (entries 0..64): receipt collection must keep intent non-terminal.
    let wave1 = app
        .build_intent_committee_requests("deep-intent", &nonce, &HashMap::new(), true)
        .unwrap();
    assert_eq!(wave1[0].1.entries.len(), 64);
    let wave1_receipts = sign_first_write_receipts_for_entries(
        &anchor_id,
        &keys,
        manifest.retain_until_quarter,
        &entries[..64],
        1,
        [0x11; 32],
        nonce,
    );
    let (res1, equiv1) = app
        .record_intent_server_receipts(
            "deep-intent",
            &nonce,
            &wave1_receipts,
            None,
            0,
            1_760_000_000_100,
            Some(PW),
        )
        .unwrap();
    assert!(equiv1.is_none());
    assert!(res1.is_none(), "Wave 1 does not yet confirm target slot 69");

    // Execute Wave 2 (remaining entries 64..70): confirms target slot 69.
    let wave2 = app
        .build_intent_committee_requests("deep-intent", &nonce, &HashMap::new(), true)
        .unwrap();
    assert_eq!(wave2[0].1.entries.len(), 6);
    assert_eq!(
        wave2[0].1.known_head_receipt.as_ref().map(|r| r.write_seq),
        Some(64)
    );
    let wave2_receipts = sign_first_write_receipts_for_entries(
        &anchor_id,
        &keys,
        manifest.retain_until_quarter,
        &entries[64..],
        65,
        [0x12; 32],
        nonce,
    );
    let (res2, equiv2) = app
        .record_intent_server_receipts(
            "deep-intent",
            &nonce,
            &wave2_receipts,
            None,
            0,
            1_760_000_000_200,
            Some(PW),
        )
        .unwrap();
    assert!(equiv2.is_none());
    assert!(
        matches!(
            res2,
            Some(IntentTerminalResolution::Confirmed {
                resolved_at_ms: 1_760_000_000_200
            })
        ),
        "Wave 2 must confirm target slot 69, got: {res2:?}"
    );
}

#[test]
fn audit_p3_compare_remote_seal_with_chain_verifies_signed_intermediates_and_rejects_forgery() {
    use human_money_core::models::seal::{SealSyncState, WalletSeal};

    let dir = tempdir().unwrap();
    let (mut svc, _) = setup_service_with_profile(dir.path(), &ACTORS.alice, "P3", PW);
    let local_seal = svc.get_current_seal().unwrap().expect("local seal");
    let dev_id = svc.with_wallet(|w| w.local_instance_id.clone()).unwrap();

    // Advance genuine signed chain gap > 1: s0 -> s1 -> s2 -> s3
    let s1 = local_seal
        .update(&ACTORS.alice.identity, &"1".repeat(64), &dev_id)
        .unwrap();
    let s2 = s1
        .update(&ACTORS.alice.identity, &"2".repeat(64), &dev_id)
        .unwrap();
    let s3 = s2
        .update(&ACTORS.alice.identity, &"3".repeat(64), &dev_id)
        .unwrap();

    let genuine_chain = vec![local_seal.clone(), s1.clone(), s2.clone(), s3.clone()];
    assert_eq!(
        svc.compare_remote_seal_with_chain(&s3, &genuine_chain, Some(PW))
            .unwrap(),
        SealSyncState::RemoteIsNewer
    );
    assert_eq!(svc.get_seal_lock_reason(Some(PW)).unwrap(), None);

    // Attack 1: Spliced fork skipping/forging intermediate branch must fail closed -> ForkDetected + lock
    let fork_b2 = s1
        .update(&ACTORS.alice.identity, &"b".repeat(64), &dev_id)
        .unwrap();
    let fork_b3 = fork_b2
        .update(&ACTORS.alice.identity, &"c".repeat(64), &dev_id)
        .unwrap();
    let spliced_fake_chain = vec![local_seal.clone(), fork_b2, fork_b3.clone()];
    assert_eq!(
        WalletSeal::compare_seals_with_chain(
            &local_seal,
            std::slice::from_ref(&local_seal),
            &fork_b3,
            &spliced_fake_chain,
        ),
        SealSyncState::ForkDetected
    );

    // Attack 2: Corrupted intermediate signature in chain passed to AppService must lock with ForkDetected
    let mut corrupted_chain = genuine_chain.clone();
    corrupted_chain[1].signature = "forged-intermediate-sig".to_string();
    assert_eq!(
        svc.compare_remote_seal_with_chain(&s3, &corrupted_chain, Some(PW))
            .unwrap(),
        SealSyncState::ForkDetected
    );
    assert_eq!(
        svc.get_seal_lock_reason(Some(PW)).unwrap(),
        Some(SealLockReason::ForkDetected)
    );
}

fn setup_guarantor_claim_bundle(
    dir: &Path,
) -> (
    AppService,
    AnchorManifest,
    [SigningKey; 3],
    HashMap<String, String>,
    String,
    Vec<u8>,
) {
    use human_money_core::L2TransferMode;
    use human_money_core::models::secure_container::{ContainerConfig, PrivacyMode};

    let (mut alice, _) = setup_service_with_profile(&dir.join("alice"), &ACTORS.alice, "Alice", PW);
    let (mut bob, _) = setup_service_with_profile(&dir.join("bob"), &ACTORS.bob, "Bob", PW);
    let (mut charlie, _) =
        setup_service_with_profile(&dir.join("charlie"), &ACTORS.charlie, "Charlie", PW);

    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let charlie_id = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let (manifest, tickets, keys, cmig) = make_test_committee_manifest([41, 42, 43], 49, 50);
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    alice
        .register_l2_anchor_template(manifest.clone(), tickets.clone(), Some(PW))
        .unwrap();

    let toml_str = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let mut standards = HashMap::new();
    standards.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        toml_str.clone(),
    );

    let v_init = alice
        .create_new_voucher(
            &toml_str,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(PW),
        )
        .unwrap();
    let init = &v_init.transactions[0];
    let root_slot = derive_slot(
        &anchor_id,
        &decode_bs58_fixed::<32>(&init.t_id, "id").unwrap(),
    );
    let gen_pub =
        decode_bs58_fixed::<32>(init.sender_ephemeral_pub.as_deref().unwrap(), "gp").unwrap();
    let rms = sign_root_mig_auth(&cmig, &anchor_id, &root_slot, &gen_pub);
    alice
        .register_l2_root_mig_sig(&init.t_id, rms, Some(PW))
        .unwrap();

    // Charlie signs as guarantor and Alice attaches the signature.
    let charlie_details = charlie
        .with_wallet(|w| w.profile.to_public_profile_with_id(false))
        .unwrap();
    let g_sig_bundle = charlie
        .create_detached_signature_response_bundle(
            &v_init,
            "guarantor",
            None,
            Some(charlie_details),
            ContainerConfig::TargetDid(alice_id, PrivacyMode::TrialDecryption),
            Some(PW),
        )
        .unwrap();
    let alice_lid = alice
        .process_and_attach_signature(&g_sig_bundle, &standards, None, Some(PW))
        .unwrap();

    // Alice sends voucher to Bob.
    let transfer = alice
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: bob_id,
                sources: vec![SourceTransfer {
                    local_instance_id: alice_lid,
                    amount_to_send: "100.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(PW),
            0,
        )
        .unwrap();

    bob.register_l2_anchor_template(manifest.clone(), tickets, Some(PW))
        .unwrap();
    bob.register_l2_root_mig_sig(&init.t_id, rms, Some(PW))
        .unwrap();
    let recv = bob
        .receive_bundle(&transfer.bundle_bytes, &standards, None, Some(PW), false)
        .unwrap();
    let bob_lid = recv.involved_vouchers[0].clone();

    // Bob creates guarantor claim bundle addressed to Charlie (full 100.00 claim).
    let (claim_res, _) = bob
        .create_guarantor_claim_bundle(
            &bob_lid,
            &charlie_id,
            "100.00",
            &toml_str,
            Some(false),
            None,
            L2TransferMode::DurableIntent(0),
            Some(PW),
        )
        .unwrap();

    (
        charlie,
        manifest,
        keys,
        standards,
        toml_str,
        claim_res.bundle_bytes,
    )
}

#[test]
fn audit_p9_checkout_accepts_archived_guarantor_claim() {
    let dir = tempdir().unwrap();
    let (mut charlie, manifest, keys, standards, _toml_str, claim_bundle_bytes) =
        setup_guarantor_claim_bundle(dir.path());
    let trusted_all: Vec<LockPubKey> = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();

    // Charlie runs PoS online checkout on the guarantor claim bundle.
    let now_ms = 1_760_000_000_000u64;
    let (ctx, reqs) = charlie
        .prepare_checkout_requests(
            "claim-pos-1",
            &claim_bundle_bytes,
            0,
            now_ms,
            &HashMap::new(),
            Some(PW),
        )
        .unwrap();

    let decoded_entries: Vec<LockEntry> = reqs[0]
        .1
        .entries
        .iter()
        .map(|h| LockEntry::from_wire_bytes(&hex::decode(h).unwrap()).unwrap())
        .collect();
    let last_entry = decoded_entries.last().unwrap();
    let mut receipts = Vec::new();
    for (idx, sk) in keys.iter().enumerate() {
        let lock_pub = sk.verifying_key().to_bytes();
        let mut r = LockReceipt {
            kind: LockReceiptKind::FirstWrite,
            lock_pub,
            bucket: derive_bucket(&ctx.anchor_id, &lock_pub),
            slot: last_entry.slot,
            child_lock: last_entry.child_lock,
            entry_hash: last_entry.entry_hash().unwrap(),
            retain_until_quarter: manifest.retain_until_quarter,
            manifest_revision: manifest.revision,
            write_seq: (idx + 1) as u64,
            bucket_head: [0x5A; 32],
            recipient_nonce: ctx.recipient_nonce,
            sig: [0; 64],
        };
        r.sig = sk.sign(&r.digest()).to_bytes();
        receipts.push(r);
    }

    let completion = charlie
        .complete_checkout_purchase(
            "claim-pos-1",
            &claim_bundle_bytes,
            &receipts,
            &trusted_all,
            &[],
            &standards,
            now_ms,
            Some(PW),
        )
        .unwrap();
    assert!(completion.newly_committed);

    let (status, last_type) = charlie
        .with_wallet(|w| {
            let imported_id = w
                .profile
                .l2_checkout_purchases
                .get("claim-pos-1")
                .and_then(|p| p.imported_local_instance_id.as_ref())
                .unwrap();
            let inst = w.voucher_store.vouchers.get(imported_id).unwrap();
            (
                inst.status.clone(),
                inst.voucher.transactions.last().unwrap().t_type.clone(),
            )
        })
        .unwrap();
    assert_eq!(status, VoucherStatus::Archived);
    assert_eq!(last_type, "claim");
}
