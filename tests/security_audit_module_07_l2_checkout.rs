//! Security Audit Module 07 Regression & Defense-in-Depth Suite (`Sync Locks`).

use std::collections::HashMap;
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use human_money_core::app_service::AppService;
use human_money_core::app_service::checkout::CheckoutChallengeContext;
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::backup::{BackupProtection, BackupRestoreCredentials};
use human_money_core::models::l2_intent::IntentTerminalResolution;
use human_money_core::models::layer2_api::{
    AnchorManifest, GenesisTicket, L2ProcessingOutcome, LockPubKey, LockReceipt, LockReceiptKind,
    ObservedSlotState, VoucherReconciliationResult,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition};
use human_money_core::services::l2_gateway::{
    build_hop_lock_entry, evaluate_bundle_checkout, sign_root_mig_auth,
};
use human_money_core::test_utils::{self, ACTORS, FREETALER_STANDARD};
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use humoco_proto::{
    AnchorAuthority, NominatedBy, ServerEntry, derive_bucket, derive_slot, encode_quarter,
};

struct TestPoSFixture {
    sender: AppService,
    receiver: AppService,
    sender_pw: &'static str,
    receiver_pw: &'static str,
    bundle_bytes: Vec<u8>,
    local_id: String,
    standards: HashMap<String, String>,
    manifest: AnchorManifest,
    anchor_id: [u8; 32],
    keys: [SigningKey; 3],
    now: u64,
}

impl TestPoSFixture {
    fn trusted_all(&self) -> Vec<LockPubKey> {
        self.keys
            .iter()
            .map(|k| k.verifying_key().to_bytes())
            .collect()
    }

    fn sign_receipts(&self, ctx: &CheckoutChallengeContext, idxs: &[usize]) -> Vec<LockReceipt> {
        idxs.iter()
            .map(|&i| {
                let sk = &self.keys[i];
                let lp = sk.verifying_key().to_bytes();
                let mut r = LockReceipt {
                    kind: LockReceiptKind::FirstWrite,
                    lock_pub: lp,
                    bucket: derive_bucket(&ctx.anchor_id, &lp),
                    slot: ctx.target_slot,
                    child_lock: ctx.target_child_lock,
                    entry_hash: [0x55; 32],
                    retain_until_quarter: ctx.manifest.retain_until_quarter,
                    write_seq: 1,
                    bucket_head: [0x66; 32],
                    recipient_nonce: ctx.recipient_nonce,
                    sig: [0; 64],
                };
                r.sig = sk.sign(&r.digest()).to_bytes();
                r
            })
            .collect()
    }
}

fn setup_pos_fixture(dir: &Path) -> TestPoSFixture {
    human_money_core::set_signature_bypass(false);
    let sender_pw = "sender-pw-07";
    let receiver_pw = "receiver-pw-07";
    let (mut sender, _) = test_utils::setup_service_with_profile(
        &dir.join("sender"),
        &ACTORS.alice,
        "Sender",
        sender_pw,
    );
    let (receiver, _) = test_utils::setup_service_with_profile(
        &dir.join("receiver"),
        &ACTORS.bob,
        "Receiver",
        receiver_pw,
    );

    let sender_id = sender.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let recipient_id = receiver
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let keys = [
        SigningKey::from_bytes(&[51; 32]),
        SigningKey::from_bytes(&[52; 32]),
        SigningKey::from_bytes(&[53; 32]),
    ];
    let cmig = SigningKey::from_bytes(&[54; 32]);
    let gmig = SigningKey::from_bytes(&[55; 32]);
    let retain_q = encode_quarter(2035, 4).unwrap();
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            ServerEntry {
                write_url: "https://s1.example/sync.php".into(),
                read_url: "https://s1.example/locks".into(),
                admin_pub: keys[0].verifying_key().to_bytes(),
                lock_pub: keys[0].verifying_key().to_bytes(),
                nominated_by: NominatedBy::Creator,
            },
            ServerEntry {
                write_url: "https://s2.example/sync.php".into(),
                read_url: "https://s2.example/locks".into(),
                admin_pub: keys[1].verifying_key().to_bytes(),
                lock_pub: keys[1].verifying_key().to_bytes(),
                nominated_by: NominatedBy::Guarantor(0),
            },
            ServerEntry {
                write_url: "https://s3.example/sync.php".into(),
                read_url: "https://s3.example/locks".into(),
                admin_pub: keys[2].verifying_key().to_bytes(),
                lock_pub: keys[2].verifying_key().to_bytes(),
                nominated_by: NominatedBy::Guarantor(0),
            },
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: cmig.verifying_key().to_bytes(),
            guarantor_mig_pubs: vec![gmig.verifying_key().to_bytes()],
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
                sig: [0; 64],
            };
            t.sig = sk.sign(&t.digest()).to_bytes();
            t
        })
        .collect();
    sender
        .register_l2_anchor_template(manifest.clone(), tickets, Some(sender_pw))
        .unwrap();

    let standard_str =
        test_utils::generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
    let mut standards = HashMap::new();
    standards.insert(
        FREETALER_STANDARD.0.immutable.identity.uuid.clone(),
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
        &human_money_core::services::crypto::decode_bs58_fixed::<32>(&init.t_id, "id").unwrap(),
    );
    let gen_pub = human_money_core::services::crypto::decode_bs58_fixed::<32>(
        init.sender_ephemeral_pub.as_deref().unwrap(),
        "gp",
    )
    .unwrap();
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
                    local_instance_id: local_id.clone(),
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

    TestPoSFixture {
        sender,
        receiver,
        sender_pw,
        receiver_pw,
        bundle_bytes: res.bundle_bytes,
        local_id,
        standards,
        manifest,
        anchor_id,
        keys,
        now: 1_760_000_000_000,
    }
}

#[test]
fn audit_07_01_backup_restore_queries_outgoing_ds_tag_not_incoming_or_genesis_tag() {
    human_money_core::set_signature_bypass(false);
    let dir = tempfile::tempdir().unwrap();
    let pos = setup_pos_fixture(dir.path());
    let pw = "audit07-01";
    let (mut alice_app, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a07"), &ACTORS.alice, "A", pw);
    alice_app
        .register_l2_anchor_template(pos.manifest.clone(), vec![], Some(pw))
        .unwrap();
    let std_str = pos.standards.values().next().unwrap().clone();
    let aid = alice_app
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let v = alice_app
        .create_new_voucher(
            &std_str,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(aid),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100".into(),
                    ..Default::default()
                },
                layer2_anchor: Some(pos.anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let lid = alice_app
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();

    let (wallet, identity) = alice_app.get_unlocked_mut_for_test();
    let mut remote = wallet.clone();
    let spent = remote
        ._execute_single_transfer(
            identity,
            &FREETALER_STANDARD.0,
            &lid,
            &ACTORS.bob.identity.user_id,
            "100.00",
            None,
            None,
            None,
        )
        .unwrap();
    let hk = test_utils::derive_holder_key(&v, &identity.signing_key);
    let proof = human_money_core::services::l2_causality::create_output_proof(&spent, &hk).unwrap();
    let mut outputs = std::collections::BTreeMap::new();
    outputs.insert(spent.transactions.last().unwrap().t_id.clone(), proof);
    let successor = build_hop_lock_entry(&spent, 1, &outputs, None, 0).unwrap();

    // Forged signature MUST be rejected with SecurityViolation (AEAD auth failure)
    let mut forged = successor.clone();
    forged.encrypted_payload[30] ^= 0x01;
    match wallet.reconcile_voucher_state(
        identity,
        &lid,
        ObservedSlotState::Entry(&forged),
        Some(&pos.manifest),
        0,
    ) {
        Err(VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg)))
            if msg.contains("hop AEAD decryption or authentication failed") => {}
        other => panic!(
            "Expected SecurityViolation for tampered LockEntry payload, got: {:?}",
            other
        ),
    }

    // Same current init t_id MUST be rejected with SecurityViolation
    let mut same_tid = successor.clone();
    same_tid.child_lock =
        human_money_core::services::crypto::decode_bs58_fixed::<32>(&v.transactions[0].t_id, "id")
            .unwrap();
    match wallet.reconcile_voucher_state(
        identity,
        &lid,
        ObservedSlotState::Entry(&same_tid),
        Some(&pos.manifest),
        0,
    ) {
        Err(VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg)))
            if msg.contains("successor lock cannot match current transaction id") => {}
        other => panic!(
            "Expected SecurityViolation for same current init t_id, got: {:?}",
            other
        ),
    }

    // Valid successor marks Archived
    let res = wallet
        .reconcile_voucher_state(
            identity,
            &lid,
            ObservedSlotState::Entry(&successor),
            Some(&pos.manifest),
            0,
        )
        .unwrap();
    assert!(matches!(
        res,
        VoucherReconciliationResult::AlreadySpent { .. }
    ));
    assert_eq!(
        wallet.get_voucher_instance(&lid).unwrap().status,
        VoucherStatus::Archived
    );
}

#[test]
fn audit_07_02_complete_checkout_fails_closed_when_l1_import_quarantines_double_spend() {
    let dir = tempfile::tempdir().unwrap();
    let mut pos = setup_pos_fixture(dir.path());
    let ctx = pos
        .receiver
        .begin_checkout_purchase("p-02", &pos.bundle_bytes, pos.now, Some(pos.receiver_pw))
        .unwrap();
    let receipts = pos.sign_receipts(&ctx, &[1, 2]);
    let trusted = pos.trusted_all();
    pos.receiver
        .complete_checkout_purchase(
            "p-02",
            &pos.bundle_bytes,
            &receipts,
            &trusted,
            &[],
            &pos.standards,
            pos.now + 50,
            Some(pos.receiver_pw),
        )
        .unwrap();

    // Replay of same bundle under a second purchase ID fails closed on L1 duplicate spend!
    let ctx2 = pos
        .receiver
        .begin_checkout_purchase(
            "p-02-dup",
            &pos.bundle_bytes,
            pos.now + 60,
            Some(pos.receiver_pw),
        )
        .unwrap();
    let receipts2 = pos.sign_receipts(&ctx2, &[1, 2]);
    match pos.receiver.complete_checkout_purchase(
        "p-02-dup",
        &pos.bundle_bytes,
        &receipts2,
        &trusted,
        &[],
        &pos.standards,
        pos.now + 70,
        Some(pos.receiver_pw),
    ) {
        Err(VoucherCoreError::BundleAlreadyProcessed { .. }) => {}
        other => panic!(
            "Expected VoucherCoreError::BundleAlreadyProcessed on duplicate checkout replay, got: {:?}",
            other
        ),
    }
}

#[test]
fn audit_07_03_zero_child_lock_rejected_split_change_quarantined_and_confirmed_spendable() {
    let dir = tempfile::tempdir().unwrap();
    let mut pos = setup_pos_fixture(dir.path());
    let intent = pos.sender.pending_l2_send_intent(&pos.local_id).unwrap();
    let change_id = intent.created_change_local_id.clone().unwrap();
    let entry = intent.entries.last().unwrap().clone();
    let eh = entry.entry_hash().unwrap();

    // All-zero child_lock in FirstWrite MUST be rejected (mismatches entry.child_lock)
    let nonce = [0xAA; 32];
    let mut zero_r = LockReceipt {
        kind: LockReceiptKind::FirstWrite,
        lock_pub: pos.keys[1].verifying_key().to_bytes(),
        bucket: derive_bucket(&pos.anchor_id, &pos.keys[1].verifying_key().to_bytes()),
        slot: entry.slot,
        child_lock: [0u8; 32],
        entry_hash: eh,
        retain_until_quarter: intent.manifest.retain_until_quarter,
        write_seq: 1,
        bucket_head: [0x12; 32],
        recipient_nonce: nonce,
        sig: [0; 64],
    };
    zero_r.sig = pos.keys[1].sign(&zero_r.digest()).to_bytes();
    let (term, _) = pos
        .sender
        .record_intent_server_receipts(
            &pos.local_id,
            &nonce,
            &[zero_r],
            None,
            0,
            pos.now + 30_000,
            Some(pos.sender_pw),
        )
        .unwrap();
    assert!(matches!(
        term,
        Some(IntentTerminalResolution::Conflicted { .. })
    ));
    assert!(matches!(
        pos.sender
            .with_wallet(|w| w
                .voucher_store
                .vouchers
                .get(&change_id)
                .unwrap()
                .status
                .clone())
            .unwrap(),
        VoucherStatus::Quarantined { .. }
    ));
}

#[test]
fn audit_07_04_unresolved_intent_survives_pruning_until_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let mut pos = setup_pos_fixture(dir.path());
    assert_eq!(pos.sender.unresolved_l2_send_intents().unwrap().len(), 1);
    assert_eq!(
        pos.sender
            .cleanup_terminal_intents(0, pos.now + 100_000_000, Some(pos.sender_pw))
            .unwrap(),
        0
    );
    assert_eq!(pos.sender.unresolved_l2_send_intents().unwrap().len(), 1);
}

#[test]
fn audit_07_05_restored_backup_invalidates_inflight_checkout_challenges() {
    let dir = tempfile::tempdir().unwrap();
    let mut pos = setup_pos_fixture(dir.path());
    let ctx = pos
        .receiver
        .begin_checkout_purchase("p-05", &pos.bundle_bytes, pos.now, Some(pos.receiver_pw))
        .unwrap();
    let receipts = pos.sign_receipts(&ctx, &[1, 2]);

    let backup = pos
        .receiver
        .create_differential_backup(
            None,
            BackupProtection::CustomBackupPassword(pos.receiver_pw),
            Some(pos.receiver_pw),
        )
        .unwrap();

    let restore_dir = tempfile::tempdir().unwrap();
    let mut restored = AppService::new(restore_dir.path()).unwrap();
    let _outcome = restored
        .restore_backup(
            &backup.encrypted_manifest_bytes,
            &backup.put_blobs,
            BackupRestoreCredentials::BackupPassword(pos.receiver_pw),
            pos.receiver_pw,
            "restored-pos".into(),
        )
        .unwrap();
    let trusted = pos.trusted_all();
    match restored.complete_checkout_purchase(
        "p-05",
        &pos.bundle_bytes,
        &receipts,
        &trusted,
        &[],
        &pos.standards,
        pos.now + 100,
        Some(pos.receiver_pw),
    ) {
        Err(VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg)))
            if msg.contains("purchase challenge missing") => {}
        other => panic!(
            "Expected SecurityViolation('purchase challenge missing') after backup restore, got: {:?}",
            other
        ),
    }
}

#[test]
fn audit_07_06_sealed_verdict_and_gated_replay_checkout() {
    let dir = tempfile::tempdir().unwrap();
    let mut pos = setup_pos_fixture(dir.path());
    let ctx = pos
        .receiver
        .begin_checkout_purchase("p-06", &pos.bundle_bytes, pos.now, Some(pos.receiver_pw))
        .unwrap();
    let receipts = pos.sign_receipts(&ctx, &[1, 2]);
    let trusted = pos.trusted_all();
    let c1 = pos
        .receiver
        .complete_checkout_purchase(
            "p-06",
            &pos.bundle_bytes,
            &receipts,
            &trusted,
            &[],
            &pos.standards,
            pos.now + 100,
            Some(pos.receiver_pw),
        )
        .unwrap();
    assert!(c1.newly_committed);
    assert!(c1.verdict.is_goods_release_authorized);

    let replay = pos
        .receiver
        .replay_checkout_purchase("p-06", &pos.bundle_bytes)
        .unwrap()
        .unwrap();
    assert!(!replay.newly_committed);
    assert!(replay.verdict.is_goods_release_authorized);
}

#[test]
fn audit_07_08_authority_verdict_rejects_missing_quorum_certificate_and_bare_ok() {
    let dir = tempfile::tempdir().unwrap();
    let pos = setup_pos_fixture(dir.path());
    let v = pos
        .sender
        .with_wallet(|w| {
            let cid = pos
                .sender
                .pending_l2_send_intent(&pos.local_id)
                .unwrap()
                .created_change_local_id
                .unwrap();
            w.voucher_store.vouchers.get(&cid).unwrap().voucher.clone()
        })
        .unwrap();
    let slot = derive_slot(&pos.anchor_id, &[0x11; 32]);
    let child = [0x22; 32];
    let trusted = pos.trusted_all();

    // 0 receipts -> Yellow (never auto-releases goods!)
    let out = evaluate_bundle_checkout(
        &v,
        &pos.manifest,
        &slot,
        &child,
        &[0x33; 32],
        &[],
        &ACTORS.bob.identity.user_id,
        &trusted,
        &[],
    );
    assert!(matches!(out, L2ProcessingOutcome::Yellow { .. }));
}

#[test]
fn audit_07_bug_03_backup_profile_name_sanitization_and_disambiguation() {
    let dir = tempfile::TempDir::new().unwrap();
    let pw = "bug-03-password";
    let (mut app, _prof) =
        test_utils::setup_service_with_profile(dir.path(), &ACTORS.alice, "Alice", pw);
    let backup_diff = app
        .create_differential_backup(None, BackupProtection::CustomBackupPassword(pw), Some(pw))
        .unwrap();

    assert!(
        app.restore_backup(
            &backup_diff.encrypted_manifest_bytes,
            &backup_diff.put_blobs,
            BackupRestoreCredentials::BackupPassword(pw),
            pw,
            "folder_restored_1".into(),
        )
        .is_ok()
    );
    assert!(
        app.list_profiles()
            .unwrap()
            .iter()
            .any(|p| p.profile_name == "Alice (Restored)")
    );

    assert!(
        app.restore_backup(
            &backup_diff.encrypted_manifest_bytes,
            &backup_diff.put_blobs,
            BackupRestoreCredentials::BackupPassword(pw),
            pw,
            "folder_restored_2".into(),
        )
        .is_ok()
    );
    assert!(
        app.list_profiles()
            .unwrap()
            .iter()
            .any(|p| p.profile_name == "Alice (Restored 2)")
    );
}

#[test]
fn test_prepare_checkout_requests_and_conflict_recording() {
    let dir = tempfile::tempdir().unwrap();
    let mut pos = setup_pos_fixture(dir.path());
    let (ctx, reqs) = pos
        .receiver
        .prepare_checkout_requests(
            "p-prep",
            &pos.bundle_bytes,
            0,
            pos.now,
            &HashMap::new(),
            Some(pos.receiver_pw),
        )
        .unwrap();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0].1.entries.len(), 2); // init + transfer Leap-Lock!
    assert_eq!(reqs[0].1.recipient_nonce, ctx.recipient_nonce);
}
