//! # tests/mutation_hardening_l2_and_reconciliation.rs
//!
//! Targeted mutation hardening tests for Sync Lock reconciliation, checkout, and intent lifecycle:
//! - `src/wallet/reconciliation.rs`
//! - `src/app_service/checkout.rs`
//! - `src/app_service/l2_intents.rs`

use std::collections::HashMap;
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use human_money_core::app_service::AppService;
use human_money_core::app_service::checkout::CheckoutChallengeContext;
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::l2_intent::{IntentTerminalResolution, L2SendIntent};
use human_money_core::models::layer2_api::{
    AnchorManifest, GenesisTicket, LockPubKey, LockReceipt, LockReceiptKind, ObservedSlotState,
    VoucherReconciliationResult,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition};
use human_money_core::services::bundle_processor::MAX_CONTAINER_BYTES;
use human_money_core::services::l2_gateway::{build_hop_lock_entry, sign_root_mig_auth};
use human_money_core::test_utils::{self, ACTORS, REGULAR_TEST_STANDARD};
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use humoco_proto::{AnchorAuthority, NominatedBy, derive_bucket, derive_slot, encode_quarter};

struct TestPoSFixture {
    sender: AppService,
    receiver: AppService,
    sender_pw: &'static str,
    receiver_pw: &'static str,
    bundle_bytes: Vec<u8>,
    standards: HashMap<String, String>,
    manifest: AnchorManifest,
    anchor_id: [u8; 32],
    keys: [SigningKey; 3],
    now: u64,
}

impl TestPoSFixture {
    fn receipts_for_context(
        &self,
        ctx: &CheckoutChallengeContext,
        keys: &[&SigningKey],
    ) -> Vec<LockReceipt> {
        keys.iter()
            .map(|sk| {
                let lp = sk.verifying_key().to_bytes();
                let mut r = LockReceipt {
                    kind: LockReceiptKind::FirstWrite,
                    lock_pub: lp,
                    bucket: derive_bucket(&ctx.anchor_id, &lp),
                    slot: ctx.target_slot,
                    child_lock: ctx.target_child_lock,
                    entry_hash: [0x55; 32],
                    retain_until_quarter: ctx.manifest.retain_until_quarter,
                    manifest_revision: ctx.manifest.revision,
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
    let sender_pw = "sender-pw-hardening";
    let receiver_pw = "receiver-pw-hardening";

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
        SigningKey::from_bytes(&[21; 32]),
        SigningKey::from_bytes(&[22; 32]),
        SigningKey::from_bytes(&[23; 32]),
    ];
    let creator_mig_sk = SigningKey::from_bytes(&[24; 32]);
    let g_mig_sk = SigningKey::from_bytes(&[25; 32]);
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
            creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![g_mig_sk.verifying_key().to_bytes()],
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
    sender
        .register_l2_anchor_template(manifest.clone(), tickets, Some(sender_pw))
        .unwrap();

    let standard_str = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let standard_uuid = REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone();
    let mut standards = HashMap::new();
    standards.insert(standard_uuid, standard_str.clone());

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
    let rms = sign_root_mig_auth(&creator_mig_sk, &anchor_id, &root_slot, &gen_pub);
    sender
        .register_l2_root_mig_sig(&init.t_id, rms, Some(sender_pw))
        .unwrap();

    let local_id = sender
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, inst)| inst.voucher.voucher_id == voucher.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();

    let req = MultiTransferRequest {
        recipient_id,
        sources: vec![SourceTransfer {
            local_instance_id: local_id,
            amount_to_send: "30".into(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: Some(false),
        wot_sync_json: None,
        contact_card_json: None,
    };

    let res = sender
        .create_transfer_bundle_with_l2_intents(req, &standards, None, Some(sender_pw), 0)
        .unwrap();

    TestPoSFixture {
        sender,
        receiver,
        sender_pw,
        receiver_pw,
        bundle_bytes: res.bundle_bytes,
        standards,
        manifest,
        anchor_id,
        keys,
        now: 1_760_000_000_000,
    }
}

fn create_anchored_voucher_in_app(
    app: &mut AppService,
    pw: &str,
    standard_str: &str,
    anchor_id: [u8; 32],
    amount: &str,
) -> (human_money_core::models::voucher::Voucher, String) {
    let owner_id = app.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let v = app
        .create_new_voucher(
            standard_str,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(owner_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: amount.into(),
                    ..Default::default()
                },
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let local_id = app
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, inst)| inst.voucher.voucher_id == v.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();
    (v, local_id)
}

#[test]
fn test_build_voucher_status_query_and_reconcile_state_by_deed_voucher_id_and_multi_voucher() {
    human_money_core::set_signature_bypass(false);

    let dir = tempfile::TempDir::new().unwrap();
    let pw = "hardening-recon-pw";
    let (mut alice_app, _) =
        test_utils::setup_service_with_profile(dir.path(), &ACTORS.alice, "Alice", pw);
    let fix = setup_pos_fixture(&dir.path().join("manifest_src"));
    alice_app
        .register_l2_anchor_template(fix.manifest.clone(), vec![], Some(pw))
        .unwrap();

    let standard_str = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let standard_def = REGULAR_TEST_STANDARD.0.clone();

    let (_v1, v1_local_id) =
        create_anchored_voucher_in_app(&mut alice_app, pw, &standard_str, fix.anchor_id, "50");
    let (v2, v2_local_id) =
        create_anchored_voucher_in_app(&mut alice_app, pw, &standard_str, fix.anchor_id, "75");

    // 1 & 2: Read targets work via both local_instance_id and deed voucher_id, distinct per voucher
    {
        let (wallet, identity) = alice_app.get_unlocked_for_test();
        let t1 = wallet
            .build_voucher_read_targets(identity, &v1_local_id, None)
            .unwrap();
        let t2_local = wallet
            .build_voucher_read_targets(identity, &v2_local_id, None)
            .unwrap();
        let t2_deed = wallet
            .build_voucher_read_targets(identity, &v2.voucher_id, None)
            .unwrap();
        assert_eq!(t2_local.slot, t2_deed.slot);
        assert_ne!(t1.slot, t2_local.slot);
    }

    // 3: Reconcile quorum-covering 404s -> UnspentSafe by deed voucher_id without disturbing siblings
    {
        let (wallet, identity) = alice_app.get_unlocked_mut_for_test();
        let res = wallet
            .reconcile_voucher_state(
                identity,
                &v2.voucher_id,
                ObservedSlotState::ConfirmedEmpty {
                    responded_404: fix.manifest.servers.len(),
                    total_servers: fix.manifest.servers.len(),
                    threshold: u16::from(fix.manifest.threshold),
                },
                None,
                0,
            )
            .unwrap();
        assert!(matches!(res, VoucherReconciliationResult::UnspentSafe));
        assert_eq!(
            wallet
                .voucher_store
                .vouchers
                .get(&v1_local_id)
                .unwrap()
                .status,
            VoucherStatus::Active
        );
        assert_eq!(
            wallet
                .voucher_store
                .vouchers
                .get(&v2_local_id)
                .unwrap()
                .status,
            VoucherStatus::Active
        );
    }

    // 4: Reconcile spent successor -> Archives ONLY v2, keeping v1 Active
    let mut alice_clone = alice_app.get_wallet_for_test().unwrap().clone();
    let spent_v2 = alice_clone
        ._execute_single_transfer(
            &ACTORS.alice.identity,
            &standard_def,
            &v2_local_id,
            &ACTORS.bob.identity.user_id,
            "10.00",
            None,
            None,
            None,
        )
        .unwrap();
    let holder_key = {
        let (wallet, identity) = alice_app.get_unlocked_for_test();
        wallet.rederive_secret_seed(&v2, identity).unwrap()
    };
    let p2 = human_money_core::services::l2_causality::create_output_proof(&spent_v2, &holder_key)
        .unwrap();
    let mut outputs = std::collections::BTreeMap::new();
    outputs.insert(spent_v2.transactions.last().unwrap().t_id.clone(), p2);
    let entry_t2 = build_hop_lock_entry(&spent_v2, 1, &outputs, None, 0).unwrap();

    {
        let (wallet, identity) = alice_app.get_unlocked_mut_for_test();
        let res = wallet
            .reconcile_voucher_state(
                identity,
                &v2.voucher_id,
                ObservedSlotState::Entry(&entry_t2),
                Some(&fix.manifest),
                0,
            )
            .unwrap();
        assert!(matches!(
            res,
            VoucherReconciliationResult::AlreadySpent { .. }
        ));
        assert_eq!(
            wallet
                .voucher_store
                .vouchers
                .get(&v2_local_id)
                .unwrap()
                .status,
            VoucherStatus::Archived
        );
        assert_eq!(
            wallet
                .voucher_store
                .vouchers
                .get(&v1_local_id)
                .unwrap()
                .status,
            VoucherStatus::Active
        );
    }
}

#[test]
fn test_complete_checkout_purchase_oversized_bundle_boundary() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut pos = setup_pos_fixture(dir.path());
    let oversized = vec![0u8; MAX_CONTAINER_BYTES + 1];
    let trusted: Vec<LockPubKey> = pos
        .keys
        .iter()
        .map(|k| k.verifying_key().to_bytes())
        .collect();
    match pos.receiver.complete_checkout_purchase(
        "purchase-oversized",
        &oversized,
        &[],
        &trusted,
        &[],
        &pos.standards,
        pos.now,
        Some(pos.receiver_pw),
    ) {
        Err(VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg)))
            if msg.contains("purchase bundle too large") => {}
        other => panic!(
            "Expected SecurityViolation('purchase bundle too large'), got: {:?}",
            other
        ),
    }
}

#[test]
fn test_complete_checkout_purchase_authority_mismatch_network_or_committee() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut pos = setup_pos_fixture(dir.path());
    let ctx = pos
        .receiver
        .begin_checkout_purchase(
            "purchase-mismatch",
            &pos.bundle_bytes,
            pos.now,
            Some(pos.receiver_pw),
        )
        .unwrap();
    let alt_keys = [
        SigningKey::from_bytes(&[91; 32]),
        SigningKey::from_bytes(&[92; 32]),
        SigningKey::from_bytes(&[93; 32]),
    ];
    let bad_receipts = pos.receipts_for_context(&ctx, &[&alt_keys[1], &alt_keys[2]]);
    let trusted: Vec<LockPubKey> = alt_keys
        .iter()
        .map(|k| k.verifying_key().to_bytes())
        .collect();
    match pos.receiver.complete_checkout_purchase(
        "purchase-mismatch",
        &pos.bundle_bytes,
        &bad_receipts,
        &trusted,
        &[],
        &pos.standards,
        pos.now + 100,
        Some(pos.receiver_pw),
    ) {
        Err(VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg)))
            if msg.contains("Quorum") => {}
        other => panic!(
            "Expected SecurityViolation quorum mismatch, got: {:?}",
            other
        ),
    }
}

/// Attack invariant: `complete_checkout_purchase` fails closed with `SecurityViolation`
/// on `ConflictSeen` receipts (leaving checkout incomplete), whereas honest `FirstWrite`
/// receipts on the same challenge complete cleanly (positive baseline).
#[test]
fn test_complete_checkout_purchase_fails_closed_on_conflicts_or_warnings() {
    let dir = tempfile::TempDir::new().unwrap();
    let pos = setup_pos_fixture(dir.path());
    let (mut other_receiver, _) = test_utils::setup_service_with_profile(
        &dir.path().join("other_recv"),
        &ACTORS.bob,
        "Receiver2",
        pos.receiver_pw,
    );

    let ctx = other_receiver
        .begin_checkout_purchase("p-ds", &pos.bundle_bytes, pos.now, Some(pos.receiver_pw))
        .unwrap();
    let mut conf_receipts = pos.receipts_for_context(&ctx, &[&pos.keys[1]]);
    let lp = pos.keys[2].verifying_key().to_bytes();
    let mut cr = LockReceipt {
        kind: LockReceiptKind::ConflictSeen,
        lock_pub: lp,
        bucket: derive_bucket(&ctx.anchor_id, &lp),
        slot: ctx.target_slot,
        child_lock: [0xEE; 32],
        entry_hash: [0xEE; 32],
        retain_until_quarter: ctx.manifest.retain_until_quarter,
        manifest_revision: ctx.manifest.revision,
        write_seq: 2,
        bucket_head: [0x99; 32],
        recipient_nonce: ctx.recipient_nonce,
        sig: [0; 64],
    };
    cr.sig = pos.keys[2].sign(&cr.digest()).to_bytes();
    conf_receipts.push(cr);
    let trusted: Vec<LockPubKey> = pos
        .keys
        .iter()
        .map(|k| k.verifying_key().to_bytes())
        .collect();
    match other_receiver.complete_checkout_purchase(
        "p-ds",
        &pos.bundle_bytes,
        &conf_receipts,
        &trusted,
        &[],
        &pos.standards,
        pos.now + 100,
        Some(pos.receiver_pw),
    ) {
        Err(VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg)))
            if msg.contains("ConflictSeen") => {}
        other => panic!(
            "Expected SecurityViolation for ConflictSeen receipt, got: {:?}",
            other
        ),
    }
    assert!(
        !other_receiver
            .is_checkout_purchase_completed("p-ds", &pos.bundle_bytes)
            .unwrap()
    );

    // Positive control: identical purchase challenge completes once honest FirstWrite receipts arrive.
    let honest_receipts = pos.receipts_for_context(&ctx, &[&pos.keys[1], &pos.keys[2]]);
    let completion = other_receiver
        .complete_checkout_purchase(
            "p-ds",
            &pos.bundle_bytes,
            &honest_receipts,
            &trusted,
            &[],
            &pos.standards,
            pos.now + 110,
            Some(pos.receiver_pw),
        )
        .expect("honest FirstWrite receipts must complete checkout");
    assert!(completion.newly_committed);
    assert!(
        other_receiver
            .is_checkout_purchase_completed("p-ds", &pos.bundle_bytes)
            .unwrap()
    );
}

#[test]
fn test_complete_intent_reconciliation_invalid_proof_before_root_valid_until_rolls_back() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut pos = setup_pos_fixture(dir.path());
    let local_id = pos
        .sender
        .with_wallet(|w| w.profile.l2_send_intents.keys().next().unwrap().clone())
        .unwrap();
    let intent = pos.sender.pending_l2_send_intent(&local_id).unwrap();
    let entry = intent.entries.last().unwrap();
    let bad_receipt = LockReceipt {
        kind: LockReceiptKind::FirstWrite,
        lock_pub: pos.keys[0].verifying_key().to_bytes(),
        bucket: derive_bucket(&intent.anchor_id, &pos.keys[0].verifying_key().to_bytes()),
        slot: entry.slot,
        child_lock: entry.child_lock,
        entry_hash: entry.entry_hash().unwrap(),
        retain_until_quarter: intent.manifest.retain_until_quarter,
        manifest_revision: intent.manifest.revision,
        write_seq: 1,
        bucket_head: [0x11; 32],
        recipient_nonce: [0xAA; 32],
        sig: [0xFF; 64],
    };
    match pos.sender.record_intent_server_receipts(
        &local_id,
        &[0xAA; 32],
        &[bad_receipt],
        None,
        0,
        pos.now + 30_000,
        Some(pos.sender_pw),
    ) {
        Err(VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg)))
            if msg.contains("receipt failed strict Sync Lock verification") => {}
        other => panic!(
            "Expected SecurityViolation('receipt failed strict Sync Lock verification'), got: {:?}",
            other
        ),
    }
    assert!(
        pos.sender
            .pending_l2_send_intent(&local_id)
            .unwrap()
            .terminal_resolution
            .is_none()
    );
}

#[test]
fn test_complete_intent_reconciliation_conflict_quarantines_only_matching_tx_id() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut pos = setup_pos_fixture(dir.path());
    let local_id = pos
        .sender
        .with_wallet(|w| w.profile.l2_send_intents.keys().next().unwrap().clone())
        .unwrap();

    let standard_str = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let sender_id = pos
        .sender
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let unrelated = pos
        .sender
        .create_new_voucher(
            &standard_str,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(sender_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "40".into(),
                    ..Default::default()
                },
                layer2_anchor: Some(pos.anchor_id),
                ..Default::default()
            },
            Some(pos.sender_pw),
        )
        .unwrap();
    let unrelated_local_id = pos
        .sender
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, i)| i.voucher.voucher_id == unrelated.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();

    let intent = pos.sender.pending_l2_send_intent(&local_id).unwrap();
    let entry = intent.entries.last().unwrap();
    let nonce = [0xCD; 32];
    let lp = pos.keys[1].verifying_key().to_bytes();
    let mut cr = LockReceipt {
        kind: LockReceiptKind::ConflictSeen,
        lock_pub: lp,
        bucket: derive_bucket(&intent.anchor_id, &lp),
        slot: entry.slot,
        child_lock: [0xAB; 32],
        entry_hash: [0xCD; 32],
        retain_until_quarter: intent.manifest.retain_until_quarter,
        manifest_revision: intent.manifest.revision,
        write_seq: 1,
        bucket_head: [0x11; 32],
        recipient_nonce: nonce,
        sig: [0; 64],
    };
    cr.sig = pos.keys[1].sign(&cr.digest()).to_bytes();
    let (term, _) = pos
        .sender
        .record_intent_server_receipts(
            &local_id,
            &nonce,
            &[cr],
            None,
            0,
            pos.now + 31_000,
            Some(pos.sender_pw),
        )
        .unwrap();
    assert!(matches!(
        term,
        Some(IntentTerminalResolution::Conflicted { .. })
    ));

    pos.sender
        .with_wallet(|w| {
            assert_eq!(
                w.voucher_store
                    .vouchers
                    .get(&unrelated_local_id)
                    .unwrap()
                    .status,
                VoucherStatus::Active
            );
            let change_id = intent.created_change_local_id.as_ref().unwrap();
            assert!(matches!(
                w.voucher_store.vouchers.get(change_id).unwrap().status,
                VoucherStatus::Quarantined { .. }
            ));
        })
        .unwrap();
}

#[test]
fn test_cleanup_terminal_intents_exact_boundary_and_retention() {
    let dir = tempfile::TempDir::new().unwrap();
    let pw = "cleanup-hardening-pw";
    let (mut app, _) =
        test_utils::setup_service_with_profile(dir.path(), &ACTORS.alice, "Alice", pw);
    let pos_fix = setup_pos_fixture(&dir.path().join("f"));

    let dummy_intent = |local_id: &str, resolution: IntentTerminalResolution| L2SendIntent {
        local_instance_id: local_id.to_string(),
        anchor_id: pos_fix.anchor_id,
        entries: vec![],
        manifest: pos_fix.manifest.clone(),
        genesis_tickets: vec![],
        transaction_bytes: vec![],
        created_at_ms: 100,
        root_valid_until_ms: 1_000,
        collected_receipts: vec![],
        created_change_local_id: None,
        terminal_resolution: Some(resolution),
    };

    let intent_expired = dummy_intent(
        "intent_expired",
        IntentTerminalResolution::Confirmed {
            resolved_at_ms: 1_000,
        },
    );
    let intent_fresh = dummy_intent(
        "intent_fresh",
        IntentTerminalResolution::Confirmed {
            resolved_at_ms: 5_000,
        },
    );
    {
        let (wallet, _) = app.get_unlocked_mut_for_test();
        wallet
            .profile
            .l2_send_intents
            .insert("intent_expired".into(), intent_expired);
        wallet
            .profile
            .l2_send_intents
            .insert("intent_fresh".into(), intent_fresh);
    }

    let removed = app
        .cleanup_terminal_intents(1_000, 2_000, Some(pw))
        .unwrap();
    assert_eq!(removed, 1);
    let intents = app
        .with_wallet(|w| w.profile.l2_send_intents.clone())
        .unwrap();
    assert!(!intents.contains_key("intent_expired"));
    assert!(intents.contains_key("intent_fresh"));
}

#[test]
fn test_k1_observed_slot_state_quorum_404_coverage_and_geometry() {
    let dir = tempfile::TempDir::new().unwrap();
    let pw = "k1-reconcile-pw";
    let (mut app, _) =
        test_utils::setup_service_with_profile(dir.path(), &ACTORS.alice, "Alice", pw);
    let fix = setup_pos_fixture(&dir.path().join("f"));
    let standard_str = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let alice_id = app.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    app.register_l2_anchor_template(fix.manifest.clone(), Vec::new(), Some(pw))
        .unwrap();
    let v = app
        .create_new_voucher(
            &standard_str,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "25".into(),
                    ..Default::default()
                },
                layer2_anchor: Some(fix.anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let local_id = app
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, inst)| inst.voucher.voucher_id == v.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();

    // N=3, Q=2 -> quorum intersection requires >= 2 404 responses. 1/3 must stay Inconclusive.
    let res_1_of_3 = app
        .reconcile_voucher_state(
            &local_id,
            ObservedSlotState::ConfirmedEmpty {
                responded_404: 1,
                total_servers: 3,
                threshold: 2,
            },
            None,
            0,
            Some(pw),
        )
        .unwrap();
    assert!(matches!(
        res_1_of_3,
        VoucherReconciliationResult::Inconclusive { .. }
    ));

    // Invalid geometry must also remain Inconclusive.
    for invalid in [
        ObservedSlotState::ConfirmedEmpty {
            responded_404: 0,
            total_servers: 0,
            threshold: 1,
        },
        ObservedSlotState::ConfirmedEmpty {
            responded_404: 3,
            total_servers: 3,
            threshold: 0,
        },
        ObservedSlotState::ConfirmedEmpty {
            responded_404: 3,
            total_servers: 3,
            threshold: 4,
        },
    ] {
        let res = app
            .reconcile_voucher_state(&local_id, invalid, None, 0, Some(pw))
            .unwrap();
        assert!(matches!(
            res,
            VoucherReconciliationResult::Inconclusive { .. }
        ));
    }

    // 2/3 and 3/3 cleanly verify UnspentSafe.
    let res_2_of_3 = app
        .reconcile_voucher_state(
            &local_id,
            ObservedSlotState::ConfirmedEmpty {
                responded_404: 2,
                total_servers: 3,
                threshold: 2,
            },
            None,
            0,
            Some(pw),
        )
        .unwrap();
    assert_eq!(res_2_of_3, VoucherReconciliationResult::UnspentSafe);
}
