use std::collections::HashMap;
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use human_money_core::MnemonicLanguage;
use human_money_core::app_service::AppService;
use human_money_core::models::backup::{
    BackupProtection, BackupRestoreCredentials, RestoreOutcome,
};
use human_money_core::models::conflict::TrustStatus;
use human_money_core::models::l2_intent::IntentTerminalResolution;
use human_money_core::models::layer2_api::{
    AnchorManifest, GenesisTicket, L2ProcessingOutcome, LockEntry, LockPubKey, LockReceipt,
    LockReceiptKind, ObservedSlotState, QuorumCertificate, VoucherReconciliationResult,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition, Voucher};
use human_money_core::services::crypto::decode_bs58_fixed;
use human_money_core::services::l2_gateway::{
    derive_anchor_mig_signing_key, evaluate_bundle_checkout, first_unconfirmed_hop_index,
};
use human_money_core::services::utils::current_unix_timestamp_ms;
use human_money_core::test_utils::{self, ACTORS, FREETALER_STANDARD};
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use humoco_proto::{
    AnchorAuthority, NominatedBy, ServerEntry, derive_bucket, derive_slot, encode_quarter,
    quarter_of_timestamp_ms,
};
use tempfile::TempDir;

fn build_test_committee(
    creator_mig_pub: [u8; 32],
    guarantor_mig_pub: [u8; 32],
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
            guarantor_mig_pubs: vec![guarantor_mig_pub],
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

fn freetaler_map() -> HashMap<String, String> {
    let toml =
        test_utils::generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
    let mut map = HashMap::new();
    map.insert(FREETALER_STANDARD.0.immutable.identity.uuid.clone(), toml);
    map
}

fn sign_lock_receipt(
    sk: &SigningKey,
    kind: LockReceiptKind,
    anchor_id: &[u8; 32],
    slot_lock_hash: ([u8; 32], [u8; 32], [u8; 32]),
    retain_until_quarter: u16,
    recipient_nonce: [u8; 32],
) -> LockReceipt {
    let (slot, child_lock, entry_hash) = slot_lock_hash;
    let lock_pub = sk.verifying_key().to_bytes();
    let mut r = LockReceipt {
        kind,
        lock_pub,
        bucket: derive_bucket(anchor_id, &lock_pub),
        slot,
        child_lock,
        entry_hash,
        retain_until_quarter,
        write_seq: 1,
        bucket_head: [0x22; 32],
        recipient_nonce,
        sig: [0; 64],
    };
    r.sig = sk.sign(&r.digest()).to_bytes();
    r
}

fn make_qc_for_entry(
    entry: &LockEntry,
    anchor_id: &[u8; 32],
    retain_q: u16,
    server_keys: &[&SigningKey],
) -> QuorumCertificate {
    let entry_hash = entry.entry_hash().unwrap();
    let nonce = [0x51; 32];
    let receipts = server_keys
        .iter()
        .map(|sk| {
            sign_lock_receipt(
                sk,
                LockReceiptKind::FirstWrite,
                anchor_id,
                (entry.slot, entry.child_lock, entry_hash),
                retain_q,
                nonce,
            )
        })
        .collect();
    QuorumCertificate {
        slot: entry.slot,
        child_lock: entry.child_lock,
        receipts,
    }
}

fn create_alice_creator_mig_pub(nonce: &[u8]) -> [u8; 32] {
    let (_, alice_sk) = human_money_core::services::crypto::derive_ed25519_keypair(
        &ACTORS.alice.mnemonic,
        ACTORS.alice.passphrase,
        MnemonicLanguage::English,
    )
    .unwrap();
    let seed = humoco_proto::derive_anchor_mig_seed(&alice_sk.to_bytes(), nonce).unwrap();
    SigningKey::from_bytes(&seed).verifying_key().to_bytes()
}

fn create_anchored_voucher_for_alice(
    service: &mut AppService,
    pw: &str,
    retain_until_quarter: u16,
    amount: &str,
) -> (Voucher, String, AnchorManifest, [u8; 32], [SigningKey; 3]) {
    let anchor_nonce = b"test-anchor-nonce-020";
    let creator_mig_pub = create_alice_creator_mig_pub(anchor_nonce);
    let server_keys = [
        SigningKey::from_bytes(&[11; 32]),
        SigningKey::from_bytes(&[12; 32]),
        SigningKey::from_bytes(&[13; 32]),
    ];
    let g_mig_sk = SigningKey::from_bytes(&[99; 32]);
    let (manifest, tickets, anchor_id) = build_test_committee(
        creator_mig_pub,
        g_mig_sk.verifying_key().to_bytes(),
        &server_keys,
        retain_until_quarter,
    );
    service
        .register_l2_anchor_template_with_nonce(
            manifest.clone(),
            tickets,
            Some(anchor_nonce),
            Some(pw),
        )
        .unwrap();
    let standards = freetaler_map();
    let toml = standards.values().next().unwrap();
    let alice_id = service
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let voucher = service
        .create_new_voucher(
            toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: amount.into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let local_id = service
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, v)| v.voucher.voucher_id == voucher.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();
    (voucher, local_id, manifest, anchor_id, server_keys)
}

fn restore_stale_device(
    root: &Path,
    subdir: &str,
    diff: &human_money_core::models::backup::BackupDiff,
    new_pw: &str,
    device_id: &str,
) -> (AppService, RestoreOutcome) {
    let mut svc = AppService::new(&root.join(subdir)).unwrap();
    let outcome = svc
        .restore_backup(
            &diff.encrypted_manifest_bytes,
            &diff.put_blobs,
            BackupRestoreCredentials::Mnemonic {
                phrase: &ACTORS.alice.mnemonic,
                passphrase: ACTORS.alice.passphrase,
                prefix: ACTORS.alice.prefix,
                language: MnemonicLanguage::English,
            },
            new_pw,
            device_id.into(),
        )
        .unwrap();
    svc.login(&outcome.folder_name, new_pw, false, device_id.into())
        .unwrap();
    (svc, outcome)
}

#[test]
fn test_lucke04d_two_device_stale_backup_reconciliation_and_sst_v4_detection() {
    human_money_core::set_signature_bypass(false);
    let dir = TempDir::new().unwrap();
    let pw_a = "pw-device-a";
    let pw_b = "pw-device-b";
    let pw_b2 = "pw-device-b2";
    let pw_bob = "pw-merchant-bob";

    let (mut dev_a, _) = test_utils::setup_service_with_profile(
        &dir.path().join("dev_a"),
        &ACTORS.alice,
        "AliceA",
        pw_a,
    );
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", pw_bob);
    let alice_did = dev_a.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let retain_q = encode_quarter(2035, 4).unwrap();
    let (voucher, local_id_a, manifest, _anchor_id, _) =
        create_anchored_voucher_for_alice(&mut dev_a, pw_a, retain_q, "80.00");

    // Step 1: Device A exports an encrypted differential backup while voucher is still unspent.
    let stale_backup = dev_a
        .create_differential_backup(None, BackupProtection::MnemonicOnly, Some(pw_a))
        .unwrap();

    // Step 2: Device A spends the full voucher to Charlie, creating the depth-1 successor LockEntry.
    let standards = freetaler_map();
    dev_a
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: ACTORS.charlie.identity.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: local_id_a.clone(),
                    amount_to_send: "80.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(pw_a),
            0,
        )
        .unwrap();

    let intent_a = dev_a.pending_l2_send_intent(&local_id_a).unwrap();
    let charlie_spend_entry = intent_a.entries.last().unwrap().clone();
    assert_eq!(charlie_spend_entry.depth, 1);

    // Step 3 (Sub-case i): Device B restores the stale backup & runs static Sync Lock read reconciliation.
    let (mut dev_b, outcome_b) =
        restore_stale_device(dir.path(), "dev_b", &stale_backup, pw_b, "device-b-id");
    assert_eq!(outcome_b.voucher_ids_to_check, vec![local_id_a.clone()]);

    let read_paths = dev_b.generate_l2_read_urls(&local_id_a).unwrap();
    let expected_slot_bucket_suffix = format!(
        "/{}.lock",
        hex::encode(humoco_proto::derive_slot_file_id(
            &charlie_spend_entry.slot,
            &manifest.servers[0].lock_pub
        ))
    );
    assert!(
        read_paths[0].ends_with(&expected_slot_bucket_suffix),
        "static read URL target must derive identical slot+file_S for Device A's spent branch"
    );

    let rec = dev_b
        .reconcile_voucher_state(
            &local_id_a,
            ObservedSlotState::Entry(&charlie_spend_entry),
            None,
            0,
            Some(pw_b),
        )
        .unwrap();
    assert!(matches!(
        rec,
        VoucherReconciliationResult::AlreadySpent { .. }
    ));

    let status_b = dev_b
        .with_wallet(|w| w.get_voucher_instance(&local_id_a).unwrap().status.clone())
        .unwrap();
    assert_eq!(status_b, VoucherStatus::Archived);

    // Device B MUST now reject any attempt to spend the archived voucher again.
    let respend_err = dev_b.create_transfer_bundle_with_l2_intents(
        MultiTransferRequest {
            recipient_id: bob_did.clone(),
            sources: vec![SourceTransfer {
                local_instance_id: local_id_a.clone(),
                amount_to_send: "80.00".into(),
            }],
            notes: None,
            sender_profile_name: None,
            use_privacy_mode: Some(false),
            wot_sync_json: None,
            contact_card_json: None,
        },
        &standards,
        None,
        Some(pw_b),
        0,
    );
    assert!(respend_err.is_err());

    // Step 4 (Sub-case ii): An un-reconciled Device B2 restores the SAME stale backup and forces an
    // offline spend to Bob -> ConflictSeen at Bob deterministically exposes Alice's DID via SST V4!
    let (mut dev_b2, _) =
        restore_stale_device(dir.path(), "dev_b2", &stale_backup, pw_b2, "device-b2-id");
    let bundle_bob = dev_b2
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: bob_did,
                sources: vec![SourceTransfer {
                    local_instance_id: local_id_a,
                    amount_to_send: "80.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(pw_b2),
            0,
        )
        .unwrap()
        .bundle_bytes;

    let now_ms = current_unix_timestamp_ms();
    let _ctx = bob
        .begin_checkout_purchase("restore-ds-pos", &bundle_bob, now_ms, Some(pw_bob))
        .unwrap();
    let detected = bob
        .record_checkout_upstream_conflict(&bundle_bob, &charlie_spend_entry, 0, Some(pw_bob))
        .unwrap();
    assert!(
        detected,
        "conflicting spend from stale backup must trigger SST V4 detection"
    );
    assert!(matches!(
        bob.check_reputation(&alice_did).unwrap(),
        TrustStatus::KnownOffender(_)
    ));
    let _ = voucher;
}

#[test]
fn test_leap_lock_0_to_k_and_m_to_k_with_bundle_sidecars() {
    human_money_core::set_signature_bypass(false);
    let dir = TempDir::new().unwrap();
    let pw_a = "pw-leap-a";
    let pw_b = "pw-leap-b";
    let pw_c = "pw-leap-c";

    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw_a);
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw_b);
    let (mut charlie, _) = test_utils::setup_service_with_profile(
        &dir.path().join("c"),
        &ACTORS.charlie,
        "Charlie",
        pw_c,
    );

    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let charlie_did = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let (voucher, local_a, manifest, anchor_id, server_keys) =
        create_anchored_voucher_for_alice(&mut alice, pw_a, retain_q, "100.00");
    let init_t_id = voucher.transactions[0].t_id.clone();

    let standards = freetaler_map();
    // Hop 1: Alice -> Bob offline (no QCs yet).
    let bundle_ab = alice
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: bob_did,
                sources: vec![SourceTransfer {
                    local_instance_id: local_a.clone(),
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
            Some(pw_a),
            0,
        )
        .unwrap()
        .bundle_bytes;

    // Checkout request at Bob (if checked right now) covers 0..=1 (both depth 0 and depth 1).
    let now_ms = current_unix_timestamp_ms();
    let (_, reqs_0_to_1) = bob
        .prepare_checkout_requests(
            "pos-bob-0to1",
            &bundle_ab,
            0,
            now_ms,
            &HashMap::new(),
            Some(pw_b),
        )
        .unwrap();
    assert_eq!(
        reqs_0_to_1[0].1.entries.len(),
        2,
        "unconfirmed chain starts at depth 0 (hops 0..=1)"
    );

    bob.receive_bundle(&bundle_ab, &standards, None, Some(pw_b), false)
        .unwrap();
    let local_b = bob
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, v)| v.voucher.voucher_id == voucher.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();

    // Now Alice confirms hops 0 & 1 (`m = 2`) and passes QCs via Bob's store before Bob forwards to Charlie.
    let intent_a = alice.pending_l2_send_intent(&local_a).unwrap();
    assert_eq!(intent_a.entries.len(), 2);
    let qc0 = make_qc_for_entry(
        &intent_a.entries[0],
        &anchor_id,
        retain_q,
        &[&server_keys[1], &server_keys[2]],
    );
    let qc1 = make_qc_for_entry(
        &intent_a.entries[1],
        &anchor_id,
        retain_q,
        &[&server_keys[1], &server_keys[2]],
    );
    bob.record_l2_quorum_certificates(&init_t_id, vec![qc0.clone(), qc1.clone()], Some(pw_b))
        .unwrap();

    // Hop 2: Bob forwards offline to Charlie (`create_transfer_bundle` carries manifest + QCs!).
    let bundle_bc = bob
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: charlie_did,
                sources: vec![SourceTransfer {
                    local_instance_id: local_b,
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
            Some(pw_b),
        )
        .unwrap()
        .bundle_bytes;

    // Charlie's checkout sees 2 verified QCs carried inside `TransactionBundle`, so Leap-Lock sends ONLY depth 2 (`m = 2`)!
    let (_, reqs_m_to_k) = charlie
        .prepare_checkout_requests(
            "pos-charlie-mtok",
            &bundle_bc,
            0,
            now_ms + 10,
            &HashMap::new(),
            Some(pw_c),
        )
        .unwrap();
    assert_eq!(reqs_m_to_k.len(), 3);
    let first_entries: Vec<LockEntry> = reqs_m_to_k[0]
        .1
        .entries
        .iter()
        .map(|h| LockEntry::from_wire_hex(h).unwrap())
        .collect();
    assert_eq!(
        first_entries.len(),
        1,
        "m..=k batch must skip QC-covered hops 0 and 1"
    );
    assert_eq!(first_entries[0].depth, 2);
    assert!(first_entries[0].root_mig_sig.is_none());

    // Receive bundle at Charlie and verify transferred Voucher has 2 QC-covered hops (`first_unconfirmed == 2`).
    charlie
        .receive_bundle(&bundle_bc, &standards, None, Some(pw_c), false)
        .unwrap();
    let charlie_v = charlie
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .values()
                .find(|v| v.voucher.voucher_id == voucher.voucher_id)
                .map(|v| v.voucher.clone())
                .unwrap()
        })
        .unwrap();
    assert_eq!(
        first_unconfirmed_hop_index(&charlie_v, &manifest, &[qc0, qc1]).unwrap(),
        2
    );
}

#[test]
fn test_retention_covers_blocks_short_manifest_or_short_receipt() {
    human_money_core::set_signature_bypass(false);
    let dir = TempDir::new().unwrap();
    let pw_a = "pw-ret-a";
    let pw_b = "pw-ret-b";

    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw_a);
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw_b);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    // Calculate a short retain quarter BEFORE init.deletable_at (e.g. 2020-Q1).
    let short_q = encode_quarter(2020, 1).unwrap();
    let (_v_short, local_short, _, _, _) =
        create_anchored_voucher_for_alice(&mut alice, pw_a, short_q, "40.00");
    let standards = freetaler_map();
    let bundle_short = alice
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: bob_did.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: local_short,
                    amount_to_send: "40.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(pw_a),
        )
        .unwrap()
        .bundle_bytes;

    let now_ms = current_unix_timestamp_ms();
    let err_manifest = bob
        .begin_checkout_purchase("short-manifest", &bundle_short, now_ms, Some(pw_b))
        .unwrap_err();
    assert!(
        err_manifest.to_string().contains("retain_until_quarter"),
        "manifest with short retention must fail closed: {err_manifest}"
    );

    // Valid long manifest + valid voucher, but server returns a receipt with a shorter retain_until_quarter!
    let valid_q = encode_quarter(2035, 4).unwrap();
    let (v_valid, local_valid, _, _, server_keys) =
        create_anchored_voucher_for_alice(&mut alice, pw_a, valid_q, "40.00");
    let del_ms = human_money_core::services::utils::parse_timestamp_ms(
        v_valid.transactions[0].deletable_at.as_deref().unwrap(),
    )
    .unwrap();
    assert!(quarter_of_timestamp_ms(del_ms).unwrap() <= valid_q);

    let bundle_valid = alice
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: bob_did,
                sources: vec![SourceTransfer {
                    local_instance_id: local_valid,
                    amount_to_send: "40.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(pw_a),
        )
        .unwrap()
        .bundle_bytes;

    let ctx = bob
        .begin_checkout_purchase("short-receipt", &bundle_valid, now_ms, Some(pw_b))
        .unwrap();
    let bad_receipts = vec![
        sign_lock_receipt(
            &server_keys[1],
            LockReceiptKind::FirstWrite,
            &ctx.anchor_id,
            (ctx.target_slot, ctx.target_child_lock, [0x33; 32]),
            short_q,
            ctx.recipient_nonce,
        ),
        sign_lock_receipt(
            &server_keys[2],
            LockReceiptKind::FirstWrite,
            &ctx.anchor_id,
            (ctx.target_slot, ctx.target_child_lock, [0x33; 32]),
            valid_q,
            ctx.recipient_nonce,
        ),
    ];
    let trusted: Vec<LockPubKey> = server_keys
        .iter()
        .map(|k| k.verifying_key().to_bytes())
        .collect();
    assert!(
        bob.complete_checkout_purchase(
            "short-receipt",
            &bundle_valid,
            &bad_receipts,
            &trusted,
            &[],
            &standards,
            now_ms + 50,
            Some(pw_b),
        )
        .is_err(),
        "receipt claiming short retain_until_quarter must be rejected"
    );
}

#[test]
fn test_lucke03_creator_nominated_server_isolation_and_self_redemption() {
    human_money_core::set_signature_bypass(false);
    let dir = TempDir::new().unwrap();
    let pw_a = "pw-l3-a";
    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw_a);
    let alice_did = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let retain_q = encode_quarter(2035, 4).unwrap();
    let (voucher, _, manifest, anchor_id, server_keys) =
        create_anchored_voucher_for_alice(&mut alice, pw_a, retain_q, "20.00");

    let ds_tag = decode_bs58_fixed::<32>(&voucher.transactions[0].t_id, "t_id").unwrap();
    let slot = derive_slot(&anchor_id, &ds_tag);
    let child_lock = decode_bs58_fixed::<32>(&voucher.transactions[0].t_id, "child").unwrap();
    let nonce = [0x99; 32];

    let r0 = sign_lock_receipt(
        &server_keys[0],
        LockReceiptKind::FirstWrite,
        &anchor_id,
        (slot, child_lock, [0x77; 32]),
        retain_q,
        nonce,
    );
    let r1 = sign_lock_receipt(
        &server_keys[1],
        LockReceiptKind::FirstWrite,
        &anchor_id,
        (slot, child_lock, [0x77; 32]),
        retain_q,
        nonce,
    );
    let base_trusted: Vec<LockPubKey> = server_keys
        .iter()
        .map(|k| k.verifying_key().to_bytes())
        .collect();

    // Foreign merchant (`Bob != alice_did`) with `[s0 (Creator), s1 (Guarantor)]`: Yellow unless s0 is pinned.
    let bob_eval = evaluate_bundle_checkout(
        &voucher,
        &manifest,
        &slot,
        &child_lock,
        &nonce,
        &[r0.clone(), r1.clone()],
        &ACTORS.bob.identity.user_id,
        &base_trusted,
        &[],
    );
    assert!(matches!(bob_eval, L2ProcessingOutcome::Yellow { .. }));

    let bob_pinned = evaluate_bundle_checkout(
        &voucher,
        &manifest,
        &slot,
        &child_lock,
        &nonce,
        &[r0.clone(), r1.clone()],
        &ACTORS.bob.identity.user_id,
        &base_trusted,
        &[server_keys[0].verifying_key().to_bytes()],
    );
    assert!(matches!(bob_pinned, L2ProcessingOutcome::Confirmed { .. }));

    // Creator's own redemption (`alice_did == creator.id`): trusts own NominatedBy::Creator server!
    let creator_self = evaluate_bundle_checkout(
        &voucher,
        &manifest,
        &slot,
        &child_lock,
        &nonce,
        &[r0, r1],
        &alice_did,
        &base_trusted,
        &[],
    );
    assert!(matches!(
        creator_self,
        L2ProcessingOutcome::Confirmed { .. }
    ));
}

#[test]
fn test_mandatory_1_to_n_completion_and_equivocation_proof() {
    human_money_core::set_signature_bypass(false);
    let dir = TempDir::new().unwrap();
    let pw_a = "pw-int-a";
    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw_a);

    let retain_q = encode_quarter(2035, 4).unwrap();
    let (_, local_a, manifest, anchor_id, server_keys) =
        create_anchored_voucher_for_alice(&mut alice, pw_a, retain_q, "60.00");
    let standards = freetaler_map();

    alice
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: ACTORS.bob.identity.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: local_a.clone(),
                    amount_to_send: "60.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(pw_a),
            0,
        )
        .unwrap();

    let intent = alice.pending_l2_send_intent(&local_a).unwrap();
    let target = intent.entries.last().unwrap().clone();
    let eh = target.entry_hash().unwrap();
    let now_ms = current_unix_timestamp_ms();
    let nonce1 = [0x11; 32];

    // Feed receipts from Q = 2 of N = 3 servers: must stay non-terminal (Confirmed requires 1..=N).
    let reqs_all = alice
        .build_intent_committee_requests(&local_a, &nonce1, &HashMap::new(), true)
        .unwrap();
    assert_eq!(reqs_all.len(), 3);

    let r0 = sign_lock_receipt(
        &server_keys[0],
        LockReceiptKind::FirstWrite,
        &anchor_id,
        (target.slot, target.child_lock, eh),
        retain_q,
        nonce1,
    );
    let r1 = sign_lock_receipt(
        &server_keys[1],
        LockReceiptKind::FirstWrite,
        &anchor_id,
        (target.slot, target.child_lock, eh),
        retain_q,
        nonce1,
    );
    let (res_partial, eq_partial) = alice
        .record_intent_server_receipts(&local_a, &nonce1, &[r0, r1], None, 0, now_ms, Some(pw_a))
        .unwrap();
    assert!(
        res_partial.is_none(),
        "2/3 receipts must NOT terminate mandatory 1..=N completion"
    );
    assert!(eq_partial.is_none());
    assert_eq!(alice.unresolved_l2_send_intents().unwrap().len(), 1);

    // Only server 2 remains for missing retry!
    let nonce2 = [0x22; 32];
    let reqs_missing = alice
        .build_intent_committee_requests(&local_a, &nonce2, &HashMap::new(), true)
        .unwrap();
    assert_eq!(reqs_missing.len(), 1);
    assert_eq!(
        reqs_missing[0].0.lock_pub,
        server_keys[2].verifying_key().to_bytes()
    );

    let r2 = sign_lock_receipt(
        &server_keys[2],
        LockReceiptKind::FirstWrite,
        &anchor_id,
        (target.slot, target.child_lock, eh),
        retain_q,
        nonce2,
    );
    let (res_full, eq_full) = alice
        .record_intent_server_receipts(&local_a, &nonce2, &[r2], None, 0, now_ms + 50, Some(pw_a))
        .unwrap();
    assert!(matches!(
        res_full,
        Some(IntentTerminalResolution::Confirmed { .. })
    ));
    assert!(eq_full.is_none());
    assert!(alice.unresolved_l2_send_intents().unwrap().is_empty());

    // Equivocation test on a fresh voucher intent: server 0 signs conflicting `child_lock` -> EquivocationProof!
    let (_, local_eq, _, _, _) =
        create_anchored_voucher_for_alice(&mut alice, pw_a, retain_q, "30.00");
    alice
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: ACTORS.bob.identity.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: local_eq.clone(),
                    amount_to_send: "30.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(pw_a),
            0,
        )
        .unwrap();
    let eq_intent = alice.pending_l2_send_intent(&local_eq).unwrap();
    let eq_target = eq_intent.entries.last().unwrap();
    let nonce_eq = [0x33; 32];
    let r_a = sign_lock_receipt(
        &server_keys[0],
        LockReceiptKind::FirstWrite,
        &anchor_id,
        (
            eq_target.slot,
            eq_target.child_lock,
            eq_target.entry_hash().unwrap(),
        ),
        retain_q,
        nonce_eq,
    );
    let r_b = sign_lock_receipt(
        &server_keys[0],
        LockReceiptKind::FirstWrite,
        &anchor_id,
        (eq_target.slot, [0xFE; 32], [0xFD; 32]),
        retain_q,
        nonce_eq,
    );
    let (term_eq, proof_opt) = alice
        .record_intent_server_receipts(
            &local_eq,
            &nonce_eq,
            &[r_a, r_b],
            None,
            0,
            now_ms + 100,
            Some(pw_a),
        )
        .unwrap();
    assert!(matches!(
        term_eq,
        Some(IntentTerminalResolution::Conflicted { .. })
    ));
    let proof = proof_opt.expect("double-signing server must emit verifiable EquivocationProof");
    assert_eq!(
        proof.verify().unwrap(),
        server_keys[0].verifying_key().to_bytes()
    );
    let _ = (&manifest, derive_anchor_mig_signing_key);
}
