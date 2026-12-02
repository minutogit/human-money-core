//! # tests/l2_wallet_safety_tests.rs
//!
//! Integration and safety tests verifying:
//! 1. Gateway Retry Invariant & HTTP Success Status Handling (200 vs 201)
//! 2. Backup Restore & Two-Tier Ingress Safety Reconciliation (WalletSeal + static 605B LockEntry read)
//! 3. Accidental Double-Spend Prevention on Spent/Archived Voucher Outputs

use ed25519_dalek::{Signer, SigningKey};
use human_money_core::VoucherCoreError;
use human_money_core::models::layer2_api::{
    L2ProcessingOutcome, ObservedSlotState, VoucherReconciliationResult,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::seal::calculate_voucher_merkle_root;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition, Voucher};
use human_money_core::services::l2_gateway::{
    build_hop_lock_entry, evaluate_bundle_checkout, is_l2_success_http_status, sign_root_mig_auth,
};
use human_money_core::test_utils::{self, ACTORS, REGULAR_TEST_STANDARD};
use human_money_core::wallet::instance::VoucherStatus;
use humoco_proto::{
    AnchorAuthority, AnchorManifest, LockReceipt, LockReceiptKind, NominatedBy, derive_bucket,
    derive_slot, encode_quarter,
};

fn make_manifest() -> (
    AnchorManifest,
    SigningKey,
    SigningKey,
    SigningKey,
    SigningKey,
) {
    let s1 = SigningKey::from_bytes(&[1; 32]);
    let s2 = SigningKey::from_bytes(&[2; 32]);
    let s3 = SigningKey::from_bytes(&[3; 32]);
    let creator_mig = SigningKey::from_bytes(&[10; 32]);
    let g_mig = SigningKey::from_bytes(&[11; 32]);
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            human_money_core::test_utils::signed_server_entry(
                "https://s1.example/sync.php",
                "https://s1.example/locks",
                &s1,
                s1.verifying_key().to_bytes(),
                NominatedBy::Cosigner(0),
            ),
            human_money_core::test_utils::signed_server_entry(
                "https://s2.example/sync.php",
                "https://s2.example/locks",
                &s2,
                s2.verifying_key().to_bytes(),
                NominatedBy::Cosigner(0),
            ),
            human_money_core::test_utils::signed_server_entry(
                "https://s3.example/sync.php",
                "https://s3.example/locks",
                &s3,
                s3.verifying_key().to_bytes(),
                NominatedBy::Creator,
            ),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: creator_mig.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![g_mig.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: encode_quarter(2035, 4).unwrap(),
    };
    (manifest, s1, s2, s3, creator_mig)
}

#[test]
fn test_gateway_retry_preserves_identical_payload_and_handles_200_and_201() {
    human_money_core::set_signature_bypass(false);

    let (manifest, s1, s2, s3, _cmig) = make_manifest();
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let (std_def, std_hash) = (*REGULAR_TEST_STANDARD).clone();

    let (mut wallet, identity) =
        test_utils::create_test_wallet("retry-seed", "device-retry".into()).unwrap();
    let v0 = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(identity.user_id.clone()),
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
        &std_def,
        &std_hash,
        &identity.signing_key,
    )
    .unwrap();
    let local_id =
        human_money_core::wallet::Wallet::calculate_local_instance_id(&v0, &identity.user_id)
            .unwrap();
    wallet.add_voucher_instance(local_id.clone(), v0.clone(), VoucherStatus::Active);

    let spent = wallet
        ._execute_single_transfer(
            &identity,
            &std_def,
            &local_id,
            &ACTORS.bob.identity.user_id,
            "100.00",
            None,
            None,
            None,
        )
        .unwrap();
    let holder_key = test_utils::derive_holder_key(&v0, &identity.signing_key);
    let proof =
        human_money_core::services::l2_causality::create_output_proof(&spent, &holder_key).unwrap();
    let mut outputs = std::collections::BTreeMap::new();
    outputs.insert(spent.transactions.last().unwrap().t_id.clone(), proof);

    let entry1 = build_hop_lock_entry(&spent, 1, &outputs, None, 0).unwrap();
    let entry2 = build_hop_lock_entry(&spent, 1, &outputs, None, 0).unwrap();
    assert_eq!(
        entry1.to_wire_bytes().unwrap(),
        entry2.to_wire_bytes().unwrap(),
        "Retrying LockEntry construction MUST produce bit-identical 605-byte payload"
    );

    assert!(is_l2_success_http_status(200));
    assert!(is_l2_success_http_status(201));
    assert!(!is_l2_success_http_status(400));
    assert!(!is_l2_success_http_status(404));
    assert!(!is_l2_success_http_status(409));
    assert!(!is_l2_success_http_status(500));

    let nonce = [0x42; 32];
    let eh = entry1.entry_hash().unwrap();
    let mut receipts = Vec::new();
    for sk in [&s1, &s2] {
        let lp = sk.verifying_key().to_bytes();
        let mut r = LockReceipt {
            kind: LockReceiptKind::FirstWrite,
            lock_pub: lp,
            bucket: derive_bucket(&anchor_id, &lp),
            slot: entry1.slot,
            child_lock: entry1.child_lock,
            entry_hash: eh,
            retain_until_quarter: manifest.retain_until_quarter,
            manifest_revision: manifest.revision,
            write_seq: 1,
            bucket_head: [0x11; 32],
            recipient_nonce: nonce,
            sig: [0; 64],
        };
        r.sig = sk.sign(&r.digest()).to_bytes();
        receipts.push(r);
    }
    let trusted = vec![
        s1.verifying_key().to_bytes(),
        s2.verifying_key().to_bytes(),
        s3.verifying_key().to_bytes(),
    ];
    let verdict = evaluate_bundle_checkout(
        &spent,
        &manifest,
        &entry1.slot,
        &entry1.child_lock,
        &nonce,
        &receipts,
        &ACTORS.bob.identity.user_id,
        &trusted,
        &[],
    );
    match verdict {
        L2ProcessingOutcome::Confirmed {
            quorum_certificates,
        } => {
            assert_eq!(quorum_certificates.len(), 1);
            assert_eq!(quorum_certificates[0].slot, entry1.slot);
            assert_eq!(quorum_certificates[0].child_lock, entry1.child_lock);
            assert_eq!(quorum_certificates[0].receipts.len(), 2);
        }
        other => panic!("Expected Confirmed outcome with 2-receipt QC, got: {other:?}"),
    }
}

#[test]
fn test_wallet_backup_restore_reconciles_already_spent_voucher_via_status_query() {
    human_money_core::set_signature_bypass(false);

    let (manifest, _s1, _s2, _s3, creator_mig) = make_manifest();
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let (std_def, std_hash) = (*REGULAR_TEST_STANDARD).clone();

    let (mut wallet, identity) =
        test_utils::create_test_wallet("backup-seed", "device-restored".to_string()).unwrap();
    wallet
        .profile
        .l2_anchor_manifests
        .insert(hex::encode(anchor_id), manifest.clone());

    let v0 = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(identity.user_id.clone()),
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
        &std_def,
        &std_hash,
        &identity.signing_key,
    )
    .unwrap();
    let local_id =
        human_money_core::wallet::Wallet::calculate_local_instance_id(&v0, &identity.user_id)
            .unwrap();
    wallet.add_voucher_instance(local_id.clone(), v0.clone(), VoucherStatus::Active);

    let init = &v0.transactions[0];
    let root_slot = derive_slot(
        &anchor_id,
        &human_money_core::services::crypto::decode_bs58_fixed::<32>(&init.t_id, "id").unwrap(),
    );
    let gen_pub = human_money_core::services::crypto::decode_bs58_fixed::<32>(
        init.sender_ephemeral_pub.as_deref().unwrap(),
        "gp",
    )
    .unwrap();
    let rms = sign_root_mig_auth(&creator_mig, &anchor_id, &root_slot, &gen_pub);
    wallet
        .profile
        .l2_root_mig_sigs
        .insert(init.t_id.clone(), hex::encode(rms));

    let initial_root = calculate_voucher_merkle_root(&wallet.voucher_store.vouchers);
    let target = wallet
        .build_voucher_read_targets(&identity, &local_id, Some(&manifest))
        .expect("Build Sync Lock static read targets");
    assert_eq!(target.server_paths.len(), 3);

    // Remote spend occurred after backup snapshot
    let mut remote_wallet = wallet.clone();
    let spent = remote_wallet
        ._execute_single_transfer(
            &identity,
            &std_def,
            &local_id,
            &ACTORS.bob.identity.user_id,
            "100.00",
            None,
            None,
            None,
        )
        .unwrap();
    let holder_key = test_utils::derive_holder_key(&v0, &identity.signing_key);
    let proof =
        human_money_core::services::l2_causality::create_output_proof(&spent, &holder_key).unwrap();
    let mut outputs = std::collections::BTreeMap::new();
    outputs.insert(spent.transactions.last().unwrap().t_id.clone(), proof);
    let successor_entry = build_hop_lock_entry(&spent, 1, &outputs, None, 0).unwrap();
    assert_eq!(successor_entry.slot, target.slot);

    let res = wallet
        .reconcile_voucher_state(
            &identity,
            &local_id,
            ObservedSlotState::Entry(&successor_entry),
            Some(&manifest),
            0,
        )
        .unwrap();
    assert_eq!(
        res,
        VoucherReconciliationResult::AlreadySpent {
            successor_t_id: bs58::encode(successor_entry.child_lock).into_string(),
        }
    );
    assert_eq!(
        wallet.get_voucher_instance(&local_id).unwrap().status,
        VoucherStatus::Archived
    );
    assert!(wallet.get_aggregated_balances().is_empty());
    assert_ne!(
        initial_root,
        calculate_voucher_merkle_root(&wallet.voucher_store.vouchers)
    );
}

#[test]
fn test_wallet_prevents_accidental_double_spend_after_status_detects_successor() {
    human_money_core::set_signature_bypass(false);

    let (manifest, _s1, _s2, _s3, _cmig) = make_manifest();
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let (std_def, std_hash) = (*REGULAR_TEST_STANDARD).clone();

    let (mut wallet, identity) =
        test_utils::create_test_wallet("safety-seed", "device-local".to_string()).unwrap();
    let v0 = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(identity.user_id.clone()),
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
        &std_def,
        &std_hash,
        &identity.signing_key,
    )
    .unwrap();
    let local_id =
        human_money_core::wallet::Wallet::calculate_local_instance_id(&v0, &identity.user_id)
            .unwrap();
    wallet.add_voucher_instance(local_id.clone(), v0.clone(), VoucherStatus::Active);

    let mut remote_wallet = wallet.clone();
    let spent = remote_wallet
        ._execute_single_transfer(
            &identity,
            &std_def,
            &local_id,
            &ACTORS.bob.identity.user_id,
            "100.00",
            None,
            None,
            None,
        )
        .unwrap();
    let holder_key = test_utils::derive_holder_key(&v0, &identity.signing_key);
    let proof =
        human_money_core::services::l2_causality::create_output_proof(&spent, &holder_key).unwrap();
    let mut outputs = std::collections::BTreeMap::new();
    outputs.insert(spent.transactions.last().unwrap().t_id.clone(), proof);
    let successor_entry = build_hop_lock_entry(&spent, 1, &outputs, None, 0).unwrap();

    let res = wallet
        .reconcile_voucher_state(
            &identity,
            &local_id,
            ObservedSlotState::Entry(&successor_entry),
            Some(&manifest),
            0,
        )
        .unwrap();
    assert_eq!(
        res,
        VoucherReconciliationResult::AlreadySpent {
            successor_t_id: bs58::encode(successor_entry.child_lock).into_string(),
        }
    );
    assert_eq!(
        wallet.get_voucher_instance(&local_id).unwrap().status,
        VoucherStatus::Archived
    );

    let transfer_res = wallet._execute_single_transfer(
        &identity,
        &std_def,
        &local_id,
        &ACTORS.bob.identity.user_id,
        "50.00",
        None,
        None,
        None,
    );
    match transfer_res {
        Err(VoucherCoreError::VoucherNotActive(status)) => {
            assert_eq!(status, VoucherStatus::Archived);
        }
        other => panic!("Expected VoucherNotActive(Archived), got {:?}", other),
    }
}

#[test]
fn test_incoming_bundle_same_revision_does_not_overwrite_cached_manifest() {
    human_money_core::set_signature_bypass(false);

    let (manifest, s1, _s2, _s3, _creator_mig) = make_manifest();
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let anchor_hex = hex::encode(anchor_id);
    let (std_def, std_hash) = (*REGULAR_TEST_STANDARD).clone();

    let (mut alice_wallet, alice_id) =
        test_utils::create_test_wallet("k1-alice-seed", "alice-dev".to_string()).unwrap();
    let (mut bob_wallet, bob_id) =
        test_utils::create_test_wallet("k1-bob-seed", "bob-dev".to_string()).unwrap();

    // Bob already trusts/cached the original rev-1 manifest for this anchor.
    bob_wallet
        .profile
        .l2_anchor_manifests
        .insert(anchor_hex.clone(), manifest.clone());

    // Alice creates an anchored voucher and tampers with read_url on the same revision.
    let v0 = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(alice_id.user_id.clone()),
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
        &std_def,
        &std_hash,
        &alice_id.signing_key,
    )
    .unwrap();
    let local_id =
        human_money_core::wallet::Wallet::calculate_local_instance_id(&v0, &alice_id.user_id)
            .unwrap();
    alice_wallet.add_voucher_instance(local_id.clone(), v0.clone(), VoucherStatus::Active);

    // 1) Unsigned URL tamper fails manifest validation cleanly (#7b)
    let mut unsigned_tamper = manifest.clone();
    unsigned_tamper.servers[0].read_url = "https://evil-404.example/locks".into();
    assert_eq!(
        unsigned_tamper.rev1_anchor_id(),
        Err("invalid server locator_sig delegation signature")
    );

    // 2) Signed older relocation at same revision must NOT downgrade Bob's fresher cached manifest URLs
    let mut stale_signed_manifest = manifest.clone();
    let older_ia = manifest.servers[0].locator_issued_at - 10;
    let s1_lp = s1.verifying_key().to_bytes();
    let stale_msg = humoco_proto::format_lock_delegate_message(
        &s1_lp,
        &s1_lp,
        &stale_signed_manifest.servers[0].write_url,
        "https://stale-older.example/locks",
        older_ia,
    );
    stale_signed_manifest.servers[0].read_url = "https://stale-older.example/locks".into();
    stale_signed_manifest.servers[0].locator_issued_at = older_ia;
    stale_signed_manifest.servers[0].locator_sig =
        ed25519_dalek::Signer::sign(&s1, stale_msg.as_bytes()).to_bytes();
    assert_eq!(stale_signed_manifest.rev1_anchor_id().unwrap(), anchor_id);
    alice_wallet
        .profile
        .l2_anchor_manifests
        .insert(anchor_hex.clone(), stale_signed_manifest);

    let spent = alice_wallet
        ._execute_single_transfer(
            &alice_id,
            &std_def,
            &local_id,
            &bob_id.user_id,
            "100.00",
            None,
            None,
            None,
        )
        .unwrap();
    let (bundle_bytes, _) = alice_wallet
        .create_and_encrypt_transaction_bundle(
            &alice_id,
            vec![spent],
            &bob_id.user_id,
            None,
            vec![],
            vec![],
            None,
        )
        .unwrap();

    let standards = std::collections::HashMap::from([(
        std_def.immutable.identity.uuid.clone(),
        std_def.clone(),
    )]);
    bob_wallet
        .process_encrypted_transaction_bundle(&bob_id, &bundle_bytes, None, &standards)
        .unwrap();

    assert_eq!(
        bob_wallet.profile.l2_anchor_manifests[&anchor_hex].servers[0].read_url,
        "https://s1.example/locks",
        "incoming bundle at same revision must never overwrite cached manifest URLs"
    );
    assert_eq!(bob_wallet.voucher_store.vouchers.len(), 1);
    assert_eq!(
        bob_wallet
            .voucher_store
            .vouchers
            .values()
            .next()
            .unwrap()
            .status,
        VoucherStatus::Active
    );
}
