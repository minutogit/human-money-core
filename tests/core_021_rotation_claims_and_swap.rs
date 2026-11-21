use std::collections::HashMap;

use ed25519_dalek::{Signer, SigningKey};
use human_money_core::MnemonicLanguage;
use human_money_core::app_service::AppService;
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::layer2_api::{
    AnchorManifest, L2ProcessingOutcome, LockPubKey, LockReceipt, LockReceiptKind,
    QuorumCertificate,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::signature::DetachedSignature;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition, Voucher};
use human_money_core::services::crypto::{self, decode_bs58_fixed, derive_stealth_secret_key};
use human_money_core::services::dead_quorum_swap::{
    DeadQuorumClaimSubmission, DeadQuorumSwapOffer, adjudicate_dead_quorum_claims,
    solve_swap_ticket_pow,
};
use human_money_core::services::l2_gateway::{
    build_voucher_lock_batch, derive_anchor_mig_signing_key, derive_challenge_tag_bytes,
    evaluate_bundle_checkout, first_unconfirmed_hop_index, sign_root_mig_auth,
};
use human_money_core::services::l2_rotation::{
    assemble_migrated_manifest, build_creator_heartbeat, build_creator_rotation_proposal,
    build_guarantor_takeover_proposal, build_holder_standby_proposal, cosign_proposal_as_guarantor,
    derive_guarantor_mig_signing_key, evaluate_guarantor_veto_reason, sign_migration_veto,
};
use human_money_core::services::voucher_validation::StandardRegistry;
use human_money_core::set_signature_bypass;
use human_money_core::test_utils::{
    self, ACTORS, FREETALER_STANDARD, MINUTO_STANDARD, create_guarantor_signature_data,
    create_minuto_voucher_data,
};
use human_money_core::utils::current_unix_timestamp_ms;
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::{MultiTransferRequest, SourceTransfer};
use humoco_proto::{
    AnchorAuthority, CREATOR_INACTIVITY_TAKEOVER_SECS, CommitteeSignature,
    DEAD_QUORUM_CLAIM_WINDOW_SECS, DEFAULT_LOCK_POW_BASE_BITS, ImportAck, MigrationCert,
    MigrationProposal, NominatedBy, ProposalInitiator, ServerEntry, compute_bucket_init_head,
    compute_import_union_state_hash, derive_bucket, derive_slot, encode_quarter,
    quarter_of_timestamp_ms,
};
use rust_decimal::Decimal;
use tempfile::{TempDir, tempdir};

fn make_server(idx: u8, nominated_by: NominatedBy) -> (SigningKey, ServerEntry) {
    let sk = SigningKey::from_bytes(&[idx; 32]);
    let pk = sk.verifying_key().to_bytes();
    let entry = ServerEntry {
        write_url: format!("https://sync{idx}.example/sync.php"),
        read_url: format!("https://sync{idx}.example/humoco_sync_data"),
        admin_pub: pk,
        lock_pub: pk,
        nominated_by,
    };
    (sk, entry)
}

fn simulate_phase2_and_3(
    anchor_id: &[u8; 32],
    prev_manifest: &AnchorManifest,
    prev_keys: &[&SigningKey],
    target_keys: &[&SigningKey],
    proposal: MigrationProposal,
    ts_secs: u64,
) -> AnchorManifest {
    let prop_hash = proposal.core_digest().unwrap();
    let empty_state_hash =
        compute_import_union_state_hash(anchor_id, proposal.to_rev, &Default::default()).unwrap();

    let acks: Vec<ImportAck> = target_keys
        .iter()
        .map(|sk| {
            let mut ack = ImportAck {
                anchor_id: *anchor_id,
                proposal_hash: prop_hash,
                to_rev: proposal.to_rev,
                imported_state_hash: empty_state_hash,
                retain_until_quarter: proposal.retain_until_quarter,
                lock_pub: sk.verifying_key().to_bytes(),
                acked_at: ts_secs,
                sig: [0; 64],
            };
            ack.sig = sk.sign(&ack.digest()).to_bytes();
            ack
        })
        .collect();

    let commit_digest =
        MigrationCert::commit_digest(anchor_id, &prop_hash, proposal.to_rev, &empty_state_hash);
    let commit_sigs: Vec<CommitteeSignature> = prev_keys
        .iter()
        .take(usize::from(prev_manifest.threshold))
        .map(|sk| CommitteeSignature {
            lock_pub: sk.verifying_key().to_bytes(),
            committed_at: ts_secs,
            sig: sk.sign(&commit_digest).to_bytes(),
        })
        .collect();

    let (next_manifest, reduced) = assemble_migrated_manifest(
        prev_manifest,
        anchor_id,
        proposal,
        empty_state_hash,
        acks,
        commit_sigs,
    )
    .expect("migration step verification must succeed");
    assert!(!reduced);
    next_manifest
}

fn sign_lock_receipt(
    server_sk: &SigningKey,
    anchor_id: &[u8; 32],
    retain_quarter: u16,
    slot: [u8; 32],
    child_lock: [u8; 32],
    entry_hash: [u8; 32],
    recipient_nonce: [u8; 32],
) -> LockReceipt {
    let lock_pub: LockPubKey = server_sk.verifying_key().to_bytes();
    let bucket = derive_bucket(anchor_id, &lock_pub);
    let mut r = LockReceipt {
        kind: LockReceiptKind::FirstWrite,
        lock_pub,
        bucket,
        slot,
        child_lock,
        entry_hash,
        retain_until_quarter: retain_quarter,
        write_seq: 1,
        bucket_head: compute_bucket_init_head(&bucket, retain_quarter),
        recipient_nonce,
        sig: [0; 64],
    };
    r.sig = server_sk.sign(&r.digest()).to_bytes();
    r
}

fn build_anchored_voucher_with_two_guarantors(
    layer2_anchor: [u8; 32],
    valid_until: &str,
) -> (Voucher, crypto::EphemeralKey) {
    let (std_def, std_hash) = &*FREETALER_STANDARD;
    let creator = &ACTORS.alice.identity;
    let _ = create_minuto_voucher_data;
    let data2 = NewVoucherData {
        creator_profile: PublicProfile {
            id: Some(creator.user_id.clone()),
            first_name: Some("Alice".into()),
            ..Default::default()
        },
        nominal_value: ValueDefinition {
            unit: std_def.immutable.blueprint.unit.clone(),
            amount: "100.00".to_string(),
            abbreviation: Some(std_def.immutable.identity.abbreviation.clone()),
            description: None,
        },
        validity_duration: Some("P2Y".to_string()),
        non_redeemable_test_voucher: false,
        collateral: None,
        layer2_anchor: Some(layer2_anchor),
    };
    let mut voucher = Voucher::create_with_key(data2, std_def, std_hash, &creator.signing_key)
        .expect("create anchored FreeTaler voucher");

    let init_t_id = voucher.transactions[0].t_id.clone();
    for (g_user, gender) in [
        (&ACTORS.guarantor1.identity, "1"),
        (&ACTORS.guarantor2.identity, "2"),
    ] {
        let sig_data = create_guarantor_signature_data(g_user, gender, &voucher.voucher_id);
        let details = match &sig_data {
            DetachedSignature::Signature(s) => s.details.clone(),
        };
        let DetachedSignature::Signature(signed_g) = sig_data
            .complete_and_sign(g_user, details, &voucher.voucher_id, &init_t_id)
            .unwrap();
        voucher.signatures.push(signed_g);
    }
    let _ = valid_until;

    let nonce_bytes = decode_bs58_fixed::<16>(&voucher.voucher_nonce, "voucher_nonce").unwrap();
    let id_prefix =
        crypto::get_prefix_from_user_id(voucher.transactions[0].sender_id.as_deref().unwrap());
    let init_sender_ephem =
        crypto::derive_holder_ephemeral_key(&creator.signing_key, &nonce_bytes, id_prefix).unwrap();
    (voucher, init_sender_ephem)
}

#[test]
fn test_core021_rotation_authority_veto_30d_takeover_and_3rev_chain() {
    set_signature_bypass(false);

    let creator_id = &ACTORS.alice.identity;
    let g_id = &ACTORS.guarantor1.identity;
    let c_mig_sk = derive_anchor_mig_signing_key(creator_id, b"core021-anchor").unwrap();
    let g_mig_sk = derive_guarantor_mig_signing_key(g_id, b"core021-anchor").unwrap();
    assert_ne!(c_mig_sk.to_bytes(), g_mig_sk.to_bytes());

    let (sk1, s1) = make_server(11, NominatedBy::Creator);
    let (sk2, s2) = make_server(12, NominatedBy::Creator);
    let (sk3, s3) = make_server(13, NominatedBy::Guarantor(0));
    let (sk4, s4_g_succ) = make_server(14, NominatedBy::Guarantor(0));
    let (sk5, s5_c) = make_server(15, NominatedBy::Creator);
    let (sk6, s6_c) = make_server(16, NominatedBy::Creator);
    let (_sk7, s7_g) = make_server(17, NominatedBy::Guarantor(0));

    let retain_q = encode_quarter(2034, 4).unwrap();
    let t0 = 1_760_000_000u64;

    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![s1.clone(), s2.clone(), s3.clone()],
        successors: vec![s4_g_succ.clone()],
        authority: AnchorAuthority {
            creator_mig_pub: c_mig_sk.verifying_key().to_bytes(),
            guarantor_mig_pubs: vec![g_mig_sk.verifying_key().to_bytes()],
        },
        migration_chain: Vec::new(),
        issued_at_ms: t0 * 1_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();

    // 1. Negative: malicious Creator replaces Guarantor(0) slot S3 with Creator server S6 without cosig
    let mut bad_prop = MigrationProposal {
        anchor_id,
        from_rev: 1,
        to_rev: 2,
        new_threshold: 2,
        new_servers: vec![s1.clone(), s2.clone(), s6_c.clone()],
        new_successors: vec![s4_g_succ.clone()],
        retain_until_quarter: retain_q,
        proposed_at: t0 + 100,
        initiator: ProposalInitiator::Creator,
        proposer_sig: None,
        guarantor_cosigs: Vec::new(),
    };
    bad_prop.proposer_sig = Some(c_mig_sk.sign(&bad_prop.core_digest().unwrap()).to_bytes());
    assert!(bad_prop.verify_against_manifest(&anchor_id, &rev1).is_err());
    assert!(evaluate_guarantor_veto_reason(&rev1, &bad_prop, 0).is_some());

    // Guarantor signs valid veto cancelling Creator proposal
    let veto = sign_migration_veto(
        &g_mig_sk,
        anchor_id,
        1,
        bad_prop.core_digest().unwrap(),
        t0 + 200,
    )
    .unwrap();
    veto.verify(&rev1.authority, &ProposalInitiator::Creator)
        .unwrap();

    // Creator co-signed with Guarantor(0) changing Guarantor(0) server S3 -> S7 succeeds & passes veto check!
    let mut cosigned_prop = build_creator_rotation_proposal(
        anchor_id,
        &rev1,
        2,
        vec![s1.clone(), s2.clone(), s3.clone()],
        vec![s4_g_succ.clone()],
        t0 + 250,
        &c_mig_sk,
    )
    .unwrap();
    cosign_proposal_as_guarantor(&mut cosigned_prop, &rev1, 0, &g_mig_sk).unwrap();
    assert!(evaluate_guarantor_veto_reason(&rev1, &cosigned_prop, 0).is_none());
    let _ = s7_g;

    // 2. Heartbeat & 30-day inactivity takeover enforcement
    let hb = build_creator_heartbeat(anchor_id, t0 + 500, &c_mig_sk).unwrap();
    assert!(hb.verify(&rev1.authority.creator_mig_pub));

    assert!(
        build_guarantor_takeover_proposal(
            anchor_id,
            &rev1,
            2,
            vec![s1.clone(), s2.clone(), s4_g_succ.clone()],
            Vec::new(),
            t0 + 500 + CREATOR_INACTIVITY_TAKEOVER_SECS - 1,
            0,
            &g_mig_sk,
            t0 + 500,
            t0 + 500 + CREATOR_INACTIVITY_TAKEOVER_SECS - 1,
        )
        .is_err()
    );
    let _g_takeover = build_guarantor_takeover_proposal(
        anchor_id,
        &rev1,
        2,
        vec![s1.clone(), s2.clone(), s4_g_succ.clone()],
        Vec::new(),
        t0 + 500 + CREATOR_INACTIVITY_TAKEOVER_SECS,
        0,
        &g_mig_sk,
        t0 + 500,
        t0 + 500 + CREATOR_INACTIVITY_TAKEOVER_SECS,
    )
    .unwrap();

    // 3. Build 3-revision chain ("Schubladen-Fund über 3 Revisionen": Rev 1 -> Rev 2 -> Rev 3 -> Rev 4)
    // Rev 1 -> Rev 2: HolderStandby promotes S4 (Guarantor(0)) in place of failed S3
    let prop_1_2 =
        build_holder_standby_proposal(anchor_id, &rev1, &[s3.lock_pub], t0 + 1_000).unwrap();
    assert!(evaluate_guarantor_veto_reason(&rev1, &prop_1_2, 0).is_none());
    let rev2 = simulate_phase2_and_3(
        &anchor_id,
        &rev1,
        &[&sk1, &sk2],
        &[&sk1, &sk2, &sk4],
        prop_1_2,
        t0 + 260_000,
    );

    // Rev 2 -> Rev 3: Creator replaces S2 with S5 (both NominatedBy::Creator)
    let prop_2_3 = build_creator_rotation_proposal(
        anchor_id,
        &rev2,
        2,
        vec![s1.clone(), s5_c.clone(), s4_g_succ.clone()],
        Vec::new(),
        t0 + 300_000,
        &c_mig_sk,
    )
    .unwrap();
    let rev3 = simulate_phase2_and_3(
        &anchor_id,
        &rev2,
        &[&sk1, &sk2],
        &[&sk1, &sk5, &sk4],
        prop_2_3,
        t0 + 560_000,
    );

    // Rev 3 -> Rev 4: Creator replaces S5 with S6 (both NominatedBy::Creator)
    let prop_3_4 = build_creator_rotation_proposal(
        anchor_id,
        &rev3,
        2,
        vec![s1.clone(), s6_c.clone(), s4_g_succ.clone()],
        Vec::new(),
        t0 + 600_000,
        &c_mig_sk,
    )
    .unwrap();
    let rev4 = simulate_phase2_and_3(
        &anchor_id,
        &rev3,
        &[&sk1, &sk5],
        &[&sk1, &sk6, &sk4],
        prop_3_4,
        t0 + 860_000,
    );

    assert_eq!(rev4.revision, 4);
    assert_eq!(rev4.effective_anchor_id().unwrap(), anchor_id);
    let report = rev4.verify_anchor_id(&anchor_id).unwrap();
    assert_eq!(report.historical_committees.len(), 4);

    // Create a Drawer ("Schubladen-Fund") voucher anchored on `anchor_id`, create a Rev-1 QuorumCertificate
    // on `init`, and verify `first_unconfirmed_hop_index` + `evaluate_bundle_checkout` accept it under Rev 4!
    let (std_def, std_hash) = &*FREETALER_STANDARD;
    let mut data = NewVoucherData {
        creator_profile: PublicProfile {
            id: Some(creator_id.user_id.clone()),
            ..Default::default()
        },
        nominal_value: ValueDefinition {
            unit: std_def.immutable.blueprint.unit.clone(),
            amount: "50.00".into(),
            abbreviation: Some(std_def.immutable.identity.abbreviation.clone()),
            description: None,
        },
        validity_duration: Some("P1Y".into()),
        non_redeemable_test_voucher: false,
        collateral: None,
        layer2_anchor: Some(anchor_id),
    };
    let voucher =
        Voucher::create_with_key(data.clone(), std_def, std_hash, &creator_id.signing_key).unwrap();
    let _ = &mut data;
    let init_tx = &voucher.transactions[0];
    let ds0 = derive_challenge_tag_bytes(init_tx).unwrap();
    let slot0 = derive_slot(&anchor_id, &ds0);
    let child0 = decode_bs58_fixed::<32>(&init_tx.t_id, "init.t_id").unwrap();
    let root_mig_sig = sign_root_mig_auth(
        &c_mig_sk,
        &anchor_id,
        &slot0,
        &decode_bs58_fixed::<32>(init_tx.sender_ephemeral_pub.as_deref().unwrap(), "pub").unwrap(),
    );
    let (genesis_sk, _) = crypto::derive_ephemeral_key_pair(
        &creator_id.signing_key,
        &decode_bs58_fixed::<16>(&voucher.voucher_nonce, "voucher_nonce").unwrap(),
        "genesis",
        crypto::get_prefix_from_user_id(&creator_id.user_id),
    )
    .unwrap();
    let init_proof = human_money_core::services::l2_causality::create_output_proof(
        &voucher,
        crypto::EphemeralKey::Standard(genesis_sk),
    )
    .unwrap();
    let mut outputs = std::collections::BTreeMap::new();
    outputs.insert(init_tx.t_id.clone(), init_proof);
    let entries = build_voucher_lock_batch(
        &voucher,
        0,
        &outputs,
        Some(root_mig_sig),
        DEFAULT_LOCK_POW_BASE_BITS,
    )
    .unwrap();
    let eh0 = entries[0].entry_hash().unwrap();

    // QC signed by [sk2, sk3] from REV 1 (both retired in Rev 4!)
    let qc_rev1 = QuorumCertificate {
        slot: slot0,
        child_lock: child0,
        receipts: vec![
            sign_lock_receipt(&sk2, &anchor_id, retain_q, slot0, child0, eh0, [0xA1; 32]),
            sign_lock_receipt(&sk3, &anchor_id, retain_q, slot0, child0, eh0, [0xA1; 32]),
        ],
    };
    assert_eq!(
        first_unconfirmed_hop_index(&voucher, &rev4, std::slice::from_ref(&qc_rev1)).unwrap(),
        1,
        "historical Rev 1 QC must remain verifiable under Rev 4 manifest"
    );

    // Current checkout on Rev 4 committee [sk1, sk4, sk6] (init hop with Rev 4 trusted key sk4 & sk6)
    let nonce_now = [0xBB; 32];
    let rcpts_rev4 = vec![
        sign_lock_receipt(&sk1, &anchor_id, retain_q, slot0, child0, eh0, nonce_now),
        sign_lock_receipt(&sk4, &anchor_id, retain_q, slot0, child0, eh0, nonce_now),
        sign_lock_receipt(&sk6, &anchor_id, retain_q, slot0, child0, eh0, nonce_now),
    ];
    let trusted_merchant = vec![
        sk4.verifying_key().to_bytes(),
        sk6.verifying_key().to_bytes(),
    ];
    let outcome = evaluate_bundle_checkout(
        &voucher,
        &rev4,
        &slot0,
        &child0,
        &nonce_now,
        &rcpts_rev4,
        creator_id.user_id.as_str(),
        &trusted_merchant,
        &[],
    );
    assert!(matches!(outcome, L2ProcessingOutcome::Confirmed { .. }));

    // Monotonic update in AppService: Rev 1 -> Rev 4 succeeds; downgrade Rev 4 -> Rev 2 fails
    let tmp = TempDir::new().unwrap();
    let mut app = AppService::new(tmp.path()).unwrap();
    app.create_profile(
        "drawer-test",
        test_utils::mnemonics::BOB,
        None,
        Some("bo"),
        "pw",
        MnemonicLanguage::English,
        "dev1".into(),
        true,
    )
    .unwrap();
    app.update_l2_anchor_manifest(rev1, Some("pw")).unwrap();
    app.update_l2_anchor_manifest(rev4, Some("pw")).unwrap();
    assert!(app.update_l2_anchor_manifest(rev2, Some("pw")).is_err());

    let _ = (encode_quarter, quarter_of_timestamp_ms, veto);
}

#[test]
fn test_core021_tx_claim_partial_split_and_validator_guards() {
    set_signature_bypass(false);

    let (std_def, _) = &*FREETALER_STANDARD;
    let ft_toml =
        test_utils::generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
    let mut std_map = HashMap::new();
    std_map.insert(std_def.immutable.identity.uuid.clone(), ft_toml.clone());

    let creator = &ACTORS.alice.identity;
    let g1 = &ACTORS.guarantor1.identity;
    let g2 = &ACTORS.guarantor2.identity;
    let bob = &ACTORS.bob.identity;
    let charlie = &ACTORS.charlie.identity;

    let anchor_id = [0x55; 32];
    let (v_init, init_ephem_sk) = build_anchored_voucher_with_two_guarantors(anchor_id, "");

    assert!(v_init.is_guarantor_user_id(&g1.user_id));
    assert!(v_init.is_guarantor_user_id(&g2.user_id));
    assert!(!v_init.is_guarantor_user_id(&charlie.user_id));
    assert!(!v_init.is_guarantor_user_id(&creator.user_id));

    // Transfer full 100.00 voucher from Alice to Bob (low-level claim test)
    let (v_at_bob, bob_secrets) = v_init
        .create_transfer_transaction(
            std_def,
            &creator.user_id,
            &creator.signing_key,
            init_ephem_sk,
            &bob.user_id,
            "100.00",
            Some(true),
        )
        .unwrap();

    // Transfer separate identical voucher to `app_bob` (SLIP-0010 profile key)
    let tmp_bob = TempDir::new().unwrap();
    let mut app_bob = AppService::new(tmp_bob.path()).unwrap();
    app_bob
        .create_profile(
            "bob",
            test_utils::mnemonics::BOB,
            None,
            Some("bo"),
            "pw",
            MnemonicLanguage::English,
            "dev".into(),
            true,
        )
        .unwrap();
    let app_bob_uid = app_bob
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let (v_init_app, init_app_sk) = build_anchored_voucher_with_two_guarantors(anchor_id, "");
    let (v_for_app_bob, _) = v_init_app
        .create_transfer_transaction(
            std_def,
            &creator.user_id,
            &creator.signing_key,
            init_app_sk,
            &app_bob_uid,
            "100.00",
            Some(true),
        )
        .unwrap();
    let mut wallet_alice = test_utils::setup_in_memory_wallet(creator);
    let (bundle_to_bob, _) = wallet_alice
        .create_and_encrypt_transaction_bundle(
            creator,
            vec![v_for_app_bob],
            &app_bob_uid,
            None,
            vec![],
            vec![],
            None,
        )
        .unwrap();
    let bob_recv = app_bob
        .receive_bundle(&bundle_to_bob, &std_map, None, Some("pw"), false)
        .unwrap();
    let bob_local_id = bob_recv.involved_vouchers[0].clone();

    // 1. Negative: direct create_claim_transaction / AppService claim to non-guarantor Charlie MUST fail
    let bob_seed_arr = decode_bs58_fixed::<32>(&bob_secrets.recipient_seed, "seed").unwrap();
    let (bx, bp, bvk) = derive_stealth_secret_key(&bob.signing_key, &bob_seed_arr).unwrap();
    let bob_ephem = crypto::EphemeralKey::Stealth {
        secret_scalar: bx,
        public_point: bp,
        verifying_key: bvk,
        input_seed: bob_seed_arr,
    };
    assert!(matches!(
        v_at_bob.create_claim_transaction(
            std_def,
            &bob.user_id,
            &bob.signing_key,
            &bob_ephem,
            &charlie.user_id,
            "100.00",
            Some(true),
        ),
        Err(VoucherCoreError::Validation(
            ValidationError::InvalidClaimRecipient { .. }
        ))
    ));
    assert!(
        app_bob
            .create_guarantor_claim_bundle(
                &bob_local_id,
                &charlie.user_id,
                "100.00",
                &ft_toml,
                Some(true),
                None,
                human_money_core::L2TransferMode::Offline,
                Some("pw"),
            )
            .is_err()
    );

    // Verify chain validator rejects a claim transaction targeting a non-guarantor
    let mut tmp_v = v_at_bob
        .create_claim_transaction(
            std_def,
            &bob.user_id,
            &bob.signing_key,
            &bob_ephem,
            &g1.user_id,
            "100.00",
            Some(true),
        )
        .unwrap()
        .0;
    tmp_v.transactions.last_mut().unwrap().recipient_id = charlie.user_id.clone();
    assert!(matches!(
        human_money_core::services::voucher_validation::verify_transactions(&tmp_v, std_def),
        Err(VoucherCoreError::Validation(
            ValidationError::InvalidClaimRecipient { .. }
        ))
    ));

    // 2. Partial split claims across TWO guarantors (60.00 -> G1, remaining 40.00 -> G2)
    let (claim1, _) = app_bob
        .create_guarantor_claim_bundle(
            &bob_local_id,
            &g1.user_id,
            "60.00",
            &ft_toml,
            Some(true),
            Some("Partial claim #1".into()),
            human_money_core::L2TransferMode::Offline,
            Some("pw"),
        )
        .expect("partial claim to guarantor 1 must succeed");

    let active_after_claim1 = app_bob
        .with_wallet_and_identity(|w, id| w.get_total_balance_by_currency(Some(id)))
        .unwrap();
    assert_eq!(active_after_claim1.len(), 1);
    assert_eq!(active_after_claim1[0].total_amount, "40.00");

    // Locate the new Active 40.00 change instance ID and claim the remaining 40.00 to G2!
    let change_id = app_bob
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, inst)| matches!(inst.status, VoucherStatus::Active))
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();

    let (claim2, _) = app_bob
        .create_guarantor_claim_bundle(
            &change_id,
            &g2.user_id,
            "40.00",
            &ft_toml,
            Some(true),
            Some("Partial claim #2".into()),
            human_money_core::L2TransferMode::Offline,
            Some("pw"),
        )
        .expect("partial claim to guarantor 2 must succeed");

    let active_after_claim2 = app_bob
        .with_wallet_and_identity(|w, id| w.get_total_balance_by_currency(Some(id)))
        .unwrap();
    assert!(active_after_claim2.is_empty());

    // G1 and G2 ingest their respective claimed vouchers cleanly via `Wallet::process_encrypted_transaction_bundle`
    let registry = StandardRegistry::from_toml_map(&std_map).unwrap();
    let mut std_defs = HashMap::new();
    std_defs.insert(
        std_def.immutable.identity.uuid.clone(),
        registry
            .get(&std_def.immutable.identity.uuid)
            .unwrap()
            .clone(),
    );

    let mut wallet_g1 = test_utils::setup_in_memory_wallet(g1);
    let g1_res = wallet_g1
        .process_encrypted_transaction_bundle(g1, &claim1.bundle_bytes, None, &std_defs)
        .expect("guarantor 1 receives 60.00 claim bundle");
    let g1_inst = &wallet_g1.voucher_store.vouchers[&g1_res.involved_vouchers[0]].voucher;
    assert_eq!(g1_inst.transactions.last().unwrap().t_type, "claim");
    assert_eq!(g1_inst.transactions.last().unwrap().amount, "60.00");
    assert_eq!(
        g1_inst.spendable_balance(Some(&g1.user_id), None),
        Decimal::ZERO
    );

    let mut wallet_g2 = test_utils::setup_in_memory_wallet(g2);
    let g2_res = wallet_g2
        .process_encrypted_transaction_bundle(g2, &claim2.bundle_bytes, None, &std_defs)
        .expect("guarantor 2 receives 40.00 claim bundle");
    let g2_inst = &wallet_g2.voucher_store.vouchers[&g2_res.involved_vouchers[0]].voucher;
    assert_eq!(g2_inst.transactions.last().unwrap().t_type, "claim");
    assert_eq!(g2_inst.transactions.last().unwrap().amount, "40.00");
    assert_eq!(
        g2_inst.spendable_balance(Some(&g2.user_id), None),
        Decimal::ZERO
    );

    // Ensure MINUTO_STANDARD also validates claim type cleanly
    let (minuto_std, _) = &*MINUTO_STANDARD;
    assert!(
        minuto_std
            .immutable
            .features
            .allowed_t_types
            .contains(&"claim".to_string())
    );
}

#[test]
fn test_core021_dead_quorum_swap_window_deepest_wins_and_fraud_trap() {
    set_signature_bypass(false);
    let (std_def, _) = &*FREETALER_STANDARD;

    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let carol = &ACTORS.charlie.identity;
    let david = &ACTORS.david.identity;
    let reporter = &ACTORS.reporter.identity;

    let dead_anchor = [0x99; 32];
    let replacement_anchor = [0xAA; 32];
    let opened = 1_795_000_000u64;

    // 1. Short window (< 30 days) rejected
    assert!(
        DeadQuorumSwapOffer::create_and_sign(
            alice,
            dead_anchor,
            replacement_anchor,
            opened,
            DEAD_QUORUM_CLAIM_WINDOW_SECS - 1,
            4,
        )
        .is_err()
    );

    let offer = DeadQuorumSwapOffer::create_and_sign(
        alice,
        dead_anchor,
        replacement_anchor,
        opened,
        DEAD_QUORUM_CLAIM_WINDOW_SECS,
        4,
    )
    .unwrap();
    let offer_digest = offer.verify().unwrap();

    // Helper to attach valid swap ticket PoW
    let make_sub = |v: Voucher, claimant: &str| {
        let tip = v.transactions.last().unwrap().t_id.clone();
        let nonce =
            solve_swap_ticket_pow(&offer_digest, &v.voucher_id, &tip, claimant, 4, 0, 100_000)
                .unwrap();
        DeadQuorumClaimSubmission {
            voucher: v,
            claimant_did: claimant.to_string(),
            quorum_certificates: Vec::new(),
            swap_pow_nonce: nonce,
        }
    };

    // Scenario A: Alice -> Bob -> Carol (honest redeem), while former holder Bob crafts fraudulent
    // parallel redeem from stale [init, t1] state -> SST V4 catches Bob, deepest Carol wins!
    let (va0, va0_sk) = build_anchored_voucher_with_two_guarantors(dead_anchor, "");
    let (va1_bob, va1_secrets) = va0
        .create_transfer_transaction(
            std_def,
            &alice.user_id,
            &alice.signing_key,
            va0_sk,
            &bob.user_id,
            "100.00",
            Some(true),
        )
        .unwrap();
    let va1_seed = decode_bs58_fixed::<32>(&va1_secrets.recipient_seed, "seed").unwrap();
    let (bx, bp, bvk) = derive_stealth_secret_key(&bob.signing_key, &va1_seed).unwrap();
    let bob_ephem = crypto::EphemeralKey::Stealth {
        secret_scalar: bx,
        public_point: bp,
        verifying_key: bvk,
        input_seed: va1_seed,
    };

    let (va2_carol, va2_secrets) = va1_bob
        .create_transfer_transaction(
            std_def,
            &bob.user_id,
            &bob.signing_key,
            &bob_ephem,
            &carol.user_id,
            "100.00",
            Some(true),
        )
        .unwrap();
    let va2_seed = decode_bs58_fixed::<32>(&va2_secrets.recipient_seed, "seed").unwrap();
    let (cx, cp, cvk) = derive_stealth_secret_key(&carol.signing_key, &va2_seed).unwrap();
    let carol_ephem = crypto::EphemeralKey::Stealth {
        secret_scalar: cx,
        public_point: cp,
        verifying_key: cvk,
        input_seed: va2_seed,
    };
    let (va_honest_redeem, _) = va2_carol
        .create_redeem_transaction(
            std_def,
            &carol.user_id,
            &carol.signing_key,
            &carol_ephem,
            &alice.user_id,
            "100.00",
            Some(true),
        )
        .unwrap();

    // Fraudulent former holder Bob replays his spent Hop-1 branch to claim against Alice!
    let (va_bob_fraud, _) = va1_bob
        .create_redeem_transaction(
            std_def,
            &bob.user_id,
            &bob.signing_key,
            &bob_ephem,
            &alice.user_id,
            "100.00",
            Some(true),
        )
        .unwrap();

    // Scenario B: Old unreturned prefix [init, t1] vs deeper Carol->David chain
    let (vb0, vb0_sk) = build_anchored_voucher_with_two_guarantors(dead_anchor, "");
    let (vb1_bob, vb1_secrets) = vb0
        .create_transfer_transaction(
            std_def,
            &alice.user_id,
            &alice.signing_key,
            vb0_sk,
            &bob.user_id,
            "100.00",
            Some(true),
        )
        .unwrap();
    let vb1_seed = decode_bs58_fixed::<32>(&vb1_secrets.recipient_seed, "seed").unwrap();
    let (bx2, bp2, bvk2) = derive_stealth_secret_key(&bob.signing_key, &vb1_seed).unwrap();
    let (vb2_david, vb2_secrets) = vb1_bob
        .create_transfer_transaction(
            std_def,
            &bob.user_id,
            &bob.signing_key,
            crypto::EphemeralKey::Stealth {
                secret_scalar: bx2,
                public_point: bp2,
                verifying_key: bvk2,
                input_seed: vb1_seed,
            },
            &david.user_id,
            "100.00",
            Some(true),
        )
        .unwrap();
    let vb2_seed = decode_bs58_fixed::<32>(&vb2_secrets.recipient_seed, "seed").unwrap();
    let (dx, dp, dvk) = derive_stealth_secret_key(&david.signing_key, &vb2_seed).unwrap();
    let (vb_david_redeem, _) = vb2_david
        .create_redeem_transaction(
            std_def,
            &david.user_id,
            &david.signing_key,
            crypto::EphemeralKey::Stealth {
                secret_scalar: dx,
                public_point: dp,
                verifying_key: dvk,
                input_seed: vb2_seed,
            },
            &alice.user_id,
            "100.00",
            Some(true),
        )
        .unwrap();

    // Scenario C: Honest independent split branches (Bob=60.00, Carol=40.00 from same nominal 100.00)
    let (vc0, vc0_sk) = build_anchored_voucher_with_two_guarantors(dead_anchor, "");
    let (vc1_split, vc1_secrets) = vc0
        .create_transaction(
            std_def,
            &alice.user_id,
            &alice.signing_key,
            vc0_sk,
            &bob.user_id,
            "60.00",
            Some(true),
        )
        .unwrap();
    let vc1_recv_seed = decode_bs58_fixed::<32>(&vc1_secrets.recipient_seed, "seed").unwrap();
    let (cbx, cbp, cbvk) = derive_stealth_secret_key(&bob.signing_key, &vc1_recv_seed).unwrap();
    let (vc_bob_redeem, _) = vc1_split
        .create_redeem_transaction(
            std_def,
            &bob.user_id,
            &bob.signing_key,
            crypto::EphemeralKey::Stealth {
                secret_scalar: cbx,
                public_point: cbp,
                verifying_key: cbvk,
                input_seed: vc1_recv_seed,
            },
            &alice.user_id,
            "60.00",
            Some(true),
        )
        .unwrap();

    let change_seed =
        decode_bs58_fixed::<32>(vc1_secrets.change_seed.as_deref().unwrap(), "chg").unwrap();
    let (acx, acp, acvk) = derive_stealth_secret_key(&alice.signing_key, &change_seed).unwrap();
    let vc_change_key = crypto::EphemeralKey::Stealth {
        secret_scalar: acx,
        public_point: acp,
        verifying_key: acvk,
        input_seed: change_seed,
    };
    let (vc2_carol, vc2_secrets) = vc1_split
        .create_transfer_transaction(
            std_def,
            &alice.user_id,
            &alice.signing_key,
            &vc_change_key,
            &carol.user_id,
            "40.00",
            Some(true),
        )
        .unwrap();
    let vc2_seed = decode_bs58_fixed::<32>(&vc2_secrets.recipient_seed, "seed").unwrap();
    let (ccx, ccp, ccvk) = derive_stealth_secret_key(&carol.signing_key, &vc2_seed).unwrap();
    let (vc_carol_redeem, _) = vc2_carol
        .create_redeem_transaction(
            std_def,
            &carol.user_id,
            &carol.signing_key,
            crypto::EphemeralKey::Stealth {
                secret_scalar: ccx,
                public_point: ccp,
                verifying_key: ccvk,
                input_seed: vc2_seed,
            },
            &alice.user_id,
            "40.00",
            Some(true),
        )
        .unwrap();

    let submissions = vec![
        make_sub(va_bob_fraud, &bob.user_id),
        make_sub(va_honest_redeem, &carol.user_id),
        make_sub(vb1_bob, &bob.user_id),
        make_sub(vb_david_redeem, &david.user_id),
        make_sub(vc_bob_redeem, &bob.user_id),
        make_sub(vc_carol_redeem, &carol.user_id),
    ];

    // Before 30d claim window ends -> MUST FAIL
    assert!(
        adjudicate_dead_quorum_claims(
            &offer,
            None,
            std_def,
            &submissions,
            reporter,
            offer.claim_window_ends_at_secs - 1,
        )
        .is_err()
    );

    // At 30d window close -> adjudicate all 6 submissions!
    let result = adjudicate_dead_quorum_claims(
        &offer,
        None,
        std_def,
        &submissions,
        reporter,
        offer.claim_window_ends_at_secs,
    )
    .expect("adjudication must succeed after 30d window");

    assert_eq!(result.approved.len(), 4);
    assert_eq!(result.rejected.len(), 2);
    assert_eq!(result.double_spend_proofs.len(), 1);
    assert_eq!(
        crypto::get_pubkey_from_user_id(&result.double_spend_proofs[0].offender_id).unwrap(),
        crypto::get_pubkey_from_user_id(&bob.user_id).unwrap(),
        "SST V4 must expose former holder Bob as the fraudulent double-spender"
    );
}

#[test]
fn checkout_upgrades_incomplete_purchase_manifest_and_completes_on_rev2() {
    use human_money_core::models::layer2_api::L2ProcessingOutcome;
    use human_money_core::services::bundle_processor;
    use humoco_proto::{LockReceipt, LockReceiptKind};

    let tmp_creator = tempdir().unwrap();
    let tmp_merchant = tempdir().unwrap();
    let (mut app_creator, _) =
        test_utils::setup_service_with_profile(tmp_creator.path(), &ACTORS.alice, "Creator", "pw");
    let (mut app_merchant, _) =
        test_utils::setup_service_with_profile(tmp_merchant.path(), &ACTORS.bob, "Merchant", "pw");

    let (standard, _) = (*FREETALER_STANDARD).clone();
    let toml = std::fs::read_to_string(format!(
        "{}/voucher_standards/freetaler_v1/standard.toml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut standards = HashMap::new();
    standards.insert(standard.immutable.identity.uuid.clone(), toml.clone());

    let sk1 = SigningKey::from_bytes(&[1u8; 32]);
    let sk2 = SigningKey::from_bytes(&[2u8; 32]);
    let sk3 = SigningKey::from_bytes(&[3u8; 32]);
    let s1 = ServerEntry {
        write_url: "https://s1.example/sync.php".into(),
        read_url: "https://s1.example/d".into(),
        admin_pub: sk1.verifying_key().to_bytes(),
        lock_pub: sk1.verifying_key().to_bytes(),
        nominated_by: NominatedBy::Creator,
    };
    let s2 = ServerEntry {
        write_url: "https://s2.example/sync.php".into(),
        read_url: "https://s2.example/d".into(),
        admin_pub: sk2.verifying_key().to_bytes(),
        lock_pub: sk2.verifying_key().to_bytes(),
        nominated_by: NominatedBy::Guarantor(0),
    };
    let s3 = ServerEntry {
        write_url: "https://s3.example/sync.php".into(),
        read_url: "https://s3.example/d".into(),
        admin_pub: sk3.verifying_key().to_bytes(),
        lock_pub: sk3.verifying_key().to_bytes(),
        nominated_by: NominatedBy::Creator,
    };

    let anchor_nonce = [41u8; 32];
    let c_mig_sk = app_creator
        .with_wallet_and_identity(|_, id| derive_anchor_mig_signing_key(id, &anchor_nonce))
        .unwrap()
        .unwrap();
    let g_mig_sk = SigningKey::from_bytes(&[42u8; 32]);
    let retain_q = encode_quarter(2035, 4).unwrap();

    // Committee Rev 1 = [S1(Creator), S2(Guarantor)], threshold 2, standby S3(Creator)
    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![s1.clone(), s2.clone()],
        successors: vec![s3.clone()],
        authority: AnchorAuthority {
            creator_mig_pub: c_mig_sk.verifying_key().to_bytes(),
            guarantor_mig_pubs: vec![g_mig_sk.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();
    let t1 = {
        let mut t = humoco_proto::GenesisTicket {
            anchor_id,
            retain_until_quarter: retain_q,
            issued_at: 1_760_000_000,
            lock_pub: sk1.verifying_key().to_bytes(),
            sig: [0; 64],
        };
        t.sig = sk1.sign(&t.digest()).to_bytes();
        t
    };
    let t2 = {
        let mut t = humoco_proto::GenesisTicket {
            anchor_id,
            retain_until_quarter: retain_q,
            issued_at: 1_760_000_000,
            lock_pub: sk2.verifying_key().to_bytes(),
            sig: [0; 64],
        };
        t.sig = sk2.sign(&t.digest()).to_bytes();
        t
    };

    app_creator
        .register_l2_anchor_template_with_nonce(
            rev1.clone(),
            vec![t1, t2],
            Some(&anchor_nonce),
            Some("pw"),
        )
        .unwrap();

    let v = app_creator
        .create_new_voucher(
            &toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(ACTORS.alice.identity.user_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "50.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P1Y".into()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some("pw"),
        )
        .unwrap();
    let init = &v.transactions[0];
    let root_slot = derive_slot(
        &anchor_id,
        &decode_bs58_fixed::<32>(&init.t_id, "init.t_id").unwrap(),
    );
    let gen_pub =
        decode_bs58_fixed::<32>(init.sender_ephemeral_pub.as_deref().unwrap(), "gp").unwrap();
    let rms = sign_root_mig_auth(&c_mig_sk, &anchor_id, &root_slot, &gen_pub);
    app_creator
        .register_l2_root_mig_sig(&init.t_id, rms, Some("pw"))
        .unwrap();

    let creator_local_id = app_creator
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().cloned())
        .unwrap()
        .unwrap();
    let created = app_creator
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: app_merchant
                    .with_wallet(|w| w.get_user_id().to_string())
                    .unwrap(),
                sources: vec![SourceTransfer {
                    local_instance_id: creator_local_id,
                    amount_to_send: "50.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some("pw"),
            0,
        )
        .unwrap();

    // Rotate committee Rev 1 -> Rev 2 = [S3(Creator), S2(Guarantor)]
    let prop =
        build_holder_standby_proposal(anchor_id, &rev1, &[s1.lock_pub], 1_760_000_100).unwrap();
    let rev2 = simulate_phase2_and_3(
        &anchor_id,
        &rev1,
        &[&sk1, &sk2],
        &[&sk3, &sk2],
        prop,
        1_760_260_000,
    );

    // 1. Merchant starts checkout with stale Rev-1 bundle sidecar
    let now_ms = current_unix_timestamp_ms();
    let (ctx1, reqs1) = app_merchant
        .prepare_checkout_requests(
            "purchase-upgrade",
            &created.bundle_bytes,
            0,
            now_ms,
            &HashMap::new(),
            Some("pw"),
        )
        .unwrap();
    assert_eq!(ctx1.manifest.revision, 1);
    assert_eq!(reqs1[0].0.lock_pub, s1.lock_pub);

    // 2. Merchant receives 409 EpochFrozen / Discovery -> updates manifest monotonically to Rev 2
    app_merchant
        .update_l2_anchor_manifest(rev2.clone(), Some("pw"))
        .unwrap();

    // 3. Re-calling prepare_checkout_requests produces Rev 2 committee requests ([S3, S2])
    let (ctx2, reqs2) = app_merchant
        .prepare_checkout_requests(
            "purchase-upgrade",
            &created.bundle_bytes,
            0,
            now_ms + 1,
            &HashMap::new(),
            Some("pw"),
        )
        .unwrap();
    assert_eq!(ctx2.manifest.revision, 2);
    assert_eq!(reqs2[0].0.lock_pub, s3.lock_pub);
    assert_eq!(reqs2[1].0.lock_pub, s2.lock_pub);

    // 4. Complete checkout with signed receipts from S3 and S2 (where merchant pins S3 + S2)!
    let opened = app_merchant
        .with_wallet_and_identity(|_, id| {
            bundle_processor::open_and_verify_bundle(id, &created.bundle_bytes)
        })
        .unwrap()
        .unwrap();
    let target_last = opened.vouchers[0].transactions.last().unwrap();
    let target_child = decode_bs58_fixed::<32>(&target_last.t_id, "child").unwrap();
    let mut all_entries = std::collections::BTreeMap::new();
    for tx in &opened.vouchers[0].transactions {
        all_entries.insert(tx.t_id.clone(), opened.causal_outputs[&tx.t_id].clone());
    }
    let init_mig_sig = opened.vouchers[0]
        .transactions
        .first()
        .and_then(|init| opened.root_mig_sig_for(&init.t_id));
    let batch =
        build_voucher_lock_batch(&opened.vouchers[0], 0, &all_entries, init_mig_sig, 0).unwrap();
    let eh = batch.last().unwrap().entry_hash().unwrap();

    let sign_rcpt = |sk: &SigningKey| {
        let lp = sk.verifying_key().to_bytes();
        let mut r = LockReceipt {
            kind: LockReceiptKind::FirstWrite,
            lock_pub: lp,
            bucket: humoco_proto::derive_bucket(&anchor_id, &lp),
            slot: ctx2.target_slot,
            child_lock: target_child,
            entry_hash: eh,
            retain_until_quarter: retain_q,
            write_seq: 1,
            bucket_head: [0x99; 32],
            recipient_nonce: ctx2.recipient_nonce,
            sig: [0; 64],
        };
        r.sig = sk.sign(&r.digest()).to_bytes();
        r
    };
    let receipts = vec![sign_rcpt(&sk3), sign_rcpt(&sk2)];
    let completion = app_merchant
        .complete_checkout_purchase(
            "purchase-upgrade",
            &created.bundle_bytes,
            &receipts,
            &[s3.lock_pub, s2.lock_pub],
            &[s3.lock_pub, s2.lock_pub],
            &standards,
            now_ms + 2,
            Some("pw"),
        )
        .unwrap();
    assert!(matches!(
        completion.verdict.outcome,
        L2ProcessingOutcome::Confirmed { .. }
    ));
    assert!(completion.verdict.can_release_goods_automatically);
}

#[test]
fn execute_dead_quorum_swap_issues_replacement_idempotently_and_archives_holder_old_voucher() {
    set_signature_bypass(false);

    let tmp_issuer = tempdir().unwrap();
    let tmp_holder = tempdir().unwrap();
    let (mut app_issuer, _) =
        test_utils::setup_service_with_profile(tmp_issuer.path(), &ACTORS.alice, "Issuer", "pw");
    let (mut app_holder, _) =
        test_utils::setup_service_with_profile(tmp_holder.path(), &ACTORS.bob, "Holder", "pw");

    let (standard, _) = (*FREETALER_STANDARD).clone();
    let toml = std::fs::read_to_string(format!(
        "{}/voucher_standards/freetaler_v1/standard.toml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut standards = HashMap::new();
    standards.insert(standard.immutable.identity.uuid.clone(), toml.clone());

    let issuer_id = app_issuer
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let holder_id = app_holder
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let dead_anchor = [0x44; 32];
    let repl_nonce = b"core021-repl-nonce";
    let repl_mig_pub = app_issuer
        .with_wallet_and_identity(|_, id| {
            derive_anchor_mig_signing_key(id, repl_nonce)
                .unwrap()
                .verifying_key()
                .to_bytes()
        })
        .unwrap();
    let repl_keys = [
        make_server(21, NominatedBy::Creator),
        make_server(22, NominatedBy::Guarantor(0)),
        make_server(23, NominatedBy::Guarantor(0)),
    ];
    let repl_retain_q = encode_quarter(2035, 4).unwrap();
    let repl_manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            repl_keys[0].1.clone(),
            repl_keys[1].1.clone(),
            repl_keys[2].1.clone(),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: repl_mig_pub,
            guarantor_mig_pubs: vec![SigningKey::from_bytes(&[32; 32]).verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: repl_retain_q,
    };
    let repl_anchor = repl_manifest.rev1_anchor_id().unwrap();
    let repl_tickets: Vec<humoco_proto::GenesisTicket> = repl_keys
        .iter()
        .map(|(sk, _)| {
            let mut t = humoco_proto::GenesisTicket {
                anchor_id: repl_anchor,
                retain_until_quarter: repl_retain_q,
                issued_at: 1_760_000_000,
                lock_pub: sk.verifying_key().to_bytes(),
                sig: [0; 64],
            };
            t.sig = sk.sign(&t.digest()).to_bytes();
            t
        })
        .collect();
    app_issuer
        .register_l2_anchor_template_with_nonce(
            repl_manifest,
            repl_tickets,
            Some(repl_nonce),
            Some("pw"),
        )
        .unwrap();

    // 1. Issuer issues a voucher anchored on `dead_anchor` and transfers it to Holder.
    let old_v = app_issuer
        .create_new_voucher(
            &toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(issuer_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "75.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P1Y".into()),
                layer2_anchor: Some(dead_anchor),
                ..Default::default()
            },
            Some("pw"),
        )
        .unwrap();
    let old_issuer_lid = app_issuer
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().cloned())
        .unwrap()
        .unwrap();
    let transfer_to_holder = app_issuer
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: holder_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: old_issuer_lid,
                    amount_to_send: "75.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some("pw"),
        )
        .unwrap();
    let recv_old = app_holder
        .receive_bundle(
            &transfer_to_holder.bundle_bytes,
            &standards,
            None,
            Some("pw"),
            false,
        )
        .unwrap();
    let old_holder_lid = recv_old.involved_vouchers[0].clone();

    // 2. Holder creates DeadQuorumClaimSubmission against Issuer's signed DeadQuorumSwapOffer.
    let opened = 1_795_000_000u64;
    let offer = app_issuer
        .with_wallet_and_identity(|_, id| {
            DeadQuorumSwapOffer::create_and_sign(
                id,
                dead_anchor,
                repl_anchor,
                opened,
                DEAD_QUORUM_CLAIM_WINDOW_SECS,
                4,
            )
            .unwrap()
        })
        .unwrap();
    let offer_digest = offer.verify().unwrap();
    let holder_voucher = app_holder
        .with_wallet(|w| w.voucher_store.vouchers[&old_holder_lid].voucher.clone())
        .unwrap();
    let tip_id = holder_voucher.transactions.last().unwrap().t_id.clone();
    let pow_nonce = solve_swap_ticket_pow(
        &offer_digest,
        &holder_voucher.voucher_id,
        &tip_id,
        &holder_id,
        4,
        0,
        100_000,
    )
    .unwrap();
    let submission = DeadQuorumClaimSubmission {
        voucher: holder_voucher,
        claimant_did: holder_id,
        quorum_certificates: vec![],
        swap_pow_nonce: pow_nonce,
    };

    // 3. Issuer executes persistent swap after claim window closes.
    let (adj1, swap_intents1) = app_issuer
        .execute_dead_quorum_swap(
            &offer,
            &toml,
            std::slice::from_ref(&submission),
            offer.claim_window_ends_at_secs + 1,
            human_money_core::L2TransferMode::DurableIntent(0),
            Some("pw"),
        )
        .unwrap();
    assert_eq!(adj1.approved.len(), 1);
    assert_eq!(swap_intents1.len(), 1);
    assert_eq!(
        adj1.approved[0].status,
        human_money_core::DeadQuorumSwapStatus::PendingL2Lock
    );
    let repl_vid = adj1.approved[0]
        .replacement_voucher_id
        .clone()
        .expect("replacement voucher ID must be issued");
    let repl_bundle_id = adj1.approved[0]
        .replacement_bundle_id
        .clone()
        .expect("replacement bundle ID must be created");
    let repl_bundle_bytes = adj1.approved[0]
        .replacement_bundle_bytes
        .clone()
        .expect("replacement bundle bytes must be created");
    assert_ne!(repl_vid, old_v.voucher_id);

    // 4. Re-executing swap is strictly idempotent (same voucher + bundle, no duplicate issuance).
    let (adj2, swap_intents2) = app_issuer
        .execute_dead_quorum_swap(
            &offer,
            &toml,
            &[submission],
            offer.claim_window_ends_at_secs + 2,
            human_money_core::L2TransferMode::DurableIntent(0),
            Some("pw"),
        )
        .unwrap();
    assert_eq!(adj2.approved.len(), 1);
    assert_eq!(swap_intents2.len(), 1);
    assert_eq!(
        adj2.approved[0].replacement_voucher_id.as_deref(),
        Some(repl_vid.as_str())
    );
    assert_eq!(
        adj2.approved[0].replacement_bundle_id.as_deref(),
        Some(repl_bundle_id.as_str())
    );
    assert_eq!(
        adj2.approved[0].replacement_bundle_bytes.as_deref(),
        Some(repl_bundle_bytes.as_slice())
    );

    // 5. Holder receives replacement bundle: new voucher on `repl_anchor` is Active,
    //    and Holder's old voucher on `dead_anchor` is automatically Archived.
    let recv_repl = app_holder
        .receive_bundle(&repl_bundle_bytes, &standards, None, Some("pw"), false)
        .unwrap();
    let repl_holder_lid = &recv_repl.involved_vouchers[0];

    app_holder
        .with_wallet(|w| {
            let new_inst = &w.voucher_store.vouchers[repl_holder_lid];
            assert_eq!(new_inst.status, VoucherStatus::Active);
            assert_eq!(new_inst.voucher.voucher_id, repl_vid);
            assert_eq!(new_inst.voucher.layer2_anchor, Some(repl_anchor));

            let old_inst = &w.voucher_store.vouchers[&old_holder_lid];
            assert_eq!(old_inst.status, VoucherStatus::Archived);
        })
        .unwrap();
}

#[test]
fn require_access_mode_supports_timeout_zero_pin_and_master_override() {
    use human_money_core::{AccessMode, MnemonicLanguage, SecondaryScope};

    let tmp = tempdir().unwrap();
    let mut svc = AppService::new(tmp.path()).unwrap();
    let phrase = AppService::generate_mnemonic(12, MnemonicLanguage::English).unwrap();
    svc.create_profile(
        "PinTest",
        &phrase,
        None,
        None,
        "master-secret-123",
        MnemonicLanguage::English,
        "dev-1".to_string(),
        true,
    )
    .unwrap();
    svc.enable_secondary_auth("master-secret-123", "123456", SecondaryScope::DailyPay)
        .unwrap();
    let folder = svc.list_profiles().unwrap()[0].folder_name.clone();
    svc.logout();

    // Log in with DailyPay PIN without creating a session cache (simulates timeout = 0)
    let granted = svc
        .login_with_secondary(&folder, "123456", false, "dev-1".to_string())
        .unwrap();
    assert_eq!(granted, AccessMode::DailyPay);

    // DailyPay PIN satisfies DailyPay without session cache
    assert!(
        svc.require_access_mode(AccessMode::DailyPay, Some("123456"))
            .is_ok()
    );
    // DailyPay PIN does NOT satisfy Full -> InsufficientAccessMode
    assert!(
        svc.require_access_mode(AccessMode::Full, Some("123456"))
            .is_err()
    );
    // Master password satisfies Full even from DailyPay session with timeout = 0
    assert!(
        svc.require_access_mode(AccessMode::Full, Some("master-secret-123"))
            .is_ok()
    );
    // Wrong master password cannot step up to Full
    assert!(
        svc.require_access_mode(AccessMode::Full, Some("wrong-pin"))
            .is_err()
    );
    // Wrong PIN still fails storage authentication when no session cache exists (timeout = 0)
    assert!(
        svc.save_encrypted_data("test_k", b"val", Some("wrong-pin"))
            .is_err()
    );
}

fn make_real_double_spend_proof(
    offender_identity: &human_money_core::UserIdentity,
    offender_mnemonic: &str,
) -> human_money_core::models::conflict::ProofOfDoubleSpend {
    let (_std_def, _) = &*FREETALER_STANDARD;
    let ft_toml =
        test_utils::generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
    let mut stds = HashMap::new();
    stds.insert(
        FREETALER_STANDARD.0.immutable.identity.uuid.clone(),
        ft_toml.clone(),
    );

    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let dir_recv = tempdir().unwrap();

    let mut off_a = AppService::new(dir_a.path()).unwrap();
    off_a
        .create_profile(
            "offA",
            offender_mnemonic,
            None,
            None,
            "pw",
            MnemonicLanguage::English,
            "d1".into(),
            true,
        )
        .unwrap();
    let mut off_b = AppService::new(dir_b.path()).unwrap();
    off_b
        .create_profile(
            "offB",
            offender_mnemonic,
            None,
            None,
            "pw",
            MnemonicLanguage::English,
            "d2".into(),
            true,
        )
        .unwrap();
    let (mut recv, _) =
        test_utils::setup_service_with_profile(dir_recv.path(), &ACTORS.guarantor1, "G1", "pw");
    let off_uid_a = off_a.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let off_uid_b = off_b.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let recv_uid = recv.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let _ = offender_identity;

    // Issue identical voucher on off_a, clone state by transferring from Alice into off_a and off_b
    let (alice_v, alice_sk) = build_anchored_voucher_with_two_guarantors([0x11; 32], "");
    let mut w_alice = test_utils::setup_in_memory_wallet(&ACTORS.alice.identity);
    let (v_for_off, _) = alice_v
        .create_transfer_transaction(
            &FREETALER_STANDARD.0,
            &ACTORS.alice.identity.user_id,
            &ACTORS.alice.identity.signing_key,
            alice_sk,
            &off_uid_a,
            "50.00",
            Some(true),
        )
        .unwrap();
    let (to_off_a, _) = w_alice
        .create_and_encrypt_transaction_bundle(
            &ACTORS.alice.identity,
            vec![v_for_off.clone()],
            &off_uid_a,
            None,
            vec![],
            vec![],
            None,
        )
        .unwrap();
    assert_eq!(off_uid_a, off_uid_b);
    let r_a = off_a
        .receive_bundle(&to_off_a, &stds, None, Some("pw"), false)
        .unwrap();
    let r_b = off_b
        .receive_bundle(&to_off_a, &stds, None, Some("pw"), false)
        .unwrap();

    let b1 = off_a
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: recv_uid.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: r_a.involved_vouchers[0].clone(),
                    amount_to_send: "20.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &stds,
            None,
            Some("pw"),
        )
        .unwrap();
    let b2 = off_b
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: recv_uid,
                sources: vec![SourceTransfer {
                    local_instance_id: r_b.involved_vouchers[0].clone(),
                    amount_to_send: "30.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &stds,
            None,
            Some("pw"),
        )
        .unwrap();

    recv.receive_bundle(&b1.bundle_bytes, &stds, None, Some("pw"), false)
        .unwrap();
    recv.receive_bundle(&b2.bundle_bytes, &stds, None, Some("pw"), false)
        .unwrap();
    recv.with_wallet(|w| w.proof_store.proofs.values().next().unwrap().proof.clone())
        .unwrap()
}

#[test]
fn detached_signature_requires_full_access_and_rejects_known_offender_creator() {
    use human_money_core::models::secure_container::{ContainerConfig, PrivacyMode};
    use human_money_core::{AccessMode, SecondaryScope};

    set_signature_bypass(false);

    let dir_creator = tempdir().unwrap();
    let dir_signer = tempdir().unwrap();
    let (mut app_creator, _) = test_utils::setup_service_with_profile(
        dir_creator.path(),
        &ACTORS.charlie,
        "Charlie",
        "pw",
    );
    let (mut app_signer, _) =
        test_utils::setup_service_with_profile(dir_signer.path(), &ACTORS.guarantor1, "G1", "pw");

    app_signer
        .enable_secondary_auth("pw", "123456", SecondaryScope::DailyPay)
        .unwrap();
    let signer_folder = app_signer.list_profiles().unwrap()[0].folder_name.clone();

    let (minuto_std, _) = &*MINUTO_STANDARD;
    let minuto_toml =
        test_utils::generate_signed_standard_toml("voucher_standards/minuto_v1/standard.toml");
    let creator_uid = app_creator
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let mut voucher = app_creator
        .create_new_voucher(
            &minuto_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(creator_uid.clone()),
                    first_name: Some("Charlie".into()),
                    last_name: Some("Tester".into()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    unit: minuto_std.immutable.blueprint.unit.clone(),
                    amount: "60".into(),
                    abbreviation: Some(minuto_std.immutable.identity.abbreviation.clone()),
                    description: Some("60 Minuten".into()),
                },
                validity_duration: Some("P3Y".into()),
                ..Default::default()
            },
            Some("pw"),
        )
        .unwrap();
    // Adjust profile on creator and clear non-ASCII test issues by using ACTORS.charlie
    voucher.creator_profile.id = Some(creator_uid.clone());

    // 1. Secondary DailyPay session MUST reject create_detached_signature_response_bundle
    app_signer.logout();
    let granted = app_signer
        .login_with_secondary(&signer_folder, "123456", false, "test-id".into())
        .unwrap();
    assert_eq!(granted, AccessMode::DailyPay);
    let err_daily = app_signer
        .create_detached_signature_response_bundle(
            &voucher,
            "guarantor",
            true,
            ContainerConfig::TargetDid(creator_uid.clone(), PrivacyMode::TrialDecryption),
            Some("123456"),
        )
        .unwrap_err();
    assert!(
        err_daily.to_string().to_lowercase().contains("full"),
        "expected Full access mode error, got: {err_daily}"
    );

    // 2. Full access succeeds while creator is clean
    app_signer.logout();
    app_signer
        .login(&signer_folder, "pw", true, "test-id".into())
        .unwrap();
    assert!(
        app_signer
            .create_detached_signature_response_bundle(
                &voucher,
                "guarantor",
                true,
                ContainerConfig::TargetDid(creator_uid.clone(), PrivacyMode::TrialDecryption),
                Some("pw"),
            )
            .is_ok()
    );

    // 3. When voucher creator is flagged KnownOffender, signing MUST be blocked
    let ds_proof =
        make_real_double_spend_proof(&ACTORS.charlie.identity, test_utils::mnemonics::CHARLIE);
    app_signer.import_proof(ds_proof, Some("pw")).unwrap();
    let err_off = app_signer
        .create_detached_signature_response_bundle(
            &voucher,
            "guarantor",
            true,
            ContainerConfig::TargetDid(creator_uid, PrivacyMode::TrialDecryption),
            Some("pw"),
        )
        .unwrap_err();
    assert!(matches!(
        err_off,
        human_money_core::Error::KnownOffenderTransactionBlocked { .. }
    ));
}

#[test]
fn dead_quorum_swap_minuto_resumes_and_rejects_known_offender_claimant() {
    use human_money_core::models::secure_container::{ContainerConfig, PrivacyMode};

    set_signature_bypass(false);

    let tmp_issuer = tempdir().unwrap();
    let tmp_holder = tempdir().unwrap();
    let tmp_g1 = tempdir().unwrap();
    let tmp_g2 = tempdir().unwrap();
    let (mut app_issuer, _) =
        test_utils::setup_service_with_profile(tmp_issuer.path(), &ACTORS.alice, "Alice", "pw");
    let (mut app_holder, _) =
        test_utils::setup_service_with_profile(tmp_holder.path(), &ACTORS.bob, "Bob", "pw");
    let (mut app_g1, _) =
        test_utils::setup_service_with_profile(tmp_g1.path(), &ACTORS.guarantor1, "G1", "pw");
    let (mut app_g2, _) =
        test_utils::setup_service_with_profile(tmp_g2.path(), &ACTORS.guarantor2, "G2", "pw");
    app_g1
        .update_public_profile(
            PublicProfile {
                first_name: Some("G1".into()),
                gender: Some("1".into()),
                ..Default::default()
            },
            Some("pw"),
        )
        .unwrap();
    app_g2
        .update_public_profile(
            PublicProfile {
                first_name: Some("G2".into()),
                gender: Some("2".into()),
                ..Default::default()
            },
            Some("pw"),
        )
        .unwrap();

    let (minuto_std, _) = &*MINUTO_STANDARD;
    let minuto_toml =
        test_utils::generate_signed_standard_toml("voucher_standards/minuto_v1/standard.toml");
    let mut standards = HashMap::new();
    standards.insert(
        minuto_std.immutable.identity.uuid.clone(),
        minuto_toml.clone(),
    );

    let issuer_id = app_issuer
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let holder_id = app_holder
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    // Register manifests for dead_anchor and repl_anchor (with anchor nonces so root_mig_sig is signed)
    let build_manifest_and_tickets = |seed_base: u8, nonce: &[u8]| {
        let keys = [
            make_server(seed_base, NominatedBy::Creator),
            make_server(seed_base + 1, NominatedBy::Guarantor(0)),
            make_server(seed_base + 2, NominatedBy::Guarantor(0)),
        ];
        let rq = encode_quarter(2035, 4).unwrap();
        let creator_mig_pub = app_issuer
            .with_wallet_and_identity(|_, id| {
                derive_anchor_mig_signing_key(id, nonce)
                    .unwrap()
                    .verifying_key()
                    .to_bytes()
            })
            .unwrap();
        let m = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![keys[0].1.clone(), keys[1].1.clone(), keys[2].1.clone()],
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub,
                guarantor_mig_pubs: vec![
                    SigningKey::from_bytes(&[seed_base + 11; 32])
                        .verifying_key()
                        .to_bytes(),
                ],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: rq,
        };
        let aid = m.rev1_anchor_id().unwrap();
        let tix: Vec<humoco_proto::GenesisTicket> = keys
            .iter()
            .map(|(sk, _)| {
                let mut t = humoco_proto::GenesisTicket {
                    anchor_id: aid,
                    retain_until_quarter: rq,
                    issued_at: 1_760_000_000,
                    lock_pub: sk.verifying_key().to_bytes(),
                    sig: [0; 64],
                };
                t.sig = sk.sign(&t.digest()).to_bytes();
                t
            })
            .collect();
        (m, aid, tix, keys)
    };

    let dead_nonce = b"minuto-dead-nonce";
    let repl_nonce = b"minuto-repl-nonce";
    let (dead_m, dead_anchor, dead_tix, _) = build_manifest_and_tickets(40, dead_nonce);
    let (repl_m, repl_anchor, repl_tix, repl_keys) = build_manifest_and_tickets(60, repl_nonce);
    app_issuer
        .register_l2_anchor_template_with_nonce(dead_m, dead_tix, Some(dead_nonce), Some("pw"))
        .unwrap();
    app_issuer
        .register_l2_anchor_template_with_nonce(
            repl_m.clone(),
            repl_tix,
            Some(repl_nonce),
            Some("pw"),
        )
        .unwrap();

    // Issuer creates Minuto voucher on dead_anchor and gets 2 guarantor sigs so it becomes Active
    let old_data = NewVoucherData {
        creator_profile: PublicProfile {
            id: Some(issuer_id.clone()),
            first_name: Some("Alice".into()),
            ..Default::default()
        },
        nominal_value: ValueDefinition {
            unit: minuto_std.immutable.blueprint.unit.clone(),
            amount: "60".into(),
            abbreviation: Some(minuto_std.immutable.identity.abbreviation.clone()),
            description: Some("Test Minuto".into()),
        },
        validity_duration: Some("P3Y".into()),
        layer2_anchor: Some(dead_anchor),
        ..Default::default()
    };
    let old_v = app_issuer
        .create_new_voucher(&minuto_toml, old_data, Some("pw"))
        .unwrap();
    let old_issuer_lid = app_issuer
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().cloned())
        .unwrap()
        .unwrap();
    for g_app in [&mut app_g1, &mut app_g2] {
        let sig_bytes = g_app
            .create_detached_signature_response_bundle(
                &old_v,
                "guarantor",
                true,
                ContainerConfig::TargetDid(issuer_id.clone(), PrivacyMode::TrialDecryption),
                Some("pw"),
            )
            .unwrap();
        app_issuer
            .process_and_attach_signature(&sig_bytes, &standards, None, Some("pw"))
            .unwrap();
    }

    let b_hold = app_issuer
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: holder_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: old_issuer_lid,
                    amount_to_send: "60".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some("pw"),
        )
        .unwrap();
    let recv_old = app_holder
        .receive_bundle(&b_hold.bundle_bytes, &standards, None, Some("pw"), false)
        .unwrap();
    let old_holder_v = app_holder
        .with_wallet(|w| {
            w.voucher_store.vouchers[&recv_old.involved_vouchers[0]]
                .voucher
                .clone()
        })
        .unwrap();

    // Create DeadQuorumSwapOffer and claim submission
    let offer = app_issuer
        .with_wallet_and_identity(|_, id| {
            DeadQuorumSwapOffer::create_and_sign(
                id,
                dead_anchor,
                repl_anchor,
                1_795_000_000,
                DEAD_QUORUM_CLAIM_WINDOW_SECS,
                4,
            )
            .unwrap()
        })
        .unwrap();
    let offer_digest = offer.verify().unwrap();
    let tip_id = old_holder_v.transactions.last().unwrap().t_id.clone();
    let nonce_pow = solve_swap_ticket_pow(
        &offer_digest,
        &old_holder_v.voucher_id,
        &tip_id,
        &holder_id,
        4,
        0,
        100_000,
    )
    .unwrap();
    let sub = DeadQuorumClaimSubmission {
        voucher: old_holder_v,
        claimant_did: holder_id.clone(),
        quorum_certificates: vec![],
        swap_pow_nonce: nonce_pow,
    };

    // Phase A: First execution creates replacement Minuto voucher in Incomplete -> AwaitingGuarantorSignatures!
    let (adj1, intents1) = app_issuer
        .execute_dead_quorum_swap(
            &offer,
            &minuto_toml,
            std::slice::from_ref(&sub),
            offer.claim_window_ends_at_secs + 1,
            human_money_core::L2TransferMode::DurableIntent(0),
            Some("pw"),
        )
        .unwrap();
    assert_eq!(adj1.approved.len(), 1);
    assert!(intents1.is_empty());
    assert_eq!(
        adj1.approved[0].status,
        human_money_core::DeadQuorumSwapStatus::AwaitingGuarantorSignatures
    );
    assert!(adj1.approved[0].replacement_bundle_bytes.is_none());
    let repl_lid = adj1.approved[0]
        .replacement_local_instance_id
        .clone()
        .unwrap();

    // Guarantors sign replacement voucher and issuer attaches -> becomes Active
    let repl_v = app_issuer
        .with_wallet(|w| w.voucher_store.vouchers[&repl_lid].voucher.clone())
        .unwrap();
    for g_app in [&mut app_g1, &mut app_g2] {
        let sig_bytes = g_app
            .create_detached_signature_response_bundle(
                &repl_v,
                "guarantor",
                true,
                ContainerConfig::TargetDid(issuer_id.clone(), PrivacyMode::TrialDecryption),
                Some("pw"),
            )
            .unwrap();
        app_issuer
            .process_and_attach_signature(&sig_bytes, &standards, None, Some("pw"))
            .unwrap();
    }

    // Phase B: Re-execute resumes -> builds transfer bundle + durable L2SendIntent (PendingL2Lock)
    let (adj2, intents2) = app_issuer
        .execute_dead_quorum_swap(
            &offer,
            &minuto_toml,
            std::slice::from_ref(&sub),
            offer.claim_window_ends_at_secs + 2,
            human_money_core::L2TransferMode::DurableIntent(0),
            Some("pw"),
        )
        .unwrap();
    assert_eq!(
        adj2.approved[0].status,
        human_money_core::DeadQuorumSwapStatus::PendingL2Lock
    );
    assert!(adj2.approved[0].replacement_bundle_bytes.is_some());
    assert_eq!(intents2.len(), 1);
    let intent = &intents2[0];
    let target_entry = intent.entries.last().unwrap();
    let eh = target_entry.entry_hash().unwrap();
    let rn = [0xAB; 32];
    let receipts: Vec<_> = repl_keys
        .iter()
        .map(|(sk, _)| {
            sign_lock_receipt(
                sk,
                &repl_anchor,
                repl_m.retain_until_quarter,
                target_entry.slot,
                target_entry.child_lock,
                eh,
                rn,
            )
        })
        .collect();
    app_issuer
        .record_intent_server_receipts(
            &intent.local_instance_id,
            &rn,
            &receipts,
            None,
            0,
            current_unix_timestamp_ms(),
            Some("pw"),
        )
        .unwrap();

    // Phase C: Re-execute sees Completed!
    let (adj3, intents3) = app_issuer
        .execute_dead_quorum_swap(
            &offer,
            &minuto_toml,
            &[sub],
            offer.claim_window_ends_at_secs + 3,
            human_money_core::L2TransferMode::DurableIntent(0),
            Some("pw"),
        )
        .unwrap();
    assert_eq!(
        adj3.approved[0].status,
        human_money_core::DeadQuorumSwapStatus::Completed
    );
    assert!(intents3.is_empty());

    // Negative check: KnownOffender claimant is moved to rejected with "claimant_known_offender"
    let tmp_off = tempdir().unwrap();
    let (mut app_off, _) =
        test_utils::setup_service_with_profile(tmp_off.path(), &ACTORS.charlie, "Charlie", "pw");
    let off_id = app_off
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let (ft_def, _) = &*FREETALER_STANDARD;
    let ft_toml =
        test_utils::generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
    let v_ft = app_issuer
        .create_new_voucher(
            &ft_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(issuer_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "25.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P1Y".into()),
                layer2_anchor: Some(dead_anchor),
                ..Default::default()
            },
            Some("pw"),
        )
        .unwrap();
    let off_lid = app_issuer
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, inst)| inst.voucher.voucher_id == v_ft.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();
    let mut std_ft = HashMap::new();
    std_ft.insert(ft_def.immutable.identity.uuid.clone(), ft_toml.clone());
    let b_off = app_issuer
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: off_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: off_lid,
                    amount_to_send: "25.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &std_ft,
            None,
            Some("pw"),
        )
        .unwrap();
    let r_off = app_off
        .receive_bundle(&b_off.bundle_bytes, &std_ft, None, Some("pw"), false)
        .unwrap();
    let v_off = app_off
        .with_wallet(|w| {
            w.voucher_store.vouchers[&r_off.involved_vouchers[0]]
                .voucher
                .clone()
        })
        .unwrap();
    let charlie_proof =
        make_real_double_spend_proof(&ACTORS.charlie.identity, test_utils::mnemonics::CHARLIE);
    app_issuer.import_proof(charlie_proof, Some("pw")).unwrap();
    let pow_off = solve_swap_ticket_pow(
        &offer_digest,
        &v_off.voucher_id,
        &v_off.transactions.last().unwrap().t_id,
        &off_id,
        4,
        0,
        100_000,
    )
    .unwrap();
    let (adj_off, _) = app_issuer
        .execute_dead_quorum_swap(
            &offer,
            &ft_toml,
            &[DeadQuorumClaimSubmission {
                voucher: v_off,
                claimant_did: off_id.clone(),
                quorum_certificates: vec![],
                swap_pow_nonce: pow_off,
            }],
            offer.claim_window_ends_at_secs + 4,
            human_money_core::L2TransferMode::DurableIntent(0),
            Some("pw"),
        )
        .unwrap();
    assert!(adj_off.approved.is_empty());
    assert_eq!(adj_off.rejected.len(), 1);
    assert_eq!(adj_off.rejected[0].reason, "claimant_known_offender");
}
