use std::collections::HashMap;

use ed25519_dalek::{Signer, SigningKey};
use human_money_core::MnemonicLanguage;
use human_money_core::app_service::AppService;
use human_money_core::error::{AppError, ValidationError, VoucherCoreError};
use human_money_core::models::layer2_api::{
    AnchorManifest, L2ProcessingOutcome, LockPubKey, LockReceipt, LockReceiptKind,
    QuorumCertificate,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition, Voucher};
use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;
use human_money_core::services::crypto::{
    self, decode_bs58_fixed, derive_stealth_secret_and_commitment,
};
use human_money_core::services::l2_gateway::{
    build_voucher_lock_batch, derive_anchor_mig_signing_key, derive_challenge_tag_bytes,
    evaluate_bundle_checkout, first_unconfirmed_hop_index, sign_root_mig_auth,
};
use human_money_core::services::l2_rotation::{
    assemble_migrated_manifest, build_cosigner_takeover_proposal, build_creator_heartbeat,
    build_creator_rotation_proposal, build_holder_standby_proposal, cosign_proposal_as_cosigner,
    derive_cosigner_mig_signing_key, evaluate_cosigner_veto_reason, sign_migration_veto,
};
use human_money_core::services::voucher_validation::StandardRegistry;
use human_money_core::storage::StorageError;
use human_money_core::test_utils::{
    self, ACTORS, MINUTO_STANDARD, REGULAR_TEST_STANDARD, create_guarantor_signature_data,
};
use human_money_core::utils::current_unix_timestamp_ms;
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::{MultiTransferRequest, SourceTransfer};
use human_money_core::{UserIdentity, set_signature_bypass};
use humoco_proto::{
    AnchorAuthority, CREATOR_INACTIVITY_TAKEOVER_SECS, CommitteeSignature,
    DEFAULT_LOCK_POW_BASE_BITS, GenesisTicket, ImportAck, MigrationCert, MigrationProposal,
    NominatedBy, ProposalInitiator, ServerEntry, compute_bucket_init_head,
    compute_import_union_state_hash, derive_bucket, derive_slot, encode_quarter,
};
use rust_decimal::Decimal;
use tempfile::{TempDir, tempdir};

fn make_server(idx: u8, nominated_by: NominatedBy) -> (SigningKey, ServerEntry) {
    let sk = SigningKey::from_bytes(&[idx; 32]);
    let pk = sk.verifying_key().to_bytes();
    let entry = human_money_core::test_utils::signed_server_entry(
        format!("https://sync{idx}.example/sync.php"),
        format!("https://sync{idx}.example/humoco_sync_data"),
        &sk,
        pk,
        nominated_by,
    );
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
        compute_import_union_state_hash(anchor_id, proposal.to_rev, None, &Default::default())
            .unwrap();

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

#[allow(clippy::too_many_arguments)]
fn sign_lock_receipt(
    server_sk: &SigningKey,
    anchor_id: &[u8; 32],
    retain_quarter: u16,
    manifest_revision: u64,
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
        manifest_revision,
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
) -> (Voucher, crypto::EphemeralKey) {
    let (std_def, std_hash) = &*REGULAR_TEST_STANDARD;
    let creator = &ACTORS.alice.identity;
    let data2 = NewVoucherData {
        creator_profile: PublicProfile {
            id: Some(creator.user_id.clone()),
            first_name: Some("Alice".into()),
            ..Default::default()
        },
        nominal_value: ValueDefinition {
            unit: std_def.immutable.blueprint.unit.clone(),
            amount: "100.00".to_string(),
            abbreviation: Some(std_def.display_abbreviation().to_string()),
            description: None,
        },
        validity_duration: Some("P2Y".to_string()),
        non_redeemable_test_voucher: false,
        collateral: None,
        layer2_anchor: Some(layer2_anchor),
        required_signatures: std::collections::BTreeMap::new(),
    };
    let mut voucher = Voucher::create_with_key(data2, std_def, std_hash, &creator.signing_key)
        .expect("create anchored FreeTaler voucher");

    let init_t_id = voucher.transactions[0].t_id.clone();
    for (g_user, gender) in [
        (&ACTORS.guarantor1.identity, "1"),
        (&ACTORS.guarantor2.identity, "2"),
    ] {
        let sig_data = create_guarantor_signature_data(g_user, gender, &voucher.voucher_id);
        let details = sig_data.signature.details.clone();
        let signed_g = sig_data
            .complete_and_sign(g_user, details, &voucher.voucher_id, &init_t_id)
            .unwrap();
        voucher.signatures.push(signed_g.into_inner());
    }

    let nonce_bytes = decode_bs58_fixed::<16>(&voucher.voucher_nonce, "voucher_nonce").unwrap();
    let id_prefix =
        crypto::get_prefix_from_user_id(voucher.transactions[0].sender_id.as_deref().unwrap());
    let init_sender_ephem =
        crypto::derive_holder_ephemeral_key(&creator.signing_key, &nonce_bytes, id_prefix).unwrap();
    (voucher, init_sender_ephem)
}

struct RotationFixture {
    c_mig_sk: SigningKey,
    g_mig_sk: SigningKey,
    sk1: SigningKey,
    s1: ServerEntry,
    sk2: SigningKey,
    s2: ServerEntry,
    sk3: SigningKey,
    s3: ServerEntry,
    sk4: SigningKey,
    s4_g_succ: ServerEntry,
    sk5: SigningKey,
    s5_c: ServerEntry,
    sk6: SigningKey,
    s6_c: ServerEntry,
    retain_q: u16,
    t0: u64,
    rev1: AnchorManifest,
    anchor_id: [u8; 32],
}

fn build_rotation_fixture() -> RotationFixture {
    let c_mig_sk =
        derive_anchor_mig_signing_key(&ACTORS.alice.identity, b"core021-anchor").unwrap();
    let g_mig_sk =
        derive_cosigner_mig_signing_key(&ACTORS.guarantor1.identity, b"core021-anchor").unwrap();
    assert_ne!(c_mig_sk.to_bytes(), g_mig_sk.to_bytes());

    let (sk1, s1) = make_server(11, NominatedBy::Creator);
    let (sk2, s2) = make_server(12, NominatedBy::Creator);
    let (sk3, s3) = make_server(13, NominatedBy::Cosigner(0));
    let (sk4, s4_g_succ) = make_server(14, NominatedBy::Cosigner(0));
    let (sk5, s5_c) = make_server(15, NominatedBy::Creator);
    let (sk6, s6_c) = make_server(16, NominatedBy::Creator);

    let retain_q = encode_quarter(2034, 4).unwrap();
    let t0 = 1_760_000_000u64;
    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![s1.clone(), s2.clone(), s3.clone()],
        successors: vec![s4_g_succ.clone()],
        authority: AnchorAuthority {
            creator_mig_pub: c_mig_sk.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![g_mig_sk.verifying_key().to_bytes()],
        },
        migration_chain: Vec::new(),
        issued_at_ms: t0 * 1_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();
    RotationFixture {
        c_mig_sk,
        g_mig_sk,
        sk1,
        s1,
        sk2,
        s2,
        sk3,
        s3,
        sk4,
        s4_g_succ,
        sk5,
        s5_c,
        sk6,
        s6_c,
        retain_q,
        t0,
        rev1,
        anchor_id,
    }
}

fn build_3rev_chain(f: &RotationFixture) -> (AnchorManifest, AnchorManifest, AnchorManifest) {
    let prop_1_2 =
        build_holder_standby_proposal(f.anchor_id, &f.rev1, &[f.s3.lock_pub], f.t0 + 1_000)
            .unwrap();
    assert!(evaluate_cosigner_veto_reason(&f.rev1, &prop_1_2, 0).is_none());
    let rev2 = simulate_phase2_and_3(
        &f.anchor_id,
        &f.rev1,
        &[&f.sk1, &f.sk2],
        &[&f.sk1, &f.sk2, &f.sk4],
        prop_1_2,
        f.t0 + 260_000,
    );

    let prop_2_3 = build_creator_rotation_proposal(
        f.anchor_id,
        &rev2,
        2,
        vec![f.s1.clone(), f.s5_c.clone(), f.s4_g_succ.clone()],
        Vec::new(),
        f.t0 + 300_000,
        &f.c_mig_sk,
    )
    .unwrap();
    let rev3 = simulate_phase2_and_3(
        &f.anchor_id,
        &rev2,
        &[&f.sk1, &f.sk2],
        &[&f.sk1, &f.sk5, &f.sk4],
        prop_2_3,
        f.t0 + 560_000,
    );

    let prop_3_4 = build_creator_rotation_proposal(
        f.anchor_id,
        &rev3,
        2,
        vec![f.s1.clone(), f.s6_c.clone(), f.s4_g_succ.clone()],
        Vec::new(),
        f.t0 + 600_000,
        &f.c_mig_sk,
    )
    .unwrap();
    let rev4 = simulate_phase2_and_3(
        &f.anchor_id,
        &rev3,
        &[&f.sk1, &f.sk5],
        &[&f.sk1, &f.sk6, &f.sk4],
        prop_3_4,
        f.t0 + 860_000,
    );
    (rev2, rev3, rev4)
}

#[test]
fn test_core021_rotation_authority_veto_and_30d_takeover() {
    set_signature_bypass(false);
    let f = build_rotation_fixture();

    // 1. Negative: malicious Creator replaces Guarantor(0) slot S3 with Creator server S6 without cosig.
    let mut bad_prop = MigrationProposal {
        anchor_id: f.anchor_id,
        from_rev: 1,
        to_rev: 2,
        new_threshold: 2,
        new_servers: vec![f.s1.clone(), f.s2.clone(), f.s6_c.clone()],
        new_successors: vec![f.s4_g_succ.clone()],
        retain_until_quarter: f.retain_q,
        proposed_at: f.t0 + 100,
        initiator: ProposalInitiator::Creator,
        proposer_sig: None,
        cosigner_cosigs: Vec::new(),
    };
    bad_prop.proposer_sig = Some(f.c_mig_sk.sign(&bad_prop.core_digest().unwrap()).to_bytes());
    assert_eq!(
        bad_prop.verify_against_manifest(&f.anchor_id, &f.rev1),
        Err("cannot shrink nominator seat while unused standby successors remain")
    );
    assert!(evaluate_cosigner_veto_reason(&f.rev1, &bad_prop, 0).is_some());

    let veto = sign_migration_veto(
        &f.g_mig_sk,
        f.anchor_id,
        1,
        bad_prop.core_digest().unwrap(),
        f.t0 + 200,
    )
    .unwrap();
    veto.verify(&f.rev1.authority, &ProposalInitiator::Creator)
        .unwrap();

    // Co-signed Creator rotation keeping Guarantor(0) seats passes veto check.
    let mut cosigned_prop = build_creator_rotation_proposal(
        f.anchor_id,
        &f.rev1,
        2,
        vec![f.s1.clone(), f.s2.clone(), f.s3.clone()],
        vec![f.s4_g_succ.clone()],
        f.t0 + 250,
        &f.c_mig_sk,
    )
    .unwrap();
    cosign_proposal_as_cosigner(&mut cosigned_prop, &f.rev1, 0, &f.g_mig_sk).unwrap();
    assert!(evaluate_cosigner_veto_reason(&f.rev1, &cosigned_prop, 0).is_none());

    // 2. Heartbeat & 30-day inactivity takeover enforcement
    let hb = build_creator_heartbeat(f.anchor_id, f.t0 + 500, &f.c_mig_sk).unwrap();
    assert!(hb.verify(&f.rev1.authority.creator_mig_pub));

    let early_takeover = build_cosigner_takeover_proposal(
        f.anchor_id,
        &f.rev1,
        2,
        vec![f.s1.clone(), f.s2.clone(), f.s4_g_succ.clone()],
        Vec::new(),
        f.t0 + 500 + CREATOR_INACTIVITY_TAKEOVER_SECS - 1,
        0,
        &f.g_mig_sk,
        f.t0 + 500,
        f.t0 + 500 + CREATOR_INACTIVITY_TAKEOVER_SECS - 1,
    );
    assert!(
        matches!(
            early_takeover,
            Err(VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg)))
                if msg.contains("30-day inactivity period has not elapsed")
        ),
        "Expected 30-day inactivity rejection, got: {:?}",
        early_takeover
    );
    let g_takeover = build_cosigner_takeover_proposal(
        f.anchor_id,
        &f.rev1,
        2,
        vec![f.s1.clone(), f.s2.clone(), f.s4_g_succ.clone()],
        Vec::new(),
        f.t0 + 500 + CREATOR_INACTIVITY_TAKEOVER_SECS,
        0,
        &f.g_mig_sk,
        f.t0 + 500,
        f.t0 + 500 + CREATOR_INACTIVITY_TAKEOVER_SECS,
    )
    .unwrap();
    g_takeover
        .verify_against_manifest(&f.anchor_id, &f.rev1)
        .expect("valid 30-day takeover proposal must verify against rev1");
    assert_eq!(
        g_takeover.initiator,
        ProposalInitiator::Cosigner { cosigner_index: 0 }
    );
}

#[test]
fn test_core021_3rev_chain_drawer_voucher_and_monotonic_manifest() {
    set_signature_bypass(false);
    let f = build_rotation_fixture();
    let (rev2, _rev3, rev4) = build_3rev_chain(&f);

    assert_eq!(rev4.revision, 4);
    assert_eq!(rev4.effective_anchor_id().unwrap(), f.anchor_id);
    assert_eq!(
        rev4.verify_anchor_id(&f.anchor_id)
            .unwrap()
            .historical_committees
            .len(),
        4
    );

    // Drawer ("Schubladen-Fund") voucher anchored on f.anchor_id with a Rev-1 QC on init.
    let (std_def, std_hash) = &*REGULAR_TEST_STANDARD;
    let creator_id = &ACTORS.alice.identity;
    let data = NewVoucherData {
        creator_profile: PublicProfile {
            id: Some(creator_id.user_id.clone()),
            ..Default::default()
        },
        nominal_value: ValueDefinition {
            unit: std_def.immutable.blueprint.unit.clone(),
            amount: "50.00".into(),
            abbreviation: Some(std_def.display_abbreviation().to_string()),
            description: None,
        },
        validity_duration: Some("P1Y".into()),
        non_redeemable_test_voucher: false,
        collateral: None,
        layer2_anchor: Some(f.anchor_id),
        required_signatures: std::collections::BTreeMap::new(),
    };
    let voucher =
        Voucher::create_with_key(data, std_def, std_hash, &creator_id.signing_key).unwrap();
    let init_tx = &voucher.transactions[0];
    let slot0 = derive_slot(&f.anchor_id, &derive_challenge_tag_bytes(init_tx).unwrap());
    let child0 = decode_bs58_fixed::<32>(&init_tx.t_id, "init.t_id").unwrap();
    let gen_pub =
        decode_bs58_fixed::<32>(init_tx.sender_ephemeral_pub.as_deref().unwrap(), "pub").unwrap();
    let root_mig_sig = sign_root_mig_auth(&f.c_mig_sk, &f.anchor_id, &slot0, &gen_pub);
    let (genesis_sk, _) = crypto::derive_ephemeral_key_pair(
        &creator_id.signing_key,
        &decode_bs58_fixed::<16>(&voucher.voucher_nonce, "voucher_nonce").unwrap(),
        "genesis",
        crypto::get_prefix_from_user_id(&creator_id.user_id),
    )
    .unwrap();
    let init_proof = human_money_core::services::l2_causality::create_output_proof(
        &voucher,
        crypto::EphemeralKey::from_signing_key(genesis_sk),
    )
    .unwrap();
    let outputs = [(init_tx.t_id.clone(), init_proof)].into_iter().collect();
    let eh0 = build_voucher_lock_batch(
        &voucher,
        0,
        &outputs,
        Some(root_mig_sig),
        DEFAULT_LOCK_POW_BASE_BITS,
    )
    .unwrap()[0]
        .entry_hash()
        .unwrap();

    // Historical Rev-1 QC ([sk2, sk3]) remains verifiable under Rev-4 manifest.
    let qc_rev1 = QuorumCertificate {
        slot: slot0,
        child_lock: child0,
        receipts: vec![
            sign_lock_receipt(
                &f.sk2,
                &f.anchor_id,
                f.retain_q,
                1,
                slot0,
                child0,
                eh0,
                [0xA1; 32],
            ),
            sign_lock_receipt(
                &f.sk3,
                &f.anchor_id,
                f.retain_q,
                1,
                slot0,
                child0,
                eh0,
                [0xA1; 32],
            ),
        ],
    };
    assert_eq!(
        first_unconfirmed_hop_index(&voucher, &rev4, &[qc_rev1]).unwrap(),
        1
    );

    // Current checkout on Rev-4 committee [sk1, sk4, sk6]
    let nonce_now = [0xBB; 32];
    let rcpts_rev4 = vec![
        sign_lock_receipt(
            &f.sk1,
            &f.anchor_id,
            f.retain_q,
            4,
            slot0,
            child0,
            eh0,
            nonce_now,
        ),
        sign_lock_receipt(
            &f.sk4,
            &f.anchor_id,
            f.retain_q,
            4,
            slot0,
            child0,
            eh0,
            nonce_now,
        ),
        sign_lock_receipt(
            &f.sk6,
            &f.anchor_id,
            f.retain_q,
            4,
            slot0,
            child0,
            eh0,
            nonce_now,
        ),
    ];
    let trusted = vec![
        f.sk4.verifying_key().to_bytes(),
        f.sk6.verifying_key().to_bytes(),
    ];
    let outcome = evaluate_bundle_checkout(
        &voucher,
        &rev4,
        &slot0,
        &child0,
        &nonce_now,
        &rcpts_rev4,
        creator_id.user_id.as_str(),
        &trusted,
        &[],
    );
    assert!(matches!(outcome, L2ProcessingOutcome::Confirmed { .. }));

    // Monotonic update in AppService: Rev 1 -> Rev 4 succeeds; downgrade Rev 4 -> Rev 2 fails.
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
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .unwrap();
    app.update_l2_anchor_manifest(f.rev1, Some("pw")).unwrap();
    app.update_l2_anchor_manifest(rev4, Some("pw")).unwrap();
    let downgrade_res = app.update_l2_anchor_manifest(rev2, Some("pw"));
    assert!(
        matches!(
            downgrade_res,
            Err(VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg)))
                if msg.contains("Cannot downgrade AnchorManifest")
        ),
        "Expected AnchorManifest downgrade rejection, got: {:?}",
        downgrade_res
    );
}

fn setup_bob_app_with_anchored_voucher(
    anchor_id: [u8; 32],
    std_map: &HashMap<String, String>,
) -> (TempDir, AppService, String) {
    let (std_def, _) = &*REGULAR_TEST_STANDARD;
    let creator = &ACTORS.alice.identity;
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
            human_money_core::ProfileCreationOrigin::Fresh,
        )
        .unwrap();
    let app_bob_uid = app_bob
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let (v_init_app, init_app_sk) = build_anchored_voucher_with_two_guarantors(anchor_id);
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
        .receive_bundle(&bundle_to_bob, std_map, None, Some("pw"), false)
        .unwrap();
    (tmp_bob, app_bob, bob_recv.involved_vouchers[0].clone())
}

fn assert_guarantor_claim_received(
    guarantor: &UserIdentity,
    bundle_bytes: &[u8],
    std_defs: &HashMap<String, VoucherStandardDefinition>,
    expected_amount: &str,
) {
    let mut wallet_g = test_utils::setup_in_memory_wallet(guarantor);
    let res = wallet_g
        .process_encrypted_transaction_bundle(guarantor, bundle_bytes, None, std_defs)
        .expect("guarantor receives claim bundle");
    let inst = &wallet_g.voucher_store.vouchers[&res.involved_vouchers[0]].voucher;
    assert_eq!(inst.transactions.last().unwrap().t_type, "claim");
    assert_eq!(inst.transactions.last().unwrap().amount, expected_amount);
    assert_eq!(
        inst.spendable_balance(Some(&guarantor.user_id), None),
        Decimal::ZERO
    );
}

#[test]
fn test_core021_tx_claim_partial_split_and_validator_guards() {
    set_signature_bypass(false);

    let (std_def, _) = &*REGULAR_TEST_STANDARD;
    let ft_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let std_map: HashMap<String, String> =
        [(std_def.immutable.identity.uuid.clone(), ft_toml.clone())]
            .into_iter()
            .collect();

    let (creator, g1, g2, bob, charlie) = (
        &ACTORS.alice.identity,
        &ACTORS.guarantor1.identity,
        &ACTORS.guarantor2.identity,
        &ACTORS.bob.identity,
        &ACTORS.charlie.identity,
    );
    let anchor_id = [0x55; 32];
    let (v_init, init_ephem_sk) = build_anchored_voucher_with_two_guarantors(anchor_id);
    assert!(v_init.is_guarantor_user_id(&g1.user_id));
    assert!(v_init.is_guarantor_user_id(&g2.user_id));
    assert!(!v_init.is_guarantor_user_id(&charlie.user_id));
    assert!(!v_init.is_guarantor_user_id(&creator.user_id));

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
    let (_tmp_bob, mut app_bob, bob_local_id) =
        setup_bob_app_with_anchored_voucher(anchor_id, &std_map);

    // 1. Negative: direct create_claim_transaction / AppService claim to non-guarantor Charlie MUST fail.
    let bob_seed_arr = decode_bs58_fixed::<32>(&bob_secrets.recipient_seed, "seed").unwrap();
    let (bx, bh, bp, bc, _bvk) =
        derive_stealth_secret_and_commitment(&bob.signing_key, &bob_seed_arr).unwrap();
    let bob_ephem =
        crypto::EphemeralKey::from_stealth_components(*bx, *bh, bp, bc, bob_seed_arr).unwrap();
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
    let claim_non_guarantor = app_bob.create_guarantor_claim_bundle(
        &bob_local_id,
        &charlie.user_id,
        "100.00",
        &ft_toml,
        Some(true),
        None,
        human_money_core::L2TransferMode::Offline,
        Some("pw"),
    );
    assert!(
        matches!(
            claim_non_guarantor,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidClaimRecipient { .. }
            ))
        ),
        "Expected InvalidClaimRecipient from create_guarantor_claim_bundle, got: {:?}",
        claim_non_guarantor
    );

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

    // 2. Partial split claims across TWO guarantors (60.00 -> G1, remaining 40.00 -> G2).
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
    let bal1 = app_bob
        .with_wallet_and_identity(|w, id| w.get_total_balance_by_currency(Some(id)))
        .unwrap();
    assert_eq!(bal1.len(), 1);
    assert_eq!(bal1[0].total_amount, "40.00");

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
    assert!(
        app_bob
            .with_wallet_and_identity(|w, id| w.get_total_balance_by_currency(Some(id)))
            .unwrap()
            .is_empty()
    );

    let registry = StandardRegistry::from_toml_map(&std_map).unwrap();
    let std_defs: HashMap<String, VoucherStandardDefinition> = [(
        std_def.immutable.identity.uuid.clone(),
        registry
            .get(&std_def.immutable.identity.uuid)
            .unwrap()
            .clone(),
    )]
    .into_iter()
    .collect();
    assert_guarantor_claim_received(g1, &claim1.bundle_bytes, &std_defs, "60.00");
    assert_guarantor_claim_received(g2, &claim2.bundle_bytes, &std_defs, "40.00");
    assert!(
        MINUTO_STANDARD
            .0
            .immutable
            .features
            .allowed_t_types
            .contains(&"claim".to_string())
    );
}

fn make_genesis_ticket(
    sk: &SigningKey,
    anchor_id: [u8; 32],
    retain_until_quarter: u16,
    issued_at: u64,
) -> GenesisTicket {
    let mut t = GenesisTicket {
        anchor_id,
        retain_until_quarter,
        issued_at,
        lock_pub: sk.verifying_key().to_bytes(),
        bound_root_slot: None,
        sig: [0; 64],
    };
    t.sig = sk.sign(&t.digest()).to_bytes();
    t
}

fn extract_checkout_target_child_and_hash(
    app_merchant: &AppService,
    bundle_bytes: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let opened = app_merchant
        .with_wallet_and_identity(|_, id| {
            human_money_core::services::bundle_processor::open_and_verify_bundle(id, bundle_bytes)
        })
        .unwrap()
        .unwrap();
    let target_child = decode_bs58_fixed::<32>(
        &opened.vouchers[0].transactions.last().unwrap().t_id,
        "child",
    )
    .unwrap();
    let all_entries: std::collections::BTreeMap<_, _> = opened.vouchers[0]
        .transactions
        .iter()
        .map(|tx| (tx.t_id.clone(), opened.causal_outputs[&tx.t_id].clone()))
        .collect();
    let init_mig_sig = opened.vouchers[0]
        .transactions
        .first()
        .and_then(|i| opened.root_mig_sig_for(&i.t_id));
    let eh = build_voucher_lock_batch(&opened.vouchers[0], 0, &all_entries, init_mig_sig, 0)
        .unwrap()
        .last()
        .unwrap()
        .entry_hash()
        .unwrap();
    (target_child, eh)
}

#[test]
fn checkout_upgrades_incomplete_purchase_manifest_and_completes_on_rev2() {
    let (tmp_creator, tmp_merchant) = (tempdir().unwrap(), tempdir().unwrap());
    let (mut app_creator, _) =
        test_utils::setup_service_with_profile(tmp_creator.path(), &ACTORS.alice, "Creator", "pw");
    let (mut app_merchant, _) =
        test_utils::setup_service_with_profile(tmp_merchant.path(), &ACTORS.bob, "Merchant", "pw");

    let (standard, _) = (*REGULAR_TEST_STANDARD).clone();
    let toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let standards: HashMap<String, String> =
        [(standard.immutable.identity.uuid.clone(), toml.clone())]
            .into_iter()
            .collect();

    let (sk1, s1) = make_server(1, NominatedBy::Creator);
    let (sk2, s2) = make_server(2, NominatedBy::Cosigner(0));
    let (sk3, s3) = make_server(3, NominatedBy::Creator);
    let anchor_nonce = [41u8; 32];
    let c_mig_sk = app_creator
        .with_wallet_and_identity(|_, id| derive_anchor_mig_signing_key(id, &anchor_nonce))
        .unwrap()
        .unwrap();
    let retain_q = encode_quarter(2035, 4).unwrap();

    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![s1.clone(), s2.clone()],
        successors: vec![s3.clone()],
        authority: AnchorAuthority {
            creator_mig_pub: c_mig_sk.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![
                SigningKey::from_bytes(&[42u8; 32])
                    .verifying_key()
                    .to_bytes(),
            ],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();
    app_creator
        .register_l2_anchor_template_with_nonce(
            rev1.clone(),
            vec![
                make_genesis_ticket(&sk1, anchor_id, retain_q, 1_760_000_000),
                make_genesis_ticket(&sk2, anchor_id, retain_q, 1_760_000_000),
            ],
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
    app_creator
        .register_l2_root_mig_sig(
            &init.t_id,
            sign_root_mig_auth(&c_mig_sk, &anchor_id, &root_slot, &gen_pub),
            Some("pw"),
        )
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

    // Rotate committee Rev 1 -> Rev 2 = [S3(Creator), S2(Guarantor)].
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

    // Merchant starts checkout on Rev 1, upgrades manifest to Rev 2, and completes with [S3, S2] receipts.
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

    app_merchant
        .update_l2_anchor_manifest(rev2, Some("pw"))
        .unwrap();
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
    assert_eq!(
        (reqs2[0].0.lock_pub, reqs2[1].0.lock_pub),
        (s3.lock_pub, s2.lock_pub)
    );

    let (target_child, eh) =
        extract_checkout_target_child_and_hash(&app_merchant, &created.bundle_bytes);

    let receipts = vec![
        sign_lock_receipt(
            &sk3,
            &anchor_id,
            retain_q,
            2,
            ctx2.target_slot,
            target_child,
            eh,
            ctx2.recipient_nonce,
        ),
        sign_lock_receipt(
            &sk2,
            &anchor_id,
            retain_q,
            2,
            ctx2.target_slot,
            target_child,
            eh,
            ctx2.recipient_nonce,
        ),
    ];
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
fn require_access_mode_supports_timeout_zero_pin_and_master_override() {
    use human_money_core::{AccessMode, SecondaryScope};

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
        human_money_core::ProfileCreationOrigin::Fresh,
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
    let res_pin_full = svc.require_access_mode(AccessMode::Full, Some("123456"));
    assert!(
        matches!(
            res_pin_full,
            Err(VoucherCoreError::App(AppError::InsufficientAccessMode { ref required, ref current }))
                if required == "full" && current == "dailyPay"
        ),
        "Expected InsufficientAccessMode(full vs dailyPay), got: {:?}",
        res_pin_full
    );
    // Master password satisfies Full even from DailyPay session with timeout = 0
    assert!(
        svc.require_access_mode(AccessMode::Full, Some("master-secret-123"))
            .is_ok()
    );
    // Wrong master password cannot step up to Full
    let res_wrong_full = svc.require_access_mode(AccessMode::Full, Some("wrong-pin"));
    assert!(
        matches!(
            res_wrong_full,
            Err(VoucherCoreError::App(AppError::InsufficientAccessMode { ref required, ref current }))
                if required == "full" && current == "dailyPay"
        ),
        "Expected InsufficientAccessMode(full vs dailyPay) for wrong secret, got: {:?}",
        res_wrong_full
    );
    // Wrong PIN still fails storage authentication when no session cache exists (timeout = 0)
    let res_save_wrong = svc.save_blob(
        human_money_core::StorageTier::Sealed,
        "test_k",
        b"val",
        Some("wrong-pin"),
    );
    assert!(
        matches!(
            res_save_wrong,
            Err(VoucherCoreError::Storage(
                StorageError::AuthenticationFailed
            ))
        ),
        "Expected AuthenticationFailed, got: {:?}",
        res_save_wrong
    );
}

fn make_real_double_spend_proof(
    offender_identity: &human_money_core::UserIdentity,
    offender_mnemonic: &str,
) -> human_money_core::models::conflict::ProofOfDoubleSpend {
    let (_std_def, _) = &*REGULAR_TEST_STANDARD;
    let ft_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let mut stds = HashMap::new();
    stds.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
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
            human_money_core::ProfileCreationOrigin::Fresh,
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
            human_money_core::ProfileCreationOrigin::Fresh,
        )
        .unwrap();
    let (mut recv, _) =
        test_utils::setup_service_with_profile(dir_recv.path(), &ACTORS.guarantor1, "G1", "pw");
    let off_uid_a = off_a.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let off_uid_b = off_b.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let recv_uid = recv.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let _ = offender_identity;

    // Issue identical voucher on off_a, clone state by transferring from Alice into off_a and off_b
    let (alice_v, alice_sk) = build_anchored_voucher_with_two_guarantors([0x11; 32]);
    let mut w_alice = test_utils::setup_in_memory_wallet(&ACTORS.alice.identity);
    let (v_for_off, _) = alice_v
        .create_transfer_transaction(
            &REGULAR_TEST_STANDARD.0,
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
                    abbreviation: Some(minuto_std.display_abbreviation().to_string()),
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
    let signer_details = app_signer
        .with_wallet(|w| w.profile.to_public_profile_with_id(false))
        .unwrap();
    let err_daily = app_signer
        .create_detached_signature_response_bundle(
            &voucher,
            "guarantor",
            None,
            Some(signer_details.clone()),
            ContainerConfig::TargetDid(creator_uid.clone(), PrivacyMode::TrialDecryption),
            Some("123456"),
        )
        .unwrap_err();
    assert!(
        matches!(
            err_daily,
            VoucherCoreError::App(AppError::InsufficientAccessMode { ref required, ref current })
                if required == "full" && current == "dailyPay"
        ),
        "expected Full access mode error, got: {err_daily:?}"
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
                None,
                Some(signer_details.clone()),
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
            None,
            Some(signer_details),
            ContainerConfig::TargetDid(creator_uid, PrivacyMode::TrialDecryption),
            Some("pw"),
        )
        .unwrap_err();
    assert!(matches!(
        err_off,
        human_money_core::Error::KnownOffenderTransactionBlocked { .. }
    ));
}
