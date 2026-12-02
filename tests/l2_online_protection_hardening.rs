use std::collections::{BTreeMap, HashMap};

use ed25519_dalek::{Signer, SigningKey};
use human_money_core::MnemonicLanguage;
use human_money_core::UserIdentity;
use human_money_core::app_service::AppService;
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::layer2_api::{
    AnchorManifest, GenesisTicket, L2ProcessingOutcome, LockPubKey, LockReceipt, LockReceiptKind,
    QuorumCertificate, ServerEntry, SyncLockBatchRequest,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition};
use human_money_core::services::bundle_processor::{
    MAX_QUORUM_CERTIFICATES_PER_VOUCHER, create_and_encrypt_bundle_with_causal_outputs,
    open_and_verify_bundle,
};
use human_money_core::services::crypto::{
    create_user_id, decode_bs58_fixed, derive_ed25519_keypair,
};
use human_money_core::services::l2_causality;
use human_money_core::services::l2_gateway::{
    derive_challenge_tag_bytes, evaluate_bundle_checkout, first_unconfirmed_hop_index,
    is_creator_redeem_for_recipient, is_past_l2_retention_ms, l2_retention_deadline_ms,
    merge_quorum_certificates, sign_root_mig_auth,
};
use human_money_core::services::utils::{current_unix_timestamp_ms, parse_timestamp_ms};
use human_money_core::test_utils::{self, ACTORS, REGULAR_TEST_STANDARD};
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use humoco_proto::{
    AnchorAuthority, CommitteeSignature, ImportAck, MigrationCert, MigrationProposal, NominatedBy,
    ProposalInitiator, derive_anchor_mig_seed, derive_bucket, derive_slot, encode_quarter,
    rotation::compute_import_union_state_hash,
};
use tempfile::TempDir;

struct SigBypassGuard(bool);

impl SigBypassGuard {
    fn strict() -> Self {
        human_money_core::set_signature_bypass(false);
        Self(false)
    }
}

impl Drop for SigBypassGuard {
    fn drop(&mut self) {
        human_money_core::set_signature_bypass(self.0);
    }
}

fn freetaler_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    map.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone(),
    );
    map
}

fn real_identity(actor: &test_utils::TestUser) -> UserIdentity {
    let (public_key, signing_key) =
        derive_ed25519_keypair(&actor.mnemonic, actor.passphrase, MnemonicLanguage::English)
            .unwrap();
    let user_id = create_user_id(&public_key, actor.prefix).unwrap();
    UserIdentity {
        signing_key,
        public_key,
        user_id,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    }
}

fn alice_mig_signing_key(nonce: &[u8]) -> SigningKey {
    let id = real_identity(&ACTORS.alice);
    let seed = derive_anchor_mig_seed(&id.signing_key.to_bytes(), nonce).unwrap();
    SigningKey::from_bytes(&seed)
}

fn build_committee(
    creator_mig_pub: [u8; 32],
    cosigner_mig_pub: Option<[u8; 32]>,
    server_keys: &[SigningKey],
    threshold: u8,
    retain_until_quarter: u16,
) -> (AnchorManifest, Vec<GenesisTicket>, [u8; 32]) {
    let nominated_by = if cosigner_mig_pub.is_some() {
        NominatedBy::Cosigner(0)
    } else {
        NominatedBy::Creator
    };
    let manifest = AnchorManifest {
        revision: 1,
        threshold,
        servers: server_keys
            .iter()
            .enumerate()
            .map(|(i, sk)| {
                test_utils::signed_server_entry(
                    format!("https://s{i}.example/sync.php"),
                    format!("https://s{i}.example/locks"),
                    sk,
                    sk.verifying_key().to_bytes(),
                    nominated_by,
                )
            })
            .collect(),
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub,
            cosigner_mig_pubs: cosigner_mig_pub.into_iter().collect(),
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
                bound_root_slot: None,
                sig: [0; 64],
            };
            ticket.sig = sk.sign(&ticket.digest()).to_bytes();
            ticket
        })
        .collect();
    (manifest, tickets, anchor_id)
}

#[allow(clippy::too_many_arguments)]
fn sign_receipt(
    sk: &SigningKey,
    anchor_id: &[u8; 32],
    slot: [u8; 32],
    child_lock: [u8; 32],
    entry_hash: [u8; 32],
    retain_until_quarter: u16,
    manifest_revision: u64,
    recipient_nonce: [u8; 32],
) -> LockReceipt {
    let lock_pub = sk.verifying_key().to_bytes();
    let mut r = LockReceipt {
        kind: LockReceiptKind::FirstWrite,
        lock_pub,
        bucket: derive_bucket(anchor_id, &lock_pub),
        slot,
        child_lock,
        entry_hash,
        retain_until_quarter,
        manifest_revision,
        write_seq: 1,
        bucket_head: [0x22; 32],
        recipient_nonce,
        sig: [0; 64],
    };
    r.sig = sk.sign(&r.digest()).to_bytes();
    r
}

#[allow(clippy::too_many_arguments)]
fn mint_anchored_voucher(
    creator: &mut AppService,
    pw: &str,
    mig_sk: &SigningKey,
    anchor_nonce: Option<&[u8]>,
    manifest: &AnchorManifest,
    tickets: &[GenesisTicket],
    anchor_id: [u8; 32],
    amount: &str,
) -> (human_money_core::models::voucher::Voucher, String) {
    creator
        .register_l2_anchor_template_with_nonce(
            manifest.clone(),
            tickets.to_vec(),
            anchor_nonce,
            Some(pw),
        )
        .unwrap();
    let std_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let creator_id = creator
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let voucher = creator
        .create_new_voucher(
            &std_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(creator_id),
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

    let init = &voucher.transactions[0];
    let ds_tag = decode_bs58_fixed::<32>(&init.t_id, "init.t_id").unwrap();
    let root_slot = derive_slot(&anchor_id, &ds_tag);
    let gen_pub =
        decode_bs58_fixed::<32>(init.sender_ephemeral_pub.as_deref().unwrap(), "gen_pub").unwrap();
    let root_mig_sig = sign_root_mig_auth(mig_sk, &anchor_id, &root_slot, &gen_pub);
    creator
        .register_l2_root_mig_sig(&init.t_id, root_mig_sig, Some(pw))
        .unwrap();

    let local_id = creator
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, v)| v.voucher.voucher_id == voucher.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();
    (voucher, local_id)
}

#[test]
fn merge_quorum_certificates_combines_late_server_receipts_and_multi_hop_eval() {
    let _guard = SigBypassGuard::strict();
    let dir = TempDir::new().unwrap();
    let pw = "pw-merge";
    let (mut creator, _) = test_utils::setup_service_with_profile(
        &dir.path().join("creator"),
        &ACTORS.alice,
        "Creator",
        pw,
    );
    let (bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", pw);
    let keys = [
        SigningKey::from_bytes(&[11; 32]),
        SigningKey::from_bytes(&[12; 32]),
        SigningKey::from_bytes(&[13; 32]),
    ];
    let now_ms = current_unix_timestamp_ms();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let anchor_nonce = b"plan04-merge-anchor";
    let mig_sk = alice_mig_signing_key(anchor_nonce);
    let cosigner_sk = SigningKey::from_bytes(&[91; 32]);
    let (manifest, tickets, anchor_id) = build_committee(
        mig_sk.verifying_key().to_bytes(),
        Some(cosigner_sk.verifying_key().to_bytes()),
        &keys,
        2,
        retain_q,
    );
    let (voucher, local_id) = mint_anchored_voucher(
        &mut creator,
        pw,
        &mig_sk,
        Some(anchor_nonce),
        &manifest,
        &tickets,
        anchor_id,
        "50",
    );
    let init_t_id = voucher.transactions[0].t_id.clone();

    let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let tx_res = creator
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: bob_id,
                sources: vec![SourceTransfer {
                    local_instance_id: local_id.clone(),
                    amount_to_send: "50".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &freetaler_map(),
            None,
            Some(pw),
            0,
        )
        .unwrap();
    let intent = creator.pending_l2_send_intent(&local_id).unwrap();
    assert_eq!(intent.entries.len(), 2);
    let e0 = &intent.entries[0];
    let e1 = &intent.entries[1];
    let eh0 = e0.entry_hash().unwrap();
    let eh1 = e1.entry_hash().unwrap();

    // 1. S1 + S2 receipts arrive first -> merges 2-receipt QCs for both hops into profile
    let nonce1 = [0xAA; 32];
    let batch1 = vec![
        sign_receipt(
            &keys[0],
            &anchor_id,
            e0.slot,
            e0.child_lock,
            eh0,
            retain_q,
            1,
            nonce1,
        ),
        sign_receipt(
            &keys[0],
            &anchor_id,
            e1.slot,
            e1.child_lock,
            eh1,
            retain_q,
            1,
            nonce1,
        ),
        sign_receipt(
            &keys[1],
            &anchor_id,
            e0.slot,
            e0.child_lock,
            eh0,
            retain_q,
            1,
            nonce1,
        ),
        sign_receipt(
            &keys[1],
            &anchor_id,
            e1.slot,
            e1.child_lock,
            eh1,
            retain_q,
            1,
            nonce1,
        ),
    ];
    let (term1, _) = creator
        .record_intent_server_receipts(&local_id, &nonce1, &batch1, None, 0, now_ms, Some(pw))
        .unwrap();
    assert!(term1.is_none());

    let qcs_after_2 = creator
        .with_wallet(|w| w.profile.l2_quorum_certificates.get(&init_t_id).cloned())
        .unwrap()
        .unwrap();
    assert_eq!(qcs_after_2.len(), 2);
    assert_eq!(qcs_after_2[0].receipts.len(), 2);
    assert_eq!(qcs_after_2[1].receipts.len(), 2);

    // 2. Late S3 receipt arrives later -> must merge into existing QCs (3 receipts each, NOT skipped!)
    let nonce2 = [0xBB; 32];
    let batch2 = vec![
        sign_receipt(
            &keys[2],
            &anchor_id,
            e0.slot,
            e0.child_lock,
            eh0,
            retain_q,
            1,
            nonce2,
        ),
        sign_receipt(
            &keys[2],
            &anchor_id,
            e1.slot,
            e1.child_lock,
            eh1,
            retain_q,
            1,
            nonce2,
        ),
    ];
    let (term2, _) = creator
        .record_intent_server_receipts(&local_id, &nonce2, &batch2, None, 0, now_ms + 100, Some(pw))
        .unwrap();
    assert!(
        matches!(
            term2,
            Some(human_money_core::models::l2_intent::IntentTerminalResolution::Confirmed { .. })
        ),
        "3/3 active-revision receipts must confirm intent, got {term2:?}"
    );

    let qcs_after_3 = creator
        .with_wallet(|w| w.profile.l2_quorum_certificates.get(&init_t_id).cloned())
        .unwrap()
        .unwrap();
    assert_eq!(qcs_after_3.len(), 2);
    assert_eq!(qcs_after_3[0].receipts.len(), 3);
    assert_eq!(qcs_after_3[1].receipts.len(), 3);

    // 3. Direct merge_quorum_certificates test + evaluate_bundle_checkout multi-hop QC synthesis
    let mut direct_qcs = Vec::new();
    assert!(
        merge_quorum_certificates(&mut direct_qcs, &batch1, &manifest, &anchor_id, None, 16)
            .unwrap()
    );
    assert_eq!(direct_qcs.len(), 2);
    assert!(
        merge_quorum_certificates(&mut direct_qcs, &batch2, &manifest, &anchor_id, None, 16)
            .unwrap()
    );
    assert_eq!(direct_qcs[0].receipts.len(), 3);
    assert_eq!(direct_qcs[1].receipts.len(), 3);

    let trusted: Vec<LockPubKey> = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();
    let bob_identity = real_identity(&ACTORS.bob);
    let v_spent = open_and_verify_bundle(&bob_identity, &tx_res.bundle_bytes)
        .unwrap()
        .vouchers
        .into_iter()
        .next()
        .unwrap();
    let bob_id_str = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let eval = evaluate_bundle_checkout(
        &v_spent,
        &manifest,
        &e1.slot,
        &e1.child_lock,
        &nonce1,
        &batch1,
        &bob_id_str,
        &trusted,
        &[],
    );
    match eval {
        L2ProcessingOutcome::Confirmed {
            quorum_certificates,
        } => {
            assert_eq!(
                quorum_certificates.len(),
                2,
                "evaluate_bundle_checkout must synthesize QCs for both target and ancestor hops"
            );
        }
        other => panic!("Expected Confirmed multi-hop outcome, got {other:?}"),
    }
}

#[test]
fn phase_a_creator_redeem_checkout_succeeds_public_and_stealth_while_non_creator_rejected() {
    let _guard = SigBypassGuard::strict();
    let dir = TempDir::new().unwrap();
    let pw = "pw-phase-a";
    let (mut creator, _) = test_utils::setup_service_with_profile(
        &dir.path().join("creator"),
        &ACTORS.alice,
        "Creator",
        pw,
    );
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", pw);
    let (mut carol, _) = test_utils::setup_service_with_profile(
        &dir.path().join("carol"),
        &ACTORS.charlie,
        "Carol",
        pw,
    );

    let keys = [
        SigningKey::from_bytes(&[21; 32]),
        SigningKey::from_bytes(&[22; 32]),
        SigningKey::from_bytes(&[23; 32]),
    ];
    // L2 bucket retention reaches 2035-Q4, well past the 2-year voucher valid_until!
    let retain_q = encode_quarter(2035, 4).unwrap();
    let anchor_nonce = b"plan04-phase-a-anchor";
    let cosigner_sk = SigningKey::from_bytes(&[92; 32]);
    let creator_id = creator
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let carol_id = carol.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let trusted: Vec<LockPubKey> = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();
    let stds = freetaler_map();

    // Helper: mint 1 voucher on creator, send to Bob, commit on Bob so Bob can redeem/spend.
    let bob_identity = real_identity(&ACTORS.bob);
    let mut mint_to_bob = |idx: u8| -> (
        String,
        u64,
        u64,
        BTreeMap<String, humoco_proto::causal::CausalOutputProof>,
    ) {
        let mut nonce = anchor_nonce.to_vec();
        nonce.push(idx);
        let sk = alice_mig_signing_key(&nonce);
        let (m_local, t_local, aid_local) = build_committee(
            sk.verifying_key().to_bytes(),
            Some(cosigner_sk.verifying_key().to_bytes()),
            &keys,
            2,
            retain_q,
        );
        let (v, local_id) = mint_anchored_voucher(
            &mut creator,
            pw,
            &sk,
            Some(&nonce),
            &m_local,
            &t_local,
            aid_local,
            "60",
        );
        let valid_until_ms = parse_timestamp_ms(&v.valid_until).unwrap();
        let ret_ms = l2_retention_deadline_ms(&v, Some(&m_local)).unwrap();
        assert!(ret_ms > valid_until_ms);

        let tx_res = creator
            .create_transfer_bundle_with_l2_intents(
                MultiTransferRequest {
                    recipient_id: bob_id.clone(),
                    sources: vec![SourceTransfer {
                        local_instance_id: local_id.clone(),
                        amount_to_send: "60".into(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                &stds,
                None,
                Some(pw),
                0,
            )
            .unwrap();
        let intent = creator.pending_l2_send_intent(&local_id).unwrap();
        let now = current_unix_timestamp_ms();
        let recv_id = format!("init-bob-{idx}");
        let ctx_bob = bob
            .begin_checkout_purchase(&recv_id, &tx_res.bundle_bytes, now, Some(pw))
            .unwrap();
        let bob_receipts: Vec<LockReceipt> = intent
            .entries
            .iter()
            .flat_map(|e| {
                let eh = e.entry_hash().unwrap();
                keys[..2].iter().map(move |srv_sk| {
                    sign_receipt(
                        srv_sk,
                        &aid_local,
                        e.slot,
                        e.child_lock,
                        eh,
                        retain_q,
                        1,
                        ctx_bob.recipient_nonce,
                    )
                })
            })
            .collect();
        bob.complete_checkout_purchase(
            &recv_id,
            &tx_res.bundle_bytes,
            &bob_receipts,
            &trusted,
            &[],
            &stds,
            now + 10,
            Some(pw),
        )
        .unwrap();
        let opened_bob = open_and_verify_bundle(&bob_identity, &tx_res.bundle_bytes).unwrap();
        let bob_local = bob
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .iter()
                    .find(|(_, inst)| inst.voucher.voucher_id == v.voucher_id)
                    .map(|(k, _)| k.clone())
                    .unwrap()
            })
            .unwrap();
        (bob_local, valid_until_ms, ret_ms, opened_bob.causal_outputs)
    };

    let (bob_pub_local, vu_ms_1, ret_ms_1, bob_causal_1) = mint_to_bob(1);
    let (bob_stealth_local, vu_ms_2, _, bob_causal_2) = mint_to_bob(2);
    let (bob_carol_local, vu_ms_3, _, _) = mint_to_bob(3);

    // Helper: Bob creates a creator-addressed `redeem` bundle (Public or Stealth/"anonymous").
    let build_redeem_bundle =
        |bob_srv: &AppService,
         local_key: &str,
         prior_causal: BTreeMap<String, humoco_proto::causal::CausalOutputProof>,
         privacy_mode: bool|
         -> (Vec<u8>, human_money_core::models::voucher::Voucher) {
            let (redeemed_v, causal, bob_id_owned) = bob_srv
                .with_wallet_and_identity(|w, bob_id_ref| {
                    let v_in = &w.voucher_store.vouchers[local_key].voucher;
                    let bob_eph = w.rederive_secret_seed(v_in, bob_id_ref).unwrap();
                    let (redeemed_v, _) = v_in
                        .create_redeem_transaction(
                            &REGULAR_TEST_STANDARD.0,
                            &bob_id_ref.user_id,
                            &bob_id_ref.signing_key,
                            &bob_eph,
                            &creator_id,
                            "60",
                            Some(privacy_mode),
                        )
                        .unwrap();
                    let redeem_tx = redeemed_v.transactions.last().unwrap();
                    let mut causal = prior_causal;
                    causal.insert(
                        redeem_tx.t_id.clone(),
                        l2_causality::create_output_proof(&redeemed_v, &bob_eph).unwrap(),
                    );
                    (redeemed_v, causal, bob_id_ref.clone())
                })
                .unwrap();
            let (bytes, _) = create_and_encrypt_bundle_with_causal_outputs(
                &bob_id_owned,
                vec![redeemed_v.clone()],
                &creator_id,
                None,
                vec![],
                vec![],
                None,
                causal,
            )
            .unwrap();
            (bytes, redeemed_v)
        };

    // A: Public redeem back to creator
    let (redeem_pub_bytes, v_pub) = build_redeem_bundle(&bob, &bob_pub_local, bob_causal_1, false);

    // B: Stealth ("anonymous") redeem back to creator
    let (redeem_stealth_bytes, v_stealth) =
        build_redeem_bundle(&bob, &bob_stealth_local, bob_causal_2, true);

    // C: Transfer to third party Carol
    let to_carol = bob
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: carol_id,
                sources: vec![SourceTransfer {
                    local_instance_id: bob_carol_local,
                    amount_to_send: "60".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &stds,
            None,
            Some(pw),
            0,
        )
        .unwrap();

    // Positive + stealth recognition check via helper:
    assert_eq!(v_pub.transactions.last().unwrap().t_type, "redeem");
    assert_eq!(v_stealth.transactions.last().unwrap().t_type, "redeem");
    assert_eq!(
        v_stealth.transactions.last().unwrap().recipient_id,
        "anonymous"
    );
    assert!(is_creator_redeem_for_recipient(&v_pub, &creator_id));
    assert!(is_creator_redeem_for_recipient(&v_stealth, &creator_id));
    assert!(!is_creator_redeem_for_recipient(&v_pub, &bob_id));

    // 1) At now_ms = valid_until_ms + 60_000 (past voucher expiry, before retain_q 2035-Q4+30d):
    //    Non-creator Carol MUST be rejected with "purchase root expired"
    let err_carol = carol
        .begin_checkout_purchase(
            "p-carol",
            &to_carol.bundle_bytes,
            vu_ms_3 + 60_000,
            Some(pw),
        )
        .unwrap_err();
    match err_carol {
        VoucherCoreError::Validation(ValidationError::SecurityViolation(msg)) => assert!(
            msg.contains("purchase root expired"),
            "expected 'purchase root expired', got: {msg}"
        ),
        other => panic!("expected SecurityViolation('purchase root expired'), got: {other:?}"),
    }

    // 2) Creator Public AND Stealth redeem MUST succeed up to L2 retention deadline!
    for (label, pid, bundle_bytes, t_after_exp) in [
        (
            "public",
            "p-creator-pub",
            &redeem_pub_bytes,
            vu_ms_1 + 60_000,
        ),
        (
            "stealth",
            "p-creator-stealth",
            &redeem_stealth_bytes,
            vu_ms_2 + 60_000,
        ),
    ] {
        let ctx = creator
            .begin_checkout_purchase(pid, bundle_bytes, t_after_exp, Some(pw))
            .unwrap_or_else(|e| panic!("{label} creator redeem begin failed: {e:?}"));
        assert_eq!(ctx.l2_deadline_ms, ret_ms_1);

        let receipts: Vec<LockReceipt> = keys[..2]
            .iter()
            .map(|sk| {
                sign_receipt(
                    sk,
                    &ctx.anchor_id,
                    ctx.target_slot,
                    ctx.target_child_lock,
                    [0x44; 32],
                    retain_q,
                    1,
                    ctx.recipient_nonce,
                )
            })
            .collect();
        let comp = creator
            .complete_checkout_purchase(
                pid,
                bundle_bytes,
                &receipts,
                &trusted,
                &[],
                &stds,
                t_after_exp + 100,
                Some(pw),
            )
            .unwrap_or_else(|e| panic!("{label} creator redeem complete failed: {e:?}"));
        assert!(comp.newly_committed);
        assert!(comp.verdict.is_goods_release_authorized);
        assert!(comp.verdict.can_release_goods_automatically);
    }

    // 3) Negative boundary: once now_ms exceeds L2 retention deadline, even Creator is rejected!
    assert!(is_past_l2_retention_ms(&v_pub, None, ret_ms_1 + 60_000).unwrap());
    let err_past_ret = creator
        .begin_checkout_purchase(
            "p-creator-past-ret",
            &redeem_pub_bytes,
            ret_ms_1 + 60_000,
            Some(pw),
        )
        .unwrap_err();
    match err_past_ret {
        VoucherCoreError::Validation(ValidationError::SecurityViolation(msg)) => assert!(
            msg.contains("purchase root expired"),
            "expected 'purchase root expired' past retention, got: {msg}"
        ),
        other => panic!("expected SecurityViolation past retention, got: {other:?}"),
    }
}

#[test]
fn batch_start_clamp_when_all_hops_confirmed_keeps_target_slot_in_stage_and_conflicts() {
    let _guard = SigBypassGuard::strict();
    let dir = TempDir::new().unwrap();
    let pw = "pw-clamp";
    let (mut creator, _) = test_utils::setup_service_with_profile(
        &dir.path().join("creator"),
        &ACTORS.alice,
        "Creator",
        pw,
    );
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", pw);
    let (carol, _) = test_utils::setup_service_with_profile(
        &dir.path().join("carol"),
        &ACTORS.charlie,
        "Carol",
        pw,
    );

    let keys = [
        SigningKey::from_bytes(&[41; 32]),
        SigningKey::from_bytes(&[42; 32]),
        SigningKey::from_bytes(&[43; 32]),
    ];
    let now_ms = current_unix_timestamp_ms();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let anchor_nonce = b"plan04-clamp-anchor";
    let mig_sk = alice_mig_signing_key(anchor_nonce);
    let cosigner_sk = SigningKey::from_bytes(&[93; 32]);
    let (manifest, tickets, anchor_id) = build_committee(
        mig_sk.verifying_key().to_bytes(),
        Some(cosigner_sk.verifying_key().to_bytes()),
        &keys,
        2,
        retain_q,
    );
    let (voucher, local_id) = mint_anchored_voucher(
        &mut creator,
        pw,
        &mig_sk,
        Some(anchor_nonce),
        &manifest,
        &tickets,
        anchor_id,
        "40",
    );
    let init_t_id = voucher.transactions[0].t_id.clone();

    let stds = freetaler_map();
    let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let carol_id = carol.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let tx_res = creator
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: bob_id,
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
            &stds,
            None,
            Some(pw),
            0,
        )
        .unwrap();
    let intent_in = creator.pending_l2_send_intent(&local_id).unwrap();
    assert_eq!(intent_in.entries.len(), 2);

    let ctx_bob = bob
        .begin_checkout_purchase("p-bob-all", &tx_res.bundle_bytes, now_ms, Some(pw))
        .unwrap();
    let trusted: Vec<LockPubKey> = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();
    let mut receipts = Vec::new();
    for entry in &intent_in.entries {
        let eh = entry.entry_hash().unwrap();
        for sk in &keys[..2] {
            receipts.push(sign_receipt(
                sk,
                &anchor_id,
                entry.slot,
                entry.child_lock,
                eh,
                retain_q,
                1,
                ctx_bob.recipient_nonce,
            ));
        }
    }
    bob.complete_checkout_purchase(
        "p-bob-all",
        &tx_res.bundle_bytes,
        &receipts,
        &trusted,
        &[],
        &stds,
        now_ms + 50,
        Some(pw),
    )
    .unwrap();

    let bob_local = bob
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, v)| v.voucher.voucher_id == voucher.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();
    let bob_qcs = bob
        .with_wallet(|w| w.profile.l2_quorum_certificates.get(&init_t_id).cloned())
        .unwrap()
        .unwrap();
    assert_eq!(bob_qcs.len(), 2);

    // 1. generate_l2_batch_requests & generate_l2_batch_request_chunks MUST clamp to target hop (non-empty) when all hops are confirmed
    let mut head_receipts = HashMap::new();
    for (idx, sk) in keys.iter().enumerate() {
        let mut r = sign_receipt(
            sk, &anchor_id, [1; 32], [2; 32], [3; 32], retain_q, 1, [9; 32],
        );
        r.write_seq = (idx + 1) as u64;
        head_receipts.insert(sk.verifying_key().to_bytes(), r);
    }
    let single_req_bytes = bob
        .generate_l2_batch_requests(&bob_local, &[0x55; 32], 0, &head_receipts)
        .unwrap();
    let single_reqs: Vec<(ServerEntry, SyncLockBatchRequest)> =
        serde_json::from_slice(&single_req_bytes).unwrap();
    assert_eq!(single_reqs.len(), 3);
    assert!(
        single_reqs.iter().all(|(_, req)| req.entries.len() == 1),
        "generate_l2_batch_requests must keep the target hop when all hops have local QCs"
    );
    let chunked_reqs = bob
        .generate_l2_batch_request_chunks(&bob_local, &[0x55; 32], 0, &head_receipts)
        .unwrap();
    assert_eq!(chunked_reqs.len(), 1);
    assert_eq!(chunked_reqs[0].len(), 3);

    // 2. stage_l2_send_intent via create_transfer_bundle_with_l2_intents: MUST clamp batch_start to len - 1 (last hop only, NOT empty!)
    let _ = bob
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: carol_id,
                sources: vec![SourceTransfer {
                    local_instance_id: bob_local.clone(),
                    amount_to_send: "40".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &stds,
            None,
            Some(pw),
            0,
        )
        .unwrap();
    let carol_intent = bob.pending_l2_send_intent(&bob_local).unwrap();
    assert_eq!(
        carol_intent.entries.len(),
        1,
        "all-confirmed chain must clamp batch_start to len - 1 and stage the target spend hop"
    );
}

#[test]
fn pure_growth_manifest_revision_downgrade_rejected_in_record_qc_and_evaluate_checkout() {
    let _guard = SigBypassGuard::strict();
    let dir = TempDir::new().unwrap();
    let pw = "pw-rev";
    let (mut creator, _) = test_utils::setup_service_with_profile(
        &dir.path().join("creator"),
        &ACTORS.alice,
        "Creator",
        pw,
    );
    let (bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", pw);

    let sk1 = SigningKey::from_bytes(&[61; 32]);
    let sk2 = SigningKey::from_bytes(&[62; 32]);
    let sk3 = SigningKey::from_bytes(&[63; 32]);
    let sk4 = SigningKey::from_bytes(&[64; 32]);
    let retain_q = encode_quarter(2035, 4).unwrap();
    let anchor_nonce = b"plan04-rev-growth";
    let mig_sk = alice_mig_signing_key(anchor_nonce);

    // Build Rev 1 (1/1)
    let (rev1, tickets1, anchor_id) = build_committee(
        mig_sk.verifying_key().to_bytes(),
        None,
        std::slice::from_ref(&sk1),
        1,
        retain_q,
    );
    let s1 = rev1.servers[0].clone();
    let s2 = test_utils::signed_server_entry(
        "https://s2.example/sync.php",
        "https://s2.example/locks",
        &sk2,
        sk2.verifying_key().to_bytes(),
        NominatedBy::Creator,
    );
    let s3 = test_utils::signed_server_entry(
        "https://s3.example/sync.php",
        "https://s3.example/locks",
        &sk3,
        sk3.verifying_key().to_bytes(),
        NominatedBy::Creator,
    );
    let s4 = test_utils::signed_server_entry(
        "https://s4.example/sync.php",
        "https://s4.example/locks",
        &sk4,
        sk4.verifying_key().to_bytes(),
        NominatedBy::Creator,
    );

    // Pure creator growth Rev 1 (1/1) -> Rev 2 (2/3)
    let mut prop_1_to_2 = MigrationProposal {
        anchor_id,
        from_rev: 1,
        to_rev: 2,
        new_threshold: 2,
        new_servers: vec![s1.clone(), s2.clone(), s3.clone()],
        new_successors: vec![s4],
        retain_until_quarter: retain_q,
        proposed_at: 1_760_050_000,
        initiator: ProposalInitiator::Creator,
        proposer_sig: None,
        cosigner_cosigs: Vec::new(),
    };
    let pd12 = prop_1_to_2.core_digest().unwrap();
    prop_1_to_2.proposer_sig = Some(mig_sk.sign(&pd12).to_bytes());
    let imported_state_hash =
        compute_import_union_state_hash(&anchor_id, 2, None, &BTreeMap::new()).unwrap();
    let import_acks: Vec<ImportAck> = [&sk1, &sk2, &sk3]
        .iter()
        .map(|sk| {
            let mut ack = ImportAck {
                anchor_id,
                proposal_hash: pd12,
                to_rev: 2,
                imported_state_hash,
                retain_until_quarter: retain_q,
                acked_at: 1_760_050_050,
                lock_pub: sk.verifying_key().to_bytes(),
                sig: [0; 64],
            };
            ack.sig = sk.sign(&ack.digest()).to_bytes();
            ack
        })
        .collect();
    let commit_digest = MigrationCert::commit_digest(&anchor_id, &pd12, 2, &imported_state_hash);
    let commit_sigs = vec![CommitteeSignature {
        lock_pub: sk1.verifying_key().to_bytes(),
        committed_at: 1_760_050_100,
        sig: sk1.sign(&commit_digest).to_bytes(),
    }];
    let cert_1_to_2 = MigrationCert {
        anchor_id,
        proposal: prop_1_to_2.clone(),
        genesis_manifest: Some(Box::new(rev1.clone())),
        imported_state_hash,
        import_acks,
        commit_sigs,
    };
    let (rev2, _) = cert_1_to_2.verify_step(&anchor_id, &rev1).unwrap();

    let (voucher, local_id) = mint_anchored_voucher(
        &mut creator,
        pw,
        &mig_sk,
        Some(anchor_nonce),
        &rev1,
        &tickets1,
        anchor_id,
        "25",
    );
    let init_t_id = voucher.transactions[0].t_id.clone();

    creator
        .update_l2_anchor_manifest(rev2.clone(), Some(pw))
        .unwrap();

    let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let tx_res = creator
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: bob_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: local_id.clone(),
                    amount_to_send: "25".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &freetaler_map(),
            None,
            Some(pw),
            0,
        )
        .unwrap();
    let entries = creator.pending_l2_send_intent(&local_id).unwrap().entries;
    let target = &entries[1];
    let target_eh = target.entry_hash().unwrap();
    let nonce = [0x99; 32];

    // 1. Rogue lone S1 receipt claiming manifest_revision = 2 fails record_l2_quorum_certificates (threshold=2 at rev2!)
    let rogue_rev2_qc = QuorumCertificate {
        slot: target.slot,
        child_lock: target.child_lock,
        receipts: vec![sign_receipt(
            &sk1,
            &anchor_id,
            target.slot,
            target.child_lock,
            target_eh,
            retain_q,
            2,
            nonce,
        )],
    };
    let err = creator
        .record_l2_quorum_certificates(&init_t_id, vec![rogue_rev2_qc], Some(pw))
        .unwrap_err();
    assert_eq!(
        err,
        VoucherCoreError::Validation(ValidationError::InvalidL2Proof)
    );

    // 2. Quorum-sized rev-1 receipts (2 of 2 threshold from S1 & S2) MUST NOT confirm checkout under active rev-2 (2/3) manifest
    let bob_identity = real_identity(&ACTORS.bob);
    let v_spent = open_and_verify_bundle(&bob_identity, &tx_res.bundle_bytes)
        .unwrap()
        .vouchers
        .into_iter()
        .next()
        .unwrap();
    let trusted_all = vec![
        sk1.verifying_key().to_bytes(),
        sk2.verifying_key().to_bytes(),
        sk3.verifying_key().to_bytes(),
    ];
    let old_rev1_s1 = sign_receipt(
        &sk1,
        &anchor_id,
        target.slot,
        target.child_lock,
        target_eh,
        retain_q,
        1,
        nonce,
    );
    let old_rev1_s2 = sign_receipt(
        &sk2,
        &anchor_id,
        target.slot,
        target.child_lock,
        target_eh,
        retain_q,
        1,
        nonce,
    );
    let downgraded_eval = evaluate_bundle_checkout(
        &v_spent,
        &rev2,
        &target.slot,
        &target.child_lock,
        &nonce,
        &[old_rev1_s1, old_rev1_s2],
        &bob_id,
        &trusted_all,
        &trusted_all,
    );
    assert!(
        matches!(downgraded_eval, L2ProcessingOutcome::Yellow { .. }),
        "quorum-sized rev-1 receipts must stay Yellow (not Confirmed) under rev-2 2/3 manifest, got {downgraded_eval:?}"
    );

    // 3. Genuine rev-2 (2/3) receipts DO confirm checkout under rev-2!
    let e0 = &entries[0];
    let rev2_receipts = vec![
        sign_receipt(
            &sk1,
            &anchor_id,
            e0.slot,
            e0.child_lock,
            e0.entry_hash().unwrap(),
            retain_q,
            2,
            nonce,
        ),
        sign_receipt(
            &sk2,
            &anchor_id,
            e0.slot,
            e0.child_lock,
            e0.entry_hash().unwrap(),
            retain_q,
            2,
            nonce,
        ),
        sign_receipt(
            &sk1,
            &anchor_id,
            target.slot,
            target.child_lock,
            target_eh,
            retain_q,
            2,
            nonce,
        ),
        sign_receipt(
            &sk2,
            &anchor_id,
            target.slot,
            target.child_lock,
            target_eh,
            retain_q,
            2,
            nonce,
        ),
    ];
    let ok_eval = evaluate_bundle_checkout(
        &v_spent,
        &rev2,
        &target.slot,
        &target.child_lock,
        &nonce,
        &rev2_receipts,
        &bob_id,
        &trusted_all,
        &trusted_all,
    );
    assert!(matches!(ok_eval, L2ProcessingOutcome::Confirmed { .. }));
}

#[test]
fn update_manifest_purges_stale_revision_receipts_and_qc_merger_isolates_bad_entry_hash() {
    let _guard = SigBypassGuard::strict();
    let dir = TempDir::new().unwrap();
    let pw = "pw-rev-purge";
    let (mut creator, _) =
        test_utils::setup_service_with_profile(&dir.path().join("creator"), &ACTORS.alice, "C", pw);
    let (bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "B", pw);
    let sk1 = SigningKey::from_bytes(&[81; 32]);
    let sk2 = SigningKey::from_bytes(&[82; 32]);
    let sk3 = SigningKey::from_bytes(&[83; 32]);
    let retain_q = encode_quarter(2035, 4).unwrap();
    let nonce_bytes = b"plan04-rev-purge-anchor";
    let mig_sk = alice_mig_signing_key(nonce_bytes);
    let (rev1, tickets1, anchor_id) = build_committee(
        mig_sk.verifying_key().to_bytes(),
        None,
        std::slice::from_ref(&sk1),
        1,
        retain_q,
    );
    let (voucher, local_id) = mint_anchored_voucher(
        &mut creator,
        pw,
        &mig_sk,
        Some(nonce_bytes),
        &rev1,
        &tickets1,
        anchor_id,
        "20",
    );
    let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    creator
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: bob_id,
                sources: vec![SourceTransfer {
                    local_instance_id: local_id.clone(),
                    amount_to_send: "20".into(),
                }],
                use_privacy_mode: Some(false),
                ..Default::default()
            },
            &freetaler_map(),
            None,
            Some(pw),
            0,
        )
        .unwrap();

    // Record rev-1 FirstWrite receipt on S1 for hop 0 (does not confirm target hop 1 alone)
    let intent = creator.pending_l2_send_intent(&local_id).unwrap();
    let e0 = &intent.entries[0];
    let e1 = &intent.entries[1];
    let r_nonce = [0x51; 32];
    let r_rev1 = sign_receipt(
        &sk1,
        &anchor_id,
        e0.slot,
        e0.child_lock,
        e0.entry_hash().unwrap(),
        retain_q,
        1,
        r_nonce,
    );
    creator
        .record_intent_server_receipts(
            &local_id,
            &r_nonce,
            &[r_rev1],
            None,
            0,
            current_unix_timestamp_ms(),
            Some(pw),
        )
        .unwrap();

    // Pure growth rev1 (1/1) -> rev2 (2/3, S1 retained as member): rev-1 receipts must be purged!
    let s1 = rev1.servers[0].clone();
    let s2 = test_utils::signed_server_entry(
        "https://s2.example/sync.php",
        "https://s2.example/locks",
        &sk2,
        sk2.verifying_key().to_bytes(),
        NominatedBy::Creator,
    );
    let s3 = test_utils::signed_server_entry(
        "https://s3.example/sync.php",
        "https://s3.example/locks",
        &sk3,
        sk3.verifying_key().to_bytes(),
        NominatedBy::Creator,
    );
    let mut prop_1_to_2 = MigrationProposal {
        anchor_id,
        from_rev: 1,
        to_rev: 2,
        new_threshold: 2,
        new_servers: vec![s1, s2, s3],
        new_successors: Vec::new(),
        retain_until_quarter: retain_q,
        proposed_at: 1_760_050_000,
        initiator: ProposalInitiator::Creator,
        proposer_sig: None,
        cosigner_cosigs: Vec::new(),
    };
    let pd12 = prop_1_to_2.core_digest().unwrap();
    prop_1_to_2.proposer_sig = Some(mig_sk.sign(&pd12).to_bytes());
    let imported_state_hash =
        compute_import_union_state_hash(&anchor_id, 2, None, &BTreeMap::new()).unwrap();
    let import_acks: Vec<ImportAck> = [&sk1, &sk2, &sk3]
        .iter()
        .map(|sk| {
            let mut ack = ImportAck {
                anchor_id,
                proposal_hash: pd12,
                to_rev: 2,
                imported_state_hash,
                retain_until_quarter: retain_q,
                acked_at: 1_760_050_050,
                lock_pub: sk.verifying_key().to_bytes(),
                sig: [0; 64],
            };
            ack.sig = sk.sign(&ack.digest()).to_bytes();
            ack
        })
        .collect();
    let commit_digest = MigrationCert::commit_digest(&anchor_id, &pd12, 2, &imported_state_hash);
    let cert_1_to_2 = MigrationCert {
        anchor_id,
        proposal: prop_1_to_2,
        genesis_manifest: Some(Box::new(rev1.clone())),
        imported_state_hash,
        import_acks,
        commit_sigs: vec![CommitteeSignature {
            lock_pub: sk1.verifying_key().to_bytes(),
            committed_at: 1_760_050_100,
            sig: sk1.sign(&commit_digest).to_bytes(),
        }],
    };
    let (rev2, _) = cert_1_to_2.verify_step(&anchor_id, &rev1).unwrap();

    creator
        .update_l2_anchor_manifest(rev2.clone(), Some(pw))
        .unwrap();
    let upgraded_intent = creator.pending_l2_send_intent(&local_id).unwrap();
    assert!(
        upgraded_intent.collected_receipts.is_empty(),
        "stale rev-1 receipts must be purged on upgrade to rev-2"
    );
    assert!(!upgraded_intent.has_target_slot_quorum());

    // Byzantine entry_hash isolation in merge_quorum_certificates:
    // 2 honest S1+S2 rev-2 receipts + 1 forged entry_hash receipt from S3 must still form a QC.
    let eh_real = e1.entry_hash().unwrap();
    let r_s1 = sign_receipt(
        &sk1,
        &anchor_id,
        e1.slot,
        e1.child_lock,
        eh_real,
        retain_q,
        2,
        r_nonce,
    );
    let r_s2 = sign_receipt(
        &sk2,
        &anchor_id,
        e1.slot,
        e1.child_lock,
        eh_real,
        retain_q,
        2,
        r_nonce,
    );
    let mut r_s3_forged = sign_receipt(
        &sk3,
        &anchor_id,
        e1.slot,
        e1.child_lock,
        [0xFE; 32],
        retain_q,
        2,
        r_nonce,
    );
    r_s3_forged.sig = sk3.sign(&r_s3_forged.digest()).to_bytes();

    let mut qcs = Vec::new();
    let merged = merge_quorum_certificates(
        &mut qcs,
        &[r_s1, r_s3_forged, r_s2],
        &rev2,
        &anchor_id,
        None,
        64,
    )
    .unwrap();
    assert!(merged);
    assert_eq!(qcs.len(), 1);
    assert_eq!(qcs[0].receipts.len(), 2);
    let _ = voucher;
}

#[test]
fn first_unconfirmed_hop_index_uses_highest_verified_frontier_qc_when_earlier_hops_pruned() {
    let _guard = SigBypassGuard::strict();
    let dir = TempDir::new().unwrap();
    let pw = "pw-rev-frontier";
    let (mut alice, _) = test_utils::setup_service_with_profile(
        &dir.path().join("alice"),
        &ACTORS.alice,
        "Alice",
        pw,
    );
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let sk1 = SigningKey::from_bytes(&[91u8; 32]);
    let alice_mig = alice_mig_signing_key(b"frontier-scan");
    let retain_q = encode_quarter(2035, 4).unwrap();
    let (manifest, tickets, anchor_id) = build_committee(
        alice_mig.verifying_key().to_bytes(),
        None,
        std::slice::from_ref(&sk1),
        1,
        retain_q,
    );
    let (_voucher, lid) = mint_anchored_voucher(
        &mut alice,
        pw,
        &alice_mig,
        Some(b"frontier-scan"),
        &manifest,
        &tickets,
        anchor_id,
        "50",
    );

    let standards = freetaler_map();
    let bundle_ab = alice
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: bob_did,
                sources: vec![SourceTransfer {
                    local_instance_id: lid,
                    amount_to_send: "20".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(pw),
        )
        .unwrap()
        .bundle_bytes;
    bob.receive_bundle(&bundle_ab, &standards, None, Some(pw), true)
        .unwrap();
    let v_bob = bob
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .values()
                .next()
                .unwrap()
                .voucher
                .clone()
        })
        .unwrap();
    assert_eq!(v_bob.transactions.len(), 2);

    // Build QC ONLY for hop 1 (hop 0 pruned): backwards frontier search must still return 2!
    let tx1 = &v_bob.transactions[1];
    let slot1 = derive_slot(&anchor_id, &derive_challenge_tag_bytes(tx1).unwrap());
    let child1 = decode_bs58_fixed::<32>(&tx1.t_id, "tx1.t_id").unwrap();
    let qc1 = QuorumCertificate {
        slot: slot1,
        child_lock: child1,
        receipts: vec![sign_receipt(
            &sk1, &anchor_id, slot1, child1, [0x42; 32], retain_q, 1, [0x11; 32],
        )],
    };
    assert_eq!(
        first_unconfirmed_hop_index(&v_bob, &manifest, std::slice::from_ref(&qc1)).unwrap(),
        2
    );

    // Tampered QC signature on hop 1 must fall back to 0 when hop 0 is absent.
    let mut bad_qc1 = qc1;
    bad_qc1.receipts[0].sig[0] ^= 0xFF;
    assert_eq!(
        first_unconfirmed_hop_index(&v_bob, &manifest, &[bad_qc1]).unwrap(),
        0
    );
}

#[test]
fn split_qc_cap_prunes_archived_splits_preserves_active_frontiers_and_never_rolls_back_checkout() {
    let _guard = SigBypassGuard::strict();
    let dir = TempDir::new().unwrap();
    let pw = "pw-split-cap";
    let (mut alice, _) = test_utils::setup_service_with_profile(
        &dir.path().join("alice"),
        &ACTORS.alice,
        "Alice",
        pw,
    );
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let alice_did = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let sk1 = SigningKey::from_bytes(&[92u8; 32]);
    let alice_mig = alice_mig_signing_key(b"split-cap");
    let retain_q = encode_quarter(2035, 4).unwrap();
    let (manifest, tickets, anchor_id) = build_committee(
        alice_mig.verifying_key().to_bytes(),
        None,
        std::slice::from_ref(&sk1),
        1,
        retain_q,
    );
    let (v0, lid_a) = mint_anchored_voucher(
        &mut alice,
        pw,
        &alice_mig,
        Some(b"split-cap"),
        &manifest,
        &tickets,
        anchor_id,
        "50",
    );
    bob.update_l2_anchor_manifest(manifest.clone(), Some(pw))
        .unwrap();

    let init_t_id = v0.transactions[0].t_id.clone();
    let standards = freetaler_map();

    // Send 10 to Bob -> Alice keeps an Active split change branch.
    let b_ab = alice
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: bob_did,
                sources: vec![SourceTransfer {
                    local_instance_id: lid_a,
                    amount_to_send: "10".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(pw),
        )
        .unwrap()
        .bundle_bytes;
    bob.receive_bundle(&b_ab, &standards, None, Some(pw), true)
        .unwrap();
    let lid_b = bob
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();
    let b_ba = bob
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: alice_did,
                sources: vec![SourceTransfer {
                    local_instance_id: lid_b,
                    amount_to_send: "10".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(pw),
        )
        .unwrap()
        .bundle_bytes;

    // Seed Alice's QC map to the exact 257 cap: 256 archived split slots + 1 active change frontier slot.
    let active_change_slot = alice
        .with_wallet(|w| {
            let change = w
                .voucher_store
                .vouchers
                .values()
                .find(|v| matches!(v.status, human_money_core::VoucherStatus::Active))
                .unwrap();
            derive_slot(
                &anchor_id,
                &derive_challenge_tag_bytes(change.voucher.transactions.last().unwrap()).unwrap(),
            )
        })
        .unwrap();
    let mk_qc = |slot: [u8; 32], child: [u8; 32]| QuorumCertificate {
        slot,
        child_lock: child,
        receipts: vec![sign_receipt(
            &sk1, &anchor_id, slot, child, [0x51; 32], retain_q, 1, [0x21; 32],
        )],
    };
    let mut seed_qcs = Vec::with_capacity(MAX_QUORUM_CERTIFICATES_PER_VOUCHER);
    seed_qcs.push(mk_qc(active_change_slot, [0xAA; 32]));
    for i in 0u16..(MAX_QUORUM_CERTIFICATES_PER_VOUCHER as u16 - 1) {
        let mut s = [0u8; 32];
        s[0..2].copy_from_slice(&i.to_le_bytes());
        s[2] = 0x77;
        seed_qcs.push(mk_qc(s, [0xBB; 32]));
    }
    alice
        .record_l2_quorum_certificates(&init_t_id, seed_qcs, Some(pw))
        .unwrap();

    // Checkout of Bob's returned split (hop #258+) must commit Green cleanly and prune archived splits!
    let now_ms = current_unix_timestamp_ms();
    let ctx = alice
        .begin_checkout_purchase("p-split-cap", &b_ba, now_ms, Some(pw))
        .unwrap();
    let incoming_slot = ctx.target_slot;
    let r_checkout = sign_receipt(
        &sk1,
        &anchor_id,
        incoming_slot,
        ctx.target_child_lock,
        [0x52; 32],
        retain_q,
        1,
        ctx.recipient_nonce,
    );
    let comp = alice
        .complete_checkout_purchase(
            "p-split-cap",
            &b_ba,
            &[r_checkout],
            &[sk1.verifying_key().to_bytes()],
            &[],
            &standards,
            now_ms + 50,
            Some(pw),
        )
        .expect("full archived split QC cache must prune old splits instead of rolling back Green checkout");
    assert!(comp.newly_committed);

    // Also verify merge_l2_receipts_for_voucher succeeds above cap without dropping active frontier!
    let extra_slot = [0xEE; 32];
    let r_extra = sign_receipt(
        &sk1, &anchor_id, extra_slot, [0xDD; 32], [0x53; 32], retain_q, 1, [0x22; 32],
    );
    let merged = alice
        .merge_l2_receipts_for_voucher(&init_t_id, &anchor_id, &manifest, &[r_extra], Some(pw))
        .unwrap();
    assert!(merged);

    let stored = alice
        .with_wallet(|w| {
            w.profile
                .l2_quorum_certificates
                .get(&init_t_id)
                .cloned()
                .unwrap_or_default()
        })
        .unwrap();
    assert!(stored.len() <= MAX_QUORUM_CERTIFICATES_PER_VOUCHER);
    assert!(
        stored.iter().any(|qc| qc.slot == active_change_slot),
        "active split frontier QC must stay"
    );
    assert!(
        stored.iter().any(|qc| qc.slot == extra_slot),
        "newly merged catchup QC must stay"
    );
}
