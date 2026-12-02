#![cfg(not(target_arch = "wasm32"))]
//! # Security Audit ReCheck Loop — Slices `S01`–`S06` & Cross-Slice `S13` (`F2`–`F4`)
//!
//! Fail-First TDD regression tests for verified unambiguous findings discovered during
//! the independent two-pass ReCheck audit (`2026-11-22`).

use ed25519_dalek::{Signer, SigningKey};
use human_money_core::app_service::AppService;
use human_money_core::error::{StandardDefinitionError, ValidationError};
use human_money_core::models::backup::{BackupProtection, BackupRestoreCredentials};
use human_money_core::models::conflict::{
    ConflictRole, ProofStoreEntry, TransactionFingerprint, TrustStatus,
};
use human_money_core::models::l2_intent::IntentTerminalResolution;
use human_money_core::models::layer2_api::{
    AnchorManifest, GenesisTicket, LockReceipt, LockReceiptKind, ObservedSlotState,
    QuorumCertificate,
};
use human_money_core::models::profile::{PublicProfile, TransactionBundleHeader};
use human_money_core::models::seal::SyncStatus;
use human_money_core::models::secure_container::{
    ContainerConfig, JweRecipient, PayloadType, PrivacyMode, SecureContainer,
};
use human_money_core::models::signature::DetachedSignature;
use human_money_core::models::voucher::{
    Transaction, TrapData, ValueDefinition, Voucher, VoucherSignature,
};
use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;
use human_money_core::services::bundle_processor::create_and_encrypt_bundle_with_sync_locks;
use human_money_core::services::conflict_manager;
use human_money_core::services::crypto::{
    create_user_id, decode_bs58_fixed, generate_ed25519_keypair_for_tests,
};
use human_money_core::services::dynamic_policy_engine::{DynamicPolicyEngine, PolicyEngineError};
use human_money_core::services::l2_causality::create_output_proof;
use human_money_core::services::l2_gateway;
use human_money_core::services::trap_manager::{sst_encoded_parts, sst_scalar};
use human_money_core::services::utils::set_mock_time;
use human_money_core::services::voucher_validation::{
    validate_voucher_against_standard, verify_transaction_basics,
};
use human_money_core::storage::seal_service::SealService;
use human_money_core::storage::{AuthMethod, FileStorage, SecondaryScope, WalletLockGuard};
use human_money_core::test_utils::{
    ACTORS, REGULAR_TEST_STANDARD, create_guarantor_signature_data,
    create_voucher_for_manipulation, derive_holder_key, setup_service_with_profile,
};
use human_money_core::wallet::L2TransferMode;
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use human_money_core::{
    Error, MnemonicLanguage, NewVoucherData, StorageError, UserIdentity, VoucherCoreError, Wallet,
};
use humoco_proto::{AnchorAuthority, NominatedBy, derive_bucket, derive_slot, encode_quarter};
use std::collections::{BTreeMap, HashMap};
use tempfile::tempdir;

fn test_identity(signing_key: ed25519_dalek::SigningKey, prefix: Option<&str>) -> UserIdentity {
    let public_key = signing_key.verifying_key();
    let user_id = human_money_core::services::crypto::create_user_id(&public_key, prefix).unwrap();
    UserIdentity {
        user_id,
        signing_key,
        public_key,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    }
}

#[test]
fn s02_r1_sst_scalar_matches_encoded_parts_hash_deterministically() {
    use sha2::{Digest, Sha512};
    let tag = b"HMC_TEST_STREAM_TAG";
    let parts: &[&[u8]] = &[b"alpha", b"", b"0123456789abcdef0123456789abcdef"];
    let wide: [u8; 64] = Sha512::digest(sst_encoded_parts(tag, parts)).into();
    assert_eq!(
        sst_scalar(tag, parts),
        curve25519_dalek::scalar::Scalar::from_bytes_mod_order_wide(&wide),
        "Streaming sst_scalar must remain bit-identical to SHA-512 wide reduction over sst_encoded_parts"
    );
}

#[test]
fn s02_r2_detached_signature_rejects_mixed_case_and_whitespace_roles() {
    let (_pk, sk) = generate_ed25519_keypair_for_tests(None);
    let signer = test_identity(sk, None);

    // Positive baseline: canonical lowercase trimmed role passes sign & validate.
    let valid_sig = DetachedSignature::new(VoucherSignature {
        voucher_id: "v-1".into(),
        signature_id: String::new(),
        signer_id: signer.user_id.clone(),
        signature: String::new(),
        role: "guarantor".to_string(),
        signature_time: "2026-11-22T00:00:00Z".into(),
        details: None,
        statement: None,
    })
    .complete_and_sign(&signer, None, "v-1", "init-1")
    .expect("canonical lowercase role 'guarantor' must sign cleanly");
    valid_sig
        .validate("init-1")
        .expect("canonical lowercase role 'guarantor' must validate cleanly");

    for bad_role in [
        "Creator",
        "CREATOR",
        " creator ",
        " guarantor ",
        "guarantor\t",
    ] {
        let sig_obj = DetachedSignature::new(VoucherSignature {
            voucher_id: "v-1".into(),
            signature_id: String::new(),
            signer_id: signer.user_id.clone(),
            signature: String::new(),
            role: bad_role.to_string(),
            signature_time: "2026-11-22T00:00:00Z".into(),
            details: None,
            statement: None,
        });
        let sign_res = sig_obj
            .clone()
            .complete_and_sign(&signer, None, "v-1", "init-1");
        assert!(
            matches!(
                sign_res,
                Err(VoucherCoreError::MismatchedSignatureData(ref m))
                    if m.contains("non-'creator' role")
            ),
            "DetachedSignature::complete_and_sign must reject invalid role {:?} with MismatchedSignatureData, got {:?}",
            bad_role,
            sign_res
        );
        let val_res = sig_obj.validate("init-1");
        assert!(
            matches!(
                val_res,
                Err(VoucherCoreError::MismatchedSignatureData(ref m))
                    if m.contains("non-'creator' role")
            ),
            "DetachedSignature::validate must reject invalid role {:?} with MismatchedSignatureData, got {:?}",
            bad_role,
            val_res
        );
    }
}

#[test]
fn s03_r1_cel_budget_blocks_backtick_comment_and_digit_raw_string_bypasses() {
    DynamicPolicyEngine::validate_cel_syntax("true || ((((true))))")
        .expect("baseline valid CEL within nesting budget must pass");

    // Depth 9 stays safely below parser SIGABRT cliff (>12) while exceeding MAX_RULE_NESTING_DEPTH (8).
    let depth_9 = "(((((((((true)))))))))";

    // 1. Backtick identifier containing `//` must not swallow the rest of the line as a comment.
    let backtick_bypass = format!("has(Voucher.`a//`) || {depth_9}");
    let bt_res = DynamicPolicyEngine::validate_cel_syntax(&backtick_bypass);
    assert!(
        matches!(
            bt_res,
            Err(PolicyEngineError::CompilationError(ref m)) if m.contains("maximum nesting depth")
        ),
        "Backtick identifier with `//` must fail with nesting depth CompilationError, got {bt_res:?}"
    );

    // 2. Digit immediately before `r'\''` (`1r'\'`) is NUM_INT followed by raw string in CEL.g4.
    let digit_raw_bypass = format!("1r'\\' || {depth_9} || \"'\" == '\"'");
    let dr_res = DynamicPolicyEngine::validate_cel_syntax(&digit_raw_bypass);
    assert!(
        matches!(
            dr_res,
            Err(PolicyEngineError::CompilationError(ref m)) if m.contains("maximum nesting depth")
        ),
        "Digit-prefixed raw string must fail with nesting depth CompilationError, got {dr_res:?}"
    );
}

#[test]
fn s03_r2_validate_cel_syntax_enforces_static_ast_checks() {
    DynamicPolicyEngine::validate_cel_syntax("true || (1 + 2 == 3)")
        .expect("baseline valid CEL expression must pass validate_cel_syntax");

    let bytes_res = DynamicPolicyEngine::validate_cel_syntax("true || b'secret' == b'secret'");
    assert!(
        matches!(
            bytes_res,
            Err(PolicyEngineError::EvaluationError(ref m))
                if m.contains("Bytes literals are not supported")
        ),
        "Bytes literals inside dead branches must fail with Bytes literals EvaluationError, got {bytes_res:?}"
    );

    let unknown_fn_res = DynamicPolicyEngine::validate_cel_syntax("true || max(1, 2) == 2");
    assert!(
        matches!(
            unknown_fn_res,
            Err(PolicyEngineError::EvaluationError(ref m))
                if m.contains("unknown or unsupported CEL function: 'max'")
        ),
        "Unknown CEL functions inside dead branches must fail EvaluationError, got {unknown_fn_res:?}"
    );

    let deep_chain = format!("{}1 == 81", "1 + ".repeat(80));
    let chain_res = DynamicPolicyEngine::validate_cel_syntax(&deep_chain);
    assert!(
        matches!(
            chain_res,
            Err(PolicyEngineError::CompilationError(ref m))
                if m.contains("maximum operator count")
        ),
        "Unbracketed operator chains exceeding MAX_RULE_OPERATOR_TOKENS must fail CompilationError, got {chain_res:?}"
    );
}

#[test]
fn s03_r3_create_new_voucher_marks_missing_additional_signatures_incomplete() {
    let toml_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/test_data/standards/standard_required_signatures.toml");
    let std_toml = std::fs::read_to_string(&toml_path).unwrap();
    let (standard, standard_hash) = VoucherStandardDefinition::from_toml(&std_toml).unwrap();

    let alice = &ACTORS.alice;
    let (mut wallet, identity) = Wallet::new_from_mnemonic(
        &alice.mnemonic,
        alice.passphrase,
        alice.prefix,
        MnemonicLanguage::English,
        "dev-1".to_string(),
        false,
    )
    .unwrap();

    let res = wallet.create_new_voucher(
        &identity,
        &standard,
        &standard_hash,
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".into()),
            ..Default::default()
        },
    );
    let voucher = res.expect(
        "Creating a voucher under a standard requiring additional signatures must yield Incomplete, not Err(CountOutOfBounds)",
    );
    let local_id = Wallet::calculate_local_instance_id(&voucher, &alice.user_id).unwrap();
    let inst = wallet.get_voucher_instance(&local_id).unwrap();
    assert!(
        matches!(inst.status, VoucherStatus::Incomplete { .. }),
        "Expected Incomplete status, got {:?}",
        inst.status
    );
}

#[test]
fn s03_r4_verify_transaction_basics_rejects_init_with_sender_remaining_amount() {
    let mut voucher = create_voucher_for_manipulation(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(ACTORS.alice.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".into()),
            ..Default::default()
        },
        &REGULAR_TEST_STANDARD.0,
        &REGULAR_TEST_STANDARD.1,
        &ACTORS.alice.signing_key,
    );
    voucher.transactions[0].sender_remaining_amount = Some("50.00".into());

    let err = verify_transaction_basics(&voucher.transactions[0], &voucher, true).unwrap_err();
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::InvalidTransaction(_))
        ),
        "Expected InvalidTransaction for init with sender_remaining_amount, got {err:?}"
    );
}

fn freetaler_map() -> HashMap<String, String> {
    let toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let mut map = HashMap::new();
    map.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        toml,
    );
    map
}

fn setup_anchored_alice(
    dir: &std::path::Path,
    pw: &str,
) -> (
    AppService,
    Voucher,
    String,
    AnchorManifest,
    [u8; 32],
    [SigningKey; 3],
) {
    let (mut alice, _) = setup_service_with_profile(dir, &ACTORS.alice, "Alice", pw);
    let anchor_nonce = b"recheck-anchor-nonce";
    let seed =
        humoco_proto::derive_anchor_mig_seed(&ACTORS.alice.signing_key.to_bytes(), anchor_nonce)
            .unwrap();
    let creator_mig_pub = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let server_keys = [
        SigningKey::from_bytes(&[21; 32]),
        SigningKey::from_bytes(&[22; 32]),
        SigningKey::from_bytes(&[23; 32]),
    ];
    let g_mig_sk = SigningKey::from_bytes(&[88; 32]);
    let retain_q = encode_quarter(2035, 4).unwrap();
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            human_money_core::test_utils::signed_server_entry(
                "https://s1.example/sync.php",
                "https://s1.example/locks",
                &server_keys[0],
                server_keys[0].verifying_key().to_bytes(),
                NominatedBy::Creator,
            ),
            human_money_core::test_utils::signed_server_entry(
                "https://s2.example/sync.php",
                "https://s2.example/locks",
                &server_keys[1],
                server_keys[1].verifying_key().to_bytes(),
                NominatedBy::Cosigner(0),
            ),
            human_money_core::test_utils::signed_server_entry(
                "https://s3.example/sync.php",
                "https://s3.example/locks",
                &server_keys[2],
                server_keys[2].verifying_key().to_bytes(),
                NominatedBy::Cosigner(0),
            ),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub,
            cosigner_mig_pubs: vec![g_mig_sk.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let tickets: Vec<GenesisTicket> = server_keys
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
    alice
        .register_l2_anchor_template_with_nonce(
            manifest.clone(),
            tickets,
            Some(anchor_nonce),
            Some(pw),
        )
        .unwrap();
    let standards = freetaler_map();
    let toml = standards.values().next().unwrap();
    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let voucher = alice
        .create_new_voucher(
            toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "50.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P4Y".into()),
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
    let root_mig_sig = l2_gateway::sign_root_mig_auth(
        &SigningKey::from_bytes(&seed),
        &anchor_id,
        &root_slot,
        &gen_pub,
    );
    alice
        .register_l2_root_mig_sig(&init.t_id, root_mig_sig, Some(pw))
        .unwrap();
    let local_id = alice
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, v)| v.voucher.voucher_id == voucher.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();
    (alice, voucher, local_id, manifest, anchor_id, server_keys)
}

fn make_endorsed_victim_proof_entry(
    reporter: &UserIdentity,
    endorser: &UserIdentity,
    prev_b58: &str,
    txs: Vec<Transaction>,
) -> ProofStoreEntry {
    let ds_tag = txs
        .iter()
        .find_map(|tx| {
            tx.trap_data
                .as_ref()
                .map(|td| td.ds_tag.as_str())
                .filter(|s| human_money_core::services::crypto::decode_bs58_fixed::<32>(s, "ds").is_ok())
                .map(str::to_string)
        })
        .unwrap_or_else(|| prev_b58.to_string());
    let mut proof = conflict_manager::create_proof_of_double_spend(
        "ephemeral:dummy".into(),
        prev_b58.to_string(),
        ds_tag,
        txs,
        "2099-01-01T00:00:00Z".into(),
        reporter,
        false,
    )
    .unwrap();
    let endorsement = conflict_manager::create_and_sign_resolution_endorsement(
        &proof.proof_id,
        endorser,
        Some("foreign note".into()),
    )
    .unwrap();
    proof.resolutions = Some(vec![endorsement]);
    ProofStoreEntry {
        proof,
        local_override: false,
        local_note: None,
        conflict_role: ConflictRole::Victim,
    }
}

#[test]
fn s01_r1_assert_no_upstream_conflict_ignores_foreign_endorsements_and_checks_ds_tag() {
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let (mut wallet, _id) = Wallet::new_from_mnemonic(
        &alice.mnemonic,
        alice.passphrase,
        alice.prefix,
        MnemonicLanguage::English,
        "dev-1".to_string(),
        false,
    )
    .unwrap();

    let mut voucher = create_voucher_for_manipulation(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "50.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".into()),
            ..Default::default()
        },
        &REGULAR_TEST_STANDARD.0,
        &REGULAR_TEST_STANDARD.1,
        &alice.signing_key,
    );
    let prev_b58 = bs58::encode([0x11u8; 32]).into_string();
    voucher.transactions.push(Transaction {
        t_id: "tx-local-spend".into(),
        prev_hash: prev_b58.clone(),
        t_type: "transfer".into(),
        trap_data: Some(TrapData {
            ds_tag: "ds-tag-shared".into(),
            commitment_c: "c1".into(),
            trap_p: "p1".into(),
            sigma_c: "sc1".into(),
            sigma_z_x: "zx1".into(),
            sigma_z_h: "zh1".into(),
        }),
        ..Default::default()
    });

    // Positive baseline: no blocking Victim proof -> assert_no_upstream_conflict passes.
    wallet
        .assert_no_upstream_conflict(&voucher)
        .expect("baseline without blocking Victim proof must pass");

    // 1. Even with t_id direct match + foreign ResolutionEndorsement, local_override == false MUST block.
    let direct_entry = make_endorsed_victim_proof_entry(
        &alice.identity,
        &bob.identity,
        &prev_b58,
        vec![
            Transaction {
                t_id: "tx-local-spend".into(),
                prev_hash: prev_b58.clone(),
                t_type: "transfer".into(),
                ..Default::default()
            },
            Transaction {
                t_id: "tx-evil-fork".into(),
                prev_hash: prev_b58.clone(),
                t_type: "transfer".into(),
                ..Default::default()
            },
        ],
    );
    wallet
        .proof_store
        .proofs
        .insert(direct_entry.proof.proof_id.clone(), direct_entry);
    let direct_err = wallet.assert_no_upstream_conflict(&voucher);
    assert!(
        matches!(direct_err, Err(VoucherCoreError::VoucherInQuarantine)),
        "Foreign ResolutionEndorsement must fail with VoucherInQuarantine when local_override is false, got {direct_err:?}"
    );

    // 2. Sibling ds_tag overlap (without direct t_id overlap) MUST also block when local_override is false.
    let sibling_entry = make_endorsed_victim_proof_entry(
        &alice.identity,
        &bob.identity,
        &prev_b58,
        vec![
            Transaction {
                t_id: "tx-sibling-a".into(),
                prev_hash: prev_b58.clone(),
                t_type: "transfer".into(),
                trap_data: Some(TrapData {
                    ds_tag: "ds-tag-shared".into(),
                    commitment_c: "c2".into(),
                    trap_p: "p2".into(),
                    sigma_c: "sc2".into(),
                    sigma_z_x: "zx2".into(),
                    sigma_z_h: "zh2".into(),
                }),
                ..Default::default()
            },
            Transaction {
                t_id: "tx-sibling-b".into(),
                prev_hash: prev_b58.clone(),
                t_type: "transfer".into(),
                trap_data: Some(TrapData {
                    ds_tag: "ds-tag-shared".into(),
                    commitment_c: "c3".into(),
                    trap_p: "p3".into(),
                    sigma_c: "sc3".into(),
                    sigma_z_x: "zx3".into(),
                    sigma_z_h: "zh3".into(),
                }),
                ..Default::default()
            },
        ],
    );
    let sibling_id = sibling_entry.proof.proof_id.clone();
    wallet.proof_store.proofs.clear();
    wallet
        .proof_store
        .proofs
        .insert(sibling_id.clone(), sibling_entry);
    let sibling_err = wallet.assert_no_upstream_conflict(&voucher);
    assert!(
        matches!(sibling_err, Err(VoucherCoreError::VoucherInQuarantine)),
        "Sibling fork sharing ds_tag with Victim proof must fail with VoucherInQuarantine, got {sibling_err:?}"
    );

    // 3. Explicit local_override == true lifts the block.
    wallet
        .proof_store
        .proofs
        .get_mut(&sibling_id)
        .unwrap()
        .local_override = true;
    wallet
        .assert_no_upstream_conflict(&voucher)
        .expect("local_override=true must allow upstream spend");
}

fn build_competing_hop1_entry(
    voucher: &Voucher,
    alice_id: &str,
    recipient_id: &str,
) -> humoco_proto::LockEntry {
    let holder_key = derive_holder_key(voucher, &ACTORS.alice.signing_key);
    let (v_fork, _) = voucher
        .create_transaction(
            &REGULAR_TEST_STANDARD.0,
            alice_id,
            &ACTORS.alice.signing_key,
            &holder_key,
            recipient_id,
            "50.00",
            None,
        )
        .unwrap();
    let c_proof = create_output_proof(&v_fork, &holder_key).unwrap();
    let mut c_outputs = BTreeMap::new();
    c_outputs.insert(v_fork.transactions.last().unwrap().t_id.clone(), c_proof);
    l2_gateway::build_hop_lock_entry(&v_fork, 1, &c_outputs, None, 0).unwrap()
}

fn make_conflict_receipt(
    sk: &SigningKey,
    anchor_id: &[u8; 32],
    manifest: &AnchorManifest,
    competing_entry: &humoco_proto::LockEntry,
    nonce: [u8; 32],
    bucket_head: [u8; 32],
) -> LockReceipt {
    let lock_pub = sk.verifying_key().to_bytes();
    let mut r = LockReceipt {
        kind: LockReceiptKind::ConflictSeen,
        lock_pub,
        bucket: derive_bucket(anchor_id, &lock_pub),
        slot: competing_entry.slot,
        child_lock: competing_entry.child_lock,
        entry_hash: competing_entry.entry_hash().unwrap(),
        retain_until_quarter: manifest.retain_until_quarter,
        manifest_revision: manifest.revision,
        write_seq: 1,
        bucket_head,
        recipient_nonce: nonce,
        sig: [0; 64],
    };
    r.sig = sk.sign(&r.digest()).to_bytes();
    r
}

#[test]
fn s01_r2_genesis_competing_entry_builds_valid_fingerprint() {
    let dir = tempdir().unwrap();
    let pw = "pw-r2-gen";
    let (_alice, voucher, _local_a, manifest, anchor_id, _sk) =
        setup_anchored_alice(&dir.path().join("a"), pw);

    let nonce_bytes = decode_bs58_fixed::<16>(&voucher.voucher_nonce, "voucher_nonce").unwrap();
    let creator_prefix = human_money_core::services::crypto::get_prefix_from_user_id(
        voucher.creator_profile.id.as_deref().unwrap(),
    );
    let (genesis_secret, _) = human_money_core::services::crypto::derive_ephemeral_key_pair(
        &ACTORS.alice.signing_key,
        &nonce_bytes,
        "genesis",
        creator_prefix,
    )
    .unwrap();
    let ip = create_output_proof(&voucher, &genesis_secret)
        .expect("genesis output proof with real genesis_secret must succeed");
    let mut init_outputs = BTreeMap::new();
    init_outputs.insert(voucher.transactions[0].t_id.clone(), ip);

    let seed = humoco_proto::derive_anchor_mig_seed(
        &ACTORS.alice.signing_key.to_bytes(),
        b"recheck-anchor-nonce",
    )
    .unwrap();
    let ds_tag = decode_bs58_fixed::<32>(&voucher.transactions[0].t_id, "init").unwrap();
    let root_slot = derive_slot(&anchor_id, &ds_tag);
    let gen_pub = decode_bs58_fixed::<32>(
        voucher.transactions[0]
            .sender_ephemeral_pub
            .as_deref()
            .unwrap(),
        "gen_pub",
    )
    .unwrap();
    let init_rms = l2_gateway::sign_root_mig_auth(
        &SigningKey::from_bytes(&seed),
        &anchor_id,
        &root_slot,
        &gen_pub,
    );

    let gen_entry =
        l2_gateway::build_hop_lock_entry(&voucher, 0, &init_outputs, Some(init_rms), 0).unwrap();
    let gen_ds = l2_gateway::derive_challenge_tag_bytes(&voucher.transactions[0]).unwrap();

    // Passing the local genesis entry itself fails the child_lock uniqueness guard.
    let same_err = l2_gateway::verify_competing_entry_and_build_fingerprint(
        &anchor_id,
        &gen_ds,
        &gen_entry,
        &voucher,
        Some(&manifest.authority.creator_mig_pub),
        0,
    );
    assert!(
        matches!(
            same_err,
            Err(VoucherCoreError::Validation(ValidationError::SecurityViolation(ref m)))
                if m.contains("child_lock matches local transaction id")
        ),
        "identical genesis child_lock must fail with SecurityViolation, got {same_err:?}"
    );

    // #7a invariant: depth == 0 LockEntry with child_lock != ds_tag MUST be rejected fail-closed!
    let forged_child = [0xAB; 32];
    let del_str = voucher.transactions[0].deletable_at.as_deref().unwrap();
    let created_ms =
        human_money_core::services::utils::parse_timestamp_ms(&voucher.transactions[0].t_time)
            .unwrap();
    let del_ms = human_money_core::services::utils::parse_timestamp_ms(del_str).unwrap();
    let mut causal_proof = humoco_proto::causal::CausalOutputProof {
        anchor_id,
        slot: root_slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: forged_child,
        sender_pubkey: gen_pub,
        receiver_pubkey_hash: gen_entry.receiver_pubkey_hash,
        change_pubkey_hash: None,
        causal_sig: [0u8; 64],
    };
    causal_proof.causal_sig = genesis_secret
        .sign(&causal_proof.digest().unwrap())
        .to_bytes();
    let payload_hash = l2_gateway::calculate_l2_payload_hash_raw(
        "none",
        &bs58::encode(forged_child).into_string(),
        &forged_child,
        &gen_pub,
        "none",
        "none",
        "none",
        "none",
        "none",
        123,
        created_ms,
        Some(del_str),
        "",
    );
    let l2_sig = genesis_secret.sign(&payload_hash).to_bytes();
    let pt = l2_gateway::HopPlaintextPayload {
        is_genesis: true,
        l2_voucher_id: l2_gateway::extract_layer2_voucher_id_bytes(&voucher).unwrap(),
        commitment_c: [0u8; 32],
        trap_p: [0u8; 32],
        sigma_c: [0u8; 32],
        sigma_z_x: [0u8; 32],
        sigma_z_h: [0u8; 32],
        privacy_guard_hash: None,
        encrypted_timestamp: 123,
        created_at_ms: created_ms,
        deletable_at_ms: Some(del_ms),
        layer2_signature: l2_sig,
    };
    let encrypted_payload = l2_gateway::encrypt_hop_payload(
        &anchor_id,
        &gen_ds,
        &root_slot,
        &forged_child,
        &gen_pub,
        &pt,
    )
    .unwrap();
    let forged_gen_entry = humoco_proto::LockEntry {
        slot: root_slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: forged_child,
        sender_pubkey: gen_pub,
        receiver_pubkey_hash: gen_entry.receiver_pubkey_hash,
        change_pubkey_hash: None,
        causal_sig: causal_proof.causal_sig,
        root_mig_sig: Some(init_rms),
        encrypted_payload,
        pow_nonce: 0,
    };

    let forged_res = l2_gateway::verify_competing_entry_and_build_fingerprint(
        &anchor_id,
        &gen_ds,
        &forged_gen_entry,
        &voucher,
        Some(&manifest.authority.creator_mig_pub),
        0,
    );
    assert!(
        matches!(
            forged_res,
            Err(VoucherCoreError::Validation(ValidationError::SecurityViolation(ref m)))
                if m.contains("child_lock must match genesis init t_id")
        ),
        "forged depth == 0 entry with wrong child_lock must fail with SecurityViolation, got {forged_res:?}"
    );
}

#[test]
fn s01_r2_hop1_competing_entry_builds_valid_fingerprint() {
    let dir = tempdir().unwrap();
    let (_alice, voucher, _local_a, manifest, anchor_id, _sk) =
        setup_anchored_alice(&dir.path().join("a"), "pw-r2-hop1");

    let holder_key = derive_holder_key(&voucher, &ACTORS.alice.signing_key);
    let (v_bob, _) = voucher
        .create_transaction(
            &REGULAR_TEST_STANDARD.0,
            &ACTORS.alice.identity.user_id,
            &ACTORS.alice.signing_key,
            &holder_key,
            &ACTORS.bob.identity.user_id,
            "50.00",
            None,
        )
        .unwrap();
    let competing_hop1 = build_competing_hop1_entry(
        &voucher,
        &ACTORS.alice.identity.user_id,
        &ACTORS.charlie.identity.user_id,
    );
    let hop1_ds = l2_gateway::derive_challenge_tag_bytes(&v_bob.transactions[1]).unwrap();
    let fp = l2_gateway::verify_competing_entry_and_build_fingerprint(
        &anchor_id,
        &hop1_ds,
        &competing_hop1,
        &v_bob,
        Some(&manifest.authority.creator_mig_pub),
        0,
    )
    .expect("valid competing depth == 1 entry must build verified ConflictFingerprint");
    assert_eq!(fp.ds_tag, bs58::encode(hop1_ds).into_string());
    assert_eq!(
        fp.t_id,
        bs58::encode(competing_hop1.child_lock).into_string()
    );
    assert!(
        human_money_core::services::conflict_manager::verify_fingerprint_signature(&fp),
        "TransactionFingerprint built from competing entry must have valid signature"
    );
}

#[test]
fn s01_r2_l2_upstream_conflict_proof_roundtrips_peer_import_and_preserves_local_override() {
    human_money_core::set_signature_bypass(false);
    let dir = tempdir().unwrap();
    let pw = "pw-r2";
    let (mut alice, voucher, local_a, _manifest, _anchor_id, _sk) =
        setup_anchored_alice(&dir.path().join("a"), pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let (mut david, _) =
        setup_service_with_profile(&dir.path().join("d"), &ACTORS.david, "David", pw);
    let (mut eve, _) =
        setup_service_with_profile(&dir.path().join("e"), &ACTORS.reporter, "Eve", pw);

    let standards = freetaler_map();
    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let david_id = david.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let competing_entry = build_competing_hop1_entry(&voucher, &alice_id, &ACTORS.charlie.user_id);

    let bundle_bob = alice
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: bob_id,
                sources: vec![SourceTransfer {
                    local_instance_id: local_a,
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
            Some(pw),
            0,
        )
        .unwrap()
        .bundle_bytes;

    // Bob receives bundle, then forwards to David (so David holds indirect upstream conflict at hop 1).
    bob.receive_bundle(&bundle_bob, &standards, None, Some(pw), false)
        .unwrap();
    let bob_local_id = bob
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();
    let bundle_bd = bob
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: david_id,
                sources: vec![SourceTransfer {
                    local_instance_id: bob_local_id,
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
            Some(pw),
            0,
        )
        .unwrap()
        .bundle_bytes;

    // 1. Direct victim Bob records upstream conflict -> autonomous did:key extraction + peer import.
    assert!(
        bob.record_checkout_upstream_conflict(&bundle_bob, &competing_entry, 0, Some(pw))
            .unwrap()
    );
    let bob_conflicts = bob.list_conflicts().unwrap();
    assert_eq!(bob_conflicts.len(), 1);
    let direct_proof = bob
        .get_proof_of_double_spend(&bob_conflicts[0].proof_id)
        .unwrap();
    let expected_alice_did = create_user_id(&ACTORS.alice.public_key, None).unwrap();
    assert_eq!(direct_proof.offender_id, expected_alice_did);
    assert!(
        direct_proof
            .conflicting_transactions
            .iter()
            .any(|tx| tx.t_type == "gossip_soft_placeholder")
    );
    eve.import_proof(direct_proof.clone(), Some(pw))
        .expect("Peer Eve must import direct L2 upstream proof cleanly");
    assert!(matches!(
        eve.check_reputation(&alice_id).unwrap(),
        TrustStatus::KnownOffender(_)
    ));

    // Re-triggering same L2 conflict on Bob must preserve local_override and local_note.
    bob.set_conflict_local_override(
        &direct_proof.proof_id,
        true,
        Some("settled-offline".into()),
        Some(pw),
    )
    .unwrap();
    assert!(
        bob.record_checkout_upstream_conflict(&bundle_bob, &competing_entry, 0, Some(pw))
            .unwrap()
    );
    let after_override = bob.list_conflicts().unwrap();
    assert!(after_override[0].local_override);
    assert_eq!(
        after_override[0].local_note.as_deref(),
        Some("settled-offline")
    );

    // 2. Indirect victim David records upstream conflict at hop 1 -> autonomous did:key attribution.
    assert!(
        david
            .record_checkout_upstream_conflict(&bundle_bd, &competing_entry, 0, Some(pw))
            .unwrap()
    );
    let david_conflicts = david.list_conflicts().unwrap();
    let indirect_proof = david
        .get_proof_of_double_spend(&david_conflicts[0].proof_id)
        .unwrap();
    assert_eq!(
        indirect_proof.offender_id, expected_alice_did,
        "Indirect hop conflict must autonomously extract permanent did:key offender_id"
    );
    eve.import_proof(indirect_proof, Some(pw))
        .expect("Peer Eve must import indirect L2 upstream proof cleanly");
}

#[test]
fn s01_r3_record_intent_server_receipts_quarantines_full_transfer_and_upstream_conflict() {
    human_money_core::set_signature_bypass(false);
    let dir = tempdir().unwrap();
    let pw = "pw-r3";
    let (mut alice, voucher, local_a, manifest, anchor_id, server_keys) =
        setup_anchored_alice(&dir.path().join("a"), pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let (charlie, _) =
        setup_service_with_profile(&dir.path().join("c"), &ACTORS.charlie, "Charlie", pw);

    let standards = freetaler_map();
    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let charlie_id = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let competing_hop1_entry = build_competing_hop1_entry(&voucher, &alice_id, &charlie_id);

    let bundle_ab = alice
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: bob_id,
                sources: vec![SourceTransfer {
                    local_instance_id: local_a,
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
            Some(pw),
            0,
        )
        .unwrap()
        .bundle_bytes;

    // Bob receives bundle_ab, then makes a FULL transfer (50.00 of 50.00) to Charlie with DurableIntent.
    bob.receive_bundle(&bundle_ab, &standards, None, Some(pw), false)
        .unwrap();
    let bob_local_id = bob
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();
    let bob_send = bob
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: charlie_id,
                sources: vec![SourceTransfer {
                    local_instance_id: bob_local_id.clone(),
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
            Some(pw),
            0,
        )
        .unwrap();
    assert!(!bob_send.bundle_bytes.is_empty());
    let archived_id_exists = bob
        .with_wallet(|w| !w.voucher_store.vouchers.contains_key(&bob_local_id))
        .unwrap();
    assert!(archived_id_exists);

    let nonce = [0x42; 32];
    let conflict_receipt = make_conflict_receipt(
        &server_keys[0],
        &anchor_id,
        &manifest,
        &competing_hop1_entry,
        nonce,
        [0x33; 32],
    );

    let (term, _) = bob
        .record_intent_server_receipts(
            &bob_local_id,
            &nonce,
            &[conflict_receipt],
            Some(&competing_hop1_entry),
            0,
            1_760_000_100_000,
            Some(pw),
        )
        .unwrap();
    assert!(
        matches!(
            term,
            Some(IntentTerminalResolution::Conflicted {
                resolved_at_ms: 1_760_000_100_000,
                ..
            })
        ),
        "Expected Conflicted terminal resolution at resolved_at_ms=1_760_000_100_000, got {term:?}"
    );

    // 1. Full-transfer Archived instance MUST now be Quarantined.
    let any_quarantined = bob
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .values()
                .any(|v| matches!(v.status, VoucherStatus::Quarantined { .. }))
        })
        .unwrap();
    assert!(any_quarantined);

    // 2. Upstream hop 1 conflict MUST record ProofOfDoubleSpend and flag Alice as KnownOffender.
    assert!(matches!(
        bob.check_reputation(&alice_id).unwrap(),
        TrustStatus::KnownOffender(_)
    ));

    // 3. Same check via AppService::reconcile_voucher_hop_entry on a fresh wallet holding bundle_ab.
    let (mut bob2, _) = setup_service_with_profile(&dir.path().join("b2"), &ACTORS.bob, "Bob2", pw);
    bob2.receive_bundle(&bundle_ab, &standards, None, Some(pw), false)
        .unwrap();
    let bob2_id = bob2
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();
    bob2.reconcile_voucher_hop_entry(
        &bob2_id,
        1,
        ObservedSlotState::Entry(&competing_hop1_entry),
        Some(&manifest),
        0,
        Some(pw),
    )
    .unwrap();
    assert!(matches!(
        bob2.check_reputation(&alice_id).unwrap(),
        TrustStatus::KnownOffender(_)
    ));
}

#[test]
fn s01_r4_run_storage_cleanup_persists_atomically_and_login_cleanup_updates_seal() {
    let dir = tempdir().unwrap();
    let pw = "pw-r4-seal";
    let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "Alice", pw);
    let dev_a = svc.with_wallet(|w| w.local_instance_id.clone()).unwrap();
    svc.logout();

    // Seed an expired Archived voucher on disk with a valid WalletSeal so cleanup removes it.
    let profile_dir = dir.path().join(&prof.folder_name);
    {
        let mut storage = FileStorage::new(&profile_dir);
        let auth = AuthMethod::Password(pw);
        let (mut wallet, identity) = Wallet::load(&storage, &auth, dev_a.clone()).unwrap();
        let mut expired_v = create_voucher_for_manipulation(
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(ACTORS.alice.user_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "10.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P1Y".into()),
                ..Default::default()
            },
            &REGULAR_TEST_STANDARD.0,
            &REGULAR_TEST_STANDARD.1,
            &ACTORS.alice.signing_key,
        );
        expired_v.valid_until = "2020-01-01T00:00:00Z".into();
        wallet.add_voucher_instance("expired-arch".into(), expired_v, VoucherStatus::Archived);
        wallet.save(&mut storage, &identity, &auth).unwrap();
        SealService::persist_seal_for_wallet_state(&mut storage, &identity, &auth, &wallet)
            .unwrap();
    }

    // Subcase A: AppService::run_storage_cleanup persists removal atomically across logout/login.
    svc.login(&prof.folder_name, pw, false, dev_a.clone())
        .unwrap();
    let report = svc.run_storage_cleanup(Some(pw)).unwrap();
    assert!(report.archived_items_removed >= 1);
    svc.logout();

    svc.login(&prof.folder_name, pw, false, dev_a)
        .expect("Login after AppService::run_storage_cleanup must not detect rollback");
    let still_present = svc
        .with_wallet(|w| w.voucher_store.vouchers.contains_key("expired-arch"))
        .unwrap();
    assert!(
        !still_present,
        "AppService::run_storage_cleanup must persist removed items to disk"
    );
    svc.logout();

    // Subcase B: `login(..., cleanup_on_login = true, ...)` must update WalletSeal too.
    let dir_b = tempdir().unwrap();
    let (mut svc_b, prof_b) = setup_service_with_profile(dir_b.path(), &ACTORS.bob, "Bob", pw);
    let dev_b = svc_b.with_wallet(|w| w.local_instance_id.clone()).unwrap();
    svc_b.logout();
    let profile_dir_b = dir_b.path().join(&prof_b.folder_name);
    {
        let mut storage = FileStorage::new(&profile_dir_b);
        let auth = AuthMethod::Password(pw);
        let (mut wallet, identity) = Wallet::load(&storage, &auth, dev_b.clone()).unwrap();
        let mut expired_v = create_voucher_for_manipulation(
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(ACTORS.bob.user_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "10.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P1Y".into()),
                ..Default::default()
            },
            &REGULAR_TEST_STANDARD.0,
            &REGULAR_TEST_STANDARD.1,
            &ACTORS.bob.signing_key,
        );
        expired_v.valid_until = "2020-01-01T00:00:00Z".into();
        wallet.add_voucher_instance("expired-arch-b".into(), expired_v, VoucherStatus::Archived);
        wallet.save(&mut storage, &identity, &auth).unwrap();
        SealService::persist_seal_for_wallet_state(&mut storage, &identity, &auth, &wallet)
            .unwrap();
    }
    svc_b
        .login(&prof_b.folder_name, pw, true, dev_b.clone())
        .unwrap();
    svc_b.logout();
    svc_b
        .login(&prof_b.folder_name, pw, false, dev_b)
        .expect("Login after cleanup_on_login=true must not fail with StateRollbackDetected");
}

#[test]
fn s01_r5_get_proof_id_for_voucher_prioritizes_tx_id_over_recipient_id() {
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let (mut wallet, _id) = Wallet::new_from_mnemonic(
        &alice.mnemonic,
        alice.passphrase,
        alice.prefix,
        MnemonicLanguage::English,
        "dev-1".to_string(),
        false,
    )
    .unwrap();

    // 1. get_proof_id_for_voucher priority: Match 1 (t_id) must beat Match 4 (recipient_id).
    let mut v = create_voucher_for_manipulation(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".into()),
            ..Default::default()
        },
        &REGULAR_TEST_STANDARD.0,
        &REGULAR_TEST_STANDARD.1,
        &alice.signing_key,
    );
    v.transactions.push(Transaction {
        t_id: "tx-exact-match1".into(),
        prev_hash: "prev-m1".into(),
        t_type: "transfer".into(),
        recipient_id: bob.user_id.clone(),
        ..Default::default()
    });
    wallet.add_voucher_instance(
        "inst-prio".into(),
        v,
        VoucherStatus::Quarantined {
            reason: "test".into(),
        },
    );

    for salt in 0..8 {
        wallet.proof_store.proofs.clear();
        let weak_id = format!("weak-proof-{salt}");
        let strong_id = format!("strong-proof-{salt}");
        wallet.proof_store.proofs.insert(
            weak_id.clone(),
            ProofStoreEntry {
                proof: human_money_core::models::conflict::ProofOfDoubleSpend {
                    fingerprints: Vec::new(),
                    relay_evidence: None,
                    proof_id: weak_id,
                    offender_id: "ephemeral:w".into(),
                    fork_point_prev_hash: "other-prev".into(),
                    ds_tag: "ds-other".into(),
                    conflicting_transactions: vec![Transaction {
                        t_id: format!("unrelated-tx-{salt}"),
                        recipient_id: bob.user_id.clone(),
                        ..Default::default()
                    }],
                    deletable_at: "2099-01-01T00:00:00Z".into(),
                    reporter_id: alice.user_id.clone(),
                    report_timestamp: "2026-11-22T00:00:00Z".into(),
                    reporter_signature: String::new(),
                    affected_voucher_name: None,
                    voucher_standard_uuid: None,
                    resolutions: None,
                    non_redeemable_test_voucher: false,
                },
                local_override: false,
                local_note: None,
                conflict_role: ConflictRole::Witness,
            },
        );
        wallet.proof_store.proofs.insert(
            strong_id.clone(),
            ProofStoreEntry {
                proof: human_money_core::models::conflict::ProofOfDoubleSpend {
                    fingerprints: Vec::new(),
                    relay_evidence: None,
                    proof_id: strong_id.clone(),
                    offender_id: "ephemeral:s".into(),
                    fork_point_prev_hash: "prev-m1".into(),
                    ds_tag: "ds-m1".into(),
                    conflicting_transactions: vec![Transaction {
                        t_id: "tx-exact-match1".into(),
                        ..Default::default()
                    }],
                    deletable_at: "2099-01-01T00:00:00Z".into(),
                    reporter_id: alice.user_id.clone(),
                    report_timestamp: "2026-11-22T00:00:00Z".into(),
                    reporter_signature: String::new(),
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
        assert_eq!(
            wallet.get_proof_id_for_voucher("inst-prio").as_deref(),
            Some(strong_id.as_str()),
            "Match 1 (t_id) must beat Match 4 (recipient_id) regardless of HashMap order"
        );
    }
}

#[test]
fn s01_r5_phase2_cleanup_sorts_rfc3339_instants_without_collateral_equivocation_wipe() {
    let alice = &ACTORS.alice;
    let (mut wallet, _id) = Wallet::new_from_mnemonic(
        &alice.mnemonic,
        alice.passphrase,
        alice.prefix,
        MnemonicLanguage::English,
        "dev-r5-p2".to_string(),
        false,
    )
    .unwrap();

    // RFC3339 instant sorting: 2099-01-01T01:00:00+05:00 == 2098-12-31T20:00:00Z (older than Z instant).
    let fp_oldest_plus5 = TransactionFingerprint {
        ds_tag: "tag-tz".into(),
        t_id: "tid-tz".into(),
        encrypted_timestamp: 1,
        layer2_signature: String::new(),
        sender_ephemeral_pub: String::new(),
        deletable_at: "2099-01-01T01:00:00+05:00".into(),
        commitment_c: "c".into(),
        trap_p: "p".into(),
        sigma_c: "sc".into(),
        sigma_z_x: "zx".into(),
        sigma_z_h: "zh".into(),
        layer2_voucher_id: "vid".into(),
        privacy_guard_hash: String::new(),
        created_at_ms: 1,
    };
    let mut fp_equiv_1 = fp_oldest_plus5.clone();
    fp_equiv_1.ds_tag = "tag-eq".into();
    fp_equiv_1.t_id = "tid-fork-a".into();
    fp_equiv_1.deletable_at = "2099-01-01T00:00:00Z".into();

    let mut fp_equiv_2 = fp_equiv_1.clone();
    fp_equiv_2.t_id = "tid-fork-b".into();
    fp_equiv_2.deletable_at = "2099-02-01T00:00:00Z".into();

    wallet
        .known_fingerprints
        .local_history
        .insert("tag-tz".into(), vec![fp_oldest_plus5]);
    wallet
        .known_fingerprints
        .foreign_fingerprints
        .insert("tag-eq".into(), vec![fp_equiv_1, fp_equiv_2]);

    let report = wallet.run_storage_cleanup(Some(2), 5).unwrap();
    assert_eq!(report.limit_based_fingerprints_removed, 1);
    assert!(
        !wallet
            .known_fingerprints
            .local_history
            .contains_key("tag-tz"),
        "Chronologically oldest +05:00 instant must be evicted before later Z instant"
    );

    // Distinct-t_id conflict cleanup: evicting oldest must NOT wipe its sibling.
    wallet.known_fingerprints.local_history.clear();
    wallet.known_fingerprints.foreign_fingerprints.clear();
    let eq_old = TransactionFingerprint {
        ds_tag: "tag-eq2".into(),
        t_id: "tid-fork-old".into(),
        encrypted_timestamp: 1,
        layer2_signature: String::new(),
        sender_ephemeral_pub: String::new(),
        deletable_at: "2098-01-01T00:00:00Z".into(),
        commitment_c: "c".into(),
        trap_p: "p".into(),
        sigma_c: "sc".into(),
        sigma_z_x: "zx".into(),
        sigma_z_h: "zh".into(),
        layer2_voucher_id: "vid".into(),
        privacy_guard_hash: "guard-1".into(),
        created_at_ms: 1,
    };
    let mut eq_new = eq_old.clone();
    eq_new.t_id = "tid-fork-new".into();
    eq_new.deletable_at = "2099-06-01T00:00:00Z".into();
    let mut other = eq_old.clone();
    other.ds_tag = "tag-other".into();
    other.t_id = "tid-other".into();
    other.deletable_at = "2099-06-02T00:00:00Z".into();
    wallet
        .known_fingerprints
        .local_history
        .insert("tag-eq2".into(), vec![eq_old, eq_new]);
    wallet
        .known_fingerprints
        .local_history
        .insert("tag-other".into(), vec![other]);
    let report2 = wallet.run_storage_cleanup(Some(2), 5).unwrap();
    assert_eq!(
        report2.limit_based_fingerprints_removed, 1,
        "Evicting one conflicting fork entry must not collaterally wipe its sibling"
    );
    assert_eq!(
        wallet
            .known_fingerprints
            .local_history
            .get("tag-eq2")
            .map(|v| v.len()),
        Some(1)
    );
}

#[test]
fn s01_r6_minor_parity_and_access_mode() {
    let alice = &ACTORS.alice;
    let (mut wallet, _id) = Wallet::new_from_mnemonic(
        &alice.mnemonic,
        alice.passphrase,
        alice.prefix,
        MnemonicLanguage::English,
        "dev-r6".to_string(),
        false,
    )
    .unwrap();

    // 1. Extreme archive_grace_period_years must not overflow Duration::days multiplication.
    let extreme_res = wallet.run_storage_cleanup(None, i64::MAX);
    assert!(
        extreme_res.is_ok(),
        "Extreme archive_grace_period_years must saturate cleanly instead of panicking"
    );

    // 2. process_received_fingerprints with 0 vouchers and 1 quarantine pair uses max(1)*3 = 3.
    let dummy_fp = TransactionFingerprint {
        ds_tag: "d".into(),
        t_id: "t".into(),
        encrypted_timestamp: 1,
        layer2_signature: String::new(),
        sender_ephemeral_pub: String::new(),
        deletable_at: String::new(),
        commitment_c: "c".into(),
        trap_p: "p".into(),
        sigma_c: "sc".into(),
        sigma_z_x: "zx".into(),
        sigma_z_h: "zh".into(),
        layer2_voucher_id: "v".into(),
        privacy_guard_hash: String::new(),
        created_at_ms: 1,
    };
    let res = wallet.process_received_fingerprints(
        &TransactionBundleHeader::default(),
        &[],
        &[],
        &[[dummy_fp.clone(), dummy_fp]],
    );
    assert!(
        res.is_ok(),
        "process_received_fingerprints must admit up to 3 quarantine pairs even on 0-voucher gossip frames"
    );
}

// ===========================================================================
// Pass 2 Regression Tests (`S04`–`S06`, `S13-F2`, `S13-F4`)
// ===========================================================================

fn build_committee_for_pass2(
    creator_mig_pub: [u8; 32],
    server_keys: &[SigningKey; 3],
    retain_q: u16,
) -> (AnchorManifest, Vec<GenesisTicket>, [u8; 32]) {
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            human_money_core::test_utils::signed_server_entry(
                "https://s1.example/sync.php",
                "https://s1.example/locks",
                &server_keys[0],
                server_keys[0].verifying_key().to_bytes(),
                NominatedBy::Creator,
            ),
            human_money_core::test_utils::signed_server_entry(
                "https://s2.example/sync.php",
                "https://s2.example/locks",
                &server_keys[1],
                server_keys[1].verifying_key().to_bytes(),
                NominatedBy::Cosigner(0),
            ),
            human_money_core::test_utils::signed_server_entry(
                "https://s3.example/sync.php",
                "https://s3.example/locks",
                &server_keys[2],
                server_keys[2].verifying_key().to_bytes(),
                NominatedBy::Cosigner(0),
            ),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub,
            cosigner_mig_pubs: vec![SigningKey::from_bytes(&[99; 32]).verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let tickets = server_keys
        .iter()
        .map(|sk| {
            let mut ticket = GenesisTicket {
                anchor_id,
                retain_until_quarter: retain_q,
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

fn memory_wallet(user: &human_money_core::test_utils::TestUser) -> Wallet {
    Wallet::new_from_mnemonic(
        &user.mnemonic,
        user.passphrase,
        user.prefix,
        MnemonicLanguage::English,
        format!("dev-{}", user.user_id),
        false,
    )
    .unwrap()
    .0
}

fn setup_anchored_alice_and_send_to_bob(
    standard: &VoucherStandardDefinition,
    std_hash: &str,
    standards_map: &HashMap<String, VoucherStandardDefinition>,
    manifest: &AnchorManifest,
    tickets: &[GenesisTicket],
    anchor_id: [u8; 32],
    mig_sk: &SigningKey,
) -> Vec<u8> {
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let anchor_hex = hex::encode(anchor_id);
    let v = Voucher::create(
        &alice.identity,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "30.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            layer2_anchor: Some(anchor_id),
            ..Default::default()
        },
    )
    .unwrap();
    let init = &v.transactions[0];
    let root_slot = derive_slot(
        &anchor_id,
        &l2_gateway::derive_challenge_tag_bytes(init).unwrap(),
    );
    let gen_pub: [u8; 32] = bs58::decode(init.sender_ephemeral_pub.as_deref().unwrap())
        .into_vec()
        .unwrap()
        .try_into()
        .unwrap();
    let rms = l2_gateway::sign_root_mig_auth(mig_sk, &anchor_id, &root_slot, &gen_pub);

    let mut alice_w = memory_wallet(alice);
    alice_w
        .profile
        .l2_anchor_manifests
        .insert(anchor_hex.clone(), manifest.clone());
    alice_w
        .profile
        .l2_genesis_tickets
        .insert(anchor_hex, vec![tickets[1].clone()]);
    alice_w
        .profile
        .l2_root_mig_sigs
        .insert(init.t_id.clone(), hex::encode(rms));
    let lid = format!("a-{}", v.voucher_id);
    alice_w.add_voucher_instance(lid.clone(), v, VoucherStatus::Active);

    alice_w
        .execute_multi_transfer_and_bundle(
            &alice.identity,
            standards_map,
            MultiTransferRequest {
                recipient_id: bob.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: lid,
                    amount_to_send: "30.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .unwrap()
        .bundle_bytes
}

#[test]
fn s04_r1_bundle_l2_sidecar_staging_ticket_committee_check_and_non_destructive_merge() {
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let (standard, std_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let mut standards_map = HashMap::new();
    standards_map.insert(standard.immutable.identity.uuid.clone(), standard.clone());

    let mig_sk = SigningKey::from_bytes(&[41; 32]);
    let srv_keys = [
        SigningKey::from_bytes(&[51; 32]),
        SigningKey::from_bytes(&[52; 32]),
        SigningKey::from_bytes(&[53; 32]),
    ];
    let retain_q = encode_quarter(2035, 4).unwrap();
    let (manifest, tickets, anchor_id) =
        build_committee_for_pass2(mig_sk.verifying_key().to_bytes(), &srv_keys, retain_q);
    let anchor_hex = hex::encode(anchor_id);

    // (a) Empty-voucher bundle must NOT smuggle anchor_manifests / tickets into receiver profile.
    let mut manifests_a = BTreeMap::new();
    manifests_a.insert(anchor_hex.clone(), manifest.clone());
    let (empty_v_bytes, _) = create_and_encrypt_bundle_with_sync_locks(
        &alice.identity,
        Vec::new(),
        &bob.user_id,
        None,
        Vec::new(),
        Vec::new(),
        None,
        BTreeMap::new(),
        manifests_a,
        vec![tickets[0].clone()],
        BTreeMap::new(),
        Vec::new(),
        None,
        None,
    )
    .unwrap();
    let mut bob_empty = memory_wallet(bob);
    let err_empty = bob_empty
        .process_encrypted_transaction_bundle(&bob.identity, &empty_v_bytes, None, &standards_map)
        .expect_err("0-voucher bundle carrying L2 voucher sidecars must fail closed");
    assert!(matches!(
        err_empty,
        VoucherCoreError::Validation(ValidationError::SecurityViolation(_))
    ));
    assert!(
        bob_empty.profile.l2_anchor_manifests.is_empty(),
        "Rejected 0-voucher bundle must leave l2_anchor_manifests empty"
    );

    let sent_bundle_bytes = setup_anchored_alice_and_send_to_bob(
        standard,
        std_hash,
        &standards_map,
        &manifest,
        &tickets,
        anchor_id,
        &mig_sk,
    );

    // (b) GenesisTicket from non-committee key must NOT be admitted even if self-signed.
    let rogue_sk = SigningKey::from_bytes(&[0x88; 32]);
    let rogue_pub = rogue_sk.verifying_key().to_bytes();
    let mut rogue_ticket = GenesisTicket {
        anchor_id,
        retain_until_quarter: retain_q,
        issued_at: 1_760_000_001,
        lock_pub: rogue_pub,
        bound_root_slot: None,
        sig: [0; 64],
    };
    rogue_ticket.sig = rogue_sk.sign(&rogue_ticket.digest()).to_bytes();
    let opened = human_money_core::services::bundle_processor::open_and_verify_bundle(
        &bob.identity,
        &sent_bundle_bytes,
    )
    .unwrap();
    let (bundle_with_rogue, _) = create_and_encrypt_bundle_with_sync_locks(
        &alice.identity,
        opened.vouchers,
        &bob.user_id,
        None,
        Vec::new(),
        Vec::new(),
        None,
        opened.causal_outputs,
        opened.anchor_manifests,
        vec![tickets[1].clone(), rogue_ticket],
        opened.root_mig_sigs,
        opened.quorum_certificates,
        None,
        None,
    )
    .unwrap();

    // (c) Pre-seed tickets[0]; receiving bundle carrying tickets[1] MUST preserve tickets[0] and reject rogue_ticket.
    let mut bob_w = memory_wallet(bob);
    bob_w
        .profile
        .l2_genesis_tickets
        .insert(anchor_hex.clone(), vec![tickets[0].clone()]);
    bob_w
        .process_encrypted_transaction_bundle(
            &bob.identity,
            &bundle_with_rogue,
            None,
            &standards_map,
        )
        .unwrap();
    let stored_tickets = &bob_w.profile.l2_genesis_tickets[&anchor_hex];
    assert!(
        !stored_tickets.iter().any(|t| t.lock_pub == rogue_pub),
        "Non-committee GenesisTicket must never be admitted into l2_genesis_tickets"
    );
    assert!(
        stored_tickets
            .iter()
            .any(|t| t.lock_pub == tickets[0].lock_pub)
            && stored_tickets
                .iter()
                .any(|t| t.lock_pub == tickets[1].lock_pub),
        "Existing GenesisTickets must merge cleanly instead of being overwritten by a subset bundle"
    );
}

#[test]
fn s04_r2_outbound_bundle_filters_and_deduplicates_qcs_by_voucher_slots() {
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let (standard, std_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);

    let mig_sk = SigningKey::from_bytes(&[61; 32]);
    let srv_keys = [
        SigningKey::from_bytes(&[62; 32]),
        SigningKey::from_bytes(&[63; 32]),
        SigningKey::from_bytes(&[64; 32]),
    ];
    let retain_q = encode_quarter(2035, 4).unwrap();
    let (manifest, tickets, anchor_id) =
        build_committee_for_pass2(mig_sk.verifying_key().to_bytes(), &srv_keys, retain_q);
    let anchor_hex = hex::encode(anchor_id);

    let v1 = Voucher::create(
        &alice.identity,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "20.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            layer2_anchor: Some(anchor_id),
            ..Default::default()
        },
    )
    .unwrap();
    let v1_init = &v1.transactions[0];
    let v1_slot = derive_slot(
        &anchor_id,
        &l2_gateway::derive_challenge_tag_bytes(v1_init).unwrap(),
    );
    let foreign_slot = [0xFE; 32];
    let child_lock = [0x12; 32];
    let make_qc = |slot: [u8; 32]| {
        let receipts = srv_keys[..2]
            .iter()
            .map(|sk| {
                let lock_pub = sk.verifying_key().to_bytes();
                let mut r = LockReceipt {
                    kind: LockReceiptKind::FirstWrite,
                    lock_pub,
                    bucket: derive_bucket(&anchor_id, &lock_pub),
                    slot,
                    child_lock,
                    entry_hash: [0x22; 32],
                    retain_until_quarter: retain_q,
                    manifest_revision: 1,
                    write_seq: 1,
                    bucket_head: [0x33; 32],
                    recipient_nonce: [0x44; 32],
                    sig: [0; 64],
                };
                r.sig = sk.sign(&r.digest()).to_bytes();
                r
            })
            .collect();
        QuorumCertificate {
            slot,
            child_lock,
            receipts,
        }
    };

    let qc_valid = make_qc(v1_slot);
    let qc_foreign_branch = make_qc(foreign_slot);

    let mut alice_w = memory_wallet(alice);
    alice_w
        .profile
        .l2_anchor_manifests
        .insert(anchor_hex.clone(), manifest);
    alice_w
        .profile
        .l2_genesis_tickets
        .insert(anchor_hex, tickets);
    alice_w.profile.l2_quorum_certificates.insert(
        v1_init.t_id.clone(),
        vec![qc_valid.clone(), qc_valid, qc_foreign_branch],
    );

    let (bytes, _) = alice_w
        .create_and_encrypt_transaction_bundle_with_wot(
            &alice.identity,
            vec![v1],
            &bob.user_id,
            None,
            Vec::new(),
            Vec::new(),
            None,
            None,
            None,
        )
        .unwrap();
    let opened =
        human_money_core::services::bundle_processor::open_and_verify_bundle(&bob.identity, &bytes)
            .unwrap();
    assert_eq!(
        opened.quorum_certificates.len(),
        1,
        "Outbound bundle must filter out non-matching branch slots and deduplicate QCs"
    );
    assert_eq!(opened.quorum_certificates[0].slot, v1_slot);

    // Offline N=0 voucher must never emit root_mig_sigs or quorum_certificates.
    let v0 = Voucher::create(
        &alice.identity,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            layer2_anchor: None,
            ..Default::default()
        },
    )
    .unwrap();
    let v0_init_tid = v0.transactions[0].t_id.clone();
    alice_w
        .profile
        .l2_root_mig_sigs
        .insert(v0_init_tid.clone(), hex::encode([0xAA; 64]));
    alice_w
        .profile
        .l2_quorum_certificates
        .insert(v0_init_tid, vec![make_qc(v1_slot)]);
    let (v0_bytes, _) = alice_w
        .create_and_encrypt_transaction_bundle_with_wot(
            &alice.identity,
            vec![v0],
            &bob.user_id,
            None,
            Vec::new(),
            Vec::new(),
            None,
            None,
            None,
        )
        .unwrap();
    let opened_v0 = human_money_core::services::bundle_processor::open_and_verify_bundle(
        &bob.identity,
        &v0_bytes,
    )
    .unwrap();
    assert!(opened_v0.root_mig_sigs.is_empty());
    assert!(opened_v0.quorum_certificates.is_empty());
}

#[test]
fn s04_r3_guarantor_claim_locked_until_monotonic_split_claim_time_and_standard_name() {
    struct MockTimeResetGuard;
    impl Drop for MockTimeResetGuard {
        fn drop(&mut self) {
            set_mock_time(None);
        }
    }

    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let charlie = &ACTORS.charlie;
    let (standard, std_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);

    let make_guaranteed_voucher_for_charlie = |tx_time_str: &str| -> Voucher {
        set_mock_time(Some("2026-11-22T11:58:00.000000Z".to_string()));
        let _guard = MockTimeResetGuard;
        let mut v = Voucher::create(
            &alice.identity,
            standard,
            std_hash,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice.user_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100.00".into(),
                    unit: standard.immutable.blueprint.unit.clone(),
                    abbreviation: Some(standard.display_abbreviation().to_string()),
                    description: None,
                },
                validity_duration: Some("P2Y".into()),
                non_redeemable_test_voucher: true,
                layer2_anchor: None,
                ..Default::default()
            },
        )
        .unwrap();
        let det = create_guarantor_signature_data(&bob.identity, "1", &v.voucher_id);
        let details = det.signature.details.clone();
        let signed = det
            .complete_and_sign(
                &bob.identity,
                details,
                &v.voucher_id,
                &v.transactions[0].t_id,
            )
            .unwrap()
            .into_inner();
        v.signatures.push(signed);

        let init_key = derive_holder_key(&v, &alice.signing_key);
        set_mock_time(Some(tx_time_str.to_string()));
        let (v_charlie, _) = v
            .create_transaction(
                standard,
                &alice.user_id,
                &alice.signing_key,
                &init_key,
                &charlie.user_id,
                "100.00",
                Some(false),
            )
            .unwrap();
        v_charlie
    };

    // Subcase A: Future last_tx.t_time must fail with VoucherLockedUntil before splitting.
    let v_future = make_guaranteed_voucher_for_charlie("2026-11-22T12:10:00.000000Z");
    let mut charlie_future = memory_wallet(charlie);
    let lid_f = format!("fut-{}", v_future.voucher_id);
    charlie_future.add_voucher_instance(lid_f.clone(), v_future, VoucherStatus::Active);
    set_mock_time(Some("2026-11-22T12:00:00.000000Z".to_string()));
    let _future_guard = MockTimeResetGuard;
    let err_locked = charlie_future
        .execute_guarantor_claim(
            &charlie.identity,
            standard,
            &lid_f,
            &bob.user_id,
            "20.00",
            Some(false),
            None,
            L2TransferMode::Offline,
        )
        .expect_err("Future-dated voucher must be rejected by execute_guarantor_claim");
    assert!(
        matches!(err_locked, VoucherCoreError::VoucherLockedUntil { .. }),
        "Expected VoucherLockedUntil, got {err_locked:?}"
    );

    // Subcase B: Frozen clock during partial claim must advance claim t_time strictly > split t_time,
    //            and `display_standard_name` must format standard.name (not issuer_name).
    let _reset = MockTimeResetGuard;
    let v_ok = make_guaranteed_voucher_for_charlie("2026-11-22T11:59:00.000000Z");
    assert_ne!(
        standard.mutable.metadata.issuer_name,
        format!("TEST-{}", v_ok.voucher_standard.name),
        "Standard fixture must have distinct issuer_name to distinguish display_standard_name"
    );
    let v_ok_id = format!("ok-{}", v_ok.voucher_id);
    let mut charlie_ok = memory_wallet(charlie);
    charlie_ok.add_voucher_instance(v_ok_id.clone(), v_ok, VoucherStatus::Active);

    set_mock_time(Some("2026-11-22T12:00:00.000000Z".to_string()));
    let (res, _) = charlie_ok
        .execute_guarantor_claim(
            &charlie.identity,
            standard,
            &v_ok_id,
            &bob.user_id,
            "20.00",
            Some(false),
            None,
            L2TransferMode::Offline,
        )
        .unwrap();
    set_mock_time(None);

    let opened = human_money_core::services::bundle_processor::open_and_verify_bundle(
        &bob.identity,
        &res.bundle_bytes,
    )
    .unwrap();
    let claimed_v = &opened.vouchers[0];
    validate_voucher_against_standard(claimed_v, standard).expect(
        "Partial claim executed under same timestamp must produce strictly monotonic split->claim t_time",
    );
    assert_eq!(
        res.involved_sources_details[0].display_standard_name,
        format!("TEST-{}", claimed_v.voucher_standard.name),
        "display_standard_name must use voucher_standard.name with BFF formatting, not issuer_name"
    );
}

#[test]
fn s04_r4_multi_transfer_canonical_recipient_and_deterministic_sig_attach() {
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let (standard, std_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let mut standards_map = HashMap::new();
    standards_map.insert(standard.immutable.identity.uuid.clone(), standard.clone());

    // Subcase A: execute_multi_transfer_and_bundle parses ValidatedUserId on empty or valid sources
    let mut alice_w = memory_wallet(alice);
    let err_empty_bad_id = alice_w
        .execute_multi_transfer_and_bundle(
            &alice.identity,
            &standards_map,
            MultiTransferRequest {
                recipient_id: "invalid-not-a-did".into(),
                sources: vec![],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .expect_err("Malformed recipient_id with empty sources must fail ValidatedUserId::parse");
    assert!(
        !matches!(err_empty_bad_id, VoucherCoreError::VoucherNotFound(_)),
        "Expected invalid user_id error, got {err_empty_bad_id:?}"
    );
    let v_valid = Voucher::create(
        &alice.identity,
        standard,
        std_hash,
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "10.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".into()),
            ..Default::default()
        },
    )
    .unwrap();
    alice_w.add_voucher_instance("valid-src".into(), v_valid, VoucherStatus::Active);
    let err_bad_id = alice_w
        .execute_multi_transfer_and_bundle(
            &alice.identity,
            &standards_map,
            MultiTransferRequest {
                recipient_id: "invalid-not-a-did".into(),
                sources: vec![SourceTransfer {
                    local_instance_id: "valid-src".into(),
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
        .expect_err(
            "Malformed recipient_id with valid active source must fail ValidatedUserId::parse",
        );
    assert!(
        !matches!(err_bad_id, VoucherCoreError::VoucherNotFound(_)),
        "Expected invalid user_id error, got {err_bad_id:?}"
    );
    let canonical_alt_bob = create_user_id(&bob.public_key, Some("alt")).unwrap();
    alice_w
        .execute_multi_transfer_and_bundle(
            &alice.identity,
            &standards_map,
            MultiTransferRequest {
                recipient_id: canonical_alt_bob,
                sources: vec![SourceTransfer {
                    local_instance_id: "valid-src".into(),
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
        .expect("Valid canonical alt-prefix recipient_id must succeed");

    // Subcase B: process_and_attach_signature must deterministically pick Incomplete over Archived even when Archived has empty transactions
    let v_incomplete = Voucher::create(
        &alice.identity,
        standard,
        std_hash,
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "50.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".into()),
            layer2_anchor: None,
            ..Default::default()
        },
    )
    .unwrap();
    let det_sig = DetachedSignature::new(VoucherSignature {
        voucher_id: v_incomplete.voucher_id.clone(),
        signature_id: String::new(),
        signer_id: bob.user_id.clone(),
        signature: String::new(),
        role: "additional".to_string(),
        signature_time: "2026-11-22T00:00:00Z".into(),
        details: None,
        statement: None,
    })
    .complete_and_sign(
        &bob.identity,
        None,
        &v_incomplete.voucher_id,
        &v_incomplete.transactions[0].t_id,
    )
    .unwrap();
    let container = SecureContainer::seal(
        &bob.identity,
        &ContainerConfig::TargetDid(alice.user_id.clone(), PrivacyMode::TrialDecryption),
        serde_json::to_vec(&det_sig).unwrap().as_slice(),
        PayloadType::DetachedSignature,
    )
    .unwrap();
    let container_bytes = serde_json::to_vec(&container).unwrap();

    for i in 0..10usize {
        let mut w = memory_wallet(alice);
        let mut empty_arch = v_incomplete.clone();
        empty_arch.transactions.clear();
        w.add_voucher_instance(format!("000-arch-{i}"), empty_arch, VoucherStatus::Archived);
        w.add_voucher_instance(
            format!("999-inc-{i}"),
            v_incomplete.clone(),
            VoucherStatus::Incomplete {
                reasons: vec![
                    human_money_core::wallet::instance::ValidationFailureReason::AdditionalSignatureCountLow {
                        required: 1,
                        current: 0,
                    },
                ],
            },
        );
        let updated = w
            .process_and_attach_signature(&alice.identity, &container_bytes, None)
            .expect("Must deterministically select Incomplete branch before validating init_t_id");
        assert_eq!(updated, format!("999-inc-{i}"));
    }
}

#[test]
fn s05_r1_companion_blob_encrypted_size_and_snapshot_budget_enforced_pre_commit() {
    let dir = tempdir().unwrap();
    let pw = "pw-s05-r1";
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let mut standards = HashMap::new();
    standards.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        toml.clone(),
    );

    let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let _v = alice
        .create_new_voucher(
            &toml,
            NewVoucherData {
                nominal_value: ValueDefinition {
                    amount: "20.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P1Y".into()),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let alice_lid = alice
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();
    let sent = alice
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: bob_id,
                sources: vec![SourceTransfer {
                    local_instance_id: alice_lid,
                    amount_to_send: "20.00".into(),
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
        .unwrap();

    // (a) Plaintext <= 16 MiB, but plaintext + 28B AEAD overhead > 16 MiB must reject & roll back cleanly.
    let err_one = bob
        .receive_bundle_with_companions(
            &sent.bundle_bytes,
            &standards,
            None,
            Some(pw),
            false,
            None,
            |_, _| {
                Ok(vec![(
                    "too_big_aead".into(),
                    vec![0x11u8; 16 * 1024 * 1024 - 10],
                )])
            },
        )
        .expect_err(
            "Companion blob exceeding 16 MiB after AEAD overhead must be rejected pre-commit",
        );
    assert!(matches!(err_one, Error::Storage(_)), "got {err_one:?}");
    bob.run_storage_cleanup(Some(pw))
        .expect("Wallet must remain usable (not bricked) after companion budget rejection");

    // (b) Cumulative multi-blob companion total == 16 MiB plaintext (+ existing wallet files > MAX_JOURNAL_BYTES/4)
    //     must also reject and roll back cleanly.
    let err_two = bob
        .receive_bundle_with_companions(
            &sent.bundle_bytes,
            &standards,
            None,
            Some(pw),
            false,
            None,
            |_, _| {
                Ok(vec![
                    ("half_a".into(), vec![0x22u8; 8 * 1024 * 1024]),
                    ("half_b".into(), vec![0x33u8; 8 * 1024 * 1024]),
                ])
            },
        )
        .expect_err("Cumulative snapshot exceeding MAX_JOURNAL_BYTES/4 must be rejected cleanly");
    assert!(matches!(err_two, Error::Storage(_)), "got {err_two:?}");
    bob.receive_bundle(&sent.bundle_bytes, &standards, None, Some(pw), false)
        .expect("Original bundle must still process normally after rollback");
}

#[test]
fn s05_r2_s05_r3_trial_decryption_skips_bad_base64_and_root_mig_sig_rejects_untrimmed_tid() {
    let dir = tempdir().unwrap();
    let pw = "pw-s05-r23";
    let (mut alice, _) =
        setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let bob = &ACTORS.bob;

    // (a) TrialDecryption with malformed base64 in an unrelated/first recipient entry
    let mut container = SecureContainer::seal(
        &alice.with_wallet_and_identity(|_, id| id.clone()).unwrap(),
        &ContainerConfig::TargetDid(bob.user_id.clone(), PrivacyMode::TrialDecryption),
        br#"{"hello":"world"}"#,
        PayloadType::Generic("test".into()),
    )
    .unwrap();
    container.recipients.insert(
        0,
        JweRecipient {
            header: None,
            encrypted_key: "!!!not-base64!!!".into(),
        },
    );
    let opened = container
        .open(Some(&bob.identity), None)
        .expect("TrialDecryption must skip recipient entries with malformed base64 encrypted_key");
    assert_eq!(opened, br#"{"hello":"world"}"#);

    // (b) register_l2_root_mig_sig rejects untrimmed init_t_id whitespace
    let err_ws = alice
        .register_l2_root_mig_sig(" tid-with-space ", [0x11; 64], Some(pw))
        .expect_err("Untrimmed whitespace in init_t_id must be rejected");
    assert!(matches!(
        err_ws,
        Error::Validation(ValidationError::InvalidTransaction(_))
    ));
}

#[cfg(unix)]
#[test]
fn s06_r1_s06_r2_s06_r3_storage_archive_backup_and_symlink_hardening() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempdir().unwrap();
    let pw = "pw-s06-r123";
    let (mut alice, prof_a) =
        setup_service_with_profile(&dir.path().join("alice"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) = setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", pw);

    // Create a voucher so events/ directory is created and included in backup.
    let toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let _ = alice
        .create_new_voucher(
            &toml,
            NewVoucherData {
                nominal_value: ValueDefinition {
                    amount: "50.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P1Y".into()),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();

    // (s06_r1) reconcile_rollback_with_diagnostics sets SyncStatus::PendingUpload (not Synced).
    let _report = alice
        .reconcile_rollback_with_diagnostics(&[], Some(7), Some(pw))
        .unwrap();
    let alice_profile_dir = dir.path().join("alice").join(&prof_a.folder_name);
    let seal_rec = FileStorage::new(&alice_profile_dir)
        .load_seal(&AuthMethod::Password(pw))
        .unwrap()
        .unwrap();
    assert_eq!(
        seal_rec.sync_status,
        SyncStatus::PendingUpload,
        "Local reconciled seal has not been uploaded to remote yet and must stay PendingUpload"
    );

    // (s06_r2) restore_backup enforces 0o700 permissions on restored wallet dir & events/ subdir.
    let diff = alice
        .create_differential_backup(None, BackupProtection::MnemonicOnly, Some(pw))
        .unwrap();
    let mnemonic = ACTORS.alice.mnemonic.clone();
    let outcome = bob
        .restore_backup(
            &diff.encrypted_manifest_bytes,
            &diff.put_blobs,
            BackupRestoreCredentials::Mnemonic {
                phrase: &mnemonic,
                passphrase: ACTORS.alice.passphrase,
                prefix: ACTORS.alice.prefix,
                language: MnemonicLanguage::English,
            },
            "restored-pw",
            "restored-dev".into(),
        )
        .unwrap();
    let restored_dir = dir.path().join("bob").join(&outcome.folder_name);
    let root_mode = std::fs::metadata(&restored_dir)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        root_mode, 0o700,
        "Restored wallet directory must have strict 0o700 permissions"
    );
    let restored_events = restored_dir.join("events");
    assert!(
        restored_events.exists(),
        "Restored backup must contain events/ directory after voucher issuance"
    );
    let ev_mode = std::fs::metadata(&restored_events)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        ev_mode, 0o700,
        "Restored events directory must have strict 0o700 permissions"
    );

    // (s06_r3) Symlinks in wallet root, events/ inside, events itself, and .wallet.transaction.lock fail closed.
    let symlink_path = alice_profile_dir.join("evil.enc");
    symlink(alice_profile_dir.join("profile.enc"), &symlink_path).unwrap();
    let err_root_sym = alice
        .check_integrity(Some(pw))
        .expect_err("Symlink inside wallet root must fail integrity check");
    assert!(matches!(
        err_root_sym,
        Error::Storage(StorageError::IntegrityViolation(_))
    ));
    std::fs::remove_file(&symlink_path).unwrap();

    // Plant a symlink inside events directory.
    let alice_events = alice_profile_dir.join("events");
    std::fs::create_dir_all(&alice_events).unwrap();
    let ev_sym = alice_events.join("stray_sym.json.enc");
    symlink("/etc/hosts", &ev_sym).unwrap();
    assert!(matches!(
        alice.check_integrity(Some(pw)),
        Err(Error::Storage(StorageError::IntegrityViolation(_)))
    ));
    assert!(matches!(
        alice.get_event_history(0, 10, Some(pw)),
        Err(Error::Storage(StorageError::IntegrityViolation(_)))
    ));
    std::fs::remove_file(&ev_sym).unwrap();

    // Symlink at `events` itself
    std::fs::remove_dir_all(&alice_events).unwrap();
    let decoys_dir = dir.path().join("decoys");
    std::fs::create_dir_all(&decoys_dir).unwrap();
    symlink(&decoys_dir, &alice_events).unwrap();
    assert!(matches!(
        alice.check_integrity(Some(pw)),
        Err(Error::Storage(StorageError::IntegrityViolation(_)))
    ));
    std::fs::remove_file(&alice_events).unwrap();

    // Symlink at `.wallet.transaction.lock`
    alice.logout();
    let tx_lock_path = alice_profile_dir.join(".wallet.transaction.lock");
    match std::fs::remove_file(&tx_lock_path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => panic!("Failed removing stale tx lock path: {e}"),
    }
    let target_file = dir.path().join("lock_target");
    std::fs::write(&target_file, b"").unwrap();
    symlink(&target_file, &tx_lock_path).unwrap();
    let err_tx_lock = WalletLockGuard::new(&FileStorage::new(&alice_profile_dir))
        .err()
        .expect("Symlink at .wallet.transaction.lock must be rejected fail-closed");
    assert!(
        matches!(err_tx_lock, StorageError::IntegrityViolation(_)),
        "Expected IntegrityViolation on symlinked .wallet.transaction.lock, got {err_tx_lock:?}"
    );
}

// ===========================================================================
// Approved Open Points & Planned Removals Regression Tests (`P1-OP-*`, `P2-OP-*`, `P1-REM-02`)
// ===========================================================================

mod open_points_and_removals {
    use super::*;
    use human_money_core::SigningRequestBundle;
    use human_money_core::error::AppError;
    use human_money_core::models::layer2_api::VoucherReconciliationResult;
    use human_money_core::models::voucher::{
        CONSOLIDATION_ZONE_THRESHOLD, MAX_PATH_DEPTH, Voucher,
    };
    use human_money_core::models::voucher_standard_definition::PrivacyMode as StdPrivacyMode;
    use human_money_core::models::wallet_event::WalletEventType;
    use human_money_core::services::bundle_processor::open_and_verify_bundle;
    use human_money_core::services::crypto::{get_hash, get_prefix_from_user_id};
    use human_money_core::services::utils::to_canonical_json;
    use human_money_core::test_utils::{
        create_custom_standard, make_signed_fingerprint, user_from_mnemonic_slow,
    };

    struct MockTimeResetGuard;
    impl Drop for MockTimeResetGuard {
        fn drop(&mut self) {
            set_mock_time(None);
        }
    }

    #[test]
    fn op_pass1_self_clone_conflict_stays_clean_and_keeps_detached_signing_unblocked() {
        human_money_core::set_signature_bypass(false);
        let dir = tempdir().unwrap();
        let pw = "pw-op1-op4";
        let (mut alice, voucher, local_a, manifest, anchor_id, server_keys) =
            setup_anchored_alice(&dir.path().join("a"), pw);
        let (bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
        let (charlie, _) =
            setup_service_with_profile(&dir.path().join("c"), &ACTORS.charlie, "Charlie", pw);

        let standards = freetaler_map();
        let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        let charlie_id = charlie
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();

        let competing_hop1_entry = build_competing_hop1_entry(&voucher, &alice_id, &charlie_id);

        // Alice sends 50.00 -> Bob using DurableIntent (keeping remaining 50.00 change).
        alice
            .create_transfer_bundle_with_l2_intents(
                MultiTransferRequest {
                    recipient_id: bob_id.clone(),
                    sources: vec![SourceTransfer {
                        local_instance_id: local_a,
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
                Some(pw),
                0,
            )
            .unwrap();
        let intent = alice
            .with_wallet(|w| w.profile.l2_send_intents.values().next().unwrap().clone())
            .unwrap();
        let nonce = [0x31; 32];
        let conf_r = make_conflict_receipt(
            &server_keys[0],
            &anchor_id,
            &manifest,
            &competing_hop1_entry,
            nonce,
            [0x22; 32],
        );

        // Clone wallet snapshot BEFORE recording receipt to test direct Wallet::reconcile_voucher_hop_entry too.
        let (mut direct_wallet, alice_identity) = (
            alice.get_wallet_for_test().unwrap().clone(),
            ACTORS.alice.identity.clone(),
        );
        let direct_lid = direct_wallet
            .voucher_store
            .vouchers
            .keys()
            .next()
            .unwrap()
            .clone();
        let hop_res = direct_wallet
            .reconcile_voucher_hop_entry(
                &alice_identity,
                &direct_lid,
                1,
                ObservedSlotState::Entry(&competing_hop1_entry),
                Some(&manifest),
                0,
            )
            .unwrap();
        assert!(matches!(
            hop_res,
            VoucherReconciliationResult::ConflictDetected { .. }
        ));
        assert_eq!(
            direct_wallet.check_reputation(&alice_id),
            TrustStatus::Clean,
            "P1-OP-01: direct reconcile_voucher_hop_entry on own-slot collision must not create self-accusing ProofOfDoubleSpend"
        );

        let (term, _) = alice
            .record_intent_server_receipts(
                &intent.local_instance_id,
                &nonce,
                &[conf_r],
                Some(&competing_hop1_entry),
                0,
                1_760_000_200_000,
                Some(pw),
            )
            .unwrap();
        assert!(
            matches!(
                term,
                Some(IntentTerminalResolution::Conflicted {
                    resolved_at_ms: 1_760_000_200_000,
                    ..
                })
            ),
            "Expected Conflicted terminal resolution at resolved_at_ms=1_760_000_200_000, got {term:?}"
        );
        assert_eq!(
            alice.check_reputation(&alice_id).unwrap(),
            TrustStatus::Clean,
            "P1-OP-01: own-slot L2 ConflictSeen must not mark own identity as KnownOffender"
        );

        // Self-signing detached guarantor signatures must stay unblocked after own-slot quarantine.
        let foreign_v = Voucher::create(
            &ACTORS.bob.identity,
            &REGULAR_TEST_STANDARD.0,
            &REGULAR_TEST_STANDARD.1,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(ACTORS.bob.identity.user_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "20.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                ..Default::default()
            },
        )
        .unwrap();
        alice
            .create_detached_signature_response_bundle(
                &foreign_v,
                "guarantor",
                None,
                None,
                ContainerConfig::TargetDid(
                    ACTORS.bob.identity.user_id.clone(),
                    PrivacyMode::TrialDecryption,
                ),
                Some(pw),
            )
            .expect("P1-OP-01: create_detached_signature_response_bundle must remain functional");
    }

    #[test]
    fn op_pass1_guarantor_claim_attaches_gossip_and_emits_transfer_sent() {
        human_money_core::set_signature_bypass(false);
        let mut guar_v = Voucher::create(
            &ACTORS.alice.identity,
            &REGULAR_TEST_STANDARD.0,
            &REGULAR_TEST_STANDARD.1,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(ACTORS.alice.user_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let det = create_guarantor_signature_data(&ACTORS.bob.identity, "1", &guar_v.voucher_id);
        let details = det.signature.details.clone();
        let signed = det
            .complete_and_sign(
                &ACTORS.bob.identity,
                details,
                &guar_v.voucher_id,
                &guar_v.transactions[0].t_id,
            )
            .unwrap()
            .into_inner();
        guar_v.signatures.push(signed);
        let guar_holder_key = derive_holder_key(&guar_v, &ACTORS.alice.signing_key);
        let (v_at_charlie, _) = guar_v
            .create_transaction(
                &REGULAR_TEST_STANDARD.0,
                &ACTORS.alice.user_id,
                &ACTORS.alice.signing_key,
                &guar_holder_key,
                &ACTORS.charlie.user_id,
                "100.00",
                Some(false),
            )
            .unwrap();
        let mut charlie_w = memory_wallet(&ACTORS.charlie);
        let claim_lid =
            Wallet::calculate_local_instance_id(&v_at_charlie, &ACTORS.charlie.user_id).unwrap();
        charlie_w.add_voucher_instance(claim_lid.clone(), v_at_charlie, VoucherStatus::Active);
        let gossip_fp = make_signed_fingerprint("gossip-tag-1", "gossip-tid-1", 1_760_000_000);
        charlie_w.active_gossip.direct_queue.push_back(
            human_money_core::models::conflict::DirectEntry {
                fingerprint: gossip_fp,
                sent_to: Vec::new(),
            },
        );

        let (claim_res, _) = charlie_w
            .execute_guarantor_claim(
                &ACTORS.charlie.identity,
                &REGULAR_TEST_STANDARD.0,
                &claim_lid,
                &ACTORS.bob.user_id,
                "40.00",
                Some(false),
                None,
                L2TransferMode::Offline,
            )
            .unwrap();
        let opened_claim = open_and_verify_bundle(&ACTORS.bob.identity, &claim_res.bundle_bytes)
            .expect("Bob must open claim bundle");
        assert!(
            !opened_claim.forwarded_fingerprints.is_empty(),
            "P1-OP-04(2): execute_guarantor_claim must attach 30/70 gossip fingerprints"
        );
        assert!(
            charlie_w
                .pending_events
                .iter()
                .any(|e| matches!(e.event_type, WalletEventType::TransferSent)),
            "P2-OP-03(1): execute_guarantor_claim must emit TransferSent event"
        );
    }

    #[test]
    fn op_signing_request_creator_id_and_detached_sig_outer_envelope() {
        human_money_core::set_signature_bypass(false);
        let dir = tempdir().unwrap();
        let pw = "pw-op7-p2op5";
        let (mut alice, _) =
            setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
        let (bob, _) = setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
        let toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
        let standards = freetaler_map();

        let created = alice
            .create_new_voucher(
                &toml,
                NewVoucherData {
                    nominal_value: ValueDefinition {
                        amount: "50.00".into(),
                        ..Default::default()
                    },
                    validity_duration: Some("P2Y".into()),
                    ..Default::default()
                },
                Some(pw),
            )
            .unwrap();

        let bob_slow = user_from_mnemonic_slow(
            &ACTORS.bob.mnemonic,
            ACTORS.bob.passphrase,
            ACTORS.bob.prefix,
        );

        // P1-OP-07: creator_profile.id == None must fail closed even if transactions[0].recipient_id is populated.
        let mut missing_creator_v = created.clone();
        missing_creator_v.creator_profile.id = None;
        let bad_req = SigningRequestBundle {
            voucher: missing_creator_v,
            anchor_manifest: None,
            anchor_delegations_json: None,
        };
        let bad_req_container = SecureContainer::seal(
            &ACTORS.alice.identity,
            &ContainerConfig::TargetDid(bob_slow.user_id.clone(), PrivacyMode::TrialDecryption),
            to_canonical_json(&bad_req).unwrap().as_bytes(),
            PayloadType::VoucherForSigning,
        )
        .unwrap();
        let err_missing_creator = bob
            .open_voucher_signing_request(&serde_json::to_vec(&bad_req_container).unwrap(), None)
            .expect_err("P1-OP-07: missing creator_profile.id must fail closed");
        assert!(
            err_missing_creator
                .to_string()
                .contains("missing creator identity"),
            "Unexpected error for missing creator_profile.id: {err_missing_creator}"
        );

        // P2-OP-05: process_and_attach_signature must require non-empty outer SecureContainer.signature signed by signer_id.
        let det_sig = DetachedSignature::new(VoucherSignature {
            voucher_id: created.voucher_id.clone(),
            signature_id: String::new(),
            signer_id: bob_slow.user_id.clone(),
            signature: String::new(),
            role: "additional".to_string(),
            signature_time: "2026-11-22T00:00:00Z".into(),
            details: None,
            statement: None,
        })
        .complete_and_sign(
            &bob_slow.identity,
            None,
            &created.voucher_id,
            &created.transactions[0].t_id,
        )
        .unwrap();

        // Subcase A: stripped outer signature
        let mut stripped = SecureContainer::seal(
            &bob_slow.identity,
            &ContainerConfig::TargetDid(ACTORS.alice.user_id.clone(), PrivacyMode::TrialDecryption),
            to_canonical_json(&det_sig).unwrap().as_bytes(),
            PayloadType::DetachedSignature,
        )
        .unwrap();
        stripped.signature = String::new();
        stripped.i = String::new();
        stripped.i = get_hash(to_canonical_json(&stripped).unwrap());
        let err_empty_sig = alice
            .process_and_attach_signature(
                &serde_json::to_vec(&stripped).unwrap(),
                &standards,
                None,
                Some(pw),
            )
            .expect_err("P2-OP-05: empty outer signature must be rejected");
        assert!(matches!(
            err_empty_sig,
            Error::Validation(ValidationError::InvalidContainerSignature)
        ));

        // Subcase B: outer container sealed by Charlie for Bob's DetachedSignature -> signer mismatch!
        let spoofed_outer = SecureContainer::seal(
            &ACTORS.charlie.identity,
            &ContainerConfig::TargetDid(ACTORS.alice.user_id.clone(), PrivacyMode::TrialDecryption),
            to_canonical_json(&det_sig).unwrap().as_bytes(),
            PayloadType::DetachedSignature,
        )
        .unwrap();
        let err_mismatch = alice
            .process_and_attach_signature(
                &serde_json::to_vec(&spoofed_outer).unwrap(),
                &standards,
                None,
                Some(pw),
            )
            .expect_err("P2-OP-05: outer envelope signature mismatch vs signer_id must fail");
        assert!(matches!(
            err_mismatch,
            Error::Validation(ValidationError::InvalidContainerSignature)
        ));
    }

    #[test]
    fn op_chain_limits_128_256_cel_and_draft_standard_invariants() {
        human_money_core::set_signature_bypass(false);

        assert_eq!(CONSOLIDATION_ZONE_THRESHOLD, 128);
        assert_eq!(MAX_PATH_DEPTH, 256);

        let full_txs: Vec<serde_json::Value> = (0..=MAX_PATH_DEPTH)
            .map(|i| serde_json::json!({ "amount": format!("{}", i + 1) }))
            .collect();
        assert_eq!(
            DynamicPolicyEngine::evaluate_rule(
                "Voucher.transactions.all(t, t.amount != '')",
                &serde_json::json!({ "transactions": full_txs }),
            ),
            Ok(true),
            "P1-OP-09: CEL comprehension over full MAX_PATH_DEPTH+1 (257) chain must succeed"
        );

        let mut draft_std = REGULAR_TEST_STANDARD.0.clone();
        draft_std.signature = None;
        let orig_issuer = draft_std.immutable.identity.issuer_id.clone();
        draft_std.immutable.identity.issuer_id.clear();
        draft_std.immutable.identity.uuid.clear();
        assert!(
            draft_std.validate_draft_invariants().is_ok(),
            "WIP draft with empty uuid & empty issuer_id must pass validate_draft_invariants"
        );

        let inv_empty_issuer = draft_std.validate_invariants();
        assert!(
            matches!(inv_empty_issuer, Err(Error::KeyOrId(_))),
            "Signed validate_invariants with empty issuer_id must fail with KeyOrId, got {inv_empty_issuer:?}"
        );
        draft_std.immutable.identity.issuer_id = orig_issuer;
        let inv_empty_uuid = draft_std.validate_invariants();
        assert!(
            matches!(
                inv_empty_uuid,
                Err(Error::Standard(StandardDefinitionError::InvalidFormat(ref m)))
                    if m.contains("standard uuid must not be empty")
            ),
            "Signed validate_invariants with empty uuid must fail with InvalidFormat, got {inv_empty_uuid:?}"
        );

        draft_std.immutable.identity.uuid = " bad uuid ".into();
        let bad_uuid_res = draft_std.validate_draft_invariants();
        assert!(
            matches!(
                bad_uuid_res,
                Err(Error::Standard(StandardDefinitionError::InvalidFormat(ref m)))
                    if m.contains("whitespace or control characters")
            ),
            "Whitespace uuid must fail validate_draft_invariants with InvalidFormat, got {bad_uuid_res:?}"
        );

        draft_std.immutable.identity.uuid = "draft-uuid".into();
        draft_std.immutable.custom_rules.insert(
            "bad".into(),
            human_money_core::models::voucher_standard_definition::DynamicRule {
                expression: "Voucher.unit <<<<< 'x'".into(),
                message: "bad cel".into(),
            },
        );
        let bad_cel_res = draft_std.validate_draft_invariants();
        assert!(
            matches!(
                bad_cel_res,
                Err(Error::Standard(StandardDefinitionError::InvalidFormat(ref m)))
                    if m.contains("invalid CEL syntax in custom rule 'bad'")
            ),
            "Invalid CEL syntax in custom_rules must fail validate_draft_invariants, got {bad_cel_res:?}"
        );
    }

    #[test]
    fn op_qc_bundle_scaling_and_public_partial_guarantor_claim() {
        human_money_core::set_signature_bypass(false);

        // P2-OP-02: QC bundle scaling per voucher (1 voucher max 257 QCs; 2 vouchers allow 300 <= 514)
        let dummy_qc = QuorumCertificate {
            slot: [1u8; 32],
            child_lock: [2u8; 32],
            receipts: Vec::new(),
        };
        let err_qc = create_and_encrypt_bundle_with_sync_locks(
            &ACTORS.alice.identity,
            vec![Voucher::default()],
            &ACTORS.bob.user_id,
            None,
            Vec::new(),
            Vec::new(),
            None,
            BTreeMap::new(),
            BTreeMap::new(),
            Vec::new(),
            BTreeMap::new(),
            vec![dummy_qc.clone(); MAX_PATH_DEPTH + 2],
            None,
            None,
        )
        .expect_err("1 voucher carrying > 257 QCs must be rejected");
        assert!(matches!(
            err_qc,
            VoucherCoreError::Validation(ValidationError::InvalidL2Proof)
        ));
        let ok_multi_qc = create_and_encrypt_bundle_with_sync_locks(
            &ACTORS.alice.identity,
            vec![Voucher::default(), Voucher::default()],
            &ACTORS.bob.user_id,
            None,
            Vec::new(),
            Vec::new(),
            None,
            BTreeMap::new(),
            BTreeMap::new(),
            Vec::new(),
            BTreeMap::new(),
            vec![dummy_qc; 300],
            None,
            None,
        );
        assert!(
            ok_multi_qc.is_ok(),
            "P2-OP-02: 2 vouchers carrying 300 QCs (<= 2 * 257) must succeed, got {:?}",
            ok_multi_qc.err()
        );

        // P2-OP-01: PrivacyMode::Public partial guarantor self-split + claim
        let (pub_std, pub_hash) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
            s.immutable.features.privacy_mode = StdPrivacyMode::Public;
            s.immutable.features.allow_partial_transfers = true;
            s.immutable.features.allowed_t_types = vec![
                "init".into(),
                "transfer".into(),
                "split".into(),
                "claim".into(),
                "redeem".into(),
            ];
            s.immutable.issuance.issuance_minimum_validity_duration = "P1M".into();
            s.immutable.issuance.validity_duration_range = vec!["P1M".into(), "P5Y".into()];
            s.immutable.custom_rules.clear();
        });
        let mut pub_v = Voucher::create(
            &ACTORS.alice.identity,
            &pub_std,
            &pub_hash,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(ACTORS.alice.user_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let det_pub = create_guarantor_signature_data(&ACTORS.bob.identity, "1", &pub_v.voucher_id);
        let det_pub_details = det_pub.signature.details.clone();
        pub_v.signatures.push(
            det_pub
                .complete_and_sign(
                    &ACTORS.bob.identity,
                    det_pub_details,
                    &pub_v.voucher_id,
                    &pub_v.transactions[0].t_id,
                )
                .unwrap()
                .into_inner(),
        );
        let pub_init_key = derive_holder_key(&pub_v, &ACTORS.alice.signing_key);
        let (pub_for_charlie, _) = pub_v
            .create_transaction(
                &pub_std,
                &ACTORS.alice.user_id,
                &ACTORS.alice.signing_key,
                &pub_init_key,
                &ACTORS.charlie.user_id,
                "100.00",
                Some(false),
            )
            .unwrap();
        let mut pub_charlie_w = memory_wallet(&ACTORS.charlie);
        let pub_lid =
            Wallet::calculate_local_instance_id(&pub_for_charlie, &ACTORS.charlie.user_id).unwrap();
        pub_charlie_w.add_voucher_instance(pub_lid.clone(), pub_for_charlie, VoucherStatus::Active);
        let (pub_claim, _) = pub_charlie_w
            .execute_guarantor_claim(
                &ACTORS.charlie.identity,
                &pub_std,
                &pub_lid,
                &ACTORS.bob.user_id,
                "30.00",
                Some(false),
                None,
                L2TransferMode::Offline,
            )
            .expect("P2-OP-01: Public partial guarantor claim must succeed");
        let opened_pub_claim =
            open_and_verify_bundle(&ACTORS.bob.identity, &pub_claim.bundle_bytes).unwrap();
        validate_voucher_against_standard(&opened_pub_claim.vouchers[0], &pub_std)
            .expect("P2-OP-01: Public partial guarantor claim voucher must pass full validation");
    }

    #[test]
    fn op_monotonic_frozen_clock_transfers_and_prefix_checksum_rejection() {
        human_money_core::set_signature_bypass(false);

        // P2-OP-03(2): Consecutive Wallet transfers under frozen clock advance strictly monotonically (+1ms)
        let _mock_guard = MockTimeResetGuard;
        set_mock_time(Some("2026-11-22T12:00:00.000000Z".to_string()));
        let v_mono = Voucher::create(
            &ACTORS.alice.identity,
            &REGULAR_TEST_STANDARD.0,
            &REGULAR_TEST_STANDARD.1,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(ACTORS.alice.user_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "50.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                ..Default::default()
            },
        )
        .unwrap();
        let mut alice_w = memory_wallet(&ACTORS.alice);
        let alice_lid =
            Wallet::calculate_local_instance_id(&v_mono, &ACTORS.alice.user_id).unwrap();
        alice_w.add_voucher_instance(alice_lid.clone(), v_mono, VoucherStatus::Active);
        let step1 = alice_w
            ._execute_single_transfer(
                &ACTORS.alice.identity,
                &REGULAR_TEST_STANDARD.0,
                &alice_lid,
                &ACTORS.bob.user_id,
                "50.00",
                Some(false),
                None,
                None,
            )
            .unwrap();
        validate_voucher_against_standard(&step1, &REGULAR_TEST_STANDARD.0).unwrap();
        assert!(
            step1.transactions[1].t_time > step1.transactions[0].t_time,
            "Transfer at identical frozen init timestamp must advance +1ms"
        );
        set_mock_time(Some(step1.transactions[1].t_time.clone()));
        let mut bob_w = memory_wallet(&ACTORS.bob);
        let bob_lid = Wallet::calculate_local_instance_id(&step1, &ACTORS.bob.user_id).unwrap();
        bob_w.add_voucher_instance(bob_lid.clone(), step1, VoucherStatus::Active);
        let step2 = bob_w
            ._execute_single_transfer(
                &ACTORS.bob.identity,
                &REGULAR_TEST_STANDARD.0,
                &bob_lid,
                &ACTORS.charlie.user_id,
                "50.00",
                Some(false),
                None,
                None,
            )
            .expect("Consecutive Wallet transfer at identical coarse clock tick must advance +1ms");
        validate_voucher_against_standard(&step2, &REGULAR_TEST_STANDARD.0).unwrap();
        assert!(step2.transactions[2].t_time > step2.transactions[1].t_time);
        drop(_mock_guard);

        // P1-REM-02: get_prefix_from_user_id rejects un-checksummed and multi-'@' inputs
        assert_eq!(
            get_prefix_from_user_id(&ACTORS.alice.user_id),
            ACTORS.alice.prefix
        );
        let pure_did = create_user_id(&ACTORS.alice.public_key, None).unwrap();
        assert_eq!(
            get_prefix_from_user_id(&format!("alice@{pure_did}")),
            None,
            "P1-REM-02: legacy un-checksummed prefix@did must return None"
        );
        assert_eq!(
            get_prefix_from_user_id(&format!("evil@{}", ACTORS.alice.user_id)),
            None,
            "P1-REM-02: multi-'@' user_id must return None"
        );
    }

    #[test]
    fn op_access_modes_daily_pay_and_receive_only_auth_gates() {
        human_money_core::set_signature_bypass(false);
        let dir = tempdir().unwrap();
        let pw = "pw-op4-auth";
        let (mut alice, prof_a) = setup_service_with_profile(
            &dir.path().join("a"),
            &ACTORS.alice,
            ACTORS.alice.prefix.unwrap_or("alice"),
            pw,
        );
        let bob_id = ACTORS.bob.user_id.clone();
        let toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();

        // P2-OP-04(1): DailyPay CAN call export_voucher_standard & seal_trust_container.
        alice
            .enable_secondary_auth(pw, "sec-daily", SecondaryScope::DailyPay)
            .unwrap();
        alice.logout();
        alice
            .login_with_secondary(&prof_a.folder_name, "sec-daily", false, "test-id".into())
            .unwrap();
        alice
            .export_voucher_standard(&toml, ContainerConfig::Cleartext, Some("sec-daily"))
            .expect("P2-OP-04: DailyPay must permit export_voucher_standard");
        alice
            .seal_trust_container(
                b"{\"wot\":true}",
                ContainerConfig::TargetDid(bob_id.clone(), PrivacyMode::TrialDecryption),
                Some("sec-daily"),
            )
            .expect("P2-OP-04: DailyPay must permit seal_trust_container");
        alice.logout();

        // P2-OP-04(1)/(2): ReceiveOnly cannot export standards or seal trust containers, and mutators fail auth check on bad password.
        alice
            .login(&prof_a.folder_name, pw, false, "test-id".into())
            .unwrap();
        alice
            .enable_secondary_auth(pw, "sec-recv", SecondaryScope::ReceiveOnly)
            .unwrap();
        alice.logout();

        alice
            .login_with_secondary(&prof_a.folder_name, "sec-recv", false, "test-id".into())
            .unwrap();
        assert!(matches!(
            alice.export_voucher_standard(&toml, ContainerConfig::Cleartext, None),
            Err(Error::App(AppError::InsufficientAccessMode { .. }))
        ));
        assert!(matches!(
            alice.seal_trust_container(
                b"{\"wot\":true}",
                ContainerConfig::TargetDid(bob_id, PrivacyMode::TrialDecryption),
                None,
            ),
            Err(Error::App(AppError::InsufficientAccessMode { .. }))
        ));

        assert!(matches!(
            alice.begin_checkout_purchase("", b"", 0, Some("wrong-secret")),
            Err(Error::Storage(StorageError::AuthenticationFailed))
        ));
        assert!(matches!(
            alice.prepare_checkout_requests("", b"", 0, 0, &HashMap::new(), Some("wrong-secret")),
            Err(Error::Storage(StorageError::AuthenticationFailed))
        ));
        assert!(matches!(
            alice.complete_checkout_purchase(
                "",
                b"",
                &[],
                &[],
                &[],
                &HashMap::new(),
                0,
                Some("wrong-secret"),
            ),
            Err(Error::Storage(StorageError::AuthenticationFailed))
        ));
        assert!(matches!(
            alice.reconcile_voucher_state(
                "missing",
                ObservedSlotState::ConfirmedEmpty {
                    responded_404: 0,
                    total_servers: 1,
                    threshold: 1,
                },
                None,
                0,
                Some("wrong-secret"),
            ),
            Err(Error::Storage(StorageError::AuthenticationFailed))
        ));
        assert!(matches!(
            alice.reconcile_voucher_hop_entry(
                "missing",
                0,
                ObservedSlotState::ConfirmedEmpty {
                    responded_404: 0,
                    total_servers: 1,
                    threshold: 1,
                },
                None,
                0,
                Some("wrong-secret"),
            ),
            Err(Error::Storage(StorageError::AuthenticationFailed))
        ));
    }

    #[test]
    fn op_confirmed_empty_manifest_geometry_and_rollback_epoch_bump() {
        human_money_core::set_signature_bypass(false);
        let dir = tempdir().unwrap();
        let pw = "pw-op6-geom";
        let (mut alice, prof_a) = setup_service_with_profile(
            &dir.path().join("a"),
            &ACTORS.alice,
            ACTORS.alice.prefix.unwrap_or("alice"),
            pw,
        );
        let toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();

        let server_keys = [
            SigningKey::from_bytes(&[71u8; 32]),
            SigningKey::from_bytes(&[72u8; 32]),
            SigningKey::from_bytes(&[73u8; 32]),
        ];
        let (manifest, tickets, anchor_id) = build_committee_for_pass2(
            SigningKey::from_bytes(&[74u8; 32])
                .verifying_key()
                .to_bytes(),
            &server_keys,
            encode_quarter(2035, 4).unwrap(),
        );
        alice
            .register_l2_anchor_template(manifest, tickets, Some(pw))
            .unwrap();
        let anchored_v = alice
            .create_new_voucher(
                &toml,
                NewVoucherData {
                    nominal_value: ValueDefinition {
                        amount: "25.00".into(),
                        ..Default::default()
                    },
                    validity_duration: Some("P2Y".into()),
                    layer2_anchor: Some(anchor_id),
                    ..Default::default()
                },
                Some(pw),
            )
            .unwrap();
        let local_id = alice
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .values()
                    .find(|v| v.voucher.voucher_id == anchored_v.voucher_id)
                    .unwrap()
                    .local_instance_id
                    .clone()
            })
            .unwrap();
        let mismatch_res = alice
            .reconcile_voucher_state(
                &local_id,
                ObservedSlotState::ConfirmedEmpty {
                    responded_404: 2,
                    total_servers: 2,
                    threshold: 2,
                },
                None,
                0,
                Some(pw),
            )
            .unwrap();
        assert!(
            matches!(
                mismatch_res,
                VoucherReconciliationResult::Inconclusive { .. }
            ),
            "P2-OP-06(3): ConfirmedEmpty (2,2) must be rejected as Inconclusive against N=3,Q=2 AnchorManifest, got {mismatch_res:?}"
        );

        let seal_before = FileStorage::new(dir.path().join("a").join(&prof_a.folder_name))
            .load_seal(&AuthMethod::Password(pw))
            .unwrap()
            .unwrap();
        alice
            .reconcile_rollback_with_diagnostics(&[], Some(9), Some(pw))
            .unwrap();
        let seal_after = FileStorage::new(dir.path().join("a").join(&prof_a.folder_name))
            .load_seal(&AuthMethod::Password(pw))
            .unwrap()
            .unwrap();
        assert_eq!(
            seal_after.seal.payload.epoch,
            seal_before.seal.payload.epoch + 1,
            "P2-OP-06(1): reconcile_rollback_with_diagnostics must initiate a fresh epoch (+1)"
        );
        assert_eq!(seal_after.seal.payload.tx_nonce, 9);
        assert_eq!(seal_after.sync_status, SyncStatus::PendingUpload);
    }

    #[test]
    fn op_recovery_identity_preserves_mnemonic_and_corrupt_seal_fails_closed() {
        human_money_core::set_signature_bypass(false);
        let dir = tempdir().unwrap();
        let pw = "pw-op6-rec";
        let (mut alice, prof_a) = setup_service_with_profile(
            &dir.path().join("a"),
            &ACTORS.alice,
            ACTORS.alice.prefix.unwrap_or("alice"),
            pw,
        );
        alice.logout();

        // P2-OP-06(4): RecoveryIdentity + reset_password must preserve encrypted 24-word mnemonic vault.
        let profile_dir = dir.path().join("a").join(&prof_a.folder_name);
        let mut recovery_id = ACTORS.alice.identity.clone();
        recovery_id.mnemonic_entropy = Some(
            human_money_core::services::mnemonic::MnemonicProcessor::to_entropy(
                &ACTORS.alice.mnemonic,
                MnemonicLanguage::English,
            )
            .unwrap(),
        );
        recovery_id.mnemonic_language = Some(MnemonicLanguage::English);
        {
            let mut local_storage = FileStorage::new(&profile_dir);
            let auth_rec = AuthMethod::RecoveryIdentity(&recovery_id);
            let (loaded_wallet, loaded_id) =
                Wallet::load(&local_storage, &auth_rec, "test-id".into()).unwrap();
            assert!(
                loaded_id.mnemonic_entropy.is_some(),
                "P2-OP-06(4): RecoveryIdentity load must retain mnemonic_entropy"
            );
            drop(loaded_wallet);
            Wallet::reset_password(&mut local_storage, &loaded_id, "new-master-pw").unwrap();
        }
        alice
            .login(
                &prof_a.folder_name,
                "new-master-pw",
                false,
                "test-id".into(),
            )
            .unwrap();
        let recovered_phrase = alice.export_mnemonic("new-master-pw").unwrap();
        assert!(
            recovered_phrase.is_some(),
            "P2-OP-06(4): reset_password after RecoveryIdentity load must preserve mnemonic vault"
        );
        alice.logout();

        // P2-OP-06(2): recover_wallet_and_set_new_password must fail closed on corrupt seal.enc!
        std::fs::write(profile_dir.join("seal.enc"), b"corrupt-seal-bytes").unwrap();
        let err_corrupt_seal = alice
            .recover_wallet_and_set_new_password(
                &prof_a.folder_name,
                &ACTORS.alice.mnemonic,
                ACTORS.alice.passphrase,
                "recovered-pw-2",
                MnemonicLanguage::English,
                "test-id".into(),
            )
            .expect_err(
                "P2-OP-06(2): corrupted seal.enc must fail closed during password recovery",
            );
        assert!(
            matches!(
                err_corrupt_seal,
                Error::Storage(
                    StorageError::InvalidFormat(_)
                        | StorageError::IntegrityViolation(_)
                        | StorageError::EncryptionFailed { .. }
                )
            ) || err_corrupt_seal.to_string().contains("Storage Error"),
            "Expected fail-closed storage corruption error for corrupt seal.enc, got {err_corrupt_seal:?}"
        );
        let login_res = alice.login(
            &prof_a.folder_name,
            "recovered-pw-2",
            false,
            "test-id".into(),
        );
        assert!(
            matches!(
                login_res,
                Err(Error::Crypto(ref m)) if m.contains("Authentication failed")
            ),
            "P2-OP-06(2): Failed password recovery must not leave new password active, got {login_res:?}"
        );
    }
}
