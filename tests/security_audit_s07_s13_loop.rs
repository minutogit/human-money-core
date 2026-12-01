#![cfg(not(target_arch = "wasm32"))]

use std::fs;

use human_money_core::Error;
use human_money_core::app_service::AppService;
use human_money_core::error::{AppError, StandardDefinitionError, StorageError, ValidationError};
use human_money_core::models::voucher::{Transaction, Voucher};
use human_money_core::services::bundle_processor::MAX_CONTAINER_BYTES;
use human_money_core::services::crypto;
use human_money_core::services::dynamic_policy_engine::{DynamicPolicyEngine, PolicyEngineError};
use human_money_core::services::l2_gateway::{
    HOP_PLAINTEXT_LEN, HopPlaintextPayload, calculate_layer2_voucher_id,
};
use human_money_core::storage::SecondaryScope;
use human_money_core::test_utils::{
    ACTORS, attach_privacy_guard, setup_service_with_profile, setup_voucher_with_one_tx,
};
use human_money_core::wallet::Wallet;
use human_money_core::wallet::instance::{VoucherInstance, VoucherStatus};
use tempfile::tempdir;

const PW: &str = "AuditPass123!";

#[test]
fn s07_f1_corrupt_seal_fails_closed_on_login() {
    let dir = tempdir().unwrap();
    let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "alice", PW);
    svc.logout();

    let seal_path = dir.path().join(&prof.folder_name).join("seal.enc");
    assert!(seal_path.exists());
    fs::write(&seal_path, b"corrupted-seal-bytes").unwrap();

    let res = svc.login(&prof.folder_name, PW, false, "test-id".to_string());
    assert!(
        matches!(
            res,
            Err(Error::Crypto(ref msg)) if msg.contains("Data is corrupted or has an invalid format")
        ),
        "corrupt seal.enc must fail closed on login with wrapped format error, got: {res:?}"
    );
}

#[test]
fn s07_f3_reconcile_rollback_without_seal_produces_consistent_seal() {
    let dir = tempdir().unwrap();
    let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "alice", PW);
    let seal_path = dir.path().join(&prof.folder_name).join("seal.enc");
    fs::remove_file(&seal_path).unwrap();
    assert!(!seal_path.exists(), "seal.enc must be removed before test");

    svc.reconcile_rollback_with_diagnostics(&[], Some(7), Some(PW))
        .expect("reconcile without existing seal.enc should succeed");
    assert!(
        seal_path.exists(),
        "reconcile rollback must recreate seal.enc"
    );
    svc.logout();

    let login_res = svc.login(&prof.folder_name, PW, false, "test-id".to_string());
    assert!(
        login_res.is_ok(),
        "subsequent login must succeed without StateRollbackDetected: {login_res:?}"
    );
}

#[test]
fn s07_f5_standard_container_enforces_size_cap() {
    let dir = tempdir().unwrap();
    let (svc, _) = setup_service_with_profile(dir.path(), &ACTORS.alice, "alice", PW);
    let oversized = vec![b'a'; MAX_CONTAINER_BYTES + 1];

    let err1 = svc
        .inspect_voucher_standard_container(&oversized, None)
        .unwrap_err();
    assert!(err1.to_string().contains("exceeds maximum size"));

    let err2 = svc
        .import_voucher_standard(&oversized, None, Some(PW), dir.path())
        .unwrap_err();
    assert!(err2.to_string().contains("exceeds maximum size"));
}

#[test]
fn s07_f6_reconcile_rollback_rejects_secondary_access_mode() {
    let dir = tempdir().unwrap();
    let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "alice", PW);
    svc.enable_secondary_auth(PW, "sec-daily", SecondaryScope::DailyPay)
        .unwrap();
    svc.logout();

    svc.login_with_secondary(&prof.folder_name, "sec-daily", false, "test-id".to_string())
        .unwrap();
    let err = svc
        .reconcile_rollback_with_diagnostics(&[], None, Some("sec-daily"))
        .unwrap_err();
    assert!(matches!(
        err,
        Error::App(AppError::InsufficientAccessMode { .. })
    ));
}

#[test]
fn s08_f4_calculate_layer2_voucher_id_rejects_malformed_receiver_hash() {
    let mut tx = Transaction::default();
    tx.t_type = "init".to_string();
    tx.t_id = bs58::encode([1u8; 32]).into_string();
    tx.sender_ephemeral_pub = Some(bs58::encode([2u8; 32]).into_string());
    tx.receiver_ephemeral_pub_hash = Some(bs58::encode([3u8; 32]).into_string());

    let valid_id =
        calculate_layer2_voucher_id(&tx).expect("valid receiver_ephemeral_pub_hash must succeed");
    assert!(!valid_id.is_empty());

    tx.receiver_ephemeral_pub_hash = Some("not-valid-base58!!!".to_string());
    let err = calculate_layer2_voucher_id(&tx).unwrap_err();
    assert!(
        matches!(err, Error::InvalidHashFormat(ref msg) if msg.contains("receiver_hash")),
        "malformed receiver hash must fail with InvalidHashFormat, got: {err:?}"
    );
}

#[test]
fn s08_f5_hop_plaintext_to_bytes_enforces_invariants() {
    let mut pt = HopPlaintextPayload {
        is_genesis: false,
        l2_voucher_id: [1u8; 32],
        commitment_c: [0u8; 32],
        trap_p: [2u8; 32],
        sigma_c: [2u8; 32],
        sigma_z_x: [2u8; 32],
        sigma_z_h: [2u8; 32],
        privacy_guard_hash: None,
        encrypted_timestamp: 1,
        created_at_ms: 2,
        deletable_at_ms: None,
        layer2_signature: [3u8; 64],
    };
    let err_traps = pt.to_bytes().unwrap_err();
    assert!(
        matches!(
            err_traps,
            Error::Validation(ValidationError::SecurityViolation(ref msg))
                if msg.contains("non-zero")
        ),
        "non-genesis zero commitment_c must fail with SecurityViolation, got: {err_traps:?}"
    );

    pt.commitment_c = [4u8; 32];
    pt.privacy_guard_hash = Some([0u8; 32]);
    let err_guard = pt.to_bytes().unwrap_err();
    assert!(
        matches!(
            err_guard,
            Error::Validation(ValidationError::SecurityViolation(ref msg))
                if msg.contains("privacy_guard_hash cannot be zero")
        ),
        "zero privacy_guard_hash must fail with SecurityViolation, got: {err_guard:?}"
    );

    pt.privacy_guard_hash = None;
    pt.deletable_at_ms = Some(0);
    let err_deletable = pt.to_bytes().unwrap_err();
    assert!(
        matches!(
            err_deletable,
            Error::Validation(ValidationError::SecurityViolation(ref msg))
                if msg.contains("deletable_at_ms cannot be zero")
        ),
        "Some(0) deletable_at_ms must fail with SecurityViolation, got: {err_deletable:?}"
    );

    pt.deletable_at_ms = Some(1000);
    let err_non_genesis_del = pt.to_bytes().unwrap_err();
    assert!(
        matches!(
            err_non_genesis_del,
            Error::Validation(ValidationError::SecurityViolation(ref msg))
                if msg.contains("non-genesis hop plaintext must not carry deletable_at_ms")
        ),
        "non-genesis Some(1000) deletable_at_ms must fail with SecurityViolation, got: {err_non_genesis_del:?}"
    );

    pt.deletable_at_ms = None;
    let bytes = pt.to_bytes().unwrap();
    assert_eq!(bytes.len(), HOP_PLAINTEXT_LEN);
    let decoded_spend = HopPlaintextPayload::from_bytes(&bytes).unwrap();
    assert!(!decoded_spend.is_genesis);
    assert_eq!(decoded_spend.deletable_at_ms, None);

    let genesis_pt = HopPlaintextPayload {
        is_genesis: true,
        l2_voucher_id: pt.l2_voucher_id,
        commitment_c: [0u8; 32],
        trap_p: [0u8; 32],
        sigma_c: [0u8; 32],
        sigma_z_x: [0u8; 32],
        sigma_z_h: [0u8; 32],
        privacy_guard_hash: None,
        encrypted_timestamp: pt.encrypted_timestamp,
        created_at_ms: pt.created_at_ms,
        deletable_at_ms: Some(1000),
        layer2_signature: pt.layer2_signature,
    };
    let genesis_bytes = genesis_pt.to_bytes().unwrap();
    assert_eq!(genesis_bytes.len(), HOP_PLAINTEXT_LEN);
    let decoded_genesis = HopPlaintextPayload::from_bytes(&genesis_bytes).unwrap();
    assert!(decoded_genesis.is_genesis);
    assert_eq!(decoded_genesis.deletable_at_ms, Some(1000));
}

#[test]
fn s09_prepare_l2_send_intent_rejects_receive_only_session() {
    let dir = tempdir().unwrap();
    let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "alice", PW);
    svc.enable_secondary_auth(PW, "sec-recv", SecondaryScope::ReceiveOnly)
        .unwrap();
    svc.logout();

    svc.login_with_secondary(&prof.folder_name, "sec-recv", false, "test-id".to_string())
        .unwrap();
    let err = svc
        .prepare_l2_send_intent("nonexistent", 16, Some("sec-recv"))
        .unwrap_err();
    assert!(matches!(
        err,
        Error::App(AppError::InsufficientAccessMode { .. })
    ));
}

#[test]
fn s10_f1_terminal_redeem_and_claim_excluded_from_active_balance() {
    let (_, _, _, _, mut voucher, _) = setup_voucher_with_one_tx();
    let last_tx = voucher.transactions.last().unwrap().clone();
    voucher.transactions.push(Transaction {
        t_type: "redeem".to_string(),
        prev_hash: last_tx.t_id.clone(),
        t_id: bs58::encode([9u8; 32]).into_string(),
        amount: "100".to_string(),
        ..Default::default()
    });

    let mut wallet = Wallet::new_from_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        None,
        Some("0"),
        human_money_core::MnemonicLanguage::English,
        "inst-1".to_string(),
        false,
    )
    .unwrap()
    .0;

    wallet.voucher_store.vouchers.insert(
        "redeemed-1".to_string(),
        VoucherInstance {
            local_instance_id: "redeemed-1".to_string(),
            voucher: Voucher { ..voucher },
            status: VoucherStatus::Active,
        },
    );

    let list = wallet.list_vouchers(None, None, None, None);
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].current_amount, "0");

    let totals = wallet.get_total_balance_by_currency(None);
    assert!(
        totals.is_empty(),
        "terminal redeem must not count toward active balance"
    );
}

#[test]
fn s12_f1_and_f3_and_f4_wasm_cel_zeroize_and_privacy_fixture() {
    DynamicPolicyEngine::validate_cel_syntax("true").expect("valid CEL syntax baseline must pass");

    let deep = format!("{}true{}", "(".repeat(20), ")".repeat(20));
    let err_deep = DynamicPolicyEngine::validate_cel_syntax(&deep).unwrap_err();
    assert!(
        matches!(
            err_deep,
            PolicyEngineError::CompilationError(ref msg) if msg.contains("maximum nesting depth")
        ),
        "excessive CEL nesting depth must fail with CompilationError, got: {err_deep:?}"
    );

    let too_long = "a".repeat(5000);
    let err_long = DynamicPolicyEngine::validate_cel_syntax(&too_long).unwrap_err();
    assert!(
        matches!(
            err_long,
            PolicyEngineError::CompilationError(ref msg) if msg.contains("maximum length")
        ),
        "oversized CEL expression must fail with CompilationError, got: {err_long:?}"
    );

    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ed25519_dalek::SigningKey>();

    let mut tx = Transaction::default();
    attach_privacy_guard(&mut tx, &ACTORS.bob.user_id, &ACTORS.alice.user_id);
    let guard = tx
        .privacy_guard
        .as_deref()
        .expect("attach_privacy_guard must set privacy_guard");
    assert!(!guard.is_empty(), "privacy_guard must not be empty");
    let recv_hash = tx
        .receiver_ephemeral_pub_hash
        .as_deref()
        .expect("attach_privacy_guard must set receiver_ephemeral_pub_hash");
    assert_eq!(
        crypto::decode_bs58_fixed::<32>(recv_hash, "recv")
            .expect("receiver_ephemeral_pub_hash must be 32-byte base58")
            .len(),
        32
    );
    let decrypted = crypto::decrypt_recipient_payload(
        guard,
        &ACTORS.bob.identity.signing_key,
        &ACTORS.bob.user_id,
    )
    .unwrap();
    let payload: human_money_core::models::voucher::RecipientPayload =
        serde_json::from_slice(&decrypted).unwrap();
    let seed_bytes = bs58::decode(&payload.next_key_seed).into_vec().unwrap();
    assert_eq!(seed_bytes.len(), 32);
}

mod s07_s13_open_points_regressions {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use human_money_core::models::conflict::{
        ConflictRole, ProofOfDoubleSpend, ProofStoreEntry, TrustStatus,
    };
    use human_money_core::models::l2_intent::{IntentTerminalResolution, L2SendIntent};
    use human_money_core::models::layer2_api::{
        AnchorManifest, GenesisTicket, LockPubKey, LockReceipt, LockReceiptKind,
    };
    use human_money_core::models::profile::PublicProfile;
    use human_money_core::models::seal::SealLockReason;
    use human_money_core::models::voucher::{NewVoucherData, ValueDefinition};
    use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;
    use human_money_core::services::bundle_processor;
    use human_money_core::services::l2_causality;
    use human_money_core::services::l2_gateway::sign_root_mig_auth;
    use human_money_core::test_utils::{REGULAR_TEST_STANDARD, setup_service_with_profile};
    use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
    use humoco_proto::{
        AnchorAuthority, NominatedBy, ServerEntry, derive_bucket, derive_slot, encode_quarter,
    };
    use std::collections::HashMap;
    use std::fs::File;
    use std::path::Path;

    #[test]
    fn a1_check_integrity_rejects_missing_seal_when_integrity_present() {
        let dir = tempdir().unwrap();
        let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "alice", PW);
        assert!(svc.check_integrity(Some(PW)).is_ok());

        let seal_path = dir.path().join(&prof.folder_name).join("seal.enc");
        assert!(seal_path.exists());
        fs::remove_file(&seal_path).unwrap();

        let err = svc.check_integrity(Some(PW)).unwrap_err();
        assert!(
            matches!(err, Error::Storage(StorageError::IntegrityViolation(_))),
            "missing seal.enc alongside integrity.enc must fail closed, got: {err:?}"
        );
    }

    #[test]
    fn a2_integrity_hash_scan_propagates_oversized_file_error() {
        let dir = tempdir().unwrap();
        let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "alice", PW);

        let oversized_path = dir.path().join(&prof.folder_name).join("oversized.enc");
        File::create(&oversized_path)
            .unwrap()
            .set_len(16 * 1024 * 1024 + 1)
            .unwrap();

        let err = svc.check_integrity(Some(PW)).unwrap_err();
        assert!(
            matches!(
                err,
                Error::Storage(StorageError::InvalidFormat(ref msg))
                    if msg.contains("exceeds maximum size limit")
            ),
            "oversized file during integrity hash scan must propagate error, got: {err:?}"
        );
    }

    #[test]
    fn a3_access_mode_guards_on_sidecar_seal_sync_and_l2_intents() {
        let dir = tempdir().unwrap();
        let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "alice", PW);
        svc.enable_secondary_auth(PW, "sec-recv", SecondaryScope::ReceiveOnly)
            .unwrap();
        svc.logout();

        // Locked state must reject seal/intent mutators
        let locked_err = svc.acknowledge_seal_sync("abc", None).unwrap_err();
        assert!(matches!(locked_err, Error::WalletLocked));
        let locked_cleanup = svc.cleanup_terminal_intents(10, 100, None).unwrap_err();
        assert!(matches!(locked_cleanup, Error::WalletLocked));

        // ReceiveOnly allows seal sync, lock persistence, intent cleanup, and non-delete tier writes,
        // while rejecting ALL deletion operations (delete_blob, commit_sealed_changes with deletes, clear_cache).
        svc.login_with_secondary(&prof.folder_name, "sec-recv", false, "test-id".into())
            .unwrap();
        svc.save_blob(
            human_money_core::StorageTier::DeviceState,
            "known_lock_heads",
            b"payload",
            Some("sec-recv"),
        )
        .expect("ReceiveOnly must allow DeviceState writes (e.g. known_lock_heads)");
        svc.save_blob(
            human_money_core::StorageTier::Cache,
            "post_poll_cache",
            b"cache-payload",
            Some("sec-recv"),
        )
        .expect("ReceiveOnly must allow Cache writes (e.g. post_poll_cache)");
        svc.commit_sealed_changes(&[("sealed_recv", b"ok")], &[], Some("sec-recv"))
            .expect("ReceiveOnly must allow commit_sealed_changes without deletions");

        for del_err in [
            svc.delete_blob(
                human_money_core::StorageTier::Cache,
                "post_poll_cache",
                Some("sec-recv"),
            )
            .unwrap_err(),
            svc.delete_blob(
                human_money_core::StorageTier::DeviceState,
                "known_lock_heads",
                Some("sec-recv"),
            )
            .unwrap_err(),
            svc.delete_blob(
                human_money_core::StorageTier::Sealed,
                "sealed_recv",
                Some("sec-recv"),
            )
            .unwrap_err(),
            svc.commit_sealed_changes(&[], &["sealed_recv"], Some("sec-recv"))
                .unwrap_err(),
            svc.clear_cache(Some("sec-recv")).unwrap_err(),
        ] {
            assert!(
                matches!(del_err, Error::App(AppError::InsufficientAccessMode { .. })),
                "ReceiveOnly must reject all deletions with InsufficientAccessMode, got: {del_err:?}"
            );
        }
        assert!(
            svc.cleanup_terminal_intents(10, 100, Some("sec-recv"))
                .is_ok()
        );
        assert!(
            svc.persist_seal_lock_reason(SealLockReason::ForkDetected, Some("sec-recv"))
                .unwrap()
        );
    }

    #[test]
    fn a5_creator_early_return_stays_active_and_respendable() {
        human_money_core::set_signature_bypass(false);
        let dir = tempdir().unwrap();
        let (mut alice, _) =
            setup_service_with_profile(&dir.path().join("alice"), &ACTORS.alice, "Alice", PW);
        let (mut bob, _) =
            setup_service_with_profile(&dir.path().join("bob"), &ACTORS.bob, "Bob", PW);
        let (mut charlie, _) =
            setup_service_with_profile(&dir.path().join("charlie"), &ACTORS.charlie, "Charlie", PW);

        let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        let charlie_id = charlie
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();

        let std_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
        let mut standards = HashMap::new();
        standards.insert(
            REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
            std_toml.clone(),
        );

        let voucher = alice
            .create_new_voucher(
                &std_toml,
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
        let alice_lid = alice
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .iter()
                    .find(|(_, i)| i.voucher.voucher_id == voucher.voucher_id)
                    .map(|(k, _)| k.clone())
                    .unwrap()
            })
            .unwrap();

        // Alice -> Bob ("100")
        let to_bob = alice
            .create_transfer_bundle(
                MultiTransferRequest {
                    recipient_id: bob_id,
                    sources: vec![SourceTransfer {
                        local_instance_id: alice_lid,
                        amount_to_send: "100".into(),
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
            )
            .unwrap();
        bob.receive_bundle(&to_bob.bundle_bytes, &standards, None, Some(PW), false)
            .unwrap();
        let bob_lid = bob
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .iter()
                    .find(|(_, i)| {
                        i.voucher.voucher_id == voucher.voucher_id
                            && matches!(i.status, VoucherStatus::Active)
                    })
                    .map(|(k, _)| k.clone())
                    .unwrap()
            })
            .unwrap();

        // Bob returns "100" early to Alice -> plenty of validity remaining -> t_type == "transfer"
        let back_to_alice = bob
            .create_transfer_bundle(
                MultiTransferRequest {
                    recipient_id: alice_id,
                    sources: vec![SourceTransfer {
                        local_instance_id: bob_lid,
                        amount_to_send: "100".into(),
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
            )
            .unwrap();
        alice
            .receive_bundle(
                &back_to_alice.bundle_bytes,
                &standards,
                None,
                Some(PW),
                false,
            )
            .unwrap();

        let returned_lid = alice
            .with_wallet(|w| {
                let (lid, inst) = w
                    .voucher_store
                    .vouchers
                    .iter()
                    .find(|(_, i)| {
                        i.voucher.voucher_id == voucher.voucher_id
                            && matches!(i.status, VoucherStatus::Active)
                    })
                    .expect("early creator return must remain Active");
                assert_eq!(inst.voucher.transactions.last().unwrap().t_type, "transfer");
                lid.clone()
            })
            .unwrap();

        // Creator can re-spend the returned voucher to Charlie!
        let to_charlie = alice
            .create_transfer_bundle(
                MultiTransferRequest {
                    recipient_id: charlie_id,
                    sources: vec![SourceTransfer {
                        local_instance_id: returned_lid,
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
                Some(PW),
            )
            .unwrap();
        charlie
            .receive_bundle(&to_charlie.bundle_bytes, &standards, None, Some(PW), false)
            .unwrap();
    }

    struct MockTimeGuard;

    impl MockTimeGuard {
        fn run<R>(ts: String, f: impl FnOnce() -> R) -> R {
            human_money_core::services::utils::set_mock_time(Some(ts));
            let _guard = Self;
            f()
        }
    }

    impl Drop for MockTimeGuard {
        fn drop(&mut self) {
            human_money_core::services::utils::set_mock_time(None);
        }
    }

    struct AliceBobFreeTalerFixture {
        alice: AppService,
        bob: AppService,
        alice_id: String,
        voucher_id: String,
        to_bob_bytes: Vec<u8>,
        keys: [SigningKey; 3],
        standards: HashMap<String, String>,
        std_def: VoucherStandardDefinition,
    }

    fn setup_alice_bob_freetaler_fixture(
        dir: &Path,
        with_anchor: bool,
    ) -> AliceBobFreeTalerFixture {
        let (mut alice, _) =
            setup_service_with_profile(&dir.join("alice"), &ACTORS.alice, "Alice", PW);
        let (mut bob, _) = setup_service_with_profile(&dir.join("bob"), &ACTORS.bob, "Bob", PW);

        let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

        let keys = [
            SigningKey::from_bytes(&[61; 32]),
            SigningKey::from_bytes(&[62; 32]),
            SigningKey::from_bytes(&[63; 32]),
        ];
        let cmig = SigningKey::from_bytes(&[64; 32]);
        let gmig = SigningKey::from_bytes(&[65; 32]);

        let layer2_anchor = if with_anchor {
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
            alice
                .register_l2_anchor_template(manifest, tickets, Some(PW))
                .unwrap();
            Some(anchor_id)
        } else {
            None
        };

        let std_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
        let (std_def, _) = VoucherStandardDefinition::from_toml(&std_toml).unwrap();
        let mut standards = HashMap::new();
        standards.insert(std_def.immutable.identity.uuid.clone(), std_toml.clone());

        let voucher = alice
            .create_new_voucher(
                &std_toml,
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
                    layer2_anchor,
                    ..Default::default()
                },
                Some(PW),
            )
            .unwrap();
        if let Some(anchor_id) = layer2_anchor {
            let init = &voucher.transactions[0];
            let root_slot = derive_slot(
                &anchor_id,
                &crypto::decode_bs58_fixed::<32>(&init.t_id, "id").unwrap(),
            );
            let gen_pub = crypto::decode_bs58_fixed::<32>(
                init.sender_ephemeral_pub.as_deref().unwrap(),
                "gp",
            )
            .unwrap();
            alice
                .register_l2_root_mig_sig(
                    &init.t_id,
                    sign_root_mig_auth(&cmig, &anchor_id, &root_slot, &gen_pub),
                    Some(PW),
                )
                .unwrap();
        }
        let alice_lid = alice
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .iter()
                    .find(|(_, i)| i.voucher.voucher_id == voucher.voucher_id)
                    .map(|(k, _)| k.clone())
                    .unwrap()
            })
            .unwrap();

        let to_bob = alice
            .create_transfer_bundle(
                MultiTransferRequest {
                    recipient_id: bob_id,
                    sources: vec![SourceTransfer {
                        local_instance_id: alice_lid,
                        amount_to_send: "100".into(),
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
            )
            .unwrap();
        bob.receive_bundle(&to_bob.bundle_bytes, &standards, None, Some(PW), false)
            .unwrap();

        AliceBobFreeTalerFixture {
            alice,
            bob,
            alice_id,
            voucher_id: voucher.voucher_id,
            to_bob_bytes: to_bob.bundle_bytes,
            keys,
            standards,
            std_def,
        }
    }

    #[test]
    fn a5_terminal_redeem_transitions_to_archived_and_accepted_by_pos_checkout() {
        let dir = tempdir().unwrap();
        let mut fx = setup_alice_bob_freetaler_fixture(dir.path(), true);

        let (redeemed_v, causal, bob_identity_clone) = fx
            .bob
            .with_wallet_and_identity(|w, bob_identity| {
                let opened_bob =
                    bundle_processor::open_and_verify_bundle(bob_identity, &fx.to_bob_bytes)
                        .unwrap();
                let bob_voucher = &opened_bob.vouchers[0];
                let bob_eph = w.rederive_secret_seed(bob_voucher, bob_identity).unwrap();
                let (redeemed_v, _) = bob_voucher
                    .create_redeem_transaction(
                        &fx.std_def,
                        &bob_identity.user_id,
                        &bob_identity.signing_key,
                        &bob_eph,
                        &fx.alice_id,
                        "100",
                        Some(false),
                    )
                    .unwrap();
                let redeem_tx = redeemed_v.transactions.last().unwrap();
                let redeem_proof =
                    l2_causality::create_output_proof(&redeemed_v, &bob_eph).unwrap();
                let mut causal = opened_bob.causal_outputs.clone();
                causal.insert(redeem_tx.t_id.clone(), redeem_proof);
                (redeemed_v, causal, bob_identity.clone())
            })
            .unwrap();
        let (redeem_bytes, _) = bundle_processor::create_and_encrypt_bundle_with_causal_outputs(
            &bob_identity_clone,
            vec![redeemed_v],
            &fx.alice_id,
            None,
            vec![],
            vec![],
            None,
            causal,
        )
        .unwrap();

        // PoS checkout for terminal `redeem` must accept Archived creator-return cleanly!
        let now = 1_760_000_000_000u64;
        let ctx = fx
            .alice
            .begin_checkout_purchase("p-redeem", &redeem_bytes, now, Some(PW))
            .unwrap();
        let trusted: Vec<LockPubKey> = fx
            .keys
            .iter()
            .map(|k| k.verifying_key().to_bytes())
            .collect();
        let receipts: Vec<LockReceipt> = [0usize, 1]
            .iter()
            .map(|&i| {
                let sk = &fx.keys[i];
                let lp = sk.verifying_key().to_bytes();
                let mut r = LockReceipt {
                    kind: LockReceiptKind::FirstWrite,
                    lock_pub: lp,
                    bucket: derive_bucket(&ctx.anchor_id, &lp),
                    slot: ctx.target_slot,
                    child_lock: ctx.target_child_lock,
                    entry_hash: [0x44; 32],
                    retain_until_quarter: ctx.manifest.retain_until_quarter,
                    write_seq: 1,
                    bucket_head: [0x33; 32],
                    recipient_nonce: ctx.recipient_nonce,
                    sig: [0; 64],
                };
                r.sig = sk.sign(&r.digest()).to_bytes();
                r
            })
            .collect();
        fx.alice
            .complete_checkout_purchase(
                "p-redeem",
                &redeem_bytes,
                &receipts,
                &trusted,
                &[],
                &fx.standards,
                now + 50,
                Some(PW),
            )
            .expect("PoS checkout must accept terminal redeem archived return");

        // Verify stored as Archived and excluded from active balance
        fx.alice
            .with_wallet(|w| {
                assert!(w.get_total_balance_by_currency(None).is_empty());
                assert!(w.voucher_store.vouchers.values().any(|i| {
                    i.voucher.voucher_id == fx.voucher_id
                        && matches!(i.status, VoucherStatus::Archived)
                }));
            })
            .unwrap();
    }

    #[test]
    fn a5_conflicting_redeem_quarantined_and_never_archived() {
        let dir = tempdir().unwrap();
        let mut fx = setup_alice_bob_freetaler_fixture(dir.path(), false);
        let (mut charlie, _) =
            setup_service_with_profile(&dir.path().join("charlie"), &ACTORS.charlie, "Charlie", PW);
        let charlie_id = charlie
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();

        // Bob FIRST spends the voucher to Charlie (earlier timestamp -> winner)
        let bob_lid = fx
            .bob
            .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
            .unwrap();
        let bob_to_charlie = fx
            .bob
            .create_transfer_bundle(
                MultiTransferRequest {
                    recipient_id: charlie_id,
                    sources: vec![SourceTransfer {
                        local_instance_id: bob_lid,
                        amount_to_send: "100".into(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                &fx.standards,
                None,
                Some(PW),
            )
            .unwrap();
        charlie
            .receive_bundle(
                &bob_to_charlie.bundle_bytes,
                &fx.standards,
                None,
                Some(PW),
                false,
            )
            .unwrap();
        let charlie_lid = charlie
            .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
            .unwrap();
        let charlie_to_alice = charlie
            .create_transfer_bundle(
                MultiTransferRequest {
                    recipient_id: fx.alice_id.clone(),
                    sources: vec![SourceTransfer {
                        local_instance_id: charlie_lid,
                        amount_to_send: "100".into(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                &fx.standards,
                None,
                Some(PW),
            )
            .unwrap();
        fx.alice
            .receive_bundle(
                &charlie_to_alice.bundle_bytes,
                &fx.standards,
                None,
                Some(PW),
                false,
            )
            .unwrap();

        // Deterministic later timestamp so `redeem` loses the offline race to `bob_to_charlie`
        let later_ts = (chrono::Utc::now() + chrono::Duration::seconds(10)).to_rfc3339();
        let (redeemed_v, bob_identity_clone) = MockTimeGuard::run(later_ts, || {
            fx.bob
                .with_wallet_and_identity(|w, bob_identity| {
                    let opened_bob =
                        bundle_processor::open_and_verify_bundle(bob_identity, &fx.to_bob_bytes)
                            .unwrap();
                    let bob_voucher = &opened_bob.vouchers[0];
                    let bob_eph = w.rederive_secret_seed(bob_voucher, bob_identity).unwrap();
                    let (redeemed_v, _) = bob_voucher
                        .create_redeem_transaction(
                            &fx.std_def,
                            &bob_identity.user_id,
                            &bob_identity.signing_key,
                            &bob_eph,
                            &fx.alice_id,
                            "100",
                            Some(false),
                        )
                        .unwrap();
                    (redeemed_v, bob_identity.clone())
                })
                .unwrap()
        });
        let (redeem_bytes, _) = bundle_processor::create_and_encrypt_bundle_with_causal_outputs(
            &bob_identity_clone,
            vec![redeemed_v],
            &fx.alice_id,
            None,
            vec![],
            vec![],
            None,
            std::collections::BTreeMap::new(),
        )
        .unwrap();

        // Alice receives Bob's double-spent `redeem` bundle branching from `bob_voucher`:
        // conflict quarantine runs first so the `redeem` instance must be Quarantined, not Archived!
        fx.alice
            .receive_bundle(&redeem_bytes, &fx.standards, None, Some(PW), false)
            .expect(
                "double-spend bundle ingestion should record quarantine rather than rolling back",
            );
        fx.alice
            .with_wallet(|w| {
                let statuses: Vec<_> = w
                    .voucher_store
                    .vouchers
                    .values()
                    .map(|i| {
                        (
                            i.voucher
                                .transactions
                                .last()
                                .map(|t| t.t_type.clone())
                                .unwrap_or_default(),
                            i.status.clone(),
                        )
                    })
                    .collect();
                let double_spent_redeem = w.voucher_store.vouchers.values().find(|i| {
                    i.voucher.voucher_id == fx.voucher_id
                        && i.voucher
                            .transactions
                            .last()
                            .is_some_and(|tx| tx.t_type == "redeem")
                        && matches!(i.status, VoucherStatus::Quarantined { .. })
                });
                assert!(
                    double_spent_redeem.is_some(),
                    "conflicting double-spent redeem must remain Quarantined, never Archived; statuses={statuses:?}"
                );
            })
            .unwrap();
    }

    #[test]
    fn a6_conflicted_l2_intent_retained_past_max_retain_ms() {
        let dir = tempdir().unwrap();
        let (mut svc, _) = setup_service_with_profile(dir.path(), &ACTORS.alice, "alice", PW);
        {
            let (wallet, _) = svc.get_unlocked_mut_for_test();
            wallet.profile.l2_send_intents.insert(
                "conflict-intent".into(),
                L2SendIntent {
                    local_instance_id: "conflict-intent".into(),
                    anchor_id: [1u8; 32],
                    entries: vec![],
                    manifest: AnchorManifest {
                        revision: 1,
                        threshold: 1,
                        servers: vec![],
                        successors: vec![],
                        authority: AnchorAuthority {
                            creator_mig_pub: [0u8; 32],
                            guarantor_mig_pubs: vec![],
                        },
                        migration_chain: vec![],
                        issued_at_ms: 0,
                        retain_until_quarter: 0,
                    },
                    genesis_tickets: vec![],
                    transaction_bytes: vec![],
                    created_at_ms: 100,
                    root_valid_until_ms: 200,
                    collected_receipts: vec![],
                    created_change_local_id: None,
                    terminal_resolution: Some(IntentTerminalResolution::Conflicted {
                        resolved_at_ms: 10,
                        observed_child: "aa".repeat(32),
                    }),
                },
            );
        }
        svc.update_seal_after_state_change(Some(PW)).unwrap();

        let removed = svc.cleanup_terminal_intents(1, 100_000, Some(PW)).unwrap();
        assert_eq!(removed, 0);
        svc.with_wallet(|w| {
            assert!(w.profile.l2_send_intents.contains_key("conflict-intent"));
        })
        .unwrap();
    }

    #[test]
    fn a7_profile_folder_traversal_rejected_and_reputation_deterministic() {
        let dir = tempdir().unwrap();
        let mut svc = AppService::new(dir.path()).unwrap();
        for bad in ["../escape", "nested/path", "nested\\path", ".", ""] {
            assert!(matches!(
                svc.login(bad, PW, false, "i".into()),
                Err(Error::ProfileNotFound(_))
            ));
            assert!(matches!(
                svc.delete_profile(bad, PW),
                Err(Error::ProfileNotFound(_))
            ));
            assert!(matches!(
                svc.has_secondary_auth(bad),
                Err(Error::ProfileNotFound(_))
            ));
        }

        let (mut svc2, _) =
            setup_service_with_profile(&dir.path().join("rep"), &ACTORS.alice, "alice", PW);
        {
            let (wallet, _) = svc2.get_unlocked_mut_for_test();
            let mk_entry = |id: &str| ProofStoreEntry {
                proof: ProofOfDoubleSpend {
                    proof_id: id.into(),
                    offender_id: ACTORS.bob.user_id.clone(),
                    fork_point_prev_hash: "fp".into(),
                    conflicting_transactions: vec![],
                    fingerprints: vec![],
                    relay_evidence: None,
                    deletable_at: "2030-01-01T00:00:00Z".into(),
                    reporter_id: ACTORS.alice.user_id.clone(),
                    report_timestamp: "2026-01-01T00:00:00Z".into(),
                    reporter_signature: "sig".into(),
                    affected_voucher_name: None,
                    voucher_standard_uuid: None,
                    resolutions: None,
                    non_redeemable_test_voucher: false,
                },
                local_override: true,
                local_note: None,
                conflict_role: ConflictRole::Witness,
            };
            wallet
                .proof_store
                .proofs
                .insert("p_z".into(), mk_entry("p_z"));
            wallet
                .proof_store
                .proofs
                .insert("p_a".into(), mk_entry("p_a"));
            wallet
                .proof_store
                .proofs
                .insert("p_m".into(), mk_entry("p_m"));
        }
        let status = svc2.check_reputation(&ACTORS.bob.user_id).unwrap();
        assert_eq!(
            status,
            TrustStatus::Resolved {
                proof_id: "p_z".into(),
                note: None,
            }
        );
    }

    #[test]
    fn a8_validate_draft_invariants_allows_empty_issuer_and_checks_bounds() {
        let mut def = VoucherStandardDefinition::default();
        def.immutable.identity.uuid = "valid-uuid".into();
        def.immutable.features.amount_decimal_places = 2;
        assert!(def.validate_draft_invariants().is_ok());
        let err_empty_issuer = def.validate_invariants().unwrap_err();
        assert!(
            matches!(err_empty_issuer, Error::KeyOrId(ref msg) if !msg.is_empty()),
            "validate_invariants must reject empty issuer_id with Error::KeyOrId, got: {err_empty_issuer:?}"
        );

        def.immutable.identity.uuid = "bad::uuid".into();
        let err_bad_uuid = def.validate_draft_invariants().unwrap_err();
        assert!(
            matches!(
                err_bad_uuid,
                Error::Standard(StandardDefinitionError::InvalidFormat(ref msg)) if msg.contains("::")
            ),
            "validate_draft_invariants must reject uuid containing '::', got: {err_bad_uuid:?}"
        );

        def.immutable.identity.uuid = "valid-uuid".into();
        def.immutable.features.amount_decimal_places = 19;
        let err_decimals = def.validate_draft_invariants().unwrap_err();
        assert!(
            matches!(
                err_decimals,
                Error::Standard(StandardDefinitionError::InvalidFormat(ref msg))
                    if msg.contains("amount_decimal_places")
            ),
            "validate_draft_invariants must reject amount_decimal_places > 18, got: {err_decimals:?}"
        );
    }
}
