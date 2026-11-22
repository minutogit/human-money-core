#![cfg(not(target_arch = "wasm32"))]

use std::fs;

use human_money_core::app_service::AppService;
use human_money_core::error::AppError;
use human_money_core::models::voucher::{Transaction, Voucher};
use human_money_core::services::bundle_processor::MAX_CONTAINER_BYTES;
use human_money_core::services::crypto;
use human_money_core::services::dynamic_policy_engine::DynamicPolicyEngine;
use human_money_core::services::l2_gateway::{
    HOP_PLAINTEXT_LEN, HopPlaintextPayload, calculate_layer2_voucher_id,
};
use human_money_core::storage::SecondaryScope;
use human_money_core::test_utils::{
    ACTORS, attach_privacy_guard, setup_service_with_profile,
    setup_voucher_with_one_tx,
};
use human_money_core::wallet::instance::{VoucherInstance, VoucherStatus};
use human_money_core::wallet::Wallet;
use human_money_core::Error;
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
        res.is_err(),
        "corrupt seal.enc must fail closed on login, not be swallowed"
    );
}

#[test]
fn s07_f3_reconcile_rollback_without_seal_produces_consistent_seal() {
    let dir = tempdir().unwrap();
    let (mut svc, prof) = setup_service_with_profile(dir.path(), &ACTORS.alice, "alice", PW);
    let seal_path = dir.path().join(&prof.folder_name).join("seal.enc");
    fs::remove_file(&seal_path).unwrap();

    svc.reconcile_rollback_with_diagnostics(&[], Some(7), Some(PW))
        .expect("reconcile without existing seal.enc should succeed");
    svc.logout();

    svc.login(&prof.folder_name, PW, false, "test-id".to_string())
        .expect("subsequent login must succeed without StateRollbackDetected");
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
    tx.receiver_ephemeral_pub_hash = Some("not-valid-base58!!!".to_string());

    assert!(calculate_layer2_voucher_id(&tx).is_err());
}

#[test]
fn s08_f5_hop_plaintext_to_bytes_enforces_invariants() {
    let mut pt = HopPlaintextPayload {
        is_genesis: false,
        l2_voucher_id: [1u8; 32],
        trap_r: [0u8; 32],
        trap_s: [2u8; 32],
        privacy_guard_hash: None,
        encrypted_timestamp: 1,
        created_at_ms: 2,
        deletable_at_ms: None,
        layer2_signature: [3u8; 64],
    };
    assert!(pt.to_bytes().is_err(), "non-genesis zero trap_r must fail");

    pt.trap_r = [4u8; 32];
    pt.privacy_guard_hash = Some([0u8; 32]);
    assert!(pt.to_bytes().is_err(), "zero privacy_guard_hash must fail");

    pt.privacy_guard_hash = None;
    pt.deletable_at_ms = Some(0);
    assert!(pt.to_bytes().is_err(), "Some(0) deletable_at_ms must fail");

    pt.deletable_at_ms = Some(1000);
    let bytes = pt.to_bytes().unwrap();
    assert_eq!(bytes.len(), HOP_PLAINTEXT_LEN);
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
    assert!(totals.is_empty(), "terminal redeem must not count toward active balance");
}

#[test]
fn s12_f1_and_f3_and_f4_wasm_cel_zeroize_and_privacy_fixture() {
    let deep = format!("{}true{}", "(".repeat(20), ")".repeat(20));
    assert!(DynamicPolicyEngine::validate_cel_syntax(&deep).is_err());

    let too_long = "a".repeat(5000);
    assert!(DynamicPolicyEngine::validate_cel_syntax(&too_long).is_err());

    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ed25519_dalek::SigningKey>();

    let mut tx = Transaction::default();
    attach_privacy_guard(&mut tx, &ACTORS.bob.user_id, &ACTORS.alice.user_id);
    assert!(tx.privacy_guard.is_some());
    assert!(tx.receiver_ephemeral_pub_hash.is_some());
    let decrypted = crypto::decrypt_recipient_payload(
        tx.privacy_guard.as_ref().unwrap(),
        &ACTORS.bob.identity.signing_key,
        &ACTORS.bob.user_id,
    )
    .unwrap();
    let payload: human_money_core::models::voucher::RecipientPayload =
        serde_json::from_slice(&decrypted).unwrap();
    let seed_bytes = bs58::decode(&payload.next_key_seed).into_vec().unwrap();
    assert_eq!(seed_bytes.len(), 32);
    let _ = AppService::new;
}
