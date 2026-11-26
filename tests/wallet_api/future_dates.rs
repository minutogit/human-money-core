// tests/wallet_api/future_dates.rs

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use human_money_core::error::ValidationError;
use human_money_core::test_utils::{
    ACTORS, MINUTO_STANDARD, add_voucher_to_wallet, setup_in_memory_wallet,
};
use human_money_core::{VoucherCoreError, services::utils::set_mock_time};

struct MockTimeGuard;
impl MockTimeGuard {
    fn new(dt: DateTime<Utc>) -> Self {
        let guard = Self;
        guard.set(dt);
        guard
    }

    fn set(&self, dt: DateTime<Utc>) {
        set_mock_time(Some(dt.to_rfc3339_opts(SecondsFormat::Micros, true)));
    }
}
impl Drop for MockTimeGuard {
    fn drop(&mut self) {
        set_mock_time(None);
    }
}

fn setup_wallets_with_base_time() -> (
    DateTime<Utc>,
    MockTimeGuard,
    human_money_core::wallet::Wallet,
    human_money_core::wallet::Wallet,
    std::collections::HashMap<
        String,
        human_money_core::models::voucher_standard_definition::VoucherStandardDefinition,
    >,
) {
    let now_dt = DateTime::parse_from_rfc3339("2025-01-01T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let guard = MockTimeGuard::new(now_dt);
    let alice_wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
    let bob_wallet = setup_in_memory_wallet(&ACTORS.bob.identity);
    let mut standards = std::collections::HashMap::new();
    standards.insert(
        MINUTO_STANDARD.0.immutable.identity.uuid.clone(),
        MINUTO_STANDARD.0.clone(),
    );
    (now_dt, guard, alice_wallet, bob_wallet, standards)
}

#[test]
fn test_future_dated_voucher_soft_accept_and_lock() {
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let standard = &MINUTO_STANDARD.0;
    let (now_dt, mock_guard, mut alice_wallet, mut bob_wallet, standards) =
        setup_wallets_with_base_time();

    // 1. Create a voucher for Alice and send 1h in the future
    let voucher_id =
        add_voucher_to_wallet(&mut alice_wallet, &alice.identity, "100", standard, true).unwrap();
    let future_dt = now_dt + Duration::hours(1);
    let future_str = future_dt.to_rfc3339_opts(SecondsFormat::Micros, true);
    mock_guard.set(future_dt);

    let request = human_money_core::wallet::MultiTransferRequest {
        recipient_id: bob.identity.user_id.clone(),
        sources: vec![human_money_core::wallet::SourceTransfer {
            local_instance_id: voucher_id,
            amount_to_send: "100".to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };
    let bundle_result = alice_wallet
        .execute_multi_transfer_and_bundle(&alice.identity, &standards, request, None)
        .unwrap();

    // 2. Bob receives at baseline now (within 2h grace period -> Soft Accept)
    mock_guard.set(now_dt);
    bob_wallet
        .process_encrypted_transaction_bundle(
            &bob.identity,
            &bundle_result.bundle_bytes,
            None,
            &standards,
        )
        .expect("Soft accept should allow 1 hour future-dated bundle");

    // 3. Spending immediately must fail with VoucherLockedUntil
    let spend_request = human_money_core::wallet::MultiTransferRequest {
        recipient_id: alice.identity.user_id.clone(),
        sources: vec![human_money_core::wallet::SourceTransfer {
            local_instance_id: bob_wallet.list_vouchers(Some(&bob.identity), None, None, None)[0]
                .local_instance_id
                .clone(),
            amount_to_send: "50".to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };

    let spend_result = bob_wallet.execute_multi_transfer_and_bundle(
        &bob.identity,
        &standards,
        spend_request.clone(),
        None,
    );

    let Err(VoucherCoreError::VoucherLockedUntil {
        until: locked_until,
        now: lock_now,
        wait_duration,
    }) = spend_result
    else {
        panic!("Spend must fail with VoucherLockedUntil, got: {spend_result:?}");
    };
    assert!(!lock_now.is_empty());
    assert_eq!(
        locked_until, future_str,
        "lock boundary must match tx timestamp"
    );
    assert!(wait_duration.contains("1h 0m 0s"));

    // 4. Advance Bob's time past lock -> spend succeeds
    mock_guard.set(future_dt + Duration::minutes(1));
    bob_wallet
        .execute_multi_transfer_and_bundle(&bob.identity, &standards, spend_request, None)
        .expect("Spend should succeed now that time has passed");

    drop(mock_guard);
}

#[test]
fn test_future_dated_voucher_hard_reject_beyond_grace() {
    let alice = &ACTORS.alice;
    let bob = &ACTORS.bob;
    let standard = &MINUTO_STANDARD.0;
    let (now_dt, mock_guard, mut alice_wallet, mut bob_wallet, standards) =
        setup_wallets_with_base_time();

    let far_future_dt = now_dt + Duration::hours(5);
    mock_guard.set(far_future_dt);

    let voucher_id_2 =
        add_voucher_to_wallet(&mut alice_wallet, &alice.identity, "50", standard, true).unwrap();

    let request_2 = human_money_core::wallet::MultiTransferRequest {
        recipient_id: bob.identity.user_id.clone(),
        sources: vec![human_money_core::wallet::SourceTransfer {
            local_instance_id: voucher_id_2,
            amount_to_send: "50".to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };

    mock_guard.set(far_future_dt + Duration::minutes(1));

    let bundle_result_2 = alice_wallet
        .execute_multi_transfer_and_bundle(&alice.identity, &standards, request_2, None)
        .unwrap();

    // Bob tries to receive at baseline now -> 5h 1m in future -> FutureTimestampRejected
    mock_guard.set(now_dt);
    let receive_result_2 = bob_wallet.process_encrypted_transaction_bundle(
        &bob.identity,
        &bundle_result_2.bundle_bytes,
        None,
        &standards,
    );

    let Err(VoucherCoreError::Validation(ValidationError::FutureTimestampRejected {
        wait_duration,
        ..
    })) = receive_result_2
    else {
        panic!("Hard reject must yield FutureTimestampRejected, got: {receive_result_2:?}");
    };
    assert_eq!(wait_duration, "5h 1m 0s");

    drop(mock_guard);
}
