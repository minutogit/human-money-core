// tests/validation/voucher_naming.rs
use human_money_core::test_utils::{
    ACTORS, FREETALER_STANDARD, add_voucher_to_wallet, setup_in_memory_wallet,
};

#[test]
fn test_voucher_summary_uses_human_readable_standard_name() {
    let alice = &ACTORS.alice;
    let mut wallet = setup_in_memory_wallet(&alice.identity);
    let standard = &FREETALER_STANDARD.0;

    let live_id =
        add_voucher_to_wallet(&mut wallet, &alice.identity, "100", standard, true).unwrap();
    let test_id =
        add_voucher_to_wallet(&mut wallet, &alice.identity, "50", standard, true).unwrap();
    assert_ne!(live_id, test_id);
    wallet
        .voucher_store
        .vouchers
        .get_mut(&test_id)
        .unwrap()
        .voucher
        .non_redeemable_test_voucher = true;

    let summaries = wallet.list_vouchers(Some(&alice.identity), None, None, None);
    assert_eq!(summaries.len(), 2, "Expected both live and test vouchers");

    let live_summary = summaries
        .iter()
        .find(|s| s.local_instance_id == live_id)
        .expect("FreeTaler live voucher not found in summaries");
    let test_summary = summaries
        .iter()
        .find(|s| s.local_instance_id == test_id)
        .expect("FreeTaler test voucher not found in summaries");

    assert!(!live_summary.is_test_voucher);
    assert!(test_summary.is_test_voucher);
    assert_eq!(
        live_summary.voucher_standard_uuid,
        standard.immutable.identity.uuid
    );
    assert_eq!(live_summary.display_standard_name, "FreeTaler");
    assert_eq!(test_summary.display_standard_name, "TEST-FreeTaler");
    assert_ne!(live_summary.display_standard_name, "freetaler_v1");
}

#[test]
fn test_voucher_summary_uses_human_readable_currency_name() {
    let alice = &ACTORS.alice;
    let mut wallet = setup_in_memory_wallet(&alice.identity);
    let standard = &FREETALER_STANDARD.0;

    let live_id =
        add_voucher_to_wallet(&mut wallet, &alice.identity, "100", standard, true).unwrap();
    let test_id =
        add_voucher_to_wallet(&mut wallet, &alice.identity, "50", standard, true).unwrap();
    assert_ne!(live_id, test_id);
    wallet
        .voucher_store
        .vouchers
        .get_mut(&test_id)
        .unwrap()
        .voucher
        .non_redeemable_test_voucher = true;

    let summaries = wallet.list_vouchers(Some(&alice.identity), None, None, None);
    assert_eq!(summaries.len(), 2, "Expected both live and test vouchers");

    let live_summary = summaries
        .iter()
        .find(|s| s.local_instance_id == live_id)
        .expect("FreeTaler live voucher not found in summaries");
    let test_summary = summaries
        .iter()
        .find(|s| s.local_instance_id == test_id)
        .expect("FreeTaler test voucher not found in summaries");

    assert!(!live_summary.is_test_voucher);
    assert!(test_summary.is_test_voucher);
    assert_eq!(live_summary.display_currency, "Taler");
    assert_eq!(test_summary.display_currency, "TEST-Taler");
}
