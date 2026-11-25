use human_money_core::app_service::{AppFacadeError, AppService};
use human_money_core::models::profile::PublicProfile;
use std::path::PathBuf;

#[test]
fn test_update_public_profile_locked() {
    let mut app_service = AppService::new(&PathBuf::from("/tmp/test")).unwrap();
    let profile = PublicProfile::default();
    let err = app_service
        .update_public_profile(profile, Some("password"))
        .expect_err("locked wallet update_public_profile must fail");
    let is_locked = matches!(err, AppFacadeError::WalletLocked);
    assert!(is_locked, "Expected WalletLocked, got: {err:?}");
    assert_eq!(err.to_string(), AppFacadeError::WalletLocked.to_string());
}

#[test]
fn test_get_allowed_signature_roles_from_standard() {
    let valid_toml = include_str!("../test_data/standards/standard_required_signatures.toml");

    let result = human_money_core::models::voucher_standard_definition::VoucherStandardDefinition::from_toml(valid_toml)
        .map(|(std, _)| std.immutable.issuance.allowed_signature_roles);
    match result {
        Ok(roles) => assert!(roles.contains(&"Official Approver".to_string())),
        Err(e) => panic!("Failed: {}", e),
    }
}

#[test]
fn test_get_public_profile_locked() {
    let app_service = AppService::new(&PathBuf::from("/tmp/test")).unwrap();
    let err = app_service
        .with_wallet(|w| w.profile.to_public_profile())
        .expect_err("locked wallet with_wallet must fail");
    let is_locked = matches!(err, AppFacadeError::WalletLocked);
    assert!(is_locked, "Expected WalletLocked, got: {err:?}");
    assert_eq!(err.to_string(), AppFacadeError::WalletLocked.to_string());
}

#[test]
fn test_is_wallet_unlocked() {
    let app_service = AppService::new(&PathBuf::from("/tmp/test")).unwrap();
    assert!(!app_service.is_wallet_unlocked());
}

#[test]
fn test_open_voucher_signing_request_locked() {
    let app_service = AppService::new(&PathBuf::from("/tmp/test")).unwrap();
    let err = app_service
        .open_voucher_signing_request(&[], None)
        .expect_err("locked wallet open_voucher_signing_request must fail");
    let is_locked = matches!(err, AppFacadeError::WalletLocked);
    assert!(is_locked, "Expected WalletLocked, got: {err:?}");
    assert_eq!(err.to_string(), AppFacadeError::WalletLocked.to_string());
}
