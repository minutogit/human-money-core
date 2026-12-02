//! Fail-First Tests for PLAN-02 (`CORE_TIER2_TIER3_QUICK_FIXES_PLAN.md`).
//!
//! Covers TIER-2/3 fixes:
//! - `#12c`: Signature validation order (`verify_signatures` before CEL), atomic rejection on Active
//!   vouchers, and `remove_voucher_signature` revalidation
//! - `#12a`: Exact self-transfer / self-split rejection (while allowing distinct SAI subaccounts)
//! - `#16a`: Phase-1 `local_history` retention during archive grace period & idempotent ingress
//! - `#11a2`: Storage integrity verification before flushing login `pending_events`
//! - `#19b-3`: `Quarantined` guarantees retained in `get_endorsement_overview`
//! - `#19a(5)`: CEL empty parens `()` pre-parse guard without `cel-parser` panic

use std::collections::HashMap;
use std::path::Path;

use chrono::{Duration, SecondsFormat, Utc};
use human_money_core::app_service::AppService;
use human_money_core::error::{ValidationError, VoucherCoreError, WalletError};
use human_money_core::models::profile::{PublicProfile, TransactionBundle};
use human_money_core::models::secure_container::{
    ContainerConfig, PayloadType, PrivacyMode, SecureContainer,
};
use human_money_core::models::storage_integrity::IntegrityReport;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition};
use human_money_core::services::crypto::{create_user_id, get_hash, sign_ed25519};
use human_money_core::services::dynamic_policy_engine::{DynamicPolicyEngine, PolicyEngineError};
use human_money_core::services::utils::{set_mock_time, to_canonical_json};
use human_money_core::set_signature_bypass;
use human_money_core::storage::{AuthMethod, FileStorage, SecondaryScope};
use human_money_core::test_utils::{
    self, ACTORS, MINUTO_STANDARD, REGULAR_TEST_STANDARD, REGULAR_TEST_STANDARD_TOML, TestUser,
    create_custom_standard, generate_signed_standard_toml,
};
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use human_money_core::{EndorsementDirection, Wallet};
use tempfile::tempdir;

struct SignatureBypassGuard {
    prev: bool,
}

impl SignatureBypassGuard {
    fn run<T>(f: impl FnOnce() -> T) -> T {
        let prev = human_money_core::is_signature_bypass_active();
        let guard = Self { prev };
        set_signature_bypass(false);
        let out = f();
        drop(guard);
        out
    }
}

impl Drop for SignatureBypassGuard {
    fn drop(&mut self) {
        set_signature_bypass(self.prev);
    }
}

struct MockTimeGuard;

impl MockTimeGuard {
    fn run<T>(dt: chrono::DateTime<Utc>, f: impl FnOnce() -> T) -> T {
        let guard = Self;
        set_mock_time(Some(dt.to_rfc3339_opts(SecondsFormat::Micros, true)));
        let out = f();
        drop(guard);
        out
    }
}

impl Drop for MockTimeGuard {
    fn drop(&mut self) {
        set_mock_time(None);
    }
}

fn standards_map_for_freetaler_and_minuto() -> HashMap<String, String> {
    let minuto_toml = generate_signed_standard_toml("voucher_standards/minuto_v1/standard.toml");
    HashMap::from([
        (
            REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
            REGULAR_TEST_STANDARD_TOML.clone(),
        ),
        (
            MINUTO_STANDARD.0.immutable.identity.uuid.clone(),
            minuto_toml,
        ),
    ])
}

fn setup_profile_with_gender(
    dir: &Path,
    actor: &TestUser,
    name: &str,
    gender: &str,
    pw: &str,
) -> (AppService, String) {
    let (mut svc, _) = test_utils::setup_service_with_profile(dir, actor, name, pw);
    let mut profile = svc.with_wallet(|w| w.profile.to_public_profile()).unwrap();
    profile.first_name = Some(name.to_string());
    profile.gender = Some(gender.to_string());
    svc.update_public_profile(profile, Some(pw)).unwrap();
    let user_id = svc.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    (svc, user_id)
}

fn attach_detached_sig(
    creator: &mut AppService,
    signer: &mut AppService,
    local_id: &str,
    role: &str,
    standards: &HashMap<String, String>,
    pw: &str,
) -> Result<(), VoucherCoreError> {
    let signer_id = signer.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let creator_id = creator
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let req = creator
        .create_signing_request_bundle(
            local_id,
            ContainerConfig::TargetDid(signer_id, PrivacyMode::TrialDecryption),
            None,
            Some(pw),
        )
        .unwrap();
    let opened = signer.open_voucher_signing_request(&req, None).unwrap();
    let signer_details = signer
        .with_wallet(|w| w.profile.to_public_profile())
        .unwrap();
    let resp = signer
        .create_detached_signature_response_bundle(
            &opened.voucher,
            role,
            None,
            Some(signer_details),
            ContainerConfig::TargetDid(creator_id, PrivacyMode::TrialDecryption),
            Some(pw),
        )
        .unwrap();
    creator.process_and_attach_signature(&resp, standards, None, Some(pw))?;
    Ok(())
}

fn create_minuto_voucher(
    alice: &mut AppService,
    minuto_toml: &str,
    alice_id: &str,
    amount: &str,
    pw: &str,
) -> String {
    let v = alice
        .create_new_voucher(
            minuto_toml,
            NewVoucherData {
                nominal_value: ValueDefinition {
                    unit: MINUTO_STANDARD.0.immutable.blueprint.unit.clone(),
                    amount: amount.into(),
                    abbreviation: MINUTO_STANDARD.0.immutable.blueprint.abbreviation.clone(),
                    description: None,
                },
                creator_profile: PublicProfile {
                    id: Some(alice_id.into()),
                    first_name: Some("Alice".into()),
                    gender: Some("2".into()),
                    ..Default::default()
                },
                validity_duration: Some("P3Y".into()),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    Wallet::calculate_local_instance_id(&v, alice_id).unwrap()
}

#[test]
fn fix_12c_detached_signature_order_and_revalidation() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-12c";
        let standards = standards_map_for_freetaler_and_minuto();
        let minuto_toml = standards[&MINUTO_STANDARD.0.immutable.identity.uuid].clone();

        let (mut alice, alice_id) =
            setup_profile_with_gender(&dir.path().join("a"), &ACTORS.alice, "Alice", "2", pw);
        let (mut bob, _) =
            setup_profile_with_gender(&dir.path().join("b"), &ACTORS.bob, "Bob", "1", pw);
        let (mut charlie, _) =
            setup_profile_with_gender(&dir.path().join("c"), &ACTORS.charlie, "Charlie", "2", pw);
        let (mut david, _) =
            setup_profile_with_gender(&dir.path().join("d"), &ACTORS.david, "David", "1", pw);

        let minuto_lid = create_minuto_voucher(&mut alice, &minuto_toml, &alice_id, "60", pw);
        attach_detached_sig(
            &mut alice,
            &mut bob,
            &minuto_lid,
            "guarantor",
            &standards,
            pw,
        )
        .unwrap();

        // Case C: duplicate guarantor on Incomplete Minuto must fail with DuplicateIdentityDetected.
        let dup_res = attach_detached_sig(
            &mut alice,
            &mut bob,
            &minuto_lid,
            "guarantor",
            &standards,
            pw,
        );
        assert!(
            matches!(
                dup_res,
                Err(VoucherCoreError::Validation(
                    ValidationError::DuplicateIdentityDetected { .. }
                ))
            ),
            "Case C: duplicate guarantor on Incomplete Minuto must return DuplicateIdentityDetected, got {dup_res:?}"
        );

        // Case A: 2nd guarantor -> Active; 3rd guarantor must fail with CountOutOfBounds and stay Active.
        attach_detached_sig(
            &mut alice,
            &mut charlie,
            &minuto_lid,
            "guarantor",
            &standards,
            pw,
        )
        .unwrap();
        assert_eq!(
            alice
                .with_wallet(|w| w.get_voucher_instance(&minuto_lid).unwrap().status.clone())
                .unwrap(),
            VoucherStatus::Active
        );

        let third_res = attach_detached_sig(
            &mut alice,
            &mut david,
            &minuto_lid,
            "guarantor",
            &standards,
            pw,
        );
        assert!(
            matches!(
                third_res,
                Err(VoucherCoreError::Validation(
                    ValidationError::CountOutOfBounds { .. }
                ))
            ),
            "Case A: 3rd guarantor exceeding [2,2] must fail with CountOutOfBounds, got {third_res:?}"
        );
        assert_eq!(
            alice
                .with_wallet(|w| w.get_voucher_instance(&minuto_lid).unwrap().status.clone())
                .unwrap(),
            VoucherStatus::Active,
            "Case A: rejecting 3rd guarantor must keep voucher Active"
        );

        // Case B: Active FreeTaler [0, 12] + disallowed role "witness" must fail atomically and stay Active.
        let ft = alice
            .create_new_voucher(
                &REGULAR_TEST_STANDARD_TOML,
                NewVoucherData {
                    nominal_value: ValueDefinition {
                        amount: "20.00".into(),
                        ..Default::default()
                    },
                    creator_profile: PublicProfile {
                        id: Some(alice_id.clone()),
                        ..Default::default()
                    },
                    validity_duration: Some("P3Y".into()),
                    ..Default::default()
                },
                Some(pw),
            )
            .unwrap();
        let ft_lid = Wallet::calculate_local_instance_id(&ft, &alice_id).unwrap();
        let witness_res =
            attach_detached_sig(&mut alice, &mut bob, &ft_lid, "witness", &standards, pw);
        assert!(
            matches!(
                witness_res,
                Err(VoucherCoreError::Validation(
                    ValidationError::DisallowedSignatureRole { ref role }
                )) if role == "witness"
            ),
            "Case B: disallowed role must return DisallowedSignatureRole, got {witness_res:?}"
        );
        assert_eq!(
            alice
                .with_wallet(|w| w.get_voucher_instance(&ft_lid).unwrap().status.clone())
                .unwrap(),
            VoucherStatus::Active,
            "Case B: disallowed role on Active FreeTaler must stay Active"
        );
    });
}

#[test]
fn fix_12c_remove_voucher_signature_revalidates_status() {
    SignatureBypassGuard::run(|| {
        // Case D: FreeTaler [0, 12] with a blocking witness/guarantor scenario on an Incomplete voucher
        // transitions back to Active when the only failing condition was removed via remove_voucher_signature.
        let dir = tempdir().unwrap();
        let pw = "pw-12c-d";
        let standards = standards_map_for_freetaler_and_minuto();
        let (mut alice, alice_id) =
            setup_profile_with_gender(&dir.path().join("a"), &ACTORS.alice, "Alice", "2", pw);
        let v = alice
            .create_new_voucher(
                &REGULAR_TEST_STANDARD_TOML,
                NewVoucherData {
                    nominal_value: ValueDefinition {
                        amount: "20.00".into(),
                        ..Default::default()
                    },
                    creator_profile: PublicProfile {
                        id: Some(alice_id.clone()),
                        ..Default::default()
                    },
                    validity_duration: Some("P3Y".into()),
                    ..Default::default()
                },
                Some(pw),
            )
            .unwrap();
        let lid = Wallet::calculate_local_instance_id(&v, &alice_id).unwrap();
        let (mut bob, _) =
            setup_profile_with_gender(&dir.path().join("b"), &ACTORS.bob, "Bob", "1", pw);

        // Make a signed witness entry and put voucher in Incomplete manually via the pre-fix bug
        // (or attach a valid guarantor on Incomplete voucher) to test remove_voucher_signature revalidation.
        attach_detached_sig(&mut alice, &mut bob, &lid, "guarantor", &standards, pw).unwrap();
        let sig_id = alice
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .get(&lid)
                    .unwrap()
                    .voucher
                    .signatures
                    .iter()
                    .find(|s| s.role == "guarantor")
                    .unwrap()
                    .signature_id
                    .clone()
            })
            .unwrap();
        let profile_dir = alice
            .with_wallet(|_| ())
            .map(|_| dir.path().join("a"))
            .unwrap();
        drop(alice);

        let mut storage = FileStorage::new(
            std::fs::read_dir(&profile_dir)
                .unwrap()
                .filter_map(Result::ok)
                .find(|e| e.path().is_dir())
                .unwrap()
                .path(),
        );
        let auth = AuthMethod::Password(pw);
        let (mut wallet, identity) = Wallet::load(&storage, &auth, "test-id".to_string()).unwrap();
        wallet.voucher_store.vouchers.get_mut(&lid).unwrap().status =
            VoucherStatus::Incomplete { reasons: vec![] };
        wallet.save(&mut storage, &identity, &auth).unwrap();
        drop(wallet);

        let mut alice_reloaded = AppService::new(&dir.path().join("a")).unwrap();
        let folder = alice_reloaded.list_profiles().unwrap()[0]
            .folder_name
            .clone();
        alice_reloaded
            .login(&folder, pw, false, "test-id".into())
            .unwrap();
        alice_reloaded
            .remove_voucher_signature(&lid, &sig_id, &standards, Some(pw))
            .unwrap();
        let status = alice_reloaded
            .with_wallet(|w| w.get_voucher_instance(&lid).unwrap().status.clone())
            .unwrap();
        assert_eq!(
            status,
            VoucherStatus::Active,
            "remove_voucher_signature must revalidate standard rules and promote eligible voucher to Active, got {status:?}"
        );

        // Baseline negative check: removing a guarantor on Incomplete Minuto (needs 2) keeps it Incomplete.
        let minuto_toml = standards[&MINUTO_STANDARD.0.immutable.identity.uuid].clone();
        let minuto_lid =
            create_minuto_voucher(&mut alice_reloaded, &minuto_toml, &alice_id, "60", pw);
        attach_detached_sig(
            &mut alice_reloaded,
            &mut bob,
            &minuto_lid,
            "guarantor",
            &standards,
            pw,
        )
        .unwrap();
        let m_sig_id = alice_reloaded
            .with_wallet(|w| {
                w.get_voucher_instance(&minuto_lid)
                    .unwrap()
                    .voucher
                    .signatures
                    .iter()
                    .find(|s| s.role == "guarantor")
                    .unwrap()
                    .signature_id
                    .clone()
            })
            .unwrap();
        alice_reloaded
            .remove_voucher_signature(&minuto_lid, &m_sig_id, &standards, Some(pw))
            .unwrap();
        assert!(matches!(
            alice_reloaded
                .with_wallet(|w| w.get_voucher_instance(&minuto_lid).unwrap().status.clone())
                .unwrap(),
            VoucherStatus::Incomplete { .. }
        ));
    });
}

#[test]
fn fix_12a_self_transfer_exact_user_id_rejected_while_sai_subaccounts_allowed() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-12a";
        let (mut alice, _) = test_utils::setup_service_with_profile(
            &dir.path().join("a"),
            &ACTORS.alice,
            "Alice",
            pw,
        );
        let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();

        let (public_std, _) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
            s.immutable.identity.uuid = "00000000-0000-4000-8000-000000000012".into();
            s.immutable.features.privacy_mode =
                human_money_core::models::voucher_standard_definition::PrivacyMode::Public;
        });
        let public_toml = toml::to_string(&public_std).unwrap();
        let standards = HashMap::from([
            (
                REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
                REGULAR_TEST_STANDARD_TOML.clone(),
            ),
            (
                public_std.immutable.identity.uuid.clone(),
                public_toml.clone(),
            ),
        ]);

        let flex_v = alice
            .create_new_voucher(
                &REGULAR_TEST_STANDARD_TOML,
                NewVoucherData {
                    nominal_value: ValueDefinition {
                        amount: "50.00".into(),
                        ..Default::default()
                    },
                    creator_profile: PublicProfile {
                        id: Some(alice_id.clone()),
                        ..Default::default()
                    },
                    validity_duration: Some("P3Y".into()),
                    ..Default::default()
                },
                Some(pw),
            )
            .unwrap();
        let flex_lid = Wallet::calculate_local_instance_id(&flex_v, &alice_id).unwrap();

        let pub_v = alice
            .create_new_voucher(
                &public_toml,
                NewVoucherData {
                    nominal_value: ValueDefinition {
                        amount: "50.00".into(),
                        ..Default::default()
                    },
                    creator_profile: PublicProfile {
                        id: Some(alice_id.clone()),
                        ..Default::default()
                    },
                    validity_duration: Some("P3Y".into()),
                    ..Default::default()
                },
                Some(pw),
            )
            .unwrap();
        let pub_lid = Wallet::calculate_local_instance_id(&pub_v, &alice_id).unwrap();

        let before_fp_len = alice
            .with_wallet(|w| w.own_fingerprints.history.len())
            .unwrap();

        // 1. Flexible self-split and Public self-full must both fail without mutating state.
        let flex_split_err = alice.create_transfer_bundle(
            MultiTransferRequest::new(
                alice_id.clone(),
                vec![SourceTransfer {
                    local_instance_id: flex_lid.clone(),
                    amount_to_send: "10.00".into(),
                }],
            ),
            &standards,
            None,
            Some(pw),
        );
        assert!(
            matches!(
                flex_split_err,
                Err(VoucherCoreError::Wallet(
                    WalletError::SelfTransferNotAllowed
                ))
            ),
            "self-split in Flexible mode must fail with SelfTransferNotAllowed, got {flex_split_err:?}"
        );

        let pub_full_err = alice.create_transfer_bundle(
            MultiTransferRequest::new(
                alice_id.clone(),
                vec![SourceTransfer {
                    local_instance_id: pub_lid.clone(),
                    amount_to_send: "50.00".into(),
                }],
            ),
            &standards,
            None,
            Some(pw),
        );
        assert!(
            matches!(
                pub_full_err,
                Err(VoucherCoreError::Wallet(
                    WalletError::SelfTransferNotAllowed
                ))
            ),
            "self-full-transfer in Public mode must fail with SelfTransferNotAllowed, got {pub_full_err:?}"
        );

        assert_eq!(
            alice
                .with_wallet(|w| w.get_voucher_instance(&flex_lid).unwrap().status.clone())
                .unwrap(),
            VoucherStatus::Active
        );
        assert_eq!(
            alice
                .with_wallet(|w| w.get_voucher_instance(&pub_lid).unwrap().status.clone())
                .unwrap(),
            VoucherStatus::Active
        );
        assert_eq!(
            alice
                .with_wallet(|w| w.own_fingerprints.history.len())
                .unwrap(),
            before_fp_len
        );

        // 2. Positive baseline: sending to distinct SAI subaccount with same root key MUST remain allowed.
        let sai_subaccount_id =
            create_user_id(&ACTORS.alice.identity.public_key, Some("biz")).unwrap();
        let sai_ok = alice.create_transfer_bundle(
            MultiTransferRequest::new(
                sai_subaccount_id,
                vec![SourceTransfer {
                    local_instance_id: flex_lid,
                    amount_to_send: "10.00".into(),
                }],
            ),
            &standards,
            None,
            Some(pw),
        );
        assert!(
            sai_ok.is_ok(),
            "transfer to distinct SAI subaccount must stay permitted: {sai_ok:?}"
        );
    });
}

fn reseal_bundle_with_note(
    mut inner: TransactionBundle,
    bob_ident: &human_money_core::UserIdentity,
    alice_id: &str,
    note: &str,
) -> Vec<u8> {
    inner.notes = Some(note.to_string());
    let mut for_hash = inner.clone();
    for_hash.bundle_id = String::new();
    for_hash.sender_signature = String::new();
    inner.bundle_id = get_hash(to_canonical_json(&for_hash).unwrap());
    inner.sender_signature =
        bs58::encode(sign_ed25519(&bob_ident.signing_key, inner.bundle_id.as_bytes()).to_bytes())
            .into_string();
    let sealed = SecureContainer::seal(
        bob_ident,
        &ContainerConfig::TargetDid(alice_id.to_string(), PrivacyMode::CleartextRouting),
        to_canonical_json(&inner).unwrap().as_bytes(),
        PayloadType::TransactionBundle,
    )
    .unwrap();
    serde_json::to_vec(&sealed).unwrap()
}

#[test]
fn fix_16a_local_history_survives_phase1_and_no_duplicate_redeem_credit() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-16a";
        let (public_std, _) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
            s.immutable.identity.uuid = "00000000-0000-4000-8000-000000000012".into();
            s.immutable.features.privacy_mode =
                human_money_core::models::voucher_standard_definition::PrivacyMode::Public;
        });
        let public_toml = toml::to_string(&public_std).unwrap();
        let standards = HashMap::from([(
            public_std.immutable.identity.uuid.clone(),
            public_toml.clone(),
        )]);

        let (mut alice, _) = test_utils::setup_service_with_profile(
            &dir.path().join("a"),
            &ACTORS.alice,
            "Alice",
            pw,
        );
        let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        let (mut bob, _) =
            test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
        let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

        // Issue voucher 400 days ago with P1Y validity so `valid_until` month-end already passed.
        let past_issue = Utc::now() - Duration::days(400);
        let v = MockTimeGuard::run(past_issue, || {
            alice
                .create_new_voucher(
                    &public_toml,
                    NewVoucherData {
                        nominal_value: ValueDefinition {
                            amount: "50.00".into(),
                            ..Default::default()
                        },
                        creator_profile: PublicProfile {
                            id: Some(alice_id.clone()),
                            ..Default::default()
                        },
                        validity_duration: Some("P1Y".into()),
                        ..Default::default()
                    },
                    Some(pw),
                )
                .unwrap()
        });
        let alice_lid = Wallet::calculate_local_instance_id(&v, &alice_id).unwrap();
        let b_ab = MockTimeGuard::run(past_issue + Duration::days(1), || {
            alice
                .create_transfer_bundle(
                    MultiTransferRequest::new(
                        bob_id,
                        vec![SourceTransfer {
                            local_instance_id: alice_lid,
                            amount_to_send: "50.00".into(),
                        }],
                    ),
                    &standards,
                    None,
                    Some(pw),
                )
                .unwrap()
        });
        MockTimeGuard::run(past_issue + Duration::days(2), || {
            bob.receive_bundle(&b_ab.bundle_bytes, &standards, None, Some(pw), false)
                .unwrap();
        });
        let bob_lid = bob
            .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
            .unwrap();

        // Bob sends post-expiry courtesy `redeem` back to Alice.
        let redeem_bundle = bob
            .create_transfer_bundle(
                MultiTransferRequest::new(
                    alice_id.clone(),
                    vec![SourceTransfer {
                        local_instance_id: bob_lid,
                        amount_to_send: "50.00".into(),
                    }],
                ),
                &standards,
                None,
                Some(pw),
            )
            .unwrap();
        let _redeem_recv = alice
            .receive_bundle(
                &redeem_bundle.bundle_bytes,
                &standards,
                None,
                Some(pw),
                false,
            )
            .unwrap();
        let bob_folder = bob.list_profiles().unwrap()[0].folder_name.clone();
        bob.logout();
        let (_, bob_ident) = Wallet::load(
            &FileStorage::new(dir.path().join("b").join(&bob_folder)),
            &AuthMethod::Password(pw),
            "test-id".into(),
        )
        .unwrap();
        let alice_ident = ACTORS.alice.identity.clone();
        let container: SecureContainer =
            serde_json::from_slice(&redeem_bundle.bundle_bytes).unwrap();
        let opened = container.open(Some(&alice_ident), None).unwrap();
        let inner_bundle: TransactionBundle = serde_json::from_slice(&opened).unwrap();
        let replay_bytes = reseal_bundle_with_note(
            inner_bundle.clone(),
            &bob_ident,
            &alice_id,
            "replay-attempt",
        );

        // Phase-1 cleanup must retain local_history within 2-year archive grace period.
        let local_hist_before = alice
            .with_wallet(|w| {
                w.known_fingerprints
                    .local_history
                    .values()
                    .map(|v| v.len())
                    .sum::<usize>()
            })
            .unwrap();
        assert!(local_hist_before > 0);
        let alice_folder = alice.list_profiles().unwrap()[0].folder_name.clone();
        alice.logout();
        alice
            .login(&alice_folder, pw, true, "test-id".into())
            .unwrap();
        let local_hist_len = alice
            .with_wallet(|w| {
                w.known_fingerprints
                    .local_history
                    .values()
                    .map(|v| v.len())
                    .sum::<usize>()
            })
            .unwrap();
        assert_eq!(
            local_hist_len, local_hist_before,
            "Phase 1 must retain local_history entries within grace period, before={local_hist_before} after={local_hist_len}"
        );

        let replay_res = alice.receive_bundle(&replay_bytes, &standards, None, Some(pw), false);
        assert!(
            matches!(
                replay_res,
                Err(VoucherCoreError::TransactionFingerprintAlreadyKnown { .. })
            ),
            "re-submitting redeemed voucher must fail with TransactionFingerprintAlreadyKnown, got {replay_res:?}"
        );
    });
}

#[test]
fn fix_16a_duplicate_local_id_ingress_never_double_credits() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-16a-did";
        let (public_std, _) = create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
            s.immutable.identity.uuid = "00000000-0000-4000-8000-000000000116".into();
            s.immutable.features.privacy_mode =
                human_money_core::models::voucher_standard_definition::PrivacyMode::Public;
        });
        let public_toml = toml::to_string(&public_std).unwrap();
        let standards = HashMap::from([(
            public_std.immutable.identity.uuid.clone(),
            public_toml.clone(),
        )]);

        let (mut alice, prof_a) = test_utils::setup_service_with_profile(
            &dir.path().join("a"),
            &ACTORS.alice,
            "Alice",
            pw,
        );
        let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        let (mut bob, prof_b) =
            test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
        let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

        let v = alice
            .create_new_voucher(
                &public_toml,
                NewVoucherData {
                    nominal_value: ValueDefinition {
                        amount: "50.00".into(),
                        ..Default::default()
                    },
                    creator_profile: PublicProfile {
                        id: Some(alice_id.clone()),
                        ..Default::default()
                    },
                    validity_duration: Some("P1Y".into()),
                    ..Default::default()
                },
                Some(pw),
            )
            .unwrap();
        let alice_lid = Wallet::calculate_local_instance_id(&v, &alice_id).unwrap();
        let b_ab = alice
            .create_transfer_bundle(
                MultiTransferRequest::new(
                    bob_id,
                    vec![SourceTransfer {
                        local_instance_id: alice_lid,
                        amount_to_send: "50.00".into(),
                    }],
                ),
                &standards,
                None,
                Some(pw),
            )
            .unwrap();
        bob.receive_bundle(&b_ab.bundle_bytes, &standards, None, Some(pw), false)
            .unwrap();
        let bob_lid = bob
            .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
            .unwrap();

        let redeem_bundle = bob
            .create_transfer_bundle(
                MultiTransferRequest::new(
                    alice_id.clone(),
                    vec![SourceTransfer {
                        local_instance_id: bob_lid,
                        amount_to_send: "50.00".into(),
                    }],
                ),
                &standards,
                None,
                Some(pw),
            )
            .unwrap();
        alice
            .receive_bundle(
                &redeem_bundle.bundle_bytes,
                &standards,
                None,
                Some(pw),
                false,
            )
            .unwrap();

        bob.logout();
        let (_, bob_ident) = Wallet::load(
            &FileStorage::new(dir.path().join("b").join(&prof_b.folder_name)),
            &AuthMethod::Password(pw),
            "test-id".into(),
        )
        .unwrap();
        let container: SecureContainer =
            serde_json::from_slice(&redeem_bundle.bundle_bytes).unwrap();
        let opened = container.open(Some(&ACTORS.alice.identity), None).unwrap();
        let inner_bundle: TransactionBundle = serde_json::from_slice(&opened).unwrap();
        let replay2_bytes = reseal_bundle_with_note(
            inner_bundle,
            &bob_ident,
            &alice_id,
            "replay-defense-in-depth",
        );

        // Even if all fingerprint caches are lost while the instance remains in `voucher_store`,
        // `process_bundle` on an existing `local_id` must neither credit `transfer_summary`
        // nor emit a second `TransferReceived` event.
        alice.logout();
        let st = FileStorage::new(dir.path().join("a").join(&prof_a.folder_name));
        let auth = AuthMethod::Password(pw);
        let (mut w_a, id_a) = Wallet::load(&st, &auth, "test-id".into()).unwrap();
        w_a.known_fingerprints.local_history.clear();
        w_a.known_fingerprints.foreign_fingerprints.clear();
        w_a.own_fingerprints.history.clear();
        let pending_before = w_a.pending_events.len();

        let std_defs = HashMap::from([(public_std.immutable.identity.uuid.clone(), public_std)]);
        let dup_recv = w_a
            .process_encrypted_transaction_bundle(&id_a, &replay2_bytes, None, &std_defs)
            .unwrap();
        assert!(
            dup_recv.transfer_summary.summable_amounts.is_empty()
                && dup_recv.transfer_summary.countable_items.is_empty()
                && dup_recv.involved_vouchers_details.is_empty(),
            "duplicate local_id ingress must not credit transfer_summary, got {dup_recv:?}"
        );
        assert_eq!(w_a.pending_events.len(), pending_before);
    });
}

#[test]
fn fix_11a2_login_checks_integrity_before_flushing_pending_events() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-11a2";
        let (mut alice, profile) =
            test_utils::setup_service_with_profile(dir.path(), &ACTORS.alice, "Alice", pw);
        let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();

        // Create a valid active voucher at current time so seal timestamp is current (within 30d window).
        alice
            .create_new_voucher(
                &REGULAR_TEST_STANDARD_TOML,
                NewVoucherData {
                    nominal_value: ValueDefinition {
                        amount: "10.00".into(),
                        ..Default::default()
                    },
                    creator_profile: PublicProfile {
                        id: Some(alice_id),
                        ..Default::default()
                    },
                    validity_duration: Some("P1Y".into()),
                    ..Default::default()
                },
                Some(pw),
            )
            .unwrap();
        alice
            .enable_secondary_auth(pw, "sec-pin-11a2", SecondaryScope::DailyPay)
            .unwrap();
        assert_eq!(
            alice.check_integrity(Some(pw)).unwrap(),
            IntegrityReport::Valid
        );
        alice.logout();

        // Corrupt/delete known_fingerprints.enc while logged out and expire voucher so pending_events triggers.
        let mut storage = FileStorage::new(dir.path().join(&profile.folder_name));
        let auth = AuthMethod::Password(pw);
        let (mut w, ident) = Wallet::load(&storage, &auth, "test-id".into()).unwrap();
        let lid = w.voucher_store.vouchers.keys().next().unwrap().clone();
        w.voucher_store
            .vouchers
            .get_mut(&lid)
            .unwrap()
            .voucher
            .valid_until = (Utc::now() - Duration::seconds(5)).to_rfc3339();
        w.voucher_store.vouchers.get_mut(&lid).unwrap().status = VoucherStatus::Active;
        w.save(&mut storage, &ident, &auth).unwrap();
        drop(w);

        let kf_path = dir
            .path()
            .join(&profile.folder_name)
            .join("known_fingerprints.enc");
        std::fs::remove_file(&kf_path).unwrap();

        alice
            .login(&profile.folder_name, pw, false, "test-id".into())
            .unwrap();
        let report = alice.check_integrity(Some(pw)).unwrap();
        assert!(
            matches!(report, IntegrityReport::MissingItems(_)),
            "login must NOT overwrite storage_integrity.json when files are missing, got {report:?}"
        );
        alice.logout();

        // Secondary login must enforce the identical pre-flush integrity gate.
        alice
            .login_with_secondary(
                &profile.folder_name,
                "sec-pin-11a2",
                false,
                "test-id".into(),
            )
            .unwrap();
        let sec_report = alice.check_integrity(Some(pw)).unwrap();
        assert!(
            matches!(sec_report, IntegrityReport::MissingItems(_)),
            "login_with_secondary must NOT overwrite storage_integrity.json when files are missing, got {sec_report:?}"
        );
        alice.logout();

        // Positive baseline: intact disk state flushes VoucherExpired cleanly and remains Valid.
        let (mut alice_ok, prof_ok) = test_utils::setup_service_with_profile(
            &dir.path().join("ok"),
            &ACTORS.bob,
            "BobOk",
            pw,
        );
        let ok_id = alice_ok
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();
        alice_ok
            .create_new_voucher(
                &REGULAR_TEST_STANDARD_TOML,
                NewVoucherData {
                    nominal_value: ValueDefinition {
                        amount: "10.00".into(),
                        ..Default::default()
                    },
                    creator_profile: PublicProfile {
                        id: Some(ok_id),
                        ..Default::default()
                    },
                    validity_duration: Some("P1Y".into()),
                    ..Default::default()
                },
                Some(pw),
            )
            .unwrap();
        alice_ok.logout();
        let mut st_ok = FileStorage::new(dir.path().join("ok").join(&prof_ok.folder_name));
        let (mut w_ok, id_ok) = Wallet::load(&st_ok, &auth, "test-id".into()).unwrap();
        let lid_ok = w_ok.voucher_store.vouchers.keys().next().unwrap().clone();
        w_ok.voucher_store
            .vouchers
            .get_mut(&lid_ok)
            .unwrap()
            .voucher
            .valid_until = (Utc::now() - Duration::seconds(5)).to_rfc3339();
        w_ok.voucher_store.vouchers.get_mut(&lid_ok).unwrap().status = VoucherStatus::Active;
        w_ok.save(&mut st_ok, &id_ok, &auth).unwrap();
        human_money_core::storage::seal_service::SealService::persist_seal_for_wallet_state(
            &mut st_ok, &id_ok, &auth, &w_ok,
        )
        .unwrap();
        drop(w_ok);
        alice_ok
            .login(&prof_ok.folder_name, pw, false, "test-id".into())
            .unwrap();
        assert_eq!(
            alice_ok.check_integrity(Some(pw)).unwrap(),
            IntegrityReport::Valid
        );
    });
}

#[test]
fn fix_19b3_endorsement_overview_retains_quarantined_guarantees() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-19b3";
        let standards = standards_map_for_freetaler_and_minuto();
        let minuto_toml = standards[&MINUTO_STANDARD.0.immutable.identity.uuid].clone();

        let (mut alice, alice_id) =
            setup_profile_with_gender(&dir.path().join("a"), &ACTORS.alice, "Alice", "2", pw);
        let (mut bob, bob_id) =
            setup_profile_with_gender(&dir.path().join("b"), &ACTORS.bob, "Bob", "1", pw);

        let v = alice
            .create_new_voucher(
                &minuto_toml,
                NewVoucherData {
                    nominal_value: ValueDefinition {
                        unit: MINUTO_STANDARD.0.immutable.blueprint.unit.clone(),
                        amount: "100".into(),
                        abbreviation: MINUTO_STANDARD.0.immutable.blueprint.abbreviation.clone(),
                        description: None,
                    },
                    creator_profile: PublicProfile {
                        id: Some(alice_id.clone()),
                        first_name: Some("Alice".into()),
                        gender: Some("2".into()),
                        ..Default::default()
                    },
                    validity_duration: Some("P3Y".into()),
                    ..Default::default()
                },
                Some(pw),
            )
            .unwrap();
        let alice_lid = Wallet::calculate_local_instance_id(&v, &alice_id).unwrap();

        let req = alice
            .create_signing_request_bundle(
                &alice_lid,
                ContainerConfig::TargetDid(bob_id, PrivacyMode::TrialDecryption),
                None,
                Some(pw),
            )
            .unwrap();
        let opened = bob.open_voucher_signing_request(&req, None).unwrap();
        bob.create_detached_signature_response_bundle(
            &opened.voucher,
            "guarantor",
            None,
            None,
            ContainerConfig::TargetDid(alice_id, PrivacyMode::TrialDecryption),
            Some(pw),
        )
        .unwrap();

        // Quarantine Bob's endorsed record.
        let bob_lid = bob
            .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
            .unwrap();
        let bob_folder = bob.list_profiles().unwrap()[0].folder_name.clone();
        bob.logout();
        let mut storage = FileStorage::new(dir.path().join("b").join(&bob_folder));
        let auth = AuthMethod::Password(pw);
        let (mut bob_w, bob_ident) = Wallet::load(&storage, &auth, "test-id".into()).unwrap();
        bob_w
            .voucher_store
            .vouchers
            .get_mut(&bob_lid)
            .unwrap()
            .status = VoucherStatus::Quarantined {
            reason: "creator double spend".into(),
        };
        bob_w.save(&mut storage, &bob_ident, &auth).unwrap();
        drop(bob_w);
        bob.login(&bob_folder, pw, false, "test-id".into()).unwrap();

        let overview = bob.get_endorsement_overview().unwrap();
        assert_eq!(
            overview.groups.len(),
            1,
            "Quarantined guarantee bucket must remain visible in get_endorsement_overview"
        );
        let group = &overview.groups[0];
        assert_eq!(group.given_active_total, "100");
        assert_eq!(group.all_entries.len(), 1);
        assert_eq!(group.all_entries[0].direction, EndorsementDirection::Given);
        assert_eq!(group.all_entries[0].nominal_amount, "100");
        assert!(
            group.all_entries[0].is_quarantined,
            "quarantined guarantee entry must flag is_quarantined = true"
        );
    });
}

#[test]
fn fix_19a_5_cel_empty_parens_rejected_without_panic() {
    for expr in ["().all(x, x)", "( ).all(x, x)", "(//x\n).all(x, x)", "(())"] {
        let res = DynamicPolicyEngine::validate_cel_syntax(expr);
        assert!(
            matches!(&res, Err(PolicyEngineError::CompilationError(msg)) if !msg.contains("aborted")),
            "{expr} must fail cleanly in pre-parse budget scan before cel-parser panic/abort, got {res:?}"
        );
    }

    // Positive baselines: zero-arg function calls (including inline comments) and valid lists must pass.
    assert!(DynamicPolicyEngine::validate_cel_syntax("Voucher.transactions.size() > 0").is_ok());
    assert!(
        DynamicPolicyEngine::validate_cel_syntax("Voucher.transactions.size // ok\n () > 0")
            .is_ok()
    );
    assert!(DynamicPolicyEngine::validate_cel_syntax("[].all(x, x)").is_ok());
}
