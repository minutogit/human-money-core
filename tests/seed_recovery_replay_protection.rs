//! Fail-First & Exploit Integration Tests for PLAN-06 (`CORE_SEED_RECOVERY_REPLAY_PROTECTION_PLAN.md`).
//!
//! Covers `ARCH-A4-K2` (`1..=5`):
//! 1. `SeedOnlyRecovery` initializes `epoch = 1` + removes silent 15-minute Zone 0.
//! 2. `step2_time_and_epoch` aggregates worst zone across all vouchers in a multi-voucher bundle.
//! 3. `force_accept_tolerance_bundle = true` requires `AccessMode::Full` in both
//!    `receive_bundle_with_companions` and `complete_checkout_purchase_with_companions`.
//! 4. Valid competing L2 `LockEntry` at outgoing slot `k+1` (Public AND Stealth) rejects replay with
//!    `Error::BundleAlreadySpentOnL2` and atomic rollback.
//! 5. Tolerance bundles land in `PendingReconciliation` (never blind `Active`) unless L2 `N/N` 404 is proven.

use std::collections::{BTreeMap, HashMap};

use chrono::{Duration, SecondsFormat, Utc};
use ed25519_dalek::{Signer, SigningKey};
use human_money_core::app_service::AppService;
use human_money_core::error::{AppError, VoucherCoreError};
use human_money_core::humoco_proto::{
    AnchorAuthority, AnchorManifest, GenesisTicket, LockEntry, LockReceipt, LockReceiptKind,
    NominatedBy, derive_anchor_mig_seed, derive_bucket, derive_slot, encode_quarter,
};
use human_money_core::models::layer2_api::{ObservedSlotState, ReceiveL2Evidence};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition, Voucher};
use human_money_core::services::bundle_processor::{
    create_and_encrypt_bundle_with_causal_outputs, open_and_verify_bundle,
};
use human_money_core::services::crypto::decode_bs58_fixed;
use human_money_core::services::l2_gateway::sign_root_mig_auth;
use human_money_core::services::utils::set_mock_time;
use human_money_core::storage::SecondaryScope;
use human_money_core::test_utils::{
    self, ACTORS, REGULAR_TEST_STANDARD, REGULAR_TEST_STANDARD_TOML, TestUser,
};
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use human_money_core::{MnemonicLanguage, ProfileCreationOrigin, Wallet, set_signature_bypass};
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
    fn at<T>(dt: chrono::DateTime<Utc>, f: impl FnOnce() -> T) -> T {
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

fn standards_map() -> HashMap<String, String> {
    HashMap::from([(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD_TOML.clone(),
    )])
}

fn setup_actor(
    dir: &std::path::Path,
    actor: &TestUser,
    name: &str,
    pw: &str,
) -> (AppService, String) {
    let (svc, _) = test_utils::setup_service_with_profile(dir, actor, name, pw);
    let id = svc.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    (svc, id)
}

fn create_offline_voucher_and_transfer(
    sender: &mut AppService,
    sender_id: &str,
    recipient_id: &str,
    standards: &HashMap<String, String>,
    pw: &str,
    amount: &str,
    dt: chrono::DateTime<Utc>,
) -> Vec<u8> {
    MockTimeGuard::at(dt - Duration::seconds(5), || {
        let v = sender
            .create_new_voucher(
                &REGULAR_TEST_STANDARD_TOML,
                NewVoucherData {
                    nominal_value: ValueDefinition {
                        amount: amount.into(),
                        ..Default::default()
                    },
                    creator_profile: PublicProfile {
                        id: Some(sender_id.to_string()),
                        ..Default::default()
                    },
                    validity_duration: Some("P3Y".into()),
                    ..Default::default()
                },
                Some(pw),
            )
            .unwrap();
        let lid = Wallet::calculate_local_instance_id(&v, sender_id).unwrap();
        MockTimeGuard::at(dt, || {
            sender
                .create_transfer_bundle(
                    MultiTransferRequest {
                        recipient_id: recipient_id.to_string(),
                        sources: vec![SourceTransfer {
                            local_instance_id: lid,
                            amount_to_send: amount.into(),
                        }],
                        ..Default::default()
                    },
                    standards,
                    None,
                    Some(pw),
                )
                .unwrap()
                .bundle_bytes
        })
    })
}

fn build_committee(
    creator_mig_pub: [u8; 32],
    server_keys: &[SigningKey],
    threshold: u8,
    retain_until_quarter: u16,
) -> (AnchorManifest, Vec<GenesisTicket>, [u8; 32]) {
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
                    NominatedBy::Creator,
                )
            })
            .collect(),
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub,
            cosigner_mig_pubs: vec![],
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

fn mint_anchored_voucher_at(
    creator: &mut AppService,
    pw: &str,
    anchor_nonce: &[u8],
    server_keys: &[SigningKey],
    threshold: u8,
    amount: &str,
    dt: chrono::DateTime<Utc>,
) -> (Voucher, String, AnchorManifest, [u8; 32]) {
    let mig_seed =
        derive_anchor_mig_seed(&ACTORS.alice.identity.signing_key.to_bytes(), anchor_nonce)
            .unwrap();
    let mig_sk = SigningKey::from_bytes(&mig_seed);
    let retain_q = encode_quarter(2035, 4).unwrap();
    let (manifest, tickets, anchor_id) = build_committee(
        mig_sk.verifying_key().to_bytes(),
        server_keys,
        threshold,
        retain_q,
    );

    MockTimeGuard::at(dt, || {
        creator
            .register_l2_anchor_template_with_nonce(
                manifest.clone(),
                tickets,
                Some(anchor_nonce),
                Some(pw),
            )
            .unwrap();
        let creator_id = creator
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();
        let voucher = creator
            .create_new_voucher(
                &REGULAR_TEST_STANDARD_TOML,
                NewVoucherData {
                    creator_profile: PublicProfile {
                        id: Some(creator_id),
                        ..Default::default()
                    },
                    nominal_value: ValueDefinition {
                        amount: amount.into(),
                        ..Default::default()
                    },
                    validity_duration: Some("P3Y".into()),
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
            decode_bs58_fixed::<32>(init.sender_ephemeral_pub.as_deref().unwrap(), "gen_pub")
                .unwrap();
        let root_mig_sig = sign_root_mig_auth(&mig_sk, &anchor_id, &root_slot, &gen_pub);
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
        (voucher, local_id, manifest, anchor_id)
    })
}

#[allow(clippy::too_many_arguments)]
fn send_anchored_voucher_at(
    creator: &mut AppService,
    local_id: &str,
    recipient_id: &str,
    standards: &HashMap<String, String>,
    pw: &str,
    amount: &str,
    use_privacy_mode: bool,
    dt: chrono::DateTime<Utc>,
) -> Vec<u8> {
    MockTimeGuard::at(dt, || {
        creator
            .create_transfer_bundle_with_l2_intents(
                MultiTransferRequest {
                    recipient_id: recipient_id.to_string(),
                    sources: vec![SourceTransfer {
                        local_instance_id: local_id.to_string(),
                        amount_to_send: amount.into(),
                    }],
                    use_privacy_mode: Some(use_privacy_mode),
                    ..Default::default()
                },
                standards,
                None,
                Some(pw),
                0,
            )
            .unwrap()
            .bundle_bytes
    })
}

fn sign_first_write_receipt(
    sk: &SigningKey,
    anchor_id: &[u8; 32],
    slot: [u8; 32],
    child_lock: [u8; 32],
    retain_until_quarter: u16,
    manifest_revision: u64,
    recipient_nonce: [u8; 32],
) -> LockReceipt {
    let lp = sk.verifying_key().to_bytes();
    let mut r = LockReceipt {
        kind: LockReceiptKind::FirstWrite,
        lock_pub: lp,
        bucket: derive_bucket(anchor_id, &lp),
        slot,
        child_lock,
        entry_hash: [0x55; 32],
        retain_until_quarter,
        manifest_revision,
        write_seq: 1,
        bucket_head: [0x66; 32],
        recipient_nonce,
        sig: [0; 64],
    };
    r.sig = sk.sign(&r.digest()).to_bytes();
    r
}

fn seed_recovery_profile(
    dir: &std::path::Path,
    actor: &TestUser,
    name: &str,
    pw: &str,
    origin: ProfileCreationOrigin,
) -> AppService {
    let mut svc = AppService::new(dir).unwrap();
    svc.create_profile(
        name,
        &actor.mnemonic,
        actor.passphrase,
        actor.prefix,
        pw,
        MnemonicLanguage::English,
        format!("dev-{name}"),
        true,
        origin,
    )
    .unwrap();
    svc
}

fn build_outgoing_entry_via_old_device(
    bob_old: &mut AppService,
    charlie_id: &str,
    bundle_bytes: &[u8],
    standards: &HashMap<String, String>,
    pw: &str,
    dt_receive: chrono::DateTime<Utc>,
    use_privacy_mode: bool,
) -> (String, String, LockEntry) {
    let res = MockTimeGuard::at(dt_receive, || {
        bob_old
            .receive_bundle_with_companions(
                bundle_bytes,
                standards,
                None,
                Some(pw),
                false,
                None,
                |_, _| Ok(Vec::new()),
            )
            .unwrap()
    });
    let lid = res.involved_vouchers[0].clone();
    let voucher_id = res.involved_vouchers_details[0].voucher_id.clone();
    MockTimeGuard::at(dt_receive + Duration::seconds(10), || {
        bob_old
            .create_transfer_bundle_with_l2_intents(
                MultiTransferRequest {
                    recipient_id: charlie_id.to_string(),
                    sources: vec![SourceTransfer {
                        local_instance_id: lid.clone(),
                        amount_to_send: res.involved_vouchers_details[0].amount.clone(),
                    }],
                    use_privacy_mode: Some(use_privacy_mode),
                    ..Default::default()
                },
                standards,
                None,
                Some(pw),
                0,
            )
            .unwrap();
    });
    let intent = bob_old.pending_l2_send_intent(&lid).unwrap();
    let entry = intent.entries.last().unwrap().clone();
    (lid, voucher_id, entry)
}

#[test]
fn seed_only_recovery_initializes_epoch_one_and_removes_silent_zone_zero() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-plan06-1";
        let standards = standards_map();
        let t_now = Utc::now();

        let (mut alice, alice_id) =
            setup_actor(&dir.path().join("alice"), &ACTORS.alice, "Alice", pw);

        let bob_fresh = MockTimeGuard::at(t_now, || {
            seed_recovery_profile(
                &dir.path().join("bob_fresh"),
                &ACTORS.bob,
                "BobFresh",
                pw,
                ProfileCreationOrigin::Fresh,
            )
        });
        let fresh_seal = bob_fresh.get_current_seal().unwrap().unwrap();
        assert_eq!(
            fresh_seal.payload.epoch, 0,
            "Fresh profile must start at epoch 0"
        );

        let mut bob_rec = MockTimeGuard::at(t_now, || {
            seed_recovery_profile(
                &dir.path().join("bob_rec"),
                &ACTORS.bob,
                "BobRec",
                pw,
                ProfileCreationOrigin::SeedOnlyRecovery,
            )
        });
        let rec_seal = bob_rec.get_current_seal().unwrap().unwrap();
        assert_eq!(
            rec_seal.payload.epoch, 1,
            "ARCH-A4-K2: SeedOnlyRecovery profile must initialize at epoch 1"
        );
        assert_eq!(
            rec_seal.payload.epoch_start_time,
            t_now.to_rfc3339_opts(SecondsFormat::Micros, true),
            "SeedOnlyRecovery seal epoch_start_time must equal recovery creation time"
        );
        let bob_id = bob_rec
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();

        let bundle_5min = create_offline_voucher_and_transfer(
            &mut alice,
            &alice_id,
            &bob_id,
            &standards,
            pw,
            "20.00",
            t_now - Duration::minutes(5),
        );

        let err = bob_rec.receive_bundle_with_companions(
            &bundle_5min,
            &standards,
            None,
            Some(pw),
            false,
            None,
            |_, _| Ok(Vec::new()),
        );
        assert!(
            matches!(err, Err(VoucherCoreError::BundleInRecoveryToleranceZone)),
            "ARCH-A4-K2: 5-minute pre-epoch bundle must trigger BundleInRecoveryToleranceZone (Zone 0 removed), got {err:?}"
        );
    });
}

#[test]
fn epoch_pipeline_aggregates_worst_zone_across_all_bundle_vouchers() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-plan06-2";
        let standards = standards_map();
        let t_now = Utc::now();

        let (mut alice, alice_id) =
            setup_actor(&dir.path().join("alice"), &ACTORS.alice, "Alice", pw);
        let mut bob = MockTimeGuard::at(t_now, || {
            seed_recovery_profile(
                &dir.path().join("bob"),
                &ACTORS.bob,
                "Bob",
                pw,
                ProfileCreationOrigin::SeedOnlyRecovery,
            )
        });
        let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

        let bob_identity = bob.with_wallet_and_identity(|_, id| id.clone()).unwrap();
        let alice_identity = alice.with_wallet_and_identity(|_, id| id.clone()).unwrap();

        let b_2h = open_and_verify_bundle(
            &bob_identity,
            &create_offline_voucher_and_transfer(
                &mut alice,
                &alice_id,
                &bob_id,
                &standards,
                pw,
                "10.00",
                t_now - Duration::hours(2),
            ),
        )
        .unwrap();
        let b_10d = open_and_verify_bundle(
            &bob_identity,
            &create_offline_voucher_and_transfer(
                &mut alice,
                &alice_id,
                &bob_id,
                &standards,
                pw,
                "10.00",
                t_now - Duration::days(10),
            ),
        )
        .unwrap();
        let b_40d = open_and_verify_bundle(
            &bob_identity,
            &create_offline_voucher_and_transfer(
                &mut alice,
                &alice_id,
                &bob_id,
                &standards,
                pw,
                "10.00",
                t_now - Duration::days(40),
            ),
        )
        .unwrap();

        let merge_causal = |a: &BTreeMap<String, _>, b: &BTreeMap<String, _>| {
            let mut m = a.clone();
            m.extend(b.clone());
            m
        };

        let (mixed_40d_bytes, _) = MockTimeGuard::at(t_now - Duration::hours(2), || {
            create_and_encrypt_bundle_with_causal_outputs(
                &alice_identity,
                vec![b_2h.vouchers[0].clone(), b_40d.vouchers[0].clone()],
                &bob_id,
                None,
                Vec::new(),
                Vec::new(),
                None,
                merge_causal(&b_2h.causal_outputs, &b_40d.causal_outputs),
            )
            .unwrap()
        });
        let (mixed_10d_bytes, _) = MockTimeGuard::at(t_now - Duration::hours(2), || {
            create_and_encrypt_bundle_with_causal_outputs(
                &alice_identity,
                vec![b_2h.vouchers[0].clone(), b_10d.vouchers[0].clone()],
                &bob_id,
                None,
                Vec::new(),
                Vec::new(),
                None,
                merge_causal(&b_2h.causal_outputs, &b_10d.causal_outputs),
            )
            .unwrap()
        });

        let err_40d = bob.receive_bundle_with_companions(
            &mixed_40d_bytes,
            &standards,
            None,
            Some(pw),
            false,
            None,
            |_, _| Ok(Vec::new()),
        );
        assert!(
            matches!(err_40d, Err(VoucherCoreError::BundlePredatesCurrentEpoch)),
            "ARCH-A4-K2: [2h, 40d] bundle must fail with BundlePredatesCurrentEpoch, got {err_40d:?}"
        );
        let err_40d_forced = bob.receive_bundle_with_companions(
            &mixed_40d_bytes,
            &standards,
            None,
            Some(pw),
            true,
            None,
            |_, _| Ok(Vec::new()),
        );
        assert!(
            matches!(
                err_40d_forced,
                Err(VoucherCoreError::BundlePredatesCurrentEpoch)
            ),
            "ARCH-A4-K2: >28d worst voucher must hard-reject even with force_accept=true, got {err_40d_forced:?}"
        );

        let err_10d = bob.receive_bundle_with_companions(
            &mixed_10d_bytes,
            &standards,
            None,
            Some(pw),
            false,
            None,
            |_, _| Ok(Vec::new()),
        );
        assert!(
            matches!(
                err_10d,
                Err(VoucherCoreError::BundleInExtendedRecoveryToleranceZone)
            ),
            "ARCH-A4-K2: [2h, 10d] bundle must aggregate worst zone (BundleInExtendedRecoveryToleranceZone), got {err_10d:?}"
        );
    });
}

#[test]
fn force_accept_tolerance_bundle_requires_full_access_mode() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-plan06-3";
        let standards = standards_map();
        let t_now = Utc::now();

        let (mut alice, alice_id) =
            setup_actor(&dir.path().join("alice"), &ACTORS.alice, "Alice", pw);
        let mut bob = MockTimeGuard::at(t_now, || {
            seed_recovery_profile(
                &dir.path().join("bob"),
                &ACTORS.bob,
                "Bob",
                pw,
                ProfileCreationOrigin::SeedOnlyRecovery,
            )
        });
        let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

        let offline_5m = create_offline_voucher_and_transfer(
            &mut alice,
            &alice_id,
            &bob_id,
            &standards,
            pw,
            "15.00",
            t_now - Duration::minutes(5),
        );

        let keys = [
            SigningKey::from_bytes(&[21; 32]),
            SigningKey::from_bytes(&[22; 32]),
            SigningKey::from_bytes(&[23; 32]),
        ];
        let (_, alice_l2_lid, _, _) = mint_anchored_voucher_at(
            &mut alice,
            pw,
            b"plan06-access-mode",
            &keys,
            2,
            "25.00",
            t_now - Duration::hours(3),
        );
        let checkout_bundle = send_anchored_voucher_at(
            &mut alice,
            &alice_l2_lid,
            &bob_id,
            &standards,
            pw,
            "25.00",
            false,
            t_now - Duration::hours(2),
        );
        let ctx = bob
            .begin_checkout_purchase(
                "p-plan06-access",
                &checkout_bundle,
                1_760_000_000_000,
                Some(pw),
            )
            .unwrap();
        let trusted: Vec<[u8; 32]> = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();
        let receipts: Vec<LockReceipt> = keys[0..2]
            .iter()
            .map(|sk| {
                sign_first_write_receipt(
                    sk,
                    &ctx.anchor_id,
                    ctx.target_slot,
                    ctx.target_child_lock,
                    ctx.manifest.retain_until_quarter,
                    ctx.manifest.revision,
                    ctx.recipient_nonce,
                )
            })
            .collect();

        let folder = bob.list_profiles().unwrap()[0].folder_name.clone();

        for (label, scope, pin) in [
            ("DailyPay", SecondaryScope::DailyPay, "111222"),
            ("ReceiveOnly", SecondaryScope::ReceiveOnly, "333444"),
        ] {
            bob.logout();
            bob.login(&folder, pw, false, "dev-Bob".into()).unwrap();
            bob.enable_secondary_auth(pw, pin, scope).unwrap();
            bob.logout();
            bob.login_with_secondary(&folder, pin, false, "dev-Bob".into())
                .unwrap();

            let err_recv = bob.receive_bundle_with_companions(
                &offline_5m,
                &standards,
                None,
                Some(pin),
                true,
                None,
                |_, _| Ok(Vec::new()),
            );
            assert!(
                matches!(err_recv, Err(VoucherCoreError::App(AppError::InsufficientAccessMode { ref required, .. })) if required == "full"),
                "{label}: receive_bundle with force_accept=true must require Full access mode, got {err_recv:?}"
            );

            let err_chk = bob.complete_checkout_purchase_with_companions(
                "p-plan06-access",
                &checkout_bundle,
                &receipts,
                &trusted,
                &trusted,
                &standards,
                1_760_000_000_050,
                true,
                &[],
                Some(pin),
                |_, _| Ok(Vec::new()),
            );
            assert!(
                matches!(err_chk, Err(VoucherCoreError::App(AppError::InsufficientAccessMode { ref required, .. })) if required == "full"),
                "{label}: complete_checkout_purchase with force_accept=true must require Full access mode, got {err_chk:?}"
            );
        }

        // Under AccessMode::Full both succeed cleanly
        bob.logout();
        bob.login(&folder, pw, false, "dev-Bob".into()).unwrap();
        let recv_ok = bob
            .receive_bundle_with_companions(
                &offline_5m,
                &standards,
                None,
                Some(pw),
                true,
                None,
                |_, _| Ok(Vec::new()),
            )
            .unwrap();
        assert_eq!(recv_ok.involved_vouchers.len(), 1);

        let chk_lid = bob
            .inspect_incoming_bundle_outgoing_targets(&checkout_bundle)
            .unwrap()[0]
            .0
            .clone();
        let chk_outgoing = [(
            chk_lid,
            ObservedSlotState::ConfirmedEmpty {
                responded_404: 3,
                total_servers: 3,
                threshold: 2,
            },
        )];
        let chk_ok = bob
            .complete_checkout_purchase_with_companions(
                "p-plan06-access",
                &checkout_bundle,
                &receipts,
                &trusted,
                &trusted,
                &standards,
                1_760_000_000_050,
                true,
                &chk_outgoing,
                Some(pw),
                |_, _| Ok(Vec::new()),
            )
            .unwrap();
        assert!(chk_ok.verdict.is_goods_release_authorized);
    });
}

#[test]
fn outgoing_slot_spent_entry_hard_rejects_public_and_stealth_replay() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-plan06-4";
        let standards = standards_map();
        let t_now = Utc::now();
        let t_send = t_now - Duration::hours(2);

        let (mut alice, _) = setup_actor(&dir.path().join("alice"), &ACTORS.alice, "Alice", pw);
        let (_, charlie_id) =
            setup_actor(&dir.path().join("charlie"), &ACTORS.charlie, "Charlie", pw);
        let keys = [
            SigningKey::from_bytes(&[31; 32]),
            SigningKey::from_bytes(&[32; 32]),
            SigningKey::from_bytes(&[33; 32]),
        ];

        let mut bob_old = MockTimeGuard::at(t_send - Duration::minutes(10), || {
            seed_recovery_profile(
                &dir.path().join("bob_old"),
                &ACTORS.bob,
                "BobOld",
                pw,
                ProfileCreationOrigin::Fresh,
            )
        });
        let bob_id = bob_old
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();

        let (_, lid_pub, _, _) = mint_anchored_voucher_at(
            &mut alice,
            pw,
            b"plan06-public",
            &keys,
            2,
            "30.00",
            t_send - Duration::minutes(5),
        );
        let pub_bundle = send_anchored_voucher_at(
            &mut alice, &lid_pub, &bob_id, &standards, pw, "30.00", false, t_send,
        );
        let (pub_lid, pub_vid, pub_outgoing_entry) = build_outgoing_entry_via_old_device(
            &mut bob_old,
            &charlie_id,
            &pub_bundle,
            &standards,
            pw,
            t_send + Duration::minutes(1),
            false,
        );

        let (_, lid_stl, _, _) = mint_anchored_voucher_at(
            &mut alice,
            pw,
            b"plan06-stealth",
            &keys,
            2,
            "40.00",
            t_send - Duration::minutes(5),
        );
        let stl_bundle = send_anchored_voucher_at(
            &mut alice, &lid_stl, &bob_id, &standards, pw, "40.00", true, t_send,
        );
        let (stl_lid, stl_vid, stl_outgoing_entry) = build_outgoing_entry_via_old_device(
            &mut bob_old,
            &charlie_id,
            &stl_bundle,
            &standards,
            pw,
            t_send + Duration::minutes(1),
            true,
        );

        let mut bob_new = MockTimeGuard::at(t_now, || {
            seed_recovery_profile(
                &dir.path().join("bob_new"),
                &ACTORS.bob,
                "BobNew",
                pw,
                ProfileCreationOrigin::SeedOnlyRecovery,
            )
        });

        for (mode, bundle_bytes, expected_lid, expected_vid, outgoing_entry) in [
            ("Public", &pub_bundle, pub_lid, pub_vid, pub_outgoing_entry),
            ("Stealth", &stl_bundle, stl_lid, stl_vid, stl_outgoing_entry),
        ] {
            let targets = bob_new
                .inspect_incoming_bundle_outgoing_targets(bundle_bytes)
                .unwrap();
            assert_eq!(
                targets.len(),
                1,
                "{mode}: must derive 1 outgoing read target"
            );
            assert_eq!(targets[0].0, expected_lid);
            assert_eq!(
                targets[0].1.slot, outgoing_entry.slot,
                "{mode}: inspect_incoming_bundle_outgoing_targets slot must match outgoing slot k+1"
            );
            assert_eq!(targets[0].1.threshold, 2);
            assert_eq!(targets[0].1.server_paths.len(), 3);

            let verified_child = bob_new
                .verify_incoming_bundle_outgoing_entry(bundle_bytes, &expected_lid, &outgoing_entry)
                .unwrap();
            let expected_successor = bs58::encode(outgoing_entry.child_lock).into_string();
            assert_eq!(verified_child, expected_successor);

            let outgoing = [(
                expected_lid.clone(),
                ObservedSlotState::Entry(&outgoing_entry),
            )];
            let ev = ReceiveL2Evidence {
                quorum_certificates: &[],
                competing_entries: &[],
                outgoing_slot_states: &outgoing,
            };
            let err = bob_new.receive_bundle_with_companions(
                bundle_bytes,
                &standards,
                None,
                Some(pw),
                true,
                Some(&ev),
                |_, _| Ok(Vec::new()),
            );
            assert!(
                matches!(
                    err,
                    Err(VoucherCoreError::BundleAlreadySpentOnL2 {
                        ref voucher_id,
                        ref successor_t_id,
                    }) if voucher_id == &expected_vid && successor_t_id == &expected_successor
                ),
                "{mode}: already-spent outgoing slot must reject with BundleAlreadySpentOnL2, got {err:?}"
            );
            let stored_count = bob_new
                .with_wallet(|w| w.voucher_store.vouchers.len())
                .unwrap();
            assert_eq!(
                stored_count, 0,
                "{mode}: failed BundleAlreadySpentOnL2 commit must roll back atomically"
            );
        }
    });
}

#[test]
fn l2_partial_or_missing_404_enters_pending_reconciliation_only_full_is_active() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-plan06-5a";
        let standards = standards_map();
        let t_now = Utc::now();
        let t_send = t_now - Duration::hours(2);

        let (mut alice, _) = setup_actor(&dir.path().join("alice"), &ACTORS.alice, "Alice", pw);
        let keys = [
            SigningKey::from_bytes(&[41; 32]),
            SigningKey::from_bytes(&[42; 32]),
            SigningKey::from_bytes(&[43; 32]),
        ];
        let mut bob = MockTimeGuard::at(t_now, || {
            seed_recovery_profile(
                &dir.path().join("bob"),
                &ACTORS.bob,
                "Bob",
                pw,
                ProfileCreationOrigin::SeedOnlyRecovery,
            )
        });
        let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

        let receive_l2 = |bob: &mut AppService,
                          alice: &mut AppService,
                          nonce: &[u8],
                          obs: Option<(usize, usize, u16)>| {
            let (_, lid, _, _) = mint_anchored_voucher_at(
                alice,
                pw,
                nonce,
                &keys,
                2,
                "11.00",
                t_send - Duration::minutes(5),
            );
            let bundle = send_anchored_voucher_at(
                alice, &lid, &bob_id, &standards, pw, "11.00", false, t_send,
            );
            let res = if let Some((responded_404, total_servers, threshold)) = obs {
                let vid = bob
                    .inspect_incoming_bundle_outgoing_targets(&bundle)
                    .unwrap()[0]
                    .0
                    .clone();
                let states = [(
                    vid,
                    ObservedSlotState::ConfirmedEmpty {
                        responded_404,
                        total_servers,
                        threshold,
                    },
                )];
                let ev = ReceiveL2Evidence {
                    outgoing_slot_states: &states,
                    ..Default::default()
                };
                bob.receive_bundle_with_companions(
                    &bundle,
                    &standards,
                    None,
                    Some(pw),
                    true,
                    Some(&ev),
                    |_, _| Ok(Vec::new()),
                )
                .unwrap()
            } else {
                bob.receive_bundle_with_companions(
                    &bundle,
                    &standards,
                    None,
                    Some(pw),
                    true,
                    None,
                    |_, _| Ok(Vec::new()),
                )
                .unwrap()
            };
            bob.with_wallet(|w| {
                w.voucher_store.vouchers[&res.involved_vouchers[0]]
                    .status
                    .clone()
            })
            .unwrap()
        };

        assert_eq!(
            receive_l2(&mut bob, &mut alice, b"plan06-full-404", Some((3, 3, 2))),
            VoucherStatus::Active
        );
        assert_eq!(
            receive_l2(&mut bob, &mut alice, b"plan06-partial-404", Some((2, 3, 2))),
            VoucherStatus::PendingReconciliation {
                has_l2_anchor: true
            }
        );
        assert_eq!(
            receive_l2(&mut bob, &mut alice, b"plan06-missing-obs", None),
            VoucherStatus::PendingReconciliation {
                has_l2_anchor: true
            }
        );
    });
}

#[test]
fn offline_tolerance_bundle_enters_pending_reconciliation_until_confirmed() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-plan06-5b";
        let standards = standards_map();
        let t_now = Utc::now();
        let t_send = t_now - Duration::hours(2);

        let (mut alice, alice_id) =
            setup_actor(&dir.path().join("alice"), &ACTORS.alice, "Alice", pw);
        let mut bob = MockTimeGuard::at(t_now, || {
            seed_recovery_profile(
                &dir.path().join("bob"),
                &ACTORS.bob,
                "Bob",
                pw,
                ProfileCreationOrigin::SeedOnlyRecovery,
            )
        });
        let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

        let b_d = create_offline_voucher_and_transfer(
            &mut alice, &alice_id, &bob_id, &standards, pw, "14.00", t_send,
        );
        let res_d = bob
            .receive_bundle_with_companions(&b_d, &standards, None, Some(pw), true, None, |_, _| {
                Ok(Vec::new())
            })
            .unwrap();
        let bob_lid_d = res_d.involved_vouchers[0].clone();
        assert_eq!(
            bob.with_wallet(|w| w.voucher_store.vouchers[&bob_lid_d].status.clone())
                .unwrap(),
            VoucherStatus::PendingReconciliation {
                has_l2_anchor: false
            }
        );
        let spend_before = bob.create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: alice_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: bob_lid_d.clone(),
                    amount_to_send: "14.00".into(),
                }],
                ..Default::default()
            },
            &standards,
            None,
            Some(pw),
        );
        assert!(
            matches!(
                spend_before,
                Err(VoucherCoreError::VoucherNotActive(
                    VoucherStatus::PendingReconciliation {
                        has_l2_anchor: false
                    }
                ))
            ),
            "Offline voucher in PendingReconciliation must reject transfer with VoucherNotActive, got {spend_before:?}"
        );

        bob.confirm_restored_voucher_unspent(&bob_lid_d, Some(pw))
            .unwrap();
        assert_eq!(
            bob.with_wallet(|w| w.voucher_store.vouchers[&bob_lid_d].status.clone())
                .unwrap(),
            VoucherStatus::Active
        );
        bob.create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: alice_id,
                sources: vec![SourceTransfer {
                    local_instance_id: bob_lid_d,
                    amount_to_send: "14.00".into(),
                }],
                ..Default::default()
            },
            &standards,
            None,
            Some(pw),
        )
        .unwrap();
    });
}

#[test]
fn multi_split_bundle_with_same_voucher_id_detects_second_spent_split() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-plan06-6";
        let standards = standards_map();
        let t_now = Utc::now();
        let t_send = t_now - Duration::hours(2);

        let (mut alice, _) = setup_actor(&dir.path().join("alice"), &ACTORS.alice, "Alice", pw);
        let (_, charlie_id) =
            setup_actor(&dir.path().join("charlie"), &ACTORS.charlie, "Charlie", pw);
        let keys = [
            SigningKey::from_bytes(&[61; 32]),
            SigningKey::from_bytes(&[62; 32]),
            SigningKey::from_bytes(&[63; 32]),
        ];

        let mut bob_old = MockTimeGuard::at(t_send - Duration::minutes(10), || {
            seed_recovery_profile(
                &dir.path().join("bob_old"),
                &ACTORS.bob,
                "BobOld",
                pw,
                ProfileCreationOrigin::Fresh,
            )
        });
        let bob_id = bob_old
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();

        // Alice mints one 50.00 voucher and splits 20.00 -> Self/Dave? Wait: sends 20.00 to Alice's sub/Bob,
        // creating two distinct partial splits from the SAME voucher_id!
        let (parent_v, lid_parent, manifest, anchor_id) = mint_anchored_voucher_at(
            &mut alice,
            pw,
            b"plan06-multi-split",
            &keys,
            2,
            "50.00",
            t_send - Duration::minutes(5),
        );
        let split1_bytes = send_anchored_voucher_at(
            &mut alice,
            &lid_parent,
            &bob_id,
            &standards,
            pw,
            "20.00",
            false,
            t_send,
        );
        // Confirm split #1's L2 intent receipts (matching real entry_hash) so Alice's change split becomes spendable
        let intent1 = alice.pending_l2_send_intent(&lid_parent).unwrap();
        let change_lid = intent1.created_change_local_id.clone().unwrap();
        let nonce1 = [0x91; 32];
        let mut batch1 = Vec::new();
        for e in &intent1.entries {
            let eh = e.entry_hash().unwrap();
            for sk in &keys[0..2] {
                let lp = sk.verifying_key().to_bytes();
                let mut r = LockReceipt {
                    kind: LockReceiptKind::FirstWrite,
                    lock_pub: lp,
                    bucket: derive_bucket(&anchor_id, &lp),
                    slot: e.slot,
                    child_lock: e.child_lock,
                    entry_hash: eh,
                    retain_until_quarter: manifest.retain_until_quarter,
                    manifest_revision: manifest.revision,
                    write_seq: 1,
                    bucket_head: [0x66; 32],
                    recipient_nonce: nonce1,
                    sig: [0; 64],
                };
                r.sig = sk.sign(&r.digest()).to_bytes();
                batch1.push(r);
            }
        }
        alice
            .record_intent_server_receipts(
                &lid_parent,
                &nonce1,
                &batch1,
                None,
                0,
                1_760_000_000_000,
                Some(pw),
            )
            .unwrap();
        let split2_bytes = send_anchored_voucher_at(
            &mut alice,
            &change_lid,
            &bob_id,
            &standards,
            pw,
            "20.00",
            false,
            t_send + Duration::seconds(5),
        );

        let (_, shared_vid, split2_outgoing_entry) = build_outgoing_entry_via_old_device(
            &mut bob_old,
            &charlie_id,
            &split2_bytes,
            &standards,
            pw,
            t_send + Duration::minutes(1),
            false,
        );

        // Pack BOTH splits (same voucher_id, distinct t_ids) into one combined incoming bundle for Bob
        let bob_identity = bob_old
            .with_wallet_and_identity(|_, id| id.clone())
            .unwrap();
        let alice_identity = alice.with_wallet_and_identity(|_, id| id.clone()).unwrap();
        let b1 = open_and_verify_bundle(&bob_identity, &split1_bytes).unwrap();
        let b2 = open_and_verify_bundle(&bob_identity, &split2_bytes).unwrap();
        assert_eq!(b1.vouchers[0].voucher_id, b2.vouchers[0].voucher_id);
        let mut combined_causal = b1.causal_outputs.clone();
        combined_causal.extend(b2.causal_outputs.clone());
        let mut combined_manifests = BTreeMap::new();
        combined_manifests.insert(hex::encode(parent_v.layer2_anchor.unwrap()), manifest);
        let mut combined_mig_sigs = b1.root_mig_sigs.clone();
        combined_mig_sigs.extend(b2.root_mig_sigs.clone());
        let mut combined_tickets = b1.genesis_tickets.clone();
        for t in b2.genesis_tickets {
            if !combined_tickets.contains(&t) {
                combined_tickets.push(t);
            }
        }
        let (combined_bytes, _) = MockTimeGuard::at(t_send + Duration::seconds(5), || {
            human_money_core::services::bundle_processor::create_and_encrypt_bundle_with_sync_locks(
                &alice_identity,
                vec![b1.vouchers[0].clone(), b2.vouchers[0].clone()],
                &bob_id,
                None,
                Vec::new(),
                Vec::new(),
                None,
                combined_causal,
                combined_manifests,
                combined_tickets,
                combined_mig_sigs,
                Vec::new(),
                None,
                None,
            )
            .unwrap()
        });

        let mut bob_new = MockTimeGuard::at(t_now, || {
            seed_recovery_profile(
                &dir.path().join("bob_new"),
                &ACTORS.bob,
                "BobNew",
                pw,
                ProfileCreationOrigin::SeedOnlyRecovery,
            )
        });

        let targets = bob_new
            .inspect_incoming_bundle_outgoing_targets(&combined_bytes)
            .unwrap();
        assert_eq!(targets.len(), 2, "must derive distinct target per split");
        assert_ne!(targets[0].0, targets[1].0);
        let entry_child = bob_new
            .verify_incoming_bundle_outgoing_entry(
                &combined_bytes,
                &targets[1].0,
                &split2_outgoing_entry,
            )
            .unwrap();
        assert_eq!(
            entry_child,
            bs58::encode(split2_outgoing_entry.child_lock).into_string()
        );

        let outgoing = [
            (
                targets[0].0.clone(),
                ObservedSlotState::ConfirmedEmpty {
                    responded_404: 3,
                    total_servers: 3,
                    threshold: 2,
                },
            ),
            (
                targets[1].0.clone(),
                ObservedSlotState::Entry(&split2_outgoing_entry),
            ),
        ];
        let ev = ReceiveL2Evidence {
            outgoing_slot_states: &outgoing,
            ..Default::default()
        };
        let err = bob_new.receive_bundle_with_companions(
            &combined_bytes,
            &standards,
            None,
            Some(pw),
            true,
            Some(&ev),
            |_, _| Ok(Vec::new()),
        );
        assert!(
            matches!(
                err,
                Err(VoucherCoreError::BundleAlreadySpentOnL2 {
                    ref voucher_id,
                    ref successor_t_id,
                }) if voucher_id == &shared_vid && successor_t_id == &entry_child
            ),
            "second spent split sharing voucher_id must fail with BundleAlreadySpentOnL2, got {err:?}"
        );
        assert_eq!(
            bob_new
                .with_wallet(|w| w.voucher_store.vouchers.len())
                .unwrap(),
            0
        );
    });
}

#[test]
fn checkout_force_accept_enforces_outgoing_slot_and_missing_manifest_graceful_fallback() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-plan06-7";
        let standards = standards_map();
        let t_now = Utc::now();
        let t_send = t_now - Duration::hours(2);

        let (mut alice, _) = setup_actor(&dir.path().join("alice"), &ACTORS.alice, "Alice", pw);
        let (_, charlie_id) =
            setup_actor(&dir.path().join("charlie"), &ACTORS.charlie, "Charlie", pw);
        let keys = [
            SigningKey::from_bytes(&[71; 32]),
            SigningKey::from_bytes(&[72; 32]),
            SigningKey::from_bytes(&[73; 32]),
        ];

        let mut bob_old = MockTimeGuard::at(t_send - Duration::minutes(10), || {
            seed_recovery_profile(
                &dir.path().join("bob_old"),
                &ACTORS.bob,
                "BobOld",
                pw,
                ProfileCreationOrigin::Fresh,
            )
        });
        let bob_id = bob_old
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();

        let (_, lid, manifest, anchor_id) = mint_anchored_voucher_at(
            &mut alice,
            pw,
            b"plan06-chk-outgoing",
            &keys,
            2,
            "25.00",
            t_send - Duration::minutes(5),
        );
        let bundle_bytes = send_anchored_voucher_at(
            &mut alice, &lid, &bob_id, &standards, pw, "25.00", false, t_send,
        );
        let (spent_lid, vid, spent_entry) = build_outgoing_entry_via_old_device(
            &mut bob_old,
            &charlie_id,
            &bundle_bytes,
            &standards,
            pw,
            t_send + Duration::minutes(1),
            false,
        );

        let mut bob = MockTimeGuard::at(t_now, || {
            seed_recovery_profile(
                &dir.path().join("bob"),
                &ACTORS.bob,
                "Bob",
                pw,
                ProfileCreationOrigin::SeedOnlyRecovery,
            )
        });
        let ctx = bob
            .begin_checkout_purchase("p-chk-spent", &bundle_bytes, 1_760_000_000_000, Some(pw))
            .unwrap();
        let trusted: Vec<[u8; 32]> = keys.iter().map(|k| k.verifying_key().to_bytes()).collect();
        let receipts: Vec<LockReceipt> = keys[0..2]
            .iter()
            .map(|sk| {
                sign_first_write_receipt(
                    sk,
                    &ctx.anchor_id,
                    ctx.target_slot,
                    ctx.target_child_lock,
                    ctx.manifest.retain_until_quarter,
                    ctx.manifest.revision,
                    ctx.recipient_nonce,
                )
            })
            .collect();

        // 1. Checkout with &[] outgoing states -> cannot leave Active -> fails cleanly (rolled back)
        let missing_res = bob.complete_checkout_purchase_with_companions(
            "p-chk-spent",
            &bundle_bytes,
            &receipts,
            &trusted,
            &trusted,
            &standards,
            1_760_000_000_050,
            true,
            &[],
            Some(pw),
            |_, _| Ok(Vec::new()),
        );
        assert!(
            matches!(missing_res, Err(VoucherCoreError::Validation(ref ve)) if ve.to_string().contains("not active")),
            "checkout force_accept without outgoing 404 proof must not import Active, got {missing_res:?}"
        );

        // 2. Checkout with spent outgoing LockEntry -> hard BundleAlreadySpentOnL2 rollback
        let spent_obs = [(spent_lid.clone(), ObservedSlotState::Entry(&spent_entry))];
        let spent_res = bob.complete_checkout_purchase_with_companions(
            "p-chk-spent",
            &bundle_bytes,
            &receipts,
            &trusted,
            &trusted,
            &standards,
            1_760_000_000_050,
            true,
            &spent_obs,
            Some(pw),
            |_, _| Ok(Vec::new()),
        );
        assert!(
            matches!(
                spent_res,
                Err(VoucherCoreError::BundleAlreadySpentOnL2 { ref voucher_id, .. }) if voucher_id == &vid
            ),
            "checkout force_accept with spent outgoing slot must reject with BundleAlreadySpentOnL2, got {spent_res:?}"
        );

        // 3. Anchored bundle stripped of bundled AnchorManifest on fresh seed-recovered wallet
        // -> inspect returns Ok(vec![]), never aborts, and receive lands in PendingReconciliation { has_l2_anchor: true }.
        let mut bob_no_manifest = MockTimeGuard::at(t_now, || {
            seed_recovery_profile(
                &dir.path().join("bob_no_manifest"),
                &ACTORS.bob,
                "BobNoManifest",
                pw,
                ProfileCreationOrigin::SeedOnlyRecovery,
            )
        });
        let bob_identity = bob_no_manifest
            .with_wallet_and_identity(|_, id| id.clone())
            .unwrap();
        let alice_identity = alice.with_wallet_and_identity(|_, id| id.clone()).unwrap();
        let opened = open_and_verify_bundle(&bob_identity, &bundle_bytes).unwrap();
        let (no_manifest_bytes, _) = MockTimeGuard::at(t_send, || {
            human_money_core::services::bundle_processor::create_and_encrypt_bundle_with_sync_locks(
                &alice_identity,
                opened.vouchers,
                &bob_id,
                None,
                Vec::new(),
                Vec::new(),
                None,
                opened.causal_outputs,
                BTreeMap::new(),
                opened.genesis_tickets,
                opened.root_mig_sigs,
                Vec::new(),
                None,
                None,
            )
            .unwrap()
        });
        assert!(
            bob_no_manifest
                .inspect_incoming_bundle_outgoing_targets(&no_manifest_bytes)
                .unwrap()
                .is_empty(),
            "missing AnchorManifest must skip target cleanly instead of aborting offline receive"
        );
        let rec_no_manifest = bob_no_manifest
            .receive_bundle_with_companions(
                &no_manifest_bytes,
                &standards,
                None,
                Some(pw),
                true,
                None,
                |_, _| Ok(Vec::new()),
            )
            .unwrap();
        assert_eq!(
            bob_no_manifest
                .with_wallet(|w| {
                    w.voucher_store.vouchers[&rec_no_manifest.involved_vouchers[0]]
                        .status
                        .clone()
                })
                .unwrap(),
            VoucherStatus::PendingReconciliation {
                has_l2_anchor: true
            }
        );
        let _ = (manifest, anchor_id);
    });
}
