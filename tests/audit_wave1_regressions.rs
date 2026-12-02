//! Wave 1 security & invariant regression tests (`K1`, `K3`, `K6`, `K9`, `H2`, `H7`, `H12`, `F9`).

use std::collections::{BTreeMap, HashMap};

use ed25519_dalek::{Signer, SigningKey};
use human_money_core::app_service::AppService;
use human_money_core::error::ValidationError;
use human_money_core::models::backup::{BackupProtection, BackupRestoreCredentials};
use human_money_core::models::layer2_api::{
    AnchorManifest, GenesisTicket, LockReceipt, LockReceiptKind, ObservedSlotState,
    VoucherReconciliationResult,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::seal::SealLockReason;
use human_money_core::models::signature::DetachedSignature;
use human_money_core::models::voucher::{
    NewVoucherData, ValueDefinition, Voucher, VoucherSignature,
};
use human_money_core::services::bundle_processor::create_and_encrypt_bundle_with_sync_locks;
use human_money_core::services::crypto::{
    decode_bs58_fixed, derive_ephemeral_key_pair, get_hash, get_hash_from_slices,
    get_prefix_from_user_id,
};
use human_money_core::services::l2_causality::create_output_proof;
use human_money_core::services::l2_gateway::{build_hop_lock_entry, sign_root_mig_auth};
use human_money_core::services::mnemonic::MnemonicLanguage;
use human_money_core::services::utils::to_canonical_json;
use human_money_core::services::voucher_validation::validate_voucher_against_standard;
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::{MultiTransferRequest, SourceTransfer};
use human_money_core::{
    AccessMode, Error, SecondaryScope, StorageError, VoucherCoreError, test_utils,
};
use humoco_proto::{AnchorAuthority, NominatedBy, derive_bucket, derive_slot, encode_quarter};
use tempfile::tempdir;

const PW: &str = "wave1-regression-pw-123";

fn make_l2_fixture() -> (
    AnchorManifest,
    [u8; 32],
    [SigningKey; 3],
    SigningKey,
    Vec<GenesisTicket>,
) {
    let keys = [
        SigningKey::from_bytes(&[71; 32]),
        SigningKey::from_bytes(&[72; 32]),
        SigningKey::from_bytes(&[73; 32]),
    ];
    let creator_mig = SigningKey::from_bytes(&[74; 32]);
    let g_mig = SigningKey::from_bytes(&[75; 32]);
    let retain_q = encode_quarter(2035, 4).unwrap();
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            human_money_core::test_utils::signed_server_entry(
                "https://s1.example/sync.php",
                "https://s1.example/locks",
                &keys[0],
                keys[0].verifying_key().to_bytes(),
                NominatedBy::Creator,
            ),
            human_money_core::test_utils::signed_server_entry(
                "https://s2.example/sync.php",
                "https://s2.example/locks",
                &keys[1],
                keys[1].verifying_key().to_bytes(),
                NominatedBy::Cosigner(0),
            ),
            human_money_core::test_utils::signed_server_entry(
                "https://s3.example/sync.php",
                "https://s3.example/locks",
                &keys[2],
                keys[2].verifying_key().to_bytes(),
                NominatedBy::Cosigner(0),
            ),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: creator_mig.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![g_mig.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let tickets = keys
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
    (manifest, anchor_id, keys, creator_mig, tickets)
}

fn seal_detached_sig_container(
    signer: &human_money_core::models::profile::UserIdentity,
    target_did: &str,
    voucher_id: &str,
    signer_id: &str,
    role: &str,
    t_id: &str,
) -> Vec<u8> {
    let detached = DetachedSignature::new(VoucherSignature {
        voucher_id: voucher_id.to_owned(),
        signer_id: signer_id.to_owned(),
        role: role.to_owned(),
        ..Default::default()
    })
    .complete_and_sign(signer, None, voucher_id, t_id)
    .unwrap();
    let container = human_money_core::models::secure_container::SecureContainer::seal(
        signer,
        &human_money_core::models::secure_container::ContainerConfig::TargetDid(
            target_did.to_owned(),
            human_money_core::models::secure_container::PrivacyMode::TrialDecryption,
        ),
        to_canonical_json(&detached).unwrap().as_bytes(),
        human_money_core::models::secure_container::PayloadType::DetachedSignature,
    )
    .unwrap();
    serde_json::to_vec(&container).unwrap()
}

#[test]
fn test_k1_attach_signature_rejects_circulated_and_never_quarantines_active() {
    human_money_core::set_signature_bypass(false);
    let dir = tempdir().unwrap();
    let (mut alice, _) = test_utils::setup_service_with_profile(
        &dir.path().join("alice"),
        &test_utils::ACTORS.alice,
        "Alice",
        PW,
    );
    let (mut bob, _) = test_utils::setup_service_with_profile(
        &dir.path().join("bob"),
        &test_utils::ACTORS.bob,
        "Bob",
        PW,
    );

    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let standards = HashMap::from([(
        test_utils::REGULAR_TEST_STANDARD
            .0
            .immutable
            .identity
            .uuid
            .clone(),
        freetaler_toml.clone(),
    )]);
    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let bob_id = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    // 1. Excess/invalid guarantor signature on Alice's Active Freetaler voucher MUST roll back,
    // keeping her Active voucher untouched (never Quarantined).
    let created = alice
        .create_new_voucher(
            &freetaler_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "50.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                ..Default::default()
            },
            Some(PW),
        )
        .unwrap();

    let container_alice_bytes = seal_detached_sig_container(
        &test_utils::ACTORS.alice.identity,
        &alice_id,
        &created.voucher_id,
        &alice_id,
        "guarantor",
        &created.transactions[0].t_id,
    );

    let res_alice =
        alice.process_and_attach_signature(&container_alice_bytes, &standards, None, Some(PW));
    assert!(
        matches!(
            res_alice,
            Err(Error::Validation(
                ValidationError::DuplicateIdentityDetected { .. }
            ))
        ),
        "Duplicate identity guarantor signature on Active Freetaler voucher must be rejected with DuplicateIdentityDetected, got {res_alice:?}"
    );
    let alice_status = alice
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .values()
                .find(|v| v.voucher.voucher_id == created.voucher_id)
                .unwrap()
                .status
                .to_owned()
        })
        .unwrap();
    assert_eq!(
        alice_status,
        VoucherStatus::Active,
        "Rejected detached signature must roll back and leave Active voucher unquarantined"
    );

    // 2. Spend to Bob so Bob holds a circulated (transactions.len() > 1), non-creator Active copy.
    let alice_local_id = alice
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .values()
                .find(|v| v.voucher.voucher_id == created.voucher_id)
                .unwrap()
                .local_instance_id
                .to_owned()
        })
        .unwrap();
    let bundle = alice
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: bob_id.to_owned(),
                sources: vec![SourceTransfer {
                    local_instance_id: alice_local_id,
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
            Some(PW),
        )
        .unwrap();
    bob.receive_bundle(&bundle.bundle_bytes, &standards, None, Some(PW), false)
        .unwrap();

    let container_bob_bytes = seal_detached_sig_container(
        &test_utils::ACTORS.charlie.identity,
        &bob_id,
        &created.voucher_id,
        &test_utils::ACTORS.charlie.identity.user_id,
        "guarantor",
        &created.transactions[0].t_id,
    );

    let res_bob =
        bob.process_and_attach_signature(&container_bob_bytes, &standards, None, Some(PW));
    assert!(
        matches!(res_bob, Err(Error::VoucherAlreadyInCirculation)),
        "Circulated voucher must fail directly with VoucherAlreadyInCirculation, got {res_bob:?}"
    );
}

#[test]
fn test_k3_reconcile_voucher_state_allowed_under_fork_detected_without_clearing_seal() {
    human_money_core::set_signature_bypass(false);
    let dir = tempdir().unwrap();
    let (mut app, _) =
        test_utils::setup_service_with_profile(dir.path(), &test_utils::ACTORS.alice, "Alice", PW);
    let (manifest, anchor_id, _keys, _cmig, tickets) = make_l2_fixture();
    app.register_l2_anchor_template(manifest.clone(), tickets, Some(PW))
        .unwrap();

    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let alice_id = app.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let created = app
        .create_new_voucher(
            &freetaler_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "40.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(PW),
        )
        .unwrap();

    let local_id = app
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .values()
                .find(|v| v.voucher.voucher_id == created.voucher_id)
                .unwrap()
                .local_instance_id
                .clone()
        })
        .unwrap();

    // Build a valid competing successor LockEntry representing another device spending the voucher.
    let spent = app
        .with_wallet_and_identity(|w, id| {
            let mut copy = w.clone();
            copy._execute_single_transfer(
                id,
                &test_utils::REGULAR_TEST_STANDARD.0,
                &local_id,
                &test_utils::ACTORS.bob.identity.user_id,
                "40.00",
                None,
                None,
                None,
            )
            .unwrap()
        })
        .unwrap();
    let holder_key =
        test_utils::derive_holder_key(&created, &test_utils::ACTORS.alice.identity.signing_key);
    let proof = create_output_proof(&spent, &holder_key).unwrap();
    let mut outputs = BTreeMap::new();
    outputs.insert(spent.transactions.last().unwrap().t_id.clone(), proof);
    let successor_entry = build_hop_lock_entry(&spent, 1, &outputs, None, 0).unwrap();

    // Arm ForkDetected on seal.
    assert!(
        app.persist_seal_lock_reason(SealLockReason::ForkDetected, Some(PW))
            .unwrap()
    );
    assert_eq!(
        app.get_seal_lock_reason(Some(PW)).unwrap(),
        Some(SealLockReason::ForkDetected)
    );

    // Reconciliation MUST succeed under ForkDetected and archive the already-spent voucher,
    // while keeping ForkDetected intact in seal.enc!
    let rec = app
        .reconcile_voucher_state(
            &local_id,
            ObservedSlotState::Entry(&successor_entry),
            Some(&manifest),
            0,
            Some(PW),
        )
        .expect("reconcile_voucher_state must succeed under ForkDetected");
    assert!(matches!(
        rec,
        VoucherReconciliationResult::AlreadySpent { .. }
    ));
    assert_eq!(
        app.with_wallet(|w| w.voucher_store.vouchers[&local_id].status.clone())
            .unwrap(),
        VoucherStatus::Archived
    );
    assert_eq!(
        app.get_seal_lock_reason(Some(PW)).unwrap(),
        Some(SealLockReason::ForkDetected),
        "ForkDetected must remain preserved until explicit reconcile_rollback"
    );

    // Explicit rollback clears ForkDetected.
    app.reconcile_rollback_with_diagnostics(&[], None, Some(PW))
        .unwrap();
    assert_eq!(app.get_seal_lock_reason(Some(PW)).unwrap(), None);
}

#[test]
fn test_k6_amount_precision_uses_normalized_scale_and_f9_is_to_creator_invalid_ids() {
    human_money_core::set_signature_bypass(false);
    let (minuto_std, minuto_hash) = &*test_utils::MINUTO_STANDARD;
    assert_eq!(minuto_std.immutable.features.amount_decimal_places, 0);

    let creator = &test_utils::ACTORS.alice.identity;
    let mut data = test_utils::create_minuto_voucher_data(PublicProfile {
        id: Some(creator.user_id.clone()),
        first_name: Some("Alice".into()),
        last_name: Some("Creator".into()),
        gender: Some("2".into()),
        ..Default::default()
    });
    data.nominal_value.amount = "60".into();

    let mut v = Voucher::create_with_key(data, minuto_std, minuto_hash, &creator.signing_key)
        .expect("create Minuto voucher");
    let sig1_data = test_utils::create_guarantor_signature_data(
        &test_utils::ACTORS.guarantor1.identity,
        "1",
        &v.voucher_id,
    );
    let sig2_data = test_utils::create_guarantor_signature_data(
        &test_utils::ACTORS.guarantor2.identity,
        "2",
        &v.voucher_id,
    );
    let d1 = sig1_data.signature.details.clone();
    let d2 = sig2_data.signature.details.clone();
    let s1 = sig1_data
        .complete_and_sign(
            &test_utils::ACTORS.guarantor1.identity,
            d1,
            &v.voucher_id,
            &v.transactions[0].t_id,
        )
        .unwrap();
    let s2 = sig2_data
        .complete_and_sign(
            &test_utils::ACTORS.guarantor2.identity,
            d2,
            &v.voucher_id,
            &v.transactions[0].t_id,
        )
        .unwrap();
    v.signatures.push(s1.into_inner());
    v.signatures.push(s2.into_inner());

    let genesis_key = test_utils::derive_holder_key(&v, &creator.signing_key);

    // K6: `"10.00"` has raw scale 2 but normalized scale 0 -> MUST succeed when decimal_places == 0!
    let (spent_whole, _) = v
        .create_transaction(
            minuto_std,
            &creator.user_id,
            &creator.signing_key,
            &genesis_key,
            &test_utils::ACTORS.bob.identity.user_id,
            "10.00",
            Some(false),
        )
        .expect("10.00 should be accepted when decimal_places = 0");
    validate_voucher_against_standard(&spent_whole, minuto_std)
        .expect("standard chain validation must accept normalized integer 10.00");

    // Non-zero fractional digits (`10.50`) MUST fail with AmountPrecisionExceeded.
    let err_frac = v.create_transaction(
        minuto_std,
        &creator.user_id,
        &creator.signing_key,
        &genesis_key,
        &test_utils::ACTORS.bob.identity.user_id,
        "10.50",
        Some(false),
    );
    assert!(matches!(
        err_frac,
        Err(VoucherCoreError::AmountPrecisionExceeded {
            allowed: 0,
            found: 1
        })
    ));

    // F9: Two distinct invalid IDs containing ':' MUST return false (never None == None => true).
    let mut bad_creator = v.clone();
    bad_creator.creator_profile.id = Some("bad:did:alice".into());
    assert!(!bad_creator.is_to_creator("bad:did:bob"));
}

#[test]
fn test_k9_lock_lifecycle_drop_same_profile_relogin_and_handover() {
    let dir = tempdir().unwrap();
    let alice_m = &test_utils::ACTORS.alice.mnemonic;
    let bob_m = &test_utils::ACTORS.bob.mnemonic;

    let mut app = AppService::new(dir.path()).unwrap();
    app.create_profile(
        "Alice",
        alice_m,
        test_utils::ACTORS.alice.passphrase,
        test_utils::ACTORS.alice.prefix,
        PW,
        MnemonicLanguage::English,
        "dev-1".into(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .unwrap();
    app.create_profile(
        "Bob",
        bob_m,
        test_utils::ACTORS.bob.passphrase,
        test_utils::ACTORS.bob.prefix,
        PW,
        MnemonicLanguage::English,
        "dev-1".into(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .unwrap();
    let profiles = app.list_profiles().unwrap();
    let folder_a = profiles
        .iter()
        .find(|p| p.profile_name == "Alice")
        .unwrap()
        .folder_name
        .clone();
    let folder_b = profiles
        .iter()
        .find(|p| p.profile_name == "Bob")
        .unwrap()
        .folder_name
        .clone();

    let lock_a = dir.path().join(&folder_a).join(".wallet.lock");
    let lock_b = dir.path().join(&folder_b).join(".wallet.lock");

    // Currently logged into Bob (via create_profile): lock_a was dropped when switching to Bob!
    assert!(!lock_a.exists());
    assert!(lock_b.exists());

    // Log into Alice: lock_b released on drop, lock_a created.
    app.login(&folder_a, PW, false, "dev-1".into()).unwrap();
    assert!(lock_a.exists());
    assert!(!lock_b.exists());

    // Re-authenticate SAME profile (Alice): lock_a MUST still exist on disk!
    app.login(&folder_a, PW, false, "dev-1".into()).unwrap();
    assert!(
        lock_a.exists(),
        "Re-logging into same profile must preserve active .wallet.lock"
    );

    // Dropping AppService MUST unlink lock_a.
    drop(app);
    assert!(
        !lock_a.exists(),
        "FileStorage::drop must unlink .wallet.lock on drop"
    );

    // Handover to new device must acquire lock cleanly AND preserve seal + device/cache access.
    let mut app2 = AppService::new(dir.path()).unwrap();
    app2.handover_to_this_device(&folder_a, PW, "dev-2".into())
        .unwrap();
    assert!(lock_a.exists(), "handover must hold live .wallet.lock");
    assert!(app2.get_current_seal().unwrap().is_some());
    app2.save_blob(
        human_money_core::StorageTier::DeviceState,
        "handover_check",
        b"ok",
        Some(PW),
    )
    .unwrap();
    assert_eq!(
        app2.load_blob(
            human_money_core::StorageTier::DeviceState,
            "handover_check",
            Some(PW),
        )
        .unwrap(),
        b"ok"
    );
    let err_wrong_pw = app2.handover_to_this_device(&folder_a, "wrong-password", "dev-3".into());
    assert!(
        matches!(
            err_wrong_pw,
            Err(Error::Crypto(ref msg)) if msg.contains("Authentication failed")
        ),
        "Wrong password during handover must fail with Authentication failed, got {err_wrong_pw:?}"
    );
    assert!(
        lock_a.exists(),
        "Failed handover re-attempt must not wipe already active session lock"
    );
}

#[test]
fn test_h2_disable_secondary_auth_restores_full_access_mode() {
    let dir = tempdir().unwrap();
    let (mut app, _) =
        test_utils::setup_service_with_profile(dir.path(), &test_utils::ACTORS.alice, "Alice", PW);
    let folder = app.list_profiles().unwrap()[0].folder_name.clone();
    let pin = "secret-daily-pin";

    app.enable_secondary_auth(PW, pin, SecondaryScope::DailyPay)
        .unwrap();
    app.logout();
    app.login_with_secondary(&folder, pin, false, "test-id".into())
        .unwrap();
    assert_eq!(app.get_access_mode().unwrap(), AccessMode::DailyPay);

    // Elevate to Full so disable_secondary_auth succeeds, OR verify disable_secondary_auth resets
    // even a previously Full+secondary or DailyPay base mode back to AccessMode::Full:
    let err = app.disable_secondary_auth("wrong-master");
    assert!(matches!(
        err,
        Err(Error::Storage(StorageError::AuthenticationFailed))
    ));

    app.disable_secondary_auth(PW).unwrap();
    assert_eq!(
        app.get_access_mode().unwrap(),
        AccessMode::Full,
        "Disabling secondary auth with master password must immediately restore AccessMode::Full"
    );

    // Export mnemonic should now work without elevated cache.
    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let alice_id = app.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    assert!(
        app.create_new_voucher(
            &freetaler_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "5.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P1Y".into()),
                ..Default::default()
            },
            Some(PW),
        )
        .is_ok()
    );
}

#[test]
fn test_h7_register_l2_anchor_template_rejects_foreign_and_duplicate_tickets() {
    let dir = tempdir().unwrap();
    let (mut app, _) =
        test_utils::setup_service_with_profile(dir.path(), &test_utils::ACTORS.alice, "Alice", PW);
    let (manifest, anchor_id, keys, _cmig, mut tickets) = make_l2_fixture();
    let retain_q = manifest.retain_until_quarter;

    // 1. Foreign ticket signed by key not in manifest.servers
    let rogue_sk = SigningKey::from_bytes(&[99; 32]);
    let mut rogue_ticket = GenesisTicket {
        anchor_id,
        retain_until_quarter: retain_q,
        issued_at: 1_760_000_000,
        lock_pub: rogue_sk.verifying_key().to_bytes(),
        bound_root_slot: None,
        sig: [0; 64],
    };
    rogue_ticket.sig = rogue_sk.sign(&rogue_ticket.digest()).to_bytes();

    let mut with_rogue = tickets.clone();
    with_rogue[0] = rogue_ticket;
    let err_rogue =
        app.register_l2_anchor_template_with_nonce(manifest.to_owned(), with_rogue, None, Some(PW));
    assert!(
        matches!(
            err_rogue,
            Err(Error::Validation(ValidationError::SecurityViolation(ref msg)))
                if msg.contains("invalid GenesisTicket for AnchorManifest")
        ),
        "Foreign GenesisTicket.lock_pub not in manifest.servers must be rejected, got {err_rogue:?}"
    );

    // 2. Duplicate ticket for keys[0]
    let mut dup_ticket = GenesisTicket {
        anchor_id,
        retain_until_quarter: retain_q,
        issued_at: 1_760_000_000,
        lock_pub: keys[0].verifying_key().to_bytes(),
        bound_root_slot: None,
        sig: [0; 64],
    };
    dup_ticket.sig = keys[0].sign(&dup_ticket.digest()).to_bytes();
    tickets[1] = dup_ticket;
    let err_dup = app.register_l2_anchor_template_with_nonce(manifest, tickets, None, Some(PW));
    assert!(
        matches!(
            err_dup,
            Err(Error::Validation(ValidationError::SecurityViolation(ref msg)))
                if msg.contains("invalid GenesisTicket for AnchorManifest")
        ),
        "Duplicate GenesisTicket.lock_pub must be rejected, got {err_dup:?}"
    );
}

#[allow(clippy::too_many_arguments)]
fn build_backdated_anchored_spent_bundle(
    standard: &human_money_core::models::voucher_standard_definition::VoucherStandardDefinition,
    standard_hash: &str,
    sender_id: &str,
    receiver_id: &str,
    manifest: AnchorManifest,
    anchor_id: [u8; 32],
    creator_mig_sk: &SigningKey,
    tickets: Vec<GenesisTicket>,
) -> Vec<u8> {
    // Build an anchored voucher + transfer whose timestamps are 2 hours in the past (ToleranceZone).
    let t_init = (chrono::Utc::now() - chrono::Duration::hours(3))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let t_spend = (chrono::Utc::now() - chrono::Duration::hours(2))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

    let mut voucher = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(sender_id.to_owned()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "30.00".into(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".into()),
            layer2_anchor: Some(anchor_id),
            ..Default::default()
        },
        standard,
        standard_hash,
        &test_utils::ACTORS.alice.identity.signing_key,
    )
    .unwrap();

    // Re-timestamp creation_date & tx[0], recomputing voucher_id and tx[0] sigs.
    voucher.creation_date = t_init.to_owned();
    let mut header = voucher.to_owned();
    header.voucher_id.clear();
    header.transactions.clear();
    header.signatures.clear();
    voucher.voucher_id = get_hash(to_canonical_json(&header).unwrap());

    let nonce_bytes = bs58::decode(&voucher.voucher_nonce).into_vec().unwrap();
    let alice_prefix = get_prefix_from_user_id(sender_id);
    let (genesis_sk, _) = derive_ephemeral_key_pair(
        &test_utils::ACTORS.alice.identity.signing_key,
        &nonce_bytes,
        "genesis",
        alice_prefix,
    )
    .unwrap();

    let mut init_tx = voucher.transactions[0].to_owned();
    init_tx.t_time = t_init.to_owned();
    init_tx.prev_hash = get_hash_from_slices(&[
        &decode_bs58_fixed::<32>(&voucher.voucher_id, "voucher_id").unwrap(),
        &nonce_bytes,
    ]);
    voucher.transactions[0] = test_utils::resign_transaction_ext(
        init_tx,
        &test_utils::ACTORS.alice.identity.signing_key,
        "",
        Some(&genesis_sk),
    );
    let init_tx_hash = get_hash(to_canonical_json(&voucher.transactions[0]).unwrap());
    let mut creator_sig = VoucherSignature {
        voucher_id: voucher.voucher_id.to_owned(),
        signature_id: String::new(),
        signer_id: sender_id.to_owned(),
        signature: String::new(),
        signature_time: t_init,
        role: "creator".to_string(),
        details: None,
        statement: None,
    };
    creator_sig.signature_id = creator_sig.calculate_signature_id(&init_tx_hash).unwrap();
    let csig_bytes = human_money_core::services::crypto::sign_ed25519(
        &test_utils::ACTORS.alice.identity.signing_key,
        creator_sig.signature_id.as_bytes(),
    );
    creator_sig.signature = bs58::encode(csig_bytes.to_bytes()).into_string();
    voucher.signatures = vec![creator_sig];

    let init_proof = create_output_proof(&voucher, &genesis_sk).unwrap();
    let holder_key =
        test_utils::derive_holder_key(&voucher, &test_utils::ACTORS.alice.identity.signing_key);

    // Spend to Bob and backdate tx[1] to t_spend (2h ago).
    let (mut spent, _) = voucher
        .create_transaction(
            standard,
            sender_id,
            &test_utils::ACTORS.alice.identity.signing_key,
            &holder_key,
            receiver_id,
            "30.00",
            Some(false),
        )
        .unwrap();
    let mut tx1 = spent.transactions[1].to_owned();
    tx1.t_time = t_spend;
    let ds_tag_str = tx1.trap_data.as_ref().unwrap().ds_tag.to_owned();
    let guard_hash = human_money_core::services::l2_gateway::privacy_guard_commitment(
        tx1.privacy_guard.as_deref(),
    );
    let mut tx1_for_id = tx1.to_owned();
    tx1_for_id.trap_data = None;
    tx1_for_id.privacy_guard = None;
    tx1_for_id.t_id.clear();
    tx1_for_id.layer2_signature = None;
    tx1_for_id.sender_identity_signature = None;
    let new_tx1_id = get_hash(to_canonical_json(&tx1_for_id).unwrap());
    let new_trap = human_money_core::services::trap_manager::generate_sst_v5_proof(
        &test_utils::ACTORS.alice.identity.signing_key,
        &holder_key.blinding_scalar().unwrap(),
        &holder_key.public_point().unwrap(),
        &holder_key.commitment_point().unwrap(),
        &ds_tag_str,
        &new_tx1_id,
        &guard_hash,
    )
    .unwrap();
    tx1.trap_data = Some(new_trap);
    let l2_v_id =
        human_money_core::services::l2_gateway::extract_layer2_voucher_id(&spent).unwrap();
    spent.transactions[1] = test_utils::resign_transaction_ext(
        tx1,
        &test_utils::ACTORS.alice.identity.signing_key,
        &l2_v_id,
        Some(&holder_key),
    );
    validate_voucher_against_standard(&spent, standard).unwrap();

    let ds_tag = decode_bs58_fixed::<32>(&spent.transactions[0].t_id, "init.t_id").unwrap();
    let root_slot = derive_slot(&anchor_id, &ds_tag);
    let gen_pub = decode_bs58_fixed::<32>(
        spent.transactions[0]
            .sender_ephemeral_pub
            .as_deref()
            .unwrap(),
        "gen_pub",
    )
    .unwrap();
    let root_mig_sig = sign_root_mig_auth(creator_mig_sk, &anchor_id, &root_slot, &gen_pub);

    let proof = create_output_proof(&spent, &holder_key).unwrap();
    let mut causal = BTreeMap::new();
    causal.insert(spent.transactions[0].t_id.to_owned(), init_proof);
    causal.insert(spent.transactions[1].t_id.to_owned(), proof);

    let mut anchor_manifests = BTreeMap::new();
    anchor_manifests.insert(hex::encode(anchor_id), manifest);
    let mut root_mig_sigs = BTreeMap::new();
    root_mig_sigs.insert(
        spent.transactions[0].t_id.to_owned(),
        hex::encode(root_mig_sig),
    );
    let (bundle_bytes, _) = create_and_encrypt_bundle_with_sync_locks(
        &test_utils::ACTORS.alice.identity,
        vec![spent],
        receiver_id,
        None,
        Vec::new(),
        Vec::new(),
        None,
        causal,
        anchor_manifests,
        tickets,
        root_mig_sigs,
        Vec::new(),
        None,
        None,
    )
    .unwrap();
    bundle_bytes
}

#[test]
fn test_h12_complete_checkout_with_companions_honors_force_accept_tolerance_bundle() {
    human_money_core::set_signature_bypass(false);
    let dir = tempdir().unwrap();
    let (sender, _) = test_utils::setup_service_with_profile(
        &dir.path().join("sender"),
        &test_utils::ACTORS.alice,
        "Alice",
        PW,
    );
    let (mut receiver, _) = test_utils::setup_service_with_profile(
        &dir.path().join("receiver"),
        &test_utils::ACTORS.bob,
        "Bob",
        PW,
    );

    let (manifest, anchor_id, server_keys, creator_mig_sk, tickets) = make_l2_fixture();
    let (standard, standard_hash) = &*test_utils::REGULAR_TEST_STANDARD;
    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let standards = HashMap::from([(
        standard.immutable.identity.uuid.clone(),
        freetaler_toml.clone(),
    )]);
    let sender_id = sender.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let receiver_id = receiver
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    // Receiver creates backup and restores later so epoch == 1 and epoch_start_time == now.
    let backup = receiver
        .create_differential_backup(None, BackupProtection::CustomBackupPassword(PW), Some(PW))
        .unwrap();

    let bundle_bytes = build_backdated_anchored_spent_bundle(
        standard,
        standard_hash,
        &sender_id,
        &receiver_id,
        manifest,
        anchor_id,
        &creator_mig_sk,
        tickets,
    );

    // Restore receiver into a new folder so epoch == 1 and epoch_start_time == now (> 2h after tx1).
    let restored_dir = tempdir().unwrap();
    let mut restored = AppService::new(restored_dir.path()).unwrap();
    restored
        .restore_backup(
            &backup.encrypted_manifest_bytes,
            &backup.put_blobs,
            BackupRestoreCredentials::BackupPassword(PW),
            PW,
            "dev-bob-restored".into(),
        )
        .unwrap();

    let now_ms = 1_760_000_000_000;
    let ctx = restored
        .begin_checkout_purchase("p-tol-1", &bundle_bytes, now_ms, Some(PW))
        .unwrap();
    let trusted: Vec<[u8; 32]> = server_keys
        .iter()
        .map(|sk| sk.verifying_key().to_bytes())
        .collect();
    let receipts: Vec<LockReceipt> = server_keys[1..3]
        .iter()
        .map(|sk| {
            let lp = sk.verifying_key().to_bytes();
            let mut r = LockReceipt {
                kind: LockReceiptKind::FirstWrite,
                lock_pub: lp,
                bucket: derive_bucket(&ctx.anchor_id, &lp),
                slot: ctx.target_slot,
                child_lock: ctx.target_child_lock,
                entry_hash: [0x55; 32],
                retain_until_quarter: ctx.manifest.retain_until_quarter,
                manifest_revision: ctx.manifest.revision,
                write_seq: 1,
                bucket_head: [0x66; 32],
                recipient_nonce: ctx.recipient_nonce,
                sig: [0; 64],
            };
            r.sig = sk.sign(&r.digest()).to_bytes();
            r
        })
        .collect();

    // 1. Without force_accept_tolerance_bundle -> MUST fail with BundleInRecoveryToleranceZone.
    let err = restored.complete_checkout_purchase_with_companions(
        "p-tol-1",
        &bundle_bytes,
        &receipts,
        &trusted,
        &[],
        &standards,
        now_ms + 50,
        false,
        &[],
        Some(PW),
        |_, _| Ok(Vec::new()),
    );
    assert!(matches!(err, Err(Error::BundleInRecoveryToleranceZone)));

    // 2. With force_accept_tolerance_bundle = true + N/N outgoing 404 observation -> MUST commit with Green verdict + companion blob!
    let outgoing_target = restored
        .inspect_incoming_bundle_outgoing_targets(&bundle_bytes)
        .unwrap();
    let outgoing_obs = [(
        outgoing_target[0].0.clone(),
        human_money_core::ObservedSlotState::ConfirmedEmpty {
            responded_404: 3,
            total_servers: 3,
            threshold: 2,
        },
    )];
    let completion = restored
        .complete_checkout_purchase_with_companions(
            "p-tol-1",
            &bundle_bytes,
            &receipts,
            &trusted,
            &[],
            &standards,
            now_ms + 60,
            true,
            &outgoing_obs,
            Some(PW),
            |_, _| Ok(vec![("tx_history".to_string(), b"hist-ok".to_vec())]),
        )
        .expect("Confirmed tolerance bundle must succeed with force_accept = true");
    assert!(completion.newly_committed);
    assert!(completion.verdict.is_goods_release_authorized);
    assert_eq!(
        restored
            .load_blob(
                human_money_core::StorageTier::Sealed,
                "tx_history",
                Some(PW)
            )
            .unwrap(),
        b"hist-ok"
    );
}
