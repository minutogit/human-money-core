#![cfg(not(target_arch = "wasm32"))]

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::{PermissionsExt, symlink};

use chrono::{TimeZone, Utc};
use human_money_core::archive::file_archive::FileVoucherArchive;
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{NewVoucherData, Transaction, ValueDefinition, Voucher};
use human_money_core::models::wallet_event::{EventBffData, WalletEvent, WalletEventType};
use human_money_core::services::crypto::encrypt_data;
use human_money_core::storage::event_store::MAX_CHUNK_EVENTS;
use human_money_core::storage::key_manager::derive_secondary_key_argon2;
use human_money_core::storage::{AuthMethod, FileStorage, StorageError, WalletLockGuard};
use human_money_core::test_utils::{
    ACTORS, REGULAR_TEST_STANDARD, setup_service_with_profile, setup_voucher_with_one_tx,
};
use tempfile::tempdir;

fn setup_initialized_storage(dir: &std::path::Path, pw: &str, name: &str) -> FileStorage {
    let (mut svc, prof) = setup_service_with_profile(dir, &ACTORS.alice, name, pw);
    svc.logout();
    FileStorage::new(dir.join(prof.folder_name))
}

const AUDIT_KEY: [u8; 32] = [0x5Au8; 32];

fn successor_state(voucher: &Voucher, new_t_id: &str, recipient_id: &str) -> Voucher {
    let mut next = voucher.clone();
    let prev_hash = next
        .transactions
        .last()
        .map(|t| t.t_id.clone())
        .unwrap_or_default();
    next.transactions.push(Transaction {
        t_id: new_t_id.to_string(),
        t_time: "2032-01-01T00:00:00Z".to_string(),
        prev_hash,
        recipient_id: recipient_id.to_string(),
        amount: voucher.nominal_value.amount.clone(),
        ..Default::default()
    });
    next
}

#[test]
fn s06_f1_archive_manifest_strict_format_filename_binding_and_anti_laundering() {
    let (standard, _std_hash, alice, _bob, state1, _secrets) = setup_voucher_with_one_tx();
    let vid = state1.voucher_id.clone();
    let t1_id = state1.transactions.last().unwrap().t_id.clone();

    let state2 = successor_state(&state1, "s06_f1_tx_2", &alice.user_id);
    let t2_id = state2.transactions.last().unwrap().t_id.clone();
    let state3 = successor_state(&state2, "s06_f1_tx_3", &alice.user_id);

    // 1. Non-existent archive directory returns Ok(None) cleanly in find_transaction_by_id
    let missing_dir = tempdir().unwrap();
    let missing_archive = FileVoucherArchive::with_key(missing_dir.path().join("nope"), AUDIT_KEY);
    assert_eq!(
        missing_archive.find_transaction_by_id(&t1_id).unwrap(),
        None
    );

    // 2. Substitution laundering guard: overwriting t2.json with t1.json (matching t_id -> NOT matching filename t2_id)
    // must be rejected on BOTH archive_voucher(state3) (sync_manifest) AND get_archived_voucher / find_transaction_by_id.
    let dir = tempdir().unwrap();
    let archive = FileVoucherArchive::with_key(dir.path(), AUDIT_KEY);
    archive
        .archive_voucher(&state1, &alice.user_id, standard)
        .unwrap();
    archive
        .archive_voucher(&state2, &alice.user_id, standard)
        .unwrap();

    let vdir = dir.path().join(&vid);
    let t1_path = vdir.join(format!("{t1_id}.json"));
    let t2_path = vdir.join(format!("{t2_id}.json"));
    fs::copy(&t1_path, &t2_path).unwrap();

    assert!(
        matches!(
            archive.archive_voucher(&state3, &alice.user_id, standard),
            Err(StorageError::IntegrityViolation(_))
        ),
        "sync_manifest must detect existing hash mismatch before writing new record into manifest"
    );
    assert!(
        matches!(
            archive.find_transaction_by_id(&t1_id),
            Err(StorageError::IntegrityViolation(_))
        ),
        "find_transaction_by_id must detect substituted state file / manifest mismatch"
    );

    // 3. Even if manifest hash IS updated to match substituted file, decode_record rejects filename != last t_id
    let dir_stem = tempdir().unwrap();
    let archive_stem = FileVoucherArchive::with_key(dir_stem.path(), AUDIT_KEY);
    archive_stem
        .archive_voucher(&state1, &alice.user_id, standard)
        .unwrap();
    let vdir_stem = dir_stem.path().join(&vid);
    let forged_name = vdir_stem.join("wrong_stem_tx_id.json");
    fs::rename(vdir_stem.join(format!("{t1_id}.json")), &forged_name).unwrap();
    // Seal a v2 manifest listing wrong_stem_tx_id with matching sha3
    let raw_bytes = fs::read(&forged_name).unwrap();
    let sha3 = human_money_core::services::crypto::get_hash(&raw_bytes);
    let manifest_payload = serde_json::json!({
        "format": "hmc-archive-manifest-v2",
        "records": [{ "id": "wrong_stem_tx_id", "sha3": sha3 }]
    });
    let ct = encrypt_data(&AUDIT_KEY, manifest_payload.to_string().as_bytes()).unwrap();
    let env = serde_json::json!({
        "format": "hmc-archive-v1",
        "kdf": "raw",
        "kdf_salt": null,
        "ciphertext": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ct),
    });
    fs::write(
        vdir_stem.join("archive_manifest.sealed"),
        serde_json::to_vec(&env).unwrap(),
    )
    .unwrap();
    assert!(
        matches!(
            archive_stem.get_archived_voucher(&vid),
            Err(StorageError::IntegrityViolation(_))
        ),
        "decode_record must bind filename stem to last transaction t_id"
    );

    // 4. Manifest without exact "format": "hmc-archive-manifest-v2" or with duplicate ids rejected
    for bad_manifest in [
        serde_json::json!({ "records": [{ "id": "wrong_stem_tx_id", "sha3": sha3 }] }),
        serde_json::json!({
            "format": "hmc-archive-manifest-v2",
            "records": [
                { "id": t1_id, "sha3": sha3 },
                { "id": t1_id, "sha3": sha3 },
            ]
        }),
    ] {
        let ct = encrypt_data(&AUDIT_KEY, bad_manifest.to_string().as_bytes()).unwrap();
        let env = serde_json::json!({
            "format": "hmc-archive-v1",
            "kdf": "raw",
            "kdf_salt": null,
            "ciphertext": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ct),
        });
        fs::write(
            vdir_stem.join("archive_manifest.sealed"),
            serde_json::to_vec(&env).unwrap(),
        )
        .unwrap();
        assert!(
            matches!(
                archive_stem.get_archived_voucher(&vid),
                Err(StorageError::IntegrityViolation(_))
            ),
            "bad manifest {bad_manifest} must be rejected"
        );
    }
}

#[test]
fn s06_f3_event_store_rotation_and_cross_chunk_dedup() {
    let dir = tempdir().unwrap();
    let pw = "pw-s06-f3";
    let mut storage = setup_initialized_storage(dir.path(), pw, "S06F3");
    let auth = AuthMethod::Password(pw);

    let base_ts = Utc.with_ymd_and_hms(2026, 1, 15, 12, 0, 0).unwrap();
    let make_ev = |i: usize| WalletEvent {
        event_id: format!("ev-{i:05}"),
        local_instance_id: "inst-1".to_string(),
        voucher_id: "v-1".to_string(),
        timestamp: base_ts + chrono::Duration::seconds(i as i64),
        event_type: WalletEventType::VoucherCreated,
        bff_data: EventBffData::default(),
    };

    // Fill chunk 1 to MAX_CHUNK_EVENTS
    let chunk1_events: Vec<WalletEvent> = (0..MAX_CHUNK_EVENTS).map(make_ev).collect();
    storage.append_events(&auth, &chunk1_events).unwrap();

    // Rotate to chunk 2 with 2 new events + 1 duplicate from chunk 1 (ev-00000) and 1 within new batch
    let batch2 = vec![
        make_ev(MAX_CHUNK_EVENTS),
        make_ev(0),
        make_ev(MAX_CHUNK_EVENTS + 1),
    ];
    storage.append_events(&auth, &batch2).unwrap();

    let events_dir = storage.user_storage_path.join("events");
    assert!(events_dir.join("2026_01.json.enc").exists());
    assert!(events_dir.join("2026_01_02.json.enc").exists());

    let loaded_top = storage.load_events(&auth, 0, 10).unwrap();
    assert_eq!(
        loaded_top[0].event_id,
        format!("ev-{:05}", MAX_CHUNK_EVENTS + 1)
    );
    assert_eq!(
        loaded_top[1].event_id,
        format!("ev-{:05}", MAX_CHUNK_EVENTS)
    );
    assert!(
        !loaded_top.iter().take(2).any(|e| e.event_id == "ev-00000"),
        "event already present in previous chunk before rotation must NOT be duplicated into chunk 2"
    );
}

#[test]
fn s06_f4_wallet_lock_guard_creates_dir_and_rejects_symlink_or_oversized_lock() {
    let dir = tempdir().unwrap();

    // 1. WalletLockGuard::new on missing dir creates it before canonicalize, blocking aliased concurrent locks
    let missing = dir.path().join("new_wallet_dir");
    let alias = dir.path().join(".").join("new_wallet_dir");
    let storage_a = FileStorage::new(&missing);
    let storage_b = FileStorage::new(&alias);
    let guard_a = WalletLockGuard::new(&storage_a).unwrap();
    let err_alias = WalletLockGuard::new(&storage_b);
    assert!(
        matches!(
            err_alias,
            Err(StorageError::LockFailed(ref msg)) if msg.contains("already in use")
        ),
        "aliased path on initially missing directory must resolve to the same canonical PROCESS_LOCK_TABLE key, got: {:?}",
        err_alias.err()
    );
    drop(guard_a);

    // 2. Unparseable lock content treated as stale cleanly
    fs::write(storage_a.get_lock_file_path(), b"not-a-pid").unwrap();
    let guard_ok = WalletLockGuard::new(&storage_a).expect("stale corrupt lock cleaned up");
    drop(guard_ok);

    // 3. Releasing an already-missing lock succeeds
    assert!(storage_a.unlock().is_ok());

    // 4. Oversized lock file (> 64 B) rejected fail-closed
    fs::write(storage_a.get_lock_file_path(), vec![b'1'; 65]).unwrap();
    let err_oversized = WalletLockGuard::new(&storage_a);
    assert!(
        matches!(
            err_oversized,
            Err(StorageError::InvalidFormat(ref msg)) if msg.contains("exceeds maximum size")
        ),
        "oversized lock file must be rejected with InvalidFormat, got: {:?}",
        err_oversized.err()
    );
    fs::remove_file(storage_a.get_lock_file_path())
        .expect("cleanup must remove oversized lock fixture");

    // 5. Symlinked .wallet.lock rejected fail-closed on Unix
    #[cfg(unix)]
    {
        let target = dir.path().join("decoy.txt");
        fs::write(&target, b"1").unwrap();
        symlink(&target, storage_a.get_lock_file_path()).unwrap();
        let err_symlink = WalletLockGuard::new(&storage_a);
        assert!(
            matches!(
                err_symlink,
                Err(StorageError::IntegrityViolation(ref msg))
                    if msg.contains("non-regular lock file or symlink")
            ),
            "symlinked lock file must be rejected fail-closed with IntegrityViolation, got: {:?}",
            err_symlink.err()
        );
        fs::remove_file(storage_a.get_lock_file_path())
            .expect("cleanup must remove symlink lock fixture");
    }
}

#[test]
fn s06_f6_storage_and_archive_reject_symlinks_oversized_and_bad_block_names() {
    let dir = tempdir().unwrap();
    let pw = "pw-s06-f6";
    let mut storage = setup_initialized_storage(dir.path(), pw, "S06F6");
    let auth = AuthMethod::Password(pw);

    // 1. validate_data_block_name bounds & control chars
    let long_name = "a".repeat(201);
    for bad_name in [long_name.as_str(), "bad\0name", "bad\x07name"] {
        assert!(
            matches!(
                storage.save_blob(human_money_core::StorageTier::Sealed, &auth, bad_name, b"x"),
                Err(StorageError::InvalidDataBlockName { .. })
            ),
            "bad block name {bad_name:?} must be rejected"
        );
    }

    // 2. validate_archive_id length cap (> 180)
    let arch_dir = tempdir().unwrap();
    let archive = FileVoucherArchive::with_key(arch_dir.path(), AUDIT_KEY);
    let long_vid = "v".repeat(181);
    assert!(matches!(
        archive.get_archived_voucher(&long_vid),
        Err(StorageError::InvalidItemName { .. })
    ));

    // 3. Oversized .wallet.generation (> 64 B) rejected
    let gen_path = storage.user_storage_path.join(".wallet.generation");
    let orig_gen = fs::read(&gen_path).unwrap();
    fs::write(&gen_path, vec![b'1'; 65]).unwrap();
    let gen_err = storage.read_generation();
    assert!(
        matches!(
            gen_err,
            Err(StorageError::InvalidFormat(ref msg)) if msg.contains("exceeds maximum size limit")
        ),
        "oversized .wallet.generation must be rejected with InvalidFormat, got: {gen_err:?}"
    );
    fs::write(&gen_path, &orig_gen).unwrap();

    // 4. Oversized .secondary_auth.json (> 64 KiB) rejected
    let sec_path = storage.user_storage_path.join(".secondary_auth.json");
    fs::write(&sec_path, vec![b' '; 64 * 1024 + 1]).unwrap();
    assert!(
        !storage.has_secondary_slot(),
        "oversized .secondary_auth.json must fail to load"
    );
    fs::remove_file(&sec_path).expect("cleanup must remove oversized .secondary_auth.json fixture");

    // 5. Unix permissions (0o600 / 0o700) and symlink rejection
    #[cfg(unix)]
    {
        let dir_mode = fs::metadata(&storage.user_storage_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "wallet dir must have 0o700 permissions");

        let profile_mode = fs::metadata(storage.user_storage_path.join("profile.enc"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            profile_mode, 0o600,
            "profile.enc must have 0o600 permissions"
        );

        let real_gen = storage.user_storage_path.join("real_gen");
        fs::write(&real_gen, b"1").unwrap();
        fs::remove_file(&gen_path).unwrap();
        symlink(&real_gen, &gen_path).unwrap();
        assert!(
            matches!(
                storage.read_generation(),
                Err(StorageError::IntegrityViolation(_))
            ),
            "symlinked .wallet.generation must be rejected"
        );
        fs::remove_file(&gen_path).unwrap();
        fs::write(&gen_path, &orig_gen).unwrap();

        // Archive symlink rejection + 0o600/0o700
        let (std_def, std_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
        let voucher = Voucher::create_with_key(
            NewVoucherData {
                validity_duration: Some("P1Y".into()),
                non_redeemable_test_voucher: false,
                nominal_value: ValueDefinition {
                    amount: "10.00".into(),
                    unit: "FT".into(),
                    abbreviation: None,
                    description: None,
                },
                collateral: None,
                creator_profile: PublicProfile {
                    id: Some(ACTORS.alice.user_id.clone()),
                    ..Default::default()
                },
                layer2_anchor: None,
                required_signatures: std::collections::BTreeMap::new(),
            },
            std_def,
            std_hash,
            &ACTORS.alice.signing_key,
        )
        .unwrap();
        archive
            .archive_voucher(&voucher, &ACTORS.alice.user_id, std_def)
            .unwrap();
        let rec_path = arch_dir
            .path()
            .join(&voucher.voucher_id)
            .join(format!("{}.json", voucher.transactions[0].t_id));
        let arch_mode = fs::metadata(&rec_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            arch_mode, 0o600,
            "archive record must have 0o600 permissions"
        );

        let target = dir.path().join("symlink_target.json");
        fs::write(&target, fs::read(&rec_path).unwrap()).unwrap();
        fs::remove_file(&rec_path).unwrap();
        symlink(&target, &rec_path).unwrap();
        assert!(
            matches!(
                archive.get_archived_voucher(&voucher.voucher_id),
                Err(StorageError::IntegrityViolation(_))
            ),
            "symlinked archive record must be rejected"
        );
    }
}

#[test]
fn s06_f7_auth_before_optional_read_empty_secret_rejection_and_reset_password_order() {
    let dir = tempdir().unwrap();
    let pw = "pw-s06-f7";
    let mut storage = setup_initialized_storage(dir.path(), pw, "S06F7");

    let wrong = AuthMethod::Password("definitely-wrong-password");

    // Ensure optional stores do not exist on disk yet; wrong password MUST still fail auth!
    for opt_file in [
        "known_fingerprints.enc",
        "own_fingerprints.enc",
        "active_gossip.enc",
        "seal.enc",
    ] {
        let opt_path = storage.user_storage_path.join(opt_file);
        match fs::remove_file(&opt_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => panic!("unexpected cleanup error for {opt_file}: {e}"),
        }
        assert!(
            !opt_path.exists(),
            "precondition: {opt_file} must not exist"
        );
    }

    assert!(matches!(
        storage.load_known_fingerprints(&wrong),
        Err(StorageError::AuthenticationFailed)
    ));
    assert!(matches!(
        storage.load_own_fingerprints(&wrong),
        Err(StorageError::AuthenticationFailed)
    ));
    assert!(matches!(
        storage.load_active_gossip(&wrong),
        Err(StorageError::AuthenticationFailed)
    ));
    assert!(matches!(
        storage.load_seal(&wrong),
        Err(StorageError::AuthenticationFailed)
    ));

    // Empty secret rejected before derivation
    assert!(matches!(
        storage.derive_key_for_session(""),
        Err(StorageError::EmptyPassword)
    ));
    assert!(matches!(
        derive_secondary_key_argon2("", &[1u8; 16], 8, 1, 1),
        Err(StorageError::EmptyPassword)
    ));

    // Reset password removes .secondary_auth.json AFTER updating profile.enc cleanly
    storage
        .enable_secondary_auth(
            pw,
            "sec-pin",
            human_money_core::storage::SecondaryScope::DailyPay,
            &ACTORS.alice.user_id,
        )
        .unwrap();
    assert!(storage.has_secondary_slot());
    storage
        .reset_password(&ACTORS.alice, "new-pw-s06-f7")
        .unwrap();
    assert!(!storage.has_secondary_slot());
}

#[test]
fn s06_q1_per_file_hkdf_subkeys_reject_cross_file_ciphertext_swaps() {
    let dir = tempdir().unwrap();
    let pw = "pw-s06-q1";
    let mut storage = setup_initialized_storage(dir.path(), pw, "S06Q1");
    let auth = AuthMethod::Password(pw);

    // 1. Overwrite `proofs.enc` with valid `vouchers.enc` ciphertext:
    //    must fail closed on AEAD decryption rather than deserializing an empty ProofStore!
    let vouchers_bytes = fs::read(storage.user_storage_path.join("vouchers.enc")).unwrap();
    fs::write(storage.user_storage_path.join("proofs.enc"), vouchers_bytes).unwrap();
    let proofs_err = storage.load_proofs(&auth);
    assert!(
        matches!(
            proofs_err,
            Err(StorageError::InvalidFormat(ref msg)) if msg.contains("Failed to decrypt proofs.enc")
        ),
        "copying vouchers.enc over proofs.enc must fail per-file subkey decryption, got: {proofs_err:?}"
    );

    // 2. Cross-tier & same-tier file transplants must fail per-file subkey decryption (`AuthenticationFailed`).
    storage
        .save_blob(
            human_money_core::StorageTier::DeviceState,
            &auth,
            "alpha",
            b"alpha-secret",
        )
        .unwrap();
    storage
        .save_blob(
            human_money_core::StorageTier::DeviceState,
            &auth,
            "beta",
            b"beta-secret",
        )
        .unwrap();
    storage
        .save_blob(
            human_money_core::StorageTier::Cache,
            &auth,
            "alpha",
            b"cache-alpha",
        )
        .unwrap();
    let dev_alpha_bytes = fs::read(storage.user_storage_path.join("device/alpha.enc")).unwrap();
    fs::write(
        storage.user_storage_path.join("device/beta.enc"),
        &dev_alpha_bytes,
    )
    .unwrap();
    assert!(
        matches!(
            storage.load_blob(human_money_core::StorageTier::DeviceState, &auth, "beta"),
            Err(StorageError::AuthenticationFailed)
        ),
        "swapping DeviceState ciphertexts must fail with AuthenticationFailed"
    );
    fs::write(
        storage.user_storage_path.join("cache/alpha.enc"),
        &dev_alpha_bytes,
    )
    .unwrap();
    assert!(
        matches!(
            storage.load_blob(human_money_core::StorageTier::Cache, &auth, "alpha"),
            Err(StorageError::AuthenticationFailed)
        ),
        "cross-tier transplant device/ -> cache/ must fail with AuthenticationFailed"
    );
    fs::write(
        storage.user_storage_path.join("generic_alpha.enc"),
        &dev_alpha_bytes,
    )
    .unwrap();
    assert!(
        matches!(
            storage.load_blob(human_money_core::StorageTier::Sealed, &auth, "alpha"),
            Err(StorageError::AuthenticationFailed)
        ),
        "cross-tier transplant device/ -> generic_* must fail with AuthenticationFailed"
    );
}
