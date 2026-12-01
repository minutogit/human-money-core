//! # tests/security_audit_general_wildcard.rs
//!
//! Security Audit — Module 00 General Adversarial Wildcard (Black-Hat).
//! Fail-first (TDD) invariant tests for 6 System Nightmares.
//! Each test asserts the SECURE invariant (Soll-Verhalten) and MUST FAIL on
//! unpatched code, proving the exploit is genuine.

use std::collections::HashMap;
use tempfile::tempdir;

use human_money_core::models::conflict::TransactionFingerprint;
use human_money_core::services::crypto::get_hash_from_slices;
use human_money_core::services::l2_gateway::{
    TRAP_NONE_PLACEHOLDER, calculate_l2_payload_hash_raw,
};
use human_money_core::services::trap_manager;
use human_money_core::test_utils::{ACTORS, setup_service_with_profile};

// =============================================================================
// Helpers
// =============================================================================

struct SignatureBypassGuard;

impl SignatureBypassGuard {
    fn run<F: FnOnce() -> R, R>(f: F) -> R {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                human_money_core::set_signature_bypass(false);
            }
        }
        human_money_core::set_signature_bypass(true);
        let reset = Reset;
        let out = f();
        drop(reset);
        out
    }
}

fn w3_random_b58_32() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    bs58::encode(buf).into_string()
}
fn w3_fresh_sk() -> ed25519_dalek::SigningKey {
    use rand::RngCore;
    let mut seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut seed);
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

// =============================================================================
// AUDIT-00-WILDCARD-19 — Nightmare 4 (DoS) — Unbounded Gossip Ingress
// Finding-ID: AUDIT-00-WILDCARD-19
// Severity: HIGH
// CWE: CWE-770 (Allocation of Resources Without Limits) / CWE-400
// Target: src/services/conflict_manager.rs::import_foreign_fingerprints (850-918)
//         src/wallet/conflicts/ingress.rs::process_received_fingerprints (898-1000)
// Threat Model: Attacker generates N distinct ds_tags each with one valid
//               fingerprint, floods gossip. Per-bucket cap 150 never triggers
//               (one fingerprint per bucket). Total map grows unbounded -> OOM,
//               O(n log n) sort in check_for_double_spend, CPU DoS.
// Impact: Permanent wallet slowdown / OOM panic.
// Root Cause: No global TOTAL cap.
// Remediation: Global cap MAX_TOTAL_FOREIGN_FINGERPRINTS (e.g. 3000) + eviction.
// Test Semantics: Import 4000 distinct-tag fingerprints -> secure invariant is
//                 that import is bounded (rejected_count >0 or total <= cap).
// =============================================================================
#[test]
fn audit_00_wildcard_19_unbounded_foreign_ingress_must_be_bounded() {
    let dir = tempdir().expect("tempdir");
    let (mut service, _profile) =
        setup_service_with_profile(dir.path(), &ACTORS.charlie, "W19-Victim", "pw-w19-12345");
    let (wallet, _) = service.get_unlocked_mut_for_test();

    // Build 4000 distinct ds_tag buckets, each with one valid SST V5 fingerprint
    let mut blob: HashMap<String, Vec<TransactionFingerprint>> = HashMap::new();
    for i in 0..4000usize {
        let sk = w3_fresh_sk();
        let eph_key =
            human_money_core::services::crypto::derive_owned_ephemeral_key(&sk, &[0xE1u8; 32])
                .unwrap();
        let e_pt = eph_key.public_point().unwrap();
        let c_pt = eph_key.commitment_point().unwrap();
        let h_blind = eph_key.blinding_scalar().unwrap();
        let eph = e_pt.compress().to_bytes();
        let eph_b58 = bs58::encode(&eph).into_string();
        let prev = w3_random_b58_32();
        let ds_tag = get_hash_from_slices(&[
            bs58::decode(&prev).into_vec().unwrap().as_slice(),
            eph.as_slice(),
        ]);
        let mut t_id_bytes = [0u8; 32];
        t_id_bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
        t_id_bytes[8] = 1;
        let t_id = bs58::encode(t_id_bytes).into_string();
        let encrypted_ts = (i as u128).wrapping_add(1);
        let trap =
            trap_manager::generate_sst_v5_proof(&sk, &h_blind, &e_pt, &c_pt, &ds_tag, &t_id, "")
                .unwrap();
        let payload_hash = calculate_l2_payload_hash_raw(
            TRAP_NONE_PLACEHOLDER,
            &ds_tag,
            &t_id_bytes,
            &eph,
            &trap.commitment_c,
            &trap.trap_p,
            &trap.sigma_c,
            &trap.sigma_z_x,
            &trap.sigma_z_h,
            encrypted_ts,
            0,
            None,
            "",
        );
        let sig = eph_key.sign(&payload_hash);
        let fp = TransactionFingerprint {
            ds_tag: ds_tag.clone(),
            t_id,
            commitment_c: trap.commitment_c,
            trap_p: trap.trap_p,
            sigma_c: trap.sigma_c,
            sigma_z_x: trap.sigma_z_x,
            sigma_z_h: trap.sigma_z_h,
            layer2_signature: bs58::encode(sig.to_bytes()).into_string(),
            sender_ephemeral_pub: eph_b58,
            deletable_at: "2099-01-01T00:00:00Z".to_string(),
            encrypted_timestamp: encrypted_ts,
            layer2_voucher_id: TRAP_NONE_PLACEHOLDER.to_string(),
            privacy_guard_hash: String::new(),
            created_at_ms: 0,
        };
        blob.entry(ds_tag).or_default().push(fp);
    }
    // AUDIT FIX: Pre-deserialization cap (1 MiB) now bounds single-blob size.
    // A 4000-entry blob exceeds 1 MiB (~2.3 MiB) and would be rejected as
    // InvalidPayload before the global cap is even evaluated. To still verify
    // the global TOTAL cap (3000) independently of the pre-cap, the ingress is
    // exercised in chunks each <1 MiB (1000 fps ≈0.57 MiB). Unpatched code
    // would accumulate all 4000; patched code must stay bounded.
    let mut imported_total = 0usize;
    let fps_vec: Vec<(String, TransactionFingerprint)> = blob
        .into_iter()
        .flat_map(|(k, v)| v.into_iter().map(move |fp| (k.clone(), fp)))
        .collect();
    for chunk in fps_vec.chunks(1000) {
        let mut chunk_blob: HashMap<String, Vec<TransactionFingerprint>> = HashMap::new();
        for (ds_tag, fp) in chunk {
            chunk_blob
                .entry(ds_tag.clone())
                .or_default()
                .push(fp.clone());
        }
        let bytes = serde_json::to_vec(&chunk_blob).unwrap();
        // Each chunk is <1 MiB and must not hit the pre-cap
        assert!(
            bytes.len() <= 1024 * 1024,
            "test setup: chunk must stay under pre-cap (got {} bytes)",
            bytes.len()
        );
        let imported = wallet
            .import_foreign_fingerprints(&bytes)
            .expect("chunk import must not error");
        imported_total += imported;
    }
    let total: usize = wallet
        .known_fingerprints
        .foreign_fingerprints
        .values()
        .map(|v| v.len())
        .sum();
    // Secure invariant: total must be bounded (<= MAX_TOTAL_FOREIGN_FINGERPRINTS).
    assert!(
        total <= human_money_core::services::conflict_manager::MAX_TOTAL_FOREIGN_FINGERPRINTS,
        "AUDIT-00-WILDCARD-19 VIOLATION: unbounded gossip ingress — imported {imported_total} new, total {total} foreign fingerprints from 4000 distinct ds_tags. Per-bucket cap 150 never triggered (one per bucket). Without a global cap the map grows indefinitely -> OOM / CPU DoS in check_for_double_spend (HashSet+sort over {total} entries)."
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-20 — Nightmare 3+4 (Desync+DoS) — Torn Store Binding Brick
// Finding-ID: AUDIT-00-WILDCARD-20
// Severity: CRITICAL
// CWE: CWE-662 (Improper Synchronization) / CWE-664
// Target: src/storage/file_storage.rs::write_profile_and_voucher_store_containers (453-458)
// Threat: Crash between profile.enc and vouchers.enc leaves StateConflict brick.
//         Writes profile (new binding) before vouchers; power loss -> profile
//         expects new vouchers but old vouchers on disk -> load fails permanently.
// Impact: Permanent login lockout requiring manual file surgery.
// Root: Non-atomic 2-file binding without WAL; wrong write order.
// Remediation: Write vouchers.enc FIRST, then profile.enc (so crash after
//              vouchers leaves old profile+new vouchers -> also brick? Actually
//              both orders brick without WAL. Correct fix: write both to .tmp
//              then rename atomically, or write vouchers then profile with
//              generation as commit point. Current commit_wallet_atomic does
//              profile+vouchers then generation; the brick window is the
//              profile->vouchers ordering inside the helper. Fix: reorder to
//              vouchers FIRST. The test asserts the helper writes vouchers
//              before profile (mtime ordering) OR uses tmp+rename atomicity.
// Test Semantics: Create wallet, snapshot file mtimes, trigger a
//                 write_profile_and_voucher_store_containers, assert
//                 vouchers.enc mtime <= profile.enc mtime (vouchers first).
//                 On unpatched code profile is written first -> FAIL.
// =============================================================================
/// Attack invariant: `write_profile_and_voucher_store_containers` writes `vouchers.enc`
/// before `profile.enc` and keys `store_binding_hash` over exact `vouchers.enc` bytes so
/// any torn profile/store pair fails closed with `StorageError::StateConflict`.
#[test]
fn audit_00_wildcard_20_torn_binding_write_order_must_be_crash_safe() {
    use human_money_core::error::StorageError;
    use human_money_core::storage::{AuthMethod, FileStorage};
    use human_money_core::{VoucherCoreError, Wallet};
    use std::fs;

    let dir = tempdir().expect("tempdir");
    let (mut service, profile) =
        setup_service_with_profile(dir.path(), &ACTORS.test_user, "W20-Victim", "pw-w20-12345");
    let profile_dir = dir.path().join(&profile.folder_name);
    let profile_v1 = fs::read(profile_dir.join("profile.enc")).expect("profile_v1");
    let vouchers_v1 = fs::read(profile_dir.join("vouchers.enc")).expect("vouchers_v1");

    // Trigger a sealed wallet commit via voucher creation.
    let signed_std = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let data = human_money_core::NewVoucherData {
        creator_profile: human_money_core::models::profile::PublicProfile {
            id: Some(
                service
                    .with_wallet(|w| w.get_user_id().to_string())
                    .unwrap(),
            ),
            ..Default::default()
        },
        nominal_value: human_money_core::models::voucher::ValueDefinition {
            amount: "10.00".to_string(),
            ..Default::default()
        },
        validity_duration: Some("P1Y".to_string()),
        ..Default::default()
    };
    service
        .create_new_voucher(&signed_std, data, Some("pw-w20-12345"))
        .expect("voucher creation");

    let profile_v2 = fs::read(profile_dir.join("profile.enc")).expect("profile_v2");
    let vouchers_v2 = fs::read(profile_dir.join("vouchers.enc")).expect("vouchers_v2");
    assert_ne!(
        vouchers_v2, vouchers_v1,
        "vouchers.enc must change on voucher creation"
    );
    assert_ne!(
        profile_v2, profile_v1,
        "profile.enc must change on voucher creation"
    );

    let vouchers_mtime = fs::metadata(profile_dir.join("vouchers.enc"))
        .expect("vouchers.enc exists")
        .modified()
        .expect("mtime");
    let profile_mtime = fs::metadata(profile_dir.join("profile.enc"))
        .expect("profile.enc exists")
        .modified()
        .expect("mtime");
    assert!(
        vouchers_mtime <= profile_mtime,
        "AUDIT-00-WILDCARD-20 VIOLATION: profile.enc (mtime {:?}) written BEFORE vouchers.enc (mtime {:?})",
        profile_mtime,
        vouchers_mtime
    );

    // Deterministically test consistent vs both torn-pair states without sleep.
    let copy_pair = |p: &[u8], v: &[u8]| -> tempfile::TempDir {
        let d = tempdir().expect("copy dir");
        fs::write(d.path().join("profile.enc"), p).unwrap();
        fs::write(d.path().join("vouchers.enc"), v).unwrap();
        d
    };
    let ok_dir = copy_pair(&profile_v2, &vouchers_v2);
    let (loaded, _) = Wallet::load(
        &FileStorage::new(ok_dir.path().to_path_buf()),
        &AuthMethod::Password("pw-w20-12345"),
        "w20-ok".into(),
    )
    .expect("consistent v2/v2 pair must load cleanly");
    assert_eq!(loaded.voucher_store.vouchers.len(), 1);

    for (label, p, v) in [
        ("old_profile_new_vouchers", &profile_v1, &vouchers_v2),
        ("new_profile_old_vouchers", &profile_v2, &vouchers_v1),
    ] {
        let torn_dir = copy_pair(p, v);
        let Err(err) = Wallet::load(
            &FileStorage::new(torn_dir.path().to_path_buf()),
            &AuthMethod::Password("pw-w20-12345"),
            "w20-torn".into(),
        ) else {
            panic!("torn profile/store pair must fail closed ({label})");
        };
        assert!(
            matches!(err, VoucherCoreError::Storage(StorageError::StateConflict(ref m)) if m.contains("store generation bound")),
            "expected StateConflict on torn pair ({label}), got {err:?}"
        );
    }
}

// =============================================================================
// AUDIT-00-WILDCARD-21 — Nightmare 2 (Unauthorized Fund Theft via Signature Attach)
// Finding-ID: AUDIT-00-WILDCARD-21
// Severity: HIGH
// CWE: CWE-639 (Authorization Bypass Through User-Controlled Key) / CWE-285
// Target: src/wallet/transactions.rs::process_and_attach_signature (1170-1208)
//         double find() by voucher_id only, HashMap random order.
// Threat: Wallet can hold two instances with same voucher_id (split: Archieved
//         change copy + Incomplete guarantor copy). Attacker sends
//         DetachedSignature for that voucher_id; victim's HashMap iteration
//         attaches to *arbitrary* first match. If Incomplete was intended but
//         Archived wins, guarantor sig is wasted; if Archived wins but
//         Incomplete is the correct target, attacker can cause Incomplete to
//         stay unsigned (funds stranded) or attach to wrong branch.
// Impact: Signature mis-attachement / fund stranding.
// Root: No local_instance_id binding, no ownership/recipient check.
// Remediation: Match by (voucher_id + local_instance_id) or require
//              target status == Incomplete and recipient == self.
// Test Semantics: Create voucher with two instances sharing voucher_id (simulate
//                 split), attach signature, assert it lands on the Incomplete
//                 copy (the only one that can transition). On unpatched code,
//                 arbitrary HashMap order may attach to Archived.
// =============================================================================
#[test]
fn audit_00_wildcard_21_detached_signature_must_not_attach_to_arbitrary_instance() {
    use human_money_core::NewVoucherData;
    use human_money_core::models::profile::PublicProfile;
    use human_money_core::models::secure_container::{
        ContainerConfig, PayloadType, PrivacyMode, SecureContainer,
    };
    use human_money_core::models::signature::DetachedSignature;
    use human_money_core::models::voucher::VoucherSignature;
    use human_money_core::services::crypto::{create_user_id, generate_ed25519_keypair_for_tests};
    use human_money_core::services::utils::to_canonical_json;
    use human_money_core::test_utils::{REGULAR_TEST_STANDARD, create_voucher_for_manipulation};

    let dir = tempdir().expect("tempdir");
    let (mut service, _profile) =
        setup_service_with_profile(dir.path(), &ACTORS.bob, "W21-Victim", "pw-w21-12345");
    let victim_did = service
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    // Create a base voucher as Incomplete (needs guarantor)
    let base = create_voucher_for_manipulation(
        NewVoucherData {
            creator_profile: PublicProfile {
                id: Some(ACTORS.bob.identity.user_id.clone()),
                ..Default::default()
            },
            nominal_value: human_money_core::models::voucher::ValueDefinition {
                amount: "100.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P1Y".to_string()),
            ..Default::default()
        },
        &REGULAR_TEST_STANDARD.0,
        &REGULAR_TEST_STANDARD.1,
        &ACTORS.bob.identity.signing_key,
    );
    // Directly insert two instances sharing same voucher_id: one Incomplete, one Archived
    let voucher_id = base.voucher_id.clone();
    {
        let (wallet, _) = service.get_unlocked_mut_for_test();
        let local_incomplete = "incomplete-local-id-aaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let local_archived = "archived-local-id-bbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        wallet.voucher_store.vouchers.clear();
        wallet.voucher_store.vouchers.insert(
            local_incomplete.to_string(),
            human_money_core::VoucherInstance {
                local_instance_id: local_incomplete.to_string(),
                voucher: base.clone(),
                status: human_money_core::VoucherStatus::Incomplete {
                    reasons: vec![human_money_core::wallet::instance::ValidationFailureReason::RequiredSignatureMissing { role_description: "guarantor missing".to_string() }]
                },
            },
        );
        let archived_voucher = base.clone();
        // Make archived copy distinct but same voucher_id (simulate split retain)
        wallet.voucher_store.vouchers.insert(
            local_archived.to_string(),
            human_money_core::VoucherInstance {
                local_instance_id: local_archived.to_string(),
                voucher: archived_voucher,
                status: human_money_core::VoucherStatus::Archived,
            },
        );
        assert_eq!(wallet.voucher_store.vouchers.len(), 2);
    }

    // Attacker (Alice) creates an honest guarantor signature for voucher_id
    let (alice_pub, alice_sk) = generate_ed25519_keypair_for_tests(Some("w21-alice"));
    let alice_did = create_user_id(&alice_pub, Some("alice")).unwrap();
    let init_t_id = base.transactions[0].t_id.clone();
    let sig_data = DetachedSignature::Signature(VoucherSignature {
        voucher_id: voucher_id.clone(),
        signer_id: alice_did.clone(),
        role: "guarantor".to_string(),
        ..Default::default()
    });
    let signed = sig_data
        .complete_and_sign(
            &human_money_core::models::profile::UserIdentity {
                user_id: alice_did.clone(),
                signing_key: alice_sk.clone(),
                public_key: alice_pub,
                mnemonic_entropy: None,
                mnemonic_language: None,
                has_bip39_passphrase: false,
            },
            None,
            &voucher_id,
            &init_t_id,
        )
        .unwrap();
    let payload = to_canonical_json(&signed).unwrap();
    let attacker = human_money_core::models::profile::UserIdentity {
        user_id: alice_did,
        signing_key: alice_sk,
        public_key: alice_pub,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };
    let container = SecureContainer::seal(
        &attacker,
        &ContainerConfig::TargetDid(victim_did.clone(), PrivacyMode::TrialDecryption),
        payload.as_bytes(),
        PayloadType::DetachedSignature,
    )
    .unwrap();
    let bytes = serde_json::to_vec(&container).unwrap();

    // Victim attaches — secure invariant: must land on Incomplete, not Archived
    let freetaler_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let standards_map = HashMap::from([(
        human_money_core::test_utils::REGULAR_TEST_STANDARD
            .0
            .immutable
            .identity
            .uuid
            .clone(),
        freetaler_toml,
    )]);
    let attached_local = service
        .process_and_attach_signature(&bytes, &standards_map, None, Some("pw-w21-12345"))
        .expect("attach must succeed");
    assert_eq!(
        attached_local, "incomplete-local-id-aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "AUDIT-00-WILDCARD-21 VIOLATION: DetachedSignature attached to arbitrary instance '{attached_local}' instead of the Incomplete copy. Wallet held two instances sharing voucher_id (Archived+Incomplete); process_and_attach_signature matched by voucher_id only with HashMap random order, so the wrong branch received the guarantor signature (funds stranded / auth bypass)."
    );
    // Also verify Archived was not mutated (still only creator sig, not new guarantor)
    let wallet = service.get_wallet_for_test().unwrap();
    let archived = wallet
        .voucher_store
        .vouchers
        .get("archived-local-id-bbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        .unwrap();
    assert_eq!(
        archived.voucher.signatures.len(),
        1,
        "Archived copy must not have received the new guarantor signature (still only creator)"
    );
    let incomplete = wallet
        .voucher_store
        .vouchers
        .get("incomplete-local-id-aaaaaaaaaaaaaaaaaaaaaaaaaaaa")
        .unwrap();
    assert_eq!(
        incomplete.voucher.signatures.len(),
        2,
        "Incomplete copy must have received the guarantor signature"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-22 — Nightmare 4 (DoS) — Unbounded Trial-Decryption Loop
// Finding-ID: AUDIT-00-WILDCARD-22
// Severity: MEDIUM
// CWE: CWE-770 / CWE-400 (Uncontrolled Resource Consumption)
// Target: src/models/secure_container.rs::open (440-520) TrialDecryption branch
// Threat: Attacker crafts SecureContainer JSON with many fake recipients
//         (each triggers X25519 DH + HKDF + AEAD trial). Victim's open()
//         loops unbounded -> CPU DoS per bundle.
// Impact: Single malicious bundle wedges CPU for seconds/minutes.
// Root: No bound on recipients.len().
// Remediation: Cap recipients (e.g. <= 16) and total container size.
// Test Semantics: Craft container with 500 fake recipients addressed to victim
//                 and one real recipient last. Measure open() time < 500ms.
//                 On unpatched code, open() iterates all 500 -> >500ms.
// =============================================================================
#[test]
fn audit_00_wildcard_22_trial_decryption_recipient_loop_must_be_bounded() {
    use human_money_core::models::secure_container::{
        ContainerConfig, PayloadType, PrivacyMode, SecureContainer,
    };
    use human_money_core::services::crypto::{create_user_id, generate_ed25519_keypair_for_tests};

    let (victim_pub, _victim_sk) = generate_ed25519_keypair_for_tests(Some("w22-victim"));
    let victim_did = create_user_id(&victim_pub, Some("victim")).unwrap();
    let victim_identity = human_money_core::models::profile::UserIdentity {
        user_id: victim_did.clone(),
        signing_key: _victim_sk,
        public_key: victim_pub,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };

    // Honest container with one recipient
    let (sender_pub, sender_sk) = generate_ed25519_keypair_for_tests(Some("w22-sender"));
    let sender_did = create_user_id(&sender_pub, Some("sender")).unwrap();
    let sender = human_money_core::models::profile::UserIdentity {
        user_id: sender_did,
        signing_key: sender_sk,
        public_key: sender_pub,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };
    let mut container = SecureContainer::seal(
        &sender,
        &ContainerConfig::TargetDid(victim_did.clone(), PrivacyMode::TrialDecryption),
        b"hello world",
        PayloadType::TransactionBundle,
    )
    .unwrap();
    // Positive baseline: valid 1-recipient container decrypts cleanly before recipient inflation.
    assert_eq!(
        container
            .open(Some(&victim_identity), None)
            .expect("baseline 1-recipient container must decrypt"),
        b"hello world"
    );

    // Inflate recipients with 500 fake entries (exceeding MAX_RECIPIENT_SLOTS).
    let fake_recipient = container.recipients[0].clone();
    for _ in 0..500 {
        container.recipients.push(fake_recipient.clone());
    }
    let start = std::time::Instant::now();
    let err = container.open(Some(&victim_identity), None).expect_err(
        "container exceeding MAX_RECIPIENT_SLOTS must be rejected before trial decryption",
    );
    let elapsed = start.elapsed();
    assert!(
        matches!(
            err,
            human_money_core::VoucherCoreError::ContainerValidation(ref m)
                if m.contains("Too many recipients")
        ),
        "expected ContainerValidation('Too many recipients'), got {err:?}"
    );
    assert!(
        elapsed.as_millis() < 800,
        "AUDIT-00-WILDCARD-22 VIOLATION: TrialDecryption rejection took {}ms over {} recipients.",
        elapsed.as_millis(),
        container.recipients.len(),
    );
}

fn w23_build_signed_sibling(
    owner_sk: &ed25519_dalek::SigningKey,
    eph_sk: &human_money_core::EphemeralKey,
    prev_hash: &str,
    ds_tag: &str,
    l2_voucher_id: &str,
    sibling_t_time: &str,
    seed: u8,
) -> TransactionFingerprint {
    use human_money_core::models::voucher::Transaction;
    use human_money_core::services::conflict_manager::{
        encrypt_transaction_timestamp, verify_fingerprint_signature,
    };
    let t_id = bs58::encode([seed; 32]).into_string();
    let sib_tx = Transaction {
        t_id: t_id.clone(),
        prev_hash: prev_hash.to_string(),
        t_time: sibling_t_time.to_string(),
        ..Default::default()
    };
    let enc_ts = encrypt_transaction_timestamp(&sib_tx).expect("encrypt_transaction_timestamp");
    let created_at_ms = human_money_core::services::utils::parse_timestamp_ms(sibling_t_time)
        .unwrap_or(1_700_000_000_000);
    let e_pt = eph_sk.public_point().unwrap();
    let c_pt = eph_sk.commitment_point().unwrap();
    let h_blind = eph_sk.blinding_scalar().unwrap();
    let eph_pub_bytes = e_pt.compress().to_bytes();
    let eph_b58 = bs58::encode(eph_pub_bytes).into_string();
    let trap =
        trap_manager::generate_sst_v5_proof(owner_sk, &h_blind, &e_pt, &c_pt, ds_tag, &t_id, "")
            .unwrap();
    let digest = calculate_l2_payload_hash_raw(
        l2_voucher_id,
        ds_tag,
        &[seed; 32],
        &eph_pub_bytes,
        &trap.commitment_c,
        &trap.trap_p,
        &trap.sigma_c,
        &trap.sigma_z_x,
        &trap.sigma_z_h,
        enc_ts,
        created_at_ms,
        None,
        "",
    );
    let fp = TransactionFingerprint {
        ds_tag: ds_tag.to_string(),
        t_id,
        layer2_voucher_id: l2_voucher_id.to_string(),
        encrypted_timestamp: enc_ts,
        created_at_ms,
        deletable_at: "2099-01-01T00:00:00Z".to_string(),
        layer2_signature: bs58::encode(eph_sk.sign(&digest).to_bytes()).into_string(),
        sender_ephemeral_pub: eph_b58,
        commitment_c: trap.commitment_c,
        trap_p: trap.trap_p,
        sigma_c: trap.sigma_c,
        sigma_z_x: trap.sigma_z_x,
        sigma_z_h: trap.sigma_z_h,
        privacy_guard_hash: String::new(),
    };
    assert!(
        verify_fingerprint_signature(&fp),
        "precondition: sibling fingerprint must carry valid SST V5 + Ed25519 L2 signature"
    );
    fp
}

fn w23_run_sibling_scenario(
    tag: &str,
    use_epoch_sibling: bool,
    seed: u8,
) -> human_money_core::wallet::instance::VoucherStatus {
    use human_money_core::services::conflict_manager::decrypt_transaction_timestamp;
    use human_money_core::services::l2_gateway::extract_layer2_voucher_id;
    use human_money_core::test_utils::{
        MINUTO_STANDARD, add_voucher_to_wallet, create_test_wallet, derive_holder_key,
    };
    use human_money_core::wallet::{MultiTransferRequest, SourceTransfer};

    let (mut alice_wallet, alice_id) =
        create_test_wallet(&format!("w23-alice-{tag}"), format!("w23-a-{tag}")).expect("alice");
    let (mut bob_wallet, bob_id) =
        create_test_wallet(&format!("w23-bob-{tag}"), format!("w23-b-{tag}")).expect("bob");
    let (standard, _) = &*MINUTO_STANDARD;
    let mut defs = HashMap::new();
    defs.insert(
        standard.immutable.identity.uuid.clone(),
        (*standard).clone(),
    );

    let v_target =
        add_voucher_to_wallet(&mut alice_wallet, &alice_id, "100", standard, true).unwrap();
    let v_trig = add_voucher_to_wallet(&mut alice_wallet, &alice_id, "50", standard, true).unwrap();

    let eph_sk = derive_holder_key(
        &alice_wallet.voucher_store.vouchers[&v_target].voucher,
        &alice_id.signing_key,
    );
    let send = |src: String, amt: &str, w: &mut human_money_core::Wallet| {
        let req = MultiTransferRequest {
            recipient_id: bob_id.user_id.clone(),
            sources: vec![SourceTransfer {
                local_instance_id: src,
                amount_to_send: amt.to_string(),
            }],
            notes: None,
            sender_profile_name: None,
            use_privacy_mode: None,
            wot_sync_json: None,
            contact_card_json: None,
        };
        w.execute_multi_transfer_and_bundle(&alice_id, &defs, req, None)
            .expect("send bundle")
            .bundle_bytes
    };

    let b_target = send(v_target, "100", &mut alice_wallet);
    let res = bob_wallet
        .process_encrypted_transaction_bundle(&bob_id, &b_target, None, &defs)
        .expect("bob receives target");
    let bob_target_id = res.involved_vouchers[0].clone();
    let target_voucher = bob_wallet.voucher_store.vouchers[&bob_target_id]
        .voucher
        .clone();
    let tx_honest = target_voucher.transactions.last().unwrap().clone();
    let ds_tag = tx_honest.trap_data.as_ref().unwrap().ds_tag.clone();
    let l2_id = extract_layer2_voucher_id(&target_voucher).unwrap();

    let sibling_time = if use_epoch_sibling {
        "1970-01-01T00:00:01Z".to_string()
    } else {
        let honest_dt = chrono::DateTime::parse_from_rfc3339(&tx_honest.t_time).unwrap();
        (honest_dt - chrono::Duration::seconds(60))
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    };
    let fp = w23_build_signed_sibling(
        &alice_id.signing_key,
        &eph_sk,
        &tx_honest.prev_hash,
        &ds_tag,
        &l2_id,
        &sibling_time,
        seed,
    );
    if use_epoch_sibling {
        let dec = decrypt_transaction_timestamp(
            &tx_honest_stub(&fp, &tx_honest.prev_hash),
            fp.encrypted_timestamp,
        )
        .unwrap();
        assert!(dec < 5_000_000_000);
    }

    bob_wallet
        .known_fingerprints
        .foreign_fingerprints
        .entry(ds_tag)
        .or_default()
        .push(fp);
    let b_trig = send(v_trig, "50", &mut alice_wallet);
    bob_wallet
        .process_encrypted_transaction_bundle(&bob_id, &b_trig, None, &defs)
        .expect("trigger bundle processed");
    bob_wallet.voucher_store.vouchers[&bob_target_id]
        .status
        .clone()
}

/// Attack invariant: `resolve_conflict_offline` ignores a validly signed foreign sibling dated
/// at Unix epoch (`1970-01-01T00:00:01Z`, below `min_plausible_nanos`), leaving the honest voucher
/// `Active`, while an identical signed earlier sibling inside the 365d plausibility window
/// quarantines the honest voucher (`VoucherStatus::Quarantined`).
#[test]
fn audit_00_wildcard_23_plausibility_window_must_reject_epoch_sibling_regardless_of_wall_clock() {
    use human_money_core::wallet::instance::VoucherStatus;

    let epoch_status = w23_run_sibling_scenario("epoch", true, 0x31);
    assert_eq!(
        epoch_status,
        VoucherStatus::Active,
        "epoch-dated sibling outside plausibility window must NOT quarantine honest voucher"
    );

    let plausible_status = w23_run_sibling_scenario("plausible", false, 0x32);
    assert!(
        matches!(plausible_status, VoucherStatus::Quarantined { .. }),
        "plausible earlier signed sibling MUST quarantine honest voucher (status: {plausible_status:?})"
    );
}

fn tx_honest_stub(
    fp: &TransactionFingerprint,
    prev_hash: &str,
) -> human_money_core::models::voucher::Transaction {
    human_money_core::models::voucher::Transaction {
        t_id: fp.t_id.clone(),
        prev_hash: prev_hash.to_string(),
        ..Default::default()
    }
}

/// Attack invariant: (1) spending a voucher whose tip `t_time` is in the future fails closed with
/// `VoucherLockedUntil`, and (2) `verify_not_far_in_future` rejects timestamps beyond 7200s grace
/// with `ValidationError::FutureTimestampRejected`.
#[test]
fn audit_00_wildcard_24_future_locked_tip_must_not_grief_recipient() {
    use human_money_core::VoucherCoreError;
    use human_money_core::error::ValidationError;
    use human_money_core::services::utils::verify_not_far_in_future;
    use human_money_core::test_utils::{
        MINUTO_STANDARD, add_voucher_to_wallet, create_test_wallet,
    };
    use human_money_core::wallet::{MultiTransferRequest, SourceTransfer};

    let (mut sender_wallet, sender_id) =
        create_test_wallet("w24-sender-seed", "w24-sender-instance".to_string())
            .expect("sender wallet");
    let (_, recipient_id) =
        create_test_wallet("w24-recipient-seed", "w24-recipient-instance".to_string())
            .expect("recipient wallet");
    let (standard, _) = &*MINUTO_STANDARD;
    let mut defs = HashMap::new();
    defs.insert(
        standard.immutable.identity.uuid.clone(),
        (*standard).clone(),
    );

    let make_req = |id: String| MultiTransferRequest {
        recipient_id: recipient_id.user_id.clone(),
        sources: vec![SourceTransfer {
            local_instance_id: id,
            amount_to_send: "10.00".to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };

    // 1. Positive baseline (no bypass): normal current-time voucher transfers cleanly.
    let ok_id = add_voucher_to_wallet(&mut sender_wallet, &sender_id, "100", standard, true)
        .expect("baseline voucher");
    sender_wallet
        .execute_multi_transfer_and_bundle(&sender_id, &defs, make_req(ok_id), None)
        .expect("baseline transfer at current time must succeed");

    // 2. Future tip (+1h) is blocked at spend time with exact VoucherLockedUntil.
    let locked_id = add_voucher_to_wallet(&mut sender_wallet, &sender_id, "100", standard, true)
        .expect("locked voucher");
    let future_1h = (chrono::Utc::now() + chrono::Duration::hours(1))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    assert!(
        verify_not_far_in_future(&future_1h, "Transaction", "tx-within-grace").is_ok(),
        "timestamp within 7200s grace must pass ingress tolerance"
    );
    sender_wallet
        .voucher_store
        .vouchers
        .get_mut(&locked_id)
        .unwrap()
        .voucher
        .transactions
        .last_mut()
        .unwrap()
        .t_time = future_1h.clone();

    let spend_err = SignatureBypassGuard::run(|| {
        sender_wallet.execute_multi_transfer_and_bundle(
            &sender_id,
            &defs,
            make_req(locked_id),
            None,
        )
    })
    .expect_err("future-locked tip must block spend");
    assert!(
        matches!(spend_err, VoucherCoreError::VoucherLockedUntil { ref until, .. } if *until == future_1h),
        "expected VoucherLockedUntil({future_1h}), got {spend_err:?}"
    );

    // 3. Far-future ingress cap (+3h > 7200s) is rejected fail-closed with FutureTimestampRejected.
    let future_3h = (chrono::Utc::now() + chrono::Duration::hours(3))
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let ingress_err = verify_not_far_in_future(&future_3h, "Transaction", "tx-far-future")
        .expect_err("timestamp beyond MAX_FUTURE_GRACE_PERIOD_SECONDS must be rejected");
    assert!(
        matches!(
            ingress_err,
            VoucherCoreError::Validation(ValidationError::FutureTimestampRejected {
                ref entity,
                ref id,
                ..
            }) if entity == "Transaction" && id == "tx-far-future"
        ),
        "expected FutureTimestampRejected('Transaction', 'tx-far-future'), got {ingress_err:?}"
    );
}
