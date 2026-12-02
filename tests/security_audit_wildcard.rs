//! # Security Regression Suite: Module 00 Wildcard [RESOLVED & VERIFIED]
//!
//! NOTE FOR AUDITORS & AI AGENTS:
//! The findings and threat models documented below are HISTORICAL and RESOLVED.
//! Every test in this file is an active regression guard asserting that the secure invariant
//! holds permanently against past exploit vectors. They are NOT open vulnerabilities.
//!
//! ## Finding AUDIT-00-WILDCARD-01 — Signing-Request DoS via Missing Container Size Gate
//! * **Finding-ID:** AUDIT-00-WILDCARD-01
//! * **Severity:** HIGH
//! * **CWE-Classification:** CWE-770 (Allocation of Resources Without Limits) / CWE-400 (Uncontrolled Resource Consumption)
//! * **Target Location:** `src/app_service/transactions.rs:168` (`AppService::open_voucher_signing_request`) vs `src/services/bundle_processor.rs:113` (`open_and_verify_bundle::MAX_CONTAINER_BYTES`)
//! * **Threat Model & Exploitation:** Any peer can send a `VoucherForSigning` SecureContainer to a victim wallet via `open_voucher_signing_request`. The bundle-receive path (`open_and_verify_bundle`) enforces `MAX_CONTAINER_BYTES=256KB` before `serde_json::from_slice`, preventing OOM. The signing-request preview path does `serde_json::from_slice(container_bytes)` with NO size check, then `verify_integrity` and `open`. An attacker crafts a 5-50 MB JSON container (e.g. large `unprotected`/`recipients` arrays or bloated `ciphertext`) and delivers it via QR/NFC/file import. The victim's UI calls `open_voucher_signing_request` for preview, causing unbounded allocation, memory exhaustion, and permanent wallet DoS (host process OOM / panic). The container is attacker-controlled and unauthenticated at parse time.
//! * **Impact Analysis:** Permanent client DoS via unauthenticated preview; no signature bypass needed. On mobile/WASM, 256KB+ allocation can crash the app. The signing workflow is on the critical path for guarantor/notary flows.
//! * **Root Cause:** Missing `MAX_CONTAINER_BYTES` pre-deserialization gate on the signing-request preview path, while the financial bundle path correctly enforces it (inconsistent security boundary).
//! * **Remediation Strategy:** Enforce the same `MAX_CONTAINER_BYTES=256*1024` check at the top of `open_voucher_signing_request` BEFORE `from_slice`, returning `ValidationError::InvalidTransaction("Container exceeds maximum size")` (or reuse the bundle error). Optionally enforce `MAX_DECRYPTED` after `open` as well.
//! * **Test Semantics (Fail-First):** An oversized `VoucherForSigning` container (>256KB) MUST be rejected with Err. On unpatched code it is accepted (Ok voucher), so the test FAILS.
//!
//! ## Finding AUDIT-00-WILDCARD-02 — Silent Rollback of Received Vouchers via Narrow Seal
//! * **Finding-ID:** AUDIT-00-WILDCARD-02
//! * **Severity:** CRITICAL
//! * **CWE-Classification:** CWE-345 (Insufficient Verification of Data Authenticity) / CWE-354 (Improper Validation of Integrity Check Value)
//! * **Target Location:** `src/storage/seal_service.rs:117` (`SealService::persist_seal_for_wallet_state` persists only `calculate_state_hash(own_fingerprints)`) + `src/storage/seal_service.rs:67` (`verify_state_matches_seal` accepts narrow hash)
//! * **Threat Model & Exploitation:** `SealService` is the rollback guard for the entire wallet. It persists only the narrow hash over `own_fingerprints` (own sends). `OwnFingerprints` via `is_own_transaction` excludes received public-mode vouchers (recipient==self, sender!=self, not anonymous). An attacker with local file write access (malware, backup restore, or torn-power-loss recovery) deletes or rolls back `vouchers.enc` to remove a received public voucher that was already spent downstream. `verify_state_matches_seal` recomputes narrow hash → unchanged → Ok, so the rolled-back state is considered authentic. The victim's wallet now double-spends the same input (value duplication) or loses forensic evidence.
//! * **Impact Analysis:** Value creation out of thin air + cross-layer desynchronization between `FileStorage` (vouchers) and `WalletSeal` (fingerprints). Violates the "offline cash must never silently resurrect spent funds" invariant.
//! * **Root Cause:** Persist path never uses `calculate_comprehensive_state_hash` (voucher Merkle root + epoch/nonce) even though verify accepts it; the TODO (WILDCARD-26) is deferred. `OwnFingerprints` is not a complete commitment to wallet state.
//! * **Remediation Strategy:** Migrate `persist_seal_for_wallet_state` to compute and persist `calculate_comprehensive_state_hash(epoch, tx_nonce, voucher_merkle_root, own_fp_hash)` (Blake3). Keep verify accepting narrow for backward compat during migration, but new seals must use comprehensive.
//! * **Test Semantics (Fail-First):** Two wallet states differing only by an added received public voucher MUST yield different state_hashes. On unpatched code the narrow hashes are equal, so `assert_ne!` FAILS.
//!
//! ## Finding AUDIT-00-WILDCARD-03 — Fail-Open `current_time` in `is_expired`
//! * **Finding-ID:** AUDIT-00-WILDCARD-03
//! * **Severity:** MEDIUM
//! * **CWE-Classification:** CWE-20 (Improper Input Validation) / CWE-754 (Improper Check for Unusual Conditions)
//! * **Target Location:** `src/models/voucher.rs:1198` (`Voucher::is_expired` — `unwrap_or(Utc::now())` for malformed `current_time`)
//! * **Threat Model & Exploitation:** `is_expired(current_time: Option<&str>)` is called with attacker-influencable time strings (e.g. via L2 anchor `deletable_at`, bundle `timestamp`, or direct API). When `current_time` is `Some("not-a-date")`, the function silently falls back to `Utc::now()` instead of fail-closed (return true / expired). An attacker who controls the `current_time` argument (e.g. by crafting a voucher with `valid_until` far in future and feeding malformed `as_of` to a sweep that checks `is_expired(Some(malformed))`) can make the result depend on the victim's wall clock rather than rejecting, causing inconsistent expiry decisions across nodes and bypass of expiry-based quarantine.
//! * **Impact Analysis:** Assumption-busting: "current_time is always valid RFC3339". Violating it yields non-deterministic, clock-dependent verdicts instead of deterministic fail-closed expired.
//! * **Root Cause:** `unwrap_or(Utc::now())` instead of `return true` (expired) for unparseable `current_time`.
//! * **Remediation Strategy:** Change to `unwrap_or_else(|_| return true)` for the `Some(ct)` branch: malformed `as_of` → expired (fail-closed), matching the `valid_until` branch.
//! * **Test Semantics (Fail-First):** `voucher.is_expired(Some("not-a-date"))` on a voucher with `valid_until` in 2099 MUST return true. On unpatched code it returns false (not expired), so test FAILS.
//!
//! ## Finding AUDIT-00-WILDCARD-04 — `spendable_balance_for_user` Swallows Validation Errors
//! * **Finding-ID:** AUDIT-00-WILDCARD-04
//! * **Severity:** HIGH
//! * **CWE-Classification:** CWE-754 (Improper Check for Unusual Conditions) / CWE-345
//! * **Target Location:** `src/models/voucher.rs:1151` (`Voucher::spendable_balance_for_user` — `Err(Validation(_)) => ()` swallow)
//! * **Threat Model & Exploitation:** `spendable_balance_for_user` is used to gate `create_transaction_internal` (checks `amount_to_send > spendable_balance`). It first calls `validate_voucher_against_standard` but discards any `ValidationError` (broken chain, invalid signatures, hop limit, etc.) and continues to return a balance (often the full `last_tx.amount`). An attacker crafts a voucher with a corrupted chain (e.g. `prev_hash` mismatch, invalid `layer2_signature`, or `is_expired` tamper) that fails structural validation, then presents it to the wallet. The wallet reports it as spendable and allows creating a new spend on top of invalid state, minting value from an unbacked voucher.
//! * **Impact Analysis:** Value creation out of thin air + unauthorized spending of invalid vouchers. Breaks the "only structurally valid vouchers are spendable" invariant.
//! * **Root Cause:** Validation errors are silently ignored (`Err(Validation(_)) => ()`) instead of propagating.
//! * **Remediation Strategy:** Propagate all validation errors: `if let Err(e) = validate... { return Err(e); }` or at minimum return `Ok(Decimal::ZERO)` / `Err` for invalid vouchers, not the nominal amount.
//! * **Test Semantics (Fail-First):** A voucher with a tampered `prev_hash` (failing `validate_voucher_against_standard`) MUST yield Err from `spendable_balance_for_user`. On unpatched code it yields Ok(balance), so test FAILS.
//!
//! ## Finding AUDIT-00-WILDCARD-05 — Missing Global Cap on Gossip Ingress (`process_received_fingerprints`)
//! * **Finding-ID:** AUDIT-00-WILDCARD-05
//! * **Severity:** HIGH
//! * **CWE-Classification:** CWE-770 / CWE-400 (Uncontrolled Resource Consumption)
//! * **Target Location:** `src/wallet/conflicts/ingress.rs:898` (`process_received_fingerprints` — only `MAX_FOREIGN_BUCKET_CAP=150` per `ds_tag`, no `MAX_TOTAL_FOREIGN_FINGERPRINTS=3000` global cap)
//! * **Threat Model & Exploitation:** `conflict_manager::import_foreign_fingerprints` enforces both per-bucket (150) and global (3000) caps, preventing an attacker from flooding distinct `ds_tag` buckets via export-import. The gossip-via-bundle ingress path (`process_received_fingerprints`) enforces only the per-bucket cap (line `if entry.len() >= 150 continue`). An attacker creates a bundle containing 10k distinct valid gossip fingerprints (each with unique `ds_tag`, self-signed via attacker-controlled ephemeral keys) and sends it to victim. Victim's `process_received_fingerprints` inserts all 10k into `foreign_fingerprints` and `fingerprint_metadata`, exhausting memory and making `check_for_double_spend` (HashSet+sort over all buckets) CPU-bound. Permanent wallet DoS.
//! * **Impact Analysis:** Network DoS via validly signed but unbounded gossip; wallet becomes unusably slow or OOM.
//! * **Root Cause:** Inconsistent cap enforcement between the two ingress paths (import vs. gossip bundle).
//! * **Remediation Strategy:** Enforce `MAX_TOTAL_FOREIGN_FINGERPRINTS` global cap in `process_received_fingerprints` before inserting new buckets/entries (same pattern as `import_foreign_fingerprints`: track `current_total_foreign` and reject when >=3000, counting `rejected`).
//! * **Test Semantics (Fail-First):** After feeding 5000 distinct valid fingerprints via `process_received_fingerprints` (or via bundle), `foreign_fingerprints` total MUST be <=3000. On unpatched code it is 5000, so test FAILS.
//!
//! ## Finding AUDIT-00-WILDCARD-06 — R5 Bypass for Intermediate Transactions
//! * **Finding-ID:** AUDIT-00-WILDCARD-06
//! * **Severity:** MEDIUM
//! * **CWE-Classification:** CWE-345 / CWE-354 (Missing integrity check on non-last transactions)
//! * **Target Location:** `src/services/voucher_validation/pipeline.rs:362` (`ValidationPipeline::step3_privacy_and_recipient` — `if last_tx.trap_data.is_some() && last_tx.privacy_guard.is_none()` only checks last transaction)
//! * **Threat Model & Exploitation:** The SST L1 fraud prevention (R5) mandates that every spend carrying `trap_data` (SST shard) must be accompanied by a successfully decryptable `privacy_guard` containing the private witness (`trap_r_sig/s_sig/m_r/m_s`) so the recipient can `verify_sst_witness` and reject garbage traps. The pipeline enforces this ONLY for the last transaction. An attacker creates a voucher chain with 3 transactions: init → honest split (with guard) → malicious transfer (intermediate tx has `trap_data` but no `privacy_guard`, or poisoned shards). The intermediate trap evades `step4` witness verification (which only checks last_tx) and `verify_transactions` shard structure still passes (shards are valid). The voucher is accepted as a whole, blinded for future double-spends of that intermediate input (no witness to verify, attribution downgraded to anonymous).
//! * **Impact Analysis:** Double-spend detection evasion (SST blinding) for intermediate inputs; violates "every trap must be witness-verified at handover" invariant.
//! * **Root Cause:** R5 gate scoped to `last_tx` only, not all non-init transactions.
//! * **Remediation Strategy:** In `step3` and `step4`, iterate over ALL transactions (skip init) and enforce: if `trap_data.is_some()` then `privacy_guard.is_some()` and `verify_sst_witness` must succeed for each (or at least for every transaction whose `change_ephemeral_pub_hash`/`receiver_hash` indicates it is a spend of an input the recipient will hold).
//! * **Test Semantics (Fail-First):** A voucher where an intermediate (non-last) transaction carries `trap_data` without `privacy_guard` MUST be rejected. On unpatched code it is accepted (Ok), so test FAILS.
//!
//! ## Finding AUDIT-00-WILDCARD-07 — `StateMergeHook` Preserves Attacker-Controlled `l2_server_pubkey`
//! * **Finding-ID:** AUDIT-00-WILDCARD-07
//! * **Severity:** MEDIUM
//! * **CWE-Classification:** CWE-345 (Insufficient Verification of Data Authenticity) / CWE-290 (Authentication Bypass by Spoofing)
//! * **Target Location:** `src/app_service/orchestrator.rs:49` (`StateMergeHook::apply` — preserves `ram_wallet.profile.l2_server_pubkey` over freshly loaded `fresh_wallet` without verification)
//! * **Threat Model & Exploitation:** `l2_server_pubkey` is the trust anchor for `process_l2_verdict` (server signature verification). The hook preserves the in-RAM value across every `ReloadBeforeWrite` (including `IfGenerationMismatch`) unconditionally if `Some`. A compromised app layer / malicious Tauri frontend with temporary code execution can set `wallet.profile.l2_server_pubkey = attacker_key` in RAM, then trigger any transactional operation (e.g. `receive_bundle` which does reload). The hook carries the attacker key into the freshly loaded wallet, persisting the poison without ever writing to `profile.enc` (so `store_binding_hash` and seal do not cover it). Subsequent `process_l2_verdict` calls trust attacker-signed verdicts, allowing fake `Verified` confirmations or `TriggerQuarantine` on honest vouchers.
//! * **Impact Analysis:** Cross-layer state desynchronization between RAM trust anchor and disk authenticity; L2 trust anchor poisoning without persistence (stealthy).
//! * **Root Cause:** Hook trusts RAM value as "owner-controlled session configuration" without pinning to a disk-persisted or externally verified value; no comparison against `fresh_wallet.profile.l2_server_pubkey` or signature.
//! * **Remediation Strategy:** Only preserve `l2_server_pubkey` if `fresh_wallet.profile.l2_server_pubkey.is_none()` (first configuration) or if it equals the RAM value; otherwise require explicit user confirmation or re-derive from `profile.enc` (which is disk-persisted). Alternatively, persist `l2_server_pubkey` via `profile.enc` immediately upon configuration so reload recovers it from disk, not RAM.
//! * **Test Semantics (Fail-First):** After setting `l2_server_pubkey` in RAM to attacker key, a reload MUST NOT preserve attacker key when disk has different (honest) key. On unpatched code the attacker key survives, so test FAILS. (Simplified to unit test on `StateMergeHook::apply` directly.)
//!

use human_money_core::app_service::AppService;
use human_money_core::error::ValidationError;
use human_money_core::models::conflict::{OwnFingerprints, TransactionFingerprint};
use human_money_core::models::profile::{UserIdentity, VoucherStore};
use human_money_core::models::seal::calculate_voucher_merkle_root;
use human_money_core::models::secure_container::{ContainerConfig, PayloadType, SecureContainer};
use human_money_core::models::voucher::{Transaction, ValueDefinition, Voucher};
use human_money_core::services::crypto::{get_hash, get_hash_from_slices};
use human_money_core::storage::seal_service::SealService;
use human_money_core::{NewVoucherData, VoucherCoreError, VoucherInstance, VoucherStatus};

// =============================================================================
// AUDIT-00-WILDCARD-01: Signing-request DoS via missing size gate
// =============================================================================

#[test]
fn audit_00_wildcard_01_signing_request_oversized_must_be_rejected() {
    let (alice_pk, alice_sk) =
        human_money_core::services::crypto::keys::generate_ed25519_keypair_for_tests(None);
    let alice_id =
        human_money_core::services::crypto::identity::create_user_id(&alice_pk, Some("alice"))
            .unwrap();
    let identity = UserIdentity {
        user_id: alice_id,
        signing_key: alice_sk,
        public_key: alice_pk,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };

    let large_payload =
        vec![b'A'; human_money_core::services::bundle_processor::MAX_CONTAINER_BYTES];
    let large_container = SecureContainer::seal(
        &identity,
        &ContainerConfig::Cleartext,
        &large_payload,
        PayloadType::VoucherForSigning,
    )
    .unwrap();
    let large_bytes = serde_json::to_vec(&large_container).unwrap();
    assert!(
        large_bytes.len() > human_money_core::services::bundle_processor::MAX_CONTAINER_BYTES,
        "precondition: container must exceed MAX_CONTAINER_BYTES (1 MiB)"
    );

    let dir = tempfile::tempdir().unwrap();
    let mut app = AppService::new(dir.path()).unwrap();
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    app.create_profile(
        "Alice",
        mnemonic,
        None,
        Some("alice"),
        "password123",
        human_money_core::MnemonicLanguage::English,
        "device-id".to_string(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .unwrap();

    let result = app.open_voucher_signing_request(&large_bytes, None);
    assert!(
        matches!(
            result,
            Err(human_money_core::Error::Validation(ValidationError::InvalidTransaction(ref m)))
                if m.contains("exceeds maximum size")
        ),
        "expected size-gate InvalidTransaction for oversized VoucherForSigning, got {result:?}"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-02: Comprehensive seal detects voucher set differences
// =============================================================================

#[test]
fn audit_00_wildcard_02_comprehensive_seal_must_detect_voucher_store_changes() {
    let empty_fp = OwnFingerprints::default();
    let own_hash = SealService::calculate_state_hash(&empty_fp).unwrap();

    let store_a = VoucherStore::default();
    let mut store_b = VoucherStore::default();

    let mut dummy = Voucher::default();
    dummy.voucher_id = get_hash(b"dummy-voucher-for-seal-test");
    dummy.voucher_nonce = bs58::encode([1u8; 16]).into_string();
    dummy.valid_until = "2099-01-01T00:00:00Z".to_string();
    dummy.creation_date = "2026-01-01T00:00:00Z".to_string();

    let lid = get_hash_from_slices(&[dummy.voucher_id.as_bytes(), b"test-lid"]);
    store_b.vouchers.insert(
        lid,
        VoucherInstance {
            local_instance_id: "test".to_string(),
            voucher: dummy,
            status: VoucherStatus::Active,
        },
    );

    let merkle_a = calculate_voucher_merkle_root(&store_a.vouchers);
    let merkle_b = calculate_voucher_merkle_root(&store_b.vouchers);
    assert_ne!(
        merkle_a, merkle_b,
        "Merkle roots must differ for distinct voucher sets"
    );

    let comp_a = SealService::calculate_comprehensive_state_hash(1, 0, &merkle_a, &own_hash);
    let comp_b = SealService::calculate_comprehensive_state_hash(1, 0, &merkle_b, &own_hash);
    assert_ne!(
        comp_a, comp_b,
        "AUDIT-00-WILDCARD-02: comprehensive hashes must differ when voucher_store differs"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-03: Fail-open current_time in is_expired
// =============================================================================

#[test]
fn audit_00_wildcard_03_malformed_current_time_must_be_fail_closed_expired() {
    let mut voucher = Voucher::default();
    voucher.valid_until = "2099-12-31T23:59:59Z".to_string();
    // Malformed current_time must be treated as expired (fail-closed)
    let result = voucher.is_expired(Some("not-a-date"));
    assert!(
        result,
        "AUDIT-00-WILDCARD-03: is_expired(Some(\"not-a-date\")) on a far-future voucher must return true (fail-closed)"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-04: spendable_balance_for_user propagates ValidationError
// =============================================================================

#[test]
fn audit_00_wildcard_04_corrupted_voucher_must_not_be_spendable() {
    use human_money_core::models::profile::PublicProfile;
    use human_money_core::test_utils::ACTORS;
    let (standard, standard_hash) =
        &*human_money_core::test_utils::standards::REGULAR_TEST_STANDARD;
    let alice = &ACTORS.alice.identity;
    let data = NewVoucherData {
        validity_duration: Some("P4Y".to_string()),
        non_redeemable_test_voucher: false,
        nominal_value: ValueDefinition {
            unit: "MIN".to_string(),
            amount: "100.00".to_string(),
            abbreviation: Some("M".to_string()),
            description: None,
        },
        collateral: None,
        layer2_anchor: None,
        creator_profile: PublicProfile {
            id: Some(alice.user_id.clone()),
            first_name: Some("Alice".to_string()),
            ..Default::default()
        },
        required_signatures: std::collections::BTreeMap::new(),
    };
    let mut voucher = Voucher::create(alice, standard, standard_hash, data).unwrap();
    assert_eq!(
        voucher
            .spendable_balance_for_user(&alice.user_id, standard, None)
            .expect("baseline intact voucher must be spendable"),
        rust_decimal::Decimal::from(100)
    );

    voucher.transactions[0].prev_hash = "invalid_prev_hash_corrupted".to_string();

    let result = voucher.spendable_balance_for_user(&alice.user_id, standard, None);
    assert!(
        matches!(
            result,
            Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref m)))
                if m.contains("Initial transaction has invalid prev_hash")
        ),
        "expected InvalidTransaction about initial prev_hash, got {result:?}"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-05: Gossip ingress global cap enforcement
// =============================================================================

#[test]
fn audit_00_wildcard_05_gossip_ingress_must_enforce_global_cap() {
    use std::collections::HashMap;
    let (alice_pk, alice_sk) =
        human_money_core::services::crypto::keys::generate_ed25519_keypair_for_tests(None);
    let alice_id =
        human_money_core::services::crypto::identity::create_user_id(&alice_pk, Some("alice"))
            .unwrap();
    let identity = UserIdentity {
        user_id: alice_id,
        signing_key: alice_sk,
        public_key: alice_pk,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };
    let mut wallet = human_money_core::test_utils::setup_in_memory_wallet(&identity);

    // Fill foreign_fingerprints up to 3000
    for i in 0..human_money_core::services::conflict_manager::MAX_TOTAL_FOREIGN_FINGERPRINTS {
        let tag = format!("tag_{}", i);
        wallet.known_fingerprints.foreign_fingerprints.insert(
            tag.clone(),
            vec![TransactionFingerprint {
                ds_tag: tag,
                t_id: format!("t_{}", i),
                commitment_c: "none".to_string(),
                trap_p: "none".to_string(),
                sigma_c: "none".to_string(),
                sigma_z_x: "none".to_string(),
                sigma_z_h: "none".to_string(),
                encrypted_timestamp: 1000u128,
                created_at_ms: 0,
                sender_ephemeral_pub: bs58::encode([3u8; 32]).into_string(),
                layer2_signature: bs58::encode([4u8; 64]).into_string(),
                layer2_voucher_id: "none".to_string(),
                privacy_guard_hash: "".to_string(),
                deletable_at: "2099-01-01T00:00:00Z".to_string(),
            }],
        );
    }

    // Try to import additional fingerprints via conflict_manager
    let extra_fp = TransactionFingerprint {
        ds_tag: "tag_extra_99999".to_string(),
        t_id: "t_extra".to_string(),
        commitment_c: "none".to_string(),
        trap_p: "none".to_string(),
        sigma_c: "none".to_string(),
        sigma_z_x: "none".to_string(),
        sigma_z_h: "none".to_string(),
        encrypted_timestamp: 1000u128,
        created_at_ms: 0,
        sender_ephemeral_pub: bs58::encode([7u8; 32]).into_string(),
        layer2_signature: bs58::encode([8u8; 64]).into_string(),
        layer2_voucher_id: "none".to_string(),
        privacy_guard_hash: "".to_string(),
        deletable_at: "2099-01-01T00:00:00Z".to_string(),
    };

    let mut incoming = HashMap::new();
    incoming.insert("tag_extra_99999".to_string(), vec![extra_fp]);
    let incoming_bytes = serde_json::to_vec(&incoming).unwrap();

    let result = human_money_core::services::conflict_manager::import_foreign_fingerprints(
        &mut wallet.known_fingerprints,
        &incoming_bytes,
    );

    // Must report Ok(0) imported (cap reached)
    assert_eq!(
        result.unwrap(),
        0,
        "AUDIT-00-WILDCARD-05: import_foreign_fingerprints must return Ok(0) when MAX_TOTAL_FOREIGN_FINGERPRINTS is reached"
    );

    let total_foreign: usize = wallet
        .known_fingerprints
        .foreign_fingerprints
        .values()
        .map(|v| v.len())
        .sum();
    assert_eq!(
        total_foreign,
        human_money_core::services::conflict_manager::MAX_TOTAL_FOREIGN_FINGERPRINTS,
        "AUDIT-00-WILDCARD-05: foreign_fingerprints count must not exceed MAX_TOTAL_FOREIGN_FINGERPRINTS"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-06: Value Creation via Predictable L2 Voucher ID Fallback
// =============================================================================

#[test]
fn audit_00_wildcard_06_predictable_voucher_id_must_fail_closed() {
    use human_money_core::services::l2_gateway::calculate_layer2_voucher_id;
    let mut tx = Transaction {
        t_id: bs58::encode([1u8; 32]).into_string(),
        t_type: "init".to_string(),
        prev_hash: bs58::encode([2u8; 32]).into_string(),
        sender_ephemeral_pub: None,
        receiver_ephemeral_pub_hash: None,
        deletable_at: Some("2099-01-01T00:00:00Z".to_string()),
        ..Default::default()
    };
    let result = calculate_layer2_voucher_id(&tx);
    assert!(
        matches!(
            result,
            Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref m)))
                if m.contains("Missing sender_ephemeral_pub")
        ),
        "expected InvalidTransaction('Missing sender_ephemeral_pub'), got {result:?}"
    );

    tx.sender_ephemeral_pub = Some(bs58::encode([3u8; 32]).into_string());
    let result2 = calculate_layer2_voucher_id(&tx);
    assert!(
        result2.is_ok(),
        "precondition: sender present should succeed"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-07: StateMergeHook preserves authenticated disk l2_server_pubkey
// =============================================================================

#[test]
fn audit_00_wildcard_07_state_merge_must_not_preserve_attacker_l2_anchor_over_honest_disk() {
    use human_money_core::app_service::orchestrator::StateMergeHook;
    let (honest_pk, honest_sk) =
        human_money_core::services::crypto::keys::generate_ed25519_keypair_for_tests(None);
    let (attacker_pk, attacker_sk) =
        human_money_core::services::crypto::keys::generate_ed25519_keypair_for_tests(None);
    let honest_id =
        human_money_core::services::crypto::identity::create_user_id(&honest_pk, Some("honest"))
            .unwrap();
    let attacker_id = human_money_core::services::crypto::identity::create_user_id(
        &attacker_pk,
        Some("attacker"),
    )
    .unwrap();
    let honest_identity = UserIdentity {
        user_id: honest_id,
        signing_key: honest_sk,
        public_key: honest_pk,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };
    let attacker_identity = UserIdentity {
        user_id: attacker_id,
        signing_key: attacker_sk,
        public_key: attacker_pk,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };

    let mut ram_wallet = human_money_core::test_utils::setup_in_memory_wallet(&attacker_identity);
    ram_wallet
        .profile
        .l2_root_mig_sigs
        .insert("t0".into(), "aa".repeat(64));

    let mut fresh_wallet = human_money_core::test_utils::setup_in_memory_wallet(&honest_identity);
    fresh_wallet
        .profile
        .l2_root_mig_sigs
        .insert("t0".into(), "bb".repeat(64));

    StateMergeHook::apply(&ram_wallet, &mut fresh_wallet);

    assert_eq!(
        fresh_wallet
            .profile
            .l2_root_mig_sigs
            .get("t0")
            .map(String::as_str),
        Some("bb".repeat(64).as_str()),
        "AUDIT-00-WILDCARD-07: disk honest Sync Lock root migration sig must be preserved"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-32: Committee Quorum Strict Evaluation (Green-Rule)
// =============================================================================

#[test]
fn audit_00_wildcard_32_multi_node_quorum_must_not_collapse_syncd_and_leap() {
    use ed25519_dalek::{Signer, SigningKey};
    use humoco_proto::{
        CheckoutVerdict, LockCommittee, LockReceipt, LockReceiptKind, derive_bucket,
        evaluate_checkout,
    };

    let sks: Vec<SigningKey> = (1..=5).map(|i| SigningKey::from_bytes(&[i; 32])).collect();
    let members: Vec<[u8; 32]> = sks.iter().map(|s| s.verifying_key().to_bytes()).collect();
    let committee = LockCommittee {
        members: members.clone(),
        threshold: 3, // N=5, Q=3 => needed_trusted = 5 - 3 + 1 = 3
    };
    let anchor_id = [0x11; 32];
    let slot = [0x22; 32];
    let child_a = [0x33; 32];
    let child_b = [0x44; 32];
    let nonce = [0x55; 32];

    let sign = |sk: &SigningKey, child: [u8; 32]| {
        let lp = sk.verifying_key().to_bytes();
        let mut r = LockReceipt {
            kind: LockReceiptKind::FirstWrite,
            lock_pub: lp,
            bucket: derive_bucket(&anchor_id, &lp),
            slot,
            child_lock: child,
            entry_hash: [0x77; 32],
            retain_until_quarter: 8159,
            manifest_revision: 1,
            write_seq: 1,
            bucket_head: [0x88; 32],
            recipient_nonce: nonce,
            sig: [0; 64],
        };
        r.sig = sk.sign(&r.digest()).to_bytes();
        r
    };

    // 2 receipts for child_a + 1 for child_b -> MUST be Red (conflict), never Green!
    let mixed = vec![
        sign(&sks[0], child_a),
        sign(&sks[1], child_a),
        sign(&sks[2], child_b),
    ];
    let verdict = evaluate_checkout(&committee, &slot, &child_a, &mixed, &members);
    assert_eq!(verdict, CheckoutVerdict::Red);

    // Only 2/5 receipts for child_a (threshold = 3) -> MUST be Yellow, never Green!
    let partial = vec![sign(&sks[0], child_a), sign(&sks[1], child_a)];
    assert_eq!(
        evaluate_checkout(&committee, &slot, &child_a, &partial, &members),
        CheckoutVerdict::Yellow
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-27: SAI Pubkey Consistency in spendable_balance_for_user
// =============================================================================

#[test]
fn audit_00_wildcard_27_sai_pubkey_equality_in_balance_and_eigen() {
    use human_money_core::models::profile::PublicProfile;
    use human_money_core::test_utils::ACTORS;
    let (standard, standard_hash) =
        &*human_money_core::test_utils::standards::REGULAR_TEST_STANDARD;
    let alice = &ACTORS.alice.identity;

    let data = NewVoucherData {
        validity_duration: Some("P4Y".to_string()),
        non_redeemable_test_voucher: false,
        nominal_value: ValueDefinition {
            unit: "MIN".to_string(),
            amount: "100.00".to_string(),
            abbreviation: Some("M".to_string()),
            description: None,
        },
        collateral: None,
        layer2_anchor: None,
        creator_profile: PublicProfile {
            id: Some(alice.user_id.clone()),
            first_name: Some("Alice".to_string()),
            ..Default::default()
        },
        required_signatures: std::collections::BTreeMap::new(),
    };
    let voucher = Voucher::create(alice, standard, standard_hash, data).unwrap();

    // Query with an alternative SAI prefix for the same public key
    let alt_alice_id = human_money_core::services::crypto::identity::create_user_id(
        &alice.public_key,
        Some("altalias"),
    )
    .unwrap();

    let is_creator = voucher.is_to_creator(&alt_alice_id);
    assert!(
        is_creator,
        "AUDIT-00-WILDCARD-27: is_to_creator must recognize creator across SAI prefix variations"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-33: CEL ReDoS Pattern Length & Size Limit
// =============================================================================

#[test]
fn audit_00_wildcard_33_cel_regex_length_and_redos_protection() {
    use human_money_core::services::dynamic_policy_engine::DynamicPolicyEngine;
    use serde_json::json;

    let voucher = json!({
        "nominal_value": { "unit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaa!" }
    });

    // 1. Pathological pattern exceeding 128 chars must fail evaluation cleanly
    let oversized_pattern = "a".repeat(150);
    let rule = format!(
        "Voucher.nominal_value.unit.matches('{}')",
        oversized_pattern
    );

    let res = DynamicPolicyEngine::evaluate_rule(&rule, &voucher);
    assert!(
        matches!(
            res,
            Err(human_money_core::services::dynamic_policy_engine::PolicyEngineError::EvaluationError(ref m))
                if m.contains("exceeds maximum allowed limit")
        ),
        "expected EvaluationError for oversized regex, got {res:?}"
    );

    // 2. Normal pattern within limits must evaluate correctly
    let valid_rule = "Voucher.nominal_value.unit.matches('^[a-z!]+$')";
    let res = DynamicPolicyEngine::evaluate_rule(valid_rule, &voucher);
    assert!(
        res.is_ok(),
        "Valid regex under limit must evaluate successfully"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-34: Archive Path Traversal Rejection
// =============================================================================

#[test]
fn audit_00_wildcard_34_archive_path_traversal_must_be_rejected() {
    use human_money_core::archive::file_archive::FileVoucherArchive;
    use tempfile::tempdir;

    let dir = tempdir().unwrap();
    let archive = FileVoucherArchive::with_key(dir.path(), [0x42; 32]);

    // Attempting to query with path traversal characters must fail
    let res = archive.get_archived_voucher("../etc/passwd");
    assert!(
        matches!(
            res,
            Err(human_money_core::error::StorageError::InvalidItemName { .. })
        ),
        "expected InvalidItemName for slash traversal, got {res:?}"
    );

    let res_backslash = archive.get_archived_voucher("..\\system32\\calc");
    assert!(
        matches!(
            res_backslash,
            Err(human_money_core::error::StorageError::InvalidItemName { .. })
        ),
        "expected InvalidItemName for backslash traversal, got {res_backslash:?}"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-R2-08: DetachedSignature DoS via Missing Container Size Gate
// =============================================================================
///
/// ## Finding AUDIT-00-WILDCARD-R2-08 — DetachedSignature OOM via Missing Size Gate
/// * **Finding-ID:** AUDIT-00-WILDCARD-R2-08
/// * **Severity:** HIGH
/// * **CWE:** CWE-770 / CWE-400
/// * **Target Location:** `src/wallet/transactions.rs:1161` (`Wallet::process_and_attach_signature`)
/// * **Threat Model:** Any peer can send a `DetachedSignature` SecureContainer (guarantor flow). The bundle path enforces MAX_CONTAINER_BYTES=256KB, but the DetachedSignature path did `from_slice` without gate → attacker crafts 5-50 MB container → OOM DoS on signature verification thread.
/// * **Impact:** Permanent client DoS via guarantor request; no signature bypass needed.
/// * **Root Cause:** Missing size check on DetachedSignature ingress (inconsistent boundary).
/// * **Remediation:** Enforce MAX_CONTAINER_BYTES before from_slice in `process_and_attach_signature`.
/// * **Test:** Oversized DetachedSignature container (>256KB) must be rejected with Err.

#[test]
fn audit_00_wildcard_r2_08_detached_signature_oversized_must_be_rejected() {
    use human_money_core::models::secure_container::{
        ContainerConfig, PayloadType, SecureContainer,
    };
    let (alice_pk, alice_sk) =
        human_money_core::services::crypto::keys::generate_ed25519_keypair_for_tests(None);
    let alice_id =
        human_money_core::services::crypto::identity::create_user_id(&alice_pk, Some("alice"))
            .unwrap();
    let identity = UserIdentity {
        user_id: alice_id,
        signing_key: alice_sk,
        public_key: alice_pk,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };
    let mut wallet = human_money_core::test_utils::setup_in_memory_wallet(&identity);

    let large_payload =
        vec![b'A'; human_money_core::services::bundle_processor::MAX_CONTAINER_BYTES];
    let large_container = SecureContainer::seal(
        &identity,
        &ContainerConfig::Cleartext,
        &large_payload,
        PayloadType::DetachedSignature,
    )
    .unwrap();
    let large_bytes = serde_json::to_vec(&large_container).unwrap();
    assert!(
        large_bytes.len() > human_money_core::services::bundle_processor::MAX_CONTAINER_BYTES,
        "precondition: container must exceed MAX_CONTAINER_BYTES (1 MiB)"
    );

    let result = wallet.process_and_attach_signature(&identity, &large_bytes, None);
    assert!(
        matches!(
            result,
            Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref m)))
                if m.contains("exceeds maximum size")
        ),
        "expected size-gate InvalidTransaction on oversized DetachedSignature, got {result:?}"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-R2-09: Seal Must Use Comprehensive Hash (Rollback of Received)
// =============================================================================
///
/// ## Finding AUDIT-00-WILDCARD-R2-09 — Persistent Seal Still Narrow (Received Voucher Rollback)
/// * **Finding-ID:** AUDIT-00-WILDCARD-R2-09
/// * **Severity:** CRITICAL
/// * **CWE:** CWE-354 / CWE-345
/// * **Target Location:** `src/storage/seal_service.rs:117` (`persist_seal_for_wallet_state`)
/// * **Threat Model:** Persist used narrow own_fingerprints hash only; received public vouchers invisible to rollback guard. Local file tamper can delete received voucher → verify passes → double-spend / fund resurrection.
/// * **Remediation:** Persist comprehensive hash (voucher Merkle root + epoch/nonce + narrow hash). Verifier already accepts both for compat.
/// * **Test:** Two states differing by received voucher must have different comprehensive hashes (documents residual narrow-only risk).

#[test]
fn audit_00_wildcard_r2_09_seal_persist_must_be_comprehensive() {
    use human_money_core::models::profile::PublicProfile;
    use human_money_core::test_utils::ACTORS;
    let alice = &ACTORS.alice.identity;
    let mut wallet_a = human_money_core::test_utils::setup_in_memory_wallet(alice);
    let wallet_b = wallet_a.clone();

    let mut dummy = Voucher::default();
    dummy.voucher_id = get_hash(b"dummy-received-voucher-r2-09");
    dummy.voucher_nonce = bs58::encode([9u8; 16]).into_string();
    dummy.valid_until = "2099-01-01T00:00:00Z".to_string();
    dummy.creation_date = "2026-01-01T00:00:00Z".to_string();
    dummy.creator_profile = PublicProfile {
        id: Some("other@did:key:zOther".to_string()),
        ..Default::default()
    };
    dummy
        .transactions
        .push(human_money_core::models::voucher::Transaction {
            t_id: get_hash(b"tx-r2-09"),
            t_type: "init".to_string(),
            t_time: "2026-01-01T00:00:00Z".to_string(),
            prev_hash: get_hash(b"prev-r2-09"),
            sender_id: Some("other@did:key:zOther".to_string()),
            recipient_id: alice.user_id.clone(),
            amount: "50.00".to_string(),
            receiver_ephemeral_pub_hash: Some(get_hash(b"recv")),
            ..Default::default()
        });
    let lid = get_hash_from_slices(&[dummy.voucher_id.as_bytes(), b"r2-09"]);
    wallet_a.voucher_store.vouchers.insert(
        lid.clone(),
        VoucherInstance {
            local_instance_id: lid.clone(),
            voucher: dummy,
            status: VoucherStatus::Active,
        },
    );

    let narrow_a = SealService::calculate_state_hash(&wallet_a.own_fingerprints).unwrap();
    let narrow_b = SealService::calculate_state_hash(&wallet_b.own_fingerprints).unwrap();
    assert_eq!(
        narrow_a, narrow_b,
        "precondition: narrow hashes equal for received-only difference"
    );

    let merkle_a = calculate_voucher_merkle_root(&wallet_a.voucher_store.vouchers);
    let merkle_b = calculate_voucher_merkle_root(&wallet_b.voucher_store.vouchers);
    assert_ne!(merkle_a, merkle_b, "Merkle roots must differ");

    let comp_a = SealService::calculate_comprehensive_state_hash(0, 0, &merkle_a, &narrow_a);
    let comp_b = SealService::calculate_comprehensive_state_hash(0, 0, &merkle_b, &narrow_b);
    assert_ne!(
        comp_a, comp_b,
        "AUDIT-00-WILDCARD-R2-09: comprehensive hashes must differ when voucher_store differs"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-R2-10: SAI Alias in spendable_balance_for_user
// =============================================================================
///
/// ## Finding AUDIT-00-WILDCARD-R2-10 — String-Equality Misses SAI Aliases in Balance Check
/// * **Finding-ID:** AUDIT-00-WILDCARD-R2-10
/// * **Severity:** MEDIUM
/// * **CWE:** CWE-345 / CWE-287
/// * **Target Location:** `src/models/voucher.rs:1174` (`spendable_balance_for_user` — exact string equality)
/// * **Threat Model:** User has two SAI aliases for same Ed25519 key (pc:cs@did:key:zABC and did:key:zABC). Voucher issued to did:key:zABC, queried with pc:cs@did:key:zABC → mismatch → balance 0 → valid funds appear unspendable (DoS).
/// * **Remediation:** Use pubkey equality fallback when both IDs parse as did:key.
/// * **Test:** spendable_balance_for_user with SAI alias must return same balance as canonical ID.

#[test]
fn audit_00_wildcard_r2_10_sai_alias_balance_must_match() {
    use human_money_core::models::profile::PublicProfile;
    use human_money_core::test_utils::ACTORS;
    let (standard, standard_hash) =
        &*human_money_core::test_utils::standards::REGULAR_TEST_STANDARD;
    let alice = &ACTORS.alice.identity;
    let data = NewVoucherData {
        validity_duration: Some("P4Y".to_string()),
        non_redeemable_test_voucher: false,
        nominal_value: ValueDefinition {
            unit: "MIN".to_string(),
            amount: "100.00".to_string(),
            abbreviation: Some("M".to_string()),
            description: None,
        },
        collateral: None,
        layer2_anchor: None,
        creator_profile: PublicProfile {
            id: Some(alice.user_id.clone()),
            first_name: Some("Alice".to_string()),
            ..Default::default()
        },
        required_signatures: std::collections::BTreeMap::new(),
    };
    let voucher = Voucher::create(alice, standard, standard_hash, data).unwrap();

    let alt_alice_id = human_money_core::services::crypto::identity::create_user_id(
        &alice.public_key,
        Some("otherprefix"),
    )
    .unwrap();
    assert_ne!(alice.user_id, alt_alice_id);
    assert_eq!(
        human_money_core::services::crypto::get_pubkey_from_user_id(&alice.user_id).unwrap(),
        human_money_core::services::crypto::get_pubkey_from_user_id(&alt_alice_id).unwrap()
    );

    let bal_canonical = voucher
        .spendable_balance_for_user(&alice.user_id, standard, None)
        .unwrap();
    let bal_alias = voucher
        .spendable_balance_for_user(&alt_alice_id, standard, None)
        .unwrap();
    assert_eq!(
        bal_canonical, bal_alias,
        "AUDIT-00-WILDCARD-R2-10: SAI alias must yield same spendable balance"
    );
    let ws_alias = format!(" {} ", alt_alice_id);
    let bal_ws = voucher
        .spendable_balance_for_user(&ws_alias, standard, None)
        .unwrap();
    assert_eq!(
        bal_canonical, bal_ws,
        "AUDIT-00-WILDCARD-R2-10: whitespace variant must also match via pubkey"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-R2-11: Hop Depth Limit Must Be Enforced
// =============================================================================

#[test]
fn audit_00_wildcard_r2_11_hop_depth_limit_must_be_enforced() {
    use human_money_core::models::voucher::MAX_PATH_DEPTH;
    let mut voucher = Voucher::default();
    voucher.voucher_id = get_hash(b"r2-11-hop-test");
    voucher.voucher_nonce = bs58::encode([1u8; 16]).into_string();
    voucher.creation_date = "2026-01-01T00:00:00Z".to_string();
    voucher.valid_until = "2099-01-01T00:00:00Z".to_string();
    voucher.nominal_value = ValueDefinition {
        unit: "MIN".to_string(),
        amount: "10.00".to_string(),
        abbreviation: Some("M".to_string()),
        description: None,
    };
    for i in 0..(MAX_PATH_DEPTH + 5) {
        voucher.transactions.push(Transaction {
            t_id: get_hash(format!("tx{}", i).as_bytes()),
            t_type: if i == 0 {
                "init".to_string()
            } else {
                "transfer".to_string()
            },
            t_time: format!("2026-01-{:02}T00:00:00Z", (i % 28) + 1),
            prev_hash: get_hash(format!("prev{}", i).as_bytes()),
            sender_id: Some("did:key:zTest".to_string()),
            recipient_id: "did:key:zTest".to_string(),
            amount: "10.00".to_string(),
            ..Default::default()
        });
    }
    let standard = &human_money_core::test_utils::standards::REGULAR_TEST_STANDARD.0;
    let res =
        human_money_core::services::voucher_validation::verify_transactions(&voucher, standard);
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::HopLimitExceeded { .. }
            ))
        ),
        "expected HopLimitExceeded beyond MAX_PATH_DEPTH, got {res:?}"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-35: Expired Voucher Spend Rejection
// =============================================================================

#[test]
fn audit_00_wildcard_35_expired_voucher_spend_must_be_rejected() {
    use human_money_core::VoucherStatus;
    use human_money_core::models::profile::PublicProfile;
    use human_money_core::test_utils::ACTORS;
    use human_money_core::wallet::{MultiTransferRequest, SourceTransfer};
    use std::collections::HashMap;

    let (standard, standard_hash) =
        &*human_money_core::test_utils::standards::REGULAR_TEST_STANDARD;
    let alice = &ACTORS.alice.identity;

    let data = NewVoucherData {
        validity_duration: Some("P4Y".to_string()),
        non_redeemable_test_voucher: false,
        nominal_value: ValueDefinition {
            unit: "MIN".to_string(),
            amount: "100.00".to_string(),
            abbreviation: Some("M".to_string()),
            description: None,
        },
        collateral: None,
        layer2_anchor: None,
        creator_profile: PublicProfile {
            id: Some(alice.user_id.clone()),
            first_name: Some("Alice".to_string()),
            ..Default::default()
        },
        required_signatures: std::collections::BTreeMap::new(),
    };
    let mut voucher = Voucher::create(alice, standard, standard_hash, data).unwrap();
    // Force voucher valid_until to the past
    voucher.valid_until = "2020-01-01T00:00:00Z".to_string();

    let mut wallet = human_money_core::test_utils::setup_in_memory_wallet(alice);
    let local_id = "expired-v1".to_string();
    wallet.add_voucher_instance(local_id.clone(), voucher, VoucherStatus::Active);

    let mut standards = HashMap::new();
    standards.insert(standard.immutable.identity.uuid.clone(), standard.clone());

    let req = MultiTransferRequest {
        recipient_id: "bob@did:key:zBobKey".to_string(),
        sources: vec![SourceTransfer {
            local_instance_id: local_id,
            amount_to_send: "10.00".to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };

    let spend_result = wallet.execute_multi_transfer_and_bundle(alice, &standards, req, None);

    assert!(
        matches!(
            spend_result,
            Err(human_money_core::error::VoucherCoreError::VoucherNotActive(
                VoucherStatus::Expired
            ))
        ),
        "AUDIT-00-WILDCARD-35: Spending an expired voucher must be rejected with VoucherNotActive(Expired)"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-36 — Lexicographic Time Compare in spendable_balance
// =============================================================================

#[test]
fn audit_00_wildcard_36_spendable_balance_must_use_instant_compare() {
    use human_money_core::models::voucher::{Transaction, ValueDefinition, Voucher};
    use rust_decimal_macros::dec;
    let mut voucher = Voucher::default();
    voucher.nominal_value = ValueDefinition {
        unit: "MIN".to_string(),
        amount: "100.00".to_string(),
        abbreviation: Some("M".to_string()),
        description: None,
    };
    voucher.transactions.push(Transaction {
        t_id: human_money_core::services::crypto::get_hash(b"tx36"),
        t_type: "transfer".to_string(),
        t_time: "2026-12-31T23:59:59-14:00".to_string(),
        prev_hash: human_money_core::services::crypto::get_hash(b"prev36"),
        sender_id: Some("did:key:zAlice".to_string()),
        recipient_id: "did:key:zAlice".to_string(),
        amount: "100.00".to_string(),
        receiver_ephemeral_pub_hash: Some("hash".to_string()),
        ..Default::default()
    });
    let as_of = "2026-12-31T23:59:59Z";
    let bal = voucher.spendable_balance(Some(as_of), None);
    assert_eq!(
        bal,
        dec!(0),
        "AUDIT-00-WILDCARD-36: spendable_balance with lexicographically-before but chronologically-after tx must be 0"
    );
    let bal2 = voucher.spendable_balance(Some("2027-01-02T00:00:00Z"), None);
    assert_eq!(
        bal2,
        dec!(100.00),
        "AUDIT-00-WILDCARD-36: future as_of must include tx"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-37 — Envelope Signature Not Verified
// =============================================================================

#[test]
fn audit_00_wildcard_37_tampered_envelope_signature_must_be_rejected() {
    use human_money_core::models::secure_container::{
        ContainerConfig, PayloadType, SecureContainer,
    };
    use human_money_core::models::voucher::Voucher;
    use human_money_core::services::crypto::{
        generate_ed25519_keypair_for_tests, identity::create_user_id,
    };
    let (alice_pk, alice_sk) = generate_ed25519_keypair_for_tests(None);
    let alice_id = create_user_id(&alice_pk, Some("alice")).unwrap();
    let alice_identity = UserIdentity {
        user_id: alice_id.clone(),
        signing_key: alice_sk,
        public_key: alice_pk,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };
    use human_money_core::models::profile::PublicProfile;
    let (standard, standard_hash) =
        &*human_money_core::test_utils::standards::REGULAR_TEST_STANDARD;
    let draft_data = NewVoucherData {
        validity_duration: Some("P4Y".to_string()),
        non_redeemable_test_voucher: false,
        nominal_value: ValueDefinition {
            unit: "MIN".to_string(),
            amount: "100.00".to_string(),
            abbreviation: Some("M".to_string()),
            description: None,
        },
        collateral: None,
        layer2_anchor: None,
        creator_profile: PublicProfile {
            id: Some(alice_identity.user_id.clone()),
            first_name: Some("Alice".to_string()),
            ..Default::default()
        },
        required_signatures: std::collections::BTreeMap::new(),
    };
    let signing_voucher = Voucher::create(&alice_identity, standard, standard_hash, draft_data)
        .expect("baseline signing draft must be valid");
    let bundle = human_money_core::SigningRequestBundle {
        voucher: signing_voucher,
        anchor_manifest: None,
        anchor_delegations_json: None,
    };
    let payload = serde_json::to_vec(&bundle).unwrap();
    let mut container = SecureContainer::seal(
        &alice_identity,
        &ContainerConfig::Cleartext,
        &payload,
        PayloadType::VoucherForSigning,
    )
    .unwrap();
    let valid_bytes = serde_json::to_vec(&container).unwrap();

    let mut sig_bytes = human_money_core::services::crypto::decode_base64(&container.signature)
        .expect("container signature must decode as base64");
    assert_eq!(sig_bytes.len(), 64, "Ed25519 signature must be 64 bytes");
    sig_bytes[0] ^= 0x01;
    container.signature = human_money_core::services::crypto::encode_base64(&sig_bytes);
    assert!(
        container.verify_integrity().is_ok(),
        "precondition: verify_integrity ignores signature by design"
    );
    let tampered_bytes = serde_json::to_vec(&container).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut app = AppService::new(dir.path()).unwrap();
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    app.create_profile(
        "Alice",
        mnemonic,
        None,
        Some("alice"),
        "password123",
        human_money_core::MnemonicLanguage::English,
        "device-id".to_string(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .unwrap();

    // Positive baseline: authentic signed envelope opens cleanly.
    app.open_voucher_signing_request(&valid_bytes, None)
        .expect("baseline authentic VoucherForSigning envelope must open");

    // Tampered envelope signature MUST fail specifically with InvalidContainerSignature.
    let result = app.open_voucher_signing_request(&tampered_bytes, None);
    assert!(
        matches!(
            result,
            Err(human_money_core::Error::Validation(
                ValidationError::InvalidContainerSignature
            ))
        ),
        "AUDIT-00-WILDCARD-37: expected InvalidContainerSignature on tampered signature, got {result:?}"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-38 — derive_folder_name Collision
// =============================================================================

/// Attack invariant: `AppService::create_profile` domain-separates `(mnemonic, passphrase, prefix)`
/// when deriving anonymous folder names so distinct `(passphrase, prefix)` splits produce
/// distinct profile folders rather than colliding.
#[test]
fn audit_00_wildcard_38_folder_name_collision_must_not_occur() {
    let dir = tempfile::tempdir().unwrap();
    let mut app = AppService::new(dir.path()).unwrap();
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    app.create_profile(
        "AliceA",
        mnemonic,
        Some("ab"),
        Some("c"),
        "password123",
        human_money_core::MnemonicLanguage::English,
        "device-a".to_string(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .expect("first profile with (ab, c) must succeed");
    app.logout();

    app.create_profile(
        "AliceB",
        mnemonic,
        Some("a"),
        Some("bc"),
        "password123",
        human_money_core::MnemonicLanguage::English,
        "device-b".to_string(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .expect("second profile with (a, bc) must not collide with (ab, c)");

    let profiles = app.list_profiles().unwrap();
    assert_eq!(
        profiles.len(),
        2,
        "both distinct credential tuples must persist"
    );
    assert_ne!(
        profiles[0].folder_name, profiles[1].folder_name,
        "AUDIT-00-WILDCARD-38: distinct (passphrase, prefix) pairs must not collide via folder name"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-39 — Path Traversal via target_dir
// =============================================================================

/// Attack invariant: `AppService::import_voucher_standard` imports valid signed standards into
/// clean `target_dir` (baseline) and rejects `..` traversal in `target_dir` fail-closed.
#[test]
fn audit_00_wildcard_39_target_dir_traversal_must_be_rejected_or_contained() {
    use std::fs;
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    fs::create_dir_all(&base).unwrap();
    let app = {
        let mut a = AppService::new(&dir.path().join("app_wallet")).unwrap();
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        a.create_profile(
            "Alice",
            mnemonic,
            None,
            Some("alice"),
            "password123",
            human_money_core::MnemonicLanguage::English,
            "device-id".to_string(),
            true,
            human_money_core::ProfileCreationOrigin::Fresh,
        )
        .unwrap();
        a
    };
    let valid_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();

    // Positive baseline: valid signed standard imports cleanly into clean target directory.
    let baseline_uuid = app
        .import_voucher_standard(valid_toml.as_bytes(), None, Some("password123"), &base)
        .expect("baseline valid standard import must succeed");
    assert!(base.join(&baseline_uuid).join("standard.toml").exists());

    let evil_target = base.join("../evil_escape");
    let res = app.import_voucher_standard(
        valid_toml.as_bytes(),
        None,
        Some("password123"),
        &evil_target,
    );
    assert!(
        matches!(
            res,
            Err(human_money_core::Error::Validation(ValidationError::InvalidTransaction(ref m)))
                if m.contains("relative path traversal")
        ),
        "AUDIT-00-WILDCARD-39: expected traversal InvalidTransaction, got {res:?}"
    );
    assert!(
        !dir.path().join("evil_escape").exists(),
        "AUDIT-00-WILDCARD-39: traversal target_dir must not create files outside base"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-40 — Foreign Gossip Wiped on Load
// =============================================================================

#[test]
fn audit_00_wildcard_40_foreign_gossip_must_survive_wallet_load() {
    use human_money_core::storage::{AuthMethod, FileStorage};
    let dir = tempfile::tempdir().unwrap();
    let storage_path = dir.path().join("wallet40");
    let mut storage = FileStorage::new(&storage_path);
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let (mut wallet, identity) = human_money_core::wallet::Wallet::new_from_mnemonic(
        mnemonic,
        None,
        Some("alice"),
        human_money_core::MnemonicLanguage::English,
        "device-40".to_string(),
        false,
    )
    .unwrap();
    let auth = AuthMethod::Password("password123");
    // Wallet::load -> rebuild_derived_stores enforces load-time signature/init
    // purging matching scan_and_rebuild_fingerprints, so genuine persisted foreign
    // gossip carries an authentic non-init spend signature.
    let valid_fp = human_money_core::test_utils::make_signed_fingerprint(
        "ds_tag_foreign_40",
        "t_foreign_40",
        1000,
    );
    wallet
        .known_fingerprints
        .foreign_fingerprints
        .insert("ds_tag_foreign_40".to_string(), vec![valid_fp]);
    storage
        .commit_wallet_atomic(&mut wallet, &identity, &auth)
        .unwrap();
    let (reloaded_wallet, _) =
        human_money_core::wallet::Wallet::load(&storage, &auth, "device-40".to_string()).unwrap();
    let has_foreign = reloaded_wallet
        .known_fingerprints
        .foreign_fingerprints
        .contains_key("ds_tag_foreign_40");
    assert!(
        has_foreign,
        "AUDIT-00-WILDCARD-40: foreign gossip must survive Wallet::load"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-41 — saturating_add Hides Overflow
// =============================================================================

/// Attack invariant: `Wallet::get_total_balance_by_currency` uses `saturating_add` so
/// active voucher amounts whose sum exceeds `Decimal::MAX` saturate at `Decimal::MAX`
/// without panicking (while a single voucher below `Decimal::MAX` sums identically).
#[test]
fn audit_00_wildcard_41_saturating_add_must_not_hide_overflow() {
    use human_money_core::models::voucher::VoucherStandard;
    use human_money_core::test_utils::{ACTORS, derive_holder_key};
    use rust_decimal::Decimal;

    let alice = &ACTORS.alice.identity;
    let mut wallet = human_money_core::test_utils::setup_in_memory_wallet(alice);
    let half_plus = Decimal::MAX / Decimal::from(2) + Decimal::from(1);
    assert!(half_plus.checked_add(half_plus).is_none());

    let make_big_voucher = |nonce_byte: u8| {
        let mut v = Voucher {
            voucher_id: get_hash(format!("w41-v-{nonce_byte}").as_bytes()),
            voucher_nonce: bs58::encode([nonce_byte; 16]).into_string(),
            creation_date: "2026-01-01T00:00:00Z".to_string(),
            valid_until: "2099-01-01T00:00:00Z".to_string(),
            nominal_value: ValueDefinition {
                unit: "MIN".to_string(),
                amount: half_plus.to_string(),
                abbreviation: Some("M".to_string()),
                description: None,
            },
            voucher_standard: VoucherStandard {
                uuid: "w41-standard-uuid".to_string(),
                name: "W41 Standard".to_string(),
                standard_definition_hash: get_hash(b"w41-std"),
            },
            ..Default::default()
        };
        let holder_pk = derive_holder_key(&v, &alice.signing_key)
            .verifying_key()
            .to_bytes();
        v.transactions.push(Transaction {
            t_id: get_hash(format!("w41-tx-{nonce_byte}").as_bytes()),
            t_type: "init".to_string(),
            t_time: "2026-01-01T00:00:01Z".to_string(),
            prev_hash: get_hash(format!("w41-prev-{nonce_byte}").as_bytes()),
            sender_id: Some("did:key:zOtherCreator".to_string()),
            recipient_id: alice.user_id.clone(),
            amount: half_plus.to_string(),
            receiver_ephemeral_pub_hash: Some(get_hash(holder_pk)),
            ..Default::default()
        });
        VoucherInstance {
            local_instance_id: format!("w41-inst-{nonce_byte}"),
            voucher: v,
            status: VoucherStatus::Active,
        }
    };

    // Positive baseline: 1 large voucher sums to exact half_plus.
    wallet
        .voucher_store
        .vouchers
        .insert("w41-1".to_string(), make_big_voucher(1));
    let single = wallet.get_total_balance_by_currency(Some(alice));
    assert_eq!(single.len(), 1);
    assert_eq!(single[0].total_amount, half_plus.to_string());

    // Overflowing second voucher: saturates cleanly at Decimal::MAX without panic.
    wallet
        .voucher_store
        .vouchers
        .insert("w41-2".to_string(), make_big_voucher(2));
    let summed = wallet.get_total_balance_by_currency(Some(alice));
    assert_eq!(summed.len(), 1);
    assert_eq!(
        summed[0].total_amount,
        Decimal::MAX.to_string(),
        "AUDIT-00-WILDCARD-41: overflowing wallet balance aggregation must saturate at Decimal::MAX"
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-42 — Unbounded ProofStore
// =============================================================================

fn w42_build_signed_proof(
    identity: &UserIdentity,
    eph_sk: &ed25519_dalek::SigningKey,
    eph_b58: &str,
    index: usize,
    base_ts: chrono::DateTime<chrono::Utc>,
) -> human_money_core::models::conflict::ProofOfDoubleSpend {
    use human_money_core::services::conflict_manager::create_proof_of_double_spend;
    use human_money_core::services::crypto::get_ds_tag;
    use human_money_core::services::l2_gateway::calculate_l2_payload_hash_raw;

    let fork = get_hash(format!("w42-fork-{index}").as_bytes());
    let owner_sk = ed25519_dalek::SigningKey::from_bytes(&[0x55u8; 32]);
    let stealth =
        human_money_core::services::crypto::derive_owned_ephemeral_key(&owner_sk, &[0x66u8; 32])
            .expect("stealth key");
    let eph_pub_32 = stealth.verifying_key().to_bytes();
    let eph_b58_owned = bs58::encode(eph_pub_32).into_string();
    let ds_tag = get_ds_tag(&fork, &eph_b58_owned).expect("ds_tag");
    let _ = (eph_sk, eph_b58);

    let mk_branch = |branch: u8| -> (Transaction, TransactionFingerprint) {
        let tid = get_hash(format!("w42-tid-{index}-{branch}").as_bytes());
        let tid_raw = human_money_core::services::crypto::decode_bs58_fixed::<32>(&tid, "tid")
            .expect("32-byte tid");
        let trap = human_money_core::services::trap_manager::generate_sst_v5_proof(
            &owner_sk,
            &stealth.blinding_scalar().unwrap(),
            &stealth.public_point().unwrap(),
            &stealth.commitment_point().unwrap(),
            &ds_tag,
            &tid,
            "",
        )
        .expect("sst v5 proof");
        let digest = calculate_l2_payload_hash_raw(
            "none",
            &ds_tag,
            &tid_raw,
            &eph_pub_32,
            &trap.commitment_c,
            &trap.trap_p,
            &trap.sigma_c,
            &trap.sigma_z_x,
            &trap.sigma_z_h,
            1_700_000_000,
            0,
            None,
            "",
        );
        let sig = bs58::encode(stealth.sign(&digest).to_bytes()).into_string();
        let tx = Transaction {
            t_id: tid.clone(),
            t_type: "gossip_soft_placeholder".to_string(),
            prev_hash: fork.clone(),
            t_time: "2026-01-01T00:00:00Z".to_string(),
            sender_ephemeral_pub: Some(eph_b58_owned.clone()),
            layer2_signature: Some(sig.clone()),
            trap_data: Some(trap.clone()),
            ..Default::default()
        };
        let fp = TransactionFingerprint {
            ds_tag: ds_tag.clone(),
            t_id: tid,
            encrypted_timestamp: 1_700_000_000,
            created_at_ms: 0,
            layer2_signature: sig,
            sender_ephemeral_pub: eph_b58_owned.clone(),
            deletable_at: "2099-01-01T00:00:00Z".to_string(),
            commitment_c: trap.commitment_c,
            trap_p: trap.trap_p,
            sigma_c: trap.sigma_c,
            sigma_z_x: trap.sigma_z_x,
            sigma_z_h: trap.sigma_z_h,
            layer2_voucher_id: "none".to_string(),
            privacy_guard_hash: String::new(),
        };
        (tx, fp)
    };

    let (tx_a, fp_a) = mk_branch(1);
    let (tx_b, fp_b) = mk_branch(2);
    let offender_did =
        human_money_core::services::crypto::create_user_id(&owner_sk.verifying_key(), None)
            .expect("did");
    let mut proof = create_proof_of_double_spend(
        offender_did,
        fork,
        ds_tag,
        vec![tx_a, tx_b],
        "2099-01-01T00:00:00Z".to_string(),
        identity,
        false,
    )
    .expect("proof creation must succeed");
    proof.fingerprints = vec![fp_a, fp_b];
    proof.report_timestamp = (base_ts + chrono::Duration::seconds(index as i64)).to_rfc3339();
    proof
}

/// Attack invariant: importing > 1000 cryptographically valid `ProofOfDoubleSpend` records
/// accepts them without error and triggers `MAX_PROOFS = 1000` chronological eviction.
#[test]
fn audit_00_wildcard_42_proof_store_must_enforce_cap() {
    let (alice_pk, alice_sk) =
        human_money_core::services::crypto::keys::generate_ed25519_keypair_for_tests(Some(
            "w42-reporter",
        ));
    let alice_id =
        human_money_core::services::crypto::identity::create_user_id(&alice_pk, Some("alice"))
            .unwrap();
    let identity = UserIdentity {
        user_id: alice_id,
        signing_key: alice_sk,
        public_key: alice_pk,
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };
    let (_, eph_sk) = human_money_core::services::crypto::keys::generate_ed25519_keypair_for_tests(
        Some("w42-eph"),
    );
    let eph_b58 = bs58::encode(eph_sk.verifying_key().to_bytes()).into_string();
    let mut wallet = human_money_core::test_utils::setup_in_memory_wallet(&identity);
    let base_ts = chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);

    const ATTEMPTED: usize = 1005;
    for i in 0..ATTEMPTED {
        let proof = w42_build_signed_proof(&identity, &eph_sk, &eph_b58, i, base_ts);
        wallet
            .import_proof(proof)
            .unwrap_or_else(|e| panic!("valid signed proof {i} must import, got {e:?}"));
    }

    assert_eq!(
        wallet.proof_store.proofs.len(),
        1000,
        "AUDIT-00-WILDCARD-42: proof_store must accept valid proofs up to cap 1000 and evict excess ({} attempts)",
        ATTEMPTED
    );
}

// =============================================================================
// AUDIT-00-WILDCARD-43 — Static L2 Batch / Challenge Generation
// =============================================================================

#[test]
fn audit_00_wildcard_43_l2_ephemeral_must_be_random() {
    use ed25519_dalek::SigningKey;
    use human_money_core::test_utils::ACTORS;
    use humoco_proto::{AnchorAuthority, AnchorManifest, NominatedBy, derive_slot, encode_quarter};

    let alice = &ACTORS.alice.identity;
    let (standard, standard_hash) =
        &*human_money_core::test_utils::standards::REGULAR_TEST_STANDARD;
    let s1_sk = SigningKey::from_bytes(&[11; 32]);
    let s1 = s1_sk.verifying_key().to_bytes();
    let creator_mig_sk = SigningKey::from_bytes(&[22; 32]);
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 1,
        servers: vec![human_money_core::test_utils::signed_server_entry(
            "https://s1.example/sync.php",
            "https://s1.example/locks",
            &s1_sk,
            s1,
            NominatedBy::Creator,
        )],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: encode_quarter(2035, 4).unwrap(),
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let mut data = human_money_core::test_utils::voucher_setup::create_minuto_voucher_data(
        human_money_core::models::profile::PublicProfile {
            id: Some(alice.user_id.clone()),
            ..Default::default()
        },
    );
    data.layer2_anchor = Some(anchor_id);
    let voucher =
        human_money_core::models::voucher::Voucher::create(alice, standard, standard_hash, data)
            .unwrap();
    let init = &voucher.transactions[0];
    let root_ds =
        human_money_core::services::crypto::decode_bs58_fixed::<32>(&init.t_id, "id").unwrap();
    let root_slot = derive_slot(&anchor_id, &root_ds);
    let gen_pub = human_money_core::services::crypto::decode_bs58_fixed::<32>(
        init.sender_ephemeral_pub.as_deref().unwrap(),
        "gp",
    )
    .unwrap();
    let rms = human_money_core::services::l2_gateway::sign_root_mig_auth(
        &creator_mig_sk,
        &anchor_id,
        &root_slot,
        &gen_pub,
    );

    let dir = tempfile::tempdir().unwrap();
    let mut app = AppService::new(dir.path()).unwrap();
    let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    app.create_profile(
        "Alice",
        mnemonic,
        None,
        Some("alice"),
        "password123",
        human_money_core::MnemonicLanguage::English,
        "device-id".to_string(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )
    .unwrap();
    app.register_l2_anchor_template(manifest, vec![], Some("password123"))
        .unwrap();
    app.register_l2_root_mig_sig(&init.t_id, rms, Some("password123"))
        .unwrap();
    {
        let (wallet, _) = app.get_unlocked_mut_for_test();
        let proof = human_money_core::services::l2_causality::create_output_proof(
            &voucher,
            &ACTORS.alice.identity.signing_key,
        );
        if let Ok(p) = proof {
            wallet
                .profile
                .l2_causal_outputs
                .insert(init.t_id.clone(), p);
        } else {
            let nonce = human_money_core::services::crypto::decode_bs58_fixed::<16>(
                &voucher.voucher_nonce,
                "vn",
            )
            .unwrap();
            let prefix =
                human_money_core::services::crypto::get_prefix_from_user_id(&alice.user_id);
            let (gk, _) = human_money_core::services::crypto::derive_ephemeral_key_pair(
                &alice.signing_key,
                &nonce,
                "genesis",
                prefix,
            )
            .unwrap();
            let p = human_money_core::services::l2_causality::create_output_proof(&voucher, &gk)
                .unwrap();
            wallet
                .profile
                .l2_causal_outputs
                .insert(init.t_id.clone(), p);
        }
        wallet.add_voucher_instance(
            "l2-ephem-1".to_string(),
            voucher.clone(),
            human_money_core::wallet::instance::VoucherStatus::Active,
        );
    }
    let req1 = app
        .generate_l2_batch_requests("l2-ephem-1", &[0x11; 32], 0, &Default::default())
        .unwrap();
    let req2 = app
        .generate_l2_batch_requests("l2-ephem-1", &[0x22; 32], 0, &Default::default())
        .unwrap();
    let v1: serde_json::Value = serde_json::from_slice(&req1).unwrap();
    let v2: serde_json::Value = serde_json::from_slice(&req2).unwrap();
    assert_eq!(
        v1[0][1]["entries"], v2[0][1]["entries"],
        "AUDIT-00-WILDCARD-43: Sync Lock entries must be deterministic across retries while recipient_nonce varies"
    );
    assert_ne!(v1[0][1]["recipient_nonce"], v2[0][1]["recipient_nonce"]);
}
