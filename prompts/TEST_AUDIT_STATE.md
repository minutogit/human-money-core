# Test Audit State

- **Repository:** `/home/basti/Coding/humoco/human-money-core`
- **Updated at HEAD:** `9223699`
- **Total Test Files:** 173 | **Total Test Functions:** 1129

| Test File | Prio | Tests | Scan (C/H/M) | Status | Verified SHA | Proof / Notes |
|---|---|---:|---|---|---|---|
| `src/app_service/backup_ops.rs` | P1 | 9 | 0/0/0 | 🟢 Verified | `8dcd098` | Batch 2: replaced 6 bare is_err (incl. proptest) with exact StorageError matches, 0/0/0 scan, 5/8 viable caught (open_with_key) |
| `src/app_service/checkout.rs` | P1 | 6 | 0/0/0 | 🟢 Verified | `10ba2dd` | Batch 14: exact SecurityViolation, VoucherNotActive(Quarantined) & StorageError(InvalidDataBlockName/NotFound) checks, extracted shared fork helper, 0/0/0 scan, mutants: 2/6 caught (4 unviable) in app_service::checkout::replay_checkout_purchase |
| `src/app_service/conflicts.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `f799e12` | Batch 18: verified Z01 Confirmed/with_durable_purchase_binding & OfflineOnly/Quarantined verdict invariants, 0/0/0 scan (CheckoutReleaseVerdict has only unviable Default mutant) |
| `src/app_service/l2_intents.rs` | P1 | 4 | 0/0/0 | 🟢 Verified | `f567125` | Batch 15: exact SecurityViolation assertions (pending intent missing & blocked split change) + extracted setup helper, 0/0/0 scan, mutants: 1/3 caught (2 unviable) in app_service::l2_intents |
| `src/models/seal.rs` | P1 | 11 | 0/0/0 | 🟢 Verified | `b7a8505` | mutants 31/43 viable caught (WalletSeal), 0 C/H/M |
| `src/models/secure_container.rs` | P1 | 4 | 0/0/0 | 🟢 Verified | `8dcd098` | Batch 2: deleted 0-assertion Drop test, added baseline, 0/0/0 scan, 6/12 viable caught (SecureContainer::seal) |
| `src/models/storage_integrity.rs` | P1 | 1 | 0/0/0 | 🟢 Verified | `f799e12` | Batch 18: added wrong-signer, tampered-payload InvalidSignature & malformed-Base58 Bs58Decode checks, 0/0/0 scan, 5/5 viable caught (LocalIntegrityRecord::verify) |
| `src/services/crypto/identity.rs` | P1 | 4 | 0/0/0 | 🟢 Verified | `f799e12` | Batch 18: replaced bare is_ok with exact pubkey equality, narrowed non-canonical error to InvalidMulticodec & added 512/513 MAX_USER_ID_INPUT_BYTES boundary, 0/0/0 scan, 4/4 caught (validate_user_id + get_pubkey_from_user_id) |
| `src/services/crypto/keys.rs` | P1 | 5 | 0/0/0 | 🟢 Verified | `f799e12` | Batch 18: audited clean (SLIP-0010/BIP-39 vectors & change-key determinism), 0/0/0 scan, 2/2 viable caught (derive_deterministic_change_seed) |
| `src/services/crypto/symmetric.rs` | P1 | 1 | 0/0/0 | 🟢 Verified | `f799e12` | Batch 18: added wrong-key/AAD/ciphertext/tag/nonce DecryptionFailed & wrong nonce/tag InvalidLength checks, 0/0/0 scan, 5/5 caught (decrypt_data_with_aad) |
| `src/services/crypto/utils.rs` | P1 | 6 | 0/0/0 | 🟢 Verified | `f799e12` | Batch 18: replaced len-only short_hash check with exact Sha3_256[28..32] & sensitivity check, 0/0/0 scan, 4/4 caught (get_short_hash_from_user_id + decode_bs58_fixed) |
| `src/services/dynamic_policy_engine.rs` | P1 | 1 | 0/0/0 | 🟢 Verified | `f799e12` | Batch 18: added CompilationError, TypeMismatch & EvaluationError assertions, 0/0/0 scan, 2/2 caught (DynamicPolicyEngine::evaluate_rule) |
| `src/services/l2_gateway.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `8dcd098` | Batch 2: exact AEAD SecurityViolation assertions, removed stray bypass reset, 0/0/0 scan, 4/4 viable caught (decrypt_hop_payload) |
| `src/services/trap_manager.rs` | P1 | 4 | 0/0/0 | 🟢 Verified | `b7a8505` | mutants 18/23 caught (parsers + victim disclosure), 0 C/H/M |
| `src/services/voucher_validation/identity.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `8dcd098` | Batch 2: removed redundant is_err, added positive baselines, 0/0/0 scan, 8/15 caught (verify_nominal_value\ |
| `src/services/voucher_validation/mod.rs` | P1 | 2 | 0/0/0 | 🟢 Verified | `8dcd098` | Batch 2: removed redundant is_err, added positive baselines, 0/0/0 scan, 2/2 caught (verify_anti_spoofing) |
| `src/services/voucher_validation/signatures.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `f799e12` | Batch 18: tightened resolved_rules/fatal_conflicts/gentle_hints + added disallowed-role & partial-resolution scoped hints test, 0/0/0 scan, 4/4 viable caught (evaluate_signature_impact) |
| `tests/architecture/hardening.rs` | P1 | 4 | 0/0/0 | 🟢 Verified | `b7a8505` | mutants 1/1 caught (check_instance_id_trap), 0 C/H/M |
| `tests/architecture/reproduce_integrity_bug.rs` | P1 | 0 | 0/0/0 | 🟢 Verified | `3a0e931` | Batch 19: tombstone comment file (0 tests, verified clean) |
| `tests/architecture/security_audit_fixes.rs` | P1 | 4 | 0/0/0 | 🟢 Verified | `beee591` | Batch 12: rescued 2 wrong-gate placebos (canonical t_id so decode_bs58_fixed is reached for malformed/short sender_ephemeral_pub), exact InvalidTransaction & SignatureDecodeError checks + baselines, 0/0/0 scan, 6/6 caught (verify_transaction_integrity_and_signature) |
| `tests/architecture/security_hardening.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `b7a8505` | mutants 13/20 viable caught (dh.rs), rewrote empty stub, 0 C/H/M |
| `tests/core_020_sync_locks.rs` | P1 | 6 | 0/0/0 | 🟢 Verified | `a9a5e92` | Batch 13: replaced bare is_err with exact VoucherNotActive(Archived) & SecurityViolation retention checks + positive control, split mandatory/equivocation mega-test & extracted helpers (<140L), 0/0/0 scan, 7/8 caught (first_unconfirmed_hop_index) |
| `tests/core_021_rotation_claims_and_swap.rs` | P1 | 6 | 0/0/0 | 🟢 Verified | `2a8d99a` | Batch 9: split 3 mega-tests (<160L) & verified g_takeover, replaced all 6 bare is_err & daily_pay checks with exact InsufficientAccessMode/InvalidClaimRecipient/SecurityViolation/AuthenticationFailed/rotation checks, 0/0/0 scan, 3/3 viable caught (build_guarantor_takeover_proposal) |
| `tests/core_logic/flow_integrity.rs` | P1 | 1 | 0/0/0 | 🟢 Verified | `3a0e931` | Batch 19: stripped speculative AI monologue, added transfer/split field & distinct anchor asserts + MismatchedTransactionId tamper check, 0/0/0 scan, 1/1 caught (validate_voucher_against_standard) |
| `tests/core_logic/security/concurrent_access_vulnerability.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `b7a8505` | mutants 2/6 viable caught (Reload-Before-Write CAS), 0 C/H/M |
| `tests/core_logic/security/double_spend.rs` | P1 | 6 | 0/0/0 | 🟢 Verified | `66493f0` | Batch 8: removed all 6 unguarded set_signature_bypass calls (using signed freetaler_v1 & real bundle flow), replaced sleep with RAII MockTimeGuard, exact DoubleSpendAttemptBlocked/VoucherNotActive checks, helpers (<160L), 0/0/0 scan, 1/1 caught (check_for_double_spend) |
| `tests/core_logic/security/double_spend_identification.rs` | P1 | 1 | 0/0/0 | 🟢 Verified | `3a0e931` | Batch 19: added non-offender inequality, mismatched ds_tag, identical tau & bound sender_ephemeral_pub checks, 0/0/0 scan, 5/5 viable caught (extract_sst_identity) |
| `tests/core_logic/security/forced_double_spend_stealth_vulnerability.rs` | P1 | 1 | 0/0/0 | 🟢 Verified | `b7a8505` | mutants 3/5 caught (build_hkdf_info), 0 C/H/M |
| `tests/core_logic/security/identity_trap_audit.rs` | P1 | 8 | 0/0/0 | 🟢 Verified | `b7a8505` | mutants 44/53 viable caught (SST trap/witness/extract), 0 C/H/M |
| `tests/core_logic/security/mod.rs` | P1 | 0 | 0/0/0 | 🟢 Verified | `3a0e931` | Batch 19: module aggregator (0 tests, verified clean) |
| `tests/core_logic/security/privacy_evasion.rs` | P1 | 8 | 0/0/0 | 🟢 Verified | `2a8d99a` | Batch 9: removed all 7 set_signature_bypass(true) calls via signed create_custom_standard & resign_transaction_ext, rescued wrong-gate key-reuse & mixed-mode placebos with baselines and exact ValidationError/Crypto checks, 0/0/0 scan, 12/14 caught (validate_privacy_mode) |
| `tests/core_logic/security/privacy_mode_compliance.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `f567125` | Batch 15: cryptographic sender_identity_signature verification helper + exact WalletError::InvariantViolation check + stealth None check, 0/0/0 scan, mutants: 3/3 caught in models::voucher::create_transaction_internal |
| `tests/core_logic/security/root_account.rs` | P1 | 10 | 0/0/0 | 🟢 Verified | `3a0e931` | Batch 19: audited clean (root/prefixed ID validation, key extraction & lifecycle balance checks), 0/0/0 scan |
| `tests/core_logic/security/standard_validation.rs` | P1 | 5 | 0/0/0 | 🟢 Verified | `3a0e931` | Batch 19: switched to canonical calculate_signature_id, removed debug println & wildcard DuplicateIdentityDetected match, 0/0/0 scan, 1/1 caught (validate_voucher_against_standard) |
| `tests/core_logic/security/state_and_collaboration.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `3a0e931` | Batch 19: audited clean (special-char roundtrip, split wallet balance & multi-hop gossip trap recovery), 0/0/0 scan |
| `tests/core_logic/security/trap_verification.rs` | P1 | 6 | 0/0/0 | 🟢 Verified | `beee591` | Batch 12: eliminated set_signature_bypass via resign_transaction_ext so ds_tag mismatch hits chain check cleanly, exact Crypto assertions + baselines, 0/0/0 scan, 3/3 caught (compute_tau / verify_sst_witness / generate_sst_trap) |
| `tests/core_logic/security/vulnerabilities.rs` | P1 | 10 | 0/0/0 | 🟢 Verified | `77d2e21` | Batch 3: RAII SignatureBypassGuard, fixed split/remainder/tamper gates + baseline, deterministic fuzzing RNG, 0/0/0 scan, 2/2 caught (verify_voucher_hash) |
| `tests/core_logic/wot_conformance.rs` | P1 | 2 | 0/0/2 | 🟢 Verified | `cf9b6e2` | Batch 17: decomposed 200L phase-1 mega-test into 4 helpers + seed len assert, replaced bare is_err in delegation vectors; 0/0/2 scan (2 external ../wot-spec #[ignore] kept), compile-checked only (not mutant-tested without WOT_SPEC_DIR) |
| `tests/e2e_a9_sync_locks.rs` | P1 | 9 | 0/0/0 | 🟢 Verified | `cf9b6e2` | Batch 17: exact SecurityViolation assertions, blocking EquivocatingServer shutdown (no sleep/discards), HUMOCO_SYNC_SERVER_BIN override & helpers eliminating 3 mega-tests, 0/0/0 scan, mutants: 1/2 caught (1 unviable) in l2_gateway::detect_equivocation |
| `tests/e2e_g3_rotation_and_swap.rs` | P1 | 7 | 0/0/0 | 🟢 Verified | `699e701` | Batch 11: replaced fixed sleeps in g3_02/g3_05 with bounded server readiness polling & added HUMOCO_SYNC_SERVER_BIN relocatable binary lookup, exact LÜCKE-03/nomination/inactivity/LockEntry assertions, extracted G3 helpers (<150L), 0/0/0 scan, 4/5 caught (is_server_trusted_for_checkout) |
| `tests/l2_wallet_safety_tests.rs` | P1 | 4 | 0/0/0 | 🟢 Verified | `cf9b6e2` | Batch 17: exact Confirmed QC fields, AlreadySpent successor_t_id match & Bob Active voucher count check, 0/0/0 scan, mutants: 2/2 caught in l2_gateway::is_l2_success_http_status |
| `tests/mutation_hardening_l2_and_reconciliation.rs` | P1 | 8 | 0/0/0 | 🟢 Verified | `a9a5e92` | Batch 13: replaced bare is_err with exact SecurityViolation checks + ConflictSeen positive control, dropped dead b1 setup, trimmed 2 mega-tests (<140L), 0/0/0 scan, 5/6 caught (cleanup_terminal_intents) |
| `tests/mutation_hardening_storage_and_backups.rs` | P1 | 5 | 0/0/0 | 🟢 Verified | `3ff1fb4` | Batch 6: replaced 11 bare is_err with StateConflict checks, replaced silent if-let-Err in Case 2d/3c with exact MissingLocalSeal checks, helper extracted (<160L, no discarded_return), 0/0/0 scan, 21/22 caught (WalletTransaction::validate) |
| `tests/mutation_hardening_traps_and_conflicts.rs` | P1 | 15 | 0/0/0 | 🟢 Verified | `568074c` | Batch 16: exact ProofImport/Crypto/KeyOrId checks + unverifiable_warnings assertion, 0/0/0 scan, mutants: 2/2 caught in trap_manager::verify_input_owner |
| `tests/persistence/integrity.rs` | P1 | 9 | 0/0/0 | 🟢 Verified | `b7a8505` | mutants 10/11 viable caught (LocalIntegrityRecord::verify), 0 C/H/M |
| `tests/poc_sst_trap_evasion.rs` | P1 | 5 | 0/0/0 | 🟢 Verified | `0eb6866` | Batch 10: replaced 5 bare is_err (exact Crypto mask/ephemeral mismatch, InvalidSignatureId, strict ed25519 SignatureError Display), removed dead _tx_a, 0/0/0 scan, 10/12 caught (extract_sst_identity / verify_sst_witness) |
| `tests/poc_sst_trap_evasion_v2.rs` | P1 | 12 | 0/0/0 | 🟢 Verified | `402c578` | Batch 7: closed .ok() blindspot in poc_import_gate, replaced 11 bare is_err with exact Crypto/Wallet/ProofImport errors, extracted sockpuppet & foreign-gossip helpers (<160L), 0/0/0 scan, 2/2 caught (verify_input_owner) |
| `tests/recovery_mnemonic_retention.rs` | P1 | 5 | 0/0/0 | 🟢 Verified | `66493f0` | Batch 8: replaced 9 bare is_err & 1 bare is_some with exact Error::Crypto/StorageError/WalletLocked matches and CWE-209 assertion, 0/0/0 scan, 3/3 caught (MnemonicProcessor::from_entropy) |
| `tests/secondary_auth_and_vault_isolation.rs` | P1 | 10 | 0/0/0 | 🟢 Verified | `402c578` | Batch 7: replaced 3x 1.1s sleep with deterministic expire_session_cache_for_test seam, replaced 7 bare is_err with exact StorageError/SessionNotActive/Crypto errors, strengthened test_hash_smoke, 0/0/0 scan, 6/6 caught (validate_secondary_kdf_params) |
| `tests/security_audit_conflict_and_traps.rs` | P1 | 6 | 0/0/0 | 🟢 Verified | `2a8d99a` | Batch 9: replaced all 3 sleep(5ms) calls with RAII MockTimeGuard monotonic past timestamps, replaced 4 bare is_err with exact Crypto/InvalidTransaction/ProofImport matches, 0/0/0 scan, 8/11 caught (extract_sst_identity) |
| `tests/security_audit_defensive_wave5.rs` | P1 | 7 | 0/0/0 | 🟢 Verified | `beee591` | Batch 12: rescued dead assert!(true) malformed-shard placebo & wrong-gate unsigned oversized-shard placebo with validly signed spends + 64/65-char bounds, exact WalletError::StandardNotFound & InvalidTransaction checks + baselines, 0/0/0 scan, 8/8 caught (validate_shard_structure) |
| `tests/security_audit_general_wildcard.rs` | P1 | 6 | 0/0/0 | 🟢 Verified | `8dcd098` | Batch 2: rewrote W23 placebo, deterministic W20 torn-binding, exact W22/W24 assertions, 0/0/0 scan, 8/11 caught (lock 3/4, binding 2/2, plausibility 3/5) |
| `tests/security_audit_loop_regressions.rs` | P1 | 22 | 0/0/0 | 🟢 Verified | `3ff1fb4` | Batch 6: RAII SignatureBypassGuard + positive baseline in a1_1, replaced 13 bare is_err & 1 bare is_some with exact PolicyEngine/Wallet/Insufficient/StateRollback/Confirmed checks, split mega-tests (<160L), 0/0/0 scan, 2/2 viable caught (select_best_peer) |
| `tests/security_audit_module_01_traps.rs` | P1 | 26 | 0/0/0 | 🟢 Verified | `d20fd93` | Batch 4: rewrote f06 placebo, fixed f07/f09/f12/framed/witness wrong gates & baselines, split mega-tests, 0/0/0 scan, 9/12 caught (trap_manager parse_canonical_scalar\ |
| `tests/security_audit_module_02_crypto.rs` | P1 | 13 | 0/0/0 | 🟢 Verified | `77d2e21` | Batch 3: un-ignored audit_02_05 + baseline, helpers & exact error matches, 0/0/0 scan, 4/5 caught (build_hkdf_info) |
| `tests/security_audit_module_03_cel.rs` | P1 | 24 | 0/0/0 | 🟢 Verified | `0eb6866` | Batch 10: replaced 4 bare is_err & 3 wildcard Err(_) arms (exact StandardAlreadyInstalled, InvalidStandardUuid, MissingSignatureBlock, EvaluationError non-array range errors), 0/0/0 scan, 4/4 caught (verify_standard_identity) |
| `tests/security_audit_module_04_integrity.rs` | P1 | 10 | 0/0/0 | 🟢 Verified | `2a8d99a` | Batch 9: rescued 3 dead wrong-gate placebos (sa04_02/05/09 creator_profile.id=None masking target gates) + positive baselines, asserted AmountOverflow in sa04_01 & exact errors on 6 is_err, extracted helpers (<160L), 0/0/0 scan, 1/2 caught (verify_bundle_signature) |
| `tests/security_audit_module_05_storage.rs` | P1 | 11 | 0/0/0 | 🟢 Verified | `77d2e21` | Batch 3: removed silent if-let, added baselines & exact StorageError matches, 0/0/0 scan, 6/11 caught (validate_archive_id) |
| `tests/security_audit_module_06_privacy.rs` | P1 | 16 | 0/0/0 | 🟢 Verified | `992d107` | Batch 5: signed standard helper removing bypass from 11 tests, RAII guard for soft-proof imports, split sa06_09a/b, strengthened sa06_14 decrypt+tamper, exact errors, 0/0/0 scan, 10/15 caught (verify_and_import_jws_profile) |
| `tests/security_audit_module_07_l2_checkout.rs` | P1 | 9 | 0/0/0 | 🟢 Verified | `10ba2dd` | Batch 14: exact SecurityViolation & BundleAlreadyProcessed checks (removed bare is_err, string-only & discarded return), 0/0/0 scan, mutants: 2/3 caught (1 unviable) in reconciliation::reconcile_voucher_state |
| `tests/security_audit_s01_conflicts_loop.rs` | P1 | 19 | 0/0/0 | 🟢 Verified | `3ff1fb4` | Batch 6: replaced all 14 bare is_err with exact Wallet/Validation/ProofImport/EndorsementError checks, with_user_prefix helper (<160L), 0/0/0 scan, 5/5 caught (verify_resolution_endorsement_authorization) |
| `tests/security_audit_s01_s06_recheck_loop.rs` | P1 | 30 | 0/0/0 | 🟢 Verified | `d20fd93` | Batch 4: rescued dead s01_r2 genesis check, removed s06_r2 conditional skip, split mega-tests & exact error matches, 0/0/0 scan, 13/14 caught (upstream 7/8, sig 6/6) |
| `tests/security_audit_s02_crypto_loop.rs` | P1 | 16 | 0/0/0 | 🟢 Verified | `992d107` | Batch 5: added s02_f3 positive baseline, replaced all 21 bare is_err with exact GetPubkeyError/ValidationError/Crypto matches, 0/0/0 scan, 9/10 caught (MnemonicProcessor::to_entropy) |
| `tests/security_audit_s03_standards_and_validation_loop.rs` | P1 | 15 | 0/0/0 | 🟢 Verified | `66493f0` | Batch 8: replaced all 8 bare is_err with exact KeyOrId/InvalidTransaction/PrivacyModeViolation/InvalidFormat matches, 0/0/0 scan, 1/1 caught (StandardRegistry::from_definitions) |
| `tests/security_audit_s04_voucher_wallet_utils_loop.rs` | P1 | 12 | 0/0/0 | 🟢 Verified | `a9a5e92` | Batch 13: replaced wildcard Err(_) & bare is_err/discarded bad_err with exact InvalidDuration/InvalidValidityDuration/DuplicateIdentityDetected checks, removed dead b_bob code, split 5 mega-tests (<145L), 0/0/0 scan, 7/7 caught (add_iso8601_duration) |
| `tests/security_audit_s05_containers_bundles_app_loop.rs` | P1 | 9 | 0/0/0 | 🟢 Verified | `699e701` | Batch 11: replaced 4 bare is_err in s05_f4 with exact Json/Crypto/KeyOrId/JwsError assertions, extracted create_ft_voucher & rev2 helpers to split s05_f5/s05_f7 (<155L), 0/0/0 scan, 11/15 caught (verify_and_import_jws_profile) |
| `tests/security_audit_s06_storage_archive_lock_loop.rs` | P1 | 6 | 0/0/0 | 🟢 Verified | `0eb6866` | Batch 10: replaced 6 bare is_err (LockFailed, InvalidFormat, IntegrityViolation, AuthenticationFailed) & 5 discarded returns with checked cleanup, renamed _guard_a -> guard_a, 0/0/0 scan, 7/8 caught (read_lock_file) |
| `tests/security_audit_s07_s13_loop.rs` | P1 | 18 | 0/0/0 | 🟢 Verified | `3ff1fb4` | Batch 6: replaced sleep in a5_conflicting_redeem with RAII MockTimeGuard, added seal+login assertions to s07_f3, baselines for s08_f4/s12_f1, replaced 10 bare is_err & 2 bare is_some, extracted fixture (<160L), 0/0/0 scan, 10/15 caught (HopPlaintextPayload::to_bytes) |
| `tests/security_audit_v051_conflicts_and_sai.rs` | P1 | 12 | 0/0/0 | 🟢 Verified | `0eb6866` | Batch 10: eliminated all 4 set_signature_bypass calls & wall-clock sleep via RAII MockTimeGuard & signed flows, rescued 3 dead placebos (Archived loser/winner, MAX_PROOFS=1000 tiered eviction, MAX_FOREIGN_BUCKET_CAP=150 cap), 0/0/0 scan, 6/6 caught (insert_proof_entry_with_cap) |
| `tests/security_audit_v051_storage_and_cli.rs` | P1 | 7 | 0/0/0 | 🟢 Verified | `8dcd098` | Batch 2: fixed rollback tamper test (InvalidFormat + StateRollbackDetected), lock baseline, 0/0/0 scan, 2/2 caught (verify_state_matches_seal) |
| `tests/security_audit_wave4_cel.rs` | P1 | 8 | 0/0/0 | 🟢 Verified | `66493f0` | Batch 8: replaced 8 bare is_err + helper/negation checks with exact InvalidSignature/StandardHashMismatch/IssuerPinViolation/ValidityDurationTooLong/StringIndexUndefined matches, 0/0/0 scan, 4/4 caught (verify_standard_identity) |
| `tests/security_audit_wave4_crypto.rs` | P1 | 2 | 0/0/0 | 🟢 Verified | `f567125` | Batch 15: exact Crypto(\"Password cannot be empty\") and NotAnIntendedRecipient assertions (no bare is_err/string check), 0/0/0 scan, mutants: 4/5 caught in models::secure_container |
| `tests/security_audit_wave4_integrity.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `f567125` | Batch 15: exact BusinessRuleViolated & InvalidTimeOrder field checks, strict forensics conjunction (NotFound + exact incomplete vec) + extracted helper & positive control, 0/0/0 scan, mutants: 4/5 caught in voucher_validation::chain |
| `tests/security_audit_wave4_privacy.rs` | P1 | 1 | 0/0/0 | 🟢 Verified | `f567125` | Batch 15: removed set_signature_bypass(true) via signed create_custom_standard + exact sanitized notes assertion, 0/0/0 scan, mutants: 8/8 caught in wallet::transactions |
| `tests/security_audit_wave4_storage.rs` | P1 | 4 | 0/0/0 | 🟢 Verified | `cf9b6e2` | Batch 17: exact StorageError::IntegrityViolation messages (removed legacy Ok(()) fallback in STO-602) & strict StorageError::EmptyPassword assertions, 0/0/0 scan, mutants: 5/5 caught in file_archive::sync_manifest |
| `tests/security_audit_wave4_traps.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `10ba2dd` | Batch 14: strict MissingLayer2Signature, TrustStatus::Clean, init-fingerprint baseline + conjunction & exact bucket cap equality, 0/0/0 scan, mutants: 6/6 caught in conflict_manager::import_foreign_fingerprints* |
| `tests/security_audit_wave4_wildcard.rs` | P1 | 7 | 0/0/0 | 🟢 Verified | `10ba2dd` | Batch 14: strict InvalidTimeOrder, VoucherNotActive(Endorsed), StorageError(Io/NotFound) & IntegrityReport::Valid asserts + explicit signature error check, 0/0/0 scan, mutants: 1/6 caught in transactions::ingress::classify_detached_signature_status |
| `tests/security_audit_wildcard.rs` | P1 | 24 | 0/0/0 | 🟢 Verified | `77d2e21` | Batch 3: rewrote W38/W41/W42 placebos, fixed W01/W37/R2-08 wrong-gate payloads & W39 branch, 0/0/0 scan, 9/12 viable caught (ingress 4/6, folder 2/2, balance 3/4 viable) |
| `tests/services/crypto.rs` | P1 | 11 | 0/0/0 | 🟢 Verified | `699e701` | Batch 11: fixed wrong-gate bug in test_validate_mnemonic ("hello" was valid BIP-39 word -> replaced with "notabipword" checking unknown word & checksum), exact NotAnIntendedRecipient & SymmetricEncryptionError::DecryptionFailed, 0/0/0 scan, 6/6 caught (decrypt_data) |
| `tests/services/crypto_properties.rs` | P1 | 18 | 0/0/0 | 🟢 Verified | `402c578` | Batch 7: fixed wrong-gate STANDARD-vs-URL_SAFE_NO_PAD base64 padding bug in min-len decryption + 44B AEAD boundary & baselines, replaced 11 bare is_err with exact VoucherCoreError/SymmetricEncryptionError/ValidationError, 0/0/0 scan, 13/14 caught (create_user_id) |
| `tests/sync_locks_slot_uniqueness.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `568074c` | Batch 16: extracted shared execute_hop_between_wallets helper eliminating 2 mega-tests & inline hop duplication, 0/0/0 scan, mutants: 1/2 caught (1 unviable) in l2_causality::create_output_proof |
| `tests/validation/business_rules.rs` | P1 | 16 | 0/0/0 | 🟢 Verified | `8dcd098` | Batch 2: deleted empty stub, fixed FullTransferAmountMismatch & InvalidTimeOrder, RAII guards, 0/0/0 scan, 9/10 caught (validate_issuance_firewall) |
| `tests/validation/forward_compatibility.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `beee591` | Batch 12: eliminated all 3 set_signature_bypass calls & wildcard Validation(_) arm via Voucher::create_with_key & exact TransactionTypeNotAllowed/InvalidSignature checks + baselines, 0/0/0 scan, 2/5 caught (validate_transaction_types; both non-split mutants caught) |
| `tests/validation/logic_integrity.rs` | P1 | 14 | 0/0/0 | 🟢 Verified | `992d107` | Batch 5: fixed wrong-gate/placebo date, sender-owner, hash-fallback & P2PKH-isolation tests, RAII bypass guards, baselines & exact ValidationError matches, 0/0/0 scan, 4/5 caught (validate_transaction_types) |
| `tests/validation/mod.rs` | P1 | 0 | 0/0/0 | 🟢 Verified | `3a0e931` | Batch 19: module aggregator (0 tests, verified clean) |
| `tests/validation/privacy_modes.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `699e701` | Batch 11: eliminated all 3 set_signature_bypass(true) calls & unsigned stub hacks via create_custom_standard, Transaction::create & resign_transaction_ext, exact PrivacyModeViolation checks with positive baselines, 0/0/0 scan, 11/14 caught (validate_privacy_mode) |
| `tests/validation/signature_reuse.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `a9a5e92` | Batch 13: rescued wrong-gate placebo in test_prevent_signature_reuse_in_init (re-signed creator sig so stolen guarantor g1 InvalidSignatureId is reached), exact DuplicateIdentityDetected checks + baselines, 0/0/0 scan, 3/3 caught (verify_signatures) |
| `tests/validation/standard_definition.rs` | P1 | 26 | 0/0/0 | 🟢 Verified | `402c578` | Batch 7: added silent-noop .replace guard & Toml unknown-variant check in test_invalid_enum_parsing, replaced 10 bare is_err with exact KeyOrId/ValidationError/InvalidValidityDuration, 0/0/0 scan, 3/3 caught (get_localized_text) |
| `tests/validation/unit_service.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `3a0e931` | Batch 19: added negative CEL regex rejection cases alongside positive baseline, 0/0/0 scan, 2/2 caught (DynamicPolicyEngine::evaluate_rule) |
| `tests/validation/validity_rounding.rs` | P1 | 3 | 0/0/0 | 🟢 Verified | `f567125` | Batch 15: exact microsecond rounded valid_until equality checks + unmutated positive baseline & removed redundant is_err, 0/0/0 scan, mutants: 4/7 caught in voucher_validation::identity::verify_validity_duration |
| `tests/validation/voucher_naming.rs` | P1 | 2 | 0/0/0 | 🟢 Verified | `3a0e931` | Batch 19: replaced if-else branch assertions with deterministic dual live/test voucher checks, 0/0/0 scan, 1/1 viable caught (Wallet::list_vouchers) |
| `tests/wallet_api/conflict_detection.rs` | P1 | 18 | 0/0/0 | 🟢 Verified | `568074c` | Batch 16: removed dead code, replaced disjunctive cross-source check with strict verifiable assertion + anonymous proof_id determinism/sensitivity checks, 0/0/0 scan, mutants: 8/8 caught in conflict_manager::{encrypt,decrypt}_transaction_timestamp |
| `tests/wallet_api/conflict_management.rs` | P1 | 6 | 0/0/0 | 🟢 Verified | `568074c` | Batch 16: exact WalletError::InvariantViolation & KnownOffender(proof_id) assertions + extracted insert_witness_proof helper, 0/0/0 scan, mutants: 6/6 caught in wallet::conflicts::proofs |
| `tests/wallet_api/signature_workflows.rs` | P1 | 20 | 0/0/0 | 🟢 Verified | `992d107` | Batch 5: removed all 20 set_signature_bypass calls, extracted guarantor helper (<160L), removed dbg!/dead code, added tampered baseline, 0/0/0 scan, 9/9 caught (remove_signature) |
| `src/services/mnemonic.rs` | P2 | 10 | 0/4/0 | ⚪ Pending | — | — |
| `src/services/utils.rs` | P2 | 4 | 0/4/0 | ⚪ Pending | — | — |
| `tests/app_service/integration_tests.rs` | P2 | 5 | 0/4/0 | ⚪ Pending | — | — |
| `tests/services/jws_profile.rs` | P2 | 7 | 0/4/0 | ⚪ Pending | — | — |
| `tests/services/utils.rs` | P2 | 12 | 0/4/1 | ⚪ Pending | — | — |
| `tests/wallet_api/chained_workflows.rs` | P2 | 3 | 0/3/1 | ⚪ Pending | — | — |
| `tests/wallet_api/role_integration.rs` | P2 | 3 | 0/3/3 | ⚪ Pending | — | — |
| `tests/wallet_api/voucher_states.rs` | P2 | 3 | 0/3/0 | ⚪ Pending | — | — |
| `src/services/jws_profile_service.rs` | P2 | 3 | 0/2/0 | ⚪ Pending | — | — |
| `src/wallet/reputation_tests.rs` | P2 | 24 | 0/2/0 | ⚪ Pending | — | — |
| `tests/services/flexible_encryption.rs` | P2 | 4 | 0/2/4 | ⚪ Pending | — | — |
| `tests/wallet_api/future_dates.rs` | P2 | 1 | 0/2/1 | ⚪ Pending | — | — |
| `tests/wallet_api/hostile_standards.rs` | P2 | 2 | 0/2/0 | ⚪ Pending | — | — |
| `tests/wallet_api/multi_identity_vulnerability.rs` | P2 | 2 | 0/2/0 | ⚪ Pending | — | — |
| `src/storage/file_storage.rs` | P2 | 1 | 0/1/0 | ⚪ Pending | — | — |
| `src/wallet/tests.rs` | P2 | 10 | 0/1/0 | ⚪ Pending | — | — |
| `tests/persistence/file_storage.rs` | P2 | 16 | 0/1/0 | ⚪ Pending | — | — |
| `tests/wallet_api/local_ids.rs` | P2 | 5 | 0/1/0 | ⚪ Pending | — | — |
| `tests/wallet_api/mixed_mode_vulnerability.rs` | P2 | 1 | 0/1/0 | ⚪ Pending | — | — |
| `tests/wallet_api/privacy_balance_checks.rs` | P2 | 1 | 0/1/2 | ⚪ Pending | — | — |
| `tests/wallet_api/wallet_queries.rs` | P2 | 5 | 0/1/0 | ⚪ Pending | — | — |
| `src/app_service/lifecycle.rs` | P2 | 3 | 0/0/0 | 🟢 Verified | `0f46149` | Batch 21: added zero-sleep sliding-window tests for refresh_session_activity & action refresh via backdate_session helper, 0/0/0 scan, caught in AppService::unlock_session |
| `src/app_service/orchestrator.rs` | P2 | 3 | 0/0/0 | ⚪ Pending | — | — |
| `src/app_service/storage_ops.rs` | P2 | 16 | 0/0/0 | 🟢 Verified | `0f46149` | Batch 21: migrated tempdir & eliminated all 8 set_signature_bypass calls via signed_sample_toml, exact AppError/ValidationError/SymmetricEncryptionError assertions & open_trust_container rejection checks, 0/0/0 scan, 9/9 mutants caught (with lifecycle & lifecycle_and_data) |
| `src/bin/wallet_cli/context.rs` | P2 | 1 | 0/0/0 | ⚪ Pending | — | — |
| `src/models/profile.rs` | P2 | 1 | 0/0/0 | ⚪ Pending | — | — |
| `src/models/wallet_event.rs` | P2 | 1 | 0/0/0 | ⚪ Pending | — | — |
| `src/services/bundle_processor.rs` | P2 | 11 | 0/0/0 | 🟢 Verified | `07131d7` | Batch 20: added MAX_WOT_SYNC/MAX_CONTACT_CARD bounds & container/card tamper baselines, exact InvalidBundleSignature/InvalidTransaction msgs, removed if-let skip, 0/0/0 scan, 2/2 caught (open_and_verify_bundle[357:22], verify_bundle_signature) |
| `src/services/latency_router.rs` | P2 | 20 | 0/0/0 | ⚪ Pending | — | — |
| `src/storage/event_store.rs` | P2 | 1 | 0/0/0 | ⚪ Pending | — | — |
| `src/storage/key_manager.rs` | P2 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `src/storage/wallet_transaction.rs` | P2 | 10 | 0/0/0 | 🟢 Verified | `0ff60df` | Batch 22: added lock-lifecycle asserts in crash_child, named 5 WalletLockGuards with explicit drop(), removed discarded remove_journal, tightened all 9 StorageError::*/Error::Storage matches, 0/0/0 scan, 5/5 viable mutants caught (recover_wallet_transaction, validate, recover) |
| `src/wallet/coin_selection.rs` | P2 | 12 | 0/0/1 | ⚪ Pending | — | — |
| `src/wallet/mod.rs` | P2 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `src/wallet/types.rs` | P2 | 1 | 0/0/0 | ⚪ Pending | — | — |
| `tests/app_service/mod.rs` | P2 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `tests/coin_selection_test.rs` | P2 | 10 | 0/0/0 | 🟢 Verified | `0ff60df` | Batch 22: removed all 9 unused set_signature_bypass(true) calls & replaced dead tuple discard with score_other > score_eigen assertion, 0/0/0 scan, 5/5 viable mutants caught (score_voucher, rank_vouchers, prepare_transfer) |
| `tests/core_logic/lifecycle.rs` | P2 | 19 | 0/0/0 | 🟢 Verified | `07131d7` | Batch 20: rescued wrong-gate creator.phone CEL placebo + baseline, RAII SignatureBypassGuard & MockTimeGuard, spendable_balance=60 baseline, removed silent if-lets/bare is_err, 0/0/0 scan, 2/2 caught (validate_voucher_against_standard, spendable_balance) |
| `tests/persistence/event_chunking.rs` | P2 | 1 | 0/0/0 | ⚪ Pending | — | — |
| `tests/persistence/event_log.rs` | P2 | 2 | 0/0/0 | ⚪ Pending | — | — |
| `tests/services/bypass.rs` | P2 | 2 | 0/0/0 | 🟢 Verified | `07131d7` | Batch 20: added RAII SignatureBypassGuard, valid baseline, exact SignatureDecodeError & non-signature InitAmountMismatch assertions, 0/0/0 scan, 1/1 caught (validate_voucher_against_standard) |
| `tests/services/mod.rs` | P2 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `tests/wallet_api/endorsed_vouchers.rs` | P2 | 3 | 0/0/0 | ⚪ Pending | — | — |
| `tests/wallet_api/event_sourcing.rs` | P2 | 5 | 0/0/0 | ⚪ Pending | — | — |
| `tests/wallet_api/general_workflows.rs` | P2 | 19 | 0/0/0 | 🟢 Verified | `0ff60df` | Batch 22: fixed wrong-gate mnemonic word ("hello" -> "notabipword"), removed set_signature_bypass via create_custom_standard & valid Voucher baseline, tightened 12 bare is_err calls to exact Error/VoucherCoreError variants, 0/0/0 scan, 4/4 caught (generate_mnemonic, validate_mnemonic, recover_wallet_and_set_new_password) |
| `tests/wallet_api/hostile_bundles.rs` | P2 | 7 | 0/0/0 | 🟢 Verified | `9223699` | Batch 23: added smuggled wrong-recipient anonymous voucher test catching step3 mutants, RAII SignatureBypassGuard, fixed split-math t_id & exact InsufficientFundsInChain/InvalidTransaction/BundleRecipientMismatch/BundleAlreadyProcessed/TransactionFingerprintAlreadyKnown, extracted helper (<160L), 0/0/0 scan, 6/6 viable mutants caught (pipeline step1/step3, list_conflicts) |
| `tests/wallet_api/lifecycle_and_data.rs` | P2 | 21 | 0/0/0 | 🟢 Verified | `0f46149` | Batch 21: replaced wall-clock sleep with expire_session_cache_for_test & exact AppError/StorageError/Error assertions (SessionExpired/SessionNotActive), 0/0/0 scan, 9/9 mutants caught across lifecycle/storage_ops |
| `tests/wallet_api/maintenance.rs` | P2 | 1 | 0/0/0 | ⚪ Pending | — | — |
| `tests/wallet_api/mod.rs` | P2 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `tests/wallet_api/proof_persistence.rs` | P2 | 1 | 0/0/0 | ⚪ Pending | — | — |
| `tests/wallet_api/state_management.rs` | P2 | 8 | 0/0/0 | 🟢 Verified | `9223699` | Batch 23: removed all 6 set_signature_bypass calls (added change_ephemeral_pub_hash on V4 split), tightened WalletLocked/AuthenticationFailed/LockFailed(PID: 1) checks & extracted transfer helper (<160L), 0/0/0 scan, mutants verified |
| `tests/wallet_api/transactionality.rs` | P2 | 7 | 0/0/0 | 🟢 Verified | `9223699` | Batch 23: eliminated leaky V3 bypass via authentic V4 Transaction::create double-spend bundles, extracted helpers (<160L), removed dead bindings & exact StorageError::AuthenticationFailed/StandardNotFound/StandardUuidMismatch checks, 0/0/0 scan, mutants verified |
| `tests/wallet_cli_e2e.rs` | P2 | 4 | 0/0/2 | ⚪ Pending | — | — |
| `tests/architecture/resilience_and_gossip.rs` | P3 | 9 | 2/0/0 | ⚪ Pending | — | — |
| `tests/s06_f10_signing_request_bundle.rs` | P3 | 3 | 0/10/1 | ⚪ Pending | — | — |
| `tests/core_logic/privacy_modes.rs` | P3 | 8 | 0/8/0 | ⚪ Pending | — | — |
| `tests/core_019_layer2_anchor.rs` | P3 | 2 | 0/7/0 | ⚪ Pending | — | — |
| `tests/audit_wave1_regressions.rs` | P3 | 7 | 0/4/2 | ⚪ Pending | — | — |
| `tests/architecture/cloning_protection.rs` | P3 | 2 | 0/3/0 | ⚪ Pending | — | — |
| `bindings/wasm/src/lib.rs` | P3 | 4 | 0/2/1 | ⚪ Pending | — | — |
| `src/models/voucher.rs` | P3 | 4 | 0/2/0 | ⚪ Pending | — | — |
| `tests/architecture/rollback_guard_tests.rs` | P3 | 2 | 0/2/2 | ⚪ Pending | — | — |
| `tests/core_logic/privacy_traceability.rs` | P3 | 7 | 0/2/0 | ⚪ Pending | — | — |
| `tests/core_logic/math.rs` | P3 | 2 | 0/1/1 | ⚪ Pending | — | — |
| `scripts/retest_missed.sh` | P3 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `scripts/run_mutation_tests.sh` | P3 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `sign_test_standards.sh` | P3 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `src/archive/file_archive.rs` | P3 | 1 | 0/0/0 | ⚪ Pending | — | — |
| `src/test_utils/mod.rs` | P3 | 3 | 0/0/0 | ⚪ Pending | — | — |
| `tests/architecture/gossip_decoupled_double_spend.rs` | P3 | 1 | 0/0/1 | ⚪ Pending | — | — |
| `tests/architecture/mod.rs` | P3 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `tests/causality_depth_tests.rs` | P3 | 9 | 0/0/0 | ⚪ Pending | — | — |
| `tests/core_logic/mod.rs` | P3 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `tests/core_logic/privacy_split_workflows.rs` | P3 | 1 | 0/0/0 | ⚪ Pending | — | — |
| `tests/core_logic/voucher_traceability_deep.rs` | P3 | 1 | 0/0/1 | ⚪ Pending | — | — |
| `tests/integration_tests.rs` | P3 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `tests/persistence/archive.rs` | P3 | 1 | 0/0/0 | ⚪ Pending | — | — |
| `tests/persistence/mod.rs` | P3 | 0 | 0/0/0 | ⚪ Pending | — | — |
| `tests/redeem_terminal_state_tests.rs` | P3 | 6 | 0/0/0 | ⚪ Pending | — | — |
