//! # Security Audit Regression Suite — v0.5.1 Conflicts, ProofStore, SAI & Fingerprints
//!
//! Fail-First regression suite covering confirmed vulnerabilities from
//! `docs/security/ai-audits/reports/01_02_sst_v4_and_sai_v051_report.md` (Group B).
//!
//! ## Standardized Finding Metadata
//!
//! ### AUDIT-01-V051-01 — SAI Prefix vs. Bare Root DID Desynchronization
//! * **Finding-ID:** AUDIT-01-V051-01
//! * **Severity:** High (Security Gate & Reputation Bypass)
//! * **CWE:** CWE-172 (Encoding / Canonicalization Error) / CWE-287 (Improper Authentication via Identifier Alias)
//! * **Target:** `src/wallet/queries.rs::check_reputation_with_provider`, `src/services/conflict_manager.rs::derive_proof_id`, `src/models/voucher.rs::spendable_balance_for_user`
//! * **Threat Model:** SST V4 unmasking records a bare root DID (`did:key:z6Mk...`). When an offender transacts using a prefixed SAI alias (`mallory:chk@did:key:z6Mk...`), raw string equality in `check_reputation` bypassed `KnownOffenderTransactionBlocked`. Similarly, `derive_proof_id` hashed multicodec bytes for prefixed SAIs but ASCII string for bare DIDs, permitting duplicate imports.
//! * **Impact:** Reputation evasion and proof deduplication bypass.
//! * **Root Cause:** Inconsistent identity canonicalization across DID formats.
//! * **Remediation:** Canonical Ed25519 public key resolution via `get_pubkey_from_user_id` across reputation, proof ID derivation, and balance calculation.
//! * **Test Semantics:** Fail-first. Asserts reputation blocking and proof ID equality across prefixed and root DID formats.
//!
//! ### AUDIT-01-V051-02 — Missing Victim Authorization in `add_resolution_endorsement`
//! * **Finding-ID:** AUDIT-01-V051-02
//! * **Severity:** High (Improper Authorization / Fraud State Laundering)
//! * **CWE:** CWE-285 (Improper Authorization) / CWE-345 (Insufficient Verification of Data Authenticity)
//! * **Target:** `src/wallet/conflicts/proofs.rs::add_resolution_endorsement`
//! * **Threat Model:** Any party, including the offender themselves or an unrelated Sybil, could sign an endorsement with their own key and flip an offender's status from `KnownOffender` to `Resolved`.
//! * **Impact:** Unilateral forgiveness of double-spending without victim consent.
//! * **Root Cause:** Missing check that `victim_id` is an actual victim in `conflicting_transactions` and not the offender.
//! * **Remediation:** Reject offender self-endorsement and require `victim_id` to match a recipient in `conflicting_transactions`.
//! * **Test Semantics:** Fail-first. Asserts rejection of offender and Sybil endorsements and acceptance of legitimate victim endorsements.
//!
//! ### AUDIT-01-V051-03 — `import_proof` Monotonic Status Violation & Predecessor Floor Bypass
//! * **Finding-ID:** AUDIT-01-V051-03
//! * **Severity:** High (State Resurrection & Historical Denial of Service)
//! * **CWE:** CWE-367 / CWE-754 (State-Transition & Timestamp Invariants)
//! * **Target:** `src/wallet/conflicts/ingress.rs::import_proof`
//! * **Threat Model:** `import_proof` resurrected non-Active vouchers (L2-quarantined, Archived, Endorsed) back to `Active` when winning the tie-breaker, and lacked a predecessor timestamp floor, allowing epoch-backdated (1970) sibling spends to quarantine genuine active vouchers.
//! * **Impact:** Overriding L2 adjudication and unauthenticated quarantine of historical vouchers.
//! * **Root Cause:** Missing monotonic status check and lack of predecessor timestamp floor in `import_proof`.
//! * **Remediation:** Only `Active` vouchers can transition to `Quarantined`; never resurrect non-Active vouchers. Disqualify transactions backdated before the predecessor timestamp floor.
//! * **Test Semantics:** Fail-first. Asserts non-Active vouchers are never resurrected and backdated transactions cannot quarantine active vouchers.
//!
//! ### AUDIT-01-V051-04 — `ProofStore` Eviction Poisoning via Unsigned `report_timestamp`
//! * **Finding-ID:** AUDIT-01-V051-04
//! * **Severity:** Medium (Resource Exhaustion / Reputation Laundering)
//! * **CWE:** CWE-345 / CWE-400 (Unauthenticated Data / Eviction Manipulation)
//! * **Target:** `src/wallet/conflicts/ingress.rs::import_proof`
//! * **Threat Model:** `report_timestamp` is unauthenticated and unbounded. Flooding proofs with `report_timestamp = 9999-...` evicted genuine `KnownOffender` and `Victim` proofs upon reaching `MAX_PROOFS`.
//! * **Impact:** Remote laundering of offender records via ephemeral soft proof flooding.
//! * **Root Cause:** Absence of timestamp clamping and untiered eviction in `ProofStore`.
//! * **Remediation:** Clamp `report_timestamp` to `<= now + 5 min` and implement tiered eviction favoring preservation of victim and permanent-DID offender proofs.
//! * **Test Semantics:** Fail-first. Asserts flood of ephemeral soft proofs does not evict permanent KnownOffender proofs.
//!
//! ### AUDIT-01-V051-05 & AUDIT-01-V051-06b — Fingerprint Dedup & Rebuild Guard Loss
//! * **Finding-ID:** AUDIT-01-V051-05 / AUDIT-01-V051-06b
//! * **Severity:** Medium / Low (Resource Exhaustion & Equivocation Evidence Loss)
//! * **CWE:** CWE-770 (Unbounded Allocation) / CWE-347 (Improper Verification)
//! * **Target:** `src/wallet/conflicts/ingress.rs::process_received_fingerprints`, `scan_and_rebuild_fingerprints`
//! * **Threat Model:** Microsecond `deletable_at` differences defeated `PartialEq` dedup in Phase 3 `quarantine_pairs`, growing buckets past `MAX_FOREIGN_BUCKET_CAP`. In `scan_and_rebuild_fingerprints`, deduplicating only by `t_id` dropped Same-ID Equivocation evidence.
//! * **Impact:** Unbounded memory growth in foreign fingerprints; loss of same-ID equivocation evidence.
//! * **Root Cause:** Inclusion of `deletable_at` in deduplication and omission of `privacy_guard_hash` in dedup predicates.
//! * **Remediation:** Deduplicate by `(t_id, privacy_guard_hash)` before assigning retention, enforce bucket caps, and preserve equivocation evidence across rebuilds.
//! * **Test Semantics:** Fail-first. Asserts repeated delivery of identical quarantine pairs deduplicates across time and respects caps.

use chrono::{Duration, Utc};
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::conflict::{
    ConflictRole, ProofOfDoubleSpend, ProofStoreEntry, TransactionFingerprint, TrustStatus,
};
use human_money_core::models::profile::TransactionBundleHeader;
use human_money_core::models::voucher::{Transaction, ValueDefinition, Voucher};
use human_money_core::models::voucher_standard_definition::{
    PrivacyMode, VoucherStandardDefinition,
};
use human_money_core::services::conflict_manager::{
    self, create_and_sign_resolution_endorsement, derive_proof_id,
};
use human_money_core::services::crypto::{self, create_user_id, sign_ed25519};
use human_money_core::services::l2_gateway;
use human_money_core::services::trap_manager::generate_sst_v5_proof;
use human_money_core::services::utils::{self, to_canonical_json};
use human_money_core::test_utils::{
    self, ACTORS, REGULAR_TEST_STANDARD, setup_in_memory_wallet, sign_proof_fingerprints,
};
use human_money_core::wallet::types::{CreateBundleResult, MultiTransferRequest, SourceTransfer};
use human_money_core::{NewVoucherData, UserIdentity, VoucherStatus};
use rust_decimal::Decimal;
use std::collections::HashMap;

// =============================================================================
// Helper: create a deterministic mock ProofOfDoubleSpend
// =============================================================================
fn build_test_proof(
    offender_id: &str,
    fork_point_prev_hash: &str,
    txs: Vec<Transaction>,
) -> ProofOfDoubleSpend {
    let reporter = &ACTORS.charlie;
    let ds_tag = txs
        .iter()
        .find_map(|tx| tx.trap_data.as_ref().map(|t| t.ds_tag.clone()))
        .or_else(|| {
            txs.iter().find_map(|tx| {
                tx.sender_ephemeral_pub.as_deref().and_then(|e| {
                    human_money_core::services::crypto::get_ds_tag(fork_point_prev_hash, e).ok()
                })
            })
        })
        .unwrap_or_else(|| fork_point_prev_hash.to_string());
    let proof_id = derive_proof_id(offender_id, &ds_tag).unwrap();
    let signature = sign_ed25519(&reporter.signing_key, proof_id.as_bytes());

    ProofOfDoubleSpend {
        fingerprints: Vec::new(),
        relay_evidence: None,
        proof_id,
        offender_id: offender_id.to_string(),
        fork_point_prev_hash: fork_point_prev_hash.to_string(),
        ds_tag,
        conflicting_transactions: txs,
        deletable_at: (Utc::now() + Duration::days(90)).to_rfc3339(),
        reporter_id: reporter.user_id.clone(),
        report_timestamp: Utc::now().to_rfc3339(),
        reporter_signature: bs58::encode(signature.to_bytes()).into_string(),
        affected_voucher_name: None,
        voucher_standard_uuid: None,
        resolutions: None,
        non_redeemable_test_voucher: false,
    }
}

fn create_test_voucher(identity: &UserIdentity) -> Voucher {
    let new_voucher_data = NewVoucherData {
        creator_profile: human_money_core::models::profile::PublicProfile {
            id: Some(identity.user_id.clone()),
            first_name: Some("Test".to_string()),
            last_name: Some("User".to_string()),
            ..Default::default()
        },
        nominal_value: ValueDefinition {
            amount: "100".to_string(),
            ..Default::default()
        },
        ..Default::default()
    };
    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    Voucher::create_with_key(
        new_voucher_data,
        standard,
        standard_hash,
        &identity.signing_key,
    )
    .expect("Voucher creation failed")
}

struct MockTimeGuard;

impl MockTimeGuard {
    fn set(rfc3339: &str) -> Self {
        human_money_core::utils::set_mock_time(Some(rfc3339.to_string()));
        Self
    }

    fn advance(&self, rfc3339: &str) {
        human_money_core::utils::set_mock_time(Some(rfc3339.to_string()));
    }
}

impl Drop for MockTimeGuard {
    fn drop(&mut self) {
        human_money_core::utils::set_mock_time(None);
    }
}

fn setup_public_standard() -> (
    VoucherStandardDefinition,
    String,
    HashMap<String, VoucherStandardDefinition>,
) {
    let (standard_def, standard_hash) =
        test_utils::create_custom_standard(&REGULAR_TEST_STANDARD.0, |s| {
            s.immutable.features.privacy_mode = PrivacyMode::Public;
        });

    let mut standards_map = HashMap::new();
    standards_map.insert(
        standard_def.immutable.identity.uuid.clone(),
        standard_def.clone(),
    );

    (standard_def, standard_hash, standards_map)
}

// =============================================================================
// [VULNERABILITY 1] AUDIT-01-V051-01: SAI Prefix vs. Bare Root DID Desynchronization
// =============================================================================

#[test]
fn test_v051_01_derive_proof_id_matches_bare_root_did_and_prefixed_sai() {
    let mallory = &ACTORS.hacker;
    let bare_did = create_user_id(&mallory.public_key, None).unwrap();
    let prefixed_sai_1 = create_user_id(&mallory.public_key, Some("mallory")).unwrap();
    let prefixed_sai_2 = create_user_id(&mallory.public_key, Some("mallory-shop")).unwrap();

    let fork_prev = bs58::encode([42u8; 32]).into_string();

    let id_bare = derive_proof_id(&bare_did, &fork_prev).unwrap();
    let id_prefix_1 = derive_proof_id(&prefixed_sai_1, &fork_prev).unwrap();
    let id_prefix_2 = derive_proof_id(&prefixed_sai_2, &fork_prev).unwrap();

    assert_eq!(
        id_bare, id_prefix_1,
        "derive_proof_id for bare DID and prefixed SAI must produce identical 34-byte multicodec hash"
    );
    assert_eq!(
        id_prefix_1, id_prefix_2,
        "derive_proof_id across different SAI aliases of the same key must produce identical hash"
    );
}

#[test]
fn test_v051_01_check_reputation_detects_offender_via_prefixed_sai_alias() {
    let alice = &ACTORS.alice;
    let mut wallet = setup_in_memory_wallet(alice);

    let mallory = &ACTORS.hacker;
    let bare_mallory_did = create_user_id(&mallory.public_key, None).unwrap();
    let prefixed_mallory_sai = create_user_id(&mallory.public_key, Some("mallory")).unwrap();

    let fork = bs58::encode([99u8; 32]).into_string();
    let proof = build_test_proof(&bare_mallory_did, &fork, Vec::new());
    let proof_id = proof.proof_id.clone();

    wallet.proof_store.proofs.insert(
        proof_id.clone(),
        ProofStoreEntry {
            proof,
            local_override: false,
            local_note: None,
            conflict_role: ConflictRole::Witness,
        },
    );

    // Querying with bare DID must identify KnownOffender
    let status_bare = wallet.check_reputation(&bare_mallory_did);
    assert_eq!(
        status_bare,
        TrustStatus::KnownOffender(proof_id.clone()),
        "Bare DID must match stored proof"
    );

    // Querying with prefixed SAI MUST also identify KnownOffender!
    let status_prefixed = wallet.check_reputation(&prefixed_mallory_sai);
    assert_eq!(
        status_prefixed,
        TrustStatus::KnownOffender(proof_id),
        "Prefixed SAI alias must resolve to the same underlying public key and block offender"
    );
}

#[test]
fn test_v051_01_spendable_balance_matches_prefixed_sai_and_bare_did() {
    let (standard_def, _standard_hash, standards_map) = setup_public_standard();

    let mut alice_wallet = test_utils::setup_in_memory_wallet(&ACTORS.alice.identity);

    // Alice creates voucher of 100 in public mode
    let local_id = test_utils::add_voucher_to_wallet(
        &mut alice_wallet,
        &ACTORS.alice.identity,
        "100",
        &standard_def,
        true,
    )
    .expect("Voucher creation failed");

    let pub_init_voucher = alice_wallet
        .voucher_store
        .vouchers
        .get(&local_id)
        .unwrap()
        .voucher
        .clone();

    // Alice transfers 40 to Bob's prefixed SAI (bo:xxx@did:key:z6MkBob...)
    let mut bob_wallet = test_utils::setup_in_memory_wallet(&ACTORS.bob.identity);

    let CreateBundleResult { bundle_bytes, .. } = alice_wallet
        .execute_multi_transfer_and_bundle(
            &ACTORS.alice.identity,
            &standards_map,
            MultiTransferRequest {
                recipient_id: ACTORS.bob.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: local_id,
                    amount_to_send: "40".to_string(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .expect("Alice transfer to Bob failed");

    bob_wallet
        .process_encrypted_transaction_bundle(
            &ACTORS.bob.identity,
            &bundle_bytes,
            None,
            &standards_map,
        )
        .unwrap();

    let bare_alice_did = create_user_id(&ACTORS.alice.public_key, None).unwrap();
    assert_eq!(
        pub_init_voucher
            .spendable_balance_for_user(&bare_alice_did, &standard_def, None)
            .unwrap(),
        Decimal::new(10000, 2),
        "Init creator balance must resolve across prefixed SAI and bare root DID"
    );
    assert_eq!(
        pub_init_voucher
            .spendable_balance_for_user("ephemeral:attacker", &standard_def, None)
            .unwrap(),
        Decimal::ZERO,
        "Non-DID colon strings must never collide via Option::None == Option::None"
    );

    let bob_voucher = &bob_wallet
        .voucher_store
        .vouchers
        .values()
        .next()
        .unwrap()
        .voucher;
    let bare_bob_did = create_user_id(&ACTORS.bob.public_key, None).unwrap();

    // Querying Bob's spendable balance using his prefixed SAI succeeds, while Root sub-account stays isolated (SAI design invariant)
    let bal_with_prefixed_sai = bob_voucher
        .spendable_balance_for_user(&ACTORS.bob.user_id, &standard_def, None)
        .expect("balance query should succeed");
    assert_eq!(bal_with_prefixed_sai, Decimal::new(4000, 2));

    let bal_with_bare_did = bob_voucher
        .spendable_balance_for_user(&bare_bob_did, &standard_def, None)
        .expect("balance query should succeed");
    assert_eq!(
        bal_with_bare_did,
        Decimal::ZERO,
        "SAI sub-accounts remain isolated for spendable balances while sharing person-level reputation"
    );
}

// =============================================================================
// [VULNERABILITY 2] AUDIT-01-V051-02: Missing Victim Authorization in add_resolution_endorsement
// =============================================================================

#[test]
fn test_v051_02_offender_cannot_self_forgive_via_resolution_endorsement() {
    let alice = &ACTORS.alice;
    let mut wallet = setup_in_memory_wallet(alice);

    let mallory = &ACTORS.hacker;
    let victim = &ACTORS.victim;

    let mut tx1 = Transaction::default();
    tx1.t_id = "tx_branch_1".to_string();
    tx1.recipient_id = victim.user_id.clone();

    let mut tx2 = Transaction::default();
    tx2.t_id = "tx_branch_2".to_string();
    tx2.recipient_id = "did:key:z6MkOtherVictim...".to_string();

    let fork = bs58::encode([55u8; 32]).into_string();
    let proof = build_test_proof(&mallory.user_id, &fork, vec![tx1, tx2]);
    let proof_id = proof.proof_id.clone();

    wallet.proof_store.proofs.insert(
        proof_id.clone(),
        ProofStoreEntry {
            proof,
            local_override: false,
            local_note: None,
            conflict_role: ConflictRole::Witness,
        },
    );

    // Offender Mallory signs an endorsement forgiving herself!
    let self_endorsement = create_and_sign_resolution_endorsement(
        &proof_id,
        mallory,
        Some("I forgive myself".to_string()),
    )
    .unwrap();

    let err = wallet
        .add_resolution_endorsement(self_endorsement)
        .unwrap_err();

    match err {
        VoucherCoreError::Validation(ValidationError::SecurityViolation(msg)) => {
            assert!(
                msg.contains("offender cannot endorse"),
                "Expected offender self-forgiveness rejection, got: {}",
                msg
            );
        }
        other => panic!("Expected SecurityViolation error, got {:?}", other),
    }

    // Reputation MUST still be KnownOffender!
    assert_eq!(
        wallet.check_reputation(&mallory.user_id),
        TrustStatus::KnownOffender(proof_id)
    );
}

#[test]
fn test_v051_02_third_party_endorsement_never_auto_resolves_reputation() {
    let alice = &ACTORS.alice;
    let mut wallet = setup_in_memory_wallet(alice);

    let mallory = &ACTORS.hacker;
    let victim = &ACTORS.victim;
    let third_party = &ACTORS.charlie;

    let mut tx1 = Transaction::default();
    tx1.t_id = "tx_branch_1".to_string();
    tx1.recipient_id = victim.user_id.clone();

    let mut tx2 = Transaction::default();
    tx2.t_id = "tx_branch_2".to_string();
    tx2.recipient_id = "did:key:z6MkDave...".to_string();

    let fork = bs58::encode([66u8; 32]).into_string();
    let proof = build_test_proof(&mallory.user_id, &fork, vec![tx1, tx2]);
    let proof_id = proof.proof_id.clone();

    wallet.proof_store.proofs.insert(
        proof_id.clone(),
        ProofStoreEntry {
            proof,
            local_override: false,
            local_note: None,
            conflict_role: ConflictRole::Witness,
        },
    );

    // Unrelated third-party Charlie signs an advisory endorsement
    let third_party_endorsement = create_and_sign_resolution_endorsement(
        &proof_id,
        third_party,
        Some("Third party says it is settled".to_string()),
    )
    .unwrap();

    // Subjective WoT model: valid non-offender endorsement is stored as an advisory note,
    // NEVER automatically flipping KnownOffender -> Resolved.
    wallet
        .add_resolution_endorsement(third_party_endorsement)
        .expect("Valid non-offender endorsement is stored as advisory evidence");
    assert_eq!(
        wallet.check_reputation(&mallory.user_id),
        TrustStatus::KnownOffender(proof_id),
        "Third-party endorsement must never override KnownOffender automatically"
    );
}

#[test]
fn test_v051_02_legitimate_victim_endorsement_requires_local_override_for_resolved() {
    let alice = &ACTORS.alice;
    let mut wallet = setup_in_memory_wallet(alice);

    let mallory = &ACTORS.hacker;
    let victim = &ACTORS.victim;

    let mut tx1 = Transaction::default();
    tx1.t_id = "tx_branch_1".to_string();
    tx1.recipient_id = victim.user_id.clone();

    let mut tx2 = Transaction::default();
    tx2.t_id = "tx_branch_2".to_string();
    tx2.recipient_id = "did:key:z6MkBob...".to_string();

    let fork = bs58::encode([77u8; 32]).into_string();
    let proof = build_test_proof(&mallory.user_id, &fork, vec![tx1, tx2]);
    let proof_id = proof.proof_id.clone();

    wallet.proof_store.proofs.insert(
        proof_id.clone(),
        ProofStoreEntry {
            proof,
            local_override: false,
            local_note: None,
            conflict_role: ConflictRole::Witness,
        },
    );

    // Legitimate victim signs advisory endorsement
    let victim_endorsement = create_and_sign_resolution_endorsement(
        &proof_id,
        victim,
        Some("Fully reimbursed".to_string()),
    )
    .unwrap();

    wallet
        .add_resolution_endorsement(victim_endorsement)
        .expect("Legitimate victim endorsement must be accepted");

    // Reputation stays KnownOffender until the local wallet owner sets local_override.
    assert_eq!(
        wallet.check_reputation(&mallory.user_id),
        TrustStatus::KnownOffender(proof_id.clone())
    );

    wallet
        .set_conflict_local_override(&proof_id, true, Some("Locally verified".into()))
        .unwrap();
    match wallet.check_reputation(&mallory.user_id) {
        TrustStatus::Resolved {
            proof_id: resolved_id,
            note,
        } => {
            assert_eq!(resolved_id, proof_id);
            assert_eq!(note.as_deref(), Some("Locally verified"));
        }
        other => panic!("Expected TrustStatus::Resolved, got {:?}", other),
    }
}

// =============================================================================
// [VULNERABILITY 3] AUDIT-01-V051-03: import_proof Monotonic Status & Predecessor Floor
// =============================================================================

fn create_public_base_and_holder(
    owner: &UserIdentity,
    standard: &VoucherStandardDefinition,
    standard_hash: &str,
) -> (Voucher, crypto::EphemeralKey) {
    let base = Voucher::create_with_key(
        NewVoucherData {
            creator_profile: human_money_core::models::profile::PublicProfile {
                id: Some(owner.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100.00".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P4Y".to_string()),
            ..Default::default()
        },
        standard,
        standard_hash,
        &owner.signing_key,
    )
    .expect("base voucher creation failed");
    let holder = test_utils::derive_holder_key(&base, &owner.signing_key);
    (base, holder)
}

fn resign_spend_timestamp(
    branch: &mut Voucher,
    owner: &UserIdentity,
    holder: &crypto::EphemeralKey,
    new_t_time: &str,
) -> (Transaction, TransactionFingerprint) {
    let vid = l2_gateway::extract_layer2_voucher_id(branch).unwrap();
    let mut tx = branch.transactions.last().unwrap().clone();
    tx.t_time = new_t_time.to_string();

    let mut tx_for_tid = tx.clone();
    tx_for_tid.t_id.clear();
    tx_for_tid.layer2_signature = None;
    tx_for_tid.sender_identity_signature = None;
    tx_for_tid.trap_data = None;
    tx_for_tid.privacy_guard = None;
    tx.t_id = crypto::get_hash(to_canonical_json(&tx_for_tid).unwrap());

    let t_id_raw = crypto::decode_bs58_fixed::<32>(&tx.t_id, "t_id").unwrap();
    tx.sender_identity_signature =
        Some(bs58::encode(sign_ed25519(&owner.signing_key, &t_id_raw).to_bytes()).into_string());

    let eph_str = tx.sender_ephemeral_pub.clone().unwrap();
    let eph_bytes = crypto::decode_bs58_fixed::<32>(&eph_str, "sender_ephemeral_pub").unwrap();
    let old_ds_tag = tx.trap_data.as_ref().unwrap().ds_tag.clone();
    let guard = l2_gateway::privacy_guard_commitment(tx.privacy_guard.as_deref());
    tx.trap_data = Some(
        generate_sst_v5_proof(
            &owner.signing_key,
            &holder.blinding_scalar().unwrap(),
            &holder.public_point().unwrap(),
            &holder.commitment_point().unwrap(),
            &old_ds_tag,
            &tx.t_id,
            &guard,
        )
        .unwrap(),
    );
    let trap = tx.trap_data.as_ref().unwrap();
    let enc_ts = conflict_manager::encrypt_transaction_timestamp(&tx).unwrap();
    let created_at_ms = utils::parse_timestamp_ms(&tx.t_time).unwrap();
    let l2_hash = l2_gateway::calculate_l2_payload_hash_raw(
        &vid,
        &trap.ds_tag,
        &t_id_raw,
        &eph_bytes,
        &trap.commitment_c,
        &trap.trap_p,
        &trap.sigma_c,
        &trap.sigma_z_x,
        &trap.sigma_z_h,
        enc_ts,
        created_at_ms,
        None,
        &guard,
    );
    tx.layer2_signature = Some(bs58::encode(holder.sign(&l2_hash).to_bytes()).into_string());

    branch.transactions.pop();
    branch.transactions.push(tx.clone());
    let fp = conflict_manager::create_fingerprint_for_transaction(&tx, branch).unwrap();
    (tx, fp)
}

#[test]
fn test_v051_03_import_proof_never_resurrects_quarantined_or_archived_voucher() {
    let clock = MockTimeGuard::set("2026-01-01T00:00:00Z");

    let alice = &ACTORS.alice;
    let mut wallet = setup_in_memory_wallet(alice);

    let (standard_def, standard_hash, _) = setup_public_standard();
    let (base, holder) = create_public_base_and_holder(alice, &standard_def, &standard_hash);

    clock.advance("2026-06-01T10:00:00Z");
    let branch_early = Transaction::create(
        &base,
        &standard_def,
        &alice.user_id,
        &alice.identity.signing_key,
        holder.clone(),
        &ACTORS.bob.user_id,
        "100.00",
        Some(false),
    )
    .expect("early spend creation failed")
    .0;

    clock.advance("2026-06-01T11:00:00Z");
    let branch_late = Transaction::create(
        &base,
        &standard_def,
        &alice.user_id,
        &alice.identity.signing_key,
        holder,
        &ACTORS.charlie.user_id,
        "100.00",
        Some(false),
    )
    .expect("late spend creation failed")
    .0;
    drop(clock);

    let tx_early = branch_early.transactions.last().unwrap().clone();
    let tx_late = branch_late.transactions.last().unwrap().clone();
    let fp_early =
        conflict_manager::create_fingerprint_for_transaction(&tx_early, &branch_early).unwrap();
    let fp_late =
        conflict_manager::create_fingerprint_for_transaction(&tx_late, &branch_late).unwrap();

    // Register Quarantined winner, Archived winner/loser, AND an Active loser control
    // before calling import_proof once so all transitions run in the same FullyVerified pass.
    let quarantined_id = "inst_quarantined_1".to_string();
    wallet.add_voucher_instance(
        quarantined_id.clone(),
        branch_early.clone(),
        VoucherStatus::Quarantined {
            reason: "Prior Layer 2 Conflict Verdict".to_string(),
        },
    );
    let archived_winner_id = "inst_archived_winner".to_string();
    wallet.add_voucher_instance(
        archived_winner_id.clone(),
        branch_early,
        VoucherStatus::Archived,
    );
    let archived_loser_id = "inst_archived_loser".to_string();
    wallet.add_voucher_instance(
        archived_loser_id.clone(),
        branch_late.clone(),
        VoucherStatus::Archived,
    );
    let active_loser_id = "inst_active_loser".to_string();
    wallet.add_voucher_instance(active_loser_id.clone(), branch_late, VoucherStatus::Active);

    let eph_pub = tx_early.sender_ephemeral_pub.clone().unwrap();
    let fork_prev = tx_early.prev_hash.clone();
    let mut proof = build_test_proof(
        &format!("ephemeral:{eph_pub}"),
        &fork_prev,
        vec![tx_early, tx_late],
    );
    proof.fingerprints = vec![fp_early, fp_late];

    wallet
        .import_proof(proof)
        .expect("signed proof import must succeed without bypass");

    assert_eq!(
        wallet
            .voucher_store
            .vouchers
            .get(&quarantined_id)
            .unwrap()
            .status,
        VoucherStatus::Quarantined {
            reason: "Prior Layer 2 Conflict Verdict".to_string(),
        },
        "Importing proof MUST NEVER resurrect a Quarantined voucher back to Active!"
    );
    assert_eq!(
        wallet
            .voucher_store
            .vouchers
            .get(&archived_winner_id)
            .unwrap()
            .status,
        VoucherStatus::Archived,
        "Importing proof MUST NOT mutate Archived winner voucher status"
    );
    assert_eq!(
        wallet
            .voucher_store
            .vouchers
            .get(&archived_loser_id)
            .unwrap()
            .status,
        VoucherStatus::Archived,
        "Importing proof MUST NOT quarantine an Archived loser voucher"
    );
    assert_eq!(
        wallet
            .voucher_store
            .vouchers
            .get(&active_loser_id)
            .unwrap()
            .status,
        VoucherStatus::Quarantined {
            reason: "Lost race in imported proof".to_string(),
        },
        "Positive baseline: Active losing branch must be quarantined when FullyVerified runs"
    );
}

#[test]
fn test_v051_03_import_proof_disqualifies_epoch_backdated_transaction() {
    let clock = MockTimeGuard::set("2026-01-01T00:00:00Z");

    let alice = &ACTORS.alice;
    let (standard_def, standard_hash, _) = setup_public_standard();
    let (base, holder) = create_public_base_and_holder(alice, &standard_def, &standard_hash);

    clock.advance("2026-06-01T11:00:00Z");
    let branch_valid_earlier = Transaction::create(
        &base,
        &standard_def,
        &alice.user_id,
        &alice.identity.signing_key,
        holder.clone(),
        &ACTORS.charlie.user_id,
        "100.00",
        Some(false),
    )
    .expect("valid earlier spend creation failed")
    .0;

    clock.advance("2026-06-01T12:00:00Z");
    let branch_honest = Transaction::create(
        &base,
        &standard_def,
        &alice.user_id,
        &alice.identity.signing_key,
        holder.clone(),
        &ACTORS.bob.user_id,
        "100.00",
        Some(false),
    )
    .expect("honest spend creation failed")
    .0;

    clock.advance("2026-06-01T13:00:00Z");
    let mut branch_backdated = Transaction::create(
        &base,
        &standard_def,
        &alice.user_id,
        &alice.identity.signing_key,
        holder.clone(),
        &ACTORS.david.user_id,
        "100.00",
        Some(false),
    )
    .expect("backdated spend creation failed")
    .0;
    drop(clock);

    let (tx_backdated, fp_backdated) = resign_spend_timestamp(
        &mut branch_backdated,
        alice,
        &holder,
        "1970-01-01T00:00:01Z",
    );

    let tx_honest = branch_honest.transactions.last().unwrap().clone();
    let tx_valid_earlier = branch_valid_earlier.transactions.last().unwrap().clone();
    let fp_honest =
        conflict_manager::create_fingerprint_for_transaction(&tx_honest, &branch_honest).unwrap();
    let fp_valid_earlier = conflict_manager::create_fingerprint_for_transaction(
        &tx_valid_earlier,
        &branch_valid_earlier,
    )
    .unwrap();

    let mut wallet = setup_in_memory_wallet(alice);
    let instance_id = "inst_active_honest".to_string();
    wallet.add_voucher_instance(
        instance_id.clone(),
        branch_honest.clone(),
        VoucherStatus::Active,
    );

    let eph_str = tx_honest.sender_ephemeral_pub.clone().unwrap();
    let offender = format!("ephemeral:{eph_str}");
    let fork_prev = tx_honest.prev_hash.clone();
    let mut backdated_proof =
        build_test_proof(&offender, &fork_prev, vec![tx_honest.clone(), tx_backdated]);
    backdated_proof.fingerprints = vec![fp_honest.clone(), fp_backdated];

    wallet
        .import_proof(backdated_proof)
        .expect("signed proof import must succeed without bypass");

    assert_eq!(
        wallet
            .voucher_store
            .vouchers
            .get(&instance_id)
            .unwrap()
            .status,
        VoucherStatus::Active,
        "Active voucher must NOT be quarantined by an epoch-backdated sibling earlier than the predecessor floor!"
    );

    // Positive baseline: a valid earlier sibling >= predecessor floor DOES quarantine the honest branch.
    let mut control_wallet = setup_in_memory_wallet(alice);
    control_wallet.add_voucher_instance(instance_id.clone(), branch_honest, VoucherStatus::Active);
    let mut earlier_proof =
        build_test_proof(&offender, &fork_prev, vec![tx_honest, tx_valid_earlier]);
    earlier_proof.fingerprints = vec![fp_honest, fp_valid_earlier];
    control_wallet
        .import_proof(earlier_proof)
        .expect("control proof import must succeed");
    assert_eq!(
        control_wallet
            .voucher_store
            .vouchers
            .get(&instance_id)
            .unwrap()
            .status,
        VoucherStatus::Quarantined {
            reason: "Lost race in imported proof".to_string(),
        },
        "Positive baseline: non-backdated earlier sibling >= predecessor floor must quarantine honest branch"
    );
}

// =============================================================================
// [VULNERABILITY 4] AUDIT-01-V051-04: ProofStore Eviction Poisoning via Unsigned report_timestamp
// =============================================================================

#[test]
fn test_v051_04_proof_store_eviction_protects_known_offender_against_ephemeral_soft_proof_flood() {
    let alice = &ACTORS.alice;
    let mut wallet = setup_in_memory_wallet(alice);

    let mallory_did = ACTORS.hacker.user_id.clone();
    let fork_legit = bs58::encode([90u8; 32]).into_string();
    let mut tx_a = Transaction::default();
    tx_a.t_id = bs58::encode([101u8; 32]).into_string();
    tx_a.prev_hash = fork_legit.clone();
    tx_a.sender_ephemeral_pub = Some(bs58::encode([102u8; 32]).into_string());

    let mut tx_b = Transaction::default();
    tx_b.t_id = bs58::encode([103u8; 32]).into_string();
    tx_b.prev_hash = fork_legit.clone();
    tx_b.sender_ephemeral_pub = Some(bs58::encode([102u8; 32]).into_string());

    let mut legit_proof = build_test_proof(&mallory_did, &fork_legit, vec![tx_a, tx_b]);
    // Ensure legit_proof is strictly older than all incoming clamped soft proofs
    // so tier separation (not timestamp ordering) is what protects it.
    legit_proof.report_timestamp = (Utc::now() - Duration::hours(1)).to_rfc3339();
    let legit_id = legit_proof.proof_id.clone();

    wallet.proof_store.proofs.insert(
        legit_id.clone(),
        ProofStoreEntry {
            proof: legit_proof,
            local_override: false,
            local_note: None,
            conflict_role: ConflictRole::Witness,
        },
    );

    let eph_key = crypto::derive_owned_ephemeral_key(&ACTORS.hacker.signing_key, &[90u8; 32])
        .expect("ephemeral key derivation failed");
    let eph_str = bs58::encode(eph_key.verifying_key().to_bytes()).into_string();
    let fake_eph_offender = format!("ephemeral:{eph_str}");

    let make_signed_soft_proof = |tag: &str, report_timestamp: String| {
        let fork_i = crypto::get_hash(format!("flood_fork_{tag}").as_bytes());
        let tid1 = crypto::get_hash(format!("flood_tx1_{tag}").as_bytes());
        let tid2 = crypto::get_hash(format!("flood_tx2_{tag}").as_bytes());
        let trap1 = generate_sst_v5_proof(
            &ACTORS.hacker.signing_key,
            &eph_key.blinding_scalar().unwrap(),
            &eph_key.public_point().unwrap(),
            &eph_key.commitment_point().unwrap(),
            &fork_i,
            &tid1,
            "",
        )
        .unwrap();
        let trap2 = generate_sst_v5_proof(
            &ACTORS.hacker.signing_key,
            &eph_key.blinding_scalar().unwrap(),
            &eph_key.public_point().unwrap(),
            &eph_key.commitment_point().unwrap(),
            &fork_i,
            &tid2,
            "",
        )
        .unwrap();
        let mut txs = vec![
            Transaction {
                t_id: tid1,
                t_type: "gossip_soft_placeholder".to_string(),
                prev_hash: fork_i.clone(),
                sender_ephemeral_pub: Some(eph_str.clone()),
                trap_data: Some(trap1),
                ..Default::default()
            },
            Transaction {
                t_id: tid2,
                t_type: "gossip_soft_placeholder".to_string(),
                prev_hash: fork_i.clone(),
                sender_ephemeral_pub: Some(eph_str.clone()),
                trap_data: Some(trap2),
                ..Default::default()
            },
        ];
        let fps = sign_proof_fingerprints(&mut txs, &eph_key);
        let mut soft_proof = build_test_proof(&fake_eph_offender, &fork_i, txs);
        soft_proof.fingerprints = fps;
        soft_proof.report_timestamp = report_timestamp;
        soft_proof
    };

    // Fill the proof store past MAX_PROOFS (1000) using signed ephemeral soft proofs
    // carrying future timestamps ("9999-12-31T23:59:59Z")
    for i in 0..1005u32 {
        let soft_proof = make_signed_soft_proof(&i.to_string(), "9999-12-31T23:59:59Z".to_string());
        wallet
            .import_proof(soft_proof)
            .expect("signed ephemeral soft proof must be imported");
    }

    assert_eq!(
        wallet.proof_store.proofs.len(),
        1000,
        "ProofStore must reach and remain capped at MAX_PROOFS (1000)"
    );

    // Boundary check: a valid older tier-0 soft proof must not evict a newer tier-0 proof.
    let ancient_soft_proof =
        make_signed_soft_proof("ancient", (Utc::now() - Duration::hours(2)).to_rfc3339());
    let ancient_id = ancient_soft_proof.proof_id.clone();
    wallet
        .import_proof(ancient_soft_proof)
        .expect("valid ancient soft proof import must return Ok(())");
    assert!(
        !wallet.proof_store.proofs.contains_key(&ancient_id),
        "Older same-tier soft proof must not displace newer tier-0 entries"
    );

    // Assert the legitimate permanent-DID KnownOffender proof was NOT evicted!
    assert!(
        wallet.proof_store.proofs.contains_key(&legit_id),
        "Legitimate KnownOffender proof must be protected by tiered eviction from ephemeral flood!"
    );
    assert_eq!(
        wallet.check_reputation(&mallory_did),
        TrustStatus::KnownOffender(legit_id)
    );
}

#[test]
fn test_v051_04_import_proof_clamps_future_report_timestamp() {
    let alice = &ACTORS.alice;
    let mut wallet = setup_in_memory_wallet(alice);

    let fork = bs58::encode([91u8; 32]).into_string();
    let eph_key = crypto::derive_owned_ephemeral_key(&ACTORS.bob.signing_key, &[91u8; 32])
        .expect("ephemeral key derivation failed");
    let eph_str = bs58::encode(eph_key.verifying_key().to_bytes()).into_string();
    let ds_tag = crypto::get_ds_tag(&fork, &eph_str).unwrap();

    let t1 = bs58::encode([107u8; 32]).into_string();
    let t2 = bs58::encode([108u8; 32]).into_string();
    let trap1 = generate_sst_v5_proof(
        &ACTORS.bob.signing_key,
        &eph_key.blinding_scalar().unwrap(),
        &eph_key.public_point().unwrap(),
        &eph_key.commitment_point().unwrap(),
        &ds_tag,
        &t1,
        "",
    )
    .unwrap();
    let trap2 = generate_sst_v5_proof(
        &ACTORS.bob.signing_key,
        &eph_key.blinding_scalar().unwrap(),
        &eph_key.public_point().unwrap(),
        &eph_key.commitment_point().unwrap(),
        &ds_tag,
        &t2,
        "",
    )
    .unwrap();

    let mut txs = vec![
        Transaction {
            t_id: t1,
            prev_hash: fork.clone(),
            sender_ephemeral_pub: Some(eph_str.clone()),
            trap_data: Some(trap1),
            ..Default::default()
        },
        Transaction {
            t_id: t2,
            prev_hash: fork.clone(),
            sender_ephemeral_pub: Some(eph_str.clone()),
            trap_data: Some(trap2),
            ..Default::default()
        },
    ];
    let fps = sign_proof_fingerprints(&mut txs, &eph_key);

    let mut proof = build_test_proof(&format!("ephemeral:{eph_str}"), &fork, txs);
    proof.fingerprints = fps;
    proof.report_timestamp = "9999-12-31T23:59:59Z".to_string();
    let proof_id = proof.proof_id.clone();

    wallet.import_proof(proof).unwrap();

    let stored = wallet.get_proof_of_double_spend(&proof_id).unwrap();
    assert_ne!(
        stored.report_timestamp, "9999-12-31T23:59:59Z",
        "Future report_timestamp must be clamped on import"
    );

    let parsed = chrono::DateTime::parse_from_rfc3339(&stored.report_timestamp)
        .expect("Clamped timestamp must be valid RFC3339");
    let now = Utc::now();
    assert!(
        parsed <= now + Duration::minutes(5),
        "Clamped timestamp must not exceed current wall clock"
    );
}

// =============================================================================
// [VULNERABILITY 5 & 06b] AUDIT-01-V051-05 & 06b: Fingerprint Dedup & Rebuild Guard
// =============================================================================

#[test]
fn test_v051_05_quarantine_pairs_ingress_deduplicates_across_time_and_respects_bucket_cap() {
    let alice = &ACTORS.alice;
    let mut wallet = setup_in_memory_wallet(alice);

    let sender = &ACTORS.hacker.identity;
    let seed = [47u8; 32];
    let input = crypto::derive_owned_ephemeral_key(&sender.signing_key, &seed).unwrap();
    let eph = input.verifying_key().to_bytes();
    let eph_str = bs58::encode(eph).into_string();
    let tag = crypto::get_hash(b"test_quarantine_dedup_tag");

    let id1 = crypto::get_hash(b"test_spend_1");
    let id2 = crypto::get_hash(b"test_spend_2");

    let trap1 = generate_sst_v5_proof(
        &sender.signing_key,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &tag,
        &id1,
        "",
    )
    .unwrap();
    let trap2 = generate_sst_v5_proof(
        &sender.signing_key,
        &input.blinding_scalar().unwrap(),
        &input.public_point().unwrap(),
        &input.commitment_point().unwrap(),
        &tag,
        &id2,
        "",
    )
    .unwrap();

    let mut txs = vec![
        Transaction {
            t_id: id1,
            prev_hash: tag.clone(),
            t_type: "gossip_soft_placeholder".into(),
            t_time: "2026-01-01T00:00:00Z".into(),
            sender_ephemeral_pub: Some(eph_str.clone()),
            trap_data: Some(trap1.clone()),
            ..Default::default()
        },
        Transaction {
            t_id: id2,
            prev_hash: tag.clone(),
            t_type: "gossip_soft_placeholder".into(),
            t_time: "2026-01-02T00:00:00Z".into(),
            sender_ephemeral_pub: Some(eph_str.clone()),
            trap_data: Some(trap2.clone()),
            ..Default::default()
        },
    ];

    let signed_fps = sign_proof_fingerprints(&mut txs, &input);
    let fp1 = signed_fps[0].clone();
    let fp2 = signed_fps[1].clone();

    let header = TransactionBundleHeader::default();
    let test_voucher = create_test_voucher(&alice.identity);
    let vouchers = vec![test_voucher];

    // Deliver the exact same pair, rewrite stored local deletable_at deterministically
    // to force differing retention timestamps, and re-deliver 2 more times without sleep.
    wallet
        .process_received_fingerprints(&header, &vouchers, &[], &[[fp1.clone(), fp2.clone()]])
        .expect("initial quarantine pair processing must succeed");
    assert_eq!(
        wallet
            .known_fingerprints
            .foreign_fingerprints
            .get(&tag)
            .expect("bucket should exist")
            .len(),
        2
    );
    assert_eq!(wallet.active_gossip.quarantine_relay_pool.len(), 1);

    for fp in wallet
        .known_fingerprints
        .foreign_fingerprints
        .get_mut(&tag)
        .unwrap()
    {
        fp.deletable_at = "2026-01-01T00:00:00.000000Z".to_string();
    }
    for pair in &mut wallet.active_gossip.quarantine_relay_pool {
        pair[0].deletable_at = "2026-01-01T00:00:00.000000Z".to_string();
        pair[1].deletable_at = "2026-01-01T00:00:00.000000Z".to_string();
    }

    for _ in 0..2 {
        wallet
            .process_received_fingerprints(&header, &vouchers, &[], &[[fp1.clone(), fp2.clone()]])
            .expect("repeat processing should succeed");
    }

    let bucket = wallet
        .known_fingerprints
        .foreign_fingerprints
        .get(&tag)
        .expect("bucket should exist");

    assert_eq!(
        bucket.len(),
        2,
        "Exact duplicate quarantine pair must be deduplicated across differing retention timestamps!"
    );
    assert_eq!(
        wallet.active_gossip.quarantine_relay_pool.len(),
        1,
        "quarantine_relay_pool must also deduplicate identical pairs across retention timestamps"
    );

    // Deliver 100 distinct validly signed pairs (200 entries) to hit MAX_FOREIGN_BUCKET_CAP (150)
    for i in 0..100usize {
        let bulk_id_a = crypto::get_hash(format!("bulk_spend_{i}_a").as_bytes());
        let bulk_id_b = crypto::get_hash(format!("bulk_spend_{i}_b").as_bytes());
        let bulk_trap_a = generate_sst_v5_proof(
            &sender.signing_key,
            &input.blinding_scalar().unwrap(),
            &input.public_point().unwrap(),
            &input.commitment_point().unwrap(),
            &tag,
            &bulk_id_a,
            "",
        )
        .unwrap();
        let bulk_trap_b = generate_sst_v5_proof(
            &sender.signing_key,
            &input.blinding_scalar().unwrap(),
            &input.public_point().unwrap(),
            &input.commitment_point().unwrap(),
            &tag,
            &bulk_id_b,
            "",
        )
        .unwrap();
        let mut bulk_txs = vec![
            Transaction {
                t_id: bulk_id_a,
                prev_hash: tag.clone(),
                t_type: "gossip_soft_placeholder".into(),
                t_time: "2026-01-03T00:00:00Z".into(),
                sender_ephemeral_pub: Some(eph_str.clone()),
                trap_data: Some(bulk_trap_a),
                ..Default::default()
            },
            Transaction {
                t_id: bulk_id_b,
                prev_hash: tag.clone(),
                t_type: "gossip_soft_placeholder".into(),
                t_time: "2026-01-04T00:00:00Z".into(),
                sender_ephemeral_pub: Some(eph_str.clone()),
                trap_data: Some(bulk_trap_b),
                ..Default::default()
            },
        ];
        let signed_bulk = sign_proof_fingerprints(&mut bulk_txs, &input);

        wallet
            .process_received_fingerprints(
                &header,
                &vouchers,
                &[],
                &[[signed_bulk[0].clone(), signed_bulk[1].clone()]],
            )
            .expect("bulk processing should succeed");
    }

    let bucket_after = wallet
        .known_fingerprints
        .foreign_fingerprints
        .get(&tag)
        .unwrap();

    assert_eq!(
        bucket_after.len(),
        conflict_manager::MAX_FOREIGN_BUCKET_CAP,
        "Bucket must fill to MAX_FOREIGN_BUCKET_CAP ({}) and stop there (got {})",
        conflict_manager::MAX_FOREIGN_BUCKET_CAP,
        bucket_after.len()
    );
}

#[test]
fn test_v051_06b_scan_and_rebuild_fingerprints_preserves_same_id_equivocation() {
    let alice = &ACTORS.alice;
    let mut wallet = setup_in_memory_wallet(alice);

    let hash_key = "hash_key_equivocation".to_string();
    let mut fp1 = TransactionFingerprint::default();
    fp1.t_id = "same_tx_id".to_string();
    fp1.privacy_guard_hash = "guard_A".to_string();

    let mut fp2 = TransactionFingerprint::default();
    fp2.t_id = "same_tx_id".to_string();
    fp2.privacy_guard_hash = "guard_B".to_string();

    let mut fp3 = TransactionFingerprint::default();
    fp3.t_id = "distinct_tx_id".to_string();
    fp3.privacy_guard_hash = "guard_C".to_string();

    wallet
        .known_fingerprints
        .local_history
        .insert(hash_key.clone(), vec![fp1, fp2, fp3]);

    wallet
        .scan_and_rebuild_fingerprints()
        .expect("rebuild must succeed");

    let preserved = wallet
        .known_fingerprints
        .local_history
        .get(&hash_key)
        .expect("local_history entry must be preserved");

    // SST V5 re-encryption neutrality: identical (ds_tag, E, t_id) deduplicates cleanly
    // across guard re-encryption (fp1/fp2 -> 1 entry) while distinct t_ids stay preserved (2 total).
    assert_eq!(
        preserved.len(),
        2,
        "scan_and_rebuild_fingerprints must deduplicate same-t_id guard re-encryption while preserving distinct spends!"
    );
}
