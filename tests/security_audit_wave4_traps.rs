//! # Security Audit Wave 4 — Module 01 Trap/Conflict Re-Audit (Fail-First)
//!
//! Fail-first reproduction tests for Wave-4 hypotheses WH4-01-201..203
//! against the post-Wave-3 baseline (branch `live`). Each test asserts the
//! SECURE required behavior (Soll-Verhalten); on unpatched code every test
//! MUST fail, proving the vulnerability. On fix, each test turns green and
//! becomes a permanent regression shield.
//!
//! ## Standardized Finding Metadata
//!
//! ### AUDIT-W4-TRAP-201 — Import boundary accepts fabricated evidence for
//! `ephemeral:`/anonymous soft proofs (no cryptographic evidence verification)
//! * **Finding-ID:** AUDIT-W4-TRAP-201 (Wave-4 hypothesis WH4-01-201)
//! * **Severity:** HIGH
//! * **CWE:** CWE-347 (Improper Verification of Cryptographic Signature) /
//!   CWE-345 (Insufficient Verification of Data Authenticity)
//! * **Target:** `src/wallet/conflict_handler.rs::import_proof` (~440–491,
//!   Gate 3b/4 + `VerificationOutcome::NoLocalContext`) in interaction with
//!   `src/services/conflict_manager.rs::verify_proof_structure`
//!   (~557–585, `gossip_soft_placeholder` shape-only branch)
//! * **Threat Model:** Gate 3b re-verifies SST shards ONLY when `offender_id`
//!   parses as a did:key. The sibling attribution class
//!   `ephemeral:<sender_ephemeral_pub>` (the canonical offender identifier for
//!   ALL gossip soft proofs) and `anonymous` skip every cryptographic gate.
//!   Without local voucher context Gate 4 is skipped entirely. An attacker
//!   takes a victim's publicly gossiped ephemeral key, fabricates two
//!   structurally consistent `gossip_soft_placeholder` transactions with
//!   garbage shards, self-signs the reporter signature and injects a
//!   persistent fraud record naming `ephemeral:E_victim`.
//! * **Impact:** Persistent defamatory proof-store entry + reputation flip to
//!   `TrustStatus::KnownOffender` (exact string match,
//!   `src/wallet/queries.rs::check_reputation`) on every importing peer —
//!   framing without any verifiable evidence binding the claimed spender key
//!   to the embedded transactions.
//! * **Root Cause:** The legitimacy source of an ephemeral claim (verified
//!   layer2_signature at gossip ingress) is not re-established at the trust
//!   boundary that grants persistence and reputation weight; no evidence-
//!   authenticity requirement exists for non-did:key offender claims.
//! * **Remediation Strategy:** Reject any imported proof whose `ephemeral:`
//!   offender claim is not backed by per-transaction V3 evidence verifying
//!   under the claimed ephemeral key (or, minimum, persist it stripped of all
//!   offender linkage so reputation stays untouched).
//! * **Test Semantics:** Fail-first. Asserts the secure invariant:
//!   `import_proof` rejects the forged claim OR the record is stored without
//!   any offender linkage (`check_reputation` stays clean). On unpatched code
//!   the import succeeds and reputation flips to KnownOffender.
//!
//! ### AUDIT-W4-TRAP-202 — Genesis/init transactions accept arbitrary
//! `trap_data` — authenticated spend-claim masquerade under attacker-chosen
//! DS-Tags
//! * **Finding-ID:** AUDIT-W4-TRAP-202 (Wave-4 hypothesis WH4-01-202)
//! * **Severity:** MEDIUM
//! * **CWE:** CWE-20 (Improper Input Validation) / CWE-349
//! * **Target:** `src/services/voucher_validation/chain.rs` (~164 `.skip(1)`
//!   loop scoping; trap block ~310–367 runs ONLY for non-init txs) feeding
//!   `src/services/conflict_manager.rs::create_fingerprint_for_transaction`
//!   (~77–123, trusts `trap.ds_tag` blindly whenever `trap_data.is_some()`)
//! * **Threat Model:** Any voucher author embeds
//!   `TrapData { ds_tag: D_attacker, well-formed SST shards }` into the INIT
//!   transaction. Chain validation never inspects init trap content (the
//!   shard-structure firewall and the ds_tag input-binding check live inside
//!   the `.skip(1)` loop). The resulting fingerprint is classified
//!   spend-typed (`is_init_fingerprint == false` because shards != "none"),
//!   inherits the attacker-chosen ds_tag and enters the detection pipeline /
//!   local history buckets as authenticated junk spend claims.
//! * **Impact:** Detection-grade noise minted at will: persistent junk
//!   conflicts, soft-proof creation, UI/event pollution and foreign-store
//!   occupancy on every peer lacking local context for D_attacker.
//! * **Root Cause:** The skip(1) scoping leaves the init row outside both the
//!   shard-structure firewall (HMSEC-SA04-09) and the ds_tag context-binding
//!   check; fingerprint creation trusts `trap.ds_tag` unconditionally.
//! * **Remediation Strategy:** Either reject trap-bearing init transactions
//!   during chain validation, or classify fingerprints of init transactions
//!   as init/no-trap regardless of embedded trap content so they cannot enter
//!   the gossip/detection pipeline.
//! * **Test Semantics:** Fail-first. A minimal valid voucher whose init tx
//!   carries genuine SST shards under an attacker-chosen ds_tag must EITHER
//!   fail chain validation OR produce an init-classified fingerprint.
//!   On unpatched code validation passes and the fingerprint is spend-typed.
//!
//! ### AUDIT-W4-TRAP-203 — Unbounded foreign fingerprint buckets: quadratic
//! SST extraction work and unbounded authenticated junk storage
//! * **Finding-ID:** AUDIT-W4-TRAP-203 (Wave-4 hypothesis WH4-01-203)
//! * **Severity:** MEDIUM
//! * **CWE:** CWE-770 (Allocation of Resources Without Limits) / CWE-407
//! * **Target:** `src/services/conflict_manager.rs::import_foreign_fingerprints`
//!   (~848–892, no per-bucket/global admission cap) feeding
//!   `src/wallet/conflict_handler.rs::verify_and_create_proof` (O(n²)
//!   pairwise `extract_sst_identity`)
//! * **Threat Model:** Fingerprints are self-authenticating by design; for
//!   ds_tags WITHOUT local input context the storage-time gate admits
//!   anything the attacker signs with their own keys. Outbound gossip is
//!   capped (`MAX_FINGERPRINTS_TO_SEND = 150`), inbound admission has NO
//!   symmetric limit. An attacker gossips N validly signed fingerprints
//!   sharing one attacker-chosen ds_tag; every receiving wallet stores all of
//!   them for uniform retention and later runs O(N²) shard-pair parse
//!   attempts inside synchronous wallet code.
//! * **Impact:** Cheap authenticated gossip channel converted into persistent
//!   CPU/memory amplification DoS against offline-first devices.
//! * **Root Cause:** Missing resource-bounded adversarial ingestion bound —
//!   no cap exists between the signature gate and the store.
//! * **Remediation Strategy:** Enforce a bounded admission cap per bucket /
//!   global foreign store size at ingress (cap value = design decision).
//! * **Test Semantics:** Fail-first, STATE-based (no wall-clock assertions):
//!   2000 hand-signed fingerprints under one ds_tag must NOT all be admitted.
//!   The proposed symmetric bound mirrors the outbound cap (150). On
//!   unpatched code `accepted == bucket_len == 2000`, which is itself the
//!   proof of the missing cap.

use ed25519_dalek::SigningKey;
use human_money_core::NewVoucherData;
use human_money_core::error::{ValidationError, VoucherCoreError, WalletError};
use human_money_core::models::conflict::{ProofOfDoubleSpend, TransactionFingerprint, TrustStatus};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{TrapData, ValueDefinition};
use human_money_core::services::conflict_manager::{
    create_fingerprint_for_transaction, derive_proof_id, import_foreign_fingerprints,
    is_init_fingerprint,
};
use human_money_core::services::crypto::identity::get_prefix_from_user_id;
use human_money_core::services::crypto::keys::{
    derive_ephemeral_key_pair, derive_stealth_secret_and_commitment,
};
use human_money_core::services::crypto::sign_ed25519;
use human_money_core::services::l2_gateway::calculate_l2_payload_hash_raw;
use human_money_core::services::trap_manager::generate_sst_v5_proof;
use human_money_core::services::voucher_validation::validate_voucher_against_standard;
use human_money_core::test_utils::{ACTORS, create_test_wallet};
use rand::RngCore;

/// Proposed inbound admission bound, symmetric to the existing outbound cap
/// `MAX_FINGERPRINTS_TO_SEND = 150`
/// (src/wallet/conflict_handler.rs::select_fingerprints_for_bundle).
/// The concrete value is a design decision; SOME hard bound must exist.
const PROPOSED_INBOUND_BUCKET_CAP: usize = 150;

fn fresh_key() -> SigningKey {
    let mut sk = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut sk);
    SigningKey::from_bytes(&sk)
}

fn random_b58_32() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    bs58::encode(buf).into_string()
}

//==============================================================================
// AUDIT-W4-TRAP-201 (WH4-01-201, HIGH): fabricated `ephemeral:` soft-proof
// claims must not gain persistent offender linkage at the import boundary
//==============================================================================

#[test]
fn wh4_01_201_import_rejects_unverified_ephemeral_offender_claims() {
    let (mut wallet, _identity) =
        create_test_wallet("wave4-201", "w4-201".to_string()).expect("fresh witness wallet");

    // Victim ephemeral key: public data present in every spend fingerprint.
    let victim_eph = fresh_key();
    let victim_eph_b58 = bs58::encode(victim_eph.verifying_key().to_bytes()).into_string();
    let offender_claim = format!("ephemeral:{}", victim_eph_b58);

    // Attacker-chosen collision tag; the fork point proxy convention for
    // gossip soft proofs is fork_point_prev_hash == ds_tag.
    let ds_tag = random_b58_32();
    let attacker = &ACTORS.hacker.identity;

    // Two structurally consistent gossip_soft_placeholder transactions with
    // garbage (never-signed) SST shards attributed to the victim's key.
    let forge_shard = || {
        let mut r = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut r);
        let mut s = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut s);
        (bs58::encode(r).into_string(), bs58::encode(s).into_string())
    };
    let make_tx = |t_id: String| {
        let (_trap_r, _trap_s) = forge_shard();
        let mut tx = human_money_core::models::voucher::Transaction::default();
        tx.t_type = "gossip_soft_placeholder".to_string();
        tx.t_id = t_id;
        tx.prev_hash = ds_tag.clone();
        tx.sender_ephemeral_pub = Some(victim_eph_b58.clone());
        tx.t_time = "2026-08-26T12:00:00Z".to_string();
        tx.amount = "0.00 (Gossip)".to_string();
        tx.trap_data = Some(TrapData {
            ds_tag: ds_tag.clone(),
            commitment_c: random_b58_32(),
            trap_p: random_b58_32(),
            sigma_c: random_b58_32(),
            sigma_z_x: random_b58_32(),
            sigma_z_h: random_b58_32(),
        });
        tx
    };
    let conflicting_transactions = vec![make_tx(random_b58_32()), make_tx(random_b58_32())];

    // Reporter authentication is genuinely signed BY THE ATTACKER — every
    // structural/reporter gate passes; only evidence-authenticity is missing.
    let proof_id = derive_proof_id(&offender_claim, &ds_tag).expect("proof_id");
    let reporter_sig = sign_ed25519(&attacker.signing_key, proof_id.as_bytes());

    let forged = ProofOfDoubleSpend {
        fingerprints: Vec::new(),
        relay_evidence: None,
        proof_id,
        offender_id: offender_claim.clone(),
        fork_point_prev_hash: ds_tag.clone(),
        ds_tag,
        conflicting_transactions,
        deletable_at: "2099-01-01T00:00:00Z".to_string(),
        reporter_id: attacker.user_id.clone(),
        report_timestamp: chrono::Utc::now().to_rfc3339(),
        reporter_signature: bs58::encode(reporter_sig.to_bytes()).into_string(),
        affected_voucher_name: None,
        voucher_standard_uuid: None,
        resolutions: None,
        non_redeemable_test_voucher: false,
    };

    let import_result = wallet.import_proof(forged);
    let reputation = wallet.check_reputation(&offender_claim);

    // SECURE INVARIANT (Soll-Verhalten): the forged proof MUST be rejected at
    // Security Gate 3c (`MissingLayer2Signature`), leaving reputation `Clean`
    // and zero persisted conflicts.
    match import_result {
        Err(VoucherCoreError::Wallet(WalletError::MissingLayer2Signature)) => {}
        other => panic!(
            "AUDIT-W4-TRAP-201: expected WalletError::MissingLayer2Signature for fabricated `ephemeral:` claim, got: {:?}",
            other
        ),
    }
    assert!(
        matches!(reputation, TrustStatus::Clean),
        "expected TrustStatus::Clean after rejected import, got: {:?}",
        reputation
    );
    assert!(
        wallet.list_conflicts().is_empty(),
        "rejected import must leave zero persisted conflicts"
    );
}

//==============================================================================
// AUDIT-W4-TRAP-202 (WH4-01-202, MEDIUM): trap-bearing INIT transactions must
// not yield spend-typed fingerprints under attacker-chosen DS-Tags
//==============================================================================

#[test]
fn wh4_01_202_trap_bearing_init_must_not_classify_as_spend_claim() {
    let (standard_def, standard_hash) = &*human_money_core::test_utils::REGULAR_TEST_STANDARD;

    // Minimal honest voucher (init-only), authored by the attacker.
    let mut voucher = human_money_core::models::voucher::Voucher::create_with_key(
        NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "100".to_string(),
                ..Default::default()
            },
            creator_profile: PublicProfile {
                id: Some(ACTORS.alice.user_id.clone()),
                ..Default::default()
            },
            validity_duration: Some("P4Y".to_string()),
            ..Default::default()
        },
        standard_def,
        standard_hash,
        &ACTORS.alice.identity.signing_key,
    )
    .expect("voucher creation");
    validate_voucher_against_standard(&voucher, standard_def)
        .expect("untampered init voucher baseline must pass");

    // Re-derive the genesis lock key exactly like creation.rs does, so the
    // mutated init transaction stays cryptographically consistent.
    let nonce_bytes = bs58::decode(&voucher.voucher_nonce)
        .into_vec()
        .expect("nonce b58");
    let creator_prefix = get_prefix_from_user_id(&ACTORS.alice.user_id);
    let (genesis_sk, _) = derive_ephemeral_key_pair(
        &ACTORS.alice.identity.signing_key,
        &nonce_bytes,
        "genesis",
        creator_prefix,
    )
    .expect("genesis key derivation");

    // Attack: embed genuine (well-formed) SST shards under an ATTACKER-chosen
    // ds_tag into the INIT transaction. The t_id preimage excludes trap_data,
    // so the recomputed t_id stays stable; only the V3 layer2_signature is
    // renewed (challenge tag = t_id for init, shards bound verbatim).
    let attacker_ds_tag = random_b58_32();
    let throwaway = fresh_key();
    let (_, h, e_pt, c_pt, _) =
        derive_stealth_secret_and_commitment(&throwaway, &[0x11u8; 32]).expect("stealth");
    let init_t_id = voucher.transactions[0].t_id.clone();
    let trap = generate_sst_v5_proof(
        &throwaway,
        &h,
        &e_pt,
        &c_pt,
        &attacker_ds_tag,
        &init_t_id,
        "",
    )
    .expect("genuine V5 trap");
    voucher.transactions[0].trap_data = Some(trap);

    let resigned = human_money_core::test_utils::resign_transaction_ext(
        voucher.transactions[0].clone(),
        &ACTORS.alice.identity.signing_key,
        "",
        Some(&genesis_sk),
    );
    assert_eq!(
        resigned.t_id, init_t_id,
        "precondition: t_id preimage excludes trap_data"
    );
    voucher.transactions[0] = resigned;

    // Defense-in-depth invariant: BOTH chain validation rejects trap-bearing
    // init transactions AND fingerprint derivation forces init classification.
    match validate_voucher_against_standard(&voucher, standard_def) {
        Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
            if msg.contains("must not carry trap_data") => {}
        other => panic!(
            "AUDIT-W4-TRAP-202: expected InvalidTransaction rejecting non-trivial init trap_data, got: {:?}",
            other
        ),
    }
    let fingerprint = create_fingerprint_for_transaction(&voucher.transactions[0], &voucher)
        .expect("fingerprint creation for init tx");
    assert!(
        is_init_fingerprint(&fingerprint),
        "AUDIT-W4-TRAP-202: init transaction fingerprint must always classify as init (got ds_tag='{}')",
        fingerprint.ds_tag
    );
}

//==============================================================================
// AUDIT-W4-TRAP-203 (WH4-01-203, MEDIUM): foreign fingerprint ingress must be
// capacity-bounded (state-based proof, no wall-clock assertions)
//==============================================================================

#[test]
fn wh4_01_203_foreign_ingress_admission_must_be_capacity_bounded() {
    const N: usize = 500;

    let (mut wallet, _identity) =
        create_test_wallet("wave4-203", "w4-203".to_string()).expect("fresh receiving wallet");

    // Attacker hand-signs N well-formed fingerprints sharing ONE
    // attacker-chosen ds_tag with distinct t_ids and valid-format-but-
    // unrelated shards. Each entry passes the V3 ingress signature gate
    // (signing via the library's own V3 fixture signer so the test stays
    // independent of the digest's internal field layout).
    let ds_tag = random_b58_32();
    let signer_sk = fresh_key();
    let (_, h, e_pt, c_pt, _) =
        derive_stealth_secret_and_commitment(&signer_sk, &[0x22u8; 32]).expect("stealth");
    let eph_key = human_money_core::services::crypto::EphemeralKey::from_stealth_components(
        human_money_core::services::crypto::get_secret_scalar(&signer_sk) + *h,
        *h,
        e_pt,
        c_pt,
        [0x22u8; 32],
    )
    .expect("ephemeral key");
    let eph_bytes = e_pt.compress().to_bytes();
    let eph_b58 = bs58::encode(eph_bytes).into_string();

    let mut fps = Vec::with_capacity(N);
    for i in 0..N {
        // Distinct t_ids guaranteed via counter prefix.
        let mut t_id_bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut t_id_bytes);
        t_id_bytes[..8].copy_from_slice(&(i as u64).to_le_bytes());
        let t_id = bs58::encode(t_id_bytes).into_string();

        let trap = generate_sst_v5_proof(&signer_sk, &h, &e_pt, &c_pt, &ds_tag, &t_id, "")
            .expect("v5 trap");
        let enc_ts = 0xdead_beef_u128 + i as u128;
        let payload = calculate_l2_payload_hash_raw(
            "none",
            &ds_tag,
            &t_id_bytes,
            &eph_bytes,
            &trap.commitment_c,
            &trap.trap_p,
            &trap.sigma_c,
            &trap.sigma_z_x,
            &trap.sigma_z_h,
            enc_ts,
            0,
            None,
            "",
        );
        let sig = eph_key.sign(&payload);
        let fp = TransactionFingerprint {
            ds_tag: ds_tag.clone(),
            t_id,
            commitment_c: trap.commitment_c,
            trap_p: trap.trap_p,
            sigma_c: trap.sigma_c,
            sigma_z_x: trap.sigma_z_x,
            sigma_z_h: trap.sigma_z_h,
            encrypted_timestamp: enc_ts,
            sender_ephemeral_pub: eph_b58.clone(),
            layer2_signature: bs58::encode(sig.to_bytes()).into_string(),
            deletable_at: "2099-01-01T00:00:00Z".to_string(),
            layer2_voucher_id: "none".to_string(),
            privacy_guard_hash: String::new(),
            created_at_ms: 0,
        };
        fps.push(fp);
    }

    // Fixture precondition (guards against vacuous passes): every crafted
    // entry must GENUINELY pass the V3 ingress signature gate BEFORE the
    // import. Otherwise a rejection at the gate — not a cap — would satisfy
    // the SOLL assertion below.
    assert!(
        human_money_core::services::conflict_manager::verify_fingerprint_signature(&fps[0])
            && human_money_core::services::conflict_manager::verify_fingerprint_signature(
                &fps[N - 1]
            ),
        "AUDIT-W4-TRAP-203 fixture broken: crafted fingerprints do not carry \
         valid V3 ingress signatures"
    );

    // Gossip-style transport blob keyed by the attacker-chosen bucket.
    let blob = serde_json::to_vec(&std::collections::HashMap::from([(ds_tag.clone(), fps)]))
        .expect("serialize export blob");

    let accepted = import_foreign_fingerprints(&mut wallet.known_fingerprints, &blob)
        .expect("import must not error");
    let bucket_len = wallet
        .known_fingerprints
        .foreign_fingerprints
        .get(&ds_tag)
        .map(Vec::len)
        .unwrap_or(0);

    assert_eq!(
        accepted, PROPOSED_INBOUND_BUCKET_CAP,
        "AUDIT-W4-TRAP-203: expected exact capped admission of {} entries, got {} (bucket_len={})",
        PROPOSED_INBOUND_BUCKET_CAP, accepted, bucket_len
    );
    assert_eq!(
        bucket_len, PROPOSED_INBOUND_BUCKET_CAP,
        "AUDIT-W4-TRAP-203: bucket '{}' length mismatch after capped admission",
        ds_tag
    );
}
