//! Protocol, wire-rule, L2 binding, and Baustein A invariant tests for SST V5.
//!
//! Each test isolates a single invariant with a positive baseline and exact error matching.

use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, scalar::Scalar};
use ed25519_dalek::{Signer, SigningKey};
use human_money_core::MnemonicLanguage;
use human_money_core::app_service::AppService;
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::conflict::{ProofOfDoubleSpend, RelayEvidenceEnvelope};
use human_money_core::models::layer2_api::{AnchorManifest, GenesisTicket};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::signature::DetachedSignature;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition, Voucher};
use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;
use human_money_core::services::conflict_manager::{
    create_fingerprint_for_transaction, derive_proof_id, encrypt_transaction_timestamp,
};
use human_money_core::services::crypto::{
    EphemeralKey, decode_bs58_fixed, derive_ed25519_keypair, derive_owned_ephemeral_key, get_hash,
};
use human_money_core::services::l2_causality::create_output_proof;
use human_money_core::services::l2_gateway::{
    self, calculate_l2_payload_hash_raw, extract_layer2_voucher_id, privacy_guard_commitment,
    verify_competing_entry_and_build_fingerprint, verify_lock_entry_proof,
};
use human_money_core::services::utils::{parse_timestamp_ms, to_canonical_json};
use human_money_core::services::voucher_validation::verify_transactions;
use human_money_core::set_signature_bypass;
use human_money_core::test_utils::{
    ACTORS, REGULAR_TEST_STANDARD, REGULAR_TEST_STANDARD_TOML, create_guarantor_signature_data,
    create_test_bundle, derive_holder_key, setup_in_memory_wallet,
};
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use humoco_proto::{
    AnchorAuthority, NominatedBy, ServerEntry, derive_anchor_mig_seed, encode_quarter,
};
use std::collections::HashMap;
use tempfile::TempDir;

fn standards_toml_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    map.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD_TOML.clone(),
    );
    map
}

fn standards_def_map() -> HashMap<String, VoucherStandardDefinition> {
    let mut map = HashMap::new();
    map.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD.0.clone(),
    );
    map
}

fn mint_alice_voucher(layer2_anchor: Option<[u8; 32]>) -> Voucher {
    set_signature_bypass(false);
    let (standard, standard_hash) = &*REGULAR_TEST_STANDARD;
    let alice = &ACTORS.alice.identity;
    let data = NewVoucherData {
        creator_profile: PublicProfile {
            id: Some(alice.user_id.clone()),
            first_name: Some("Alice".to_string()),
            ..Default::default()
        },
        nominal_value: ValueDefinition {
            unit: standard.immutable.blueprint.unit.clone(),
            amount: "100.00".to_string(),
            abbreviation: Some(standard.display_abbreviation().to_string()),
            description: None,
        },
        validity_duration: Some("P2Y".to_string()),
        layer2_anchor,
        ..Default::default()
    };
    Voucher::create_with_key(data, standard, standard_hash, &alice.signing_key)
        .expect("mint alice voucher")
}

fn mint_anchored_voucher_with_guarantor(anchor_id: [u8; 32]) -> Voucher {
    let (standard, standard_hash) = &*REGULAR_TEST_STANDARD;
    let mut voucher = mint_alice_voucher(Some(anchor_id));
    let init_t_id = voucher.transactions[0].t_id.clone();
    let g1 = &ACTORS.guarantor1.identity;
    let sig_data = create_guarantor_signature_data(g1, "1", &voucher.voucher_id);
    let details = match &sig_data {
        DetachedSignature::Signature(s) => s.details.clone(),
    };
    let DetachedSignature::Signature(signed_g) = sig_data
        .complete_and_sign(g1, details, &voucher.voucher_id, &init_t_id)
        .expect("sign guarantor");
    voucher.signatures.push(signed_g);
    let _ = standard_hash;
    let _ = standard;
    voucher
}

fn spend_and_decrypt(
    voucher: &Voucher,
    sender_id: &str,
    sender_perm: &SigningKey,
    sender_eph: &EphemeralKey,
    recipient: &human_money_core::UserIdentity,
    amount: &str,
    use_privacy_mode: Option<bool>,
) -> (Voucher, EphemeralKey, Option<EphemeralKey>) {
    let standard = &REGULAR_TEST_STANDARD.0;
    let (next_v, secrets) = voucher
        .create_transaction(
            standard,
            sender_id,
            sender_perm,
            sender_eph,
            &recipient.user_id,
            amount,
            use_privacy_mode,
        )
        .expect("create_transaction");
    let r_seed = decode_bs58_fixed::<32>(&secrets.recipient_seed, "recipient_seed").unwrap();
    let recv_key = derive_owned_ephemeral_key(&recipient.signing_key, &r_seed).unwrap();
    let sender_perm_for_change = SigningKey::from_bytes(&sender_perm.to_bytes());
    let chg_key = secrets.change_seed.as_deref().map(|s| {
        let c_seed = decode_bs58_fixed::<32>(s, "change_seed").unwrap();
        derive_owned_ephemeral_key(&sender_perm_for_change, &c_seed).unwrap()
    });
    (next_v, recv_key, chg_key)
}

fn resign_tx_with_key(voucher: &mut Voucher, tx_idx: usize, key: &EphemeralKey) {
    let l2_voucher_id = extract_layer2_voucher_id(voucher).unwrap();
    let is_init = tx_idx == 0;
    let mut tx_for_id = voucher.transactions[tx_idx].clone();
    tx_for_id.t_id.clear();
    tx_for_id.trap_data = None;
    tx_for_id.privacy_guard = None;
    tx_for_id.layer2_signature = None;
    tx_for_id.sender_identity_signature = None;
    tx_for_id.t_id = get_hash(to_canonical_json(&tx_for_id).unwrap());

    let tx = &mut voucher.transactions[tx_idx];
    tx.t_id = tx_for_id.t_id.clone();

    let t_id_32 = decode_bs58_fixed::<32>(&tx.t_id, "t_id").unwrap();
    let eph_pub_32 = key.verifying_key().to_bytes();
    let enc_ts = encrypt_transaction_timestamp(tx).unwrap();
    let created_ms = parse_timestamp_ms(&tx.t_time).unwrap();
    let guard_hash = privacy_guard_commitment(tx.privacy_guard.as_deref());

    let (c, p, sc, zx, zh) = if is_init {
        (
            human_money_core::services::trap_manager::SST_NONE_PLACEHOLDER.to_string(),
            human_money_core::services::trap_manager::SST_NONE_PLACEHOLDER.to_string(),
            human_money_core::services::trap_manager::SST_NONE_PLACEHOLDER.to_string(),
            human_money_core::services::trap_manager::SST_NONE_PLACEHOLDER.to_string(),
            human_money_core::services::trap_manager::SST_NONE_PLACEHOLDER.to_string(),
        )
    } else {
        let trap = tx.trap_data.as_ref().expect("trap_data");
        (
            trap.commitment_c.clone(),
            trap.trap_p.clone(),
            trap.sigma_c.clone(),
            trap.sigma_z_x.clone(),
            trap.sigma_z_h.clone(),
        )
    };
    let payload_hash = calculate_l2_payload_hash_raw(
        if is_init { "none" } else { &l2_voucher_id },
        if is_init {
            "none"
        } else {
            &tx.trap_data.as_ref().unwrap().ds_tag
        },
        &t_id_32,
        &eph_pub_32,
        &c,
        &p,
        &sc,
        &zx,
        &zh,
        enc_ts,
        created_ms,
        if is_init {
            tx.deletable_at.as_deref()
        } else {
            None
        },
        &guard_hash,
    );
    tx.layer2_signature = Some(bs58::encode(key.sign(&payload_hash).to_bytes()).into_string());
}

fn setup_l2_committee_for_alice(
    dir: &TempDir,
    pw: &str,
) -> (AppService, AnchorManifest, [u8; 32], SigningKey, u16) {
    let mut svc = AppService::new(dir.path()).expect("AppService::new");
    svc.create_profile(
        "Alice",
        &ACTORS.alice.mnemonic,
        ACTORS.alice.passphrase,
        ACTORS.alice.prefix,
        pw,
        MnemonicLanguage::English,
        "alice-l2-test".to_string(),
        false,
    )
    .expect("create_profile");

    let lock_sk = SigningKey::from_bytes(&[71u8; 32]);
    let admin_sk = SigningKey::from_bytes(&[72u8; 32]);
    let (_, alice_sk) = derive_ed25519_keypair(
        &ACTORS.alice.mnemonic,
        ACTORS.alice.passphrase,
        MnemonicLanguage::English,
    )
    .unwrap();
    let nonce = b"sst-v5-test-nonce";
    let mig_seed = derive_anchor_mig_seed(&alice_sk.to_bytes(), nonce).unwrap();
    let creator_mig_pub = SigningKey::from_bytes(&mig_seed).verifying_key().to_bytes();
    let g_mig_pub = SigningKey::from_bytes(&[99u8; 32])
        .verifying_key()
        .to_bytes();

    let now_secs = human_money_core::services::utils::current_unix_timestamp_ms() / 1000;
    let retain_q = encode_quarter(2035, 4).unwrap();

    let manifest = AnchorManifest {
        revision: 1,
        threshold: 1,
        servers: vec![ServerEntry {
            write_url: "https://l2.invalid/sync.php".to_string(),
            read_url: "https://l2.invalid/humoco_sync_data".to_string(),
            admin_pub: admin_sk.verifying_key().to_bytes(),
            lock_pub: lock_sk.verifying_key().to_bytes(),
            nominated_by: NominatedBy::Creator,
        }],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub,
            guarantor_mig_pubs: vec![g_mig_pub],
        },
        migration_chain: vec![],
        issued_at_ms: now_secs * 1000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let mut ticket = GenesisTicket {
        anchor_id,
        retain_until_quarter: retain_q,
        issued_at: now_secs,
        lock_pub: lock_sk.verifying_key().to_bytes(),
        sig: [0u8; 64],
    };
    ticket.sig = lock_sk.sign(&ticket.digest()).to_bytes();

    svc.register_l2_anchor_template_with_nonce(
        manifest.clone(),
        vec![ticket],
        Some(nonce),
        Some(pw),
    )
    .expect("register_l2_anchor_template_with_nonce");

    (svc, manifest, anchor_id, lock_sk, retain_q)
}

// ============================================================================
// 1. GENESIS h_0 BINDING (init)
// ============================================================================

#[test]
fn test_v5_genesis_h0_non_canonical_scalar_rejected() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let alice = &ACTORS.alice.identity;
    let valid = mint_alice_voucher(None);
    verify_transactions(&valid, standard).expect("positive baseline: valid genesis verifies");

    let mut bad = valid.clone();
    let holder_k = derive_holder_key(&valid, &alice.signing_key);
    let mut bad_scalar = [0xffu8; 32];
    bad_scalar[31] = 0x7f; // >= group order q
    bad.transactions[0].genesis_blinding_scalar = Some(bs58::encode(bad_scalar).into_string());
    resign_tx_with_key(&mut bad, 0, &holder_k);

    let err = verify_transactions(&bad, standard)
        .expect_err("non-canonical genesis_blinding_scalar >= q must fail");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::InvalidGenesisBlindingScalar { .. })
        ),
        "expected InvalidGenesisBlindingScalar, got: {:?}",
        err
    );
}

#[test]
fn test_v5_genesis_h0_zero_scalar_rejected() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let alice = &ACTORS.alice.identity;
    let valid = mint_alice_voucher(None);
    verify_transactions(&valid, standard).expect("positive baseline");

    let mut bad = valid.clone();
    let holder_k = derive_holder_key(&valid, &alice.signing_key);
    bad.transactions[0].genesis_blinding_scalar = Some(bs58::encode([0u8; 32]).into_string());
    resign_tx_with_key(&mut bad, 0, &holder_k);

    let err = verify_transactions(&bad, standard)
        .expect_err("zero genesis_blinding_scalar h_0 == 0 must fail");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::InvalidGenesisBlindingScalar { .. })
        ),
        "expected InvalidGenesisBlindingScalar, got: {:?}",
        err
    );
}

#[test]
fn test_v5_genesis_h0_mismatched_e0_hash_rejected() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let alice = &ACTORS.alice.identity;
    let valid = mint_alice_voucher(None);
    verify_transactions(&valid, standard).expect("positive baseline");

    let mut bad = valid.clone();
    let holder_k = derive_holder_key(&valid, &alice.signing_key);
    // Replace h_0 with a different valid scalar so E_0 = X + h'_0*G != receiver_ephemeral_pub_hash
    bad.transactions[0].genesis_blinding_scalar =
        Some(bs58::encode(Scalar::from(42u64).to_bytes()).into_string());
    resign_tx_with_key(&mut bad, 0, &holder_k);

    let err =
        verify_transactions(&bad, standard).expect_err("wrong h_0 breaking E_0 binding must fail");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::InvalidGenesisBlindingScalar { .. })
        ),
        "expected InvalidGenesisBlindingScalar, got: {:?}",
        err
    );
}

#[test]
fn test_v5_genesis_h0_mismatched_c0_hash_rejected() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let alice = &ACTORS.alice.identity;
    let valid = mint_alice_voucher(None);
    verify_transactions(&valid, standard).expect("positive baseline");

    let mut bad = valid.clone();
    let holder_k = derive_holder_key(&valid, &alice.signing_key);
    // Keep E_0 and h_0 consistent, corrupt receiver_commitment_hash so C_0 != X + h_0*B
    bad.transactions[0].receiver_commitment_hash = Some(get_hash(b"tampered-genesis-commitment"));
    resign_tx_with_key(&mut bad, 0, &holder_k);

    let err = verify_transactions(&bad, standard)
        .expect_err("tampered genesis receiver_commitment_hash must fail C_0 check");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::InvalidGenesisBlindingScalar { .. })
        ),
        "expected InvalidGenesisBlindingScalar, got: {:?}",
        err
    );
}

// ============================================================================
// 2. EXACT OPTION IFF-RULES (Review Addition #4)
// ============================================================================

#[test]
fn test_v5_iff_missing_receiver_commitment_hash_rejected() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let init_v = mint_alice_voucher(None);
    let alice_k = derive_holder_key(&init_v, &alice.signing_key);
    let (v_tx, _, _) = spend_and_decrypt(
        &init_v,
        &alice.user_id,
        &alice.signing_key,
        &alice_k,
        bob,
        "100.00",
        Some(true),
    );
    verify_transactions(&v_tx, standard).expect("positive baseline");

    let mut bad = v_tx;
    bad.transactions[1].receiver_commitment_hash = None;
    resign_tx_with_key(&mut bad, 1, &alice_k);
    let err = verify_transactions(&bad, standard)
        .expect_err("missing receiver_commitment_hash must fail");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::MissingReceiverCommitmentHash { .. })
        ),
        "expected MissingReceiverCommitmentHash, got: {:?}",
        err
    );
}

#[test]
fn test_v5_iff_split_missing_change_commitment_hash_rejected() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let init_v = mint_alice_voucher(None);
    let alice_k = derive_holder_key(&init_v, &alice.signing_key);
    let (v_split, _, _) = spend_and_decrypt(
        &init_v,
        &alice.user_id,
        &alice.signing_key,
        &alice_k,
        bob,
        "40.00",
        Some(true),
    );
    verify_transactions(&v_split, standard).expect("positive baseline");

    let mut bad = v_split;
    bad.transactions[1].change_commitment_hash = None;
    resign_tx_with_key(&mut bad, 1, &alice_k);
    let err = verify_transactions(&bad, standard)
        .expect_err("split missing change_commitment_hash must fail");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::ChangeCommitmentHashMismatch { .. })
        ),
        "expected ChangeCommitmentHashMismatch, got: {:?}",
        err
    );
}

#[test]
fn test_v5_iff_transfer_with_change_commitment_hash_rejected() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let init_v = mint_alice_voucher(None);
    let alice_k = derive_holder_key(&init_v, &alice.signing_key);
    let (v_tx, _, _) = spend_and_decrypt(
        &init_v,
        &alice.user_id,
        &alice.signing_key,
        &alice_k,
        bob,
        "100.00",
        Some(true),
    );
    verify_transactions(&v_tx, standard).expect("positive baseline");

    let mut bad = v_tx;
    bad.transactions[1].change_commitment_hash = Some(get_hash(b"unexpected-change-commit"));
    resign_tx_with_key(&mut bad, 1, &alice_k);
    let err = verify_transactions(&bad, standard)
        .expect_err("transfer carrying change_commitment_hash must fail");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::ChangeCommitmentHashMismatch { .. })
        ),
        "expected ChangeCommitmentHashMismatch, got: {:?}",
        err
    );
}

#[test]
fn test_v5_iff_transfer_with_genesis_blinding_scalar_rejected() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let init_v = mint_alice_voucher(None);
    let alice_k = derive_holder_key(&init_v, &alice.signing_key);
    let (v_tx, _, _) = spend_and_decrypt(
        &init_v,
        &alice.user_id,
        &alice.signing_key,
        &alice_k,
        bob,
        "100.00",
        Some(true),
    );
    verify_transactions(&v_tx, standard).expect("positive baseline");

    let mut bad = v_tx;
    bad.transactions[1].genesis_blinding_scalar =
        Some(bs58::encode(Scalar::ONE.to_bytes()).into_string());
    let err = verify_transactions(&bad, standard)
        .expect_err("transfer carrying genesis_blinding_scalar must fail");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::InvalidGenesisBlindingScalar { .. })
        ),
        "expected InvalidGenesisBlindingScalar, got: {:?}",
        err
    );
}

#[test]
fn test_v5_iff_init_without_genesis_blinding_scalar_rejected() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let valid = mint_alice_voucher(None);
    verify_transactions(&valid, standard).expect("positive baseline");

    let mut bad = valid;
    bad.transactions[0].genesis_blinding_scalar = None;
    let err = verify_transactions(&bad, standard)
        .expect_err("init without genesis_blinding_scalar must fail");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::InvalidGenesisBlindingScalar { .. })
        ),
        "expected InvalidGenesisBlindingScalar, got: {:?}",
        err
    );
}

// ============================================================================
// 3. MULTI-TYPE SIGMA & COMMITMENT ANCHOR CHECKS
// ============================================================================

#[test]
fn test_v5_split_receiver_and_change_redeem_and_claim_all_verify() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let david = &ACTORS.david.identity;
    let g1 = &ACTORS.guarantor1.identity;

    // 1. Split -> receiver (Bob, 40) + change (Alice, 60) -> Bob redeems to creator Alice
    let init_v = mint_alice_voucher(None);
    let alice_k0 = derive_holder_key(&init_v, &alice.signing_key);
    let (v_split, bob_k, alice_chg_opt) = spend_and_decrypt(
        &init_v,
        &alice.user_id,
        &alice.signing_key,
        &alice_k0,
        bob,
        "40.00",
        Some(true),
    );
    assert_eq!(v_split.transactions[1].t_type, "split");
    assert!(v_split.transactions[1].change_commitment_hash.is_some());
    assert!(v_split.transactions[1].receiver_commitment_hash.is_some());
    verify_transactions(&v_split, standard).expect("split voucher verifies");

    // Spend change output from Alice -> David to confirm change commitment & stealth key work
    let alice_chg_k = alice_chg_opt.expect("change EphemeralKey");
    let (v_from_chg, _, _) = spend_and_decrypt(
        &v_split,
        &alice.user_id,
        &alice.signing_key,
        &alice_chg_k,
        david,
        "60.00",
        Some(true),
    );
    verify_transactions(&v_from_chg, standard).expect("spend from split change verifies");

    // Redeem from Bob's split output back to Alice
    let (v_redeem, _) = v_split
        .create_redeem_transaction(
            standard,
            &bob.user_id,
            &bob.signing_key,
            bob_k,
            &alice.user_id,
            "40.00",
            Some(true),
        )
        .expect("create_redeem_transaction");
    assert_eq!(v_redeem.transactions[2].t_type, "redeem");
    verify_transactions(&v_redeem, standard).expect("redeem transaction verifies");

    // 2. Claim -> guarantor G1
    let g_voucher = mint_anchored_voucher_with_guarantor([55u8; 32]);
    let g_init_k = derive_holder_key(&g_voucher, &alice.signing_key);
    let (v_at_bob, bob_claim_k, _) = spend_and_decrypt(
        &g_voucher,
        &alice.user_id,
        &alice.signing_key,
        &g_init_k,
        bob,
        "100.00",
        Some(true),
    );
    let (v_claim, _) = v_at_bob
        .create_claim_transaction(
            standard,
            &bob.user_id,
            &bob.signing_key,
            bob_claim_k,
            &g1.user_id,
            "100.00",
            Some(true),
        )
        .expect("create_claim_transaction");
    assert_eq!(v_claim.transactions[2].t_type, "claim");
    verify_transactions(&v_claim, standard).expect("claim transaction verifies");
}

#[test]
fn test_v5_corrupted_trap_commitment_c_rejected() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;

    let init_v = mint_alice_voucher(None);
    let alice_k = derive_holder_key(&init_v, &alice.signing_key);
    let (v_tx, _, _) = spend_and_decrypt(
        &init_v,
        &alice.user_id,
        &alice.signing_key,
        &alice_k,
        bob,
        "100.00",
        Some(true),
    );
    verify_transactions(&v_tx, standard).expect("positive baseline");

    // Change commitment_c on tx 1 to another valid prime-order point and resign HMC_TX_AUTH_V5
    // so parent commitment hash check catches it with CommitmentHashMismatch.
    let mut bad = v_tx;
    let bogus_c = (ED25519_BASEPOINT_POINT * Scalar::from(333u64))
        .compress()
        .to_bytes();
    bad.transactions[1].trap_data.as_mut().unwrap().commitment_c =
        bs58::encode(bogus_c).into_string();
    resign_tx_with_key(&mut bad, 1, &alice_k);

    let err = verify_transactions(&bad, standard)
        .expect_err("commitment_c differing from parent receiver_commitment_hash must fail");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::CommitmentHashMismatch { .. })
        ),
        "expected CommitmentHashMismatch, got: {:?}",
        err
    );
}

#[test]
fn test_v5_corrupted_historical_hop_sigma_rejected_in_multi_hop_chain() {
    let standard = &REGULAR_TEST_STANDARD.0;
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let david = &ACTORS.david.identity;

    let init_v = mint_alice_voucher(None);
    let alice_k = derive_holder_key(&init_v, &alice.signing_key);
    let (v1, bob_k, _) = spend_and_decrypt(
        &init_v,
        &alice.user_id,
        &alice.signing_key,
        &alice_k,
        bob,
        "100.00",
        Some(true),
    );
    let (v2, david_k, _) = spend_and_decrypt(
        &v1,
        &bob.user_id,
        &bob.signing_key,
        &bob_k,
        david,
        "100.00",
        Some(true),
    );
    let (mut v3, _, _) = spend_and_decrypt(
        &v2,
        &david.user_id,
        &david.signing_key,
        &david_k,
        alice,
        "100.00",
        Some(true),
    );
    verify_transactions(&v3, standard).expect("positive baseline: 4-tx chain verifies");

    // Tamper Sigma scalar on historical hop 1 (middle of chain) while keeping L2 signature valid
    // on hop 1 and keeping tip hop 3 untouched (only hash chain check bypass? No, re-link prev_hash
    // would change tx2 prev_hash — wait: historical tamper without relink still fails Sigma or prev_hash;
    // since chain checks historical hop 1 trap BEFORE hop 2 prev_hash, both reject, and wait:
    // relinking hop 2 and tip cleanly verifies the historical Sigma check explicitly fails on hop 1!).
    let orig_c = decode_bs58_fixed::<32>(
        &v3.transactions[1].trap_data.as_ref().unwrap().sigma_c,
        "sigma_c",
    )
    .unwrap();
    let mut c_scalar = Scalar::from_canonical_bytes(orig_c).unwrap();
    c_scalar += Scalar::ONE;
    v3.transactions[1].trap_data.as_mut().unwrap().sigma_c =
        bs58::encode(c_scalar.to_bytes()).into_string();
    resign_tx_with_key(&mut v3, 1, &alice_k);

    let err = verify_transactions(&v3, standard)
        .expect_err("forged Sigma proof on historical hop 1 must be rejected");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
        ),
        "expected InvalidSstProof on historical hop 1, got: {:?}",
        err
    );
}

// ============================================================================
// 4. HONEST DOUBLE-SPEND PROTECTION (Review Addition #2)
// ============================================================================

#[test]
fn test_v5_honest_l2_send_removes_spent_input_produces_byte_identical_entries_and_blocks_second_spend()
 {
    let dir = TempDir::new().unwrap();
    let pw = "secret-pw-123";
    let (mut alice_svc, _, anchor_id, _, _) = setup_l2_committee_for_alice(&dir, pw);
    let toml_map = standards_toml_map();
    let standard_toml = toml_map.values().next().unwrap();
    let alice_id = alice_svc
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let voucher = alice_svc
        .create_new_voucher(
            standard_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100.00".to_string(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".to_string()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .expect("create anchored voucher");

    let local_id = alice_svc
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, v)| v.voucher.voucher_id == voucher.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();

    // Spend with DurableIntent BEFORE any HTTP call:
    let _res = alice_svc
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: ACTORS.bob.identity.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: local_id.clone(),
                    amount_to_send: "100.00".to_string(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(true),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &toml_map,
            None,
            Some(pw),
            4,
        )
        .expect("first honest spend must succeed");

    // 1. Spent input is already removed/archived (Archived, not Active) before HTTP.
    let status_after = alice_svc
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .get(&local_id)
                .map(|inst| inst.status.clone())
        })
        .unwrap();
    assert!(
        !matches!(
            status_after,
            Some(human_money_core::wallet::instance::VoucherStatus::Active)
        ),
        "spent voucher must no longer be Active (found {:?})",
        status_after
    );

    // 2. Retry / request rebuilding yields byte-identical 701-byte LockEntry wire payloads.
    let intent = alice_svc
        .pending_l2_send_intent(&local_id)
        .expect("durable L2SendIntent must exist before HTTP");
    assert!(!intent.entries.is_empty());
    for e in &intent.entries {
        assert_eq!(e.to_wire_bytes().unwrap().len(), 701);
    }
    let nonce_a = [0x11u8; 32];
    let reqs_1 = alice_svc
        .build_intent_committee_requests(&local_id, &nonce_a, &HashMap::new(), false)
        .expect("reqs_1");
    let reqs_2 = alice_svc
        .build_intent_committee_requests(&local_id, &nonce_a, &HashMap::new(), false)
        .expect("reqs_2");
    assert_eq!(reqs_1.len(), reqs_2.len());
    assert_eq!(
        reqs_1[0].1.entries, reqs_2[0].1.entries,
        "retries must emit byte-identical LockEntry hex"
    );

    // 3. A second spend attempt on the same local instance must be rejected before signing/sending.
    let second_err = alice_svc
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: ACTORS.charlie.identity.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: local_id.clone(),
                    amount_to_send: "100.00".to_string(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(true),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &toml_map,
            None,
            Some(pw),
            4,
        )
        .expect_err("second spend on archived/unresolved input must fail");
    assert!(
        matches!(
            second_err,
            VoucherCoreError::VoucherNotFound(_)
                | VoucherCoreError::VoucherNotActive(_)
                | VoucherCoreError::Validation(ValidationError::SecurityViolation(_))
        ),
        "unexpected error on blocked second spend: {:?}",
        second_err
    );
}

// ============================================================================
// 5. L2 commitment_c & output_branch BINDING (Review Addition #5)
// ============================================================================

struct SplitForkFixture {
    _dir: TempDir,
    anchor_id: [u8; 32],
    v_bob_to_david: Voucher,
    v_bob_fork: Voucher,
    ds_tag_bob: [u8; 32],
    entry_branch_0: humoco_proto::LockEntry,
    v_chg_to_david: Voucher,
    ds_tag_chg: [u8; 32],
    entry_branch_1: humoco_proto::LockEntry,
}

fn build_split_fork_fixture() -> SplitForkFixture {
    let dir = TempDir::new().unwrap();
    let pw = "secret-pw-456";
    let (mut alice_svc, _, anchor_id, _, _) = setup_l2_committee_for_alice(&dir, pw);
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let david = &ACTORS.david.identity;
    let toml_map = standards_toml_map();
    let alice_id = alice_svc
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let v0 = alice_svc
        .create_new_voucher(
            toml_map.values().next().unwrap(),
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100.00".to_string(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".to_string()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let mut causal_map = alice_svc
        .with_wallet(|w| w.profile.l2_causal_outputs.clone())
        .unwrap();
    let root_mig_sig = alice_svc
        .with_wallet(|w| {
            w.profile
                .l2_root_mig_sigs
                .get(&v0.transactions[0].t_id)
                .map(|h| humoco_proto::decode_hex_fixed::<64>(h).unwrap())
        })
        .unwrap();

    let alice_k0 = derive_holder_key(&v0, &alice.signing_key);
    let (v_split, bob_k, chg_k_opt) = spend_and_decrypt(
        &v0,
        &alice.user_id,
        &alice.signing_key,
        &alice_k0,
        bob,
        "40.00",
        Some(true),
    );
    causal_map.insert(
        v_split.transactions[1].t_id.clone(),
        create_output_proof(&v_split, &alice_k0).expect("causal split"),
    );
    let alice_chg_k = chg_k_opt.unwrap();

    let (v_bob_to_david, _, _) = spend_and_decrypt(
        &v_split,
        &bob.user_id,
        &bob.signing_key,
        &bob_k,
        david,
        "40.00",
        Some(true),
    );
    let (v_bob_fork, _, _) = spend_and_decrypt(
        &v_split,
        &bob.user_id,
        &bob.signing_key,
        &bob_k,
        alice,
        "40.00",
        Some(true),
    );
    causal_map.insert(
        v_bob_fork.transactions[2].t_id.clone(),
        create_output_proof(&v_bob_fork, &bob_k).expect("causal bob fork"),
    );
    let batch_bob_fork =
        l2_gateway::build_voucher_lock_batch(&v_bob_fork, 0, &causal_map, root_mig_sig, 0)
            .expect("build batch branch 0");
    let ds_tag_bob =
        l2_gateway::derive_challenge_tag_bytes(&v_bob_to_david.transactions[2]).unwrap();
    let entry_branch_0 = batch_bob_fork.last().unwrap().clone();

    let (v_chg_to_david, _, _) = spend_and_decrypt(
        &v_split,
        &alice.user_id,
        &alice.signing_key,
        &alice_chg_k,
        david,
        "60.00",
        Some(true),
    );
    let (v_chg_fork, _, _) = spend_and_decrypt(
        &v_split,
        &alice.user_id,
        &alice.signing_key,
        &alice_chg_k,
        bob,
        "60.00",
        Some(true),
    );
    causal_map.insert(
        v_chg_fork.transactions[2].t_id.clone(),
        create_output_proof(&v_chg_fork, &alice_chg_k).expect("causal chg fork"),
    );
    let batch_chg_fork =
        l2_gateway::build_voucher_lock_batch(&v_chg_fork, 0, &causal_map, root_mig_sig, 0)
            .expect("build batch branch 1");
    let ds_tag_chg =
        l2_gateway::derive_challenge_tag_bytes(&v_chg_to_david.transactions[2]).unwrap();
    let entry_branch_1 = batch_chg_fork.last().unwrap().clone();

    SplitForkFixture {
        _dir: dir,
        anchor_id,
        v_bob_to_david,
        v_bob_fork,
        ds_tag_bob,
        entry_branch_0,
        v_chg_to_david,
        ds_tag_chg,
        entry_branch_1,
    }
}

#[test]
fn test_v5_l2_lock_entry_accepts_receiver_and_change_branches() {
    let f = build_split_fork_fixture();
    assert_eq!(f.entry_branch_0.output_branch, 0);
    assert_eq!(f.entry_branch_1.output_branch, 1);

    let fp_b0 = verify_competing_entry_and_build_fingerprint(
        &f.anchor_id,
        &f.ds_tag_bob,
        &f.entry_branch_0,
        &f.v_bob_to_david,
        None,
        0,
    )
    .expect("branch 0 competing entry must verify and build fingerprint");
    assert_eq!(
        fp_b0.commitment_c,
        f.v_bob_fork.transactions[2]
            .trap_data
            .as_ref()
            .unwrap()
            .commitment_c
    );

    verify_competing_entry_and_build_fingerprint(
        &f.anchor_id,
        &f.ds_tag_chg,
        &f.entry_branch_1,
        &f.v_chg_to_david,
        None,
        0,
    )
    .expect("branch 1 competing entry must verify and build fingerprint");
}

#[test]
fn test_v5_l2_lock_entry_rejects_swapped_output_branch() {
    let f = build_split_fork_fixture();
    verify_competing_entry_and_build_fingerprint(
        &f.anchor_id,
        &f.ds_tag_bob,
        &f.entry_branch_0,
        &f.v_bob_to_david,
        None,
        0,
    )
    .expect("positive baseline");

    let mut swapped_branch = f.entry_branch_0.clone();
    swapped_branch.output_branch = 1;
    let err = verify_competing_entry_and_build_fingerprint(
        &f.anchor_id,
        &f.ds_tag_bob,
        &swapped_branch,
        &f.v_bob_to_david,
        None,
        0,
    )
    .expect_err("swapped output_branch must be rejected");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::SecurityViolation(_))
        ),
        "expected SecurityViolation for swapped output_branch, got: {:?}",
        err
    );
}

#[test]
fn test_v5_l2_lock_entry_rejects_mismatched_parent_commitment_c() {
    let f = build_split_fork_fixture();
    let expected_vid = extract_layer2_voucher_id(&f.v_bob_to_david).unwrap();
    let expected_commit_hash = f.v_bob_to_david.transactions[1]
        .receiver_commitment_hash
        .as_deref();
    verify_lock_entry_proof(
        &f.entry_branch_0,
        &f.anchor_id,
        &f.ds_tag_bob,
        &expected_vid,
        None,
        None,
        0,
        f.v_bob_to_david.transactions[0].deletable_at.as_deref(),
        expected_commit_hash,
    )
    .expect("positive baseline");

    let wrong_commit_hash = get_hash(b"wrong-parent-commitment");
    let err = verify_lock_entry_proof(
        &f.entry_branch_0,
        &f.anchor_id,
        &f.ds_tag_bob,
        &expected_vid,
        None,
        None,
        0,
        f.v_bob_to_david.transactions[0].deletable_at.as_deref(),
        Some(&wrong_commit_hash),
    )
    .expect_err("mismatched parent commitment_c hash must fail");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::CommitmentHashMismatch { .. })
        ),
        "expected CommitmentHashMismatch, got: {:?}",
        err
    );
}

// ============================================================================
// 6. CROSS-FORK REPLAY REJECTION & RelayEvidenceEnvelope
// ============================================================================

#[test]
fn test_v5_import_proof_rejects_cross_fork_replay() {
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let charlie = &ACTORS.charlie.identity;
    let david = &ACTORS.david.identity;

    // Input 1 (voucher A): Bob double-spends T_0 -> T_a1 (to Charlie) and T_a2 (to David)
    let v_a0 = mint_alice_voucher(None);
    let k_a = derive_holder_key(&v_a0, &alice.signing_key);
    let (v_a_at_bob, bob_ka, _) = spend_and_decrypt(
        &v_a0,
        &alice.user_id,
        &alice.signing_key,
        &k_a,
        bob,
        "100.00",
        Some(true),
    );
    let (v_a1, _, _) = spend_and_decrypt(
        &v_a_at_bob,
        &bob.user_id,
        &bob.signing_key,
        &bob_ka,
        charlie,
        "100.00",
        Some(true),
    );
    let (v_a2, _, _) = spend_and_decrypt(
        &v_a_at_bob,
        &bob.user_id,
        &bob.signing_key,
        &bob_ka,
        david,
        "100.00",
        Some(true),
    );

    // Input 2 (voucher B): Bob also double-spends T'_0 -> T_b1 (unrelated ds_tag)
    let v_b0 = mint_alice_voucher(None);
    let k_b = derive_holder_key(&v_b0, &alice.signing_key);
    let (v_b_at_bob, bob_kb, _) = spend_and_decrypt(
        &v_b0,
        &alice.user_id,
        &alice.signing_key,
        &k_b,
        bob,
        "100.00",
        Some(true),
    );
    let (v_b1, _, _) = spend_and_decrypt(
        &v_b_at_bob,
        &bob.user_id,
        &bob.signing_key,
        &bob_kb,
        charlie,
        "100.00",
        Some(true),
    );

    let tx_a1 = v_a1.transactions.last().unwrap().clone();
    let tx_a2 = v_a2.transactions.last().unwrap().clone();
    let tx_b1 = v_b1.transactions.last().unwrap().clone();
    let fp_a1 = create_fingerprint_for_transaction(&tx_a1, &v_a1).unwrap();
    let fp_a2 = create_fingerprint_for_transaction(&tx_a2, &v_a2).unwrap();
    let fp_b1 = create_fingerprint_for_transaction(&tx_b1, &v_b1).unwrap();

    // Positive baseline: valid proof on (tx_a1, tx_a2) imports cleanly.
    let valid_proof_id = derive_proof_id(&bob.user_id, &tx_a1.prev_hash).unwrap();
    let reporter_sig = bs58::encode(
        charlie
            .signing_key
            .sign(valid_proof_id.as_bytes())
            .to_bytes(),
    )
    .into_string();
    let valid_proof = ProofOfDoubleSpend {
        proof_id: valid_proof_id.clone(),
        offender_id: bob.user_id.clone(),
        fork_point_prev_hash: tx_a1.prev_hash.clone(),
        conflicting_transactions: vec![tx_a1.clone(), tx_a2],
        fingerprints: vec![fp_a1.clone(), fp_a2],
        relay_evidence: None,
        deletable_at: v_a1.valid_until.clone(),
        reporter_id: charlie.user_id.clone(),
        report_timestamp: tx_a1.t_time.clone(),
        reporter_signature: reporter_sig.clone(),
        affected_voucher_name: Some("A".to_string()),
        voucher_standard_uuid: None,
        resolutions: None,
        non_redeemable_test_voucher: false,
    };
    let mut wallet_ok = setup_in_memory_wallet(david);
    wallet_ok
        .import_proof_with_priority(valid_proof, |_| true)
        .expect("positive baseline proof import");

    // Cross-fork replay: splice tx_a1 (voucher A) with tx_b1 (voucher B) under voucher A's fork_point_prev_hash
    let replay_proof = ProofOfDoubleSpend {
        proof_id: valid_proof_id,
        offender_id: bob.user_id.clone(),
        fork_point_prev_hash: tx_a1.prev_hash.clone(),
        conflicting_transactions: vec![tx_a1, tx_b1],
        fingerprints: vec![fp_a1, fp_b1],
        relay_evidence: None,
        deletable_at: v_a1.valid_until.clone(),
        reporter_id: charlie.user_id.clone(),
        report_timestamp: v_b1.transactions.last().unwrap().t_time.clone(),
        reporter_signature: reporter_sig,
        affected_voucher_name: Some("CrossFork".to_string()),
        voucher_standard_uuid: None,
        resolutions: None,
        non_redeemable_test_voucher: false,
    };
    let mut wallet_bad = setup_in_memory_wallet(david);
    let err = wallet_bad
        .import_proof_with_priority(replay_proof, |_| true)
        .expect_err("cross-fork replay proof must be rejected");
    assert!(
        matches!(
            err,
            VoucherCoreError::ProofImport(ref msg) if msg.contains("fork point prev_hash")
        ),
        "expected ProofImport rejecting mismatched fork_point_prev_hash, got: {:?}",
        err
    );
}

#[test]
fn test_v5_relay_evidence_envelope_serde_roundtrip() {
    let v = mint_alice_voucher(None);
    let tx = v.transactions[0].clone();
    let proof_none = ProofOfDoubleSpend {
        proof_id: "p1".to_string(),
        offender_id: ACTORS.bob.identity.user_id.clone(),
        fork_point_prev_hash: tx.prev_hash.clone(),
        conflicting_transactions: vec![tx.clone(), tx.clone()],
        fingerprints: vec![],
        relay_evidence: None,
        deletable_at: v.valid_until.clone(),
        reporter_id: ACTORS.alice.identity.user_id.clone(),
        report_timestamp: tx.t_time.clone(),
        reporter_signature: "sig".to_string(),
        affected_voucher_name: None,
        voucher_standard_uuid: None,
        resolutions: None,
        non_redeemable_test_voucher: false,
    };
    let json_none = serde_json::to_string(&proof_none).unwrap();
    assert!(
        !json_none.contains("relay_evidence"),
        "None must be skipped in JSON"
    );
    let decoded_none: ProofOfDoubleSpend = serde_json::from_str(&json_none).unwrap();
    assert_eq!(decoded_none.relay_evidence, None);

    let env = RelayEvidenceEnvelope {
        version: 1,
        payload_b64: "AQIDBA==".to_string(),
    };
    let mut proof_some = proof_none;
    proof_some.relay_evidence = Some(env.clone());
    let json_some = serde_json::to_string(&proof_some).unwrap();
    let decoded_some: ProofOfDoubleSpend = serde_json::from_str(&json_some).unwrap();
    assert_eq!(decoded_some.relay_evidence, Some(env));
}

// ============================================================================
// 7. BAUSTEIN A RANDOMIZED PREDECESSOR GOSSIP CAPS
// ============================================================================

fn build_n_hop_chain(hops: usize, amount: &str) -> Voucher {
    let actors = [
        &ACTORS.alice.identity,
        &ACTORS.bob.identity,
        &ACTORS.charlie.identity,
        &ACTORS.david.identity,
    ];
    let mut current = mint_alice_voucher(None);
    let mut holder_key = derive_holder_key(&current, &actors[0].signing_key);
    for step in 1..=hops {
        let sender = actors[(step - 1) % actors.len()];
        let recipient = actors[step % actors.len()];
        let (next_v, next_k, _) = spend_and_decrypt(
            &current,
            &sender.user_id,
            &sender.signing_key,
            &holder_key,
            recipient,
            amount,
            Some(true),
        );
        current = next_v;
        holder_key = next_k;
    }
    current
}

#[test]
fn test_v5_gossip_15_hop_voucher_enqueues_tip_and_8_non_init_predecessors() {
    let standards = standards_def_map();
    let david = &ACTORS.david.identity;
    let sender = &ACTORS.charlie.identity;
    // 15 spend hops -> transactions len = 16 (index 0 is init, 1..=14 are 14 predecessors, 15 is tip)
    let chain = build_n_hop_chain(15, "100.00");
    assert_eq!(chain.transactions.len(), 16);
    assert_eq!(chain.transactions[0].t_type, "init");

    let bundle = create_test_bundle(sender, vec![chain.clone()], &david.user_id, None).unwrap();
    let mut wallet = setup_in_memory_wallet(david);
    wallet
        .process_encrypted_transaction_bundle(david, &bundle, None, &standards)
        .expect("ingest 15-hop voucher");

    // 1 tip + 8 randomly sampled non-init predecessors = 9 entries
    assert_eq!(wallet.active_gossip.direct_queue.len(), 9);
    let queued_tids: Vec<&str> = wallet
        .active_gossip
        .direct_queue
        .iter()
        .map(|d| d.fingerprint.t_id.as_str())
        .collect();
    assert!(
        !queued_tids.contains(&chain.transactions[0].t_id.as_str()),
        "init tx must NEVER be queued for active gossip"
    );
    assert!(
        queued_tids.contains(&chain.transactions.last().unwrap().t_id.as_str()),
        "tip tx must always be queued"
    );
}

#[test]
fn test_v5_gossip_bundle_caps_total_predecessors_at_32() {
    let standards = standards_def_map();
    let receiver = &ACTORS.alice.identity;
    // 5 independent 12-hop chains (each has 11 unseen non-init predecessors; 5 * 8 = 40 > 32).
    let mut vouchers = Vec::with_capacity(5);
    let actors = [
        &ACTORS.alice.identity,
        &ACTORS.bob.identity,
        &ACTORS.charlie.identity,
        &ACTORS.david.identity,
    ];
    for _ in 0..5 {
        let mut current = mint_alice_voucher(None);
        let mut holder_key = derive_holder_key(&current, &actors[0].signing_key);
        for step in 1..=12 {
            let sender = actors[(step - 1) % actors.len()];
            let recipient = if step == 12 {
                receiver
            } else {
                actors[step % actors.len()]
            };
            let (next_v, next_k, _) = spend_and_decrypt(
                &current,
                &sender.user_id,
                &sender.signing_key,
                &holder_key,
                recipient,
                "100.00",
                Some(true),
            );
            current = next_v;
            holder_key = next_k;
        }
        vouchers.push(current);
    }

    let bundle =
        create_test_bundle(&ACTORS.david.identity, vouchers, &receiver.user_id, None).unwrap();
    let mut wallet = setup_in_memory_wallet(receiver);
    wallet
        .process_encrypted_transaction_bundle(receiver, &bundle, None, &standards)
        .expect("ingest 5 long vouchers");

    // 5 tips + at most 32 predecessors = 37 entries total
    assert_eq!(wallet.active_gossip.direct_queue.len(), 37);
}

#[test]
fn test_v5_gossip_skips_predecessors_already_in_local_history() {
    let standards = standards_def_map();
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let charlie = &ACTORS.charlie.identity;
    let david = &ACTORS.david.identity;

    let v0 = mint_alice_voucher(None);
    let k0 = derive_holder_key(&v0, &alice.signing_key);
    let (v1, k1, _) = spend_and_decrypt(
        &v0,
        &alice.user_id,
        &alice.signing_key,
        &k0,
        bob,
        "100.00",
        Some(true),
    );
    let (v2, k2, _) = spend_and_decrypt(
        &v1,
        &bob.user_id,
        &bob.signing_key,
        &k1,
        charlie,
        "100.00",
        Some(true),
    );
    let (v3, k3, _) = spend_and_decrypt(
        &v2,
        &charlie.user_id,
        &charlie.signing_key,
        &k2,
        david,
        "100.00",
        Some(true),
    );

    // Seed David's local_history with hop 1 and hop 2 before bundle arrives, clearing direct_queue.
    let mut wallet = setup_in_memory_wallet(david);
    let fp1 = create_fingerprint_for_transaction(&v3.transactions[1], &v3).unwrap();
    let fp2 = create_fingerprint_for_transaction(&v3.transactions[2], &v3).unwrap();
    wallet
        .known_fingerprints
        .local_history
        .entry(fp1.ds_tag.clone())
        .or_default()
        .push(fp1);
    wallet
        .known_fingerprints
        .local_history
        .entry(fp2.ds_tag.clone())
        .or_default()
        .push(fp2);
    assert!(wallet.active_gossip.direct_queue.is_empty());

    let bundle = create_test_bundle(charlie, vec![v3.clone()], &david.user_id, None).unwrap();
    wallet
        .process_encrypted_transaction_bundle(david, &bundle, None, &standards)
        .expect("ingest v3");

    // Only tip (hop 3) should be queued; already-seen predecessors (hop 1, 2) must be skipped.
    assert_eq!(wallet.active_gossip.direct_queue.len(), 1);
    assert_eq!(
        wallet.active_gossip.direct_queue[0].fingerprint.t_id,
        v3.transactions[3].t_id
    );
    let _ = k3;
}

// ============================================================================
// 8. L2 HOP-DEPTH / IS_GENESIS SPOOF & RECONCILIATION GUARDS (AUDIT HIGH FIX)
// ============================================================================

fn craft_depth0_spoof_entry_for_spend_slot(
    anchor_id: [u8; 32],
    creator_mig_sk: &SigningKey,
    holder_key: &EphemeralKey,
    spend_tx: &human_money_core::models::voucher::Transaction,
    l2_voucher_id: [u8; 32],
    genesis_del_str: &str,
) -> ([u8; 32], humoco_proto::LockEntry) {
    use humoco_proto::causal::CausalOutputProof;
    let ds_tag = l2_gateway::derive_challenge_tag_bytes(spend_tx).unwrap();
    let slot = humoco_proto::derive_slot(&anchor_id, &ds_tag);
    let sender_pubkey = holder_key.verifying_key().to_bytes();
    let bogus_child_lock = [0x99u8; 32];
    let bogus_recv_hash = [0x88u8; 32];
    let enc_ts = encrypt_transaction_timestamp(spend_tx).unwrap();
    let created_ms = parse_timestamp_ms(&spend_tx.t_time).unwrap();
    let del_ms = parse_timestamp_ms(genesis_del_str).unwrap();

    // Creator signs L2_TX_AUTH_V5 claiming is_genesis == true ("none" proof) + valid root_mig_sig + causal_sig
    let child_b58 = bs58::encode(bogus_child_lock).into_string();
    let payload_hash = calculate_l2_payload_hash_raw(
        "none",
        &child_b58,
        &bogus_child_lock,
        &sender_pubkey,
        "none",
        "none",
        "none",
        "none",
        "none",
        enc_ts,
        created_ms,
        Some(genesis_del_str),
        "",
    );
    let l2_sig = holder_key.sign(&payload_hash).to_bytes();
    let pt = l2_gateway::HopPlaintextPayload {
        is_genesis: true,
        l2_voucher_id,
        commitment_c: [0u8; 32],
        trap_p: [0u8; 32],
        sigma_c: [0u8; 32],
        sigma_z_x: [0u8; 32],
        sigma_z_h: [0u8; 32],
        privacy_guard_hash: None,
        encrypted_timestamp: enc_ts,
        created_at_ms: created_ms,
        deletable_at_ms: Some(del_ms),
        layer2_signature: l2_sig,
    };
    let encrypted_payload = l2_gateway::encrypt_hop_payload(
        &anchor_id,
        &ds_tag,
        &slot,
        &bogus_child_lock,
        &sender_pubkey,
        &pt,
    )
    .unwrap();

    let mut causal = CausalOutputProof {
        anchor_id,
        slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: bogus_child_lock,
        sender_pubkey,
        receiver_pubkey_hash: bogus_recv_hash,
        change_pubkey_hash: None,
        causal_sig: [0u8; 64],
    };
    causal.causal_sig = holder_key.sign(&causal.digest().unwrap()).to_bytes();
    let root_mig_sig = Some(l2_gateway::sign_root_mig_auth(
        creator_mig_sk,
        &anchor_id,
        &slot,
        &sender_pubkey,
    ));

    let entry = humoco_proto::LockEntry {
        slot,
        parent_slot: [0u8; 32],
        output_branch: 0,
        depth: 0,
        child_lock: bogus_child_lock,
        sender_pubkey,
        receiver_pubkey_hash: bogus_recv_hash,
        change_pubkey_hash: None,
        causal_sig: causal.causal_sig,
        root_mig_sig,
        encrypted_payload,
        pow_nonce: 0,
    };
    (ds_tag, entry)
}

#[test]
fn test_v5_l2_competing_entry_rejects_depth0_genesis_spoof_on_spend_slot() {
    let dir = TempDir::new().unwrap();
    let pw = "secret-pw-spoof";
    let (mut alice_svc, manifest, anchor_id, _, _) = setup_l2_committee_for_alice(&dir, pw);
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let david = &ACTORS.david.identity;
    let toml_map = standards_toml_map();
    let alice_id = alice_svc
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let v0 = alice_svc
        .create_new_voucher(
            toml_map.values().next().unwrap(),
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100.00".to_string(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".to_string()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let mut causal_map = alice_svc
        .with_wallet(|w| w.profile.l2_causal_outputs.clone())
        .unwrap();
    let root_mig_sig = alice_svc
        .with_wallet(|w| {
            w.profile
                .l2_root_mig_sigs
                .get(&v0.transactions[0].t_id)
                .map(|h| humoco_proto::decode_hex_fixed::<64>(h).unwrap())
        })
        .unwrap();

    // Hop 1: malicious creator Alice spends init twice (to Bob and David).
    let alice_k0 = derive_holder_key(&v0, &alice.signing_key);
    let (v_to_bob, _, _) = spend_and_decrypt(
        &v0,
        &alice.user_id,
        &alice.signing_key,
        &alice_k0,
        bob,
        "100.00",
        Some(true),
    );
    let (v_to_david, _, _) = spend_and_decrypt(
        &v0,
        &alice.user_id,
        &alice.signing_key,
        &alice_k0,
        david,
        "100.00",
        Some(true),
    );
    causal_map.insert(
        v_to_david.transactions[1].t_id.clone(),
        create_output_proof(&v_to_david, &alice_k0).unwrap(),
    );

    // Positive baseline: genuine depth=1 competing entry verifies and extracts real C.
    let genuine_batch =
        l2_gateway::build_voucher_lock_batch(&v_to_david, 0, &causal_map, root_mig_sig, 0).unwrap();
    let ds_tag_1 = l2_gateway::derive_challenge_tag_bytes(&v_to_bob.transactions[1]).unwrap();
    verify_competing_entry_and_build_fingerprint(
        &anchor_id,
        &ds_tag_1,
        genuine_batch.last().unwrap(),
        &v_to_bob,
        Some(&manifest.authority.creator_mig_pub),
        0,
    )
    .expect("positive baseline: depth 1 competing entry verifies");

    // Attack: Alice uses creator_mig_sk + alice_k0 to mint a depth=0 genesis LockEntry targeting slot 1.
    let (_, alice_sk) = derive_ed25519_keypair(
        &ACTORS.alice.mnemonic,
        ACTORS.alice.passphrase,
        MnemonicLanguage::English,
    )
    .unwrap();
    let mig_seed = derive_anchor_mig_seed(&alice_sk.to_bytes(), b"sst-v5-test-nonce").unwrap();
    let creator_mig_sk = SigningKey::from_bytes(&mig_seed);
    let l2_vid = l2_gateway::extract_layer2_voucher_id_bytes(&v_to_bob).unwrap();
    let gen_del = v_to_bob.transactions[0].deletable_at.as_deref().unwrap();
    let (_, spoofed_entry) = craft_depth0_spoof_entry_for_spend_slot(
        anchor_id,
        &creator_mig_sk,
        &alice_k0,
        &v_to_bob.transactions[1],
        l2_vid,
        gen_del,
    );

    let err = verify_competing_entry_and_build_fingerprint(
        &anchor_id,
        &ds_tag_1,
        &spoofed_entry,
        &v_to_bob,
        Some(&manifest.authority.creator_mig_pub),
        0,
    )
    .expect_err("depth 0 spoof on hop_idx=1 must be rejected");
    assert!(
        matches!(
            err,
            VoucherCoreError::Validation(ValidationError::SecurityViolation(_))
        ),
        "expected SecurityViolation for depth-0 spoof, got: {:?}",
        err
    );

    // Also verify verify_lock_entry_proof itself rejects depth=0 when expected_commitment_hash is Some.
    let expected_commit = v_to_bob.transactions[0].receiver_commitment_hash.as_deref();
    let direct_err = verify_lock_entry_proof(
        &spoofed_entry,
        &anchor_id,
        &ds_tag_1,
        &hex::encode(l2_vid),
        Some(&manifest.authority.creator_mig_pub),
        Some(&alice_k0.verifying_key().to_bytes()),
        0,
        Some(gen_del),
        expected_commit,
    )
    .expect_err("verify_lock_entry_proof must reject depth=0 when spend commitment expected");
    assert!(matches!(
        direct_err,
        VoucherCoreError::Validation(ValidationError::SecurityViolation(_))
    ));
}

#[test]
fn test_v5_reconcile_voucher_state_rejects_wrong_depth_and_swapped_branch() {
    let dir = TempDir::new().unwrap();
    let pw = "secret-pw-rec";
    let (mut alice_svc, manifest, anchor_id, _, _) = setup_l2_committee_for_alice(&dir, pw);
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let toml_map = standards_toml_map();
    let alice_id = alice_svc
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let v0 = alice_svc
        .create_new_voucher(
            toml_map.values().next().unwrap(),
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100.00".to_string(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".to_string()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let mut causal_map = alice_svc
        .with_wallet(|w| w.profile.l2_causal_outputs.clone())
        .unwrap();
    let root_mig_sig = alice_svc
        .with_wallet(|w| {
            w.profile
                .l2_root_mig_sigs
                .get(&v0.transactions[0].t_id)
                .map(|h| humoco_proto::decode_hex_fixed::<64>(h).unwrap())
        })
        .unwrap();

    let alice_k0 = derive_holder_key(&v0, &alice.signing_key);
    let (v_spend, _, _) = spend_and_decrypt(
        &v0,
        &alice.user_id,
        &alice.signing_key,
        &alice_k0,
        bob,
        "100.00",
        Some(true),
    );
    causal_map.insert(
        v_spend.transactions[1].t_id.clone(),
        create_output_proof(&v_spend, &alice_k0).unwrap(),
    );
    let batch =
        l2_gateway::build_voucher_lock_batch(&v_spend, 0, &causal_map, root_mig_sig, 0).unwrap();
    let valid_spend_entry = batch.last().unwrap().clone();

    let mut w_alice = setup_in_memory_wallet(alice);
    let local_id = "inst-reconcile".to_string();
    w_alice.add_voucher_instance(
        local_id.clone(),
        v0.clone(),
        human_money_core::wallet::instance::VoucherStatus::Active,
    );

    // Spoof 1: swapped output_branch (1 instead of 0) -> rejected before any status change
    let mut swapped_branch = valid_spend_entry.clone();
    swapped_branch.output_branch = 1;
    let err_branch = w_alice
        .reconcile_voucher_state(
            alice,
            &local_id,
            human_money_core::models::layer2_api::ObservedSlotState::Entry(&swapped_branch),
            Some(&manifest),
            0,
        )
        .expect_err("reconcile_voucher_state must reject swapped output_branch");
    assert!(matches!(
        err_branch,
        VoucherCoreError::Validation(ValidationError::SecurityViolation(_))
    ));

    // Spoof 2: depth 0 spoofed entry for spend slot -> rejected
    let (_, alice_sk) = derive_ed25519_keypair(
        &ACTORS.alice.mnemonic,
        ACTORS.alice.passphrase,
        MnemonicLanguage::English,
    )
    .unwrap();
    let creator_mig_sk = SigningKey::from_bytes(
        &derive_anchor_mig_seed(&alice_sk.to_bytes(), b"sst-v5-test-nonce").unwrap(),
    );
    let l2_vid = l2_gateway::extract_layer2_voucher_id_bytes(&v0).unwrap();
    let (_, spoofed_depth0) = craft_depth0_spoof_entry_for_spend_slot(
        anchor_id,
        &creator_mig_sk,
        &alice_k0,
        &v_spend.transactions[1],
        l2_vid,
        v0.transactions[0].deletable_at.as_deref().unwrap(),
    );
    let err_depth0 = w_alice
        .reconcile_voucher_state(
            alice,
            &local_id,
            human_money_core::models::layer2_api::ObservedSlotState::Entry(&spoofed_depth0),
            Some(&manifest),
            0,
        )
        .expect_err("reconcile_voucher_state must reject depth-0 spoof on spend slot");
    assert!(matches!(
        err_depth0,
        VoucherCoreError::Validation(ValidationError::SecurityViolation(_))
    ));

    // Positive baseline: genuine depth=1 branch=0 entry reconciles to AlreadySpent cleanly.
    let res = w_alice
        .reconcile_voucher_state(
            alice,
            &local_id,
            human_money_core::models::layer2_api::ObservedSlotState::Entry(&valid_spend_entry),
            Some(&manifest),
            0,
        )
        .expect("positive baseline: valid spend entry reconciles");
    assert!(matches!(
        res,
        human_money_core::models::layer2_api::VoucherReconciliationResult::AlreadySpent { .. }
    ));
}

#[test]
fn test_v5_reconcile_voucher_hop_entry_rejects_depth0_spoof_on_spend_hop() {
    let dir = TempDir::new().unwrap();
    let pw = "secret-pw-hop";
    let (mut alice_svc, manifest, anchor_id, _, _) = setup_l2_committee_for_alice(&dir, pw);
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let david = &ACTORS.david.identity;
    let toml_map = standards_toml_map();
    let alice_id = alice_svc
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();

    let v0 = alice_svc
        .create_new_voucher(
            toml_map.values().next().unwrap(),
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100.00".to_string(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".to_string()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let mut causal_map = alice_svc
        .with_wallet(|w| w.profile.l2_causal_outputs.clone())
        .unwrap();
    let root_mig_sig = alice_svc
        .with_wallet(|w| {
            w.profile
                .l2_root_mig_sigs
                .get(&v0.transactions[0].t_id)
                .map(|h| humoco_proto::decode_hex_fixed::<64>(h).unwrap())
        })
        .unwrap();

    let alice_k0 = derive_holder_key(&v0, &alice.signing_key);
    let (v_at_bob, bob_k, _) = spend_and_decrypt(
        &v0,
        &alice.user_id,
        &alice.signing_key,
        &alice_k0,
        bob,
        "100.00",
        Some(true),
    );
    let (v_fork_david, _, _) = spend_and_decrypt(
        &v0,
        &alice.user_id,
        &alice.signing_key,
        &alice_k0,
        david,
        "100.00",
        Some(true),
    );
    causal_map.insert(
        v_fork_david.transactions[1].t_id.clone(),
        create_output_proof(&v_fork_david, &alice_k0).unwrap(),
    );
    let fork_batch =
        l2_gateway::build_voucher_lock_batch(&v_fork_david, 0, &causal_map, root_mig_sig, 0)
            .unwrap();

    let mut w_bob = setup_in_memory_wallet(bob);
    let local_id = "inst-hop-bob".to_string();
    w_bob.add_voucher_instance(
        local_id.clone(),
        v_at_bob.clone(),
        human_money_core::wallet::instance::VoucherStatus::Active,
    );

    // Depth-0 spoof targeting hop_index = 1 MUST be rejected with SecurityViolation (no false quarantine).
    let (_, alice_sk) = derive_ed25519_keypair(
        &ACTORS.alice.mnemonic,
        ACTORS.alice.passphrase,
        MnemonicLanguage::English,
    )
    .unwrap();
    let creator_mig_sk = SigningKey::from_bytes(
        &derive_anchor_mig_seed(&alice_sk.to_bytes(), b"sst-v5-test-nonce").unwrap(),
    );
    let l2_vid = l2_gateway::extract_layer2_voucher_id_bytes(&v_at_bob).unwrap();
    let (_, spoofed_depth0) = craft_depth0_spoof_entry_for_spend_slot(
        anchor_id,
        &creator_mig_sk,
        &alice_k0,
        &v_at_bob.transactions[1],
        l2_vid,
        v_at_bob.transactions[0].deletable_at.as_deref().unwrap(),
    );
    let err = w_bob
        .reconcile_voucher_hop_entry(
            bob,
            &local_id,
            1,
            human_money_core::models::layer2_api::ObservedSlotState::Entry(&spoofed_depth0),
            Some(&manifest),
            0,
        )
        .expect_err("reconcile_voucher_hop_entry must reject depth-0 spoof on hop 1");
    assert!(matches!(
        err,
        VoucherCoreError::Validation(ValidationError::SecurityViolation(_))
    ));

    // Positive baseline: genuine depth=1 competing entry triggers ConflictDetected cleanly.
    let res = w_bob
        .reconcile_voucher_hop_entry(
            bob,
            &local_id,
            1,
            human_money_core::models::layer2_api::ObservedSlotState::Entry(
                fork_batch.last().unwrap(),
            ),
            Some(&manifest),
            0,
        )
        .expect("positive baseline: genuine depth=1 competing hop reconciles conflict");
    assert!(matches!(
        res,
        human_money_core::models::layer2_api::VoucherReconciliationResult::ConflictDetected { .. }
    ));
    let _ = bob_k;
}
