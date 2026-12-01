// tests/core_logic/security/vulnerabilities.rs
// cargo test --test core_logic_tests

use self::test_utils::{ACTORS, REGULAR_TEST_STANDARD, setup_in_memory_wallet};
use super::test_utils;
use human_money_core::VoucherInstance;
use human_money_core::crypto;
use human_money_core::error::ValidationError;
use human_money_core::models::profile::TransactionBundle;
use human_money_core::models::secure_container::{
    ContainerConfig, PayloadType, PrivacyMode, SecureContainer,
};
use human_money_core::models::voucher::{
    Collateral, Transaction, ValueDefinition, Voucher, VoucherSignature,
};
use human_money_core::services::crypto::{get_hash, get_hash_from_slices, sign_ed25519};
use human_money_core::services::utils::get_current_timestamp;
use human_money_core::services::voucher_validation::{self};
use human_money_core::test_utils::derive_holder_key;
use human_money_core::wallet::Wallet;
use human_money_core::{self, NewVoucherData};
use human_money_core::{UserIdentity, VoucherStatus};
use human_money_core::{VoucherCoreError, to_canonical_json};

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
use rand::SeedableRng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, thread_rng};
use rust_decimal::Decimal;
use serde_json::Value;
use std::str::FromStr;

// ===================================================================================
// HELPER FUNCTIONS & SETUP (Adapted from existing tests)
// ===================================================================================

/// Helper: Creates a valid Privacy Guard + matching receiver anchor for tests so bundle ingest succeeds.
fn attach_test_privacy_guard(
    tx: &mut Transaction,
    _v_id: &str,
    recipient: &human_money_core::models::profile::UserIdentity,
    sender_id: &str,
) {
    let seed_b58 = bs58::encode([0x42u8; 32]).into_string();
    let mut payload = human_money_core::models::voucher::RecipientPayload::default();
    payload.sender_permanent_did = sender_id.to_string();
    payload.target_prefix = recipient
        .user_id
        .split(':')
        .next()
        .unwrap_or("")
        .to_string();
    payload.timestamp = 1625097600; // 2021-07-01 dummy timestamp
    payload.next_key_seed = seed_b58.clone();
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let recipient_pubkey =
        human_money_core::services::crypto::get_pubkey_from_user_id(&recipient.user_id).unwrap();
    let derived_recv =
        human_money_core::test_utils::derive_recipient_holder_key(recipient, &seed_b58);
    tx.receiver_ephemeral_pub_hash = Some(get_hash(derived_recv.verifying_key().to_bytes()));
    tx.receiver_commitment_hash = Some(get_hash(derived_recv.commitment_bytes().unwrap()));

    tx.privacy_guard = Some(
        human_money_core::services::crypto::encrypt_recipient_payload(
            &payload_bytes,
            &recipient_pubkey,
            &recipient.user_id,
        )
        .unwrap(),
    );
}

/// Chooses a random transaction (except `init`) and makes its amount negative.
fn mutate_to_negative_amount(voucher: &mut Voucher, rng: &mut impl Rng) -> String {
    if voucher.transactions.len() < 2 {
        return "No non-init transaction to mutate".to_string();
    }
    let tx_index = rng.gen_range(1..voucher.transactions.len());

    if let Some(tx) = voucher.transactions.get_mut(tx_index)
        && let Ok(mut amount) = Decimal::from_str(&tx.amount)
        && amount > Decimal::ZERO
    {
        amount.set_sign_negative(true);
        tx.amount = amount.to_string();
        return format!("Set tx[{}] amount to negative: {}", tx_index, tx.amount);
    }
    "Failed to apply negative amount mutation".to_string()
}

/// Chooses a random split transaction and makes its remainder negative.
fn mutate_to_negative_remainder(voucher: &mut Voucher, rng: &mut impl Rng) -> String {
    // Find all indices of transactions that have a remainder
    let splittable_indices: Vec<usize> = voucher
        .transactions
        .iter()
        .enumerate()
        .filter(|(_, tx)| tx.sender_remaining_amount.is_some())
        .map(|(i, _)| i)
        .collect();

    if let Some(&tx_index) = splittable_indices.choose(rng)
        && let Some(tx) = voucher.transactions.get_mut(tx_index)
        && let Some(remainder_str) = &tx.sender_remaining_amount
        && let Ok(mut remainder) = Decimal::from_str(remainder_str)
        && remainder > Decimal::ZERO
    {
        remainder.set_sign_negative(true);
        tx.sender_remaining_amount = Some(remainder.to_string());
        return format!("Set tx[{}] remainder to negative: {}", tx_index, remainder);
    }
    "No suitable split transaction found to mutate".to_string()
}

/// Moves `t_type` "init" to a random invalid position.
fn mutate_init_to_wrong_position(voucher: &mut Voucher, rng: &mut impl Rng) -> String {
    if voucher.transactions.len() < 2 {
        return "Not enough transactions to move 'init' type".to_string();
    }
    let tx_index = rng.gen_range(1..voucher.transactions.len());

    if let Some(tx) = voucher.transactions.get_mut(tx_index) {
        tx.t_type = "init".to_string();
        return format!("Set tx[{}] t_type to 'init'", tx_index);
    }
    "Failed to move 'init' t_type".to_string()
}

/// Takes a `VoucherSignature` and invalidates it by manipulating signature data.
fn mutate_invalidate_signature(voucher: &mut Voucher) -> String {
    if let Some(sig) = voucher.signatures.get_mut(0) {
        sig.signature = "invalid_signature_data".to_string();
        return "Invalidated signature of first VoucherSignature".to_string();
    }
    "No VoucherSignature found to invalidate".to_string()
}

/// Defines various attack strategies for the fuzzer.
#[derive(Debug, Clone, Copy)]
enum FuzzingStrategy {
    /// Manipulates a `VoucherSignature` to test validation.
    InvalidateSignature,
    /// Sets a transaction amount to a negative value.
    SetNegativeTransactionAmount,
    /// Sets the remainder of a split to a negative value.
    SetNegativeRemainderAmount,
    /// Moves an `init` transaction to an invalid position.
    SetInitTransactionInWrongPosition,
    /// Performs a random structural mutation (the old approach).
    GenericRandomMutation,
}

/// Creates a fresh, empty in-memory wallet for an actor.
fn setup_test_wallet(identity: &UserIdentity) -> Wallet {
    setup_in_memory_wallet(identity)
}

/// Creates empty `NewVoucherData` for testing purposes.
fn new_test_voucher_data(creator_id: String) -> NewVoucherData {
    NewVoucherData {
        validity_duration: Some("P5Y".to_string()), // Increased to 5 years to meet minimum validity
        non_redeemable_test_voucher: false,
        nominal_value: ValueDefinition {
            amount: "100".to_string(),
            ..Default::default()
        },
        collateral: Some(Collateral::default()),
        creator_profile: human_money_core::models::profile::PublicProfile {
            id: Some(creator_id),
            ..Default::default()
        },
        layer2_anchor: None,
        required_signatures: std::collections::BTreeMap::new(),
    }
}

/// Creates a valid personal guarantee for a given voucher.
fn create_guarantor_signature(
    voucher: &Voucher,
    guarantor_identity: &UserIdentity,
    organization: Option<&str>,
    gender: &str,
) -> VoucherSignature {
    let mut sig_obj = VoucherSignature {
        voucher_id: voucher.voucher_id.clone(),
        signer_id: guarantor_identity.user_id.clone(),
        role: "guarantor".to_string(),
        signature_time: get_current_timestamp(),
        details: Some(human_money_core::models::profile::PublicProfile {
            first_name: Some("Garant".to_string()),
            last_name: Some("Test".to_string()),
            organization: organization.map(String::from),
            gender: Some(gender.to_string()),
            ..Default::default()
        }),
        ..Default::default()
    };

    let mut sig_obj_for_id = sig_obj.clone();
    sig_obj_for_id.signature_id = "".to_string();
    sig_obj_for_id.signature = "".to_string();
    let init_t_id = &voucher.transactions[0].t_id;
    let id_hash = get_hash_from_slices(&[
        to_canonical_json(&sig_obj_for_id).unwrap().as_bytes(),
        init_t_id.as_bytes(),
    ]);

    sig_obj.signature_id = id_hash;
    let signature = sign_ed25519(
        &guarantor_identity.signing_key,
        sig_obj.signature_id.as_bytes(),
    );
    sig_obj.signature = bs58::encode(signature.to_bytes()).into_string();
    sig_obj
}

/// Simulates a hacker action: Wraps a (manipulated) voucher into a container.
fn create_hacked_bundle_and_container(
    hacker_identity: &UserIdentity,
    victim_id: &str,
    malicious_voucher: Voucher,
) -> Vec<u8> {
    let mut bundle = TransactionBundle {
        schema_version: 1,
        causal_outputs: Default::default(),
        bundle_id: "".to_string(),
        sender_id: hacker_identity.user_id.clone(),
        recipient_id: victim_id.to_string(),
        vouchers: vec![malicious_voucher],
        timestamp: get_current_timestamp(),
        notes: Some("Hacked".to_string()),
        sender_signature: "".to_string(),
        forwarded_fingerprints: Vec::new(),
        quarantine_pairs: Vec::new(),
        sender_profile_name: None,
        wot_sync_json: None,
        contact_card_json: None,
        anchor_manifests: Default::default(),
        genesis_tickets: Vec::new(),
        root_mig_sigs: Default::default(),
        quorum_certificates: Vec::new(),
    };
    let bundle_json_for_id = to_canonical_json(&bundle).unwrap();
    bundle.bundle_id = get_hash(bundle_json_for_id);
    let signature = sign_ed25519(&hacker_identity.signing_key, bundle.bundle_id.as_bytes());
    bundle.sender_signature = bs58::encode(signature.to_bytes()).into_string();
    let signed_bundle_bytes = serde_json::to_vec(&bundle).unwrap();
    let secure_container = SecureContainer::seal(
        hacker_identity,
        &ContainerConfig::TargetDid(victim_id.to_string(), PrivacyMode::TrialDecryption),
        &signed_bundle_bytes,
        PayloadType::TransactionBundle,
    )
    .unwrap();
    serde_json::to_vec(&secure_container).unwrap()
}

/// Creates and signs a (potentially manipulated) transaction.
fn create_hacked_tx(
    signer_key: impl Into<human_money_core::services::crypto::EphemeralKey>,
    identity_key: Option<&ed25519_dalek::SigningKey>,
    mut hacked_tx: Transaction,
    v_id: &str,
) -> Transaction {
    let signer_key = signer_key.into();
    hacked_tx.t_id = "".to_string();
    hacked_tx.layer2_signature = None;
    hacked_tx.sender_identity_signature = None;

    // V3 (SST) rule: strip trap_data/privacy_guard before hashing so the t_id
    // preimage matches production; both are restored afterwards.
    let stored_trap_data = hacked_tx.trap_data.take();
    let stored_privacy_guard = hacked_tx.privacy_guard.take();
    let tx_json_for_id = to_canonical_json(&hacked_tx).unwrap();
    hacked_tx.t_id = get_hash(tx_json_for_id);
    hacked_tx.trap_data = stored_trap_data;
    hacked_tx.privacy_guard = stored_privacy_guard;

    // 1. Layer 2 Signature: Sign(payload_hash) with ephemeral key
    let t_id_raw = bs58::decode(&hacked_tx.t_id).into_vec().unwrap_or_default();

    let sender_pub_raw = hacked_tx
        .sender_ephemeral_pub
        .as_ref()
        .map(|s| bs58::decode(s).into_vec().unwrap_or_default())
        .unwrap_or_default();

    let to_32 = |v: Vec<u8>| {
        let mut arr = [0u8; 32];
        let len = v.len().min(32);
        arr[..len].copy_from_slice(&v[..len]);
        arr
    };

    let challenge_ds_tag = if hacked_tx.t_type == "init" {
        hacked_tx.t_id.clone()
    } else {
        hacked_tx
            .trap_data
            .as_ref()
            .map(|td| td.ds_tag.clone())
            .unwrap_or_else(|| hacked_tx.t_id.clone())
    };

    let (c_str, p_str, sc_str, zx_str, zh_str) = match &hacked_tx.trap_data {
        Some(td) => (
            td.commitment_c.as_str(),
            td.trap_p.as_str(),
            td.sigma_c.as_str(),
            td.sigma_z_x.as_str(),
            td.sigma_z_h.as_str(),
        ),
        None => (
            human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
            human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
            human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
            human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
            human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
        ),
    };
    let encrypted_timestamp =
        human_money_core::services::conflict_manager::encrypt_transaction_timestamp(&hacked_tx)
            .unwrap_or(0);
    let created_at_ms =
        human_money_core::services::utils::parse_timestamp_ms(&hacked_tx.t_time).unwrap_or(0);

    let payload_hash = human_money_core::services::l2_gateway::calculate_l2_payload_hash_raw(
        v_id,
        &challenge_ds_tag,
        &to_32(t_id_raw.clone()),
        &to_32(sender_pub_raw),
        c_str,
        p_str,
        sc_str,
        zx_str,
        zh_str,
        encrypted_timestamp,
        created_at_ms,
        hacked_tx.deletable_at.as_deref(),
        &human_money_core::services::l2_gateway::privacy_guard_commitment(
            hacked_tx.privacy_guard.as_deref(),
        ),
    );

    let l2_sig = signer_key.sign(&payload_hash);
    hacked_tx.layer2_signature = Some(bs58::encode(l2_sig.to_bytes()).into_string());

    // 2. Sender Identity Signature (L1): Optional, if sender_id is present
    if let Some(id_key) = identity_key
        && hacked_tx.sender_id.is_some()
    {
        let sig = sign_ed25519(id_key, &t_id_raw);
        hacked_tx.sender_identity_signature = Some(bs58::encode(sig.to_bytes()).into_string());
    }

    hacked_tx
}

/// **NEW STUB:** Creates test voucher data for the new tests.
fn create_test_voucher_data_with_amount(
    creator_profile: human_money_core::models::profile::PublicProfile,
    amount: &str,
) -> NewVoucherData {
    NewVoucherData {
        validity_duration: Some("P5Y".to_string()),
        non_redeemable_test_voucher: false,
        nominal_value: ValueDefinition {
            amount: amount.to_string(),
            ..Default::default()
        },
        collateral: Some(Collateral::default()),
        creator_profile,
        layer2_anchor: None,
        required_signatures: std::collections::BTreeMap::new(),
    }
}

/// Adds P2PKH fields (Anchor Reveal, Next Anchor, L2 Signature) to a manual transaction.

fn generate_valid_trap_for_test(
    tx: &Transaction,
    sender_permanent_key: &ed25519_dalek::SigningKey,
    holder_secret: &human_money_core::services::crypto::EphemeralKey,
) -> human_money_core::models::voucher::TrapData {
    use human_money_core::services::crypto::get_hash_from_slices;
    use human_money_core::services::trap_manager::generate_sst_v5_proof;

    let mut stripped = tx.clone();
    stripped.t_id = String::new();
    stripped.layer2_signature = None;
    stripped.sender_identity_signature = None;
    stripped.trap_data = None;
    stripped.privacy_guard = None;
    let t_id = get_hash(to_canonical_json(&stripped).unwrap());

    let prev_hash_bytes = bs58::decode(&tx.prev_hash).into_vec().unwrap_or_default();
    let eph_bytes = bs58::decode(tx.sender_ephemeral_pub.as_deref().unwrap_or_default())
        .into_vec()
        .unwrap_or_default();
    let ds_tag = get_hash_from_slices(&[&prev_hash_bytes, &eph_bytes]);
    let guard_hash = human_money_core::services::l2_gateway::privacy_guard_commitment(
        tx.privacy_guard.as_deref(),
    );

    generate_sst_v5_proof(
        sender_permanent_key,
        &holder_secret.blinding_scalar().unwrap(),
        &holder_secret.public_point().unwrap(),
        &holder_secret.commitment_point().unwrap(),
        &ds_tag,
        &t_id,
        &guard_hash,
    )
    .unwrap()
}

fn add_p2pkh_layer(
    tx: &mut Transaction,
    holder_secret: impl Into<human_money_core::services::crypto::EphemeralKey>,
) {
    let holder_secret = holder_secret.into();
    let holder_pub = holder_secret.verifying_key();
    let holder_pub_str = bs58::encode(holder_pub.to_bytes()).into_string();

    // Generate next holder key (random) for the receiver anchor
    let mut rng = thread_rng();
    let mut random_bytes = [0u8; 32];
    rng.fill(&mut random_bytes);
    let next_secret = ed25519_dalek::SigningKey::from_bytes(&random_bytes);
    let next_pub = next_secret.verifying_key();
    let next_pub_str = bs58::encode(next_pub.to_bytes()).into_string();
    let next_hash = get_hash(next_pub_str);

    tx.sender_ephemeral_pub = Some(holder_pub_str.clone());
    tx.receiver_ephemeral_pub_hash = Some(next_hash);
    tx.receiver_commitment_hash = Some(get_hash(b"test-recv-commitment"));
    tx.change_ephemeral_pub_hash = None; // Default: no change
    tx.change_commitment_hash = None;
    tx.layer2_signature = None;
    tx.t_id = "".to_string();
}

fn setup_hacker_owned_voucher_with_guarantor() -> (Wallet, Voucher) {
    let mut issuer_wallet = setup_test_wallet(&ACTORS.issuer);
    let mut hacker_wallet = setup_test_wallet(&ACTORS.hacker);
    let voucher_data = new_test_voucher_data(ACTORS.issuer.user_id.clone());
    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);

    let mut valid_voucher = human_money_core::models::voucher::Voucher::create_with_key(
        voucher_data,
        standard,
        standard_hash,
        &ACTORS.issuer.signing_key,
    )
    .unwrap();
    let guarantor_sig = create_guarantor_signature(&valid_voucher, &ACTORS.guarantor1, None, "0");
    valid_voucher.signatures.push(guarantor_sig);
    let local_id =
        Wallet::calculate_local_instance_id(&valid_voucher, &ACTORS.issuer.user_id).unwrap();

    issuer_wallet.voucher_store.vouchers.insert(
        local_id.clone(),
        VoucherInstance {
            voucher: valid_voucher,
            status: VoucherStatus::Active,
            local_instance_id: local_id.clone(),
        },
    );

    let request = human_money_core::wallet::MultiTransferRequest {
        recipient_id: ACTORS.hacker.user_id.clone(),
        sources: vec![human_money_core::wallet::SourceTransfer {
            local_instance_id: local_id,
            amount_to_send: "100".to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };

    let mut standards = std::collections::HashMap::new();
    standards.insert(standard.immutable.identity.uuid.clone(), standard.clone());

    let bundle = SignatureBypassGuard::run(|| {
        issuer_wallet
            .execute_multi_transfer_and_bundle(&ACTORS.issuer, &standards, request, None)
            .unwrap()
    });
    hacker_wallet
        .process_encrypted_transaction_bundle(
            &ACTORS.hacker,
            &bundle.bundle_bytes,
            None,
            &standards,
        )
        .unwrap();
    let hacker_local_id = hacker_wallet
        .voucher_store
        .vouchers
        .keys()
        .next()
        .unwrap()
        .clone();
    let victim_request = human_money_core::wallet::MultiTransferRequest {
        recipient_id: ACTORS.victim.user_id.clone(),
        sources: vec![human_money_core::wallet::SourceTransfer {
            local_instance_id: hacker_local_id,
            amount_to_send: "100".to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };
    let victim_bundle = hacker_wallet
        .execute_multi_transfer_and_bundle(&ACTORS.hacker, &standards, victim_request, None)
        .unwrap();
    let victim_voucher = human_money_core::services::bundle_processor::open_and_verify_bundle(
        &ACTORS.victim,
        &victim_bundle.bundle_bytes,
    )
    .unwrap()
    .vouchers
    .into_iter()
    .next()
    .unwrap();
    (setup_test_wallet(&ACTORS.victim), victim_voucher)
}

// ===================================================================================
// ATTACK CLASS 1 & 4: TAMPERING WITH MASTER DATA & GUARANTEES
// ===================================================================================
/// Attack invariant: intact vouchers process cleanly (baseline), while mutating nominal value
/// fails with `ValidationError::InvalidVoucherHash` and mutating guarantor metadata fails with
/// `ValidationError::InvalidSignatureId`.
#[test]
fn test_attack_tamper_core_data_and_guarantors() {
    let (mut victim_wallet, base_voucher) = setup_hacker_owned_voucher_with_guarantor();
    let mut standards_for_victim = std::collections::HashMap::new();
    standards_for_victim.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD.0.clone(),
    );

    // Positive baseline: untampered transfer from hacker to victim succeeds without bypass.
    let clean_container = create_hacked_bundle_and_container(
        &ACTORS.hacker,
        &ACTORS.victim.user_id,
        base_voucher.clone(),
    );
    let mut baseline_victim = setup_test_wallet(&ACTORS.victim);
    baseline_victim
        .process_encrypted_transaction_bundle(
            &ACTORS.victim,
            &clean_container,
            None,
            &standards_for_victim,
        )
        .expect("baseline untampered voucher bundle must process cleanly");

    // Scenario 1a: nominal value inflation fails with InvalidVoucherHash.
    let mut inflated_voucher = base_voucher.clone();
    inflated_voucher.nominal_value.amount = "9999".to_string();
    let inflated_container = create_hacked_bundle_and_container(
        &ACTORS.hacker,
        &ACTORS.victim.user_id,
        inflated_voucher,
    );
    let inflated_res = victim_wallet.process_encrypted_transaction_bundle(
        &ACTORS.victim,
        &inflated_container,
        None,
        &standards_for_victim,
    );
    assert!(
        matches!(
            inflated_res,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidVoucherHash
            ))
        ),
        "expected ValidationError::InvalidVoucherHash on inflated nominal value, got {inflated_res:?}"
    );

    // Scenario 4a: guarantor metadata tamper fails with InvalidSignatureId.
    let mut tampered_guarantor_voucher = base_voucher;
    let guarantor_sig_to_tamper = tampered_guarantor_voucher
        .signatures
        .get_mut(1)
        .expect("Test voucher must have a guarantor signature at index 1");
    guarantor_sig_to_tamper
        .details
        .get_or_insert_with(Default::default)
        .first_name = Some("Mallory".to_string());

    let tampered_container = create_hacked_bundle_and_container(
        &ACTORS.hacker,
        &ACTORS.victim.user_id,
        tampered_guarantor_voucher,
    );
    let process_result = victim_wallet.process_encrypted_transaction_bundle(
        &ACTORS.victim,
        &tampered_container,
        None,
        &standards_for_victim,
    );
    assert!(
        matches!(
            process_result,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidSignatureId { .. }
            ))
        ),
        "Processing must fail with InvalidSignatureId due to manipulated guarantor metadata. Got: {:?}",
        process_result
    );
}

// ===================================================================================
// ATTACK CLASS 2: FORGERY OF TRANSACTION HISTORY
// ===================================================================================
#[test]
fn test_attack_tamper_transaction_history() {
    // ### SETUP ###
    let mut alice_wallet = setup_test_wallet(&ACTORS.alice);
    let mut bob_wallet_hacker = setup_test_wallet(&ACTORS.bob);
    let data = new_test_voucher_data(ACTORS.alice.user_id.clone());

    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);

    let voucher_a = human_money_core::models::voucher::Voucher::create_with_key(
        data,
        standard,
        standard_hash,
        &ACTORS.alice.signing_key,
    )
    .unwrap();
    let local_id_a =
        Wallet::calculate_local_instance_id(&voucher_a, &ACTORS.alice.user_id).unwrap();

    let instance_a = VoucherInstance {
        voucher: voucher_a,
        status: VoucherStatus::Active,
        local_instance_id: local_id_a.clone(),
    };
    alice_wallet
        .voucher_store
        .vouchers
        .insert(local_id_a.clone(), instance_a);
    let request = human_money_core::wallet::MultiTransferRequest {
        recipient_id: ACTORS.bob.user_id.clone(),
        sources: vec![human_money_core::wallet::SourceTransfer {
            local_instance_id: local_id_a.clone(),
            amount_to_send: "100".to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };

    let mut standards = std::collections::HashMap::new();
    standards.insert(standard.immutable.identity.uuid.clone(), standard.clone());

    let human_money_core::wallet::CreateBundleResult {
        bundle_bytes: container_to_bob,
        ..
    } = alice_wallet
        .execute_multi_transfer_and_bundle(&ACTORS.alice, &standards, request, None)
        .unwrap();
    let mut standards_for_bob = std::collections::HashMap::new();
    standards_for_bob.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD.0.clone(),
    );
    bob_wallet_hacker
        .process_encrypted_transaction_bundle(
            &ACTORS.bob,
            &container_to_bob,
            None,
            &standards_for_bob,
        )
        .unwrap();
    let voucher_in_bob_wallet = &bob_wallet_hacker
        .voucher_store
        .vouchers
        .iter()
        .next()
        .unwrap()
        .1
        .voucher;

    let bob_key = bob_wallet_hacker
        .rederive_secret_seed(voucher_in_bob_wallet, &ACTORS.bob)
        .unwrap();

    // Positive baseline: intact voucher allows transfer creation.
    human_money_core::models::voucher::Transaction::create(
        voucher_in_bob_wallet,
        standard,
        &ACTORS.bob.user_id,
        &ACTORS.bob.signing_key,
        &bob_key,
        &ACTORS.victim.user_id,
        "100",
        None,
    )
    .expect("baseline untampered history must allow transfer creation");

    // ### ATTACK ###
    let mut voucher_with_tampered_history = voucher_in_bob_wallet.clone();
    voucher_with_tampered_history.transactions[0].layer2_signature =
        Some("invalid_signature".to_string());

    let transfer_attempt_result = human_money_core::models::voucher::Transaction::create(
        &voucher_with_tampered_history,
        standard,
        &ACTORS.bob.user_id,
        &ACTORS.bob.signing_key,
        &bob_key,
        &ACTORS.victim.user_id,
        "100",
        None,
    );
    assert!(
        matches!(
            transfer_attempt_result,
            Err(VoucherCoreError::Validation(
                ValidationError::SignatureDecodeError(_)
            ))
        ),
        "expected SignatureDecodeError on tampered layer2_signature, got {transfer_attempt_result:?}"
    );
}

// ===================================================================================
// ATTACK CLASS 3: CREATION OF A LOGICALLY INCONSISTENT TRANSACTION
// ===================================================================================
#[test]
fn test_attack_create_inconsistent_transaction() {
    // ### SETUP ###
    let mut issuer_wallet = setup_test_wallet(&ACTORS.issuer);
    let mut hacker_wallet = setup_test_wallet(&ACTORS.hacker);
    let mut victim_wallet = setup_test_wallet(&ACTORS.victim);
    let data = new_test_voucher_data(ACTORS.issuer.user_id.clone());

    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);

    let initial_voucher = human_money_core::models::voucher::Voucher::create_with_key(
        data,
        standard,
        standard_hash,
        &ACTORS.issuer.signing_key,
    )
    .unwrap();
    let local_id_issuer =
        Wallet::calculate_local_instance_id(&initial_voucher, &ACTORS.issuer.user_id).unwrap();
    let instance_i = VoucherInstance {
        voucher: initial_voucher,
        status: VoucherStatus::Active,
        local_instance_id: local_id_issuer.clone(),
    };
    issuer_wallet
        .voucher_store
        .vouchers
        .insert(local_id_issuer.clone(), instance_i);
    let request = human_money_core::wallet::MultiTransferRequest {
        recipient_id: ACTORS.hacker.user_id.clone(),
        sources: vec![human_money_core::wallet::SourceTransfer {
            local_instance_id: local_id_issuer.clone(),
            amount_to_send: "100".to_string(),
        }],
        notes: None,
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };

    let mut standards = std::collections::HashMap::new();
    standards.insert(standard.immutable.identity.uuid.clone(), standard.clone());

    let human_money_core::wallet::CreateBundleResult {
        bundle_bytes: container_to_hacker,
        ..
    } = issuer_wallet
        .execute_multi_transfer_and_bundle(&ACTORS.issuer, &standards, request, None)
        .unwrap();
    let mut standards_for_hacker = std::collections::HashMap::new();
    standards_for_hacker.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD.0.clone(),
    );
    hacker_wallet
        .process_encrypted_transaction_bundle(
            &ACTORS.hacker,
            &container_to_hacker,
            None,
            &standards_for_hacker,
        )
        .unwrap();
    let voucher_in_hacker_wallet = &hacker_wallet
        .voucher_store
        .vouchers
        .values()
        .next()
        .unwrap()
        .voucher;
    let hacker_holder_secret = hacker_wallet
        .rederive_secret_seed(voucher_in_hacker_wallet, &ACTORS.hacker)
        .unwrap();

    // ### SZENARIO 3a: OVERSPENDING ###
    let mut overspend_voucher = voucher_in_hacker_wallet.clone();
    let mut overspend_tx_unsigned = Transaction {
        prev_hash: get_hash(
            to_canonical_json(overspend_voucher.transactions.last().unwrap()).unwrap(),
        ),
        t_time: get_current_timestamp(),
        sender_id: Some(ACTORS.hacker.user_id.clone()),
        recipient_id: human_money_core::models::voucher::ANONYMOUS_ID.to_string(),
        amount: "150".to_string(), // Overspending: 150 > 100
        t_type: "transfer".to_string(),
        trap_data: None,
        ..Default::default()
    };
    add_p2pkh_layer(&mut overspend_tx_unsigned, &hacker_holder_secret);
    let v_id =
        human_money_core::services::l2_gateway::extract_layer2_voucher_id(voucher_in_hacker_wallet)
            .unwrap();
    attach_test_privacy_guard(
        &mut overspend_tx_unsigned,
        &v_id,
        &ACTORS.victim.identity,
        &ACTORS.hacker.user_id,
    );
    overspend_tx_unsigned.trap_data = Some(generate_valid_trap_for_test(
        &overspend_tx_unsigned,
        &ACTORS.hacker.signing_key,
        &hacker_holder_secret,
    ));
    let overspend_tx = create_hacked_tx(
        &hacker_holder_secret,
        Some(&ACTORS.hacker.signing_key),
        overspend_tx_unsigned,
        &v_id,
    );
    overspend_voucher.transactions.push(overspend_tx);
    let hacked_container = create_hacked_bundle_and_container(
        &ACTORS.hacker,
        &ACTORS.victim.user_id,
        overspend_voucher,
    );
    let mut standards_for_victim = std::collections::HashMap::new();
    standards_for_victim.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD.0.clone(),
    );
    let process_result = victim_wallet.process_encrypted_transaction_bundle(
        &ACTORS.victim,
        &hacked_container,
        None,
        &standards_for_victim,
    );

    assert!(
        matches!(
            process_result,
            Err(VoucherCoreError::Validation(
                ValidationError::InsufficientFundsInChain { .. }
            ))
        ),
        "Processing must fail with InsufficientFundsInChain on overspending attempt. Got: {:?}",
        process_result
    );
}

#[test]
fn test_attack_inconsistent_split_transaction() {
    // ### SETUP ###
    let hacker_identity = &ACTORS.hacker;
    let data = new_test_voucher_data(hacker_identity.user_id.clone());
    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let voucher = human_money_core::models::voucher::Voucher::create_with_key(
        data,
        standard,
        standard_hash,
        &hacker_identity.signing_key,
    )
    .unwrap();

    // ### ATTACK ###
    let mut inconsistent_split_voucher = voucher.clone();
    let holder_key = derive_holder_key(&voucher, &hacker_identity.signing_key);

    // Hacker creates a split transaction with incorrect sum (100 -> 30 + 80 = 110)
    let mut inconsistent_tx_unsigned = Transaction {
        prev_hash: get_hash(
            to_canonical_json(inconsistent_split_voucher.transactions.last().unwrap()).unwrap(),
        ),
        t_time: get_current_timestamp(),
        sender_id: Some(hacker_identity.user_id.clone()),
        recipient_id: human_money_core::models::voucher::ANONYMOUS_ID.to_string(),
        amount: "30".to_string(),
        sender_remaining_amount: Some("80".to_string()), // Incorrect remainder
        t_type: "split".to_string(),
        trap_data: None,
        ..Default::default()
    };
    add_p2pkh_layer(&mut inconsistent_tx_unsigned, &holder_key);
    // Provide valid distinct change anchors so validation reaches amount conservation (InsufficientFundsInChain).
    inconsistent_tx_unsigned.change_ephemeral_pub_hash =
        Some(get_hash(b"change-ephemeral-key-anchor"));
    inconsistent_tx_unsigned.change_commitment_hash =
        Some(get_hash(b"change-commitment-key-anchor"));
    inconsistent_tx_unsigned.trap_data = Some(generate_valid_trap_for_test(
        &inconsistent_tx_unsigned,
        &ACTORS.hacker.signing_key,
        &holder_key,
    ));
    let v_id = human_money_core::services::l2_gateway::extract_layer2_voucher_id(&voucher).unwrap();
    let inconsistent_tx = create_hacked_tx(
        &holder_key,
        Some(&ACTORS.hacker.signing_key),
        inconsistent_tx_unsigned,
        &v_id,
    );
    inconsistent_split_voucher
        .transactions
        .push(inconsistent_tx);

    // ### VALIDATION ###
    let result = voucher_validation::validate_voucher_against_standard(
        &inconsistent_split_voucher,
        standard,
    );

    assert!(
        matches!(
            result,
            Err(VoucherCoreError::Validation(
                ValidationError::InsufficientFundsInChain { .. }
            ))
        ),
        "Validation must fail with InsufficientFundsInChain on inconsistent split (30+80 > 100), got {result:?}"
    );
}

#[test]
fn test_attack_init_amount_mismatch() {
    // ### SETUP ###
    let hacker_identity = &ACTORS.hacker;
    let data = new_test_voucher_data(hacker_identity.user_id.clone());
    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let mut voucher = human_money_core::models::voucher::Voucher::create_with_key(
        data,
        standard,
        standard_hash,
        &hacker_identity.signing_key,
    )
    .unwrap();

    // ### ATTACK ###
    voucher.transactions[0].amount = "101.00".to_string();

    // ### VALIDATION ###
    let result = SignatureBypassGuard::run(|| {
        voucher_validation::validate_voucher_against_standard(&voucher, standard)
    });

    assert!(matches!(
        result.unwrap_err(),
        VoucherCoreError::Validation(ValidationError::InitAmountMismatch { .. })
    ));
}

#[test]
fn test_attack_negative_or_zero_amount_transaction() {
    // ### SETUP ###
    let hacker_identity = &ACTORS.hacker;
    let data = new_test_voucher_data(hacker_identity.user_id.clone());
    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let voucher = human_money_core::models::voucher::Voucher::create_with_key(
        data,
        standard,
        standard_hash,
        &hacker_identity.signing_key,
    )
    .unwrap();

    // ### ATTACK 1: Negative Amount ###
    let negative_tx_unsigned = Transaction {
        amount: "-10.00".to_string(),
        prev_hash: get_hash(to_canonical_json(voucher.transactions.last().unwrap()).unwrap()),
        t_time: get_current_timestamp(),
        sender_id: Some(hacker_identity.user_id.clone()),
        recipient_id: human_money_core::models::voucher::ANONYMOUS_ID.to_string(),
        t_type: "transfer".to_string(),
        ..Default::default()
    };

    let mut voucher_with_negative_tx = voucher.clone();
    voucher_with_negative_tx
        .transactions
        .push(negative_tx_unsigned);

    let result_negative = SignatureBypassGuard::run(|| {
        voucher_validation::validate_voucher_against_standard(&voucher_with_negative_tx, standard)
    });
    assert!(matches!(
        result_negative.unwrap_err(),
        VoucherCoreError::Validation(ValidationError::NegativeOrZeroAmount { .. })
    ));

    // ### ATTACK 2: Zero Amount ###
    let zero_tx_unsigned = Transaction {
        amount: "0.00".to_string(),
        prev_hash: get_hash(to_canonical_json(voucher.transactions.last().unwrap()).unwrap()),
        t_time: get_current_timestamp(),
        sender_id: Some(hacker_identity.user_id.clone()),
        recipient_id: human_money_core::models::voucher::ANONYMOUS_ID.to_string(),
        t_type: "transfer".to_string(),
        ..Default::default()
    };
    let mut voucher_with_zero_tx = voucher;
    voucher_with_zero_tx.transactions.push(zero_tx_unsigned);

    let result_zero = SignatureBypassGuard::run(|| {
        voucher_validation::validate_voucher_against_standard(&voucher_with_zero_tx, standard)
    });
    assert!(matches!(
        result_zero.unwrap_err(),
        VoucherCoreError::Validation(ValidationError::NegativeOrZeroAmount { .. })
    ));
}

#[test]
fn test_attack_invalid_precision_in_nominal_value() {
    let creator_identity = &ACTORS.issuer;
    let mut voucher_data = new_test_voucher_data(creator_identity.user_id.clone());
    voucher_data.nominal_value.amount = "100.12345".to_string(); // 5 instead of allowed 4

    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);

    let creation_result = human_money_core::models::voucher::Voucher::create_with_key(
        voucher_data,
        standard,
        standard_hash,
        &creator_identity.signing_key,
    );
    assert!(
        matches!(
            creation_result,
            Err(human_money_core::error::VoucherCoreError::AmountPrecisionExceeded { .. })
        ),
        "create_with_key must directly reject excess precision, got: {:?}",
        creation_result
    );
}

#[test]
fn test_attack_full_transfer_amount_mismatch() {
    let (standard, _) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let (public_key, signing_key) =
        crypto::generate_ed25519_keypair_for_tests(Some("creator_stub"));
    let user_id = crypto::create_user_id(&public_key, Some("cs")).unwrap();
    let creator_identity = UserIdentity {
        signing_key,
        public_key,
        user_id: user_id.clone(),
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };
    let creator = human_money_core::models::profile::PublicProfile {
        id: Some(user_id),
        first_name: Some("Stub".to_string()),
        last_name: Some("Creator".to_string()),
        ..Default::default()
    };
    let voucher_data = create_test_voucher_data_with_amount(creator.clone(), "100");
    let mut voucher = human_money_core::models::voucher::Voucher::create_with_key(
        voucher_data,
        standard,
        &REGULAR_TEST_STANDARD.1,
        &creator_identity.signing_key,
    )
    .unwrap();

    let holder_key =
        human_money_core::test_utils::derive_holder_key(&voucher, &creator_identity.signing_key);
    let eph_pub_str = bs58::encode(holder_key.verifying_key().to_bytes()).into_string();
    let prev_hash = get_hash(to_canonical_json(voucher.transactions.last().unwrap()).unwrap());
    let ds_tag = crypto::get_ds_tag(&prev_hash, &eph_pub_str).unwrap();
    let (recv_e, recv_c) =
        crypto::derive_stealth_output_pair(&creator_identity.public_key, &[0x44u8; 32]).unwrap();
    let mut malicious_tx = Transaction {
        t_id: String::new(),
        prev_hash,
        t_type: "transfer".to_string(),
        amount: "99.00".to_string(),
        sender_id: Some(creator.id.expect("Creator ID should exist")),
        recipient_id: human_money_core::models::voucher::ANONYMOUS_ID.to_string(),
        t_time: get_current_timestamp(),
        sender_remaining_amount: None,
        sender_ephemeral_pub: Some(eph_pub_str),
        receiver_ephemeral_pub_hash: Some(get_hash(recv_e.compress().to_bytes())),
        receiver_commitment_hash: Some(get_hash(recv_c.compress().to_bytes())),
        ..Default::default()
    };
    malicious_tx.t_id = get_hash(to_canonical_json(&malicious_tx).unwrap());
    malicious_tx.trap_data = Some(
        human_money_core::services::trap_manager::generate_sst_v5_proof(
            &creator_identity.signing_key,
            &holder_key.blinding_scalar().unwrap(),
            &holder_key.public_point().unwrap(),
            &holder_key.commitment_point().unwrap(),
            &ds_tag,
            &malicious_tx.t_id,
            "",
        )
        .unwrap(),
    );
    voucher.transactions.push(malicious_tx);

    let result = SignatureBypassGuard::run(|| {
        voucher_validation::validate_voucher_against_standard(&voucher, standard)
    });
    assert!(
        matches!(
            result,
            Err(VoucherCoreError::Validation(
                ValidationError::InsufficientFundsInChain { .. }
            ))
        ),
        "expected InsufficientFundsInChain for 99.00 mismatch on full transfer, got: {result:?}"
    );

    // Also verify overspending (> available 100.00) fails with InsufficientFundsInChain.
    let mut over_tx = voucher.transactions.pop().unwrap();
    over_tx.amount = "101.00".to_string();
    over_tx.t_id = String::new();
    over_tx.trap_data = None;
    over_tx.t_id = get_hash(to_canonical_json(&over_tx).unwrap());
    over_tx.trap_data = Some(
        human_money_core::services::trap_manager::generate_sst_v5_proof(
            &creator_identity.signing_key,
            &holder_key.blinding_scalar().unwrap(),
            &holder_key.public_point().unwrap(),
            &holder_key.commitment_point().unwrap(),
            &ds_tag,
            &over_tx.t_id,
            "",
        )
        .unwrap(),
    );
    voucher.transactions.push(over_tx);
    let result_over = SignatureBypassGuard::run(|| {
        voucher_validation::validate_voucher_against_standard(&voucher, standard)
    });
    assert!(
        matches!(
            result_over,
            Err(VoucherCoreError::Validation(
                ValidationError::InsufficientFundsInChain { .. }
            ))
        ),
        "expected InsufficientFundsInChain for 101.00 vs 100.00, got: {result_over:?}"
    );
}

#[test]
fn test_attack_remainder_in_full_transfer() {
    let (standard, _) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let (public_key, signing_key) =
        crypto::generate_ed25519_keypair_for_tests(Some("creator_stub_2"));
    let user_id = crypto::create_user_id(&public_key, Some("cs2")).unwrap();
    let creator_identity = UserIdentity {
        signing_key,
        public_key,
        user_id: user_id.clone(),
        mnemonic_entropy: None,
        mnemonic_language: None,
        has_bip39_passphrase: false,
    };
    let creator = human_money_core::models::profile::PublicProfile {
        id: Some(user_id),
        first_name: Some("Stub".to_string()),
        last_name: Some("Creator".to_string()),
        ..Default::default()
    };
    let voucher_data = create_test_voucher_data_with_amount(creator.clone(), "100");
    let mut voucher = human_money_core::models::voucher::Voucher::create_with_key(
        voucher_data,
        standard,
        &REGULAR_TEST_STANDARD.1,
        &creator_identity.signing_key,
    )
    .unwrap();

    let malicious_tx = Transaction {
        t_id: String::new(),
        prev_hash: get_hash(to_canonical_json(voucher.transactions.last().unwrap()).unwrap()),
        t_type: "transfer".to_string(),
        amount: "100.00".to_string(),
        sender_remaining_amount: Some("0.01".to_string()),
        sender_id: Some(creator.id.expect("Creator ID should exist")),
        recipient_id: human_money_core::models::voucher::ANONYMOUS_ID.to_string(),
        t_time: get_current_timestamp(),
        ..Default::default()
    };
    voucher.transactions.push(malicious_tx);

    let result = SignatureBypassGuard::run(|| {
        voucher_validation::validate_voucher_against_standard(&voucher, standard)
    });
    assert!(
        matches!(
            result,
            Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref m)))
                if m.contains("must not have a sender_remaining_amount")
        ),
        "expected InvalidTransaction about sender_remaining_amount, got {result:?}"
    );
}

// ===================================================================================
// ATTACK CLASS 5: STRUCTURAL INTEGRITY VERIFICATION VIA FUZZING
// ===================================================================================
/// Helper function for fuzzing test.
/// Attempts to perform a single random mutation and returns a description
/// of the change upon success.
fn mutate_value(val: &mut Value, rng: &mut impl Rng, current_path: &str) -> Option<String> {
    match val {
        Value::Object(map) => {
            if map.is_empty() {
                return None;
            }
            let keys: Vec<String> = map.keys().cloned().collect();
            // Shuffle keys to have a different order on each run
            let mut shuffled_keys = keys;
            shuffled_keys.shuffle(rng);

            for key in shuffled_keys {
                let new_path = format!("{}.{}", current_path, key);
                if let Some(desc) = mutate_value(map.get_mut(&key).unwrap(), rng, &new_path) {
                    return Some(desc);
                }
            }
        }
        Value::Array(arr) => {
            if arr.is_empty() {
                return None;
            }
            // Choose a random index to mutate
            let idx_to_mutate = rng.gen_range(0..arr.len());
            let new_path = format!("{}[{}]", current_path, idx_to_mutate);
            if let Some(desc) = mutate_value(&mut arr[idx_to_mutate], rng, &new_path) {
                return Some(desc);
            }
        }
        Value::String(s) => {
            let old_val = s.clone();
            *s = format!("{}-mutated", s);
            return Some(format!(
                "CHANGED path '{}' from '{}' to '{}'",
                current_path, old_val, s
            ));
        }
        Value::Number(n) => {
            let old_val = n.clone();
            let old_val_i64 = n.as_i64().unwrap_or(0);
            let mut new_val_num;
            loop {
                new_val_num = old_val_i64 + rng.gen_range(-10..10);
                if new_val_num != old_val_i64 {
                    break; // Ensure that the value actually changes
                }
            }
            *val = Value::Number(new_val_num.into());
            return Some(format!(
                "CHANGED path '{}' from '{}' to '{}'",
                current_path, old_val, val
            ));
        }
        Value::Bool(b) => {
            let old_val = *b;
            *b = !*b;
            return Some(format!(
                "FLIPPED path '{}' from '{}' to '{}'",
                current_path, old_val, b
            ));
        }
        Value::Null => {
            *val = Value::String("was_null".to_string());
            return Some(format!(
                "CHANGED path '{}' from null to 'was_null'",
                current_path
            ));
        }
    }
    None // No mutation performed in this branch
}

fn build_fuzzing_master_voucher(
    standard: &human_money_core::models::voucher_standard_definition::VoucherStandardDefinition,
    standard_hash: &str,
) -> Voucher {
    let mut data = new_test_voucher_data(ACTORS.issuer.user_id.clone());
    data.nominal_value.amount = "1000".to_string();

    let mut master_voucher = human_money_core::models::voucher::Voucher::create_with_key(
        data,
        standard,
        standard_hash,
        &ACTORS.issuer.signing_key,
    )
    .unwrap();

    master_voucher.signatures.push(create_guarantor_signature(
        &master_voucher,
        &ACTORS.guarantor1,
        None,
        "0",
    ));
    master_voucher.signatures.push(create_guarantor_signature(
        &master_voucher,
        &ACTORS.guarantor2,
        None,
        "0",
    ));

    let mut additional_sig = VoucherSignature {
        voucher_id: master_voucher.voucher_id.clone(),
        signer_id: ACTORS.victim.user_id.clone(),
        signature_time: get_current_timestamp(),
        role: "guarantor".to_string(),
        ..Default::default()
    };
    let mut sig_obj_for_id = additional_sig.clone();
    sig_obj_for_id.signature_id = "".to_string();
    sig_obj_for_id.signature = "".to_string();
    let init_t_id = &master_voucher.transactions[0].t_id;
    additional_sig.signature_id = get_hash_from_slices(&[
        to_canonical_json(&sig_obj_for_id).unwrap().as_bytes(),
        init_t_id.as_bytes(),
    ]);
    let signature = sign_ed25519(
        &ACTORS.victim.signing_key,
        additional_sig.signature_id.as_bytes(),
    );
    additional_sig.signature = bs58::encode(signature.to_bytes()).into_string();
    master_voucher.signatures.push(additional_sig);

    let holder_key = human_money_core::test_utils::derive_holder_key(
        &master_voucher,
        &ACTORS.issuer.signing_key,
    );
    let (mv, secrets_1) = human_money_core::models::voucher::Transaction::create(
        &master_voucher,
        standard,
        &ACTORS.issuer.user_id,
        &ACTORS.issuer.signing_key,
        &holder_key,
        &ACTORS.alice.user_id,
        "1000",
        None,
    )
    .unwrap();
    let alice_key = human_money_core::test_utils::derive_recipient_holder_key(
        &ACTORS.alice.identity,
        &secrets_1.recipient_seed,
    );
    let (mv, _) = human_money_core::models::voucher::Transaction::create(
        &mv,
        standard,
        &ACTORS.alice.user_id,
        &ACTORS.alice.signing_key,
        &alice_key,
        &ACTORS.bob.user_id,
        "500",
        None,
    )
    .unwrap();
    mv
}

#[test]
fn test_attack_fuzzing_random_mutations() {
    let (standard, standard_hash) = (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
    let master_voucher = build_fuzzing_master_voucher(standard, standard_hash);

    let mut rng = StdRng::seed_from_u64(0x5EED_F022_u64);
    let iterations = 100;

    voucher_validation::validate_voucher_against_standard(&master_voucher, standard)
        .expect("baseline master_voucher must validate cleanly before fuzzing");

    let strategies = [
        FuzzingStrategy::InvalidateSignature,
        FuzzingStrategy::SetNegativeTransactionAmount,
        FuzzingStrategy::SetNegativeRemainderAmount,
        FuzzingStrategy::SetInitTransactionInWrongPosition,
        FuzzingStrategy::GenericRandomMutation,
        FuzzingStrategy::GenericRandomMutation,
    ];

    let mut validated_count = 0usize;
    for i in 0..iterations {
        let mut mutated_voucher = master_voucher.clone();
        let strategy = strategies.choose(&mut rng).unwrap();
        let change_description: String;

        match strategy {
            FuzzingStrategy::InvalidateSignature => {
                change_description = mutate_invalidate_signature(&mut mutated_voucher);
            }
            FuzzingStrategy::SetNegativeTransactionAmount => {
                change_description = mutate_to_negative_amount(&mut mutated_voucher, &mut rng);
            }
            FuzzingStrategy::SetNegativeRemainderAmount => {
                change_description = mutate_to_negative_remainder(&mut mutated_voucher, &mut rng);
            }
            FuzzingStrategy::SetInitTransactionInWrongPosition => {
                change_description = mutate_init_to_wrong_position(&mut mutated_voucher, &mut rng);
            }
            FuzzingStrategy::GenericRandomMutation => {
                let mut as_value = serde_json::to_value(&mutated_voucher).unwrap();
                change_description = mutate_value(&mut as_value, &mut rng, "voucher")
                    .unwrap_or_else(|| "Generic mutation did not change anything".to_string());

                match serde_json::from_value(as_value) {
                    Ok(v) => mutated_voucher = v,
                    Err(_) => continue,
                }
            }
        }

        validated_count += 1;
        let validation_result =
            voucher_validation::validate_voucher_against_standard(&mutated_voucher, standard);
        let err = match validation_result {
            Err(e) => e,
            Ok(()) => panic!(
                "FUZZING FAILURE at iteration {i}: mutation bypassed validation! Strategy: {strategy:?}, change: {change_description}"
            ),
        };
        match strategy {
            FuzzingStrategy::SetNegativeTransactionAmount
            | FuzzingStrategy::SetNegativeRemainderAmount => assert!(
                matches!(
                    err,
                    VoucherCoreError::Validation(ValidationError::NegativeOrZeroAmount { .. })
                ),
                "Expected NegativeOrZeroAmount at iter {i}, got {err:?}"
            ),
            FuzzingStrategy::SetInitTransactionInWrongPosition => assert!(
                matches!(
                    err,
                    VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref m))
                        if m.contains("init")
                ),
                "Expected InvalidTransaction('init') at iter {i}, got {err:?}"
            ),
            FuzzingStrategy::InvalidateSignature => assert!(
                matches!(
                    err,
                    VoucherCoreError::Validation(
                        ValidationError::InvalidSignature { .. }
                            | ValidationError::InvalidSignatureId { .. }
                            | ValidationError::SignatureDecodeError(_)
                    )
                ),
                "Expected signature failure at iter {i}, got {err:?}"
            ),
            FuzzingStrategy::GenericRandomMutation => assert!(
                matches!(
                    err,
                    VoucherCoreError::Validation(_)
                        | VoucherCoreError::Crypto(_)
                        | VoucherCoreError::Standard(_)
                        | VoucherCoreError::AmountConversion(_)
                        | VoucherCoreError::InvalidValidityDuration(_)
                        | VoucherCoreError::Wallet(_)
                        | VoucherCoreError::InvalidHashFormat(_)
                        | VoucherCoreError::ValidationFailed(_)
                        | VoucherCoreError::MismatchedSignatureData(_)
                        | VoucherCoreError::MissingTrapData
                ),
                "Unexpected error category at iter {i}: {err:?}"
            ),
        }
    }
    assert!(
        validated_count >= 40,
        "expected >= 40 structurally parseable mutations to reach validation, got {validated_count}"
    );
}
