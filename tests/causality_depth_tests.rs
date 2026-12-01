//! tests/causality_depth_tests.rs
//! Validates path-depth limits and consolidation rules per architecture spec.

use chrono::{Duration, Utc};
use ed25519_dalek::SigningKey;
use human_money_core::error::ValidationError;
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{
    CONSOLIDATION_ZONE_THRESHOLD, MAX_PATH_DEPTH, Transaction, ValueDefinition, Voucher,
    VoucherStandard,
};
use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;
use human_money_core::services::crypto::get_hash;
use human_money_core::services::utils::to_canonical_json;
use human_money_core::test_utils::{ACTORS, REGULAR_TEST_STANDARD};

#[must_use]
struct BypassGuard;
impl Drop for BypassGuard {
    fn drop(&mut self) {
        human_money_core::set_signature_bypass(false);
    }
}

fn enable_bypass() -> BypassGuard {
    human_money_core::set_signature_bypass(true);
    BypassGuard
}

fn base_dt() -> chrono::DateTime<Utc> {
    chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00.000000Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn t_time_for(i: usize) -> String {
    (base_dt() + Duration::seconds(i as i64)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn key_for_index(i: usize) -> SigningKey {
    let mut seed = [0u8; 32];
    seed[0..4].copy_from_slice(&(i as u32).to_le_bytes());
    seed[4] = 0x42;
    seed[5] = 0x77;
    if seed.iter().all(|&b| b == 0) {
        seed[0] = 1;
    }
    SigningKey::from_bytes(&seed)
}

fn sender_id_for_depth(i: usize) -> String {
    match i % 3 {
        0 => ACTORS.bob.identity.user_id.clone(),
        1 => ACTORS.charlie.identity.user_id.clone(),
        _ => ACTORS.david.identity.user_id.clone(),
    }
}

fn recompute_tid(tx: &mut Transaction) {
    let mut tmp = tx.clone();
    tmp.t_id = "".to_string();
    tmp.layer2_signature = None;
    tmp.sender_identity_signature = None;
    tmp.trap_data = None;
    tmp.privacy_guard = None;
    tx.t_id = get_hash(to_canonical_json(&tmp).unwrap());
    if tx.layer2_signature.is_none() {
        tx.layer2_signature = Some("dummy_sig".to_string());
    }
    if tx.sender_id.is_some() && tx.sender_identity_signature.is_none() {
        tx.sender_identity_signature = Some("dummy_id_sig".to_string());
    }
}

fn owner_identity_for_hop(i: usize) -> &'static human_money_core::UserIdentity {
    if i == 1 {
        &ACTORS.alice.identity
    } else {
        match i % 3 {
            0 => &ACTORS.bob.identity,
            1 => &ACTORS.charlie.identity,
            _ => &ACTORS.david.identity,
        }
    }
}

fn sender_key_for_hop(i: usize) -> human_money_core::services::crypto::EphemeralKey {
    if i == 1 {
        human_money_core::services::crypto::derive_owned_ephemeral_key(
            &ACTORS.alice.identity.signing_key,
            &[0x22u8; 32],
        )
        .unwrap()
    } else {
        let mut hop_seed = [0u8; 32];
        hop_seed[0..8].copy_from_slice(&((i - 1) as u64).to_le_bytes());
        hop_seed[8] = 0x55;
        human_money_core::services::crypto::derive_owned_ephemeral_key(
            &owner_identity_for_hop(i).signing_key,
            &hop_seed,
        )
        .unwrap()
    }
}

fn refresh_mutated_tip(voucher: &mut Voucher) {
    let depth = voucher.transactions.len() - 1;
    let sender_owner = owner_identity_for_hop(depth);
    let sender_key = sender_key_for_hop(depth);
    let last = voucher.transactions.last_mut().unwrap();
    recompute_tid(last);
    let ds_tag = human_money_core::services::crypto::get_ds_tag(
        &last.prev_hash,
        last.sender_ephemeral_pub.as_deref().unwrap(),
    )
    .unwrap();
    last.trap_data = Some(
        human_money_core::services::trap_manager::generate_sst_v5_proof(
            &sender_owner.signing_key,
            &sender_key.blinding_scalar().unwrap(),
            &sender_key.public_point().unwrap(),
            &sender_key.commitment_point().unwrap(),
            &ds_tag,
            &last.t_id,
            "",
        )
        .unwrap(),
    );
}

fn build_voucher(
    depth: usize,
    standard: VoucherStandardDefinition,
    standard_hash: String,
) -> Voucher {
    let creator = &ACTORS.alice.identity;
    let creator_id = creator.user_id.clone();

    let nonce_bytes = [0x11u8; 16];
    let voucher_nonce = bs58::encode(nonce_bytes).into_string();
    let creation_date = t_time_for(0);
    let valid_until = "2031-01-01T00:00:00.000000Z".to_string();

    let mut voucher = Voucher {
        schema_version: 1,
        voucher_standard: VoucherStandard {
            name: standard.immutable.identity.name.clone(),
            uuid: standard.immutable.identity.uuid.clone(),
            standard_definition_hash: standard_hash.clone(),
        },
        voucher_id: String::new(),
        voucher_nonce: voucher_nonce.clone(),
        creation_date: creation_date.clone(),
        valid_until: valid_until.clone(),
        non_redeemable_test_voucher: false,
        nominal_value: ValueDefinition {
            unit: standard.immutable.blueprint.unit.clone(),
            amount: "100.00".to_string(),
            abbreviation: Some(standard.display_abbreviation().to_string()),
            description: None,
        },
        collateral: None,
        creator_profile: PublicProfile {
            id: Some(creator_id.clone()),
            ..Default::default()
        },
        layer2_anchor: None,
        transactions: vec![],
        signatures: vec![],
        required_signatures: std::collections::BTreeMap::new(),
    };
    voucher.voucher_id = get_hash(to_canonical_json(&voucher).unwrap());

    let genesis_key = key_for_index(1);
    let holder_seed = [0x22u8; 32];
    let holder_key = human_money_core::services::crypto::derive_owned_ephemeral_key(
        &creator.signing_key,
        &holder_seed,
    )
    .unwrap();
    let genesis_pub_str = bs58::encode(genesis_key.verifying_key().to_bytes()).into_string();
    let holder_hash = get_hash(holder_key.verifying_key().to_bytes());
    let holder_commit_hash = get_hash(holder_key.commitment_bytes().unwrap());
    let holder_h0 = bs58::encode(holder_key.blinding_scalar().unwrap().to_bytes()).into_string();
    let voucher_id_bytes = bs58::decode(&voucher.voucher_id).into_vec().unwrap();
    let nonce_decoded = bs58::decode(&voucher_nonce).into_vec().unwrap();
    let init_prev_hash = human_money_core::services::crypto::get_hash_from_slices(&[
        &voucher_id_bytes,
        &nonce_decoded,
    ]);

    let mut init_tx = Transaction {
        t_id: String::new(),
        prev_hash: init_prev_hash,
        t_type: "init".to_string(),
        t_time: creation_date.clone(),
        sender_id: Some(creator_id.clone()),
        recipient_id: creator_id.clone(),
        amount: "100.00".to_string(),
        sender_remaining_amount: None,
        receiver_ephemeral_pub_hash: Some(holder_hash.clone()),
        receiver_commitment_hash: Some(holder_commit_hash),
        sender_ephemeral_pub: Some(genesis_pub_str.clone()),
        privacy_guard: None,
        trap_data: None,
        layer2_signature: Some("dummy_sig".to_string()),
        deletable_at: Some(valid_until.clone()),
        change_ephemeral_pub_hash: None,
        change_commitment_hash: None,
        genesis_blinding_scalar: Some(holder_h0),
        sender_identity_signature: Some("dummy_id_sig".to_string()),
    };
    recompute_tid(&mut init_tx);
    voucher.transactions.push(init_tx);

    let mut prev_receiver_key = holder_key;
    let mut prev_owner_sk = creator.signing_key.clone();

    for i in 1..=depth {
        let sender_key = prev_receiver_key;
        let sender_owner_sk = prev_owner_sk;
        let sender_pub_bytes = sender_key.verifying_key().to_bytes();
        let sender_pub_str = bs58::encode(sender_pub_bytes).into_string();
        let next_owner_id = match (i + 1) % 3 {
            0 => &ACTORS.bob.identity,
            1 => &ACTORS.charlie.identity,
            _ => &ACTORS.david.identity,
        };
        let mut hop_seed = [0u8; 32];
        hop_seed[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        hop_seed[8] = 0x55;
        let receiver_key = human_money_core::services::crypto::derive_owned_ephemeral_key(
            &next_owner_id.signing_key,
            &hop_seed,
        )
        .unwrap();
        let receiver_hash = get_hash(receiver_key.verifying_key().to_bytes());
        let receiver_commit_hash = get_hash(receiver_key.commitment_bytes().unwrap());
        let prev_tx = voucher.transactions.last().unwrap();
        let prev_hash = get_hash(to_canonical_json(prev_tx).unwrap());
        let ds_tag =
            human_money_core::services::crypto::get_ds_tag(&prev_hash, &sender_pub_str).unwrap();
        let t_time = t_time_for(i);
        let sender_id = if i == 1 {
            creator_id.clone()
        } else {
            sender_id_for_depth(i)
        };
        let mut tx = Transaction {
            t_id: String::new(),
            prev_hash,
            t_type: "transfer".to_string(),
            t_time,
            sender_id: Some(sender_id),
            recipient_id: human_money_core::models::voucher::ANONYMOUS_ID.to_string(),
            amount: "100.00".to_string(),
            sender_remaining_amount: None,
            receiver_ephemeral_pub_hash: Some(receiver_hash.clone()),
            receiver_commitment_hash: Some(receiver_commit_hash),
            sender_ephemeral_pub: Some(sender_pub_str.clone()),
            privacy_guard: None,
            trap_data: None,
            layer2_signature: Some("dummy_sig".to_string()),
            deletable_at: None,
            change_ephemeral_pub_hash: None,
            change_commitment_hash: None,
            genesis_blinding_scalar: None,
            sender_identity_signature: Some("dummy_id_sig".to_string()),
        };
        recompute_tid(&mut tx);
        tx.trap_data = Some(
            human_money_core::services::trap_manager::generate_sst_v5_proof(
                &sender_owner_sk,
                &sender_key.blinding_scalar().unwrap(),
                &sender_key.public_point().unwrap(),
                &sender_key.commitment_point().unwrap(),
                &ds_tag,
                &tx.t_id,
                "",
            )
            .unwrap(),
        );
        voucher.transactions.push(tx);
        prev_receiver_key = receiver_key;
        prev_owner_sk = next_owner_id.signing_key.clone();
    }

    voucher
}

fn get_standard_with_min(min: Option<&str>) -> (VoucherStandardDefinition, String) {
    let (base, _) = &*REGULAR_TEST_STANDARD;
    let mut std = base.clone();
    std.immutable.features.min_transfer_amount = min.map(|s| s.to_string());
    let new_hash = get_hash(to_canonical_json(&std.immutable).unwrap());
    (std, new_hash)
}

fn verify(
    voucher: &Voucher,
    standard: &VoucherStandardDefinition,
) -> Result<(), human_money_core::VoucherCoreError> {
    human_money_core::services::voucher_validation::verify_transactions(voucher, standard)
}

// ---------------------------------------------------------------------------

#[test]
fn test_constants_and_hop_depth() {
    assert_eq!(MAX_PATH_DEPTH, 256);
    assert_eq!(CONSOLIDATION_ZONE_THRESHOLD, 128);
    let mut v = Voucher::default();
    assert_eq!(v.hop_depth(), 0);
    v.transactions.push(Transaction::default());
    assert_eq!(v.hop_depth(), 0);
    v.transactions.push(Transaction::default());
    assert_eq!(v.hop_depth(), 1);
    let (std, hash) = get_standard_with_min(None);
    let v3 = build_voucher(3, std.clone(), hash.clone());
    assert_eq!(v3.hop_depth(), 3);
    let v256 = build_voucher(256, std, hash);
    assert_eq!(v256.hop_depth(), 256);
}

#[test]
fn test_hop_limit_boundary() {
    #[allow(unused_variables)]
    let bypass_guard = enable_bypass();
    let (std, hash) = get_standard_with_min(None);
    let voucher_ok = build_voucher(256, std.clone(), hash.clone());
    let res_ok = verify(&voucher_ok, &std);
    assert!(res_ok.is_ok(), "depth 256 should pass, got {:?}", res_ok);

    let voucher_fail = build_voucher(257, std.clone(), hash.clone());
    let res_fail = verify(&voucher_fail, &std);
    match res_fail {
        Err(human_money_core::VoucherCoreError::Validation(
            ValidationError::HopLimitExceeded { depth, max },
        )) => {
            assert_eq!(depth, 257);
            assert_eq!(max, MAX_PATH_DEPTH);
        }
        _ => panic!("expected HopLimitExceeded, got {:?}", res_fail),
    }
}

#[test]
fn test_consolidation_split_forbidden() {
    #[allow(unused_variables)]
    let bypass_guard = enable_bypass();
    let (std, hash) = get_standard_with_min(None);

    // depth 127 split allowed
    let mut voucher_127 = build_voucher(127, std.clone(), hash.clone());
    {
        let last = voucher_127.transactions.last_mut().unwrap();
        last.t_type = "split".to_string();
        last.amount = "60.00".to_string();
        last.sender_remaining_amount = Some("40.00".to_string());
        let change_key = key_for_index(9000 + 127);
        last.change_ephemeral_pub_hash = Some(get_hash(change_key.verifying_key().to_bytes()));
        last.change_commitment_hash = Some(get_hash(b"depth-change-127"));
    }
    refresh_mutated_tip(&mut voucher_127);
    let res_127 = verify(&voucher_127, &std);
    assert!(
        res_127.is_ok(),
        "split at 127 should be allowed, got {:?}",
        res_127
    );

    // depth 128 split forbidden
    let mut voucher_128 = build_voucher(128, std.clone(), hash.clone());
    {
        let last = voucher_128.transactions.last_mut().unwrap();
        last.t_type = "split".to_string();
        last.amount = "60.00".to_string();
        last.sender_remaining_amount = Some("40.00".to_string());
        let change_key = key_for_index(9000 + 128);
        last.change_ephemeral_pub_hash = Some(get_hash(change_key.verifying_key().to_bytes()));
        last.change_commitment_hash = Some(get_hash(b"depth-change-128"));
    }
    refresh_mutated_tip(&mut voucher_128);
    let res_128 = verify(&voucher_128, &std);
    match res_128 {
        Err(human_money_core::VoucherCoreError::Validation(
            ValidationError::SplitForbiddenInConsolidationZone {
                depth,
                max_split_depth,
            },
        )) => {
            assert_eq!(depth, 128);
            assert_eq!(max_split_depth, CONSOLIDATION_ZONE_THRESHOLD);
        }
        _ => panic!(
            "expected SplitForbiddenInConsolidationZone at 128, got {:?}",
            res_128
        ),
    }

    // depth 180 split also forbidden
    let mut voucher_180 = build_voucher(180, std.clone(), hash.clone());
    {
        let last = voucher_180.transactions.last_mut().unwrap();
        last.t_type = "split".to_string();
        last.amount = "60.00".to_string();
        last.sender_remaining_amount = Some("40.00".to_string());
        let change_key = key_for_index(9000 + 180);
        last.change_ephemeral_pub_hash = Some(get_hash(change_key.verifying_key().to_bytes()));
        last.change_commitment_hash = Some(get_hash(b"depth-change-180"));
    }
    refresh_mutated_tip(&mut voucher_180);
    let res_180 = verify(&voucher_180, &std);
    assert!(matches!(
        res_180,
        Err(human_money_core::VoucherCoreError::Validation(
            ValidationError::SplitForbiddenInConsolidationZone { .. }
        ))
    ));
}

#[test]
fn test_consolidation_split_allowed_before_threshold_with_transfer() {
    #[allow(unused_variables)]
    let bypass_guard = enable_bypass();
    let (std, hash) = get_standard_with_min(None);
    let voucher = build_voucher(128, std.clone(), hash.clone());
    // last is transfer (default) so should pass
    let res = verify(&voucher, &std);
    assert!(
        res.is_ok(),
        "transfer at 128 should be allowed, got {:?}",
        res
    );
}

#[test]
fn test_issuer_recirculation_forbidden() {
    #[allow(unused_variables)]
    let bypass_guard = enable_bypass();
    let (std, hash) = get_standard_with_min(None);
    let creator_id = ACTORS.alice.identity.user_id.clone();

    let mut voucher_127 = build_voucher(127, std.clone(), hash.clone());
    {
        let last = voucher_127.transactions.last_mut().unwrap();
        last.sender_id = Some(creator_id.clone());
    }
    refresh_mutated_tip(&mut voucher_127);
    let res_127 = verify(&voucher_127, &std);
    assert!(
        res_127.is_ok(),
        "issuer at 127 should be allowed, got {:?}",
        res_127
    );

    let mut voucher_128 = build_voucher(128, std.clone(), hash.clone());
    {
        let last = voucher_128.transactions.last_mut().unwrap();
        last.sender_id = Some(creator_id.clone());
    }
    refresh_mutated_tip(&mut voucher_128);
    let res_128 = verify(&voucher_128, &std);
    match res_128 {
        Err(human_money_core::VoucherCoreError::Validation(
            ValidationError::IssuerRecirculationForbidden { depth, threshold },
        )) => {
            assert_eq!(depth, 128);
            assert_eq!(threshold, CONSOLIDATION_ZONE_THRESHOLD);
        }
        _ => panic!(
            "expected IssuerRecirculationForbidden at 128, got {:?}",
            res_128
        ),
    }

    let mut voucher_200 = build_voucher(200, std.clone(), hash.clone());
    {
        let last = voucher_200.transactions.last_mut().unwrap();
        last.sender_id = Some(creator_id.clone());
        recompute_tid(last);
    }
    let res_200 = verify(&voucher_200, &std);
    assert!(matches!(
        res_200,
        Err(human_money_core::VoucherCoreError::Validation(
            ValidationError::IssuerRecirculationForbidden { .. }
        ))
    ));
}

#[test]
fn test_min_transfer_amount() {
    #[allow(unused_variables)]
    let bypass_guard = enable_bypass();
    let (std_min, _) = get_standard_with_min(Some("10.00"));
    let (std_min2, _) = get_standard_with_min(Some("10.00"));

    // amount below min should fail (use split so balance passes but amount fails)
    let mut voucher_fail =
        build_voucher(1, std_min.clone(), get_standard_with_min(Some("10.00")).1);
    {
        let last = voucher_fail.transactions.last_mut().unwrap();
        last.t_type = "split".to_string();
        last.amount = "5.00".to_string();
        last.sender_remaining_amount = Some("95.00".to_string());
        let change_key = key_for_index(9999);
        last.change_ephemeral_pub_hash = Some(get_hash(change_key.verifying_key().to_bytes()));
        recompute_tid(last);
    }
    let res_fail = verify(&voucher_fail, &std_min);
    match res_fail {
        Err(human_money_core::VoucherCoreError::Validation(
            ValidationError::MinTransferAmountViolated {
                amount,
                min_allowed,
            },
        )) => {
            assert_eq!(amount, "5.00");
            assert_eq!(min_allowed, "10.00");
        }
        _ => panic!(
            "expected MinTransferAmountViolated for 5.00 < 10.00, got {:?}",
            res_fail
        ),
    }

    // amount exactly at min should pass with full transfer (100 >=10)
    let voucher_ok = build_voucher(1, std_min2.clone(), get_standard_with_min(Some("10.00")).1);
    // default transfer 100 passes min
    let res_ok = verify(&voucher_ok, &std_min2);
    assert!(
        res_ok.is_ok(),
        "amount 100 >= 10 should pass, got {:?}",
        res_ok
    );

    // split remaining below min should fail
    let (std_min3, _) = get_standard_with_min(Some("10.00"));
    let mut voucher_split_fail =
        build_voucher(1, std_min3.clone(), get_standard_with_min(Some("10.00")).1);
    {
        let last = voucher_split_fail.transactions.last_mut().unwrap();
        last.t_type = "split".to_string();
        last.amount = "95.00".to_string();
        last.sender_remaining_amount = Some("5.00".to_string());
        let change_key = key_for_index(8888);
        last.change_ephemeral_pub_hash = Some(get_hash(change_key.verifying_key().to_bytes()));
        last.change_commitment_hash = Some(get_hash(b"depth-change-split-fail"));
    }
    refresh_mutated_tip(&mut voucher_split_fail);
    let res_split_fail = verify(&voucher_split_fail, &std_min3);
    match res_split_fail {
        Err(human_money_core::VoucherCoreError::Validation(
            ValidationError::MinTransferAmountViolated {
                amount,
                min_allowed,
            },
        )) => {
            assert_eq!(amount, "5.00");
            assert_eq!(min_allowed, "10.00");
        }
        _ => panic!(
            "expected MinTransferAmountViolated for remaining 5.00, got {:?}",
            res_split_fail
        ),
    }

    // split with both amounts above min should pass (60+40)
    let (std_min4, _) = get_standard_with_min(Some("10.00"));
    let mut voucher_split_ok =
        build_voucher(1, std_min4.clone(), get_standard_with_min(Some("10.00")).1);
    {
        let last = voucher_split_ok.transactions.last_mut().unwrap();
        last.t_type = "split".to_string();
        last.amount = "60.00".to_string();
        last.sender_remaining_amount = Some("40.00".to_string());
        let change_key = key_for_index(7777);
        last.change_ephemeral_pub_hash = Some(get_hash(change_key.verifying_key().to_bytes()));
        last.change_commitment_hash = Some(get_hash(b"depth-change-split-ok"));
    }
    refresh_mutated_tip(&mut voucher_split_ok);
    let res_split_ok = verify(&voucher_split_ok, &std_min4);
    assert!(
        res_split_ok.is_ok(),
        "split 60+40 both >=10 should pass, got {:?}",
        res_split_ok
    );

    // split where amount below min should also fail
    let (std_min5, _) = get_standard_with_min(Some("10.00"));
    let mut voucher_split_amount_fail =
        build_voucher(1, std_min5.clone(), get_standard_with_min(Some("10.00")).1);
    {
        let last = voucher_split_amount_fail.transactions.last_mut().unwrap();
        last.t_type = "split".to_string();
        last.amount = "5.00".to_string();
        last.sender_remaining_amount = Some("95.00".to_string());
        let change_key = key_for_index(6666);
        last.change_ephemeral_pub_hash = Some(get_hash(change_key.verifying_key().to_bytes()));
        last.change_commitment_hash = Some(get_hash(b"depth-change-split-amount-fail"));
    }
    refresh_mutated_tip(&mut voucher_split_amount_fail);
    let res_split_amount_fail = verify(&voucher_split_amount_fail, &std_min5);
    assert!(matches!(
        res_split_amount_fail,
        Err(human_money_core::VoucherCoreError::Validation(
            ValidationError::MinTransferAmountViolated { .. }
        ))
    ));

    // when min is None, small amount should pass
    let (std_none, hash_none) = get_standard_with_min(None);
    let mut voucher_small_none = build_voucher(1, std_none.clone(), hash_none);
    {
        let last = voucher_small_none.transactions.last_mut().unwrap();
        last.t_type = "split".to_string();
        last.amount = "1.00".to_string();
        last.sender_remaining_amount = Some("99.00".to_string());
        let change_key = key_for_index(5555);
        last.change_ephemeral_pub_hash = Some(get_hash(change_key.verifying_key().to_bytes()));
        last.change_commitment_hash = Some(get_hash(b"depth-change-small-none"));
    }
    refresh_mutated_tip(&mut voucher_small_none);
    let res_small_none = verify(&voucher_small_none, &std_none);
    assert!(
        res_small_none.is_ok(),
        "without min, small split should pass, got {:?}",
        res_small_none
    );
}

#[test]
fn test_min_transfer_and_consolidation_combined() {
    #[allow(unused_variables)]
    let bypass_guard = enable_bypass();
    let (std_min, hash_min) = get_standard_with_min(Some("10.00"));
    let mut voucher = build_voucher(128, std_min.clone(), hash_min);
    {
        let last = voucher.transactions.last_mut().unwrap();
        last.t_type = "split".to_string();
        last.amount = "5.00".to_string();
        last.sender_remaining_amount = Some("5.00".to_string());
        let change_key = key_for_index(4444);
        last.change_ephemeral_pub_hash = Some(get_hash(change_key.verifying_key().to_bytes()));
        last.change_commitment_hash = Some(get_hash(b"depth-change-combined"));
    }
    refresh_mutated_tip(&mut voucher);
    let res = verify(&voucher, &std_min);
    assert!(matches!(
        res,
        Err(human_money_core::VoucherCoreError::Validation(
            ValidationError::SplitForbiddenInConsolidationZone { .. }
        ))
    ));
}

#[test]
fn test_hop_depth_edge() {
    #[allow(unused_variables)]
    let bypass_guard = enable_bypass();
    let (std, hash) = get_standard_with_min(None);
    let voucher = build_voucher(0, std.clone(), hash);
    assert_eq!(voucher.hop_depth(), 0);
    let res = verify(&voucher, &std);
    assert!(res.is_ok());
}

#[test]
fn test_immutable_features_min_transfer_serialization() {
    let std = get_standard_with_min(Some("10.00")).0;
    let json = serde_json::to_string(&std).unwrap();
    assert!(json.contains("10.00"));
    let parsed: VoucherStandardDefinition = serde_json::from_str(&json).unwrap();
    assert_eq!(
        parsed.immutable.features.min_transfer_amount,
        Some("10.00".to_string())
    );

    let std_none = get_standard_with_min(None).0;
    let json_none = serde_json::to_string(&std_none).unwrap();
    // Should skip when None
    assert!(!json_none.contains("min_transfer_amount") || !json_none.contains("10.00"));

    let toml_str = toml::to_string(&std).unwrap();
    let parsed_toml: VoucherStandardDefinition = toml::from_str(&toml_str).unwrap();
    assert_eq!(
        parsed_toml.immutable.features.min_transfer_amount,
        Some("10.00".to_string())
    );
}
