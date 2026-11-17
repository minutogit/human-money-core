//! CORE-018: Property-based foundation tests for deterministic `ds_tag` slot
//! uniqueness, split-branch disjointness, and full hop `0..=k` slot/sidecar
//! reconstruction from a `TransactionBundle`.
//!
//! All tests run with real Ed25519 and SST V4 signatures (`signature_bypass = false`).

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use human_money_core::models::profile::{PublicProfile, TransactionBundle};
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition, Voucher};
use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;
use human_money_core::services::bundle_processor;
use human_money_core::services::conflict_manager;
use human_money_core::services::crypto::{
    decode_bs58_fixed, ed25519_pk_to_curve_point, get_ds_tag, get_hash, get_hash_from_slices,
};
use human_money_core::services::l2_causality::{create_output_proof, validate_output_proof};
use human_money_core::services::trap_manager;
use human_money_core::services::utils::{set_mock_time, to_canonical_json};
use human_money_core::services::voucher_validation::validate_voucher_against_standard;
use human_money_core::test_utils::{ACTORS, FREETALER_STANDARD, TestUser, setup_in_memory_wallet};
use human_money_core::wallet::Wallet;
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use human_money_core::{UserIdentity, VoucherStatus};
use proptest::prelude::*;
use std::collections::{BTreeSet, HashMap};

struct MockClockGuard {
    now: DateTime<Utc>,
}

impl MockClockGuard {
    fn new() -> Self {
        human_money_core::set_signature_bypass(false);
        // Start slightly in the past relative to wall-clock so advancing +10s per step
        // never hits future-grace limits while staying well within P4Y validity.
        let base = Utc::now() - Duration::hours(1);
        let guard = Self { now: base };
        set_mock_time(Some(base.to_rfc3339_opts(SecondsFormat::Micros, true)));
        guard
    }

    fn advance(&mut self, secs: i64) {
        self.now += Duration::seconds(secs);
        set_mock_time(Some(self.now.to_rfc3339_opts(SecondsFormat::Micros, true)));
    }
}

impl Drop for MockClockGuard {
    fn drop(&mut self) {
        set_mock_time(None);
    }
}

fn actor_by_index(idx: usize) -> &'static TestUser {
    match idx % 4 {
        0 => &ACTORS.alice,
        1 => &ACTORS.bob,
        2 => &ACTORS.charlie,
        _ => &ACTORS.david,
    }
}

fn freetaler_map() -> (
    VoucherStandardDefinition,
    String,
    HashMap<String, VoucherStandardDefinition>,
) {
    let (std_def, std_hash) = (*FREETALER_STANDARD).clone();
    let mut map = HashMap::new();
    map.insert(std_def.immutable.identity.uuid.clone(), std_def.clone());
    (std_def, std_hash, map)
}

fn active_local_id(wallet: &Wallet) -> String {
    wallet
        .voucher_store
        .vouchers
        .iter()
        .find(|(_, inst)| matches!(inst.status, VoucherStatus::Active))
        .map(|(id, _)| id.clone())
        .expect("wallet must contain an active voucher")
}

fn format_cents(cents: u64) -> String {
    format!("{}.{:02}", cents / 100, cents % 100)
}

fn create_initial_voucher(
    wallet: &mut Wallet,
    creator: &UserIdentity,
    standard: &VoucherStandardDefinition,
    standard_hash: &str,
    amount_cents: u64,
) -> String {
    let data = NewVoucherData {
        creator_profile: PublicProfile {
            id: Some(creator.user_id.clone()),
            ..Default::default()
        },
        nominal_value: ValueDefinition {
            amount: format_cents(amount_cents),
            ..Default::default()
        },
        validity_duration: Some("P4Y".to_string()),
        ..Default::default()
    };
    let voucher = wallet
        .create_new_voucher(creator, standard, standard_hash, data)
        .expect("create_new_voucher must succeed with real signatures");
    Wallet::calculate_local_instance_id(&voucher, &creator.user_id)
        .expect("local instance id calculation must succeed")
}

struct TransferCtx<'a> {
    standards: &'a HashMap<String, VoucherStandardDefinition>,
    clock: &'a mut MockClockGuard,
}

fn transfer_and_deliver(
    sender: (&mut Wallet, &UserIdentity),
    recipient: (&mut Wallet, &UserIdentity),
    local_id: &str,
    amount_cents: u64,
    use_privacy: bool,
    ctx: &mut TransferCtx<'_>,
) -> (Vec<u8>, TransactionBundle, Voucher) {
    let (sender_wallet, sender_id) = sender;
    let (recipient_wallet, recipient_id) = recipient;
    ctx.clock.advance(10);
    let res = sender_wallet
        .execute_multi_transfer_and_bundle(
            sender_id,
            ctx.standards,
            MultiTransferRequest {
                recipient_id: recipient_id.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: local_id.to_string(),
                    amount_to_send: format_cents(amount_cents),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(use_privacy),
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .expect("execute_multi_transfer_and_bundle must succeed");

    let bundle = bundle_processor::open_and_verify_bundle(recipient_id, &res.bundle_bytes)
        .expect("recipient must open and verify bundle");
    recipient_wallet
        .process_encrypted_transaction_bundle(recipient_id, &res.bundle_bytes, None, ctx.standards)
        .expect("recipient must process bundle");

    let received_voucher = bundle.vouchers[0].clone();
    (res.bundle_bytes, bundle, received_voucher)
}

fn wallet_for_actor(wallets: &mut [Wallet; 4], actor_idx: usize) -> &mut Wallet {
    &mut wallets[actor_idx % 4]
}

fn verify_bundle_hop_reconstruction(
    bundle: &TransactionBundle,
    voucher: &Voucher,
    standard: &VoucherStandardDefinition,
    recorded_hops: &[(String, String)],
) {
    validate_voucher_against_standard(voucher, standard)
        .expect("reconstructed voucher must pass full L1 validation");

    assert!(
        !voucher.transactions.is_empty(),
        "voucher must contain at least init tx"
    );
    assert_eq!(
        recorded_hops.len(),
        voucher.transactions.len() - 1,
        "recorded spend hops must match voucher chain length - 1"
    );

    // Hop 0 ("init"): verify deterministic prev_hash binding to voucher_id + voucher_nonce
    // and presence of valid genesis CausalOutputProof.
    let init_tx = &voucher.transactions[0];
    assert_eq!(init_tx.t_type, "init");
    let voucher_id_bytes = decode_bs58_fixed::<32>(&voucher.voucher_id, "voucher_id").unwrap();
    let nonce_bytes = decode_bs58_fixed::<16>(&voucher.voucher_nonce, "voucher_nonce").unwrap();
    let expected_init_prev = get_hash_from_slices(&[&voucher_id_bytes, &nonce_bytes]);
    assert_eq!(init_tx.prev_hash, expected_init_prev);

    let init_proof = bundle
        .causal_outputs
        .get(&init_tx.t_id)
        .expect("bundle must carry CausalOutputProof for hop 0 (init)");
    validate_output_proof(voucher, init_tx, init_proof)
        .expect("hop 0 CausalOutputProof must validate against L1 voucher");

    // Spend hops 1..=k: reconstruct prev_hash, ds_tag, P2PKH linkage, and CausalOutputProof.
    for i in 1..voucher.transactions.len() {
        let prev_tx = &voucher.transactions[i - 1];
        let tx = &voucher.transactions[i];

        let expected_prev_hash =
            get_hash(to_canonical_json(prev_tx).expect("canonical JSON of prev_tx"));
        assert_eq!(
            tx.prev_hash,
            expected_prev_hash,
            "hop {i} prev_hash must match SHA3-256(JCS(tx[{prev}]))",
            prev = i - 1
        );

        let eph_pub_str = tx
            .sender_ephemeral_pub
            .as_deref()
            .expect("spend tx must expose sender_ephemeral_pub");
        let eph_pub_hash = get_hash(
            decode_bs58_fixed::<32>(eph_pub_str, "sender_ephemeral_pub")
                .expect("valid base58 ephemeral pub"),
        );

        let matches_recv = prev_tx.receiver_ephemeral_pub_hash.as_deref() == Some(&eph_pub_hash);
        let matches_change = prev_tx.change_ephemeral_pub_hash.as_deref() == Some(&eph_pub_hash);
        assert!(
            matches_recv || matches_change,
            "hop {i} sender_ephemeral_pub must hash to predecessor receiver or change output"
        );

        let reconstructed_ds_tag =
            get_ds_tag(&expected_prev_hash, eph_pub_str).expect("ds_tag derivation must succeed");
        let stored_ds_tag = &tx
            .trap_data
            .as_ref()
            .expect("spend tx must carry trap_data")
            .ds_tag;

        assert_eq!(
            &reconstructed_ds_tag, stored_ds_tag,
            "hop {i} reconstructed ds_tag must match tx.trap_data.ds_tag"
        );
        assert_eq!(
            &reconstructed_ds_tag,
            &recorded_hops[i - 1].0,
            "hop {i} reconstructed ds_tag must match historical sender's ds_tag"
        );
        assert_eq!(
            &tx.t_id,
            &recorded_hops[i - 1].1,
            "hop {i} t_id must match historical sender's t_id"
        );

        let hop_proof = bundle
            .causal_outputs
            .get(&tx.t_id)
            .unwrap_or_else(|| panic!("bundle must carry CausalOutputProof for hop {i}"));
        validate_output_proof(voucher, tx, hop_proof)
            .unwrap_or_else(|e| panic!("hop {i} CausalOutputProof must validate: {e}"));
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 20,
        max_shrink_iters: 16,
        ..ProptestConfig::default()
    })]

    /// Invariant 1 (CORE-018): Two conflicting spends of the exact same input
    /// (varying recipient, full transfer vs. split, privacy mode, and timestamp)
    /// deterministically yield the exact same `ds_tag`, distinct `t_id`s, valid
    /// L1 signatures, and extract the offender's permanent `did:key` via SST V4.
    #[test]
    fn prop_same_input_yields_identical_ds_tag_and_exposes_double_spender(
        pre_hops in prop::collection::vec((1usize..=3, 500u64..=2000, any::<bool>()), 0..=2),
        split_first in any::<bool>(),
        split_second in any::<bool>(),
        priv_first in any::<bool>(),
        priv_second in any::<bool>(),
        recipient1_offset in 1usize..=3,
        recipient2_offset in 1usize..=3,
    ) {
        let mut clock = MockClockGuard::new();
        let (std_def, std_hash, standards) = freetaler_map();

        let mut wallets = [
            setup_in_memory_wallet(&ACTORS.alice.identity),
            setup_in_memory_wallet(&ACTORS.bob.identity),
            setup_in_memory_wallet(&ACTORS.charlie.identity),
            setup_in_memory_wallet(&ACTORS.david.identity),
        ];

        let mut remaining_cents: u64 = 10_000; // 100.00 FreeTaler
        let mut current_holder_idx: usize = 0;
        let mut current_local_id = create_initial_voucher(
            &mut wallets[0],
            &ACTORS.alice.identity,
            &std_def,
            &std_hash,
            remaining_cents,
        );

        // Optional 0..=2 honest preliminary hops so we test both genesis-output spends
        // and deeper transfer/split-output spends.
        for (step_offset, send_cents, use_priv) in pre_hops {
            let next_holder_idx = (current_holder_idx + step_offset) % 4;
            let spend_cents = if send_cents < remaining_cents {
                send_cents
            } else {
                remaining_cents
            };
            let sender_id = &actor_by_index(current_holder_idx).identity;
            let recip_id = &actor_by_index(next_holder_idx).identity;

            // Split wallet borrow cleanly by moving recipient temporarily or cloning?
            // We borrow sequentially through split_at_mut or re-use execute helper via index.
            clock.advance(10);
            let bundle_bytes = {
                let sender_w = wallet_for_actor(&mut wallets, current_holder_idx);
                sender_w
                    .execute_multi_transfer_and_bundle(
                        sender_id,
                        &standards,
                        MultiTransferRequest {
                            recipient_id: recip_id.user_id.clone(),
                            sources: vec![SourceTransfer {
                                local_instance_id: current_local_id.clone(),
                                amount_to_send: format_cents(spend_cents),
                            }],
                            notes: None,
                            sender_profile_name: None,
                            use_privacy_mode: Some(use_priv),
                            wot_sync_json: None,
                            contact_card_json: None,
                        },
                        None,
                    )
                    .expect("preliminary hop transfer must succeed")
                    .bundle_bytes
            };
            let bundle = bundle_processor::open_and_verify_bundle(recip_id, &bundle_bytes)
                .expect("preliminary hop bundle verify must succeed");
            let recip_w = wallet_for_actor(&mut wallets, next_holder_idx);
            recip_w
                .process_encrypted_transaction_bundle(recip_id, &bundle_bytes, None, &standards)
                .expect("preliminary hop receive must succeed");

            remaining_cents = spend_cents;
            current_holder_idx = next_holder_idx;
            current_local_id =
                Wallet::calculate_local_instance_id(&bundle.vouchers[0], &recip_id.user_id)
                    .expect("local instance id of received voucher");
        }

        let spender_identity = &actor_by_index(current_holder_idx).identity;
        let victim1_idx = (current_holder_idx + recipient1_offset) % 4;
        let victim2_idx = if recipient2_offset == recipient1_offset {
            (current_holder_idx + (recipient2_offset % 3) + 1) % 4
        } else {
            (current_holder_idx + recipient2_offset) % 4
        };
        let victim1_identity = &actor_by_index(victim1_idx).identity;
        let victim2_identity = &actor_by_index(victim2_idx).identity;

        // Fork the spender's wallet state at this exact output.
        let mut spender_w1 = wallets[current_holder_idx].clone();
        let mut spender_w2 = wallets[current_holder_idx].clone();
        let mut victim1_w = wallets[victim1_idx].clone();
        let mut victim2_w = wallets[victim2_idx].clone();

        let amount1 = if split_first { remaining_cents / 2 } else { remaining_cents };
        let amount2 = if split_second { remaining_cents / 3 } else { remaining_cents };

        let mut ctx = TransferCtx {
            standards: &standards,
            clock: &mut clock,
        };
        let (_, bundle1, voucher1) = transfer_and_deliver(
            (&mut spender_w1, spender_identity),
            (&mut victim1_w, victim1_identity),
            &current_local_id,
            amount1,
            priv_first,
            &mut ctx,
        );

        let (_, bundle2, voucher2) = transfer_and_deliver(
            (&mut spender_w2, spender_identity),
            (&mut victim2_w, victim2_identity),
            &current_local_id,
            amount2,
            priv_second,
            &mut ctx,
        );

        validate_voucher_against_standard(&voucher1, &std_def)
            .expect("spend 1 must be L1-valid");
        validate_voucher_against_standard(&voucher2, &std_def)
            .expect("spend 2 must be L1-valid");

        let tx1 = voucher1.transactions.last().unwrap();
        let tx2 = voucher2.transactions.last().unwrap();

        prop_assert_eq!(&tx1.prev_hash, &tx2.prev_hash);
        prop_assert_eq!(&tx1.sender_ephemeral_pub, &tx2.sender_ephemeral_pub);

        let ds_tag1 = &tx1.trap_data.as_ref().unwrap().ds_tag;
        let ds_tag2 = &tx2.trap_data.as_ref().unwrap().ds_tag;
        prop_assert_eq!(ds_tag1, ds_tag2, "same spent input MUST derive identical ds_tag");
        prop_assert_ne!(&tx1.t_id, &tx2.t_id, "conflicting spends must have distinct t_ids");

        // Self-authenticating fingerprints + SST V4 identity recovery
        let fp1 = conflict_manager::create_fingerprint_for_transaction(tx1, &voucher1).unwrap();
        let fp2 = conflict_manager::create_fingerprint_for_transaction(tx2, &voucher2).unwrap();
        prop_assert!(conflict_manager::verify_fingerprint_signature(&fp1));
        prop_assert!(conflict_manager::verify_fingerprint_signature(&fp2));

        let eph_pub_bytes = decode_bs58_fixed::<32>(
            tx1.sender_ephemeral_pub.as_deref().unwrap(),
            "sender_ephemeral_pub",
        )
        .unwrap();
        let extracted_point =
            trap_manager::extract_sst_identity(ds_tag1, &eph_pub_bytes, &fp1, &fp2)
                .expect("SST V4 must extract spender identity from colliding spends");
        let expected_point = ed25519_pk_to_curve_point(&spender_identity.public_key).unwrap();
        prop_assert_eq!(
            extracted_point,
            expected_point,
            "SST V4 must recover the exact permanent did:key curve point of the double-spender"
        );

        // Also check victim1 detects the double-spend via foreign fingerprint import
        let mut import_map = HashMap::new();
        import_map.insert(ds_tag1.clone(), vec![fp2]);
        let fp2_bytes = serde_json::to_vec(&import_map).unwrap();
        let imported = victim1_w
            .import_foreign_fingerprints(&fp2_bytes)
            .expect("foreign fingerprint import must succeed");
        prop_assert_eq!(imported, 1);
        let ds_check = victim1_w.check_for_double_spend();
        prop_assert!(
            ds_check.verifiable_conflicts.contains_key(ds_tag1),
            "victim wallet must flag ds_tag in verifiable_conflicts"
        );
        prop_assert_eq!(bundle1.vouchers.len(), 1);
        prop_assert_eq!(bundle2.vouchers.len(), 1);
    }

    /// Invariant 2 (CORE-018): Splitting an output creates a recipient output and
    /// a change output whose subsequent spends produce strictly disjoint `ds_tag`s,
    /// recursively across arbitrary split trees.
    #[test]
    fn prop_split_outputs_yield_strictly_disjoint_followup_slots(
        split1_cents in 500u64..=3000,
        recv_sub_cents in 100u64..=400,
        change_sub_cents in 100u64..=400,
        priv_split in any::<bool>(),
        priv_recv in any::<bool>(),
        priv_change in any::<bool>(),
    ) {
        let mut clock = MockClockGuard::new();
        let (std_def, std_hash, standards) = freetaler_map();

        let mut alice_w = setup_in_memory_wallet(&ACTORS.alice.identity);
        let mut bob_w = setup_in_memory_wallet(&ACTORS.bob.identity);
        let mut charlie_w = setup_in_memory_wallet(&ACTORS.charlie.identity);
        let mut david_w = setup_in_memory_wallet(&ACTORS.david.identity);

        let root_local_id = create_initial_voucher(
            &mut alice_w,
            &ACTORS.alice.identity,
            &std_def,
            &std_hash,
            10_000, // 100.00
        );

        // Split 1: Alice (100.00) -> Bob (split1_cents) + Alice change (10_000 - split1_cents)
        let mut ctx = TransferCtx {
            standards: &standards,
            clock: &mut clock,
        };
        let (_, _, bob_voucher) = transfer_and_deliver(
            (&mut alice_w, &ACTORS.alice.identity),
            (&mut bob_w, &ACTORS.bob.identity),
            &root_local_id,
            split1_cents,
            priv_split,
            &mut ctx,
        );
        let split_tx = bob_voucher.transactions.last().unwrap();
        prop_assert_eq!(&split_tx.t_type, "split");
        prop_assert_ne!(
            &split_tx.receiver_ephemeral_pub_hash,
            &split_tx.change_ephemeral_pub_hash
        );
        let split_ds_tag = split_tx.trap_data.as_ref().unwrap().ds_tag.clone();

        // Follow-up A (Recipient branch): Bob splits to Charlie, then Bob spends his change to David.
        let bob_local_id = active_local_id(&bob_w);
        let (_, _, charlie_voucher) = transfer_and_deliver(
            (&mut bob_w, &ACTORS.bob.identity),
            (&mut charlie_w, &ACTORS.charlie.identity),
            &bob_local_id,
            recv_sub_cents,
            priv_recv,
            &mut ctx,
        );
        let recv_branch_tx1 = charlie_voucher.transactions.last().unwrap();
        let recv_ds_tag1 = recv_branch_tx1.trap_data.as_ref().unwrap().ds_tag.clone();

        let bob_change_local_id = active_local_id(&bob_w);
        let bob_remaining = split1_cents - recv_sub_cents;
        let (_, _, david_from_bob_voucher) = transfer_and_deliver(
            (&mut bob_w, &ACTORS.bob.identity),
            (&mut david_w, &ACTORS.david.identity),
            &bob_change_local_id,
            bob_remaining,
            priv_recv,
            &mut ctx,
        );
        let recv_ds_tag2 = david_from_bob_voucher
            .transactions
            .last()
            .unwrap()
            .trap_data
            .as_ref()
            .unwrap()
            .ds_tag
            .clone();

        // Follow-up B (Change branch): Alice splits her change to David, then spends her remaining change to Charlie.
        let alice_change_local_id = active_local_id(&alice_w);
        let alice_remaining_after_split1 = 10_000 - split1_cents;
        let (_, _, david_voucher) = transfer_and_deliver(
            (&mut alice_w, &ACTORS.alice.identity),
            (&mut david_w, &ACTORS.david.identity),
            &alice_change_local_id,
            change_sub_cents,
            priv_change,
            &mut ctx,
        );
        let change_branch_tx1 = david_voucher.transactions.last().unwrap();
        let change_ds_tag1 = change_branch_tx1.trap_data.as_ref().unwrap().ds_tag.clone();

        let alice_change2_local_id = active_local_id(&alice_w);
        let alice_remaining_final = alice_remaining_after_split1 - change_sub_cents;
        let (_, _, charlie_from_alice_voucher) = transfer_and_deliver(
            (&mut alice_w, &ACTORS.alice.identity),
            (&mut charlie_w, &ACTORS.charlie.identity),
            &alice_change2_local_id,
            alice_remaining_final,
            priv_change,
            &mut ctx,
        );
        let change_ds_tag2 = charlie_from_alice_voucher
            .transactions
            .last()
            .unwrap()
            .trap_data
            .as_ref()
            .unwrap()
            .ds_tag
            .clone();

        let mut all_tags = BTreeSet::new();
        for tag in [
            &split_ds_tag,
            &recv_ds_tag1,
            &recv_ds_tag2,
            &change_ds_tag1,
            &change_ds_tag2,
        ] {
            prop_assert!(
                all_tags.insert(tag.clone()),
                "collision in split tree ds_tags: duplicate {}",
                tag
            );
        }
        prop_assert_eq!(all_tags.len(), 5);
    }

    /// Invariant 3 (CORE-018): From any received `TransactionBundle`, a merchant can
    /// deterministically reconstruct every hop's `ds_tag` across `init`, `transfer`,
    /// `split`, and `redeem` chains `0..=k`, and every hop carries a valid `CausalOutputProof`.
    #[test]
    fn prop_merchant_reconstructs_all_hop_slots_from_transaction_bundle(
        hops in prop::collection::vec((1usize..=3, any::<bool>(), any::<bool>()), 1..=5),
        end_with_redeem in any::<bool>(),
    ) {
        let mut clock = MockClockGuard::new();
        let (std_def, std_hash, standards) = freetaler_map();

        let mut wallets = [
            setup_in_memory_wallet(&ACTORS.alice.identity),
            setup_in_memory_wallet(&ACTORS.bob.identity),
            setup_in_memory_wallet(&ACTORS.charlie.identity),
            setup_in_memory_wallet(&ACTORS.david.identity),
        ];

        let mut balance_cents: u64 = 10_000;
        let mut holder_idx: usize = 0;
        let mut local_id = create_initial_voucher(
            &mut wallets[0],
            &ACTORS.alice.identity,
            &std_def,
            &std_hash,
            balance_cents,
        );

        let mut recorded_hops: Vec<(String, String)> = Vec::new();
        let mut last_bundle: Option<TransactionBundle> = None;
        let mut last_voucher: Option<Voucher> = None;

        for (step_offset, do_split, use_priv) in hops {
            let next_idx = (holder_idx + step_offset) % 4;
            let send_cents = if do_split && balance_cents > 200 {
                balance_cents - 100
            } else {
                balance_cents
            };

            let sender_id = &actor_by_index(holder_idx).identity;
            let recip_id = &actor_by_index(next_idx).identity;

            clock.advance(10);
            let bundle_bytes = {
                let sender_w = wallet_for_actor(&mut wallets, holder_idx);
                sender_w
                    .execute_multi_transfer_and_bundle(
                        sender_id,
                        &standards,
                        MultiTransferRequest {
                            recipient_id: recip_id.user_id.clone(),
                            sources: vec![SourceTransfer {
                                local_instance_id: local_id.clone(),
                                amount_to_send: format_cents(send_cents),
                            }],
                            notes: None,
                            sender_profile_name: None,
                            use_privacy_mode: Some(use_priv),
                            wot_sync_json: None,
                            contact_card_json: None,
                        },
                        None,
                    )
                    .expect("hop transfer must succeed")
                    .bundle_bytes
            };

            let bundle = bundle_processor::open_and_verify_bundle(recip_id, &bundle_bytes)
                .expect("recipient must open bundle");
            let recip_w = wallet_for_actor(&mut wallets, next_idx);
            recip_w
                .process_encrypted_transaction_bundle(recip_id, &bundle_bytes, None, &standards)
                .expect("recipient must ingest bundle");

            let tx = bundle.vouchers[0].transactions.last().unwrap();
            recorded_hops.push((
                tx.trap_data.as_ref().unwrap().ds_tag.clone(),
                tx.t_id.clone(),
            ));

            balance_cents = send_cents;
            holder_idx = next_idx;
            local_id = Wallet::calculate_local_instance_id(&bundle.vouchers[0], &recip_id.user_id)
                .expect("local instance id of received voucher");
            last_voucher = Some(bundle.vouchers[0].clone());
            last_bundle = Some(bundle);
        }

        // Also cover explicit terminal `"redeem"` back to creator (Alice).
        if end_with_redeem {
            if holder_idx == 0 {
                clock.advance(10);
                let sender_id = &ACTORS.alice.identity;
                let recip_id = &ACTORS.bob.identity;
                let bundle_bytes = wallets[0]
                    .execute_multi_transfer_and_bundle(
                        sender_id,
                        &standards,
                        MultiTransferRequest {
                            recipient_id: recip_id.user_id.clone(),
                            sources: vec![SourceTransfer {
                                local_instance_id: local_id.clone(),
                                amount_to_send: format_cents(balance_cents),
                            }],
                            notes: None,
                            sender_profile_name: None,
                            use_privacy_mode: Some(false),
                            wot_sync_json: None,
                            contact_card_json: None,
                        },
                        None,
                    )
                    .expect("pre-redeem transfer to bob must succeed")
                    .bundle_bytes;
                let bundle = bundle_processor::open_and_verify_bundle(recip_id, &bundle_bytes)
                    .expect("bob must open pre-redeem bundle");
                wallets[1]
                    .process_encrypted_transaction_bundle(recip_id, &bundle_bytes, None, &standards)
                    .expect("bob must process pre-redeem bundle");
                let tx = bundle.vouchers[0].transactions.last().unwrap();
                recorded_hops.push((
                    tx.trap_data.as_ref().unwrap().ds_tag.clone(),
                    tx.t_id.clone(),
                ));
                holder_idx = 1;
                last_voucher = Some(bundle.vouchers[0].clone());
                last_bundle = Some(bundle);
            }

            clock.advance(10);
            let holder = &actor_by_index(holder_idx).identity;
            let creator = &ACTORS.alice.identity;
            let current_voucher = last_voucher.take().unwrap();
            let holder_eph = wallets[holder_idx]
                .rederive_secret_seed(&current_voucher, holder)
                .expect("holder must rederive ephemeral key");
            let (redeemed_voucher, _) = current_voucher
                .create_redeem_transaction(
                    &std_def,
                    &holder.user_id,
                    &holder.signing_key,
                    &holder_eph,
                    &creator.user_id,
                    &format_cents(balance_cents),
                    Some(false),
                )
                .expect("create_redeem_transaction must succeed");

            let redeem_tx = redeemed_voucher.transactions.last().unwrap();
            assert_eq!(redeem_tx.t_type, "redeem");
            recorded_hops.push((
                redeem_tx.trap_data.as_ref().unwrap().ds_tag.clone(),
                redeem_tx.t_id.clone(),
            ));

            let redeem_proof = create_output_proof(&redeemed_voucher, &holder_eph)
                .expect("create_output_proof on redeem must succeed");
            let mut causal_outputs = last_bundle.take().unwrap().causal_outputs;
            causal_outputs.insert(redeem_tx.t_id.clone(), redeem_proof);

            let (redeem_bytes, _) = bundle_processor::create_and_encrypt_bundle_with_causal_outputs(
                holder,
                vec![redeemed_voucher],
                &creator.user_id,
                None,
                vec![],
                vec![],
                None,
                causal_outputs,
            )
            .expect("creator redeem bundle encryption must succeed");

            let opened_redeem = bundle_processor::open_and_verify_bundle(creator, &redeem_bytes)
                .expect("creator must open redeem bundle");
            last_voucher = Some(opened_redeem.vouchers[0].clone());
            last_bundle = Some(opened_redeem);
        }

        let final_bundle = last_bundle.unwrap();
        let final_voucher = last_voucher.unwrap();
        verify_bundle_hop_reconstruction(&final_bundle, &final_voucher, &std_def, &recorded_hops);
    }
}
