//! Fail-First Integration & Exploit Tests for PLAN-05 (`CORE_PROOFSTORE_AND_MULTIFORK_PLAN.md`).
//!
//! Covers `#10(a)`:
//! 1. Unified `ds_tag`-bound `proof_id` across gossip placeholder & full-tx proofs, while distinct
//!    split outputs sharing the same `prev_hash` derive distinct `proof_id`s.
//! 2. `ProofStore` <-> `KnownFingerprints` split-brain closed (> 180d `foreign_fingerprints` expiry)
//!    for losing branch (`TxB`), earliest branch (`TxA`), and 3rd branch (`TxC`) even via innocent relays.
//! 3. 3-way & N-way (20-branch) fork merging preserves branches (capped at `MAX_CONFLICT_BRANCHES = 16`
//!    with local branch survival), preserves `ConflictRole::Victim`, and keeps `reporter_signature` valid.
//! 4. Placeholder <-> Full-Tx bidirectional upgrade keeps `verify_proof_structure` `Ok(())` without
//!    downgrading real `fork_point_prev_hash`.
//! 5. `FingerprintOnly` Gossip/L2 proof quarantines a local 3rd branch (`TxC`) by `(ds_tag, eph)`.

use std::collections::{HashMap, HashSet};

use human_money_core::app_service::AppService;
use human_money_core::error::VoucherCoreError;
use human_money_core::models::conflict::{
    ConflictRole, ProofOfDoubleSpend, TransactionFingerprint,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{
    NewVoucherData, Transaction, TrapData, ValueDefinition, Voucher,
};
use human_money_core::services::conflict_manager::{
    MAX_CONFLICT_BRANCHES, create_fingerprint_for_transaction, create_proof_of_double_spend,
    derive_proof_id, merge_proof_of_double_spend, verify_proof_structure,
    verify_reporter_signature,
};
use human_money_core::services::crypto;
use human_money_core::services::trap_manager::extract_sst_v5_identity;
use human_money_core::set_signature_bypass;
use human_money_core::test_utils::{
    self, ACTORS, REGULAR_TEST_STANDARD, REGULAR_TEST_STANDARD_TOML, TestUser,
};
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use human_money_core::{UserIdentity, Wallet};
use tempfile::tempdir;

struct SignatureBypassGuard {
    prev: bool,
}

impl SignatureBypassGuard {
    fn run<T>(f: impl FnOnce() -> T) -> T {
        let prev = human_money_core::is_signature_bypass_active();
        let guard = Self { prev };
        set_signature_bypass(false);
        let out = f();
        drop(guard);
        out
    }
}

impl Drop for SignatureBypassGuard {
    fn drop(&mut self) {
        set_signature_bypass(self.prev);
    }
}

fn standards_map() -> HashMap<String, String> {
    HashMap::from([(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        REGULAR_TEST_STANDARD_TOML.clone(),
    )])
}

fn setup_actor(
    dir: &std::path::Path,
    actor: &TestUser,
    name: &str,
    pw: &str,
) -> (AppService, String) {
    let (svc, _) = test_utils::setup_service_with_profile(dir, actor, name, pw);
    let id = svc.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    (svc, id)
}

struct ForkFixture {
    tx_a: Transaction,
    tx_b: Transaction,
    tx_c: Transaction,
    fwd_a: Vec<u8>,
    fwd_b: Vec<u8>,
    fwd_c: Vec<u8>,
    base_voucher: Voucher,
}

fn setup_forked_holders_with_real_branches(root: &std::path::Path, pw: &str) -> ForkFixture {
    let standards = standards_map();
    let (mut minter, minter_id) = setup_actor(&root.join("minter"), &ACTORS.alice, "Minter", pw);
    let (mut h1, holder_id) = setup_actor(&root.join("holder1"), &ACTORS.charlie, "Charlie", pw);
    let (mut h2, _) = setup_actor(&root.join("holder2"), &ACTORS.charlie, "Charlie", pw);
    let (mut h3, _) = setup_actor(&root.join("holder3"), &ACTORS.charlie, "Charlie", pw);

    let (mut relay_a, relay_a_id) =
        setup_actor(&root.join("relay_a"), &ACTORS.victim, "RelayA", pw);
    let (mut relay_b, relay_b_id) =
        setup_actor(&root.join("relay_b"), &ACTORS.reporter, "RelayB", pw);
    let (mut relay_c, relay_c_id) =
        setup_actor(&root.join("relay_c"), &ACTORS.guarantor1, "RelayC", pw);

    let (_, bob_id) = setup_actor(&root.join("bob_id"), &ACTORS.bob, "Bob", pw);
    let (_, dave_id) = setup_actor(&root.join("dave_id"), &ACTORS.david, "Dave", pw);
    let (_, iss_id) = setup_actor(&root.join("iss_id"), &ACTORS.issuer, "Issuer", pw);

    let voucher = minter
        .create_new_voucher(
            &REGULAR_TEST_STANDARD_TOML,
            NewVoucherData {
                nominal_value: ValueDefinition {
                    amount: "50.00".into(),
                    ..Default::default()
                },
                creator_profile: PublicProfile {
                    id: Some(minter_id),
                    ..Default::default()
                },
                validity_duration: Some("P3Y".into()),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let minter_lid = Wallet::calculate_local_instance_id(&voucher, &ACTORS.alice.user_id).unwrap();
    let init_bundle = minter
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: holder_id,
                sources: vec![SourceTransfer {
                    local_instance_id: minter_lid,
                    amount_to_send: "50.00".into(),
                }],
                ..Default::default()
            },
            &standards,
            None,
            Some(pw),
        )
        .unwrap();

    let mut holder_lids = Vec::new();
    for h in [&mut h1, &mut h2, &mut h3] {
        let res = h
            .receive_bundle_with_companions(
                &init_bundle.bundle_bytes,
                &standards,
                None,
                Some(pw),
                false,
                None,
                |_, _| Ok(Vec::new()),
            )
            .unwrap();
        holder_lids.push(res.involved_vouchers[0].clone());
    }

    let send_branch = |h: &mut AppService, lid: &str, recipient: &str| {
        let b = h
            .create_transfer_bundle(
                MultiTransferRequest {
                    recipient_id: recipient.to_string(),
                    sources: vec![SourceTransfer {
                        local_instance_id: lid.to_string(),
                        amount_to_send: "50.00".into(),
                    }],
                    ..Default::default()
                },
                &standards,
                None,
                Some(pw),
            )
            .unwrap();
        let tx = h
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .values()
                    .next()
                    .unwrap()
                    .voucher
                    .transactions
                    .last()
                    .unwrap()
                    .clone()
            })
            .unwrap();
        (b.bundle_bytes, tx)
    };

    let base_voucher = h1
        .with_wallet(|w| w.voucher_store.vouchers[&holder_lids[0]].voucher.clone())
        .unwrap();
    let (bundle_a, tx_a) = send_branch(&mut h1, &holder_lids[0], &relay_a_id);
    let (bundle_b, tx_b) = send_branch(&mut h2, &holder_lids[1], &relay_b_id);
    let (bundle_c, tx_c) = send_branch(&mut h3, &holder_lids[2], &relay_c_id);

    // Innocent relays forward A -> Bob, B -> Dave, C -> Issuer
    let forward = |relay: &mut AppService, incoming: &[u8], dest: &str| {
        let r = relay
            .receive_bundle_with_companions(
                incoming,
                &standards,
                None,
                Some(pw),
                false,
                None,
                |_, _| Ok(Vec::new()),
            )
            .unwrap();
        let lid = r.involved_vouchers[0].clone();
        relay
            .create_transfer_bundle(
                MultiTransferRequest {
                    recipient_id: dest.to_string(),
                    sources: vec![SourceTransfer {
                        local_instance_id: lid,
                        amount_to_send: "50.00".into(),
                    }],
                    ..Default::default()
                },
                &standards,
                None,
                Some(pw),
            )
            .unwrap()
            .bundle_bytes
    };

    let fwd_a = forward(&mut relay_a, &bundle_a, &bob_id);
    let fwd_b = forward(&mut relay_b, &bundle_b, &dave_id);
    let fwd_c = forward(&mut relay_c, &bundle_c, &iss_id);

    ForkFixture {
        tx_a,
        tx_b,
        tx_c,
        fwd_a,
        fwd_b,
        fwd_c,
        base_voucher,
    }
}

fn to_placeholder_tx(
    tx: &Transaction,
    fp: &TransactionFingerprint,
    fork_point: &str,
) -> Transaction {
    Transaction {
        t_id: tx.t_id.clone(),
        t_type: "gossip_soft_placeholder".into(),
        prev_hash: fork_point.to_string(),
        amount: "0.00 (Gossip)".into(),
        sender_ephemeral_pub: Some(fp.sender_ephemeral_pub.clone()),
        layer2_signature: Some(fp.layer2_signature.clone()),
        trap_data: Some(TrapData {
            ds_tag: fp.ds_tag.clone(),
            commitment_c: fp.commitment_c.clone(),
            trap_p: fp.trap_p.clone(),
            sigma_c: fp.sigma_c.clone(),
            sigma_z_x: fp.sigma_z_x.clone(),
            sigma_z_h: fp.sigma_z_h.clone(),
        }),
        t_time: fp.encrypted_timestamp.to_string(),
        ..Default::default()
    }
}

fn build_signed_proof_from_txs(
    tx_1: &Transaction,
    tx_2: &Transaction,
    base_voucher: &Voucher,
    reporter: &UserIdentity,
    use_ds_tag_as_fork_point: bool,
) -> ProofOfDoubleSpend {
    let mut fp1 = create_fingerprint_for_transaction(tx_1, base_voucher).unwrap();
    let fp2 = create_fingerprint_for_transaction(tx_2, base_voucher).unwrap();
    let pt = extract_sst_v5_identity(&fp1, &fp2).unwrap();
    let pk = ed25519_dalek::VerifyingKey::from_bytes(&pt.compress().to_bytes()).unwrap();
    let did = crypto::create_user_id(&pk, None).unwrap();
    assert!(did.starts_with("did:key:z"));

    let ds_tag = fp1.ds_tag.clone();
    let fork_point = if use_ds_tag_as_fork_point {
        ds_tag.clone()
    } else {
        tx_1.prev_hash.clone()
    };

    let txs = if use_ds_tag_as_fork_point {
        vec![
            to_placeholder_tx(tx_1, &fp1, &fork_point),
            to_placeholder_tx(tx_2, &fp2, &fork_point),
        ]
    } else {
        vec![tx_1.clone(), tx_2.clone()]
    };

    fp1.layer2_voucher_id = fp2.layer2_voucher_id.clone();
    let mut proof = create_proof_of_double_spend(
        did,
        fork_point,
        ds_tag,
        txs,
        base_voucher.valid_until.clone(),
        reporter,
        false,
    )
    .unwrap();
    proof.fingerprints = vec![fp1, fp2];
    proof
}

#[test]
fn unified_ds_tag_proof_id_across_gossip_and_full_tx_while_split_outputs_distinct() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-p05-1";
        let fx = setup_forked_holders_with_real_branches(dir.path(), pw);
        let reporter = &ACTORS.alice.identity;

        // 1. Gossip placeholder proof (fork_point == ds_tag) vs Full-Tx proof (fork_point == prev_hash)
        let gossip_proof =
            build_signed_proof_from_txs(&fx.tx_a, &fx.tx_b, &fx.base_voucher, reporter, true);
        let full_proof =
            build_signed_proof_from_txs(&fx.tx_a, &fx.tx_b, &fx.base_voucher, reporter, false);

        assert_eq!(gossip_proof.ds_tag, full_proof.ds_tag);
        assert_ne!(
            gossip_proof.fork_point_prev_hash,
            full_proof.fork_point_prev_hash
        );
        assert_eq!(
            gossip_proof.proof_id, full_proof.proof_id,
            "#10a-1: Gossip soft proof and Full-Tx proof on same (offender, ds_tag) MUST share proof_id"
        );
        verify_proof_structure(&gossip_proof).unwrap();
        verify_proof_structure(&full_proof).unwrap();

        // 2. Two distinct split outputs sharing the SAME parent prev_hash with distinct sender ephemeral keys
        let offender = &ACTORS.charlie.identity;
        let same_parent_prev_hash = fx.tx_a.prev_hash.clone();
        let eph_1 = crypto::derive_owned_ephemeral_key(&offender.signing_key, &[0xA1; 32]).unwrap();
        let eph_2 = crypto::derive_owned_ephemeral_key(&offender.signing_key, &[0xA2; 32]).unwrap();
        let eph_1_b58 = bs58::encode(eph_1.verifying_key().to_bytes()).into_string();
        let eph_2_b58 = bs58::encode(eph_2.verifying_key().to_bytes()).into_string();
        let ds_tag_out1 = crypto::get_ds_tag(&same_parent_prev_hash, &eph_1_b58).unwrap();
        let ds_tag_out2 = crypto::get_ds_tag(&same_parent_prev_hash, &eph_2_b58).unwrap();

        let id_out1 = derive_proof_id(&offender.user_id, &ds_tag_out1).unwrap();
        let id_out2 = derive_proof_id(&offender.user_id, &ds_tag_out2).unwrap();
        assert_ne!(
            id_out1, id_out2,
            "#10a-1: distinct split outputs of the same parent prev_hash must derive distinct proof_ids"
        );
    });
}

#[test]
fn proof_store_blocks_losing_and_third_branch_after_foreign_fingerprints_expired() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-p05-2";
        let standards = standards_map();
        let fx = setup_forked_holders_with_real_branches(dir.path(), pw);
        let reporter = &ACTORS.alice.identity;

        let proof_ab =
            build_signed_proof_from_txs(&fx.tx_a, &fx.tx_b, &fx.base_voucher, reporter, false);

        // Innocent relays (RelayA/B/C) forward TxA/TxB/TxC to Bob/Dave/Issuer AFTER
        // foreign_fingerprints has been cleared (> 180d simulation).
        // KnownOffender check on bundle.sender_id does NOT trigger because relays are innocent;
        // ProofStore check MUST still block all three branches!
        for (tag, fwd_bundle, actor, name) in [
            ("tx_a_first_via_relay", &fx.fwd_a, &ACTORS.bob, "Bob"),
            ("tx_b_losing_via_relay", &fx.fwd_b, &ACTORS.david, "Dave"),
            ("tx_c_third_via_relay", &fx.fwd_c, &ACTORS.issuer, "Issuer"),
        ] {
            let (mut recv, _) = setup_actor(&dir.path().join(tag), actor, name, pw);
            recv.import_proof(proof_ab.clone(), Some(pw)).unwrap();
            {
                let (w, _) = recv.get_unlocked_mut_for_test();
                w.known_fingerprints.foreign_fingerprints.clear();
                assert_eq!(
                    w.proof_store.proofs[&proof_ab.proof_id].conflict_role,
                    ConflictRole::Witness
                );
            }

            let res = recv.receive_bundle_with_companions(
                fwd_bundle,
                &standards,
                None,
                Some(pw),
                false,
                None,
                |_, _| Ok(Vec::new()),
            );
            assert!(
                matches!(res, Err(VoucherCoreError::VoucherInQuarantine)),
                "#10a-2 ({tag}): innocent-relay branch matching ProofStore ds_tag after >180d expiry MUST be rejected with VoucherInQuarantine, got {res:?}"
            );
        }
    });
}

#[test]
fn three_way_and_n_way_fork_merges_branches_without_losing_victim_or_exceeding_cap() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-p05-3";
        let standards = standards_map();
        let fx = setup_forked_holders_with_real_branches(dir.path(), pw);
        let reporter = &ACTORS.alice.identity;

        let proof_ab =
            build_signed_proof_from_txs(&fx.tx_a, &fx.tx_b, &fx.base_voucher, reporter, false);
        let proof_ac =
            build_signed_proof_from_txs(&fx.tx_a, &fx.tx_c, &fx.base_voucher, reporter, false);
        assert_eq!(proof_ab.proof_id, proof_ac.proof_id);

        let (mut dave, _) = setup_actor(&dir.path().join("dave"), &ACTORS.david, "Dave", pw);
        // Dave receives bundle_b from RelayB? Actually bundle_b has recipient = relay_b!
        // Use tx_b in-memory wallet fixture on Dave so Dave becomes Victim of {TxA, TxB}.
        let mut v_dave = fx.base_voucher.clone();
        v_dave.transactions.push(fx.tx_b.clone());
        let dave_lid = "dave-txb-lid".to_string();
        {
            let (w, _) = dave.get_unlocked_mut_for_test();
            w.add_voucher_instance(dave_lid.clone(), v_dave, VoucherStatus::Active);
        }

        // 1. Import {TxA, TxB} then {TxA, TxC}: must retain all 3 branches + Victim + reporter sig
        dave.import_proof(proof_ab.clone(), Some(pw)).unwrap();
        dave.import_proof(proof_ac, Some(pw)).unwrap();

        dave.with_wallet(|w| {
            let entry = &w.proof_store.proofs[&proof_ab.proof_id];
            assert_eq!(entry.conflict_role, ConflictRole::Victim);
            assert_eq!(
                entry.proof.conflicting_transactions.len(),
                3,
                "#10a-3: 3-way fork merge must keep all 3 branches TxA, TxB, TxC"
            );
            verify_proof_structure(&entry.proof).unwrap();
            verify_reporter_signature(&entry.proof).unwrap();
        })
        .unwrap();

        // 2. 20-way fork stress test via merge_proof_of_double_spend: capped at MAX_CONFLICT_BRANCHES = 16,
        // and local branch (fx.tx_b.t_id) always survives!
        // Reuse fx.tx_b.t_id as Victim local branch + synthesize 19 extra canonical sibling t_ids sharing ds_tag
        let mut nway_merged = proof_ab.clone();
        let local_t_ids = HashSet::from([fx.tx_b.t_id.clone()]);
        for i in 0..19u8 {
            let mut inc = proof_ab.clone();
            let extra_tid = crypto::get_hash(format!("nway-branch-{i:02}"));
            let mut extra_tx = to_placeholder_tx(
                &fx.tx_a,
                &proof_ab.fingerprints[0],
                &proof_ab.fork_point_prev_hash,
            );
            extra_tx.t_id = extra_tid.clone();
            let mut extra_fp = proof_ab.fingerprints[0].clone();
            extra_fp.t_id = extra_tid;
            inc.conflicting_transactions = vec![fx.tx_a.clone(), extra_tx];
            inc.fingerprints = vec![proof_ab.fingerprints[0].clone(), extra_fp];
            merge_proof_of_double_spend(&mut nway_merged, inc, &local_t_ids).unwrap();
        }
        assert_eq!(
            nway_merged.conflicting_transactions.len(),
            MAX_CONFLICT_BRANCHES,
            "#10a-3: 20-way fork must cap at MAX_CONFLICT_BRANCHES = {MAX_CONFLICT_BRANCHES}"
        );
        assert!(
            nway_merged
                .conflicting_transactions
                .iter()
                .any(|tx| tx.t_id == fx.tx_b.t_id),
            "#10a-3: Victim's local t_id must survive N-way fork truncation"
        );
        verify_proof_structure(&nway_merged).unwrap();
        let _ = standards;
    });
}

#[test]
fn placeholder_to_full_tx_upgrade_keeps_valid_proof_structure() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-p05-4";
        let fx = setup_forked_holders_with_real_branches(dir.path(), pw);
        let reporter = &ACTORS.alice.identity;

        let ph_ab =
            build_signed_proof_from_txs(&fx.tx_a, &fx.tx_b, &fx.base_voucher, reporter, true);
        let full_ab =
            build_signed_proof_from_txs(&fx.tx_a, &fx.tx_b, &fx.base_voucher, reporter, false);
        let ph_ac =
            build_signed_proof_from_txs(&fx.tx_a, &fx.tx_c, &fx.base_voucher, reporter, true);
        assert_eq!(ph_ab.proof_id, full_ab.proof_id);
        assert_eq!(ph_ab.proof_id, ph_ac.proof_id);

        // Direction 1: Placeholder {PhA, PhB} then Partial-Placeholder+Full or Full {TxA, TxB}
        // First: Ph{A,B} merged with mixed {PhA, TxB}: real prev_hash wins and upgrades PhA.prev_hash!
        let mut mixed_partial = full_ab.clone();
        mixed_partial.conflicting_transactions[0] = to_placeholder_tx(
            &fx.tx_a,
            &full_ab.fingerprints[0],
            &full_ab.fork_point_prev_hash,
        );
        let (mut w1, _) = setup_actor(&dir.path().join("w1"), &ACTORS.bob, "Bob", pw);
        w1.import_proof(ph_ab.clone(), Some(pw)).unwrap();
        w1.import_proof(mixed_partial, Some(pw)).unwrap();
        w1.with_wallet(|w| {
            let stored = &w.proof_store.proofs[&ph_ab.proof_id].proof;
            assert_eq!(stored.fork_point_prev_hash, full_ab.fork_point_prev_hash);
            verify_proof_structure(stored)
                .expect("#10a-4: upgraded proof must pass verify_proof_structure");
        })
        .unwrap();

        // Direction 2: Full {TxA, TxB} FIRST, then Placeholder {PhA, PhC}:
        // real fork_point_prev_hash must NEVER downgrade to ds_tag, PhC added cleanly, len == 3!
        let (mut w2, _) = setup_actor(&dir.path().join("w2"), &ACTORS.david, "Dave", pw);
        w2.import_proof(full_ab.clone(), Some(pw)).unwrap();
        w2.import_proof(ph_ac, Some(pw)).unwrap();
        w2.with_wallet(|w| {
            let stored = &w.proof_store.proofs[&full_ab.proof_id].proof;
            assert_eq!(
                stored.fork_point_prev_hash, full_ab.fork_point_prev_hash,
                "#10a-4: real fork_point_prev_hash must never downgrade to placeholder ds_tag"
            );
            assert_eq!(stored.conflicting_transactions.len(), 3);
            verify_proof_structure(stored).expect(
                "#10a-4: mixed full+placeholder 3-way proof must pass verify_proof_structure",
            );
        })
        .unwrap();
    });
}

#[test]
fn fingerprint_only_proof_quarantines_local_third_branch_by_ds_tag() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-p05-5";
        let fx = setup_forked_holders_with_real_branches(dir.path(), pw);
        let reporter = &ACTORS.alice.identity;

        // Gossip/L2 placeholder proof mentioning ONLY {TxA, TxB}, while holder owns 3rd branch TxC!
        let ph_ab =
            build_signed_proof_from_txs(&fx.tx_a, &fx.tx_b, &fx.base_voucher, reporter, true);

        let (mut iss, _) = setup_actor(&dir.path().join("iss"), &ACTORS.issuer, "Issuer", pw);
        let mut v_third = fx.base_voucher.clone();
        v_third.transactions.push(fx.tx_c.clone());
        let iss_lid = "issuer-third-branch".to_string();
        {
            let (w, _) = iss.get_unlocked_mut_for_test();
            w.add_voucher_instance(iss_lid.clone(), v_third, VoucherStatus::Active);
        }

        // Control: ensure FingerprintOnly proof resolves cleanly and quarantines local TxC
        iss.import_proof(ph_ab.clone(), Some(pw)).unwrap();
        iss.with_wallet(|w| {
            let status = &w.voucher_store.vouchers[&iss_lid].status;
            assert!(
                matches!(status, VoucherStatus::Quarantined { .. }),
                "#10a-5: FingerprintOnly proof {{TxA, TxB}} must quarantine local 3rd branch TxC, got {status:?}"
            );
            assert_eq!(
                w.proof_store.proofs[&ph_ab.proof_id].conflict_role,
                ConflictRole::Victim,
                "#10a-5: quarantined local 3rd branch must promote ProofStoreEntry to ConflictRole::Victim"
            );
        })
        .unwrap();
    });
}

#[test]
fn merged_ephemeral_proof_without_fingerprints_reimports_and_synthesizes_rfc3339_ts() {
    SignatureBypassGuard::run(|| {
        let dir = tempdir().unwrap();
        let pw = "pw-p05-6";
        let owner_sk = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let stealth =
            crypto::derive_owned_ephemeral_key(&owner_sk, &[0x77u8; 32]).expect("stealth key");
        let eph_pub_32 = stealth.verifying_key().to_bytes();
        let eph_pub = bs58::encode(eph_pub_32).into_string();
        let eph_id = format!("ephemeral:{eph_pub}");
        let fork_point = bs58::encode([0x44u8; 32]).into_string();
        let ds_tag = crypto::get_ds_tag(&fork_point, &eph_pub).unwrap();
        let reporter = &ACTORS.alice.identity;

        let mk_ephem_tx = |idx: u8| {
            let t_id_32 = [0x80u8 + idx; 32];
            let t_id = bs58::encode(t_id_32).into_string();
            let trap = human_money_core::services::trap_manager::generate_sst_v5_proof(
                &owner_sk,
                &stealth.blinding_scalar().unwrap(),
                &stealth.public_point().unwrap(),
                &stealth.commitment_point().unwrap(),
                &ds_tag,
                &t_id,
                "",
            )
            .unwrap();
            let mut tx = Transaction {
                t_id,
                t_type: "transfer".to_string(),
                prev_hash: fork_point.clone(),
                sender_ephemeral_pub: Some(eph_pub.clone()),
                t_time: "2026-08-24T12:00:00Z".to_string(),
                amount: "5.00".to_string(),
                recipient_id: "did:key:zSomeRecipient".to_string(),
                trap_data: Some(trap.clone()),
                ..Default::default()
            };
            let enc_ts =
                human_money_core::services::conflict_manager::encrypt_transaction_timestamp(&tx)
                    .unwrap();
            let created_ms =
                human_money_core::services::utils::parse_timestamp_ms(&tx.t_time).unwrap();
            let payload_hash =
                human_money_core::services::l2_gateway::calculate_l2_payload_hash_raw(
                    human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
                    &ds_tag,
                    &t_id_32,
                    &eph_pub_32,
                    &trap.commitment_c,
                    &trap.trap_p,
                    &trap.sigma_c,
                    &trap.sigma_z_x,
                    &trap.sigma_z_h,
                    enc_ts,
                    created_ms,
                    None,
                    "",
                );
            tx.layer2_signature = Some(
                bs58::encode(ed25519_dalek::Signer::sign(&stealth, &payload_hash).to_bytes())
                    .into_string(),
            );
            let fp = TransactionFingerprint {
                ds_tag: ds_tag.clone(),
                t_id: tx.t_id.clone(),
                commitment_c: trap.commitment_c,
                trap_p: trap.trap_p,
                sigma_c: trap.sigma_c,
                sigma_z_x: trap.sigma_z_x,
                sigma_z_h: trap.sigma_z_h,
                sender_ephemeral_pub: eph_pub.clone(),
                layer2_signature: tx.layer2_signature.clone().unwrap(),
                privacy_guard_hash: String::new(),
                layer2_voucher_id: human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER
                    .to_string(),
                encrypted_timestamp: enc_ts,
                created_at_ms: created_ms,
                deletable_at: "2099-01-01T00:00:00Z".to_string(),
            };
            (tx, fp)
        };

        let (tx_0, fp_0) = mk_ephem_tx(0);
        let (tx_1, fp_1) = mk_ephem_tx(1);
        let (tx_2, fp_2) = mk_ephem_tx(2);

        let mut eph_01 = create_proof_of_double_spend(
            eph_id.clone(),
            fork_point.clone(),
            ds_tag.clone(),
            vec![tx_0.clone(), tx_1.clone()],
            "2099-01-01T00:00:00Z".to_string(),
            reporter,
            false,
        )
        .unwrap();
        eph_01.fingerprints = vec![fp_0, fp_1];

        let eph_02_no_fps = create_proof_of_double_spend(
            eph_id,
            fork_point,
            ds_tag.clone(),
            vec![tx_0, tx_2.clone()],
            "2099-01-01T00:00:00Z".to_string(),
            reporter,
            false,
        )
        .unwrap();
        assert!(eph_02_no_fps.fingerprints.is_empty());

        // 1. Merge with-fingerprints proof with no-fingerprints ephemeral proof -> partial fp count (2 of 3) must re-import cleanly
        let (mut bob, _) = setup_actor(&dir.path().join("bob"), &ACTORS.bob, "Bob", pw);
        bob.import_proof(eph_01.clone(), Some(pw)).unwrap();
        bob.import_proof(eph_02_no_fps.clone(), Some(pw)).unwrap();
        let merged = bob
            .with_wallet(|w| w.proof_store.proofs[&eph_01.proof_id].proof.clone())
            .unwrap();
        assert_eq!(merged.conflicting_transactions.len(), 3);
        assert_eq!(merged.fingerprints.len(), 2);

        let (mut dave, _) = setup_actor(&dir.path().join("dave"), &ACTORS.david, "Dave", pw);
        dave.import_proof(merged, Some(pw))
            .expect("merged ephemeral proof with partial fingerprints must remain re-importable");

        // 2. Empty-fingerprints ProofStore entry over real RFC3339 txs synthesizes non-zero encrypted_timestamp
        // and triggers check_for_double_spend against an own colliding branch tx_2!
        let mut own = human_money_core::models::conflict::OwnFingerprints::default();
        own.history.entry(ds_tag.clone()).or_default().push(fp_2);
        let mut store = human_money_core::models::conflict::ProofStore::default();
        store.proofs.insert(
            eph_02_no_fps.proof_id.clone(),
            human_money_core::models::conflict::ProofStoreEntry {
                proof: eph_02_no_fps,
                local_override: false,
                local_note: None,
                conflict_role: ConflictRole::Witness,
            },
        );
        let ds_res = human_money_core::services::conflict_manager::check_for_double_spend(
            &own,
            &human_money_core::models::conflict::KnownFingerprints::default(),
            &store,
        );
        let colliding = ds_res
            .verifiable_conflicts
            .get(&ds_tag)
            .expect("empty-fp RFC3339 ProofStore entry must synthesize valid timestamps and expose conflict");
        assert!(colliding.iter().all(|f| f.encrypted_timestamp != 0));
    });
}
