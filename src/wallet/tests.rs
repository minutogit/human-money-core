//! # src/wallet/tests.rs
//! Contains unit tests for the `Wallet` struct. This file is
//! deliberately separated from `mod.rs` to improve readability.
//!
//! ATTENTION: Most high-level integration tests have been moved to the
//! `tests/wallet_api/` directory. Only tests for internal or
//! path-dependent logic (pub(super)) remain here.

use crate::test_utils::{ACTORS, setup_in_memory_wallet};
use bs58;

/// Bundles internal logic tests (e.g. for private or pub(super) methods).
mod internal_logic {
    use super::*;

    /// **Test: rederive_secret_seed logic path (&& vs || mutant defense)**
    #[test]
    fn test_rederive_secret_seed_logic() {
        let identity = &ACTORS.alice;
        let wallet = setup_in_memory_wallet(identity);

        let mut dummy_voucher = crate::models::voucher::Voucher::default();
        dummy_voucher.voucher_nonce = bs58::encode(vec![0u8; 32]).into_string();

        let mut tx = crate::models::voucher::Transaction::default();
        tx.t_type = "transfer".to_string(); // Important: NOT "init"
        tx.sender_id = Some(identity.user_id.clone()); // Important: == identity.user_id
        tx.sender_remaining_amount = None; // So the split branch is ignored

        dummy_voucher.transactions.push(tx);

        // rederive_secret_seed is pub(super)
        let result = wallet.rederive_secret_seed(&dummy_voucher, identity);

        // Must fail since neither init nor split.
        assert!(
            result.is_err(),
            "rederive_secret_seed should fail for a non-init, non-split transfer if logic is &&"
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("No valid ownership strategy found")
        );
    }

    /// **Test: resolve_conflict_offline (Earliest Wins - pub(super))**
    #[test]
    fn test_resolve_conflict_offline_earliest_wins() {
        use crate::models::conflict::TransactionFingerprint;
        use crate::models::profile::VoucherStore;
        use crate::models::voucher::{Transaction, Voucher};
        use crate::services::conflict_manager::encrypt_transaction_timestamp;
        use crate::wallet::instance::{VoucherInstance, VoucherStatus};

        let mut store = VoucherStore::default();

        let t_id_early = crate::services::crypto::get_hash("early");
        let t_id_late = crate::services::crypto::get_hash("latee");

        let tx_early = Transaction {
            t_id: t_id_early.clone(),
            prev_hash: crate::services::crypto::get_hash("prev"),
            t_time: "2024-01-01T10:00:00.000000Z".to_string(),
            sender_ephemeral_pub: Some("eph".to_string()),
            layer2_signature: Some("sig".to_string()),
            trap_data: Some(crate::models::voucher::TrapData {
                ds_tag: "tag".to_string(),
                trap_r: "u".to_string(),
                trap_s: "b".to_string(),
            }),
            ..Default::default()
        };
        let enc_early = encrypt_transaction_timestamp(&tx_early).unwrap();

        let tx_late = Transaction {
            t_id: t_id_late.clone(),
            prev_hash: crate::services::crypto::get_hash("prev"),
            t_time: "2024-01-01T11:00:00.000000Z".to_string(),
            sender_ephemeral_pub: Some("eph".to_string()),
            layer2_signature: Some("sig".to_string()),
            trap_data: Some(crate::models::voucher::TrapData {
                ds_tag: "tag".to_string(),
                trap_r: "u".to_string(),
                trap_s: "b".to_string(),
            }),
            ..Default::default()
        };
        let enc_late = encrypt_transaction_timestamp(&tx_late).unwrap();

        let voucher_early = Voucher {
            voucher_id: "v_early".to_string(),
            transactions: vec![tx_early.clone()],
            ..Default::default()
        };
        let voucher_late = Voucher {
            voucher_id: "v_late".to_string(),
            transactions: vec![tx_late.clone()],
            ..Default::default()
        };

        store.vouchers.insert(
            "local_early".to_string(),
            VoucherInstance {
                voucher: voucher_early,
                status: VoucherStatus::Active,
                local_instance_id: "local_early".to_string(),
            },
        );
        store.vouchers.insert(
            "local_late".to_string(),
            VoucherInstance {
                voucher: voucher_late,
                status: VoucherStatus::Active,
                local_instance_id: "local_late".to_string(),
            },
        );

        let fp_early = TransactionFingerprint {
            t_id: t_id_early,
            encrypted_timestamp: enc_early,
            created_at_ms: 0,
            ds_tag: "tag".to_string(),
            trap_r: "u".to_string(),
            trap_s: "b".to_string(),
            layer2_signature: "sig".to_string(),
            deletable_at: "2099-01-01T00:00:00Z".to_string(),
            sender_ephemeral_pub: "eph".to_string(),
            layer2_voucher_id: String::new(),
            privacy_guard_hash: String::new(),
        };
        let fp_late = TransactionFingerprint {
            t_id: t_id_late,
            encrypted_timestamp: enc_late,
            created_at_ms: 0,
            ds_tag: "tag".to_string(),
            trap_r: "u".to_string(),
            trap_s: "b".to_string(),
            layer2_signature: "sig".to_string(),
            deletable_at: "2099-01-01T00:00:00Z".to_string(),
            sender_ephemeral_pub: "eph".to_string(),
            layer2_voucher_id: String::new(),
            privacy_guard_hash: String::new(),
        };

        // resolve_conflict_offline is pub(crate), hence directly testable here.
        crate::wallet::conflicts::resolve_conflict_offline(&mut store, &[fp_early, fp_late]);

        assert!(
            matches!(store.vouchers["local_early"].status, VoucherStatus::Active),
            "early must win"
        );
        assert!(
            matches!(
                store.vouchers["local_late"].status,
                VoucherStatus::Quarantined { .. }
            ),
            "late must lose"
        );
    }

    /// **AUDIT-01-F15 (WH3-01-105): the write phase of the offline race must
    /// never overwrite adjudicated voucher states.**
    ///
    /// Instances whose status was set by cryptographic evidence (an signed
    /// L2 verdict quarantine) or by endorsement escrow (`Endorsed`) must not
    /// be reactivated (or otherwise mutated) by a purely heuristic
    /// Earliest-Wins race that runs on every bundle receipt. Status
    /// transitions into `Active` from such states would let offenders
    /// circumvent adjudication and un-trust endorsed escrows.
    #[test]
    fn test_resolve_conflict_offline_must_not_overwrite_adjudicated_statuses() {
        use crate::models::conflict::TransactionFingerprint;
        use crate::models::profile::VoucherStore;
        use crate::models::voucher::{Transaction, Voucher};
        use crate::services::conflict_manager::encrypt_transaction_timestamp;
        use crate::wallet::instance::{VoucherInstance, VoucherStatus};

        fn make_tx(t_id_bytes: &[u8], hour: u32) -> Transaction {
            Transaction {
                t_id: crate::services::crypto::get_hash(t_id_bytes),
                prev_hash: crate::services::crypto::get_hash(b"prev"),
                t_time: format!("2024-01-01T{:02}:00:00.000000Z", hour),
                sender_ephemeral_pub: Some("eph".to_string()),
                layer2_signature: Some(String::new()),
                trap_data: Some(crate::models::voucher::TrapData {
                    ds_tag: "tag".to_string(),
                    trap_r: "u".to_string(),
                    trap_s: "b".to_string(),
                }),
                ..Default::default()
            }
        }

        fn fingerprint_of(tx: &Transaction) -> TransactionFingerprint {
            TransactionFingerprint {
                t_id: tx.t_id.clone(),
                encrypted_timestamp: encrypt_transaction_timestamp(tx).unwrap(),
                created_at_ms: 0,
                ds_tag: "tag".to_string(),
                trap_r: "u".to_string(),
                trap_s: "b".to_string(),
                layer2_signature: String::new(),
                deletable_at: "2099-01-01T00:00:00Z".to_string(),
                sender_ephemeral_pub: "eph".to_string(),
                layer2_voucher_id: String::new(),
                privacy_guard_hash: String::new(),
            }
        }

        // --- Scenario 1: the race WINNER carries an Endorsed escrow state. --
        {
            let mut store = VoucherStore::default();
            let tx_early = make_tx(b"early", 10);
            let tx_late = make_tx(b"latee", 11);
            store.vouchers.insert(
                "local_endorsed".to_string(),
                VoucherInstance {
                    voucher: Voucher {
                        voucher_id: "v_e".to_string(),
                        transactions: vec![tx_early.clone()],
                        ..Default::default()
                    },
                    // Adjudicated escrow state (guarantor endorsement).
                    status: VoucherStatus::Endorsed {
                        role: "guarantor".to_string(),
                    },
                    local_instance_id: "local_endorsed".to_string(),
                },
            );
            store.vouchers.insert(
                "local_active".to_string(),
                VoucherInstance {
                    voucher: Voucher {
                        voucher_id: "v_l".to_string(),
                        transactions: vec![tx_late.clone()],
                        ..Default::default()
                    },
                    status: VoucherStatus::Active,
                    local_instance_id: "local_active".to_string(),
                },
            );

            crate::wallet::conflicts::resolve_conflict_offline(
                &mut store,
                &[fingerprint_of(&tx_early), fingerprint_of(&tx_late)],
            );

            assert!(
                matches!(
                    store.vouchers["local_endorsed"].status,
                    VoucherStatus::Endorsed { .. }
                ),
                "AUDIT-01-F15: a heuristic offline race must NEVER reactivate \
                 an endorsed (adjudicated) instance to Active"
            );
            assert!(
                matches!(
                    store.vouchers["local_active"].status,
                    VoucherStatus::Quarantined { .. }
                ),
                "the honest Active loser of the race is still quarantined"
            );
        }

        // --- Scenario 2: the race WINNER is L2-verdict-quarantined. --------
        {
            let mut store = VoucherStore::default();
            let tx_early = make_tx(b"early", 10);
            let tx_late = make_tx(b"latee", 11);
            store.vouchers.insert(
                "local_verdict".to_string(),
                VoucherInstance {
                    voucher: Voucher {
                        voucher_id: "v_v".to_string(),
                        transactions: vec![tx_early.clone()],
                        ..Default::default()
                    },
                    // Set by a cryptographically signed L2 verdict — must
                    // take precedence over any later heuristic race.
                    status: VoucherStatus::Quarantined {
                        reason: "L2 verdict".to_string(),
                    },
                    local_instance_id: "local_verdict".to_string(),
                },
            );
            store.vouchers.insert(
                "local_active".to_string(),
                VoucherInstance {
                    voucher: Voucher {
                        voucher_id: "v_l".to_string(),
                        transactions: vec![tx_late.clone()],
                        ..Default::default()
                    },
                    status: VoucherStatus::Active,
                    local_instance_id: "local_active".to_string(),
                },
            );

            crate::wallet::conflicts::resolve_conflict_offline(
                &mut store,
                &[fingerprint_of(&tx_early), fingerprint_of(&tx_late)],
            );

            assert!(
                matches!(
                    &store.vouchers["local_verdict"].status,
                    VoucherStatus::Quarantined { reason } if reason == "L2 verdict"
                ),
                "AUDIT-01-F15: an L2-adjudicated quarantine must not be \
                 reactivated to Active by a heuristic offline race"
            );
        }
    }

    /// **AUDIT-01-F16 (WH3-01-106): attribution must be a deterministic
    /// function of the evidence set.**
    ///
    /// `check_for_double_spend` materializes bucket members from a
    /// `HashSet`, so the order of the conflict vector differs between runs.
    /// Since `verify_and_create_proof` extracts the identity from the first
    /// pair of that vector only, buckets with >= 3 members (two genuine
    /// forks + one structurally valid off-line shard) produce DIFFERENT
    /// offender identities depending on hash iteration order — breaking
    /// proof_id-keyed dedup/immunity, UI consistency and forensics.
    #[test]
    fn test_attribution_is_deterministic_for_three_member_buckets() {
        use crate::models::conflict::{KnownFingerprints, TransactionFingerprint};
        use crate::models::voucher::TrapData;
        use crate::services::conflict_manager;
        use crate::services::trap_manager;
        use rand::RngCore;

        fn random_b58_32() -> String {
            let mut b = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut b);
            bs58::encode(b).into_string()
        }

        let identity = &ACTORS.alice;
        let wallet = setup_in_memory_wallet(identity);

        // Genuine double spend bound to an attacker key (shards a, b) plus a
        // structurally VALID but off-line third shard (parseable point and
        // canonical scalar under the same ds_tag/ephemeral key).
        let offender_sk = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
        let prev_hash_b58 = random_b58_32();
        let eph_b58 = bs58::encode(crate::test_utils::bound_test_point(&offender_sk)).into_string();
        let ds_tag = {
            let prev = bs58::decode(&prev_hash_b58).into_vec().unwrap();
            let eph = bs58::decode(&eph_b58).into_vec().unwrap();
            crate::services::crypto::get_hash_from_slices(&[&prev, &eph])
        };
        let eph_bytes: [u8; 32] = bs58::decode(&eph_b58)
            .into_vec()
            .unwrap()
            .try_into()
            .unwrap();

        let t_a = random_b58_32();
        let t_b = random_b58_32();
        let (trap_a, _) = trap_manager::generate_sst_trap(
            &offender_sk,
            &ds_tag,
            &eph_bytes,
            &t_a,
            "",
            &[0u8; 32],
        )
        .unwrap();
        let (trap_b, _) = trap_manager::generate_sst_trap(
            &offender_sk,
            &ds_tag,
            &eph_bytes,
            &t_b,
            "",
            &[0u8; 32],
        )
        .unwrap();

        let mut junk_r = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut junk_r);
        let mut junk_s = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut junk_s);
        let t_c = random_b58_32();
        let junk_trap = TrapData {
            ds_tag: ds_tag.clone(),
            trap_r: bs58::encode(junk_r).into_string(),
            trap_s: bs58::encode(junk_s).into_string(),
        };

        let mk_fp = |t_id: String, trap: &TrapData| TransactionFingerprint {
            ds_tag: ds_tag.clone(),
            t_id,
            trap_r: trap.trap_r.clone(),
            trap_s: trap.trap_s.clone(),
            sender_ephemeral_pub: eph_b58.clone(),
            deletable_at: "2099-01-01T00:00:00Z".to_string(),
            ..Default::default()
        };
        let mut fps = [
            mk_fp(t_a, &trap_a),
            mk_fp(t_b, &trap_b),
            mk_fp(t_c, &junk_trap),
        ];
        let input = crate::test_utils::bound_test_key(&offender_sk);
        for fp in &mut fps {
            fp.layer2_voucher_id = "none".into();
            let id = crate::services::crypto::decode_bs58_fixed::<32>(&fp.t_id, "t_id").unwrap();
            let digest = crate::services::l2_gateway::calculate_l2_payload_hash_raw(
                "none", &fp.ds_tag, &id, &eph_bytes, &fp.trap_r, &fp.trap_s, 0, 0, None, "",
            );
            fp.layer2_signature = bs58::encode(input.sign(&digest).to_bytes()).into_string();
        }

        let mut known = KnownFingerprints::default();
        known
            .foreign_fingerprints
            .entry(ds_tag.clone())
            .or_default()
            .extend(fps.iter().cloned());

        // The deterministic true attribution for comparison.
        let expected_point =
            trap_manager::extract_sst_identity(&ds_tag, &eph_bytes, &fps[0], &fps[1]).unwrap();
        let pk_bytes = expected_point.compress().to_bytes();
        let expected_did = crate::services::crypto::create_user_id(
            &ed25519_dalek::VerifyingKey::from_bytes(&pk_bytes).unwrap(),
            None,
        )
        .unwrap();

        // Repeated detection + attribution over fresh HashMap instances
        // (different SipHash seeds per call) must yield ONE stable outcome.
        let mut observed: Vec<String> = Vec::new();
        for _ in 0..40 {
            let result = conflict_manager::check_for_double_spend(&wallet.own_fingerprints, &known);
            let bucket = result
                .verifiable_conflicts
                .get(&ds_tag)
                .expect("bucket must classify as verifiable conflict");
            let proof = wallet
                .verify_and_create_proof(&identity.identity, bucket, None)
                .expect("attribution must not error")
                .expect("soft proof must be created");
            assert_eq!(
                proof.suspected_identity.as_deref(),
                Some(expected_did.as_str())
            );
            observed.push(proof.offender_id);
        }
        observed.dedup();
        assert_eq!(
            observed.len(),
            1,
            "AUDIT-01-F16: offender attribution must be a deterministic \
             function of the evidence set, got variants: {observed:?}"
        );
        assert_eq!(
            observed[0],
            format!("ephemeral:{}", eph_b58),
            "the deterministic outcome must be the genuine SST attribution"
        );
    }

    #[test]
    fn test_resolve_conflict_offline_tie_breaker_determinism() {
        use crate::models::conflict::TransactionFingerprint;
        use crate::models::profile::VoucherStore;
        use crate::models::voucher::{Transaction, Voucher};
        use crate::services::conflict_manager::encrypt_transaction_timestamp;
        use crate::wallet::instance::{VoucherInstance, VoucherStatus};

        let mut t_id_a = crate::services::crypto::get_hash("aaa");
        let mut t_id_b = crate::services::crypto::get_hash("bbb");
        if t_id_a > t_id_b {
            std::mem::swap(&mut t_id_a, &mut t_id_b);
        }

        let tx_a = Transaction {
            t_id: t_id_a.clone(),
            prev_hash: crate::services::crypto::get_hash("prev"),
            t_time: "2024-01-01T10:00:00.000000Z".to_string(),
            sender_ephemeral_pub: Some("eph".to_string()),
            layer2_signature: Some("sig".to_string()),
            trap_data: Some(crate::models::voucher::TrapData {
                ds_tag: "tag".to_string(),
                trap_r: "u".to_string(),
                trap_s: "b".to_string(),
            }),
            ..Default::default()
        };
        let enc_a = encrypt_transaction_timestamp(&tx_a).unwrap();

        let tx_b = Transaction {
            t_id: t_id_b.clone(),
            prev_hash: crate::services::crypto::get_hash("prev"),
            t_time: "2024-01-01T10:00:00.000000Z".to_string(), // IDENTICAL timestamp!
            sender_ephemeral_pub: Some("eph".to_string()),
            layer2_signature: Some("sig".to_string()),
            trap_data: Some(crate::models::voucher::TrapData {
                ds_tag: "tag".to_string(),
                trap_r: "u".to_string(),
                trap_s: "b".to_string(),
            }),
            ..Default::default()
        };
        let enc_b = encrypt_transaction_timestamp(&tx_b).unwrap();

        let fp_a = TransactionFingerprint {
            t_id: t_id_a.clone(),
            encrypted_timestamp: enc_a,
            created_at_ms: 0,
            ds_tag: "tag".to_string(),
            trap_r: "u".to_string(),
            trap_s: "b".to_string(),
            layer2_signature: "sig".to_string(),
            deletable_at: "2099-01-01T00:00:00Z".to_string(),
            sender_ephemeral_pub: "eph".to_string(),
            layer2_voucher_id: String::new(),
            privacy_guard_hash: String::new(),
        };
        let fp_b = TransactionFingerprint {
            t_id: t_id_b.clone(),
            encrypted_timestamp: enc_b,
            created_at_ms: 0,
            ds_tag: "tag".to_string(),
            trap_r: "u".to_string(),
            trap_s: "b".to_string(),
            layer2_signature: "sig".to_string(),
            deletable_at: "2099-01-01T00:00:00Z".to_string(),
            sender_ephemeral_pub: "eph".to_string(),
            layer2_voucher_id: String::new(),
            privacy_guard_hash: String::new(),
        };

        // Test with order [A, B]
        let mut store1 = VoucherStore::default();
        store1.vouchers.insert(
            "v_a".to_string(),
            VoucherInstance {
                voucher: Voucher {
                    voucher_id: "v_a".to_string(),
                    transactions: vec![tx_a.clone()],
                    ..Default::default()
                },
                status: VoucherStatus::Active,
                local_instance_id: "v_a".to_string(),
            },
        );
        store1.vouchers.insert(
            "v_b".to_string(),
            VoucherInstance {
                voucher: Voucher {
                    voucher_id: "v_b".to_string(),
                    transactions: vec![tx_b.clone()],
                    ..Default::default()
                },
                status: VoucherStatus::Active,
                local_instance_id: "v_b".to_string(),
            },
        );

        crate::wallet::conflicts::resolve_conflict_offline(
            &mut store1,
            &[fp_a.clone(), fp_b.clone()],
        );
        assert!(matches!(
            store1.vouchers["v_a"].status,
            VoucherStatus::Active
        ));
        assert!(matches!(
            store1.vouchers["v_b"].status,
            VoucherStatus::Quarantined { .. }
        ));

        // Test with reversed order [B, A] -> A MUST still win deterministically via tie-breaker (t_id_a < t_id_b)
        let mut store2 = VoucherStore::default();
        store2.vouchers.insert(
            "v_a".to_string(),
            VoucherInstance {
                voucher: Voucher {
                    voucher_id: "v_a".to_string(),
                    transactions: vec![tx_a.clone()],
                    ..Default::default()
                },
                status: VoucherStatus::Active,
                local_instance_id: "v_a".to_string(),
            },
        );
        store2.vouchers.insert(
            "v_b".to_string(),
            VoucherInstance {
                voucher: Voucher {
                    voucher_id: "v_b".to_string(),
                    transactions: vec![tx_b.clone()],
                    ..Default::default()
                },
                status: VoucherStatus::Active,
                local_instance_id: "v_b".to_string(),
            },
        );

        crate::wallet::conflicts::resolve_conflict_offline(&mut store2, &[fp_b, fp_a]);
        assert!(
            matches!(store2.vouchers["v_a"].status, VoucherStatus::Active),
            "A must win even when slice starts with B"
        );
        assert!(matches!(
            store2.vouchers["v_b"].status,
            VoucherStatus::Quarantined { .. }
        ));
    }

    #[test]
    fn s01_f4_resolve_conflict_offline_ignores_leading_unverified_duplicate_for_winner_proof() {
        use crate::models::conflict::TransactionFingerprint;
        use crate::models::profile::VoucherStore;
        use crate::models::voucher::{Transaction, TrapData, Voucher};
        use crate::services::conflict_manager::encrypt_transaction_timestamp;
        use crate::services::crypto;
        use crate::services::l2_gateway::calculate_l2_payload_hash_raw;
        use crate::wallet::instance::{VoucherInstance, VoucherStatus};

        let (_, eph_sk) = crypto::generate_ed25519_keypair_for_tests(Some("s01-f4-resolve"));
        let eph_pub_32 = eph_sk.verifying_key().to_bytes();
        let eph_b58 = bs58::encode(eph_pub_32).into_string();
        let prev_hash = bs58::encode([0x11u8; 32]).into_string();
        let ds_tag = crypto::get_ds_tag(&prev_hash, &eph_b58).unwrap();

        let t_id_winner = bs58::encode([0x21u8; 32]).into_string();
        let t_id_loser = bs58::encode([0x22u8; 32]).into_string();

        let now = chrono::Utc::now();
        let t_early = (now - chrono::Duration::minutes(10)).to_rfc3339();
        let t_late = (now - chrono::Duration::minutes(5)).to_rfc3339();

        let tx_winner = Transaction {
            t_id: t_id_winner.clone(),
            prev_hash: prev_hash.clone(),
            t_time: t_early,
            sender_ephemeral_pub: Some(eph_b58.clone()),
            ..Default::default()
        };
        let enc_winner = encrypt_transaction_timestamp(&tx_winner).unwrap();

        let tx_loser = Transaction {
            t_id: t_id_loser.clone(),
            prev_hash: prev_hash.clone(),
            t_time: t_late,
            sender_ephemeral_pub: Some(eph_b58.clone()),
            layer2_signature: Some("local".into()),
            trap_data: Some(TrapData {
                ds_tag: ds_tag.clone(),
                trap_r: "r_loser".into(),
                trap_s: "s_loser".into(),
            }),
            ..Default::default()
        };
        let enc_loser = encrypt_transaction_timestamp(&tx_loser).unwrap();

        let mut store = VoucherStore::default();
        store.vouchers.insert(
            "v_loser".into(),
            VoucherInstance {
                voucher: Voucher {
                    voucher_id: "v_loser".into(),
                    creation_date: (now - chrono::Duration::hours(1)).to_rfc3339(),
                    transactions: vec![tx_loser],
                    ..Default::default()
                },
                status: VoucherStatus::Active,
                local_instance_id: "v_loser".into(),
            },
        );

        let mut fp_winner_unverified = TransactionFingerprint {
            ds_tag: ds_tag.clone(),
            t_id: t_id_winner.clone(),
            encrypted_timestamp: enc_winner,
            layer2_signature: "bogus".into(),
            sender_ephemeral_pub: eph_b58.clone(),
            deletable_at: "2099-01-01T00:00:00Z".into(),
            trap_r: "r_win".into(),
            trap_s: "s_win".into(),
            layer2_voucher_id: "none".into(),
            privacy_guard_hash: String::new(),
            created_at_ms: 0,
        };
        let mut fp_winner_verified = fp_winner_unverified.clone();
        let digest = calculate_l2_payload_hash_raw(
            &fp_winner_verified.layer2_voucher_id,
            &fp_winner_verified.ds_tag,
            &[0x21u8; 32],
            &eph_pub_32,
            &fp_winner_verified.trap_r,
            &fp_winner_verified.trap_s,
            fp_winner_verified.encrypted_timestamp,
            fp_winner_verified.created_at_ms,
            None,
            &fp_winner_verified.privacy_guard_hash,
        );
        fp_winner_verified.layer2_signature =
            bs58::encode(crypto::sign_ed25519(&eph_sk, &digest).to_bytes()).into_string();
        fp_winner_unverified.layer2_signature = "bogus".into();

        let fp_loser = TransactionFingerprint {
            ds_tag,
            t_id: t_id_loser,
            encrypted_timestamp: enc_loser,
            layer2_signature: "local".into(),
            sender_ephemeral_pub: eph_b58,
            deletable_at: "2099-01-01T00:00:00Z".into(),
            trap_r: "r_loser".into(),
            trap_s: "s_loser".into(),
            layer2_voucher_id: "none".into(),
            privacy_guard_hash: String::new(),
            created_at_ms: 0,
        };

        crate::wallet::conflicts::resolve_conflict_offline(
            &mut store,
            &[fp_winner_unverified, fp_winner_verified, fp_loser],
        );

        assert!(
            matches!(
                store.vouchers["v_loser"].status,
                VoucherStatus::Quarantined { .. }
            ),
            "S01-F4: verified winner fingerprint must quarantine local loser even if preceded by an unverified duplicate with same t_id"
        );
    }

    #[test]
    fn s01_q3_same_tid_equivocation_reaches_conflict_detection_while_exact_replay_rejected() {
        use crate::error::VoucherCoreError;
        use crate::models::profile::VoucherStore;
        use crate::models::voucher::{Transaction, TrapData, Voucher};
        use crate::services::conflict_manager::{
            create_fingerprint_for_transaction, encrypt_transaction_timestamp,
        };
        use crate::services::crypto;
        use crate::services::l2_gateway::{
            calculate_l2_payload_hash_raw, privacy_guard_commitment,
        };
        use crate::wallet::instance::{VoucherInstance, VoucherStatus};

        let (_, eph_sk) = crypto::generate_ed25519_keypair_for_tests(Some("s01-q3-equiv"));
        let eph_pub_32 = eph_sk.verifying_key().to_bytes();
        let eph_b58 = bs58::encode(eph_pub_32).into_string();
        let prev_hash = bs58::encode([0x41u8; 32]).into_string();
        let ds_tag = crypto::get_ds_tag(&prev_hash, &eph_b58).unwrap();
        let shared_tid = bs58::encode([0x42u8; 32]).into_string();
        let shared_time = chrono::Utc::now().to_rfc3339();

        let make_signed_voucher = |guard: &str, trap_r: &str, trap_s: &str| {
            let guard_hash = privacy_guard_commitment(Some(guard));
            let init_tx = Transaction {
                t_id: prev_hash.clone(),
                prev_hash: prev_hash.clone(),
                t_type: "init".into(),
                t_time: (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339(),
                sender_ephemeral_pub: Some(eph_b58.clone()),
                layer2_signature: Some(eph_b58.clone()),
                ..Default::default()
            };
            let mut tx = Transaction {
                t_id: shared_tid.clone(),
                prev_hash: prev_hash.clone(),
                t_type: "transfer".into(),
                t_time: shared_time.clone(),
                sender_ephemeral_pub: Some(eph_b58.clone()),
                privacy_guard: Some(guard.to_string()),
                trap_data: Some(TrapData {
                    ds_tag: ds_tag.clone(),
                    trap_r: trap_r.to_string(),
                    trap_s: trap_s.to_string(),
                }),
                ..Default::default()
            };
            let enc_ts = encrypt_transaction_timestamp(&tx).unwrap();
            let mut voucher = Voucher {
                voucher_id: "s01-q3-voucher".into(),
                valid_until: "2099-01-01T00:00:00Z".into(),
                creation_date: (chrono::Utc::now() - chrono::Duration::hours(1)).to_rfc3339(),
                transactions: vec![init_tx, tx.clone()],
                ..Default::default()
            };
            let v_id = crate::services::l2_gateway::extract_layer2_voucher_id(&voucher).unwrap();
            let digest = calculate_l2_payload_hash_raw(
                &v_id,
                &ds_tag,
                &[0x42u8; 32],
                &eph_pub_32,
                trap_r,
                trap_s,
                enc_ts,
                crate::services::utils::parse_timestamp_ms(&tx.t_time).unwrap_or(0),
                None,
                &guard_hash,
            );
            tx.layer2_signature =
                Some(bs58::encode(crypto::sign_ed25519(&eph_sk, &digest).to_bytes()).into_string());
            voucher.transactions[1] = tx;
            voucher
        };

        // Branch A and Branch B share exact same ds_tag and exact same t_id,
        // diverging in privacy_guard (creating a smaller guard commitment for A).
        let g_win = if privacy_guard_commitment(Some("guard-alpha"))
            < privacy_guard_commitment(Some("guard-beta"))
        {
            "guard-alpha"
        } else {
            "guard-beta"
        };
        let g_lose = if g_win == "guard-alpha" {
            "guard-beta"
        } else {
            "guard-alpha"
        };

        let v_win = make_signed_voucher(g_win, "trap_r_same_tid_a", "trap_s_same_tid_a");
        let v_lose = make_signed_voucher(g_lose, "trap_r_same_tid_b", "trap_s_same_tid_b");
        let fp_win = create_fingerprint_for_transaction(&v_win.transactions[1], &v_win).unwrap();
        let fp_lose = create_fingerprint_for_transaction(&v_lose.transactions[1], &v_lose).unwrap();

        let mut wallet = setup_in_memory_wallet(&ACTORS.alice);
        wallet
            .known_fingerprints
            .local_history
            .insert(ds_tag.clone(), vec![fp_win.clone()]);

        // 1. Exact replay (identical spend evidence) MUST still be rejected.
        let replay_res =
            wallet.check_bundle_fingerprints_against_history(std::slice::from_ref(&v_win));
        assert!(
            matches!(
                replay_res,
                Err(VoucherCoreError::TransactionFingerprintAlreadyKnown { .. })
            ),
            "S01-Q3: exact replay must still be rejected as TransactionFingerprintAlreadyKnown, got {replay_res:?}"
        );

        // 2. Same-t_id equivocation (diverging guard/trap) MUST pass the replay gate
        // so downstream conflict detection and quarantine run.
        let equiv_res =
            wallet.check_bundle_fingerprints_against_history(std::slice::from_ref(&v_lose));
        assert!(
            equiv_res.is_ok(),
            "S01-Q3: same-t_id equivocation must not be silently dropped as replay, got {equiv_res:?}"
        );

        // 3. Offline race with equal timestamps & equal t_id must tie-break deterministically
        // and quarantine the losing same-t_id equivocation branch.
        let mut store = VoucherStore::default();
        store.vouchers.insert(
            "v_lose".into(),
            VoucherInstance {
                voucher: v_lose,
                status: VoucherStatus::Active,
                local_instance_id: "v_lose".into(),
            },
        );
        crate::wallet::conflicts::resolve_conflict_offline(&mut store, &[fp_lose, fp_win]);
        assert!(
            matches!(
                store.vouchers["v_lose"].status,
                VoucherStatus::Quarantined { .. }
            ),
            "S01-Q3: losing same-t_id equivocation branch must be quarantined"
        );
    }

    #[test]
    fn test_storage_cleanup_precise_fingerprint_count() {
        use crate::models::conflict::TransactionFingerprint;
        let mut wallet = setup_in_memory_wallet(&ACTORS.alice);

        // Populate a single bucket with 12 distinct fingerprints (deletable_at in future)
        let mut fps = Vec::new();
        for i in 0..12 {
            fps.push(TransactionFingerprint {
                t_id: crate::services::crypto::get_hash(format!("tid_{:02}", i)),
                ds_tag: "single_bucket".to_string(),
                deletable_at: format!("2099-01-01T{:02}:00:00Z", i),
                ..Default::default()
            });
        }
        let expected_kept_first_tid = fps[2].t_id.clone();
        wallet
            .known_fingerprints
            .local_history
            .insert("single_bucket".to_string(), fps);

        // Limit = 10 fingerprints. Total count is 12 (in 1 bucket).
        // Trimming 10% ceil = 2 oldest fingerprints.
        let report = wallet.run_storage_cleanup(Some(10), 10).unwrap();
        assert_eq!(report.limit_based_fingerprints_removed, 2);

        let remaining = &wallet.known_fingerprints.local_history["single_bucket"];
        assert_eq!(remaining.len(), 10);
        // Oldest two (tid_00, tid_01) must have been removed
        assert_eq!(remaining[0].t_id, expected_kept_first_tid);
    }
}

#[test]
fn sst_guard_equivocation_with_same_id_survives_proof_creation_and_import() {
    use crate::models::voucher::Transaction;
    use crate::services::{conflict_manager, crypto, trap_manager};
    let owner = &ACTORS.bob.identity;
    let reporter = &ACTORS.alice.identity;
    let seed = [13; 32];
    let input = crypto::derive_owned_ephemeral_key(&owner.signing_key, &seed).unwrap();
    let eph = input.verifying_key().to_bytes();
    let id = crypto::get_hash(b"same transaction ID");
    let tag = crypto::get_hash(b"collision");
    let mut txs: Vec<Transaction> = ["guard A", "guard B"]
        .into_iter()
        .map(|guard| {
            let guard_hash = crate::services::l2_gateway::privacy_guard_commitment(Some(guard));
            let (trap, _) = trap_manager::generate_sst_trap(
                &owner.signing_key,
                &tag,
                &eph,
                &id,
                &guard_hash,
                &seed,
            )
            .unwrap();
            Transaction {
                t_id: id.clone(),
                prev_hash: tag.clone(),
                t_type: "gossip_soft_placeholder".into(),
                sender_ephemeral_pub: Some(bs58::encode(eph).into_string()),
                trap_data: Some(trap),
                privacy_guard: Some(guard.into()),
                ..Default::default()
            }
        })
        .collect();
    let fps = crate::test_utils::sign_proof_fingerprints(&mut txs, &input);
    let source = setup_in_memory_wallet(reporter);
    let mut proof = source
        .verify_and_create_proof(reporter, &fps, None)
        .unwrap()
        .unwrap();
    assert_eq!(proof.conflicting_transactions.len(), 2);
    assert_eq!(proof.fingerprints, fps);
    conflict_manager::verify_proof_structure(&proof).unwrap();
    assert_eq!(
        proof.offender_id,
        format!("ephemeral:{}", bs58::encode(eph).into_string())
    );
    crate::test_utils::disclose_proof_receipt(&mut proof, owner, &seed, 0);
    proof.offender_id = owner.user_id.clone();
    proof.suspected_identity = Some(owner.user_id.clone());
    proof.proof_id =
        conflict_manager::derive_proof_id(&proof.offender_id, &proof.fork_point_prev_hash).unwrap();
    proof.reporter_signature = bs58::encode(
        crypto::sign_ed25519(&reporter.signing_key, proof.proof_id.as_bytes()).to_bytes(),
    )
    .into_string();
    let pk = crypto::get_pubkey_from_user_id(&proof.offender_id).unwrap();
    assert_eq!(pk, owner.public_key);
    let mut destination = setup_in_memory_wallet(&ACTORS.charlie.identity);
    destination.import_proof(proof).unwrap();
    assert_eq!(destination.proof_store.proofs.len(), 1);
}

#[test]
fn test_forged_prefix_and_checksum_rejected_at_transfer_claim_and_container_boundaries() {
    use crate::L2TransferMode;
    use crate::models::profile::PublicProfile;
    use crate::models::secure_container::{
        ContainerConfig, PayloadType, PrivacyMode, SecureContainer,
    };
    use crate::models::voucher::Voucher;
    use crate::services::crypto::create_user_id;
    use crate::test_utils::{FREETALER_STANDARD, MINUTO_STANDARD, add_voucher_to_wallet};
    use crate::wallet::instance::{VoucherInstance, VoucherStatus};
    use crate::wallet::types::{MultiTransferRequest, SourceTransfer};
    use std::collections::HashMap;

    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let bob_root = create_user_id(&bob.public_key, None).unwrap();
    let forged_no_checksum = format!("forged@{}", bob_root);
    let forged_bad_checksum = format!("forged:BAD@{}", bob_root);

    // 1. Transfer rejection
    let (ft_std, _ft_hash) = &*FREETALER_STANDARD;
    let mut alice_wallet = setup_in_memory_wallet(alice);
    let lid = add_voucher_to_wallet(&mut alice_wallet, alice, "50.00", ft_std, true).unwrap();
    let mut std_map = HashMap::new();
    std_map.insert(ft_std.immutable.identity.uuid.clone(), ft_std.clone());

    for bad_id in [&forged_no_checksum, &forged_bad_checksum] {
        let err = alice_wallet
            .execute_multi_transfer_and_bundle(
                alice,
                &std_map,
                MultiTransferRequest {
                    recipient_id: bad_id.clone(),
                    sources: vec![SourceTransfer {
                        local_instance_id: lid.clone(),
                        amount_to_send: "10.00".to_string(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: None,
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                None,
            )
            .unwrap_err();
        assert!(
            matches!(err, crate::Error::KeyOrId(_)),
            "Expected KeyOrId error for forged recipient '{}', got: {:?}",
            bad_id,
            err
        );
    }

    // 2. Guarantor claim rejection (even when the trailing did:key belongs to the actual guarantor)
    let (minuto_std, minuto_hash) = &*MINUTO_STANDARD;
    let mut data = crate::test_utils::create_minuto_voucher_data(PublicProfile {
        id: Some(alice.user_id.clone()),
        ..Default::default()
    });
    data.non_redeemable_test_voucher = true;
    let mut v = Voucher::create(alice, minuto_std, minuto_hash, data).unwrap();
    let guarantor_sig =
        crate::test_utils::create_guarantor_signature(&v, bob, "Bob", "guarantor", "1");
    v.signatures.push(guarantor_sig);
    let claim_lid = crate::Wallet::calculate_local_instance_id(&v, &alice.user_id).unwrap();
    let mut claim_wallet = setup_in_memory_wallet(alice);
    claim_wallet.voucher_store.vouchers.insert(
        claim_lid.clone(),
        VoucherInstance {
            voucher: v,
            status: VoucherStatus::Active,
            local_instance_id: claim_lid.clone(),
        },
    );

    for bad_id in [&forged_no_checksum, &forged_bad_checksum] {
        let err = claim_wallet
            .execute_guarantor_claim(
                alice,
                minuto_std,
                &claim_lid,
                bad_id,
                "10",
                None,
                None,
                L2TransferMode::Offline,
            )
            .unwrap_err();
        assert!(
            matches!(err, crate::Error::KeyOrId(_)),
            "Expected KeyOrId error for forged guarantor '{}', got: {:?}",
            bad_id,
            err
        );
    }

    // 3. SecureContainer::seal rejection
    for bad_id in [&forged_no_checksum, &forged_bad_checksum] {
        let err = SecureContainer::seal(
            alice,
            &ContainerConfig::TargetDid(bad_id.clone(), PrivacyMode::HashedRouting),
            b"secret payload",
            PayloadType::Generic("test".to_string()),
        )
        .unwrap_err();
        assert!(
            matches!(err, crate::Error::KeyOrId(_)),
            "Expected KeyOrId error in SecureContainer::seal for '{}', got: {:?}",
            bad_id,
            err
        );
    }
}
