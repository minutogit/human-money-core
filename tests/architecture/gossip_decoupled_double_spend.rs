// tests/architecture/gossip_decoupled_double_spend.rs
// cargo test --test architecture_tests gossip_decoupled_double_spend -- --nocapture
//!
//! # Integration Test: Decentralized Double-Spend Detection via Gossip Protocol
//!
//! ## Scenario
//!
//! This test verifies the P2P gossip distribution of `TransactionFingerprints` across completely
//! decoupled voucher transactions. It checks whether a double-spend that occurred in one
//! history (Voucher A) is detected and reported in `list_conflicts()` by an uninvolved
//! third party (User 4) solely through passively received fingerprints in other
//! transactions (Vouchers B and C).
//!
//! ## Importance: Offline-First "Immune System"
//!
//! This is a critical test for the system's "immune system." It demonstrates that double-spending
//! can be detected rapidly even without direct ownership of the affected vouchers. By propagating
//! transaction fingerprints via unrelated payment bundles, the network can expose fraud
//! much faster than traditional decoupled systems, acting as a decentralized,
//! proactive defense mechanism.
//!
//! ## Tested Behavior
//!
//! 1. **Gossip Persistence:** Received fingerprints from gossip bundles are permanently
//!    stored in `foreign_fingerprints`.
//! 2. **Decentralized Verification:** The `conflict_manager` identifies collisions as
//!    `verifiable_conflict` even when the data originates exclusively from gossip sources.
//! 3. **Soft-Proof Creation:** A `ProofOfDoubleSpend` (Gossip Soft Proof) is created for
//!    conflicts known only via gossip, even if full transaction data is not locally available.

#[cfg(test)]
mod tests {
    use human_money_core::NewVoucherData;
    use human_money_core::app_service::AppService;
    use human_money_core::models::profile::PublicProfile;
    use human_money_core::models::voucher::ValueDefinition;
    use human_money_core::test_utils::{self, ACTORS, REGULAR_TEST_STANDARD, actors};
    use human_money_core::wallet::{MultiTransferRequest, SourceTransfer};
    use std::collections::HashMap;
    use tempfile::tempdir;

    const PASSWORD: &str = "gossip-test-pw";

    /// Creates a profile, captures its user_id, logs out cleanly, and returns (Service, ProfileInfo, user_id).
    fn make_user(
        base: &std::path::Path,
        actor: &actors::TestUser,
        name: &str,
        pw: &str,
    ) -> (
        AppService,
        human_money_core::app_service::ProfileInfo,
        String,
    ) {
        let (mut svc, profile) = test_utils::setup_service_with_profile(base, actor, name, pw);
        let user_id = svc.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        svc.logout();
        assert!(
            !base
                .join(&profile.folder_name)
                .join(".wallet.lock")
                .exists(),
            "logout must remove .wallet.lock cleanly"
        );
        (svc, profile, user_id)
    }

    /// Returns the TOML representation of the FreeTaler standard.
    fn freetaler_toml() -> String {
        toml::to_string(&REGULAR_TEST_STANDARD.0).unwrap()
    }

    /// Returns a `standards` HashMap required for `create_transfer_bundle` and `receive_bundle`.
    fn standards_map() -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert(
            REGULAR_TEST_STANDARD.0.immutable.identity.uuid.to_owned(),
            freetaler_toml(),
        );
        m
    }

    /// Creates a simple FreeTaler voucher for the specified user.
    fn create_voucher_for_user(service: &mut AppService, user_id: &str, pw: &str) -> String {
        let data = NewVoucherData {
            nominal_value: ValueDefinition {
                amount: "100".to_string(),
                unit: "Taler".to_string(),
                ..Default::default()
            },
            creator_profile: PublicProfile {
                id: Some(user_id.to_string()),
                ..Default::default()
            },
            non_redeemable_test_voucher: true,
            ..Default::default()
        };
        let voucher = service
            .create_new_voucher(&freetaler_toml(), data, Some(pw))
            .expect("Voucher creation failed");
        voucher.voucher_id
    }

    /// Copies a directory recursively (for rollback simulation).
    fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path) {
        std::fs::create_dir_all(dst).unwrap();
        for entry in std::fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let src_path = entry.path();
            let dst_path = dst.join(entry.file_name());
            if src_path.is_dir() {
                copy_dir_recursive(&src_path, &dst_path);
            } else {
                std::fs::copy(&src_path, &dst_path).unwrap();
            }
        }
    }

    #[test]
    fn test_gossip_decoupled_double_spend_detection() {
        let td = tempdir().unwrap();
        let root_dir = td.path();
        let (mut u0, p0, u0_id) = make_user(root_dir, &ACTORS.alice, "User0-Genesis", PASSWORD);
        let (mut u1, p1, u1_id) = make_user(root_dir, &ACTORS.bob, "User1-Attacker", PASSWORD);
        let (mut u2, p2, u2_id) = make_user(root_dir, &ACTORS.charlie, "User2-LegitRecv", PASSWORD);
        let (mut u3, p3, u3_id) = make_user(root_dir, &ACTORS.david, "User3-ForkRecv", PASSWORD);
        let actor4 =
            actors::user_from_mnemonic_fast(&actors::generate_valid_mnemonic(), Some("u4"));
        let (mut u4, p4, u4_id) = make_user(root_dir, &actor4, "User4-Observer", PASSWORD);
        let stds = standards_map();
        // Step 1: User 0 issues Voucher A and sends to User 1
        u0.login(&p0.folder_name, PASSWORD, false, "test-id".to_string())
            .unwrap();
        create_voucher_for_user(&mut u0, &u0_id, PASSWORD);
        let v_a0 = u0
            .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
            .unwrap()[0]
            .local_instance_id
            .to_owned();
        let v_a1 = deliver_stealth(&mut u0, &mut u1, &p1.folder_name, &u1_id, &v_a0, &stds);
        u1.logout();
        // Snapshot User 1 before Step 2 for rollback double-spend
        let u1_dir = root_dir.join(&p1.folder_name);
        let u1_snap = root_dir.join("user1_backup_before_step2");
        copy_dir_recursive(&u1_dir, &u1_snap);
        // Step 2: Legitimate spend User 1 -> User 2
        u1.login(&p1.folder_name, PASSWORD, false, "test-id".to_string())
            .unwrap();
        deliver_stealth(&mut u1, &mut u2, &p2.folder_name, &u2_id, &v_a1, &stds);
        u2.logout();
        // Step 3: Rollback & Double Spend User 1 -> User 3
        std::fs::remove_dir_all(&u1_dir).unwrap();
        copy_dir_recursive(&u1_snap, &u1_dir);
        u1.login(&p1.folder_name, PASSWORD, false, "test-id".to_string())
            .unwrap();
        let v_a_fork = u1
            .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))
            .unwrap()[0]
            .local_instance_id
            .to_owned();
        deliver_stealth(&mut u1, &mut u3, &p3.folder_name, &u3_id, &v_a_fork, &stds);
        u3.logout();
        // Step 4 & 5: Unrelated Vouchers B & C carry A's colliding fingerprints via gossip to User 4
        issue_own_and_deliver(
            &mut u2,
            &p2.folder_name,
            &u2_id,
            &mut u4,
            &p4.folder_name,
            &u4_id,
            &stds,
        );
        u4.logout();
        issue_own_and_deliver(
            &mut u3,
            &p3.folder_name,
            &u3_id,
            &mut u4,
            &p4.folder_name,
            &u4_id,
            &stds,
        );
        // Verify fingerprint collision, stored soft proof, and anti-framing attribution
        let collision_seen = u4.with_wallet(|w| has_gossip_collision(w)).unwrap();
        let conflict_rows = u4.list_conflicts().unwrap();
        assert!(
            collision_seen,
            "User 4 must observe colliding ds_tag via gossip from Vouchers B & C"
        );
        assert!(
            !conflict_rows.is_empty(),
            "list_conflicts() at User 4 must contain the gossip-detected double spend"
        );
        let row = &conflict_rows[0];
        let proof_doc = u4
            .get_proof_of_double_spend(&row.proof_id)
            .expect("full proof must be retrievable");
        let hint_did = proof_doc
            .suspected_identity
            .expect("suspected_identity must carry the extraction result");
        let recovered_pk = human_money_core::services::crypto::get_pubkey_from_user_id(&hint_did)
            .expect("Failed to extract pubkey from suspected_identity");
        let attacker_pk = human_money_core::services::crypto::get_pubkey_from_user_id(&u1_id)
            .expect("Failed to extract pubkey from user1_id");
        assert_ne!(row.offender_id, "", "offender_id must never be empty");
        assert_eq!(
            recovered_pk.as_bytes(),
            attacker_pk.as_bytes(),
            "Recovered pubkey in suspected_identity must match User 1"
        );
        u4.logout();
    }

    fn deliver_stealth(
        sender: &mut AppService,
        recipient: &mut AppService,
        recipient_folder: &str,
        recipient_id: &str,
        local_id: &str,
        standards: &HashMap<String, String>,
    ) -> String {
        assert!(
            !local_id.is_empty(),
            "Voucher local ID must be non-empty before delivery"
        );
        let req = MultiTransferRequest {
            recipient_id: recipient_id.to_owned(),
            sources: vec![SourceTransfer {
                local_instance_id: local_id.to_owned(),
                amount_to_send: "100".to_string(),
            }],
            notes: None,
            sender_profile_name: None,
            use_privacy_mode: Some(true),
            wot_sync_json: None,
            contact_card_json: None,
        };
        let bytes = sender
            .create_transfer_bundle(req, standards, None, Some(PASSWORD))
            .unwrap()
            .bundle_bytes;
        sender.logout();
        recipient
            .login(recipient_folder, PASSWORD, false, "test-id".to_string())
            .unwrap();
        recipient
            .receive_bundle(&bytes, standards, None, Some(PASSWORD), false)
            .unwrap()
            .involved_vouchers
            .into_iter()
            .next()
            .unwrap()
    }

    fn issue_own_and_deliver(
        sender: &mut AppService,
        sender_folder: &str,
        sender_id: &str,
        recipient: &mut AppService,
        recipient_folder: &str,
        recipient_id: &str,
        standards: &HashMap<String, String>,
    ) {
        sender
            .login(sender_folder, PASSWORD, false, "test-id".to_string())
            .unwrap();
        create_voucher_for_user(sender, sender_id, PASSWORD);
        let own_id = sender
            .with_wallet_and_identity(|w, id| {
                w.list_vouchers(Some(id), None, None, None)
                    .into_iter()
                    .find(|s| {
                        let d = w.get_voucher_details(&s.local_instance_id).unwrap();
                        d.voucher.transactions[0]
                            .sender_id
                            .as_deref()
                            .is_some_and(|sid| sid.contains(sender_id))
                    })
                    .expect("Newly created own voucher not found")
                    .local_instance_id
            })
            .unwrap();
        assert!(
            !own_id.is_empty(),
            "Newly created own voucher ID must be non-empty"
        );
        let _ = deliver_stealth(
            sender,
            recipient,
            recipient_folder,
            recipient_id,
            &own_id,
            standards,
        );
    }

    fn has_gossip_collision(wallet: &human_money_core::wallet::Wallet) -> bool {
        let all = wallet
            .known_fingerprints
            .local_history
            .iter()
            .chain(wallet.known_fingerprints.foreign_fingerprints.iter());
        let mut by_tag: HashMap<&str, std::collections::HashSet<&str>> = HashMap::new();
        for (tag, list) in all {
            by_tag
                .entry(tag.as_str())
                .or_default()
                .extend(list.iter().map(|i| i.t_id.as_str()));
        }
        by_tag.values().any(|ids| ids.len() >= 2)
    }
}
