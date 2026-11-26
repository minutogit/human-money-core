#[cfg(test)]
mod tests {
    use human_money_core::error::{Error, ValidationError, WalletError};
    use human_money_core::models::voucher::{RecipientPayload, Transaction};
    use human_money_core::services::crypto::{encrypt_recipient_payload, get_hash};
    use human_money_core::services::utils::to_canonical_json;
    use human_money_core::test_utils::{
        ACTORS, MINUTO_STANDARD, add_voucher_to_wallet, create_custom_standard, derive_holder_key,
        setup_in_memory_wallet,
    };
    use std::collections::HashMap;

    #[test]
    fn test_privacy_traceability_direct_decryption() {
        let alice = &ACTORS.alice;
        let bob = &ACTORS.bob;

        let mut alice_wallet = setup_in_memory_wallet(&alice.identity);
        let mut bob_wallet = setup_in_memory_wallet(&bob.identity);

        let alice_local_id = add_voucher_to_wallet(
            &mut alice_wallet,
            &alice.identity,
            "100",
            &MINUTO_STANDARD.0,
            true,
        )
        .unwrap();

        let voucher = alice_wallet
            .voucher_store
            .vouchers
            .get(&alice_local_id)
            .unwrap()
            .voucher
            .clone();

        let holder_key = derive_holder_key(&voucher, &alice.identity.signing_key);

        let (voucher_for_bob, _secrets) = human_money_core::models::voucher::Transaction::create(
            &voucher,
            &MINUTO_STANDARD.0,
            &alice.identity.user_id,
            &alice.identity.signing_key,
            &holder_key,
            &bob.identity.user_id,
            "100",
            None,
        )
        .unwrap();

        let (bundle_bytes, _header) = alice_wallet
            .create_and_encrypt_transaction_bundle(
                &alice.identity,
                vec![voucher_for_bob],
                &bob.identity.user_id,
                None,
                vec![],
                vec![],
                None,
            )
            .unwrap();

        let mut standards = HashMap::new();
        standards.insert(
            MINUTO_STANDARD.0.immutable.identity.uuid.clone(),
            MINUTO_STANDARD.0.clone(),
        );

        let process_result = bob_wallet
            .process_encrypted_transaction_bundle(&bob.identity, &bundle_bytes, None, &standards)
            .unwrap();

        let bob_local_id = &process_result.involved_vouchers[0];

        let revealed_sender = bob_wallet
            .get_voucher_source_sender(bob_local_id, &bob.identity)
            .unwrap();
        assert_eq!(revealed_sender, Some(alice.identity.user_id.clone()));
    }

    #[test]
    fn test_receive_private_bundle_with_spoofed_identity() {
        human_money_core::set_signature_bypass(false);

        let alice = &ACTORS.alice;
        let bob = &ACTORS.bob;
        let mallory_id = "did:key:mallory_fake_id";

        let mut alice_wallet = setup_in_memory_wallet(&alice.identity);
        let alice_local_id = add_voucher_to_wallet(
            &mut alice_wallet,
            &alice.identity,
            "100",
            &MINUTO_STANDARD.0,
            true,
        )
        .unwrap();

        let voucher = alice_wallet
            .voucher_store
            .vouchers
            .get(&alice_local_id)
            .unwrap()
            .voucher
            .to_owned();

        let holder_key = derive_holder_key(&voucher, &alice.identity.signing_key);
        let (mut voucher_spoofed, _) = Transaction::create(
            &voucher,
            &MINUTO_STANDARD.0,
            &alice.identity.user_id,
            &alice.identity.signing_key,
            &holder_key,
            &bob.identity.user_id,
            "100",
            Some(true),
        )
        .unwrap();

        let mut payload = RecipientPayload::default();
        payload.sender_permanent_did = mallory_id.to_string(); // SPOOFED!
        payload.target_prefix = bob.identity.user_id.to_owned();
        payload.timestamp = 0;
        payload.next_key_seed = bs58::encode([0u8; 32]).into_string();
        let spoofed_guard = encrypt_recipient_payload(
            &serde_json::to_vec(&payload).unwrap(),
            &bob.identity.public_key,
            &bob.identity.user_id,
        )
        .unwrap();

        let mut tx = voucher_spoofed.transactions[1].to_owned();
        tx.privacy_guard = Some(spoofed_guard);
        let ds_tag_str = tx.trap_data.as_ref().unwrap().ds_tag.to_owned();
        let eph_pub_32 = holder_key.verifying_key().to_bytes();
        let guard_hash = human_money_core::services::l2_gateway::privacy_guard_commitment(
            tx.privacy_guard.as_deref(),
        );
        let mut tx_for_id = tx.to_owned();
        tx_for_id.trap_data = None;
        tx_for_id.privacy_guard = None;
        tx_for_id.t_id.clear();
        tx_for_id.layer2_signature = None;
        tx_for_id.sender_identity_signature = None;
        let new_tx_id = get_hash(to_canonical_json(&tx_for_id).unwrap());
        let input_seed = holder_key.input_seed().unwrap();
        let (new_trap, _) = human_money_core::services::trap_manager::generate_sst_trap(
            &alice.identity.signing_key,
            &ds_tag_str,
            &eph_pub_32,
            &new_tx_id,
            &guard_hash,
            &input_seed,
        )
        .unwrap();
        tx.trap_data = Some(new_trap);
        let l2_v_id =
            human_money_core::services::l2_gateway::extract_layer2_voucher_id(&voucher_spoofed)
                .unwrap();
        voucher_spoofed.transactions[1] = human_money_core::test_utils::resign_transaction_ext(
            tx,
            &alice.identity.signing_key,
            &l2_v_id,
            Some(&holder_key),
        );

        let (bundle_bytes, _) =
            human_money_core::services::bundle_processor::create_and_encrypt_bundle(
                &alice.identity,
                vec![voucher_spoofed],
                &bob.identity.user_id,
                None,
                vec![],
                vec![],
                None,
            )
            .unwrap();

        let mut bob_wallet = setup_in_memory_wallet(&bob.identity);
        let mut standards = HashMap::new();
        standards.insert(
            MINUTO_STANDARD.0.immutable.identity.uuid.to_owned(),
            MINUTO_STANDARD.0.to_owned(),
        );

        let receive_result = bob_wallet.process_encrypted_transaction_bundle(
            &bob.identity,
            &bundle_bytes,
            None,
            &standards,
        );

        let Err(Error::Validation(ValidationError::MismatchedPrivacySenderId { declared, actual })) =
            receive_result
        else {
            panic!(
                "Spoofed privacy guard sender must fail with MismatchedPrivacySenderId, got {receive_result:?}"
            );
        };
        assert_eq!(declared, mallory_id);
        assert_eq!(actual, alice.identity.user_id);
    }

    #[test]
    fn test_traceability_skips_outbound_split() {
        let alice = &ACTORS.alice;
        let bob = &ACTORS.bob;
        let charlie = &ACTORS.charlie;

        let mut alice_wallet = setup_in_memory_wallet(&alice.identity);
        let mut bob_wallet = setup_in_memory_wallet(&bob.identity);

        let mut standards = HashMap::new();
        standards.insert(
            MINUTO_STANDARD.0.immutable.identity.uuid.clone(),
            MINUTO_STANDARD.0.clone(),
        );

        // 1. Alice creates voucher (100) and sends 100 to Bob
        let alice_local_id = add_voucher_to_wallet(
            &mut alice_wallet,
            &alice.identity,
            "100",
            &MINUTO_STANDARD.0,
            true,
        )
        .unwrap();

        let request = human_money_core::wallet::types::MultiTransferRequest {
            recipient_id: bob.identity.user_id.clone(),
            sources: vec![human_money_core::wallet::types::SourceTransfer {
                local_instance_id: alice_local_id,
                amount_to_send: "100".to_string(),
            }],
            notes: None,
            sender_profile_name: Some("Alice".to_string()),
            use_privacy_mode: None,
            wot_sync_json: None,
            contact_card_json: None,
        };
        let bundle = alice_wallet
            .execute_multi_transfer_and_bundle(&alice.identity, &standards, request, None)
            .unwrap();

        let bob_receive = bob_wallet
            .process_encrypted_transaction_bundle(
                &bob.identity,
                &bundle.bundle_bytes,
                None,
                &standards,
            )
            .unwrap();
        let bob_local_id = bob_receive.involved_vouchers[0].clone();

        // 2. Bob splits 40 to Charlie (Bob keeps 60)
        let request = human_money_core::wallet::types::MultiTransferRequest {
            recipient_id: charlie.identity.user_id.clone(),
            sources: vec![human_money_core::wallet::types::SourceTransfer {
                local_instance_id: bob_local_id,
                amount_to_send: "40".to_string(),
            }],
            notes: None,
            sender_profile_name: Some("Bob".to_string()),
            use_privacy_mode: None,
            wot_sync_json: None,
            contact_card_json: None,
        };
        bob_wallet
            .execute_multi_transfer_and_bundle(&bob.identity, &standards, request, None)
            .unwrap();

        // Bob's new voucher (60)
        let bob_vouchers = bob_wallet.list_vouchers(Some(&bob.identity), None, None, None);
        let bob_new_local_id = bob_vouchers
            .iter()
            .find(|v| v.current_amount == "60")
            .unwrap()
            .local_instance_id
            .clone();

        // Bob verifies sender -> Alice
        // The outbound rule should apply here: Bob cannot read the split guard (for Charlie),
        // but skips it because Bob is NOT the recipient_id of the split.
        let revealed_sender = bob_wallet
            .get_voucher_source_sender(&bob_new_local_id, &bob.identity)
            .unwrap();
        assert_eq!(revealed_sender, Some(alice.identity.user_id.clone()));
    }

    #[test]
    fn test_traceability_aborts_on_corrupt_inbound_guard() {
        let alice = &ACTORS.alice;
        let bob = &ACTORS.bob;
        let charlie = &ACTORS.charlie;

        let mut alice_wallet = setup_in_memory_wallet(&alice.identity);
        let mut bob_wallet = setup_in_memory_wallet(&bob.identity);
        let mut charlie_wallet = setup_in_memory_wallet(&charlie.identity);

        let mut standards = HashMap::new();
        standards.insert(
            MINUTO_STANDARD.0.immutable.identity.uuid.clone(),
            MINUTO_STANDARD.0.clone(),
        );

        // Alice -> Bob (100)
        let alice_local_id = add_voucher_to_wallet(
            &mut alice_wallet,
            &alice.identity,
            "100",
            &MINUTO_STANDARD.0,
            true,
        )
        .unwrap();
        let request = human_money_core::wallet::types::MultiTransferRequest {
            recipient_id: bob.identity.user_id.clone(),
            sources: vec![human_money_core::wallet::types::SourceTransfer {
                local_instance_id: alice_local_id,
                amount_to_send: "100".to_string(),
            }],
            notes: None,
            sender_profile_name: Some("Alice".to_string()),
            use_privacy_mode: Some(true),
            wot_sync_json: None,
            contact_card_json: None,
        };
        let bundle = alice_wallet
            .execute_multi_transfer_and_bundle(&alice.identity, &standards, request, None)
            .unwrap();
        let bob_receive = bob_wallet
            .process_encrypted_transaction_bundle(
                &bob.identity,
                &bundle.bundle_bytes,
                None,
                &standards,
            )
            .unwrap();
        let bob_local_id = bob_receive.involved_vouchers[0].clone();

        // Bob -> Charlie (100)
        let request = human_money_core::wallet::types::MultiTransferRequest {
            recipient_id: charlie.identity.user_id.clone(),
            sources: vec![human_money_core::wallet::types::SourceTransfer {
                local_instance_id: bob_local_id,
                amount_to_send: "100".to_string(),
            }],
            notes: None,
            sender_profile_name: Some("Bob".to_string()),
            use_privacy_mode: Some(true),
            wot_sync_json: None,
            contact_card_json: None,
        };
        let bundle = bob_wallet
            .execute_multi_transfer_and_bundle(&bob.identity, &standards, request, None)
            .unwrap();
        let charlie_receive = charlie_wallet
            .process_encrypted_transaction_bundle(
                &charlie.identity,
                &bundle.bundle_bytes,
                None,
                &standards,
            )
            .unwrap();
        let charlie_local_id = charlie_receive.involved_vouchers[0].clone();

        // Manipulation: Charlie's last transaction guard is corrupt
        {
            let instance = charlie_wallet
                .voucher_store
                .vouchers
                .get_mut(&charlie_local_id)
                .unwrap();
            let last_tx = instance.voucher.transactions.last_mut().unwrap();
            // Corrupt the guard (invalid Base64 simulates failed decryption)
            last_tx.privacy_guard = Some("invalid_garbage".to_string());
        }

        // Charlie checks source -> None
        // The inbound rule applies here: Since Charlie is recipient_id but cannot read it,
        // the operation aborts. Alice must NOT be returned.
        let revealed_sender = charlie_wallet
            .get_voucher_source_sender(&charlie_local_id, &charlie.identity)
            .unwrap();
        assert_eq!(revealed_sender, None);
    }

    #[test]
    fn test_flexible_privacy_toggle() {
        let alice = &ACTORS.alice;
        let bob = &ACTORS.bob;

        let mut alice_wallet = setup_in_memory_wallet(&alice.identity);
        let mut bob_wallet = setup_in_memory_wallet(&bob.identity);

        let mut standards = HashMap::new();
        standards.insert(
            MINUTO_STANDARD.0.immutable.identity.uuid.clone(),
            MINUTO_STANDARD.0.clone(),
        );

        // 1. Minuto is Flexible. Alice sends PRIVATELY (even though standard allows Public)
        let alice_local_id = add_voucher_to_wallet(
            &mut alice_wallet,
            &alice.identity,
            "100",
            &MINUTO_STANDARD.0,
            true,
        )
        .unwrap();

        let request = human_money_core::wallet::types::MultiTransferRequest {
            recipient_id: bob.identity.user_id.clone(),
            sources: vec![human_money_core::wallet::types::SourceTransfer {
                local_instance_id: alice_local_id,
                amount_to_send: "100".to_string(),
            }],
            notes: None,
            sender_profile_name: Some("Alice".to_string()),
            use_privacy_mode: Some(true), // <<--- TOGGLE PRIVACY ON
            wot_sync_json: None,
            contact_card_json: None,
        };

        let bundle = alice_wallet
            .execute_multi_transfer_and_bundle(&alice.identity, &standards, request, None)
            .unwrap();

        // Bob receives
        let bob_receive = bob_wallet
            .process_encrypted_transaction_bundle(
                &bob.identity,
                &bundle.bundle_bytes,
                None,
                &standards,
            )
            .unwrap();
        let bob_local_id = bob_receive.involved_vouchers[0].clone();

        // Check A: No sender in ledger (plaintext)
        let instance = bob_wallet
            .voucher_store
            .vouchers
            .get(&bob_local_id)
            .unwrap();
        let last_tx = instance.voucher.transactions.last().unwrap();
        assert!(last_tx.sender_id.is_none());
        assert!(last_tx.sender_identity_signature.is_none());

        // Check B: Traceability still works (via guard)
        let revealed_sender = bob_wallet
            .get_voucher_source_sender(&bob_local_id, &bob.identity)
            .unwrap();
        assert_eq!(revealed_sender, Some(alice.identity.user_id.clone()));
    }

    #[test]
    fn test_strict_privacy_validation() {
        let alice = &ACTORS.alice;
        let bob = &ACTORS.bob;
        let mut alice_wallet = setup_in_memory_wallet(&alice.identity);
        let mut standards = HashMap::new();

        // 1. Test: Public Standard + use_privacy_mode: Some(true) -> Error
        // Re-sign the mutated clone so it stays self-consistent at validation
        // time (AUDIT-M03-010 enforces signature validity at use time) and the
        // intended privacy-mode error is reached instead of a signature error.
        let (test_public_std, _) = create_custom_standard(&MINUTO_STANDARD.0, |s| {
            s.immutable.features.privacy_mode =
                human_money_core::models::voucher_standard_definition::PrivacyMode::Public;
        });
        standards.insert(
            test_public_std.immutable.identity.uuid.clone(),
            test_public_std.clone(),
        );

        let alice_local_id = add_voucher_to_wallet(
            &mut alice_wallet,
            &alice.identity,
            "100",
            &test_public_std,
            true,
        )
        .unwrap();

        let request = human_money_core::wallet::types::MultiTransferRequest {
            recipient_id: bob.identity.user_id.clone(),
            sources: vec![human_money_core::wallet::types::SourceTransfer {
                local_instance_id: alice_local_id,
                amount_to_send: "100".to_string(),
            }],
            notes: None,
            sender_profile_name: None,
            use_privacy_mode: Some(true),
            wot_sync_json: None,
            contact_card_json: None,
        };

        let result = alice_wallet.execute_multi_transfer_and_bundle(
            &alice.identity,
            &standards,
            request,
            None,
        );
        let Err(Error::Wallet(WalletError::InvariantViolation { message })) = result else {
            panic!(
                "Privacy mode on a public standard must fail with WalletError::InvariantViolation, got {result:?}"
            );
        };
        assert!(
            message.contains("Cannot use privacy mode on a public standard"),
            "Unexpected error message: {message}"
        );
        assert_eq!(
            alice_wallet
                .list_vouchers(Some(&alice.identity), None, None, None)
                .len(),
            1,
            "Rejected transfer must leave Alice's voucher untouched"
        );
    }

    #[test]
    fn test_public_mode_without_sender_signature_ignored() {
        let alice = &ACTORS.alice;
        let bob = &ACTORS.bob;
        let mut bob_wallet = setup_in_memory_wallet(&bob.identity);
        let mut standards = HashMap::new();
        let (public_std, _) = create_custom_standard(&MINUTO_STANDARD.0, |s| {
            s.immutable.features.privacy_mode =
                human_money_core::models::voucher_standard_definition::PrivacyMode::Public;
        });
        standards.insert(
            public_std.immutable.identity.uuid.clone(),
            public_std.clone(),
        );

        let bob_local_id =
            add_voucher_to_wallet(&mut bob_wallet, &bob.identity, "100", &public_std, true)
                .unwrap();

        // Mutate the voucher in Bob's wallet to have an unsigned sender_id on the last tx
        let instance = bob_wallet
            .voucher_store
            .vouchers
            .get_mut(&bob_local_id)
            .unwrap();
        let last_tx = instance.voucher.transactions.last_mut().unwrap();
        last_tx.sender_id = Some(alice.identity.user_id.clone());
        last_tx.sender_identity_signature = None; // Stripped signature!

        // Since sender_identity_signature is None in public mode, get_voucher_source_sender must ignore it
        let source_sender = bob_wallet
            .get_voucher_source_sender(&bob_local_id, &bob.identity)
            .unwrap();
        assert_eq!(source_sender, None);
    }
}
