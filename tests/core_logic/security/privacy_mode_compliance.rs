#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signature, VerifyingKey};
    use human_money_core::error::{VoucherCoreError, WalletError};
    use human_money_core::models::voucher::{ANONYMOUS_ID, Transaction};
    use human_money_core::models::voucher_standard_definition::PrivacyMode;
    use human_money_core::services::crypto::decode_bs58_fixed;
    use human_money_core::test_utils::{
        ACTORS, MINUTO_STANDARD, add_voucher_to_wallet, create_custom_standard,
        setup_in_memory_wallet,
    };
    use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
    use std::collections::HashMap;

    fn assert_valid_sender_identity_signature(tx: &Transaction, expected_pk: &VerifyingKey) {
        let sig_b58 = tx
            .sender_identity_signature
            .as_deref()
            .expect("expected sender_identity_signature for public sender");
        let sig_bytes =
            decode_bs58_fixed::<64>(sig_b58, "sender_identity_signature").expect("valid sig bs58");
        let t_id_raw = decode_bs58_fixed::<32>(&tx.t_id, "t_id").expect("valid t_id bs58");
        expected_pk
            .verify_strict(&t_id_raw, &Signature::from_bytes(&sig_bytes))
            .expect("sender_identity_signature must cryptographically verify over decoded t_id");
    }

    #[test]
    fn test_public_mode_compliance() {
        let alice = &ACTORS.alice;
        let bob = &ACTORS.bob;
        let mut alice_wallet = setup_in_memory_wallet(&alice.identity);
        let mut bob_wallet = setup_in_memory_wallet(&bob.identity);

        // Re-sign the mutated clone so it stays self-consistent at validation
        // time (AUDIT-M03-010 enforces signature validity at use time).
        let (public_std, _) = create_custom_standard(&MINUTO_STANDARD.0, |s| {
            s.immutable.features.privacy_mode = PrivacyMode::Public;
            s.immutable.identity.uuid = "public-test-uuid".to_string();
        });

        let mut standards = HashMap::new();
        standards.insert(
            public_std.immutable.identity.uuid.clone(),
            public_std.clone(),
        );

        // 1. Create Public Voucher
        let alice_local_id =
            add_voucher_to_wallet(&mut alice_wallet, &alice.identity, "100", &public_std, true)
                .unwrap();

        // 2. Transfer: Must have DIDs
        let request = MultiTransferRequest {
            recipient_id: bob.identity.user_id.clone(),
            sources: vec![SourceTransfer {
                local_instance_id: alice_local_id,
                amount_to_send: "100".to_string(),
            }],
            notes: None,
            sender_profile_name: Some("Alice".to_string()),
            use_privacy_mode: Some(false),
            wot_sync_json: None,
            contact_card_json: None,
        };
        let bundle = alice_wallet
            .execute_multi_transfer_and_bundle(&alice.identity, &standards, request, None)
            .unwrap();

        // 3. Receive and Check
        let receive_result = bob_wallet
            .process_encrypted_transaction_bundle(
                &bob.identity,
                &bundle.bundle_bytes,
                None,
                &standards,
            )
            .unwrap();
        let bob_local_id = &receive_result.involved_vouchers[0];
        let instance = bob_wallet.voucher_store.vouchers.get(bob_local_id).unwrap();
        let last_tx = instance.voucher.transactions.last().unwrap();

        // Assert: DIDs are visible and identity signature is cryptographically valid
        assert_eq!(last_tx.sender_id, Some(alice.identity.user_id.clone()));
        assert_eq!(last_tx.recipient_id, bob.identity.user_id);
        assert_valid_sender_identity_signature(last_tx, &alice.identity.public_key);

        // 4. Try to use privacy mode (Must Fail)
        let request_private = MultiTransferRequest {
            recipient_id: alice.identity.user_id.clone(),
            sources: vec![SourceTransfer {
                local_instance_id: bob_local_id.clone(),
                amount_to_send: "100".to_string(),
            }],
            notes: None,
            sender_profile_name: Some("Alice".to_string()),
            use_privacy_mode: Some(true),
            wot_sync_json: None,
            contact_card_json: None,
        };
        let result = bob_wallet.execute_multi_transfer_and_bundle(
            &bob.identity,
            &standards,
            request_private,
            None,
        );
        match result {
            Err(VoucherCoreError::Wallet(WalletError::InvariantViolation { ref message }))
                if message == "Cannot use privacy mode on a public standard" => {}
            other => panic!(
                "Expected WalletError::InvariantViolation for privacy mode on public standard, got: {:?}",
                other
            ),
        }
    }

    #[test]
    fn test_flexible_mode_compliance() {
        let alice = &ACTORS.alice;
        let bob = &ACTORS.bob;
        let mut alice_wallet = setup_in_memory_wallet(&alice.identity);
        let mut bob_wallet = setup_in_memory_wallet(&bob.identity);

        // Re-signed mutated clone (see AUDIT-M03-010 note above).
        let (flexible_std, _) = create_custom_standard(&MINUTO_STANDARD.0, |s| {
            s.immutable.features.privacy_mode = PrivacyMode::Flexible;
            s.immutable.identity.uuid = "flexible-test-uuid".to_string();
        });

        let mut standards = HashMap::new();
        standards.insert(
            flexible_std.immutable.identity.uuid.clone(),
            flexible_std.clone(),
        );

        let alice_local_id = add_voucher_to_wallet(
            &mut alice_wallet,
            &alice.identity,
            "100",
            &flexible_std,
            true,
        )
        .unwrap();

        // Case A: Flexible + Privacy OFF
        let request_pub = MultiTransferRequest {
            recipient_id: bob.identity.user_id.clone(),
            sources: vec![SourceTransfer {
                local_instance_id: alice_local_id,
                amount_to_send: "40".to_string(),
            }],
            notes: None,
            sender_profile_name: Some("Alice".to_string()),
            use_privacy_mode: Some(false),
            wot_sync_json: None,
            contact_card_json: None,
        };
        let bundle_pub = alice_wallet
            .execute_multi_transfer_and_bundle(&alice.identity, &standards, request_pub, None)
            .unwrap();
        let receive_pub = bob_wallet
            .process_encrypted_transaction_bundle(
                &bob.identity,
                &bundle_pub.bundle_bytes,
                None,
                &standards,
            )
            .unwrap();
        let bob_local_id_pub = &receive_pub.involved_vouchers[0];
        let tx_pub = bob_wallet
            .voucher_store
            .vouchers
            .get(bob_local_id_pub)
            .unwrap()
            .voucher
            .transactions
            .last()
            .unwrap();

        // Assert: Sender visible with valid identity signature, Recipient ANONYMOUS
        assert_eq!(tx_pub.sender_id, Some(alice.identity.user_id.clone()));
        assert_eq!(tx_pub.recipient_id, ANONYMOUS_ID);
        assert_valid_sender_identity_signature(tx_pub, &alice.identity.public_key);

        // Case B: Flexible + Privacy ON
        // Find remaining amount from Alice
        let alice_vouchers = alice_wallet.list_vouchers(Some(&alice.identity), None, None, None);
        let alice_local_id_rem = alice_vouchers
            .iter()
            .find(|v| v.current_amount == "60")
            .unwrap()
            .local_instance_id
            .clone();

        let request_priv = MultiTransferRequest {
            recipient_id: bob.identity.user_id.clone(),
            sources: vec![SourceTransfer {
                local_instance_id: alice_local_id_rem,
                amount_to_send: "60".to_string(),
            }],
            notes: None,
            sender_profile_name: Some("Alice".to_string()),
            use_privacy_mode: Some(true),
            wot_sync_json: None,
            contact_card_json: None,
        };
        let bundle_priv = alice_wallet
            .execute_multi_transfer_and_bundle(&alice.identity, &standards, request_priv, None)
            .unwrap();
        let receive_priv = bob_wallet
            .process_encrypted_transaction_bundle(
                &bob.identity,
                &bundle_priv.bundle_bytes,
                None,
                &standards,
            )
            .unwrap();
        let bob_local_id_priv = &receive_priv.involved_vouchers[0];
        let tx_priv = bob_wallet
            .voucher_store
            .vouchers
            .get(bob_local_id_priv)
            .unwrap()
            .voucher
            .transactions
            .last()
            .unwrap();

        // Assert: Sender ANONYMOUS, Recipient ANONYMOUS
        assert!(tx_priv.sender_id.is_none());
        assert_eq!(tx_priv.recipient_id, ANONYMOUS_ID);
        assert!(tx_priv.sender_identity_signature.is_none());
    }

    #[test]
    fn test_stealth_mode_compliance() {
        let alice = &ACTORS.alice;
        let bob = &ACTORS.bob;
        let mut alice_wallet = setup_in_memory_wallet(&alice.identity);
        let mut bob_wallet = setup_in_memory_wallet(&bob.identity);

        // Re-signed mutated clone (see AUDIT-M03-010 note above).
        let (stealth_std, _) = create_custom_standard(&MINUTO_STANDARD.0, |s| {
            s.immutable.features.privacy_mode = PrivacyMode::Stealth;
            s.immutable.identity.uuid = "stealth-test-uuid".to_string();
        });

        let mut standards = HashMap::new();
        standards.insert(
            stealth_std.immutable.identity.uuid.clone(),
            stealth_std.clone(),
        );

        let alice_local_id = add_voucher_to_wallet(
            &mut alice_wallet,
            &alice.identity,
            "100",
            &stealth_std,
            true,
        )
        .unwrap();

        // Transfer: privacy mode is implicit here, but let's be explicit too
        let request = MultiTransferRequest {
            recipient_id: bob.identity.user_id.clone(),
            sources: vec![SourceTransfer {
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
        let receive_result = bob_wallet
            .process_encrypted_transaction_bundle(
                &bob.identity,
                &bundle.bundle_bytes,
                None,
                &standards,
            )
            .unwrap();
        let bob_local_id = &receive_result.involved_vouchers[0];
        let tx = bob_wallet
            .voucher_store
            .vouchers
            .get(bob_local_id)
            .unwrap()
            .voucher
            .transactions
            .last()
            .unwrap();

        // Assert: Both ANONYMOUS and no sender identity signature
        assert!(tx.sender_id.is_none());
        assert_eq!(tx.recipient_id, ANONYMOUS_ID);
        assert!(tx.sender_identity_signature.is_none());
    }
}
