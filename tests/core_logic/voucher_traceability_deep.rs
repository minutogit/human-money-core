#[cfg(test)]
mod tests {
    use human_money_core::test_utils::{
        ACTORS, MINUTO_STANDARD, add_voucher_to_wallet, setup_in_memory_wallet,
    };
    use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
    use std::collections::HashMap;

    #[allow(clippy::too_many_arguments)]
    fn send_and_receive(
        sender: &mut human_money_core::wallet::Wallet,
        sender_id: &human_money_core::models::profile::UserIdentity,
        recipient: &mut human_money_core::wallet::Wallet,
        recipient_id: &human_money_core::models::profile::UserIdentity,
        standards: &HashMap<
            String,
            human_money_core::models::voucher_standard_definition::VoucherStandardDefinition,
        >,
        local_instance_id: String,
        amount: &str,
        sender_name: &str,
    ) -> String {
        let request = MultiTransferRequest {
            recipient_id: recipient_id.user_id.to_owned(),
            sources: vec![SourceTransfer {
                local_instance_id,
                amount_to_send: amount.to_string(),
            }],
            notes: None,
            sender_profile_name: Some(sender_name.to_string()),
            use_privacy_mode: None,
            wot_sync_json: None,
            contact_card_json: None,
        };
        let bundle = sender
            .execute_multi_transfer_and_bundle(sender_id, standards, request, None)
            .unwrap();
        let recv = recipient
            .process_encrypted_transaction_bundle(
                recipient_id,
                &bundle.bundle_bytes,
                None,
                standards,
            )
            .unwrap();
        recv.involved_vouchers.into_iter().next().unwrap()
    }

    #[test]
    fn test_deep_traceability_with_splits_and_transfers() {
        let alice = &ACTORS.alice;
        let bob = &ACTORS.bob;
        let charlie = &ACTORS.charlie;
        let david = &ACTORS.david;
        let test_user = &ACTORS.test_user;

        let mut alice_wallet = setup_in_memory_wallet(&alice.identity);
        let mut bob_wallet = setup_in_memory_wallet(&bob.identity);
        let mut charlie_wallet = setup_in_memory_wallet(&charlie.identity);
        let mut david_wallet = setup_in_memory_wallet(&david.identity);
        let mut test_user_wallet = setup_in_memory_wallet(&test_user.identity);

        let mut standards = HashMap::new();
        standards.insert(
            MINUTO_STANDARD.0.immutable.identity.uuid.to_owned(),
            MINUTO_STANDARD.0.to_owned(),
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
        let bob_local_id = send_and_receive(
            &mut alice_wallet,
            &alice.identity,
            &mut bob_wallet,
            &bob.identity,
            &standards,
            alice_local_id,
            "100",
            "Alice",
        );

        // 2. Bob verifies sender -> Alice
        let sender = bob_wallet
            .get_voucher_source_sender(&bob_local_id, &bob.identity)
            .unwrap();
        assert_eq!(sender.as_deref(), Some(alice.identity.user_id.as_str()));

        // 3. Bob sends 40 to Charlie (SPLIT) and verifies remaining 60 still points to Alice
        let charlie_local_id = send_and_receive(
            &mut bob_wallet,
            &bob.identity,
            &mut charlie_wallet,
            &charlie.identity,
            &standards,
            bob_local_id,
            "40",
            "Bob",
        );
        let bob_vouchers = bob_wallet.list_vouchers(Some(&bob.identity), None, None, None);
        let bob_new_local_id = bob_vouchers
            .iter()
            .find(|v| v.current_amount == "60")
            .unwrap()
            .local_instance_id
            .to_owned();
        let sender_rem1 = bob_wallet
            .get_voucher_source_sender(&bob_new_local_id, &bob.identity)
            .unwrap();
        assert_eq!(
            sender_rem1.as_deref(),
            Some(alice.identity.user_id.as_str()),
            "Bob's remaining voucher should still point to Alice as source"
        );
        let sender_charlie = charlie_wallet
            .get_voucher_source_sender(&charlie_local_id, &charlie.identity)
            .unwrap();
        assert_eq!(
            sender_charlie.as_deref(),
            Some(bob.identity.user_id.as_str())
        );

        // 4. Bob sends 20 to David (SPLIT) and verifies remaining 40 still points to Alice
        let david_local_id = send_and_receive(
            &mut bob_wallet,
            &bob.identity,
            &mut david_wallet,
            &david.identity,
            &standards,
            bob_new_local_id,
            "20",
            "Bob",
        );
        let bob_vouchers = bob_wallet.list_vouchers(Some(&bob.identity), None, None, None);
        let bob_final_local_id = bob_vouchers
            .iter()
            .find(|v| {
                v.current_amount == "40"
                    && matches!(
                        v.status,
                        human_money_core::wallet::instance::VoucherStatus::Active
                    )
            })
            .unwrap()
            .local_instance_id
            .to_owned();
        let sender_rem2 = bob_wallet
            .get_voucher_source_sender(&bob_final_local_id, &bob.identity)
            .unwrap();
        assert_eq!(
            sender_rem2.as_deref(),
            Some(alice.identity.user_id.as_str()),
            "After second split, Bob's voucher should still point to Alice"
        );
        let sender_david = david_wallet
            .get_voucher_source_sender(&david_local_id, &david.identity)
            .unwrap();
        assert_eq!(sender_david.as_deref(), Some(bob.identity.user_id.as_str()));

        // 5. Bob sends remaining 40 to Test User (FULL TRANSFER) and Test User verifies -> Bob
        let test_user_local_id = send_and_receive(
            &mut bob_wallet,
            &bob.identity,
            &mut test_user_wallet,
            &test_user.identity,
            &standards,
            bob_final_local_id,
            "40",
            "Bob",
        );
        let sender_test_user = test_user_wallet
            .get_voucher_source_sender(&test_user_local_id, &test_user.identity)
            .unwrap();
        assert_eq!(
            sender_test_user.as_deref(),
            Some(bob.identity.user_id.as_str()),
            "Test User should see Bob as the source sender"
        );
    }
}
