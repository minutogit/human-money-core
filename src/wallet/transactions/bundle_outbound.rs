use crate::error::VoucherCoreError;
use crate::models::profile::{TransactionBundleHeader, TransactionDirection, UserIdentity};
use crate::models::voucher::Voucher;
use crate::services::bundle_processor;
use crate::wallet::Wallet;
use crate::wallet::instance::VoucherStatus;

impl Wallet {
    /// Creates a `TransactionBundle`, packages it, and updates the wallet state.
    /// This is now a private helper method.
    #[allow(clippy::too_many_arguments)]
    pub fn create_and_encrypt_transaction_bundle(
        &mut self,
        identity: &UserIdentity,
        vouchers: Vec<Voucher>,
        recipient_id: &str,
        notes: Option<String>,
        forwarded_fingerprints: Vec<crate::models::conflict::TransactionFingerprint>,
        quarantine_pairs: Vec<[crate::models::conflict::TransactionFingerprint; 2]>,
        sender_profile_name: Option<String>,
    ) -> Result<(Vec<u8>, TransactionBundleHeader), VoucherCoreError> {
        self.create_and_encrypt_transaction_bundle_with_wot(
            identity,
            vouchers,
            recipient_id,
            notes,
            forwarded_fingerprints,
            quarantine_pairs,
            sender_profile_name,
            None,
            None,
        )
    }

    /// Creates a `TransactionBundle` with optional piggybacked WOT sync package and contact card, packages it, and updates the wallet state.
    #[allow(clippy::too_many_arguments)]
    pub fn create_and_encrypt_transaction_bundle_with_wot(
        &mut self,
        identity: &UserIdentity,
        vouchers: Vec<Voucher>,
        recipient_id: &str,
        notes: Option<String>,
        forwarded_fingerprints: Vec<crate::models::conflict::TransactionFingerprint>,
        quarantine_pairs: Vec<[crate::models::conflict::TransactionFingerprint; 2]>,
        sender_profile_name: Option<String>,
        wot_sync_json: Option<String>,
        contact_card_json: Option<String>,
    ) -> Result<(Vec<u8>, TransactionBundleHeader), VoucherCoreError> {
        for v in &vouchers {
            let local_id = Self::calculate_local_instance_id(v, &identity.user_id)?;
            if let Some(instance) = self.voucher_store.vouchers.get(&local_id)
                && matches!(instance.status, VoucherStatus::Quarantined { .. })
            {
                return Err(VoucherCoreError::VoucherInQuarantine);
            }
        }
        let validated_recipient = crate::services::crypto::ValidatedUserId::parse(recipient_id)?;
        let recipient_id = validated_recipient.as_str();

        let causal_outputs = vouchers
            .iter()
            .flat_map(|voucher| voucher.transactions.iter())
            .filter_map(|tx| {
                self.profile
                    .l2_causal_outputs
                    .get(&tx.t_id)
                    .cloned()
                    .map(|proof| (tx.t_id.clone(), proof))
            })
            .collect();
        let mut anchor_manifests = std::collections::BTreeMap::new();
        let mut genesis_tickets = Vec::new();
        let mut seen_tickets = std::collections::HashSet::new();
        let mut root_mig_sigs = std::collections::BTreeMap::new();
        let mut quorum_certificates = Vec::new();
        let mut seen_qcs = std::collections::HashSet::new();
        for v in &vouchers {
            if let Some(aid) = v.layer2_anchor {
                let anchor_hex = hex::encode(aid);
                if let Some(manifest) = self.profile.l2_anchor_manifests.get(&anchor_hex) {
                    anchor_manifests.insert(anchor_hex.clone(), manifest.clone());
                }
                if let Some(tickets) = self.profile.l2_genesis_tickets.get(&anchor_hex) {
                    for ticket in tickets {
                        if seen_tickets.insert((ticket.anchor_id, ticket.lock_pub)) {
                            genesis_tickets.push(ticket.clone());
                        }
                    }
                }
                if let Some(init) = v.transactions.first() {
                    if let Some(sig_hex) = self.profile.l2_root_mig_sigs.get(&init.t_id)
                        && humoco_proto::types::decode_hex_fixed::<64>(sig_hex).is_ok()
                    {
                        root_mig_sigs.insert(init.t_id.clone(), sig_hex.clone());
                    }
                    if let Some(qcs) = self.profile.l2_quorum_certificates.get(&init.t_id) {
                        let voucher_slots: std::collections::HashSet<[u8; 32]> = v
                            .transactions
                            .iter()
                            .filter_map(|tx| {
                                crate::services::l2_gateway::derive_challenge_tag_bytes(tx)
                                    .ok()
                                    .map(|ds| humoco_proto::derive_slot(&aid, &ds))
                            })
                            .collect();
                        if let Some(manifest) = self.profile.l2_anchor_manifests.get(&anchor_hex) {
                            let _ = crate::services::l2_gateway::merge_existing_quorum_certificates(
                                &mut quorum_certificates,
                                qcs,
                                manifest,
                                &aid,
                                Some(&voucher_slots),
                                usize::MAX,
                            );
                        } else {
                            for qc in qcs {
                                if voucher_slots.contains(&qc.slot)
                                    && seen_qcs.insert((qc.slot, qc.child_lock))
                                {
                                    quorum_certificates.push(qc.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
        let (container_bytes, bundle) =
            bundle_processor::create_and_encrypt_bundle_with_sync_locks(
                identity,
                vouchers.clone(),
                recipient_id,
                notes,
                forwarded_fingerprints,
                quarantine_pairs,
                sender_profile_name,
                causal_outputs,
                anchor_manifests,
                genesis_tickets,
                root_mig_sigs,
                quorum_certificates,
                wot_sync_json,
                contact_card_json,
            )?;

        let header = bundle.to_header(TransactionDirection::Sent);
        self.bundle_meta_store.insert(header.clone());

        Ok((container_bytes, header))
    }
}
