//! Stage outbound Sync Lock intent on the same temporary wallet as its new L1 state.
use super::Wallet;
use crate::{
    Error,
    models::{l2_intent::L2SendIntent, voucher::Voucher},
    services::l2_gateway,
};

fn invalid(reason: &str) -> Error {
    Error::Validation(crate::error::ValidationError::SecurityViolation(
        reason.into(),
    ))
}

impl Wallet {
    /// Rejects operations on vouchers blocked by an unresolved or conflicted durable Sync Lock intent,
    /// including split change branches created before their parent intent reached target-slot quorum.
    pub fn assert_no_blocking_l2_intent(&self, local_instance_id: &str) -> Result<(), Error> {
        if let Some(intent) = self.profile.l2_send_intents.get(local_instance_id)
            && (intent.terminal_resolution.is_none()
                || matches!(
                    intent.terminal_resolution,
                    Some(crate::models::l2_intent::IntentTerminalResolution::Conflicted { .. })
                ))
        {
            return Err(invalid("Output has an unresolved durable L2 send intent"));
        }
        if self.profile.l2_send_intents.values().any(|intent| {
            intent.created_change_local_id.as_deref() == Some(local_instance_id)
                && (matches!(
                    intent.terminal_resolution,
                    Some(crate::models::l2_intent::IntentTerminalResolution::Conflicted { .. })
                ) || (intent.terminal_resolution.is_none() && !intent.has_target_slot_quorum()))
        }) {
            return Err(invalid(
                "Split change voucher is blocked by unresolved or conflicted parent intent",
            ));
        }
        Ok(())
    }

    /// Rejects interactions with identities flagged as `KnownOffender` in the local proof store.
    pub fn assert_not_known_offender(&self, did: &str) -> Result<(), Error> {
        if let crate::models::conflict::TrustStatus::KnownOffender(proof_id) =
            self.check_reputation(did)
        {
            return Err(Error::KnownOffenderTransactionBlocked {
                id: did.to_string(),
                proof_id,
            });
        }
        Ok(())
    }

    /// Builds an outbound Sync Lock `L2SendIntent` for an L2-anchored voucher without persisting
    /// it into profile storage. Returns an explicit error if the voucher is offline (`N = 0`)
    /// or its `AnchorManifest` is not registered in the wallet profile.
    pub(crate) fn build_ephemeral_l2_send_intent(
        &self,
        local_id: &str,
        voucher: &Voucher,
        pow_base_bits: u32,
    ) -> Result<L2SendIntent, Error> {
        let anchor_id = voucher
            .layer2_anchor
            .ok_or_else(|| invalid("offline voucher (N=0) does not produce L2SyncIntent"))?;
        let anchor_hex = hex::encode(anchor_id);
        let manifest = self
            .profile
            .l2_anchor_manifests
            .get(&anchor_hex)
            .cloned()
            .ok_or_else(|| invalid("missing AnchorManifest for voucher layer2_anchor"))?;
        let genesis_tickets = self
            .profile
            .l2_genesis_tickets
            .get(&anchor_hex)
            .cloned()
            .unwrap_or_default();

        let root = voucher
            .transactions
            .first()
            .ok_or_else(|| invalid("intent root missing"))?;
        let transaction = voucher
            .transactions
            .last()
            .ok_or_else(|| invalid("intent transaction missing"))?;

        let root_mig_sig = self
            .profile
            .l2_root_mig_sigs
            .get(&root.t_id)
            .map(|h| humoco_proto::types::decode_hex_fixed::<64>(h))
            .transpose()
            .map_err(|e| invalid(&format!("invalid root_mig_sig hex: {e}")))?;
        let qcs = self
            .profile
            .l2_quorum_certificates
            .get(&root.t_id)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);

        let first_unconfirmed = l2_gateway::first_unconfirmed_hop_index(voucher, &manifest, qcs)?;
        let batch_start = first_unconfirmed.min(voucher.transactions.len().saturating_sub(1));
        let entries = l2_gateway::build_voucher_lock_batch(
            voucher,
            batch_start,
            &self.profile.l2_causal_outputs,
            if batch_start == 0 { root_mig_sig } else { None },
            pow_base_bits,
        )?;
        let transaction_bytes = serde_json::to_vec(transaction)?;
        if entries.len() > crate::services::bundle_processor::MAX_QUORUM_CERTIFICATES_PER_VOUCHER
            || transaction_bytes.len() > 131_072
        {
            return Err(invalid("pending intent byte budget exhausted"));
        }

        let created_at_ms = crate::services::utils::parse_timestamp_ms(&transaction.t_time)?;
        let root_valid_until_ms = crate::services::utils::parse_timestamp_ms(&voucher.valid_until)?;
        let mut created_change_local_id = None;
        if transaction.sender_remaining_amount.is_some()
            && let Some((cid, _)) = self.voucher_store.vouchers.iter().find(|(k, v)| {
                k.as_str() != local_id
                    && v.voucher.voucher_id == voucher.voucher_id
                    && v.voucher.transactions.last().map(|t| &t.t_id) == Some(&transaction.t_id)
            })
        {
            created_change_local_id = Some(cid.clone());
        }

        Ok(L2SendIntent {
            local_instance_id: local_id.into(),
            anchor_id,
            entries,
            manifest,
            genesis_tickets,
            transaction_bytes,
            created_at_ms,
            root_valid_until_ms,
            collected_receipts: Vec::new(),
            created_change_local_id,
            terminal_resolution: None,
        })
    }

    pub(crate) fn stage_l2_send_intent(
        &mut self,
        local_id: &str,
        voucher: &Voucher,
        pow_base_bits: u32,
    ) -> Result<L2SendIntent, Error> {
        self.stage_l2_send_intent_with_change(local_id, voucher, pow_base_bits, None)
    }

    pub(crate) fn stage_l2_send_intent_with_change(
        &mut self,
        local_id: &str,
        voucher: &Voucher,
        pow_base_bits: u32,
        explicit_change_local_id: Option<String>,
    ) -> Result<L2SendIntent, Error> {
        if let Some(intent) = self.profile.l2_send_intents.get(local_id)
            && intent.terminal_resolution.is_none()
        {
            return Ok(intent.clone());
        }
        if self.profile.l2_send_intents.len() >= 256 {
            let now_ms = crate::services::utils::current_unix_timestamp_ms();
            self.profile.l2_send_intents.retain(|_, intent| {
                if let Some(res) = &intent.terminal_resolution {
                    let resolved_at = match res {
                        crate::models::l2_intent::IntentTerminalResolution::Conflicted {
                            ..
                        } => {
                            return true;
                        }
                        crate::models::l2_intent::IntentTerminalResolution::Confirmed {
                            resolved_at_ms,
                        }
                        | crate::models::l2_intent::IntentTerminalResolution::Expired {
                            resolved_at_ms,
                        } => *resolved_at_ms,
                    };
                    now_ms < resolved_at.saturating_add(60_000)
                } else {
                    true
                }
            });
            if self.profile.l2_send_intents.len() >= 256 {
                return Err(invalid("pending intent capacity exhausted"));
            }
        }
        let mut intent = self.build_ephemeral_l2_send_intent(local_id, voucher, pow_base_bits)?;
        if explicit_change_local_id.is_some() {
            intent.created_change_local_id = explicit_change_local_id;
        }
        let used: usize = self
            .profile
            .l2_send_intents
            .values()
            .map(|i| {
                i.entries.len() * humoco_proto::causal::LOCK_ENTRY_WIRE_LEN
                    + i.transaction_bytes.len()
            })
            .sum();
        if used
            .saturating_add(intent.entries.len() * humoco_proto::causal::LOCK_ENTRY_WIRE_LEN)
            .saturating_add(intent.transaction_bytes.len())
            > 8 * 1024 * 1024
        {
            return Err(invalid("pending intent byte budget exhausted"));
        }
        self.profile
            .l2_send_intents
            .insert(local_id.into(), intent.clone());
        Ok(intent)
    }

    /// Collects `(frontier_slots, non_archived_slots)` still needed for `init_t_id` on `anchor_id`
    /// across non-archived voucher instances and unresolved durable send intents.
    fn collect_protected_l2_qc_slots(
        &self,
        init_t_id: &str,
        anchor_id: &[u8; 32],
    ) -> (
        std::collections::HashSet<[u8; 32]>,
        std::collections::HashSet<[u8; 32]>,
    ) {
        use std::collections::HashSet;
        let mut frontier_slots = HashSet::new();
        let mut non_archived_slots = HashSet::new();

        for inst in self.voucher_store.vouchers.values() {
            if inst.voucher.layer2_anchor != Some(*anchor_id)
                || inst.voucher.transactions.first().map(|t| t.t_id.as_str()) != Some(init_t_id)
                || matches!(
                    inst.status,
                    crate::wallet::instance::VoucherStatus::Archived
                )
            {
                continue;
            }
            let len = inst.voucher.transactions.len();
            for (idx, tx) in inst.voucher.transactions.iter().enumerate() {
                if let Ok(ds_tag) = l2_gateway::derive_challenge_tag_bytes(tx) {
                    let slot = humoco_proto::derive_slot(anchor_id, &ds_tag);
                    non_archived_slots.insert(slot);
                    if idx + 1 == len {
                        frontier_slots.insert(slot);
                    }
                }
            }
        }

        for intent in self.profile.l2_send_intents.values() {
            if intent.terminal_resolution.is_none() && intent.anchor_id == *anchor_id {
                for entry in &intent.entries {
                    frontier_slots.insert(entry.slot);
                    non_archived_slots.insert(entry.slot);
                    if entry.parent_slot != [0u8; 32] {
                        frontier_slots.insert(entry.parent_slot);
                        non_archived_slots.insert(entry.parent_slot);
                    }
                }
            }
        }

        (frontier_slots, non_archived_slots)
    }

    /// Prunes stored `QuorumCertificate`s down to `cap` oldest-first:
    /// 1) slots belonging only to archived splits, 2) older intermediate hops of active splits,
    /// 3) oldest remaining entries except newly protected `incoming_keys`.
    fn prune_qcs_to_cap(
        qcs: &mut Vec<humoco_proto::QuorumCertificate>,
        incoming_keys: &std::collections::HashSet<([u8; 32], [u8; 32])>,
        frontier_slots: &std::collections::HashSet<[u8; 32]>,
        non_archived_slots: &std::collections::HashSet<[u8; 32]>,
        cap: usize,
    ) -> bool {
        if qcs.len() <= cap {
            return false;
        }
        let mut evict_where = |predicate: &dyn Fn(&humoco_proto::QuorumCertificate) -> bool| {
            let mut excess = qcs.len().saturating_sub(cap);
            if excess == 0 {
                return;
            }
            qcs.retain(|qc| {
                if excess > 0 && !incoming_keys.contains(&(qc.slot, qc.child_lock)) && predicate(qc)
                {
                    excess -= 1;
                    false
                } else {
                    true
                }
            });
        };

        evict_where(&|qc| !non_archived_slots.contains(&qc.slot));
        evict_where(&|qc| !frontier_slots.contains(&qc.slot));
        evict_where(&|_| true);

        if qcs.len() > cap {
            let overflow = qcs.len() - cap;
            qcs.drain(..overflow);
        }
        true
    }

    /// Merges verified `QuorumCertificate`s for `init_t_id` and prunes superseded archived split
    /// certificates so local profile storage stays within `MAX_QUORUM_CERTIFICATES_PER_VOUCHER`.
    pub(crate) fn merge_and_prune_l2_qcs(
        &mut self,
        init_t_id: &str,
        incoming_qcs: &[humoco_proto::QuorumCertificate],
        manifest: &humoco_proto::AnchorManifest,
        anchor_id: &[u8; 32],
    ) -> Result<bool, crate::error::VoucherCoreError> {
        let (frontier_slots, non_archived_slots) =
            self.collect_protected_l2_qc_slots(init_t_id, anchor_id);
        let incoming_keys: std::collections::HashSet<([u8; 32], [u8; 32])> = incoming_qcs
            .iter()
            .filter(|qc| qc.verify_for_manifest(manifest, anchor_id).is_ok())
            .map(|qc| (qc.slot, qc.child_lock))
            .collect();
        let entry = self
            .profile
            .l2_quorum_certificates
            .entry(init_t_id.to_string())
            .or_default();
        let changed = l2_gateway::merge_existing_quorum_certificates(
            entry,
            incoming_qcs,
            manifest,
            anchor_id,
            None,
            usize::MAX,
        )?;
        let pruned = Self::prune_qcs_to_cap(
            entry,
            &incoming_keys,
            &frontier_slots,
            &non_archived_slots,
            crate::services::bundle_processor::MAX_QUORUM_CERTIFICATES_PER_VOUCHER,
        );
        Ok(changed || pruned)
    }

    /// Merges verified `LockReceipt`s into `QuorumCertificate`s for `init_t_id` and prunes
    /// superseded archived split certificates under `MAX_QUORUM_CERTIFICATES_PER_VOUCHER`.
    pub(crate) fn merge_and_prune_l2_receipts(
        &mut self,
        init_t_id: &str,
        incoming_receipts: &[humoco_proto::LockReceipt],
        manifest: &humoco_proto::AnchorManifest,
        anchor_id: &[u8; 32],
        allowed_slots: Option<&std::collections::HashSet<[u8; 32]>>,
    ) -> Result<bool, crate::error::VoucherCoreError> {
        let (frontier_slots, non_archived_slots) =
            self.collect_protected_l2_qc_slots(init_t_id, anchor_id);
        let incoming_keys: std::collections::HashSet<([u8; 32], [u8; 32])> = incoming_receipts
            .iter()
            .filter(|r| {
                r.kind == humoco_proto::LockReceiptKind::FirstWrite
                    && allowed_slots.is_none_or(|slots| slots.contains(&r.slot))
            })
            .map(|r| (r.slot, r.child_lock))
            .collect();
        let entry = self
            .profile
            .l2_quorum_certificates
            .entry(init_t_id.to_string())
            .or_default();
        let changed = l2_gateway::merge_quorum_certificates(
            entry,
            incoming_receipts,
            manifest,
            anchor_id,
            allowed_slots,
            usize::MAX,
        )?;
        let pruned = Self::prune_qcs_to_cap(
            entry,
            &incoming_keys,
            &frontier_slots,
            &non_archived_slots,
            crate::services::bundle_processor::MAX_QUORUM_CERTIFICATES_PER_VOUCHER,
        );
        Ok(changed || pruned)
    }
}
