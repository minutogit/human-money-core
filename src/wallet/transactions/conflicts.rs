use crate::error::VoucherCoreError;
use crate::models::profile::UserIdentity;
use crate::models::voucher::Voucher;
use crate::services::conflict_manager;
use crate::wallet::Wallet;
use crate::wallet::conflicts::resolve_conflict_offline;
use crate::wallet::instance::VoucherStatus;
use std::collections::HashMap;

impl Wallet {
    /// Unified conflict and quarantine handler.
    ///
    /// Applies offline conflict resolution (`resolve_conflict_offline`),
    /// role determination (Victim vs. Witness), and quarantine-event collection.
    pub(in crate::wallet) fn handle_conflicts_and_quarantine(
        &mut self,
        fingerprints: &[crate::models::conflict::TransactionFingerprint],
        proof_opt: Option<crate::models::conflict::ProofOfDoubleSpend>,
        quarantined_events: &mut Vec<(String, String, crate::models::wallet_event::EventBffData)>,
    ) {
        let gossip_pair = if let Some(proof) = proof_opt {
            let resolution_fps = if proof.fingerprints.is_empty() {
                fingerprints
            } else {
                proof.fingerprints.as_slice()
            };
            let pair = if resolution_fps.len() >= 2 {
                Some((resolution_fps[0].clone(), resolution_fps[1].clone()))
            } else {
                None
            };
            Self::apply_offline_resolution_and_collect(
                &mut self.voucher_store,
                resolution_fps,
                quarantined_events,
            );

            // --- Role determination (victim vs. witness) ---
            // Any locally quarantined branch means this wallet suffered a double-spend hit (Victim),
            // even if the Earliest-Wins branch also remains Active locally.
            let mut has_quarantined = false;

            for tx in &proof.conflicting_transactions {
                for instance in self.voucher_store.vouchers.values() {
                    if !instance
                        .voucher
                        .transactions
                        .iter()
                        .any(|l| l.t_id == tx.t_id)
                    {
                        continue;
                    }
                    if matches!(instance.status, VoucherStatus::Quarantined { .. }) {
                        has_quarantined = true;
                        break;
                    }
                }
                if has_quarantined {
                    break;
                }
            }

            let conflict_role = if has_quarantined {
                crate::models::conflict::ConflictRole::Victim
            } else {
                crate::models::conflict::ConflictRole::Witness
            };

            // IMPORTANT: Persistently store the created proof in the wrapper while preserving
            // any existing local_override/local_note/resolutions and enforcing MAX_PROOFS.
            let entry = crate::models::conflict::ProofStoreEntry {
                proof: proof.clone(),
                local_override: false,
                local_note: None,
                conflict_role,
            };

            self.insert_or_merge_local_proof(entry);
            pair
        } else {
            let pair = if fingerprints.len() >= 2 {
                Some((fingerprints[0].clone(), fingerprints[1].clone()))
            } else {
                None
            };
            // Fallback: If no strict cryptographic proof can be created
            // (e.g. because data is missing), local cleanup MUST still be performed.
            Self::apply_offline_resolution_and_collect(
                &mut self.voucher_store,
                fingerprints,
                quarantined_events,
            );
            pair
        };

        // Propagate double-spend conflict to peers via quarantine_direct_queue (3x delivery)
        if let Some((p0, p1)) = gossip_pair {
            self.enqueue_quarantine_direct_pair(p0, p1);
        }
    }

    /// Enqueues a verified conflict pair into `quarantine_direct_queue` without duplicates.
    pub(crate) fn enqueue_quarantine_direct_pair(
        &mut self,
        p0: crate::models::conflict::TransactionFingerprint,
        p1: crate::models::conflict::TransactionFingerprint,
    ) {
        let already_enqueued = self.active_gossip.quarantine_direct_queue.iter().any(|q| {
            (conflict_manager::same_spend_evidence(&q.pair[0], &p0)
                && conflict_manager::same_spend_evidence(&q.pair[1], &p1))
                || (conflict_manager::same_spend_evidence(&q.pair[0], &p1)
                    && conflict_manager::same_spend_evidence(&q.pair[1], &p0))
        });
        if !already_enqueued {
            const MAX_QUARANTINE_DIRECT_QUEUE: usize = 500;
            if self.active_gossip.quarantine_direct_queue.len() >= MAX_QUARANTINE_DIRECT_QUEUE {
                self.active_gossip.quarantine_direct_queue.remove(0);
            }
            self.active_gossip.quarantine_direct_queue.push(
                crate::models::conflict::QuarantineEntry {
                    pair: [p0, p1],
                    sent_to: Vec::new(),
                },
            );
        }
    }

    /// Canonical L2 upstream double-spend handler: records the competing fingerprint, quarantines
    /// any matching local voucher instances deterministically (bypassing timestamp heuristics because
    /// the Sync Lock committee already proved an upstream competing spend), stores the
    /// `ProofOfDoubleSpend` with `ConflictRole::Victim`, and enqueues gossip propagation.
    pub(crate) fn apply_l2_upstream_conflict_and_quarantine(
        &mut self,
        local_fp: crate::models::conflict::TransactionFingerprint,
        competing_fp: crate::models::conflict::TransactionFingerprint,
        hop_tx: &crate::models::voucher::Transaction,
        voucher: &Voucher,
        identity: &UserIdentity,
    ) {
        let ds_tag_str = competing_fp.ds_tag.clone();
        let _ = self.admit_foreign_fingerprint(competing_fp.clone());

        // Deterministically quarantine all local voucher instances that descend from or share the
        // conflicting hop (cannot be defeated by attacker-crafted timestamps).
        let affected_local_ids: Vec<String> = self
            .voucher_store
            .vouchers
            .iter()
            .filter(|(_, inst)| {
                !matches!(inst.status, VoucherStatus::Quarantined { .. })
                    && inst.voucher.transactions.iter().any(|tx| {
                        tx.t_id == hop_tx.t_id
                            || tx
                                .trap_data
                                .as_ref()
                                .is_some_and(|td| td.ds_tag == ds_tag_str)
                    })
            })
            .map(|(lid, _)| lid.clone())
            .collect();
        for lid in affected_local_ids {
            self.update_voucher_status(
                &lid,
                VoucherStatus::Quarantined {
                    reason: format!(
                        "Upstream double-spend detected via Sync Lock entry at transaction {}",
                        hop_tx.t_id
                    ),
                },
            );
        }

        // Genesis (`init`) locks carry `"none"` placeholders and cannot form spend SST trap proofs.
        if hop_tx.t_type == "init" || conflict_manager::is_init_fingerprint(&local_fp) {
            return;
        }

        // Autonomously extract permanent did:key offender from the two colliding SST V5 proofs.
        let mut offender_id = format!("ephemeral:{}", local_fp.sender_ephemeral_pub);
        if let Ok(pt) =
            crate::services::trap_manager::extract_sst_v5_identity(&local_fp, &competing_fp)
            && let Ok(pk) = ed25519_dalek::VerifyingKey::from_bytes(&pt.compress().to_bytes())
            && let Ok(did) = crate::services::crypto::create_user_id(&pk, None)
        {
            offender_id = did;
        }

        let fps = vec![local_fp.clone(), competing_fp.clone()];

        // P1-OP-01: Own-slot / self-clone collisions must quarantine affected local vouchers,
        // retain competing fingerprint evidence, and propagate gossip, WITHOUT writing a
        // self-accusing ProofStoreEntry that flags `identity.user_id` as KnownOffender.
        let same_own_root = |candidate: &str| -> bool {
            if candidate == identity.user_id {
                return true;
            }
            let Ok(own_id) = crate::services::crypto::ValidatedUserId::parse(&identity.user_id)
            else {
                return false;
            };
            crate::services::crypto::ValidatedUserId::parse(candidate)
                .is_ok_and(|c| c.same_root_identity(&own_id))
        };
        let is_own_spend = self.own_fingerprints.history.contains_key(&local_fp.ds_tag)
            || hop_tx.sender_id.as_deref().is_some_and(same_own_root)
            || same_own_root(&offender_id);

        if !is_own_spend {
            let competing_tx = crate::models::voucher::Transaction {
                t_id: competing_fp.t_id.clone(),
                prev_hash: hop_tx.prev_hash.clone(),
                t_type: "gossip_soft_placeholder".to_string(),
                amount: "0.00 (L2 Conflict)".to_string(),
                t_time: competing_fp.encrypted_timestamp.to_string(),
                sender_ephemeral_pub: Some(competing_fp.sender_ephemeral_pub.clone()),
                layer2_signature: Some(competing_fp.layer2_signature.clone()),
                trap_data: Some(crate::models::voucher::TrapData {
                    ds_tag: competing_fp.ds_tag.clone(),
                    commitment_c: competing_fp.commitment_c.clone(),
                    trap_p: competing_fp.trap_p.clone(),
                    sigma_c: competing_fp.sigma_c.clone(),
                    sigma_z_x: competing_fp.sigma_z_x.clone(),
                    sigma_z_h: competing_fp.sigma_z_h.clone(),
                }),
                ..Default::default()
            };
            if let Ok(mut proof) = conflict_manager::create_proof_of_double_spend(
                offender_id,
                hop_tx.prev_hash.clone(),
                ds_tag_str.clone(),
                vec![hop_tx.clone(), competing_tx],
                voucher.valid_until.clone(),
                identity,
                voucher.non_redeemable_test_voucher,
            ) {
                proof.fingerprints = fps;
                proof.affected_voucher_name = Some(voucher.voucher_standard.name.clone());
                proof.voucher_standard_uuid = Some(voucher.voucher_standard.uuid.clone());
                self.insert_or_merge_local_proof(crate::models::conflict::ProofStoreEntry {
                    proof,
                    conflict_role: crate::models::conflict::ConflictRole::Victim,
                    local_override: false,
                    local_note: None,
                });
            }
        }

        self.enqueue_quarantine_direct_pair(local_fp, competing_fp);
    }

    /// Verifies a Sync Lock `LockEntry` against every anchored voucher hop in `bundle` and
    /// applies the canonical upstream conflict + deterministic quarantine path on match.
    pub(crate) fn verify_and_apply_competing_l2_entry_on_bundle(
        &mut self,
        identity: &UserIdentity,
        bundle: &crate::models::profile::TransactionBundle,
        conflicting_entry: &crate::models::layer2_api::LockEntry,
        pow_base_bits: u32,
    ) -> Result<bool, crate::Error> {
        for voucher in &bundle.vouchers {
            let Some(anchor_id) = voucher.layer2_anchor else {
                continue;
            };
            let anchor_hex = hex::encode(anchor_id);
            let creator_mig_pub = bundle
                .anchor_manifest_for(&anchor_id)
                .map(|m| m.authority.creator_mig_pub)
                .or_else(|| {
                    self.profile
                        .l2_anchor_manifests
                        .get(&anchor_hex)
                        .filter(|m| m.verify_anchor_id(&anchor_id).is_ok())
                        .map(|m| m.authority.creator_mig_pub)
                });
            for hop_tx in &voucher.transactions {
                let Ok(ds_tag) = crate::services::l2_gateway::derive_challenge_tag_bytes(hop_tx)
                else {
                    continue;
                };
                if humoco_proto::derive_slot(&anchor_id, &ds_tag) != conflicting_entry.slot {
                    continue;
                }
                let Ok(local_t_id) =
                    crate::services::crypto::decode_bs58_fixed::<32>(&hop_tx.t_id, "hop.t_id")
                else {
                    continue;
                };
                if conflicting_entry.child_lock == local_t_id {
                    continue;
                }
                let Ok(competing_fp) =
                    crate::services::l2_gateway::verify_competing_entry_and_build_fingerprint(
                        &anchor_id,
                        &ds_tag,
                        conflicting_entry,
                        voucher,
                        creator_mig_pub.as_ref(),
                        pow_base_bits,
                    )
                else {
                    continue;
                };

                let local_fp =
                    conflict_manager::create_fingerprint_for_transaction(hop_tx, voucher)?;
                self.apply_l2_upstream_conflict_and_quarantine(
                    local_fp,
                    competing_fp,
                    hop_tx,
                    voucher,
                    identity,
                );
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns `true` when this wallet locally holds BOTH an `Active` Earliest-Wins branch matching
    /// `voucher` AND a competing `Quarantined` branch of the same proof (so the victim keeps their
    /// valid branch spendable while the duplicate remains quarantined).
    fn is_local_earliest_wins_survivor(
        &self,
        voucher: &Voucher,
        tx_ids: &std::collections::HashSet<&str>,
        proof: &crate::models::conflict::ProofOfDoubleSpend,
    ) -> bool {
        let proof_tx_ids: std::collections::HashSet<&str> = proof
            .conflicting_transactions
            .iter()
            .map(|tx| tx.t_id.as_str())
            .chain(proof.fingerprints.iter().map(|fp| fp.t_id.as_str()))
            .collect();
        let voucher_conflicting_tids: std::collections::HashSet<&str> =
            tx_ids.intersection(&proof_tx_ids).copied().collect();
        if voucher_conflicting_tids.is_empty() {
            return false;
        }

        let mut has_active_this_branch = false;
        let mut has_quarantined_other_branch = false;

        for inst in self.voucher_store.vouchers.values() {
            let matches_voucher_tx = inst
                .voucher
                .transactions
                .iter()
                .any(|tx| voucher_conflicting_tids.contains(tx.t_id.as_str()));
            if matches!(inst.status, VoucherStatus::Quarantined { .. }) {
                if matches_voucher_tx {
                    return false;
                }
                if inst
                    .voucher
                    .transactions
                    .iter()
                    .any(|tx| proof_tx_ids.contains(tx.t_id.as_str()))
                {
                    has_quarantined_other_branch = true;
                }
            } else if matches!(inst.status, VoucherStatus::Active)
                && inst.voucher.voucher_id == voucher.voucher_id
                && matches_voucher_tx
            {
                has_active_this_branch = true;
            }
        }

        has_active_this_branch && has_quarantined_other_branch
    }

    /// Defense-in-depth spend & ingress gate blocking vouchers when any hop in `voucher`
    /// is referenced by an unresolved, non-overridden double-spend proof (regardless of `ConflictRole`).
    ///
    /// Per `S01-F12`, `local_override == true` is the sole truth overriding a block;
    /// third-party `ResolutionEndorsement`s are advisory only and never disable this gate.
    pub fn assert_no_upstream_conflict(&self, voucher: &Voucher) -> Result<(), VoucherCoreError> {
        let tx_ids: std::collections::HashSet<&str> = voucher
            .transactions
            .iter()
            .map(|tx| tx.t_id.as_str())
            .collect();
        let mut ds_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
        for tx in &voucher.transactions {
            if let Some(td) = &tx.trap_data {
                ds_tags.insert(td.ds_tag.clone());
            }
            if let Some(eph) = tx.sender_ephemeral_pub.as_deref()
                && let Ok(recomputed) = crate::services::crypto::get_ds_tag(&tx.prev_hash, eph)
            {
                ds_tags.insert(recomputed);
            }
        }
        let has_blocking_proof = self.proof_store.proofs.values().any(|entry| {
            let matches_voucher = !entry.local_override
                && (ds_tags.contains(&entry.proof.ds_tag)
                    || entry.proof.conflicting_transactions.iter().any(|tx| {
                        tx_ids.contains(tx.t_id.as_str())
                            || tx
                                .trap_data
                                .as_ref()
                                .is_some_and(|td| ds_tags.contains(&td.ds_tag))
                    })
                    || entry.proof.fingerprints.iter().any(|fp| {
                        tx_ids.contains(fp.t_id.as_str()) || ds_tags.contains(&fp.ds_tag)
                    }));
            matches_voucher && !self.is_local_earliest_wins_survivor(voucher, &tx_ids, &entry.proof)
        });
        if has_blocking_proof {
            return Err(VoucherCoreError::VoucherInQuarantine);
        }
        Ok(())
    }

    /// Offline resolution helper that captures pre-statuses, runs the
    /// `Earliest Wins` heuristic, and collects newly quarantined events.
    pub(in crate::wallet) fn apply_offline_resolution_and_collect(
        voucher_store: &mut crate::models::profile::VoucherStore,
        fingerprints: &[crate::models::conflict::TransactionFingerprint],
        quarantined_events: &mut Vec<(String, String, crate::models::wallet_event::EventBffData)>,
    ) {
        let pre_statuses: HashMap<String, VoucherStatus> = voucher_store
            .vouchers
            .iter()
            .filter(|(_, inst)| {
                fingerprints.iter().any(|fp| {
                    inst.voucher.transactions.iter().any(|tx| {
                        tx.t_id == fp.t_id
                            || (tx.sender_ephemeral_pub.as_deref()
                                == Some(fp.sender_ephemeral_pub.as_str())
                                && tx
                                    .trap_data
                                    .as_ref()
                                    .is_some_and(|td| td.ds_tag == fp.ds_tag))
                    })
                })
            })
            .map(|(lid, inst)| (lid.clone(), inst.status.clone()))
            .collect();

        resolve_conflict_offline(voucher_store, fingerprints);

        for (lid, prev_status) in pre_statuses {
            if let Some(inst) = voucher_store.vouchers.get(&lid)
                && !matches!(prev_status, VoucherStatus::Quarantined { .. })
                && matches!(inst.status, VoucherStatus::Quarantined { .. })
            {
                let bff_data = crate::models::wallet_event::EventBffData {
                    display_currency: crate::wallet::format_bff_name(
                        inst.voucher
                            .nominal_value
                            .abbreviation
                            .as_deref()
                            .unwrap_or(&inst.voucher.nominal_value.unit),
                        inst.voucher.non_redeemable_test_voucher,
                    ),
                    amount: inst.voucher.nominal_value.amount.clone(),
                    is_test_voucher: inst.voucher.non_redeemable_test_voucher,
                    counterparty_id: None,
                    counterparty_name: None,
                };
                quarantined_events.push((
                    inst.local_instance_id.clone(),
                    inst.voucher.voucher_id.clone(),
                    bff_data,
                ));
            }
        }
    }
}
