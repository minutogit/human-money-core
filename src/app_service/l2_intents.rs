//! Durable exact-byte Sync Lock send intents & mandatory `1..=N` completion (`CORE-020`).
use super::{AppService, TransactionOutcome};
use crate::{
    Error,
    models::layer2_api::{
        LockEntry, LockPubKey, LockReceipt, LockReceiptKind, ServerEntry, SyncLockBatchRequest,
    },
    services::l2_gateway,
};
use humoco_proto::{EquivocationProof, derive_bucket, derive_slot};
use std::collections::{HashMap, HashSet};

pub use crate::models::l2_intent::{IntentTerminalResolution, L2SendIntent};

fn invalid(reason: &str) -> Error {
    Error::Validation(crate::error::ValidationError::SecurityViolation(
        reason.into(),
    ))
}

fn terminal_resolved_at(resolution: &IntentTerminalResolution) -> u64 {
    match resolution {
        IntentTerminalResolution::Confirmed { resolved_at_ms }
        | IntentTerminalResolution::Conflicted { resolved_at_ms, .. }
        | IntentTerminalResolution::Expired { resolved_at_ms } => *resolved_at_ms,
    }
}

impl AppService {
    /// Authenticates, reloads, and durably commits exact `LockEntry` bytes BEFORE any HTTP.
    pub fn prepare_l2_send_intent(
        &mut self,
        local_id: &str,
        pow_base_bits: u32,
        password: Option<&str>,
    ) -> Result<L2SendIntent, Error> {
        self.require_access_mode(crate::storage::AccessMode::DailyPay, password)?;
        self.with_transactional_mut(password, |wallet, _, _, _| {
            if let Some(intent) = wallet.profile.l2_send_intents.get(local_id) {
                return TransactionOutcome::Abort(intent.clone());
            }
            let voucher = wallet
                .get_voucher_instance(local_id)
                .ok_or_else(|| Error::VoucherNotFound(local_id.into()))
                .map(|instance| instance.voucher.clone());
            match voucher.and_then(|v| wallet.stage_l2_send_intent(local_id, &v, pow_base_bits)) {
                Ok(intent) => TransactionOutcome::Commit(intent),
                Err(error) => TransactionOutcome::Rollback(error),
            }
        })
    }

    /// Reads committed intent bytes. Never creates or re-signs an intent.
    pub fn pending_l2_send_intent(&self, local_id: &str) -> Result<L2SendIntent, Error> {
        self.get_wallet()?
            .profile
            .l2_send_intents
            .get(local_id)
            .cloned()
            .ok_or_else(|| invalid("pending intent missing"))
    }

    /// Enumerates every intent whose mandatory `1..=N` completion is still unresolved.
    pub fn unresolved_l2_send_intents(&self) -> Result<Vec<L2SendIntent>, Error> {
        let wallet = self.get_wallet()?;
        let mut intents: Vec<L2SendIntent> = wallet
            .profile
            .l2_send_intents
            .values()
            .filter(|intent| intent.terminal_resolution.is_none())
            .cloned()
            .collect();
        intents.sort_by(|a, b| {
            a.created_at_ms
                .cmp(&b.created_at_ms)
                .then_with(|| a.local_instance_id.cmp(&b.local_instance_id))
        });
        Ok(intents)
    }

    /// Builds exact per-server `SyncLockBatchRequest` payloads (up to `64` entries per packet
    /// starting at each server's earliest unconfirmed hop) for committee servers not yet
    /// confirmed at the target slot (or all `N`).
    pub fn build_intent_committee_requests(
        &self,
        local_id: &str,
        recipient_nonce: &[u8; 32],
        known_head_receipts: &HashMap<LockPubKey, LockReceipt>,
        only_missing_servers: bool,
    ) -> Result<Vec<(ServerEntry, SyncLockBatchRequest)>, Error> {
        let waves = self.build_intent_committee_request_chunks(
            local_id,
            recipient_nonce,
            known_head_receipts,
            only_missing_servers,
        )?;
        Ok(waves.into_iter().next().unwrap_or_default())
    }

    /// Builds ordered `<= 64`-entry request waves per server covering all remaining unconfirmed
    /// hops (supports offline chains up to `MAX_PATH_DEPTH + 1 = 257` within PHP packet limits).
    pub fn build_intent_committee_request_chunks(
        &self,
        local_id: &str,
        recipient_nonce: &[u8; 32],
        known_head_receipts: &HashMap<LockPubKey, LockReceipt>,
        only_missing_servers: bool,
    ) -> Result<Vec<Vec<(ServerEntry, SyncLockBatchRequest)>>, Error> {
        let wallet = self.get_wallet()?;
        let intent = wallet
            .profile
            .l2_send_intents
            .get(local_id)
            .cloned()
            .ok_or_else(|| invalid("pending intent missing"))?;
        let target_slot = intent
            .entries
            .last()
            .ok_or_else(|| invalid("intent has no LockEntry"))?
            .slot;
        let active_revision = intent.manifest.revision;
        let done_pubs: HashSet<LockPubKey> = intent
            .collected_receipts
            .iter()
            .filter(|r| {
                r.kind == LockReceiptKind::FirstWrite
                    && r.slot == target_slot
                    && r.manifest_revision == active_revision
            })
            .map(|r| r.lock_pub)
            .collect();

        // Collect verified ancestor/conflict QCs from profile storage and synthesize QCs from
        // `intent.collected_receipts` whenever >= threshold committee receipts exist for a slot.
        let mut heal_qcs: Vec<humoco_proto::QuorumCertificate> = Vec::new();
        let mut seen_qcs: HashSet<([u8; 32], [u8; 32])> = HashSet::new();
        let intent_slots: HashSet<[u8; 32]> = intent.entries.iter().map(|e| e.slot).collect();
        if intent.manifest.verify_anchor_id(&intent.anchor_id).is_ok() {
            let mut push_if_valid = |qc: humoco_proto::QuorumCertificate| {
                if seen_qcs.contains(&(qc.slot, qc.child_lock)) {
                    return;
                }
                if qc
                    .verify_for_manifest(&intent.manifest, &intent.anchor_id)
                    .is_ok()
                {
                    seen_qcs.insert((qc.slot, qc.child_lock));
                    heal_qcs.push(qc);
                }
            };
            for qcs in wallet.profile.l2_quorum_certificates.values() {
                for qc in qcs {
                    if intent_slots.contains(&qc.slot)
                        || intent.entries.iter().any(|e| e.parent_slot == qc.slot)
                    {
                        push_if_valid(qc.clone());
                    }
                }
            }
            let _ = l2_gateway::merge_quorum_certificates(
                &mut heal_qcs,
                &intent.collected_receipts,
                &intent.manifest,
                &intent.anchor_id,
                None,
                crate::services::bundle_processor::MAX_QUORUM_CERTIFICATES_PER_VOUCHER,
            );
        }

        let mut per_server_waves: Vec<Vec<(ServerEntry, SyncLockBatchRequest)>> = Vec::new();
        let empty_tail_start = intent
            .entries
            .len()
            .saturating_sub(l2_gateway::MAX_SYNC_LOCK_ENTRIES_PER_REQUEST);

        for srv in &intent.manifest.servers {
            if only_missing_servers && done_pubs.contains(&srv.lock_pub) {
                continue;
            }
            let confirmed_slots: HashSet<[u8; 32]> = intent
                .collected_receipts
                .iter()
                .filter(|r| {
                    r.kind == LockReceiptKind::FirstWrite
                        && r.lock_pub == srv.lock_pub
                        && r.manifest_revision == active_revision
                })
                .map(|r| r.slot)
                .collect();
            let start = intent
                .entries
                .iter()
                .position(|e| !confirmed_slots.contains(&e.slot))
                .unwrap_or(empty_tail_start);

            let best_collected_head = intent
                .collected_receipts
                .iter()
                .filter(|r| {
                    r.kind == LockReceiptKind::FirstWrite
                        && r.lock_pub == srv.lock_pub
                        && r.manifest_revision == active_revision
                })
                .max_by_key(|r| r.write_seq)
                .cloned();
            let best_head = match (known_head_receipts.get(&srv.lock_pub), best_collected_head) {
                (Some(a), Some(b)) => Some(if a.write_seq >= b.write_seq {
                    a.clone()
                } else {
                    b
                }),
                (Some(a), None) => Some(a.clone()),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };

            let mut srv_waves = Vec::new();
            for (wave_idx, chunk) in intent.entries[start..]
                .chunks(l2_gateway::MAX_SYNC_LOCK_ENTRIES_PER_REQUEST)
                .enumerate()
            {
                let req = l2_gateway::build_server_batch_request_with_qcs(
                    &intent.anchor_id,
                    &intent.manifest,
                    srv,
                    &intent.genesis_tickets,
                    chunk,
                    recipient_nonce,
                    if wave_idx == 0 {
                        best_head.clone()
                    } else {
                        None
                    },
                    heal_qcs
                        .iter()
                        .filter(|qc| chunk.iter().any(|e| e.slot == qc.slot))
                        .cloned()
                        .collect(),
                )?;
                srv_waves.push((srv.clone(), req));
            }
            per_server_waves.push(srv_waves);
        }

        let max_waves = per_server_waves.iter().map(Vec::len).max().unwrap_or(0);
        let mut grouped = Vec::with_capacity(max_waves);
        for wave_idx in 0..max_waves {
            let mut wave_reqs = Vec::new();
            for srv_waves in &per_server_waves {
                if let Some(pair) = srv_waves.get(wave_idx) {
                    wave_reqs.push(pair.clone());
                }
            }
            if !wave_reqs.is_empty() {
                grouped.push(wave_reqs);
            }
        }
        Ok(grouped)
    }

    /// Validates incoming committee server receipts for an unresolved `L2SendIntent`, persists
    /// receipts atomically, detects equivocation, handles `ConflictSeen` (quarantining local state),
    /// and resolves `Confirmed` strictly after all `N` committee members acknowledge (`1..=N`).
    #[allow(clippy::too_many_arguments)]
    pub fn record_intent_server_receipts(
        &mut self,
        local_id: &str,
        expected_nonce: &[u8; 32],
        receipts: &[LockReceipt],
        conflicting_entry: Option<&LockEntry>,
        pow_base_bits: u32,
        now_ms: u64,
        password: Option<&str>,
    ) -> Result<(Option<IntentTerminalResolution>, Option<EquivocationProof>), Error> {
        self.require_access_mode(crate::storage::AccessMode::ReceiveOnly, password)?;
        if *expected_nonce == [0u8; 32] {
            return Err(invalid("expected_nonce must be non-zero"));
        }
        self.with_transactional_mut(password, |wallet, identity, _, _| {
            let Some(intent_snapshot) = wallet.profile.l2_send_intents.get(local_id).cloned()
            else {
                return TransactionOutcome::Rollback(invalid("intent disappeared"));
            };
            if intent_snapshot.terminal_resolution.is_some() {
                return TransactionOutcome::Abort((intent_snapshot.terminal_resolution, None));
            }
            let committee = match intent_snapshot.manifest.committee() {
                Ok(c) => c,
                Err(e) => return TransactionOutcome::Rollback(invalid(e)),
            };
            let target_entry = match intent_snapshot.entries.last() {
                Some(e) => e.clone(),
                None => return TransactionOutcome::Rollback(invalid("intent missing LockEntry")),
            };
            let target_child_b58 = bs58::encode(target_entry.child_lock).into_string();
            let resolved_inst_opt = wallet
                .voucher_store
                .vouchers
                .get(local_id)
                .or_else(|| {
                    intent_snapshot
                        .created_change_local_id
                        .as_deref()
                        .and_then(|cid| wallet.voucher_store.vouchers.get(cid))
                })
                .or_else(|| {
                    wallet.voucher_store.vouchers.values().find(|v| {
                        v.voucher
                            .transactions
                            .last()
                            .is_some_and(|t| t.t_id == target_child_b58)
                    })
                })
                .cloned();

            let mut valid_incoming = Vec::new();
            let mut conflict_receipt: Option<LockReceipt> = None;

            for r in receipts {
                let Some(matched_entry) = intent_snapshot.entries.iter().find(|e| e.slot == r.slot)
                else {
                    return TransactionOutcome::Rollback(invalid(
                        "receipt failed strict Sync Lock verification",
                    ));
                };
                let matched_entry_hash = match matched_entry.entry_hash() {
                    Ok(h) => h,
                    Err(e) => return TransactionOutcome::Rollback(invalid(e)),
                };
                if !committee.contains(&r.lock_pub)
                    || r.bucket != derive_bucket(&intent_snapshot.anchor_id, &r.lock_pub)
                    || r.recipient_nonce != *expected_nonce
                    || r.write_seq == 0
                    || r.retain_until_quarter != intent_snapshot.manifest.retain_until_quarter
                    || r.manifest_revision != intent_snapshot.manifest.revision
                    || !r.verify_signature()
                {
                    return TransactionOutcome::Rollback(invalid(
                        "receipt failed strict Sync Lock verification",
                    ));
                }
                if r.kind == LockReceiptKind::ConflictSeen
                    || r.child_lock != matched_entry.child_lock
                    || (r.kind == LockReceiptKind::FirstWrite && r.entry_hash != matched_entry_hash)
                {
                    conflict_receipt = Some(r.clone());
                }
                valid_incoming.push(r.clone());
            }

            let mut combined = intent_snapshot.collected_receipts.clone();
            combined.extend(valid_incoming);

            if let Some(equiv_proof) = l2_gateway::detect_equivocation(&combined) {
                let observed_child = bs58::encode(&equiv_proof.receipt_b.child_lock).into_string();
                let res = IntentTerminalResolution::Conflicted {
                    resolved_at_ms: now_ms,
                    observed_child: observed_child.clone(),
                };
                if let Some(intent_mut) = wallet.profile.l2_send_intents.get_mut(local_id) {
                    intent_mut.collected_receipts = combined;
                    intent_mut.terminal_resolution = Some(res.clone());
                }
                let q_reason = format!(
                    "Sync Lock equivocation observed conflicting lock {}",
                    observed_child
                );
                if wallet.voucher_store.vouchers.contains_key(local_id) {
                    wallet.update_voucher_status(
                        local_id,
                        crate::wallet::instance::VoucherStatus::Quarantined {
                            reason: q_reason.clone(),
                        },
                    );
                }
                if let Some(inst) = &resolved_inst_opt
                    && wallet
                        .voucher_store
                        .vouchers
                        .contains_key(&inst.local_instance_id)
                    && inst.local_instance_id != local_id
                {
                    wallet.update_voucher_status(
                        &inst.local_instance_id,
                        crate::wallet::instance::VoucherStatus::Quarantined { reason: q_reason },
                    );
                }
                if let Some(change_id) = &intent_snapshot.created_change_local_id
                    && wallet.voucher_store.vouchers.contains_key(change_id)
                {
                    wallet.update_voucher_status(
                        change_id,
                        crate::wallet::instance::VoucherStatus::Quarantined {
                            reason: "Parent split branch conflicted via Sync Lock equivocation"
                                .to_string(),
                        },
                    );
                }
                return TransactionOutcome::Commit((Some(res), Some(equiv_proof)));
            }

            if let Some(conf_r) = conflict_receipt {
                let mut verified_conflict: Option<(
                    crate::models::voucher::Transaction,
                    crate::models::conflict::TransactionFingerprint,
                )> = None;
                if let Some(comp) = conflicting_entry
                    && let Some(inst) = &resolved_inst_opt
                {
                    if comp.slot != conf_r.slot
                        || comp.child_lock != conf_r.child_lock
                        || comp.entry_hash().ok() != Some(conf_r.entry_hash)
                    {
                        return TransactionOutcome::Rollback(invalid(
                            "competing LockEntry does not match ConflictSeen receipt",
                        ));
                    }
                    let Some((hop_tx, hop_ds_tag)) =
                        inst.voucher.transactions.iter().rev().find_map(|hop_tx| {
                            let ds = l2_gateway::derive_challenge_tag_bytes(hop_tx).ok()?;
                            (derive_slot(&intent_snapshot.anchor_id, &ds) == comp.slot)
                                .then(|| (hop_tx.clone(), ds))
                        })
                    else {
                        return TransactionOutcome::Rollback(invalid(
                            "competing LockEntry slot does not match voucher",
                        ));
                    };
                    let Ok(competing_fp) = l2_gateway::verify_competing_entry_and_build_fingerprint(
                        &intent_snapshot.anchor_id,
                        &hop_ds_tag,
                        comp,
                        &inst.voucher,
                        Some(&intent_snapshot.manifest.authority.creator_mig_pub),
                        pow_base_bits,
                    ) else {
                        return TransactionOutcome::Rollback(invalid(
                            "competing LockEntry failed proof verification",
                        ));
                    };
                    verified_conflict = Some((hop_tx, competing_fp));
                }
                let observed_child = bs58::encode(conf_r.child_lock).into_string();
                let res = IntentTerminalResolution::Conflicted {
                    resolved_at_ms: now_ms,
                    observed_child: observed_child.clone(),
                };
                if let Some(intent_mut) = wallet.profile.l2_send_intents.get_mut(local_id) {
                    intent_mut.collected_receipts = combined;
                    intent_mut.terminal_resolution = Some(res.clone());
                }
                let q_reason = format!(
                    "Sync Lock ConflictSeen observed competing lock {}",
                    observed_child
                );
                if wallet.voucher_store.vouchers.contains_key(local_id) {
                    wallet.update_voucher_status(
                        local_id,
                        crate::wallet::instance::VoucherStatus::Quarantined {
                            reason: q_reason.clone(),
                        },
                    );
                }
                if let Some(inst) = &resolved_inst_opt
                    && wallet
                        .voucher_store
                        .vouchers
                        .contains_key(&inst.local_instance_id)
                    && inst.local_instance_id != local_id
                {
                    wallet.update_voucher_status(
                        &inst.local_instance_id,
                        crate::wallet::instance::VoucherStatus::Quarantined { reason: q_reason },
                    );
                }
                if let Some(change_id) = &intent_snapshot.created_change_local_id
                    && wallet.voucher_store.vouchers.contains_key(change_id)
                {
                    wallet.update_voucher_status(
                        change_id,
                        crate::wallet::instance::VoucherStatus::Quarantined {
                            reason: "Parent split branch conflicted via Sync Lock ConflictSeen"
                                .to_string(),
                        },
                    );
                }
                if let Some((hop_tx, competing_fp)) = verified_conflict
                    && let Some(inst) = &resolved_inst_opt
                {
                    let local_fp =
                        match crate::services::conflict_manager::create_fingerprint_for_transaction(
                            &hop_tx,
                            &inst.voucher,
                        ) {
                            Ok(fp) => fp,
                            Err(e) => return TransactionOutcome::Rollback(e),
                        };
                    wallet.apply_l2_upstream_conflict_and_quarantine(
                        local_fp,
                        competing_fp,
                        &hop_tx,
                        &inst.voucher,
                        identity,
                    );
                }
                return TransactionOutcome::Commit((Some(res), None));
            }

            // Dedup receipts per (lock_pub, slot) for the active manifest revision only, tracking target-slot quorum.
            let active_revision = intent_snapshot.manifest.revision;
            let intent_slots: HashSet<[u8; 32]> =
                intent_snapshot.entries.iter().map(|e| e.slot).collect();
            let mut deduped: Vec<LockReceipt> = Vec::new();
            let mut seen_pub_slots = HashSet::new();
            let mut target_seen_pubs = HashSet::new();
            for r in combined {
                if r.kind == LockReceiptKind::FirstWrite
                    && r.manifest_revision == active_revision
                    && intent_slots.contains(&r.slot)
                    && seen_pub_slots.insert((r.lock_pub, r.slot))
                {
                    if r.slot == target_entry.slot {
                        target_seen_pubs.insert(r.lock_pub);
                    }
                    deduped.push(r);
                }
            }

            let terminal = if target_seen_pubs.len() == committee.members.len() {
                Some(IntentTerminalResolution::Confirmed {
                    resolved_at_ms: now_ms,
                })
            } else {
                None
            };

            let init_t_id_for_qc = resolved_inst_opt
                .as_ref()
                .and_then(|inst| inst.voucher.transactions.first())
                .map(|t| t.t_id.clone())
                .or_else(|| {
                    intent_snapshot
                        .entries
                        .first()
                        .filter(|e| e.depth == 0)
                        .map(|e| bs58::encode(e.child_lock).into_string())
                });
            if let Some(init_t_id) = init_t_id_for_qc {
                let qc_entry = wallet
                    .profile
                    .l2_quorum_certificates
                    .entry(init_t_id)
                    .or_default();
                let _ = l2_gateway::merge_quorum_certificates(
                    qc_entry,
                    &deduped,
                    &intent_snapshot.manifest,
                    &intent_snapshot.anchor_id,
                    Some(&intent_slots),
                    crate::services::bundle_processor::MAX_QUORUM_CERTIFICATES_PER_VOUCHER,
                );
            }

            if let Some(intent_mut) = wallet.profile.l2_send_intents.get_mut(local_id) {
                intent_mut.collected_receipts = deduped;
                intent_mut.terminal_resolution = terminal.clone();
            }
            TransactionOutcome::Commit((terminal, None))
        })
    }

    /// Checks and marks the intent Expired if physical root validity has passed.
    pub fn expire_intent_if_overdue(
        &mut self,
        local_id: &str,
        now_ms: u64,
        password: Option<&str>,
    ) -> Result<Option<IntentTerminalResolution>, Error> {
        self.require_access_mode(crate::storage::AccessMode::ReceiveOnly, password)?;
        self.with_transactional_mut(password, |wallet, _, _, _| {
            let Some(intent) = wallet.profile.l2_send_intents.get_mut(local_id) else {
                return TransactionOutcome::Abort(None);
            };
            if let Some(res) = &intent.terminal_resolution {
                return TransactionOutcome::Abort(Some(res.clone()));
            }
            let deadline_ms = intent
                .retention_deadline_ms()
                .unwrap_or(intent.root_valid_until_ms)
                .max(intent.root_valid_until_ms);
            if now_ms >= deadline_ms {
                let res = IntentTerminalResolution::Expired {
                    resolved_at_ms: now_ms,
                };
                intent.terminal_resolution = Some(res.clone());
                TransactionOutcome::Commit(Some(res))
            } else {
                TransactionOutcome::Abort(None)
            }
        })
    }

    /// Cleans up terminally resolved intents past `max_retain_ms`.
    pub fn cleanup_terminal_intents(
        &mut self,
        max_retain_ms: u64,
        now_ms: u64,
        password: Option<&str>,
    ) -> Result<usize, Error> {
        self.require_access_mode(crate::storage::AccessMode::ReceiveOnly, password)?;
        let needs_cleanup = self
            .get_wallet()?
            .profile
            .l2_send_intents
            .values()
            .any(|intent| {
                if let Some(res) = &intent.terminal_resolution {
                    !matches!(res, IntentTerminalResolution::Conflicted { .. })
                        && now_ms >= terminal_resolved_at(res).saturating_add(max_retain_ms)
                } else {
                    false
                }
            });
        if !needs_cleanup {
            return Ok(0);
        }
        self.with_transactional_mut(password, |wallet, _, _, _| {
            let initial_count = wallet.profile.l2_send_intents.len();
            wallet.profile.l2_send_intents.retain(|_, intent| {
                if let Some(res) = &intent.terminal_resolution {
                    matches!(res, IntentTerminalResolution::Conflicted { .. })
                        || now_ms < terminal_resolved_at(res).saturating_add(max_retain_ms)
                } else {
                    true
                }
            });
            let removed = initial_count.saturating_sub(wallet.profile.l2_send_intents.len());
            if removed == 0 {
                TransactionOutcome::Abort(0)
            } else {
                TransactionOutcome::Commit(removed)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        models::profile::PublicProfile,
        models::voucher::{NewVoucherData, ValueDefinition},
        test_utils::{ACTORS, FREETALER_STANDARD, setup_service_with_profile},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use humoco_proto::{
        AnchorAuthority, AnchorManifest, GenesisTicket, LockReceiptKind, NominatedBy,
        derive_bucket, derive_slot, encode_quarter,
    };
    use tempfile::tempdir;

    fn intent_fixture(
        dir: &std::path::Path,
    ) -> (
        AppService,
        [SigningKey; 3],
        AnchorManifest,
        HashMap<String, String>,
    ) {
        crate::set_signature_bypass(false);
        let (standard, _) = (*FREETALER_STANDARD).clone();
        let toml = std::fs::read_to_string(format!(
            "{}/voucher_standards/freetaler_v1/standard.toml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let mut standards = HashMap::new();
        standards.insert(standard.immutable.identity.uuid.clone(), toml);
        let (mut app, _) = setup_service_with_profile(dir, &ACTORS.alice, "Alice", "pw");

        let keys = [
            SigningKey::from_bytes(&[1; 32]),
            SigningKey::from_bytes(&[2; 32]),
            SigningKey::from_bytes(&[3; 32]),
        ];
        let creator_mig_sk = SigningKey::from_bytes(&[9; 32]);
        let g_mig_sk = SigningKey::from_bytes(&[10; 32]);
        let retain_q = encode_quarter(2035, 4).unwrap();
        let manifest = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![
                crate::test_utils::signed_server_entry(
                    "https://s1.example/sync.php",
                    "https://s1.example/locks",
                    &keys[0],
                    keys[0].verifying_key().to_bytes(),
                    NominatedBy::Creator,
                ),
                crate::test_utils::signed_server_entry(
                    "https://s2.example/sync.php",
                    "https://s2.example/locks",
                    &keys[1],
                    keys[1].verifying_key().to_bytes(),
                    NominatedBy::Cosigner(0),
                ),
                crate::test_utils::signed_server_entry(
                    "https://s3.example/sync.php",
                    "https://s3.example/locks",
                    &keys[2],
                    keys[2].verifying_key().to_bytes(),
                    NominatedBy::Cosigner(0),
                ),
            ],
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![g_mig_sk.verifying_key().to_bytes()],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: retain_q,
        };
        let anchor_id = manifest.rev1_anchor_id().unwrap();
        let tickets: Vec<GenesisTicket> = keys
            .iter()
            .map(|sk| {
                let mut t = GenesisTicket {
                    anchor_id,
                    retain_until_quarter: retain_q,
                    issued_at: 1_760_000_000,
                    lock_pub: sk.verifying_key().to_bytes(),
                    bound_root_slot: None,
                    sig: [0; 64],
                };
                t.sig = sk.sign(&t.digest()).to_bytes();
                t
            })
            .collect();
        app.register_l2_anchor_template(manifest.clone(), tickets, Some("pw"))
            .unwrap();
        let toml_str = standards.values().next().unwrap().clone();
        let v = app
            .create_new_voucher(
                &toml_str,
                NewVoucherData {
                    creator_profile: PublicProfile {
                        id: Some(ACTORS.alice.identity.user_id.clone()),
                        ..Default::default()
                    },
                    nominal_value: ValueDefinition {
                        amount: "100.00".into(),
                        ..Default::default()
                    },
                    validity_duration: Some("P2Y".into()),
                    layer2_anchor: Some(anchor_id),
                    non_redeemable_test_voucher: true,
                    ..Default::default()
                },
                Some("pw"),
            )
            .unwrap();
        let init = &v.transactions[0];
        let root_slot = derive_slot(
            &anchor_id,
            &crate::services::crypto::decode_bs58_fixed::<32>(&init.t_id, "id").unwrap(),
        );
        let gen_pub = crate::services::crypto::decode_bs58_fixed::<32>(
            init.sender_ephemeral_pub.as_deref().unwrap(),
            "gp",
        )
        .unwrap();
        let rms = l2_gateway::sign_root_mig_auth(&creator_mig_sk, &anchor_id, &root_slot, &gen_pub);
        app.register_l2_root_mig_sig(&init.t_id, rms, Some("pw"))
            .unwrap();
        (app, keys, manifest, standards)
    }

    fn make_receipt(
        sk: &SigningKey,
        intent: &L2SendIntent,
        kind: LockReceiptKind,
        child: [u8; 32],
        eh: [u8; 32],
        nonce: [u8; 32],
    ) -> LockReceipt {
        let entry = intent.entries.last().unwrap();
        let lock_pub = sk.verifying_key().to_bytes();
        let mut r = LockReceipt {
            kind,
            lock_pub,
            bucket: derive_bucket(&intent.anchor_id, &lock_pub),
            slot: entry.slot,
            child_lock: child,
            entry_hash: eh,
            retain_until_quarter: intent.manifest.retain_until_quarter,
            manifest_revision: intent.manifest.revision,
            write_seq: 1,
            bucket_head: [0x11; 32],
            recipient_nonce: nonce,
            sig: [0; 64],
        };
        r.sig = sk.sign(&r.digest()).to_bytes();
        r
    }

    #[test]
    fn mandatory_1_to_n_completion_and_equivocation_detection() {
        let dir = tempdir().unwrap();
        let (mut app, keys, _manifest, standards) = intent_fixture(dir.path());
        let local_id = app
            .with_wallet(|w| w.voucher_store.vouchers.keys().next().cloned())
            .unwrap()
            .unwrap();

        let _res = app
            .create_transfer_bundle_with_l2_intents(
                crate::wallet::types::MultiTransferRequest {
                    recipient_id: ACTORS.bob.identity.user_id.clone(),
                    sources: vec![crate::wallet::types::SourceTransfer {
                        local_instance_id: local_id.clone(),
                        amount_to_send: "40.00".into(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                &standards,
                None,
                Some("pw"),
                0,
            )
            .unwrap();
        let intent = app.pending_l2_send_intent(&local_id).unwrap();
        let entry = intent.entries.last().unwrap().clone();
        let eh = entry.entry_hash().unwrap();
        let now_ms = crate::services::utils::current_unix_timestamp_ms();
        let nonce1 = [0xAA; 32];

        // 2/3 receipts only (Q=2 < N=3) -> must stay unresolved until 3rd server completes!
        let r0 = make_receipt(
            &keys[0],
            &intent,
            LockReceiptKind::FirstWrite,
            entry.child_lock,
            eh,
            nonce1,
        );
        let r1 = make_receipt(
            &keys[1],
            &intent,
            LockReceiptKind::FirstWrite,
            entry.child_lock,
            eh,
            nonce1,
        );
        let (term1, eq1) = app
            .record_intent_server_receipts(
                &local_id,
                &nonce1,
                &[r0, r1],
                None,
                0,
                now_ms,
                Some("pw"),
            )
            .unwrap();
        assert!(term1.is_none());
        assert!(eq1.is_none());
        assert_eq!(app.unresolved_l2_send_intents().unwrap().len(), 1);

        // Missing server requests returns only server 2!
        let nonce2 = [0xBB; 32];
        let remaining = app
            .build_intent_committee_requests(&local_id, &nonce2, &HashMap::new(), true)
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].0.lock_pub, keys[2].verifying_key().to_bytes());

        // 3rd server completes 1..=N -> Confirmed!
        let r2 = make_receipt(
            &keys[2],
            &intent,
            LockReceiptKind::FirstWrite,
            entry.child_lock,
            eh,
            nonce2,
        );
        let (term2, eq2) = app
            .record_intent_server_receipts(
                &local_id,
                &nonce2,
                &[r2],
                None,
                0,
                now_ms + 1,
                Some("pw"),
            )
            .unwrap();
        assert!(matches!(
            term2,
            Some(IntentTerminalResolution::Confirmed { .. })
        ));
        assert!(eq2.is_none());
        assert!(app.unresolved_l2_send_intents().unwrap().is_empty());
    }

    #[test]
    fn equivocating_server_during_completion_returns_equivocation_proof() {
        let dir = tempdir().unwrap();
        let (mut app, keys, _manifest, standards) = intent_fixture(dir.path());
        let local_id = app
            .with_wallet(|w| w.voucher_store.vouchers.keys().next().cloned())
            .unwrap()
            .unwrap();
        app.create_transfer_bundle_with_l2_intents(
            crate::wallet::types::MultiTransferRequest {
                recipient_id: ACTORS.bob.identity.user_id.clone(),
                sources: vec![crate::wallet::types::SourceTransfer {
                    local_instance_id: local_id.clone(),
                    amount_to_send: "100.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some("pw"),
            0,
        )
        .unwrap();
        let intent = app.pending_l2_send_intent(&local_id).unwrap();
        let entry = intent.entries.last().unwrap().clone();
        let eh = entry.entry_hash().unwrap();
        let n1 = [0x12; 32];
        let n2 = [0x34; 32];

        let r0_good = make_receipt(
            &keys[0],
            &intent,
            LockReceiptKind::FirstWrite,
            entry.child_lock,
            eh,
            n1,
        );
        app.record_intent_server_receipts(&local_id, &n1, &[r0_good], None, 0, 100, Some("pw"))
            .unwrap();

        let r0_evil = make_receipt(
            &keys[0],
            &intent,
            LockReceiptKind::FirstWrite,
            [0xEE; 32],
            [0xFE; 32],
            n2,
        );
        let (term, eq) = app
            .record_intent_server_receipts(&local_id, &n2, &[r0_evil], None, 0, 200, Some("pw"))
            .unwrap();
        assert!(matches!(
            term,
            Some(IntentTerminalResolution::Conflicted { .. })
        ));
        let proof = eq.expect("must return EquivocationProof");
        assert_eq!(proof.verify().unwrap(), keys[0].verifying_key().to_bytes());
    }

    #[test]
    fn mixed_anchored_and_offline_bundle_stages_only_anchored_intent() {
        let dir = tempdir().unwrap();
        let (mut app, _keys, _manifest, standards) = intent_fixture(dir.path());
        let toml_str = standards.values().next().unwrap().clone();

        // Issue a second voucher WITHOUT layer2_anchor (offline N=0)
        app.create_new_voucher(
            &toml_str,
            crate::models::voucher::NewVoucherData {
                creator_profile: crate::models::profile::PublicProfile {
                    id: Some(ACTORS.alice.identity.user_id.clone()),
                    ..Default::default()
                },
                nominal_value: crate::models::voucher::ValueDefinition {
                    amount: "50.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: None,
                non_redeemable_test_voucher: true,
                ..Default::default()
            },
            Some("pw"),
        )
        .unwrap();

        let (anchored_lid, offline_lid) = app
            .with_wallet(|w| {
                let mut anchored = None;
                let mut offline = None;
                for (lid, inst) in &w.voucher_store.vouchers {
                    if inst.voucher.layer2_anchor.is_some() {
                        anchored = Some(lid.clone());
                    } else {
                        offline = Some(lid.clone());
                    }
                }
                (anchored.unwrap(), offline.unwrap())
            })
            .unwrap();

        app.create_transfer_bundle_with_l2_intents(
            crate::wallet::types::MultiTransferRequest {
                recipient_id: ACTORS.bob.identity.user_id.clone(),
                sources: vec![
                    crate::wallet::types::SourceTransfer {
                        local_instance_id: anchored_lid.clone(),
                        amount_to_send: "100.00".into(),
                    },
                    crate::wallet::types::SourceTransfer {
                        local_instance_id: offline_lid.clone(),
                        amount_to_send: "50.00".into(),
                    },
                ],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some("pw"),
            0,
        )
        .unwrap();

        assert!(app.pending_l2_send_intent(&anchored_lid).is_ok());
        match app.pending_l2_send_intent(&offline_lid) {
            Err(Error::Validation(crate::error::ValidationError::SecurityViolation(ref msg)))
                if msg == "pending intent missing" => {}
            other => panic!(
                "Expected SecurityViolation(\"pending intent missing\"), got: {:?}",
                other
            ),
        }
        assert_eq!(app.unresolved_l2_send_intents().unwrap().len(), 1);
    }

    fn setup_guarantor_signed_anchored_voucher_for_bob(
        app: &mut AppService,
        keys: &[SigningKey; 3],
        manifest: &AnchorManifest,
        standards: &HashMap<String, String>,
    ) -> (
        tempfile::TempDir,
        tempfile::TempDir,
        AppService,
        String,
        String,
    ) {
        let anchor_id = manifest.rev1_anchor_id().unwrap();

        let dir_g = tempdir().unwrap();
        let (mut app_g, _) =
            setup_service_with_profile(dir_g.path(), &ACTORS.guarantor1, "G1", "pw");
        let dir_bob = tempdir().unwrap();
        let (mut app_bob, _) = setup_service_with_profile(dir_bob.path(), &ACTORS.bob, "Bob", "pw");

        let alice_uid = app.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        let bob_uid = app_bob
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();
        let g1_uid = app_g.with_wallet(|w| w.get_user_id().to_string()).unwrap();

        let (v_init, root_mig_sig) = app
            .with_wallet(|w| {
                let v = w
                    .voucher_store
                    .vouchers
                    .values()
                    .next()
                    .unwrap()
                    .voucher
                    .clone();
                let sig = w.profile.l2_root_mig_sigs[&v.transactions[0].t_id].clone();
                (v, sig)
            })
            .unwrap();
        let init_t_id = v_init.transactions[0].t_id.clone();

        // Guarantor signs v_init and Alice attaches signature
        let guarantor_details = app_g
            .with_wallet(|w| w.profile.to_public_profile_with_id(false))
            .unwrap();
        let sig_bytes = app_g
            .create_detached_signature_response_bundle(
                &v_init,
                "guarantor",
                None,
                Some(guarantor_details),
                crate::models::secure_container::ContainerConfig::TargetDid(
                    alice_uid,
                    crate::models::secure_container::PrivacyMode::TrialDecryption,
                ),
                Some("pw"),
            )
            .unwrap();
        let updated_alice_lid = app
            .process_and_attach_signature(&sig_bytes, standards, None, Some("pw"))
            .unwrap();

        // Alice transfers full 100.00 voucher to Bob using DurableIntent so we get causal proofs + entries [0, 1]
        let transfer_res = app
            .create_transfer_bundle_with_l2_intents(
                crate::wallet::types::MultiTransferRequest {
                    recipient_id: bob_uid,
                    sources: vec![crate::wallet::types::SourceTransfer {
                        local_instance_id: updated_alice_lid.clone(),
                        amount_to_send: "100.00".into(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                standards,
                None,
                Some("pw"),
                0,
            )
            .unwrap();
        let alice_intent = app.pending_l2_send_intent(&updated_alice_lid).unwrap();
        assert_eq!(alice_intent.entries.len(), 2);

        app_bob
            .register_l2_anchor_template(
                manifest.clone(),
                app.with_wallet(|w| {
                    w.profile
                        .l2_genesis_tickets
                        .get(&hex::encode(anchor_id))
                        .cloned()
                        .unwrap()
                })
                .unwrap(),
                Some("pw"),
            )
            .unwrap();
        let root_mig_bytes = humoco_proto::types::decode_hex_fixed::<64>(&root_mig_sig).unwrap();
        app_bob
            .register_l2_root_mig_sig(&init_t_id, root_mig_bytes, Some("pw"))
            .unwrap();

        // Build valid QuorumCertificates for hop 0 (init) and hop 1 (transfer)
        let qc_nonce = [0x61; 32];
        let qcs: Vec<humoco_proto::QuorumCertificate> = alice_intent
            .entries
            .iter()
            .map(|entry| {
                let eh = entry.entry_hash().unwrap();
                let receipts = keys[..2]
                    .iter()
                    .map(|sk| {
                        let lock_pub = sk.verifying_key().to_bytes();
                        let mut r = LockReceipt {
                            kind: LockReceiptKind::FirstWrite,
                            lock_pub,
                            bucket: derive_bucket(&anchor_id, &lock_pub),
                            slot: entry.slot,
                            child_lock: entry.child_lock,
                            entry_hash: eh,
                            retain_until_quarter: manifest.retain_until_quarter,
                            manifest_revision: manifest.revision,
                            write_seq: 1,
                            bucket_head: [0x11; 32],
                            recipient_nonce: qc_nonce,
                            sig: [0; 64],
                        };
                        r.sig = sk.sign(&r.digest()).to_bytes();
                        r
                    })
                    .collect();
                humoco_proto::QuorumCertificate {
                    slot: entry.slot,
                    child_lock: entry.child_lock,
                    receipts,
                }
            })
            .collect();
        app_bob
            .record_l2_quorum_certificates(&init_t_id, qcs, Some("pw"))
            .unwrap();

        let recv = app_bob
            .receive_bundle(
                &transfer_res.bundle_bytes,
                standards,
                None,
                Some("pw"),
                false,
            )
            .unwrap();
        let bob_local_id = recv.involved_vouchers[0].clone();
        (dir_g, dir_bob, app_bob, bob_local_id, g1_uid)
    }

    #[test]
    fn partial_guarantor_claim_stages_durable_intent_and_quarantines_on_hop0_conflict() {
        let dir = tempdir().unwrap();
        let (mut app, keys, manifest, standards) = intent_fixture(dir.path());
        let toml_str = standards.values().next().unwrap().clone();
        let (_dir_g, _dir_bob, mut app_bob, bob_local_id, g1_uid) =
            setup_guarantor_signed_anchored_voucher_for_bob(&mut app, &keys, &manifest, &standards);

        // Execute partial guarantor claim (40.00 of 100.00) with DurableIntent
        let (_claim_res, claim_intent_opt) = app_bob
            .create_guarantor_claim_bundle(
                &bob_local_id,
                &g1_uid,
                "40.00",
                &toml_str,
                Some(true),
                None,
                crate::wallet::L2TransferMode::DurableIntent(0),
                Some("pw"),
            )
            .unwrap();
        let claim_intent = claim_intent_opt.expect("anchored guarantor claim must stage L2 intent");
        assert_eq!(
            claim_intent.entries.len(),
            2,
            "partial claim must cover split + claim hops"
        );
        let change_id = claim_intent
            .created_change_local_id
            .clone()
            .expect("partial guarantor claim intent must track created change local ID");

        // Spending the split change must be blocked while the partial claim L2 intent is pending!
        let blocked_err = app_bob
            .create_transfer_bundle_with_l2_intents(
                crate::wallet::types::MultiTransferRequest {
                    recipient_id: ACTORS.charlie.identity.user_id.clone(),
                    sources: vec![crate::wallet::types::SourceTransfer {
                        local_instance_id: change_id.clone(),
                        amount_to_send: "20.00".into(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                &standards,
                None,
                Some("pw"),
                0,
            )
            .unwrap_err();
        assert!(
            matches!(
                blocked_err,
                Error::Validation(crate::error::ValidationError::SecurityViolation(ref msg))
                    if msg == "Split change voucher is blocked by unresolved or conflicted parent intent"
            ),
            "Expected exact blocked split-change SecurityViolation, got: {blocked_err:?}"
        );

        // Server reports ConflictSeen on HOP 0 (split entry, entries[0].slot)!
        let split_entry = &claim_intent.entries[0];
        let nonce = [0x55; 32];
        let lock_pub = keys[0].verifying_key().to_bytes();
        let mut hop0_conflict = LockReceipt {
            kind: LockReceiptKind::ConflictSeen,
            lock_pub,
            bucket: derive_bucket(&claim_intent.anchor_id, &lock_pub),
            slot: split_entry.slot,
            child_lock: [0x99; 32],
            entry_hash: [0x88; 32],
            retain_until_quarter: claim_intent.manifest.retain_until_quarter,
            manifest_revision: claim_intent.manifest.revision,
            write_seq: 2,
            bucket_head: [0x22; 32],
            recipient_nonce: nonce,
            sig: [0; 64],
        };
        hop0_conflict.sig = keys[0].sign(&hop0_conflict.digest()).to_bytes();

        let (term, _) = app_bob
            .record_intent_server_receipts(
                &claim_intent.local_instance_id,
                &nonce,
                &[hop0_conflict],
                None,
                0,
                999,
                Some("pw"),
            )
            .unwrap();
        assert!(matches!(
            term,
            Some(IntentTerminalResolution::Conflicted { .. })
        ));

        app_bob
            .with_wallet(|w| {
                assert!(matches!(
                    w.voucher_store.vouchers[&claim_intent.local_instance_id].status,
                    crate::wallet::instance::VoucherStatus::Quarantined { .. }
                ));
                assert!(matches!(
                    w.voucher_store.vouchers[&change_id].status,
                    crate::wallet::instance::VoucherStatus::Quarantined { .. }
                ));
            })
            .unwrap();
    }

    #[test]
    fn plan03_split_change_unblocks_at_target_slot_quorum_while_intent_stays_active_for_nth_server()
    {
        let dir = tempdir().unwrap();
        let (mut app, keys, _manifest, standards) = intent_fixture(dir.path());
        let local_id = app
            .with_wallet(|w| w.voucher_store.vouchers.keys().next().cloned())
            .unwrap()
            .unwrap();

        // Split 100.00 -> send 40.00 to Bob, keeping 60.00 split-change locally.
        app.create_transfer_bundle_with_l2_intents(
            crate::wallet::types::MultiTransferRequest {
                recipient_id: ACTORS.bob.identity.user_id.clone(),
                sources: vec![crate::wallet::types::SourceTransfer {
                    local_instance_id: local_id.clone(),
                    amount_to_send: "40.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some("pw"),
            0,
        )
        .unwrap();

        let intent = app.pending_l2_send_intent(&local_id).unwrap();
        let change_id = intent
            .created_change_local_id
            .clone()
            .expect("split must populate created_change_local_id");
        assert!(!intent.has_target_slot_quorum());

        // 1/3 receipts (< threshold=2) MUST keep change blocked
        let entry = intent.entries.last().unwrap().clone();
        let eh = entry.entry_hash().unwrap();
        let nonce1 = [0x41; 32];
        let now_ms = crate::services::utils::current_unix_timestamp_ms();
        let r0 = make_receipt(
            &keys[0],
            &intent,
            LockReceiptKind::FirstWrite,
            entry.child_lock,
            eh,
            nonce1,
        );
        let (term1, eq1) = app
            .record_intent_server_receipts(&local_id, &nonce1, &[r0], None, 0, now_ms, Some("pw"))
            .unwrap();
        assert!(term1.is_none());
        assert!(eq1.is_none());
        assert!(
            !app.pending_l2_send_intent(&local_id)
                .unwrap()
                .has_target_slot_quorum()
        );

        let blocked_err = app
            .create_transfer_bundle_with_l2_intents(
                crate::wallet::types::MultiTransferRequest {
                    recipient_id: ACTORS.charlie.identity.user_id.clone(),
                    sources: vec![crate::wallet::types::SourceTransfer {
                        local_instance_id: change_id.clone(),
                        amount_to_send: "60.00".into(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                &standards,
                None,
                Some("pw"),
                0,
            )
            .unwrap_err();
        assert!(
            matches!(
                blocked_err,
                Error::Validation(crate::error::ValidationError::SecurityViolation(ref msg))
                    if msg == "Split change voucher is blocked by unresolved or conflicted parent intent"
            ),
            "Expected blocked split-change error below quorum, got: {blocked_err:?}"
        );

        // 2/3 receipts (== threshold=2) MUST unblock change spend while intent remains active for S3!
        let r1 = make_receipt(
            &keys[1],
            &intent,
            LockReceiptKind::FirstWrite,
            entry.child_lock,
            eh,
            nonce1,
        );
        let (term2, eq2) = app
            .record_intent_server_receipts(
                &local_id,
                &nonce1,
                &[r1],
                None,
                0,
                now_ms + 10,
                Some("pw"),
            )
            .unwrap();
        assert!(term2.is_none(), "2/3 must NOT terminate 1..=N intent");
        assert!(eq2.is_none());
        assert!(
            app.pending_l2_send_intent(&local_id)
                .unwrap()
                .has_target_slot_quorum()
        );
        assert_eq!(app.unresolved_l2_send_intents().unwrap().len(), 1);

        // Remaining request for S3 MUST also carry the synthesized QuorumCertificate from S1+S2
        let rem_reqs = app
            .build_intent_committee_requests(&local_id, &[0x42; 32], &HashMap::new(), true)
            .unwrap();
        assert_eq!(rem_reqs.len(), 1);
        assert_eq!(rem_reqs[0].0.lock_pub, keys[2].verifying_key().to_bytes());
        assert_eq!(rem_reqs[0].1.quorum_certificates.len(), 1);
        assert_eq!(rem_reqs[0].1.quorum_certificates[0].slot, entry.slot);

        // Spending change_id now SUCCEEDS at Q/N!
        let spend_res = app
            .create_transfer_bundle_with_l2_intents(
                crate::wallet::types::MultiTransferRequest {
                    recipient_id: ACTORS.charlie.identity.user_id.clone(),
                    sources: vec![crate::wallet::types::SourceTransfer {
                        local_instance_id: change_id,
                        amount_to_send: "60.00".into(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                &standards,
                None,
                Some("pw"),
                0,
            )
            .unwrap();
        assert!(!spend_res.bundle_bytes.is_empty());
        assert_eq!(app.unresolved_l2_send_intents().unwrap().len(), 2);
    }

    #[test]
    fn test_expire_intent_if_overdue_exact_boundary_and_idempotency() {
        let dir = tempdir().unwrap();
        let (mut app, _keys, _manifest, standards) = intent_fixture(dir.path());
        let local_id = app
            .with_wallet(|w| w.voucher_store.vouchers.keys().next().cloned())
            .unwrap()
            .unwrap();

        app.create_transfer_bundle_with_l2_intents(
            crate::wallet::types::MultiTransferRequest {
                recipient_id: ACTORS.bob.identity.user_id.clone(),
                sources: vec![crate::wallet::types::SourceTransfer {
                    local_instance_id: local_id.clone(),
                    amount_to_send: "40.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some("pw"),
            0,
        )
        .unwrap();

        let intent = app.pending_l2_send_intent(&local_id).unwrap();
        let deadline_ms = intent
            .retention_deadline_ms()
            .unwrap_or(intent.root_valid_until_ms)
            .max(intent.root_valid_until_ms);

        // Missing intent returns None
        assert_eq!(
            app.expire_intent_if_overdue("nonexistent", deadline_ms + 1000, Some("pw"))
                .unwrap(),
            None
        );

        // Strictly before deadline (deadline_ms - 1): stays pending -> None
        assert_eq!(
            app.expire_intent_if_overdue(&local_id, deadline_ms - 1, Some("pw"))
                .unwrap(),
            None
        );
        assert!(
            app.pending_l2_send_intent(&local_id)
                .unwrap()
                .terminal_resolution
                .is_none()
        );

        // Exact boundary (now_ms == deadline_ms): transitions to Expired { resolved_at_ms: deadline_ms }
        let expired = app
            .expire_intent_if_overdue(&local_id, deadline_ms, Some("pw"))
            .unwrap()
            .expect("must expire at exact deadline");
        assert_eq!(
            expired,
            IntentTerminalResolution::Expired {
                resolved_at_ms: deadline_ms,
            }
        );

        // Subsequent call preserves existing terminal resolution without mutating resolved_at_ms
        let repeat = app
            .expire_intent_if_overdue(&local_id, deadline_ms + 50_000, Some("pw"))
            .unwrap()
            .expect("already terminal intent returns stored resolution");
        assert_eq!(
            repeat,
            IntentTerminalResolution::Expired {
                resolved_at_ms: deadline_ms,
            }
        );
    }

    #[test]
    fn test_build_intent_committee_request_chunks_attaches_heal_qcs_to_later_waves() {
        let dir = tempdir().unwrap();
        let (mut app, keys, manifest, standards) = intent_fixture(dir.path());
        let local_id = app
            .with_wallet(|w| w.voucher_store.vouchers.keys().next().cloned())
            .unwrap()
            .unwrap();

        app.create_transfer_bundle_with_l2_intents(
            crate::wallet::types::MultiTransferRequest {
                recipient_id: ACTORS.bob.identity.user_id.clone(),
                sources: vec![crate::wallet::types::SourceTransfer {
                    local_instance_id: local_id.clone(),
                    amount_to_send: "40.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some("pw"),
            0,
        )
        .unwrap();

        // Extend the intent entries to 66 entries so chunking yields wave 0 (64) + wave 1 (2),
        // and place a valid QuorumCertificate specifically on entry #65 (in wave 1) from S1+S2.
        let mut wave1_slot = [0u8; 32];
        app.with_transactional_mut(Some("pw"), |wallet, _, _, _| {
            let intent = wallet.profile.l2_send_intents.get_mut(&local_id).unwrap();
            let base = intent.entries[0].clone();
            while intent.entries.len() < 66 {
                let mut e = base.clone();
                let idx = intent.entries.len() as u8;
                e.slot[0] ^= idx;
                e.slot[31] = idx;
                intent.entries.push(e);
            }
            let target = &intent.entries[65];
            wave1_slot = target.slot;
            let nonce = [0x99; 32];
            for sk in [&keys[0], &keys[1]] {
                let bucket = humoco_proto::derive_bucket(
                    &manifest.rev1_anchor_id().unwrap(),
                    sk.verifying_key().as_bytes(),
                );
                let mut r = LockReceipt {
                    kind: LockReceiptKind::FirstWrite,
                    lock_pub: sk.verifying_key().to_bytes(),
                    bucket,
                    slot: target.slot,
                    child_lock: target.child_lock,
                    entry_hash: target.entry_hash().unwrap(),
                    retain_until_quarter: manifest.retain_until_quarter,
                    manifest_revision: manifest.revision,
                    write_seq: 1,
                    bucket_head: [0x11; 32],
                    recipient_nonce: nonce,
                    sig: [0; 64],
                };
                r.sig = sk.sign(&r.digest()).to_bytes();
                intent.collected_receipts.push(r);
            }
            TransactionOutcome::Commit(())
        })
        .unwrap();

        let waves = app
            .build_intent_committee_request_chunks(&local_id, &[0x55; 32], &HashMap::new(), true)
            .unwrap();
        assert_eq!(waves.len(), 2, "66 entries must split into 2 waves");
        assert!(
            waves[0][0].1.quorum_certificates.is_empty(),
            "wave 0 must not carry wave 1 QCs"
        );
        assert_eq!(waves[1][0].1.quorum_certificates.len(), 1);
        assert_eq!(waves[1][0].1.quorum_certificates[0].slot, wave1_slot);
    }
}
