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
        self.with_transactional_mut(password, |wallet, _, _, _| {
            let result = if let Some(intent) = wallet.profile.l2_send_intents.get(local_id) {
                Ok(intent.clone())
            } else {
                let voucher = wallet
                    .get_voucher_instance(local_id)
                    .ok_or_else(|| Error::VoucherNotFound(local_id.into()))
                    .map(|instance| instance.voucher.clone());
                voucher.and_then(|v| wallet.stage_l2_send_intent(local_id, &v, pow_base_bits))
            };
            match result {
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

    /// Builds exact per-server `SyncLockBatchRequest` payloads (byte-identical `entries`) for
    /// all committee servers not yet confirmed in `intent.collected_receipts` (or all `N`).
    pub fn build_intent_committee_requests(
        &self,
        local_id: &str,
        recipient_nonce: &[u8; 32],
        known_head_receipts: &HashMap<LockPubKey, LockReceipt>,
        only_missing_servers: bool,
    ) -> Result<Vec<(ServerEntry, SyncLockBatchRequest)>, Error> {
        let intent = self.pending_l2_send_intent(local_id)?;
        let mut all_reqs = l2_gateway::build_committee_batch_requests(
            &intent.anchor_id,
            &intent.manifest,
            &intent.genesis_tickets,
            &intent.entries,
            recipient_nonce,
            known_head_receipts,
        )?;
        if only_missing_servers {
            let target_slot = intent
                .entries
                .last()
                .ok_or_else(|| invalid("intent has no LockEntry"))?
                .slot;
            let done_pubs: HashSet<LockPubKey> = intent
                .collected_receipts
                .iter()
                .filter(|r| r.kind == LockReceiptKind::FirstWrite && r.slot == target_slot)
                .map(|r| r.lock_pub)
                .collect();
            all_reqs.retain(|(srv, _)| !done_pubs.contains(&srv.lock_pub));
        }
        Ok(all_reqs)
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
        if *expected_nonce == [0u8; 32] {
            return Err(invalid("expected_nonce must be non-zero"));
        }
        self.with_transactional_mut(password, |wallet, _, _, _| {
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
            let expected_entry_hash = match target_entry.entry_hash() {
                Ok(h) => h,
                Err(e) => return TransactionOutcome::Rollback(invalid(e)),
            };

            let mut valid_incoming = Vec::new();
            let mut conflict_receipt: Option<LockReceipt> = None;

            for r in receipts {
                if !committee.contains(&r.lock_pub)
                    || r.bucket != derive_bucket(&intent_snapshot.anchor_id, &r.lock_pub)
                    || r.slot != target_entry.slot
                    || r.recipient_nonce != *expected_nonce
                    || r.write_seq == 0
                    || r.retain_until_quarter != intent_snapshot.manifest.retain_until_quarter
                    || !r.verify_signature()
                {
                    return TransactionOutcome::Rollback(invalid(
                        "receipt failed strict Sync Lock verification",
                    ));
                }
                if r.kind == LockReceiptKind::ConflictSeen
                    || r.child_lock != target_entry.child_lock
                    || (r.kind == LockReceiptKind::FirstWrite
                        && r.entry_hash != expected_entry_hash)
                {
                    conflict_receipt = Some(r.clone());
                }
                valid_incoming.push(r.clone());
            }

            let mut combined = intent_snapshot.collected_receipts.clone();
            combined.extend(valid_incoming);

            if let Some(equiv_proof) = l2_gateway::detect_equivocation(&combined) {
                let res = IntentTerminalResolution::Conflicted {
                    resolved_at_ms: now_ms,
                    observed_child: bs58::encode(&equiv_proof.receipt_b.child_lock).into_string(),
                };
                if let Some(intent_mut) = wallet.profile.l2_send_intents.get_mut(local_id) {
                    intent_mut.collected_receipts = combined;
                    intent_mut.terminal_resolution = Some(res.clone());
                }
                return TransactionOutcome::Commit((Some(res), Some(equiv_proof)));
            }

            if let Some(conf_r) = conflict_receipt {
                if let Some(comp) = conflicting_entry {
                    if let Some(inst) = wallet.voucher_store.vouchers.get(local_id).cloned()
                        && let Some(hop_tx) = inst.voucher.transactions.last()
                        && let Ok(ds_tag) = l2_gateway::derive_challenge_tag_bytes(hop_tx)
                        && derive_slot(&intent_snapshot.anchor_id, &ds_tag) == comp.slot
                        && l2_gateway::verify_competing_entry_and_build_fingerprint(
                            &intent_snapshot.anchor_id,
                            &ds_tag,
                            comp,
                            &inst.voucher,
                            Some(&intent_snapshot.manifest.authority.creator_mig_pub),
                            pow_base_bits,
                        )
                        .is_err()
                    {
                        return TransactionOutcome::Rollback(invalid(
                            "competing LockEntry failed proof verification",
                        ));
                    }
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
                if wallet.voucher_store.vouchers.contains_key(local_id) {
                    wallet.update_voucher_status(
                        local_id,
                        crate::wallet::instance::VoucherStatus::Quarantined {
                            reason: format!(
                                "Sync Lock ConflictSeen observed competing lock {}",
                                observed_child
                            ),
                        },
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
                return TransactionOutcome::Commit((Some(res), None));
            }

            // Dedup receipts per committee member for target slot.
            let mut deduped: Vec<LockReceipt> = Vec::new();
            let mut seen_pubs = HashSet::new();
            for r in combined {
                if r.kind == LockReceiptKind::FirstWrite && seen_pubs.insert(r.lock_pub) {
                    deduped.push(r);
                }
            }

            let terminal = if seen_pubs.len() == committee.members.len() {
                Some(IntentTerminalResolution::Confirmed {
                    resolved_at_ms: now_ms,
                })
            } else {
                None
            };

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
        self.with_transactional_mut(password, |wallet, _, _, _| {
            let Some(intent) = wallet.profile.l2_send_intents.get_mut(local_id) else {
                return TransactionOutcome::Abort(None);
            };
            if let Some(res) = &intent.terminal_resolution {
                return TransactionOutcome::Abort(Some(res.clone()));
            }
            if now_ms >= intent.root_valid_until_ms {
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
        let needs_cleanup = self
            .get_wallet()?
            .profile
            .l2_send_intents
            .values()
            .any(|intent| {
                if let Some(res) = &intent.terminal_resolution {
                    now_ms >= terminal_resolved_at(res).saturating_add(max_retain_ms)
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
                    now_ms < terminal_resolved_at(res).saturating_add(max_retain_ms)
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
        AnchorAuthority, AnchorManifest, GenesisTicket, LockReceiptKind, NominatedBy, ServerEntry,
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
                ServerEntry {
                    write_url: "https://s1.example/sync.php".into(),
                    read_url: "https://s1.example/locks".into(),
                    admin_pub: keys[0].verifying_key().to_bytes(),
                    lock_pub: keys[0].verifying_key().to_bytes(),
                    nominated_by: NominatedBy::Creator,
                },
                ServerEntry {
                    write_url: "https://s2.example/sync.php".into(),
                    read_url: "https://s2.example/locks".into(),
                    admin_pub: keys[1].verifying_key().to_bytes(),
                    lock_pub: keys[1].verifying_key().to_bytes(),
                    nominated_by: NominatedBy::Guarantor(0),
                },
                ServerEntry {
                    write_url: "https://s3.example/sync.php".into(),
                    read_url: "https://s3.example/locks".into(),
                    admin_pub: keys[2].verifying_key().to_bytes(),
                    lock_pub: keys[2].verifying_key().to_bytes(),
                    nominated_by: NominatedBy::Guarantor(0),
                },
            ],
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
                guarantor_mig_pubs: vec![g_mig_sk.verifying_key().to_bytes()],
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
}
