//! # src/wallet/reconciliation.rs
//!
//! Two-Tier Ingress Safety and Voucher Reconciliation logic for Sync Locks (`CORE-020`).
//!
//! - **Tier 1 (Local Rollback Guard via `WalletSeal`):** Prevents local/stale restore rollback.
//! - **Tier 2 (Static 701-byte Sync Lock Reads):** Queries `<read_url>/<YYYY-QN>/<bucket>/<file_S>.lock`
//!   for the voucher's next outgoing spend slot (`derive_slot(anchor_id, outgoing_ds_tag)`) or
//!   historical hop slots.
//!   - `ConfirmedEmpty` (quorum-covering HTTP 404 responses): No successor lock exists; safe to use.
//!   - `Entry(entry)` (HTTP 200, 701 bytes): Verifies `LockEntry` proof & AEAD payload against
//!     `(anchor_id, expected_outgoing_ds_tag, expected_holder_pub)` before transitioning to
//!     [`VoucherStatus::Archived`].

use crate::error::VoucherCoreError;
use crate::models::layer2_api::{AnchorManifest, ObservedSlotState, VoucherReconciliationResult};
use crate::models::profile::UserIdentity;
use crate::services::l2_gateway;
use crate::wallet::Wallet;
use crate::wallet::instance::VoucherStatus;
use humoco_proto::{
    crypto::{derive_bucket, derive_slot, derive_slot_file_id},
    retention::format_quarter,
};

/// Static Sync Lock read target computed offline for one voucher slot across its committee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoucherLockReadTarget {
    pub anchor_id: [u8; 32],
    pub ds_tag: [u8; 32],
    pub slot: [u8; 32],
    pub threshold: u16,
    /// Per-server static read paths relative to `read_url`: `<YYYY-QN>/<bucket_hex>/<file_S_hex>.lock`.
    pub server_paths: Vec<(humoco_proto::ServerEntry, String)>,
}

impl Wallet {
    fn find_voucher_instance_deterministic(
        &self,
        voucher_id_or_local_id: &str,
    ) -> Result<(&str, &crate::wallet::instance::VoucherInstance), VoucherCoreError> {
        if let Some((k, v)) = self
            .voucher_store
            .vouchers
            .get_key_value(voucher_id_or_local_id)
        {
            return Ok((k.as_str(), v));
        }
        let status_prio = |s: &VoucherStatus| -> u8 {
            match s {
                VoucherStatus::Active => 0,
                VoucherStatus::PendingReconciliation { .. } => 1,
                VoucherStatus::Incomplete { .. } => 2,
                VoucherStatus::Endorsed { .. } => 3,
                _ => 4,
            }
        };
        self.voucher_store
            .vouchers
            .iter()
            .filter(|(_, v)| {
                v.local_instance_id == voucher_id_or_local_id
                    || v.voucher.voucher_id == voucher_id_or_local_id
            })
            .min_by(|(ka, va), (kb, vb)| {
                status_prio(&va.status)
                    .cmp(&status_prio(&vb.status))
                    .then_with(|| ka.as_str().cmp(kb.as_str()))
            })
            .map(|(k, v)| (k.as_str(), v))
            .ok_or_else(|| VoucherCoreError::VoucherNotFound(voucher_id_or_local_id.to_string()))
    }

    /// Computes deterministic static `<YYYY-QN>/<bucket>/<file_S>.lock` targets for the voucher's
    /// next outgoing spend slot across every server in `manifest`.
    pub fn build_voucher_read_targets(
        &self,
        identity: &UserIdentity,
        voucher_id_or_local_id: &str,
        manifest: Option<&AnchorManifest>,
    ) -> Result<VoucherLockReadTarget, VoucherCoreError> {
        let (_, instance) = self.find_voucher_instance_deterministic(voucher_id_or_local_id)?;
        self.build_voucher_read_targets_for_voucher(identity, &instance.voucher, manifest)
    }

    /// Derives the outgoing Sync Lock slot `k+1` read target for a standalone `Voucher`.
    pub fn build_voucher_read_targets_for_voucher(
        &self,
        identity: &UserIdentity,
        voucher: &crate::models::voucher::Voucher,
        manifest: Option<&AnchorManifest>,
    ) -> Result<VoucherLockReadTarget, VoucherCoreError> {
        let anchor_id = voucher.layer2_anchor.ok_or_else(|| {
            VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                "offline voucher (N=0) has no Sync Lock committee".into(),
            ))
        })?;
        let owned_manifest;
        let manifest_ref = match manifest {
            Some(m) => m,
            None => {
                owned_manifest = self
                    .profile
                    .l2_anchor_manifests
                    .get(&hex::encode(anchor_id))
                    .cloned()
                    .ok_or_else(|| {
                        VoucherCoreError::Validation(
                            crate::error::ValidationError::SecurityViolation(
                                "AnchorManifest missing for voucher".into(),
                            ),
                        )
                    })?;
                &owned_manifest
            }
        };
        manifest_ref.verify_anchor_id(&anchor_id).map_err(|e| {
            VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(e.into()))
        })?;

        let last_tx = voucher
            .transactions
            .last()
            .ok_or(crate::Error::Wallet(
                crate::error::WalletError::MissingTransactions,
            ))?;
        let prev_hash =
            crate::services::crypto::get_hash(crate::services::utils::to_canonical_json(last_tx)?);
        let holder_ephem = self.rederive_secret_seed(voucher, identity)?;
        let holder_pub_bs58 = bs58::encode(holder_ephem.verifying_key().to_bytes()).into_string();
        let ds_tag_str = crate::services::crypto::get_ds_tag(&prev_hash, &holder_pub_bs58)?;
        let ds_tag = crate::services::crypto::decode_bs58_fixed::<32>(&ds_tag_str, "ds_tag")?;
        let slot = derive_slot(&anchor_id, &ds_tag);
        let quarter_dir = format_quarter(manifest_ref.retain_until_quarter).map_err(|e| {
            VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(e.into()))
        })?;

        let server_paths = manifest_ref
            .servers
            .iter()
            .map(|srv| {
                let bucket = derive_bucket(&anchor_id, &srv.lock_pub);
                let file_id = derive_slot_file_id(&slot, &srv.lock_pub);
                let rel_path = format!(
                    "{quarter_dir}/{}/{}.lock",
                    hex::encode(bucket),
                    hex::encode(file_id)
                );
                (srv.clone(), rel_path)
            })
            .collect();

        Ok(VoucherLockReadTarget {
            anchor_id,
            ds_tag,
            slot,
            threshold: u16::from(manifest_ref.threshold),
            server_paths,
        })
    }

    pub(crate) fn verify_confirmed_empty_slot(
        &self,
        voucher: &crate::models::voucher::Voucher,
        coverage: (usize, usize, u16),
        anchor_manifest: Option<&AnchorManifest>,
        allow_historical_committee: bool,
        require_full_committee: bool,
    ) -> Result<(), String> {
        let (responded_404, total_servers, threshold) = coverage;
        if require_full_committee {
            ObservedSlotState::verify_full_committee_404_coverage(
                responded_404,
                total_servers,
                threshold,
            )?;
        } else {
            ObservedSlotState::verify_quorum_404_coverage(responded_404, total_servers, threshold)?;
        }

        let Some(anchor_id) = voucher.layer2_anchor else {
            return Err("offline N=0 voucher cannot reconcile Sync Lock entry".to_string());
        };
        let anchor_hex = hex::encode(anchor_id);
        let manifest = anchor_manifest
            .or_else(|| self.profile.l2_anchor_manifests.get(&anchor_hex))
            .ok_or_else(|| {
                "missing AnchorManifest for anchored voucher ConfirmedEmpty verification"
                    .to_string()
            })?;

        if let Err(err) = manifest.verify_anchor_id(&anchor_id) {
            return Err(format!("invalid AnchorManifest for voucher anchor: {err}"));
        }

        if allow_historical_committee {
            let committees = manifest
                .verified_committees()
                .map_err(|err| format!("invalid AnchorManifest committees: {err}"))?;
            if !committees
                .iter()
                .any(|c| c.members.len() == total_servers && u16::from(c.threshold) == threshold)
            {
                return Err(format!(
                    "ConfirmedEmpty geometry ({total_servers}, threshold {threshold}) matches no verified committee in AnchorManifest"
                ));
            }
        } else if total_servers != manifest.servers.len()
            || threshold != u16::from(manifest.threshold)
        {
            return Err(format!(
                "ConfirmedEmpty geometry ({total_servers}, threshold {threshold}) does not match AnchorManifest ({}, threshold {})",
                manifest.servers.len(),
                manifest.threshold
            ));
        }

        Ok(())
    }

    /// Reconciles an individual voucher's status against an observed Sync Lock slot state
    /// read from the voucher's next outgoing spend slot.
    pub fn reconcile_voucher_state(
        &mut self,
        identity: &UserIdentity,
        voucher_id_or_local_id: &str,
        observed_slot: ObservedSlotState<'_>,
        anchor_manifest: Option<&AnchorManifest>,
        pow_base_bits: u32,
    ) -> Result<VoucherReconciliationResult, VoucherCoreError> {
        let (local_id, instance) = {
            let (k, v) = self.find_voucher_instance_deterministic(voucher_id_or_local_id)?;
            (k.to_string(), v.clone())
        };

        match observed_slot {
            ObservedSlotState::ConfirmedEmpty {
                responded_404,
                total_servers,
                threshold,
            } => {
                let require_full_committee =
                    matches!(instance.status, VoucherStatus::PendingReconciliation { .. });
                match self.verify_confirmed_empty_slot(
                    &instance.voucher,
                    (responded_404, total_servers, threshold),
                    anchor_manifest,
                    false,
                    require_full_committee,
                ) {
                    Ok(()) => {
                        if require_full_committee {
                            let next_status = if instance.voucher.is_expired(None) {
                                VoucherStatus::Expired
                            } else {
                                VoucherStatus::Active
                            };
                            self.update_voucher_status(&local_id, next_status);
                        }
                        Ok(VoucherReconciliationResult::UnspentSafe)
                    }
                    Err(reason) => Ok(VoucherReconciliationResult::Inconclusive { reason }),
                }
            }
            ObservedSlotState::Entry(entry) => {
                let lock_t_id_str = self.verify_outgoing_slot_entry(
                    identity,
                    &instance.voucher,
                    entry,
                    anchor_manifest,
                    pow_base_bits,
                )?;
                if !matches!(instance.status, VoucherStatus::Quarantined { .. }) {
                    self.update_voucher_status(&local_id, VoucherStatus::Archived);
                }
                Ok(VoucherReconciliationResult::AlreadySpent {
                    successor_t_id: lock_t_id_str,
                })
            }
        }
    }

    /// Verifies a Sync Lock `Entry` against a voucher's outgoing slot `k+1` (both Public and Stealth)
    /// and returns the encoded `child_lock` transaction identifier on success.
    pub(crate) fn verify_outgoing_slot_entry(
        &self,
        identity: &UserIdentity,
        voucher: &crate::models::voucher::Voucher,
        entry: &humoco_proto::LockEntry,
        anchor_manifest: Option<&AnchorManifest>,
        pow_base_bits: u32,
    ) -> Result<String, VoucherCoreError> {
        let anchor_id = voucher.layer2_anchor.ok_or_else(|| {
            VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                "offline N=0 voucher cannot reconcile Sync Lock entry".into(),
            ))
        })?;
        let effective_manifest = anchor_manifest.or_else(|| {
            self.profile
                .l2_anchor_manifests
                .get(&hex::encode(anchor_id))
        });
        if let Some(m) = effective_manifest {
            m.verify_anchor_id(&anchor_id).map_err(|e| {
                VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                    e.into(),
                ))
            })?;
        }
        let creator_mig_pub = effective_manifest.map(|m| m.authority.creator_mig_pub);

        let last_tx = voucher.transactions.last().ok_or(crate::Error::Wallet(
            crate::error::WalletError::MissingTransactions,
        ))?;
        let lock_t_id_str = bs58::encode(entry.child_lock).into_string();
        if lock_t_id_str == last_tx.t_id {
            return Err(VoucherCoreError::Validation(
                crate::error::ValidationError::SecurityViolation(
                    "successor lock cannot match current transaction id".into(),
                ),
            ));
        }

        let expected_l2_voucher_id = l2_gateway::extract_layer2_voucher_id(voucher)?;
        let prev_hash = crate::services::crypto::get_hash(
            crate::services::utils::to_canonical_json(last_tx)?,
        );
        let holder_ephem = self.rederive_secret_seed(voucher, identity)?;
        let holder_pub_bytes = holder_ephem.verifying_key().to_bytes();
        let expected_holder_pub = bs58::encode(holder_pub_bytes).into_string();
        let expected_outgoing_ds_tag =
            crate::services::crypto::get_ds_tag(&prev_hash, &expected_holder_pub)?;
        let expected_ds_tag_bytes = crate::services::crypto::decode_bs58_fixed::<32>(
            &expected_outgoing_ds_tag,
            "outgoing_ds_tag",
        )?;

        let expected_depth = u32::try_from(voucher.transactions.len()).map_err(|_| {
            VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                "voucher transaction chain depth overflows u32".into(),
            ))
        })?;
        if entry.depth != expected_depth {
            return Err(VoucherCoreError::Validation(
                crate::error::ValidationError::SecurityViolation(format!(
                    "reconciliation LockEntry depth {} mismatches expected spend depth {}",
                    entry.depth, expected_depth
                )),
            ));
        }
        let (expected_branch, expected_commitment_hash) =
            l2_gateway::resolve_parent_output_branch_and_commitment(last_tx, &holder_pub_bytes)?;
        if entry.output_branch != expected_branch {
            return Err(VoucherCoreError::Validation(
                crate::error::ValidationError::SecurityViolation(format!(
                    "reconciliation LockEntry output_branch {} mismatches expected {}",
                    entry.output_branch, expected_branch
                )),
            ));
        }
        l2_gateway::verify_lock_entry_proof(
            entry,
            &anchor_id,
            &expected_ds_tag_bytes,
            &expected_l2_voucher_id,
            creator_mig_pub.as_ref(),
            Some(&holder_pub_bytes),
            pow_base_bits,
            None,
            expected_commitment_hash,
        )?;
        Ok(lock_t_id_str)
    }

    /// Reconciles a historical hop (`hop_index < voucher.transactions.len()`) against an observed
    /// Sync Lock slot state from its committee. If a valid competing `child_lock` is found on
    /// that slot, quarantines affected local vouchers, records upstream double-spend proof + gossip
    /// (unless it is an own-slot collision), and returns `ConflictDetected`.
    pub fn reconcile_voucher_hop_entry(
        &mut self,
        identity: &UserIdentity,
        voucher_id_or_local_id: &str,
        hop_index: usize,
        observed_slot: ObservedSlotState<'_>,
        anchor_manifest: Option<&AnchorManifest>,
        pow_base_bits: u32,
    ) -> Result<VoucherReconciliationResult, VoucherCoreError> {
        let (local_id, instance) = {
            let (k, v) = self.find_voucher_instance_deterministic(voucher_id_or_local_id)?;
            (k.to_string(), v.clone())
        };

        let entry = match observed_slot {
            ObservedSlotState::ConfirmedEmpty {
                responded_404,
                total_servers,
                threshold,
            } => {
                return match self.verify_confirmed_empty_slot(
                    &instance.voucher,
                    (responded_404, total_servers, threshold),
                    anchor_manifest,
                    true,
                    false,
                ) {
                    Ok(()) => Ok(VoucherReconciliationResult::UnspentSafe),
                    Err(reason) => Ok(VoucherReconciliationResult::Inconclusive { reason }),
                };
            }
            ObservedSlotState::Entry(e) => e,
        };
        let anchor_id = instance.voucher.layer2_anchor.ok_or_else(|| {
            VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                "offline N=0 voucher cannot reconcile Sync Lock entry".into(),
            ))
        })?;
        let hop_tx = instance
            .voucher
            .transactions
            .get(hop_index)
            .ok_or_else(|| {
                VoucherCoreError::Validation(crate::error::ValidationError::InvalidTransaction(
                    format!("hop_index {hop_index} out of bounds"),
                ))
            })?
            .clone();
        let effective_manifest = anchor_manifest.or_else(|| {
            self.profile
                .l2_anchor_manifests
                .get(&hex::encode(anchor_id))
        });
        if let Some(m) = effective_manifest {
            m.verify_anchor_id(&anchor_id).map_err(|e| {
                VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                    e.into(),
                ))
            })?;
        }
        let creator_mig_pub = effective_manifest.map(|m| m.authority.creator_mig_pub);

        let expected_l2_voucher_id = l2_gateway::extract_layer2_voucher_id(&instance.voucher)?;
        let ds_tag_bytes = l2_gateway::derive_challenge_tag_bytes(&hop_tx)?;
        let expected_sender = hop_tx
            .sender_ephemeral_pub
            .as_deref()
            .map(|s| crate::services::crypto::decode_bs58_fixed::<32>(s, "sender_pubkey"))
            .transpose()?;
        let genesis_del = instance
            .voucher
            .transactions
            .first()
            .and_then(|t| t.deletable_at.as_deref());

        let expected_depth = u32::try_from(hop_index).map_err(|_| {
            VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                "hop_index overflows u32".into(),
            ))
        })?;
        if entry.depth != expected_depth {
            return Err(VoucherCoreError::Validation(
                crate::error::ValidationError::SecurityViolation(format!(
                    "reconciled hop LockEntry depth {} mismatches hop_index {}",
                    entry.depth, expected_depth
                )),
            ));
        }

        let expected_commitment_hash = if hop_index == 0 {
            None
        } else {
            let parent = instance
                .voucher
                .transactions
                .get(hop_index - 1)
                .ok_or_else(|| {
                    VoucherCoreError::Validation(crate::error::ValidationError::InvalidTransaction(
                        format!("missing parent transaction at hop_index {}", hop_index - 1),
                    ))
                })?;
            let sender_bytes = expected_sender.ok_or_else(|| {
                VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                    "spend hop missing sender_ephemeral_pub".into(),
                ))
            })?;
            let (expected_branch, commit_opt) =
                l2_gateway::resolve_parent_output_branch_and_commitment(parent, &sender_bytes)?;
            if entry.output_branch != expected_branch {
                return Err(VoucherCoreError::Validation(
                    crate::error::ValidationError::SecurityViolation(format!(
                        "reconciled hop LockEntry output_branch {} mismatches expected {}",
                        entry.output_branch, expected_branch
                    )),
                ));
            }
            commit_opt
        };

        l2_gateway::verify_lock_entry_proof(
            entry,
            &anchor_id,
            &ds_tag_bytes,
            &expected_l2_voucher_id,
            creator_mig_pub.as_ref(),
            expected_sender.as_ref(),
            pow_base_bits,
            genesis_del,
            expected_commitment_hash,
        )?;

        let local_hop_t_id =
            crate::services::crypto::decode_bs58_fixed::<32>(&hop_tx.t_id, "hop_tx.t_id")?;
        if entry.child_lock != local_hop_t_id {
            let competing_fp = l2_gateway::verify_competing_entry_and_build_fingerprint(
                &anchor_id,
                &ds_tag_bytes,
                entry,
                &instance.voucher,
                creator_mig_pub.as_ref(),
                pow_base_bits,
            )?;
            let local_fp = crate::services::conflict_manager::create_fingerprint_for_transaction(
                &hop_tx,
                &instance.voucher,
            )?;
            self.apply_l2_upstream_conflict_and_quarantine(
                local_fp,
                competing_fp,
                &hop_tx,
                &instance.voucher,
                identity,
            );
            if !matches!(
                self.voucher_store
                    .vouchers
                    .get(&local_id)
                    .map(|v| &v.status),
                Some(VoucherStatus::Quarantined { .. })
            ) {
                self.update_voucher_status(
                    &local_id,
                    VoucherStatus::Quarantined {
                        reason: format!(
                            "Upstream double-spend detected via Sync Lock entry at hop {hop_index}"
                        ),
                    },
                );
            }
            Ok(VoucherReconciliationResult::ConflictDetected {
                conflicting_entry: entry.clone(),
            })
        } else {
            Ok(VoucherReconciliationResult::UnspentSafe)
        }
    }
}
