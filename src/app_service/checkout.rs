//! Backend-owned recipient challenges and atomic L1/purchase completion via Sync Locks.
use super::{AppService, TransactionOutcome};
use crate::{
    Error,
    models::layer2_api::{
        AnchorManifest, CheckoutReleaseVerdict, DurablePurchaseBinding, L2ProcessingOutcome,
        LockEntry, LockPubKey, LockReceipt, ServerEntry, SyncLockBatchRequest,
    },
    services::{bundle_processor, l2_gateway, voucher_validation::StandardRegistry},
};
use humoco_proto::{derive_slot, retention_covers};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const MAX_ACTIVE_CHECKOUT_PURCHASES: usize = 256;
const CHECKOUT_CHALLENGE_TTL_MS: u64 = 30_000;

/// Single wave of per-server `SyncLockBatchRequest` payloads (each bounded to `<= 64` entries).
pub type CheckoutRequestWave = Vec<(ServerEntry, SyncLockBatchRequest)>;

/// Authoritative recipient-owned Sync Lock challenge context (`CORE-020`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckoutChallengeContext {
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub anchor_id: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub target_slot: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub target_child_lock: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub recipient_nonce: [u8; 32],
    pub init_deletable_at_ms: u64,
    pub manifest: AnchorManifest,
    pub root_valid_until_ms: u64,
}

/// Private purchase binding. Never accepted from a proof or IPC outcome string.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CheckoutPurchase {
    pub bundle_hash: [u8; 32],
    pub context: CheckoutChallengeContext,
    pub expires_at_ms: u64,
    pub completed: bool,
    pub imported_local_instance_id: Option<String>,
}

/// Stable purchase identity lets a PoS distinguish idempotent completion from a
/// new release event. Only an installed wallet commit can produce this result.
#[derive(Debug)]
pub struct CheckoutCompletion {
    pub purchase_id: String,
    pub newly_committed: bool,
    pub verdict: CheckoutReleaseVerdict,
}

fn invalid(reason: &str) -> Error {
    Error::Validation(crate::error::ValidationError::SecurityViolation(
        reason.into(),
    ))
}

fn generate_recipient_nonce(previous: Option<[u8; 32]>) -> Result<[u8; 32], Error> {
    loop {
        let mut nonce = [0; 32];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| invalid("challenge entropy unavailable"))?;
        if nonce != [0; 32] && previous != Some(nonce) {
            return Ok(nonce);
        }
    }
}

fn completed_checkout_completion(purchase_id: &str) -> CheckoutCompletion {
    CheckoutCompletion {
        purchase_id: purchase_id.into(),
        newly_committed: false,
        verdict: CheckoutReleaseVerdict::new(
            L2ProcessingOutcome::Confirmed {
                quorum_certificates: Vec::new(),
            },
            false,
        )
        .with_durable_purchase_binding(DurablePurchaseBinding::backend_verified()),
    }
}

impl AppService {
    /// Checks if a purchase ID has already been completed with the specified bundle.
    pub fn is_checkout_purchase_completed(
        &self,
        purchase_id: &str,
        bundle_data: &[u8],
    ) -> Result<bool, Error> {
        let bundle_hash = *blake3::hash(bundle_data).as_bytes();
        self.with_wallet(|wallet| {
            if let Some(purchase) = wallet.profile.l2_checkout_purchases.get(purchase_id) {
                if purchase.bundle_hash != bundle_hash {
                    return Err(invalid("purchase ID already binds another bundle"));
                }
                Ok(purchase.completed)
            } else {
                Ok(false)
            }
        })?
    }

    /// Evaluates replay of an already completed purchase without network dependency.
    pub fn replay_checkout_purchase(
        &self,
        purchase_id: &str,
        bundle_data: &[u8],
    ) -> Result<Option<CheckoutCompletion>, Error> {
        let bundle_hash = *blake3::hash(bundle_data).as_bytes();
        self.with_unlocked_ref(|wallet, identity, storage| {
            if let Some(record) =
                storage.load_seal(&crate::storage::AuthMethod::RecoveryIdentity(identity))?
                && let Some(reason) = &record.lock_reason
            {
                match reason {
                    crate::models::seal::SealLockReason::SupersededByHandover {
                        target_epoch,
                        ..
                    } => {
                        return Err(crate::Error::WalletSupersededByHandover {
                            target_epoch: *target_epoch,
                            is_seed_recovery: false,
                        });
                    }
                    crate::models::seal::SealLockReason::ConcurrentCloneDetected { .. } => {
                        return Err(crate::Error::WalletConcurrentCloneDetected);
                    }
                    crate::models::seal::SealLockReason::ForkDetected => {
                        return Err(crate::Error::WalletLockedDueToFork);
                    }
                }
            }
            if let Some(purchase) = wallet.profile.l2_checkout_purchases.get(purchase_id) {
                if purchase.bundle_hash != bundle_hash {
                    return Err(invalid("purchase ID already binds another bundle"));
                }
                if purchase.completed {
                    if let Some(ref local_id) = purchase.imported_local_instance_id
                        && let Some(instance) = wallet.voucher_store.vouchers.get(local_id)
                        && matches!(
                            instance.status,
                            crate::wallet::instance::VoucherStatus::Quarantined { .. }
                        )
                    {
                        return Err(invalid("imported purchase voucher was quarantined"));
                    }
                    return Ok(Some(completed_checkout_completion(purchase_id)));
                }
            }
            Ok(None)
        })
    }

    /// Creates and durably installs one unpredictable recipient challenge bound to
    /// the exact encrypted L1 bundle, its `AnchorManifest`, and purchase ID.
    pub fn begin_checkout_purchase(
        &mut self,
        purchase_id: &str,
        bundle_data: &[u8],
        now_ms: u64,
        password: Option<&str>,
    ) -> Result<CheckoutChallengeContext, Error> {
        self.require_access_mode(crate::storage::AccessMode::ReceiveOnly, password)?;
        if purchase_id.is_empty()
            || purchase_id.len() > 128
            || bundle_data.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES
        {
            return Err(invalid("invalid purchase bounds"));
        }
        let bundle_hash = *blake3::hash(bundle_data).as_bytes();
        self.with_transactional_mut(password, |wallet, identity, _, _| {
            let mut pruned = false;
            let mut mutated = false;
            let result = (|| {
                if let Some(purchase) = wallet
                    .profile
                    .l2_checkout_purchases
                    .get(purchase_id)
                    .cloned()
                {
                    if purchase.bundle_hash != bundle_hash {
                        return Err(invalid("purchase ID already binds another bundle"));
                    }
                    if purchase.completed {
                        return Ok(purchase.context.clone());
                    }
                    let anchor_hex = hex::encode(purchase.context.anchor_id);
                    let cached_higher = wallet
                        .profile
                        .l2_anchor_manifests
                        .get(&anchor_hex)
                        .filter(|m| {
                            m.revision > purchase.context.manifest.revision
                                && m.verify_anchor_id(&purchase.context.anchor_id).is_ok()
                        })
                        .cloned();

                    if now_ms < purchase.expires_at_ms
                        && now_ms < purchase.context.root_valid_until_ms
                    {
                        if let Some(newer) = cached_higher {
                            let stored = wallet
                                .profile
                                .l2_checkout_purchases
                                .get_mut(purchase_id)
                                .ok_or_else(|| invalid("purchase disappeared"))?;
                            stored.context.manifest = newer;
                            mutated = true;
                            return Ok(stored.context.clone());
                        }
                        return Ok(purchase.context.clone());
                    }
                    if now_ms >= purchase.context.root_valid_until_ms {
                        return Err(invalid("purchase root expired"));
                    }
                    let nonce = generate_recipient_nonce(Some(purchase.context.recipient_nonce))?;
                    let expires_at_ms = now_ms
                        .saturating_add(CHECKOUT_CHALLENGE_TTL_MS)
                        .min(purchase.context.root_valid_until_ms);
                    let mut context = purchase.context;
                    context.recipient_nonce = nonce;
                    if let Some(newer) = cached_higher {
                        context.manifest = newer;
                    }
                    let stored = wallet
                        .profile
                        .l2_checkout_purchases
                        .get_mut(purchase_id)
                        .ok_or_else(|| invalid("purchase disappeared"))?;
                    stored.context = context.clone();
                    stored.expires_at_ms = expires_at_ms;
                    mutated = true;
                    return Ok(context);
                }
                pruned = wallet.profile.prune_expired_checkout_purchases(now_ms);
                if wallet.profile.active_checkout_purchase_count(now_ms)
                    >= MAX_ACTIVE_CHECKOUT_PURCHASES
                {
                    return Err(invalid("purchase capacity exhausted"));
                }
                let bundle = bundle_processor::open_and_verify_bundle(identity, bundle_data)?;
                if bundle.recipient_id != identity.user_id || bundle.vouchers.len() != 1 {
                    return Err(invalid(
                        "automatic checkout requires one voucher addressed to this recipient",
                    ));
                }
                let voucher = &bundle.vouchers[0];
                let anchor_id = voucher.layer2_anchor.ok_or_else(|| {
                    invalid("offline voucher (N=0) cannot use automatic online checkout")
                })?;
                let anchor_hex = hex::encode(anchor_id);
                let cached_manifest = wallet
                    .profile
                    .l2_anchor_manifests
                    .get(&anchor_hex)
                    .filter(|m| m.verify_anchor_id(&anchor_id).is_ok())
                    .cloned();
                let sidecar_manifest = bundle.anchor_manifest_for(&anchor_id).cloned();
                let (manifest, manifest_to_cache) = match (sidecar_manifest, cached_manifest) {
                    (Some(sidecar), Some(cached)) => {
                        if sidecar.revision > cached.revision {
                            let staged = Some((anchor_hex.clone(), sidecar.clone()));
                            (sidecar, staged)
                        } else {
                            (cached, None)
                        }
                    }
                    (Some(sidecar), None) => {
                        let staged = Some((anchor_hex.clone(), sidecar.clone()));
                        (sidecar, staged)
                    }
                    (None, Some(cached)) => (cached, None),
                    (None, None) => {
                        return Err(invalid("bundle missing AnchorManifest sidecar"));
                    }
                };

                let init = voucher
                    .transactions
                    .first()
                    .ok_or_else(|| invalid("purchase root missing"))?;
                let last = voucher
                    .transactions
                    .last()
                    .ok_or_else(|| invalid("purchase transaction missing"))?;
                let init_del_str = init
                    .deletable_at
                    .as_deref()
                    .ok_or_else(|| invalid("init transaction missing deletable_at"))?;
                let init_deletable_at_ms =
                    crate::services::utils::parse_timestamp_ms(init_del_str)?;
                if !retention_covers(init_deletable_at_ms, manifest.retain_until_quarter) {
                    return Err(invalid(
                        "manifest retain_until_quarter does not cover init.deletable_at",
                    ));
                }

                // Validate all carried CausalOutputProofs against L1.
                for tx in &voucher.transactions {
                    let proof = bundle
                        .causal_outputs
                        .get(&tx.t_id)
                        .ok_or_else(|| invalid("bundle missing CausalOutputProof for hop"))?;
                    crate::services::l2_causality::validate_output_proof(voucher, tx, proof)?;
                }

                // Validate any carried QuorumCertificates (0..m) against verified historical committees.
                let historical_committees = manifest.verified_committees().map_err(invalid)?;
                for qc in &bundle.quorum_certificates {
                    if !historical_committees.iter().any(|committee| {
                        qc.verify_with_anchor(committee, &anchor_id, manifest.retain_until_quarter)
                            .is_ok()
                    }) {
                        return Err(invalid(
                            "QuorumCertificate invalid for all verified historical committees",
                        ));
                    }
                }

                let target_ds_tag = l2_gateway::derive_challenge_tag_bytes(last)?;
                let target_slot = derive_slot(&anchor_id, &target_ds_tag);
                let target_child_lock =
                    crate::services::crypto::decode_bs58_fixed::<32>(&last.t_id, "last.t_id")?;
                let root_valid_until_ms =
                    crate::services::utils::parse_timestamp_ms(&voucher.valid_until)?;
                if root_valid_until_ms <= now_ms {
                    return Err(invalid("purchase root expired"));
                }

                let nonce = generate_recipient_nonce(None)?;
                let context = CheckoutChallengeContext {
                    anchor_id,
                    target_slot,
                    target_child_lock,
                    recipient_nonce: nonce,
                    init_deletable_at_ms,
                    manifest,
                    root_valid_until_ms,
                };
                if let Some((anchor_key, validated_manifest)) = manifest_to_cache {
                    wallet
                        .profile
                        .l2_anchor_manifests
                        .insert(anchor_key, validated_manifest);
                }
                wallet.profile.l2_checkout_purchases.insert(
                    purchase_id.into(),
                    CheckoutPurchase {
                        bundle_hash,
                        context: context.clone(),
                        expires_at_ms: now_ms
                            .saturating_add(CHECKOUT_CHALLENGE_TTL_MS)
                            .min(root_valid_until_ms),
                        completed: false,
                        imported_local_instance_id: None,
                    },
                );
                mutated = true;
                Ok(context)
            })();
            match result {
                Ok(context) if mutated || pruned => TransactionOutcome::Commit(context),
                Ok(context) => TransactionOutcome::Abort(context),
                Err(error) if pruned => TransactionOutcome::CommitAndReturnError(error),
                Err(error) => TransactionOutcome::Rollback(error),
            }
        })
    }

    fn prepare_checkout_entries(
        &mut self,
        purchase_id: &str,
        bundle_data: &[u8],
        pow_base_bits: u32,
        now_ms: u64,
        password: Option<&str>,
    ) -> Result<
        (
            CheckoutChallengeContext,
            Vec<humoco_proto::GenesisTicket>,
            Vec<humoco_proto::LockEntry>,
        ),
        Error,
    > {
        self.require_access_mode(crate::storage::AccessMode::ReceiveOnly, password)?;
        let context = self.begin_checkout_purchase(purchase_id, bundle_data, now_ms, password)?;
        let bundle = self.with_unlocked_ref(|_wallet, identity, _storage| {
            bundle_processor::open_and_verify_bundle(identity, bundle_data)
        })?;
        if bundle.vouchers.len() != 1 {
            return Err(invalid(
                "automatic checkout requires one voucher addressed to this recipient",
            ));
        }
        let voucher = &bundle.vouchers[0];
        let first_unconfirmed = l2_gateway::first_unconfirmed_hop_index(
            voucher,
            &context.manifest,
            &bundle.quorum_certificates,
        )?;
        let batch_start = first_unconfirmed.min(voucher.transactions.len().saturating_sub(1));
        let init_mig_sig = voucher
            .transactions
            .first()
            .and_then(|init| bundle.root_mig_sig_for(&init.t_id));
        let entries = l2_gateway::build_voucher_lock_batch(
            voucher,
            batch_start,
            &bundle.causal_outputs,
            if batch_start == 0 { init_mig_sig } else { None },
            pow_base_bits,
        )?;
        Ok((context, bundle.genesis_tickets, entries))
    }

    /// Prepares per-server `SyncLockBatchRequest` payloads (Leap-Lock `m..=k` from the first
    /// hop without a verified QC) bound to the durable `CheckoutChallengeContext`.
    pub fn prepare_checkout_requests(
        &mut self,
        purchase_id: &str,
        bundle_data: &[u8],
        pow_base_bits: u32,
        now_ms: u64,
        known_head_receipts: &HashMap<LockPubKey, LockReceipt>,
        password: Option<&str>,
    ) -> Result<
        (
            CheckoutChallengeContext,
            Vec<(ServerEntry, SyncLockBatchRequest)>,
        ),
        Error,
    > {
        let (context, genesis_tickets, entries) = self.prepare_checkout_entries(
            purchase_id,
            bundle_data,
            pow_base_bits,
            now_ms,
            password,
        )?;
        let requests = l2_gateway::build_committee_batch_requests(
            &context.anchor_id,
            &context.manifest,
            &genesis_tickets,
            &entries,
            &context.recipient_nonce,
            known_head_receipts,
        )?;
        Ok((context, requests))
    }

    /// Prepares sequential `<= 64`-entry `SyncLockBatchRequest` waves per server for deep offline
    /// chains exceeding one single HTTP batch packet (`SPEC.md` §6.6).
    pub fn prepare_checkout_request_chunks(
        &mut self,
        purchase_id: &str,
        bundle_data: &[u8],
        pow_base_bits: u32,
        now_ms: u64,
        known_head_receipts: &HashMap<LockPubKey, LockReceipt>,
        password: Option<&str>,
    ) -> Result<(CheckoutChallengeContext, Vec<CheckoutRequestWave>), Error> {
        let (context, genesis_tickets, entries) = self.prepare_checkout_entries(
            purchase_id,
            bundle_data,
            pow_base_bits,
            now_ms,
            password,
        )?;
        let waves = l2_gateway::build_chunked_committee_batch_requests(
            &context.anchor_id,
            &context.manifest,
            &genesis_tickets,
            &entries,
            &context.recipient_nonce,
            known_head_receipts,
        )?;
        Ok((context, waves))
    }

    /// Evaluates committee receipts under the Green-Rule and retention policy (`evaluate_checkout_with_policy`),
    /// then imports the L1 voucher and marks the purchase complete in ONE atomic transaction (Z01/Z08).
    #[allow(clippy::too_many_arguments)]
    pub fn complete_checkout_purchase(
        &mut self,
        purchase_id: &str,
        bundle_data: &[u8],
        receipts: &[LockReceipt],
        base_trusted_servers: &[LockPubKey],
        independently_pinned_creator_keys: &[LockPubKey],
        standards: &HashMap<String, String>,
        now_ms: u64,
        password: Option<&str>,
    ) -> Result<CheckoutCompletion, Error> {
        self.complete_checkout_purchase_with_companions(
            purchase_id,
            bundle_data,
            receipts,
            base_trusted_servers,
            independently_pinned_creator_keys,
            standards,
            now_ms,
            false,
            password,
            |_, _| Ok(Vec::new()),
        )
    }

    /// Evaluates committee receipts under the Green-Rule and retention policy (`evaluate_checkout_with_policy`),
    /// then atomically commits the L1 voucher import, purchase completion, quorum certificates, and
    /// host-supplied companion encrypted blobs (e.g., `transaction_history`) in ONE undo-journaled transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_checkout_purchase_with_companions<F>(
        &mut self,
        purchase_id: &str,
        bundle_data: &[u8],
        receipts: &[LockReceipt],
        base_trusted_servers: &[LockPubKey],
        independently_pinned_creator_keys: &[LockPubKey],
        standards: &HashMap<String, String>,
        now_ms: u64,
        force_accept_tolerance_bundle: bool,
        password: Option<&str>,
        build_companions: F,
    ) -> Result<CheckoutCompletion, Error>
    where
        F: FnOnce(
            &crate::wallet::ProcessBundleResult,
            &crate::wallet::Wallet,
        ) -> Result<Vec<(String, Vec<u8>)>, Error>,
    {
        self.require_access_mode(crate::storage::AccessMode::ReceiveOnly, password)?;
        if bundle_data.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES {
            return Err(invalid("purchase bundle too large"));
        }
        let hash = *blake3::hash(bundle_data).as_bytes();
        let registry = StandardRegistry::from_toml_map(standards)?;
        let bundle = self.with_unlocked_ref(|_wallet, identity, _storage| {
            bundle_processor::open_and_verify_bundle(identity, bundle_data)
        })?;
        if bundle.vouchers.len() != 1 {
            return Err(invalid("automatic checkout requires one voucher"));
        }
        let voucher_for_eval = bundle.vouchers[0].clone();

        let (newly_committed, confirmed_outcome) =
            self.with_transactional_mut(password, |wallet, identity, storage, auth| {
                let (epoch_start_time, epoch) = match storage.load_seal(auth) {
                    Ok(Some(r)) => (Some(r.seal.payload.epoch_start_time), r.seal.payload.epoch),
                    Ok(None) => (None, 0),
                    Err(e) => return TransactionOutcome::Rollback(e.into()),
                };
                let purchase = match wallet.profile.l2_checkout_purchases.get(purchase_id) {
                    Some(p) => p.clone(),
                    None => {
                        return TransactionOutcome::Rollback(invalid("purchase challenge missing"));
                    }
                };
                if purchase.bundle_hash != hash {
                    return TransactionOutcome::Rollback(invalid("purchase bundle mismatch"));
                }
                if purchase.completed {
                    if let Some(ref local_id) = purchase.imported_local_instance_id
                        && let Some(instance) = wallet.voucher_store.vouchers.get(local_id)
                        && matches!(
                            instance.status,
                            crate::wallet::instance::VoucherStatus::Quarantined { .. }
                        )
                    {
                        return TransactionOutcome::Rollback(invalid(
                            "imported purchase voucher was quarantined",
                        ));
                    }
                    return TransactionOutcome::Abort((
                        false,
                        L2ProcessingOutcome::Confirmed {
                            quorum_certificates: Vec::new(),
                        },
                    ));
                }
                if now_ms >= purchase.expires_at_ms
                    || now_ms >= purchase.context.root_valid_until_ms
                {
                    return TransactionOutcome::Rollback(invalid("purchase challenge expired"));
                }

                let eval_outcome = l2_gateway::evaluate_bundle_checkout(
                    &voucher_for_eval,
                    &purchase.context.manifest,
                    &purchase.context.target_slot,
                    &purchase.context.target_child_lock,
                    &purchase.context.recipient_nonce,
                    receipts,
                    &identity.user_id,
                    base_trusted_servers,
                    independently_pinned_creator_keys,
                );
                let new_qcs = match &eval_outcome {
                    L2ProcessingOutcome::Confirmed {
                        quorum_certificates,
                    } => quorum_certificates.clone(),
                    L2ProcessingOutcome::Yellow { reason }
                    | L2ProcessingOutcome::Quarantined { reason } => {
                        return TransactionOutcome::Rollback(invalid(reason));
                    }
                    L2ProcessingOutcome::OfflineOnly => {
                        return TransactionOutcome::Rollback(invalid(
                            "offline voucher cannot complete online checkout",
                        ));
                    }
                };

                let outcome = match wallet.process_bundle_with_registry_inner(
                    identity,
                    bundle_data,
                    None,
                    &registry,
                    epoch_start_time.as_deref(),
                    epoch,
                    force_accept_tolerance_bundle,
                ) {
                    Ok(o) => o,
                    Err(e) => return TransactionOutcome::Rollback(e),
                };
                if outcome.involved_vouchers.len() != 1 {
                    return TransactionOutcome::Rollback(invalid(
                        "purchase did not import exactly one voucher",
                    ));
                }
                if !outcome.check_result.verifiable_conflicts.is_empty()
                    || !outcome.check_result.unverifiable_warnings.is_empty()
                {
                    return TransactionOutcome::Rollback(invalid(
                        "imported purchase bundle has conflicts or warnings",
                    ));
                }
                let imported_id = &outcome.involved_vouchers[0];
                let Some(voucher_instance) = wallet.voucher_store.vouchers.get(imported_id) else {
                    return TransactionOutcome::Rollback(invalid(
                        "imported purchase voucher missing from store",
                    ));
                };
                let is_valid_terminal_archive = voucher_instance.status
                    == crate::wallet::instance::VoucherStatus::Archived
                    && voucher_instance
                        .voucher
                        .transactions
                        .last()
                        .is_some_and(|tx| tx.t_type == "redeem" || tx.t_type == "claim");
                if voucher_instance.status != crate::wallet::instance::VoucherStatus::Active
                    && !is_valid_terminal_archive
                {
                    return TransactionOutcome::Rollback(invalid(
                        "imported purchase voucher is not active",
                    ));
                }
                if let Some(init) = voucher_instance.voucher.transactions.first() {
                    let entry = wallet
                        .profile
                        .l2_quorum_certificates
                        .entry(init.t_id.clone())
                        .or_default();
                    for qc in new_qcs {
                        if !entry
                            .iter()
                            .any(|e| e.slot == qc.slot && e.child_lock == qc.child_lock)
                        {
                            if entry.len()
                                >= crate::services::bundle_processor::MAX_QUORUM_CERTIFICATES_PER_VOUCHER
                            {
                                return TransactionOutcome::Rollback(invalid(
                                    "quorum certificate capacity exceeded",
                                ));
                            }
                            entry.push(qc);
                        }
                    }
                }

                if !wallet.profile.mark_checkout_purchase_completed(purchase_id) {
                    return TransactionOutcome::Rollback(invalid("purchase disappeared"));
                }
                if let Some(purchase_mut) =
                    wallet.profile.l2_checkout_purchases.get_mut(purchase_id)
                {
                    purchase_mut.imported_local_instance_id = Some(imported_id.clone());
                }

                match build_companions(&outcome, wallet) {
                    Ok(companions) if companions.is_empty() => {
                        TransactionOutcome::Commit((true, eval_outcome))
                    }
                    Ok(companions) => TransactionOutcome::CommitWithCompanionBlobs(
                        (true, eval_outcome),
                        companions,
                    ),
                    Err(e) => TransactionOutcome::Rollback(e),
                }
            })?;

        Ok(CheckoutCompletion {
            purchase_id: purchase_id.into(),
            newly_committed,
            verdict: CheckoutReleaseVerdict::new(confirmed_outcome, false)
                .with_durable_purchase_binding(DurablePurchaseBinding::backend_verified()),
        })
    }

    /// Verifies and durably records an upstream double-spend conflict (`ConflictSeen` competing
    /// 605B `LockEntry`), quarantining affected local vouchers and attempting SST V4 identity extraction.
    pub fn record_checkout_upstream_conflict(
        &mut self,
        bundle_data: &[u8],
        conflicting_entry: &LockEntry,
        pow_base_bits: u32,
        password: Option<&str>,
    ) -> Result<bool, Error> {
        self.require_access_mode(crate::storage::AccessMode::ReceiveOnly, password)?;
        let bundle = self.with_unlocked_ref(|_wallet, identity, _storage| {
            bundle_processor::open_and_verify_bundle(identity, bundle_data)
        })?;
        self.with_transactional_mut(password, move |wallet, identity, _, _| {
            match wallet.verify_and_apply_competing_l2_entry_on_bundle(
                identity,
                &bundle,
                conflicting_entry,
                pow_base_bits,
            ) {
                Ok(true) => TransactionOutcome::Commit(true),
                Ok(false) => TransactionOutcome::Abort(false),
                Err(e) => TransactionOutcome::Rollback(e),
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
        storage::AuthMethod,
        test_utils::{ACTORS, FREETALER_STANDARD, setup_service_with_profile},
    };
    use ed25519_dalek::{Signer, SigningKey};
    use humoco_proto::{
        AnchorAuthority, AnchorManifest, GenesisTicket, LockReceiptKind, NominatedBy, ServerEntry,
        derive_slot, encode_quarter,
    };
    use tempfile::tempdir;

    struct CheckoutFixture {
        _dir: tempfile::TempDir,
        sender: AppService,
        receiver: AppService,
        sender_id: String,
        receiver_id: String,
        sender_pw: &'static str,
        receiver_pw: &'static str,
        standards: HashMap<String, String>,
        standard: crate::models::voucher_standard_definition::VoucherStandardDefinition,
        standard_hash: String,
        manifest: AnchorManifest,
        anchor_id: [u8; 32],
        creator_mig_sk: SigningKey,
        server_keys: [SigningKey; 3],
        tickets: Vec<GenesisTicket>,
    }

    fn checkout_fixture() -> CheckoutFixture {
        crate::set_signature_bypass(false);
        let dir = tempdir().unwrap();
        let (standard, standard_hash) = (*FREETALER_STANDARD).clone();
        let toml = std::fs::read_to_string(format!(
            "{}/voucher_standards/freetaler_v1/standard.toml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let mut standards = HashMap::new();
        standards.insert(standard.immutable.identity.uuid.clone(), toml);

        let sender_pw = "sender-pass";
        let receiver_pw = "receiver-pass";
        let (mut sender, _) = setup_service_with_profile(
            &dir.path().join("sender"),
            &ACTORS.alice,
            "Alice",
            sender_pw,
        );
        let (receiver, _) = setup_service_with_profile(
            &dir.path().join("receiver"),
            &ACTORS.bob,
            "Bob",
            receiver_pw,
        );
        let sender_id = sender.with_wallet(|w| w.get_user_id().to_string()).unwrap();
        let receiver_id = receiver
            .with_wallet(|w| w.get_user_id().to_string())
            .unwrap();

        let server_keys = [
            SigningKey::from_bytes(&[31; 32]),
            SigningKey::from_bytes(&[32; 32]),
            SigningKey::from_bytes(&[33; 32]),
        ];
        let creator_mig_sk = SigningKey::from_bytes(&[41; 32]);
        let g_mig_sk = SigningKey::from_bytes(&[42; 32]);
        let retain_q = encode_quarter(2035, 4).unwrap();
        let manifest = AnchorManifest {
            revision: 1,
            threshold: 2,
            servers: vec![
                ServerEntry {
                    write_url: "https://s1.example/sync.php".into(),
                    read_url: "https://s1.example/locks".into(),
                    admin_pub: server_keys[0].verifying_key().to_bytes(),
                    lock_pub: server_keys[0].verifying_key().to_bytes(),
                    nominated_by: NominatedBy::Creator,
                },
                ServerEntry {
                    write_url: "https://s2.example/sync.php".into(),
                    read_url: "https://s2.example/locks".into(),
                    admin_pub: server_keys[1].verifying_key().to_bytes(),
                    lock_pub: server_keys[1].verifying_key().to_bytes(),
                    nominated_by: NominatedBy::Guarantor(0),
                },
                ServerEntry {
                    write_url: "https://s3.example/sync.php".into(),
                    read_url: "https://s3.example/locks".into(),
                    admin_pub: server_keys[2].verifying_key().to_bytes(),
                    lock_pub: server_keys[2].verifying_key().to_bytes(),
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
        let tickets: Vec<GenesisTicket> = server_keys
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

        sender
            .register_l2_anchor_template(manifest.clone(), tickets.clone(), Some(sender_pw))
            .unwrap();

        CheckoutFixture {
            _dir: dir,
            sender,
            receiver,
            sender_id,
            receiver_id,
            sender_pw,
            receiver_pw,
            standards,
            standard,
            standard_hash,
            manifest,
            anchor_id,
            creator_mig_sk,
            server_keys,
            tickets,
        }
    }

    fn create_anchored_bundle(fix: &mut CheckoutFixture) -> Vec<u8> {
        let toml = fix.standards.values().next().unwrap().clone();
        let voucher = fix
            .sender
            .create_new_voucher(
                &toml,
                NewVoucherData {
                    creator_profile: PublicProfile {
                        id: Some(fix.sender_id.clone()),
                        ..Default::default()
                    },
                    nominal_value: ValueDefinition {
                        amount: "50.00".into(),
                        ..Default::default()
                    },
                    validity_duration: Some("P2Y".into()),
                    layer2_anchor: Some(fix.anchor_id),
                    ..Default::default()
                },
                Some(fix.sender_pw),
            )
            .unwrap();

        let init = &voucher.transactions[0];
        let ds_tag =
            crate::services::crypto::decode_bs58_fixed::<32>(&init.t_id, "init.t_id").unwrap();
        let root_slot = derive_slot(&fix.anchor_id, &ds_tag);
        let gen_pub = crate::services::crypto::decode_bs58_fixed::<32>(
            init.sender_ephemeral_pub.as_deref().unwrap(),
            "gen_pub",
        )
        .unwrap();
        let root_mig_sig = l2_gateway::sign_root_mig_auth(
            &fix.creator_mig_sk,
            &fix.anchor_id,
            &root_slot,
            &gen_pub,
        );
        fix.sender
            .register_l2_root_mig_sig(&init.t_id, root_mig_sig, Some(fix.sender_pw))
            .unwrap();

        let local_id = fix
            .sender
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .iter()
                    .find(|(_, v)| v.voucher.voucher_id == voucher.voucher_id)
                    .map(|(id, _)| id.clone())
            })
            .unwrap()
            .unwrap();

        let req = crate::wallet::types::MultiTransferRequest {
            recipient_id: fix.receiver_id.clone(),
            sources: vec![crate::wallet::types::SourceTransfer {
                local_instance_id: local_id,
                amount_to_send: "50.00".into(),
            }],
            notes: None,
            sender_profile_name: None,
            use_privacy_mode: Some(false),
            wot_sync_json: None,
            contact_card_json: None,
        };
        fix.sender
            .create_transfer_bundle_with_l2_intents(
                req,
                &fix.standards,
                None,
                Some(fix.sender_pw),
                0,
            )
            .unwrap()
            .bundle_bytes
    }

    fn sign_receipts(fix: &CheckoutFixture, ctx: &CheckoutChallengeContext) -> Vec<LockReceipt> {
        fix.server_keys[1..3]
            .iter()
            .map(|sk| {
                let lock_pub = sk.verifying_key().to_bytes();
                let mut r = LockReceipt {
                    kind: LockReceiptKind::FirstWrite,
                    lock_pub,
                    bucket: humoco_proto::derive_bucket(&ctx.anchor_id, &lock_pub),
                    slot: ctx.target_slot,
                    child_lock: ctx.target_child_lock,
                    entry_hash: [0x55; 32],
                    retain_until_quarter: ctx.manifest.retain_until_quarter,
                    write_seq: 1,
                    bucket_head: [0x66; 32],
                    recipient_nonce: ctx.recipient_nonce,
                    sig: [0; 64],
                };
                r.sig = sk.sign(&r.digest()).to_bytes();
                r
            })
            .collect()
    }

    #[test]
    fn z01_z08_checkout_completion_replay_and_lucke03_creator_isolation() {
        let mut fix = checkout_fixture();
        let bundle = create_anchored_bundle(&mut fix);
        let now_ms = crate::services::utils::current_unix_timestamp_ms();
        let all_trusted: Vec<LockPubKey> = fix
            .server_keys
            .iter()
            .map(|k| k.verifying_key().to_bytes())
            .collect();

        // Creator-nominated s0 + Guarantor s1: for foreign merchant Bob, s0 is excluded under LÜCKE-03 -> fails Yellow!
        let (ctx, batch_reqs) = fix
            .receiver
            .prepare_checkout_requests(
                "purchase-0",
                &bundle,
                0,
                now_ms,
                &HashMap::new(),
                Some(fix.receiver_pw),
            )
            .unwrap();
        assert_eq!(batch_reqs.len(), 3);
        let s0_and_s1: Vec<LockReceipt> = fix.server_keys[0..2]
            .iter()
            .map(|sk| {
                let lock_pub = sk.verifying_key().to_bytes();
                let mut r = LockReceipt {
                    kind: LockReceiptKind::FirstWrite,
                    lock_pub,
                    bucket: humoco_proto::derive_bucket(&ctx.anchor_id, &lock_pub),
                    slot: ctx.target_slot,
                    child_lock: ctx.target_child_lock,
                    entry_hash: [0x55; 32],
                    retain_until_quarter: ctx.manifest.retain_until_quarter,
                    write_seq: 1,
                    bucket_head: [0x66; 32],
                    recipient_nonce: ctx.recipient_nonce,
                    sig: [0; 64],
                };
                r.sig = sk.sign(&r.digest()).to_bytes();
                r
            })
            .collect();
        let yellow_err = fix
            .receiver
            .complete_checkout_purchase(
                "purchase-0",
                &bundle,
                &s0_and_s1,
                &all_trusted,
                &[],
                &fix.standards,
                now_ms + 100,
                Some(fix.receiver_pw),
            )
            .unwrap_err();
        assert!(yellow_err.to_string().contains("trusted server"));

        // s1 + s2 (both Guarantor-nominated) -> Green, atomically commits & lifts Z01!
        let valid_receipts = sign_receipts(&fix, &ctx);
        let comp = fix
            .receiver
            .complete_checkout_purchase(
                "purchase-0",
                &bundle,
                &valid_receipts,
                &all_trusted,
                &[],
                &fix.standards,
                now_ms + 200,
                Some(fix.receiver_pw),
            )
            .unwrap();
        assert!(comp.newly_committed);
        assert!(comp.verdict.is_goods_release_authorized);
        assert!(comp.verdict.can_release_goods_automatically);

        // Idempotent replay without network succeeds with newly_committed = false.
        let replay = fix
            .receiver
            .replay_checkout_purchase("purchase-0", &bundle)
            .unwrap()
            .unwrap();
        assert!(!replay.newly_committed);
        assert!(replay.verdict.is_goods_release_authorized);
        let _ = (
            &fix.standard,
            &fix.standard_hash,
            &fix.manifest,
            &fix.tickets,
        );
    }

    #[test]
    fn expired_challenge_renewal_rotates_nonce() {
        let mut fix = checkout_fixture();
        let bundle = create_anchored_bundle(&mut fix);
        let now_ms = crate::services::utils::current_unix_timestamp_ms();
        let ctx1 = fix
            .receiver
            .begin_checkout_purchase("purchase-renew", &bundle, now_ms, Some(fix.receiver_pw))
            .unwrap();
        let ctx2 = fix
            .receiver
            .begin_checkout_purchase(
                "purchase-renew",
                &bundle,
                now_ms + CHECKOUT_CHALLENGE_TTL_MS + 1,
                Some(fix.receiver_pw),
            )
            .unwrap();
        assert_ne!(ctx1.recipient_nonce, ctx2.recipient_nonce);
    }

    #[test]
    fn conflict_seen_competing_entry_extracts_sst_v4_offender() {
        let mut fix = checkout_fixture();
        // Create anchored voucher and create TWO conflicting offline bundles from the SAME input!
        let toml = fix.standards.values().next().unwrap().clone();
        let voucher = fix
            .sender
            .create_new_voucher(
                &toml,
                NewVoucherData {
                    creator_profile: PublicProfile {
                        id: Some(fix.sender_id.clone()),
                        ..Default::default()
                    },
                    nominal_value: ValueDefinition {
                        amount: "50.00".into(),
                        ..Default::default()
                    },
                    validity_duration: Some("P2Y".into()),
                    layer2_anchor: Some(fix.anchor_id),
                    ..Default::default()
                },
                Some(fix.sender_pw),
            )
            .unwrap();
        let init = &voucher.transactions[0];
        let ds_tag =
            crate::services::crypto::decode_bs58_fixed::<32>(&init.t_id, "init.t_id").unwrap();
        let root_slot = derive_slot(&fix.anchor_id, &ds_tag);
        let gen_pub = crate::services::crypto::decode_bs58_fixed::<32>(
            init.sender_ephemeral_pub.as_deref().unwrap(),
            "gen_pub",
        )
        .unwrap();
        let root_mig_sig = l2_gateway::sign_root_mig_auth(
            &fix.creator_mig_sk,
            &fix.anchor_id,
            &root_slot,
            &gen_pub,
        );
        fix.sender
            .register_l2_root_mig_sig(&init.t_id, root_mig_sig, Some(fix.sender_pw))
            .unwrap();

        let local_id = fix
            .sender
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .iter()
                    .find(|(_, v)| v.voucher.voucher_id == voucher.voucher_id)
                    .map(|(id, _)| id.clone())
            })
            .unwrap()
            .unwrap();
        // Directly fork an offline Voucher clone to Charlie vs Bob (simulating double-spend).
        let (_, sender_sk) = crate::services::crypto::derive_ed25519_keypair(
            &ACTORS.alice.mnemonic,
            ACTORS.alice.passphrase,
            crate::services::mnemonic::MnemonicLanguage::English,
        )
        .unwrap();
        let holder_key = crate::test_utils::derive_holder_key(&voucher, &sender_sk);
        let (v_charlie, _) = voucher
            .create_transaction(
                &fix.standard,
                &fix.sender_id,
                &sender_sk,
                &holder_key,
                &ACTORS.charlie.identity.user_id,
                "50.00",
                None,
            )
            .unwrap();
        let c_proof =
            crate::services::l2_causality::create_output_proof(&v_charlie, &holder_key).unwrap();
        let mut c_outputs = std::collections::BTreeMap::new();
        c_outputs.insert(v_charlie.transactions.last().unwrap().t_id.clone(), c_proof);
        let competing_entry =
            l2_gateway::build_hop_lock_entry(&v_charlie, 1, &c_outputs, None, 0).unwrap();

        let bundle_bob = fix
            .sender
            .create_transfer_bundle_with_l2_intents(
                crate::wallet::types::MultiTransferRequest {
                    recipient_id: fix.receiver_id.clone(),
                    sources: vec![crate::wallet::types::SourceTransfer {
                        local_instance_id: local_id,
                        amount_to_send: "50.00".into(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                &fix.standards,
                None,
                Some(fix.sender_pw),
                0,
            )
            .unwrap()
            .bundle_bytes;

        let recorded = fix
            .receiver
            .record_checkout_upstream_conflict(
                &bundle_bob,
                &competing_entry,
                0,
                Some(fix.receiver_pw),
            )
            .unwrap();
        assert!(recorded);
        assert!(matches!(
            fix.receiver.check_reputation(&fix.sender_id).unwrap(),
            crate::models::conflict::TrustStatus::KnownOffender(_)
        ));
    }

    #[test]
    fn unexpired_active_reservations_bounded_to_256() {
        let mut fix = checkout_fixture();
        let bundle = create_anchored_bundle(&mut fix);
        let now_ms = crate::services::utils::current_unix_timestamp_ms();
        for i in 0..MAX_ACTIVE_CHECKOUT_PURCHASES {
            fix.receiver
                .begin_checkout_purchase(&format!("p-{i}"), &bundle, now_ms, Some(fix.receiver_pw))
                .unwrap();
        }
        let err = fix
            .receiver
            .begin_checkout_purchase("p-overflow", &bundle, now_ms, Some(fix.receiver_pw))
            .unwrap_err();
        assert!(err.to_string().contains("purchase capacity exhausted"));
        // After expiry window, pruning recovers capacity cleanly.
        fix.receiver
            .begin_checkout_purchase(
                "p-after-expiry",
                &bundle,
                now_ms + CHECKOUT_CHALLENGE_TTL_MS + 1,
                Some(fix.receiver_pw),
            )
            .unwrap();
        let _ = AuthMethod::Password;
    }

    #[test]
    fn test_k2_upstream_conflict_quarantines_active_voucher_and_blocks_spend_and_claim() {
        let mut fix = checkout_fixture();
        let toml = fix.standards.values().next().unwrap().clone();
        let voucher = fix
            .sender
            .create_new_voucher(
                &toml,
                NewVoucherData {
                    creator_profile: PublicProfile {
                        id: Some(fix.sender_id.clone()),
                        ..Default::default()
                    },
                    nominal_value: ValueDefinition {
                        amount: "50.00".into(),
                        ..Default::default()
                    },
                    validity_duration: Some("P2Y".into()),
                    layer2_anchor: Some(fix.anchor_id),
                    ..Default::default()
                },
                Some(fix.sender_pw),
            )
            .unwrap();
        let init = &voucher.transactions[0];
        let ds_tag =
            crate::services::crypto::decode_bs58_fixed::<32>(&init.t_id, "init.t_id").unwrap();
        let root_slot = derive_slot(&fix.anchor_id, &ds_tag);
        let gen_pub = crate::services::crypto::decode_bs58_fixed::<32>(
            init.sender_ephemeral_pub.as_deref().unwrap(),
            "gen_pub",
        )
        .unwrap();
        let root_mig_sig = l2_gateway::sign_root_mig_auth(
            &fix.creator_mig_sk,
            &fix.anchor_id,
            &root_slot,
            &gen_pub,
        );
        fix.sender
            .register_l2_root_mig_sig(&init.t_id, root_mig_sig, Some(fix.sender_pw))
            .unwrap();

        let local_id = fix
            .sender
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .iter()
                    .find(|(_, v)| v.voucher.voucher_id == voucher.voucher_id)
                    .map(|(id, _)| id.clone())
            })
            .unwrap()
            .unwrap();

        let (_, sender_sk) = crate::services::crypto::derive_ed25519_keypair(
            &ACTORS.alice.mnemonic,
            ACTORS.alice.passphrase,
            crate::services::mnemonic::MnemonicLanguage::English,
        )
        .unwrap();
        let holder_key = crate::test_utils::derive_holder_key(&voucher, &sender_sk);
        let (v_charlie, _) = voucher
            .create_transaction(
                &fix.standard,
                &fix.sender_id,
                &sender_sk,
                &holder_key,
                &ACTORS.charlie.identity.user_id,
                "50.00",
                None,
            )
            .unwrap();
        let c_proof =
            crate::services::l2_causality::create_output_proof(&v_charlie, &holder_key).unwrap();
        let mut c_outputs = std::collections::BTreeMap::new();
        c_outputs.insert(v_charlie.transactions.last().unwrap().t_id.clone(), c_proof);
        let competing_entry =
            l2_gateway::build_hop_lock_entry(&v_charlie, 1, &c_outputs, None, 0).unwrap();

        let bundle_bob = fix
            .sender
            .create_transfer_bundle_with_l2_intents(
                crate::wallet::types::MultiTransferRequest {
                    recipient_id: fix.receiver_id.clone(),
                    sources: vec![crate::wallet::types::SourceTransfer {
                        local_instance_id: local_id,
                        amount_to_send: "50.00".into(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                &fix.standards,
                None,
                Some(fix.sender_pw),
                0,
            )
            .unwrap()
            .bundle_bytes;

        // Receiver first receives bundle as Active (like PoST before L2 check), then records upstream conflict.
        let recv = fix
            .receiver
            .receive_bundle(
                &bundle_bob,
                &fix.standards,
                None,
                Some(fix.receiver_pw),
                false,
            )
            .unwrap();
        let recv_local_id = recv.involved_vouchers[0].clone();
        assert_eq!(
            fix.receiver
                .with_wallet(|w| w
                    .get_voucher_instance(&recv_local_id)
                    .unwrap()
                    .status
                    .clone())
                .unwrap(),
            crate::wallet::instance::VoucherStatus::Active
        );

        let recorded = fix
            .receiver
            .record_checkout_upstream_conflict(
                &bundle_bob,
                &competing_entry,
                0,
                Some(fix.receiver_pw),
            )
            .unwrap();
        assert!(recorded);

        // Quarantined immediately, cannot spend, and Victim proof also blocks spend directly.
        let status_after = fix
            .receiver
            .with_wallet(|w| {
                w.get_voucher_instance(&recv_local_id)
                    .unwrap()
                    .status
                    .clone()
            })
            .unwrap();
        assert!(matches!(
            status_after,
            crate::wallet::instance::VoucherStatus::Quarantined { .. }
        ));
        let spend_err = fix
            .receiver
            .create_transfer_bundle(
                crate::wallet::types::MultiTransferRequest {
                    recipient_id: ACTORS.charlie.identity.user_id.clone(),
                    sources: vec![crate::wallet::types::SourceTransfer {
                        local_instance_id: recv_local_id.clone(),
                        amount_to_send: "10.00".into(),
                    }],
                    ..Default::default()
                },
                &fix.standards,
                None,
                Some(fix.receiver_pw),
            )
            .unwrap_err();
        assert!(matches!(spend_err, crate::Error::VoucherNotActive(_)));

        // Defense-in-depth gate: even if status were forced Active, Victim proof blocks spend.
        let gate_err = fix
            .receiver
            .with_wallet(|w| {
                let inst = w.get_voucher_instance(&recv_local_id).unwrap();
                w.assert_no_upstream_conflict(&inst.voucher)
            })
            .unwrap()
            .unwrap_err();
        assert!(matches!(gate_err, crate::Error::VoucherInQuarantine));

        // H13: KnownOffender guarantor must be blocked by guarantor claim as well.
        let claim_err = fix
            .receiver
            .with_wallet_and_identity(|w, id| {
                let mut w_clone = w.clone();
                w_clone
                    .voucher_store
                    .vouchers
                    .get_mut(&recv_local_id)
                    .unwrap()
                    .status = crate::wallet::instance::VoucherStatus::Active;
                w_clone.execute_guarantor_claim(
                    id,
                    &fix.standard,
                    &recv_local_id,
                    &fix.sender_id,
                    "10.00",
                    None,
                    None,
                    crate::wallet::L2TransferMode::Offline,
                )
            })
            .unwrap()
            .unwrap_err();
        assert!(matches!(claim_err, crate::Error::VoucherInQuarantine));
    }

    #[test]
    fn test_k2_k3_receive_bundle_with_companions_atomic_quarantine_and_rollback() {
        let mut fix = checkout_fixture();
        let toml = fix.standards.values().next().unwrap().clone();
        let voucher = fix
            .sender
            .create_new_voucher(
                &toml,
                NewVoucherData {
                    creator_profile: PublicProfile {
                        id: Some(fix.sender_id.clone()),
                        ..Default::default()
                    },
                    nominal_value: ValueDefinition {
                        amount: "50.00".into(),
                        ..Default::default()
                    },
                    validity_duration: Some("P2Y".into()),
                    layer2_anchor: Some(fix.anchor_id),
                    ..Default::default()
                },
                Some(fix.sender_pw),
            )
            .unwrap();
        let init = &voucher.transactions[0];
        let ds_tag =
            crate::services::crypto::decode_bs58_fixed::<32>(&init.t_id, "init.t_id").unwrap();
        let root_slot = derive_slot(&fix.anchor_id, &ds_tag);
        let gen_pub = crate::services::crypto::decode_bs58_fixed::<32>(
            init.sender_ephemeral_pub.as_deref().unwrap(),
            "gen_pub",
        )
        .unwrap();
        let root_mig_sig = l2_gateway::sign_root_mig_auth(
            &fix.creator_mig_sk,
            &fix.anchor_id,
            &root_slot,
            &gen_pub,
        );
        fix.sender
            .register_l2_root_mig_sig(&init.t_id, root_mig_sig, Some(fix.sender_pw))
            .unwrap();
        let local_id = fix
            .sender
            .with_wallet(|w| {
                w.voucher_store
                    .vouchers
                    .iter()
                    .find(|(_, v)| v.voucher.voucher_id == voucher.voucher_id)
                    .map(|(id, _)| id.clone())
                    .unwrap()
            })
            .unwrap();

        let (_, sender_sk) = crate::services::crypto::derive_ed25519_keypair(
            &ACTORS.alice.mnemonic,
            ACTORS.alice.passphrase,
            crate::services::mnemonic::MnemonicLanguage::English,
        )
        .unwrap();
        let holder_key = crate::test_utils::derive_holder_key(&voucher, &sender_sk);
        let (v_charlie, _) = voucher
            .create_transaction(
                &fix.standard,
                &fix.sender_id,
                &sender_sk,
                &holder_key,
                &ACTORS.charlie.identity.user_id,
                "50.00",
                None,
            )
            .unwrap();
        let c_proof =
            crate::services::l2_causality::create_output_proof(&v_charlie, &holder_key).unwrap();
        let mut c_outputs = std::collections::BTreeMap::new();
        c_outputs.insert(v_charlie.transactions.last().unwrap().t_id.clone(), c_proof);
        let competing_entry =
            l2_gateway::build_hop_lock_entry(&v_charlie, 1, &c_outputs, None, 0).unwrap();

        let bundle_bob = fix
            .sender
            .create_transfer_bundle_with_l2_intents(
                crate::wallet::types::MultiTransferRequest {
                    recipient_id: fix.receiver_id.clone(),
                    sources: vec![crate::wallet::types::SourceTransfer {
                        local_instance_id: local_id,
                        amount_to_send: "50.00".into(),
                    }],
                    notes: None,
                    sender_profile_name: None,
                    use_privacy_mode: Some(false),
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                &fix.standards,
                None,
                Some(fix.sender_pw),
                0,
            )
            .unwrap()
            .bundle_bytes;

        // 1. Companion failure must roll back the wallet receive completely.
        let rollback_err = fix
            .receiver
            .receive_bundle_with_companions(
                &bundle_bob,
                &fix.standards,
                None,
                Some(fix.receiver_pw),
                false,
                None,
                |_, _| {
                    Err(Error::Storage(crate::StorageError::InvalidDataBlockName {
                        name: "fail".into(),
                    }))
                },
            )
            .unwrap_err();
        assert!(matches!(rollback_err, Error::Storage(_)));
        assert!(
            fix.receiver
                .with_wallet(|w| w.voucher_store.vouchers.is_empty())
                .unwrap()
        );

        // 1b. K1: Unmatched / bogus competing L2 evidence (Ok(false)) must NEVER be swallowed;
        // it must roll back both the voucher and companion writes.
        let mut bogus_entry = competing_entry.clone();
        bogus_entry.slot = [0xAA; 32];
        let bogus_competing = [(bogus_entry, 0)];
        let bogus_ev = crate::models::layer2_api::ReceiveL2Evidence {
            quorum_certificates: &[],
            competing_entries: &bogus_competing,
        };
        let bogus_err = fix
            .receiver
            .receive_bundle_with_companions(
                &bundle_bob,
                &fix.standards,
                None,
                Some(fix.receiver_pw),
                false,
                Some(&bogus_ev),
                |res, _| {
                    Ok(vec![(
                        "recv_hist".to_string(),
                        res.header.bundle_id.as_bytes().to_vec(),
                    )])
                },
            )
            .unwrap_err();
        assert!(matches!(
            bogus_err,
            Error::Validation(crate::error::ValidationError::InvalidL2Proof)
        ));
        assert!(
            fix.receiver
                .with_wallet(|w| w.voucher_store.vouchers.is_empty())
                .unwrap()
        );
        assert!(
            fix.receiver
                .load_encrypted_data("recv_hist", Some(fix.receiver_pw))
                .is_err()
        );

        // 2. Receive with competing L2 evidence commits Quarantined + Proof + Companion atomically (never Active).
        let competing = [(competing_entry, 0)];
        let ev = crate::models::layer2_api::ReceiveL2Evidence {
            quorum_certificates: &[],
            competing_entries: &competing,
        };
        let proc = fix
            .receiver
            .receive_bundle_with_companions(
                &bundle_bob,
                &fix.standards,
                None,
                Some(fix.receiver_pw),
                false,
                Some(&ev),
                |res, _| {
                    Ok(vec![(
                        "recv_hist".to_string(),
                        res.header.bundle_id.as_bytes().to_vec(),
                    )])
                },
            )
            .unwrap();
        let recv_id = &proc.involved_vouchers[0];
        let status = fix
            .receiver
            .with_wallet(|w| w.get_voucher_instance(recv_id).unwrap().status.clone())
            .unwrap();
        assert!(matches!(
            status,
            crate::wallet::instance::VoucherStatus::Quarantined { .. }
        ));
        assert_eq!(
            fix.receiver
                .load_encrypted_data("recv_hist", Some(fix.receiver_pw))
                .unwrap(),
            proc.header.bundle_id.as_bytes()
        );
    }
}
