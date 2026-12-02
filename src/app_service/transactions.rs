//! # src/app_service/transactions.rs
//!
//! Contains the transaction-related `AppService` operations:
//! voucher creation, multi-transfer bundles, bundle reception,
//! signature workflows (request/attach/remove) and endorsement import.
//! Consolidates the former `command_handler.rs` and `app_signature_handler.rs`.

use super::{AppService, TransactionOutcome};
use crate::Error;
use crate::archive::FileVoucherArchive;
use crate::error::ValidationError;
use crate::models::conflict::ResolutionEndorsement;
use crate::models::profile::PublicProfile;
use crate::models::secure_container::ContainerConfig;
use crate::models::signature::DetachedSignature;
use crate::models::voucher::{NewVoucherData, Voucher, VoucherSignature};
use crate::models::voucher_standard_definition::VoucherStandardDefinition;
use crate::services::voucher_validation;
use crate::services::voucher_validation::StandardRegistry;
use crate::storage::AccessMode;
use crate::wallet::{CreateBundleResult, MultiTransferRequest, ProcessBundleResult};
use std::collections::HashMap;

fn verify_and_insert_qcs(
    wallet: &mut crate::wallet::Wallet,
    init_t_id: &str,
    qcs: &[humoco_proto::QuorumCertificate],
) -> Result<(), Error> {
    if qcs.is_empty() {
        return Ok(());
    }
    if qcs.len() > crate::services::bundle_processor::MAX_QUORUM_CERTIFICATES_PER_VOUCHER {
        return Err(Error::Validation(ValidationError::InvalidL2Proof));
    }

    let matching_anchor_id: Option<[u8; 32]> = wallet
        .voucher_store
        .vouchers
        .values()
        .find(|v| v.voucher.transactions.first().map(|t| t.t_id.as_str()) == Some(init_t_id))
        .map(|v| {
            v.voucher
                .layer2_anchor
                .ok_or(Error::Validation(ValidationError::InvalidL2Proof))
        })
        .transpose()?;

    let valid_targets: Vec<([u8; 32], humoco_proto::AnchorManifest)> =
        if let Some(anchor_id) = matching_anchor_id {
            let anchor_hex = hex::encode(anchor_id);
            let manifest = wallet
                .profile
                .l2_anchor_manifests
                .get(&anchor_hex)
                .cloned()
                .ok_or(Error::Validation(ValidationError::InvalidL2Proof))?;
            vec![(anchor_id, manifest)]
        } else {
            wallet
                .profile
                .l2_anchor_manifests
                .iter()
                .filter_map(|(anchor_hex, manifest)| {
                    let anchor_id = humoco_proto::decode_hex_fixed::<32>(anchor_hex).ok()?;
                    Some((anchor_id, manifest.clone()))
                })
                .collect()
        };
    if valid_targets.is_empty() {
        return Err(Error::Validation(ValidationError::InvalidL2Proof));
    }

    type QcTargetGroup<'a> = (
        &'a ([u8; 32], humoco_proto::AnchorManifest),
        Vec<humoco_proto::QuorumCertificate>,
    );
    let mut matched_by_target: Vec<QcTargetGroup<'_>> = Vec::new();
    for qc in qcs {
        let Some(target) = valid_targets
            .iter()
            .find(|(aid, m)| qc.verify_for_manifest(m, aid).is_ok())
        else {
            return Err(Error::Validation(ValidationError::InvalidL2Proof));
        };
        if let Some((_, list)) = matched_by_target.iter_mut().find(|(t, _)| t.0 == target.0) {
            list.push(qc.clone());
        } else {
            matched_by_target.push((target, vec![qc.clone()]));
        }
    }

    for ((aid, manifest), target_qcs) in matched_by_target {
        wallet.merge_and_prune_l2_qcs(init_t_id, &target_qcs, manifest, aid)?;
    }
    Ok(())
}

fn select_best_verified_manifest_for_voucher<'a>(
    wallet: &'a crate::wallet::Wallet,
    bundle: &'a crate::models::profile::TransactionBundle,
    anchor_id: &[u8; 32],
) -> Option<&'a humoco_proto::AnchorManifest> {
    let anchor_hex = hex::encode(anchor_id);
    let mut best: Option<&humoco_proto::AnchorManifest> = None;
    for candidate in [
        bundle.anchor_manifests.get(&anchor_hex),
        wallet.profile.l2_anchor_manifests.get(&anchor_hex),
    ]
    .into_iter()
    .flatten()
    {
        if candidate.verify_anchor_id(anchor_id).is_ok()
            && best.is_none_or(|b| candidate.revision > b.revision)
        {
            best = Some(candidate);
        }
    }
    best
}

pub(super) fn apply_pre_epoch_outgoing_slot_guard(
    wallet: &mut crate::wallet::Wallet,
    identity: &crate::models::profile::UserIdentity,
    involved_vouchers: &[String],
    epoch: u32,
    epoch_start_time: Option<&str>,
    outgoing_slot_states: &[(String, crate::models::layer2_api::ObservedSlotState<'_>)],
) -> Result<(), Error> {
    if epoch == 0 {
        return Ok(());
    }
    let Some(epoch_str) = epoch_start_time else {
        return Ok(());
    };
    let epoch_dt = chrono::DateTime::parse_from_rfc3339(epoch_str)
        .map_err(|e| {
            Error::Wallet(crate::error::WalletError::InvalidTimestamp {
                reason: format!("Failed to parse epoch_start_time: {e}"),
            })
        })?
        .with_timezone(&chrono::Utc);

    for local_id in involved_vouchers {
        let Some(instance) = wallet.voucher_store.vouchers.get(local_id).cloned() else {
            continue;
        };
        if matches!(
            instance.status,
            crate::wallet::instance::VoucherStatus::Quarantined { .. }
        ) {
            continue;
        }
        let Some(last_tx) = instance.voucher.transactions.last() else {
            continue;
        };
        let tx_dt = chrono::DateTime::parse_from_rfc3339(&last_tx.t_time)
            .map_err(|e| {
                Error::Wallet(crate::error::WalletError::InvalidTimestamp {
                    reason: format!("Failed to parse transaction time: {e}"),
                })
            })?
            .with_timezone(&chrono::Utc);
        if tx_dt >= epoch_dt {
            continue;
        }

        let observed_opt = outgoing_slot_states
            .iter()
            .find(|(id, _)| id == local_id)
            .map(|(_, obs)| obs);
        if instance.voucher.layer2_anchor.is_some() {
            match observed_opt {
                Some(crate::models::layer2_api::ObservedSlotState::Entry(entry)) => {
                    let successor_t_id = wallet.verify_outgoing_slot_entry(
                        identity,
                        &instance.voucher,
                        entry,
                        None,
                        humoco_proto::crypto::DEFAULT_LOCK_POW_BASE_BITS,
                    )?;
                    return Err(Error::BundleAlreadySpentOnL2 {
                        voucher_id: instance.voucher.voucher_id,
                        successor_t_id,
                    });
                }
                Some(crate::models::layer2_api::ObservedSlotState::ConfirmedEmpty {
                    responded_404,
                    total_servers,
                    threshold,
                }) => {
                    let verified_empty = wallet
                        .verify_confirmed_empty_slot(
                            &instance.voucher,
                            (*responded_404, *total_servers, *threshold),
                            None,
                            false,
                            true,
                        )
                        .is_ok();
                    if !verified_empty
                        && instance.status == crate::wallet::instance::VoucherStatus::Active
                    {
                        wallet.update_voucher_status(
                            local_id,
                            crate::wallet::instance::VoucherStatus::PendingReconciliation {
                                has_l2_anchor: true,
                            },
                        );
                    }
                }
                None => {
                    if instance.status == crate::wallet::instance::VoucherStatus::Active {
                        wallet.update_voucher_status(
                            local_id,
                            crate::wallet::instance::VoucherStatus::PendingReconciliation {
                                has_l2_anchor: true,
                            },
                        );
                    }
                }
            }
        } else {
            if observed_opt.is_some() {
                return Err(Error::Validation(ValidationError::InvalidL2Proof));
            }
            if instance.status == crate::wallet::instance::VoucherStatus::Active {
                wallet.update_voucher_status(
                    local_id,
                    crate::wallet::instance::VoucherStatus::PendingReconciliation {
                        has_l2_anchor: false,
                    },
                );
            }
        }
    }
    Ok(())
}

impl AppService {
    // --- Voucher & Bundle Commands (from command_handler) ---

    /// Creates a brand new voucher, adds it to the wallet, and saves the state.
    pub fn create_new_voucher(
        &mut self,
        standard_toml_content: &str,
        data: NewVoucherData,
        password: Option<&str>,
    ) -> Result<Voucher, Error> {
        self.require_access_mode(AccessMode::Full, password)?;
        // Pre-validation (possible without lock)
        let (verified_standard, standard_hash) =
            VoucherStandardDefinition::from_toml(standard_toml_content)?;

        self.with_transactional_mut(password, |temp_wallet, identity, _, _| {
            match temp_wallet.create_new_voucher(identity, &verified_standard, &standard_hash, data)
            {
                Ok(new_voucher) => TransactionOutcome::Commit(new_voucher),
                Err(e) => TransactionOutcome::Rollback(e),
            }
        })
    }

    /// Creates a transfer bundle for one or more transactions and saves the new wallet state.
    pub fn create_transfer_bundle(
        &mut self,
        request: MultiTransferRequest,
        standard_definitions_toml: &HashMap<String, String>,
        archive: Option<&FileVoucherArchive>,
        password: Option<&str>,
    ) -> Result<CreateBundleResult, Error> {
        self.create_transfer_bundle_inner(
            request,
            standard_definitions_toml,
            archive,
            password,
            crate::wallet::L2TransferMode::Offline,
            |_, _| Ok(Vec::new()),
        )
        .map(|(res, _)| res)
    }

    /// Atomically commits an offline L1 transfer and host-supplied companion encrypted blobs inside
    /// a single undo-journaled `WalletTransaction` and seal update (used when L2 is unreachable or
    /// unanchored).
    pub fn create_transfer_bundle_with_companions<F>(
        &mut self,
        request: MultiTransferRequest,
        standard_definitions_toml: &HashMap<String, String>,
        archive: Option<&FileVoucherArchive>,
        password: Option<&str>,
        build_companions: F,
    ) -> Result<CreateBundleResult, Error>
    where
        F: FnOnce(
            &CreateBundleResult,
            &crate::wallet::Wallet,
        ) -> Result<Vec<(String, Vec<u8>)>, Error>,
    {
        self.create_transfer_bundle_inner(
            request,
            standard_definitions_toml,
            archive,
            password,
            crate::wallet::L2TransferMode::Offline,
            build_companions,
        )
        .map(|(res, _)| res)
    }

    /// Atomically commits the signed L1 transfer and exact outbound L2 bytes.
    /// A host must wait for this successful commit before any HTTP dispatch.
    pub fn create_transfer_bundle_with_l2_intents(
        &mut self,
        request: MultiTransferRequest,
        standard_definitions_toml: &HashMap<String, String>,
        archive: Option<&FileVoucherArchive>,
        password: Option<&str>,
        pow_base_bits: u32,
    ) -> Result<CreateBundleResult, Error> {
        self.create_transfer_bundle_with_l2_intents_and_companions(
            request,
            standard_definitions_toml,
            archive,
            password,
            pow_base_bits,
            |_, _| Ok(Vec::new()),
        )
    }

    /// Atomically commits the signed L1 transfer, durable L2 intents, and host-supplied companion
    /// encrypted blobs (such as canonical outgoing bundle bytes and derived history) inside a
    /// single undo-journaled `WalletTransaction` and seal update.
    pub fn create_transfer_bundle_with_l2_intents_and_companions<F>(
        &mut self,
        request: MultiTransferRequest,
        standard_definitions_toml: &HashMap<String, String>,
        archive: Option<&FileVoucherArchive>,
        password: Option<&str>,
        pow_base_bits: u32,
        build_companions: F,
    ) -> Result<CreateBundleResult, Error>
    where
        F: FnOnce(
            &CreateBundleResult,
            &crate::wallet::Wallet,
        ) -> Result<Vec<(String, Vec<u8>)>, Error>,
    {
        self.create_transfer_bundle_inner(
            request,
            standard_definitions_toml,
            archive,
            password,
            crate::wallet::L2TransferMode::DurableIntent(pow_base_bits),
            build_companions,
        )
        .map(|(res, _)| res)
    }

    /// Registers a validated `AnchorManifest` and offline `GenesisTicket`s into the wallet
    /// profile (reusable offline for all vouchers sharing this `anchor_id`).
    pub fn register_l2_anchor_template(
        &mut self,
        manifest: humoco_proto::AnchorManifest,
        genesis_tickets: Vec<humoco_proto::GenesisTicket>,
        password: Option<&str>,
    ) -> Result<[u8; 32], Error> {
        self.register_l2_anchor_template_with_nonce(manifest, genesis_tickets, None, password)
    }

    /// Registers a validated `AnchorManifest`, offline `GenesisTicket`s, and optionally the
    /// `anchor_nonce` so new anchored vouchers automatically sign `root_mig_sig` offline.
    pub fn register_l2_anchor_template_with_nonce(
        &mut self,
        manifest: humoco_proto::AnchorManifest,
        genesis_tickets: Vec<humoco_proto::GenesisTicket>,
        anchor_nonce: Option<&[u8]>,
        password: Option<&str>,
    ) -> Result<[u8; 32], Error> {
        self.require_access_mode(AccessMode::Full, password)?;
        let anchor_id = manifest
            .rev1_anchor_id()
            .map_err(|e| Error::Validation(ValidationError::SecurityViolation(e.into())))?;
        let mut seen_lock_pubs = std::collections::HashSet::with_capacity(genesis_tickets.len());
        for ticket in &genesis_tickets {
            if !ticket.verify()
                || ticket.anchor_id != anchor_id
                || ticket.retain_until_quarter != manifest.retain_until_quarter
                || !manifest
                    .servers
                    .iter()
                    .any(|srv| srv.lock_pub == ticket.lock_pub)
                || !seen_lock_pubs.insert(ticket.lock_pub)
            {
                return Err(Error::Validation(ValidationError::SecurityViolation(
                    "invalid GenesisTicket for AnchorManifest".into(),
                )));
            }
        }
        let anchor_hex = hex::encode(anchor_id);
        let nonce_bytes_opt = anchor_nonce.map(|b| b.to_vec());
        let nonce_hex = nonce_bytes_opt.as_ref().map(hex::encode);
        let expected_mig_pub = manifest.authority.creator_mig_pub;
        self.with_transactional_mut(password, move |wallet, identity, _, _| {
            if let Some(ref nonce_bytes) = nonce_bytes_opt {
                let mig_sk = match crate::services::l2_gateway::derive_anchor_mig_signing_key(
                    identity,
                    nonce_bytes,
                ) {
                    Ok(sk) => sk,
                    Err(e) => return TransactionOutcome::Rollback(e),
                };
                if mig_sk.verifying_key().to_bytes() != expected_mig_pub {
                    return TransactionOutcome::Rollback(Error::Validation(
                        ValidationError::SecurityViolation(
                            "anchor_nonce does not derive manifest.authority.creator_mig_pub"
                                .into(),
                        ),
                    ));
                }
            }
            if let Some(existing) = wallet.profile.l2_anchor_manifests.get(&anchor_hex) {
                if existing.revision == manifest.revision && *existing != manifest {
                    return TransactionOutcome::Rollback(Error::Validation(
                        ValidationError::SecurityViolation(
                            "conflicting AnchorManifest for same revision".into(),
                        ),
                    ));
                }
                if existing.revision < manifest.revision {
                    wallet
                        .profile
                        .l2_anchor_manifests
                        .insert(anchor_hex.clone(), manifest.clone());
                }
            } else {
                wallet
                    .profile
                    .l2_anchor_manifests
                    .insert(anchor_hex.clone(), manifest.clone());
            }
            if let Some(ref nh) = nonce_hex {
                wallet
                    .profile
                    .l2_anchor_nonces
                    .insert(anchor_hex.clone(), nh.clone());
            }
            wallet
                .profile
                .l2_genesis_tickets
                .insert(anchor_hex.clone(), genesis_tickets.clone());
            TransactionOutcome::Commit(anchor_id)
        })
    }

    /// Stores an offline creator `root_mig_sig` for a voucher `init` transaction.
    pub fn register_l2_root_mig_sig(
        &mut self,
        init_t_id: &str,
        root_mig_sig: [u8; 64],
        password: Option<&str>,
    ) -> Result<(), Error> {
        self.require_access_mode(AccessMode::Full, password)?;
        if init_t_id.trim().is_empty() || init_t_id.trim() != init_t_id {
            return Err(Error::Validation(ValidationError::InvalidTransaction(
                "init_t_id must not be empty or contain leading/trailing whitespace".into(),
            )));
        }
        let key = init_t_id.to_string();
        let hex_sig = hex::encode(root_mig_sig);
        self.with_transactional_mut(password, move |wallet, _, _, _| {
            if let Some(inst) = wallet.voucher_store.vouchers.values().find(|inst| {
                inst.voucher
                    .transactions
                    .first()
                    .is_some_and(|init| init.t_id == key)
            }) && let Some(anchor_id) = inst.voucher.layer2_anchor
                && let Some(manifest) = wallet
                    .profile
                    .l2_anchor_manifests
                    .get(&hex::encode(anchor_id))
            {
                let Some(init) = inst.voucher.transactions.first() else {
                    return TransactionOutcome::Rollback(Error::Validation(
                        ValidationError::SecurityViolation("missing init transaction".into()),
                    ));
                };
                let (Ok(ds_tag), Ok(sender_pub)) = (
                    crate::services::crypto::decode_bs58_fixed::<32>(&init.t_id, "init.t_id"),
                    init.sender_ephemeral_pub
                        .as_deref()
                        .ok_or(Error::Wallet(
                            crate::error::WalletError::MissingSenderEphemeralPub,
                        ))
                        .and_then(|s| {
                            crate::services::crypto::decode_bs58_fixed::<32>(
                                s,
                                "init.sender_ephemeral_pub",
                            )
                        }),
                ) else {
                    return TransactionOutcome::Rollback(Error::Validation(
                        ValidationError::SecurityViolation(
                            "malformed init transaction key material for root_mig_sig".into(),
                        ),
                    ));
                };
                let root_slot = humoco_proto::derive_slot(&anchor_id, &ds_tag);
                if !humoco_proto::verify_root_mig_auth(
                    &anchor_id,
                    &root_slot,
                    &sender_pub,
                    &manifest.authority.creator_mig_pub,
                    &root_mig_sig,
                ) {
                    return TransactionOutcome::Rollback(Error::Validation(
                        ValidationError::SecurityViolation(
                            "invalid root_mig_sig for registered AnchorManifest".into(),
                        ),
                    ));
                }
            }
            wallet
                .profile
                .l2_root_mig_sigs
                .insert(key.clone(), hex_sig.clone());
            TransactionOutcome::Commit(())
        })
    }

    /// Stores verified Sync Lock `QuorumCertificate`s for a voucher (`init.t_id`).
    pub fn record_l2_quorum_certificates(
        &mut self,
        init_t_id: &str,
        quorum_certificates: Vec<humoco_proto::QuorumCertificate>,
        password: Option<&str>,
    ) -> Result<(), Error> {
        self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        let key = init_t_id.to_string();
        self.with_transactional_mut(
            password,
            move |wallet, _, _, _| match verify_and_insert_qcs(wallet, &key, &quorum_certificates) {
                Ok(()) => TransactionOutcome::Commit(()),
                Err(e) => TransactionOutcome::Rollback(e),
            },
        )
    }

    /// Merges newly observed `LockReceipt`s into `QuorumCertificate`s for `init_t_id`
    /// (completing partial quorums and pruning archived split entries under the storage cap).
    /// Returns `Ok(true)` if wallet state was updated and persisted.
    pub fn merge_l2_receipts_for_voucher(
        &mut self,
        init_t_id: &str,
        anchor_id: &[u8; 32],
        manifest: &humoco_proto::AnchorManifest,
        receipts: &[humoco_proto::LockReceipt],
        password: Option<&str>,
    ) -> Result<bool, Error> {
        self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        if receipts.is_empty() {
            return Ok(false);
        }
        manifest
            .verify_anchor_id(anchor_id)
            .map_err(|_| Error::Validation(ValidationError::InvalidL2Proof))?;
        let key = init_t_id.to_string();
        self.with_transactional_mut(password, move |wallet, _, _, _| {
            match wallet.merge_and_prune_l2_receipts(&key, receipts, manifest, anchor_id, None) {
                Ok(true) => TransactionOutcome::Commit(true),
                Ok(false) => TransactionOutcome::Abort(false),
                Err(e) => TransactionOutcome::Rollback(e),
            }
        })
    }

    /// Validates a new or migrated `AnchorManifest` and monotonically updates the wallet cache
    /// (`l2_anchor_manifests`), incomplete checkout contexts, and unresolved L2 send intents
    /// when `manifest.revision >= existing.revision` (`CORE-021`).
    pub fn update_l2_anchor_manifest(
        &mut self,
        manifest: humoco_proto::AnchorManifest,
        password: Option<&str>,
    ) -> Result<[u8; 32], Error> {
        self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        let anchor_id = manifest
            .effective_anchor_id()
            .map_err(|e| Error::Validation(ValidationError::SecurityViolation(e.into())))?;
        manifest
            .verify_anchor_id(&anchor_id)
            .map_err(|e| Error::Validation(ValidationError::SecurityViolation(e.into())))?;
        manifest
            .verified_committees()
            .map_err(|e| Error::Validation(ValidationError::SecurityViolation(e.into())))?;
        let anchor_hex = hex::encode(anchor_id);
        let new_committee = manifest
            .committee()
            .map_err(|e| Error::Validation(ValidationError::SecurityViolation(e.into())))?;

        self.with_transactional_mut(password, move |wallet, _, _, _| {
            let manifest_to_store = if let Some(existing) =
                wallet.profile.l2_anchor_manifests.get(&anchor_hex)
            {
                if manifest.revision < existing.revision {
                    return TransactionOutcome::Rollback(Error::Validation(
                        ValidationError::SecurityViolation(format!(
                            "Cannot downgrade AnchorManifest from revision {} to {}",
                            existing.revision, manifest.revision
                        )),
                    ));
                }
                if manifest.revision == existing.revision {
                    let mut merged = existing.clone();
                    match merged.merge_same_revision_locators(&manifest) {
                        Ok(false) => return TransactionOutcome::Abort(anchor_id),
                        Ok(true) => merged,
                        Err(reason) => {
                            return TransactionOutcome::Rollback(Error::Validation(
                                ValidationError::SecurityViolation(format!(
                                    "Conflicting AnchorManifest at identical revision {}: {reason}",
                                    manifest.revision
                                )),
                            ));
                        }
                    }
                } else {
                    manifest.clone()
                }
            } else {
                manifest.clone()
            };
            wallet
                .profile
                .l2_anchor_manifests
                .insert(anchor_hex.clone(), manifest_to_store.clone());
            for purchase in wallet.profile.l2_checkout_purchases.values_mut() {
                if !purchase.completed
                    && purchase.context.anchor_id == anchor_id
                    && manifest_to_store.revision >= purchase.context.manifest.revision
                {
                    purchase.context.manifest = manifest_to_store.clone();
                }
            }
            for intent in wallet.profile.l2_send_intents.values_mut() {
                if intent.terminal_resolution.is_none()
                    && intent.anchor_id == anchor_id
                    && manifest_to_store.revision >= intent.manifest.revision
                {
                    intent.manifest = manifest_to_store.clone();
                    intent.collected_receipts.retain(|r| {
                        new_committee.contains(&r.lock_pub)
                            && r.manifest_revision == manifest_to_store.revision
                    });
                }
            }
            TransactionOutcome::Commit(anchor_id)
        })
    }

    /// Creates a guarantor claim (`t_type = "claim"`) bundle for `amount_to_claim` addressed to
    /// `guarantor_id` (supporting partial amounts via automatic L1 split), optionally staging a
    /// durable Sync Lock intent when `l2_mode` is `DurableIntent`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_guarantor_claim_bundle(
        &mut self,
        local_instance_id: &str,
        guarantor_id: &str,
        amount_to_claim: &str,
        standard_toml: &str,
        use_privacy_mode: Option<bool>,
        notes: Option<String>,
        l2_mode: crate::wallet::L2TransferMode,
        password: Option<&str>,
    ) -> Result<
        (
            CreateBundleResult,
            Option<crate::models::l2_intent::L2SendIntent>,
        ),
        Error,
    > {
        self.create_guarantor_claim_bundle_with_companions(
            local_instance_id,
            guarantor_id,
            amount_to_claim,
            standard_toml,
            use_privacy_mode,
            notes,
            l2_mode,
            password,
            |_, _| Ok(Vec::new()),
        )
    }

    /// Atomically commits a guarantor claim bundle, its durable L2 intent, and host-supplied
    /// companion encrypted blobs in a single undo-journaled transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn create_guarantor_claim_bundle_with_companions<F>(
        &mut self,
        local_instance_id: &str,
        guarantor_id: &str,
        amount_to_claim: &str,
        standard_toml: &str,
        use_privacy_mode: Option<bool>,
        notes: Option<String>,
        l2_mode: crate::wallet::L2TransferMode,
        password: Option<&str>,
        build_companions: F,
    ) -> Result<
        (
            CreateBundleResult,
            Option<crate::models::l2_intent::L2SendIntent>,
        ),
        Error,
    >
    where
        F: FnOnce(
            &(
                CreateBundleResult,
                Option<crate::models::l2_intent::L2SendIntent>,
            ),
            &crate::wallet::Wallet,
        ) -> Result<Vec<(String, Vec<u8>)>, Error>,
    {
        self.require_access_mode(AccessMode::DailyPay, password)?;
        let (verified_standard, _) = VoucherStandardDefinition::from_toml(standard_toml)?;
        self.with_transactional_mut(password, |temp_wallet, identity, _, _| {
            match temp_wallet.execute_guarantor_claim(
                identity,
                &verified_standard,
                local_instance_id,
                guarantor_id,
                amount_to_claim,
                use_privacy_mode,
                notes.clone(),
                l2_mode,
            ) {
                Ok(res) => match build_companions(&res, temp_wallet) {
                    Ok(companions) if companions.is_empty() => TransactionOutcome::Commit(res),
                    Ok(companions) => TransactionOutcome::CommitWithCompanionChanges {
                        value: res,
                        writes: companions,
                        deletes: Vec::new(),
                    },
                    Err(e) => TransactionOutcome::Rollback(e),
                },
                Err(Error::DoubleSpendAttemptBlocked { local_instance_id }) => {
                    temp_wallet.update_voucher_status(
                        &local_instance_id,
                        crate::wallet::instance::VoucherStatus::Quarantined {
                            reason: "Self-healing: Detected state inconsistency during guarantor claim attempt.".to_string(),
                        },
                    );
                    TransactionOutcome::CommitAndReturnError(Error::DoubleSpendAttemptBlocked { local_instance_id })
                }
                Err(e) => TransactionOutcome::Rollback(e),
            }
        })
    }

    fn create_transfer_bundle_inner<F>(
        &mut self,
        request: MultiTransferRequest,
        standard_definitions_toml: &HashMap<String, String>,
        archive: Option<&FileVoucherArchive>,
        password: Option<&str>,
        mode: crate::wallet::L2TransferMode,
        build_companions: F,
    ) -> Result<
        (
            CreateBundleResult,
            Vec<crate::models::l2_intent::L2SendIntent>,
        ),
        Error,
    >
    where
        F: FnOnce(
            &CreateBundleResult,
            &crate::wallet::Wallet,
        ) -> Result<Vec<(String, Vec<u8>)>, Error>,
    {
        self.require_access_mode(AccessMode::DailyPay, password)?;
        // Parse the TOML definitions BEFORE the lock/state swap occurs
        let mut verified_definitions = HashMap::new();
        for (uuid, toml_content) in standard_definitions_toml {
            let (def, _) = VoucherStandardDefinition::from_toml(toml_content)?;
            verified_definitions.insert(uuid.clone(), def);
        }

        let (mut res, intents, transferred_states) =
            self.with_transactional_mut(password, |temp_wallet, identity, _, _| {
                match temp_wallet.execute_multi_transfer_and_bundle_deferring_archive(
                    identity,
                    &verified_definitions,
                    request,
                    mode,
                ) {
                    Ok(create_result) => match build_companions(&create_result.0, temp_wallet) {
                        Ok(companions) if companions.is_empty() => {
                            TransactionOutcome::Commit(create_result)
                        }
                        Ok(companions) => TransactionOutcome::CommitWithCompanionChanges {
                            value: create_result,
                            writes: companions,
                            deletes: Vec::new(),
                        },
                        Err(e) => TransactionOutcome::Rollback(e),
                    },
                    // --- SELF-HEALING ---
                    Err(Error::DoubleSpendAttemptBlocked { local_instance_id }) => {
                        temp_wallet.update_voucher_status(
                            &local_instance_id,
                            crate::wallet::instance::VoucherStatus::Quarantined {
                                reason: "Self-healing: Detected state inconsistency during transfer attempt.".to_string(),
                            },
                        );
                        TransactionOutcome::CommitAndReturnError(
                            Error::DoubleSpendAttemptBlocked { local_instance_id },
                        )
                    }
                    Err(e) => TransactionOutcome::Rollback(e),
                }
            })?;

        let user_id = self.with_wallet(|w| w.get_user_id().to_string())?;
        res.forensic_archive_incomplete = crate::wallet::Wallet::archive_transferred_states(
            archive,
            &transferred_states,
            &user_id,
            &verified_definitions,
        );

        Ok((res, intents))
    }

    /// Processes a received transaction or signature bundle.
    pub fn receive_bundle(
        &mut self,
        bundle_data: &[u8],
        standard_definitions_toml: &HashMap<String, String>,
        archive: Option<&FileVoucherArchive>,
        password: Option<&str>,
        force_accept_tolerance_bundle: bool,
    ) -> Result<ProcessBundleResult, Error> {
        self.receive_bundle_with_companions(
            bundle_data,
            standard_definitions_toml,
            archive,
            password,
            force_accept_tolerance_bundle,
            None,
            |_, _| Ok(Vec::new()),
        )
    }

    /// Inspects an incoming container and derives outgoing Layer-2 Sync Lock read targets
    /// (slot `k+1`) for every anchored voucher in the bundle that has a verified manifest locally
    /// or inside the bundle, keyed by `local_instance_id`.
    ///
    /// Vouchers missing any verified manifest are skipped (never fatal) so Core commits them
    /// safely into `PendingReconciliation { has_l2_anchor: true }` instead of aborting offline import.
    pub fn inspect_incoming_bundle_outgoing_targets(
        &self,
        bundle_data: &[u8],
    ) -> Result<Vec<(String, crate::wallet::reconciliation::VoucherLockReadTarget)>, Error> {
        let is_detached_sig =
            crate::models::secure_container::SecureContainer::from_json_bytes(bundle_data)
                .is_ok_and(|c| {
                    c.c == crate::models::secure_container::PayloadType::DetachedSignature
                });
        if is_detached_sig {
            return Ok(Vec::new());
        }
        self.with_unlocked_ref(|wallet, identity, _storage| {
            let bundle =
                crate::services::bundle_processor::open_and_verify_bundle(identity, bundle_data)?;
            let mut targets = Vec::new();
            for voucher in &bundle.vouchers {
                if let Some(anchor_id) = voucher.layer2_anchor {
                    let Some(manifest) =
                        select_best_verified_manifest_for_voucher(wallet, &bundle, &anchor_id)
                    else {
                        continue;
                    };
                    let local_id = crate::wallet::Wallet::calculate_local_instance_id(
                        voucher,
                        &identity.user_id,
                    )?;
                    let target = wallet.build_voucher_read_targets_for_voucher(
                        identity,
                        voucher,
                        Some(manifest),
                    )?;
                    targets.push((local_id, target));
                }
            }
            Ok(targets)
        })
    }

    /// Read-only verification of a single candidate `LockEntry` from a committee server
    /// against an incoming bundle's exact voucher (matched by `local_instance_id`) at outgoing slot `k+1`.
    pub fn verify_incoming_bundle_outgoing_entry(
        &self,
        bundle_data: &[u8],
        local_instance_id: &str,
        entry: &humoco_proto::LockEntry,
    ) -> Result<String, Error> {
        self.with_unlocked_ref(|wallet, identity, _storage| {
            let bundle =
                crate::services::bundle_processor::open_and_verify_bundle(identity, bundle_data)?;
            let voucher = bundle
                .vouchers
                .iter()
                .find(|v| {
                    crate::wallet::Wallet::calculate_local_instance_id(v, &identity.user_id)
                        .ok()
                        .as_deref()
                        == Some(local_instance_id)
                })
                .ok_or_else(|| Error::VoucherNotFound(local_instance_id.to_string()))?;
            let manifest = voucher
                .layer2_anchor
                .and_then(|aid| select_best_verified_manifest_for_voucher(wallet, &bundle, &aid));
            wallet.verify_outgoing_slot_entry(
                identity,
                voucher,
                entry,
                manifest,
                humoco_proto::crypto::DEFAULT_LOCK_POW_BASE_BITS,
            )
        })
    }

    /// Atomically processes a received bundle together with optional verified L2 evidence
    /// (quorum certificates and/or upstream conflict entries) and host-supplied companion blobs
    /// inside a single undo-journaled transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn receive_bundle_with_companions<F>(
        &mut self,
        bundle_data: &[u8],
        standard_definitions_toml: &HashMap<String, String>,
        archive: Option<&FileVoucherArchive>,
        password: Option<&str>,
        force_accept_tolerance_bundle: bool,
        l2_evidence: Option<&crate::models::layer2_api::ReceiveL2Evidence<'_>>,
        build_companions: F,
    ) -> Result<ProcessBundleResult, Error>
    where
        F: FnOnce(
            &ProcessBundleResult,
            &crate::wallet::Wallet,
        ) -> Result<Vec<(String, Vec<u8>)>, Error>,
    {
        if bundle_data.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES {
            return Err(Error::Validation(ValidationError::InvalidTransaction(
                format!(
                    "Container exceeds maximum allowed size ({} > {} bytes)",
                    bundle_data.len(),
                    crate::services::bundle_processor::MAX_CONTAINER_BYTES
                ),
            )));
        }
        let is_detached_sig =
            crate::models::secure_container::SecureContainer::from_json_bytes(bundle_data)
                .is_ok_and(|c| {
                    c.c == crate::models::secure_container::PayloadType::DetachedSignature
                });
        if force_accept_tolerance_bundle {
            self.require_access_mode(AccessMode::Full, password)?;
        }
        if is_detached_sig {
            self.require_access_mode(AccessMode::DailyPay, password)?;
            if l2_evidence.is_some_and(|ev| {
                !ev.quorum_certificates.is_empty()
                    || !ev.competing_entries.is_empty()
                    || !ev.outgoing_slot_states.is_empty()
            }) {
                return Err(Error::Validation(ValidationError::InvalidL2Proof));
            }
        } else {
            self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        }

        let registry = StandardRegistry::from_toml_map(standard_definitions_toml)?;

        self.with_transactional_mut(password, |temp_wallet, identity, storage, auth| {
            let (epoch_start_time, epoch) = match storage.load_seal(auth) {
                Ok(Some(r)) => (Some(r.seal.payload.epoch_start_time), r.seal.payload.epoch),
                Ok(None) => (None, 0),
                Err(e) => return TransactionOutcome::Rollback(e.into()),
            };
            let proc_result = match temp_wallet.process_bundle_with_registry_inner(
                identity,
                bundle_data,
                archive,
                &registry,
                epoch_start_time.as_deref(),
                epoch,
                force_accept_tolerance_bundle,
            ) {
                Ok(res) => res,
                Err(e) => return TransactionOutcome::Rollback(e),
            };

            if let Some(ev) = l2_evidence {
                for (init_t_id, qcs) in ev.quorum_certificates {
                    if let Err(e) = verify_and_insert_qcs(temp_wallet, init_t_id, qcs) {
                        return TransactionOutcome::Rollback(e);
                    }
                }
                if !ev.competing_entries.is_empty() {
                    let opened = match crate::services::bundle_processor::open_and_verify_bundle(
                        identity,
                        bundle_data,
                    ) {
                        Ok(b) => b,
                        Err(e) => return TransactionOutcome::Rollback(e),
                    };
                    for (competing_entry, entry_pow_bits) in ev.competing_entries {
                        match temp_wallet.verify_and_apply_competing_l2_entry_on_bundle(
                            identity,
                            &opened,
                            competing_entry,
                            *entry_pow_bits,
                        ) {
                            Ok(true) => {}
                            Ok(false) => {
                                return TransactionOutcome::Rollback(Error::Validation(
                                    crate::error::ValidationError::InvalidL2Proof,
                                ));
                            }
                            Err(e) => return TransactionOutcome::Rollback(e),
                        }
                    }
                }
            }

            if !is_detached_sig {
                let outgoing_states = l2_evidence.map(|ev| ev.outgoing_slot_states).unwrap_or(&[]);
                if let Err(e) = apply_pre_epoch_outgoing_slot_guard(
                    temp_wallet,
                    identity,
                    &proc_result.involved_vouchers,
                    epoch,
                    epoch_start_time.as_deref(),
                    outgoing_states,
                ) {
                    return TransactionOutcome::Rollback(e);
                }
            }

            match build_companions(&proc_result, temp_wallet) {
                Ok(companions) if companions.is_empty() => TransactionOutcome::Commit(proc_result),
                Ok(companions) => TransactionOutcome::CommitWithCompanionChanges {
                    value: proc_result,
                    writes: companions,
                    deletes: Vec::new(),
                },
                Err(e) => TransactionOutcome::Rollback(e),
            }
        })
    }

    /// Imports a resolution endorsement.
    pub fn import_resolution_endorsement(
        &mut self,
        endorsement: ResolutionEndorsement,
        password: Option<&str>,
    ) -> Result<(), Error> {
        self.require_access_mode(AccessMode::ReceiveOnly, password)?;
        self.with_transactional_mut(password, |temp_wallet, _, _, _| {
            match temp_wallet.add_resolution_endorsement(endorsement) {
                Ok(_) => TransactionOutcome::Commit(()),
                Err(e) => TransactionOutcome::Rollback(e),
            }
        })
    }

    // --- Signature Workflow (from app_signature_handler) ---

    /// Creates a bundle to send a voucher for signing to another participant (e.g. guarantor, notary).
    ///
    /// Embeds the voucher together with its verified local `AnchorManifest` (when present for
    /// anchored vouchers) and optional `anchor_delegations_json` inside the AEAD-encrypted
    /// `SecureContainer` (`SigningRequestBundle`).
    ///
    /// This operation does not modify wallet state and requires no saving.
    ///
    /// # Returns
    /// Serialized bytes of the `SecureContainer`, ready for transmission to the signer.
    ///
    /// # Errors
    /// Fails if the wallet is locked, the caller lacks `DailyPay` access, the requested voucher
    /// does not exist, `anchor_delegations_json` violates bounds or `N=0` invariants, or the local
    /// manifest fails `verify_anchor_id`.
    pub fn create_signing_request_bundle(
        &self,
        local_instance_id: &str,
        config: ContainerConfig,
        anchor_delegations_json: Option<&str>,
        password: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        self.require_access_mode(AccessMode::DailyPay, password)?;
        self.with_unlocked_ref(|wallet, identity, _| {
            wallet.create_signing_request(
                identity,
                local_instance_id,
                config,
                anchor_delegations_json,
            )
        })
    }

    /// Opens a received `SecureContainer` containing a signing request (`SigningRequestBundle`),
    /// verifies container integrity, envelope signature, and anchor invariants, and returns the
    /// bundle for review (preview).
    ///
    /// This operation does not modify wallet state.
    ///
    /// # Returns
    /// The authenticated [`crate::models::signature::SigningRequestBundle`] to be reviewed and signed.
    pub fn open_voucher_signing_request(
        &self,
        container_bytes: &[u8],
        password: Option<&str>,
    ) -> Result<crate::models::signature::SigningRequestBundle, Error> {
        if container_bytes.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES {
            return Err(Error::Validation(
                crate::error::ValidationError::InvalidTransaction(format!(
                    "Signing request container exceeds maximum size ({} > {} bytes)",
                    container_bytes.len(),
                    crate::services::bundle_processor::MAX_CONTAINER_BYTES
                )),
            ));
        }

        self.with_unlocked_ref(|_, identity, _| {
            let container =
                crate::models::secure_container::SecureContainer::from_json_bytes(container_bytes)?;

            if !matches!(
                container.c,
                crate::models::secure_container::PayloadType::VoucherForSigning
            ) {
                return Err(Error::App(
                    crate::error::AppError::InvalidPayloadTypeVoucherForSigning,
                ));
            }

            // HMSEC-SA06-09: Strict envelope validation BEFORE payload processing.
            container.verify_integrity()?;

            let payload = container.open(Some(identity), password)?;
            if payload.len() > crate::services::bundle_processor::MAX_DECRYPTED_BUNDLE_BYTES {
                return Err(Error::Validation(
                    crate::error::ValidationError::InvalidTransaction(format!(
                        "Decrypted signing request payload exceeds maximum size ({} > {} bytes)",
                        payload.len(),
                        crate::services::bundle_processor::MAX_DECRYPTED_BUNDLE_BYTES
                    )),
                ));
            }

            // Strict canonical SigningRequestBundle deserialization (zero legacy bare-Voucher fallback).
            let mut bundle =
                crate::models::signature::SigningRequestBundle::from_json_bytes(&payload)?;

            // SECURITY (AUDIT-00-WILDCARD-37 / S05-F6 / P1-OP-07): Fail closed whenever creator_profile.id is missing,
            // and verify container envelope signature against the creator identity.
            let creator_id = bundle
                .voucher
                .creator_profile
                .id
                .as_deref()
                .ok_or_else(|| {
                    Error::Validation(crate::error::ValidationError::InvalidTransaction(
                        "Voucher for signing is missing creator identity".to_string(),
                    ))
                })?;

            if container.signature.is_empty() {
                return Err(Error::Validation(
                    crate::error::ValidationError::InvalidContainerSignature,
                ));
            }
            container.verify_container_signature(creator_id)?;

            // Fail-closed anchor manifest and delegation bounds validation.
            bundle.validate_and_normalize()?;

            // Verify cryptographic voucher draft integrity (`voucher_id`, `init`, date logic, creator & co-signer signatures).
            crate::services::voucher_validation::verify_signing_request_voucher_integrity(
                &bundle.voucher,
            )?;

            Ok(bundle)
        })
    }

    /// Creates a detached signature in response to a signing request.
    ///
    /// This operation is called by the signer and stores the witnessed voucher
    /// in the local wallet under `Endorsed` status as an audit log.
    ///
    /// # Returns
    /// Serialized bytes of the `SecureContainer` with the signature, ready for return transmission.
    ///
    /// # Errors
    /// Fails if the signer's wallet is locked or saving fails.
    pub fn create_detached_signature_response_bundle(
        &mut self,
        voucher_to_sign: &Voucher,
        role: &str,
        statement: Option<&str>,
        signer_details: Option<PublicProfile>,
        config: ContainerConfig,
        password: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        self.create_detached_signature_response_bundle_with_tickets(
            voucher_to_sign,
            role,
            statement,
            signer_details,
            Vec::new(),
            config,
            password,
        )
    }

    /// Creates a detached signature response carrying optional bound Sync Lock `GenesisTicket`s
    /// for co-signer-nominated servers, reusing any matching `Endorsed` `signature_id` for
    /// idempotent offline-to-online re-delivery.
    #[allow(clippy::too_many_arguments)]
    pub fn create_detached_signature_response_bundle_with_tickets(
        &mut self,
        voucher_to_sign: &Voucher,
        role: &str,
        statement: Option<&str>,
        signer_details: Option<PublicProfile>,
        genesis_tickets: Vec<humoco_proto::GenesisTicket>,
        config: ContainerConfig,
        password: Option<&str>,
    ) -> Result<Vec<u8>, Error> {
        self.require_access_mode(AccessMode::Full, password)?;
        self.with_transactional_mut(password, |temp_wallet, identity, _, _| {
            use crate::services::crypto::get_hash_from_slices;
            let normalized_details = signer_details
                .clone()
                .and_then(PublicProfile::normalize_for_signature);
            let normalized_statement =
                match crate::models::signature::validate_and_normalize_signature_statement(
                    statement,
                ) {
                    Ok(s) => s,
                    Err(e) => return TransactionOutcome::Rollback(e),
                };

            let local_id = get_hash_from_slices(&[
                voucher_to_sign.voucher_id.as_bytes(),
                temp_wallet.profile.user_id.as_bytes(),
                role.as_bytes(),
            ]);
            let reusable_sig = if genesis_tickets.is_empty() {
                None
            } else {
                temp_wallet
                    .get_voucher_instance(&local_id)
                    .and_then(|inst| {
                        inst.voucher.signatures.iter().find(|sig| {
                            sig.signer_id == identity.user_id
                                && sig.role == role
                                && sig.statement == normalized_statement
                                && sig.details == normalized_details
                        })
                    })
                    .cloned()
            };

            let (bundle_bytes, signed_sig) = if let Some(existing_sig) = reusable_sig {
                if let Err(e) = temp_wallet.assert_not_known_offender(&identity.user_id) {
                    return TransactionOutcome::Rollback(e);
                }
                if let Some(creator_id) = voucher_to_sign.creator_profile.id.as_deref()
                    && let Err(e) = temp_wallet.assert_not_known_offender(creator_id)
                {
                    return TransactionOutcome::Rollback(e);
                }
                if let Err(e) =
                    voucher_validation::verify_signing_request_voucher_integrity(voucher_to_sign)
                {
                    return TransactionOutcome::Rollback(e);
                }
                if voucher_to_sign.is_to_creator(&identity.user_id) {
                    return TransactionOutcome::Rollback(
                        ValidationError::DuplicateIdentityDetected {
                            signer_id: identity.user_id.clone(),
                        }
                        .into(),
                    );
                }
                let init_t_id = match voucher_to_sign.transactions.first() {
                    Some(tx) => tx.t_id.as_str(),
                    None => {
                        return TransactionOutcome::Rollback(Error::Validation(
                            ValidationError::VoucherHasNoTransactions,
                        ));
                    }
                };
                if let Err(e) = crate::wallet::Wallet::validate_detached_genesis_tickets(
                    &genesis_tickets,
                    voucher_to_sign.layer2_anchor,
                    init_t_id,
                ) {
                    return TransactionOutcome::Rollback(e);
                }
                let detached = DetachedSignature::new(existing_sig.clone())
                    .with_genesis_tickets(genesis_tickets);
                if let Err(e) = detached.validate(init_t_id) {
                    return TransactionOutcome::Rollback(e);
                }
                let payload = match crate::services::utils::to_canonical_json(&detached) {
                    Ok(p) => p,
                    Err(e) => return TransactionOutcome::Rollback(e.into()),
                };
                if payload.len() > crate::services::bundle_processor::MAX_DECRYPTED_BUNDLE_BYTES {
                    return TransactionOutcome::Rollback(Error::Validation(
                        ValidationError::InvalidTransaction(format!(
                            "Detached signature payload exceeds maximum size ({} > {} bytes)",
                            payload.len(),
                            crate::services::bundle_processor::MAX_DECRYPTED_BUNDLE_BYTES
                        )),
                    ));
                }
                let container = match crate::models::secure_container::SecureContainer::seal(
                    identity,
                    &config,
                    payload.as_bytes(),
                    crate::models::secure_container::PayloadType::DetachedSignature,
                ) {
                    Ok(c) => c,
                    Err(e) => return TransactionOutcome::Rollback(e),
                };
                let container_bytes = match serde_json::to_vec(&container) {
                    Ok(b) => b,
                    Err(e) => return TransactionOutcome::Rollback(e.into()),
                };
                if container_bytes.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES {
                    return TransactionOutcome::Rollback(Error::Validation(
                        ValidationError::InvalidTransaction(format!(
                            "Detached signature container exceeds maximum size ({} > {} bytes)",
                            container_bytes.len(),
                            crate::services::bundle_processor::MAX_CONTAINER_BYTES
                        )),
                    ));
                }
                (container_bytes, existing_sig)
            } else {
                let signature_data = DetachedSignature::new(VoucherSignature {
                    role: role.to_string(),
                    statement: statement.map(str::to_string),
                    ..Default::default()
                })
                .with_genesis_tickets(genesis_tickets);

                match temp_wallet.create_detached_signature_response_inner(
                    identity,
                    voucher_to_sign,
                    signature_data,
                    signer_details,
                    config,
                ) {
                    Ok(res) => res,
                    Err(e) => return TransactionOutcome::Rollback(e),
                }
            };

            // Store endorsed voucher copy in local wallet WITH our newly created signature attached
            let mut endorsed_voucher = voucher_to_sign.clone();
            if !endorsed_voucher
                .signatures
                .iter()
                .any(|s| s.signature_id == signed_sig.signature_id)
            {
                endorsed_voucher.signatures.push(signed_sig);
            }

            temp_wallet.add_voucher_instance(
                local_id,
                endorsed_voucher,
                crate::wallet::instance::VoucherStatus::Endorsed {
                    role: role.to_string(),
                },
            );

            TransactionOutcome::Commit(bundle_bytes)
        })
    }

    /// Processes a received detached signature, attaches it to the local voucher, and saves state.
    ///
    /// # Arguments
    /// * `container_bytes` - Raw bytes of the `SecureContainer` containing the signature.
    /// * `standard_toml_content` - Standard content for validation.
    /// * `container_password` - Optional password to open container (for symmetric encryption).
    /// * `wallet_password` - Password to save updated wallet state.
    ///
    /// # Errors
    /// Fails if the wallet is locked, signature is invalid, associated voucher is not found,
    /// or storage access fails.
    pub fn process_and_attach_signature(
        &mut self,
        container_bytes: &[u8],
        standard_definitions_toml: &HashMap<String, String>,
        container_password: Option<&str>,
        wallet_password: Option<&str>,
    ) -> Result<String, Error> {
        self.process_and_attach_signature_with_companions(
            container_bytes,
            standard_definitions_toml,
            container_password,
            wallet_password,
            |_, _| Ok(Vec::new()),
        )
    }

    /// Atomically processes and attaches a detached signature together with host-supplied
    /// companion encrypted blobs inside a single undo-journaled transaction.
    pub fn process_and_attach_signature_with_companions<F>(
        &mut self,
        container_bytes: &[u8],
        standard_definitions_toml: &HashMap<String, String>,
        container_password: Option<&str>,
        wallet_password: Option<&str>,
        build_companions: F,
    ) -> Result<String, Error>
    where
        F: FnOnce(&str, &crate::wallet::Wallet) -> Result<Vec<(String, Vec<u8>)>, Error>,
    {
        self.require_access_mode(AccessMode::DailyPay, wallet_password)?;

        self.with_transactional_mut(wallet_password, |temp_wallet, identity, _, _| {
            // 1. Attach signature to temporary wallet instance.
            let updated_instance_id = match temp_wallet.process_and_attach_signature(
                identity,
                container_bytes,
                container_password,
            ) {
                Ok(id) => id,
                Err(e) => return TransactionOutcome::Rollback(e),
            };

            // 2. Resolve the voucher's exact standard definition by its UUID.
            let instance = match temp_wallet
                .get_voucher_instance(&updated_instance_id)
                .cloned()
            {
                Some(inst) => inst,
                None => {
                    return TransactionOutcome::Rollback(Error::VoucherNotFound(
                        updated_instance_id,
                    ));
                }
            };
            let previous_status = instance.status.clone();
            let standard_uuid = &instance.voucher.voucher_standard.uuid;
            let Some(standard_toml_content) = standard_definitions_toml.get(standard_uuid) else {
                return TransactionOutcome::Rollback(Error::Wallet(
                    crate::error::WalletError::StandardNotFound {
                        uuid: standard_uuid.clone(),
                    },
                ));
            };
            let verified_standard =
                match VoucherStandardDefinition::from_toml(standard_toml_content) {
                    Ok((std_def, _)) => std_def,
                    Err(e) => return TransactionOutcome::Rollback(e),
                };

            let validation_result = voucher_validation::validate_voucher_against_standard(
                &instance.voucher,
                &verified_standard,
            );

            let final_status = match crate::wallet::Wallet::classify_detached_signature_status(
                &previous_status,
                validation_result,
            ) {
                Ok(status) => status,
                Err(fatal_error) => return TransactionOutcome::Rollback(fatal_error),
            };

            temp_wallet.update_voucher_status(&updated_instance_id, final_status);
            match build_companions(&updated_instance_id, temp_wallet) {
                Ok(companions) if companions.is_empty() => {
                    TransactionOutcome::Commit(updated_instance_id)
                }
                Ok(companions) => TransactionOutcome::CommitWithCompanionChanges {
                    value: updated_instance_id,
                    writes: companions,
                    deletes: Vec::new(),
                },
                Err(e) => TransactionOutcome::Rollback(e),
            }
        })
    }

    /// Evaluates the hypothetical impact of adding a signature with the given role and
    /// caller-selected `signer_details` (`None` evaluates a signature with `details: None`,
    /// mirroring `create_detached_signature_response_bundle`).
    ///
    /// # Returns
    /// The `SignatureImpact` detailing if the role is allowed, and any resulting conflicts, resolved rules, or gentle hints.
    pub fn evaluate_signature_suitability(
        &self,
        voucher: &Voucher,
        role: &str,
        standard_toml_content: &str,
        signer_details: Option<PublicProfile>,
    ) -> Result<voucher_validation::SignatureImpact, Error> {
        let (verified_standard, _) = VoucherStandardDefinition::from_toml(standard_toml_content)?;
        voucher_validation::verify_signing_request_voucher_integrity(voucher)?;
        voucher_validation::verify_standard_identity(voucher, &verified_standard)?;

        let user_id = self.with_wallet(|w| w.profile.user_id.clone())?;
        let normalized_details = signer_details.and_then(PublicProfile::normalize_for_signature);

        voucher_validation::evaluate_signature_impact(
            voucher,
            &verified_standard,
            role,
            Some(user_id.as_str()),
            normalized_details.as_ref(),
        )
    }

    /// Removes an additional signature (e.g. from guarantors or witnesses) from a voucher.
    ///
    /// This operation may only be performed by the voucher creator and only
    /// while the voucher is not yet in circulation (only one init transaction present).
    ///
    /// # Arguments
    /// * `local_instance_id` - ID of the voucher in the local wallet.
    /// * `signature_id` - ID of the signature to remove.
    /// * `wallet_password` - Password to save updated wallet state.
    ///
    /// # Returns
    /// A `Result` returning `Ok(())` on success.
    ///
    /// # Errors
    /// Fails if the wallet is locked, signature cannot be removed
    /// (e.g. because voucher is already in circulation or requesting identity is not the creator),
    /// or storage access fails.
    pub fn remove_voucher_signature(
        &mut self,
        local_instance_id: &str,
        signature_id: &str,
        standard_definitions_toml: &HashMap<String, String>,
        wallet_password: Option<&str>,
    ) -> Result<(), Error> {
        self.require_access_mode(AccessMode::DailyPay, wallet_password)?;
        let registry = StandardRegistry::from_toml_map(standard_definitions_toml)?;
        let local_id = local_instance_id.to_string();
        self.with_transactional_mut(wallet_password, |temp_wallet, identity, _, _| {
            if let Err(e) = temp_wallet.remove_signature(identity, &local_id, signature_id) {
                return TransactionOutcome::Rollback(e);
            }
            let Some(instance) = temp_wallet.voucher_store.vouchers.get(&local_id) else {
                return TransactionOutcome::Rollback(Error::VoucherNotFound(local_id.clone()));
            };
            let previous_status = instance.status.clone();
            let std_uuid = &instance.voucher.voucher_standard.uuid;
            let Some(standard) = registry.get(std_uuid) else {
                return TransactionOutcome::Rollback(Error::Wallet(
                    crate::error::WalletError::StandardNotFound {
                        uuid: std_uuid.clone(),
                    },
                ));
            };
            let validation_result =
                voucher_validation::validate_voucher_against_standard(&instance.voucher, standard);
            let final_status = match crate::wallet::Wallet::classify_detached_signature_status(
                &previous_status,
                validation_result,
            ) {
                Ok(status) => status,
                Err(fatal_error) => return TransactionOutcome::Rollback(fatal_error),
            };
            let became_active =
                matches!(final_status, crate::wallet::instance::VoucherStatus::Active);
            temp_wallet.update_voucher_status(&local_id, final_status);
            if became_active && let Err(e) = temp_wallet.scan_and_rebuild_fingerprints() {
                return TransactionOutcome::Rollback(e);
            }
            TransactionOutcome::Commit(())
        })
    }

    /// Deletes an incomplete voucher created by the user before it entered circulation.
    ///
    /// # Arguments
    /// * `local_instance_id` - The local ID of the incomplete voucher.
    /// * `password` - The wallet password (or session-cached if None).
    ///
    /// # Returns
    /// A `Result` returning `Ok(())` on success.
    pub fn delete_incomplete_voucher(
        &mut self,
        local_instance_id: &str,
        password: Option<&str>,
    ) -> Result<(), Error> {
        self.require_access_mode(AccessMode::DailyPay, password)?;
        self.with_transactional_mut(password, |temp_wallet, identity, _, _| {
            match temp_wallet.delete_incomplete_voucher(local_instance_id, &identity.user_id) {
                Ok(()) => TransactionOutcome::Commit(()),
                Err(e) => TransactionOutcome::Rollback(e),
            }
        })
    }

    // --- Gravitational Coin Selection ---

    /// Ranks vouchers for coin selection without requiring write access.
    pub fn rank_vouchers(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        recipient_id: &str,
    ) -> Result<Vec<crate::wallet::coin_selection::RankedVoucher>, Error> {
        self.rank_vouchers_with_context(
            target_amount,
            standard_uuid_filter,
            None,
            recipient_id,
            None,
        )
    }

    /// Ranks vouchers for coin selection with optional WoT score bonuses.
    pub fn rank_vouchers_with_wot(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
    ) -> Result<Vec<crate::wallet::coin_selection::RankedVoucher>, Error> {
        self.rank_vouchers_with_context(
            target_amount,
            standard_uuid_filter,
            None,
            recipient_id,
            wot_bonuses,
        )
    }

    /// Ranks vouchers for coin selection with unlocked identity, test-realm filter, and WoT bonuses.
    pub fn rank_vouchers_with_context(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        is_test_filter: Option<bool>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
    ) -> Result<Vec<crate::wallet::coin_selection::RankedVoucher>, Error> {
        self.rank_vouchers_with_rules(
            target_amount,
            standard_uuid_filter,
            is_test_filter,
            recipient_id,
            wot_bonuses,
            None,
            None,
        )
    }

    /// Ranks vouchers for coin selection enforcing optional per-standard rules and recipient geo.
    #[allow(clippy::too_many_arguments)]
    pub fn rank_vouchers_with_rules(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        is_test_filter: Option<bool>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
        standard_rules: Option<
            &HashMap<String, crate::wallet::coin_selection::StandardSelectionRules>,
        >,
        recipient_geo: Option<&[String]>,
    ) -> Result<Vec<crate::wallet::coin_selection::RankedVoucher>, Error> {
        self.with_wallet_and_identity(|wallet, identity| {
            wallet.rank_vouchers_with_rules(
                Some(identity),
                target_amount,
                standard_uuid_filter,
                is_test_filter,
                recipient_id,
                wot_bonuses,
                standard_rules,
                recipient_geo,
            )
        })?
    }

    /// Prepares a gravitational transfer plan without requiring write access.
    pub fn prepare_transfer(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        recipient_id: &str,
    ) -> Result<crate::wallet::coin_selection::TransferPlan, Error> {
        self.prepare_transfer_with_context(
            target_amount,
            standard_uuid_filter,
            None,
            recipient_id,
            None,
        )
    }

    /// Prepares a gravitational transfer plan with optional WoT score bonuses.
    pub fn prepare_transfer_with_wot(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
    ) -> Result<crate::wallet::coin_selection::TransferPlan, Error> {
        self.prepare_transfer_with_context(
            target_amount,
            standard_uuid_filter,
            None,
            recipient_id,
            wot_bonuses,
        )
    }

    /// Prepares a gravitational transfer plan with unlocked identity, test-realm filter, and WoT bonuses.
    pub fn prepare_transfer_with_context(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        is_test_filter: Option<bool>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
    ) -> Result<crate::wallet::coin_selection::TransferPlan, Error> {
        self.prepare_transfer_with_rules(
            target_amount,
            standard_uuid_filter,
            is_test_filter,
            recipient_id,
            wot_bonuses,
            None,
            None,
        )
    }

    /// Prepares a gravitational transfer plan enforcing optional per-standard rules and recipient geo.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_transfer_with_rules(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        is_test_filter: Option<bool>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
        standard_rules: Option<
            &HashMap<String, crate::wallet::coin_selection::StandardSelectionRules>,
        >,
        recipient_geo: Option<&[String]>,
    ) -> Result<crate::wallet::coin_selection::TransferPlan, Error> {
        self.with_wallet_and_identity(|wallet, identity| {
            wallet.prepare_transfer_with_rules(
                Some(identity),
                target_amount,
                standard_uuid_filter,
                is_test_filter,
                recipient_id,
                wot_bonuses,
                standard_rules,
                recipient_geo,
            )
        })?
    }

    /// Returns a deduplicated overview of all given and received co-signatures in the wallet.
    pub fn get_endorsement_overview(&self) -> Result<crate::wallet::EndorsementOverview, Error> {
        let now = crate::services::utils::get_current_timestamp();
        self.with_wallet(|wallet| wallet.get_endorsement_overview(&now))?
    }
}
