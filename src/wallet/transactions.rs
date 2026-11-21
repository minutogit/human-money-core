//! # src/wallet/transactions.rs
//!
//! Contains the core logic for creating and processing
//! transactions and bundles (bundle creation, bundle reception,
//! single/multi transfers) as well as the signature workflow
//! (requesting, creating, processing signatures).
//! This module consolidates the former `transaction_handler.rs` and
//! `signature_handler.rs` into a single coherent domain.
//!
//! **Decoupled persistence (Phase 2):** All methods in this module are
//! pure in-memory state machines. They mutate only `Wallet` fields
//! (`voucher_store`, `*_fingerprints`, `pending_events`, …) and take
//! **no** `&mut FileStorage`. Durable 2-phase commit (staging →
//! `store_binding_hash` → `write_generation`) is owned exclusively by
//! `FileStorage::commit_wallet_atomic`.

use super::types::{CreateBundleResult, MultiTransferRequest, ProcessBundleResult};
use crate::archive::FileVoucherArchive;
use crate::error::{ValidationError, VoucherCoreError};
use crate::models::profile::{TransactionBundleHeader, TransactionDirection, UserIdentity};
use crate::models::secure_container::{ContainerConfig, PayloadType, SecureContainer};
use crate::models::signature::DetachedSignature;
use crate::models::voucher::Voucher;
use crate::models::voucher_standard_definition::VoucherStandardDefinition;
use crate::services::crypto::get_hash;
use crate::services::utils::to_canonical_json;
use crate::services::voucher_validation::{StandardRegistry, ValidationPipeline};
use crate::services::{bundle_processor, conflict_manager};
use crate::wallet::Wallet;
use crate::wallet::conflicts::resolve_conflict_offline;
use crate::wallet::instance::VoucherStatus;
use rust_decimal::Decimal;
use std::collections::HashMap;
use std::str::FromStr;

const MAX_COUNTERPARTY_NAME_CHARS: usize = 64;

/// HMSEC-SA06-10: True for Unicode format/invisible characters that are
/// commonly abused for spoofing or rendering manipulation (zero-width
/// characters, joiners, bidi embedding/overrides, BOM-class marks).
fn is_invisible_format_char(c: char) -> bool {
    matches!(c as u32,
        0x200B..=0x200F       // ZWSP, ZWNJ, ZWJ, LRM, RLM
        | 0x202A..=0x202E     // bidi embedding & pop-directional formats
        | 0x2060..=0x206F     // word joiner & invisible operators
        | 0xFEFF              // zero-width no-break space / BOM
    )
}

/// HMSEC-SA06-10: Sanitizes an attacker-supplied display name before it is
/// stored in the local event feed (`EventBffData.counterparty_name`) or the
/// persistent bundle metadata history. Control characters and invisible
/// format characters are stripped and the length is bounded. This preserves
/// the display purpose of the field while removing injection and log-bloat
/// vectors. It deliberately does NOT touch `counterparty_id`, whose
/// retention is protected intentional design for offline forensics
/// (HMSEC-SA06-05).
fn sanitize_display_name(raw: Option<String>) -> Option<String> {
    let cleaned: String = raw?
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format_char(*c))
        .take(MAX_COUNTERPARTY_NAME_CHARS)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

// ---------------------------------------------------------------------------
// Helper functions for de-nesting and deduplication (refactoring plan)
// ---------------------------------------------------------------------------

/// Derives the identity-bound change key using the identity's IKM and the
/// transaction's `prev_hash`.
///
/// Delegates to the canonical implementation in `crate::services::crypto`.
fn derive_deterministic_change_key(
    identity: &UserIdentity,
    prev_hash: &str,
) -> Result<crate::services::crypto::EphemeralKey, VoucherCoreError> {
    crate::services::crypto::derive_deterministic_change_key(
        &identity.signing_key,
        &identity.user_id,
        prev_hash,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L2TransferMode {
    Offline,
    DurableIntent(u32),
}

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
            }
            if let Some(init) = v.transactions.first() {
                if let Some(sig_hex) = self.profile.l2_root_mig_sigs.get(&init.t_id)
                    && humoco_proto::types::decode_hex_fixed::<64>(sig_hex).is_ok()
                {
                    root_mig_sigs.insert(init.t_id.clone(), sig_hex.clone());
                }
                if let Some(qcs) = self.profile.l2_quorum_certificates.get(&init.t_id) {
                    quorum_certificates.extend(qcs.iter().cloned());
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

    /// Processes a serialized `SecureContainer` containing a `TransactionBundle`.
    ///
    /// SECURITY (HMSEC-SA04-04): Receiving a bundle must be an all-or-nothing
    /// operation. The ingestion loop below commits voucher instances
    /// incrementally; if a LATER member of the bundle fails validation
    /// (unknown standard UUID, standard violation, undecryptable privacy
    /// guard), the already-committed members would otherwise persist as
    /// phantom vouchers while the Layer-1 replay gate (`bundle_meta_store`)
    /// and the event log never learn about them. Mirroring the send path's
    /// temporary-wallet transactional pattern, we snapshot the wallet before
    /// any mutation and roll back completely when processing returns `Err`.
    pub fn process_encrypted_transaction_bundle(
        &mut self,
        identity: &UserIdentity,
        container_bytes: &[u8],
        archive: Option<&FileVoucherArchive>,
        standard_definitions: &HashMap<String, VoucherStandardDefinition>,
    ) -> Result<ProcessBundleResult, VoucherCoreError> {
        // Transactional approach (see HMSEC-SA04-04): operate on a snapshot so
        // every error path below restores the exact pre-processing state.
        let rollback_snapshot = self.clone();
        match self.process_encrypted_transaction_bundle_inner(
            identity,
            container_bytes,
            archive,
            standard_definitions,
        ) {
            Ok(result) => Ok(result),
            Err(err) => {
                *self = rollback_snapshot;
                Err(err)
            }
        }
    }

    /// Inner implementation of [`Wallet::process_encrypted_transaction_bundle`]
    /// running on `&mut self`; wrapped for atomic rollback by the public method.
    /// Uses [`StandardRegistry`] + [`ValidationPipeline`] for the linear 4-step
    /// audited validation, reusing the single `open_and_verify_bundle` result.
    fn process_encrypted_transaction_bundle_inner(
        &mut self,
        identity: &UserIdentity,
        container_bytes: &[u8],
        archive: Option<&FileVoucherArchive>,
        standard_definitions: &HashMap<String, VoucherStandardDefinition>,
    ) -> Result<ProcessBundleResult, VoucherCoreError> {
        // Build registry from definitions, verifying UUIDs, invariants & signatures once per standard.
        let registry = StandardRegistry::from_definitions(standard_definitions)?;
        self.process_bundle_with_registry_inner(
            identity,
            container_bytes,
            archive,
            &registry,
            None,
            0,
            false,
        )
    }

    pub(crate) fn classify_detached_signature_status(
        previous_status: &VoucherStatus,
        validation_result: Result<(), VoucherCoreError>,
    ) -> Result<VoucherStatus, VoucherCoreError> {
        let new_status = match validation_result {
            Ok(_) => VoucherStatus::Active,
            Err(
                err @ VoucherCoreError::Validation(ValidationError::StandardUuidMismatch { .. }),
            )
            | Err(err @ VoucherCoreError::Standard(_)) => return Err(err),
            Err(VoucherCoreError::Validation(
                ref validation_err @ (ValidationError::MissingRequiredSignature { .. }
                | ValidationError::CountOutOfBounds { .. }
                | ValidationError::FieldValueCountOutOfBounds { .. }),
            )) if !matches!(
                validation_err,
                ValidationError::CountOutOfBounds { found, min, .. } if *found >= (*min as usize)
            ) && !matches!(
                validation_err,
                ValidationError::FieldValueCountOutOfBounds { found, min, .. } if *found >= *min
            ) =>
            {
                let reasons = vec![crate::ValidationFailureReason::RequiredSignatureMissing {
                    role_description: validation_err.to_string(),
                }];
                VoucherStatus::Incomplete { reasons }
            }
            Err(VoucherCoreError::Validation(ValidationError::BusinessRuleViolated(message))) => {
                let reasons = vec![crate::ValidationFailureReason::BusinessRule { message }];
                VoucherStatus::Incomplete { reasons }
            }
            Err(fatal_error) => return Err(fatal_error),
        };

        // SECURITY (AUDIT-W4-WC-003): only Active or Incomplete vouchers owned/completed by
        // this wallet may transition status upon detached-signature attachment.
        Ok(
            if matches!(
                previous_status,
                VoucherStatus::Active | VoucherStatus::Incomplete { .. }
            ) {
                new_status
            } else {
                previous_status.clone()
            },
        )
    }

    /// Registry-aware inner that performs a single `open_and_verify_bundle`
    /// and delegates to [`ValidationPipeline::validate_incoming_bundle`] for the
    /// 4-step linearized validation (reusing the decrypted bundle).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn process_bundle_with_registry_inner(
        &mut self,
        identity: &UserIdentity,
        container_bytes: &[u8],
        archive: Option<&FileVoucherArchive>,
        registry: &StandardRegistry,
        epoch_start_time: Option<&str>,
        epoch: u32,
        force_accept: bool,
    ) -> Result<ProcessBundleResult, VoucherCoreError> {
        if container_bytes.len() > bundle_processor::MAX_CONTAINER_BYTES {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction(format!(
                    "Container exceeds maximum allowed size ({} > {} bytes)",
                    container_bytes.len(),
                    bundle_processor::MAX_CONTAINER_BYTES
                )),
            ));
        }

        // If a signature container is received, handle it as a detached signature
        if let Ok(deserialized_container) =
            serde_json::from_slice::<SecureContainer>(container_bytes)
            && matches!(deserialized_container.c, PayloadType::DetachedSignature)
        {
            let updated_instance_id =
                self.process_and_attach_signature(identity, container_bytes, None)?;
            let instance = self
                .voucher_store
                .vouchers
                .get(&updated_instance_id)
                .ok_or_else(|| VoucherCoreError::VoucherNotFound(updated_instance_id.clone()))?;
            let previous_status = instance.status.clone();
            let standard_uuid = instance.voucher.voucher_standard.uuid.clone();
            let standard_def = registry.get(&standard_uuid).ok_or_else(|| {
                crate::Error::Wallet(crate::error::WalletError::StandardNotFound {
                    uuid: standard_uuid,
                })
            })?;

            let validation_result =
                crate::services::voucher_validation::validate_voucher_against_standard(
                    &instance.voucher,
                    standard_def,
                );
            let final_status =
                Self::classify_detached_signature_status(&previous_status, validation_result)?;

            self.update_voucher_status(&updated_instance_id, final_status.clone());
            if matches!(final_status, VoucherStatus::Active) {
                self.scan_and_rebuild_fingerprints()?;
            }

            return Ok(ProcessBundleResult::default());
        }

        let mut bundle = bundle_processor::open_and_verify_bundle(identity, container_bytes)?;

        // Sidecars are optional for legacy offline deeds. Supplied sidecars
        // must match the actual immutable L1 transaction, not just an owner claim.
        let tx_count: usize = bundle.vouchers.iter().map(|v| v.transactions.len()).sum();
        if bundle.causal_outputs.len() > tx_count {
            return Err(VoucherCoreError::Validation(
                crate::error::ValidationError::SecurityViolation("excess output sidecars".into()),
            ));
        }
        for (id, proof) in &bundle.causal_outputs {
            let (voucher, tx) = bundle
                .vouchers
                .iter()
                .find_map(|v| {
                    v.transactions
                        .iter()
                        .find(|tx| &tx.t_id == id)
                        .map(|tx| (v, tx))
                })
                .ok_or_else(|| {
                    VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                        "unknown output sidecar".into(),
                    ))
                })?;
            crate::services::l2_causality::validate_output_proof(voucher, tx, proof)?;
        }
        self.profile
            .l2_causal_outputs
            .extend(bundle.causal_outputs.clone());

        const MAX_GENESIS_TICKETS_PER_ANCHOR: usize = humoco_proto::MAX_COMMITTEE_SIZE;
        const MAX_QCS_PER_VOUCHER: usize = 256;
        if bundle.genesis_tickets.len()
            > bundle.anchor_manifests.len().max(1) * MAX_GENESIS_TICKETS_PER_ANCHOR
        {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction(format!(
                    "Too many genesis tickets in bundle: {} exceeds maximum {}",
                    bundle.genesis_tickets.len(),
                    bundle.anchor_manifests.len().max(1) * MAX_GENESIS_TICKETS_PER_ANCHOR
                )),
            ));
        }
        if bundle.quorum_certificates.len() > MAX_QCS_PER_VOUCHER {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction(format!(
                    "Too many quorum certificates in bundle: {} exceeds maximum {}",
                    bundle.quorum_certificates.len(),
                    MAX_QCS_PER_VOUCHER
                )),
            ));
        }

        for (anchor_key, manifest) in &bundle.anchor_manifests {
            let expected_anchor = manifest.effective_anchor_id().map_err(|e| {
                VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                    format!("invalid AnchorManifest in bundle: {e}"),
                ))
            })?;
            manifest.verify_anchor_id(&expected_anchor).map_err(|e| {
                VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                    format!("invalid AnchorManifest migration chain in bundle: {e}"),
                ))
            })?;
            let anchor_hex = hex::encode(expected_anchor);
            if anchor_key != &anchor_hex {
                return Err(VoucherCoreError::Validation(
                    crate::error::ValidationError::SecurityViolation(
                        "bundle AnchorManifest map key mismatches effective_anchor_id".into(),
                    ),
                ));
            }
            let matches_voucher = bundle
                .vouchers
                .iter()
                .any(|v| v.layer2_anchor == Some(expected_anchor));
            if !matches_voucher && !bundle.vouchers.is_empty() {
                return Err(VoucherCoreError::Validation(
                    crate::error::ValidationError::SecurityViolation(
                        "bundle AnchorManifest effective_anchor_id mismatches voucher.layer2_anchor"
                            .into(),
                    ),
                ));
            }
            let keep_new = self
                .profile
                .l2_anchor_manifests
                .get(&anchor_hex)
                .map(|existing| manifest.revision > existing.revision)
                .unwrap_or(true);
            if keep_new {
                self.profile
                    .l2_anchor_manifests
                    .insert(anchor_hex.clone(), manifest.clone());
            }

            let valid_tickets: Vec<humoco_proto::GenesisTicket> = bundle
                .genesis_tickets
                .iter()
                .filter(|t| {
                    t.verify()
                        && t.anchor_id == expected_anchor
                        && t.retain_until_quarter == manifest.retain_until_quarter
                })
                .cloned()
                .collect();
            if !valid_tickets.is_empty() {
                self.profile
                    .l2_genesis_tickets
                    .insert(anchor_hex, valid_tickets);
            }

            for anchored_v in bundle
                .vouchers
                .iter()
                .filter(|v| v.layer2_anchor == Some(expected_anchor))
            {
                if let Some(init) = anchored_v.transactions.first()
                    && let Some(rms) = bundle.root_mig_sig_for(&init.t_id)
                    && let (Ok(slot_ds), Ok(sender_pub)) = (
                        crate::services::crypto::decode_bs58_fixed::<32>(&init.t_id, "init.t_id"),
                        init.sender_ephemeral_pub
                            .as_deref()
                            .ok_or(crate::Error::Wallet(
                                crate::error::WalletError::MissingSenderEphemeralPub,
                            ))
                            .and_then(|s| {
                                crate::services::crypto::decode_bs58_fixed::<32>(
                                    s,
                                    "init.sender_ephemeral_pub",
                                )
                            }),
                    )
                {
                    let root_slot = humoco_proto::derive_slot(&expected_anchor, &slot_ds);
                    if humoco_proto::verify_root_mig_auth(
                        &expected_anchor,
                        &root_slot,
                        &sender_pub,
                        &manifest.authority.creator_mig_pub,
                        &rms,
                    ) {
                        self.profile
                            .l2_root_mig_sigs
                            .insert(init.t_id.clone(), hex::encode(rms));
                    }
                }
            }

            if !bundle.quorum_certificates.is_empty()
                && let Ok(committees) = manifest.verified_committees()
            {
                let verified_qcs: Vec<humoco_proto::QuorumCertificate> = bundle
                    .quorum_certificates
                    .iter()
                    .filter(|qc| {
                        committees.iter().any(|committee| {
                            qc.verify_with_anchor(
                                committee,
                                &expected_anchor,
                                manifest.retain_until_quarter,
                            )
                            .is_ok()
                        })
                    })
                    .cloned()
                    .collect();
                if !verified_qcs.is_empty() {
                    for v in &bundle.vouchers {
                        if v.layer2_anchor == Some(expected_anchor)
                            && let Some(init) = v.transactions.first()
                        {
                            let voucher_slots: std::collections::HashSet<[u8; 32]> = v
                                .transactions
                                .iter()
                                .filter_map(|tx| {
                                    crate::services::l2_gateway::derive_challenge_tag_bytes(tx)
                                        .ok()
                                        .map(|ds| humoco_proto::derive_slot(&expected_anchor, &ds))
                                })
                                .collect();
                            let entry = self
                                .profile
                                .l2_quorum_certificates
                                .entry(init.t_id.clone())
                                .or_default();
                            for qc in &verified_qcs {
                                if voucher_slots.contains(&qc.slot)
                                    && entry.len() < MAX_QCS_PER_VOUCHER
                                    && !entry
                                        .iter()
                                        .any(|e| e.slot == qc.slot && e.child_lock == qc.child_lock)
                                {
                                    entry.push(qc.clone());
                                }
                            }
                        }
                    }
                }
            }
        }

        // HMSEC-SA06-10: The sender_profile_name is attacker-controlled
        // display metadata. Sanitize it ONCE at the ingestion point (after
        // all cryptographic verification) so every downstream consumer —
        // event feed, bundle metadata history, transfer summary details —
        // only ever sees a bounded, control-character-free name. This is a
        // local-storage/display transformation and does not interfere with
        // the already-completed bundle signature verification.
        bundle.sender_profile_name = sanitize_display_name(bundle.sender_profile_name);

        // HMSEC-AUDIT-W4-PRIV-701: The notes field is attacker-controlled free-text
        // metadata. Sanitize and bound it ONCE at network ingestion after cryptographic
        // verification, before bundle metadata history is persisted.
        bundle.notes = sanitize_display_name(bundle.notes);

        // --- LAYER 0: BUNDLE-RECIPIENT CHECK ---
        // Prevents a wallet from accepting a bundle explicitly addressed to another
        // instance (e.g. mobile vs. PC) of the same user (SAI).
        if bundle.recipient_id != identity.user_id
            && bundle.recipient_id != crate::models::voucher::ANONYMOUS_ID
        {
            return Err(VoucherCoreError::BundleRecipientMismatch {
                expected: identity.user_id.clone(),
                found: bundle.recipient_id.clone(),
            });
        }

        // --- LAYER 1: BUNDLE-ID REPLAY PROTECTION ---
        // Immediately rejects an identical bundle that has already been processed.
        if self
            .bundle_meta_store
            .history
            .contains_key(&bundle.bundle_id)
        {
            return Err(VoucherCoreError::BundleAlreadyProcessed {
                bundle_id: bundle.bundle_id.clone(),
            });
        }

        // --- WEB OF TRUST: KNOWN OFFENDER BLOCKING (Paket 6) ---
        // If force_accept is false, reject bundles where the sender or any voucher creator
        // is classified as a KnownOffender in the local proof store.
        if !force_accept {
            use crate::models::conflict::TrustStatus;
            if let TrustStatus::KnownOffender(proof_id) = self.check_reputation(&bundle.sender_id) {
                return Err(VoucherCoreError::KnownOffenderTransactionBlocked {
                    id: bundle.sender_id.clone(),
                    proof_id,
                });
            }

            for voucher in &bundle.vouchers {
                if let Some(creator_id) = &voucher.creator_profile.id {
                    if let TrustStatus::KnownOffender(proof_id) = self.check_reputation(creator_id)
                    {
                        return Err(VoucherCoreError::KnownOffenderTransactionBlocked {
                            id: creator_id.clone(),
                            proof_id,
                        });
                    }
                }
            }
        }

        // --- LINEAR VALIDATION PIPELINE (Phase 1) ---
        // Centralized 4-step audited validation reusing the single decrypted bundle
        // and the cached registry (no repeated TOML parsing, no repeated standard
        // signature verification per uuid, no second bundle decryption).
        ValidationPipeline::validate_incoming_bundle(
            &bundle,
            identity,
            registry,
            epoch_start_time,
            epoch,
            force_accept,
        )?;

        // --- LAYER 2: FINGERPRINT REPLAY PROTECTION ---
        // Rejects a NEW bundle containing vouchers whose latest transaction
        // (fingerprint) is already known. Prevents modified replay attacks.
        self.check_bundle_fingerprints_against_history(&bundle.vouchers)?;
        // --- END REPLAY PROTECTION ---

        // Take ownership of gossip data without cloning (streamlining).
        let forwarded_fingerprints = std::mem::take(&mut bundle.forwarded_fingerprints);
        let quarantine_pairs = std::mem::take(&mut bundle.quarantine_pairs);
        let received_vouchers = bundle.vouchers.clone();
        // Capture sender metadata before consuming `bundle.vouchers` via `into_iter()`.
        let bundle_sender_id = bundle.sender_id.clone();
        let bundle_sender_profile_name = bundle.sender_profile_name.clone();
        let bundle_notes = bundle.notes.clone();

        // Initialize the new result structures
        let mut transfer_summary = super::types::TransferSummary::default();
        let mut involved_vouchers = Vec::new();
        let mut involved_vouchers_details = Vec::new();

        // Header must be created before consuming `bundle.vouchers` (into_iter moves the vec).
        let header = bundle.to_header(TransactionDirection::Received);

        // --- INGESTION PASS (Phase 2) ---
        // Consumes the bundle's vouchers exactly once via `into_iter()`, adding them
        // to the store and building the transfer summary. Uses cached standards.
        for voucher in bundle.vouchers.into_iter() {
            // CORRECTION: The `retain` logic was removed. It was the cause of
            // failed double-spend detection, as it incorrectly removed one of the two
            // conflicting voucher instances.
            let local_id = Self::calculate_local_instance_id(&voucher, &identity.user_id)?;

            // Guard against same-t_id equivocations overwriting an existing instance
            // (preserving existing status/evidence before conflict detection runs).
            if !self.voucher_store.vouchers.contains_key(&local_id) {
                self.add_voucher_instance(local_id.clone(), voucher.clone(), VoucherStatus::Active);
            }

            // --- TransferSummary logic ---
            involved_vouchers.push(local_id.clone());

            let standard_uuid = &voucher.voucher_standard.uuid;
            let standard = registry.get(standard_uuid).expect(
                "Standard must have been validated and cached in registry; missing entry is a logic error",
            );

            let last_tx = voucher.transactions.last().ok_or_else(|| {
                crate::Error::Wallet(crate::error::WalletError::MissingTransactions)
            })?;

            let display_currency = super::format_bff_name(
                voucher
                    .nominal_value
                    .abbreviation
                    .as_deref()
                    .unwrap_or(&voucher.nominal_value.unit),
                voucher.non_redeemable_test_voucher,
            );

            // Fungible currency units are summed; non-fungible items are counted as distinct certificates.
            transfer_summary.add_voucher_entry(
                display_currency,
                &last_tx.amount,
                standard.immutable.features.balances_are_summable,
            )?;

            involved_vouchers_details.push(super::types::InvolvedVoucherInfo {
                local_instance_id: local_id.clone(),
                voucher_id: voucher.voucher_id.clone(),
                standard_name: standard.immutable.identity.name.clone(),
                unit: voucher.nominal_value.unit.clone(),
                amount: last_tx.amount.clone(),
                allow_partial_transfers: standard.immutable.features.allow_partial_transfers,
                is_test_voucher: voucher.non_redeemable_test_voucher,
                display_currency: super::format_bff_name(
                    voucher
                        .nominal_value
                        .abbreviation
                        .as_deref()
                        .unwrap_or(&voucher.nominal_value.unit),
                    voucher.non_redeemable_test_voucher,
                ),
                display_standard_name: super::format_bff_name(
                    &voucher.voucher_standard.name,
                    voucher.non_redeemable_test_voucher,
                ),
                counterparty_id: Self::extract_sender_from_transaction(last_tx, identity)
                    .or_else(|| Some(bundle_sender_id.clone())),
                counterparty_name: bundle_sender_profile_name.clone(),
            });
        }

        // DeadQuorumSwap auto-archiving: when the original creator delivers an equivalent,
        // non-test, distinct-anchor replacement voucher tagged with `swap:<old_voucher_id>`,
        // archive any matching active anchored holder instances.
        if let Some(old_vid) = bundle_notes
            .as_deref()
            .and_then(|n| n.trim().strip_prefix("swap:"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let parse_creator_pk = |voucher: &Voucher| {
                voucher.creator_profile.id.as_deref().and_then(|cid| {
                    crate::services::crypto::ValidatedUserId::parse(cid)
                        .ok()
                        .map(|v| *v.public_key())
                })
            };
            let sender_pk = crate::services::crypto::ValidatedUserId::parse(&bundle_sender_id)
                .ok()
                .map(|v| *v.public_key());
            if let Some(spk) = sender_pk {
                let mut archived_ids = Vec::new();
                for (lid, inst) in self.voucher_store.vouchers.iter_mut() {
                    if !matches!(inst.status, VoucherStatus::Active)
                        || inst.voucher.voucher_id != old_vid
                        || parse_creator_pk(&inst.voucher) != Some(spk)
                    {
                        continue;
                    }
                    let Some(old_anchor) = inst.voucher.layer2_anchor else {
                        continue;
                    };
                    let old_balance = inst.voucher.spendable_balance(None, Some(identity));
                    let mut replacement_total = Decimal::ZERO;
                    for repl in &received_vouchers {
                        if repl.voucher_id != inst.voucher.voucher_id
                            && parse_creator_pk(repl) == Some(spk)
                            && repl.voucher_standard.uuid == inst.voucher.voucher_standard.uuid
                            && repl.non_redeemable_test_voucher
                                == inst.voucher.non_redeemable_test_voucher
                            && repl.layer2_anchor.is_some()
                            && repl.layer2_anchor != Some(old_anchor)
                        {
                            let bal = repl.spendable_balance(None, Some(identity));
                            replacement_total = replacement_total.saturating_add(bal);
                        }
                    }
                    if replacement_total > Decimal::ZERO && replacement_total >= old_balance {
                        inst.status = VoucherStatus::Archived;
                        archived_ids.push(lid.clone());
                    }
                }
                for lid in archived_ids {
                    self.profile.l2_send_intents.remove(&lid);
                }
            }
        }

        // [INTENTIONAL DESIGN REQUIREMENT: HOP-BY-HOP OFFLINE FORENSICS IN STEALTH MODE]
        // In Stealth Mode, the public voucher transaction chain (`voucher.transactions`) is anonymized
        // to protect user privacy against third parties and subsequent chain hops.
        // However, in decentralized offline cash, the recipient MUST record the immediate 1-hop sender
        // (`counterparty_id`) in their private, encrypted local event ledger (`TransferReceived`).
        // This hop-by-hop traceability (A -> B -> C) is the ONLY mechanism to resolve offline double-spends
        // and hold fraudsters accountable. Since this ledger is encrypted at rest (PBKDF2 + ChaCha20-Poly1305)
        // and protected by `WalletSeal`, it never leaks across the network.
        // Generate TransferReceived events for each successfully received voucher.
        for info in &involved_vouchers_details {
            let bff_data = crate::models::wallet_event::EventBffData {
                display_currency: info.display_currency.clone(),
                amount: info.amount.clone(),
                is_test_voucher: info.is_test_voucher,
                counterparty_id: info
                    .counterparty_id
                    .clone()
                    .or_else(|| Some(bundle_sender_id.clone())),
                counterparty_name: info.counterparty_name.clone(),
            };
            self.emit_event(
                crate::models::wallet_event::WalletEventType::TransferReceived,
                &info.local_instance_id,
                &info.voucher_id,
                bff_data,
            );
        }

        self.bundle_meta_store.insert(header.clone());

        // NEW: Process all received fingerprints (active and implicit)
        self.process_received_fingerprints(
            &header,
            &received_vouchers,
            &forwarded_fingerprints,
            &quarantine_pairs,
        )?;

        // Fingerprint stores are rebuilt from the VoucherStore on every change.
        // IMPORTANT: Use the Wallet method that preserves history.
        self.scan_and_rebuild_fingerprints()?;

        let check_result = conflict_manager::check_for_double_spend(
            &self.own_fingerprints,
            &self.known_fingerprints,
        );

        // Collect all conflicts (both verifiable and warnings) for processing.
        let mut all_conflicts = check_result.verifiable_conflicts.clone();
        for (hash, fps) in &check_result.unverifiable_warnings {
            all_conflicts.insert(hash.clone(), fps.clone());
        }

        // Collect quarantine events during conflict resolution via unified helper.
        let mut quarantined_events: Vec<(
            String,
            String,
            crate::models::wallet_event::EventBffData,
        )> = Vec::new();

        for fingerprints in all_conflicts.values() {
            let verified_proof = self.verify_and_create_proof(identity, fingerprints, archive)?;

            self.handle_conflicts_and_quarantine(
                fingerprints,
                verified_proof,
                &mut quarantined_events,
            );
        }

        // Record emitted VoucherQuarantined events into pending_events.
        for (local_id, voucher_id, bff_data) in quarantined_events {
            self.emit_event(
                crate::models::wallet_event::WalletEventType::VoucherQuarantined,
                &local_id,
                &voucher_id,
                bff_data,
            );
        }

        Ok(ProcessBundleResult {
            header,
            check_result,
            transfer_summary,
            involved_vouchers,
            involved_vouchers_details,
            wot_sync_json: bundle.wot_sync_json,
            contact_card_json: bundle.contact_card_json,
        })
    }

    /// Unified conflict and quarantine handler.
    ///
    /// Applies offline conflict resolution (`resolve_conflict_offline`),
    /// role determination (Victim vs. Witness), and quarantine-event collection.
    pub(super) fn handle_conflicts_and_quarantine(
        &mut self,
        fingerprints: &[crate::models::conflict::TransactionFingerprint],
        proof_opt: Option<crate::models::conflict::ProofOfDoubleSpend>,
        quarantined_events: &mut Vec<(String, String, crate::models::wallet_event::EventBffData)>,
    ) {
        if let Some(proof) = proof_opt {
            Self::apply_offline_resolution_and_collect(
                &mut self.voucher_store,
                fingerprints,
                quarantined_events,
            );

            // --- Role determination (victim vs. witness) ---
            let mut has_active = false;
            let mut has_quarantined = false;

            for tx in &proof.conflicting_transactions {
                if let Some(instance) = self.find_local_voucher_by_tx_id(&tx.t_id) {
                    if matches!(instance.status, VoucherStatus::Active) {
                        has_active = true;
                    } else if matches!(instance.status, VoucherStatus::Quarantined { .. }) {
                        has_quarantined = true;
                    }
                }
            }

            let conflict_role = if has_quarantined && !has_active {
                crate::models::conflict::ConflictRole::Victim
            } else {
                crate::models::conflict::ConflictRole::Witness
            };

            // IMPORTANT: Persistently store the created proof in the wrapper.
            let entry = crate::models::conflict::ProofStoreEntry {
                proof: proof.clone(),
                local_override: false,
                local_note: None,
                conflict_role,
            };

            self.proof_store
                .proofs
                .insert(proof.proof_id.clone(), entry);
        } else {
            // Fallback: If no strict cryptographic proof can be created
            // (e.g. because data is missing), local cleanup MUST still be performed.
            Self::apply_offline_resolution_and_collect(
                &mut self.voucher_store,
                fingerprints,
                quarantined_events,
            );
        }

        // Propagate double-spend conflict to peers via quarantine_direct_queue (3x delivery)
        if fingerprints.len() >= 2 {
            self.enqueue_quarantine_direct_pair(fingerprints[0].clone(), fingerprints[1].clone());
        }
    }

    /// Enqueues a verified conflict pair into `quarantine_direct_queue` without duplicates.
    pub(crate) fn enqueue_quarantine_direct_pair(
        &mut self,
        p0: crate::models::conflict::TransactionFingerprint,
        p1: crate::models::conflict::TransactionFingerprint,
    ) {
        let already_enqueued = self.active_gossip.quarantine_direct_queue.iter().any(|q| {
            (q.pair[0].t_id == p0.t_id && q.pair[1].t_id == p1.t_id)
                || (q.pair[0].t_id == p1.t_id && q.pair[1].t_id == p0.t_id)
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
        let entry = self
            .known_fingerprints
            .foreign_fingerprints
            .entry(ds_tag_str.clone())
            .or_default();
        if !entry
            .iter()
            .any(|existing| existing.t_id == competing_fp.t_id)
        {
            entry.push(competing_fp.clone());
        }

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

        // Attempt direct SST V4 offender attribution if both spends are present.
        let eph_bytes =
            crate::services::crypto::decode_bs58_fixed::<32>(&local_fp.sender_ephemeral_pub, "eph");
        let offender_id = if let Ok(eph) = eph_bytes
            && let Ok(pt) = crate::services::trap_manager::extract_sst_identity(
                &ds_tag_str,
                &eph,
                &local_fp,
                &competing_fp,
            )
            && let Ok(pk) = ed25519_dalek::VerifyingKey::from_bytes(&pt.compress().to_bytes())
            && let Ok(did) = crate::services::crypto::create_user_id(&pk, None)
        {
            did
        } else {
            format!("ephemeral:{}", local_fp.sender_ephemeral_pub)
        };

        let competing_tx = crate::models::voucher::Transaction {
            t_id: competing_fp.t_id.clone(),
            prev_hash: hop_tx.prev_hash.clone(),
            t_type: if hop_tx.t_type == "init" {
                "init".to_string()
            } else {
                "transfer".to_string()
            },
            sender_ephemeral_pub: Some(competing_fp.sender_ephemeral_pub.clone()),
            layer2_signature: Some(competing_fp.layer2_signature.clone()),
            trap_data: Some(crate::models::voucher::TrapData {
                ds_tag: competing_fp.ds_tag.clone(),
                trap_r: competing_fp.trap_r.clone(),
                trap_s: competing_fp.trap_s.clone(),
            }),
            ..Default::default()
        };
        if let Ok(mut proof) = conflict_manager::create_proof_of_double_spend(
            offender_id.clone(),
            hop_tx.prev_hash.clone(),
            vec![hop_tx.clone(), competing_tx],
            voucher.valid_until.clone(),
            identity,
            voucher.non_redeemable_test_voucher,
        ) {
            proof.fingerprints = vec![local_fp.clone(), competing_fp.clone()];
            proof.suspected_identity = if offender_id.starts_with("ephemeral:") {
                None
            } else {
                Some(offender_id)
            };
            self.proof_store.proofs.insert(
                proof.proof_id.clone(),
                crate::models::conflict::ProofStoreEntry {
                    proof,
                    conflict_role: crate::models::conflict::ConflictRole::Victim,
                    local_override: false,
                    local_note: None,
                },
            );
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

    /// Defense-in-depth spend gate blocking outgoing transfers/claims when any hop in `voucher`
    /// is referenced by an unresolved, non-overridden `Victim` double-spend proof.
    pub fn assert_no_upstream_conflict(&self, voucher: &Voucher) -> Result<(), VoucherCoreError> {
        let tx_ids: std::collections::HashSet<&str> = voucher
            .transactions
            .iter()
            .map(|tx| tx.t_id.as_str())
            .collect();
        let has_blocking_victim_proof = self.proof_store.proofs.values().any(|entry| {
            !entry.local_override
                && entry.conflict_role == crate::models::conflict::ConflictRole::Victim
                && entry
                    .proof
                    .resolutions
                    .as_ref()
                    .is_none_or(|resolutions| resolutions.is_empty())
                && (entry
                    .proof
                    .conflicting_transactions
                    .iter()
                    .any(|tx| tx_ids.contains(tx.t_id.as_str()))
                    || entry
                        .proof
                        .fingerprints
                        .iter()
                        .any(|fp| tx_ids.contains(fp.t_id.as_str())))
        });
        if has_blocking_victim_proof {
            return Err(VoucherCoreError::VoucherInQuarantine);
        }
        Ok(())
    }

    /// Offline resolution helper that captures pre-statuses, runs the
    /// `Earliest Wins` heuristic, and collects newly quarantined events.
    fn apply_offline_resolution_and_collect(
        voucher_store: &mut crate::models::profile::VoucherStore,
        fingerprints: &[crate::models::conflict::TransactionFingerprint],
        quarantined_events: &mut Vec<(String, String, crate::models::wallet_event::EventBffData)>,
    ) {
        let pre_statuses: HashMap<String, VoucherStatus> = voucher_store
            .vouchers
            .iter()
            .filter(|(_, inst)| {
                fingerprints.iter().any(|fp| {
                    inst.voucher
                        .transactions
                        .iter()
                        .any(|tx| tx.t_id == fp.t_id)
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

    /// Performs the state transition for ONE voucher in the wallet.
    ///
    /// This function is the core logic of the transfer. It does NOT perform
    /// bundling and does NOT write to the forensic archive: archive side
    /// effects are performed by the orchestrating caller strictly after its
    /// atomic commit point (HMC-SEC-04-03).
    #[allow(clippy::too_many_arguments)]
    pub fn _execute_single_transfer(
        &mut self,
        identity: &UserIdentity,
        standard_definition: &VoucherStandardDefinition,
        local_instance_id: &str,
        recipient_id: &str,
        amount_to_send: &str,
        use_privacy_mode: Option<bool>,
        counterparty_id: Option<String>,
        counterparty_name: Option<String>,
    ) -> Result<Voucher, VoucherCoreError> {
        let instance = self
            .voucher_store
            .vouchers
            .get(local_instance_id)
            .ok_or_else(|| VoucherCoreError::VoucherNotFound(local_instance_id.to_string()))?;
        if !matches!(instance.status, VoucherStatus::Active) {
            return Err(VoucherCoreError::VoucherNotActive(instance.status.clone()));
        }
        self.assert_no_upstream_conflict(&instance.voucher)?;

        // --- Expiration Gate ---
        // Prevents spending vouchers whose validity period has elapsed.
        if instance.voucher.is_expired(None) {
            return Err(VoucherCoreError::VoucherNotActive(VoucherStatus::Expired));
        }

        // --- Lock for vouchers in the (near) future ---
        // SECURITY (AUDIT-00-WILDCARD-20/21): Compare parsed instants, not raw
        // RFC 3339 strings — lexicographic order diverges from chronological
        // order when offsets differ (e.g. +14:00 vs Z). Also fail-closed on
        // unparseable timestamps (no unwrap panic — attacker-controlled t_time
        // must not abort the host process).
        if let Some(last_tx) = instance.voucher.transactions.last() {
            let now_str = crate::services::utils::get_current_timestamp();
            if let (Ok(last_dt), Ok(now_dt)) = (
                crate::services::voucher_validation::parse_rfc3339_instant(
                    &last_tx.t_time,
                    "Transaction",
                    &last_tx.t_id,
                ),
                chrono::DateTime::parse_from_rfc3339(&now_str),
            ) {
                let last_utc = last_dt.with_timezone(&chrono::Utc);
                let now_utc = now_dt.with_timezone(&chrono::Utc);
                if last_utc > now_utc {
                    let diff = last_utc.signed_duration_since(now_utc);
                    let wait_duration = format!(
                        "{}h {}m {}s",
                        diff.num_hours(),
                        diff.num_minutes() % 60,
                        diff.num_seconds() % 60
                    );
                    return Err(VoucherCoreError::VoucherLockedUntil {
                        until: last_tx.t_time.clone(),
                        now: now_str,
                        wait_duration,
                    });
                }
            }
        }

        let validated_recipient = crate::services::crypto::ValidatedUserId::parse(recipient_id)?;

        let voucher_to_spend = instance.voucher.clone();

        let last_tx = voucher_to_spend
            .transactions
            .last()
            .ok_or_else(|| crate::Error::Wallet(crate::error::WalletError::MissingTransactions))?;
        let prev_hash = get_hash(to_canonical_json(last_tx)?);

        // Privacy Key Logic: RE-DERIVATION (Stateless)
        // We derive the seed directly from Voucher + Identity instead of storing it.
        // IMPORTANT: We must do this BEFORE the double-spend check to know the ephemeral key.
        let sender_ephemeral_key = self.rederive_secret_seed(&voucher_to_spend, identity)?;
        let ephem_pub_str =
            bs58::encode(sender_ephemeral_key.verifying_key().to_bytes()).into_string();

        // CHECK AGAINST ALL KNOWN FINGERPRINTS:
        // We use the 'ds_tag', which is calculated identically in voucher_math
        // (now independent of prefix).
        // This makes proactive checking 100% consistent with the mathematical trap.
        let ds_tag = crate::services::crypto::get_ds_tag(&prev_hash, &ephem_pub_str)?;

        if self
            .own_fingerprints
            .active_fingerprints
            .contains_key(&ds_tag)
            || self.own_fingerprints.history.contains_key(&ds_tag)
        {
            // SELF-HEALING: Return the ID of the voucher that caused the inconsistency.
            // The calling AppService can then move this voucher to quarantine.
            return Err(VoucherCoreError::DoubleSpendAttemptBlocked {
                local_instance_id: local_instance_id.to_string(),
            });
        }

        let (new_voucher_state, _secrets) = voucher_to_spend.create_transaction(
            standard_definition,
            &identity.user_id,
            &identity.signing_key,
            &sender_ephemeral_key,
            validated_recipient.as_str(),
            amount_to_send,
            use_privacy_mode,
        )?;

        let output_proof = crate::services::l2_causality::create_output_proof(
            &new_voucher_state,
            &sender_ephemeral_key,
        )?;
        let created_tx = new_voucher_state.transactions.last().ok_or_else(|| {
            VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(
                "output transaction missing".into(),
            ))
        })?;
        let output_id = created_tx.t_id.clone();

        // Compute new local ID, status, fingerprint, and event payload BEFORE mutating `self`
        // so any fallible step fails without leaving partial RAM mutations.
        let is_sender = created_tx.sender_id.as_ref() == Some(&identity.user_id)
            || (created_tx.sender_id.is_none()
                && created_tx.recipient_id == crate::models::voucher::ANONYMOUS_ID);
        let new_status = if is_sender && created_tx.sender_remaining_amount.is_some() {
            VoucherStatus::Active
        } else {
            VoucherStatus::Archived
        };
        let new_local_id =
            Self::calculate_local_instance_id(&new_voucher_state, &identity.user_id)?;
        let fingerprint =
            conflict_manager::create_fingerprint_for_transaction(created_tx, &new_voucher_state)?;
        let bff_data = crate::models::wallet_event::EventBffData {
            display_currency: crate::wallet::format_bff_name(
                new_voucher_state
                    .nominal_value
                    .abbreviation
                    .as_deref()
                    .unwrap_or(&new_voucher_state.nominal_value.unit),
                new_voucher_state.non_redeemable_test_voucher,
            ),
            amount: amount_to_send.to_string(),
            is_test_voucher: new_voucher_state.non_redeemable_test_voucher,
            counterparty_id,
            counterparty_name,
        };

        // --- ATOMIC RAM COMMIT SECTION (infallible) ---
        self.profile
            .l2_causal_outputs
            .insert(output_id, output_proof);
        self.voucher_store.vouchers.remove(local_instance_id);
        self.add_voucher_instance(new_local_id.clone(), new_voucher_state.clone(), new_status);

        // NOTE (HMC-SEC-04-03): No archive writes here. This method may run on
        // a temporary wallet clone inside a simulated transaction; archiving is
        // a side effect that cannot be rolled back and therefore happens in
        // `execute_multi_transfer_and_bundle` only AFTER the commit succeeded.
        let history_entry = self
            .own_fingerprints
            .history
            .entry(fingerprint.ds_tag.clone())
            .or_default();
        if !history_entry.contains(&fingerprint) {
            history_entry.push(fingerprint);
        }

        // Generate TransferSent event for UI history.
        // ARCHITECTURAL DESIGN REQUIREMENT (Offline Forensics & Hop-by-Hop Traceability):
        // In Stealth/Privacy Mode, the direct sender's local, encrypted wallet event log
        // MUST retain the intended recipient DID (`counterparty_id`), even if the voucher's
        // on-chain transaction is anonymous. If an offline double-spend is investigated later,
        // the local wallet owner must be able to prove and trace to whom they sent the voucher.
        // This is strictly local to the user's sealed storage and is an intentional forensic feature,
        // NOT a security leak.
        self.emit_event(
            crate::models::wallet_event::WalletEventType::TransferSent,
            &new_local_id,
            &new_voucher_state.voucher_id,
            bff_data,
        );

        // IMPORTANT: NO BUNDLE, ONLY THE MUTATED VOUCHER IS RETURNED
        Ok(new_voucher_state)
    }

    /// Performs a 1-to-N transaction (multi-transfer) and creates a single bundle.
    pub fn execute_multi_transfer_and_bundle(
        &mut self,
        identity: &UserIdentity,
        standard_definitions: &HashMap<String, VoucherStandardDefinition>,
        request: MultiTransferRequest,
        archive: Option<&FileVoucherArchive>,
    ) -> Result<CreateBundleResult, VoucherCoreError> {
        self.execute_multi_transfer_and_bundle_inner(
            identity,
            standard_definitions,
            request,
            archive,
            L2TransferMode::Offline,
        )
        .map(|(res, _)| res)
    }

    /// Builds the L1 bundle and durable-intent state together; the host commits
    /// this wallet before dispatch. Offline L1 serialization remains unchanged.
    pub(crate) fn execute_multi_transfer_and_bundle_with_l2_intents(
        &mut self,
        identity: &UserIdentity,
        standard_definitions: &HashMap<String, VoucherStandardDefinition>,
        request: MultiTransferRequest,
        archive: Option<&FileVoucherArchive>,
        pow_base_bits: u32,
    ) -> Result<CreateBundleResult, VoucherCoreError> {
        self.execute_multi_transfer_and_bundle_inner(
            identity,
            standard_definitions,
            request,
            archive,
            L2TransferMode::DurableIntent(pow_base_bits),
        )
        .map(|(res, _)| res)
    }

    fn execute_multi_transfer_and_bundle_inner(
        &mut self,
        identity: &UserIdentity,
        standard_definitions: &HashMap<String, VoucherStandardDefinition>,
        request: MultiTransferRequest,
        archive: Option<&FileVoucherArchive>,
        mode: L2TransferMode,
    ) -> Result<
        (
            CreateBundleResult,
            Vec<crate::models::l2_intent::L2SendIntent>,
        ),
        VoucherCoreError,
    > {
        // TRANSACTIONAL APPROACH:
        // 1. Create a temporary copy of the wallet. All changes are
        //    initially performed on this copy.
        let mut temp_wallet = self.clone();
        if request.sources.is_empty() {
            let _ = crate::services::crypto::ValidatedUserId::parse(&request.recipient_id)?;
        }
        temp_wallet.assert_not_known_offender(&request.recipient_id)?;
        let mut vouchers_for_bundle: Vec<Voucher> = Vec::new();
        let mut ephemeral_intents: Vec<crate::models::l2_intent::L2SendIntent> = Vec::new();
        // NEW: Initialize list for source details
        let mut involved_sources_details: Vec<super::types::InvolvedVoucherInfo> = Vec::new();

        // 2. **Orchestration:** Execute `_execute_single_transfer` for each source on the copy.
        for source in request.sources {
            temp_wallet.assert_no_blocking_l2_intent(&source.local_instance_id)?;
            let instance = temp_wallet
                .voucher_store
                .vouchers
                .get(&source.local_instance_id)
                .ok_or_else(|| {
                    VoucherCoreError::VoucherNotFound(source.local_instance_id.clone())
                })?;

            let standard_uuid = instance.voucher.voucher_standard.uuid.clone();
            let standard_definition =
                standard_definitions.get(&standard_uuid).ok_or_else(|| {
                    crate::Error::Wallet(crate::error::WalletError::StandardNotFound {
                        uuid: standard_uuid.clone(),
                    })
                })?;

            // NEW: Create InvolvedVoucherInfo for the source (BEFORE the transfer)
            // ARCHITECTURAL DESIGN REQUIREMENT (Offline Forensics):
            // We retain the counterparty_id here so the user has an accurate record of
            // the intended destination for each individual voucher in the bundle.
            involved_sources_details.push(super::types::InvolvedVoucherInfo {
                local_instance_id: source.local_instance_id.clone(),
                voucher_id: instance.voucher.voucher_id.clone(),
                standard_name: standard_definition.immutable.identity.name.clone(),
                unit: instance.voucher.nominal_value.unit.clone(),
                amount: source.amount_to_send.clone(),
                allow_partial_transfers: standard_definition
                    .immutable
                    .features
                    .allow_partial_transfers,
                is_test_voucher: instance.voucher.non_redeemable_test_voucher,
                display_currency: super::format_bff_name(
                    instance
                        .voucher
                        .nominal_value
                        .abbreviation
                        .as_deref()
                        .unwrap_or(&instance.voucher.nominal_value.unit),
                    instance.voucher.non_redeemable_test_voucher,
                ),
                display_standard_name: super::format_bff_name(
                    &instance.voucher.voucher_standard.name,
                    instance.voucher.non_redeemable_test_voucher,
                ),
                counterparty_id: Some(request.recipient_id.clone()),
                counterparty_name: None,
            });

            // Execute the core operation on the temporary wallet instance.
            let new_voucher = temp_wallet._execute_single_transfer(
                identity,
                standard_definition,
                &source.local_instance_id,
                &request.recipient_id,
                &source.amount_to_send,
                request.use_privacy_mode,
                Some(request.recipient_id.clone()),
                request.sender_profile_name.clone(),
            )?;

            match mode {
                L2TransferMode::Offline => {}
                L2TransferMode::DurableIntent(pow_base_bits) => {
                    if new_voucher.layer2_anchor.is_some() {
                        // The input local ID is the durable transport handle. It stays
                        // bound to the exact spent branch, independently of split change.
                        let mut staged = temp_wallet.stage_l2_send_intent(
                            &source.local_instance_id,
                            &new_voucher,
                            pow_base_bits,
                        )?;
                        if let Some(last_tx) = new_voucher.transactions.last() {
                            if last_tx.sender_remaining_amount.is_some() {
                                let change_id = Self::calculate_local_instance_id(
                                    &new_voucher,
                                    &identity.user_id,
                                )?;
                                if let Some(intent_mut) = temp_wallet
                                    .profile
                                    .l2_send_intents
                                    .get_mut(&source.local_instance_id)
                                {
                                    intent_mut.created_change_local_id = Some(change_id.clone());
                                }
                                staged.created_change_local_id = Some(change_id);
                            }
                        }
                        ephemeral_intents.push(staged);
                    }
                }
            }
            vouchers_for_bundle.push(new_voucher);
        }

        // 3. **Bundling:** Create a single SecureContainer bundle.
        let validated_recipient =
            crate::services::crypto::ValidatedUserId::parse(&request.recipient_id)?;
        let canonical_recipient = validated_recipient.as_str();
        for detail in &mut involved_sources_details {
            detail.counterparty_id = Some(canonical_recipient.to_string());
        }
        let (fingerprints_to_send, quarantine_pairs_to_send) = temp_wallet
            .select_fingerprints_for_bundle(canonical_recipient, &vouchers_for_bundle)?;

        // Snapshot of the transferred voucher states for the post-commit
        // archiving pass (the bundle creation below consumes the originals).
        let transferred_states = vouchers_for_bundle.clone();

        let (container_bytes, header) = temp_wallet
            .create_and_encrypt_transaction_bundle_with_wot(
                identity,
                vouchers_for_bundle,
                canonical_recipient,
                request.notes,
                fingerprints_to_send,
                quarantine_pairs_to_send,
                request.sender_profile_name,
                request.wot_sync_json,
                request.contact_card_json,
            )?;

        // 4. **Commit:** If all operations were successful, replace the
        //    original wallet state with that of the temporary instance.
        *self = temp_wallet;
        // 4b. **Routing memory update**: record corridor usage for each transferred standard
        {
            let now = chrono::Utc::now();
            for voucher in &transferred_states {
                let std_uuid = voucher.voucher_standard.uuid.clone();
                self.routing_memory.record_transfer(
                    &std_uuid,
                    canonical_recipient,
                    &header.bundle_id,
                    now,
                );
            }
        }

        // 5. **Post-commit archiving (HMC-SEC-04-03):** Archive writes are
        //    side effects that cannot be rolled back with the wallet state,
        //    so they are performed strictly AFTER the atomic commit point.
        //    An aborted operation therefore never leaves ghost entries in the
        //    forensic archive.
        //
        //    AUDIT-00-WILDCARD-02: failures INSIDE this phase must not be
        //    reported as operation failures. The transfer is already
        //    committed and the bundle bytes are irrevocably produced;
        //    propagating an Err from here would (a) let callers believe the
        //    send did not happen (retry -> double send) while the AppService
        //    rollback leaves ghost entries for states the authoritative
        //    wallet says never existed, and (b) violate the Err => no commit
        //    contract. Archiving is therefore BEST-EFFORT in this phase:
        //    individual failures are logged and skipped (forensic gap), the
        //    operation itself remains successful.
        //
        //    SECURITY (AUDIT-W4-INT-503): a forensic gap is never SILENT.
        //    Every voucher state that could not be archived is reported to
        //    the caller via `CreateBundleResult::forensic_archive_incomplete`
        //    so hosts can warn/journal the incomplete custody chain.
        let mut forensic_archive_incomplete: Vec<String> = Vec::new();
        if let Some(archive_backend) = archive {
            for voucher in &transferred_states {
                let standard_uuid = voucher.voucher_standard.uuid.clone();
                let standard_definition = match standard_definitions.get(&standard_uuid) {
                    Some(def) => def,
                    None => {
                        eprintln!(
                            "Forensic archiving skipped: standard '{}' not found in provided definitions.",
                            standard_uuid
                        );
                        forensic_archive_incomplete.push(voucher.voucher_id.clone());
                        continue;
                    }
                };
                if let Err(e) =
                    archive_backend.archive_voucher(voucher, &identity.user_id, standard_definition)
                {
                    eprintln!(
                        "Forensic archiving failed for a committed voucher state (best effort): {}",
                        e
                    );
                    forensic_archive_incomplete.push(voucher.voucher_id.clone());
                }
            }
        }

        Ok((
            CreateBundleResult {
                bundle_bytes: container_bytes,
                bundle_id: header.bundle_id,
                involved_sources_details,
                forensic_archive_incomplete,
            },
            ephemeral_intents,
        ))
    }

    /// Creates a guarantor claim (`t_type = "claim"`) bundle for `amount_to_claim` addressed to
    /// `guarantor_id`, automatically performing an L1 split when `amount_to_claim < spendable_balance`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_guarantor_claim(
        &mut self,
        identity: &UserIdentity,
        standard_definition: &VoucherStandardDefinition,
        local_instance_id: &str,
        guarantor_id: &str,
        amount_to_claim: &str,
        use_privacy_mode: Option<bool>,
        notes: Option<String>,
        mode: L2TransferMode,
    ) -> Result<
        (
            CreateBundleResult,
            Option<crate::models::l2_intent::L2SendIntent>,
        ),
        VoucherCoreError,
    > {
        let mut temp_wallet = self.clone();
        let instance = temp_wallet
            .voucher_store
            .vouchers
            .get(local_instance_id)
            .ok_or_else(|| VoucherCoreError::VoucherNotFound(local_instance_id.to_string()))?;
        if !matches!(instance.status, VoucherStatus::Active) {
            return Err(VoucherCoreError::VoucherNotActive(instance.status.clone()));
        }
        temp_wallet.assert_no_upstream_conflict(&instance.voucher)?;
        if instance.voucher.is_expired(None) {
            return Err(VoucherCoreError::VoucherNotActive(VoucherStatus::Expired));
        }

        let validated_guarantor = crate::services::crypto::ValidatedUserId::parse(guarantor_id)?;
        let guarantor_id = validated_guarantor.as_str();
        temp_wallet.assert_not_known_offender(guarantor_id)?;

        let voucher_to_spend = instance.voucher.clone();
        if !voucher_to_spend.is_guarantor_user_id(guarantor_id) {
            return Err(ValidationError::InvalidClaimRecipient {
                recipient: guarantor_id.to_string(),
            }
            .into());
        }
        temp_wallet.assert_no_blocking_l2_intent(local_instance_id)?;

        let sender_ephemeral_key = temp_wallet.rederive_secret_seed(&voucher_to_spend, identity)?;
        let revealed_pub_hash = get_hash(sender_ephemeral_key.verifying_key().to_bytes());
        let spendable = voucher_to_spend.spendable_balance_for_user(
            &identity.user_id,
            standard_definition,
            Some(&revealed_pub_hash),
        )?;
        let claim_dec = Decimal::from_str(amount_to_claim)?;
        if claim_dec <= Decimal::ZERO {
            return Err(crate::Error::Wallet(
                crate::error::WalletError::InvariantViolation {
                    message: "Claim amount must be positive.".to_string(),
                },
            ));
        }
        if claim_dec > spendable {
            return Err(VoucherCoreError::InsufficientFunds {
                available: spendable,
                needed: claim_dec,
            });
        }

        let last_tx = voucher_to_spend
            .transactions
            .last()
            .ok_or_else(|| crate::Error::Wallet(crate::error::WalletError::MissingTransactions))?;
        let prev_hash = get_hash(to_canonical_json(last_tx)?);
        let ephem_pub_str =
            bs58::encode(sender_ephemeral_key.verifying_key().to_bytes()).into_string();
        let ds_tag = crate::services::crypto::get_ds_tag(&prev_hash, &ephem_pub_str)?;
        if temp_wallet
            .own_fingerprints
            .active_fingerprints
            .contains_key(&ds_tag)
            || temp_wallet.own_fingerprints.history.contains_key(&ds_tag)
        {
            return Err(VoucherCoreError::DoubleSpendAttemptBlocked {
                local_instance_id: local_instance_id.to_string(),
            });
        }

        temp_wallet.voucher_store.vouchers.remove(local_instance_id);

        let record_tx = |w: &mut Wallet,
                         v: &Voucher,
                         ephem: &crate::services::crypto::EphemeralKey|
         -> Result<(), VoucherCoreError> {
            let output_proof = crate::services::l2_causality::create_output_proof(v, ephem)?;
            let tx = v.transactions.last().ok_or_else(|| {
                VoucherCoreError::Validation(ValidationError::SecurityViolation(
                    "claim transaction missing".into(),
                ))
            })?;
            w.profile
                .l2_causal_outputs
                .insert(tx.t_id.clone(), output_proof);
            let fp = conflict_manager::create_fingerprint_for_transaction(tx, v)?;
            let entry = w
                .own_fingerprints
                .history
                .entry(fp.ds_tag.clone())
                .or_default();
            if !entry.contains(&fp) {
                entry.push(fp);
            }
            Ok(())
        };

        let (claim_voucher, claim_local_id, change_local_id_opt) = if claim_dec == spendable {
            let (claimed, _) = voucher_to_spend.create_claim_transaction(
                standard_definition,
                &identity.user_id,
                &identity.signing_key,
                &sender_ephemeral_key,
                guarantor_id,
                amount_to_claim,
                use_privacy_mode,
            )?;
            record_tx(&mut temp_wallet, &claimed, &sender_ephemeral_key)?;
            let claim_local_id = Self::calculate_local_instance_id(&claimed, &identity.user_id)?;
            temp_wallet.add_voucher_instance(
                claim_local_id.clone(),
                claimed.clone(),
                VoucherStatus::Archived,
            );
            (claimed, claim_local_id, None)
        } else {
            let (split_voucher, split_secrets) = voucher_to_spend.create_transaction(
                standard_definition,
                &identity.user_id,
                &identity.signing_key,
                &sender_ephemeral_key,
                &identity.user_id,
                amount_to_claim,
                use_privacy_mode,
            )?;
            record_tx(&mut temp_wallet, &split_voucher, &sender_ephemeral_key)?;
            let change_local_id =
                Self::calculate_local_instance_id(&split_voucher, &identity.user_id)?;
            temp_wallet.add_voucher_instance(
                change_local_id.clone(),
                split_voucher.clone(),
                VoucherStatus::Active,
            );

            let seed_arr = crate::services::crypto::decode_bs58_fixed::<32>(
                &split_secrets.recipient_seed,
                "split_secrets.recipient_seed",
            )?;
            let (x_eph, p_eph, vk) = crate::services::crypto::derive_stealth_secret_key(
                &identity.signing_key,
                &seed_arr,
            )?;
            let claim_ephem_key = crate::services::crypto::EphemeralKey::Stealth {
                secret_scalar: x_eph,
                public_point: p_eph,
                verifying_key: vk,
                input_seed: seed_arr,
            };

            let (claimed, _) = split_voucher.create_claim_transaction(
                standard_definition,
                &identity.user_id,
                &identity.signing_key,
                &claim_ephem_key,
                guarantor_id,
                amount_to_claim,
                use_privacy_mode,
            )?;
            record_tx(&mut temp_wallet, &claimed, &claim_ephem_key)?;
            let claim_local_id = Self::calculate_local_instance_id(&claimed, &identity.user_id)?;
            temp_wallet.add_voucher_instance(
                claim_local_id.clone(),
                claimed.clone(),
                VoucherStatus::Archived,
            );
            (claimed, claim_local_id, Some(change_local_id))
        };

        let staged_intent = match mode {
            L2TransferMode::Offline => None,
            L2TransferMode::DurableIntent(pow_base_bits) => {
                if claim_voucher.layer2_anchor.is_some() {
                    Some(temp_wallet.stage_l2_send_intent_with_change(
                        &claim_local_id,
                        &claim_voucher,
                        pow_base_bits,
                        change_local_id_opt,
                    )?)
                } else {
                    None
                }
            }
        };

        let unit = claim_voucher.nominal_value.unit.clone();
        let display_currency = crate::wallet::format_bff_name(
            claim_voucher
                .nominal_value
                .abbreviation
                .as_deref()
                .unwrap_or(&unit),
            claim_voucher.non_redeemable_test_voucher,
        );
        let involved = vec![super::types::InvolvedVoucherInfo {
            local_instance_id: local_instance_id.to_string(),
            voucher_id: claim_voucher.voucher_id.clone(),
            standard_name: claim_voucher.voucher_standard.name.clone(),
            unit,
            amount: amount_to_claim.to_string(),
            allow_partial_transfers: standard_definition
                .immutable
                .features
                .allow_partial_transfers,
            is_test_voucher: claim_voucher.non_redeemable_test_voucher,
            display_currency,
            display_standard_name: standard_definition.mutable.metadata.issuer_name.clone(),
            counterparty_id: Some(guarantor_id.to_string()),
            counterparty_name: None,
        }];

        let (bundle_bytes, header) = temp_wallet.create_and_encrypt_transaction_bundle(
            identity,
            vec![claim_voucher],
            guarantor_id,
            notes,
            Vec::new(),
            Vec::new(),
            None,
        )?;

        *self = temp_wallet;
        Ok((
            CreateBundleResult {
                bundle_bytes,
                bundle_id: header.bundle_id,
                involved_sources_details: involved,
                forensic_archive_incomplete: Vec::new(),
            },
            staged_intent,
        ))
    }

    /// Helper function for stateless seed recovery.
    /// Attempts to restore the required ephemeral key for the LAST transaction.
    /// - Case A (Split): Identity-bound key using a deterministic HKDF blinding seed.
    /// - Case B (Received): Decrypting the Privacy Guard via Identity and identity-bound derivation.
    pub fn rederive_secret_seed(
        &self,
        voucher: &Voucher,
        identity: &UserIdentity,
    ) -> Result<crate::services::crypto::EphemeralKey, VoucherCoreError> {
        let last_tx = voucher
            .transactions
            .last()
            .ok_or_else(|| crate::Error::Wallet(crate::error::WalletError::MissingTransactions))?;

        // 1. Check if we are the SENDER (change) via crypto matching
        // We attempt to derive the change key deterministically and compare the hash.
        let prev_hash = &last_tx.prev_hash;
        if let Ok(candidate_key) = derive_deterministic_change_key(identity, prev_hash) {
            let candidate_hash =
                crate::services::crypto::get_hash(candidate_key.verifying_key().to_bytes());
            if Some(&candidate_hash) == last_tx.change_ephemeral_pub_hash.as_ref() {
                return Ok(candidate_key);
            }
        }

        // 2. Check if we are the RECIPIENT (received) via Privacy Guard
        if let Some(guard_base64) = &last_tx.privacy_guard
            && let Ok(decrypted_payload_bytes) = crate::services::crypto::decrypt_recipient_payload(
                guard_base64,
                &identity.signing_key,
                &identity.user_id,
            )
            .map(zeroize::Zeroizing::new)
            && let Ok(payload) = serde_json::from_slice::<crate::models::voucher::RecipientPayload>(
                &decrypted_payload_bytes,
            )
            && let Ok(seed_arr) = crate::services::crypto::decode_bs58_fixed::<32>(
                &payload.next_key_seed,
                "next_key_seed",
            )
        {
            if let Ok((x_eph, p_eph, vk)) =
                crate::services::crypto::derive_stealth_secret_key(&identity.signing_key, &seed_arr)
            {
                let candidate_hash = crate::services::crypto::get_hash(p_eph.compress().as_bytes());
                if Some(&candidate_hash) == last_tx.receiver_ephemeral_pub_hash.as_ref() {
                    return Ok(crate::services::crypto::EphemeralKey::Stealth {
                        secret_scalar: x_eph,
                        public_point: p_eph,
                        verifying_key: vk,
                        input_seed: seed_arr,
                    });
                }
            }
        }

        // Case C: Init (creator)
        let is_init_creator = if last_tx.t_type == "init" {
            if let Some(ref sender_id) = last_tx.sender_id {
                match (
                    crate::services::crypto::ValidatedUserId::parse(sender_id),
                    crate::services::crypto::ValidatedUserId::parse(&identity.user_id),
                ) {
                    (Ok(vs), Ok(vi)) => vs.same_root_identity(&vi),
                    _ => false,
                }
            } else {
                false
            }
        } else {
            false
        };

        if is_init_creator {
            let nonce_bytes = bs58::decode(&voucher.voucher_nonce)
                .into_vec()
                .map_err(|_| {
                    crate::Error::Wallet(crate::error::WalletError::InvalidNonce {
                        reason: "Invalid nonce".to_string(),
                    })
                })?;

            let id_for_prefix = last_tx.sender_id.as_deref().unwrap_or(&identity.user_id);
            let sender_id_prefix = crate::services::crypto::get_prefix_from_user_id(id_for_prefix);

            let holder_secret = crate::services::crypto::derive_holder_ephemeral_key(
                &identity.signing_key,
                &nonce_bytes,
                sender_id_prefix,
            )?;
            return Ok(holder_secret);
        }

        Err(crate::Error::Wallet(crate::error::WalletError::SeedDerivationFailed { reason: "Could not rederive secret seed: No valid ownership strategy found (neither Change nor Receiver hash matches).".to_string() }))
    }

    /// Extracts the sender identity (DID) from a transaction.
    /// Considers both public mode (sender_id in plaintext)
    /// and stealth mode (decryption of the Privacy Guard).
    fn extract_sender_from_transaction(
        tx: &crate::models::voucher::Transaction,
        identity: &UserIdentity,
    ) -> Option<String> {
        // Case 1: Public Mode - sender ID is directly present in plaintext
        if let Some(sender_id) = &tx.sender_id
            && sender_id != crate::models::voucher::ANONYMOUS_ID
        {
            return Some(sender_id.clone());
        }

        // Case 2: Stealth Mode - DID is encrypted in the Privacy Guard
        if let Some(guard_base64) = &tx.privacy_guard
            && let Ok(decrypted_payload_bytes) = crate::services::crypto::decrypt_recipient_payload(
                guard_base64,
                &identity.signing_key,
                &identity.user_id,
            )
            .map(zeroize::Zeroizing::new)
            && let Ok(payload) = serde_json::from_slice::<crate::models::voucher::RecipientPayload>(
                &decrypted_payload_bytes,
            )
        {
            return Some(payload.sender_permanent_did.clone());
        }

        None
    }
}

impl Wallet {
    /// Creates a `SecureContainer` to send a voucher for signing.
    ///
    /// This function does not modify wallet state. It only serves to package a request.
    ///
    /// # Arguments
    /// * `identity` - The identity of the requesting voucher owner.
    /// * `local_instance_id` - The ID of the voucher in the local `voucher_store`.
    /// * `config` - The encryption configuration (TargetDid, Password, or Cleartext).
    ///
    /// # Returns
    /// The serialized bytes of the `SecureContainer`.
    pub fn create_signing_request(
        &self,
        identity: &UserIdentity,
        local_instance_id: &str,
        config: ContainerConfig,
    ) -> Result<Vec<u8>, VoucherCoreError> {
        let instance = self.voucher_store.vouchers.get(local_instance_id).ok_or(
            VoucherCoreError::VoucherNotFound(local_instance_id.to_string()),
        )?;

        // BUGFIX: Add missing status check. A signature request is
        // only meaningful for active or incomplete vouchers.
        if !matches!(
            instance.status,
            VoucherStatus::Active | VoucherStatus::Incomplete { .. }
        ) {
            return Err(VoucherCoreError::VoucherNotActive(instance.status.clone()));
        }
        let payload = to_canonical_json(&instance.voucher)?;

        let container = SecureContainer::seal(
            identity,
            &config,
            payload.as_bytes(),
            PayloadType::VoucherForSigning,
        )?;

        Ok(serde_json::to_vec(&container)?)
    }

    /// Creates a `DetachedSignature` for a voucher and packages it in a
    /// `SecureContainer` for return transmission.
    ///
    /// # Arguments
    /// * `identity` - The identity of the signer.
    /// * `voucher_to_sign` - The voucher to be signed (validated by client).
    /// * `signature_data` - Signature metadata prepared by the client.
    /// * `include_details` - Whether the signer's `PublicProfile` data should be embedded.
    /// * `config` - The encryption configuration (TargetDid, Password, or Cleartext).
    ///
    /// # Returns
    /// The serialized bytes of the `SecureContainer` containing the signature.
    pub fn create_detached_signature_response(
        &self,
        identity: &UserIdentity,
        voucher_to_sign: &Voucher,
        signature_data: DetachedSignature,
        include_details: bool,
        config: ContainerConfig,
    ) -> Result<Vec<u8>, VoucherCoreError> {
        self.assert_not_known_offender(&identity.user_id)?;
        if let Some(creator_id) = voucher_to_sign.creator_profile.id.as_deref() {
            self.assert_not_known_offender(creator_id)?;
        }

        // Assemble optional profile details
        let details = if include_details {
            Some(self.profile.to_public_profile_with_id(false))
        } else {
            None
        };

        // HMC-SEC-06-04: The voucher originates from an external signing
        // request. Indexing `transactions[0]` directly on unvalidated remote
        // input is a remotely reachable panic that aborts the host process.
        let init_t_id = &voucher_to_sign
            .transactions
            .first()
            .ok_or_else(|| VoucherCoreError::Validation(ValidationError::VoucherHasNoTransactions))?
            .t_id;

        let signed_signature = signature_data.complete_and_sign(
            identity,
            details,
            &voucher_to_sign.voucher_id,
            init_t_id,
        )?;

        let payload = to_canonical_json(&signed_signature)?;

        let container = SecureContainer::seal(
            identity,
            &config,
            payload.as_bytes(),
            PayloadType::DetachedSignature,
        )?;

        Ok(serde_json::to_vec(&container)?)
    }

    /// Processes a `SecureContainer` containing a `DetachedSignature`
    /// and attaches it to the corresponding local voucher.
    ///
    /// # Arguments
    /// * `identity` - The identity of the recipient.
    /// * `container_bytes` - The received container data.
    /// * `password` - Optional password for symmetric encryption.
    ///
    /// # Returns
    /// A `Result` containing the updated instance ID on success.
    pub fn process_and_attach_signature(
        &mut self,
        identity: &UserIdentity,
        container_bytes: &[u8],
        password: Option<&str>,
    ) -> Result<String, VoucherCoreError> {
        // SECURITY (AUDIT-00-WILDCARD-R2-08): Enforce container size cap before
        // unauthenticated deserialization to prevent OOM DoS via DetachedSignature
        // preview path (mirrors MAX_CONTAINER_BYTES in bundle_processor).
        if container_bytes.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES {
            return Err(VoucherCoreError::Validation(
                crate::error::ValidationError::InvalidTransaction(format!(
                    "Container exceeds maximum size ({} > {} bytes)",
                    container_bytes.len(),
                    crate::services::bundle_processor::MAX_CONTAINER_BYTES
                )),
            ));
        }
        let container: SecureContainer = serde_json::from_slice(container_bytes)?;
        let payload = container.open(Some(identity), password)?;

        // HMSEC-SA06-09: Rebind the integrity id `i` to the received bytes
        // before acting on the payload. Placed AFTER decryption so AEAD
        // authentication errors keep precedence (established error contract);
        // for validly encrypted containers this is the gate that rejects
        // stolen `(i, signature)` pairs and mutated AEAD-exempt envelope
        // fields (`unprotected`, `salt`, `et`, `c`).
        container.verify_integrity()?;

        if !matches!(container.c, PayloadType::DetachedSignature) {
            return Err(VoucherCoreError::InvalidPayloadType);
        }

        let signature: DetachedSignature = serde_json::from_slice(&payload)?;
        let signature_obj_inner = signature.inner();

        // We must find the voucher to obtain init_t_id for validation
        let target_instance_for_val = self
            .voucher_store
            .vouchers
            .values()
            .find(|instance| instance.voucher.voucher_id == signature_obj_inner.voucher_id)
            .ok_or_else(|| {
                VoucherCoreError::VoucherNotFound(format!(
                    "No voucher found matching signature's voucher_id: {}",
                    signature_obj_inner.voucher_id
                ))
            })?;

        // HMC-SEC-06-04: Graceful error instead of an index panic if the
        // stored voucher has an empty transaction chain.
        let init_t_id = &target_instance_for_val
            .voucher
            .transactions
            .first()
            .ok_or_else(|| VoucherCoreError::Validation(ValidationError::VoucherHasNoTransactions))?
            .t_id;
        signature.validate(init_t_id)?;

        let signature_obj = signature.into_inner();

        // Find a voucher that is expecting this signature
        // SECURITY (AUDIT-00-WILDCARD-21): voucher_id alone is NOT a unique
        // instance key — after a split the same voucher_id exists twice
        // (Archived change copy + Incomplete/Active spend copy) under different
        // local_instance_ids. HashMap iteration order is randomized, so a
        // naive `find(| voucher_id ==)` attaches to an arbitrary branch.
        // Prefer the instance that can legally receive the signature
        // (Incomplete > Active > others), and never attach to Archived.
        let target_instance = {
            let mut candidates: Vec<&mut crate::wallet::instance::VoucherInstance> = self
                .voucher_store
                .vouchers
                .values_mut()
                .filter(|instance| instance.voucher.voucher_id == signature_obj.voucher_id)
                .collect();
            if candidates.is_empty() {
                return Err(VoucherCoreError::VoucherNotFound(format!(
                    "No voucher found matching signature's voucher_id: {}",
                    signature_obj.voucher_id
                )));
            }
            // Sort by status priority: Incomplete (0) < Active (1) < Endorsed (2) < others (3)
            // then by local_instance_id for determinism.
            candidates.sort_by(|a, b| {
                let prio = |s: &VoucherStatus| match s {
                    VoucherStatus::Incomplete { .. } => 0,
                    VoucherStatus::Active => 1,
                    VoucherStatus::Endorsed { .. } => 2,
                    _ => 3,
                };
                prio(&a.status)
                    .cmp(&prio(&b.status))
                    .then_with(|| a.local_instance_id.cmp(&b.local_instance_id))
            });
            // Reject if the best candidate is Archived/Expired/Quarantined
            // — those statuses must not receive detached signatures.
            let best = candidates.into_iter().next().unwrap();
            if !matches!(
                best.status,
                VoucherStatus::Incomplete { .. }
                    | VoucherStatus::Active
                    | VoucherStatus::Endorsed { .. }
            ) {
                return Err(VoucherCoreError::VoucherNotActive(best.status.clone()));
            }
            if best.voucher.transactions.len() > 1 {
                return Err(VoucherCoreError::VoucherAlreadyInCirculation);
            }
            if matches!(best.status, VoucherStatus::Active)
                && !best.voucher.is_to_creator(&identity.user_id)
            {
                return Err(VoucherCoreError::NotTheCreator);
            }
            best
        };

        // (Optional, but recommended) Check if signature is already present
        if target_instance
            .voucher
            .signatures
            .iter()
            .any(|sig| sig.signature_id == signature_obj.signature_id)
        {
            // Silently ignore or return error
            return Err(VoucherCoreError::MismatchedSignatureData(format!(
                "Signature {} already attached to voucher {} [LOCAL_ID:{}]",
                signature_obj.signature_id,
                signature_obj.voucher_id,
                target_instance.local_instance_id
            )));
        }

        target_instance.voucher.signatures.push(signature_obj);

        Ok(target_instance.local_instance_id.clone())
    }

    /// Removes an additional signature (e.g. from guarantors or witnesses) from a voucher.
    ///
    /// This operation may only be performed by the voucher creator and only
    /// while the voucher is not yet in circulation (only one init transaction present).
    ///
    /// # Arguments
    /// * `identity` - The identity of the requesting user (must be the creator).
    /// * `local_instance_id` - The ID of the voucher in the local `voucher_store`.
    /// * `signature_id` - The ID of the signature to be removed.
    ///
    /// # Returns
    /// A `Result` returning `Ok(())` on success.
    ///
    /// # Errors
    /// * `VoucherNotFound` - The voucher was not found.
    /// * `SignatureRemovalRequiresIncomplete` - Removal only allowed in 'Incomplete' status.
    /// * `NotTheCreator` - The requesting identity is not the voucher creator.
    /// * `VoucherAlreadyInCirculation` - The voucher already has more than one transaction (is in circulation).
    /// * `CannotRemoveCreatorSignature` - An attempt was made to remove the creator's core signature.
    pub fn remove_signature(
        &mut self,
        identity: &UserIdentity,
        local_instance_id: &str,
        signature_id: &str,
    ) -> Result<(), VoucherCoreError> {
        let instance = self
            .voucher_store
            .vouchers
            .get_mut(local_instance_id)
            .ok_or_else(|| VoucherCoreError::VoucherNotFound(local_instance_id.to_string()))?;

        // 1. Status check: Only Incomplete allowed
        if !matches!(instance.status, VoucherStatus::Incomplete { .. }) {
            return Err(VoucherCoreError::SignatureRemovalRequiresIncomplete(
                instance.status.clone(),
            ));
        }

        // 2. History check: Only one init transaction allowed
        if instance.voucher.transactions.len() != 1 {
            return Err(VoucherCoreError::VoucherAlreadyInCirculation);
        }
        let first_transaction = &instance.voucher.transactions[0];
        if first_transaction.t_type != "init" {
            return Err(VoucherCoreError::VoucherAlreadyInCirculation);
        }

        // 3. Identity check: Only the creator may remove signatures
        let creator_id = instance
            .voucher
            .creator_profile
            .id
            .as_ref()
            .ok_or_else(|| crate::Error::Wallet(crate::error::WalletError::MissingCreatorId))?;
        let is_creator = match (
            crate::services::crypto::ValidatedUserId::parse(&identity.user_id),
            crate::services::crypto::ValidatedUserId::parse(creator_id),
        ) {
            (Ok(vi), Ok(vc)) => vi.same_root_identity(&vc),
            _ => false,
        };
        if !is_creator {
            return Err(VoucherCoreError::NotTheCreator);
        }

        // 4. Role check: Find signature and check if it is allowed to be removed
        let signature_to_remove = instance
            .voucher
            .signatures
            .iter()
            .find(|sig| sig.signature_id == signature_id)
            .ok_or_else(|| {
                crate::Error::Wallet(crate::error::WalletError::SignatureNotFound {
                    signature_id: signature_id.to_string(),
                })
            })?;

        if signature_to_remove.role == "creator" {
            return Err(VoucherCoreError::CannotRemoveCreatorSignature);
        }

        // 5. Remove signature
        instance
            .voucher
            .signatures
            .retain(|sig| sig.signature_id != signature_id);

        // 6. Status re-evaluation: If required signatures are missing, set to Incomplete
        // Note: Full validation against standard requires access to the standard,
        // which is not available at this layer. We conservatively set to Incomplete
        // when signatures are removed. The AppService layer can revalidate as needed.
        // (`Incomplete` status is already enforced in step 1 above.)

        Ok(())
    }

    /// Adjudicates dead-quorum swap claims, imports exposed SST V4 fraud proofs, and for the
    /// voucher issuer idempotently issues replacement vouchers on `offer.replacement_anchor_id`
    /// plus outbound transfer bundles and L2 intents for approved holders.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_dead_quorum_swap(
        &mut self,
        identity: &UserIdentity,
        offer: &crate::services::dead_quorum_swap::DeadQuorumSwapOffer,
        standard: &VoucherStandardDefinition,
        standard_hash: &str,
        submissions: &[crate::services::dead_quorum_swap::DeadQuorumClaimSubmission],
        now_secs: u64,
        l2_mode: L2TransferMode,
    ) -> Result<
        (
            crate::services::dead_quorum_swap::DeadQuorumAdjudication,
            Vec<crate::models::l2_intent::L2SendIntent>,
        ),
        VoucherCoreError,
    > {
        let mut temp_wallet = self.clone();
        let dead_manifest = temp_wallet
            .profile
            .l2_anchor_manifests
            .get(&hex::encode(offer.dead_anchor_id))
            .cloned();
        let mut adj = crate::services::dead_quorum_swap::adjudicate_dead_quorum_claims(
            offer,
            dead_manifest.as_ref(),
            standard,
            submissions,
            identity,
            now_secs,
        )?;

        for proof in &adj.double_spend_proofs {
            let _ = temp_wallet.import_proof(proof.clone());
        }

        let mut eligible_approved = Vec::with_capacity(adj.approved.len());
        for claim in adj.approved {
            if matches!(
                temp_wallet.check_reputation(&claim.claimant_did),
                crate::models::conflict::TrustStatus::KnownOffender(_)
            ) {
                adj.rejected
                    .push(crate::services::dead_quorum_swap::RejectedSwapClaim {
                        claimant_did: claim.claimant_did,
                        voucher_id: claim.voucher_id,
                        tip_t_id: claim.tip_t_id,
                        reason: "claimant_known_offender".to_string(),
                    });
            } else {
                eligible_approved.push(claim);
            }
        }
        adj.approved = eligible_approved;

        let same_did = |a: &str, b: &str| match (
            crate::services::crypto::ValidatedUserId::parse(a),
            crate::services::crypto::ValidatedUserId::parse(b),
        ) {
            (Ok(va), Ok(vb)) => va.same_root_identity(&vb),
            _ => false,
        };

        let is_issuer = same_did(&offer.issuer_did, &identity.user_id);

        if !is_issuer {
            *self = temp_wallet;
            return Ok((adj, Vec::new()));
        }

        let offer_hex = hex::encode(offer.digest());
        let mut std_map = HashMap::new();
        std_map.insert(standard.immutable.identity.uuid.clone(), standard.clone());
        let mut staged_intents: Vec<crate::models::l2_intent::L2SendIntent> = Vec::new();

        for approved in &mut adj.approved {
            let swap_key = format!(
                "{offer_hex}:{}:{}:{}",
                approved.voucher_id, approved.tip_t_id, approved.claimant_did
            );
            if let Some(mut existing) = temp_wallet
                .profile
                .l2_dead_quorum_swaps
                .get(&swap_key)
                .cloned()
            {
                match existing.status {
                    crate::services::dead_quorum_swap::DeadQuorumSwapStatus::AwaitingGuarantorSignatures => {
                        let repl_local_id_opt = if temp_wallet
                            .voucher_store
                            .vouchers
                            .contains_key(&existing.replacement_local_instance_id)
                        {
                            Some(existing.replacement_local_instance_id.clone())
                        } else {
                            temp_wallet
                                .voucher_store
                                .vouchers
                                .iter()
                                .find(|(_, inst)| {
                                    inst.voucher.voucher_id == existing.replacement_voucher_id
                                })
                                .map(|(lid, _)| lid.clone())
                        };
                        if let Some(repl_local_id) = repl_local_id_opt {
                            existing.replacement_local_instance_id = repl_local_id.clone();
                            let is_active = temp_wallet
                                .voucher_store
                                .vouchers
                                .get(&repl_local_id)
                                .is_some_and(|inst| matches!(inst.status, VoucherStatus::Active));
                            if is_active {
                                if !same_did(&approved.claimant_did, &identity.user_id) {
                                    let validated_claimant =
                                        crate::services::crypto::ValidatedUserId::parse(
                                            &approved.claimant_did,
                                        )?;
                                    let (bundle_res, mut intents) = temp_wallet
                                        .execute_multi_transfer_and_bundle_inner(
                                            identity,
                                            &std_map,
                                            MultiTransferRequest {
                                                recipient_id: validated_claimant.into_string(),
                                                sources: vec![super::types::SourceTransfer {
                                                    local_instance_id: repl_local_id,
                                                    amount_to_send: approved.approved_amount.clone(),
                                                }],
                                                notes: Some(format!("swap:{}", approved.voucher_id)),
                                                sender_profile_name: None,
                                                use_privacy_mode: None,
                                                wot_sync_json: None,
                                                contact_card_json: None,
                                            },
                                            None,
                                            l2_mode,
                                        )?;
                                    existing.replacement_bundle_id = Some(bundle_res.bundle_id);
                                    existing.replacement_bundle_bytes =
                                        Some(bundle_res.bundle_bytes);
                                    let intent_id =
                                        intents.first().map(|i| i.local_instance_id.clone());
                                    existing.replacement_intent_local_id = intent_id.clone();
                                    existing.status = if intent_id.is_some()
                                        && matches!(l2_mode, L2TransferMode::DurableIntent(_))
                                    {
                                        crate::services::dead_quorum_swap::DeadQuorumSwapStatus::PendingL2Lock
                                    } else {
                                        crate::services::dead_quorum_swap::DeadQuorumSwapStatus::Completed
                                    };
                                    staged_intents.append(&mut intents);
                                } else {
                                    existing.status =
                                        crate::services::dead_quorum_swap::DeadQuorumSwapStatus::Completed;
                                }
                            }
                        }
                        temp_wallet
                            .profile
                            .l2_dead_quorum_swaps
                            .insert(swap_key, existing.clone());
                    }
                    crate::services::dead_quorum_swap::DeadQuorumSwapStatus::PendingL2Lock => {
                        if let Some(ref intent_id) = existing.replacement_intent_local_id
                            && let Some(intent) =
                                temp_wallet.profile.l2_send_intents.get(intent_id)
                        {
                            if matches!(
                                intent.terminal_resolution,
                                Some(crate::models::l2_intent::IntentTerminalResolution::Confirmed { .. })
                            ) {
                                existing.status =
                                    crate::services::dead_quorum_swap::DeadQuorumSwapStatus::Completed;
                                temp_wallet
                                    .profile
                                    .l2_dead_quorum_swaps
                                    .insert(swap_key, existing.clone());
                            } else if intent.terminal_resolution.is_none()
                                && !staged_intents
                                    .iter()
                                    .any(|i| i.local_instance_id == intent.local_instance_id)
                            {
                                staged_intents.push(intent.clone());
                            }
                        }
                    }
                    crate::services::dead_quorum_swap::DeadQuorumSwapStatus::Completed => {}
                }

                approved.replacement_voucher_id = Some(existing.replacement_voucher_id);
                approved.replacement_local_instance_id =
                    Some(existing.replacement_local_instance_id);
                approved.replacement_bundle_id = existing.replacement_bundle_id;
                approved.replacement_bundle_bytes = existing.replacement_bundle_bytes;
                approved.replacement_intent_local_id = existing.replacement_intent_local_id;
                approved.status = existing.status;
                continue;
            }

            let Some(sub) = submissions.iter().find(|s| {
                s.voucher.voucher_id == approved.voucher_id
                    && s.claimant_did == approved.claimant_did
            }) else {
                continue;
            };

            for inst in temp_wallet.voucher_store.vouchers.values_mut() {
                if inst.voucher.voucher_id == approved.voucher_id
                    && !matches!(
                        inst.status,
                        VoucherStatus::Archived | VoucherStatus::Quarantined { .. }
                    )
                {
                    inst.status = VoucherStatus::Archived;
                }
            }

            let validity_duration = standard
                .mutable
                .app_config
                .default_validity_duration
                .clone()
                .or_else(|| {
                    standard
                        .immutable
                        .issuance
                        .validity_duration_range
                        .first()
                        .cloned()
                });
            let mut nom = sub.voucher.nominal_value.clone();
            nom.amount = approved.approved_amount.clone();
            let collateral = sub.voucher.collateral.clone().map(|mut c| {
                c.value.amount = approved.approved_amount.clone();
                c
            });

            let data = crate::models::voucher::NewVoucherData {
                validity_duration,
                non_redeemable_test_voucher: sub.voucher.non_redeemable_test_voucher,
                nominal_value: nom,
                collateral,
                creator_profile: temp_wallet.profile.to_public_profile(),
                layer2_anchor: Some(offer.replacement_anchor_id),
            };
            let new_voucher =
                temp_wallet.create_new_voucher(identity, standard, standard_hash, data)?;
            let new_local_id = Self::calculate_local_instance_id(&new_voucher, &identity.user_id)?;

            let is_new_active = temp_wallet
                .voucher_store
                .vouchers
                .get(&new_local_id)
                .is_some_and(|inst| matches!(inst.status, VoucherStatus::Active));

            let (bundle_id_opt, bundle_bytes_opt, intent_id_opt, status) = if is_new_active
                && !same_did(&approved.claimant_did, &identity.user_id)
            {
                let validated_claimant =
                    crate::services::crypto::ValidatedUserId::parse(&approved.claimant_did)?;
                let (bundle_res, mut intents) = temp_wallet
                    .execute_multi_transfer_and_bundle_inner(
                        identity,
                        &std_map,
                        MultiTransferRequest {
                            recipient_id: validated_claimant.into_string(),
                            sources: vec![super::types::SourceTransfer {
                                local_instance_id: new_local_id.clone(),
                                amount_to_send: approved.approved_amount.clone(),
                            }],
                            notes: Some(format!("swap:{}", approved.voucher_id)),
                            sender_profile_name: None,
                            use_privacy_mode: None,
                            wot_sync_json: None,
                            contact_card_json: None,
                        },
                        None,
                        l2_mode,
                    )?;
                let intent_id = intents.first().map(|i| i.local_instance_id.clone());
                let st =
                    if intent_id.is_some() && matches!(l2_mode, L2TransferMode::DurableIntent(_)) {
                        crate::services::dead_quorum_swap::DeadQuorumSwapStatus::PendingL2Lock
                    } else {
                        crate::services::dead_quorum_swap::DeadQuorumSwapStatus::Completed
                    };
                staged_intents.append(&mut intents);
                (
                    Some(bundle_res.bundle_id),
                    Some(bundle_res.bundle_bytes),
                    intent_id,
                    st,
                )
            } else if !is_new_active {
                (
                        None,
                        None,
                        None,
                        crate::services::dead_quorum_swap::DeadQuorumSwapStatus::AwaitingGuarantorSignatures,
                    )
            } else {
                (
                    None,
                    None,
                    None,
                    crate::services::dead_quorum_swap::DeadQuorumSwapStatus::Completed,
                )
            };

            let record = crate::services::dead_quorum_swap::DeadQuorumSwapRecord {
                claimant_did: approved.claimant_did.clone(),
                old_voucher_id: approved.voucher_id.clone(),
                tip_t_id: approved.tip_t_id.clone(),
                approved_amount: approved.approved_amount.clone(),
                replacement_voucher_id: new_voucher.voucher_id.clone(),
                replacement_local_instance_id: new_local_id.clone(),
                replacement_bundle_id: bundle_id_opt.clone(),
                replacement_bundle_bytes: bundle_bytes_opt.clone(),
                replacement_intent_local_id: intent_id_opt.clone(),
                status,
            };
            temp_wallet
                .profile
                .l2_dead_quorum_swaps
                .insert(swap_key, record);

            approved.replacement_voucher_id = Some(new_voucher.voucher_id);
            approved.replacement_local_instance_id = Some(new_local_id);
            approved.replacement_bundle_id = bundle_id_opt;
            approved.replacement_bundle_bytes = bundle_bytes_opt;
            approved.replacement_intent_local_id = intent_id_opt;
            approved.status = status;
        }

        *self = temp_wallet;
        Ok((adj, staged_intents))
    }
}
