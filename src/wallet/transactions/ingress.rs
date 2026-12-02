use super::sanitize_display_name;
use crate::archive::FileVoucherArchive;
use crate::error::{ValidationError, VoucherCoreError};
use crate::models::profile::{TransactionBundle, TransactionDirection, UserIdentity};
use crate::models::secure_container::{PayloadType, SecureContainer};
use crate::models::voucher_standard_definition::VoucherStandardDefinition;
use crate::services::voucher_validation::{StandardRegistry, ValidationPipeline};
use crate::services::{bundle_processor, conflict_manager};
use crate::wallet::Wallet;
use crate::wallet::instance::VoucherStatus;
use crate::wallet::types::ProcessBundleResult;
use std::collections::HashMap;

struct StagedBundleL2Sidecars {
    causal_outputs: std::collections::BTreeMap<String, humoco_proto::CausalOutputProof>,
    manifests: std::collections::BTreeMap<String, crate::models::layer2_api::AnchorManifest>,
    tickets: std::collections::BTreeMap<String, Vec<humoco_proto::GenesisTicket>>,
    rms: std::collections::BTreeMap<String, String>,
    qcs: std::collections::BTreeMap<String, ([u8; 32], Vec<humoco_proto::QuorumCertificate>)>,
}

impl Wallet {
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
            Err(err) if matches!(previous_status, VoucherStatus::Active) => return Err(err),
            Err(
                err @ VoucherCoreError::Validation(ValidationError::StandardUuidMismatch { .. }),
            )
            | Err(err @ VoucherCoreError::Standard(_)) => return Err(err),
            Err(VoucherCoreError::Validation(
                ref validation_err @ ValidationError::CountOutOfBounds { found, min, .. },
            )) if found < (min as usize) => {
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

    fn handle_detached_signature_ingress(
        &mut self,
        identity: &UserIdentity,
        container_bytes: &[u8],
        registry: &StandardRegistry,
    ) -> Result<ProcessBundleResult, VoucherCoreError> {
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

        Ok(ProcessBundleResult::default())
    }

    fn stage_validated_l2_sidecars(
        &self,
        bundle: &TransactionBundle,
    ) -> Result<StagedBundleL2Sidecars, VoucherCoreError> {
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
        if bundle.vouchers.is_empty()
            && (!bundle.anchor_manifests.is_empty()
                || !bundle.genesis_tickets.is_empty()
                || !bundle.root_mig_sigs.is_empty()
                || !bundle.quorum_certificates.is_empty())
        {
            return Err(VoucherCoreError::Validation(
                ValidationError::SecurityViolation(
                    "empty voucher bundle must not carry L2 voucher sidecars".into(),
                ),
            ));
        }
        // Validate L2 sidecars in local staging BEFORE any mutation of `self.profile`.
        let causal_outputs = bundle.causal_outputs.clone();
        let mut manifests = std::collections::BTreeMap::new();
        let mut tickets: std::collections::BTreeMap<String, Vec<humoco_proto::GenesisTicket>> =
            std::collections::BTreeMap::new();
        let mut rms = std::collections::BTreeMap::new();
        let mut qcs: std::collections::BTreeMap<
            String,
            ([u8; 32], Vec<humoco_proto::QuorumCertificate>),
        > = std::collections::BTreeMap::new();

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
            if !matches_voucher {
                return Err(VoucherCoreError::Validation(
                    crate::error::ValidationError::SecurityViolation(
                        "bundle AnchorManifest effective_anchor_id mismatches voucher.layer2_anchor"
                            .into(),
                    ),
                ));
            }
            let effective_manifest =
                if let Some(existing) = self.profile.l2_anchor_manifests.get(&anchor_hex) {
                    if manifest.revision > existing.revision {
                        manifests.insert(anchor_hex.clone(), manifest.clone());
                        std::borrow::Cow::Borrowed(manifest)
                    } else if manifest.revision == existing.revision {
                        let mut merged = existing.clone();
                        match merged.merge_same_revision_locators(manifest) {
                            Ok(changed) => {
                                if changed {
                                    manifests.insert(anchor_hex.clone(), merged.clone());
                                }
                                std::borrow::Cow::Owned(merged)
                            }
                            Err(reason) => {
                                return Err(VoucherCoreError::Validation(
                                    crate::error::ValidationError::SecurityViolation(format!(
                                        "conflicting AnchorManifest at revision {}: {reason}",
                                        manifest.revision
                                    )),
                                ));
                            }
                        }
                    } else {
                        std::borrow::Cow::Borrowed(existing)
                    }
                } else {
                    manifests.insert(anchor_hex.clone(), manifest.clone());
                    std::borrow::Cow::Borrowed(manifest)
                };

            let effective_committees = effective_manifest.verified_committees().ok();
            let valid_tickets: Vec<humoco_proto::GenesisTicket> = bundle
                .genesis_tickets
                .iter()
                .filter(|t| {
                    t.verify()
                        && t.anchor_id == expected_anchor
                        && t.retain_until_quarter == manifest.retain_until_quarter
                        && effective_committees
                            .as_ref()
                            .is_some_and(|cs| cs.iter().any(|c| c.members.contains(&t.lock_pub)))
                })
                .cloned()
                .collect();
            if !valid_tickets.is_empty() {
                tickets.insert(anchor_hex, valid_tickets);
            }

            for anchored_v in bundle
                .vouchers
                .iter()
                .filter(|v| v.layer2_anchor == Some(expected_anchor))
            {
                if let Some(init) = anchored_v.transactions.first()
                    && let Some(rms_sig) = bundle.root_mig_sig_for(&init.t_id)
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
                        &effective_manifest.authority.creator_mig_pub,
                        &rms_sig,
                    ) {
                        rms.insert(init.t_id.clone(), hex::encode(rms_sig));
                    }
                }
            }

            if !bundle.quorum_certificates.is_empty() {
                let verified_qcs: Vec<humoco_proto::QuorumCertificate> = bundle
                    .quorum_certificates
                    .iter()
                    .filter(|qc| {
                        qc.verify_for_manifest(&effective_manifest, &expected_anchor)
                            .is_ok()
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
                            let entry = qcs
                                .entry(init.t_id.clone())
                                .or_insert_with(|| (expected_anchor, Vec::new()));
                            let _ = crate::services::l2_gateway::merge_existing_quorum_certificates(
                                &mut entry.1,
                                &verified_qcs,
                                &effective_manifest,
                                &expected_anchor,
                                Some(&voucher_slots),
                                bundle_processor::MAX_QUORUM_CERTIFICATES_PER_VOUCHER,
                            );
                        }
                    }
                }
            }
        }

        Ok(StagedBundleL2Sidecars {
            causal_outputs,
            manifests,
            tickets,
            rms,
            qcs,
        })
    }

    fn verify_bundle_ingress_gates(
        &self,
        bundle: &TransactionBundle,
        identity: &UserIdentity,
        registry: &StandardRegistry,
        epoch_start_time: Option<&str>,
        epoch: u32,
        force_accept: bool,
    ) -> Result<(), VoucherCoreError> {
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
            bundle,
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

        // --- LAYER 2b: PROOF-STORE UPSTREAM CONFLICT CHECK (PLAN-05) ---
        // Blocks incoming losing, earliest, or 3rd branches matching any persisted
        // ProofStore conflict (Witness or Victim, regardless of 180d fingerprint expiry).
        for voucher in &bundle.vouchers {
            self.assert_no_upstream_conflict(voucher)?;
        }
        Ok(())
    }

    fn commit_staged_l2_sidecars(&mut self, staged: StagedBundleL2Sidecars) {
        self.profile.l2_causal_outputs.extend(staged.causal_outputs);
        for (anchor_hex, manifest) in staged.manifests {
            self.profile
                .l2_anchor_manifests
                .insert(anchor_hex, manifest);
        }
        for (anchor_hex, tickets) in staged.tickets {
            let entry = self
                .profile
                .l2_genesis_tickets
                .entry(anchor_hex)
                .or_default();
            for ticket in tickets {
                if !entry
                    .iter()
                    .any(|e| e.anchor_id == ticket.anchor_id && e.lock_pub == ticket.lock_pub)
                {
                    entry.push(ticket);
                }
            }
        }
        for (init_t_id, sig_hex) in staged.rms {
            self.profile.l2_root_mig_sigs.insert(init_t_id, sig_hex);
        }
        for (init_t_id, (aid, qcs)) in staged.qcs {
            let anchor_hex = hex::encode(aid);
            if let Some(manifest) = self.profile.l2_anchor_manifests.get(&anchor_hex).cloned() {
                let entry = self
                    .profile
                    .l2_quorum_certificates
                    .entry(init_t_id)
                    .or_default();
                let _ = crate::services::l2_gateway::merge_existing_quorum_certificates(
                    entry,
                    &qcs,
                    &manifest,
                    &aid,
                    None,
                    bundle_processor::MAX_QUORUM_CERTIFICATES_PER_VOUCHER,
                );
            }
        }
    }

    fn ingest_bundle_vouchers_and_emit_received(
        &mut self,
        vouchers: Vec<crate::models::voucher::Voucher>,
        bundle_sender_id: &str,
        bundle_sender_profile_name: &Option<String>,
        identity: &UserIdentity,
        registry: &StandardRegistry,
    ) -> Result<
        (
            super::types::TransferSummary,
            Vec<String>,
            Vec<super::types::InvolvedVoucherInfo>,
        ),
        VoucherCoreError,
    > {
        let mut transfer_summary = super::types::TransferSummary::default();
        let mut involved_vouchers = Vec::new();
        let mut involved_vouchers_details = Vec::new();

        // --- INGESTION PASS (Phase 2) ---
        // Consumes the bundle's vouchers exactly once via `into_iter()`, adding them
        // to the store and building the transfer summary. Uses cached standards.
        for voucher in vouchers.into_iter() {
            // CORRECTION: The `retain` logic was removed. It was the cause of
            // failed double-spend detection, as it incorrectly removed one of the two
            // conflicting voucher instances.
            let local_id = Self::calculate_local_instance_id(&voucher, &identity.user_id)?;

            // Guard against same-t_id equivocations overwriting an existing instance
            // and never double-credit transfer_summary / TransferReceived on duplicate `local_id`.
            if self.voucher_store.vouchers.contains_key(&local_id) {
                involved_vouchers.push(local_id);
                continue;
            }
            self.add_voucher_instance(local_id.clone(), voucher.clone(), VoucherStatus::Active);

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
                    .or_else(|| Some(bundle_sender_id.to_string())),
                counterparty_name: bundle_sender_profile_name.clone(),
            });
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
                    .or_else(|| Some(bundle_sender_id.to_string())),
                counterparty_name: info.counterparty_name.clone(),
            };
            self.emit_event(
                crate::models::wallet_event::WalletEventType::TransferReceived,
                &info.local_instance_id,
                &info.voucher_id,
                bff_data,
            );
        }

        Ok((
            transfer_summary,
            involved_vouchers,
            involved_vouchers_details,
        ))
    }

    fn run_ingress_conflict_detection_and_quarantine(
        &mut self,
        identity: &UserIdentity,
        archive: Option<&FileVoucherArchive>,
        involved_vouchers: &[String],
    ) -> Result<crate::wallet::DoubleSpendCheckResult, VoucherCoreError> {
        let check_result = conflict_manager::check_for_double_spend(
            &self.own_fingerprints,
            &self.known_fingerprints,
            &self.proof_store,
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
            let mut subgroups: std::collections::BTreeMap<
                &str,
                Vec<crate::models::conflict::TransactionFingerprint>,
            > = std::collections::BTreeMap::new();
            for fp in fingerprints {
                subgroups
                    .entry(fp.sender_ephemeral_pub.as_str())
                    .or_default()
                    .push(fp.clone());
            }
            for sub_fps in subgroups.into_values() {
                if !sub_fps.iter().any(|a| {
                    sub_fps
                        .iter()
                        .any(|b| crate::services::trap_manager::fingerprints_conflict(a, b))
                }) {
                    continue;
                }
                let verified_proof = self.verify_and_create_proof(identity, &sub_fps, archive)?;

                self.handle_conflicts_and_quarantine(
                    &sub_fps,
                    verified_proof,
                    &mut quarantined_events,
                );
            }
        }

        // Transition clean terminal `redeem`/`claim` vouchers to `Archived` strictly AFTER
        // conflict detection & quarantine have run, so double-spent `redeem`/`claim` items
        // stay `Quarantined` while valid re-spendable creator returns (`t_type == "transfer"`)
        // remain `Active`.
        for local_id in involved_vouchers {
            if let Some(inst) = self.voucher_store.vouchers.get(local_id)
                && matches!(inst.status, VoucherStatus::Active)
                && inst
                    .voucher
                    .transactions
                    .iter()
                    .any(|tx| tx.t_type == "redeem" || tx.t_type == "claim")
            {
                self.update_voucher_status(local_id, VoucherStatus::Archived);
            }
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

        Ok(check_result)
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
        if let Ok(deserialized_container) = SecureContainer::from_json_bytes(container_bytes)
            && matches!(deserialized_container.c, PayloadType::DetachedSignature)
        {
            return self.handle_detached_signature_ingress(identity, container_bytes, registry);
        }

        let mut bundle = bundle_processor::open_and_verify_bundle(identity, container_bytes)?;
        let staged_sidecars = self.stage_validated_l2_sidecars(&bundle)?;

        // HMSEC-SA06-10 / HMSEC-AUDIT-W4-PRIV-701: Sanitize attacker-controlled
        // display metadata once at ingestion after bundle signature verification.
        bundle.sender_profile_name = sanitize_display_name(bundle.sender_profile_name);
        bundle.notes = sanitize_display_name(bundle.notes);

        self.verify_bundle_ingress_gates(
            &bundle,
            identity,
            registry,
            epoch_start_time,
            epoch,
            force_accept,
        )?;

        // Commit validated L2 sidecars only after all Layer 0/1/WoT/validation/replay gates pass.
        self.commit_staged_l2_sidecars(staged_sidecars);

        // Take ownership of gossip data and capture metadata before consuming `bundle.vouchers`.
        let forwarded_fingerprints = std::mem::take(&mut bundle.forwarded_fingerprints);
        let quarantine_pairs = std::mem::take(&mut bundle.quarantine_pairs);
        let received_vouchers = bundle.vouchers.clone();
        let bundle_sender_id = bundle.sender_id.clone();
        let bundle_sender_profile_name = bundle.sender_profile_name.clone();
        let header = bundle.to_header(TransactionDirection::Received);

        let (transfer_summary, involved_vouchers, involved_vouchers_details) = self
            .ingest_bundle_vouchers_and_emit_received(
                bundle.vouchers,
                &bundle_sender_id,
                &bundle_sender_profile_name,
                identity,
                registry,
            )?;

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

        let check_result = self.run_ingress_conflict_detection_and_quarantine(
            identity,
            archive,
            &involved_vouchers,
        )?;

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
}
