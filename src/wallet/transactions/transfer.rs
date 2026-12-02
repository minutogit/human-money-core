use super::{L2TransferMode, derive_deterministic_change_key};
use crate::archive::FileVoucherArchive;
use crate::error::VoucherCoreError;
use crate::models::profile::UserIdentity;
use crate::models::voucher::Voucher;
use crate::models::voucher_standard_definition::VoucherStandardDefinition;
use crate::services::conflict_manager;
use crate::services::crypto::get_hash;
use crate::services::utils::to_canonical_json;
use crate::wallet::Wallet;
use crate::wallet::instance::VoucherStatus;
use crate::wallet::types::{CreateBundleResult, MultiTransferRequest};
use std::collections::HashMap;

impl Wallet {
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
        if !matches!(
            instance.status,
            VoucherStatus::Active | VoucherStatus::Expired
        ) {
            return Err(VoucherCoreError::VoucherNotActive(instance.status.clone()));
        }
        self.assert_no_upstream_conflict(&instance.voucher)?;

        // --- Expiration Gate (with Post-Expiry Courtesy `redeem` exception) ---
        // After `valid_until`, transfers/splits to third parties remain strictly blocked
        // (`VoucherNotActive(Expired)`), while an explicit full-balance terminal `redeem`
        // directly to the creator remains permitted as courtesy redemption.
        let is_expired =
            matches!(instance.status, VoucherStatus::Expired) || instance.voucher.is_expired(None);

        // --- Lock for vouchers in the (near) future ---
        Self::check_voucher_not_locked_until(&instance.voucher)?;

        let validated_recipient =
            match crate::services::crypto::ValidatedUserId::parse(recipient_id) {
                Ok(v) => v,
                Err(e) => {
                    if is_expired {
                        return Err(VoucherCoreError::VoucherNotActive(VoucherStatus::Expired));
                    }
                    return Err(e.into());
                }
            };

        if is_expired && !instance.voucher.is_to_creator(validated_recipient.as_str()) {
            return Err(VoucherCoreError::VoucherNotActive(VoucherStatus::Expired));
        }

        // Reject self-transfers to exact own `user_id` while permitting distinct SAI subaccounts.
        if validated_recipient.as_str() == identity.user_id {
            return Err(crate::Error::Wallet(
                crate::error::WalletError::SelfTransferNotAllowed,
            ));
        }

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

        if self.own_fingerprints.history.contains_key(&ds_tag) {
            // SELF-HEALING: Return the ID of the voucher that caused the inconsistency.
            // The calling AppService can then move this voucher to quarantine.
            return Err(VoucherCoreError::DoubleSpendAttemptBlocked {
                local_instance_id: local_instance_id.to_string(),
            });
        }

        let (new_voucher_state, _secrets) = if is_expired {
            voucher_to_spend.create_redeem_transaction_monotonic(
                standard_definition,
                &identity.user_id,
                &identity.signing_key,
                &sender_ephemeral_key,
                validated_recipient.as_str(),
                amount_to_send,
                use_privacy_mode,
            )?
        } else {
            voucher_to_spend.create_transaction_monotonic(
                standard_definition,
                &identity.user_id,
                &identity.signing_key,
                &sender_ephemeral_key,
                validated_recipient.as_str(),
                amount_to_send,
                use_privacy_mode,
            )?
        };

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

    pub(crate) fn archive_transferred_states(
        archive: Option<&FileVoucherArchive>,
        transferred_states: &[Voucher],
        user_id: &str,
        standard_definitions: &HashMap<String, VoucherStandardDefinition>,
    ) -> Vec<String> {
        let mut forensic_archive_incomplete = Vec::new();
        if let Some(archive_backend) = archive {
            for voucher in transferred_states {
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
                    archive_backend.archive_voucher(voucher, user_id, standard_definition)
                {
                    eprintln!(
                        "Forensic archiving failed for a committed voucher state (best effort): {}",
                        e
                    );
                    forensic_archive_incomplete.push(voucher.voucher_id.clone());
                }
            }
        }
        forensic_archive_incomplete
    }

    pub(crate) fn execute_multi_transfer_and_bundle_deferring_archive(
        &mut self,
        identity: &UserIdentity,
        standard_definitions: &HashMap<String, VoucherStandardDefinition>,
        request: MultiTransferRequest,
        mode: L2TransferMode,
    ) -> Result<
        (
            CreateBundleResult,
            Vec<crate::models::l2_intent::L2SendIntent>,
            Vec<Voucher>,
        ),
        VoucherCoreError,
    > {
        self.execute_multi_transfer_and_bundle_core(identity, standard_definitions, request, mode)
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
        let (mut res, intents, transferred_states) = self.execute_multi_transfer_and_bundle_core(
            identity,
            standard_definitions,
            request,
            mode,
        )?;
        res.forensic_archive_incomplete = Self::archive_transferred_states(
            archive,
            &transferred_states,
            &identity.user_id,
            standard_definitions,
        );
        Ok((res, intents))
    }

    fn execute_multi_transfer_and_bundle_core(
        &mut self,
        identity: &UserIdentity,
        standard_definitions: &HashMap<String, VoucherStandardDefinition>,
        request: MultiTransferRequest,
        mode: L2TransferMode,
    ) -> Result<
        (
            CreateBundleResult,
            Vec<crate::models::l2_intent::L2SendIntent>,
            Vec<Voucher>,
        ),
        VoucherCoreError,
    > {
        // TRANSACTIONAL APPROACH:
        // 1. Create a temporary copy of the wallet. All changes are
        //    initially performed on this copy.
        let mut temp_wallet = self.clone();
        let canonical_recipient = if request.sources.is_empty() {
            let parsed = crate::services::crypto::ValidatedUserId::parse(&request.recipient_id)?;
            if parsed.as_str() == identity.user_id {
                return Err(crate::Error::Wallet(
                    crate::error::WalletError::SelfTransferNotAllowed,
                ));
            }
            parsed.as_str().to_string()
        } else if let Ok(v) = crate::services::crypto::ValidatedUserId::parse(&request.recipient_id)
        {
            if v.as_str() == identity.user_id {
                return Err(crate::Error::Wallet(
                    crate::error::WalletError::SelfTransferNotAllowed,
                ));
            }
            v.as_str().to_string()
        } else {
            // Non-empty sources validate voucher status/expiry inside `_execute_single_transfer`
            // BEFORE parsing `recipient_id` (`AUDIT-00-WILDCARD-35` precedence).
            request.recipient_id.clone()
        };
        temp_wallet.assert_not_known_offender(&canonical_recipient)?;
        let mut vouchers_for_bundle: Vec<Voucher> = Vec::new();
        let mut ephemeral_intents: Vec<crate::models::l2_intent::L2SendIntent> = Vec::new();
        let mut skipped_l2_past_retention = false;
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
                counterparty_id: Some(canonical_recipient.to_string()),
                counterparty_name: None,
            });

            // Execute the core operation on the temporary wallet instance.
            let new_voucher = temp_wallet._execute_single_transfer(
                identity,
                standard_definition,
                &source.local_instance_id,
                &canonical_recipient,
                &source.amount_to_send,
                request.use_privacy_mode,
                Some(canonical_recipient.to_string()),
                None,
            )?;

            match mode {
                L2TransferMode::Offline => {}
                L2TransferMode::DurableIntent(pow_base_bits) => {
                    if let Some(anchor_id) = new_voucher.layer2_anchor {
                        // #14b: Courtesy `redeem` past bucket retention skips staging an L2 intent
                        // because Sync Lock servers legitimately return `410 retention_expired`.
                        let is_past_retention_redeem = if let Some(last_tx) =
                            new_voucher.transactions.last()
                            && last_tx.t_type == "redeem"
                            && let Some(manifest) = temp_wallet
                                .profile
                                .l2_anchor_manifests
                                .get(&hex::encode(anchor_id))
                            && let Ok(purge_secs) =
                                humoco_proto::bucket_purge_after_secs(manifest.retain_until_quarter)
                        {
                            let tx_secs =
                                crate::services::utils::parse_timestamp_ms(&last_tx.t_time)?
                                    / 1_000;
                            tx_secs >= purge_secs
                        } else {
                            false
                        };
                        if is_past_retention_redeem {
                            skipped_l2_past_retention = true;
                        } else {
                            // The input local ID is the durable transport handle. It stays
                            // bound to the exact spent branch, independently of split change.
                            let mut staged = temp_wallet.stage_l2_send_intent(
                                &source.local_instance_id,
                                &new_voucher,
                                pow_base_bits,
                            )?;
                            if let Some(last_tx) = new_voucher.transactions.last()
                                && last_tx.sender_remaining_amount.is_some()
                            {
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
                            ephemeral_intents.push(staged);
                        }
                    }
                }
            }
            vouchers_for_bundle.push(new_voucher);
        }

        // 3. **Bundling:** Create a single SecureContainer bundle.
        let validated_recipient =
            crate::services::crypto::ValidatedUserId::parse(&canonical_recipient)?;
        let canonical_recipient = validated_recipient.as_str();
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
        Ok((
            CreateBundleResult {
                bundle_bytes: container_bytes,
                bundle_id: header.bundle_id,
                involved_sources_details,
                forensic_archive_incomplete: Vec::new(),
                skipped_l2_past_retention,
            },
            ephemeral_intents,
            transferred_states,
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

        // 1. Check if we are the SENDER (change) via crypto matching (E and C anchors)
        let prev_hash = &last_tx.prev_hash;
        if let Ok(candidate_key) = derive_deterministic_change_key(identity, prev_hash) {
            let candidate_hash =
                crate::services::crypto::get_hash(candidate_key.verifying_key().to_bytes());
            let commit_match = last_tx
                .change_commitment_hash
                .as_deref()
                .is_some_and(|exp| {
                    candidate_key
                        .commitment_bytes()
                        .map(|c| crate::services::crypto::get_hash(c) == exp)
                        .unwrap_or(false)
                });
            if Some(&candidate_hash) == last_tx.change_ephemeral_pub_hash.as_ref() && commit_match {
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
            && let Ok(payload) = serde_json::from_slice::<crate::models::voucher::RecipientPayload>(
                &decrypted_payload_bytes,
            )
            && let Ok(seed_arr) = crate::services::crypto::decode_bs58_fixed::<32>(
                &payload.next_key_seed,
                "next_key_seed",
            )
            .map(zeroize::Zeroizing::new)
            && let Ok(candidate_key) = crate::services::crypto::derive_owned_ephemeral_key(
                &identity.signing_key,
                &seed_arr,
            )
        {
            let candidate_hash =
                crate::services::crypto::get_hash(candidate_key.verifying_key().to_bytes());
            let commit_match = last_tx
                .receiver_commitment_hash
                .as_deref()
                .is_some_and(|exp| {
                    candidate_key
                        .commitment_bytes()
                        .map(|c| crate::services::crypto::get_hash(c) == exp)
                        .unwrap_or(false)
                });
            if Some(&candidate_hash) == last_tx.receiver_ephemeral_pub_hash.as_ref() && commit_match
            {
                return Ok(candidate_key);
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
    pub(super) fn extract_sender_from_transaction(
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
            && let Ok(payload) = serde_json::from_slice::<crate::models::voucher::RecipientPayload>(
                &decrypted_payload_bytes,
            )
        {
            return Some(payload.sender_permanent_did.clone());
        }

        None
    }
}
