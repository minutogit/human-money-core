use crate::error::{ValidationError, VoucherCoreError};
use crate::models::profile::UserIdentity;
use crate::models::secure_container::{ContainerConfig, PayloadType, SecureContainer};
use crate::models::signature::DetachedSignature;
use crate::models::voucher::Voucher;
use crate::services::utils::to_canonical_json;
use crate::wallet::Wallet;
use crate::wallet::instance::VoucherStatus;

impl Wallet {
    /// Creates a `SecureContainer` to send a voucher for signing.
    ///
    /// Creates an encrypted `SecureContainer` (`PayloadType::VoucherForSigning`) carrying
    /// a canonical [`SigningRequestBundle`] with the voucher and, for anchored vouchers
    /// (`layer2_anchor.is_some()`), the verified local `AnchorManifest` and optional opaque
    /// `anchor_delegations_json` sidecar.
    ///
    /// This function does not modify wallet state. It only serves to package a request.
    ///
    /// # Arguments
    /// * `identity` - The identity of the requesting voucher owner.
    /// * `local_instance_id` - The ID of the voucher in the local `voucher_store`.
    /// * `config` - The encryption configuration (TargetDid, Password, or Cleartext).
    /// * `anchor_delegations_json` - Optional opaque JSON array of signed server delegations
    ///   (must be `None`/empty for `N=0` unanchored vouchers and `<= 65_536` bytes).
    ///
    /// # Returns
    /// The serialized bytes of the `SecureContainer`.
    pub fn create_signing_request(
        &self,
        identity: &UserIdentity,
        local_instance_id: &str,
        config: ContainerConfig,
        anchor_delegations_json: Option<&str>,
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
        crate::services::voucher_validation::verify_signing_request_voucher_integrity(
            &instance.voucher,
        )?;

        let delegations =
            crate::models::signature::normalize_anchor_delegations_json(anchor_delegations_json)?;

        let (anchor_manifest, anchor_delegations_json) = match instance.voucher.layer2_anchor {
            None => {
                if delegations.is_some() {
                    return Err(VoucherCoreError::Validation(
                        ValidationError::InvalidTransaction(
                            "Cannot attach anchor_delegations_json to an unanchored (N=0) voucher"
                                .to_string(),
                        ),
                    ));
                }
                (None, None)
            }
            Some(aid) => {
                let manifest = match self.profile.l2_anchor_manifests.get(&hex::encode(aid)) {
                    Some(m) => {
                        m.verify_anchor_id(&aid).map_err(|e| {
                            VoucherCoreError::Validation(ValidationError::InvalidTransaction(
                                format!("Local anchor manifest failed verify_anchor_id: {}", e),
                            ))
                        })?;
                        Some(m.clone())
                    }
                    None => None,
                };
                (manifest, delegations)
            }
        };

        let mut bundle = crate::models::signature::SigningRequestBundle {
            voucher: instance.voucher.clone(),
            anchor_manifest,
            anchor_delegations_json,
        };
        bundle.validate_and_normalize()?;

        let payload = to_canonical_json(&bundle)?;
        if payload.len() > crate::services::bundle_processor::MAX_DECRYPTED_BUNDLE_BYTES {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction(format!(
                    "Signing request payload exceeds maximum size ({} > {} bytes)",
                    payload.len(),
                    crate::services::bundle_processor::MAX_DECRYPTED_BUNDLE_BYTES
                )),
            ));
        }

        let container = SecureContainer::seal(
            identity,
            &config,
            payload.as_bytes(),
            PayloadType::VoucherForSigning,
        )?;
        let container_bytes = serde_json::to_vec(&container)?;
        if container_bytes.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction(format!(
                    "Signing request container exceeds maximum size ({} > {} bytes)",
                    container_bytes.len(),
                    crate::services::bundle_processor::MAX_CONTAINER_BYTES
                )),
            ));
        }

        Ok(container_bytes)
    }

    /// Creates a `DetachedSignature` for a voucher and packages it in a
    /// `SecureContainer` for return transmission.
    ///
    /// # Arguments
    /// * `identity` - The identity of the signer.
    /// * `voucher_to_sign` - The voucher to be signed (validated by client).
    /// * `signature_data` - Signature metadata prepared by the client.
    /// * `signer_details` - Optional caller-selected `PublicProfile` fields to embed.
    /// * `config` - The encryption configuration (TargetDid, Password, or Cleartext).
    ///
    /// # Returns
    /// The serialized bytes of the `SecureContainer` containing the signature.
    pub fn create_detached_signature_response(
        &self,
        identity: &UserIdentity,
        voucher_to_sign: &Voucher,
        signature_data: DetachedSignature,
        signer_details: Option<crate::models::profile::PublicProfile>,
        config: ContainerConfig,
    ) -> Result<Vec<u8>, VoucherCoreError> {
        let (bytes, _) = self.create_detached_signature_response_inner(
            identity,
            voucher_to_sign,
            signature_data,
            signer_details,
            config,
        )?;
        Ok(bytes)
    }

    /// Validates attached `GenesisTicket`s for a `DetachedSignature` against the
    /// voucher's optional Layer-2 `anchor_id` and `root_slot`.
    pub(crate) fn validate_detached_genesis_tickets(
        tickets: &[humoco_proto::GenesisTicket],
        layer2_anchor: Option<[u8; 32]>,
        init_t_id: &str,
    ) -> Result<(), VoucherCoreError> {
        if tickets.is_empty() {
            return Ok(());
        }
        let Some(anchor_id) = layer2_anchor else {
            return Err(VoucherCoreError::Validation(
                ValidationError::SecurityViolation(
                    "Cannot attach GenesisTickets to an unanchored (N=0) voucher".into(),
                ),
            ));
        };
        let ds = crate::services::crypto::decode_bs58_fixed::<32>(init_t_id, "init.t_id")?;
        let expected_root_slot = humoco_proto::derive_slot(&anchor_id, &ds);
        for ticket in tickets {
            if !ticket.verify() {
                return Err(VoucherCoreError::Validation(
                    ValidationError::SecurityViolation(
                        "DetachedSignature carries invalid GenesisTicket".into(),
                    ),
                ));
            }
            if ticket.anchor_id != anchor_id {
                return Err(VoucherCoreError::Validation(
                    ValidationError::SecurityViolation(
                        "DetachedSignature GenesisTicket anchor_id mismatches voucher".into(),
                    ),
                ));
            }
            if ticket.bound_root_slot != Some(expected_root_slot) {
                return Err(VoucherCoreError::Validation(
                    ValidationError::SecurityViolation(
                        "DetachedSignature GenesisTicket must bind strictly to voucher root_slot"
                            .into(),
                    ),
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn create_detached_signature_response_inner(
        &self,
        identity: &UserIdentity,
        voucher_to_sign: &Voucher,
        signature_data: DetachedSignature,
        signer_details: Option<crate::models::profile::PublicProfile>,
        config: ContainerConfig,
    ) -> Result<(Vec<u8>, crate::models::voucher::VoucherSignature), VoucherCoreError> {
        self.assert_not_known_offender(&identity.user_id)?;
        if let Some(creator_id) = voucher_to_sign.creator_profile.id.as_deref() {
            self.assert_not_known_offender(creator_id)?;
        }
        crate::services::voucher_validation::verify_signing_request_voucher_integrity(
            voucher_to_sign,
        )?;
        if voucher_to_sign.is_to_creator(&identity.user_id) {
            return Err(ValidationError::DuplicateIdentityDetected {
                signer_id: identity.user_id.clone(),
            }
            .into());
        }

        // Normalize caller-selected profile details (clears redundant id, drops empty payloads).
        let details =
            signer_details.and_then(crate::models::profile::PublicProfile::normalize_for_signature);

        // HMC-SEC-06-04: The voucher originates from an external signing
        // request. Indexing `transactions[0]` directly on unvalidated remote
        // input is a remotely reachable panic that aborts the host process.
        let init_t_id = &voucher_to_sign
            .transactions
            .first()
            .ok_or_else(|| VoucherCoreError::Validation(ValidationError::VoucherHasNoTransactions))?
            .t_id;

        Self::validate_detached_genesis_tickets(
            &signature_data.genesis_tickets,
            voucher_to_sign.layer2_anchor,
            init_t_id,
        )?;

        let signed_signature = signature_data.complete_and_sign(
            identity,
            details,
            &voucher_to_sign.voucher_id,
            init_t_id,
        )?;

        let payload = to_canonical_json(&signed_signature)?;
        if payload.len() > crate::services::bundle_processor::MAX_DECRYPTED_BUNDLE_BYTES {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction(format!(
                    "Detached signature payload exceeds maximum size ({} > {} bytes)",
                    payload.len(),
                    crate::services::bundle_processor::MAX_DECRYPTED_BUNDLE_BYTES
                )),
            ));
        }

        let container = SecureContainer::seal(
            identity,
            &config,
            payload.as_bytes(),
            PayloadType::DetachedSignature,
        )?;
        let container_bytes = serde_json::to_vec(&container)?;
        if container_bytes.len() > crate::services::bundle_processor::MAX_CONTAINER_BYTES {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction(format!(
                    "Detached signature container exceeds maximum size ({} > {} bytes)",
                    container_bytes.len(),
                    crate::services::bundle_processor::MAX_CONTAINER_BYTES
                )),
            ));
        }

        Ok((container_bytes, signed_signature.into_inner()))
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
        let container = SecureContainer::from_json_bytes(container_bytes)?;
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

        // P2-OP-05: Symmetric with open_voucher_signing_request — DetachedSignature envelopes
        // must carry a valid outer SecureContainer.signature signed by signer_id.
        if container.signature.is_empty() {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidContainerSignature,
            ));
        }
        container.verify_container_signature(&signature_obj_inner.signer_id)?;

        // SECURITY (AUDIT-00-WILDCARD-21): voucher_id alone is NOT a unique
        // instance key — after a split the same voucher_id exists twice
        // (Archived change copy + Incomplete/Active spend copy) under different
        // local_instance_ids. HashMap iteration order is randomized, so
        // deterministically select and guard the receiving candidate BEFORE
        // reading `transactions[0]` and validating `init_t_id`.
        let (target_local_id, voucher_layer2_anchor, init_t_id) = {
            let mut candidates: Vec<&mut crate::wallet::instance::VoucherInstance> = self
                .voucher_store
                .vouchers
                .values_mut()
                .filter(|instance| instance.voucher.voucher_id == signature_obj_inner.voucher_id)
                .collect();
            if candidates.is_empty() {
                return Err(VoucherCoreError::VoucherNotFound(format!(
                    "No voucher found matching signature's voucher_id: {}",
                    signature_obj_inner.voucher_id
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
            // HMC-SEC-06-04: Graceful error instead of an index panic if the
            // stored voucher has an empty transaction chain.
            let init_t_id = best
                .voucher
                .transactions
                .first()
                .ok_or_else(|| {
                    VoucherCoreError::Validation(ValidationError::VoucherHasNoTransactions)
                })?
                .t_id
                .clone();
            signature.validate(&init_t_id)?;
            (
                best.local_instance_id.clone(),
                best.voucher.layer2_anchor,
                init_t_id,
            )
        };

        let incoming_tickets = signature.genesis_tickets.clone();
        if !incoming_tickets.is_empty() {
            Self::validate_detached_genesis_tickets(
                &incoming_tickets,
                voucher_layer2_anchor,
                &init_t_id,
            )?;
            let anchor_id = voucher_layer2_anchor.ok_or_else(|| {
                VoucherCoreError::Validation(ValidationError::SecurityViolation(
                    "Cannot attach GenesisTickets to an unanchored (N=0) voucher".into(),
                ))
            })?;
            let anchor_hex = hex::encode(anchor_id);
            let manifest_opt = self.profile.l2_anchor_manifests.get(&anchor_hex);
            let committees_opt = manifest_opt.and_then(|m| m.verified_committees().ok());

            for ticket in &incoming_tickets {
                if let Some(manifest) = manifest_opt {
                    if ticket.retain_until_quarter != manifest.retain_until_quarter {
                        return Err(VoucherCoreError::Validation(
                            ValidationError::SecurityViolation(
                                "DetachedSignature GenesisTicket retain_until_quarter mismatches manifest"
                                    .into(),
                            ),
                        ));
                    }
                    let in_committee = committees_opt
                        .as_ref()
                        .is_some_and(|cs| cs.iter().any(|c| c.members.contains(&ticket.lock_pub)));
                    if !in_committee {
                        return Err(VoucherCoreError::Validation(
                            ValidationError::SecurityViolation(
                                "DetachedSignature GenesisTicket lock_pub is not in voucher committee"
                                    .into(),
                            ),
                        ));
                    }
                }
            }
        }

        let signature_obj = signature.into_inner();
        let target_instance = self
            .voucher_store
            .vouchers
            .get_mut(&target_local_id)
            .ok_or_else(|| VoucherCoreError::VoucherNotFound(target_local_id.clone()))?;

        let already_attached = target_instance
            .voucher
            .signatures
            .iter()
            .any(|sig| sig.signature_id == signature_obj.signature_id);

        if already_attached {
            if incoming_tickets.is_empty() {
                return Err(VoucherCoreError::MismatchedSignatureData(format!(
                    "Signature {} already attached to voucher {} [LOCAL_ID:{}]",
                    signature_obj.signature_id,
                    signature_obj.voucher_id,
                    target_instance.local_instance_id
                )));
            }
        } else {
            target_instance.voucher.signatures.push(signature_obj);
        }

        if let Some(anchor_id) = voucher_layer2_anchor
            && !incoming_tickets.is_empty()
        {
            let anchor_hex = hex::encode(anchor_id);
            let stored = self
                .profile
                .l2_genesis_tickets
                .entry(anchor_hex)
                .or_default();
            for ticket in incoming_tickets {
                if let Some(existing) = stored
                    .iter_mut()
                    .find(|e| e.anchor_id == ticket.anchor_id && e.lock_pub == ticket.lock_pub)
                {
                    if ticket.issued_at >= existing.issued_at {
                        *existing = ticket;
                    }
                } else {
                    stored.push(ticket);
                }
            }
        }

        Ok(target_local_id)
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
}
