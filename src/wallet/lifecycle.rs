//! # src/wallet/lifecycle.rs
//!
//! Contains all methods dealing with the wallet "lifecycle"
//! (creation, loading, saving) and the creation of new vouchers.

use crate::error::{ValidationError, VoucherCoreError};
use crate::models::seal::WalletSeal;
use crate::models::voucher_standard_definition::VoucherStandardDefinition;
use crate::models::{
    conflict::{ActiveGossipState, KnownFingerprints, OwnFingerprints, ProofStore},
    profile::{BundleMetadataStore, UserIdentity, UserProfile, VoucherStore},
    voucher::NewVoucherData,
};
use crate::services::crypto::create_user_id;
use crate::services::voucher_validation;
use crate::storage::{AuthMethod, FileStorage, StorageError};
use crate::wallet::Wallet;
use crate::wallet::instance::{ValidationFailureReason, VoucherStatus};

/// Maximum number of unconsumed wallet events retained in memory before FIFO eviction.
pub const MAX_PENDING_EVENTS: usize = 256;

impl Wallet {
    /// Helper method to create a new event and add it to the RAM buffer.
    pub fn emit_event(
        &mut self,
        event_type: crate::models::wallet_event::WalletEventType,
        local_instance_id: &str,
        voucher_id: &str,
        bff_data: crate::models::wallet_event::EventBffData,
    ) {
        if self.pending_events.len() >= MAX_PENDING_EVENTS {
            self.pending_events.remove(0);
        }
        let event = crate::models::wallet_event::WalletEvent::new(
            local_instance_id.to_string(),
            voucher_id.to_string(),
            event_type,
            bff_data,
        );
        self.pending_events.push(event);
    }

    /// Creates a brand-new, empty wallet from a mnemonic phrase.
    ///
    /// # ⚠️ CRITICAL SECURITY REQUIREMENT: `local_instance_id`
    /// The `local_instance_id` prevents users from accidentally cloning their wallet
    /// folder to another device, which would cause state forks and double-spends.
    ///
    /// **AS AN APP DEVELOPER, YOU MUST NOT STORE THIS ID IN THE WALLET DIRECTORY!**
    /// If you store the ID next to the wallet files, a user copying the folder will
    /// also copy the ID, completely bypassing the cloning protection.
    ///
    /// **Correct Usage:** Store this ID in the OS Keychain (e.g., via the `keyring` crate),
    /// or derive it deterministically from hardware (e.g., `/etc/machine-id`).
    pub fn new_from_mnemonic(
        mnemonic_phrase: &str,
        passphrase: Option<&str>,
        user_prefix: Option<&str>,
        language: crate::services::mnemonic::MnemonicLanguage,
        local_instance_id: String,
        retain_mnemonic: bool,
    ) -> Result<(Self, UserIdentity), VoucherCoreError> {
        let (public_key, signing_key) =
            crate::services::crypto::derive_ed25519_keypair(mnemonic_phrase, passphrase, language)?;

        let user_id = create_user_id(&public_key, user_prefix)
            .map_err(|e| VoucherCoreError::Crypto(e.to_string()))?;

        let (mnemonic_entropy, mnemonic_language) = if retain_mnemonic {
            let entropy = crate::services::mnemonic::MnemonicProcessor::to_entropy(
                mnemonic_phrase,
                language,
            )?;
            (Some(entropy), Some(language))
        } else {
            (None, None)
        };
        let has_bip39_passphrase = passphrase.is_some_and(|p| !p.is_empty());

        let identity = UserIdentity {
            signing_key,
            public_key,
            user_id: user_id.clone(),
            mnemonic_entropy,
            mnemonic_language,
            has_bip39_passphrase,
        };

        let profile = UserProfile {
            user_id,
            first_name: None,
            last_name: None,
            organization: None,
            community: None,
            address: None,
            gender: None,
            email: None,
            phone: None,
            coordinates: None,
            url: None,
            service_offer: None,
            needs: None,
            picture_url: None,
            l2_send_intents: std::collections::HashMap::new(),
            l2_checkout_purchases: std::collections::HashMap::new(),
            l2_causal_outputs: std::collections::BTreeMap::new(),
            l2_anchor_manifests: std::collections::BTreeMap::new(),
            l2_anchor_nonces: std::collections::BTreeMap::new(),
            l2_genesis_tickets: std::collections::BTreeMap::new(),
            l2_root_mig_sigs: std::collections::BTreeMap::new(),
            l2_quorum_certificates: std::collections::BTreeMap::new(),
            l2_completed_dead_quorum_swaps: std::collections::BTreeMap::new(),
        };

        let voucher_store = VoucherStore::default();
        let bundle_meta_store = BundleMetadataStore::default();
        let known_fingerprints = KnownFingerprints::default();
        let own_fingerprints = OwnFingerprints::default();
        let proof_store = ProofStore::default();
        let active_gossip = ActiveGossipState::default();
        let routing_memory = crate::wallet::routing_memory::RoutingMemoryStore::default();

        let wallet = Wallet {
            profile,
            voucher_store,
            bundle_meta_store,
            known_fingerprints,
            own_fingerprints,
            proof_store,
            active_gossip,
            routing_memory,
            local_instance_id,
            pending_events: Vec::new(),
            loaded_generation: 0,
        };

        Ok((wallet, identity))
    }

    /// Loads an existing wallet from a `Storage` backend.
    /// Returns the wallet and the decrypted UserIdentity.
    pub fn load(
        storage: &FileStorage,
        auth: &AuthMethod,
        local_instance_id: String,
    ) -> Result<(Self, UserIdentity), VoucherCoreError> {
        let (profile, voucher_store, identity) = storage.load_wallet(auth)?;

        if let AuthMethod::Mnemonic(..) = auth {
            println!(
                "[Debug Wallet::load] Recovery successful! Decrypted identity with Mnemonic. User ID: {}",
                identity.user_id
            );
        }

        let bundle_meta_store = storage.load_bundle_metadata(auth)?;
        let known_fingerprints = storage.load_known_fingerprints(auth)?;
        let own_fingerprints = storage.load_own_fingerprints(auth)?;
        let proof_store = storage.load_proofs(auth)?;
        let active_gossip = storage.load_active_gossip(auth)?;
        let seal_record = storage.load_seal(auth)?;

        // Security check to ensure that the decrypted identity
        // matches the profile data.
        if profile.user_id != identity.user_id {
            return Err(StorageError::AuthenticationFailed.into());
        }

        let loaded_generation = storage.read_generation()?;

        let mut wallet = Wallet {
            profile,
            voucher_store,
            bundle_meta_store,
            known_fingerprints,
            own_fingerprints,
            proof_store,
            active_gossip,
            routing_memory: crate::wallet::routing_memory::RoutingMemoryStore::default(),
            local_instance_id,
            pending_events: Vec::new(),
            loaded_generation,
        };

        // --- EXPIRATION SWEEP ---
        // After deserialization, but before returning: Check all vouchers
        // for expiration and generate VoucherExpired events.
        // SECURITY (AUDIT-00-WILDCARD-12): use `Voucher::is_expired` uniformly
        // so unparseable or expired vouchers are consistently marked/handled
        // (fail-closed). Previously `is_expired` treated unparseable as expired
        // while the load sweep left it Active, yielding never-expiring vouchers.
        let now = chrono::Utc::now();
        let now_str = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);

        // Sanity-check system time against existing seal to prevent clock drift from
        // irreversibly invalidating active vouchers.
        let mut skip_expiration_sweep = false;
        if let Some(record) = &seal_record {
            if let Ok(seal_dt) =
                chrono::DateTime::parse_from_rfc3339(&record.seal.payload.timestamp)
            {
                let seal_utc = seal_dt.with_timezone(&chrono::Utc);
                let thirty_days = chrono::Duration::days(30);
                if now < seal_utc || now > seal_utc + thirty_days {
                    log::warn!(
                        "System clock drift detected; skipping voucher expiration sweep to prevent irreversible voucher invalidation (seal ts: {}, current ts: {})",
                        record.seal.payload.timestamp,
                        now_str
                    );
                    skip_expiration_sweep = true;
                }
            }
        }

        if !skip_expiration_sweep {
            let expired_local_ids: Vec<(
                String,
                String,
                crate::models::wallet_event::EventBffData,
            )> = {
                let mut expired = Vec::new();
                for instance in wallet.voucher_store.vouchers.values() {
                    if matches!(
                        instance.status,
                        VoucherStatus::Active | VoucherStatus::Incomplete { .. }
                    ) && instance.voucher.is_expired(Some(&now_str))
                    {
                        let bff_data = crate::models::wallet_event::EventBffData {
                            display_currency: crate::wallet::format_bff_name(
                                instance
                                    .voucher
                                    .nominal_value
                                    .abbreviation
                                    .as_deref()
                                    .unwrap_or(&instance.voucher.nominal_value.unit),
                                instance.voucher.non_redeemable_test_voucher,
                            ),
                            amount: instance.voucher.nominal_value.amount.clone(),
                            is_test_voucher: instance.voucher.non_redeemable_test_voucher,
                            counterparty_id: None,
                            counterparty_name: None,
                        };
                        expired.push((
                            instance.local_instance_id.clone(),
                            instance.voucher.voucher_id.clone(),
                            bff_data,
                        ));
                    }
                }
                expired
            };

            for (local_id, voucher_id, bff_data) in expired_local_ids {
                if let Some(instance) = wallet.voucher_store.vouchers.get_mut(&local_id) {
                    instance.status = VoucherStatus::Expired;
                }
                wallet.emit_event(
                    crate::models::wallet_event::WalletEventType::VoucherExpired,
                    &local_id,
                    &voucher_id,
                    bff_data,
                );
            }
        }
        // --- END EXPIRATION SWEEP ---

        // --- ROUTING MEMORY MAINTENANCE ---
        // Prune expired/decayed entries.
        wallet.routing_memory.decay_all(now);
        // --- END ROUTING MEMORY MAINTENANCE ---

        // --- PROTOCOL-EPOCH SWEEP (WH3-00-901) ---
        // DESIGN DECISION (documented per design-intent triage): instances
        // whose chain fails the CURRENT protocol's transaction authentication
        // (V3 t_id preimage + HMC_TX_AUTH_V3 digest — every pre-V3 legacy
        // chain fails here) are marked distinctly NON-SPENDABLE
        // (`Incomplete` + reason) instead of hard-failing the whole load.
        // Rationale: this is offline cash — bricking the entire wallet login
        // because ONE voucher was written by a legacy client would strand all
        // other funds (worst possible outcome for the offline-first model).
        // Leaving them `Active` is equally forbidden: every spend attempt
        // fails with generic validation noise while the UI reports spendable
        // value (permanent silent stranding, K1 paradox). The explicit
        // status marker keeps the affected funds visible/forensic-addressable
        // and tells the user exactly why they cannot spend them.
        //
        // Note: `verify_transaction_integrity_and_signature` short-circuits
        // Ok under the test-utils signature bypass, mirroring production
        // semantics for test setups.
        for instance in wallet.voucher_store.vouchers.values_mut() {
            if !matches!(instance.status, VoucherStatus::Active) {
                continue;
            }
            let layer2_voucher_id =
                crate::services::l2_gateway::extract_layer2_voucher_id(&instance.voucher)
                    .unwrap_or_default();
            let chain_broken = instance.voucher.transactions.iter().any(|tx| {
                crate::services::voucher_validation::verify_transaction_integrity_and_signature(
                    tx,
                    &layer2_voucher_id,
                )
                .is_err()
            });
            if chain_broken {
                log::warn!(
                    "Wallet::load: voucher '{}' carries a transaction that fails \
                     current protocol authentication (legacy pre-V3 chain); marking \
                     it non-spendable instead of leaving it silently stranded as Active.",
                    instance.local_instance_id
                );
                instance.status = VoucherStatus::Incomplete {
                    reasons: vec![ValidationFailureReason::BusinessRule {
                        message: "Protocol epoch mismatch: this voucher chain was \
                                  created by a legacy (< V3) client and fails current \
                                  transaction authentication. The funds are not lost, \
                                  but this client version cannot spend them."
                            .to_string(),
                    }],
                };
            }
        }
        // --- END PROTOCOL-EPOCH SWEEP ---

        wallet.rebuild_derived_stores()?;
        Ok((wallet, identity))
    }

    /// Writes wallet containers and advances their optimistic concurrency token.
    ///
    /// This low-level facade delegates to `FileStorage::commit_wallet_atomic`.
    /// It does not include seal/integrity updates or provide crash atomicity by
    /// itself. AppService's full mutation orchestrator provides the surrounding
    /// authenticated undo transaction and durable commit acknowledgment.
    pub fn save(
        &mut self,
        storage: &mut FileStorage,
        identity: &UserIdentity,
        auth: &AuthMethod,
    ) -> Result<(), StorageError> {
        storage.commit_wallet_atomic(self, identity, auth)
    }

    /// Resets the password for a wallet in a `Storage` backend.
    pub fn reset_password(
        storage: &mut FileStorage,
        identity: &UserIdentity,
        new_password: &str,
    ) -> Result<(), StorageError> {
        storage.reset_password(identity, new_password)
    }

    /// Creates a brand-new voucher and adds it directly to the wallet.
    ///
    /// This method orchestrates the creation of a new voucher based on
    /// a standard, signs it with the creator's identity, and stores
    /// it immediately in the `VoucherStore` with `Active` status.
    ///
    /// # Arguments
    /// * `identity` - The identity of the creator, containing the signing key.
    /// * `verified_standard` - The rules and templates of the voucher standard.
    /// * `standard_hash` - The hash of the standard.
    /// * `data` - Specific data for the new voucher (e.g. amount).
    ///
    /// # Returns
    /// A `Result` containing the fully created `Voucher` on success.
    pub fn create_new_voucher(
        &mut self,
        identity: &UserIdentity,
        // The signature is expanded to preserve the verified data
        verified_standard: &VoucherStandardDefinition,
        standard_hash: &str,
        data: NewVoucherData,
    ) -> Result<crate::models::voucher::Voucher, VoucherCoreError> {
        let new_voucher = crate::models::voucher::Voucher::create(
            identity,
            verified_standard,
            standard_hash,
            data,
        )?;

        // CORRECT STATE MANAGEMENT LOGIC:
        // 1. Calculate the correct local ID based on the `init` transaction.
        let local_id = Self::calculate_local_instance_id(&new_voucher, &identity.user_id)?;

        // 2. Determine the initial status through immediate validation.
        let initial_status = match voucher_validation::validate_voucher_against_standard(
            &new_voucher,
            verified_standard,
        ) {
            Ok(_) => VoucherStatus::Active,

            // Case 1: Missing signatures (Incomplete)
            Err(VoucherCoreError::Validation(
                ref validation_err @ ValidationError::FieldValueCountOutOfBounds {
                    ref path,
                    ref field,
                    ..
                },
            )) if path == "signatures" && (field == "role" || field == "details.gender") => {
                VoucherStatus::Incomplete {
                    reasons: vec![ValidationFailureReason::RequiredSignatureMissing {
                        role_description: validation_err.to_string(),
                    }],
                }
            }
            Err(VoucherCoreError::Validation(
                ref validation_err @ ValidationError::MissingRequiredSignature { .. },
            )) => VoucherStatus::Incomplete {
                reasons: vec![ValidationFailureReason::RequiredSignatureMissing {
                    role_description: validation_err.to_string(),
                }],
            },

            // Case 2: Business rules violated (Incomplete)
            Err(VoucherCoreError::Validation(ValidationError::BusinessRuleViolated(msg))) => {
                VoucherStatus::Incomplete {
                    reasons: vec![ValidationFailureReason::BusinessRule { message: msg }],
                }
            }
            // Any other validation error during creation is a fatal error.
            Err(e) => return Err(e),
        };

        // The genesis author signs a separate L2 output descriptor. Genesis
        // remains solely a Root Anchor; the L1 voucher and SST stay byte-stable.
        let nonce = crate::services::crypto::decode_bs58_fixed::<16>(
            &new_voucher.voucher_nonce,
            "voucher_nonce",
        )?;
        let prefix = crate::services::crypto::get_prefix_from_user_id(&identity.user_id);
        let (key, _) = crate::services::crypto::derive_ephemeral_key_pair(
            &identity.signing_key,
            &nonce,
            "genesis",
            prefix,
        )?;
        let proof = crate::services::l2_causality::create_output_proof(&new_voucher, &key)?;
        let init_t_id = new_voucher.transactions[0].t_id.clone();
        self.profile
            .l2_causal_outputs
            .insert(init_t_id.clone(), proof);

        if let Some(anchor_id) = new_voucher.layer2_anchor {
            let anchor_hex = hex::encode(anchor_id);
            if let (Some(nonce_hex), Some(manifest)) = (
                self.profile.l2_anchor_nonces.get(&anchor_hex),
                self.profile.l2_anchor_manifests.get(&anchor_hex),
            ) {
                if let Ok(nonce_bytes) = hex::decode(nonce_hex) {
                    let mig_sk = crate::services::l2_gateway::derive_anchor_mig_signing_key(
                        identity,
                        &nonce_bytes,
                    )?;
                    if mig_sk.verifying_key().to_bytes() == manifest.authority.creator_mig_pub {
                        let ds_tag = crate::services::crypto::decode_bs58_fixed::<32>(
                            &init_t_id,
                            "init.t_id",
                        )?;
                        let root_slot = humoco_proto::derive_slot(&anchor_id, &ds_tag);
                        let gen_pub = crate::services::crypto::decode_bs58_fixed::<32>(
                            new_voucher.transactions[0]
                                .sender_ephemeral_pub
                                .as_deref()
                                .unwrap_or(""),
                            "init.sender_ephemeral_pub",
                        )?;
                        let root_sig = crate::services::l2_gateway::sign_root_mig_auth(
                            &mig_sk, &anchor_id, &root_slot, &gen_pub,
                        );
                        self.profile
                            .l2_root_mig_sigs
                            .insert(init_t_id, hex::encode(root_sig));
                    }
                }
            }
        }

        // 3. Add the instance with the correct ID and status.
        self.add_voucher_instance(local_id.clone(), new_voucher.clone(), initial_status);

        // 4. Generate event for the UI history.
        let bff_data = crate::models::wallet_event::EventBffData {
            display_currency: crate::wallet::format_bff_name(
                new_voucher
                    .nominal_value
                    .abbreviation
                    .as_deref()
                    .unwrap_or(&new_voucher.nominal_value.unit),
                new_voucher.non_redeemable_test_voucher,
            ),
            amount: new_voucher.nominal_value.amount.clone(),
            is_test_voucher: new_voucher.non_redeemable_test_voucher,
            counterparty_id: None,
            counterparty_name: None,
        };
        self.emit_event(
            crate::models::wallet_event::WalletEventType::VoucherCreated,
            &local_id,
            &new_voucher.voucher_id,
            bff_data,
        );

        // 5. IMPORTANT: Rebuild the derived stores (fingerprints, metadata).
        self.rebuild_derived_stores()?;

        Ok(new_voucher)
    }

    /// Pure in-memory device handover: increments epoch and binds to `self.local_instance_id`.
    ///
    /// **Decoupled:** This method mutates only in-memory state and takes no
    /// `&mut FileStorage`. Persistence (loading the old seal and saving the new
    /// `LocalSealRecord`) is owned by the caller / `FileStorage`.
    pub fn force_device_handover(
        &self,
        identity: &UserIdentity,
        old_seal: Option<&crate::models::seal::WalletSeal>,
    ) -> Result<crate::models::seal::WalletSeal, VoucherCoreError> {
        let merkle_root =
            crate::models::seal::calculate_voucher_merkle_root(&self.voucher_store.vouchers);
        let own_fp_hash = {
            let canonical = crate::services::utils::to_canonical_json(&self.own_fingerprints)?;
            crate::services::crypto::get_hash(canonical.as_bytes())
        };
        let next_epoch = old_seal.map_or(1, |s| (s.payload.epoch as u64) + 1);
        let next_nonce = 0;
        let comp_hash =
            crate::storage::seal_service::SealService::calculate_comprehensive_state_hash(
                next_epoch,
                next_nonce,
                &merkle_root,
                &own_fp_hash,
            );

        WalletSeal::recover_epoch(
            old_seal,
            &identity.user_id,
            identity,
            &comp_hash,
            &self.local_instance_id,
        )
    }

    /// Deletes an incomplete voucher from the wallet.
    ///
    /// This operation is only permitted if:
    /// - The voucher exists in `voucher_store.vouchers`.
    /// - The voucher status is `VoucherStatus::Incomplete`.
    /// - Only the `init` transaction exists (`transactions.len() == 1`).
    /// - The requesting `user_id` matches the voucher creator ID.
    pub fn delete_incomplete_voucher(
        &mut self,
        local_instance_id: &str,
        user_id: &str,
    ) -> Result<(), VoucherCoreError> {
        let instance = match self.voucher_store.vouchers.get(local_instance_id) {
            Some(inst) => inst,
            None => {
                return Err(VoucherCoreError::Validation(
                    ValidationError::InvalidTransaction(
                        "Cannot delete active, circulating, or foreign voucher".into(),
                    ),
                ));
            }
        };

        let is_incomplete = matches!(instance.status, VoucherStatus::Incomplete { .. });
        let has_single_init = instance.voucher.transactions.len() == 1
            && instance
                .voucher
                .transactions
                .first()
                .is_some_and(|tx| tx.t_type == "init");
        let is_creator = instance.voucher.creator_profile.id.as_deref() == Some(user_id);

        if !is_incomplete || !has_single_init || !is_creator {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction(
                    "Cannot delete active, circulating, or foreign voucher".into(),
                ),
            ));
        }

        self.voucher_store.vouchers.remove(local_instance_id);
        self.scan_and_rebuild_fingerprints()?;
        Ok(())
    }
}
