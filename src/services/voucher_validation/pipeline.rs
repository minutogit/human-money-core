//! # src/services/voucher_validation/pipeline.rs
//!
//! Centralized standard caching and linear validation pipeline for incoming bundles.
//!
//! **`StandardRegistry`** — pure lookup structure / cache for verified standards per call/batch.
//! **`ValidationPipeline`** — executes the 4 audited checks in strict linearized order on an
//! already-decrypted `TransactionBundle`, reusing the result of `open_and_verify_bundle`
//! and avoiding repeated TOML deserialization and repeated signature verifications of the
//! same standard.
//!
//! ## Audited order
//! 1. Standard-Definition & Nominalwerte (`ValidationError::*` — identity, hash, nominal, duration, rules, signatures)
//! 2. Zeitgrenzen & Epoch-Zonen (`verify_not_far_in_future` / Epoch-Zone)
//! 3. Privacy-Modus & Empfänger-Identität (`validate_privacy_mode` + `verify_incoming_voucher_security` recipient/privacy-guard checks)
//! 4. SST-Witness & Shard-Struktur (`verify_sst_witness` & `validate_shard_structure`)

use std::collections::{HashMap, HashSet};

use crate::error::{StandardDefinitionError, ValidationError, VoucherCoreError};
use crate::models::profile::{TransactionBundle, UserIdentity};
use crate::models::voucher::ANONYMOUS_ID;
use crate::models::voucher_standard_definition::VoucherStandardDefinition;
use crate::services::crypto::decrypt_recipient_payload;
use crate::services::utils::verify_not_far_in_future;

// ---------------------------------------------------------------------------
// StandardRegistry
// ---------------------------------------------------------------------------

/// Pure lookup/cache for verified standards per call or batch.
///
/// Constructed **once** per incoming bundle from the caller-supplied
/// `HashMap<uuid, toml>` via [`StandardRegistry::from_toml_map`] — each TOML
/// is deserialized and its issuer signature verified **exactly once** per
/// distinct `uuid` in the batch. Subsequent per-voucher lookups reuse the
/// cached `VoucherStandardDefinition` without re-parsing or re-verifying.
///
/// For call sites that already hold verified definitions (e.g.
/// `Wallet::process_encrypted_transaction_bundle`'s
/// `HashMap<String, VoucherStandardDefinition>`), use
/// [`StandardRegistry::from_verified_map`] / [`StandardRegistry::from_verified_ref`]
/// which wraps the map without re-verification.
#[derive(Debug, Clone, Default)]
pub struct StandardRegistry {
    verified: HashMap<String, VoucherStandardDefinition>,
    verified_on_ingest: bool,
}

impl StandardRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self {
            verified: HashMap::new(),
            verified_on_ingest: false,
        }
    }

    /// Builds a registry from a `uuid -> TOML` map, parsing and verifying each
    /// standard **once**.
    ///
    /// Duplicate `uuid` keys are naturally deduplicated by the `HashMap`.
    pub fn from_toml_map(toml_map: &HashMap<String, String>) -> Result<Self, VoucherCoreError> {
        let mut verified = HashMap::with_capacity(toml_map.len());
        for (uuid, toml_str) in toml_map {
            let (def, _) = VoucherStandardDefinition::from_toml(toml_str)?;
            if def.immutable.identity.uuid != *uuid {
                return Err(ValidationError::StandardUuidMismatch {
                    expected: uuid.clone(),
                    found: def.immutable.identity.uuid.clone(),
                }
                .into());
            }
            verified.insert(uuid.clone(), def);
        }
        Ok(Self {
            verified,
            verified_on_ingest: true,
        })
    }

    /// Wraps an already-verified map (cloned) without re-parsing; usage-time
    /// signature and invariant verification is still enforced once per used UUID.
    pub fn from_verified_map(map: HashMap<String, VoucherStandardDefinition>) -> Self {
        Self {
            verified: map,
            verified_on_ingest: false,
        }
    }

    /// Wraps a reference to an already-verified map (cloned) without re-parsing;
    /// usage-time signature and invariant verification is still enforced once per used UUID.
    pub fn from_verified_ref(map: &HashMap<String, VoucherStandardDefinition>) -> Self {
        Self {
            verified: map.clone(),
            verified_on_ingest: false,
        }
    }

    /// Returns the verified definition for `uuid`, if present.
    pub fn get(&self, uuid: &str) -> Option<&VoucherStandardDefinition> {
        self.verified.get(uuid)
    }

    /// Inserts a definition and marks the registry for usage-time verification.
    pub fn insert(&mut self, uuid: String, def: VoucherStandardDefinition) {
        self.verified.insert(uuid, def);
        self.verified_on_ingest = false;
    }

    /// Number of cached standards.
    pub fn len(&self) -> usize {
        self.verified.len()
    }

    /// True if no standards are cached.
    pub fn is_empty(&self) -> bool {
        self.verified.is_empty()
    }

    /// Iterates over cached entries.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &VoucherStandardDefinition)> {
        self.verified.iter()
    }
}

// ---------------------------------------------------------------------------
// ValidationPipeline
// ---------------------------------------------------------------------------

/// Linear validation pipeline for incoming bundles.
///
/// All four checks are executed in the exact audited order on the **already
/// decrypted** `TransactionBundle` (result of `open_and_verify_bundle` is
/// reused, no second decryption).
pub struct ValidationPipeline;

impl ValidationPipeline {
    /// Validates an incoming `TransactionBundle` against the cached registry
    /// and the recipient identity, in the exact 4-step audited order.
    ///
    /// * `bundle` — already decrypted and container/bundle-signature-verified
    ///               `TransactionBundle` (reuse `open_and_verify_bundle` result).
    /// * `identity` — recipient identity (own `user_id` + `signing_key` for
    ///                privacy-guard decryption).
    /// * `registry` — verified standards cache (avoids repeated TOML parsing
    ///                and repeated issuer-signature verification per `uuid`).
    /// * `epoch_start_time` / `epoch` / `force_accept` — epoch-zone parameters;
    ///                when `epoch_start_time` is `None` or `epoch == 0` the
    ///                epoch-zone sub-check is skipped. `force_accept`
    ///                corresponds to the `force_accept_tolerance_bundle` flag
    ///                (zones 1/2 become soft-overrideable, zone 3 stays hard).
    pub fn validate_incoming_bundle(
        bundle: &TransactionBundle,
        identity: &UserIdentity,
        registry: &StandardRegistry,
        epoch_start_time: Option<&str>,
        epoch: u32,
        force_accept: bool,
    ) -> Result<(), VoucherCoreError> {
        Self::step1_standard_and_nominal(bundle, registry)?;
        Self::step2_time_and_epoch(bundle, epoch_start_time, epoch, force_accept)?;
        let decrypted_payloads = Self::step3_privacy_and_recipient(bundle, identity, registry)?;
        Self::step4_sst_witness_and_shard(bundle, &decrypted_payloads)?;
        Ok(())
    }

    /// Step 1: Standard-Definition & Nominalwerte.
    ///
    /// Checks per voucher:
    /// - standard existence & `StandardNotFound`
    /// - `StandardUuidMismatch` / `StandardHashMismatch` (signature is trusted
    ///   via `registry` — no per-voucher re-verification)
    /// - nominal unit, voucher hash, anti-spoofing, date order, validity
    ///   duration, transaction types, custom CEL rules, and additional
    ///   signatures (all `ValidationError::*`).
    fn step1_standard_and_nominal(
        bundle: &TransactionBundle,
        registry: &StandardRegistry,
    ) -> Result<(), VoucherCoreError> {
        let mut verified_uuids: HashSet<&str> = HashSet::new();
        for voucher in &bundle.vouchers {
            let uuid = &voucher.voucher_standard.uuid;
            let std = registry.get(uuid).ok_or_else(|| {
                crate::Error::Wallet(crate::error::WalletError::StandardNotFound {
                    uuid: uuid.clone(),
                })
            })?;

            if !registry.verified_on_ingest && verified_uuids.insert(uuid.as_str()) {
                std.validate_invariants()?;
                if !std.verify_signature()? {
                    return Err(VoucherCoreError::Standard(
                        StandardDefinitionError::InvalidSignature,
                    ));
                }
            }

            // Standard identity (signature verified on ingest or once per UUID above)
            if voucher.voucher_standard.uuid != std.immutable.identity.uuid {
                return Err(ValidationError::StandardUuidMismatch {
                    expected: std.immutable.identity.uuid.clone(),
                    found: voucher.voucher_standard.uuid.clone(),
                }
                .into());
            }
            let expected_hash = std.compute_logic_hash()?;
            if voucher.voucher_standard.standard_definition_hash != expected_hash {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::StandardHashMismatch,
                ));
            }

            // Deduplicated common structural checks (Nominal, Hash, Anti-Spoofing,
            // Date Logic, Validity Duration, Transaction Types, Rules,
            // Signatures, Privacy Mode, Transactions) — shared kernel with
            // `validate_voucher_against_standard`.
            crate::services::voucher_validation::validate_voucher_structure(voucher, std)?;
        }
        Ok(())
    }

    /// Step 2: Zeitgrenzen & Epoch-Zonen.
    ///
    /// - `verify_not_far_in_future` for the bundle's max transaction time
    ///   (last `t_time` across vouchers) and for every additional signature.
    /// - Epoch-Zone on `bundle_max_dt < epoch_start_time` with 15 min / 24 h /
    ///   28 d thresholds (hard vs. soft).
    fn step2_time_and_epoch(
        bundle: &TransactionBundle,
        epoch_start_time: Option<&str>,
        epoch: u32,
        force_accept: bool,
    ) -> Result<(), VoucherCoreError> {
        // Per-voucher future check (no bundle_max shortcut — see AUDIT-00-WILDCARD-21)
        for voucher in &bundle.vouchers {
            if let Some(last_tx) = voucher.transactions.last() {
                verify_not_far_in_future(&last_tx.t_time, "Transaction", &last_tx.t_id)?;
            }
            for sig in &voucher.signatures {
                verify_not_far_in_future(&sig.signature_time, "Signature", &sig.signature_id)?;
            }
        }

        // Epoch-Zone (only when wallet has a non-genesis epoch)
        // SECURITY (AUDIT-00-WILDCARD-21/23): fail-closed on malformed
        // epoch_start_time — previously `if let Ok` silently disabled zone
        // enforcement, allowing pre-epoch replays.
        if let Some(epoch_start) = epoch_start_time {
            if epoch > 0 {
                let epoch_dt = chrono::DateTime::parse_from_rfc3339(epoch_start)
                    .map(|dt| dt.with_timezone(&chrono::Utc))
                    .map_err(|e| {
                        crate::Error::Wallet(crate::error::WalletError::InvalidTimestamp {
                            reason: format!("Malformed epoch_start_time '{}': {}", epoch_start, e),
                        })
                    })?;

                for voucher in &bundle.vouchers {
                    if let Some(last_tx) = voucher.transactions.last() {
                        let tx_dt = chrono::DateTime::parse_from_rfc3339(&last_tx.t_time)
                            .map(|dt| dt.with_timezone(&chrono::Utc))
                            .map_err(|e| {
                                crate::Error::Wallet(crate::error::WalletError::InvalidTimestamp {
                                    reason: format!("Failed to parse transaction time: {}", e),
                                })
                            })?;
                        if tx_dt < epoch_dt {
                            let delta = epoch_dt - tx_dt;
                            const ZONE_1_LIMIT_MINUTES: i64 = 15;
                            const ZONE_2_LIMIT_HOURS: i64 = 24;
                            const ZONE_3_LIMIT_DAYS: i64 = 28;

                            if delta > chrono::Duration::days(ZONE_3_LIMIT_DAYS) {
                                return Err(crate::Error::BundlePredatesCurrentEpoch);
                            } else if delta > chrono::Duration::hours(ZONE_2_LIMIT_HOURS) {
                                if !force_accept {
                                    return Err(
                                        crate::Error::BundleInExtendedRecoveryToleranceZone,
                                    );
                                }
                            } else if delta > chrono::Duration::minutes(ZONE_1_LIMIT_MINUTES)
                                && !force_accept
                            {
                                return Err(crate::Error::BundleInRecoveryToleranceZone);
                            }
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Step 3: Empfänger-Identität, Privacy-Guard & Role/Consolidation Gates.
    ///
    /// - Recipient match (including `ANONYMOUS_ID` with mandatory successful
    ///   privacy-guard decryption — decrypted once with zeroization).
    /// - R5 fail-closed: `trap_data` without `privacy_guard` is rejected.
    /// - Privacy-guard strict decryption, `sender_permanent_did` binding &
    ///   mandatory `receiver_ephemeral_pub_hash` stealth key seed verification.
    /// - `claim`, `redeem`, creator-consolidation/expired-issuance &
    ///   issuer-recirculation checks for both transparent and anonymous hops.
    fn step3_privacy_and_recipient(
        bundle: &TransactionBundle,
        identity: &UserIdentity,
        registry: &StandardRegistry,
    ) -> Result<Vec<Option<crate::models::voucher::RecipientPayload>>, VoucherCoreError> {
        let mut payloads = Vec::with_capacity(bundle.vouchers.len());
        for voucher in &bundle.vouchers {
            let std = registry
                .get(&voucher.voucher_standard.uuid)
                .ok_or_else(|| {
                    crate::Error::Wallet(crate::error::WalletError::StandardNotFound {
                        uuid: voucher.voucher_standard.uuid.clone(),
                    })
                })?;

            let last_tx = voucher.transactions.last().ok_or_else(|| {
                VoucherCoreError::Validation(ValidationError::ReceivedVoucherHasNoTransactions)
            })?;

            let own_user_id = &identity.user_id;

            if last_tx.recipient_id != *own_user_id && last_tx.recipient_id != ANONYMOUS_ID {
                return Err(VoucherCoreError::BundleRecipientMismatch {
                    expected: own_user_id.clone(),
                    found: last_tx.recipient_id.clone(),
                });
            }

            let decoded_payload = if let Some(guard_base64) = &last_tx.privacy_guard {
                let decrypted_payload_bytes = match decrypt_recipient_payload(
                    guard_base64,
                    &identity.signing_key,
                    &identity.user_id,
                ) {
                    Ok(bytes) => zeroize::Zeroizing::new(bytes),
                    Err(e) => {
                        if last_tx.recipient_id == ANONYMOUS_ID {
                            return Err(VoucherCoreError::BundleRecipientMismatch {
                                expected: own_user_id.clone(),
                                found: "anonymous_but_payload_decryption_failed".to_string(),
                            });
                        }
                        return Err(VoucherCoreError::Validation(
                            ValidationError::PrivacyGuardDecryptionFailed(format!(
                                "Decryption failed: {}",
                                e
                            )),
                        ));
                    }
                };

                let payload = serde_json::from_slice::<crate::models::voucher::RecipientPayload>(
                    &decrypted_payload_bytes,
                )
                .map_err(|e| {
                    VoucherCoreError::Validation(ValidationError::PrivacyGuardDecryptionFailed(
                        format!("JSON parsing failed: {}", e),
                    ))
                })?;

                // Must precede receiver_ephemeral_pub_hash check (`privacy_traceability` test)
                if payload.sender_permanent_did != bundle.sender_id {
                    return Err(ValidationError::MismatchedPrivacySenderId {
                        declared: payload.sender_permanent_did,
                        actual: bundle.sender_id.clone(),
                    }
                    .into());
                }

                #[cfg(feature = "test-utils")]
                let bypass_missing_anchor = crate::is_signature_bypass_active();
                #[cfg(not(feature = "test-utils"))]
                let bypass_missing_anchor = false;

                if let Some(expected_recv_hash) = last_tx.receiver_ephemeral_pub_hash.as_deref() {
                    let seed_arr = crate::services::crypto::decode_bs58_fixed::<32>(
                        &payload.next_key_seed,
                        "next_key_seed",
                    )?;
                    let mut matched = false;
                    if let Ok((_, p_eph, _)) = crate::services::crypto::derive_stealth_secret_key(
                        &identity.signing_key,
                        &seed_arr,
                    ) {
                        let candidate_hash =
                            crate::services::crypto::get_hash(p_eph.compress().as_bytes());
                        if candidate_hash == expected_recv_hash {
                            matched = true;
                        }
                    }
                    if !matched {
                        return Err(VoucherCoreError::Validation(
                            ValidationError::SecurityViolation(
                                "Decrypted recipient key seed does not match receiver_ephemeral_pub_hash"
                                    .to_string(),
                            ),
                        ));
                    }
                } else if !bypass_missing_anchor {
                    return Err(VoucherCoreError::Validation(
                        ValidationError::SecurityViolation(
                            "Missing receiver_ephemeral_pub_hash for encrypted privacy_guard handover"
                                .to_string(),
                        ),
                    ));
                }

                Some(payload)
            } else {
                if last_tx.recipient_id == ANONYMOUS_ID {
                    return Err(VoucherCoreError::BundleRecipientMismatch {
                        expected: own_user_id.clone(),
                        found: "anonymous_but_payload_decryption_failed".to_string(),
                    });
                }
                // R5: trap without guard is fail-closed
                if last_tx.trap_data.is_some() {
                    return Err(VoucherCoreError::Validation(
                        ValidationError::TrapWithoutPrivacyGuard,
                    ));
                }
                None
            };

            if last_tx.t_type == "claim" && !voucher.is_guarantor_user_id(own_user_id) {
                return Err(ValidationError::InvalidClaimRecipient {
                    recipient: own_user_id.clone(),
                }
                .into());
            }

            if last_tx.t_type == "redeem" && !voucher.is_to_creator(own_user_id) {
                return Err(ValidationError::InvalidRedeemRecipient {
                    recipient: own_user_id.clone(),
                    creator: voucher.creator_profile.id.clone().unwrap_or_default(),
                }
                .into());
            }

            let last_tx_idx = voucher.transactions.len() - 1;
            if last_tx.t_type == "transfer" && voucher.is_to_creator(own_user_id) {
                if last_tx_idx >= crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD {
                    return Err(ValidationError::RedeemRequiredInConsolidationZone {
                        depth: last_tx_idx,
                        threshold: crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD,
                    }
                    .into());
                }
                let min_duration_str = &std.immutable.issuance.issuance_minimum_validity_duration;
                if !min_duration_str.is_empty() {
                    let tx_time_dt =
                        crate::services::voucher_validation::chain::parse_rfc3339_instant(
                            &last_tx.t_time,
                            "Transaction",
                            &last_tx.t_id,
                        )?
                        .with_timezone(&chrono::Utc);
                    let min_required_dt =
                        crate::services::utils::add_iso8601_duration(tx_time_dt, min_duration_str)?;
                    let valid_until_dt = chrono::DateTime::parse_from_rfc3339(&voucher.valid_until)
                        .map_err(|_| ValidationError::InvalidDateLogic {
                            creation: voucher.creation_date.clone(),
                            valid_until: voucher.valid_until.clone(),
                        })?
                        .with_timezone(&chrono::Utc);
                    if valid_until_dt < min_required_dt {
                        return Err(ValidationError::RedeemRequiredForExpiredIssuance {
                            valid_until: voucher.valid_until.clone(),
                            min_required: min_required_dt.to_rfc3339(),
                        }
                        .into());
                    }
                }
            }

            if last_tx_idx >= crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD
                && voucher.is_to_creator(&bundle.sender_id)
            {
                return Err(ValidationError::IssuerRecirculationForbidden {
                    depth: last_tx_idx,
                    threshold: crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD,
                }
                .into());
            }

            payloads.push(decoded_payload);
        }
        Ok(payloads)
    }

    /// Step 4: SST-Witness Verification.
    ///
    /// Reuses the `RecipientPayload` decrypted in Step 3 (`verify_transactions`
    /// and `validate_shard_structure` already ran inside Step 1 via
    /// `validate_voucher_structure`).
    fn step4_sst_witness_and_shard(
        bundle: &TransactionBundle,
        decrypted_payloads: &[Option<crate::models::voucher::RecipientPayload>],
    ) -> Result<(), VoucherCoreError> {
        for (voucher, maybe_payload) in bundle.vouchers.iter().zip(decrypted_payloads.iter()) {
            // SST witness verification for the handover (last transaction)
            if let Some(last_tx) = voucher.transactions.last() {
                if let Some(trap) = &last_tx.trap_data {
                    if let Some(payload) = maybe_payload {
                        // Witness completeness gate
                        let missing_witness = || ValidationError::IncompleteSstWitness;
                        let witness = crate::services::trap_manager::TrapWitness {
                            r_sig: payload.trap_r_sig.clone().ok_or_else(missing_witness)?,
                            s_sig: payload.trap_s_sig.clone().ok_or_else(missing_witness)?,
                            m_r: payload.trap_m_r.clone().ok_or_else(missing_witness)?,
                            m_s: payload.trap_m_s.clone().ok_or_else(missing_witness)?,
                            input_seed: payload
                                .input_key_seed
                                .clone()
                                .ok_or_else(missing_witness)?,
                            k_trap: payload.trap_k_point.clone().ok_or_else(missing_witness)?,
                            dleq_c: payload.dleq_c.clone().ok_or_else(missing_witness)?,
                            dleq_s: payload.dleq_s.clone().ok_or_else(missing_witness)?,
                        };
                        let eph_pub_bytes = match crate::services::crypto::decode_bs58_fixed::<32>(
                            last_tx
                                .sender_ephemeral_pub
                                .as_deref()
                                .ok_or_else(|| ValidationError::MissingSenderEphemeralPubForSst)?,
                            "sender_ephemeral_pub",
                        ) {
                            Ok(arr) => arr,
                            Err(e) => {
                                let msg = e.to_string();
                                if msg.contains("must be 32 bytes")
                                    || msg.contains("exceeds maximum")
                                {
                                    return Err(
                                        ValidationError::SenderEphemeralPubWrongLength.into()
                                    );
                                } else {
                                    return Err(
                                        ValidationError::InvalidSenderEphemeralPubEncoding.into()
                                    );
                                }
                            }
                        };

                        crate::services::trap_manager::verify_sst_witness(
                            &witness,
                            trap,
                            &payload.sender_permanent_did,
                            &trap.ds_tag,
                            &eph_pub_bytes,
                            &last_tx.t_id,
                            &crate::services::l2_gateway::privacy_guard_commitment(
                                last_tx.privacy_guard.as_deref(),
                            ),
                        )
                        .map_err(|e| {
                            ValidationError::SstWitnessVerificationFailed {
                                reason: e.to_string(),
                            }
                        })?;
                    }
                }
            }
        }
        Ok(())
    }
}
