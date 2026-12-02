//! # src/wallet/queries.rs
//!
//! Contains the implementation of `Wallet` methods that serve as "view-models".
//! They prepare data for display in client applications.

use super::types::format_bff_name;
use super::{AggregatedBalance, AssetClass, VoucherDetails, VoucherSummary, Wallet};
use crate::archive::FileVoucherArchive;
use crate::error::VoucherCoreError;
use crate::models::voucher::{Transaction, Voucher};
use crate::services::jws_profile_service::export_profile_as_jws;
use crate::wallet::instance::VoucherStatus;
use rust_decimal::Decimal;
use rust_decimal::prelude::Zero;
use std::collections::HashMap;
use std::str::FromStr;

/// View-model / convenience functions for client applications.
impl Wallet {
    /// Returns a list of summaries of all vouchers in the wallet.
    ///
    /// This method is ideal for displaying an overview of all balances in a UI.
    ///
    /// # Returns
    /// A `Vec<VoucherSummary>` containing the key data of each voucher.
    pub fn list_vouchers(
        &self,
        identity: Option<&crate::models::profile::UserIdentity>,
        voucher_standard_uuid_filter: Option<&[String]>,
        status_filter: Option<&[VoucherStatus]>,
        test_filter: Option<bool>,
    ) -> Vec<VoucherSummary> {
        self.voucher_store
            .vouchers
            .iter()
            .filter(|(_, instance)| {
                let uuid_match = match voucher_standard_uuid_filter {
                    // If a list of UUIDs is present and not empty, check if the voucher's UUID is contained.
                    Some(uuids) if !uuids.is_empty() => {
                        uuids.contains(&instance.voucher.voucher_standard.uuid)
                    }
                    // If no list or an empty list is passed, the filter is considered satisfied.
                    _ => true,
                };

                let status_match = match status_filter {
                    // Same logic for the status filter.
                    Some(statuses) if !statuses.is_empty() => statuses.contains(&instance.status),
                    _ => true,
                };

                let test_match = match test_filter {
                    Some(is_test) => instance.voucher.non_redeemable_test_voucher == is_test,
                    None => true,
                };

                uuid_match && status_match && test_match
            })
            .map(|(local_id, instance)| {
                let voucher = &instance.voucher;

                // --- Balance calculation ---
                let current_amount = if matches!(instance.status, VoucherStatus::Archived)
                    || matches!(instance.status, VoucherStatus::Endorsed { .. })
                    || matches!(instance.status, VoucherStatus::Expired)
                    || voucher
                        .transactions
                        .iter()
                        .any(|tx| tx.t_type == "redeem" || tx.t_type == "claim")
                {
                    "0".to_string()
                } else {
                    self.resolve_last_tx_spendable_amount(identity, voucher)
                        .unwrap_or_else(|| "0".to_string())
                };

                VoucherSummary {
                    local_instance_id: local_id.clone(),
                    status: instance.status.clone(),
                    creator_id: voucher.creator_profile.id.clone().unwrap_or_default(),
                    valid_until: voucher.valid_until.clone(),
                    current_amount,
                    unit: voucher
                        .nominal_value
                        .abbreviation
                        .clone()
                        .unwrap_or_default(),
                    raw_standard_name: voucher.voucher_standard.name.clone(),
                    voucher_standard_uuid: voucher.voucher_standard.uuid.clone(),
                    // Count transactions excluding initial "init" transaction.
                    transaction_count: (voucher.transactions.len() as u32).saturating_sub(1),
                    signatures_count: voucher.signatures.len() as u32,
                    // A voucher is considered collateralized if the `collateral` object exists and has a `collateral_type`.
                    has_collateral: voucher.collateral.is_some(),
                    creator_first_name: voucher
                        .creator_profile
                        .first_name
                        .clone()
                        .unwrap_or_default(),
                    creator_last_name: voucher
                        .creator_profile
                        .last_name
                        .clone()
                        .unwrap_or_default(),
                    creator_geo: voucher.creator_profile.geo.clone(),
                    is_test_voucher: voucher.non_redeemable_test_voucher,
                    display_currency: format_bff_name(
                        voucher
                            .nominal_value
                            .abbreviation
                            .as_deref()
                            .unwrap_or(&voucher.nominal_value.unit),
                        voucher.non_redeemable_test_voucher,
                    ),
                    display_standard_name: format_bff_name(
                        &voucher.voucher_standard.name,
                        voucher.non_redeemable_test_voucher,
                    ),
                }
            })
            .collect()
    }

    /// Retrieves a detailed view for a single voucher by its local ID.
    ///
    /// # Arguments
    /// * `local_instance_id` - The local ID of the voucher in the wallet.
    ///
    /// # Returns
    /// A `Result` with `VoucherDetails` on success, or `VoucherCoreError` if
    /// the voucher is not found.
    pub fn get_voucher_details(
        &self,
        local_instance_id: &str,
    ) -> Result<VoucherDetails, VoucherCoreError> {
        // 1. Direct lookup (performance path)
        let instance = if let Some(inst) = self.voucher_store.vouchers.get(local_instance_id) {
            inst
        } else {
            // 2. Fuzzy search (fallback for historical IDs from logs)
            // Iterate over all existing vouchers and check whether the searched ID
            // could be a historical 'local_instance_id' of this voucher.
            self.voucher_store
                .vouchers
                .values()
                .find(|inst| {
                    inst.voucher.transactions.iter().any(|tx| {
                        // Check whether the user participated in this transaction
                        if tx.recipient_id == self.profile.user_id
                            || tx.recipient_id == crate::models::voucher::ANONYMOUS_ID
                            || tx.sender_id.as_deref() == Some(&self.profile.user_id)
                        {
                            // Calculate the historical ID that would have corresponded to this transaction.
                            // The ID is based on voucher_id + transaction_id + user_id.
                            let historical_id = crate::services::crypto::get_hash(format!(
                                "{}{}{}",
                                inst.voucher.voucher_id, tx.t_id, self.profile.user_id
                            ));
                            historical_id == local_instance_id
                        } else {
                            false
                        }
                    })
                })
                .ok_or_else(|| {
                    crate::error::VoucherCoreError::VoucherNotFound(local_instance_id.to_string())
                })?
        };

        Ok(VoucherDetails {
            local_instance_id: instance.local_instance_id.clone(),
            status: instance.status.clone(),
            voucher: instance.voucher.clone(),
            display_currency: format_bff_name(
                instance
                    .voucher
                    .nominal_value
                    .abbreviation
                    .as_deref()
                    .unwrap_or(&instance.voucher.nominal_value.unit),
                instance.voucher.non_redeemable_test_voucher,
            ),
            display_standard_name: format_bff_name(
                &instance.voucher.voucher_standard.name,
                instance.voucher.non_redeemable_test_voucher,
            ),
            is_test_voucher: instance.voucher.non_redeemable_test_voucher,
        })
    }

    /// Determines the identity of the sender from whom we received this voucher.
    /// Iterates backward through all transactions and finds the first transaction
    /// whose actual sender is not the current user.
    pub fn get_voucher_source_sender(
        &self,
        local_instance_id: &str,
        identity: &crate::models::profile::UserIdentity,
    ) -> Result<Option<String>, VoucherCoreError> {
        let instance = self
            .voucher_store
            .vouchers
            .get(local_instance_id)
            .ok_or_else(|| VoucherCoreError::VoucherNotFound(local_instance_id.to_string()))?;

        // Iterate backward through all transactions of the voucher
        for tx in instance.voucher.transactions.iter().rev() {
            // Determine the actual sender of this transaction
            let actual_sender = if let Some(guard_base64) = &tx.privacy_guard {
                // Case A: privacy_guard present
                // Attempt to decrypt. If successful, use payload.sender_permanent_did.
                // If decryption fails (e.g. key unavailable), abort and return Ok(None)!
                match crate::services::crypto::decrypt_recipient_payload(
                    guard_base64,
                    &identity.signing_key,
                    &identity.user_id,
                ) {
                    Ok(decrypted_payload_bytes) => {
                        match serde_json::from_slice::<crate::models::voucher::RecipientPayload>(
                            &decrypted_payload_bytes,
                        ) {
                            Ok(payload) => payload.sender_permanent_did.clone(),
                            Err(_) => {
                                // JSON parsing failed - insecure state
                                return Ok(None);
                            }
                        }
                    }
                    Err(_) => {
                        // SECURITY CHECK: Distinguish between outbound and inbound.
                        // If we are the SENDER (e.g. we sent a split),
                        // it is expected that we cannot read the guard (for the other recipient).
                        let is_sender = tx.sender_id.as_deref() == Some(&identity.user_id);

                        // If we are the RECIPIENT (explicit or anonymous) but cannot decrypt,
                        // there is a data/key issue with a transaction addressed to us.
                        let is_recipient = tx.recipient_id == identity.user_id
                            || tx.recipient_id == crate::models::voucher::ANONYMOUS_ID;

                        if is_sender {
                            continue; // Outbound -> Continue search
                        } else if is_recipient {
                            // Inbound, but unreadable -> Abort (spoofing protection)
                            return Ok(None);
                        } else {
                            // Neither (e.g. a historical intermediate transaction) -> Continue search
                            continue;
                        }
                    }
                }
            } else {
                // Case B: No guard present (Public Mode)
                // Use plaintext tx.sender_id ONLY if sender_identity_signature is present
                if tx.sender_identity_signature.is_none() {
                    continue;
                }
                match &tx.sender_id {
                    Some(sender) => sender.clone(),
                    None => continue, // No sender_id, skip this transaction
                }
            };

            // If the actual sender is not the current user, we have found our source
            if actual_sender != identity.user_id {
                return Ok(Some(actual_sender));
            }
        }

        // No matching transaction found
        Ok(None)
    }

    /// Resolves the spendable amount represented by the last transaction on a voucher.
    ///
    /// Returns `None` if `voucher.transactions` is empty so callers can decide whether to
    /// default to `"0"` or the voucher's nominal value.
    pub(crate) fn resolve_last_tx_spendable_amount(
        &self,
        identity: Option<&crate::models::profile::UserIdentity>,
        voucher: &crate::models::voucher::Voucher,
    ) -> Option<String> {
        let tx = voucher.transactions.last()?;

        if let Some(id) = identity
            && let Ok(key) = self.rederive_secret_seed(voucher, id)
        {
            let hash = crate::services::crypto::get_hash(key.verifying_key().to_bytes());
            if Some(&hash) == tx.receiver_ephemeral_pub_hash.as_ref() {
                return Some(tx.amount.clone());
            } else if Some(&hash) == tx.change_ephemeral_pub_hash.as_ref() {
                return Some(
                    tx.sender_remaining_amount
                        .clone()
                        .unwrap_or_else(|| "0".to_string()),
                );
            } else {
                // Identity derived an active key that matches neither output: fail closed.
                return Some("0".to_string());
            }
        }

        let is_own_sender = tx.sender_id.as_ref() == Some(&self.profile.user_id)
            || identity.is_some_and(|id| tx.sender_id.as_ref() == Some(&id.user_id));
        if is_own_sender && tx.sender_remaining_amount.is_some() {
            Some(
                tx.sender_remaining_amount
                    .clone()
                    .unwrap_or_else(|| "0".to_string()),
            )
        } else if tx.sender_id.is_none() && tx.sender_remaining_amount.is_some() {
            // Anonymous/stealth split whose ephemeral key did not resolve: fail closed.
            Some("0".to_string())
        } else {
            Some(tx.amount.clone())
        }
    }

    /// Returns aggregated balances across all active vouchers.
    ///
    /// Alias / convenience wrapper around [`Wallet::get_total_balance_by_currency`].
    pub fn get_aggregated_balances(&self) -> Vec<AggregatedBalance> {
        self.get_total_balance_by_currency(None)
    }

    /// Aggregates the balances of all active vouchers, grouped by currency/unit.
    ///
    /// This function sums up the values of all vouchers with status `Active`
    /// and returns a list mapping currency units (e.g. "Minutes", "EUR")
    /// to the total amount.
    ///
    /// # Returns
    /// A `Vec<AggregatedBalance>` containing total amounts per voucher standard and currency.
    pub fn get_total_balance_by_currency(
        &self,
        identity: Option<&crate::models::profile::UserIdentity>,
    ) -> Vec<AggregatedBalance> {
        // Key: AssetClass (standard_uuid, unit_abbreviation, is_test_voucher)
        // Value: (total_amount, standard_name)
        let mut balances: HashMap<AssetClass, (Decimal, String)> = HashMap::new();

        for instance in self.voucher_store.vouchers.values() {
            if matches!(instance.status, VoucherStatus::Active) {
                let voucher = &instance.voucher;
                if voucher
                    .transactions
                    .iter()
                    .any(|tx| tx.t_type == "redeem" || tx.t_type == "claim")
                {
                    continue;
                }
                let amount_str = self
                    .resolve_last_tx_spendable_amount(identity, voucher)
                    .unwrap_or_else(|| "0".to_string());

                if let Ok(amount) = Decimal::from_str(&amount_str) {
                    // Skip vouchers with zero balance.
                    if amount.is_zero() {
                        continue;
                    }

                    let asset_class = AssetClass {
                        standard_uuid: voucher.voucher_standard.uuid.clone(),
                        unit: voucher
                            .nominal_value
                            .abbreviation
                            .clone()
                            .unwrap_or_else(|| voucher.nominal_value.unit.clone()),
                        is_test_voucher: voucher.non_redeemable_test_voucher,
                    };

                    let entry = balances.entry(asset_class).or_insert_with(|| {
                        (Decimal::zero(), voucher.voucher_standard.name.clone())
                    });
                    // Use saturating_add to avoid panic on overflow (AUDIT-00-WILDCARD-10)
                    entry.0 = entry.0.saturating_add(amount);
                }
            }
        }

        balances
            .into_iter()
            .map(|(key, (total, standard_name))| {
                let display_currency = format_bff_name(&key.unit, key.is_test_voucher);
                let display_standard_name = format_bff_name(&standard_name, key.is_test_voucher);

                AggregatedBalance {
                    standard_uuid: key.standard_uuid,
                    standard_name,
                    unit: key.unit,
                    total_amount: total.to_string(),
                    display_currency,
                    display_standard_name,
                    is_test_voucher: key.is_test_voucher,
                }
            })
            .collect()
    }

    /// Determines all active asset classes in the wallet (standard + test status).
    /// Serves the UI for properly populating filter dropdowns.
    pub fn get_active_asset_classes(&self) -> Vec<super::types::AssetClassSummary> {
        let mut classes = std::collections::HashSet::new();

        for instance in self.voucher_store.vouchers.values() {
            if matches!(instance.status, VoucherStatus::Active) {
                let voucher = &instance.voucher;
                if voucher
                    .transactions
                    .iter()
                    .any(|tx| tx.t_type == "redeem" || tx.t_type == "claim")
                {
                    continue;
                }
                let unit = voucher
                    .nominal_value
                    .abbreviation
                    .clone()
                    .unwrap_or_else(|| voucher.nominal_value.unit.clone());

                let is_test = voucher.non_redeemable_test_voucher;

                classes.insert(super::types::AssetClassSummary {
                    standard_uuid: voucher.voucher_standard.uuid.clone(),
                    is_test_voucher: is_test,
                    display_standard_name: super::format_bff_name(
                        &voucher.voucher_standard.name,
                        is_test,
                    ),
                    display_currency: super::format_bff_name(&unit, is_test),
                });
            }
        }

        classes.into_iter().collect()
    }

    /// Returns the user ID of the wallet owner.
    ///
    /// # Returns
    /// A reference to the user ID string.
    pub fn get_user_id(&self) -> &str {
        &self.profile.user_id
    }

    /// Checks the reputation of a user ID based on locally stored proofs.
    ///
    /// This function implements the implicit Web-of-Trust. It searches the
    /// `proof_store` for unresolved conflicts caused by `user_id`.
    pub fn check_reputation(&self, offender_id: &str) -> crate::models::conflict::TrustStatus {
        self.check_reputation_with_provider(offender_id, None)
    }

    /// Checks reputation with an optional external [`crate::services::trust_provider::TrustProvider`].
    ///
    /// Evaluation order (local-first, proof-scoped overrides):
    /// 1. Scan `proof_store` for unresolved conflicts (returns `KnownOffender` immediately).
    /// 2. If a provider is supplied, query `provider.check_reputation(offender_id)` even when
    ///    prior local conflicts were overridden (`Resolved`), so a *newer* external proof ID is
    ///    not silently masked by an override for an *older* proof ID. An external
    ///    `KnownOffender(ext_proof_id)` is suppressed to `Resolved` only when that exact
    ///    `ext_proof_id` is overridden locally.
    /// 3. Otherwise return the latest local `Resolved` override or `Clean`.
    ///
    /// This keeps the core WASM-compatible and dependency-free while allowing
    /// the `humoco-web-of-trust` crate to plug in graph-based scoring without
    /// modifying core.
    pub fn check_reputation_with_provider(
        &self,
        offender_id: &str,
        provider: Option<&dyn crate::services::trust_provider::TrustProvider>,
    ) -> crate::models::conflict::TrustStatus {
        use crate::models::conflict::TrustStatus;

        let mut resolved_overrides: Vec<(&str, Option<String>)> = Vec::new();

        let is_same_identity = |a: &str, b: &str| -> bool {
            if a == b {
                true
            } else {
                match (
                    crate::services::crypto::get_pubkey_from_user_id(a),
                    crate::services::crypto::get_pubkey_from_user_id(b),
                ) {
                    (Ok(pk_a), Ok(pk_b)) => pk_a == pk_b,
                    _ => false,
                }
            }
        };

        for entry in self.proof_store.proofs.values() {
            if is_same_identity(&entry.proof.offender_id, offender_id) {
                if entry.local_override {
                    resolved_overrides.push((&entry.proof.proof_id, entry.local_note.clone()));
                } else {
                    // As soon as ONE unresolved proof is found, status is "KnownOffender".
                    // Foreign resolution endorsements never automatically override KnownOffender.
                    return TrustStatus::KnownOffender(entry.proof.proof_id.clone());
                }
            }
        }

        resolved_overrides.sort_by(|a, b| a.0.cmp(b.0));
        let latest_resolved =
            resolved_overrides
                .last()
                .map(|(proof_id, note)| TrustStatus::Resolved {
                    proof_id: (*proof_id).to_string(),
                    note: note.clone(),
                });

        if let Some(p) = provider {
            return match p.check_reputation(offender_id) {
                TrustStatus::KnownOffender(ext_proof_id) => {
                    if let Some((pid, note)) = resolved_overrides
                        .iter()
                        .find(|(pid, _)| *pid == ext_proof_id.as_str())
                    {
                        TrustStatus::Resolved {
                            proof_id: (*pid).to_string(),
                            note: note.clone(),
                        }
                    } else {
                        TrustStatus::KnownOffender(ext_proof_id)
                    }
                }
                ext_status => latest_resolved.unwrap_or(ext_status),
            };
        }

        latest_resolved.unwrap_or(TrustStatus::Clean)
    }

    /// Exports own profile as a JWS Compact Serialization string.
    ///
    /// This follows RFC 7515 and produces a string in the format:
    /// base64url(header).base64url(payload).base64url(signature)
    ///
    /// # Arguments
    /// * `identity` - The UserIdentity containing the private signing key.
    ///
    /// # Returns
    /// A JWS compact string or an error.
    pub fn export_profile_jws(
        &self,
        identity: &crate::models::profile::UserIdentity,
    ) -> Result<String, VoucherCoreError> {
        let public_profile = self.profile.to_public_profile();
        export_profile_as_jws(&identity.signing_key, &public_profile)
    }

    /// Loads the event history of the wallet, combining persistent and RAM-based events.
    ///
    /// # Arguments
    /// * `storage` - The storage backend.
    /// * `auth` - The authentication method.
    /// * `offset` - The offset for pagination.
    /// * `limit` - The maximum number of events to return.
    ///
    /// # Returns
    /// A chronologically descending sorted list of `WalletEvent` objects.
    pub fn get_event_history(
        &self,
        storage: &crate::storage::FileStorage,
        auth: &crate::storage::AuthMethod,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<crate::models::wallet_event::WalletEvent>, VoucherCoreError> {
        let pending_len = self.pending_events.len();
        let mut result = Vec::with_capacity(limit);

        // 1. Fetch newest events first from RAM (pending_events are ascending, so rev())
        if offset < pending_len {
            let to_take = std::cmp::min(limit, pending_len - offset);
            let pending_page = self
                .pending_events
                .iter()
                .rev() // Converts ascending -> descending (newest first)
                .skip(offset)
                .take(to_take)
                .cloned();
            result.extend(pending_page);
        }

        // 2. If we haven't reached the limit, populate with storage events
        if result.len() < limit {
            let remaining_limit = limit - result.len();

            // Calculate the correct offset for storage.
            // If user offset is larger than what we have in RAM,
            // subtract the RAM size from the offset.
            let storage_offset = offset.saturating_sub(pending_len);

            // Here we pass the ACTUAL limit and offset! Chunking is optimally utilized.
            let persisted_page = storage
                .load_events(auth, storage_offset, remaining_limit)
                .map_err(VoucherCoreError::Storage)?;

            result.extend(persisted_page);
        }

        Ok(result)
    }

    /// Searches for a transaction by its ID (`t_id`), first in the active
    /// `voucher_store` and then in the `FileVoucherArchive` (if provided).
    pub(super) fn find_transaction_in_stores(
        &self,
        t_id: &str,
        archive: Option<&FileVoucherArchive>,
    ) -> Result<Option<Transaction>, VoucherCoreError> {
        // Search active store first
        for instance in self.voucher_store.vouchers.values() {
            if let Some(tx) = instance
                .voucher
                .transactions
                .iter()
                .find(|t| t.t_id == t_id)
            {
                return Ok(Some(tx.clone()));
            }
        }

        // Then search archive if provided
        if let Some(archive) = archive {
            let result = archive.find_transaction_by_id(t_id)?;
            return Ok(result.map(|(_, tx)| tx));
        }

        Ok(None)
    }

    /// Searches for a voucher by a contained transaction ID (`t_id`).
    /// Searches first the active `voucher_store` and then the `FileVoucherArchive` (if provided).
    pub(super) fn find_voucher_for_transaction(
        &self,
        t_id: &str,
        archive: Option<&FileVoucherArchive>,
    ) -> Result<Option<Voucher>, VoucherCoreError> {
        // Search active store first
        for instance in self.voucher_store.vouchers.values() {
            if instance.voucher.transactions.iter().any(|t| t.t_id == t_id) {
                return Ok(Some(instance.voucher.clone()));
            }
        }

        // Then search archive if provided
        if let Some(archive) = archive {
            return Ok(archive.find_voucher_by_tx_id(t_id)?);
        }

        Ok(None)
    }

    /// Ranks all active vouchers for a transfer target using gravitational scoring.
    ///
    /// Deterministic scoring components:
    /// - Bumerang +10000 (returning voucher to its previous sender)
    /// - Eigen -2500 (self-issued penalty)
    /// - Relativer FEFO AgeRatio*1000
    /// - S_chain only for own
    /// - S_fit Exact Match +300 / Split -100
    ///
    /// Returns ranked list sorted descending (deterministic tie-break by local_instance_id).
    pub fn rank_vouchers(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        recipient_id: &str,
    ) -> Result<Vec<crate::wallet::coin_selection::RankedVoucher>, VoucherCoreError> {
        self.rank_vouchers_with_wot(target_amount, standard_uuid_filter, recipient_id, None)
    }

    /// Returns ranked list sorted descending with optional WoT score bonuses.
    pub fn rank_vouchers_with_wot(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
    ) -> Result<Vec<crate::wallet::coin_selection::RankedVoucher>, VoucherCoreError> {
        self.rank_vouchers_with_context(
            None,
            target_amount,
            standard_uuid_filter,
            None,
            recipient_id,
            wot_bonuses,
        )
    }

    /// Returns ranked list sorted descending with identity, test-realm filter, and WoT bonuses.
    pub fn rank_vouchers_with_context(
        &self,
        identity: Option<&crate::models::profile::UserIdentity>,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        is_test_filter: Option<bool>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
    ) -> Result<Vec<crate::wallet::coin_selection::RankedVoucher>, VoucherCoreError> {
        self.rank_vouchers_with_rules(
            identity,
            target_amount,
            standard_uuid_filter,
            is_test_filter,
            recipient_id,
            wot_bonuses,
            None,
            None,
        )
    }

    /// Returns ranked list sorted descending enforcing optional per-standard rules and recipient geo.
    #[allow(clippy::too_many_arguments)]
    pub fn rank_vouchers_with_rules(
        &self,
        identity: Option<&crate::models::profile::UserIdentity>,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        is_test_filter: Option<bool>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
        standard_rules: Option<
            &HashMap<String, crate::wallet::coin_selection::StandardSelectionRules>,
        >,
        recipient_geo: Option<&[String]>,
    ) -> Result<Vec<crate::wallet::coin_selection::RankedVoucher>, VoucherCoreError> {
        let target = Decimal::from_str(target_amount).map_err(|e| {
            crate::error::VoucherCoreError::Wallet(crate::error::WalletError::InvalidAmount {
                reason: format!("Invalid target amount '{}': {}", target_amount, e),
            })
        })?;
        let ranked = crate::wallet::coin_selection::rank_vouchers_with_rules(
            self,
            identity,
            target,
            standard_uuid_filter,
            is_test_filter,
            recipient_id,
            wot_bonuses,
            standard_rules,
            recipient_geo,
        );
        Ok(ranked)
    }

    /// Prepares a gravitational transfer plan (3-stage: exact → subset-sum → greedy-split).
    pub fn prepare_transfer(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        recipient_id: &str,
    ) -> Result<crate::wallet::coin_selection::TransferPlan, VoucherCoreError> {
        self.prepare_transfer_with_wot(target_amount, standard_uuid_filter, recipient_id, None)
    }

    /// Prepares a gravitational transfer plan with optional WoT score bonuses.
    pub fn prepare_transfer_with_wot(
        &self,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
    ) -> Result<crate::wallet::coin_selection::TransferPlan, VoucherCoreError> {
        self.prepare_transfer_with_context(
            None,
            target_amount,
            standard_uuid_filter,
            None,
            recipient_id,
            wot_bonuses,
        )
    }

    /// Prepares a gravitational transfer plan with identity, test-realm filter, and WoT bonuses.
    pub fn prepare_transfer_with_context(
        &self,
        identity: Option<&crate::models::profile::UserIdentity>,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        is_test_filter: Option<bool>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
    ) -> Result<crate::wallet::coin_selection::TransferPlan, VoucherCoreError> {
        self.prepare_transfer_with_rules(
            identity,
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
        identity: Option<&crate::models::profile::UserIdentity>,
        target_amount: &str,
        standard_uuid_filter: Option<&str>,
        is_test_filter: Option<bool>,
        recipient_id: &str,
        wot_bonuses: Option<&HashMap<String, i64>>,
        standard_rules: Option<
            &HashMap<String, crate::wallet::coin_selection::StandardSelectionRules>,
        >,
        recipient_geo: Option<&[String]>,
    ) -> Result<crate::wallet::coin_selection::TransferPlan, VoucherCoreError> {
        let target = Decimal::from_str(target_amount).map_err(|e| {
            crate::error::VoucherCoreError::Wallet(crate::error::WalletError::InvalidAmount {
                reason: format!("Invalid target amount '{}': {}", target_amount, e),
            })
        })?;
        let plan = crate::wallet::coin_selection::prepare_transfer_with_rules(
            self,
            identity,
            target,
            standard_uuid_filter,
            is_test_filter,
            recipient_id,
            wot_bonuses,
            standard_rules,
            recipient_geo,
        )?;
        Ok(plan)
    }

    /// Computes a deduplicated, exact-decimal overview of all given and received co-signatures
    /// grouped strictly by `(standard_uuid, is_test_voucher, role)`.
    pub fn get_endorsement_overview(
        &self,
        now_rfc3339: &str,
    ) -> Result<super::types::EndorsementOverview, VoucherCoreError> {
        use super::types::{
            EndorsementCounterpartySummary, EndorsementDirection, EndorsementGroup,
            EndorsementOverview, EndorsementStatus, EndorsementVoucherEntry,
        };
        use crate::models::signature::SignatureRoleMetadata;
        use crate::models::voucher::VoucherSignature;
        use std::collections::{BTreeMap, BTreeSet};

        let now_dt = chrono::DateTime::parse_from_rfc3339(now_rfc3339)
            .map_err(|e| {
                VoucherCoreError::Validation(crate::error::ValidationError::InvalidTransaction(
                    format!("Invalid reference timestamp '{}': {}", now_rfc3339, e),
                ))
            })?
            .with_timezone(&chrono::Utc);

        let own_pk_bytes =
            crate::services::crypto::ValidatedUserId::parse_exact(&self.profile.user_id)?
                .public_key()
                .to_bytes();

        // 1. Group all wallet instances deterministically by `voucher_id`.
        let mut buckets: BTreeMap<&str, Vec<&crate::wallet::instance::VoucherInstance>> =
            BTreeMap::new();
        for inst in self.voucher_store.vouchers.values() {
            buckets
                .entry(inst.voucher.voucher_id.as_str())
                .or_default()
                .push(inst);
        }

        struct CounterpartyAccum {
            did: String,
            name: Option<String>,
            given_active: Decimal,
            given_active_count: u32,
            received_active: Decimal,
            received_active_count: u32,
            given_all: Decimal,
            given_all_count: u32,
            received_all: Decimal,
            received_all_count: u32,
            draft_count: u32,
            earliest_active_valid_until: Option<String>,
            latest_active_valid_until: Option<String>,
            entries: Vec<EndorsementVoucherEntry>,
        }

        struct GroupAccum {
            standard_uuid: String,
            display_standard_name: String,
            display_currency: String,
            is_test_voucher: bool,
            role: String,
            given_active: Decimal,
            given_active_count: u32,
            received_active: Decimal,
            received_active_count: u32,
            given_all: Decimal,
            given_all_count: u32,
            received_all: Decimal,
            received_all_count: u32,
            draft_count: u32,
            received_active_voucher_ids: BTreeSet<String>,
            received_all_voucher_ids: BTreeSet<String>,
            draft_voucher_ids: BTreeSet<String>,
            counterparties: BTreeMap<String, CounterpartyAccum>,
            all_entries: Vec<EndorsementVoucherEntry>,
        }

        let mut group_accums: BTreeMap<(String, bool, String), GroupAccum> = BTreeMap::new();
        let mut own_incomplete_drafts_count: u32 = 0;

        for instances in buckets.into_values() {
            if instances
                .iter()
                .all(|i| matches!(i.status, VoucherStatus::Quarantined { .. }))
            {
                continue;
            }
            let Some(rep) = pick_representative_instance(&instances) else {
                continue;
            };
            let voucher = &rep.voucher;
            let nominal = Decimal::from_str(&voucher.nominal_value.amount).unwrap_or(Decimal::ZERO);
            let is_expired = chrono::DateTime::parse_from_rfc3339(&voucher.valid_until)
                .map(|dt| dt.with_timezone(&chrono::Utc) <= now_dt)
                .unwrap_or(false);

            // Deduplicate terminal outflow transactions across non-quarantined instances of the same voucher_id.
            let mut terminal_txs: BTreeMap<&str, Decimal> = BTreeMap::new();
            for inst in &instances {
                if matches!(inst.status, VoucherStatus::Quarantined { .. }) {
                    continue;
                }
                for tx in &inst.voucher.transactions {
                    if tx.t_type == "redeem" || tx.t_type == "claim" {
                        if let Ok(amt) = Decimal::from_str(&tx.amount) {
                            terminal_txs.entry(tx.t_id.as_str()).or_insert(amt);
                        }
                    }
                }
            }
            let redeemed_sum = terminal_txs
                .values()
                .copied()
                .fold(Decimal::ZERO, |acc, v| acc.saturating_add(v));
            let is_fully_redeemed = nominal > Decimal::ZERO && redeemed_sum >= nominal;

            let creator_id_opt = voucher.creator_profile.id.as_deref().or_else(|| {
                voucher
                    .transactions
                    .first()
                    .and_then(|tx| tx.sender_id.as_deref())
            });
            let creator_pk = creator_id_opt.and_then(resolve_pubkey_bytes);
            let is_own_voucher = creator_pk == Some(own_pk_bytes);

            let mut pending_entries: Vec<(String, String, EndorsementVoucherEntry)> = Vec::new();

            if is_own_voucher {
                let has_circulated_or_active = instances
                    .iter()
                    .filter(|inst| !matches!(inst.status, VoucherStatus::Quarantined { .. }))
                    .any(|inst| {
                        !matches!(inst.status, VoucherStatus::Incomplete { .. })
                            || inst.voucher.transactions.len() > 1
                    });
                if matches!(rep.status, VoucherStatus::Incomplete { .. })
                    && !has_circulated_or_active
                    && !is_expired
                {
                    own_incomplete_drafts_count += 1;
                }

                let entry_status = if is_expired || is_fully_redeemed {
                    EndorsementStatus::ExpiredOrSettled
                } else if !has_circulated_or_active {
                    EndorsementStatus::Draft
                } else {
                    EndorsementStatus::Active
                };

                // Deduplicate non-creator signatures across instances by `(signer_key_hex, role)`.
                let mut seen_sigs: BTreeSet<(String, String)> = BTreeSet::new();
                for inst in &instances {
                    for sig in &inst.voucher.signatures {
                        if sig.role.eq_ignore_ascii_case("creator") {
                            continue;
                        }
                        let Some(signer_pk) = resolve_pubkey_bytes(&sig.signer_id) else {
                            continue;
                        };
                        if signer_pk == own_pk_bytes {
                            continue;
                        }
                        let key_hex = hex::encode(signer_pk);
                        let role = sig.role.trim().to_ascii_lowercase();
                        if role.is_empty() || role == "creator" {
                            continue;
                        }
                        if !seen_sigs.insert((key_hex.clone(), role.clone())) {
                            continue;
                        }
                        let counterparty_name =
                            sig.details.as_ref().and_then(format_public_profile_name);
                        pending_entries.push((
                            key_hex,
                            role.clone(),
                            EndorsementVoucherEntry {
                                local_instance_id: rep.local_instance_id.clone(),
                                voucher_id: voucher.voucher_id.clone(),
                                direction: EndorsementDirection::Received,
                                status: entry_status,
                                role,
                                nominal_amount: nominal.normalize().to_string(),
                                valid_until: voucher.valid_until.clone(),
                                signature_time: Some(sig.signature_time.clone()),
                                statement: sig.statement.clone(),
                                counterparty_did: sig.signer_id.clone(),
                                counterparty_name,
                                is_fully_redeemed,
                            },
                        ));
                    }
                }
            } else {
                // Foreign voucher: collect roles signed by own identity (either Endorsed instance or attached sig).
                let mut own_roles: BTreeMap<String, Option<&VoucherSignature>> = BTreeMap::new();
                for inst in &instances {
                    if let VoucherStatus::Endorsed { role } = &inst.status {
                        let role_key = role.trim().to_ascii_lowercase();
                        if !role_key.is_empty() && role_key != "creator" {
                            own_roles.entry(role_key).or_insert(None);
                        }
                    }
                    for sig in &inst.voucher.signatures {
                        if sig.role.eq_ignore_ascii_case("creator") {
                            continue;
                        }
                        if resolve_pubkey_bytes(&sig.signer_id) == Some(own_pk_bytes) {
                            let role_key = sig.role.trim().to_ascii_lowercase();
                            if role_key.is_empty() {
                                continue;
                            }
                            if let Some(slot) = own_roles.get_mut(&role_key) {
                                if slot.is_none() {
                                    *slot = Some(sig);
                                }
                            } else {
                                own_roles.insert(role_key, Some(sig));
                            }
                        }
                    }
                }
                if own_roles.is_empty() {
                    continue;
                }

                let (counterparty_key_hex, counterparty_did) = match (creator_pk, creator_id_opt) {
                    (Some(pk), Some(did)) => (hex::encode(pk), did.to_string()),
                    _ => (
                        "unknown".to_string(),
                        creator_id_opt.unwrap_or("unknown").to_string(),
                    ),
                };
                let counterparty_name = format_public_profile_name(&voucher.creator_profile);
                let entry_status = if is_expired || is_fully_redeemed {
                    EndorsementStatus::ExpiredOrSettled
                } else {
                    EndorsementStatus::Active
                };

                for (role, sig_opt) in own_roles {
                    pending_entries.push((
                        counterparty_key_hex.clone(),
                        role.clone(),
                        EndorsementVoucherEntry {
                            local_instance_id: rep.local_instance_id.clone(),
                            voucher_id: voucher.voucher_id.clone(),
                            direction: EndorsementDirection::Given,
                            status: entry_status,
                            role,
                            nominal_amount: nominal.normalize().to_string(),
                            valid_until: voucher.valid_until.clone(),
                            signature_time: sig_opt.map(|s| s.signature_time.clone()),
                            statement: sig_opt.and_then(|s| s.statement.clone()),
                            counterparty_did: counterparty_did.clone(),
                            counterparty_name: counterparty_name.clone(),
                            is_fully_redeemed,
                        },
                    ));
                }
            }

            if pending_entries.is_empty() {
                continue;
            }

            let raw_unit = voucher
                .nominal_value
                .abbreviation
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&voucher.nominal_value.unit);
            let display_currency = format_bff_name(raw_unit, voucher.non_redeemable_test_voucher);
            let display_standard_name = format_bff_name(
                &voucher.voucher_standard.name,
                voucher.non_redeemable_test_voucher,
            );

            for (cp_key_hex, role, entry) in pending_entries {
                let group_key = (
                    voucher.voucher_standard.uuid.clone(),
                    voucher.non_redeemable_test_voucher,
                    role.clone(),
                );
                let group = group_accums.entry(group_key).or_insert_with(|| GroupAccum {
                    standard_uuid: voucher.voucher_standard.uuid.clone(),
                    display_standard_name: display_standard_name.clone(),
                    display_currency: display_currency.clone(),
                    is_test_voucher: voucher.non_redeemable_test_voucher,
                    role,
                    given_active: Decimal::ZERO,
                    given_active_count: 0,
                    received_active: Decimal::ZERO,
                    received_active_count: 0,
                    given_all: Decimal::ZERO,
                    given_all_count: 0,
                    received_all: Decimal::ZERO,
                    received_all_count: 0,
                    draft_count: 0,
                    received_active_voucher_ids: BTreeSet::new(),
                    received_all_voucher_ids: BTreeSet::new(),
                    draft_voucher_ids: BTreeSet::new(),
                    counterparties: BTreeMap::new(),
                    all_entries: Vec::new(),
                });

                let cp =
                    group
                        .counterparties
                        .entry(cp_key_hex)
                        .or_insert_with(|| CounterpartyAccum {
                            did: entry.counterparty_did.clone(),
                            name: entry.counterparty_name.clone(),
                            given_active: Decimal::ZERO,
                            given_active_count: 0,
                            received_active: Decimal::ZERO,
                            received_active_count: 0,
                            given_all: Decimal::ZERO,
                            given_all_count: 0,
                            received_all: Decimal::ZERO,
                            received_all_count: 0,
                            draft_count: 0,
                            earliest_active_valid_until: None,
                            latest_active_valid_until: None,
                            entries: Vec::new(),
                        });
                if cp.name.is_none() && entry.counterparty_name.is_some() {
                    cp.name = entry.counterparty_name.clone();
                }

                match entry.direction {
                    EndorsementDirection::Given => {
                        group.given_all = group.given_all.saturating_add(nominal);
                        group.given_all_count += 1;
                        cp.given_all = cp.given_all.saturating_add(nominal);
                        cp.given_all_count += 1;
                    }
                    EndorsementDirection::Received => {
                        if group
                            .received_all_voucher_ids
                            .insert(entry.voucher_id.clone())
                        {
                            group.received_all = group.received_all.saturating_add(nominal);
                            group.received_all_count += 1;
                        }
                        cp.received_all = cp.received_all.saturating_add(nominal);
                        cp.received_all_count += 1;
                    }
                }

                match entry.status {
                    EndorsementStatus::Active => {
                        match entry.direction {
                            EndorsementDirection::Given => {
                                group.given_active = group.given_active.saturating_add(nominal);
                                group.given_active_count += 1;
                                cp.given_active = cp.given_active.saturating_add(nominal);
                                cp.given_active_count += 1;
                            }
                            EndorsementDirection::Received => {
                                if group
                                    .received_active_voucher_ids
                                    .insert(entry.voucher_id.clone())
                                {
                                    group.received_active =
                                        group.received_active.saturating_add(nominal);
                                    group.received_active_count += 1;
                                }
                                cp.received_active = cp.received_active.saturating_add(nominal);
                                cp.received_active_count += 1;
                            }
                        }
                        update_valid_until_bounds(
                            &mut cp.earliest_active_valid_until,
                            &mut cp.latest_active_valid_until,
                            &entry.valid_until,
                        );
                    }
                    EndorsementStatus::Draft => {
                        let count_draft_in_group = match entry.direction {
                            EndorsementDirection::Given => true,
                            EndorsementDirection::Received => {
                                group.draft_voucher_ids.insert(entry.voucher_id.clone())
                            }
                        };
                        if count_draft_in_group {
                            group.draft_count += 1;
                        }
                        cp.draft_count += 1;
                    }
                    EndorsementStatus::ExpiredOrSettled => {}
                }

                cp.entries.push(entry.clone());
                group.all_entries.push(entry);
            }
        }

        let mut groups: Vec<EndorsementGroup> = group_accums
            .into_values()
            .map(|mut g| {
                let role_meta = SignatureRoleMetadata::for_role(&g.role);
                let mut name_by_pk: BTreeMap<[u8; 32], String> = BTreeMap::new();
                for cp in g.counterparties.values() {
                    if let (Some(name), Some(pk)) = (&cp.name, resolve_pubkey_bytes(&cp.did)) {
                        name_by_pk.entry(pk).or_insert_with(|| name.clone());
                    }
                }
                for entry in &mut g.all_entries {
                    if entry.counterparty_name.is_none() {
                        if let Some(pk) = resolve_pubkey_bytes(&entry.counterparty_did) {
                            if let Some(name) = name_by_pk.get(&pk) {
                                entry.counterparty_name = Some(name.clone());
                            }
                        }
                    }
                }
                sort_endorsement_entries(&mut g.all_entries);
                let mut counterparties: Vec<EndorsementCounterpartySummary> = g
                    .counterparties
                    .into_iter()
                    .map(|(key_hex, mut cp)| {
                        for entry in &mut cp.entries {
                            if entry.counterparty_name.is_none() {
                                entry.counterparty_name = cp.name.clone();
                            }
                        }
                        sort_endorsement_entries(&mut cp.entries);
                        let net = cp.received_active.saturating_sub(cp.given_active);
                        let net_all = cp.received_all.saturating_sub(cp.given_all);
                        EndorsementCounterpartySummary {
                            counterparty_key_hex: key_hex,
                            counterparty_did: cp.did,
                            counterparty_name: cp.name,
                            given_active_amount: cp.given_active.normalize().to_string(),
                            given_active_count: cp.given_active_count,
                            received_active_amount: cp.received_active.normalize().to_string(),
                            received_active_count: cp.received_active_count,
                            net_active_balance: net.normalize().to_string(),
                            given_all_amount: cp.given_all.normalize().to_string(),
                            given_all_count: cp.given_all_count,
                            received_all_amount: cp.received_all.normalize().to_string(),
                            received_all_count: cp.received_all_count,
                            net_all_balance: net_all.normalize().to_string(),
                            draft_count: cp.draft_count,
                            earliest_active_valid_until: cp.earliest_active_valid_until,
                            latest_active_valid_until: cp.latest_active_valid_until,
                            entries: cp.entries,
                        }
                    })
                    .collect();

                counterparties.sort_by(|a, b| {
                    let vol_a = Decimal::from_str(&a.given_active_amount)
                        .unwrap_or(Decimal::ZERO)
                        .saturating_add(
                            Decimal::from_str(&a.received_active_amount).unwrap_or(Decimal::ZERO),
                        );
                    let vol_b = Decimal::from_str(&b.given_active_amount)
                        .unwrap_or(Decimal::ZERO)
                        .saturating_add(
                            Decimal::from_str(&b.received_active_amount).unwrap_or(Decimal::ZERO),
                        );
                    vol_b
                        .cmp(&vol_a)
                        .then_with(|| b.draft_count.cmp(&a.draft_count))
                        .then_with(|| a.counterparty_did.cmp(&b.counterparty_did))
                });

                EndorsementGroup {
                    standard_uuid: g.standard_uuid,
                    display_standard_name: g.display_standard_name,
                    display_currency: g.display_currency,
                    is_test_voucher: g.is_test_voucher,
                    role: g.role,
                    role_category: role_meta.category,
                    carries_liability: role_meta.carries_liability,
                    given_active_total: g.given_active.normalize().to_string(),
                    given_active_count: g.given_active_count,
                    received_active_total: g.received_active.normalize().to_string(),
                    received_active_count: g.received_active_count,
                    given_all_total: g.given_all.normalize().to_string(),
                    given_all_count: g.given_all_count,
                    received_all_total: g.received_all.normalize().to_string(),
                    received_all_count: g.received_all_count,
                    draft_count: g.draft_count,
                    counterparties,
                    all_entries: g.all_entries,
                }
            })
            .collect();

        groups.sort_by(|a, b| {
            a.is_test_voucher
                .cmp(&b.is_test_voucher)
                .then_with(|| a.display_standard_name.cmp(&b.display_standard_name))
                .then_with(|| (a.role != "guarantor").cmp(&(b.role != "guarantor")))
                .then_with(|| a.role.cmp(&b.role))
        });

        Ok(EndorsementOverview {
            groups,
            own_incomplete_drafts_count,
        })
    }
}

fn pick_representative_instance<'a>(
    instances: &[&'a crate::wallet::instance::VoucherInstance],
) -> Option<&'a crate::wallet::instance::VoucherInstance> {
    let status_prio = |s: &VoucherStatus| -> u8 {
        match s {
            VoucherStatus::Active => 0,
            VoucherStatus::PendingReconciliation { .. } => 1,
            VoucherStatus::Incomplete { .. } => 2,
            VoucherStatus::Endorsed { .. } => 3,
            VoucherStatus::Archived => 4,
            VoucherStatus::Expired => 5,
            VoucherStatus::Quarantined { .. } => 6,
        }
    };
    instances.iter().copied().min_by(|a, b| {
        status_prio(&a.status)
            .cmp(&status_prio(&b.status))
            .then_with(|| a.local_instance_id.cmp(&b.local_instance_id))
    })
}

fn resolve_pubkey_bytes(user_id: &str) -> Option<[u8; 32]> {
    crate::services::crypto::ValidatedUserId::parse_exact(user_id)
        .map(|v| v.public_key().to_bytes())
        .ok()
        .or_else(|| {
            crate::services::crypto::get_pubkey_from_user_id(user_id)
                .map(|pk| pk.to_bytes())
                .ok()
        })
}

fn format_public_profile_name(profile: &crate::models::profile::PublicProfile) -> Option<String> {
    let first = profile.first_name.as_deref().unwrap_or("").trim();
    let last = profile.last_name.as_deref().unwrap_or("").trim();
    let full = match (first.is_empty(), last.is_empty()) {
        (false, false) => format!("{first} {last}"),
        (false, true) => first.to_string(),
        (true, false) => last.to_string(),
        (true, true) => String::new(),
    };
    if !full.is_empty() {
        return Some(full);
    }
    let org = profile.organization.as_deref().unwrap_or("").trim();
    if !org.is_empty() {
        return Some(org.to_string());
    }
    None
}

fn update_valid_until_bounds(
    earliest: &mut Option<String>,
    latest: &mut Option<String>,
    candidate: &str,
) {
    let cand_dt = chrono::DateTime::parse_from_rfc3339(candidate)
        .ok()
        .map(|dt| dt.with_timezone(&chrono::Utc));
    match earliest {
        None => *earliest = Some(candidate.to_string()),
        Some(curr) => {
            let curr_dt = chrono::DateTime::parse_from_rfc3339(curr)
                .ok()
                .map(|dt| dt.with_timezone(&chrono::Utc));
            if matches!((cand_dt, curr_dt), (Some(a), Some(b)) if a < b)
                || (cand_dt.is_none() && candidate < curr.as_str())
            {
                *earliest = Some(candidate.to_string());
            }
        }
    }
    match latest {
        None => *latest = Some(candidate.to_string()),
        Some(curr) => {
            let curr_dt = chrono::DateTime::parse_from_rfc3339(curr)
                .ok()
                .map(|dt| dt.with_timezone(&chrono::Utc));
            if matches!((cand_dt, curr_dt), (Some(a), Some(b)) if a > b)
                || (cand_dt.is_none() && candidate > curr.as_str())
            {
                *latest = Some(candidate.to_string());
            }
        }
    }
}

fn sort_endorsement_entries(entries: &mut [super::types::EndorsementVoucherEntry]) {
    use super::types::EndorsementStatus;
    let status_prio = |s: EndorsementStatus| -> u8 {
        match s {
            EndorsementStatus::Active => 0,
            EndorsementStatus::Draft => 1,
            EndorsementStatus::ExpiredOrSettled => 2,
        }
    };
    entries.sort_by(|a, b| {
        status_prio(a.status)
            .cmp(&status_prio(b.status))
            .then_with(|| {
                let da = chrono::DateTime::parse_from_rfc3339(&a.valid_until)
                    .ok()
                    .map(|dt| dt.with_timezone(&chrono::Utc));
                let db = chrono::DateTime::parse_from_rfc3339(&b.valid_until)
                    .ok()
                    .map(|dt| dt.with_timezone(&chrono::Utc));
                da.cmp(&db).then_with(|| a.valid_until.cmp(&b.valid_until))
            })
            .then_with(|| a.voucher_id.cmp(&b.voucher_id))
    });
}
