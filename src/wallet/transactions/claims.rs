use super::L2TransferMode;
use crate::error::{ValidationError, VoucherCoreError};
use crate::models::profile::UserIdentity;
use crate::models::voucher::Voucher;
use crate::models::voucher_standard_definition::VoucherStandardDefinition;
use crate::services::conflict_manager;
use crate::services::crypto::get_hash;
use crate::services::utils::to_canonical_json;
use crate::wallet::Wallet;
use crate::wallet::instance::VoucherStatus;
use crate::wallet::types::CreateBundleResult;
use rust_decimal::Decimal;
use std::str::FromStr;

impl Wallet {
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
        Self::check_voucher_not_locked_until(&instance.voucher)?;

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
        if temp_wallet.own_fingerprints.history.contains_key(&ds_tag) {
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
            let (claimed, _) = voucher_to_spend.create_claim_transaction_monotonic(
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
            let (split_voucher, split_secrets) = voucher_to_spend.create_transaction_monotonic(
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

            let seed_arr =
                zeroize::Zeroizing::new(crate::services::crypto::decode_bs58_fixed::<32>(
                    &split_secrets.recipient_seed,
                    "split_secrets.recipient_seed",
                )?);
            let (x_eph, p_eph, vk) = crate::services::crypto::derive_stealth_secret_key(
                &identity.signing_key,
                &seed_arr,
            )?;
            let claim_ephem_key = crate::services::crypto::EphemeralKey::Stealth {
                secret_scalar: x_eph,
                public_point: p_eph,
                verifying_key: vk,
                input_seed: *seed_arr,
            };

            let (claimed, _) = split_voucher.create_claim_transaction_monotonic(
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
        let bff_data = crate::models::wallet_event::EventBffData {
            display_currency: display_currency.clone(),
            amount: amount_to_claim.to_string(),
            is_test_voucher: claim_voucher.non_redeemable_test_voucher,
            counterparty_id: Some(guarantor_id.to_string()),
            counterparty_name: None,
        };
        temp_wallet.emit_event(
            crate::models::wallet_event::WalletEventType::TransferSent,
            &claim_local_id,
            &claim_voucher.voucher_id,
            bff_data,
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
            display_standard_name: super::format_bff_name(
                &claim_voucher.voucher_standard.name,
                claim_voucher.non_redeemable_test_voucher,
            ),
            counterparty_id: Some(guarantor_id.to_string()),
            counterparty_name: None,
        }];

        let (forwarded_fps, quarantine_pairs) = temp_wallet
            .select_fingerprints_for_bundle(guarantor_id, std::slice::from_ref(&claim_voucher))?;

        let (bundle_bytes, header) = temp_wallet.create_and_encrypt_transaction_bundle(
            identity,
            vec![claim_voucher],
            guarantor_id,
            notes,
            forwarded_fps,
            quarantine_pairs,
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
}
