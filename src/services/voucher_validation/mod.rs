mod chain;
mod identity;
pub mod pipeline;
mod rules;
mod signatures;

use crate::error::{ValidationError, VoucherCoreError};
use crate::models::voucher::Voucher;
use crate::models::voucher_standard_definition::VoucherStandardDefinition;

pub use chain::*;
pub use identity::*;
pub use pipeline::{StandardRegistry, ValidationPipeline};
pub use rules::*;
pub use signatures::*;

/// Validates the common structural and business-rule aspects of a voucher
/// (Nominal, Hash, Anti-Spoofing, Date Logic, Validity Duration, Transaction
/// Types, Rules, Signatures, Privacy Mode, Transactions).
///
/// This is the shared kernel extracted for deduplication between
/// [`validate_voucher_against_standard`] and
/// [`pipeline::ValidationPipeline::step1_standard_and_nominal`].
/// It deliberately excludes standard-identity checks (UUID/hash binding),
/// which are handled separately by the caller (different verification contexts).
pub fn validate_voucher_structure(
    voucher: &Voucher,
    standard: &VoucherStandardDefinition,
) -> Result<(), VoucherCoreError> {
    identity::verify_nominal_value(voucher, standard)?;
    identity::verify_standard_name(voucher, standard)?;
    identity::verify_voucher_hash(voucher)?;
    voucher.creator_profile.validate_geo()?;
    identity::verify_anti_spoofing(voucher)?;
    identity::verify_test_only_policy(voucher, standard)?;

    let creation_dt = chrono::DateTime::parse_from_rfc3339(&voucher.creation_date)
        .map_err(|_| ValidationError::InvalidDateLogic {
            creation: voucher.creation_date.clone(),
            valid_until: voucher.valid_until.clone(),
        })?
        .with_timezone(&chrono::Utc);
    let valid_until_dt = chrono::DateTime::parse_from_rfc3339(&voucher.valid_until)
        .map_err(|_| ValidationError::InvalidDateLogic {
            creation: voucher.creation_date.clone(),
            valid_until: voucher.valid_until.clone(),
        })?
        .with_timezone(&chrono::Utc);

    if valid_until_dt < creation_dt {
        return Err(ValidationError::InvalidDateLogic {
            creation: voucher.creation_date.clone(),
            valid_until: voucher.valid_until.clone(),
        }
        .into());
    }

    identity::verify_validity_duration(voucher, standard)?;
    rules::validate_transaction_types(voucher, standard)?;

    let privacy_mode = &standard.immutable.features.privacy_mode;
    chain::validate_privacy_mode(voucher, privacy_mode)?;
    chain::verify_transactions(voucher, standard)?;
    let (additional_sig_count, role_counts) =
        signatures::verify_attached_signatures_and_bounds(voucher, standard)?;

    let failing_rules = rules::get_failing_custom_rules(voucher, standard)?;
    if !failing_rules.is_empty() {
        return Err(ValidationError::BusinessRuleViolated(failing_rules[0].clone()).into());
    }

    signatures::verify_minimum_signature_counts(
        voucher,
        standard,
        additional_sig_count,
        &role_counts,
    )?;
    Ok(())
}

/// Main function for validating a voucher against its standard.
/// This is the central orchestrator that invokes all subordinate validation steps.
pub fn validate_voucher_against_standard(
    voucher: &Voucher,
    standard: &VoucherStandardDefinition,
) -> Result<(), VoucherCoreError> {
    identity::verify_standard_identity(voucher, standard)?;
    validate_voucher_structure(voucher, standard)
}

#[cfg(test)]
mod anti_spoofing_tests {
    use super::*;
    use crate::models::voucher::Voucher;

    /// Attack invariant: `verify_anti_spoofing` permits `TEST-` currency unit on
    /// test vouchers (baseline) and rejects it on live vouchers with `DeceptiveNaming`.
    #[test]
    fn test_validation_rejects_live_voucher_with_test_prefix_currency() {
        let mut voucher = Voucher::default();
        voucher.non_redeemable_test_voucher = true;
        voucher.nominal_value.unit = "TEST-Euro".to_string();
        identity::verify_anti_spoofing(&voucher)
            .expect("test-marked voucher with TEST- prefix unit baseline must pass");

        voucher.non_redeemable_test_voucher = false;
        let result = identity::verify_anti_spoofing(&voucher);
        match result {
            Err(VoucherCoreError::Validation(ValidationError::DeceptiveNaming { reason })) => {
                assert!(reason.contains("Currency unit 'TEST-Euro'"));
            }
            _ => panic!("Expected DeceptiveNaming error, got {:?}", result),
        }
    }

    /// Attack invariant: `verify_anti_spoofing` permits `test_` standard name on
    /// test vouchers (baseline) and rejects it on live vouchers with `DeceptiveNaming`.
    #[test]
    fn test_validation_rejects_live_voucher_with_test_prefix_standard() {
        let mut voucher = Voucher::default();
        voucher.non_redeemable_test_voucher = true;
        voucher.voucher_standard.name = "test_minuto".to_string();
        identity::verify_anti_spoofing(&voucher)
            .expect("test-marked voucher with test_ prefix standard baseline must pass");

        voucher.non_redeemable_test_voucher = false;
        let result = identity::verify_anti_spoofing(&voucher);
        match result {
            Err(VoucherCoreError::Validation(ValidationError::DeceptiveNaming { reason })) => {
                assert!(reason.contains("Standard name 'test_minuto'"));
            }
            _ => panic!("Expected DeceptiveNaming error, got {:?}", result),
        }
    }
}
