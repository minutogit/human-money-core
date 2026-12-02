//! # src/wallet/types.rs
//!
//! Defines public data structures (structs) that serve as "view models"
//! or data containers for the wallet's API interaction.

use crate::models::conflict::TransactionFingerprint;
use crate::models::profile::TransactionBundleHeader;
use crate::models::voucher::Voucher;
use crate::wallet::instance::VoucherStatus;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Internal helper function to format names for the user interface (BFF pattern).
/// Ensures that test vouchers receive a consistent "TEST-" prefix.
pub(crate) fn format_bff_name(raw_name: &str, is_test: bool) -> String {
    let already_test_prefixed = raw_name
        .trim_start()
        .to_ascii_uppercase()
        .starts_with("TEST");
    if is_test && !already_test_prefixed {
        format!("TEST-{}", raw_name)
    } else {
        if !is_test && already_test_prefixed {
            log::warn!(
                "format_bff_name: name '{}' has TEST prefix but is_test=false. \
                 Possible data inconsistency in voucher standard definition.",
                raw_name
            );
        }
        raw_name.to_string()
    }
}

/// Describes a partial transfer from a specific source voucher.
/// Used to define sources (local ID and amount) for a multi-transfer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceTransfer {
    /// The local ID of the voucher from which an amount should be deducted.
    pub local_instance_id: String,
    /// The amount to be deducted from this voucher, as a string.
    pub amount_to_send: String,
}

/// The aggregated request for the universal transfer command.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MultiTransferRequest {
    /// The recipient's user ID.
    pub recipient_id: String,
    /// A list of source vouchers and the amounts to be sent from each (1 to N).
    pub sources: Vec<SourceTransfer>,
    /// Optional notes for the bundle.
    pub notes: Option<String>,
    /// Optional sender profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_profile_name: Option<String>,
    /// Optional: Force or disable privacy mode (only for 'Flexible' standards).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_privacy_mode: Option<bool>,
    /// Optional serialized WOT sync package for trust graph piggybacking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wot_sync_json: Option<String>,
    /// Optional serialized contact card JSON for marketplace piggybacking.
    /// This field is an opaque transport payload, not interpreted by `human-money-core`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_card_json: Option<String>,
}

impl MultiTransferRequest {
    pub fn new(recipient_id: String, sources: Vec<SourceTransfer>) -> Self {
        Self {
            recipient_id,
            sources,
            notes: None,
            sender_profile_name: None,
            use_privacy_mode: None,
            wot_sync_json: None,
            contact_card_json: None,
        }
    }
}

/// Summarizes the results of a transfer per standard.
/// Key: Currency unit (e.g., "Minuto"), Value: Sum as a string (divisible) or count (non-divisible).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub struct TransferSummary {
    /// Aggregated amounts for divisible/summable vouchers (e.g., "10.50 Minuto").
    /// Key: Currency unit (e.g., "Minuto"), Value: Sum as a string.
    #[serde(default)]
    pub summable_amounts: HashMap<String, String>,
    /// Counted units for non-divisible/non-summable vouchers (e.g., "3 loaves").
    /// Key: Currency unit (e.g., "Bread"), Value: Count.
    #[serde(default)]
    pub countable_items: HashMap<String, u32>,
}

impl TransferSummary {
    /// Aggregates a single voucher amount or countable item into this summary using exact
    /// decimal arithmetic (`rust_decimal::Decimal`) and checked overflow handling.
    pub fn add_voucher_entry(
        &mut self,
        display_currency: String,
        amount: &str,
        balances_are_summable: bool,
    ) -> Result<(), crate::Error> {
        use rust_decimal::Decimal;
        use std::str::FromStr;

        if balances_are_summable {
            let current_sum = self
                .summable_amounts
                .entry(display_currency)
                .or_insert_with(|| "0.0".to_string());

            let val1 = Decimal::from_str(current_sum).map_err(|e| {
                crate::Error::Wallet(crate::error::WalletError::InvalidAmount {
                    reason: format!("Invalid decimal amount in summary: {}", e),
                })
            })?;
            let val2 = Decimal::from_str(amount).map_err(|e| {
                crate::Error::Wallet(crate::error::WalletError::InvalidAmount {
                    reason: format!("Invalid decimal amount in transaction: {}", e),
                })
            })?;

            // SECURITY (HMC-SEC-04-01): checked_add to avoid panic on overflow.
            let new_sum = val1.checked_add(val2).ok_or_else(|| {
                crate::Error::Wallet(crate::error::WalletError::AmountOverflow {
                    details: "Amount overflow while aggregating received voucher amounts."
                        .to_string(),
                })
            })?;
            *current_sum = new_sum.to_string();
        } else {
            let count = self.countable_items.entry(display_currency).or_insert(0);
            *count = count.checked_add(1).ok_or_else(|| {
                crate::Error::Wallet(crate::error::WalletError::AmountOverflow {
                    details: "Count overflow while aggregating countable items.".to_string(),
                })
            })?;
        }
        Ok(())
    }
}

/// The result of processing an incoming transaction bundle.
#[derive(Serialize, Deserialize, Debug, Default)]
pub struct ProcessBundleResult {
    pub header: TransactionBundleHeader,
    pub check_result: DoubleSpendCheckResult,
    /// Detailed summary of transferred values (sums and counters).
    #[serde(default)]
    pub transfer_summary: TransferSummary,
    /// List of local IDs of vouchers created or updated in the recipient's
    /// wallet by this transfer.
    #[serde(default)]
    pub involved_vouchers: Vec<String>,
    /// Detailed breakdown of each received voucher.
    #[serde(default)]
    pub involved_vouchers_details: Vec<InvolvedVoucherInfo>,
    /// Optional piggybacked WOT sync package extracted from the bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wot_sync_json: Option<String>,
    /// Optional piggybacked contact card JSON extracted from the bundle.
    /// This field is an opaque transport payload, not interpreted by `human-money-core`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_card_json: Option<String>,
}

/// The result of a double-spend check.
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct DoubleSpendCheckResult {
    pub verifiable_conflicts: HashMap<String, Vec<TransactionFingerprint>>,
    pub unverifiable_warnings: HashMap<String, Vec<TransactionFingerprint>>,
}

/// Contains detailed information about a single voucher involved in a
/// transaction (sending or receiving).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub struct InvolvedVoucherInfo {
    /// The local ID of the voucher instance in the user's wallet.
    pub local_instance_id: String,
    /// The global, immutable ID of the voucher.
    pub voucher_id: String,
    /// Human-readable name of the standard (e.g., "Minuto Voucher").
    pub standard_name: String,
    /// Currency unit (e.g., "Minuto", "Gram").
    pub unit: String,
    /// Amount sent or received from this voucher.
    pub amount: String,
    /// Indicates if the voucher is divisible.
    pub allow_partial_transfers: bool,
    /// Indicates if it is a test voucher.
    pub is_test_voucher: bool,
    /// Formatted currency for display (e.g., "TEST-Minuto").
    pub display_currency: String,
    /// Formatted standard name for display.
    pub display_standard_name: String,
    /// The User ID of the counterparty, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterparty_id: Option<String>,
    /// The profile name of the counterparty, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterparty_name: Option<String>,
}

/// The result of creating a transfer bundle.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub struct CreateBundleResult {
    /// Serialized bytes of the SecureContainer, ready for sending.
    pub bundle_bytes: Vec<u8>,
    /// Unique ID of the created bundle.
    pub bundle_id: String,
    /// Detailed breakdown of each source voucher used in the transaction.
    #[serde(default)]
    pub involved_sources_details: Vec<InvolvedVoucherInfo>,
    /// SECURITY (AUDIT-W4-INT-503): voucher IDs whose committed pre-states
    /// could NOT be written to the forensic archive (best-effort phase,
    /// AUDIT-00-WILDCARD-02). Empty when the forensic archive is complete.
    /// Callers MUST surface a non-empty value: a silently truncated custody
    /// chain weakens offline double-spend forensics for exactly the
    /// fraud-relevant cases.
    #[serde(default)]
    pub forensic_archive_incomplete: Vec<String>,
    /// `true` when an L2-anchored courtesy `redeem` ran past bucket retention (`#14b`) and
    /// intentionally skipped staging an `L2SendIntent` (servers return `410 retention_expired`).
    #[serde(default)]
    pub skipped_l2_past_retention: bool,
}

/// A report summarizing the results of storage cleanup.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct CleanupReport {
    pub expired_fingerprints_removed: usize,
    pub limit_based_fingerprints_removed: usize,
    pub archived_items_removed: usize,
}

/// Serves as a type-safe key for aggregating balances.
/// Distinguishes assets by standard, unit, and test status.
#[derive(Debug, Clone, Hash, Eq, PartialEq)]
pub struct AssetClass {
    pub standard_uuid: String,
    pub unit: String,
    pub is_test_voucher: bool,
}

/// Represents an aggregated balance for a specific voucher standard and currency unit.
/// Used to create a summary dashboard view of balances.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Hash)]
pub struct AggregatedBalance {
    /// Name of the voucher standard (e.g., "Minuto Voucher").
    pub standard_name: String,
    /// Unique UUID of the voucher standard.
    pub standard_uuid: String,
    /// Currency unit of the balance (e.g., "Min", "€").
    pub unit: String,
    /// Total amount formatted as a string.
    pub total_amount: String,
    /// Formatted currency for display (e.g., "TEST-Minuto").
    pub display_currency: String,
    /// Formatted standard name for display.
    pub display_standard_name: String,
    /// Indicates if it is test balance.
    pub is_test_voucher: bool,
}

/// Summary information about an asset class (standard + test status).
/// Primarily used to populate filter dropdowns in the UI.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct AssetClassSummary {
    pub standard_uuid: String,
    pub is_test_voucher: bool,
    pub display_standard_name: String,
    pub display_currency: String,
}

/// A summary view of a voucher for list representations.
///
/// This structure is returned by `AppService::get_voucher_summaries`
/// and provides a concise representation of voucher data without
/// having to transfer the entire, complex `Voucher` object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoucherSummary {
    /// Unique local ID of the voucher instance in the wallet.
    pub local_instance_id: String,
    /// Current status of the voucher (e.g., `Active`, `Archived`).
    pub status: VoucherStatus,
    /// Unique ID of the creator (often a public key).
    pub creator_id: String,
    /// Validity date of the voucher in ISO 8601 format.
    pub valid_until: String,
    /// Current available amount of the voucher as a string.
    pub current_amount: String,
    /// Unit of the voucher value (e.g., "m" for minutes).
    pub unit: String,
    /// Name of the standard this voucher belongs to (e.g., "Minuto Voucher").
    pub raw_standard_name: String,
    /// Unique identifier (UUID) of the standard this voucher belongs to.
    pub voucher_standard_uuid: String,
    /// Number of transactions, excluding the initial `init` transaction.
    pub transaction_count: u32,
    /// Total number of existing signatures (including guarantors).
    pub signatures_count: u32,
    /// Flag indicating if the voucher is collateralized.
    pub has_collateral: bool,
    /// First name of the original creator.
    pub creator_first_name: String,
    /// Last name of the original creator.
    pub creator_last_name: String,
    /// Coarse creator routing geo circles (`0..=3`, canonical `lat:lon:radius_km`).
    #[serde(default)]
    pub creator_geo: Vec<String>,
    /// Marker for whether it is a test voucher.
    pub is_test_voucher: bool,
    /// Formatted currency for display.
    pub display_currency: String,
    /// Formatted standard name for display.
    pub display_standard_name: String,
}

/// A summary view of a double-spend proof for list representations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofOfDoubleSpendSummary {
    pub proof_id: String,
    pub offender_id: String,
    pub fork_point_prev_hash: String,
    pub report_timestamp: String,
    pub local_override: bool,
    pub endorsement_count: usize,
    #[serde(default)]
    pub local_note: Option<String>,
    pub conflict_role: crate::models::conflict::ConflictRole,
    #[serde(default)]
    pub affected_voucher_name: Option<String>,
    #[serde(default)]
    pub display_affected_voucher_name: Option<String>,
    #[serde(default)]
    pub voucher_standard_uuid: Option<String>,
    pub is_test_voucher: bool,
}

/// Result returned when importing a `ProofOfDoubleSpend` (including endorsement merging).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofImportOutcome {
    pub proof_id: String,
    pub already_known: bool,
    pub added_endorsements: usize,
}

/// A detailed view of a voucher including its transaction history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoucherDetails {
    pub local_instance_id: String,
    /// Current status of the voucher (e.g., `Active`, `Archived`).
    pub status: VoucherStatus,
    pub voucher: Voucher,
    /// Formatted currency for display.
    pub display_currency: String,
    /// Formatted standard name for display.
    pub display_standard_name: String,
    /// Indicates if it is a test balance.
    pub is_test_voucher: bool,
}

/// Lifecycle state of an endorsement entry in the endorsement overview.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndorsementStatus {
    Active,
    Draft,
    ExpiredOrSettled,
}

/// Direction of an endorsement relative to the wallet owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EndorsementDirection {
    /// The wallet owner signed someone else's voucher.
    Given,
    /// Someone else signed a voucher created by the wallet owner.
    Received,
}

/// Single voucher endorsement record deduplicated by `(voucher_id, direction, counterparty, role)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorsementVoucherEntry {
    pub local_instance_id: String,
    pub voucher_id: String,
    pub direction: EndorsementDirection,
    pub status: EndorsementStatus,
    pub role: String,
    pub nominal_amount: String,
    pub valid_until: String,
    pub signature_time: Option<String>,
    pub statement: Option<String>,
    pub counterparty_did: String,
    pub counterparty_name: Option<String>,
    pub is_fully_redeemed: bool,
    pub is_quarantined: bool,
}

/// Per-counterparty reciprocity summary within one `(standard_uuid, is_test_voucher, role)` group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorsementCounterpartySummary {
    pub counterparty_key_hex: String,
    pub counterparty_did: String,
    pub counterparty_name: Option<String>,
    pub given_active_amount: String,
    pub given_active_count: u32,
    pub received_active_amount: String,
    pub received_active_count: u32,
    pub net_active_balance: String,
    pub given_all_amount: String,
    pub given_all_count: u32,
    pub received_all_amount: String,
    pub received_all_count: u32,
    pub net_all_balance: String,
    pub draft_count: u32,
    pub earliest_active_valid_until: Option<String>,
    pub latest_active_valid_until: Option<String>,
    pub entries: Vec<EndorsementVoucherEntry>,
}

/// Endorsement overview group scoped strictly to one `(standard_uuid, is_test_voucher, role)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndorsementGroup {
    pub standard_uuid: String,
    pub display_standard_name: String,
    pub display_currency: String,
    pub is_test_voucher: bool,
    pub role: String,
    pub role_category: crate::models::signature::RoleCategory,
    pub carries_liability: bool,
    pub given_active_total: String,
    pub given_active_count: u32,
    pub received_active_total: String,
    pub received_active_count: u32,
    pub given_all_total: String,
    pub given_all_count: u32,
    pub received_all_total: String,
    pub received_all_count: u32,
    pub draft_count: u32,
    pub counterparties: Vec<EndorsementCounterpartySummary>,
    pub all_entries: Vec<EndorsementVoucherEntry>,
}

/// Aggregated overview of all given and received co-signatures in the wallet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct EndorsementOverview {
    pub groups: Vec<EndorsementGroup>,
    pub own_incomplete_drafts_count: u32,
}

#[cfg(test)]
mod tests {
    use super::{TransferSummary, format_bff_name};

    #[test]
    fn test_format_bff_name_normalizes_test_prefix_without_double_prefix() {
        assert_eq!(format_bff_name("FreeTaler", true), "TEST-FreeTaler");
        assert_eq!(format_bff_name("TEST-FreeTaler", true), "TEST-FreeTaler");
        assert_eq!(format_bff_name("  test foo", true), "  test foo");
        assert_eq!(format_bff_name("Minuto", false), "Minuto");
    }

    #[test]
    fn test_h9_transfer_summary_add_voucher_entry_exact_decimals_and_counts() {
        let mut summary = TransferSummary::default();
        summary
            .add_voucher_entry("Min".to_string(), "10.50", true)
            .unwrap();
        summary
            .add_voucher_entry("Min".to_string(), "20.25", true)
            .unwrap();
        summary
            .add_voucher_entry("Bread".to_string(), "1", false)
            .unwrap();
        summary
            .add_voucher_entry("Bread".to_string(), "1", false)
            .unwrap();

        assert_eq!(
            summary.summable_amounts.get("Min").map(String::as_str),
            Some("30.75")
        );
        assert_eq!(summary.countable_items.get("Bread").copied(), Some(2));
    }
}
