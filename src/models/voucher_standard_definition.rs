//! # voucher_standard_definition.rs
//!
//! Defines the Rust data structures for Voucher Standards (`standard.toml`).
//!
//! A Voucher Standard acts as the constitution-like foundation of a specific
//! currency or unit of account. This structure strictly separates unratifiable
//! consensus rules (Immutable Zone) from customizable presentation data (Mutable Zone).
//!
//! ## The Two-Zone Model
//! - **Immutable Zone (`[immutable]`):** Contains all consensus-relevant parameters (identity,
//!   blueprint, features, issuance, CEL rules). The deterministic `logic_hash` (SHA-256) is
//!   calculated from this zone. Any change in this zone results in a new `logic_hash`
//!   and breaks compatibility with previously created vouchers.
//! - **Mutable Zone (`[mutable]`):** Contains UI-relevant metadata, app configurations, and
//!   i18n translations. Changes here do **not** alter the `logic_hash`, but require
//!   renewing the issuer signature in the `[signature]` block.

use crate::error::{StandardDefinitionError, VoucherCoreError};
use crate::services::crypto::{
    ValidatedUserId, decode_bs58_fixed, get_hash, get_pubkey_from_user_id, verify_ed25519,
};
use crate::services::utils::to_canonical_json;
use ed25519_dalek::Signature;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;

pub const BUILTIN_MINUTO_V1_TOML: &str =
    include_str!("../../voucher_standards/minuto_v1/standard.toml");
pub const BUILTIN_FREETALER_V1_TOML: &str =
    include_str!("../../voucher_standards/freetaler_v1/standard.toml");
/// Current canonical schema version for `standard.toml` (`VoucherStandardDefinition`).
pub const CURRENT_STANDARD_SCHEMA_VERSION: u32 = 1;

fn is_valid_bcp47_short_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    (2..=8).contains(&bytes.len())
        && bytes.iter().all(|b| b.is_ascii_lowercase() || *b == b'-')
        && !tag.starts_with('-')
        && !tag.ends_with('-')
        && !tag.contains("--")
}

/// Defines a dynamic CEL (Common Expression Language) rule.
///
/// Dynamic rules allow deep inspection during voucher validation
/// that goes beyond the declarative fast path.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DynamicRule {
    /// The CEL expression to execute (e.g. `Voucher.signatures.exists(...)` or `Voucher.transactions.all(...)`).
    pub expression: String,
    /// The error message returned when the CEL expression evaluates to `false`.
    pub message: String,
}

/// Contains the unique identity attributes of a standard.
///
/// This data resides in the Immutable Zone and is cryptographically bound to the `logic_hash`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct ImmutableIdentity {
    /// The economic anchor as UUID v4 (e.g. `"123e4567-e89b-12d3-a456-426614174000"`).
    /// Survives standard updates as long as the currency remains economically identical.
    pub uuid: String,
    /// The official name of the standard (e.g. `"Minuto"`).
    pub name: String,
    /// The canonical `did:key` identity of the authoritative standard issuer.
    /// Bound into `[immutable]` so only this issuer key can sign updates to `[mutable]`.
    #[serde(default)]
    pub issuer_id: String,
}

/// The privacy and transparency mode for L1 transactions.
///
/// Controls how transaction data may be processed and obfuscated on Layer 1.
/// Serde serialization uses `snake_case`.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyMode {
    /// Transactions are fully public and traceable.
    #[default]
    Public,
    /// Transactions enforce zero-knowledge proofs / stealth addresses for obfuscation.
    Stealth,
    /// The sender/user can choose between public and obfuscated per transaction.
    Flexible,
}

/// Fixed initial values and base properties for vouchers of this standard.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct ImmutableBlueprint {
    /// The canonical nominal unit of the voucher (e.g. `"Minuto"`, `"Taler"`).
    pub unit: String,
    /// Optional short currency abbreviation (fallback: `unit`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abbreviation: Option<String>,
    /// Optional open collateral type identifier (e.g. `"physical_asset:silver"`, `"fiat_escrow"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collateral_type: Option<String>,
}

/// Controls functional behavior and restrictions in wallet software.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct ImmutableFeatures {
    /// Allows partial transfers (`split`). If `false`, the voucher can only be transferred in its entirety.
    pub allow_partial_transfers: bool,
    /// Fungibility and balance aggregation rule: defines whether vouchers of this standard represent
    /// interchangeable/summable currency units (`true`) or distinct non-fungible certificates (`false`).
    /// Directly controls balance and transfer aggregation (`TransferSummary`) in core logic and is therefore
    /// an essential part of the immutable `logic_hash`.
    pub balances_are_summable: bool,
    /// Maximum number of decimal places (`0` for integers like minutes, `2` for currencies).
    pub amount_decimal_places: u8,
    /// Transparency and privacy mode (`public`, `stealth`, `flexible`).
    pub privacy_mode: PrivacyMode,
    /// Allowed transaction types for vouchers of this standard (e.g. `["init", "transfer", "split"]`).
    pub allowed_t_types: Vec<String>,
    /// Restricts all vouchers under this standard to non-redeemable test vouchers.
    #[serde(default)]
    pub test_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_transfer_amount: Option<String>,
}

/// Rules for creating and issuing new vouchers (Issuance Firewall).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct ImmutableIssuance {
    /// ISO 8601 duration ranges for allowed total validity durations [Min, Max] (e.g. `["P1Y", "P5Y"]`).
    pub validity_duration_range: Vec<String>,
    /// Circulation firewall: Required remaining validity duration upon creation/issuance (e.g. `"P1Y"`).
    pub issuance_minimum_validity_duration: String,
    /// Required number of additional signatures (e.g. guarantors, auditors, witnesses) [Min, Max] (e.g. `[2, 2]` or `[0, 0]`).
    pub additional_signatures_range: Vec<u32>,
    /// Allowed signature roles for additional signatures (e.g. `["guarantor"]`, `["auditor"]`, `["witness"]`).
    pub allowed_signature_roles: Vec<String>,
    /// Consensus rule for rounding up the expiration date (`"P1D"`, `"P1M"`, `"P3M"`, `"P6M"`, `"P1Y"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub round_up_validity_to: Option<String>,
}

/// The unratifiable consensus zone (`[immutable]`).
///
/// All data contained here directly feeds into the deterministic SHA-256 `logic_hash`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct ImmutableZone {
    /// Identity attributes (UUID, name, abbreviation).
    pub identity: ImmutableIdentity,
    /// Base configuration and redemption type.
    pub blueprint: ImmutableBlueprint,
    /// Functional scope and wallet restrictions.
    pub features: ImmutableFeatures,
    /// Rules for voucher creation and co-signers.
    pub issuance: ImmutableIssuance,
    /// Dynamic CEL validation rules for deep inspection.
    #[serde(default)]
    pub custom_rules: HashMap<String, DynamicRule>,
}

/// Issuer metadata for discoverability and documentation.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct MutableMetadata {
    /// Official name of the issuing organization or community.
    pub issuer_name: String,
    /// Optional website URL for the standard's homepage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage_url: Option<String>,
    /// Optional web URL for legal or technical documentation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub documentation_url: Option<String>,
    /// Keywords for categorization in standard directories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keywords: Vec<String>,
}

/// App and UX recommendations for wallet clients.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct MutableAppConfig {
    /// Recommended default value for the validity duration in the creation form (ISO 8601, e.g. `"P5Y"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_validity_duration: Option<String>,
}

/// Language-bundled localized standard texts (`[mutable.i18n.<lang>]`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct LocalizedStandardText {
    /// Main contract description (non-empty for required `"en"` base language).
    pub description: String,
    /// Legal notices or fine print.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footnote: Option<String>,
    /// Description of the collateral mechanism.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collateral_description: Option<String>,
    /// Localized singular unit label for UI display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_singular: Option<String>,
    /// Localized plural unit label for UI display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit_plural: Option<String>,
    /// Localized custom CEL rule messages keyed by `immutable.custom_rules.<rule_id>`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rule_messages: BTreeMap<String, String>,
}

/// The customizable presentation zone (`[mutable]`).
///
/// Changes in this zone do **not** alter the `logic_hash`. They allow the issuer to
/// update descriptions, links, or i18n texts without invalidating existing vouchers.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MutableZone {
    /// Monotonically increasing revision number (`>= 1`) enabling safe in-place updates.
    pub revision: u64,
    /// Issuer metadata and links.
    pub metadata: MutableMetadata,
    /// UX defaults.
    #[serde(default)]
    pub app_config: MutableAppConfig,
    /// Language-bundled localized texts keyed by BCP-47 short tags (e.g. `"en"`, `"de"`).
    #[serde(default)]
    pub i18n: BTreeMap<String, LocalizedStandardText>,
}

impl Default for MutableZone {
    fn default() -> Self {
        Self {
            revision: 1,
            metadata: MutableMetadata::default(),
            app_config: MutableAppConfig::default(),
            i18n: BTreeMap::new(),
        }
    }
}

/// Contains the cryptographic signature proving the authenticity of the standard.
/// The signing key is bound to `immutable.identity.issuer_id`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct SignatureBlock {
    /// The Base58-encoded Ed25519 signature over the canonical content of the standard file.
    pub signature: String,
}

/// The main struct encapsulating the entire signed voucher standard definition.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VoucherStandardDefinition {
    /// Top-level TOML schema version (`1`).
    pub schema_version: u32,
    /// Immutable consensus core (determines the `logic_hash`).
    pub immutable: ImmutableZone,
    /// Customizable metadata and i18n translations.
    pub mutable: MutableZone,
    /// Cryptographic signature of the issuer (optional for incompletely loaded or unsigned standards).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureBlock>,
}

impl Default for VoucherStandardDefinition {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_STANDARD_SCHEMA_VERSION,
            immutable: ImmutableZone::default(),
            mutable: MutableZone::default(),
            signature: None,
        }
    }
}

impl VoucherStandardDefinition {
    /// Computes the deterministic logic_hash over the `[immutable]` zone ONLY.
    pub fn compute_logic_hash(&self) -> Result<String, VoucherCoreError> {
        let canonical_json_immutable = to_canonical_json(&self.immutable)?;
        Ok(get_hash(canonical_json_immutable.as_bytes()))
    }

    /// Verifies the Ed25519 issuer signature against the canonical JSON representation
    /// of the entire standard (excluding the signature block itself), using
    /// `immutable.identity.issuer_id` as the sole authoritative signing identity.
    pub fn verify_signature(&self) -> Result<bool, VoucherCoreError> {
        let signature_block = self.signature.as_ref().ok_or({
            VoucherCoreError::Standard(StandardDefinitionError::MissingSignatureBlock)
        })?;

        let mut body = self.clone();
        body.signature = None;
        let canonical_json_all = to_canonical_json(&body)?;
        let signature_hash = get_hash(canonical_json_all.as_bytes());

        let signature_array = decode_bs58_fixed::<64>(&signature_block.signature, "signature")
            .map_err(|e| {
                VoucherCoreError::Standard(StandardDefinitionError::SignatureDecode(e.to_string()))
            })?;
        let signature = Signature::from_bytes(&signature_array);

        let public_key =
            *ValidatedUserId::parse_exact(&self.immutable.identity.issuer_id)?.public_key();

        #[cfg(feature = "test-utils")]
        {
            if crate::is_signature_bypass_active() {
                return Ok(true);
            }
        }

        Ok(verify_ed25519(
            &public_key,
            signature_hash.as_bytes(),
            &signature,
        ))
    }

    /// Parses and verifies a TOML string into `(VoucherStandardDefinition, logic_hash)`.
    pub fn from_toml(toml_str: &str) -> Result<(Self, String), VoucherCoreError> {
        Self::from_toml_with_issuer_pin(toml_str, None)
    }

    /// Parses and verifies a TOML string with optional trust-on-first-use issuer pinning.
    ///
    /// Enforces that `immutable.identity.issuer_id` matches the caller-supplied
    /// pinned issuer key when present.
    pub fn from_toml_with_issuer_pin(
        toml_str: &str,
        pinned_issuer_id: Option<&str>,
    ) -> Result<(Self, String), VoucherCoreError> {
        let standard: VoucherStandardDefinition = match toml::from_str(toml_str) {
            Ok(std) => std,
            Err(orig_err) => {
                crate::services::utils::probe_future_toml_schema_version(
                    toml_str,
                    "voucher_standard",
                    CURRENT_STANDARD_SCHEMA_VERSION,
                )?;
                return Err(orig_err.into());
            }
        };
        crate::services::utils::check_schema_version(
            "voucher_standard",
            standard.schema_version,
            CURRENT_STANDARD_SCHEMA_VERSION,
        )?;

        if !standard.verify_signature()? {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidSignature,
            ));
        }

        if let Some(expected_issuer_id) = pinned_issuer_id {
            let expected_pk = get_pubkey_from_user_id(expected_issuer_id)
                .map_err(|e| crate::error::ValidationError::InvalidCreatorId(e.to_string()))?;
            let actual_pk = get_pubkey_from_user_id(&standard.immutable.identity.issuer_id)
                .map_err(|e| crate::error::ValidationError::InvalidCreatorId(e.to_string()))?;
            if expected_pk.to_bytes() != actual_pk.to_bytes() {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::IssuerPinViolation,
                ));
            }
        }

        standard.validate_invariants()?;

        let logic_hash = standard.compute_logic_hash()?;
        Ok((standard, logic_hash))
    }

    /// Validates structural bounds and numeric invariants of the standard definition,
    /// including a strictly canonical `issuer_id`, non-empty UUID / unit, `"en"` i18n base,
    /// and custom rules.
    pub fn validate_invariants(&self) -> Result<(), VoucherCoreError> {
        // Authoritative issuer identity must always be present and strictly canonical.
        ValidatedUserId::parse_exact(&self.immutable.identity.issuer_id)?;
        if self.immutable.identity.uuid.trim().is_empty() {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(
                    "standard uuid must not be empty".to_string(),
                ),
            ));
        }
        if self.immutable.blueprint.unit.trim().is_empty() {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(
                    "immutable.blueprint.unit must not be empty".to_string(),
                ),
            ));
        }
        let en_block = self.mutable.i18n.get("en").ok_or_else(|| {
            VoucherCoreError::Standard(StandardDefinitionError::InvalidFormat(
                "mutable.i18n.en block is required".to_string(),
            ))
        })?;
        if en_block.description.trim().is_empty() {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(
                    "mutable.i18n.en.description must not be empty".to_string(),
                ),
            ));
        }
        for (rule_id, rule) in &self.immutable.custom_rules {
            if rule.expression.trim().is_empty() {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidFormat(format!(
                        "custom_rules entry '{}' expression must not be empty",
                        rule_id
                    )),
                ));
            }
        }
        self.validate_draft_invariants()
    }

    /// Validates structural bounds and numeric invariants of an unsigned draft standard
    /// definition without requiring `issuer_id` or `uuid` to already be populated.
    pub fn validate_draft_invariants(&self) -> Result<(), VoucherCoreError> {
        if self.mutable.revision < 1 {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat("mutable.revision must be >= 1".to_string()),
            ));
        }

        if let Some(abbr) = &self.immutable.blueprint.abbreviation
            && (abbr.trim().is_empty() || abbr.trim() != abbr)
        {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(
                    "immutable.blueprint.abbreviation must be non-empty and trimmed".to_string(),
                ),
            ));
        }
        if let Some(col) = &self.immutable.blueprint.collateral_type
            && (col.trim().is_empty() || col.trim() != col)
        {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(
                    "immutable.blueprint.collateral_type must be non-empty and trimmed".to_string(),
                ),
            ));
        }
        if !self.immutable.blueprint.unit.is_empty()
            && self.immutable.blueprint.unit.trim() != self.immutable.blueprint.unit
        {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(
                    "immutable.blueprint.unit must not have leading or trailing whitespace"
                        .to_string(),
                ),
            ));
        }

        for lang in self.mutable.i18n.keys() {
            if !is_valid_bcp47_short_tag(lang) {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidFormat(format!(
                        "mutable.i18n language key '{}' must be a valid lowercase BCP-47 tag (2..=8 chars)",
                        lang
                    )),
                ));
            }
        }

        // Fail-Fast validation for amount_decimal_places (AUDIT-W5-HARDEN)
        if self.immutable.features.amount_decimal_places > 18 {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(format!(
                    "amount_decimal_places must be between 0 and 18, got {}",
                    self.immutable.features.amount_decimal_places
                )),
            ));
        }

        // Fail-Fast validation for standard UUID delimiter/whitespace injection (AUDIT-W5-HARDEN / P1-OP-09)
        let uuid = &self.immutable.identity.uuid;
        if uuid.contains("::") {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(
                    "standard uuid must not contain '::'".to_string(),
                ),
            ));
        }
        if !uuid.is_empty()
            && (uuid.trim() != uuid || uuid.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(
                    "standard uuid must not contain whitespace or control characters".to_string(),
                ),
            ));
        }

        // Fail-Fast validation for custom_rules CEL syntax on non-empty expressions
        for (rule_id, rule) in &self.immutable.custom_rules {
            if rule_id.trim().is_empty() {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidFormat(
                        "custom_rules identifier must not be empty".to_string(),
                    ),
                ));
            }
            if !rule.expression.trim().is_empty() {
                crate::services::dynamic_policy_engine::DynamicPolicyEngine::validate_cel_syntax(
                    &rule.expression,
                )
                .map_err(|e| {
                    VoucherCoreError::Standard(StandardDefinitionError::InvalidFormat(format!(
                        "invalid CEL syntax in custom rule '{}': {:?}",
                        rule_id, e
                    )))
                })?;
            }
        }

        // Fail-Fast validation for min_transfer_amount (AUDIT-WC-EABA-02)
        if let Some(min_str) = &self.immutable.features.min_transfer_amount {
            let min_val = Decimal::from_str(min_str).map_err(|e| {
                VoucherCoreError::Standard(StandardDefinitionError::InvalidMinTransferAmount(
                    format!("Cannot parse min_transfer_amount '{}': {}", min_str, e),
                ))
            })?;
            if min_val <= Decimal::ZERO {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidMinTransferAmount(format!(
                        "min_transfer_amount must be strictly positive (> 0), got '{}'",
                        min_str
                    )),
                ));
            }
            let max_decimals = self.immutable.features.amount_decimal_places as u32;
            if min_val.scale() > max_decimals {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidMinTransferAmount(format!(
                        "min_transfer_amount '{}' has {} decimal places, which exceeds allowed amount_decimal_places ({})",
                        min_str,
                        min_val.scale(),
                        max_decimals
                    )),
                ));
            }
        }

        // S03-F8: Fail-Fast validation for [immutable.issuance] ranges, durations, and roles.
        let epoch_ref = chrono::DateTime::<chrono::Utc>::from_timestamp(0, 0)
            .expect("UNIX epoch is always a valid DateTime");
        let issuance = &self.immutable.issuance;

        if !issuance.validity_duration_range.is_empty() {
            if issuance.validity_duration_range.len() != 2 {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidFormat(format!(
                        "validity_duration_range must be empty or contain [min, max], got {} elements",
                        issuance.validity_duration_range.len()
                    )),
                ));
            }
            let min_dt = crate::services::utils::add_iso8601_duration(
                epoch_ref,
                &issuance.validity_duration_range[0],
            )
            .map_err(|e| {
                VoucherCoreError::Standard(StandardDefinitionError::InvalidFormat(format!(
                    "invalid min duration in validity_duration_range: {}",
                    e
                )))
            })?;
            let max_dt = crate::services::utils::add_iso8601_duration(
                epoch_ref,
                &issuance.validity_duration_range[1],
            )
            .map_err(|e| {
                VoucherCoreError::Standard(StandardDefinitionError::InvalidFormat(format!(
                    "invalid max duration in validity_duration_range: {}",
                    e
                )))
            })?;
            if min_dt > max_dt {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidFormat(format!(
                        "validity_duration_range min ('{}') exceeds max ('{}')",
                        issuance.validity_duration_range[0], issuance.validity_duration_range[1]
                    )),
                ));
            }
        }

        if !issuance.issuance_minimum_validity_duration.is_empty() {
            crate::services::utils::add_iso8601_duration(
                epoch_ref,
                &issuance.issuance_minimum_validity_duration,
            )
            .map_err(|e| {
                VoucherCoreError::Standard(StandardDefinitionError::InvalidFormat(format!(
                    "invalid issuance_minimum_validity_duration: {}",
                    e
                )))
            })?;
        }

        if let Some(rounding) = &issuance.round_up_validity_to {
            crate::services::utils::round_up_date(epoch_ref, rounding).map_err(|e| {
                VoucherCoreError::Standard(StandardDefinitionError::InvalidFormat(format!(
                    "invalid round_up_validity_to: {}",
                    e
                )))
            })?;
        }

        if !issuance.additional_signatures_range.is_empty() {
            if issuance.additional_signatures_range.len() != 2 {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidFormat(format!(
                        "additional_signatures_range must be empty or contain [min, max], got {} elements",
                        issuance.additional_signatures_range.len()
                    )),
                ));
            }
            if issuance.additional_signatures_range[0] > issuance.additional_signatures_range[1] {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidFormat(format!(
                        "additional_signatures_range min ({}) exceeds max ({})",
                        issuance.additional_signatures_range[0],
                        issuance.additional_signatures_range[1]
                    )),
                ));
            }
        }

        for role in &issuance.allowed_signature_roles {
            if role.is_empty() || role.trim() != role {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidFormat(format!(
                        "allowed_signature_roles entry '{}' must be non-empty and trimmed",
                        role
                    )),
                ));
            }
            if role.eq_ignore_ascii_case("creator") {
                return Err(VoucherCoreError::Standard(
                    StandardDefinitionError::InvalidFormat(
                        "allowed_signature_roles must not include reserved role 'creator'"
                            .to_string(),
                    ),
                ));
            }
        }

        let min_sigs = issuance
            .additional_signatures_range
            .first()
            .copied()
            .unwrap_or(0);
        if min_sigs > 0 && issuance.allowed_signature_roles.is_empty() {
            return Err(VoucherCoreError::Standard(
                StandardDefinitionError::InvalidFormat(
                    "allowed_signature_roles must not be empty when additional_signatures_range requires >= 1 signature"
                        .to_string(),
                ),
            ));
        }

        Ok(())
    }

    /// Resolves localized text block according to fallback cascade:
    /// exact tag -> base tag (e.g. `de-AT` -> `de`) -> `"en"` -> first available entry.
    pub fn localized(&self, lang: &str) -> Option<&LocalizedStandardText> {
        if self.mutable.i18n.is_empty() {
            return None;
        }
        let norm = lang.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            if let Some(entry) = self.mutable.i18n.get(&norm) {
                return Some(entry);
            }
            if let Some((base, _)) = norm.split_once('-')
                && let Some(entry) = self.mutable.i18n.get(base)
            {
                return Some(entry);
            }
        }
        self.mutable
            .i18n
            .get("en")
            .or_else(|| self.mutable.i18n.values().next())
    }

    /// Returns the localized UI display form of the unit (`unit_singular` / `unit_plural`),
    /// falling back to canonical `immutable.blueprint.unit`.
    pub fn display_unit(&self, lang: &str, is_plural: bool) -> &str {
        if let Some(loc) = self.localized(lang) {
            if is_plural {
                if let Some(p) = loc.unit_plural.as_deref() {
                    return p;
                }
            }
            if let Some(s) = loc.unit_singular.as_deref() {
                return s;
            }
        }
        &self.immutable.blueprint.unit
    }

    /// Returns the short currency abbreviation, falling back to canonical `unit`.
    pub fn display_abbreviation(&self) -> &str {
        self.immutable
            .blueprint
            .abbreviation
            .as_deref()
            .unwrap_or(&self.immutable.blueprint.unit)
    }

    /// Resolves a custom CEL rule message in `lang`, falling back to `"en"` `rule_messages`
    /// and finally to `immutable.custom_rules[rule_id].message`.
    pub fn resolve_rule_message(&self, rule_id: &str, lang: &str) -> Option<&str> {
        if let Some(msg) = self
            .localized(lang)
            .and_then(|loc| loc.rule_messages.get(rule_id))
            .filter(|m| !m.trim().is_empty())
        {
            return Some(msg.as_str());
        }
        if let Some(msg) = self
            .mutable
            .i18n
            .get("en")
            .and_then(|loc| loc.rule_messages.get(rule_id))
            .filter(|m| !m.trim().is_empty())
        {
            return Some(msg.as_str());
        }
        self.immutable
            .custom_rules
            .get(rule_id)
            .map(|r| r.message.as_str())
    }
}
