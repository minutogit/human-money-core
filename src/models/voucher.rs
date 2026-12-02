//! # voucher.rs
//!
//! Defines the core data structures for the universal voucher container format.
//! These structures exactly map the JSON schema defined in `llm-context.md`
//! and use `serde` for serialization and deserialization.

use crate::error::VoucherCoreError;
use crate::models::profile::{PublicProfile, UserIdentity};
use crate::models::voucher_standard_definition::VoucherStandardDefinition;
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::str::FromStr;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub use crate::wallet::instance::VoucherInstance;

/// Default L2 history retention duration appended after `valid_until` when setting `init.deletable_at`.
pub const DEFAULT_L2_HISTORY_RETENTION: &str = "P3M";

/// Current canonical schema version for `Voucher` documents.
pub const CURRENT_VOUCHER_SCHEMA_VERSION: u32 = 1;

/// Helper structure bundling all necessary data for creating a new voucher.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub struct NewVoucherData {
    pub validity_duration: Option<String>,
    pub non_redeemable_test_voucher: bool,
    pub nominal_value: ValueDefinition,
    pub collateral: Option<Collateral>,
    pub creator_profile: PublicProfile,
    /// Opaque 32-byte Layer-2 committee anchor (`SHA-256` of Rev-1 `AnchorManifest`),
    /// or `None` for offline-only (`N = 0`) vouchers.
    ///
    /// **Architectural Invariant (ADR-001):** Permanently opaque, backend-agnostic 32-byte
    /// commitment. Sync-Locks hash `HUMOCO_ANCHOR_MANIFEST_V1\0`; future L2 backends (e.g., HMNN)
    /// mint distinct domain tags without changing the Layer-1 `Voucher` schema.
    #[serde(with = "humoco_proto::types::serde_hex_opt_32")]
    pub layer2_anchor: Option<[u8; 32]>,
    /// Optional per-voucher minimum signature counts keyed by role (e.g. `{"guarantor": 5}`).
    /// Must use roles allowed by the standard, positive counts (`>= 1`), and sum `<= max_sigs`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub required_signatures: BTreeMap<String, u32>,
}

/// Contains the sensitive secrets generated during transaction creation.
/// These MUST be securely stored by the caller (Wallet) as they are only
/// present in the voucher in encrypted or hashed form.
#[derive(Debug, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct TransactionSecrets {
    /// Base58 blinding seed; combine with the recipient identity via derive_owned_ephemeral_key.
    pub recipient_seed: String,
    /// Base58 blinding seed for the sender's change output.
    pub change_seed: Option<String>,
}

/// The ID used for anonymous participants in transactions.
pub const ANONYMOUS_ID: &str = "anonymous";

pub const MAX_PATH_DEPTH: usize = 256;
pub const CONSOLIDATION_ZONE_THRESHOLD: usize = 128;

/// Defines the standard to which a voucher belongs.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct VoucherStandard {
    /// The name of the standard (e.g. "Minuto-Gutschein").
    pub name: String,
    /// The unique identifier (UUID) of the standard.
    pub uuid: String,
    /// The hash of the canonicalized standard definition binding this voucher to a specific version.
    pub standard_definition_hash: String,
}

/// Defines a value (amount and unit),
/// used for nominal values or collateral.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct ValueDefinition {
    pub unit: String,
    pub amount: String,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub abbreviation: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Defines the (optional) collateral/backing of a voucher (extension point for physical assets or fiat).
///
/// Design note:
/// For standards using `collateral_type = "personal_guarantee"` (e.g. Minuto), this object remains
/// `None` by default, as the backing is natively represented via the cryptographic signatures
/// of guarantors (`signatures`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct Collateral {
    /// The fields 'unit', 'amount', 'abbreviation', 'description'
    /// are embedded directly from ValueDefinition.
    #[serde(flatten)]
    pub value: ValueDefinition,

    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub collateral_type: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub redeem_condition: Option<String>,
}

/// Detailed address information.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub struct Address {
    /// Street.
    pub street: String,
    /// House number.
    pub house_number: String,
    /// Postal code.
    pub zip_code: String,
    /// City.
    pub city: String,
    /// Country.
    pub country: String,
    /// Full, formatted address.
    pub full_address: String,
}

impl Address {
    /// Trims all address components, rebuilds `full_address` cleanly from non-empty
    /// parts, and returns `None` when every component is empty.
    pub fn normalized_non_empty(self) -> Option<Self> {
        let street = self.street.trim().to_string();
        let house_number = self.house_number.trim().to_string();
        let zip_code = self.zip_code.trim().to_string();
        let city = self.city.trim().to_string();
        let country = self.country.trim().to_string();
        let raw_full = self.full_address.trim().to_string();

        if street.is_empty()
            && house_number.is_empty()
            && zip_code.is_empty()
            && city.is_empty()
            && country.is_empty()
            && raw_full.is_empty()
        {
            return None;
        }

        let street_line = [street.as_str(), house_number.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let city_line = [zip_code.as_str(), city.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        let computed_full = [street_line.as_str(), city_line.as_str(), country.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", ");

        let full_address = if !computed_full.is_empty() {
            computed_full
        } else {
            raw_full
        };

        Some(Self {
            street,
            house_number,
            zip_code,
            city,
            country,
            full_address,
        })
    }
}

/// Data for the identity trap (fraud detection).
///
/// # V5 Protocol (Publicly Verifiable Pedersen-VRF Sigma Proof)
/// A spend transaction stores a publicly verifiable Pedersen-VRF Sigma proof
/// linking `E = (x + h) * G`, `C = x * G + h * B`, and `P_i = x * (G + tau_i * H_mu)`:
///
/// - `commitment_c` = $C$ (32 bytes, compressed point, Base58)
/// - `trap_p` = $P_i$ (32 bytes, compressed point, Base58)
/// - `sigma_c`, `sigma_z_x`, `sigma_z_h` = compact 96-byte Sigma proof scalars (Base58)
///
/// where $\tau_i = H(\text{"HMC\_SST\_V5\_TAU"} \parallel ds\_tag \parallel t\_id)$.
/// Before a collision each transaction is zero-knowledge (privacy under DDH);
/// two colliding spends sharing `(ds_tag, E, C)` with distinct `t_id`s expose
/// the offender's permanent `did:key` autonomously without any `VictimWitnessDisclosure`.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct TrapData {
    pub ds_tag: String,
    /// Pedersen commitment $C = X + h \cdot B$ (compressed canonical point, Base58, 32B raw).
    pub commitment_c: String,
    /// SST V5 trap evaluation point $P_i = x \cdot (G + \tau_i \cdot H_\mu)$ (compressed canonical point, Base58, 32B raw).
    pub trap_p: String,
    /// Sigma-proof Fiat-Shamir challenge scalar $c$ (canonical scalar, Base58, 32B raw).
    pub sigma_c: String,
    /// Sigma-proof response scalar $z_x = k_x + c \cdot x$ (canonical scalar, Base58, 32B raw).
    pub sigma_z_x: String,
    /// Sigma-proof response scalar $z_h = k_h + c \cdot h$ (canonical scalar, Base58, 32B raw).
    pub sigma_z_h: String,
}

/// The decrypted payload of the privacy guard.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default, Zeroize, ZeroizeOnDrop)]
pub struct RecipientPayload {
    /// The sender's full composite DID.
    pub sender_permanent_did: String,
    /// The target prefix (e.g. "creator:fY7") for validation.
    pub target_prefix: String,
    /// Timestamp of creation.
    pub timestamp: u64,
    /// The seed for the next ephemeral key.
    pub next_key_seed: String,
    /// Opening of the spent input's identity-bound key (private handover only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_key_seed: Option<String>,
}

/// Represents a single transaction in the voucher's transaction chain.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Transaction {
    /// Unique ID of the transaction.
    pub t_id: String,
    /// Type of transaction. Empty for a full transfer, "init" for creation, "split" for partial amounts.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub t_type: String,
    /// Timestamp of the transaction in ISO 8601 format.
    pub t_time: String,

    // --- TECHNICAL LAYER (Layer 2 - Always present) ---
    /// The hash of the previous private-public key or transaction hash.
    pub prev_hash: String,

    /// The hash of the recipient's ephemeral public key (private key).
    /// ALWAYS exists, even if recipient_id is public.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiver_ephemeral_pub_hash: Option<String>,

    /// SHA3-256 hash of the recipient's Pedersen commitment $C = X + h \cdot B$.
    /// Required on every output including `init`, and bound into `t_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receiver_commitment_hash: Option<String>,

    // --- SOCIAL LAYER (Layer 1 - Dependent on Privacy Mode) ---
    /// ID of the transaction sender.
    /// Optional, dependent on Privacy Mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_id: Option<String>,

    /// The signature executed by the identity key (sender_id).
    /// Must be present if sender_id is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_identity_signature: Option<String>,

    /// ID of the transaction recipient.
    /// Can be public (did:key) or anonymized.
    pub recipient_id: String,

    /// The amount moved in this transaction.
    pub amount: String,
    /// The remaining amount with the sender after a split. Only present for `t_type: "split"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_remaining_amount: Option<String>,

    // --- Layer 2 & Privacy Fields ---
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_ephemeral_pub: Option<String>, // The revealed key (preimage) for L2 signature

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_ephemeral_pub_hash: Option<String>, // The anchor hash for change amount

    /// SHA3-256 hash of the change Pedersen commitment $C_{chg}$ (`Some` iff `t_type == "split"`).
    /// Bound into `t_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_commitment_hash: Option<String>,

    /// Public blinding scalar $h_0$ for `t_type == "init"` (canonical scalar, Base58).
    /// Present iff `t_type == "init"`, and bound into `t_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub genesis_blinding_scalar: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_guard: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trap_data: Option<TrapData>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer2_signature: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deletable_at: Option<String>,
}

/// Represents a universal signature (formerly AdditionalSignature)
/// attached to the voucher. It can be semantically distinguished
/// via the `role` field (e.g. "guarantor").
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct VoucherSignature {
    /// The unique ID of the voucher to which this signature refers.
    pub voucher_id: String,
    /// The unique ID of this signature.
    pub signature_id: String,
    /// Unique ID of the additional signer.
    pub signer_id: String,

    /// The digital signature.
    pub signature: String,
    /// Timestamp of the signature in ISO 8601 format.
    pub signature_time: String,
    /// Defines the role or purpose of this signature (e.g. "guarantor", "notary").
    pub role: String,

    /// Optional detailed profile information about the signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<PublicProfile>,

    /// Optional short signer statement (e.g. reference number, quota/audit note; max 200 chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
}

impl VoucherSignature {
    /// Calculates the deterministic `signature_id` for this signature.
    ///
    /// The ID is the length-prefixed SHA3-256 hash of the canonical JSON
    /// representation (with `signature_id` and `signature` cleared) concatenated
    /// with the genesis transaction context hash (`init_tx_hash` for the creator,
    /// or `init_t_id` for additional / detached signatures).
    pub fn calculate_signature_id(&self, bound_hash: &str) -> Result<String, VoucherCoreError> {
        let mut sig_clone = self.clone();
        sig_clone.signature_id.clear();
        sig_clone.signature.clear();
        let json_str = crate::services::utils::to_canonical_json(&sig_clone)?;
        Ok(crate::services::crypto::get_hash_from_slices(&[
            json_str.as_bytes(),
            bound_hash.as_bytes(),
        ]))
    }
}

/// The main struct representing the universal voucher container.
/// It combines all other structures and fields according to the general JSON schema.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Voucher {
    /// Wire schema version (`1`).
    pub schema_version: u32,
    /// Defines the standard followed by this voucher.
    pub voucher_standard: VoucherStandard,
    /// The unique ID of this specific voucher.
    pub voucher_id: String,
    /// A random nonce to make the first `prev_hash` unpredictable.
    pub voucher_nonce: String,
    /// The creation date of the voucher in ISO 8601 format.
    pub creation_date: String,
    /// The expiration date of the voucher in ISO 8601 format.
    pub valid_until: String,
    /// A flag indicating whether this is a non-redeemable test voucher.
    pub non_redeemable_test_voucher: bool,
    /// Opaque 32-byte Layer-2 committee anchor (`SHA-256` of Rev-1 `AnchorManifest`),
    /// or `None` for offline-only (`N = 0`) vouchers. Covered by `voucher_id` and never interpreted by Layer 1.
    ///
    /// **Architectural Invariant (ADR-001):** Permanently opaque, backend-agnostic commitment;
    /// future L2 backends (e.g., HMNN) attach via separate anchor domain tags without altering L1.
    #[serde(with = "humoco_proto::types::serde_hex_opt_32")]
    pub layer2_anchor: Option<[u8; 32]>,
    /// Defines the nominal value of the voucher.
    pub nominal_value: ValueDefinition,
    /// Optional collateral/backing information for the voucher (typically `None` for personal_guarantee).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collateral: Option<Collateral>,
    /// Detailed information about the creator of the voucher.
    #[serde(rename = "creator")]
    pub creator_profile: PublicProfile,
    /// A chronological list of all transactions of this voucher.
    pub transactions: Vec<Transaction>,
    /// An array for all signatures (incl. guarantors).
    pub signatures: Vec<VoucherSignature>,
    /// Optional per-voucher minimum signature counts keyed by role (e.g. `{"guarantor": 5}`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub required_signatures: BTreeMap<String, u32>,
}

impl Default for Voucher {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_VOUCHER_SCHEMA_VERSION,
            voucher_standard: VoucherStandard::default(),
            voucher_id: String::new(),
            voucher_nonce: String::new(),
            creation_date: String::new(),
            valid_until: String::new(),
            non_redeemable_test_voucher: false,
            layer2_anchor: None,
            nominal_value: ValueDefinition::default(),
            collateral: None,
            creator_profile: PublicProfile::default(),
            transactions: Vec::new(),
            signatures: Vec::new(),
            required_signatures: BTreeMap::new(),
        }
    }
}

impl ValueDefinition {
    /// Validates that the scale/precision of `amount` does not exceed the allowed decimal places of this value.
    pub fn validate_precision(&self, amount: &Decimal) -> Result<(), VoucherCoreError> {
        let allowed = Decimal::from_str(&self.amount)?.scale();
        if amount.scale() > allowed {
            Err(VoucherCoreError::AmountPrecisionExceeded {
                allowed,
                found: amount.scale(),
            })
        } else {
            Ok(())
        }
    }

    /// Formats the given `amount` with the canonical decimal places of this value definition.
    pub fn format_amount(&self, amount: &Decimal) -> String {
        let allowed = Decimal::from_str(&self.amount)
            .map(|d| d.scale())
            .unwrap_or(0);
        format!("{:.1$}", amount, allowed as usize)
    }
}

impl Voucher {
    pub fn hop_depth(&self) -> usize {
        self.transactions.len().saturating_sub(1)
    }

    /// Creates a new `Voucher` using the given identity.
    pub fn create(
        identity: &UserIdentity,
        standard: &VoucherStandardDefinition,
        standard_hash: &str,
        mut data: NewVoucherData,
    ) -> Result<Self, VoucherCoreError> {
        if data.creator_profile.id.is_none() {
            data.creator_profile.id = Some(identity.user_id.clone());
        }
        Self::create_with_key(data, standard, standard_hash, &identity.signing_key)
    }

    /// Creates a new `Voucher` using the creator's signing key.
    pub fn create_with_key(
        data: NewVoucherData,
        verified_standard: &VoucherStandardDefinition,
        standard_hash: &str,
        creator_signing_key: &SigningKey,
    ) -> Result<Self, VoucherCoreError> {
        if verified_standard.immutable.blueprint.unit.is_empty() {
            return Err(VoucherCoreError::InvalidTemplateValue(
                "immutable.blueprint.unit cannot be empty".to_string(),
            ));
        }
        if verified_standard.immutable.features.test_only && !data.non_redeemable_test_voucher {
            return Err(
                crate::error::ValidationError::TestVoucherRequiredForStandard {
                    standard_name: verified_standard.immutable.identity.name.clone(),
                    uuid: verified_standard.immutable.identity.uuid.clone(),
                }
                .into(),
            );
        }
        data.creator_profile.validate_geo()?;

        crate::services::voucher_validation::validate_required_signatures_policy(
            &data.required_signatures,
            verified_standard,
        )?;

        let creation_date_str = crate::services::utils::get_current_timestamp();
        let mut nonce_bytes = [0u8; 16];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = bs58::encode(nonce_bytes).into_string();
        let creation_dt = chrono::DateTime::parse_from_rfc3339(&creation_date_str)
            .map_err(|e| {
                crate::Error::Wallet(crate::error::WalletError::InvalidCreationDate {
                    reason: format!("Failed to parse creation date: {}", e),
                })
            })?
            .with_timezone(&chrono::Utc);

        let duration_str = data
            .validity_duration
            .as_deref()
            .or(verified_standard
                .mutable
                .app_config
                .default_validity_duration
                .as_deref())
            .ok_or_else(|| {
                crate::Error::Wallet(crate::error::WalletError::InvalidDuration {
                    reason: "No validity duration specified and no default found in standard."
                        .to_string(),
                })
            })?;

        let initial_valid_until_dt =
            crate::services::utils::add_iso8601_duration(creation_dt, duration_str)?;

        let min_duration_opt = Some(
            &verified_standard
                .immutable
                .issuance
                .issuance_minimum_validity_duration,
        );

        if let Some(min_duration_str) = min_duration_opt
            && !min_duration_str.is_empty()
        {
            let required_end_dt =
                crate::services::utils::add_iso8601_duration(creation_dt, min_duration_str)?;
            if initial_valid_until_dt < required_end_dt {
                return Err(VoucherCoreError::InvalidValidityDuration(format!(
                    "Initial validity ({}) is less than the required minimum standard validity ({}).",
                    initial_valid_until_dt.to_rfc3339(),
                    required_end_dt.to_rfc3339()
                )));
            }
        }

        if let Some(min_duration_str) = verified_standard
            .immutable
            .issuance
            .validity_duration_range
            .first()
            && !min_duration_str.is_empty()
        {
            let min_allowed_dt =
                crate::services::utils::add_iso8601_duration(creation_dt, min_duration_str)?;
            if initial_valid_until_dt < min_allowed_dt {
                return Err(VoucherCoreError::InvalidValidityDuration(format!(
                    "Initial validity ({}) is less than the minimum allowed standard validity range ({}).",
                    initial_valid_until_dt.to_rfc3339(),
                    min_allowed_dt.to_rfc3339()
                )));
            }
        }

        if let Some(max_duration_str) = verified_standard
            .immutable
            .issuance
            .validity_duration_range
            .get(1)
            && !max_duration_str.is_empty()
        {
            let max_allowed_dt =
                crate::services::utils::add_iso8601_duration(creation_dt, max_duration_str)?;
            if initial_valid_until_dt > max_allowed_dt {
                return Err(VoucherCoreError::InvalidValidityDuration(format!(
                    "Initial validity ({}) exceeds the maximum allowed standard validity ({}).",
                    initial_valid_until_dt.to_rfc3339(),
                    max_allowed_dt.to_rfc3339()
                )));
            }
        }

        let final_valid_until_dt = if let Some(rounding_str) =
            &verified_standard.immutable.issuance.round_up_validity_to
        {
            crate::services::utils::round_up_date(initial_valid_until_dt, rounding_str)?
        } else {
            initial_valid_until_dt
        };
        let mut final_nominal_value = data.nominal_value;
        final_nominal_value.unit = verified_standard.immutable.blueprint.unit.clone();

        if final_nominal_value.abbreviation.is_none() {
            final_nominal_value.abbreviation =
                Some(verified_standard.display_abbreviation().to_string());
        }

        let final_collateral = data.collateral.map(|user_collateral| Collateral {
            value: user_collateral.value,
            collateral_type: verified_standard
                .immutable
                .blueprint
                .collateral_type
                .clone(),
            redeem_condition: None,
        });

        let voucher_standard = VoucherStandard {
            name: verified_standard.immutable.identity.name.clone(),
            uuid: verified_standard.immutable.identity.uuid.clone(),
            standard_definition_hash: standard_hash.to_string(),
        };

        let mut temp_voucher = Voucher {
            schema_version: CURRENT_VOUCHER_SCHEMA_VERSION,
            voucher_standard,
            voucher_id: "".to_string(),
            voucher_nonce: nonce,
            creation_date: creation_date_str.clone(),
            valid_until: final_valid_until_dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            non_redeemable_test_voucher: data.non_redeemable_test_voucher,
            layer2_anchor: data.layer2_anchor,
            nominal_value: final_nominal_value,
            collateral: final_collateral,
            creator_profile: data.creator_profile,
            transactions: vec![],
            signatures: vec![],
            required_signatures: data.required_signatures,
        };

        let creator_id = temp_voucher
            .creator_profile
            .id
            .as_ref()
            .ok_or_else(|| {
                crate::Error::Wallet(crate::error::WalletError::InvariantViolation {
                    message: "Creator profile must have an ID".to_string(),
                })
            })?
            .clone();

        let voucher_json_for_signing = crate::services::utils::to_canonical_json(&temp_voucher)?;
        let voucher_hash = crate::services::crypto::get_hash(voucher_json_for_signing);

        temp_voucher.voucher_id = voucher_hash.clone();

        let mut init_transaction = Transaction {
            t_id: "".to_string(),
            prev_hash: {
                let voucher_id_bytes = crate::services::crypto::decode_bs58_fixed::<32>(
                    &temp_voucher.voucher_id,
                    "voucher_id",
                )?;
                let nonce_bytes = crate::services::crypto::decode_bs58_fixed::<16>(
                    &temp_voucher.voucher_nonce,
                    "voucher_nonce",
                )?;
                crate::services::crypto::get_hash_from_slices(&[&voucher_id_bytes, &nonce_bytes])
            },
            t_type: "init".to_string(),
            t_time: creation_date_str.clone(),
            sender_id: Some(creator_id.clone()),
            recipient_id: creator_id.clone(),
            amount: "".to_string(),
            sender_remaining_amount: None,
            receiver_ephemeral_pub_hash: None,
            receiver_commitment_hash: None,
            sender_ephemeral_pub: None,
            privacy_guard: None,
            trap_data: None,
            layer2_signature: None,
            deletable_at: Some(
                crate::services::utils::add_iso8601_duration(
                    final_valid_until_dt,
                    DEFAULT_L2_HISTORY_RETENTION,
                )?
                .to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
            ),
            change_ephemeral_pub_hash: None,
            change_commitment_hash: None,
            genesis_blinding_scalar: None,
            sender_identity_signature: None,
        };

        let decimal_places = verified_standard.immutable.features.amount_decimal_places as u32;

        let initial_amount = Decimal::from_str(&temp_voucher.nominal_value.amount)?;
        if initial_amount.normalize().scale() > decimal_places {
            return Err(VoucherCoreError::AmountPrecisionExceeded {
                allowed: decimal_places,
                found: initial_amount.normalize().scale(),
            });
        }
        if initial_amount <= Decimal::ZERO {
            return Err(VoucherCoreError::InvalidNominalValue);
        }
        init_transaction.amount = format!("{:.1$}", initial_amount, decimal_places as usize);

        let creator_prefix = crate::services::crypto::get_prefix_from_user_id(&creator_id);
        let (genesis_secret, genesis_public) = crate::services::crypto::derive_ephemeral_key_pair(
            creator_signing_key,
            &nonce_bytes,
            "genesis",
            creator_prefix,
        )?;
        let genesis_pub_str = bs58::encode(genesis_public.to_bytes()).into_string();
        init_transaction.sender_ephemeral_pub = Some(genesis_pub_str.clone());

        let holder = crate::services::crypto::derive_holder_ephemeral_key(
            creator_signing_key,
            &nonce_bytes,
            creator_prefix,
        )?;
        let holder_anchor_hash =
            crate::services::crypto::get_hash(holder.verifying_key().to_bytes());
        let holder_commit_hash = crate::services::crypto::get_hash(holder.commitment_bytes()?);
        let holder_h0 = holder.blinding_scalar()?;
        init_transaction.receiver_ephemeral_pub_hash = Some(holder_anchor_hash);
        init_transaction.receiver_commitment_hash = Some(holder_commit_hash);
        init_transaction.genesis_blinding_scalar =
            Some(bs58::encode(holder_h0.to_bytes()).into_string());

        let tx_json_for_id = crate::services::utils::to_canonical_json(&init_transaction)?;
        let init_t_id = crate::services::crypto::get_hash(tx_json_for_id);
        init_transaction.t_id = init_t_id.clone();

        let t_id_32 =
            crate::services::crypto::decode_bs58_fixed::<32>(&init_transaction.t_id, "t_id")?;

        let sender_pub_32 =
            crate::services::crypto::decode_bs58_fixed::<32>(&genesis_pub_str, "sender_pub")?;

        let challenge_ds_tag = init_transaction.t_id.clone();

        let encrypted_timestamp =
            crate::services::conflict_manager::encrypt_transaction_timestamp(&init_transaction)?;
        let created_at_ms = crate::services::utils::parse_timestamp_ms(&init_transaction.t_time)?;

        let payload_hash = crate::services::l2_gateway::calculate_l2_payload_hash_raw(
            crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
            &challenge_ds_tag,
            &t_id_32,
            &sender_pub_32,
            crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
            crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
            crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
            crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
            crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
            encrypted_timestamp,
            created_at_ms,
            init_transaction.deletable_at.as_deref(),
            "",
        );

        let l2_sig_bytes = crate::services::crypto::sign_ed25519(&genesis_secret, &payload_hash);
        init_transaction.layer2_signature =
            Some(bs58::encode(l2_sig_bytes.to_bytes()).into_string());

        let identity_sig_bytes =
            crate::services::crypto::sign_ed25519(creator_signing_key, &t_id_32);
        init_transaction.sender_identity_signature =
            Some(bs58::encode(identity_sig_bytes.to_bytes()).into_string());

        // SECURITY (FIX 3): The creator signature MUST bind the complete, canonical
        // state of the genesis transaction (including its layer2 and sender_identity
        // signatures). This prevents signer-malleability evasion where a creator
        // re-randomizes signatures to forge diverging prev_hash and ds_tag chains.
        let init_tx_hash = crate::services::crypto::get_hash(
            crate::services::utils::to_canonical_json(&init_transaction)?,
        );

        let mut creator_sig_obj = VoucherSignature {
            voucher_id: voucher_hash.clone(),
            signature_id: "".to_string(),
            signer_id: creator_id.clone(),
            signature: "".to_string(),
            signature_time: creation_date_str.clone(),
            role: "creator".to_string(),
            details: None,
            statement: None,
        };

        creator_sig_obj.signature_id = creator_sig_obj.calculate_signature_id(&init_tx_hash)?;
        let creator_signature = crate::services::crypto::sign_ed25519(
            creator_signing_key,
            creator_sig_obj.signature_id.as_bytes(),
        );
        creator_sig_obj.signature = bs58::encode(creator_signature.to_bytes()).into_string();

        temp_voucher.signatures.push(creator_sig_obj);
        temp_voucher.transactions.push(init_transaction);

        Ok(temp_voucher)
    }

    /// Creates a 'redeem' transaction transferring the full spendable balance back to the creator.
    #[allow(clippy::too_many_arguments)]
    pub fn create_redeem_transaction(
        &self,
        standard: &VoucherStandardDefinition,
        sender_id: &str,
        sender_permanent_key: &SigningKey,
        sender_ephemeral_key: impl Into<crate::services::crypto::EphemeralKey>,
        recipient_id: &str,
        amount_to_send_str: &str,
        use_privacy_mode: Option<bool>,
    ) -> Result<(Voucher, TransactionSecrets), VoucherCoreError> {
        self.create_transaction_internal(
            standard,
            sender_id,
            sender_permanent_key,
            &sender_ephemeral_key.into(),
            recipient_id,
            amount_to_send_str,
            use_privacy_mode,
            Some("redeem"),
            false,
        )
    }

    /// Creates a 'redeem' transaction guaranteeing strict timestamp monotonicity relative to the
    /// preceding transaction, even under frozen or sub-microsecond clocks.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_redeem_transaction_monotonic(
        &self,
        standard: &VoucherStandardDefinition,
        sender_id: &str,
        sender_permanent_key: &SigningKey,
        sender_ephemeral_key: impl Into<crate::services::crypto::EphemeralKey>,
        recipient_id: &str,
        amount_to_send_str: &str,
        use_privacy_mode: Option<bool>,
    ) -> Result<(Voucher, TransactionSecrets), VoucherCoreError> {
        self.create_transaction_internal(
            standard,
            sender_id,
            sender_permanent_key,
            &sender_ephemeral_key.into(),
            recipient_id,
            amount_to_send_str,
            use_privacy_mode,
            Some("redeem"),
            true,
        )
    }

    /// Creates a 'claim' (`Tx_claim`) transaction transferring the full spendable balance to a voucher guarantor.
    #[allow(clippy::too_many_arguments)]
    pub fn create_claim_transaction(
        &self,
        standard: &VoucherStandardDefinition,
        sender_id: &str,
        sender_permanent_key: &SigningKey,
        sender_ephemeral_key: impl Into<crate::services::crypto::EphemeralKey>,
        guarantor_id: &str,
        amount_to_send_str: &str,
        use_privacy_mode: Option<bool>,
    ) -> Result<(Voucher, TransactionSecrets), VoucherCoreError> {
        self.create_transaction_internal(
            standard,
            sender_id,
            sender_permanent_key,
            &sender_ephemeral_key.into(),
            guarantor_id,
            amount_to_send_str,
            use_privacy_mode,
            Some("claim"),
            false,
        )
    }

    /// Creates a 'claim' transaction guaranteeing strict timestamp monotonicity relative to the
    /// preceding transaction, even under frozen or sub-microsecond clocks.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_claim_transaction_monotonic(
        &self,
        standard: &VoucherStandardDefinition,
        sender_id: &str,
        sender_permanent_key: &SigningKey,
        sender_ephemeral_key: impl Into<crate::services::crypto::EphemeralKey>,
        guarantor_id: &str,
        amount_to_send_str: &str,
        use_privacy_mode: Option<bool>,
    ) -> Result<(Voucher, TransactionSecrets), VoucherCoreError> {
        self.create_transaction_internal(
            standard,
            sender_id,
            sender_permanent_key,
            &sender_ephemeral_key.into(),
            guarantor_id,
            amount_to_send_str,
            use_privacy_mode,
            Some("claim"),
            true,
        )
    }

    /// Creates a Wallet-initiated transaction guaranteeing strict timestamp monotonicity relative to
    /// the preceding transaction, even under frozen or sub-microsecond clocks.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_transaction_monotonic(
        &self,
        standard: &VoucherStandardDefinition,
        sender_id: &str,
        sender_permanent_key: &SigningKey,
        sender_ephemeral_key: impl Into<crate::services::crypto::EphemeralKey>,
        recipient_id: &str,
        amount_to_send_str: &str,
        use_privacy_mode: Option<bool>,
    ) -> Result<(Voucher, TransactionSecrets), VoucherCoreError> {
        self.create_transaction_internal(
            standard,
            sender_id,
            sender_permanent_key,
            &sender_ephemeral_key.into(),
            recipient_id,
            amount_to_send_str,
            use_privacy_mode,
            None,
            true,
        )
    }

    /// Creates a 'transfer' transaction.
    #[allow(clippy::too_many_arguments)]
    pub fn create_transfer_transaction(
        &self,
        standard: &VoucherStandardDefinition,
        sender_id: &str,
        sender_permanent_key: &SigningKey,
        sender_ephemeral_key: impl Into<crate::services::crypto::EphemeralKey>,
        recipient_id: &str,
        amount_to_send_str: &str,
        use_privacy_mode: Option<bool>,
    ) -> Result<(Voucher, TransactionSecrets), VoucherCoreError> {
        self.create_transaction_internal(
            standard,
            sender_id,
            sender_permanent_key,
            &sender_ephemeral_key.into(),
            recipient_id,
            amount_to_send_str,
            use_privacy_mode,
            Some("transfer"),
            false,
        )
    }

    /// Creates a new transaction on this voucher.
    #[allow(clippy::too_many_arguments)]
    pub fn create_transaction(
        &self,
        standard: &VoucherStandardDefinition,
        sender_id: &str,
        sender_permanent_key: &SigningKey,
        sender_ephemeral_key: impl Into<crate::services::crypto::EphemeralKey>,
        recipient_id: &str,
        amount_to_send_str: &str,
        use_privacy_mode: Option<bool>,
    ) -> Result<(Voucher, TransactionSecrets), VoucherCoreError> {
        self.create_transaction_internal(
            standard,
            sender_id,
            sender_permanent_key,
            &sender_ephemeral_key.into(),
            recipient_id,
            amount_to_send_str,
            use_privacy_mode,
            None,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn create_transaction_internal(
        &self,
        standard: &VoucherStandardDefinition,
        sender_id: &str,
        sender_permanent_key: &SigningKey,
        sender_ephemeral_key: &crate::services::crypto::EphemeralKey,
        recipient_id: &str,
        amount_to_send_str: &str,
        use_privacy_mode: Option<bool>,
        explicit_t_type: Option<&str>,
        monotonic_after_prev: bool,
    ) -> Result<(Voucher, TransactionSecrets), VoucherCoreError> {
        crate::services::voucher_validation::validate_voucher_against_standard(self, standard)?;

        let validated_sender = crate::services::crypto::ValidatedUserId::parse(sender_id)?;
        let validated_recipient = crate::services::crypto::ValidatedUserId::parse(recipient_id)?;
        let sender_id = validated_sender.as_str();
        let recipient_id = validated_recipient.as_str();

        self.validate_issuance_firewall(standard, sender_id, recipient_id)?;

        let decimal_places = standard.immutable.features.amount_decimal_places as u32;

        let revealed_pub_bytes = sender_ephemeral_key.verifying_key().to_bytes();
        let revealed_pub_hash = crate::services::crypto::get_hash(revealed_pub_bytes);

        let spendable_balance =
            self.spendable_balance_for_user(sender_id, standard, Some(&revealed_pub_hash))?;

        let amount_to_send = Decimal::from_str(amount_to_send_str)?;
        let normalized_scale = amount_to_send.normalize().scale();
        if normalized_scale > decimal_places {
            return Err(VoucherCoreError::AmountPrecisionExceeded {
                allowed: decimal_places,
                found: normalized_scale,
            });
        }

        if amount_to_send <= Decimal::ZERO {
            return Err(crate::Error::Wallet(
                crate::error::WalletError::InvariantViolation {
                    message: "Transaction amount must be positive.".to_string(),
                },
            ));
        }
        if amount_to_send > spendable_balance {
            return Err(VoucherCoreError::InsufficientFunds {
                available: spendable_balance,
                needed: amount_to_send,
            });
        }

        let is_to_creator = self.is_to_creator(recipient_id);

        let in_consolidation_zone =
            self.transactions.len() >= crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD;

        let mut t_time = crate::services::utils::get_current_timestamp();
        let mut t_time_dt = chrono::DateTime::parse_from_rfc3339(&t_time)
            .map_err(|e| {
                crate::Error::Wallet(crate::error::WalletError::InvalidTimestamp {
                    reason: format!("Failed to parse transaction timestamp: {}", e),
                })
            })?
            .with_timezone(&chrono::Utc);
        if monotonic_after_prev
            && let Some(prev_last) = self.transactions.last()
            && let Ok(prev_dt) = crate::services::voucher_validation::parse_rfc3339_instant(
                &prev_last.t_time,
                "Transaction",
                &prev_last.t_id,
            )
        {
            let prev_utc = prev_dt.with_timezone(&chrono::Utc);
            if t_time_dt <= prev_utc {
                t_time_dt = prev_utc + chrono::Duration::milliseconds(1);
                t_time = t_time_dt.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string();
            }
        }
        let created_at_ms = crate::services::utils::parse_timestamp_ms(&t_time)?;

        let min_duration_str = &standard
            .immutable
            .issuance
            .issuance_minimum_validity_duration;
        let is_expired_issuance = if !min_duration_str.is_empty() {
            if let Ok(valid_until_dt) = chrono::DateTime::parse_from_rfc3339(&self.valid_until) {
                let valid_until_utc = valid_until_dt.with_timezone(&chrono::Utc);
                if let Ok(min_required_dt) =
                    crate::services::utils::add_iso8601_duration(t_time_dt, min_duration_str)
                {
                    valid_until_utc < min_required_dt
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        let is_post_expiry = chrono::DateTime::parse_from_rfc3339(&self.valid_until)
            .ok()
            .is_some_and(|vu| vu.with_timezone(&chrono::Utc) <= t_time_dt);

        let auto_redeem = is_to_creator && (in_consolidation_zone || is_expired_issuance);

        let (t_type, sender_remaining_amount) = match explicit_t_type {
            Some("redeem") => {
                if !is_to_creator {
                    return Err(crate::error::ValidationError::InvalidRedeemRecipient {
                        recipient: recipient_id.to_string(),
                        creator: self.creator_profile.id.clone().unwrap_or_default(),
                    }
                    .into());
                }
                if amount_to_send != spendable_balance {
                    return Err(crate::Error::Wallet(
                        crate::error::WalletError::InvariantViolation {
                            message:
                                "Redeem transaction must consume the entire spendable balance."
                                    .to_string(),
                        },
                    ));
                }
                ("redeem".to_string(), None)
            }
            Some("claim") => {
                if !self.is_guarantor_user_id(recipient_id) {
                    return Err(crate::error::ValidationError::InvalidClaimRecipient {
                        recipient: recipient_id.to_string(),
                    }
                    .into());
                }
                if amount_to_send != spendable_balance {
                    return Err(crate::Error::Wallet(
                        crate::error::WalletError::InvariantViolation {
                            message:
                                "Claim transaction must consume the entire spendable balance (use a split first for partial guarantor claims)."
                                    .to_string(),
                        },
                    ));
                }
                ("claim".to_string(), None)
            }
            Some("transfer") => {
                if amount_to_send < spendable_balance {
                    if !standard.immutable.features.allow_partial_transfers {
                        return Err(VoucherCoreError::VoucherPartialTransferNotAllowed);
                    }
                    let remaining = spendable_balance - amount_to_send;
                    if remaining.normalize().scale() > decimal_places {
                        return Err(VoucherCoreError::AmountPrecisionExceeded {
                            allowed: decimal_places,
                            found: remaining.normalize().scale(),
                        });
                    }
                    (
                        "split".to_string(),
                        Some(format!("{:.1$}", remaining, decimal_places as usize)),
                    )
                } else {
                    ("transfer".to_string(), None)
                }
            }
            _ => {
                if amount_to_send < spendable_balance {
                    if !standard.immutable.features.allow_partial_transfers {
                        return Err(VoucherCoreError::VoucherPartialTransferNotAllowed);
                    }
                    let remaining = spendable_balance - amount_to_send;
                    if remaining.normalize().scale() > decimal_places {
                        return Err(VoucherCoreError::AmountPrecisionExceeded {
                            allowed: decimal_places,
                            found: remaining.normalize().scale(),
                        });
                    }
                    (
                        "split".to_string(),
                        Some(format!("{:.1$}", remaining, decimal_places as usize)),
                    )
                } else if auto_redeem {
                    ("redeem".to_string(), None)
                } else {
                    ("transfer".to_string(), None)
                }
            }
        };

        if is_post_expiry && t_type != "redeem" {
            return Err(crate::error::ValidationError::VoucherExpired {
                valid_until: self.valid_until.clone(),
                tx_time: t_time,
            }
            .into());
        }

        if !standard
            .immutable
            .features
            .allowed_t_types
            .contains(&t_type)
        {
            return Err(crate::error::ValidationError::TransactionTypeNotAllowed {
                t_type,
                allowed: standard.immutable.features.allowed_t_types.clone(),
            }
            .into());
        }

        let last_tx = self
            .transactions
            .last()
            .ok_or_else(|| crate::Error::Wallet(crate::error::WalletError::MissingTransactions))?;
        let prev_hash =
            crate::services::crypto::get_hash(crate::services::utils::to_canonical_json(last_tx)?);

        let (final_sender_id, recipient_id_check) = match standard.immutable.features.privacy_mode {
            crate::models::voucher_standard_definition::PrivacyMode::Stealth => {
                (None, ANONYMOUS_ID.to_string())
            }
            crate::models::voucher_standard_definition::PrivacyMode::Flexible => {
                let actually_private = use_privacy_mode.unwrap_or(false);
                let s_id = if actually_private {
                    None
                } else {
                    Some(sender_id.to_string())
                };
                (s_id, ANONYMOUS_ID.to_string())
            }
            crate::models::voucher_standard_definition::PrivacyMode::Public => {
                if use_privacy_mode.unwrap_or(false) {
                    return Err(crate::Error::Wallet(
                        crate::error::WalletError::InvariantViolation {
                            message: "Cannot use privacy mode on a public standard".to_string(),
                        },
                    ));
                }
                let recipient_is_did =
                    recipient_id.starts_with("did:") || recipient_id.contains("@did:");
                if !recipient_is_did {
                    return Err(crate::Error::Wallet(
                        crate::error::WalletError::InvariantViolation {
                            message: "Public mode requires DID recipient.".to_string(),
                        },
                    ));
                }
                if sender_id == ANONYMOUS_ID {
                    return Err(crate::Error::Wallet(
                        crate::error::WalletError::InvariantViolation {
                            message: "Public mode forbids anonymous sender.".to_string(),
                        },
                    ));
                }
                (Some(sender_id.to_string()), recipient_id.to_string())
            }
        };

        let sender_ephemeral_pub =
            bs58::encode(sender_ephemeral_key.verifying_key().to_bytes()).into_string();

        let mut recipient_seed = zeroize::Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *recipient_seed);

        let recipient_ed_pk = *validated_recipient.public_key();
        // Step 1: Derive receiver (E_recv, C_recv) and optional split-change (E_chg, C_chg).
        let (p_eph, c_eph) =
            crate::services::crypto::derive_stealth_output_pair(&recipient_ed_pk, &recipient_seed)?;
        let receiver_ephemeral_pub_hash = Some(crate::services::crypto::get_hash(
            p_eph.compress().as_bytes(),
        ));
        let receiver_commitment_hash = Some(crate::services::crypto::get_hash(
            c_eph.compress().as_bytes(),
        ));

        let (change_ephemeral_pub_hash, change_commitment_hash, change_key_seed_opt) =
            if t_type == "split" {
                let change_signing_key = crate::services::crypto::derive_deterministic_change_key(
                    sender_permanent_key,
                    sender_id,
                    &prev_hash,
                )?;
                let change_pub = change_signing_key.verifying_key();
                let change_hash = crate::services::crypto::get_hash(change_pub.to_bytes());
                let change_commit_hash =
                    crate::services::crypto::get_hash(change_signing_key.commitment_bytes()?);
                let change_seed = zeroize::Zeroizing::new(change_signing_key.input_seed()?);
                (
                    Some(change_hash),
                    Some(change_commit_hash),
                    Some(bs58::encode(&*change_seed).into_string()),
                )
            } else {
                (None, None, None)
            };

        let ds_tag = crate::services::crypto::get_ds_tag(&prev_hash, &sender_ephemeral_pub)?;
        let amount_str = format!("{:.1$}", amount_to_send, decimal_places as usize);

        let mut new_transaction = Transaction {
            t_id: "".to_string(),
            prev_hash: prev_hash.clone(),
            t_type,
            t_time,
            sender_id: final_sender_id,
            recipient_id: recipient_id_check.to_string(),
            amount: amount_str,
            sender_remaining_amount,
            receiver_ephemeral_pub_hash,
            receiver_commitment_hash,
            sender_ephemeral_pub: Some(sender_ephemeral_pub.clone()),
            privacy_guard: None,
            trap_data: None,
            layer2_signature: None,
            deletable_at: None,
            change_ephemeral_pub_hash,
            change_commitment_hash,
            genesis_blinding_scalar: None,
            sender_identity_signature: None,
        };

        // Step 2: Compute canonical transaction ID t_id (binds all output E/C anchors; excludes trap_data & privacy_guard).
        let tx_json_for_id = crate::services::utils::to_canonical_json(&new_transaction)?;
        new_transaction.t_id = crate::services::crypto::get_hash(tx_json_for_id);

        // Extract spender's secret opening & Pedersen commitment of the spent input before creating payload & Sigma proof.
        let sender_input_seed = zeroize::Zeroizing::new(sender_ephemeral_key.input_seed()?);
        let sender_blinding_h = sender_ephemeral_key.blinding_scalar()?;
        let sender_e_point = sender_ephemeral_key.public_point()?;
        let sender_c_point = sender_ephemeral_key.commitment_point()?;
        let encoded_input_seed =
            zeroize::Zeroizing::new(bs58::encode(&*sender_input_seed).into_string());

        let encoded_recipient_seed =
            zeroize::Zeroizing::new(bs58::encode(&*recipient_seed).into_string());

        // Step 3: Encrypt lean RecipientPayload -> privacy_guard and compute guard_hash.
        let privacy_guard = if recipient_id.contains(":z") {
            let target_prefix = recipient_id
                .split(':')
                .next()
                .unwrap_or("unknown")
                .to_string();

            let payload = RecipientPayload {
                sender_permanent_did: sender_id.to_string(),
                target_prefix,
                timestamp: created_at_ms / 1000,
                next_key_seed: (*encoded_recipient_seed).clone(),
                input_key_seed: Some((*encoded_input_seed).clone()),
            };

            let (ephemeral_pk, ephemeral_sk) =
                crate::services::crypto::generate_ephemeral_x25519_keypair();
            let recipient_x_pk = crate::services::crypto::ed25519_pub_to_x25519(&recipient_ed_pk);
            let shared_secret = crate::services::crypto::perform_diffie_hellman(
                ephemeral_sk,
                &recipient_x_pk,
                recipient_id,
            )?;
            let payload_json =
                zeroize::Zeroizing::new(crate::services::utils::to_canonical_json(&payload)?);
            let encrypted_bytes =
                crate::services::crypto::encrypt_data(&shared_secret, payload_json.as_bytes())?;

            let mut privacy_guard_bytes = Vec::new();
            privacy_guard_bytes.extend_from_slice(ephemeral_pk.as_bytes());
            privacy_guard_bytes.extend_from_slice(&encrypted_bytes);
            Some(crate::services::crypto::encode_base64(&privacy_guard_bytes))
        } else {
            None
        };
        new_transaction.privacy_guard = privacy_guard;
        let guard_hash = crate::services::l2_gateway::privacy_guard_commitment(
            new_transaction.privacy_guard.as_deref(),
        );

        // Step 4: Generate publicly verifiable SST V5 Pedersen-VRF Sigma proof (strictly constant-time).
        new_transaction.trap_data = Some(crate::services::trap_manager::generate_sst_v5_proof(
            sender_permanent_key,
            &sender_blinding_h,
            &sender_e_point,
            &sender_c_point,
            &ds_tag,
            &new_transaction.t_id,
            &guard_hash,
        )?);

        let t_id_32 =
            crate::services::crypto::decode_bs58_fixed::<32>(&new_transaction.t_id, "t_id")?;
        let sender_pub_32 =
            crate::services::crypto::decode_bs58_fixed::<32>(&sender_ephemeral_pub, "sender_pub")?;

        let challenge_ds_tag = ds_tag.clone();

        let trap = new_transaction
            .trap_data
            .as_ref()
            .ok_or(VoucherCoreError::MissingTrapData)?;
        let encrypted_timestamp =
            crate::services::conflict_manager::encrypt_transaction_timestamp(&new_transaction)?;
        let l2_voucher_id = crate::services::l2_gateway::extract_layer2_voucher_id(self)?;

        // Step 5: Sign HMC_TX_AUTH_V5 digest binding the full 5-part SST V5 Sigma proof.
        let payload_hash = crate::services::l2_gateway::calculate_l2_payload_hash_raw(
            &l2_voucher_id,
            &challenge_ds_tag,
            &t_id_32,
            &sender_pub_32,
            &trap.commitment_c,
            &trap.trap_p,
            &trap.sigma_c,
            &trap.sigma_z_x,
            &trap.sigma_z_h,
            encrypted_timestamp,
            created_at_ms,
            new_transaction.deletable_at.as_deref(),
            &guard_hash,
        );

        let l2_sig_bytes = sender_ephemeral_key.sign(&payload_hash);
        new_transaction.layer2_signature =
            Some(bs58::encode(l2_sig_bytes.to_bytes()).into_string());

        if new_transaction.sender_id.is_some() {
            let identity_sig_bytes =
                crate::services::crypto::sign_ed25519(sender_permanent_key, &t_id_32);
            new_transaction.sender_identity_signature =
                Some(bs58::encode(identity_sig_bytes.to_bytes()).into_string());
        }

        let mut new_voucher = self.clone();
        new_voucher.transactions.push(new_transaction);

        crate::services::voucher_validation::validate_voucher_against_standard(
            &new_voucher,
            standard,
        )?;

        let secrets = TransactionSecrets {
            recipient_seed: (*encoded_recipient_seed).clone(),
            change_seed: change_key_seed_opt,
        };

        Ok((new_voucher, secrets))
    }

    /// Validates the "Circulation Firewall" (`issuance_minimum_validity_duration`).
    pub fn validate_issuance_firewall(
        &self,
        standard: &VoucherStandardDefinition,
        sender_id: &str,
        recipient_id: &str,
    ) -> Result<(), VoucherCoreError> {
        let min_duration_str = match Some(
            &standard
                .immutable
                .issuance
                .issuance_minimum_validity_duration,
        ) {
            Some(duration) if !duration.is_empty() => duration,
            _ => return Ok(()),
        };

        if self.creator_profile.id.is_none() || !self.is_to_creator(sender_id) {
            return Ok(());
        }

        if recipient_id.contains(':') {
            let sender_pk = crate::services::crypto::get_pubkey_from_user_id(sender_id)?;
            let recipient_pk = crate::services::crypto::get_pubkey_from_user_id(recipient_id)?;

            if sender_pk == recipient_pk {
                return Ok(());
            }
        }

        let now_str = crate::services::utils::get_current_timestamp();
        let now = chrono::DateTime::parse_from_rfc3339(&now_str)
            .map_err(|e| {
                crate::Error::Wallet(crate::error::WalletError::InvalidVoucherDate {
                    field: "now".to_string(),
                    reason: format!("Failed to parse now date: {}", e),
                })
            })?
            .with_timezone(&chrono::Utc);

        let valid_until_dt = chrono::DateTime::parse_from_rfc3339(&self.valid_until)
            .map_err(|e| {
                crate::Error::Wallet(crate::error::WalletError::InvalidVoucherDate {
                    field: "valid_until".to_string(),
                    reason: format!("Failed to parse voucher valid_until date: {}", e),
                })
            })?
            .with_timezone(&chrono::Utc);

        let required_end_dt = crate::services::utils::add_iso8601_duration(now, min_duration_str)?;

        if valid_until_dt < required_end_dt {
            Err(VoucherCoreError::InvalidValidityDuration(format!(
                "Issuance failed: Voucher validity ({}) is less than the required minimum remaining duration ({} from now).",
                valid_until_dt.to_rfc3339(),
                required_end_dt.to_rfc3339()
            )))
        } else {
            Ok(())
        }
    }

    /// Calculates the spendable balance of this voucher as of a given timestamp for a given identity.
    pub fn spendable_balance(
        &self,
        as_of: Option<&str>,
        identity: Option<&UserIdentity>,
    ) -> Decimal {
        if self.transactions.is_empty() {
            return Decimal::ZERO;
        }

        let txs: Vec<&Transaction> = if let Some(as_of_time) = as_of {
            let as_of_dt = match chrono::DateTime::parse_from_rfc3339(as_of_time) {
                Ok(dt) => dt,
                Err(_) => return Decimal::ZERO,
            };
            self.transactions
                .iter()
                .filter(|tx| {
                    if let Ok(tx_dt) = chrono::DateTime::parse_from_rfc3339(&tx.t_time) {
                        tx_dt <= as_of_dt
                    } else {
                        false
                    }
                })
                .collect()
        } else {
            self.transactions.iter().collect()
        };

        let last_tx = match txs.last() {
            Some(tx) => *tx,
            None => return Decimal::ZERO,
        };

        if txs
            .iter()
            .any(|tx| tx.t_type == "redeem" || tx.t_type == "claim")
        {
            return Decimal::ZERO;
        }

        if let Some(id) = identity {
            let mut holder_match = false;
            let mut change_match = false;

            // A) Check receiver key via Privacy Guard (Stealth mode)
            if let Some(guard_base64) = &last_tx.privacy_guard
                && let Ok(decrypted_payload_bytes) =
                    crate::services::crypto::decrypt_recipient_payload(
                        guard_base64,
                        &id.signing_key,
                        &id.user_id,
                    )
                && let Ok(payload) =
                    serde_json::from_slice::<RecipientPayload>(&decrypted_payload_bytes)
                && let Ok(seed_arr) = crate::services::crypto::decode_bs58_fixed::<32>(
                    &payload.next_key_seed,
                    "next_key_seed",
                )
                .map(zeroize::Zeroizing::new)
            {
                if let Ok((p_eph, c_eph)) =
                    crate::services::crypto::derive_stealth_output_pair(&id.public_key, &seed_arr)
                {
                    let candidate_hash =
                        crate::services::crypto::get_hash(p_eph.compress().as_bytes());
                    let candidate_commit_hash =
                        crate::services::crypto::get_hash(c_eph.compress().as_bytes());
                    if Some(&candidate_hash) == last_tx.receiver_ephemeral_pub_hash.as_ref()
                        && Some(&candidate_commit_hash) == last_tx.receiver_commitment_hash.as_ref()
                    {
                        holder_match = true;
                    }
                }
            }

            // B) Check the identity-bound change key
            if let Ok(candidate_key) = crate::services::crypto::derive_deterministic_change_key(
                &id.signing_key,
                &id.user_id,
                &last_tx.prev_hash,
            ) {
                let candidate_hash =
                    crate::services::crypto::get_hash(candidate_key.verifying_key().to_bytes());
                if Some(&candidate_hash) == last_tx.change_ephemeral_pub_hash.as_ref() {
                    change_match = true;
                }
            }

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

            // C) Init transaction check for creator
            if last_tx.t_type == "init"
                && (is_same_identity(&last_tx.recipient_id, &id.user_id)
                    || last_tx
                        .sender_id
                        .as_ref()
                        .is_some_and(|sid| is_same_identity(sid, &id.user_id)))
            {
                holder_match = true;
            }

            // SECURITY (AUDIT-W5-HARDEN): Return Decimal::ZERO on unparseable amounts
            // so malformed/corrupt transaction strings fail closed cleanly.
            // Check change branch first to match `Wallet::rederive_secret_seed` priority
            // when a holder creates a self-split (`sender == recipient`).
            if change_match {
                last_tx
                    .sender_remaining_amount
                    .as_deref()
                    .and_then(|a| Decimal::from_str(a).ok())
                    .unwrap_or(Decimal::ZERO)
            } else if holder_match {
                Decimal::from_str(&last_tx.amount).unwrap_or(Decimal::ZERO)
            } else {
                // Fallback to DID check (Public mode)
                if is_same_identity(&last_tx.recipient_id, &id.user_id) {
                    Decimal::from_str(&last_tx.amount).unwrap_or(Decimal::ZERO)
                } else if last_tx
                    .sender_id
                    .as_deref()
                    .is_some_and(|sid| is_same_identity(sid, &id.user_id))
                {
                    last_tx
                        .sender_remaining_amount
                        .as_deref()
                        .and_then(|a| Decimal::from_str(a).ok())
                        .unwrap_or(Decimal::ZERO)
                } else {
                    Decimal::ZERO
                }
            }
        } else {
            // No identity provided: return amount of last transaction.
            // SECURITY (AUDIT-W5-HARDEN): Fail-closed with Decimal::ZERO on malformed amount strings.
            Decimal::from_str(&last_tx.amount).unwrap_or(Decimal::ZERO)
        }
    }

    /// Calculates the spendable balance for a specific user ID against a standard.
    pub fn spendable_balance_for_user(
        &self,
        user_id: &str,
        standard: &VoucherStandardDefinition,
        current_holder_pub_hash: Option<&str>,
    ) -> Result<Decimal, VoucherCoreError> {
        if self.transactions.is_empty() {
            return Ok(Decimal::ZERO);
        }

        crate::services::voucher_validation::validate_voucher_against_standard(self, standard)?;

        if self
            .transactions
            .iter()
            .any(|tx| tx.t_type == "redeem" || tx.t_type == "claim")
        {
            return Ok(Decimal::ZERO);
        }

        let last_tx = self
            .transactions
            .last()
            .ok_or_else(|| crate::Error::Wallet(crate::error::WalletError::MissingTransactions))?;
        let decimal_places = standard.immutable.features.amount_decimal_places as u32;

        let is_same_user_id = |a: &str, b: &str| -> bool {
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
        let balance_str = if let Some(hash) = current_holder_pub_hash {
            if Some(hash) == last_tx.receiver_ephemeral_pub_hash.as_deref() {
                &last_tx.amount
            } else if Some(hash) == last_tx.change_ephemeral_pub_hash.as_deref() {
                last_tx.sender_remaining_amount.as_deref().unwrap_or("0")
            } else {
                "0"
            }
        } else {
            if last_tx.t_type == "init" && is_same_user_id(&last_tx.recipient_id, user_id) {
                &last_tx.amount
            } else if last_tx.t_type == "init" {
                "0"
            } else if last_tx.sender_id.as_deref() == Some(user_id) {
                last_tx.sender_remaining_amount.as_deref().unwrap_or("0")
            } else if last_tx.recipient_id == user_id {
                &last_tx.amount
            } else {
                "0"
            }
        };

        let balance = Decimal::from_str(balance_str)?;
        Ok(balance.round_dp(decimal_places))
    }

    /// Checks whether this voucher is expired relative to `current_time` (or now if `None`).
    ///
    /// SECURITY (AUDIT-00-WILDCARD-19 + AUDIT-00-WILDCARD-03): Malformed `valid_until`
    /// or `current_time` is treated as expired (fail-closed).
    pub fn is_expired(&self, current_time: Option<&str>) -> bool {
        let now_dt = if let Some(ct) = current_time {
            match chrono::DateTime::parse_from_rfc3339(ct) {
                Ok(dt) => dt.with_timezone(&chrono::Utc),
                Err(_) => return true, // Fail-closed: unparseable current_time is treated as expired
            }
        } else {
            chrono::DateTime::parse_from_rfc3339(&crate::services::utils::get_current_timestamp())
                .map(|dt| dt.with_timezone(&chrono::Utc))
                .unwrap_or_else(|_| chrono::Utc::now())
        };

        if let Ok(valid_until_dt) = chrono::DateTime::parse_from_rfc3339(&self.valid_until) {
            now_dt >= valid_until_dt.with_timezone(&chrono::Utc)
        } else {
            // Fail-closed: unparseable valid_until => treat as expired
            true
        }
    }

    /// Checks if a recipient ID belongs to the voucher creator (prefix/SAI-tolerant).
    pub fn is_to_creator(&self, recipient_id: &str) -> bool {
        if let Some(creator_id) = &self.creator_profile.id {
            if recipient_id == creator_id {
                true
            } else if recipient_id.contains(':') && creator_id.contains(':') {
                matches!(
                    (
                        crate::services::crypto::get_pubkey_from_user_id(recipient_id),
                        crate::services::crypto::get_pubkey_from_user_id(creator_id),
                    ),
                    (Ok(a), Ok(b)) if a == b
                )
            } else {
                false
            }
        } else {
            false
        }
    }

    /// Checks whether `user_id` matches any signed guarantor on this voucher (prefix/SAI-tolerant).
    pub fn is_guarantor_user_id(&self, user_id: &str) -> bool {
        self.signatures.iter().any(|sig| {
            let allows_claim = crate::models::signature::KnownSignatureRole::parse(&sig.role)
                .is_some_and(|r| r.allows_claim());
            if !allows_claim {
                return false;
            }
            if sig.signer_id == user_id {
                return true;
            }
            match (
                crate::services::crypto::get_pubkey_from_user_id(&sig.signer_id),
                crate::services::crypto::get_pubkey_from_user_id(user_id),
            ) {
                (Ok(a), Ok(b)) => a == b,
                _ => false,
            }
        })
    }

    /// Serializes this voucher to pretty JSON.
    pub fn to_json_string(&self) -> Result<String, VoucherCoreError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Deserializes a voucher from JSON with explicit schema version checking.
    pub fn from_json_str(json_str: &str) -> Result<Self, VoucherCoreError> {
        crate::services::utils::deserialize_versioned_json(
            json_str.as_bytes(),
            "voucher",
            CURRENT_VOUCHER_SCHEMA_VERSION,
            |v: &Voucher| {
                crate::services::utils::check_schema_version(
                    "voucher",
                    v.schema_version,
                    CURRENT_VOUCHER_SCHEMA_VERSION,
                )
            },
        )
    }
}

impl Transaction {
    /// Creates a new transaction on the given voucher.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        voucher: &Voucher,
        standard: &VoucherStandardDefinition,
        sender_id: &str,
        sender_permanent_key: &SigningKey,
        sender_ephemeral_key: impl Into<crate::services::crypto::EphemeralKey>,
        recipient_id: &str,
        amount_to_send_str: &str,
        use_privacy_mode: Option<bool>,
    ) -> Result<(Voucher, TransactionSecrets), VoucherCoreError> {
        voucher.create_transaction(
            standard,
            sender_id,
            sender_permanent_key,
            sender_ephemeral_key,
            recipient_id,
            amount_to_send_str,
            use_privacy_mode,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::profile::PublicProfile;
    use crate::test_utils::ACTORS;
    use rust_decimal_macros::dec;

    #[test]
    fn test_value_definition_precision_and_formatting() {
        let val_def = ValueDefinition {
            unit: "MIN".to_string(),
            amount: "100.00".to_string(),
            abbreviation: Some("M".to_string()),
            description: None,
        };

        // Precision checks
        assert!(val_def.validate_precision(&dec!(50.00)).is_ok());
        assert!(val_def.validate_precision(&dec!(50.5)).is_ok());
        assert!(val_def.validate_precision(&dec!(50)).is_ok());
        let err_precision = val_def
            .validate_precision(&dec!(50.001))
            .expect_err("3 decimal places must fail against 2-decimal ValueDefinition");
        assert!(
            matches!(
                err_precision,
                VoucherCoreError::AmountPrecisionExceeded {
                    allowed: 2,
                    found: 3
                }
            ),
            "Expected AmountPrecisionExceeded(2, 3), got {err_precision:?}"
        );

        // Malformed definition amount fails closed (H-02-01)
        let malformed_val_def = ValueDefinition {
            unit: "MIN".to_string(),
            amount: "invalid-num".to_string(),
            abbreviation: None,
            description: None,
        };
        let err_malformed = malformed_val_def
            .validate_precision(&dec!(50.00))
            .expect_err("malformed ValueDefinition amount must fail closed");
        assert!(
            matches!(err_malformed, VoucherCoreError::AmountConversion(ref msg) if !msg.is_empty()),
            "Expected AmountConversion error, got {err_malformed:?}"
        );

        // Formatting checks
        assert_eq!(val_def.format_amount(&dec!(50)), "50.00");
        assert_eq!(val_def.format_amount(&dec!(50.5)), "50.50");
    }

    #[test]
    fn test_voucher_expiration() {
        let mut voucher = Voucher::default();
        voucher.valid_until = "2025-01-01T00:00:00Z".to_string();

        assert!(voucher.is_expired(Some("2025-01-02T00:00:00Z")));
        assert!(!voucher.is_expired(Some("2024-12-31T00:00:00Z")));
    }

    #[test]
    fn test_voucher_create_balance_and_transaction_flow() {
        let alice = &ACTORS.alice.identity;
        let bob = &ACTORS.bob.identity;
        let (standard, standard_hash) = &*crate::test_utils::REGULAR_TEST_STANDARD;

        let data = NewVoucherData {
            validity_duration: Some("P4Y".to_string()),
            non_redeemable_test_voucher: false,
            nominal_value: ValueDefinition {
                unit: "MIN".to_string(),
                amount: "100.00".to_string(),
                abbreviation: Some("M".to_string()),
                description: None,
            },
            collateral: None,
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                first_name: Some("Alice".to_string()),
                ..Default::default()
            },
            layer2_anchor: None,
            required_signatures: BTreeMap::new(),
        };

        // 1. Create voucher via model method
        let voucher = Voucher::create(alice, standard, standard_hash, data)
            .expect("Failed to create voucher");
        assert_eq!(voucher.nominal_value.amount, "100.00");

        // 2. Spendable balance for creator (Alice)
        let alice_balance = voucher.spendable_balance(None, Some(alice));
        assert_eq!(alice_balance, dec!(100.00));

        let bob_balance = voucher.spendable_balance(None, Some(bob));
        assert_eq!(bob_balance, dec!(0.00));

        // 3. JSON roundtrip
        let json_str = voucher.to_json_string().expect("to_json_string failed");
        let parsed = Voucher::from_json_str(&json_str).expect("from_json_str failed");
        assert_eq!(voucher.voucher_id, parsed.voucher_id);
    }

    #[test]
    fn s04_q1_secret_structs_implement_zeroize_on_drop() {
        use zeroize::{Zeroize, ZeroizeOnDrop};
        fn assert_z<T: ZeroizeOnDrop + Zeroize>() {}
        assert_z::<TransactionSecrets>();
        assert_z::<RecipientPayload>();

        let mut sec = TransactionSecrets {
            recipient_seed: "secret-seed".to_string(),
            change_seed: Some("secret-change".to_string()),
        };
        sec.zeroize();
        assert!(sec.recipient_seed.is_empty());
        assert!(sec.change_seed.as_ref().is_none_or(String::is_empty));
    }

    #[test]
    fn test_default_l2_history_retention_sets_deletable_at_valid_until_plus_p3m() {
        let alice = &ACTORS.alice.identity;
        let (standard, standard_hash) = &*crate::test_utils::REGULAR_TEST_STANDARD;
        let data = NewVoucherData {
            validity_duration: Some("P1Y".to_string()),
            non_redeemable_test_voucher: false,
            nominal_value: ValueDefinition {
                unit: standard.immutable.blueprint.unit.clone(),
                amount: "10.00".to_string(),
                ..Default::default()
            },
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let voucher = Voucher::create(alice, standard, standard_hash, data)
            .expect("voucher creation must succeed");
        let valid_until_dt = chrono::DateTime::parse_from_rfc3339(&voucher.valid_until)
            .expect("valid_until must be RFC3339")
            .with_timezone(&chrono::Utc);
        let expected_deletable = crate::services::utils::add_iso8601_duration(
            valid_until_dt,
            crate::DEFAULT_L2_HISTORY_RETENTION,
        )
        .expect("P3M duration addition must succeed");
        let actual_deletable = voucher.transactions[0]
            .deletable_at
            .as_deref()
            .expect("init.deletable_at must be set");
        let actual_dt = chrono::DateTime::parse_from_rfc3339(actual_deletable)
            .expect("deletable_at must be RFC3339")
            .with_timezone(&chrono::Utc);
        assert_eq!(actual_dt, expected_deletable);
    }

    #[test]
    fn test_open_collateral_type_omitted_and_custom_string_propagated_and_validated() {
        let alice = &ACTORS.alice.identity;
        let (no_col_std, no_col_hash) = crate::test_utils::create_custom_standard(
            &crate::test_utils::REGULAR_TEST_STANDARD.0,
            |s| {
                s.immutable.blueprint.collateral_type = None;
            },
        );
        no_col_std
            .validate_invariants()
            .expect("standard without collateral_type must validate");
        let no_col_voucher = Voucher::create(
            alice,
            &no_col_std,
            &no_col_hash,
            NewVoucherData {
                validity_duration: Some("P1Y".to_string()),
                nominal_value: ValueDefinition {
                    unit: no_col_std.immutable.blueprint.unit.clone(),
                    amount: "25.00".to_string(),
                    ..Default::default()
                },
                creator_profile: PublicProfile {
                    id: Some(alice.user_id.clone()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("voucher without collateral_type must succeed");
        assert!(no_col_voucher.collateral.is_none());

        let (silver_std, silver_hash) = crate::test_utils::create_custom_standard(
            &crate::test_utils::REGULAR_TEST_STANDARD.0,
            |s| {
                s.immutable.blueprint.collateral_type = Some("physical_asset:silver".to_string());
                s.immutable.custom_rules.insert(
                    "silver_backing".to_string(),
                    crate::models::voucher_standard_definition::DynamicRule {
                        expression: "Voucher.collateral.type == 'physical_asset:silver'"
                            .to_string(),
                        message: "Silver collateral required".to_string(),
                    },
                );
            },
        );
        silver_std
            .validate_invariants()
            .expect("custom collateral_type must validate");
        let silver_voucher = Voucher::create(
            alice,
            &silver_std,
            &silver_hash,
            NewVoucherData {
                validity_duration: Some("P1Y".to_string()),
                nominal_value: ValueDefinition {
                    unit: silver_std.immutable.blueprint.unit.clone(),
                    amount: "25.00".to_string(),
                    ..Default::default()
                },
                collateral: Some(Collateral {
                    value: ValueDefinition {
                        unit: "g".to_string(),
                        amount: "10".to_string(),
                        ..Default::default()
                    },
                    ..Default::default()
                }),
                creator_profile: PublicProfile {
                    id: Some(alice.user_id.clone()),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("silver voucher creation must succeed");
        assert_eq!(
            silver_voucher
                .collateral
                .as_ref()
                .and_then(|c| c.collateral_type.as_deref()),
            Some("physical_asset:silver")
        );
        crate::services::voucher_validation::validate_voucher_against_standard(
            &silver_voucher,
            &silver_std,
        )
        .expect("silver voucher must satisfy CEL rule");
    }
}
