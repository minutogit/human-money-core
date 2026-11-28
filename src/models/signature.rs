//! # src/models/signature.rs
//!
//! Defines a generic wrapper structure for detached signatures,
//! needed for the signing workflow.

use crate::error::{ValidationError, VoucherCoreError};
use crate::models::profile::{PublicProfile, UserIdentity};
use crate::models::voucher::{Voucher, VoucherSignature};
use crate::services::crypto::{ValidatedUserId, sign_ed25519, verify_ed25519};
use crate::services::utils::get_current_timestamp;
use serde::{Deserialize, Serialize};

/// Maximum permitted UTF-8 byte length for opaque `anchor_delegations_json` carried
/// inside an encrypted [`SigningRequestBundle`].
pub const MAX_ANCHOR_DELEGATIONS_JSON_BYTES: usize = 65_536;

/// Maximum permitted Unicode scalar count for an optional `VoucherSignature.statement`.
pub const MAX_SIGNATURE_STATEMENT_CHARS: usize = 200;
/// Maximum permitted UTF-8 byte length for an optional `VoucherSignature.statement`.
pub const MAX_SIGNATURE_STATEMENT_BYTES: usize = 256;

/// High-level semantic category of a signature role.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum RoleCategory {
    Liability,
    Authorization,
    Verification,
    Custody,
    Custom,
}

/// Canonical signature roles recognized across the HuMoCo ecosystem.
///
/// The wire field `VoucherSignature.role` remains an open `String` so standards
/// can define custom domain roles, while well-known roles provide standardized
/// semantics and UX/liability guarantees.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum KnownSignatureRole {
    Creator,
    Guarantor,
    Approver,
    Witness,
    Auditor,
    Trustee,
    Notary,
}

/// Machine-readable semantics for a signature role.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SignatureRoleMetadata {
    pub role: String,
    pub category: RoleCategory,
    pub carries_liability: bool,
    pub allows_claim: bool,
}

const ALL_ADDITIONAL_KNOWN_ROLES: [KnownSignatureRole; 6] = [
    KnownSignatureRole::Guarantor,
    KnownSignatureRole::Approver,
    KnownSignatureRole::Witness,
    KnownSignatureRole::Auditor,
    KnownSignatureRole::Trustee,
    KnownSignatureRole::Notary,
];

impl KnownSignatureRole {
    /// Returns the canonical lowercase wire identifier for this role.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Creator => "creator",
            Self::Guarantor => "guarantor",
            Self::Approver => "approver",
            Self::Witness => "witness",
            Self::Auditor => "auditor",
            Self::Trustee => "trustee",
            Self::Notary => "notary",
        }
    }

    /// Parses a canonical role identifier (case-insensitive, trimmed).
    pub fn parse(role: &str) -> Option<Self> {
        match role.trim().to_ascii_lowercase().as_str() {
            "creator" => Some(Self::Creator),
            "guarantor" => Some(Self::Guarantor),
            "approver" => Some(Self::Approver),
            "witness" => Some(Self::Witness),
            "auditor" => Some(Self::Auditor),
            "trustee" => Some(Self::Trustee),
            "notary" => Some(Self::Notary),
            _ => None,
        }
    }

    /// Returns the semantic category for this role.
    pub const fn category(self) -> RoleCategory {
        match self {
            Self::Creator | Self::Guarantor => RoleCategory::Liability,
            Self::Approver => RoleCategory::Authorization,
            Self::Witness | Self::Auditor | Self::Notary => RoleCategory::Verification,
            Self::Trustee => RoleCategory::Custody,
        }
    }

    /// Returns `true` if signing in this role creates direct financial liability.
    pub const fn carries_liability(self) -> bool {
        matches!(self, Self::Creator | Self::Guarantor)
    }

    /// Returns `true` if this role may be targeted by a `Tx_claim` default claim.
    pub const fn allows_claim(self) -> bool {
        matches!(self, Self::Guarantor)
    }

    /// Lists all canonical co-signer roles (excluding the reserved `creator` role).
    pub const fn all_additional() -> &'static [KnownSignatureRole] {
        &ALL_ADDITIONAL_KNOWN_ROLES
    }

    /// Returns the full metadata descriptor for this canonical role.
    pub fn metadata(self) -> SignatureRoleMetadata {
        SignatureRoleMetadata {
            role: self.as_str().to_string(),
            category: self.category(),
            carries_liability: self.carries_liability(),
            allows_claim: self.allows_claim(),
        }
    }
}

impl SignatureRoleMetadata {
    /// Resolves metadata for any wire role string (canonical or custom).
    pub fn for_role(role: &str) -> Self {
        if let Some(known) = KnownSignatureRole::parse(role) {
            known.metadata()
        } else {
            Self {
                role: role.to_string(),
                category: RoleCategory::Custom,
                carries_liability: false,
                allows_claim: false,
            }
        }
    }
}

fn is_forbidden_statement_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
        )
}

/// Validates and normalizes an optional `VoucherSignature.statement`.
///
/// Trims leading/trailing whitespace and collapses empty values to `None`.
/// Rejects control characters, Unicode BiDi overrides, and inputs exceeding
/// `MAX_SIGNATURE_STATEMENT_CHARS` (200) or `MAX_SIGNATURE_STATEMENT_BYTES` (256).
pub fn validate_and_normalize_signature_statement(
    raw: Option<&str>,
) -> Result<Option<String>, VoucherCoreError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(is_forbidden_statement_char) {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidSignatureStatement(
                "Statement contains forbidden control or directional formatting characters"
                    .to_string(),
            ),
        ));
    }
    let char_count = trimmed.chars().count();
    if char_count > MAX_SIGNATURE_STATEMENT_CHARS {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidSignatureStatement(format!(
                "Statement exceeds maximum length ({} > {} chars)",
                char_count, MAX_SIGNATURE_STATEMENT_CHARS
            )),
        ));
    }
    if trimmed.len() > MAX_SIGNATURE_STATEMENT_BYTES {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidSignatureStatement(format!(
                "Statement exceeds maximum UTF-8 size ({} > {} bytes)",
                trimmed.len(),
                MAX_SIGNATURE_STATEMENT_BYTES
            )),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Validates an already-attached `VoucherSignature.statement` fail-closed,
/// rejecting invalid characters/bounds as well as unnormalized whitespace or empty strings.
pub(crate) fn validate_attached_signature_statement(
    statement: Option<&str>,
) -> Result<(), VoucherCoreError> {
    let Some(raw) = statement else {
        return Ok(());
    };
    let normalized = validate_and_normalize_signature_statement(Some(raw))?;
    if normalized.as_deref() != Some(raw) {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidSignatureStatement(
                "Attached signature statement must be non-empty and trimmed".to_string(),
            ),
        ));
    }
    Ok(())
}

/// Canonical encrypted payload for `PayloadType::VoucherForSigning` (`.ask`) containers.
///
/// Bundles the voucher submitted for co-signing together with optional Layer-2
/// [`humoco_proto::AnchorManifest`] and opaque `anchor_delegations_json` sidecars
/// inside the AEAD-encrypted and creator-signed `SecureContainer`, eliminating
/// cleartext metadata leakage in the outer envelope.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct SigningRequestBundle {
    /// The voucher submitted to a guarantor or co-signer.
    pub voucher: Voucher,
    /// Optional verified Layer-2 anchor manifest matching `voucher.layer2_anchor`.
    /// Must be `None` when `voucher.layer2_anchor.is_none()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_manifest: Option<humoco_proto::AnchorManifest>,
    /// Optional opaque JSON array of signed server delegations (bounded to
    /// [`MAX_ANCHOR_DELEGATIONS_JSON_BYTES`]). Must be `None` when
    /// `voucher.layer2_anchor.is_none()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_delegations_json: Option<String>,
}

/// Validates byte bounds and normalizes empty/whitespace `anchor_delegations_json` to `None`.
pub fn normalize_anchor_delegations_json(
    raw: Option<&str>,
) -> Result<Option<String>, VoucherCoreError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    if s.len() > MAX_ANCHOR_DELEGATIONS_JSON_BYTES {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidTransaction(format!(
                "anchor_delegations_json exceeds maximum size ({} > {} bytes)",
                s.len(),
                MAX_ANCHOR_DELEGATIONS_JSON_BYTES
            )),
        ));
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    Ok(Some(trimmed.to_string()))
}

impl SigningRequestBundle {
    /// Deserializes a `SigningRequestBundle` from JSON bytes, surfacing future nested voucher versions.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, VoucherCoreError> {
        crate::services::utils::deserialize_versioned_json(
            bytes,
            "voucher",
            crate::models::voucher::CURRENT_VOUCHER_SCHEMA_VERSION,
            |bundle: &SigningRequestBundle| {
                crate::services::utils::check_schema_version(
                    "voucher",
                    bundle.voucher.schema_version,
                    crate::models::voucher::CURRENT_VOUCHER_SCHEMA_VERSION,
                )
            },
        )
    }

    /// Enforces fail-closed invariants on `anchor_manifest` and `anchor_delegations_json`
    /// and normalizes empty/whitespace delegation strings to `None`.
    pub fn validate_and_normalize(&mut self) -> Result<(), VoucherCoreError> {
        for sig in &self.voucher.signatures {
            validate_attached_signature_statement(sig.statement.as_deref())?;
        }
        self.anchor_delegations_json =
            normalize_anchor_delegations_json(self.anchor_delegations_json.as_deref())?;

        match self.voucher.layer2_anchor {
            None => {
                if self.anchor_manifest.is_some() {
                    return Err(VoucherCoreError::Validation(
                        ValidationError::InvalidTransaction(
                            "SigningRequestBundle cannot carry anchor_manifest for unanchored (N=0) voucher"
                                .to_string(),
                        ),
                    ));
                }
                if self.anchor_delegations_json.is_some() {
                    return Err(VoucherCoreError::Validation(
                        ValidationError::InvalidTransaction(
                            "SigningRequestBundle cannot carry anchor_delegations_json for unanchored (N=0) voucher"
                                .to_string(),
                        ),
                    ));
                }
            }
            Some(aid) => {
                if let Some(ref manifest) = self.anchor_manifest {
                    manifest.verify_anchor_id(&aid).map_err(|e| {
                        VoucherCoreError::Validation(ValidationError::InvalidTransaction(format!(
                            "SigningRequestBundle anchor_manifest failed verify_anchor_id: {}",
                            e
                        )))
                    })?;
                }
            }
        }

        Ok(())
    }
}

/// An enum encapsulating one of the possible detached signatures.
///
/// This is used as a payload for the `SecureContainer` when a signer
/// sends their signature back to the voucher creator. This wrapper allows
/// the `Wallet` logic to remain agnostic to the specific signature type.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum DetachedSignature {
    // NOTE: This represents a signature *in transit*.
    // We use `VoucherSignature` as a container for the data,
    // since the structure (e.g. `role`) is identical.
    Signature(VoucherSignature),
}

impl DetachedSignature {
    /// Returns a reference to the inner `VoucherSignature`.
    pub fn inner(&self) -> &VoucherSignature {
        match self {
            DetachedSignature::Signature(s) => s,
        }
    }

    /// Consumes the wrapper and returns the inner `VoucherSignature`.
    pub fn into_inner(self) -> VoucherSignature {
        match self {
            DetachedSignature::Signature(s) => s,
        }
    }

    /// Completes and signs a `DetachedSignature`.
    ///
    /// This function takes a partially populated `DetachedSignature` object,
    /// fills the cryptographic fields (`signature_id`, `signature`, `signature_time`),
    /// and returns the complete, signed object.
    ///
    /// # Arguments
    /// * `signer_identity` - The identity of the signer.
    /// * `details` - The optional `PublicProfile` of the signer.
    /// * `voucher_id` - The voucher ID to which the signature relates.
    /// * `init_t_id` - The transaction ID of the genesis (init) transaction.
    ///
    /// # Returns
    /// A `Result` containing the completed `DetachedSignature`.
    pub fn complete_and_sign(
        mut self,
        signer_identity: &UserIdentity,
        details: Option<PublicProfile>,
        voucher_id: &str,
        init_t_id: &str,
    ) -> Result<Self, VoucherCoreError> {
        let role = self.inner().role.as_str();
        if role.is_empty() || role.trim() != role || role.eq_ignore_ascii_case("creator") {
            return Err(VoucherCoreError::MismatchedSignatureData(
                "Detached signatures must specify a non-empty, trimmed, non-'creator' role"
                    .to_string(),
            ));
        }

        if let Some(ref d) = self.inner().details {
            d.validate_geo()?;
        }

        match &mut self {
            DetachedSignature::Signature(sig) => {
                sig.signer_id = signer_identity.user_id.clone();
                sig.voucher_id = voucher_id.to_string();

                // If details parameter is Some, use it to complete the signature by merging
                // with existing details, giving priority to values in the details parameter.
                // If details parameter is None, explicitly clear the details (e.g., for include_details=false).
                match &details {
                    Some(profile_details) => {
                        // Details are provided - merge with existing details or use entirely
                        match &sig.details {
                            Some(sig_details) => {
                                // Both signature and profile have details - exhaustively merge all
                                // fields giving priority to profile where it has values.
                                let PublicProfile {
                                    protocol_version,
                                    id,
                                    first_name,
                                    last_name,
                                    organization,
                                    community,
                                    address,
                                    gender,
                                    email,
                                    phone,
                                    geo,
                                    url,
                                    service_offer,
                                    needs,
                                    picture_url,
                                } = profile_details;
                                let mut merged_details = sig_details.clone();

                                if let Some(v) = protocol_version {
                                    merged_details.protocol_version = Some(v.clone());
                                }
                                if let Some(v) = id {
                                    merged_details.id = Some(v.clone());
                                }
                                if let Some(v) = first_name {
                                    merged_details.first_name = Some(v.clone());
                                }
                                if let Some(v) = last_name {
                                    merged_details.last_name = Some(v.clone());
                                }
                                if let Some(v) = organization {
                                    merged_details.organization = Some(v.clone());
                                }
                                if let Some(v) = community {
                                    merged_details.community = Some(v.clone());
                                }
                                if let Some(v) = address {
                                    merged_details.address = Some(v.clone());
                                }
                                if let Some(v) = gender {
                                    merged_details.gender = Some(v.clone());
                                }
                                if let Some(v) = email {
                                    merged_details.email = Some(v.clone());
                                }
                                if let Some(v) = phone {
                                    merged_details.phone = Some(v.clone());
                                }
                                if !geo.is_empty() {
                                    merged_details.geo = geo.clone();
                                }
                                if let Some(v) = url {
                                    merged_details.url = Some(v.clone());
                                }
                                if let Some(v) = service_offer {
                                    merged_details.service_offer = Some(v.clone());
                                }
                                if let Some(v) = needs {
                                    merged_details.needs = Some(v.clone());
                                }
                                if let Some(v) = picture_url {
                                    merged_details.picture_url = Some(v.clone());
                                }

                                sig.details = Some(merged_details);
                            }
                            None => {
                                // Signature has no details, use profile details entirely
                                sig.details = Some(profile_details.clone());
                            }
                        }
                    }
                    None => {
                        // No details should be included - explicitly set to None
                        sig.details = None;
                    }
                }
                if let Some(ref d) = sig.details {
                    d.validate_geo()?;
                }
                sig.statement =
                    validate_and_normalize_signature_statement(sig.statement.as_deref())?;
            }
        }

        // Reset cryptographic fields and determine timestamp uniformly
        let signature_time = get_current_timestamp();
        match &mut self {
            DetachedSignature::Signature(sig) => {
                sig.signature_time = signature_time.clone();
            }
        }
        let signature_id = match &self {
            DetachedSignature::Signature(sig) => sig.calculate_signature_id(init_t_id)?,
        };
        let digital_signature = sign_ed25519(&signer_identity.signing_key, signature_id.as_bytes());
        let signature_str = bs58::encode(digital_signature.to_bytes()).into_string();

        match &mut self {
            DetachedSignature::Signature(sig) => {
                sig.signature_id = signature_id;
                sig.signature = signature_str;
                // signature_time already set
            }
        }

        Ok(self)
    }

    /// Validates the cryptographic integrity of a `DetachedSignature`.
    ///
    /// Checks whether `signature_id` matches metadata and whether
    /// the digital `signature` is valid.
    ///
    /// # Arguments
    /// * `init_t_id` - The transaction ID of the genesis (init) transaction.
    ///
    /// # Returns
    /// An empty `Result` if validation succeeds.
    pub fn validate(&self, init_t_id: &str) -> Result<(), VoucherCoreError> {
        let role = self.inner().role.as_str();
        if role.is_empty() || role.trim() != role || role.eq_ignore_ascii_case("creator") {
            return Err(VoucherCoreError::MismatchedSignatureData(
                "Detached signatures must specify a non-empty, trimmed, non-'creator' role"
                    .to_string(),
            ));
        }

        if let Some(ref d) = self.inner().details {
            d.validate_geo()?;
        }
        validate_attached_signature_statement(self.inner().statement.as_deref())?;

        // --- BYPASS CHECK START ---
        #[cfg(feature = "test-utils")]
        {
            if crate::is_signature_bypass_active() {
                return Ok(());
            }
        }
        // --- BYPASS CHECK END ---

        let (sig, signer_id, expected_sig_id, signature_b58) = match self {
            DetachedSignature::Signature(sig) => (
                sig,
                sig.signer_id.clone(),
                sig.signature_id.clone(),
                sig.signature.clone(),
            ),
        };

        let calculated_sig_id = sig.calculate_signature_id(init_t_id)?;

        if calculated_sig_id != expected_sig_id {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidSignatureId(expected_sig_id),
            ));
        }

        let public_key = *ValidatedUserId::parse_exact(&signer_id)?.public_key();
        let signature_array = crate::services::crypto::decode_bs58_fixed::<64>(
            &signature_b58,
            "signature",
        )
        .map_err(|e| {
            VoucherCoreError::Validation(ValidationError::SignatureDecodeError(e.to_string()))
        })?;
        let signature = ed25519_dalek::Signature::from_bytes(&signature_array);

        if !verify_ed25519(&public_key, expected_sig_id.as_bytes(), &signature) {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidSignature {
                    signer_id: signer_id.to_string(),
                },
            ));
        }

        Ok(())
    }
}
