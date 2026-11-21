//! # src/models/signature.rs
//!
//! Defines a generic wrapper structure for detached signatures,
//! needed for the signing workflow.

use crate::error::{ValidationError, VoucherCoreError};
use crate::models::profile::{PublicProfile, UserIdentity};
use crate::models::voucher::VoucherSignature;
use crate::services::crypto::{ValidatedUserId, sign_ed25519, verify_ed25519};
use crate::services::utils::get_current_timestamp;
use serde::{Deserialize, Serialize};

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
        if role == "creator" || role.trim().is_empty() {
            return Err(VoucherCoreError::MismatchedSignatureData(
                "Detached signatures must specify a non-empty non-'creator' role".to_string(),
            ));
        }

        let signer_id = match &mut self {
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
                                    coordinates,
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
                                if let Some(v) = coordinates {
                                    merged_details.coordinates = Some(v.clone());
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

                sig.signer_id.clone()
            }
        };

        if signer_identity.user_id != signer_id {
            return Err(VoucherCoreError::MismatchedSignatureData(
                "Signer ID in signature does not match signer identity".to_string(),
            ));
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
        if role == "creator" || role.trim().is_empty() {
            return Err(VoucherCoreError::MismatchedSignatureData(
                "Detached signatures must specify a non-empty non-'creator' role".to_string(),
            ));
        }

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
