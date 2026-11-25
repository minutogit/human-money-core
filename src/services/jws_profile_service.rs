//! # src/services/jws_profile_service.rs
//!
//! Implements JWS (JSON Web Signature) Compact Serialization (RFC 7515)
//! for profiles. This enables standards-compliant signing and verification
//! of profiles for QR codes and other exchange formats.

use crate::error::VoucherCoreError;
use crate::models::profile::PublicProfile;
use crate::services::crypto::{decode_base64, encode_base64, sign_ed25519, verify_ed25519};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey as EdPublicKey};
use serde::{Deserialize, Serialize};

pub const MAX_JWS_PROFILE_BYTES: usize = 65_536;
const MAX_JWS_HEADER_B64_BYTES: usize = 1024;

/// JWS Protected Header for profile signatures.
///
/// Follows RFC 7515 with standard algorithms for Ed25519.
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct JwsHeader {
    /// Algorithm: EdDSA with Ed25519
    pub alg: String,
    /// Content-Type: application/json
    pub cty: String,
    /// Type: JWT or JWS
    pub typ: String,
}

impl Default for JwsHeader {
    fn default() -> Self {
        Self {
            alg: "EdDSA".to_string(),
            cty: "application/json".to_string(),
            typ: "JWT".to_string(),
        }
    }
}

/// Exports a profile as a JWS Compact Serialization string.
///
/// Format follows RFC 7515: base64url(header).base64url(payload).base64url(signature)
///
/// # Arguments
/// * `identity` - The SigningKey containing the private signing key.
/// * `profile` - The PublicProfile to sign.
///
/// # Returns
/// A JWS compact string or an error.
pub fn export_profile_as_jws(
    identity: &SigningKey,
    profile: &PublicProfile,
) -> Result<String, VoucherCoreError> {
    // 1. Create and serialize header
    let header = JwsHeader::default();
    let header_json = serde_json::to_string(&header).map_err(VoucherCoreError::from)?;
    let header_b64 = encode_base64(header_json.as_bytes());

    // 2. Serialize payload (the profile)
    let payload_json = serde_json::to_string(profile).map_err(VoucherCoreError::from)?;
    let payload_b64 = encode_base64(payload_json.as_bytes());

    // 3. Create message to sign: header.payload
    let signing_input = format!("{}.{}", header_b64, payload_b64);

    // 4. Sign the message
    let signature = sign_ed25519(identity, signing_input.as_bytes());
    let signature_b64 = encode_base64(signature.to_bytes().as_slice());

    // 5. Combine into JWS Compact: header.payload.signature
    Ok(format!("{}.{}.{}", header_b64, payload_b64, signature_b64))
}

/// Verifies and imports a JWS-encoded profile.
///
/// # Arguments
/// * `jws_compact` - The JWS Compact string.
///
/// # Returns
/// A tuple of (PublicProfile, did:key) on success, or an error.
pub fn verify_and_import_jws_profile(
    jws_compact: &str,
) -> Result<(PublicProfile, String), VoucherCoreError> {
    if jws_compact.len() > MAX_JWS_PROFILE_BYTES {
        return Err(crate::Error::Wallet(crate::error::WalletError::JwsError {
            reason: format!(
                "JWS profile exceeds maximum size ({} > {} bytes)",
                jws_compact.len(),
                MAX_JWS_PROFILE_BYTES
            ),
        }));
    }
    // 1. Split into three parts
    let parts: Vec<&str> = jws_compact.split('.').collect();
    if parts.len() != 3 {
        return Err(crate::Error::Wallet(crate::error::WalletError::JwsError {
            reason: "JWS must have exactly 3 parts separated by dots".to_string(),
        }));
    }

    let header_b64 = parts[0];
    let payload_b64 = parts[1];
    let signature_b64 = parts[2];

    if header_b64.len() > MAX_JWS_HEADER_B64_BYTES || signature_b64.len() != 86 {
        return Err(crate::Error::Wallet(crate::error::WalletError::JwsError {
            reason: "Invalid JWS header or signature component length".to_string(),
        }));
    }

    // 2. Decode header
    let header_bytes = decode_base64(header_b64)?;
    let header: JwsHeader =
        serde_json::from_slice(&header_bytes).map_err(VoucherCoreError::from)?;

    // Validate algorithm
    if header.alg != "EdDSA" {
        return Err(VoucherCoreError::Crypto(format!(
            "Unsupported algorithm: {} (expected EdDSA)",
            header.alg
        )));
    }

    if header.cty != "application/json" {
        return Err(VoucherCoreError::Crypto(format!(
            "Unsupported content-type header: {} (expected application/json)",
            header.cty
        )));
    }

    // HMC-SEC-06-06: Pin the `typ` header exactly like `alg`. Accepting
    // arbitrary type values invites cross-type confusion as soon as this
    // verifier guards additional artifact classes (e.g. TrustAssertion).
    // The library itself only ever emits typ = "JWT" (see `JwsHeader::default`).
    if header.typ != "JWT" {
        return Err(VoucherCoreError::Crypto(format!(
            "Unsupported type header: {} (expected JWT)",
            header.typ
        )));
    }

    // 3. Decode payload (profile)
    let payload_bytes = decode_base64(payload_b64)?;
    let profile: PublicProfile =
        serde_json::from_slice(&payload_bytes).map_err(VoucherCoreError::from)?;

    // 4. Extract did:key from profile (if present) or from signature verification
    let did_key = profile.id.clone().ok_or_else(|| {
        crate::Error::Wallet(crate::error::WalletError::JwsError {
            reason: "Profile must contain an 'id' field (did:key)".to_string(),
        })
    })?;

    // 5. Decode signature
    let signature_bytes = decode_base64(signature_b64)?;
    let signature = Signature::from_bytes(
        signature_bytes
            .as_slice()
            .try_into()
            .map_err(|_| VoucherCoreError::Crypto("Invalid signature length".to_string()))?,
    );

    // 6. Extract public key from did:key
    let public_key = extract_pubkey_from_did_key(&did_key)?;

    // 7. Verify signature
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    if !verify_ed25519(&public_key, signing_input.as_bytes(), &signature) {
        return Err(VoucherCoreError::Crypto(
            "Signature verification failed".to_string(),
        ));
    }

    Ok((profile, did_key))
}

/// Extracts an Ed25519 public key from a did:key URI.
///
/// Delegates to the canonical parser `crypto::get_pubkey_from_user_id`:
///
/// * It enforces the EXACT multicodec length (34 bytes), rejecting
///   trailing-garbage aliases such as `did:key:z<valid-key><extra>` that map
///   to the same key but are different identity strings (malleable IDs would
///   break equality-based authorization logic).
/// * It transparently supports prefixed SAI user IDs
///   (`prefix:checksum@did:key:z...`), the normal output of `create_user_id`,
///   so exported profiles can be re-imported losslessly.
///
/// # Arguments
/// * `did_key` - The did:key URI or prefixed SAI user ID.
///
/// # Returns
/// The EdPublicKey or an error.
fn extract_pubkey_from_did_key(did_key: &str) -> Result<EdPublicKey, VoucherCoreError> {
    crate::services::crypto::ValidatedUserId::parse_exact(did_key)
        .map(|v| *v.public_key())
        .map_err(VoucherCoreError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::crypto::generate_ed25519_keypair_for_tests;

    #[test]
    fn test_jws_roundtrip() {
        // Generate test keypair
        let (public_key, signing_key) = generate_ed25519_keypair_for_tests(Some("test_seed"));

        // Create a did:key
        const ED25519_MULTICODEC_PREFIX: [u8; 2] = [0xed, 0x01];
        let mut bytes_to_encode = Vec::with_capacity(34);
        bytes_to_encode.extend_from_slice(&ED25519_MULTICODEC_PREFIX);
        bytes_to_encode.extend_from_slice(&public_key.to_bytes());
        let did_key = format!("did:key:z{}", bs58::encode(bytes_to_encode).into_string());

        // Create test profile
        let mut profile = PublicProfile::default();
        profile.id = Some(did_key.clone());
        profile.first_name = Some("Max".to_string());
        profile.last_name = Some("Mustermann".to_string());
        profile.protocol_version = Some("v1".to_string());

        // Export as JWS
        let jws = export_profile_as_jws(&signing_key, &profile).expect("JWS export failed");
        println!("JWS: {}", jws);

        // Import and verify
        let (imported_profile, imported_did) =
            verify_and_import_jws_profile(&jws).expect("JWS import failed");

        // Compare
        assert_eq!(imported_profile, profile);
        assert_eq!(imported_did, did_key);
    }

    #[test]
    fn test_jws_invalid_signature() {
        let (public_key, signing_key) = generate_ed25519_keypair_for_tests(Some("test_seed2"));

        let mut bytes_to_encode = Vec::with_capacity(34);
        bytes_to_encode.extend_from_slice(&[0xed, 0x01]);
        bytes_to_encode.extend_from_slice(&public_key.to_bytes());
        let did_key = format!("did:key:z{}", bs58::encode(bytes_to_encode).into_string());

        let mut profile = PublicProfile::default();
        profile.id = Some(did_key);
        profile.first_name = Some("Test".to_string());

        let mut jws = export_profile_as_jws(&signing_key, &profile).expect("JWS export failed");
        let (baseline_profile, _) = verify_and_import_jws_profile(&jws)
            .expect("unmodified JWS baseline must verify cleanly");
        assert_eq!(baseline_profile, profile);

        // Manipulate signature (replace last character)
        let last_char = jws.pop().unwrap();
        jws.push(if last_char == 'A' { 'B' } else { 'A' });

        let sig_err = verify_and_import_jws_profile(&jws)
            .expect_err("tampered JWS signature must be rejected");
        assert!(
            matches!(sig_err, VoucherCoreError::Crypto(ref msg) if msg == "Signature verification failed"),
            "expected Crypto signature failure, got: {sig_err:?}"
        );
    }

    #[test]
    fn test_jws_missing_parts() {
        let parts_err = verify_and_import_jws_profile("invalid.jws")
            .expect_err("2-part JWS must be rejected");
        assert!(
            matches!(
                parts_err,
                crate::Error::Wallet(crate::error::WalletError::JwsError { ref reason })
                    if reason.contains("must have exactly 3 parts")
            ),
            "expected JwsError 3-parts failure, got: {parts_err:?}"
        );
    }
}
