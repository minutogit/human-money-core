//! # src/models/secure_container.rs
//!
//! Defines the data structure for an anonymized, signed, and multi-recipient
//! encrypted data container. This container serves as a universal and secure
//! transport medium for arbitrary data between users.

use crate::error::VoucherCoreError;
use crate::models::profile::UserIdentity;
use crate::services::crypto::dh::{ed25519_pub_to_x25519, ed25519_sk_to_x25519_sk};
use crate::services::crypto::identity::ValidatedUserId;
use crate::services::crypto::symmetric::{
    decrypt_data, decrypt_data_with_aad, decrypt_symmetric_password, encrypt_data,
    encrypt_data_with_aad, encrypt_symmetric_password,
};
use crate::services::crypto::{self, decode_base64, encode_base64, get_hash};
use crate::services::utils::to_canonical_json;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use zeroize::Zeroize;

pub const MAX_RECIPIENTS: usize = 256;
/// Maximum total recipients in the JWE envelope (256 target recipients + 1 sender double-key-wrapping slot).
pub const MAX_RECIPIENT_SLOTS: usize = MAX_RECIPIENTS + 1;
/// Current canonical schema version for `SecureContainer` envelopes.
pub const CURRENT_CONTAINER_SCHEMA_VERSION: u32 = 1;

/// Defines the type of content transported in the `SecureContainer`.
///
/// Using an enum instead of a plain string increases type safety
/// and makes the sender's intent explicit in the code.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub enum PayloadType {
    /// The payload is a `TransactionBundle` for a voucher transaction.
    TransactionBundle,
    /// The payload is a `SigningRequestBundle` submitted to a guarantor or co-signer for signing.
    VoucherForSigning,
    /// The payload is a `DetachedSignature` response in the signing workflow.
    DetachedSignature,
    /// The payload is a `TrustAssertion` for the Web-of-Trust.
    TrustAssertion,
    /// The payload is a `ProofOfDoubleSpend` (fraud proof).
    ProofOfDoubleSpend,
    /// The payload is a `VoucherStandardDefinition` (.standard TOML file).
    VoucherStandardDefinition,
    /// A generic type for future, not yet defined use cases.
    Generic(String),
}

impl Default for PayloadType {
    /// The default payload is a `TransactionBundle`, as this is the most common use case.
    fn default() -> Self {
        PayloadType::TransactionBundle
    }
}

impl PayloadType {
    /// Maps the internal payload type to a standardized DIDComm URI.
    ///
    /// These URIs are used in the JWE header as the `typ` field to indicate the type
    /// of content in a standard-compliant manner (DIDComm V2 compatibility).
    pub fn to_didcomm_uri(&self) -> String {
        let base_url = "https://github.com/minutogit/human-money-core/tree/main/protocols";
        match self {
            PayloadType::TransactionBundle => format!("{}/transfer/1.0/bundle.md", base_url),
            PayloadType::VoucherForSigning => format!("{}/signing/1.0/request.md", base_url),
            PayloadType::DetachedSignature => format!("{}/signing/1.0/response.md", base_url),
            PayloadType::ProofOfDoubleSpend => format!("{}/conflict/1.0/proof.md", base_url),
            PayloadType::TrustAssertion => format!("{}/trust/1.0/assertion.md", base_url),
            PayloadType::VoucherStandardDefinition => {
                format!("{}/standard/1.0/definition.md", base_url)
            }
            PayloadType::Generic(s) => {
                let sanitized: String = s
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                    .take(64)
                    .collect();
                let safe_s = if sanitized.is_empty() {
                    "custom"
                } else {
                    &sanitized
                };
                format!("{}/generic/1.0/{}.md", base_url, safe_s)
            }
        }
    }
}

/// Defines the type of encryption for the container.
///
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum EncryptionType {
    /// Encrypted with ephemeral key and recipient DID(s) (asymmetric).
    Asymmetric,
    /// Encrypted with a one-time password/PIN via PBKDF2 (symmetric).
    Symmetric,
    /// Unencrypted (cleartext, only for signing requests and other non-financial payloads!).
    None,
}

/// Defines the privacy mode for asymmetric encryption.
///
/// This mode determines whether and how the recipient ID is stored in the JWE header
/// (kid field).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Default)]
pub enum PrivacyMode {
    /// Maximum privacy: JWE header remains empty. Recipients use trial decryption.
    #[default]
    TrialDecryption,
    /// Obfuscated routing: The ID is stored hashed in the `kid` field (allows fast lookup without cleartext ID).
    HashedRouting,
    /// Cleartext routing: The did:key is stored in cleartext in the `kid` field (maximum transparency / for simple offline routing).
    CleartextRouting,
}

/// Configuration for container encryption.
///
/// This enum is used to configure the type of encryption when creating
/// a SecureContainer. It is passed directly through the API layers
/// down to the wallet level.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value")]
pub enum ContainerConfig {
    /// Asymmetric encryption with a single DID and PrivacyMode.
    TargetDid(String, PrivacyMode),
    /// Asymmetric encryption with multiple DIDs and PrivacyMode.
    TargetDids(Vec<String>, PrivacyMode),
    /// Symmetric encryption with a password/PIN.
    Password(String),
    /// No encryption (cleartext, only for non-financial payloads!).
    Cleartext,
}

impl std::fmt::Debug for ContainerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TargetDid(id, mode) => f.debug_tuple("TargetDid").field(id).field(mode).finish(),
            Self::TargetDids(ids, mode) => {
                f.debug_tuple("TargetDids").field(ids).field(mode).finish()
            }
            Self::Password(_) => f.debug_tuple("Password").field(&"[REDACTED]").finish(),
            Self::Cleartext => f.write_str("Cleartext"),
        }
    }
}

fn validate_payload_type(content_type: &PayloadType) -> Result<(), VoucherCoreError> {
    if let PayloadType::Generic(s) = content_type {
        if s.is_empty()
            || s.len() > 64
            || s.chars()
                .any(|c| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
        {
            return Err(VoucherCoreError::ContainerValidation(format!(
                "Invalid generic payload type: '{}' must be 1..64 characters and contain only [a-zA-Z0-9_-]",
                s
            )));
        }
    }
    Ok(())
}

/// JWE recipient structure (RFC 7516).
///
/// Contains the data encrypted for a specific recipient.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JweRecipient {
    /// Optional headers per recipient (e.g. 'kid' = recipient's did:key).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<serde_json::Value>,

    /// Base64url-encoded encrypted payload key.
    pub encrypted_key: String,
}

/// RFC 7516 JSON Web Encryption (JWE) General Serialization.
///
/// This structure implements the JWE standard for encrypted containers.
/// It replaces the proprietary format and is DIDComm V2-compatible.
///
/// The structure implements Forward Secrecy through ephemeral keys in the
/// Protected Header and supports multiple recipients via the recipients array.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SecureContainer {
    /// Wire schema version (`1`).
    pub schema_version: u32,
    /// Base64url-encoded Protected Header as string.
    /// Must contain at least 'alg', 'enc', 'typ' and 'epk' (Ephemeral Public Key).
    pub protected: String,

    /// Unprotected Header (optional). Can be used e.g. for sender IDs
    /// if these do not need to be encrypted or signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unprotected: Option<serde_json::Value>,

    /// Array of recipients with their specific encrypted payload keys.
    pub recipients: Vec<JweRecipient>,

    /// Base64url-encoded Initialization Vector (nonce for ChaCha20-Poly1305).
    pub iv: String,

    /// Base64url-encoded ciphertext (the encrypted payload).
    pub ciphertext: String,

    /// Base64url-encoded authentication tag (from ChaCha20-Poly1305).
    pub tag: String,

    /// Sender's digital signature (Ed25519) signing the container hash,
    /// thereby ensuring authenticity and integrity of the entire container.
    /// This field is NOT part of the JWE standard, but is used for container signature.
    pub signature: String,

    /// `encryption_type`: Configuration of encryption (Asymmetric, Symmetric, None).
    /// For JWE this is implicitly determined by the presence of recipients,
    /// but is retained for internal logic.
    pub et: EncryptionType,

    /// `salt`: Salt for PBKDF2 derivation (only set for Symmetric).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub salt: Option<String>,

    /// `id`: A unique ID for this container, generated from the hash of its contents.
    /// This field is NOT part of the JWE standard, but is used for container identification.
    pub i: String,

    /// `content_type`: Indicates what type of data is contained in the payload.
    /// This field is NOT part of the JWE standard (located in protected header as 'typ'),
    /// but is retained for internal logic.
    pub c: PayloadType,
}

impl SecureContainer {
    /// Deserializes a `SecureContainer` from JSON bytes with explicit schema version checking.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, VoucherCoreError> {
        crate::services::utils::deserialize_versioned_json(
            bytes,
            "secure_container",
            CURRENT_CONTAINER_SCHEMA_VERSION,
            |c: &SecureContainer| {
                crate::services::utils::check_schema_version(
                    "secure_container",
                    c.schema_version,
                    CURRENT_CONTAINER_SCHEMA_VERSION,
                )
            },
        )
    }

    /// Creates, encrypts, and signs a JWE-compatible `SecureContainer` with configurable encryption.
    ///
    /// This method implements RFC 7516 JSON Web Encryption (JWE) General Serialization.
    /// For asymmetric encryption, a Protected Header with alg, enc, typ, and epk is created,
    /// and the payload is encrypted using the Protected Header as AAD.
    ///
    /// # Arguments
    /// * `sender_identity` - The sender's identity, including keys.
    /// * `config` - The encryption configuration (TargetDid, Password, or Cleartext).
    /// * `payload` - The raw payload data to encrypt (e.g. a serialized JSON object).
    /// * `content_type` - The payload type.
    ///
    /// # Returns
    /// A `Result` containing the fully configured `SecureContainer` or a `VoucherCoreError`.
    pub fn seal(
        sender_identity: &UserIdentity,
        config: &ContainerConfig,
        payload: &[u8],
        content_type: PayloadType,
    ) -> Result<Self, VoucherCoreError> {
        // Security check: Plaintext must not be used for financial payloads
        if *config == ContainerConfig::Cleartext && content_type == PayloadType::TransactionBundle {
            return Err(VoucherCoreError::PlaintextNotAllowedForFinancialPayload);
        }

        validate_payload_type(&content_type)?;

        let (recipient_ids, privacy_mode) = match config {
            ContainerConfig::TargetDid(id, mode) => (vec![id.clone()], mode.clone()),
            ContainerConfig::TargetDids(ids, mode) => {
                if ids.len() > MAX_RECIPIENTS {
                    return Err(VoucherCoreError::ContainerValidation(format!(
                        "Too many recipients: {} exceeds maximum allowed {}",
                        ids.len(),
                        MAX_RECIPIENTS
                    )));
                }
                (ids.clone(), mode.clone())
            }
            _ => (Vec::new(), PrivacyMode::TrialDecryption),
        };

        let (encryption_type, protected, recipients, iv, ciphertext, tag, salt) = match config {
            ContainerConfig::TargetDid(_, _) | ContainerConfig::TargetDids(_, _) => {
                // Asymmetric encryption (JWE format)
                let esk_priv_static = x25519_dalek::StaticSecret::random_from_rng(OsRng);
                let esk_pub = x25519_dalek::PublicKey::from(&esk_priv_static);

                // Ephemeral public key as Base64url for protected header
                let epk_b64 = encode_base64(esk_pub.as_bytes());

                // Build protected header (RFC 7516)
                let protected_header = json!({
                    "alg": "ECDH-ES+A256KW",
                    "enc": "C20P", // ChaCha20-Poly1305
                    "typ": content_type.to_didcomm_uri(),
                    "epk": epk_b64
                });
                let protected_json = serde_json::to_string(&protected_header).map_err(|e| {
                    VoucherCoreError::Crypto(format!("Failed to serialize protected header: {}", e))
                })?;
                let protected_b64 = encode_base64(protected_json.as_bytes());

                // Generate and encrypt payload key
                let (recipients_vec, payload_key) = {
                    let mut payload_key = zeroize::Zeroizing::new([0u8; 32]);
                    OsRng.fill_bytes(payload_key.as_mut_slice());

                    let mut recipients = Vec::new();

                    // Key wrapping for all recipients
                    for recipient_id in recipient_ids {
                        let validated_recipient = ValidatedUserId::parse(&recipient_id)?;
                        let recipient_pubkey_ed = *validated_recipient.public_key();
                        let recipient_pubkey_x = ed25519_pub_to_x25519(&recipient_pubkey_ed);

                        let shared_secret = esk_priv_static.diffie_hellman(&recipient_pubkey_x);
                        if !shared_secret.was_contributory() {
                            return Err(VoucherCoreError::Crypto(
                                "Non-contributory X25519 key exchange rejected (low-order point)"
                                    .to_string(),
                            ));
                        }
                        let kek = derive_kek(
                            shared_secret.as_bytes(),
                            esk_pub.as_bytes(),
                            recipient_pubkey_x.as_bytes(),
                        )?;
                        let encrypted_payload_key = encrypt_data(&kek, payload_key.as_slice())?;

                        // Set header based on PrivacyMode
                        let header = match privacy_mode {
                            PrivacyMode::TrialDecryption => None,
                            PrivacyMode::HashedRouting => {
                                Some(json!({"kid": get_hash(validated_recipient.as_str())}))
                            }
                            PrivacyMode::CleartextRouting => {
                                Some(json!({"kid": validated_recipient.as_str()}))
                            }
                        };

                        recipients.push(JweRecipient {
                            header,
                            encrypted_key: encode_base64(&encrypted_payload_key),
                        });
                    }

                    // Double-Key-Wrapping for the sender
                    let sender_static_sk_x = ed25519_sk_to_x25519_sk(&sender_identity.signing_key);
                    let sender_static_pk_x = x25519_dalek::PublicKey::from(&sender_static_sk_x);
                    let shared_secret_sender = sender_static_sk_x.diffie_hellman(&esk_pub);
                    if !shared_secret_sender.was_contributory() {
                        return Err(VoucherCoreError::Crypto(
                            "Non-contributory X25519 key exchange rejected (low-order point)"
                                .to_string(),
                        ));
                    }
                    let kek_sender = derive_kek(
                        shared_secret_sender.as_bytes(),
                        esk_pub.as_bytes(),
                        sender_static_pk_x.as_bytes(),
                    )?;
                    let encrypted_payload_key_sender =
                        encrypt_data(&kek_sender, payload_key.as_slice())?;

                    // Set header for sender based on PrivacyMode
                    let sender_header = match privacy_mode {
                        PrivacyMode::TrialDecryption => None,
                        PrivacyMode::HashedRouting => {
                            Some(json!({"kid": get_hash(&sender_identity.user_id), "sender": true}))
                        }
                        PrivacyMode::CleartextRouting => {
                            Some(json!({"kid": sender_identity.user_id.clone(), "sender": true}))
                        }
                    };

                    recipients.push(JweRecipient {
                        header: sender_header,
                        encrypted_key: encode_base64(&encrypted_payload_key_sender),
                    });

                    (recipients, payload_key)
                };

                // Encrypt payload with AAD (protected header)
                // In JWE, AAD is the base64url-encoded protected header string (ASCII)
                let (nonce_bytes, ciphertext_bytes, tag_bytes) =
                    encrypt_data_with_aad(&payload_key, payload, protected_b64.as_bytes())
                        .map_err(VoucherCoreError::SymmetricEncryption)?;

                let iv_b64 = encode_base64(&nonce_bytes);
                let ciphertext_b64 = encode_base64(&ciphertext_bytes);
                let tag_b64 = encode_base64(&tag_bytes);

                (
                    EncryptionType::Asymmetric,
                    protected_b64,
                    recipients_vec,
                    iv_b64,
                    ciphertext_b64,
                    tag_b64,
                    None,
                )
            }
            ContainerConfig::Password(password) if password.is_empty() => {
                return Err(VoucherCoreError::Crypto(
                    "Password cannot be empty".to_string(),
                ));
            }
            ContainerConfig::Password(password) => {
                // Symmetric encryption with password
                let (ciphertext, salt) = encrypt_symmetric_password(payload, password)?;
                let encrypted_payload_b64 = encode_base64(&ciphertext);
                let salt_b64 = encode_base64(&salt);

                // Empty protected header for symmetric encryption
                let protected_b64 = String::new();
                let recipients = Vec::new();
                let iv_b64 = String::new();
                let tag_b64 = String::new();

                (
                    EncryptionType::Symmetric,
                    protected_b64,
                    recipients,
                    iv_b64,
                    encrypted_payload_b64,
                    tag_b64,
                    Some(salt_b64),
                )
            }
            ContainerConfig::Cleartext => {
                // No encryption (Base64-encoded cleartext)
                let encrypted_payload_b64 = encode_base64(payload);

                let protected_b64 = String::new();
                let recipients = Vec::new();
                let iv_b64 = String::new();
                let tag_b64 = String::new();

                (
                    EncryptionType::None,
                    protected_b64,
                    recipients,
                    iv_b64,
                    encrypted_payload_b64,
                    tag_b64,
                    None,
                )
            }
        };

        // Assemble container (JWE format)
        let mut container = SecureContainer {
            schema_version: CURRENT_CONTAINER_SCHEMA_VERSION,
            protected,
            unprotected: None,
            recipients,
            iv,
            ciphertext,
            tag,
            signature: String::new(),
            et: encryption_type,
            salt,
            i: String::new(),
            c: content_type.clone(),
        };

        // Generate container_id from hash of canonical content
        let container_json_for_id = to_canonical_json(&container)?;
        container.i = get_hash(container_json_for_id);

        // Sign the container_id
        let signature = crypto::sign_ed25519(&sender_identity.signing_key, container.i.as_bytes());
        container.signature = encode_base64(&signature.to_bytes());

        Ok(container)
    }

    /// HMSEC-SA06-09: Verifies the wrapper-vs-payload binding of a
    /// `SecureContainer` by recomputing the integrity id from the received
    /// bytes. `i` and `signature` are excluded exactly as during creation,
    /// so the check covers ALL AEAD-exempt envelope fields (`unprotected`, `salt`, `et`, `c`, recipients, ...).
    pub fn verify_integrity(&self) -> Result<(), VoucherCoreError> {
        if self.recipients.len() > MAX_RECIPIENT_SLOTS {
            return Err(VoucherCoreError::ContainerValidation(format!(
                "Too many recipients: {} exceeds maximum allowed {}",
                self.recipients.len(),
                MAX_RECIPIENT_SLOTS
            )));
        }
        let mut container_for_hash = self.clone();
        container_for_hash.i = String::new();
        container_for_hash.signature = String::new();
        let expected_i = get_hash(to_canonical_json(&container_for_hash)?);
        if self.i != expected_i {
            return Err(crate::error::ValidationError::InvalidContainerSignature.into());
        }
        Ok(())
    }

    /// Verifies the digital signature of the SecureContainer against a claimed sender ID.
    pub fn verify_container_signature(&self, sender_id: &str) -> Result<(), VoucherCoreError> {
        if self.signature.len() > 128 {
            return Err(crate::error::ValidationError::InvalidContainerSignature.into());
        }
        self.verify_integrity()?;
        let validated_sender = ValidatedUserId::parse_exact(sender_id)?;
        let sender_pubkey_ed = validated_sender.public_key();
        let signature_bytes = decode_base64(&self.signature)?;
        let signature = ed25519_dalek::Signature::from_slice(&signature_bytes)?;

        if !crypto::verify_ed25519(sender_pubkey_ed, self.i.as_bytes(), &signature) {
            return Err(crate::error::ValidationError::InvalidContainerSignature.into());
        }

        Ok(())
    }

    /// Decrypts the payload of a JWE-compatible `SecureContainer` with configurable encryption.
    /// **Note:** This function does NOT verify the container's signature, as
    /// the `sender_id` from the (still encrypted) payload is required for that.
    /// Signature verification is the caller's responsibility (e.g. `bundle_processor`).
    ///
    /// # Arguments
    /// * `recipient_identity` - The identity of the recipient (required for `EncryptionType::Asymmetric`,
    ///   optional `None` for `EncryptionType::Symmetric` or `EncryptionType::None`).
    /// * `password` - Optional password for symmetric encryption.
    ///
    /// # Returns
    /// A `Result` containing the decrypted payload data or a `VoucherCoreError`.
    pub fn open(
        &self,
        recipient_identity: Option<&UserIdentity>,
        password: Option<&str>,
    ) -> Result<Vec<u8>, VoucherCoreError> {
        validate_payload_type(&self.c)?;
        if self.recipients.len() > MAX_RECIPIENT_SLOTS {
            return Err(VoucherCoreError::ContainerValidation(format!(
                "Too many recipients: {} exceeds maximum allowed {}",
                self.recipients.len(),
                MAX_RECIPIENT_SLOTS
            )));
        }
        match self.et {
            EncryptionType::Asymmetric => {
                let recipient_identity = recipient_identity.ok_or_else(|| {
                    VoucherCoreError::Crypto(
                        "Recipient identity is required to open an asymmetric container"
                            .to_string(),
                    )
                })?;

                if self.iv.len() > 32 || self.tag.len() > 32 {
                    return Err(VoucherCoreError::ContainerValidation(
                        "Asymmetric container IV or tag exceeds maximum length (32)".to_string(),
                    ));
                }

                // JWE format for asymmetric encryption
                let recipient_x25519_sk = ed25519_sk_to_x25519_sk(&recipient_identity.signing_key);

                // Decode protected header and extract epk
                if self.protected.is_empty() {
                    return Err(VoucherCoreError::Crypto(
                        "Protected header is required for asymmetric encryption".to_string(),
                    ));
                }
                if self.protected.len() > 4096 {
                    return Err(VoucherCoreError::Crypto(
                        "Protected header exceeds maximum size limit (4096 bytes)".to_string(),
                    ));
                }

                let protected_bytes = decode_base64(&self.protected)?;
                if protected_bytes.len() > 4096 {
                    return Err(VoucherCoreError::Crypto(
                        "Protected header payload exceeds maximum size limit".to_string(),
                    ));
                }
                let protected_header_json =
                    serde_json::from_slice::<serde_json::Value>(&protected_bytes).map_err(|e| {
                        VoucherCoreError::Crypto(format!("Failed to parse protected header: {}", e))
                    })?;

                const KNOWN_WEAK_ALGS: &[&str] = &["none", "dir", "HS256", "HS384", "HS512"];
                const KNOWN_WEAK_ENCS: &[&str] = &["none", "A128GCM", "A192GCM", "A128CBC-HS256"];
                let alg = protected_header_json["alg"].as_str().unwrap_or("");
                let enc = protected_header_json["enc"].as_str().unwrap_or("");
                if (!alg.is_empty() && alg != "ECDH-ES+A256KW" && !KNOWN_WEAK_ALGS.contains(&alg))
                    || (!enc.is_empty() && enc != "C20P" && !KNOWN_WEAK_ENCS.contains(&enc))
                {
                    return Err(VoucherCoreError::UnsupportedFutureFormat {
                        component: "secure_container_crypto".to_string(),
                        found: 2,
                        max_supported: CURRENT_CONTAINER_SCHEMA_VERSION,
                    });
                }
                if alg != "ECDH-ES+A256KW"
                    || enc != "C20P"
                    || protected_header_json["typ"].as_str()
                        != Some(self.c.to_didcomm_uri().as_str())
                {
                    return Err(VoucherCoreError::ContainerValidation(
                        "Invalid protected header parameters (alg/enc/typ mismatch)".to_string(),
                    ));
                }

                let epk_b64 = protected_header_json["epk"].as_str().ok_or_else(|| {
                    VoucherCoreError::Crypto("Missing epk in protected header".to_string())
                })?;
                let esk_pub_bytes = decode_base64(epk_b64)?;
                let esk_pub =
                    x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(esk_pub_bytes).map_err(
                        |_| VoucherCoreError::Crypto("Invalid ephemeral key length".to_string()),
                    )?);

                // Compute X25519 shared secret and KEK once outside the recipient loop.
                let shared_secret = recipient_x25519_sk.diffie_hellman(&esk_pub);
                if !shared_secret.was_contributory() {
                    log::warn!("Rejecting non-contributory X25519 key exchange (low-order point)");
                    return Err(VoucherCoreError::NotAnIntendedRecipient);
                }
                let recipient_x25519_pk = x25519_dalek::PublicKey::from(&recipient_x25519_sk);
                let kek = derive_kek(
                    shared_secret.as_bytes(),
                    esk_pub.as_bytes(),
                    recipient_x25519_pk.as_bytes(),
                )?;

                // Search for matching recipient in recipients array
                let mut decrypted_payload_key: Option<zeroize::Zeroizing<[u8; 32]>> = None;

                // Compute hash of own ID once for HashedRouting
                let my_hash = get_hash(&recipient_identity.user_id);

                for recipient in &self.recipients {
                    if recipient.encrypted_key.len() > 128 {
                        return Err(VoucherCoreError::ContainerValidation(
                            "Recipient encrypted_key exceeds maximum length (128)".to_string(),
                        ));
                    }
                    let should_try_decrypt = match recipient
                        .header
                        .as_ref()
                        .and_then(|h| h.get("kid"))
                        .and_then(|v| v.as_str())
                    {
                        // If kid is present, check whether it is my plaintext ID or my hash
                        Some(kid) => kid == recipient_identity.user_id || kid == my_hash,
                        // If no header/kid is present, we MUST try (Trial Decryption Fallback)
                        None => true,
                    };

                    if should_try_decrypt {
                        let Ok(encrypted_payload_key) = decode_base64(&recipient.encrypted_key)
                        else {
                            continue;
                        };

                        if let Ok(payload_key_bytes) = decrypt_data(&kek, &encrypted_payload_key) {
                            let payload_key_bytes = zeroize::Zeroizing::new(payload_key_bytes);
                            if let Ok(key_array) =
                                <[u8; 32]>::try_from(payload_key_bytes.as_slice())
                            {
                                decrypted_payload_key = Some(zeroize::Zeroizing::new(key_array));
                                break;
                            }
                        }
                    }
                }

                let payload_key =
                    decrypted_payload_key.ok_or(VoucherCoreError::NotAnIntendedRecipient)?;

                // Decode ciphertext and tag
                let iv = decode_base64(&self.iv)?;
                let ciphertext = decode_base64(&self.ciphertext)?;
                let tag = decode_base64(&self.tag)?;

                // Use protected header as AAD
                let aad = self.protected.as_bytes();

                // Decrypt payload with AAD
                let plaintext = decrypt_data_with_aad(&payload_key, &iv, &ciphertext, &tag, aad)
                    .map_err(VoucherCoreError::SymmetricEncryption)?;

                Ok(plaintext)
            }
            EncryptionType::Symmetric => {
                // Symmetric encryption with password
                let password = password.ok_or(VoucherCoreError::PasswordRequired)?;
                let salt_b64 = self.salt.as_ref().ok_or_else(|| {
                    VoucherCoreError::Crypto("Salt missing for symmetric encryption".to_string())
                })?;
                if salt_b64.len() > 32 {
                    return Err(VoucherCoreError::ContainerValidation(
                        "Symmetric salt exceeds maximum length (32)".to_string(),
                    ));
                }
                let salt = decode_base64(salt_b64)?;
                let salt_array: [u8; 16] = salt.try_into().map_err(|_| {
                    VoucherCoreError::Crypto("Invalid salt length (expected 16 bytes)".to_string())
                })?;

                let encrypted_payload = decode_base64(&self.ciphertext)?;
                decrypt_symmetric_password(&encrypted_payload, password, &salt_array)
            }
            EncryptionType::None => {
                if self.c == PayloadType::TransactionBundle {
                    return Err(VoucherCoreError::PlaintextNotAllowedForFinancialPayload);
                }
                // No encryption (simply base64-decode)
                decode_base64(&self.ciphertext)
            }
        }
    }
}

/// Derives a Key-Encryption-Key (KEK) from a shared secret via HKDF, bound to the
/// ephemeral X25519 key and intended recipient's static X25519 key.
fn derive_kek(
    shared_secret: &[u8],
    epk: &[u8; 32],
    recipient_x25519_pub: &[u8; 32],
) -> Result<zeroize::Zeroizing<[u8; 32]>, VoucherCoreError> {
    let hkdf = Hkdf::<Sha256>::new(None, shared_secret);
    let mut kek = zeroize::Zeroizing::new([0u8; 32]);
    hkdf.expand_multi_info(
        &[
            b"secure-container-kek-v2",
            epk.as_slice(),
            recipient_x25519_pub.as_slice(),
        ],
        kek.as_mut_slice(),
    )
    .map_err(|e| VoucherCoreError::KeyDerivationError(e.to_string()))?;
    Ok(kek)
}

/// Implements `Drop` to securely zeroize sensitive fields in `SecureContainer`.
///
/// Coverage note (HMSEC-SA05-06): besides the JWE transport fields, every
/// per-recipient wrapped payload key (`encrypted_key`) and the symmetric KDF
/// salt are sensitive key-material remnants and MUST be cleared as well —
/// recovering a wrapped payload key from stale heap memory defeats the
/// forward-secrecy design of the ephemeral key wrapping.
///
/// Known limitation (defense-in-depth): JSON header structures
/// (`unprotected`, `JweRecipient::header`) may carry identifiers but cannot be
/// reliably zeroized (nested Strings inside `serde_json::Value`); they are
/// released by setting them to `None`. String zeroization also cannot cover
/// reallocated copies — this is in-place hygiene, not an allocator strategy.
impl Drop for SecureContainer {
    fn drop(&mut self) {
        self.protected.zeroize();
        self.iv.zeroize();
        self.ciphertext.zeroize();
        self.tag.zeroize();
        self.signature.zeroize();
        // Wrapped per-recipient payload keys: the most sensitive remnants.
        for recipient in &mut self.recipients {
            recipient.encrypted_key.zeroize();
        }
        // Symmetric-mode PBKDF2 salt.
        if let Some(salt) = self.salt.as_mut() {
            salt.zeroize();
        }
        // Release identifier-bearing JSON headers (cannot be byte-zeroized).
        self.unprotected = None;
        for recipient in &mut self.recipients {
            recipient.header = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_payload_type_to_didcomm_uri() {
        let base = "https://github.com/minutogit/human-money-core/tree/main/protocols";
        assert_eq!(
            PayloadType::TransactionBundle.to_didcomm_uri(),
            format!("{}/transfer/1.0/bundle.md", base)
        );
        assert_eq!(
            PayloadType::VoucherForSigning.to_didcomm_uri(),
            format!("{}/signing/1.0/request.md", base)
        );
        assert_eq!(
            PayloadType::DetachedSignature.to_didcomm_uri(),
            format!("{}/signing/1.0/response.md", base)
        );
        assert_eq!(
            PayloadType::ProofOfDoubleSpend.to_didcomm_uri(),
            format!("{}/conflict/1.0/proof.md", base)
        );
        assert_eq!(
            PayloadType::TrustAssertion.to_didcomm_uri(),
            format!("{}/trust/1.0/assertion.md", base)
        );
        assert_eq!(
            PayloadType::VoucherStandardDefinition.to_didcomm_uri(),
            format!("{}/standard/1.0/definition.md", base)
        );
        assert_eq!(
            PayloadType::Generic("custom".to_string()).to_didcomm_uri(),
            format!("{}/generic/1.0/custom.md", base)
        );
    }

    #[test]
    fn test_container_config_serialization() {
        // This test ensures that the JSON structure of ContainerConfig
        // (especially TargetDid) remains stable and matches the expectations
        // of the frontend (arrays for tuple variants).

        let did = "did:key:z6MkiaMJCkd36qJ3FMgfqj9PFDsAqVF3aY8mEaa4t46Yr9Px";
        let config = ContainerConfig::TargetDid(did.to_string(), PrivacyMode::TrialDecryption);

        let json = serde_json::to_string(&config).unwrap();

        // Expected format with #[serde(tag = "type", content = "value")] and tuple variant:
        // value must be an array.
        assert!(json.contains("\"type\":\"TargetDid\""));
        assert!(json.contains(&format!("\"value\":[\"{}\",\"TrialDecryption\"]", did)));

        // Cross-check: Deserialization of manual JSON (as received from TS)
        let ts_json = format!(
            r#"{{"type": "TargetDid", "value": ["{}", "TrialDecryption"]}}"#,
            did
        );
        let deserialized: ContainerConfig =
            serde_json::from_str(&ts_json).expect("TS JSON should be valid");

        match deserialized {
            ContainerConfig::TargetDid(d, m) => {
                assert_eq!(d, did);
                assert_eq!(m, PrivacyMode::TrialDecryption);
            }
            _ => panic!("Wrong variant deserialized"),
        }
    }

    /// Attack invariant: `SecureContainer` accepts a valid 1-recipient seal/open
    /// (positive baseline) and rejects `MAX_RECIPIENTS + 1` / `MAX_RECIPIENT_SLOTS + 1`
    /// with `ContainerValidation("Too many recipients")` across `seal`, `verify_integrity`, and `open`.
    #[test]
    fn test_max_recipients_limit_enforced() {
        use crate::services::crypto::{create_user_id, generate_ed25519_keypair_for_tests};

        let (sender_pub, sender_sk) = generate_ed25519_keypair_for_tests(Some("max_recip_sender"));
        let sender_did = create_user_id(&sender_pub, Some("sender")).unwrap();
        let sender = UserIdentity {
            user_id: sender_did,
            signing_key: sender_sk,
            public_key: sender_pub,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        // Positive baseline: 1-recipient seal + open succeeds before hitting recipient cap.
        let (recip_pub, recip_sk) = generate_ed25519_keypair_for_tests(Some("max_recip_valid"));
        let recip_did = create_user_id(&recip_pub, Some("recip")).unwrap();
        let recip = UserIdentity {
            user_id: recip_did.clone(),
            signing_key: recip_sk,
            public_key: recip_pub,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };
        let baseline = SecureContainer::seal(
            &sender,
            &ContainerConfig::TargetDids(vec![recip_did], PrivacyMode::TrialDecryption),
            b"test payload",
            PayloadType::TrustAssertion,
        )
        .expect("baseline 1-recipient seal must succeed");
        assert_eq!(
            baseline
                .open(Some(&recip), None)
                .expect("baseline recipient must decrypt"),
            b"test payload"
        );

        // 1. Sealing with MAX_RECIPIENTS + 1 (257) recipient IDs must fail immediately.
        let too_many_dids: Vec<String> = (0..=MAX_RECIPIENTS)
            .map(|i| format!("did:key:z6Mkdummydummydummydummydummydummydummy{}", i))
            .collect();
        assert_eq!(too_many_dids.len(), MAX_RECIPIENTS + 1);

        let seal_res = SecureContainer::seal(
            &sender,
            &ContainerConfig::TargetDids(too_many_dids, PrivacyMode::TrialDecryption),
            b"test payload",
            PayloadType::TrustAssertion,
        );
        match seal_res {
            Err(VoucherCoreError::ContainerValidation(msg)) => {
                assert!(
                    msg.contains(&format!(
                        "Too many recipients: {} exceeds maximum allowed {}",
                        MAX_RECIPIENTS + 1,
                        MAX_RECIPIENTS
                    )),
                    "Expected recipient cap error, got: {}",
                    msg
                );
            }
            other => panic!("Expected ContainerValidation error, got: {:?}", other),
        }

        // 2. A container with MAX_RECIPIENT_SLOTS + 1 (258) recipients must be rejected by verify_integrity().
        let inflated_container = SecureContainer {
            schema_version: CURRENT_CONTAINER_SCHEMA_VERSION,
            protected: String::new(),
            unprotected: None,
            recipients: vec![
                JweRecipient {
                    header: None,
                    encrypted_key: "dummy_key".to_string(),
                };
                MAX_RECIPIENT_SLOTS + 1
            ],
            iv: String::new(),
            ciphertext: String::new(),
            tag: String::new(),
            signature: String::new(),
            et: EncryptionType::Asymmetric,
            salt: None,
            i: String::new(),
            c: PayloadType::TrustAssertion,
        };
        let integrity_res = inflated_container.verify_integrity();
        match integrity_res {
            Err(VoucherCoreError::ContainerValidation(msg)) => {
                assert!(
                    msg.contains(&format!(
                        "Too many recipients: {} exceeds maximum allowed {}",
                        MAX_RECIPIENT_SLOTS + 1,
                        MAX_RECIPIENT_SLOTS
                    )),
                    "Expected recipient cap error, got: {}",
                    msg
                );
            }
            other => panic!("Expected ContainerValidation error, got: {:?}", other),
        }

        // 3. A container with MAX_RECIPIENT_SLOTS + 1 (258) recipients must be rejected by open().
        let open_res = inflated_container.open(Some(&sender), None);
        match open_res {
            Err(VoucherCoreError::ContainerValidation(msg)) => {
                assert!(
                    msg.contains(&format!(
                        "Too many recipients: {} exceeds maximum allowed {}",
                        MAX_RECIPIENT_SLOTS + 1,
                        MAX_RECIPIENT_SLOTS
                    )),
                    "Expected recipient cap error, got: {}",
                    msg
                );
            }
            other => panic!("Expected ContainerValidation error, got: {:?}", other),
        }
    }

    #[test]
    fn test_multi_recipient_wot_trust_assertion_container() {
        use crate::services::crypto::{create_user_id, generate_ed25519_keypair_for_tests};

        let (sender_pub, sender_sk) = generate_ed25519_keypair_for_tests(Some("wot_ta_sender"));
        let sender_did = create_user_id(&sender_pub, None).unwrap();
        let sender = UserIdentity {
            user_id: sender_did,
            signing_key: sender_sk,
            public_key: sender_pub,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        // Create 32 recipient identities (Dunbar subset)
        const RECIPIENT_COUNT: usize = 32;
        let mut recipients: Vec<UserIdentity> = Vec::with_capacity(RECIPIENT_COUNT);
        let mut recipient_dids: Vec<String> = Vec::with_capacity(RECIPIENT_COUNT);

        for i in 0..RECIPIENT_COUNT {
            let seed = format!("wot_ta_recipient_{}", i);
            let (pub_k, sign_k) = generate_ed25519_keypair_for_tests(Some(&seed));
            let did = create_user_id(&pub_k, None).unwrap();
            recipients.push(UserIdentity {
                user_id: did.clone(),
                signing_key: sign_k,
                public_key: pub_k,
                mnemonic_entropy: None,
                mnemonic_language: None,
                has_bip39_passphrase: false,
            });
            recipient_dids.push(did);
        }

        // Unauthorized identity
        let (unauth_pub, unauth_sk) = generate_ed25519_keypair_for_tests(Some("wot_ta_unauth"));
        let unauth_did = create_user_id(&unauth_pub, None).unwrap();
        let unauth = UserIdentity {
            user_id: unauth_did,
            signing_key: unauth_sk,
            public_key: unauth_pub,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        let secret_trust_assertion_payload =
            b"{\"type\":\"TrustAssertion\",\"level\":3,\"target\":\"did:key:target123\"}";

        // Seal container with 32 recipients in TrialDecryption mode
        let container = SecureContainer::seal(
            &sender,
            &ContainerConfig::TargetDids(recipient_dids, PrivacyMode::TrialDecryption),
            secret_trust_assertion_payload,
            PayloadType::TrustAssertion,
        )
        .expect("Sealing TrustAssertion for 32 recipients should succeed");

        // Verify container envelope and metadata
        assert_eq!(container.c, PayloadType::TrustAssertion);
        assert_eq!(container.et, EncryptionType::Asymmetric);
        // 32 recipients + 1 double-key-wrapping sender entry
        assert_eq!(container.recipients.len(), RECIPIENT_COUNT + 1);
        assert!(container.verify_integrity().is_ok());
        assert!(
            container
                .verify_container_signature(&sender.user_id)
                .is_ok()
        );

        // Verify that multiple recipients (including first, middle, last) can open and decrypt
        for idx in [0, 1, 15, 16, 30, 31] {
            let decrypted = container
                .open(Some(&recipients[idx]), None)
                .unwrap_or_else(|e| panic!("Recipient {} failed to open container: {:?}", idx, e));
            assert_eq!(
                decrypted, secret_trust_assertion_payload,
                "Recipient {} decrypted content mismatch",
                idx
            );
        }

        // Verify that the sender can re-open their own container (Double Key Wrapping)
        let sender_decrypted = container
            .open(Some(&sender), None)
            .expect("Sender must be able to reopen container via Double Key Wrapping");
        assert_eq!(sender_decrypted, secret_trust_assertion_payload);

        // Verify that an unauthorized party cannot decrypt
        let unauth_result = container.open(Some(&unauth), None);
        assert!(matches!(
            unauth_result,
            Err(VoucherCoreError::NotAnIntendedRecipient)
        ));

        // Full Dunbar capacity test: seal and open with exact MAX_RECIPIENTS (256) target DIDs
        let mut dunbar_recipients: Vec<UserIdentity> = Vec::with_capacity(MAX_RECIPIENTS);
        let mut dunbar_recipient_dids: Vec<String> = Vec::with_capacity(MAX_RECIPIENTS);

        for i in 0..MAX_RECIPIENTS {
            let seed = format!("wot_dunbar_rec_{}", i);
            let (pub_k, sign_k) = generate_ed25519_keypair_for_tests(Some(&seed));
            let did = create_user_id(&pub_k, None).unwrap();
            dunbar_recipients.push(UserIdentity {
                user_id: did.clone(),
                signing_key: sign_k,
                public_key: pub_k,
                mnemonic_entropy: None,
                mnemonic_language: None,
                has_bip39_passphrase: false,
            });
            dunbar_recipient_dids.push(did);
        }

        let container_256 = SecureContainer::seal(
            &sender,
            &ContainerConfig::TargetDids(dunbar_recipient_dids, PrivacyMode::TrialDecryption),
            secret_trust_assertion_payload,
            PayloadType::TrustAssertion,
        )
        .expect("Sealing TrustAssertion for full 256 recipients (Dunbar capacity) must succeed");

        assert_eq!(container_256.recipients.len(), MAX_RECIPIENT_SLOTS);
        assert!(container_256.verify_integrity().is_ok());
        assert!(
            container_256
                .verify_container_signature(&sender.user_id)
                .is_ok()
        );

        // Verify recipient at index 0, index 127, and index 255 (first, middle, last)
        for idx in [0, 127, 255] {
            let decrypted = container_256
                .open(Some(&dunbar_recipients[idx]), None)
                .unwrap_or_else(|e| {
                    panic!("Dunbar recipient {} failed to open container: {:?}", idx, e)
                });
            assert_eq!(decrypted, secret_trust_assertion_payload);
        }

        // Verify sender can reopen the 256-recipient container
        let sender_decrypted_256 = container_256.open(Some(&sender), None).expect(
            "Sender must be able to reopen 256-recipient container via Double Key Wrapping",
        );
        assert_eq!(sender_decrypted_256, secret_trust_assertion_payload);

        // Verify unauthorized party cannot decrypt 256-recipient container
        assert!(matches!(
            container_256.open(Some(&unauth), None),
            Err(VoucherCoreError::NotAnIntendedRecipient)
        ));
    }
}
