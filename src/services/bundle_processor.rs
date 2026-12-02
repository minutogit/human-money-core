//! # src/services/bundle_processor.rs
//!
//! Encapsulates the logic for creating, encrypting, opening, and verifying
//! transaction bundles (`TransactionBundle`) and their `SecureContainer`.
//! This module is stateless and only operates on the data passed to it.

use ed25519_dalek::Signature;

use crate::error::ValidationError;
use crate::error::VoucherCoreError;
use crate::models::conflict::TransactionFingerprint;
use crate::models::profile::{TransactionBundle, UserIdentity};
use crate::models::secure_container::{
    ContainerConfig, EncryptionType, PayloadType, PrivacyMode, SecureContainer,
};
use crate::models::voucher::Voucher;
use crate::services::crypto::{ValidatedUserId, get_hash, sign_ed25519, verify_ed25519};
use crate::services::utils::{get_current_timestamp, to_canonical_json};
use zeroize::Zeroizing;

pub const MAX_VOUCHERS_PER_BUNDLE: usize = 32;
pub const MAX_FINGERPRINTS_PER_VOUCHER: usize = 10;
pub const MAX_QUARANTINE_PAIRS_PER_VOUCHER: usize = 3;
pub const MAX_GENESIS_TICKETS_PER_BUNDLE: usize = humoco_proto::MAX_COMMITTEE_SIZE;
pub const MAX_QUORUM_CERTIFICATES_PER_VOUCHER: usize = crate::models::voucher::MAX_PATH_DEPTH + 1;
pub const MAX_QUORUM_CERTIFICATES_PER_BUNDLE: usize =
    MAX_VOUCHERS_PER_BUNDLE * MAX_QUORUM_CERTIFICATES_PER_VOUCHER;
pub const MAX_WOT_SYNC_BYTES: usize = 65_536; // 64 KiB
pub const MAX_CONTACT_CARD_JSON_BYTES: usize = 8192; // 8 KiB

/// Creates a `TransactionBundle`, wraps it in a `SecureContainer` and serializes it.
/// This function is stateless and does not modify any wallet.
///
/// # Returns
/// A tuple containing the serialized bytes of the `SecureContainer` and the fully
/// created `TransactionBundle` (including ID and signature).
pub fn create_and_encrypt_bundle(
    identity: &UserIdentity,
    vouchers: Vec<Voucher>,
    recipient_id: &str,
    notes: Option<String>,
    forwarded_fingerprints: Vec<TransactionFingerprint>,
    quarantine_pairs: Vec<[TransactionFingerprint; 2]>,
    sender_profile_name: Option<String>,
) -> Result<(Vec<u8>, TransactionBundle), VoucherCoreError> {
    create_and_encrypt_bundle_with_causal_outputs(
        identity,
        vouchers,
        recipient_id,
        notes,
        forwarded_fingerprints,
        quarantine_pairs,
        sender_profile_name,
        std::collections::BTreeMap::new(),
    )
}

/// Includes separately signed L2 output sidecars while preserving every L1 byte.
#[allow(clippy::too_many_arguments)]
pub fn create_and_encrypt_bundle_with_causal_outputs(
    identity: &UserIdentity,
    vouchers: Vec<Voucher>,
    recipient_id: &str,
    notes: Option<String>,
    forwarded_fingerprints: Vec<TransactionFingerprint>,
    quarantine_pairs: Vec<[TransactionFingerprint; 2]>,
    sender_profile_name: Option<String>,
    causal_outputs: std::collections::BTreeMap<String, humoco_proto::causal::CausalOutputProof>,
) -> Result<(Vec<u8>, TransactionBundle), VoucherCoreError> {
    create_and_encrypt_bundle_with_causal_outputs_and_wot(
        identity,
        vouchers,
        recipient_id,
        notes,
        forwarded_fingerprints,
        quarantine_pairs,
        sender_profile_name,
        causal_outputs,
        None,
        None,
    )
}

/// Creates a `TransactionBundle` with optional L2 causal outputs, optional piggybacked WOT sync package,
/// and optional piggybacked contact card JSON.
#[allow(clippy::too_many_arguments)]
pub fn create_and_encrypt_bundle_with_causal_outputs_and_wot(
    identity: &UserIdentity,
    vouchers: Vec<Voucher>,
    recipient_id: &str,
    notes: Option<String>,
    forwarded_fingerprints: Vec<TransactionFingerprint>,
    quarantine_pairs: Vec<[TransactionFingerprint; 2]>,
    sender_profile_name: Option<String>,
    causal_outputs: std::collections::BTreeMap<String, humoco_proto::causal::CausalOutputProof>,
    wot_sync_json: Option<String>,
    contact_card_json: Option<String>,
) -> Result<(Vec<u8>, TransactionBundle), VoucherCoreError> {
    create_and_encrypt_bundle_with_sync_locks(
        identity,
        vouchers,
        recipient_id,
        notes,
        forwarded_fingerprints,
        quarantine_pairs,
        sender_profile_name,
        causal_outputs,
        std::collections::BTreeMap::new(),
        Vec::new(),
        std::collections::BTreeMap::new(),
        Vec::new(),
        wot_sync_json,
        contact_card_json,
    )
}

/// Creates a `TransactionBundle` carrying full Sync Lock committee sidecars (`AnchorManifest` map,
/// offline `GenesisTicket`s, `root_mig_sigs` map, and collected hop `QuorumCertificate`s).
#[allow(clippy::too_many_arguments)]
pub fn create_and_encrypt_bundle_with_sync_locks(
    identity: &UserIdentity,
    vouchers: Vec<Voucher>,
    recipient_id: &str,
    notes: Option<String>,
    forwarded_fingerprints: Vec<TransactionFingerprint>,
    quarantine_pairs: Vec<[TransactionFingerprint; 2]>,
    sender_profile_name: Option<String>,
    causal_outputs: std::collections::BTreeMap<String, humoco_proto::causal::CausalOutputProof>,
    anchor_manifests: std::collections::BTreeMap<String, humoco_proto::AnchorManifest>,
    genesis_tickets: Vec<humoco_proto::GenesisTicket>,
    root_mig_sigs: std::collections::BTreeMap<String, String>,
    quorum_certificates: Vec<humoco_proto::QuorumCertificate>,
    wot_sync_json: Option<String>,
    contact_card_json: Option<String>,
) -> Result<(Vec<u8>, TransactionBundle), VoucherCoreError> {
    if vouchers.len() > MAX_VOUCHERS_PER_BUNDLE {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidTransaction(format!(
                "Too many vouchers in bundle: {} exceeds maximum allowed {}",
                vouchers.len(),
                MAX_VOUCHERS_PER_BUNDLE
            )),
        ));
    }
    // ARCHITECTURE (KISS-Immune): Base envelope floor (.max(1)) permits pure gossip / security
    // frames without vouchers (up to 10 fps and 3 qps), while scaling dynamically up to V * 10 / V * 3.
    let max_forwarded_fps = vouchers.len().max(1) * MAX_FINGERPRINTS_PER_VOUCHER;
    if forwarded_fingerprints.len() > max_forwarded_fps {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidTransaction(format!(
                "Too many forwarded fingerprints in bundle: {} exceeds maximum allowed ({} per voucher: {})",
                forwarded_fingerprints.len(),
                MAX_FINGERPRINTS_PER_VOUCHER,
                max_forwarded_fps
            )),
        ));
    }
    let max_quarantine = vouchers.len().max(1) * MAX_QUARANTINE_PAIRS_PER_VOUCHER;
    if quarantine_pairs.len() > max_quarantine {
        return Err(VoucherCoreError::Validation(
            ValidationError::SecurityViolation(format!(
                "Too many quarantine pairs in bundle: {} exceeds maximum allowed (3 per voucher: {})",
                quarantine_pairs.len(),
                max_quarantine
            )),
        ));
    }
    if anchor_manifests.len() > MAX_VOUCHERS_PER_BUNDLE
        || root_mig_sigs.len() > MAX_VOUCHERS_PER_BUNDLE
        || genesis_tickets.len() > anchor_manifests.len().max(1) * MAX_GENESIS_TICKETS_PER_BUNDLE
        || quorum_certificates.len() > vouchers.len().max(1) * MAX_QUORUM_CERTIFICATES_PER_VOUCHER
    {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidL2Proof,
        ));
    }
    if let Some(ref wot) = wot_sync_json
        && wot.len() > MAX_WOT_SYNC_BYTES
    {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidTransaction(format!(
                "wot_sync_json exceeds maximum allowed size ({} > {} bytes)",
                wot.len(),
                MAX_WOT_SYNC_BYTES
            )),
        ));
    }
    if let Some(ref card) = contact_card_json
        && card.len() > MAX_CONTACT_CARD_JSON_BYTES
    {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidTransaction(format!(
                "contact_card_json exceeds maximum allowed size ({} > {} bytes)",
                card.len(),
                MAX_CONTACT_CARD_JSON_BYTES
            )),
        ));
    }
    validate_bundle_privacy_homogeneity(&vouchers)?;
    let validated_recipient = ValidatedUserId::parse(recipient_id)?;
    let canonical_recipient = validated_recipient.as_str();

    let mut bundle = TransactionBundle {
        schema_version: crate::models::profile::CURRENT_BUNDLE_SCHEMA_VERSION,
        bundle_id: "".to_string(),
        sender_id: identity.user_id.clone(),
        recipient_id: canonical_recipient.to_string(),
        vouchers,
        timestamp: get_current_timestamp(),
        notes,
        sender_signature: "".to_string(),
        forwarded_fingerprints,
        quarantine_pairs,
        sender_profile_name,
        causal_outputs,
        anchor_manifests,
        genesis_tickets,
        root_mig_sigs,
        quorum_certificates,
        wot_sync_json,
        contact_card_json,
    };

    let bundle_json_for_id = to_canonical_json(&bundle)?;
    bundle.bundle_id = get_hash(bundle_json_for_id);

    let signature = sign_ed25519(&identity.signing_key, bundle.bundle_id.as_bytes());
    bundle.sender_signature = bs58::encode(signature.to_bytes()).into_string();
    let signed_bundle_bytes = Zeroizing::new(serde_json::to_vec(&bundle)?);
    if signed_bundle_bytes.len() > MAX_DECRYPTED_BUNDLE_BYTES {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidTransaction(format!(
                "Transaction bundle exceeds maximum decrypted size ({} > {} bytes)",
                signed_bundle_bytes.len(),
                MAX_DECRYPTED_BUNDLE_BYTES
            )),
        ));
    }

    let mut secure_container = SecureContainer::seal(
        identity,
        &ContainerConfig::TargetDid(
            canonical_recipient.to_string(),
            PrivacyMode::TrialDecryption,
        ),
        &signed_bundle_bytes,
        PayloadType::TransactionBundle, // content type
    )?;

    // HMC-SEC-06-02 (Privacy): If the transferred transaction chain is fully
    // anonymous, the envelope must not carry a plaintext Ed25519 signature
    // made with the sender's PERMANENT identity key. Such a signature is
    // publicly verifiable against `container.i` and turns every "anonymous"
    // transfer into a de-anonymization oracle for anyone holding a candidate
    // public key. `i` remains verifiable: it is hashed over the
    // empty-signature form. Post-decryption authenticity is unaffected, as
    // the inner bundle signature stays authoritative.
    //
    // HMSEC-SA06-08: The gate uses ANY semantics. A single anonymous chain is
    // sufficient to establish the privacy context of the whole container:
    // with ALL semantics, a mixed multi-standard transfer (e.g. one Public
    // chain plus one Stealth chain) kept the permanent-key signature alive,
    // publicly linking the co-transferred stealth sub-chain to the sender's
    // identity (SA06-01 oracle regression).
    if bundle_contains_anonymous_chain(&bundle) {
        secure_container.signature = String::new();
    }

    let container_bytes = serde_json::to_vec(&secure_container)?;
    if container_bytes.len() > MAX_CONTAINER_BYTES {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidTransaction(format!(
                "Container exceeds maximum size ({} > {} bytes)",
                container_bytes.len(),
                MAX_CONTAINER_BYTES
            )),
        ));
    }

    Ok((container_bytes, bundle))
}

/// Validates that all voucher chains in a bundle share the same privacy mode.
/// A bundle cannot mix anonymous/stealth and public transaction chains (fail-closed).
fn validate_bundle_privacy_homogeneity(vouchers: &[Voucher]) -> Result<(), ValidationError> {
    let has_anonymous = vouchers.iter().any(|v| {
        v.transactions.last().is_some_and(|tx| {
            tx.sender_id.is_none() || tx.recipient_id == crate::models::voucher::ANONYMOUS_ID
        })
    });
    let has_public = vouchers.iter().any(|v| {
        v.transactions.last().is_some_and(|tx| {
            tx.sender_id.is_some() && tx.recipient_id != crate::models::voucher::ANONYMOUS_ID
        })
    });
    if has_anonymous && has_public {
        return Err(ValidationError::MixedPrivacyModesInBundleForbidden);
    }
    Ok(())
}

/// Determines whether a bundle contains at least one anonymous
/// (privacy mode / stealth) transaction chain. HMSEC-SA06-08: ANY semantics —
/// a single anonymous chain forces suppression of the permanent-key envelope
/// signature, because a publicly verifiable signature over the container
/// would de-anonymize every co-transferred stealth chain. A chain counts as
/// anonymous when its latest transaction has no plaintext sender
/// (`sender_id` absent) or an anonymous recipient.
fn bundle_contains_anonymous_chain(bundle: &TransactionBundle) -> bool {
    !bundle.vouchers.is_empty()
        && bundle.vouchers.iter().any(|v| {
            v.transactions.last().is_some_and(|tx| {
                tx.sender_id.is_none() || tx.recipient_id == crate::models::voucher::ANONYMOUS_ID
            })
        })
}

/// Opens a `SecureContainer`, validates the content as `TransactionBundle` and
/// verifies its digital signature.
/// This function is stateless and does not modify any wallet.
///
/// # Returns
/// The validated `TransactionBundle`.
/// Maximum allowed decrypted `TransactionBundle` JSON payload size (2 MiB).
pub const MAX_DECRYPTED_BUNDLE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum allowed `SecureContainer` size (3 MiB) to prevent OOM on
/// unauthenticated `from_slice` before integrity verification while accommodating
/// Base64url expansion of `MAX_DECRYPTED_BUNDLE_BYTES`.
pub const MAX_CONTAINER_BYTES: usize = 3 * 1024 * 1024;

pub fn open_and_verify_bundle(
    identity: &UserIdentity,
    container_bytes: &[u8],
) -> Result<TransactionBundle, VoucherCoreError> {
    // SECURITY (AUDIT-00-WILDCARD-24): Reject oversized containers before
    // deserialization to prevent OOM DoS via unauthenticated from_slice.
    if container_bytes.len() > MAX_CONTAINER_BYTES {
        return Err(VoucherCoreError::Validation(
            crate::error::ValidationError::InvalidTransaction(format!(
                "Container exceeds maximum size ({} > {} bytes)",
                container_bytes.len(),
                MAX_CONTAINER_BYTES
            )),
        ));
    }
    let container = SecureContainer::from_json_bytes(container_bytes)?;

    if container.c != PayloadType::TransactionBundle {
        return Err(VoucherCoreError::InvalidPayloadType);
    }

    // HMC-SEC-06-03: Enforce the "no plaintext financial payloads" fuse on
    // the RECEIVE side as well. The creation-side check
    // (`PlaintextNotAllowedForFinancialPayload`) only binds honest senders;
    // without this gate a hand-crafted `EncryptionType::None` container is
    // processed end-to-end by the wallet (CWE-311).
    if container.et == EncryptionType::None {
        return Err(VoucherCoreError::PlaintextNotAllowedForFinancialPayload);
    }

    // HMC-SEC-06-01: Recompute the container integrity ID from the received
    // bytes and require an exact match BEFORE any signature verification.
    // Both `i` and `signature` are excluded exactly as during creation.
    // Without this rebinding, any observer of a legitimate
    // `(i, signature)` pair can graft it onto different container content.
    container.verify_integrity()?;

    let decrypted_bundle_bytes = Zeroizing::new(container.open(Some(identity), None)?);
    if decrypted_bundle_bytes.len() > MAX_DECRYPTED_BUNDLE_BYTES {
        return Err(VoucherCoreError::InvalidPayload(
            "Decrypted bundle exceeds maximum size".into(),
        ));
    }
    let mut bundle = TransactionBundle::from_json_bytes(&decrypted_bundle_bytes)?;

    if let Some(ref wot) = bundle.wot_sync_json
        && wot.len() > MAX_WOT_SYNC_BYTES
    {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidTransaction(format!(
                "wot_sync_json exceeds maximum allowed size ({} > {} bytes)",
                wot.len(),
                MAX_WOT_SYNC_BYTES
            )),
        ));
    }

    if bundle.vouchers.len() > MAX_VOUCHERS_PER_BUNDLE {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidTransaction(format!(
                "Too many vouchers in bundle: {} exceeds maximum allowed {}",
                bundle.vouchers.len(),
                MAX_VOUCHERS_PER_BUNDLE
            )),
        ));
    }
    if bundle.anchor_manifests.len() > MAX_VOUCHERS_PER_BUNDLE
        || bundle.root_mig_sigs.len() > MAX_VOUCHERS_PER_BUNDLE
        || bundle.genesis_tickets.len()
            > bundle.anchor_manifests.len().max(1) * MAX_GENESIS_TICKETS_PER_BUNDLE
        || bundle.quorum_certificates.len()
            > bundle.vouchers.len().max(1) * MAX_QUORUM_CERTIFICATES_PER_VOUCHER
    {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidL2Proof,
        ));
    }
    // ARCHITECTURE (KISS-Immune): Base envelope floor (.max(1)) permits pure gossip / security
    // frames without vouchers (up to 10 fps and 3 qps), while scaling dynamically up to V * 10 / V * 3.
    let max_forwarded_fps = bundle.vouchers.len().max(1) * MAX_FINGERPRINTS_PER_VOUCHER;
    if bundle.forwarded_fingerprints.len() > max_forwarded_fps {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidTransaction(format!(
                "Too many forwarded fingerprints in bundle: {} exceeds maximum allowed ({} per voucher: {})",
                bundle.forwarded_fingerprints.len(),
                MAX_FINGERPRINTS_PER_VOUCHER,
                max_forwarded_fps
            )),
        ));
    }
    let max_quarantine = bundle.vouchers.len().max(1) * MAX_QUARANTINE_PAIRS_PER_VOUCHER;
    if bundle.quarantine_pairs.len() > max_quarantine {
        return Err(VoucherCoreError::Validation(
            ValidationError::SecurityViolation(format!(
                "Too many quarantine pairs in bundle: {} exceeds maximum allowed (3 per voucher: {})",
                bundle.quarantine_pairs.len(),
                max_quarantine
            )),
        ));
    }

    validate_bundle_privacy_homogeneity(&bundle.vouchers)?;

    // HMC-SEC-06-01 (bundle level): Recompute `bundle_id` from the received
    // content and require an exact match. `bundle_id` and `sender_signature`
    // are excluded exactly as during creation. This enforces the documented
    // contract that the sender signature makes the ENTIRE bundle
    // tamper-proof; a stolen `(bundle_id, sender_signature)` pair can no
    // longer be re-attached to manipulated content (CWE-347).
    let mut bundle_for_hash = bundle.clone();
    bundle_for_hash.bundle_id = String::new();
    bundle_for_hash.sender_signature = String::new();
    let expected_bundle_id = get_hash(to_canonical_json(&bundle_for_hash)?);
    if bundle.bundle_id != expected_bundle_id {
        return Err(ValidationError::InvalidBundleSignature.into());
    }

    // Cascaded verification:
    // 1. First verify the signature of the *container*.
    //    For this, we need the sender_id from the decrypted bundle.
    //    HMC-SEC-06-02: Privacy-mode containers intentionally carry NO
    //    envelope signature (de-anonymization oracle); authenticity is then
    //    guaranteed exclusively by the inner bundle signature below. A
    //    present signature is always verified against the claimed sender.
    if !container.signature.is_empty() {
        container.verify_container_signature(&bundle.sender_id)?;
    }

    // 2. Then verify the internal signature of the *bundle*.
    verify_bundle_signature(&bundle)?;

    // S05-F3: Only privacy-mode bundles (containing at least one anonymous/stealth
    // chain) may omit the container signature; all non-anonymous bundles MUST be
    // envelope-signed. Checked after verify_bundle_signature so tampered unsigned
    // bundles continue reporting InvalidBundleSignature.
    if container.signature.is_empty() && !bundle_contains_anonymous_chain(&bundle) {
        return Err(ValidationError::InvalidContainerSignature.into());
    }

    // CORE-014: If contact_card_json exceeds MAX_CONTACT_CARD_JSON_BYTES, drop it (None)
    // after the signature and bundle_id have been verified so payment never fails because of an oversized card.
    if bundle
        .contact_card_json
        .as_ref()
        .is_some_and(|s| s.len() > MAX_CONTACT_CARD_JSON_BYTES)
    {
        bundle.contact_card_json = None;
    }

    Ok(bundle)
}

/// Verifies the digital signature of a `TransactionBundle`.
fn verify_bundle_signature(bundle: &TransactionBundle) -> Result<(), VoucherCoreError> {
    let validated_sender = ValidatedUserId::parse_exact(&bundle.sender_id)?;
    let sender_pubkey_ed = validated_sender.public_key();
    let signature_bytes = crate::services::crypto::decode_bs58_fixed::<64>(
        &bundle.sender_signature,
        "sender_signature",
    )
    .map_err(|e| ValidationError::SignatureDecodeError(e.to_string()))?;
    let signature = Signature::from_bytes(&signature_bytes);

    if !verify_ed25519(sender_pubkey_ed, bundle.bundle_id.as_bytes(), &signature) {
        return Err(ValidationError::InvalidBundleSignature.into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::secure_container::ContainerConfig;
    use crate::services::crypto::{
        create_user_id, decode_base64, encode_base64, generate_ed25519_keypair_for_tests,
    };

    #[test]
    fn test_verify_container_signature_invalid() {
        let (pub_key1, sign_key1) = generate_ed25519_keypair_for_tests(None);
        let id1 = crate::models::profile::UserIdentity {
            user_id: create_user_id(&pub_key1, Some("test")).unwrap(),
            signing_key: sign_key1,
            public_key: pub_key1,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        let (pub_key2, _sign_key2) = generate_ed25519_keypair_for_tests(None);
        let id2_str = create_user_id(&pub_key2, Some("test2")).unwrap();

        let mut container = SecureContainer::seal(
            &id1,
            &ContainerConfig::TargetDid(id2_str, PrivacyMode::TrialDecryption),
            b"test_payload",
            PayloadType::TransactionBundle,
        )
        .unwrap();

        container
            .verify_container_signature(&id1.user_id)
            .expect("valid container signature baseline must pass");

        // Mutate signature
        let mut sig_bytes = decode_base64(&container.signature).unwrap();
        sig_bytes[0] ^= 0xFF; // Flip bits
        container.signature = encode_base64(&sig_bytes);

        let err = container.verify_container_signature(&id1.user_id);
        assert!(
            matches!(
                err,
                Err(VoucherCoreError::Validation(
                    ValidationError::InvalidContainerSignature
                ))
            ),
            "Expected InvalidContainerSignature, got {:?}",
            err
        );
    }

    #[test]
    fn test_verify_bundle_signature_invalid() {
        let (pub_key, sign_key) = generate_ed25519_keypair_for_tests(None);
        let user_id = create_user_id(&pub_key, Some("test")).unwrap();

        let mut bundle = TransactionBundle {
            schema_version: crate::models::profile::CURRENT_BUNDLE_SCHEMA_VERSION,
            causal_outputs: Default::default(),
            bundle_id: "test".to_string(),
            sender_id: user_id,
            recipient_id: "test2".to_string(),
            vouchers: vec![],
            timestamp: "0".to_string(),
            notes: None,
            sender_signature: "".to_string(),
            forwarded_fingerprints: vec![],
            quarantine_pairs: vec![],
            sender_profile_name: None,
            wot_sync_json: None,
            contact_card_json: None,
            anchor_manifests: Default::default(),
            genesis_tickets: vec![],
            root_mig_sigs: Default::default(),
            quorum_certificates: vec![],
        };

        let signature = sign_ed25519(&sign_key, b"different_data");
        bundle.sender_signature = bs58::encode(signature.to_bytes()).into_string();

        let err = verify_bundle_signature(&bundle);
        assert!(
            matches!(
                err,
                Err(VoucherCoreError::Validation(
                    ValidationError::InvalidBundleSignature
                ))
            ),
            "Expected InvalidBundleSignature, got {:?}",
            err
        );
    }

    #[test]
    fn test_bundle_wot_sync_roundtrip_public() {
        let (pub_a, sign_a) = generate_ed25519_keypair_for_tests(None);
        let alice = UserIdentity {
            user_id: create_user_id(&pub_a, Some("alice")).unwrap(),
            signing_key: sign_a,
            public_key: pub_a,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };
        let (pub_b, sign_b) = generate_ed25519_keypair_for_tests(None);
        let bob = UserIdentity {
            user_id: create_user_id(&pub_b, Some("bob")).unwrap(),
            signing_key: sign_b,
            public_key: pub_b,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        let wot_sync_payload = r#"{"version":1,"trust_list":["did:key:zTest"]}"#.to_string();

        let (container_bytes, created_bundle) =
            create_and_encrypt_bundle_with_causal_outputs_and_wot(
                &alice,
                vec![],
                &bob.user_id,
                Some("Test wot sync".to_string()),
                vec![],
                vec![],
                None,
                Default::default(),
                Some(wot_sync_payload.clone()),
                None,
            )
            .expect("Bundle creation with wot_sync_json must succeed");

        assert_eq!(created_bundle.wot_sync_json, Some(wot_sync_payload.clone()));

        // Decrypt on Bob's side
        let opened_bundle = open_and_verify_bundle(&bob, &container_bytes)
            .expect("Bob must successfully open and verify bundle");

        assert_eq!(opened_bundle.wot_sync_json, Some(wot_sync_payload));
        assert_eq!(opened_bundle.bundle_id, created_bundle.bundle_id);
        assert_eq!(opened_bundle.sender_id, alice.user_id);
    }

    #[test]
    fn test_bundle_wot_sync_roundtrip_stealth() {
        let (pub_a, sign_a) = generate_ed25519_keypair_for_tests(None);
        let alice = UserIdentity {
            user_id: create_user_id(&pub_a, Some("alice")).unwrap(),
            signing_key: sign_a,
            public_key: pub_a,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };
        let (pub_b, sign_b) = generate_ed25519_keypair_for_tests(None);
        let bob = UserIdentity {
            user_id: create_user_id(&pub_b, Some("bob")).unwrap(),
            signing_key: sign_b,
            public_key: pub_b,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        let (_, _, _, _, mut stealth_voucher, _) = crate::test_utils::setup_voucher_with_one_tx();
        let last_tx = stealth_voucher
            .transactions
            .last_mut()
            .expect("voucher must have a transaction");
        last_tx.recipient_id = crate::models::voucher::ANONYMOUS_ID.to_string();
        last_tx.sender_id = None;

        let wot_sync_payload = r#"{"stealth_sync":true}"#.to_string();

        let (container_bytes, created_bundle) =
            create_and_encrypt_bundle_with_causal_outputs_and_wot(
                &alice,
                vec![stealth_voucher],
                &bob.user_id,
                None,
                vec![],
                vec![],
                None,
                Default::default(),
                Some(wot_sync_payload.clone()),
                None,
            )
            .expect("Stealth bundle creation with wot_sync_json must succeed");

        // Verify that in stealth mode, container envelope signature is cleared (HMSEC-SA06-08)
        let container: SecureContainer = serde_json::from_slice(&container_bytes).unwrap();
        assert!(
            container.signature.is_empty(),
            "Stealth mode envelope signature must be cleared"
        );

        // Decrypt on Bob's side
        let opened_bundle = open_and_verify_bundle(&bob, &container_bytes)
            .expect("Bob must successfully open and verify stealth bundle");

        assert_eq!(opened_bundle.wot_sync_json, Some(wot_sync_payload));
        assert_eq!(opened_bundle.bundle_id, created_bundle.bundle_id);
    }

    #[test]
    fn test_bundle_wot_sync_oversized_rejected() {
        let (pub_a, sign_a) = generate_ed25519_keypair_for_tests(None);
        let alice = UserIdentity {
            user_id: create_user_id(&pub_a, Some("alice")).unwrap(),
            signing_key: sign_a,
            public_key: pub_a,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };
        let (pub_b, sign_b) = generate_ed25519_keypair_for_tests(None);
        let bob = UserIdentity {
            user_id: create_user_id(&pub_b, Some("bob")).unwrap(),
            signing_key: sign_b,
            public_key: pub_b,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        // 0. Exact MAX_WOT_SYNC_BYTES boundary must succeed at creation and receive
        let boundary_wot = "x".repeat(MAX_WOT_SYNC_BYTES);
        let (ok_bytes, _) = create_and_encrypt_bundle_with_causal_outputs_and_wot(
            &alice,
            vec![],
            &bob.user_id,
            None,
            vec![],
            vec![],
            None,
            Default::default(),
            Some(boundary_wot),
            None,
        )
        .expect("MAX_WOT_SYNC_BYTES boundary must succeed");
        let opened_boundary = open_and_verify_bundle(&bob, &ok_bytes)
            .expect("MAX_WOT_SYNC_BYTES bundle must open cleanly");
        assert_eq!(
            opened_boundary.wot_sync_json.as_deref().map(str::len),
            Some(MAX_WOT_SYNC_BYTES)
        );

        let oversized_wot = "x".repeat(MAX_WOT_SYNC_BYTES + 1);

        // 1. Rejected at creation
        let create_err = create_and_encrypt_bundle_with_causal_outputs_and_wot(
            &alice,
            vec![],
            &bob.user_id,
            None,
            vec![],
            vec![],
            None,
            Default::default(),
            Some(oversized_wot.clone()),
            None,
        );
        assert!(
            matches!(
                create_err,
                Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
                    if msg.contains("wot_sync_json exceeds maximum allowed size")
            ),
            "Expected oversized wot_sync error on create, got {:?}",
            create_err
        );

        // 2. Rejected at receive / open_and_verify_bundle
        let mut bundle = TransactionBundle {
            schema_version: crate::models::profile::CURRENT_BUNDLE_SCHEMA_VERSION,
            causal_outputs: Default::default(),
            bundle_id: String::new(),
            sender_id: alice.user_id.clone(),
            recipient_id: bob.user_id.clone(),
            vouchers: vec![],
            timestamp: crate::services::utils::get_current_timestamp(),
            notes: None,
            sender_signature: String::new(),
            forwarded_fingerprints: vec![],
            quarantine_pairs: vec![],
            sender_profile_name: None,
            wot_sync_json: Some(oversized_wot),
            contact_card_json: None,
            anchor_manifests: Default::default(),
            genesis_tickets: vec![],
            root_mig_sigs: Default::default(),
            quorum_certificates: vec![],
        };
        bundle.bundle_id = get_hash(to_canonical_json(&bundle).unwrap());
        let sig = sign_ed25519(&alice.signing_key, bundle.bundle_id.as_bytes());
        bundle.sender_signature = bs58::encode(sig.to_bytes()).into_string();
        let bundle_bytes = serde_json::to_vec(&bundle).unwrap();

        let container = SecureContainer::seal(
            &alice,
            &ContainerConfig::TargetDid(bob.user_id.clone(), PrivacyMode::TrialDecryption),
            &bundle_bytes,
            PayloadType::TransactionBundle,
        )
        .unwrap();
        let container_bytes = serde_json::to_vec(&container).unwrap();

        let open_err = open_and_verify_bundle(&bob, &container_bytes);
        assert!(
            matches!(
                open_err,
                Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
                    if msg.contains("wot_sync_json exceeds maximum allowed size")
            ),
            "Expected oversized wot_sync error on open, got {:?}",
            open_err
        );
    }

    #[test]
    fn test_bundle_contact_card_roundtrip() {
        let (pub_a, sign_a) = generate_ed25519_keypair_for_tests(None);
        let alice = UserIdentity {
            user_id: create_user_id(&pub_a, Some("alice")).unwrap(),
            signing_key: sign_a,
            public_key: pub_a,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };
        let (pub_b, sign_b) = generate_ed25519_keypair_for_tests(None);
        let bob = UserIdentity {
            user_id: create_user_id(&pub_b, Some("bob")).unwrap(),
            signing_key: sign_b,
            public_key: pub_b,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        let card_payload = r#"{"name":"Alice Smith","email":"alice@example.com"}"#.to_string();

        let (container_bytes, created_bundle) =
            create_and_encrypt_bundle_with_causal_outputs_and_wot(
                &alice,
                vec![],
                &bob.user_id,
                Some("Here is my card".to_string()),
                vec![],
                vec![],
                None,
                Default::default(),
                None,
                Some(card_payload.clone()),
            )
            .expect("Bundle creation with contact_card_json must succeed");

        assert_eq!(created_bundle.contact_card_json, Some(card_payload.clone()));

        let opened_bundle = open_and_verify_bundle(&bob, &container_bytes)
            .expect("Bob must successfully open and verify bundle");

        assert_eq!(opened_bundle.contact_card_json, Some(card_payload));
        assert_eq!(opened_bundle.bundle_id, created_bundle.bundle_id);
    }

    #[test]
    fn test_bundle_contact_card_missing_omitted_in_json() {
        let bundle = TransactionBundle {
            contact_card_json: None,
            ..Default::default()
        };
        let json = serde_json::to_string(&bundle).unwrap();
        assert!(!json.contains("contact_card_json"));
    }

    #[test]
    fn test_bundle_contact_card_oversized_rejected_on_creation() {
        let (pub_a, sign_a) = generate_ed25519_keypair_for_tests(None);
        let alice = UserIdentity {
            user_id: create_user_id(&pub_a, Some("alice")).unwrap(),
            signing_key: sign_a,
            public_key: pub_a,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };
        let (pub_b, sign_b) = generate_ed25519_keypair_for_tests(None);
        let bob = UserIdentity {
            user_id: create_user_id(&pub_b, Some("bob")).unwrap(),
            signing_key: sign_b,
            public_key: pub_b,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        // Exact MAX_CONTACT_CARD_JSON_BYTES boundary must succeed at creation and receive
        let boundary_card = "c".repeat(MAX_CONTACT_CARD_JSON_BYTES);
        let (ok_bytes, _) = create_and_encrypt_bundle_with_causal_outputs_and_wot(
            &alice,
            vec![],
            &bob.user_id,
            None,
            vec![],
            vec![],
            None,
            Default::default(),
            None,
            Some(boundary_card),
        )
        .expect("MAX_CONTACT_CARD_JSON_BYTES boundary must succeed");
        let opened_boundary = open_and_verify_bundle(&bob, &ok_bytes)
            .expect("MAX_CONTACT_CARD_JSON_BYTES bundle must open cleanly");
        assert_eq!(
            opened_boundary.contact_card_json.as_deref().map(str::len),
            Some(MAX_CONTACT_CARD_JSON_BYTES)
        );

        let oversized_card = "c".repeat(MAX_CONTACT_CARD_JSON_BYTES + 1);

        let create_err = create_and_encrypt_bundle_with_causal_outputs_and_wot(
            &alice,
            vec![],
            &bob.user_id,
            None,
            vec![],
            vec![],
            None,
            Default::default(),
            None,
            Some(oversized_card),
        );
        assert!(
            matches!(
                create_err,
                Err(VoucherCoreError::Validation(ValidationError::InvalidTransaction(ref msg)))
                    if msg.contains("contact_card_json exceeds maximum allowed size")
            ),
            "Expected oversized contact_card error on create, got {:?}",
            create_err
        );
    }

    #[test]
    fn test_bundle_contact_card_oversized_dropped_on_receive() {
        let (pub_a, sign_a) = generate_ed25519_keypair_for_tests(None);
        let alice = UserIdentity {
            user_id: create_user_id(&pub_a, Some("alice")).unwrap(),
            signing_key: sign_a,
            public_key: pub_a,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };
        let (pub_b, sign_b) = generate_ed25519_keypair_for_tests(None);
        let bob = UserIdentity {
            user_id: create_user_id(&pub_b, Some("bob")).unwrap(),
            signing_key: sign_b,
            public_key: pub_b,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        // Handcraft a bundle with >8192 bytes contact_card_json and sign it legitimately
        let oversized_card = "c".repeat(MAX_CONTACT_CARD_JSON_BYTES + 100);
        let mut bundle = TransactionBundle {
            schema_version: crate::models::profile::CURRENT_BUNDLE_SCHEMA_VERSION,
            causal_outputs: Default::default(),
            bundle_id: String::new(),
            sender_id: alice.user_id.clone(),
            recipient_id: bob.user_id.clone(),
            vouchers: vec![],
            timestamp: crate::services::utils::get_current_timestamp(),
            notes: None,
            sender_signature: String::new(),
            forwarded_fingerprints: vec![],
            quarantine_pairs: vec![],
            sender_profile_name: None,
            wot_sync_json: None,
            contact_card_json: Some(oversized_card),
            anchor_manifests: Default::default(),
            genesis_tickets: vec![],
            root_mig_sigs: Default::default(),
            quorum_certificates: vec![],
        };
        bundle.bundle_id = get_hash(to_canonical_json(&bundle).unwrap());
        let sig = sign_ed25519(&alice.signing_key, bundle.bundle_id.as_bytes());
        bundle.sender_signature = bs58::encode(sig.to_bytes()).into_string();
        let bundle_bytes = serde_json::to_vec(&bundle).unwrap();

        let container = SecureContainer::seal(
            &alice,
            &ContainerConfig::TargetDid(bob.user_id.clone(), PrivacyMode::TrialDecryption),
            &bundle_bytes,
            PayloadType::TransactionBundle,
        )
        .unwrap();
        let container_bytes = serde_json::to_vec(&container).unwrap();

        // On receive: verification succeeds, payment is NOT rejected, but contact_card_json is None!
        let opened_bundle = open_and_verify_bundle(&bob, &container_bytes)
            .expect("Receive must succeed even if contact_card_json is oversized");
        assert_eq!(opened_bundle.contact_card_json, None);
        assert_eq!(opened_bundle.bundle_id, bundle.bundle_id);
    }

    #[test]
    fn test_bundle_contact_card_opaque_garbage_payload() {
        let (pub_a, sign_a) = generate_ed25519_keypair_for_tests(None);
        let alice = UserIdentity {
            user_id: create_user_id(&pub_a, Some("alice")).unwrap(),
            signing_key: sign_a,
            public_key: pub_a,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };
        let (pub_b, sign_b) = generate_ed25519_keypair_for_tests(None);
        let bob = UserIdentity {
            user_id: create_user_id(&pub_b, Some("bob")).unwrap(),
            signing_key: sign_b,
            public_key: pub_b,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        // Garbage non-JSON string with control/unicode characters
        let garbage = "not-json\x00\x01\x1f---🚀🎉\n\t--random-bytes-opaque";

        let (container_bytes, created_bundle) =
            create_and_encrypt_bundle_with_causal_outputs_and_wot(
                &alice,
                vec![],
                &bob.user_id,
                None,
                vec![],
                vec![],
                None,
                Default::default(),
                None,
                Some(garbage.to_string()),
            )
            .expect("Bundle creation with opaque garbage payload must succeed");

        assert_eq!(created_bundle.contact_card_json, Some(garbage.to_string()));

        let opened_bundle = open_and_verify_bundle(&bob, &container_bytes)
            .expect("Bob must successfully open bundle with opaque garbage");

        assert_eq!(opened_bundle.contact_card_json, Some(garbage.to_string()));
    }

    #[test]
    fn test_bundle_contact_card_tampering_detected() {
        let (pub_a, sign_a) = generate_ed25519_keypair_for_tests(None);
        let alice = UserIdentity {
            user_id: create_user_id(&pub_a, Some("alice")).unwrap(),
            signing_key: sign_a,
            public_key: pub_a,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };
        let (pub_b, sign_b) = generate_ed25519_keypair_for_tests(None);
        let bob = UserIdentity {
            user_id: create_user_id(&pub_b, Some("bob")).unwrap(),
            signing_key: sign_b,
            public_key: pub_b,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };

        let card_payload = r#"{"name":"Alice Smith"}"#.to_string();

        let mut bundle = TransactionBundle {
            schema_version: crate::models::profile::CURRENT_BUNDLE_SCHEMA_VERSION,
            causal_outputs: Default::default(),
            bundle_id: String::new(),
            sender_id: alice.user_id.clone(),
            recipient_id: bob.user_id.clone(),
            vouchers: vec![],
            timestamp: crate::services::utils::get_current_timestamp(),
            notes: None,
            sender_signature: String::new(),
            forwarded_fingerprints: vec![],
            quarantine_pairs: vec![],
            sender_profile_name: None,
            wot_sync_json: None,
            contact_card_json: Some(card_payload),
            anchor_manifests: Default::default(),
            genesis_tickets: vec![],
            root_mig_sigs: Default::default(),
            quorum_certificates: vec![],
        };
        bundle.bundle_id = get_hash(to_canonical_json(&bundle).unwrap());
        let sig = sign_ed25519(&alice.signing_key, bundle.bundle_id.as_bytes());
        bundle.sender_signature = bs58::encode(sig.to_bytes()).into_string();

        // 0. Positive baseline: unmodified signed bundle opens cleanly with exact card payload
        let valid_bytes = serde_json::to_vec(&bundle).unwrap();
        let valid_container = SecureContainer::seal(
            &alice,
            &ContainerConfig::TargetDid(bob.user_id.clone(), PrivacyMode::TrialDecryption),
            &valid_bytes,
            PayloadType::TransactionBundle,
        )
        .unwrap();
        let opened_valid =
            open_and_verify_bundle(&bob, &serde_json::to_vec(&valid_container).unwrap())
                .expect("Unmodified bundle with contact_card_json must verify");
        assert_eq!(
            opened_valid.contact_card_json.as_deref(),
            Some(r#"{"name":"Alice Smith"}"#)
        );

        // 1. Tamper by changing payload content
        let mut tampered_bundle = bundle.clone();
        tampered_bundle.contact_card_json = Some(r#"{"name":"Eve Smith"}"#.to_string());
        let tampered_bytes = serde_json::to_vec(&tampered_bundle).unwrap();
        let container = SecureContainer::seal(
            &alice,
            &ContainerConfig::TargetDid(bob.user_id.clone(), PrivacyMode::TrialDecryption),
            &tampered_bytes,
            PayloadType::TransactionBundle,
        )
        .unwrap();
        let res = open_and_verify_bundle(&bob, &serde_json::to_vec(&container).unwrap());
        assert!(matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidBundleSignature
            ))
        ));

        // 2. Tamper by clearing payload (Some -> None)
        let mut tampered_bundle2 = bundle.clone();
        tampered_bundle2.contact_card_json = None;
        let tampered_bytes2 = serde_json::to_vec(&tampered_bundle2).unwrap();
        let container2 = SecureContainer::seal(
            &alice,
            &ContainerConfig::TargetDid(bob.user_id.clone(), PrivacyMode::TrialDecryption),
            &tampered_bytes2,
            PayloadType::TransactionBundle,
        )
        .unwrap();
        let res2 = open_and_verify_bundle(&bob, &serde_json::to_vec(&container2).unwrap());
        assert!(matches!(
            res2,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidBundleSignature
            ))
        ));
    }
}
