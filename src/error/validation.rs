//! # src/error/validation.rs
//!
//! Validation and standard-definition errors.
//! Extracted from `error.rs` (Streamline Phase 3) to isolate
//! schema and cryptographic validation concerns.

use crate::services::crypto::GetPubkeyError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Defines errors that can occur during the processing of a `VoucherStandardDefinition`.
#[derive(Error, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "payload", rename_all = "camelCase")]
pub enum StandardDefinitionError {
    /// The `[signature]` block is missing from the definition.
    #[error("The [signature] block is missing from the standard definition.")]
    MissingSignatureBlock,
    /// The cryptographic signature of the standard definition is invalid.
    #[error("The signature of the standard definition is invalid.")]
    InvalidSignature,
    /// The standard definition hash in the voucher does not match the hash of the loaded standard.
    #[error("The standard definition hash in the voucher does not match the loaded standard.")]
    StandardHashMismatch,
    /// Error during signature decoding (e.g. Base58).
    #[error("Failed to decode signature: {0}")]
    SignatureDecode(String),
    /// SECURITY (AUDIT-W4-CEL-102): the definition is self-consistently
    /// signed, but its issuer identity does not match the caller's pinned
    /// issuer for this standard uuid (trust-on-first-use violation — the
    /// file was re-signed under a foreign key after installation).
    #[error(
        "The standard definition was re-signed by a different issuer than the pinned one (issuer pin violation)."
    )]
    IssuerPinViolation,
    /// min_transfer_amount is invalid (non-positive, unparseable, or scale exceeds amount_decimal_places).
    #[error("Invalid min_transfer_amount in standard definition: {0}")]
    InvalidMinTransferAmount(String),
    /// Format or bounds error in standard definition fields.
    #[error("Invalid standard definition format: {0}")]
    InvalidFormat(String),
}

/// Defines the various errors that can occur during validation.
/// These errors are specific to verifying a voucher against its standard.
#[derive(Error, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "payload", rename_all = "camelCase")]
pub enum ValidationError {
    /// A critical protocol or security boundary rule was violated (e.g. excessive quarantine pairs).
    #[error("Security violation: {0}")]
    SecurityViolation(String),

    // --- Data-driven validation errors ---
    /// A quantitative rule was violated (e.g. too many or too few signatures).
    #[error(
        "Count for '{field}' is out of bounds. Expected min: {min}, max: {max}, but found: {found}."
    )]
    CountOutOfBounds {
        field: String,
        min: u32,
        max: u32,
        found: usize,
    },

    /// The value of a field does not match the value defined in the standard.
    #[error("Field '{field}' has a mismatched value. Expected: {expected}, Found: {found}.")]
    FieldValueMismatch {
        field: String,
        expected: serde_json::Value,
        found: serde_json::Value,
    },

    /// The transaction type (`t_type`) is not permitted according to the standard.
    #[error("Transaction type '{t_type}' is not allowed. Allowed types are: {allowed:?}.")]
    TransactionTypeNotAllowed {
        t_type: String,
        allowed: Vec<String>,
    },

    /// An attempt was made to split a non-divisible voucher.
    #[error("The voucher is not divisible and a split transaction was attempted.")]
    VoucherPartialTransferNotAllowed,

    /// A dynamic CEL rule was violated.
    #[error("Business rule violated: {0}")]
    BusinessRuleViolated(String),

    // --- Logical & cryptographic validation errors ---
    /// The UUID of the standard in the voucher does not match the UUID of the validation definition.
    #[error("Voucher standard UUID mismatch. Expected: {expected}, Found: {found}")]
    StandardUuidMismatch { expected: String, found: String },

    /// The creator's signature is invalid.
    #[error("Creator signature is invalid for creator {creator_id} and data hash {data_hash}")]
    InvalidCreatorSignature {
        creator_id: String,
        data_hash: String,
    },

    /// The creator's User ID is invalid or the public key cannot be extracted.
    #[error("Invalid creator ID: {0}")]
    InvalidCreatorId(String),

    /// Private Mode: An identity signature was found even though the mode mandates anonymity.
    #[error(
        "Privacy Leak: Transaction '{t_id}' contains a sender_identity_signature in private mode."
    )]
    PrivateSignatureLeak { t_id: String },

    /// Privacy Mode: The standard's privacy mode was violated (identity disclosure).
    #[error("Privacy Mode Violation in transaction '{t_id}': {reason}")]
    PrivacyModeViolation { t_id: String, reason: String },

    /// Flexible Mode: An identity signature is present, but the sender_id is missing (inconsistency).
    #[error(
        "Data Hygiene: Transaction '{t_id}' contains a signature but no sender_id in flexible mode."
    )]
    FlexibleModeIdentityInconsistency { t_id: String },

    /// Trap Data: The blinded_id (trap) has an invalid format or contains suspicious data.
    #[error("Trap Integrity: Transaction '{t_id}' has invalid or suspicious blinded_id format.")]
    TrapDataInvalid { t_id: String },

    /// The sender declared in the privacy_guard does not match the bundle sender.
    #[error(
        "Privacy Guard Integrity: Declared sender '{declared}' does not match bundle signer '{actual}'."
    )]
    MismatchedPrivacySenderId { declared: String, actual: String },

    /// The privacy_guard could not be decrypted or parsed.
    #[error("Privacy Guard decryption or parsing failed: {0}")]
    PrivacyGuardDecryptionFailed(String),

    /// The voucher_id in a signature does not match the voucher's voucher_id.
    #[error("Signature references wrong voucher. Expected ID: {expected}, Found ID: {found}")]
    MismatchedVoucherIdInSignature { expected: String, found: String },

    /// The signature ID is invalid, suggesting tampered signature metadata.
    #[error("The signature ID {0} is invalid or data was tampered with")]
    InvalidSignatureId(String),

    /// A signature is cryptographically invalid.
    #[error("Invalid signature for signer {signer_id}")]
    InvalidSignature { signer_id: String },

    /// The transaction chain is invalid (e.g. incorrect prev_hash or signature).
    #[error("Invalid transaction: {0}")]
    InvalidTransaction(String),

    /// The `voucher_id` (hash of master data) does not match the master data.
    #[error(
        "Voucher hash mismatch: The voucher's data hash (voucher_id) does not match its content."
    )]
    InvalidVoucherHash,

    /// A TransactionBundle signature is invalid.
    #[error("The signature of the transaction bundle is invalid.")]
    InvalidBundleSignature,

    /// The digital signature of the SecureContainer is invalid.
    #[error("The digital signature of the secure container is invalid.")]
    InvalidContainerSignature,

    /// Mixed privacy modes in transaction bundle are forbidden.
    #[error(
        "Mixed privacy modes in transaction bundle are forbidden: a bundle cannot mix anonymous/stealth and public transaction chains."
    )]
    MixedPrivacyModesInBundleForbidden,

    /// Error during signature decoding (e.g. Base58).
    #[error("Failed to decode signature: {0}")]
    SignatureDecodeError(String),

    /// The amount of the `init` transaction does not match the nominal value of the voucher.
    #[error(
        "Initial transaction amount must match nominal value. Expected: {expected}, Found: {found}"
    )]
    InitAmountMismatch { expected: String, found: String },

    // --- New validation errors from 'test_advanced_validation' ---
    /// The validity date is before the creation date.
    #[error(
        "Invalid date logic: valid_until ('{valid_until}') cannot be before creation_date ('{creation}')."
    )]
    InvalidDateLogic {
        creation: String,
        valid_until: String,
    },

    /// An identity (public key) was used multiple times as creator or signer, even if the ID differs.
    #[error(
        "Duplicate identity detected for signer: {signer_id}. The underlying cryptographic key is already in use for this voucher."
    )]
    DuplicateIdentityDetected { signer_id: String },

    /// A timestamp in the chain is not chronologically correct.
    #[error(
        "Invalid time order for {entity} '{id}': timestamp '{time2}' is not after previous timestamp '{time1}'."
    )]
    InvalidTimeOrder {
        entity: String,
        id: String,
        time1: String,
        time2: String,
    },

    /// The sender or recipient of the 'init' transaction is not the creator of the voucher.
    #[error("Initial transaction party mismatch: expected '{expected}', found '{found}'.")]
    InitPartyMismatch { expected: String, found: String },

    /// The t_id of a transaction does not match the hash of its content.
    #[error(
        "Transaction ID mismatch for transaction '{t_id}'. The content may have been tampered with."
    )]
    MismatchedTransactionId { t_id: String },

    /// An amount in a transaction is negative or zero.
    #[error("Transaction amount must be positive, but found '{amount}'.")]
    NegativeOrZeroAmount { amount: String },

    /// In a full transfer, the transaction amount does not match the sender's balance.
    #[error(
        "Full transfer amount mismatch: Sender's balance is '{expected}', but transaction amount is '{found}'."
    )]
    FullTransferAmountMismatch { expected: String, found: String },

    /// Insufficient funds were detected during the transaction chain verification.
    #[error(
        "Insufficient funds found in transaction chain for user '{user_id}'. Needed: {needed}, Available: {available}"
    )]
    InsufficientFundsInChain {
        user_id: String,
        needed: String,
        available: String,
    },

    /// The voucher's validity duration is shorter than required by the standard.
    #[error(
        "The voucher's effective validity duration is shorter than the minimum required by the standard."
    )]
    ValidityDurationTooShort,

    /// The nominal value unit in the voucher does not match the standard definition.
    #[error("Nominal unit mismatch. Expected: '{expected}', Found: '{found}'.")]
    NominalUnitMismatch { expected: String, found: String },

    /// The voucher's validity duration exceeds the maximum allowed by the standard.
    #[error("Voucher validity duration is too long. Maximum allowed is {max_allowed}.")]
    ValidityDurationTooLong { max_allowed: String },

    /// An amount field has more decimal places than the standard allows.
    #[error(
        "Invalid amount precision at path '{path}'. Standard allows max {max_places} decimal places, but found {found}."
    )]
    InvalidAmountPrecision {
        path: String,
        max_places: u8,
        found: u32,
    },

    /// A timestamp is too far in the future.
    #[error(
        "Rejection: {entity} '{id}' has a timestamp '{timestamp}' that is too far in the future (Limit: {limit}). Please wait {wait_duration} before importing."
    )]
    FutureTimestampRejected {
        entity: String,
        id: String,
        timestamp: String,
        limit: String,
        wait_duration: String,
    },

    /// The voucher uses a name (currency or standard) that simulates test money, even though it is declared as real money.
    #[error(
        "Anti-Spoofing: Genuine voucher uses deceptive 'TEST' prefix in currency or standard name: {reason}"
    )]
    DeceptiveNaming { reason: String },

    /// The standard requires `non_redeemable_test_voucher = true` (`immutable.features.test_only = true`).
    #[error(
        "Standard '{standard_name}' ({uuid}) is restricted to test vouchers only (non_redeemable_test_voucher must be true)."
    )]
    TestVoucherRequiredForStandard { standard_name: String, uuid: String },

    // --- User ID & Identity validation errors ---
    /// The prefix is too long (maximum 63 characters allowed).
    #[error("Prefix is too long: {0} characters (maximum is 63).")]
    PrefixTooLong(usize),

    /// The prefix contains invalid characters.
    #[error(
        "Prefix contains invalid characters. Only lowercase letters (a-z), numbers (0-9), and hyphens (-) are allowed."
    )]
    InvalidPrefixChars,

    /// The prefix must not start or end with a hyphen.
    #[error("Prefix must not start or end with a hyphen.")]
    InvalidPrefixStartEnd,

    /// The prefix must not contain two consecutive hyphens.
    #[error("Prefix contains consecutive separators (- or :)")]
    PrefixHasConsecutiveSeparators,

    // --- Phase 4: Typed transaction / chain errors ---
    /// Voucher has no transactions.
    #[error("Voucher has no transactions")]
    VoucherHasNoTransactions,

    /// Received voucher has no transactions.
    #[error("Received voucher has no transactions.")]
    ReceivedVoucherHasNoTransactions,

    /// Voucher must have at least one (init) transaction.
    #[error("Voucher must have at least one (init) transaction.")]
    VoucherMustHaveInitTransaction,

    /// Payment rejected: transaction carries an SST trap shard but no privacy guard (R5).
    #[error(
        "Payment rejected: transaction carries an SST trap shard but no privacy guard with the private witness (R5 fail-closed handover enforcement)."
    )]
    TrapWithoutPrivacyGuard,

    /// Payment rejected: transaction carries a trap shard but private SST witness is incomplete.
    #[error(
        "Payment rejected: transaction carries a trap shard but the private SST witness or input ownership opening is incomplete."
    )]
    IncompleteSstWitness,

    /// Payment rejected: missing sender_ephemeral_pub for SST witness check.
    #[error("Payment rejected: missing sender_ephemeral_pub for SST witness check.")]
    MissingSenderEphemeralPubForSst,

    /// Payment rejected: invalid sender_ephemeral_pub encoding.
    #[error("Payment rejected: invalid sender_ephemeral_pub encoding.")]
    InvalidSenderEphemeralPubEncoding,

    /// Payment rejected: sender_ephemeral_pub must be 32 bytes.
    #[error("Payment rejected: sender_ephemeral_pub must be 32 bytes.")]
    SenderEphemeralPubWrongLength,

    /// Payment rejected: SST trap witness verification failed.
    #[error("Payment rejected: SST trap witness verification failed ({reason}).")]
    SstWitnessVerificationFailed { reason: String },

    // --- Phase 4: Typed L2 gateway errors (replacing Error::ValidationFailed ad-hoc) ---
    /// Voucher ID mix-up: L2 server reports proof for a different voucher.
    #[error(
        "Voucher ID Mix-up erkannt: L2-Server meldet Beweis für einen anderen Gutschein ({found} != {expected})"
    )]
    VoucherIdMixup { found: String, expected: String },

    /// Invalid ephemeral key in lock entry.
    #[error("Invalid ephemeral key in lock entry")]
    InvalidEphemeralKeyInLockEntry,

    /// Cryptographic proof of L2 server is invalid.
    #[error("Kryptografischer Beweis des L2-Servers ist ungültig")]
    InvalidL2Proof,

    /// Foreign key proof: L2 server reports double-spend with foreign key.
    #[error(
        "Gefälschter Beweis erkannt: L2-Server meldet Double-Spend mit einem fremden Key ({actual} != {expected})"
    )]
    ForeignKeyProof { actual: String, expected: String },

    #[error("Hop limit exceeded: depth {depth} exceeds maximum path depth {max}.")]
    HopLimitExceeded { depth: usize, max: usize },

    #[error(
        "Split forbidden in consolidation zone: depth {depth} exceeds max split depth {max_split_depth}."
    )]
    SplitForbiddenInConsolidationZone {
        depth: usize,
        max_split_depth: usize,
    },

    #[error(
        "Issuer recirculation forbidden: issuer re-entry at depth {depth} exceeds threshold {threshold}."
    )]
    IssuerRecirculationForbidden { depth: usize, threshold: usize },

    #[error(
        "Minimum transfer amount violated: amount {amount} is less than minimum allowed {min_allowed}."
    )]
    MinTransferAmountViolated { amount: String, min_allowed: String },

    #[error(
        "Terminal state: Transaction at depth {depth} is forbidden because voucher was already redeemed at depth {redeem_depth}."
    )]
    TransactionAfterRedeemForbidden { depth: usize, redeem_depth: usize },

    #[error("Invalid redeem recipient: expected creator '{creator}', found '{recipient}'.")]
    InvalidRedeemRecipient { recipient: String, creator: String },

    #[error("Invalid claim recipient: '{recipient}' is not a voucher guarantor.")]
    InvalidClaimRecipient { recipient: String },

    #[error(
        "Consolidation zone: Transaction at depth {depth} (threshold: {threshold}) to creator must be of type 'redeem'."
    )]
    RedeemRequiredInConsolidationZone { depth: usize, threshold: usize },

    #[error(
        "Expired issuance: Transfer to creator with valid_until '{valid_until}' (min required: '{min_required}') must be of type 'redeem'."
    )]
    RedeemRequiredForExpiredIssuance {
        valid_until: String,
        min_required: String,
    },

    /// A `PublicProfile.geo` list contains invalid geo circles (`lat:lon:radius_km`), duplicates, or exceeds 3 entries.
    #[error("Invalid geo field: {0}")]
    InvalidGeo(String),

    /// Per-voucher `required_signatures` violates the standard's allowed roles or signature bounds.
    #[error("Invalid required_signatures configuration: {0}")]
    InvalidRequiredSignatures(String),

    /// A `VoucherSignature.statement` exceeds bounds, contains forbidden control/BiDi characters, or is unnormalized.
    #[error("Invalid signature statement: {0}")]
    InvalidSignatureStatement(String),

    #[error("Transaction {t_id} is missing mandatory receiver_commitment_hash.")]
    MissingReceiverCommitmentHash { t_id: String },

    #[error("Transaction {t_id} change commitment hash invariant violated: {reason}")]
    ChangeCommitmentHashMismatch { t_id: String, reason: String },

    #[error("Transaction {t_id} genesis blinding scalar invalid: {reason}")]
    InvalidGenesisBlindingScalar { t_id: String, reason: String },

    #[error("Transaction {t_id} Pedersen commitment hash mismatch: {reason}")]
    CommitmentHashMismatch { t_id: String, reason: String },

    #[error("Transaction {t_id} failed SST V5 proof verification: {reason}")]
    InvalidSstProof { t_id: String, reason: String },

    #[error("Transaction {t_id} yielded zero SST V5 evaluation point tau == 0.")]
    ZeroTrapEvaluationPoint { t_id: String },

    #[error(
        "Double-spend extraction failed for {ds_tag}: conflicting fingerprints do not commit to the same C."
    )]
    CommitmentMismatchInConflict { ds_tag: String },

    /// A voucher signature uses a role not permitted by the standard's `allowed_signature_roles`.
    #[error("Signature role '{role}' is not permitted by the voucher standard.")]
    DisallowedSignatureRole { role: String },

    /// A non-redeem transaction occurred at or after the voucher's `valid_until` timestamp.
    #[error(
        "Voucher expired at '{valid_until}'; transaction timestamp '{tx_time}' is at or after expiry."
    )]
    VoucherExpired {
        valid_until: String,
        tx_time: String,
    },
}

impl From<GetPubkeyError> for ValidationError {
    fn from(err: GetPubkeyError) -> Self {
        ValidationError::InvalidCreatorId(err.to_string())
    }
}
