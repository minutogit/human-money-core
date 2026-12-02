//! # src/models/conflict.rs
//!
//! Defines the data structures for detecting, proving, and
//! resolving double-spending conflicts.

use crate::models::voucher::Transaction;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

//==============================================================================
// PART 1: CONFLICT DETECTION STRUCTURES (from fingerprint.rs)
//==============================================================================

/// Represents an individual, self-authenticating fingerprint of a transaction.
/// Contains all cryptographic evidence required to verify transaction authorization,
/// verify SST V5 zero-knowledge trap proofs, and autonomously extract a double-spender's permanent `did:key`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash, Default)]
#[serde(deny_unknown_fields)]
pub struct TransactionFingerprint {
    /// The double-spend tag (DS tag).
    /// This is the primary key used to group potential conflicts.
    /// It MUST be deterministic and constant for the same input.
    pub ds_tag: String,

    /// The unique ID of the transaction (`t_id`). A diverging value here with an
    /// identical `ds_tag` signals a double spend.
    pub t_id: String,

    /// The encrypted timestamp of the transaction in nanoseconds (u128).
    /// `encrypted_nanos = original_nanos ^ truncate_16_bytes(hash(prev_hash || t_id))`
    pub encrypted_timestamp: u128,

    /// The technical signature (`HMC_TX_AUTH_V5`, Layer 2) of the sender.
    pub layer2_signature: String,

    /// The revealed ephemeral public key $E$ of the sender (32 bytes, Base58).
    #[serde(default)]
    pub sender_ephemeral_pub: String,

    /// The date after which the fingerprint can be safely deleted from storage
    /// (corresponds to `deletable_at` of the 'init' transaction).
    pub deletable_at: String,

    /// Pedersen commitment $C = X + h \cdot B$ (32 bytes, Base58). Genesis fingerprints carry `"none"`.
    pub commitment_c: String,

    /// SST V5 trap evaluation point $P_i = x \cdot (G + \tau_i \cdot H_\mu)$ (32 bytes, Base58). Genesis fingerprints carry `"none"`.
    pub trap_p: String,

    /// SST V5 Sigma-proof challenge scalar $c$ (32 bytes, Base58). Genesis fingerprints carry `"none"`.
    pub sigma_c: String,

    /// SST V5 Sigma-proof response scalar $z_x$ (32 bytes, Base58). Genesis fingerprints carry `"none"`.
    pub sigma_z_x: String,

    /// SST V5 Sigma-proof response scalar $z_h$ (32 bytes, Base58). Genesis fingerprints carry `"none"`.
    pub sigma_z_h: String,

    /// The voucher container ID authenticated by `HMC_TX_AUTH_V5` (`"none"` for genesis).
    #[serde(default)]
    pub layer2_voucher_id: String,

    /// Canonical commitment of the transaction's `privacy_guard` (`HMC_TX_AUTH_V5` binding).
    #[serde(default)]
    pub privacy_guard_hash: String,

    /// Layer-2 lock creation / transaction timestamp in milliseconds (`HMC_TX_AUTH_V5` binding).
    #[serde(default)]
    pub created_at_ms: u64,
}

/// Serves as a storage container for all known transaction fingerprints (local voucher history and foreign gossip).
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct KnownFingerprints {
    /// **History (persistent):** A complete history of all fingerprints of
    /// transactions that ever took place on vouchers held by the user.
    /// This is the comprehensive database for detecting fraud attempts in the network.
    #[serde(default)]
    pub local_history: HashMap<String, Vec<TransactionFingerprint>>,

    /// **Foreign data (ephemeral):** A collection of fingerprints received from other
    /// participants in the network. Serves as a "blocklist" and
    /// for detecting double spends in which one was not directly involved.
    #[serde(default)]
    pub foreign_fingerprints: HashMap<String, Vec<TransactionFingerprint>>,
}

/// Serves as critical, persistent storage for all fingerprints of transactions
/// where the wallet owner was the **sender**. This small, separate file is
/// essential for reliably preventing accidental double-spending.
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct OwnFingerprints {
    /// **History (persistent):** A complete and immutable history
    /// of all fingerprints of transactions where the user was the sender.
    /// This is the critical component for spend guards, backups, and conflict verification.
    #[serde(default)]
    pub history: HashMap<String, Vec<TransactionFingerprint>>,
}

//==============================================================================
// PART 2: ACTIVE GOSSIP STATE LAYER (30/70 KISS-Gossip)
//==============================================================================

/// Represents an entry in the DirectQueue.
/// Directly forwarded transaction tips from incoming vouchers.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct DirectEntry {
    /// The fingerprint of the latest transaction tip.
    pub fingerprint: TransactionFingerprint,
    /// Hashes of recipients that have already received this tip.
    #[serde(default)]
    pub sent_to: Vec<[u8; 4]>,
}

/// Represents an entry in the QuarantineDirectQueue.
/// Locally discovered double-spend pairs that need priority propagation.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct QuarantineEntry {
    /// The colliding fingerprint pair.
    pub pair: [TransactionFingerprint; 2],
    /// Hashes of recipients that have already received this quarantine pair.
    #[serde(default)]
    pub sent_to: Vec<[u8; 4]>,
}

/// Compact active gossip state persisted atomically in the wallet storage container.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct ActiveGossipState {
    /// Direct queue for 30% direct tips (max 3 distinct recipients each).
    #[serde(default)]
    pub direct_queue: VecDeque<DirectEntry>,
    /// Fresh gossip pool for 70% lottery foreign fingerprints.
    #[serde(default)]
    pub fresh_gossip_pool: VecDeque<TransactionFingerprint>,
    /// Locally discovered fraud pairs (guaranteed 3x delivery).
    #[serde(default)]
    pub quarantine_direct_queue: Vec<QuarantineEntry>,
    /// Relayed fraud pairs from foreign peers (70% one-shot lottery).
    #[serde(default)]
    pub quarantine_relay_pool: VecDeque<[TransactionFingerprint; 2]>,
}

//==============================================================================
// PART 3: STRUCTURES FOR PROVING AND RESOLVING CONFLICTS
//==============================================================================

/// Additive opaque envelope reserved for future relay-level fraud evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayEvidenceEnvelope {
    pub version: u8,
    pub payload_b64: String,
}

/// Portable signed conflict evidence with autonomously verifiable SST V5 attribution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofOfDoubleSpend {
    /// The unique, deterministic ID of this conflict:
    /// `proof_id = hash(offender_id + ds_tag)`.
    pub proof_id: String,

    /// Permanent `did:key` offender extracted autonomously via SST V5 Lagrange interpolation
    /// (zero-knowledge third-party verifiable from any two colliding spend proofs).
    pub offender_id: String,

    /// The `prev_hash` from which the fraudulent transactions fork.
    pub fork_point_prev_hash: String,

    /// Canonical 32-byte Base58 double-spend tag `(prev_hash, sender_ephemeral_pub)` of this fork.
    pub ds_tag: String,

    /// The complete, conflicting transactions that prove the fraud.
    pub conflicting_transactions: Vec<Transaction>,

    /// Original authenticated evidence, including guard hashes, commitments, and SST V5 proofs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fingerprints: Vec<TransactionFingerprint>,

    /// Optional forward-compatible relay-evidence slot (omitted when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_evidence: Option<RelayEvidenceEnvelope>,

    /// The date after which this proof can be deleted.
    pub deletable_at: String,

    // Metadata for the specific report of this proof
    pub reporter_id: String,
    pub report_timestamp: String,

    /// The signature of the creator (reporter) over the `proof_id` to confirm
    /// the authenticity of this report.
    pub reporter_signature: String,

    /// The name of the affected voucher (optional, for better UI display).
    #[serde(default)]
    pub affected_voucher_name: Option<String>,

    /// The standard UUID of the affected voucher (optional).
    #[serde(default)]
    pub voucher_standard_uuid: Option<String>,

    /// A list of endorsements confirming that the conflict
    /// was settled with the victims. Can be `None` if unresolved.
    pub resolutions: Option<Vec<ResolutionEndorsement>>,
    /// Indicates whether this is a conflict involving test vouchers.
    pub non_redeemable_test_voucher: bool,
}

/// The role of the local wallet with respect to a conflict.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum ConflictRole {
    /// One of the colliding paths affects a voucher that was active locally.
    Victim,
    /// The collision was detected passively (e.g. via gossip).
    #[default]
    Witness,
}

/// The trustworthiness status of a partner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TrustStatus {
    /// No negative entries present.
    Clean,
    /// Unresolved proof of fraud exists. Display warning.
    KnownOffender(String),
    /// Conflict was explicitly unlocked locally via `local_override`.
    Resolved {
        proof_id: String,
        note: Option<String>,
    },
}

/// Local wrapper for a double-spend proof that stores private user decisions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofStoreEntry {
    /// The cryptographic core proof.
    pub proof: ProofOfDoubleSpend,
    /// Did the user manually click "trust"?
    pub local_override: bool,
    /// Optional user note for manual resolution.
    #[serde(default)]
    pub local_note: Option<String>,
    /// Was the user a victim or only a witness?
    pub conflict_role: ConflictRole,
}

/// Signed advisory endorsement by a participant (victim, guarantor, or witness)
/// stating that a conflict identified by `proof_id` is resolved from their perspective.
///
/// Serves as subjective Web-of-Trust evidence only; it never automatically overrides
/// `TrustStatus::KnownOffender` on third-party wallets without explicit `local_override`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolutionEndorsement {
    /// The unique ID of this endorsement.
    /// Generated by hashing its canonical fields (`proof_id`, `endorser_id`,
    /// `resolution_timestamp`, `notes`).
    pub endorsement_id: String,

    /// The ID of the proof to which this resolution relates. Establishes the
    /// cryptographic link to the conflict.
    pub proof_id: String,

    /// The DID of the participant confirming the resolution (must not be the offender).
    pub endorser_id: String,

    /// RFC3339 timestamp of the endorsement.
    pub resolution_timestamp: String,

    /// Optional note (max 512 UTF-8 bytes), e.g. "Damage was fully reimbursed".
    pub notes: Option<String>,

    /// Ed25519 signature of `endorser_id` over `endorsement_id`.
    pub endorser_signature: String,
}

//==============================================================================
// PART 4: STORAGE CONTAINER FOR CONFLICT PROOFS
//==============================================================================

/// Serves as a storage container for all cryptographically proven double-spend conflicts.
#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct ProofStore {
    /// A collection of all `ProofStoreEntry` objects.
    /// The key is the deterministic `proof_id` of the respective conflict.
    #[serde(default)]
    pub proofs: HashMap<String, ProofStoreEntry>,
}
