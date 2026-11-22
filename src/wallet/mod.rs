//! # src/wallet/mod.rs
//!
//! Defines the `Wallet` facade, the central management structure for a
//! user profile. It encapsulates the in-memory state (`UserProfile`, `VoucherStore`)
//! and orchestrates interactions with a `Storage` backend and the
//! cryptographic operations of the `UserIdentity`.

// Declares the `instance` module as a public part of the `wallet` module.
pub mod coin_selection;
mod conflicts;
pub mod instance;
mod lifecycle;
mod queries;
pub mod reconciliation;
pub mod routing_memory;
mod transactions;
pub mod types;

// in src/wallet/mod.rs
// ...
#[cfg(test)]
mod reputation_tests;
#[cfg(test)]
mod tests;

// NEW: Export all public types from the types module
pub use lifecycle::MAX_PENDING_EVENTS;
pub use types::*;

pub(crate) use crate::wallet::types::format_bff_name;
pub use transactions::L2TransferMode;

use crate::models::conflict::{ActiveGossipState, KnownFingerprints, OwnFingerprints, ProofStore};
use crate::models::profile::{BundleMetadataStore, UserProfile, VoucherStore};

// ALL STRUCT DEFINITIONS WERE MOVED TO src/wallet/types.rs.

/// The central management structure for a user wallet.
/// Holds the in-memory state and interacts with the storage system.
#[derive(Clone)]
pub struct Wallet {
    /// Public profile data and transaction history.
    pub profile: UserProfile,
    /// The user's voucher holdings.
    pub voucher_store: VoucherStore,
    /// History of transaction metadata.
    pub bundle_meta_store: BundleMetadataStore,
    /// Storage for all known (own and foreign) transaction fingerprints.
    pub known_fingerprints: KnownFingerprints,
    /// The critical, persistent history of own **sent** transactions.
    pub own_fingerprints: OwnFingerprints,
    /// Storage for cryptographically proven double-spend conflicts.
    pub proof_store: ProofStore,
    /// Active gossip state for 30/70 KISS-Gossip protocol.
    pub active_gossip: ActiveGossipState,
    /// Intelligent Layer-1 routing memory (corridor reinforcement, lazy decay, LRU).
    pub routing_memory: crate::wallet::routing_memory::RoutingMemoryStore,
    /// Unique ID of the local device for clone protection.
    pub local_instance_id: String,
    /// In-RAM events that have not yet been persistently flushed to disk.
    /// Saved atomically and cleared during `Wallet::save`.
    pub pending_events: Vec<crate::models::wallet_event::WalletEvent>,
    /// The generation counter read during loading.
    /// Checked against disk during save().
    pub(crate) loaded_generation: u64,
}

impl Wallet {
    // Wallet methods are organized across focused submodules:
    // - `lifecycle`: wallet creation, loading, persistence, password changes, voucher creation
    // - `transactions`: transfer execution, bundle processing, guarantor claims, detached signatures
    // - `reconciliation`: Tier-2 Sync Lock state and historical hop reconciliation
    // - `conflicts`: double-spend proof storage, offline conflict resolution, 30/70 gossip
    // - `queries`: read-only balance, summary, and search helpers
}

mod l2_intents;
