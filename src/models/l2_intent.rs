//! Private durable outbound Sync Lock completion state; never part of the L1 deed.

use humoco_proto::{AnchorManifest, GenesisTicket, LockEntry, LockReceipt};
use serde::{Deserialize, Serialize};

/// Terminal resolution outcome for an outbound Sync Lock send intent.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IntentTerminalResolution {
    /// Committee completion confirmed across all reachable members without conflict.
    Confirmed { resolved_at_ms: u64 },
    /// A server reported a conflicting `ConflictSeen` spend on the same slot.
    Conflicted {
        resolved_at_ms: u64,
        observed_child: String,
    },
    /// Voucher lifetime expired before full committee completion.
    Expired { resolved_at_ms: u64 },
}

/// Backend-owned pending Sync Lock completion state (`CORE-020`),
/// retried deterministically against all `N` committee servers until resolved.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct L2SendIntent {
    /// Local voucher instance identifier blocked from replacement while pending.
    pub local_instance_id: String,
    /// Voucher-pinned Rev-1 anchor ID (`layer2_anchor`).
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub anchor_id: [u8; 32],
    /// Canonical 701-byte `LockEntry` batch covering hops `0..=k` (reused verbatim on retry).
    pub entries: Vec<LockEntry>,
    /// Current committee `AnchorManifest` for locating and verifying committee servers.
    pub manifest: AnchorManifest,
    /// Optional server-signed `GenesisTicket`s for initial bucket creation.
    pub genesis_tickets: Vec<GenesisTicket>,
    /// Serialized L1 transaction bytes for local forensic reconciliation.
    pub transaction_bytes: Vec<u8>,
    /// Creation timestamp of this intent (UTC ms), never regenerated on retry.
    pub created_at_ms: u64,
    /// Monetary root validity end (UTC ms).
    pub root_valid_until_ms: u64,
    /// Distinct committee `FirstWrite` / `ConflictSeen` receipts collected so far.
    pub collected_receipts: Vec<LockReceipt>,
    /// Local instance ID of any split-change voucher created during this transfer.
    pub created_change_local_id: Option<String>,
    /// Terminal completion state once finalized.
    pub terminal_resolution: Option<IntentTerminalResolution>,
}
