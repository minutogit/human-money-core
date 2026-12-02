//! Layer 2 Sync Lock DTOs, Z01/Z08 checkout release boundary, and reconciliation outcomes.

pub use humoco_proto::{
    AnchorManifest, CheckoutVerdict, EquivocationProof, GenesisTicket, LockCommittee, LockEntry,
    LockPubKey, LockReceipt, LockReceiptKind, QuorumCertificate, ServerEntry,
};
use serde::{Deserialize, Serialize};

/// Wire payload sent to one committee server's `POST ?lock` endpoint (`SPEC.md` §6.6).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SyncLockBatchRequest {
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub anchor_id: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub bucket: [u8; 32],
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub recipient_nonce: [u8; 32],
    pub entries: Vec<String>,
    pub manifest: Option<AnchorManifest>,
    pub genesis_ticket: Option<GenesisTicket>,
    pub known_head_receipt: Option<LockReceipt>,
    /// Optional predecessor/conflict `QuorumCertificate`s enabling lagging-server self-healing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quorum_certificates: Vec<QuorumCertificate>,
}

/// Wire payload sent to `POST ?lock_ticket` (`SPEC.md` §6.5).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SyncLockTicketRequest {
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub anchor_id: [u8; 32],
    pub retain_until_quarter: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_timestamp: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_nonce: Option<u64>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "humoco_proto::types::serde_hex_opt_32"
    )]
    pub bound_root_slot: Option<[u8; 32]>,
}

/// Lock-channel policy fields advertised by a Sync Lock server under `GET ?info` (`lock`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq, Default)]
pub struct SyncLockServerInfo {
    #[serde(default)]
    pub pow_base_bits: u32,
    #[serde(default)]
    pub max_entries_per_bucket: Option<u32>,
    #[serde(default)]
    pub max_entries_per_bound_bucket: Option<u32>,
    #[serde(default)]
    pub allow_pow_tickets: bool,
    #[serde(default)]
    pub ticket_pow_bits: Option<u32>,
    #[serde(default)]
    pub max_retention_quarter: Option<u16>,
    #[serde(default)]
    pub inode_warning: bool,
}

/// Returns `true` iff an HTTP response is a canonical Sync Lock `410 retention_expired`
/// (strictly distinct from `410` signed server `SyncRevocationNotice`).
pub fn is_retention_expired_response(status: u16, body: &[u8]) -> bool {
    if status != 410 {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let is_expired_err = val.get("error").and_then(|e| e.as_str()) == Some("retention_expired");
    let has_revocation = val.get("revocation").is_some_and(|r| !r.is_null());
    is_expired_err && !has_revocation
}

/// Returns `true` iff an HTTP response reports `507 bucket_entry_limit_reached`.
pub fn is_bucket_entry_limit_response(status: u16, body: &[u8]) -> bool {
    if status != 507 {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    val.get("error").and_then(|e| e.as_str()) == Some("bucket_entry_limit_reached")
}

/// Conflict structure returned in `POST ?lock` responses when a slot already holds a spend (`SPEC.md` §6.6).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SyncLockConflict {
    pub entry_index: usize,
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub slot: [u8; 32],
    pub receipt: LockReceipt,
    pub competing_entry: String,
}

/// Response payload returned by one committee server's `POST ?lock` endpoint (`SPEC.md` §6.6).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct SyncLockBatchResponse {
    pub status: String,
    #[serde(with = "humoco_proto::types::serde_hex_32")]
    pub bucket: [u8; 32],
    pub retain_until_quarter: u16,
    pub receipts: Vec<LockReceipt>,
    pub conflict: Option<SyncLockConflict>,
}

/// The verified outcome of evaluating Sync Lock receipts for a received bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum L2ProcessingOutcome {
    /// Offline-only voucher (`layer2_anchor == None`); manual L1/WoT trust decision only.
    OfflineOnly,
    /// Quorum not reached or fewer than `N - Q + 1` trusted receipts; manual trust decision only.
    Yellow { reason: String },
    /// Quorum reached AND `>= N - Q + 1` trusted receipts verified AND retention covers `init.deletable_at`.
    ///
    /// # Z01 Fail-Closed Goods Release Boundary:
    /// Automatic release additionally requires a backend-verified [`DurablePurchaseBinding`] (Z08).
    Confirmed {
        quorum_certificates: Vec<QuorumCertificate>,
    },
    /// Double-spend conflict (`ConflictSeen`), equivocation, invalid anchor/manifest, or failed retention.
    Quarantined { reason: String },
}

/// Checkout release verdict governing goods release and merchant approval requirements.
///
/// Uses a private `_sealed` field so external callers construct verdicts strictly via [`Self::new`]
/// and [`Self::with_durable_purchase_binding`].
#[allow(clippy::manual_non_exhaustive)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckoutReleaseVerdict {
    pub outcome: L2ProcessingOutcome,
    pub can_release_goods_automatically: bool,
    pub requires_merchant_approval: bool,
    pub is_goods_release_authorized: bool,
    pub merchant_warning: Option<String>,
    #[serde(skip)]
    _sealed: (),
}

/// Capability token representing a backend-verified, durably committed purchase binding (Z08).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DurablePurchaseBinding(());

impl DurablePurchaseBinding {
    pub(crate) fn backend_verified() -> Self {
        Self(())
    }
}

impl CheckoutReleaseVerdict {
    pub fn new(outcome: L2ProcessingOutcome, explicit_merchant_approval: bool) -> Self {
        let (can_auto, req_approval, authorized, warning) = match &outcome {
            L2ProcessingOutcome::Confirmed { .. } => (
                false,
                true,
                false,
                Some(
                    "Sync Lock committee quorum verified as observation. Automatic goods release requires backend durable purchase binding (Z01 fail-closed)."
                        .to_string(),
                ),
            ),
            L2ProcessingOutcome::OfflineOnly => (
                false,
                true,
                explicit_merchant_approval,
                Some(
                    "Offline-only voucher (N = 0). Goods release requires explicit personal trust approval."
                        .to_string(),
                ),
            ),
            L2ProcessingOutcome::Yellow { reason } => (
                false,
                true,
                explicit_merchant_approval,
                Some(reason.clone()),
            ),
            L2ProcessingOutcome::Quarantined { reason } => (
                false,
                false,
                false,
                Some(format!(
                    "Double-spend or security policy failure ({}). Goods release STRICTLY BLOCKED.",
                    reason
                )),
            ),
        };

        Self {
            outcome,
            can_release_goods_automatically: can_auto,
            requires_merchant_approval: req_approval,
            is_goods_release_authorized: authorized,
            merchant_warning: warning,
            _sealed: (),
        }
    }

    pub fn with_durable_purchase_binding(mut self, _binding: DurablePurchaseBinding) -> Self {
        if matches!(self.outcome, L2ProcessingOutcome::Confirmed { .. }) {
            self.can_release_goods_automatically = true;
            self.requires_merchant_approval = false;
            self.is_goods_release_authorized = true;
            self.merchant_warning = None;
        }
        self
    }
}

/// Observed committee state for one Sync Lock slot read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedSlotState<'a> {
    /// A 701-byte `LockEntry` returned by a committee server.
    Entry(&'a LockEntry),
    /// Committee 404 responses observed with explicit coverage metadata.
    ConfirmedEmpty {
        responded_404: usize,
        total_servers: usize,
        threshold: u16,
    },
}

impl ObservedSlotState<'_> {
    /// Verifies that 404 coverage reaches the quorum-intersection threshold (`N - Q + 1`)
    /// so no Q-quorum spend could exist on unreachable servers.
    pub fn verify_quorum_404_coverage(
        responded_404: usize,
        total_servers: usize,
        threshold: u16,
    ) -> Result<(), String> {
        if total_servers == 0 || threshold == 0 || (threshold as usize) > total_servers {
            return Err(format!(
                "invalid committee geometry (total_servers={total_servers}, threshold={threshold})"
            ));
        }
        let required_404 = total_servers - (threshold as usize) + 1;
        if responded_404 < required_404 {
            return Err(format!(
                "insufficient 404 coverage: {responded_404}/{total_servers} responded (need >= {required_404} for Q={threshold})"
            ));
        }
        Ok(())
    }

    /// Verifies strict N-of-N 404 coverage across the entire committee (`responded_404 == total_servers`).
    /// Required when unlocking unverified restored/rollback vouchers so no single unreachable server
    /// could hide an already-executed L2 LockEntry.
    pub fn verify_full_committee_404_coverage(
        responded_404: usize,
        total_servers: usize,
        threshold: u16,
    ) -> Result<(), String> {
        if total_servers == 0 || threshold == 0 || (threshold as usize) > total_servers {
            return Err(format!(
                "invalid committee geometry (total_servers={total_servers}, threshold={threshold})"
            ));
        }
        if responded_404 != total_servers {
            return Err(format!(
                "incomplete 404 coverage for restore reconciliation: {responded_404}/{total_servers} responded (need all {total_servers})"
            ));
        }
        Ok(())
    }
}

/// Outcome of reconciling an individual voucher output against stored 701-byte Sync Lock entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum VoucherReconciliationResult {
    /// Quorum-covering 404 responses confirmed no child lock exists on the committee. Output is safe to use.
    UnspentSafe,
    /// A valid competing/successor 701-byte `LockEntry` exists on the committee; voucher marked `Archived`.
    AlreadySpent { successor_t_id: String },
    /// A conflicting spend was verified and quarantined.
    ConflictDetected { conflicting_entry: LockEntry },
    /// Committee coverage was insufficient or ambiguous; keep spend locks active.
    Inconclusive { reason: String },
}

/// Verified Layer-2 Sync Lock evidence supplied to an atomic bundle receive commit.
#[derive(Debug, Default)]
pub struct ReceiveL2Evidence<'a> {
    pub quorum_certificates: &'a [(String, Vec<QuorumCertificate>)],
    /// Verified competing `LockEntry` items paired with the corresponding committee's `pow_base_bits`.
    pub competing_entries: &'a [(LockEntry, u32)],
    /// Outgoing slot `k+1` observations for pre-epoch incoming vouchers, keyed by `local_instance_id`.
    pub outgoing_slot_states: &'a [(String, ObservedSlotState<'a>)],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_retention_expired_response_distinguishes_revocation() {
        let expired_body = br#"{"error":"retention_expired","detail":"bucket purged"}"#;
        assert!(is_retention_expired_response(410, expired_body));
        assert!(!is_retention_expired_response(404, expired_body));

        let revoked_body =
            br#"{"error":"retention_expired","revocation":{"admin_pub":"00","sig":"11"}}"#;
        assert!(!is_retention_expired_response(410, revoked_body));

        let pure_revoked = br#"{"error":"server_revoked","revocation":{"admin_pub":"00"}}"#;
        assert!(!is_retention_expired_response(410, pure_revoked));
    }

    #[test]
    fn test_is_bucket_entry_limit_response_exact_code() {
        assert!(is_bucket_entry_limit_response(
            507,
            br#"{"error":"bucket_entry_limit_reached"}"#
        ));
        assert!(!is_bucket_entry_limit_response(
            507,
            br#"{"error":"quota_exceeded"}"#
        ));
        assert!(!is_bucket_entry_limit_response(
            409,
            br#"{"error":"bucket_entry_limit_reached"}"#
        ));
    }
}
