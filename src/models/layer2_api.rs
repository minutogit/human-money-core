//! Layer 2 Sync Lock DTOs, Z01/Z08 checkout release boundary, and reconciliation outcomes.

pub use humoco_proto::{
    AnchorManifest, CheckoutVerdict, EquivocationProof, GenesisTicket, LockCommittee, LockEntry,
    LockPubKey, LockReceipt, LockReceiptKind, QuorumCertificate, ServerEntry,
};
use serde::{Deserialize, Serialize};

pub mod base58_32 {
    use serde::{Deserialize, Deserializer, Serializer, de};
    use std::convert::TryInto;

    pub fn serialize<S>(data: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&bs58::encode(data).into_string())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 32], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let vec = bs58::decode(s).into_vec().map_err(de::Error::custom)?;
        vec.try_into()
            .map_err(|_| de::Error::custom("Length mismatch, expected 32 bytes"))
    }
}

pub mod base58_32_vec {
    use serde::{Deserialize, Deserializer, Serializer, de};
    use std::convert::TryInto;

    pub fn serialize<S>(data: &Vec<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(data.len()))?;
        for e in data {
            seq.serialize_element(&bs58::encode(e).into_string())?;
        }
        seq.end()
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s_vec = Vec::<String>::deserialize(deserializer)?;
        let mut res = Vec::with_capacity(s_vec.len());
        for s in s_vec {
            let vec = bs58::decode(s).into_vec().map_err(de::Error::custom)?;
            let arr: [u8; 32] = vec
                .try_into()
                .map_err(|_| de::Error::custom("Length mismatch, expected 32 bytes"))?;
            res.push(arr);
        }
        Ok(res)
    }
}

pub mod base58_32_opt {
    use serde::{Deserialize, Deserializer, Serializer, de};
    use std::convert::TryInto;

    pub fn serialize<S>(data: &Option<[u8; 32]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match data {
            Some(d) => serializer.serialize_str(&bs58::encode(d).into_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 32]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s: Option<String> = Option::deserialize(deserializer)?;
        match s {
            Some(s) => {
                let vec = bs58::decode(s).into_vec().map_err(de::Error::custom)?;
                let arr: [u8; 32] = vec
                    .try_into()
                    .map_err(|_| de::Error::custom("Length mismatch, expected 32 bytes"))?;
                Ok(Some(arr))
            }
            None => Ok(None),
        }
    }
}

pub mod base58_u128 {
    //! Base58 string codec for 128-bit values (e.g. encrypted timestamps).
    use serde::{Deserialize, Deserializer, Serializer, de};
    use std::convert::TryInto;

    pub fn serialize<S>(data: &u128, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&bs58::encode(data.to_le_bytes()).into_string())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<u128, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let vec = bs58::decode(s).into_vec().map_err(de::Error::custom)?;
        let arr: [u8; 16] = vec
            .try_into()
            .map_err(|_| de::Error::custom("Length mismatch, expected 16 bytes"))?;
        Ok(u128::from_le_bytes(arr))
    }
}

pub mod base58_64 {
    use serde::{Deserialize, Deserializer, Serializer, de};
    use std::convert::TryInto;

    pub fn serialize<S>(data: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&bs58::encode(data).into_string())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        let vec = bs58::decode(s).into_vec().map_err(de::Error::custom)?;
        vec.try_into()
            .map_err(|_| de::Error::custom("Length mismatch, expected 64 bytes"))
    }
}

pub mod base58_64_opt {
    use serde::{Deserialize, Deserializer, Serializer, de};
    use std::convert::TryInto;

    pub fn serialize<S>(data: &Option<[u8; 64]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match data {
            Some(d) => serializer.serialize_str(&bs58::encode(d).into_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 64]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s: Option<String> = Option::deserialize(deserializer)?;
        match s {
            Some(s) => {
                let vec = bs58::decode(s).into_vec().map_err(de::Error::custom)?;
                let arr: [u8; 64] = vec
                    .try_into()
                    .map_err(|_| de::Error::custom("Length mismatch, expected 64 bytes"))?;
                Ok(Some(arr))
            }
            None => Ok(None),
        }
    }
}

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
    /// A 605-byte `LockEntry` returned by a committee server.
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
}

/// Outcome of reconciling an individual voucher output against stored 605-byte Sync Lock entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum VoucherReconciliationResult {
    /// Quorum-covering 404 responses confirmed no child lock exists on the committee. Output is safe to use.
    UnspentSafe,
    /// A valid competing/successor 605-byte `LockEntry` exists on the committee; voucher marked `Archived`.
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
}
