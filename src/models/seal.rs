//! # src/models/seal.rs
//!
//! Defines the data structures for the WalletSeal mechanism (Rollback Guard).
//! Protects against state rollbacks, multi-device forks, and old replay bundles
//! after a recovery.
//!
//! ## Architecture: Wire Format vs. Storage Format
//!
//! The design strictly separates the **Wire Format** (`WalletSeal` - sent to
//! the server/Layer 2) and the **Storage Format** (`LocalSealRecord` -
//! stored only locally on disk). This separation prevents:
//! - Accidental uploading of local metadata (e.g. `SyncStatus`).
//! - Infinite signature loops, since only the pure `WalletSeal` is signed and
//!   synchronized.

use crate::error::VoucherCoreError;
use crate::models::profile::UserIdentity;
use crate::services::crypto::{get_hash, get_pubkey_from_user_id, sign_ed25519, verify_ed25519};
use crate::services::utils::{get_current_timestamp, to_canonical_json};
use serde::{Deserialize, Serialize};

pub const CURRENT_SEAL_VERSION: u32 = 1;

/// Cryptographically signed envelope of the seal (wire format for uploads).
///
/// Contains the signed payload (`SealPayload`) and the Ed25519 signature
/// over the canonical JSON serialization of the payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WalletSeal {
    /// The actual payload of the seal.
    pub payload: SealPayload,
    /// Ed25519 signature over the canonical JSON serialization of the `payload`.
    /// Encoded as a Base58 string for consistent representation.
    pub signature: String,
}

/// Distinguishes a brand-new identity creation from a seed-only mnemonic recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileCreationOrigin {
    /// Brand-new identity/mnemonic generated or newly initialized at epoch 0.
    Fresh,
    /// Identity reconstructed exclusively from an existing seed/mnemonic without local backup,
    /// starting at epoch 1 so pre-recovery incoming bundles hit tolerance-zone checks.
    SeedOnlyRecovery,
}

impl WalletSeal {
    /// Creates the very first seal for a brand-new wallet (Epoch 0).
    ///
    /// The initial seal has:
    /// - `epoch = 0`
    /// - `tx_nonce = 0`
    /// - `prev_seal_hash = Hash("")` (deterministic genesis)
    /// - `epoch_start_time = now()`
    ///
    /// # Arguments
    /// * `user_id` - The full user ID (incl. SAI prefix).
    /// * `identity` - The cryptographic identity for signing.
    /// * `initial_state_hash` - Hash of the initial OwnFingerprints store.
    /// * `local_instance_id` - Unique ID of the local device.
    pub fn create_initial(
        user_id: &str,
        identity: &UserIdentity,
        initial_state_hash: &str,
        local_instance_id: &str,
    ) -> Result<Self, VoucherCoreError> {
        Self::create_with_epoch(user_id, identity, initial_state_hash, local_instance_id, 0)
    }

    /// Creates an initial WalletSeal for a seed-only recovery (Epoch 1, `tx_nonce = 0`).
    pub fn create_seed_recovery_initial(
        user_id: &str,
        identity: &UserIdentity,
        initial_state_hash: &str,
        local_instance_id: &str,
    ) -> Result<Self, VoucherCoreError> {
        Self::create_with_epoch(user_id, identity, initial_state_hash, local_instance_id, 1)
    }

    fn create_with_epoch(
        user_id: &str,
        identity: &UserIdentity,
        initial_state_hash: &str,
        local_instance_id: &str,
        epoch: u32,
    ) -> Result<Self, VoucherCoreError> {
        if local_instance_id.trim().is_empty() {
            return Err(VoucherCoreError::Validation(
                crate::error::ValidationError::InvalidTransaction(
                    "Local instance ID cannot be empty".to_string(),
                ),
            ));
        }

        let now = get_current_timestamp();

        let payload = SealPayload {
            version: CURRENT_SEAL_VERSION,
            user_id: user_id.to_string(),
            epoch,
            epoch_start_time: now.clone(),
            tx_nonce: 0,
            prev_seal_hash: get_hash(""), // Deterministic genesis hash
            state_hash: initial_state_hash.to_string(),
            timestamp: now,
            instance_id: local_instance_id.to_string(),
        };

        Self::sign_payload(payload, identity)
    }

    /// Updates a seal after a transaction.
    ///
    /// - Increments `tx_nonce` by 1
    /// - Chains the hash of the previous seal into `prev_seal_hash`
    /// - Updates `state_hash` and `timestamp`
    /// - Epoch and `epoch_start_time` remain unchanged
    ///
    /// # Arguments
    /// * `identity` - The cryptographic identity for signing.
    /// * `new_state_hash` - Hash of the updated OwnFingerprints store.
    /// * `local_instance_id` - Unique ID of the local device.
    pub fn update(
        &self,
        identity: &UserIdentity,
        new_state_hash: &str,
        local_instance_id: &str,
    ) -> Result<Self, VoucherCoreError> {
        if local_instance_id.trim().is_empty() {
            return Err(VoucherCoreError::Validation(
                crate::error::ValidationError::InvalidTransaction(
                    "Local instance ID cannot be empty".to_string(),
                ),
            ));
        }

        // Compute hash of previous seal (canonical serialization)
        let prev_seal_canonical = to_canonical_json(self)?;
        let prev_hash = get_hash(prev_seal_canonical.as_bytes());

        // SECURITY (AUDIT-00-WILDCARD-22 / CWE-190): checked arithmetic — wrap
        // at u64::MAX would silently produce nonce 0 without epoch bump,
        // breaking monotonicity and hash-chain invariants.
        let next_nonce = self.payload.tx_nonce.checked_add(1).ok_or_else(|| {
            crate::error::VoucherCoreError::Validation(
                crate::error::ValidationError::InvalidTransaction(
                    "Seal tx_nonce overflow: counter at u64::MAX, wallet requires recovery"
                        .to_string(),
                ),
            )
        })?;

        let payload = SealPayload {
            version: self.payload.version,
            user_id: self.payload.user_id.clone(),
            epoch: self.payload.epoch,
            epoch_start_time: self.payload.epoch_start_time.clone(),
            tx_nonce: next_nonce,
            prev_seal_hash: prev_hash,
            state_hash: new_state_hash.to_string(),
            timestamp: get_current_timestamp(),
            instance_id: local_instance_id.to_string(),
        };

        Self::sign_payload(payload, identity)
    }

    /// Verifies the signature and integrity of a seal.
    ///
    /// Checks:
    /// 1. User ID in payload matches expected value.
    /// 2. instance_id matches local device (Clone Protection).
    /// 3. Expected public key can verify signature.
    /// 4. Schema version is supported.
    ///
    /// # Arguments
    /// * `expected_user_id` - The expected user ID.
    /// * `expected_pubkey_user_id` - The user ID from which the public key is extracted.
    /// * `local_instance_id` - Unique ID of the local device for clone checking.
    pub fn verify_integrity(
        &self,
        expected_user_id: &str,
        expected_pubkey_user_id: &str,
        local_instance_id: &str,
    ) -> Result<SealValidationResult, VoucherCoreError> {
        // 1. Check version
        if self.payload.version > CURRENT_SEAL_VERSION {
            return Err(crate::Error::UnsupportedFutureFormat {
                component: "seal".to_string(),
                found: self.payload.version,
                max_supported: CURRENT_SEAL_VERSION,
            });
        }
        if self.payload.version != CURRENT_SEAL_VERSION {
            return Err(crate::Error::Wallet(
                crate::error::WalletError::InvariantViolation {
                    message: format!(
                        "Unsupported seal version: {}. Expected: {}",
                        self.payload.version, CURRENT_SEAL_VERSION
                    ),
                },
            ));
        }

        // 2. Check user ID
        if self.payload.user_id != expected_user_id {
            return Ok(SealValidationResult::UserMismatch);
        }

        // 3. Check instance ID (Cloning Protection)
        if self.payload.instance_id.is_empty() || self.payload.instance_id != local_instance_id {
            return Ok(SealValidationResult::DeviceMismatch {
                expected: self.payload.instance_id.clone(),
                actual: local_instance_id.to_string(),
            });
        }

        // 4. Extract public key and verify signature
        let pubkey = get_pubkey_from_user_id(expected_pubkey_user_id)?;

        let payload_canonical = to_canonical_json(&self.payload)?;
        let payload_hash = get_hash(payload_canonical.as_bytes());

        let signature_bytes =
            crate::services::crypto::decode_bs58_fixed::<64>(&self.signature, "seal signature")
                .map_err(|e| {
                    VoucherCoreError::Bs58Decode(format!("Failed to decode seal signature: {}", e))
                })?;

        let signature = ed25519_dalek::Signature::from_bytes(&signature_bytes);

        if !verify_ed25519(&pubkey, payload_hash.as_bytes(), &signature) {
            return Ok(SealValidationResult::InvalidSignature);
        }

        Ok(SealValidationResult::Valid)
    }

    /// Initiates a new epoch (Recovery). Epoch is strictly incremented.
    ///
    /// Called after a successful wallet recovery.
    /// - `epoch` is incremented by 1 (or set to 1 if no previous seal exists).
    /// - `tx_nonce` is reset to 0.
    /// - `epoch_start_time` is set to current timestamp.
    /// - `prev_seal_hash` points to last known seal (if available).
    /// - `instance_id` is bound to the new device.
    ///
    /// # Arguments
    /// * `last_known_seal` - The last known seal (can be `None` in case of complete loss).
    /// * `user_id` - The user ID of the recovered wallet.
    /// * `identity` - The cryptographic identity for signing.
    /// * `current_state_hash` - Hash of current OwnFingerprints store after recovery.
    /// * `local_instance_id` - Unique ID of the local device.
    /// Initiates a new epoch (Recovery). Epoch is strictly incremented and `tx_nonce` resets to `0`.
    pub fn recover_epoch(
        last_known_seal: Option<&Self>,
        user_id: &str,
        identity: &UserIdentity,
        current_state_hash: &str,
        local_instance_id: &str,
    ) -> Result<Self, VoucherCoreError> {
        Self::recover_epoch_with_nonce(
            last_known_seal,
            user_id,
            identity,
            current_state_hash,
            local_instance_id,
            0,
        )
    }

    /// Initiates a new epoch with an explicit starting `tx_nonce` (e.g. from L2 rollback reconciliation).
    pub fn recover_epoch_with_nonce(
        last_known_seal: Option<&Self>,
        user_id: &str,
        identity: &UserIdentity,
        current_state_hash: &str,
        local_instance_id: &str,
        initial_tx_nonce: u64,
    ) -> Result<Self, VoucherCoreError> {
        if local_instance_id.trim().is_empty() {
            return Err(VoucherCoreError::Validation(
                crate::error::ValidationError::InvalidTransaction(
                    "Local instance ID cannot be empty".to_string(),
                ),
            ));
        }

        let now = get_current_timestamp();

        // SECURITY (AUDIT-00-WILDCARD-22 / CWE-190): checked epoch bump — wrap
        // at u32::MAX would collide with genesis epoch 0.
        let (new_epoch, prev_hash) = match last_known_seal {
            Some(seal) => {
                let seal_canonical = to_canonical_json(seal)?;
                let hash = get_hash(seal_canonical.as_bytes());
                let bumped = seal.payload.epoch.checked_add(1).ok_or_else(|| {
                    crate::error::VoucherCoreError::Validation(
                        crate::error::ValidationError::InvalidTransaction(
                            "Seal epoch overflow: counter at u32::MAX".to_string(),
                        ),
                    )
                })?;
                (bumped, hash)
            }
            None => {
                // Complete data loss: Start at Epoch 1 with genesis hash
                (1, get_hash(""))
            }
        };

        let payload = SealPayload {
            version: CURRENT_SEAL_VERSION,
            user_id: user_id.to_string(),
            epoch: new_epoch,
            epoch_start_time: now.clone(),
            tx_nonce: initial_tx_nonce,
            prev_seal_hash: prev_hash,
            state_hash: current_state_hash.to_string(),
            timestamp: now,
            instance_id: local_instance_id.to_string(),
        };

        Self::sign_payload(payload, identity)
    }

    /// Compares two verified seals and determines synchronization state.
    ///
    /// # Logic
    /// 1. **Synchronized**: Both payloads are identical.
    /// 2. **LocalIsNewer**: Local `tx_nonce` is higher AND the hash chain
    ///    correctly builds upon the remote seal.
    /// 3. **RemoteIsNewer**: Vice versa – Remote is further advanced.
    /// 4. **ForkDetected**: Hash chains diverge (different
    ///    `prev_seal_hash` despite advanced nonce).
    ///
    /// # Arguments
    /// * `local` - The local seal.
    /// * `remote` - The seal downloaded from server.
    pub fn compare_seals(local: &Self, remote: &Self) -> SealSyncState {
        // Fast path: Identical payloads
        if local.payload == remote.payload {
            return SealSyncState::Synchronized;
        }

        // Calculate hash of each other's seal (for chain verification)
        // SECURITY (AUDIT-W5-HARDEN): Fail-closed with ForkDetected on serialization errors
        let local_canonical = match to_canonical_json(local) {
            Ok(s) => s,
            Err(_) => return SealSyncState::ForkDetected,
        };
        let local_hash = get_hash(local_canonical.as_bytes());

        let remote_canonical = match to_canonical_json(remote) {
            Ok(s) => s,
            Err(_) => return SealSyncState::ForkDetected,
        };
        let remote_hash = get_hash(remote_canonical.as_bytes());

        // Epoch comparison: Different epochs are a fork signal,
        // unless one side correctly performed a recovery.
        if local.payload.epoch != remote.payload.epoch {
            // If epochs differ, the hash chain must correctly reference the previous seal.
            if local.payload.epoch > remote.payload.epoch
                && local.payload.prev_seal_hash == remote_hash
            {
                return SealSyncState::LocalIsNewer;
            }
            if remote.payload.epoch > local.payload.epoch
                && remote.payload.prev_seal_hash == local_hash
            {
                return SealSyncState::RemoteIsNewer;
            }
            return SealSyncState::ForkDetected;
        }

        // Same epoch: Nonce-based comparison with hash chain check
        // SECURITY (AUDIT-00-WILDCARD-19 / Appendix 02-H2): gap>1 heuristic
        // removed — nonce gaps >1 without a verifiable hash chain must be
        // ForkDetected (fail-closed). The heuristic `gap>1 => Newer` bypassed
        // fork detection for cloned wallets with divergent chains (distance ≥2)
        // and let rolled-back state masquerade as newer.
        if local.payload.tx_nonce > remote.payload.tx_nonce {
            if local.payload.tx_nonce == remote.payload.tx_nonce + 1
                && local.payload.prev_seal_hash == remote_hash
            {
                return SealSyncState::LocalIsNewer;
            }
            // Gap >1 or mismatched prev_hash => ForkDetected (no heuristic trust)
            SealSyncState::ForkDetected
        } else if remote.payload.tx_nonce > local.payload.tx_nonce {
            if remote.payload.tx_nonce == local.payload.tx_nonce + 1
                && remote.payload.prev_seal_hash == local_hash
            {
                return SealSyncState::RemoteIsNewer;
            }
            SealSyncState::ForkDetected
        } else {
            // Same nonce, but different payload -> Fork
            SealSyncState::ForkDetected
        }
    }

    /// Compares this seal with a remote seal.
    pub fn compare_with(&self, remote: &Self) -> SealSyncState {
        Self::compare_seals(self, remote)
    }

    fn verify_signed_seal_step(prev: &Self, next: &Self, expected_user_id: &str) -> bool {
        if !matches!(
            next.verify_integrity(
                expected_user_id,
                expected_user_id,
                &next.payload.instance_id,
            ),
            Ok(SealValidationResult::Valid)
        ) {
            return false;
        }
        if next.payload.epoch == prev.payload.epoch
            && next.payload.instance_id != prev.payload.instance_id
        {
            return false;
        }
        Self::compare_seals(prev, next) == SealSyncState::RemoteIsNewer
    }

    /// Cryptographically verifies a contiguous, signed seal chain connecting `ancestor` to `target`.
    ///
    /// Rejects unsigned hashes, tampered/forged intermediate seals, missing steps, and
    /// same-epoch device mismatches.
    pub fn verify_signed_chain_links(ancestor: &Self, target: &Self, chain: &[Self]) -> bool {
        if chain.len() > MAX_RECENT_SEALS {
            return false;
        }
        let expected_user_id = &ancestor.payload.user_id;
        if target.payload.user_id != *expected_user_id {
            return false;
        }
        if !matches!(
            ancestor.verify_integrity(
                expected_user_id,
                expected_user_id,
                &ancestor.payload.instance_id,
            ),
            Ok(SealValidationResult::Valid)
        ) || !matches!(
            target.verify_integrity(
                expected_user_id,
                expected_user_id,
                &target.payload.instance_id,
            ),
            Ok(SealValidationResult::Valid)
        ) {
            return false;
        }
        let Ok(ancestor_hash) = ancestor.compute_hash() else {
            return false;
        };

        let start_idx = if let Some(pos) = chain
            .iter()
            .position(|s| s.payload == ancestor.payload && s.signature == ancestor.signature)
        {
            pos + 1
        } else if let Some(pos) = chain
            .iter()
            .position(|s| s.payload.prev_seal_hash == ancestor_hash)
        {
            pos
        } else {
            return false;
        };

        let mut prev = ancestor;
        for step in &chain[start_idx..] {
            if !Self::verify_signed_seal_step(prev, step, expected_user_id) {
                return false;
            }
            prev = step;
            if step.payload == target.payload && step.signature == target.signature {
                return true;
            }
        }
        Self::verify_signed_seal_step(prev, target, expected_user_id)
    }

    /// Cryptographically verifies every signed seal and linear link in `chain`.
    pub fn verify_linear_seal_chain(chain: &[Self], expected_user_id: &str) -> bool {
        if chain.len() > MAX_RECENT_SEALS {
            return false;
        }
        let Some(first) = chain.first() else {
            return true;
        };
        if !matches!(
            first.verify_integrity(
                expected_user_id,
                expected_user_id,
                &first.payload.instance_id,
            ),
            Ok(SealValidationResult::Valid)
        ) {
            return false;
        }
        chain
            .windows(2)
            .all(|w| Self::verify_signed_seal_step(&w[0], &w[1], expected_user_id))
    }

    /// Compares two verified seals using signed linear seal chains so legitimate
    /// multi-step progress (`gap > 1`) is cryptographically proven before accepting
    /// `LocalIsNewer` or `RemoteIsNewer`; fails closed with `ForkDetected` otherwise.
    pub fn compare_seals_with_chain(
        local: &Self,
        local_chain: &[Self],
        remote: &Self,
        remote_chain: &[Self],
    ) -> SealSyncState {
        if local.payload == remote.payload {
            return SealSyncState::Synchronized;
        }
        let base = Self::compare_seals(local, remote);
        if base != SealSyncState::ForkDetected {
            return base;
        }

        let local_pos = (local.payload.epoch, local.payload.tx_nonce);
        let remote_pos = (remote.payload.epoch, remote.payload.tx_nonce);
        if local_pos > remote_pos && Self::verify_signed_chain_links(remote, local, local_chain) {
            return SealSyncState::LocalIsNewer;
        }
        if remote_pos > local_pos && Self::verify_signed_chain_links(local, remote, remote_chain) {
            return SealSyncState::RemoteIsNewer;
        }
        SealSyncState::ForkDetected
    }

    /// Computes the hash of a WalletSeal for comparisons and sync purposes.
    ///
    /// Uses canonical JSON serialization followed by SHA3-256/Base58.
    pub fn compute_hash(&self) -> Result<String, VoucherCoreError> {
        let canonical = to_canonical_json(self)?;
        Ok(get_hash(canonical.as_bytes()))
    }

    // --- Private helper methods ---

    /// Signs a `SealPayload` and creates a complete `WalletSeal`.
    fn sign_payload(
        payload: SealPayload,
        identity: &UserIdentity,
    ) -> Result<Self, VoucherCoreError> {
        let payload_canonical = to_canonical_json(&payload)?;
        let payload_hash = get_hash(payload_canonical.as_bytes());
        let signature = sign_ed25519(&identity.signing_key, payload_hash.as_bytes());
        let signature_str = bs58::encode(signature.to_bytes()).into_string();

        Ok(Self {
            payload,
            signature: signature_str,
        })
    }
}

/// The actual payload of the seal (counters, hashes, metadata).
///
/// This structure is canonically serialized and then signed to
/// cryptographically anchor the integrity of the wallet state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SealPayload {
    /// Schema version (currently 1). Allows future migration.
    pub version: u32,
    /// The full user ID (incl. SAI prefix), e.g. `pc:aB3@did:key:z...`
    pub user_id: String,
    /// Epoch of the seal: 0 = Initial (new wallet), +1 on each recovery.
    /// Strictly incremented and never reset.
    pub epoch: u32,
    /// ISO-8601 timestamp of the start of the current epoch.
    /// Used for the zone model during bundle reception to detect
    /// pre-epoch replays.
    pub epoch_start_time: String,
    /// Monotonic transaction counter within the current epoch.
    /// Incremented by 1 on every outgoing transaction.
    /// Reset to 0 on epoch change (recovery).
    pub tx_nonce: u64,
    /// Base58-encoded SHA3-256 hash of the previous `WalletSeal`.
    /// Forms a cryptographic hash chain for detecting forks.
    /// For the very first seal: hash of an empty string (deterministic genesis).
    pub prev_seal_hash: String,
    /// Base58-encoded SHA3-256 hash of the current `OwnFingerprints` store.
    /// Anchors the critical wallet state in the seal to detect rollbacks.
    pub state_hash: String,
    /// ISO-8601 timestamp of seal creation.
    pub timestamp: String,
    /// Unique ID of the device on which the wallet was initialized.
    /// Serves as protection against cloning wallet files to other devices.
    pub instance_id: String,
}

/// Reason for wallet lockdown if superseded by handover, concurrent clone, or fork.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SealLockReason {
    SupersededByHandover {
        target_epoch: u32,
        is_seed_recovery: bool,
        detected_at: String,
    },
    ConcurrentCloneDetected {
        detected_at: String,
    },
    ForkDetected,
}

impl SealLockReason {
    /// Maps a persistent seal lock reason to the corresponding public [`crate::Error`].
    pub fn to_error(&self) -> crate::Error {
        match self {
            Self::SupersededByHandover {
                target_epoch,
                is_seed_recovery,
                ..
            } => crate::Error::WalletSupersededByHandover {
                target_epoch: *target_epoch,
                is_seed_recovery: *is_seed_recovery,
            },
            Self::ConcurrentCloneDetected { .. } => crate::Error::WalletConcurrentCloneDetected,
            Self::ForkDetected => crate::Error::WalletLockedDueToFork,
        }
    }
}

/// Maximum number of signed seals retained in `LocalSealRecord` / backup manifests.
pub const MAX_RECENT_SEALS: usize = 256;

/// The local storage wrapper for disk (storage format).
///
/// Contains the pure cryptographic seal plus local metadata that
/// must never be sent to the server.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LocalSealRecord {
    /// The pure cryptographic seal (wire format).
    pub seal: WalletSeal,
    /// The local upload status regarding cloud/sync backup.
    pub sync_status: SyncStatus,
    /// Reason for wallet lockdown if superseded by handover, concurrent clone, or fork.
    pub lock_reason: Option<SealLockReason>,
    /// Linear history of recent signed seals (bounded to `MAX_RECENT_SEALS`).
    pub recent_seals: Vec<WalletSeal>,
}

impl LocalSealRecord {
    pub fn is_locked(&self) -> bool {
        self.lock_reason.is_some()
    }

    /// Appends a signed `WalletSeal` while avoiding consecutive duplicates and enforcing `MAX_RECENT_SEALS`.
    pub fn push_seal(&mut self, seal: WalletSeal) {
        if self.recent_seals.last().map(|s| &s.payload) != Some(&seal.payload) {
            self.recent_seals.push(seal);
        }
        if self.recent_seals.len() > MAX_RECENT_SEALS {
            let excess = self.recent_seals.len() - MAX_RECENT_SEALS;
            self.recent_seals.drain(0..excess);
        }
    }
}

/// Status of the local seal regarding cloud/Layer 2.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SyncStatus {
    /// Seal was modified locally (new transaction, recovery), needs to be
    /// backed up online.
    PendingUpload,
    /// The current seal is verifiably backed up in the cloud.
    Synced,
}

/// The result of comparing a local and a remote seal.
///
/// Returned by `WalletSeal::compare_seals` and determines the
/// next action in the sync workflow.
#[derive(Debug, Clone, PartialEq)]
pub enum SealSyncState {
    /// Local and remote are exactly identical. No action needed.
    Synchronized,
    /// Local `tx_nonce` is higher and the hash chain builds up correctly.
    /// Push recommended (upload local seal).
    LocalIsNewer,
    /// Remote `tx_nonce` is higher and the hash chain builds up correctly.
    /// Pull required — local state is outdated!
    RemoteIsNewer,
    /// The hash chains do not match, even though one side is newer.
    /// Indicator of a multi-device conflict or backup restore.
    /// **Triggers a hard lock!**
    ForkDetected,
}

/// Result of a seal integrity check.
#[derive(Debug, Clone, PartialEq)]
pub enum SealValidationResult {
    /// The seal is valid and bound to the correct device.
    Valid,
    /// The signature is invalid.
    InvalidSignature,
    /// The user ID in the seal does not match the wallet.
    UserMismatch,
    /// The device ID (instance_id) in the seal does not match the current host.
    /// Indicator of a cloned wallet.
    DeviceMismatch { expected: String, actual: String },
}

/// Canonical 32-byte representation of a seal state hash.
///
/// Decodes 32-byte hex; otherwise falls back to BLAKE3 hash of the string bytes.
pub fn seal_state_hash_bytes(state_hash: &str) -> [u8; 32] {
    if let Ok(bytes) = hex::decode(state_hash) {
        if bytes.len() == 32 {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return arr;
        }
    }
    *blake3::hash(state_hash.as_bytes()).as_bytes()
}

/// Calculates the Merkle root of all active (non-archived) vouchers in the wallet.
///
/// Hashes `(voucher_id || current_leaf_hash)` for each non-archived voucher with
/// length prefixes, sorts them lexicographically, and hashes them with the count.
pub fn calculate_voucher_merkle_root(
    vouchers: &std::collections::HashMap<String, crate::models::voucher::VoucherInstance>,
) -> String {
    let mut leaf_hashes: Vec<[u8; 32]> = Vec::new();
    for instance in vouchers.values() {
        if matches!(
            instance.status,
            crate::wallet::instance::VoucherStatus::Archived
        ) {
            continue;
        }
        let voucher_id = &instance.voucher.voucher_id;
        let leaf_tx_hash = instance
            .voucher
            .transactions
            .last()
            .map(|t| t.t_id.as_str())
            .unwrap_or("");
        let mut h = blake3::Hasher::new();
        h.update(b"HMC_VOUCHER_LEAF_V1");
        h.update(&(voucher_id.len() as u32).to_le_bytes());
        h.update(voucher_id.as_bytes());
        h.update(&(leaf_tx_hash.len() as u32).to_le_bytes());
        h.update(leaf_tx_hash.as_bytes());
        leaf_hashes.push(*h.finalize().as_bytes());
    }

    leaf_hashes.sort();

    let mut root_hasher = blake3::Hasher::new();
    let count = leaf_hashes.len() as u64;
    root_hasher.update(&count.to_le_bytes());
    for h in leaf_hashes {
        root_hasher.update(&h);
    }
    hex::encode(root_hasher.finalize().as_bytes())
}

/// Summary report after automated rollback reconciliation against Layer 2 network state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RollbackReconciliationReport {
    pub quarantined_voucher_ids: Vec<String>,
    pub archived_voucher_ids: Vec<String>,
    pub retained_voucher_ids: Vec<String>,
    pub new_tx_nonce: u64,
    pub consolidated_state_hash: String,
    pub message: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::crypto::{create_user_id, generate_ed25519_keypair_for_tests};

    fn test_identity() -> UserIdentity {
        let (public_key, signing_key) = generate_ed25519_keypair_for_tests(Some("seal_test_seed"));
        let user_id = create_user_id(&public_key, Some("test")).unwrap();
        UserIdentity {
            signing_key,
            public_key,
            user_id,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        }
    }

    #[test]
    fn test_create_initial_seal() {
        let identity = test_identity();
        let state_hash = get_hash("initial_state");
        let instance_id = "device_a";

        let seal =
            WalletSeal::create_initial(&identity.user_id, &identity, &state_hash, instance_id)
                .unwrap();

        assert_eq!(seal.payload.version, 1);
        assert_eq!(seal.payload.user_id, identity.user_id);
        assert_eq!(seal.payload.epoch, 0);
        assert_eq!(seal.payload.tx_nonce, 0);
        assert_eq!(seal.payload.state_hash, state_hash);
        assert_eq!(seal.payload.prev_seal_hash, get_hash(""));
        assert_eq!(seal.payload.instance_id, instance_id);
        assert!(!seal.signature.is_empty());

        // Signature must be verifiable
        let result = seal
            .verify_integrity(&identity.user_id, &identity.user_id, instance_id)
            .expect("Verification call should succeed");
        assert_eq!(result, SealValidationResult::Valid);
    }

    #[test]
    fn test_update_seal_chain() {
        let identity = test_identity();
        let state_hash_1 = get_hash("state_1");
        let state_hash_2 = get_hash("state_2");
        let instance_id = "device_a";

        let seal_1 =
            WalletSeal::create_initial(&identity.user_id, &identity, &state_hash_1, instance_id)
                .unwrap();

        let seal_2 = seal_1
            .update(&identity, &state_hash_2, instance_id)
            .unwrap();

        assert_eq!(seal_2.payload.tx_nonce, 1);
        assert_eq!(seal_2.payload.epoch, 0); // Epoch remains
        assert_eq!(seal_2.payload.state_hash, state_hash_2);
        assert_eq!(seal_2.payload.instance_id, instance_id);

        // prev_seal_hash must reference seal_1
        let seal_1_hash = seal_1.compute_hash().unwrap();
        assert_eq!(seal_2.payload.prev_seal_hash, seal_1_hash);

        // Signature valid
        let result = seal_2
            .verify_integrity(&identity.user_id, &identity.user_id, instance_id)
            .expect("Verification call should succeed");
        assert_eq!(result, SealValidationResult::Valid);
    }

    #[test]
    fn test_tamper_detection() {
        // Invariant: A newly created WalletSeal verifies as Valid (positive baseline), and
        // mutating any signed payload field causes verify_integrity to return InvalidSignature.
        let identity = test_identity();
        let state_hash = get_hash("state");
        let instance_id = "device_a";

        let mut seal =
            WalletSeal::create_initial(&identity.user_id, &identity, &state_hash, instance_id)
                .unwrap();

        // Positive baseline before tampering
        assert_eq!(
            seal.verify_integrity(&identity.user_id, &identity.user_id, instance_id)
                .unwrap(),
            SealValidationResult::Valid
        );

        // Manipulate tx_nonce
        seal.payload.tx_nonce = 999;

        let result = seal
            .verify_integrity(&identity.user_id, &identity.user_id, instance_id)
            .unwrap();
        assert_eq!(result, SealValidationResult::InvalidSignature);
    }

    #[test]
    fn test_cloning_protection() {
        // Invariant: A seal bound to instance_a verifies as Valid on instance_a and returns
        // DeviceMismatch { expected: instance_a, actual: instance_b } on any other instance.
        let identity = test_identity();
        let state_hash = get_hash("state");
        let instance_a = "device_a";
        let instance_b = "device_b";

        let seal =
            WalletSeal::create_initial(&identity.user_id, &identity, &state_hash, instance_a)
                .unwrap();

        // Verification on device A succeeds
        let result_a = seal
            .verify_integrity(&identity.user_id, &identity.user_id, instance_a)
            .unwrap();
        assert_eq!(result_a, SealValidationResult::Valid);

        // Verification on device B fails with exact DeviceMismatch fields
        let result_b = seal
            .verify_integrity(&identity.user_id, &identity.user_id, instance_b)
            .unwrap();
        assert_eq!(
            result_b,
            SealValidationResult::DeviceMismatch {
                expected: instance_a.to_string(),
                actual: instance_b.to_string(),
            }
        );
    }

    #[test]
    fn test_recover_seal_epoch() {
        let identity = test_identity();
        let state_hash_1 = get_hash("state_1");
        let state_hash_2 = get_hash("state_after_recovery");
        let instance_a = "device_a";
        let instance_b = "device_b"; // New device after recovery

        let seal_1 =
            WalletSeal::create_initial(&identity.user_id, &identity, &state_hash_1, instance_a)
                .unwrap();

        let recovered_seal = WalletSeal::recover_epoch(
            Some(&seal_1),
            &identity.user_id,
            &identity,
            &state_hash_2,
            instance_b,
        )
        .unwrap();

        assert_eq!(recovered_seal.payload.epoch, 1);
        assert_eq!(recovered_seal.payload.tx_nonce, 0);
        assert_eq!(recovered_seal.payload.state_hash, state_hash_2);
        assert_eq!(recovered_seal.payload.instance_id, instance_b);

        let result = recovered_seal
            .verify_integrity(&identity.user_id, &identity.user_id, instance_b)
            .expect("Verification call should succeed");
        assert_eq!(result, SealValidationResult::Valid);
    }

    #[test]
    fn test_compare_seals_synchronized() {
        let identity = test_identity();
        let instance_id = "device_a";
        let seal = WalletSeal::create_initial(
            &identity.user_id,
            &identity,
            &get_hash("state"),
            instance_id,
        )
        .unwrap();

        assert_eq!(
            WalletSeal::compare_seals(&seal, &seal),
            SealSyncState::Synchronized
        );
        assert_eq!(seal.compare_with(&seal), SealSyncState::Synchronized);
    }

    #[test]
    fn test_compare_seals_local_is_newer() {
        let identity = test_identity();
        let instance_id = "device_a";
        let seal_1 = WalletSeal::create_initial(
            &identity.user_id,
            &identity,
            &get_hash("state_1"),
            instance_id,
        )
        .unwrap();

        let seal_2 = seal_1
            .update(&identity, &get_hash("state_2"), instance_id)
            .unwrap();

        assert_eq!(
            WalletSeal::compare_seals(&seal_2, &seal_1),
            SealSyncState::LocalIsNewer
        );
    }

    #[test]
    fn test_compare_seals_remote_is_newer() {
        let identity = test_identity();
        let instance_id = "device_a";
        let seal_1 = WalletSeal::create_initial(
            &identity.user_id,
            &identity,
            &get_hash("state_1"),
            instance_id,
        )
        .unwrap();

        let seal_2 = seal_1
            .update(&identity, &get_hash("state_2"), instance_id)
            .unwrap();

        assert_eq!(
            WalletSeal::compare_seals(&seal_1, &seal_2),
            SealSyncState::RemoteIsNewer
        );
    }

    #[test]
    fn test_compare_seals_fork_detected() {
        let identity = test_identity();
        let instance_id = "device_a";
        let seal_base = WalletSeal::create_initial(
            &identity.user_id,
            &identity,
            &get_hash("state_base"),
            instance_id,
        )
        .unwrap();

        // Two independent updates on the same base seal -> Fork
        let seal_branch_a = seal_base
            .update(&identity, &get_hash("state_a"), instance_id)
            .unwrap();
        let seal_branch_b = seal_base
            .update(&identity, &get_hash("state_b"), instance_id)
            .unwrap();

        // Both have nonce 1, but different payloads -> Fork
        assert_eq!(
            WalletSeal::compare_seals(&seal_branch_a, &seal_branch_b),
            SealSyncState::ForkDetected
        );
    }

    #[test]
    fn test_empty_local_instance_id_rejected() {
        // Invariant: create_initial, update, and recover_epoch accept non-empty local_instance_id
        // (positive baseline) and fail closed with ValidationError::InvalidTransaction on empty
        // or whitespace-only local_instance_id values.
        let assert_empty_instance_rejected = |res: Result<WalletSeal, VoucherCoreError>| {
            assert!(
                matches!(
                    res,
                    Err(VoucherCoreError::Validation(
                        crate::error::ValidationError::InvalidTransaction(ref m)
                    )) if m.contains("Local instance ID cannot be empty")
                ),
                "Expected InvalidTransaction for empty local_instance_id, got: {:?}",
                res
            );
        };

        let identity = test_identity();
        let state_hash = get_hash("initial_state");

        assert_empty_instance_rejected(WalletSeal::create_initial(
            &identity.user_id,
            &identity,
            &state_hash,
            "",
        ));
        assert_empty_instance_rejected(WalletSeal::create_initial(
            &identity.user_id,
            &identity,
            &state_hash,
            "   ",
        ));

        // Positive baseline: create_initial, update, and recover_epoch succeed with valid_device.
        let seal =
            WalletSeal::create_initial(&identity.user_id, &identity, &state_hash, "valid_device")
                .expect("Positive baseline: create_initial must accept valid_device");
        seal.update(&identity, &get_hash("state_ok"), "valid_device")
            .expect("Positive baseline: update must accept valid_device");
        WalletSeal::recover_epoch(
            Some(&seal),
            &identity.user_id,
            &identity,
            &get_hash("state_rec"),
            "valid_device",
        )
        .expect("Positive baseline: recover_epoch must accept valid_device");

        assert_empty_instance_rejected(seal.update(&identity, &get_hash("state2"), ""));
        assert_empty_instance_rejected(seal.update(&identity, &get_hash("state2"), "   "));

        assert_empty_instance_rejected(WalletSeal::recover_epoch(
            Some(&seal),
            &identity.user_id,
            &identity,
            &get_hash("state2"),
            "",
        ));
        assert_empty_instance_rejected(WalletSeal::recover_epoch(
            Some(&seal),
            &identity.user_id,
            &identity,
            &get_hash("state2"),
            "   ",
        ));
    }

    #[test]
    fn test_compare_seals_with_chain_multistep_fork_and_cross_epoch() {
        let identity = test_identity();
        let instance_id = "device_a";

        let s0 =
            WalletSeal::create_initial(&identity.user_id, &identity, &get_hash("s0"), instance_id)
                .unwrap();
        let mut chain = vec![s0.clone()];
        let mut cur = s0.clone();
        let mut s2 = s0.clone();
        for i in 1..=5 {
            cur = cur
                .update(&identity, &get_hash(format!("s{i}")), instance_id)
                .unwrap();
            chain.push(cur.clone());
            if i == 2 {
                s2 = cur.clone();
            }
        }
        let s5 = cur;

        assert_eq!(
            WalletSeal::compare_seals_with_chain(&s5, &chain, &s0, &chain[..1]),
            SealSyncState::LocalIsNewer
        );
        assert_eq!(
            WalletSeal::compare_seals_with_chain(&s0, &chain[..1], &s5, &chain),
            SealSyncState::RemoteIsNewer
        );
        // Works even if ancestor `s0` aged out of the bounded chain buffer (`chain[1..]` starts at `s1`).
        assert_eq!(
            WalletSeal::compare_seals_with_chain(&s0, &chain[..1], &s5, &chain[1..]),
            SealSyncState::RemoteIsNewer
        );

        // Tampered intermediate signature or spliced skipped link MUST fail closed to ForkDetected.
        let mut tampered_chain = chain.clone();
        tampered_chain[2].signature = "bad-sig".to_string();
        assert_eq!(
            WalletSeal::compare_seals_with_chain(&s0, &chain[..1], &s5, &tampered_chain),
            SealSyncState::ForkDetected
        );
        assert_eq!(
            WalletSeal::compare_seals_with_chain(&s0, &chain[..1], &s5, &[s0.clone(), s5.clone()]),
            SealSyncState::ForkDetected
        );

        // Divergent branches starting from s1: 2a->3a vs 2b->3b
        let s1 = s0.update(&identity, &get_hash("s1"), instance_id).unwrap();
        let s2a = s1.update(&identity, &get_hash("s2a"), instance_id).unwrap();
        let s3a = s2a
            .update(&identity, &get_hash("s3a"), instance_id)
            .unwrap();
        let chain_a = vec![s0.clone(), s1.clone(), s2a.clone(), s3a.clone()];

        let s2b = s1.update(&identity, &get_hash("s2b"), instance_id).unwrap();
        let s3b = s2b
            .update(&identity, &get_hash("s3b"), instance_id)
            .unwrap();
        let chain_b = vec![s0.clone(), s1.clone(), s2b.clone(), s3b.clone()];
        assert_eq!(
            WalletSeal::compare_seals_with_chain(&s3a, &chain_a, &s3b, &chain_b),
            SealSyncState::ForkDetected
        );
        // Same-branch history length mismatch (s3b is newer nonce than s2a) must still detect fork
        assert_eq!(
            WalletSeal::compare_seals_with_chain(&s2a, &chain_a[..3], &s3b, &chain_b),
            SealSyncState::ForkDetected
        );

        // Cross-epoch recovery from s2 (e0:2) -> e1:0 -> e1:3
        let e1_0 = WalletSeal::recover_epoch(
            Some(&s2),
            &identity.user_id,
            &identity,
            &get_hash("e1_0"),
            "device_b",
        )
        .unwrap();
        let mut chain_e1 = chain[..3].to_vec();
        chain_e1.push(e1_0.clone());
        let mut cur_e1 = e1_0;
        for i in 1..=3 {
            cur_e1 = cur_e1
                .update(&identity, &get_hash(format!("e1_{i}")), "device_b")
                .unwrap();
            chain_e1.push(cur_e1.clone());
        }
        assert_eq!(
            WalletSeal::compare_seals_with_chain(&s2, &chain[..3], &cur_e1, &chain_e1),
            SealSyncState::RemoteIsNewer
        );
        // Divergent e0:3 branch vs e1:3 must detect fork
        let s3_orig = s2
            .update(&identity, &get_hash("s3_orig"), instance_id)
            .unwrap();
        let mut chain_s3_orig = chain[..3].to_vec();
        chain_s3_orig.push(s3_orig.clone());
        assert_eq!(
            WalletSeal::compare_seals_with_chain(&s3_orig, &chain_s3_orig, &cur_e1, &chain_e1),
            SealSyncState::ForkDetected
        );
    }

    #[test]
    fn seal_verify_integrity_rejects_future_version_with_typed_error() {
        // Invariant: seals from a newer schema version (> CURRENT_SEAL_VERSION) yield
        // `Error::UnsupportedFutureFormat` so clients can display an upgrade prompt, while version 0
        // fails as WalletError::InvariantViolation and version 1 passes.
        let identity = test_identity();
        let valid_seal =
            WalletSeal::create_initial(&identity.user_id, &identity, &get_hash("init"), "inst-1")
                .unwrap();
        assert_eq!(
            valid_seal
                .verify_integrity(&identity.user_id, &identity.user_id, "inst-1")
                .unwrap(),
            SealValidationResult::Valid
        );

        let mut future_seal = valid_seal.clone();
        future_seal.payload.version = CURRENT_SEAL_VERSION + 1;
        assert!(matches!(
            future_seal.verify_integrity(&identity.user_id, &identity.user_id, "inst-1"),
            Err(crate::Error::UnsupportedFutureFormat {
                ref component,
                found: 2,
                max_supported: 1,
            }) if component == "seal"
        ));

        let mut zero_seal = valid_seal;
        zero_seal.payload.version = 0;
        assert!(matches!(
            zero_seal.verify_integrity(&identity.user_id, &identity.user_id, "inst-1"),
            Err(crate::Error::Wallet(
                crate::error::WalletError::InvariantViolation { .. }
            ))
        ));
    }
}
