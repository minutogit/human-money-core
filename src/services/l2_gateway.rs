//! # `src/services/l2_gateway.rs`
//!
//! Stateless business logic for HuMoCo Layer-2 Sync Locks (`humoco-sync` Lock Channel).
//!
//! ## Protocol Architecture (`SPEC.md` §6.3–6.6):
//! - **Voucher-Pinned Committees:** Each anchored voucher carries an immutable `anchor_id`
//!   (`voucher.layer2_anchor`) matching `AnchorManifest::rev1_anchor_id()`.
//! - **Pro-Hop AEAD (`XChaCha20-Poly1305`):** Sensitive per-hop metadata (`l2_voucher_id`,
//!   SST V5 proof `(commitment_c, trap_p, sigma_c, sigma_z_x, sigma_z_h)`, `privacy_guard_hash`,
//!   `encrypted_timestamp`, `created_at_ms`, `deletable_at_ms`, `layer2_signature`) is encrypted
//!   under `(anchor_id, ds_tag, sender_pubkey)` into a canonical 361-byte blob embedded inside the
//!   701-byte `LockEntry`.
//! - **Deterministic Retry Invariant:** Clients deterministically derive the 24-byte nonce from
//!   `(anchor_id, ds_tag, child_lock, layer2_signature)` so two honest terminals locking the exact
//!   same transaction produce byte-identical 701-byte `LockEntry` records.
//!
//! ## Future Backend Seam (ADR-001)
//! - `HopPlaintextPayload`, Pro-Hop AEAD, `LockEntry` construction, SST V5 forensics, and
//!   `CheckoutReleaseVerdict` (Z01/Z08) stay backend-neutral; only committee resolution/transport
//!   and Green-Rule evaluation are Sync-Lock-specific.
//! - Intentionally NO speculative `LockBackend` trait is defined while Sync-Locks are the sole
//!   active L2 backend (Zero-Compat / KISS).

use crate::error::VoucherCoreError;
use crate::models::conflict::TransactionFingerprint;
use crate::models::layer2_api::{L2ProcessingOutcome, SyncLockBatchRequest};
use crate::models::profile::UserIdentity;
use crate::models::voucher::{Transaction, Voucher};
use crate::services::crypto;
use chacha20poly1305::{
    XChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::{
    AnchorManifest, CausalOutputProof, CheckoutVerdict, EquivocationProof, GenesisTicket,
    LockEntry, LockPubKey, LockReceipt, LockReceiptKind, NominatedBy, QuorumCertificate,
    ServerEntry, compute_root_mig_auth_digest, derive_anchor_mig_seed, derive_bucket,
    derive_hop_aead_aad, derive_hop_aead_key, derive_hop_aead_nonce, derive_slot,
    evaluate_checkout_with_policy, required_lock_pow_bits, retention_covers, solve_lock_pow,
    verify_root_mig_auth,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

/// Domain-separation tag for the V5 transaction-authentication digest (`HMC_TX_AUTH_V5`).
pub use humoco_proto::crypto::{
    DEFAULT_LOCK_POW_BASE_BITS, HMC_TX_AUTH_V5_DOMAIN, MAX_LOCK_POW_BITS, TRAP_NONE_PLACEHOLDER,
};

/// Plaintext payload size (321 bytes) inside `LockEntry::encrypted_payload` (`SPEC.md` §6.4).
pub const HOP_PLAINTEXT_LEN: usize = humoco_proto::causal::HOP_PLAINTEXT_LEN;

/// Encrypted payload size (361 bytes = 24B nonce || 321B ct || 16B tag) (`SPEC.md` §6.4).
pub const HOP_ENCRYPTED_PAYLOAD_LEN: usize = humoco_proto::causal::HOP_ENCRYPTED_PAYLOAD_LEN;

/// Max iterations when solving client-side depth-progressive lock PoW.
const MAX_CLIENT_POW_ITERS: u64 = 16_777_216;

fn invalid_l2(msg: impl Into<String>) -> VoucherCoreError {
    VoucherCoreError::Validation(crate::error::ValidationError::SecurityViolation(msg.into()))
}

/// Decoded 321-byte Pro-Hop AEAD plaintext payload (`SPEC.md` §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HopPlaintextPayload {
    pub is_genesis: bool,
    pub l2_voucher_id: [u8; 32],
    pub commitment_c: [u8; 32],
    pub trap_p: [u8; 32],
    pub sigma_c: [u8; 32],
    pub sigma_z_x: [u8; 32],
    pub sigma_z_h: [u8; 32],
    pub privacy_guard_hash: Option<[u8; 32]>,
    pub encrypted_timestamp: u128,
    pub created_at_ms: u64,
    pub deletable_at_ms: Option<u64>,
    pub layer2_signature: [u8; 64],
}

impl HopPlaintextPayload {
    /// Encodes this payload into the exact canonical 321-byte plaintext buffer (`SPEC.md` §6.4).
    pub fn to_bytes(&self) -> Result<[u8; HOP_PLAINTEXT_LEN], VoucherCoreError> {
        let all_zero_proof = self.commitment_c == [0u8; 32]
            && self.trap_p == [0u8; 32]
            && self.sigma_c == [0u8; 32]
            && self.sigma_z_x == [0u8; 32]
            && self.sigma_z_h == [0u8; 32];
        let any_zero_proof = self.commitment_c == [0u8; 32]
            || self.trap_p == [0u8; 32]
            || self.sigma_c == [0u8; 32]
            || self.sigma_z_x == [0u8; 32]
            || self.sigma_z_h == [0u8; 32];
        if self.is_genesis && !all_zero_proof {
            return Err(invalid_l2(
                "genesis hop plaintext must carry zero SST V5 proof",
            ));
        }
        if !self.is_genesis && any_zero_proof {
            return Err(invalid_l2(
                "non-genesis hop plaintext must carry non-zero SST V5 proof components",
            ));
        }
        if self.privacy_guard_hash == Some([0u8; 32]) {
            return Err(invalid_l2("privacy_guard_hash cannot be zero when flagged"));
        }
        if self.deletable_at_ms == Some(0) {
            return Err(invalid_l2("deletable_at_ms cannot be zero when Some"));
        }
        if !self.is_genesis && self.deletable_at_ms.is_some() {
            return Err(invalid_l2(
                "non-genesis hop plaintext must not carry deletable_at_ms",
            ));
        }
        let mut flags: u8 = 0;
        if self.is_genesis {
            flags |= 0x01;
        }
        if self.privacy_guard_hash.is_some() {
            flags |= 0x02;
        }

        let mut buf = [0u8; HOP_PLAINTEXT_LEN];
        buf[0] = flags;
        buf[1..33].copy_from_slice(&self.l2_voucher_id);
        buf[33..65].copy_from_slice(&self.commitment_c);
        buf[65..97].copy_from_slice(&self.trap_p);
        buf[97..129].copy_from_slice(&self.sigma_c);
        buf[129..161].copy_from_slice(&self.sigma_z_x);
        buf[161..193].copy_from_slice(&self.sigma_z_h);
        if let Some(pg) = self.privacy_guard_hash {
            buf[193..225].copy_from_slice(&pg);
        }
        buf[225..241].copy_from_slice(&self.encrypted_timestamp.to_le_bytes());
        buf[241..249].copy_from_slice(&self.created_at_ms.to_le_bytes());
        buf[249..257].copy_from_slice(&self.deletable_at_ms.unwrap_or(0).to_le_bytes());
        buf[257..321].copy_from_slice(&self.layer2_signature);
        Ok(buf)
    }

    /// Strictly decodes a 321-byte plaintext buffer and rejects unknown flag bits or zero padding errors.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, VoucherCoreError> {
        if buf.len() != HOP_PLAINTEXT_LEN {
            return Err(invalid_l2("hop plaintext length must be 321 bytes"));
        }
        let flags = buf[0];
        if (flags & !0x03) != 0 {
            return Err(invalid_l2("hop plaintext carries unknown flag bits"));
        }
        let is_genesis = (flags & 0x01) != 0;
        let has_privacy_guard = (flags & 0x02) != 0;

        let mut l2_voucher_id = [0u8; 32];
        l2_voucher_id.copy_from_slice(&buf[1..33]);

        let mut commitment_c = [0u8; 32];
        commitment_c.copy_from_slice(&buf[33..65]);
        let mut trap_p = [0u8; 32];
        trap_p.copy_from_slice(&buf[65..97]);
        let mut sigma_c = [0u8; 32];
        sigma_c.copy_from_slice(&buf[97..129]);
        let mut sigma_z_x = [0u8; 32];
        sigma_z_x.copy_from_slice(&buf[129..161]);
        let mut sigma_z_h = [0u8; 32];
        sigma_z_h.copy_from_slice(&buf[161..193]);

        let all_zero_proof = commitment_c == [0u8; 32]
            && trap_p == [0u8; 32]
            && sigma_c == [0u8; 32]
            && sigma_z_x == [0u8; 32]
            && sigma_z_h == [0u8; 32];
        let any_zero_proof = commitment_c == [0u8; 32]
            || trap_p == [0u8; 32]
            || sigma_c == [0u8; 32]
            || sigma_z_x == [0u8; 32]
            || sigma_z_h == [0u8; 32];
        if is_genesis && !all_zero_proof {
            return Err(invalid_l2(
                "genesis hop plaintext has non-zero SST V5 proof",
            ));
        }
        if !is_genesis && any_zero_proof {
            return Err(invalid_l2(
                "spend hop plaintext missing non-zero SST V5 proof components",
            ));
        }

        let mut pg_raw = [0u8; 32];
        pg_raw.copy_from_slice(&buf[193..225]);
        let privacy_guard_hash = if has_privacy_guard {
            if pg_raw == [0u8; 32] {
                return Err(invalid_l2(
                    "has_privacy_guard flag set with zero privacy_guard_hash",
                ));
            }
            Some(pg_raw)
        } else {
            if pg_raw != [0u8; 32] {
                return Err(invalid_l2(
                    "privacy_guard_hash non-zero when has_privacy_guard == 0",
                ));
            }
            None
        };

        let encrypted_timestamp = u128::from_le_bytes(
            buf[225..241]
                .try_into()
                .map_err(|_| invalid_l2("encrypted_timestamp slice"))?,
        );
        let created_at_ms = u64::from_le_bytes(
            buf[241..249]
                .try_into()
                .map_err(|_| invalid_l2("created_at_ms slice"))?,
        );
        let deletable_at_raw = u64::from_le_bytes(
            buf[249..257]
                .try_into()
                .map_err(|_| invalid_l2("deletable_at_ms slice"))?,
        );
        let deletable_at_ms = if deletable_at_raw == 0 {
            None
        } else {
            if !is_genesis {
                return Err(invalid_l2(
                    "non-genesis hop plaintext must not carry deletable_at_ms",
                ));
            }
            Some(deletable_at_raw)
        };
        let mut layer2_signature = [0u8; 64];
        layer2_signature.copy_from_slice(&buf[257..321]);

        Ok(Self {
            is_genesis,
            l2_voucher_id,
            commitment_c,
            trap_p,
            sigma_c,
            sigma_z_x,
            sigma_z_h,
            privacy_guard_hash,
            encrypted_timestamp,
            created_at_ms,
            deletable_at_ms,
            layer2_signature,
        })
    }
}

/// Evaluates whether an HTTP status code indicates a successful transport write response.
pub fn is_l2_success_http_status(status_code: u16) -> bool {
    matches!(status_code, 200 | 201)
}

/// Calculates the canonical 32-byte lowercase-hex `layer2_voucher_id` from a genesis `init` tx.
pub fn calculate_layer2_voucher_id(transaction: &Transaction) -> Result<String, VoucherCoreError> {
    if transaction.t_type != "init" {
        return Err(crate::Error::Wallet(
            crate::error::WalletError::OnlyInitTransactionsAllowed,
        ));
    }

    let t_id = crypto::decode_bs58_fixed::<32>(&transaction.t_id, "t_id")?;
    let sender_pub = match &transaction.sender_ephemeral_pub {
        Some(s) => crypto::decode_bs58_fixed::<32>(s, "sender_pub")?,
        None => {
            return Err(crate::Error::Validation(
                crate::error::ValidationError::InvalidTransaction(
                    "Missing sender_ephemeral_pub in init transaction".to_string(),
                ),
            ));
        }
    };
    let receiver_hash = transaction
        .receiver_ephemeral_pub_hash
        .as_deref()
        .map(|h| crypto::decode_bs58_fixed::<32>(h, "receiver_hash"))
        .transpose()?;

    let mut hasher = Sha256::new();
    hasher.update(t_id);
    hasher.update(sender_pub);
    if let Some(r) = receiver_hash {
        hasher.update(r);
    }
    if let Some(v) = &transaction.deletable_at {
        hasher.update(v.as_bytes());
    }

    Ok(hex::encode(hasher.finalize()))
}

/// Canonical commitment of a transaction's `privacy_guard` bound into the V5 payload digest.
pub fn privacy_guard_commitment(privacy_guard: Option<&str>) -> String {
    match privacy_guard {
        Some(guard) if !guard.is_empty() => crypto::get_hash(guard.as_bytes()),
        _ => String::new(),
    }
}

/// Inner canonical V5 digest for `HMC_TX_AUTH_V5` signatures across L1, Sync Locks, and Gossip.
#[allow(clippy::too_many_arguments)]
pub fn calculate_l2_payload_hash_raw(
    layer2_voucher_id: &str,
    challenge_ds_tag: &str,
    t_id_bytes: &[u8; 32],
    sender_pub_bytes: &[u8; 32],
    commitment_c_str: &str,
    trap_p_str: &str,
    sigma_c_str: &str,
    sigma_z_x_str: &str,
    sigma_z_h_str: &str,
    encrypted_timestamp: u128,
    created_at_ms: u64,
    deletable_at: Option<&str>,
    privacy_guard_commitment: &str,
) -> [u8; 32] {
    crypto::get_raw_hash_from_slices(&[
        HMC_TX_AUTH_V5_DOMAIN,
        layer2_voucher_id.as_bytes(),
        challenge_ds_tag.as_bytes(),
        t_id_bytes,
        sender_pub_bytes,
        commitment_c_str.as_bytes(),
        trap_p_str.as_bytes(),
        sigma_c_str.as_bytes(),
        sigma_z_x_str.as_bytes(),
        sigma_z_h_str.as_bytes(),
        &encrypted_timestamp.to_le_bytes(),
        &created_at_ms.to_le_bytes(),
        deletable_at.unwrap_or("").as_bytes(),
        privacy_guard_commitment.as_bytes(),
    ])
}

/// Derives the Base58 challenge/slot `ds_tag` core for an L1 transaction (`init.t_id` or `tx.trap_data.ds_tag`).
pub fn derive_challenge_tag(tx: &Transaction) -> Result<String, VoucherCoreError> {
    if tx.t_type == "init" {
        Ok(tx.t_id.clone())
    } else {
        match &tx.trap_data {
            Some(td) => Ok(td.ds_tag.clone()),
            None => Err(VoucherCoreError::MissingTrapData),
        }
    }
}

/// Decodes the 32-byte raw `ds_tag` bytes for slot/AEAD derivation from a transaction.
pub fn derive_challenge_tag_bytes(tx: &Transaction) -> Result<[u8; 32], VoucherCoreError> {
    let tag = derive_challenge_tag(tx)?;
    crypto::decode_bs58_fixed::<32>(&tag, "ds_tag")
}

/// Extracts `calculate_layer2_voucher_id` from a voucher's `init` transaction.
pub fn extract_layer2_voucher_id(voucher: &Voucher) -> Result<String, VoucherCoreError> {
    let init = voucher.transactions.first().ok_or(crate::Error::Wallet(
        crate::error::WalletError::MissingTransactions,
    ))?;
    calculate_layer2_voucher_id(init)
}

/// Extracts the 32-byte raw `l2_voucher_id` from a voucher's `init` transaction.
pub fn extract_layer2_voucher_id_bytes(voucher: &Voucher) -> Result<[u8; 32], VoucherCoreError> {
    let hex_id = extract_layer2_voucher_id(voucher)?;
    humoco_proto::types::decode_hex_fixed::<32>(&hex_id).map_err(invalid_l2)
}

/// Checks if a voucher can skip online spend locking (`N == 0` offline unspent genesis only).
pub fn can_skip_l2_spend_lock(voucher: &Voucher) -> bool {
    voucher.transactions.len() <= 1 && voucher.layer2_anchor.is_none()
}

/// Derives the unlinkable Ed25519 migration keypair (`creator_mig_sk` / `guarantor_mig_sk`)
/// for an anchor set using `HMAC-SHA256("HUMOCO_ANCHOR_MIG_SEED_V1:" || anchor_nonce)`.
pub fn derive_anchor_mig_signing_key(
    identity: &UserIdentity,
    anchor_nonce: &[u8],
) -> Result<SigningKey, VoucherCoreError> {
    let seed = derive_anchor_mig_seed(&identity.signing_key.to_bytes(), anchor_nonce)
        .map_err(invalid_l2)?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Signs the offline `depth == 0` root migration authorization (`HUMOCO_ROOT_MIG_AUTH_V1`).
pub fn sign_root_mig_auth(
    creator_mig_sk: &SigningKey,
    anchor_id: &[u8; 32],
    root_slot: &[u8; 32],
    genesis_pubkey: &[u8; 32],
) -> [u8; 64] {
    let digest = compute_root_mig_auth_digest(anchor_id, root_slot, genesis_pubkey);
    creator_mig_sk.sign(&digest).to_bytes()
}

/// Encrypts a 321-byte `HopPlaintextPayload` into the canonical 361-byte Pro-Hop AEAD blob (`SPEC.md` §6.4).
pub fn encrypt_hop_payload(
    anchor_id: &[u8; 32],
    ds_tag: &[u8; 32],
    slot: &[u8; 32],
    child_lock: &[u8; 32],
    sender_pubkey: &[u8; 32],
    plaintext: &HopPlaintextPayload,
) -> Result<[u8; HOP_ENCRYPTED_PAYLOAD_LEN], VoucherCoreError> {
    let expected_slot = derive_slot(anchor_id, ds_tag);
    if *slot != expected_slot {
        return Err(invalid_l2(
            "slot does not match derive_slot(anchor_id, ds_tag)",
        ));
    }
    let pt = plaintext.to_bytes()?;
    let key = derive_hop_aead_key(anchor_id, ds_tag, sender_pubkey);
    let nonce = derive_hop_aead_nonce(anchor_id, ds_tag, child_lock, &plaintext.layer2_signature);
    let aad = derive_hop_aead_aad(slot, child_lock, sender_pubkey);

    let cipher = XChaCha20Poly1305::new(&key.into());
    let ct = cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: &pt,
                aad: &aad,
            },
        )
        .map_err(|_| invalid_l2("hop AEAD encryption failed"))?;
    if ct.len() != HOP_PLAINTEXT_LEN + 16 {
        return Err(invalid_l2("unexpected hop AEAD ciphertext length"));
    }

    let mut out = [0u8; HOP_ENCRYPTED_PAYLOAD_LEN];
    out[..24].copy_from_slice(&nonce);
    out[24..].copy_from_slice(&ct);
    Ok(out)
}

/// Decrypts and verifies deterministic nonce binding on a 701-byte `LockEntry::encrypted_payload` (`SPEC.md` §6.4).
pub fn decrypt_hop_payload(
    anchor_id: &[u8; 32],
    ds_tag: &[u8; 32],
    entry: &LockEntry,
) -> Result<HopPlaintextPayload, VoucherCoreError> {
    if entry.slot != derive_slot(anchor_id, ds_tag) {
        return Err(invalid_l2(
            "LockEntry slot mismatch for anchor_id and ds_tag",
        ));
    }
    let key = derive_hop_aead_key(anchor_id, ds_tag, &entry.sender_pubkey);
    let aad = derive_hop_aead_aad(&entry.slot, &entry.child_lock, &entry.sender_pubkey);
    let nonce: [u8; 24] = entry.encrypted_payload[..24]
        .try_into()
        .map_err(|_| invalid_l2("AEAD nonce slice"))?;
    let ct = &entry.encrypted_payload[24..];

    let cipher = XChaCha20Poly1305::new(&key.into());
    let pt_bytes = cipher
        .decrypt(&nonce.into(), Payload { msg: ct, aad: &aad })
        .map_err(|_| invalid_l2("hop AEAD decryption or authentication failed"))?;
    let pt = HopPlaintextPayload::from_bytes(&pt_bytes)?;

    let expected_nonce =
        derive_hop_aead_nonce(anchor_id, ds_tag, &entry.child_lock, &pt.layer2_signature);
    if nonce != expected_nonce {
        return Err(invalid_l2(
            "hop AEAD nonce violates deterministic derivation invariant",
        ));
    }
    if pt.is_genesis != (entry.depth == 0) {
        return Err(invalid_l2(
            "hop plaintext is_genesis flag mismatches LockEntry depth",
        ));
    }
    Ok(pt)
}

/// Builds a canonical 701-byte `LockEntry` for hop `tx_index` inside an L2-anchored `Voucher`.
pub fn build_hop_lock_entry(
    voucher: &Voucher,
    tx_index: usize,
    outputs: &BTreeMap<String, CausalOutputProof>,
    root_mig_sig: Option<[u8; 64]>,
    pow_base_bits: u32,
) -> Result<LockEntry, VoucherCoreError> {
    let anchor_id = voucher
        .layer2_anchor
        .ok_or_else(|| invalid_l2("cannot build Sync Lock entry for offline N=0 voucher"))?;
    let tx = voucher
        .transactions
        .get(tx_index)
        .ok_or_else(|| invalid_l2("hop transaction index out of range"))?;

    let causal = outputs
        .get(&tx.t_id)
        .ok_or_else(|| invalid_l2(format!("missing CausalOutputProof for hop '{}'", tx.t_id)))?;
    crate::services::l2_causality::validate_output_proof(voucher, tx, causal)?;
    if causal.anchor_id != anchor_id {
        return Err(invalid_l2(
            "CausalOutputProof anchor_id mismatches voucher.layer2_anchor",
        ));
    }

    if causal.depth == 0 && root_mig_sig.is_none() {
        return Err(invalid_l2(
            "depth == 0 LockEntry requires creator root_mig_sig",
        ));
    }
    if causal.depth > 0 && root_mig_sig.is_some() {
        return Err(invalid_l2(
            "depth >= 1 LockEntry must not carry root_mig_sig",
        ));
    }

    let ds_tag = derive_challenge_tag_bytes(tx)?;
    let is_genesis = tx.t_type == "init";
    let l2_voucher_id = extract_layer2_voucher_id_bytes(voucher)?;

    let (commitment_c, trap_p, sigma_c, sigma_z_x, sigma_z_h) = match &tx.trap_data {
        Some(td) => (
            crypto::decode_bs58_fixed::<32>(&td.commitment_c, "commitment_c")?,
            crypto::decode_bs58_fixed::<32>(&td.trap_p, "trap_p")?,
            crypto::decode_bs58_fixed::<32>(&td.sigma_c, "sigma_c")?,
            crypto::decode_bs58_fixed::<32>(&td.sigma_z_x, "sigma_z_x")?,
            crypto::decode_bs58_fixed::<32>(&td.sigma_z_h, "sigma_z_h")?,
        ),
        None => ([0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32], [0u8; 32]),
    };

    let pg_commit = privacy_guard_commitment(tx.privacy_guard.as_deref());
    let privacy_guard_hash = if pg_commit.is_empty() {
        None
    } else {
        Some(crypto::decode_bs58_fixed::<32>(
            &pg_commit,
            "privacy_guard_hash",
        )?)
    };

    let encrypted_timestamp = crate::services::conflict_manager::encrypt_transaction_timestamp(tx)?;
    let created_at_ms = crate::services::utils::parse_timestamp_ms(&tx.t_time)?;
    let deletable_at_ms = if is_genesis {
        tx.deletable_at
            .as_deref()
            .map(crate::services::utils::parse_timestamp_ms)
            .transpose()?
    } else {
        None
    };

    let layer2_sig_str = tx.layer2_signature.as_deref().ok_or(crate::Error::Wallet(
        crate::error::WalletError::MissingLayer2Signature,
    ))?;
    let layer2_signature = crypto::decode_bs58_fixed::<64>(layer2_sig_str, "layer2_signature")?;

    let plaintext = HopPlaintextPayload {
        is_genesis,
        l2_voucher_id,
        commitment_c,
        trap_p,
        sigma_c,
        sigma_z_x,
        sigma_z_h,
        privacy_guard_hash,
        encrypted_timestamp,
        created_at_ms,
        deletable_at_ms,
        layer2_signature,
    };

    let encrypted_payload = encrypt_hop_payload(
        &anchor_id,
        &ds_tag,
        &causal.slot,
        &causal.child_lock,
        &causal.sender_pubkey,
        &plaintext,
    )?;

    let req_bits = required_lock_pow_bits(pow_base_bits, causal.depth);
    let pow_nonce = solve_lock_pow(
        &causal.slot,
        &causal.child_lock,
        causal.depth,
        req_bits,
        0,
        MAX_CLIENT_POW_ITERS,
    )
    .ok_or_else(|| invalid_l2("failed to solve LockEntry proof-of-work within bound"))?;

    let entry = LockEntry {
        slot: causal.slot,
        parent_slot: causal.parent_slot,
        output_branch: causal.output_branch,
        depth: causal.depth,
        child_lock: causal.child_lock,
        sender_pubkey: causal.sender_pubkey,
        receiver_pubkey_hash: causal.receiver_pubkey_hash,
        change_pubkey_hash: causal.change_pubkey_hash,
        causal_sig: causal.causal_sig,
        root_mig_sig,
        encrypted_payload,
        pow_nonce,
    };
    let _ = entry.to_wire_bytes().map_err(invalid_l2)?;
    Ok(entry)
}

/// Builds an ordered Leap-Lock batch for hops `first_unconfirmed_depth..k` (`SPEC.md` §6.6).
pub fn build_voucher_lock_batch(
    voucher: &Voucher,
    first_unconfirmed_depth: usize,
    outputs: &BTreeMap<String, CausalOutputProof>,
    root_mig_sig: Option<[u8; 64]>,
    pow_base_bits: u32,
) -> Result<Vec<LockEntry>, VoucherCoreError> {
    if voucher.transactions.is_empty() {
        return Err(crate::Error::Wallet(
            crate::error::WalletError::MissingTransactions,
        ));
    }
    if first_unconfirmed_depth >= voucher.transactions.len() {
        return Err(invalid_l2(
            "first_unconfirmed_depth exceeds transaction chain length",
        ));
    }
    let mut entries = Vec::with_capacity(voucher.transactions.len() - first_unconfirmed_depth);
    for idx in first_unconfirmed_depth..voucher.transactions.len() {
        let rms = if idx == 0 { root_mig_sig } else { None };
        entries.push(build_hop_lock_entry(
            voucher,
            idx,
            outputs,
            rms,
            pow_base_bits,
        )?);
    }
    Ok(entries)
}

/// Computes the starting unconfirmed hop index (`m`) given validated predecessor `QuorumCertificate`s.
pub fn first_unconfirmed_hop_index(
    voucher: &Voucher,
    manifest: &AnchorManifest,
    quorum_certificates: &[QuorumCertificate],
) -> Result<usize, VoucherCoreError> {
    let anchor_id = voucher
        .layer2_anchor
        .ok_or_else(|| invalid_l2("offline N=0 voucher has no anchor_id"))?;
    manifest.verify_anchor_id(&anchor_id).map_err(invalid_l2)?;

    let mut covered = 0usize;
    for tx in &voucher.transactions {
        let ds_tag = derive_challenge_tag_bytes(tx)?;
        let slot = derive_slot(&anchor_id, &ds_tag);
        let child = crypto::decode_bs58_fixed::<32>(&tx.t_id, "tx.t_id")?;
        let Some(qc) = quorum_certificates
            .iter()
            .find(|q| q.slot == slot && q.child_lock == child)
        else {
            break;
        };
        if qc.verify_for_manifest(manifest, &anchor_id).is_err() {
            break;
        }
        covered += 1;
    }
    Ok(covered)
}

/// Validates and merges distinct `FirstWrite` server receipts into `target` `QuorumCertificate`s
/// per `(slot, child_lock, manifest_revision)` up to `committee.members.len()`.
/// Promotes any group reaching `>= committee.threshold` into a verified `QuorumCertificate`
/// (capped at `max_certs`).
pub fn merge_quorum_certificates(
    target: &mut Vec<QuorumCertificate>,
    incoming_receipts: &[LockReceipt],
    manifest: &AnchorManifest,
    anchor_id: &[u8; 32],
    allowed_slots: Option<&std::collections::HashSet<[u8; 32]>>,
    max_certs: usize,
) -> Result<bool, VoucherCoreError> {
    manifest.verify_anchor_id(anchor_id).map_err(invalid_l2)?;
    let mut changed = false;

    let mut grouped: BTreeMap<([u8; 32], [u8; 32], u64), Vec<LockReceipt>> = BTreeMap::new();
    for r in incoming_receipts {
        if r.kind != LockReceiptKind::FirstWrite
            || r.write_seq == 0
            || r.manifest_revision == 0
            || r.recipient_nonce == [0u8; 32]
            || r.retain_until_quarter != manifest.retain_until_quarter
            || r.bucket != derive_bucket(anchor_id, &r.lock_pub)
        {
            continue;
        }
        if let Some(slots) = allowed_slots
            && !slots.contains(&r.slot)
        {
            continue;
        }
        grouped
            .entry((r.slot, r.child_lock, r.manifest_revision))
            .or_default()
            .push(r.clone());
    }

    for ((slot, child_lock, rev), rs) in grouped {
        let Ok(committee) = manifest.committee_for_revision(rev) else {
            continue;
        };
        let mut valid_rs: Vec<LockReceipt> = Vec::new();
        let mut seen_pubs = std::collections::HashSet::new();
        let mut expected_eh: Option<[u8; 32]> = None;
        let mut eh_ok = true;
        for r in rs {
            if !committee.contains(&r.lock_pub) || !r.verify_signature() {
                continue;
            }
            if !seen_pubs.insert(r.lock_pub) {
                continue;
            }
            match expected_eh {
                None => expected_eh = Some(r.entry_hash),
                Some(eh) if eh != r.entry_hash => {
                    eh_ok = false;
                    break;
                }
                _ => {}
            }
            valid_rs.push(r);
        }
        if !eh_ok || valid_rs.is_empty() {
            continue;
        }

        if let Some(existing_idx) = target
            .iter()
            .position(|qc| qc.slot == slot && qc.child_lock == child_lock)
        {
            let existing_rev = target[existing_idx].manifest_revision().unwrap_or(0);
            if rev == existing_rev {
                let existing_eh = target[existing_idx]
                    .receipts
                    .first()
                    .map(|r| r.entry_hash);
                if existing_eh == expected_eh {
                    let mut existing_pubs: std::collections::HashSet<LockPubKey> = target
                        [existing_idx]
                        .receipts
                        .iter()
                        .map(|r| r.lock_pub)
                        .collect();
                    for r in valid_rs {
                        if target[existing_idx].receipts.len() >= committee.members.len() {
                            break;
                        }
                        if existing_pubs.insert(r.lock_pub) {
                            target[existing_idx].receipts.push(r);
                            changed = true;
                        }
                    }
                }
            } else if rev > existing_rev && valid_rs.len() >= usize::from(committee.threshold) {
                let candidate = QuorumCertificate {
                    slot,
                    child_lock,
                    receipts: valid_rs,
                };
                if candidate
                    .verify_with_anchor_and_revision(
                        &committee,
                        anchor_id,
                        manifest.retain_until_quarter,
                        rev,
                    )
                    .is_ok()
                {
                    target[existing_idx] = candidate;
                    changed = true;
                }
            }
        } else if valid_rs.len() >= usize::from(committee.threshold) && target.len() < max_certs {
            let candidate = QuorumCertificate {
                slot,
                child_lock,
                receipts: valid_rs,
            };
            if candidate
                .verify_with_anchor_and_revision(
                    &committee,
                    anchor_id,
                    manifest.retain_until_quarter,
                    rev,
                )
                .is_ok()
            {
                target.push(candidate);
                changed = true;
            }
        }
    }

    Ok(changed)
}

/// Validates verified `QuorumCertificate`s against `manifest` and merges their `FirstWrite`
/// receipts cleanly into `target` (never dropping extra server receipts for an existing slot).
pub fn merge_existing_quorum_certificates(
    target: &mut Vec<QuorumCertificate>,
    incoming_qcs: &[QuorumCertificate],
    manifest: &AnchorManifest,
    anchor_id: &[u8; 32],
    allowed_slots: Option<&std::collections::HashSet<[u8; 32]>>,
    max_certs: usize,
) -> Result<bool, VoucherCoreError> {
    let mut receipts_to_merge: Vec<LockReceipt> = Vec::new();
    for qc in incoming_qcs {
        if let Some(slots) = allowed_slots
            && !slots.contains(&qc.slot)
        {
            continue;
        }
        if qc.verify_for_manifest(manifest, anchor_id).is_err() {
            continue;
        }
        receipts_to_merge.extend(qc.receipts.iter().cloned());
    }
    if receipts_to_merge.is_empty() {
        return Ok(false);
    }
    merge_quorum_certificates(
        target,
        &receipts_to_merge,
        manifest,
        anchor_id,
        allowed_slots,
        max_certs,
    )
}

/// Returns `true` iff `voucher`'s terminal transaction is a `redeem` addressed to the voucher
/// creator matching `recipient_user_id` (works for Public, Flexible, and Stealth/`anonymous`).
pub fn is_creator_redeem_for_recipient(voucher: &Voucher, recipient_user_id: &str) -> bool {
    voucher
        .transactions
        .last()
        .is_some_and(|tx| tx.t_type == "redeem")
        && voucher.is_to_creator(recipient_user_id)
}

/// Authoritative Layer-2 bucket retention cutoff in UTC milliseconds
/// (`bucket_purge_after_secs(manifest.retain_until_quarter) * 1000`), matching Sync Lock server
/// `410 retention_expired` windows. Falls back to `init.deletable_at` when no manifest exists.
pub fn l2_retention_deadline_ms(
    voucher: &Voucher,
    manifest: Option<&AnchorManifest>,
) -> Result<u64, VoucherCoreError> {
    if let Some(m) = manifest {
        let purge_secs =
            humoco_proto::bucket_purge_after_secs(m.retain_until_quarter).map_err(invalid_l2)?;
        return Ok(purge_secs.saturating_mul(1_000));
    }
    let init_del = voucher
        .transactions
        .first()
        .and_then(|t| t.deletable_at.as_deref())
        .ok_or_else(|| invalid_l2("init transaction missing deletable_at"))?;
    crate::services::utils::parse_timestamp_ms(init_del)
}

/// Computes the L2/checkout deadline in UTC milliseconds for `voucher` when received by
/// `recipient_user_id`: extends past `voucher.valid_until` strictly ONLY for L2-anchored
/// creator courtesy `redeem`s.
pub fn compute_l2_deadline_ms(
    voucher: &Voucher,
    recipient_user_id: &str,
    manifest: Option<&AnchorManifest>,
) -> Result<u64, VoucherCoreError> {
    let valid_until_ms = crate::services::utils::parse_timestamp_ms(&voucher.valid_until)?;
    if is_creator_redeem_for_recipient(voucher, recipient_user_id)
        && voucher.layer2_anchor.is_some()
        && manifest.is_some()
    {
        let retention_ms = l2_retention_deadline_ms(voucher, manifest)?;
        return Ok(valid_until_ms.max(retention_ms));
    }
    Ok(valid_until_ms)
}

/// Returns `true` when `now_ms` has reached or passed the authoritative L2 retention cutoff.
pub fn is_past_l2_retention_ms(
    voucher: &Voucher,
    manifest: Option<&AnchorManifest>,
    now_ms: u64,
) -> Result<bool, VoucherCoreError> {
    Ok(now_ms >= l2_retention_deadline_ms(voucher, manifest)?)
}

/// Maximum number of `LockEntry` items per single `POST /sync.php?lock` request (`SPEC.md` §6.6).
pub const MAX_SYNC_LOCK_ENTRIES_PER_REQUEST: usize = 64;

#[allow(clippy::too_many_arguments)]
fn build_server_batch_request_inner(
    anchor_id: &[u8; 32],
    manifest: &AnchorManifest,
    server: &ServerEntry,
    genesis_tickets: &[GenesisTicket],
    hex_entries: Vec<String>,
    recipient_nonce: &[u8; 32],
    known_head_receipt: Option<LockReceipt>,
    quorum_certificates: Vec<QuorumCertificate>,
) -> SyncLockBatchRequest {
    let bucket = derive_bucket(anchor_id, &server.lock_pub);
    let ticket = genesis_tickets
        .iter()
        .find(|t| t.lock_pub == server.lock_pub && t.anchor_id == *anchor_id)
        .cloned();
    SyncLockBatchRequest {
        anchor_id: *anchor_id,
        bucket,
        recipient_nonce: *recipient_nonce,
        entries: hex_entries,
        manifest: Some(manifest.clone()),
        genesis_ticket: ticket,
        known_head_receipt,
        quorum_certificates,
    }
}

/// Builds a single server's `SyncLockBatchRequest` payload for `1..=64` `LockEntry` records.
pub fn build_server_batch_request(
    anchor_id: &[u8; 32],
    manifest: &AnchorManifest,
    server: &ServerEntry,
    genesis_tickets: &[GenesisTicket],
    entries: &[LockEntry],
    recipient_nonce: &[u8; 32],
    known_head_receipt: Option<LockReceipt>,
) -> Result<SyncLockBatchRequest, VoucherCoreError> {
    build_server_batch_request_with_qcs(
        anchor_id,
        manifest,
        server,
        genesis_tickets,
        entries,
        recipient_nonce,
        known_head_receipt,
        Vec::new(),
    )
}

/// Builds a single server's `SyncLockBatchRequest` payload for `1..=64` `LockEntry` records
/// along with optional ancestor/conflict `QuorumCertificate`s for lagging-server self-healing.
#[allow(clippy::too_many_arguments)]
pub fn build_server_batch_request_with_qcs(
    anchor_id: &[u8; 32],
    manifest: &AnchorManifest,
    server: &ServerEntry,
    genesis_tickets: &[GenesisTicket],
    entries: &[LockEntry],
    recipient_nonce: &[u8; 32],
    known_head_receipt: Option<LockReceipt>,
    quorum_certificates: Vec<QuorumCertificate>,
) -> Result<SyncLockBatchRequest, VoucherCoreError> {
    if entries.is_empty() {
        return Err(invalid_l2("lock batch must contain at least one LockEntry"));
    }
    if entries.len() > MAX_SYNC_LOCK_ENTRIES_PER_REQUEST {
        return Err(invalid_l2(
            "lock batch exceeds MAX_SYNC_LOCK_ENTRIES_PER_REQUEST (64); chunk via build_chunked_committee_batch_requests",
        ));
    }
    manifest.verify_anchor_id(anchor_id).map_err(invalid_l2)?;
    if *recipient_nonce == [0u8; 32] {
        return Err(invalid_l2("recipient_nonce must be non-zero"));
    }
    let hex_entries: Vec<String> = entries
        .iter()
        .map(|e| e.to_wire_hex().map_err(invalid_l2))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(build_server_batch_request_inner(
        anchor_id,
        manifest,
        server,
        genesis_tickets,
        hex_entries,
        recipient_nonce,
        known_head_receipt,
        quorum_certificates,
    ))
}

/// Prepares per-server `SyncLockBatchRequest` payloads for all committee members in `manifest`.
pub fn build_committee_batch_requests(
    anchor_id: &[u8; 32],
    manifest: &AnchorManifest,
    genesis_tickets: &[GenesisTicket],
    entries: &[LockEntry],
    recipient_nonce: &[u8; 32],
    known_head_receipts: &HashMap<LockPubKey, LockReceipt>,
) -> Result<Vec<(ServerEntry, SyncLockBatchRequest)>, VoucherCoreError> {
    if entries.is_empty() {
        return Err(invalid_l2("lock batch must contain at least one LockEntry"));
    }
    if entries.len() > MAX_SYNC_LOCK_ENTRIES_PER_REQUEST {
        return Err(invalid_l2(
            "lock batch exceeds MAX_SYNC_LOCK_ENTRIES_PER_REQUEST (64); chunk via build_chunked_committee_batch_requests",
        ));
    }
    manifest.verify_anchor_id(anchor_id).map_err(invalid_l2)?;
    if *recipient_nonce == [0u8; 32] {
        return Err(invalid_l2("recipient_nonce must be non-zero"));
    }
    let hex_entries: Vec<String> = entries
        .iter()
        .map(|e| e.to_wire_hex().map_err(invalid_l2))
        .collect::<Result<Vec<_>, _>>()?;

    let mut out = Vec::with_capacity(manifest.servers.len());
    for server in &manifest.servers {
        let known_head = known_head_receipts.get(&server.lock_pub).cloned();
        let req = build_server_batch_request_inner(
            anchor_id,
            manifest,
            server,
            genesis_tickets,
            hex_entries.clone(),
            recipient_nonce,
            known_head,
            Vec::new(),
        );
        out.push((server.clone(), req));
    }
    Ok(out)
}

/// Splits arbitrarily deep offline chains (up to `MAX_PATH_DEPTH + 1 = 257`) into sequential
/// waves of `<= 64` entries per `POST /sync.php?lock` packet (`SPEC.md` §6.6).
pub fn build_chunked_committee_batch_requests(
    anchor_id: &[u8; 32],
    manifest: &AnchorManifest,
    genesis_tickets: &[GenesisTicket],
    entries: &[LockEntry],
    recipient_nonce: &[u8; 32],
    known_head_receipts: &HashMap<LockPubKey, LockReceipt>,
) -> Result<Vec<Vec<(ServerEntry, SyncLockBatchRequest)>>, VoucherCoreError> {
    if entries.is_empty() {
        return Err(invalid_l2("lock batch must contain at least one LockEntry"));
    }
    let mut waves = Vec::new();
    let empty_heads = HashMap::new();
    for (wave_idx, chunk) in entries
        .chunks(MAX_SYNC_LOCK_ENTRIES_PER_REQUEST)
        .enumerate()
    {
        let heads = if wave_idx == 0 {
            known_head_receipts
        } else {
            &empty_heads
        };
        waves.push(build_committee_batch_requests(
            anchor_id,
            manifest,
            genesis_tickets,
            chunk,
            recipient_nonce,
            heads,
        )?);
    }
    Ok(waves)
}

/// Strictly verifies a 701-byte `LockEntry` against `(anchor_id, ds_tag)`, PoW, `CausalOutputProof`,
/// optional `creator_mig_pub` (for `depth == 0`), Pro-Hop AEAD, parent Pedersen commitment hash
/// (`SHA3-256(pt.commitment_c)`), SST V5 Sigma proof, and inner V5 `layer2_signature`.
#[allow(clippy::too_many_arguments)]
pub fn verify_lock_entry_proof(
    lock_entry: &LockEntry,
    anchor_id: &[u8; 32],
    ds_tag: &[u8; 32],
    expected_voucher_id: &str,
    creator_mig_pub: Option<&[u8; 32]>,
    expected_sender_pub: Option<&[u8; 32]>,
    pow_base_bits: u32,
    genesis_deletable_at: Option<&str>,
    expected_commitment_hash: Option<&str>,
) -> Result<HopPlaintextPayload, VoucherCoreError> {
    let _ = lock_entry.to_wire_bytes().map_err(invalid_l2)?;

    if lock_entry.slot != derive_slot(anchor_id, ds_tag) {
        return Err(invalid_l2("LockEntry slot does not match derive_slot"));
    }

    if expected_commitment_hash.is_some() && lock_entry.depth == 0 {
        return Err(invalid_l2(
            "spend slot cannot be satisfied by a genesis (depth == 0) LockEntry",
        ));
    }

    let req_bits = required_lock_pow_bits(pow_base_bits, lock_entry.depth);
    if !humoco_proto::crypto::verify_lock_pow(
        &lock_entry.slot,
        &lock_entry.child_lock,
        lock_entry.depth,
        lock_entry.pow_nonce,
        req_bits,
    ) {
        return Err(invalid_l2("insufficient LockEntry proof-of-work"));
    }

    if !lock_entry.causal_proof(*anchor_id).verify() {
        return Err(VoucherCoreError::Validation(
            crate::error::ValidationError::InvalidL2Proof,
        ));
    }

    if lock_entry.depth == 0 {
        if lock_entry.child_lock != *ds_tag {
            return Err(invalid_l2(
                "depth == 0 LockEntry child_lock must match genesis init t_id",
            ));
        }
        let rms = lock_entry
            .root_mig_sig
            .ok_or_else(|| invalid_l2("depth == 0 LockEntry missing root_mig_sig"))?;
        if let Some(cmp) = creator_mig_pub {
            if !verify_root_mig_auth(
                anchor_id,
                &lock_entry.slot,
                &lock_entry.sender_pubkey,
                cmp,
                &rms,
            ) {
                return Err(invalid_l2("root_mig_sig invalid for creator_mig_pub"));
            }
        }
    }

    let pt = decrypt_hop_payload(anchor_id, ds_tag, lock_entry)?;
    if expected_commitment_hash.is_some() && pt.is_genesis {
        return Err(invalid_l2(
            "spend slot plaintext cannot carry is_genesis == true",
        ));
    }
    if hex::encode(pt.l2_voucher_id) != expected_voucher_id {
        return Err(VoucherCoreError::Validation(
            crate::error::ValidationError::VoucherIdMixup {
                found: hex::encode(pt.l2_voucher_id),
                expected: expected_voucher_id.to_string(),
            },
        ));
    }

    if let Some(expected_pk) = expected_sender_pub
        && lock_entry.sender_pubkey != *expected_pk
    {
        return Err(VoucherCoreError::Validation(
            crate::error::ValidationError::ForeignKeyProof {
                actual: bs58::encode(&lock_entry.sender_pubkey).into_string(),
                expected: bs58::encode(expected_pk).into_string(),
            },
        ));
    }

    let ephem_key =
        ed25519_dalek::VerifyingKey::from_bytes(&lock_entry.sender_pubkey).map_err(|_| {
            VoucherCoreError::Validation(
                crate::error::ValidationError::InvalidEphemeralKeyInLockEntry,
            )
        })?;
    let sig = ed25519_dalek::Signature::from_bytes(&pt.layer2_signature);

    let challenge_bs58 = bs58::encode(ds_tag).into_string();
    let child_t_id_bs58 = bs58::encode(&lock_entry.child_lock).into_string();
    let pg_bs58 = pt
        .privacy_guard_hash
        .map(|h| bs58::encode(h).into_string())
        .unwrap_or_default();

    let sig_valid = if pt.is_genesis {
        if let Some(del_str) = genesis_deletable_at {
            let payload_hash = calculate_l2_payload_hash_raw(
                TRAP_NONE_PLACEHOLDER,
                &child_t_id_bs58,
                &lock_entry.child_lock,
                &lock_entry.sender_pubkey,
                TRAP_NONE_PLACEHOLDER,
                TRAP_NONE_PLACEHOLDER,
                TRAP_NONE_PLACEHOLDER,
                TRAP_NONE_PLACEHOLDER,
                TRAP_NONE_PLACEHOLDER,
                pt.encrypted_timestamp,
                pt.created_at_ms,
                Some(del_str),
                &pg_bs58,
            );
            #[cfg(feature = "test-utils")]
            {
                crypto::verify_ed25519(&ephem_key, &payload_hash, &sig)
                    || crate::is_signature_bypass_active()
            }
            #[cfg(not(feature = "test-utils"))]
            {
                crypto::verify_ed25519(&ephem_key, &payload_hash, &sig)
            }
        } else {
            // Without exact ISO string representation at depth 0, causal_sig + root_mig_sig + AEAD hold.
            true
        }
    } else {
        // Review Addition #5: verify SHA3-256(pt.commitment_c) == parent.{receiver|change}_commitment_hash
        let exp_commit_hash = expected_commitment_hash.ok_or_else(|| {
            crate::error::ValidationError::CommitmentHashMismatch {
                t_id: child_t_id_bs58.clone(),
                reason: "Missing parent commitment hash anchor for non-genesis LockEntry"
                    .to_string(),
            }
        })?;
        let actual_commit_hash = crypto::get_hash(pt.commitment_c);
        if actual_commit_hash != exp_commit_hash {
            return Err(crate::error::ValidationError::CommitmentHashMismatch {
                t_id: child_t_id_bs58.clone(),
                reason: format!(
                    "L2 decrypted commitment_c hash mismatch: expected {}, got {}",
                    exp_commit_hash, actual_commit_hash
                ),
            }
            .into());
        }

        let commitment_c_bs58 = bs58::encode(pt.commitment_c).into_string();
        let trap_p_bs58 = bs58::encode(pt.trap_p).into_string();
        let sigma_c_bs58 = bs58::encode(pt.sigma_c).into_string();
        let sigma_z_x_bs58 = bs58::encode(pt.sigma_z_x).into_string();
        let sigma_z_h_bs58 = bs58::encode(pt.sigma_z_h).into_string();

        let l2_trap = crate::models::voucher::TrapData {
            ds_tag: challenge_bs58.clone(),
            commitment_c: commitment_c_bs58.clone(),
            trap_p: trap_p_bs58.clone(),
            sigma_c: sigma_c_bs58.clone(),
            sigma_z_x: sigma_z_x_bs58.clone(),
            sigma_z_h: sigma_z_h_bs58.clone(),
        };
        crate::services::trap_manager::verify_sst_v5_proof(
            &l2_trap,
            &lock_entry.sender_pubkey,
            &challenge_bs58,
            &child_t_id_bs58,
            &pg_bs58,
        )?;

        let payload_hash = calculate_l2_payload_hash_raw(
            expected_voucher_id,
            &challenge_bs58,
            &lock_entry.child_lock,
            &lock_entry.sender_pubkey,
            &commitment_c_bs58,
            &trap_p_bs58,
            &sigma_c_bs58,
            &sigma_z_x_bs58,
            &sigma_z_h_bs58,
            pt.encrypted_timestamp,
            pt.created_at_ms,
            None,
            &pg_bs58,
        );
        #[cfg(feature = "test-utils")]
        {
            crypto::verify_ed25519(&ephem_key, &payload_hash, &sig)
                || crate::is_signature_bypass_active()
        }
        #[cfg(not(feature = "test-utils"))]
        {
            crypto::verify_ed25519(&ephem_key, &payload_hash, &sig)
        }
    };

    if !sig_valid {
        return Err(VoucherCoreError::Validation(
            crate::error::ValidationError::InvalidL2Proof,
        ));
    }

    Ok(pt)
}

/// Resolves `(expected_output_branch, expected_commitment_hash)` from a parent transaction and
/// the spending input's canonical 32-byte ephemeral public key `E`.
pub(crate) fn resolve_parent_output_branch_and_commitment<'a>(
    parent: &'a Transaction,
    sender_pub_32: &[u8; 32],
) -> Result<(u8, Option<&'a str>), VoucherCoreError> {
    let sender_pub_hash = crypto::get_hash(sender_pub_32);
    if parent.receiver_ephemeral_pub_hash.as_deref() == Some(sender_pub_hash.as_str()) {
        Ok((0u8, parent.receiver_commitment_hash.as_deref()))
    } else if parent.change_ephemeral_pub_hash.as_deref() == Some(sender_pub_hash.as_str()) {
        Ok((1u8, parent.change_commitment_hash.as_deref()))
    } else {
        Err(invalid_l2(
            "sender_ephemeral_pub does not match parent output anchors",
        ))
    }
}

/// Verifies a `ConflictSeen` competing 701-byte `LockEntry` and extracts a full SST V5
/// `TransactionFingerprint` for autonomous offender identification (`ProofOfDoubleSpend`).
pub fn verify_competing_entry_and_build_fingerprint(
    anchor_id: &[u8; 32],
    ds_tag: &[u8; 32],
    conflicting_entry: &LockEntry,
    local_voucher: &Voucher,
    creator_mig_pub: Option<&[u8; 32]>,
    pow_base_bits: u32,
) -> Result<TransactionFingerprint, VoucherCoreError> {
    let expected_voucher_id = extract_layer2_voucher_id(local_voucher)?;
    let (hop_idx, matching_hop) = local_voucher
        .transactions
        .iter()
        .enumerate()
        .find(|(_, hop_tx)| derive_challenge_tag_bytes(hop_tx).ok().as_ref() == Some(ds_tag))
        .ok_or_else(|| invalid_l2("competing ds_tag does not match any hop in local voucher"))?;
    let expected_depth =
        u32::try_from(hop_idx).map_err(|_| invalid_l2("hop index overflows u32"))?;
    if conflicting_entry.depth != expected_depth {
        return Err(invalid_l2(
            "competing LockEntry depth mismatches local voucher hop index",
        ));
    }
    let matching_hop_t_id =
        crypto::decode_bs58_fixed::<32>(&matching_hop.t_id, "matching_hop.t_id")?;
    if conflicting_entry.child_lock == matching_hop_t_id {
        return Err(invalid_l2(
            "competing LockEntry child_lock matches local transaction id",
        ));
    }
    let expected_sender_pub_str = matching_hop
        .sender_ephemeral_pub
        .as_deref()
        .ok_or_else(|| invalid_l2("matching hop missing sender_ephemeral_pub"))?;
    let expected_sender_pub =
        crypto::decode_bs58_fixed::<32>(expected_sender_pub_str, "sender_ephemeral_pub")?;
    let genesis_del = local_voucher
        .transactions
        .first()
        .and_then(|t| t.deletable_at.as_deref());
    let expected_commitment_hash = if hop_idx == 0 {
        None
    } else {
        let parent = local_voucher
            .transactions
            .get(hop_idx - 1)
            .ok_or_else(|| invalid_l2("missing parent transaction for competing hop"))?;
        let (expected_branch, commit_opt) =
            resolve_parent_output_branch_and_commitment(parent, &expected_sender_pub)?;
        if conflicting_entry.output_branch != expected_branch {
            return Err(invalid_l2(
                "competing LockEntry output_branch mismatches spent parent output",
            ));
        }
        commit_opt
    };

    let pt = verify_lock_entry_proof(
        conflicting_entry,
        anchor_id,
        ds_tag,
        &expected_voucher_id,
        creator_mig_pub,
        Some(&expected_sender_pub),
        pow_base_bits,
        genesis_del,
        expected_commitment_hash,
    )?;

    let (commitment_c, trap_p, sigma_c, sigma_z_x, sigma_z_h) = if pt.is_genesis {
        (
            TRAP_NONE_PLACEHOLDER.to_string(),
            TRAP_NONE_PLACEHOLDER.to_string(),
            TRAP_NONE_PLACEHOLDER.to_string(),
            TRAP_NONE_PLACEHOLDER.to_string(),
            TRAP_NONE_PLACEHOLDER.to_string(),
        )
    } else {
        (
            bs58::encode(pt.commitment_c).into_string(),
            bs58::encode(pt.trap_p).into_string(),
            bs58::encode(pt.sigma_c).into_string(),
            bs58::encode(pt.sigma_z_x).into_string(),
            bs58::encode(pt.sigma_z_h).into_string(),
        )
    };
    let deletable_at = if pt.is_genesis
        && let Some(del_str) = genesis_del
    {
        del_str.to_string()
    } else if let Some(ms) = pt.deletable_at_ms {
        i64::try_from(ms)
            .ok()
            .and_then(chrono::DateTime::<chrono::Utc>::from_timestamp_millis)
            .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
            .unwrap_or_else(|| local_voucher.valid_until.clone())
    } else {
        local_voucher.valid_until.clone()
    };

    Ok(TransactionFingerprint {
        ds_tag: bs58::encode(ds_tag).into_string(),
        t_id: bs58::encode(conflicting_entry.child_lock).into_string(),
        encrypted_timestamp: pt.encrypted_timestamp,
        layer2_signature: bs58::encode(pt.layer2_signature).into_string(),
        sender_ephemeral_pub: bs58::encode(conflicting_entry.sender_pubkey).into_string(),
        deletable_at,
        commitment_c,
        trap_p,
        sigma_c,
        sigma_z_x,
        sigma_z_h,
        layer2_voucher_id: if pt.is_genesis {
            TRAP_NONE_PLACEHOLDER.to_string()
        } else {
            expected_voucher_id
        },
        privacy_guard_hash: pt
            .privacy_guard_hash
            .map(|h| bs58::encode(h).into_string())
            .unwrap_or_default(),
        created_at_ms: pt.created_at_ms,
    })
}

/// Enforces Concept §5.3 / §7.4 (`LÜCKE-03`):
/// `NominatedBy::Creator` servers are NEVER automatically trusted at foreign merchants
/// (`merchant_id != creator_id`) via creator contact-cards alone; they count as trusted ONLY
/// if explicitly pinned in `independently_pinned_creator_keys`.
pub fn is_server_trusted_for_checkout(
    server: &ServerEntry,
    voucher_creator_id: Option<&str>,
    merchant_id: &str,
    base_trusted_keys: &[LockPubKey],
    independently_pinned_creator_keys: &[LockPubKey],
) -> bool {
    match server.nominated_by {
        NominatedBy::Creator if voucher_creator_id != Some(merchant_id) => {
            independently_pinned_creator_keys.contains(&server.lock_pub)
        }
        _ => base_trusted_keys.contains(&server.lock_pub),
    }
}

/// Filters caller-supplied trusted server keys according to the manifest's `nominated_by` roles
/// and `LÜCKE-03` stranger-merchant isolation.
pub fn effective_trusted_servers_for_voucher(
    voucher: &Voucher,
    manifest: &AnchorManifest,
    merchant_id: &str,
    base_trusted_keys: &[LockPubKey],
    independently_pinned_creator_keys: &[LockPubKey],
) -> Vec<LockPubKey> {
    let creator_id = voucher.creator_profile.id.as_deref();
    manifest
        .servers
        .iter()
        .filter(|s| {
            is_server_trusted_for_checkout(
                s,
                creator_id,
                merchant_id,
                base_trusted_keys,
                independently_pinned_creator_keys,
            )
        })
        .map(|s| s.lock_pub)
        .collect()
}

/// Scans `receipts` for two validly signed `FirstWrite` claims by the same `lock_pub` on the
/// same `slot` committing distinct `(child_lock, entry_hash)` values.
pub fn detect_equivocation(receipts: &[LockReceipt]) -> Option<EquivocationProof> {
    for i in 0..receipts.len() {
        let a = &receipts[i];
        if a.kind != LockReceiptKind::FirstWrite || !a.verify_signature() {
            continue;
        }
        for b in &receipts[i + 1..] {
            if b.kind != LockReceiptKind::FirstWrite
                || b.lock_pub != a.lock_pub
                || b.slot != a.slot
                || (b.child_lock == a.child_lock && b.entry_hash == a.entry_hash)
            {
                continue;
            }
            let proof = EquivocationProof {
                receipt_a: a.clone(),
                receipt_b: b.clone(),
            };
            if proof.verify().is_ok() {
                return Some(proof);
            }
        }
    }
    None
}

/// Evaluates Sync Lock checkout verdict strictly using Concept §5.3 Green-Rule + §6.6 `retention_covers`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_bundle_checkout(
    voucher: &Voucher,
    manifest: &AnchorManifest,
    target_slot: &[u8; 32],
    target_child_lock: &[u8; 32],
    expected_recipient_nonce: &[u8; 32],
    receipts: &[LockReceipt],
    merchant_id: &str,
    base_trusted_keys: &[LockPubKey],
    independently_pinned_creator_keys: &[LockPubKey],
) -> L2ProcessingOutcome {
    let Some(anchor_id) = voucher.layer2_anchor else {
        return L2ProcessingOutcome::OfflineOnly;
    };
    if let Err(err) = manifest.verify_anchor_id(&anchor_id) {
        return L2ProcessingOutcome::Quarantined {
            reason: format!("invalid AnchorManifest: {err}"),
        };
    }
    let Ok(committee) = manifest.committee() else {
        return L2ProcessingOutcome::Quarantined {
            reason: "invalid AnchorManifest committee".to_string(),
        };
    };
    let Some(init_del_str) = voucher
        .transactions
        .first()
        .and_then(|t| t.deletable_at.as_deref())
    else {
        return L2ProcessingOutcome::Quarantined {
            reason: "init transaction missing deletable_at".to_string(),
        };
    };
    let Ok(init_del_ms) = crate::services::utils::parse_timestamp_ms(init_del_str) else {
        return L2ProcessingOutcome::Quarantined {
            reason: "invalid init.deletable_at timestamp".to_string(),
        };
    };
    if !retention_covers(init_del_ms, manifest.retain_until_quarter) {
        return L2ProcessingOutcome::Quarantined {
            reason: "manifest retain_until_quarter does not cover init.deletable_at".to_string(),
        };
    }

    if *expected_recipient_nonce == [0u8; 32] {
        return L2ProcessingOutcome::Yellow {
            reason: "missing non-zero recipient_nonce".to_string(),
        };
    }

    let mut hop_expected_child: std::collections::HashMap<[u8; 32], [u8; 32]> =
        std::collections::HashMap::with_capacity(voucher.transactions.len());
    for tx in &voucher.transactions {
        let Ok(ds_tag) = derive_challenge_tag_bytes(tx) else {
            return L2ProcessingOutcome::Quarantined {
                reason: "failed to derive challenge ds_tag for voucher hop".to_string(),
            };
        };
        let Ok(child_lock) = crypto::decode_bs58_fixed::<32>(&tx.t_id, "tx.t_id") else {
            return L2ProcessingOutcome::Quarantined {
                reason: "invalid tx.t_id in voucher chain".to_string(),
            };
        };
        hop_expected_child.insert(derive_slot(&anchor_id, &ds_tag), child_lock);
    }
    if let Some(existing_child) = hop_expected_child.insert(*target_slot, *target_child_lock)
        && existing_child != *target_child_lock
    {
        return L2ProcessingOutcome::Quarantined {
            reason: "target_child_lock mismatches voucher transaction t_id".to_string(),
        };
    }

    let voucher_committee_receipts: Vec<LockReceipt> = receipts
        .iter()
        .filter(|r| {
            committee.contains(&r.lock_pub)
                && hop_expected_child.contains_key(&r.slot)
                && r.bucket == derive_bucket(&anchor_id, &r.lock_pub)
                && r.write_seq > 0
                && r.manifest_revision == manifest.revision
                && r.verify_signature()
        })
        .cloned()
        .collect();

    if detect_equivocation(&voucher_committee_receipts).is_some() {
        return L2ProcessingOutcome::Quarantined {
            reason: "server equivocation detected during checkout".to_string(),
        };
    }

    for r in &voucher_committee_receipts {
        if r.kind == LockReceiptKind::ConflictSeen
            || hop_expected_child.get(&r.slot) != Some(&r.child_lock)
            || r.retain_until_quarter != manifest.retain_until_quarter
            || !retention_covers(init_del_ms, r.retain_until_quarter)
        {
            return L2ProcessingOutcome::Quarantined {
                reason: "ConflictSeen, equivocation, wrong child_lock, or retention violation"
                    .to_string(),
            };
        }
    }

    let bound_receipts: Vec<LockReceipt> = voucher_committee_receipts
        .iter()
        .filter(|r| r.slot == *target_slot && r.recipient_nonce == *expected_recipient_nonce)
        .cloned()
        .collect();

    let trusted = effective_trusted_servers_for_voucher(
        voucher,
        manifest,
        merchant_id,
        base_trusted_keys,
        independently_pinned_creator_keys,
    );

    let verdict = evaluate_checkout_with_policy(
        &committee,
        &anchor_id,
        target_slot,
        target_child_lock,
        init_del_ms,
        manifest.retain_until_quarter,
        manifest.revision,
        &bound_receipts,
        &trusted,
    );

    match verdict {
        CheckoutVerdict::Red => L2ProcessingOutcome::Quarantined {
            reason: "ConflictSeen, equivocation, wrong child_lock, or retention violation"
                .to_string(),
        },
        CheckoutVerdict::Yellow => L2ProcessingOutcome::Yellow {
            reason: format!(
                "Quorum ({}/{}) or trusted server requirement ({}) not met",
                committee.threshold,
                committee.members.len(),
                committee.needed_trusted()
            ),
        },
        CheckoutVerdict::Green => {
            let mut valid_receipts: Vec<LockReceipt> = Vec::new();
            let mut seen = std::collections::HashSet::new();
            for r in &bound_receipts {
                if r.kind == LockReceiptKind::FirstWrite
                    && r.slot == *target_slot
                    && r.child_lock == *target_child_lock
                    && committee.contains(&r.lock_pub)
                    && r.verify_signature()
                    && seen.insert(r.lock_pub)
                {
                    valid_receipts.push(r.clone());
                }
            }
            let qc = QuorumCertificate {
                slot: *target_slot,
                child_lock: *target_child_lock,
                receipts: valid_receipts,
            };
            if let Err(err) = qc.verify_with_anchor_and_revision(
                &committee,
                &anchor_id,
                manifest.retain_until_quarter,
                manifest.revision,
            ) {
                return L2ProcessingOutcome::Quarantined {
                    reason: format!("QuorumCertificate verification failed: {err}"),
                };
            }
            let mut qcs = vec![qc];
            let ancestor_receipts: Vec<LockReceipt> = voucher_committee_receipts
                .into_iter()
                .filter(|r| r.slot != *target_slot)
                .collect();
            let _ = merge_quorum_certificates(
                &mut qcs,
                &ancestor_receipts,
                manifest,
                &anchor_id,
                None,
                crate::services::bundle_processor::MAX_QUORUM_CERTIFICATES_PER_VOUCHER,
            );
            L2ProcessingOutcome::Confirmed {
                quorum_certificates: qcs,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ValidationError;
    use crate::models::profile::PublicProfile;
    use crate::models::voucher::{NewVoucherData, ValueDefinition};
    use crate::test_utils::ACTORS;
    use humoco_proto::{AnchorAuthority, encode_quarter, quarter_of_timestamp_ms};

    fn sample_manifest_with_keys(
        creator_sk: &SigningKey,
        g_sk: &SigningKey,
        server_sks: &[(SigningKey, NominatedBy)],
        threshold: u8,
        retain_q: u16,
    ) -> AnchorManifest {
        AnchorManifest {
            revision: 1,
            threshold,
            servers: server_sks
                .iter()
                .enumerate()
                .map(|(i, (sk, role))| {
                    crate::test_utils::signed_server_entry(
                        format!("https://s{i}.example/sync.php"),
                        format!("https://s{i}.example/locks"),
                        sk,
                        sk.verifying_key().to_bytes(),
                        *role,
                    )
                })
                .collect(),
            successors: vec![],
            authority: AnchorAuthority {
                creator_mig_pub: creator_sk.verifying_key().to_bytes(),
                cosigner_mig_pubs: vec![g_sk.verifying_key().to_bytes()],
            },
            migration_chain: vec![],
            issued_at_ms: 1_760_000_000_000,
            retain_until_quarter: retain_q,
        }
    }

    fn sign_receipt(
        sk: &SigningKey,
        kind: LockReceiptKind,
        anchor_id: &[u8; 32],
        slot_lock_hash: ([u8; 32], [u8; 32], [u8; 32]),
        retain_q: u16,
        recipient_nonce: [u8; 32],
    ) -> LockReceipt {
        let (slot, child_lock, entry_hash) = slot_lock_hash;
        let lock_pub = sk.verifying_key().to_bytes();
        let mut r = LockReceipt {
            kind,
            lock_pub,
            bucket: derive_bucket(anchor_id, &lock_pub),
            slot,
            child_lock,
            entry_hash,
            retain_until_quarter: retain_q,
            manifest_revision: 1,
            write_seq: 1,
            bucket_head: [0x22; 32],
            recipient_nonce,
            sig: [0; 64],
        };
        r.sig = sk.sign(&r.digest()).to_bytes();
        r
    }

    #[test]
    fn test_hop_aead_roundtrip_and_tamper_rejected() {
        let anchor_id = [0x11; 32];
        let ds_tag = [0x22; 32];
        let slot = derive_slot(&anchor_id, &ds_tag);
        let child_lock = [0x33; 32];
        let sender_pub = [0x44; 32];

        let pt = HopPlaintextPayload {
            is_genesis: false,
            l2_voucher_id: [0x55; 32],
            commitment_c: [0x66; 32],
            trap_p: [0x77; 32],
            sigma_c: [0x78; 32],
            sigma_z_x: [0x79; 32],
            sigma_z_h: [0x7A; 32],
            privacy_guard_hash: Some([0x88; 32]),
            encrypted_timestamp: 123_456_789,
            created_at_ms: 1_760_000_000_000,
            deletable_at_ms: None,
            layer2_signature: [0x99; 64],
        };

        let blob = encrypt_hop_payload(&anchor_id, &ds_tag, &slot, &child_lock, &sender_pub, &pt)
            .expect("AEAD encrypt must succeed");
        let entry = LockEntry {
            slot,
            parent_slot: [0xAA; 32],
            output_branch: 0,
            depth: 1,
            child_lock,
            sender_pubkey: sender_pub,
            receiver_pubkey_hash: [0xBB; 32],
            change_pubkey_hash: None,
            causal_sig: [0xCC; 64],
            root_mig_sig: None,
            encrypted_payload: blob,
            pow_nonce: 0,
        };
        let dec = decrypt_hop_payload(&anchor_id, &ds_tag, &entry).expect("AEAD decrypt must pass");
        assert_eq!(dec, pt);

        // Invariant: ciphertext bit-flips and AAD (`child_lock`) tampering must fail AEAD authentication.
        let mut tampered = entry.clone();
        tampered.encrypted_payload[30] ^= 0x01;
        assert!(matches!(
            decrypt_hop_payload(&anchor_id, &ds_tag, &tampered),
            Err(VoucherCoreError::Validation(
                crate::error::ValidationError::SecurityViolation(ref msg)
            )) if msg.contains("hop AEAD decryption or authentication failed")
        ));

        // Deterministic nonce check: mutating child_lock in AAD or using wrong slot fails.
        let mut wrong_child = entry.clone();
        wrong_child.child_lock[0] ^= 0xFF;
        assert!(matches!(
            decrypt_hop_payload(&anchor_id, &ds_tag, &wrong_child),
            Err(VoucherCoreError::Validation(
                crate::error::ValidationError::SecurityViolation(ref msg)
            )) if msg.contains("hop AEAD decryption or authentication failed")
        ));
    }

    #[test]
    fn test_evaluate_bundle_checkout_retention_and_lucke03_creator_isolation() {
        let creator_mig_sk = SigningKey::from_bytes(&[10; 32]);
        let g_mig_sk = SigningKey::from_bytes(&[11; 32]);
        let s1 = SigningKey::from_bytes(&[1; 32]);
        let s2 = SigningKey::from_bytes(&[2; 32]);
        let s3 = SigningKey::from_bytes(&[3; 32]);

        let retain_q = encode_quarter(2035, 4).unwrap();
        let manifest = sample_manifest_with_keys(
            &creator_mig_sk,
            &g_mig_sk,
            &[
                (s1.clone(), NominatedBy::Creator),
                (s2.clone(), NominatedBy::Cosigner(0)),
                (s3.clone(), NominatedBy::Cosigner(0)),
            ],
            2,
            retain_q,
        );
        let anchor_id = manifest.rev1_anchor_id().unwrap();

        let (std_def, std_hash) = (*crate::test_utils::REGULAR_TEST_STANDARD).clone();
        let voucher = Voucher::create_with_key(
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(ACTORS.alice.identity.user_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "50.00".to_string(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".to_string()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            &std_def,
            &std_hash,
            &ACTORS.alice.identity.signing_key,
        )
        .unwrap();

        let init = &voucher.transactions[0];
        let del_ms =
            crate::services::utils::parse_timestamp_ms(init.deletable_at.as_deref().unwrap())
                .unwrap();
        assert!(quarter_of_timestamp_ms(del_ms).unwrap() <= retain_q);

        let slot = derive_slot(
            &anchor_id,
            &crypto::decode_bs58_fixed::<32>(&init.t_id, "id").unwrap(),
        );
        let child_lock = crypto::decode_bs58_fixed::<32>(&init.t_id, "id").unwrap();
        let nonce = [0x42; 32];
        let eh = [0x77; 32];

        // s1 (Creator-nominated) + s2 (Guarantor-nominated):
        // Under LÜCKE-03, foreign merchant (Bob) trusting s1+s2 via contact cards does NOT auto-trust s1!
        // With only s2 trusted (1 < needed_trusted = 2 for 2/3), checkout MUST yield Yellow!
        let r1 = sign_receipt(
            &s1,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            (slot, child_lock, eh),
            retain_q,
            nonce,
        );
        let r2 = sign_receipt(
            &s2,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            (slot, child_lock, eh),
            retain_q,
            nonce,
        );
        let r3 = sign_receipt(
            &s3,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            (slot, child_lock, eh),
            retain_q,
            nonce,
        );

        let base_trusted = vec![
            s1.verifying_key().to_bytes(),
            s2.verifying_key().to_bytes(),
            s3.verifying_key().to_bytes(),
        ];
        let out_yellow = evaluate_bundle_checkout(
            &voucher,
            &manifest,
            &slot,
            &child_lock,
            &nonce,
            &[r1.clone(), r2.clone()],
            &ACTORS.bob.identity.user_id,
            &base_trusted,
            &[],
        );
        assert!(matches!(out_yellow, L2ProcessingOutcome::Yellow { .. }));

        // Independently pinning s1 OR receiving s2+s3 (both Guarantor) yields Green!
        let out_green = evaluate_bundle_checkout(
            &voucher,
            &manifest,
            &slot,
            &child_lock,
            &nonce,
            &[r2, r3],
            &ACTORS.bob.identity.user_id,
            &base_trusted,
            &[],
        );
        assert!(matches!(out_green, L2ProcessingOutcome::Confirmed { .. }));
    }

    #[test]
    fn test_detect_equivocation_extracts_proof() {
        let sk = SigningKey::from_bytes(&[9; 32]);
        let anchor_id = [0x01; 32];
        let slot = [0x02; 32];
        let r_a = sign_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            (slot, [0xAA; 32], [0x10; 32]),
            8159,
            [0x31; 32],
        );
        let r_b = sign_receipt(
            &sk,
            LockReceiptKind::FirstWrite,
            &anchor_id,
            (slot, [0xBB; 32], [0x20; 32]),
            8159,
            [0x32; 32],
        );
        let proof = detect_equivocation(&[r_a, r_b]).expect("must detect equivocation");
        assert_eq!(proof.verify().unwrap(), sk.verifying_key().to_bytes());
    }

    #[test]
    fn test_hop_plaintext_payload_genesis_partial_proof_rejected() {
        let base_genesis = HopPlaintextPayload {
            is_genesis: true,
            l2_voucher_id: [0x11; 32],
            commitment_c: [0u8; 32],
            trap_p: [0u8; 32],
            sigma_c: [0u8; 32],
            sigma_z_x: [0u8; 32],
            sigma_z_h: [0u8; 32],
            privacy_guard_hash: None,
            encrypted_timestamp: 42,
            created_at_ms: 1_700_000_000_000,
            deletable_at_ms: Some(1_800_000_000_000),
            layer2_signature: [0x55; 64],
        };
        let encoded_ok = base_genesis.to_bytes().expect("all-zero genesis passes");
        assert_eq!(
            HopPlaintextPayload::from_bytes(&encoded_ok)
                .expect("decode ok")
                .l2_voucher_id,
            [0x11; 32]
        );

        // Set exactly one field non-zero (and also test 1 zero + 4 non-zero) across all 5 proof slots.
        for idx in 0..5 {
            let mut single_nonzero = base_genesis.clone();
            match idx {
                0 => single_nonzero.commitment_c = [1u8; 32],
                1 => single_nonzero.trap_p = [1u8; 32],
                2 => single_nonzero.sigma_c = [1u8; 32],
                3 => single_nonzero.sigma_z_x = [1u8; 32],
                _ => single_nonzero.sigma_z_h = [1u8; 32],
            }
            assert!(matches!(
                single_nonzero.to_bytes(),
                Err(VoucherCoreError::Validation(
                    ValidationError::SecurityViolation(_)
                ))
            ));

            let mut raw = encoded_ok;
            let offset = 33 + idx * 32;
            raw[offset..offset + 32].fill(1u8);
            assert!(matches!(
                HopPlaintextPayload::from_bytes(&raw),
                Err(VoucherCoreError::Validation(
                    ValidationError::SecurityViolation(_)
                ))
            ));
        }
    }

    #[test]
    fn test_hop_plaintext_payload_spend_partial_zero_proof_rejected() {
        let base_spend = HopPlaintextPayload {
            is_genesis: false,
            l2_voucher_id: [0x22; 32],
            commitment_c: [1u8; 32],
            trap_p: [2u8; 32],
            sigma_c: [3u8; 32],
            sigma_z_x: [4u8; 32],
            sigma_z_h: [5u8; 32],
            privacy_guard_hash: Some([9u8; 32]),
            encrypted_timestamp: 99,
            created_at_ms: 1_700_000_000_000,
            deletable_at_ms: None,
            layer2_signature: [0x66; 64],
        };
        let encoded_ok = base_spend.to_bytes().expect("all-nonzero spend passes");
        assert_eq!(
            HopPlaintextPayload::from_bytes(&encoded_ok)
                .expect("decode ok")
                .privacy_guard_hash,
            Some([9u8; 32])
        );

        for idx in 0..5 {
            let mut single_zero = base_spend.clone();
            match idx {
                0 => single_zero.commitment_c = [0u8; 32],
                1 => single_zero.trap_p = [0u8; 32],
                2 => single_zero.sigma_c = [0u8; 32],
                3 => single_zero.sigma_z_x = [0u8; 32],
                _ => single_zero.sigma_z_h = [0u8; 32],
            }
            assert!(matches!(
                single_zero.to_bytes(),
                Err(VoucherCoreError::Validation(
                    ValidationError::SecurityViolation(_)
                ))
            ));

            let mut raw = encoded_ok;
            let offset = 33 + idx * 32;
            raw[offset..offset + 32].fill(0u8);
            assert!(matches!(
                HopPlaintextPayload::from_bytes(&raw),
                Err(VoucherCoreError::Validation(
                    ValidationError::SecurityViolation(_)
                ))
            ));
        }
    }

    #[test]
    fn test_calculate_l2_payload_hash_raw_kat_and_field_sensitivity() {
        use sha3::{Digest, Sha3_256};

        let digest = calculate_l2_payload_hash_raw(
            "vid-01",
            "ds-02",
            &[0x11u8; 32],
            &[0x22u8; 32],
            "c-03",
            "p-04",
            "sc-05",
            "zx-06",
            "zh-07",
            123_456_789,
            1_700_000_000_000,
            Some("2099-01-01T00:00:00Z"),
            "pg-08",
        );

        let ts_bytes = 123_456_789u128.to_le_bytes();
        let ms_bytes = 1_700_000_000_000u64.to_le_bytes();
        let slices: &[&[u8]] = &[
            b"HMC_TX_AUTH_V5",
            b"vid-01",
            b"ds-02",
            &[0x11u8; 32],
            &[0x22u8; 32],
            b"c-03",
            b"p-04",
            b"sc-05",
            b"zx-06",
            b"zh-07",
            &ts_bytes,
            &ms_bytes,
            b"2099-01-01T00:00:00Z",
            b"pg-08",
        ];
        let mut ref_hasher = Sha3_256::new();
        for s in slices {
            ref_hasher.update((s.len() as u32).to_le_bytes());
            ref_hasher.update(s);
        }
        let expected: [u8; 32] = ref_hasher.finalize().into();
        assert_eq!(digest, expected);
        assert_ne!(digest, [0u8; 32]);
        assert_ne!(digest, [1u8; 32]);
    }

    #[test]
    fn test_hop_plaintext_payload_rejects_spend_deletable_at_ms() {
        let mut payload = HopPlaintextPayload {
            is_genesis: false,
            l2_voucher_id: [0x22; 32],
            commitment_c: [1u8; 32],
            trap_p: [2u8; 32],
            sigma_c: [3u8; 32],
            sigma_z_x: [4u8; 32],
            sigma_z_h: [5u8; 32],
            privacy_guard_hash: None,
            encrypted_timestamp: 99,
            created_at_ms: 1_700_000_000_000,
            deletable_at_ms: None,
            layer2_signature: [0x66; 64],
        };
        let ok_bytes = payload
            .to_bytes()
            .expect("spend with None deletable_at_ms passes");

        payload.deletable_at_ms = Some(1_800_000_000_000);
        assert!(matches!(
            payload.to_bytes(),
            Err(VoucherCoreError::Validation(
                ValidationError::SecurityViolation(_)
            ))
        ));

        let mut raw = ok_bytes;
        raw[249..257].copy_from_slice(&1_800_000_000_000u64.to_le_bytes());
        assert!(matches!(
            HopPlaintextPayload::from_bytes(&raw),
            Err(VoucherCoreError::Validation(
                ValidationError::SecurityViolation(_)
            ))
        ));
    }
}
