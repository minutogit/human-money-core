//! SST V5: Publicly Verifiable Pedersen-VRF Sigma Proof & Autonomous Identity Extraction.
//!
//! Every spend output binds $(E, C) = (X + h \cdot G,\; X + h \cdot B)$ using an independent
//! nothing-up-my-sleeve generator $B$, keeping $E$ and $C$ computationally hiding under DDH while
//! uniquely determining $(x, h)$. Every spend attaches a compact 160-byte NIZK Sigma proof in `TrapData`
//! (`commitment_c`, `trap_p`, `sigma_c`, `sigma_z_x`, `sigma_z_h`) proving:
//! $$\exists (x, h) : E = (x + h) \cdot G \;\land\; C = x \cdot G + h \cdot B \;\land\; P_i = x \cdot (G + \tau_i \cdot H_\mu)$$
//!
//! Anyone can verify every historical and tip hop `1..=k` in zero knowledge without secrets.
//! Two distinct spends on the same `(ds_tag, E)` with differing `t_id`s evaluate $P_1, P_2$ at
//! $\tau_1 \neq \tau_2$, enabling autonomous third-party Lagrange extraction of permanent $X$:
//! $$M = (P_1 - P_2) \cdot (\tau_1 - \tau_2)^{-1}, \qquad X = P_1 - \tau_1 \cdot M$$
//! Equality $C_1 = C_2$ is enforced on extraction to prevent commitment re-splitting evasion
//! (knowing $e = x + h = x' + h'$ does not allow shifting $(x, h)$ across forks).

use crate::error::{ValidationError, VoucherCoreError};
use crate::models::conflict::TransactionFingerprint;
use crate::models::voucher::TrapData;
use crate::services::crypto::{decode_bs58_fixed, get_secret_scalar, hash_to_curve};
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{IsIdentity, VartimeMultiscalarMul};
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use std::convert::TryInto;
use std::sync::OnceLock;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

//==============================================================================
// DOMAIN SEPARATION TAGS (V5 / SST)
//==============================================================================

/// Domain tag for the independent nothing-up-my-sleeve Pedersen generator $B$.
pub const SST_DOMAIN_PEDERSEN_B: &[u8] = b"HMC_PEDERSEN_B_V5";
/// Domain tag for the per-input VRF base generator $H_\mu$.
pub const SST_DOMAIN_VRF_BASE: &[u8] = b"HMC_SST_V5_BASE";
/// Domain tag for the spend evaluation scalar $\tau_i$ (intentionally excludes `guard_hash`).
pub const SST_DOMAIN_TAU: &[u8] = b"HMC_SST_V5_TAU";
/// Domain tag for the SST V5 Sigma transcript & Fiat-Shamir challenge $c$.
pub const SST_DOMAIN_SIGMA: &[u8] = b"HMC_SST_V5_SIGMA";
/// Domain tag for hedged deterministic witness nonce $k_x$.
pub const SST_DOMAIN_NONCE_X: &[u8] = b"HMC_SST_V5_NONCE_X";
/// Domain tag for hedged deterministic blinding nonce $k_h$.
pub const SST_DOMAIN_NONCE_H: &[u8] = b"HMC_SST_V5_NONCE_H";
/// Domain tag for stealth key blinding scalar derivation ($h = H(\text{domain}, \text{seed}, X)$).
pub const SST_DOMAIN_STEALTH_BLIND: &[u8] = b"HMC_STEALTH_BLIND_V5";
/// Domain tag for stealth key Ed25519 signing nonce derivation.
pub const SST_DOMAIN_STEALTH_NONCE: &[u8] = b"HMC_STEALTH_NONCE_V5";

/// Canonical marker for absent trap components (genesis transactions).
pub const SST_NONE_PLACEHOLDER: &str = "none";

//==============================================================================
// CORE HASH & CANONICAL FIREWALL HELPERS
//==============================================================================

/// Little-endian encoding of the Edwards25519 base field prime $p = 2^{255} - 19$.
const FIELD_MODULUS_LE: [u8; 32] = [
    0xED, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F,
];

/// Encodes a domain tag plus raw parts with 4-byte little-endian length
/// prefixes (anti-malleability: segment boundaries cannot be shifted).
pub fn sst_encoded_parts(tag: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(tag.len() as u32).to_le_bytes());
    out.extend_from_slice(tag);
    for part in parts {
        out.extend_from_slice(&(part.len() as u32).to_le_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// Derives a deterministic scalar from a domain tag and length-prefixed parts
/// (64-byte SHA-512 followed by wide modular reduction mod $q$).
pub fn sst_scalar(tag: &[u8], parts: &[&[u8]]) -> Scalar {
    let mut hasher = Sha512::default();
    hasher.update((tag.len() as u32).to_le_bytes());
    hasher.update(tag);
    for part in parts {
        hasher.update((part.len() as u32).to_le_bytes());
        hasher.update(part);
    }
    Scalar::from_hash(hasher)
}

/// Returns `true` iff the masked y-coordinate in compressed Edwards25519 bytes is strictly `< p = 2^255 - 19`.
pub(crate) fn is_canonical_y_bytes(encoded: &[u8; 32]) -> bool {
    let mut y = *encoded;
    y[31] &= 0x7f;
    for i in (0..32).rev() {
        match y[i].cmp(&FIELD_MODULUS_LE[i]) {
            std::cmp::Ordering::Less => return true,
            std::cmp::Ordering::Greater => return false,
            std::cmp::Ordering::Equal => continue,
        }
    }
    false
}

/// Strict point firewall: rejects non-canonical $y \ge p$, negative zero / re-compression mismatch,
/// the neutral identity element, and all torsion / mixed-order points.
pub fn parse_strict_point_bytes(
    raw: &[u8; 32],
    label: &str,
) -> Result<EdwardsPoint, VoucherCoreError> {
    if !is_canonical_y_bytes(raw) {
        return Err(VoucherCoreError::Crypto(format!(
            "Non-canonical y >= p Edwards point encoding for {} rejected",
            label
        )));
    }
    let point = CompressedEdwardsY(*raw)
        .decompress()
        .ok_or_else(|| VoucherCoreError::Crypto(format!("Decompression of {} failed", label)))?;
    if point.compress().to_bytes() != *raw {
        return Err(VoucherCoreError::Crypto(format!(
            "Non-canonical Edwards point re-compression mismatch for {} rejected",
            label
        )));
    }
    if point.is_identity() || !point.is_torsion_free() {
        return Err(VoucherCoreError::Crypto(format!(
            "Identity or non-prime-order point {} rejected",
            label
        )));
    }
    Ok(point)
}

/// Parses a Base58-encoded 32-byte compressed Edwards point through [`parse_strict_point_bytes`].
pub fn parse_point_bs58(encoded: &str, label: &str) -> Result<EdwardsPoint, VoucherCoreError> {
    if encoded.len() > 44 {
        return Err(VoucherCoreError::Crypto(format!(
            "Point {} exceeds maximum Base58 length (44)",
            label
        )));
    }
    let bytes = decode_bs58_fixed::<32>(encoded, label)?;
    parse_strict_point_bytes(&bytes, label)
}

/// Strictly parses a 32-byte canonical scalar (`< q`) using `Scalar::from_canonical_bytes`.
pub fn parse_canonical_scalar(bytes: &[u8], label: &str) -> Result<Scalar, VoucherCoreError> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| VoucherCoreError::Crypto(format!("Invalid scalar {} length", label)))?;
    Scalar::from_canonical_bytes(arr)
        .into_option()
        .ok_or_else(|| {
            VoucherCoreError::Crypto(format!(
                "Non-canonical scalar encoding for {} rejected",
                label
            ))
        })
}

/// Parses a Base58-encoded 32-byte canonical scalar (`< q`).
pub fn parse_scalar_bs58(encoded: &str, label: &str) -> Result<Scalar, VoucherCoreError> {
    if encoded.len() > 44 {
        return Err(VoucherCoreError::Crypto(format!(
            "Scalar {} exceeds maximum Base58 length (44)",
            label
        )));
    }
    let bytes = decode_bs58_fixed::<32>(encoded, label)?;
    parse_canonical_scalar(&bytes, label)
}

/// Maps arbitrary bytes to the prime-order Edwards25519 subgroup via cofactor multiplication.
fn hash_to_prime_order_point(data: &[u8]) -> Result<EdwardsPoint, VoucherCoreError> {
    let pt = hash_to_curve(data).mul_by_cofactor();
    if pt.is_identity() {
        return Err(VoucherCoreError::Crypto(
            "Cofactor-cleared hash_to_curve yielded identity point".to_string(),
        ));
    }
    Ok(pt)
}

//==============================================================================
// GENERATORS, STEALTH BLINDING & EVALUATION SCALAR TAU
//==============================================================================

static PEDERSEN_B: OnceLock<EdwardsPoint> = OnceLock::new();

/// Returns the fixed nothing-up-my-sleeve Pedersen generator $B$ in the prime-order subgroup.
pub fn pedersen_generator_b() -> EdwardsPoint {
    *PEDERSEN_B.get_or_init(|| {
        let encoded = sst_encoded_parts(SST_DOMAIN_PEDERSEN_B, &[]);
        hash_to_prime_order_point(&encoded)
            .expect("HMC_PEDERSEN_B_V5 must map to a non-identity prime-order point")
    })
}

/// Computes the per-input VRF base point $H_\mu = \text{hash\_to\_curve}(\text{SST\_DOMAIN\_VRF\_BASE}, [ds\_tag, E_{32}]) \cdot 8$.
pub fn vrf_base_point(ds_tag: &str, e_bytes: &[u8; 32]) -> Result<EdwardsPoint, VoucherCoreError> {
    let encoded = sst_encoded_parts(SST_DOMAIN_VRF_BASE, &[ds_tag.as_bytes(), e_bytes]);
    hash_to_prime_order_point(&encoded)
}

/// Derives the non-zero stealth blinding scalar $h = H(\text{HMC\_STEALTH\_BLIND\_V5}, [\text{seed}, X_{32}])$.
pub fn derive_stealth_blinding_scalar(
    seed: &[u8; 32],
    owner_pub_32: &[u8; 32],
) -> Result<Scalar, VoucherCoreError> {
    let h = sst_scalar(SST_DOMAIN_STEALTH_BLIND, &[seed.as_slice(), owner_pub_32]);
    if h == Scalar::ZERO {
        return Err(VoucherCoreError::Crypto(
            "Derived stealth blinding scalar h is zero".to_string(),
        ));
    }
    Ok(h)
}

/// Computes the spend evaluation point $\tau_i = H(\text{HMC\_SST\_V5\_TAU}, [ds\_tag, t\_id])$.
///
/// Explicitly excludes `privacy_guard` / `guard_hash`: `privacy_guard` sits outside the `t_id`
/// preimage, so re-encrypting an honest transaction keeps `tau_i` and `P_i` identical instead of
/// creating a synthetic second evaluation that would self-expose the honest sender.
/// Rejects $\tau_i == 0$, which would leak $P_i = X$ in plaintext.
pub fn compute_tau_v5(ds_tag: &str, t_id: &str) -> Result<Scalar, VoucherCoreError> {
    let tau = sst_scalar(SST_DOMAIN_TAU, &[ds_tag.as_bytes(), t_id.as_bytes()]);
    if tau == Scalar::ZERO {
        return Err(ValidationError::ZeroTrapEvaluationPoint {
            t_id: t_id.to_string(),
        }
        .into());
    }
    Ok(tau)
}

//==============================================================================
// SST V5 PROVER (CONSTANT-TIME) & VERIFIER
//==============================================================================

/// Constructs a publicly verifiable SST V5 Pedersen-VRF Sigma proof using OS CSPRNG entropy.
pub fn generate_sst_v5_proof(
    sender_sk: &SigningKey,
    blinding_h: &Scalar,
    e_point: &EdwardsPoint,
    c_point: &EdwardsPoint,
    ds_tag: &str,
    t_id: &str,
    guard_hash: &str,
) -> Result<TrapData, VoucherCoreError> {
    let mut rng32 = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *rng32);
    generate_sst_v5_proof_with_rng(
        sender_sk, blinding_h, e_point, c_point, ds_tag, t_id, guard_hash, &rng32,
    )
}

/// Deterministic test/hedged-nonce seam for [`generate_sst_v5_proof`].
///
/// Strictly constant-time on all secret inputs (`x`, `blinding_h`, `k_x`, `k_h`, `rng32`).
#[allow(clippy::too_many_arguments)]
pub fn generate_sst_v5_proof_with_rng(
    sender_sk: &SigningKey,
    blinding_h: &Scalar,
    e_point: &EdwardsPoint,
    c_point: &EdwardsPoint,
    ds_tag: &str,
    t_id: &str,
    guard_hash: &str,
    rng32: &[u8; 32],
) -> Result<TrapData, VoucherCoreError> {
    let tau = compute_tau_v5(ds_tag, t_id)?;
    generate_sst_v5_proof_with_tau_and_rng(
        sender_sk, blinding_h, e_point, c_point, ds_tag, t_id, guard_hash, tau, rng32,
    )
}

/// Internal seam allowing unit tests to exercise the $\tau_i = 0$ guard in the prover.
#[allow(clippy::too_many_arguments)]
pub fn generate_sst_v5_proof_with_tau_and_rng(
    sender_sk: &SigningKey,
    blinding_h: &Scalar,
    e_point: &EdwardsPoint,
    c_point: &EdwardsPoint,
    ds_tag: &str,
    t_id: &str,
    guard_hash: &str,
    tau: Scalar,
    rng32: &[u8; 32],
) -> Result<TrapData, VoucherCoreError> {
    if tau == Scalar::ZERO {
        return Err(ValidationError::ZeroTrapEvaluationPoint {
            t_id: t_id.to_string(),
        }
        .into());
    }
    let x = Zeroizing::new(get_secret_scalar(sender_sk));
    let h = Zeroizing::new(*blinding_h);
    let e_scalar = Zeroizing::new(*x + *h);
    if *x == Scalar::ZERO || *h == Scalar::ZERO || *e_scalar == Scalar::ZERO {
        return Err(VoucherCoreError::Crypto(
            "Prover secret witness scalars (x, h, x + h) must all be non-zero".to_string(),
        ));
    }
    if e_point.is_identity()
        || !e_point.is_torsion_free()
        || c_point.is_identity()
        || !c_point.is_torsion_free()
    {
        return Err(VoucherCoreError::Crypto(
            "Prover points (E, C) must be prime-order and non-identity".to_string(),
        ));
    }

    let b_point = pedersen_generator_b();
    // Constant-time witness consistency check (no vartime operations in prover).
    let expected_e = ED25519_BASEPOINT_POINT * *e_scalar;
    let expected_c = ED25519_BASEPOINT_POINT * *x + b_point * *h;
    if expected_e != *e_point || expected_c != *c_point {
        return Err(VoucherCoreError::Crypto(
            "Prover secret (x, h) does not open claimed (E, C)".to_string(),
        ));
    }

    let b_32 = b_point.compress().to_bytes();
    let e_32 = e_point.compress().to_bytes();
    let c_32 = c_point.compress().to_bytes();
    let h_mu = vrf_base_point(ds_tag, &e_32)?;
    let h_mu_32 = h_mu.compress().to_bytes();
    let tau_32 = tau.to_bytes();

    // G_i = G + tau * H_mu; P_i = x * G_i (strictly constant-time scalar mult).
    let g_i = ED25519_BASEPOINT_POINT + h_mu * tau;
    if g_i.is_identity() || !g_i.is_torsion_free() {
        return Err(VoucherCoreError::Crypto(
            "Trap generator G_i = G + tau * H_mu is degenerate".to_string(),
        ));
    }
    let p_i = g_i * *x;
    if p_i.is_identity() || !p_i.is_torsion_free() {
        return Err(VoucherCoreError::Crypto(
            "Trap evaluation point P_i = x * G_i is degenerate".to_string(),
        ));
    }
    let p_32 = p_i.compress().to_bytes();

    // Statement prefix T_stmt bound into both hedged nonces and Fiat-Shamir challenge c.
    let t_stmt = Zeroizing::new(sst_encoded_parts(
        SST_DOMAIN_SIGMA,
        &[
            &b_32,
            &h_mu_32,
            &e_32,
            &c_32,
            &p_32,
            &tau_32,
            ds_tag.as_bytes(),
            t_id.as_bytes(),
            guard_hash.as_bytes(),
        ],
    ));

    let x_bytes = Zeroizing::new(x.to_bytes());
    let h_bytes = Zeroizing::new(h.to_bytes());
    let k_x = Zeroizing::new(sst_scalar(
        SST_DOMAIN_NONCE_X,
        &[
            x_bytes.as_slice(),
            h_bytes.as_slice(),
            t_stmt.as_slice(),
            rng32.as_slice(),
        ],
    ));
    let k_h = Zeroizing::new(sst_scalar(
        SST_DOMAIN_NONCE_H,
        &[
            x_bytes.as_slice(),
            h_bytes.as_slice(),
            t_stmt.as_slice(),
            rng32.as_slice(),
        ],
    ));
    let k_sum = Zeroizing::new(*k_x + *k_h);
    if *k_x == Scalar::ZERO || *k_h == Scalar::ZERO || *k_sum == Scalar::ZERO {
        return Err(VoucherCoreError::Crypto(
            "Derived Sigma prover nonce is zero".to_string(),
        ));
    }

    // Constant-time Sigma commitments A_E, A_C, A_P (strictly no vartime_multiscalar_mul in prover).
    let a_e = ED25519_BASEPOINT_POINT * *k_sum;
    let a_c = ED25519_BASEPOINT_POINT * *k_x + b_point * *k_h;
    let a_p = g_i * *k_x;
    let a_e_32 = a_e.compress().to_bytes();
    let a_c_32 = a_c.compress().to_bytes();
    let a_p_32 = a_p.compress().to_bytes();

    let c = sst_scalar(
        SST_DOMAIN_SIGMA,
        &[
            &b_32,
            &h_mu_32,
            &e_32,
            &c_32,
            &p_32,
            &tau_32,
            ds_tag.as_bytes(),
            t_id.as_bytes(),
            guard_hash.as_bytes(),
            &a_e_32,
            &a_c_32,
            &a_p_32,
        ],
    );
    if c == Scalar::ZERO {
        return Err(VoucherCoreError::Crypto(
            "Derived Fiat-Shamir Sigma challenge c is zero".to_string(),
        ));
    }

    let z_x = *k_x + c * *x;
    let z_h = *k_h + c * *h;

    Ok(TrapData {
        ds_tag: ds_tag.to_string(),
        commitment_c: bs58::encode(c_32).into_string(),
        trap_p: bs58::encode(p_32).into_string(),
        sigma_c: bs58::encode(c.to_bytes()).into_string(),
        sigma_z_x: bs58::encode(z_x.to_bytes()).into_string(),
        sigma_z_h: bs58::encode(z_h.to_bytes()).into_string(),
    })
}

/// Verifies a public SST V5 Pedersen-VRF Sigma proof for any chain hop `1..=k` or gossip fingerprint.
pub fn verify_sst_v5_proof(
    trap: &TrapData,
    eph_pub_32: &[u8; 32],
    ds_tag: &str,
    t_id: &str,
    guard_hash: &str,
) -> Result<(), VoucherCoreError> {
    let tau = compute_tau_v5(ds_tag, t_id)?;
    verify_sst_v5_proof_with_tau(trap, eph_pub_32, ds_tag, t_id, guard_hash, tau)
}

/// Internal verifier accepting a precomputed or test-injected $\tau_i$.
pub fn verify_sst_v5_proof_with_tau(
    trap: &TrapData,
    eph_pub_32: &[u8; 32],
    ds_tag: &str,
    t_id: &str,
    guard_hash: &str,
    tau: Scalar,
) -> Result<(), VoucherCoreError> {
    if tau == Scalar::ZERO {
        return Err(ValidationError::ZeroTrapEvaluationPoint {
            t_id: t_id.to_string(),
        }
        .into());
    }
    let fail = |reason: String| -> VoucherCoreError {
        ValidationError::InvalidSstProof {
            t_id: t_id.to_string(),
            reason,
        }
        .into()
    };

    if trap.ds_tag != ds_tag {
        return Err(fail(format!(
            "ds_tag mismatch: expected '{}', got '{}'",
            ds_tag, trap.ds_tag
        )));
    }

    let e_point = parse_strict_point_bytes(eph_pub_32, "sender_ephemeral_pub")
        .map_err(|e| fail(e.to_string()))?;
    let c_point =
        parse_point_bs58(&trap.commitment_c, "commitment_c").map_err(|e| fail(e.to_string()))?;
    let p_point = parse_point_bs58(&trap.trap_p, "trap_p").map_err(|e| fail(e.to_string()))?;
    let c = parse_scalar_bs58(&trap.sigma_c, "sigma_c").map_err(|e| fail(e.to_string()))?;
    let z_x = parse_scalar_bs58(&trap.sigma_z_x, "sigma_z_x").map_err(|e| fail(e.to_string()))?;
    let z_h = parse_scalar_bs58(&trap.sigma_z_h, "sigma_z_h").map_err(|e| fail(e.to_string()))?;
    if c == Scalar::ZERO {
        return Err(fail("Sigma challenge c must be non-zero".to_string()));
    }

    let b_point = pedersen_generator_b();
    let b_32 = b_point.compress().to_bytes();
    let e_32 = e_point.compress().to_bytes();
    let c_32 = c_point.compress().to_bytes();
    let p_32 = p_point.compress().to_bytes();
    let h_mu = vrf_base_point(ds_tag, &e_32).map_err(|e| fail(e.to_string()))?;
    let h_mu_32 = h_mu.compress().to_bytes();
    let tau_32 = tau.to_bytes();

    let g_i = ED25519_BASEPOINT_POINT + h_mu * tau;
    if g_i.is_identity() {
        return Err(fail("Trap generator G_i is identity".to_string()));
    }

    // Reconstruct Sigma commitments (vartime_multiscalar_mul permitted in public verifier).
    let neg_c = -c;
    let a_e = EdwardsPoint::vartime_multiscalar_mul(
        [z_x + z_h, neg_c],
        [ED25519_BASEPOINT_POINT, e_point],
    );
    let a_c = EdwardsPoint::vartime_multiscalar_mul(
        [z_x, z_h, neg_c],
        [ED25519_BASEPOINT_POINT, b_point, c_point],
    );
    let a_p = EdwardsPoint::vartime_multiscalar_mul([z_x, neg_c], [g_i, p_point]);

    let a_e_32 = a_e.compress().to_bytes();
    let a_c_32 = a_c.compress().to_bytes();
    let a_p_32 = a_p.compress().to_bytes();

    let c_prime = sst_scalar(
        SST_DOMAIN_SIGMA,
        &[
            &b_32,
            &h_mu_32,
            &e_32,
            &c_32,
            &p_32,
            &tau_32,
            ds_tag.as_bytes(),
            t_id.as_bytes(),
            guard_hash.as_bytes(),
            &a_e_32,
            &a_c_32,
            &a_p_32,
        ],
    );

    if !bool::from(c.to_bytes().ct_eq(&c_prime.to_bytes())) {
        return Err(fail(
            "Sigma Fiat-Shamir challenge verification failed".to_string(),
        ));
    }
    Ok(())
}

/// Converts a [`TransactionFingerprint`] into a [`TrapData`] view for SST V5 verification.
pub fn trap_data_from_fingerprint(fp: &TransactionFingerprint) -> TrapData {
    TrapData {
        ds_tag: fp.ds_tag.clone(),
        commitment_c: fp.commitment_c.clone(),
        trap_p: fp.trap_p.clone(),
        sigma_c: fp.sigma_c.clone(),
        sigma_z_x: fp.sigma_z_x.clone(),
        sigma_z_h: fp.sigma_z_h.clone(),
    }
}

/// Autonomously extracts the double-spender's permanent Ed25519 identity point $X$
/// from two colliding spend fingerprints without requiring any `VictimWitnessDisclosure`.
///
/// Enforces:
/// - Both fingerprints are non-init and carry valid `HMC_TX_AUTH_V5` signatures & SST V5 proofs.
/// - `ds_tag_1 == ds_tag_2`, `E_1 == E_2`, `C_1 == C_2` (prevents commitment re-splitting evasion:
///   an attacker knowing $e = x + h$ cannot shift $x' + h' = e$ across branches because $(E, C)$
///   uniquely determine $(x, h)$), and `t_id_1 != t_id_2`.
/// - `tau_1 != tau_2`, recovering $M = (P_1 - P_2)(\tau_1 - \tau_2)^{-1}$ and $X = P_1 - \tau_1 M$.
pub fn extract_sst_v5_identity(
    fp1: &TransactionFingerprint,
    fp2: &TransactionFingerprint,
) -> Result<EdwardsPoint, VoucherCoreError> {
    if crate::services::conflict_manager::is_init_fingerprint(fp1)
        || crate::services::conflict_manager::is_init_fingerprint(fp2)
    {
        return Err(VoucherCoreError::Crypto(
            "Genesis ('init') fingerprints cannot participate in SST V5 extraction".to_string(),
        ));
    }
    if fp1.ds_tag != fp2.ds_tag {
        return Err(VoucherCoreError::Crypto(format!(
            "Fingerprint ds_tag mismatch: '{}' != '{}'",
            fp1.ds_tag, fp2.ds_tag
        )));
    }
    if fp1.sender_ephemeral_pub != fp2.sender_ephemeral_pub {
        return Err(VoucherCoreError::Crypto(
            "Conflicting fingerprints do not share the same ephemeral key E".to_string(),
        ));
    }
    if fp1.commitment_c != fp2.commitment_c {
        return Err(ValidationError::CommitmentMismatchInConflict {
            ds_tag: fp1.ds_tag.clone(),
        }
        .into());
    }
    if fp1.t_id == fp2.t_id {
        return Err(VoucherCoreError::Crypto(
            "Identical t_id across fingerprints is not a double spend".to_string(),
        ));
    }

    // Verify SST V5 Sigma proofs first so forged Sigma proofs or tau == 0 yield their
    // specific typed ValidationError, then verify HMC_TX_AUTH_V5 signatures once each.
    let eph_pub_32 = decode_bs58_fixed::<32>(&fp1.sender_ephemeral_pub, "sender_ephemeral_pub")?;
    let trap1 = trap_data_from_fingerprint(fp1);
    let trap2 = trap_data_from_fingerprint(fp2);
    verify_sst_v5_proof(
        &trap1,
        &eph_pub_32,
        &fp1.ds_tag,
        &fp1.t_id,
        &fp1.privacy_guard_hash,
    )?;
    verify_sst_v5_proof(
        &trap2,
        &eph_pub_32,
        &fp2.ds_tag,
        &fp2.t_id,
        &fp2.privacy_guard_hash,
    )?;

    if !crate::services::conflict_manager::verify_fingerprint_l2_signature(fp1)
        || !crate::services::conflict_manager::verify_fingerprint_l2_signature(fp2)
    {
        return Err(VoucherCoreError::Crypto(
            "Conflicting fingerprint failed HMC_TX_AUTH_V5 authorization".to_string(),
        ));
    }

    let p_1 = parse_point_bs58(&fp1.trap_p, "fp1.trap_p")?;
    let p_2 = parse_point_bs58(&fp2.trap_p, "fp2.trap_p")?;
    let tau_1 = compute_tau_v5(&fp1.ds_tag, &fp1.t_id)?;
    let tau_2 = compute_tau_v5(&fp2.ds_tag, &fp2.t_id)?;
    let delta = tau_1 - tau_2;
    if delta == Scalar::ZERO {
        return Err(VoucherCoreError::Crypto(
            "Tau collision (tau_1 == tau_2) prevents SST V5 identity extraction".to_string(),
        ));
    }

    let delta_inv = delta.invert();
    let m_point = (p_1 - p_2) * delta_inv;
    let x_point = p_1 - m_point * tau_1;
    let x_compressed = x_point.compress().to_bytes();
    parse_strict_point_bytes(&x_compressed, "extracted_identity")
}

/// Checks whether two [`TransactionFingerprint`]s represent conflicting spends of the same input.
pub fn fingerprints_conflict(fp1: &TransactionFingerprint, fp2: &TransactionFingerprint) -> bool {
    fp1.ds_tag == fp2.ds_tag
        && fp1.sender_ephemeral_pub == fp2.sender_ephemeral_pub
        && fp1.t_id != fp2.t_id
}

#[cfg(test)]
mod tests {
    use super::*;
    use curve25519_dalek::{
        constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION},
        edwards::CompressedEdwardsY,
    };
    use ed25519_dalek::SigningKey;
    use proptest::prelude::*;

    fn test_fixture(
        seed_byte: u8,
        t_id: &str,
        guard_hash: &str,
    ) -> (
        SigningKey,
        Scalar,
        EdwardsPoint,
        EdwardsPoint,
        [u8; 32],
        String,
        TrapData,
    ) {
        let sender_sk = SigningKey::from_bytes(&[seed_byte; 32]);
        let sender_scalar = get_secret_scalar(&sender_sk);
        let sender_pub = sender_sk.verifying_key().to_bytes();
        let seed = [seed_byte.wrapping_add(17); 32];
        let h = derive_stealth_blinding_scalar(&seed, &sender_pub).expect("non-zero h");
        let e_point = (sender_scalar + h) * ED25519_BASEPOINT_POINT;
        let c_point = sender_scalar * ED25519_BASEPOINT_POINT + h * pedersen_generator_b();
        let ds_tag = bs58::encode([seed_byte.wrapping_add(99); 32]).into_string();
        let rng32 = [seed_byte.wrapping_add(55); 32];
        let trap = generate_sst_v5_proof_with_rng(
            &sender_sk, &h, &e_point, &c_point, &ds_tag, t_id, guard_hash, &rng32,
        )
        .expect("valid v5 trap");
        (sender_sk, h, e_point, c_point, seed, ds_tag, trap)
    }

    fn build_fp_from_trap(
        ds_tag: &str,
        t_id: &str,
        eph_pub: &[u8; 32],
        trap: &TrapData,
        guard_hash: &str,
        eph_key: Option<&crate::services::crypto::EphemeralKey>,
    ) -> TransactionFingerprint {
        let l2_voucher_id = "01".repeat(32);
        let ts_ms = 1_700_000_000_000u64;
        let layer2_signature = if let Some(key) = eph_key {
            let t_id_bytes: [u8; 32] = decode_bs58_fixed::<32>(t_id, "t_id").expect("32B t_id");
            let payload_hash = crate::services::l2_gateway::calculate_l2_payload_hash_raw(
                &l2_voucher_id,
                ds_tag,
                &t_id_bytes,
                eph_pub,
                &trap.commitment_c,
                &trap.trap_p,
                &trap.sigma_c,
                &trap.sigma_z_x,
                &trap.sigma_z_h,
                ts_ms as u128,
                ts_ms,
                None,
                guard_hash,
            );
            bs58::encode(key.sign(&payload_hash).to_bytes()).into_string()
        } else {
            SST_NONE_PLACEHOLDER.to_string()
        };
        TransactionFingerprint {
            ds_tag: ds_tag.to_string(),
            t_id: t_id.to_string(),
            encrypted_timestamp: ts_ms as u128,
            layer2_signature,
            sender_ephemeral_pub: bs58::encode(eph_pub).into_string(),
            deletable_at: "2099-01-01T00:00:00Z".to_string(),
            commitment_c: trap.commitment_c.clone(),
            trap_p: trap.trap_p.clone(),
            sigma_c: trap.sigma_c.clone(),
            sigma_z_x: trap.sigma_z_x.clone(),
            sigma_z_h: trap.sigma_z_h.clone(),
            layer2_voucher_id: l2_voucher_id,
            privacy_guard_hash: guard_hash.to_string(),
            created_at_ms: ts_ms,
        }
    }

    #[test]
    fn test_v5_prover_rejects_zero_tau() {
        let (sender_sk, h, e_point, c_point, _, ds_tag, _) =
            test_fixture(11, "tx_tau_prover", "guard_a");
        let eph_pub = e_point.compress().to_bytes();
        let rng32 = [7u8; 32];

        // Positive baseline: non-zero tau produces a valid proof that verifies under the same tau.
        let ok_trap = generate_sst_v5_proof_with_tau_and_rng(
            &sender_sk,
            &h,
            &e_point,
            &c_point,
            &ds_tag,
            "tx_tau_prover",
            "guard_a",
            Scalar::ONE,
            &rng32,
        )
        .expect("non-zero tau proof must succeed");
        verify_sst_v5_proof_with_tau(
            &ok_trap,
            &eph_pub,
            &ds_tag,
            "tx_tau_prover",
            "guard_a",
            Scalar::ONE,
        )
        .expect("positive baseline must verify");

        // Zero tau would leak P_i = X directly and must be rejected.
        let err = generate_sst_v5_proof_with_tau_and_rng(
            &sender_sk,
            &h,
            &e_point,
            &c_point,
            &ds_tag,
            "tx_tau_prover",
            "guard_a",
            Scalar::ZERO,
            &rng32,
        )
        .expect_err("zero tau must fail in prover");
        assert!(
            matches!(
                err,
                VoucherCoreError::Validation(ValidationError::ZeroTrapEvaluationPoint { ref t_id })
                if t_id == "tx_tau_prover"
            ),
            "expected ZeroTrapEvaluationPoint, got: {:?}",
            err
        );
    }

    #[test]
    fn test_v5_verifier_rejects_zero_tau() {
        let (_sk, _h, e_point, _c, _, ds_tag, trap) =
            test_fixture(12, "tx_tau_verifier", "guard_a");
        let eph_pub = e_point.compress().to_bytes();

        verify_sst_v5_proof(&trap, &eph_pub, &ds_tag, "tx_tau_verifier", "guard_a")
            .expect("positive baseline must verify");

        let err = verify_sst_v5_proof_with_tau(
            &trap,
            &eph_pub,
            &ds_tag,
            "tx_tau_verifier",
            "guard_a",
            Scalar::ZERO,
        )
        .expect_err("zero tau must fail in verifier");
        assert!(
            matches!(
                err,
                VoucherCoreError::Validation(ValidationError::ZeroTrapEvaluationPoint { ref t_id })
                if t_id == "tx_tau_verifier"
            ),
            "expected ZeroTrapEvaluationPoint, got: {:?}",
            err
        );
    }

    #[test]
    fn test_v5_strict_point_firewall_rejects_torsion_mixed_and_non_canonical_encodings() {
        let (_sk, _h, e_point, _c, _, ds_tag, valid_trap) =
            test_fixture(13, "tx_point_fw", "guard_pt");
        let eph_pub = e_point.compress().to_bytes();
        verify_sst_v5_proof(&valid_trap, &eph_pub, &ds_tag, "tx_point_fw", "guard_pt")
            .expect("positive baseline must verify");

        // All 8-torsion points (identity + 7 non-trivial low-order points) and G + T_2 mixed-order
        // must fail both parse_strict_point_bytes and verify_sst_v5_proof.
        for (idx, torsion) in EIGHT_TORSION.iter().enumerate() {
            let bytes = torsion.compress().to_bytes();
            let parse_err = parse_strict_point_bytes(&bytes, "torsion")
                .expect_err("torsion/identity point must be rejected");
            assert!(
                matches!(parse_err, VoucherCoreError::Crypto(_)),
                "torsion {} unexpected err: {:?}",
                idx,
                parse_err
            );

            let bad_eph_err =
                verify_sst_v5_proof(&valid_trap, &bytes, &ds_tag, "tx_point_fw", "guard_pt")
                    .expect_err("torsion E must fail verification");
            assert!(
                matches!(
                    bad_eph_err,
                    VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
                ),
                "torsion E {} err: {:?}",
                idx,
                bad_eph_err
            );

            let mut bad_c_trap = valid_trap.clone();
            bad_c_trap.commitment_c = bs58::encode(bytes).into_string();
            let bad_c_err =
                verify_sst_v5_proof(&bad_c_trap, &eph_pub, &ds_tag, "tx_point_fw", "guard_pt")
                    .expect_err("torsion C must fail verification");
            assert!(
                matches!(
                    bad_c_err,
                    VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
                ),
                "torsion C {} err: {:?}",
                idx,
                bad_c_err
            );

            let mut bad_p_trap = valid_trap.clone();
            bad_p_trap.trap_p = bs58::encode(bytes).into_string();
            let bad_p_err =
                verify_sst_v5_proof(&bad_p_trap, &eph_pub, &ds_tag, "tx_point_fw", "guard_pt")
                    .expect_err("torsion P_i must fail verification");
            assert!(
                matches!(
                    bad_p_err,
                    VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
                ),
                "torsion P_i {} err: {:?}",
                idx,
                bad_p_err
            );
        }

        let mixed = (ED25519_BASEPOINT_POINT + EIGHT_TORSION[4])
            .compress()
            .to_bytes();
        let mixed_err =
            verify_sst_v5_proof(&valid_trap, &mixed, &ds_tag, "tx_point_fw", "guard_pt")
                .expect_err("mixed-order E must fail verification");
        assert!(matches!(
            mixed_err,
            VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
        ));

        // Non-canonical y >= p (y = p + 0 represented on wire) and -0 (0x00..0x80) must be rejected.
        let non_canonical_p = FIELD_MODULUS_LE;
        let nc_err = parse_strict_point_bytes(&non_canonical_p, "y_ge_p")
            .expect_err("y == p must fail strict canonical check");
        assert!(matches!(nc_err, VoucherCoreError::Crypto(_)));

        let mut neg_zero = CompressedEdwardsY::from_slice(&[0u8; 32])
            .expect("32B")
            .to_bytes();
        neg_zero[31] = 0x80;
        neg_zero[0] = 0x01; // identity has y=1, sign bit set => negative sign on identity encoding
        let nz_err = parse_strict_point_bytes(&neg_zero, "neg_identity")
            .expect_err("non-canonical identity sign bit must be rejected");
        assert!(matches!(nz_err, VoucherCoreError::Crypto(_)));
    }

    #[test]
    fn test_v5_strict_scalar_firewall_rejects_non_canonical_sigma_scalars() {
        let (_sk, _h, e_point, _c, _, ds_tag, valid_trap) =
            test_fixture(14, "tx_scalar_fw", "guard_sc");
        let eph_pub = e_point.compress().to_bytes();
        verify_sst_v5_proof(&valid_trap, &eph_pub, &ds_tag, "tx_scalar_fw", "guard_sc")
            .expect("positive baseline must verify");

        // Any scalar >= group order q fails Scalar::from_canonical_bytes. Setting MSB >= 0x10 guarantees >= q.
        let mut non_canonical = [0xffu8; 32];
        non_canonical[31] = 0x7f;
        let non_canonical_bs58 = bs58::encode(non_canonical).into_string();

        for field_idx in 0..3 {
            let mut mutated = valid_trap.clone();
            match field_idx {
                0 => mutated.sigma_c = non_canonical_bs58.clone(),
                1 => mutated.sigma_z_x = non_canonical_bs58.clone(),
                _ => mutated.sigma_z_h = non_canonical_bs58.clone(),
            }
            let err = verify_sst_v5_proof(&mutated, &eph_pub, &ds_tag, "tx_scalar_fw", "guard_sc")
                .expect_err("non-canonical scalar >= q must be rejected");
            assert!(
                matches!(
                    err,
                    VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
                ),
                "field_idx {} unexpected err: {:?}",
                field_idx,
                err
            );
        }
    }

    #[test]
    fn test_v5_commitment_resplitting_evasion_rejected_in_extraction() {
        // Review Addition #1: attacker knows (x, h) for E = (x+h)G and re-splits into
        // (x' = x + delta, h' = h - delta) so E' == E holds while C' != C.
        // Without fp1.commitment_c == fp2.commitment_c, P_i would extract a fake sockpuppet X'.
        let sender_sk = SigningKey::from_bytes(&[21u8; 32]);
        let sender_scalar = get_secret_scalar(&sender_sk);
        let sender_pub = sender_sk.verifying_key().to_bytes();
        let h1 = derive_stealth_blinding_scalar(&[31u8; 32], &sender_pub).expect("h1");
        let e_point = (sender_scalar + h1) * ED25519_BASEPOINT_POINT;
        let c1 = sender_scalar * ED25519_BASEPOINT_POINT + h1 * pedersen_generator_b();
        let eph_pub = e_point.compress().to_bytes();
        let ds_tag = bs58::encode([44u8; 32]).into_string();

        let delta = Scalar::from(777u64);
        let x2 = sender_scalar + delta;
        let h2 = h1 - delta;
        let e_point_2 = (x2 + h2) * ED25519_BASEPOINT_POINT;
        assert_eq!(e_point_2, e_point, "E must stay identical under re-split");
        let b_point = pedersen_generator_b();
        let c2 = x2 * ED25519_BASEPOINT_POINT + h2 * b_point;
        assert_ne!(c2, c1, "C must change when (x, h) is re-split");

        let trap1 = generate_sst_v5_proof_with_rng(
            &sender_sk,
            &h1,
            &e_point,
            &c1,
            &ds_tag,
            "tx_fork_a",
            "g1",
            &[1u8; 32],
        )
        .expect("trap1");

        // Build a valid Sigma proof directly from raw scalars (x2, h2) for tx_fork_b.
        let h_mu = vrf_base_point(&ds_tag, &eph_pub).expect("h_mu");
        let tau2 = compute_tau_v5(&ds_tag, "tx_fork_b").expect("tau2");
        let g2 = ED25519_BASEPOINT_POINT + tau2 * h_mu;
        let p2 = x2 * g2;
        let kx = Scalar::from(101u64);
        let kh = Scalar::from(202u64);
        let a_e = (kx + kh) * ED25519_BASEPOINT_POINT;
        let a_c = kx * ED25519_BASEPOINT_POINT + kh * b_point;
        let a_p = kx * g2;
        let b_32 = b_point.compress().to_bytes();
        let h_mu_32 = h_mu.compress().to_bytes();
        let c2_32 = c2.compress().to_bytes();
        let p2_32 = p2.compress().to_bytes();
        let tau2_32 = tau2.to_bytes();
        let c_chal = sst_scalar(
            SST_DOMAIN_SIGMA,
            &[
                &b_32,
                &h_mu_32,
                &eph_pub,
                &c2_32,
                &p2_32,
                &tau2_32,
                ds_tag.as_bytes(),
                b"tx_fork_b",
                b"g2",
                &a_e.compress().to_bytes(),
                &a_c.compress().to_bytes(),
                &a_p.compress().to_bytes(),
            ],
        );
        let zx = kx + c_chal * x2;
        let zh = kh + c_chal * h2;
        let trap2 = TrapData {
            ds_tag: ds_tag.clone(),
            commitment_c: bs58::encode(c2_32).into_string(),
            trap_p: bs58::encode(p2_32).into_string(),
            sigma_c: bs58::encode(c_chal.to_bytes()).into_string(),
            sigma_z_x: bs58::encode(zx.to_bytes()).into_string(),
            sigma_z_h: bs58::encode(zh.to_bytes()).into_string(),
        };

        // Both proofs verify standalone against their own C_i, proving individual Sigma check alone
        // is insufficient without C_1 == C_2.
        verify_sst_v5_proof(&trap1, &eph_pub, &ds_tag, "tx_fork_a", "g1").expect("trap1 ok");
        verify_sst_v5_proof(&trap2, &eph_pub, &ds_tag, "tx_fork_b", "g2").expect("trap2 ok");

        let fp1 = build_fp_from_trap(&ds_tag, "tx_fork_a", &eph_pub, &trap1, "g1", None);
        let fp2 = build_fp_from_trap(&ds_tag, "tx_fork_b", &eph_pub, &trap2, "g2", None);
        let err = extract_sst_v5_identity(&fp1, &fp2)
            .expect_err("re-split commitment C1 != C2 must be rejected");
        assert!(
            matches!(
                err,
                VoucherCoreError::Validation(ValidationError::CommitmentMismatchInConflict { .. })
            ),
            "expected CommitmentMismatchInConflict, got: {:?}",
            err
        );
    }

    #[test]
    fn test_v5_forged_sigma_proof_rejected_in_extraction() {
        let t_a = bs58::encode([0x11u8; 32]).into_string();
        let t_b = bs58::encode([0x22u8; 32]).into_string();
        let (sk, h, e_point, c_point, seed, ds_tag, trap1) = test_fixture(25, &t_a, "guard_a");
        let x_scalar = get_secret_scalar(&sk);
        let eph_key = crate::services::crypto::EphemeralKey::from_stealth_components(
            x_scalar + h,
            h,
            e_point,
            c_point,
            seed,
        )
        .expect("stealth key");
        let mut trap2 = generate_sst_v5_proof_with_rng(
            &sk, &h, &e_point, &c_point, &ds_tag, &t_b, "guard_b", &[8u8; 32],
        )
        .expect("trap2");
        let eph_pub = e_point.compress().to_bytes();

        let fp1 = build_fp_from_trap(&ds_tag, &t_a, &eph_pub, &trap1, "guard_a", Some(&eph_key));
        let fp2_valid =
            build_fp_from_trap(&ds_tag, &t_b, &eph_pub, &trap2, "guard_b", Some(&eph_key));
        let extracted = extract_sst_v5_identity(&fp1, &fp2_valid)
            .expect("positive baseline: genuine pair extracts X");
        assert_eq!(
            extracted.compress().to_bytes(),
            sk.verifying_key().to_bytes()
        );

        // Corrupt sigma_z_x in fp2 (even with valid L2 auth over corrupted trap) ->
        // extraction must verify Sigma first and reject with InvalidSstProof.
        let forged_z = (Scalar::from(999u64)).to_bytes();
        trap2.sigma_z_x = bs58::encode(forged_z).into_string();
        let fp2_forged =
            build_fp_from_trap(&ds_tag, &t_b, &eph_pub, &trap2, "guard_b", Some(&eph_key));
        let err = extract_sst_v5_identity(&fp1, &fp2_forged)
            .expect_err("forged Sigma proof must be rejected inside extract_sst_v5_identity");
        assert!(
            matches!(
                err,
                VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
            ),
            "expected InvalidSstProof, got: {:?}",
            err
        );
    }

    #[test]
    fn test_v5_reencryption_neutrality_binds_guard_to_sigma_not_tau() {
        let t_same = bs58::encode([0x33u8; 32]).into_string();
        let (sk, h, e_point, c_point, _, ds_tag, trap_g1) =
            test_fixture(33, &t_same, "guard_cipher_1");
        let trap_g2 = generate_sst_v5_proof_with_rng(
            &sk,
            &h,
            &e_point,
            &c_point,
            &ds_tag,
            &t_same,
            "guard_cipher_2",
            &[99u8; 32],
        )
        .expect("trap_g2");
        let eph_pub = e_point.compress().to_bytes();

        // tau does not depend on guard_hash, so P_i stays identical on honest re-encryption of same t_id.
        assert_eq!(trap_g1.trap_p, trap_g2.trap_p);
        assert_eq!(trap_g1.commitment_c, trap_g2.commitment_c);

        // Wait: Sigma transcript DOES bind guard_hash, so swapping trap_g1 with guard_cipher_2 must fail.
        verify_sst_v5_proof(&trap_g1, &eph_pub, &ds_tag, &t_same, "guard_cipher_1")
            .expect("matching guard_1 verifies");
        verify_sst_v5_proof(&trap_g2, &eph_pub, &ds_tag, &t_same, "guard_cipher_2")
            .expect("matching guard_2 verifies");
        let cross_err = verify_sst_v5_proof(&trap_g1, &eph_pub, &ds_tag, &t_same, "guard_cipher_2")
            .expect_err("Sigma proof must bind guard_hash");
        assert!(matches!(
            cross_err,
            VoucherCoreError::Validation(ValidationError::InvalidSstProof { .. })
        ));

        // Same t_id re-encryption does NOT constitute a conflict and must be rejected by extraction.
        let fp1 = build_fp_from_trap(&ds_tag, &t_same, &eph_pub, &trap_g1, "guard_cipher_1", None);
        let fp2 = build_fp_from_trap(&ds_tag, &t_same, &eph_pub, &trap_g2, "guard_cipher_2", None);
        assert!(!fingerprints_conflict(&fp1, &fp2));
        let same_id_err = extract_sst_v5_identity(&fp1, &fp2)
            .expect_err("same t_id cannot be used for identity extraction");
        assert!(matches!(same_id_err, VoucherCoreError::Crypto(_)));
    }

    #[test]
    fn test_v5_hedged_nonce_determinism_and_rng_sensitivity() {
        let (sk, h, e_point, c_point, _, ds_tag, trap_a1) = test_fixture(41, "tx_hedge", "guard_h");
        let rng_same = [41u8.wrapping_add(55); 32];
        let trap_a2 = generate_sst_v5_proof_with_rng(
            &sk, &h, &e_point, &c_point, &ds_tag, "tx_hedge", "guard_h", &rng_same,
        )
        .expect("deterministic repeat");
        assert_eq!(
            trap_a1, trap_a2,
            "same (x,h,stmt,rng32) must be deterministic"
        );

        // Changing rng32 must yield a distinct randomized Sigma proof without changing trap_p.
        let trap_b = generate_sst_v5_proof_with_rng(
            &sk,
            &h,
            &e_point,
            &c_point,
            &ds_tag,
            "tx_hedge",
            "guard_h",
            &[200u8; 32],
        )
        .expect("different rng32");
        assert_eq!(trap_a1.trap_p, trap_b.trap_p);
        assert_ne!(trap_a1.sigma_c, trap_b.sigma_c);
        assert_ne!(trap_a1.sigma_z_x, trap_b.sigma_z_x);
        assert_ne!(trap_a1.sigma_z_h, trap_b.sigma_z_h);

        // Even with constant rng32 = 0, changing statement/guard alters hedged nonces cleanly.
        let trap_zero_rng_g1 = generate_sst_v5_proof_with_rng(
            &sk, &h, &e_point, &c_point, &ds_tag, "tx_hedge", "guard_1", &[0u8; 32],
        )
        .expect("zero rng g1");
        let trap_zero_rng_g2 = generate_sst_v5_proof_with_rng(
            &sk, &h, &e_point, &c_point, &ds_tag, "tx_hedge", "guard_2", &[0u8; 32],
        )
        .expect("zero rng g2");
        assert_ne!(trap_zero_rng_g1.sigma_c, trap_zero_rng_g2.sigma_c);
        assert_ne!(trap_zero_rng_g1.sigma_z_x, trap_zero_rng_g2.sigma_z_x);

        let trap_os =
            generate_sst_v5_proof(&sk, &h, &e_point, &c_point, &ds_tag, "tx_hedge", "guard_h")
                .expect("OsRng-hedged proof must succeed");
        let eph_pub = e_point.compress().to_bytes();
        verify_sst_v5_proof(&trap_os, &eph_pub, &ds_tag, "tx_hedge", "guard_h")
            .expect("OsRng-hedged proof must verify");
        assert_eq!(trap_os.trap_p, trap_a1.trap_p);
    }

    #[test]
    fn test_v5_canonical_y_and_generators_non_identity_kats() {
        // 1. Strict y < p boundary firewall
        assert!(
            !is_canonical_y_bytes(&FIELD_MODULUS_LE),
            "y == p must be rejected"
        );
        let mut y_gt_p = FIELD_MODULUS_LE;
        y_gt_p[0] = y_gt_p[0].wrapping_add(1);
        assert!(!is_canonical_y_bytes(&y_gt_p), "y > p must be rejected");
        let mut y_lt_p = FIELD_MODULUS_LE;
        y_lt_p[0] = y_lt_p[0].wrapping_sub(1);
        assert!(
            is_canonical_y_bytes(&y_lt_p),
            "y == p - 1 must be canonical"
        );

        // 2. Pedersen generator B matches independent HMC_PEDERSEN_B_V5 hash-to-curve * 8,
        //    is non-identity, torsion-free, and distinct from G.
        let b = pedersen_generator_b();
        assert!(!b.is_identity());
        assert!(b.is_torsion_free());
        assert_ne!(b, ED25519_BASEPOINT_POINT);
        let ref_b = hash_to_curve(&sst_encoded_parts(b"HMC_PEDERSEN_B_V5", &[])).mul_by_cofactor();
        assert_eq!(b.compress().to_bytes(), ref_b.compress().to_bytes());

        // 3. VRF base point and hash_to_prime_order_point must never degenerate to identity
        //    and must be domain-separated, ensuring P_i != X.
        let h_a = hash_to_prime_order_point(b"domain-a").expect("non-identity h_a");
        let h_b = hash_to_prime_order_point(b"domain-b").expect("non-identity h_b");
        assert!(!h_a.is_identity() && h_a.is_torsion_free());
        assert_ne!(h_a, h_b);

        let eph_pub = [0x33u8; 32];
        let vrf_a = vrf_base_point("ds-a", &eph_pub).expect("vrf_a");
        let vrf_b = vrf_base_point("ds-b", &eph_pub).expect("vrf_b");
        assert!(!vrf_a.is_identity() && vrf_a.is_torsion_free());
        assert_ne!(vrf_a, vrf_b);

        let (sk, _, _, _, _, _, trap) = test_fixture(77, "tx_vrf_nonzero", "g_kat");
        assert_ne!(
            trap.trap_p,
            bs58::encode(sk.verifying_key().to_bytes()).into_string(),
            "trap_p must blind X using non-identity H_mu"
        );
    }

    #[test]
    fn test_v5_extract_rejects_single_init_or_single_bad_l2_sig_asymmetry() {
        let t_a = bs58::encode([0x41u8; 32]).into_string();
        let t_b = bs58::encode([0x42u8; 32]).into_string();
        let (sk, h, e_point, c_point, seed, ds_tag, trap1) = test_fixture(51, &t_a, "ga");
        let x_scalar = get_secret_scalar(&sk);
        let eph_key = crate::services::crypto::EphemeralKey::from_stealth_components(
            x_scalar + h,
            h,
            e_point,
            c_point,
            seed,
        )
        .expect("stealth key");
        let eph_pub = e_point.compress().to_bytes();
        let trap2 = generate_sst_v5_proof_with_rng(
            &sk, &h, &e_point, &c_point, &ds_tag, &t_b, "gb", &[9u8; 32],
        )
        .expect("trap2");

        let fp1 = build_fp_from_trap(&ds_tag, &t_a, &eph_pub, &trap1, "ga", Some(&eph_key));
        let fp2 = build_fp_from_trap(&ds_tag, &t_b, &eph_pub, &trap2, "gb", Some(&eph_key));
        extract_sst_v5_identity(&fp1, &fp2).expect("positive baseline");

        // Asymmetric init guard (either fp1 or fp2 alone is init -> must fail)
        let mut init_fp1 = fp1.clone();
        init_fp1.commitment_c = SST_NONE_PLACEHOLDER.to_string();
        init_fp1.trap_p = SST_NONE_PLACEHOLDER.to_string();
        init_fp1.sigma_c = SST_NONE_PLACEHOLDER.to_string();
        init_fp1.sigma_z_x = SST_NONE_PLACEHOLDER.to_string();
        init_fp1.sigma_z_h = SST_NONE_PLACEHOLDER.to_string();
        assert!(matches!(
            extract_sst_v5_identity(&init_fp1, &fp2),
            Err(VoucherCoreError::Crypto(ref m)) if m.contains("Genesis")
        ));
        assert!(matches!(
            extract_sst_v5_identity(&fp1, &init_fp1),
            Err(VoucherCoreError::Crypto(ref m)) if m.contains("Genesis")
        ));

        // Asymmetric L2 signature guard (valid Sigma proofs, only one has corrupt L2 signature)
        let mut bad_sig = bs58::decode(&fp2.layer2_signature).into_vec().unwrap();
        bad_sig[0] ^= 0xff;
        let mut bad_fp2 = fp2.clone();
        bad_fp2.layer2_signature = bs58::encode(bad_sig).into_string();
        assert!(matches!(
            extract_sst_v5_identity(&fp1, &bad_fp2),
            Err(VoucherCoreError::Crypto(ref m)) if m.contains("HMC_TX_AUTH_V5")
        ));
        assert!(matches!(
            extract_sst_v5_identity(&bad_fp2, &fp1),
            Err(VoucherCoreError::Crypto(ref m)) if m.contains("HMC_TX_AUTH_V5")
        ));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn proptest_v5_sigma_completeness_and_double_spend_extraction(
            sk_bytes in any::<[u8; 32]>(),
            seed_bytes in any::<[u8; 32]>(),
            ds_bytes in any::<[u8; 32]>(),
            t1_bytes in any::<[u8; 32]>(),
            t2_bytes in any::<[u8; 32]>(),
            g1 in "[a-zA-Z0-9]{1,16}",
            g2 in "[a-zA-Z0-9]{1,16}",
        ) {
            prop_assume!(t1_bytes != t2_bytes);
            let sk = SigningKey::from_bytes(&sk_bytes);
            let x_scalar = get_secret_scalar(&sk);
            prop_assume!(x_scalar != Scalar::ZERO);
            let x_pub_32 = (x_scalar * ED25519_BASEPOINT_POINT).compress().to_bytes();

            let h = derive_stealth_blinding_scalar(&seed_bytes, &x_pub_32).expect("non-zero h");
            prop_assume!(x_scalar + h != Scalar::ZERO);

            let e_point = (x_scalar + h) * ED25519_BASEPOINT_POINT;
            let c_point = x_scalar * ED25519_BASEPOINT_POINT + h * pedersen_generator_b();
            let eph_key = crate::services::crypto::EphemeralKey::from_stealth_components(
                x_scalar + h,
                h,
                e_point,
                c_point,
                seed_bytes,
            )
            .expect("stealth key");
            let eph_pub = e_point.compress().to_bytes();
            let ds_tag = bs58::encode(ds_bytes).into_string();
            let t_id_1 = bs58::encode(t1_bytes).into_string();
            let t_id_2 = bs58::encode(t2_bytes).into_string();

            let trap1 = generate_sst_v5_proof_with_rng(
                &sk, &h, &e_point, &c_point, &ds_tag, &t_id_1, &g1, &[1u8; 32],
            ).expect("trap1");
            let trap2 = generate_sst_v5_proof_with_rng(
                &sk, &h, &e_point, &c_point, &ds_tag, &t_id_2, &g2, &[2u8; 32],
            ).expect("trap2");

            verify_sst_v5_proof(&trap1, &eph_pub, &ds_tag, &t_id_1, &g1)
                .expect("trap1 must verify");
            verify_sst_v5_proof(&trap2, &eph_pub, &ds_tag, &t_id_2, &g2)
                .expect("trap2 must verify");

            let fp1 = build_fp_from_trap(&ds_tag, &t_id_1, &eph_pub, &trap1, &g1, Some(&eph_key));
            let fp2 = build_fp_from_trap(&ds_tag, &t_id_2, &eph_pub, &trap2, &g2, Some(&eph_key));
            let extracted = extract_sst_v5_identity(&fp1, &fp2)
                .expect("conflicting spends must recover exact X");
            prop_assert_eq!(extracted.compress().to_bytes(), x_pub_32);
        }
    }
}
