//! # src/services/conflict_manager.rs
//!
//! This module encapsulates the entire business logic for detection, verification,
//! and management of double-spending conflicts. It operates on the wallet's
//! data structures but is decoupled from the `Wallet` facade.

use std::collections::HashMap;

use crate::error::VoucherCoreError;
use crate::models::conflict::{
    KnownFingerprints, OwnFingerprints, ProofOfDoubleSpend, ProofStore, ResolutionEndorsement,
    TransactionFingerprint,
};
use crate::models::profile::{UserIdentity, VoucherStore};
use crate::models::voucher::{Transaction, Voucher};
use crate::services::crypto::{get_hash, get_hash_from_slices, sign_ed25519, verify_ed25519};
use crate::services::utils::{get_current_timestamp, to_canonical_json};
use crate::wallet::DoubleSpendCheckResult;
use chrono::{DateTime, Datelike, NaiveDate, SecondsFormat};

/// Canonical marker for fingerprints derived from MALFORMED spend
/// transactions whose trap shards are missing or carry the genesis
/// placeholder (HMSEC-SA06-11).
///
/// Maximum number of foreign fingerprints admitted per `ds_tag` bucket in local storage (DoS prevention).
/// While network transmission budgets scale dynamically ($V \times 10$ standard / $V \times 3$ quarantine),
/// this storage cap prevents unbounded heap accumulation for any single voucher input chain.
pub const MAX_FOREIGN_BUCKET_CAP: usize = 150;

/// Maximum TOTAL number of foreign fingerprints retained across ALL `ds_tag` buckets.
/// SECURITY (AUDIT-00-WILDCARD-19): Bounds memory usage against unbounded DoS flooding.
/// Set to 50,000 entries (~6-7 MB) for vast offline double-spend detection history.
pub const MAX_TOTAL_FOREIGN_FINGERPRINTS: usize = 50_000;

/// Maximum number of `ResolutionEndorsement` entries stored per `ProofOfDoubleSpend`.
pub const MAX_RESOLUTION_ENDORSEMENTS: usize = 32;

/// Maximum UTF-8 byte length allowed for `ResolutionEndorsement::notes`.
pub const MAX_ENDORSEMENT_NOTES_BYTES: usize = 512;

/// Maximum number of colliding spend branches retained per `ProofOfDoubleSpend` when merging N-way forks.
pub const MAX_CONFLICT_BRANCHES: usize = 16;

/// Maximum UTF-8 byte length allowed for `ResolutionEndorsement::resolution_timestamp`.
const MAX_ENDORSEMENT_TIMESTAMP_BYTES: usize = 64;

/// Creates a single, self-authenticating fingerprint for a given transaction.
/// Contains the logic for anonymizing the `valid_until` timestamp.
pub fn create_fingerprint_for_transaction(
    transaction: &Transaction,
    voucher: &Voucher,
) -> Result<TransactionFingerprint, VoucherCoreError> {
    // 1. Anonymize the `valid_until` timestamp by rounding to the end of the month.
    let valid_until_rounded = {
        let parsed_date = DateTime::parse_from_rfc3339(&voucher.valid_until).map_err(|e| {
            VoucherCoreError::InvalidTimestamp(format!("Failed to parse valid_until: {}", e))
        })?;

        let year = parsed_date.year();
        let month = parsed_date.month();

        let first_of_next_month = if month == 12 {
            NaiveDate::from_ymd_opt(year + 1, 1, 1)
        } else {
            NaiveDate::from_ymd_opt(year, month + 1, 1)
        }
        .ok_or_else(|| {
            VoucherCoreError::InvalidTimestamp("Failed to calculate next month's date".to_string())
        })?;

        let last_day_of_month = first_of_next_month.pred_opt().ok_or_else(|| {
            VoucherCoreError::InvalidTimestamp("Failed to get last day of month".to_string())
        })?;
        let end_of_month_dt = last_day_of_month
            .and_hms_micro_opt(23, 59, 59, 999999)
            .ok_or_else(|| {
                VoucherCoreError::InvalidTimestamp(
                    "Failed to set time for end of month".to_string(),
                )
            })?
            .and_utc();
        end_of_month_dt.to_rfc3339_opts(SecondsFormat::Micros, true)
    };

    // 2. Build the fingerprint carrying the full SST V5 zero-knowledge proof
    // (`commitment_c`, `trap_p`, `sigma_c`, `sigma_z_x`, `sigma_z_h`), or canonical
    // `"none"` placeholders for genesis (`init`) transactions.
    let (tag, commitment_c, trap_p, sigma_c, sigma_z_x, sigma_z_h) = if transaction.t_type == "init"
    {
        let fallback_tag = crate::services::crypto::get_ds_tag(
            &transaction.prev_hash,
            transaction.sender_ephemeral_pub.as_deref().unwrap_or(""),
        )?;
        let none = crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER.to_string();
        (
            fallback_tag,
            none.clone(),
            none.clone(),
            none.clone(),
            none.clone(),
            none,
        )
    } else if let Some(trap) = &transaction.trap_data {
        (
            trap.ds_tag.clone(),
            trap.commitment_c.clone(),
            trap.trap_p.clone(),
            trap.sigma_c.clone(),
            trap.sigma_z_x.clone(),
            trap.sigma_z_h.clone(),
        )
    } else {
        return Err(VoucherCoreError::MissingTrapData);
    };

    // For 'init' fingerprints the RAW transaction-level deletable_at is kept
    // (it is cryptographically bound into the V5 layer2_signature and init
    // fingerprints never leave the wallet via gossip). For spends the
    // anonymized month-rounded voucher validity is used for retention only.
    let effective_deletable_at = if transaction.t_type == "init" {
        transaction
            .deletable_at
            .clone()
            .unwrap_or(valid_until_rounded)
    } else {
        valid_until_rounded
    };

    let fp_layer2_voucher_id = if transaction.t_type == "init" {
        crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER.to_string()
    } else {
        crate::services::l2_gateway::extract_layer2_voucher_id(voucher)?
    };

    let created_at_ms =
        crate::services::utils::parse_timestamp_ms(&transaction.t_time).unwrap_or(0);

    Ok(TransactionFingerprint {
        ds_tag: tag,
        t_id: transaction.t_id.clone(),
        encrypted_timestamp: encrypt_transaction_timestamp(transaction)?,
        layer2_signature: transaction.layer2_signature.clone().unwrap_or_default(),
        sender_ephemeral_pub: transaction.sender_ephemeral_pub.clone().unwrap_or_default(),
        deletable_at: effective_deletable_at,
        commitment_c,
        trap_p,
        sigma_c,
        sigma_z_x,
        sigma_z_h,
        layer2_voucher_id: fp_layer2_voucher_id,
        privacy_guard_hash: crate::services::l2_gateway::privacy_guard_commitment(
            transaction.privacy_guard.as_deref(),
        ),
        created_at_ms,
    })
}

/// SECURITY GATE (V5 Protocol): Verifies a fingerprint's embedded
/// `layer2_signature` under [`TransactionFingerprint::sender_ephemeral_pub`] over
/// the canonical `HMC_TX_AUTH_V5` digest, WITHOUT re-running the SST V5 Sigma proof.
pub(crate) fn verify_fingerprint_l2_signature(fp: &TransactionFingerprint) -> bool {
    let ephem_pub_bytes = match crate::services::crypto::decode_bs58_fixed::<32>(
        &fp.sender_ephemeral_pub,
        "sender_ephemeral_pub",
    ) {
        Ok(v) => v,
        Err(e) => {
            log::debug!(
                "Fingerprint signature verification failed: invalid sender_ephemeral_pub: {e:?}"
            );
            return false;
        }
    };
    let t_id_bytes = match crate::services::crypto::decode_bs58_fixed::<32>(&fp.t_id, "t_id") {
        Ok(v) => v,
        Err(e) => {
            log::debug!("Fingerprint signature verification failed: invalid t_id: {e:?}");
            return false;
        }
    };
    let sig_bytes = match crate::services::crypto::decode_bs58_fixed::<64>(
        &fp.layer2_signature,
        "layer2_signature",
    ) {
        Ok(v) => v,
        Err(e) => {
            log::debug!(
                "Fingerprint signature verification failed: invalid layer2_signature: {e:?}"
            );
            return false;
        }
    };

    let verifying_key = match ed25519_dalek::VerifyingKey::from_bytes(&ephem_pub_bytes) {
        Ok(k) => k,
        Err(e) => {
            log::debug!("Fingerprint signature verification failed: invalid verifying key: {e:?}");
            return false;
        }
    };
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);

    let (challenge_tag, deletable_at) = if is_init_fingerprint(fp) {
        (fp.t_id.clone(), Some(fp.deletable_at.as_str()))
    } else {
        (fp.ds_tag.clone(), None)
    };

    let payload_hash = crate::services::l2_gateway::calculate_l2_payload_hash_raw(
        &fp.layer2_voucher_id,
        &challenge_tag,
        &t_id_bytes,
        &ephem_pub_bytes,
        &fp.commitment_c,
        &fp.trap_p,
        &fp.sigma_c,
        &fp.sigma_z_x,
        &fp.sigma_z_h,
        fp.encrypted_timestamp,
        fp.created_at_ms,
        deletable_at,
        &fp.privacy_guard_hash,
    );

    let is_valid =
        crate::services::crypto::verify_ed25519(&verifying_key, &payload_hash, &signature);
    if !is_valid {
        log::debug!(
            "Fingerprint signature verification failed: signature mismatch for t_id={}",
            fp.t_id
        );
    }
    is_valid
}

/// SECURITY GATE (V5 Protocol): Verifies that a fingerprint's SST V5 Sigma proof
/// (for spend fingerprints) and embedded `HMC_TX_AUTH_V5` `layer2_signature` under
/// [`TransactionFingerprint::sender_ephemeral_pub`] both validate.
///
/// Challenge-tag selection mirrors [`crate::services::l2_gateway::derive_challenge_tag`]:
/// - init/no-trap fingerprint (see [`is_init_fingerprint`]): challenge tag is
///   `fp.t_id`, and the raw `deletable_at` is bound into the digest.
/// - otherwise (spend fingerprint): challenge tag is `fp.ds_tag`.
///
/// Returns `false` for malformed inputs (invalid base58, wrong lengths,
/// missing key/signature, or invalid SST V5 Sigma proof) — fail-closed.
pub fn verify_fingerprint_signature(fp: &TransactionFingerprint) -> bool {
    if !is_init_fingerprint(fp) {
        let ephem_pub_bytes = match crate::services::crypto::decode_bs58_fixed::<32>(
            &fp.sender_ephemeral_pub,
            "sender_ephemeral_pub",
        ) {
            Ok(v) => v,
            Err(e) => {
                log::debug!(
                    "Fingerprint signature verification failed: invalid sender_ephemeral_pub: {e:?}"
                );
                return false;
            }
        };
        let trap = crate::services::trap_manager::trap_data_from_fingerprint(fp);
        if let Err(e) = crate::services::trap_manager::verify_sst_v5_proof(
            &trap,
            &ephem_pub_bytes,
            &fp.ds_tag,
            &fp.t_id,
            &fp.privacy_guard_hash,
        ) {
            log::debug!(
                "Fingerprint SST V5 proof verification failed for t_id={}: {e}",
                fp.t_id
            );
            return false;
        }
    }

    verify_fingerprint_l2_signature(fp)
}

/// Canonical marker for genesis ('init') fingerprints, which carry no SST V5 proof
/// (`"none"` across all 5 proof fields and `layer2_voucher_id`) and never circulate in gossip.
pub fn is_init_fingerprint(fp: &TransactionFingerprint) -> bool {
    let none = crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER;
    fp.commitment_c == none
        && fp.trap_p == none
        && fp.sigma_c == none
        && fp.sigma_z_x == none
        && fp.sigma_z_h == none
}

/// Canonical "did THIS user author this transaction?" predicate.
///
/// # SECURITY (WH3-00-903): single source of truth for sender attribution
/// The transfer path (`transaction_handler::_execute_single_transfer`)
/// counts anonymous stealth/flexible spends (sender_id = None,
/// recipient = ANONYMOUS_ID) as own sends, and its direct fingerprint insert
/// stores them without a sender check. Every scan/rebuild that recomputes
/// own_fingerprints MUST apply the identical definition, otherwise each
/// full-replace silently drops the directly inserted stealth entries: the
/// proactive self-double-spend guard goes blind and
/// export_own_fingerprints stops shipping stealth evidence to peers.
///
/// Note on received vouchers: anonymity means authorship is intentionally
/// NOT derivable from chain data, so a received stealth voucher is counted
/// as own as well. This errs toward MORE protective self-double-spend
/// detection and richer evidence custody; distinct per-input ds_tags make
/// spurious guard trips cryptographically impossible.
pub fn is_own_transaction(tx: &Transaction, user_id: &str) -> bool {
    tx.sender_id.as_deref() == Some(user_id)
        || (tx.sender_id.is_none() && tx.recipient_id == crate::models::voucher::ANONYMOUS_ID)
}

/// Scans the `VoucherStore` and builds the current fingerprint collections.
/// This function correctly partitions the fingerprints into the critical "own"
/// history and the general "known" history.
pub fn scan_and_rebuild_fingerprints(
    voucher_store: &VoucherStore,
    user_id: &str,
) -> Result<(OwnFingerprints, KnownFingerprints), VoucherCoreError> {
    let mut own = OwnFingerprints::default();
    let mut known = KnownFingerprints::default();

    for instance in voucher_store.vouchers.values() {
        // Ignore endorsed vouchers during fingerprint scan, since they do not belong
        // to the user and must not contribute to double-spend detection.
        if matches!(
            instance.status,
            crate::wallet::instance::VoucherStatus::Endorsed { .. }
        ) {
            continue;
        }
        for tx in &instance.voucher.transactions {
            let fingerprint = create_fingerprint_for_transaction(tx, &instance.voucher)?;

            // Every transaction is added to the general local history.
            // CORRECTION: Prevent duplicates. A Vec is used to preserve order,
            // but we check for uniqueness before adding.
            let known_entry = known
                .local_history
                .entry(fingerprint.ds_tag.clone())
                .or_default();
            if !known_entry
                .iter()
                .any(|e| same_spend_evidence(e, &fingerprint))
            {
                known_entry.push(fingerprint.clone());
            }

            // Only if the user authored the transaction is the fingerprint
            // also added to the critical "own" fingerprints.
            // SECURITY (WH3-00-903): the canonical is_sender definition
            // (see [`is_own_transaction`]) includes anonymous stealth/flexible
            // spends; a stricter filter here would make every full-replace
            // rebuild wipe the directly inserted stealth history.
            if is_own_transaction(tx, user_id) {
                let own_entry = own.history.entry(fingerprint.ds_tag.clone()).or_default();
                if !own_entry
                    .iter()
                    .any(|e| same_spend_evidence(e, &fingerprint))
                {
                    own_entry.push(fingerprint);
                }
            }
        }
    }
    Ok((own, known))
}

/// Drops genesis placeholders and unauthenticated entries from `foreign_fingerprints`.
pub(crate) fn purge_unauthenticated_foreign_fingerprints(
    foreign: &mut HashMap<String, Vec<TransactionFingerprint>>,
) {
    for fps in foreign.values_mut() {
        fps.retain(|fp| !is_init_fingerprint(fp) && verify_fingerprint_signature(fp));
    }
    foreign.retain(|_, fps| !fps.is_empty());
}

/// True when two fingerprints represent the exact same spend transaction content
/// on `(ds_tag, sender_ephemeral_pub, t_id)`. Re-encrypting `privacy_guard` keeps `t_id`
/// and output commitments identical, so it deduplicates cleanly and is never a conflict.
pub(crate) fn same_spend_evidence(a: &TransactionFingerprint, b: &TransactionFingerprint) -> bool {
    a.ds_tag == b.ds_tag && a.sender_ephemeral_pub == b.sender_ephemeral_pub && a.t_id == b.t_id
}

/// Stable spend-content ordering; signature/guard-reencryption variants deduplicate on
/// `(ds_tag, sender_ephemeral_pub, t_id)`.
pub(crate) fn sort_and_dedup_fingerprints(fingerprints: &mut Vec<TransactionFingerprint>) {
    fingerprints.sort_by(|a, b| {
        (
            (
                a.ds_tag.as_str(),
                a.sender_ephemeral_pub.as_str(),
                a.t_id.as_str(),
                a.commitment_c.as_str(),
                a.trap_p.as_str(),
                a.sigma_c.as_str(),
            ),
            (
                a.sigma_z_x.as_str(),
                a.sigma_z_h.as_str(),
                a.encrypted_timestamp,
                a.created_at_ms,
                a.layer2_voucher_id.as_str(),
                a.privacy_guard_hash.as_str(),
                a.layer2_signature.as_str(),
            ),
        )
            .cmp(&(
                (
                    b.ds_tag.as_str(),
                    b.sender_ephemeral_pub.as_str(),
                    b.t_id.as_str(),
                    b.commitment_c.as_str(),
                    b.trap_p.as_str(),
                    b.sigma_c.as_str(),
                ),
                (
                    b.sigma_z_x.as_str(),
                    b.sigma_z_h.as_str(),
                    b.encrypted_timestamp,
                    b.created_at_ms,
                    b.layer2_voucher_id.as_str(),
                    b.privacy_guard_hash.as_str(),
                    b.layer2_signature.as_str(),
                ),
            ))
    });
    fingerprints.dedup_by(|a, b| same_spend_evidence(a, b));
}

/// Synthesizes a `TransactionFingerprint` from a full conflicting `Transaction`, preserving
/// encrypted timestamp formatting (`u128` literal or RFC3339 encryption) rather than falling back to `0`.
pub(crate) fn synthesize_fingerprint_from_tx(
    tx: &Transaction,
    layer2_voucher_id: String,
    deletable_at: String,
) -> Option<TransactionFingerprint> {
    let (Some(eph), Some(sig), Some(trap)) = (
        &tx.sender_ephemeral_pub,
        &tx.layer2_signature,
        &tx.trap_data,
    ) else {
        return None;
    };
    let encrypted_timestamp = tx
        .t_time
        .parse::<u128>()
        .ok()
        .or_else(|| encrypt_transaction_timestamp(tx).ok())
        .unwrap_or(0);
    let created_at_ms = crate::services::utils::parse_timestamp_ms(&tx.t_time).unwrap_or(0);
    Some(TransactionFingerprint {
        ds_tag: trap.ds_tag.clone(),
        t_id: tx.t_id.clone(),
        commitment_c: trap.commitment_c.clone(),
        trap_p: trap.trap_p.clone(),
        sigma_c: trap.sigma_c.clone(),
        sigma_z_x: trap.sigma_z_x.clone(),
        sigma_z_h: trap.sigma_z_h.clone(),
        sender_ephemeral_pub: eph.clone(),
        layer2_signature: sig.clone(),
        privacy_guard_hash: crate::services::l2_gateway::privacy_guard_commitment(
            tx.privacy_guard.as_deref(),
        ),
        layer2_voucher_id,
        encrypted_timestamp,
        created_at_ms,
        deletable_at,
    })
}

/// Performs a complete double-spend check by combining own, foreign, and persisted `ProofStore`
/// evidence and checking for collisions.
pub fn check_for_double_spend(
    own_fingerprints: &OwnFingerprints,
    known_fingerprints: &KnownFingerprints,
    proof_store: &ProofStore,
) -> DoubleSpendCheckResult {
    let mut result = DoubleSpendCheckResult::default();

    // 1. Deduplicate and merge all known fingerprints from all sources.
    // We use a HashSet to automatically eliminate duplicates
    // (e.g., between history and current_own).
    let mut all_fingerprints_map: HashMap<
        String,
        std::collections::HashSet<TransactionFingerprint>,
    > = HashMap::new();

    let sources = [
        &own_fingerprints.history,
        &known_fingerprints.local_history,
        &known_fingerprints.foreign_fingerprints,
    ];

    for source in sources.iter() {
        for (hash, fps) in *source {
            let entry = all_fingerprints_map.entry(hash.clone()).or_default();
            for fp in fps {
                entry.insert(fp.clone());
            }
        }
    }

    // 1b. Include persisted fraud evidence from `proof_store` (regardless of ConflictRole) so
    // clearing volatile `foreign_fingerprints` (> 180d) cannot resurrect known losing or 3rd branches.
    let mut proof_store_tags: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for entry in proof_store.proofs.values() {
        if !entry.local_override {
            proof_store_tags.insert(entry.proof.ds_tag.as_str());
        }
        for fp in &entry.proof.fingerprints {
            all_fingerprints_map
                .entry(fp.ds_tag.clone())
                .or_default()
                .insert(fp.clone());
        }
        if entry.proof.fingerprints.is_empty() {
            for tx in &entry.proof.conflicting_transactions {
                let Some(trap) = &tx.trap_data else {
                    continue;
                };
                let inferred_vid = all_fingerprints_map
                    .get(&trap.ds_tag)
                    .and_then(|s| s.iter().next())
                    .map(|f| f.layer2_voucher_id.clone())
                    .unwrap_or_else(|| {
                        crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER.to_string()
                    });
                if let Some(fp) = synthesize_fingerprint_from_tx(
                    tx,
                    inferred_vid,
                    entry.proof.deletable_at.clone(),
                ) {
                    all_fingerprints_map
                        .entry(fp.ds_tag.clone())
                        .or_default()
                        .insert(fp);
                }
            }
        }
    }

    for (hash, fps_set) in all_fingerprints_map {
        let mut fps_vec: Vec<TransactionFingerprint> = fps_set.into_iter().collect();
        // SECURITY (AUDIT-01-F16): canonical ordering. HashSet iteration
        // order differs per process/call; downstream attribution consumed
        // positional pairs ([0]/[1]), so identical evidence sets produced
        // different offender identities across runs (dedup/immunity keyed on
        // proof_id, UI and forensics all broke). Same-ID equivocations use
        // the remaining authenticated fields as deterministic tie-breakers.
        sort_and_dedup_fingerprints(&mut fps_vec);

        let mut groups: std::collections::BTreeMap<&str, Vec<TransactionFingerprint>> =
            std::collections::BTreeMap::new();
        for fp in &fps_vec {
            groups
                .entry(fp.sender_ephemeral_pub.as_str())
                .or_default()
                .push(fp.clone());
        }

        let mut colliding_fps: Vec<TransactionFingerprint> = Vec::new();
        for group_fps in groups.into_values() {
            let unique_t_ids = group_fps
                .iter()
                .map(|fp| &fp.t_id)
                .collect::<std::collections::HashSet<_>>();

            if unique_t_ids.len() > 1 {
                colliding_fps.extend(group_fps);
            }
        }

        if !colliding_fps.is_empty() {
            sort_and_dedup_fingerprints(&mut colliding_fps);
            // 3. Classify a conflict as "verifiable" if the wallet owner
            // knows the involved fingerprints from local_history, foreign_fingerprints,
            // or persisted proof_store evidence.
            let is_verifiable = known_fingerprints.local_history.contains_key(&hash)
                || known_fingerprints.foreign_fingerprints.contains_key(&hash)
                || proof_store_tags.contains(hash.as_str());
            if is_verifiable {
                result
                    .verifiable_conflicts
                    .insert(hash.clone(), colliding_fps);
            } else {
                result
                    .unverifiable_warnings
                    .insert(hash.clone(), colliding_fps);
            }
        }
    }
    result
}

/// Derives the deterministic `proof_id` for a double-spend conflict.
///
/// Formula (canonical, shared by creation AND import verification):
/// `proof_id = SHA3-256_len_prefixed(offender_pk_bytes || ds_tag_bytes)`.
///
/// For anonymous/unresolvable offender identifiers the raw bytes of the
/// identifier string are used as a deterministic fallback.
///
/// # Security (AUDIT-01-F10)
/// The offender_id is CANONICALIZED before hashing, exactly like
/// [`crate::services::crypto::get_pubkey_from_user_id`] parses it:
/// all whitespace is stripped and the LAST `@did:key:z` marker wins.
/// Otherwise render variants of the same logical identity derive different
/// proof_ids and the import immunity/dedup rule (keyed on proof_id) can be
/// bypassed. Canonical inputs are unaffected (byte-for-byte compatible).
pub fn derive_proof_id(offender_id: &str, ds_tag: &str) -> Result<String, VoucherCoreError> {
    if offender_id.len() > 256 {
        return Err(VoucherCoreError::ProofImport(
            "Invalid offender_id length".to_string(),
        ));
    }
    let sanitized: String = offender_id.chars().filter(|c| !c.is_whitespace()).collect();
    let offender_pk_bytes = if let Some(pos) = sanitized.rfind("@did:key:z") {
        let did_b58 = &sanitized[pos + 10..];
        if did_b58.len() > 64 {
            return Err(VoucherCoreError::ProofImport(
                "Invalid offender_id did format".to_string(),
            ));
        }
        bs58::decode(did_b58).into_vec().map_err(|_| {
            VoucherCoreError::ProofImport("Invalid offender_id did format".to_string())
        })?
    } else if let Some(rest) = sanitized.strip_prefix("did:key:z") {
        if rest.len() > 64 {
            return Err(VoucherCoreError::ProofImport(
                "Invalid offender_id did format".to_string(),
            ));
        }
        bs58::decode(rest).into_vec().map_err(|_| {
            VoucherCoreError::ProofImport("Invalid offender_id did format".to_string())
        })?
    } else {
        // Fallback for anonymous offenders (Gossip soft proofs):
        // If there is no DID format, use the bytes of the offender_id string
        // as a replacement for the public key bytes. This enables deterministic
        // proof_id calculation even for conflicts where the identity of the
        // offender has not yet been mathematically extracted.
        sanitized.into_bytes()
    };

    let ds_tag_bytes = crate::services::crypto::decode_bs58_fixed::<32>(ds_tag, "ds_tag")
        .map_err(|_| VoucherCoreError::ProofImport("Invalid ds_tag format".to_string()))?;

    Ok(get_hash_from_slices(&[&offender_pk_bytes, &ds_tag_bytes]))
}

/// SECURITY GATE: Verifies the reporter signature of an imported proof.
///
/// The reporter must have signed the `proof_id` bytes with the permanent
/// identity key referenced by `reporter_id`. Without this gate anyone could
/// fabricate proofs to quarantine arbitrary vouchers remotely.
pub fn verify_reporter_signature(proof: &ProofOfDoubleSpend) -> Result<(), VoucherCoreError> {
    let reporter_pk = crate::services::crypto::get_pubkey_from_user_id(&proof.reporter_id)
        .map_err(|_| {
            VoucherCoreError::ProofImport(format!(
                "Cannot import proof: reporter_id '{}' is not a valid DID identity.",
                proof.reporter_id
            ))
        })?;
    let sig_bytes = crate::services::crypto::decode_bs58_fixed::<64>(
        &proof.reporter_signature,
        "reporter_signature",
    )
    .map_err(|e| {
        VoucherCoreError::ProofImport(format!(
            "Cannot import proof: invalid reporter_signature: {}",
            e
        ))
    })?;
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);

    if !verify_ed25519(&reporter_pk, proof.proof_id.as_bytes(), &signature) {
        return Err(VoucherCoreError::ProofImport(
            "Cannot import proof: reporter_signature does not verify over proof_id.".to_string(),
        ));
    }
    Ok(())
}

/// Matches all spend data available in both full transactions and fingerprints.
pub fn fingerprint_matches_transaction(fp: &TransactionFingerprint, tx: &Transaction) -> bool {
    tx.t_id == fp.t_id
        && tx.layer2_signature.as_deref() == Some(fp.layer2_signature.as_str())
        && tx.sender_ephemeral_pub.as_deref() == Some(fp.sender_ephemeral_pub.as_str())
        && tx.trap_data.as_ref().is_some_and(|t| {
            t.ds_tag == fp.ds_tag
                && t.commitment_c == fp.commitment_c
                && t.trap_p == fp.trap_p
                && t.sigma_c == fp.sigma_c
                && t.sigma_z_x == fp.sigma_z_x
                && t.sigma_z_h == fp.sigma_z_h
        })
        && (tx.t_type.contains("placeholder")
            || crate::services::l2_gateway::privacy_guard_commitment(tx.privacy_guard.as_deref())
                == fp.privacy_guard_hash)
}

/// SECURITY GATE: Structural collision validation for imported proofs.
///
/// Ensures the contained transactions form a genuine double spend on `(ds_tag, E)`
/// with distinct `t_id`s sharing `fork_point_prev_hash` and bound to `proof_id`.
pub fn verify_proof_structure(proof: &ProofOfDoubleSpend) -> Result<(), VoucherCoreError> {
    crate::services::crypto::decode_bs58_fixed::<32>(&proof.ds_tag, "ds_tag").map_err(|_| {
        VoucherCoreError::ProofImport(
            "Cannot import proof: invalid proof ds_tag format.".to_string(),
        )
    })?;

    let txs = &proof.conflicting_transactions;
    if txs.len() < 2 {
        return Err(VoucherCoreError::ProofImport(format!(
            "Cannot import proof: expected at least 2 conflicting transactions, found {}.",
            txs.len()
        )));
    }

    let mut seen_t_ids = std::collections::HashSet::new();
    let mut input_keys = std::collections::HashSet::new();
    let mut ds_tags = std::collections::HashSet::new();

    for tx in txs {
        input_keys.insert(tx.sender_ephemeral_pub.as_deref());
        if !seen_t_ids.insert(&tx.t_id) {
            return Err(VoucherCoreError::ProofImport(
                "Cannot import proof: duplicate t_id among conflicting transactions.".to_string(),
            ));
        }
        if tx.prev_hash != proof.fork_point_prev_hash {
            return Err(VoucherCoreError::ProofImport(
                "Cannot import proof: conflicting transactions do not share the fork point prev_hash.".to_string(),
            ));
        }

        if tx.t_type == "gossip_soft_placeholder" {
            let trap = tx.trap_data.as_ref().ok_or_else(|| {
                VoucherCoreError::ProofImport(
                    "Cannot import proof: gossip soft placeholder missing trap_data.".to_string(),
                )
            })?;
            let none = crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER;
            if trap.commitment_c == none && trap.trap_p == none && trap.sigma_c == none {
                return Err(VoucherCoreError::ProofImport(
                    "Cannot import proof: init placeholder cannot prove a spend collision."
                        .to_string(),
                ));
            }
            let expected_tag = if tx.prev_hash == trap.ds_tag {
                trap.ds_tag.clone()
            } else {
                crate::services::crypto::get_ds_tag(
                    &tx.prev_hash,
                    tx.sender_ephemeral_pub.as_deref().unwrap_or(""),
                )?
            };
            if trap.ds_tag != expected_tag {
                return Err(VoucherCoreError::ProofImport(
                    "Cannot import proof: gossip soft placeholder ds_tag does not match the fork point.".to_string(),
                ));
            }
            ds_tags.insert(trap.ds_tag.clone());
            let eph_pub_raw = tx.sender_ephemeral_pub.as_ref().ok_or_else(|| {
                VoucherCoreError::ProofImport(
                    "Cannot import proof: gossip soft placeholder missing sender_ephemeral_pub."
                        .to_string(),
                )
            })?;
            crate::services::crypto::decode_bs58_fixed::<32>(
                eph_pub_raw,
                "sender_ephemeral_pub",
            )
            .map_err(|_| {
                VoucherCoreError::ProofImport(
                    "Cannot import proof: gossip soft placeholder sender_ephemeral_pub must be 32 bytes."
                        .to_string(),
                )
            })?;
            continue;
        }

        let eph_pub_raw = tx.sender_ephemeral_pub.as_ref().ok_or_else(|| {
            VoucherCoreError::ProofImport(
                "Cannot import proof: conflicting transaction missing sender_ephemeral_pub."
                    .to_string(),
            )
        })?;
        let _ =
            crate::services::crypto::decode_bs58_fixed::<32>(eph_pub_raw, "sender_ephemeral_pub")
                .map_err(|e| VoucherCoreError::ProofImport(e.to_string()))?;

        let recomputed_ds_tag = crate::services::crypto::get_ds_tag(&tx.prev_hash, eph_pub_raw)
            .map_err(|e| VoucherCoreError::ProofImport(e.to_string()))?;
        if let Some(trap) = &tx.trap_data
            && trap.ds_tag != recomputed_ds_tag
        {
            return Err(VoucherCoreError::ProofImport(
                "Cannot import proof: trap_data.ds_tag does not match recomputed input tag."
                    .to_string(),
            ));
        }
        ds_tags.insert(recomputed_ds_tag);
    }

    if input_keys.len() != 1 || input_keys.contains(&None) {
        return Err(VoucherCoreError::ProofImport(
            "Conflicting evidence must share one ephemeral input key".into(),
        ));
    }
    if ds_tags.len() != 1 || !ds_tags.contains(&proof.ds_tag) {
        return Err(VoucherCoreError::ProofImport(
            "Cannot import proof: transactions do not collide on a single ds_tag matching proof.ds_tag."
                .to_string(),
        ));
    }
    if proof
        .fingerprints
        .iter()
        .any(|fp| fp.ds_tag != proof.ds_tag)
    {
        return Err(VoucherCoreError::ProofImport(
            "Cannot import proof: fingerprint ds_tag does not match proof.ds_tag.".to_string(),
        ));
    }
    let expected_proof_id = derive_proof_id(&proof.offender_id, &proof.ds_tag)?;
    if proof.proof_id != expected_proof_id {
        return Err(crate::Error::Wallet(
            crate::error::WalletError::InvariantViolation {
                message: "Cannot import proof: proof_id is inconsistent with offender/ds_tag data."
                    .to_string(),
            },
        ));
    }
    Ok(())
}

/// Creates a tamper-proof, portable proof (`ProofOfDoubleSpend`).
pub fn create_proof_of_double_spend(
    offender_id: String,
    fork_point_prev_hash: String,
    ds_tag: String,
    conflicting_transactions: Vec<Transaction>,
    deletable_at: String,
    reporter_identity: &UserIdentity,
    non_redeemable_test_voucher: bool,
) -> Result<ProofOfDoubleSpend, VoucherCoreError> {
    let proof_id = derive_proof_id(&offender_id, &ds_tag)?;
    let reporter_signature_bytes =
        sign_ed25519(&reporter_identity.signing_key, proof_id.as_bytes());
    let reporter_signature = bs58::encode(reporter_signature_bytes.to_bytes()).into_string();

    let proof = ProofOfDoubleSpend {
        fingerprints: Vec::new(),
        relay_evidence: None,
        proof_id,
        offender_id,
        fork_point_prev_hash,
        ds_tag,
        conflicting_transactions,
        deletable_at,
        reporter_id: reporter_identity.user_id.clone(),
        report_timestamp: get_current_timestamp(),
        reporter_signature,
        affected_voucher_name: None,
        voucher_standard_uuid: None,
        resolutions: None,
        non_redeemable_test_voucher,
    };

    Ok(proof)
}

/// Pure helper that merges new branch/fingerprint/placeholder-upgrade/metadata evidence from
/// `incoming` into `existing` for the same `(proof_id, ds_tag)`.
///
/// Guarantees:
/// - Never downgrades a real `fork_point_prev_hash` (`!= ds_tag`) to a placeholder `ds_tag`.
/// - Upgrades placeholder `gossip_soft_placeholder` transactions to real full transactions by `t_id`
///   and normalizes remaining placeholder `prev_hash` values so `verify_proof_structure` stays valid.
/// - Merges conflicting branches without dropping prior branches (enforcing `MAX_CONFLICT_BRANCHES`
///   while prioritizing `local_t_ids` and non-placeholder branches).
/// - Merges deduplicated fingerprints, longer `deletable_at`, missing display metadata, and
///   additional `resolutions` without overwriting existing endorsements.
pub fn merge_proof_of_double_spend(
    existing: &mut ProofOfDoubleSpend,
    mut incoming: ProofOfDoubleSpend,
    local_t_ids: &std::collections::HashSet<String>,
) -> Result<bool, VoucherCoreError> {
    if existing.proof_id != incoming.proof_id || existing.ds_tag != incoming.ds_tag {
        return Err(VoucherCoreError::ProofImport(
            "Cannot merge proofs with differing proof_id or ds_tag".to_string(),
        ));
    }

    let mut changed = false;

    // 1. Canonicalize fork_point_prev_hash: real prev_hash always beats placeholder (== ds_tag).
    let existing_has_real_prev = existing.fork_point_prev_hash != existing.ds_tag
        && existing
            .conflicting_transactions
            .iter()
            .any(|tx| tx.t_type != "gossip_soft_placeholder");
    let incoming_has_real_prev = incoming.fork_point_prev_hash != incoming.ds_tag
        && incoming
            .conflicting_transactions
            .iter()
            .any(|tx| tx.t_type != "gossip_soft_placeholder");

    if !existing_has_real_prev && incoming_has_real_prev {
        existing.fork_point_prev_hash = incoming.fork_point_prev_hash.clone();
        changed = true;
    }

    let canonical_prev_hash = existing.fork_point_prev_hash.clone();
    for tx in &mut existing.conflicting_transactions {
        if tx.t_type == "gossip_soft_placeholder" && tx.prev_hash != canonical_prev_hash {
            tx.prev_hash = canonical_prev_hash.clone();
            changed = true;
        }
    }
    for tx in &mut incoming.conflicting_transactions {
        if tx.t_type == "gossip_soft_placeholder" && tx.prev_hash != canonical_prev_hash {
            tx.prev_hash = canonical_prev_hash.clone();
        }
    }

    // 2. Merge conflicting transactions by t_id (real tx replaces placeholder).
    for in_tx in incoming.conflicting_transactions {
        if let Some(pos) = existing
            .conflicting_transactions
            .iter()
            .position(|tx| tx.t_id == in_tx.t_id)
        {
            if existing.conflicting_transactions[pos].t_type == "gossip_soft_placeholder"
                && in_tx.t_type != "gossip_soft_placeholder"
            {
                existing.conflicting_transactions[pos] = in_tx;
                changed = true;
            }
        } else {
            existing.conflicting_transactions.push(in_tx);
            changed = true;
        }
    }

    // 3. Merge and deduplicate fingerprints.
    let pre_fp_len = existing.fingerprints.len();
    for fp in incoming.fingerprints {
        if !existing
            .fingerprints
            .iter()
            .any(|e| same_spend_evidence(e, &fp))
        {
            existing.fingerprints.push(fp);
            changed = true;
        }
    }
    sort_and_dedup_fingerprints(&mut existing.fingerprints);
    if existing.fingerprints.len() != pre_fp_len {
        changed = true;
    }

    // 4. Enforce DoS cap (`MAX_CONFLICT_BRANCHES = 16`), prioritizing local branches and full txs.
    if existing.conflicting_transactions.len() > MAX_CONFLICT_BRANCHES {
        let mut prioritized = std::mem::take(&mut existing.conflicting_transactions);
        prioritized.sort_by(|a, b| {
            let key_a = (
                u8::from(!local_t_ids.contains(&a.t_id)),
                u8::from(a.t_type == "gossip_soft_placeholder"),
                a.t_id.as_str(),
            );
            let key_b = (
                u8::from(!local_t_ids.contains(&b.t_id)),
                u8::from(b.t_type == "gossip_soft_placeholder"),
                b.t_id.as_str(),
            );
            key_a.cmp(&key_b)
        });
        prioritized.truncate(MAX_CONFLICT_BRANCHES);
        prioritized.sort_by(|a, b| a.t_id.cmp(&b.t_id));
        existing.conflicting_transactions = prioritized;

        let kept_ids: std::collections::HashSet<&str> = existing
            .conflicting_transactions
            .iter()
            .map(|tx| tx.t_id.as_str())
            .collect();
        existing
            .fingerprints
            .retain(|fp| kept_ids.contains(fp.t_id.as_str()));
        changed = true;
    } else {
        existing
            .conflicting_transactions
            .sort_by(|a, b| a.t_id.cmp(&b.t_id));
    }

    // 5. Merge deletable_at (max valid RFC3339), non-empty metadata, and non-overwriting resolutions.
    if let Ok(in_dt) = DateTime::parse_from_rfc3339(&incoming.deletable_at) {
        let should_update = match DateTime::parse_from_rfc3339(&existing.deletable_at) {
            Ok(ex_dt) => in_dt > ex_dt,
            Err(_) => true,
        };
        if should_update {
            existing.deletable_at = incoming.deletable_at;
            changed = true;
        }
    }
    if existing
        .affected_voucher_name
        .as_deref()
        .is_none_or(str::is_empty)
        && let Some(name) = incoming.affected_voucher_name
        && !name.is_empty()
    {
        existing.affected_voucher_name = Some(name);
        changed = true;
    }
    if existing
        .voucher_standard_uuid
        .as_deref()
        .is_none_or(str::is_empty)
        && let Some(uuid) = incoming.voucher_standard_uuid
        && !uuid.is_empty()
    {
        existing.voucher_standard_uuid = Some(uuid);
        changed = true;
    }
    if let Some(in_res) = incoming.resolutions {
        let existing_res = existing.resolutions.get_or_insert_with(Vec::new);
        for r in in_res {
            if existing_res.len() >= MAX_RESOLUTION_ENDORSEMENTS {
                break;
            }
            let already_has = existing_res
                .iter()
                .any(|e| e.endorsement_id == r.endorsement_id || e.endorser_id == r.endorser_id);
            if !already_has {
                existing_res.push(r);
                changed = true;
            }
        }
        if existing_res.is_empty() {
            existing.resolutions = None;
        }
    }

    Ok(changed)
}

/// Creates and signs a resolution endorsement (`ResolutionEndorsement`) for an
/// existing conflict proof.
///
/// # Arguments
/// * `proof_id` - The ID of the `ProofOfDoubleSpend` being endorsed.
/// * `endorser_identity` - The identity of the participant confirming resolution.
/// * `notes` - An optional human-readable note (max `MAX_ENDORSEMENT_NOTES_BYTES` UTF-8 bytes).
///
/// # Returns
/// A `Result` containing the signed `ResolutionEndorsement`.
pub fn create_and_sign_resolution_endorsement(
    proof_id: &str,
    endorser_identity: &UserIdentity,
    notes: Option<String>,
) -> Result<ResolutionEndorsement, VoucherCoreError> {
    if notes
        .as_ref()
        .is_some_and(|n| n.len() > MAX_ENDORSEMENT_NOTES_BYTES)
    {
        return Err(VoucherCoreError::Wallet(
            crate::error::WalletError::EndorsementError {
                reason: format!(
                    "Endorsement notes exceed maximum length of {} bytes",
                    MAX_ENDORSEMENT_NOTES_BYTES
                ),
            },
        ));
    }

    let resolution_timestamp = get_current_timestamp();

    // 1. Create temporary object for hashing (without ID and signature)
    let endorsement_data = serde_json::json!({
        "proof_id": proof_id,
        "endorser_id": endorser_identity.user_id,
        "resolution_timestamp": resolution_timestamp,
        "notes": notes
    });

    // 2. Generate ID and signature
    let endorsement_id = get_hash(to_canonical_json(&endorsement_data)?);
    let signature_bytes = sign_ed25519(&endorser_identity.signing_key, endorsement_id.as_bytes());
    let endorser_signature = bs58::encode(signature_bytes.to_bytes()).into_string();

    // 3. Assemble final object
    Ok(ResolutionEndorsement {
        endorsement_id,
        proof_id: proof_id.to_string(),
        endorser_id: endorser_identity.user_id.clone(),
        resolution_timestamp,
        notes,
        endorser_signature,
    })
}

/// Verifies field bounds, timestamp syntax, canonical content hash (`endorsement_id`), and
/// Ed25519 signature of a [`ResolutionEndorsement`], returning the verified endorser public key.
pub(crate) fn verify_resolution_endorsement_integrity(
    endorsement: &ResolutionEndorsement,
) -> Result<ed25519_dalek::VerifyingKey, VoucherCoreError> {
    if endorsement
        .notes
        .as_ref()
        .is_some_and(|n| n.len() > MAX_ENDORSEMENT_NOTES_BYTES)
    {
        return Err(crate::Error::Wallet(
            crate::error::WalletError::EndorsementError {
                reason: format!(
                    "Cannot add endorsement: notes exceed maximum length of {} bytes.",
                    MAX_ENDORSEMENT_NOTES_BYTES
                ),
            },
        ));
    }
    if endorsement.resolution_timestamp.len() > MAX_ENDORSEMENT_TIMESTAMP_BYTES
        || DateTime::parse_from_rfc3339(&endorsement.resolution_timestamp).is_err()
    {
        return Err(crate::Error::Wallet(
            crate::error::WalletError::EndorsementError {
                reason: "Cannot add endorsement: resolution_timestamp must be valid RFC3339."
                    .to_string(),
            },
        ));
    }

    let expected_endorsement_id = get_hash(to_canonical_json(&serde_json::json!({
        "proof_id": endorsement.proof_id,
        "endorser_id": endorsement.endorser_id,
        "resolution_timestamp": endorsement.resolution_timestamp,
        "notes": endorsement.notes,
    }))?);
    if endorsement.endorsement_id != expected_endorsement_id {
        return Err(crate::Error::Wallet(
            crate::error::WalletError::InvariantViolation {
                message: "Cannot add endorsement: endorsement_id does not match canonical hash of endorsement fields"
                    .to_string(),
            },
        ));
    }

    let endorser_pk = crate::services::crypto::ValidatedUserId::parse_exact(
        &endorsement.endorser_id,
    )
    .map(|uid| *uid.public_key())
    .map_err(|_| {
        crate::Error::Wallet(crate::error::WalletError::InvariantViolation {
            message: format!(
                "Cannot add endorsement: endorser_id '{}' is not a resolvable DID identity.",
                endorsement.endorser_id
            ),
        })
    })?;
    let sig_bytes = crate::services::crypto::decode_bs58_fixed::<64>(
        &endorsement.endorser_signature,
        "endorser_signature",
    )
    .map_err(|e| {
        crate::Error::Wallet(crate::error::WalletError::InvariantViolation {
            message: format!("Cannot add endorsement: invalid endorser_signature: {}", e),
        })
    })?;
    let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes);
    if !verify_ed25519(
        &endorser_pk,
        endorsement.endorsement_id.as_bytes(),
        &signature,
    ) {
        return Err(crate::Error::Wallet(
            crate::error::WalletError::InvariantViolation {
                message: "Cannot add endorsement: endorser_signature does not verify over \
                 endorsement_id for the claimed endorser identity."
                    .to_string(),
            },
        ));
    }
    Ok(endorser_pk)
}

/// Checks proof linkage and non-self-forgiveness for an already integrity-verified
/// [`ResolutionEndorsement`].
///
/// Any non-offender participant (direct recipient, downstream offline victim, guarantor,
/// or community witness) may attach an advisory resolution endorsement. Self-endorsement
/// by `offender_id` is unconditionally rejected.
pub(crate) fn verify_resolution_endorsement_authorization(
    proof: &ProofOfDoubleSpend,
    endorsement: &ResolutionEndorsement,
    endorser_pk: &ed25519_dalek::VerifyingKey,
) -> Result<(), VoucherCoreError> {
    if endorsement.proof_id != proof.proof_id {
        return Err(crate::Error::Wallet(
            crate::error::WalletError::InvariantViolation {
                message: "Cannot add endorsement: endorsement proof_id does not match target proof"
                    .to_string(),
            },
        ));
    }

    let is_offender_pk = crate::services::crypto::get_pubkey_from_user_id(&proof.offender_id)
        .ok()
        .as_ref()
        == Some(endorser_pk);

    if is_offender_pk {
        return Err(VoucherCoreError::Validation(
            crate::error::ValidationError::SecurityViolation(
                "Cannot add endorsement: offender cannot endorse their own conflict resolution"
                    .to_string(),
            ),
        ));
    }

    Ok(())
}

/// Verifies integrity, proof binding, and non-self-forgiveness of a [`ResolutionEndorsement`]
/// for a target [`ProofOfDoubleSpend`], returning the verified endorser public key.
pub(crate) fn verify_resolution_endorsement_for_proof_key(
    proof: &ProofOfDoubleSpend,
    endorsement: &ResolutionEndorsement,
) -> Result<ed25519_dalek::VerifyingKey, VoucherCoreError> {
    let endorser_pk = verify_resolution_endorsement_integrity(endorsement)?;
    verify_resolution_endorsement_authorization(proof, endorsement, &endorser_pk)?;
    Ok(endorser_pk)
}

/// Removes all expired fingerprints from non-critical stores.
///
/// # V5 Protocol (Alt-Fingerprint Purge)
/// Foreign fingerprints that fail the V5 signature gate (unauthenticated or
/// tampered entries) are purged as well: they cannot be authenticated and
/// must never participate in instant-proof conflict resolution.
/// Returns the number of removed entries.
pub fn cleanup_known_fingerprints(known_fingerprints: &mut KnownFingerprints) -> usize {
    let now = chrono::Utc::now();
    let mut count: usize = 0;
    known_fingerprints.foreign_fingerprints.retain(|_, fps| {
        let before = fps.len();
        fps.retain(|fp| {
            DateTime::parse_from_rfc3339(&fp.deletable_at)
                .is_ok_and(|dt| dt.with_timezone(&chrono::Utc) > now)
                && !is_init_fingerprint(fp)
                && verify_fingerprint_signature(fp)
        });
        count += before - fps.len();
        !fps.is_empty()
    });
    count
}

/// Cleans up the persistent fingerprint history based on a longer retention period.
/// Returns the number of removed entries.
pub fn cleanup_expired_histories(
    own_fingerprints: &mut OwnFingerprints,
    known_fingerprints: &mut KnownFingerprints,
    now: &DateTime<chrono::Utc>,
    grace_period: &chrono::Duration,
) -> usize {
    let mut count: usize = 0;
    own_fingerprints.history.retain(|_, fps| {
        let before = fps.len();
        fps.retain(|fp| {
            if let Ok(valid_until) = DateTime::parse_from_rfc3339(&fp.deletable_at)
                .map(|dt| dt.with_timezone(&chrono::Utc))
            {
                return match valid_until.checked_add_signed(*grace_period) {
                    Some(purge_date) => *now < purge_date,
                    None => true,
                };
            }
            true // In case of a parse error, keep it to be safe
        });
        count += before - fps.len();
        !fps.is_empty()
    });
    known_fingerprints.local_history.retain(|_, fps| {
        let before = fps.len();
        fps.retain(|fp| {
            if let Ok(valid_until) = DateTime::parse_from_rfc3339(&fp.deletable_at)
                .map(|dt| dt.with_timezone(&chrono::Utc))
            {
                return match valid_until.checked_add_signed(*grace_period) {
                    Some(purge_date) => *now < purge_date,
                    None => true,
                };
            }
            true // In case of a parse error, keep it to be safe
        });
        count += before - fps.len();
        !fps.is_empty()
    });
    count
}

/// SECURITY (HMSEC-SA06-15): Neutral wire marker that replaces the
/// voucher-derived retention timestamp in the GOSSIP WIRE FORMAT (export
/// blobs and forwarded bundle fingerprints). All transactions of one voucher
/// family share the same coarse voucher-validity-derived deadline; publishing
/// it verbatim lets passive observers cluster anonymous spends into origin
/// families. The exact value remains strictly local for retention cleanup.
pub const NEUTRAL_WIRE_DEADLINE: &str = "";

/// SECURITY (HMSEC-SA06-15): Uniform local retention period assigned to
/// FOREIGN fingerprints at ingress. Wire deadlines are untrusted (they may be
/// attacker-chosen to poison retention or to leak voucher validity); every
/// admitted foreign fingerprint receives this locally chosen deadline so the
/// existing string-comparison cleanup keeps working without carrying any
/// sender-controlled time information.
pub const FOREIGN_FINGERPRINT_RETENTION_DAYS: i64 = 180;

/// Replaces a foreign fingerprint's wire retention claim with the uniform
/// locally chosen deadline ([`FOREIGN_FINGERPRINT_RETENTION_DAYS`]).
///
/// Public because the bundle-gossip ingress path
/// (`wallet::conflict_handler::process_received_fingerprints`) applies the
/// same rule as [`import_foreign_fingerprints`].
pub fn assign_local_retention_to_wire_entry(fp: &mut TransactionFingerprint) {
    let deadline = chrono::Utc::now() + chrono::Duration::days(FOREIGN_FINGERPRINT_RETENTION_DAYS);
    fp.deletable_at = deadline.to_rfc3339_opts(SecondsFormat::Micros, true);
}

/// Serializes the history of own sent transactions for export.
pub fn export_own_fingerprints(
    own_fingerprints: &OwnFingerprints,
) -> Result<Vec<u8>, VoucherCoreError> {
    // NOTE: The entire non-init spend history is exported, as this is the most
    // valuable information for matching with peers. Genesis (`init`) entries
    // carry `"none"/"none"` placeholders and no gossip detection value, so they
    // must never leave the wallet.
    //
    // SECURITY (HMSEC-SA06-15): The gossip wire format must not carry the
    // voucher-derived retention timestamps: all spends of one voucher family
    // share the identical coarse deadline, which would let passive observers
    // link family members across hops. Egress neutralizes the field; receivers
    // assign their own uniform local retention at ingress
    // ([`import_foreign_fingerprints`]).
    let mut sanitized = own_fingerprints.history.clone();
    for fps in sanitized.values_mut() {
        fps.retain(|fp| !is_init_fingerprint(fp));
        for fp in fps.iter_mut() {
            fp.deletable_at = NEUTRAL_WIRE_DEADLINE.to_string();
        }
    }
    sanitized.retain(|_, fps| !fps.is_empty());
    Ok(serde_json::to_vec(&sanitized)?)
}

/// Imports and merges foreign fingerprints into memory.
///
/// # V5 Protocol (Ingress Gate)
/// Only self-authenticating fingerprints are accepted: entries must carry a
/// valid SST V5 Sigma proof, a valid `layer2_signature` over `HMC_TX_AUTH_V5`, and
/// must not be genesis ('init') fingerprints (no detection value). Invalid
/// entries are silently dropped.
///
/// # Security (AUDIT-01-F11 / bucket-stuffing): content-addressed buckets
/// The transport map key of an export blob is ATTACKER-controlled and must
/// never become the bucket identity. Otherwise two genuine fingerprints from
/// DIFFERENT inputs (different `ds_tag`s) can be stuffed under one foreign
/// key, fabricating a "collision" that drives the offline Earliest-Wins race
/// and quarantines innocent active vouchers (`Lost offline race`). Imported
/// entries are therefore re-keyed by their CONTENT (`fp.ds_tag`) exactly like
/// every other ingress path (`process_received_fingerprints`,
/// `scan_and_rebuild_fingerprints`). Legitimate exports already use
/// `ds_tag` keys and are unaffected; coherent buckets collapse to their
/// single genuine member and can no longer form cross-voucher conflicts.
pub fn import_foreign_fingerprints(
    known_fingerprints: &mut KnownFingerprints,
    data: &[u8],
) -> Result<usize, VoucherCoreError> {
    import_foreign_fingerprints_with_local_keys(known_fingerprints, data, None)
}

pub(crate) fn import_foreign_fingerprints_with_local_keys(
    known_fingerprints: &mut KnownFingerprints,
    data: &[u8],
    local_input_keys: Option<&HashMap<String, std::collections::HashSet<String>>>,
) -> Result<usize, VoucherCoreError> {
    const MAX_RAW_IMPORT_BYTES: usize = 1024 * 1024;
    if data.len() > MAX_RAW_IMPORT_BYTES {
        return Err(VoucherCoreError::InvalidPayload(
            "Import payload exceeds maximum size".into(),
        ));
    }
    let incoming: HashMap<String, Vec<TransactionFingerprint>> = serde_json::from_slice(data)?;
    let mut new_count = 0;
    let mut rejected_count = 0usize;
    let mut current_total_foreign: usize = known_fingerprints
        .foreign_fingerprints
        .values()
        .map(|v| v.len())
        .sum();
    for (_transport_key, fps) in incoming {
        for mut fp in fps {
            if is_init_fingerprint(&fp) || !verify_fingerprint_signature(&fp) {
                rejected_count += 1;
                continue;
            }
            // SECURITY (HMSEC-SA06-15): the wire deadline is untrusted
            // (neutralized by honest peers, attacker-chosen otherwise). It is
            // replaced with the uniform local retention deadline BEFORE any
            // comparison or storage.
            assign_local_retention_to_wire_entry(&mut fp);
            // SECURITY (AUDIT-01-F11): the bucket identity is ALWAYS the
            // fingerprint's own ds_tag — never the transport map key.
            // SECURITY (WH4-01-203 + AUDIT-00-WILDCARD-19): check caps BEFORE
            // borrowing the entry mutably, to avoid double-borrow and to
            // enforce both per-bucket and global limits.
            if let Some(local_fps) = known_fingerprints.local_history.get(&fp.ds_tag)
                && !local_fps
                    .iter()
                    .any(|local| local.sender_ephemeral_pub == fp.sender_ephemeral_pub)
            {
                rejected_count += 1;
                continue;
            }
            if let Some(keys_map) = local_input_keys
                && let Some(keys) = keys_map.get(&fp.ds_tag)
                && !keys.contains(&fp.sender_ephemeral_pub)
            {
                rejected_count += 1;
                continue;
            }
            if current_total_foreign >= MAX_TOTAL_FOREIGN_FINGERPRINTS {
                rejected_count += 1;
                continue;
            }
            let entry = known_fingerprints
                .foreign_fingerprints
                .entry(fp.ds_tag.clone())
                .or_default();
            if entry.len() >= MAX_FOREIGN_BUCKET_CAP {
                rejected_count += 1;
                continue;
            }
            // Dedupe: identical evidence (same t_id AND all signature-bound
            // fields) is a replay — drop it. A same-t_id entry with DIVERGENT
            // signature-bound fields (trap shards, encrypted timestamp,
            // layer2_signature, privacy_guard_hash) is equivocation / guard-
            // equivocation evidence (HMSEC-SA04-08) and MUST be retained so
            // `has_equivocation` in `check_for_double_spend` can observe it.
            // `deletable_at` is excluded: it is the locally assigned uniform
            // retention deadline and legitimately differs per import session.
            // Retain non-identical same-t_id entries as equivocation / guard-equivocation
            // evidence (HMSEC-SA04-08) so `has_equivocation` can detect fraud.
            let is_exact_duplicate = entry.iter().any(|e| same_spend_evidence(e, &fp));
            if is_exact_duplicate {
                rejected_count += 1;
                continue;
            }
            entry.push(fp);
            new_count += 1;
            current_total_foreign += 1;
        }
    }
    known_fingerprints
        .foreign_fingerprints
        .retain(|_, fps| !fps.is_empty());
    log::debug!(
        "import_foreign_fingerprints: {} accepted, {} rejected/duplicate",
        new_count,
        rejected_count
    );
    Ok(new_count)
}

/// Derives deterministic 128-bit XOR key for L2 timestamp obfuscation from (prev_hash, t_id).
fn derive_timestamp_xor_key(transaction: &Transaction) -> Result<u128, VoucherCoreError> {
    let prev_hash_bytes =
        crate::services::crypto::decode_bs58_fixed::<32>(&transaction.prev_hash, "prev_hash")
            .map_err(|_| VoucherCoreError::Fingerprint("Invalid prev_hash format".to_string()))?;
    let t_id_bytes = crate::services::crypto::decode_bs58_fixed::<32>(&transaction.t_id, "t_id")?;

    let key_hash =
        crate::services::crypto::get_raw_hash_from_slices(&[&prev_hash_bytes, &t_id_bytes]);
    let key_bytes: [u8; 16] = key_hash[..16]
        .try_into()
        .expect("32-byte digest always contains at least 16 bytes");
    Ok(u128::from_le_bytes(key_bytes))
}

/// Encrypts the timestamp of a transaction for use in an L2 context.
///
/// Encryption is performed via XOR with a key that is deterministically derived from the
/// transaction itself. This ensures that anyone who possesses the
/// conflicting transactions can decrypt the timestamp.
///
/// # Arguments
/// * `transaction` - The transaction whose timestamp is to be encrypted.
///
/// # Returns
/// A `u128` value representing the encrypted timestamp in nanoseconds.
pub fn encrypt_transaction_timestamp(transaction: &Transaction) -> Result<u128, VoucherCoreError> {
    let nanos = DateTime::parse_from_rfc3339(&transaction.t_time)
        .map_err(|e| {
            VoucherCoreError::InvalidTimestamp(format!("Failed to parse timestamp: {}", e))
        })?
        .timestamp_nanos_opt()
        .ok_or_else(|| {
            VoucherCoreError::InvalidTimestamp(
                "Invalid timestamp for nanosecond conversion".to_string(),
            )
        })? as u128;

    let key = derive_timestamp_xor_key(transaction)?;

    Ok(nanos ^ key)
}

/// Decrypts the timestamp of a transaction that was encrypted with `encrypt_transaction_timestamp`.
///
/// Since encryption is based on XOR, the decryption function is identical.
///
/// # Arguments
/// * `transaction` - The transaction to which the timestamp belongs.
/// * `encrypted_nanos` - The encrypted timestamp in nanoseconds (`u128`).
///
/// # Returns
/// The original decrypted timestamp in nanoseconds.
pub fn decrypt_transaction_timestamp(
    transaction: &Transaction,
    encrypted_nanos: u128,
) -> Result<u128, VoucherCoreError> {
    let key = derive_timestamp_xor_key(transaction)?;

    Ok(encrypted_nanos ^ key)
}
