use crate::error::{ValidationError, VoucherCoreError};
use crate::models::voucher::{Transaction, Voucher};
use crate::models::voucher_standard_definition::{PrivacyMode, VoucherStandardDefinition};
use crate::services::crypto::{get_hash, get_hash_from_slices};
use crate::services::utils::to_canonical_json;
use ed25519_dalek::Signature;
use rust_decimal::Decimal;
use std::str::FromStr;

/// SECURITY (AUDIT-W4-INT-502): parses an RFC 3339 timestamp into an instant
/// for ordering comparisons. Chain time-ordering invariants must hold on
/// parsed INSTANTS, not on raw strings: RFC 3339 allows arbitrary UTC
/// offsets, so lexicographic string comparison does not imply chronological
/// order (e.g. `"2026-01-02T00:00:00Z"` vs `"2026-01-01T23:59:59-14:00"`).
/// Unparseable timestamps are rejected fail-closed.
pub(crate) fn parse_rfc3339_instant(
    timestamp: &str,
    entity: &str,
    id: &str,
) -> Result<chrono::DateTime<chrono::FixedOffset>, VoucherCoreError> {
    chrono::DateTime::parse_from_rfc3339(timestamp).map_err(|_| {
        ValidationError::InvalidTimeOrder {
            entity: entity.to_string(),
            id: id.to_string(),
            time1: timestamp.to_string(),
            time2: "unparseable RFC 3339 timestamp".to_string(),
        }
        .into()
    })
}

pub fn validate_privacy_mode(
    voucher: &Voucher,
    mode: &PrivacyMode,
) -> Result<(), VoucherCoreError> {
    for (i, tx) in voucher.transactions.iter().enumerate() {
        if i == 0 {
            if tx.sender_id.is_none() {
                return Err(ValidationError::InvalidTransaction(
                    "Init transaction must always have a sender_id (creator).".to_string(),
                )
                .into());
            }
            continue;
        }

        if tx.recipient_id.trim() != tx.recipient_id {
            return Err(ValidationError::InvalidTransaction(
                format!("Transaction {} has recipient_id with leading/trailing whitespace (obfuscation attempt).", tx.t_id)
            ).into());
        }

        match mode {
            PrivacyMode::Public => {
                match &tx.sender_id {
                    None => {
                        return Err(ValidationError::PrivacyModeViolation {
                            t_id: tx.t_id.clone(),
                            reason: "Missing sender_id in 'public' mode.".to_string(),
                        }
                        .into());
                    }
                    Some(id) if id == crate::models::voucher::ANONYMOUS_ID => {
                        return Err(ValidationError::PrivacyModeViolation {
                            t_id: tx.t_id.clone(),
                            reason: "Explicit anonymous sender_id in 'public' mode.".to_string(),
                        }
                        .into());
                    }
                    Some(id) => {
                        crate::services::crypto::ValidatedUserId::parse_exact(id).map_err(|e| {
                            ValidationError::InvalidTransaction(format!(
                                "Transaction {} has invalid public sender_id '{}': {}",
                                tx.t_id, id, e
                            ))
                        })?;
                    }
                }
                if tx.recipient_id == crate::models::voucher::ANONYMOUS_ID {
                    return Err(ValidationError::PrivacyModeViolation {
                        t_id: tx.t_id.clone(),
                        reason: "Anonymous recipient_id in 'public' mode.".to_string(),
                    }
                    .into());
                }
                crate::services::crypto::ValidatedUserId::parse_exact(&tx.recipient_id).map_err(
                    |e| {
                        ValidationError::InvalidTransaction(format!(
                            "Transaction {} has invalid recipient_id '{}' in 'public' mode: {}",
                            tx.t_id, tx.recipient_id, e
                        ))
                    },
                )?;
            }
            PrivacyMode::Stealth => {
                if tx.sender_id.is_some() {
                    return Err(ValidationError::PrivacyModeViolation {
                        t_id: tx.t_id.clone(),
                        reason: "Explicit sender_id in 'stealth' mode.".to_string(),
                    }
                    .into());
                }
                if tx.sender_identity_signature.is_some() {
                    return Err(ValidationError::PrivateSignatureLeak {
                        t_id: tx.t_id.clone(),
                    }
                    .into());
                }
                if tx.recipient_id != crate::models::voucher::ANONYMOUS_ID {
                    return Err(ValidationError::PrivacyModeViolation {
                        t_id: tx.t_id.clone(),
                        reason: format!(
                            "Non-anonymous recipient_id ('{}') in 'stealth' mode. DIDs are strictly forbidden.",
                            tx.recipient_id
                        ),
                    }.into());
                }
            }
            PrivacyMode::Flexible => {
                if tx.recipient_id.contains(':') || tx.recipient_id.contains('@') {
                    return Err(ValidationError::PrivacyModeViolation {
                        t_id: tx.t_id.clone(),
                        reason: format!(
                            "Identity leak detected: recipient_id ('{}') contains DID markers in 'flexible' mode.",
                            tx.recipient_id
                        ),
                    }.into());
                }
                if tx.recipient_id != crate::models::voucher::ANONYMOUS_ID {
                    return Err(ValidationError::PrivacyModeViolation {
                        t_id: tx.t_id.clone(),
                        reason: format!(
                            "Non-anonymous recipient_id ('{}') in 'flexible' mode.",
                            tx.recipient_id
                        ),
                    }
                    .into());
                }
                match &tx.sender_id {
                    None => {}
                    Some(id) if id == crate::models::voucher::ANONYMOUS_ID => {
                        return Err(ValidationError::PrivacyModeViolation {
                            t_id: tx.t_id.clone(),
                            reason: "Explicit anonymous sender_id in 'flexible' mode.".to_string(),
                        }
                        .into());
                    }
                    Some(id) => {
                        crate::services::crypto::ValidatedUserId::parse_exact(id).map_err(|e| {
                            ValidationError::InvalidTransaction(format!(
                                "Transaction {} has invalid sender_id '{}' in 'flexible' mode: {}",
                                tx.t_id, id, e
                            ))
                        })?;
                    }
                }
                if tx.sender_id.is_none() && tx.sender_identity_signature.is_some() {
                    return Err(ValidationError::FlexibleModeIdentityInconsistency {
                        t_id: tx.t_id.clone(),
                    }
                    .into());
                }
            }
        }
    }
    Ok(())
}

pub fn verify_transactions(
    voucher: &Voucher,
    standard: &VoucherStandardDefinition,
) -> Result<(), VoucherCoreError> {
    if voucher.transactions.is_empty() {
        return Err(VoucherCoreError::Validation(
            ValidationError::InvalidTransaction("Transaction list is empty.".to_string()),
        ));
    }

    if voucher.hop_depth() > crate::models::voucher::MAX_PATH_DEPTH {
        return Err(ValidationError::HopLimitExceeded {
            depth: voucher.hop_depth(),
            max: crate::models::voucher::MAX_PATH_DEPTH,
        }
        .into());
    }

    let allowed_decimal_places = standard.immutable.features.amount_decimal_places as u32;

    for (i, tx) in voucher.transactions.iter().enumerate() {
        let amt = Decimal::from_str(&tx.amount)?;
        let amt_scale = amt.normalize().scale();
        if amt_scale > allowed_decimal_places {
            return Err(ValidationError::InvalidAmountPrecision {
                path: if tx.t_type == "init" {
                    "nominal_value.amount".to_string()
                } else {
                    format!("transactions[{}].amount", i)
                },
                max_places: allowed_decimal_places as u8,
                found: amt_scale,
            }
            .into());
        }
        if let Some(rem) = &tx.sender_remaining_amount {
            let rem_amt = Decimal::from_str(rem)?;
            let rem_scale = rem_amt.normalize().scale();
            if rem_scale > allowed_decimal_places {
                return Err(ValidationError::InvalidAmountPrecision {
                    path: format!("transactions[{}].sender_remaining_amount", i),
                    max_places: allowed_decimal_places as u8,
                    found: rem_scale,
                }
                .into());
            }
        }
    }

    let init_tx = voucher.transactions.first().ok_or_else(|| {
        VoucherCoreError::Validation(ValidationError::InvalidTransaction(
            "Transaction list is empty.".to_string(),
        ))
    })?;
    let layer2_voucher_id = crate::services::l2_gateway::extract_layer2_voucher_id(voucher)?;

    verify_transaction_basics(init_tx, voucher, true)?;
    verify_transaction_integrity_and_signature(init_tx, &layer2_voucher_id)?;
    verify_transaction_output_anchors(init_tx)?;

    let mut last_tx_hash = get_hash(to_canonical_json(init_tx)?);
    let mut last_tx_time = init_tx.t_time.clone();

    let valid_until_dt = chrono::DateTime::parse_from_rfc3339(&voucher.valid_until)
        .map_err(|_| ValidationError::InvalidDateLogic {
            creation: voucher.creation_date.clone(),
            valid_until: voucher.valid_until.clone(),
        })?
        .with_timezone(&chrono::Utc);

    let mut valid_previous_outputs = vec![Decimal::from_str(&init_tx.amount)?];
    let mut redeem_depth: Option<usize> = None;

    for (i, tx) in voucher.transactions.iter().enumerate().skip(1) {
        let prev_tx = &voucher.transactions[i - 1];

        let tx_time_dt = parse_rfc3339_instant(&tx.t_time, "Transaction", &tx.t_id)?
            .with_timezone(&chrono::Utc);
        if tx.t_type != "redeem" && tx_time_dt >= valid_until_dt {
            return Err(ValidationError::VoucherExpired {
                valid_until: voucher.valid_until.clone(),
                tx_time: tx.t_time.clone(),
            }
            .into());
        }

        if let Some(r_depth) = redeem_depth {
            return Err(ValidationError::TransactionAfterRedeemForbidden {
                depth: i,
                redeem_depth: r_depth,
            }
            .into());
        }
        if tx.t_type == "redeem" || tx.t_type == "claim" {
            redeem_depth = Some(i);
        }

        let is_to_creator = if let Some(creator_id) = &voucher.creator_profile.id {
            if tx.recipient_id == *creator_id {
                true
            } else if tx.recipient_id.contains(':') && creator_id.contains(':') {
                matches!(
                    (
                        crate::services::crypto::get_pubkey_from_user_id(&tx.recipient_id),
                        crate::services::crypto::get_pubkey_from_user_id(creator_id),
                    ),
                    (Ok(a), Ok(b)) if a == b
                )
            } else {
                false
            }
        } else {
            false
        };

        if is_to_creator && tx.t_type == "transfer" {
            if i >= crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD {
                return Err(ValidationError::RedeemRequiredInConsolidationZone {
                    depth: i,
                    threshold: crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD,
                }
                .into());
            }

            let min_duration_str = &standard
                .immutable
                .issuance
                .issuance_minimum_validity_duration;
            if !min_duration_str.is_empty() {
                let tx_time_dt = parse_rfc3339_instant(&tx.t_time, "Transaction", &tx.t_id)?
                    .with_timezone(&chrono::Utc);
                let min_required_dt =
                    crate::services::utils::add_iso8601_duration(tx_time_dt, min_duration_str)?;
                let valid_until_dt = chrono::DateTime::parse_from_rfc3339(&voucher.valid_until)
                    .map_err(|_| ValidationError::InvalidDateLogic {
                        creation: voucher.creation_date.clone(),
                        valid_until: voucher.valid_until.clone(),
                    })?
                    .with_timezone(&chrono::Utc);
                if valid_until_dt < min_required_dt {
                    return Err(ValidationError::RedeemRequiredForExpiredIssuance {
                        valid_until: voucher.valid_until.clone(),
                        min_required: min_required_dt.to_rfc3339(),
                    }
                    .into());
                }
            }
        }

        if i >= crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD {
            if tx.t_type == "split" {
                return Err(ValidationError::SplitForbiddenInConsolidationZone {
                    depth: i,
                    max_split_depth: crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD,
                }
                .into());
            }
            // SECURITY (AUDIT-00-WILDCARD — novel SAI recirculation bypass):
            // Use pubkey equality (prefix-tolerant) instead of raw string equality.
            // A voucher issued by `did:key:zABC` and later spent by
            // `evil@did:key:zABC` is the same key — string check would miss it,
            // letting the issuer `transfer` past the consolidation threshold
            // instead of being forced to `redeem`.
            let is_issuer = if let (Some(sid), Some(cid)) = (
                tx.sender_id.as_deref(),
                voucher.creator_profile.id.as_deref(),
            ) {
                if sid == cid {
                    true
                } else if sid.contains(':') && cid.contains(':') {
                    matches!(
                        (
                            crate::services::crypto::get_pubkey_from_user_id(sid),
                            crate::services::crypto::get_pubkey_from_user_id(cid),
                        ),
                        (Ok(a), Ok(b)) if a == b
                    )
                } else {
                    false
                }
            } else {
                false
            };
            if is_issuer {
                return Err(ValidationError::IssuerRecirculationForbidden {
                    depth: i,
                    threshold: crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD,
                }
                .into());
            }
        }
        if let Some(min_str) = &standard.immutable.features.min_transfer_amount {
            let min_amt = Decimal::from_str(min_str)?;
            let amt = Decimal::from_str(&tx.amount)?;
            if amt < min_amt {
                return Err(ValidationError::MinTransferAmountViolated {
                    amount: tx.amount.clone(),
                    min_allowed: min_str.clone(),
                }
                .into());
            }
            if tx.t_type == "split" {
                if let Some(rem) = &tx.sender_remaining_amount {
                    let rem_amt = Decimal::from_str(rem)?;
                    if rem_amt < min_amt {
                        return Err(ValidationError::MinTransferAmountViolated {
                            amount: rem.clone(),
                            min_allowed: min_str.clone(),
                        }
                        .into());
                    }
                }
            }
        }

        verify_transaction_basics(tx, voucher, false)?;
        verify_transaction_integrity_and_signature(tx, &layer2_voucher_id)?;
        verify_transaction_output_anchors(tx)?;

        if tx.prev_hash != last_tx_hash {
            return Err(ValidationError::InvalidTransaction(
                "Transaction chain broken: prev_hash does not match hash of previous transaction."
                    .to_string(),
            )
            .into());
        }
        // SECURITY (AUDIT-W4-INT-502): compare parsed instants, not raw
        // RFC 3339 strings (offset confusion would defeat string ordering).
        if parse_rfc3339_instant(&tx.t_time, "Transaction", &tx.t_id)?
            <= parse_rfc3339_instant(&last_tx_time, "Transaction", &tx.t_id)?
        {
            return Err(ValidationError::InvalidTimeOrder {
                entity: "Transaction".to_string(),
                id: tx.t_id.clone(),
                time1: last_tx_time,
                time2: tx.t_time.clone(),
            }
            .into());
        }

        let current_amount = Decimal::from_str(&tx.amount)?;
        let current_remainder = if let Some(rem) = &tx.sender_remaining_amount {
            Decimal::from_str(rem)?
        } else {
            Decimal::ZERO
        };
        // SECURITY (HMC-SEC-04-02): Both amounts are attacker-controlled and
        // their sum may exceed the Decimal range. The addition must be checked
        // BEFORE the conservation comparison, otherwise rust_decimal panics
        // instead of rejecting the hostile chain.
        let total_input_needed = match current_amount.checked_add(current_remainder) {
            Some(sum) => sum,
            None => {
                return Err(ValidationError::InsufficientFundsInChain {
                    user_id: tx
                        .sender_id
                        .clone()
                        .unwrap_or_else(|| crate::models::voucher::ANONYMOUS_ID.to_string()),
                    needed: format!(
                        "overflow (amount {} + remaining {})",
                        current_amount, current_remainder
                    ),
                    available: valid_previous_outputs
                        .iter()
                        .map(|d| d.to_string())
                        .collect::<Vec<_>>()
                        .join(" or "),
                }
                .into());
            }
        };

        let mut match_found = false;
        for valid_out in &valid_previous_outputs {
            if total_input_needed.normalize() == valid_out.normalize() {
                match_found = true;
                break;
            }
        }

        if !match_found {
            return Err(ValidationError::InsufficientFundsInChain {
                user_id: tx
                    .sender_id
                    .clone()
                    .unwrap_or_else(|| crate::models::voucher::ANONYMOUS_ID.to_string()),
                needed: total_input_needed.to_string(),
                available: valid_previous_outputs
                    .iter()
                    .map(|d| d.to_string())
                    .collect::<Vec<_>>()
                    .join(" or "),
            }
            .into());
        }

        valid_previous_outputs.clear();
        valid_previous_outputs.push(current_amount);
        if let Some(rem) = &tx.sender_remaining_amount {
            valid_previous_outputs.push(Decimal::from_str(rem)?);
        }

        if let Some(revealed_pub) = &tx.sender_ephemeral_pub {
            let pub_bytes =
                crate::services::crypto::decode_bs58_fixed::<32>(revealed_pub, "revealed_pub")?;
            let hash_pub = get_hash(pub_bytes);
            let (correct_anchor, expected_commit_anchor, owner) =
                if prev_tx.receiver_ephemeral_pub_hash.as_ref() == Some(&hash_pub) {
                    (
                        prev_tx.receiver_ephemeral_pub_hash.as_ref(),
                        prev_tx.receiver_commitment_hash.as_ref(),
                        Some(prev_tx.recipient_id.as_str()),
                    )
                } else if prev_tx.change_ephemeral_pub_hash.as_ref() == Some(&hash_pub) {
                    (
                        prev_tx.change_ephemeral_pub_hash.as_ref(),
                        prev_tx.change_commitment_hash.as_ref(),
                        prev_tx.sender_id.as_deref(),
                    )
                } else {
                    (None, None, None)
                };
            if let (Some(owner), Some(sender)) = (owner, tx.sender_id.as_deref()) {
                if let Ok(owner_pk) = crate::services::crypto::get_pubkey_from_user_id(owner) {
                    if owner_pk != crate::services::crypto::get_pubkey_from_user_id(sender)? {
                        return Err(ValidationError::InvalidTransaction(
                            "Public sender differs from the spent output owner".into(),
                        )
                        .into());
                    }
                }
            }

            if correct_anchor.is_none() {
                return Err(ValidationError::InvalidTransaction(
                    "P2PKH chain broken: sender_ephemeral_pub does not match any previous anchor."
                        .to_string(),
                )
                .into());
            }

            // SST V5: EVERY spend hop (1..=k) MUST carry a valid Pedersen-VRF Sigma proof
            // and open to the spent output's Pedersen commitment C hash.
            let trap = tx
                .trap_data
                .as_ref()
                .ok_or_else(|| ValidationError::InvalidSstProof {
                    t_id: tx.t_id.clone(),
                    reason: "Spend transaction missing required SST V5 trap_data".to_string(),
                })?;

            if trap.ds_tag.contains(':')
                || trap.ds_tag.contains('@')
                || trap.commitment_c.contains(':')
                || trap.commitment_c.contains('@')
                || trap.trap_p.contains(':')
                || trap.trap_p.contains('@')
                || trap.sigma_c.contains(':')
                || trap.sigma_c.contains('@')
                || trap.sigma_z_x.contains(':')
                || trap.sigma_z_x.contains('@')
                || trap.sigma_z_h.contains(':')
                || trap.sigma_z_h.contains('@')
            {
                return Err(ValidationError::InvalidSstProof {
                    t_id: tx.t_id.clone(),
                    reason: "Forbidden DID markers in SST V5 trap_data".to_string(),
                }
                .into());
            }

            let _ = crate::services::crypto::decode_bs58_fixed::<32>(&trap.ds_tag, "ds_tag")?;

            let expected_ds_tag = crate::services::crypto::get_ds_tag(&tx.prev_hash, revealed_pub)?;
            if trap.ds_tag != expected_ds_tag {
                return Err(VoucherCoreError::Crypto(format!(
                    "Trap DS-Tag does not match expected input (Context Mismatch/Replay). Expected: {}, Found: {}",
                    expected_ds_tag, trap.ds_tag
                )));
            }

            let c_point =
                crate::services::trap_manager::parse_point_bs58(&trap.commitment_c, "commitment_c")
                    .map_err(|e| ValidationError::InvalidSstProof {
                        t_id: tx.t_id.clone(),
                        reason: e.to_string(),
                    })?;
            let actual_commit_hash = get_hash(c_point.compress().as_bytes());
            let expected_commit_hash =
                expected_commit_anchor.ok_or_else(|| ValidationError::CommitmentHashMismatch {
                    t_id: tx.t_id.clone(),
                    reason: "Spent parent output lacks Pedersen commitment hash anchor".to_string(),
                })?;
            if &actual_commit_hash != expected_commit_hash {
                return Err(ValidationError::CommitmentHashMismatch {
                    t_id: tx.t_id.clone(),
                    reason: format!(
                        "Commitment hash mismatch: expected {}, got {}",
                        expected_commit_hash, actual_commit_hash
                    ),
                }
                .into());
            }

            let guard_hash =
                crate::services::l2_gateway::privacy_guard_commitment(tx.privacy_guard.as_deref());
            crate::services::trap_manager::verify_sst_v5_proof(
                trap,
                &pub_bytes,
                &trap.ds_tag,
                &tx.t_id,
                &guard_hash,
            )?;
        } else {
            return Err(ValidationError::InvalidTransaction(
                "Missing sender_ephemeral_pub on spend transaction".to_string(),
            )
            .into());
        }

        let sender_balance_before_tx = {
            let my_revealed_pub_hash = if let Some(k) = &tx.sender_ephemeral_pub {
                let bytes =
                    crate::services::crypto::decode_bs58_fixed::<32>(k, "sender_ephemeral_pub")?;
                get_hash(bytes)
            } else {
                "".to_string()
            };

            if Some(&my_revealed_pub_hash) == prev_tx.receiver_ephemeral_pub_hash.as_ref() {
                Decimal::from_str(&prev_tx.amount)?
            } else if Some(&my_revealed_pub_hash) == prev_tx.change_ephemeral_pub_hash.as_ref() {
                Decimal::from_str(prev_tx.sender_remaining_amount.as_deref().unwrap_or("0"))?
            } else {
                Decimal::ZERO
            }
        };

        let amount_to_send = Decimal::from_str(&tx.amount)?;
        if sender_balance_before_tx < amount_to_send {
            return Err(ValidationError::InsufficientFundsInChain {
                user_id: tx.sender_id.clone().unwrap_or("anonymous".to_string()),
                needed: amount_to_send.to_string(),
                available: sender_balance_before_tx.to_string(),
            }
            .into());
        }

        if (tx.t_type == "transfer" || tx.t_type == "redeem" || tx.t_type == "claim")
            && sender_balance_before_tx != amount_to_send
        {
            return Err(ValidationError::FullTransferAmountMismatch {
                expected: sender_balance_before_tx.to_string(),
                found: amount_to_send.to_string(),
            }
            .into());
        }

        if (tx.t_type == "transfer" || tx.t_type == "redeem" || tx.t_type == "claim")
            && tx.sender_remaining_amount.is_some()
        {
            return Err(ValidationError::InvalidTransaction(format!(
                "A '{}' transaction must not have a sender_remaining_amount.",
                tx.t_type
            ))
            .into());
        }

        if tx.t_type == "split" {
            // SECURITY (HMSEC-SA04-05): Split-Anchor Separation invariant.
            // The receiver output and the change output must be committed to
            // two DIFFERENT keys. A split with identical anchors is fully
            // self-consistent and would otherwise pass every signature and
            // conservation check, but it places BOTH branches under the
            // control of a single key: whoever holds that key can spend the
            // recipient branch before the honest recipient, framing them as
            // a double-spender, and transfer/change fingerprints become
            // trivially linkable. No legitimate creation path can produce
            // this state (recipient seed is randomly generated, the change
            // seed is deterministically derived from the sender's permanent
            // key via HKDF).
            if tx.receiver_ephemeral_pub_hash.is_some()
                && tx.receiver_ephemeral_pub_hash == tx.change_ephemeral_pub_hash
            {
                return Err(ValidationError::InvalidTransaction(
                    "Split transaction must commit DISTINCT anchors for the receiver and change outputs (anchor overlap detected).".to_string(),
                )
                .into());
            }

            let remaining_amount = match tx.sender_remaining_amount.as_deref() {
                Some(rem_str) => Decimal::from_str(rem_str)?,
                None => {
                    return Err(ValidationError::InvalidTransaction(
                        "Split transaction must have a sender_remaining_amount.".to_string(),
                    )
                    .into());
                }
            };

            // SECURITY (HMC-SEC-04-02): The split sum is attacker-controlled
            // and may overflow the Decimal range; compute it checked to avoid
            // a panic on impossible split declarations.
            let split_total = match amount_to_send.checked_add(remaining_amount) {
                Some(sum) => sum,
                None => {
                    return Err(ValidationError::InvalidTransaction(format!(
                        "Impossible split: sent amount ({}) plus remaining amount ({}) overflows the maximum representable value.",
                        amount_to_send, remaining_amount
                    ))
                    .into());
                }
            };

            if sender_balance_before_tx != split_total {
                return Err(ValidationError::InvalidTransaction(format!(
                    "Invalid split balance: previous balance ({}) does not equal sent amount ({}) + remaining amount ({}).",
                    sender_balance_before_tx, amount_to_send, remaining_amount
                )).into());
            }
        }

        last_tx_hash = get_hash(to_canonical_json(tx)?);
        last_tx_time = tx.t_time.clone();
    }

    Ok(())
}

pub fn verify_transaction_basics(
    tx: &Transaction,
    voucher: &Voucher,
    is_init: bool,
) -> Result<(), VoucherCoreError> {
    if is_init {
        if tx.t_type != "init" {
            return Err(ValidationError::InvalidTransaction(
                "First transaction must be of type 'init'.".to_string(),
            )
            .into());
        }
        if voucher.voucher_nonce.len() > 64 {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction("Invalid voucher_nonce format".to_string()),
            ));
        }
        if voucher.voucher_id.len() > 64 {
            return Err(VoucherCoreError::Validation(
                ValidationError::InvalidTransaction("Invalid voucher_id format".to_string()),
            ));
        }
        let nonce_bytes = bs58::decode(&voucher.voucher_nonce)
            .into_vec()
            .map_err(|_| {
                VoucherCoreError::Validation(ValidationError::InvalidTransaction(
                    "Invalid voucher_nonce format".to_string(),
                ))
            })?;
        let voucher_id_bytes = bs58::decode(&voucher.voucher_id).into_vec().map_err(|_| {
            VoucherCoreError::Validation(ValidationError::InvalidTransaction(
                "Invalid voucher_id format".to_string(),
            ))
        })?;
        let expected_prev_hash = get_hash_from_slices(&[&voucher_id_bytes, &nonce_bytes]);
        if tx.prev_hash != expected_prev_hash {
            return Err(ValidationError::InvalidTransaction(
                "Initial transaction has invalid prev_hash.".to_string(),
            )
            .into());
        }
        // SST V5: Genesis ('init') must not carry trap_data, and must bind (E_0, C_0) via genesis_blinding_scalar h_0.
        if tx.trap_data.is_some() {
            return Err(ValidationError::InvalidTransaction(
                "Initial ('init') transaction must not carry trap_data.".to_string(),
            )
            .into());
        }
        // SECURITY (AUDIT-W4-INT-501): issuer attribution is MANDATORY for issuance.
        let creator_id = voucher.creator_profile.id.as_deref().ok_or_else(|| {
            ValidationError::BusinessRuleViolated(
                "Initial transaction has no attributed creator (creator_profile.id is \
                 missing); unattributed issuance is rejected."
                    .to_string(),
            )
        })?;
        if Some(creator_id) != tx.sender_id.as_deref() || creator_id != tx.recipient_id {
            return Err(ValidationError::InitPartyMismatch {
                expected: creator_id.to_string(),
                found: tx.sender_id.clone().unwrap_or_default(),
            }
            .into());
        }

        let h0_str = tx.genesis_blinding_scalar.as_deref().ok_or_else(|| {
            ValidationError::InvalidGenesisBlindingScalar {
                t_id: tx.t_id.clone(),
                reason: "Initial ('init') transaction missing genesis_blinding_scalar h_0"
                    .to_string(),
            }
        })?;
        let h0 =
            crate::services::trap_manager::parse_scalar_bs58(h0_str, "genesis_blinding_scalar")
                .map_err(|e| ValidationError::InvalidGenesisBlindingScalar {
                    t_id: tx.t_id.clone(),
                    reason: e.to_string(),
                })?;
        if h0 == curve25519_dalek::scalar::Scalar::ZERO {
            return Err(ValidationError::InvalidGenesisBlindingScalar {
                t_id: tx.t_id.clone(),
                reason: "genesis_blinding_scalar h_0 must be non-zero".to_string(),
            }
            .into());
        }
        let creator_pk = crate::services::crypto::ValidatedUserId::parse_exact(creator_id)?
            .public_key()
            .to_owned();
        let x_creator = crate::services::crypto::ed25519_pk_to_curve_point(&creator_pk)?;
        let e_0 = x_creator + curve25519_dalek::constants::ED25519_BASEPOINT_POINT * h0;
        let c_0 = x_creator + crate::services::trap_manager::pedersen_generator_b() * h0;
        if curve25519_dalek::traits::IsIdentity::is_identity(&e_0)
            || !e_0.is_torsion_free()
            || curve25519_dalek::traits::IsIdentity::is_identity(&c_0)
            || !c_0.is_torsion_free()
        {
            return Err(ValidationError::InvalidGenesisBlindingScalar {
                t_id: tx.t_id.clone(),
                reason: "Derived genesis (E_0, C_0) is not a prime-order non-identity point"
                    .to_string(),
            }
            .into());
        }
        let expected_e0_hash = get_hash(e_0.compress().as_bytes());
        let expected_c0_hash = get_hash(c_0.compress().as_bytes());
        if tx.receiver_ephemeral_pub_hash.as_deref() != Some(expected_e0_hash.as_str()) {
            return Err(ValidationError::InvalidGenesisBlindingScalar {
                t_id: tx.t_id.clone(),
                reason: "init receiver_ephemeral_pub_hash does not match X_Creator + h_0 * G"
                    .to_string(),
            }
            .into());
        }
        let init_commit_hash = tx.receiver_commitment_hash.as_deref().ok_or_else(|| {
            ValidationError::MissingReceiverCommitmentHash {
                t_id: tx.t_id.clone(),
            }
        })?;
        if init_commit_hash != expected_c0_hash.as_str() {
            return Err(ValidationError::InvalidGenesisBlindingScalar {
                t_id: tx.t_id.clone(),
                reason: "init receiver_commitment_hash does not match X_Creator + h_0 * B"
                    .to_string(),
            }
            .into());
        }
        let nominal_amount = Decimal::from_str(&voucher.nominal_value.amount)?;
        let init_amount = Decimal::from_str(&tx.amount)?;
        if init_amount.normalize() != nominal_amount.normalize() {
            return Err(ValidationError::InitAmountMismatch {
                expected: nominal_amount.to_string(),
                found: init_amount.to_string(),
            }
            .into());
        }
        // SECURITY (AUDIT-W4-INT-502): instant-based comparison (see above).
        if parse_rfc3339_instant(&tx.t_time, "Initial Transaction", &tx.t_id)?
            < parse_rfc3339_instant(&voucher.creation_date, "Initial Transaction", &tx.t_id)?
        {
            return Err(ValidationError::InvalidTimeOrder {
                entity: "Initial Transaction".to_string(),
                id: tx.t_id.clone(),
                time1: voucher.creation_date.clone(),
                time2: tx.t_time.clone(),
            }
            .into());
        }
    } else {
        if tx.t_type == "init" {
            return Err(ValidationError::InvalidTransaction(
                "Found subsequent transaction with invalid type 'init'.".to_string(),
            )
            .into());
        }
        if tx.deletable_at.is_some() {
            return Err(ValidationError::InvalidTransaction(
                "Non-init transaction must not carry deletable_at.".to_string(),
            )
            .into());
        }
        if tx.t_type != "split"
            && tx.sender_id.is_some()
            && tx.sender_id == Some(tx.recipient_id.clone())
        {
            return Err(ValidationError::InvalidTransaction(
                "Sender and recipient cannot be the same in a non-init transaction.".to_string(),
            )
            .into());
        }
    }

    if tx.t_type == "split" {
        if tx.sender_remaining_amount.is_none() {
            return Err(ValidationError::InvalidTransaction(
                "Transaction of type 'split' must have a sender_remaining_amount.".to_string(),
            )
            .into());
        }
    } else if tx.t_type == "transfer" {
        if tx.sender_remaining_amount.is_some() {
            return Err(ValidationError::InvalidTransaction(
                "Transaction of type 'transfer' must not have a sender_remaining_amount."
                    .to_string(),
            )
            .into());
        }
    } else if tx.t_type == "redeem" {
        if tx.sender_remaining_amount.is_some() {
            return Err(ValidationError::InvalidTransaction(
                "Transaction of type 'redeem' must not have a sender_remaining_amount.".to_string(),
            )
            .into());
        }
        let creator_id = voucher.creator_profile.id.as_deref().ok_or_else(|| {
            ValidationError::InvalidRedeemRecipient {
                recipient: tx.recipient_id.clone(),
                creator: String::new(),
            }
        })?;
        if tx.recipient_id != crate::models::voucher::ANONYMOUS_ID {
            let is_creator = tx.recipient_id == creator_id
                || (tx.recipient_id.contains(':')
                    && creator_id.contains(':')
                    && matches!(
                        (
                            crate::services::crypto::get_pubkey_from_user_id(&tx.recipient_id),
                            crate::services::crypto::get_pubkey_from_user_id(creator_id),
                        ),
                        (Ok(a), Ok(b)) if a == b
                    ));
            if !is_creator {
                return Err(ValidationError::InvalidRedeemRecipient {
                    recipient: tx.recipient_id.clone(),
                    creator: creator_id.to_string(),
                }
                .into());
            }
        }
    } else if tx.t_type == "claim" {
        if tx.sender_remaining_amount.is_some() {
            return Err(ValidationError::InvalidTransaction(
                "Transaction of type 'claim' must not have a sender_remaining_amount.".to_string(),
            )
            .into());
        }
        if !voucher.signatures.iter().any(|s| {
            crate::models::signature::KnownSignatureRole::parse(&s.role)
                .is_some_and(|r| r.allows_claim())
        }) {
            return Err(ValidationError::InvalidClaimRecipient {
                recipient: tx.recipient_id.clone(),
            }
            .into());
        }
        if tx.recipient_id != crate::models::voucher::ANONYMOUS_ID
            && !voucher.is_guarantor_user_id(&tx.recipient_id)
        {
            return Err(ValidationError::InvalidClaimRecipient {
                recipient: tx.recipient_id.clone(),
            }
            .into());
        }
    } else if is_init {
        if tx.sender_remaining_amount.is_some() {
            return Err(ValidationError::InvalidTransaction(
                "Transaction of type 'init' must not have a sender_remaining_amount.".to_string(),
            )
            .into());
        }
    } else {
        return Err(ValidationError::InvalidTransaction(format!(
            "Unknown transaction type: {}",
            tx.t_type
        ))
        .into());
    }

    if Decimal::from_str(&tx.amount)? <= Decimal::ZERO {
        return Err(ValidationError::NegativeOrZeroAmount {
            amount: tx.amount.clone(),
        }
        .into());
    }

    if let Some(rem) = &tx.sender_remaining_amount {
        if Decimal::from_str(rem)? <= Decimal::ZERO {
            return Err(ValidationError::NegativeOrZeroAmount {
                amount: rem.clone(),
            }
            .into());
        }
    }

    if !is_init {
        if tx.genesis_blinding_scalar.is_some() {
            return Err(ValidationError::InvalidGenesisBlindingScalar {
                t_id: tx.t_id.clone(),
                reason: "Non-init transaction must not carry genesis_blinding_scalar".to_string(),
            }
            .into());
        }
        if tx.trap_data.is_none() {
            return Err(ValidationError::InvalidSstProof {
                t_id: tx.t_id.clone(),
                reason: "Spend transaction missing required SST V5 trap_data".to_string(),
            }
            .into());
        }
    }

    Ok(())
}

pub(super) fn verify_transaction_output_anchors(
    transaction: &Transaction,
) -> Result<(), VoucherCoreError> {
    #[cfg(feature = "test-utils")]
    if crate::is_signature_bypass_active() {
        return Ok(());
    }

    match &transaction.receiver_ephemeral_pub_hash {
        Some(hash) => {
            crate::services::crypto::decode_bs58_fixed::<32>(hash, "receiver_ephemeral_pub_hash")
                .map_err(|e| {
                ValidationError::InvalidTransaction(format!(
                    "Transaction {} has invalid receiver_ephemeral_pub_hash: {}",
                    transaction.t_id, e
                ))
            })?;
        }
        None => {
            return Err(ValidationError::InvalidTransaction(format!(
                "Transaction {} is missing required receiver_ephemeral_pub_hash anchor",
                transaction.t_id
            ))
            .into());
        }
    }

    match &transaction.receiver_commitment_hash {
        Some(hash) => {
            crate::services::crypto::decode_bs58_fixed::<32>(hash, "receiver_commitment_hash")
                .map_err(|e| ValidationError::CommitmentHashMismatch {
                    t_id: transaction.t_id.clone(),
                    reason: format!("Invalid receiver_commitment_hash: {}", e),
                })?;
        }
        None => {
            return Err(ValidationError::MissingReceiverCommitmentHash {
                t_id: transaction.t_id.clone(),
            }
            .into());
        }
    }

    match (
        &transaction.change_ephemeral_pub_hash,
        &transaction.change_commitment_hash,
    ) {
        (Some(_), None) => {
            return Err(ValidationError::ChangeCommitmentHashMismatch {
                t_id: transaction.t_id.clone(),
                reason: "change_ephemeral_pub_hash is set without change_commitment_hash"
                    .to_string(),
            }
            .into());
        }
        (None, Some(_)) => {
            return Err(ValidationError::ChangeCommitmentHashMismatch {
                t_id: transaction.t_id.clone(),
                reason: "change_commitment_hash is set without change_ephemeral_pub_hash"
                    .to_string(),
            }
            .into());
        }
        _ => {}
    }

    if transaction.t_type == "split" {
        match &transaction.change_ephemeral_pub_hash {
            Some(hash) => {
                crate::services::crypto::decode_bs58_fixed::<32>(hash, "change_ephemeral_pub_hash")
                    .map_err(|e| {
                        ValidationError::InvalidTransaction(format!(
                            "Split transaction {} has invalid change_ephemeral_pub_hash: {}",
                            transaction.t_id, e
                        ))
                    })?;
            }
            None => {
                return Err(ValidationError::InvalidTransaction(format!(
                    "Split transaction {} is missing required change_ephemeral_pub_hash anchor",
                    transaction.t_id
                ))
                .into());
            }
        }
        if let Some(ch_hash) = &transaction.change_commitment_hash {
            crate::services::crypto::decode_bs58_fixed::<32>(ch_hash, "change_commitment_hash")
                .map_err(|e| ValidationError::ChangeCommitmentHashMismatch {
                    t_id: transaction.t_id.clone(),
                    reason: format!("Invalid change_commitment_hash: {}", e),
                })?;
        }
    } else if transaction.change_ephemeral_pub_hash.is_some()
        || transaction.change_commitment_hash.is_some()
    {
        return Err(ValidationError::ChangeCommitmentHashMismatch {
            t_id: transaction.t_id.clone(),
            reason: format!(
                "Non-split transaction ('{}') must not carry change anchors",
                transaction.t_type
            ),
        }
        .into());
    }

    Ok(())
}

pub fn verify_transaction_integrity_and_signature(
    transaction: &Transaction,
    layer2_voucher_id: &str,
) -> Result<(), VoucherCoreError> {
    #[cfg(feature = "test-utils")]
    if crate::is_signature_bypass_active() {
        return Ok(());
    }

    let mut tx_for_tid_calc = transaction.clone();

    tx_for_tid_calc.t_id = "".to_string();
    tx_for_tid_calc.layer2_signature = None;
    tx_for_tid_calc.sender_identity_signature = None;
    // SST V5 rule: The canonical t_id preimage EXCLUDES `trap_data` AND
    // `privacy_guard` (while binding output E/C hashes and genesis h_0). Both
    // are separately authenticated via the HMC_TX_AUTH_V5 layer2_signature
    // digest, and `privacy_guard` is AEAD-protected and recipient-verified.
    tx_for_tid_calc.trap_data = None;
    tx_for_tid_calc.privacy_guard = None;

    if let Some(guard) = &transaction.privacy_guard {
        if guard.is_empty() {
            return Err(ValidationError::InvalidTransaction(
                "Empty privacy_guard is not permitted; omit the field (None) for public transactions".to_string(),
            )
            .into());
        }
    }

    let calculated_tid = get_hash(to_canonical_json(&tx_for_tid_calc)?);
    if transaction.t_id != calculated_tid {
        return Err(ValidationError::MismatchedTransactionId {
            t_id: transaction.t_id.clone(),
        }
        .into());
    }

    if let Some(l2_sig) = &transaction.layer2_signature {
        if let Some(sender_ephem_pub) = &transaction.sender_ephemeral_pub {
            let ephem_pub_32 = crate::services::crypto::decode_bs58_fixed::<32>(
                sender_ephem_pub,
                "sender_ephemeral_pub",
            )
            .map_err(|e| ValidationError::SignatureDecodeError(e.to_string()))?;
            let l2_sig_bytes =
                crate::services::crypto::decode_bs58_fixed::<64>(l2_sig, "layer2_signature")
                    .map_err(|e| ValidationError::SignatureDecodeError(e.to_string()))?;

            let ephem_key =
                ed25519_dalek::VerifyingKey::from_bytes(&ephem_pub_32).map_err(|_| {
                    ValidationError::SignatureDecodeError("Invalid ephemeral pubkey bytes".into())
                })?;
            let signature = Signature::from_bytes(&l2_sig_bytes);

            let t_id_32 =
                crate::services::crypto::decode_bs58_fixed::<32>(&transaction.t_id, "t_id")
                    .map_err(|e| ValidationError::SignatureDecodeError(e.to_string()))?;

            let challenge_ds_tag = crate::services::l2_gateway::derive_challenge_tag(transaction)
                .map_err(|_| {
                ValidationError::InvalidTransaction(
                    "Missing trap_data for non-init transaction".to_string(),
                )
            })?;

            let (c_str, p_str, sc_str, zx_str, zh_str) = match &transaction.trap_data {
                Some(td) => (
                    td.commitment_c.as_str(),
                    td.trap_p.as_str(),
                    td.sigma_c.as_str(),
                    td.sigma_z_x.as_str(),
                    td.sigma_z_h.as_str(),
                ),
                None => (
                    crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
                    crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
                    crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
                    crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
                    crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
                ),
            };
            let encrypted_timestamp =
                crate::services::conflict_manager::encrypt_transaction_timestamp(transaction)?;
            let created_at_ms = crate::services::utils::parse_timestamp_ms(&transaction.t_time)?;

            if transaction.t_type != "init" && transaction.deletable_at.is_some() {
                return Err(ValidationError::InvalidTransaction(
                    "Non-init transaction must not carry deletable_at.".to_string(),
                )
                .into());
            }
            let effective_deletable_at = if transaction.t_type == "init" {
                transaction.deletable_at.as_deref()
            } else {
                None
            };
            let payload_hash = crate::services::l2_gateway::calculate_l2_payload_hash_raw(
                if transaction.t_type == "init" {
                    crate::services::l2_gateway::TRAP_NONE_PLACEHOLDER
                } else {
                    layer2_voucher_id
                },
                &challenge_ds_tag,
                &t_id_32,
                &ephem_pub_32,
                c_str,
                p_str,
                sc_str,
                zx_str,
                zh_str,
                encrypted_timestamp,
                created_at_ms,
                effective_deletable_at,
                &crate::services::l2_gateway::privacy_guard_commitment(
                    transaction.privacy_guard.as_deref(),
                ),
            );

            if ephem_key.verify_strict(&payload_hash, &signature).is_err() {
                return Err(ValidationError::InvalidTransaction(
                    "Invalid layer2_signature (Technical Proof)".to_string(),
                )
                .into());
            }
        } else {
            return Err(ValidationError::InvalidTransaction(
                "Missing sender_ephemeral_pub for L2 signature".to_string(),
            )
            .into());
        }
    } else {
        return Err(
            ValidationError::InvalidTransaction("Missing layer2_signature".to_string()).into(),
        );
    }

    if let Some(sender_id) = &transaction.sender_id {
        let identity_sig_enc = transaction
            .sender_identity_signature
            .as_ref()
            .ok_or_else(|| {
                ValidationError::InvalidTransaction(
                    "Missing sender_identity_signature for public sender".to_string(),
                )
            })?;

        let validated_sender = crate::services::crypto::ValidatedUserId::parse_exact(sender_id)?;
        let pub_key = validated_sender.public_key();
        let sig_bytes = crate::services::crypto::decode_bs58_fixed::<64>(
            identity_sig_enc,
            "sender_identity_signature",
        )
        .map_err(|e| ValidationError::SignatureDecodeError(e.to_string()))?;
        let signature = Signature::from_bytes(&sig_bytes);

        let t_id_raw = crate::services::crypto::decode_bs58_fixed::<32>(&transaction.t_id, "t_id")
            .map_err(|e| ValidationError::SignatureDecodeError(e.to_string()))?;
        if pub_key.verify_strict(&t_id_raw, &signature).is_err() {
            return Err(ValidationError::InvalidTransaction(
                "Invalid sender_identity_signature".to_string(),
            )
            .into());
        }
    }

    Ok(())
}
