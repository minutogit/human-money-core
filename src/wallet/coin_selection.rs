//! # src/wallet/coin_selection.rs
//!
//! Gravitational Coin Selection for Human Money vouchers.
//!
//! Implements deterministic scoring and a 3-stage selection strategy:
//! Stage 1: Exact-Match-First (single voucher exactly equals target)
//! Stage 2: Subset-Sum (combination of vouchers exactly equals target, no split)
//! Stage 3: Greedy-Split (ranked list, split last voucher if needed)
//!
//! Scoring components (deterministic, summed):
//! - **Boomerang +10000**: voucher previously came from the current recipient (return flow).
//! - **Eigen -2500**: voucher was self-issued (creator == wallet owner) — penalty to avoid
//!   circulating own debt first.
//! - **FEFO / Relatives Alter 0..1000**: earlier-expiring vouchers score higher when expiry dates
//!   differ, falling back to relative creation age when expiry dates are identical.
//! - **S_chain only for own**: chain-length bonus only for self-issued vouchers.
//! - **S_fit Exact Match +300 / Split -100**: exact amount match bonus, split penalty.
//! - **S_wot 0..6000 (or negative veto)**: recipient-perspective WoT score; negative bonuses
//!   (`KnownOffender`) exclude the voucher completely.

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;

use crate::models::profile::UserIdentity;
use crate::wallet::instance::VoucherStatus;

/// Maximum recipient-perspective WoT bonus in coin selection.
pub const MAX_WOT_BONUS: i64 = 6_000;

/// Maximum score gap from `ranked[0]` within which ExactMatch / SubsetExact may bypass a split.
pub const TRUST_BAND_MARGIN: i64 = 1_500;

/// Maximum voluntary round-up window above `target` in basis points (`2500` = +25%).
pub const ROUND_UP_MAX_BPS: u32 = 2_500;

/// Maximum number of voluntary split-free round-up options returned per transfer plan.
pub const MAX_ROUND_UP_OPTIONS: usize = 3;

/// Maximum `s_fit` swing (`-100` split to `+300` exact match) when target changes.
const ROUND_UP_FIT_MARGIN: i64 = 400;

/// Minimum relative spacing between two suggested round-up chips in basis points (`300` = 3%).
const ROUND_UP_MIN_STEP_BPS: u32 = 300;

/// Maximum free vouchers combined in a single round-up search.
const ROUND_UP_MAX_FREE_VOUCHERS: usize = 4;

/// Top ranked window inspected by `find_exact_subset` and round-up search.
const ROUND_UP_SUBSET_TOP_K: usize = 20;

/// Maximum candidate sums verified through full Stage 1+2 re-selection.
const MAX_ROUND_UP_CANDIDATE_CHECKS: usize = 32;

/// Per-standard transfer and firewall rules enforced during coin selection so transfer plans
/// match Layer-1 validation (`allow_partial_transfers`, `min_transfer_amount`, and
/// `issuance_minimum_validity_duration`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardSelectionRules {
    pub allow_partial_transfers: bool,
    pub min_transfer_amount: Option<Decimal>,
    pub issuance_minimum_validity_duration: Option<String>,
}

impl Default for StandardSelectionRules {
    fn default() -> Self {
        Self {
            allow_partial_transfers: true,
            min_transfer_amount: None,
            issuance_minimum_validity_duration: None,
        }
    }
}

impl StandardSelectionRules {
    /// Extracts coin-selection rules from a parsed `VoucherStandardDefinition`.
    pub fn from_standard(
        def: &crate::models::voucher_standard_definition::VoucherStandardDefinition,
    ) -> Result<Self, crate::error::VoucherCoreError> {
        let min_transfer_amount = match &def.immutable.features.min_transfer_amount {
            Some(s) => Some(Decimal::from_str(s).map_err(|e| {
                crate::error::StandardDefinitionError::InvalidMinTransferAmount(format!(
                    "Cannot parse min_transfer_amount '{}': {}",
                    s, e
                ))
            })?),
            None => None,
        };
        let min_dur = def
            .immutable
            .issuance
            .issuance_minimum_validity_duration
            .trim();
        let issuance_minimum_validity_duration = if min_dur.is_empty() {
            None
        } else {
            Some(min_dur.to_string())
        };
        Ok(Self {
            allow_partial_transfers: def.immutable.features.allow_partial_transfers,
            min_transfer_amount,
            issuance_minimum_validity_duration,
        })
    }
}

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Reason for selecting a voucher (for forensic/UI explainability).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelectionReason {
    /// Single voucher exactly matches the target amount.
    ExactMatch,
    /// Part of a subset that exactly matches the target (no split).
    SubsetExact,
    /// Selected via greedy ranking, may include a split on the last item.
    Greedy,
    /// Scored but not selected.
    NotSelected,
}

/// A voucher ranked by gravitational score.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RankedVoucher {
    /// Local instance id of the voucher.
    pub local_instance_id: String,
    /// Deterministic total score (higher = preferred).
    pub score: i64,
    /// Breakdown for debugging / audit.
    pub breakdown: ScoreBreakdown,
    /// Reason (filled after selection).
    pub reason: SelectionReason,
    /// Current spendable amount of this voucher.
    pub amount: Decimal,
    /// Standard UUID of the voucher.
    pub standard_uuid: String,
}

/// Detailed score components (`V8_Firewall_Redeem`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScoreBreakdown {
    pub s_closure: i64,
    pub s_wot: i64,
    pub s_geo: i64,
    pub s_routing: i64,
    pub s_eigen: i64,
    pub s_age: i64,
    pub s_chain: i64,
    pub s_fit: i64,
}

/// A voluntary, split-free higher payment amount using whole vouchers within the same trust band.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoundUpOption {
    /// Total split-free payment amount (`> target`).
    pub amount: Decimal,
    /// Extra amount above target (`amount - target`).
    pub delta: Decimal,
    /// Exact number of whole vouchers selected if the user switches to `amount`.
    pub voucher_count: usize,
}

/// Result of `prepare_transfer`: ordered list of sources to use.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferPlan {
    /// Ranked + selected vouchers in order of use.
    pub selected: Vec<RankedVoucher>,
    /// Total amount covered by `selected` (may exceed target if split not needed, or equal if exact).
    pub total_selected: Decimal,
    /// Target amount requested.
    pub target: Decimal,
    /// Whether the last voucher needs a split (true if total_selected > target).
    pub needs_split: bool,
    /// Overall plan reason.
    pub plan_reason: SelectionReason,
    /// Voluntary split-free round-up options (`> target`, up to +25%), populated only when `needs_split` is true.
    pub round_up_options: Vec<RoundUpOption>,
}

// ---------------------------------------------------------------------------
// Scoring
// ---------------------------------------------------------------------------

/// Compute deterministic score for a single voucher instance.
///
/// Parameters:
/// - `instance` – the voucher instance (must be Active)
/// - `standard_uuid` – the voucher's standard UUID (redundant but explicit)
/// - `amount` – spendable amount of the voucher
/// - `target` – the transfer target amount
/// - `recipient_id` – intended recipient (for boomerang)
/// - `owner_id` – wallet owner's user_id (for eigen check)
/// - `is_boomerang` – true if voucher's source sender == recipient_id
/// - `is_eigen` – true if voucher creator == owner_id
/// - `age_ratio` – relative age 0.0..1.0 (1.0 = oldest in wallet for this asset class)
/// - `chain_len` – number of transactions beyond init (hop depth)
#[allow(clippy::too_many_arguments)] // Keep the established scoring API stable.
pub fn score_voucher(
    amount: Decimal,
    target: Decimal,
    is_boomerang: bool,
    is_eigen: bool,
    age_ratio: f64,
    chain_len: usize,
    standard_uuid: &str,
    _recipient_id: &str,
) -> (i64, ScoreBreakdown) {
    let _ = standard_uuid;
    let mut bd = ScoreBreakdown::default();

    bd.s_closure = if is_boomerang { 8_000 } else { 0 };
    bd.s_routing = bd.s_closure;

    // Eigen -2500 (penalty for self-issued)
    bd.s_eigen = if is_eigen { -2500 } else { 0 };

    // Continuous age ratio fallback for standalone unit scoring
    let age_clamped = age_ratio.clamp(0.0, 1.0);
    bd.s_age = (age_clamped * 1000.0).round() as i64;

    // S_chain only for own (eigen) vouchers: chain_len bonus
    bd.s_chain = if is_eigen {
        (chain_len.min(50) as i64) * 10
    } else {
        0
    };

    // S_fit: Exact Match +300 / Split -100
    bd.s_fit = if amount == target {
        300
    } else if amount > target {
        -100
    } else {
        0
    };

    let total = bd.s_routing + bd.s_eigen + bd.s_age + bd.s_chain + bd.s_fit;
    (total, bd)
}

// ---------------------------------------------------------------------------
// Ranking
// ---------------------------------------------------------------------------

/// Rank all active vouchers for a given target and recipient.
///
/// Returns a vector sorted descending by score (deterministic tie-break by
/// local_instance_id lexicographically).
pub fn rank_vouchers(
    wallet: &crate::wallet::Wallet,
    target: Decimal,
    standard_uuid_filter: Option<&str>,
    recipient_id: &str,
) -> Vec<RankedVoucher> {
    rank_vouchers_with_wot(wallet, target, standard_uuid_filter, recipient_id, None)
}

/// Rank all active vouchers for a given target, recipient, and optional WoT score bonuses.
pub fn rank_vouchers_with_wot(
    wallet: &crate::wallet::Wallet,
    target: Decimal,
    standard_uuid_filter: Option<&str>,
    recipient_id: &str,
    wot_bonuses: Option<&HashMap<String, i64>>,
) -> Vec<RankedVoucher> {
    rank_vouchers_with_context(
        wallet,
        None,
        target,
        standard_uuid_filter,
        None,
        recipient_id,
        wot_bonuses,
    )
}

/// Rank all active, non-expired, non-offender vouchers with full identity and test-realm context.
#[allow(clippy::too_many_arguments)]
pub fn rank_vouchers_with_context(
    wallet: &crate::wallet::Wallet,
    identity: Option<&UserIdentity>,
    target: Decimal,
    standard_uuid_filter: Option<&str>,
    is_test_filter: Option<bool>,
    recipient_id: &str,
    wot_bonuses: Option<&HashMap<String, i64>>,
) -> Vec<RankedVoucher> {
    rank_vouchers_with_rules(
        wallet,
        identity,
        target,
        standard_uuid_filter,
        is_test_filter,
        recipient_id,
        wot_bonuses,
        None,
        None,
    )
}

/// Rank all active, non-expired, non-offender vouchers enforcing optional per-standard rules and recipient geo.
#[allow(clippy::too_many_arguments)]
pub fn rank_vouchers_with_rules(
    wallet: &crate::wallet::Wallet,
    identity: Option<&UserIdentity>,
    target: Decimal,
    standard_uuid_filter: Option<&str>,
    is_test_filter: Option<bool>,
    recipient_id: &str,
    wot_bonuses: Option<&HashMap<String, i64>>,
    standard_rules: Option<&HashMap<String, StandardSelectionRules>>,
    recipient_geo: Option<&[String]>,
) -> Vec<RankedVoucher> {
    rank_vouchers_internal(
        wallet,
        identity,
        target,
        standard_uuid_filter,
        is_test_filter,
        recipient_id,
        wot_bonuses,
        standard_rules,
        recipient_geo,
        Utc::now(),
    )
}

struct CandidateVoucher<'a> {
    lid: &'a String,
    inst: &'a crate::wallet::instance::VoucherInstance,
    amount: Decimal,
    valid_until: DateTime<Utc>,
    is_eigen: bool,
    in_firewall: bool,
}

fn resolve_spendable_amount(
    wallet: &crate::wallet::Wallet,
    identity: Option<&UserIdentity>,
    voucher: &crate::models::voucher::Voucher,
) -> Decimal {
    if voucher
        .transactions
        .iter()
        .any(|tx| tx.t_type == "redeem" || tx.t_type == "claim")
    {
        return Decimal::ZERO;
    }

    let amount_str = wallet
        .resolve_last_tx_spendable_amount(identity, voucher)
        .unwrap_or_else(|| voucher.nominal_value.amount.clone());

    Decimal::from_str(&amount_str).unwrap_or(Decimal::ZERO)
}

#[allow(clippy::too_many_arguments)]
fn rank_vouchers_internal(
    wallet: &crate::wallet::Wallet,
    identity: Option<&UserIdentity>,
    target: Decimal,
    standard_uuid_filter: Option<&str>,
    is_test_filter: Option<bool>,
    recipient_id: &str,
    wot_bonuses: Option<&HashMap<String, i64>>,
    standard_rules: Option<&HashMap<String, StandardSelectionRules>>,
    recipient_geo: Option<&[String]>,
    now: DateTime<Utc>,
) -> Vec<RankedVoucher> {
    let mut candidates: Vec<CandidateVoucher<'_>> = Vec::new();

    for (lid, inst) in &wallet.voucher_store.vouchers {
        if !matches!(inst.status, VoucherStatus::Active) {
            continue;
        }
        if let Some(filter) = standard_uuid_filter
            && inst.voucher.voucher_standard.uuid != filter
        {
            continue;
        }
        if let Some(is_test) = is_test_filter
            && inst.voucher.non_redeemable_test_voucher != is_test
        {
            continue;
        }
        if wot_bonuses
            .and_then(|b| b.get(lid))
            .is_some_and(|&bonus| bonus < 0)
        {
            continue;
        }
        if wallet.assert_no_blocking_l2_intent(lid).is_err()
            || wallet.assert_no_upstream_conflict(&inst.voucher).is_err()
        {
            continue;
        }
        if inst.voucher.hop_depth() >= crate::models::voucher::MAX_PATH_DEPTH {
            continue;
        }
        if inst
            .voucher
            .creator_profile
            .id
            .as_deref()
            .is_some_and(|cid| {
                matches!(
                    wallet.check_reputation(cid),
                    crate::models::conflict::TrustStatus::KnownOffender(_)
                )
            })
        {
            continue;
        }

        let Some(vu) = DateTime::parse_from_rfc3339(&inst.voucher.valid_until)
            .ok()
            .map(|dt| dt.with_timezone(&Utc))
        else {
            continue;
        };
        if vu <= now {
            continue;
        }
        if inst
            .voucher
            .transactions
            .last()
            .and_then(|tx| DateTime::parse_from_rfc3339(&tx.t_time).ok())
            .is_some_and(|dt| dt.with_timezone(&Utc) > now)
        {
            continue;
        }

        let rule = standard_rules.and_then(|m| m.get(&inst.voucher.voucher_standard.uuid));
        let is_eigen = inst.voucher.is_to_creator(&wallet.profile.user_id);
        let in_consolidation_zone =
            inst.voucher.transactions.len() >= crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD;
        let in_time_firewall = rule
            .and_then(|r| r.issuance_minimum_validity_duration.as_deref())
            .is_some_and(|dur| {
                crate::services::utils::add_iso8601_duration(now, dur)
                    .ok()
                    .is_some_and(|req_end| vu < req_end)
            });
        let in_firewall = in_consolidation_zone || in_time_firewall;

        // Circulation Firewall: never select own vouchers that entered consolidation or time firewall.
        if is_eigen && in_firewall {
            continue;
        }

        let amount = resolve_spendable_amount(wallet, identity, &inst.voucher);
        if amount <= Decimal::ZERO {
            continue;
        }
        if let Some(rule) = rule {
            if let Some(min_amt) = rule.min_transfer_amount
                && amount < min_amt
            {
                continue;
            }
            if !rule.allow_partial_transfers && target > Decimal::ZERO && amount > target {
                continue;
            }
        }

        candidates.push(CandidateVoucher {
            lid,
            inst,
            amount,
            valid_until: vu,
            is_eigen,
            in_firewall,
        });
    }

    let mut ranked: Vec<RankedVoucher> = Vec::with_capacity(candidates.len());

    for c in candidates {
        let inst = c.inst;
        let lid = c.lid;
        let amount = c.amount;
        let is_eigen = c.is_eigen;
        let in_firewall = c.in_firewall;

        let is_creator_return =
            !recipient_id.is_empty() && !is_eigen && inst.voucher.is_to_creator(recipient_id);
        let is_guarantor_return = !is_creator_return
            && !recipient_id.is_empty()
            && !is_eigen
            && inst.voucher.is_guarantor_user_id(recipient_id);
        let is_boomerang = if is_creator_return || is_guarantor_return {
            false
        } else {
            let mut found_boomerang = false;
            for tx in inst.voucher.transactions.iter().rev() {
                if tx.sender_identity_signature.is_some()
                    && let Some(ref sid) = tx.sender_id
                {
                    if sid == &wallet.profile.user_id {
                        continue;
                    } else if sid == recipient_id {
                        found_boomerang = true;
                        break;
                    } else {
                        break;
                    }
                }
            }
            found_boomerang
        };

        // 1. Firewall-aware closure hierarchy (V8_Firewall_Redeem)
        let s_closure = if is_creator_return {
            if in_firewall { 14_500 } else { 11_000 }
        } else if is_guarantor_return {
            if in_firewall { 10_000 } else { 8_500 }
        } else if is_boomerang {
            8_000
        } else {
            0
        };

        // 2. Edge-free Geo proximity (ManualGeo 0..=3)
        let h_geo = match recipient_geo {
            Some(rec_geo) if !rec_geo.is_empty() => {
                if !inst.voucher.creator_profile.geo.is_empty() {
                    crate::services::geo::compute_geo_proximity(
                        rec_geo,
                        &inst.voucher.creator_profile.geo,
                        1.0,
                    )
                } else {
                    let guarantor_geos: Vec<String> = inst
                        .voucher
                        .signatures
                        .iter()
                        .filter(|s| s.role.eq_ignore_ascii_case("guarantor"))
                        .filter_map(|s| s.details.as_ref())
                        .flat_map(|d| d.geo.iter().cloned())
                        .collect();
                    crate::services::geo::compute_geo_proximity(rec_geo, &guarantor_geos, 0.85)
                }
            }
            _ => 0.0,
        };
        let s_geo = (900.0 * h_geo).round() as i64;

        // 3. WoT + Soft-Combine
        let s_wot = wot_bonuses
            .and_then(|b| b.get(lid))
            .copied()
            .unwrap_or(0)
            .clamp(0, MAX_WOT_BONUS);
        let r_wg = s_wot.max(s_geo) + (0.30 * (s_wot.min(s_geo) as f64)).round() as i64;
        let s_routing = s_closure.max(r_wg) + (0.10 * (s_closure.min(r_wg) as f64)).round() as i64;

        // 4. Affinity-driven hyperbolic aging + firewall boost
        let trust = (s_wot as f64 / MAX_WOT_BONUS as f64).clamp(0.0, 1.0);
        let affinity = if s_closure > 0 { 1.0 } else { trust.max(h_geo) };
        let r_days = ((c.valid_until - now).num_seconds().max(0) as f64) / 86_400.0;
        let s_age_base =
            ((250.0 + 1850.0 * affinity) / (1.0 + (r_days / 90.0).powf(1.5))).round() as i64;
        let s_age = s_age_base
            + if in_firewall && affinity > 0.25 {
                350
            } else {
                0
            };

        let s_eigen = if is_eigen { -2500 } else { 0 };
        let chain_len = inst.voucher.transactions.len().saturating_sub(1);
        let s_chain = if is_eigen {
            (chain_len.min(50) as i64) * 10
        } else {
            0
        };
        let s_fit = if amount == target {
            300
        } else if amount > target {
            -100
        } else {
            0
        };

        let breakdown = ScoreBreakdown {
            s_closure,
            s_wot,
            s_geo,
            s_routing,
            s_eigen,
            s_age,
            s_chain,
            s_fit,
        };
        let score = s_routing + s_eigen + s_age + s_chain + s_fit;

        ranked.push(RankedVoucher {
            local_instance_id: lid.clone(),
            score,
            breakdown,
            reason: SelectionReason::NotSelected,
            amount,
            standard_uuid: inst.voucher.voucher_standard.uuid.clone(),
        });
    }

    // Deterministic sort: descending score, then lexicographic local_instance_id
    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.local_instance_id.cmp(&b.local_instance_id))
    });
    ranked
}

// ---------------------------------------------------------------------------
// 3-Stage Selection
// ---------------------------------------------------------------------------

/// Maximum allowed DP states in subset-sum search to prevent DoS / high memory usage.
pub const MAX_DP_STATES: usize = 2000;

/// Prepare a transfer plan for a given target amount.
///
/// Implements 3-stage logic:
/// 1. Exact-Match-First: if any single voucher == target, pick highest-ranked such.
/// 2. Subset-Sum: search subset of vouchers that sums to exactly target (bounded search).
/// 3. Greedy-Split: take ranked vouchers greedily until target reached, last one may be split.
pub fn prepare_transfer(
    wallet: &crate::wallet::Wallet,
    target: Decimal,
    standard_uuid_filter: Option<&str>,
    recipient_id: &str,
) -> Result<TransferPlan, crate::error::VoucherCoreError> {
    prepare_transfer_with_wot(wallet, target, standard_uuid_filter, recipient_id, None)
}

/// Prepare a transfer plan for a given target amount with optional WoT score bonuses.
pub fn prepare_transfer_with_wot(
    wallet: &crate::wallet::Wallet,
    target: Decimal,
    standard_uuid_filter: Option<&str>,
    recipient_id: &str,
    wot_bonuses: Option<&HashMap<String, i64>>,
) -> Result<TransferPlan, crate::error::VoucherCoreError> {
    prepare_transfer_with_context(
        wallet,
        None,
        target,
        standard_uuid_filter,
        None,
        recipient_id,
        wot_bonuses,
    )
}

/// Prepare a transfer plan with full identity, test-realm isolation, and WoT score bonuses.
#[allow(clippy::too_many_arguments)]
pub fn prepare_transfer_with_context(
    wallet: &crate::wallet::Wallet,
    identity: Option<&UserIdentity>,
    target: Decimal,
    standard_uuid_filter: Option<&str>,
    is_test_filter: Option<bool>,
    recipient_id: &str,
    wot_bonuses: Option<&HashMap<String, i64>>,
) -> Result<TransferPlan, crate::error::VoucherCoreError> {
    prepare_transfer_with_rules(
        wallet,
        identity,
        target,
        standard_uuid_filter,
        is_test_filter,
        recipient_id,
        wot_bonuses,
        None,
        None,
    )
}

/// Prepare a transfer plan enforcing optional per-standard rules (`allow_partial_transfers`,
/// `min_transfer_amount`, `issuance_minimum_validity_duration`) and optional recipient geo.
#[allow(clippy::too_many_arguments)]
pub fn prepare_transfer_with_rules(
    wallet: &crate::wallet::Wallet,
    identity: Option<&UserIdentity>,
    target: Decimal,
    standard_uuid_filter: Option<&str>,
    is_test_filter: Option<bool>,
    recipient_id: &str,
    wot_bonuses: Option<&HashMap<String, i64>>,
    standard_rules: Option<&HashMap<String, StandardSelectionRules>>,
    recipient_geo: Option<&[String]>,
) -> Result<TransferPlan, crate::error::VoucherCoreError> {
    if target <= Decimal::ZERO {
        return Err(crate::error::VoucherCoreError::Wallet(
            crate::error::WalletError::InvalidAmount {
                reason: "Target amount must be positive".to_string(),
            },
        ));
    }

    let ranked = rank_vouchers_with_rules(
        wallet,
        identity,
        target,
        standard_uuid_filter,
        is_test_filter,
        recipient_id,
        wot_bonuses,
        standard_rules,
        recipient_geo,
    );

    if ranked.is_empty() {
        return Err(crate::error::VoucherCoreError::Wallet(
            crate::error::WalletError::InvalidAmount {
                reason: "No active vouchers available for selection".to_string(),
            },
        ));
    }

    // Quick insufficient funds check (safe saturating summation)
    let total_available: Decimal = ranked
        .iter()
        .fold(Decimal::ZERO, |acc, r| acc.saturating_add(r.amount));
    if total_available < target {
        return Err(crate::error::VoucherCoreError::InsufficientFunds {
            available: total_available,
            needed: target,
        });
    }

    if let Some((selected, plan_reason)) = select_exact_plan(&ranked, target) {
        return Ok(TransferPlan {
            total_selected: target,
            target,
            needs_split: false,
            plan_reason,
            selected,
            round_up_options: Vec::new(),
        });
    }

    // Stage 3: Greedy-Split
    let max_per_bundle = crate::services::bundle_processor::MAX_VOUCHERS_PER_BUNDLE;
    let can_split = |lid: &str| {
        wallet.voucher_store.vouchers.get(lid).is_some_and(|inst| {
            inst.voucher.transactions.len() < crate::models::voucher::CONSOLIDATION_ZONE_THRESHOLD
        })
    };
    let mut selected = Vec::new();
    let mut acc = Decimal::ZERO;
    for (idx, rv) in ranked.iter().enumerate() {
        if acc >= target || selected.len() >= max_per_bundle {
            break;
        }
        let remaining = target - acc;
        let rule = standard_rules.and_then(|m| m.get(&rv.standard_uuid));
        if rv.amount > remaining {
            if !can_split(&rv.local_instance_id) || !rule.is_none_or(|r| r.allow_partial_transfers)
            {
                continue;
            }
            if let Some(min_amt) = rule.and_then(|r| r.min_transfer_amount) {
                let sender_remainder = rv.amount - remaining;
                if remaining < min_amt || sender_remainder < min_amt {
                    continue;
                }
            }
        } else if rv.amount < remaining {
            let after = remaining - rv.amount;
            if let Some(min_amt) = rule.and_then(|r| r.min_transfer_amount)
                && after < min_amt
            {
                let later_can_satisfy = ranked[idx + 1..].iter().any(|later| {
                    let l_rule = standard_rules.and_then(|m| m.get(&later.standard_uuid));
                    let l_min_ok = l_rule.and_then(|r| r.min_transfer_amount).is_none_or(|m| {
                        after >= m && (later.amount <= after || (later.amount - after) >= m)
                    });
                    let l_split_ok = later.amount <= after
                        || (can_split(&later.local_instance_id)
                            && l_rule.is_none_or(|r| r.allow_partial_transfers));
                    l_min_ok && l_split_ok
                });
                if !later_can_satisfy {
                    continue;
                }
            }
        }
        let covers_remaining = rv.amount >= remaining;
        let mut chosen = rv.clone();
        chosen.reason = SelectionReason::Greedy;
        acc = acc.saturating_add(chosen.amount);
        selected.push(chosen);
        if covers_remaining {
            // This voucher covers or splits remaining.
            break;
        }
    }

    // If greedy didn't reach target (should not happen due to earlier check), error
    if acc < target {
        return Err(crate::error::VoucherCoreError::InsufficientFunds {
            available: total_available,
            needed: target,
        });
    }

    // total_selected is sum of selected voucher amounts (before split)
    let total_selected: Decimal = selected
        .iter()
        .fold(Decimal::ZERO, |acc, r| acc.saturating_add(r.amount));
    let needs_split = total_selected > target;
    let round_up_options = if needs_split {
        find_round_up_options(&ranked, &selected, target, total_selected)
    } else {
        Vec::new()
    };

    Ok(TransferPlan {
        selected,
        total_selected,
        target,
        needs_split,
        plan_reason: SelectionReason::Greedy,
        round_up_options,
    })
}

/// Runs Stage 1 (ExactMatch) and Stage 2 (SubsetExact) on a sorted `ranked` list for `target`.
fn select_exact_plan(
    ranked: &[RankedVoucher],
    target: Decimal,
) -> Option<(Vec<RankedVoucher>, SelectionReason)> {
    let best_score = ranked.first()?.score;

    // Stage 1: Exact-Match-First (single voucher within trust band of top candidate)
    if let Some(exact) = ranked
        .iter()
        .find(|r| r.amount == target && best_score - r.score <= TRUST_BAND_MARGIN)
    {
        let mut selected = vec![exact.clone()];
        selected[0].reason = SelectionReason::ExactMatch;
        return Some((selected, SelectionReason::ExactMatch));
    }

    // Stage 2: Subset-Sum (exact combination without split, respecting trust band)
    let trusted_band: Vec<RankedVoucher> = ranked
        .iter()
        .filter(|r| best_score - r.score <= TRUST_BAND_MARGIN)
        .cloned()
        .collect();
    let trusted_band_total: Decimal = trusted_band
        .iter()
        .fold(Decimal::ZERO, |acc, r| acc.saturating_add(r.amount));

    if let Some(mut subset) = find_exact_subset(&trusted_band, target) {
        for r in &mut subset {
            r.reason = SelectionReason::SubsetExact;
        }
        return Some((subset, SelectionReason::SubsetExact));
    }

    if trusted_band_total < target
        && let Some(mut subset) = find_exact_subset(ranked, target)
    {
        for r in &mut subset {
            r.reason = SelectionReason::SubsetExact;
        }
        return Some((subset, SelectionReason::SubsetExact));
    }

    None
}

fn score_without_fit(rv: &RankedVoucher) -> i64 {
    rv.score - rv.breakdown.s_fit
}

fn rescore_ranked_for_target(ranked: &[RankedVoucher], new_target: Decimal) -> Vec<RankedVoucher> {
    let mut rescored: Vec<RankedVoucher> = ranked
        .iter()
        .map(|rv| {
            let mut copy = rv.clone();
            let base_score = score_without_fit(&copy);
            let new_s_fit = match copy.amount.cmp(&new_target) {
                std::cmp::Ordering::Equal => 300,
                std::cmp::Ordering::Greater => -100,
                std::cmp::Ordering::Less => 0,
            };
            copy.breakdown.s_fit = new_s_fit;
            copy.score = base_score + new_s_fit;
            copy
        })
        .collect();
    rescored.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| a.local_instance_id.cmp(&b.local_instance_id))
    });
    rescored
}

fn roundness_score(amount: Decimal) -> u8 {
    let normalized = amount.normalize();
    let scale = normalized.scale();
    if scale == 0 {
        let mantissa = normalized.mantissa();
        if mantissa % 10 == 0 {
            4
        } else if mantissa % 5 == 0 {
            3
        } else {
            2
        }
    } else if scale == 1 {
        1
    } else {
        0
    }
}

fn shortlist_candidate_sums(
    candidates: &std::collections::BTreeSet<Decimal>,
    total_selected: Decimal,
) -> Vec<Decimal> {
    let all: Vec<Decimal> = candidates.iter().copied().collect();
    if all.len() <= MAX_ROUND_UP_CANDIDATE_CHECKS {
        return all;
    }

    let mut picked: std::collections::BTreeSet<Decimal> = std::collections::BTreeSet::new();
    for &c in all.iter().take(8) {
        picked.insert(c);
    }
    if let Some(&last) = all.last() {
        picked.insert(last);
    }
    if candidates.contains(&total_selected) {
        picked.insert(total_selected);
    }

    let remaining: Vec<Decimal> = all
        .iter()
        .copied()
        .filter(|c| !picked.contains(c))
        .collect();
    let slots = MAX_ROUND_UP_CANDIDATE_CHECKS.saturating_sub(picked.len());
    if slots > 0 && !remaining.is_empty() {
        let step = (remaining.len() as f64) / (slots as f64);
        for i in 0..slots {
            let idx = ((i as f64) * step).floor() as usize;
            if let Some(&val) = remaining.get(idx.min(remaining.len() - 1)) {
                picked.insert(val);
            }
        }
    }
    picked.into_iter().collect()
}

fn pick_spaced_round_up_options(
    mut verified: Vec<RoundUpOption>,
    target: Decimal,
    upper_bound: Decimal,
) -> Vec<RoundUpOption> {
    if verified.is_empty() {
        return Vec::new();
    }
    verified.sort_by(|a, b| a.amount.cmp(&b.amount));
    verified.dedup_by(|a, b| a.amount == b.amount);

    let first = verified[0].clone();
    let min_gap = target
        .checked_mul(Decimal::from(ROUND_UP_MIN_STEP_BPS))
        .map(|v| v / Decimal::from(10_000u32))
        .unwrap_or(Decimal::ZERO);

    let rest: Vec<RoundUpOption> = verified[1..]
        .iter()
        .filter(|o| o.amount - first.amount >= min_gap)
        .cloned()
        .collect();

    if rest.is_empty() {
        return vec![first];
    }

    let mut chosen = vec![first];
    if rest.len() == 1 {
        chosen.push(rest[0].clone());
        return chosen;
    }

    if rest.len() == 2 {
        if rest[1].amount - rest[0].amount >= min_gap {
            chosen.extend(rest);
        } else {
            let better = rest
                .into_iter()
                .min_by_key(|o| {
                    (
                        o.voucher_count,
                        std::cmp::Reverse(roundness_score(o.amount)),
                        o.amount,
                    )
                })
                .expect("rest has two items");
            chosen.push(better);
        }
        return chosen;
    }

    let mid_target = target + (upper_bound - target) / Decimal::from(2u32);
    let max_rest_amount = rest.last().expect("rest non-empty").amount;
    let mid_pool: Vec<&RoundUpOption> = {
        let with_upper_room: Vec<&RoundUpOption> = rest
            .iter()
            .filter(|o| max_rest_amount - o.amount >= min_gap)
            .collect();
        if with_upper_room.is_empty() {
            rest.iter().collect()
        } else {
            with_upper_room
        }
    };
    let mid = (*mid_pool
        .iter()
        .min_by_key(|o| {
            (
                (o.amount - mid_target).abs(),
                o.voucher_count,
                std::cmp::Reverse(roundness_score(o.amount)),
                o.amount,
            )
        })
        .expect("mid_pool non-empty"))
    .clone();

    let upper_opt = rest
        .iter()
        .filter(|o| o.amount > mid.amount && o.amount - mid.amount >= min_gap)
        .min_by_key(|o| {
            (
                o.voucher_count,
                std::cmp::Reverse(roundness_score(o.amount)),
                std::cmp::Reverse(o.amount),
            )
        })
        .cloned();

    chosen.push(mid);
    if let Some(upper) = upper_opt {
        chosen.push(upper);
    }
    chosen.sort_by(|a, b| a.amount.cmp(&b.amount));
    chosen
}

/// Finds up to `MAX_ROUND_UP_OPTIONS` voluntary, split-free round-up amounts in `(target, target * 1.25]`
/// within the same routing/trust band, preserving any higher-priority prefix vouchers.
fn find_round_up_options(
    ranked: &[RankedVoucher],
    base_selected: &[RankedVoucher],
    target: Decimal,
    total_selected: Decimal,
) -> Vec<RoundUpOption> {
    let Some(extra) = target
        .checked_mul(Decimal::from(ROUND_UP_MAX_BPS))
        .map(|v| v / Decimal::from(10_000u32))
    else {
        return Vec::new();
    };
    let Some(upper_bound) = target.checked_add(extra) else {
        return Vec::new();
    };
    if upper_bound <= target {
        return Vec::new();
    }

    let Some(split_rv) = base_selected.last() else {
        return Vec::new();
    };
    let split_no_fit = score_without_fit(split_rv);
    let safe_band = TRUST_BAND_MARGIN - ROUND_UP_FIT_MARGIN;
    let max_per_bundle = crate::services::bundle_processor::MAX_VOUCHERS_PER_BUNDLE;

    let prefix: Vec<&RankedVoucher> = base_selected[..base_selected.len().saturating_sub(1)]
        .iter()
        .filter(|v| score_without_fit(v) > split_no_fit + safe_band)
        .collect();
    let prefix_ids: std::collections::HashSet<&str> = prefix
        .iter()
        .map(|v| v.local_instance_id.as_str())
        .collect();
    let prefix_sum: Decimal = prefix
        .iter()
        .fold(Decimal::ZERO, |acc, v| acc.saturating_add(v.amount));
    let Some(rem_upper) = upper_bound.checked_sub(prefix_sum) else {
        return Vec::new();
    };

    let top_ranked = &ranked[..ranked.len().min(ROUND_UP_SUBSET_TOP_K)];
    let free_top_no_fit = top_ranked
        .iter()
        .filter(|r| !prefix_ids.contains(r.local_instance_id.as_str()))
        .map(score_without_fit)
        .max();

    let mut candidate_sums: std::collections::BTreeSet<Decimal> = std::collections::BTreeSet::new();
    if total_selected > target && total_selected <= upper_bound {
        candidate_sums.insert(total_selected);
    }

    if let Some(top_no_fit) = free_top_no_fit
        && rem_upper > Decimal::ZERO
    {
        let free_pool: Vec<&RankedVoucher> = top_ranked
            .iter()
            .filter(|r| {
                !prefix_ids.contains(r.local_instance_id.as_str())
                    && top_no_fit - score_without_fit(r) <= safe_band
            })
            .collect();

        let mut dp: std::collections::BTreeMap<Decimal, usize> = std::collections::BTreeMap::new();
        dp.insert(Decimal::ZERO, 0);
        let mut overflowed = false;

        for rv in free_pool {
            if dp.len() > MAX_DP_STATES {
                overflowed = true;
                break;
            }
            let mut next_entries: Vec<(Decimal, usize)> = Vec::new();
            for (&sum, &count) in &dp {
                if count >= ROUND_UP_MAX_FREE_VOUCHERS || prefix.len() + count >= max_per_bundle {
                    continue;
                }
                let Some(new_sum) = sum.checked_add(rv.amount) else {
                    continue;
                };
                if new_sum > rem_upper {
                    continue;
                }
                let next_count = count + 1;
                if dp.get(&new_sum).is_none_or(|&prev| next_count < prev) {
                    next_entries.push((new_sum, next_count));
                }
            }
            for (new_sum, next_count) in next_entries {
                dp.entry(new_sum)
                    .and_modify(|prev| {
                        if next_count < *prev {
                            *prev = next_count;
                        }
                    })
                    .or_insert(next_count);
            }
            if dp.len() > MAX_DP_STATES {
                overflowed = true;
                break;
            }
        }

        if !overflowed {
            for &s in dp.keys() {
                if let Some(total) = prefix_sum.checked_add(s)
                    && total > target
                    && total <= upper_bound
                {
                    candidate_sums.insert(total);
                }
            }
        }
    }

    let shortlisted = shortlist_candidate_sums(&candidate_sums, total_selected);
    let mut verified: Vec<RoundUpOption> = Vec::new();

    for cand in shortlisted {
        let rescored = rescore_ranked_for_target(ranked, cand);
        let Some((verified_sel, _)) = select_exact_plan(&rescored, cand) else {
            continue;
        };
        let verified_sum = verified_sel
            .iter()
            .fold(Decimal::ZERO, |acc, r| acc.saturating_add(r.amount));
        if verified_sum != cand {
            continue;
        }
        let retains_prefix = prefix_ids.iter().all(|pid| {
            verified_sel
                .iter()
                .any(|v| v.local_instance_id.as_str() == *pid)
        });
        if !retains_prefix {
            continue;
        }
        let all_in_trust_band = verified_sel.iter().all(|v| {
            if prefix_ids.contains(v.local_instance_id.as_str()) {
                true
            } else {
                free_top_no_fit.is_some_and(|top| top - score_without_fit(v) <= TRUST_BAND_MARGIN)
            }
        });
        if !all_in_trust_band {
            continue;
        }
        verified.push(RoundUpOption {
            amount: cand,
            delta: cand - target,
            voucher_count: verified_sel.len(),
        });
    }

    pick_spaced_round_up_options(verified, target, upper_bound)
}

/// Bounded exact subset search.
///
/// Uses DP with HashMap from sum -> best subset (by higher score sum and fewer items).
/// Limited to n <= 20 for exhaustive; for larger n, uses greedy windowed search.
/// Returns subset that sums exactly to target, preferring higher total score.
fn find_exact_subset(ranked: &[RankedVoucher], target: Decimal) -> Option<Vec<RankedVoucher>> {
    let n = ranked.len();
    if n == 0 {
        return None;
    }
    // For performance, limit exhaustive search to 20 vouchers (2^20 ~ 1M combos).
    // For larger sets, consider only top 20 ranked candidates for subset-sum.
    let candidates: Vec<RankedVoucher> = if n > 20 {
        ranked.iter().take(20).cloned().collect()
    } else {
        ranked.to_vec()
    };

    // DP: map sum -> (score_sum, subset_indices)
    // Deterministic BTreeMap ordering.
    let mut dp: std::collections::BTreeMap<Decimal, (i64, Vec<usize>)> =
        std::collections::BTreeMap::new();
    dp.insert(Decimal::ZERO, (0, Vec::new()));

    for (idx, rv) in candidates.iter().enumerate() {
        if dp.len() > MAX_DP_STATES {
            // Early fallback to None -> Greedy on state explosion
            return None;
        }

        let mut new_entries: std::collections::BTreeMap<Decimal, (i64, Vec<usize>)> =
            std::collections::BTreeMap::new();
        for (sum, (score_sum, subset)) in &dp {
            if subset.len() >= crate::services::bundle_processor::MAX_VOUCHERS_PER_BUNDLE {
                continue;
            }
            let Some(new_sum) = sum.checked_add(rv.amount) else {
                continue;
            };
            if new_sum > target {
                continue;
            }
            let new_score = *score_sum + rv.score;
            let mut new_subset = subset.clone();
            new_subset.push(idx);
            let better_than_dp = match dp.get(&new_sum) {
                Some((es, esub)) => {
                    new_score > *es || (new_score == *es && new_subset.len() < esub.len())
                }
                None => true,
            };
            let better_than_new = match new_entries.get(&new_sum) {
                Some((es, esub)) => {
                    new_score > *es || (new_score == *es && new_subset.len() < esub.len())
                }
                None => true,
            };
            if better_than_dp && better_than_new {
                new_entries.insert(new_sum, (new_score, new_subset));
            }
        }
        dp.extend(new_entries);

        if dp.len() > MAX_DP_STATES {
            return None;
        }
    }

    if let Some((_, indices)) = dp.get(&target) {
        if indices.is_empty() {
            return None;
        }
        let subset = indices.iter().map(|i| candidates[*i].clone()).collect();
        return Some(subset);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rust_decimal_macros::dec;

    #[test]
    fn test_score_boomerang_dominates() {
        let (score_b, _) = score_voucher(
            dec!(10),
            dec!(10),
            true,
            false,
            0.5,
            0,
            "uuid",
            "did:key:zBob",
        );
        let (score_no, _) = score_voucher(
            dec!(10),
            dec!(10),
            false,
            false,
            0.5,
            0,
            "uuid",
            "did:key:zBob",
        );
        assert!(score_b > score_no);
        assert!(score_b - score_no >= 8000);
    }

    #[test]
    fn test_score_eigen_penalty() {
        let (score_eigen, _) = score_voucher(
            dec!(10),
            dec!(10),
            false,
            true,
            0.5,
            0,
            "uuid",
            "did:key:zBob",
        );
        let (score_normal, _) = score_voucher(
            dec!(10),
            dec!(10),
            false,
            false,
            0.5,
            0,
            "uuid",
            "did:key:zBob",
        );
        assert!(score_normal > score_eigen);
        assert_eq!(score_normal - score_eigen, 2500);
    }

    #[test]
    fn test_score_fit_exact_vs_split() {
        let (s_exact, _) = score_voucher(dec!(10), dec!(10), false, false, 0.0, 0, "uuid", "r");
        let (s_split, _) = score_voucher(dec!(20), dec!(10), false, false, 0.0, 0, "uuid", "r");
        assert!(s_exact > s_split);
        assert_eq!(s_exact - s_split, 400); // +300 vs -100
    }

    #[test]
    fn test_find_exact_subset_early_exit() {
        let ranked = vec![
            RankedVoucher {
                local_instance_id: "v1".to_string(),
                score: 100,
                breakdown: ScoreBreakdown::default(),
                reason: SelectionReason::NotSelected,
                amount: dec!(5),
                standard_uuid: "std".to_string(),
            },
            RankedVoucher {
                local_instance_id: "v2".to_string(),
                score: 90,
                breakdown: ScoreBreakdown::default(),
                reason: SelectionReason::NotSelected,
                amount: dec!(5),
                standard_uuid: "std".to_string(),
            },
            RankedVoucher {
                local_instance_id: "v3".to_string(),
                score: 50,
                breakdown: ScoreBreakdown::default(),
                reason: SelectionReason::NotSelected,
                amount: dec!(10),
                standard_uuid: "std".to_string(),
            },
        ];
        let Some(s) = find_exact_subset(&ranked, dec!(10)) else {
            panic!("exact subset summing to 10 must be found");
        };
        assert_eq!(s.len(), 2, "greedy early-exit should pick v1+v2 before v3");
        assert_eq!(s[0].local_instance_id, "v1");
        assert_eq!(s[1].local_instance_id, "v2");
        let total: Decimal = s
            .iter()
            .fold(Decimal::ZERO, |acc, v| acc.saturating_add(v.amount));
        assert_eq!(total, dec!(10));
    }

    #[test]
    fn test_find_exact_subset_dp_cap_fallback() {
        // If DP states explode beyond MAX_DP_STATES, find_exact_subset returns None safely
        let mut ranked = Vec::new();
        for i in 1..=20 {
            // Power of 2 amounts to generate up to 2^20 distinct sums if unconstrained
            ranked.push(RankedVoucher {
                local_instance_id: format!("v{}", i),
                score: 100 - i,
                breakdown: ScoreBreakdown::default(),
                reason: SelectionReason::NotSelected,
                amount: Decimal::from(1i64 << (i - 1)),
                standard_uuid: "std".to_string(),
            });
        }
        // Very large target that encompasses all combinations
        let result = find_exact_subset(&ranked, Decimal::from(10_000_000));
        // With 20 items and unique sums, states would exceed 2000, so it must return None cleanly
        assert!(result.is_none());
    }

    #[test]
    fn test_rank_vouchers_with_wot_bonus_clamping_and_ordering() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();
        let mut wallet = setup_in_memory_wallet(alice);

        let mut v1 = crate::Voucher::default();
        v1.voucher_id = "v1".to_string();
        v1.voucher_standard.uuid = "std-1".to_string();
        v1.nominal_value.amount = "10.00".to_string();
        v1.creation_date = "2024-01-01T00:00:00Z".to_string();
        v1.valid_until = "2099-01-01T00:00:00Z".to_string();

        let mut v2 = v1.clone();
        v2.voucher_id = "v2".to_string();

        wallet.add_voucher_instance(
            "inst-a".to_string(),
            v1,
            crate::wallet::instance::VoucherStatus::Active,
        );
        wallet.add_voucher_instance(
            "inst-b".to_string(),
            v2,
            crate::wallet::instance::VoucherStatus::Active,
        );

        // Without WoT bonus: lexicographic tie-break: inst-a before inst-b
        let unranked = rank_vouchers(&wallet, dec!(10), Some("std-1"), &bob_id);
        assert_eq!(unranked[0].local_instance_id, "inst-a");
        assert_eq!(unranked[0].breakdown.s_wot, 0);

        // With WoT bonus: inst-b gets 500 bonus, should now rank first
        let mut bonuses = HashMap::new();
        bonuses.insert("inst-b".to_string(), 500);
        let ranked =
            rank_vouchers_with_wot(&wallet, dec!(10), Some("std-1"), &bob_id, Some(&bonuses));
        assert_eq!(ranked[0].local_instance_id, "inst-b");
        assert_eq!(ranked[0].breakdown.s_wot, 500);
        assert_eq!(ranked[1].local_instance_id, "inst-a");
        assert_eq!(ranked[1].breakdown.s_wot, 0);
        assert_eq!(ranked[0].score - ranked[1].score, 500);

        // Clamping & veto test: bonus > MAX_WOT_BONUS is clamped to 6000, negative bonus excludes voucher
        let mut clamped_bonuses = HashMap::new();
        clamped_bonuses.insert("inst-a".to_string(), 9000); // should clamp to MAX_WOT_BONUS (6000)
        clamped_bonuses.insert("inst-b".to_string(), -1); // should exclude inst-b (KnownOffender veto)
        let ranked_clamped = rank_vouchers_with_wot(
            &wallet,
            dec!(10),
            Some("std-1"),
            &bob_id,
            Some(&clamped_bonuses),
        );
        assert_eq!(ranked_clamped.len(), 1);
        assert_eq!(ranked_clamped[0].local_instance_id, "inst-a");
        assert_eq!(ranked_clamped[0].breakdown.s_wot, MAX_WOT_BONUS);
    }

    #[test]
    fn test_prepare_transfer_with_wot() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();
        let mut wallet = setup_in_memory_wallet(alice);

        let mut v1 = crate::Voucher::default();
        v1.voucher_id = "v1".to_string();
        v1.voucher_standard.uuid = "std-1".to_string();
        v1.nominal_value.amount = "10.00".to_string();
        v1.creation_date = "2024-01-01T00:00:00Z".to_string();
        v1.valid_until = "2099-01-01T00:00:00Z".to_string();

        let mut v2 = v1.clone();
        v2.voucher_id = "v2".to_string();

        wallet.add_voucher_instance(
            "inst-a".to_string(),
            v1,
            crate::wallet::instance::VoucherStatus::Active,
        );
        wallet.add_voucher_instance(
            "inst-b".to_string(),
            v2,
            crate::wallet::instance::VoucherStatus::Active,
        );

        let mut bonuses = HashMap::new();
        bonuses.insert("inst-b".to_string(), 750);

        let plan =
            prepare_transfer_with_wot(&wallet, dec!(10), Some("std-1"), &bob_id, Some(&bonuses))
                .unwrap();
        assert_eq!(plan.selected[0].local_instance_id, "inst-b");
        assert_eq!(plan.selected[0].breakdown.s_wot, 750);
    }

    #[test]
    fn test_received_split_uses_tx_amount_not_sender_remaining() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();
        let mut wallet = setup_in_memory_wallet(alice);

        // Alice is the recipient of a split (tx.amount = 10, sender kept 90).
        let mut v = crate::Voucher::default();
        v.voucher_id = "v-split".to_string();
        v.voucher_standard.uuid = "std-split".to_string();
        v.nominal_value.amount = "100.00".to_string();
        v.creation_date = "2024-01-01T00:00:00Z".to_string();
        v.valid_until = "2099-01-01T00:00:00Z".to_string();
        let mut tx = crate::Transaction::default();
        tx.t_type = "split".to_string();
        tx.sender_id = Some(bob_id.clone());
        tx.amount = "10.00".to_string();
        tx.sender_remaining_amount = Some("90.00".to_string());
        v.transactions.push(tx);

        wallet.add_voucher_instance(
            "inst-split".to_string(),
            v,
            crate::wallet::instance::VoucherStatus::Active,
        );

        let ranked = rank_vouchers_with_context(
            &wallet,
            Some(alice),
            dec!(10),
            Some("std-split"),
            None,
            &bob_id,
            None,
        );
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].amount, dec!(10));
    }

    #[test]
    fn test_is_test_filter_isolates_real_and_test_vouchers() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();
        let mut wallet = setup_in_memory_wallet(alice);

        let mut v_real = crate::Voucher::default();
        v_real.voucher_id = "v-real".to_string();
        v_real.voucher_standard.uuid = "std-shared".to_string();
        v_real.nominal_value.amount = "50.00".to_string();
        v_real.non_redeemable_test_voucher = false;
        v_real.creation_date = "2024-01-01T00:00:00Z".to_string();
        v_real.valid_until = "2099-01-01T00:00:00Z".to_string();

        let mut v_test = v_real.clone();
        v_test.voucher_id = "v-test".to_string();
        v_test.nominal_value.amount = "100.00".to_string();
        v_test.non_redeemable_test_voucher = true;

        wallet.add_voucher_instance(
            "inst-real".to_string(),
            v_real,
            crate::wallet::instance::VoucherStatus::Active,
        );
        wallet.add_voucher_instance(
            "inst-test".to_string(),
            v_test,
            crate::wallet::instance::VoucherStatus::Active,
        );

        let err = prepare_transfer_with_context(
            &wallet,
            Some(alice),
            dec!(120),
            Some("std-shared"),
            Some(false),
            &bob_id,
            None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            crate::error::VoucherCoreError::InsufficientFunds { .. }
        ));

        let plan_test = prepare_transfer_with_context(
            &wallet,
            Some(alice),
            dec!(80),
            Some("std-shared"),
            Some(true),
            &bob_id,
            None,
        )
        .unwrap();
        assert_eq!(plan_test.selected.len(), 1);
        assert_eq!(plan_test.selected[0].local_instance_id, "inst-test");
    }

    #[test]
    fn test_high_wot_split_beats_untrusted_exact_match() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();
        let mut wallet = setup_in_memory_wallet(alice);

        let mut v_trusted = crate::Voucher::default();
        v_trusted.voucher_id = "v-trusted".to_string();
        v_trusted.voucher_standard.uuid = "std-wot".to_string();
        v_trusted.nominal_value.amount = "100.00".to_string();
        v_trusted.creation_date = "2024-01-01T00:00:00Z".to_string();
        v_trusted.valid_until = "2099-01-01T00:00:00Z".to_string();

        let mut v_untrusted_exact = v_trusted.clone();
        v_untrusted_exact.voucher_id = "v-untrusted".to_string();
        v_untrusted_exact.nominal_value.amount = "60.00".to_string();

        wallet.add_voucher_instance(
            "inst-trusted".to_string(),
            v_trusted,
            crate::wallet::instance::VoucherStatus::Active,
        );
        wallet.add_voucher_instance(
            "inst-untrusted".to_string(),
            v_untrusted_exact,
            crate::wallet::instance::VoucherStatus::Active,
        );

        let mut bonuses = HashMap::new();
        bonuses.insert("inst-trusted".to_string(), 4_000);
        bonuses.insert("inst-untrusted".to_string(), 0);

        let plan =
            prepare_transfer_with_wot(&wallet, dec!(60), Some("std-wot"), &bob_id, Some(&bonuses))
                .unwrap();
        assert_eq!(plan.selected.len(), 1);
        assert_eq!(plan.selected[0].local_instance_id, "inst-trusted");
        assert!(plan.needs_split);
    }

    #[test]
    fn test_stealth_creator_return_gets_boomerang_priority() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();
        let mut wallet = setup_in_memory_wallet(alice);

        let mut v_stealth_bob = crate::Voucher::default();
        v_stealth_bob.voucher_id = "v-bob".to_string();
        v_stealth_bob.voucher_standard.uuid = "std-stealth".to_string();
        v_stealth_bob.nominal_value.amount = "20.00".to_string();
        v_stealth_bob.creator_profile.id = Some(bob_id.clone());
        v_stealth_bob.creation_date = "2024-01-01T00:00:00Z".to_string();
        v_stealth_bob.valid_until = "2099-01-01T00:00:00Z".to_string();
        let mut tx = crate::Transaction::default();
        tx.t_type = "transfer".to_string();
        tx.privacy_guard = Some("encrypted".to_string());
        tx.amount = "20.00".to_string();
        v_stealth_bob.transactions.push(tx);

        wallet.add_voucher_instance(
            "inst-bob".to_string(),
            v_stealth_bob,
            crate::wallet::instance::VoucherStatus::Active,
        );

        let ranked = rank_vouchers(&wallet, dec!(20), Some("std-stealth"), &bob_id);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].breakdown.s_closure, 11_000);
    }

    #[test]
    fn s04_q4_empty_valid_until_and_ambiguous_identityless_stealth_split_fail_closed() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();
        let mut wallet = setup_in_memory_wallet(alice);

        // 1. Empty `valid_until` must be excluded fail-closed.
        let mut v_empty_vu = crate::Voucher::default();
        v_empty_vu.voucher_id = "v-empty-vu".to_string();
        v_empty_vu.voucher_standard.uuid = "std-q4".to_string();
        v_empty_vu.nominal_value.amount = "25.00".to_string();
        v_empty_vu.creation_date = "2024-01-01T00:00:00Z".to_string();
        wallet.add_voucher_instance(
            "inst-empty-vu".to_string(),
            v_empty_vu,
            crate::wallet::instance::VoucherStatus::Active,
        );

        // 2. Anonymous split (`sender_id == None` and `sender_remaining_amount.is_some()`)
        //    must fail closed to Decimal::ZERO / excluded when `identity` is `None`.
        let mut v_ambig_split = crate::Voucher::default();
        v_ambig_split.voucher_id = "v-ambig-split".to_string();
        v_ambig_split.voucher_standard.uuid = "std-q4".to_string();
        v_ambig_split.nominal_value.amount = "100.00".to_string();
        v_ambig_split.creation_date = "2024-01-01T00:00:00Z".to_string();
        v_ambig_split.valid_until = "2099-01-01T00:00:00Z".to_string();
        v_ambig_split.transactions.push(crate::Transaction {
            t_type: "split".to_string(),
            sender_id: None,
            amount: "10.00".to_string(),
            sender_remaining_amount: Some("90.00".to_string()),
            ..Default::default()
        });
        wallet.add_voucher_instance(
            "inst-ambig-split".to_string(),
            v_ambig_split,
            crate::wallet::instance::VoucherStatus::Active,
        );

        let ranked = rank_vouchers(&wallet, dec!(10), Some("std-q4"), &bob_id);
        assert!(
            ranked.is_empty(),
            "Both empty valid_until and ambiguous identityless split must be excluded, got {:?}",
            ranked
        );
    }

    fn make_test_voucher(
        id: &str,
        std_uuid: &str,
        amount: &str,
        creator_id: Option<&str>,
    ) -> crate::Voucher {
        let mut v = crate::Voucher::default();
        v.voucher_id = id.to_string();
        v.voucher_standard.uuid = std_uuid.to_string();
        v.nominal_value.amount = amount.to_string();
        v.creator_profile.id = creator_id.map(str::to_string);
        v.creation_date = "2024-01-01T00:00:00Z".to_string();
        v.valid_until = "2099-01-01T00:00:00Z".to_string();
        if let Some(cid) = creator_id {
            let mut tx = crate::Transaction::default();
            tx.t_type = "transfer".to_string();
            tx.sender_id = Some(cid.to_string());
            tx.amount = amount.to_string();
            v.transactions.push(tx);
        }
        v
    }

    #[test]
    fn test_round_up_options_only_populated_on_split_and_spaced_within_25_percent() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();
        let mut wallet = setup_in_memory_wallet(alice);

        for (idx, amt) in [
            ("v1", "10.00"),
            ("v2", "9.00"),
            ("v3", "10.00"),
            ("v4", "22.00"),
            ("v5", "25.00"), // > +25% of 18.50 (23.125), must be excluded
        ] {
            wallet.add_voucher_instance(
                idx.to_string(),
                make_test_voucher(idx, "std-ru", amt, None),
                crate::wallet::instance::VoucherStatus::Active,
            );
        }

        // ExactMatch -> empty round_up_options
        let exact_plan = prepare_transfer(&wallet, dec!(10), Some("std-ru"), &bob_id).unwrap();
        assert!(!exact_plan.needs_split);
        assert!(exact_plan.round_up_options.is_empty());

        // SubsetExact -> empty round_up_options
        let subset_plan = prepare_transfer(&wallet, dec!(19), Some("std-ru"), &bob_id).unwrap();
        assert!(!subset_plan.needs_split);
        assert!(subset_plan.round_up_options.is_empty());

        // Split needed at 18.50 -> exact 3 spaced round-up tiers: [19.00 (2), 20.00 (2), 22.00 (1)]
        let plan = prepare_transfer(&wallet, dec!(18.50), Some("std-ru"), &bob_id).unwrap();
        assert!(plan.needs_split);
        assert_eq!(
            plan.round_up_options,
            vec![
                RoundUpOption {
                    amount: dec!(19.00),
                    delta: dec!(0.50),
                    voucher_count: 2,
                },
                RoundUpOption {
                    amount: dec!(20.00),
                    delta: dec!(1.50),
                    voucher_count: 2,
                },
                RoundUpOption {
                    amount: dec!(22.00),
                    delta: dec!(3.50),
                    voucher_count: 1,
                },
            ]
        );
        for opt in &plan.round_up_options {
            let roundtrip = prepare_transfer(&wallet, opt.amount, Some("std-ru"), &bob_id).unwrap();
            assert!(!roundtrip.needs_split);
            assert_eq!(roundtrip.selected.len(), opt.voucher_count);
        }
    }

    #[test]
    fn test_round_up_respects_exact_25_percent_boundary() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();
        let mut wallet = setup_in_memory_wallet(alice);

        // Target 20 -> +25% upper bound is exactly 25.00; 26.00 must be excluded.
        wallet.add_voucher_instance(
            "v25".to_string(),
            make_test_voucher("v25", "std-b", "25.00", None),
            crate::wallet::instance::VoucherStatus::Active,
        );
        wallet.add_voucher_instance(
            "v26".to_string(),
            make_test_voucher("v26", "std-b", "26.00", None),
            crate::wallet::instance::VoucherStatus::Active,
        );

        let plan = prepare_transfer(&wallet, dec!(20), Some("std-b"), &bob_id).unwrap();
        assert!(plan.needs_split);
        assert_eq!(plan.round_up_options.len(), 1);
        assert_eq!(plan.round_up_options[0].amount, dec!(25.00));
        assert_eq!(plan.round_up_options[0].delta, dec!(5.00));
        assert_eq!(plan.round_up_options[0].voucher_count, 1);
    }

    #[test]
    fn test_round_up_excludes_untrusted_voucher_outside_trust_band() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();
        let mut wallet = setup_in_memory_wallet(alice);

        wallet.add_voucher_instance(
            "inst-trusted".to_string(),
            make_test_voucher("v-trusted", "std-tb", "50.00", None),
            crate::wallet::instance::VoucherStatus::Active,
        );
        wallet.add_voucher_instance(
            "inst-untrusted-fit".to_string(),
            make_test_voucher("v-untrusted", "std-tb", "20.00", None),
            crate::wallet::instance::VoucherStatus::Active,
        );

        let mut bonuses = HashMap::new();
        bonuses.insert("inst-trusted".to_string(), 4_000);
        bonuses.insert("inst-untrusted-fit".to_string(), 0);

        let plan = prepare_transfer_with_wot(
            &wallet,
            dec!(18.50),
            Some("std-tb"),
            &bob_id,
            Some(&bonuses),
        )
        .unwrap();
        assert!(plan.needs_split);
        assert!(
            plan.round_up_options.is_empty(),
            "Untrusted 20.00 voucher must never leak into round_up_options: {:?}",
            plan.round_up_options
        );
    }

    #[test]
    fn test_round_up_creator_return_prefix_protection_against_subset_sum_trap() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();

        // Case A: 4 x 5 (WoT 6000 -> sum 24000) beats both 10 (Creator 11000) + 5 + 5 (sum 23000)
        // and 10 (Creator 11000) + 10 (WoT 6000) = 17000 in Stage 2 subset-sum!
        // Prefix protection must catch this and NOT suggest 20.00.
        let mut wallet_trap = setup_in_memory_wallet(alice);
        wallet_trap.add_voucher_instance(
            "creator-10".to_string(),
            make_test_voucher("vc", "std-cr", "10.00", Some(&bob_id)),
            crate::wallet::instance::VoucherStatus::Active,
        );
        wallet_trap.add_voucher_instance(
            "wot-10".to_string(),
            make_test_voucher("vw10", "std-cr", "10.00", None),
            crate::wallet::instance::VoucherStatus::Active,
        );
        for i in 1..=4 {
            wallet_trap.add_voucher_instance(
                format!("wot-5-{}", i),
                make_test_voucher(&format!("vw5-{}", i), "std-cr", "5.00", None),
                crate::wallet::instance::VoucherStatus::Active,
            );
        }
        let mut high_wot = HashMap::new();
        high_wot.insert("wot-10".to_string(), 6_000);
        for i in 1..=4 {
            high_wot.insert(format!("wot-5-{}", i), 6_000);
        }

        let plan_trap = prepare_transfer_with_wot(
            &wallet_trap,
            dec!(18.50),
            Some("std-cr"),
            &bob_id,
            Some(&high_wot),
        )
        .unwrap();
        assert!(plan_trap.needs_split);
        assert_eq!(plan_trap.selected[0].local_instance_id, "creator-10");
        assert!(
            plan_trap
                .round_up_options
                .iter()
                .all(|o| o.amount != dec!(20)),
            "20.00 must be rejected when Stage 2 would drop creator-10 for 4x5"
        );
        for opt in &plan_trap.round_up_options {
            let rt = prepare_transfer_with_wot(
                &wallet_trap,
                opt.amount,
                Some("std-cr"),
                &bob_id,
                Some(&high_wot),
            )
            .unwrap();
            assert!(!rt.needs_split);
            assert!(
                rt.selected
                    .iter()
                    .any(|v| v.local_instance_id == "creator-10"),
                "Any offered round-up option must preserve creator-10"
            );
        }

        // Case B: When wot-10 has higher WoT (4000) and 5s have 1500, creator-10 + wot-10 (15000)
        // beats both creator-10 + 5 + 5 (14000) and 4x5 (6000), so 20.00 IS safely suggested with
        // voucher_count == 2 and creator-10 preserved!
        let mut safe_wot = HashMap::new();
        safe_wot.insert("wot-10".to_string(), 4_000);
        for i in 1..=4 {
            safe_wot.insert(format!("wot-5-{}", i), 1_500);
        }
        let plan_safe = prepare_transfer_with_wot(
            &wallet_trap,
            dec!(18.50),
            Some("std-cr"),
            &bob_id,
            Some(&safe_wot),
        )
        .unwrap();
        assert!(plan_safe.needs_split);
        let opt_20 = plan_safe
            .round_up_options
            .iter()
            .find(|o| o.amount == dec!(20))
            .expect("20.00 round-up option must be offered when creator-10 is preserved");
        assert_eq!(opt_20.delta, dec!(1.50));
        assert_eq!(opt_20.voucher_count, 2);
        let rt_20 = prepare_transfer_with_wot(
            &wallet_trap,
            dec!(20),
            Some("std-cr"),
            &bob_id,
            Some(&safe_wot),
        )
        .unwrap();
        assert!(!rt_20.needs_split);
        assert_eq!(rt_20.selected.len(), 2);
        assert!(
            rt_20
                .selected
                .iter()
                .any(|v| v.local_instance_id == "creator-10")
        );
    }

    #[test]
    fn test_round_up_spacing_roundness_and_shortlist_caps() {
        // 1. roundness_score hierarchy: div10 (4) > div5 (3) > int (2) > 1-dec (1) > 2-dec (0)
        assert_eq!(roundness_score(dec!(20.00)), 4);
        assert_eq!(roundness_score(dec!(15.00)), 3);
        assert_eq!(roundness_score(dec!(17.00)), 2);
        assert_eq!(roundness_score(dec!(17.50)), 1);
        assert_eq!(roundness_score(dec!(17.25)), 0);

        // 2. When two upper candidates are closer than 3% min_gap, pick fewer vouchers then rounder amount.
        let spaced = pick_spaced_round_up_options(
            vec![
                RoundUpOption {
                    amount: dec!(19.00),
                    delta: dec!(0.50),
                    voucher_count: 2,
                },
                RoundUpOption {
                    amount: dec!(20.00),
                    delta: dec!(1.50),
                    voucher_count: 1,
                },
                RoundUpOption {
                    amount: dec!(20.20),
                    delta: dec!(1.70),
                    voucher_count: 2,
                },
            ],
            dec!(18.50),
            dec!(23.125),
        );
        assert_eq!(spaced.len(), 2);
        assert_eq!(spaced[0].amount, dec!(19.00));
        assert_eq!(spaced[1].amount, dec!(20.00));

        // 3. When > 3 spaced tiers exist, select first + mid + upper (<= 3).
        let three_tiers = pick_spaced_round_up_options(
            vec![
                RoundUpOption {
                    amount: dec!(19.00),
                    delta: dec!(0.50),
                    voucher_count: 2,
                },
                RoundUpOption {
                    amount: dec!(19.80),
                    delta: dec!(1.30),
                    voucher_count: 2,
                },
                RoundUpOption {
                    amount: dec!(20.80),
                    delta: dec!(2.30),
                    voucher_count: 2,
                },
                RoundUpOption {
                    amount: dec!(22.00),
                    delta: dec!(3.50),
                    voucher_count: 1,
                },
                RoundUpOption {
                    amount: dec!(23.00),
                    delta: dec!(4.50),
                    voucher_count: 3,
                },
            ],
            dec!(18.50),
            dec!(23.125),
        );
        assert_eq!(
            three_tiers.iter().map(|o| o.amount).collect::<Vec<_>>(),
            vec![dec!(19.00), dec!(20.80), dec!(22.00)]
        );

        // 4. Shortlist caps at MAX_ROUND_UP_CANDIDATE_CHECKS while preserving smallest 8 & total_selected.
        let mut many_cands = std::collections::BTreeSet::new();
        for i in 1..=60 {
            many_cands.insert(dec!(100) + Decimal::new(i, 2));
        }
        let shortlisted = shortlist_candidate_sums(&many_cands, dec!(100.42));
        assert_eq!(shortlisted.len(), MAX_ROUND_UP_CANDIDATE_CHECKS);
        assert!(shortlisted.contains(&dec!(100.01)));
        assert!(shortlisted.contains(&dec!(100.08)));
        assert!(shortlisted.contains(&dec!(100.42)));
        assert!(shortlisted.contains(&dec!(100.60)));
    }

    #[test]
    fn test_round_up_free_voucher_count_cap_and_prefix_safe_band() {
        use crate::test_utils::{ACTORS, setup_in_memory_wallet};
        let alice = &ACTORS.alice.identity;
        let bob_id = ACTORS.bob.identity.user_id.clone();
        let mut wallet = setup_in_memory_wallet(alice);

        // 6 vouchers of 1.00 each, target = 4.80 (upper_bound = 6.00): total_selected = 5.00 (5 vouchers)
        // succeeds via total_selected, while 6.00 is inside +25% yet requires 6 > ROUND_UP_MAX_FREE_VOUCHERS (4)
        // free vouchers and must NOT be assembled by the DP loop.
        for i in 1..=6 {
            wallet.add_voucher_instance(
                format!("u-{}", i),
                make_test_voucher(&format!("vu-{}", i), "std-cap", "1.00", None),
                crate::wallet::instance::VoucherStatus::Active,
            );
        }
        let plan = prepare_transfer(&wallet, dec!(4.80), Some("std-cap"), &bob_id).unwrap();
        assert!(plan.needs_split);
        assert_eq!(
            plan.round_up_options
                .iter()
                .map(|o| o.amount)
                .collect::<Vec<_>>(),
            vec![dec!(5.00)]
        );

        // safe_band boundary (TRUST_BAND_MARGIN - ROUND_UP_FIT_MARGIN = 1100):
        // v-top (100.00, WoT 4000) splits for target 18.50.
        // v-edge (20.00, WoT 2700, gap 1300 > 1100, <= 1500) must be excluded.
        // v-safe (22.00, WoT 2900, gap 1100 == 1100) must be included.
        let mut w_band = setup_in_memory_wallet(alice);
        w_band.add_voucher_instance(
            "v-top".to_string(),
            make_test_voucher("vt", "std-sb", "100.00", None),
            crate::wallet::instance::VoucherStatus::Active,
        );
        w_band.add_voucher_instance(
            "v-edge".to_string(),
            make_test_voucher("ve", "std-sb", "20.00", None),
            crate::wallet::instance::VoucherStatus::Active,
        );
        w_band.add_voucher_instance(
            "v-safe".to_string(),
            make_test_voucher("vs", "std-sb", "22.00", None),
            crate::wallet::instance::VoucherStatus::Active,
        );
        let mut wot_sb = HashMap::new();
        wot_sb.insert("v-top".to_string(), 4_000);
        wot_sb.insert("v-edge".to_string(), 2_700);
        wot_sb.insert("v-safe".to_string(), 2_900);
        let plan_sb =
            prepare_transfer_with_wot(&w_band, dec!(18.50), Some("std-sb"), &bob_id, Some(&wot_sb))
                .unwrap();
        assert!(plan_sb.needs_split);
        assert_eq!(
            plan_sb.round_up_options,
            vec![RoundUpOption {
                amount: dec!(22.00),
                delta: dec!(3.50),
                voucher_count: 1,
            }]
        );
    }

    proptest::proptest! {
        #[test]
        fn proptest_round_up_options_invariants(
            amounts in proptest::collection::vec(1u32..=100, 2..=10),
            target_num in 1u32..=150,
            has_fraction in proptest::bool::ANY,
        ) {
            use crate::test_utils::{ACTORS, setup_in_memory_wallet};
            let alice = &ACTORS.alice.identity;
            let bob_id = ACTORS.bob.identity.user_id.clone();
            let mut wallet = setup_in_memory_wallet(alice);

            let mut total_avail = Decimal::ZERO;
            for (idx, amt) in amounts.iter().enumerate() {
                let d = Decimal::from(*amt);
                total_avail += d;
                wallet.add_voucher_instance(
                    format!("p-{}", idx),
                    make_test_voucher(&format!("pv-{}", idx), "std-prop", &d.to_string(), None),
                    crate::wallet::instance::VoucherStatus::Active,
                );
            }

            let target = Decimal::from(target_num)
                + if has_fraction { dec!(0.50) } else { Decimal::ZERO };
            proptest::prop_assume!(target <= total_avail);

            let plan = prepare_transfer(&wallet, target, Some("std-prop"), &bob_id).unwrap();
            if !plan.needs_split {
                proptest::prop_assert!(plan.round_up_options.is_empty());
            } else {
                proptest::prop_assert!(plan.round_up_options.len() <= MAX_ROUND_UP_OPTIONS);
                let upper = target + (target * Decimal::from(ROUND_UP_MAX_BPS)) / Decimal::from(10_000u32);
                for win in plan.round_up_options.windows(2) {
                    proptest::prop_assert!(win[0].amount < win[1].amount);
                }
                for opt in &plan.round_up_options {
                    proptest::prop_assert!(opt.amount > target && opt.amount <= upper);
                    proptest::prop_assert_eq!(opt.delta, opt.amount - target);
                    let rt = prepare_transfer(&wallet, opt.amount, Some("std-prop"), &bob_id).unwrap();
                    proptest::prop_assert!(!rt.needs_split);
                    proptest::prop_assert_eq!(rt.selected.len(), opt.voucher_count);
                }
            }
        }
    }
}
