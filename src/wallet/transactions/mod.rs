//! # src/wallet/transactions
//!
//! Contains the core logic for creating and processing
//! transactions and bundles (bundle creation, bundle reception,
//! single/multi transfers) as well as the signature workflow
//! (requesting, creating, processing signatures).
//! This module consolidates the former `transaction_handler.rs` and
//! `signature_handler.rs` into a single coherent domain.
//!
//! **Decoupled persistence (Phase 2):** All methods in this module are
//! pure in-memory state machines. They mutate only `Wallet` fields
//! (`voucher_store`, `*_fingerprints`, `pending_events`, …) and take
//! **no** `&mut FileStorage`. Durable 2-phase commit (staging →
//! `store_binding_hash` → `write_generation`) is owned exclusively by
//! `FileStorage::commit_wallet_atomic`.

use crate::error::VoucherCoreError;
use crate::models::profile::UserIdentity;
use crate::models::voucher::Voucher;
use crate::wallet::Wallet;
pub(super) use crate::wallet::{format_bff_name, types};

mod bundle_outbound;
mod claims;
mod conflicts;
mod ingress;
mod signatures;
mod transfer;

const MAX_COUNTERPARTY_NAME_CHARS: usize = 64;

/// HMSEC-SA06-10: True for Unicode format/invisible characters that are
/// commonly abused for spoofing or rendering manipulation (zero-width
/// characters, joiners, bidi embedding/overrides, BOM-class marks).
pub(super) fn is_invisible_format_char(c: char) -> bool {
    matches!(c as u32,
        0x200B..=0x200F       // ZWSP, ZWNJ, ZWJ, LRM, RLM
        | 0x202A..=0x202E     // bidi embedding & pop-directional formats
        | 0x2060..=0x206F     // word joiner & invisible operators
        | 0xFEFF              // zero-width no-break space / BOM
    )
}

/// HMSEC-SA06-10: Sanitizes an attacker-supplied display name before it is
/// stored in the local event feed (`EventBffData.counterparty_name`) or the
/// persistent bundle metadata history. Control characters and invisible
/// format characters are stripped and the length is bounded. This preserves
/// the display purpose of the field while removing injection and log-bloat
/// vectors. It deliberately does NOT touch `counterparty_id`, whose
/// retention is protected intentional design for offline forensics
/// (HMSEC-SA06-05).
pub(super) fn sanitize_display_name(raw: Option<String>) -> Option<String> {
    let cleaned: String = raw?
        .chars()
        .filter(|c| !c.is_control() && !is_invisible_format_char(*c))
        .take(MAX_COUNTERPARTY_NAME_CHARS)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

// ---------------------------------------------------------------------------
// Helper functions for de-nesting and deduplication (refactoring plan)
// ---------------------------------------------------------------------------

/// Derives the identity-bound change key using the identity's IKM and the
/// transaction's `prev_hash`.
///
/// Delegates to the canonical implementation in `crate::services::crypto`.
pub(super) fn derive_deterministic_change_key(
    identity: &UserIdentity,
    prev_hash: &str,
) -> Result<crate::services::crypto::EphemeralKey, VoucherCoreError> {
    crate::services::crypto::derive_deterministic_change_key(
        &identity.signing_key,
        &identity.user_id,
        prev_hash,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L2TransferMode {
    Offline,
    DurableIntent(u32),
}

impl Wallet {
    /// Rejects spending any voucher whose most recent transaction timestamp lies
    /// strictly in the future relative to the current clock.
    ///
    /// SECURITY (AUDIT-00-WILDCARD-20/21): Compare parsed instants, not raw
    /// RFC 3339 strings — lexicographic order diverges from chronological
    /// order when offsets differ (e.g. +14:00 vs Z). Also fail-closed on
    /// unparseable timestamps (no unwrap panic — attacker-controlled t_time
    /// must not abort the host process).
    pub(super) fn check_voucher_not_locked_until(
        voucher: &Voucher,
    ) -> Result<(), VoucherCoreError> {
        if let Some(last_tx) = voucher.transactions.last() {
            let now_str = crate::services::utils::get_current_timestamp();
            if let (Ok(last_dt), Ok(now_dt)) = (
                crate::services::voucher_validation::parse_rfc3339_instant(
                    &last_tx.t_time,
                    "Transaction",
                    &last_tx.t_id,
                ),
                chrono::DateTime::parse_from_rfc3339(&now_str),
            ) {
                let last_utc = last_dt.with_timezone(&chrono::Utc);
                let now_utc = now_dt.with_timezone(&chrono::Utc);
                if last_utc > now_utc {
                    let diff = last_utc.signed_duration_since(now_utc);
                    let wait_duration = format!(
                        "{}h {}m {}s",
                        diff.num_hours(),
                        diff.num_minutes() % 60,
                        diff.num_seconds() % 60
                    );
                    return Err(VoucherCoreError::VoucherLockedUntil {
                        until: last_tx.t_time.clone(),
                        now: now_str,
                        wait_duration,
                    });
                }
            }
        }
        Ok(())
    }
}
