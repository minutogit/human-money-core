//! # src/wallet/conflicts/maintenance.rs
//!
//! Storage maintenance, cleanup and helper utilities for fingerprint management.

use super::super::Wallet;
use super::super::types::CleanupReport;
use crate::error::VoucherCoreError;
use crate::models::conflict::TransactionFingerprint;
use crate::services::conflict_manager;
use crate::wallet::instance::VoucherStatus;
use chrono::{DateTime, Duration, Utc};

impl Wallet {
    /// Removes all expired fingerprints from storage.
    /// Returns the number of removed entries.
    pub fn cleanup_expired_fingerprints(&mut self) -> usize {
        conflict_manager::cleanup_known_fingerprints(&mut self.known_fingerprints)
    }

    /// Performs complete storage cleanup for fingerprints and archive data.
    ///
    /// This function implements a multi-stage cleanup process:
    ///
    /// **Phase 1: Deletion of expired entries**
    /// First, all fingerprints from histories whose `valid_until` date lies in the past are removed.
    ///
    /// **Phase 2: Selective, limit-based cleanup**
    /// If the total number of fingerprints exceeds a hard limit (`MAX_FINGERPRINTS`),
    /// a percentage-based reduction (`CLEANUP_PERCENTAGE`) is performed.
    ///
    /// **Phase 3: Archive cleanup**
    /// Removes outdated voucher instances and double-spend proofs from the archive
    /// once they have exceeded a configurable grace period (`archive_grace_period_years`).
    ///
    /// # Arguments
    /// * `max_fingerprints_override` - Optional value to override the fingerprint limit (for tests).
    /// * `archive_grace_period_years` - Retention period for archive data in years.
    ///
    /// # Returns
    /// A `CleanupReport` summarizing the number of removed entries across all phases.
    pub fn run_storage_cleanup(
        &mut self,
        max_fingerprints_override: Option<usize>,
        archive_grace_period_years: i64,
    ) -> Result<CleanupReport, VoucherCoreError> {
        const MAX_FINGERPRINTS_CONST: usize = 50_000;
        const CLEANUP_PERCENTAGE: f32 = 0.10;

        let mut report = CleanupReport::default();
        let now = Utc::now();

        // --- Phase 1: Deletion of expired entries (per-entry, never cross-store bucket wipe) ---
        let is_expired = |deletable_at: &str| {
            DateTime::parse_from_rfc3339(deletable_at)
                .is_ok_and(|valid_until| valid_until.with_timezone(&Utc) < now)
        };

        if self
            .all_fingerprints()
            .any(|fp| is_expired(&fp.deletable_at))
        {
            report.expired_fingerprints_removed =
                self.retain_fingerprints(|fp| !is_expired(&fp.deletable_at));
        }

        self.active_gossip
            .direct_queue
            .retain(|d| !is_expired(&d.fingerprint.deletable_at));
        self.active_gossip
            .fresh_gossip_pool
            .retain(|fp| !is_expired(&fp.deletable_at));
        self.active_gossip.quarantine_direct_queue.retain(|q| {
            !(is_expired(&q.pair[0].deletable_at) && is_expired(&q.pair[1].deletable_at))
        });
        self.active_gossip.quarantine_relay_pool.retain(|pair| {
            !(is_expired(&pair[0].deletable_at) && is_expired(&pair[1].deletable_at))
        });

        // --- Phase 2: Selective deletion by recency ---
        // ARCHITECTURE (KISS-Immune): Only volatile foreign and local history caches participate
        // in opportunistic capacity trimming. `own_fingerprints.history` is the user's authoritative
        // ledger to prevent accidental double-spends and must never be trimmed opportunistically.
        let current_total_count: usize = self
            .known_fingerprints
            .local_history
            .values()
            .map(|v| v.len())
            .sum::<usize>()
            + self
                .known_fingerprints
                .foreign_fingerprints
                .values()
                .map(|v| v.len())
                .sum::<usize>();

        let max_fingerprints = max_fingerprints_override.unwrap_or(MAX_FINGERPRINTS_CONST);
        if current_total_count > max_fingerprints {
            let target_removal_count =
                (current_total_count as f32 * CLEANUP_PERCENTAGE).ceil() as usize;

            let parse_ts = |s: &str| -> (i64, u32) {
                DateTime::parse_from_rfc3339(s)
                    .map(|dt| (dt.timestamp(), dt.timestamp_subsec_nanos()))
                    .unwrap_or((i64::MIN, 0))
            };

            // Track exact `(is_foreign, ds_tag, vec_idx)` targets rather than deleting by `t_id`
            // globally so same-`t_id` equivocation siblings are never collaterally wiped.
            struct Phase2EvictCandidate {
                ts: (i64, u32),
                is_foreign: bool,
                ds_tag: String,
                vec_idx: usize,
                t_id: String,
            }
            let mut candidates: Vec<Phase2EvictCandidate> = Vec::new();
            for (tag, fps) in &self.known_fingerprints.foreign_fingerprints {
                for (idx, fp) in fps.iter().enumerate() {
                    candidates.push(Phase2EvictCandidate {
                        ts: parse_ts(&fp.deletable_at),
                        is_foreign: true,
                        ds_tag: tag.clone(),
                        vec_idx: idx,
                        t_id: fp.t_id.clone(),
                    });
                }
            }
            for (tag, fps) in &self.known_fingerprints.local_history {
                for (idx, fp) in fps.iter().enumerate() {
                    candidates.push(Phase2EvictCandidate {
                        ts: parse_ts(&fp.deletable_at),
                        is_foreign: false,
                        ds_tag: tag.clone(),
                        vec_idx: idx,
                        t_id: fp.t_id.clone(),
                    });
                }
            }
            candidates.sort_by(|a, b| {
                a.ts.cmp(&b.ts)
                    .then_with(|| a.t_id.cmp(&b.t_id))
                    .then_with(|| a.is_foreign.cmp(&b.is_foreign))
                    .then_with(|| a.ds_tag.cmp(&b.ds_tag))
                    .then_with(|| a.vec_idx.cmp(&b.vec_idx))
            });

            let mut foreign_drop: std::collections::HashMap<
                String,
                std::collections::HashSet<usize>,
            > = std::collections::HashMap::new();
            let mut local_drop: std::collections::HashMap<
                String,
                std::collections::HashSet<usize>,
            > = std::collections::HashMap::new();
            for c in candidates.into_iter().take(target_removal_count) {
                if c.is_foreign {
                    foreign_drop.entry(c.ds_tag).or_default().insert(c.vec_idx);
                } else {
                    local_drop.entry(c.ds_tag).or_default().insert(c.vec_idx);
                }
            }

            let mut removed_count = 0;
            for (tag, fps) in self.known_fingerprints.local_history.iter_mut() {
                if let Some(drop_set) = local_drop.get(tag) {
                    let before = fps.len();
                    let mut idx = 0usize;
                    fps.retain(|_| {
                        let keep = !drop_set.contains(&idx);
                        idx += 1;
                        keep
                    });
                    removed_count += before - fps.len();
                }
            }
            for (tag, fps) in self.known_fingerprints.foreign_fingerprints.iter_mut() {
                if let Some(drop_set) = foreign_drop.get(tag) {
                    let before = fps.len();
                    let mut idx = 0usize;
                    fps.retain(|_| {
                        let keep = !drop_set.contains(&idx);
                        idx += 1;
                        keep
                    });
                    removed_count += before - fps.len();
                }
            }

            // Clean up now-empty buckets
            self.known_fingerprints
                .local_history
                .retain(|_, fps| !fps.is_empty());
            self.known_fingerprints
                .foreign_fingerprints
                .retain(|_, fps| !fps.is_empty());

            report.limit_based_fingerprints_removed = removed_count;
        }

        // --- Phase 3: Archive cleanup ---
        let grace_days = archive_grace_period_years.max(0).saturating_mul(365);
        let grace_period = Duration::try_days(grace_days).unwrap_or(Duration::MAX);
        let mut archived_removed = 0;

        // 1. Clean up volatile stores via ConflictManager (uses internal grace period)
        archived_removed +=
            conflict_manager::cleanup_known_fingerprints(&mut self.known_fingerprints);
        archived_removed += conflict_manager::cleanup_expired_histories(
            &mut self.own_fingerprints,
            &mut self.known_fingerprints,
            &now,
            &grace_period,
        );

        // 2. Clean up voucher instances in archive
        let before_vouchers = self.voucher_store.vouchers.len();
        self.voucher_store.vouchers.retain(|_, instance| {
            if !matches!(instance.status, VoucherStatus::Archived) {
                return true;
            }
            if let Ok(valid_until) = DateTime::parse_from_rfc3339(&instance.voucher.valid_until) {
                return match valid_until
                    .with_timezone(&Utc)
                    .checked_add_signed(grace_period)
                {
                    Some(purge_date) => now < purge_date,
                    None => true,
                };
            }
            true
        });
        archived_removed += before_vouchers - self.voucher_store.vouchers.len();

        // 3. Clean up old double-spend proofs
        let before_proofs = self.proof_store.proofs.len();
        self.proof_store.proofs.retain(|_, entry| {
            if let Ok(valid_until) = DateTime::parse_from_rfc3339(&entry.proof.deletable_at) {
                return match valid_until
                    .with_timezone(&Utc)
                    .checked_add_signed(grace_period)
                {
                    Some(purge_date) => now < purge_date,
                    None => true,
                };
            }
            true
        });
        archived_removed += before_proofs - self.proof_store.proofs.len();

        report.archived_items_removed = archived_removed;

        Ok(report)
    }

    /// Rebuilds derived stores from the `VoucherStore`.
    ///
    /// Ensures that the state of own and known local fingerprints is consistent
    /// with the stored vouchers and purges unauthenticated foreign entries.
    pub fn rebuild_derived_stores(&mut self) -> Result<(), VoucherCoreError> {
        let mut preserved_foreign_fingerprints =
            std::mem::take(&mut self.known_fingerprints.foreign_fingerprints);
        conflict_manager::purge_unauthenticated_foreign_fingerprints(
            &mut preserved_foreign_fingerprints,
        );

        let (own, mut known) = conflict_manager::scan_and_rebuild_fingerprints(
            &self.voucher_store,
            &self.profile.user_id,
        )?;
        known.foreign_fingerprints = preserved_foreign_fingerprints;

        self.own_fingerprints = own;
        self.known_fingerprints = known;
        Ok(())
    }
}

impl Wallet {
    /// Iterator over *all* fingerprints from the three canonical stores
    /// (`own.history`, `known.local_history`, `known.foreign_fingerprints`).
    pub(crate) fn all_fingerprints(&self) -> impl Iterator<Item = &TransactionFingerprint> + '_ {
        self.own_fingerprints
            .history
            .values()
            .flatten()
            .chain(self.known_fingerprints.local_history.values().flatten())
            .chain(
                self.known_fingerprints
                    .foreign_fingerprints
                    .values()
                    .flatten(),
            )
    }

    /// Iterator over fingerprints for a single `ds_tag` across the three stores.
    pub(crate) fn fingerprints_for_tag(
        &self,
        ds_tag: &str,
    ) -> impl Iterator<Item = &TransactionFingerprint> + '_ {
        self.own_fingerprints
            .history
            .get(ds_tag)
            .into_iter()
            .flatten()
            .chain(
                self.known_fingerprints
                    .local_history
                    .get(ds_tag)
                    .into_iter()
                    .flatten(),
            )
            .chain(
                self.known_fingerprints
                    .foreign_fingerprints
                    .get(ds_tag)
                    .into_iter()
                    .flatten(),
            )
    }

    /// Retains only entries satisfying `keep` across all three
    /// fingerprint-related maps (`own.history`, `known.local_history`, `known.foreign_fingerprints`),
    /// returning the count of removed entries and pruning empty buckets.
    pub(crate) fn retain_fingerprints<F>(&mut self, mut keep: F) -> usize
    where
        F: FnMut(&TransactionFingerprint) -> bool,
    {
        let mut removed = 0;
        for map in [
            &mut self.own_fingerprints.history,
            &mut self.known_fingerprints.local_history,
            &mut self.known_fingerprints.foreign_fingerprints,
        ] {
            map.retain(|_, fps| {
                let before = fps.len();
                fps.retain(|fp| keep(fp));
                removed += before - fps.len();
                !fps.is_empty()
            });
        }
        removed
    }
}
