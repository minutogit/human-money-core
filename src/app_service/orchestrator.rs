//! # src/app_service/orchestrator.rs
//!
//! Transactional orchestration for `AppService` state mutations.
//!
//! Extracts the 7-stage transaction lifecycle that was previously inlined
//! in `AppService::with_transactional_mut`. The orchestrator is stateless
//! and delegates seal-related operations to `crate::storage::seal_service::SealService`.

use super::{AppService, AppState, TransactionOutcome};
use crate::storage::WalletLockGuard;
use crate::storage::seal_service::SealService;
use crate::wallet::Wallet;

/// Policy controlling when a Reload-Before-Write is performed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReloadPolicy {
    /// Only reload if the on-disk generation differs from `Wallet.loaded_generation`.
    #[default]
    IfGenerationMismatch,
    /// Unconditionally reload from disk for rollback reconciliation, bypassing the seal gate
    /// check since the seal was out-of-sync or from a restored backup that is now being reconciled.
    ReconcileReload,
}

pub(crate) struct TxPreamble<'a> {
    pub storage: crate::storage::FileStorage,
    pub wallet: Wallet,
    pub identity: crate::models::profile::UserIdentity,
    pub auth: crate::storage::AuthMethod<'a>,
    pub _guard: WalletLockGuard,
    pub session_cache: Option<super::SessionCache>,
    pub base_access_mode: crate::storage::AccessMode,
}

/// Hook that merges live-session state into a freshly reloaded wallet.
///
/// When a Reload-Before-Write occurs, unsaved UI events in `ram_wallet.pending_events`
/// are prepended before the fresh wallet's own sweeps.
pub struct StateMergeHook;

impl StateMergeHook {
    /// Merges live-session properties from `ram_wallet` into `fresh_wallet`.
    pub fn apply(ram_wallet: &Wallet, fresh_wallet: &mut Wallet) {
        // Carry unsaved UI events from the live session into the adopted
        // state so a reload cannot silently drop pending history; events
        // emitted by the load's own sweeps are appended after them,
        // deduplicated by event_id and per-instance VoucherExpired.
        if !ram_wallet.pending_events.is_empty() {
            let mut seen_ids = std::collections::HashSet::new();
            let mut seen_expired = std::collections::HashSet::new();
            let mut merged = Vec::with_capacity(
                ram_wallet.pending_events.len() + fresh_wallet.pending_events.len(),
            );
            for ev in ram_wallet
                .pending_events
                .iter()
                .chain(fresh_wallet.pending_events.iter())
            {
                if !seen_ids.insert(ev.event_id.clone()) {
                    continue;
                }
                if matches!(
                    ev.event_type,
                    crate::models::wallet_event::WalletEventType::VoucherExpired
                ) && !seen_expired.insert(ev.local_instance_id.clone())
                {
                    continue;
                }
                merged.push(ev.clone());
            }
            fresh_wallet.pending_events = merged;
        }
    }
}

/// RAII guard restoring `AppState::Unlocked` if a pre-mutation preamble exits via `?` or early error.
struct StateRestoreGuard<'a> {
    slot: &'a mut AppState,
    saved: Option<AppState>,
}

impl Drop for StateRestoreGuard<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.saved.take() {
            *self.slot = state;
        }
    }
}

/// Stateless orchestrator for the 7-stage transactional lifecycle.
///
/// The orchestrator enforces the following invariants 1:1 as the original
/// `with_transactional_mut` implementation:
///
/// 1. Fork-Lock Check
/// 2. WalletLockGuard RAII (via `AppState::Locked` swap)
/// 3. Generation-CAS Reload-Before-Write with `SealService::verify_state_matches_seal`
/// 4. 3-Wege `TransactionOutcome`: Commit, CommitAndReturnError (Proof-Persistenz), Rollback
/// 5. Authenticated undo recovery covering closure writes, wallet files and seal/integrity.
pub struct TransactionOrchestrator;

impl TransactionOrchestrator {
    fn prepare<'a>(
        service: &mut AppService,
        password: Option<&'a str>,
        policy: ReloadPolicy,
    ) -> Result<TxPreamble<'a>, crate::Error> {
        // 2. State Isolation (Unpacking)
        let old_state = std::mem::replace(&mut service.state, AppState::Locked);

        match old_state {
            AppState::Unlocked { .. } => {
                let mut restore = StateRestoreGuard {
                    slot: &mut service.state,
                    saved: Some(old_state),
                };
                let (storage, wallet, session_cache, base_access_mode) =
                    match restore.saved.as_ref() {
                        Some(AppState::Unlocked {
                            storage,
                            wallet,
                            session_cache,
                            base_access_mode,
                            ..
                        }) => (storage, wallet, session_cache, *base_access_mode),
                        _ => unreachable!(),
                    };

                // 3. Physical File Locking (RAII)
                let _guard = WalletLockGuard::new(storage)?;

                // 4. Authentication
                let auth = AppService::resolve_auth_method_for_state(
                    password,
                    session_cache,
                    base_access_mode,
                    storage,
                )?;

                // Recovery precedes every disk gate while the OS lock is held.
                let recovered = storage.recover_wallet_transaction(&auth)?;
                if let Some(record) = storage.load_seal(&auth)?
                    && let Some(reason) = record.lock_reason
                {
                    if !(matches!(reason, crate::models::seal::SealLockReason::ForkDetected)
                        && policy == ReloadPolicy::ReconcileReload)
                    {
                        return Err(reason.to_error());
                    }
                }

                // Reload-Before-Write with policy
                let should_reload = recovered
                    || match policy {
                        ReloadPolicy::IfGenerationMismatch => {
                            let disk_gen = storage.read_generation()?;
                            disk_gen != wallet.loaded_generation
                        }
                        ReloadPolicy::ReconcileReload => true,
                    };

                let reloaded_wallet = if should_reload {
                    let local_instance_id = wallet.local_instance_id.clone();
                    match Wallet::load(storage, &auth, local_instance_id) {
                        Ok((mut fresh_wallet, _)) => {
                            if policy != ReloadPolicy::ReconcileReload {
                                SealService::verify_state_matches_seal(
                                    storage,
                                    &auth,
                                    &fresh_wallet,
                                )?;
                            }
                            StateMergeHook::apply(wallet, &mut fresh_wallet);
                            Some(fresh_wallet)
                        }
                        Err(e) => {
                            return Err(match policy {
                                ReloadPolicy::ReconcileReload => crate::Error::App(
                                    crate::error::AppError::ReloadFailedBeforeL2Write {
                                        reason: e.to_string(),
                                    },
                                ),
                                ReloadPolicy::IfGenerationMismatch => {
                                    crate::Error::App(crate::error::AppError::ReloadFailed {
                                        reason: e.to_string(),
                                    })
                                }
                            });
                        }
                    }
                } else {
                    None
                };

                let Some(AppState::Unlocked {
                    storage,
                    mut wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                }) = restore.saved.take()
                else {
                    unreachable!()
                };
                if let Some(fresh_wallet) = reloaded_wallet {
                    wallet = fresh_wallet;
                }

                Ok(TxPreamble {
                    storage,
                    wallet,
                    identity,
                    auth,
                    _guard,
                    session_cache,
                    base_access_mode,
                })
            }
            AppState::Locked => Err(crate::Error::WalletLocked),
        }
    }

    /// Executes the full 7-stage transaction lifecycle with default policy
    /// (`IfGenerationMismatch`) and `FullWallet` scope.
    ///
    /// Backward-compatible entry point for existing `with_transactional_mut` call sites.
    pub(crate) fn execute<F, R>(
        service: &mut AppService,
        password: Option<&str>,
        f: F,
    ) -> Result<R, crate::Error>
    where
        F: FnOnce(
            &mut Wallet,
            &crate::models::profile::UserIdentity,
            &mut crate::storage::FileStorage,
            &crate::storage::AuthMethod,
        ) -> TransactionOutcome<R, crate::Error>,
    {
        Self::execute_with_policy(service, password, ReloadPolicy::IfGenerationMismatch, f)
    }

    /// Executes the full 7-stage transaction lifecycle with an explicit
    /// [`ReloadPolicy`] and `FullWallet` mutation scope.
    ///
    /// # The 7-Step Transaction Lifecycle (extracted from `with_transactional_mut`)
    ///
    /// 1. **Fork-Lock Verification:** `AppService::check_fork_lock`
    /// 2. **State Isolation (Unpacking):** swap `AppState` with `Locked`
    /// 3. **Physical File Locking:** `WalletLockGuard::new`
    /// 4. **Authentication & Generation Verification (Reload-Before-Write):**
    ///    `resolve_auth_method` + `storage.read_generation` + `Wallet::load` +
    ///    `SealService::verify_state_matches_seal` + [`StateMergeHook::apply`]
    /// 5. **Atomic Isolation (Cloning):** clone `Wallet`
    /// 6. **Closure Execution:** invoke `f`
    /// 7. **Outcome Evaluation:** Commit / CommitAndReturnError / Abort / Rollback
    ///    with sealed commit (`save` + `SealService::persist_seal_for_wallet_state`)
    ///    and durable authenticated undo recovery on failure or process interruption.
    pub(crate) fn execute_with_policy<F, R>(
        service: &mut AppService,
        password: Option<&str>,
        policy: ReloadPolicy,
        f: F,
    ) -> Result<R, crate::Error>
    where
        F: FnOnce(
            &mut Wallet,
            &crate::models::profile::UserIdentity,
            &mut crate::storage::FileStorage,
            &crate::storage::AuthMethod,
        ) -> TransactionOutcome<R, crate::Error>,
    {
        let TxPreamble {
            mut storage,
            wallet: current_wallet,
            identity,
            auth,
            _guard,
            session_cache,
            base_access_mode,
        } = Self::prepare(service, password, policy)?;

        // The undo journal must be durable before the closure can write any files.
        let transaction = match storage.begin_wallet_transaction(&auth) {
            Ok(transaction) => transaction,
            Err(error) => {
                service.state = AppState::Unlocked {
                    storage,
                    wallet: current_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                return Err(error.into());
            }
        };
        let mut temp_wallet = current_wallet.clone();
        let outcome = f(&mut temp_wallet, &identity, &mut storage, &auth);
        enum CommitMode {
            FullWallet,
            CompanionOnly,
        }
        let (result, commit_mode, companion_writes, companion_deletes) = match outcome {
            TransactionOutcome::Commit(value) => (
                Ok(value),
                Some(CommitMode::FullWallet),
                Vec::new(),
                Vec::new(),
            ),
            TransactionOutcome::CommitWithCompanionChanges {
                value,
                writes,
                deletes,
            } => (Ok(value), Some(CommitMode::FullWallet), writes, deletes),
            TransactionOutcome::CommitCompanionOnly {
                value,
                writes,
                deletes,
            } => (Ok(value), Some(CommitMode::CompanionOnly), writes, deletes),
            TransactionOutcome::CommitAndReturnError(error) => (
                Err(error),
                Some(CommitMode::FullWallet),
                Vec::new(),
                Vec::new(),
            ),
            TransactionOutcome::Abort(value) => (Ok(value), None, Vec::new(), Vec::new()),
            TransactionOutcome::Rollback(error) => (Err(error), None, Vec::new(), Vec::new()),
        };
        let Some(commit_mode) = commit_mode else {
            // Failure keeps the session locked if durable restoration fails.
            transaction.abort(&storage)?;
            service.state = AppState::Unlocked {
                storage,
                wallet: current_wallet,
                identity,
                session_cache,
                base_access_mode,
            };
            return result;
        };
        let persistence = (|| -> Result<(), crate::Error> {
            storage.precheck_companion_changes(&companion_writes, &companion_deletes)?;
            match commit_mode {
                CommitMode::FullWallet => {
                    storage.commit_wallet_atomic(&mut temp_wallet, &identity, &auth)?;
                }
                CommitMode::CompanionOnly => {
                    let next_gen = storage.advance_generation(temp_wallet.loaded_generation)?;
                    temp_wallet.loaded_generation = next_gen;
                }
            }
            for name in &companion_deletes {
                storage.delete_blob(crate::storage::StorageTier::Sealed, name)?;
            }
            for (name, bytes) in &companion_writes {
                storage.save_blob(crate::storage::StorageTier::Sealed, &auth, name, bytes)?;
            }
            SealService::persist_seal_for_wallet_state(
                &mut storage,
                &identity,
                &auth,
                &temp_wallet,
            )?;
            storage.verify_managed_snapshot_budget()?;
            transaction.commit(&storage)?;
            Ok(())
        })();
        match persistence {
            Ok(()) => {
                service.state = AppState::Unlocked {
                    storage,
                    wallet: temp_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                result
            }
            Err(crate::Error::Storage(crate::error::storage::StorageError::UncertainCommit {
                reason,
                transaction_id,
                generation,
            })) => {
                // Commit marker rename succeeded: new state remains installed on disk.
                // Complete journal cleanup if possible, and adopt ONLY the installed disk state.
                let _ = transaction.abort(&storage);
                let (recovered_wallet, _) =
                    Wallet::load(&storage, &auth, current_wallet.local_instance_id.clone())?;
                SealService::verify_state_matches_seal(&storage, &auth, &recovered_wallet)?;
                service.state = AppState::Unlocked {
                    storage,
                    wallet: recovered_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                Err(crate::Error::UncertainOutcome {
                    reason,
                    transaction_id,
                    recovered_generation: generation,
                })
            }
            Err(error) => {
                transaction.abort(&storage)?;
                let (mut recovered_wallet, _) =
                    Wallet::load(&storage, &auth, current_wallet.local_instance_id.clone())?;
                SealService::verify_state_matches_seal(&storage, &auth, &recovered_wallet)?;
                StateMergeHook::apply(&current_wallet, &mut recovered_wallet);
                service.state = AppState::Unlocked {
                    storage,
                    wallet: recovered_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                Err(error)
            }
        }
    }

    /// Executes an undo-journaled seal-metadata-only transaction (with generation bump).
    ///
    /// This covers operations like `acknowledge_seal_sync` and remote seal comparison
    /// where `storage.save_seal` is performed without `Wallet::save` or
    /// `persist_seal_for_wallet_state`. The same fork-lock, isolation, file-lock,
    /// reload-before-write, seal-gate, merge hook, and authenticated undo journal
    /// discipline is enforced; partial disk writes are rolled back if the closure fails.
    pub(crate) fn execute_seal_only<F, R>(
        service: &mut AppService,
        password: Option<&str>,
        f: F,
    ) -> Result<R, crate::Error>
    where
        F: FnOnce(
            &mut crate::storage::FileStorage,
            &crate::storage::AuthMethod,
            &Wallet,
            &crate::models::profile::UserIdentity,
        ) -> Result<R, crate::Error>,
    {
        Self::execute_seal_with_policy(service, password, ReloadPolicy::IfGenerationMismatch, f)
    }

    /// Seal-metadata-only execution with explicit [`ReloadPolicy`].
    pub(crate) fn execute_seal_with_policy<F, R>(
        service: &mut AppService,
        password: Option<&str>,
        policy: ReloadPolicy,
        f: F,
    ) -> Result<R, crate::Error>
    where
        F: FnOnce(
            &mut crate::storage::FileStorage,
            &crate::storage::AuthMethod,
            &Wallet,
            &crate::models::profile::UserIdentity,
        ) -> Result<R, crate::Error>,
    {
        let TxPreamble {
            mut storage,
            wallet: mut current_wallet,
            identity,
            auth,
            _guard,
            session_cache,
            base_access_mode,
        } = Self::prepare(service, password, policy)?;

        let transaction = match storage.begin_wallet_transaction(&auth) {
            Ok(transaction) => transaction,
            Err(error) => {
                service.state = AppState::Unlocked {
                    storage,
                    wallet: current_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                return Err(error.into());
            }
        };

        let initial_gen = match storage.read_generation() {
            Ok(g) => g,
            Err(e) => {
                let _ = transaction.abort(&storage);
                service.state = AppState::Unlocked {
                    storage,
                    wallet: current_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                return Err(e.into());
            }
        };
        let res = f(&mut storage, &auth, &current_wallet, &identity);

        match res {
            Ok(val) => {
                let commit_res = storage
                    .advance_generation(initial_gen)
                    .and_then(|new_gen| transaction.commit(&storage).map(|()| new_gen));
                match commit_res {
                    Ok(new_gen) => {
                        current_wallet.loaded_generation = new_gen;
                        service.state = AppState::Unlocked {
                            storage,
                            wallet: current_wallet,
                            identity,
                            session_cache,
                            base_access_mode,
                        };
                        Ok(val)
                    }
                    Err(crate::error::storage::StorageError::UncertainCommit {
                        reason,
                        transaction_id,
                        generation,
                    }) => {
                        let _ = transaction.abort(&storage);
                        current_wallet.loaded_generation = generation;
                        service.state = AppState::Unlocked {
                            storage,
                            wallet: current_wallet,
                            identity,
                            session_cache,
                            base_access_mode,
                        };
                        Err(crate::Error::UncertainOutcome {
                            reason,
                            transaction_id,
                            recovered_generation: generation,
                        })
                    }
                    Err(error) => {
                        transaction.abort(&storage)?;
                        service.state = AppState::Unlocked {
                            storage,
                            wallet: current_wallet,
                            identity,
                            session_cache,
                            base_access_mode,
                        };
                        Err(error.into())
                    }
                }
            }
            Err(e) => {
                transaction.abort(&storage)?;
                service.state = AppState::Unlocked {
                    storage,
                    wallet: current_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                Err(e)
            }
        }
    }

    /// Executes a seal-inspection / irreversible fork-lock latch without creating
    /// an unlocked-seal undo journal.
    ///
    /// Locking `seal.enc` is a single-file atomic safety latch (`write_atomic`) that
    /// `WalletTransaction::recover` intentionally refuses to roll back; omitting the
    /// undo journal prevents wedging the wallet if generation bump fails after `save_seal`.
    pub(crate) fn execute_seal_lock_latch<F, R>(
        service: &mut AppService,
        password: Option<&str>,
        f: F,
    ) -> Result<R, crate::Error>
    where
        F: FnOnce(
            &mut crate::storage::FileStorage,
            &crate::storage::AuthMethod,
            &Wallet,
            &crate::models::profile::UserIdentity,
        ) -> Result<(R, bool), crate::Error>,
    {
        let TxPreamble {
            mut storage,
            wallet: mut current_wallet,
            identity,
            auth,
            _guard,
            session_cache,
            base_access_mode,
        } = Self::prepare(service, password, ReloadPolicy::IfGenerationMismatch)?;

        let initial_gen = match storage.read_generation() {
            Ok(g) => g,
            Err(e) => {
                service.state = AppState::Unlocked {
                    storage,
                    wallet: current_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                return Err(e.into());
            }
        };

        let res = f(&mut storage, &auth, &current_wallet, &identity);

        match res {
            Ok((val, true)) => match storage.advance_generation(initial_gen) {
                Ok(new_gen) => {
                    current_wallet.loaded_generation = new_gen;
                    service.state = AppState::Unlocked {
                        storage,
                        wallet: current_wallet,
                        identity,
                        session_cache,
                        base_access_mode,
                    };
                    Ok(val)
                }
                Err(e) => {
                    service.state = AppState::Unlocked {
                        storage,
                        wallet: current_wallet,
                        identity,
                        session_cache,
                        base_access_mode,
                    };
                    Err(e.into())
                }
            },
            Ok((val, false)) => {
                service.state = AppState::Unlocked {
                    storage,
                    wallet: current_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                Ok(val)
            }
            Err(e) => {
                service.state = AppState::Unlocked {
                    storage,
                    wallet: current_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                Err(e)
            }
        }
    }

    /// Executes a reconciliation transaction where the closure updates both the
    /// wallet state and the cryptographic seal explicitly to match network reality.
    pub(crate) fn execute_reconciliation<F, R>(
        service: &mut AppService,
        password: Option<&str>,
        f: F,
    ) -> Result<R, crate::Error>
    where
        F: FnOnce(
            &mut Wallet,
            &crate::models::profile::UserIdentity,
            &mut crate::storage::FileStorage,
            &crate::storage::AuthMethod,
        ) -> Result<R, crate::Error>,
    {
        let TxPreamble {
            mut storage,
            wallet: current_wallet,
            identity,
            auth,
            _guard,
            session_cache,
            base_access_mode,
        } = Self::prepare(service, password, ReloadPolicy::ReconcileReload)?;

        let transaction = match storage.begin_wallet_transaction(&auth) {
            Ok(value) => value,
            Err(error) => {
                service.state = AppState::Unlocked {
                    storage,
                    wallet: current_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                return Err(error.into());
            }
        };
        let mut temp_wallet = current_wallet.clone();
        let result = f(&mut temp_wallet, &identity, &mut storage, &auth);
        match result {
            Ok(value) => {
                let commit_res = storage
                    .commit_wallet_atomic(&mut temp_wallet, &identity, &auth)
                    .and_then(|()| {
                        // Reconciliation signs its chosen seal inside the closure, but
                        // wallet persistence replaces encrypted bytes afterwards.
                        let seal = storage.load_seal(&auth)?.ok_or_else(|| {
                            crate::storage::StorageError::IntegrityViolation("Missing reconciliation seal".into())
                        })?;
                        let record = crate::models::storage_integrity::StorageIntegrityRecord::create_record(
                            &identity, &seal.seal, storage.get_all_item_hashes()?,
                        ).map_err(|e| crate::storage::StorageError::IntegrityViolation(e.to_string()))?;
                        storage.save_integrity(&record)
                    })
                    .and_then(|()| transaction.commit(&storage));
                match commit_res {
                    Ok(()) => {
                        service.state = AppState::Unlocked {
                            storage,
                            wallet: temp_wallet,
                            identity,
                            session_cache,
                            base_access_mode,
                        };
                        Ok(value)
                    }
                    Err(crate::error::storage::StorageError::UncertainCommit {
                        reason,
                        transaction_id,
                        generation,
                    }) => {
                        let _ = transaction.abort(&storage);
                        let (recovered_wallet, _) = Wallet::load(
                            &storage,
                            &auth,
                            current_wallet.local_instance_id.clone(),
                        )?;
                        service.state = AppState::Unlocked {
                            storage,
                            wallet: recovered_wallet,
                            identity,
                            session_cache,
                            base_access_mode,
                        };
                        Err(crate::Error::UncertainOutcome {
                            reason,
                            transaction_id,
                            recovered_generation: generation,
                        })
                    }
                    Err(error) => {
                        transaction.abort(&storage)?;
                        let (mut restored_wallet, _) = Wallet::load(
                            &storage,
                            &auth,
                            current_wallet.local_instance_id.clone(),
                        )?;
                        StateMergeHook::apply(&current_wallet, &mut restored_wallet);
                        service.state = AppState::Unlocked {
                            storage,
                            wallet: restored_wallet,
                            identity,
                            session_cache,
                            base_access_mode,
                        };
                        Err(error.into())
                    }
                }
            }
            Err(error) => {
                transaction.abort(&storage)?;
                let (mut restored_wallet, _) =
                    Wallet::load(&storage, &auth, current_wallet.local_instance_id.clone())?;
                StateMergeHook::apply(&current_wallet, &mut restored_wallet);
                service.state = AppState::Unlocked {
                    storage,
                    wallet: restored_wallet,
                    identity,
                    session_cache,
                    base_access_mode,
                };
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::test_utils::{ACTORS, setup_service_with_profile};
    use tempfile::tempdir;

    #[test]
    fn test_h9_prepare_restores_unlocked_state_on_seal_load_error() {
        let dir = tempdir().unwrap();
        let pw = "pw-orchestrator-h9";
        let (mut service, profile) =
            setup_service_with_profile(dir.path(), &ACTORS.alice, "OrchH9", pw);
        assert!(service.is_wallet_unlocked());

        // Corrupt seal.enc so load_seal(&auth)? returns Err at the previously unguarded `?`.
        let seal_path = dir.path().join(&profile.folder_name).join("seal.enc");
        let original_seal = std::fs::read(&seal_path).unwrap();
        std::fs::write(&seal_path, b"corrupted-seal-bytes").unwrap();

        let err = service
            .save_blob(
                crate::StorageTier::Sealed,
                "h9_test_key",
                b"value",
                Some(pw),
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                crate::Error::Storage(crate::StorageError::InvalidFormat(ref msg))
                    if !msg.is_empty()
            ),
            "expected StorageError::InvalidFormat on corrupt seal, got: {err:?}"
        );
        // H9 invariant: pre-mutation prepare() failure MUST restore AppState::Unlocked.
        assert!(service.is_wallet_unlocked());

        // Restore valid seal bytes and confirm session remains usable without re-login.
        std::fs::write(&seal_path, &original_seal).unwrap();
        service
            .save_blob(
                crate::StorageTier::Sealed,
                "h9_test_key",
                b"value",
                Some(pw),
            )
            .unwrap();
        assert_eq!(
            service
                .load_blob(crate::StorageTier::Sealed, "h9_test_key", Some(pw))
                .unwrap(),
            b"value"
        );
    }

    #[test]
    fn s05_f8_execute_seal_only_rolls_back_partial_writes_on_closure_error() {
        let dir = tempdir().unwrap();
        let pw = "pw-orchestrator-s05-f8";
        let (mut service, profile) =
            setup_service_with_profile(dir.path(), &ACTORS.alice, "OrchF8", pw);
        let seal_path = dir.path().join(&profile.folder_name).join("seal.enc");
        let original_seal = std::fs::read(&seal_path).unwrap();
        let original_gen = service
            .with_wallet(|w| w.loaded_generation)
            .expect("wallet unlocked");

        let err = super::TransactionOrchestrator::execute_seal_only(
            &mut service,
            Some(pw),
            |storage, auth, _wallet, _identity| {
                let mut record = storage.load_seal(auth)?.expect("seal record");
                record.sync_status = crate::models::seal::SyncStatus::Synced;
                storage.save_seal(auth, &record)?;
                Err::<(), _>(crate::Error::SealSyncRaceCondition)
            },
        )
        .unwrap_err();
        assert!(matches!(err, crate::Error::SealSyncRaceCondition));
        assert!(
            service.is_wallet_unlocked(),
            "Unlocked state must be restored"
        );
        assert_eq!(
            std::fs::read(&seal_path).unwrap(),
            original_seal,
            "partial seal write before closure error must be rolled back"
        );
        assert_eq!(
            service.with_wallet(|w| w.loaded_generation).unwrap(),
            original_gen,
            "generation must not advance on aborted seal transaction"
        );
    }

    #[test]
    fn s05_f9_state_merge_hook_deduplicates_event_ids_and_voucher_expired() {
        use crate::models::wallet_event::{EventBffData, WalletEvent, WalletEventType};

        let (pk, sk) = crate::services::crypto::generate_ed25519_keypair_for_tests(Some("f9"));
        let uid = crate::services::crypto::create_user_id(&pk, None).unwrap();
        let identity = crate::models::profile::UserIdentity {
            user_id: uid,
            signing_key: sk,
            public_key: pk,
            mnemonic_entropy: None,
            mnemonic_language: None,
            has_bip39_passphrase: false,
        };
        let mut ram_wallet = crate::test_utils::setup_in_memory_wallet(&identity);
        let mut fresh_wallet = ram_wallet.clone();

        let shared_ev = WalletEvent::new(
            "inst-1".into(),
            "v-1".into(),
            WalletEventType::VoucherCreated,
            EventBffData::default(),
        );
        let exp_ram = WalletEvent::new(
            "inst-2".into(),
            "v-2".into(),
            WalletEventType::VoucherExpired,
            EventBffData::default(),
        );
        let exp_fresh_dup = WalletEvent::new(
            "inst-2".into(),
            "v-2".into(),
            WalletEventType::VoucherExpired,
            EventBffData::default(),
        );
        ram_wallet.pending_events = vec![shared_ev.clone(), exp_ram];
        fresh_wallet.pending_events = vec![shared_ev, exp_fresh_dup];

        super::StateMergeHook::apply(&ram_wallet, &mut fresh_wallet);
        assert_eq!(
            fresh_wallet.pending_events.len(),
            2,
            "StateMergeHook::apply must deduplicate identical event_id and per-instance VoucherExpired"
        );
    }
}
