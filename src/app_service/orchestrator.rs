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
    /// Always reload from disk (unconditional), even if generations match.
    /// Required for L2 verdicts where the generation marker alone is forgeable.
    Always,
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
        // emitted by the load's own sweeps are appended after them.
        if !ram_wallet.pending_events.is_empty() {
            let mut merged = ram_wallet.pending_events.clone();
            merged.extend(fresh_wallet.pending_events.iter().cloned());
            // fresh_wallet.pending_events currently contains events from Wallet::load sweeps.
            // We want ram events first, then fresh events.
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
                    match reason {
                        crate::models::seal::SealLockReason::SupersededByHandover {
                            target_epoch,
                            ..
                        } => {
                            return Err(crate::Error::WalletSupersededByHandover {
                                target_epoch,
                                is_seed_recovery: false,
                            });
                        }
                        crate::models::seal::SealLockReason::ConcurrentCloneDetected { .. } => {
                            return Err(crate::Error::WalletConcurrentCloneDetected);
                        }
                        crate::models::seal::SealLockReason::ForkDetected => {
                            if policy != ReloadPolicy::ReconcileReload {
                                return Err(crate::Error::WalletLockedDueToFork);
                            }
                        }
                    }
                }

                // Reload-Before-Write with policy
                let should_reload = recovered
                    || match policy {
                        ReloadPolicy::IfGenerationMismatch => {
                            let disk_gen = storage.read_generation()?;
                            disk_gen != wallet.loaded_generation
                        }
                        ReloadPolicy::Always | ReloadPolicy::ReconcileReload => true,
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
                                ReloadPolicy::Always | ReloadPolicy::ReconcileReload => {
                                    crate::Error::App(
                                        crate::error::AppError::ReloadFailedBeforeL2Write {
                                            reason: e.to_string(),
                                        },
                                    )
                                }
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
        let (result, needs_commit, companion_blobs) = match outcome {
            TransactionOutcome::Commit(value) => (Ok(value), true, Vec::new()),
            TransactionOutcome::CommitWithCompanionBlobs(value, blobs) => (Ok(value), true, blobs),
            TransactionOutcome::CommitAndReturnError(error) => (Err(error), true, Vec::new()),
            TransactionOutcome::Abort(value) => (Ok(value), false, Vec::new()),
            TransactionOutcome::Rollback(error) => (Err(error), false, Vec::new()),
        };
        if !needs_commit {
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
        }
        let persistence = (|| -> Result<(), crate::Error> {
            const MAX_COMPANION_BATCH_BYTES: usize = 16 * 1024 * 1024;
            let total_companion_bytes: usize = companion_blobs.iter().map(|(_, b)| b.len()).sum();
            if total_companion_bytes > MAX_COMPANION_BATCH_BYTES {
                return Err(crate::Error::Storage(
                    crate::storage::StorageError::InvalidFormat(format!(
                        "Companion batch exceeds transactional undo limit ({total_companion_bytes} > {MAX_COMPANION_BATCH_BYTES} bytes)"
                    )),
                ));
            }
            storage.commit_wallet_atomic(&mut temp_wallet, &identity, &auth)?;
            for (name, bytes) in &companion_blobs {
                storage.save_arbitrary_data(&auth, name, bytes)?;
            }
            SealService::persist_seal_for_wallet_state(
                &mut storage,
                &identity,
                &auth,
                &temp_wallet,
            )?;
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
                // Complete journal cleanup if possible, but adopt the installed state.
                let _ = transaction.abort(&storage);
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

    /// Executes a seal-metadata-only transaction (no wallet bump).
    ///
    /// This covers operations like `acknowledge_seal_sync` where only
    /// `storage.save_seal` is performed without `Wallet::save` or
    /// `persist_seal_for_wallet_state`. The same 7-stage discipline
    /// (fork-lock, isolation, file-lock, reload-before-write, seal-gate,
    /// merge hook) is enforced, but the commit phase only publishes the
    /// (potentially reloaded) wallet in RAM and lets the closure handle
    /// seal persistence.
    ///
    /// The closure receives `&mut FileStorage`, `&AuthMethod`, `&Wallet` (post-reload)
    /// and `&UserIdentity` and is responsible for calling `storage.save_seal`
    /// itself. No generation bump or seal hash update is performed by the
    /// orchestrator.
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
            Ok(val) => {
                let new_gen = storage.advance_generation(initial_gen)?;
                storage.record_commit_marker(&auth, new_gen)?;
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
                        let (mut recovered_wallet, _) = Wallet::load(
                            &storage,
                            &auth,
                            current_wallet.local_instance_id.clone(),
                        )?;
                        StateMergeHook::apply(&current_wallet, &mut recovered_wallet);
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
            .save_encrypted_data("h9_test_key", b"value", Some(pw))
            .unwrap_err();
        assert!(matches!(err, crate::Error::Storage(_)));
        // H9 invariant: pre-mutation prepare() failure MUST restore AppState::Unlocked.
        assert!(service.is_wallet_unlocked());

        // Restore valid seal bytes and confirm session remains usable without re-login.
        std::fs::write(&seal_path, &original_seal).unwrap();
        service
            .save_encrypted_data("h9_test_key", b"value", Some(pw))
            .unwrap();
        assert_eq!(
            service
                .load_encrypted_data("h9_test_key", Some(pw))
                .unwrap(),
            b"value"
        );
    }
}
