//! # src/storage/lock.rs
//!
//! File-based wallet locking with stale-lock detection.
//!
//! Extracted from `file_storage.rs` (Streamline Phase-2). On non-WASM targets
//! this module encapsulates the `sysinfo`-backed PID scan and stale-lock
//! removal; on WASM it degrades to a no-op filesystem check. The public
//! `WalletLockGuard` RAII guard is preserved for transactional operations.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(all(not(target_arch = "wasm32"), not(target_os = "android")))]
use sysinfo::{Pid, System};

#[cfg(all(not(target_arch = "wasm32"), not(target_os = "android")))]
fn is_pid_alive(pid_val: u32) -> bool {
    let mut s = System::new();
    s.refresh_processes();
    s.process(Pid::from_u32(pid_val)).is_some()
}

/// On WASM there are no OS processes; on Android the app runs single-process in its sandbox,
/// OS `flock` on `.wallet.transaction.lock` already guards active operations, and SELinux restricts `/proc`.
#[cfg(any(target_arch = "wasm32", target_os = "android"))]
fn is_pid_alive(_pid_val: u32) -> bool {
    false
}

use super::StorageError;
use crate::storage::file_storage::{FileStorage, create_dir_all_restricted};

const MAX_LOCK_FILE_BYTES: usize = 64;

lazy_static::lazy_static! {
    static ref PROCESS_LOCK_TABLE: std::sync::Mutex<std::collections::HashSet<PathBuf>> =
        std::sync::Mutex::new(std::collections::HashSet::new());
}

fn get_canonical_path(storage: &FileStorage) -> PathBuf {
    let lock_path = storage.get_lock_file_path();
    if let Ok(canon) = lock_path.canonicalize() {
        canon
    } else if let Ok(dir_canon) = storage.user_storage_path.canonicalize() {
        dir_canon.join(lock_path.file_name().unwrap_or_default())
    } else {
        lock_path.clone()
    }
}

fn read_lock_file(path: &Path) -> Result<String, StorageError> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(StorageError::IntegrityViolation(format!(
            "Refusing non-regular lock file or symlink at {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(MAX_LOCK_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_LOCK_FILE_BYTES {
        return Err(StorageError::InvalidFormat(format!(
            "Lock file {} exceeds maximum size ({} bytes)",
            path.display(),
            MAX_LOCK_FILE_BYTES
        )));
    }
    String::from_utf8(bytes)
        .map_err(|e| StorageError::InvalidFormat(format!("Invalid UTF-8 in lock file: {}", e)))
}

fn write_new_lock_file(path: &Path, pid_str: &str) -> Result<(), std::io::Error> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    if let Err(err) = file
        .write_all(pid_str.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(err);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// RAII guard (moved from `storage::mod`)
// ---------------------------------------------------------------------------

#[cfg(not(target_arch = "wasm32"))]
fn classify_tx_lock_result(
    is_android: bool,
    res: Result<(), std::fs::TryLockError>,
) -> Result<bool, StorageError> {
    match res {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Err(StorageError::LockFailed(
            "Wallet transaction is busy: lock is held by another instance".to_string(),
        )),
        Err(std::fs::TryLockError::Error(io_err))
            if is_android && io_err.kind() == std::io::ErrorKind::Unsupported =>
        {
            eprintln!(
                "Warning: OS flock unavailable on Android ({io_err}); relying on in-process lock"
            );
            Ok(false)
        }
        Err(std::fs::TryLockError::Error(io_err)) => Err(StorageError::LockFailed(format!(
            "Wallet transaction lock I/O error: {io_err}"
        ))),
    }
}

/// An RAII guard that ensures a lock is automatically released when the guard
/// goes out of scope.
///
/// This guard should be used for *transactional* operations like
/// `create_transfer_bundle` or `receive_bundle`.
///
/// The guard never panics: `Drop` swallows I/O errors and logs them, and
/// `new` returns a typed `StorageError::LockFailed` instead of panicking.
pub struct WalletLockGuard {
    lock_file_path: PathBuf,
    canonical_path: PathBuf,
    was_already_locked: bool,
    // Never unlink this inode: the OS releases its exclusive lock after a crash.
    #[cfg(not(target_arch = "wasm32"))]
    _transaction_lock: Option<fs::File>,
}

impl WalletLockGuard {
    /// Retains the existing PID session lock while releasing the OS transaction lock.
    pub(crate) fn keep_session_lock(&mut self) {
        self.was_already_locked = true;
    }

    /// Creates a new guard and immediately attempts to acquire the lock.
    pub fn new(storage: &FileStorage) -> Result<Self, StorageError> {
        create_dir_all_restricted(&storage.user_storage_path)?;
        let canonical_path = get_canonical_path(storage);

        // Process-wide lock table: prevent re-entrancy / concurrency races across threads in the same process
        {
            let mut table = PROCESS_LOCK_TABLE
                .lock()
                .map_err(|_| StorageError::LockFailed("Process lock table poisoned".to_string()))?;
            if !table.insert(canonical_path.clone()) {
                return Err(StorageError::LockFailed(format!(
                    "Wallet is already in use by another operation in this process: {:?}",
                    canonical_path
                )));
            }
        }

        #[cfg(not(target_arch = "wasm32"))]
        let transaction_lock = (|| {
            let tx_lock_path = storage.user_storage_path.join(".wallet.transaction.lock");
            match fs::symlink_metadata(&tx_lock_path) {
                Ok(meta) if !meta.file_type().is_file() => {
                    return Err(StorageError::IntegrityViolation(format!(
                        "Refusing non-regular lock file or symlink at {}",
                        tx_lock_path.display()
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(StorageError::from(e)),
            }
            let mut opts = fs::OpenOptions::new();
            opts.read(true).write(true).create(true).truncate(false);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let file = opts.open(&tx_lock_path)?;
            let locked_file =
                if classify_tx_lock_result(cfg!(target_os = "android"), file.try_lock())? {
                    Some(file)
                } else {
                    None
                };
            Ok::<_, StorageError>(locked_file)
        })();
        #[cfg(not(target_arch = "wasm32"))]
        let transaction_lock = match transaction_lock {
            Ok(file) => file,
            Err(error) => {
                if let Ok(mut table) = PROCESS_LOCK_TABLE.lock() {
                    table.remove(&canonical_path);
                }
                return Err(error);
            }
        };

        let is_newly_locked = match acquire_lock(storage) {
            Ok(newly_locked) => newly_locked,
            Err(e) => {
                // Unlock the open file description explicitly before removing from
                // the process table so concurrent fork()/execve() cannot extend the flock.
                #[cfg(not(target_arch = "wasm32"))]
                if let Some(file) = transaction_lock {
                    let _ = file.unlock();
                    drop(file);
                }
                if let Ok(mut table) = PROCESS_LOCK_TABLE.lock() {
                    table.remove(&canonical_path);
                }
                return Err(e);
            }
        };

        let lock_file_path = storage.get_lock_file_path().clone();
        Ok(Self {
            lock_file_path,
            canonical_path,
            was_already_locked: !is_newly_locked,
            #[cfg(not(target_arch = "wasm32"))]
            _transaction_lock: transaction_lock,
        })
    }
}

impl Drop for WalletLockGuard {
    fn drop(&mut self) {
        // 1. Delete the PID lock file ONLY if we created it ourselves.
        if !self.was_already_locked
            && let Err(e) = release_lock_at(&self.lock_file_path)
        {
            // IMPORTANT: Never panic in `drop`!
            eprintln!("Fatal error: failed to release wallet lock: {:?}", e);
        }

        // 2. Release OS advisory file lock explicitly via flock(LOCK_UN) after releasing
        // the PID file so the open file description unlocks immediately even across fork()/execve().
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(file) = self._transaction_lock.take() {
            let _ = file.unlock();
        }

        // 3. Release from the in-process lock table last.
        if let Ok(mut table) = PROCESS_LOCK_TABLE.lock() {
            table.remove(&self.canonical_path);
        }
    }
}

// ---------------------------------------------------------------------------
// Lock primitives
// ---------------------------------------------------------------------------

/// Attempts to acquire the wallet lock.
///
/// Returns `Ok(true)` when the lock was newly acquired, `Ok(false)` when the
/// current process already holds it (re-entrancy), and `Err` when another
/// live process holds the lock. Stale locks (dead PID or unparseable content)
/// are removed and the lock is re-acquired.
pub(crate) fn acquire_lock(storage: &FileStorage) -> Result<bool, StorageError> {
    create_dir_all_restricted(&storage.user_storage_path)?;

    let lock_path = storage.get_lock_file_path();
    let current_pid = std::process::id();
    let pid_str = current_pid.to_string();

    for attempt in 0..2 {
        match write_new_lock_file(lock_path, &pid_str) {
            Ok(()) => return Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let lock_text = match read_lock_file(lock_path) {
                    Ok(s) => s,
                    Err(StorageError::Io(_)) if attempt == 0 => {
                        // Lock file vanished between AlreadyExists and read: retry once.
                        if !lock_path.exists() {
                            continue;
                        }
                        return Err(StorageError::LockAcquisitionFailed {
                            reason: "Failed to read existing lock file".to_string(),
                        });
                    }
                    Err(err) => return Err(err),
                };

                match lock_text.trim().parse::<u32>() {
                    Ok(pid_val) if pid_val > 0 => {
                        if pid_val == current_pid {
                            return Ok(false);
                        }
                        if is_pid_alive(pid_val) {
                            return Err(StorageError::LockFailed(format!(
                                "Wallet is already in use by another process (PID: {}).",
                                pid_val
                            )));
                        }
                        eprintln!("Stale lock from dead PID {} found and removed.", pid_val);
                    }
                    _ => {
                        // Zero PID or corrupt/unparseable lock file content -> treat as stale.
                    }
                }

                // Remove stale lock and retry once atomically via O_EXCL.
                match fs::remove_file(lock_path) {
                    Ok(()) => {}
                    Err(rem_err) if rem_err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(rem_err) => {
                        return Err(StorageError::LockAcquisitionFailed {
                            reason: format!("Failed to remove stale lock file: {}", rem_err),
                        });
                    }
                }
            }
            Err(e) => {
                return Err(StorageError::LockAcquisitionFailed {
                    reason: format!("Failed to create lock file: {}", e),
                });
            }
        }
    }

    Err(StorageError::LockAcquisitionFailed {
        reason: "Contention prevented lock file acquisition after retry".to_string(),
    })
}

fn release_lock_at(lock_file_path: &Path) -> Result<(), StorageError> {
    match read_lock_file(lock_file_path) {
        Ok(pid_str) => {
            if let Ok(pid_val) = pid_str.trim().parse::<u32>()
                && pid_val > 0
                && pid_val != std::process::id()
            {
                if is_pid_alive(pid_val) {
                    return Err(StorageError::LockFailed(format!(
                        "Refusing to release wallet lock held by another live process (PID: {}).",
                        pid_val
                    )));
                }
            }
        }
        Err(StorageError::Io(ref msg))
            if msg.contains("No such file") || !lock_file_path.exists() =>
        {
            return Ok(());
        }
        Err(e) => return Err(e),
    }

    match fs::remove_file(lock_file_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StorageError::from(e)),
    }
}

/// Releases the wallet lock.
///
/// Preserves the `FileStorage::unlock` security check: a live foreign lock
/// holder is never removed; stale/unparseable locks are cleaned up so crash
/// recovery keeps working.
pub(crate) fn release_lock(storage: &FileStorage) -> Result<(), StorageError> {
    release_lock_at(storage.get_lock_file_path())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::fs::TryLockError;
    use std::io::{Error, ErrorKind};

    #[test]
    fn test_classify_tx_lock_result_only_ignores_android_unsupported() {
        assert!(classify_tx_lock_result(true, Ok(())).unwrap());
        assert!(
            !classify_tx_lock_result(
                true,
                Err(TryLockError::Error(Error::from(ErrorKind::Unsupported))),
            )
            .unwrap()
        );

        assert!(matches!(
            classify_tx_lock_result(true, Err(TryLockError::WouldBlock)),
            Err(StorageError::LockFailed(ref msg)) if msg.contains("busy")
        ));
        assert!(matches!(
            classify_tx_lock_result(
                true,
                Err(TryLockError::Error(Error::from(ErrorKind::PermissionDenied))),
            ),
            Err(StorageError::LockFailed(ref msg)) if msg.contains("I/O error")
        ));
        assert!(matches!(
            classify_tx_lock_result(
                false,
                Err(TryLockError::Error(Error::from(ErrorKind::Unsupported))),
            ),
            Err(StorageError::LockFailed(ref msg)) if msg.contains("I/O error")
        ));
    }
}
