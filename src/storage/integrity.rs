//! # src/storage/integrity.rs
//!
//! Path-traversal guards and storage integrity hashing.
//!
//! Extracted from `file_storage.rs` (Streamline Phase-2). `validate_item_name`
//! enforces wallet-relative component checks before any `Path::join`; the hash
//! helpers operate on raw on-disk bytes via `crypto::get_hash`.

use std::collections::HashMap;
use std::fs;

use super::StorageError;
use crate::models::storage_integrity::INTEGRITY_FILE_NAME;
use crate::services::crypto;
use crate::storage::file_storage::FileStorage;

/// Validates a wallet-relative item name against path traversal before any
/// path construction (HMSEC-SA05-11). Absolute paths would REPLACE the wallet
/// base directory via `Path::join`, backslashes and ".." components would
/// ESCAPE it. Used by the read/hash side, which legitimately supports
/// wallet-relative sub-paths (e.g. "events/YYYY_MM.json.enc").
pub(crate) fn validate_item_name(name: &str) -> Result<(), StorageError> {
    let candidate = std::path::Path::new(name);
    if name.is_empty()
        || name.contains('\\')
        || name.contains('\0')
        || candidate.is_absolute()
        || name
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || !candidate
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    {
        return Err(StorageError::InvalidItemName {
            name: name.to_string(),
            reason: "path is empty or contains non-normal/traversal components".to_string(),
        });
    }
    Ok(())
}

/// Computes the hash of a single wallet-relative item.
///
/// Mirrors `FileStorage::get_item_hash` with identical traversal guard and
/// error mapping.
pub(crate) fn get_item_hash(storage: &FileStorage, name: &str) -> Result<String, StorageError> {
    // Boundary discipline (HMSEC-SA05-11): reject hostile names before any
    // path construction. Unlike `save_arbitrary_data` (flat files), this
    // method legitimately accepts wallet-relative sub-path names
    // ("events/YYYY_MM.json.enc"), so validation is component-based:
    // absolute paths must not REPLACE the wallet base and ".." components
    // must not ESCAPE it.
    validate_item_name(name)?;

    let path = storage.user_storage_path.join(name);
    let bytes = crate::storage::file_storage::read_file_bounded_if_exists(
        &path,
        crate::storage::file_storage::MAX_STORAGE_FILE_BYTES,
    )?
    .ok_or(StorageError::NotFound)?;
    Ok(crypto::get_hash(&bytes))
}

/// Collects hashes of all integrity-relevant items under the wallet directory.
///
/// Mirrors `FileStorage::get_all_item_hashes`: scans the top-level directory
/// (ignoring lock/integrity/seal/session-anchor/hidden files) and the
/// `events/` subdirectory for `*.json.enc` chunks.
pub(crate) fn get_all_item_hashes(
    storage: &FileStorage,
) -> Result<HashMap<String, String>, StorageError> {
    let mut hashes = HashMap::new();

    let entries = fs::read_dir(&storage.user_storage_path).map_err(StorageError::from)?;
    // Scan main directory
    for entry in entries {
        let entry = entry.map_err(StorageError::from)?;
        let file_name = entry.file_name();
        let name_str = file_name.to_string_lossy();

        let ft = entry.file_type().map_err(StorageError::from)?;
        if ft.is_symlink() {
            return Err(StorageError::IntegrityViolation(format!(
                "Refusing symlink inside wallet directory at {}",
                name_str
            )));
        }

        // Ignore non-regular files (directories, etc.)
        if !ft.is_file() {
            continue;
        }

        // Ignore the integrity file itself (avoid circular reference)
        if name_str == INTEGRITY_FILE_NAME {
            continue;
        }

        // Ignore hidden files (e.g. .lock)
        if name_str.starts_with('.') {
            continue;
        }

        // Ignore the session anchor (new and old, to avoid privacy leaks in integrity reports)
        if name_str.starts_with("generic___storage_session_anchor") {
            continue;
        }

        // Ignore seal files (these are already logically protected via the seal_hash in the IntegrityRecord)
        if name_str == crate::storage::file_storage::SEAL_FILE_NAME {
            continue;
        }

        let hash = get_item_hash(storage, &name_str)?;
        hashes.insert(name_str.to_string(), hash);
    }

    // Scan events subdirectory (fail-closed if symlinked or non-regular)
    let events_dir = storage
        .user_storage_path
        .join(crate::storage::file_storage::EVENTS_DIR_NAME);
    match fs::symlink_metadata(&events_dir) {
        Ok(dir_meta) => {
            if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
                return Err(StorageError::IntegrityViolation(
                    "events path must be a regular directory".to_string(),
                ));
            }
            let event_entries = fs::read_dir(&events_dir).map_err(StorageError::from)?;
            for entry in event_entries {
                let entry = entry.map_err(StorageError::from)?;
                let ft = entry.file_type().map_err(StorageError::from)?;
                let file_name = entry.file_name();
                let name_str = file_name.to_string_lossy();
                if ft.is_symlink() {
                    return Err(StorageError::IntegrityViolation(format!(
                        "Refusing symlink inside events directory at {}",
                        name_str
                    )));
                }
                if ft.is_file() && name_str.ends_with(".json.enc") {
                    let relative_path = format!(
                        "{}/{}",
                        crate::storage::file_storage::EVENTS_DIR_NAME,
                        name_str
                    );
                    let hash = get_item_hash(storage, &relative_path)?;
                    hashes.insert(relative_path, hash);
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(StorageError::from(e)),
    }

    Ok(hashes)
}
