//! # src/storage/event_store.rs
//!
//! Monthly-chunked wallet event persistence.
//!
//! Extracted from `file_storage.rs` (Streamline Phase-2). Events are grouped
//! by `YYYY_MM` derived from `WalletEvent.timestamp` and stored as
//! `events/YYYY_MM.json.enc`. The month-chunk store is the only canonical format.
//! `load_events` streams chunks newest-first, honoring `offset`/`limit`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use zeroize::Zeroizing;

use super::{AuthMethod, StorageError};
use crate::models::wallet_event::WalletEvent;
use crate::services::crypto;
use crate::storage::file_storage::{
    EVENTS_DIR_NAME, EncryptedStorageContainer, FileStorage, MAX_STORAGE_FILE_BYTES,
    create_dir_all_restricted, read_file_bounded_if_exists,
};
use crate::storage::key_manager::derive_file_subkey;

type EventsStorageContainer = EncryptedStorageContainer;

/// Extracts numeric `(YYYY_MM, chunk_index)` sort key for canonical month chunks
/// (`YYYY_MM.json.enc` -> index `1`, `YYYY_MM_NN.json.enc` -> index `NN >= 2`).
fn parse_chunk_sort_key(name: &str) -> Option<(&str, u32)> {
    let stem = name.strip_suffix(".json.enc")?;
    if stem.len() == 7 {
        let b = stem.as_bytes();
        if b[..4].iter().all(u8::is_ascii_digit)
            && b[4] == b'_'
            && b[5..7].iter().all(u8::is_ascii_digit)
        {
            return Some((stem, 1));
        }
        return None;
    }
    let (month, suffix) = stem.split_once('_').and_then(|_| {
        if stem.len() > 8 && stem.as_bytes().get(7) == Some(&b'_') {
            Some((&stem[..7], &stem[8..]))
        } else {
            None
        }
    })?;
    let mb = month.as_bytes();
    if mb.len() != 7
        || !mb[..4].iter().all(u8::is_ascii_digit)
        || mb[4] != b'_'
        || !mb[5..7].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let idx: u32 = suffix.parse().ok()?;
    if idx >= 2 { Some((month, idx)) } else { None }
}

/// Helper to group events by month string ("YYYY_MM") in deterministic order.
fn group_events_by_month<I>(events: I) -> BTreeMap<String, Vec<WalletEvent>>
where
    I: IntoIterator<Item = WalletEvent>,
{
    let mut groups: BTreeMap<String, Vec<WalletEvent>> = BTreeMap::new();
    for ev in events {
        let month = ev.timestamp.format("%Y_%m").to_string();
        groups.entry(month).or_default().push(ev);
    }
    groups
}

pub const MAX_CHUNK_EVENTS: usize = 5000;
pub const MAX_CHUNK_BYTES: usize = 2 * 1024 * 1024;

/// Merges incoming events into a month-chunk on disk, deduplicating by event_id,
/// rotating chunks when exceeding size/count limits, and atomically writing the encrypted chunk.
fn merge_and_write_chunk(
    storage: &mut FileStorage,
    file_key: &[u8; 32],
    month: &str,
    events_to_add: Vec<WalletEvent>,
) -> Result<(), StorageError> {
    let events_dir = storage.user_storage_path.join(EVENTS_DIR_NAME);

    // Find all existing chunks for this month
    let mut matching_chunks: Vec<(String, u32)> = Vec::new();
    match fs::symlink_metadata(&events_dir) {
        Ok(dir_meta) => {
            if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
                return Err(StorageError::IntegrityViolation(
                    "events path must be a regular directory".to_string(),
                ));
            }
            for entry in fs::read_dir(&events_dir)? {
                let entry = entry?;
                let ft = entry.file_type()?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if ft.is_symlink() {
                    return Err(StorageError::IntegrityViolation(format!(
                        "Event entry {} is a symlink",
                        name
                    )));
                }
                if let Some((chunk_month, idx)) = parse_chunk_sort_key(&name)
                    && chunk_month == month
                {
                    if !ft.is_file() {
                        return Err(StorageError::IntegrityViolation(format!(
                            "Event chunk {} is not a regular file",
                            name
                        )));
                    }
                    matching_chunks.push((name, idx));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    matching_chunks.sort_by(|a, b| a.1.cmp(&b.1));

    let (chunk_file_name, mut all_events, mut existing_ids) =
        if let Some((last_chunk_name, last_idx)) = matching_chunks.last() {
            let chunk_path = events_dir.join(last_chunk_name);
            let c_bytes = read_file_bounded_if_exists(&chunk_path, MAX_STORAGE_FILE_BYTES)?
                .ok_or(StorageError::NotFound)?;
            let c_container: EventsStorageContainer = serde_json::from_slice(&c_bytes)
                .map_err(|e| StorageError::InvalidFormat(e.to_string()))?;
            let read_rel = format!("{EVENTS_DIR_NAME}/{last_chunk_name}");
            let read_key = derive_file_subkey(file_key, &read_rel);
            let c_decrypted = Zeroizing::new(
                crypto::decrypt_data(&read_key, &c_container.encrypted_store_payload)
                    .map_err(|e| StorageError::InvalidFormat(e.to_string()))?,
            );
            let events: Vec<WalletEvent> = serde_json::from_slice(&c_decrypted)
                .map_err(|e| StorageError::InvalidFormat(e.to_string()))?;
            let ids: HashSet<String> = events.iter().map(|e| e.event_id.clone()).collect();

            if events.len() >= MAX_CHUNK_EVENTS || c_bytes.len() >= MAX_CHUNK_BYTES {
                let next_idx = last_idx.checked_add(1).ok_or_else(|| {
                    StorageError::InvalidFormat("Event chunk index overflow".to_string())
                })?;
                (
                    format!("{}_{:02}.json.enc", month, next_idx),
                    Vec::new(),
                    ids,
                )
            } else {
                (last_chunk_name.clone(), events, ids)
            }
        } else {
            (format!("{}.json.enc", month), Vec::new(), HashSet::new())
        };

    for ev in events_to_add {
        if existing_ids.insert(ev.event_id.clone()) {
            all_events.push(ev);
        }
    }

    let write_rel = format!("{EVENTS_DIR_NAME}/{chunk_file_name}");
    let write_key = derive_file_subkey(file_key, &write_rel);
    let e_bytes = Zeroizing::new(
        serde_json::to_vec(&all_events).map_err(|e| StorageError::InvalidFormat(e.to_string()))?,
    );
    let e_payload =
        crypto::encrypt_data(&write_key, &e_bytes).map_err(|e| StorageError::EncryptionFailed {
            reason: e.to_string(),
        })?;
    let e_container = EventsStorageContainer {
        encrypted_store_payload: e_payload,
    };
    let e_container_bytes =
        serde_json::to_vec(&e_container).map_err(|e| StorageError::InvalidFormat(e.to_string()))?;

    storage.write_atomic(write_rel, &e_container_bytes)
}

/// Appends `events` to the month-chunked store.
///
/// Preserves per-month grouping, deduplication by `event_id`, and atomic writes
/// via `FileStorage::write_atomic`.
pub(crate) fn append_events(
    storage: &mut FileStorage,
    auth: &AuthMethod,
    events: &[WalletEvent],
) -> Result<(), StorageError> {
    if events.is_empty() {
        return Ok(());
    }

    let file_key = storage.get_master_key_from_auth(auth)?;
    let events_dir = storage.user_storage_path.join(EVENTS_DIR_NAME);
    create_dir_all_restricted(&events_dir)?;

    // Group and append new events
    for (month, m_events) in group_events_by_month(events.iter().cloned()) {
        merge_and_write_chunk(storage, &file_key, &month, m_events)?;
    }

    Ok(())
}

/// Loads wallet events newest-first with pagination (`offset`/`limit`).
///
/// Preserves descending chunk order `(YYYY_MM, chunk_idx)`, per-chunk reversal
/// (on-disk ascending -> newest-first), and `offset`/`limit` accounting across chunks.
pub(crate) fn load_events(
    storage: &FileStorage,
    auth: &AuthMethod,
    offset: usize,
    limit: usize,
) -> Result<Vec<WalletEvent>, StorageError> {
    let file_key = storage.get_master_key_from_auth(auth)?;
    let mut result = Vec::new();
    let mut current_offset = offset;
    let mut remaining_limit = limit;

    // 1. List all valid month chunks
    let events_dir = storage.user_storage_path.join(EVENTS_DIR_NAME);
    let mut chunks: Vec<(String, String, u32)> = Vec::new();
    match fs::symlink_metadata(&events_dir) {
        Ok(dir_meta) => {
            if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
                return Err(StorageError::IntegrityViolation(
                    "events path must be a regular directory".to_string(),
                ));
            }
            let entries = fs::read_dir(&events_dir).map_err(StorageError::from)?;
            for entry in entries {
                let entry = entry.map_err(StorageError::from)?;
                let ft = entry.file_type()?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if ft.is_symlink() {
                    return Err(StorageError::IntegrityViolation(format!(
                        "Event entry {} is a symlink",
                        name
                    )));
                }
                if let Some((month, idx)) = parse_chunk_sort_key(&name) {
                    if !ft.is_file() {
                        return Err(StorageError::IntegrityViolation(format!(
                            "Event chunk {} is not a regular file",
                            name
                        )));
                    }
                    chunks.push((name.clone(), month.to_string(), idx));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(StorageError::from(e)),
    }

    // Sort descending (newest month and highest numeric chunk index first)
    chunks.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));

    // 2. Load chunks sequentially
    for (chunk_name, _, _) in chunks {
        if remaining_limit == 0 {
            break;
        }

        let chunk_path = events_dir.join(&chunk_name);
        let c_bytes = read_file_bounded_if_exists(&chunk_path, MAX_STORAGE_FILE_BYTES)?
            .ok_or(StorageError::NotFound)?;
        let c_container: EventsStorageContainer = serde_json::from_slice(&c_bytes)
            .map_err(|e| StorageError::InvalidFormat(e.to_string()))?;
        let chunk_subkey =
            derive_file_subkey(&file_key, &format!("{EVENTS_DIR_NAME}/{chunk_name}"));
        let c_decrypted = Zeroizing::new(
            crypto::decrypt_data(&chunk_subkey, &c_container.encrypted_store_payload)
                .map_err(|e| StorageError::InvalidFormat(e.to_string()))?,
        );
        let mut m_events: Vec<WalletEvent> = serde_json::from_slice(&c_decrypted)
            .map_err(|e| StorageError::InvalidFormat(e.to_string()))?;

        // Inside a chunk, events are sorted in ascending order.
        // Since we want the NEWEST first, we must reverse them or read from the back.
        m_events.reverse();

        let len = m_events.len();
        if current_offset >= len {
            current_offset -= len;
            continue;
        }

        let to_take = std::cmp::min(remaining_limit, len - current_offset);
        let page: Vec<_> = m_events
            .into_iter()
            .skip(current_offset)
            .take(to_take)
            .collect();

        result.extend(page);
        remaining_limit -= to_take;
        current_offset = 0;
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::wallet_event::{EventBffData, WalletEventType};
    use chrono::{TimeZone, Utc};
    use tempfile::tempdir;

    #[test]
    fn s06_f3_numeric_chunk_sorting_and_checked_rotation_past_10() {
        let dir = tempdir().unwrap();
        let mut storage = FileStorage::new(dir.path().join("wallet"));
        let events_dir = storage.user_storage_path.join(EVENTS_DIR_NAME);
        fs::create_dir_all(&events_dir).unwrap();
        let file_key = [0x33u8; 32];

        let write_raw_chunk = |name: &str, evs: Vec<WalletEvent>| {
            let bytes = serde_json::to_vec(&evs).unwrap();
            let subkey = derive_file_subkey(&file_key, &format!("{EVENTS_DIR_NAME}/{name}"));
            let enc = crypto::encrypt_data(&subkey, &bytes).unwrap();
            let c = EventsStorageContainer {
                encrypted_store_payload: enc,
            };
            storage
                .write_atomic(
                    format!("{EVENTS_DIR_NAME}/{name}"),
                    &serde_json::to_vec(&c).unwrap(),
                )
                .unwrap();
        };

        let ts = Utc.with_ymd_and_hms(2026, 1, 10, 0, 0, 0).unwrap();
        let make_ev = |id: &str| WalletEvent {
            event_id: id.to_string(),
            local_instance_id: "i".to_string(),
            voucher_id: "v".to_string(),
            timestamp: ts,
            event_type: WalletEventType::VoucherCreated,
            bff_data: EventBffData::default(),
        };

        // Write chunks with multi-digit crossing (99 vs 100) where ASCII order breaks (`_100` < `_99`)
        write_raw_chunk("2026_01.json.enc", vec![make_ev("c1")]);
        write_raw_chunk("2026_01_99.json.enc", vec![make_ev("c99")]);
        let full_chunk100: Vec<WalletEvent> = (0..MAX_CHUNK_EVENTS)
            .map(|i| make_ev(&format!("c100-{i}")))
            .collect();
        write_raw_chunk("2026_01_100.json.enc", full_chunk100);

        merge_and_write_chunk(&mut storage, &file_key, "2026_01", vec![make_ev("c101")]).unwrap();
        assert!(
            events_dir.join("2026_01_101.json.enc").exists(),
            "chunk after 2026_01_100 must numerically rotate to 2026_01_101 instead of reading 2026_01_99 or using len()+1"
        );
    }
}
