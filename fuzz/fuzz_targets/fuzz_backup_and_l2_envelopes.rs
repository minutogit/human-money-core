#![no_main]

use human_money_core::app_service::AppService;
use human_money_core::models::backup::{
    BackupManifestPayload, BackupRestoreCredentials, EncryptedBackupManifest,
};
use human_money_core::models::layer2_api::{SyncLockBatchRequest, SyncLockBatchResponse};
use human_money_core::services::l2_gateway;
use humoco_proto::causal::CausalOutputProof;
use humoco_proto::{
    AnchorManifest, EquivocationProof, GenesisTicket, LockEntry, LockReceipt, QuorumCertificate,
};
use libfuzzer_sys::fuzz_target;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::OnceLock;

static APP_BASE: OnceLock<PathBuf> = OnceLock::new();

fn get_app() -> AppService {
    let path = APP_BASE.get_or_init(|| {
        let p = std::env::temp_dir().join(format!("hmc_fuzz_backup_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&p);
        p
    });
    AppService::new(path).expect("AppService initialization")
}

fuzz_target!(|data: &[u8]| {
    let app = get_app();

    // =========================================================================
    // Part A: Differential Backup Inspection & Archive Parsing Entrypoints
    // =========================================================================

    let _ = app.inspect_backup(
        data,
        &BackupRestoreCredentials::BackupPassword("fuzz_password"),
    );
    let _ = app.inspect_backup(data, &BackupRestoreCredentials::BackupPassword(""));
    let _ = app.inspect_backup(
        data,
        &BackupRestoreCredentials::Mnemonic {
            phrase: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            passphrase: None,
            prefix: None,
            language: human_money_core::MnemonicLanguage::English,
        },
    );

    if let Ok(manifest) = serde_json::from_slice::<EncryptedBackupManifest>(data) {
        let _ = manifest.format.len();
        let _ = manifest.protection_mode.len();
    }

    if let Ok(payload) = serde_json::from_slice::<BackupManifestPayload>(data) {
        for (blob, path) in &payload.blob_map {
            let _ = blob.len();
            let _ = path.len();
            let _ = path.contains("..");
        }
    }

    if data.len() <= 64 * 1024 {
        let mut blobs = HashMap::new();
        blobs.insert("blob_test.enc".to_string(), data.to_vec());
        let mut app_restore = get_app();
        let _ = app_restore.restore_backup(
            data,
            &blobs,
            BackupRestoreCredentials::BackupPassword("fuzz_password"),
            "new_local_password",
            "fuzz_instance_id".into(),
        );
    }

    // =========================================================================
    // Part B: Sync Lock Wire Formats, Proofs & Checkout Verifiers
    // =========================================================================

    // 1. Fixed 701-byte wire LockEntry decoding, Pro-Hop AEAD, and proof verification
    if let Ok(entry) = LockEntry::from_wire_bytes(data) {
        let dummy_anchor = [0x11u8; 32];
        let dummy_ds_tag = [0x22u8; 32];
        let _ = l2_gateway::decrypt_hop_payload(&dummy_anchor, &dummy_ds_tag, &entry);
        let _ = l2_gateway::verify_lock_entry_proof(
            &entry,
            &dummy_anchor,
            &dummy_ds_tag,
            "fuzz_voucher_id",
            None,
            None,
            0,
            None,
            None,
        );
    }

    // 2. Sync Lock JSON envelopes & committee manifests
    if let Ok(manifest) = serde_json::from_slice::<AnchorManifest>(data) {
        let _ = manifest.validate();
        let _ = manifest.rev1_anchor_id();
    }
    if let Ok(ticket) = serde_json::from_slice::<GenesisTicket>(data) {
        let _ = ticket.verify();
    }
    if let Ok(receipt) = serde_json::from_slice::<LockReceipt>(data) {
        let _ = receipt.verify_signature();
        let _ = l2_gateway::detect_equivocation(&[receipt]);
    }
    if let Ok(qc) = serde_json::from_slice::<QuorumCertificate>(data) {
        let _ = l2_gateway::detect_equivocation(&qc.receipts);
    }
    if let Ok(eq) = serde_json::from_slice::<EquivocationProof>(data) {
        let _ = eq.verify();
    }
    if let Ok(req) = serde_json::from_slice::<SyncLockBatchRequest>(data) {
        let _ = req.entries.len();
    }
    if let Ok(resp) = serde_json::from_slice::<SyncLockBatchResponse>(data) {
        let _ = l2_gateway::detect_equivocation(&resp.receipts);
    }
    if let Ok(causal) = serde_json::from_slice::<CausalOutputProof>(data) {
        let _ = serde_json::to_vec(&causal);
    }
});
