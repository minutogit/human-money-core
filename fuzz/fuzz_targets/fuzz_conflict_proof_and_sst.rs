#![no_main]

use human_money_core::models::conflict::{ProofOfDoubleSpend, TransactionFingerprint};
use human_money_core::models::voucher::TrapData;
use human_money_core::services::conflict_manager::{
    verify_fingerprint_signature, verify_proof_structure, verify_reporter_signature,
};
use human_money_core::services::trap_manager::{
    extract_sst_v5_identity, fingerprints_conflict, verify_sst_v5_proof,
};
use human_money_core::test_utils::{ACTORS, setup_in_memory_wallet};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. Fuzz deserialization and verification of ProofOfDoubleSpend (SST V5)
    if let Ok(proof) = serde_json::from_slice::<ProofOfDoubleSpend>(data) {
        let _ = verify_proof_structure(&proof);
        let _ = verify_reporter_signature(&proof);

        // Invariant: importing into wallet must handle all invariants without panicking
        let mut wallet = setup_in_memory_wallet(&ACTORS.alice.identity);
        let _ = wallet.import_proof(proof);
    }

    // 2. Fuzz deserialization and verification of TransactionFingerprint (gossip ingress + Sigma proof)
    if let Ok(fp) = serde_json::from_slice::<TransactionFingerprint>(data) {
        let _ = verify_fingerprint_signature(&fp);
    }

    // 3. Fuzz direct TrapData deserialization & SST V5 Sigma verification
    if let Ok(trap) = serde_json::from_slice::<TrapData>(data) {
        let mut dummy_eph = [0u8; 32];
        if data.len() >= 32 {
            dummy_eph.copy_from_slice(&data[..32]);
        }
        let _ = verify_sst_v5_proof(&trap, &dummy_eph, &trap.ds_tag, "fuzz_tid", "fuzz_guard");
    }

    // 4. Fuzz pairs of TransactionFingerprints for conflict detection & autonomous SST V5 extraction
    if let Ok((fp1, fp2)) =
        serde_json::from_slice::<(TransactionFingerprint, TransactionFingerprint)>(data)
    {
        let _ = fingerprints_conflict(&fp1, &fp2);
        let _ = extract_sst_v5_identity(&fp1, &fp2);
    }
});
