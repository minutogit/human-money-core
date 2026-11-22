#![no_main]

use human_money_core::models::secure_container::{
    MAX_RECIPIENT_SLOTS, PayloadType, SecureContainer,
};
use human_money_core::services::bundle_processor::MAX_CONTAINER_BYTES;
use human_money_core::services::jws_profile_service::verify_and_import_jws_profile;
use human_money_core::test_utils::ACTORS;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Untrusted ingress boundary: enforce MAX_CONTAINER_BYTES cap
    if data.len() > MAX_CONTAINER_BYTES {
        return;
    }

    // JWS Profile compact token fuzzing (S05)
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = verify_and_import_jws_profile(s);
    }

    if let Ok(mut container) = serde_json::from_slice::<SecureContainer>(data) {
        // Invariant 1: Recipient count limit
        if container.recipients.len() > MAX_RECIPIENT_SLOTS {
            assert!(container.verify_integrity().is_err());
        } else {
            let _ = container.verify_integrity();
        }

        // Invariant 2: Envelope signature verification must never panic
        let alice = &ACTORS.alice.identity;
        let bob = &ACTORS.bob.identity;
        let _ = container.verify_container_signature(&alice.user_id);
        let _ = container.verify_container_signature(&bob.user_id);
        let _ = container.verify_container_signature("did:key:invalid_or_corrupt_id_structure");

        // Invariant 3: Decryption / open must never panic or allocate unbounded memory
        let _ = container.open(Some(alice), None);
        let _ = container.open(Some(bob), None);
        let _ = container.open(Some(alice), Some("correct_or_wrong_password"));
        let _ = container.open(Some(bob), Some(""));
        let _ = container.open(None, Some("correct_or_wrong_password"));

        // Invariant 4: protected header / payload type tampering must never panic (S05)
        container.protected = "eyJ0eXAiOiJ3cm9uZyJ9".to_string();
        container.c = PayloadType::TransactionBundle;
        let _ = container.verify_integrity();
        let _ = container.open(Some(alice), None);
    }
});
