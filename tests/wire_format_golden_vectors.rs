use human_money_core::models::backup::{BackupManifestPayload, CURRENT_BACKUP_FORMAT_VERSION};
use human_money_core::models::profile::TransactionBundle;
use human_money_core::models::seal::{CURRENT_SEAL_VERSION, SealValidationResult, WalletSeal};
use human_money_core::models::secure_container::{
    CURRENT_CONTAINER_SCHEMA_VERSION, SecureContainer,
};
use human_money_core::models::signature::SigningRequestBundle;
use human_money_core::models::voucher::CURRENT_VOUCHER_SCHEMA_VERSION;
use human_money_core::models::voucher_standard_definition::{
    CURRENT_STANDARD_SCHEMA_VERSION, VoucherStandardDefinition,
};
use human_money_core::services::crypto::decode_base64;
use human_money_core::services::voucher_validation::{
    validate_voucher_against_standard, verify_voucher_hash,
};
use human_money_core::test_utils::{ACTORS, REGULAR_TEST_STANDARD};
use human_money_core::{ValidationError, Voucher, VoucherCoreError};
use serde_json::json;

const FROZEN_VOUCHER_V1_JSON: &str = r#"{"schema_version":1,"voucher_standard":{"name":"RegularTaler","uuid":"REGULAR-TEST-V1","standard_definition_hash":"FJCffZe7t51ZbK5aYyavW43ULuVGamp183zoX3W5zYet"},"voucher_id":"CKhkfM9jYpftDmeesnqdFTApBmRiCH3fF7xD3cYfkZg2","voucher_nonce":"PvZGV25m1GpHB1XFf1ra7y","creation_date":"2026-11-29T21:14:33.300989Z","valid_until":"2031-11-29T21:14:33.300989Z","non_redeemable_test_voucher":false,"layer2_anchor":null,"nominal_value":{"unit":"Taler","amount":"25.00","abbreviation":"Taler"},"creator":{"id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR"},"transactions":[{"t_id":"2ht2XVogEbwQNeYAvufky7qWgsQqZsYkNEXtX935oxeJ","t_type":"init","t_time":"2026-11-29T21:14:33.300989Z","prev_hash":"9efjuWZ2Cm3DRxkAowejbYBtLcCfoBSKTnquaxHT5Mjn","receiver_ephemeral_pub_hash":"AXcn4r1f6uahxnHUd28VSqWeg7e4svLuwbywpWRL3cMa","receiver_commitment_hash":"HAVoSP2z8XKB8tdGFQdBxe1jZYhdDVQ5vAg1KMasG6AA","sender_id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR","sender_identity_signature":"22TSHbCer4Tx11Ri3LfnJmvYbizeLwnRvVVtEPnWET9btTKaAFVpi3Em1bknjd7irCzQeFUzMXyUSbNZdGvB8b3v","recipient_id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR","amount":"25.00","sender_ephemeral_pub":"5JQUbogrcyPYLKx2mf48eL4VwbBH9C8rgxroM4qMvDpd","genesis_blinding_scalar":"9NUcQ5bZD72MHWvMt8fPsT983VByVXugt4wLtMgoxpEi","layer2_signature":"4yeWKS5VesWdaDA1gdVhHR9S4JVfXjyUU6XS7wTnGaYBk6k96nDFxVeLeGsguZryc2t1fGWzUeeB2yNLi2RcxuF1","deletable_at":"2032-02-29T21:14:33.300989Z"}],"signatures":[{"voucher_id":"CKhkfM9jYpftDmeesnqdFTApBmRiCH3fF7xD3cYfkZg2","signature_id":"8Zc8sov7HABiG8ChD5jaAJLNabLYLzk3BYpnhGfk8B9S","signer_id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR","signature":"Y3JNMgdGqFEVkjM44Kukwe4GE5cu4A33UjerYM92oFsVn7DV19jC7sguKXSzBarJqVWEyGAuyFSBDzgYyi9yBhi","signature_time":"2026-11-29T21:14:33.300989Z","role":"creator"}]}"#;

const FROZEN_BUNDLE_V1_JSON: &str = r#"{"schema_version":1,"bundle_id":"golden-bundle-v1","sender_id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR","recipient_id":"al:nS7@did:key:z6MkvARmXmTXnwyJz9uXbzJjEVKVb9PegegGZMqiuQQCHzo2","vouchers":[{"schema_version":1,"voucher_standard":{"name":"RegularTaler","uuid":"REGULAR-TEST-V1","standard_definition_hash":"FJCffZe7t51ZbK5aYyavW43ULuVGamp183zoX3W5zYet"},"voucher_id":"CKhkfM9jYpftDmeesnqdFTApBmRiCH3fF7xD3cYfkZg2","voucher_nonce":"PvZGV25m1GpHB1XFf1ra7y","creation_date":"2026-11-29T21:14:33.300989Z","valid_until":"2031-11-29T21:14:33.300989Z","non_redeemable_test_voucher":false,"layer2_anchor":null,"nominal_value":{"unit":"Taler","amount":"25.00","abbreviation":"Taler"},"creator":{"id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR"},"transactions":[{"t_id":"2ht2XVogEbwQNeYAvufky7qWgsQqZsYkNEXtX935oxeJ","t_type":"init","t_time":"2026-11-29T21:14:33.300989Z","prev_hash":"9efjuWZ2Cm3DRxkAowejbYBtLcCfoBSKTnquaxHT5Mjn","receiver_ephemeral_pub_hash":"AXcn4r1f6uahxnHUd28VSqWeg7e4svLuwbywpWRL3cMa","receiver_commitment_hash":"HAVoSP2z8XKB8tdGFQdBxe1jZYhdDVQ5vAg1KMasG6AA","sender_id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR","sender_identity_signature":"22TSHbCer4Tx11Ri3LfnJmvYbizeLwnRvVVtEPnWET9btTKaAFVpi3Em1bknjd7irCzQeFUzMXyUSbNZdGvB8b3v","recipient_id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR","amount":"25.00","sender_ephemeral_pub":"5JQUbogrcyPYLKx2mf48eL4VwbBH9C8rgxroM4qMvDpd","genesis_blinding_scalar":"9NUcQ5bZD72MHWvMt8fPsT983VByVXugt4wLtMgoxpEi","layer2_signature":"4yeWKS5VesWdaDA1gdVhHR9S4JVfXjyUU6XS7wTnGaYBk6k96nDFxVeLeGsguZryc2t1fGWzUeeB2yNLi2RcxuF1","deletable_at":"2032-02-29T21:14:33.300989Z"}],"signatures":[{"voucher_id":"CKhkfM9jYpftDmeesnqdFTApBmRiCH3fF7xD3cYfkZg2","signature_id":"8Zc8sov7HABiG8ChD5jaAJLNabLYLzk3BYpnhGfk8B9S","signer_id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR","signature":"Y3JNMgdGqFEVkjM44Kukwe4GE5cu4A33UjerYM92oFsVn7DV19jC7sguKXSzBarJqVWEyGAuyFSBDzgYyi9yBhi","signature_time":"2026-11-29T21:14:33.300989Z","role":"creator"}]}],"timestamp":"2026-11-28T00:00:00.000000Z","notes":null,"sender_signature":"","forwarded_fingerprints":[],"quarantine_pairs":[],"genesis_tickets":[],"quorum_certificates":[],"sender_profile_name":"Issuer"}"#;

const FROZEN_CONTAINER_V1_JSON: &str = r#"{"schema_version":1,"protected":"eyJhbGciOiJFQ0RILUVTK0EyNTZLVyIsImVuYyI6IkMyMFAiLCJlcGsiOiJuZ3BqQ3c5OVA4R0hPZWJKMEI3ZS1mcUgybWFTQkxaSUJ1Rzg1QWVGaUc0IiwidHlwIjoiaHR0cHM6Ly9naXRodWIuY29tL21pbnV0b2dpdC9odW1hbi1tb25leS1jb3JlL3RyZWUvbWFpbi9wcm90b2NvbHMvZ2VuZXJpYy8xLjAvZ29sZGVuLXZlY3Rvci5tZCJ9","recipients":[{"header":{"kid":"al:nS7@did:key:z6MkvARmXmTXnwyJz9uXbzJjEVKVb9PegegGZMqiuQQCHzo2"},"encrypted_key":"T_KgjtvJPSBs0LffI7VvKsKzSIHWsEZGKceWD0IGi4HwmfMOKNQbQfkVENxN4mkuo9oIchzUuNG02vJU"},{"header":{"kid":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR","sender":true},"encrypted_key":"1SzfHmBcd1YHFSEGw6b7GimV1U88oRteh8LZ9C7CMl1RL9Bq3XYHsD4wyI2uxuGyGj9AwpK2Kmj52Lv5"}],"iv":"lykEBGkZ7P5afiDy","ciphertext":"0ok9FcHeLeP3HoMrQTdHa8CyGx9vHJuaZLImg8Q","tag":"89GH3RD0YgjvBHpo1bHlMg","signature":"14iyk9oCq5Pwj41-5KUoyAp88jo3njEsamEWuTod64qFhGX4BmifXtm8-eM-vzrIWwFd0x6kRr-mvfK2Lv_lDQ","et":"asymmetric","i":"DpV7QAf7gcBTkQ9wFpPuTKHXFnEGs5qyRTYNUXxNZDGn","c":{"Generic":"golden-vector"}}"#;

const FROZEN_SEAL_V1_JSON: &str = r#"{"payload":{"version":1,"user_id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR","epoch":0,"epoch_start_time":"2026-11-27T23:47:16.764825Z","tx_nonce":0,"prev_seal_hash":"CJoJBSg8E3aV6YxYs1DRZae79AFjt97nLHpPL8rHA4MF","state_hash":"H9bnSQ5VvBY3p2SmUjSJobPyo6ukeZSsVTwhTyyqYa5Z","timestamp":"2026-11-27T23:47:16.764825Z","instance_id":"golden-instance-01"},"signature":"3tchvbRYyyu78hvpnz1o8zPriS6CHtVG7HnNNpLzNdTgfUmQi6AguC2ffCKYcCWdmdefnvv6kQWF18y3pwjtkoG1"}"#;

const FROZEN_BACKUP_MANIFEST_V1_JSON: &str = r#"{"format_version":1,"profile_name":"GoldenProfile","folder_name":"golden_profile","seal":{"payload":{"version":1,"user_id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR","epoch":0,"epoch_start_time":"2026-11-27T23:47:16.764825Z","tx_nonce":0,"prev_seal_hash":"CJoJBSg8E3aV6YxYs1DRZae79AFjt97nLHpPL8rHA4MF","state_hash":"H9bnSQ5VvBY3p2SmUjSJobPyo6ukeZSsVTwhTyyqYa5Z","timestamp":"2026-11-27T23:47:16.764825Z","instance_id":"golden-instance-01"},"signature":"3tchvbRYyyu78hvpnz1o8zPriS6CHtVG7HnNNpLzNdTgfUmQi6AguC2ffCKYcCWdmdefnvv6kQWF18y3pwjtkoG1"},"seal_chain":[{"payload":{"version":1,"user_id":"is:PxY@did:key:z6MkvRKs41kdAkhKhTmbycTtKNB4mqretp6GREoLwiPv7vSR","epoch":0,"epoch_start_time":"2026-11-27T23:47:16.764825Z","tx_nonce":0,"prev_seal_hash":"CJoJBSg8E3aV6YxYs1DRZae79AFjt97nLHpPL8rHA4MF","state_hash":"H9bnSQ5VvBY3p2SmUjSJobPyo6ukeZSsVTwhTyyqYa5Z","timestamp":"2026-11-27T23:47:16.764825Z","instance_id":"golden-instance-01"},"signature":"3tchvbRYyyu78hvpnz1o8zPriS6CHtVG7HnNNpLzNdTgfUmQi6AguC2ffCKYcCWdmdefnvv6kQWF18y3pwjtkoG1"}],"integrity":{"payload":{"version":1,"seal_hash":"8dLwDnFm8AUZa14qDxFmrtrrk5RW1yQ1dZq7cPDeymjK","item_hashes":{"vouchers":"5fGehYVBjwipbD66YGkm9gvmarbrBqLRjEdh8RYH5wjY"},"timestamp":"2026-11-27T23:47:16.764878Z"},"signature":"65R9us821i7VeyxSmz9HtCZrhaUz5HAzjR8orsgJ4Xvy8dsp4HUMFMc5WqrQSwd2Q5jfUz25kRdgzQFEAjToioze"},"blob_map":{"vouchers":"blob_0001"},"source_integrity":{"payload":{"version":1,"seal_hash":"8dLwDnFm8AUZa14qDxFmrtrrk5RW1yQ1dZq7cPDeymjK","item_hashes":{"vouchers":"5fGehYVBjwipbD66YGkm9gvmarbrBqLRjEdh8RYH5wjY"},"timestamp":"2026-11-27T23:47:16.764878Z"},"signature":"65R9us821i7VeyxSmz9HtCZrhaUz5HAzjR8orsgJ4Xvy8dsp4HUMFMc5WqrQSwd2Q5jfUz25kRdgzQFEAjToioze"}}"#;

#[test]
fn golden_v1_standards_parse_and_verify() {
    let (minuto, minuto_hash) = VoucherStandardDefinition::from_toml(include_str!(
        "../voucher_standards/minuto_v1/standard.toml"
    ))
    .expect("built-in minuto_v1 standard must parse and verify");
    assert_eq!(minuto.schema_version, CURRENT_STANDARD_SCHEMA_VERSION);
    assert_eq!(minuto.immutable.identity.uuid, "MINUTO-V1-2025-09");
    assert!(!minuto_hash.is_empty());

    let (freetaler, freetaler_hash) = VoucherStandardDefinition::from_toml(include_str!(
        "../voucher_standards/freetaler_v1/standard.toml"
    ))
    .expect("built-in freetaler_v1 standard must parse and verify");
    assert_eq!(freetaler.schema_version, CURRENT_STANDARD_SCHEMA_VERSION);
    assert_eq!(
        freetaler.immutable.identity.uuid,
        "b8f3c6a2-4d91-4f7a-9b2e-1c5d8a3f6e90"
    );
    assert!(!freetaler_hash.is_empty());
}

#[test]
fn golden_v1_frozen_vectors_deserialize_and_verify() {
    let voucher =
        Voucher::from_json_str(FROZEN_VOUCHER_V1_JSON).expect("frozen v1 voucher must deserialize");
    assert_eq!(voucher.schema_version, CURRENT_VOUCHER_SCHEMA_VERSION);
    validate_voucher_against_standard(&voucher, &REGULAR_TEST_STANDARD.0)
        .expect("frozen v1 voucher must verify against standard without re-serialization");

    let bundle = TransactionBundle::from_json_bytes(FROZEN_BUNDLE_V1_JSON.as_bytes())
        .expect("frozen v1 bundle must deserialize");
    assert_eq!(bundle.schema_version, 1);
    assert_eq!(bundle.vouchers.len(), 1);
    assert_eq!(bundle.vouchers[0].voucher_id, voucher.voucher_id);

    let container = SecureContainer::from_json_bytes(FROZEN_CONTAINER_V1_JSON.as_bytes())
        .expect("frozen v1 container must deserialize");
    assert_eq!(container.schema_version, CURRENT_CONTAINER_SCHEMA_VERSION);
    container
        .verify_integrity()
        .expect("frozen v1 container integrity must verify");
    container
        .verify_container_signature(&ACTORS.issuer.user_id)
        .expect("frozen v1 container signature must verify");
    let plaintext = container
        .open(Some(&ACTORS.alice.identity), None)
        .expect("frozen v1 container must decrypt for alice");
    assert_eq!(plaintext, b"frozen-v1-container-plaintext");

    let seal: WalletSeal =
        serde_json::from_str(FROZEN_SEAL_V1_JSON).expect("frozen v1 seal must deserialize");
    assert_eq!(seal.payload.version, CURRENT_SEAL_VERSION);
    let seal_status = seal
        .verify_integrity(
            &ACTORS.issuer.user_id,
            &ACTORS.issuer.user_id,
            "golden-instance-01",
        )
        .expect("frozen v1 seal signature must verify");
    assert_eq!(seal_status, SealValidationResult::Valid);

    let backup: BackupManifestPayload = serde_json::from_str(FROZEN_BACKUP_MANIFEST_V1_JSON)
        .expect("frozen v1 backup manifest must deserialize");
    assert_eq!(backup.format_version, CURRENT_BACKUP_FORMAT_VERSION);
    assert_eq!(backup.seal, seal);
}

#[test]
fn reject_future_and_zero_voucher_bundle_and_signing_req_versions() {
    let mut voucher_v2: serde_json::Value = serde_json::from_str(FROZEN_VOUCHER_V1_JSON).unwrap();
    voucher_v2["schema_version"] = json!(2);
    voucher_v2["future_l1_field"] = json!("new-field");
    assert_eq!(
        Voucher::from_json_str(&voucher_v2.to_string()).unwrap_err(),
        VoucherCoreError::UnsupportedFutureFormat {
            component: "voucher".to_string(),
            found: 2,
            max_supported: 1,
        }
    );

    let mut voucher_v0: serde_json::Value = serde_json::from_str(FROZEN_VOUCHER_V1_JSON).unwrap();
    voucher_v0["schema_version"] = json!(0);
    assert!(matches!(
        Voucher::from_json_str(&voucher_v0.to_string()).unwrap_err(),
        VoucherCoreError::InvalidPayload(_)
    ));

    let mut bundle_v2: serde_json::Value = serde_json::from_str(FROZEN_BUNDLE_V1_JSON).unwrap();
    bundle_v2["schema_version"] = json!(2);
    bundle_v2["future_bundle_ext"] = json!(true);
    assert_eq!(
        TransactionBundle::from_json_bytes(bundle_v2.to_string().as_bytes()).unwrap_err(),
        VoucherCoreError::UnsupportedFutureFormat {
            component: "transaction_bundle".to_string(),
            found: 2,
            max_supported: 1,
        }
    );

    let mut bundle_nested_v2: serde_json::Value =
        serde_json::from_str(FROZEN_BUNDLE_V1_JSON).unwrap();
    bundle_nested_v2["vouchers"][0]["schema_version"] = json!(2);
    bundle_nested_v2["vouchers"][0]["future_l1_field"] = json!("nested");
    assert_eq!(
        TransactionBundle::from_json_bytes(bundle_nested_v2.to_string().as_bytes()).unwrap_err(),
        VoucherCoreError::UnsupportedFutureFormat {
            component: "voucher".to_string(),
            found: 2,
            max_supported: 1,
        }
    );

    let mut bundle_v0: serde_json::Value = serde_json::from_str(FROZEN_BUNDLE_V1_JSON).unwrap();
    bundle_v0["schema_version"] = json!(0);
    assert!(matches!(
        TransactionBundle::from_json_bytes(bundle_v0.to_string().as_bytes()).unwrap_err(),
        VoucherCoreError::InvalidPayload(_)
    ));

    let signing_req_nested_v2 = json!({
        "voucher": voucher_v2
    });
    assert_eq!(
        SigningRequestBundle::from_json_bytes(signing_req_nested_v2.to_string().as_bytes())
            .unwrap_err(),
        VoucherCoreError::UnsupportedFutureFormat {
            component: "voucher".to_string(),
            found: 2,
            max_supported: 1,
        }
    );
}

#[test]
fn reject_future_and_zero_container_versions_and_ciphers() {
    let mut container_v2: serde_json::Value =
        serde_json::from_str(FROZEN_CONTAINER_V1_JSON).unwrap();
    container_v2["schema_version"] = json!(2);
    container_v2["future_pq_kem"] = json!("ML-KEM-768");
    assert_eq!(
        SecureContainer::from_json_bytes(container_v2.to_string().as_bytes()).unwrap_err(),
        VoucherCoreError::UnsupportedFutureFormat {
            component: "secure_container".to_string(),
            found: 2,
            max_supported: 1,
        }
    );

    let mut container_v0: serde_json::Value =
        serde_json::from_str(FROZEN_CONTAINER_V1_JSON).unwrap();
    container_v0["schema_version"] = json!(0);
    assert!(matches!(
        SecureContainer::from_json_bytes(container_v0.to_string().as_bytes()).unwrap_err(),
        VoucherCoreError::InvalidPayload(_)
    ));

    let mut future_alg_container =
        SecureContainer::from_json_bytes(FROZEN_CONTAINER_V1_JSON.as_bytes()).unwrap();
    let mut header_json: serde_json::Value =
        serde_json::from_slice(&decode_base64(&future_alg_container.protected).unwrap()).unwrap();
    header_json["alg"] = json!("ML-KEM-768");
    future_alg_container.protected =
        human_money_core::services::crypto::encode_base64(header_json.to_string().as_bytes());
    assert_eq!(
        future_alg_container
            .open(Some(&ACTORS.alice.identity), None)
            .unwrap_err(),
        VoucherCoreError::UnsupportedFutureFormat {
            component: "secure_container_crypto".to_string(),
            found: 2,
            max_supported: 1,
        }
    );

    let base_container =
        SecureContainer::from_json_bytes(FROZEN_CONTAINER_V1_JSON.as_bytes()).unwrap();
    let base_header: serde_json::Value =
        serde_json::from_slice(&decode_base64(&base_container.protected).unwrap()).unwrap();

    for weak_enc in ["", "none"] {
        let mut weak_c = base_container.clone();
        let mut h = base_header.clone();
        h["enc"] = json!(weak_enc);
        weak_c.protected =
            human_money_core::services::crypto::encode_base64(h.to_string().as_bytes());
        assert!(
            matches!(
                weak_c.open(Some(&ACTORS.alice.identity), None).unwrap_err(),
                VoucherCoreError::ContainerValidation(ref msg) if msg.contains("alg/enc/typ")
            ),
            "enc='{weak_enc}' must yield ContainerValidation, not UnsupportedFutureFormat"
        );
    }

    let mut future_enc_c = base_container;
    let mut future_enc_h = base_header;
    future_enc_h["enc"] = json!("XChaCha20-PQ");
    future_enc_c.protected =
        human_money_core::services::crypto::encode_base64(future_enc_h.to_string().as_bytes());
    assert_eq!(
        future_enc_c
            .open(Some(&ACTORS.alice.identity), None)
            .unwrap_err(),
        VoucherCoreError::UnsupportedFutureFormat {
            component: "secure_container_crypto".to_string(),
            found: 2,
            max_supported: 1,
        }
    );
}

#[test]
fn reject_future_and_zero_voucher_standard_versions() {
    let future_toml = include_str!("../voucher_standards/minuto_v1/standard.toml").replacen(
        "schema_version = 1",
        "schema_version = 2\nfuture_section = true",
        1,
    );
    assert_eq!(
        VoucherStandardDefinition::from_toml(&future_toml).unwrap_err(),
        VoucherCoreError::UnsupportedFutureFormat {
            component: "voucher_standard".to_string(),
            found: 2,
            max_supported: 1,
        }
    );

    let zero_toml = include_str!("../voucher_standards/minuto_v1/standard.toml").replacen(
        "schema_version = 1",
        "schema_version = 0",
        1,
    );
    assert!(matches!(
        VoucherStandardDefinition::from_toml(&zero_toml).unwrap_err(),
        VoucherCoreError::InvalidPayload(_)
    ));
}

#[test]
fn verify_voucher_hash_checks_integrity_and_schema_version() {
    let valid = Voucher::from_json_str(FROZEN_VOUCHER_V1_JSON).unwrap();
    verify_voucher_hash(&valid).expect("frozen v1 voucher must pass verify_voucher_hash");

    let mut tampered = valid.clone();
    tampered.voucher_id = "11111111111111111111111111111111111111111111".to_string();
    assert_eq!(
        verify_voucher_hash(&tampered).unwrap_err(),
        VoucherCoreError::Validation(ValidationError::InvalidVoucherHash)
    );

    let mut future_in_mem = valid;
    future_in_mem.schema_version = 2;
    assert_eq!(
        verify_voucher_hash(&future_in_mem).unwrap_err(),
        VoucherCoreError::UnsupportedFutureFormat {
            component: "voucher".to_string(),
            found: 2,
            max_supported: 1,
        }
    );
}

#[test]
fn voucher_signature_optional_statement_wire_roundtrip_and_omission() {
    let base = Voucher::from_json_str(FROZEN_VOUCHER_V1_JSON).unwrap();
    // Frozen vector without `statement` must omit `"statement"` when re-serialized
    let serialized = base.to_json_string().unwrap();
    assert!(!serialized.contains("\"statement\""));

    // Attached signature carrying `statement` round-trips cleanly and binds to signature_id
    let detached = human_money_core::models::signature::DetachedSignature::Signature(
        human_money_core::VoucherSignature {
            role: "approver".to_string(),
            statement: Some("  Registry #2026-42  ".to_string()),
            ..Default::default()
        },
    )
    .complete_and_sign(
        &ACTORS.bob.identity,
        None,
        &base.voucher_id,
        &base.transactions[0].t_id,
    )
    .expect("detached signature with valid statement must sign");

    let sig = detached.inner();
    assert_eq!(sig.statement.as_deref(), Some("Registry #2026-42"));

    let json = serde_json::to_string(&detached).unwrap();
    let decoded: human_money_core::models::signature::DetachedSignature =
        serde_json::from_str(&json).unwrap();
    decoded
        .validate(&base.transactions[0].t_id)
        .expect("round-tripped detached signature with statement must validate");
}
