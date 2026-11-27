// tests/validation/forward_compatibility.rs
// cargo test --test validation_tests
//!
//! Ensures that the library is robust against future changes
//! to data structures (forward compatibility).

use human_money_core::error::StandardDefinitionError;
use human_money_core::error::ValidationError;
use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;
use human_money_core::test_utils::{ACTORS, REGULAR_TEST_STANDARD};
use human_money_core::{
    NewVoucherData, ValueDefinition, Voucher, VoucherCoreError, validate_voucher_against_standard,
};
use serde_json::json;

/// Tests forward compatibility scenarios.
#[cfg(test)]
mod compatibility_scenarios {
    use super::*;

    /// Attack invariant: `Voucher::from_json_str` enforces strict `schema_version = 1`
    /// consensus (`deny_unknown_fields` on v1, `UnsupportedFutureFormat` on v2+).
    #[test]
    fn test_validate_voucher_with_unknown_fields_and_future_version_behaviour() {
        let identity = &ACTORS.issuer;
        let voucher_data = NewVoucherData {
            validity_duration: Some("P4Y".to_string()),
            nominal_value: ValueDefinition {
                amount: "1.00".to_string(),
                ..Default::default()
            },
            creator_profile: human_money_core::models::profile::PublicProfile {
                id: Some(identity.user_id.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let (freetaler_standard, standard_hash) =
            (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
        let valid_voucher = Voucher::create_with_key(
            voucher_data,
            freetaler_standard,
            standard_hash,
            &identity.signing_key,
        )
        .expect("voucher creation must succeed");

        validate_voucher_against_standard(&valid_voucher, freetaler_standard)
            .expect("baseline voucher must pass standard validation without bypass");

        // 1. Unknown field under schema_version == 1 must fail closed (prevent silent stripping).
        let mut voucher_v1_unknown: serde_json::Value = serde_json::to_value(&valid_voucher).unwrap();
        voucher_v1_unknown.as_object_mut().unwrap().insert(
            "new_root_field_from_v2".to_string(),
            json!("some future data"),
        );
        let err_v1_unknown = Voucher::from_json_str(&voucher_v1_unknown.to_string())
            .expect_err("unknown field under schema_version = 1 must be rejected");
        assert!(
            matches!(err_v1_unknown, VoucherCoreError::Json(ref msg) if msg.contains("unknown field")),
            "Expected Json unknown field error, got: {:?}",
            err_v1_unknown
        );

        // 2. schema_version == 2 (even with unknown future fields) must yield UnsupportedFutureFormat.
        let mut voucher_v2: serde_json::Value = serde_json::to_value(&valid_voucher).unwrap();
        voucher_v2
            .as_object_mut()
            .unwrap()
            .insert("schema_version".to_string(), json!(2));
        voucher_v2.as_object_mut().unwrap().insert(
            "future_consensus_rule".to_string(),
            json!({"enabled": true}),
        );
        let err_v2 = Voucher::from_json_str(&voucher_v2.to_string())
            .expect_err("schema_version = 2 voucher must yield UnsupportedFutureFormat");
        assert_eq!(
            err_v2,
            VoucherCoreError::UnsupportedFutureFormat {
                component: "voucher".to_string(),
                found: 2,
                max_supported: 1,
            }
        );

        // 3. schema_version == 0 must fail as InvalidPayload, not UnsupportedFutureFormat.
        let mut voucher_v0: serde_json::Value = serde_json::to_value(&valid_voucher).unwrap();
        voucher_v0
            .as_object_mut()
            .unwrap()
            .insert("schema_version".to_string(), json!(0));
        let err_v0 = Voucher::from_json_str(&voucher_v0.to_string())
            .expect_err("schema_version = 0 must be rejected");
        assert!(
            matches!(err_v0, VoucherCoreError::InvalidPayload(ref msg) if msg.contains("schema_version 0")),
            "Expected InvalidPayload for schema_version = 0, got: {:?}",
            err_v0
        );
    }

    /// Attack invariant: `validate_voucher_against_standard` must reject an unknown
    /// transaction `t_type` (`"merge"`) strictly with `TransactionTypeNotAllowed { t_type, allowed }`.
    #[test]
    fn test_validate_voucher_when_t_type_is_unknown_then_fails() {
        let identity = &ACTORS.issuer;
        let (freetaler_standard, standard_hash) =
            (&REGULAR_TEST_STANDARD.0, &REGULAR_TEST_STANDARD.1);
        let voucher = Voucher::create_with_key(
            NewVoucherData {
                creator_profile: human_money_core::models::profile::PublicProfile {
                    id: Some(identity.user_id.clone()),
                    ..Default::default()
                },
                validity_duration: Some("P4Y".to_string()),
                nominal_value: ValueDefinition {
                    amount: "1.00".to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
            freetaler_standard,
            standard_hash,
            &identity.signing_key,
        )
        .expect("voucher creation must succeed");

        validate_voucher_against_standard(&voucher, freetaler_standard)
            .expect("baseline voucher must pass standard validation without bypass");

        let mut voucher_as_value: serde_json::Value = serde_json::to_value(&voucher).unwrap();
        let transactions = voucher_as_value
            .get_mut("transactions")
            .unwrap()
            .as_array_mut()
            .unwrap();
        transactions[0]
            .as_object_mut()
            .unwrap()
            .insert("t_type".to_string(), json!("merge"));

        let manipulated_json = serde_json::to_string(&voucher_as_value).unwrap();
        let deserialized_voucher: Voucher = Voucher::from_json_str(&manipulated_json).unwrap();

        match validate_voucher_against_standard(&deserialized_voucher, freetaler_standard) {
            Err(VoucherCoreError::Validation(ValidationError::TransactionTypeNotAllowed {
                t_type,
                allowed,
            })) => {
                assert_eq!(t_type, "merge");
                assert!(!allowed.contains(&"merge".to_string()));
            }
            other => panic!(
                "Expected ValidationError::TransactionTypeNotAllowed for 'merge', got: {:?}",
                other
            ),
        }
    }

    /// Attack invariant: `VoucherStandardDefinition::from_toml` enforces signature
    /// verification on tampered definitions (`InvalidSignature`), rejects unknown fields
    /// under `schema_version = 1`, and surfaces `UnsupportedFutureFormat` for `schema_version = 2`.
    #[test]
    fn test_parse_standard_future_version_and_strict_schema_behaviour() {
        let valid_toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
        VoucherStandardDefinition::from_toml(&valid_toml)
            .expect("valid signed standard TOML baseline must pass verification");

        let (mut standard_struct, _) = REGULAR_TEST_STANDARD.clone();
        standard_struct
            .immutable
            .identity
            .name
            .push_str("modified-for-test");

        let toml_str_with_invalid_sig = toml::to_string(&standard_struct).unwrap();

        match VoucherStandardDefinition::from_toml(&toml_str_with_invalid_sig) {
            Err(VoucherCoreError::Standard(StandardDefinitionError::InvalidSignature)) => {}
            other => panic!(
                "Expected StandardDefinitionError::InvalidSignature for tampered standard, got: {:?}",
                other
            ),
        }

        // Unknown field under schema_version = 1 must fail closed.
        let mut toml_v1_unknown = valid_toml.clone();
        toml_v1_unknown.push_str("\n[future_unknown_section]\ninfo = 'some data'\n");
        let err_v1_unknown = VoucherStandardDefinition::from_toml(&toml_v1_unknown)
            .expect_err("unknown TOML section under schema_version = 1 must be rejected");
        assert!(
            matches!(err_v1_unknown, VoucherCoreError::Toml(ref msg) if msg.contains("unknown field")),
            "Expected Toml unknown field error, got: {:?}",
            err_v1_unknown
        );

        // schema_version = 2 + unknown future field must yield UnsupportedFutureFormat.
        let toml_v2 = valid_toml
            .replacen("schema_version = 1", "schema_version = 2", 1)
            + "\n[future_unknown_section]\ninfo = 'some data'\n";
        let err_v2 = VoucherStandardDefinition::from_toml(&toml_v2)
            .expect_err("schema_version = 2 standard must yield UnsupportedFutureFormat");
        assert_eq!(
            err_v2,
            VoucherCoreError::UnsupportedFutureFormat {
                component: "voucher_standard".to_string(),
                found: 2,
                max_supported: 1,
            }
        );
    }
}
