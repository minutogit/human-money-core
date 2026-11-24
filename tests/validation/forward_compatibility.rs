// tests/validation/forward_compatibility.rs
// cargo test --test validation_tests
//!
//! Ensures that the library is robust against future changes
//! to data structures (forward compatibility).

use human_money_core::error::StandardDefinitionError;
use human_money_core::error::ValidationError;
use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;
use human_money_core::test_utils::{ACTORS, FREETALER_STANDARD, generate_signed_standard_toml};
use human_money_core::{
    NewVoucherData, ValueDefinition, Voucher, VoucherCoreError, validate_voucher_against_standard,
};
use serde_json::json;

/// Tests forward compatibility scenarios.
#[cfg(test)]
mod compatibility_scenarios {
    use super::*;

    /// Attack invariant: `Voucher::from_json_str` and `validate_voucher_against_standard`
    /// ignore unknown future JSON fields on both voucher root and transaction rows
    /// while preserving full cryptographic validity (no signature bypass).
    #[test]
    fn test_validate_voucher_with_unknown_fields_in_json_then_succeeds() {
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
        let (freetaler_standard, standard_hash) = (&FREETALER_STANDARD.0, &FREETALER_STANDARD.1);
        let valid_voucher = Voucher::create_with_key(
            voucher_data,
            freetaler_standard,
            standard_hash,
            &identity.signing_key,
        )
        .expect("voucher creation must succeed");

        validate_voucher_against_standard(&valid_voucher, freetaler_standard)
            .expect("baseline voucher must pass standard validation without bypass");

        let mut voucher_as_value: serde_json::Value = serde_json::to_value(&valid_voucher).unwrap();
        voucher_as_value.as_object_mut().unwrap().insert(
            "new_root_field_from_v2".to_string(),
            json!("some future data"),
        );
        voucher_as_value.get_mut("transactions").unwrap()[0]
            .as_object_mut()
            .unwrap()
            .insert(
                "transaction_memo".to_string(),
                json!("a memo for the init transaction"),
            );
        let json_with_extra_fields = serde_json::to_string(&voucher_as_value).unwrap();

        let deserialized_voucher: Voucher =
            Voucher::from_json_str(&json_with_extra_fields).unwrap();
        assert_eq!(valid_voucher, deserialized_voucher);

        validate_voucher_against_standard(&deserialized_voucher, freetaler_standard)
            .expect("voucher deserialized with unknown future JSON fields must still validate");
    }

    /// Attack invariant: `validate_voucher_against_standard` must reject an unknown
    /// transaction `t_type` (`"merge"`) strictly with `TransactionTypeNotAllowed { t_type, allowed }`.
    #[test]
    fn test_validate_voucher_when_t_type_is_unknown_then_fails() {
        let identity = &ACTORS.issuer;
        let (freetaler_standard, standard_hash) = (&FREETALER_STANDARD.0, &FREETALER_STANDARD.1);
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
    /// verification on tampered definitions (`InvalidSignature`), while raw `toml::from_str`
    /// tolerates unknown future TOML sections without requiring any signature bypass.
    #[test]
    fn test_parse_standard_with_unknown_fields_in_toml_then_succeeds() {
        let valid_toml =
            generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
        VoucherStandardDefinition::from_toml(&valid_toml)
            .expect("valid signed standard TOML baseline must pass verification");

        let (mut standard_struct, _) = FREETALER_STANDARD.clone();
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

        let mut toml_with_unknown_fields = toml_str_with_invalid_sig;
        toml_with_unknown_fields.push_str("\n[metadata.new_future_field]\ninfo = 'some data'\n");
        let parsed: VoucherStandardDefinition = toml::from_str(&toml_with_unknown_fields)
            .expect("raw TOML parsing must accept unknown future metadata fields");
        assert_eq!(
            parsed.immutable.identity.uuid,
            standard_struct.immutable.identity.uuid
        );
    }
}
