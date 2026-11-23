// tests/validation/standard_definition.rs
// cargo test --test validation_tests
//!
//! Contains all tests for verifying Voucher Standard definitions (TOML),
//! their correct integration into vouchers, and security hardening tests.

use ed25519_dalek::Signer;
use human_money_core::VoucherCoreError;
use human_money_core::error::{StandardDefinitionError, ValidationError};
use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;

use human_money_core::services::voucher_validation::validate_voucher_against_standard;
use human_money_core::services::{crypto, utils};
use human_money_core::test_utils::{
    ACTORS, FREETALER_STANDARD, MINUTO_STANDARD, TEST_ISSUER, add_voucher_to_wallet,
    generate_signed_standard_toml, setup_in_memory_wallet,
};

/// Tests parsing and cryptographic verification of standard files.
#[cfg(test)]
mod parsing_and_verification {
    use super::*;

    #[test]
    fn test_verify_standard_when_toml_is_valid_then_succeeds() {
        let valid_toml_str =
            generate_signed_standard_toml("voucher_standards/minuto_v1/standard.toml");
        let result = VoucherStandardDefinition::from_toml(&valid_toml_str);
        assert!(result.is_ok());
        let (_standard, hash) = result.unwrap();
        assert_eq!(hash, MINUTO_STANDARD.1);
    }

    #[test]
    fn test_verify_standard_when_content_is_tampered_then_fails() {
        let mut tampered_toml_str =
            generate_signed_standard_toml("voucher_standards/minuto_v1/standard.toml");
        tampered_toml_str =
            tampered_toml_str.replace("amount_decimal_places = 0", "amount_decimal_places = 8");
        let result = VoucherStandardDefinition::from_toml(&tampered_toml_str);
        assert!(matches!(
            result.unwrap_err(),
            VoucherCoreError::Standard(StandardDefinitionError::InvalidSignature)
        ));
    }

    #[test]
    fn test_verify_standard_when_signature_block_is_missing_then_fails() {
        let mut toml_without_signature =
            generate_signed_standard_toml("voucher_standards/minuto_v1/standard.toml");
        let signature_block_start = toml_without_signature.find("[signature]").unwrap();
        toml_without_signature.truncate(signature_block_start);
        let result = VoucherStandardDefinition::from_toml(&toml_without_signature);
        assert!(matches!(
            result.unwrap_err(),
            VoucherCoreError::Standard(StandardDefinitionError::MissingSignatureBlock)
        ));
    }

    #[test]
    fn test_verify_standard_when_signature_is_from_wrong_issuer_then_fails() {
        let mut standard = FREETALER_STANDARD.0.clone();
        standard.signature = None;
        let hash_to_sign = crypto::get_hash(utils::to_canonical_json(&standard).unwrap());
        let hacker_signature = ACTORS.hacker.signing_key.sign(hash_to_sign.as_bytes());

        standard.signature = Some(
            human_money_core::models::voucher_standard_definition::SignatureBlock {
                signature: bs58::encode(hacker_signature.to_bytes()).into_string(),
            },
        );

        let manipulated_toml = toml::to_string(&standard).unwrap();
        let result = VoucherStandardDefinition::from_toml(&manipulated_toml);
        assert!(matches!(
            result.unwrap_err(),
            VoucherCoreError::Standard(StandardDefinitionError::InvalidSignature)
        ));
    }

    #[test]
    fn test_verify_standard_when_issuer_id_is_malformed_then_fails() {
        let mut invalid_toml_str =
            generate_signed_standard_toml("voucher_standards/minuto_v1/standard.toml");
        invalid_toml_str =
            invalid_toml_str.replace(&TEST_ISSUER.user_id, "did:key:invalid-format-123");
        let result = VoucherStandardDefinition::from_toml(&invalid_toml_str);
        assert!(
            matches!(result, Err(VoucherCoreError::KeyOrId(ref msg)) if !msg.is_empty()),
            "malformed issuer_id must fail with KeyOrId error, got: {result:?}"
        );
    }

    #[test]
    fn test_fail_fast_validation_min_transfer_amount_valid() {
        let mut standard = FREETALER_STANDARD.0.clone();
        standard.immutable.features.amount_decimal_places = 2;
        standard.immutable.features.min_transfer_amount = Some("0.50".to_string());
        standard.signature = None;
        let hash_to_sign = crypto::get_hash(utils::to_canonical_json(&standard).unwrap());
        let sig = TEST_ISSUER.signing_key.sign(hash_to_sign.as_bytes());
        standard.signature = Some(
            human_money_core::models::voucher_standard_definition::SignatureBlock {
                signature: bs58::encode(sig.to_bytes()).into_string(),
            },
        );
        let toml_str = toml::to_string(&standard).unwrap();
        let result = VoucherStandardDefinition::from_toml(&toml_str);
        assert!(result.is_ok());
    }

    #[test]
    fn test_fail_fast_validation_min_transfer_amount_invalid_number() {
        let mut standard = FREETALER_STANDARD.0.clone();
        standard.immutable.features.min_transfer_amount = Some("abc".to_string());
        standard.signature = None;
        let hash_to_sign = crypto::get_hash(utils::to_canonical_json(&standard).unwrap());
        let sig = TEST_ISSUER.signing_key.sign(hash_to_sign.as_bytes());
        standard.signature = Some(
            human_money_core::models::voucher_standard_definition::SignatureBlock {
                signature: bs58::encode(sig.to_bytes()).into_string(),
            },
        );
        let toml_str = toml::to_string(&standard).unwrap();
        let result = VoucherStandardDefinition::from_toml(&toml_str);
        assert!(matches!(
            result.unwrap_err(),
            VoucherCoreError::Standard(StandardDefinitionError::InvalidMinTransferAmount(_))
        ));
    }

    #[test]
    fn test_fail_fast_validation_min_transfer_amount_zero_or_negative() {
        for invalid_amt in &["0", "0.00", "-1.00"] {
            let mut standard = FREETALER_STANDARD.0.clone();
            standard.immutable.features.min_transfer_amount = Some(invalid_amt.to_string());
            standard.signature = None;
            let hash_to_sign = crypto::get_hash(utils::to_canonical_json(&standard).unwrap());
            let sig = TEST_ISSUER.signing_key.sign(hash_to_sign.as_bytes());
            standard.signature = Some(
                human_money_core::models::voucher_standard_definition::SignatureBlock {
                    signature: bs58::encode(sig.to_bytes()).into_string(),
                },
            );
            let toml_str = toml::to_string(&standard).unwrap();
            let result = VoucherStandardDefinition::from_toml(&toml_str);
            assert!(matches!(
                result.unwrap_err(),
                VoucherCoreError::Standard(StandardDefinitionError::InvalidMinTransferAmount(_))
            ));
        }
    }

    #[test]
    fn test_fail_fast_validation_min_transfer_amount_scale_exceeds_decimal_places() {
        let mut standard = FREETALER_STANDARD.0.clone();
        standard.immutable.features.amount_decimal_places = 2;
        standard.immutable.features.min_transfer_amount = Some("0.001".to_string()); // scale 3 > 2
        standard.signature = None;
        let hash_to_sign = crypto::get_hash(utils::to_canonical_json(&standard).unwrap());
        let sig = TEST_ISSUER.signing_key.sign(hash_to_sign.as_bytes());
        standard.signature = Some(
            human_money_core::models::voucher_standard_definition::SignatureBlock {
                signature: bs58::encode(sig.to_bytes()).into_string(),
            },
        );
        let toml_str = toml::to_string(&standard).unwrap();
        let result = VoucherStandardDefinition::from_toml(&toml_str);
        assert!(matches!(
            result.unwrap_err(),
            VoucherCoreError::Standard(StandardDefinitionError::InvalidMinTransferAmount(_))
        ));
    }

    #[test]
    fn test_get_localized_text_when_direct_match_exists_then_returns_it() {
        let mut texts = std::collections::HashMap::new();
        texts.insert("de".to_string(), "Hallo".to_string());
        texts.insert("en".to_string(), "Hello".to_string());
        assert_eq!(
            VoucherStandardDefinition::get_localized_text(&texts, "de"),
            Some("Hallo")
        );
    }

    #[test]
    fn test_get_localized_text_when_no_match_then_falls_back_to_english() {
        let mut texts = std::collections::HashMap::new();
        texts.insert("de".to_string(), "Hallo".to_string());
        texts.insert("en".to_string(), "Hello".to_string());
        assert_eq!(
            VoucherStandardDefinition::get_localized_text(&texts, "fr"),
            Some("Hello")
        );
    }

    #[test]
    fn test_get_localized_text_when_no_english_then_falls_back_to_first() {
        let mut texts = std::collections::HashMap::new();
        texts.insert("de".to_string(), "Hallo".to_string());
        texts.insert("es".to_string(), "Hola".to_string());
        assert_eq!(
            VoucherStandardDefinition::get_localized_text(&texts, "fr"),
            Some("Hallo")
        );
    }

    #[test]
    fn test_fail_fast_validation_amount_decimal_places_exceeds_18() {
        let mut standard = FREETALER_STANDARD.0.clone();
        standard.immutable.features.amount_decimal_places = 19;
        standard.signature = None;
        let hash_to_sign = crypto::get_hash(utils::to_canonical_json(&standard).unwrap());
        let sig = TEST_ISSUER.signing_key.sign(hash_to_sign.as_bytes());
        standard.signature = Some(
            human_money_core::models::voucher_standard_definition::SignatureBlock {
                signature: bs58::encode(sig.to_bytes()).into_string(),
            },
        );
        let toml_str = toml::to_string(&standard).unwrap();
        let result = VoucherStandardDefinition::from_toml(&toml_str);
        assert!(matches!(
            result.unwrap_err(),
            VoucherCoreError::Standard(StandardDefinitionError::InvalidFormat(_))
        ));
    }

    #[test]
    fn test_fail_fast_validation_standard_uuid_contains_colons() {
        let mut standard = FREETALER_STANDARD.0.clone();
        standard.immutable.identity.uuid = "custom::standard::uuid".to_string();
        standard.signature = None;
        let hash_to_sign = crypto::get_hash(utils::to_canonical_json(&standard).unwrap());
        let sig = TEST_ISSUER.signing_key.sign(hash_to_sign.as_bytes());
        standard.signature = Some(
            human_money_core::models::voucher_standard_definition::SignatureBlock {
                signature: bs58::encode(sig.to_bytes()).into_string(),
            },
        );
        let toml_str = toml::to_string(&standard).unwrap();
        let result = VoucherStandardDefinition::from_toml(&toml_str);
        assert!(matches!(
            result.unwrap_err(),
            VoucherCoreError::Standard(StandardDefinitionError::InvalidFormat(_))
        ));
    }

    #[test]
    fn test_logic_hash_behavior_when_immutable_or_mutable_changed() {
        let (base_standard, original_hash) = MINUTO_STANDARD.clone();

        // 1. Change an immutable field
        let (_immutable_changed_standard, new_hash_immutable) =
            human_money_core::test_utils::create_custom_standard(&base_standard, |s| {
                s.immutable.features.amount_decimal_places = 2; // Change from 0 to 2
            });
        assert_ne!(
            original_hash, new_hash_immutable,
            "Logic hash must change when immutable field changes"
        );

        // 2. Change a mutable field
        let (_mutable_changed_standard, new_hash_mutable) =
            human_money_core::test_utils::create_custom_standard(&base_standard, |s| {
                s.mutable.metadata.issuer_name = "Modified Issuer Name".to_string();
            });
        assert_eq!(
            original_hash, new_hash_mutable,
            "Logic hash must NOT change when mutable field changes"
        );
    }
}

/// Tests correct interaction between a voucher and its standard.
#[cfg(test)]
mod integration_with_voucher {
    use super::*;

    #[test]
    fn test_create_voucher_when_lang_preference_is_set_then_uses_correct_localized_text() {
        let desc_de = VoucherStandardDefinition::get_localized_text(
            &MINUTO_STANDARD.0.mutable.i18n.descriptions,
            "de",
        )
        .unwrap_or("");
        let desc_fr = VoucherStandardDefinition::get_localized_text(
            &MINUTO_STANDARD.0.mutable.i18n.descriptions,
            "fr",
        )
        .unwrap_or("");

        assert!(desc_de.contains("Minuten qualitativer Leistung"));
        assert!(desc_fr.contains("minutes of quality performance"));
    }

    #[test]
    fn test_create_transaction_when_standard_is_wrong_then_fails() {
        let identity = &ACTORS.alice;
        let mut wallet = setup_in_memory_wallet(identity);
        add_voucher_to_wallet(
            &mut wallet,
            identity,
            "5",
            &human_money_core::test_utils::FREETALER_STANDARD.0,
            false,
        )
        .unwrap();
        let instance = wallet
            .voucher_store
            .vouchers
            .values()
            .next()
            .unwrap()
            .clone();
        let silver_voucher = instance.voucher;

        let result = human_money_core::models::voucher::Transaction::create(
            &silver_voucher,
            &MINUTO_STANDARD.0,
            &identity.user_id,
            &identity.signing_key,
            &identity.signing_key, // Init->Tx1
            &ACTORS.bob.user_id,
            "1",
            None,
        );
        match result {
            Err(VoucherCoreError::Validation(ValidationError::StandardUuidMismatch {
                expected,
                found,
            })) => {
                assert_eq!(expected, MINUTO_STANDARD.0.immutable.identity.uuid);
                assert_eq!(found, FREETALER_STANDARD.0.immutable.identity.uuid);
            }
            other => panic!("Expected StandardUuidMismatch, got: {other:?}"),
        }
    }
}

/// Tests robustness against tampered or invalid standard definitions.
#[cfg(test)]
mod security_hardening {
    use super::*;
    use human_money_core::NewVoucherData;
    use human_money_core::models::voucher::ValueDefinition;

    #[test]
    fn test_verify_standard_when_signature_string_is_invalid_base58_then_fails() {
        let mut toml_str =
            generate_signed_standard_toml("voucher_standards/minuto_v1/standard.toml");
        let original_sig_line = format!(
            "signature = \"{}\"",
            MINUTO_STANDARD
                .0
                .signature
                .as_ref()
                .unwrap()
                .signature
                .clone()
        );
        let placeholder_sig_line = "signature = \"This-is-an-invalid-placeholder-signature\"";
        toml_str = toml_str.replace(&original_sig_line, placeholder_sig_line);
        let result = VoucherStandardDefinition::from_toml(&toml_str);
        assert!(matches!(
            result.unwrap_err(),
            VoucherCoreError::Standard(StandardDefinitionError::SignatureDecode(_))
        ));
    }

    #[test]
    fn test_verify_standard_when_signature_string_is_empty_then_fails() {
        let mut toml_str =
            generate_signed_standard_toml("voucher_standards/minuto_v1/standard.toml");
        let original_sig_line = format!(
            "signature = \"{}\"",
            MINUTO_STANDARD
                .0
                .signature
                .as_ref()
                .unwrap()
                .signature
                .clone()
        );
        toml_str = toml_str.replace(&original_sig_line, "signature = \"\"");
        let result = VoucherStandardDefinition::from_toml(&toml_str);
        assert!(matches!(
            result.unwrap_err(),
            VoucherCoreError::Standard(StandardDefinitionError::SignatureDecode(_))
        ));
    }

    #[test]
    fn test_parse_standard_when_field_types_are_mismatched_then_fails() {
        let raw_toml_str = include_str!("../../voucher_standards/minuto_v1/standard.toml");
        let manipulated_toml = raw_toml_str
            .replace(
                &format!("uuid = \"{}\"", MINUTO_STANDARD.0.immutable.identity.uuid),
                "uuid = 12345",
            )
            .replace(
                "amount_decimal_places = 0",
                "amount_decimal_places = \"zero\"",
            );
        let result = VoucherStandardDefinition::from_toml(&manipulated_toml);
        assert!(matches!(result.unwrap_err(), VoucherCoreError::Toml(_)));
    }

    #[test]
    fn test_create_voucher_when_standard_template_is_incomplete_then_fails() {
        let (incomplete_standard, hash) =
            human_money_core::test_utils::create_custom_standard(&MINUTO_STANDARD.0, |s| {
                s.immutable.blueprint.unit = "".to_string();
            });
        let new_voucher_data = NewVoucherData {
            creator_profile: human_money_core::models::profile::PublicProfile {
                id: Some(ACTORS.alice.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "50".to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let result = human_money_core::models::voucher::Voucher::create_with_key(
            new_voucher_data,
            &incomplete_standard,
            &hash,
            &ACTORS.alice.signing_key,
        );
        assert!(matches!(
            result.unwrap_err(),
            VoucherCoreError::InvalidTemplateValue(_)
        ));
    }
}

/// Tests enforcement of specific parameter constraints.
#[cfg(test)]
mod specific_parameter_constraints {
    use super::*;
    use human_money_core::NewVoucherData;
    use human_money_core::models::voucher::ValueDefinition;

    #[test]
    fn test_validity_duration_range_enforcement() {
        // 1. Create a standard with validity_duration_range: 1 year to 3 years
        let (standard, hash) =
            human_money_core::test_utils::create_custom_standard(&FREETALER_STANDARD.0, |s| {
                s.immutable.issuance.validity_duration_range =
                    vec!["P1Y".to_string(), "P3Y".to_string()];
            });

        let creator = &ACTORS.alice.identity;

        // 2. Attempt to create a voucher with 4 years (invalid)
        let data_invalid = NewVoucherData {
            creator_profile: human_money_core::models::profile::PublicProfile {
                id: Some(creator.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P4Y".to_string()),
            ..Default::default()
        };
        let result_invalid = human_money_core::models::voucher::Voucher::create_with_key(
            data_invalid,
            &standard,
            &hash,
            &creator.signing_key,
        );
        assert!(
            matches!(
                result_invalid,
                Err(VoucherCoreError::InvalidValidityDuration(ref msg))
                    if msg.contains("exceeds the maximum allowed standard validity")
            ),
            "Voucher with 4 years should be rejected (max 3 allowed), got: {result_invalid:?}"
        );

        // 3. Attempt to create a voucher with 2 years (valid)
        let data_valid = NewVoucherData {
            creator_profile: human_money_core::models::profile::PublicProfile {
                id: Some(creator.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".to_string()),
            ..Default::default()
        };
        let result_valid = human_money_core::models::voucher::Voucher::create_with_key(
            data_valid,
            &standard,
            &hash,
            &creator.signing_key,
        );
        assert!(
            result_valid.is_ok(),
            "Voucher with 2 years should be accepted"
        );
    }

    #[test]
    fn test_validity_duration_range_min_enforcement() {
        // 1. Standard with validity_duration_range: 3 years to 5 years, issuance_minimum_validity_duration: 1 year
        let (standard, hash) =
            human_money_core::test_utils::create_custom_standard(&FREETALER_STANDARD.0, |s| {
                s.immutable.issuance.validity_duration_range =
                    vec!["P3Y".to_string(), "P5Y".to_string()];
                s.immutable.issuance.issuance_minimum_validity_duration = "P1Y".to_string();
            });

        let creator = &ACTORS.alice.identity;

        // 2. Attempt to create a voucher with 2 years (invalid, as < P3Y)
        let data_invalid = NewVoucherData {
            creator_profile: human_money_core::models::profile::PublicProfile {
                id: Some(creator.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P2Y".to_string()),
            ..Default::default()
        };
        let result_invalid = human_money_core::models::voucher::Voucher::create_with_key(
            data_invalid,
            &standard,
            &hash,
            &creator.signing_key,
        );
        assert!(
            matches!(
                result_invalid,
                Err(VoucherCoreError::InvalidValidityDuration(ref msg))
                    if msg.contains("less than the minimum allowed standard validity range")
            ),
            "Voucher with 2 years should be rejected when min range is 3 years, got: {result_invalid:?}"
        );

        // 3. Attempt to create a voucher with 4 years (valid)
        let data_valid = NewVoucherData {
            creator_profile: human_money_core::models::profile::PublicProfile {
                id: Some(creator.user_id.clone()),
                ..Default::default()
            },
            nominal_value: ValueDefinition {
                amount: "100".to_string(),
                ..Default::default()
            },
            validity_duration: Some("P4Y".to_string()),
            ..Default::default()
        };
        let result_valid = human_money_core::models::voucher::Voucher::create_with_key(
            data_valid,
            &standard,
            &hash,
            &creator.signing_key,
        );
        assert!(
            result_valid.is_ok(),
            "Voucher with 4 years should be accepted"
        );

        // 4. Test direct standard validation with manipulated validity (2 years)
        let mut voucher = result_valid.unwrap();
        let creation_dt = chrono::DateTime::parse_from_rfc3339(&voucher.creation_date)
            .unwrap()
            .with_timezone(&chrono::Utc);
        let two_years_later =
            human_money_core::services::utils::add_iso8601_duration(creation_dt, "P2Y").unwrap();
        voucher.valid_until = two_years_later.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

        // Re-hash the voucher
        let mut voucher_to_hash = voucher.clone();
        voucher_to_hash.voucher_id = "".to_string();
        voucher_to_hash.transactions.clear();
        voucher_to_hash.signatures.clear();
        voucher.voucher_id = human_money_core::services::crypto::get_hash(
            human_money_core::services::utils::to_canonical_json(&voucher_to_hash).unwrap(),
        );

        let val_result = validate_voucher_against_standard(&voucher, &standard);
        match val_result {
            Err(human_money_core::error::VoucherCoreError::Validation(
                human_money_core::error::ValidationError::ValidityDurationTooShort,
            )) => {}
            other => panic!("Expected ValidityDurationTooShort, got {:?}", other),
        }
    }

    #[test]
    fn test_nominal_value_unit_mismatch_rejected() {
        let standard = &FREETALER_STANDARD.0;
        let identity = &ACTORS.alice;
        let mut wallet = setup_in_memory_wallet(identity);
        add_voucher_to_wallet(&mut wallet, identity, "100", standard, false).unwrap();

        let mut voucher = wallet
            .voucher_store
            .vouchers
            .values()
            .next()
            .unwrap()
            .voucher
            .clone();
        assert_eq!(
            voucher.nominal_value.unit,
            standard.immutable.blueprint.unit
        );

        // Manipulate voucher unit
        voucher.nominal_value.unit = "Gramm Gold".to_string();

        // Re-hash the voucher so verify_voucher_hash doesn't fail
        let mut voucher_to_hash = voucher.clone();
        voucher_to_hash.voucher_id = "".to_string();
        voucher_to_hash.transactions.clear();
        voucher_to_hash.signatures.clear();
        voucher.voucher_id = human_money_core::services::crypto::get_hash(
            human_money_core::services::utils::to_canonical_json(&voucher_to_hash).unwrap(),
        );

        let result = validate_voucher_against_standard(&voucher, standard);
        match result {
            Err(human_money_core::error::VoucherCoreError::Validation(
                human_money_core::error::ValidationError::NominalUnitMismatch { expected, found },
            )) => {
                assert_eq!(expected, standard.immutable.blueprint.unit);
                assert_eq!(found, "Gramm Gold");
            }
            other => panic!("Expected NominalUnitMismatch, got {:?}", other),
        }
    }

    #[test]
    fn test_allowed_signature_roles_enforcement() {
        // 1. Create a standard that only allows the "Official Approver" role
        let (standard, _hash) =
            human_money_core::test_utils::create_custom_standard(&FREETALER_STANDARD.0, |s| {
                s.immutable.issuance.allowed_signature_roles =
                    vec!["Official Approver".to_string()];
            });

        let identity = &ACTORS.alice;
        let mut wallet = setup_in_memory_wallet(identity);
        add_voucher_to_wallet(&mut wallet, identity, "100", &standard, false).unwrap();

        let mut voucher = wallet
            .voucher_store
            .vouchers
            .values()
            .next()
            .unwrap()
            .voucher
            .clone();

        // 2. Add a signature with role "Hacker"
        use human_money_core::models::voucher::VoucherSignature;
        voucher.signatures.push(VoucherSignature {
            role: "Hacker".to_string(),
            signer_id: ACTORS.hacker.user_id.clone(),
            ..Default::default()
        });

        // 3. Validation against standard must fail
        let result = validate_voucher_against_standard(&voucher, &standard);
        assert!(
            matches!(
                result,
                Err(VoucherCoreError::Validation(ValidationError::BusinessRuleViolated(ref msg)))
                    if msg.contains("is not an allowed signature role")
            ),
            "Signature with role 'Hacker' should be rejected with BusinessRuleViolated, got: {result:?}"
        );
    }

    #[test]
    fn test_invalid_enum_parsing() {
        let base_toml = toml::to_string(&FREETALER_STANDARD.0).unwrap();

        // 1. Test invalid primary_redemption_type
        let toml_str_1 = base_toml.replace(
            "primary_redemption_type = \"goods_or_services\"",
            "primary_redemption_type = \"magic\"",
        );
        assert_ne!(toml_str_1, base_toml, "replacement for primary_redemption_type must apply");
        let result_1 = VoucherStandardDefinition::from_toml(&toml_str_1);
        assert!(
            matches!(result_1, Err(VoucherCoreError::Toml(ref e)) if e.to_string().contains("unknown variant") && e.to_string().contains("magic")),
            "Invalid primary_redemption_type 'magic' should fail TOML enum parsing, got: {result_1:?}"
        );

        // 2. Test invalid collateral_type
        let toml_str_2 = base_toml.replace(
            "collateral_type = \"personal_guarantee\"",
            "collateral_type = \"gold_bars\"",
        );
        assert_ne!(toml_str_2, base_toml, "replacement for collateral_type must apply");
        let result_2 = VoucherStandardDefinition::from_toml(&toml_str_2);
        assert!(
            matches!(result_2, Err(VoucherCoreError::Toml(ref e)) if e.to_string().contains("unknown variant") && e.to_string().contains("gold_bars")),
            "Invalid collateral_type 'gold_bars' should fail TOML enum parsing, got: {result_2:?}"
        );

        // 3. Test invalid privacy_mode
        let toml_str_3 = base_toml.replace(
            "privacy_mode = \"flexible\"",
            "privacy_mode = \"super_secret\"",
        );
        assert_ne!(toml_str_3, base_toml, "replacement for privacy_mode must apply");
        let result_3 = VoucherStandardDefinition::from_toml(&toml_str_3);
        assert!(
            matches!(result_3, Err(VoucherCoreError::Toml(ref e)) if e.to_string().contains("unknown variant") && e.to_string().contains("super_secret")),
            "Invalid privacy_mode 'super_secret' should fail TOML enum parsing, got: {result_3:?}"
        );
    }
}
