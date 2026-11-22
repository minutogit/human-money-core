#![no_main]

use chrono::DateTime;
use human_money_core::models::signature::DetachedSignature;
use human_money_core::models::voucher::Voucher;
use human_money_core::models::voucher_standard_definition::{
    PrivacyMode, VoucherStandardDefinition,
};
use human_money_core::services::crypto::{self, ValidatedUserId};
use human_money_core::services::dynamic_policy_engine::DynamicPolicyEngine;
use human_money_core::services::mnemonic::{MnemonicLanguage, MnemonicProcessor};
use human_money_core::services::utils::{add_iso8601_duration, round_up_date};
use human_money_core::services::voucher_validation;
use human_money_core::test_utils::{ACTORS, FREETALER_STANDARD};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;

    // Raw entropy fuzzing for MnemonicProcessor
    let _ = MnemonicProcessor::from_entropy(data, MnemonicLanguage::English);
    let _ = MnemonicProcessor::from_entropy(data, MnemonicLanguage::German);

    // 1. Fuzz Voucher JSON Parsing & Validation (binary & UTF-8)
    if let Ok(json_str) = std::str::from_utf8(data) {
        let _ = ValidatedUserId::parse_exact(json_str);
        let _ = MnemonicProcessor::validate(json_str, MnemonicLanguage::English);
        let _ = MnemonicProcessor::validate(json_str, MnemonicLanguage::German);
        let _ = MnemonicProcessor::to_entropy(json_str, MnemonicLanguage::English);
        let _ = MnemonicProcessor::to_entropy(json_str, MnemonicLanguage::German);
        let _ = crypto::decrypt_recipient_payload(json_str, &alice.signing_key, &alice.user_id);

        if let Ok(detached) = serde_json::from_str::<DetachedSignature>(json_str) {
            let _ = detached.validate("dummy_init_t_id");
        }

        if let Ok(voucher) = Voucher::from_json_str(json_str) {
            let _ = voucher.hop_depth();
            let _ = voucher.is_expired(None);
            let _ = voucher.spendable_balance_for_user(&alice.user_id, &FREETALER_STANDARD.0, None);
            let _ = voucher.validate_issuance_firewall(
                &FREETALER_STANDARD.0,
                &FREETALER_STANDARD.1,
                &alice.user_id,
            );
            let _ = voucher_validation::validate_voucher_against_standard(
                &voucher,
                &FREETALER_STANDARD.0,
            );
            let _ = voucher_validation::verify_transactions(&voucher, &FREETALER_STANDARD.0);
            let _ = voucher_validation::verify_signatures(
                &voucher,
                &FREETALER_STANDARD.0,
            );
            let _ = voucher_validation::validate_privacy_mode(
                &voucher,
                &PrivacyMode::Stealth,
            );
            let _ = voucher_validation::validate_privacy_mode(
                &voucher,
                &PrivacyMode::Public,
            );
        }

        // 2. Fuzz Voucher Standard TOML Parsing & Draft Invariants
        if let Ok((standard, _hash)) = VoucherStandardDefinition::from_toml(json_str) {
            let _ = standard.compute_logic_hash();
            let _ = standard.verify_signature();
            let _ = standard.validate_invariants();
            let _ = standard.validate_draft_invariants();
        }

        let pinned_issuer = &alice.user_id;
        let _ = VoucherStandardDefinition::from_toml_with_issuer_pin(json_str, Some(pinned_issuer));

        // 3. Fuzz DynamicPolicyEngine CEL Syntax & Rule Evaluation
        let _ = DynamicPolicyEngine::validate_cel_syntax(json_str);
        if let Ok(state_val) = serde_json::to_value(&bob.user_id) {
            let _ = DynamicPolicyEngine::evaluate_rule(json_str, &state_val);
        }

        // 4. Fuzz DateTime & ISO8601 Duration Parser
        if let Ok(dt) = DateTime::parse_from_rfc3339(json_str) {
            let dt_utc = dt.with_timezone(&chrono::Utc);
            let _ = add_iso8601_duration(dt_utc, "P1Y");
            let _ = add_iso8601_duration(dt_utc, json_str);
            let _ = round_up_date(dt_utc, "end_of_year");
            let _ = round_up_date(dt_utc, json_str);
        }
    }

    // Direct slice fallback for Voucher serde
    if let Ok(voucher) = serde_json::from_slice::<Voucher>(data) {
        let _ = voucher.hop_depth();
        let _ = voucher.is_expired(None);
    }
});
