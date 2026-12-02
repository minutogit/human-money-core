use crate::error::{ValidationError, VoucherCoreError};
use crate::models::profile::PublicProfile;
use crate::models::voucher::{Voucher, VoucherSignature};
use crate::models::voucher_standard_definition::VoucherStandardDefinition;
use crate::services::crypto::{ValidatedUserId, verify_ed25519};
use ed25519_dalek::{Signature, VerifyingKey as EdPublicKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Validates that per-voucher `required_signatures` only references roles permitted by the standard,
/// uses strictly positive counts (`>= 1`), and has an overflow-safe sum within `max_sigs`.
pub fn validate_required_signatures_policy(
    required_signatures: &BTreeMap<String, u32>,
    standard: &VoucherStandardDefinition,
) -> Result<(), VoucherCoreError> {
    if required_signatures.is_empty() {
        return Ok(());
    }

    let allowed_roles = &standard.immutable.issuance.allowed_signature_roles;
    let max_sigs = standard
        .immutable
        .issuance
        .additional_signatures_range
        .get(1)
        .copied()
        .unwrap_or(0);

    let mut total_required: u32 = 0;
    for (role, &count) in required_signatures {
        if count == 0 {
            return Err(ValidationError::InvalidRequiredSignatures(format!(
                "Required signature count for role '{}' must be >= 1.",
                role
            ))
            .into());
        }
        if !allowed_roles.contains(role) {
            return Err(ValidationError::InvalidRequiredSignatures(format!(
                "Role '{}' is not permitted by the standard's allowed_signature_roles.",
                role
            ))
            .into());
        }
        total_required = total_required.checked_add(count).ok_or_else(|| {
            ValidationError::InvalidRequiredSignatures(
                "Sum of required_signatures overflows u32.".to_string(),
            )
        })?;
    }

    if total_required > max_sigs {
        return Err(ValidationError::InvalidRequiredSignatures(format!(
            "Total required_signatures ({}) exceeds standard maximum ({}).",
            total_required, max_sigs
        ))
        .into());
    }

    Ok(())
}

/// Validates structural, cryptographic, and attribution invariants of a single attached
/// [`VoucherSignature`] against `voucher`, returning `(parsed_signer_pk, is_creator)`.
fn validate_attached_signature_entry(
    signature_obj: &VoucherSignature,
    voucher: &Voucher,
    init_t_id: &str,
    init_tx_hash: &str,
    seen_signers: &mut HashSet<[u8; 32]>,
) -> Result<(EdPublicKey, bool), VoucherCoreError> {
    let is_creator = signature_obj.role == "creator";

    // SECURITY: Strict canonical identity firewall. Only user IDs that satisfy
    // the exact canonical grammar without whitespace obfuscation may enter
    // signed containers.
    let parsed_signer =
        ValidatedUserId::parse_exact(&signature_obj.signer_id).map_err(|e| {
            ValidationError::InvalidCreatorId(format!(
                "Signer ID '{}' violates the canonical identity grammar: {}",
                signature_obj.signer_id, e
            ))
        })?;
    let pk = *parsed_signer.public_key();

    // SECURITY: Creator attribution binding (HMC-SEC-02-04). A signature
    // claiming the "creator" role must resolve to the exact public key
    // named by `voucher.creator_profile.id`.
    if is_creator {
        let creator_id = voucher.creator_profile.id.as_deref().ok_or_else(|| {
            ValidationError::BusinessRuleViolated(
                "Creator-role signature present but the creator profile has no id.".to_string(),
            )
        })?;
        let creator_parsed = ValidatedUserId::parse_exact(creator_id)
            .map_err(|e| ValidationError::InvalidCreatorId(e.to_string()))?;
        if pk.to_bytes() != creator_parsed.public_key().to_bytes() {
            return Err(ValidationError::BusinessRuleViolated(format!(
                "Creator-role signer '{}' does not match the attributed creator '{}'.",
                signature_obj.signer_id, creator_id
            ))
            .into());
        }
    }

    if !seen_signers.insert(pk.to_bytes()) {
        return Err(ValidationError::DuplicateIdentityDetected {
            signer_id: signature_obj.signer_id.clone(),
        }
        .into());
    }

    // SECURITY (AUDIT-W4-INT-502): instant-based comparison, mirroring
    // the chain-level time-ordering hardening (offset confusion).
    if super::chain::parse_rfc3339_instant(
        &signature_obj.signature_time,
        "Signature",
        &signature_obj.signature_id,
    )? < super::chain::parse_rfc3339_instant(
        &voucher.creation_date,
        "Signature",
        &signature_obj.signature_id,
    )? {
        return Err(ValidationError::InvalidTimeOrder {
            entity: "Signature".to_string(),
            id: signature_obj.signature_id.clone(),
            time1: voucher.creation_date.clone(),
            time2: signature_obj.signature_time.clone(),
        }
        .into());
    }

    let bound_hash = if is_creator { init_tx_hash } else { init_t_id };

    if let Some(ref details) = signature_obj.details {
        details.validate_geo()?;
    }
    crate::models::signature::validate_attached_signature_statement(
        signature_obj.statement.as_deref(),
    )?;

    is_signature_valid(signature_obj, &pk, &voucher.voucher_id, bound_hash)?;

    Ok((pk, is_creator))
}

/// Verifies cryptographic draft integrity of a voucher in a signing request or detached
/// signature response without requiring `min_sigs` or open custom CEL rules to be satisfied yet.
pub(crate) fn verify_signing_request_voucher_integrity(
    voucher: &Voucher,
) -> Result<(), VoucherCoreError> {
    if voucher.transactions.is_empty() {
        return Err(ValidationError::VoucherHasNoTransactions.into());
    }
    super::identity::verify_voucher_hash(voucher)?;
    super::identity::verify_anti_spoofing(voucher)?;
    voucher.creator_profile.validate_geo()?;

    let creation_dt = super::chain::parse_rfc3339_instant(
        &voucher.creation_date,
        "Voucher",
        &voucher.voucher_id,
    )?;
    let valid_until_dt = super::chain::parse_rfc3339_instant(
        &voucher.valid_until,
        "Voucher",
        &voucher.voucher_id,
    )?;
    if valid_until_dt <= creation_dt {
        return Err(ValidationError::InvalidDateLogic {
            creation: voucher.creation_date.clone(),
            valid_until: voucher.valid_until.clone(),
        }
        .into());
    }

    if voucher.transactions.len() != 1 {
        return Err(VoucherCoreError::VoucherAlreadyInCirculation);
    }

    let init_tx = &voucher.transactions[0];
    let l2_vid = crate::services::l2_gateway::extract_layer2_voucher_id(voucher)?;
    super::chain::verify_transaction_basics(init_tx, voucher, true)?;
    super::chain::verify_transaction_integrity_and_signature(init_tx, &l2_vid)?;
    super::chain::verify_transaction_output_anchors(init_tx)?;

    let init_tx_hash =
        crate::services::crypto::get_hash(crate::services::utils::to_canonical_json(init_tx)?);
    let mut seen_signers: HashSet<[u8; 32]> = HashSet::new();
    let mut creator_sig_count: usize = 0;

    let creator_id = voucher.creator_profile.id.as_deref().ok_or_else(|| {
        ValidationError::InvalidCreatorId(
            "Voucher in signing request is missing creator_profile.id.".to_string(),
        )
    })?;
    let _ = ValidatedUserId::parse_exact(creator_id)
        .map_err(|e| ValidationError::InvalidCreatorId(e.to_string()))?;

    for signature_obj in &voucher.signatures {
        let (_pk, is_creator) = validate_attached_signature_entry(
            signature_obj,
            voucher,
            &init_tx.t_id,
            &init_tx_hash,
            &mut seen_signers,
        )?;
        if is_creator {
            creator_sig_count += 1;
        }
    }

    if creator_sig_count != 1 {
        return Err(ValidationError::InvalidCreatorSignature {
            creator_id: creator_id.to_string(),
            data_hash: init_tx_hash,
        }
        .into());
    }

    Ok(())
}

/// Validates signature policy, per-signature roles/syntax/crypto/deduplication, creator
/// signature presence, and upper signature bounds, without yet enforcing minimum counts.
pub fn verify_attached_signatures_and_bounds<'a>(
    voucher: &'a Voucher,
    standard: &VoucherStandardDefinition,
) -> Result<(u32, HashMap<&'a str, usize>), VoucherCoreError> {
    validate_required_signatures_policy(&voucher.required_signatures, standard)?;

    let mut seen_signers: HashSet<[u8; 32]> = HashSet::new();

    let init_tx = voucher.transactions.first().ok_or_else(|| {
        VoucherCoreError::Validation(ValidationError::VoucherMustHaveInitTransaction)
    })?;
    let init_t_id = &init_tx.t_id;
    let init_tx_hash =
        crate::services::crypto::get_hash(crate::services::utils::to_canonical_json(init_tx)?);

    let allowed_roles = standard
        .immutable
        .issuance
        .allowed_signature_roles
        .as_slice();
    let min_sigs = standard
        .immutable
        .issuance
        .additional_signatures_range
        .first()
        .copied()
        .unwrap_or(0);
    let max_sigs = standard
        .immutable
        .issuance
        .additional_signatures_range
        .get(1)
        .copied()
        .unwrap_or(0);

    let mut additional_sig_count = 0;
    let mut creator_sig_count: usize = 0;
    let mut role_counts: HashMap<&str, usize> = HashMap::new();

    for signature_obj in &voucher.signatures {
        if signature_obj.role == "creator" {
            creator_sig_count += 1;
        } else {
            if !allowed_roles.contains(&signature_obj.role) {
                return Err(ValidationError::DisallowedSignatureRole {
                    role: signature_obj.role.clone(),
                }
                .into());
            }
            additional_sig_count += 1;
        }

        let _ = validate_attached_signature_entry(
            signature_obj,
            voucher,
            init_t_id,
            &init_tx_hash,
            &mut seen_signers,
        )?;

        if signature_obj.role != "creator" {
            *role_counts.entry(signature_obj.role.as_str()).or_insert(0) += 1;
        }
    }

    if creator_sig_count == 0 {
        return Err(ValidationError::InvalidCreatorSignature {
            creator_id: voucher.creator_profile.id.clone().unwrap_or_default(),
            data_hash: init_tx_hash,
        }
        .into());
    }

    if additional_sig_count > max_sigs {
        return Err(ValidationError::CountOutOfBounds {
            field: "additional_signatures".to_string(),
            min: min_sigs,
            max: max_sigs,
            found: additional_sig_count as usize,
        }
        .into());
    }

    Ok((additional_sig_count, role_counts))
}

/// Enforces minimum per-role (`voucher.required_signatures`) and total additional signature bounds.
pub fn verify_minimum_signature_counts(
    voucher: &Voucher,
    standard: &VoucherStandardDefinition,
    additional_sig_count: u32,
    role_counts: &HashMap<&str, usize>,
) -> Result<(), VoucherCoreError> {
    let min_sigs = standard
        .immutable
        .issuance
        .additional_signatures_range
        .first()
        .copied()
        .unwrap_or(0);
    let max_sigs = standard
        .immutable
        .issuance
        .additional_signatures_range
        .get(1)
        .copied()
        .unwrap_or(0);

    for (role, &req_min) in &voucher.required_signatures {
        let found_for_role = role_counts.get(role.as_str()).copied().unwrap_or(0);
        if found_for_role < (req_min as usize) {
            return Err(ValidationError::CountOutOfBounds {
                field: format!("required_signatures.{}", role),
                min: req_min,
                max: max_sigs,
                found: found_for_role,
            }
            .into());
        }
    }

    if additional_sig_count < min_sigs {
        return Err(ValidationError::CountOutOfBounds {
            field: "additional_signatures".to_string(),
            min: min_sigs,
            max: max_sigs,
            found: additional_sig_count as usize,
        }
        .into());
    }

    Ok(())
}

pub fn verify_signatures(
    voucher: &Voucher,
    standard: &VoucherStandardDefinition,
) -> Result<(), VoucherCoreError> {
    let (additional_sig_count, role_counts) =
        verify_attached_signatures_and_bounds(voucher, standard)?;
    verify_minimum_signature_counts(voucher, standard, additional_sig_count, &role_counts)
}

fn is_signature_valid(
    signature_obj: &VoucherSignature,
    public_key: &EdPublicKey,
    expected_voucher_id: &str,
    bound_hash: &str,
) -> Result<(), ValidationError> {
    #[cfg(feature = "test-utils")]
    if crate::is_signature_bypass_active() {
        return Ok(());
    }

    if signature_obj.voucher_id != expected_voucher_id {
        return Err(ValidationError::MismatchedVoucherIdInSignature {
            expected: expected_voucher_id.to_string(),
            found: signature_obj.voucher_id.clone(),
        });
    }

    let calculated_id_hash = signature_obj
        .calculate_signature_id(bound_hash)
        .map_err(|_| ValidationError::InvalidSignatureId(signature_obj.signature_id.clone()))?;

    if calculated_id_hash != signature_obj.signature_id {
        return Err(ValidationError::InvalidSignatureId(
            signature_obj.signature_id.clone(),
        ));
    }

    let signature_array =
        crate::services::crypto::decode_bs58_fixed::<64>(&signature_obj.signature, "signature")
            .map_err(|e| ValidationError::SignatureDecodeError(e.to_string()))?;
    let signature = Signature::from_bytes(&signature_array);

    if !verify_ed25519(
        public_key,
        signature_obj.signature_id.as_bytes(),
        &signature,
    ) {
        return Err(ValidationError::InvalidSignature {
            signer_id: signature_obj.signer_id.clone(),
        });
    }

    Ok(())
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignatureImpact {
    pub is_allowed_role: bool,
    pub max_signatures_reached: bool,
    pub already_signed: bool,
    pub fatal_conflicts: Vec<String>,
    pub resolved_rules: Vec<String>,
    pub gentle_hints: Vec<String>,
}

/// Evaluates the hypothetical impact of adding a signature with the given role,
/// signer identity (`signer_id`), and optional normalized `details` payload.
pub fn evaluate_signature_impact(
    voucher: &Voucher,
    standard: &VoucherStandardDefinition,
    role: &str,
    signer_id: Option<&str>,
    details: Option<&PublicProfile>,
) -> Result<SignatureImpact, VoucherCoreError> {
    // Step 1 (Status Quo): Call get_failing_custom_rules on the unmodified voucher (List A).
    let failing_status_quo = super::rules::get_failing_custom_rules(voucher, standard)?;

    // Step 2 (Hypothesis): Clone voucher. Append a synthetic VoucherSignature matching
    // the exact shape produced by `DetachedSignature::complete_and_sign`.
    let mut hyp_voucher = voucher.clone();

    // Check if role is allowed
    let allowed_roles = &standard.immutable.issuance.allowed_signature_roles;
    let is_allowed_role = allowed_roles.contains(&role.to_string());

    let additional_sig_count = voucher
        .signatures
        .iter()
        .filter(|s| s.role != "creator")
        .count();
    let max_sigs = standard
        .immutable
        .issuance
        .additional_signatures_range
        .get(1)
        .copied()
        .unwrap_or(0) as usize;
    let max_signatures_reached = additional_sig_count >= max_sigs;

    let candidate_raw_id = signer_id.map(str::trim).filter(|id| !id.is_empty());
    let candidate_pk = candidate_raw_id
        .and_then(|id| ValidatedUserId::parse_exact(id).ok())
        .map(|parsed| parsed.public_key().to_bytes());
    let already_signed = if let Some(pk_bytes) = candidate_pk {
        voucher.signatures.iter().any(|sig| {
            ValidatedUserId::parse_exact(&sig.signer_id)
                .map(|p| p.public_key().to_bytes() == pk_bytes)
                .unwrap_or_else(|_| candidate_raw_id == Some(sig.signer_id.as_str()))
        }) || voucher
            .creator_profile
            .id
            .as_deref()
            .and_then(|cid| ValidatedUserId::parse_exact(cid).ok())
            .is_some_and(|p| p.public_key().to_bytes() == pk_bytes)
    } else if let Some(raw_id) = candidate_raw_id {
        voucher.signatures.iter().any(|sig| sig.signer_id == raw_id)
            || voucher.creator_profile.id.as_deref() == Some(raw_id)
    } else {
        false
    };

    let dummy_sig = VoucherSignature {
        signature_id: "dummy_id".to_string(),
        signature: "dummy_sig".to_string(),
        signer_id: candidate_raw_id.unwrap_or("dummy_signer").to_string(),
        signature_time: crate::services::utils::get_current_timestamp(),
        role: role.to_string(),
        details: details.cloned(),
        voucher_id: voucher.voucher_id.clone(),
        statement: None,
    };
    hyp_voucher.signatures.push(dummy_sig);

    // Step 3 (Hypothesis testing): Call get_failing_custom_rules on the clone (List B).
    let failing_hyp = super::rules::get_failing_custom_rules(&hyp_voucher, standard)?;

    // Step 4 (Delta & Analysis):
    // fatal_conflicts: Rules in List B that are NOT in List A.
    let mut fatal_conflicts = Vec::new();
    for rule in &failing_hyp {
        if !failing_status_quo.contains(rule) {
            fatal_conflicts.push(rule.clone());
        }
    }

    // resolved_rules: Rules in List A that are NOT in List B and did NOT turn into a CEL error.
    let errored_rule_messages: HashSet<&str> = standard
        .immutable
        .custom_rules
        .iter()
        .filter(|(rule_name, _)| {
            let prefix = format!("CEL Error in {rule_name}:");
            failing_hyp.iter().any(|entry| entry.starts_with(&prefix))
        })
        .map(|(_, rule_def)| rule_def.message.as_str())
        .collect();

    let mut resolved_rules = Vec::new();
    for rule in &failing_status_quo {
        if !failing_hyp.contains(rule) && !errored_rule_messages.contains(rule.as_str()) {
            resolved_rules.push(rule.clone());
        }
    }

    // gentle_hints: Scan the raw CEL expressions of the rules in List B for known PublicProfile fields.
    let mut gentle_hints = Vec::new();
    const PROFILE_FIELDS: &[&str] = &[
        "first_name",
        "last_name",
        "organization",
        "community",
        "address",
        "gender",
        "email",
        "phone",
        "geo",
        "url",
        "service_offer",
        "needs",
        "picture_url",
    ];

    for rule_msg in &failing_hyp {
        // Find the rule expression for this message
        for rule_def in standard.immutable.custom_rules.values() {
            if rule_def.message == *rule_msg {
                let expr = &rule_def.expression;
                // Add a specific hint based on what field is missing or checked
                for &field in PROFILE_FIELDS {
                    if cel_references_profile_field(expr, field) {
                        let hint = format!("Note: An open rule checks for your {}", field);
                        if !gentle_hints.contains(&hint) {
                            gentle_hints.push(hint);
                        }
                    }
                }
            }
        }
    }

    Ok(SignatureImpact {
        is_allowed_role,
        max_signatures_reached,
        already_signed,
        fatal_conflicts,
        resolved_rules,
        gentle_hints,
    })
}

fn cel_references_profile_field(expr: &str, field: &str) -> bool {
    let double_bracket = format!("[\"{}\"]", field);
    let single_bracket = format!("['{}']", field);
    if expr.contains(&double_bracket) || expr.contains(&single_bracket) {
        return true;
    }

    let dot_pattern = format!(".{}", field);
    let mut offset = 0;
    while let Some(pos) = expr[offset..].find(&dot_pattern) {
        let after_idx = offset + pos + dot_pattern.len();
        let next_char = expr[after_idx..].chars().next();
        if !matches!(next_char, Some(c) if c.is_ascii_alphanumeric() || c == '_') {
            return true;
        }
        offset += pos + 1;
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::profile::PublicProfile;
    use crate::models::voucher::Voucher;
    use crate::models::voucher_standard_definition::{
        DynamicRule, ImmutableBlueprint, ImmutableFeatures, ImmutableIdentity, ImmutableIssuance,
        ImmutableZone, VoucherStandardDefinition,
    };
    use std::collections::HashMap;

    fn create_test_standard() -> VoucherStandardDefinition {
        let mut custom_rules = HashMap::new();
        custom_rules.insert(
            "require_female".to_string(),
            DynamicRule {
                expression: "Voucher.signatures.exists(s, s.details.gender == 'Female')"
                    .to_string(),
                message: "A female profile is required.".to_string(),
            },
        );
        custom_rules.insert(
            "no_males".to_string(),
            DynamicRule {
                expression: "Voucher.signatures.all(s, s.details.gender != 'Male')".to_string(),
                message: "Males are not allowed.".to_string(),
            },
        );
        custom_rules.insert(
            "require_geo".to_string(),
            DynamicRule {
                expression: "Voucher.signatures.exists(s, '52.52:13.4:5' in s.details.geo)"
                    .to_string(),
                message: "Geo region 52.52:13.4:5 is required.".to_string(),
            },
        );

        let mut issuance = ImmutableIssuance::default();
        issuance.allowed_signature_roles = vec!["guarantor".to_string()];

        let immutable = ImmutableZone {
            identity: ImmutableIdentity {
                uuid: "test-uuid".to_string(),
                issuer_id: "0:test@did:key:z6Mki8QqVMb66hjtTwcceVXbZuSHTk61jqiprRvEhuotZmSA"
                    .to_string(),
                ..Default::default()
            },
            blueprint: ImmutableBlueprint::default(),
            features: ImmutableFeatures::default(),
            issuance,
            custom_rules,
        };

        VoucherStandardDefinition {
            immutable,
            ..Default::default()
        }
    }

    fn create_test_voucher() -> Voucher {
        Voucher {
            voucher_id: "vid123".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn test_evaluate_signature_impact_fatal_conflict() {
        let standard = create_test_standard();
        let voucher = create_test_voucher();

        let mut profile = PublicProfile::default();
        profile.gender = Some("Male".to_string());

        let impact =
            evaluate_signature_impact(&voucher, &standard, "guarantor", None, Some(&profile))
                .unwrap();

        assert!(impact.is_allowed_role);
        assert!(
            impact
                .fatal_conflicts
                .contains(&"Males are not allowed.".to_string())
        );
        assert!(
            !impact
                .resolved_rules
                .contains(&"A female profile is required.".to_string())
        );
        assert!(impact.gentle_hints.iter().any(|h| h.contains("gender")));
    }

    #[test]
    fn test_evaluate_signature_impact_resolved() {
        let standard = create_test_standard();
        let voucher = create_test_voucher();

        let mut profile = PublicProfile::default();
        profile.gender = Some("Female".to_string());
        profile.geo = vec!["52.52:13.4:5".to_string()];

        let impact =
            evaluate_signature_impact(&voucher, &standard, "guarantor", None, Some(&profile))
                .unwrap();

        assert!(impact.is_allowed_role);
        assert!(impact.fatal_conflicts.is_empty());
        assert!(impact.gentle_hints.is_empty());
        assert_eq!(impact.resolved_rules.len(), 2);
        assert!(
            impact
                .resolved_rules
                .contains(&"A female profile is required.".to_string())
        );
        assert!(
            impact
                .resolved_rules
                .contains(&"Geo region 52.52:13.4:5 is required.".to_string())
        );
    }

    #[test]
    fn test_evaluate_signature_impact_disallowed_role_and_exact_hints() {
        let standard = create_test_standard();
        let voucher = create_test_voucher();
        let profile = PublicProfile {
            gender: Some("Other".to_string()),
            geo: vec!["48.14:11.58:20".to_string()],
            ..Default::default()
        };

        let impact =
            evaluate_signature_impact(&voucher, &standard, "auditor", None, Some(&profile))
                .unwrap();

        assert!(!impact.is_allowed_role);
        assert!(impact.fatal_conflicts.is_empty());
        assert!(impact.resolved_rules.is_empty());
        assert_eq!(impact.gentle_hints.len(), 2);
        assert!(
            impact
                .gentle_hints
                .contains(&"Note: An open rule checks for your gender".to_string())
        );
        assert!(
            impact
                .gentle_hints
                .contains(&"Note: An open rule checks for your geo".to_string())
        );

        // Partial profile: resolves `gender` rule, leaving only `geo` open so hints stay scoped
        let partial_profile = PublicProfile {
            gender: Some("Female".to_string()),
            geo: vec!["48.14:11.58:20".to_string()],
            ..Default::default()
        };
        let partial_impact = evaluate_signature_impact(
            &voucher,
            &standard,
            "guarantor",
            None,
            Some(&partial_profile),
        )
        .unwrap();
        assert!(partial_impact.is_allowed_role);
        assert!(partial_impact.fatal_conflicts.is_empty());
        assert_eq!(
            partial_impact.resolved_rules,
            vec!["A female profile is required.".to_string()]
        );
        assert_eq!(
            partial_impact.gentle_hints,
            vec!["Note: An open rule checks for your geo".to_string()]
        );
    }

    /// Attack invariant: `validate_required_signatures_policy` accepts valid role counts within
    /// `max_sigs` (positive baseline) and rejects disallowed roles, `"creator"`, zero counts,
    /// sum > `max_sigs`, and `u32` overflow with `ValidationError::InvalidRequiredSignatures`.
    #[test]
    fn test_required_signatures_policy_fail_closed() {
        let mut standard = create_test_standard();
        standard.immutable.issuance.additional_signatures_range = vec![1, 5];
        standard.immutable.issuance.allowed_signature_roles =
            vec!["guarantor".to_string(), "witness".to_string()];

        // Positive baseline: sum 4 <= max 5 and exact boundary sum 5 == max 5 must both pass
        let valid = BTreeMap::from([("guarantor".to_string(), 3), ("witness".to_string(), 1)]);
        validate_required_signatures_policy(&valid, &standard)
            .expect("valid required_signatures within [1, 5] must pass");

        let exact_max = BTreeMap::from([("guarantor".to_string(), 3), ("witness".to_string(), 2)]);
        validate_required_signatures_policy(&exact_max, &standard)
            .expect("exact boundary sum == max_sigs (5 == 5) must pass");

        // Disallowed role
        let disallowed = BTreeMap::from([("notary".to_string(), 1)]);
        assert!(matches!(
            validate_required_signatures_policy(&disallowed, &standard),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidRequiredSignatures(_)
            ))
        ));

        // Reserved role "creator"
        let creator_role = BTreeMap::from([("creator".to_string(), 1)]);
        assert!(matches!(
            validate_required_signatures_policy(&creator_role, &standard),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidRequiredSignatures(_)
            ))
        ));

        // Zero count
        let zero_count = BTreeMap::from([("guarantor".to_string(), 0)]);
        assert!(matches!(
            validate_required_signatures_policy(&zero_count, &standard),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidRequiredSignatures(_)
            ))
        ));

        // Sum exceeds max_sigs (3 + 3 = 6 > 5)
        let exceeds_max =
            BTreeMap::from([("guarantor".to_string(), 3), ("witness".to_string(), 3)]);
        assert!(matches!(
            validate_required_signatures_policy(&exceeds_max, &standard),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidRequiredSignatures(_)
            ))
        ));

        // u32 overflow
        let overflow = BTreeMap::from([
            ("guarantor".to_string(), u32::MAX),
            ("witness".to_string(), 1),
        ]);
        assert!(matches!(
            validate_required_signatures_policy(&overflow, &standard),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidRequiredSignatures(_)
            ))
        ));
    }

    /// Attack invariant: `verify_signatures` enforces role-specific minimums so extra witnesses
    /// cannot satisfy a guarantor requirement, and tamper/hash binding rejects mutating
    /// `required_signatures` after creation.
    #[test]
    fn test_required_signatures_role_specificity_and_hash_binding() {
        use crate::models::profile::UserIdentity;
        use crate::models::signature::DetachedSignature;
        use crate::models::voucher::{NewVoucherData, ValueDefinition};
        use crate::test_utils::{ACTORS, create_custom_standard};

        let (standard, std_hash) =
            create_custom_standard(&crate::test_utils::REGULAR_TEST_STANDARD.0, |s| {
                s.immutable.issuance.additional_signatures_range = vec![1, 10];
                s.immutable.issuance.allowed_signature_roles =
                    vec!["guarantor".to_string(), "witness".to_string()];
                s.immutable.custom_rules.clear();
            });

        let alice = &ACTORS.alice.identity;
        let data = NewVoucherData {
            validity_duration: Some("P3Y".to_string()),
            non_redeemable_test_voucher: false,
            nominal_value: ValueDefinition {
                unit: standard.immutable.blueprint.unit.clone(),
                amount: "50.00".to_string(),
                ..Default::default()
            },
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            required_signatures: BTreeMap::from([("guarantor".to_string(), 2)]),
            ..Default::default()
        };

        let mut voucher =
            Voucher::create(alice, &standard, &std_hash, data).expect("create voucher");
        let init_t_id = voucher.transactions[0].t_id.clone();

        let sign_with = |signer: &UserIdentity, role: &str| {
            DetachedSignature::Signature(VoucherSignature {
                role: role.to_string(),
                ..Default::default()
            })
            .complete_and_sign(signer, None, &voucher.voucher_id, &init_t_id)
            .expect("sign")
            .into_inner()
        };

        // Attach 1 guarantor and 2 witnesses -> total additional = 3 (>= standard min 1),
        // yet guarantor count is 1 < required 2!
        voucher
            .signatures
            .push(sign_with(&ACTORS.bob.identity, "guarantor"));
        voucher
            .signatures
            .push(sign_with(&ACTORS.charlie.identity, "witness"));
        voucher
            .signatures
            .push(sign_with(&ACTORS.david.identity, "witness"));

        let err = verify_signatures(&voucher, &standard);
        assert!(
            matches!(
                err,
                Err(VoucherCoreError::Validation(
                    ValidationError::CountOutOfBounds {
                        ref field,
                        min: 2,
                        max: 10,
                        found: 1,
                    }
                )) if field == "required_signatures.guarantor"
            ),
            "Expected CountOutOfBounds for required_signatures.guarantor, got {:?}",
            err
        );

        // Attach 2nd guarantor -> passes verify_signatures and full structure validation
        voucher
            .signatures
            .push(sign_with(&ACTORS.guarantor1.identity, "guarantor"));
        verify_signatures(&voucher, &standard).expect("2nd guarantor must satisfy requirement");

        // Tampering with required_signatures after creation breaks voucher_id hash
        let mut tampered = voucher.clone();
        tampered.required_signatures.clear();
        assert!(matches!(
            crate::services::voucher_validation::verify_voucher_hash(&tampered),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidVoucherHash
            ))
        ));

        // Empty required_signatures baseline omits the field from JSON
        let empty_data = NewVoucherData {
            validity_duration: Some("P3Y".to_string()),
            nominal_value: ValueDefinition {
                unit: standard.immutable.blueprint.unit.clone(),
                amount: "50.00".to_string(),
                ..Default::default()
            },
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        let empty_voucher =
            Voucher::create(alice, &standard, &std_hash, empty_data).expect("empty req baseline");
        let json_str = empty_voucher.to_json_string().unwrap();
        assert!(!json_str.contains("required_signatures"));
    }

    fn test_sign_detached(
        signer: &crate::models::profile::UserIdentity,
        role: &str,
        voucher_id: &str,
        t_id: &str,
    ) -> VoucherSignature {
        use crate::models::signature::DetachedSignature;

        DetachedSignature::Signature(VoucherSignature {
            role: role.to_string(),
            ..Default::default()
        })
        .complete_and_sign(signer, None, voucher_id, t_id)
        .expect("sign")
        .into_inner()
    }

    /// Attack invariant: Missing creator signature MUST fail with `InvalidCreatorSignature` even when
    /// required guarantors are also missing (prevents misclassifying creator-less vouchers as `Incomplete`).
    #[test]
    fn test_verify_signatures_creator_priority_before_role_bounds() {
        use crate::models::voucher::{NewVoucherData, ValueDefinition};
        use crate::test_utils::{ACTORS, create_custom_standard};

        let (standard, std_hash) =
            create_custom_standard(&crate::test_utils::REGULAR_TEST_STANDARD.0, |s| {
                s.immutable.issuance.additional_signatures_range = vec![1, 2];
                s.immutable.issuance.allowed_signature_roles = vec!["guarantor".to_string()];
                s.immutable.custom_rules.clear();
            });

        let alice = &ACTORS.alice.identity;
        let data = NewVoucherData {
            validity_duration: Some("P3Y".to_string()),
            nominal_value: ValueDefinition {
                unit: standard.immutable.blueprint.unit.clone(),
                amount: "50.00".to_string(),
                ..Default::default()
            },
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            required_signatures: BTreeMap::from([("guarantor".to_string(), 2)]),
            ..Default::default()
        };

        let mut voucher =
            Voucher::create(alice, &standard, &std_hash, data).expect("create voucher");
        let init_t_id = voucher.transactions[0].t_id.clone();

        let mut without_creator = voucher.clone();
        without_creator
            .signatures
            .retain(|sig| sig.role != "creator");
        assert!(matches!(
            verify_signatures(&without_creator, &standard),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidCreatorSignature { .. }
            ))
        ));

        // Positive baseline: with creator present and 0 guarantors, role check triggers cleanly;
        // attaching 2 guarantors succeeds.
        assert!(matches!(
            verify_signatures(&voucher, &standard),
            Err(VoucherCoreError::Validation(
                ValidationError::CountOutOfBounds {
                    ref field,
                    min: 2,
                    max: 2,
                    found: 0,
                }
            )) if field == "required_signatures.guarantor"
        ));
        voucher.signatures.push(test_sign_detached(
            &ACTORS.bob.identity,
            "guarantor",
            &voucher.voucher_id,
            &init_t_id,
        ));
        voucher.signatures.push(test_sign_detached(
            &ACTORS.guarantor1.identity,
            "guarantor",
            &voucher.voucher_id,
            &init_t_id,
        ));
        verify_signatures(&voucher, &standard).expect("2 guarantors with creator must pass");
    }

    /// Attack invariant: `verify_signatures` accepts exactly `max_sigs` additional signatures and
    /// rejects strictly above `max_sigs` (`found > max`) with `additional_signatures`.
    #[test]
    fn test_verify_signatures_upper_bound_rejects_excess() {
        use crate::models::voucher::{NewVoucherData, ValueDefinition};
        use crate::test_utils::{ACTORS, create_custom_standard};

        let (standard, std_hash) =
            create_custom_standard(&crate::test_utils::REGULAR_TEST_STANDARD.0, |s| {
                s.immutable.issuance.additional_signatures_range = vec![1, 2];
                s.immutable.issuance.allowed_signature_roles =
                    vec!["guarantor".to_string(), "witness".to_string()];
                s.immutable.custom_rules.clear();
            });

        let alice = &ACTORS.alice.identity;
        let data = NewVoucherData {
            validity_duration: Some("P3Y".to_string()),
            nominal_value: ValueDefinition {
                unit: standard.immutable.blueprint.unit.clone(),
                amount: "50.00".to_string(),
                ..Default::default()
            },
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            ..Default::default()
        };

        let mut voucher =
            Voucher::create(alice, &standard, &std_hash, data).expect("create voucher");
        let init_t_id = voucher.transactions[0].t_id.clone();

        voucher.signatures.push(test_sign_detached(
            &ACTORS.bob.identity,
            "guarantor",
            &voucher.voucher_id,
            &init_t_id,
        ));
        voucher.signatures.push(test_sign_detached(
            &ACTORS.guarantor1.identity,
            "guarantor",
            &voucher.voucher_id,
            &init_t_id,
        ));
        verify_signatures(&voucher, &standard).expect("exact max_sigs=2 must pass");

        voucher.signatures.push(test_sign_detached(
            &ACTORS.charlie.identity,
            "witness",
            &voucher.voucher_id,
            &init_t_id,
        ));
        assert!(matches!(
            verify_signatures(&voucher, &standard),
            Err(VoucherCoreError::Validation(
                ValidationError::CountOutOfBounds {
                    ref field,
                    min: 1,
                    max: 2,
                    found: 3,
                }
            )) if field == "additional_signatures"
        ));
    }

    /// Attack invariant: Global `min_sigs` remains enforced even when `required_signatures` specifies
    /// a lower per-role count (`min_sigs=3` > `guarantor=1`).
    #[test]
    fn test_verify_signatures_global_min_above_role_requirement() {
        use crate::models::voucher::{NewVoucherData, ValueDefinition};
        use crate::test_utils::{ACTORS, create_custom_standard};

        let (standard, std_hash) =
            create_custom_standard(&crate::test_utils::REGULAR_TEST_STANDARD.0, |s| {
                s.immutable.issuance.additional_signatures_range = vec![3, 5];
                s.immutable.issuance.allowed_signature_roles =
                    vec!["guarantor".to_string(), "witness".to_string()];
                s.immutable.custom_rules.clear();
            });

        let alice = &ACTORS.alice.identity;
        let data = NewVoucherData {
            validity_duration: Some("P3Y".to_string()),
            nominal_value: ValueDefinition {
                unit: standard.immutable.blueprint.unit.clone(),
                amount: "50.00".to_string(),
                ..Default::default()
            },
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            required_signatures: BTreeMap::from([("guarantor".to_string(), 1)]),
            ..Default::default()
        };

        let mut voucher = Voucher::create(alice, &standard, &std_hash, data).expect("create min3");
        let t_id = voucher.transactions[0].t_id.clone();

        // 1 guarantor satisfies required_signatures (1) yet fails global min_sigs (3)
        voucher.signatures.push(test_sign_detached(
            &ACTORS.bob.identity,
            "guarantor",
            &voucher.voucher_id,
            &t_id,
        ));
        assert!(matches!(
            verify_signatures(&voucher, &standard),
            Err(VoucherCoreError::Validation(
                ValidationError::CountOutOfBounds {
                    ref field,
                    min: 3,
                    max: 5,
                    found: 1,
                }
            )) if field == "additional_signatures"
        ));

        voucher.signatures.push(test_sign_detached(
            &ACTORS.charlie.identity,
            "witness",
            &voucher.voucher_id,
            &t_id,
        ));
        voucher.signatures.push(test_sign_detached(
            &ACTORS.david.identity,
            "witness",
            &voucher.voucher_id,
            &t_id,
        ));
        verify_signatures(&voucher, &standard).expect("exact global min_sigs=3 must pass");
    }

    #[test]
    fn test_freetaler_v1_zero_to_twelve_guarantors_and_thirteen_rejected() {
        use crate::models::profile::UserIdentity;
        use crate::models::voucher::{NewVoucherData, ValueDefinition};
        use crate::models::voucher_standard_definition::BUILTIN_FREETALER_V1_TOML;
        use crate::test_utils::ACTORS;

        let make_signer = |seed_byte: u8| -> UserIdentity {
            let signing_key = ed25519_dalek::SigningKey::from_bytes(&[seed_byte; 32]);
            let public_key = signing_key.verifying_key();
            let user_id = crate::services::crypto::create_user_id(&public_key, None).unwrap();
            UserIdentity {
                signing_key,
                public_key,
                user_id,
                mnemonic_entropy: None,
                mnemonic_language: None,
                has_bip39_passphrase: false,
            }
        };

        let (standard, std_hash) = VoucherStandardDefinition::from_toml(BUILTIN_FREETALER_V1_TOML)
            .expect("builtin freetaler_v1 must parse and verify");
        assert_eq!(
            standard.immutable.issuance.additional_signatures_range,
            vec![0, 12]
        );

        let alice = &ACTORS.alice.identity;
        let base_data = || NewVoucherData {
            validity_duration: Some("P1Y".to_string()),
            non_redeemable_test_voucher: true,
            nominal_value: ValueDefinition {
                unit: standard.immutable.blueprint.unit.clone(),
                amount: "10.00".to_string(),
                abbreviation: standard.immutable.blueprint.abbreviation.clone(),
                ..Default::default()
            },
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            ..Default::default()
        };

        // 0 guarantors passes immediately
        let v0 = Voucher::create(alice, &standard, &std_hash, base_data()).expect("create 0");
        verify_signatures(&v0, &standard).expect("0 guarantors valid for freetaler_v1");

        // 13 guarantors in required_signatures is rejected by policy
        let mut d13 = base_data();
        d13.required_signatures = BTreeMap::from([("guarantor".to_string(), 13)]);
        assert!(matches!(
            Voucher::create(alice, &standard, &std_hash, d13),
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidRequiredSignatures(_)
            ))
        ));

        // 12 guarantors: incomplete at 11, valid at 12, rejected at 13
        let mut d12 = base_data();
        d12.required_signatures = BTreeMap::from([("guarantor".to_string(), 12)]);
        let mut v12 = Voucher::create(alice, &standard, &std_hash, d12).expect("create 12");
        let t_id = v12.transactions[0].t_id.clone();

        for idx in 0..12u8 {
            let signer = make_signer(idx + 50);
            v12.signatures.push(test_sign_detached(
                &signer,
                "guarantor",
                &v12.voucher_id,
                &t_id,
            ));
            if idx < 11 {
                assert!(matches!(
                    verify_signatures(&v12, &standard),
                    Err(VoucherCoreError::Validation(
                        ValidationError::CountOutOfBounds {
                            ref field,
                            min: 12,
                            max: 12,
                            ..
                        }
                    )) if field == "required_signatures.guarantor"
                ));
            }
        }
        verify_signatures(&v12, &standard).expect("12 guarantors must pass");

        let extra_signer = make_signer(99);
        v12.signatures.push(test_sign_detached(
            &extra_signer,
            "guarantor",
            &v12.voucher_id,
            &t_id,
        ));
        assert!(matches!(
            verify_signatures(&v12, &standard),
            Err(VoucherCoreError::Validation(
                ValidationError::CountOutOfBounds {
                    ref field,
                    min: 0,
                    max: 12,
                    found: 13,
                }
            )) if field == "additional_signatures"
        ));
    }

    #[test]
    fn test_evaluate_signature_impact_blocks_max_and_duplicate_signer() {
        use crate::models::voucher::{NewVoucherData, ValueDefinition};
        use crate::test_utils::{ACTORS, create_custom_standard};

        let (standard, std_hash) =
            create_custom_standard(&crate::test_utils::REGULAR_TEST_STANDARD.0, |s| {
                s.immutable.issuance.additional_signatures_range = vec![0, 1];
                s.immutable.issuance.allowed_signature_roles = vec!["guarantor".to_string()];
                s.immutable.custom_rules.clear();
            });

        let alice = &ACTORS.alice.identity;
        let bob = &ACTORS.bob.identity;
        let charlie = &ACTORS.charlie.identity;

        let data = NewVoucherData {
            validity_duration: Some("P3Y".to_string()),
            nominal_value: ValueDefinition {
                unit: standard.immutable.blueprint.unit.clone(),
                amount: "20.00".to_string(),
                ..Default::default()
            },
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                ..Default::default()
            },
            ..Default::default()
        };

        let mut voucher = Voucher::create(alice, &standard, &std_hash, data).expect("create");
        let t_id = voucher.transactions[0].t_id.clone();

        // Creator is already signed; Bob is eligible and limit not yet reached.
        let creator_impact =
            evaluate_signature_impact(&voucher, &standard, "guarantor", Some(&alice.user_id), None)
                .unwrap();
        assert!(creator_impact.already_signed);
        assert!(!creator_impact.max_signatures_reached);

        let bob_before =
            evaluate_signature_impact(&voucher, &standard, "guarantor", Some(&bob.user_id), None)
                .unwrap();
        assert!(!bob_before.already_signed);
        assert!(!bob_before.max_signatures_reached);

        // After Bob signs (max = 1), Bob (even without prefix) is already_signed, and Charlie hits max.
        voucher.signatures.push(test_sign_detached(
            bob,
            "guarantor",
            &voucher.voucher_id,
            &t_id,
        ));
        let bob_did_only = bob
            .user_id
            .split('@')
            .nth(1)
            .unwrap_or(&bob.user_id)
            .to_string();
        let bob_after =
            evaluate_signature_impact(&voucher, &standard, "guarantor", Some(&bob_did_only), None)
                .unwrap();
        assert!(bob_after.already_signed);
        assert!(bob_after.max_signatures_reached);

        let charlie_after = evaluate_signature_impact(
            &voucher,
            &standard,
            "guarantor",
            Some(&charlie.user_id),
            None,
        )
        .unwrap();
        assert!(!charlie_after.already_signed);
        assert!(charlie_after.max_signatures_reached);
    }

    #[test]
    fn test_evaluate_signature_impact_already_signed_fallbacks() {
        use crate::test_utils::ACTORS;

        let standard = create_test_standard();
        let bob = &ACTORS.bob.identity;

        let sig_only_voucher = Voucher {
            voucher_id: "vid-sig-only".to_string(),
            signatures: vec![VoucherSignature {
                signer_id: "raw-signer".to_string(),
                role: "guarantor".to_string(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(
            evaluate_signature_impact(
                &sig_only_voucher,
                &standard,
                "guarantor",
                Some("raw-signer"),
                None,
            )
            .unwrap()
            .already_signed
        );

        let creator_only_voucher = Voucher {
            voucher_id: "vid-creator-only".to_string(),
            creator_profile: PublicProfile {
                id: Some("raw-creator".to_string()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            evaluate_signature_impact(
                &creator_only_voucher,
                &standard,
                "guarantor",
                Some("raw-creator"),
                None,
            )
            .unwrap()
            .already_signed
        );

        let did_creator_only = Voucher {
            voucher_id: "vid-did-creator-only".to_string(),
            creator_profile: PublicProfile {
                id: Some(bob.user_id.clone()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            evaluate_signature_impact(
                &did_creator_only,
                &standard,
                "guarantor",
                Some(&bob.user_id),
                None,
            )
            .unwrap()
            .already_signed
        );
    }
}
