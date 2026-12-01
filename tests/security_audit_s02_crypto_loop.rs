//! # Security Audit Loop — Slice `S02` (Crypto, Signatures, Mnemonic & Profile Models)
//!
//! Fail-First TDD regression tests for Slice `S02` findings (`S02-F1`–`S02-F10`).

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{SigningKey, VerifyingKey as EdPublicKey};
use human_money_core::error::ValidationError;
use human_money_core::models::profile::{
    BundleMetadataStore, MAX_BUNDLE_HISTORY, PublicProfile, TransactionBundleHeader,
    TransactionDirection,
};
use human_money_core::models::secure_container::{
    ContainerConfig, EncryptionType, PayloadType, PrivacyMode, SecureContainer,
};
use human_money_core::models::signature::DetachedSignature;
use human_money_core::models::voucher::{ValueDefinition, Voucher, VoucherSignature};
use human_money_core::models::voucher_standard_definition::{
    DynamicRule, ImmutableBlueprint, ImmutableFeatures, ImmutableIdentity, ImmutableIssuance,
    ImmutableZone, VoucherStandardDefinition,
};
use human_money_core::services::crypto::{
    EphemeralKey, GetPubkeyError, ValidatedUserId, create_user_id, decrypt_recipient_payload,
    decrypt_symmetric_password, derive_ed25519_keypair, derive_owned_ephemeral_key,
    derive_stealth_output_pair, ed25519_pk_to_curve_point, encrypt_data,
    encrypt_symmetric_password, generate_ed25519_keypair_for_tests, get_ds_tag,
    get_pubkey_from_user_id, sign_ed25519, sign_ed25519_scalar, validate_user_id, verify_ed25519,
};
use human_money_core::services::mnemonic::{MnemonicLanguage, MnemonicProcessor};
use human_money_core::services::voucher_validation::{
    evaluate_signature_impact, validate_voucher_against_standard, verify_signatures,
};
use human_money_core::test_utils::{
    ACTORS, REGULAR_TEST_STANDARD, create_voucher_for_manipulation,
};
use human_money_core::{NewVoucherData, VoucherCoreError};

#[test]
fn s02_f1_mnemonic_to_seed_normalizes_whitespace_case_and_nfkd() {
    // 1. German: mixed case + extra/newline whitespace must yield the exact same seed & keypair
    //    as canonical lowercase single-space phrase (and match the entropy round-trip).
    let canonical_de = MnemonicProcessor::from_entropy(&[0x11u8; 16], MnemonicLanguage::German)
        .expect("German mnemonic from entropy must succeed");
    let words_de: Vec<&str> = canonical_de.split_whitespace().collect();
    let messy_de = format!(
        "  {}  \t {} \n {} ",
        words_de[0].to_uppercase(),
        words_de[1..6]
            .iter()
            .map(|w| {
                let mut chars = w.chars();
                match chars.next() {
                    Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join("   "),
        words_de[6..].join("\n  ")
    );

    let seed_de_canonical = MnemonicProcessor::to_seed(&canonical_de, "", MnemonicLanguage::German)
        .expect("Canonical German to_seed must succeed");
    let seed_de_messy = MnemonicProcessor::to_seed(&messy_de, "", MnemonicLanguage::German)
        .expect("Messy German to_seed must succeed");
    assert_eq!(
        seed_de_messy, seed_de_canonical,
        "S02-F1: German to_seed must normalize case and whitespace identically to to_entropy"
    );

    let entropy_de_messy = MnemonicProcessor::to_entropy(&messy_de, MnemonicLanguage::German)
        .expect("Messy German to_entropy must succeed");
    let roundtrip_de = MnemonicProcessor::from_entropy(&entropy_de_messy, MnemonicLanguage::German)
        .expect("German roundtrip from_entropy must succeed");
    assert_eq!(roundtrip_de, canonical_de);

    let (pk_canon, _) =
        derive_ed25519_keypair(&canonical_de, None, MnemonicLanguage::German).unwrap();
    let (pk_messy, _) = derive_ed25519_keypair(&messy_de, None, MnemonicLanguage::German).unwrap();
    assert_eq!(pk_canon, pk_messy);

    // 2. English: leading/trailing/multiple whitespace and newlines must match canonical seed.
    let canonical_en = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let messy_en = format!("  {}\n", canonical_en.replace(' ', "  \t"));
    let seed_en_canon = MnemonicProcessor::to_seed(canonical_en, "", MnemonicLanguage::English)
        .expect("Canonical English to_seed must succeed");
    let seed_en_messy = MnemonicProcessor::to_seed(&messy_en, "", MnemonicLanguage::English)
        .expect("Messy English to_seed must succeed");
    assert_eq!(
        seed_en_messy, seed_en_canon,
        "S02-F1: English to_seed must collapse whitespace identically to BIP-39"
    );

    // 3. French NFC vs NFKD normalization + NFC vs NFKD passphrase for English and German.
    let canonical_fr = (0u8..=255)
        .find_map(|b| {
            let phrase =
                MnemonicProcessor::from_entropy(&[b; 16], MnemonicLanguage::French).ok()?;
            if phrase.contains("e\u{0301}") {
                Some(phrase)
            } else {
                None
            }
        })
        .expect("Must find a French mnemonic containing decomposed e-acute");
    let nfc_fr = canonical_fr.replace("e\u{0301}", "\u{00E9}");
    assert_ne!(
        nfc_fr, canonical_fr,
        "Precondition: NFC string must differ from NFKD string"
    );

    let entropy_fr_canon = MnemonicProcessor::to_entropy(&canonical_fr, MnemonicLanguage::French)
        .expect("NFKD French to_entropy must succeed");
    let entropy_fr_nfc = MnemonicProcessor::to_entropy(&nfc_fr, MnemonicLanguage::French)
        .expect("S02-F1: NFC French to_entropy must succeed after NFKD normalization");
    assert_eq!(entropy_fr_nfc, entropy_fr_canon);

    let seed_fr_canon = MnemonicProcessor::to_seed(&canonical_fr, "", MnemonicLanguage::French)
        .expect("NFKD French to_seed must succeed");
    let seed_fr_nfc = MnemonicProcessor::to_seed(&nfc_fr, "", MnemonicLanguage::French)
        .expect("S02-F1: NFC French to_seed must succeed");
    assert_eq!(seed_fr_nfc, seed_fr_canon);

    // NFC vs NFKD passphrase parity for English and German
    let pass_nfc = "caf\u{00E9}";
    let pass_nfkd = "cafe\u{0301}";
    assert_ne!(pass_nfc.as_bytes(), pass_nfkd.as_bytes());
    assert_eq!(
        MnemonicProcessor::to_seed(canonical_en, pass_nfc, MnemonicLanguage::English).unwrap(),
        MnemonicProcessor::to_seed(canonical_en, pass_nfkd, MnemonicLanguage::English).unwrap(),
        "S02-F1: English to_seed must NFKD-normalize passphrases"
    );
    assert_eq!(
        MnemonicProcessor::to_seed(&canonical_de, pass_nfc, MnemonicLanguage::German).unwrap(),
        MnemonicProcessor::to_seed(&canonical_de, pass_nfkd, MnemonicLanguage::German).unwrap(),
        "S02-F1: German to_seed must NFKD-normalize passphrases"
    );

    // 4. Oversized mnemonic input DoS guard (> 2048 bytes)
    let oversized = "abbau ".repeat(500);
    for lang in [MnemonicLanguage::English, MnemonicLanguage::German] {
        let ent_res = MnemonicProcessor::to_entropy(&oversized, lang);
        assert!(
            matches!(
                ent_res,
                Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("maximum allowed length")
            ),
            "Oversized input must fail to_entropy with length guard for {lang}, got: {ent_res:?}"
        );
        let val_res = MnemonicProcessor::validate(&oversized, lang);
        assert!(
            matches!(
                val_res,
                Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("maximum allowed length")
            ),
            "Oversized input must fail validate with length guard for {lang}, got: {val_res:?}"
        );
        let seed_res = MnemonicProcessor::to_seed(&oversized, "", lang);
        assert!(
            matches!(
                seed_res,
                Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("maximum allowed length")
            ),
            "Oversized input must fail to_seed with length guard for {lang}, got: {seed_res:?}"
        );
    }
}

fn create_valid_freetaler_voucher_for_s02() -> (
    human_money_core::Voucher,
    human_money_core::VoucherStandardDefinition,
) {
    let (standard, standard_hash) = &*REGULAR_TEST_STANDARD;
    let alice = &ACTORS.alice.identity;
    let data = NewVoucherData {
        validity_duration: Some("P3Y".to_string()),
        non_redeemable_test_voucher: true,
        nominal_value: ValueDefinition {
            unit: standard.immutable.blueprint.unit.clone(),
            amount: "50.00".to_string(),
            abbreviation: Some(standard.display_abbreviation().to_string()),
            description: None,
        },
        creator_profile: PublicProfile {
            id: Some(alice.user_id.clone()),
            ..Default::default()
        },
        ..Default::default()
    };
    let voucher =
        create_voucher_for_manipulation(data, standard, standard_hash, &alice.signing_key);
    (voucher, standard.clone())
}

fn sign_detached_raw(
    mut sig: VoucherSignature,
    sk: &ed25519_dalek::SigningKey,
    init_t_id: &str,
) -> VoucherSignature {
    sig.signature_id = sig.calculate_signature_id(init_t_id).unwrap();
    let raw = sign_ed25519(sk, sig.signature_id.as_bytes());
    sig.signature = bs58::encode(raw.to_bytes()).into_string();
    sig
}

#[test]
fn s02_f2_verify_signatures_requires_creator_signature() {
    let (mut voucher, standard) = create_valid_freetaler_voucher_for_s02();
    assert!(validate_voucher_against_standard(&voucher, &standard).is_ok());

    voucher.signatures.retain(|s| s.role != "creator");
    let res_sigs = verify_signatures(&voucher, &standard);
    assert!(
        matches!(
            res_sigs,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidCreatorSignature { .. }
            ))
        ),
        "S02-F2: verify_signatures must reject voucher missing creator signature, got {res_sigs:?}"
    );
    let res_std = validate_voucher_against_standard(&voucher, &standard);
    assert!(
        matches!(
            res_std,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidCreatorSignature { .. }
            ))
        ),
        "S02-F2: validate_voucher_against_standard must reject voucher missing creator signature, got {res_std:?}"
    );
}

#[test]
fn s02_f2_verify_signatures_rejects_mismatched_signature_voucher_id() {
    let (mut voucher, mut standard) = create_valid_freetaler_voucher_for_s02();
    standard.immutable.issuance.allowed_signature_roles = vec!["guarantor".to_string()];
    standard.immutable.issuance.additional_signatures_range = vec![0, 5];

    let bob = &ACTORS.bob.identity;
    let init_t_id = voucher.transactions[0].t_id.clone();
    let bad_sig = sign_detached_raw(
        VoucherSignature {
            voucher_id: "WRONG_VOUCHER_ID".to_string(),
            signature_id: String::new(),
            signer_id: bob.user_id.clone(),
            signature: String::new(),
            signature_time: voucher.creation_date.clone(),
            role: "guarantor".to_string(),
            details: None,
            statement: None,
        },
        &bob.signing_key,
        &init_t_id,
    );
    voucher.signatures.push(bad_sig);

    let res = verify_signatures(&voucher, &standard);
    assert!(
        matches!(
            res,
            Err(VoucherCoreError::Validation(
                ValidationError::MismatchedVoucherIdInSignature { .. }
            ))
        ),
        "S02-F2: verify_signatures must reject mismatched sig.voucher_id, got {res:?}"
    );
}

#[test]
fn s02_f2_verify_signatures_rejects_whitespace_obfuscated_signer_and_creator_ids() {
    let (base_voucher, mut standard) = create_valid_freetaler_voucher_for_s02();
    standard.immutable.issuance.allowed_signature_roles = vec!["guarantor".to_string()];
    standard.immutable.issuance.additional_signatures_range = vec![0, 5];

    let bob = &ACTORS.bob.identity;
    let init_t_id = base_voucher.transactions[0].t_id.clone();

    // Case A: whitespace-obfuscated guarantor signer_id
    let mut v_ws_signer = base_voucher.clone();
    let ws_sig = sign_detached_raw(
        VoucherSignature {
            voucher_id: base_voucher.voucher_id.clone(),
            signature_id: String::new(),
            signer_id: format!(" {}\n", bob.user_id),
            signature: String::new(),
            signature_time: base_voucher.creation_date.clone(),
            role: "guarantor".to_string(),
            details: None,
            statement: None,
        },
        &bob.signing_key,
        &init_t_id,
    );
    v_ws_signer.signatures.push(ws_sig);
    let ws_signer_res = verify_signatures(&v_ws_signer, &standard);
    assert!(
        matches!(
            ws_signer_res,
            Err(VoucherCoreError::Validation(ValidationError::InvalidCreatorId(ref msg)))
                if msg.contains("canonical identity grammar")
        ),
        "S02-F2: verify_signatures must reject whitespace-obfuscated signer_id, got: {ws_signer_res:?}"
    );

    // Case B: whitespace-obfuscated creator_profile.id
    let mut v_ws_creator = base_voucher;
    let orig_creator_id = v_ws_creator.creator_profile.id.clone().unwrap();
    v_ws_creator.creator_profile.id = Some(format!(" {}", orig_creator_id));
    let ws_creator_res = verify_signatures(&v_ws_creator, &standard);
    assert!(
        matches!(
            ws_creator_res,
            Err(VoucherCoreError::Validation(
                ValidationError::InvalidCreatorId(_)
            ))
        ),
        "S02-F2: verify_signatures must reject whitespace-obfuscated creator_profile.id, got: {ws_creator_res:?}"
    );
}

#[test]
fn s02_f3_detached_signature_rejects_non_canonical_signer_and_creator_role() {
    let (voucher, _) = create_valid_freetaler_voucher_for_s02();
    let bob = &ACTORS.bob.identity;
    let init_t_id = voucher.transactions[0].t_id.clone();

    // Positive control: canonical signer and permitted non-'creator' role must sign & validate.
    let valid_sig = DetachedSignature::Signature(VoucherSignature {
        role: "guarantor".to_string(),
        ..Default::default()
    })
    .complete_and_sign(bob, None, &voucher.voucher_id, &init_t_id)
    .expect("valid guarantor role must sign");
    assert!(
        valid_sig.validate(&init_t_id).is_ok(),
        "valid guarantor detached signature must validate"
    );

    let bob_root_did = bob.user_id.split('@').next_back().unwrap();
    for (bad_signer, expected_err_substr) in [
        (format!("evil@evil@{}", bob.user_id), "Invalid prefix"),
        (format!("bad:000@{}", bob.user_id), "Invalid prefix"),
        (format!("bad:000@{}", bob_root_did), "checksum"),
        (format!(" {}\n", bob.user_id), "whitespace"),
    ] {
        let sig = sign_detached_raw(
            VoucherSignature {
                voucher_id: voucher.voucher_id.clone(),
                signature_id: String::new(),
                signer_id: bad_signer.clone(),
                signature: String::new(),
                signature_time: voucher.creation_date.clone(),
                role: "guarantor".to_string(),
                details: None,
                statement: None,
            },
            &bob.signing_key,
            &init_t_id,
        );
        let detached = DetachedSignature::Signature(sig);
        let val_res = detached.validate(&init_t_id);
        assert!(
            matches!(
                val_res,
                Err(VoucherCoreError::KeyOrId(ref msg)) if msg.contains(expected_err_substr)
            ),
            "S02-F3: DetachedSignature::validate must reject non-canonical signer_id '{bad_signer}' with '{expected_err_substr}', got: {val_res:?}"
        );
    }

    // Forbidden roles: "creator" and empty/whitespace
    for bad_role in ["creator", "", "   "] {
        let sig_for_sign = DetachedSignature::Signature(VoucherSignature {
            role: bad_role.to_string(),
            ..Default::default()
        });
        let sign_res = sig_for_sign.complete_and_sign(bob, None, &voucher.voucher_id, &init_t_id);
        assert!(
            matches!(
                sign_res,
                Err(VoucherCoreError::MismatchedSignatureData(ref msg))
                    if msg.contains("non-'creator' role")
            ),
            "S02-F3: complete_and_sign must reject role '{bad_role}' with MismatchedSignatureData, got: {sign_res:?}"
        );

        let crafted = sign_detached_raw(
            VoucherSignature {
                voucher_id: voucher.voucher_id.clone(),
                signature_id: String::new(),
                signer_id: bob.user_id.clone(),
                signature: String::new(),
                signature_time: voucher.creation_date.clone(),
                role: bad_role.to_string(),
                details: None,
                statement: None,
            },
            &bob.signing_key,
            &init_t_id,
        );
        let val_role_res = DetachedSignature::Signature(crafted).validate(&init_t_id);
        assert!(
            matches!(
                val_role_res,
                Err(VoucherCoreError::MismatchedSignatureData(ref msg))
                    if msg.contains("non-'creator' role")
            ),
            "S02-F3: validate must reject role '{bad_role}' with MismatchedSignatureData, got: {val_role_res:?}"
        );
    }
}

#[test]
fn s02_f3_complete_and_sign_merges_all_public_profile_fields() {
    let (voucher, _) = create_valid_freetaler_voucher_for_s02();
    let bob = &ACTORS.bob.identity;
    let init_t_id = voucher.transactions[0].t_id.clone();

    let initial = DetachedSignature::Signature(VoucherSignature {
        role: "guarantor".to_string(),
        details: Some(PublicProfile {
            protocol_version: Some("v0".to_string()),
            id: Some("old-id".to_string()),
            gender: Some("1".to_string()),
            service_offer: Some("old-offer".to_string()),
            needs: Some("old-needs".to_string()),
            picture_url: Some("https://old.example/pic.png".to_string()),
            ..Default::default()
        }),
        ..Default::default()
    });

    let incoming = PublicProfile {
        protocol_version: Some("v1".to_string()),
        id: Some("new-id".to_string()),
        service_offer: Some("new-offer".to_string()),
        needs: Some("new-needs".to_string()),
        picture_url: Some("https://new.example/pic.png".to_string()),
        ..Default::default()
    };

    let signed = initial
        .complete_and_sign(bob, Some(incoming), &voucher.voucher_id, &init_t_id)
        .expect("complete_and_sign must succeed");
    let merged = signed
        .inner()
        .details
        .as_ref()
        .expect("merged details must be present");

    assert_eq!(merged.protocol_version.as_deref(), Some("v1"));
    assert_eq!(merged.id.as_deref(), Some("new-id"));
    assert_eq!(merged.service_offer.as_deref(), Some("new-offer"));
    assert_eq!(merged.needs.as_deref(), Some("new-needs"));
    assert_eq!(
        merged.picture_url.as_deref(),
        Some("https://new.example/pic.png")
    );
    assert_eq!(
        merged.gender.as_deref(),
        Some("1"),
        "Existing field when incoming is None must be preserved"
    );
}

#[test]
fn s02_f4_ephemeral_key_debug_redacts_secret_scalar_and_input_seed() {
    let (_, owner_sk) = generate_ed25519_keypair_for_tests(Some("s02-f4-owner"));
    let seed = [0xA5u8; 32];
    let stealth_key =
        derive_owned_ephemeral_key(&owner_sk, &seed).expect("derive_owned_ephemeral_key failed");

    let dbg_stealth = format!("{:?}", stealth_key);
    assert!(
        dbg_stealth.contains("REDACTED"),
        "S02-F4: EphemeralKey::Stealth Debug output must redact secret material, got: {dbg_stealth}"
    );
    assert!(
        !dbg_stealth.contains("165, 165, 165"),
        "S02-F4: EphemeralKey::Stealth Debug leaked raw input_seed bytes: {dbg_stealth}"
    );
    assert!(
        !dbg_stealth.contains("input_seed: ["),
        "S02-F4: EphemeralKey::Stealth Debug leaked input_seed array: {dbg_stealth}"
    );

    let std_key = EphemeralKey::from_signing_key(owner_sk);
    let dbg_std = format!("{:?}", std_key);
    assert!(
        dbg_std.contains("REDACTED"),
        "S02-F4: EphemeralKey::Standard Debug output must redact secret material, got: {dbg_std}"
    );
}

#[test]
fn s02_f4_decrypt_symmetric_password_rejects_empty_password() {
    let (ct, salt) = encrypt_symmetric_password(b"confidential", "pin1234").unwrap();
    let err = decrypt_symmetric_password(&ct, "", &salt)
        .expect_err("S02-F4: decrypt_symmetric_password must reject empty password");
    match err {
        VoucherCoreError::Crypto(msg) => {
            assert!(
                msg.to_lowercase().contains("empty"),
                "Expected empty-password Crypto error, got: {msg}"
            );
        }
        other => panic!("Expected VoucherCoreError::Crypto, got: {other:?}"),
    }

    // Even when ciphertext was sealed under PBKDF2("", salt), decrypt_symmetric_password must fail closed.
    let mut empty_key = [0u8; 32];
    pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha512>>(b"", &salt, 1, &mut empty_key).unwrap();
    let forged_ct = encrypt_data(&empty_key, b"forged-empty-pw-payload").unwrap();
    let empty_pw_res = decrypt_symmetric_password(&forged_ct, "", &salt);
    assert!(
        matches!(
            empty_pw_res,
            Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("Password cannot be empty")
        ),
        "S02-F4: decrypt_symmetric_password must fail closed on empty password, got: {empty_pw_res:?}"
    );
}

#[test]
fn s02_f5_curve_point_firewall_rejects_identity_and_torsion_keys() {
    let mut order2_bytes = [0xffu8; 32];
    order2_bytes[0] = 0xec;
    order2_bytes[31] = 0x7f;

    let mut identity_bytes = [0u8; 32];
    identity_bytes[0] = 0x01;

    for (label, bytes) in [("order-2", order2_bytes), ("identity", identity_bytes)] {
        let weak_pk = EdPublicKey::from_bytes(&bytes)
            .unwrap_or_else(|_| panic!("{label} must deserialize as EdPublicKey bytes"));
        let curve_res = ed25519_pk_to_curve_point(&weak_pk);
        assert!(
            matches!(
                curve_res,
                Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("prime-order")
            ),
            "S02-F5: ed25519_pk_to_curve_point must reject {label} point, got: {curve_res:?}"
        );
        let stealth_res = derive_stealth_output_pair(&weak_pk, &[7u8; 32]);
        assert!(
            matches!(
                stealth_res,
                Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("prime-order")
            ),
            "S02-F5: derive_stealth_output_pair must reject {label} point, got: {stealth_res:?}"
        );
        let uid_res = create_user_id(&weak_pk, None);
        assert!(
            matches!(
                uid_res,
                Err(ValidationError::InvalidCreatorId(ref msg)) if msg.contains("prime-order")
            ),
            "S02-F5: create_user_id must reject {label} point, got: {uid_res:?}"
        );
    }
}

#[test]
fn s02_f5_from_stealth_scalar_rejects_mismatched_and_zero_scalar() {
    let blind = Scalar::ONE;
    let commit = ED25519_BASEPOINT_POINT;
    let zero_res = EphemeralKey::from_stealth_components(
        Scalar::ZERO,
        blind,
        ED25519_BASEPOINT_POINT,
        commit,
        [1u8; 32],
    );
    assert!(
        matches!(
            zero_res,
            Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("Invalid stealth scalars")
        ),
        "S02-F5: from_stealth_components must reject Scalar::ZERO, got: {zero_res:?}"
    );
    let mismatch_res = EphemeralKey::from_stealth_components(
        Scalar::from(2u64),
        blind,
        ED25519_BASEPOINT_POINT,
        commit,
        [1u8; 32],
    );
    assert!(
        matches!(
            mismatch_res,
            Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("Invalid stealth scalars")
        ),
        "S02-F5: from_stealth_components must reject mismatched scalar and public_point, got: {mismatch_res:?}"
    );
    let valid_res = EphemeralKey::from_stealth_components(
        Scalar::from(2u64),
        blind,
        Scalar::from(2u64) * ED25519_BASEPOINT_POINT,
        commit,
        [1u8; 32],
    );
    assert!(
        valid_res.is_ok(),
        "Positive control: matching prime-order stealth scalar, blinding scalar, and points must succeed: {:?}",
        valid_res.err()
    );
}

#[test]
fn s02_f5_sign_ed25519_scalar_binds_public_point_into_nonce() {
    let x = Scalar::from(42u64);
    let p1 = x * ED25519_BASEPOINT_POINT;
    let p2 = (x + Scalar::ONE) * ED25519_BASEPOINT_POINT;
    let msg = b"same-msg";

    let sig1 = sign_ed25519_scalar(&x, &p1, msg);
    let sig2 = sign_ed25519_scalar(&x, &p2, msg);
    assert_ne!(
        sig1.r_bytes(),
        sig2.r_bytes(),
        "S02-F5: sign_ed25519_scalar nonce R must commit to public_point to prevent key-substitution scalar recovery"
    );

    let pk1 = EdPublicKey::from_bytes(&p1.compress().to_bytes()).unwrap();
    assert!(verify_ed25519(&pk1, msg, &sig1));
}

#[test]
fn s02_f6_pre_decode_dos_guards_reject_oversized_inputs() {
    let huge_b58 = "1".repeat(100_000);
    let huge_did = format!("did:key:z{}", huge_b58);

    let res_pk = get_pubkey_from_user_id(&huge_did);
    assert!(
        matches!(res_pk, Err(GetPubkeyError::InvalidLength(len)) if len == huge_did.len()),
        "S02-F6: get_pubkey_from_user_id must reject oversized DID input, got: {res_pk:?}"
    );
    let res_val_uid = ValidatedUserId::parse(&huge_did);
    assert!(
        matches!(res_val_uid, Err(GetPubkeyError::InvalidLength(len)) if len == huge_did.len()),
        "S02-F6: ValidatedUserId::parse must reject oversized DID input, got: {res_val_uid:?}"
    );
    assert!(
        !validate_user_id(&huge_did),
        "S02-F6: validate_user_id must reject oversized DID input"
    );
    let res_ds = get_ds_tag(&huge_b58, &huge_b58);
    assert!(
        matches!(
            res_ds,
            Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("maximum Base58 length")
        ),
        "S02-F6: get_ds_tag must reject oversized Base58 inputs, got: {res_ds:?}"
    );

    let (pk, sk) = generate_ed25519_keypair_for_tests(Some("s02-f6-recipient"));
    let uid = create_user_id(&pk, None).unwrap();
    let res_guard = decrypt_recipient_payload(&"A".repeat(100_000), &sk, &uid);
    assert!(
        matches!(
            res_guard,
            Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("maximum allowed length")
        ),
        "S02-F6: decrypt_recipient_payload must reject oversized Base64 guard, got: {res_guard:?}"
    );
}

fn make_bundle_header(bundle_id: &str, timestamp: &str) -> TransactionBundleHeader {
    TransactionBundleHeader {
        bundle_id: bundle_id.to_string(),
        sender_id: "sender".to_string(),
        recipient_id: "recipient".to_string(),
        voucher_ids: vec!["v1".to_string()],
        timestamp: timestamp.to_string(),
        notes: None,
        sender_signature: "sig".to_string(),
        direction: TransactionDirection::Sent,
        sender_profile_name: None,
    }
}

#[test]
fn s02_f7_bundle_metadata_store_evicts_by_chronological_instant_and_enforces_cap() {
    // 1. Mixed UTC offset ordering (-05:00 vs Z)
    let mut store = BundleMetadataStore::default();
    store.insert(make_bundle_header("older_utc", "2026-01-01T12:00:00Z"));
    store.insert(make_bundle_header(
        "newer_offset",
        "2026-01-01T10:00:00-05:00",
    ));
    for i in 0..(MAX_BUNDLE_HISTORY - 2) {
        store.insert(make_bundle_header(
            &format!("fill_{:04}", i),
            &format!("2026-06-01T{:02}:{:02}:00Z", i / 60, i % 60),
        ));
    }
    assert_eq!(store.history.len(), MAX_BUNDLE_HISTORY);
    store.insert(make_bundle_header("newest", "2026-07-01T00:00:00Z"));
    assert_eq!(store.history.len(), MAX_BUNDLE_HISTORY);
    assert!(
        !store.history.contains_key("older_utc"),
        "S02-F7: older_utc (12:00Z) must be evicted before newer_offset (15:00Z)"
    );
    assert!(
        store.history.contains_key("newer_offset"),
        "S02-F7: newer_offset (10:00-05:00 == 15:00Z) must be retained"
    );

    // 2. Fractional second ordering (.5Z vs Z, where ASCII '.' < 'Z')
    let mut frac_store = BundleMetadataStore::default();
    frac_store.insert(make_bundle_header("older_sec", "2026-01-01T12:00:00Z"));
    frac_store.insert(make_bundle_header("newer_frac", "2026-01-01T12:00:00.5Z"));
    for i in 0..(MAX_BUNDLE_HISTORY - 2) {
        frac_store.insert(make_bundle_header(
            &format!("frac_{:04}", i),
            &format!("2026-06-01T{:02}:{:02}:00Z", i / 60, i % 60),
        ));
    }
    frac_store.insert(make_bundle_header("frac_new", "2026-07-01T00:00:00Z"));
    assert!(
        !frac_store.history.contains_key("older_sec"),
        "S02-F7: older_sec (12:00:00Z) must be evicted before newer_frac (12:00:00.5Z)"
    );
    assert!(
        frac_store.history.contains_key("newer_frac"),
        "S02-F7: newer_frac (12:00:00.5Z) must be retained"
    );

    // 3. Oversized deserialized store shrinks back to MAX_BUNDLE_HISTORY
    let mut oversized_store = BundleMetadataStore::default();
    for i in 0..(MAX_BUNDLE_HISTORY + 5) {
        oversized_store.history.insert(
            format!("pre_{:04}", i),
            make_bundle_header(
                &format!("pre_{:04}", i),
                &format!("2026-06-01T{:02}:{:02}:00Z", i / 60, i % 60),
            ),
        );
    }
    assert_eq!(oversized_store.history.len(), MAX_BUNDLE_HISTORY + 5);
    oversized_store.insert(make_bundle_header("cap_new", "2026-07-01T00:00:00Z"));
    assert_eq!(
        oversized_store.history.len(),
        MAX_BUNDLE_HISTORY,
        "S02-F7: oversized deserialized store must shrink back to MAX_BUNDLE_HISTORY"
    );

    // 4. Deterministic tie-breaking by bundle_id on equal timestamps
    let mut tie_store = BundleMetadataStore::default();
    tie_store.insert(make_bundle_header("tie_b", "2026-01-01T00:00:00Z"));
    tie_store.insert(make_bundle_header("tie_a", "2026-01-01T00:00:00Z"));
    for i in 0..(MAX_BUNDLE_HISTORY - 2) {
        tie_store.insert(make_bundle_header(
            &format!("tfill_{:04}", i),
            &format!("2026-06-01T{:02}:{:02}:00Z", i / 60, i % 60),
        ));
    }
    tie_store.insert(make_bundle_header("tie_new", "2026-07-01T00:00:00Z"));
    assert!(
        !tie_store.history.contains_key("tie_a"),
        "S02-F7: equal-timestamp tie must deterministically evict smaller bundle_id ('tie_a')"
    );
    assert!(tie_store.history.contains_key("tie_b"));
}

#[test]
fn s02_f8_secure_container_open_optional_identity_enforces_asymmetric_guard() {
    let alice = &ACTORS.alice.identity;
    let payload = b"s02-f8 standard container payload";

    // 1. Symmetric containers open with None identity when valid password is provided.
    let sym = SecureContainer::seal(
        alice,
        &ContainerConfig::Password("secret-pass".to_string()),
        payload,
        PayloadType::VoucherStandardDefinition,
    )
    .expect("Symmetric container seal must succeed");
    assert_eq!(sym.et, EncryptionType::Symmetric);
    let sym_opened = sym
        .open(None, Some("secret-pass"))
        .expect("S02-F8: symmetric container must open with None identity");
    assert_eq!(sym_opened, payload);

    // 2. Cleartext containers open with None identity and None password.
    let clear = SecureContainer::seal(
        alice,
        &ContainerConfig::Cleartext,
        payload,
        PayloadType::VoucherForSigning,
    )
    .expect("Cleartext container seal must succeed");
    assert_eq!(clear.et, EncryptionType::None);
    let clear_opened = clear
        .open(None, None)
        .expect("S02-F8: cleartext container must open with None identity");
    assert_eq!(clear_opened, payload);

    // 3. Asymmetric containers addressed to the former `[0u8; 32]` dummy key
    //    must fail closed when opened without an unlocked identity (`None`).
    let zero_seed_sk = SigningKey::from_bytes(&[0u8; 32]);
    let zero_seed_uid =
        create_user_id(&zero_seed_sk.verifying_key(), None).expect("Zero-seed DID must build");
    let asym = SecureContainer::seal(
        alice,
        &ContainerConfig::TargetDid(zero_seed_uid, PrivacyMode::TrialDecryption),
        payload,
        PayloadType::VoucherStandardDefinition,
    )
    .expect("Asymmetric seal to zero-seed DID must succeed");
    let locked_open_res = asym.open(None, None);
    assert!(
        matches!(
            locked_open_res,
            Err(VoucherCoreError::Crypto(ref msg)) if msg.contains("Recipient identity is required")
        ),
        "S02-F8: locked container open must fail closed for asymmetric payloads, got: {locked_open_res:?}"
    );
}

#[test]
fn s02_f9_get_pubkey_from_user_id_enforces_strict_canonical_validation() {
    let (pk, _) = generate_ed25519_keypair_for_tests(Some("s02-f9-key"));
    let root_id = create_user_id(&pk, None).expect("Root DID creation must succeed");
    let sai_id = create_user_id(&pk, Some("alice-phone")).expect("SAI creation must succeed");

    // 1. Canonical root and prefixed SAIs (including outer paste whitespace) resolve cleanly.
    assert_eq!(
        get_pubkey_from_user_id(&format!("  {}\t\n", root_id)).unwrap(),
        pk
    );
    assert_eq!(
        get_pubkey_from_user_id(&format!("\n {} ", sai_id)).unwrap(),
        pk
    );

    // 2. Hostile / non-canonical encodings must all be rejected with exact variants.
    assert!(matches!(
        get_pubkey_from_user_id(&format!("evil@evil@{}", root_id)),
        Err(GetPubkeyError::InvalidPrefix)
    ));
    assert!(matches!(
        get_pubkey_from_user_id(&format!("alice@{}", root_id)),
        Err(GetPubkeyError::InvalidPrefix)
    ));
    assert!(matches!(
        get_pubkey_from_user_id(&format!("alice:BAD@{}", root_id)),
        Err(GetPubkeyError::InvalidChecksum)
    ));
    assert!(matches!(
        get_pubkey_from_user_id(&format!("{}\n{}", &root_id[..12], &root_id[12..])),
        Err(GetPubkeyError::UnexpectedWhitespace)
    ));
    assert!(matches!(
        get_pubkey_from_user_id(&format!("alice-phone:BAD {}", sai_id)),
        Err(GetPubkeyError::UnexpectedWhitespace)
    ));
}

#[test]
fn s02_f10_evaluate_signature_impact_matches_real_profile_fields_without_false_positives() {
    let mut custom_rules = std::collections::HashMap::new();
    custom_rules.insert(
        "geo_and_address".to_string(),
        DynamicRule {
            expression:
                "Voucher.signatures.exists(s, has(s.details) && has(s.details.geo) && '52.52:13.4:5' in s.details.geo && s.details['address'] == 'Berlin')"
                    .to_string(),
            message: "Geo region and address required.".to_string(),
        },
    );
    custom_rules.insert(
        "age_and_gender_trap".to_string(),
        DynamicRule {
            expression:
                "Voucher.signatures.exists(s, has(s.details) && has(s.details.message) && has(s.details.gender_extra) && s.details.message == 'storage')"
                    .to_string(),
            message: "Synthetic field names should not trigger unrelated hints.".to_string(),
        },
    );

    let mut issuance = ImmutableIssuance::default();
    issuance.allowed_signature_roles = vec!["guarantor".to_string()];

    let standard = VoucherStandardDefinition {
        immutable: ImmutableZone {
            identity: ImmutableIdentity {
                uuid: "s02-f10-uuid".to_string(),
                ..Default::default()
            },
            blueprint: ImmutableBlueprint::default(),
            features: ImmutableFeatures::default(),
            issuance,
            custom_rules,
        },
        ..Default::default()
    };

    let voucher = Voucher {
        voucher_id: "s02-f10-vid".to_string(),
        ..Default::default()
    };

    let impact = evaluate_signature_impact(
        &voucher,
        &standard,
        "guarantor",
        None,
        Some(&PublicProfile::default()),
    )
    .expect("evaluate_signature_impact must succeed");

    assert!(
        impact.gentle_hints.iter().any(|h| h.contains("geo")),
        "S02-F10: expected hint for real field 'geo', got {:?}",
        impact.gentle_hints
    );
    assert!(
        impact.gentle_hints.iter().any(|h| h.contains("address")),
        "S02-F10: expected hint for bracket-accessed real field 'address', got {:?}",
        impact.gentle_hints
    );
    assert!(
        !impact
            .gentle_hints
            .iter()
            .any(|h| h.contains("age") || h.contains("location") || h.contains("gender")),
        "S02-F10: unexpected false-positive hints in {:?}",
        impact.gentle_hints
    );
}
