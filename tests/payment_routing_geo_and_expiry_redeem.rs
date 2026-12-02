use chrono::{Duration, Utc};
use human_money_core::L2TransferMode;
use human_money_core::error::{ValidationError, VoucherCoreError, WalletError};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::signature::DetachedSignature;
use human_money_core::models::voucher::{
    CONSOLIDATION_ZONE_THRESHOLD, Collateral, NewVoucherData, Transaction, ValueDefinition,
    Voucher, VoucherSignature, VoucherStandard,
};
use human_money_core::services::crypto::{
    decode_bs58_fixed, derive_ephemeral_key_pair, derive_holder_ephemeral_key, get_hash,
    get_hash_from_slices, get_prefix_from_user_id, sign_ed25519,
};
use human_money_core::services::geo::{
    canonicalize_geo_circle, compute_geo_proximity, haversine_km, parse_geo_circle,
};
use human_money_core::services::utils::{
    add_iso8601_duration, parse_timestamp_ms, to_canonical_json,
};
use human_money_core::services::voucher_validation::{
    validate_voucher_against_standard, validate_voucher_structure, verify_signatures,
};
use human_money_core::set_signature_bypass;
use human_money_core::test_utils::{
    ACTORS, MINUTO_STANDARD, REGULAR_TEST_STANDARD, create_custom_standard, setup_in_memory_wallet,
};
use human_money_core::wallet::coin_selection::{StandardSelectionRules, rank_vouchers_with_rules};
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use rand::RngCore;
use rust_decimal_macros::dec;
use std::collections::HashMap;

fn make_regular_voucher(
    creator: &human_money_core::models::profile::UserIdentity,
    geo: Vec<String>,
) -> Voucher {
    set_signature_bypass(false);
    let (std_def, std_hash) = &*REGULAR_TEST_STANDARD;
    let data = NewVoucherData {
        validity_duration: Some("P2Y".to_string()),
        nominal_value: ValueDefinition {
            amount: "100".to_string(),
            unit: std_def.immutable.blueprint.unit.clone(),
            abbreviation: std_def.immutable.blueprint.abbreviation.clone(),
            description: None,
        },
        creator_profile: PublicProfile {
            id: Some(creator.user_id.clone()),
            first_name: Some("Alice".to_string()),
            last_name: Some("Tester".to_string()),
            geo,
            ..Default::default()
        },
        ..Default::default()
    };
    Voucher::create(creator, std_def, std_hash, data).expect("creating valid voucher")
}

#[test]
fn test_public_profile_geo_validation_on_voucher_and_detached_signature() {
    set_signature_bypass(false);
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let (std_def, std_hash) = &*REGULAR_TEST_STANDARD;

    // Valid: 0..=3 canonical geo circles (`lat:lon:radius_km`)
    let valid_v = make_regular_voucher(
        alice,
        vec![
            "51.11:10.95:5".into(),
            "-33.87:151.21:20".into(),
            "0:0:1".into(),
        ],
    );
    validate_voucher_against_standard(&valid_v, std_def)
        .expect("valid geo must pass L1 validation");

    let valid_edge = make_regular_voucher(alice, vec!["90:180:500".into(), "-90:-0.05:1".into()]);
    validate_voucher_against_standard(&valid_edge, std_def)
        .expect("boundary canonical geo must pass L1 validation");

    // Invalid: geohashes, non-canonical trailing zeros, -0, leading zeros, +, >2 decimals, -180 lon,
    // out-of-range lat/lon/radius, duplicates, >3 entries, free text
    let invalid_cases: Vec<Vec<String>> = vec![
        vec!["Berlin".into()],
        vec!["u1pf".into()],
        vec!["u33dc".into()],
        vec!["51.10:10.90:5".into()],
        vec!["51.0:10:5".into()],
        vec!["-0:10:5".into()],
        vec!["-0.00:10:5".into()],
        vec!["051.1:10:5".into()],
        vec!["+51.1:10:5".into()],
        vec![".5:10:5".into()],
        vec!["51.:10:5".into()],
        vec!["51.111:10.95:5".into()],
        vec!["90.01:10:5".into()],
        vec!["-90.01:10:5".into()],
        vec!["51.1:-180:5".into()],
        vec!["51.1:180.01:5".into()],
        vec!["51.1:10.9:0".into()],
        vec!["51.1:10.9:501".into()],
        vec!["51.1:10.9:05".into()],
        vec!["51.1:10.9:5:1".into()],
        vec!["51.11:10.95:5".into(), "51.11:10.95:5".into()],
        vec![
            "51:10:5".into(),
            "52:11:5".into(),
            "53:12:5".into(),
            "54:13:5".into(),
        ],
    ];

    for bad_geo in invalid_cases {
        let bad_data = NewVoucherData {
            validity_duration: Some("P2Y".to_string()),
            nominal_value: ValueDefinition {
                amount: "100".to_string(),
                unit: std_def.immutable.blueprint.unit.clone(),
                abbreviation: std_def.immutable.blueprint.abbreviation.clone(),
                description: None,
            },
            creator_profile: PublicProfile {
                id: Some(alice.user_id.clone()),
                geo: bad_geo.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        let create_err = Voucher::create(alice, std_def, std_hash, bad_data)
            .expect_err("invalid creator_profile.geo must fail Voucher::create");
        assert!(
            matches!(
                create_err,
                VoucherCoreError::Validation(ValidationError::InvalidGeo(_))
            ),
            "Expected InvalidGeo for {:?}, got {:?}",
            bad_geo,
            create_err
        );

        // Also ensure L1 structure validation rejects invalid creator geo strictly with InvalidGeo
        // (recomputing voucher_id so verify_voucher_hash does not mask validate_geo).
        let mut tampered_v = valid_v.clone();
        tampered_v.transactions.clear();
        tampered_v.signatures.clear();
        tampered_v.voucher_id.clear();
        tampered_v.creator_profile.geo = bad_geo.clone();
        tampered_v.voucher_id = get_hash(to_canonical_json(&tampered_v).unwrap());
        let val_err = validate_voucher_structure(&tampered_v, std_def).unwrap_err();
        assert!(
            matches!(
                val_err,
                VoucherCoreError::Validation(ValidationError::InvalidGeo(_))
            ),
            "Expected strict InvalidGeo rejection for {:?}, got {:?}",
            bad_geo,
            val_err
        );

        // Also ensure L1 signature verification rejects invalid guarantor details.geo strictly with InvalidGeo.
        let mut sig_tampered_v = valid_v.clone();
        let mut bad_sig = sig_tampered_v.signatures[0].clone();
        bad_sig.signer_id = bob.user_id.clone();
        bad_sig.role = "guarantor".to_string();
        bad_sig.details = Some(PublicProfile {
            id: Some(bob.user_id.clone()),
            geo: bad_geo.clone(),
            ..Default::default()
        });
        sig_tampered_v.signatures.push(bad_sig);
        let sig_val_err = verify_signatures(&sig_tampered_v, std_def).unwrap_err();
        assert!(
            matches!(
                sig_val_err,
                VoucherCoreError::Validation(ValidationError::InvalidGeo(_))
            ),
            "Expected strict InvalidGeo from verify_signatures for {:?}, got {:?}",
            bad_geo,
            sig_val_err
        );

        // Also ensure DetachedSignature rejects invalid guarantor geo
        let detached = DetachedSignature::Signature(VoucherSignature {
            role: "guarantor".to_string(),
            ..Default::default()
        });
        let sig_err = detached
            .complete_and_sign(
                bob,
                Some(PublicProfile {
                    id: Some(bob.user_id.clone()),
                    geo: bad_geo.clone(),
                    ..Default::default()
                }),
                &valid_v.voucher_id,
                &valid_v.transactions[0].t_id,
            )
            .unwrap_err();
        assert!(
            matches!(
                sig_err,
                VoucherCoreError::Validation(ValidationError::InvalidGeo(_))
            ),
            "Expected InvalidGeo on DetachedSignature for {:?}, got {:?}",
            bad_geo,
            sig_err
        );
    }
}

#[test]
fn test_geo_coarse_cap_radius_tiers_gebesee_symmetry_and_antimeridian_pole_safety() {
    // 1. Coarse-voucher exploit cap: r=300 km <= 0.33, r=80 km <= 0.75, r=5 vs r=20 vs r=25 == 1.00
    let h_macro = compute_geo_proximity(&["51.11:10.93:5".into()], &["51:11:300".into()], 1.0);
    assert!(
        h_macro <= 0.33 + 1e-12,
        "r=300 km must be capped at 0.33, got {}",
        h_macro
    );
    let s_geo_macro = (900.0 * h_macro).round() as i64;
    assert!(
        s_geo_macro <= 297,
        "s_geo for r=300 km must be <= 297, got {}",
        s_geo_macro
    );

    let h_mid_edge =
        compute_geo_proximity(&["51.11:10.93:5".into()], &["51.11:10.93:100".into()], 1.0);
    assert!(
        (h_mid_edge - 0.75).abs() < 1e-12,
        "r=100 km exact match must be 0.75, got {}",
        h_mid_edge
    );
    let h_mid_over =
        compute_geo_proximity(&["51.11:10.93:5".into()], &["51.11:10.93:101".into()], 1.0);
    assert!(
        (h_mid_over - 0.33).abs() < 1e-12,
        "r=101 km exact match must drop to 0.33, got {}",
        h_mid_over
    );

    // 2. Local tier fairness: r=5, r=20, and r=25 at identical center all yield h_max = 1.00; r=26 drops to 0.75
    for r in [5, 20, 25] {
        let h_local = compute_geo_proximity(
            &[format!("51.11:10.93:{r}")],
            &[format!("51.11:10.93:{r}")],
            1.0,
        );
        assert!(
            (h_local - 1.0).abs() < 1e-12,
            "r={r} km exact match must be 1.0, got {}",
            h_local
        );
    }
    let h_26 = compute_geo_proximity(&["51.11:10.93:5".into()], &["51.11:10.93:26".into()], 1.0);
    assert!(
        (h_26 - 0.75).abs() < 1e-12,
        "r=26 km must cap at 0.75, got {}",
        h_26
    );

    // 3. Gebesee symmetry regression: smooth decay for 5 km circles & symmetric 300 km macro coverage
    let gebesee = vec!["51.11:10.93:5".to_string()];
    let h_erfurt = compute_geo_proximity(&gebesee, &["50.98:11.03:5".into()], 1.0);
    let h_weimar = compute_geo_proximity(&gebesee, &["50.98:11.33:5".into()], 1.0);
    let h_jena = compute_geo_proximity(&gebesee, &["50.93:11.59:5".into()], 1.0);
    let h_munich = compute_geo_proximity(&gebesee, &["48.14:11.58:5".into()], 1.0);
    assert!((h_erfurt - 0.9776).abs() < 0.005 && h_erfurt > h_weimar);
    assert!((h_weimar - 0.7762).abs() < 0.005 && h_weimar > h_jena);
    assert!((h_jena - 0.4961).abs() < 0.005 && h_jena > h_munich);
    assert!(h_munich < 0.02);

    // Macro circle centered near Gebesee covers Erfurt and Jena symmetrically with full tier cap (0.33)
    let macro_thuringia = vec!["51:11:300".to_string()];
    let h_macro_ef = compute_geo_proximity(&macro_thuringia, &["50.98:11.03:5".into()], 1.0);
    let h_macro_jena = compute_geo_proximity(&macro_thuringia, &["50.93:11.59:5".into()], 1.0);
    assert!((h_macro_ef - 0.33).abs() < 1e-12);
    assert!((h_macro_jena - 0.33).abs() < 1e-12);

    // 4. Canonicalizer normalization & non-finite guards
    assert_eq!(
        canonicalize_geo_circle(-0.001, -180.0, 20).as_deref(),
        Some("0:180:20")
    );
    assert_eq!(
        canonicalize_geo_circle(51.1001, 10.9001, 5).as_deref(),
        Some("51.1:10.9:5")
    );
    assert_eq!(canonicalize_geo_circle(51.11, 10.93, 0), None);
    assert_eq!(canonicalize_geo_circle(51.11, 10.93, 501), None);
    assert_eq!(canonicalize_geo_circle(f64::NAN, 10.93, 5), None);
    assert_eq!(canonicalize_geo_circle(51.11, f64::INFINITY, 5), None);

    // 5. Empty/invalid/zero-multiplier guards on compute_geo_proximity
    assert_eq!(compute_geo_proximity(&[], &["51:11:5".into()], 1.0), 0.0);
    assert_eq!(compute_geo_proximity(&["51:11:5".into()], &[], 1.0), 0.0);
    assert_eq!(
        compute_geo_proximity(&["51:11:5".into()], &["51:11:5".into()], 0.0),
        0.0
    );
    assert_eq!(
        compute_geo_proximity(&["bad".into()], &["51:11:5".into()], 1.0),
        0.0
    );
    assert_eq!(
        compute_geo_proximity(&["51:11:5".into()], &["bad".into()], 1.0),
        0.0
    );

    // 6. Antimeridian wrap & antipodes: 179.5° vs -179.5° is 1° (~111 km), 0° vs 180° is half-circumference (~20,015 km)
    let dist_antimeridian = haversine_km(0.0, 179.5, 0.0, -179.5);
    assert!(
        (dist_antimeridian - 111.19).abs() < 2.0,
        "Antimeridian distance must wrap to ~111 km, got {}",
        dist_antimeridian
    );
    let dist_antipode = haversine_km(0.0, 0.0, 0.0, 180.0);
    assert!(
        (dist_antipode - std::f64::consts::PI * 6371.0).abs() < 1.0,
        "Antipode distance must be half Earth circumference, got {}",
        dist_antipode
    );
    let g_east = parse_geo_circle("0:179.5:5").unwrap();
    let g_west = parse_geo_circle("0:-179.5:5").unwrap();
    assert!(haversine_km(g_east.lat, g_east.lon, g_west.lat, g_west.lon) < 120.0);

    // 7. Pole stability: no NaN near ±90°
    let dist_pole = haversine_km(89.9999, -179.9, 89.9999, 179.9);
    assert!(dist_pole.is_finite() && dist_pole < 1.0);
    let h_pole = compute_geo_proximity(&["90:180:5".into()], &["-90:180:5".into()], 1.0);
    assert!(h_pole.is_finite() && (0.0..=1.0).contains(&h_pole));
}

#[allow(clippy::too_many_arguments)]
fn build_synthetic_voucher(
    voucher_id: &str,
    std_uuid: &str,
    creator_id: &str,
    guarantor_id: Option<&str>,
    prev_sender_id: &str,
    valid_until: &str,
    tx_count: usize,
    creator_geo: Vec<String>,
    guarantor_geo: Vec<String>,
) -> Voucher {
    let mut v = Voucher::default();
    v.voucher_id = voucher_id.to_string();
    v.voucher_standard.uuid = std_uuid.to_string();
    v.nominal_value.amount = "20.00".to_string();
    v.creation_date = "2024-01-01T00:00:00Z".to_string();
    v.valid_until = valid_until.to_string();
    v.creator_profile.id = Some(creator_id.to_string());
    v.creator_profile.geo = creator_geo;

    if let Some(gid) = guarantor_id {
        v.signatures.push(VoucherSignature {
            role: "guarantor".to_string(),
            signer_id: gid.to_string(),
            details: if guarantor_geo.is_empty() {
                None
            } else {
                Some(PublicProfile {
                    geo: guarantor_geo,
                    ..Default::default()
                })
            },
            ..Default::default()
        });
    }

    for i in 0..tx_count {
        let is_last = i + 1 == tx_count;
        v.transactions.push(Transaction {
            t_id: get_hash(format!("{}-{}", voucher_id, i)),
            t_type: if i == 0 {
                "init".into()
            } else {
                "transfer".into()
            },
            t_time: "2024-06-01T00:00:00Z".to_string(),
            sender_id: Some(if is_last {
                prev_sender_id.to_string()
            } else {
                creator_id.to_string()
            }),
            sender_identity_signature: Some("sig".to_string()),
            recipient_id: "dummy".to_string(),
            amount: "20.00".to_string(),
            ..Default::default()
        });
    }
    v
}

#[test]
fn test_v8_closure_hierarchy_firewall_filter_and_newcomer_protection() {
    let alice = &ACTORS.alice.identity;
    let bob_id = ACTORS.bob.identity.user_id.clone();
    let charlie_id = ACTORS.charlie.identity.user_id.clone();
    let g1_id = ACTORS.guarantor1.identity.user_id.clone();

    let mut wallet = setup_in_memory_wallet(alice);
    let std_uuid = "std-v8".to_string();

    let now = Utc::now();
    let vu_normal = (now + Duration::days(365)).to_rfc3339();
    let vu_in_fw = (now + Duration::days(30)).to_rfc3339();
    let vu_expired = (now - Duration::days(1)).to_rfc3339();

    let mut rules = HashMap::new();
    rules.insert(
        std_uuid.clone(),
        StandardSelectionRules {
            allow_partial_transfers: true,
            min_transfer_amount: None,
            issuance_minimum_validity_duration: Some("P3M".to_string()),
        },
    );

    wallet.add_voucher_instance(
        "01-creator-fw".into(),
        build_synthetic_voucher(
            "v1",
            &std_uuid,
            &bob_id,
            None,
            &charlie_id,
            &vu_in_fw,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "02-creator".into(),
        build_synthetic_voucher(
            "v2",
            &std_uuid,
            &bob_id,
            None,
            &charlie_id,
            &vu_normal,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "03-guarantor-fw".into(),
        build_synthetic_voucher(
            "v3",
            &std_uuid,
            &charlie_id,
            Some(&bob_id),
            &charlie_id,
            &vu_in_fw,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "04-guarantor".into(),
        build_synthetic_voucher(
            "v4",
            &std_uuid,
            &charlie_id,
            Some(&bob_id),
            &charlie_id,
            &vu_normal,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "05-boomerang".into(),
        build_synthetic_voucher(
            "v5",
            &std_uuid,
            &charlie_id,
            None,
            &bob_id,
            &vu_normal,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "06-wot".into(),
        build_synthetic_voucher(
            "v6",
            &std_uuid,
            &charlie_id,
            None,
            &g1_id,
            &vu_normal,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "07-geo-creator".into(),
        build_synthetic_voucher(
            "v7",
            &std_uuid,
            &charlie_id,
            None,
            &g1_id,
            &vu_normal,
            2,
            vec!["51.11:10.93:5".into()],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "08-geo-guarantor".into(),
        build_synthetic_voucher(
            "v8",
            &std_uuid,
            &charlie_id,
            Some(&g1_id),
            &g1_id,
            &vu_normal,
            2,
            vec![],
            vec!["51.11:10.93:5".into()],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "09-eigen-fw".into(),
        build_synthetic_voucher(
            "v9",
            &std_uuid,
            &alice.user_id,
            None,
            &alice.user_id,
            &vu_in_fw,
            1,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "10-expired".into(),
        build_synthetic_voucher(
            "v10",
            &std_uuid,
            &bob_id,
            None,
            &charlie_id,
            &vu_expired,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );

    let mut bonuses = HashMap::new();
    bonuses.insert("06-wot".to_string(), 4_000);

    let rec_geo = vec!["51.11:10.93:5".to_string()];
    let ranked = rank_vouchers_with_rules(
        &wallet,
        Some(alice),
        dec!(20),
        Some(&std_uuid),
        None,
        &bob_id,
        Some(&bonuses),
        Some(&rules),
        Some(&rec_geo),
    );

    let order: Vec<&str> = ranked
        .iter()
        .map(|r| r.local_instance_id.as_str())
        .collect();
    assert_eq!(
        order,
        vec![
            "01-creator-fw",
            "03-guarantor-fw",
            "02-creator",
            "04-guarantor",
            "05-boomerang",
            "06-wot",
            "07-geo-creator",
            "08-geo-guarantor",
        ],
        "Full V8_Firewall_Redeem hierarchy and firewall/expiry exclusion failed"
    );
    let pos = |id: &str| order.iter().position(|&x| x == id).unwrap();
    // Same-bucket comparisons validate closure hierarchy directly:
    assert!(pos("01-creator-fw") < pos("03-guarantor-fw"));
    assert!(pos("02-creator") < pos("04-guarantor"));
    assert!(pos("03-guarantor-fw") < pos("04-guarantor"));
    assert_eq!(ranked[pos("01-creator-fw")].breakdown.s_closure, 14_500);
    assert_eq!(ranked[pos("02-creator")].breakdown.s_closure, 11_000);
    assert_eq!(ranked[pos("03-guarantor-fw")].breakdown.s_closure, 10_000);
    assert_eq!(ranked[pos("04-guarantor")].breakdown.s_closure, 8_500);
    assert_eq!(ranked[pos("05-boomerang")].breakdown.s_closure, 8_000);
    assert_eq!(ranked[pos("06-wot")].breakdown.s_wot, 4_000);
    assert_eq!(ranked[pos("07-geo-creator")].breakdown.s_geo, 900);
    assert_eq!(ranked[pos("08-geo-guarantor")].breakdown.s_geo, 765);

    // Newcomer protection: local aging > local fresh > unknown aging (with continuous s_age >= 240)
    let mut w_age = setup_in_memory_wallet(alice);
    let vu_1d = (now + Duration::days(1)).to_rfc3339();
    w_age.add_voucher_instance(
        "local-aging".into(),
        build_synthetic_voucher(
            "va1",
            &std_uuid,
            &charlie_id,
            None,
            &g1_id,
            &vu_1d,
            2,
            vec!["51.11:10.93:5".into()],
            vec![],
        ),
        VoucherStatus::Active,
    );
    w_age.add_voucher_instance(
        "local-fresh".into(),
        build_synthetic_voucher(
            "va2",
            &std_uuid,
            &charlie_id,
            None,
            &g1_id,
            &vu_normal,
            2,
            vec!["51.11:10.93:5".into()],
            vec![],
        ),
        VoucherStatus::Active,
    );
    w_age.add_voucher_instance(
        "unknown-aging".into(),
        build_synthetic_voucher(
            "va3",
            &std_uuid,
            &charlie_id,
            None,
            &g1_id,
            &vu_1d,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    let ranked_age = rank_vouchers_with_rules(
        &w_age,
        Some(alice),
        dec!(20),
        Some(&std_uuid),
        None,
        &bob_id,
        None,
        None,
        Some(&rec_geo),
    );
    let age_order: Vec<&str> = ranked_age
        .iter()
        .map(|r| r.local_instance_id.as_str())
        .collect();
    assert_eq!(
        age_order,
        vec!["local-aging", "local-fresh", "unknown-aging"]
    );
    assert!(
        ranked_age[2].breakdown.s_age >= 240,
        "unknown near-expiry keeps continuous s_age >= 240, got {}",
        ranked_age[2].breakdown.s_age
    );
}

#[test]
fn test_v8_equal_expiry_closure_order_and_consolidation_firewall() {
    let alice = &ACTORS.alice.identity;
    let bob_id = ACTORS.bob.identity.user_id.clone();
    let charlie_id = ACTORS.charlie.identity.user_id.clone();
    let g1_id = ACTORS.guarantor1.identity.user_id.clone();

    let mut wallet = setup_in_memory_wallet(alice);
    let std_uuid = "std-v8-eq".to_string();
    let vu_normal = (Utc::now() + Duration::days(365)).to_rfc3339();
    let rec_geo = vec!["51.11:10.93:5".to_string()];

    // Equal valid_until ensures pure V8 closure order + consolidation firewall exclusion.
    wallet.add_voucher_instance(
        "01-creator-consolidation-fw".into(),
        build_synthetic_voucher(
            "ve1",
            &std_uuid,
            &bob_id,
            None,
            &charlie_id,
            &vu_normal,
            CONSOLIDATION_ZONE_THRESHOLD,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "02-creator".into(),
        build_synthetic_voucher(
            "ve2",
            &std_uuid,
            &bob_id,
            None,
            &charlie_id,
            &vu_normal,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "03-guarantor-consolidation-fw".into(),
        build_synthetic_voucher(
            "ve3",
            &std_uuid,
            &charlie_id,
            Some(&bob_id),
            &charlie_id,
            &vu_normal,
            CONSOLIDATION_ZONE_THRESHOLD,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "04-guarantor".into(),
        build_synthetic_voucher(
            "ve4",
            &std_uuid,
            &charlie_id,
            Some(&bob_id),
            &charlie_id,
            &vu_normal,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "05-boomerang".into(),
        build_synthetic_voucher(
            "ve5",
            &std_uuid,
            &charlie_id,
            None,
            &bob_id,
            &vu_normal,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "06-wot-only".into(),
        build_synthetic_voucher(
            "ve6",
            &std_uuid,
            &charlie_id,
            None,
            &g1_id,
            &vu_normal,
            2,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "07-geo-only".into(),
        build_synthetic_voucher(
            "ve7",
            &std_uuid,
            &charlie_id,
            None,
            &g1_id,
            &vu_normal,
            2,
            vec!["51.11:10.93:5".into()],
            vec![],
        ),
        VoucherStatus::Active,
    );
    // Own voucher in consolidation zone MUST be excluded by Circulation Firewall even when valid far in future.
    wallet.add_voucher_instance(
        "08-eigen-consolidation-fw".into(),
        build_synthetic_voucher(
            "ve8",
            &std_uuid,
            &alice.user_id,
            None,
            &alice.user_id,
            &vu_normal,
            CONSOLIDATION_ZONE_THRESHOLD,
            vec![],
            vec![],
        ),
        VoucherStatus::Active,
    );

    let bonuses = HashMap::from([("06-wot-only".to_string(), 4_000)]);
    let ranked = rank_vouchers_with_rules(
        &wallet,
        Some(alice),
        dec!(20),
        Some(&std_uuid),
        None,
        &bob_id,
        Some(&bonuses),
        None,
        Some(&rec_geo),
    );

    let order: Vec<&str> = ranked
        .iter()
        .map(|r| r.local_instance_id.as_str())
        .collect();
    assert_eq!(
        order,
        vec![
            "01-creator-consolidation-fw",
            "02-creator",
            "03-guarantor-consolidation-fw",
            "04-guarantor",
            "05-boomerang",
            "06-wot-only",
            "07-geo-only",
        ],
        "Equal-expiry V8 closure order and consolidation firewall exclusion failed"
    );
}

#[test]
fn test_v8_soft_combine_exact_math() {
    let alice = &ACTORS.alice.identity;
    let bob_id = ACTORS.bob.identity.user_id.clone();
    let charlie_id = ACTORS.charlie.identity.user_id.clone();
    let g1_id = ACTORS.guarantor1.identity.user_id.clone();

    let mut wallet = setup_in_memory_wallet(alice);
    let std_uuid = "std-v8-soft".to_string();
    let vu_normal = (Utc::now() + Duration::days(365)).to_rfc3339();
    let rec_geo = vec!["51.11:10.93:5".to_string()];

    wallet.add_voucher_instance(
        "guarantor-wot-geo".into(),
        build_synthetic_voucher(
            "vs1",
            &std_uuid,
            &charlie_id,
            Some(&bob_id),
            &charlie_id,
            &vu_normal,
            2,
            vec!["51.11:10.93:5".into()],
            vec![],
        ),
        VoucherStatus::Active,
    );
    wallet.add_voucher_instance(
        "wot-and-geo".into(),
        build_synthetic_voucher(
            "vs2",
            &std_uuid,
            &charlie_id,
            None,
            &g1_id,
            &vu_normal,
            2,
            vec!["51.11:10.93:5".into()],
            vec![],
        ),
        VoucherStatus::Active,
    );

    let bonuses = HashMap::from([
        ("guarantor-wot-geo".to_string(), 4_000),
        ("wot-and-geo".to_string(), 4_000),
    ]);
    let ranked = rank_vouchers_with_rules(
        &wallet,
        Some(alice),
        dec!(20),
        Some(&std_uuid),
        None,
        &bob_id,
        Some(&bonuses),
        None,
        Some(&rec_geo),
    );

    let g_soft = ranked
        .iter()
        .find(|r| r.local_instance_id == "guarantor-wot-geo")
        .unwrap();
    assert_eq!(g_soft.breakdown.s_closure, 8_500);
    assert_eq!(g_soft.breakdown.s_wot, 4_000);
    assert_eq!(g_soft.breakdown.s_geo, 900);
    assert_eq!(g_soft.breakdown.s_routing, 8_927); // 8500 + round(0.10 * 4270)

    let w_soft = ranked
        .iter()
        .find(|r| r.local_instance_id == "wot-and-geo")
        .unwrap();
    assert_eq!(w_soft.breakdown.s_closure, 0);
    assert_eq!(w_soft.breakdown.s_wot, 4_000);
    assert_eq!(w_soft.breakdown.s_geo, 900);
    assert_eq!(w_soft.breakdown.s_routing, 4_270); // 4000 + round(0.30 * 900)
}

fn create_backdated_signed_voucher(
    creator: &human_money_core::models::profile::UserIdentity,
    standard: &human_money_core::models::voucher_standard_definition::VoucherStandardDefinition,
    standard_hash: &str,
    creation_dt: chrono::DateTime<Utc>,
    valid_until_dt: chrono::DateTime<Utc>,
) -> Voucher {
    let mut nonce_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = bs58::encode(nonce_bytes).into_string();
    let creation_str = creation_dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let valid_until_str = valid_until_dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

    let mut v = Voucher {
        schema_version: 1,
        voucher_standard: VoucherStandard {
            name: standard.immutable.identity.name.clone(),
            uuid: standard.immutable.identity.uuid.clone(),
            standard_definition_hash: standard_hash.to_string(),
        },
        voucher_id: String::new(),
        voucher_nonce: nonce.clone(),
        creation_date: creation_str.clone(),
        valid_until: valid_until_str,
        non_redeemable_test_voucher: true,
        layer2_anchor: None,
        nominal_value: ValueDefinition {
            amount: "60.00".to_string(),
            unit: standard.immutable.blueprint.unit.clone(),
            abbreviation: standard.immutable.blueprint.abbreviation.clone(),
            description: None,
        },
        collateral: Some(Collateral {
            value: ValueDefinition {
                amount: "60.00".to_string(),
                unit: standard.immutable.blueprint.unit.clone(),
                abbreviation: standard.immutable.blueprint.abbreviation.clone(),
                description: None,
            },
            collateral_type: standard.immutable.blueprint.collateral_type.clone(),
            redeem_condition: None,
        }),
        creator_profile: PublicProfile {
            id: Some(creator.user_id.clone()),
            first_name: Some("Alice".into()),
            last_name: Some("Creator".into()),
            gender: Some("2".into()),
            geo: vec!["51.11:10.93:5".into()],
            ..Default::default()
        },
        transactions: vec![],
        signatures: vec![],
        required_signatures: std::collections::BTreeMap::new(),
    };
    let v_json = to_canonical_json(&v).unwrap();
    v.voucher_id = get_hash(v_json);

    let v_id_bytes = decode_bs58_fixed::<32>(&v.voucher_id, "voucher_id").unwrap();
    let deletable_at = add_iso8601_duration(valid_until_dt, "P3M")
        .unwrap()
        .to_rfc3339_opts(chrono::SecondsFormat::Micros, true);

    let mut init_tx = Transaction {
        t_id: String::new(),
        prev_hash: get_hash_from_slices(&[&v_id_bytes, &nonce_bytes]),
        t_type: "init".to_string(),
        t_time: creation_str.clone(),
        sender_id: Some(creator.user_id.clone()),
        recipient_id: creator.user_id.clone(),
        amount: "60.00".to_string(),
        sender_remaining_amount: None,
        receiver_ephemeral_pub_hash: None,
        receiver_commitment_hash: None,
        sender_ephemeral_pub: None,
        privacy_guard: None,
        trap_data: None,
        layer2_signature: None,
        deletable_at: Some(deletable_at),
        change_ephemeral_pub_hash: None,
        change_commitment_hash: None,
        genesis_blinding_scalar: None,
        sender_identity_signature: None,
    };

    let creator_prefix = get_prefix_from_user_id(&creator.user_id);
    let (gen_sec, gen_pub) = derive_ephemeral_key_pair(
        &creator.signing_key,
        &nonce_bytes,
        "genesis",
        creator_prefix,
    )
    .unwrap();
    let gen_pub_str = bs58::encode(gen_pub.to_bytes()).into_string();
    init_tx.sender_ephemeral_pub = Some(gen_pub_str.clone());

    let holder =
        derive_holder_ephemeral_key(&creator.signing_key, &nonce_bytes, creator_prefix).unwrap();
    init_tx.receiver_ephemeral_pub_hash = Some(get_hash(holder.verifying_key().to_bytes()));
    init_tx.receiver_commitment_hash = Some(get_hash(holder.commitment_bytes().unwrap()));
    init_tx.genesis_blinding_scalar =
        Some(bs58::encode(holder.blinding_scalar().unwrap().to_bytes()).into_string());
    init_tx.t_id = get_hash(to_canonical_json(&init_tx).unwrap());

    let t_id_32 = decode_bs58_fixed::<32>(&init_tx.t_id, "t_id").unwrap();
    let sender_pub_32 = decode_bs58_fixed::<32>(&gen_pub_str, "sender_pub").unwrap();
    let enc_ts =
        human_money_core::services::conflict_manager::encrypt_transaction_timestamp(&init_tx)
            .unwrap();
    let created_ms = parse_timestamp_ms(&init_tx.t_time).unwrap();
    let payload_hash = human_money_core::services::l2_gateway::calculate_l2_payload_hash_raw(
        human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
        &init_tx.t_id,
        &t_id_32,
        &sender_pub_32,
        human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
        human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
        human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
        human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
        human_money_core::services::l2_gateway::TRAP_NONE_PLACEHOLDER,
        enc_ts,
        created_ms,
        init_tx.deletable_at.as_deref(),
        "",
    );
    init_tx.layer2_signature =
        Some(bs58::encode(sign_ed25519(&gen_sec, &payload_hash).to_bytes()).into_string());
    init_tx.sender_identity_signature =
        Some(bs58::encode(sign_ed25519(&creator.signing_key, &t_id_32).to_bytes()).into_string());

    let init_tx_hash = get_hash(to_canonical_json(&init_tx).unwrap());
    let mut creator_sig = VoucherSignature {
        voucher_id: v.voucher_id.clone(),
        signature_id: String::new(),
        signer_id: creator.user_id.clone(),
        signature: String::new(),
        signature_time: creation_str,
        role: "creator".to_string(),
        details: None,
        statement: None,
    };
    creator_sig.signature_id = creator_sig.calculate_signature_id(&init_tx_hash).unwrap();
    creator_sig.signature = bs58::encode(
        sign_ed25519(&creator.signing_key, creator_sig.signature_id.as_bytes()).to_bytes(),
    )
    .into_string();

    v.signatures.push(creator_sig);
    v.transactions.push(init_tx);

    let DetachedSignature::Signature(s1) = DetachedSignature::Signature(VoucherSignature {
        role: "guarantor".into(),
        ..Default::default()
    })
    .complete_and_sign(
        &ACTORS.guarantor1.identity,
        Some(PublicProfile {
            id: Some(ACTORS.guarantor1.identity.user_id.clone()),
            gender: Some("1".into()),
            ..Default::default()
        }),
        &v.voucher_id,
        &v.transactions[0].t_id,
    )
    .unwrap();
    let DetachedSignature::Signature(s2) = DetachedSignature::Signature(VoucherSignature {
        role: "guarantor".into(),
        ..Default::default()
    })
    .complete_and_sign(
        &ACTORS.guarantor2.identity,
        Some(PublicProfile {
            id: Some(ACTORS.guarantor2.identity.user_id.clone()),
            gender: Some("2".into()),
            ..Default::default()
        }),
        &v.voucher_id,
        &v.transactions[0].t_id,
    )
    .unwrap();
    v.signatures.push(s1);
    v.signatures.push(s2);
    v
}

fn setup_expired_voucher_for_bob(
    bob_status: VoucherStatus,
) -> (
    human_money_core::models::voucher_standard_definition::VoucherStandardDefinition,
    HashMap<
        String,
        human_money_core::models::voucher_standard_definition::VoucherStandardDefinition,
    >,
    human_money_core::Wallet,
    human_money_core::Wallet,
    String,
) {
    set_signature_bypass(false);
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;

    let (std_def, std_hash) = create_custom_standard(&MINUTO_STANDARD.0, |s| {
        s.immutable.identity.uuid = "MINUTO-POST-EXPIRY-TEST".to_string();
        s.immutable.issuance.issuance_minimum_validity_duration = String::new();
    });
    let standards_map = HashMap::from([(std_def.immutable.identity.uuid.clone(), std_def.clone())]);

    struct ResetMockTime;
    impl Drop for ResetMockTime {
        fn drop(&mut self) {
            human_money_core::services::utils::set_mock_time(None);
        }
    }
    let _reset_clock = ResetMockTime;
    let now = Utc::now();
    human_money_core::services::utils::set_mock_time(Some(
        (now - Duration::days(740)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    ));
    let voucher = create_backdated_signed_voucher(
        alice,
        &std_def,
        &std_hash,
        now - Duration::days(740),
        now - Duration::days(10),
    );

    let nonce_bytes = bs58::decode(&voucher.voucher_nonce).into_vec().unwrap();
    let holder_key = derive_holder_ephemeral_key(
        &alice.signing_key,
        &nonce_bytes,
        get_prefix_from_user_id(&alice.user_id),
    )
    .unwrap();

    human_money_core::services::utils::set_mock_time(Some(
        (now - Duration::days(20)).to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    ));
    let (transferred_voucher, _) = voucher
        .create_transfer_transaction(
            &std_def,
            &alice.user_id,
            &alice.signing_key,
            holder_key,
            &bob.user_id,
            "60.00",
            None,
        )
        .unwrap();

    let mut alice_w = setup_in_memory_wallet(alice);
    let (bundle_bytes, _) = alice_w
        .create_and_encrypt_transaction_bundle(
            alice,
            vec![transferred_voucher],
            &bob.user_id,
            None,
            vec![],
            vec![],
            None,
        )
        .unwrap();

    let mut bob_w = setup_in_memory_wallet(bob);
    let recv_bob = bob_w
        .process_encrypted_transaction_bundle(bob, &bundle_bytes, None, &standards_map)
        .unwrap();
    drop(_reset_clock);
    assert!(voucher.is_expired(None));
    let bob_lid = recv_bob.involved_vouchers[0].clone();
    bob_w.update_voucher_status(&bob_lid, bob_status);

    (std_def, standards_map, alice_w, bob_w, bob_lid)
}

#[test]
fn test_post_expiry_blocks_third_party_transfer_partial_split_and_guarantor_claim() {
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    let charlie = &ACTORS.charlie.identity;
    let (std_def, standards_map, _alice_w, mut bob_w, bob_lid) =
        setup_expired_voucher_for_bob(VoucherStatus::Expired);

    // Negative 1: Third-party transfer after expiry MUST fail with VoucherNotActive(Expired)
    let third_party_err = bob_w
        .execute_multi_transfer_and_bundle(
            bob,
            &standards_map,
            MultiTransferRequest {
                recipient_id: charlie.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: bob_lid.clone(),
                    amount_to_send: "60.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: None,
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .unwrap_err();
    assert_eq!(
        third_party_err,
        VoucherCoreError::VoucherNotActive(VoucherStatus::Expired)
    );

    // Negative 2: Partial split to creator after expiry MUST fail (InvariantViolation)
    let split_err = bob_w
        .execute_multi_transfer_and_bundle(
            bob,
            &standards_map,
            MultiTransferRequest {
                recipient_id: alice.user_id.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: bob_lid.clone(),
                    amount_to_send: "30.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: None,
                wot_sync_json: None,
                contact_card_json: None,
            },
            None,
        )
        .unwrap_err();
    assert!(
        matches!(
            split_err,
            VoucherCoreError::Wallet(WalletError::InvariantViolation { .. })
        ),
        "Expected InvariantViolation for post-expiry partial redeem, got {:?}",
        split_err
    );

    // Negative 3: Guarantor claim after expiry MUST fail with VoucherNotActive(Expired)
    let claim_err = bob_w
        .execute_guarantor_claim(
            bob,
            &std_def,
            &bob_lid,
            &ACTORS.guarantor1.identity.user_id,
            "60.00",
            None,
            None,
            L2TransferMode::Offline,
        )
        .unwrap_err();
    assert_eq!(
        claim_err,
        VoucherCoreError::VoucherNotActive(VoucherStatus::Expired)
    );
}

#[test]
fn test_post_expiry_courtesy_redeem_succeeds_for_full_amount_to_creator() {
    let alice = &ACTORS.alice.identity;
    let bob = &ACTORS.bob.identity;
    for initial_status in [VoucherStatus::Expired, VoucherStatus::Active] {
        let (_std_def, standards_map, mut alice_w, mut bob_w, bob_lid) =
            setup_expired_voucher_for_bob(initial_status);

        let redeem_res = bob_w
            .execute_multi_transfer_and_bundle(
                bob,
                &standards_map,
                MultiTransferRequest {
                    recipient_id: alice.user_id.clone(),
                    sources: vec![SourceTransfer {
                        local_instance_id: bob_lid,
                        amount_to_send: "60.00".into(),
                    }],
                    notes: Some("Courtesy redeem".into()),
                    sender_profile_name: None,
                    use_privacy_mode: None,
                    wot_sync_json: None,
                    contact_card_json: None,
                },
                None,
            )
            .expect("post-expiry courtesy redeem to creator must succeed");

        let bob_archived_id = bob_w
            .voucher_store
            .vouchers
            .iter()
            .find(|(_, inst)| {
                inst.voucher
                    .transactions
                    .last()
                    .is_some_and(|tx| tx.t_type == "redeem")
            })
            .map(|(k, _)| k.clone())
            .expect("Bob must have archived redeem voucher");
        assert_eq!(
            bob_w.voucher_store.vouchers[&bob_archived_id].status,
            VoucherStatus::Archived
        );

        let recv_alice = alice_w
            .process_encrypted_transaction_bundle(
                alice,
                &redeem_res.bundle_bytes,
                None,
                &standards_map,
            )
            .expect("creator must accept valid post-expiry courtesy redeem bundle");
        let alice_redeemed_lid = &recv_alice.involved_vouchers[0];
        assert_eq!(
            alice_w.voucher_store.vouchers[alice_redeemed_lid].status,
            VoucherStatus::Archived
        );
        assert_eq!(
            alice_w.voucher_store.vouchers[alice_redeemed_lid]
                .voucher
                .transactions
                .last()
                .unwrap()
                .t_type,
            "redeem"
        );
    }
}
