//! # Voucher Lifecycle Playground
//!
//! Demonstrates the complete lifecycle of a voucher using the high-level `AppService` facade.
//! Shows voucher creation, async guarantor signing requests, automatic status activation,
//! multi-transfers (splits), receipt verification, balance updates, and raw JSON output.
//!
//! Run with: `cargo run --example playground_voucher_lifecycle`
//!
//! ### Simulated Steps:
//! 1. **Setup:** Creates separate `AppService` instances for all participants (Creator, 2 Guarantors, Recipient).
//! 2. **Voucher Creation:** The Creator creates a new voucher, which is initially incomplete.
//! 3. **Guarantor Workflow (async):**
//!    - Creator sends a signature request to Guarantor 1.
//!    - Guarantor 1 signs and returns the signature.
//!    - Creator attaches the signature. The voucher remains incomplete.
//!    - The process is repeated for Guarantor 2.
//! 4. **Activation:** Upon receiving the second signature, the voucher automatically becomes `Active`.
//! 5. **Transfer:** The Creator sends a partial amount to a Recipient.
//! 6. **Verification:** The new balances are verified for both participants.
//! 7. **Raw Data Output:** The final voucher state is printed as JSON.

use human_money_core::MnemonicLanguage;
use human_money_core::app_service::AppService;
use human_money_core::models::secure_container::{ContainerConfig, PrivacyMode};
use human_money_core::models::voucher::ValueDefinition;
use human_money_core::models::voucher_standard_definition::VoucherStandardDefinition;
use human_money_core::{NewVoucherData, VoucherStatus};
use std::collections::HashMap;
use tempfile::tempdir;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("--- VOUCHER LIFECYCLE PLAYGROUND (AppService API) ---");

    // --- 1. SETUP: Create services for all participants ---
    let dir_creator = tempdir()?;
    let dir_g1 = tempdir()?;
    let dir_g2 = tempdir()?;
    let dir_recipient = tempdir()?;
    let dir_charlie = tempdir()?;
    let password = "password123";

    let mut service_creator = AppService::new(dir_creator.path())?;
    let mut service_g1 = AppService::new(dir_g1.path())?;
    let mut service_g2 = AppService::new(dir_g2.path())?;
    let mut service_recipient = AppService::new(dir_recipient.path())?;
    let mut service_charlie = AppService::new(dir_charlie.path())?;

    // Create profiles for all participants
    service_creator.create_profile(
        "Creator",
        &AppService::generate_mnemonic(12, MnemonicLanguage::English)?,
        Some("Test"),
        Some("creator"),
        password,
        MnemonicLanguage::English,
        "example-id".to_string(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )?;
    service_g1.create_profile(
        "Guarantor 1",
        &AppService::generate_mnemonic(12, MnemonicLanguage::English)?,
        Some("Test"),
        Some("g1"),
        password,
        MnemonicLanguage::English,
        "example-id".to_string(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )?;
    service_g2.create_profile(
        "Guarantor 2",
        &AppService::generate_mnemonic(12, MnemonicLanguage::English)?,
        Some("Test"),
        Some("g2"),
        password,
        MnemonicLanguage::English,
        "example-id".to_string(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )?;
    service_recipient.create_profile(
        "Recipient",
        &AppService::generate_mnemonic(12, MnemonicLanguage::English)?,
        Some("Test"),
        Some("rcp"),
        password,
        MnemonicLanguage::English,
        "example-id".to_string(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )?;
    service_charlie.create_profile(
        "Charlie",
        &AppService::generate_mnemonic(12, MnemonicLanguage::English)?,
        Some("Test"),
        Some("charlie"),
        password,
        MnemonicLanguage::English,
        "example-id".to_string(),
        true,
        human_money_core::ProfileCreationOrigin::Fresh,
    )?;

    let g1_id = service_g1.with_wallet(|w| w.get_user_id().to_string())?;
    let g2_id = service_g2.with_wallet(|w| w.get_user_id().to_string())?;

    // Create full Address structure for Guarantor 1
    let g1_address = human_money_core::models::voucher::Address {
        street: "Bürgenstraße".to_string(),
        house_number: "789".to_string(),
        zip_code: "98765".to_string(),
        city: "Bürgenstadt".to_string(),
        country: "Deutschland".to_string(),
        full_address: "Bürgenstraße 789, 98765 Bürgenstadt, Deutschland".to_string(),
    };

    // Create full PublicProfile for Guarantor 1 with sample values
    let g1_profile = human_money_core::models::profile::PublicProfile {
        protocol_version: Some("v1".to_string()),
        id: Some(g1_id.clone()),
        first_name: Some("Max".to_string()),
        last_name: Some("Bürger".to_string()),
        organization: Some("Bürgschaft GmbH".to_string()),
        community: Some("Bürgergemeinschaft Musterstadt".to_string()),
        address: Some(g1_address),
        gender: Some("1".to_string()), // ISO 5218: 1 = male
        email: Some("max@buergen.de".to_string()),
        phone: Some("+49 123 987654".to_string()),
        geo: vec!["u0yj".to_string()], // Frankfurt
        url: Some("https://www.buergen.de".to_string()),
        service_offer: None,
        needs: None,
        picture_url: None,
    };

    // Update profile for Guarantor 1
    {
        let (wallet, _identity) = service_g1.get_unlocked_mut_for_test();
        wallet.profile.first_name = g1_profile.first_name.clone();
        wallet.profile.last_name = g1_profile.last_name.clone();
        wallet.profile.organization = g1_profile.organization.clone();
        wallet.profile.community = g1_profile.community.clone();
        wallet.profile.address = g1_profile.address.clone();
        wallet.profile.gender = g1_profile.gender.clone();
        wallet.profile.email = g1_profile.email.clone();
        wallet.profile.phone = g1_profile.phone.clone();
        wallet.profile.geo = g1_profile.geo.clone();
        wallet.profile.url = g1_profile.url.clone();
    }

    // Create full Address structure for Guarantor 2
    let g2_address = human_money_core::models::voucher::Address {
        street: "Bürgenstraße".to_string(),
        house_number: "456".to_string(),
        zip_code: "54321".to_string(),
        city: "Bürgenstadt".to_string(),
        country: "Deutschland".to_string(),
        full_address: "Bürgenstraße 456, 54321 Bürgenstadt, Deutschland".to_string(),
    };

    // Create full PublicProfile for Guarantor 2 with sample values
    let g2_profile = human_money_core::models::profile::PublicProfile {
        protocol_version: Some("v1".to_string()),
        id: Some(g2_id.clone()),
        first_name: Some("Erika".to_string()),
        last_name: Some("Bürgin".to_string()),
        organization: Some("Bürgschaft GmbH".to_string()),
        community: Some("Bürgergemeinschaft Musterstadt".to_string()),
        address: Some(g2_address),
        gender: Some("2".to_string()), // ISO 5218: 2 = female
        email: Some("erika@buergin.de".to_string()),
        phone: Some("+49 987 654321".to_string()),
        geo: vec!["u281".to_string()], // München
        url: Some("https://www.buergin.de".to_string()),
        service_offer: None,
        needs: None,
        picture_url: None,
    };

    // Update profile for Guarantor 2
    {
        let (wallet, _identity) = service_g2.get_unlocked_mut_for_test();
        wallet.profile.first_name = g2_profile.first_name.clone();
        wallet.profile.last_name = g2_profile.last_name.clone();
        wallet.profile.organization = g2_profile.organization.clone();
        wallet.profile.community = g2_profile.community.clone();
        wallet.profile.address = g2_profile.address.clone();
        wallet.profile.gender = g2_profile.gender.clone();
        wallet.profile.email = g2_profile.email.clone();
        wallet.profile.phone = g2_profile.phone.clone();
        wallet.profile.geo = g2_profile.geo.clone();
        wallet.profile.url = g2_profile.url.clone();
    }

    let creator_id = service_creator.with_wallet(|w| w.get_user_id().to_string())?;
    let g1_id = service_g1.with_wallet(|w| w.get_user_id().to_string())?;
    let g2_id = service_g2.with_wallet(|w| w.get_user_id().to_string())?;
    let recipient_id = service_recipient.with_wallet(|w| w.get_user_id().to_string())?;
    let charlie_id = service_charlie.with_wallet(|w| w.get_user_id().to_string())?;
    println!("\n✅ Profile für Ersteller, 2 Bürgen und Empfänger erstellt.");

    // Load Minuto standard
    let standard_toml = std::fs::read_to_string("voucher_standards/minuto_v1/standard.toml")?;
    let (standard, _) = VoucherStandardDefinition::from_toml(&standard_toml)?;

    // --- 2. Voucher creation by creator ---
    println!("\n--- SCHRITT 2: Ersteller legt einen neuen (unvollständigen) Gutschein an ---");

    // Create full Address structure with sample values
    let address = human_money_core::models::voucher::Address {
        street: "Musterstraße".to_string(),
        house_number: "123".to_string(),
        zip_code: "12345".to_string(),
        city: "Musterstadt".to_string(),
        country: "Deutschland".to_string(),
        full_address: "Musterstraße 123, 12345 Musterstadt, Deutschland".to_string(),
    };

    // Create full PublicProfile with sample values
    let complete_creator_profile = human_money_core::models::profile::PublicProfile {
        protocol_version: Some("v1".to_string()),
        id: Some(creator_id.clone()),
        first_name: Some("Max".to_string()),
        last_name: Some("Mustermann".to_string()),
        organization: Some("Musterfirma GmbH".to_string()),
        community: Some("Bürgergemeinschaft Musterstadt".to_string()),
        address: Some(address),
        gender: Some("2".to_string()), // ISO 5218: 2 = female
        email: Some("max@mustermann.de".to_string()),
        phone: Some("+49 123 456789".to_string()),
        geo: vec!["u33d".to_string()], // Berlin
        url: Some("https://www.mustermann.de".to_string()),
        service_offer: Some("Biete Webdesign und Beratung".to_string()),
        needs: Some("Suche Minuto-Gutscheine".to_string()),
        picture_url: None,
    };

    let voucher_data = NewVoucherData {
        validity_duration: Some("P5Y".to_string()),
        nominal_value: ValueDefinition {
            unit: "Minuto".to_string(),
            amount: "60".to_string(),
            abbreviation: Some("m".to_string()),
            description: Some("Objektive Zeit".to_string()),
        },
        creator_profile: complete_creator_profile,
        ..Default::default()
    };
    service_creator.unlock_session(password, 60).unwrap();
    let created_voucher = service_creator.create_new_voucher(&standard_toml, voucher_data, None)?;

    let summary = service_creator
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))?
        .pop()
        .unwrap();
    let local_id = summary.local_instance_id;
    println!(
        "✅ Gutschein '{}' erstellt. Status: {:?}",
        created_voucher.voucher_id, summary.status
    );
    assert!(matches!(summary.status, VoucherStatus::Incomplete { .. }));

    // --- 3. Guarantor workflow ---
    println!("\n--- SCHRITT 3: Asynchroner Bürgen-Workflow ---");

    // **Part A: Guarantor 1**
    println!("\n  -> Ersteller sendet Signaturanfrage an Bürge 1...");
    let _request_bundle_to_g1 = service_creator.create_signing_request_bundle(
        &local_id,
        ContainerConfig::TargetDid(g1_id.clone(), PrivacyMode::TrialDecryption),
        None,
        Some(password),
    )?;
    // In a real app, request_bundle_to_g1 would be transferred e.g. via QR code.

    println!("  -> Bürge 1 empfängt die Anfrage, signiert und sendet die Signatur zurück...");
    // The guarantor must extract the voucher from the bundle to sign it.
    // In a real app, guarantor's app would open the bundle. Here we simulate that.
    let g1_details = service_g1.with_wallet(|w| w.profile.to_public_profile_with_id(false))?;
    let response_bundle_from_g1 = service_g1.create_detached_signature_response_bundle(
        &created_voucher,
        "guarantor",
        None,
        Some(g1_details),
        ContainerConfig::TargetDid(creator_id.clone(), PrivacyMode::TrialDecryption),
        Some(password),
    )?;

    let mut standards_map = HashMap::new();
    standards_map.insert(
        standard.immutable.identity.uuid.clone(),
        standard_toml.clone(),
    );

    println!("  -> Ersteller empfängt die Signatur von Bürge 1 und fügt sie an...");
    service_creator.process_and_attach_signature(
        &response_bundle_from_g1,
        &standards_map,
        None,
        Some(password),
    )?;
    let details_after_g1 = service_creator.with_wallet(|w| w.get_voucher_details(&local_id))??;
    println!(
        "     -> Status nach 1. Signatur: {:?}",
        details_after_g1.status
    );
    assert!(matches!(
        details_after_g1.status,
        VoucherStatus::Incomplete { .. }
    ));

    // **Part B: Guarantor 2**
    println!("\n  -> Ersteller sendet Signaturanfrage an Bürge 2...");
    let _request_bundle_to_g2 = service_creator.create_signing_request_bundle(
        &local_id,
        ContainerConfig::TargetDid(g2_id.clone(), PrivacyMode::TrialDecryption),
        None,
        Some(password),
    )?;

    println!("  -> Bürge 2 empfängt, signiert und sendet zurück...");
    let g2_details = service_g2.with_wallet(|w| w.profile.to_public_profile_with_id(false))?;
    let response_bundle_from_g2 = service_g2.create_detached_signature_response_bundle(
        &created_voucher,
        "guarantor",
        None,
        Some(g2_details),
        ContainerConfig::TargetDid(creator_id.clone(), PrivacyMode::TrialDecryption),
        Some(password),
    )?;

    println!("  -> Ersteller empfängt die Signatur von Bürge 2 und fügt sie an...");
    service_creator.process_and_attach_signature(
        &response_bundle_from_g2,
        &standards_map,
        None,
        Some(password),
    )?;

    // --- 4. Activation of voucher ---
    println!("\n--- SCHRITT 4: Gutschein wird automatisch aktiviert ---");
    let final_details = service_creator.with_wallet(|w| w.get_voucher_details(&local_id))??;
    println!(
        "✅ Gutschein ist nach Erhalt der 2. Signatur vollständig und wurde automatisch aktiviert."
    );
    println!("   -> Finaler Status: {:?}", final_details.status);
    assert!(matches!(final_details.status, VoucherStatus::Active));

    // --- 5. Partial transfer ---
    println!("\n--- SCHRITT 5: Ersteller sendet 25 Minuto an den Empfänger ---");

    let request = human_money_core::wallet::MultiTransferRequest {
        recipient_id: recipient_id.clone(),
        sources: vec![human_money_core::wallet::SourceTransfer {
            local_instance_id: local_id.clone(),
            amount_to_send: "25".to_string(),
        }],
        notes: Some("Viel Spaß!".to_string()),
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };
    let mut standards_toml = std::collections::HashMap::new();
    standards_toml.insert(
        standard.immutable.identity.uuid.clone(),
        standard_toml.clone(),
    );
    let human_money_core::wallet::CreateBundleResult {
        bundle_bytes: transfer_bundle,
        ..
    } = service_creator.create_transfer_bundle(request, &standards_toml, None, Some(password))?;

    // --- 6. Balance verification ---
    println!("\n--- SCHRITT 6: Empfänger erhält das Bundle und Kontostände werden geprüft ---");
    service_recipient.receive_bundle(
        &transfer_bundle,
        &standards_map,
        None,
        Some(password),
        false,
    )?;

    let balance_creator = service_creator
        .with_wallet_and_identity(|w, id| w.get_total_balance_by_currency(Some(id)))?;
    let balance_recipient = service_recipient
        .with_wallet_and_identity(|w, id| w.get_total_balance_by_currency(Some(id)))?;

    println!("   -> Kontostand Ersteller: {:?}", balance_creator);
    println!("   -> Kontostand Empfänger: {:?}", balance_recipient);

    // Find balance in Vec<AggregatedBalance> by unit.
    let creator_balance_str = balance_creator
        .iter()
        .find(|b| b.unit == "m") // Search for abbreviation 'm', not 'Minuto'
        .map(|b| b.total_amount.as_str())
        .unwrap_or("0");
    let recipient_balance_str = balance_recipient
        .iter()
        .find(|b| b.unit == "m") // Search for abbreviation 'm', not 'Minuto'
        .map(|b| b.total_amount.as_str())
        .unwrap_or("0");
    assert_eq!(creator_balance_str, "35");
    assert_eq!(recipient_balance_str, "25");

    // --- STEP 7: Second transfer in chain ---
    println!("\n--- SCHRITT 7: Empfänger sendet 10 Minuto an einen neuen Teilnehmer (Charlie) ---");

    // Find local_id of voucher in wallet of first recipient
    let recipient_summary = service_recipient
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))?
        .pop()
        .unwrap();
    let recipient_local_id = recipient_summary.local_instance_id;

    // First recipient creates transfer bundle for Charlie
    let request = human_money_core::wallet::MultiTransferRequest {
        recipient_id: charlie_id.clone(),
        sources: vec![human_money_core::wallet::SourceTransfer {
            local_instance_id: recipient_local_id.clone(),
            amount_to_send: "25".to_string(), // Send full remaining amount
        }],
        notes: Some("Weitergereicht!".to_string()),
        sender_profile_name: None,
        use_privacy_mode: None,
        wot_sync_json: None,
        contact_card_json: None,
    };
    let mut standards_toml = std::collections::HashMap::new();
    standards_toml.insert(
        standard.immutable.identity.uuid.clone(),
        standard_toml.clone(),
    );
    let human_money_core::wallet::CreateBundleResult {
        bundle_bytes: transfer_bundle_to_charlie,
        ..
    } = service_recipient.create_transfer_bundle(request, &standards_toml, None, Some(password))?;

    // Charlie receives bundle
    service_charlie.receive_bundle(
        &transfer_bundle_to_charlie,
        &standards_map,
        None,
        Some(password),
        false,
    )?;

    // Verify final balances
    let balance_recipient_after_send = service_recipient
        .with_wallet_and_identity(|w, id| w.get_total_balance_by_currency(Some(id)))?;
    let balance_charlie = service_charlie
        .with_wallet_and_identity(|w, id| w.get_total_balance_by_currency(Some(id)))?;
    println!(
        "   -> Kontostand Empfänger (jetzt Sender): {:?}",
        balance_recipient_after_send
    );
    println!(
        "   -> Kontostand Charlie (neuer Empfänger): {:?}",
        balance_charlie
    );

    // Find balance in Vec<AggregatedBalance> by unit.
    let recipient_has_balance = balance_recipient_after_send.iter().any(|b| b.unit == "m");
    let charlie_balance_str = balance_charlie
        .iter()
        .find(|b| b.unit == "m") // Search for abbreviation 'm', not 'Minuto'
        .map(|b| b.total_amount.as_str())
        .unwrap_or("0");
    assert!(
        !recipient_has_balance,
        "Nach einem vollen Transfer sollte der Sender keinen Minuto-Saldo mehr haben."
    );
    assert_eq!(charlie_balance_str, "25");

    // --- 8. Final raw data output ---
    println!("\n--- SCHRITT 8: Finale Rohdaten-Ausgabe des Gutscheins bei Charlie ---");
    let charlie_summary = service_charlie
        .with_wallet_and_identity(|w, id| w.list_vouchers(Some(id), None, None, None))?
        .pop()
        .unwrap();
    let charlie_voucher_details = service_charlie
        .with_wallet(|w| w.get_voucher_details(&charlie_summary.local_instance_id))??;
    println!(
        "{}",
        serde_json::to_string_pretty(&charlie_voucher_details.voucher)?
    );

    println!("\n--- PLAYGROUND BEENDET ---");
    Ok(())
}
