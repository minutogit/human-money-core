//! src/bin/voucher-cli.rs
//!
//! A command-line tool for managing and signing voucher standards.
//!
//! ## Commands:
//! - `generate-keys`: Generates a new key pair for the issuer.
//! - `sign-standard`: Signs a given standard definition file.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use human_money_core::{
    MnemonicLanguage,
    crypto::{self, get_hash},
    models::voucher_standard_definition::VoucherStandardDefinition,
    to_canonical_json,
};
use std::fs;
use std::path::{Path, PathBuf};

/// Main struct for the CLI tool parsed by `clap`.
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

/// Defines available subcommands.
#[derive(Subcommand, Debug)]
enum Commands {
    /// Generates a new Ed25519 key pair and mnemonic phrase for the issuer.
    GenerateKeys {
        /// Prefix for the user ID (e.g. "0" for standard issuer).
        #[arg(short, long)]
        prefix: String,
    },

    /// Signs a standard definition file with a given private key.
    SignStandard {
        /// Path to issuer's private key file (e.g. target/dev-keys/issuer.key).
        #[arg(short, long)]
        key: PathBuf,

        /// Prefix for user ID (e.g. "0" for standard issuer).
        #[arg(short, long)]
        prefix: String,

        /// Path to standard .toml file to be signed.
        standard_file: PathBuf,
    },
}

/// Main program entry point.
fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::GenerateKeys { prefix } => generate_keys(&prefix)?,
        Commands::SignStandard {
            key,
            prefix,
            standard_file,
        } => sign_standard(&key, &prefix, &standard_file)?,
    }

    Ok(())
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes)?;
        Ok(())
    }
}

/// Logic for the `generate-keys` command.
fn generate_keys(prefix: &str) -> Result<()> {
    let key_dir = Path::new("target/dev-keys");
    fs::create_dir_all(key_dir).context("Konnte target/dev-keys Verzeichnis nicht erstellen")?;

    let mnemonic_path = key_dir.join("issuer.mnemonic");
    let key_path = key_dir.join("issuer.key");

    println!("🔑 Erzeuge neue Mnemonic-Phrase und Schlüsselpaar...");

    // 1. Generate and save mnemonic
    let mnemonic = zeroize::Zeroizing::new(
        crypto::generate_mnemonic(12, MnemonicLanguage::English)
            .map_err(|e| anyhow::anyhow!(e.to_string()))
            .context("Mnemonic konnte nicht generiert werden")?,
    );
    write_secret_file(&mnemonic_path, mnemonic.as_bytes()).with_context(|| {
        format!(
            "Konnte Mnemonic nicht in {} schreiben",
            mnemonic_path.display()
        )
    })?;

    // 2. Derive key pair from mnemonic
    let (public_key, signing_key) =
        crypto::derive_ed25519_keypair(&mnemonic, None, MnemonicLanguage::English)?;

    // 3. Save private key
    let key_bytes = zeroize::Zeroizing::new(signing_key.to_bytes());
    write_secret_file(&key_path, &*key_bytes).with_context(|| {
        format!(
            "Konnte privaten Schlüssel nicht in {} schreiben",
            key_path.display()
        )
    })?;

    // 4. Generate and output Issuer ID
    let issuer_id = crypto::create_user_id(&public_key, Some(prefix))
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;

    println!("✅ Schlüssel erfolgreich generiert!");
    println!("   - Mnemonic gespeichert in: {}", mnemonic_path.display());
    println!(
        "   - Privater Schlüssel gespeichert in: {}",
        key_path.display()
    );
    println!("   - Ihre Issuer ID (did:key) lautet: {}", issuer_id);

    Ok(())
}

/// Logic for the `sign-standard` command.
fn sign_standard(key_path: &Path, prefix: &str, standard_path: &Path) -> Result<()> {
    println!("✍️  Signiere Standard: {}", standard_path.display());

    // 1. Load private key
    let raw_key = zeroize::Zeroizing::new(fs::read(key_path).with_context(|| {
        format!(
            "Konnte privaten Schlüssel aus {} nicht laden",
            key_path.display()
        )
    })?);
    let key_bytes: zeroize::Zeroizing<[u8; 32]> = zeroize::Zeroizing::new(
        raw_key
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("Schlüsseldatei hat eine ungültige Länge"))?,
    );
    let signing_key = SigningKey::from_bytes(&key_bytes);
    let public_key = signing_key.verifying_key();

    // 2. Load standard file
    let toml_content = fs::read_to_string(standard_path).with_context(|| {
        format!(
            "Konnte Standard-Datei {} nicht laden",
            standard_path.display()
        )
    })?;

    // 3. Create Issuer ID and bind it into [immutable.identity] before canonical signing
    let issuer_id = crypto::create_user_id(&public_key, Some(prefix))
        .map_err(|e| anyhow::anyhow!(e.to_string()))?;

    let mut toml_value: toml::Value = toml::from_str(&toml_content)?;
    if let Some(table) = toml_value.as_table_mut() {
        table.remove("signature");
        if let Some(toml::Value::Table(immutable)) = table.get_mut("immutable")
            && let Some(toml::Value::Table(identity)) = immutable.get_mut("identity")
        {
            identity.insert(
                "issuer_id".to_string(),
                toml::Value::String(issuer_id.clone()),
            );
        }
    }

    // 4. Create canonical form for signature
    let mut standard_def: VoucherStandardDefinition =
        toml::from_str(&toml::to_string(&toml_value)?)?;
    standard_def.immutable.identity.issuer_id = issuer_id.clone();
    standard_def.signature = None; // Ensure signature is empty for canonicalization
    let canonical_json = to_canonical_json(&standard_def)
        .context("Kanonisches JSON konnte nicht erstellt werden")?;

    // 5. Compute hash and sign
    let hash_to_sign = get_hash(canonical_json.as_bytes());
    let signature = crypto::sign_ed25519(&signing_key, hash_to_sign.as_bytes());
    let signature_b58 = bs58::encode(signature.to_bytes()).into_string();

    // 6. Create new signature block
    let signature_block = format!(
        "\n[signature]\n# The final Base58-encoded Ed25519 signature bound to immutable.identity.issuer_id.\nsignature = \"{}\"\n",
        signature_b58
    );

    // 7. Insert issuer_id & signature into original file without modifying formatting
    let toml_with_issuer = update_issuer_id_in_toml(&toml_content, &issuer_id)?;
    let final_toml_content = update_signature_in_toml(&toml_with_issuer, &signature_block);
    VoucherStandardDefinition::from_toml(&final_toml_content)
        .context("Signierter Standard hat die abschließende TOML-Verifikation nicht bestanden")?;

    // 8. Overwrite file
    fs::write(standard_path, final_toml_content).with_context(|| {
        format!(
            "Konnte signierten Standard nicht in {} schreiben",
            standard_path.display()
        )
    })?;

    println!("✅ Standard erfolgreich signiert.");
    Ok(())
}

/// Finds the byte offset of a TOML table header line (`[section]`) ignoring comments.
fn find_toml_section_header(content: &str, header: &str) -> Option<(usize, usize)> {
    let mut offset = 0;
    for line in content.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed == header {
            return Some((offset, offset + line.len()));
        }
        offset += line.len();
    }
    None
}

/// Inserts or replaces `issuer_id = "..."` inside `[immutable.identity]` while preserving comments.
fn update_issuer_id_in_toml(original_content: &str, issuer_id: &str) -> Result<String> {
    let Some((_, after_header)) =
        find_toml_section_header(original_content, "[immutable.identity]")
    else {
        anyhow::bail!("Sektion [immutable.identity] in Standard-TOML nicht gefunden");
    };
    let rest = &original_content[after_header..];
    let mut section_end_rel = rest.len();
    let mut rel_offset = 0;
    for line in rest.split_inclusive('\n') {
        if line.trim_start().starts_with('[') {
            section_end_rel = rel_offset;
            break;
        }
        rel_offset += line.len();
    }
    let section_body = &rest[..section_end_rel];
    let issuer_line = format!("issuer_id = \"{}\"", issuer_id);

    let mut new_section_lines = Vec::new();
    let mut replaced = false;
    for line in section_body.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("issuer_id") && trimmed[9..].trim_start().starts_with('=') {
            new_section_lines.push(issuer_line.clone());
            replaced = true;
        } else {
            new_section_lines.push(line.to_string());
        }
    }
    if !replaced {
        // Insert before trailing blank lines of the section
        let insert_idx = new_section_lines
            .iter()
            .rposition(|l| !l.trim().is_empty())
            .map(|i| i + 1)
            .unwrap_or(new_section_lines.len());
        new_section_lines.insert(insert_idx, issuer_line);
    }

    let mut out = String::with_capacity(original_content.len() + issuer_id.len() + 32);
    out.push_str(&original_content[..after_header]);
    out.push_str(&new_section_lines.join("\n"));
    if section_body.ends_with('\n') && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(&rest[section_end_rel..]);
    Ok(out)
}

/// Helper function to update the signature block in a TOML file
/// without altering original formatting or trailing sections
fn update_signature_in_toml(original_content: &str, new_signature_block: &str) -> String {
    if let Some((sig_start, after_sig_header)) =
        find_toml_section_header(original_content, "[signature]")
    {
        let rest = &original_content[after_sig_header..];
        let mut section_end_rel = rest.len();
        let mut rel_offset = 0;
        for line in rest.split_inclusive('\n') {
            if line.trim_start().starts_with('[') {
                section_end_rel = rel_offset;
                break;
            }
            rel_offset += line.len();
        }
        let trailing = &rest[section_end_rel..];
        let mut out = original_content[..sig_start].to_string();
        out.push_str(new_signature_block.trim_start());
        if !trailing.is_empty() {
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(trailing);
        }
        out
    } else {
        // If no signature block was found, append at the end
        original_content.trim_end().to_string() + new_signature_block
    }
}
