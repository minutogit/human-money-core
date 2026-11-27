//! Double-spend conflict and Layer-2 CLI subcommands (`Sync Locks`).

use crate::context::CliContext;
use anyhow::{Context, Result, bail};
use clap::Subcommand;
use human_money_core::models::conflict::{ProofOfDoubleSpend, ResolutionEndorsement, TrustStatus};
use human_money_core::models::l2_intent::L2SendIntent;
use human_money_core::models::layer2_api::{
    AnchorManifest, L2ProcessingOutcome, SyncLockBatchResponse,
};
use human_money_core::services::l2_gateway;
use human_money_core::wallet::ProofOfDoubleSpendSummary;
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Subcommands for inspecting, exporting, importing, and resolving double-spend conflicts.
#[derive(Subcommand, Debug)]
pub enum ConflictCommand {
    /// List all known double-spend conflict proofs for a profile.
    List {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,
    },

    /// Show detailed information for a specific double-spend proof.
    Show {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,

        /// Deterministic ID of the double-spend proof.
        proof_id: String,
    },

    /// Find the conflict proof associated with a local voucher instance.
    ForVoucher {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,

        /// Local voucher instance ID.
        local_id: String,
    },

    /// Check the reputation and trust status of a DID or local profile.
    Reputation {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,

        /// DID (`did:key:...`, `ephemeral:...`) or local profile name of the subject.
        did: String,
    },

    /// Export a double-spend proof to JSON or Base58 format.
    Export {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,

        /// Deterministic ID of the double-spend proof.
        proof_id: String,

        /// Destination file path (optional, prints payload to stdout if omitted).
        #[arg(long)]
        out: Option<PathBuf>,

        /// Export as Base58-encoded JSON payload (matches `import_proof_from_json`).
        #[arg(long)]
        bs58: bool,
    },

    /// Import a double-spend proof from a file, container, or Base58 string.
    Import {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,

        /// Input file path containing proof JSON or SecureContainer.
        #[arg(long = "in")]
        input: Option<PathBuf>,

        /// Base58-encoded proof JSON string.
        #[arg(long)]
        bs58: Option<String>,

        /// Flag indicating the input file is a SecureContainer.
        #[arg(long)]
        container: bool,
    },

    /// Set a manual trust override for a conflict proof.
    Override {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,

        /// Deterministic ID of the double-spend proof.
        proof_id: String,

        /// Whether to allow / trust this conflict locally.
        #[arg(long)]
        allow: bool,

        /// Optional note explaining the reason for the override.
        #[arg(long)]
        note: Option<String>,
    },

    /// Create and sign a resolution endorsement for a settled conflict.
    EndorseResolution {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,

        /// Deterministic ID of the double-spend proof.
        proof_id: String,

        /// Optional settlement note.
        #[arg(long)]
        notes: Option<String>,

        /// Destination file path to write the endorsement JSON (optional).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Import a signed resolution endorsement into the wallet.
    ImportEndorsement {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,

        /// Input file path containing ResolutionEndorsement JSON.
        #[arg(long = "in")]
        input: PathBuf,
    },
}

/// Subcommands for Sync Lock batch operations and live synchronization.
#[derive(Subcommand, Debug)]
pub enum L2Command {
    /// Generate immutable per-server Sync Lock batch requests for an anchored voucher.
    LockRequest {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,

        /// Local voucher instance ID.
        local_id: String,

        /// Output file path to write raw JSON bytes to (optional).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Compute static read URL paths (`<read_url>/<YYYY-QN>/<bucket>/<file_S>.lock`) for a voucher's next outgoing slot.
    StatusQuery {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,

        /// Local voucher instance ID.
        local_id: String,

        /// Output file path to write raw JSON bytes to (optional).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// List unresolved Sync Lock send intents in the wallet.
    Intents {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,
    },

    /// Synchronize a voucher's Sync Lock batch directly against all committee servers (`POST ?lock`).
    Sync {
        /// Profile name or folder.
        #[arg(long, short = 'u')]
        profile: String,

        /// Local voucher instance ID.
        local_id: String,
    },
}

#[derive(Serialize)]
struct ForVoucherOutput {
    local_instance_id: String,
    proof_id: Option<String>,
}

#[derive(Serialize)]
struct ReputationOutput {
    subject_id: String,
    trust_status: TrustStatus,
}

#[derive(Serialize)]
struct ExportOutput {
    proof_id: String,
    offender_id: String,
    format: String,
    out_file: Option<String>,
    payload: String,
}

#[derive(Serialize)]
struct ImportOutput {
    imported: bool,
    conflicts_count: usize,
}

#[derive(Serialize)]
struct OverrideOutput {
    proof_id: String,
    allow: bool,
    note: Option<String>,
}

#[derive(Serialize)]
struct ImportEndorsementOutput {
    imported: bool,
}

#[derive(Serialize)]
struct LockRequestOutput {
    local_instance_id: String,
    out_file: Option<String>,
    requests: serde_json::Value,
}

#[derive(Serialize)]
struct StatusQueryOutput {
    local_instance_id: String,
    out_file: Option<String>,
    targets: Vec<String>,
}

#[derive(Serialize)]
struct SyncOutput {
    local_instance_id: String,
    outcome: L2ProcessingOutcome,
}

/// Dispatches conflict-related CLI commands.
pub fn handle_conflict(ctx: &CliContext, cmd: ConflictCommand) -> Result<()> {
    match cmd {
        ConflictCommand::List { profile } => list_conflicts(ctx, &profile),
        ConflictCommand::Show { profile, proof_id } => show_conflict(ctx, &profile, &proof_id),
        ConflictCommand::ForVoucher { profile, local_id } => for_voucher(ctx, &profile, &local_id),
        ConflictCommand::Reputation { profile, did } => check_reputation(ctx, &profile, &did),
        ConflictCommand::Export {
            profile,
            proof_id,
            out,
            bs58,
        } => export_proof(ctx, &profile, &proof_id, out, bs58),
        ConflictCommand::Import {
            profile,
            input,
            bs58,
            container,
        } => import_proof(ctx, &profile, input, bs58, container),
        ConflictCommand::Override {
            profile,
            proof_id,
            allow,
            note,
        } => set_override(ctx, &profile, &proof_id, allow, note),
        ConflictCommand::EndorseResolution {
            profile,
            proof_id,
            notes,
            out,
        } => endorse_resolution(ctx, &profile, &proof_id, notes, out),
        ConflictCommand::ImportEndorsement { profile, input } => {
            import_endorsement(ctx, &profile, &input)
        }
    }
}

/// Dispatches Sync Lock Layer-2 CLI commands.
pub fn handle_l2(ctx: &CliContext, cmd: L2Command) -> Result<()> {
    match cmd {
        L2Command::LockRequest {
            profile,
            local_id,
            out,
        } => lock_request(ctx, &profile, &local_id, out),
        L2Command::StatusQuery {
            profile,
            local_id,
            out,
        } => status_query(ctx, &profile, &local_id, out),
        L2Command::Intents { profile } => list_intents(ctx, &profile),
        L2Command::Sync { profile, local_id } => sync_l2(ctx, &profile, &local_id),
    }
}

fn list_conflicts(ctx: &CliContext, profile: &str) -> Result<()> {
    let (app, profile_info, _pwd) = ctx.unlock_profile(profile)?;
    let conflicts: Vec<ProofOfDoubleSpendSummary> = app
        .list_conflicts()
        .context("Failed to list double-spend conflicts")?;

    ctx.output(&conflicts, |list| {
        if list.is_empty() {
            println!(
                "No double-spend conflicts found for profile '{}'.",
                profile_info.profile_name
            );
        } else {
            println!(
                "Conflicts for profile '{}' ({} found):",
                profile_info.profile_name,
                list.len()
            );
            for c in list {
                let status = if c.local_override {
                    "Overridden (Locally Trusted)"
                } else {
                    "Active / Fraud"
                };
                println!(
                    "  • Proof ID: {}\n    Offender: {}\n    Role: {:?}\n    Status: {}\n    Endorsements: {}\n    Reported: {}",
                    c.proof_id,
                    c.offender_id,
                    c.conflict_role,
                    status,
                    c.endorsement_count,
                    c.report_timestamp
                );
                if let Some(ref note) = c.local_note {
                    println!("    Local Note: {note}");
                }
                if let Some(ref vname) = c.display_affected_voucher_name {
                    println!("    Voucher: {vname}");
                }
            }
        }
    })?;

    Ok(())
}

fn show_conflict(ctx: &CliContext, profile: &str, proof_id: &str) -> Result<()> {
    let (app, _profile_info, _pwd) = ctx.unlock_profile(profile)?;
    let proof: ProofOfDoubleSpend = app
        .get_proof_of_double_spend(proof_id)
        .with_context(|| format!("Failed to find double-spend proof '{proof_id}'"))?;

    ctx.output(&proof, |p| {
        println!("Proof of Double-Spend: {}", p.proof_id);
        println!("  Offender ID: {}", p.offender_id);
        if let Some(ref s) = p.suspected_identity {
            println!("  Suspected Identity: {s}");
        }
        println!("  Fork Point Prev Hash: {}", p.fork_point_prev_hash);
        println!("  Report Timestamp: {}", p.report_timestamp);
        println!("  Reporter ID: {}", p.reporter_id);
        println!(
            "  Conflicting Transactions: {}",
            p.conflicting_transactions.len()
        );
        for (idx, tx) in p.conflicting_transactions.iter().enumerate() {
            println!(
                "    [{idx}] tx_id: {}, amount: {}, recipient: {}",
                tx.t_id, tx.amount, tx.recipient_id
            );
        }
        if let Some(ref resolutions) = p.resolutions {
            println!("  Resolution Endorsements ({}):", resolutions.len());
            for r in resolutions {
                println!(
                    "    - Endorsement {}: endorser={}, ts={}",
                    r.endorsement_id, r.endorser_id, r.resolution_timestamp
                );
                if let Some(ref note) = r.notes {
                    println!("      Note: {note}");
                }
            }
        }
    })?;

    Ok(())
}

fn for_voucher(ctx: &CliContext, profile: &str, local_id: &str) -> Result<()> {
    let (app, _profile_info, _pwd) = ctx.unlock_profile(profile)?;
    let proof_id = app
        .get_proof_id_for_voucher(local_id)
        .with_context(|| format!("Failed to query conflict proof for voucher '{local_id}'"))?;

    let out = ForVoucherOutput {
        local_instance_id: local_id.to_string(),
        proof_id,
    };

    ctx.output(&out, |o| match &o.proof_id {
        Some(pid) => println!(
            "Voucher '{}' is associated with conflict proof ID: {}",
            o.local_instance_id, pid
        ),
        None => println!(
            "No conflict proof found for voucher '{}'.",
            o.local_instance_id
        ),
    })?;

    Ok(())
}

fn check_reputation(ctx: &CliContext, profile: &str, did: &str) -> Result<()> {
    let resolved_did = if did.contains("did:key:") || did.starts_with("ephemeral:") {
        did.to_string()
    } else {
        ctx.resolve_did_or_local_profile(did, None)?
    };

    let (app, _profile_info, _pwd) = ctx.unlock_profile(profile)?;
    let trust_status = app
        .check_reputation(&resolved_did)
        .with_context(|| format!("Failed to check reputation for '{resolved_did}'"))?;

    let out = ReputationOutput {
        subject_id: resolved_did,
        trust_status,
    };

    ctx.output(&out, |o| {
        println!("Reputation for subject: {}", o.subject_id);
        match &o.trust_status {
            TrustStatus::Clean => println!("  Status: Clean (no known double-spend conflicts)"),
            TrustStatus::KnownOffender(pid) => {
                println!("  Status: Known Offender! Active conflict proof: {pid}");
            }
            TrustStatus::Resolved { proof_id, note } => {
                println!("  Status: Resolved (local_override for proof: {proof_id})");
                if let Some(n) = note {
                    println!("  Note: {n}");
                }
            }
        }
    })?;

    Ok(())
}

fn export_proof(
    ctx: &CliContext,
    profile: &str,
    proof_id: &str,
    out: Option<PathBuf>,
    use_bs58: bool,
) -> Result<()> {
    let (app, _profile_info, _pwd) = ctx.unlock_profile(profile)?;
    let proof = app
        .get_proof_of_double_spend(proof_id)
        .with_context(|| format!("Failed to find double-spend proof '{proof_id}'"))?;

    let (format, payload) = if use_bs58 {
        let json_bytes = serde_json::to_vec(&proof)
            .context("Failed to serialize ProofOfDoubleSpend to JSON bytes")?;
        ("bs58".to_string(), bs58::encode(&json_bytes).into_string())
    } else {
        (
            "json".to_string(),
            serde_json::to_string_pretty(&proof)
                .context("Failed to serialize ProofOfDoubleSpend to pretty JSON")?,
        )
    };

    let out_file = if let Some(ref path) = out {
        std::fs::write(path, payload.as_bytes())
            .with_context(|| format!("Failed to write export to '{}'", path.display()))?;
        Some(path.display().to_string())
    } else {
        None
    };

    let result = ExportOutput {
        proof_id: proof.proof_id,
        offender_id: proof.offender_id,
        format,
        out_file,
        payload,
    };

    ctx.output(&result, |o| {
        if let Some(ref file) = o.out_file {
            println!(
                "Exported double-spend proof '{}' ({}) to '{}'.",
                o.proof_id, o.format, file
            );
        } else {
            println!("{}", o.payload);
        }
    })?;

    Ok(())
}

fn import_proof(
    ctx: &CliContext,
    profile: &str,
    input: Option<PathBuf>,
    bs58_arg: Option<String>,
    container: bool,
) -> Result<()> {
    let (mut app, _profile_info, pwd) = ctx.unlock_profile(profile)?;

    if let Some(ref str_val) = bs58_arg {
        app.import_proof_from_json(str_val.trim(), Some(&pwd))
            .context("Failed to import proof from Base58 string")?;
    } else if let Some(ref path) = input {
        let bytes = std::fs::read(path)
            .with_context(|| format!("Failed to read input file '{}'", path.display()))?;

        if container {
            app.import_proof_from_container(&bytes, Some(&pwd))
                .with_context(|| {
                    format!(
                        "Failed to import proof from SecureContainer in '{}'",
                        path.display()
                    )
                })?;
        } else {
            match serde_json::from_slice::<ProofOfDoubleSpend>(&bytes) {
                Ok(proof) => {
                    app.import_proof(proof, Some(&pwd))
                        .context("Failed to import proof into wallet")?;
                }
                Err(json_err) => {
                    let trimmed = match std::str::from_utf8(&bytes) {
                        Ok(s) => s.trim(),
                        Err(_) => bail!(
                            "Input file '{}' is neither valid JSON ({json_err}) nor UTF-8 Base58",
                            path.display()
                        ),
                    };
                    match bs58::decode(trimmed).into_vec() {
                        Ok(decoded_bytes) => {
                            let proof: ProofOfDoubleSpend = serde_json::from_slice(&decoded_bytes)
                                .with_context(|| {
                                    format!(
                                        "Failed to parse decoded Base58 bytes as ProofOfDoubleSpend from '{}'",
                                        path.display()
                                    )
                                })?;
                            app.import_proof(proof, Some(&pwd))
                                .context("Failed to import proof into wallet")?;
                        }
                        Err(bs58_err) => {
                            bail!(
                                "Failed to parse input file '{}' as JSON ({json_err}) or Base58 ({bs58_err})",
                                path.display()
                            );
                        }
                    }
                }
            }
        }
    } else {
        bail!("Either `--in <PATH>` or `--bs58 <STRING>` must be provided.");
    }

    let conflicts = app
        .list_conflicts()
        .context("Failed to query conflicts after import")?;
    let out = ImportOutput {
        imported: true,
        conflicts_count: conflicts.len(),
    };

    ctx.output(&out, |o| {
        println!(
            "Successfully imported double-spend proof. Total conflicts in profile: {}",
            o.conflicts_count
        );
    })?;

    Ok(())
}

fn set_override(
    ctx: &CliContext,
    profile: &str,
    proof_id: &str,
    allow: bool,
    note: Option<String>,
) -> Result<()> {
    let (mut app, _profile_info, pwd) = ctx.unlock_profile(profile)?;
    app.set_conflict_local_override(proof_id, allow, note.clone(), Some(&pwd))
        .with_context(|| format!("Failed to set local override for conflict '{proof_id}'"))?;

    let out = OverrideOutput {
        proof_id: proof_id.to_string(),
        allow,
        note,
    };

    ctx.output(&out, |o| {
        println!(
            "Set local override for proof '{}': allow={}, note={}",
            o.proof_id,
            o.allow,
            o.note.as_deref().unwrap_or("<none>")
        );
    })?;

    Ok(())
}

fn endorse_resolution(
    ctx: &CliContext,
    profile: &str,
    proof_id: &str,
    notes: Option<String>,
    out: Option<PathBuf>,
) -> Result<()> {
    let (app, _profile_info, pwd) = ctx.unlock_profile(profile)?;
    let endorsement = app
        .create_resolution_endorsement(proof_id, notes, Some(&pwd))
        .with_context(|| {
            format!("Failed to create resolution endorsement for proof '{proof_id}'")
        })?;

    let out_file = if let Some(ref path) = out {
        let serialized = serde_json::to_string_pretty(&endorsement)
            .context("Failed to serialize ResolutionEndorsement to JSON")?;
        std::fs::write(path, serialized.as_bytes())
            .with_context(|| format!("Failed to write endorsement to '{}'", path.display()))?;
        Some(path.display().to_string())
    } else {
        None
    };

    ctx.output(&endorsement, |e| {
        println!("Created Resolution Endorsement: {}", e.endorsement_id);
        println!("  Proof ID: {}", e.proof_id);
        println!("  Endorser ID: {}", e.endorser_id);
        println!("  Timestamp: {}", e.resolution_timestamp);
        if let Some(ref n) = e.notes {
            println!("  Notes: {n}");
        }
        if let Some(ref path) = out_file {
            println!("  Saved to: {path}");
        }
    })?;

    Ok(())
}

fn import_endorsement(ctx: &CliContext, profile: &str, input: &Path) -> Result<()> {
    let (mut app, _profile_info, pwd) = ctx.unlock_profile(profile)?;
    let bytes = std::fs::read(input)
        .with_context(|| format!("Failed to read endorsement file '{}'", input.display()))?;
    let endorsement: ResolutionEndorsement = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "Failed to parse ResolutionEndorsement from '{}'",
            input.display()
        )
    })?;

    app.import_resolution_endorsement(endorsement, Some(&pwd))
        .context("Failed to import resolution endorsement into wallet")?;

    let out = ImportEndorsementOutput { imported: true };
    ctx.output(&out, |_| {
        println!(
            "Successfully imported resolution endorsement from '{}'.",
            input.display()
        );
    })?;

    Ok(())
}

fn lock_request(
    ctx: &CliContext,
    profile: &str,
    local_id: &str,
    out: Option<PathBuf>,
) -> Result<()> {
    use rand_core::RngCore;
    let (app, _profile_info, _pwd) = ctx.unlock_profile(profile)?;
    let mut nonce = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut nonce);
    let bytes = app
        .generate_l2_batch_requests(local_id, &nonce, 8, &HashMap::new())
        .with_context(|| format!("Failed to generate Sync Lock batch requests for '{local_id}'"))?;
    let out_file = if let Some(ref path) = out {
        std::fs::write(path, &bytes)?;
        Some(path.display().to_string())
    } else {
        None
    };
    let json_val: serde_json::Value = serde_json::from_slice(&bytes)?;
    let result = LockRequestOutput {
        local_instance_id: local_id.to_string(),
        out_file,
        requests: json_val,
    };
    ctx.output(&result, |o| {
        println!(
            "Sync Lock Batch Requests for voucher '{}':",
            o.local_instance_id
        );
        if let Ok(pretty) = serde_json::to_string_pretty(&o.requests) {
            println!("{pretty}");
        }
    })?;
    Ok(())
}

fn status_query(
    ctx: &CliContext,
    profile: &str,
    local_id: &str,
    out: Option<PathBuf>,
) -> Result<()> {
    let (app, _profile_info, _pwd) = ctx.unlock_profile(profile)?;
    let targets = app
        .generate_l2_read_urls(local_id)
        .with_context(|| format!("Failed to generate Sync Lock read paths for '{local_id}'"))?;
    let out_file = if let Some(ref path) = out {
        std::fs::write(path, serde_json::to_vec_pretty(&targets)?)?;
        Some(path.display().to_string())
    } else {
        None
    };
    let result = StatusQueryOutput {
        local_instance_id: local_id.to_string(),
        out_file,
        targets,
    };
    ctx.output(&result, |o| {
        println!(
            "Sync Lock Static Read Targets for voucher '{}':",
            o.local_instance_id
        );
        for t in &o.targets {
            println!("  - {t}");
        }
    })?;
    Ok(())
}

fn list_intents(ctx: &CliContext, profile: &str) -> Result<()> {
    let (app, _profile_info, _pwd) = ctx.unlock_profile(profile)?;
    let intents: Vec<L2SendIntent> = app.unresolved_l2_send_intents()?;
    ctx.output(&intents, |list| {
        if list.is_empty() {
            println!("No unresolved Sync Lock send intents.");
            return;
        }
        println!("Unresolved Sync Lock Send Intents ({}):", list.len());
        for i in list {
            println!(
                "  - Local ID: {}  |  anchor: {}  |  entries: {}  |  receipts: {}",
                i.local_instance_id,
                hex::encode(i.anchor_id),
                i.entries.len(),
                i.collected_receipts.len(),
            );
        }
    })?;
    Ok(())
}

#[cfg(target_arch = "wasm32")]
fn sync_l2(_ctx: &CliContext, _profile: &str, _local_id: &str) -> Result<()> {
    bail!("Sync Lock HTTP transport is not supported on wasm32 targets")
}

#[cfg(not(target_arch = "wasm32"))]
fn is_blocked_cli_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
            let is_doc = (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113);
            let is_reserved_extra =
                o[0] == 0 || (o[0] == 198 && (o[1] & 0xfe) == 18) || o[0] >= 240;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_cgnat
                || is_doc
                || is_reserved_extra
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_cli_ip(std::net::IpAddr::V4(mapped));
            }
            let s = v6.segments();
            // NAT64 (64:ff9b::/96, 64:ff9b:1::/48)
            if (s[0] == 0x0064
                && s[1] == 0xff9b
                && s[2] == 0
                && s[3] == 0
                && s[4] == 0
                && s[5] == 0)
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
            {
                return true;
            }
            // IPv4-translated (::ffff:0:0:0/96) and deprecated IPv4-compatible (::/96)
            if (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0)
                || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
            {
                return true;
            }
            // 6to4 (2002::/16), Teredo (2001::/32), Benchmarking (2001:2::/48), ORCHID, Discard (100::/64), Doc (2001:db8::/32, 3fff::/20)
            if s[0] == 0x2002
                || (s[0] == 0x2001 && s[1] == 0)
                || (s[0] == 0x2001 && s[1] == 2 && s[2] == 0)
                || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0010)
                || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020)
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] & 0xfff0) == 0x3ff0
            {
                return true;
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || (s[0] & 0xffc0) == 0xfec0
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn validate_and_pin_cli_sync_url(
    raw: &str,
) -> Result<(String, Option<(String, std::net::SocketAddr)>)> {
    use std::net::ToSocketAddrs;
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|e| anyhow::anyhow!("Invalid Sync Lock server URL '{}': {}", raw, e))?;
    if parsed.scheme() != "https" {
        bail!("Sync Lock server URL must use HTTPS: '{}'", raw);
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        bail!(
            "Sync Lock server URL must not contain credentials, query, or fragment: '{}'",
            raw
        );
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("Missing host in Sync Lock URL '{}'", raw))?;
    if host_str.ends_with('.') {
        bail!(
            "Sync Lock server host must not have a trailing dot: '{}'",
            raw
        );
    }
    let host_clean = host_str.trim_matches(|c| c == '[' || c == ']');
    let lower = host_clean.to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        bail!("Blocked internal Sync Lock host '{}'", host_str);
    }
    if let Ok(ip) = host_clean.parse::<std::net::IpAddr>() {
        if is_blocked_cli_ip(ip) {
            bail!("Blocked private/loopback Sync Lock IP '{}'", ip);
        }
        return Ok((parsed.as_str().trim_end_matches('/').to_string(), None));
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs: Vec<std::net::SocketAddr> = (host_clean, port)
        .to_socket_addrs()
        .map_err(|e| anyhow::anyhow!("DNS resolution failed for '{}': {}", host_clean, e))?
        .collect();
    if addrs.is_empty() || addrs.iter().any(|a| is_blocked_cli_ip(a.ip())) {
        bail!(
            "Blocked resolved IP address for Sync Lock host '{}'",
            host_clean
        );
    }
    Ok((
        parsed.as_str().trim_end_matches('/').to_string(),
        Some((host_clean.to_string(), addrs[0])),
    ))
}

#[cfg(not(target_arch = "wasm32"))]
fn sync_l2(ctx: &CliContext, profile: &str, local_id: &str) -> Result<()> {
    use rand_core::RngCore;
    let (mut app, _profile_info, pwd) = ctx.unlock_profile(profile)?;
    let mut nonce = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut nonce);

    let intent = app
        .prepare_l2_send_intent(local_id, l2_gateway::DEFAULT_LOCK_POW_BASE_BITS, Some(&pwd))
        .with_context(|| format!("Failed to prepare Sync Lock intent for '{local_id}'"))?;
    let reqs = app.build_intent_committee_requests(local_id, &nonce, &HashMap::new(), true)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    const MAX_L2_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
    let mut collected = Vec::new();
    let mut competing = None;
    let mut server_errors = Vec::new();
    for (srv, batch_req) in reqs {
        let (clean_base, pinned) = match validate_and_pin_cli_sync_url(&srv.write_url) {
            Ok(v) => v,
            Err(e) => {
                server_errors.push(format!("{}: {e:#}", srv.write_url));
                continue;
            }
        };
        let mut client_builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30));
        #[cfg(target_os = "android")]
        {
            let roots: Vec<reqwest::Certificate> = webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .filter_map(|c| reqwest::Certificate::from_der(c.as_ref()).ok())
                .collect();
            client_builder = client_builder.tls_certs_only(roots);
        }
        if let Some((host, addr)) = pinned {
            client_builder = client_builder.resolve(&host, addr);
        }
        let client = match client_builder.build() {
            Ok(c) => c,
            Err(e) => {
                server_errors.push(format!("{}: {e:#}", srv.write_url));
                continue;
            }
        };
        let url = format!("{clean_base}?lock");
        let resp_res: anyhow::Result<SyncLockBatchResponse> = rt.block_on(async {
            let mut r = client.post(&url).json(&batch_req).send().await?;
            let status = r.status();
            if let Some(len) = r.content_length()
                && len > MAX_L2_RESPONSE_BYTES as u64
            {
                bail!("Server {} response exceeds max size ({} bytes)", url, len);
            }
            let mut body = Vec::new();
            while let Some(chunk) = r.chunk().await? {
                if body.len().saturating_add(chunk.len()) > MAX_L2_RESPONSE_BYTES {
                    bail!(
                        "Server {} response body exceeds {} bytes",
                        url,
                        MAX_L2_RESPONSE_BYTES
                    );
                }
                body.extend_from_slice(&chunk);
            }
            if !status.is_success() {
                let text = String::from_utf8_lossy(&body);
                bail!("Server {} returned HTTP {}: {}", url, status, text);
            }
            Ok(serde_json::from_slice(&body)?)
        });
        match resp_res {
            Ok(resp) => {
                collected.extend(resp.receipts);
                if let Some(c) = resp.conflict {
                    collected.push(c.receipt);
                    if let Ok(entry) =
                        human_money_core::humoco_proto::LockEntry::from_wire_hex(&c.competing_entry)
                    {
                        competing = Some(entry);
                    }
                }
            }
            Err(e) => {
                server_errors.push(format!("{url}: {e:#}"));
            }
        }
    }
    if collected.is_empty() && competing.is_none() && !server_errors.is_empty() {
        bail!(
            "All L2 servers failed during sync: {}",
            server_errors.join("; ")
        );
    }

    let now_ms = human_money_core::services::utils::current_unix_timestamp_ms();
    let (term, eq) = app.record_intent_server_receipts(
        local_id,
        &nonce,
        &collected,
        competing.as_ref(),
        l2_gateway::DEFAULT_LOCK_POW_BASE_BITS,
        now_ms,
        Some(&pwd),
    )?;
    if let Some(ep) = eq {
        bail!(
            "Server equivocation detected during Sync: {:?}",
            ep.verify()
        );
    }
    let outcome = match term {
        Some(human_money_core::models::l2_intent::IntentTerminalResolution::Conflicted {
            observed_child,
            ..
        }) => L2ProcessingOutcome::Quarantined {
            reason: format!("ConflictSeen: {observed_child}"),
        },
        Some(human_money_core::models::l2_intent::IntentTerminalResolution::Confirmed {
            ..
        }) => L2ProcessingOutcome::Confirmed {
            quorum_certificates: Vec::new(),
        },
        _ => {
            let trusted: Vec<_> = intent.manifest.servers.iter().map(|s| s.lock_pub).collect();
            let voucher =
                app.with_wallet(|w| w.get_voucher_instance(local_id).map(|v| v.voucher.clone()))?;
            if let Some(v) = voucher {
                let target_entry = intent.entries.last().ok_or_else(|| {
                    anyhow::anyhow!("L2SendIntent for '{}' has no entries", local_id)
                })?;
                l2_gateway::evaluate_bundle_checkout(
                    &v,
                    &intent.manifest,
                    &target_entry.slot,
                    &target_entry.child_lock,
                    &nonce,
                    &collected,
                    "",
                    &trusted,
                    &[],
                )
            } else {
                L2ProcessingOutcome::Yellow {
                    reason: "Voucher archived after spend; intent receipts updated".into(),
                }
            }
        }
    };
    let _manifest: &AnchorManifest = &intent.manifest;
    let out = SyncOutput {
        local_instance_id: local_id.to_string(),
        outcome,
    };
    ctx.output(&out, |o| {
        println!(
            "Sync Lock result for '{}': {:?}",
            o.local_instance_id, o.outcome
        )
    })?;
    Ok(())
}
