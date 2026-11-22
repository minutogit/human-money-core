//! Stateless authority, proposal, veto, heartbeat, and manifest-assembly helpers
//! for `humoco-sync` Sync Lock committee rotation (`CORE-021`, Concept §5.4–§5.6).

use crate::error::{ValidationError, VoucherCoreError};
use crate::models::profile::UserIdentity;
use ed25519_dalek::{Signer, SigningKey};
use humoco_proto::{
    AnchorManifest, CREATOR_INACTIVITY_TAKEOVER_SECS, CommitteeSignature, CreatorHeartbeat,
    GuarantorCosig, ImportAck, LockPubKey, MigrationCert, MigrationProposal, MigrationVeto,
    NominatedBy, ProposalInitiator, ServerEntry, verify_nomination_binding,
};

fn rot_err(msg: impl Into<String>) -> VoucherCoreError {
    VoucherCoreError::Validation(ValidationError::SecurityViolation(msg.into()))
}

/// Derives an unlinkable Ed25519 guarantor migration keypair (`guarantor_mig_sk`) from the
/// guarantor's identity secret key and a per-anchor context nonce.
pub fn derive_guarantor_mig_signing_key(
    identity: &UserIdentity,
    context_nonce: &[u8],
) -> Result<SigningKey, VoucherCoreError> {
    if context_nonce.is_empty() {
        return Err(rot_err(
            "guarantor migration context_nonce must not be empty",
        ));
    }
    let mut prefixed = Vec::with_capacity(10 + context_nonce.len());
    prefixed.extend_from_slice(b"guarantor:");
    prefixed.extend_from_slice(context_nonce);
    let seed = humoco_proto::derive_anchor_mig_seed(&identity.signing_key.to_bytes(), &prefixed)
        .map_err(rot_err)?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Builds and signs a `Creator`-initiated committee rotation proposal and validates it against
/// `prev_manifest` (including nomination-binding checks).
#[allow(clippy::too_many_arguments)]
pub fn build_creator_rotation_proposal(
    anchor_id: [u8; 32],
    prev_manifest: &AnchorManifest,
    new_threshold: u8,
    new_servers: Vec<ServerEntry>,
    new_successors: Vec<ServerEntry>,
    proposed_at: u64,
    creator_mig_sk: &SigningKey,
) -> Result<MigrationProposal, VoucherCoreError> {
    let mut proposal = MigrationProposal {
        anchor_id,
        from_rev: prev_manifest.revision,
        to_rev: prev_manifest
            .revision
            .checked_add(1)
            .ok_or_else(|| rot_err("manifest revision overflow"))?,
        new_threshold,
        new_servers,
        new_successors,
        retain_until_quarter: prev_manifest.retain_until_quarter,
        proposed_at,
        initiator: ProposalInitiator::Creator,
        proposer_sig: None,
        guarantor_cosigs: Vec::new(),
    };
    let digest = proposal.core_digest().map_err(rot_err)?;
    proposal.proposer_sig = Some(creator_mig_sk.sign(&digest).to_bytes());
    proposal
        .verify_against_manifest(&anchor_id, prev_manifest)
        .map_err(rot_err)?;
    Ok(proposal)
}

/// Builds and signs a `Guarantor`-initiated committee takeover proposal after confirming that the
/// 30-day (`2_592_000 s`) creator inactivity window has elapsed.
#[allow(clippy::too_many_arguments)]
pub fn build_guarantor_takeover_proposal(
    anchor_id: [u8; 32],
    prev_manifest: &AnchorManifest,
    new_threshold: u8,
    new_servers: Vec<ServerEntry>,
    new_successors: Vec<ServerEntry>,
    proposed_at: u64,
    guarantor_index: u8,
    guarantor_mig_sk: &SigningKey,
    last_creator_activity_secs: u64,
    now_secs: u64,
) -> Result<MigrationProposal, VoucherCoreError> {
    let threshold = last_creator_activity_secs.saturating_add(CREATOR_INACTIVITY_TAKEOVER_SECS);
    if now_secs < threshold {
        return Err(rot_err(format!(
            "creator 30-day inactivity period has not elapsed ({now_secs} < {threshold})"
        )));
    }
    let mut proposal = MigrationProposal {
        anchor_id,
        from_rev: prev_manifest.revision,
        to_rev: prev_manifest
            .revision
            .checked_add(1)
            .ok_or_else(|| rot_err("manifest revision overflow"))?,
        new_threshold,
        new_servers,
        new_successors,
        retain_until_quarter: prev_manifest.retain_until_quarter,
        proposed_at,
        initiator: ProposalInitiator::Guarantor { guarantor_index },
        proposer_sig: None,
        guarantor_cosigs: Vec::new(),
    };
    let digest = proposal.core_digest().map_err(rot_err)?;
    proposal.proposer_sig = Some(guarantor_mig_sk.sign(&digest).to_bytes());
    proposal
        .verify_against_manifest(&anchor_id, prev_manifest)
        .map_err(rot_err)?;
    Ok(proposal)
}

/// Builds an authority-free `HolderStandby` rotation proposal promoting the next declared standby
/// `successor` of matching `NominatedBy` origin for each `LockPubKey` listed in `failed_lock_pubs`.
pub fn build_holder_standby_proposal(
    anchor_id: [u8; 32],
    prev_manifest: &AnchorManifest,
    failed_lock_pubs: &[LockPubKey],
    proposed_at: u64,
) -> Result<MigrationProposal, VoucherCoreError> {
    let mut standby_pool = prev_manifest.successors.clone();
    let mut new_servers = Vec::with_capacity(prev_manifest.servers.len());

    for srv in &prev_manifest.servers {
        if failed_lock_pubs.contains(&srv.lock_pub) {
            let pos = standby_pool
                .iter()
                .position(|cand| cand.nominated_by == srv.nominated_by)
                .ok_or_else(|| {
                    rot_err("no declared standby successor available for failed server role")
                })?;
            new_servers.push(standby_pool.remove(pos));
        } else {
            new_servers.push(srv.clone());
        }
    }

    let proposal = MigrationProposal {
        anchor_id,
        from_rev: prev_manifest.revision,
        to_rev: prev_manifest
            .revision
            .checked_add(1)
            .ok_or_else(|| rot_err("manifest revision overflow"))?,
        new_threshold: prev_manifest.threshold,
        new_servers,
        new_successors: standby_pool,
        retain_until_quarter: prev_manifest.retain_until_quarter,
        proposed_at,
        initiator: ProposalInitiator::HolderStandby,
        proposer_sig: None,
        guarantor_cosigs: Vec::new(),
    };
    proposal
        .verify_against_manifest(&anchor_id, prev_manifest)
        .map_err(rot_err)?;
    Ok(proposal)
}

/// Appends a guarantor co-signature to an existing `MigrationProposal` and validates it against `prev_manifest`.
pub fn cosign_proposal_as_guarantor(
    proposal: &mut MigrationProposal,
    prev_manifest: &AnchorManifest,
    guarantor_index: u8,
    guarantor_mig_sk: &SigningKey,
) -> Result<(), VoucherCoreError> {
    let expected_pub = prev_manifest
        .authority
        .guarantor_mig_pubs
        .get(usize::from(guarantor_index))
        .ok_or_else(|| rot_err("guarantor_index out of range in manifest authority"))?;
    if guarantor_mig_sk.verifying_key().to_bytes() != *expected_pub {
        return Err(rot_err(
            "guarantor_mig_sk does not match manifest.authority.guarantor_mig_pubs[guarantor_index]",
        ));
    }
    if !proposal
        .guarantor_cosigs
        .iter()
        .any(|c| c.guarantor_index == guarantor_index)
    {
        let digest = proposal.core_digest().map_err(rot_err)?;
        proposal.guarantor_cosigs.push(GuarantorCosig {
            guarantor_index,
            sig: guarantor_mig_sk.sign(&digest).to_bytes(),
        });
    }
    proposal
        .verify_against_manifest(&proposal.anchor_id, prev_manifest)
        .map_err(rot_err)?;
    Ok(())
}

/// Signs a `CreatorHeartbeat` (`HUMOCO_CREATOR_HB_V1`) proving live creator activity.
pub fn build_creator_heartbeat(
    anchor_id: [u8; 32],
    timestamp_secs: u64,
    creator_mig_sk: &SigningKey,
) -> Result<CreatorHeartbeat, VoucherCoreError> {
    if timestamp_secs == 0 {
        return Err(rot_err("heartbeat timestamp must be positive"));
    }
    let mut hb = CreatorHeartbeat {
        anchor_id,
        timestamp_secs,
        sig: [0; 64],
    };
    hb.sig = creator_mig_sk.sign(&hb.digest()).to_bytes();
    Ok(hb)
}

/// Evaluates whether an online guarantor app must automatically veto `proposal`.
///
/// Returns `Some(reason)` if `proposal` fails nomination/authority checks, reduces guarantor
/// protection without consent, or drops/alters `Guarantor(guarantor_index)` seats without that
/// guarantor's consent or standby replacement.
pub fn evaluate_guarantor_veto_reason(
    prev_manifest: &AnchorManifest,
    proposal: &MigrationProposal,
    guarantor_index: u8,
) -> Option<&'static str> {
    let outcome = match proposal.verify_against_manifest(&proposal.anchor_id, prev_manifest) {
        Ok(o) => o,
        Err(reason) => return Some(reason),
    };
    if outcome.guarantor_protection_reduced {
        return Some("proposal reduces guarantor protection without co-signature or successor");
    }
    if matches!(
        proposal.initiator,
        ProposalInitiator::Guarantor {
            guarantor_index: idx
        } if idx == guarantor_index
    ) || proposal
        .guarantor_cosigs
        .iter()
        .any(|c| c.guarantor_index == guarantor_index)
    {
        return None;
    }

    if proposal.new_threshold < prev_manifest.threshold {
        return Some("proposal lowers committee threshold without guarantor co-signature");
    }

    let role = NominatedBy::Guarantor(guarantor_index);
    let prev_seats: Vec<&ServerEntry> = prev_manifest
        .servers
        .iter()
        .filter(|s| s.nominated_by == role)
        .collect();
    let next_seats: Vec<&ServerEntry> = proposal
        .new_servers
        .iter()
        .filter(|s| s.nominated_by == role)
        .collect();
    if prev_seats != next_seats {
        // Check whether a purely standby promotion from the guarantor's own standby list explains the delta
        if verify_nomination_binding(prev_manifest, proposal).is_ok() {
            let valid_standby_only = next_seats.iter().all(|s| {
                prev_seats.contains(s)
                    || prev_manifest
                        .successors
                        .iter()
                        .any(|succ| succ == *s && succ.nominated_by == role)
            }) && next_seats.len() == prev_seats.len();
            if !valid_standby_only {
                return Some("unauthorized modification of guarantor-nominated server seat");
            }
        } else {
            return Some("nomination binding violation on guarantor seat");
        }
    }
    None
}

/// Signs a `MigrationVeto` (`HUMOCO_MIGRATION_VETO_V1`) cancelling an active proposal during timelock.
pub fn sign_migration_veto(
    authority_sk: &SigningKey,
    anchor_id: [u8; 32],
    from_rev: u64,
    proposal_hash: [u8; 32],
    vetoed_at: u64,
) -> Result<MigrationVeto, VoucherCoreError> {
    if vetoed_at == 0 {
        return Err(rot_err("vetoed_at timestamp must be positive"));
    }
    let mut veto = MigrationVeto {
        anchor_id,
        from_rev,
        proposal_hash,
        vetoer_pub: authority_sk.verifying_key().to_bytes(),
        vetoed_at,
        sig: [0; 64],
    };
    veto.sig = authority_sk.sign(&veto.digest()).to_bytes();
    Ok(veto)
}

/// Assembles and strictly verifies the next-revision [`AnchorManifest`] from completed Phase 2/3 artifacts.
///
/// Returns `(next_manifest, guarantor_protection_reduced)`.
pub fn assemble_migrated_manifest(
    prev_manifest: &AnchorManifest,
    anchor_id: &[u8; 32],
    proposal: MigrationProposal,
    imported_state_hash: [u8; 32],
    import_acks: Vec<ImportAck>,
    commit_sigs: Vec<CommitteeSignature>,
) -> Result<(AnchorManifest, bool), VoucherCoreError> {
    let cert = MigrationCert {
        anchor_id: *anchor_id,
        genesis_manifest: if prev_manifest.revision == 1 {
            Some(Box::new(prev_manifest.clone()))
        } else {
            None
        },
        proposal,
        imported_state_hash,
        import_acks,
        commit_sigs,
    };
    let (next_manifest, reduced) = cert
        .verify_step(anchor_id, prev_manifest)
        .map_err(rot_err)?;
    next_manifest.verify_anchor_id(anchor_id).map_err(rot_err)?;
    Ok((next_manifest, reduced))
}
