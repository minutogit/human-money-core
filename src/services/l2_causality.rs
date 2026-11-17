//! Causal per-hop L2 sidecars (`CausalOutputProof`). L1 transactions, canonical
//! serialization, and SST tags remain byte-stable; the transaction author
//! binds each output hop to its parent slot and output branch.
use crate::{
    Error,
    models::voucher::{Transaction, Voucher},
    services::{crypto, utils},
};
use humoco_proto::{
    causal::CausalOutputProof,
    crypto::{derive_slot, hash_pubkey_sha3},
};

fn invalid(reason: &str) -> Error {
    Error::Validation(crate::error::ValidationError::SecurityViolation(
        reason.into(),
    ))
}

fn find_parent_index(voucher: &Voucher, tx_idx: usize, prev_hash: &str) -> Result<usize, Error> {
    if tx_idx == 0 {
        return Err(invalid("non-init transaction cannot appear at index 0"));
    }
    let immediate = tx_idx - 1;
    if crypto::get_hash(utils::to_canonical_json(&voucher.transactions[immediate])?) == prev_hash {
        return Ok(immediate);
    }
    for idx in (0..tx_idx).rev() {
        if crypto::get_hash(utils::to_canonical_json(&voucher.transactions[idx])?) == prev_hash {
            return Ok(idx);
        }
    }
    Err(invalid("parent transaction matching prev_hash not found"))
}

struct CausalTxPosition {
    depth: u32,
    parent_slot: [u8; 32],
    output_branch: u8,
    slot: [u8; 32],
    anchor_id: [u8; 32],
}

fn resolve_tx_causal_position(
    voucher: &Voucher,
    tx: &Transaction,
) -> Result<CausalTxPosition, Error> {
    let decode = |value: &str, field: &str| crypto::decode_bs58_fixed::<32>(value, field);
    let anchor_id = voucher.layer2_anchor.unwrap_or([0u8; 32]);

    if tx.t_type == "init" {
        let ds_tag = decode(&tx.t_id, "transaction_id")?;
        let slot = derive_slot(&anchor_id, &ds_tag);
        return Ok(CausalTxPosition {
            depth: 0,
            parent_slot: [0u8; 32],
            output_branch: 0,
            slot,
            anchor_id,
        });
    }

    let pos = voucher
        .transactions
        .iter()
        .position(|t| t.t_id == tx.t_id)
        .ok_or_else(|| invalid("transaction missing from voucher history"))?;
    let parent_idx = find_parent_index(voucher, pos, &tx.prev_hash)?;
    let parent_tx = &voucher.transactions[parent_idx];

    let mut depth: u32 = 1;
    let mut cur_idx = parent_idx;
    let max_hops = voucher.transactions.len();
    while voucher.transactions[cur_idx].t_type != "init" {
        cur_idx = find_parent_index(voucher, cur_idx, &voucher.transactions[cur_idx].prev_hash)?;
        depth = depth
            .checked_add(1)
            .ok_or_else(|| invalid("causal depth overflow"))?;
        if (depth as usize) > max_hops {
            return Err(invalid("cycle detected in voucher transaction chain"));
        }
    }

    let parent_ds_tag = if parent_tx.t_type == "init" {
        decode(&parent_tx.t_id, "parent_transaction_id")?
    } else {
        let ds_tag_str = &parent_tx
            .trap_data
            .as_ref()
            .ok_or_else(|| invalid("parent spend transaction missing trap_data"))?
            .ds_tag;
        decode(ds_tag_str, "parent_ds_tag")?
    };
    let parent_slot = derive_slot(&anchor_id, &parent_ds_tag);

    let ds_tag_str = &tx
        .trap_data
        .as_ref()
        .ok_or_else(|| invalid("spend transaction missing trap_data"))?
        .ds_tag;
    let ds_tag = decode(ds_tag_str, "ds_tag")?;
    let slot = derive_slot(&anchor_id, &ds_tag);

    let sender = decode(
        tx.sender_ephemeral_pub
            .as_deref()
            .ok_or_else(|| invalid("output author missing"))?,
        "sender_pubkey",
    )?;
    let sender_hash = hash_pubkey_sha3(&sender);
    let matches_recv = parent_tx
        .receiver_ephemeral_pub_hash
        .as_deref()
        .map(|h| decode(h, "parent_receiver_pubkey_hash"))
        .transpose()?
        == Some(sender_hash);
    let matches_change = parent_tx
        .change_ephemeral_pub_hash
        .as_deref()
        .map(|h| decode(h, "parent_change_pubkey_hash"))
        .transpose()?
        == Some(sender_hash);

    let output_branch = if matches_recv {
        0
    } else if matches_change {
        1
    } else {
        return Err(invalid(
            "sender_pubkey does not match parent receiver or change output",
        ));
    };

    Ok(CausalTxPosition {
        depth,
        parent_slot,
        output_branch,
        slot,
        anchor_id,
    })
}

/// Authenticates one transaction's outputs using its ORIGINAL ephemeral author.
/// This never re-signs or changes a Layer-1 transaction or its SST trap.
pub fn create_output_proof(
    voucher: &Voucher,
    key: impl Into<crypto::EphemeralKey>,
) -> Result<CausalOutputProof, Error> {
    let key = key.into();
    let tx = voucher
        .transactions
        .last()
        .ok_or_else(|| invalid("output transaction missing"))?;
    let decode = |value: &str, field: &str| crypto::decode_bs58_fixed::<32>(value, field);
    let sender = decode(
        tx.sender_ephemeral_pub
            .as_deref()
            .ok_or_else(|| invalid("output author missing"))?,
        "sender_pubkey",
    )?;
    if sender != key.verifying_key().to_bytes() {
        return Err(invalid("output proof requires original author key"));
    }
    let CausalTxPosition {
        depth,
        parent_slot,
        output_branch,
        slot,
        anchor_id,
    } = resolve_tx_causal_position(voucher, tx)?;
    let receiver_pubkey_hash = decode(
        tx.receiver_ephemeral_pub_hash
            .as_deref()
            .ok_or_else(|| invalid("receiver_ephemeral_pub_hash missing"))?,
        "receiver_pubkey_hash",
    )?;
    let change_pubkey_hash = tx
        .change_ephemeral_pub_hash
        .as_deref()
        .map(|hash| decode(hash, "change_pubkey_hash"))
        .transpose()?;

    let mut proof = CausalOutputProof {
        anchor_id,
        slot,
        parent_slot,
        output_branch,
        depth,
        child_lock: decode(&tx.t_id, "transaction_id")?,
        sender_pubkey: sender,
        receiver_pubkey_hash,
        change_pubkey_hash,
        causal_sig: [0; 64],
    };
    proof.causal_sig = key.sign(&proof.digest().map_err(invalid)?).to_bytes();
    Ok(proof)
}

/// A recipient checks every supplied sidecar against its actual full L1 deed.
/// A proof with an invented output/state hash is never enough to receive goods.
pub fn validate_output_proof(
    voucher: &Voucher,
    tx: &Transaction,
    proof: &CausalOutputProof,
) -> Result<(), Error> {
    let decode = |value: &str, field: &str| crypto::decode_bs58_fixed::<32>(value, field);
    let CausalTxPosition {
        depth,
        parent_slot,
        output_branch,
        slot,
        anchor_id,
    } = resolve_tx_causal_position(voucher, tx)?;
    let expected_sender = decode(
        tx.sender_ephemeral_pub
            .as_deref()
            .ok_or_else(|| invalid("output author missing"))?,
        "sender_pubkey",
    )?;
    let expected_receiver = decode(
        tx.receiver_ephemeral_pub_hash
            .as_deref()
            .ok_or_else(|| invalid("receiver_ephemeral_pub_hash missing"))?,
        "receiver_pubkey_hash",
    )?;
    let expected_change = tx
        .change_ephemeral_pub_hash
        .as_deref()
        .map(|hash| decode(hash, "change_pubkey_hash"))
        .transpose()?;

    if !proof.verify()
        || proof.anchor_id != anchor_id
        || proof.slot != slot
        || proof.parent_slot != parent_slot
        || proof.output_branch != output_branch
        || proof.depth != depth
        || proof.child_lock != decode(&tx.t_id, "transaction_id")?
        || proof.sender_pubkey != expected_sender
        || proof.receiver_pubkey_hash != expected_receiver
        || proof.change_pubkey_hash != expected_change
    {
        return Err(invalid(
            "L2 output sidecar does not match the immutable L1 deed",
        ));
    }
    Ok(())
}
