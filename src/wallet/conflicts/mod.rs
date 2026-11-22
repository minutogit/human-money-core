//! # src/wallet/conflicts/mod.rs
//!
//! Contains the implementation of `Wallet` methods responsible for
//! double-spend detection, fingerprint management, proof handling
//! as well as storage maintenance, cleanup and helper utilities.
//! This module consolidates the former `conflict_handler.rs` and
//! `maintenance.rs` into a single coherent domain.

mod gossip;
mod ingress;
mod maintenance;
mod proofs;

pub(crate) use ingress::{extract_victim_witness_from_tx, resolve_conflict_offline};
