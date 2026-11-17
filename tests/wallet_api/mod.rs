// tests/wallet_api/mod.rs
// cargo test --test wallet_api_tests
//!
//! Declares the submodules for API integration tests.

mod endorsed_vouchers;
pub mod general_workflows;
pub mod signature_workflows;

// Declares the module for complex state and conflict tests.
mod state_management;
// Declares the module for atomic state management tests (transactionality).
mod chained_workflows;
mod conflict_detection;
mod conflict_management;
mod event_sourcing;
mod future_dates;
mod hostile_bundles;
mod hostile_standards;
mod lifecycle_and_data;
mod local_ids;
mod maintenance;
mod mixed_mode_vulnerability;
mod multi_identity_vulnerability;
mod privacy_balance_checks;
mod proof_persistence;
mod role_integration;
mod transactionality;
mod voucher_states;
mod wallet_queries;
