---
name: design-decisions
description: Architectural rationale ("why") behind key decisions in human_money_core (SAI, FileStorage, TOML, CEL, SST V4, Sync-Locks, and AccessMode).
---

# `human_money_core` — Design Decisions

Captures **why** core architectural choices were made. Concrete schemas and protocol layouts live in [`project-context`](../project-context/SKILL.md).

## 1. Domain & Data Formats

- **`PublicProfile.gender: Option<String>`:** Uses optional ISO 5218 string codes (`"0"`, `"1"`, `"2"`, `"9"`) in [`PublicProfile`](../../../src/models/profile.rs) rather than rigid enums or ints, keeping CEL rules (`s.details.gender == '1'`) simple and extensible.
- **Voucher Standards in TOML:** Chosen over JSON because inline comments clarify legal/economic intent; strict `[immutable]` vs `[mutable]` split lets issuers update wording/URLs without invalidating circulating vouchers (`logic_hash` stays constant).
- **Collateral vs. Guarantors:** `collateral_type = "personal_guarantee"` leaves `Voucher.collateral = None` and expresses guarantees natively via `VoucherSignature` (`role = "guarantor"`), avoiding premature over-engineering while keeping `collateral` as an extension point for asset-backed standards.

## 2. Identity, Storage & Security Layers

- **Local `local_voucher_instance_id`:** Split transactions spawn multiple wallet holdings sharing one `voucher_id`; hashing `(voucher_id, t_id)` yields a collision-free local primary key.
- **SAI & Binary-Pubkey Firewalls:** Identity checks (creator recirculation lock, issuance firewall, `redeem`, anti-signature-reuse) compare underlying `[u8; 32]` Ed25519 public keys instead of raw prefixed `user_id` strings, allowing multi-device prefixes (`creator-pc@...` / `creator-mobile@...`) without enabling Sybil reuse.
- **Concrete `FileStorage` (No `Storage` Trait):** Direct encrypted file storage eliminates mock/real drift and simplifies atomic `WalletSeal` + SHA3-256 `StorageIntegrity` verification (`cfg(not(target_arch = "wasm32"))` preserves WASM compilation).
- **Length-Prefixed Hashing & Resource Caps:** Multi-part hashes strictly use `get_hash_from_slices` to defeat delimiter/concatenation malleability. Bounds (`MAX_PENDING_EVENTS = 256`, `MAX_BUNDLE_HISTORY = 1000`, `CONSOLIDATION_ZONE_THRESHOLD = 128`, `MAX_PATH_DEPTH = 256`, `512` CEL iterations, `amount_decimal_places <= 18`) prevent mobile/WASM OOM and `Decimal` panics.
- **`AccessMode` & Mnemonic Vault Isolation (`CORE-017`):** Secondary credentials (Quick/Cashier PINs) bind to `.secondary_auth.json` and cannot touch `MnemonicVaultPayload` or `DailyPay`/`ReceiveOnly`-forbidden operations.
- **Stealth Mode vs. Local Forensics (`HMSEC-SA06-05`):** Voucher chains and containers omit identities in `"stealth"` mode, whereas direct counterparty IDs remain inside the user's encrypted `WalletEvent` log so offline double-spends can be traced hop-by-hop manually.

## 3. Conflicts, SST V4 & Layer 2

- **30/70 KISS Conflict Gossip:** Replaced earlier negative-depth VIP gossip with stateless Bernoulli sampling (30% `direct_queue`, 70% `fresh_gossip_pool`) over verified `ds_tag` fingerprints — zero global consensus, minimal metadata.
- **Why SST V4 Replaced Legacy V2/V3:**
  - Legacy V2 allowed framing innocent victims via arbitrary slope `m'`.
  - V3 introduced Schnorr sharding, and **SST V4 (`HMC_TX_AUTH_V4`)** finalized computational single-shard hiding, identity-bound output openings, length-prefixed authorization over timestamps/deletable_at/guard commitment, and **`VictimWitnessDisclosure`** so bare gossip stays `ephemeral:<E>` while victim-verified conflicts deterministically prove `did:key` ownership without framing.
- **Subjective `ResolutionEndorsement`:** Importing a settlement endorsement records subjective WoT evidence only — third-party wallets never auto-clear quarantine/offender flags without an explicit user `local_override`.
- **Opaque `Voucher.layer2_anchor` (`CORE-019` / `ADR-001`):** Commits Rev-1 `AnchorManifest` hash (`None` for `N=0` offline vouchers) inside `voucher_id` without coupling L1 to Sync-Lock URLs, enabling future worldwide HMNN reactivation via a separate domain tag.
- **Idempotent L2 Retries & `DurablePurchaseBinding` (Z01/Z08):** Matching local `t_id` on an L2 conflict verdict resolves as an idempotent retry (never spurious quarantine), while automatic PoS release requires backend-verified `DurablePurchaseBinding`.
