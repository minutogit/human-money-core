---
name: project-context
description: Technical architecture, schema, cryptography, and module overview for human_money_core.
---

# `human_money_core` — Technical Context

Canonical overview of domain models, cryptography, persistence, and Layer-2/WoT integration in `human_money_core`. Authoritative invariant guardrails live in [`AGENTS.md`](../../../AGENTS.md); live facade docs live in [`src/app_service/api_readme.md`](../../../src/app_service/api_readme.md).

## 1. Architecture & Layer Stack

- **`app_service/`:** High-level client facade (`AppService`, lifecycle, transactions, checkout, L2 intents, conflicts, backup/storage ops).
- **`wallet/`:** Wallet instance management, coin selection (`s_wot` gravitational scoring), reconciliation, conflict gossip/ingress/proofs, routing memory, event sourcing.
- **`services/`:** Pure stateless logic — `crypto` (Ed25519/X25519/ChaCha20Poly1305/SHA3-256/Argon2id/HKDF), `trap_manager` (SST V4), `conflict_manager`, `l2_gateway`, `l2_causality`, `l2_rotation`, `trust_provider`, `dynamic_policy_engine` (CEL), `bundle_processor`, `jws_profile_service`, `voucher_validation`, `latency_router`, `mnemonic`.
- **`models/`:** Canonical `snake_case` domain models (`voucher`, `voucher_standard_definition`, `layer2_api`, `conflict`, `profile`, `seal`, `secure_container`, `signature`, `storage_integrity`, `backup`, `wallet_event`, `l2_intent`).
- **`storage/`:** Concrete encrypted-file persistence **`FileStorage`** (no `Storage` trait; target-gated `cfg(not(target_arch = "wasm32"))`) with `AccessMode::{Full, DailyPay, ReceiveOnly}`, `WalletSeal` rollback protection, SHA3-256 storage integrity, and `.wallet.lock`.
- **`archive/`:** `FileVoucherArchive` for long-term voucher history.
- **`bindings/wasm/`:** Standalone WASM wrapper crate (`human_money_wasm`); `human_money_core` itself contains zero JS bindings and zero network calls (`reqwest` exists only in `src/bin/wallet_cli/conflict_cmd.rs`).

## 2. Voucher & Transaction Schema (`src/models/voucher.rs`)

- **Voucher Container (`Voucher`):**
  - `voucher_standard`: `{ name, uuid, standard_definition_hash }` (no embedded `template` block).
  - `voucher_id`, `voucher_nonce`, `creation_date`, `valid_until`, `non_redeemable_test_voucher`.
  - `layer2_anchor`: `Option<[u8; 32]>` (lowercase hex; opaque 32B commitment to Rev-1 `AnchorManifest`, `None` for offline-only `N = 0` vouchers — covered by `voucher_id` & guarantor signatures, never interpreted by L1).
  - `nominal_value` (`ValueDefinition`), optional `collateral` (`Collateral`), `creator` (`PublicProfile`), `transactions`, `signatures` (`VoucherSignature`).
  - Depth limits (`CORE-026`): `CONSOLIDATION_ZONE_THRESHOLD = 128`, `MAX_PATH_DEPTH = 256`.
- **Transaction (`Transaction`):**
  - `t_id`, `t_type` (`"init"`, `""` full transfer, `"split"`, `"redeem"`, `"claim"`), `t_time`, `prev_hash`.
  - `receiver_ephemeral_pub_hash`, optional `sender_id`, `sender_identity_signature`, `recipient_id` (`did:key` or `"anonymous"`), `amount`, `sender_remaining_amount` (`"split"`).
  - P2PKH & L2 privacy fields: `sender_ephemeral_pub`, `change_ephemeral_pub_hash`, `privacy_guard` (`RecipientPayload`), `trap_data` (`TrapData { ds_tag, trap_r, trap_s }`), `layer2_signature` (`HMC_TX_AUTH_V4`), optional `deletable_at`.
- **Privacy Modes (`PrivacyMode`):** `"public"` (sender/recipient DIDs + identity sig required), `"stealth"` (ephemeral keys + encrypted `privacy_guard` + `"anonymous"`, zero identity leakage), `"flexible"` (`init` is always `"public"`).

## 3. Cryptography, SST V4 & Sync-Locks

- **Hashing & Encryption:** SHA3-256 (`get_hash` / length-prefixed `get_hash_from_slices` for `t_id`, `ds_tag`, `logic_hash`), SHA-256 (`humoco-proto` L2 wire tags & HKDF/PBKDF2), Ed25519 signatures, X25519 + ChaCha20Poly1305 AEAD (`SecureContainer`, encrypted `RecipientPayload`, `FileStorage`).
- **SST V4 (`HMC_TX_AUTH_V4`):**
  - Spend transactions emit one Schnorr shard `(trap_r, trap_s)` and sign the length-prefixed `HMC_TX_AUTH_V4` digest (`TRAP_NONE_PLACEHOLDER` when absent on `init`).
  - `ds_tag = get_hash_from_slices(&[prev_hash, sender_ephemeral_pub])` detects double-spends in $O(1)$.
  - Single shards provide computational hiding; two conflicting shards linearly reconstruct the identity candidate, while definitive `did:key` attribution requires a verified **`VictimWitnessDisclosure`** (`TrapWitness`: `input_seed`, `(r_sig, s_sig)`, `(m_r, m_s)`, `k_trap`, Chaum-Pedersen DLEQ `(dleq_c, dleq_s)`). Without victim witness disclosure, bare gossip stops at `ephemeral:<E>`.
- **Layer 2 (`humoco-proto` + `humoco-sync` Sync-Locks):**
  - Voucher-pinned `LockCommittee` (`1..=5`), 605B `LockEntry` + `CausalOutputProof` (`HMLK` v1), Leap-Lock batches, Green-Rule `CheckoutReleaseVerdict`, fail-closed Z01/Z08 `DurablePurchaseBinding`, quarterly `retention_covers`, `l2_rotation` (`MigrationCert`, guarantor 30d takeover, regular `Tx_claim`).
  - `human-money-node` is frozen (`NODE-004`) as an optional future upgrade path via `Voucher.layer2_anchor` (`ADR-001`).

## 4. Identity, Storage, WoT & Event Sourcing

- **SAI (Separated Account Identity):** Context-bound HKDF subkeys derived from one BIP-39 mnemonic + prefix (or prefixless root), preserving unified identity in WoT while isolating account contexts.
- **`WalletSeal` & `AccessMode` (`CORE-017`):** Epoch-chained SHA3-256 integrity proofs protect every file on disk (`ForkLock` rollback detection). `MnemonicVaultPayload` and `.secondary_auth.json` enforce `AccessMode::{Full, DailyPay, ReceiveOnly}` boundaries.
- **Event Sourcing:** Append-only `WalletEvent` log chunked monthly (`YYYY_MM.json.enc`).
- **WoT & Piggybacking:** Core stays decoupled from `humoco-wot` via `services::trust_provider::TrustProvider`; `TransactionBundle` carries opaque `wot_sync_json` and `contact_card_json` fields.
