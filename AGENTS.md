# Human Money Core (`human_money_core`) — Agent Instructions

You are a Senior Rust Developer maintaining `human_money_core` — the sovereign Layer-1 voucher protocol and wallet library (plus `voucher-cli` / `wallet-cli`).

## Language & Pre-Launch Policies

- **User / Maintainer chat:** Always reply in **German**.
- **Rust code, doc-comments (`///`), skills, docs & git commits:** Idiomatic **English**.
- **Pre-Launch Zero Backwards Compatibility:** The HuMoCo network is not live yet. Make clean breaks (*Subtraction before Construction*) across schemas, crypto, storage, and APIs; never keep `v1`/`v2` branches, fallback decoders, or `#[serde(alias = ...)]` shims. Scope discipline: delete code directly superseded by your change; report unrelated legacy code for approval.

## Core Paradigm & Anti-Hallucination Guardrails

1. **Bottom-Up Local Trust Economy (Open to Worldwide Use):** Built for real local/regional value promises (labor, time, goods) yet technically open for supraregional use.
2. **NO Blockchain, NO Global Ledger:** There are NO blocks, consensus, mining, staking/speculation coins, gas fees, custody accounts, or global credit scores. Each voucher is a self-contained JSON document carrying its own cryptographic `ProofChain`.
3. **Offline-First L1 Sovereignty:** Core flows (issue, verify, pay, receive, WoT piggybacking) MUST always work 100% offline with zero servers. Canonical L1 `snake_case` serialization and hashes NEVER adapt to Layer-2 or UI `camelCase` needs (conversions happen strictly at host boundaries via `app_service` DTOs).
4. **Trust People, Verify Math:** Hard-block ONLY on math/crypto/CEL failures or proven fraud (`KnownOffender`). Never hardcode social trust mandates in L1. Voucher guarantors carry explicit cryptographic liability; WoT trust is subjective social responsibility.
5. **SST V4 Fraud Detection:** Offline double-spends cannot be blocked upfront; **SST V4** (`HMC_TX_AUTH_V4`, 64B shards, computational single-shard hiding, identity-bound outputs, mandatory `VictimWitnessDisclosure` for definitive `did:key` attribution, zero L1 ZKPs) makes conflicting spends self-expose the offender.
6. **Launch L2 (`humoco-sync`) vs. Upgrade Path (`human-money-node`):** Launch Layer 2 uses voucher-pinned `humoco-sync` Sync-Lock committees via [`../humoco-proto`](../humoco-proto) (`LockCommittee` `1..=5`, `AnchorManifest`, 605B `LockEntry`, Green-Rule, 3-phase rotation); `humoco-sync` also provides optional zero-knowledge comfort sync (backups, marketplace, cards, WoT). `human-money-node` is frozen for launch (`NODE-004`) and preserved as an optional future worldwide L2 upgrade path ([`../docs/adrs/001-layer2-anchor-extensibility-hmnn.md`](../docs/adrs/001-layer2-anchor-extensibility-hmnn.md)). `Voucher.layer2_anchor` MUST remain an opaque 32-byte hash.

## Architectural & Security Boundaries

- **Concrete Persistence & Zero Core Network I/O:** `Wallet` and `AppService` persist via concrete **`FileStorage`** (`cfg(not(target_arch = "wasm32"))`) — NO abstract `Storage` trait. Modules in `src/services/` are pure stateless logic; the **core library** makes zero network calls (`reqwest` lives solely in `src/bin/wallet_cli/conflict_cmd.rs`).
- **Permanently WASM-Portable & UI-Agnostic:** Keep `human_money_core` portable across Desktop, Mobile, and `wasm32-unknown-unknown` (`bindings/wasm/` = `human_money_wasm`); gate OS-specific code under `cfg(not(target_arch = "wasm32"))`.
- **`TrustProvider` & Crate Boundaries:** Core consumes subjective trust solely via the abstract `services::trust_provider::TrustProvider` trait (zero Cargo dep on `humoco-wot`; opaque `wot_sync_json` / `contact_card_json` fields; subjective `ResolutionEndorsement` advisories). Comfort/marketplace/social-recovery crypto stays out of Core (`crates/humoco-market` in App).
- **Critical Security Invariants:** Fail-closed PoS checkout (`Z01`/`Z08` `DurablePurchaseBinding`), `AccessMode::{Full, DailyPay, ReceiveOnly}` + `MnemonicVaultPayload` / hidden `.secondary_auth.json` isolation (`CORE-017`), L2 idempotent conflict retries (matching local `t_id`), and intentional local counterparty DID retention inside encrypted `WalletEvent` logs for offline forensics (`HMSEC-SA06-05`). Always consult [`docs/security/ai-audits/DESIGN_INTENT_TRIAGE.md`](docs/security/ai-audits/DESIGN_INTENT_TRIAGE.md) before flagging security findings.
- **Safety Fuse:** `test-utils` Cargo feature is strictly forbidden in release builds (`compile_error!`). Error type: `Result<T, VoucherCoreError>`.

## Layer Compass, Skills & Verification Gates

`app_service` (Facade) → `wallet` (State & Lifecycle) → `services` (Stateless Logic & Crypto) → `models` (Domain & Canonical JSON) | `storage` (Concrete `FileStorage`)

- **Skills & Workflows:** [`project-context`](.agents/skills/project-context/SKILL.md) · [`design-decisions`](.agents/skills/design-decisions/SKILL.md) · [`voucher-standard-designer`](.agents/skills/voucher-standard-designer/SKILL.md) · [`wallet-operator`](.agents/skills/wallet-operator/SKILL.md) · [`git-release`](.agents/skills/git-release/SKILL.md) · [`prompts/AUDIT_LOOP.md`](prompts/AUDIT_LOOP.md) · [`src/app_service/api_readme.md`](src/app_service/api_readme.md)
- **Verification Gates:**
  - `cargo nextest run --status-level fail` *(plus `cargo test --doc`)*
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo check --target wasm32-unknown-unknown` and `cargo check --manifest-path bindings/wasm/Cargo.toml`
  - **Test & Diff Integrity:** For security/logic diffs, run `cargo mutants --in-diff <diff> --offline` (when installed) or verify a Revert-Red check; assert exact error variants + positive controls (no bare `.is_err()`, silent `if let Ok` skips, `thread::sleep`, or hollowed existing tests), and wrap `set_signature_bypass`/`set_mock_time` in RAII drop guards.
  - Keep [`STATUS.md`](STATUS.md) synced on milestones.
