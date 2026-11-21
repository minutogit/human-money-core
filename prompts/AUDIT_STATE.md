# 🧠 HuMoCo Core Quality Review & Coverage Ledger

> **Doctrine:** *"Trust people, verify math — open-minded review, root-cause fixes, zero blind deletions."*  
> **Status:** Active coverage ledger for [`prompts/AUDIT_LOOP.md`](AUDIT_LOOP.md).  
> **Reference Archive:** Historical pre-loop security/mutation/fuzzing checklists and reports live in [`docs/security/ai-audits/`](../docs/security/ai-audits/) (active false-positive filter: [`DESIGN_INTENT_TRIAGE.md`](../docs/security/ai-audits/DESIGN_INTENT_TRIAGE.md)).

---

## 🎯 Selection Rules for AI Agents
1. **Priority 1 (Initial Baseline Pass):** Select any slice with `Last_Run == never` or status `⚪ Pending` (`P1 > P2 > P3`, then lower Slice ID `S01` to `S13`). Ensures 100% initial coverage before cycling.
2. **Priority 2 (Follow-Up Verification):** Once all slices have completed their initial pass (`Last_Run != never`), select any slice marked `🟡 ReCheck` to independently confirm recent fixes (`P1 > P2 > P3`, oldest `Last_Run`, lower Slice ID).
3. **Priority 3 (Hotspot-Weighted Routine Pass):** Among remaining slices NOT marked `🔴 Fix_Open`, select the slice with the **lowest `Clean_Streak`** (tie-breakers: **highest `Total_Finds`** to prioritize historically fragile hotspots, oldest `Last_Run`, higher weight `P1 > P2 > P3`, lower Slice ID).
4. **Explicit Override:** Only deviate from Rules 1–3 when the caller explicitly names target Slice ID(s).

---

## 📊 Coverage Matrix (100% Workspace Scope: `src/`, `bindings/wasm/src/`, `fuzz/fuzz_targets/` + Cross-Slice `S13`)

| Slice | Weight | Target Files | Scope & Focus | Clean_Streak | Total_Finds | Last_Run | Status | Notes |
|---|---|---|---|---|---|---|---|---|
| **S01** | P1 | `src/services/{trap_manager,conflict_manager}.rs`, `src/models/conflict.rs`, `src/wallet/conflicts/{mod,ingress,proofs,gossip,maintenance}.rs`, `src/app_service/conflicts.rs` | SST V4 traps, double-spend detection, victim disclosure, conflict gossip & attribution | 0 | 12 | 2026-11-21 | `🟡 ReCheck` | 12/12 fixed (incl. S01-Q1/Q2/Q3 & Removals; see `prompts/reports/2026-11-21_S01.md`) |
| **S02** | P1 | `src/services/crypto/{mod,constants,identity,keys,dh,symmetric,utils}.rs`, `src/services/mnemonic.rs`, `src/services/voucher_validation/signatures.rs`, `src/models/{signature,profile}.rs` | Ed25519/X25519/AEAD/KDF crypto, canonical JSON, key/role isolation, mnemonic & profile vault models | 0 | 10 | 2026-11-21 | `🟡 ReCheck` | 10/10 fixed (incl. S02-Q1/Q2/Q3 & 4/4 removals; see `prompts/reports/2026-11-21_S02.md`) |
| **S03** | P1 | `src/services/dynamic_policy_engine.rs`, `src/models/voucher_standard_definition.rs`, `src/services/voucher_validation/{mod,pipeline,chain,identity,rules}.rs`, `src/error/validation.rs` | Voucher standard definitions, fail-closed CEL evaluation, validation pipeline & chain/identity rules | 0 | 8 | 2026-11-21 | `🟡 ReCheck` | 8/8 fixed (incl. S03-Q1/Q2/Q3 & 3/3 removals; see `prompts/reports/2026-11-21_S03.md`) |
| **S04** | P1 | `src/models/voucher.rs`, `src/wallet/{transactions,coin_selection,reputation_tests}.rs`, `src/services/{trust_provider,utils}.rs` | Voucher model (`layer2_anchor`), value conservation, split/claim/transfer logic, coin selection & `TrustProvider` | 0 | 12 | 2026-11-21 | `🟡 ReCheck` | 7/7 safe fixes verified (`S04-F1`–`S04-F7`); 5 open questions (`S04-Q1`–`S04-Q5`) & 5 planned removals pending approval (see `prompts/reports/2026-11-21_S04.md`) |
| **S05** | P1 | `src/models/{secure_container,wallet_event}.rs`, `src/services/{bundle_processor,jws_profile_service}.rs`, `src/app_service/{transactions,orchestrator}.rs` | Secure containers, transaction/WoT/contact-card bundles, stealth privacy boundaries & JWS profiles | 0 | 12 | 2026-11-21 | `🟡 ReCheck` | 9/9 safe fixes verified (`S05-F1`–`S05-F9`); 3 open questions (`S05-Q1`–`S05-Q3`) & 3 planned removals pending approval (see `prompts/reports/2026-11-21_S05.md`) |
| **S06** | P1 | `src/storage/{mod,wallet_transaction,file_storage,encrypted_store,event_store,key_manager,lock}.rs`, `src/archive/{mod,file_archive}.rs`, `src/error/storage.rs` | Crash-atomic persistence, undo/commit journaling, locks, path safety, key/vault storage & archive | 0 | 10 | 2026-11-21 | `🟡 ReCheck` | 7/7 safe fixes verified (`S06-F1`–`S06-F7`); 3 open questions (`S06-Q1`–`S06-Q3`) & 4 planned removals pending approval (see `prompts/reports/2026-11-21_S06.md`) |
| **S07** | P1 | `src/models/{seal,storage_integrity,backup}.rs`, `src/storage/{seal_service,integrity}.rs`, `src/app_service/{backup_ops,storage_ops}.rs`, `src/wallet/reconciliation.rs` | Fail-closed `WalletSeal` & storage integrity, differential backups, staged restore & reconciliation | 0 | 0 | never | `⚪ Pending` | Queued from S05: `storage_ops.rs:782,837` missing size cap & `verify_integrity()`; `:190-495` missing `require_access_mode`; `:715` outside orchestrator; from S06: `storage_ops.rs:541` `.ok().flatten()` swallows corrupt `seal.enc`; `integrity.rs:51-56` unbounded/symlink `fs::read` |
| **S08** | P1 | `src/services/{l2_gateway,l2_causality,l2_rotation,dead_quorum_swap}.rs`, `src/models/layer2_api.rs` | Sync-Lock L2 client, `CausalOutputProof`, `AnchorManifest` & committee rotation/veto, dead-quorum swap | 0 | 0 | never | `⚪ Pending` | — |
| **S09** | P1 | `src/app_service/{checkout,l2_intents}.rs`, `src/wallet/l2_intents.rs`, `src/models/l2_intent.rs` | Fail-closed PoS checkout (`DurablePurchaseBinding`), replay idempotency & `L2SendIntent` lifecycle | 0 | 0 | never | `⚪ Pending` | Queued from S04: `checkout.rs:590` requires `status == Active` on received vouchers (incl. auto-redeem) |
| **S10** | P2 | `src/lib.rs`, `src/models/mod.rs`, `src/services/{mod,latency_router}.rs`, `src/wallet/{mod,instance,lifecycle,queries,routing_memory,types,tests}.rs`, `src/app_service/{mod,lifecycle}.rs`, `src/error/{mod,app,wallet}.rs` | Session lifecycle, `AccessMode`/secondary auth enforcement, mnemonic export, routing memory, queries & errors | 0 | 0 | never | `⚪ Pending` | Queued from S04: `queries.rs:85-116,342-378` count received terminal `redeem`/`claim` in active balance; `wallet/transactions.rs:1479` passes `request.sender_profile_name` into `counterparty_name`; from S06: `app_service/lifecycle.rs` unlocked writes & `let _ =`; `wallet/lifecycle.rs:150-155` debug `println!` |
| **S11** | P2 | `src/bin/voucher-cli.rs`, `src/bin/wallet_cli/{main,context,voucher_cmd,profile_cmd,conflict_cmd,snapshot_cmd,scenario_cmd}.rs` | CLI parsing, `--json` envelopes, secret shielding, lock/path handling & scenario/snapshot fidelity | 0 | 0 | never | `⚪ Pending` | — |
| **S12** | P3 | `bindings/wasm/src/lib.rs`, `src/test_utils/{mod,actors,standards,voucher_setup,wallet_setup}.rs`, `fuzz/fuzz_targets/{fuzz_backup_and_l2_envelopes,fuzz_bundle_ingress,fuzz_conflict_proof_and_sst,fuzz_secure_container,fuzz_voucher_and_standard_parser}.rs` | Panic-free WASM FFI parity, `test-utils` feature isolation & static fuzz-target coverage gaps | 0 | 0 | never | `⚪ Pending` | Queued from S02: add fuzz targets for `ValidatedUserId::parse_exact`, `MnemonicProcessor`, `DetachedSignature::validate`, `decrypt_recipient_payload`, `verify_signatures`; from S03: fuzz `DynamicPolicyEngine::evaluate_rule` & `voucher_validation`; modernize `attach_privacy_guard`; from S05: fuzz `verify_and_import_jws_profile` & `SecureContainer` `typ`/`c` mismatch; from S06: `Cargo.toml:18` `ed25519-dalek` missing `"zeroize"` feature |
| **S13** | P1 | *Cross-Slice Seams* (`AppService ↔ Wallet ↔ L2 ↔ Storage ↔ Backup ↔ CLI/WASM`) + targeted `tests/` | End-to-end flow rotation (1 flow per run, logged in `Notes`): `F1` Transfer+L2+Rollback · `F2` Backup+Restore+Reconciliation · `F3` Double-Spend+Conflict+Claim/Swap · `F4` SecondaryAuth+Vault+WASM/CLI + test-assertion audit | 0 | 0 | never | `⚪ Pending` | Next: `F1`; queued from S04: `tests/e2e_a9_sync_locks.rs:58` uses process-local `AtomicU16(24_000)` port allocator colliding under `cargo nextest` |

---

## 🔄 State Lifecycle & Transition Rules
- **`Clean_Streak`:** Incremented by `+1` on every review pass finding **0 verified defects**. Reset to `0` whenever `>= 1` verified defect is found.
- **`Status` Values:**
  - `⚪ Pending`: Not yet reviewed (`Last_Run == never`). Awaits initial baseline pass.
  - `🟢 Clean`: Reviewed, 0 open defects in this slice.
  - `🔴 Fix_Open`: Verified defect(s) identified; awaiting approval/remediation (or all items deferred in `AUTONOMOUS`).
  - `🟡 ReCheck`: At least one fix implemented and verified; awaits independent follow-up review (any deferred `AUTONOMOUS` questions/removals remain linked in `Notes`).
