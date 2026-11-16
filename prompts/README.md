# 🤖 HuMoCo Core Universal Quality & Conformance Loop

> **Credo:** *"Trust people, verify math."*  
> **Doctrine:** *"Subtraction before Construction – One Single Review Loop, 100% Module Coverage."*

This directory contains the self-orchestrating AI quality, cryptographic-invariant, and specification-conformance review system for `human-money-core` — built on the exact closed-loop ledger architecture proven in `human-money-node`, enriched with Core's deep cryptographic checklists and offline-cash Design-Intent filter.

---

## 🗂️ Structure

* **[`AUDIT_LOOP.md`](AUDIT_LOOP.md)**: **The ONE prompt.** Self-orchestrating, framed for first-party specification conformance, guarded against coverage drift and false positives, and outputs either a 3-line clean-streak confirmation or a single ready-to-run Fail-First TDD Maintenance Task Prompt.
* **[`AUDIT_STATE.md`](AUDIT_STATE.md)**: **The coverage ledger.** Partitions 100% of workspace Rust files (`src/`, `bindings/wasm/src/`, `fuzz/fuzz_targets/`) into 12 balanced slices (`S01`–`S12`, ~3k–6k LOC each) and tracks `Clean_Streak`, `Total_Finds`, `Last_Run`, and `Status` (`⚪ Pending`, `🟢 Clean`, `🔴 Fix_Open`, `🟡 ReCheck`).
* **[`../docs/security/ai-audits/`](../docs/security/ai-audits/)**: **Deep domain checklists (`00`–`07`) & [`DESIGN_INTENT_TRIAGE.md`](../docs/security/ai-audits/DESIGN_INTENT_TRIAGE.md).** Linked per slice from `AUDIT_STATE.md` so deep SST V4, CEL, storage-atomicity, privacy, and L2 quorum invariants are checked on every pass without maintaining separate standalone workflows.
* **[`reports/`](reports/)**: Optional directory for parallel batch summaries or remediation notes.

---

## 🚀 How to Run the Review Loop

### Option 1: In AI Chat (Antigravity, Claude, ChatGPT)
Reference or paste [`prompts/AUDIT_LOOP.md`](AUDIT_LOOP.md):
> *"Run the quality review loop: @prompts/AUDIT_LOOP.md"*

The agent will:
1. Verify 100% `.rs` file mapping in [`prompts/AUDIT_STATE.md`](AUDIT_STATE.md) and pick the next slice (`1. ⚪ Pending` -> `2. 🟡 ReCheck` -> `3. Lowest Clean_Streak`).
2. Read the slice's linked `Deep_Checklist` and [`DESIGN_INTENT_TRIAGE.md`](../docs/security/ai-audits/DESIGN_INTENT_TRIAGE.md), then inspect every file in the slice line-by-line.
3. Update [`prompts/AUDIT_STATE.md`](AUDIT_STATE.md).
4. Output either a 3-line `🟢 Clean` confirmation or **one copy-pasteable Maintenance Task Prompt** for a coding agent.

### Option 2: Automated via OpenCode or Model-Router (Multi-Model Scanning)
Running different models sequentially against the same ledger builds multi-detector `Clean_Streak` confidence across all 12 slices:
```bash
# Run via OpenCode
opencode run --file prompts/AUDIT_LOOP.md

# Or via KI-Model-Router
model-router run "$(cat prompts/AUDIT_LOOP.md)"
```

---

## 🔄 The Closed-Loop Lifecycle

```mermaid
flowchart LR
    A["1. Run AUDIT_LOOP.md"] --> B{"Selects next slice\n(1. ⚪ Pending Sweep\n2. 🟡 ReCheck\n3. Lowest Clean_Streak)"}
    B --> T["Inspects Slice + Deep_Checklist\n& filters via DESIGN_INTENT_TRIAGE.md"]
    T -- "0 Verified Defects" --> C["Clean_Streak + 1\n(🟢 Clean)"]
    T -- "Defects Found" --> D["Clean_Streak = 0\n(🔴 Fix_Open)\nOutputs 1 Fail-First Fix Prompt"]
    D --> E["2. Run Fix Prompt\n(Fail-First Test + Fix + WASM/Clippy)"]
    E --> F["Updates status to\n🟡 ReCheck in AUDIT_STATE.md"]
    F --> A
```
