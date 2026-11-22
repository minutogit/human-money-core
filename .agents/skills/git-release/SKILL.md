---
name: git-release
description: Standardized workflow to promote changes from `live` into `dev` (full history) and `master` (clean grouped commits), leaving `live` synchronized without merge conflicts. Always present a plan for user approval first.
---

# Git Release & Branch Merge Workflow (`live` -> `dev` -> `master`)

Standardized, fail-safe workflow for promoting development work from `live` into `dev` and `master`.

## 1. Core Principles

1. **Plan First (Require Explicit Approval):** Analyze all commits on `live` since `master` (`git log --oneline master..live`), group them into 2–5 logical Conventional Commit blocks (`feat(...)`, `fix(...)`, `refactor(...)`, `docs(...)`), and present the plan before running branch mutations.
2. **Branch Roles:**
   - **`live`**: Active working branch.
   - **`dev`**: Integration branch retaining full commit history (`merge live -> dev`).
   - **`master`**: Clean release branch with consolidated thematic commits.
3. **Integrity Guarantees:**
   - Clean tree before starting (`git status --porcelain` empty).
   - Isolated `release/staging` branch prevents rebase conflicts.
   - Zero-Diff guarantee: `git diff master dev` and `git diff master live` MUST both be empty at completion.
   - Full verification gate green (`cargo nextest run --status-level fail`, `cargo test --doc`, `cargo clippy --all-targets -- -D warnings`, `cargo check --target wasm32-unknown-unknown`).

## 2. Execution Steps

### Phase 1: Pre-Flight & Plan
```bash
git status --porcelain
git log --oneline master..live
```
Draft the 2–5 thematic commit groups and stop for explicit user confirmation.

### Phase 2: Execute (After User Approval)
```bash
# 1. Safety backup branch
git branch backup/pre-release-$(date +%Y%m%d%H%M%S) live

# 2. Update dev with full commit history
git checkout dev
git merge live -m "Merge branch 'live' into dev"

# 3. Build clean master deterministically via temporary staging branch
git checkout -b release/staging master

# Repeat per planned commit group (intermediate commit hash -> final live):
git checkout <COMMIT_G1_HASH> -- .
git commit -m "feat(module): descriptive summary for group 1"

git checkout live -- .
git commit -m "docs: descriptive summary for final group"

# 4. Verify zero tree drift vs. live
git diff release/staging live # MUST be completely empty!

# 5. Update master & reset live atomically
git branch -f master release/staging
git checkout live
git reset --hard master
git branch -D release/staging

# 6. Full verification gate & branch parity check
cargo nextest run --status-level fail
cargo test --doc
cargo clippy --all-targets -- -D warnings
cargo check --target wasm32-unknown-unknown
cargo check --manifest-path bindings/wasm/Cargo.toml
git diff master dev
git diff master live
```

### Phase 3: Summary
Report the created `master` commits, verification output, and confirm `live` is ready for further work.
