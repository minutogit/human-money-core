---
name: wallet-operator
description: Operate human_money_core wallets, prepare UI test scenarios, mint vouchers with guarantors, stage offline double-spends via snapshots, and run multi-wallet playbooks via wallet-cli.
---

# AI Wallet Operator Skill — `wallet-cli`

Operational guide for controlling `human_money_core` wallets via `wallet-cli` (sharing the exact encrypted `FileStorage` & `WalletSeal` format used by `human-money-app`).

## 1. Golden Rules

1. **Always pass `--json`:** Emits deterministic `{"ok": true, "data": ...}` or `{"ok": false, "error": {"message": ..., "causes": [...]}}`.
2. **Non-Interactive Auth:** Always pass `-p / --password <PW>` or set `HUMOCO_PASSWORD`.
3. **Sharing Wallets with Tauri UI (`--data-dir` / `HUMOCO_DATA_DIR`):**
   - Ensure the UI is not holding `.wallet.lock`.
   - Pass `--auto-handover` when switching between UI and CLI (`WalletSeal` device binding).
   - **Never** create a file named `instance_id` inside or above `--data-dir`.
4. **Build Once for Speed:** Run `cargo build --bin wallet-cli` and invoke `./target/debug/wallet-cli` directly (`~20–50ms` vs `cargo run` overhead).
5. **Authoritative Flag Discovery:** Run `./target/debug/wallet-cli --help`, `wallet-cli <subcommand> --help`, or `wallet-cli scenario schema` for full flag schemas (`src/bin/wallet_cli/*.rs`).

## 2. Key Commands & Options

**Global Flags:** `--data-dir <DIR>`, `--standards-dir <DIR>`, `-p/--password <PW>`, `--device-id <ID>`, `--auto-handover`, `--json`.

- **Mnemonic & Profiles:**
  - `wallet-cli mnemonic generate [--words 12|24] [--lang en|de] --json` / `validate --phrase "..." --json`
  - `wallet-cli profile list|info|update|events|delete` (most take `--profile/-u <NAME>`)
  - `wallet-cli profile create --name "Alice" [--prefix ...] [--gender <0|1|2|9>] [--mnemonic ...] --password "..." --json`
- **Standards, Balances & Vouchers:**
  - `wallet-cli standards [--standard-file <TOML>...] --json`
  - `wallet-cli balance -u "Alice" --json`
  - `wallet-cli voucher list -u "Alice" [--status active|incomplete|quarantined|archived|endorsed|expired] [--standard ...] --json`
  - `wallet-cli voucher show -u "Alice" <LOCAL_ID> --json`
  - `wallet-cli voucher create -u "Alice" --standard <NAME|UUID|TOML> --amount <VAL> [--validity P1Y] [--description ...] [--test-voucher] [--layer2-anchor <64-HEX>] --json`
  - `wallet-cli voucher delete-incomplete -u "Alice" <LOCAL_ID> --json`
- **Detached Signatures (`sign`):**
  - `sign request -u "Alice" --voucher <ID> --out /tmp/req.hc [--target Bob] [--cleartext]`
  - `sign inspect -u "Bob" --in /tmp/req.hc [--container-password ...]`
  - `sign endorse -u "Bob" --in /tmp/req.hc --out /tmp/sig.hc [--role guarantor] [--include-details true|false] [--cleartext]`
  - `sign attach -u "Alice" --in /tmp/sig.hc --standard <STD>`
  - `sign remove -u "Alice" --voucher <ID> --signature-id <SIG_ID>`
- **Transfers (`tx`):**
  - `tx send -u "Alice" --to <DID|PROFILE> --out /tmp/tx.hc [--standard <STD> --amount <VAL> | --source <LOCAL_ID>:<AMT>...] [--privacy-mode true|false] [--with-l2-intents <POW_BITS>] [--notes ...]`
  - `tx receive -u "Bob" --in /tmp/tx.hc [--container-password ...]`
- **Snapshots & Scenarios:**
  - `snapshot save|restore -u "Bob" --tag "pre-spend" [--overwrite]` · `snapshot list` · `snapshot delete`
  - `scenario schema` · `scenario run <PLAYBOOK.json>` (single-process in-memory multi-actor runner)
- **Conflicts & Sync-Locks L2 (`conflict`, `l2`):**
  - `conflict list|show|for-voucher|reputation|export|import|override|endorse-resolution|import-endorsement`
  - `l2 lock-request|status-query|intents|sync -u "Alice" <LOCAL_ID>` (uses committee URLs from `AnchorManifest`; no `--url` or `apply-response` commands).

## 3. Bundled Standard Highlights

- **FreeTaler (`freetaler`, UUID `a1b2c3d4-e5f6-4789-8012-3456789abcde`):** `2` decimals, `0..=3` guarantors (immediately `Active` upon mint), `P1Y`–`P10Y`.
- **Minuto (`minuto`, UUID `MINUTO-V1-2025-09`):** `0` decimals (integers only), `min_issuance_validity = P3Y`, requires `2` guarantors (`gender == '1'` and `gender == '2'` enforced via CEL), starts `Incomplete` until both sign & attach.

## 4. Operational Recipes

### Recipe A: Multi-Actor Scenario Playbook (`scenario run`)
```bash
./target/debug/wallet-cli --data-dir target/ui-wallets --password testpass scenario run ecosystem_playbook.json --json
```
```json
{
  "description": "Multi-actor FreeTaler & endorsed Minuto setup",
  "steps": [
    { "action": "create_profile", "name": "Alice", "first_name": "Alice", "last_name": "Issuer", "gender": "2" },
    { "action": "create_profile", "name": "Bob", "first_name": "Bob", "last_name": "Trader", "gender": "1" },
    { "action": "create_profile", "name": "Charlie", "first_name": "Charlie", "last_name": "GuarantorM", "gender": "1" },
    { "action": "create_profile", "name": "Doris", "first_name": "Doris", "last_name": "GuarantorF", "gender": "2" },
    { "action": "create_voucher", "profile": "Alice", "standard": "freetaler", "amount": "100.00", "save_ref": "v_ft" },
    { "action": "transfer", "from": "Alice", "to": "Bob", "standard": "freetaler", "amount": "40.00", "auto_receive": true },
    { "action": "create_voucher", "profile": "Alice", "standard": "minuto", "amount": "60", "validity": "P3Y", "save_ref": "v_min" },
    { "action": "endorse_voucher", "creator": "Alice", "voucher_ref": "v_min", "standard": "minuto", "signer": "Charlie", "role": "guarantor" },
    { "action": "endorse_voucher", "creator": "Alice", "voucher_ref": "v_min", "standard": "minuto", "signer": "Doris", "role": "guarantor" },
    { "action": "transfer", "from": "Alice", "to": "Bob", "standard": "minuto", "amount": "30", "auto_receive": true }
  ]
}
```

### Recipe B: Staged Offline Double-Spend Before UI Execution (`snapshot`)
```bash
CLI="./target/debug/wallet-cli --data-dir target/ui-wallets --password pass123 --auto-handover"
$CLI voucher create -u Alice --standard freetaler --amount 100.00
$CLI tx send -u Alice --to Bob --standard freetaler --amount 100.00 --out /tmp/funding.hc
$CLI tx receive -u Bob --in /tmp/funding.hc
$CLI snapshot save -u Bob --tag pre-spend --overwrite
$CLI tx send -u Bob --to Charlie --standard freetaler --amount 40.00 --out /tmp/spend1.hc
$CLI tx receive -u Charlie --in /tmp/spend1.hc
$CLI snapshot restore -u Bob --tag pre-spend
# Next: open Bob in Tauri UI and send 50.00 to trigger Spend #2.
```

### Recipe C: Inspecting & Resolving V4 SST Double-Spend Proofs (`conflict`)
1. Find proof: `voucher list -u Charlie --status quarantined --json` → `conflict for-voucher -u Charlie <LOCAL_ID> --json` → `conflict show -u Charlie <PROOF_ID> --json`.
2. Check & propagate: `conflict reputation -u Charlie "did:key:z6Mk..." --json` (`KnownOffender`), `conflict export -u Charlie <PROOF_ID> --out /tmp/proof.json --json`, `conflict import -u Alice --in /tmp/proof.json --json`.
3. Out-of-band settlement:
   - Victim signs: `conflict endorse-resolution -u Charlie <PROOF_ID> --notes "Settled" --out /tmp/res.json --json`
   - Third party imports advisory note: `conflict import-endorsement -u Alice --in /tmp/res.json --json` *(NOTE: subjective WoT evidence only — importing does **NOT** auto-clear `KnownOffender` or quarantine without explicit manual `conflict override -u Alice <PROOF_ID> --allow --note "..." --json`)*.
