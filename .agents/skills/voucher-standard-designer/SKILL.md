---
name: voucher-standard-designer
description: Authoritative guide for designing, configuring, and validating Voucher Standards (standard.toml) for human_money_core.
---

# Voucher Standard Designer (`standard.toml`)

Use this skill when designing or validating signed voucher standards (`VoucherStandardDefinition`) against [`src/models/voucher_standard_definition.rs`](../../../src/models/voucher_standard_definition.rs) and [`src/services/dynamic_policy_engine.rs`](../../../src/services/dynamic_policy_engine.rs).

## 1. Two-Zone Model

- **`[immutable]` (Consensus Core):** Canonicalized and hashed via **SHA3-256** (`compute_logic_hash()` -> `crypto::get_hash()`). Any change alters `logic_hash` and breaks compatibility with existing vouchers of that series.
- **`[mutable]` (Presentation Layer):** Does NOT affect `logic_hash`. Protected together with `[immutable]` by the issuer's `[signature]` (`immutable.identity.issuer_id`), allowing description, URL, and i18n updates without breaking existing vouchers.
- **Exclusivity:** Keys belong strictly to one zone. See [`voucher_standards/standard_template.toml`](../../../voucher_standards/standard_template.toml) and `minuto_v1` / `freetaler_v1`.

## 2. Authoritative TOML Schema

### `[immutable.identity]`
- `uuid` *(String, required)*: Stable UUID / economic identifier across standard revisions.
- `name` *(String, required)*: Official currency/standard name.
- `abbreviation` *(String, required)*: Currency abbreviation (max ~5 chars recommended).
- `issuer_id` *(String, required for signing)*: Canonical `did:key` (or SAI ID) of the authoritative standard issuer; bound into `[immutable]` so only this key can verify `[signature]`.

### `[immutable.blueprint]`
- `unit` *(String, required)*: Countable nominal unit (e.g. `"Minuto"`, `"Taler"`).
- `primary_redemption_type` *(Enum, required)*: `"goods_or_services"` | `"time"` | `"physical_asset"`.
- `collateral_type` *(Enum, required)*: `"personal_guarantee"` | `"fiat_backed"` | `"crypto_backed"` | `"physical_asset"`.

### `[immutable.features]`
- `allow_partial_transfers` *(bool, required)*: Enables `"split"` transactions.
- `balances_are_summable` *(bool, required)*: `true` for fungible units; `false` for discrete individual certificates.
- `amount_decimal_places` *(u8, required, `<= 18`)*: e.g. `0` (Minuto), `2` (FreeTaler).
- `privacy_mode` *(Enum, required)*:
  - `"public"`: Requires `sender_id`, `sender_identity_signature`, and explicit `recipient_id`.
  - `"stealth"`: Enforces ephemeral P2PKH keys + X25519 encrypted `privacy_guard` + SST V4 shards (`sender_id` forbidden, `recipient_id = "anonymous"` — **no** general zero-knowledge proofs).
  - `"flexible"`: Sender chooses public or stealth per transaction (`init` is always public).
- `allowed_t_types` *(Array[String], required)*: e.g. `["init", "transfer", "split", "redeem", "claim"]`.
- `min_transfer_amount` *(String, optional)*: Optional minimum decimal transfer floor.

### `[immutable.issuance]`
- `validity_duration_range` *(Array[String], required)*: `[Min, Max]` ISO 8601 durations (e.g. `["P1Y", "P10Y"]`).
- `issuance_minimum_validity_duration` *(String, required)*: Minimum remaining validity at issuance (circulation firewall, e.g. `"P3Y"`).
- `additional_signatures_range` *(Array[u32], required)*: `[Min, Max]` extra required signatures (e.g. `[2, 2]` or `[0, 3]`).
- `allowed_signature_roles` *(Array[String], required)*: Allowed roles (e.g. `["guarantor"]`, `["auditor"]`).
- `round_up_validity_to` *(String, optional)*: Consensus expiry rounding (`"P1D"`, `"P1M"`, `"P3M"`, `"P6M"`, `"P1Y"`). **MUST sit in `[immutable.issuance]`, NOT `[mutable.app_config]`.**

### `[immutable.custom_rules.<rule_name>]` (CEL Deep Inspection)
- `expression` *(String, required)* and `message` *(String, required)*.
- **ONLY root CEL variable is `Voucher`** (bound to the canonical JSON of [`Voucher`](../../../src/models/voucher.rs), validated by fail-closed AST pre-check with `512` comprehension-iteration cap and `check_decimals(amount_str, max_places)`):
  - `Voucher.nominal_value.amount`, `Voucher.nominal_value.unit`, `Voucher.valid_until`, `Voucher.collateral.type`
  - `Voucher.creator.id` (plus optional `PublicProfile` fields)
  - `Voucher.signatures` (elements `s` with `s.signer_id`, `s.role`, `s.signature_time`, `s.details.gender`, ...)
  - `Voucher.transactions` (elements `t` with `t.amount`, `t.t_type`, `t.recipient_id`, `t.sender_id`, `t.t_time`, ...)
- **Valid CEL examples:**
  ```toml
  [immutable.custom_rules.gender_balance_male]
  expression = "Voucher.signatures.filter(s, s.role != 'creator' && has(s.details.gender) && s.details.gender == '1').size() == 1"
  message = "According to ISO 5218, exactly one male (1) guarantor is required."

  [immutable.custom_rules.max_tx_amount]
  expression = "Voucher.transactions.all(t, double(t.amount) <= 5000.0 && check_decimals(t.amount, 2))"
  message = "Each transaction must be <= 5000.00 with at most 2 decimals."
  ```

### `[mutable.*]` & `[signature]`
- `[mutable.metadata]`: `issuer_name` *(required)*, optional `homepage_url`, `documentation_url`, `keywords`.
- `[mutable.app_config]`: optional `default_validity_duration`, `server_history_retention`.
- `[mutable.i18n]`: `descriptions`, `footnotes`, `collateral_descriptions` (map ISO codes like `de`, `en` with `{{amount}}`).
- `[signature]`: `signature` *(Base58 Ed25519 over canonical TOML excluding `[signature]`, verified against `immutable.identity.issuer_id`)*.
