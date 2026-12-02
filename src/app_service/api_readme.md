# AppService: Public API Facade

This directory contains the `AppService`, which is the primary public-facing API for the `human_money_core`. It is designed as a high-level **facade** to simplify all interactions for client applications (e.g., Tauri, mobile apps).

**Key Responsibilities:**
* Manages the wallet state (`Locked` vs. `Unlocked`).
* Abstracts all complex cryptographic operations.
* Handles all persistent storage (encryption and saving) automatically.
* Provides a simple, transactional interface for all wallet operations.

## Core Concept: State Management

The `AppService` operates as a state machine with two states:
* `AppState::Locked`: The initial state. No wallet data is in memory. Only profile listing and login/creation operations are available.
* `AppState::Unlocked`: After a successful `login`, `create_profile`, or `recover_wallet`. All wallet operations (querying, transferring) are now possible.
* `logout()`: Securely transitions the service back to the `Locked` state, clearing all sensitive data from memory.

## Thread Safety and Locking

The `AppService` implements a pessimistic locking mechanism to prevent concurrent modifications of the same wallet by multiple processes, closing a potential "stale state" double-spending vulnerability. All state-changing operations automatically acquire an exclusive lock on the wallet directory during execution and release it upon completion. This ensures thread-safety and data consistency in multi-process environments.



## Authentication Model

Write operations (any function that modifies wallet state) require authentication. This is handled by the `password: Option<&str>` parameter.

* **Mode A (Always Ask):** Call the function with `password: Some("users-password")`. The password is used for this single operation.
* **Mode B (Session):** Call `unlock_session("users-password", 900)` once. You can then call write operations with `password: None` for the specified duration (e.g., 900 seconds).

---

## API Reference

All methods return a `Result<T, String>`, where `String` is a user-friendly error message.

### 1. Lifecycle & Authentication

These methods manage the application state and user profiles.

#### `pub fn new(base_storage_path: &Path) -> Result<Self, String>`
* **Description:** Initializes a new `AppService` in the `Locked` state.
* **Parameters:**
    * `base_storage_path`: The root directory where all user profile sub-directories will be stored.
* **Usage:** This is the first function you must call.

#### `pub fn list_profiles(&self) -> Result<Vec<ProfileInfo>, String>`
* **Description:** Lists all available user profiles found in the `base_storage_path`.
* **Usage:** Call this in the `Locked` state to populate a login screen.

#### `pub fn create_profile(...) -> Result<(), String>`
* **Description:** Creates a new user profile, encrypts the wallet, and logs in.
* **State:** Transitions from `Locked` -> `Unlocked`.

#### `pub fn login(...) -> Result<(), String>`
* **Description:** Unlocks an existing wallet using its `folder_name` and `password`.
* **State:** Transitions from `Locked` -> `Unlocked`.

#### `pub fn recover_wallet_and_set_new_password(...) -> Result<(), String>`
* **Description:** Recovers an existing wallet using its mnemonic phrase and sets a new password.
* **State:** Transitions from `Locked` -> `Unlocked`.

#### `pub fn logout(&mut self)`
* **Description:** Locks the wallet and clears all sensitive data (like private keys and session keys) from memory.
* **State:** Transitions from `Unlocked` -> `Locked`.

#### `pub fn update_public_profile(&mut self, profile: PublicProfile, password: Option<&str>) -> Result<(), String>`
* **Description:** Updates the public profile metadata (first name, last name, address, gender, etc.) of the wallet owner and persists changes.
* **Auth:** Requires `password: Option<&str>`.

---

### 2. Session Management (Optional Auth)

These methods control the "Remember Password" feature (Mode B).

#### `pub fn unlock_session(&mut self, password: &str, duration_seconds: u64) -> Result<(), String>`
* **Description:** Verifies the password and caches a derived encryption key in memory for `duration_seconds`.
* **Usage:** After calling this, write-operations can be called with `password: None`.

#### `pub fn lock_session(&mut self)`
* **Description:** Immediately clears the cached session key from memory, forcing Mode A for the next operation.

#### `pub fn refresh_session_activity(&mut self)`
* **Description:** Resets the inactivity timer of the "Remember Password" session.
* **Usage:** Call this on UI activity (clicks, mouse movements) to keep the session alive while the user is active.

---

### 3. Core Wallet Operations (Commands)

These methods modify the wallet state and require authentication.

#### `pub fn create_new_voucher(standard_toml_content: &str, data: NewVoucherData, password: Option<&str>) -> Result<Voucher, String>`
* **Description:** Creates a new voucher (e.g., "Minuto") based on a standard definition.
* **Status Behavior:** If the standard requires additional signatures (e.g., guarantors, notaries) that are not yet present, the voucher is created with `VoucherStatus::Incomplete`. If all required signatures are present (rare during initial creation), it becomes `VoucherStatus::Active`.
* **Auth:** Requires `password: Option<&str>`.

#### `pub fn create_transfer_bundle(...) -> Result<CreateBundleResult, String>`
* **Description:** The primary function for **sending** value. It bundles one or more voucher `sources` into an encrypted `SecureContainer` (returned as `bundle_bytes: Vec<u8>`) for the recipient.
* **Payload Piggybacking (`MultiTransferRequest`):**
    * `wot_sync_json`: Optional serialized Web of Trust sync package (max 64 KiB, `MAX_WOT_SYNC_BYTES`).
    * `contact_card_json`: Optional serialized contact card JSON for marketplace piggybacking (max 8 KiB, `MAX_CONTACT_CARD_JSON_BYTES`). Opaque transport payload not interpreted by core. Exceeding 8192 bytes fails creation with `ValidationError::InvalidTransaction`.
* **Auth:** Requires `password: Option<&str>`.

#### `pub fn receive_bundle(...) -> Result<ProcessBundleResult, String>`
* **Description:** The primary function for **receiving** value. It processes a `bundle_data` blob. It validates the transaction, checks for double-spending, and adds the new value to the wallet.
* **Payload Piggybacking (`ProcessBundleResult`):**
    * `wot_sync_json`: Extracted Web of Trust sync package, if present.
    * `contact_card_json`: Extracted contact card JSON, if present. If received `contact_card_json` exceeds `MAX_CONTACT_CARD_JSON_BYTES` (8192 bytes), it is safely dropped (`None`) after signature verification; the payment and voucher transfer are **never** rejected due to an oversized contact card.
* **Auth:** Requires `password: Option<&str>`.

---

### 4. Signature Workflows

Methods for handling multi-role signatures (e.g., guarantors, notaries).

#### `pub fn create_signing_request_bundle(local_instance_id: &str, config: ContainerConfig, anchor_delegations_json: Option<&str>, password: Option<&str>) -> Result<Vec<u8>, Error>`
* **Description:** Creates an encrypted `SecureContainer` (`PayloadType::VoucherForSigning`) carrying a canonical `SigningRequestBundle` (voucher + optional verified local `AnchorManifest` + optional opaque `anchor_delegations_json` sidecar) to send to another user (e.g., a guarantor) requesting their signature.
* **Parameters:**
    * `local_instance_id`: The local ID of the voucher to be signed.
    * `config`: The encryption configuration. Use `ContainerConfig::TargetDid(did, mode)` for a specific recipient, `TargetDids(vec, mode)` for multiple, `Password(pass)` for symmetric encryption, or `Cleartext` for unencrypted transmission.
    * `anchor_delegations_json`: Optional opaque JSON array of signed server delegations (`<= 65_536` bytes; must be `None`/empty for unanchored `N = 0` vouchers).
    * `password`: Optional secret for session override when the active session does not satisfy `DailyPay` or has `timeout == 0`.
* **Auth:** Requires `DailyPay` access mode (read-only wallet access once authorized).

#### `pub fn open_voucher_signing_request(container_bytes: &[u8], password: Option<&str>) -> Result<SigningRequestBundle, Error>`
* **Description:** (Called by the signer). Opens a received signature request container, verifies envelope integrity, creator signature, and anchor invariants, and returns the decrypted `SigningRequestBundle` (`voucher`, `anchor_manifest`, `anchor_delegations_json`) for review.
* **Parameters:**
    * `container_bytes`: The received encrypted bundle.
    * `password`: Optional password if the container was symmetrically encrypted.
* **Auth:** Read-only, no password needed.

#### `pub fn create_detached_signature_response_bundle(voucher_to_sign: &Voucher, role: &str, statement: Option<&str>, signer_details: Option<PublicProfile>, config: ContainerConfig, password: Option<&str>) -> Result<Vec<u8>, Error>`
* **Description:** (Called by the signer). Creates an encrypted response bundle containing only the detached signature. Additionally, stores the endorsed voucher in the signer's wallet with status `Endorsed` as a legal record.
* **Parameters:**
    * `voucher_to_sign`: The voucher object received in the signing request.
    * `role`: The semantic role of the signer (e.g., `"guarantor"`, `"notary"`).
    * `statement`: Optional short public statement (max 200 chars / 256 UTF-8 bytes).
    * `signer_details`: Optional caller-selected `PublicProfile` fields to embed (normalized; empty profiles collapse to `None`).
    * `config`: Encryption configuration for the response (usually returning to the requester).
    * `password`: The password for authentication (Wallet Password).
* **Auth:** Requires `password: Option<&str>`.

#### `pub fn process_and_attach_signature(container_bytes: &[u8], standard_definitions_toml: &HashMap<String, String>, container_password: Option<&str>, wallet_password: Option<&str>) -> Result<String, Error>`
* **Description:** Receives a signature response bundle, matches the target voucher's exact standard UUID against `standard_definitions_toml`, validates it, and attaches it locally. Returns the local instance ID of the updated voucher.
* **Parameters:**
    * `container_bytes`: The received encrypted signature bundle.
    * `standard_definitions_toml`: Map of `standard_uuid -> standard_toml_content`.
    * `container_password`: Optional password to decrypt the response bundle.
    * `wallet_password`: Optional password to unlock the local wallet for saving.
* **Status Behavior:** If this signature fulfills the last missing requirement, status transitions to `Active`.
* **Auth:** Requires `wallet_password: Option<&str>`.

#### `pub fn remove_voucher_signature(&mut self, local_instance_id: &str, signature_id: &str, standard_definitions_toml: &HashMap<String, String>, wallet_password: Option<&str>) -> Result<(), Error>`
* **Description:** Removes an additional signature (e.g., from a guarantor or witness) from a voucher and re-evaluates its status against the verified voucher standard. This operation can only be performed by the voucher creator and only while the voucher is not yet in circulation (i.e., has only the initial `init` transaction).
* **Parameters:**
    * `local_instance_id`: The local ID of the voucher in the wallet.
    * `signature_id`: The unique ID of the signature to remove.
    * `standard_definitions_toml`: Map of `standard_uuid -> standard_toml_content` used to revalidate the voucher after signature removal.
    * `wallet_password`: Optional password to unlock the wallet for saving changes.
* **Business Rules:**
    * Only the voucher creator can remove signatures.
    * Signatures can only be removed if the voucher has exactly one transaction (the `init` transaction).
    * The creator's signature (role `"creator"`) cannot be removed.
    * The voucher must be in `Incomplete` status.
* **Status Behavior:** Revalidates against the standard and updates the status to `Active` (if all remaining rules/signatures pass) or `Incomplete` (if requirements are still missing).
* **Auth:** Requires `wallet_password: Option<&str>`.

---

### 5. Data Queries (Read-Only)

These methods read data from the `Unlocked` wallet and do not require authentication.

#### `pub fn get_user_id(&self) -> Result<String, String>`
* **Description:** Returns the unique user ID (e.g., `did:key:...`) of the unlocked profile.

#### `pub fn get_public_profile(&self) -> Result<PublicProfile, String>`
* **Description:** Returns the complete public profile metadata (first name, last name, organization, etc.) of the current wallet owner.

#### `pub fn get_voucher_summaries(...) -> Result<Vec<VoucherSummary>, String>`
* **Description:** Returns a list of all vouchers in the wallet, with optional filters for status or standard UUID.
* **Usage:** Ideal for displaying the main wallet dashboard or voucher list.

#### `pub fn get_total_balance_by_currency(&self) -> Result<Vec<AggregatedBalance>, String>`
* **Description:** Returns the sum of all `Active` vouchers, grouped by currency (e.g., "Minuto", "EUR").

#### `pub fn get_voucher_details(&self, local_id: &str) -> Result<VoucherDetails, String>`
* **Description:** Gets all details for a single voucher, including its full transaction history.

#### `pub fn get_allowed_signature_roles_from_standard(toml: &str) -> Result<Vec<String>, String>`
* **Description:** Helper to extract allowed roles (like `"guarantor"`) from a standard definition.

---

### 6. Conflict Management

Methods for handling double-spend conflicts.

#### `pub fn list_conflicts(&self) -> Result<Vec<ProofOfDoubleSpendSummary>, String>`
* **Description:** Lists summaries of all known double-spend conflicts in the wallet.
* **Auth:** Read-only, no password needed.

#### `pub fn get_proof_of_double_spend(&self, proof_id: &str) -> Result<ProofOfDoubleSpend, String>`
* **Description:** Retrieves the full details of a specific double-spend proof by its ID.
* **Auth:** Read-only, no password needed.

#### `pub fn create_resolution_endorsement(&self, proof_id: &str, notes: Option<String>, password: Option<&str>) -> Result<ResolutionEndorsement, Error>`
* **Description:** Creates a signed resolution confirmation (`ResolutionEndorsement`) for a conflict without modifying local wallet state. Endorsements act solely as subjective Web-of-Trust advisory hints for other wallets and never lift `KnownOffender` automatically (`local_override == true` is the sole truth for `TrustStatus::Resolved`). `notes` is capped at 512 UTF-8 bytes.
* **Auth:** Requires `AccessMode::Full` (active `Full` session or master `password: Some(...)`).

#### `pub fn endorse_conflict_resolution(&mut self, proof_id: &str, notes: Option<String>, also_set_local_override: bool, password: Option<&str>) -> Result<ResolutionEndorsement, Error>`
* **Description:** Creates a signed `ResolutionEndorsement`, attaches it locally to the stored proof (with `OwnIdentity > Trusted > Unknown` priority retention), and optionally enables `local_override = true` in a single atomic transaction.
* **Auth:** Requires `AccessMode::Full` (active `Full` session or master `password: Some(...)`).

#### `pub fn import_resolution_endorsement(&mut self, endorsement: ResolutionEndorsement, password: Option<&str>) -> Result<(), Error>`
* **Description:** Imports a signed `ResolutionEndorsement` from another participant into an existing conflict proof as an advisory note (at most one First-Seen-Immutable endorsement per Ed25519 signer pubkey, up to `MAX_RESOLUTION_ENDORSEMENTS = 32`).
* **Auth:** Requires `AccessMode::ReceiveOnly` and `password: Option<&str>`.

#### `pub fn import_proof_with_trust_check<F>(&mut self, proof: ProofOfDoubleSpend, is_trusted: F, password: Option<&str>) -> Result<ProofImportOutcome, Error>`
* **Description:** Imports a new double-spend proof or atomically merges newly arrived, cryptographically verified endorsements into an existing proof while keeping `local_override`, `local_note`, `conflict_role`, and core evidence completely immutable. Uses `is_trusted(&did)` for Web-of-Trust priority retention when `MAX_RESOLUTION_ENDORSEMENTS` is reached.
* **Auth:** Requires `AccessMode::ReceiveOnly` and `password: Option<&str>`.

---

### 7. Tiered Encrypted Data Storage

Securely save, load, and delete arbitrary application data using AEAD-encrypted storage tiers (`StorageTier::{Sealed, DeviceState, Cache}`):

#### `pub fn save_blob(&mut self, tier: StorageTier, name: &str, data: &[u8], password: Option<&str>) -> Result<(), AppError>`
* **Description:** Encrypts and saves a byte slice in the given storage tier (`Sealed` is included in `WalletSeal` and backups; `DeviceState` and `Cache` are local-only).

#### `pub fn load_blob(&self, tier: StorageTier, name: &str, password: Option<&str>) -> Result<Vec<u8>, AppError>`
* **Description:** Loads and decrypts a previously saved byte slice from the specified tier.

#### `pub fn delete_blob(&mut self, tier: StorageTier, name: &str, password: Option<&str>) -> Result<(), AppError>` / `clear_cache` / `get_storage_usage_summary`
* **Description:** Deletes a blob (requires `AccessMode::DailyPay`), clears `StorageTier::Cache` safely without touching `DeviceState` or `Sealed`, or summarizes per-tier storage usage.

---

### 8. Static Utility Functions

These helper functions can be called at any time, even when the service is `Locked`.

#### `pub fn generate_mnemonic(word_count: u32) -> Result<String, String>`
* **Description:** Generates a new, cryptographically secure BIP-39 mnemonic phrase.
* **Usage:** Used during new profile creation.

#### `pub fn validate_mnemonic(mnemonic: &str) -> Result<(), String>`
* **Description:** Validates a given mnemonic phrase for correctness.
* **Usage:** Used for input validation in recovery or creation forms.

---

## Cryptographic Protocol (SST V5)

SST V5 uses **`HMC_TX_AUTH_V5`** and intentionally rejects prior V4 signatures, witnesses, and unverified trap shards.

* **Input ownership:** all holder, recipient, and change outputs commit to $(E, C) = (X + h \cdot G,\; X + h \cdot B)$ with $h = H(\text{HMC\_STEALTH\_BLIND\_V5}, \text{seed}, X)$ and an independent nothing-up-my-sleeve generator $B = H(\text{HMC\_PEDERSEN\_B\_V5})$. Raw recipient seeds are blinding openings, not Ed25519 private keys; genesis `init` discloses scalar $h_0$ so $(E_0, C_0)$ are publicly verifiable against $X_{\text{Creator}}$.
* **Public trap:** `TrapData { ds_tag, commitment_c, trap_p, sigma_c, sigma_z_x, sigma_z_h }` carries a 160-byte publicly verifiable Pedersen-VRF Sigma proof for $\exists (x, h): E = (x+h)G \land C = xG + hB \land P_i = x(G + \tau_i H_\mu)$. Verified on every hop `1..=k` in zero knowledge.
* **Evaluation:** $\tau_i = H(\text{HMC\_SST\_V5\_TAU}, ds\_tag, t\_id)$ intentionally excludes `privacy_guard_hash` (so re-encrypting an honest transaction keeps $P_i$ unchanged and prevents synthetic self-exposure) and rejects $\tau_i = 0$.
* **Fingerprint:** `TransactionFingerprint` carries `ds_tag`, `t_id`, `sender_ephemeral_pub`, `commitment_c`, `trap_p`, `sigma_c`, `sigma_z_x`, `sigma_z_h`, `layer2_signature`, `encrypted_timestamp`, `created_at_ms`, `layer2_voucher_id`, `privacy_guard_hash`, and local retention metadata.
* **Authorization digest:** length-prefixed `HMC_TX_AUTH_V5`, voucher ID, challenge tag, transaction ID, $E$, all 5 trap proof fields (`commitment_c`, `trap_p`, `sigma_c`, `sigma_z_x`, `sigma_z_h`), encrypted timestamp (LE u128), creation time (LE u64), deletable-at, and guard commitment.
* **Attribution:** two conflicting spend fingerprints on the same $(ds\_tag, E, C)$ with distinct `t_id`s and valid Sigma proofs + `HMC_TX_AUTH_V5` signatures allow any third party (without any secret disclosure) to recover $X = P_1 - \tau_1 (P_1 - P_2)(\tau_1 - \tau_2)^{-1}$ via Lagrange extraction.
* **Privacy:** input openings stay inside the encrypted `RecipientPayload` (`input_key_seed`, `next_key_seed`) during normal handovers; single spends remain hiding under DDH.
* **Gossip & Proof Import:** incoming vouchers enqueue the tip and up to $K = 8$ unseen non-`init` predecessors per voucher (capped at 32 per bundle) into `direct_queue` (**Baustein A**). Every imported `did:key` `ProofOfDoubleSpend` is verified autonomously via SST V5 extraction over fingerprints matching `conflicting_transactions`.


---

## Security Checklist for App Developers

To ensure the safety of user funds and prevent accidental wallet cloning, app developers **MUST** follow these rules:

### 1. `local_instance_id` Storage
The `local_instance_id` is used to bind a wallet profile to a specific device. 
* **NEVER** store this ID in a file inside the wallet directory.
* **NEVER** store this ID in a configuration file that is likely to be backed up or synced (like `config.toml` in the same folder).
* **ALWAYS** store this ID in the OS Keychain/Keyring (e.g., via the `keyring` crate) or derive it from immutable hardware IDs (e.g., `/etc/machine-id` or BIOS UUID).

### 2. Mandatory Integration Test
We strongly recommend including the following security audit test in your application's test suite to detect improper storage of the `local_instance_id`:

```rust
// Example security audit test for App Developers (e.g., in a Tauri app)
#[test]
fn test_security_audit_instance_id_storage() {
    // 1. Setup a fresh test environment
    let app_data_dir = setup_test_app(); 
    let instance_id = get_local_instance_id_from_your_keychain();
    
    // 2. Simulate what a user does when "cloning":
    // Copy the entire wallet/app directory to a new, simulated "device"
    let cloned_usb_stick_dir = copy_folder_to_temp_dir(&app_data_dir);
    
    // 3. On the "new device", try to retrieve the ID.
    // If your implementation is correct, it should return a DIFFERENT ID 
    // (or fail because the Keyring entry is missing on the new device).
    let id_on_new_device = get_local_instance_id_from_your_keychain();
    
    // If this test fails, it means your instance_id was copied along with the files!
    assert_ne!(
        instance_id, id_on_new_device, 
        "SECURITY CRITICAL: The instance_id was copied along with the wallet files! \
         This defeats cloning protection. Use the OS Keychain instead of a local file."
    );
}
```