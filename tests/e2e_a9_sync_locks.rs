#![cfg(not(target_arch = "wasm32"))]

//! End-to-end integration scenarios (`A9`) exercising `human-money-core` Sync-Lock
//! workflows against real `humoco-sync-server` child processes.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use human_money_core::MnemonicLanguage;
use human_money_core::app_service::AppService;
use human_money_core::error::{ValidationError, VoucherCoreError};
use human_money_core::models::backup::{
    BackupProtection, BackupRestoreCredentials, RestoreOutcome,
};
use human_money_core::models::conflict::TrustStatus;
use human_money_core::models::l2_intent::IntentTerminalResolution;
use human_money_core::models::layer2_api::{
    AnchorManifest, EquivocationProof, GenesisTicket, L2ProcessingOutcome, LockEntry, LockPubKey,
    LockReceipt, LockReceiptKind, SyncLockBatchRequest, SyncLockBatchResponse,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition, Voucher};
use human_money_core::services::crypto::derive_ed25519_keypair;
use human_money_core::services::l2_gateway::{detect_equivocation, evaluate_bundle_checkout};
use human_money_core::services::utils::current_unix_timestamp_ms;
use human_money_core::test_utils::{self, ACTORS, REGULAR_TEST_STANDARD};
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use humoco_proto::{
    AnchorAuthority, NominatedBy, ServerEntry, bucket_purge_after_secs, derive_bucket, derive_slot,
    derive_slot_file_id, encode_quarter, format_quarter, solve_ticket_pow,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const POW_BITS: u32 = 8;

fn sync_server_bin() -> PathBuf {
    let bin = std::env::var_os("HUMOCO_SYNC_SERVER_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            let core_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let humoco_root = core_manifest.parent().expect("humoco workspace root");
            humoco_root.join("humoco-sync/rust/target/debug/humoco-sync-server")
        });
    assert!(
        bin.exists(),
        "humoco-sync-server binary missing at {:?}; build with `cargo build --bin humoco-sync-server --offline`",
        bin
    );
    bin
}

fn allocate_local_port() -> u16 {
    // Partition port starting offset by PID so concurrent `cargo nextest` processes
    // never race on the same port sequence while preserving intra-process monotonicity.
    static NEXT_TEST_PORT: AtomicU16 = AtomicU16::new(0);
    let pid_offset = ((std::process::id() as u16) % 400) * 20;
    for _ in 0..8_000 {
        let idx = NEXT_TEST_PORT.fetch_add(1, Ordering::Relaxed);
        let port = 24_000 + ((pid_offset + idx) % 8_000);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

const EMPTY_SHA256_HEX: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

struct SyncServerNode {
    _dir: TempDir,
    dir_path: PathBuf,
    config_path: PathBuf,
    db_path: PathBuf,
    base_url: String,
    admin_sk: SigningKey,
    admin_pub: [u8; 32],
    lock_pub: [u8; 32],
    child: Option<Child>,
}

impl Drop for SyncServerNode {
    fn drop(&mut self) {
        self.stop();
    }
}

impl SyncServerNode {
    async fn spawn(seed: u8, max_inodes: u64) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let dir_path = dir.path().to_path_buf();
        let config_path = dir_path.join("config.toml");
        let db_path = dir_path.join("sync.redb");

        let admin_sk = SigningKey::from_bytes(&[seed; 32]);
        let admin_pub = admin_sk.verifying_key().to_bytes();
        let admin_pub_hex = hex::encode(admin_pub);
        let pepper_hex = hex::encode([seed.wrapping_add(100); 32]);
        let port = allocate_local_port();
        let base_url = format!("http://127.0.0.1:{}", port);

        let config_toml = format!(
            r#"[server]
bind = "127.0.0.1:{port}"
public_base_url = "{base_url}"
data_dir = "humoco_sync_data"
db_path = "{db_path}"
admin_pubkey = "{admin_pub_hex}"
server_pepper_hex = "{pepper_hex}"

[mode]
enable_admin_app = true
enable_public_registration = true
registration_gates = ["open"]

[security]
ip_requests_per_minute = 5000
pubkey_requests_per_minute = 5000
max_registrations_per_ipv4_24_per_day = 100
max_registrations_per_ipv6_48_per_day = 100

[lock]
enabled = true
max_retention_quarter = 8159
pow_base_bits = {POW_BITS}
allow_pow_tickets = true
ticket_pow_bits = {POW_BITS}
max_inodes = {max_inodes}
"#,
            db_path = db_path.display(),
        );
        std::fs::write(&config_path, config_toml).expect("write config.toml");

        let mut node = Self {
            _dir: dir,
            dir_path,
            config_path,
            db_path,
            base_url,
            admin_sk,
            admin_pub,
            lock_pub: [0u8; 32],
            child: None,
        };
        node.start().await;
        node.delegate_lock_key().await;
        node
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    async fn start(&mut self) {
        assert!(self.child.is_none(), "server already running");
        let bin = sync_server_bin();
        let child = Command::new(&bin)
            .arg("serve")
            .arg("--config")
            .arg(&self.config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn humoco-sync-server");
        self.child = Some(child);

        let client = reqwest::Client::new();
        let info_url = format!("{}/sync.php?info", self.base_url);
        for _ in 0..80 {
            if let Ok(resp) = client.get(&info_url).send().await
                && resp.status().is_success()
                && let Ok(val) = resp.json::<serde_json::Value>().await
                && let Some(lp_hex) = val["lock"]["lock_pub"].as_str()
            {
                self.lock_pub = humoco_proto::decode_hex_fixed::<32>(lp_hex).expect("lock_pub hex");
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "humoco-sync-server failed to become ready on {}",
            self.base_url
        );
    }

    async fn delegate_lock_key(&self) {
        let client = reqwest::Client::new();
        let admin_pk_hex = hex::encode(self.admin_pub);
        let lock_pk_hex = hex::encode(self.lock_pub);
        let issued_at = unix_now_secs();
        let write_url = self.write_url();
        let read_url = self.read_url();
        let del_msg = format!(
            "HUMOCO-LOCK-DELEGATE-V1\n{}\n{}\n{}\n{}\n{}",
            admin_pk_hex, lock_pk_hex, write_url, read_url, issued_at
        );
        let del_sig = hex::encode(self.admin_sk.sign(del_msg.as_bytes()).to_bytes());
        let body = serde_json::to_vec(&serde_json::json!({
            "admin_pub": admin_pk_hex,
            "lock_pub": lock_pk_hex,
            "write_url": write_url,
            "read_url": read_url,
            "issued_at": issued_at,
            "sig": del_sig,
        }))
        .unwrap();

        let ts = issued_at as i64;
        let nonce = hex::encode([0xA1; 16]);
        let admin_msg = format!(
            "HUMOCO-DROP-ADMIN-V1\nPUT_LOCK_DELEGATE\n{}\n{}\n{}",
            ts,
            nonce,
            sha256_hex(&body)
        );
        let resp = client
            .put(format!("{}/sync.php?lock_delegate", self.base_url))
            .header("X-Drop-Pubkey", &admin_pk_hex)
            .header("X-Drop-Timestamp", ts.to_string())
            .header("X-Drop-Nonce", &nonce)
            .header(
                "X-Drop-Signature",
                hex::encode(self.admin_sk.sign(admin_msg.as_bytes()).to_bytes()),
            )
            .body(body)
            .send()
            .await
            .expect("PUT ?lock_delegate");
        assert_eq!(resp.status().as_u16(), 200);
    }

    fn write_url(&self) -> String {
        format!("{}/sync.php", self.base_url)
    }

    fn read_url(&self) -> String {
        format!("{}/humoco_sync_data", self.base_url)
    }

    fn server_entry(&self, nominated_by: NominatedBy) -> ServerEntry {
        human_money_core::test_utils::signed_server_entry(
            self.write_url(),
            self.read_url(),
            &self.admin_sk,
            self.lock_pub,
            nominated_by,
        )
    }

    async fn fetch_pow_ticket(&self, anchor_id: [u8; 32], quarter: u16) -> reqwest::Response {
        self.fetch_pow_ticket_with_slot(anchor_id, quarter, None)
            .await
    }

    async fn fetch_pow_ticket_with_slot(
        &self,
        anchor_id: [u8; 32],
        quarter: u16,
        bound_root_slot: Option<[u8; 32]>,
    ) -> reqwest::Response {
        let pow_ts = unix_now_secs();
        let pow_nonce = solve_ticket_pow(&anchor_id, quarter, pow_ts, POW_BITS, 0, 500_000)
            .expect("solve ticket PoW");
        let mut body = serde_json::json!({
            "anchor_id": hex::encode(anchor_id),
            "retain_until_quarter": quarter,
            "pow_timestamp": pow_ts,
            "pow_nonce": pow_nonce,
        });
        if let Some(slot) = bound_root_slot {
            body["bound_root_slot"] = serde_json::json!(hex::encode(slot));
        }
        reqwest::Client::new()
            .post(format!("{}/sync.php?lock_ticket", self.base_url))
            .json(&body)
            .send()
            .await
            .expect("POST ?lock_ticket")
    }

    async fn acquire_ticket(&self, anchor_id: [u8; 32], quarter: u16) -> GenesisTicket {
        self.acquire_ticket_with_slot(anchor_id, quarter, None)
            .await
    }

    async fn acquire_ticket_with_slot(
        &self,
        anchor_id: [u8; 32],
        quarter: u16,
        bound_root_slot: Option<[u8; 32]>,
    ) -> GenesisTicket {
        let resp = self
            .fetch_pow_ticket_with_slot(anchor_id, quarter, bound_root_slot)
            .await;
        assert_eq!(resp.status().as_u16(), 200, "ticket issuance must succeed");
        let val: serde_json::Value = resp.json().await.unwrap();
        serde_json::from_value(val["ticket"].clone()).expect("GenesisTicket JSON")
    }

    async fn post_lock(
        &self,
        req: &SyncLockBatchRequest,
    ) -> (u16, String, Option<SyncLockBatchResponse>) {
        let resp = reqwest::Client::new()
            .post(format!("{}/sync.php?lock", self.base_url))
            .json(req)
            .send()
            .await
            .expect("POST ?lock HTTP");
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        let parsed = serde_json::from_str::<SyncLockBatchResponse>(&text).ok();
        (status, text, parsed)
    }

    fn run_lock_gc_cli(&self, now_secs: u64) -> (i32, String) {
        let out = Command::new(sync_server_bin())
            .arg("lock-gc")
            .arg("--config")
            .arg(&self.config_path)
            .arg("--now-secs")
            .arg(now_secs.to_string())
            .output()
            .expect("run lock-gc CLI");
        let code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        (code, stdout)
    }
}

fn freetaler_map() -> HashMap<String, String> {
    let toml = human_money_core::test_utils::REGULAR_TEST_STANDARD_TOML.clone();
    let mut map = HashMap::new();
    map.insert(
        REGULAR_TEST_STANDARD.0.immutable.identity.uuid.clone(),
        toml,
    );
    map
}

fn actor_mig_pub(actor: &human_money_core::test_utils::TestUser, nonce: &[u8]) -> [u8; 32] {
    let (_, sk) =
        derive_ed25519_keypair(&actor.mnemonic, actor.passphrase, MnemonicLanguage::English)
            .unwrap();
    let seed = humoco_proto::derive_anchor_mig_seed(&sk.to_bytes(), nonce).unwrap();
    SigningKey::from_bytes(&seed).verifying_key().to_bytes()
}

async fn setup_committee_and_voucher(
    alice: &mut AppService,
    pw_a: &str,
    nodes: &[&SyncServerNode],
    threshold: u8,
    retain_q: u16,
    amount: &str,
    nonce: &[u8],
) -> (Voucher, String, AnchorManifest, [u8; 32]) {
    let creator_mig_pub = actor_mig_pub(&ACTORS.alice, nonce);
    let g_mig_sk = SigningKey::from_bytes(&[99u8; 32]);
    let servers: Vec<ServerEntry> = nodes
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let role = if i == 0 {
                NominatedBy::Creator
            } else {
                NominatedBy::Cosigner(0)
            };
            n.server_entry(role)
        })
        .collect();
    let manifest = AnchorManifest {
        revision: 1,
        threshold,
        servers,
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub,
            cosigner_mig_pubs: vec![g_mig_sk.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();

    alice
        .register_l2_anchor_template_with_nonce(
            manifest.clone(),
            Vec::new(),
            Some(nonce),
            Some(pw_a),
        )
        .unwrap();

    let standards = freetaler_map();
    let toml = standards.values().next().unwrap();
    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let voucher = alice
        .create_new_voucher(
            toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: amount.into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw_a),
        )
        .unwrap();
    let init_ds = bs58::decode(&voucher.transactions[0].t_id)
        .into_vec()
        .unwrap();
    let init_ds_32: [u8; 32] = init_ds.try_into().unwrap();
    let root_slot = derive_slot(&anchor_id, &init_ds_32);
    let bound_slot = if manifest.authority.cosigner_mig_pubs.is_empty() {
        None
    } else {
        Some(root_slot)
    };
    let is_expired = bucket_purge_after_secs(retain_q).is_ok_and(|p| unix_now_secs() >= p);
    let mut tickets = Vec::with_capacity(nodes.len());
    if !is_expired {
        for node in nodes {
            tickets.push(
                node.acquire_ticket_with_slot(anchor_id, retain_q, bound_slot)
                    .await,
            );
        }
        alice
            .register_l2_anchor_template_with_nonce(
                manifest.clone(),
                tickets,
                Some(nonce),
                Some(pw_a),
            )
            .unwrap();
    }
    let local_id = alice
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, v)| v.voucher.voucher_id == voucher.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();
    (voucher, local_id, manifest, anchor_id)
}

async fn post_checkout_to_servers(
    client: &reqwest::Client,
    reqs: &[(ServerEntry, SyncLockBatchRequest)],
) -> (Vec<LockReceipt>, Vec<(LockPubKey, LockEntry)>) {
    let mut receipts = Vec::new();
    let mut competing = Vec::new();
    for (srv, req) in reqs {
        let lock_url = if srv.write_url.contains('?') {
            srv.write_url.clone()
        } else {
            format!("{}?lock", srv.write_url)
        };
        if let Ok(resp) = client.post(&lock_url).json(req).send().await
            && let Ok(batch) = resp.json::<SyncLockBatchResponse>().await
        {
            receipts.extend(batch.receipts);
            if let Some(c) = batch.conflict {
                receipts.push(c.receipt);
                if let Ok(entry) = LockEntry::from_wire_hex(&c.competing_entry) {
                    competing.push((srv.lock_pub, entry));
                }
            }
        }
    }
    (receipts, competing)
}

fn restore_wallet_from_diff(
    root: &Path,
    subdir: &str,
    diff: &human_money_core::models::backup::BackupDiff,
    new_pw: &str,
    device_id: &str,
) -> (AppService, RestoreOutcome) {
    let mut svc = AppService::new(&root.join(subdir)).unwrap();
    let outcome = svc
        .restore_backup(
            &diff.encrypted_manifest_bytes,
            &diff.put_blobs,
            BackupRestoreCredentials::Mnemonic {
                phrase: &ACTORS.alice.mnemonic,
                passphrase: ACTORS.alice.passphrase,
                prefix: ACTORS.alice.prefix,
                language: MnemonicLanguage::English,
            },
            new_pw,
            device_id.into(),
        )
        .unwrap();
    svc.login(&outcome.folder_name, new_pw, false, device_id.into())
        .unwrap();
    for id in &outcome.voucher_ids_to_check {
        assert_eq!(
            svc.with_wallet(|w| w.get_voucher_instance(id).unwrap().status.clone())
                .unwrap(),
            human_money_core::wallet::instance::VoucherStatus::PendingReconciliation {
                has_l2_anchor: true
            }
        );
        svc.confirm_restored_voucher_unspent(id, Some(new_pw))
            .unwrap();
    }
    (svc, outcome)
}

fn make_transfer_bundle(
    sender: &mut AppService,
    local_id: &str,
    recipient_did: &str,
    amount: &str,
    standards: &HashMap<String, String>,
    pw: &str,
) -> Vec<u8> {
    sender
        .create_transfer_bundle(
            MultiTransferRequest {
                recipient_id: recipient_did.to_string(),
                sources: vec![SourceTransfer {
                    local_instance_id: local_id.to_string(),
                    amount_to_send: amount.to_string(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            standards,
            None,
            Some(pw),
        )
        .unwrap()
        .bundle_bytes
}

struct EquivocatingServer {
    port: u16,
    url: String,
    sk: SigningKey,
    admin_sk: SigningKey,
    lock_pub: [u8; 32],
    _admin_pub: [u8; 32],
    stop: Arc<AtomicBool>,
    handle: std::thread::JoinHandle<()>,
}

impl EquivocatingServer {
    fn spawn(lock_seed: u8, admin_seed: u8, retain_q: u16) -> Self {
        let sk = SigningKey::from_bytes(&[lock_seed; 32]);
        let lock_pub = sk.verifying_key().to_bytes();
        let admin_sk = SigningKey::from_bytes(&[admin_seed; 32]);
        let admin_pub = admin_sk.verifying_key().to_bytes();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/sync.php");
        let sk_thread = sk.clone();
        let handle = std::thread::spawn(move || {
            while let Ok((mut stream, _)) = listener.accept() {
                if stop_clone.load(Ordering::Acquire) {
                    break;
                }
                let mut buf = [0u8; 65536];
                let n = stream.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let body_part = raw.split("\r\n\r\n").nth(1).unwrap_or("{}");
                let val: serde_json::Value = serde_json::from_str(body_part).unwrap_or_default();
                let anchor_hex = val["anchor_id"].as_str().unwrap_or("");
                let anchor_id = humoco_proto::decode_hex_fixed::<32>(anchor_hex).unwrap_or([0; 32]);
                let nonce = humoco_proto::decode_hex_fixed::<32>(
                    val["recipient_nonce"].as_str().unwrap_or(""),
                )
                .unwrap_or([0x55; 32]);
                let entry_hex = val["entries"]
                    .as_array()
                    .and_then(|a| a.last())
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let mut receipts = Vec::new();
                if let Ok(entry) = LockEntry::from_wire_hex(entry_hex) {
                    let eh = entry.entry_hash().unwrap();
                    let bucket = derive_bucket(&anchor_id, &lock_pub);
                    let mut r1 = LockReceipt {
                        kind: LockReceiptKind::FirstWrite,
                        lock_pub,
                        bucket,
                        slot: entry.slot,
                        child_lock: entry.child_lock,
                        entry_hash: eh,
                        retain_until_quarter: retain_q,
                        manifest_revision: 1,
                        write_seq: 1,
                        bucket_head: eh,
                        recipient_nonce: nonce,
                        sig: [0; 64],
                    };
                    r1.sig = sk_thread.sign(&r1.digest()).to_bytes();
                    // Equivocation: sign a SECOND distinct child_lock on the SAME (anchor, slot)!
                    let mut r2 = LockReceipt {
                        kind: LockReceiptKind::FirstWrite,
                        lock_pub,
                        bucket,
                        slot: entry.slot,
                        child_lock: [0xEE; 32],
                        entry_hash: [0xDD; 32],
                        retain_until_quarter: retain_q,
                        manifest_revision: 1,
                        write_seq: 1,
                        bucket_head: [0xDD; 32],
                        recipient_nonce: nonce,
                        sig: [0; 64],
                    };
                    r2.sig = sk_thread.sign(&r2.digest()).to_bytes();
                    receipts.push(r1);
                    receipts.push(r2);
                }
                let resp_json = serde_json::to_vec(&SyncLockBatchResponse {
                    status: "ok".into(),
                    bucket: [0; 32],
                    retain_until_quarter: retain_q,
                    receipts,
                    conflict: None,
                })
                .unwrap();
                let hdr = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_json.len()
                );
                stream
                    .write_all(hdr.as_bytes())
                    .expect("write equivocating HTTP headers");
                stream
                    .write_all(&resp_json)
                    .expect("write equivocating HTTP body");
            }
        });
        Self {
            port,
            url,
            sk,
            admin_sk,
            lock_pub,
            _admin_pub: admin_pub,
            stop,
            handle,
        }
    }

    fn server_entry(&self, nominated_by: NominatedBy) -> ServerEntry {
        human_money_core::test_utils::signed_server_entry(
            self.url.clone(),
            self.url.clone(),
            &self.admin_sk,
            self.lock_pub,
            nominated_by,
        )
    }

    fn genesis_ticket(&self, anchor_id: [u8; 32], retain_q: u16) -> GenesisTicket {
        let mut ticket = GenesisTicket {
            anchor_id,
            retain_until_quarter: retain_q,
            issued_at: 1_760_000_000,
            lock_pub: self.lock_pub,
            bound_root_slot: None,
            sig: [0; 64],
        };
        ticket.sig = self.sk.sign(&ticket.digest()).to_bytes();
        ticket
    }

    fn shutdown(self) {
        self.stop.store(true, Ordering::Release);
        TcpStream::connect(("127.0.0.1", self.port)).expect("wake equivocating mock server");
        self.handle
            .join()
            .expect("equivocating mock server thread must exit cleanly");
    }
}

async fn post_slot_receipts(
    client: &reqwest::Client,
    reqs: &[(ServerEntry, SyncLockBatchRequest)],
    slot: [u8; 32],
) -> Vec<LockReceipt> {
    let (all_r, _) = post_checkout_to_servers(client, reqs).await;
    all_r.into_iter().filter(|r| r.slot == slot).collect()
}

fn lock_static_url(
    node: &SyncServerNode,
    quarter: u16,
    anchor_id: &[u8; 32],
    slot: &[u8; 32],
) -> String {
    format!(
        "{}/locks/{}/{}/{}.lock",
        node.read_url(),
        format_quarter(quarter).unwrap(),
        hex::encode(derive_bucket(anchor_id, &node.lock_pub)),
        hex::encode(derive_slot_file_id(slot, &node.lock_pub))
    )
}

async fn http_get_status(client: &reqwest::Client, url: &str) -> u16 {
    client.get(url).send().await.unwrap().status().as_u16()
}

async fn register_and_delete_open_account(
    client: &reqwest::Client,
    node: &SyncServerNode,
    seed: u8,
) {
    let user_sk = SigningKey::from_bytes(&[seed; 32]);
    let user_pk = hex::encode(user_sk.verifying_key().to_bytes());
    let reg_status = client
        .post(format!("{}/register/open", node.base_url))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(format!("pubkey={user_pk}"))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert!(
        reg_status == 303 || reg_status == 200,
        "unexpected register status {reg_status}"
    );

    let ts_del = unix_now_secs() as i64;
    let nonce_del = hex::encode([0xD1; 16]);
    let del_msg = format!(
        "HUMOCO-DROP-REQ-V1\nDELETE_ACCOUNT\n\n{}\n{}\n{}",
        ts_del, nonce_del, EMPTY_SHA256_HEX
    );
    let del_resp = client
        .delete(format!("{}/sync.php?account", node.base_url))
        .header("X-Drop-Pubkey", &user_pk)
        .header("X-Drop-Timestamp", ts_del.to_string())
        .header("X-Drop-Nonce", &nonce_del)
        .header(
            "X-Drop-Signature",
            hex::encode(user_sk.sign(del_msg.as_bytes()).to_bytes()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status().as_u16(), 200);
}

#[tokio::test]
async fn a9_scenario_1_normal_purchase_2of3_and_3of4_with_leap_lock() {
    human_money_core::set_signature_bypass(false);
    let s1 = SyncServerNode::spawn(11, 50_000).await;
    let s2 = SyncServerNode::spawn(12, 50_000).await;
    let s3 = SyncServerNode::spawn(13, 50_000).await;
    let s4 = SyncServerNode::spawn(14, 50_000).await;

    let dir = TempDir::new().unwrap();
    let pw = "test-pw";
    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let (mut charlie, _) = test_utils::setup_service_with_profile(
        &dir.path().join("c"),
        &ACTORS.charlie,
        "Charlie",
        pw,
    );
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let charlie_did = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let standards = freetaler_map();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let client = reqwest::Client::new();

    // 1a: 2-of-3 committee with offline intermediate hop Alice -> Bob -> Charlie (Leap-Lock 0..=2)
    let (v3, local_a3, manifest3, anchor3) = setup_committee_and_voucher(
        &mut alice,
        pw,
        &[&s1, &s2, &s3],
        2,
        retain_q,
        "50.00",
        b"a9-s1-2of3",
    )
    .await;
    let b_ab = make_transfer_bundle(&mut alice, &local_a3, &bob_did, "50.00", &standards, pw);
    bob.receive_bundle(&b_ab, &standards, None, Some(pw), false)
        .unwrap();
    let local_b3 = bob
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, v)| v.voucher.voucher_id == v3.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();
    let b_bc = make_transfer_bundle(&mut bob, &local_b3, &charlie_did, "50.00", &standards, pw);

    let now_ms = current_unix_timestamp_ms();
    let (ctx3, reqs3) = charlie
        .prepare_checkout_requests("pos-1a", &b_bc, POW_BITS, now_ms, &HashMap::new(), Some(pw))
        .unwrap();
    assert_eq!(reqs3.len(), 3);
    let hop0_entry = LockEntry::from_wire_hex(&reqs3[0].1.entries[0]).unwrap();
    assert_eq!(reqs3[0].1.entries.len(), 3, "Leap-Lock sends hops 0..=2");

    let (receipts3, conflicting3) = post_checkout_to_servers(&client, &reqs3).await;
    assert!(conflicting3.is_empty());
    let target_receipts3: Vec<LockReceipt> = receipts3
        .into_iter()
        .filter(|r| r.slot == ctx3.target_slot)
        .collect();
    assert_eq!(target_receipts3.len(), 3);

    let trusted3 = vec![s1.lock_pub, s2.lock_pub, s3.lock_pub];
    let completion3 = charlie
        .complete_checkout_purchase(
            "pos-1a",
            &b_bc,
            &target_receipts3,
            &trusted3,
            &[],
            &standards,
            now_ms + 50,
            Some(pw),
        )
        .unwrap();
    assert!(completion3.newly_committed);
    assert!(completion3.verdict.can_release_goods_automatically);
    assert!(matches!(
        completion3.verdict.outcome,
        L2ProcessingOutcome::Confirmed { .. }
    ));

    // Verify static .lock reads (LOCK_ENTRY_WIRE_LEN bytes) on real humoco-sync-server for hop 0
    let q_str = format_quarter(manifest3.retain_until_quarter).unwrap();
    let bucket1 = hex::encode(derive_bucket(&anchor3, &s1.lock_pub));
    let file1 = hex::encode(derive_slot_file_id(&hop0_entry.slot, &s1.lock_pub));
    let static_resp = client
        .get(format!(
            "{}/locks/{}/{}/{}.lock",
            s1.read_url(),
            q_str,
            bucket1,
            file1
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(static_resp.status().as_u16(), 200);
    assert_eq!(
        static_resp.bytes().await.unwrap().len(),
        human_money_core::humoco_proto::causal::LOCK_ENTRY_WIRE_LEN
    );

    // 1b: 3-of-4 committee with foreign merchant trusting guarantor-nominated [S2, S3, S4] (3 >= N-Q+1=2)
    let (_v4, local_a4, _manifest4, _anchor4) = setup_committee_and_voucher(
        &mut alice,
        pw,
        &[&s1, &s2, &s3, &s4],
        3,
        retain_q,
        "40.00",
        b"a9-s1-3of4",
    )
    .await;
    let b4 = make_transfer_bundle(&mut alice, &local_a4, &charlie_did, "40.00", &standards, pw);
    let (ctx4, reqs4) = charlie
        .prepare_checkout_requests(
            "pos-1b",
            &b4,
            POW_BITS,
            now_ms + 100,
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();
    assert_eq!(reqs4.len(), 4);
    let (receipts4, conflicting4) = post_checkout_to_servers(&client, &reqs4).await;
    assert!(conflicting4.is_empty());
    let target_receipts4: Vec<LockReceipt> = receipts4
        .into_iter()
        .filter(|r| r.slot == ctx4.target_slot)
        .collect();
    assert_eq!(target_receipts4.len(), 4);

    let trusted4 = vec![s2.lock_pub, s3.lock_pub, s4.lock_pub];
    let completion4 = charlie
        .complete_checkout_purchase(
            "pos-1b",
            &b4,
            &target_receipts4,
            &trusted4,
            &[],
            &standards,
            now_ms + 150,
            Some(pw),
        )
        .unwrap();
    assert!(completion4.verdict.can_release_goods_automatically);
}

#[tokio::test]
async fn a9_scenario_2_parallel_double_spend_2to1_split_and_sst_v4_exposure() {
    human_money_core::set_signature_bypass(false);
    let s1 = SyncServerNode::spawn(21, 50_000).await;
    let s2 = SyncServerNode::spawn(22, 50_000).await;
    let s3 = SyncServerNode::spawn(23, 50_000).await;

    let dir = TempDir::new().unwrap();
    let pw = "test-pw";
    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let (mut charlie, _) = test_utils::setup_service_with_profile(
        &dir.path().join("c"),
        &ACTORS.charlie,
        "Charlie",
        pw,
    );
    let alice_did = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let charlie_did = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let standards = freetaler_map();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let client = reqwest::Client::new();

    let (_v, local_a, _manifest, _anchor) = setup_committee_and_voucher(
        &mut alice,
        pw,
        &[&s1, &s2, &s3],
        2,
        retain_q,
        "60.00",
        b"a9-s2-split",
    )
    .await;
    let pre_spend_diff = alice
        .create_differential_backup(None, BackupProtection::MnemonicOnly, Some(pw))
        .unwrap();

    // Spend 1: Alice -> Bob
    let bundle_bob = make_transfer_bundle(&mut alice, &local_a, &bob_did, "60.00", &standards, pw);
    // Spend 2 (conflicting on same parent output): restored Alice clone -> Charlie
    let (mut alice_clone, _) =
        restore_wallet_from_diff(dir.path(), "a_clone", &pre_spend_diff, pw, "clone-dev");
    let bundle_charlie = make_transfer_bundle(
        &mut alice_clone,
        &local_a,
        &charlie_did,
        "60.00",
        &standards,
        pw,
    );

    let now_ms = current_unix_timestamp_ms();
    let (ctx_b, reqs_b) = bob
        .prepare_checkout_requests(
            "pos-bob",
            &bundle_bob,
            POW_BITS,
            now_ms,
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();
    let (ctx_c, reqs_c) = charlie
        .prepare_checkout_requests(
            "pos-charlie",
            &bundle_charlie,
            POW_BITS,
            now_ms,
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();

    // Simulate 2:1 race: Spend 1 hits S1 & S2 first; Spend 2 hits S3 first
    let (receipts_b_2of3, conf_b) = post_checkout_to_servers(&client, &reqs_b[0..2]).await;
    assert!(conf_b.is_empty());
    let (receipts_c_1of3, conf_c_s3) = post_checkout_to_servers(&client, &reqs_c[2..3]).await;
    assert!(conf_c_s3.is_empty());

    // Winner (Bob) achieves 2/3 Green on trusted servers S1 & S2
    let target_b: Vec<LockReceipt> = receipts_b_2of3
        .into_iter()
        .filter(|r| r.slot == ctx_b.target_slot)
        .collect();
    let trusted = vec![s1.lock_pub, s2.lock_pub, s3.lock_pub];
    let win = bob
        .complete_checkout_purchase(
            "pos-bob",
            &bundle_bob,
            &target_b,
            &trusted,
            &[s1.lock_pub],
            &standards,
            now_ms + 20,
            Some(pw),
        )
        .unwrap();
    assert!(win.verdict.can_release_goods_automatically);

    // Loser (Charlie) queries S1 & S2 and gets ConflictSeen carrying Bob's competing LockEntry
    let (receipts_c_rest, conf_c_s12) = post_checkout_to_servers(&client, &reqs_c[0..2]).await;
    assert_eq!(conf_c_s12.len(), 2, "S1 & S2 must return ConflictSeen");
    let mut all_c: Vec<LockReceipt> = receipts_c_1of3
        .into_iter()
        .chain(receipts_c_rest)
        .filter(|r| r.slot == ctx_c.target_slot)
        .collect();
    all_c.dedup_by_key(|r| (r.lock_pub, r.kind as u8));

    let charlie_err = charlie
        .complete_checkout_purchase(
            "pos-charlie",
            &bundle_charlie,
            &all_c,
            &trusted,
            &[s1.lock_pub],
            &standards,
            now_ms + 40,
            Some(pw),
        )
        .unwrap_err();
    assert!(
        matches!(
            charlie_err,
            VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg))
                if msg == "ConflictSeen, equivocation, wrong child_lock, or retention violation"
        ),
        "Expected exact Red/Quarantined SecurityViolation for loser Charlie, got: {charlie_err:?}"
    );

    let detected = charlie
        .record_checkout_upstream_conflict(&bundle_charlie, &conf_c_s12[0].1, POW_BITS, Some(pw))
        .unwrap();
    assert!(
        detected,
        "upstream conflict must extract competing SST V4 trap"
    );
    assert!(
        matches!(
            charlie.check_reputation(&alice_did).unwrap(),
            TrustStatus::KnownOffender(_)
        ),
        "SST V4 must deterministically expose offender did:key"
    );
}

#[tokio::test]
async fn a9_scenario_3_three_way_tie_1_1_1_hard_freeze() {
    human_money_core::set_signature_bypass(false);
    let s1 = SyncServerNode::spawn(31, 50_000).await;
    let s2 = SyncServerNode::spawn(32, 50_000).await;
    let s3 = SyncServerNode::spawn(33, 50_000).await;

    let dir = TempDir::new().unwrap();
    let pw = "test-pw";
    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let (mut charlie, _) = test_utils::setup_service_with_profile(
        &dir.path().join("c"),
        &ACTORS.charlie,
        "Charlie",
        pw,
    );
    let (mut david, _) =
        test_utils::setup_service_with_profile(&dir.path().join("d"), &ACTORS.david, "David", pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let charlie_did = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let david_did = david.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let standards = freetaler_map();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let client = reqwest::Client::new();

    let (v, local_a, manifest, _anchor) = setup_committee_and_voucher(
        &mut alice,
        pw,
        &[&s1, &s2, &s3],
        2,
        retain_q,
        "60.00",
        b"a9-s3-tie",
    )
    .await;
    let diff = alice
        .create_differential_backup(None, BackupProtection::MnemonicOnly, Some(pw))
        .unwrap();

    let b1 = make_transfer_bundle(&mut alice, &local_a, &bob_did, "60.00", &standards, pw);
    let (mut a2, _) = restore_wallet_from_diff(dir.path(), "a2", &diff, pw, "dev-a2");
    let b2 = make_transfer_bundle(&mut a2, &local_a, &charlie_did, "60.00", &standards, pw);
    let (mut a3, _) = restore_wallet_from_diff(dir.path(), "a3", &diff, pw, "dev-a3");
    let b3 = make_transfer_bundle(&mut a3, &local_a, &david_did, "60.00", &standards, pw);

    let now_ms = current_unix_timestamp_ms();
    let (c1, r1) = bob
        .prepare_checkout_requests("t1", &b1, POW_BITS, now_ms, &HashMap::new(), Some(pw))
        .unwrap();
    let (c2, r2) = charlie
        .prepare_checkout_requests("t2", &b2, POW_BITS, now_ms, &HashMap::new(), Some(pw))
        .unwrap();
    let (c3, r3) = david
        .prepare_checkout_requests("t3", &b3, POW_BITS, now_ms, &HashMap::new(), Some(pw))
        .unwrap();

    // Symmetric 1:1:1 race: b1->S1, b2->S2, b3->S3
    assert!(
        post_checkout_to_servers(&client, &r1[0..1])
            .await
            .1
            .is_empty()
    );
    assert!(
        post_checkout_to_servers(&client, &r2[1..2])
            .await
            .1
            .is_empty()
    );
    assert!(
        post_checkout_to_servers(&client, &r3[2..3])
            .await
            .1
            .is_empty()
    );

    // Now all three query all 3 servers -> each receives 1 FirstWrite + 2 ConflictSeen -> Quarantined!
    let trusted = vec![s1.lock_pub, s2.lock_pub, s3.lock_pub];
    for (merchant_did, ctx, reqs) in [
        (&bob_did, &c1, &r1),
        (&charlie_did, &c2, &r2),
        (&david_did, &c3, &r3),
    ] {
        let (all_r, conf) = post_checkout_to_servers(&client, reqs).await;
        assert_eq!(conf.len(), 2, "each branch collides on the other 2 servers");
        let slot_r: Vec<LockReceipt> = all_r
            .into_iter()
            .filter(|r| r.slot == ctx.target_slot)
            .collect();
        let outcome = evaluate_bundle_checkout(
            &v,
            &manifest,
            &ctx.target_slot,
            &ctx.target_child_lock,
            &ctx.recipient_nonce,
            &slot_r,
            merchant_did,
            &trusted,
            &[],
        );
        assert!(
            matches!(outcome, L2ProcessingOutcome::Quarantined { .. }),
            "1:1:1 tie must hard-freeze as Quarantined, got {outcome:?}"
        );
    }
}

#[tokio::test]
async fn a9_scenario_4_lying_server_equivocation_proof() {
    human_money_core::set_signature_bypass(false);
    let s1 = SyncServerNode::spawn(41, 50_000).await;
    let s2 = SyncServerNode::spawn(42, 50_000).await;
    let retain_q = encode_quarter(2035, 4).unwrap();
    let s3_fake = EquivocatingServer::spawn(43, 143, retain_q);

    let dir = TempDir::new().unwrap();
    let pw = "test-pw";
    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let anchor_nonce = b"a9-s4-equiv";
    let manifest = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Cosigner(0)),
            s3_fake.server_entry(NominatedBy::Cosigner(0)),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: actor_mig_pub(&ACTORS.alice, anchor_nonce),
            cosigner_mig_pubs: vec![[0x77; 32]],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let tickets = vec![
        s1.acquire_ticket(anchor_id, retain_q).await,
        s2.acquire_ticket(anchor_id, retain_q).await,
        s3_fake.genesis_ticket(anchor_id, retain_q),
    ];
    alice
        .register_l2_anchor_template_with_nonce(
            manifest.clone(),
            tickets,
            Some(anchor_nonce),
            Some(pw),
        )
        .unwrap();
    let standards = freetaler_map();
    let alice_did = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let v = alice
        .create_new_voucher(
            standards.values().next().unwrap(),
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_did),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "25.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let local_a = alice
        .with_wallet(|w| w.voucher_store.vouchers.keys().next().unwrap().clone())
        .unwrap();
    let bundle = make_transfer_bundle(&mut alice, &local_a, &bob_did, "25.00", &standards, pw);

    let now_ms = current_unix_timestamp_ms();
    let (ctx, reqs) = bob
        .prepare_checkout_requests(
            "pos-eq",
            &bundle,
            POW_BITS,
            now_ms,
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();
    let client = reqwest::Client::new();
    let target_r = post_slot_receipts(&client, &reqs, ctx.target_slot).await;

    let proof: EquivocationProof = detect_equivocation(&target_r).expect("equivocation detected");
    assert_eq!(proof.verify().unwrap(), s3_fake.lock_pub);

    let trusted = vec![s1.lock_pub, s2.lock_pub, s3_fake.lock_pub];
    let eval = evaluate_bundle_checkout(
        &v,
        &manifest,
        &ctx.target_slot,
        &ctx.target_child_lock,
        &ctx.recipient_nonce,
        &target_r,
        &bob_did,
        &trusted,
        &[],
    );
    assert!(matches!(eval, L2ProcessingOutcome::Quarantined { .. }));

    s3_fake.shutdown();
}

#[allow(clippy::too_many_arguments)]
async fn verify_a9_s5_outage_green_phase(
    alice: &mut AppService,
    bob: &mut AppService,
    bob_did: &str,
    pw: &str,
    s1: &SyncServerNode,
    s2: &SyncServerNode,
    s3: &mut SyncServerNode,
    retain_q: u16,
    now_ms: u64,
    standards: &HashMap<String, String>,
    client: &reqwest::Client,
    trusted: &[LockPubKey],
) {
    let (_v1, local_a1, _m1, _a1) =
        setup_committee_and_voucher(alice, pw, &[s1, s2, s3], 2, retain_q, "20.00", b"a9-s5-a")
            .await;
    let b1 = make_transfer_bundle(alice, &local_a1, bob_did, "20.00", standards, pw);
    s3.stop();

    let (ctx1, reqs1) = bob
        .prepare_checkout_requests("outage-1", &b1, POW_BITS, now_ms, &HashMap::new(), Some(pw))
        .unwrap();
    let target_r1 = post_slot_receipts(client, &reqs1, ctx1.target_slot).await;
    assert_eq!(target_r1.len(), 2);
    let comp1 = bob
        .complete_checkout_purchase(
            "outage-1",
            &b1,
            &target_r1,
            trusted,
            &[s1.lock_pub],
            standards,
            now_ms + 10,
            Some(pw),
        )
        .unwrap();
    assert!(comp1.verdict.can_release_goods_automatically);
    s3.start().await;
}

#[tokio::test]
async fn a9_scenario_5_outage_green_yellow_and_recovery_catchup() {
    human_money_core::set_signature_bypass(false);
    let s1 = SyncServerNode::spawn(51, 50_000).await;
    let mut s2 = SyncServerNode::spawn(52, 50_000).await;
    let mut s3 = SyncServerNode::spawn(53, 50_000).await;

    let dir = TempDir::new().unwrap();
    let pw = "test-pw";
    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let standards = freetaler_map();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let client = reqwest::Client::new();
    let trusted = vec![s1.lock_pub, s2.lock_pub, s3.lock_pub];
    let now_ms = current_unix_timestamp_ms();

    // 5a: 1 of 3 down (S3 stopped) -> S1 + S2 = 2/3 still Green, then restart S3
    verify_a9_s5_outage_green_phase(
        &mut alice, &mut bob, &bob_did, pw, &s1, &s2, &mut s3, retain_q, now_ms, &standards,
        &client, &trusted,
    )
    .await;

    // 5b: 2 of 3 down (S2 + S3 stopped) -> only S1 reachable -> Yellow!
    let (v2, local_a2, m2, _) = setup_committee_and_voucher(
        &mut alice,
        pw,
        &[&s1, &s2, &s3],
        2,
        retain_q,
        "30.00",
        b"a9-s5-b",
    )
    .await;
    alice
        .create_transfer_bundle_with_l2_intents(
            MultiTransferRequest {
                recipient_id: bob_did.clone(),
                sources: vec![SourceTransfer {
                    local_instance_id: local_a2.clone(),
                    amount_to_send: "30.00".into(),
                }],
                notes: None,
                sender_profile_name: None,
                use_privacy_mode: Some(false),
                wot_sync_json: None,
                contact_card_json: None,
            },
            &standards,
            None,
            Some(pw),
            POW_BITS,
        )
        .unwrap();
    let intent_before = alice.pending_l2_send_intent(&local_a2).unwrap();
    let target_slot = intent_before.entries.last().unwrap().slot;
    let target_child = intent_before.entries.last().unwrap().child_lock;

    s2.stop();
    s3.stop();

    let nonce_y = [0x41; 32];
    let reqs_outage = alice
        .build_intent_committee_requests(&local_a2, &nonce_y, &HashMap::new(), true)
        .unwrap();
    let target_r_outage = post_slot_receipts(&client, &reqs_outage, target_slot).await;
    assert_eq!(target_r_outage.len(), 1);
    let eval_y = evaluate_bundle_checkout(
        &v2,
        &m2,
        &target_slot,
        &target_child,
        &nonce_y,
        &target_r_outage,
        &bob_did,
        &trusted,
        &[],
    );
    assert!(matches!(eval_y, L2ProcessingOutcome::Yellow { .. }));
    let write_seq_s1 = target_r_outage[0].write_seq;

    let (term_partial, eq_p) = alice
        .record_intent_server_receipts(
            &local_a2,
            &nonce_y,
            &target_r_outage,
            None,
            POW_BITS,
            now_ms + 50,
            Some(pw),
        )
        .unwrap();
    assert!(term_partial.is_none());
    assert!(eq_p.is_none());

    // 5c: Recover S2 & S3 -> catch-up completes 3/3 (including idempotent S1 replay with unchanged write_seq)
    s2.start().await;
    s3.start().await;
    let nonce_rec = [0x42; 32];
    let reqs_all = alice
        .build_intent_committee_requests(&local_a2, &nonce_rec, &HashMap::new(), false)
        .unwrap();
    let target_r_rec = post_slot_receipts(&client, &reqs_all, target_slot).await;
    assert_eq!(target_r_rec.len(), 3);
    let s1_replay = target_r_rec
        .iter()
        .find(|r| r.lock_pub == s1.lock_pub)
        .unwrap();
    assert_eq!(
        s1_replay.write_seq, write_seq_s1,
        "idempotent replay keeps write_seq"
    );

    let (term_full, eq_f) = alice
        .record_intent_server_receipts(
            &local_a2,
            &nonce_rec,
            &target_r_rec,
            None,
            POW_BITS,
            now_ms + 100,
            Some(pw),
        )
        .unwrap();
    assert!(eq_f.is_none());
    assert!(matches!(
        term_full,
        Some(IntentTerminalResolution::Confirmed { .. })
    ));
    assert!(alice.unresolved_l2_send_intents().unwrap().is_empty());
}

#[tokio::test]
async fn a9_scenario_6_mid_batch_abort_and_byte_identical_retry() {
    human_money_core::set_signature_bypass(false);
    let s1 = SyncServerNode::spawn(61, 50_000).await;
    let s2 = SyncServerNode::spawn(62, 50_000).await;
    let s3 = SyncServerNode::spawn(63, 50_000).await;

    let dir = TempDir::new().unwrap();
    let pw = "test-pw";
    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let (mut charlie, _) = test_utils::setup_service_with_profile(
        &dir.path().join("c"),
        &ACTORS.charlie,
        "Charlie",
        pw,
    );
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let charlie_did = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let standards = freetaler_map();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let client = reqwest::Client::new();

    let (v, local_a, _m, _a) = setup_committee_and_voucher(
        &mut alice,
        pw,
        &[&s1, &s2, &s3],
        2,
        retain_q,
        "50.00",
        b"a9-s6-retry",
    )
    .await;
    let b_ab = make_transfer_bundle(&mut alice, &local_a, &bob_did, "50.00", &standards, pw);
    bob.receive_bundle(&b_ab, &standards, None, Some(pw), false)
        .unwrap();
    let local_b = bob
        .with_wallet(|w| {
            w.voucher_store
                .vouchers
                .iter()
                .find(|(_, v_i)| v_i.voucher.voucher_id == v.voucher_id)
                .map(|(k, _)| k.clone())
                .unwrap()
        })
        .unwrap();
    let b_bc = make_transfer_bundle(&mut bob, &local_b, &charlie_did, "50.00", &standards, pw);

    let now_ms = current_unix_timestamp_ms();
    let (ctx, reqs) = charlie
        .prepare_checkout_requests(
            "pos-abort",
            &b_bc,
            POW_BITS,
            now_ms,
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();
    assert_eq!(reqs[0].1.entries.len(), 3);

    // Abort mid-batch: send ONLY entry 0 to all 3 servers first
    let partial_reqs: Vec<(ServerEntry, SyncLockBatchRequest)> = reqs
        .iter()
        .map(|(srv, r)| {
            let mut p = r.clone();
            p.entries = vec![r.entries[0].clone()];
            (srv.clone(), p)
        })
        .collect();
    let (partial_r, partial_conf) = post_checkout_to_servers(&client, &partial_reqs).await;
    assert!(partial_conf.is_empty());
    assert_eq!(partial_r.len(), 3);
    assert!(partial_r.iter().all(|r| r.write_seq == 1));

    // Retry full byte-identical batch 0..=2 -> entry 0 idempotent (write_seq=1), entries 1 & 2 written (seq 2,3)!
    let mut all_target_receipts = Vec::new();
    for (srv, req) in &reqs {
        let resp: SyncLockBatchResponse = client
            .post(format!("{}?lock", srv.write_url))
            .json(req)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(resp.status, "ok");
        assert!(resp.conflict.is_none());
        assert_eq!(resp.receipts.len(), 3);
        assert_eq!(resp.receipts[0].write_seq, 1, "entry 0 keeps write_seq=1");
        assert_eq!(resp.receipts[1].write_seq, 2);
        assert_eq!(resp.receipts[2].write_seq, 3);
        assert_eq!(resp.receipts[2].slot, ctx.target_slot);
        all_target_receipts.push(resp.receipts[2].clone());
    }

    let trusted = vec![s1.lock_pub, s2.lock_pub, s3.lock_pub];
    let comp = charlie
        .complete_checkout_purchase(
            "pos-abort",
            &b_bc,
            &all_target_receipts,
            &trusted,
            &[],
            &standards,
            now_ms + 30,
            Some(pw),
        )
        .unwrap();
    assert!(comp.verdict.can_release_goods_automatically);
}

#[tokio::test]
async fn a9_scenario_7_simulated_hoster_rollback_triggers_self_freeze() {
    human_money_core::set_signature_bypass(false);
    let mut s1 = SyncServerNode::spawn(71, 50_000).await;
    let retain_q = encode_quarter(2035, 4).unwrap();
    let admin_mig_sk = SigningKey::from_bytes(&[72u8; 32]);
    let admin_mig_pub = admin_mig_sk.verifying_key().to_bytes();

    let manifest = AnchorManifest {
        revision: 1,
        threshold: 1,
        servers: vec![s1.server_entry(NominatedBy::Creator)],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: admin_mig_pub,
            cosigner_mig_pubs: vec![],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let bucket = derive_bucket(&anchor_id, &s1.lock_pub);
    let ticket = s1.acquire_ticket(anchor_id, retain_q).await;

    let make_root_entry = |seed: u8| -> LockEntry {
        let ds_tag = [seed; 32];
        let slot = derive_slot(&anchor_id, &ds_tag);
        let child_lock = [seed.wrapping_add(10); 32];
        let g_sk = SigningKey::from_bytes(&[seed.wrapping_add(20); 32]);
        let g_pub = g_sk.verifying_key().to_bytes();
        let recv_hash = [seed.wrapping_add(30); 32];
        let mut causal = humoco_proto::CausalOutputProof {
            anchor_id,
            slot,
            parent_slot: [0u8; 32],
            output_branch: 0,
            depth: 0,
            child_lock,
            sender_pubkey: g_pub,
            receiver_pubkey_hash: recv_hash,
            change_pubkey_hash: None,
            causal_sig: [0u8; 64],
        };
        causal.causal_sig = g_sk.sign(&causal.digest().unwrap()).to_bytes();
        let root_mig_digest = humoco_proto::compute_root_mig_auth_digest(&anchor_id, &slot, &g_pub);
        let root_mig_sig = admin_mig_sk.sign(&root_mig_digest).to_bytes();
        let pow_nonce =
            humoco_proto::solve_lock_pow(&slot, &child_lock, 0, POW_BITS, 0, 500_000).unwrap();
        LockEntry {
            slot,
            parent_slot: [0u8; 32],
            output_branch: 0,
            depth: 0,
            child_lock,
            sender_pubkey: g_pub,
            receiver_pubkey_hash: recv_hash,
            change_pubkey_hash: None,
            causal_sig: causal.causal_sig,
            root_mig_sig: Some(root_mig_sig),
            encrypted_payload: [0x55; humoco_proto::HOP_ENCRYPTED_PAYLOAD_LEN],
            pow_nonce,
        }
    };

    // Write seq = 1
    let e1 = make_root_entry(1);
    let (c1, _, r1) = s1
        .post_lock(&SyncLockBatchRequest {
            anchor_id,
            bucket,
            recipient_nonce: [0x11; 32],
            entries: vec![e1.to_wire_hex().unwrap()],
            manifest: Some(manifest.clone()),
            genesis_ticket: Some(ticket.clone()),
            known_head_receipt: None,
            quorum_certificates: Vec::new(),
        })
        .await;
    assert_eq!(c1, 200);
    assert_eq!(r1.unwrap().receipts[0].write_seq, 1);

    // Cleanly stop S1 and take a disk snapshot at write_seq = 1
    s1.stop();
    let snap_db = s1.dir_path.join("sync.redb.snap1");
    std::fs::copy(&s1.db_path, &snap_db).expect("snapshot sync.redb");
    s1.start().await;

    // Write seq = 2
    let e2 = make_root_entry(2);
    let (c2, _, r2) = s1
        .post_lock(&SyncLockBatchRequest {
            anchor_id,
            bucket,
            recipient_nonce: [0x22; 32],
            entries: vec![e2.to_wire_hex().unwrap()],
            manifest: None,
            genesis_ticket: None,
            known_head_receipt: None,
            quorum_certificates: Vec::new(),
        })
        .await;
    assert_eq!(c2, 200);
    let head_receipt_seq2 = r2.unwrap().receipts.into_iter().next().unwrap();
    assert_eq!(head_receipt_seq2.write_seq, 2);
    assert!(head_receipt_seq2.verify_signature());

    // Simulate hoster rollback back to write_seq = 1!
    s1.stop();
    std::fs::copy(&snap_db, &s1.db_path).expect("restore rolled-back sync.redb");
    s1.start().await;

    // Client presents signed known_head_receipt (seq=2) against rolled-back DB (seq=1) -> 409 Self-Freeze!
    let e3 = make_root_entry(3);
    let (c3, body3, _) = s1
        .post_lock(&SyncLockBatchRequest {
            anchor_id,
            bucket,
            recipient_nonce: [0x33; 32],
            entries: vec![e3.to_wire_hex().unwrap()],
            manifest: None,
            genesis_ticket: None,
            known_head_receipt: Some(head_receipt_seq2),
            quorum_certificates: Vec::new(),
        })
        .await;
    assert_eq!(c3, 409, "rollback must return HTTP 409: {body3}");
    assert!(
        body3.contains("bucket_self_frozen"),
        "expected bucket_self_frozen error, got {body3}"
    );

    // Subsequent write in the frozen bucket remains rejected with 409
    let (c4, body4, _) = s1
        .post_lock(&SyncLockBatchRequest {
            anchor_id,
            bucket,
            recipient_nonce: [0x34; 32],
            entries: vec![e3.to_wire_hex().unwrap()],
            manifest: None,
            genesis_ticket: None,
            known_head_receipt: None,
            quorum_certificates: Vec::new(),
        })
        .await;
    assert_eq!(c4, 409);
    assert!(body4.contains("bucket_self_frozen"));
}

#[tokio::test]
async fn a9_scenario_8_retention_short_manifest_gc_and_account_immunity() {
    human_money_core::set_signature_bypass(false);
    let mut s1 = SyncServerNode::spawn(81, 50_000).await;
    let s_quota = SyncServerNode::spawn(82, 2).await;

    let dir = TempDir::new().unwrap();
    let pw = "test-pw";
    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let standards = freetaler_map();

    // 8a: Manipulated manifest with retain_until_quarter before init.deletable_at -> Red / rejected!
    let short_q = encode_quarter(2020, 1).unwrap();
    let (_v_short, local_short, _, _) =
        setup_committee_and_voucher(&mut alice, pw, &[&s1], 1, short_q, "10.00", b"a9-s8-short")
            .await;
    let b_short = make_transfer_bundle(&mut alice, &local_short, &bob_did, "10.00", &standards, pw);
    let now_ms = current_unix_timestamp_ms();
    let short_err = bob
        .begin_checkout_purchase("pos-short", &b_short, now_ms, Some(pw))
        .unwrap_err();
    assert!(
        matches!(
            short_err,
            VoucherCoreError::Validation(ValidationError::SecurityViolation(ref msg))
                if msg == "manifest retain_until_quarter does not cover init.deletable_at"
        ),
        "Expected exact short-retention SecurityViolation, got: {short_err:?}"
    );

    // 8b: Simulated clock GC at purge_at - 1 vs purge_at using real `lock-gc` CLI on stopped S1
    let valid_q = encode_quarter(2031, 2).unwrap();
    let (_v_ok, local_ok, _m_ok, anchor_ok) =
        setup_committee_and_voucher(&mut alice, pw, &[&s1], 1, valid_q, "20.00", b"a9-s8-gc").await;
    let b_ok = make_transfer_bundle(&mut alice, &local_ok, &bob_did, "20.00", &standards, pw);
    let (_ctx_ok, reqs_ok) = bob
        .prepare_checkout_requests("pos-gc", &b_ok, POW_BITS, now_ms, &HashMap::new(), Some(pw))
        .unwrap();
    let client = reqwest::Client::new();
    let (code_gc_w, body_gc_w, _) = s1.post_lock(&reqs_ok[0].1).await;
    assert_eq!(code_gc_w, 200, "lock write failed: {body_gc_w}");

    let entry0 = LockEntry::from_wire_hex(&reqs_ok[0].1.entries[0]).unwrap();
    let s1_static_url = lock_static_url(&s1, valid_q, &anchor_ok, &entry0.slot);
    assert_eq!(http_get_status(&client, &s1_static_url).await, 200);

    let purge_at = bucket_purge_after_secs(valid_q).unwrap();
    s1.stop();
    let (gc_code_before, gc_out_before) = s1.run_lock_gc_cli(purge_at - 1);
    assert_eq!(
        gc_code_before, 0,
        "lock-gc before expiry failed: {gc_out_before}"
    );
    assert!(
        gc_out_before.contains("purged_buckets=0"),
        "{gc_out_before}"
    );
    s1.start().await;
    assert_eq!(
        http_get_status(&client, &s1_static_url).await,
        200,
        "static lock must survive at purge_at - 1"
    );

    s1.stop();
    let (gc_code_after, gc_out_after) = s1.run_lock_gc_cli(purge_at);
    assert_eq!(gc_code_after, 0, "lock-gc at expiry failed: {gc_out_after}");
    assert!(gc_out_after.contains("purged_buckets=1"), "{gc_out_after}");
    s1.start().await;
    assert_eq!(
        http_get_status(&client, &s1_static_url).await,
        404,
        "static lock must be purged at purge_at"
    );

    // 8c: Account deletion (DELETE ?account) & max_inodes limit immunity on S_quota (max_inodes = 2)
    let (_vq, local_aq, _mq, anchor_q) = setup_committee_and_voucher(
        &mut alice,
        pw,
        &[&s_quota],
        1,
        valid_q,
        "15.00",
        b"a9-s8-quota",
    )
    .await;
    let b_q = make_transfer_bundle(&mut alice, &local_aq, &bob_did, "15.00", &standards, pw);
    let (_ctx_q, reqs_q) = bob
        .prepare_checkout_requests(
            "pos-q",
            &b_q,
            POW_BITS,
            now_ms + 10,
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();
    assert_eq!(
        reqs_q[0].1.entries.len(),
        2,
        "0..=1 fills exact max_inodes=2"
    );
    let (code_qw, _, _) = s_quota.post_lock(&reqs_q[0].1).await;
    assert_eq!(code_qw, 200);

    let q_entry0 = LockEntry::from_wire_hex(&reqs_q[0].1.entries[0]).unwrap();
    let q_static_url = lock_static_url(&s_quota, valid_q, &anchor_q, &q_entry0.slot);
    assert_eq!(http_get_status(&client, &q_static_url).await, 200);

    // Exceeding max_inodes blocks NEW genesis tickets with HTTP 507
    let overflow_resp = s_quota.fetch_pow_ticket([0xF5; 32], valid_q).await;
    assert_eq!(overflow_resp.status().as_u16(), 507);

    // Register a public sync account on S_quota and DELETE ?account -> lock remains 200 intact!
    register_and_delete_open_account(&client, &s_quota, 83).await;
    let after_del_get = client.get(&q_static_url).send().await.unwrap();
    assert_eq!(after_del_get.status().as_u16(), 200);
    assert_eq!(
        after_del_get.bytes().await.unwrap().len(),
        human_money_core::humoco_proto::causal::LOCK_ENTRY_WIRE_LEN
    );
}

#[tokio::test]
async fn a9_server_url_relocation_preserves_anchor_id_and_receipt_verification() {
    use human_money_core::humoco_proto::{
        AnchorAuthority, AnchorManifest, NominatedBy, derive_bucket, derive_slot, encode_quarter,
    };

    let admin_sk = SigningKey::from_bytes(&[31u8; 32]);
    let lock_sk = SigningKey::from_bytes(&[32u8; 32]);
    let creator_mig_sk = SigningKey::from_bytes(&[33u8; 32]);
    let q = encode_quarter(2031, 4).unwrap();

    let m_old = AnchorManifest {
        revision: 1,
        threshold: 1,
        servers: vec![human_money_core::test_utils::signed_server_entry(
            "https://old-host.example/sync.php",
            "https://old-host.example/d-0001",
            &admin_sk,
            lock_sk.verifying_key().to_bytes(),
            NominatedBy::Creator,
        )],
        successors: Vec::new(),
        authority: AnchorAuthority {
            creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
            cosigner_mig_pubs: Vec::new(),
        },
        migration_chain: Vec::new(),
        issued_at_ms: 1_794_916_800_000,
        retain_until_quarter: q,
    };

    let mut m_relocated = m_old.clone();
    m_relocated.servers = vec![human_money_core::test_utils::signed_server_entry(
        "https://new-host.example/sync.php",
        "https://new-host.example/d-0001",
        &admin_sk,
        lock_sk.verifying_key().to_bytes(),
        NominatedBy::Creator,
    )];

    let id_old = m_old.rev1_anchor_id().unwrap();
    let id_relocated = m_relocated.rev1_anchor_id().unwrap();
    assert_eq!(
        id_old, id_relocated,
        "server domain relocation must preserve anchor_id"
    );

    let lock_pub = lock_sk.verifying_key().to_bytes();
    assert_eq!(
        derive_bucket(&id_old, &lock_pub),
        derive_bucket(&id_relocated, &lock_pub)
    );
    assert_eq!(
        derive_slot(&id_old, &[0x44; 32]),
        derive_slot(&id_relocated, &[0x44; 32])
    );
}
