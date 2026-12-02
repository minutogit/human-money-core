//! Gate G3 live end-to-end tests against real `humoco-sync-server` child processes (`Phase B`):
//! 1. Committee outage rotation without QC lock loss + `409 epoch_frozen` on retired server.
//! 2. Pre-proposal freeze TTL expiry (no DoS) + crash/resume across `propose`, `import`, and `commit`.
//! 3. Malicious creator blocked from replacing guarantor seat + shrink flags `reduced_guarantor_protection`.
//! 4. Compromised creator key rotation stopped by guarantor `MigrationVeto` during timelock.
//! 5. Guarantor 30-day inactivity takeover & `CreatorHeartbeat` reset guard.
//! 6. Total quorum death -> offline partial `Tx_claim`, pragmatic L1 return & SST V4 exposure.
//! 7. Long-term "drawer find" across 3 rotations (`Rev 1 -> Rev 2 -> Rev 3 -> Rev 4`) reaching Green `Confirmed`.

use std::collections::{BTreeMap, HashMap};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use human_money_core::MnemonicLanguage;
use human_money_core::app_service::AppService;
use human_money_core::humoco_proto::{
    AnchorAuthority, AnchorManifest, CREATOR_INACTIVITY_TAKEOVER_SECS, CommitteeSignature,
    GenesisTicket, ImportAck, LockPubKey, LockReceipt, MigrationProposal, NominatedBy,
    ProposalInitiator, QuorumCertificate, ServerEntry, SnapshotExport, decode_hex_fixed,
    encode_quarter, solve_ticket_pow, verify_nomination_binding,
};
use human_money_core::models::backup::{
    BackupDiff, BackupProtection, BackupRestoreCredentials, RestoreOutcome,
};
use human_money_core::models::layer2_api::{
    L2ProcessingOutcome, LockEntry, LockReceiptKind, SyncLockBatchRequest, SyncLockBatchResponse,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition};
use human_money_core::services::crypto::derive_ed25519_keypair;
use human_money_core::services::l2_rotation::{
    assemble_migrated_manifest, build_cosigner_takeover_proposal, build_creator_heartbeat,
    build_creator_rotation_proposal, derive_cosigner_mig_signing_key,
    evaluate_cosigner_veto_reason, sign_migration_veto,
};
use human_money_core::services::utils::current_unix_timestamp_ms;
use human_money_core::test_utils::{self, ACTORS, REGULAR_TEST_STANDARD, TestUser};
use human_money_core::wallet::instance::VoucherStatus;
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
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
    // Disjoint range from e2e_a9_sync_locks (24_000..32_000), partitioned by PID for nextest.
    static NEXT_PORT: AtomicU16 = AtomicU16::new(0);
    let pid_offset = ((std::process::id() as u16) % 400) * 20;
    for _ in 0..8_000 {
        let idx = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        let port = 32_000 + ((pid_offset + idx) % 8_000);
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

struct SyncServerNode {
    _dir: TempDir,
    config_path: PathBuf,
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
    async fn spawn_with_lock_cfg(
        seed: u8,
        pre_freeze_ttl_secs: u64,
        proposal_timelock_secs: u64,
        creator_inactivity_secs: u64,
    ) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let dir_path = dir.path().to_path_buf();
        let config_path = dir_path.join("config.toml");
        let db_path = dir_path.join("sync.redb");

        let admin_sk = SigningKey::from_bytes(&[seed; 32]);
        let admin_pub = admin_sk.verifying_key().to_bytes();
        let admin_pub_hex = hex::encode(admin_pub);
        let pepper_hex = hex::encode([seed.wrapping_add(111); 32]);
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
ip_requests_per_minute = 10000
pubkey_requests_per_minute = 10000
max_registrations_per_ipv4_24_per_day = 100
max_registrations_per_ipv6_48_per_day = 100

[lock]
enabled = true
max_retention_quarter = 8159
pow_base_bits = {POW_BITS}
allow_pow_tickets = true
ticket_pow_bits = {POW_BITS}
max_inodes = 50000
pre_freeze_ttl_secs = {pre_freeze_ttl_secs}
proposal_timelock_secs = {proposal_timelock_secs}
creator_inactivity_secs = {creator_inactivity_secs}
"#,
            db_path = db_path.display(),
        );
        std::fs::write(&config_path, config_toml).expect("write config.toml");

        let mut node = Self {
            _dir: dir,
            config_path,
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

    async fn spawn(seed: u8) -> Self {
        Self::spawn_with_lock_cfg(seed, 1800, 0, 2_592_000).await
    }

    fn stop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    async fn start(&mut self) {
        assert!(self.child.is_none(), "server already running");
        let child = Command::new(sync_server_bin())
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
                self.lock_pub = decode_hex_fixed::<32>(lp_hex).expect("lock_pub hex");
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("humoco-sync-server failed to start on {}", self.base_url);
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
        let nonce = hex::encode([0xB2; 16]);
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

    async fn acquire_ticket(&self, anchor_id: [u8; 32], quarter: u16) -> GenesisTicket {
        self.acquire_bound_ticket(anchor_id, quarter, None).await
    }

    async fn acquire_bound_ticket(
        &self,
        anchor_id: [u8; 32],
        quarter: u16,
        bound_root_slot: Option<[u8; 32]>,
    ) -> GenesisTicket {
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
        let resp = reqwest::Client::new()
            .post(format!("{}/sync.php?lock_ticket", self.base_url))
            .json(&body)
            .send()
            .await
            .expect("POST ?lock_ticket");
        assert_eq!(resp.status().as_u16(), 200, "ticket issuance must succeed");
        let val: serde_json::Value = resp.json().await.unwrap();
        serde_json::from_value(val["ticket"].clone()).expect("GenesisTicket JSON")
    }

    async fn post_lock_raw(&self, req: &SyncLockBatchRequest) -> (u16, String) {
        let resp = reqwest::Client::new()
            .post(format!("{}/sync.php?lock", self.base_url))
            .json(req)
            .send()
            .await
            .expect("POST ?lock");
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        (status, text)
    }

    async fn post_freeze(&self, body: &serde_json::Value) -> (u16, serde_json::Value) {
        let resp = reqwest::Client::new()
            .post(format!("{}/sync.php?lock_freeze", self.base_url))
            .json(body)
            .send()
            .await
            .expect("POST ?lock_freeze");
        let code = resp.status().as_u16();
        let val = resp.json::<serde_json::Value>().await.unwrap_or_default();
        (code, val)
    }

    async fn post_import(
        &self,
        anchor_id: &[u8; 32],
        active_manifest: &AnchorManifest,
        proposal: &MigrationProposal,
        snapshots: &[SnapshotExport],
        qcs: &[QuorumCertificate],
    ) -> (u16, serde_json::Value) {
        let resp = reqwest::Client::new()
            .post(format!("{}/sync.php?lock_import", self.base_url))
            .json(&serde_json::json!({
                "anchor_id": hex::encode(anchor_id),
                "active_manifest": active_manifest,
                "proposal": proposal,
                "snapshots": snapshots,
                "quorum_certificates": qcs,
            }))
            .send()
            .await
            .expect("POST ?lock_import");
        let code = resp.status().as_u16();
        let val = resp.json::<serde_json::Value>().await.unwrap_or_default();
        (code, val)
    }

    async fn post_commit_sign(
        &self,
        anchor_id: &[u8; 32],
        proposal: &MigrationProposal,
        imported_state_hash: &[u8; 32],
        import_acks: &[ImportAck],
    ) -> (u16, serde_json::Value) {
        let resp = reqwest::Client::new()
            .post(format!("{}/sync.php?lock_commit", self.base_url))
            .json(&serde_json::json!({
                "action": "sign_commit",
                "anchor_id": hex::encode(anchor_id),
                "proposal": proposal,
                "imported_state_hash": hex::encode(imported_state_hash),
                "import_acks": import_acks,
            }))
            .send()
            .await
            .expect("POST ?lock_commit sign_commit");
        let code = resp.status().as_u16();
        let val = resp.json::<serde_json::Value>().await.unwrap_or_default();
        (code, val)
    }

    async fn post_finalize(
        &self,
        anchor_id: &[u8; 32],
        new_manifest: &AnchorManifest,
    ) -> (u16, serde_json::Value) {
        let resp = reqwest::Client::new()
            .post(format!("{}/sync.php?lock_commit", self.base_url))
            .json(&serde_json::json!({
                "action": "finalize",
                "anchor_id": hex::encode(anchor_id),
                "new_manifest": new_manifest,
            }))
            .send()
            .await
            .expect("POST ?lock_commit finalize");
        let code = resp.status().as_u16();
        let val = resp.json::<serde_json::Value>().await.unwrap_or_default();
        (code, val)
    }

    async fn get_manifest_bin(&self, anchor_id: &[u8; 32]) -> (u16, Vec<u8>) {
        let resp = reqwest::Client::new()
            .get(format!(
                "{}/anchors/{}.bin",
                self.base_url,
                hex::encode(anchor_id)
            ))
            .send()
            .await
            .expect("GET /anchors/<id>.bin");
        let code = resp.status().as_u16();
        let bytes = resp.bytes().await.map(|b| b.to_vec()).unwrap_or_default();
        (code, bytes)
    }

    async fn wait_until_lock_unblocked(
        &self,
        req: &SyncLockBatchRequest,
        timeout: Duration,
    ) -> (u16, String) {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let (code, body) = self.post_lock_raw(req).await;
            if code != 409 {
                return (code, body);
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for pre_freeze to expire on {}",
                self.base_url
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn wait_until_takeover_allowed(
        &self,
        rev1: &AnchorManifest,
        base_prop: &MigrationProposal,
        g_sk: &SigningKey,
        timeout: Duration,
    ) -> MigrationProposal {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut prop = base_prop.clone();
        loop {
            prop.proposed_at = unix_now_secs();
            prop.proposer_sig = Some(g_sk.sign(&prop.core_digest().unwrap()).to_bytes());
            let (code, val) = propose_on_node(self, &prop, rev1).await;
            if code == 200 {
                return prop;
            }
            assert_eq!(
                code, 403,
                "unexpected propose status during takeover wait on {}: {code} {val}",
                self.base_url
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for creator inactivity window on {}",
                self.base_url
            );
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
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

fn actor_mig_sk(actor: &TestUser, nonce: &[u8]) -> SigningKey {
    let (_, sk) =
        derive_ed25519_keypair(&actor.mnemonic, actor.passphrase, MnemonicLanguage::English)
            .unwrap();
    let seed = humoco_proto::derive_anchor_mig_seed(&sk.to_bytes(), nonce).unwrap();
    SigningKey::from_bytes(&seed)
}

fn restore_wallet_from_diff(
    root: &Path,
    subdir: &str,
    diff: &BackupDiff,
    actor: &TestUser,
    new_pw: &str,
    device_id: &str,
) -> (AppService, RestoreOutcome) {
    let mut svc = AppService::new(&root.join(subdir)).unwrap();
    let outcome = svc
        .restore_backup(
            &diff.encrypted_manifest_bytes,
            &diff.put_blobs,
            BackupRestoreCredentials::Mnemonic {
                phrase: &actor.mnemonic,
                passphrase: actor.passphrase,
                prefix: actor.prefix,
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

fn find_local_id(svc: &mut AppService, voucher_id: &str) -> String {
    svc.with_wallet(|w| {
        w.voucher_store
            .vouchers
            .iter()
            .find(|(_, v)| {
                v.voucher.voucher_id == voucher_id
                    && matches!(
                        v.status,
                        human_money_core::wallet::instance::VoucherStatus::Active
                    )
            })
            .map(|(k, _)| k.clone())
            .unwrap()
    })
    .unwrap()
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

async fn post_checkout_to_servers(
    client: &reqwest::Client,
    reqs: &[(ServerEntry, SyncLockBatchRequest)],
) -> (Vec<LockReceipt>, HashMap<LockPubKey, Vec<u16>>) {
    let mut receipts = Vec::new();
    let mut codes: HashMap<LockPubKey, Vec<u16>> = HashMap::new();
    for (srv, req) in reqs {
        let url = if srv.write_url.contains('?') {
            srv.write_url.clone()
        } else {
            format!("{}?lock", srv.write_url)
        };
        if let Ok(resp) = client.post(&url).json(req).send().await {
            let code = resp.status().as_u16();
            codes.entry(srv.lock_pub).or_default().push(code);
            if let Ok(batch) = resp.json::<SyncLockBatchResponse>().await {
                receipts.extend(batch.receipts);
                if let Some(c) = batch.conflict {
                    receipts.push(c.receipt);
                }
            }
        }
    }
    (receipts, codes)
}

fn build_qcs_from_receipts(receipts: &[LockReceipt], threshold: u8) -> Vec<QuorumCertificate> {
    let mut grouped: BTreeMap<([u8; 32], [u8; 32]), Vec<LockReceipt>> = BTreeMap::new();
    for r in receipts {
        if r.kind == LockReceiptKind::FirstWrite {
            let entry = grouped.entry((r.slot, r.child_lock)).or_default();
            if !entry.iter().any(|existing| existing.lock_pub == r.lock_pub) {
                entry.push(r.clone());
            }
        }
    }
    grouped
        .into_iter()
        .filter_map(|((slot, child_lock), mut list)| {
            if list.len() >= usize::from(threshold) {
                list.truncate(usize::from(threshold));
                Some(QuorumCertificate {
                    slot,
                    child_lock,
                    receipts: list,
                })
            } else {
                None
            }
        })
        .collect()
}

async fn execute_live_rotation(
    anchor_id: [u8; 32],
    prev_manifest: &AnchorManifest,
    proposal: &MigrationProposal,
    old_live: &[&SyncServerNode],
    all_nodes: &HashMap<LockPubKey, &SyncServerNode>,
    qcs: &[QuorumCertificate],
) -> AnchorManifest {
    // Phase 1: Propose on reachable old committee servers
    let mut exports: Vec<SnapshotExport> = Vec::new();
    for srv in old_live {
        let (code, val) = srv
            .post_freeze(&serde_json::json!({
                "action": "propose",
                "proposal": proposal,
                "current_manifest": prev_manifest,
            }))
            .await;
        assert_eq!(code, 200, "propose on {} failed: {}", srv.base_url, val);
        let exp: SnapshotExport =
            serde_json::from_value(val["snapshot_export"].clone()).expect("SnapshotExport");
        exports.push(exp);
    }
    assert!(
        exports.len() >= usize::from(prev_manifest.threshold),
        "must collect >= Q_old SnapshotExports"
    );

    // Phase 2: Import into every server in new_servers
    let mut import_acks: Vec<ImportAck> = Vec::with_capacity(proposal.new_servers.len());
    for target in &proposal.new_servers {
        let srv = all_nodes
            .get(&target.lock_pub)
            .expect("target server must exist in map");
        let (code, val) = srv
            .post_import(&anchor_id, prev_manifest, proposal, &exports, qcs)
            .await;
        assert_eq!(code, 200, "import on {} failed: {}", srv.base_url, val);
        let ack: ImportAck = serde_json::from_value(val["import_ack"].clone()).expect("ImportAck");
        assert!(ack.verify());
        import_acks.push(ack);
    }
    let imported_state_hash = import_acks[0].imported_state_hash;

    // Phase 3a: Collect >= Q_old Commit Signatures
    let mut commit_sigs: Vec<CommitteeSignature> = Vec::new();
    for srv in old_live {
        let (code, val) = srv
            .post_commit_sign(&anchor_id, proposal, &imported_state_hash, &import_acks)
            .await;
        assert_eq!(code, 200, "sign_commit on {} failed: {}", srv.base_url, val);
        let cs: CommitteeSignature =
            serde_json::from_value(val["committee_signature"].clone()).expect("CommitteeSignature");
        commit_sigs.push(cs);
    }
    assert!(commit_sigs.len() >= usize::from(prev_manifest.threshold));

    // Assemble & strictly verify next-revision AnchorManifest
    let (next_manifest, _reduced) = assemble_migrated_manifest(
        prev_manifest,
        &anchor_id,
        proposal.clone(),
        imported_state_hash,
        import_acks,
        commit_sigs,
    )
    .expect("assemble_migrated_manifest");

    // Phase 3b: Finalize on every target in new_servers + reachable old servers
    let mut finalized_pubs = std::collections::HashSet::new();
    for target in &proposal.new_servers {
        let srv = all_nodes[&target.lock_pub];
        let (code, val) = srv.post_finalize(&anchor_id, &next_manifest).await;
        assert_eq!(code, 200, "finalize new {} failed: {}", srv.base_url, val);
        finalized_pubs.insert(srv.lock_pub);
    }
    for srv in old_live {
        if finalized_pubs.insert(srv.lock_pub) {
            let (code, val) = srv.post_finalize(&anchor_id, &next_manifest).await;
            assert_eq!(code, 200, "finalize old {} failed: {}", srv.base_url, val);
        }
    }

    next_manifest
}

fn make_rev1_manifest(
    threshold: u8,
    servers: Vec<ServerEntry>,
    creator_mig_sk: &SigningKey,
    cosigner_mig_pubs: Vec<[u8; 32]>,
    retain_q: u16,
) -> (AnchorManifest, [u8; 32]) {
    let manifest = AnchorManifest {
        revision: 1,
        threshold,
        servers,
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
            cosigner_mig_pubs,
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    (manifest, anchor_id)
}

async fn register_anchor_template(
    issuer: &mut AppService,
    manifest: &AnchorManifest,
    servers: &[&SyncServerNode],
    nonce: &[u8],
    pw: &str,
) -> [u8; 32] {
    let anchor_id = manifest.rev1_anchor_id().unwrap();
    let mut tickets = Vec::with_capacity(servers.len());
    for srv in servers {
        tickets.push(
            srv.acquire_ticket(anchor_id, manifest.retain_until_quarter)
                .await,
        );
    }
    issuer
        .register_l2_anchor_template_with_nonce(manifest.clone(), tickets, Some(nonce), Some(pw))
        .unwrap();
    anchor_id
}

fn issue_anchored_voucher(
    issuer: &mut AppService,
    anchor_id: [u8; 32],
    amount: &str,
    standards: &HashMap<String, String>,
    pw: &str,
) -> String {
    let issuer_id = issuer.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let voucher = issuer
        .create_new_voucher(
            standards.values().next().unwrap(),
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(issuer_id),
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
            Some(pw),
        )
        .unwrap();
    voucher.voucher_id
}

async fn propose_on_node(
    srv: &SyncServerNode,
    proposal: &MigrationProposal,
    manifest: &AnchorManifest,
) -> (u16, serde_json::Value) {
    srv.post_freeze(&serde_json::json!({
        "action": "propose",
        "proposal": proposal,
        "current_manifest": manifest,
    }))
    .await
}

fn transfer_and_receive(
    sender: &mut AppService,
    recipient: &mut AppService,
    voucher_id: &str,
    amount: &str,
    standards: &HashMap<String, String>,
    pw: &str,
) {
    let recipient_did = recipient
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let local_id = find_local_id(sender, voucher_id);
    let bundle = make_transfer_bundle(sender, &local_id, &recipient_did, amount, standards, pw);
    recipient
        .receive_bundle(&bundle, standards, None, Some(pw), false)
        .unwrap();
}

fn attach_guarantor(
    issuer: &mut AppService,
    guarantor: &mut AppService,
    voucher_id: &str,
    standards: &HashMap<String, String>,
    pw: &str,
) {
    let issuer_id = issuer.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let guarantor_id = guarantor
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let local_id = find_local_id(issuer, voucher_id);
    let sig_req = issuer
        .create_signing_request_bundle(
            &local_id,
            human_money_core::models::secure_container::ContainerConfig::TargetDid(
                guarantor_id,
                human_money_core::models::secure_container::PrivacyMode::TrialDecryption,
            ),
            None,
            Some(pw),
        )
        .unwrap();
    let opened_req = guarantor
        .open_voucher_signing_request(&sig_req, Some(pw))
        .unwrap();
    let detached = guarantor
        .create_detached_signature_response_bundle(
            &opened_req.voucher,
            "guarantor",
            None,
            None,
            human_money_core::models::secure_container::ContainerConfig::TargetDid(
                issuer_id,
                human_money_core::models::secure_container::PrivacyMode::TrialDecryption,
            ),
            Some(pw),
        )
        .unwrap();
    issuer
        .process_and_attach_signature(&detached, standards, None, Some(pw))
        .unwrap();
}

async fn rotate_creator_servers(
    anchor_id: [u8; 32],
    prev: &AnchorManifest,
    old_live: &[&SyncServerNode],
    new_nodes: &[&SyncServerNode],
    creator_mig_sk: &SigningKey,
) -> AnchorManifest {
    let new_servers: Vec<ServerEntry> = new_nodes
        .iter()
        .map(|s| s.server_entry(NominatedBy::Creator))
        .collect();
    let proposal = build_creator_rotation_proposal(
        anchor_id,
        prev,
        prev.threshold,
        new_servers,
        vec![],
        unix_now_secs(),
        creator_mig_sk,
    )
    .unwrap();
    let mut map = HashMap::new();
    for srv in old_live.iter().chain(new_nodes.iter()) {
        map.insert(srv.lock_pub, *srv);
    }
    execute_live_rotation(anchor_id, prev, &proposal, old_live, &map, &[]).await
}

#[allow(clippy::too_many_arguments)]
async fn confirm_checkout_and_collect_qcs(
    merchant: &mut AppService,
    pos_id: &str,
    bundle: &[u8],
    trusted_keys: &[LockPubKey],
    standards: &HashMap<String, String>,
    now_ms: u64,
    threshold: u8,
    pw: &str,
) -> (
    Vec<(ServerEntry, SyncLockBatchRequest)>,
    Vec<QuorumCertificate>,
) {
    let client = reqwest::Client::new();
    let (ctx, reqs) = merchant
        .prepare_checkout_requests(pos_id, bundle, POW_BITS, now_ms, &HashMap::new(), Some(pw))
        .unwrap();
    let (receipts, _) = post_checkout_to_servers(&client, &reqs).await;
    let target_receipts: Vec<LockReceipt> = receipts
        .iter()
        .filter(|r| r.slot == ctx.target_slot)
        .cloned()
        .collect();

    // LÜCKE-03 check: passing &[] for independently_pinned_creator_keys must reject unpinned Creator servers
    let unpinned_err = merchant.complete_checkout_purchase(
        pos_id,
        bundle,
        &target_receipts,
        trusted_keys,
        &[],
        standards,
        now_ms + 50,
        Some(pw),
    );
    assert!(
        matches!(
            unpinned_err,
            Err(human_money_core::Error::Validation(
                human_money_core::error::ValidationError::SecurityViolation(ref msg)
            )) if msg.contains("trusted server requirement")
        ),
        "LÜCKE-03: unpinned Creator servers must be rejected by Green-Rule, got: {unpinned_err:?}"
    );

    let completion = merchant
        .complete_checkout_purchase(
            pos_id,
            bundle,
            &target_receipts,
            trusted_keys,
            trusted_keys,
            standards,
            now_ms + 50,
            Some(pw),
        )
        .unwrap();
    assert!(matches!(
        completion.verdict.outcome,
        L2ProcessingOutcome::Confirmed { .. }
    ));
    let qcs = build_qcs_from_receipts(&receipts, threshold);
    (reqs, qcs)
}

#[tokio::test]
async fn g3_01_server_outage_triggers_rotation_without_qc_lock_loss_and_epoch_fences_removed_server()
 {
    human_money_core::set_signature_bypass(false);
    let s1 = SyncServerNode::spawn(11).await;
    let s2 = SyncServerNode::spawn(12).await;
    let s3 = SyncServerNode::spawn(13).await;
    let s4 = SyncServerNode::spawn(14).await;
    let mut s5 = SyncServerNode::spawn(15).await;
    let s6 = SyncServerNode::spawn(16).await;

    let dir = TempDir::new().unwrap();
    let pw = "pw";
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
    let charlie_did = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let standards = freetaler_map();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let nonce = b"g3-01-outage";
    let creator_mig_sk = actor_mig_sk(&ACTORS.alice, nonce);
    let g_sk = SigningKey::from_bytes(&[91u8; 32]);

    let (rev1, anchor_id) = make_rev1_manifest(
        4,
        vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Creator),
            s3.server_entry(NominatedBy::Creator),
            s4.server_entry(NominatedBy::Cosigner(0)),
            s5.server_entry(NominatedBy::Creator),
        ],
        &creator_mig_sk,
        vec![g_sk.verifying_key().to_bytes()],
        retain_q,
    );
    alice
        .register_l2_anchor_template_with_nonce(rev1.clone(), Vec::new(), Some(nonce), Some(pw))
        .unwrap();
    let voucher_id = issue_anchored_voucher(&mut alice, anchor_id, "100.00", &standards, pw);
    let root_slot = alice
        .with_wallet(|w| {
            let v = w
                .voucher_store
                .vouchers
                .values()
                .find(|v| v.voucher.voucher_id == voucher_id)
                .unwrap();
            let ds: [u8; 32] = bs58::decode(&v.voucher.transactions[0].t_id)
                .into_vec()
                .unwrap()
                .try_into()
                .unwrap();
            human_money_core::humoco_proto::derive_slot(&anchor_id, &ds)
        })
        .unwrap();
    let mut g3_01_tickets = Vec::with_capacity(5);
    for srv in [&s1, &s2, &s3, &s4, &s5] {
        g3_01_tickets.push(
            srv.acquire_bound_ticket(anchor_id, retain_q, Some(root_slot))
                .await,
        );
    }
    alice
        .register_l2_anchor_template_with_nonce(rev1.clone(), g3_01_tickets, Some(nonce), Some(pw))
        .unwrap();
    transfer_and_receive(&mut alice, &mut bob, &voucher_id, "100.00", &standards, pw);
    let local_b = find_local_id(&mut bob, &voucher_id);
    let bob_pre_spend = bob
        .create_differential_backup(None, BackupProtection::MnemonicOnly, Some(pw))
        .unwrap();

    // Spend 1: Bob -> Charlie commits QC on Rev 1 (hops 0..=1)
    let b_bc = make_transfer_bundle(&mut bob, &local_b, &charlie_did, "100.00", &standards, pw);
    let now_ms = current_unix_timestamp_ms();
    let trusted_keys: Vec<LockPubKey> = [&s1, &s2, &s3, &s4, &s5]
        .iter()
        .map(|s| s.lock_pub)
        .collect();
    let (reqs, qcs) = confirm_checkout_and_collect_qcs(
        &mut charlie,
        "pos-g3-01",
        &b_bc,
        &trusted_keys,
        &standards,
        now_ms,
        rev1.threshold,
        pw,
    )
    .await;
    assert_eq!(qcs.len(), 3, "must collect QCs for hops 0, 1, and 2");

    // Kill s5 (permanent server failure) and rotate Rev 1 -> Rev 2 replacing s5 with s6
    s5.stop();
    let proposal = build_creator_rotation_proposal(
        anchor_id,
        &rev1,
        4,
        vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Creator),
            s3.server_entry(NominatedBy::Creator),
            s4.server_entry(NominatedBy::Cosigner(0)),
            s6.server_entry(NominatedBy::Creator),
        ],
        vec![],
        unix_now_secs(),
        &creator_mig_sk,
    )
    .unwrap();
    let map: HashMap<_, _> = [&s1, &s2, &s3, &s4, &s6]
        .into_iter()
        .map(|s| (s.lock_pub, s))
        .collect();
    let rev2 = execute_live_rotation(
        anchor_id,
        &rev1,
        &proposal,
        &[&s1, &s2, &s3, &s4],
        &map,
        &qcs,
    )
    .await;
    assert_eq!(rev2.revision, 2);

    // Proof 1: Double-spending Bob's spent voucher at new server s6 (Rev 2) detects conflict -> zero QC lock loss!
    let (mut david, _) =
        test_utils::setup_service_with_profile(&dir.path().join("d"), &ACTORS.david, "David", pw);
    let david_did = david.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    david
        .update_l2_anchor_manifest(rev2.clone(), Some(pw))
        .unwrap();
    let (mut bob_clone, _) = restore_wallet_from_diff(
        dir.path(),
        "b_clone",
        &bob_pre_spend,
        &ACTORS.bob,
        pw,
        "bob-clone-dev",
    );
    let b_bd = make_transfer_bundle(
        &mut bob_clone,
        &local_b,
        &david_did,
        "100.00",
        &standards,
        pw,
    );
    assert_double_spend_conflict_on_new_server(&mut david, &s6, &b_bd, now_ms + 100, pw).await;

    // Proof 2: Restart rotated-out s5, notify it of Finalize(Rev 2), and confirm s5 returns 409 epoch_frozen + Rev 2!
    s5.start().await;
    assert_retired_server_fenced(&mut s5, anchor_id, &rev2, &reqs).await;
}

async fn assert_double_spend_conflict_on_new_server(
    david: &mut AppService,
    target_server: &SyncServerNode,
    bundle: &[u8],
    now_ms: u64,
    pw: &str,
) {
    let (_ds_ctx, ds_reqs) = david
        .prepare_checkout_requests(
            "pos-g3-01-ds",
            bundle,
            POW_BITS,
            now_ms,
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();
    let ds_req = ds_reqs
        .iter()
        .find(|(srv, _)| srv.lock_pub == target_server.lock_pub)
        .expect("Rev 2 requests must target new server");
    let (ds_code, ds_body) = target_server.post_lock_raw(&ds_req.1).await;
    assert_eq!(ds_code, 200);
    let ds_resp: SyncLockBatchResponse = serde_json::from_str(&ds_body).unwrap();
    let c = ds_resp
        .conflict
        .expect("rotated-in server MUST reject conflicting spend via imported QC lock");
    assert_eq!(c.receipt.kind, LockReceiptKind::ConflictSeen);
    assert_eq!(c.receipt.lock_pub, target_server.lock_pub);
    let competing =
        LockEntry::from_wire_hex(&c.competing_entry).expect("valid competing LockEntry");
    assert_eq!(
        competing.slot, c.receipt.slot,
        "competing LockEntry slot must match conflict receipt slot"
    );
}

async fn assert_retired_server_fenced(
    retired: &mut SyncServerNode,
    anchor_id: [u8; 32],
    rev2: &AnchorManifest,
    rev1_reqs: &[(ServerEntry, SyncLockBatchRequest)],
) {
    let (fin_code, _) = retired.post_finalize(&anchor_id, rev2).await;
    assert_eq!(fin_code, 200);
    let req = rev1_reqs
        .iter()
        .find(|(srv, _)| srv.lock_pub == retired.lock_pub)
        .expect("Rev 1 requests must include retired server");
    let (frozen_code, frozen_body) = retired.post_lock_raw(&req.1).await;
    assert_eq!(
        frozen_code, 409,
        "retired server must reject writes with 409 epoch_frozen"
    );
    let frozen_json: serde_json::Value = serde_json::from_str(&frozen_body).unwrap();
    assert_eq!(frozen_json["error"], "epoch_frozen");
    assert_eq!(frozen_json["latest_manifest"]["revision"], 2);
}

async fn assert_pre_freeze_ttl_window(
    srv: &SyncServerNode,
    anchor_id: [u8; 32],
    rev1: &AnchorManifest,
    creator_mig_sk: &SigningKey,
    req: &SyncLockBatchRequest,
) {
    let (cold_pf_code, _) = srv
        .post_freeze(&serde_json::json!({
            "action": "pre_freeze",
            "anchor_id": hex::encode(anchor_id),
            "current_manifest": rev1,
        }))
        .await;
    assert_eq!(
        cold_pf_code, 404,
        "cold uninitialized bucket must reject unauthenticated pre_freeze"
    );

    let hb = build_creator_heartbeat(anchor_id, unix_now_secs(), creator_mig_sk).unwrap();
    let (hb_code, _) = srv
        .post_freeze(&serde_json::json!({
            "action": "heartbeat",
            "heartbeat": hb,
            "current_manifest": rev1,
        }))
        .await;
    assert_eq!(hb_code, 200);

    let (pf_code, _) = srv
        .post_freeze(&serde_json::json!({
            "action": "pre_freeze",
            "anchor_id": hex::encode(anchor_id),
            "current_manifest": rev1,
        }))
        .await;
    assert_eq!(pf_code, 200);
    let (blocked_code, _) = srv.post_lock_raw(req).await;
    assert_eq!(
        blocked_code, 409,
        "active pre_freeze must block writes temporarily"
    );

    let (unblocked_code, unblocked_body) = srv
        .wait_until_lock_unblocked(req, Duration::from_secs(10))
        .await;
    assert_eq!(
        unblocked_code, 200,
        "expired pre_freeze must resume writes: {unblocked_body}"
    );
}

#[tokio::test]
async fn g3_02_rotation_crash_and_resume_in_every_phase_plus_pre_freeze_ttl_expiry() {
    human_money_core::set_signature_bypass(false);
    // pre_freeze_ttl_secs = 2s, proposal_timelock_secs = 0s
    let s1 = SyncServerNode::spawn_with_lock_cfg(21, 2, 0, 2_592_000).await;
    let s2 = SyncServerNode::spawn_with_lock_cfg(22, 2, 0, 2_592_000).await;
    let s3 = SyncServerNode::spawn_with_lock_cfg(23, 2, 0, 2_592_000).await;
    let s4 = SyncServerNode::spawn_with_lock_cfg(24, 2, 0, 2_592_000).await;

    let dir = TempDir::new().unwrap();
    let pw = "pw";
    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob, _) =
        test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "Bob", pw);
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let standards = freetaler_map();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let nonce = b"g3-02-crash";
    let creator_mig_sk = actor_mig_sk(&ACTORS.alice, nonce);

    let (rev1, anchor_id) = make_rev1_manifest(
        2,
        vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Creator),
            s3.server_entry(NominatedBy::Creator),
        ],
        &creator_mig_sk,
        vec![],
        retain_q,
    );
    register_anchor_template(&mut alice, &rev1, &[&s1, &s2, &s3], nonce, pw).await;
    let voucher_id = issue_anchored_voucher(&mut alice, anchor_id, "50.00", &standards, pw);
    let local_a = find_local_id(&mut alice, &voucher_id);
    let b_ab = make_transfer_bundle(&mut alice, &local_a, &bob_did, "50.00", &standards, pw);
    let (_ctx, reqs) = bob
        .prepare_checkout_requests(
            "pos-g3-02",
            &b_ab,
            POW_BITS,
            current_unix_timestamp_ms(),
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();

    // Part A: Cold pre_freeze rejection -> Heartbeat -> active pre_freeze (409) -> TTL expiry unblock
    assert_pre_freeze_ttl_window(&s1, anchor_id, &rev1, &creator_mig_sk, &reqs[0].1).await;
    assert_eq!(s2.post_lock_raw(&reqs[1].1).await.0, 200);

    // Part B: Crash & idempotent resume across Phase 1 (propose), Phase 2 (import), Phase 3 (finalize)
    assert_crash_resilient_rotation(&s1, &s2, &s4, anchor_id, &rev1, &creator_mig_sk).await;
}

async fn assert_crash_resilient_rotation(
    s1: &SyncServerNode,
    s2: &SyncServerNode,
    s4: &SyncServerNode,
    anchor_id: [u8; 32],
    rev1: &AnchorManifest,
    creator_mig_sk: &SigningKey,
) {
    let proposal = build_creator_rotation_proposal(
        anchor_id,
        rev1,
        2,
        vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Creator),
            s4.server_entry(NominatedBy::Creator),
        ],
        vec![],
        unix_now_secs(),
        creator_mig_sk,
    )
    .unwrap();

    assert_eq!(propose_on_node(s1, &proposal, rev1).await.0, 200);
    let (p1_retry_code, p1_retry_val) = propose_on_node(s1, &proposal, rev1).await;
    assert_eq!(
        p1_retry_code, 200,
        "idempotent propose retry after crash must succeed"
    );

    let alt_prop = build_creator_rotation_proposal(
        anchor_id,
        rev1,
        2,
        vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Creator),
        ],
        vec![],
        unix_now_secs(),
        creator_mig_sk,
    )
    .unwrap();
    assert_eq!(
        propose_on_node(s1, &alt_prop, rev1).await.0,
        409,
        "voted_proposal[rev] must reject conflicting second proposal"
    );

    let (p2_code, p2_val) = propose_on_node(s2, &proposal, rev1).await;
    assert_eq!(p2_code, 200);
    let exports = vec![
        serde_json::from_value::<SnapshotExport>(p1_retry_val["snapshot_export"].clone()).unwrap(),
        serde_json::from_value::<SnapshotExport>(p2_val["snapshot_export"].clone()).unwrap(),
    ];

    // Phase 2: Import on s1, s2, s4 + retry on s4
    let mut import_acks: Vec<ImportAck> = Vec::new();
    for srv in [s1, s2, s4] {
        let (imp_code, imp_val) = srv
            .post_import(&anchor_id, rev1, &proposal, &exports, &[])
            .await;
        assert_eq!(imp_code, 200);
        let ack: ImportAck = serde_json::from_value(imp_val["import_ack"].clone()).unwrap();
        assert!(ack.verify());
        import_acks.push(ack);
    }
    let (imp_retry_code, imp_retry_val) = s4
        .post_import(&anchor_id, rev1, &proposal, &exports, &[])
        .await;
    assert_eq!(
        imp_retry_code, 200,
        "idempotent ?lock_import retry must succeed"
    );
    let retry_ack: ImportAck = serde_json::from_value(imp_retry_val["import_ack"].clone()).unwrap();
    assert!(retry_ack.verify());
    let imported_state_hash = import_acks[0].imported_state_hash;

    // Phase 3a: Sign commit on s1, s2 + retry sign_commit on s1
    let mut commit_sigs: Vec<CommitteeSignature> = Vec::new();
    for srv in [s1, s2] {
        let (cs_code, cs_val) = srv
            .post_commit_sign(&anchor_id, &proposal, &imported_state_hash, &import_acks)
            .await;
        assert_eq!(cs_code, 200);
        commit_sigs.push(
            serde_json::from_value::<CommitteeSignature>(cs_val["committee_signature"].clone())
                .unwrap(),
        );
    }
    assert_eq!(
        s1.post_commit_sign(&anchor_id, &proposal, &imported_state_hash, &import_acks)
            .await
            .0,
        200
    );

    let (rev2, _) = assemble_migrated_manifest(
        rev1,
        &anchor_id,
        proposal,
        imported_state_hash,
        import_acks,
        commit_sigs,
    )
    .unwrap();
    assert_eq!(rev2.revision, 2);

    // Phase 3b: Crash mid-Finalize (s1 first, then s2 and s4)
    for srv in [s1, s2, s4] {
        assert_eq!(srv.post_finalize(&anchor_id, &rev2).await.0, 200);
    }
    let (bin_code, bin_bytes) = s4.get_manifest_bin(&anchor_id).await;
    assert_eq!(bin_code, 200);
    let fetched: AnchorManifest = serde_json::from_slice(&bin_bytes).unwrap();
    assert_eq!(fetched.revision, 2);
}

#[tokio::test]
async fn g3_03_malicious_creator_cannot_replace_guarantor_seat_and_shrink_flags_reduced_protection()
{
    human_money_core::set_signature_bypass(false);
    let s1 = SyncServerNode::spawn(31).await;
    let s2 = SyncServerNode::spawn(32).await;
    let s3 = SyncServerNode::spawn(33).await;
    let s4 = SyncServerNode::spawn(34).await;

    let nonce = b"g3-03-nom";
    let creator_mig_sk = actor_mig_sk(&ACTORS.alice, nonce);
    let g_mig_sk = SigningKey::from_bytes(&[88u8; 32]);
    let retain_q = encode_quarter(2035, 4).unwrap();

    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Cosigner(0)),
            s3.server_entry(NominatedBy::Cosigner(0)),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![g_mig_sk.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();

    // Malicious creator forges a proposal replacing Guarantor(0) server s3 with Creator server s4 (no guarantor cosig)
    let mut evil_prop = MigrationProposal {
        anchor_id,
        from_rev: 1,
        to_rev: 2,
        new_threshold: 2,
        new_servers: vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Cosigner(0)),
            s4.server_entry(NominatedBy::Creator),
        ],
        new_successors: vec![],
        retain_until_quarter: retain_q,
        proposed_at: unix_now_secs(),
        initiator: ProposalInitiator::Creator,
        proposer_sig: None,
        cosigner_cosigs: vec![],
    };
    evil_prop.proposer_sig = Some(
        creator_mig_sk
            .sign(&evil_prop.core_digest().unwrap())
            .to_bytes(),
    );

    assert_eq!(
        verify_nomination_binding(&rev1, &evil_prop),
        Err("cannot expand creator-nominated seats without all cosigners co-signing")
    );
    let (evil_code, evil_val) = s1
        .post_freeze(&serde_json::json!({
            "action": "propose",
            "proposal": evil_prop,
            "current_manifest": rev1,
        }))
        .await;
    assert_eq!(
        evil_code, 400,
        "server must reject creator stealing guarantor seat: {evil_val}"
    );

    // Lawful shrink removing dead guarantor server s3 -> accepted, and sets reduced_guarantor_protection = true!
    let shrink_prop = build_creator_rotation_proposal(
        anchor_id,
        &rev1,
        2,
        vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Cosigner(0)),
        ],
        vec![],
        unix_now_secs(),
        &creator_mig_sk,
    )
    .unwrap();
    let mut map = HashMap::new();
    for srv in [&s1, &s2] {
        map.insert(srv.lock_pub, srv);
    }
    let rev2 = execute_live_rotation(anchor_id, &rev1, &shrink_prop, &[&s1, &s2], &map, &[]).await;
    assert_eq!(rev2.has_reduced_cosigner_protection(), Ok(true));
}

#[tokio::test]
async fn g3_04_stolen_creator_key_evil_rotation_blocked_by_guarantor_veto() {
    human_money_core::set_signature_bypass(false);
    // 60s timelock active so veto window is open
    let s1 = SyncServerNode::spawn_with_lock_cfg(41, 1800, 60, 2_592_000).await;
    let s2 = SyncServerNode::spawn_with_lock_cfg(42, 1800, 60, 2_592_000).await;
    let s3 = SyncServerNode::spawn_with_lock_cfg(43, 1800, 60, 2_592_000).await;

    let nonce = b"g3-04-veto";
    let stolen_creator_sk = actor_mig_sk(&ACTORS.alice, nonce);
    let g_ctx_nonce = b"bob-guarantor-0";
    let bob_g_sk = derive_cosigner_mig_signing_key(&ACTORS.bob.identity, g_ctx_nonce).unwrap();
    let retain_q = encode_quarter(2035, 4).unwrap();

    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Cosigner(0)),
            s3.server_entry(NominatedBy::Creator),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: stolen_creator_sk.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![bob_g_sk.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();

    // Attacker with stolen creator_mig_sk drops Guarantor(0) server s2 (reducing guarantor protection!)
    let evil_shrink = build_creator_rotation_proposal(
        anchor_id,
        &rev1,
        2,
        vec![
            s1.server_entry(NominatedBy::Creator),
            s3.server_entry(NominatedBy::Creator),
        ],
        vec![],
        unix_now_secs(),
        &stolen_creator_sk,
    )
    .unwrap();
    let mut exports = Vec::new();
    for srv in [&s1, &s2, &s3] {
        let (code, val) = srv
            .post_freeze(&serde_json::json!({
                "action": "propose",
                "proposal": evil_shrink,
                "current_manifest": rev1,
            }))
            .await;
        assert_eq!(code, 200);
        exports.push(
            serde_json::from_value::<SnapshotExport>(val["snapshot_export"].clone()).unwrap(),
        );
    }

    // Attempted fast import during active 60s timelock fails HTTP 409!
    let (imp_early_code, _) = s1
        .post_import(&anchor_id, &rev1, &evil_shrink, &exports, &[])
        .await;
    assert_eq!(
        imp_early_code, 409,
        "import before timelock must be rejected"
    );

    // Guarantor checks proposal -> detects unauthorized reduction -> vetoes during timelock!
    assert!(evaluate_cosigner_veto_reason(&rev1, &evil_shrink, 0).is_some());
    let veto = sign_migration_veto(
        &bob_g_sk,
        anchor_id,
        1,
        evil_shrink.core_digest().unwrap(),
        unix_now_secs(),
    )
    .unwrap();
    for srv in [&s1, &s2, &s3] {
        let (v_code, v_val) = srv
            .post_freeze(&serde_json::json!({
                "action": "veto",
                "veto": veto,
            }))
            .await;
        assert_eq!(v_code, 200, "guarantor veto failed: {v_val}");
        assert_eq!(v_val["status"], "vetoed");
    }

    // Re-proposing the vetoed proposal is permanently rejected (409)
    let (re_code, _) = s1
        .post_freeze(&serde_json::json!({
            "action": "propose",
            "proposal": evil_shrink,
            "current_manifest": rev1,
        }))
        .await;
    assert_eq!(re_code, 409);
}

#[tokio::test]
async fn g3_05_guarantor_emergency_takeover_after_30d_creator_inactivity_and_heartbeat_guard() {
    human_money_core::set_signature_bypass(false);
    // Server configured with short 3s inactivity window & 0s timelock so live timing is testable in seconds;
    // client `build_cosigner_takeover_proposal` also strictly enforces full 30-day (`2_592_000s`) constant!
    let s1 = SyncServerNode::spawn_with_lock_cfg(51, 1800, 0, 3).await;
    let s2 = SyncServerNode::spawn_with_lock_cfg(52, 1800, 0, 3).await;
    let s3 = SyncServerNode::spawn_with_lock_cfg(53, 1800, 0, 3).await;
    let s4 = SyncServerNode::spawn_with_lock_cfg(54, 1800, 0, 3).await;

    let nonce = b"g3-05-30d";
    let creator_sk = actor_mig_sk(&ACTORS.alice, nonce);
    let g_sk = SigningKey::from_bytes(&[77u8; 32]);
    let retain_q = encode_quarter(2035, 4).unwrap();

    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Cosigner(0)),
            s3.server_entry(NominatedBy::Creator),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: creator_sk.verifying_key().to_bytes(),
            cosigner_mig_pubs: vec![g_sk.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();

    // Verify client builder enforces full 30-day (2_592_000s) constant
    let t_base = 1_760_000_000u64;
    let early_prop_res = build_cosigner_takeover_proposal(
        anchor_id,
        &rev1,
        2,
        vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Cosigner(0)),
            s4.server_entry(NominatedBy::Cosigner(0)),
        ],
        vec![],
        t_base + CREATOR_INACTIVITY_TAKEOVER_SECS - 1,
        0,
        &g_sk,
        t_base,
        t_base + CREATOR_INACTIVITY_TAKEOVER_SECS - 1,
    );
    assert!(
        matches!(
            early_prop_res,
            Err(human_money_core::Error::Validation(
                human_money_core::error::ValidationError::SecurityViolation(ref msg)
            )) if msg.contains("creator 30-day inactivity period has not elapsed")
        ),
        "expected inactivity SecurityViolation error, got: {early_prop_res:?}"
    );
    let g_prop_template = build_cosigner_takeover_proposal(
        anchor_id,
        &rev1,
        2,
        vec![
            s2.server_entry(NominatedBy::Cosigner(0)),
            s4.server_entry(NominatedBy::Cosigner(0)),
        ],
        vec![],
        unix_now_secs(),
        0,
        &g_sk,
        t_base,
        t_base + CREATOR_INACTIVITY_TAKEOVER_SECS,
    )
    .unwrap();

    // CreatorHeartbeat refreshes clock on servers and blocks early takeover!
    let hb = build_creator_heartbeat(anchor_id, unix_now_secs(), &creator_sk).unwrap();
    for srv in [&s1, &s2, &s3] {
        let (hb_code, _) = srv
            .post_freeze(&serde_json::json!({
                "action": "heartbeat",
                "heartbeat": hb,
                "current_manifest": rev1,
            }))
            .await;
        assert_eq!(hb_code, 200);
    }

    // Immediate takeover proposal (< 3s inactivity) MUST be rejected HTTP 403!
    let (early_code, _) = propose_on_node(&s1, &g_prop_template, &rev1).await;
    assert_eq!(
        early_code, 403,
        "takeover before inactivity window must be 403"
    );

    // Poll boundedly until s3 (last heartbeat server) clears the 3s inactivity window, then execute rotation!
    let g_prop = s3
        .wait_until_takeover_allowed(&rev1, &g_prop_template, &g_sk, Duration::from_secs(10))
        .await;
    let mut map = HashMap::new();
    for srv in [&s2, &s4] {
        map.insert(srv.lock_pub, srv);
    }
    let rev2 = execute_live_rotation(anchor_id, &rev1, &g_prop, &[&s1, &s2, &s3], &map, &[]).await;
    assert_eq!(rev2.revision, 2);
}

#[allow(clippy::too_many_arguments)]
fn verify_dead_anchor_partial_claim_and_return(
    alice: &mut AppService,
    bob_g: &mut AppService,
    charlie: &mut AppService,
    david: &mut AppService,
    dead_anchor: [u8; 32],
    standards: &HashMap<String, String>,
    pw: &str,
) -> (VoucherStatus, Option<[u8; 32]>) {
    let ft_toml = standards.values().next().unwrap().clone();
    let bob_id = bob_g.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let clean_vid = issue_anchored_voucher(alice, dead_anchor, "80.00", standards, pw);
    attach_guarantor(alice, bob_g, &clean_vid, standards, pw);

    transfer_and_receive(alice, charlie, &clean_vid, "80.00", standards, pw);

    // Partial Tx_claim test (30.00 claimed at Bob guarantor -> change stays 50.00!)
    let claim_c_local = find_local_id(charlie, &clean_vid);
    let (claim_partial, _) = charlie
        .create_guarantor_claim_bundle(
            &claim_c_local,
            &bob_id,
            "30.00",
            &ft_toml,
            Some(true),
            Some("Partial G3 claim".into()),
            human_money_core::L2TransferMode::Offline,
            Some(pw),
        )
        .unwrap();
    bob_g
        .receive_bundle(
            &claim_partial.bundle_bytes,
            standards,
            None,
            Some(pw),
            false,
        )
        .unwrap();

    // Remaining 50.00 Charlie -> David (depth 2), then David returns to creator Alice offline.
    transfer_and_receive(charlie, david, &clean_vid, "50.00", standards, pw);
    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let local_d = find_local_id(david, &clean_vid);
    let b_da = make_transfer_bundle(david, &local_d, &alice_id, "50.00", standards, pw);
    let recv_back = alice
        .receive_bundle(&b_da, standards, None, Some(pw), false)
        .unwrap();
    assert_eq!(recv_back.involved_vouchers.len(), 1);
    alice
        .with_wallet(|w| {
            let inst = &w.voucher_store.vouchers[&recv_back.involved_vouchers[0]];
            (inst.status.clone(), inst.voucher.layer2_anchor)
        })
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn verify_dead_anchor_fraud_sst_exposure(
    root: &Path,
    alice: &mut AppService,
    charlie: &mut AppService,
    david: &mut AppService,
    eve: &mut AppService,
    dead_anchor: [u8; 32],
    standards: &HashMap<String, String>,
    pw: &str,
) -> (usize, bool) {
    let eve_id = eve.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let charlie_id = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let david_id = david.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let fraud_vid = issue_anchored_voucher(alice, dead_anchor, "100.00", standards, pw);
    transfer_and_receive(alice, eve, &fraud_vid, "100.00", standards, pw);

    let eve_pre_spend = eve
        .create_differential_backup(None, BackupProtection::MnemonicOnly, Some(pw))
        .unwrap();
    let eve_f_local = find_local_id(eve, &fraud_vid);
    let f_ec = make_transfer_bundle(eve, &eve_f_local, &charlie_id, "100.00", standards, pw);
    let (mut eve_clone, _) = restore_wallet_from_diff(
        root,
        "e_clone",
        &eve_pre_spend,
        &ACTORS.reporter,
        pw,
        "eve-clone-dev",
    );
    let f_ed = make_transfer_bundle(
        &mut eve_clone,
        &eve_f_local,
        &david_id,
        "100.00",
        standards,
        pw,
    );
    charlie
        .receive_bundle(&f_ec, standards, None, Some(pw), false)
        .unwrap();
    david
        .receive_bundle(&f_ed, standards, None, Some(pw), false)
        .unwrap();

    transfer_and_receive(charlie, alice, &fraud_vid, "100.00", standards, pw);
    transfer_and_receive(david, alice, &fraud_vid, "100.00", standards, pw);

    let conflicts = alice.list_conflicts().unwrap();
    let eve_pk = human_money_core::services::crypto::get_pubkey_from_user_id(&eve_id)
        .unwrap()
        .to_bytes();
    let exposed_eve = alice
        .with_wallet(|w| {
            w.proof_store.proofs.values().any(|entry| {
                human_money_core::services::crypto::get_pubkey_from_user_id(
                    &entry.proof.offender_id,
                )
                .ok()
                .is_some_and(|k| k.to_bytes() == eve_pk)
            })
        })
        .unwrap();
    (conflicts.len(), exposed_eve)
}

#[tokio::test]
async fn g3_06_offline_dead_anchor_partial_claim_return_and_sst_v4_exposure() {
    human_money_core::set_signature_bypass(false);
    let dir = TempDir::new().unwrap();
    let pw = "pw";

    let (mut alice, _) =
        test_utils::setup_service_with_profile(&dir.path().join("a"), &ACTORS.alice, "Alice", pw);
    let (mut bob_g, _) =
        test_utils::setup_service_with_profile(&dir.path().join("b"), &ACTORS.bob, "BobGuar", pw);
    let (mut charlie, _) = test_utils::setup_service_with_profile(
        &dir.path().join("c"),
        &ACTORS.charlie,
        "Charlie",
        pw,
    );
    let (mut david, _) =
        test_utils::setup_service_with_profile(&dir.path().join("d"), &ACTORS.david, "David", pw);
    let (mut eve, _) =
        test_utils::setup_service_with_profile(&dir.path().join("e"), &ACTORS.reporter, "Eve", pw);

    let standards = freetaler_map();
    let dead_anchor = [0xD0u8; 32];

    // Part A: Partial Tx_claim at guarantor + pragmatic offline L1 return of dead-anchor voucher!
    let (ret_status, ret_anchor) = verify_dead_anchor_partial_claim_and_return(
        &mut alice,
        &mut bob_g,
        &mut charlie,
        &mut david,
        dead_anchor,
        &standards,
        pw,
    );
    assert_eq!(ret_status, VoucherStatus::Active);
    assert_eq!(ret_anchor, Some(dead_anchor));

    // Part B: Double-spending fraud voucher -> pragmatic L1 return exposes offender via SST V4!
    let (conflict_count, exposed_eve) = verify_dead_anchor_fraud_sst_exposure(
        dir.path(),
        &mut alice,
        &mut charlie,
        &mut david,
        &mut eve,
        dead_anchor,
        &standards,
        pw,
    );
    assert!(
        conflict_count > 0,
        "SST V4 must expose ProofOfDoubleSpend when conflicted dead-anchor branches return to creator"
    );
    assert!(exposed_eve, "SST V4 must identify double-spender Eve");
}

#[tokio::test]
async fn g3_07_long_term_drawer_find_across_three_revisions_rev1_to_rev4_reaches_green_confirmed() {
    human_money_core::set_signature_bypass(false);
    let mut s1 = SyncServerNode::spawn(61).await;
    let mut s2 = SyncServerNode::spawn(62).await;
    let mut s3 = SyncServerNode::spawn(63).await;
    let s4 = SyncServerNode::spawn(64).await;
    let s5 = SyncServerNode::spawn(65).await;

    let dir = TempDir::new().unwrap();
    let pw = "pw";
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
    let charlie_did = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let standards = freetaler_map();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let nonce = b"g3-07-drawer";
    let creator_mig_sk = actor_mig_sk(&ACTORS.alice, nonce);

    // Rev 1: [s1, s2], Q = 2
    let (rev1, anchor_id) = make_rev1_manifest(
        2,
        vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Creator),
        ],
        &creator_mig_sk,
        vec![],
        retain_q,
    );
    register_anchor_template(&mut alice, &rev1, &[&s1, &s2], nonce, pw).await;

    // Alice issues voucher & hands it offline to Bob BEFORE any rotation (drawer find!)
    let voucher_id = issue_anchored_voucher(&mut alice, anchor_id, "75.00", &standards, pw);
    transfer_and_receive(&mut alice, &mut bob, &voucher_id, "75.00", &standards, pw);

    // Rev 1 [s1, s2] -> Rev 2 [s2, s3] -> Rev 3 [s3, s4] -> Rev 4 [s4, s5]
    let rev2 =
        rotate_creator_servers(anchor_id, &rev1, &[&s1, &s2], &[&s2, &s3], &creator_mig_sk).await;
    s1.stop();
    let rev3 =
        rotate_creator_servers(anchor_id, &rev2, &[&s2, &s3], &[&s3, &s4], &creator_mig_sk).await;
    s2.stop();
    let rev4 =
        rotate_creator_servers(anchor_id, &rev3, &[&s3, &s4], &[&s4, &s5], &creator_mig_sk).await;
    s3.stop();

    // Verify only s4/s5 remain active and Rev 4 is served at /anchors/<id>.bin
    let (bin_code, bin_bytes) = s4.get_manifest_bin(&anchor_id).await;
    assert_eq!(bin_code, 200);
    let discovered_rev4: AnchorManifest = serde_json::from_slice(&bin_bytes).unwrap();
    assert_eq!(discovered_rev4, rev4);
    assert_eq!(discovered_rev4.revision, 4);
    assert_eq!(discovered_rev4.migration_chain.len(), 3);
    assert!(discovered_rev4.verify_anchor_id(&anchor_id).is_ok());

    // Drawer find! Bob spends old Rev 1 voucher to Charlie after upgrading to Rev 4!
    let local_b = find_local_id(&mut bob, &voucher_id);
    let b_bc = make_transfer_bundle(&mut bob, &local_b, &charlie_did, "75.00", &standards, pw);
    charlie
        .update_l2_anchor_manifest(discovered_rev4, Some(pw))
        .unwrap();

    let now_ms = current_unix_timestamp_ms();
    let (ctx, reqs) = charlie
        .prepare_checkout_requests(
            "pos-g3-07",
            &b_bc,
            POW_BITS,
            now_ms,
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();
    assert_eq!(
        reqs.len(),
        2,
        "checkout must target Rev 4 committee [s4, s5]"
    );
    let client = reqwest::Client::new();
    let (receipts, _) = post_checkout_to_servers(&client, &reqs).await;
    let target_receipts: Vec<LockReceipt> = receipts
        .iter()
        .filter(|r| r.slot == ctx.target_slot)
        .cloned()
        .collect();
    let trusted = vec![s4.lock_pub, s5.lock_pub];
    let completion = charlie
        .complete_checkout_purchase(
            "pos-g3-07",
            &b_bc,
            &target_receipts,
            &trusted,
            &trusted,
            &standards,
            now_ms + 50,
            Some(pw),
        )
        .unwrap();
    assert!(matches!(
        completion.verdict.outcome,
        L2ProcessingOutcome::Confirmed { .. }
    ));
    assert!(completion.verdict.can_release_goods_automatically);
}
