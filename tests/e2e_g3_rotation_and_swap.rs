//! Gate G3 live end-to-end tests against real `humoco-sync-server` child processes (`Phase B`):
//! 1. Committee outage rotation without QC lock loss + `409 epoch_frozen` on retired server.
//! 2. Pre-proposal freeze TTL expiry (no DoS) + crash/resume across `propose`, `import`, and `commit`.
//! 3. Malicious creator blocked from replacing guarantor seat + shrink flags `reduced_guarantor_protection`.
//! 4. Compromised creator key rotation stopped by guarantor `MigrationVeto` during timelock.
//! 5. Guarantor 30-day inactivity takeover & `CreatorHeartbeat` reset guard.
//! 6. Total quorum death -> `DeadQuorumSwap` ("deepest chain wins" + SST V4 exposure) + partial `Tx_claim`.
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
    DEAD_QUORUM_CLAIM_WINDOW_SECS, GenesisTicket, ImportAck, LockPubKey, LockReceipt,
    MigrationProposal, NominatedBy, ProposalInitiator, QuorumCertificate, ServerEntry,
    SnapshotExport, decode_hex_fixed, encode_quarter, solve_ticket_pow, verify_nomination_binding,
};
use human_money_core::models::backup::{
    BackupDiff, BackupProtection, BackupRestoreCredentials, RestoreOutcome,
};
use human_money_core::models::layer2_api::{
    L2ProcessingOutcome, LockEntry, LockReceiptKind, SyncLockBatchRequest, SyncLockBatchResponse,
};
use human_money_core::models::profile::PublicProfile;
use human_money_core::models::voucher::{NewVoucherData, ValueDefinition, Voucher};
use human_money_core::services::crypto::derive_ed25519_keypair;
use human_money_core::services::dead_quorum_swap::{
    DeadQuorumClaimSubmission, DeadQuorumSwapOffer, adjudicate_dead_quorum_claims,
    solve_swap_ticket_pow,
};
use human_money_core::services::l2_rotation::{
    assemble_migrated_manifest, build_creator_heartbeat, build_creator_rotation_proposal,
    build_guarantor_takeover_proposal, derive_guarantor_mig_signing_key,
    evaluate_guarantor_veto_reason, sign_migration_veto,
};
use human_money_core::services::utils::current_unix_timestamp_ms;
use human_money_core::test_utils::{self, ACTORS, FREETALER_STANDARD, TestUser};
use human_money_core::wallet::types::{MultiTransferRequest, SourceTransfer};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const POW_BITS: u32 = 8;

fn sync_server_bin() -> PathBuf {
    let core_manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let humoco_root = core_manifest.parent().expect("humoco workspace root");
    let bin = humoco_root.join("humoco-sync/rust/target/debug/humoco-sync-server");
    assert!(
        bin.exists(),
        "humoco-sync-server binary missing at {:?}; build with `cargo build --bin humoco-sync-server --offline`",
        bin
    );
    bin
}

fn allocate_local_port() -> u16 {
    // Disjoint range from e2e_a9_sync_locks (24_000..32_000) so integration suites run safely in parallel.
    static NEXT_PORT: AtomicU16 = AtomicU16::new(32_000);
    for _ in 0..8_000 {
        let port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        if port >= 40_000 {
            continue;
        }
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
        ServerEntry {
            write_url: self.write_url(),
            read_url: self.read_url(),
            admin_pub: self.admin_pub,
            lock_pub: self.lock_pub,
            nominated_by,
        }
    }

    async fn acquire_ticket(&self, anchor_id: [u8; 32], quarter: u16) -> GenesisTicket {
        let pow_ts = unix_now_secs();
        let pow_nonce = solve_ticket_pow(&anchor_id, quarter, pow_ts, POW_BITS, 0, 500_000)
            .expect("solve ticket PoW");
        let resp = reqwest::Client::new()
            .post(format!("{}/sync.php?lock_ticket", self.base_url))
            .json(&serde_json::json!({
                "anchor_id": hex::encode(anchor_id),
                "retain_until_quarter": quarter,
                "pow_timestamp": pow_ts,
                "pow_nonce": pow_nonce,
            }))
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
}

fn freetaler_map() -> HashMap<String, String> {
    let toml =
        test_utils::generate_signed_standard_toml("voucher_standards/freetaler_v1/standard.toml");
    let mut map = HashMap::new();
    map.insert(FREETALER_STANDARD.0.immutable.identity.uuid.clone(), toml);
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
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let charlie_did = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let standards = freetaler_map();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let nonce = b"g3-01-outage";
    let creator_mig_sk = actor_mig_sk(&ACTORS.alice, nonce);
    let g_sk = SigningKey::from_bytes(&[91u8; 32]);

    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 4,
        servers: vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Creator),
            s3.server_entry(NominatedBy::Creator),
            s4.server_entry(NominatedBy::Guarantor(0)),
            s5.server_entry(NominatedBy::Creator),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
            guarantor_mig_pubs: vec![g_sk.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();
    let mut tickets = Vec::new();
    for srv in [&s1, &s2, &s3, &s4, &s5] {
        tickets.push(srv.acquire_ticket(anchor_id, retain_q).await);
    }
    alice
        .register_l2_anchor_template_with_nonce(rev1.clone(), tickets, Some(nonce), Some(pw))
        .unwrap();

    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let voucher = alice
        .create_new_voucher(
            standards.values().next().unwrap(),
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let local_a = find_local_id(&mut alice, &voucher.voucher_id);
    let b_ab = make_transfer_bundle(&mut alice, &local_a, &bob_did, "100.00", &standards, pw);
    bob.receive_bundle(&b_ab, &standards, None, Some(pw), false)
        .unwrap();
    let local_b = find_local_id(&mut bob, &voucher.voucher_id);

    let bob_pre_spend = bob
        .create_differential_backup(None, BackupProtection::MnemonicOnly, Some(pw))
        .unwrap();

    // Spend 1: Bob -> Charlie commits QC on Rev 1 (hops 0..=1)
    let b_bc = make_transfer_bundle(&mut bob, &local_b, &charlie_did, "100.00", &standards, pw);
    let now_ms = current_unix_timestamp_ms();
    let (ctx, reqs) = charlie
        .prepare_checkout_requests(
            "pos-g3-01",
            &b_bc,
            POW_BITS,
            now_ms,
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();
    let client = reqwest::Client::new();
    let (receipts, _) = post_checkout_to_servers(&client, &reqs).await;
    let target_receipts: Vec<LockReceipt> = receipts
        .iter()
        .filter(|r| r.slot == ctx.target_slot)
        .cloned()
        .collect();
    let trusted_keys: Vec<LockPubKey> = [&s1, &s2, &s3, &s4, &s5]
        .iter()
        .map(|s| s.lock_pub)
        .collect();
    // LÜCKE-03 check: passing &[] for independently_pinned_creator_keys must reject unpinned Creator servers
    assert!(
        charlie
            .complete_checkout_purchase(
                "pos-g3-01",
                &b_bc,
                &target_receipts,
                &trusted_keys,
                &[],
                &standards,
                now_ms + 50,
                Some(pw),
            )
            .is_err()
    );
    let completion = charlie
        .complete_checkout_purchase(
            "pos-g3-01",
            &b_bc,
            &target_receipts,
            &trusted_keys,
            &trusted_keys,
            &standards,
            now_ms + 50,
            Some(pw),
        )
        .unwrap();
    assert!(matches!(
        completion.verdict.outcome,
        L2ProcessingOutcome::Confirmed { .. }
    ));
    let qcs = build_qcs_from_receipts(&receipts, rev1.threshold);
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
            s4.server_entry(NominatedBy::Guarantor(0)),
            s6.server_entry(NominatedBy::Creator),
        ],
        vec![],
        unix_now_secs(),
        &creator_mig_sk,
    )
    .unwrap();

    let mut map = HashMap::new();
    for srv in [&s1, &s2, &s3, &s4, &s6] {
        map.insert(srv.lock_pub, srv);
    }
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
    let (_ds_ctx, ds_reqs) = david
        .prepare_checkout_requests(
            "pos-g3-01-ds",
            &b_bd,
            POW_BITS,
            now_ms + 100,
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();
    let ds_s6_req = ds_reqs
        .iter()
        .find(|(srv, _)| srv.lock_pub == s6.lock_pub)
        .expect("Rev 2 requests must target s6");
    let (ds_code, ds_body) = s6.post_lock_raw(&ds_s6_req.1).await;
    assert_eq!(ds_code, 200);
    let ds_resp: SyncLockBatchResponse = serde_json::from_str(&ds_body).unwrap();
    let c = ds_resp
        .conflict
        .expect("s6 on Rev 2 MUST reject conflicting spend via imported QC lock");
    assert_eq!(c.receipt.kind, LockReceiptKind::ConflictSeen);
    assert_eq!(c.receipt.lock_pub, s6.lock_pub);
    let _ = LockEntry::from_wire_hex(&c.competing_entry).expect("valid competing LockEntry");

    // Proof 2: Restart rotated-out s5, notify it of Finalize(Rev 2), and confirm s5 returns 409 epoch_frozen + Rev 2!
    s5.start().await;
    let (fin_code, _) = s5.post_finalize(&anchor_id, &rev2).await;
    assert_eq!(fin_code, 200);
    let s5_req = reqs
        .iter()
        .find(|(srv, _)| srv.lock_pub == s5.lock_pub)
        .expect("Rev 1 requests must include s5");
    let (frozen_code, frozen_body) = s5.post_lock_raw(&s5_req.1).await;
    assert_eq!(
        frozen_code, 409,
        "retired s5 must reject writes with 409 epoch_frozen"
    );
    let frozen_json: serde_json::Value = serde_json::from_str(&frozen_body).unwrap();
    assert_eq!(frozen_json["error"], "epoch_frozen");
    assert_eq!(frozen_json["latest_manifest"]["revision"], 2);
    let _ = david_did;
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

    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Creator),
            s3.server_entry(NominatedBy::Creator),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
            guarantor_mig_pubs: vec![],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();
    let tickets = vec![
        s1.acquire_ticket(anchor_id, retain_q).await,
        s2.acquire_ticket(anchor_id, retain_q).await,
        s3.acquire_ticket(anchor_id, retain_q).await,
    ];
    alice
        .register_l2_anchor_template_with_nonce(rev1.clone(), tickets, Some(nonce), Some(pw))
        .unwrap();
    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let voucher = alice
        .create_new_voucher(
            standards.values().next().unwrap(),
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "50.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let local_a = find_local_id(&mut alice, &voucher.voucher_id);
    let b_ab = make_transfer_bundle(&mut alice, &local_a, &bob_did, "50.00", &standards, pw);
    let now_ms = current_unix_timestamp_ms();
    let (_ctx, reqs) = bob
        .prepare_checkout_requests(
            "pos-g3-02",
            &b_ab,
            POW_BITS,
            now_ms,
            &HashMap::new(),
            Some(pw),
        )
        .unwrap();

    // Part A: pre_freeze blocks POST ?lock temporarily, then expires automatically after 2s TTL (no permanent DoS!)
    let (pf_code, _) = s1
        .post_freeze(&serde_json::json!({
            "action": "pre_freeze",
            "anchor_id": hex::encode(anchor_id),
            "current_manifest": rev1,
        }))
        .await;
    assert_eq!(pf_code, 200);
    let (blocked_code, _) = s1.post_lock_raw(&reqs[0].1).await;
    assert_eq!(
        blocked_code, 409,
        "active pre_freeze must block writes temporarily"
    );

    tokio::time::sleep(Duration::from_millis(2_600)).await;
    let (unblocked_code, unblocked_body) = s1.post_lock_raw(&reqs[0].1).await;
    assert_eq!(
        unblocked_code, 200,
        "expired pre_freeze must resume writes: {unblocked_body}"
    );
    // Also commit on s2 so Q_old=2 has the lock
    let (s2_code, _) = s2.post_lock_raw(&reqs[1].1).await;
    assert_eq!(s2_code, 200);

    // Part B: Crash & idempotent resume across Phase 1 (propose), Phase 2 (import), Phase 3 (finalize)
    let proposal = build_creator_rotation_proposal(
        anchor_id,
        &rev1,
        2,
        vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Creator),
            s4.server_entry(NominatedBy::Creator),
        ],
        vec![],
        unix_now_secs(),
        &creator_mig_sk,
    )
    .unwrap();

    // Crash after propose on s1 -> re-submitting identical proposal succeeds idempotently; conflicting proposal fails 409!
    let (p1_code, _) = s1
        .post_freeze(&serde_json::json!({
            "action": "propose",
            "proposal": proposal,
            "current_manifest": rev1,
        }))
        .await;
    assert_eq!(p1_code, 200);
    let (p1_retry_code, _) = s1
        .post_freeze(&serde_json::json!({
            "action": "propose",
            "proposal": proposal,
            "current_manifest": rev1,
        }))
        .await;
    assert_eq!(
        p1_retry_code, 200,
        "idempotent propose retry after crash must succeed"
    );

    let alt_prop = build_creator_rotation_proposal(
        anchor_id,
        &rev1,
        2,
        vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Creator),
        ],
        vec![],
        unix_now_secs(),
        &creator_mig_sk,
    )
    .unwrap();
    let (conflict_prop_code, _) = s1
        .post_freeze(&serde_json::json!({
            "action": "propose",
            "proposal": alt_prop,
            "current_manifest": rev1,
        }))
        .await;
    assert_eq!(
        conflict_prop_code, 409,
        "voted_proposal[rev] must reject conflicting second proposal"
    );

    // Finish Phase 1 (propose on s2) -> collect >= Q_old SnapshotExports
    let (p2_code, p2_val) = s2
        .post_freeze(&serde_json::json!({
            "action": "propose",
            "proposal": proposal,
            "current_manifest": rev1,
        }))
        .await;
    assert_eq!(p2_code, 200);
    let (_, p1_retry_val) = s1
        .post_freeze(&serde_json::json!({
            "action": "propose",
            "proposal": proposal,
            "current_manifest": rev1,
        }))
        .await;
    let exports = vec![
        serde_json::from_value::<SnapshotExport>(p1_retry_val["snapshot_export"].clone()).unwrap(),
        serde_json::from_value::<SnapshotExport>(p2_val["snapshot_export"].clone()).unwrap(),
    ];

    // Phase 2: Import on s1, s2, s4, then simulate crash & retry ?lock_import on s4!
    let mut import_acks: Vec<ImportAck> = Vec::new();
    for srv in [&s1, &s2, &s4] {
        let (imp_code, imp_val) = srv
            .post_import(&anchor_id, &rev1, &proposal, &exports, &[])
            .await;
        assert_eq!(imp_code, 200);
        let ack: ImportAck = serde_json::from_value(imp_val["import_ack"].clone()).unwrap();
        assert!(ack.verify());
        import_acks.push(ack);
    }
    let (imp_retry_code, imp_retry_val) = s4
        .post_import(&anchor_id, &rev1, &proposal, &exports, &[])
        .await;
    assert_eq!(
        imp_retry_code, 200,
        "idempotent ?lock_import retry must succeed"
    );
    let retry_ack: ImportAck = serde_json::from_value(imp_retry_val["import_ack"].clone()).unwrap();
    assert!(retry_ack.verify());
    let imported_state_hash = import_acks[0].imported_state_hash;

    // Phase 3a: Sign commit on s1, s2, plus retry ?lock_commit sign_commit on s1
    let mut commit_sigs: Vec<CommitteeSignature> = Vec::new();
    for srv in [&s1, &s2] {
        let (cs_code, cs_val) = srv
            .post_commit_sign(&anchor_id, &proposal, &imported_state_hash, &import_acks)
            .await;
        assert_eq!(cs_code, 200);
        commit_sigs.push(
            serde_json::from_value::<CommitteeSignature>(cs_val["committee_signature"].clone())
                .unwrap(),
        );
    }
    let (cs_retry_code, _) = s1
        .post_commit_sign(&anchor_id, &proposal, &imported_state_hash, &import_acks)
        .await;
    assert_eq!(cs_retry_code, 200);

    let (rev2, _) = assemble_migrated_manifest(
        &rev1,
        &anchor_id,
        proposal.clone(),
        imported_state_hash,
        import_acks,
        commit_sigs,
    )
    .unwrap();
    assert_eq!(rev2.revision, 2);

    // Phase 3b: Crash mid-Finalize (finalize s1 only, then resume finalize on s2 and s4)
    let (f1_code, _) = s1.post_finalize(&anchor_id, &rev2).await;
    assert_eq!(f1_code, 200);
    let (f2_code, _) = s2.post_finalize(&anchor_id, &rev2).await;
    assert_eq!(f2_code, 200);
    let (f4_code, _) = s4.post_finalize(&anchor_id, &rev2).await;
    assert_eq!(f4_code, 200);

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
            s2.server_entry(NominatedBy::Guarantor(0)),
            s3.server_entry(NominatedBy::Guarantor(0)),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
            guarantor_mig_pubs: vec![g_mig_sk.verifying_key().to_bytes()],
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
            s2.server_entry(NominatedBy::Guarantor(0)),
            s4.server_entry(NominatedBy::Creator),
        ],
        new_successors: vec![],
        retain_until_quarter: retain_q,
        proposed_at: unix_now_secs(),
        initiator: ProposalInitiator::Creator,
        proposer_sig: None,
        guarantor_cosigs: vec![],
    };
    evil_prop.proposer_sig = Some(
        creator_mig_sk
            .sign(&evil_prop.core_digest().unwrap())
            .to_bytes(),
    );

    assert!(verify_nomination_binding(&rev1, &evil_prop).is_err());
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
            s2.server_entry(NominatedBy::Guarantor(0)),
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
    assert_eq!(rev2.has_reduced_guarantor_protection(), Ok(true));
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
    let bob_g_sk = derive_guarantor_mig_signing_key(&ACTORS.bob.identity, g_ctx_nonce).unwrap();
    let retain_q = encode_quarter(2035, 4).unwrap();

    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Guarantor(0)),
            s3.server_entry(NominatedBy::Creator),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: stolen_creator_sk.verifying_key().to_bytes(),
            guarantor_mig_pubs: vec![bob_g_sk.verifying_key().to_bytes()],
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
    assert!(evaluate_guarantor_veto_reason(&rev1, &evil_shrink, 0).is_some());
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
    // client `build_guarantor_takeover_proposal` also strictly enforces full 30-day (`2_592_000s`) constant!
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
            s2.server_entry(NominatedBy::Guarantor(0)),
            s3.server_entry(NominatedBy::Creator),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: creator_sk.verifying_key().to_bytes(),
            guarantor_mig_pubs: vec![g_sk.verifying_key().to_bytes()],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();

    // Verify client builder enforces full 30-day (2_592_000s) constant
    let t_base = 1_760_000_000u64;
    assert!(
        build_guarantor_takeover_proposal(
            anchor_id,
            &rev1,
            2,
            vec![
                s1.server_entry(NominatedBy::Creator),
                s2.server_entry(NominatedBy::Guarantor(0)),
                s4.server_entry(NominatedBy::Guarantor(0)),
            ],
            vec![],
            t_base + CREATOR_INACTIVITY_TAKEOVER_SECS - 1,
            0,
            &g_sk,
            t_base,
            t_base + CREATOR_INACTIVITY_TAKEOVER_SECS - 1,
        )
        .is_err()
    );
    let mut g_prop = build_guarantor_takeover_proposal(
        anchor_id,
        &rev1,
        2,
        vec![
            s2.server_entry(NominatedBy::Guarantor(0)),
            s4.server_entry(NominatedBy::Guarantor(0)),
        ],
        vec![],
        unix_now_secs(),
        0,
        &g_sk,
        t_base,
        t_base + CREATOR_INACTIVITY_TAKEOVER_SECS,
    )
    .unwrap();

    // Wait 1s after heartbeat refresh:CreatorHeartbeat refreshes clock on servers and blocks early takeover!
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

    // Immediate takeover proposal (only ~0-1s after heartbeat, < 3s inactivity) MUST be rejected HTTP 403!
    let (early_code, _) = s1
        .post_freeze(&serde_json::json!({
            "action": "propose",
            "proposal": g_prop,
            "current_manifest": rev1,
        }))
        .await;
    assert_eq!(
        early_code, 403,
        "takeover before inactivity window must be 403"
    );

    // Once creator stays silent beyond the configured inactivity window (3.4s > 3s), guarantor takeover succeeds!
    tokio::time::sleep(Duration::from_millis(3_400)).await;
    g_prop.proposed_at = unix_now_secs();
    g_prop.proposer_sig = Some(g_sk.sign(&g_prop.core_digest().unwrap()).to_bytes());
    let mut map = HashMap::new();
    for srv in [&s2, &s4] {
        map.insert(srv.lock_pub, srv);
    }
    let rev2 = execute_live_rotation(anchor_id, &rev1, &g_prop, &[&s1, &s2, &s3], &map, &[]).await;
    assert_eq!(rev2.revision, 2);
}

#[tokio::test]
async fn g3_06_total_quorum_death_dead_quorum_swap_deepest_chain_sst_exposure_and_partial_claim() {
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

    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let bob_id = bob_g.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let charlie_id = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let david_id = david.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let eve_id = eve.with_wallet(|w| w.get_user_id().to_string()).unwrap();

    let standards = freetaler_map();
    let ft_toml = standards.values().next().unwrap().clone();
    let std_def = &FREETALER_STANDARD.0;
    let dead_anchor = [0xD0u8; 32];
    let repl_anchor = [0xE0u8; 32];

    // Part A: Clean deepest-chain dominance on DeadQuorumSwap + partial Tx_claim at guarantor!
    let v_clean = alice
        .create_new_voucher(
            &ft_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "80.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(dead_anchor),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    // Attach Bob as guarantor on v_clean
    let clean_a_local = find_local_id(&mut alice, &v_clean.voucher_id);
    let sig_req = alice
        .create_signing_request_bundle(
            &clean_a_local,
            human_money_core::models::secure_container::ContainerConfig::TargetDid(
                bob_id.clone(),
                human_money_core::models::secure_container::PrivacyMode::TrialDecryption,
            ),
            Some(pw),
        )
        .unwrap();
    let opened_req = bob_g
        .open_voucher_signing_request(&sig_req, Some(pw))
        .unwrap();
    let detached = bob_g
        .create_detached_signature_response_bundle(
            &opened_req,
            "guarantor",
            false,
            human_money_core::models::secure_container::ContainerConfig::TargetDid(
                alice_id.clone(),
                human_money_core::models::secure_container::PrivacyMode::TrialDecryption,
            ),
            Some(pw),
        )
        .unwrap();
    alice
        .process_and_attach_signature(&detached, &standards, None, Some(pw))
        .unwrap();

    // Transfer v_clean Alice -> Charlie (depth 1), then Charlie -> David (depth 2) AND test partial Tx_claim!
    let clean_a_local2 = find_local_id(&mut alice, &v_clean.voucher_id);
    let b_ac = make_transfer_bundle(
        &mut alice,
        &clean_a_local2,
        &charlie_id,
        "80.00",
        &standards,
        pw,
    );
    charlie
        .receive_bundle(&b_ac, &standards, None, Some(pw), false)
        .unwrap();
    let charlie_stale_local = find_local_id(&mut charlie, &v_clean.voucher_id);
    let charlie_stale_voucher = charlie
        .with_wallet(|w| {
            w.voucher_store.vouchers[&charlie_stale_local]
                .voucher
                .clone()
        })
        .unwrap();

    // Partial Tx_claim test (30.00 claimed at Bob guarantor -> change stays 50.00!)
    let claim_c_local = find_local_id(&mut charlie, &v_clean.voucher_id);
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
            &standards,
            None,
            Some(pw),
            false,
        )
        .unwrap();

    // Remaining 50.00 Charlie -> David (depth 2 -> deepest chain on remaining output!)
    let rem_c = find_local_id(&mut charlie, &v_clean.voucher_id);
    let b_cd = make_transfer_bundle(&mut charlie, &rem_c, &david_id, "50.00", &standards, pw);
    david
        .receive_bundle(&b_cd, &standards, None, Some(pw), false)
        .unwrap();
    let local_d = find_local_id(&mut david, &v_clean.voucher_id);
    let david_deep_voucher: Voucher = david
        .with_wallet(|w| w.voucher_store.vouchers[&local_d].voucher.clone())
        .unwrap();

    // Part B: Double-spending fraud voucher (Eve clones pre-spend state and spends same input to Charlie & David!)
    let v_fraud = alice
        .create_new_voucher(
            &ft_toml,
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id.clone()),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "100.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(dead_anchor),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let fraud_a_local = find_local_id(&mut alice, &v_fraud.voucher_id);
    let f_ae = make_transfer_bundle(
        &mut alice,
        &fraud_a_local,
        &eve_id,
        "100.00",
        &standards,
        pw,
    );
    eve.receive_bundle(&f_ae, &standards, None, Some(pw), false)
        .unwrap();
    let eve_pre_spend = eve
        .create_differential_backup(None, BackupProtection::MnemonicOnly, Some(pw))
        .unwrap();
    let eve_f_local = find_local_id(&mut eve, &v_fraud.voucher_id);
    let f_ec = make_transfer_bundle(
        &mut eve,
        &eve_f_local,
        &charlie_id,
        "100.00",
        &standards,
        pw,
    );
    let (mut eve_clone, _) = restore_wallet_from_diff(
        dir.path(),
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
        &standards,
        pw,
    );
    charlie
        .receive_bundle(&f_ec, &standards, None, Some(pw), false)
        .unwrap();
    david
        .receive_bundle(&f_ed, &standards, None, Some(pw), false)
        .unwrap();

    let c_fraud_local = find_local_id(&mut charlie, &v_fraud.voucher_id);
    let d_fraud_local = find_local_id(&mut david, &v_fraud.voucher_id);
    let v_fraud_c = charlie
        .with_wallet(|w| w.voucher_store.vouchers[&c_fraud_local].voucher.clone())
        .unwrap();
    let v_fraud_d = david
        .with_wallet(|w| w.voucher_store.vouchers[&d_fraud_local].voucher.clone())
        .unwrap();

    let opened_at = 1_760_000_000u64;
    let offer = DeadQuorumSwapOffer::create_and_sign(
        &ACTORS.alice.identity,
        dead_anchor,
        repl_anchor,
        opened_at,
        DEAD_QUORUM_CLAIM_WINDOW_SECS,
        0,
    )
    .unwrap();
    let offer_digest = offer.verify().unwrap();

    let make_sub = |v: Voucher, claimant: &str| DeadQuorumClaimSubmission {
        swap_pow_nonce: solve_swap_ticket_pow(
            &offer_digest,
            &v.voucher_id,
            &v.transactions.last().unwrap().t_id,
            claimant,
            0,
            0,
            100,
        )
        .unwrap(),
        voucher: v,
        claimant_did: claimant.to_string(),
        quorum_certificates: vec![],
    };

    let submissions = vec![
        // Clean voucher: stale Charlie (depth 1) vs honest deepest holder David (depth 2)
        make_sub(charlie_stale_voucher, &charlie_id),
        make_sub(david_deep_voucher, &david_id),
        // Fraud voucher: Eve double-spent same input to Charlie & David -> SST V4 offender exposed!
        make_sub(v_fraud_c, &charlie_id),
        make_sub(v_fraud_d, &david_id),
    ];

    let adj = adjudicate_dead_quorum_claims(
        &offer,
        None,
        std_def,
        &submissions,
        &ACTORS.alice.identity,
        opened_at + DEAD_QUORUM_CLAIM_WINDOW_SECS + 1,
    )
    .unwrap();

    // Clean voucher: only deepest claim (David, 50.00) approved, stale Charlie (80.00) rejected!
    assert_eq!(adj.approved.len(), 1);
    assert_eq!(adj.approved[0].claimant_did, david_id);
    assert_eq!(adj.approved[0].approved_amount, "50.00");
    assert!(
        adj.rejected
            .iter()
            .any(|r| r.claimant_did == charlie_id && r.reason.contains("superseded")),
        "stale claim must be rejected by deepest-chain dominance"
    );
    // Fraud voucher: SST V4 exposes offender Eve in double_spend_proofs!
    assert!(
        !adj.double_spend_proofs.is_empty(),
        "SST V4 must extract ProofOfDoubleSpend from conflicting depth claims"
    );
    let eve_pk = human_money_core::services::crypto::get_pubkey_from_user_id(&eve_id)
        .unwrap()
        .to_bytes();
    assert!(adj.double_spend_proofs.iter().any(|p| {
        human_money_core::services::crypto::get_pubkey_from_user_id(&p.offender_id)
            .is_ok_and(|k| k.to_bytes() == eve_pk)
    }));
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
    let bob_did = bob.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let charlie_did = charlie
        .with_wallet(|w| w.get_user_id().to_string())
        .unwrap();
    let standards = freetaler_map();
    let retain_q = encode_quarter(2035, 4).unwrap();
    let nonce = b"g3-07-drawer";
    let creator_mig_sk = actor_mig_sk(&ACTORS.alice, nonce);

    // Rev 1: [s1, s2], Q = 2 (no standby successors needed when creator signs)
    let rev1 = AnchorManifest {
        revision: 1,
        threshold: 2,
        servers: vec![
            s1.server_entry(NominatedBy::Creator),
            s2.server_entry(NominatedBy::Creator),
        ],
        successors: vec![],
        authority: AnchorAuthority {
            creator_mig_pub: creator_mig_sk.verifying_key().to_bytes(),
            guarantor_mig_pubs: vec![],
        },
        migration_chain: vec![],
        issued_at_ms: 1_760_000_000_000,
        retain_until_quarter: retain_q,
    };
    let anchor_id = rev1.rev1_anchor_id().unwrap();
    let tickets = vec![
        s1.acquire_ticket(anchor_id, retain_q).await,
        s2.acquire_ticket(anchor_id, retain_q).await,
    ];
    alice
        .register_l2_anchor_template_with_nonce(rev1.clone(), tickets, Some(nonce), Some(pw))
        .unwrap();

    // Alice issues voucher & hands it offline to Bob BEFORE any rotation (drawer find!)
    let alice_id = alice.with_wallet(|w| w.get_user_id().to_string()).unwrap();
    let voucher = alice
        .create_new_voucher(
            standards.values().next().unwrap(),
            NewVoucherData {
                creator_profile: PublicProfile {
                    id: Some(alice_id),
                    ..Default::default()
                },
                nominal_value: ValueDefinition {
                    amount: "75.00".into(),
                    ..Default::default()
                },
                validity_duration: Some("P2Y".into()),
                layer2_anchor: Some(anchor_id),
                ..Default::default()
            },
            Some(pw),
        )
        .unwrap();
    let a_local = find_local_id(&mut alice, &voucher.voucher_id);
    let b_ab = make_transfer_bundle(&mut alice, &a_local, &bob_did, "75.00", &standards, pw);
    bob.receive_bundle(&b_ab, &standards, None, Some(pw), false)
        .unwrap();

    // Rev 1 [s1, s2] -> Rev 2 [s2, s3]
    let p12 = build_creator_rotation_proposal(
        anchor_id,
        &rev1,
        2,
        vec![
            s2.server_entry(NominatedBy::Creator),
            s3.server_entry(NominatedBy::Creator),
        ],
        vec![],
        unix_now_secs(),
        &creator_mig_sk,
    )
    .unwrap();
    let rev2 = {
        let mut map = HashMap::new();
        for srv in [&s1, &s2, &s3] {
            map.insert(srv.lock_pub, srv);
        }
        execute_live_rotation(anchor_id, &rev1, &p12, &[&s1, &s2], &map, &[]).await
    };
    s1.stop();

    // Rev 2 [s2, s3] -> Rev 3 [s3, s4]
    let p23 = build_creator_rotation_proposal(
        anchor_id,
        &rev2,
        2,
        vec![
            s3.server_entry(NominatedBy::Creator),
            s4.server_entry(NominatedBy::Creator),
        ],
        vec![],
        unix_now_secs(),
        &creator_mig_sk,
    )
    .unwrap();
    let rev3 = {
        let mut map = HashMap::new();
        for srv in [&s2, &s3, &s4] {
            map.insert(srv.lock_pub, srv);
        }
        execute_live_rotation(anchor_id, &rev2, &p23, &[&s2, &s3], &map, &[]).await
    };
    s2.stop();

    // Rev 3 [s3, s4] -> Rev 4 [s4, s5]
    let p34 = build_creator_rotation_proposal(
        anchor_id,
        &rev3,
        2,
        vec![
            s4.server_entry(NominatedBy::Creator),
            s5.server_entry(NominatedBy::Creator),
        ],
        vec![],
        unix_now_secs(),
        &creator_mig_sk,
    )
    .unwrap();
    let rev4 = {
        let mut map = HashMap::new();
        for srv in [&s3, &s4, &s5] {
            map.insert(srv.lock_pub, srv);
        }
        execute_live_rotation(anchor_id, &rev3, &p34, &[&s3, &s4], &map, &[]).await
    };
    s3.stop();

    // Verify all Rev 1..3 original servers except active s4/s5 are dead, and Rev 4 is served at /anchors/<id>.bin
    let (bin_code, bin_bytes) = s4.get_manifest_bin(&anchor_id).await;
    assert_eq!(bin_code, 200);
    let discovered_rev4: AnchorManifest = serde_json::from_slice(&bin_bytes).unwrap();
    assert_eq!(discovered_rev4.revision, 4);
    assert_eq!(discovered_rev4.migration_chain.len(), 3);
    assert!(discovered_rev4.verify_anchor_id(&anchor_id).is_ok());
    let _ = rev4;

    // Drawer find! Bob spends old Rev 1 voucher to Charlie after upgrading to Rev 4!
    let local_b = find_local_id(&mut bob, &voucher.voucher_id);
    let b_bc = make_transfer_bundle(&mut bob, &local_b, &charlie_did, "75.00", &standards, pw);
    charlie
        .update_l2_anchor_manifest(discovered_rev4.clone(), Some(pw))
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
