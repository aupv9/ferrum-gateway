//! FR-16 / F-024..F-028 provider tests against the in-test fake API server.

mod fake_api;

use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use ferrum_config::TlsAssets;
use ferrum_k8s_provider::{
    Initial, ObjectRef, PodIdentity, ServeConfig, Target, Timing,
    contract::{Asset, FORMAT, SecretMeta, digest, encode_secret, listener_hash},
    serve,
};
use ferrum_model::Config;
use serde_json::{Value, json};

use fake_api::{FakeApi, NS, SECRET, STATUS};

const POD: &str = "pod-a";

#[derive(Default)]
struct MockTarget {
    installs: Mutex<Vec<u64>>,
    preflights: Mutex<usize>,
    fail_install: Mutex<Option<String>>,
    rejected: Mutex<usize>,
}

impl Target for MockTarget {
    fn preflight(&self, _: &Config, _: &TlsAssets) -> Result<(), String> {
        *self.preflights.lock().unwrap() += 1;
        Ok(())
    }

    fn install(&self, revision: u64, _: &Config, _: &TlsAssets) -> Result<(), String> {
        if let Some(message) = self.fail_install.lock().unwrap().clone() {
            return Err(message);
        }
        self.installs.lock().unwrap().push(revision);
        Ok(())
    }

    fn record_rejected(&self) {
        *self.rejected.lock().unwrap() += 1;
    }
}

impl MockTarget {
    fn installed(&self) -> Vec<u64> {
        self.installs.lock().unwrap().clone()
    }
}

fn config_json(bind: &str, route_id: &str) -> Value {
    json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": bind, "protocol": "http"}],
        "routes": [{"id": route_id, "listener": "http", "host": "example.com", "pathPrefix": "/", "upstream": "u"}],
        "upstreams": [{"id": "u", "endpoints": [{"address": "127.0.0.1:9", "weight": 1}]}],
    })
}

fn config(bind: &str, route_id: &str) -> Config {
    serde_json::from_value(config_json(bind, route_id)).unwrap()
}

fn secret_for(cfg: &Config, revision: u64, assets: &[Asset]) -> BTreeMap<String, Vec<u8>> {
    let meta = SecretMeta {
        format: FORMAT,
        revision,
        digest: digest(&serde_json::to_vec(cfg).unwrap(), assets),
        listener_hash: listener_hash(cfg),
        generation: 1,
    };
    encode_secret(&meta, cfg, assets).unwrap()
}

struct Harness {
    api: FakeApi,
    target: Arc<MockTarget>,
    dir: tempfile::TempDir,
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

const BIND: &str = "127.0.0.1:18080";

async fn start_with(timing: Timing) -> Harness {
    let api = FakeApi::start().await;
    api.create_configmap();
    let cfg = config(BIND, "r1");
    let data = secret_for(&cfg, 1, &[]);
    api.set_secret(&data);
    let dir = tempfile::tempdir().unwrap();
    let boot_dir = dir.path().join("rev-1");
    std::fs::create_dir_all(&boot_dir).unwrap();
    let meta = SecretMeta {
        format: FORMAT,
        revision: 1,
        digest: digest(&serde_json::to_vec(&cfg).unwrap(), &[]),
        listener_hash: listener_hash(&cfg),
        generation: 1,
    };
    let target = Arc::new(MockTarget::default());
    let (stop, rx) = tokio::sync::watch::channel(false);
    let serve_cfg = ServeConfig {
        secret: ObjectRef {
            namespace: NS.into(),
            name: SECRET.into(),
        },
        status: Some(ObjectRef {
            namespace: NS.into(),
            name: STATUS.into(),
        }),
        pod: Some(PodIdentity {
            name: POD.into(),
            namespace: NS.into(),
            uid: "uid-a".into(),
        }),
        run_dir: dir.path().to_path_buf(),
        timing,
    };
    let initial = Initial {
        revision: 1,
        digest: meta.digest.clone(),
        listener_hash: meta.listener_hash.clone(),
        dir: boot_dir,
    };
    let task = tokio::spawn(serve(api.client(), serve_cfg, target.clone(), initial, rx));
    Harness {
        api,
        target,
        dir,
        stop,
        task,
    }
}

fn fast() -> Timing {
    Timing {
        heartbeat: Duration::from_secs(30),
        min_ack_interval: Duration::from_millis(50),
    }
}

async fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..200 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

impl Harness {
    async fn wait_ack(&self, what: &str, pred: impl Fn(&Value) -> bool) -> Value {
        let mut last = None;
        for _ in 0..200 {
            if let Some(v) = self.api.ack(POD) {
                if pred(&v) {
                    return v;
                }
                last = Some(v);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("timed out waiting for ack: {what}; last = {last:?}");
    }

    async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_boot_ack_and_new_revision_applied() {
    let h = start_with(fast()).await;
    let ack = h.wait_ack("boot ack", |a| a["appliedRevision"] == 1).await;
    assert_eq!(ack["result"], "applied");
    assert_eq!(ack["podUid"], "uid-a");
    assert_eq!(ack["format"], 1);
    assert!(ack["observedAt"].as_str().unwrap().ends_with('Z'));
    // The boot Secret re-delivered by the initial list is not re-applied.
    assert!(h.target.installed().is_empty());

    h.api.set_secret(&secret_for(&config(BIND, "r2"), 2, &[]));
    let ack = h
        .wait_ack("rev 2 applied", |a| a["appliedRevision"] == 2)
        .await;
    assert_eq!(ack["desiredRevision"], 2);
    assert_eq!(ack["result"], "applied");
    assert_eq!(h.target.installed(), vec![2]);
    // Only this pod's key is ever patched.
    assert!(
        h.api
            .patch_key_sets()
            .iter()
            .all(|k| k == &vec![POD.to_string()])
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_invalid_config_is_nacked_and_last_good_kept() {
    let h = start_with(fast()).await;
    h.wait_ack("boot", |a| a["appliedRevision"] == 1).await;
    // Route references an unknown upstream: decodes, fails validation.
    let mut bad = config_json(BIND, "r2");
    bad["routes"][0]["upstream"] = json!("missing");
    let bad: Config = serde_json::from_value(bad).unwrap();
    h.api.set_secret(&secret_for(&bad, 2, &[]));
    let ack = h.wait_ack("nack", |a| a["result"] == "rejected").await;
    assert_eq!(ack["reason"], "invalid-config");
    assert_eq!(ack["appliedRevision"], 1);
    assert_eq!(ack["desiredRevision"], 2);
    assert!(ack["message"].as_str().unwrap().len() <= 512);
    assert!(h.target.installed().is_empty());
    // Integration: a revision refused before install is counted as a reload failure (once).
    assert_eq!(
        *h.target.rejected.lock().unwrap(),
        1,
        "fr16_reload_metric_parity"
    );
    // The rejected revision's directory (possible key material) is gone.
    assert!(!h.dir.path().join("rev-2").exists());

    // A later good revision applies and clears the NACK.
    h.api.set_secret(&secret_for(&config(BIND, "r3"), 3, &[]));
    let ack = h.wait_ack("rev 3", |a| a["appliedRevision"] == 3).await;
    assert_eq!(ack["result"], "applied");
    assert!(ack["reason"].is_null());
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_corrupt_secret_nacks_then_restore_heals() {
    let h = start_with(fast()).await;
    h.wait_ack("boot", |a| a["appliedRevision"] == 1).await;
    let good = secret_for(&config(BIND, "r1"), 1, &[]);
    let mut corrupt = good.clone();
    corrupt.get_mut("config.json.gz").unwrap().truncate(5);
    h.api.set_secret(&corrupt);
    let ack = h.wait_ack("nack", |a| a["result"] == "rejected").await;
    assert_eq!(ack["reason"], "invalid-config");
    assert_eq!(ack["appliedRevision"], 1);
    // The controller restores the desired content: same revision, same digest as applied.
    h.api.set_secret(&good);
    let ack = h.wait_ack("healed", |a| a["result"] == "applied").await;
    assert_eq!(ack["appliedRevision"], 1);
    assert_eq!(ack["desiredRevision"], 1);
    assert!(h.target.installed().is_empty());
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_listener_change_requires_restart_and_is_not_installed() {
    let h = start_with(fast()).await;
    h.wait_ack("boot", |a| a["appliedRevision"] == 1).await;
    h.api
        .set_secret(&secret_for(&config("127.0.0.1:18081", "r2"), 2, &[]));
    let ack = h.wait_ack("restart", |a| a["result"] == "rejected").await;
    assert_eq!(ack["reason"], "restart-required");
    assert_eq!(ack["appliedRevision"], 1);
    assert_eq!(ack["desiredRevision"], 2);
    // The ACK carries the hash this process booted with, so the controller can compare.
    assert_eq!(ack["listenerHash"], listener_hash(&config(BIND, "r1")));
    assert!(h.target.installed().is_empty());
    assert_eq!(*h.target.preflights.lock().unwrap(), 0);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_plane_immutables_error_maps_to_restart_required() {
    let h = start_with(fast()).await;
    h.wait_ack("boot", |a| a["appliedRevision"] == 1).await;
    *h.target.fail_install.lock().unwrap() =
        Some("limits.maxInFlight changed; restart the process".into());
    h.api.set_secret(&secret_for(&config(BIND, "r2"), 2, &[]));
    let ack = h.wait_ack("restart", |a| a["result"] == "rejected").await;
    assert_eq!(ack["reason"], "restart-required");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_stale_and_duplicate_revisions_are_ignored() {
    let h = start_with(fast()).await;
    h.wait_ack("boot", |a| a["appliedRevision"] == 1).await;
    h.api.set_secret(&secret_for(&config(BIND, "r5"), 5, &[]));
    h.wait_ack("rev 5", |a| a["appliedRevision"] == 5).await;
    // Older revision with different content: ignored.
    h.api.set_secret(&secret_for(&config(BIND, "r4"), 4, &[]));
    // Same content under a newer revision number: nothing installed, but the revision is ACKed
    // (the controller restored the Secret after a NACK and waits for this revision).
    h.api.set_secret(&secret_for(&config(BIND, "r5"), 6, &[]));
    h.wait_ack("rev 6 same digest", |a| a["appliedRevision"] == 6)
        .await;
    assert_eq!(h.target.installed(), vec![5]);
    let ack = h.api.ack(POD).unwrap();
    assert_eq!(ack["appliedRevision"], 6);
    assert_eq!(ack["result"], "applied");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_heartbeat_resends_without_changes() {
    let h = start_with(Timing {
        heartbeat: Duration::from_millis(200),
        min_ack_interval: Duration::from_millis(50),
    })
    .await;
    h.wait_ack("boot", |a| a["appliedRevision"] == 1).await;
    let before = h.api.ack_count(POD);
    eventually("heartbeats", || h.api.ack_count(POD) >= before + 3).await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_acks_are_coalesced() {
    let h = start_with(Timing {
        heartbeat: Duration::from_secs(30),
        min_ack_interval: Duration::from_millis(400),
    })
    .await;
    h.wait_ack("boot", |a| a["appliedRevision"] == 1).await;
    let before = h.api.ack_count(POD);
    for rev in 2..=6 {
        h.api
            .set_secret(&secret_for(&config(BIND, &format!("r{rev}")), rev, &[]));
    }
    h.wait_ack("rev 6", |a| a["appliedRevision"] == 6).await;
    // Five applies produced far fewer than five writes.
    assert!(
        h.api.ack_count(POD) - before <= 3,
        "{}",
        h.api.ack_count(POD) - before
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_secret_deleted_keeps_serving_and_recreate_applies() {
    let h = start_with(fast()).await;
    h.wait_ack("boot", |a| a["appliedRevision"] == 1).await;
    h.api.delete_secret();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!h.task.is_finished());
    assert_eq!(h.api.ack(POD).unwrap()["appliedRevision"], 1);
    h.api.set_secret(&secret_for(&config(BIND, "r9"), 9, &[]));
    h.wait_ack("rev 9", |a| a["appliedRevision"] == 9).await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_watch_loss_resumes_and_relists() {
    let h = start_with(fast()).await;
    h.wait_ack("boot", |a| a["appliedRevision"] == 1).await;

    // Connection loss: the update made while disconnected is replayed on re-watch.
    h.api.drop_watchers();
    h.api.set_secret(&secret_for(&config(BIND, "r2"), 2, &[]));
    h.wait_ack("rev 2 after reconnect", |a| a["appliedRevision"] == 2)
        .await;

    // History expired (410): the client lists again and still converges.
    let lists = h.api.list_requests();
    h.api.expire_history();
    h.api.drop_watchers();
    h.api.set_secret(&secret_for(&config(BIND, "r3"), 3, &[]));
    h.wait_ack("rev 3 after relist", |a| a["appliedRevision"] == 3)
        .await;
    assert!(h.api.list_requests() > lists);
    assert!(h.api.watch_requests() >= 3);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_ack_write_failure_is_retried() {
    let h = start_with(fast()).await;
    h.wait_ack("boot", |a| a["appliedRevision"] == 1).await;
    h.api.fail_next_patches(3);
    h.api.set_secret(&secret_for(&config(BIND, "r2"), 2, &[]));
    h.wait_ack("rev 2 acked after failures", |a| a["appliedRevision"] == 2)
        .await;
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn fr16_assets_are_private_and_old_revisions_pruned() {
    let h = start_with(fast()).await;
    h.wait_ack("boot", |a| a["appliedRevision"] == 1).await;
    // A JWKS file asset that is not JSON: an asset error, and nothing is left on disk.
    let asset = Asset::new(b"not json".to_vec());
    let mut cfg = config_json(BIND, "r2");
    cfg["routes"][0]["auth"] = json!({"jwt": {"issuers": ["i"], "audiences": ["a"],
        "algorithms": ["RS256"],
        "jwks": {"file": format!("assets/{}", asset.id)}}});
    let bad: Config = serde_json::from_value(cfg).unwrap();
    h.api
        .set_secret(&secret_for(&bad, 2, std::slice::from_ref(&asset)));
    let ack = h
        .wait_ack("rev 2 rejected", |a| a["desiredRevision"] == 2)
        .await;
    assert_eq!(ack["result"], "rejected");
    assert_eq!(ack["reason"], "asset-error");
    assert!(!h.dir.path().join("rev-2").exists());
    for rev in 3..=5 {
        h.api
            .set_secret(&secret_for(&config(BIND, &format!("r{rev}")), rev, &[]));
        h.wait_ack("applied", |a| a["appliedRevision"] == rev).await;
    }
    let mut dirs: Vec<String> = std::fs::read_dir(h.dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("rev-"))
        .collect();
    dirs.sort();
    // Current (5) and previous (4) only.
    assert_eq!(dirs, vec!["rev-4".to_string(), "rev-5".to_string()]);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&h.dir.path().join("rev-5")), 0o700);
    assert_eq!(mode(&h.dir.path().join("rev-5/ferrum.json")), 0o600);
    h.shutdown().await;
}
