//! Secret watch loop and ACK writer.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use ferrum_config::TlsAssets;
use ferrum_model::Config;
use ferrum_proxy::ProxyPlane;
use futures::StreamExt;
use k8s_openapi::api::core::v1::{ConfigMap, Secret};
use kube::{
    Api, Client,
    api::{Patch, PatchParams},
    runtime::{WatchStreamExt, watcher, watcher::Event},
};
use tokio::sync::watch;

use crate::{
    ObjectRef,
    state::{self, AckState, Verdict},
};

const API_TIMEOUT: Duration = Duration::from_secs(10);

/// The data plane as the provider sees it: the same two calls SIGHUP and the admin API use.
pub trait Target: Send + Sync + 'static {
    /// `assets`: the TLS material read when `config` was loaded and validated.
    fn preflight(&self, config: &Config, assets: &TlsAssets) -> Result<(), String>;
    fn install(&self, revision: u64, config: &Config, assets: &TlsAssets) -> Result<(), String>;
    /// A revision refused before `install` (materialise, load, preflight): counted in
    /// `reload_total{result="failure"}` for parity with SIGHUP. `install` counts its own outcome.
    fn record_rejected(&self) {}
}

impl Target for ProxyPlane {
    fn preflight(&self, config: &Config, assets: &TlsAssets) -> Result<(), String> {
        self.preflight_with_assets(config, Some(assets))
    }

    fn install(&self, revision: u64, config: &Config, assets: &TlsAssets) -> Result<(), String> {
        self.install_with_assets(revision, config, Some(assets))
    }

    fn record_rejected(&self) {
        self.record_reload(false);
    }
}

/// Pod identity from the downward API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodIdentity {
    pub name: String,
    pub namespace: String,
    pub uid: String,
}

impl PodIdentity {
    /// `FERRUM_POD_NAME`, `FERRUM_POD_NAMESPACE`, `FERRUM_POD_UID`; all three or none.
    pub fn from_env() -> Option<Self> {
        let get = |key: &str| std::env::var(key).ok().filter(|v| !v.is_empty());
        Some(Self {
            name: get("FERRUM_POD_NAME")?,
            namespace: get("FERRUM_POD_NAMESPACE")?,
            uid: get("FERRUM_POD_UID")?,
        })
    }
}

/// Timers (overridable so tests do not wait 30 s).
#[derive(Clone, Debug)]
pub struct Timing {
    pub heartbeat: Duration,
    /// Minimum spacing between ACK writes (coalescing window).
    pub min_ack_interval: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            heartbeat: Duration::from_secs(30),
            min_ack_interval: Duration::from_secs(1),
        }
    }
}

#[derive(Clone, Debug)]
pub struct ServeConfig {
    pub secret: ObjectRef,
    pub status: Option<ObjectRef>,
    pub pod: Option<PodIdentity>,
    pub run_dir: PathBuf,
    pub timing: Timing,
}

/// What the process booted with.
#[derive(Clone, Debug)]
pub struct Initial {
    pub revision: u64,
    pub digest: String,
    pub listener_hash: String,
    pub dir: PathBuf,
}

/// In-cluster client; falls back to `KUBECONFIG` (used by tests and local runs).
pub async fn make_client() -> Result<Client, String> {
    let config = kube::Config::infer().await.map_err(|e| e.to_string())?;
    Client::try_from(config).map_err(|e| e.to_string())
}

pub(crate) struct AckWriter {
    api: Api<ConfigMap>,
    name: String,
    pod: String,
}

impl AckWriter {
    pub fn new(client: Client, status: &ObjectRef, pod: &crate::PodIdentity) -> Self {
        Self {
            api: Api::namespaced(client, &status.namespace),
            name: status.name.clone(),
            pod: pod.name.clone(),
        }
    }

    /// Merge-patches only this pod's key.
    pub async fn write(&self, record: &ferrum_k8s_contract::AckRecord) -> Result<(), String> {
        let json = serde_json::to_string(record).map_err(|e| e.to_string())?;
        let patch = serde_json::json!({ "data": { self.pod.clone(): json } });
        let params = PatchParams::default();
        let body = Patch::Merge(&patch);
        let call = self.api.patch(&self.name, &params, &body);
        match tokio::time::timeout(API_TIMEOUT, call).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err("timed out".to_owned()),
        }
    }
}

/// Watches the config Secret until `shutdown` and applies each new revision. Keeps serving the
/// last good configuration on any failure, including deletion of the Secret.
pub async fn serve<T: Target>(
    client: Client,
    cfg: ServeConfig,
    target: Arc<T>,
    initial: Initial,
    shutdown: watch::Receiver<bool>,
) {
    let writer = match (&cfg.status, &cfg.pod) {
        (Some(status), Some(pod)) => Some(AckWriter::new(client.clone(), status, pod)),
        _ => None,
    };
    let uid = cfg.pod.as_ref().map(|p| p.uid.as_str()).unwrap_or_default();
    let mut ack = AckState::booted(
        uid,
        initial.revision,
        &initial.digest,
        &initial.listener_hash,
    );
    let mut dirs: Vec<PathBuf> = vec![initial.dir.clone()];

    let secrets: Api<Secret> = Api::namespaced(client, &cfg.secret.namespace);
    let selector = format!("metadata.name={}", cfg.secret.name);
    let stream = watcher(secrets, watcher::Config::default().fields(&selector)).default_backoff();
    let mut stream = std::pin::pin!(stream);

    let mut stop = {
        let mut shutdown = shutdown;
        Box::pin(async move {
            let _ = shutdown.wait_for(|stopping| *stopping).await;
        })
    };
    let mut heartbeat = tokio::time::interval(cfg.timing.heartbeat);
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut flush = tokio::time::interval(cfg.timing.min_ack_interval);
    flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut dirty = true; // boot ACK
    let mut last_error_logged = false;
    let mut last_write: Option<Instant> = None;

    loop {
        tokio::select! {
            _ = &mut stop => return,
            _ = heartbeat.tick() => dirty = true,
            _ = flush.tick() => {
                let Some(writer) = &writer else { continue };
                if !dirty {
                    continue;
                }
                if last_write.is_some_and(|at| at.elapsed() < cfg.timing.min_ack_interval) {
                    continue;
                }
                last_write = Some(Instant::now());
                match writer.write(&ack.record()).await {
                    Ok(()) => {
                        dirty = false;
                        last_error_logged = false;
                    }
                    Err(error) => {
                        if !last_error_logged {
                            eprintln!("ferrum: writing ack failed (will retry): {error}");
                            last_error_logged = true;
                        }
                    }
                }
            }
            event = stream.next() => {
                let Some(event) = event else { return };
                match event {
                    Ok(Event::InitApply(secret) | Event::Apply(secret)) => {
                        let data = state::secret_data(&secret);
                        let verdict = apply(&target, &cfg.run_dir, &ack, data).await;
                        if let Verdict::Applied { dir, .. } = &verdict {
                            dirs.push(dir.clone());
                            // Keep the current and the previous revision directories.
                            if dirs.len() > 2 {
                                let keep = dirs.split_off(dirs.len() - 2);
                                dirs = keep;
                            }
                            let root = cfg.run_dir.clone();
                            let keep = dirs.clone();
                            let _ = tokio::task::spawn_blocking(move || state::prune(&root, &keep)).await;
                        }
                        if let Verdict::Rejected(failure) = &verdict {
                            eprintln!("ferrum: config revision rejected ({}): {}", failure.reason, failure.message);
                        }
                        if ack.absorb(&verdict) {
                            dirty = true;
                        }
                    }
                    Ok(Event::InitDone) => dirty = true,
                    Ok(Event::Init) => {}
                    Ok(Event::Delete(_)) => {
                        eprintln!("ferrum: config secret deleted; keeping the last applied configuration");
                    }
                    Err(error) => {
                        eprintln!("ferrum: secret watch: {error}");
                    }
                }
            }
        }
    }
}

async fn apply<T: Target>(
    target: &Arc<T>,
    root: &std::path::Path,
    ack: &AckState,
    data: std::collections::BTreeMap<String, Vec<u8>>,
) -> Verdict {
    let target = Arc::clone(target);
    let root = root.to_path_buf();
    let boot_listener_hash = ack.boot_listener_hash.clone();
    let applied_revision = ack.applied_revision;
    let applied_digest = ack.applied_digest.clone();
    let rejected_digest = ack.rejected_digest.clone();
    let joined = tokio::task::spawn_blocking(move || {
        let snapshot = state::Snapshot {
            boot_listener_hash: &boot_listener_hash,
            applied_revision,
            applied_digest: &applied_digest,
            rejected_digest: rejected_digest.as_deref(),
        };
        state::process(target.as_ref(), &root, &snapshot, &data)
    })
    .await;
    match joined {
        Ok(verdict) => verdict,
        Err(error) => Verdict::Rejected(state::Failure {
            reason: state::REASON_INTERNAL,
            message: format!("apply task failed: {error}"),
            revision: None,
            digest: None,
        }),
    }
}
