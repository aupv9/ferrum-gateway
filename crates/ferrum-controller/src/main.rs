//! `ferrum-controller`: wiring, signal handling, exit on lost leadership (design section 8).

use std::net::{IpAddr, Ipv4Addr};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use ferrum_controller::api::{Kind, KubeApi, RealApi};
use ferrum_controller::config::{Config, ParseError, USAGE};
use ferrum_controller::fence::{Fence, FencedApi};
use ferrum_controller::health::{self, Metrics};
use ferrum_controller::leader::{Elector, LeaderConfig};
use ferrum_controller::policy::{PolicyHandle, policy_from_configmap};
use ferrum_controller::queue::{QueueConfig, WorkQueue};
use ferrum_controller::reconcile::{ReconcileError, Reconciler, Settings};
use ferrum_controller::status::StatusWriter;
use ferrum_controller::stores::{Events, Index, Key, Live, Stores, Synced, spawn_watchers};
use ferrum_controller::util::SystemClock;
use ferrum_gwapi::Options;
use tracing_subscriber::EnvFilter;

/// Linux: jemalloc instead of glibc malloc. glibc keeps the peak working set of every config apply / reconcile
/// resident in per-thread arenas (measured in docs/benchmarks/memory.md); jemalloc decays and returns it.
#[cfg(target_os = "linux")]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

const WORKERS: usize = 4;
const RESYNC: Duration = Duration::from_secs(600);

fn init_tracing(json: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let b = tracing_subscriber::fmt().with_env_filter(filter);
    if json {
        b.json().init();
    } else {
        b.init();
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match Config::parse(&args, &|k| std::env::var(k).ok()) {
        Ok(c) => c,
        Err(ParseError::Help) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(ParseError::Usage(m)) => {
            eprintln!("ferrum-controller: {m}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    init_tracing(cfg.json_logs);
    match run(cfg).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "fatal");
            ExitCode::FAILURE
        }
    }
}

fn identity() -> String {
    let base = std::env::var("POD_NAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "ferrum-controller".into());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{base}_{nanos:08x}")
}

async fn wait_for_signal() {
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "cannot install SIGTERM handler");
            let _ = tokio::signal::ctrl_c().await;
            return;
        }
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
}

async fn run(cfg: Config) -> Result<(), String> {
    // FR-19 distributed rate limit policy: read once, before anything touches the cluster. A
    // missing, unreadable or invalid file (or tenant budgets without tenancy) exits 1; the view is
    // immutable for the life of the process (a change rolls the controller, Helm checksum).
    let rate_limits = cfg
        .load_rate_limit_policy()
        .map_err(|e| format!("--rate-limit-policy: {e}"))?;
    if let Some(p) = &rate_limits {
        tracing::info!(
            backends = p.backends.len(),
            policies = p.policies.len(),
            targets = p.target_count(),
            "distributed rate limit policy loaded"
        );
    }
    // JWT policy: same rules. Without it the bound routes would be published unauthenticated.
    let jwt = cfg
        .load_jwt_policy()
        .map_err(|e| format!("--jwt-policy: {e}"))?;
    if let Some(p) = &jwt {
        tracing::info!(
            policies = p.policies.len(),
            targets = p.target_count(),
            "JWT policy loaded"
        );
    }
    tracing::info!(
        controller = %cfg.controller_name,
        class = %cfg.class_name,
        namespace = %cfg.namespace,
        leader_election = cfg.leader_election,
        replicas = cfg.default_replicas,
        "starting ferrum-controller"
    );
    let client = kube::Client::try_default()
        .await
        .map_err(|e| format!("kubernetes client: {e}"))?;
    let raw_api: Arc<dyn KubeApi> = Arc::new(RealApi::new(client.clone()));
    // Every write of the workers goes through the fence: a replica that is not (or can no longer
    // prove it is) the leader issues no Secret, status or provisioning write. The elector uses
    // the raw API: the Lease is how leadership is decided.
    let fence = Arc::new(if cfg.leader_election {
        Fence::new()
    } else {
        Fence::unconditional()
    });
    let api: Arc<dyn KubeApi> = Arc::new(FencedApi::new(raw_api.clone(), fence.clone()));
    let clock = Arc::new(SystemClock);
    let metrics = Arc::new(Metrics::default());
    if let Some(p) = &rate_limits {
        metrics.set_ratelimit_policy(Some(p.target_count()));
    }
    if let Some(p) = &jwt {
        metrics.set_jwt_policy(Some(p.target_count()));
    }

    let listener = health::bind(cfg.metrics_addr)
        .await
        .map_err(|e| format!("binding {}: {e}", cfg.metrics_addr))?;
    tokio::spawn(health::serve(listener, metrics.clone()));

    // Multi-tenancy policy: loaded before anything is translated. Absent or invalid at boot is
    // fatal (never a weaker mode than the platform asked for); later changes keep the last good.
    let policy: Option<Arc<PolicyHandle>> = match &cfg.tenancy_configmap {
        None => None,
        Some((ns, name)) => {
            let value = raw_api
                .get(Kind::ConfigMap, Some(ns), name)
                .await
                .map_err(|e| format!("reading the tenancy ConfigMap {ns}/{name}: {e}"))?
                .ok_or_else(|| format!("the tenancy ConfigMap {ns}/{name} does not exist"))?;
            let cm: k8s_openapi::api::core::v1::ConfigMap = serde_json::from_value(value)
                .map_err(|e| format!("the tenancy ConfigMap {ns}/{name} is malformed: {e}"))?;
            let initial = policy_from_configmap(&cm)
                .map_err(|e| format!("the tenancy policy {ns}/{name} is invalid: {e}"))?;
            tracing::info!(configmap = %format!("{ns}/{name}"), tenants = initial.tenants.len(), "tenancy enabled");
            Some(Arc::new(PolicyHandle::new(initial, metrics.clone())))
        }
    };

    let (stores, writers) = Stores::new();
    let stores = Arc::new(stores);
    let queue: Arc<WorkQueue<Key>> = Arc::new(WorkQueue::new(QueueConfig {
        debounce: Duration::from_millis(cfg.debounce_ms),
        ..QueueConfig::default()
    }));
    let index = Arc::new(Index::default());
    let live = Arc::new(Live::default());
    let mut events = Events::new(stores.clone(), index.clone(), live.clone(), queue.clone());
    if let Some(p) = &policy {
        events = events.with_policy(p.clone());
    }
    let events = Arc::new(events);
    let synced = Arc::new(Synced::default());
    spawn_watchers(&client, writers, &events, &synced);
    if let Some((ns, name)) = &cfg.tenancy_configmap {
        ferrum_controller::stores::spawn_policy_watch(&client, ns, name, &events, &synced);
    }

    {
        let (synced, metrics) = (synced.clone(), metrics.clone());
        tokio::spawn(async move {
            while !synced.all_done() {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            metrics.set_ready(true);
            tracing::info!("informers synced");
        });
    }
    {
        let (queue, metrics) = (queue.clone(), metrics.clone());
        tokio::spawn(async move {
            loop {
                metrics.set_queue_depth(queue.len());
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }

    let writer = Arc::new(StatusWriter::new(
        api.clone(),
        clock.clone(),
        metrics.clone(),
        cfg.controller_name.clone(),
    ));
    let opts = Options {
        controller_name: cfg.controller_name.clone(),
        supported_features: cfg.supported_features.clone(),
        listen_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        tenancy: None,
        jwt,
    };
    let mut rec = Reconciler::new(
        api.clone(),
        stores.clone(),
        index,
        live,
        writer,
        opts,
        Settings {
            image: cfg.data_plane_image.clone(),
            image_pull_secrets: cfg.data_plane_image_pull_secrets.clone(),
            replicas: cfg.default_replicas,
            service_type: cfg.service_type.clone(),
            data_plane_resources: cfg.data_plane_resources.clone(),
        },
        metrics.clone(),
    )
    .with_fence(fence.clone());
    if let Some(p) = &policy {
        rec = rec.with_policy(p.clone());
    }
    if let Some(p) = &rate_limits {
        rec = rec.with_rate_limits(p.clone());
    }
    let rec = Arc::new(rec);

    let elector = cfg.leader_election.then(|| {
        Arc::new(
            Elector::new(
                raw_api.clone(),
                LeaderConfig::new(cfg.namespace.clone(), cfg.lease_name.clone(), identity()),
                clock.clone(),
            )
            .with_fence(fence.clone()),
        )
    });

    let leading = {
        let elector = elector.clone();
        let metrics = metrics.clone();
        async move {
            if let Some(e) = &elector {
                e.acquire().await;
                tracing::info!("acquired leadership");
            }
            metrics.set_leader(true);
        }
    };
    tokio::select! {
        _ = leading => {}
        _ = wait_for_signal() => return Ok(()),
    }
    if let Some(e) = elector.clone() {
        let fence = fence.clone();
        tokio::spawn(async move {
            let lost = e.hold().await;
            // The Deployment restarts us; informers and caches start clean.
            fence.revoke();
            tracing::error!(?lost, "lost leadership, exiting");
            std::process::exit(1);
        });
    }

    while !synced.all_done() {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    events.all();
    for _ in 0..WORKERS {
        tokio::spawn(worker(queue.clone(), rec.clone(), stores.clone()));
    }
    {
        // TLS key material must not outlive its last reference (and has a bounded lifetime).
        let rec = rec.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                rec.sweep_secrets();
            }
        });
    }
    {
        let events = events.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(RESYNC).await;
                events.all();
            }
        });
    }

    wait_for_signal().await;
    tracing::info!("shutting down");
    if let Some(e) = &elector {
        e.release().await;
    }
    Ok(())
}

async fn worker(queue: Arc<WorkQueue<Key>>, rec: Arc<Reconciler>, stores: Arc<Stores>) {
    loop {
        let key = queue.next().await;
        // A separate task so that a panic in a translator or builder fails one reconcile only.
        let (rec2, key2) = (rec.clone(), key.clone());
        let res = tokio::spawn(async move { rec2.handle(&key2).await }).await;
        let ok = match res {
            Ok(Ok(())) => true,
            Ok(Err(ReconcileError::Api(e))) if e.is_not_leader() => {
                tracing::debug!(?key, "not the leader, reconcile abandoned");
                false
            }
            Ok(Err(ReconcileError::Conflict)) => {
                tracing::debug!(?key, "status conflict, requeueing");
                false
            }
            Ok(Err(e)) => {
                tracing::warn!(?key, error = %e, "reconcile failed");
                false
            }
            Err(e) => {
                tracing::error!(?key, error = %e, "reconcile task panicked");
                false
            }
        };
        queue.done(&key, ok);
        if let Key::Gateway(g) = &key
            && ok
            && stores.gateway(g).is_none()
        {
            queue.forget(&key);
        }
    }
}
