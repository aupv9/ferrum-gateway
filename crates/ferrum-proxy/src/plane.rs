//! Control-plane handle onto the running data plane, and the extension hook the binary
//! uses to host the admin API inside the same process lifecycle.

use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicU64, Ordering},
};

use async_trait::async_trait;
use ferrum_config::RevisionManager;
use ferrum_model::{AdminConfig, Config, Listener};
use ferrum_telemetry::Metrics;
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use tokio::sync::{Semaphore, watch};

use crate::{
    SetupError, Snapshot,
    budget::{Counters, Readiness},
    distributed::{self, StoreFactory, Stores},
    health::ProbeTarget,
    operations::render_metrics,
    tenant::TenantSet,
    tls::{TlsCandidate, TlsState},
};

/// Immutable startup facts a candidate configuration must keep.
#[derive(Clone)]
pub(crate) struct Immutables {
    pub listeners: Vec<Listener>,
    pub max_in_flight: usize,
    pub max_connections: usize,
    /// The admin server reads its section (token, mTLS, bind, persistence) once at startup.
    pub admin: Option<AdminConfig>,
}

impl Immutables {
    pub(crate) fn check(&self, config: &Config) -> Result<(), SetupError> {
        // The listener set and each listener's bind address, protocol, dedicated tenant and
        // connection cap are immutable: the per-listener admission semaphores are built once at
        // startup, so a changed cap or owner would be accepted but never enforced.
        // TLS material (certificates, hosts, strictSni) is recompiled and swapped live.
        let same_shape = config.listeners.len() == self.listeners.len()
            && config.listeners.iter().all(|candidate| {
                self.listeners.iter().any(|current| {
                    current.name == candidate.name
                        && current.bind == candidate.bind
                        && current.protocol == candidate.protocol
                        && current.tenant == candidate.tenant
                        && current.max_connections == candidate.max_connections
                })
            });
        if !same_shape {
            return Err("listener name, bind, protocol, tenant or maxConnections changed; restart the process".into());
        }
        if config.limits.max_in_flight != self.max_in_flight {
            return Err("limits.maxInFlight changed; restart the process".into());
        }
        if config.limits.max_connections != self.max_connections {
            return Err("limits.maxConnections changed; restart the process".into());
        }
        // Accepting this would report a rotated token or a removed identity as applied while the
        // running admin server still honours the old one.
        if config.admin != self.admin {
            return Err("the admin section changed; restart the process".into());
        }
        Ok(())
    }
}

pub(crate) struct PlaneInner {
    pub revisions: Arc<RevisionManager<Snapshot>>,
    pub probe_tx: watch::Sender<Arc<[ProbeTarget]>>,
    pub stores_tx: watch::Sender<Vec<Arc<ferrum_policy::JwksStore>>>,
    pub metrics: Metrics,
    pub immutables: Immutables,
    pub permits: Arc<Semaphore>,
    pub readiness: Arc<Readiness>,
    pub counters: Arc<Counters>,
    pub tls: TlsState,
    pub dedicated: Arc<crate::tenant_listener::TenantListeners>,
    /// Starts the FR-19 client when a candidate's backend block changed.
    pub stores: Arc<dyn StoreFactory>,
}

/// Cloneable handle that `ferrum_proxy::run` fills in once the data plane exists.
///
/// Every configuration change, whether from SIGHUP or the admin API, is installed through
/// [`ProxyPlane::install`], which publishes one immutable snapshot atomically.
#[derive(Clone, Default)]
pub struct ProxyPlane {
    inner: Arc<OnceLock<PlaneInner>>,
    start_revision: Arc<AtomicU64>,
}

impl ProxyPlane {
    pub fn new() -> Self {
        Self::default()
    }

    /// Revision number the data plane starts at (the recovered revision). Default 1.
    pub fn set_start_revision(&self, revision: u64) {
        self.start_revision
            .store(revision.max(1), Ordering::Relaxed);
    }

    pub(crate) fn start_revision(&self) -> u64 {
        self.start_revision.load(Ordering::Relaxed).max(1)
    }

    pub(crate) fn attach(&self, inner: PlaneInner) {
        let _ = self.inner.set(inner);
    }

    fn inner(&self) -> Result<&PlaneInner, String> {
        self.inner
            .get()
            .ok_or_else(|| "data plane is not running".to_owned())
    }

    /// Compile `config` without publishing it: catches changed listeners/limits and any
    /// policy, JWKS or TLS asset problem before the admin API commits anything. For FR-19 it runs
    /// the generation guard against the active snapshot, the capability check and the backend
    /// file checks, and starts nothing.
    pub fn preflight(&self, config: &Config) -> Result<(), String> {
        self.preflight_with_assets(config, None)
    }

    /// [`preflight`](Self::preflight) against already validated TLS `assets` (`None`: read the
    /// files named by `config`).
    pub fn preflight_with_assets(
        &self,
        config: &Config,
        assets: Option<&ferrum_config::TlsAssets>,
    ) -> Result<(), String> {
        let inner = self.inner()?;
        inner.immutables.check(config).map_err(|e| e.to_string())?;
        inner.dedicated.check_reload(config)?;
        let assets = match assets {
            Some(assets) => assets.clone(),
            None => ferrum_config::collect_assets(config).map_err(|e| e.to_string())?,
        };
        let current = inner.revisions.current();
        Snapshot::compile(config, &assets, Some(&current.value), Stores::Check)
            .map_err(|e| e.to_string())?;
        TlsCandidate::compile(config, &assets)
            .map(drop)
            .map_err(|e| e.to_string())
    }

    /// Count one configuration change attempt in `reload_total{result=...}`.
    ///
    /// [`install`](Self::install) already records its own outcome. Any other source of
    /// configuration changes (the Kubernetes provider, the admin API) calls this for attempts
    /// that were rejected BEFORE reaching `install` (parse, validation, preflight, conflict,
    /// persistence), so every source feeds the same counters as SIGHUP. No-op before the data
    /// plane exists.
    pub fn record_reload(&self, success: bool) {
        if let Ok(inner) = self.inner() {
            inner.metrics.record_reload(success);
        }
    }

    /// Publish `config` as `revision` (numbering is owned by the config service). The outcome
    /// is counted in `reload_total`.
    pub fn install(&self, revision: u64, config: &Config) -> Result<(), String> {
        self.install_with_assets(revision, config, None)
    }

    /// [`install`](Self::install) from already validated TLS `assets` (`None`: read the files).
    /// The admin rollback passes the assets retained with the target revision, so the
    /// certificates that come back are the exact ones validated back then.
    pub fn install_with_assets(
        &self,
        revision: u64,
        config: &Config,
        assets: Option<&ferrum_config::TlsAssets>,
    ) -> Result<(), String> {
        let result = self.install_uncounted(revision, config, assets);
        self.record_reload(result.is_ok());
        result
    }

    fn install_uncounted(
        &self,
        revision: u64,
        config: &Config,
        assets: Option<&ferrum_config::TlsAssets>,
    ) -> Result<(), String> {
        let inner = self.inner()?;
        inner.immutables.check(config).map_err(|e| e.to_string())?;
        inner.dedicated.check_reload(config)?;
        let assets = match assets {
            Some(assets) => assets.clone(),
            None => ferrum_config::collect_assets(config).map_err(|e| e.to_string())?,
        };
        let current = inner.revisions.current();
        // Everything fallible (TLS contexts and routing snapshot) is compiled before anything
        // is published, so a failure leaves the old snapshot and old certificates active. The
        // snapshot is last: it may start a new FR-19 client, which a failure would just drop.
        let tls = TlsCandidate::compile(config, &assets).map_err(|e| e.to_string())?;
        let candidate = Snapshot::compile(
            config,
            &assets,
            Some(&current.value),
            Stores::Start(inner.stores.as_ref()),
        )
        .map_err(|e| e.to_string())?;
        let targets = candidate.probe_targets();
        let stores = candidate.policies.stores.clone();
        let tenant_metrics = candidate.tenants.is_some();
        inner
            .revisions
            .publish_at(revision, candidate)
            .map_err(|e| e.to_string())?;
        let published = inner.revisions.current();
        published.value.publish_tenant_metrics(&inner.metrics);
        distributed::retire(&current.value.distributed, &published.value.distributed);
        published.value.publish_distributed_metrics(&inner.metrics);
        let _ = tenant_metrics;
        // Infallible swap right after the routing snapshot is published.
        inner.tls.swap(tls, &inner.metrics);
        inner.probe_tx.send_replace(targets);
        inner.stores_tx.send_replace(stores);
        inner.metrics.set_revision(revision);
        Ok(())
    }

    /// Live per-tenant admission usage (requests in flight, upgraded connections held), sorted
    /// by tenant and bounded by the tenant count. Empty without delegated mode.
    pub fn tenant_usage(&self) -> Vec<ferrum_tenancy::TenantRuntimeUsage> {
        self.inner.get().map_or_else(Vec::new, |inner| {
            inner
                .revisions
                .current()
                .value
                .tenants
                .as_ref()
                .map_or_else(Vec::new, TenantSet::usage)
        })
    }

    /// Prometheus text restricted to series labelled `tenant="<tenant>"`. Unknown tenants
    /// (and the overflow label) render nothing, so nothing of other tenants can leak.
    pub fn render_tenant_metrics(&self, tenant: &str) -> String {
        let Some(inner) = self.inner.get() else {
            return String::new();
        };
        if let Some(tenants) = inner.revisions.current().value.tenants.as_ref() {
            tenants.refresh_gauges(&inner.metrics);
        }
        let mut body = inner.metrics.render_prometheus_for_tenant(tenant);
        body.push_str(&inner.dedicated.render_for_tenant(tenant));
        body
    }

    /// Report how many objects of `kind` (`route`, `upstream`, `certificate`, `slice`) the
    /// composer left out of the tenant's configuration (`tenant_excluded_objects`).
    pub fn record_tenant_excluded(&self, tenant: &str, kind: &str, count: u64) {
        if let Ok(inner) = self.inner() {
            inner.metrics.set_tenant_excluded(tenant, kind, count);
        }
    }

    /// True once every listener accepts and the process is not draining.
    pub fn is_ready(&self) -> bool {
        self.inner
            .get()
            .is_some_and(|inner| !inner.permits.is_closed() && inner.readiness.is_ready())
    }

    /// Prometheus text for the admin `/metrics` endpoint (same body as the operations port).
    pub fn render_metrics(&self) -> String {
        self.inner.get().map_or_else(String::new, |inner| {
            render_metrics(
                &inner.metrics,
                &inner.revisions,
                &inner.counters,
                &inner.dedicated,
            )
        })
    }
}

/// Process-lifecycle hook: a long-running task started with the gateway and told to stop
/// when the gateway exits (after the drain deadline).
#[async_trait]
pub trait Extension: Send + Sync + 'static {
    async fn run(&self, plane: ProxyPlane, shutdown: watch::Receiver<bool>);
}

/// Callback that submits a freshly loaded config for SIGHUP reloads, returning the new
/// revision. When set, SIGHUP goes through the same path as the admin API. It also receives the
/// reason when the file could not be loaded, so that the attempt can be audited.
pub type ReloadHook = Arc<dyn Fn(Result<Config, String>) -> Result<u64, String> + Send + Sync>;

/// Optional integration points for `ferrum_proxy::run`.
#[derive(Default)]
pub struct Extras {
    pub plane: ProxyPlane,
    pub reload: Option<ReloadHook>,
    pub extensions: Vec<(String, Arc<dyn Extension>)>,
}

pub(crate) struct ExtensionService {
    pub plane: ProxyPlane,
    pub extension: Arc<dyn Extension>,
}

#[async_trait]
impl BackgroundService for ExtensionService {
    async fn start(&self, shutdown: ShutdownWatch) {
        self.extension.run(self.plane.clone(), shutdown).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(cap: &str, tenant: &str) -> Config {
        let yaml = format!(
            "apiVersion: ferrum.io/v1alpha1\nlisteners:\n  - {{name: a, bind: '127.0.0.1:18081', protocol: http{tenant}{cap}}}\ntenancy:\n  tenants:\n    - {{id: acme, hosts: [acme.example.com], listeners: [a]}}\n    - {{id: globex, hosts: [globex.example.com]}}\nupstreams: []\nroutes: []\n"
        );
        ferrum_config::parse(yaml.as_bytes()).expect("config")
    }

    fn immutables(c: &Config) -> Immutables {
        Immutables {
            listeners: c.listeners.clone(),
            max_in_flight: c.limits.max_in_flight,
            max_connections: c.limits.max_connections,
            admin: c.admin.clone(),
        }
    }

    #[test]
    fn fr17_reload_cannot_change_a_dedicated_listener_cap_or_owner() {
        let base = cfg(", maxConnections: 2", ", tenant: acme");
        let im = immutables(&base);
        assert!(im.check(&base).is_ok());
        for changed in [
            cfg(", maxConnections: 5", ", tenant: acme"),
            cfg("", ", tenant: acme"),
            // Dedicated listener turned into a shared one (owner dropped).
            cfg("", ""),
        ] {
            let e = im.check(&changed).expect_err("must require a restart");
            assert!(e.to_string().contains("restart"), "{e}");
        }
    }

    // FR-14: the admin server never re-reads its section, so changing, adding or removing it is
    // refused instead of being reported as applied.
    #[test]
    fn fr14_reload_cannot_change_the_admin_section() {
        let with_admin = |port: u16, token: &str, history: usize| {
            let yaml = format!(
                "apiVersion: ferrum.io/v1alpha1\nlisteners:\n  - {{name: a, bind: '127.0.0.1:18081', protocol: http}}\nadmin: {{bind: '127.0.0.1:{port}', authTokenFile: {token}, historySize: {history}}}\nupstreams: []\nroutes: []\n"
            );
            ferrum_config::parse(yaml.as_bytes()).expect("config")
        };
        let base = with_admin(9901, "/etc/ferrum/admin.token", 20);
        let without = Config {
            admin: None,
            ..base.clone()
        };
        let im = immutables(&base);
        assert!(im.check(&base).is_ok());
        for candidate in [
            with_admin(9901, "/etc/ferrum/other.token", 20),
            with_admin(9902, "/etc/ferrum/admin.token", 20),
            with_admin(9901, "/etc/ferrum/admin.token", 7),
            without.clone(),
        ] {
            let e = im.check(&candidate).expect_err("must require a restart");
            assert!(e.to_string().contains("admin section"), "{e}");
        }
        assert!(
            immutables(&without).check(&base).is_err(),
            "admin added by a reload"
        );
    }
}
