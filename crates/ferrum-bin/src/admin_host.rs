//! Hosts the admin API inside the gateway process and bridges it to the data plane.

use std::{net::SocketAddr, path::Path, sync::Arc};

use async_trait::async_trait;
use ferrum_admin::{
    AdminServer, AuditSink, ConfigApplier, ConfigManager, ConfigService, FileAuditSink,
    StderrAuditSink, TenantHooks, TenantOptions, TenantService,
};
use ferrum_config::{StateStore, TlsAssets, collect_assets, config_digest};
use ferrum_model::Config;
use ferrum_proxy::{Extension, Extras, ProxyPlane};
use tokio::sync::watch;

const AUDIT_ROTATE_BYTES: u64 = 10 * 1024 * 1024;
/// Default operations (health and metrics) port of the data plane.
const OPERATIONS_PORT: u16 = 9090;

/// Installs committed configs into the running data plane.
struct PlaneApplier(ProxyPlane);

impl ConfigApplier for PlaneApplier {
    fn apply(&self, revision: u64, config: &Arc<Config>) -> Result<(), String> {
        self.0.install(revision, config)
    }

    fn ready(&self) -> bool {
        self.0.is_ready()
    }

    fn preflight(&self, config: &Config) -> Result<(), String> {
        self.0.preflight(config)
    }

    fn apply_with_assets(
        &self,
        revision: u64,
        config: &Arc<Config>,
        assets: Option<&TlsAssets>,
    ) -> Result<(), String> {
        self.0.install_with_assets(revision, config, assets)
    }

    fn preflight_with_assets(
        &self,
        config: &Config,
        assets: Option<&TlsAssets>,
    ) -> Result<(), String> {
        self.0.preflight_with_assets(config, assets)
    }

    fn record_rejected(&self) {
        self.0.record_reload(false);
    }
}

struct AdminExtension(AdminServer);

#[async_trait]
impl Extension for AdminExtension {
    async fn run(&self, _plane: ProxyPlane, mut shutdown: watch::Receiver<bool>) {
        let stop = async move {
            let _ = shutdown.wait_for(|stopping| *stopping).await;
        };
        if let Err(error) = self.0.run(stop).await {
            // A configured admin API that cannot serve must not leave a half-started gateway.
            eprintln!("admin API failed: {error}");
            std::process::exit(1);
        }
    }
}

/// Addresses tenants must never be able to reach: every listener bind, the admin bind and the
/// operations port on loopback (the destination policy denies them on top of the built-ins).
fn reserved_addresses(
    config: &Config,
    admin: &ferrum_model::AdminConfig,
    metrics_addr: Option<&str>,
) -> Vec<SocketAddr> {
    let mut reserved: Vec<SocketAddr> = config.listeners.iter().map(|l| l.bind).collect();
    reserved.extend(admin.bind);
    reserved.push(SocketAddr::from(([127, 0, 0, 1], OPERATIONS_PORT)));
    reserved.push(SocketAddr::from((
        [0, 0, 0, 0, 0, 0, 0, 1],
        OPERATIONS_PORT,
    )));
    // Review fix R3: keep this set identical to the connect-time one in ferrum-proxy.
    if let Some(Ok(address)) = metrics_addr.map(str::parse::<SocketAddr>) {
        reserved.push(address);
    }
    reserved
}

/// Everything `ferrum run` needs after the admin section (if any) has been honored.
pub struct Prepared {
    pub config: Config,
    pub assets: TlsAssets,
    pub extras: Extras,
}

/// Wire the admin API when `config.admin` is set. Persisted last-known-good state wins
/// over the file config (TDD section 8) and is what the data plane starts from.
pub fn prepare(config: Config, assets: TlsAssets) -> Result<Prepared, String> {
    let plane = ProxyPlane::new();
    let mut extras = Extras {
        plane: plane.clone(),
        ..Extras::default()
    };
    let Some(admin) = config.admin.clone() else {
        // Nothing is composed: the file is the served configuration, so no reference is
        // deferred to a composition (FR-19, design section 2.3).
        ferrum_config::validate_distributed(&config).map_err(|e| e.to_string())?;
        return Ok(Prepared {
            config,
            assets,
            extras,
        });
    };
    let store = admin
        .persistence_dir
        .as_deref()
        .map(StateStore::open)
        .transpose()
        .map_err(|e| format!("admin.persistenceDir: {e}"))?;
    let audit: Arc<dyn AuditSink> = match &admin.persistence_dir {
        Some(dir) => Arc::new(
            FileAuditSink::open(Path::new(dir).join("audit.jsonl"), AUDIT_ROTATE_BYTES)
                .map_err(|e| format!("admin audit log: {e}"))?,
        ),
        None => Arc::new(StderrAuditSink),
    };
    let reserved = reserved_addresses(
        &config,
        &admin,
        std::env::var("FERRUM_METRICS_ADDR").ok().as_deref(),
    );
    // Delegated mode (v0.4): the data plane starts from the COMPOSED configuration (platform
    // base plus the slices recovered from the sidecar), so a first start is revision 1.
    let initial = match (&config.tenancy, &admin.persistence_dir) {
        (Some(_), Some(dir)) => TenantService::startup_config(&config, dir, &reserved)
            .map_err(|e| format!("admin tenancy: {e}"))?,
        _ => config.clone(),
    };
    let service = Arc::new(
        ConfigService::open(
            initial.clone(),
            admin.history_size,
            store,
            Arc::new(PlaneApplier(plane.clone())),
        )
        .map_err(|e| format!("admin state: {e}"))?,
    );
    // Delegated mode (v0.4): the TenantService owns every write from here on. Opening it may
    // publish the recomposed configuration as a new revision (crash between sidecar commit and
    // apply), so the revision and assets below are read afterwards.
    let tenants = match (&config.tenancy, &admin.persistence_dir) {
        (None, _) => None,
        (Some(_), None) => {
            return Err("tenancy requires admin.persistenceDir".to_owned());
        }
        (Some(_), Some(dir)) => {
            let usage_plane = plane.clone();
            let metrics_plane = plane.clone();
            Some(Arc::new(
                TenantService::open(
                    config.clone(),
                    Arc::clone(&service),
                    TenantOptions {
                        persistence_dir: dir.clone(),
                        history_size: admin.history_size,
                        reserved,
                        hooks: TenantHooks {
                            usage: Some(Arc::new(move || usage_plane.tenant_usage())),
                            metrics: Some(Arc::new(move |tenant| {
                                metrics_plane.render_tenant_metrics(tenant)
                            })),
                        },
                    },
                )
                .map_err(|e| format!("admin tenancy: {e}"))?,
            ))
        }
    };
    let view = service.current();
    plane.set_start_revision(view.revision);
    let (config, assets) = if config_digest(&view.config) == config_digest(&initial) {
        // The assets the data plane starts with are the ones a rollback to this revision
        // restores.
        service.remember_assets(view.revision, assets.clone());
        (initial, assets)
    } else {
        eprintln!(
            "Recovered configuration revision {} from persisted state.",
            view.revision
        );
        let recovered = (*view.config).clone();
        let assets = collect_assets(&recovered)
            .map_err(|e| format!("recovered configuration is not servable: {e}"))?;
        // FR-19: the same capability check as `ferrum check` and every apply path; the data plane
        // then reads the backend files and starts the client when it compiles this revision.
        ferrum_proxy::check_distributed(&recovered)
            .map_err(|e| format!("recovered configuration is not servable: {e}"))?;
        service.remember_assets(view.revision, assets.clone());
        (recovered, assets)
    };
    let manager: Arc<dyn ConfigManager> = service.clone();
    let metrics_plane = plane.clone();
    let server = AdminServer::from_config_with_tenancy(
        &admin,
        manager,
        audit,
        Some(Arc::new(move || metrics_plane.render_metrics())),
        tenants.clone(),
    )
    .map_err(|e| format!("admin: {e}"))?;
    extras.reload = Some(match tenants {
        // SIGHUP in delegated mode is a platform write: tenant objects in the file are refused
        // and tenant slices stay as the tenants left them.
        Some(tenants) => Arc::new(move |candidate| {
            tenants
                .put_platform(None, candidate, &[])
                .map(|write| write.applied.revision)
                .map_err(|e| e.to_string())
        }),
        None => Arc::new(move |candidate| {
            let expected = service.current().revision;
            service
                .apply(expected, candidate)
                .map(|applied| applied.revision)
                .map_err(|e| e.to_string())
        }),
    });
    extras
        .extensions
        .push(("ferrum-admin".to_owned(), Arc::new(AdminExtension(server))));
    Ok(Prepared {
        config,
        assets,
        extras,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr17_reserved_set_includes_the_metrics_address() {
        // Review fix R3: submit/publish-time set must match the connect-time set.
        let config = ferrum_config::parse(
            b"apiVersion: ferrum.io/v1alpha1\nlisteners:\n  - {name: web, bind: '127.0.0.1:18080', protocol: http}\nupstreams: []\nroutes: []\n",
        )
        .expect("config");
        let admin: ferrum_model::AdminConfig =
            serde_json::from_str(r#"{"authTokenFile": "/x"}"#).expect("admin");
        let metrics = "10.9.8.7:9100";
        let with = reserved_addresses(&config, &admin, Some(metrics));
        let without = reserved_addresses(&config, &admin, None);
        let addr: SocketAddr = metrics.parse().expect("addr");
        assert!(with.contains(&addr));
        assert!(!without.contains(&addr));
        let junk = reserved_addresses(&config, &admin, Some("not an address"));
        assert_eq!(junk, without);
    }
}
