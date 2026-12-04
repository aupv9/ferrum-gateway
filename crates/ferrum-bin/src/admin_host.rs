//! Hosts the admin API inside the gateway process and bridges it to the data plane.

use std::{path::Path, sync::Arc};

use async_trait::async_trait;
use ferrum_admin::{
    AdminServer, AuditSink, ConfigApplier, ConfigManager, ConfigService, FileAuditSink,
    StderrAuditSink,
};
use ferrum_config::{StateStore, TlsAssets, collect_assets, config_digest};
use ferrum_model::Config;
use ferrum_proxy::{Extension, Extras, ProxyPlane};
use tokio::sync::watch;

const AUDIT_ROTATE_BYTES: u64 = 10 * 1024 * 1024;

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
    let service = Arc::new(
        ConfigService::open(
            config.clone(),
            admin.history_size,
            store,
            Arc::new(PlaneApplier(plane.clone())),
        )
        .map_err(|e| format!("admin state: {e}"))?,
    );
    let view = service.current();
    plane.set_start_revision(view.revision);
    let (config, assets) = if config_digest(&view.config) == config_digest(&config) {
        // The assets the data plane starts with are the ones a rollback to this revision
        // restores.
        service.remember_assets(view.revision, assets.clone());
        (config, assets)
    } else {
        eprintln!(
            "Recovered configuration revision {} from persisted state.",
            view.revision
        );
        let recovered = (*view.config).clone();
        let assets = collect_assets(&recovered)
            .map_err(|e| format!("recovered configuration is not servable: {e}"))?;
        service.remember_assets(view.revision, assets.clone());
        (recovered, assets)
    };
    let manager: Arc<dyn ConfigManager> = service.clone();
    let metrics_plane = plane.clone();
    let server = AdminServer::from_config(
        &admin,
        manager,
        audit,
        Some(Arc::new(move || metrics_plane.render_metrics())),
    )
    .map_err(|e| format!("admin: {e}"))?;
    extras.reload = Some(Arc::new(move |candidate| {
        let expected = service.current().revision;
        service
            .apply(expected, candidate)
            .map(|applied| applied.revision)
            .map_err(|e| e.to_string())
    }));
    extras
        .extensions
        .push(("ferrum-admin".to_owned(), Arc::new(AdminExtension(server))));
    Ok(Prepared {
        config,
        assets,
        extras,
    })
}
