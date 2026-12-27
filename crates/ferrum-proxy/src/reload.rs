use std::{path::PathBuf, sync::Arc};

use async_trait::async_trait;
use ferrum_config::RevisionManager;
use ferrum_telemetry::Metrics;
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
};

use crate::{
    SetupError, Snapshot,
    distributed::{self, StoreFactory, Stores},
    health::ProbeTarget,
    plane::{Immutables, ReloadHook},
    tls::{TlsCandidate, TlsState},
};

pub(crate) struct ReloadService {
    pub path: PathBuf,
    pub immutables: Immutables,
    pub hook: Option<ReloadHook>,
    pub revisions: Arc<RevisionManager<Snapshot>>,
    pub probe_tx: watch::Sender<Arc<[ProbeTarget]>>,
    pub stores_tx: watch::Sender<Vec<Arc<ferrum_policy::JwksStore>>>,
    pub metrics: Metrics,
    pub tls: TlsState,
    pub stores: Arc<dyn StoreFactory>,
}

impl ReloadService {
    async fn reload(&self) -> Result<u64, SetupError> {
        let path = self.path.clone();
        let immutables = self.immutables.clone();
        if let Some(hook) = self.hook.clone() {
            // Same path as the admin API: validate, persist, publish, install.
            //
            // Metrics: the hook's service counts every attempt that reaches it (and the plane
            // counts the install), so only failures BEFORE the hook are counted here.
            let metrics = self.metrics.clone();
            return tokio::task::spawn_blocking(move || -> Result<u64, SetupError> {
                let prepared = (|| -> Result<_, SetupError> {
                    let (config, _) = ferrum_config::load_with_assets(path)?;
                    ferrum_config::validate_assets(&config)?;
                    immutables.check(&config)?;
                    Ok(config)
                })();
                match prepared {
                    Ok(config) => Ok(hook(Ok(config))?),
                    Err(error) => {
                        metrics.record_reload(false);
                        let _ = hook(Err(error.to_string()));
                        Err(error)
                    }
                }
            })
            .await?;
        }
        let current = self.revisions.current();
        let expected = current.revision;
        let previous = current.clone();
        let factory = self.stores.clone();
        let candidate = tokio::task::spawn_blocking(move || {
            let (config, assets) = ferrum_config::load_with_assets(path)?;
            // Without the admin API nothing is composed: the file is served as it is, so no
            // FR-19 reference is deferred to a composition (design section 2.3).
            ferrum_config::validate_distributed(&config)?;
            ferrum_config::validate_assets(&config)?;
            immutables.check(&config)?;
            // TLS first: the snapshot may start a new FR-19 client (generation guard and
            // capability check run inside it).
            let tls = TlsCandidate::compile(&config, &assets)?;
            let snapshot = Snapshot::compile(
                &config,
                &assets,
                Some(&current.value),
                Stores::Start(factory.as_ref()),
            )?;
            Ok::<_, SetupError>((snapshot, tls))
        })
        .await??;
        let (candidate, tls) = candidate;

        let targets = candidate.probe_targets();
        let stores = candidate.policies.stores.clone();
        let revision = self.revisions.publish(expected, candidate)?.revision;
        let published = self.revisions.current();
        published.value.publish_tenant_metrics(&self.metrics);
        distributed::retire(&previous.value.distributed, &published.value.distributed);
        published.value.publish_distributed_metrics(&self.metrics);
        self.tls.swap(tls, &self.metrics);
        self.probe_tx.send_replace(targets);
        self.stores_tx.send_replace(stores);
        Ok(revision)
    }
}

#[async_trait]
impl BackgroundService for ReloadService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let mut hangup = match signal(SignalKind::hangup()) {
            Ok(signal) => signal,
            Err(error) => {
                eprintln!("Unable to register configuration reload signal: {error}");
                return;
            }
        };
        while !*shutdown.borrow() {
            tokio::select! {
                biased;
                _ = shutdown.changed() => break,
                notification = hangup.recv() => {
                    if notification.is_none() {
                        break;
                    }
                    let result = self.reload().await;
                    if self.hook.is_none() {
                        self.metrics.record_reload(result.is_ok());
                    }
                    match result {
                        Ok(revision) => {
                            self.metrics.set_revision(revision);
                            eprintln!("Configuration applied (revision {revision}).");
                        }
                        Err(error) => eprintln!("Configuration reload rejected: {error}"),
                    }
                }
            }
        }
    }
}
