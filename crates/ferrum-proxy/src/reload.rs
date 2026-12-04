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
    health::ProbeTarget,
    plane::{Immutables, ReloadHook},
};

pub(crate) struct ReloadService {
    pub path: PathBuf,
    pub immutables: Immutables,
    pub hook: Option<ReloadHook>,
    pub revisions: Arc<RevisionManager<Snapshot>>,
    pub probe_tx: watch::Sender<Arc<[ProbeTarget]>>,
    pub stores_tx: watch::Sender<Vec<Arc<ferrum_policy::JwksStore>>>,
    pub metrics: Metrics,
}

impl ReloadService {
    async fn reload(&self) -> Result<u64, SetupError> {
        let path = self.path.clone();
        let immutables = self.immutables.clone();
        if let Some(hook) = self.hook.clone() {
            // Same path as the admin API: validate, persist, publish, install.
            return tokio::task::spawn_blocking(move || -> Result<u64, SetupError> {
                let (config, _) = ferrum_config::load_with_assets(path)?;
                ferrum_config::validate_assets(&config)?;
                immutables.check(&config)?;
                Ok(hook(config)?)
            })
            .await?;
        }
        let current = self.revisions.current();
        let expected = current.revision;
        let candidate = tokio::task::spawn_blocking(move || {
            let (config, assets) = ferrum_config::load_with_assets(path)?;
            ferrum_config::validate_assets(&config)?;
            immutables.check(&config)?;
            Snapshot::compile(&config, &assets, Some(&current.value))
        })
        .await??;

        let targets = candidate.probe_targets();
        let stores = candidate.policies.stores.clone();
        let revision = self.revisions.publish(expected, candidate)?.revision;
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
                    self.metrics.record_reload(result.is_ok());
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
