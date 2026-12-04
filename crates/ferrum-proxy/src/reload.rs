use std::{path::PathBuf, sync::Arc};

use async_trait::async_trait;
use ferrum_config::RevisionManager;
use ferrum_model::Listener;
use ferrum_telemetry::Metrics;
use pingora::{server::ShutdownWatch, services::background::BackgroundService};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
};

use crate::{SetupError, Snapshot, health::ProbeTarget};

pub(crate) struct ReloadService {
    pub path: PathBuf,
    pub listeners: Vec<Listener>,
    pub max_in_flight: usize,
    pub max_connections: usize,
    pub revisions: Arc<RevisionManager<Snapshot>>,
    pub probe_tx: watch::Sender<Arc<[ProbeTarget]>>,
    pub metrics: Metrics,
}

impl ReloadService {
    async fn reload(&self) -> Result<u64, SetupError> {
        let path = self.path.clone();
        let listeners = self.listeners.clone();
        let max_in_flight = self.max_in_flight;
        let max_connections = self.max_connections;
        let current = self.revisions.current();
        let expected = current.revision;
        let candidate = tokio::task::spawn_blocking(move || {
            let config = ferrum_config::load(path)?;
            if config.listeners.len() != listeners.len()
                || config
                    .listeners
                    .iter()
                    .any(|candidate| !listeners.contains(candidate))
            {
                return Err("listener configuration changed; restart the process".into());
            }
            if config.limits.max_in_flight != max_in_flight {
                return Err("limits.maxInFlight changed; restart the process".into());
            }
            if config.limits.max_connections != max_connections {
                return Err("limits.maxConnections changed; restart the process".into());
            }
            Snapshot::compile(&config, Some(&current.value))
        })
        .await??;

        let targets = candidate.probe_targets();
        let revision = self.revisions.publish(expected, candidate)?.revision;
        self.probe_tx.send_replace(targets);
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
