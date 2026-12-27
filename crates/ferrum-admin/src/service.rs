//! The config manager the admin API drives, plus a reference implementation.

use std::{
    collections::VecDeque,
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use ferrum_config::{
    Revision, RevisionError, RevisionManager, StateStore, TlsAssets, collect_assets, config_digest,
    validate_assets,
};
use ferrum_model::Config;

use crate::startup::{Taken, take_restart_only};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManagerError {
    /// Semantic validation failed (HTTP 422).
    Invalid {
        field: String,
        message: String,
    },
    /// The expected revision is no longer active (HTTP 412).
    Conflict {
        expected: u64,
        actual: u64,
    },
    /// Rollback target is unknown or evicted (HTTP 404).
    NotRetained(u64),
    /// Persistence or apply failed; the request was not (fully) applied (HTTP 503).
    Unavailable(String),
    Internal(String),
}

impl fmt::Display for ManagerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { field, message } => write!(f, "{field}: {message}"),
            Self::Conflict { expected, actual } => {
                write!(
                    f,
                    "expected revision {expected}, active revision is {actual}"
                )
            }
            Self::NotRetained(r) => write!(f, "revision {r} is not retained"),
            Self::Unavailable(m) | Self::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ManagerError {}

#[derive(Debug, Clone)]
pub struct ConfigView {
    pub revision: u64,
    pub config: Arc<Config>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    pub revision: u64,
    pub previous_revision: u64,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Newest durably committed and published revision.
    pub committed_revision: u64,
    /// Revision the data plane confirmed it is serving.
    pub applied_revision: u64,
    /// Valid active config and initialized listeners.
    pub ready: bool,
    pub retained_revisions: Vec<u64>,
    pub persistence: bool,
    pub recovered_from_backup: bool,
}

/// What `ferrum-admin` needs from the process that owns the config.
pub trait ConfigManager: Send + Sync + 'static {
    fn current(&self) -> ConfigView;
    /// Deep validation (assets, preflight) of a parsed candidate. No mutation.
    fn validate(&self, candidate: &Config) -> Result<(), ManagerError>;
    fn apply(&self, expected_revision: u64, candidate: Config) -> Result<Applied, ManagerError>;
    /// Publish retained `target_revision` content as a NEW revision.
    fn rollback(
        &self,
        expected_revision: u64,
        target_revision: u64,
    ) -> Result<Applied, ManagerError>;
    fn status(&self) -> Status;
    /// A write request (PUT or rollback) was refused before it reached `apply`/`rollback`
    /// (missing If-Match, unreadable or invalid body). Counted like any other rejected
    /// configuration change. Default: ignore.
    fn record_rejected(&self) {}
}

/// Revisions whose validated TLS assets are kept in memory for rollback. Bounded by count (and
/// so by bytes: every PEM file is capped at 1 MiB at load time). Older revisions fall back to
/// re-reading the files named by their configuration.
pub const MAX_RETAINED_TLS_ASSETS: usize = 16;

/// Installs a committed config into the data plane (e.g. the proxy reload path).
pub trait ConfigApplier: Send + Sync + 'static {
    fn apply(&self, revision: u64, config: &Arc<Config>) -> Result<(), String>;
    fn ready(&self) -> bool {
        true
    }
    /// Dry-run `config` against the live data plane (immutable settings, policy and asset
    /// compilation) before anything is persisted. Default: accept.
    fn preflight(&self, _config: &Config) -> Result<(), String> {
        Ok(())
    }
    /// Like [`apply`](Self::apply), with the TLS assets that were validated for `config`
    /// (`None`: collect them from the files). A rollback passes the assets retained with the
    /// target revision, so the certificates restored are byte-identical to the ones that were
    /// validated back then, whatever the files on disk contain now. Default: ignore `assets`.
    fn apply_with_assets(
        &self,
        revision: u64,
        config: &Arc<Config>,
        assets: Option<&TlsAssets>,
    ) -> Result<(), String> {
        let _ = assets;
        self.apply(revision, config)
    }
    /// Like [`preflight`](Self::preflight), against `assets` when given.
    fn preflight_with_assets(
        &self,
        config: &Config,
        assets: Option<&TlsAssets>,
    ) -> Result<(), String> {
        let _ = assets;
        self.preflight(config)
    }
    /// A write (admin PUT, rollback or SIGHUP) was rejected BEFORE `apply` was reached
    /// (validation, revision conflict, unknown rollback target, persistence failure). The
    /// proxy counts it in `reload_total{result="failure"}`; failures inside `apply` are the
    /// applier's own to count. Default: ignore.
    fn record_rejected(&self) {}
}

/// Applier that accepts everything; for tests and config-only deployments.
pub struct NoopApplier;

impl ConfigApplier for NoopApplier {
    fn apply(&self, _: u64, _: &Arc<Config>) -> Result<(), String> {
        Ok(())
    }
}

/// `RevisionManager` + last-known-good persistence + an applier hook.
///
/// Order of a write: validate, persist (commit), publish revision, apply to the
/// data plane. A crash after persist recovers the committed revision.
pub struct ConfigService {
    revisions: RevisionManager<Config>,
    store: Option<StateStore>,
    applier: Arc<dyn ConfigApplier>,
    applied: AtomicU64,
    writer: Mutex<()>,
    /// Validated TLS assets of recent revisions (newest last), never persisted.
    assets: Mutex<VecDeque<(u64, Arc<TlsAssets>)>>,
    retained: usize,
    recovered_from_backup: bool,
    /// The configuration file changed a restart-only setting of the recovered state.
    restart_changed: bool,
}

impl ConfigService {
    /// Recover from `store` if it holds state (it wins over `initial`, per
    /// TDD section 8), otherwise start `initial` as revision 1 and commit it.
    ///
    /// The settings the process reads once at start are the exception (see `startup.rs`): a
    /// reload that changes one is refused, so they come from `initial`, here and in every
    /// retained revision. A changed `admin` section is replaced in place; any other change makes
    /// a new revision, because the data plane serves something else than the persisted one.
    pub fn open(
        initial: Config,
        retained_history: usize,
        store: Option<StateStore>,
        applier: Arc<dyn ConfigApplier>,
    ) -> Result<Self, ManagerError> {
        let mut from_backup = false;
        let mut taken = Taken::default();
        let delegated = initial.tenancy.is_some();
        let recovered = match &store {
            Some(store) => store
                .recover()
                .map_err(|e| ManagerError::Unavailable(e.to_string()))?,
            None => None,
        };
        let revisions = match recovered {
            Some(mut state) => {
                from_backup = state.from_backup;
                taken = take_restart_only(&mut state.config, &initial);
                for (_, config) in &mut state.history {
                    take_restart_only(config, &initial);
                }
                RevisionManager::restore(
                    state.revision,
                    state.config,
                    state.history,
                    retained_history,
                )
            }
            None => {
                let revisions = RevisionManager::new(initial, retained_history);
                if let Some(store) = &store {
                    store
                        .commit(&revisions.current(), &[])
                        .map_err(|e| ManagerError::Unavailable(e.to_string()))?;
                }
                revisions
            }
        };
        let applied = AtomicU64::new(revisions.current().revision);
        let service = Self {
            revisions,
            store,
            applier,
            applied,
            writer: Mutex::new(()),
            assets: Mutex::new(VecDeque::new()),
            retained: retained_history,
            recovered_from_backup: from_backup,
            restart_changed: taken.changed,
        };
        if !taken.dropped_routes.is_empty() {
            eprintln!(
                "Recovered routes left out because their listener is not in the configuration file: {}",
                taken.dropped_routes.join(", ")
            );
        }
        // In multi-tenant mode the composed configuration is adopted by `TenantService::open`.
        if taken.changed && !delegated {
            let config = (*service.current().config).clone();
            service.adopt_startup(config)?;
        }
        Ok(service)
    }

    /// The configuration file changed a setting that only a restart can apply.
    pub(crate) fn restart_changed(&self) -> bool {
        self.restart_changed
    }

    /// Remember the validated assets the data plane started with (`revision` is the active
    /// one), so a rollback to it can restore exactly those certificates.
    pub fn remember_assets(&self, revision: u64, assets: TlsAssets) {
        self.keep_assets(revision, Arc::new(assets));
    }

    fn keep_assets(&self, revision: u64, assets: Arc<TlsAssets>) {
        let mut kept = self.assets.lock().unwrap_or_else(|e| e.into_inner());
        kept.retain(|(r, _)| *r != revision);
        kept.push_back((revision, assets));
        while kept.len() > MAX_RETAINED_TLS_ASSETS {
            kept.pop_front();
        }
    }

    fn assets_of(&self, revision: u64) -> Option<Arc<TlsAssets>> {
        self.assets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .find(|(r, _)| *r == revision)
            .map(|(_, a)| Arc::clone(a))
    }

    /// Static validation, then the data plane's dry run against `assets` (collected from the
    /// files when `None`). Returns the assets that were validated.
    fn validate_with(
        &self,
        candidate: &Config,
        assets: Option<Arc<TlsAssets>>,
    ) -> Result<Arc<TlsAssets>, ManagerError> {
        let invalid = |e: ferrum_config::ConfigError| ManagerError::Invalid {
            field: e.field().to_owned(),
            message: e.to_string(),
        };
        let assets = match assets {
            // Retained (rollback): validate the structure against the retained bytes, never the
            // files now on disk, and refuse certificates that have expired since.
            Some(assets) => {
                ferrum_config::revalidate_retained(candidate, &assets).map_err(invalid)?;
                validate_assets(candidate).map_err(invalid)?;
                assets
            }
            None => {
                ferrum_config::validate(candidate)
                    .and_then(|()| validate_assets(candidate))
                    .map_err(invalid)?;
                Arc::new(collect_assets(candidate).map_err(invalid)?)
            }
        };
        self.applier
            .preflight_with_assets(candidate, Some(&assets))
            .map_err(|message| ManagerError::Invalid {
                field: "$".to_owned(),
                message,
            })?;
        Ok(assets)
    }

    /// Durably record `new_value` as revision `expected + 1` (no-op without a store).
    fn commit(&self, expected: u64, new_value: &Arc<Config>) -> Result<(), ManagerError> {
        let revision = expected
            .checked_add(1)
            .ok_or_else(|| ManagerError::Internal("revision numbers are exhausted".into()))?;
        if let Some(store) = &self.store {
            let previous = self.revisions.current();
            let mut history = self.revisions.history();
            history.push(previous);
            let skip = history.len().saturating_sub(self.retained);
            let candidate = Revision {
                revision,
                value: Arc::clone(new_value),
            };
            store
                .commit(&candidate, &history[skip..])
                .map_err(|e| ManagerError::Unavailable(format!("persistence failed: {e}")))?;
        }
        Ok(())
    }

    fn commit_and_publish(
        &self,
        expected: u64,
        new_value: Arc<Config>,
        assets: Arc<TlsAssets>,
        reached_applier: &std::cell::Cell<bool>,
        publish: impl FnOnce(&RevisionManager<Config>) -> Result<Arc<Revision<Config>>, RevisionError>,
    ) -> Result<Applied, ManagerError> {
        let previous = self.revisions.current();
        self.commit(expected, &new_value)?;
        let published = publish(&self.revisions).map_err(map_revision_error)?;
        let digest = config_digest(&published.value);
        let result = Applied {
            revision: published.revision,
            previous_revision: previous.revision,
            digest,
        };
        self.keep_assets(published.revision, Arc::clone(&assets));
        reached_applier.set(true);
        match self
            .applier
            .apply_with_assets(published.revision, &published.value, Some(&assets))
        {
            Ok(()) => {
                self.applied.store(published.revision, Ordering::Release);
                Ok(result)
            }
            Err(message) => Err(ManagerError::Unavailable(format!(
                "revision {} is committed but could not be applied: {message}",
                published.revision
            ))),
        }
    }
}

impl ConfigService {
    /// The configuration of a retained revision (the active one or one in the history).
    pub fn retained(&self, revision: u64) -> Option<Arc<Config>> {
        let current = self.revisions.current();
        if current.revision == revision {
            return Some(Arc::clone(&current.value));
        }
        self.revisions
            .history()
            .into_iter()
            .find(|r| r.revision == revision)
            .map(|r| Arc::clone(&r.value))
    }

    /// Startup only (the data plane is not running yet): make `candidate` the active
    /// configuration as a NEW revision without calling the applier. The data plane starts
    /// from the active revision, so it is also the applied one. Used when the tenancy
    /// sidecar and the recovered composed configuration disagree.
    pub fn adopt_startup(&self, candidate: Config) -> Result<Applied, ManagerError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let invalid = |e: ferrum_config::ConfigError| ManagerError::Invalid {
            field: e.field().to_owned(),
            message: e.to_string(),
        };
        ferrum_config::validate(&candidate)
            .and_then(|()| validate_assets(&candidate))
            .map_err(invalid)?;
        let assets = Arc::new(collect_assets(&candidate).map_err(invalid)?);
        let previous = self.revisions.current();
        let value = Arc::new(candidate.clone());
        self.commit(previous.revision, &value)?;
        let published = self
            .revisions
            .publish(previous.revision, candidate)
            .map_err(map_revision_error)?;
        self.keep_assets(published.revision, assets);
        self.applied.store(published.revision, Ordering::Release);
        Ok(Applied {
            revision: published.revision,
            previous_revision: previous.revision,
            digest: config_digest(&published.value),
        })
    }
}

impl ConfigService {
    /// A failed write that never reached the applier is counted here (the applier counts the
    /// ones that did), so admin failures and SIGHUP failures feed the same counter.
    fn count_rejection<T>(&self, result: &Result<T, ManagerError>, reached_applier: bool) {
        if result.is_err() && !reached_applier {
            self.applier.record_rejected();
        }
    }
}

fn map_revision_error(error: RevisionError) -> ManagerError {
    match error {
        RevisionError::Conflict { expected, actual } => ManagerError::Conflict { expected, actual },
        RevisionError::NotRetained { revision } => ManagerError::NotRetained(revision),
        RevisionError::Exhausted => ManagerError::Internal("revision numbers are exhausted".into()),
    }
}

impl ConfigManager for ConfigService {
    fn current(&self) -> ConfigView {
        let current = self.revisions.current();
        ConfigView {
            revision: current.revision,
            config: Arc::clone(&current.value),
        }
    }

    fn validate(&self, candidate: &Config) -> Result<(), ManagerError> {
        ferrum_config::validate(candidate)
            .and_then(|()| validate_assets(candidate))
            .map_err(|e| ManagerError::Invalid {
                field: e.field().to_owned(),
                message: e.to_string(),
            })?;
        self.applier
            .preflight(candidate)
            .map_err(|message| ManagerError::Invalid {
                field: "$".to_owned(),
                message,
            })
    }

    fn apply(&self, expected: u64, candidate: Config) -> Result<Applied, ManagerError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let reached = std::cell::Cell::new(false);
        let result = (|| {
            let active = self.revisions.current().revision;
            if active != expected {
                return Err(ManagerError::Conflict {
                    expected,
                    actual: active,
                });
            }
            let assets = self.validate_with(&candidate, None)?;
            let value = Arc::new(candidate.clone());
            self.commit_and_publish(expected, value, assets, &reached, |m| {
                m.publish(expected, candidate)
            })
        })();
        self.count_rejection(&result, reached.get());
        result
    }

    fn rollback(&self, expected: u64, target: u64) -> Result<Applied, ManagerError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let reached = std::cell::Cell::new(false);
        let result = (|| {
            let active = self.revisions.current().revision;
            if active != expected {
                return Err(ManagerError::Conflict {
                    expected,
                    actual: active,
                });
            }
            let value = self
                .revisions
                .history()
                .into_iter()
                .find(|r| r.revision == target)
                .map(|r| Arc::clone(&r.value))
                .ok_or(ManagerError::NotRetained(target))?;
            // Old content may reference assets that have since changed on disk. When the
            // validated TLS assets of the target are still retained they are restored as they
            // were (exact certificate bytes); otherwise the files are read again.
            let assets = self.validate_with(&value, self.assets_of(target))?;
            self.commit_and_publish(expected, value, assets, &reached, |m| {
                m.rollback(expected, target)
            })
        })();
        self.count_rejection(&result, reached.get());
        result
    }

    fn record_rejected(&self) {
        self.applier.record_rejected();
    }

    fn status(&self) -> Status {
        let committed = self.revisions.current().revision;
        let applied = self.applied.load(Ordering::Acquire);
        Status {
            committed_revision: committed,
            applied_revision: applied,
            ready: applied == committed && self.applier.ready(),
            retained_revisions: self
                .revisions
                .history()
                .iter()
                .map(|r| r.revision)
                .collect(),
            persistence: self.store.is_some(),
            recovered_from_backup: self.recovered_from_backup,
        }
    }
}
