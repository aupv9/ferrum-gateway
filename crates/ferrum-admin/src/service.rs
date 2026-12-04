//! The config manager the admin API drives, plus a reference implementation.

use std::{
    fmt,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use ferrum_config::{
    Revision, RevisionError, RevisionManager, StateStore, config_digest, validate_assets,
};
use ferrum_model::Config;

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
}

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
    retained: usize,
    recovered_from_backup: bool,
}

impl ConfigService {
    /// Recover from `store` if it holds state (it wins over `initial`, per
    /// TDD section 8), otherwise start `initial` as revision 1 and commit it.
    pub fn open(
        initial: Config,
        retained_history: usize,
        store: Option<StateStore>,
        applier: Arc<dyn ConfigApplier>,
    ) -> Result<Self, ManagerError> {
        let mut from_backup = false;
        let recovered = match &store {
            Some(store) => store
                .recover()
                .map_err(|e| ManagerError::Unavailable(e.to_string()))?,
            None => None,
        };
        let revisions = match recovered {
            Some(state) => {
                from_backup = state.from_backup;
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
        Ok(Self {
            revisions,
            store,
            applier,
            applied,
            writer: Mutex::new(()),
            retained: retained_history,
            recovered_from_backup: from_backup,
        })
    }

    fn commit_and_publish(
        &self,
        expected: u64,
        new_value: Arc<Config>,
        publish: impl FnOnce(&RevisionManager<Config>) -> Result<Arc<Revision<Config>>, RevisionError>,
    ) -> Result<Applied, ManagerError> {
        let previous = self.revisions.current();
        let revision = expected
            .checked_add(1)
            .ok_or_else(|| ManagerError::Internal("revision numbers are exhausted".into()))?;
        if let Some(store) = &self.store {
            let mut history = self.revisions.history();
            history.push(Arc::clone(&previous));
            let skip = history.len().saturating_sub(self.retained);
            let candidate = Revision {
                revision,
                value: Arc::clone(&new_value),
            };
            store
                .commit(&candidate, &history[skip..])
                .map_err(|e| ManagerError::Unavailable(format!("persistence failed: {e}")))?;
        }
        let published = publish(&self.revisions).map_err(map_revision_error)?;
        let digest = config_digest(&published.value);
        let result = Applied {
            revision: published.revision,
            previous_revision: previous.revision,
            digest,
        };
        match self.applier.apply(published.revision, &published.value) {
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
        let active = self.revisions.current().revision;
        if active != expected {
            return Err(ManagerError::Conflict {
                expected,
                actual: active,
            });
        }
        self.validate(&candidate)?;
        let value = Arc::new(candidate.clone());
        self.commit_and_publish(expected, value, |m| m.publish(expected, candidate))
    }

    fn rollback(&self, expected: u64, target: u64) -> Result<Applied, ManagerError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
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
        // Old content may reference assets that have since changed on disk.
        self.validate(&value)?;
        self.commit_and_publish(expected, value, |m| m.rollback(expected, target))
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
