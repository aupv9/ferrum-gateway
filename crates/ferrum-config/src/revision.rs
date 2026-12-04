use std::{
    collections::VecDeque,
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use arc_swap::ArcSwap;
use ferrum_model::Config;
use serde::{Deserialize, Serialize};

/// An immutable published value and its process-local revision number.
#[derive(Debug)]
pub struct Revision<T> {
    pub revision: u64,
    pub value: Arc<T>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevisionError {
    Conflict { expected: u64, actual: u64 },
    NotRetained { revision: u64 },
    Exhausted,
}

impl fmt::Display for RevisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict { expected, actual } => {
                write!(
                    f,
                    "expected revision {expected}, active revision is {actual}"
                )
            }
            Self::NotRetained { revision } => {
                write!(f, "revision {revision} is no longer retained")
            }
            Self::Exhausted => write!(f, "revision numbers are exhausted"),
        }
    }
}

impl std::error::Error for RevisionError {}

/// Serializes publication and keeps reads independent of the writer lock.
pub struct RevisionManager<T> {
    active: ArcSwap<Revision<T>>,
    history: Mutex<VecDeque<Arc<Revision<T>>>>,
    retained_history: usize,
}

impl<T> RevisionManager<T> {
    /// Publish the initial value as revision 1.
    ///
    /// `retained_history` is the number of previous revisions available for rollback.
    pub fn new(initial: T, retained_history: usize) -> Self {
        Self {
            active: ArcSwap::from_pointee(Revision {
                revision: 1,
                value: Arc::new(initial),
            }),
            history: Mutex::new(VecDeque::new()),
            retained_history,
        }
    }

    /// Rebuild a manager from recovered state (oldest history entry first).
    ///
    /// Only the newest `retained_history` entries are kept.
    pub fn restore(
        revision: u64,
        value: T,
        history: Vec<(u64, T)>,
        retained_history: usize,
    ) -> Self {
        let skip = history.len().saturating_sub(retained_history);
        let history = history
            .into_iter()
            .skip(skip)
            .map(|(revision, value)| {
                Arc::new(Revision {
                    revision,
                    value: Arc::new(value),
                })
            })
            .collect();
        Self {
            active: ArcSwap::from_pointee(Revision {
                revision,
                value: Arc::new(value),
            }),
            history: Mutex::new(history),
            retained_history,
        }
    }

    /// Retained previous revisions, oldest first.
    pub fn history(&self) -> Vec<Arc<Revision<T>>> {
        self.history
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// Capture a revision for use throughout an operation.
    pub fn current(&self) -> Arc<Revision<T>> {
        self.active.load_full()
    }

    /// Publish a prevalidated candidate if the expected revision is still active.
    pub fn publish(
        &self,
        expected_revision: u64,
        candidate: T,
    ) -> Result<Arc<Revision<T>>, RevisionError> {
        self.update(expected_revision, |_| Ok(Arc::new(candidate)))
    }

    /// Publish `candidate` under an externally assigned `revision`, which must be newer
    /// than the active one. Used when another component owns revision numbering.
    pub fn publish_at(
        &self,
        revision: u64,
        candidate: T,
    ) -> Result<Arc<Revision<T>>, RevisionError> {
        let mut history = self
            .history
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let previous = self.current();
        if revision <= previous.revision {
            return Err(RevisionError::Conflict {
                expected: revision,
                actual: previous.revision,
            });
        }
        let updated = Arc::new(Revision {
            revision,
            value: Arc::new(candidate),
        });
        history.push_back(previous);
        let evicted = if history.len() > self.retained_history {
            history.pop_front()
        } else {
            None
        };
        self.active.store(Arc::clone(&updated));
        drop(history);
        drop(evicted);
        Ok(updated)
    }

    /// Publish a retained value under a new revision number.
    pub fn rollback(
        &self,
        expected_revision: u64,
        target_revision: u64,
    ) -> Result<Arc<Revision<T>>, RevisionError> {
        self.update(expected_revision, |history| {
            history
                .iter()
                .find(|previous| previous.revision == target_revision)
                .map(|previous| Arc::clone(&previous.value))
                .ok_or(RevisionError::NotRetained {
                    revision: target_revision,
                })
        })
    }

    fn update(
        &self,
        expected_revision: u64,
        next_value: impl FnOnce(&VecDeque<Arc<Revision<T>>>) -> Result<Arc<T>, RevisionError>,
    ) -> Result<Arc<Revision<T>>, RevisionError> {
        let mut history = self
            .history
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let previous = self.current();
        if previous.revision != expected_revision {
            return Err(RevisionError::Conflict {
                expected: expected_revision,
                actual: previous.revision,
            });
        }
        let revision = expected_revision
            .checked_add(1)
            .ok_or(RevisionError::Exhausted)?;
        let updated = Arc::new(Revision {
            revision,
            value: next_value(&history)?,
        });

        history.push_back(previous);
        let evicted = if history.len() > self.retained_history {
            history.pop_front()
        } else {
            None
        };
        self.active.store(Arc::clone(&updated));
        // Reclaim an evicted user value after releasing the writer lock.
        drop(history);
        drop(evicted);
        Ok(updated)
    }
}

/// Lower-case hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(64);
    if let Ok(digest) = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), bytes) {
        for byte in digest.iter() {
            let _ = write!(out, "{byte:02x}");
        }
    }
    out
}

/// SHA-256 over the canonical JSON form of a config. Configs hold file paths, never secrets.
pub fn config_digest(config: &Config) -> String {
    serde_json::to_vec(config)
        .map(|bytes| sha256_hex(&bytes))
        .unwrap_or_default()
}

/// Upper bound for the persisted state file, on write and on read.
pub const MAX_STATE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PERSISTED_HISTORY: usize = 1000;
const STATE_FORMAT: u32 = 1;
const STATE_FILE: &str = "state.json";
const PREV_FILE: &str = "state.prev.json";
const TMP_FILE: &str = "state.json.tmp";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StateRef<'a> {
    format: u32,
    revision: u64,
    config: &'a Config,
    history: Vec<HistoryRef<'a>>,
}

#[derive(Serialize)]
struct HistoryRef<'a> {
    revision: u64,
    config: &'a Config,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StateOwned {
    format: u32,
    revision: u64,
    config: Config,
    history: Vec<HistoryOwned>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryOwned {
    revision: u64,
    config: Config,
}

/// A validated last-known-good snapshot read back from disk.
#[derive(Debug)]
pub struct RecoveredState {
    pub revision: u64,
    pub config: Config,
    /// Retained previous revisions, oldest first.
    pub history: Vec<(u64, Config)>,
    /// True when the primary file was unusable and the previous generation was used.
    pub from_backup: bool,
}

#[derive(Debug)]
pub enum StoreError {
    Io(String),
    /// Persisted state exists but no generation passed validation.
    Corrupt(String),
    TooLarge,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(message) => write!(f, "persistence I/O error: {message}"),
            Self::Corrupt(message) => write!(f, "persisted configuration is corrupt: {message}"),
            Self::TooLarge => write!(f, "persisted state exceeds {MAX_STATE_BYTES} bytes"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind().to_string())
    }
}

/// Crash-safe last-known-good storage: temp file, fsync, rename, directory fsync.
///
/// The previous generation is kept as `state.prev.json` so a damaged primary
/// file never leaves the gateway without a recoverable configuration.
#[derive(Debug, Clone)]
pub struct StateStore {
    dir: PathBuf,
}

impl StateStore {
    /// Open (creating if needed) the persistence directory.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        if !dir.is_dir() {
            return Err(StoreError::Io("not a directory".into()));
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Durably record `active` plus `history` (oldest first) as the committed state.
    pub fn commit(
        &self,
        active: &Revision<Config>,
        history: &[Arc<Revision<Config>>],
    ) -> Result<(), StoreError> {
        use std::io::Write;
        let skip = history.len().saturating_sub(MAX_PERSISTED_HISTORY);
        let state = StateRef {
            format: STATE_FORMAT,
            revision: active.revision,
            config: &active.value,
            history: history[skip..]
                .iter()
                .map(|entry| HistoryRef {
                    revision: entry.revision,
                    config: &entry.value,
                })
                .collect(),
        };
        let bytes = serde_json::to_vec(&state).map_err(|e| StoreError::Io(e.to_string()))?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(StoreError::TooLarge);
        }
        let tmp = self.dir.join(TMP_FILE);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);

        let primary = self.dir.join(STATE_FILE);
        let prev = self.dir.join(PREV_FILE);
        if primary.exists() {
            let _ = std::fs::remove_file(&prev);
            // A hard link keeps `state.json` present at every instant.
            if std::fs::hard_link(&primary, &prev).is_err() {
                let _ = std::fs::copy(&primary, &prev);
            }
        }
        std::fs::rename(&tmp, &primary)?;
        std::fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    /// Load and validate the newest usable generation. `Ok(None)` when nothing was persisted.
    pub fn recover(&self) -> Result<Option<RecoveredState>, StoreError> {
        let _ = std::fs::remove_file(self.dir.join(TMP_FILE));
        let mut failure = None;
        for (name, from_backup) in [(STATE_FILE, false), (PREV_FILE, true)] {
            let path = self.dir.join(name);
            if !path.exists() {
                continue;
            }
            match read_state(&path) {
                Ok(mut state) => {
                    state.from_backup = from_backup;
                    return Ok(Some(state));
                }
                Err(error) => failure = failure.or(Some(error)),
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(None),
        }
    }
}

fn read_state(path: &Path) -> Result<RecoveredState, StoreError> {
    use std::io::Read;
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(StoreError::TooLarge);
    }
    let state: StateOwned = serde_json::from_slice(&bytes)
        .map_err(|e| StoreError::Corrupt(format!("{}: {e}", path.display())))?;
    let corrupt = |reason: &str| StoreError::Corrupt(format!("{}: {reason}", path.display()));
    if state.format != STATE_FORMAT {
        return Err(corrupt("unsupported format version"));
    }
    if state.revision == 0 || state.history.len() > MAX_PERSISTED_HISTORY {
        return Err(corrupt("invalid revision metadata"));
    }
    let mut last = 0;
    for entry in &state.history {
        if entry.revision <= last || entry.revision >= state.revision {
            return Err(corrupt("history revisions are not increasing"));
        }
        last = entry.revision;
    }
    crate::validate(&state.config).map_err(|e| corrupt(&format!("active config: {e}")))?;
    for entry in &state.history {
        crate::validate(&entry.config)
            .map_err(|e| corrupt(&format!("revision {}: {e}", entry.revision)))?;
    }
    Ok(RecoveredState {
        revision: state.revision,
        config: state.config,
        history: state
            .history
            .into_iter()
            .map(|entry| (entry.revision, entry.config))
            .collect(),
        from_backup: false,
    })
}

#[cfg(test)]
mod tests {
    use std::{sync::Barrier, thread};

    use super::*;

    #[test]
    fn publish_at_requires_a_newer_revision_and_keeps_history() {
        let manager = RevisionManager::new("a", 2);
        assert_eq!(manager.publish_at(7, "b").unwrap().revision, 7);
        assert!(manager.publish_at(7, "c").is_err());
        assert!(manager.publish_at(3, "c").is_err());
        assert_eq!(*manager.current().value, "b");
        assert_eq!(
            manager
                .history()
                .iter()
                .map(|r| r.revision)
                .collect::<Vec<_>>(),
            [1]
        );
        assert_eq!(manager.publish(7, "d").unwrap().revision, 8);
    }

    #[test]
    fn a_pinned_revision_survives_publication_and_eviction() {
        let manager = RevisionManager::new("initial", 0);
        let pinned = manager.current();
        let updated = manager.publish(1, "next").unwrap();
        assert_eq!(updated.revision, 2);
        assert_eq!(*manager.current().value, "next");
        assert_eq!(pinned.revision, 1);
        assert_eq!(*pinned.value, "initial");
        assert_eq!(
            manager.rollback(2, 1).unwrap_err(),
            RevisionError::NotRetained { revision: 1 }
        );
    }

    #[test]
    fn competing_writers_using_one_base_have_one_winner() {
        let manager = RevisionManager::new("initial", 2);
        let start = Barrier::new(2);
        let results = thread::scope(|scope| {
            ["one", "two"]
                .map(|candidate| {
                    let manager = &manager;
                    let start = &start;
                    scope.spawn(move || {
                        start.wait();
                        manager.publish(1, candidate)
                    })
                })
                .map(|writer| writer.join().unwrap())
        });
        let conflict = RevisionError::Conflict {
            expected: 1,
            actual: 2,
        };
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| result.as_ref().err() == Some(&conflict))
                .count(),
            1
        );
        assert_eq!(manager.current().revision, 2);
    }

    #[test]
    fn rollback_reuses_value_with_a_new_revision_and_obeys_retention() {
        let manager = RevisionManager::new(String::from("initial"), 2);
        let initial = manager.current();
        manager.publish(1, "second".into()).unwrap();
        manager.publish(2, "third".into()).unwrap();

        assert_eq!(
            manager.rollback(2, 1).unwrap_err(),
            RevisionError::Conflict {
                expected: 2,
                actual: 3
            }
        );
        let rolled_back = manager.rollback(3, 1).unwrap();
        assert_eq!(rolled_back.revision, 4);
        assert!(Arc::ptr_eq(&rolled_back.value, &initial.value));

        assert_eq!(
            manager.rollback(4, 1).unwrap_err(),
            RevisionError::NotRetained { revision: 1 }
        );
        assert_eq!(manager.current().revision, 4);
        assert_eq!(*manager.rollback(4, 3).unwrap().value, "third");
    }

    fn sample() -> Config {
        crate::parse(
            br#"
apiVersion: ferrum.io/v1alpha1
listeners:
  - {name: web, bind: "127.0.0.1:8080", protocol: http}
routes:
  - {id: r, listener: web, host: a.example.com, pathPrefix: /, upstream: u}
upstreams:
  - {id: u, endpoints: [{address: "127.0.0.1:9000", weight: 1}]}
"#,
        )
        .expect("sample config parses")
    }

    fn rev(revision: u64) -> Arc<Revision<Config>> {
        Arc::new(Revision {
            revision,
            value: Arc::new(sample()),
        })
    }

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    // FR-14 / TDD section 8: commit, then recover the committed revision after a crash.
    #[test]
    fn commit_then_recover_round_trips_and_ignores_stale_temp() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path()).unwrap();
        assert!(store.recover().unwrap().is_none());
        store.commit(&rev(3), &[rev(1), rev(2)]).unwrap();
        std::fs::write(dir.path().join(TMP_FILE), b"{half written").unwrap();
        let state = store.recover().unwrap().unwrap();
        assert_eq!(state.revision, 3);
        assert_eq!(
            state.history.iter().map(|h| h.0).collect::<Vec<_>>(),
            [1, 2]
        );
        assert!(!state.from_backup);
        assert!(!dir.path().join(TMP_FILE).exists());
    }

    #[test]
    fn damaged_primary_falls_back_to_previous_generation() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path()).unwrap();
        store.commit(&rev(1), &[]).unwrap();
        store.commit(&rev(2), &[rev(1)]).unwrap();
        std::fs::write(dir.path().join(STATE_FILE), b"{\"format\":1,").unwrap();
        let state = store.recover().unwrap().unwrap();
        assert_eq!(state.revision, 1);
        assert!(state.from_backup);
    }

    #[test]
    fn all_generations_corrupt_is_an_error_not_silent_reset() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path()).unwrap();
        std::fs::write(dir.path().join(STATE_FILE), b"garbage").unwrap();
        assert!(matches!(store.recover(), Err(StoreError::Corrupt(_))));
    }

    #[test]
    fn invalid_history_order_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let store = StateStore::open(dir.path()).unwrap();
        store.commit(&rev(2), &[rev(5)]).unwrap();
        assert!(matches!(store.recover(), Err(StoreError::Corrupt(_))));
    }

    #[test]
    fn restore_trims_history_to_retention() {
        let m = RevisionManager::restore(4, 4u8, vec![(1, 1), (2, 2), (3, 3)], 2);
        assert_eq!(m.current().revision, 4);
        assert_eq!(
            m.history().iter().map(|r| r.revision).collect::<Vec<_>>(),
            [2, 3]
        );
        assert_eq!(m.rollback(4, 2).unwrap().revision, 5);
    }
}
