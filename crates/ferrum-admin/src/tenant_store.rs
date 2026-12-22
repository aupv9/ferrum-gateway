//! `tenancy-state.json`: the source of truth for tenant slices (design section 4.2).
//!
//! Same protocol as `StateStore` (`state.json`): temp file with mode 0600, fsync, hard-link of
//! the previous generation to `tenancy-state.prev.json`, rename, directory fsync. Capped at
//! 64 MiB on write and on read. Contains the platform base configuration (file paths, never
//! secret values) and the tenant slices (same).

use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use ferrum_config::tenancy::slice_canonical_bytes;
use ferrum_model::{Config, MAX_TENANT_CONFIG_BYTES, MAX_TENANTS, TenantSlice};
use ferrum_tenancy::{TenantComposition, TenantId};
use serde::{Deserialize, Serialize};

/// Upper bound for the sidecar, on write and on read (same as `state.json`).
const MAX_STATE_BYTES: u64 = 64 * 1024 * 1024;
const FORMAT: u32 = 1;
const FILE: &str = "tenancy-state.json";
const PREV: &str = "tenancy-state.prev.json";
const TMP: &str = "tenancy-state.json.tmp";
/// Hard upper bound on persisted history entries per tenant (the configured
/// `admin.historySize` is at most 1000 as well).
const MAX_HISTORY: usize = 1000;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HistoryEntry {
    pub revision: u64,
    pub slice: TenantSlice,
    /// Canonical size, cached for the byte budget (recomputed on load).
    #[serde(skip)]
    pub bytes: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TenantEntry {
    pub revision: u64,
    pub slice: TenantSlice,
    pub history: VecDeque<HistoryEntry>,
}

impl TenantEntry {
    pub fn empty() -> Self {
        Self {
            revision: 1,
            slice: TenantSlice {
                api_version: ferrum_model::API_VERSION.to_owned(),
                ..TenantSlice::default()
            },
            history: VecDeque::new(),
        }
    }

    pub fn history_bytes(&self) -> usize {
        self.history.iter().map(|h| h.bytes).sum()
    }
}

/// Everything the tenancy layer keeps. `statuses` is derived on every compose and not persisted.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct State {
    pub format: u32,
    pub platform_revision: u64,
    pub platform_base: Config,
    pub tenants: BTreeMap<String, TenantEntry>,
    #[serde(skip)]
    pub statuses: BTreeMap<String, TenantComposition>,
}

impl State {
    pub fn new(base: Config) -> Self {
        Self {
            format: FORMAT,
            platform_revision: 1,
            platform_base: base,
            tenants: BTreeMap::new(),
            statuses: BTreeMap::new(),
        }
    }

    /// Drop the oldest history entry of the tenant whose history is biggest. `false` when no
    /// history is left to drop.
    pub fn trim_history(&mut self) -> bool {
        let biggest = self
            .tenants
            .iter()
            .filter(|(_, e)| !e.history.is_empty())
            .max_by_key(|(_, e)| e.history_bytes())
            .map(|(id, _)| id.clone());
        match biggest.and_then(|id| self.tenants.get_mut(&id)) {
            Some(entry) => entry.history.pop_front().is_some(),
            None => false,
        }
    }
}

#[derive(Debug)]
pub(crate) enum StoreError {
    Io(String),
    Corrupt(String),
    TooLarge,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m) => write!(f, "tenancy persistence I/O error: {m}"),
            Self::Corrupt(m) => write!(f, "persisted tenancy state is corrupt: {m}"),
            Self::TooLarge => write!(f, "persisted tenancy state exceeds {MAX_STATE_BYTES} bytes"),
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind().to_string())
    }
}

pub(crate) struct Recovered {
    pub state: State,
    pub from_backup: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct SidecarStore {
    dir: PathBuf,
}

impl SidecarStore {
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        if !dir.is_dir() {
            return Err(StoreError::Io("not a directory".into()));
        }
        Ok(Self { dir })
    }

    pub fn commit(&self, state: &State) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec(state).map_err(|e| StoreError::Io(e.to_string()))?;
        if bytes.len() as u64 > MAX_STATE_BYTES {
            return Err(StoreError::TooLarge);
        }
        let tmp = self.dir.join(TMP);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        let primary = self.dir.join(FILE);
        let prev = self.dir.join(PREV);
        if primary.exists() {
            let _ = std::fs::remove_file(&prev);
            // A hard link keeps the primary present at every instant.
            if std::fs::hard_link(&primary, &prev).is_err() {
                let _ = std::fs::copy(&primary, &prev);
            }
        }
        std::fs::rename(&tmp, &primary)?;
        std::fs::File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    /// Newest usable generation; `Ok(None)` when nothing was ever persisted; an error when state
    /// exists but every generation is damaged.
    pub fn recover(&self) -> Result<Option<Recovered>, StoreError> {
        let _ = std::fs::remove_file(self.dir.join(TMP));
        let mut failure = None;
        for (name, from_backup) in [(FILE, false), (PREV, true)] {
            let path = self.dir.join(name);
            if !path.exists() {
                continue;
            }
            match read_state(&path) {
                Ok(state) => return Ok(Some(Recovered { state, from_backup })),
                Err(error) => failure = failure.or(Some(error)),
            }
        }
        match failure {
            Some(error) => Err(error),
            None => Ok(None),
        }
    }
}

fn read_state(path: &Path) -> Result<State, StoreError> {
    let file = std::fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(StoreError::TooLarge);
    }
    let corrupt = |reason: &str| StoreError::Corrupt(format!("{}: {reason}", path.display()));
    let mut state: State = serde_json::from_slice(&bytes)
        .map_err(|e| StoreError::Corrupt(format!("{}: {e}", path.display())))?;
    if state.format != FORMAT {
        return Err(corrupt("unsupported format version"));
    }
    if state.platform_revision == 0 || state.tenants.len() > MAX_TENANTS {
        return Err(corrupt("invalid revision metadata"));
    }
    // The platform base without the tenant slices: the composition that follows validates
    // the composed configuration.
    ferrum_config::validate_platform(&state.platform_base)
        .map_err(|e| corrupt(&format!("platform base: {e}")))?;
    let known: Vec<&str> = state
        .platform_base
        .tenancy
        .as_ref()
        .map(|t| t.tenants.iter().map(|t| t.id.as_str()).collect())
        .ok_or_else(|| corrupt("platform base has no tenancy section"))?;
    for (id, entry) in &mut state.tenants {
        if TenantId::parse(id).is_err() || !known.contains(&id.as_str()) {
            return Err(corrupt("tenant is not part of the platform configuration"));
        }
        if entry.revision == 0 || entry.history.len() > MAX_HISTORY {
            return Err(corrupt("invalid tenant revision metadata"));
        }
        if slice_canonical_bytes(&entry.slice).len() > MAX_TENANT_CONFIG_BYTES {
            return Err(corrupt("tenant slice is too large"));
        }
        let mut last = 0;
        for h in &mut entry.history {
            if h.revision <= last || h.revision >= entry.revision {
                return Err(corrupt("tenant history revisions are not increasing"));
            }
            last = h.revision;
            h.bytes = slice_canonical_bytes(&h.slice).len();
            if h.bytes > MAX_TENANT_CONFIG_BYTES {
                return Err(corrupt("tenant history entry is too large"));
            }
        }
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f029_trim_history_drops_the_oldest_entry_of_the_biggest_history() {
        let entry = |sizes: &[usize]| {
            let mut e = TenantEntry::empty();
            for (i, bytes) in sizes.iter().enumerate() {
                e.history.push_back(HistoryEntry {
                    revision: i as u64 + 1,
                    slice: TenantSlice::default(),
                    bytes: *bytes,
                });
            }
            e
        };
        let base: Config = serde_json::from_value(serde_json::json!({
            "apiVersion": "ferrum.io/v1alpha1", "listeners": [], "routes": [], "upstreams": []
        }))
        .unwrap();
        let mut state = State::new(base);
        state.tenants.insert("a".into(), entry(&[10, 10]));
        state.tenants.insert("b".into(), entry(&[500, 500, 500]));
        assert!(state.trim_history());
        assert_eq!(state.tenants["a"].history.len(), 2);
        assert_eq!(state.tenants["b"].history.len(), 2);
        assert_eq!(state.tenants["b"].history[0].revision, 2);
        let mut drained = 0;
        while state.trim_history() {
            drained += 1;
        }
        assert_eq!(drained, 4);
        assert!(!state.trim_history());
    }
}
