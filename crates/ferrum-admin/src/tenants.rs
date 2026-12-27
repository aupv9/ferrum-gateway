//! `TenantService`: the single writer in multi-tenant mode (design sections 2.2, 4.2).
//!
//! One mutex serialises every writer (tenant PUT / rollback / assets, platform PUT / rollback,
//! the SIGHUP hook), and this service is the only caller of `ConfigService::apply`. Three
//! revision counters exist: the platform revision (ETag of `GET /v1/config`), one revision per
//! tenant (ETag of the slice) and the composed revision (the `ConfigService` revision).
//!
//! Order of every write: compose (strict for the submitting tenant) and dry-run validate, commit
//! the sidecar (`tenancy-state.json`, the source of truth for slices), then apply the composed
//! configuration. A crash between commit and apply is repaired at the next start.

use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    io::Write,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use ferrum_config::{
    config_digest,
    tenancy::{
        ComposeContext, ComposeError, Composed, compose, reject_tenant_objects,
        slice_canonical_bytes, split_tenant_objects, strip_tenant_objects,
    },
};
use ferrum_model::{Config, Tenant, TenantBudgets, TenantSlice};
use ferrum_tenancy::{
    Exclusion, MAX_REPORTED_EXCLUSIONS, ObjectKind, TenantComposition, TenantRuntimeUsage,
    TenantUsage,
};
use openssl::x509::X509;
use serde::Serialize;

use crate::{
    assets::{self, AssetKind, Plan},
    service::{Applied, ConfigManager, ConfigService, ManagerError},
    startup::take_restart_only,
    tenant_store::{HistoryEntry, SidecarStore, State, TenantEntry},
};

/// Largest asset a tenant may upload.
pub const MAX_ASSET_BYTES: usize = 1 << 20;
/// Assets (files) per tenant asset directory.
pub const MAX_ASSETS: usize = 32;
/// Total bytes of a tenant's assets.
pub const MAX_ASSET_TOTAL_BYTES: usize = 4 << 20;
/// Byte budget of the retained slice history of one tenant.
const MAX_HISTORY_BYTES: usize = 4 << 20;
/// Violations listed in a 422 body.
pub const MAX_VIOLATIONS: usize = 20;
/// Entries read from an asset directory (bounds a platform-provisioned directory too).
const MAX_DIR_ENTRIES: usize = 256;

/// Runtime usage of every tenant (`ProxyPlane::tenant_usage`).
pub type UsageFn = Arc<dyn Fn() -> Vec<TenantRuntimeUsage> + Send + Sync>;
/// Prometheus text restricted to one tenant (`ProxyPlane::render_tenant_metrics`).
pub type TenantMetricsFn = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// Reads of runtime state supplied by the data plane (`ProxyPlane::tenant_usage` and
/// `ProxyPlane::render_tenant_metrics`).
#[derive(Clone, Default)]
pub struct TenantHooks {
    pub usage: Option<UsageFn>,
    pub metrics: Option<TenantMetricsFn>,
}

pub struct TenantOptions {
    /// `admin.persistenceDir` (required in tenancy mode).
    pub persistence_dir: PathBuf,
    /// `admin.historySize`.
    pub history_size: usize,
    /// Own listener binds, admin bind and the operations port (destination policy).
    pub reserved: Vec<SocketAddr>,
    pub hooks: TenantHooks,
}

#[derive(Debug, Clone)]
pub enum TenantError {
    /// 422: `code` is the envelope code (`invalid_config`, `invalid_slice`, ...).
    Invalid {
        code: &'static str,
        field: String,
        message: String,
        violations: Vec<Exclusion>,
    },
    /// 412.
    Conflict {
        expected: u64,
        actual: u64,
    },
    /// 404: rollback target not retained.
    NotRetained(u64),
    /// 404: tenant (or asset) does not exist.
    NotFound,
    /// 409: the asset is referenced by the live slice.
    AssetInUse(String),
    /// 503: persistence or apply failed.
    Unavailable(String),
    Internal(String),
}

impl TenantError {
    fn invalid(code: &'static str, field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Invalid {
            code,
            field: field.into(),
            message: message.into(),
            violations: Vec::new(),
        }
    }
}

impl std::fmt::Display for TenantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid { field, message, .. } => write!(f, "{field}: {message}"),
            Self::Conflict { expected, actual } => {
                write!(
                    f,
                    "expected revision {expected}, active revision is {actual}"
                )
            }
            Self::NotRetained(r) => write!(f, "revision {r} is not retained"),
            Self::NotFound => f.write_str("not found"),
            Self::AssetInUse(name) => write!(f, "asset {name} is referenced"),
            Self::Unavailable(m) | Self::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for TenantError {}

impl From<ManagerError> for TenantError {
    fn from(error: ManagerError) -> Self {
        match error {
            ManagerError::Invalid { field, message } => {
                Self::invalid("invalid_config", field, message)
            }
            ManagerError::Conflict { expected, actual } => Self::Unavailable(format!(
                "composed revision moved from {expected} to {actual} during the write"
            )),
            ManagerError::NotRetained(r) => Self::NotRetained(r),
            ManagerError::Unavailable(m) => Self::Unavailable(m),
            ManagerError::Internal(m) => Self::Internal(m),
        }
    }
}

impl From<ComposeError> for TenantError {
    fn from(error: ComposeError) -> Self {
        match error {
            ComposeError::Platform(e) => Self::invalid("invalid_config", e.field(), e.to_string()),
            ComposeError::Slice(e) => Self::Invalid {
                code: "invalid_slice",
                field: e.field,
                message: e.message,
                violations: e.violations.into_iter().take(MAX_VIOLATIONS).collect(),
            },
        }
    }
}

/// Result of a tenant write (PUT or rollback).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantWrite {
    pub tenant_revision: u64,
    pub composed_revision: u64,
    pub usage: TenantUsage,
    pub excluded: Vec<Exclusion>,
}

/// Result of a tenant dry run.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantPreview {
    pub valid: bool,
    pub usage: TenantUsage,
    pub excluded: Vec<Exclusion>,
}

/// Result of a platform write.
#[derive(Debug, Clone)]
pub struct PlatformWrite {
    pub platform_revision: u64,
    pub applied: Applied,
    /// All exclusions after the write (at most `MAX_REPORTED_EXCLUSIONS`).
    pub excluded: Vec<Exclusion>,
}

#[derive(Debug, Clone)]
pub struct PlatformPreview {
    pub digest: String,
    pub excluded: Vec<Exclusion>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantRecord {
    pub id: String,
    pub tenant_revision: u64,
    pub usage: TenantUsage,
    pub budgets: TenantBudgets,
    pub excluded_count: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeUsage {
    pub in_flight: usize,
    pub websockets: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TenantStatus {
    pub tenant_revision: u64,
    pub composed_revision: u64,
    pub applied_revision: u64,
    pub ready: bool,
    pub usage: TenantUsage,
    pub budgets: TenantBudgets,
    pub runtime: RuntimeUsage,
    pub excluded: Vec<Exclusion>,
    pub excluded_truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AssetInfo {
    pub name: String,
    /// Absent for a file the platform put there that is none of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<AssetKind>,
    /// Not shown for a shared secret (see `assets::public_digest`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub bytes: usize,
    /// Unix seconds, for certificates.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<i64>,
    /// A newer upload waits for the other half of its certificate.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub pending: bool,
}

#[derive(Debug, Clone)]
pub struct AssetWrite {
    pub asset: AssetInfo,
    /// Set when the asset is referenced by the slice and the composed config was republished.
    pub composed_revision: Option<u64>,
    /// Set when the file is not in service yet, with the reason.
    pub waiting: Option<String>,
}

struct Bucket {
    tokens: f64,
    last: Instant,
}

pub struct TenantService {
    manager: Arc<ConfigService>,
    store: SidecarStore,
    asset_root: PathBuf,
    reserved: Vec<SocketAddr>,
    history_size: usize,
    hooks: TenantHooks,
    /// Serialises every writer.
    writer: Mutex<()>,
    state: ArcSwap<State>,
    buckets: Mutex<HashMap<String, Bucket>>,
    recovered_from_backup: bool,
}

fn tenant_def<'a>(config: &'a Config, id: &str) -> Option<&'a Tenant> {
    config
        .tenancy
        .as_ref()
        .and_then(|t| t.tenants.iter().find(|t| t.id == id))
}

fn is_empty_slice(slice: &TenantSlice) -> bool {
    slice.routes.is_empty() && slice.upstreams.is_empty() && slice.certificates.is_empty()
}

fn slices_of(tenants: &BTreeMap<String, TenantEntry>) -> BTreeMap<String, TenantSlice> {
    tenants
        .iter()
        .map(|(id, e)| (id.clone(), e.slice.clone()))
        .collect()
}

/// Every string value of `value` equals `name` (optionally behind `./`).
fn mentions(value: &serde_json::Value, name: &str) -> bool {
    match value {
        serde_json::Value::String(s) => s == name || s.strip_prefix("./") == Some(name),
        serde_json::Value::Array(items) => items.iter().any(|v| mentions(v, name)),
        serde_json::Value::Object(map) => map.values().any(|v| mentions(v, name)),
        _ => false,
    }
}

fn slice_references(slice: &TenantSlice, name: &str) -> bool {
    serde_json::to_value(slice).is_ok_and(|v| mentions(&v, name))
}

/// `[a-z0-9._-]{1,64}` and not a dot-name (so never `.`, `..` or a staging file).
pub fn valid_asset_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('.')
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn cap_exclusions(statuses: &BTreeMap<String, TenantComposition>) -> Vec<Exclusion> {
    statuses
        .values()
        .flat_map(|c| c.excluded.iter().cloned())
        .take(MAX_REPORTED_EXCLUSIONS)
        .collect()
}

impl TenantService {
    /// The configuration the data plane must start from, computed before `ConfigService::open`
    /// so a first start publishes the composed configuration as revision 1 instead of
    /// adopting it as revision 2. Pure: reads the sidecar, writes nothing.
    pub fn startup_config(
        initial: &Config,
        persistence_dir: &Path,
        reserved: &[SocketAddr],
    ) -> Result<Config, TenantError> {
        let store = SidecarStore::open(persistence_dir)
            .map_err(|e| TenantError::Unavailable(e.to_string()))?;
        let asset_root = persistence_dir.join("tenants");
        let state = match store
            .recover()
            .map_err(|e| TenantError::Unavailable(e.to_string()))?
        {
            Some(r) => with_restart_only_of(r.state, initial),
            None => initial_state(initial)?,
        };
        let composed = compose_state(&state, &asset_root, reserved)?;
        Ok(composed.config)
    }

    /// Start-up (before the data plane runs). Loads the sidecar (`.prev` as fallback; damaged
    /// generations are an error), recomposes, and when the result differs from the
    /// configuration `manager` recovered (a crash between sidecar commit and apply) adopts it
    /// as a new revision without calling the applier.
    pub fn open(
        initial: Config,
        manager: Arc<ConfigService>,
        options: TenantOptions,
    ) -> Result<Self, TenantError> {
        let store = SidecarStore::open(&options.persistence_dir)
            .map_err(|e| TenantError::Unavailable(e.to_string()))?;
        let asset_root = options.persistence_dir.join("tenants");
        let recovered = store
            .recover()
            .map_err(|e| TenantError::Unavailable(e.to_string()))?;
        let fresh = recovered.is_none();
        let (mut state, from_backup) = match recovered {
            Some(r) => (with_restart_only_of(r.state, &initial), r.from_backup),
            None => {
                // No sidecar: start from the recovered composed configuration when it already
                // is a tenancy configuration, otherwise from the file. The file also wins when
                // it composes to exactly that configuration (a first start): composing prunes
                // FR-19 references to tenant routes that are not served yet, so a base split
                // back out of the composition would lose them (design section 2.3).
                let current = manager.current();
                let from_file = || {
                    initial_state(&initial)
                        .and_then(|state| compose_state(&state, &asset_root, &options.reserved))
                        .is_ok_and(|composed| {
                            config_digest(&composed.config) == config_digest(&current.config)
                        })
                };
                let source = if current.config.tenancy.is_some() && !from_file() {
                    (*current.config).clone()
                } else {
                    initial
                };
                (initial_state(&source)?, false)
            }
        };
        sync_tenants(&mut state);
        let reserved = options.reserved;
        let composed = compose_state(&state, &asset_root, &reserved)?;
        state.statuses = composed.statuses;
        if fresh || manager.restart_changed() {
            store
                .commit(&state)
                .map_err(|e| TenantError::Unavailable(e.to_string()))?;
        }
        let recovered_digest = config_digest(&manager.current().config);
        if manager.restart_changed() || config_digest(&composed.config) != recovered_digest {
            manager.adopt_startup(composed.config)?;
        }
        Ok(Self {
            manager,
            store,
            asset_root,
            reserved,
            history_size: options.history_size,
            hooks: options.hooks,
            writer: Mutex::new(()),
            state: ArcSwap::from_pointee(state),
            buckets: Mutex::new(HashMap::new()),
            recovered_from_backup: from_backup,
        })
    }

    pub fn recovered_from_backup(&self) -> bool {
        self.recovered_from_backup
    }

    // ---------------------------------------------------------------- reads

    /// `(id, tokenFile)` of every tenant that declares its own admin token.
    pub fn token_files(&self) -> Vec<(String, PathBuf)> {
        self.state
            .load()
            .platform_base
            .tenancy
            .iter()
            .flat_map(|t| t.tenants.iter())
            .filter_map(|t| t.token_file.clone().map(|f| (t.id.clone(), f)))
            .collect()
    }

    pub fn tenant_exists(&self, id: &str) -> bool {
        self.state.load().tenants.contains_key(id)
    }

    pub fn tenant_ids(&self) -> Vec<String> {
        self.state.load().tenants.keys().cloned().collect()
    }

    pub fn platform_revision(&self) -> u64 {
        self.state.load().platform_revision
    }

    pub fn tenant_count(&self) -> usize {
        self.state.load().tenants.len()
    }

    /// The platform-owned base (tenant objects never present) and its revision.
    pub fn platform_view(&self) -> (u64, Config) {
        let state = self.state.load();
        (state.platform_revision, state.platform_base.clone())
    }

    pub fn max_config_bytes(&self, tenant: &str) -> Option<usize> {
        tenant_def(&self.state.load().platform_base, tenant).map(|t| t.budgets.max_config_bytes)
    }

    pub fn tenant_slice(&self, tenant: &str) -> Option<(u64, TenantSlice)> {
        self.state
            .load()
            .tenants
            .get(tenant)
            .map(|e| (e.revision, e.slice.clone()))
    }

    fn record_of(state: &State, id: &str) -> Option<TenantRecord> {
        let entry = state.tenants.get(id)?;
        let def = tenant_def(&state.platform_base, id)?;
        let composition = state.statuses.get(id).cloned().unwrap_or_default();
        Some(TenantRecord {
            id: id.to_owned(),
            tenant_revision: entry.revision,
            usage: composition.usage,
            budgets: def.budgets.clone(),
            excluded_count: composition.excluded.len(),
        })
    }

    pub fn tenant_record(&self, id: &str) -> Option<TenantRecord> {
        Self::record_of(&self.state.load(), id)
    }

    pub fn tenant_records(&self) -> Vec<TenantRecord> {
        let state = self.state.load();
        state
            .tenants
            .keys()
            .filter_map(|id| Self::record_of(&state, id))
            .collect()
    }

    pub fn tenant_status(&self, id: &str) -> Option<TenantStatus> {
        let state = self.state.load();
        let record = Self::record_of(&state, id)?;
        let composition = state.statuses.get(id).cloned().unwrap_or_default();
        let status = self.manager.status();
        let runtime = self
            .hooks
            .usage
            .as_ref()
            .and_then(|f| f().into_iter().find(|u| u.tenant == id))
            .map_or(
                RuntimeUsage {
                    in_flight: 0,
                    websockets: 0,
                },
                |u| RuntimeUsage {
                    in_flight: u.in_flight,
                    websockets: u.websockets,
                },
            );
        Some(TenantStatus {
            tenant_revision: record.tenant_revision,
            composed_revision: status.committed_revision,
            applied_revision: status.applied_revision,
            ready: status.ready,
            usage: composition.usage,
            budgets: record.budgets,
            runtime,
            excluded: composition.excluded,
            excluded_truncated: composition.truncated,
        })
    }

    /// Prometheus text restricted to `tenant`; `None` when no exporter is attached.
    pub fn tenant_metrics(&self, tenant: &str) -> Option<String> {
        self.hooks.metrics.as_ref().map(|f| f(tenant))
    }

    /// The configuration the data plane serves (tenant objects included).
    pub fn composed_view(&self) -> (u64, Arc<Config>) {
        let view = self.manager.current();
        (view.revision, view.config)
    }

    /// Token bucket for tenant admin writes. `Err(wait)` when the budget is spent.
    pub fn check_write_rate(&self, tenant: &str) -> Result<(), Duration> {
        let state = self.state.load();
        let Some(def) = tenant_def(&state.platform_base, tenant) else {
            return Ok(());
        };
        let capacity = f64::from(def.budgets.max_writes_per_minute);
        if capacity < 1.0 {
            return Err(Duration::from_secs(60));
        }
        let per_second = capacity / 60.0;
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let bucket = buckets.entry(tenant.to_owned()).or_insert(Bucket {
            tokens: capacity,
            last: now,
        });
        let elapsed = now.saturating_duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * per_second).min(capacity);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            let wait = ((1.0 - bucket.tokens) / per_second).ceil().max(1.0);
            Err(Duration::from_secs_f64(wait))
        }
    }

    // --------------------------------------------------------------- writes

    fn compose(&self, state: &State, strict: Option<&str>) -> Result<Composed, TenantError> {
        Ok(compose(
            &state.platform_base,
            &slices_of(&state.tenants),
            &ComposeContext {
                asset_root: &self.asset_root,
                reserved: &self.reserved,
                strict_tenant: strict,
            },
        )?)
    }

    /// Count a write refused before it reached `apply` in `reload_total{result="failure"}`
    /// (the applier counts the ones that reached it).
    fn counted<T>(
        &self,
        work: impl FnOnce(&Cell<bool>) -> Result<T, TenantError>,
    ) -> Result<T, TenantError> {
        let reached = Cell::new(false);
        let result = work(&reached);
        if result.is_err() && !reached.get() {
            self.manager.record_rejected();
        }
        result
    }

    /// Dry-run validate, commit the sidecar, publish the new state, apply the composed config.
    fn commit_and_apply(
        &self,
        mut next: State,
        composed: Composed,
        reached: &Cell<bool>,
    ) -> Result<Applied, TenantError> {
        self.manager.validate(&composed.config)?;
        next.statuses = composed.statuses;
        loop {
            match self.store.commit(&next) {
                Ok(()) => break,
                Err(crate::tenant_store::StoreError::TooLarge) if next.trim_history() => {}
                Err(e) => return Err(TenantError::Unavailable(e.to_string())),
            }
        }
        let next = Arc::new(next);
        self.state.store(Arc::clone(&next));
        self.buckets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|id, _| next.tenants.contains_key(id));
        reached.set(true);
        let expected = self.manager.current().revision;
        self.manager
            .apply(expected, composed.config)
            .map_err(TenantError::from)
    }

    fn write_of(&self, tenant: &str, applied: &Applied) -> TenantWrite {
        let state = self.state.load();
        let composition = state.statuses.get(tenant).cloned().unwrap_or_default();
        TenantWrite {
            tenant_revision: state.tenants.get(tenant).map_or(0, |e| e.revision),
            composed_revision: applied.revision,
            usage: composition.usage,
            excluded: composition.excluded,
        }
    }

    fn prepare_tenant_state(
        &self,
        tenant: &str,
        expected: u64,
        slice: TenantSlice,
    ) -> Result<State, TenantError> {
        let current = self.state.load_full();
        let entry = current.tenants.get(tenant).ok_or(TenantError::NotFound)?;
        if entry.revision != expected {
            return Err(TenantError::Conflict {
                expected,
                actual: entry.revision,
            });
        }
        let mut next = (*current).clone();
        let entry = next.tenants.get_mut(tenant).ok_or(TenantError::NotFound)?;
        let previous = std::mem::replace(&mut entry.slice, slice);
        let bytes = slice_canonical_bytes(&previous).len();
        entry.history.push_back(HistoryEntry {
            revision: entry.revision,
            slice: previous,
            bytes,
        });
        while entry.history.len() > self.history_size
            || (entry.history_bytes() > MAX_HISTORY_BYTES && entry.history.len() > 1)
        {
            entry.history.pop_front();
        }
        entry.revision = entry.revision.saturating_add(1);
        Ok(next)
    }

    pub fn put_tenant(
        &self,
        tenant: &str,
        expected: u64,
        slice: TenantSlice,
    ) -> Result<TenantWrite, TenantError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        self.counted(|reached| {
            let next = self.prepare_tenant_state(tenant, expected, slice)?;
            let composed = self.compose(&next, Some(tenant))?;
            let applied = self.commit_and_apply(next, composed, reached)?;
            Ok(self.write_of(tenant, &applied))
        })
    }

    /// Strict dry run of a slice (compose plus the data plane preflight); nothing is stored.
    pub fn validate_tenant(
        &self,
        tenant: &str,
        slice: TenantSlice,
    ) -> Result<TenantPreview, TenantError> {
        let current = self.state.load_full();
        let entry = current.tenants.get(tenant).ok_or(TenantError::NotFound)?;
        let mut next = (*current).clone();
        if let Some(e) = next.tenants.get_mut(tenant) {
            e.slice = slice;
            e.revision = entry.revision;
        }
        let composed = self.compose(&next, Some(tenant))?;
        self.manager.validate(&composed.config)?;
        let composition = composed.statuses.get(tenant).cloned().unwrap_or_default();
        Ok(TenantPreview {
            valid: true,
            usage: composition.usage,
            excluded: composition.excluded,
        })
    }

    pub fn rollback_tenant(
        &self,
        tenant: &str,
        expected: u64,
        target: u64,
    ) -> Result<TenantWrite, TenantError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        self.counted(|reached| {
            let current = self.state.load_full();
            let entry = current.tenants.get(tenant).ok_or(TenantError::NotFound)?;
            if entry.revision != expected {
                return Err(TenantError::Conflict {
                    expected,
                    actual: entry.revision,
                });
            }
            let slice = entry
                .history
                .iter()
                .find(|h| h.revision == target)
                .map(|h| h.slice.clone())
                .ok_or(TenantError::NotRetained(target))?;
            let next = self.prepare_tenant_state(tenant, expected, slice)?;
            let composed = self.compose(&next, Some(tenant))?;
            let applied = self.commit_and_apply(next, composed, reached)?;
            Ok(self.write_of(tenant, &applied))
        })
    }

    /// Platform-owned part of a candidate: tagged objects refused, tenancy kept, tenants
    /// synchronised with the stored slices.
    fn plan_platform(
        &self,
        current: &State,
        expected: Option<u64>,
        candidate: Config,
        remove: &[String],
    ) -> Result<State, TenantError> {
        if let Some(expected) = expected
            && expected != current.platform_revision
        {
            return Err(TenantError::Conflict {
                expected,
                actual: current.platform_revision,
            });
        }
        reject_tenant_objects(&candidate).map_err(|e| {
            TenantError::invalid("tenant_objects_not_allowed", e.field(), e.to_string())
        })?;
        let Some(tenancy) = candidate.tenancy.as_ref() else {
            return Err(TenantError::invalid(
                "tenancy_required",
                "tenancy",
                "the tenancy section cannot be removed while the gateway runs in multi-tenant mode",
            ));
        };
        let wanted: BTreeSet<&str> = tenancy.tenants.iter().map(|t| t.id.as_str()).collect();
        for (id, entry) in &current.tenants {
            if !wanted.contains(id.as_str())
                && !is_empty_slice(&entry.slice)
                && !remove.iter().any(|r| r == id)
            {
                return Err(TenantError::invalid(
                    "tenant_not_empty",
                    "tenancy.tenants",
                    format!(
                        "tenant {id} still owns objects; list it in removeTenants to drop them"
                    ),
                ));
            }
        }
        for id in remove {
            if !current.tenants.contains_key(id) || wanted.contains(id.as_str()) {
                return Err(TenantError::invalid(
                    "invalid_remove_tenants",
                    "removeTenants",
                    format!("{id} is not a tenant that this configuration removes"),
                ));
            }
        }
        let mut next = current.clone();
        next.platform_base = candidate;
        next.platform_revision = current.platform_revision.saturating_add(1);
        sync_tenants(&mut next);
        Ok(next)
    }

    fn remove_assets_of(&self, current: &State, next: &State) {
        for id in current.tenants.keys() {
            if !next.tenants.contains_key(id) {
                // Only the default per-tenant directory is ours to delete.
                let _ = std::fs::remove_dir_all(self.asset_root.join(id));
            }
        }
    }

    pub fn put_platform(
        &self,
        expected: Option<u64>,
        candidate: Config,
        remove: &[String],
    ) -> Result<PlatformWrite, TenantError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        self.counted(|reached| {
            let current = self.state.load_full();
            let next = self.plan_platform(&current, expected, candidate, remove)?;
            let composed = self.compose(&next, None)?;
            let platform_revision = next.platform_revision;
            let applied = self.commit_and_apply(next, composed, reached)?;
            let state = self.state.load();
            self.remove_assets_of(&current, &state);
            Ok(PlatformWrite {
                platform_revision,
                applied,
                excluded: cap_exclusions(&state.statuses),
            })
        })
    }

    pub fn validate_platform(
        &self,
        candidate: Config,
        remove: &[String],
    ) -> Result<PlatformPreview, TenantError> {
        let current = self.state.load_full();
        let next = self.plan_platform(&current, None, candidate, remove)?;
        let composed = self.compose(&next, None)?;
        self.manager.validate(&composed.config)?;
        Ok(PlatformPreview {
            digest: config_digest(&composed.config),
            excluded: cap_exclusions(&composed.statuses),
        })
    }

    /// Restore the platform-owned content of the retained composed revision `target` as a new
    /// platform revision. Tenant slices are never touched.
    pub fn rollback_platform(
        &self,
        expected: u64,
        target: u64,
    ) -> Result<PlatformWrite, TenantError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        self.counted(|reached| {
            let current = self.state.load_full();
            if expected != current.platform_revision {
                return Err(TenantError::Conflict {
                    expected,
                    actual: current.platform_revision,
                });
            }
            let retained = self
                .manager
                .retained(target)
                .ok_or(TenantError::NotRetained(target))?;
            let base = strip_tenant_objects(&retained);
            let next = self.plan_platform(&current, None, base, &[])?;
            let composed = self.compose(&next, None)?;
            let platform_revision = next.platform_revision;
            let applied = self.commit_and_apply(next, composed, reached)?;
            let state = self.state.load();
            Ok(PlatformWrite {
                platform_revision,
                applied,
                excluded: cap_exclusions(&state.statuses),
            })
        })
    }

    // --------------------------------------------------------------- assets

    fn asset_dir(&self, state: &State, tenant: &str) -> PathBuf {
        tenant_def(&state.platform_base, tenant)
            .and_then(|t| t.asset_dir.clone())
            .unwrap_or_else(|| self.asset_root.join(tenant))
    }

    pub fn put_asset(
        &self,
        tenant: &str,
        name: &str,
        bytes: &[u8],
    ) -> Result<AssetWrite, TenantError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let invalid = |message: &str| TenantError::invalid("invalid_asset", "name", message);
        if !valid_asset_name(name) {
            return Err(invalid(
                "asset names are [a-z0-9._-], 1 to 64 characters, no leading dot",
            ));
        }
        if bytes.is_empty() || bytes.len() > MAX_ASSET_BYTES {
            return Err(TenantError::invalid(
                "invalid_asset",
                "body",
                format!("an asset is 1 to {MAX_ASSET_BYTES} bytes"),
            ));
        }
        let kind = assets::classify(bytes)
            .map_err(|message| TenantError::invalid("invalid_asset", "body", message))?;
        let current = self.state.load_full();
        let entry = current.tenants.get(tenant).ok_or(TenantError::NotFound)?;
        let dir = self.asset_dir(&current, tenant);
        let excluded = |id: &str| {
            current.statuses.get(tenant).is_some_and(|c| {
                c.excluded
                    .iter()
                    .any(|e| e.kind == ObjectKind::Certificate && e.id == id)
            })
        };
        let pairs = assets::pairs_of(&entry.slice, excluded);
        let (files, waiting) = match assets::plan(&dir, name, bytes, &pairs) {
            Plan::Replace(files) => (files, None),
            Plan::Wait(reason) => {
                let file = assets::pending_name(name);
                (BTreeMap::from([(file, bytes.to_vec())]), Some(reason))
            }
            Plan::Refuse(message) => {
                return Err(TenantError::invalid("asset_unusable", "body", message));
            }
        };
        // Files taken from the waiting ones already count, so only the upload is new.
        let target = if waiting.is_some() {
            assets::pending_name(name)
        } else {
            name.to_owned()
        };
        let (count, total, existing) = dir_usage(&dir, &target);
        let count_after = count + usize::from(existing.is_none() && waiting.is_none());
        let total_after = total - existing.unwrap_or(0) + bytes.len();
        if count_after > MAX_ASSETS || total_after > MAX_ASSET_TOTAL_BYTES {
            return Err(TenantError::invalid(
                "asset_quota_exceeded",
                "name",
                format!(
                    "a tenant may keep at most {MAX_ASSETS} assets and {MAX_ASSET_TOTAL_BYTES} bytes"
                ),
            ));
        }
        let failed = |e| TenantError::Unavailable(format!("asset write failed: {e}"));
        let mut asset = describe(name, Some(kind), bytes);
        if waiting.is_some() {
            write_private(&dir, &target, bytes).map_err(failed)?;
            asset.pending = true;
            return Ok(AssetWrite {
                asset,
                composed_revision: None,
                waiting,
            });
        }
        let referenced = files
            .keys()
            .any(|name| slice_references(&entry.slice, name));
        let previous: Vec<_> = files
            .keys()
            .map(|name| (name, assets::read(&dir, name)))
            .collect();
        let restore = || {
            for (name, bytes) in &previous {
                let _ = match bytes {
                    Some(bytes) => write_private(&dir, name, bytes),
                    None => std::fs::remove_file(dir.join(name)),
                };
            }
        };
        for (name, bytes) in &files {
            if let Err(e) = write_private(&dir, name, bytes) {
                restore();
                return Err(failed(e));
            }
        }
        let composed_revision = if referenced {
            // A replaced file takes effect only through a new snapshot.
            let committed = Cell::new(false);
            let outcome = self.counted(|reached| {
                let next = (*current).clone();
                let composed = self.compose(&next, None)?;
                if let Some(lost) = newly_lost(&current, &composed, tenant, &files) {
                    return Err(TenantError::invalid(
                        "asset_unusable",
                        "body",
                        format!(
                            "{} {} would no longer be served: {}",
                            lost.kind.as_str(),
                            lost.id,
                            lost.message
                        ),
                    ));
                }
                let applied = self.commit_and_apply(next, composed, reached);
                committed.set(reached.get());
                applied.map(|a| a.revision)
            });
            if outcome.is_err() && !committed.get() {
                restore();
            }
            Some(outcome?)
        } else {
            None
        };
        for name in files.keys() {
            let _ = std::fs::remove_file(dir.join(assets::pending_name(name)));
        }
        Ok(AssetWrite {
            asset,
            composed_revision,
            waiting: None,
        })
    }

    /// Names, digests and expiry of the tenant's assets. Contents are never returned.
    pub fn list_assets(&self, tenant: &str) -> Result<Vec<AssetInfo>, TenantError> {
        let current = self.state.load_full();
        if !current.tenants.contains_key(tenant) {
            return Err(TenantError::NotFound);
        }
        let dir = self.asset_dir(&current, tenant);
        let mut out = BTreeMap::new();
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if !valid_asset_name(&name) {
                    continue;
                }
                let Some(bytes) = assets::read(&dir, &name) else {
                    continue;
                };
                let mut asset = describe(&name, assets::classify(&bytes).ok(), &bytes);
                asset.pending = assets::read(&dir, &assets::pending_name(&name)).is_some();
                out.insert(name, asset);
            }
        }
        Ok(out.into_values().collect())
    }

    pub fn delete_asset(&self, tenant: &str, name: &str) -> Result<(), TenantError> {
        let _writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        if !valid_asset_name(name) {
            return Err(TenantError::invalid(
                "invalid_asset",
                "name",
                "asset names are [a-z0-9._-], 1 to 64 characters, no leading dot",
            ));
        }
        let current = self.state.load_full();
        let entry = current.tenants.get(tenant).ok_or(TenantError::NotFound)?;
        if slice_references(&entry.slice, name) {
            return Err(TenantError::AssetInUse(name.to_owned()));
        }
        let path = self.asset_dir(&current, tenant).join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() || meta.file_type().is_symlink() => {
                std::fs::remove_file(&path)
                    .map_err(|e| TenantError::Unavailable(format!("asset delete failed: {e}")))?;
                let _ = std::fs::remove_file(path.with_file_name(assets::pending_name(name)));
                Ok(())
            }
            _ => Err(TenantError::NotFound),
        }
    }
}

/// State of a first start: the platform base and the slices that a (possibly composed-form)
/// configuration carries.
fn initial_state(source: &Config) -> Result<State, TenantError> {
    if source.tenancy.is_none() {
        return Err(TenantError::invalid(
            "tenancy_required",
            "tenancy",
            "multi-tenant mode needs a tenancy section",
        ));
    }
    let (base, slices) = split_tenant_objects(source);
    let mut state = State::new(base);
    for (id, slice) in slices {
        let mut entry = TenantEntry::empty();
        entry.slice = slice;
        state.tenants.insert(id, entry);
    }
    sync_tenants(&mut state);
    Ok(state)
}

/// A recovered sidecar with the settings the process reads once at start taken from the file
/// (see [`ConfigService::open`]): composing with older ones would be refused as a change to them.
fn with_restart_only_of(mut state: State, file: &Config) -> State {
    if take_restart_only(&mut state.platform_base, file).changed {
        state.platform_revision = state.platform_revision.saturating_add(1);
    }
    state
}

fn compose_state(
    state: &State,
    asset_root: &Path,
    reserved: &[SocketAddr],
) -> Result<Composed, TenantError> {
    Ok(compose(
        &state.platform_base,
        &slices_of(&state.tenants),
        &ComposeContext {
            asset_root,
            reserved,
            strict_tenant: None,
        },
    )?)
}

/// One entry per configured tenant, none for removed ones.
fn sync_tenants(state: &mut State) {
    let wanted: BTreeSet<String> = state
        .platform_base
        .tenancy
        .iter()
        .flat_map(|t| t.tenants.iter().map(|t| t.id.clone()))
        .collect();
    state.tenants.retain(|id, _| wanted.contains(id));
    for id in wanted {
        state.tenants.entry(id).or_insert_with(TenantEntry::empty);
    }
}

/// An object of `tenant` that uses one of `files` and is excluded only since they changed. (An
/// object lost for another reason, such as a certificate that expired meanwhile, is not the
/// fault of the upload.)
fn newly_lost(
    before: &State,
    after: &Composed,
    tenant: &str,
    files: &BTreeMap<String, Vec<u8>>,
) -> Option<Exclusion> {
    let slice = &before.tenants.get(tenant)?.slice;
    let uses = |kind: ObjectKind, id: &str| {
        let object = match kind {
            ObjectKind::Certificate => slice
                .certificates
                .iter()
                .find(|c| c.id == id)
                .map(serde_json::to_value),
            ObjectKind::Route => slice
                .routes
                .iter()
                .find(|r| r.id == id)
                .map(serde_json::to_value),
            ObjectKind::Upstream => slice
                .upstreams
                .iter()
                .find(|u| u.id == id)
                .map(serde_json::to_value),
            ObjectKind::Slice => None,
        };
        object.is_some_and(|o| o.is_ok_and(|o| files.keys().any(|name| mentions(&o, name))))
    };
    let known = before.statuses.get(tenant);
    let excluded = &after.statuses.get(tenant)?.excluded;
    excluded
        .iter()
        .find(|e| {
            uses(e.kind, &e.id)
                && !known.is_some_and(|c| {
                    c.excluded
                        .iter()
                        .any(|old| old.kind == e.kind && old.id == e.id)
                })
        })
        .cloned()
}

fn describe(name: &str, kind: Option<AssetKind>, bytes: &[u8]) -> AssetInfo {
    let not_after = X509::stack_from_pem(bytes)
        .ok()
        .and_then(|certs| certs.into_iter().next())
        .and_then(|cert| {
            let epoch = openssl::asn1::Asn1Time::from_unix(0).ok()?;
            let diff = epoch.diff(cert.not_after()).ok()?;
            Some(i64::from(diff.days) * 86_400 + i64::from(diff.secs))
        });
    AssetInfo {
        name: name.to_owned(),
        kind,
        sha256: assets::public_digest(bytes),
        bytes: bytes.len(),
        not_after,
        pending: false,
    }
}

/// `(assets, total bytes, size of `replacing` if it exists)` of the regular files in `dir`.
/// Files that wait to be put in place count for the bytes only.
fn dir_usage(dir: &Path, replacing: &str) -> (usize, usize, Option<usize>) {
    let mut count = 0;
    let mut total = 0;
    let mut existing = None;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten().take(MAX_DIR_ENTRIES) {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let size = usize::try_from(meta.len()).unwrap_or(usize::MAX);
            let file = entry.file_name();
            count += usize::from(!file.to_string_lossy().starts_with('.'));
            total += size;
            if file.to_str() == Some(replacing) {
                existing = Some(size);
            }
        }
    }
    (count, total, existing)
}

/// Atomic, owner-only write: staging file (dot-name, never listed), fsync, rename.
fn write_private(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".staging-{name}"));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, dir.join(name))?;
    std::fs::File::open(dir)?.sync_all()
}

/// Bounded in-memory audit rings, one per tenant (design section 4.2).
pub(crate) struct AuditRings {
    capacity: usize,
    rings: Mutex<BTreeMap<String, VecDeque<crate::audit::AuditRecord>>>,
}

impl AuditRings {
    pub const CAPACITY: usize = 256;

    pub fn new() -> Self {
        Self {
            capacity: Self::CAPACITY,
            rings: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn push(&self, tenant: &str, record: crate::audit::AuditRecord) {
        let mut rings = self.rings.lock().unwrap_or_else(|e| e.into_inner());
        let ring = rings.entry(tenant.to_owned()).or_default();
        if ring.len() >= self.capacity {
            ring.pop_front();
        }
        ring.push_back(record);
    }

    /// Newest `limit` records, oldest first.
    pub fn last(&self, tenant: &str, limit: usize) -> Vec<crate::audit::AuditRecord> {
        let rings = self.rings.lock().unwrap_or_else(|e| e.into_inner());
        rings.get(tenant).map_or_else(Vec::new, |ring| {
            let skip = ring.len().saturating_sub(limit);
            ring.iter().skip(skip).cloned().collect()
        })
    }

    /// Forget tenants that no longer exist.
    pub fn retain(&self, keep: impl Fn(&str) -> bool) {
        self.rings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|id, _| keep(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn f029_asset_names_are_confined() {
        for ok in ["a", "web.pem", "tls-key_1.key", &"a".repeat(64)] {
            assert!(valid_asset_name(ok), "{ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            ".hidden",
            "Up.pem",
            "a/b",
            "a\\b",
            "a b",
            "%2e",
            "é",
            "a\0b",
            &"a".repeat(65),
        ] {
            assert!(!valid_asset_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn f029_slice_reference_detection_matches_names_not_substrings() {
        let slice: TenantSlice = serde_json::from_value(serde_json::json!({
            "apiVersion": "ferrum.io/v1alpha1",
            "certificates": [{"id": "c", "certFile": "./web.pem", "keyFile": "web.key",
                              "listeners": ["secure"]}],
        }))
        .unwrap();
        assert!(slice_references(&slice, "web.pem"));
        assert!(slice_references(&slice, "web.key"));
        assert!(!slice_references(&slice, "web"));
        assert!(!slice_references(&slice, "other.pem"));
    }

    #[test]
    fn f030_audit_ring_is_bounded_and_forgets_removed_tenants() {
        let rings = AuditRings::new();
        let record = |n: u64| crate::audit::AuditRecord {
            timestamp_ms: n,
            request_id: n.to_string(),
            actor: "a".into(),
            action: "x".into(),
            prior_revision: None,
            new_revision: None,
            digest: None,
            result: "ok".into(),
            tenant: Some("acme".into()),
            scope: None,
        };
        for n in 0..(AuditRings::CAPACITY as u64 + 50) {
            rings.push("acme", record(n));
        }
        rings.push("globex", record(1));
        let all = rings.last("acme", usize::MAX);
        assert_eq!(all.len(), AuditRings::CAPACITY);
        assert_eq!(all.first().map(|r| r.timestamp_ms), Some(50));
        assert_eq!(rings.last("acme", 2).len(), 2);
        rings.retain(|id| id == "globex");
        assert!(rings.last("acme", 10).is_empty());
        assert_eq!(rings.last("globex", 10).len(), 1);
    }
}
