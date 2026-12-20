//! FR-19 distributed rate limiting in the data plane (design docs/distributed-rate-limiting-design.md,
//! sections 3, 5 and 8). **Owner: RL-05.**
//!
//! * [`plan`] is the capability check: it turns the validated `rateLimitBackend` and
//!   `distributedRateLimits` sections into client settings and one compiled binding per entry,
//!   without reading a file or starting anything. `ferrum check`, boot, recovered state, SIGHUP,
//!   the admin API and the Kubernetes provider all reach it (the last four through
//!   [`Distributed::compile`], which every snapshot compile runs).
//! * [`Distributed::compile`] adds the generation guard against the active snapshot, reads the
//!   backend files, and reuses the running client when the backend block and its files are
//!   unchanged; a changed block starts a new client (install only, never in a preflight) and the
//!   old one is [`retire`]d after the new snapshot is published.
//! * [`DistributedBinding`] lives in the per-route runtime (`RouteRuntime::distributed`), not in
//!   `RoutePolicy`: a route with only a distributed limit must still be checked.
//! * [`resolve`] maps a store answer to the response (design section 5): 429 > 504 > 503 >
//!   continue.
//!
//! Without `rateLimitBackend` nothing here allocates a thread or a socket (ADR-002).

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use ferrum_model::{Config, DistributedKind, FailureMode, Limits, RateLimitBackend};
use ferrum_policy::{
    PolicyOutcome,
    distributed::{
        BucketIdentity, CheckArgs, CheckError, CheckOutcome, CheckRequest, DistributedStore,
        OwnerClass,
        client::{
            BackendSecrets, BreakerState, CALLER_GRACE, ClientSettings, ConnectResult, RedisStore,
            StoreObserver,
        },
    },
};
use ferrum_telemetry::{
    DistributedBreakerState, DistributedCheckKind, DistributedCheckResult,
    DistributedConnectResult, DistributedFailure, Metrics,
};

use crate::SetupError;

/// Extra time a retired client stays open after the new snapshot is published: a request pinned
/// to the old snapshot starts its check right after its context is created and ends it within
/// `timeoutMs` plus the caller grace, so this is ample.
const RETIRE_MARGIN: Duration = Duration::from_millis(1000);

/// One compiled `distributedRateLimits` entry. Every route it covers carries the same `Arc`.
pub(crate) struct DistributedBinding {
    kind: DistributedCheckKind,
    /// `BucketIdentity::key`, computed once here.
    key: Arc<str>,
    args: CheckArgs,
    owner: OwnerClass,
    /// Owning tenant for `tenant_distributed_rate_limit_checks_total` (`None`: platform).
    tenant: Option<Arc<str>>,
    failure_mode: FailureMode,
    /// `rateLimitBackend.timeoutMs`: the largest check budget.
    timeout: Duration,
    store: Arc<dyn DistributedStore>,
}

impl DistributedBinding {
    pub(crate) fn kind(&self) -> DistributedCheckKind {
        self.kind
    }

    pub(crate) fn tenant(&self) -> Option<Arc<str>> {
        self.tenant.clone()
    }

    /// The check budget: `min(timeoutMs, remaining route deadline)`, `timeoutMs` on a route
    /// without an end-to-end deadline, `None` when the deadline already elapsed (no check).
    /// The flag says whether the route deadline clipped the budget.
    pub(crate) fn budget(&self, time: RouteTime) -> Option<(Duration, bool)> {
        match time {
            RouteTime::Unbounded => Some((self.timeout, false)),
            RouteTime::Left(left) if left < self.timeout => Some((left, true)),
            RouteTime::Left(_) => Some((self.timeout, false)),
            RouteTime::Elapsed => None,
        }
    }

    /// One check against the shared store (exactly one call).
    pub(crate) async fn check(&self, budget: Duration) -> Result<CheckOutcome, CheckError> {
        self.store
            .check(CheckRequest {
                key: self.key.clone(),
                args: self.args,
                owner: self.owner.clone(),
                budget,
            })
            .await
    }

    pub(crate) fn failure_mode(&self) -> FailureMode {
        self.failure_mode
    }

    #[cfg(test)]
    pub(crate) fn key(&self) -> &str {
        &self.key
    }

    #[cfg(test)]
    pub(crate) fn store(&self) -> &Arc<dyn DistributedStore> {
        &self.store
    }
}

/// What is left of the route deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RouteTime {
    /// No end-to-end deadline (`timeoutMs: 0`, idle bound only).
    Unbounded,
    Left(Duration),
    Elapsed,
}

/// The response a check leads to (design section 5).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Gate {
    /// Allowed, or failed open: continue to the upstream.
    Continue,
    /// A definitive denial: 429 with `Retry-After`.
    Deny(PolicyOutcome),
    /// The route deadline ended before or while checking: 504.
    Deadline,
    /// Failed closed: 503 with `Retry-After`.
    Unavailable { retry_after_secs: u64 },
}

/// Response and terminal observation for a store answer. Precedence 429 > 504 > 503 > continue:
/// a denial answers 429 even when the route deadline ended meanwhile; otherwise an ended route
/// deadline (`elapsed`, or a timeout of a budget the deadline clipped) answers 504, also when the
/// store allowed (the token stays spent); then `failureMode` decides.
pub(crate) fn resolve(
    result: Result<CheckOutcome, CheckError>,
    mode: FailureMode,
    clipped: bool,
    elapsed: bool,
) -> (Gate, DistributedCheckResult) {
    let error = match result {
        Ok(outcome @ CheckOutcome::Denied { stale, .. }) => {
            return (
                Gate::Deny(outcome.policy_outcome()),
                DistributedCheckResult::Denied { stale },
            );
        }
        _ if elapsed => return (Gate::Deadline, DistributedCheckResult::Deadline),
        Err(CheckError::Timeout) if clipped => {
            return (Gate::Deadline, DistributedCheckResult::Deadline);
        }
        Ok(CheckOutcome::Allowed { stale }) => {
            return (Gate::Continue, DistributedCheckResult::Allowed { stale });
        }
        Err(error) => error,
    };
    let failure = failure(error);
    match mode {
        FailureMode::Open => (Gate::Continue, DistributedCheckResult::FailedOpen(failure)),
        FailureMode::Closed => {
            let retry_after_secs = match error {
                CheckError::BreakerOpen { retry_after } => ceil_secs(retry_after),
                _ => 1,
            };
            (
                Gate::Unavailable { retry_after_secs },
                DistributedCheckResult::FailedClosed(failure),
            )
        }
    }
}

/// Whole seconds, rounded up, at least 1.
fn ceil_secs(duration: Duration) -> u64 {
    (duration.as_secs() + u64::from(duration.subsec_nanos() > 0)).max(1)
}

fn failure(error: CheckError) -> DistributedFailure {
    match error {
        CheckError::Timeout => DistributedFailure::Timeout,
        CheckError::Busy => DistributedFailure::Busy,
        CheckError::Connect => DistributedFailure::Connect,
        CheckError::Tls => DistributedFailure::Tls,
        CheckError::Auth => DistributedFailure::Auth,
        CheckError::Reply => DistributedFailure::Reply,
        CheckError::Io => DistributedFailure::Io,
        CheckError::BreakerOpen { .. } => DistributedFailure::BreakerOpen,
        CheckError::Conflict => DistributedFailure::Conflict,
        CheckError::Malformed => DistributedFailure::Malformed,
    }
}

fn check_kind(kind: DistributedKind) -> DistributedCheckKind {
    match kind {
        DistributedKind::Route => DistributedCheckKind::Route,
        DistributedKind::Tenant => DistributedCheckKind::Tenant,
    }
}

/// Starts the shared client of a backend. Production: [`RedisFactory`]; tests inject a fake.
pub(crate) trait StoreFactory: Send + Sync {
    fn start(
        &self,
        settings: ClientSettings,
        secrets: BackendSecrets,
    ) -> Result<Started, SetupError>;
}

/// A started client and the handle that closes it.
pub(crate) struct Started {
    pub store: Arc<dyn DistributedStore>,
    pub control: Arc<dyn StoreControl>,
}

/// Lifecycle of a started client.
pub(crate) trait StoreControl: Send + Sync {
    /// Stop forwarding pool, connect and breaker events to the process gauges (a newer client
    /// owns them).
    fn mute(&self);
    /// Stop admitting checks and let the client drain and close; blocks for at most about one
    /// second. Never call from an async context.
    fn close_and_join(&self);
}

/// The process's [`RedisStore`]s, reporting to its [`Metrics`].
pub(crate) struct RedisFactory {
    pub metrics: Metrics,
}

impl StoreFactory for RedisFactory {
    fn start(
        &self,
        settings: ClientSettings,
        secrets: BackendSecrets,
    ) -> Result<Started, SetupError> {
        let observer = Arc::new(TelemetryObserver {
            metrics: self.metrics.clone(),
            muted: AtomicBool::new(false),
        });
        let store = Arc::new(RedisStore::start(settings, secrets, observer.clone())?);
        Ok(Started {
            store: store.clone(),
            control: Arc::new(RedisControl { store, observer }),
        })
    }
}

struct RedisControl {
    store: Arc<RedisStore>,
    observer: Arc<TelemetryObserver>,
}

impl StoreControl for RedisControl {
    fn mute(&self) {
        self.observer.muted.store(true, Ordering::Release);
    }

    fn close_and_join(&self) {
        self.store.close_and_join();
    }
}

/// Forwards store events to `ferrum-telemetry` (cheap, never blocks: atomics only).
struct TelemetryObserver {
    metrics: Metrics,
    muted: AtomicBool,
}

impl TelemetryObserver {
    fn live(&self) -> bool {
        !self.muted.load(Ordering::Acquire)
    }
}

impl StoreObserver for TelemetryObserver {
    fn connect(&self, result: ConnectResult) {
        // A counter: every attempt counts, also from a client being retired.
        self.metrics.record_distributed_connect(match result {
            ConnectResult::Ok => DistributedConnectResult::Ok,
            ConnectResult::Connect => DistributedConnectResult::Connect,
            ConnectResult::Tls => DistributedConnectResult::Tls,
            ConnectResult::Auth => DistributedConnectResult::Auth,
        });
    }

    fn connections(&self, idle: usize, busy: usize) {
        if self.live() {
            self.metrics
                .set_distributed_connections(idle as u64, busy as u64);
        }
    }

    fn breaker(&self, state: BreakerState) {
        if self.live() {
            self.metrics.set_distributed_breaker_state(match state {
                BreakerState::Closed => DistributedBreakerState::Closed,
                BreakerState::HalfOpen => DistributedBreakerState::HalfOpen,
                BreakerState::Open => DistributedBreakerState::Open,
            });
        }
    }
}

/// Placeholder client of a preflight candidate whose backend changed: a preflight never starts a
/// client, and its snapshot never serves.
struct Unstarted;

#[async_trait]
impl DistributedStore for Unstarted {
    async fn check(&self, _request: CheckRequest) -> Result<CheckOutcome, CheckError> {
        Err(CheckError::Busy)
    }
}

struct NoControl;

impl StoreControl for NoControl {
    fn mute(&self) {}
    fn close_and_join(&self) {}
}

/// The client of one `rateLimitBackend`: one pool and one breaker for every listener.
pub(crate) struct Backend {
    /// Digest of the backend block and the contents of its files.
    fingerprint: String,
    timeout: Duration,
    store: Arc<dyn DistributedStore>,
    control: Arc<dyn StoreControl>,
}

impl Backend {
    #[cfg(test)]
    pub(crate) fn store(&self) -> &Arc<dyn DistributedStore> {
        &self.store
    }
}

impl Drop for Backend {
    /// A client nobody serves with (a candidate that failed to publish, or a retired one) never
    /// reports to the process gauges again; the store itself closes when its last `Arc` drops.
    fn drop(&mut self) {
        self.control.mute();
    }
}

/// How a compile treats a backend that has no running client yet.
#[derive(Clone, Copy)]
pub(crate) enum Stores<'a> {
    /// Preflight: check everything, start nothing.
    Check,
    /// Boot, install, SIGHUP: start the client.
    Start(&'a dyn StoreFactory),
}

/// The compiled sections of the capability check, before any file is read.
pub(crate) struct Plan {
    settings: ClientSettings,
    entries: Vec<PlannedEntry>,
}

struct PlannedEntry {
    kind: DistributedKind,
    identity: BucketIdentity,
    args: CheckArgs,
    failure_mode: FailureMode,
    /// Covered route ids.
    routes: Vec<String>,
}

/// Capability check of a validated configuration (pure; no file, socket or thread): client
/// settings the RL-03 client accepts, one bucket identity per entry and the routes each entry
/// binds, every route at most once. `None` when the configuration has no distributed limit.
pub(crate) fn plan(config: &Config) -> Result<Option<Plan>, String> {
    let limits = &config.distributed_rate_limits;
    let Some(backend) = &config.rate_limit_backend else {
        if limits.is_empty() {
            return Ok(None);
        }
        return Err("distributedRateLimits: requires rateLimitBackend".into());
    };
    let settings = ClientSettings::from_backend(backend).map_err(|error| format!("{error}"))?;
    if limits.is_empty() {
        return Ok(Some(Plan {
            settings,
            entries: Vec::new(),
        }));
    }
    let known: std::collections::HashSet<&str> = config
        .routes
        .iter()
        .map(|route| route.id.as_str())
        .collect();
    let mut covered: HashMap<String, usize> = HashMap::new();
    let mut entries = Vec::with_capacity(limits.len());
    for (index, limit) in limits.iter().enumerate() {
        let base = format!("distributedRateLimits[{index}]");
        let identity = BucketIdentity::from_config(backend, limit)
            .map_err(|error| format!("{base}.id: {error}"))?;
        let routes: Vec<String> = match limit.kind {
            DistributedKind::Route => {
                for (j, id) in limit.routes.iter().enumerate() {
                    if !known.contains(id.as_str()) {
                        return Err(format!("{base}.routes[{j}]: route does not exist"));
                    }
                }
                limit.routes.clone()
            }
            DistributedKind::Tenant => {
                let owner = limit.owner.as_deref();
                config
                    .routes
                    .iter()
                    .filter(|route| owner.is_some() && route.tenant.as_deref() == owner)
                    .map(|route| route.id.clone())
                    .collect()
            }
        };
        for id in &routes {
            if let Some(other) = covered.insert(id.clone(), index)
                && other != index
            {
                return Err(format!(
                    "{base}: route {id} covered by more than one distributed limit"
                ));
            }
        }
        entries.push(PlannedEntry {
            kind: limit.kind,
            identity,
            args: CheckArgs::from_config(limit),
            failure_mode: limit.failure_mode,
            routes,
        });
    }
    Ok(Some(Plan { settings, entries }))
}

/// The distributed part of one snapshot.
#[derive(Default)]
pub(crate) struct Distributed {
    pub backend: Option<Arc<Backend>>,
    /// Bindings by route id.
    pub routes: HashMap<String, Arc<DistributedBinding>>,
    /// Entries in this snapshot (`distributed_rate_limit_policies`).
    pub policies: usize,
    /// The sections as configured, for the generation guard of the next candidate.
    active: Option<Config>,
}

impl Distributed {
    /// Compile the distributed sections of `config` against the previous snapshot's: generation
    /// guard, capability check, backend files, then the client (reused when unchanged).
    pub(crate) fn compile(
        config: &Config,
        previous: Option<&Self>,
        stores: Stores<'_>,
    ) -> Result<Self, SetupError> {
        if let Some(active) = previous.and_then(|previous| previous.active.as_ref()) {
            ferrum_config::check_generations(active, config).map_err(|e| e.to_string())?;
        }
        let Some(plan) = plan(config)? else {
            return Ok(Self::default());
        };
        let Some(section) = config.rate_limit_backend.as_ref() else {
            return Ok(Self::default());
        };
        let active = Some(generation_view(config));
        if plan.entries.is_empty() {
            // A backend without entries is valid and activates nothing: no client.
            return Ok(Self {
                active,
                ..Self::default()
            });
        }
        let files = ferrum_config::read_backend_files(section).map_err(|e| e.to_string())?;
        let fingerprint = fingerprint(section, &files);
        let reusable = previous
            .and_then(|previous| previous.backend.as_ref())
            .filter(|backend| backend.fingerprint == fingerprint)
            .cloned();
        let timeout = plan.settings.timeout;
        let backend = match (reusable, stores) {
            (Some(backend), _) => backend,
            (None, Stores::Check) => Arc::new(Backend {
                fingerprint,
                timeout,
                store: Arc::new(Unstarted),
                control: Arc::new(NoControl),
            }),
            (None, Stores::Start(factory)) => {
                let secrets = BackendSecrets {
                    ca: files.ca,
                    username: files.username,
                    password: files.password,
                };
                let started = factory.start(plan.settings, secrets)?;
                Arc::new(Backend {
                    fingerprint,
                    timeout,
                    store: started.store,
                    control: started.control,
                })
            }
        };
        let mut routes = HashMap::new();
        let policies = plan.entries.len();
        for entry in plan.entries {
            let owner = entry.identity.owner_class();
            let binding = Arc::new(DistributedBinding {
                kind: check_kind(entry.kind),
                key: Arc::from(entry.identity.key()),
                args: entry.args,
                tenant: match &owner {
                    OwnerClass::Platform => None,
                    OwnerClass::Tenant(tenant) => Some(tenant.clone()),
                },
                owner,
                failure_mode: entry.failure_mode,
                timeout,
                store: backend.store.clone(),
            });
            for route in entry.routes {
                routes.insert(route, binding.clone());
            }
        }
        Ok(Self {
            backend: Some(backend),
            routes,
            policies,
            active,
        })
    }

    /// Close the client for good (process shutdown, after the request drain).
    pub(crate) fn close(&self) {
        if let Some(backend) = &self.backend {
            backend.control.close_and_join();
        }
    }
}

/// Retire the client of `old` when `new` does not use it: its gauges go to the new client at
/// once, and it closes (bounded) once no check of a request pinned to the old snapshot can still
/// be in flight. Called after `new` is published. Bucket state lives in Redis and is untouched.
pub(crate) fn retire(old: &Distributed, new: &Distributed) {
    let Some(backend) = old.backend.as_ref() else {
        return;
    };
    if new
        .backend
        .as_ref()
        .is_some_and(|current| Arc::ptr_eq(current, backend))
    {
        return;
    }
    backend.control.mute();
    let backend = backend.clone();
    let wait = backend.timeout + CALLER_GRACE + RETIRE_MARGIN;
    let spawned = std::thread::Builder::new()
        .name("ferrum-ratelimit-retire".into())
        .spawn(move || {
            std::thread::sleep(wait);
            backend.control.close_and_join();
        });
    if let Err(error) = spawned {
        // Dropping the last reference closes the client too (without waiting for it).
        eprintln!("ferrum: could not schedule the retired rate-limit client's shutdown: {error}");
    }
}

/// Only the sections the generation guard compares.
fn generation_view(config: &Config) -> Config {
    Config {
        api_version: String::new(),
        listeners: Vec::new(),
        routes: Vec::new(),
        upstreams: Vec::new(),
        limits: Limits::default(),
        admin: None,
        telemetry: None,
        tenancy: None,
        rate_limit_backend: config.rate_limit_backend.clone(),
        distributed_rate_limits: config.distributed_rate_limits.clone(),
    }
}

/// Digest of everything the client is built from: every field of the block and the contents of
/// its CA, username and password files. Compared in memory only, never printed.
fn fingerprint(section: &RateLimitBackend, files: &ferrum_config::BackendFiles) -> String {
    let mut bytes = format!("{section:?}").into_bytes();
    for certificate in &files.ca {
        bytes.push(0);
        bytes.extend(certificate.to_der().unwrap_or_default());
    }
    bytes.push(0);
    bytes.extend_from_slice(files.username.as_bytes());
    bytes.push(0);
    bytes.extend_from_slice(&files.password);
    let digest = ferrum_config::sha256_hex(&bytes);
    bytes.iter_mut().for_each(|byte| *byte = 0);
    digest
}

#[cfg(test)]
mod tests;
