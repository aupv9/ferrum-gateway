//! Pingora adapter and per-request context.

mod balance;
mod budget;
mod cors;
mod distributed;
mod health;
mod killable;
mod mirror;
mod operations;
mod plane;
mod policy;
mod reload;
mod route;
mod tenant;
mod tenant_listener;
mod tls;
mod transport;

use std::{
    borrow::Cow,
    collections::HashMap,
    error::Error as StdError,
    net::SocketAddr,
    num::NonZeroU32,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use bytes::Bytes;
use ferrum_config::{Revision, RevisionManager, TlsAssets};
use ferrum_model::{Config, Limits, ListenerProtocol, Upstream, UpstreamProtocol};
use ferrum_policy::{AuthError, PolicyOutcome};
use ferrum_router::{RequestView, RouteIndex, normalize_authority, normalize_path};
use ferrum_telemetry::{
    AccessLog, AccessLogger, ActiveRequest, DistributedBreakerState, DistributedCheckResult,
    DistributedDecision, ErrorClass, Metrics, PolicyRejectReason, RequestSpanInfo, RequestTrace,
    RetryBudgetResult, TenantRejectReason, Tracer, TracingConfig,
};
use ferrum_upstream::WeightedPool;
use pingora::{
    ConnectError, ConnectNoRoute, ConnectRefused, ConnectTimedout, ConnectionClosed, Error,
    ErrorSource, HTTPStatus, InternalError, ReadError, ReadTimedout, Result, TLSHandshakeTimedout,
    WriteError, WriteTimedout,
    apps::HttpServerOptions,
    http::{RequestHeader, ResponseHeader},
    protocols::Digest,
    protocols::tls::CaType,
    proxy::{FailToProxy, ProxyHttp, Session, http_proxy},
    server::{RunArgs, Server, configuration::ServerConf},
    services::background::background_service,
    upstreams::peer::{HttpPeer, HttpUpstreamRequestPolicy},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use balance::{Pick, PickError, Selector};
use budget::{AbortOnDrop, ConnRequest, Counters, Options, Readiness, Registry, watchdog};
use cors::Cors;
use distributed::{Distributed, DistributedBinding, Gate, RouteTime, Stores};
use health::{HealthService, ProbeTarget};
use mirror::{MirrorHub, MirrorTarget, Pending};
use operations::{DrainSignal, Operations, metrics_address};
pub use plane::{Extension, Extras, ProxyPlane, ReloadHook};
use plane::{ExtensionService, Immutables, PlaneInner};
use policy::{JwksService, Policies, Rejection, RoutePolicy};
use reload::ReloadService;
use route::{RequestFacts, RouteRuntime};
use tenant::{TenantRuntime, TenantSet};
use tls::{TlsCandidate, listener_acceptor};
use transport::{BoundListener, Guards};

type SetupError = Box<dyn StdError + Send + Sync>;
const DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// Bound of each idle gap (no bytes either way) on a request without an end-to-end deadline: a
/// route with `timeoutMs: 0` (Gateway API `timeouts.request: 0s`) and, after the upgrade, a
/// WebSocket. Long-lived responses such as Server-Sent Events and gRPC streams run as long as
/// they flow; a stalled one is still closed (Envoy's `stream_idle_timeout` default, F-046).
const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
static UPSTREAM_POOL_GROUP: AtomicU64 = AtomicU64::new(1);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

struct Snapshot {
    routes: RouteIndex,
    /// Per-route backends, redirect and rewrite, keyed by route id.
    runtimes: HashMap<String, Arc<RouteRuntime>>,
    upstreams: HashMap<String, Arc<UpstreamPool>>,
    limits: Limits,
    policies: Policies,
    /// Present only in delegated mode (`config.tenancy`).
    tenants: Option<TenantSet>,
    /// FR-19 bindings and the shared client (empty without `rateLimitBackend`).
    distributed: Distributed,
}

impl Snapshot {
    fn compile(
        config: &Config,
        assets: &TlsAssets,
        previous: Option<&Self>,
        stores: Stores<'_>,
    ) -> std::result::Result<Self, SetupError> {
        let routes = RouteIndex::compile(&config.routes)?;
        // First: the generation guard and the capability check refuse a candidate before any
        // other state is compiled.
        let distributed =
            Distributed::compile(config, previous.map(|state| &state.distributed), stores)?;
        let tenants = config
            .tenancy
            .as_ref()
            .map(|tenancy| {
                TenantSet::compile(
                    config,
                    tenancy,
                    previous.and_then(|state| state.tenants.as_ref()),
                )
            })
            .transpose()?;
        let mut upstreams = HashMap::new();
        for settings in &config.upstreams {
            if let Some(owner) = settings.tenant.as_deref()
                && tenants.as_ref().and_then(|set| set.get(owner)).is_none()
            {
                return Err(format!("upstream {} names an unknown tenant", settings.id).into());
            }
            let old = previous.and_then(|state| state.upstreams.get(&settings.id));
            upstreams.insert(
                settings.id.clone(),
                UpstreamPool::compile(settings, assets, old)?,
            );
        }
        let policies = Policies::compile_for(
            &config.routes,
            tenants.as_ref(),
            previous.map(|state| &state.policies),
        )?;
        let mut runtimes = HashMap::with_capacity(config.routes.len());
        for route in &config.routes {
            // The tenant of a route is its compiled-in tag; an unknown tag fails closed.
            let tenant = match route.tenant.as_deref() {
                None => None,
                Some(id) => Some(
                    tenants
                        .as_ref()
                        .and_then(|set| set.get(id))
                        .cloned()
                        .ok_or_else(|| format!("route {} names an unknown tenant", route.id))?,
                ),
            };
            let binding = distributed.routes.get(&route.id).cloned();
            runtimes.insert(
                route.id.clone(),
                Arc::new(RouteRuntime::compile_for(route, tenant, binding)?),
            );
        }
        Ok(Self {
            routes,
            runtimes,
            upstreams,
            limits: config.limits.clone(),
            policies,
            tenants,
            distributed,
        })
    }

    /// Publish the FR-19 bindings gauge for this snapshot. Without a running client (no backend,
    /// or a backend without entries) the client gauges are reset as well: the retired client is
    /// muted and would otherwise leave its last connection count and breaker state behind (an
    /// open breaker would keep alerting with no backend configured). Call after
    /// [`distributed::retire`], so the retired client can no longer overwrite them.
    fn publish_distributed_metrics(&self, metrics: &Metrics) {
        metrics.set_distributed_policies(self.distributed.policies as u64);
        if self.distributed.backend.is_none() {
            metrics.set_distributed_connections(0, 0);
            metrics.set_distributed_breaker_state(DistributedBreakerState::Closed);
        }
    }

    /// Tenant that owns `pool` (by its compiled tag), when delegated mode is on. Platform-owned
    /// upstreams have none and are never filtered by a destination policy.
    fn owner_of(&self, pool: &UpstreamPool) -> Option<&Arc<TenantRuntime>> {
        let tenant = pool.settings.tenant.as_deref()?;
        self.tenants.as_ref()?.get(tenant)
    }

    /// Publish tenant budgets and usage gauges for this snapshot.
    fn publish_tenant_metrics(&self, metrics: &Metrics) {
        match &self.tenants {
            Some(tenants) => tenants.publish(metrics),
            None => metrics.retain_tenants(&[]),
        }
    }

    fn probe_targets(&self) -> Arc<[ProbeTarget]> {
        self.upstreams
            .values()
            .filter_map(|pool| {
                pool.settings
                    .health_check
                    .as_ref()
                    .map(|check| (pool, check))
            })
            .flat_map(|(pool, check)| {
                let interval = Duration::from_millis(check.interval_ms);
                let timeout = Duration::from_millis(check.timeout_ms);
                let path: Arc<str> = Arc::from(check.path.as_str());
                // A health probe is a request primitive: endpoints a tenant's destination
                // policy denies are never probed.
                let owner = self.owner_of(pool);
                pool.settings
                    .endpoints
                    .iter()
                    .filter(move |endpoint| owner.is_none_or(|t| t.allows(endpoint.address)))
                    .map(move |endpoint| {
                        ProbeTarget::new(
                            pool.endpoints.clone(),
                            endpoint.address,
                            pool.peer(endpoint.address, timeout, false),
                            path.clone(),
                            interval,
                            timeout,
                        )
                    })
            })
            .collect()
    }
}

struct UpstreamPool {
    settings: Upstream,
    endpoints: Arc<WeightedPool>,
    selector: Selector,
    tls_name: Option<String>,
    ca: Option<Arc<CaType>>,
    group: u64,
    retry_credits: AtomicUsize,
    /// Time-refilled retry floors (`route.retry.minRetriesPerSecond`), one bucket per distinct
    /// rate (1..=100, so at most 100 entries), created on first use. Keying by rate means a
    /// route with a low floor never shrinks the bucket of a route with a high one; routes of
    /// the same upstream that ask for the same rate share a bucket.
    retry_floor: std::sync::Mutex<HashMap<u32, RetryFloor>>,
}

/// Token bucket holding at most one second of the floor, refilled continuously.
#[derive(Clone, Copy)]
struct RetryFloor {
    tokens: f64,
    last: Instant,
}

impl UpstreamPool {
    fn compile(
        upstream: &Upstream,
        assets: &TlsAssets,
        previous: Option<&Arc<Self>>,
    ) -> std::result::Result<Arc<Self>, SetupError> {
        // The CA comes from the bounded bytes validation already read; the file is not reopened.
        let ca = if upstream.ca_file.is_some() {
            let certs = assets
                .upstream_ca(&upstream.id)
                .ok_or_else(|| format!("upstream {} has no validated CA assets", upstream.id))?;
            Some(Arc::new(certs.to_vec().into_boxed_slice()))
        } else {
            None
        };
        if let Some(previous) = previous
            && previous.settings == *upstream
            && previous.settings.tenant == upstream.tenant
            && previous.ca.as_deref() == ca.as_deref()
        {
            return Ok(previous.clone());
        }
        let addresses = upstream
            .endpoints
            .iter()
            .map(|endpoint| {
                let weight = NonZeroU32::new(endpoint.weight)
                    .ok_or_else(|| format!("upstream {} has a zero weight", upstream.id))?;
                Ok((endpoint.address, weight))
            })
            .collect::<std::result::Result<Vec<_>, SetupError>>()?;
        let selector = Selector::build(upstream, &addresses);
        let mut endpoints = WeightedPool::new(addresses);
        if let Some(check) = &upstream.health_check {
            endpoints = endpoints.with_health_check(
                NonZeroU32::new(check.unhealthy_threshold)
                    .ok_or("unhealthyThreshold must be positive")?,
                NonZeroU32::new(check.healthy_threshold)
                    .ok_or("healthyThreshold must be positive")?,
            );
        }

        // A settings change must not hand out a fresh retry budget: the credits and the floor
        // bucket carry over, so amplification stays bounded across reloads.
        let carried_credits = previous.map_or(0, |old| old.retry_credits.load(Ordering::Relaxed));
        let carried_floor = previous.map_or_else(HashMap::new, |old| {
            old.retry_floor
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone()
        });
        Ok(Arc::new(Self {
            settings: upstream.clone(),
            endpoints: Arc::new(endpoints),
            selector,
            tls_name: upstream
                .tls_name
                .as_deref()
                .map(|name| name.trim_end_matches('.').to_owned()),
            ca,
            group: UPSTREAM_POOL_GROUP.fetch_add(1, Ordering::Relaxed),
            retry_credits: AtomicUsize::new(carried_credits),
            retry_floor: std::sync::Mutex::new(carried_floor),
        }))
    }

    fn peer(&self, address: SocketAddr, timeout: Duration, websocket: bool) -> HttpPeer {
        let mut peer = HttpPeer::new(
            address,
            self.tls_name.is_some(),
            self.tls_name.clone().unwrap_or_default(),
        );
        // Pingora does not include the per-peer CA in its connection reuse key.
        peer.group_key = self.group;
        peer.options.ca.clone_from(&self.ca);
        match self.settings.protocol {
            UpstreamProtocol::Http1 => peer.options.set_http_version(1, 1),
            // h2 via ALPN over TLS, prior-knowledge h2c otherwise (gRPC upstreams).
            UpstreamProtocol::Http2 => peer.options.set_http_version(2, 2),
        }
        peer.options.http_upstream_request_policy = if websocket {
            HttpUpstreamRequestPolicy::standard()
        } else {
            HttpUpstreamRequestPolicy::deny_upgrades()
        };
        peer.options.total_connection_timeout = Some(timeout.min(Duration::from_secs(5)));
        peer.options.read_timeout = Some(timeout);
        peer.options.write_timeout = Some(timeout);
        peer
    }

    /// Each first attempt earns `percent` credits (FR-08 route.retry.budgetPercent); a retry
    /// costs `RETRY_COST`, so retries stay below `percent`% of requests. Bounded at 10 retries.
    fn credit_request(&self, percent: u32) {
        let percent = percent.clamp(1, 100 * ferrum_model::MAX_RETRY_ATTEMPTS) as usize;
        let _ = self
            .retry_credits
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |credits| {
                (credits < RETRY_CREDIT_CAP).then_some((credits + percent).min(RETRY_CREDIT_CAP))
            });
    }

    /// Take the budget for one retry: first a percentage credit, then (when the route has a
    /// floor) a floor token. Never blocks; `false` means the retry is not allowed.
    fn spend_retry(&self, floor_per_second: u32) -> bool {
        if self
            .retry_credits
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |credits| {
                credits.checked_sub(RETRY_COST)
            })
            .is_ok()
        {
            return true;
        }
        if floor_per_second == 0 {
            return false;
        }
        let rate = f64::from(floor_per_second);
        let now = Instant::now();
        let mut guard = self
            .retry_floor
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // `floor_per_second` is validated to 1..=100, so the map has at most 100 entries.
        let floor = guard
            .entry(floor_per_second.min(100))
            .or_insert(RetryFloor {
                tokens: rate,
                last: now,
            });
        let elapsed = now.saturating_duration_since(floor.last).as_secs_f64();
        floor.last = now;
        floor.tokens = (floor.tokens + elapsed * rate).min(rate);
        if floor.tokens >= 1.0 {
            floor.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Success,
    Failure,
    Neutral,
}

/// The status `fail_to_proxy` answers with, or 0 when the client connection is already gone.
/// A client that closes or resets its connection mid-request is a cancellation: writing a 400
/// into the dead socket would record it as a client error in the access log and metrics (F-035),
/// which is what Pingora's default handler avoids too.
fn failure_status(error: &Error, local_fault: bool) -> u16 {
    match (error.etype(), error.esource()) {
        _ if local_fault => 503,
        (HTTPStatus(code), _) => *code,
        (
            ReadTimedout | WriteTimedout | ConnectTimedout | TLSHandshakeTimedout,
            ErrorSource::Upstream,
        ) => 504,
        (_, ErrorSource::Upstream) => 502,
        (ConnectionClosed | ReadError | WriteError, ErrorSource::Downstream) => 0,
        (_, ErrorSource::Downstream) => 400,
        _ => 500,
    }
}

/// True when an upstream connect failed because THIS process ran out of a local resource
/// (file descriptors, socket buffers, memory), not because the endpoint misbehaved. Pingora maps
/// socket-creation and bind failures to `InternalError`; the OS error is also checked through the
/// cause chain for failures it reports as plain connect errors.
fn is_local_resource_error(error: &Error) -> bool {
    if matches!(error.etype(), InternalError) {
        return true;
    }
    let mut cause: Option<&(dyn std::error::Error + 'static)> = error
        .cause
        .as_deref()
        .map(|cause| cause as &(dyn std::error::Error + 'static));
    while let Some(current) = cause {
        if let Some(io) = current.downcast_ref::<std::io::Error>()
            && io.raw_os_error().is_some_and(is_local_resource_errno)
        {
            return true;
        }
        cause = current.source();
    }
    false
}

/// ENOMEM, ENFILE, EMFILE and ENOBUFS (numbers differ for the last between Linux and macOS).
fn is_local_resource_errno(code: i32) -> bool {
    #[cfg(target_os = "linux")]
    const ENOBUFS: i32 = 105;
    #[cfg(not(target_os = "linux"))]
    const ENOBUFS: i32 = 55;
    matches!(code, 12 | 23 | 24) || code == ENOBUFS
}

/// Decides how the final attempt counts for the circuit breaker. Errors generated by the
/// gateway itself (deadline 504, internal faults) and client-side aborts say nothing about the
/// upstream's health, so they are neutral.
///
/// `backend_owes`: the backend has the whole request, so a read timeout is its own silence and
/// not that of a client still sending the body, or of the peers of an idle WebSocket.
fn breaker_verdict(error: Option<&Error>, status: Option<u16>, backend_owes: bool) -> Verdict {
    match (error.map(|error| (error.esource(), error.etype())), status) {
        (Some((ErrorSource::Upstream, ReadTimedout)), _) if !backend_owes => Verdict::Neutral,
        (Some((ErrorSource::Upstream, _)), _) => Verdict::Failure,
        // Errors the filters of this crate return carry a status and no source.
        (Some((ErrorSource::Unset, HTTPStatus(_))), _) => Verdict::Neutral,
        (Some((ErrorSource::Downstream | ErrorSource::Internal, _)), _) | (_, None) => {
            Verdict::Neutral
        }
        (_, Some(500..=599)) => Verdict::Failure,
        _ => Verdict::Success,
    }
}

/// Retry credit accounting units: one retry costs 100, one request earns `budgetPercent`.
const RETRY_COST: usize = 100;
const RETRY_CREDIT_CAP: usize = 1000;
/// Budget used when a route has no explicit retry policy.
const DEFAULT_RETRY_BUDGET_PERCENT: u32 = 10;

struct Gateway {
    listener: String,
    default_port: u16,
    /// Listener terminates TLS (request scheme for redirects) and its bound port.
    https: bool,
    bind_port: u16,
    revisions: Arc<RevisionManager<Snapshot>>,
    permits: Arc<Semaphore>,
    metrics: Metrics,
    access_logger: AccessLogger,
    registry: Arc<Registry>,
    counters: Arc<Counters>,
    options: Options,
    tracer: Tracer,
    mirrors: Arc<MirrorHub>,
}

struct RequestContext {
    snapshot: Arc<Revision<Snapshot>>,
    id: u64,
    started: Instant,
    upstream_started: Option<Instant>,
    connect_started: Option<Instant>,
    connect_duration: Option<Duration>,
    route: Option<String>,
    upstream: Option<String>,
    runtime: Option<Arc<RouteRuntime>>,
    backend: Option<usize>,
    endpoint: Option<SocketAddr>,
    deadline: Option<Instant>,
    replayable: bool,
    /// The backend has the whole request and it is its turn to answer (see `breaker_verdict`).
    backend_owes: bool,
    attempts: u8,
    /// Endpoints of the attempts so far; a retry prefers another one.
    tried: Vec<SocketAddr>,
    body_bytes: u64,
    conn: Option<ConnRequest>,
    watchdog: Option<AbortOnDrop>,
    /// Copy of the request waiting for its bounded body (`route.mirrors`).
    mirror: Option<Pending>,
    /// CORS response headers (possibly empty: only `Vary`) for a request with an `Origin`. They
    /// go on every answer, the gateway's own ones included: without them a browser hides the
    /// status of a 401 or 429 from the page.
    cors_headers: Option<Vec<(&'static str, http::HeaderValue)>>,
    /// The last upstream response was turned into a retry (`route.retry.codes`).
    retry_status: bool,
    /// The upstream connect failed on a local resource (descriptors, memory): a gateway fault,
    /// answered 503 and never charged to the endpoint or its breaker (F-034).
    local_fault: bool,
    /// End of the current attempt when `route.backendTimeoutMs` is set.
    attempt_deadline: Option<Instant>,
    policy: Option<Arc<RoutePolicy>>,
    pick: Option<Pick>,
    trace: Option<RequestTrace>,
    /// WebSocket route whose handshake was accepted.
    websocket: bool,
    /// No end-to-end deadline: each idle gap is bounded by this instead. Set on a route with
    /// `timeoutMs: 0`, and after a WebSocket upgrade (to the time the deadline had left).
    idle: Option<Duration>,
    _permit: Option<OwnedSemaphorePermit>,
    /// Tenant of the matched route (set from `route.tenant` only) and its admission permits,
    /// released on every exit path when the context drops.
    tenant: Option<Arc<TenantRuntime>>,
    _tenant_pool_permit: Option<OwnedSemaphorePermit>,
    _tenant_permit: Option<OwnedSemaphorePermit>,
    _tenant_ws_permit: Option<OwnedSemaphorePermit>,
    /// FR-19: the decision of the route's distributed check (`Cancelled` while it is awaited);
    /// `None` for an unbound route or a request that ended before the check.
    distributed: Option<DistributedDecision>,
    _active: ActiveRequest,
}

impl RequestContext {
    fn new(snapshot: Arc<Revision<Snapshot>>, metrics: &Metrics) -> Self {
        Self {
            snapshot,
            id: NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed),
            started: Instant::now(),
            upstream_started: None,
            connect_started: None,
            connect_duration: None,
            route: None,
            upstream: None,
            runtime: None,
            backend: None,
            endpoint: None,
            deadline: None,
            replayable: false,
            backend_owes: false,
            attempts: 0,
            tried: Vec::new(),
            body_bytes: 0,
            conn: None,
            watchdog: None,
            mirror: None,
            cors_headers: None,
            retry_status: false,
            local_fault: false,
            attempt_deadline: None,
            policy: None,
            pick: None,
            trace: None,
            websocket: false,
            idle: None,
            _permit: None,
            tenant: None,
            _tenant_pool_permit: None,
            _tenant_permit: None,
            _tenant_ws_permit: None,
            distributed: None,
            _active: metrics.begin_request(),
        }
    }

    fn add_cors(&self, response: &mut ResponseHeader) {
        let Some(headers) = &self.cors_headers else {
            return;
        };
        for (name, value) in headers {
            let _ = response.insert_header(*name, value.clone());
        }
        let _ = response.append_header("vary", "Origin");
    }

    fn upstream(&self) -> Option<&UpstreamPool> {
        let id = self.upstream.as_ref()?;
        self.snapshot.value.upstreams.get(id).map(Arc::as_ref)
    }

    fn remaining(&self) -> Result<Duration> {
        // Without an end-to-end deadline (`timeoutMs: 0`, or after a WebSocket upgrade), each
        // idle gap is bounded instead.
        if let Some(idle) = self.idle {
            return Ok(idle);
        }
        self.deadline
            .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| Error::explain(HTTPStatus(504), "route deadline elapsed"))
    }

    /// What is left of the end-to-end deadline (none on an idle-bounded request).
    fn route_time(&self) -> RouteTime {
        if self.idle.is_some() {
            return RouteTime::Unbounded;
        }
        match self.deadline {
            None => RouteTime::Unbounded,
            Some(deadline) => deadline
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
                .map_or(RouteTime::Elapsed, RouteTime::Left),
        }
    }

    /// Record the distributed decision for the access log and the server span.
    fn set_distributed(&mut self, decision: DistributedDecision) {
        self.distributed = Some(decision);
        if let Some(trace) = self.trace.as_mut() {
            trace.set_distributed(decision);
        }
    }

    /// Extra attempts the route allows after the first (default one, `route.retry` raises it).
    fn extra_attempts(&self) -> u32 {
        self.policy
            .as_ref()
            .and_then(|policy| policy.max_extra_attempts)
            .unwrap_or(1)
    }

    /// `route.retry.minRetriesPerSecond` of the matched route.
    fn retry_floor(&self) -> u32 {
        self.policy
            .as_ref()
            .map_or(0, |policy| policy.min_retries_per_second)
    }

    /// FR-08: only replayable requests (idempotent, no body) are ever retried, within the route's
    /// attempt bound, the route deadline and before any response byte was written.
    fn can_retry(&self, session: &Session) -> bool {
        self.replayable
            && self.attempts >= 1
            && u32::from(self.attempts) <= self.extra_attempts()
            && session.response_written().is_none()
            && self.remaining().is_ok()
    }

    /// A retry whose backoff would outlast the route deadline can never run: `upstream_peer`
    /// answers 504 without contacting the upstream, so it must not spend retry budget either.
    fn backoff_fits(&self) -> bool {
        let base = self.policy.as_ref().and_then(|policy| policy.retry_backoff);
        self.remaining()
            .is_ok_and(|left| retry_backoff_fits(base, self.attempts, self.id, left))
    }
}

impl Gateway {
    /// Ask the retry budget of the attempt's upstream for one retry and count the decision.
    fn spend_retry(&self, ctx: &RequestContext) -> bool {
        let Some(upstream) = ctx.upstream() else {
            return false;
        };
        if !ctx.backoff_fits() {
            // The retry ends in the deadline 504 of `upstream_peer` (no upstream work, no
            // amplification), so it neither costs budget nor counts as an allowed retry.
            return true;
        }
        let allowed = upstream.spend_retry(ctx.retry_floor());
        self.metrics.record_retry_budget(if allowed {
            RetryBudgetResult::Allowed
        } else {
            RetryBudgetResult::Exhausted
        });
        allowed
    }

    fn arm_deadline(&self, ctx: &mut RequestContext, timeout: Duration) {
        ctx.deadline = ctx.started.checked_add(timeout);
        if let Some(deadline) = ctx.deadline {
            self.start_watchdog(ctx, deadline);
        }
    }

    fn publish_breaker(&self, upstream: &str, selector: &Selector) {
        if let Some(state) = selector.breaker_state() {
            self.metrics.set_circuit_breaker_state(upstream, state);
        }
    }

    /// Report a failed attempt to the balancer/breaker (used before a retry).
    fn fail_pick(&self, ctx: &mut RequestContext) {
        if let Some(pick) = ctx.pick.take() {
            pick.failure();
        }
        if let Some(upstream) = ctx.upstream() {
            self.publish_breaker(&upstream.settings.id, &upstream.selector);
        }
    }

    /// Release the pick of a retried attempt that was not a health signal (e.g. a 4xx code).
    fn release_pick(&self, ctx: &mut RequestContext) {
        drop(ctx.pick.take());
        if let Some(upstream) = ctx.upstream() {
            self.publish_breaker(&upstream.settings.id, &upstream.selector);
        }
    }

    /// Feed the final attempt's result to the breaker. Client-side aborts are neutral.
    fn report_outcome(&self, ctx: &mut RequestContext, status: Option<u16>, error: Option<&Error>) {
        let Some(pick) = ctx.pick.take() else {
            return;
        };
        let verdict = if ctx.local_fault {
            Verdict::Neutral
        } else {
            breaker_verdict(error, status, ctx.backend_owes)
        };
        match verdict {
            Verdict::Failure => pick.failure(),
            Verdict::Success => pick.success(),
            Verdict::Neutral => drop(pick),
        }
        if let Some(upstream) = ctx.upstream() {
            self.publish_breaker(&upstream.settings.id, &upstream.selector);
        }
    }

    /// FR-19 step 10 (design sections 3 and 5): exactly one check for an eligible primary
    /// request. The route deadline is checked before the await (elapsed: 504, no check) and
    /// after it. The metrics guard lives across the await, so a dropped request future (client
    /// cancellation) is observed once as `cancelled`. Never touches endpoint health, upstream
    /// breakers or the retry budget.
    async fn check_distributed(
        &self,
        binding: &DistributedBinding,
        ctx: &mut RequestContext,
    ) -> Gate {
        let check = self
            .metrics
            .begin_distributed_check(binding.kind(), binding.tenant());
        let Some((budget, clipped)) = binding.budget(ctx.route_time()) else {
            let decision = check.finish(DistributedCheckResult::Deadline);
            ctx.set_distributed(decision);
            return Gate::Deadline;
        };
        ctx.set_distributed(DistributedDecision::Cancelled);
        let result = binding.check(budget).await;
        let elapsed = ctx.route_time() == RouteTime::Elapsed;
        let (gate, result) = distributed::resolve(result, binding.failure_mode(), clipped, elapsed);
        let decision = check.finish(result);
        ctx.set_distributed(decision);
        gate
    }

    /// Replace the request's watchdog with one for `deadline`.
    fn start_watchdog(&self, ctx: &mut RequestContext, deadline: Instant) {
        ctx.watchdog = ctx.conn.as_ref().map(|conn| {
            watchdog(
                deadline,
                conn.state().clone(),
                self.options,
                self.counters.clone(),
            )
        });
    }
}

/// The `reason` label of `policy_reject_total` for a refused token.
fn reject_reason(error: &AuthError) -> PolicyRejectReason {
    match error {
        AuthError::MissingToken => PolicyRejectReason::MissingCredentials,
        AuthError::Malformed => PolicyRejectReason::InvalidToken,
        AuthError::UnsupportedAlgorithm | AuthError::AlgorithmNotAllowed => {
            PolicyRejectReason::Algorithm
        }
        // Without a matching key the signature cannot be verified.
        AuthError::UnknownKey | AuthError::BadSignature => PolicyRejectReason::Signature,
        AuthError::Expired => PolicyRejectReason::Expired,
        AuthError::NotYetValid => PolicyRejectReason::NotYetValid,
        AuthError::WrongIssuer => PolicyRejectReason::Issuer,
        AuthError::WrongAudience => PolicyRejectReason::Audience,
        AuthError::MissingClaim(_) => PolicyRejectReason::MissingClaim,
    }
}

/// What a route's `timeoutMs` does to the deadline armed on request entry.
#[derive(Debug, PartialEq, Eq)]
enum RouteDeadline {
    /// The default deadline stays, and so does its watchdog (F-042).
    Default,
    /// The route's own end-to-end deadline, from request start.
    Total(Duration),
    /// `timeoutMs: 0`: no end-to-end deadline; each idle gap is bounded instead (F-046).
    Idle(Duration),
}

fn route_deadline(route_timeout_ms: Option<u64>) -> RouteDeadline {
    match route_timeout_ms {
        Some(0) => RouteDeadline::Idle(STREAM_IDLE_TIMEOUT),
        Some(ms) if ms != DEFAULT_TIMEOUT_MS => RouteDeadline::Total(Duration::from_millis(ms)),
        _ => RouteDeadline::Default,
    }
}

#[async_trait]
impl ProxyHttp for Gateway {
    type CTX = RequestContext;

    fn new_ctx(&self) -> Self::CTX {
        RequestContext::new(self.revisions.current(), &self.metrics)
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        // Account for the request on its connection and arm a default end-to-end deadline
        // before any other work, so rejected and unrouted requests are bounded too.
        let default_timeout = Duration::from_millis(DEFAULT_TIMEOUT_MS);
        ctx.conn = session
            .client_addr()
            .and_then(|peer| peer.as_inet())
            .and_then(|peer| self.registry.get(peer))
            .map(|state| state.begin_request());
        self.arm_deadline(ctx, default_timeout);
        if self.tracer.is_enabled() {
            ctx.trace = self
                .tracer
                .start(single_header(session.req_header(), "traceparent"));
        }
        session
            .as_downstream_mut()
            .set_write_timeout(Some(default_timeout));
        if !session.is_http2() {
            session
                .as_downstream_mut()
                .set_read_timeout(Some(default_timeout));
        }

        // Admission precedes header inspection and routing: every request, routed or not,
        // holds an in-flight permit while it is being served or rejected.
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            Counters::bump(&self.counters.admission_rejected);
            return reject(session, ctx, 503).await;
        };
        ctx._permit = Some(permit);

        let request = session.req_header();
        let limits = &ctx.snapshot.value.limits;
        if header_bytes(request) > limits.max_header_bytes {
            return reject(session, ctx, 431).await;
        }
        if let Some(length) = request.headers.get("content-length") {
            let Ok(length) = length.to_str().unwrap_or_default().parse::<u64>() else {
                return reject(session, ctx, 400).await;
            };
            if length > limits.max_body_bytes {
                return reject(session, ctx, 413).await;
            }
        }

        // Route on one canonical path and forward that same path, so a backend that decodes or
        // resolves the path cannot serve a resource under another route than the one whose
        // policy ran (`/%61dmin`, `/./admin`, `//admin`, `/admin;x` and `/admin%2Fx` are
        // either `/admin` or rejected).
        let canonical =
            normalize_path(request.uri.path(), limits.escaped_slashes).map(|path| match path {
                Cow::Borrowed(_) => None,
                Cow::Owned(path) => Some(path),
            });
        match canonical {
            Err(_) => return reject(session, ctx, 400).await,
            Ok(Some(path)) => {
                if set_request_path(session.req_header_mut(), &path).is_none() {
                    return reject(session, ctx, 400).await;
                }
            }
            Ok(None) => {}
        }
        let request = session.req_header();

        let Some(authority) = request_authority(request, self.default_port).map(str::to_owned)
        else {
            return reject(session, ctx, 400).await;
        };
        let authority = authority.as_str();
        let snapshot = ctx.snapshot.clone();
        let route = match snapshot.value.routes.find_request(
            &self.listener,
            &RequestView {
                authority,
                path: request.uri.path(),
                query: request.uri.query(),
                method: &request.method,
                headers: &request.headers,
            },
        ) {
            Ok(Some(route)) => route,
            Ok(None) => return reject(session, ctx, 404).await,
            Err(_) => return reject(session, ctx, 400).await,
        };
        let Some(runtime) = snapshot.value.runtimes.get(&route.id).cloned() else {
            return reject(session, ctx, 500).await;
        };
        // The bounded label (default: the id) names the route in metrics, traces and logs;
        // policy maps stay keyed by the unique id.
        let label = runtime.label.as_deref().unwrap_or(&route.id);
        ctx.route = Some(label.to_owned());
        ctx.runtime = Some(runtime.clone());
        // The CORS headers of the route are known before anything can refuse the request.
        if let Some(cors) = &runtime.cors
            && let Some(origin) = Cors::origin(&request.headers)
            && !Cors::is_preflight(&request.method, &request.headers)
        {
            ctx.cors_headers = Some(cors.response_headers(origin));
        }
        // Tenant admission (F-029): after route match, so the tenant is the route's compiled
        // owner. The global permit above is unchanged and still comes first.
        let tenant = runtime.tenant.clone();
        if let Some(tenant) = &tenant {
            ctx.tenant = Some(tenant.clone());
            let Some(pool) = snapshot.value.tenants.as_ref().map(|set| set.pool.clone()) else {
                return reject(session, ctx, 500).await;
            };
            let Ok(permit) = pool.try_acquire_owned() else {
                self.metrics
                    .record_tenant_rejected(&tenant.id, TenantRejectReason::Pool);
                return reject(session, ctx, 503).await;
            };
            ctx._tenant_pool_permit = Some(permit);
            let Ok(permit) = tenant.in_flight.clone().try_acquire_owned() else {
                self.metrics
                    .record_tenant_rejected(&tenant.id, TenantRejectReason::InFlight);
                return reject_too_many(session, ctx).await;
            };
            ctx._tenant_permit = Some(permit);
        }
        if runtime.redirect.is_none() {
            match upgrade_request(session.req_header(), session.is_http2()) {
                Upgrade::None => {}
                Upgrade::WebSocket if route.websocket => ctx.websocket = true,
                // FR-15: only an explicit, well-formed WebSocket upgrade on an opted-in route.
                Upgrade::WebSocket | Upgrade::Other => return reject(session, ctx, 400).await,
            }
        }
        if let (true, Some(tenant)) = (ctx.websocket, &tenant) {
            // Held for the connection's life (the context lives as long as the proxied session).
            let Ok(permit) = tenant.websockets.clone().try_acquire_owned() else {
                self.metrics
                    .record_tenant_rejected(&tenant.id, TenantRejectReason::Websocket);
                return reject_too_many(session, ctx).await;
            };
            ctx._tenant_ws_permit = Some(permit);
        }
        if let Some(rate) = tenant.as_ref().and_then(|tenant| tenant.rate.as_ref()) {
            let outcome = rate.check_now(&rate.key_for(None, None)).outcome();
            if !outcome.is_allow() {
                if let Some(tenant) = &tenant {
                    self.metrics
                        .record_tenant_rejected(&tenant.id, TenantRejectReason::Rate);
                }
                return reject_policy(session, ctx, &outcome).await;
            }
        }
        // The route deadline replaces the default and runs from request start. A route that
        // keeps the default has the same deadline, so the watchdog armed above stays: spawning
        // a second timer task per request (and aborting the first) was pure overhead (F-042).
        match route_deadline(route.timeout_ms) {
            RouteDeadline::Default => {}
            RouteDeadline::Total(timeout) => {
                ctx.deadline = ctx.started.checked_add(timeout);
                if let Some(deadline) = ctx.deadline {
                    self.start_watchdog(ctx, deadline);
                }
            }
            RouteDeadline::Idle(idle) => {
                ctx.deadline = None;
                ctx.watchdog = None;
                ctx.idle = Some(idle);
            }
        }
        let idempotent = request.method.is_idempotent();
        ctx.backend_owes = session.is_body_empty();
        ctx.replayable = idempotent && ctx.backend_owes;
        let remaining = ctx.remaining()?;
        session
            .as_downstream_mut()
            .set_read_timeout(Some(remaining));
        session
            .as_downstream_mut()
            .set_write_timeout(Some(remaining));

        // CORS (FR-16 HTTPRouteCORS): a preflight is answered here, before authentication (a
        // browser sends no credentials with it) and never reaches the backend.
        if let Some(cors) = &runtime.cors {
            let request = session.req_header();
            if Cors::is_preflight(&request.method, &request.headers) {
                let headers = Cors::origin(&request.headers)
                    .map(|origin| cors.preflight_headers(origin, &request.headers))
                    .unwrap_or_default();
                return respond_preflight(session, headers).await;
            }
        }

        // Policy phases (TDD section 10): authentication, then rate limiting.
        if let Some(policy) = snapshot.value.policies.routes.get(&route.id).cloned() {
            ctx.policy = Some(policy.clone());
            let ip = session
                .client_addr()
                .and_then(|peer| peer.as_inet())
                .map(|peer| peer.ip());
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| {
                    i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
                });
            if let Err(rejection) = policy.enforce(&session.req_header().headers, ip, now) {
                match &rejection {
                    Rejection::Auth(error) => {
                        self.metrics.record_policy_reject(reject_reason(error))
                    }
                    _ => self.metrics.record_rate_limited(Some(label)),
                }
                return reject_policy(session, ctx, &rejection.outcome()).await;
            }
        }

        if let Some(redirect) = &runtime.redirect {
            let request = session.req_header();
            let host = normalize_authority(authority)
                .ok()
                .map(|(host, _)| host.into_owned());
            let location = host.map(|host| {
                route::location(
                    redirect,
                    &runtime.prefix,
                    &RequestFacts {
                        https: self.https,
                        listener_port: self.bind_port,
                        host: &host,
                        path: request.uri.path(),
                        query: request.uri.query(),
                    },
                )
            });
            let Some(location) = location else {
                return reject(session, ctx, 400).await;
            };
            return respond_redirect(session, ctx, redirect.status_code, &location).await;
        }

        let Some(index) = runtime.pick() else {
            return reject(session, ctx, 500).await;
        };
        ctx.backend = Some(index);
        let Some(upstream) = runtime
            .backends
            .get(index)
            .and_then(|backend| backend.upstream.as_ref())
        else {
            // Invalid backend reference (missing, forbidden or unsupported target).
            return reject(session, ctx, 500).await;
        };
        ctx.upstream = Some(upstream.clone());
        if snapshot
            .value
            .upstreams
            .get(upstream)
            .is_some_and(|pool| pool.settings.endpoints.is_empty())
        {
            // Dynamic upstream without ready endpoints.
            return reject(session, ctx, 503).await;
        }
        // FR-19 distributed check: after every local phase, before mirrors and the upstream.
        if let Some(binding) = runtime.distributed.clone() {
            match self.check_distributed(&binding, ctx).await {
                Gate::Continue => {}
                Gate::Deny(outcome) => return reject_policy(session, ctx, &outcome).await,
                Gate::Deadline => return reject(session, ctx, 504).await,
                Gate::Unavailable { retry_after_secs } => {
                    return reject_unavailable(session, ctx, retry_after_secs).await;
                }
            }
        }
        // RequestMirror: sample once per request and mirror. Upgrades are never mirrored.
        if !runtime.mirrors.is_empty() && !ctx.websocket {
            let targets: Vec<MirrorTarget> = runtime
                .mirrors
                .iter()
                .filter(|mirror| mirror.sample())
                .filter_map(|mirror| snapshot.value.upstreams.get(&mirror.upstream))
                .filter(|pool| !pool.settings.endpoints.is_empty())
                .map(|pool| MirrorTarget {
                    owner: snapshot.value.owner_of(pool).cloned(),
                    charge: ctx.tenant.clone(),
                    pool: pool.clone(),
                })
                .collect();
            if !targets.is_empty() {
                ctx.mirror = Some(Pending::new(targets, !session.is_body_empty()));
            }
        }
        Ok(false)
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(pending) = ctx.mirror.as_mut() {
            if let Some(chunk) = body {
                pending.push_body(chunk, end_of_stream);
            } else if end_of_stream {
                pending.push_body(&Bytes::new(), true);
            }
            if pending.ready()
                && let Some(pending) = ctx.mirror.take()
            {
                self.mirrors.dispatch(pending);
            }
        }
        if let Some(chunk) = body {
            ctx.body_bytes = ctx.body_bytes.saturating_add(chunk.len() as u64);
            if !ctx.websocket && ctx.body_bytes > ctx.snapshot.value.limits.max_body_bytes {
                return Err(Error::explain(HTTPStatus(413), "request body too large"));
            }
        }
        if end_of_stream && !ctx.websocket {
            ctx.backend_owes = true;
        }
        session
            .as_downstream_mut()
            .set_read_timeout(Some(ctx.remaining()?));
        Ok(())
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        // Backoff before a retry (`route.retry.backoffMs`): exponential from the base, jittered
        // down by up to a quarter, never longer than the time the route deadline has left.
        if ctx.attempts > 0
            && let Some(delay) = ctx
                .policy
                .as_ref()
                .and_then(|policy| policy.retry_backoff)
                .map(|base| backoff_delay(base, ctx.attempts, ctx.id))
        {
            if delay >= ctx.remaining()? {
                return Err(Error::explain(
                    HTTPStatus(504),
                    "route deadline elapsed during retry backoff",
                ));
            }
            tokio::time::sleep(delay).await;
        }
        let upstream = ctx
            .upstream()
            .ok_or_else(|| Error::explain(InternalError, "upstream missing from route snapshot"))?;
        let route_remaining = ctx.remaining()?;
        // `backendTimeoutMs` bounds each attempt, inside the route deadline.
        let backend_timeout = ctx
            .runtime
            .as_ref()
            .and_then(|runtime| runtime.backend_timeout);
        let timeout = backend_timeout.map_or(route_remaining, |bound| bound.min(route_remaining));
        if ctx.attempts == 0 {
            // The budget scales with the attempts the route allows, so `budgetPercent: 100`
            // lets every request use all of its retries.
            upstream.credit_request(
                ctx.policy
                    .as_ref()
                    .and_then(|policy| policy.budget_percent)
                    .unwrap_or(DEFAULT_RETRY_BUDGET_PERCENT)
                    .saturating_mul(ctx.extra_attempts().max(1)),
            );
        }
        let picked = upstream.selector.pick(&upstream.endpoints, &ctx.tried);
        self.publish_breaker(&upstream.settings.id, &upstream.selector);
        let pick = picked.map_err(|error| match error {
            PickError::NoEndpoint => {
                Error::explain(HTTPStatus(503), "no available upstream endpoint")
            }
            PickError::CircuitOpen => Error::explain(HTTPStatus(503), "upstream circuit open"),
        })?;
        let address = pick.address();
        // Connect-time destination policy of the upstream's owner (defence in depth beyond
        // compose and publish). A denial is a gateway error, neutral for the breaker (the pick
        // is released without a verdict) and no connection is attempted.
        if let Some(owner) = ctx.snapshot.value.owner_of(upstream)
            && !owner.allows(address)
        {
            drop(pick);
            self.publish_breaker(&upstream.settings.id, &upstream.selector);
            self.metrics
                .record_tenant_rejected(&owner.id, TenantRejectReason::Destination);
            return Err(Error::explain(
                HTTPStatus(502),
                "upstream destination not permitted",
            ));
        }
        let mut peer = upstream.peer(address, timeout, ctx.websocket);
        if ctx.websocket {
            // These bounds outlive the handshake and cannot be changed later: with
            // `backendTimeoutMs` they would cut a WebSocket at its first quiet moment. That
            // setting still bounds the connect.
            peer.options.read_timeout = Some(route_remaining);
            peer.options.write_timeout = Some(route_remaining);
        }
        ctx.pick = Some(pick);
        let now = Instant::now();
        ctx.upstream_started.get_or_insert(now);
        ctx.attempt_deadline = backend_timeout.and_then(|bound| now.checked_add(bound));
        ctx.connect_started = Some(now);
        ctx.endpoint = Some(address);
        ctx.tried.push(address);
        ctx.attempts += 1;
        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let untrusted = request
            .headers
            .keys()
            .filter(|name| {
                matches!(name.as_str(), "forwarded" | "x-real-ip")
                    || name.as_str().starts_with("x-forwarded-")
            })
            .cloned()
            .collect::<Vec<_>>();
        for name in &untrusted {
            request.remove_header(name);
        }
        if let Some(policy) = &ctx.policy {
            policy.request.apply_request(request);
        }
        if let Some(runtime) = ctx.runtime.clone() {
            if let Some(backend) = ctx.backend.and_then(|index| runtime.backends.get(index)) {
                backend.headers.apply_request(request);
            }
            if let Some(rewrite) = &runtime.rewrite {
                rewrite_request(request, rewrite, &runtime.prefix)?;
            }
        }
        if let Some(trace) = &ctx.trace {
            // Always replace: the gateway is a hop in the trace. `tracestate` is not
            // propagated, so a stale one must not accompany the new parent id.
            request.remove_header("traceparent");
            request.remove_header("tracestate");
            request.insert_header("traceparent", trace.traceparent())?;
        }
        // The mirror copy is taken last: it carries what the primary backend receives.
        if let Some(pending) = ctx.mirror.as_mut() {
            pending.set_header(request);
            if pending.ready()
                && let Some(pending) = ctx.mirror.take()
            {
                self.mirrors.dispatch(pending);
            }
        }
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        // `route.retry.codes` (HTTPRouteRetryCodes): the response is discarded and the request
        // retried only when the retry is certain (replayable, within attempts, deadline and
        // budget); otherwise the upstream's own answer goes through unchanged.
        let status = response.status.as_u16();
        let wanted = ctx
            .policy
            .as_ref()
            .is_some_and(|policy| policy.retry_codes.contains(&status));
        if wanted && ctx.can_retry(session) && self.spend_retry(ctx) {
            ctx.retry_status = true;
            return Err(Error::explain(HTTPStatus(status), "retryable upstream status").into_up());
        }
        Ok(())
    }

    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        _peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _socket: std::os::windows::io::RawSocket,
        _digest: Option<&Digest>,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if !reused {
            if let (Some(upstream), Some(endpoint)) = (ctx.upstream(), ctx.endpoint) {
                upstream.endpoints.record_connection_success(endpoint);
            }
            if let Some(started) = ctx.connect_started {
                let elapsed = started.elapsed();
                ctx.connect_duration = Some(elapsed);
                self.metrics.record_upstream_connect(elapsed);
            }
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(policy) = &ctx.policy {
            policy.response.apply_response(response);
        }
        ctx.add_cors(response);
        // A final answer or an accepted upgrade; other 1xx responses only announce one.
        let status = response.status.as_u16();
        if status == 101 || status >= 200 {
            if let Some(pick) = &mut ctx.pick {
                pick.answered(status < 500);
            }
            if let Some(upstream) = ctx.upstream() {
                self.publish_breaker(&upstream.settings.id, &upstream.selector);
            }
        }
        if ctx.websocket && status == 101 {
            ctx.idle = ctx.remaining().ok();
            ctx.deadline = None;
            ctx.attempt_deadline = None;
            ctx.watchdog = None;
            // From here on either side may be silent.
            ctx.backend_owes = false;
        }
        session
            .as_downstream_mut()
            .set_write_timeout(Some(ctx.remaining()?));
        Ok(())
    }

    fn response_body_filter(
        &self,
        session: &mut Session,
        _body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        // `backendTimeoutMs` covers the full response of the attempt.
        if ctx
            .attempt_deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            return Err(
                Error::explain(HTTPStatus(504), "backend request timeout elapsed").into_up(),
            );
        }
        session
            .as_downstream_mut()
            .set_write_timeout(Some(ctx.remaining()?));
        Ok(None)
    }

    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut error: Box<Error>,
    ) -> Box<Error> {
        if is_local_resource_error(&error) {
            // Running out of descriptors (or memory) says nothing about the endpoint: no health
            // or breaker charge, no retry against the same exhausted process (F-034).
            ctx.local_fault = true;
            Counters::bump(&self.counters.upstream_local_errors);
            error.set_retry(false);
            return error;
        }
        // Endpoint-attributable connect failures are visible on /metrics by kind (bounded
        // label set); local resource errors returned above are not counted here.
        self.metrics
            .record_upstream_connect_failure(match error.etype() {
                ConnectRefused => ferrum_telemetry::ConnectFailureKind::Refused,
                ConnectTimedout => ferrum_telemetry::ConnectFailureKind::Timeout,
                ConnectNoRoute => ferrum_telemetry::ConnectFailureKind::Unreachable,
                _ => ferrum_telemetry::ConnectFailureKind::Other,
            });
        let retry = if let (Some(upstream), Some(endpoint)) = (ctx.upstream(), ctx.endpoint) {
            upstream.endpoints.record_connection_failure(endpoint);
            matches!(
                error.etype(),
                ConnectRefused | ConnectTimedout | ConnectNoRoute | ConnectError
            ) && ctx.can_retry(session)
                && self.spend_retry(ctx)
        } else {
            false
        };
        if retry {
            self.fail_pick(ctx);
        }
        error.set_retry(retry);
        error
    }

    fn error_while_proxy(
        &self,
        _peer: &HttpPeer,
        session: &mut Session,
        mut error: Box<Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<Error> {
        if std::mem::take(&mut ctx.retry_status) {
            // Decided (and budgeted) in `upstream_response_filter`. Server errors count against
            // the endpoint; other codes are not a health signal.
            if matches!(error.etype(), HTTPStatus(500..=599)) {
                self.fail_pick(ctx);
            } else {
                self.release_pick(ctx);
            }
            error.set_retry(true);
            return error;
        }
        let retry = client_reused
            && matches!(error.esource(), ErrorSource::Upstream)
            && matches!(error.etype(), ReadError | WriteError | ConnectionClosed)
            && ctx.can_retry(session)
            && self.spend_retry(ctx);
        if retry {
            self.fail_pick(ctx);
        }
        error.set_retry(retry);
        error
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        error: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        let code = failure_status(error, ctx.local_fault);
        if code != 0 && session.response_written().is_none() {
            let _ = reject(session, ctx, code).await;
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    fn suppress_error_log(&self, _session: &Session, _ctx: &Self::CTX, _error: &Error) -> bool {
        true
    }

    fn request_summary(&self, _session: &Session, ctx: &Self::CTX) -> String {
        format!("listener={} attempts={}", self.listener, ctx.attempts)
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX) {
        let status = session
            .response_written()
            .map(|response| response.status.as_u16());
        let elapsed = ctx.started.elapsed();
        self.report_outcome(ctx, status, error);
        let tenant_runtime = ctx.tenant.clone();
        let tenant = tenant_runtime.as_ref().map(|tenant| tenant.id.as_str());
        self.metrics.record_request_for(
            tenant,
            ctx.route.as_deref(),
            session.req_header().method.as_str(),
            status,
            elapsed,
        );
        if let Some(tenant) = tenant {
            let class = status.map_or(0, |code| u8::try_from(code / 100).unwrap_or(0));
            self.metrics.record_tenant_request(tenant, class);
            if let Some(local) = ctx
                .runtime
                .as_ref()
                .and_then(|runtime| runtime.local_id.as_deref())
            {
                self.metrics
                    .record_tenant_route_request(tenant, local, class);
            }
        }
        let error_class = match (status, error.map(Error::esource)) {
            _ if ctx.local_fault => Some(ErrorClass::Internal),
            (Some(504), _) => Some(ErrorClass::Timeout),
            (Some(500), _) => Some(ErrorClass::Internal),
            (Some(502..=503), _) | (_, Some(ErrorSource::Upstream)) => Some(ErrorClass::Upstream),
            (Some(400..=499), _) => Some(ErrorClass::Client),
            (_, Some(ErrorSource::Downstream)) => Some(ErrorClass::Cancelled),
            (_, Some(_)) => Some(ErrorClass::Internal),
            _ => None,
        };
        if let Some(trace) = ctx.trace.take() {
            self.tracer.finish(
                trace,
                &RequestSpanInfo {
                    route: ctx.route.as_deref(),
                    revision: ctx.snapshot.revision,
                    upstream: ctx.upstream.as_deref(),
                    method: session.req_header().method.as_str(),
                    status,
                    total: elapsed,
                    upstream_connect: match (ctx.connect_started, ctx.upstream_started) {
                        (Some(connect), Some(_)) => {
                            Some(ctx.connect_duration.unwrap_or_else(|| connect.elapsed()))
                        }
                        _ => None,
                    },
                    upstream_started_after: ctx
                        .upstream_started
                        .map(|started| started.saturating_duration_since(ctx.started)),
                    upstream_duration: ctx.upstream_started.map(|started| started.elapsed()),
                    error_class: error_class.map(error_class_label),
                },
            );
        }
        self.access_logger.log_with_rate_limit(
            &AccessLog {
                request_id: ctx.id,
                route: ctx.route.as_deref(),
                revision: ctx.snapshot.revision,
                upstream: ctx.upstream.as_deref(),
                status,
                total: elapsed,
                upstream_time: ctx.upstream_started.map(|started| started.elapsed()),
                bytes: session.body_bytes_sent() as u64,
                error_class,
                tenant,
            },
            ctx.distributed,
        );
    }
}

fn error_class_label(class: ErrorClass) -> &'static str {
    match class {
        ErrorClass::Client => "client",
        ErrorClass::Upstream => "upstream",
        ErrorClass::Timeout => "timeout",
        ErrorClass::Internal => "internal",
        ErrorClass::Cancelled => "cancelled",
    }
}

/// The header's value when it appears exactly once and is valid text.
fn single_header<'a>(request: &'a RequestHeader, name: &str) -> Option<&'a str> {
    let mut values = request.headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

enum Upgrade {
    None,
    WebSocket,
    Other,
}

/// Classify HTTP/1 protocol-upgrade intent. Anything other than one clean
/// `Connection: upgrade` + `Upgrade: websocket` GET over HTTP/1.1 is `Other`.
fn upgrade_request(request: &RequestHeader, http2: bool) -> Upgrade {
    if !request.headers.contains_key("upgrade") {
        return Upgrade::None;
    }
    let websocket = !http2
        && request.method == http::Method::GET
        && single_header(request, "upgrade")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"))
        && request
            .headers
            .get_all("connection")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"));
    if websocket {
        Upgrade::WebSocket
    } else {
        Upgrade::Other
    }
}

/// Tenant budget exhausted: 429 with `Retry-After: 1`.
async fn reject_too_many(session: &mut Session, ctx: &RequestContext) -> Result<bool> {
    reject_policy(
        session,
        ctx,
        &PolicyOutcome::TooManyRequests {
            retry_after_secs: 1,
        },
    )
    .await
}

async fn reject_policy(
    session: &mut Session,
    ctx: &RequestContext,
    outcome: &PolicyOutcome,
) -> Result<bool> {
    let mut response = ResponseHeader::build(outcome.status(), Some(3))?;
    match outcome {
        PolicyOutcome::Unauthorized { www_authenticate } => {
            response.insert_header("www-authenticate", www_authenticate.as_str())?;
        }
        PolicyOutcome::TooManyRequests { retry_after_secs } => {
            response.insert_header("retry-after", retry_after_secs.to_string())?;
        }
        _ => {}
    }
    ctx.add_cors(&mut response);
    response.insert_header("content-length", "0")?;
    session.set_keepalive(None);
    session
        .as_downstream_mut()
        .write_error_response(response, Bytes::new())
        .await?;
    Ok(true)
}

/// Answer a `RequestRedirect`. The route's `ResponseHeaderModifier` also applies to the redirect response
/// (Gateway API allows it alongside `RequestRedirect`; FR-16 finding R2-1).
async fn respond_redirect(
    session: &mut Session,
    ctx: &RequestContext,
    status: u16,
    location: &str,
) -> Result<bool> {
    let mut response = ResponseHeader::build(status, Some(3))?;
    if response.insert_header("location", location).is_err() {
        return reject(session, ctx, 500).await;
    }
    response.insert_header("content-length", "0")?;
    if let Some(policy) = &ctx.policy {
        policy.response.apply_response(&mut response);
    }
    ctx.add_cors(&mut response);
    if !session.is_body_empty() {
        session.set_keepalive(None);
    }
    session
        .as_downstream_mut()
        .write_error_response(response, Bytes::new())
        .await?;
    Ok(true)
}

/// Answer a CORS preflight locally: 204, no body, `Vary` on the request headers that decide
/// the answer. A disallowed origin gets the same answer without any `Access-Control-*` header.
async fn respond_preflight(
    session: &mut Session,
    headers: Vec<(&'static str, http::HeaderValue)>,
) -> Result<bool> {
    let mut response = ResponseHeader::build(204, Some(8))?;
    for (name, value) in headers {
        response.insert_header(name, value)?;
    }
    response.insert_header(
        "vary",
        "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
    )?;
    response.insert_header("content-length", "0")?;
    if !session.is_body_empty() {
        session.set_keepalive(None);
    }
    session
        .as_downstream_mut()
        .write_error_response(response, Bytes::new())
        .await?;
    Ok(true)
}

/// Delay before retry number `attempts` (1-based): `base` doubled per earlier retry, capped at
/// `MAX_RETRY_BACKOFF_MS`, reduced by a request-specific jitter of up to 25 percent.
fn backoff_delay(base: Duration, attempts: u8, seed: u64) -> Duration {
    let cap = Duration::from_millis(ferrum_model::MAX_RETRY_BACKOFF_MS);
    let shift = u32::from(attempts.saturating_sub(1)).min(6);
    let delay = base.saturating_mul(1 << shift).min(cap);
    let jitter_permille = (seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 54) % 250;
    delay - delay.mul_f64(jitter_permille as f64 / 1000.0)
}

/// True when the next retry's backoff (if the route has one) is shorter than the time left.
fn retry_backoff_fits(base: Option<Duration>, attempts: u8, seed: u64, left: Duration) -> bool {
    base.is_none_or(|base| backoff_delay(base, attempts, seed) < left)
}

/// Replace the request path, keeping the scheme, authority and query.
fn set_request_path(request: &mut RequestHeader, path: &str) -> Option<()> {
    let target = match request.uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_owned(),
    };
    let mut parts = request.uri.clone().into_parts();
    parts.path_and_query = Some(target.parse().ok()?);
    request.set_uri(http::Uri::from_parts(parts).ok()?);
    Some(())
}

/// Apply `URLRewrite`: upstream Host and/or path; the query string is preserved.
fn rewrite_request(
    request: &mut RequestHeader,
    rewrite: &ferrum_model::RouteRewrite,
    prefix: &str,
) -> Result<()> {
    if let Some(hostname) = &rewrite.hostname {
        request.insert_header("host", hostname.as_str())?;
    }
    let mut parts = request.uri.clone().into_parts();
    let mut changed = false;
    if let Some(hostname) = &rewrite.hostname
        && parts.authority.is_some()
    {
        parts.authority = Some(
            hostname
                .parse()
                .map_err(|_| Error::explain(InternalError, "invalid rewrite hostname"))?,
        );
        changed = true;
    }
    if rewrite.path.is_some() {
        let path = route::modified_path(rewrite.path.as_ref(), prefix, request.uri.path());
        let target = match request.uri.query() {
            Some(query) => format!("{path}?{query}"),
            None => path,
        };
        parts.path_and_query = Some(
            target
                .parse()
                .map_err(|_| Error::explain(InternalError, "invalid rewritten path"))?,
        );
        changed = true;
    }
    if changed {
        request.set_uri(
            http::Uri::from_parts(parts)
                .map_err(|_| Error::explain(InternalError, "invalid rewritten uri"))?,
        );
    }
    Ok(())
}

/// FR-19 fail-closed answer: the standard 503 with `Retry-After`.
async fn reject_unavailable(
    session: &mut Session,
    ctx: &RequestContext,
    retry_after_secs: u64,
) -> Result<bool> {
    let mut response = pingora::protocols::http::ServerSession::generate_error(503);
    response.insert_header("retry-after", retry_after_secs.to_string())?;
    ctx.add_cors(&mut response);
    session.set_keepalive(None);
    session
        .as_downstream_mut()
        .write_error_response(response, Bytes::new())
        .await?;
    Ok(true)
}

async fn reject(session: &mut Session, ctx: &RequestContext, status: u16) -> Result<bool> {
    let mut response = pingora::protocols::http::ServerSession::generate_error(status);
    ctx.add_cors(&mut response);
    session.set_keepalive(None);
    session
        .as_downstream_mut()
        .write_error_response(response, Bytes::new())
        .await?;
    Ok(true)
}

fn header_bytes(request: &RequestHeader) -> u64 {
    let target_bytes = request
        .uri
        .path_and_query()
        .map_or(0, |uri| uri.as_str().len());
    let authority_bytes = request
        .uri
        .authority()
        .map_or(0, |host| host.as_str().len());
    let header_bytes: usize = request
        .headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
        .sum();
    (target_bytes + authority_bytes + request.method.as_str().len() + header_bytes + 16) as u64
}

fn request_authority(request: &RequestHeader, default_port: u16) -> Option<&str> {
    let mut hosts = request.headers.get_all("host").iter();
    let host = hosts.next().map(|value| value.to_str()).transpose().ok()?;
    if hosts.next().is_some() {
        return None;
    }
    let authority = request.uri.authority().map(|value| value.as_str());
    if let (Some(host), Some(authority)) = (host, authority) {
        let (host, host_port) = normalize_authority(host).ok()?;
        let (authority, authority_port) = normalize_authority(authority).ok()?;
        if host != authority
            || host_port.unwrap_or(default_port) != authority_port.unwrap_or(default_port)
        {
            return None;
        }
    }
    authority.or(host)
}

/// Start the configured listeners using a prevalidated standalone configuration.
///
/// `assets` must come from the same `ferrum_config::load_with_assets` call that produced
/// `config`, so the applied TLS state is exactly the bounded bytes that were validated.
/// Dead compiled `Snapshot`s the data plane keeps after a reload (F-033). Nothing in the proxy
/// rolls back: rollback belongs to the admin service's own manager. Retaining 5 cost about
/// 12 MiB per reload of a 5000-route file until the history filled (`docs/benchmarks/memory.md`).
/// In-flight requests hold their own `Arc<Snapshot>`, so 0 never frees a snapshot in use.
const PROXY_SNAPSHOT_HISTORY: usize = 0;

pub fn run(
    config: Config,
    assets: TlsAssets,
    path: &Path,
    extras: Extras,
) -> std::result::Result<(), SetupError> {
    // One client per process and backend, shared by every listener (design section 11).
    run_with(config, assets, path, extras, |metrics| {
        Arc::new(distributed::RedisFactory {
            metrics: metrics.clone(),
        })
    })
}

/// [`run`] with the FR-19 client factory injected (tests count checks with a fake store).
pub(crate) fn run_with(
    config: Config,
    assets: TlsAssets,
    path: &Path,
    extras: Extras,
    factory: impl FnOnce(&Metrics) -> Arc<dyn distributed::StoreFactory>,
) -> std::result::Result<(), SetupError> {
    let operations_address = metrics_address()?;
    let options = Options::from_env()?;
    let counters = Arc::new(Counters::default());
    let readiness = Arc::new(Readiness::new(config.listeners.len()));
    let handshakes = Arc::new(Semaphore::new(config.limits.max_connections.clamp(1, 256)));
    let metrics = Metrics::new(extras.plane.start_revision());
    let stores = factory(&metrics);
    let snapshot = Snapshot::compile(&config, &assets, None, Stores::Start(stores.as_ref()))?;
    let tls_state = TlsCandidate::compile(&config, &assets)?.into_state();
    let (probe_tx, probe_rx) = watch::channel(snapshot.probe_targets());
    let (stores_tx, stores_rx) = watch::channel(snapshot.policies.stores.clone());
    let (stop_accepting, drain) = watch::channel(false);
    let permits = Arc::new(Semaphore::new(config.limits.max_in_flight));
    let connections = Arc::new(Semaphore::new(config.limits.max_connections));
    let dedicated = Arc::new(tenant_listener::TenantListeners::from_config(&config));
    snapshot.publish_tenant_metrics(&metrics);
    snapshot.publish_distributed_metrics(&metrics);
    let tracer = match config.telemetry.as_ref().and_then(|t| t.otel.as_ref()) {
        Some(otel) if otel.enabled => Tracer::new(
            &TracingConfig::new(
                otel.endpoint.clone(),
                otel.sampling_ratio,
                otel.queue_size,
                Duration::from_millis(otel.timeout_ms),
            ),
            metrics.clone(),
        )?,
        _ => Tracer::disabled(),
    };
    let Extras {
        plane,
        reload: reload_hook,
        extensions,
    } = extras;
    // When the config service owns revision numbering (admin enabled), `run` is given the
    // revision it recovered via `ProxyPlane::start_revision`; otherwise start at 1.
    let revisions = Arc::new(RevisionManager::restore(
        plane.start_revision(),
        snapshot,
        Vec::new(),
        PROXY_SNAPSHOT_HISTORY,
    ));
    tls_state.record_expiry(&metrics);
    let access_logger = AccessLogger::stderr(&metrics)?;
    let mirrors = MirrorHub::new(metrics.clone());
    let mut server = Server::new_with_opt_and_conf(
        None,
        ServerConf {
            // First attempt plus `MAX_RETRY_ATTEMPTS` retries; each route's own bound is enforced
            // in `RequestContext::can_retry`.
            max_retries: 1 + ferrum_model::MAX_RETRY_ATTEMPTS as usize,
            grace_period_seconds: Some(0),
            graceful_shutdown_timeout_seconds: Some(0),
            upstream_keepalive_pool_size: budget::upstream_pool_size()?,
            ..ServerConf::default()
        },
    );
    server.add_service(background_service(
        "ferrum-health",
        HealthService::new(probe_rx),
    ));
    server.add_service(background_service(
        "ferrum-jwks",
        JwksService::new(stores_rx),
    ));
    let immutables = Immutables {
        listeners: config.listeners.clone(),
        max_in_flight: config.limits.max_in_flight,
        max_connections: config.limits.max_connections,
        admin: config.admin.clone(),
    };
    plane.attach(PlaneInner {
        revisions: revisions.clone(),
        probe_tx: probe_tx.clone(),
        stores_tx: stores_tx.clone(),
        metrics: metrics.clone(),
        immutables: immutables.clone(),
        permits: permits.clone(),
        readiness: readiness.clone(),
        counters: counters.clone(),
        tls: tls_state.clone(),
        dedicated: dedicated.clone(),
        stores: stores.clone(),
    });
    for (name, extension) in extensions {
        server.add_service(background_service(
            &name,
            ExtensionService {
                plane: plane.clone(),
                extension,
            },
        ));
    }
    let reload = ReloadService {
        path: std::path::absolute(path)?,
        immutables: immutables.clone(),
        hook: reload_hook,
        revisions: revisions.clone(),
        probe_tx: probe_tx.clone(),
        stores_tx: stores_tx.clone(),
        metrics: metrics.clone(),
        tls: tls_state.clone(),
        stores,
    };
    server.add_service(background_service("ferrum-reload", reload));

    let mut listener_handles = Vec::with_capacity(config.listeners.len());
    for listener in config.listeners {
        let tls = match listener.protocol {
            ListenerProtocol::Http => None,
            ListenerProtocol::Https => {
                let handle = tls_state
                    .handle(&listener.name)
                    .ok_or("HTTPS listener has no TLS state")?;
                let certificates = assets
                    .listener(&listener.name)
                    .ok_or("HTTPS listener has no validated TLS assets")?;
                Some(listener_acceptor(handle, certificates)?)
            }
        };

        let registry = Arc::new(Registry::default());
        let gateway = Gateway {
            listener: listener.name,
            default_port: if tls.is_some() { 443 } else { 80 },
            https: tls.is_some(),
            bind_port: listener.bind.port(),
            revisions: revisions.clone(),
            permits: permits.clone(),
            metrics: metrics.clone(),
            access_logger: access_logger.clone(),
            registry: registry.clone(),
            counters: counters.clone(),
            options,
            tracer: tracer.clone(),
            mirrors: mirrors.clone(),
        };
        let name_for_admission = gateway.listener.clone();
        let name = format!("ferrum-{}", gateway.listener);
        let mut server_options = HttpServerOptions::default();
        server_options.keepalive_request_limit = Some(1_000);
        // Cleartext h2 (prior knowledge) so gRPC works on plain listeners; TLS listeners
        // negotiate h2 via ALPN.
        server_options.h2c = true;
        server_options.h2_idle_timeout = Some(Duration::from_secs(60));
        let mut proxy = http_proxy(&server.configuration, gateway);
        proxy.server_options = Some(server_options);
        let service = BoundListener::bind(
            name,
            listener.bind,
            proxy,
            tls,
            dedicated.admission(&name_for_admission, connections.clone()),
            Some(drain.clone()),
            Some(Guards {
                registry,
                counters: counters.clone(),
                options,
                readiness: readiness.clone(),
                handshakes: handshakes.clone(),
            }),
        )?;
        listener_handles.push(server.add_service(service));
    }
    if let Some(address) = operations_address {
        let service = BoundListener::bind(
            "ferrum-operations".into(),
            address,
            Operations {
                metrics,
                revisions: revisions.clone(),
                permits: permits.clone(),
                readiness: readiness.clone(),
                counters: counters.clone(),
                dedicated: dedicated.clone(),
            },
            None,
            tenant_listener::ListenerAdmission::global_only(Arc::new(Semaphore::new(16))),
            None,
            None,
        )?;
        server
            .add_service(service)
            .add_dependencies(&listener_handles);
    }
    server.bootstrap();
    server.run(RunArgs {
        shutdown_signal: Box::new(DrainSignal {
            permits,
            capacity: config.limits.max_in_flight,
            stop_accepting,
            grace: options.shutdown_grace,
            tracer,
        }),
    });
    // Requests have drained: close the shared rate-limit client (bounded, design section 8).
    revisions.current().value.distributed.close();
    Ok(())
}

/// FR-19 capability check of a validated configuration, as `ferrum check` runs it: the backend
/// settings the client accepts, one bucket identity per `distributedRateLimits` entry and the
/// routes each one binds. Reads no file and opens no connection (boot, reload, the admin API and
/// the Kubernetes provider run the same check, plus the backend files, in every compile).
pub fn check_distributed(config: &Config) -> std::result::Result<(), String> {
    distributed::plan(config).map(drop)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    // F-033: with no retained history a reload still publishes, and a request that captured the
    // old revision keeps it alive until it finishes.
    #[test]
    fn f033_zero_snapshot_history_still_publishes_and_pins_in_flight_revisions() {
        let manager = ferrum_config::RevisionManager::restore(
            1,
            "old".to_string(),
            Vec::new(),
            PROXY_SNAPSHOT_HISTORY,
        );
        let in_flight = manager.current();
        let weak = std::sync::Arc::downgrade(&in_flight.value);
        assert_eq!(
            manager.publish_at(2, "new".to_string()).unwrap().revision,
            2
        );
        assert!(manager.history().is_empty());
        assert_eq!(*manager.current().value, "new");
        assert_eq!(*in_flight.value, "old");
        drop(in_flight);
        assert!(weak.upgrade().is_none(), "dead snapshot must be freed");
    }

    // F-034: running out of descriptors/memory while connecting is the gateway's fault.
    #[test]
    fn f034_local_resource_exhaustion_is_not_an_endpoint_fault() {
        for code in [12, 23, 24, if cfg!(target_os = "linux") { 105 } else { 55 }] {
            let error = Error::because(
                ConnectError,
                "connect",
                std::io::Error::from_raw_os_error(code),
            );
            assert!(is_local_resource_error(&error), "errno {code}");
        }
        // Pingora reports a failed socket()/bind() as InternalError.
        assert!(is_local_resource_error(&Error::explain(
            InternalError,
            "Fail to connect: Too many open files"
        )));
        // The peer refusing, vanishing or timing out stays an endpoint fault.
        let refused = if cfg!(target_os = "linux") { 111 } else { 61 };
        assert!(!is_local_resource_error(&Error::because(
            ConnectRefused,
            "connect",
            std::io::Error::from_raw_os_error(refused)
        )));
        assert!(!is_local_resource_error(&Error::explain(
            ConnectTimedout,
            "timeout"
        )));
        assert!(!is_local_resource_error(&Error::explain(
            ConnectNoRoute,
            "no route"
        )));
    }

    #[test]
    fn f042_default_route_timeout_keeps_the_entry_watchdog() {
        assert_eq!(route_deadline(None), RouteDeadline::Default);
        assert_eq!(
            route_deadline(Some(DEFAULT_TIMEOUT_MS)),
            RouteDeadline::Default
        );
        assert_eq!(
            route_deadline(Some(DEFAULT_TIMEOUT_MS + 1)),
            RouteDeadline::Total(Duration::from_millis(DEFAULT_TIMEOUT_MS + 1))
        );
        assert_eq!(
            route_deadline(Some(1)),
            RouteDeadline::Total(Duration::from_millis(1))
        );
    }

    // F-046: `timeoutMs: 0` removes the end-to-end deadline (it used to fall back to the 30 s
    // default, which ended every Server-Sent Events stream after 30 s).
    #[test]
    fn f046_zero_route_timeout_bounds_idle_gaps_only() {
        assert_eq!(
            route_deadline(Some(0)),
            RouteDeadline::Idle(STREAM_IDLE_TIMEOUT)
        );
        assert!(STREAM_IDLE_TIMEOUT > Duration::from_millis(DEFAULT_TIMEOUT_MS));
    }

    // F-035: a client that went away is not answered (and so not logged) as a 400.
    #[test]
    fn f035_dead_client_connection_gets_no_status() {
        let down = |etype| failure_status(&Error::new_down(etype), false);
        assert_eq!(down(ConnectionClosed), 0);
        assert_eq!(down(ReadError), 0);
        assert_eq!(down(WriteError), 0);
        assert_eq!(down(ReadTimedout), 400);
        assert_eq!(down(HTTPStatus(413)), 413);
        assert_eq!(failure_status(&Error::new_up(ReadTimedout), false), 504);
        assert_eq!(failure_status(&Error::new_up(ConnectionClosed), false), 502);
        assert_eq!(
            failure_status(&Error::new_down(ConnectionClosed), true),
            503
        );
    }

    // FR-14: gateway-generated 5xx (e.g. the route deadline's 504) must not trip the breaker.
    #[test]
    fn local_errors_are_breaker_neutral() {
        let verdict =
            |error: Box<Error>, status| breaker_verdict(Some(error.as_ref()), Some(status), true);
        // The errors as the filters build them: a status, no source.
        for (status, sent) in [(504, 504), (413, 413), (504, 200)] {
            let error = Error::explain(HTTPStatus(status), "generated here");
            assert_eq!(verdict(error, sent), Verdict::Neutral, "{status}");
        }
        assert_eq!(verdict(Error::new_in(InternalError), 500), Verdict::Neutral);
        assert_eq!(verdict(Error::new_down(ReadError), 504), Verdict::Neutral);
        assert_eq!(verdict(Error::new_up(ReadError), 502), Verdict::Failure);
        // `backendTimeoutMs` ran out, also after the headers were sent.
        let late = || Error::explain(HTTPStatus(504), "backend request timeout elapsed").into_up();
        assert_eq!(verdict(late(), 504), Verdict::Failure);
        assert_eq!(verdict(late(), 200), Verdict::Failure);
        assert_eq!(breaker_verdict(None, Some(503), true), Verdict::Failure);
        assert_eq!(breaker_verdict(None, Some(200), true), Verdict::Success);
        assert_eq!(breaker_verdict(None, None, true), Verdict::Neutral);
    }

    // FR-14: silence is the backend's fault only once it has the whole request.
    #[test]
    fn a_read_timeout_during_the_upload_is_breaker_neutral() {
        let error = Error::new_up(ReadTimedout);
        assert_eq!(
            breaker_verdict(Some(&error), Some(504), false),
            Verdict::Neutral
        );
        assert_eq!(
            breaker_verdict(Some(&error), Some(504), true),
            Verdict::Failure
        );
    }

    // FR-12: every refusal has the reason the metrics reference documents, never `other`.
    #[test]
    fn jwt_refusals_have_a_documented_reason() {
        for (error, reason) in [
            (AuthError::MissingToken, "missing_credentials"),
            (AuthError::Malformed, "invalid_token"),
            (AuthError::UnsupportedAlgorithm, "algorithm"),
            (AuthError::AlgorithmNotAllowed, "algorithm"),
            (AuthError::UnknownKey, "signature"),
            (AuthError::BadSignature, "signature"),
            (AuthError::Expired, "expired"),
            (AuthError::NotYetValid, "not_yet_valid"),
            (AuthError::WrongIssuer, "issuer"),
            (AuthError::WrongAudience, "audience"),
            (AuthError::MissingClaim("sub".into()), "missing_claim"),
        ] {
            assert_eq!(reject_reason(&error).as_str(), reason, "{error}");
        }
    }

    fn mirror_target() -> MirrorTarget {
        let upstream = Upstream {
            id: "m".into(),
            endpoints: vec![ferrum_model::Endpoint {
                address: "127.0.0.1:9".parse().unwrap(),
                weight: 1,
            }],
            ..Default::default()
        };
        MirrorTarget {
            pool: UpstreamPool::compile(&upstream, &TlsAssets::default(), None).unwrap(),
            owner: None,
            charge: None,
        }
    }

    // FR-16 RequestMirror: copies are dropped (never queued, never blocking) when the in-flight
    // bound is reached, and bodies over the bound are not mirrored.
    #[test]
    fn fr16_ext_mirror_dispatch_is_bounded_and_never_blocks() {
        let header = RequestHeader::build("GET", b"/m", None).unwrap();
        let hub = MirrorHub::with_limit(0);
        let mut pending = Pending::new(vec![mirror_target(), mirror_target()], false);
        pending.set_header(&header);
        assert!(pending.ready());
        hub.dispatch(pending);
        assert_eq!(hub.counts(), (0, 2));

        let hub = MirrorHub::with_limit(8);
        let mut big = Pending::new(vec![mirror_target()], true);
        big.set_header(&header);
        big.push_body(&Bytes::from(vec![0u8; mirror::MAX_MIRROR_BODY + 1]), false);
        hub.dispatch(big);
        assert_eq!(hub.counts(), (0, 1));
    }

    // FR-17 review fix: mirrored copies are charged to the primary route's tenant, so one tenant
    // cannot take the shared pool; platform routes (no tenant) only use the shared pool.
    #[tokio::test]
    async fn fr17_mirror_copies_are_budgeted_per_tenant() {
        let header = RequestHeader::build("GET", b"/m", None).unwrap();
        let hub = MirrorHub::with_limit(1000);
        let acme = TenantRuntime::for_test("acme");
        let globex = TenantRuntime::for_test("globex");
        let over = mirror::MAX_TENANT_MIRRORS + 5;
        let targets = |tenant: &Arc<TenantRuntime>| -> Vec<MirrorTarget> {
            (0..over)
                .map(|_| MirrorTarget {
                    charge: Some(tenant.clone()),
                    ..mirror_target()
                })
                .collect()
        };
        let mut a = Pending::new(targets(&acme), false);
        a.set_header(&header);
        hub.dispatch(a);
        // Exactly the tenant budget was started; the excess was dropped, never queued.
        assert_eq!(hub.counts(), (mirror::MAX_TENANT_MIRRORS as u64, 5));
        // Another tenant still has its own budget.
        let mut g = Pending::new(targets(&globex), false);
        g.set_header(&header);
        hub.dispatch(g);
        assert_eq!(hub.counts().0, 2 * mirror::MAX_TENANT_MIRRORS as u64);
    }

    fn test_pool() -> Arc<UpstreamPool> {
        let upstream = Upstream {
            id: "u".into(),
            endpoints: vec![ferrum_model::Endpoint {
                address: "127.0.0.1:9001".parse().unwrap(),
                weight: 1,
            }],
            ..Default::default()
        };
        UpstreamPool::compile(&upstream, &TlsAssets::default(), None).unwrap()
    }

    /// Replay `requests` failing requests that each want `attempts` retries; returns retries given.
    fn burst(
        pool: &UpstreamPool,
        requests: usize,
        attempts: u32,
        percent: u32,
        floor: u32,
    ) -> usize {
        let mut given = 0;
        for _ in 0..requests {
            pool.credit_request(percent.saturating_mul(attempts.max(1)));
            for _ in 0..attempts {
                if pool.spend_retry(floor) {
                    given += 1;
                } else {
                    break;
                }
            }
        }
        given
    }

    // FR-08 / finding 8: under a burst of failing requests the retries stay within the budget
    // (percent of the allowed retries) plus the banked credits, so amplification is bounded.
    #[test]
    fn fr08_retry_amplification_is_bounded_under_a_failure_burst() {
        // Gateway API defaults: 20 percent, 3 attempts, floor 10/s (the burst is instantaneous,
        // so at most one second of floor is available).
        let pool = test_pool();
        let requests = 1000;
        let retries = burst(&pool, requests, 3, 20, 10);
        let bound = requests * 3 * 20 / 100 + RETRY_CREDIT_CAP / RETRY_COST + 10;
        assert!(retries <= bound, "{retries} retries exceeds {bound}");
        let amplification = (requests + retries) as f64 / requests as f64;
        assert!(amplification <= 1.7, "{amplification}");
        // The old translation (budget 100) allowed every attempt: 4x.
        let old = test_pool();
        assert!(burst(&old, requests, 3, 100, 0) >= requests * 3 - 10);
        // Without any floor the bound is exactly the credits.
        let tight = test_pool();
        assert!(
            burst(&tight, requests, 3, 1, 0) <= requests * 3 / 100 + RETRY_CREDIT_CAP / RETRY_COST
        );
    }

    // FR-08: the floor lets an idle route retry, is bounded per second and refills over time.
    #[test]
    fn fr08_retry_floor_covers_low_traffic_and_is_bounded() {
        let pool = test_pool();
        // No percentage credit at all: only the floor can pay.
        assert!(!pool.spend_retry(0));
        let allowed = (0..100).filter(|_| pool.spend_retry(5)).count();
        assert_eq!(allowed, 5, "one second of floor, nothing more");
        std::thread::sleep(Duration::from_millis(450));
        assert!((1..=3).contains(&(0..100).filter(|_| pool.spend_retry(5)).count()));
    }

    // FR-17 / FR-16: a tenant's mirror copies honour its `rate` (separate quarter bucket) and
    // `maxInFlight` headroom, are dropped (counted) and never touch the primaries' capacity.
    #[tokio::test]
    async fn fr17_mirror_copies_respect_tenant_rate_and_in_flight() {
        use ferrum_model::{TenantBudgets, TenantRate};
        let header = RequestHeader::build("GET", b"/m", None).unwrap();
        let metrics = Metrics::new(0);
        let hub = MirrorHub::with_metrics(1000, metrics.clone());
        let tenant = TenantRuntime::for_test_with(
            "acme",
            &TenantBudgets {
                max_in_flight: 8,
                rate: Some(TenantRate {
                    requests_per_second: 8,
                    burst: 8,
                }),
                ..TenantBudgets::default()
            },
        );
        let targets = |n: usize| -> Vec<MirrorTarget> {
            (0..n)
                .map(|_| MirrorTarget {
                    charge: Some(tenant.clone()),
                    ..mirror_target()
                })
                .collect()
        };
        // Mirror bucket is 8/4 = 2 tokens: of 6 copies only 2 are sent.
        let mut p = Pending::new(targets(6), false);
        p.set_header(&header);
        hub.dispatch(p);
        assert_eq!(hub.counts(), (2, 4));
        // The primaries' own bucket and in-flight pool were not touched.
        let rate = tenant.rate.as_ref().unwrap();
        for _ in 0..8 {
            assert!(rate.check_now(&rate.key_for(None, None)).allowed);
        }
        // Held mirror permits (2 of 8) leave at least half of maxInFlight free for primaries.
        assert!(tenant.in_flight.available_permits() >= 4);
        let text = metrics.render_prometheus();
        assert!(text.contains("mirror_dispatched_total 2"), "{text}");
        assert!(
            text.contains("mirror_dropped_total{reason=\"budget_rate\"} 4"),
            "{text}"
        );
        assert!(
            text.contains("tenant_mirror_dispatched_total{tenant=\"acme\"} 2"),
            "{text}"
        );
        assert!(
            text.contains("tenant_mirror_dropped_total{tenant=\"acme\",reason=\"budget_rate\"} 4"),
            "{text}"
        );
        // In-flight headroom: a busy tenant (more than half used) gets no mirror at all.
        let busy = TenantRuntime::for_test_with(
            "busy",
            &TenantBudgets {
                max_in_flight: 4,
                ..TenantBudgets::default()
            },
        );
        let _held: Vec<_> = (0..3)
            .map(|_| busy.in_flight.clone().try_acquire_owned().unwrap())
            .collect();
        let mut p = Pending::new(
            vec![MirrorTarget {
                charge: Some(busy.clone()),
                ..mirror_target()
            }],
            false,
        );
        p.set_header(&header);
        hub.dispatch(p);
        assert_eq!(hub.counts().0, 2);
        assert!(metrics.render_prometheus().contains(
            "tenant_mirror_dropped_total{tenant=\"busy\",reason=\"budget_in_flight\"} 1"
        ));
    }

    // FR-16: dropped reasons (process pool full, body too large) are exported.
    #[test]
    fn fr16_ext_mirror_drops_are_counted_by_reason() {
        let header = RequestHeader::build("GET", b"/m", None).unwrap();
        let metrics = Metrics::new(0);
        let hub = MirrorHub::with_metrics(0, metrics.clone());
        let mut p = Pending::new(vec![mirror_target(), mirror_target()], false);
        p.set_header(&header);
        hub.dispatch(p);
        let mut big = Pending::new(vec![mirror_target()], true);
        big.set_header(&header);
        big.push_body(&Bytes::from(vec![0u8; mirror::MAX_MIRROR_BODY + 1]), false);
        hub.dispatch(big);
        let text = metrics.render_prometheus();
        assert!(
            text.contains("mirror_dropped_total{reason=\"process_full\"} 2"),
            "{text}"
        );
        assert!(
            text.contains("mirror_dropped_total{reason=\"body_too_large\"} 1"),
            "{text}"
        );
        assert!(text.contains("mirror_dispatched_total 0"), "{text}");
    }

    // FR-08: retry backoff doubles per retry, is jittered down and capped.
    #[test]
    fn fr08_backoff_grows_and_is_bounded() {
        let base = Duration::from_millis(100);
        for seed in [0u64, 1, 7, u64::MAX] {
            let first = backoff_delay(base, 1, seed);
            assert!(first <= base && first >= base.mul_f64(0.75), "{first:?}");
            let third = backoff_delay(base, 3, seed);
            assert!(third <= base * 4 && third >= base * 3, "{third:?}");
            let huge = backoff_delay(Duration::from_secs(5), 3, seed);
            assert!(huge <= Duration::from_millis(ferrum_model::MAX_RETRY_BACKOFF_MS));
        }
    }

    // FR-08 review finding: a retry whose backoff outlasts the deadline is refused before it
    // costs budget (and before it is counted as allowed).
    #[test]
    fn fr08_backoff_longer_than_deadline_does_not_spend_budget() {
        let base = Some(Duration::from_millis(400));
        assert!(retry_backoff_fits(None, 1, 7, Duration::from_millis(1)));
        assert!(retry_backoff_fits(base, 1, 7, Duration::from_secs(5)));
        // 400 ms base jittered down by at most a quarter is still at least 300 ms.
        assert!(!retry_backoff_fits(base, 1, 7, Duration::from_millis(300)));
        // The backoff doubles per retry, so a deadline that fits retry 1 can refuse retry 3.
        assert!(retry_backoff_fits(base, 1, 7, Duration::from_millis(450)));
        assert!(!retry_backoff_fits(base, 3, 7, Duration::from_millis(450)));
    }

    // FR-08 review finding: routes with different floors on one upstream keep independent
    // buckets, so a low floor cannot shrink a high floor's guarantee (in either call order),
    // and a high floor cannot widen a low floor's bound.
    #[test]
    fn fr08_retry_floor_buckets_are_independent_per_rate() {
        for low_first in [true, false] {
            let pool = test_pool();
            if low_first {
                assert!(pool.spend_retry(1));
                assert!(
                    !pool.spend_retry(1),
                    "a floor of 1 gives one token per second"
                );
            }
            assert_eq!(
                (0..100).filter(|_| pool.spend_retry(50)).count(),
                50,
                "low_first={low_first}: the high floor keeps its full second"
            );
            if !low_first {
                assert!(pool.spend_retry(1));
                assert!(!pool.spend_retry(1));
            }
            // Calls of the low floor in between never clamp the high bucket.
            std::thread::sleep(Duration::from_millis(200));
            let refilled = (0..100).filter(|_| pool.spend_retry(50)).count();
            assert!((5..=15).contains(&refilled), "{refilled}");
        }
    }

    // FR-08 review finding: a recompiled pool (settings change) keeps the retry credits and the
    // floor bucket instead of handing out a fresh burst.
    #[test]
    fn fr08_retry_budget_survives_a_pool_recompile() {
        let pool = test_pool();
        assert_eq!((0..100).filter(|_| pool.spend_retry(5)).count(), 5);
        let mut changed = pool.settings.clone();
        changed.endpoints[0].weight = 2;
        let next = UpstreamPool::compile(&changed, &TlsAssets::default(), Some(&pool)).unwrap();
        assert!(!Arc::ptr_eq(&pool, &next));
        assert_eq!(
            (0..100).filter(|_| next.spend_retry(5)).count(),
            0,
            "a settings change must not refill the floor"
        );
        pool.credit_request(100);
        let again = UpstreamPool::compile(&changed, &TlsAssets::default(), Some(&pool)).unwrap();
        assert!(again.spend_retry(0), "banked credit carries over");
    }

    // FR-08: route.retry.budgetPercent controls how many retries the credit budget allows.
    #[test]
    fn retry_budget_follows_budget_percent() {
        let upstream = Upstream {
            id: "u".into(),
            endpoints: vec![ferrum_model::Endpoint {
                address: "127.0.0.1:9001".parse().unwrap(),
                weight: 1,
            }],
            tls: false,
            tls_name: None,
            ca_file: None,
            health_check: None,
            circuit_breaker: None,
            load_balancing: Default::default(),
            protocol: Default::default(),
            ..Default::default()
        };
        let pool = UpstreamPool::compile(&upstream, &TlsAssets::default(), None).unwrap();
        let retries_for = |percent: u32| {
            let before = pool.retry_credits.swap(0, Ordering::Relaxed);
            let _ = before;
            let mut allowed = 0;
            for _ in 0..1000 {
                pool.credit_request(percent);
                if pool.spend_retry(0) {
                    allowed += 1;
                }
            }
            allowed
        };
        assert_eq!(retries_for(10), 100);
        assert_eq!(retries_for(50), 500);
        assert_eq!(retries_for(100), 1000);
    }

    fn request(uri: &str, hosts: &[&str]) -> Option<RequestHeader> {
        let mut request = RequestHeader::build("GET", b"/", None).ok()?;
        request.set_uri(uri.parse().ok()?);
        for host in hosts {
            request.append_header("host", *host).ok()?;
        }
        Some(request)
    }

    #[test]
    fn canonical_path_replaces_only_the_path() {
        let mut absolute = request("http://a.example/%61dmin?q=%7e", &["a.example"]).unwrap();
        set_request_path(&mut absolute, "/admin").unwrap();
        assert_eq!(absolute.uri.to_string(), "http://a.example/admin?q=%7e");
        let mut origin = request("/repo/group%2fproject", &[]).unwrap();
        set_request_path(&mut origin, "/repo/group%2Fproject").unwrap();
        assert_eq!(origin.uri.to_string(), "/repo/group%2Fproject");
    }

    #[test]
    fn mismatched_authority_and_host_are_rejected() {
        // Security regression: absolute-URI authority must agree with Host (TDD section 14).
        let ambiguous = request("http://a.example/x", &["b.example"]).unwrap();
        assert_eq!(request_authority(&ambiguous, 80), None);
        let duplicate = request("/x", &["a.example", "a.example"]).unwrap();
        assert_eq!(request_authority(&duplicate, 80), None);
        let agreeing = request("http://a.example:80/x", &["a.example"]).unwrap();
        assert_eq!(request_authority(&agreeing, 80), Some("a.example:80"));
    }

    fn ws_request(method: &str, headers: &[(&str, &str)]) -> RequestHeader {
        let mut request = RequestHeader::build(method, b"/ws", None).unwrap();
        for (name, value) in headers {
            request.append_header(name.to_string(), *value).unwrap();
        }
        request
    }

    #[test]
    fn upgrade_classification_accepts_only_clean_websocket_handshakes() {
        // FR-15: anything but one `Upgrade: websocket` + `Connection: upgrade` GET on h1 is refused.
        let good = [
            ("upgrade", "WebSocket"),
            ("connection", "keep-alive, Upgrade"),
        ];
        assert!(matches!(
            upgrade_request(&ws_request("GET", &good), false),
            Upgrade::WebSocket
        ));
        assert!(matches!(
            upgrade_request(&ws_request("GET", &[]), false),
            Upgrade::None
        ));
        assert!(matches!(
            upgrade_request(&ws_request("POST", &good), false),
            Upgrade::Other
        ));
        assert!(matches!(
            upgrade_request(&ws_request("GET", &good), true),
            Upgrade::Other
        ));
        let h2c = [("upgrade", "h2c"), ("connection", "upgrade")];
        assert!(matches!(
            upgrade_request(&ws_request("GET", &h2c), false),
            Upgrade::Other
        ));
        let no_connection = [("upgrade", "websocket")];
        assert!(matches!(
            upgrade_request(&ws_request("GET", &no_connection), false),
            Upgrade::Other
        ));
        let two = [
            ("upgrade", "websocket"),
            ("upgrade", "websocket"),
            ("connection", "upgrade"),
        ];
        assert!(matches!(
            upgrade_request(&ws_request("GET", &two), false),
            Upgrade::Other
        ));
    }

    #[test]
    fn single_header_rejects_duplicates() {
        let one = ws_request("GET", &[("traceparent", "a")]);
        assert_eq!(single_header(&one, "traceparent"), Some("a"));
        let two = ws_request("GET", &[("traceparent", "a"), ("traceparent", "b")]);
        assert_eq!(single_header(&two, "traceparent"), None);
    }

    #[test]
    fn plane_refuses_work_before_the_data_plane_exists() {
        let plane = ProxyPlane::new();
        assert!(!plane.is_ready());
        assert!(plane.render_metrics().is_empty());
        let config = ferrum_config::parse(
            br#"{"apiVersion":"ferrum.io/v1alpha1","listeners":[{"name":"l","bind":"127.0.0.1:1","protocol":"http"}],"routes":[],"upstreams":[]}"#,
        )
        .unwrap();
        assert!(plane.install(2, &config).is_err());
        assert!(plane.preflight(&config).is_err());
    }

    proptest! {
        // Fuzz-style: arbitrary host and target text never panics and never yields an
        // authority when two different Host values or a conflicting authority are present.
        #[test]
        fn authority_resolution_never_panics(host in "\\PC{0,64}", other in "\\PC{0,64}", path in "\\PC{0,64}") {
            if let Some(req) = request(&format!("/{path}"), &[host.as_str()]) {
                let _ = request_authority(&req, 80);
                let _ = header_bytes(&req);
            }
            if let Some(req) = request("/x", &[host.as_str(), other.as_str()]) {
                prop_assert_eq!(request_authority(&req, 80), None);
            }
            if let Some(req) = request(&format!("http://{host}/x"), &[other.as_str()]) {
                let _ = request_authority(&req, 80);
            }
        }
    }
}
