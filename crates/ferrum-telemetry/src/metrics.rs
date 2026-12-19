use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use crate::safe_id;

pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// New IDs beyond this lifetime limit use the shared overflow series.
pub const MAX_ROUTE_LABELS: usize = 128;

const METHOD_CLASSES: [&str; 3] = ["read", "write", "other"];
const STATUS_CLASSES: [&str; 6] = ["none", "1xx", "2xx", "3xx", "4xx", "5xx"];
const BOUNDS: [(Duration, &str); 12] = [
    (Duration::from_millis(1), "0.001"),
    (Duration::from_millis(5), "0.005"),
    (Duration::from_millis(10), "0.01"),
    (Duration::from_millis(25), "0.025"),
    (Duration::from_millis(50), "0.05"),
    (Duration::from_millis(100), "0.1"),
    (Duration::from_millis(250), "0.25"),
    (Duration::from_millis(500), "0.5"),
    (Duration::from_secs(1), "1"),
    (Duration::from_secs(5), "5"),
    (Duration::from_secs(10), "10"),
    (Duration::from_secs(30), "30"),
];

#[derive(Clone, Default)]
struct Histogram {
    buckets: [u64; BOUNDS.len()],
    count: u64,
    nanos: u128,
}

impl Histogram {
    fn observe(&mut self, elapsed: Duration) {
        self.count += 1;
        self.nanos += elapsed.as_nanos();
        let bucket = BOUNDS.partition_point(|(bound, _)| *bound < elapsed);
        if let Some(count) = self.buckets.get_mut(bucket) {
            *count += 1;
        }
    }

    fn write(&self, output: &mut String, name: &str, help: &str) {
        metadata(output, name, "histogram", help);
        let mut total = 0;
        for ((_, label), count) in BOUNDS.iter().zip(self.buckets) {
            total += count;
            writeln!(output, "{name}_bucket{{le=\"{label}\"}} {total}").unwrap();
        }
        writeln!(output, "{name}_bucket{{le=\"+Inf\"}} {}", self.count).unwrap();
        writeln!(output, "{name}_count {}", self.count).unwrap();
        writeln!(
            output,
            "{name}_sum {}.{:09}",
            self.nanos / 1_000_000_000,
            self.nanos % 1_000_000_000
        )
        .unwrap();
    }
}

#[derive(Clone, Default)]
struct RequestCounts([[u64; STATUS_CLASSES.len()]; METHOD_CLASSES.len()]);

impl RequestCounts {
    fn write(&self, output: &mut String, route: &str) {
        for (method, statuses) in METHOD_CLASSES.iter().zip(&self.0) {
            for (status, count) in STATUS_CLASSES.iter().zip(statuses) {
                if *count != 0 {
                    writeln!(
                        output,
                        "requests_total{{route=\"{route}\",method_class=\"{method}\",status_class=\"{status}\"}} {count}"
                    )
                    .unwrap();
                }
            }
        }
    }
}

/// Fixed, bounded set of policy rejection reasons (label `reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyRejectReason {
    MissingCredentials,
    InvalidToken,
    Expired,
    NotYetValid,
    Issuer,
    Audience,
    Signature,
    Algorithm,
    MissingClaim,
    Other,
}

const POLICY_REASONS: [(PolicyRejectReason, &str); 10] = [
    (
        PolicyRejectReason::MissingCredentials,
        "missing_credentials",
    ),
    (PolicyRejectReason::InvalidToken, "invalid_token"),
    (PolicyRejectReason::Expired, "expired"),
    (PolicyRejectReason::NotYetValid, "not_yet_valid"),
    (PolicyRejectReason::Issuer, "issuer"),
    (PolicyRejectReason::Audience, "audience"),
    (PolicyRejectReason::Signature, "signature"),
    (PolicyRejectReason::Algorithm, "algorithm"),
    (PolicyRejectReason::MissingClaim, "missing_claim"),
    (PolicyRejectReason::Other, "other"),
];

impl PolicyRejectReason {
    pub fn as_str(self) -> &'static str {
        POLICY_REASONS[self as usize].1
    }

    /// Map an arbitrary string onto the fixed set; unknown values become `Other`.
    pub fn from_label(label: &str) -> Self {
        POLICY_REASONS
            .iter()
            .find(|(_, name)| *name == label)
            .map_or(Self::Other, |(reason, _)| *reason)
    }
}

/// Why a tenant-attributed request was rejected by a tenant budget (label `reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantRejectReason {
    InFlight,
    Websocket,
    Rate,
    Pool,
    Destination,
}

const TENANT_REASONS: [&str; 5] = ["in_flight", "websocket", "rate", "pool", "destination"];

impl TenantRejectReason {
    pub fn as_str(self) -> &'static str {
        TENANT_REASONS[self as usize]
    }
}

/// Budgeted tenant resources (label `resource`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantResource {
    Routes,
    Upstreams,
    Endpoints,
    Certificates,
    ConfigBytes,
    RateLimitKeys,
    JwksUrls,
}

const TENANT_RESOURCES: [&str; 7] = [
    "routes",
    "upstreams",
    "endpoints",
    "certificates",
    "config_bytes",
    "rate_limit_keys",
    "jwks_urls",
];

impl TenantResource {
    pub fn as_str(self) -> &'static str {
        TENANT_RESOURCES[self as usize]
    }
}

/// What happened to one mirrored copy of a request (`RequestMirror`). Fixed set, so the
/// series count is constant: labels never come from configuration or traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MirrorOutcome {
    Dispatched = 0,
    DropProcessFull,
    DropTenantFull,
    DropTenantRate,
    DropTenantInFlight,
    DropBodyTooLarge,
    DropOther,
    FailConnect,
    FailTimeout,
    FailIo,
    FailStatus4xx,
    FailStatus5xx,
    FailOther,
}

/// `(outcome, reason label)` per [`MirrorOutcome`]; outcome is `dispatched`, `dropped` or `failed`.
const MIRROR_OUTCOMES: [(&str, &str); 13] = [
    ("dispatched", ""),
    ("dropped", "process_full"),
    ("dropped", "budget_slots"),
    ("dropped", "budget_rate"),
    ("dropped", "budget_in_flight"),
    ("dropped", "body_too_large"),
    ("dropped", "other"),
    ("failed", "connect"),
    ("failed", "timeout"),
    ("failed", "io"),
    ("failed", "status_4xx"),
    ("failed", "status_5xx"),
    ("failed", "other"),
];

impl MirrorOutcome {
    pub fn as_str(self) -> &'static str {
        MIRROR_OUTCOMES[self as usize].1
    }
}

/// Whether a retry was allowed by the budget (`retry_budget_total{result}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryBudgetResult {
    Allowed = 0,
    Exhausted = 1,
}

const RETRY_RESULTS: [&str; 2] = ["allowed", "exhausted"];

/// Why an upstream connect failed (`upstream_connect_failures_total{kind}`). The label set is
/// closed, so the series count is fixed; there is no endpoint or route label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectFailureKind {
    Refused = 0,
    Timeout = 1,
    Unreachable = 2,
    Other = 3,
}

const CONNECT_FAILURE_KINDS: [&str; 4] = ["refused", "timeout", "unreachable", "other"];

impl ConnectFailureKind {
    pub fn as_str(self) -> &'static str {
        CONNECT_FAILURE_KINDS[self as usize]
    }
}

/// Write the mirror families for one scope (`prefix` is `mirror` or `tenant_mirror`, `labels`
/// is empty or `tenant="<id>",`).
fn write_mirror_series(output: &mut String, prefix: &str, labels: &str, counts: &[u64; 13]) {
    let bare = labels.trim_end_matches(',');
    let braces = if bare.is_empty() {
        String::new()
    } else {
        format!("{{{bare}}}")
    };
    metadata(
        output,
        &format!("{prefix}_dispatched_total"),
        "counter",
        "Mirror copies sent.",
    );
    writeln!(output, "{prefix}_dispatched_total{braces} {}", counts[0]).unwrap();
    for (family, help) in [
        ("dropped", "Mirror copies not sent, by reason."),
        ("failed", "Mirror copies that failed, by reason."),
    ] {
        metadata(output, &format!("{prefix}_{family}_total"), "counter", help);
        for (index, (name, reason)) in MIRROR_OUTCOMES.iter().enumerate() {
            if *name == family {
                writeln!(
                    output,
                    "{prefix}_{family}_total{{{labels}reason=\"{reason}\"}} {}",
                    counts[index]
                )
                .unwrap();
            }
        }
    }
}

/// Object kinds reported by `tenant_excluded_objects` (anything else is `other`).
const EXCLUDED_KINDS: [&str; 5] = ["slice", "route", "upstream", "certificate", "other"];

/// Default and hard bound of distinct tenant labels; further tenants share `_overflow`.
pub const DEFAULT_TENANT_LABELS: usize = 64;
pub const MAX_TENANT_LABELS: usize = 256;
/// Distinct route sub-labels per tenant in the tenant's own view.
pub const MAX_TENANT_ROUTE_LABELS: usize = 32;
/// Label of the shared series for tenants beyond the label cap.
pub const TENANT_OVERFLOW: &str = "_overflow";

/// Everything observed for one tenant. Bounded: fixed arrays plus at most
/// `MAX_TENANT_ROUTE_LABELS` route entries.
#[derive(Clone, Default)]
struct TenantObs {
    /// Global `requests_total{route="tenant:<id>"}` counts.
    counts: RequestCounts,
    requests: [u64; STATUS_CLASSES.len()],
    rejected: [u64; TENANT_REASONS.len()],
    in_flight: u64,
    mirror: [u64; MIRROR_OUTCOMES.len()],
    budgets: [Option<(u64, u64)>; TENANT_RESOURCES.len()],
    excluded: [u64; EXCLUDED_KINDS.len()],
    routes: BTreeMap<String, [u64; STATUS_CLASSES.len()]>,
    route_overflow: [u64; STATUS_CLASSES.len()],
    /// `tenant_distributed_rate_limit_checks_total` by [`DistributedOutcome`].
    distributed: [u64; DistributedOutcome::ALL.len()],
}

/// Circuit breaker state exported as a gauge (0 closed, 1 half-open, 2 open).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakerState {
    Closed = 0,
    HalfOpen = 1,
    Open = 2,
}

/// Why a span never reached the collector (label `reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpanDropReason {
    QueueFull = 0,
    ExportFailed = 1,
    Shutdown = 2,
}

const SPAN_DROP_REASONS: [&str; 3] = ["queue_full", "export_failed", "shutdown"];

// FR-19 distributed rate limiting (design section 6). Every label below comes from a closed enum:
// the recording API takes no string except the owning tenant, which goes through the tenant
// label cap and `_overflow` like every other tenant series. Route, policy, key, endpoint,
// credential and driver or server error text cannot reach a label, a log field or a span.

/// Which budget a distributed check debits (label `kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DistributedCheckKind {
    Route = 0,
    Tenant = 1,
}

impl DistributedCheckKind {
    pub const ALL: [Self; 2] = [Self::Route, Self::Tenant];

    pub fn as_str(self) -> &'static str {
        ["route", "tenant"][self as usize]
    }
}

/// Why a distributed check reached no decision (design section 5). Closed set; the store's
/// error maps onto it one to one, and no driver or server text is ever kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DistributedFailure {
    Timeout = 0,
    Busy,
    Connect,
    Tls,
    Auth,
    Reply,
    Io,
    BreakerOpen,
    Conflict,
    Malformed,
}

impl DistributedFailure {
    pub const ALL: [Self; 10] = [
        Self::Timeout,
        Self::Busy,
        Self::Connect,
        Self::Tls,
        Self::Auth,
        Self::Reply,
        Self::Io,
        Self::BreakerOpen,
        Self::Conflict,
        Self::Malformed,
    ];

    /// The `reason` label of this failure.
    pub fn reason(self) -> DistributedReason {
        DistributedReason::ALL[self as usize + 1]
    }
}

/// Label `outcome` of `distributed_rate_limit_checks_total` and the access-log field
/// `rate_limit_distributed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DistributedOutcome {
    Allowed = 0,
    Denied,
    FailedOpen,
    FailedClosed,
    Deadline,
    Cancelled,
}

impl DistributedOutcome {
    pub const ALL: [Self; 6] = [
        Self::Allowed,
        Self::Denied,
        Self::FailedOpen,
        Self::FailedClosed,
        Self::Deadline,
        Self::Cancelled,
    ];

    pub fn as_str(self) -> &'static str {
        [
            "allowed",
            "denied",
            "failed_open",
            "failed_closed",
            "deadline",
            "cancelled",
        ][self as usize]
    }
}

/// Label `reason` of `distributed_rate_limit_checks_total` and the access-log field
/// `rate_limit_distributed_reason`. `None` (label `none`) for a decision, a cancellation, and
/// nothing else.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DistributedReason {
    None = 0,
    Timeout,
    Busy,
    Connect,
    Tls,
    Auth,
    Reply,
    Io,
    BreakerOpen,
    Conflict,
    Malformed,
    Deadline,
}

impl DistributedReason {
    pub const ALL: [Self; 12] = [
        Self::None,
        Self::Timeout,
        Self::Busy,
        Self::Connect,
        Self::Tls,
        Self::Auth,
        Self::Reply,
        Self::Io,
        Self::BreakerOpen,
        Self::Conflict,
        Self::Malformed,
        Self::Deadline,
    ];

    pub fn as_str(self) -> &'static str {
        [
            "none",
            "timeout",
            "busy",
            "connect",
            "tls",
            "auth",
            "reply",
            "io",
            "breaker_open",
            "conflict",
            "malformed",
            "deadline",
        ][self as usize]
    }
}

/// How a distributed check ended, as reported by its caller. Cancellation is not a variant: a
/// [`DistributedCheck`] dropped without [`finish`](DistributedCheck::finish) records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DistributedCheckResult {
    /// The store spent a token. `stale`: decided under newer stored parameters.
    Allowed { stale: bool },
    /// The store denied the request (429). `stale` as for `Allowed`.
    Denied { stale: bool },
    /// No decision; `failureMode: open` let the request continue.
    FailedOpen(DistributedFailure),
    /// No decision; `failureMode: closed` answered 503.
    FailedClosed(DistributedFailure),
    /// The route deadline ended before or while checking (504).
    Deadline,
}

/// The terminal state of one check: one `checks_total` series, and the values of the access-log
/// fields and span attributes. Every value maps to exactly one valid `(outcome, reason)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DistributedDecision {
    Allowed,
    Denied,
    FailedOpen(DistributedFailure),
    FailedClosed(DistributedFailure),
    Deadline,
    Cancelled,
}

/// Number of valid `(outcome, reason)` pairs (`DistributedDecision` values).
const DISTRIBUTED_DECISIONS: usize = 2 + 2 * DistributedFailure::ALL.len() + 2;

impl DistributedDecision {
    /// Every value, in exposition order.
    pub fn all() -> impl Iterator<Item = Self> {
        [Self::Allowed, Self::Denied]
            .into_iter()
            .chain(DistributedFailure::ALL.map(Self::FailedOpen))
            .chain(DistributedFailure::ALL.map(Self::FailedClosed))
            .chain([Self::Deadline, Self::Cancelled])
    }

    pub fn outcome(self) -> DistributedOutcome {
        match self {
            Self::Allowed => DistributedOutcome::Allowed,
            Self::Denied => DistributedOutcome::Denied,
            Self::FailedOpen(_) => DistributedOutcome::FailedOpen,
            Self::FailedClosed(_) => DistributedOutcome::FailedClosed,
            Self::Deadline => DistributedOutcome::Deadline,
            Self::Cancelled => DistributedOutcome::Cancelled,
        }
    }

    pub fn reason(self) -> DistributedReason {
        match self {
            Self::Allowed | Self::Denied | Self::Cancelled => DistributedReason::None,
            Self::FailedOpen(failure) | Self::FailedClosed(failure) => failure.reason(),
            Self::Deadline => DistributedReason::Deadline,
        }
    }

    /// Position in [`all`](Self::all).
    fn index(self) -> usize {
        let failures = DistributedFailure::ALL.len();
        match self {
            Self::Allowed => 0,
            Self::Denied => 1,
            Self::FailedOpen(failure) => 2 + failure as usize,
            Self::FailedClosed(failure) => 2 + failures + failure as usize,
            Self::Deadline => 2 + 2 * failures,
            Self::Cancelled => 3 + 2 * failures,
        }
    }
}

impl From<DistributedCheckResult> for DistributedDecision {
    fn from(result: DistributedCheckResult) -> Self {
        match result {
            DistributedCheckResult::Allowed { .. } => Self::Allowed,
            DistributedCheckResult::Denied { .. } => Self::Denied,
            DistributedCheckResult::FailedOpen(failure) => Self::FailedOpen(failure),
            DistributedCheckResult::FailedClosed(failure) => Self::FailedClosed(failure),
            DistributedCheckResult::Deadline => Self::Deadline,
        }
    }
}

/// Label `result` of `distributed_rate_limit_connects_total`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DistributedConnectResult {
    Ok = 0,
    Connect,
    Tls,
    Auth,
}

impl DistributedConnectResult {
    pub const ALL: [Self; 4] = [Self::Ok, Self::Connect, Self::Tls, Self::Auth];

    pub fn as_str(self) -> &'static str {
        ["ok", "connect", "tls", "auth"][self as usize]
    }
}

/// Value of `distributed_rate_limit_breaker_state` (design section 6: 0 closed, 1 open,
/// 2 half-open). Note the order differs from the upstream [`BreakerState`] gauge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DistributedBreakerState {
    Closed = 0,
    Open = 1,
    HalfOpen = 2,
}

/// Process-wide distributed rate-limit series without a tenant label (lock-free).
#[derive(Default)]
struct DistributedState {
    checks: [[AtomicU64; DISTRIBUTED_DECISIONS]; DistributedCheckKind::ALL.len()],
    stale: AtomicU64,
    in_flight: AtomicU64,
    connections: [AtomicU64; 2],
    connects: [AtomicU64; DistributedConnectResult::ALL.len()],
    breaker: AtomicU64,
    policies: AtomicU64,
}

impl DistributedState {
    /// Whether the FR-19 families are rendered: once a binding is active or anything was
    /// observed. A gateway that never configured FR-19 keeps its exposition unchanged; once
    /// shown, every series of the families is always present (fixed series count).
    fn active(&self) -> bool {
        let any = |values: &[AtomicU64]| values.iter().any(|value| value.load(Relaxed) != 0);
        self.policies.load(Relaxed) != 0
            || self.in_flight.load(Relaxed) != 0
            || self.checks.iter().any(|kind| any(kind))
            || any(&self.connects)
    }
}

/// New upstream or route IDs beyond this lifetime limit use the overflow series.
pub const MAX_UPSTREAM_LABELS: usize = 128;

#[derive(Clone, Default)]
struct Observations {
    rate_limited: BTreeMap<String, u64>,
    rate_limited_overflow: u64,
    breakers: BTreeMap<String, u8>,
    breaker_overflow: u8,
    cert_expiry: BTreeMap<String, i64>,
    routes: BTreeMap<String, RequestCounts>,
    unmatched: RequestCounts,
    overflow: RequestCounts,
    request_duration: Histogram,
    upstream_connect_duration: Histogram,
    distributed_duration: Histogram,
    tenants: BTreeMap<String, TenantObs>,
    tenant_overflow: TenantObs,
    tenant_label_cap: Option<usize>,
}

impl Observations {
    fn label_cap(&self) -> usize {
        self.tenant_label_cap
            .unwrap_or(DEFAULT_TENANT_LABELS)
            .clamp(1, MAX_TENANT_LABELS)
    }

    /// The series of `tenant`, or the shared overflow series when the label is unsafe or the
    /// cap is reached. Returns whether it is the overflow series.
    fn tenant_obs(&mut self, tenant: &str) -> (&mut TenantObs, bool) {
        let cap = self.label_cap();
        match safe_id(Some(tenant)) {
            Some(id) if self.tenants.contains_key(id) || self.tenants.len() < cap => {
                (self.tenants.entry(id.to_owned()).or_default(), false)
            }
            _ => (&mut self.tenant_overflow, true),
        }
    }

    fn route_counts(&mut self, route: Option<&str>) -> &mut RequestCounts {
        let Some(route) = route else {
            return &mut self.unmatched;
        };
        let Some(route) = safe_id(Some(route)) else {
            return &mut self.overflow;
        };
        if self.routes.contains_key(route) {
            return self.routes.get_mut(route).unwrap();
        }
        if self.routes.len() < MAX_ROUTE_LABELS {
            return self.routes.entry(route.to_owned()).or_default();
        }
        &mut self.overflow
    }
}

#[derive(Default)]
struct State {
    active: AtomicU64,
    revision: AtomicU64,
    healthy_endpoints: AtomicU64,
    reload_success: AtomicU64,
    reload_failure: AtomicU64,
    tls_reloads: AtomicU64,
    dropped_logs: AtomicU64,
    policy_rejects: [AtomicU64; POLICY_REASONS.len()],
    spans_exported: AtomicU64,
    spans_dropped: [AtomicU64; SPAN_DROP_REASONS.len()],
    mirror: [AtomicU64; MIRROR_OUTCOMES.len()],
    retry_budget: [AtomicU64; RETRY_RESULTS.len()],
    connect_failures: [AtomicU64; CONNECT_FAILURE_KINDS.len()],
    distributed: DistributedState,
    observations: Mutex<Observations>,
}

/// Shared standalone telemetry. Clones cover all listeners in one gateway process.
#[derive(Clone)]
pub struct Metrics(Arc<State>);

/// Counts one request while held, including cancellation or early return.
#[must_use]
pub struct ActiveRequest(Arc<State>);

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

/// One distributed rate-limit check in progress (`distributed_rate_limit_in_flight`).
///
/// Create it right before the check (also when the route deadline already elapsed, which is
/// finished as [`DistributedCheckResult::Deadline`]) and keep it across the await. It records
/// exactly one terminal `distributed_rate_limit_checks_total` observation and one duration
/// sample: [`finish`](Self::finish) consumes it, and dropping it unfinished (the request future
/// was dropped by a client cancellation) records `outcome="cancelled"`. Either way `in_flight`
/// is decremented, so it returns to 0 after cancellation.
///
/// The recording API accepts closed enums only; there is no way to pass a key, credential or
/// error text:
///
/// ```
/// use ferrum_telemetry::{DistributedCheckKind, DistributedCheckResult, DistributedFailure, Metrics};
/// let metrics = Metrics::new(1);
/// let check = metrics.begin_distributed_check(DistributedCheckKind::Route, None);
/// check.finish(DistributedCheckResult::FailedOpen(DistributedFailure::Auth));
/// ```
///
/// ```compile_fail,E0308
/// use ferrum_telemetry::{DistributedCheckKind, Metrics};
/// let metrics = Metrics::new(1);
/// let check = metrics.begin_distributed_check(DistributedCheckKind::Route, None);
/// check.finish("NOAUTH invalid password for ferrum:rl:v1:abc");
/// ```
///
/// ```compile_fail,E0382
/// use ferrum_telemetry::{DistributedCheckKind, DistributedCheckResult, Metrics};
/// let metrics = Metrics::new(1);
/// let check = metrics.begin_distributed_check(DistributedCheckKind::Route, None);
/// check.finish(DistributedCheckResult::Allowed { stale: false });
/// // a second terminal observation of the same check does not compile
/// check.finish(DistributedCheckResult::Allowed { stale: false });
/// ```
#[must_use = "dropping the check immediately records it as cancelled"]
pub struct DistributedCheck {
    state: Arc<State>,
    kind: DistributedCheckKind,
    tenant: Option<Arc<str>>,
    started: Instant,
    finished: bool,
}

impl DistributedCheck {
    /// Record the terminal observation and return the decision for the access log and span.
    pub fn finish(mut self, result: DistributedCheckResult) -> DistributedDecision {
        self.finished = true;
        if let DistributedCheckResult::Allowed { stale: true }
        | DistributedCheckResult::Denied { stale: true } = result
        {
            self.state.distributed.stale.fetch_add(1, Relaxed);
        }
        let decision = DistributedDecision::from(result);
        self.record(decision);
        decision
    }

    fn record(&self, decision: DistributedDecision) {
        let distributed = &self.state.distributed;
        distributed.checks[self.kind as usize][decision.index()].fetch_add(1, Relaxed);
        let elapsed = self.started.elapsed();
        let mut observations = self
            .state
            .observations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        observations.distributed_duration.observe(elapsed);
        if let Some(tenant) = &self.tenant {
            observations.tenant_obs(tenant).0.distributed[decision.outcome() as usize] += 1;
        }
    }
}

impl Drop for DistributedCheck {
    fn drop(&mut self) {
        if !self.finished {
            self.record(DistributedDecision::Cancelled);
        }
        self.state.distributed.in_flight.fetch_sub(1, Relaxed);
    }
}

impl Metrics {
    pub fn new(revision: u64) -> Self {
        Self(Arc::new(State {
            revision: AtomicU64::new(revision),
            ..State::default()
        }))
    }

    pub fn begin_request(&self) -> ActiveRequest {
        self.0.active.fetch_add(1, Relaxed);
        ActiveRequest(Arc::clone(&self.0))
    }

    pub fn record_request(
        &self,
        route: Option<&str>,
        method: &str,
        status: Option<u16>,
        elapsed: Duration,
    ) {
        self.record_request_for(None, route, method, status, elapsed);
    }

    /// Like [`record_request`](Self::record_request) for a request that matched a tenant route.
    /// Tenant routes share the single global series `route="tenant:<id>"`, so their (many,
    /// tenant-chosen) route IDs never consume the shared route-label budget.
    pub fn record_request_for(
        &self,
        tenant: Option<&str>,
        route: Option<&str>,
        method: &str,
        status: Option<u16>,
        elapsed: Duration,
    ) {
        let method = match method {
            "GET" | "HEAD" | "OPTIONS" | "TRACE" => 0,
            "POST" | "PUT" | "PATCH" | "DELETE" => 1,
            _ => 2,
        };
        let status =
            usize::from(status.filter(|code| (100..600).contains(code)).unwrap_or(0) / 100);
        let mut observations = self.observations();
        match tenant {
            Some(tenant) => observations.tenant_obs(tenant).0.counts.0[method][status] += 1,
            None => observations.route_counts(route).0[method][status] += 1,
        }
        observations.request_duration.observe(elapsed);
    }

    pub fn record_upstream_connect(&self, elapsed: Duration) {
        self.observations()
            .upstream_connect_duration
            .observe(elapsed);
    }

    pub fn set_revision(&self, revision: u64) {
        self.0.revision.fetch_max(revision, Relaxed);
    }

    pub fn record_reload(&self, success: bool) {
        let count = if success {
            &self.0.reload_success
        } else {
            &self.0.reload_failure
        };
        count.fetch_add(1, Relaxed);
    }

    /// Count one applied change of a listener's served certificate set.
    pub fn record_tls_reload(&self) {
        self.0.tls_reloads.fetch_add(1, Relaxed);
    }

    /// Earliest leaf `notAfter` (Unix seconds) among a listener's certificates. Labelled by
    /// listener name only (a startup-fixed, bounded set); never by hostname.
    pub fn set_certificate_expiry(&self, listener: &str, not_after: i64) {
        let mut observations = self.observations();
        match safe_id(Some(listener)) {
            Some(id)
                if observations.cert_expiry.contains_key(id)
                    || observations.cert_expiry.len() < MAX_UPSTREAM_LABELS =>
            {
                observations.cert_expiry.insert(id.to_owned(), not_after);
            }
            _ => {}
        }
    }

    pub fn set_healthy_endpoints(&self, count: u64) {
        self.0.healthy_endpoints.store(count, Relaxed);
    }

    /// Count a request rejected by a policy (auth, claims, ...).
    pub fn record_policy_reject(&self, reason: PolicyRejectReason) {
        self.0.policy_rejects[reason as usize].fetch_add(1, Relaxed);
    }

    /// Count a request rejected by a rate limit, per bounded route label.
    pub fn record_rate_limited(&self, route: Option<&str>) {
        let mut observations = self.observations();
        match safe_id(route) {
            Some(id) if observations.rate_limited.contains_key(id) => {
                if let Some(count) = observations.rate_limited.get_mut(id) {
                    *count += 1;
                }
            }
            Some(id) if observations.rate_limited.len() < MAX_ROUTE_LABELS => {
                observations.rate_limited.insert(id.to_owned(), 1);
            }
            _ => observations.rate_limited_overflow += 1,
        }
    }

    /// Set a circuit breaker gauge, per bounded upstream label.
    pub fn set_circuit_breaker_state(&self, upstream: &str, state: BreakerState) {
        let value = state as u8;
        let mut observations = self.observations();
        match safe_id(Some(upstream)) {
            Some(id) if observations.breakers.contains_key(id) => {
                observations.breakers.insert(id.to_owned(), value);
            }
            Some(id) if observations.breakers.len() < MAX_UPSTREAM_LABELS => {
                observations.breakers.insert(id.to_owned(), value);
            }
            _ => {
                observations.breaker_overflow = observations.breaker_overflow.max(value);
            }
        }
    }

    /// Bound on distinct tenant labels (clamped to `1..=256`; default 64). Tenants already
    /// registered keep their series; new ones beyond the cap share `tenant="_overflow"`.
    pub fn set_tenant_label_cap(&self, cap: usize) {
        self.observations().tenant_label_cap = Some(cap.clamp(1, MAX_TENANT_LABELS));
    }

    /// Count one finished tenant-attributed request by status class (`0` = no response,
    /// `1`..=`5` = 1xx..5xx).
    pub fn record_tenant_request(&self, tenant: &str, status_class: u8) {
        let class = usize::from(status_class).min(STATUS_CLASSES.len() - 1);
        self.observations().tenant_obs(tenant).0.requests[class] += 1;
    }

    /// Tenant-view detail: the request counted under the tenant's own (capped) route label.
    /// `route` is the tenant-local route id. Rendered only in the tenant's own view.
    pub fn record_tenant_route_request(&self, tenant: &str, route: &str, status_class: u8) {
        let class = usize::from(status_class).min(STATUS_CLASSES.len() - 1);
        let mut observations = self.observations();
        let (obs, _) = observations.tenant_obs(tenant);
        match safe_id(Some(route)) {
            Some(id)
                if obs.routes.contains_key(id) || obs.routes.len() < MAX_TENANT_ROUTE_LABELS =>
            {
                obs.routes.entry(id.to_owned()).or_default()[class] += 1;
            }
            _ => obs.route_overflow[class] += 1,
        }
    }

    /// Count one mirror copy outcome globally, and for `tenant` when the primary route has one.
    pub fn record_mirror(&self, tenant: Option<&str>, outcome: MirrorOutcome) {
        self.0.mirror[outcome as usize].fetch_add(1, Relaxed);
        if let Some(tenant) = tenant {
            self.observations().tenant_obs(tenant).0.mirror[outcome as usize] += 1;
        }
    }

    /// Count a retry decision of the retry budget.
    pub fn record_retry_budget(&self, result: RetryBudgetResult) {
        self.0.retry_budget[result as usize].fetch_add(1, Relaxed);
    }

    /// Count one upstream connect failure that is attributable to the endpoint (not a local
    /// resource error such as descriptor exhaustion, which has its own counter).
    pub fn record_upstream_connect_failure(&self, kind: ConnectFailureKind) {
        self.0.connect_failures[kind as usize].fetch_add(1, Relaxed);
    }

    /// Start one distributed rate-limit check (design section 6). `tenant` is the owning tenant
    /// of the binding (`OwnerClass::Tenant`); it also counts
    /// `tenant_distributed_rate_limit_checks_total` under the tenant label cap. `None` for a
    /// platform-owned binding. See [`DistributedCheck`].
    pub fn begin_distributed_check(
        &self,
        kind: DistributedCheckKind,
        tenant: Option<Arc<str>>,
    ) -> DistributedCheck {
        self.0.distributed.in_flight.fetch_add(1, Relaxed);
        DistributedCheck {
            state: Arc::clone(&self.0),
            kind,
            tenant,
            started: Instant::now(),
            finished: false,
        }
    }

    /// Count one finished connection attempt to the rate-limit store.
    pub fn record_distributed_connect(&self, result: DistributedConnectResult) {
        self.0.distributed.connects[result as usize].fetch_add(1, Relaxed);
    }

    /// Current store connections: `idle` in the pool and `busy` with a command.
    pub fn set_distributed_connections(&self, idle: u64, busy: u64) {
        let connections = &self.0.distributed.connections;
        connections[0].store(idle, Relaxed);
        connections[1].store(busy, Relaxed);
    }

    pub fn set_distributed_breaker_state(&self, state: DistributedBreakerState) {
        self.0.distributed.breaker.store(state as u64, Relaxed);
    }

    /// Distributed bindings in the active snapshot (0 when no backend is configured).
    pub fn set_distributed_policies(&self, count: u64) {
        self.0.distributed.policies.store(count, Relaxed);
    }

    pub fn record_tenant_rejected(&self, tenant: &str, reason: TenantRejectReason) {
        self.observations().tenant_obs(tenant).0.rejected[reason as usize] += 1;
    }

    /// Gauge of requests currently admitted for the tenant. Ignored for the overflow series.
    pub fn set_tenant_in_flight(&self, tenant: &str, value: u64) {
        let mut observations = self.observations();
        let (obs, overflow) = observations.tenant_obs(tenant);
        if !overflow {
            obs.in_flight = value;
        }
    }

    /// Usage and limit gauges for one budgeted resource. Also registers the tenant label.
    /// Ignored for the overflow series (a shared gauge of several tenants would mislead).
    pub fn set_tenant_budget(
        &self,
        tenant: &str,
        resource: TenantResource,
        usage: u64,
        limit: u64,
    ) {
        let mut observations = self.observations();
        let (obs, overflow) = observations.tenant_obs(tenant);
        if !overflow {
            obs.budgets[resource as usize] = Some((usage, limit));
        }
    }

    /// Objects excluded from the tenant's composed configuration. `kind` outside the fixed set
    /// is counted as `other`.
    pub fn set_tenant_excluded(&self, tenant: &str, kind: &str, count: u64) {
        let index = EXCLUDED_KINDS
            .iter()
            .position(|known| *known == kind)
            .unwrap_or(EXCLUDED_KINDS.len() - 1);
        let mut observations = self.observations();
        let (obs, overflow) = observations.tenant_obs(tenant);
        if !overflow {
            obs.excluded[index] = count;
        }
    }

    /// Drop the series of every tenant not in `keep` (offboarded tenants), so the tenant
    /// section only describes the current configuration.
    pub fn retain_tenants(&self, keep: &[String]) {
        let mut observations = self.observations();
        observations
            .tenants
            .retain(|tenant, _| keep.iter().any(|k| k == tenant));
        if keep.is_empty() {
            observations.tenant_overflow = TenantObs::default();
        }
    }

    /// Prometheus text restricted to series labelled `tenant="<tenant>"`. Nothing about any
    /// other tenant, and nothing at all for an unknown tenant or the overflow label.
    pub fn render_prometheus_for_tenant(&self, tenant: &str) -> String {
        let observations = self.observations();
        let Some(obs) = observations.tenants.get(tenant) else {
            return String::new();
        };
        let mut output = String::new();
        let distributed = self.0.distributed.active();
        write_tenant_series(&mut output, tenant, obs, true, distributed);
        output
    }

    pub fn record_span_exported(&self, count: u64) {
        self.0.spans_exported.fetch_add(count, Relaxed);
    }

    pub fn record_span_dropped(&self, reason: SpanDropReason, count: u64) {
        self.0.spans_dropped[reason as usize].fetch_add(count, Relaxed);
    }

    pub(crate) fn record_dropped_access_log(&self) {
        self.0.dropped_logs.fetch_add(1, Relaxed);
    }

    /// Return Prometheus text format version 0.0.4.
    pub fn render_prometheus(&self) -> String {
        // Copy the fixed-size observations and bounded routes before formatting.
        let observations = self.observations().clone();
        let distributed = self.0.distributed.active();
        let mut output = String::new();
        metadata(
            &mut output,
            "requests_total",
            "counter",
            "Completed gateway requests.",
        );
        for (route, counts) in &observations.routes {
            counts.write(&mut output, route);
        }
        observations.unmatched.write(&mut output, "<unmatched>");
        observations.overflow.write(&mut output, "<overflow>");
        let tenants = observations
            .tenants
            .iter()
            .map(|(tenant, obs)| (tenant.as_str(), obs))
            .chain(
                (observations.tenant_overflow.has_data())
                    .then_some((TENANT_OVERFLOW, &observations.tenant_overflow)),
            )
            .collect::<Vec<_>>();
        for (tenant, obs) in &tenants {
            obs.counts.write(&mut output, &format!("tenant:{tenant}"));
        }
        observations.request_duration.write(
            &mut output,
            "request_duration_seconds",
            "Gateway request duration in seconds.",
        );
        observations.upstream_connect_duration.write(
            &mut output,
            "upstream_connect_duration_seconds",
            "Time to connect to an upstream in seconds.",
        );
        scalar(
            &mut output,
            "active_requests",
            "gauge",
            "Requests currently active.",
            &self.0.active,
        );
        scalar(
            &mut output,
            "healthy_endpoints",
            "gauge",
            "Healthy upstream endpoints.",
            &self.0.healthy_endpoints,
        );
        scalar(
            &mut output,
            "config_revision",
            "gauge",
            "Applied configuration revision.",
            &self.0.revision,
        );
        scalar(
            &mut output,
            "access_log_dropped_total",
            "counter",
            "Access logs dropped due to queue or write failure.",
            &self.0.dropped_logs,
        );
        metadata(
            &mut output,
            "reload_total",
            "counter",
            "Configuration reload attempts.",
        );
        writeln!(
            output,
            "reload_total{{result=\"success\"}} {}",
            self.0.reload_success.load(Relaxed)
        )
        .unwrap();
        writeln!(
            output,
            "reload_total{{result=\"failure\"}} {}",
            self.0.reload_failure.load(Relaxed)
        )
        .unwrap();
        scalar(
            &mut output,
            "tls_certificate_reloads_total",
            "counter",
            "Applied changes to a listener's certificate set.",
            &self.0.tls_reloads,
        );
        metadata(
            &mut output,
            "tls_certificate_expiry_timestamp_seconds",
            "gauge",
            "Earliest certificate notAfter per HTTPS listener, Unix seconds.",
        );
        for (listener, not_after) in &self.observations().cert_expiry {
            writeln!(
                output,
                "tls_certificate_expiry_timestamp_seconds{{listener=\"{listener}\"}} {not_after}"
            )
            .unwrap();
        }
        metadata(
            &mut output,
            "policy_reject_total",
            "counter",
            "Requests rejected by policy.",
        );
        for ((_, label), count) in POLICY_REASONS.iter().zip(&self.0.policy_rejects) {
            let count = count.load(Relaxed);
            if count != 0 {
                writeln!(output, "policy_reject_total{{reason=\"{label}\"}} {count}").unwrap();
            }
        }
        metadata(
            &mut output,
            "rate_limited_total",
            "counter",
            "Requests rejected by rate limiting.",
        );
        for (route, count) in &observations.rate_limited {
            writeln!(output, "rate_limited_total{{route=\"{route}\"}} {count}").unwrap();
        }
        if observations.rate_limited_overflow != 0 {
            writeln!(
                output,
                "rate_limited_total{{route=\"<overflow>\"}} {}",
                observations.rate_limited_overflow
            )
            .unwrap();
        }
        metadata(
            &mut output,
            "circuit_breaker_state",
            "gauge",
            "Circuit breaker state per upstream: 0 closed, 1 half-open, 2 open.",
        );
        for (upstream, state) in &observations.breakers {
            writeln!(
                output,
                "circuit_breaker_state{{upstream=\"{upstream}\"}} {state}"
            )
            .unwrap();
        }
        if observations.breaker_overflow != 0 {
            writeln!(
                output,
                "circuit_breaker_state{{upstream=\"<overflow>\"}} {}",
                observations.breaker_overflow
            )
            .unwrap();
        }
        for (tenant, obs) in &tenants {
            write_tenant_series(&mut output, tenant, obs, false, distributed);
        }
        let mirror: [u64; 13] = std::array::from_fn(|i| self.0.mirror[i].load(Relaxed));
        write_mirror_series(&mut output, "mirror", "", &mirror);
        metadata(
            &mut output,
            "retry_budget_total",
            "counter",
            "Retries decided by the retry budget.",
        );
        for (label, count) in RETRY_RESULTS.iter().zip(&self.0.retry_budget) {
            writeln!(
                output,
                "retry_budget_total{{result=\"{label}\"}} {}",
                count.load(Relaxed)
            )
            .unwrap();
        }
        metadata(
            &mut output,
            "upstream_connect_failures_total",
            "counter",
            "Upstream connects that failed against an endpoint, by kind (excludes local resource errors).",
        );
        for (label, count) in CONNECT_FAILURE_KINDS.iter().zip(&self.0.connect_failures) {
            writeln!(
                output,
                "upstream_connect_failures_total{{kind=\"{label}\"}} {}",
                count.load(Relaxed)
            )
            .unwrap();
        }
        if distributed {
            write_distributed_series(
                &mut output,
                &self.0.distributed,
                &observations.distributed_duration,
            );
        }
        scalar(
            &mut output,
            "otel_spans_exported_total",
            "counter",
            "Spans accepted by the OTLP collector.",
            &self.0.spans_exported,
        );
        metadata(
            &mut output,
            "otel_spans_dropped_total",
            "counter",
            "Spans dropped before export.",
        );
        for (label, count) in SPAN_DROP_REASONS.iter().zip(&self.0.spans_dropped) {
            writeln!(
                output,
                "otel_spans_dropped_total{{reason=\"{label}\"}} {}",
                count.load(Relaxed)
            )
            .unwrap();
        }
        output
    }

    fn observations(&self) -> MutexGuard<'_, Observations> {
        self.0
            .observations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl TenantObs {
    fn has_data(&self) -> bool {
        self.requests
            .iter()
            .chain(&self.rejected)
            .chain(&self.mirror)
            .chain(&self.distributed)
            .any(|v| *v != 0)
            || self.counts.0.iter().flatten().any(|v| *v != 0)
    }
}

/// Tenant-labelled series. `detail` adds per-route sub-labels (tenant's own view only);
/// `distributed` adds `tenant_distributed_rate_limit_checks_total` (FR-19 in use).
fn write_tenant_series(
    output: &mut String,
    tenant: &str,
    obs: &TenantObs,
    detail: bool,
    distributed: bool,
) {
    metadata(
        output,
        "tenant_requests_total",
        "counter",
        "Completed requests of a tenant's routes by status class.",
    );
    for (status, count) in STATUS_CLASSES.iter().zip(obs.requests) {
        if count != 0 {
            writeln!(
                output,
                "tenant_requests_total{{tenant=\"{tenant}\",status_class=\"{status}\"}} {count}"
            )
            .unwrap();
        }
    }
    metadata(
        output,
        "tenant_in_flight",
        "gauge",
        "Requests currently admitted for a tenant.",
    );
    writeln!(
        output,
        "tenant_in_flight{{tenant=\"{tenant}\"}} {}",
        obs.in_flight
    )
    .unwrap();
    metadata(
        output,
        "tenant_rejected_total",
        "counter",
        "Requests rejected by a tenant budget.",
    );
    for (reason, count) in TENANT_REASONS.iter().zip(obs.rejected) {
        writeln!(
            output,
            "tenant_rejected_total{{tenant=\"{tenant}\",reason=\"{reason}\"}} {count}"
        )
        .unwrap();
    }
    write_mirror_series(
        output,
        "tenant_mirror",
        &format!("tenant=\"{tenant}\","),
        &obs.mirror,
    );
    metadata(
        output,
        "tenant_budget_limit",
        "gauge",
        "Configured tenant budget per resource.",
    );
    for (resource, budget) in TENANT_RESOURCES.iter().zip(&obs.budgets) {
        if let Some((_, limit)) = budget {
            writeln!(
                output,
                "tenant_budget_limit{{tenant=\"{tenant}\",resource=\"{resource}\"}} {limit}"
            )
            .unwrap();
        }
    }
    metadata(
        output,
        "tenant_budget_usage",
        "gauge",
        "Tenant usage of a budgeted resource.",
    );
    for (resource, budget) in TENANT_RESOURCES.iter().zip(&obs.budgets) {
        if let Some((usage, _)) = budget {
            writeln!(
                output,
                "tenant_budget_usage{{tenant=\"{tenant}\",resource=\"{resource}\"}} {usage}"
            )
            .unwrap();
        }
    }
    metadata(
        output,
        "tenant_excluded_objects",
        "gauge",
        "Objects excluded from a tenant's composed configuration.",
    );
    for (kind, count) in EXCLUDED_KINDS.iter().zip(obs.excluded) {
        if count != 0 {
            writeln!(
                output,
                "tenant_excluded_objects{{tenant=\"{tenant}\",kind=\"{kind}\"}} {count}"
            )
            .unwrap();
        }
    }
    if distributed {
        metadata(
            output,
            "tenant_distributed_rate_limit_checks_total",
            "counter",
            "Distributed rate-limit checks of a tenant-owned budget, by outcome.",
        );
        for (outcome, count) in DistributedOutcome::ALL.iter().zip(obs.distributed) {
            writeln!(
                output,
                "tenant_distributed_rate_limit_checks_total{{tenant=\"{tenant}\",outcome=\"{}\"}} {count}",
                outcome.as_str()
            )
            .unwrap();
        }
    }
    if detail {
        metadata(
            output,
            "tenant_route_requests_total",
            "counter",
            "Completed requests per tenant route (at most 32 routes, then _overflow).",
        );
        for (route, classes) in &obs.routes {
            for (status, count) in STATUS_CLASSES.iter().zip(classes) {
                if *count != 0 {
                    writeln!(
                        output,
                        "tenant_route_requests_total{{tenant=\"{tenant}\",route=\"{route}\",status_class=\"{status}\"}} {count}"
                    )
                    .unwrap();
                }
            }
        }
        for (status, count) in STATUS_CLASSES.iter().zip(obs.route_overflow) {
            if count != 0 {
                writeln!(
                    output,
                    "tenant_route_requests_total{{tenant=\"{tenant}\",route=\"_overflow\",status_class=\"{status}\"}} {count}"
                )
                .unwrap();
            }
        }
    }
}

/// The process-wide distributed rate-limit families. Every series is always present, so the
/// series count is fixed whatever the traffic or configuration.
fn write_distributed_series(output: &mut String, state: &DistributedState, duration: &Histogram) {
    metadata(
        output,
        "distributed_rate_limit_checks_total",
        "counter",
        "Distributed rate-limit checks by budget kind, outcome and failure reason.",
    );
    for (kind, counts) in DistributedCheckKind::ALL.iter().zip(&state.checks) {
        for (decision, count) in DistributedDecision::all().zip(counts) {
            writeln!(
                output,
                "distributed_rate_limit_checks_total{{kind=\"{}\",outcome=\"{}\",reason=\"{}\"}} {}",
                kind.as_str(),
                decision.outcome().as_str(),
                decision.reason().as_str(),
                count.load(Relaxed)
            )
            .unwrap();
        }
    }
    scalar(
        output,
        "distributed_rate_limit_stale_generation_total",
        "counter",
        "Distributed rate-limit decisions made under newer stored parameters.",
        &state.stale,
    );
    duration.write(
        output,
        "distributed_rate_limit_check_duration_seconds",
        "Distributed rate-limit check duration (queue wait and round trip) in seconds.",
    );
    scalar(
        output,
        "distributed_rate_limit_in_flight",
        "gauge",
        "Distributed rate-limit checks waiting or running.",
        &state.in_flight,
    );
    metadata(
        output,
        "distributed_rate_limit_connections",
        "gauge",
        "Connections to the rate-limit store by state.",
    );
    for (label, count) in ["idle", "busy"].iter().zip(&state.connections) {
        writeln!(
            output,
            "distributed_rate_limit_connections{{state=\"{label}\"}} {}",
            count.load(Relaxed)
        )
        .unwrap();
    }
    metadata(
        output,
        "distributed_rate_limit_connects_total",
        "counter",
        "Connection attempts to the rate-limit store by result.",
    );
    for (result, count) in DistributedConnectResult::ALL.iter().zip(&state.connects) {
        writeln!(
            output,
            "distributed_rate_limit_connects_total{{result=\"{}\"}} {}",
            result.as_str(),
            count.load(Relaxed)
        )
        .unwrap();
    }
    scalar(
        output,
        "distributed_rate_limit_breaker_state",
        "gauge",
        "Rate-limit store breaker: 0 closed, 1 open, 2 half-open.",
        &state.breaker,
    );
    scalar(
        output,
        "distributed_rate_limit_policies",
        "gauge",
        "Distributed rate-limit bindings in the active configuration.",
        &state.policies,
    );
}

fn metadata(output: &mut String, name: &str, kind: &str, help: &str) {
    writeln!(output, "# HELP {name} {help}\n# TYPE {name} {kind}").unwrap();
}

fn scalar(output: &mut String, name: &str, kind: &str, help: &str, value: &AtomicU64) {
    metadata(output, name, kind, help);
    writeln!(output, "{name} {}", value.load(Relaxed)).unwrap();
}

#[cfg(test)]
mod tests {
    #[test]
    fn f037_upstream_connect_failures_are_counted_by_bounded_kind() {
        let metrics = Metrics::new(1);
        let before = metrics.render_prometheus();
        assert!(before.contains("upstream_connect_failures_total{kind=\"refused\"} 0"));
        metrics.record_upstream_connect_failure(ConnectFailureKind::Refused);
        metrics.record_upstream_connect_failure(ConnectFailureKind::Refused);
        metrics.record_upstream_connect_failure(ConnectFailureKind::Timeout);
        let out = metrics.render_prometheus();
        assert!(out.contains("upstream_connect_failures_total{kind=\"refused\"} 2"));
        assert!(out.contains("upstream_connect_failures_total{kind=\"timeout\"} 1"));
        assert!(out.contains("upstream_connect_failures_total{kind=\"unreachable\"} 0"));
        assert!(out.contains("upstream_connect_failures_total{kind=\"other\"} 0"));
        assert_eq!(
            out.matches("upstream_connect_failures_total{").count(),
            4,
            "fixed label set, no endpoint or route labels"
        );
    }

    use super::*;

    #[test]
    fn exposition_contains_buckets_counters_and_gauges() {
        let metrics = Metrics::new(1);
        let request = metrics.begin_request();
        metrics.record_request(Some("orders"), "GET", Some(200), Duration::from_millis(5));
        metrics.record_request(None, "POST", Some(404), Duration::from_millis(20));
        metrics.record_upstream_connect(Duration::from_millis(2));
        metrics.set_revision(7);
        metrics.set_revision(6);
        metrics.set_healthy_endpoints(3);
        metrics.record_reload(true);
        metrics.record_reload(false);
        metrics.record_tls_reload();
        metrics.set_certificate_expiry("public", 1_900_000_000);
        metrics.set_certificate_expiry("public", 1_900_000_001);
        let output = metrics.render_prometheus();
        for line in [
            "requests_total{route=\"orders\",method_class=\"read\",status_class=\"2xx\"} 1",
            "requests_total{route=\"<unmatched>\",method_class=\"write\",status_class=\"4xx\"} 1",
            "request_duration_seconds_bucket{le=\"0.001\"} 0",
            "request_duration_seconds_bucket{le=\"0.005\"} 1",
            "request_duration_seconds_bucket{le=\"0.025\"} 2",
            "request_duration_seconds_bucket{le=\"+Inf\"} 2",
            "request_duration_seconds_count 2",
            "request_duration_seconds_sum 0.025000000",
            "upstream_connect_duration_seconds_count 1",
            "active_requests 1",
            "healthy_endpoints 3",
            "config_revision 7",
            "reload_total{result=\"success\"} 1",
            "reload_total{result=\"failure\"} 1",
            "tls_certificate_reloads_total 1",
            "tls_certificate_expiry_timestamp_seconds{listener=\"public\"} 1900000001",
        ] {
            assert!(
                output.lines().any(|sample| sample == line),
                "missing {line}"
            );
        }
        drop(request);
        assert!(metrics.render_prometheus().contains("active_requests 0\n"));
    }

    #[test]
    fn v02_metrics_are_bounded_and_rendered() {
        let metrics = Metrics::new(1);
        metrics.record_policy_reject(PolicyRejectReason::Expired);
        metrics.record_policy_reject(PolicyRejectReason::from_label("attacker-chosen"));
        metrics.record_rate_limited(Some("orders"));
        metrics.record_rate_limited(Some("orders"));
        metrics.record_rate_limited(Some("bad?label"));
        metrics.set_circuit_breaker_state("api", BreakerState::Open);
        metrics.set_circuit_breaker_state("api", BreakerState::HalfOpen);
        for index in 0..MAX_UPSTREAM_LABELS + 5 {
            metrics.set_circuit_breaker_state(&format!("u{index}"), BreakerState::Open);
        }
        let output = metrics.render_prometheus();
        for line in [
            "policy_reject_total{reason=\"expired\"} 1",
            "policy_reject_total{reason=\"other\"} 1",
            "rate_limited_total{route=\"orders\"} 2",
            "rate_limited_total{route=\"<overflow>\"} 1",
            "circuit_breaker_state{upstream=\"api\"} 1",
            "circuit_breaker_state{upstream=\"<overflow>\"} 2",
        ] {
            assert!(output.lines().any(|l| l == line), "missing {line}");
        }
        assert_eq!(
            output.matches("circuit_breaker_state{upstream=\"").count(),
            MAX_UPSTREAM_LABELS + 1
        );
        assert!(!output.contains("attacker"));
        assert!(!output.contains("bad?label"));
    }

    #[test]
    fn distinct_and_invalid_labels_cannot_grow_the_route_limit() {
        let metrics = Metrics::new(1);
        for route in 0..MAX_ROUTE_LABELS + 6 {
            metrics.record_request(
                Some(&format!("route-{route}")),
                "GET",
                Some(200),
                Duration::ZERO,
            );
        }
        metrics.record_request(Some("route-0"), "GET", Some(200), Duration::ZERO);
        metrics.record_request(
            Some("private?token=secret"),
            "CLIENT-METHOD",
            None,
            Duration::ZERO,
        );
        metrics.record_request(
            Some(&"x".repeat(129)),
            "CLIENT-METHOD",
            None,
            Duration::ZERO,
        );
        let output = metrics.render_prometheus();
        assert_eq!(
            output.matches("requests_total{route=\"route-").count(),
            MAX_ROUTE_LABELS
        );
        assert!(output.contains(
            "requests_total{route=\"route-0\",method_class=\"read\",status_class=\"2xx\"} 2"
        ));
        assert!(output.contains(
            "requests_total{route=\"<overflow>\",method_class=\"read\",status_class=\"2xx\"} 6"
        ));
        assert!(output.contains(
            "requests_total{route=\"<overflow>\",method_class=\"other\",status_class=\"none\"} 2"
        ));
        assert!(!output.contains("token"));
        assert!(!output.contains("CLIENT-METHOD"));
    }

    // F-029: tenant labels are capped, extra tenants share `_overflow`, and tenant routes use
    // the single global route label `tenant:<id>` (they never consume the 128 route labels).
    #[test]
    fn f029_tenant_label_cap_overflow_and_route_label() {
        let metrics = Metrics::new(1);
        metrics.set_tenant_label_cap(3);
        for tenant in ["a", "b", "c", "d", "e"] {
            metrics.record_tenant_request(tenant, 2);
            metrics.record_tenant_rejected(tenant, TenantRejectReason::Rate);
            metrics.record_request_for(
                Some(tenant),
                Some("a/orders"),
                "GET",
                Some(200),
                Duration::ZERO,
            );
        }
        metrics.record_tenant_request("bad label?", 5);
        let output = metrics.render_prometheus();
        for tenant in ["a", "b", "c", "_overflow"] {
            assert!(
                output.contains(&format!(
                    "tenant_requests_total{{tenant=\"{tenant}\",status_class=\"2xx\"}}"
                )),
                "missing {tenant}"
            );
        }
        // d, e and the unsafe label all share the overflow series.
        assert!(
            output.contains("tenant_requests_total{tenant=\"_overflow\",status_class=\"2xx\"} 2")
        );
        assert!(
            output.contains("tenant_requests_total{tenant=\"_overflow\",status_class=\"5xx\"} 1")
        );
        assert!(!output.contains("tenant=\"d\""));
        assert!(!output.contains("bad label"));
        assert!(output.contains(
            "requests_total{route=\"tenant:a\",method_class=\"read\",status_class=\"2xx\"} 1"
        ));
        assert!(output.contains("requests_total{route=\"tenant:_overflow\",method_class=\"read\",status_class=\"2xx\"} 2"));
        // the tenant route id never appears as a global route label
        assert!(!output.contains("route=\"a/orders\""));
        assert_eq!(
            output.matches("tenant_rejected_total{tenant=\"a\"").count(),
            5
        );

        // 300 tenants never create more than the hard maximum of labels.
        let many = Metrics::new(1);
        many.set_tenant_label_cap(10_000);
        for index in 0..300 {
            many.record_tenant_request(&format!("t{index}"), 2);
        }
        let rendered = many.render_prometheus();
        assert_eq!(
            rendered.matches("tenant_requests_total{tenant=\"t").count(),
            MAX_TENANT_LABELS
        );
        assert!(rendered.contains("tenant=\"_overflow\""));
        // route labels of the platform are untouched by tenant traffic
        assert!(!rendered.contains("<overflow>"));
    }

    // F-029: a tenant's view contains only its own series, never another tenant's data.
    #[test]
    fn f029_metrics_tenant_view_leaks_nothing_of_other_tenants() {
        let metrics = Metrics::new(1);
        metrics.set_tenant_budget("acme", TenantResource::Routes, 3, 50);
        metrics.set_tenant_budget("globex", TenantResource::Routes, 9, 90);
        metrics.set_tenant_in_flight("globex", 7);
        metrics.set_tenant_excluded("globex", "route", 2);
        metrics.record_tenant_request("acme", 2);
        metrics.record_tenant_request("globex", 4);
        metrics.record_tenant_route_request("acme", "orders", 2);
        metrics.record_tenant_route_request("globex", "secret-route", 4);
        metrics.record_tenant_rejected("globex", TenantRejectReason::InFlight);
        let acme = metrics.render_prometheus_for_tenant("acme");
        assert!(acme.contains("tenant_budget_limit{tenant=\"acme\",resource=\"routes\"} 50"));
        assert!(acme.contains("tenant_budget_usage{tenant=\"acme\",resource=\"routes\"} 3"));
        assert!(acme.contains(
            "tenant_route_requests_total{tenant=\"acme\",route=\"orders\",status_class=\"2xx\"} 1"
        ));
        for forbidden in [
            "globex",
            "secret-route",
            "90",
            "tenant_in_flight{tenant=\"globex\"}",
        ] {
            assert!(!acme.contains(forbidden), "leaked {forbidden}");
        }
        for line in acme.lines().filter(|l| !l.starts_with('#')) {
            assert!(line.contains("tenant=\"acme\""), "foreign series {line}");
        }
        // unknown tenants and the overflow label render nothing at all
        assert!(metrics.render_prometheus_for_tenant("nobody").is_empty());
        assert!(metrics.render_prometheus_for_tenant("_overflow").is_empty());
        assert!(metrics.render_prometheus_for_tenant("").is_empty());
        // the global view stays free of per-route tenant detail
        assert!(
            !metrics
                .render_prometheus()
                .contains("tenant_route_requests_total{")
        );
    }

    // F-029: per-tenant route sub-labels are capped at 32 in the tenant view.
    #[test]
    fn f029_metrics_tenant_route_labels_are_capped() {
        let metrics = Metrics::new(1);
        for index in 0..MAX_TENANT_ROUTE_LABELS + 10 {
            metrics.record_tenant_route_request("acme", &format!("r{index}"), 2);
        }
        metrics.record_tenant_route_request("acme", "r0", 2);
        metrics.record_tenant_route_request("acme", "bad?route", 2);
        let view = metrics.render_prometheus_for_tenant("acme");
        assert_eq!(
            view.matches("tenant_route_requests_total{tenant=\"acme\",route=\"r")
                .count(),
            MAX_TENANT_ROUTE_LABELS
        );
        assert!(view.contains("route=\"_overflow\",status_class=\"2xx\"} 11"));
        assert!(view.contains("route=\"r0\",status_class=\"2xx\"} 2"));
        assert!(!view.contains("bad?route"));
    }

    // F-029: excluded kinds and budgets are bounded; offboarded tenants disappear.
    #[test]
    fn f029_metrics_excluded_kinds_are_bounded_and_retain_drops_tenants() {
        let metrics = Metrics::new(1);
        metrics.set_tenant_excluded("acme", "route", 2);
        metrics.set_tenant_excluded("acme", "attacker-kind", 4);
        metrics.set_tenant_budget("acme", TenantResource::JwksUrls, 0, 0);
        metrics.set_tenant_budget("gone", TenantResource::Routes, 1, 2);
        let output = metrics.render_prometheus();
        assert!(output.contains("tenant_excluded_objects{tenant=\"acme\",kind=\"route\"} 2"));
        assert!(output.contains("tenant_excluded_objects{tenant=\"acme\",kind=\"other\"} 4"));
        assert!(!output.contains("attacker"));
        metrics.retain_tenants(&["acme".to_owned()]);
        let after = metrics.render_prometheus();
        assert!(after.contains("tenant=\"acme\""));
        assert!(!after.contains("tenant=\"gone\""));
        metrics.retain_tenants(&[]);
        assert!(!metrics.render_prometheus().contains("tenant=\""));
    }

    // Single-tenant exposition is unchanged apart from the (empty) tenant metric headers.
    #[test]
    fn fr17_metrics_without_tenants_have_no_tenant_series() {
        let metrics = Metrics::new(1);
        metrics.record_request(Some("orders"), "GET", Some(200), Duration::ZERO);
        let output = metrics.render_prometheus();
        assert!(
            !output
                .lines()
                .any(|l| !l.starts_with('#') && l.contains("tenant"))
        );
    }

    // --- FR-19 distributed rate limiting (RL-04) ---

    /// Every way a check can end through the API, and the matching decision.
    fn fr19_results() -> Vec<DistributedCheckResult> {
        let mut results = vec![
            DistributedCheckResult::Allowed { stale: false },
            DistributedCheckResult::Allowed { stale: true },
            DistributedCheckResult::Denied { stale: false },
            DistributedCheckResult::Denied { stale: true },
            DistributedCheckResult::Deadline,
        ];
        for failure in DistributedFailure::ALL {
            results.push(DistributedCheckResult::FailedOpen(failure));
            results.push(DistributedCheckResult::FailedClosed(failure));
        }
        results
    }

    /// Samples (not comments) of the families named `prefix...`.
    fn fr19_samples<'a>(output: &'a str, prefix: &str) -> Vec<&'a str> {
        output
            .lines()
            .filter(|line| !line.starts_with('#') && line.starts_with(prefix))
            .collect()
    }

    /// `(name, value)` of every label of a sample line.
    fn fr19_labels(line: &str) -> Vec<(&str, &str)> {
        let Some((_, rest)) = line.split_once('{') else {
            return Vec::new();
        };
        let (labels, _) = rest.split_once('}').unwrap();
        labels
            .split(',')
            .map(|pair| {
                let (name, value) = pair.split_once('=').unwrap();
                (name, value.trim_matches('"'))
            })
            .collect()
    }

    fn fr19_value(output: &str, series: &str) -> u64 {
        output
            .lines()
            .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("missing {series}"))
            .parse()
            .unwrap()
    }

    fn fr19_checks(output: &str) -> u64 {
        fr19_samples(output, "distributed_rate_limit_checks_total{")
            .iter()
            .map(|line| line.rsplit_once(' ').unwrap().1.parse::<u64>().unwrap())
            .sum()
    }

    // The closed label sets are exactly those of design section 6, and every failure maps onto
    // the reason of the same name (the `CheckError::reason()` strings of RL-01).
    #[test]
    fn fr19_label_sets_match_the_design() {
        let names = |iter: &mut dyn Iterator<Item = &'static str>| iter.collect::<Vec<_>>();
        assert_eq!(
            names(&mut DistributedCheckKind::ALL.iter().map(|k| k.as_str())),
            ["route", "tenant"]
        );
        assert_eq!(
            names(&mut DistributedOutcome::ALL.iter().map(|o| o.as_str())),
            [
                "allowed",
                "denied",
                "failed_open",
                "failed_closed",
                "deadline",
                "cancelled"
            ]
        );
        assert_eq!(
            names(&mut DistributedReason::ALL.iter().map(|r| r.as_str())),
            [
                "none",
                "timeout",
                "busy",
                "connect",
                "tls",
                "auth",
                "reply",
                "io",
                "breaker_open",
                "conflict",
                "malformed",
                "deadline"
            ]
        );
        assert_eq!(
            names(&mut DistributedConnectResult::ALL.iter().map(|r| r.as_str())),
            ["ok", "connect", "tls", "auth"]
        );
        // `CheckError::reason()` values (ferrum-policy, RL-01), in declaration order.
        let check_error_reasons = [
            "timeout",
            "busy",
            "connect",
            "tls",
            "auth",
            "reply",
            "io",
            "breaker_open",
            "conflict",
            "malformed",
        ];
        for (failure, reason) in DistributedFailure::ALL.iter().zip(check_error_reasons) {
            assert_eq!(failure.reason().as_str(), reason);
            assert_eq!(
                DistributedDecision::FailedOpen(*failure).reason(),
                failure.reason()
            );
        }
        // Each decision is one distinct (outcome, reason) pair; indices are dense and ordered.
        let decisions: Vec<_> = DistributedDecision::all().collect();
        assert_eq!(decisions.len(), DISTRIBUTED_DECISIONS);
        for (index, decision) in decisions.iter().enumerate() {
            assert_eq!(decision.index(), index);
        }
        let pairs: std::collections::BTreeSet<_> = decisions
            .iter()
            .map(|d| (d.outcome().as_str(), d.reason().as_str()))
            .collect();
        assert_eq!(pairs.len(), DISTRIBUTED_DECISIONS);
        assert_eq!(
            DistributedDecision::Deadline.reason(),
            DistributedReason::Deadline
        );
        assert_eq!(
            DistributedDecision::Cancelled.reason(),
            DistributedReason::None
        );
        assert_eq!(
            DistributedDecision::Denied.reason(),
            DistributedReason::None
        );
    }

    // A gateway without FR-19 keeps its exposition: no family appears before a binding is
    // active or anything is observed.
    #[test]
    fn fr19_families_are_absent_until_distributed_rate_limiting_is_used() {
        let metrics = Metrics::new(1);
        metrics.record_tenant_request("acme", 2);
        let output = metrics.render_prometheus();
        assert!(!output.contains("distributed_rate_limit"));
        assert!(
            !metrics
                .render_prometheus_for_tenant("acme")
                .contains("distributed")
        );
        metrics.set_distributed_policies(0);
        metrics.set_distributed_connections(0, 0);
        metrics.set_distributed_breaker_state(DistributedBreakerState::Closed);
        assert!(
            !metrics
                .render_prometheus()
                .contains("distributed_rate_limit")
        );
        metrics.set_distributed_policies(2);
        let output = metrics.render_prometheus();
        assert!(output.contains("\ndistributed_rate_limit_policies 2\n"));
        assert!(output.contains(
            "tenant_distributed_rate_limit_checks_total{tenant=\"acme\",outcome=\"allowed\"} 0"
        ));
    }

    // Exit: fixed series counts under changing user inputs. Neither traffic, tenant names
    // (including unsafe ones and raw keys), nor results change the number of global series;
    // the tenant family stays within the tenant label cap plus `_overflow`.
    #[test]
    fn fr19_series_counts_are_fixed_under_changing_inputs() {
        let metrics = Metrics::new(1);
        metrics.set_tenant_label_cap(3);
        metrics.set_distributed_policies(1);
        let before = metrics.render_prometheus();
        let global = fr19_samples(&before, "distributed_rate_limit_");
        // 2 kinds x 24 (outcome, reason) pairs + stale + 15 histogram lines + in_flight
        // + 2 connection states + 4 connect results + breaker + policies.
        assert_eq!(global.len(), 2 * 24 + 1 + 15 + 1 + 2 + 4 + 1 + 1);

        let hostile = [
            "ferrum:rl:v1:prod:standalone:acme:route:orders",
            "NOAUTH Authentication required.",
            "a\"b",
            "x\ny",
            "",
        ];
        for round in 0..200 {
            let tenant: Arc<str> = match round % 3 {
                0 => Arc::from(format!("tenant-{round}")),
                1 => Arc::from(hostile[round % hostile.len()]),
                _ => Arc::from("acme"),
            };
            for kind in DistributedCheckKind::ALL {
                for result in fr19_results() {
                    metrics
                        .begin_distributed_check(kind, Some(Arc::clone(&tenant)))
                        .finish(result);
                }
                drop(metrics.begin_distributed_check(kind, None));
            }
            for result in DistributedConnectResult::ALL {
                metrics.record_distributed_connect(result);
            }
            metrics.set_distributed_connections(round as u64, 2 * round as u64);
            metrics.set_distributed_policies(round as u64 + 1);
            metrics.set_distributed_breaker_state(DistributedBreakerState::HalfOpen);
        }
        let after = metrics.render_prometheus();
        let global_after = fr19_samples(&after, "distributed_rate_limit_");
        assert_eq!(global_after.len(), global.len());
        // Same series (label sets) before and after; only values changed.
        let series = |lines: &[&str]| {
            lines
                .iter()
                .map(|line| line.rsplit_once(' ').unwrap().0.to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(series(&global), series(&global_after));
        // Every label value is from a closed set.
        let closed: Vec<&str> = DistributedCheckKind::ALL
            .iter()
            .map(|k| k.as_str())
            .chain(DistributedOutcome::ALL.iter().map(|o| o.as_str()))
            .chain(DistributedReason::ALL.iter().map(|r| r.as_str()))
            .chain(DistributedConnectResult::ALL.iter().map(|r| r.as_str()))
            .chain(["idle", "busy"])
            .chain(BOUNDS.iter().map(|(_, le)| *le))
            .chain(["+Inf"])
            .collect();
        for line in &global_after {
            for (name, value) in fr19_labels(line) {
                assert!(
                    closed.contains(&value),
                    "open label {name}={value} in {line}"
                );
            }
        }
        // Tenant family: cap (3) tenants plus `_overflow`, six outcomes each.
        let tenant_lines = fr19_samples(&after, "tenant_distributed_rate_limit_checks_total{");
        assert_eq!(tenant_lines.len(), (3 + 1) * DistributedOutcome::ALL.len());
        for line in &tenant_lines {
            let labels = fr19_labels(line);
            assert_eq!(labels.len(), 2, "{line}");
            assert!(
                DistributedOutcome::ALL
                    .iter()
                    .any(|o| o.as_str() == labels[1].1)
            );
        }
        for forbidden in ["ferrum:rl", "NOAUTH", "a\"b", "x\ny", "tenant=\"\""] {
            assert!(!after.contains(forbidden), "leaked {forbidden:?}");
        }
        // Raising the cap does not exceed the hard maximum of tenant labels.
        metrics.set_tenant_label_cap(usize::MAX);
        for index in 0..400 {
            metrics
                .begin_distributed_check(
                    DistributedCheckKind::Tenant,
                    Some(Arc::from(format!("t{index}"))),
                )
                .finish(DistributedCheckResult::Allowed { stale: false });
        }
        let many = metrics.render_prometheus();
        assert_eq!(
            fr19_samples(&many, "tenant_distributed_rate_limit_checks_total{").len(),
            (MAX_TENANT_LABELS + 1) * DistributedOutcome::ALL.len()
        );
        assert_eq!(
            fr19_samples(&many, "distributed_rate_limit_").len(),
            global.len()
        );
    }

    // Exit: exactly one terminal observation per check, the duration sample and the stale
    // counter go with it, and `in_flight` is back to zero after every check.
    #[test]
    fn fr19_exactly_one_terminal_observation_per_check() {
        let metrics = Metrics::new(1);
        metrics.set_distributed_policies(1);
        metrics.record_tenant_request("acme", 2);
        let mut expected_stale = 0;
        for (round, result) in fr19_results().into_iter().enumerate() {
            let kind = DistributedCheckKind::ALL[round % 2];
            let before = metrics.render_prometheus();
            let check = metrics.begin_distributed_check(kind, Some(Arc::from("acme")));
            assert_eq!(
                fr19_value(
                    &metrics.render_prometheus(),
                    "distributed_rate_limit_in_flight"
                ),
                1
            );
            let decision = check.finish(result);
            assert_eq!(decision, DistributedDecision::from(result));
            let after = metrics.render_prometheus();
            assert_eq!(fr19_checks(&after), fr19_checks(&before) + 1);
            let series = format!(
                "distributed_rate_limit_checks_total{{kind=\"{}\",outcome=\"{}\",reason=\"{}\"}}",
                kind.as_str(),
                decision.outcome().as_str(),
                decision.reason().as_str()
            );
            assert_eq!(
                fr19_value(&after, &series),
                fr19_value(&before, &series) + 1
            );
            let tenant = format!(
                "tenant_distributed_rate_limit_checks_total{{tenant=\"acme\",outcome=\"{}\"}}",
                decision.outcome().as_str()
            );
            assert_eq!(
                fr19_value(&after, &tenant),
                fr19_value(&before, &tenant) + 1
            );
            assert_eq!(
                fr19_value(
                    &after,
                    "distributed_rate_limit_check_duration_seconds_count"
                ),
                round as u64 + 1
            );
            if matches!(
                result,
                DistributedCheckResult::Allowed { stale: true }
                    | DistributedCheckResult::Denied { stale: true }
            ) {
                expected_stale += 1;
            }
            assert_eq!(
                fr19_value(&after, "distributed_rate_limit_stale_generation_total"),
                expected_stale
            );
            assert_eq!(fr19_value(&after, "distributed_rate_limit_in_flight"), 0);
        }
        // The histogram counts every check once, the same as checks_total.
        let output = metrics.render_prometheus();
        assert_eq!(
            fr19_value(
                &output,
                "distributed_rate_limit_check_duration_seconds_count"
            ),
            fr19_checks(&output)
        );
        assert_eq!(expected_stale, 2);
    }

    // Exit: zero in-flight after cancellation. A request future dropped while awaiting the
    // store (client cancellation) records one `cancelled` observation and releases in_flight.
    #[test]
    fn fr19_dropped_future_records_cancelled_once_and_zero_in_flight() {
        use std::{
            future::{Future, pending},
            pin::pin,
            task::{Context, Waker},
        };
        let metrics = Metrics::new(1);
        let request = {
            let metrics = metrics.clone();
            async move {
                let check = metrics
                    .begin_distributed_check(DistributedCheckKind::Route, Some("acme".into()));
                pending::<()>().await;
                check.finish(DistributedCheckResult::Allowed { stale: false })
            }
        };
        {
            let mut request = pin!(request);
            let mut context = Context::from_waker(Waker::noop());
            assert!(request.as_mut().poll(&mut context).is_pending());
            let waiting = metrics.render_prometheus();
            assert_eq!(fr19_value(&waiting, "distributed_rate_limit_in_flight"), 1);
            assert_eq!(
                fr19_checks(&waiting),
                0,
                "no terminal observation while waiting"
            );
        } // the pinned future is dropped here
        let output = metrics.render_prometheus();
        assert_eq!(fr19_value(&output, "distributed_rate_limit_in_flight"), 0);
        assert_eq!(fr19_checks(&output), 1);
        assert_eq!(
            fr19_value(
                &output,
                "distributed_rate_limit_checks_total{kind=\"route\",outcome=\"cancelled\",reason=\"none\"}"
            ),
            1
        );
        assert_eq!(
            fr19_value(
                &output,
                "tenant_distributed_rate_limit_checks_total{tenant=\"acme\",outcome=\"cancelled\"}"
            ),
            1
        );
        assert_eq!(
            fr19_value(
                &output,
                "distributed_rate_limit_check_duration_seconds_count"
            ),
            1
        );

        // Many concurrent checks, half of them dropped: in_flight returns to zero and every
        // check is counted exactly once.
        let threads: Vec<_> = (0..8)
            .map(|thread| {
                let metrics = metrics.clone();
                std::thread::spawn(move || {
                    for index in 0..500 {
                        let check =
                            metrics.begin_distributed_check(DistributedCheckKind::Tenant, None);
                        if (thread + index) % 2 == 0 {
                            drop(check);
                        } else {
                            check.finish(DistributedCheckResult::Denied { stale: false });
                        }
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let output = metrics.render_prometheus();
        assert_eq!(fr19_value(&output, "distributed_rate_limit_in_flight"), 0);
        assert_eq!(fr19_checks(&output), 1 + 8 * 500);
        assert_eq!(
            fr19_value(
                &output,
                "distributed_rate_limit_checks_total{kind=\"tenant\",outcome=\"cancelled\",reason=\"none\"}"
            ),
            2000
        );
    }

    // Exit: no double counting. Distributed outcomes never touch the FR-13 counters
    // `rate_limited_total{route}` and `policy_reject_total{reason}`, and those never touch
    // the distributed families.
    #[test]
    fn fr19_distributed_checks_do_not_count_fr13_series() {
        let metrics = Metrics::new(1);
        for kind in DistributedCheckKind::ALL {
            for result in fr19_results() {
                metrics
                    .begin_distributed_check(kind, Some("acme".into()))
                    .finish(result);
            }
        }
        let output = metrics.render_prometheus();
        assert!(fr19_samples(&output, "rate_limited_total").is_empty());
        assert!(fr19_samples(&output, "policy_reject_total").is_empty());
        assert!(output.contains("tenant_rejected_total{tenant=\"acme\",reason=\"rate\"} 0"));
        let checks = fr19_checks(&output);
        metrics.record_rate_limited(Some("orders"));
        metrics.record_policy_reject(PolicyRejectReason::Expired);
        metrics.record_tenant_rejected("acme", TenantRejectReason::Rate);
        let output = metrics.render_prometheus();
        assert_eq!(fr19_checks(&output), checks);
        assert!(output.contains("rate_limited_total{route=\"orders\"} 1\n"));
        assert!(output.contains("policy_reject_total{reason=\"expired\"} 1\n"));
    }

    // The check histogram has the same buckets as `request_duration_seconds`.
    #[test]
    fn fr19_duration_histogram_uses_request_duration_buckets() {
        let metrics = Metrics::new(1);
        metrics.record_request(None, "GET", Some(200), Duration::ZERO);
        metrics
            .begin_distributed_check(DistributedCheckKind::Route, None)
            .finish(DistributedCheckResult::Allowed { stale: false });
        let output = metrics.render_prometheus();
        let buckets = |name: &str| {
            fr19_samples(&output, &format!("{name}_bucket{{"))
                .iter()
                .map(|line| fr19_labels(line))
                .collect::<Vec<_>>()
        };
        let request = buckets("request_duration_seconds");
        assert_eq!(request.len(), BOUNDS.len() + 1);
        assert_eq!(
            buckets("distributed_rate_limit_check_duration_seconds"),
            request
        );
        assert!(
            output.contains("# TYPE distributed_rate_limit_check_duration_seconds histogram\n")
        );
        assert!(
            output
                .contains("distributed_rate_limit_check_duration_seconds_bucket{le=\"+Inf\"} 1\n")
        );
    }

    // Gauges and the connect counter render the design's values.
    #[test]
    fn fr19_connection_breaker_and_policy_gauges() {
        let metrics = Metrics::new(1);
        metrics.set_distributed_policies(3);
        metrics.set_distributed_connections(5, 2);
        metrics.record_distributed_connect(DistributedConnectResult::Ok);
        metrics.record_distributed_connect(DistributedConnectResult::Tls);
        metrics.record_distributed_connect(DistributedConnectResult::Tls);
        for (state, value) in [
            (DistributedBreakerState::Closed, 0),
            (DistributedBreakerState::Open, 1),
            (DistributedBreakerState::HalfOpen, 2),
        ] {
            metrics.set_distributed_breaker_state(state);
            assert_eq!(
                fr19_value(
                    &metrics.render_prometheus(),
                    "distributed_rate_limit_breaker_state"
                ),
                value
            );
        }
        let output = metrics.render_prometheus();
        for line in [
            "distributed_rate_limit_policies 3",
            "distributed_rate_limit_connections{state=\"idle\"} 5",
            "distributed_rate_limit_connections{state=\"busy\"} 2",
            "distributed_rate_limit_connects_total{result=\"ok\"} 1",
            "distributed_rate_limit_connects_total{result=\"connect\"} 0",
            "distributed_rate_limit_connects_total{result=\"tls\"} 2",
            "distributed_rate_limit_connects_total{result=\"auth\"} 0",
            "# TYPE distributed_rate_limit_checks_total counter",
            "# TYPE distributed_rate_limit_in_flight gauge",
            "# TYPE distributed_rate_limit_connects_total counter",
            "# TYPE distributed_rate_limit_breaker_state gauge",
        ] {
            assert!(output.lines().any(|l| l == line), "missing {line}");
        }
    }

    // A tenant's view holds only its own distributed series; platform-owned checks and other
    // tenants' checks are invisible to it.
    #[test]
    fn fr19_tenant_view_holds_only_the_tenants_own_checks() {
        let metrics = Metrics::new(1);
        metrics
            .begin_distributed_check(DistributedCheckKind::Tenant, Some("acme".into()))
            .finish(DistributedCheckResult::Denied { stale: false });
        metrics
            .begin_distributed_check(DistributedCheckKind::Route, Some("globex".into()))
            .finish(DistributedCheckResult::FailedClosed(
                DistributedFailure::Busy,
            ));
        metrics
            .begin_distributed_check(DistributedCheckKind::Route, None)
            .finish(DistributedCheckResult::Allowed { stale: false });
        let acme = metrics.render_prometheus_for_tenant("acme");
        assert!(acme.contains(
            "tenant_distributed_rate_limit_checks_total{tenant=\"acme\",outcome=\"denied\"} 1\n"
        ));
        assert!(acme.contains(
            "tenant_distributed_rate_limit_checks_total{tenant=\"acme\",outcome=\"failed_closed\"} 0\n"
        ));
        assert!(!acme.contains("globex"));
        // No global family (and so no reason, kind or backend state) in the tenant view.
        assert!(fr19_samples(&acme, "distributed_rate_limit_").is_empty());
        for line in acme.lines().filter(|l| !l.starts_with('#')) {
            assert!(line.contains("tenant=\"acme\""), "foreign series {line}");
        }
        let global = metrics.render_prometheus();
        assert!(global.contains(
            "tenant_distributed_rate_limit_checks_total{tenant=\"globex\",outcome=\"failed_closed\"} 1\n"
        ));
        assert_eq!(fr19_checks(&global), 3);
    }
}
