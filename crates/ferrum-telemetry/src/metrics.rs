use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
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
        write_tenant_series(&mut output, tenant, obs, true);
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
            write_tenant_series(&mut output, tenant, obs, false);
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
            .any(|v| *v != 0)
            || self.counts.0.iter().flatten().any(|v| *v != 0)
    }
}

/// Tenant-labelled series. `detail` adds per-route sub-labels (tenant's own view only).
fn write_tenant_series(output: &mut String, tenant: &str, obs: &TenantObs, detail: bool) {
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
}
