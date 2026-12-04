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
}

impl Observations {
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
        let method = match method {
            "GET" | "HEAD" | "OPTIONS" | "TRACE" => 0,
            "POST" | "PUT" | "PATCH" | "DELETE" => 1,
            _ => 2,
        };
        let status =
            usize::from(status.filter(|code| (100..600).contains(code)).unwrap_or(0) / 100);
        let mut observations = self.observations();
        observations.route_counts(route).0[method][status] += 1;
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

fn metadata(output: &mut String, name: &str, kind: &str, help: &str) {
    writeln!(output, "# HELP {name} {help}\n# TYPE {name} {kind}").unwrap();
}

fn scalar(output: &mut String, name: &str, kind: &str, help: &str, value: &AtomicU64) {
    metadata(output, name, kind, help);
    writeln!(output, "{name} {}", value.load(Relaxed)).unwrap();
}

#[cfg(test)]
mod tests {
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
}
