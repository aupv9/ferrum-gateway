//! Bounded Prometheus metrics and access logs for the standalone gateway.

mod access;
mod metrics;
mod otlp;
mod trace;

pub use access::{AccessLog, AccessLogger, ErrorClass};
pub use metrics::{
    ActiveRequest, BreakerState, ConnectFailureKind, DEFAULT_TENANT_LABELS,
    DistributedBreakerState, DistributedCheck, DistributedCheckKind, DistributedCheckResult,
    DistributedConnectResult, DistributedDecision, DistributedFailure, DistributedOutcome,
    DistributedReason, MAX_ROUTE_LABELS, MAX_TENANT_LABELS, MAX_TENANT_ROUTE_LABELS,
    MAX_UPSTREAM_LABELS, Metrics, MirrorOutcome, PROMETHEUS_CONTENT_TYPE, PolicyRejectReason,
    RetryBudgetResult, SpanDropReason, TENANT_OVERFLOW, TenantRejectReason, TenantResource,
};
pub use otlp::{MAX_QUEUE_SIZE, Tracer, TracingConfig, TracingError};
pub use trace::{
    ATTR_DISTRIBUTED_OUTCOME, ATTR_DISTRIBUTED_REASON, AttrValue, RequestSpanInfo, RequestTrace,
    Sampler, SpanData, TraceContext, format_traceparent, parse_traceparent,
};

/// Treat only short ASCII configuration identifiers as safe telemetry labels.
fn safe_id(value: Option<&str>) -> Option<&str> {
    value.filter(|value| {
        !value.is_empty()
            && value.len() <= 128
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'/')
            })
    })
}
