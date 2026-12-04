//! Bounded Prometheus metrics and access logs for the standalone gateway.

mod access;
mod metrics;

pub use access::{AccessLog, AccessLogger, ErrorClass};
pub use metrics::{ActiveRequest, MAX_ROUTE_LABELS, Metrics, PROMETHEUS_CONTENT_TYPE};

/// Treat only short ASCII configuration identifiers as safe telemetry labels.
fn safe_id(value: Option<&str>) -> Option<&str> {
    value.filter(|value| {
        !value.is_empty()
            && value.len() <= 80
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    })
}
