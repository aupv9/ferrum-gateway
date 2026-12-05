use std::{
    io::{self, Write},
    sync::mpsc::{self, SyncSender},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Serialize;

use crate::{Metrics, safe_id};

const LOG_QUEUE_CAPACITY: usize = 1024;

/// Fixed error categories keep exception details and request data out of access logs.
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    Client,
    Upstream,
    Timeout,
    Internal,
    Cancelled,
}

/// One gateway access event. Route and upstream refer to configured IDs.
pub struct AccessLog<'a> {
    pub request_id: u64,
    pub route: Option<&'a str>,
    pub revision: u64,
    pub upstream: Option<&'a str>,
    pub status: Option<u16>,
    pub total: Duration,
    pub upstream_time: Option<Duration>,
    pub bytes: u64,
    pub error_class: Option<ErrorClass>,
    /// Owning tenant of the matched route (delegated mode only). Omitted from the JSON when
    /// `None`, so single-tenant log lines are unchanged.
    pub tenant: Option<&'a str>,
}

#[derive(Serialize)]
struct JsonLine<'a> {
    timestamp: u128,
    request_id: u64,
    route: Option<&'a str>,
    revision: u64,
    upstream: Option<&'a str>,
    status: Option<u16>,
    total_ms: f64,
    upstream_ms: Option<f64>,
    bytes: u64,
    error_class: Option<ErrorClass>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant: Option<&'a str>,
}

impl AccessLog<'_> {
    /// Write one JSON line. The timestamp is Unix milliseconds.
    pub fn write_json_line(&self, mut writer: impl Write) -> io::Result<()> {
        writer.write_all(&self.encode()?)
    }

    fn encode(&self) -> io::Result<Vec<u8>> {
        let record = JsonLine {
            timestamp: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            request_id: self.request_id,
            route: safe_id(self.route),
            revision: self.revision,
            upstream: safe_id(self.upstream),
            status: self.status,
            total_ms: self.total.as_secs_f64() * 1000.0,
            upstream_ms: self.upstream_time.map(|time| time.as_secs_f64() * 1000.0),
            bytes: self.bytes,
            error_class: self.error_class,
            tenant: safe_id(self.tenant),
        };
        let mut line = serde_json::to_vec(&record)?;
        line.push(b'\n');
        Ok(line)
    }
}

/// Writes access logs from one bounded queue so workers never wait on stderr.
#[derive(Clone)]
pub struct AccessLogger {
    sender: SyncSender<Vec<u8>>,
    metrics: Metrics,
}

impl AccessLogger {
    /// Start a single writer shared by all clones.
    pub fn stderr(metrics: &Metrics) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(LOG_QUEUE_CAPACITY);
        let writer_metrics = metrics.clone();
        thread::Builder::new()
            .name("ferrum-access-log".into())
            .spawn(move || {
                let mut output = io::stderr();
                for line in receiver {
                    if output.write_all(&line).is_err() {
                        writer_metrics.record_dropped_access_log();
                    }
                }
            })?;
        Ok(Self {
            sender,
            metrics: metrics.clone(),
        })
    }

    /// Enqueue an event, dropping and counting it when the queue is full or closed.
    pub fn log(&self, record: &AccessLog<'_>) {
        if record
            .encode()
            .is_ok_and(|line| self.sender.try_send(line).is_ok())
        {
            return;
        }
        self.metrics.record_dropped_access_log();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event() -> AccessLog<'static> {
        AccessLog {
            request_id: 5,
            route: Some("orders-v2"),
            revision: 3,
            upstream: Some("/temporary?credential=private\n"),
            status: Some(502),
            total: Duration::from_millis(40),
            upstream_time: Some(Duration::from_millis(35)),
            bytes: 18,
            error_class: Some(ErrorClass::Upstream),
            tenant: None,
        }
    }

    #[test]
    fn json_line_contains_only_safe_event_fields() {
        let mut output = Vec::new();
        event().write_json_line(&mut output).unwrap();
        assert_eq!(output.iter().filter(|&&byte| byte == b'\n').count(), 1);
        assert_eq!(output.last(), Some(&b'\n'));
        let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert!(json["timestamp"].as_u64().unwrap() > 0);
        assert_eq!(json["route"], "orders-v2");
        assert!(json["upstream"].is_null());
        assert_eq!(json["error_class"], "upstream");
        assert_eq!(json["status"], 502);
        assert_eq!(json["total_ms"], 40.0);
        assert_eq!(json["upstream_ms"], 35.0);
        assert_eq!(json["request_id"], 5);
        assert_eq!(json["revision"], 3);
        assert_eq!(json["bytes"], 18);
        assert!(!String::from_utf8(output).unwrap().contains("credential"));
    }

    #[test]
    fn a_full_or_closed_log_queue_counts_drops() {
        let metrics = Metrics::new(1);
        let (sender, receiver) = mpsc::sync_channel(1);
        let logger = AccessLogger {
            sender,
            metrics: metrics.clone(),
        };
        logger.log(&event());
        logger.log(&event());
        assert!(receiver.try_recv().is_ok());
        assert!(receiver.try_recv().is_err());
        assert!(
            metrics
                .render_prometheus()
                .contains("access_log_dropped_total 1\n")
        );

        drop(receiver);
        logger.log(&event());
        assert!(
            metrics
                .render_prometheus()
                .contains("access_log_dropped_total 2\n")
        );
    }

    // F-030: the access log carries the owning tenant only when the route has one.
    #[test]
    fn f030_log_tenant_field_is_present_only_for_tenant_routes() {
        let mut plain = Vec::new();
        event().write_json_line(&mut plain).unwrap();
        let plain = String::from_utf8(plain).unwrap();
        assert!(
            !plain.contains("tenant"),
            "single-tenant lines must not change"
        );
        let mut tenant_event = event();
        tenant_event.tenant = Some("acme");
        let mut line = Vec::new();
        tenant_event.write_json_line(&mut line).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(json["tenant"], "acme");
        // unsafe values are dropped like every other label
        tenant_event.tenant = Some("a\nb");
        let mut unsafe_line = Vec::new();
        tenant_event.write_json_line(&mut unsafe_line).unwrap();
        assert!(!String::from_utf8(unsafe_line).unwrap().contains("a\\nb"));
    }
}
