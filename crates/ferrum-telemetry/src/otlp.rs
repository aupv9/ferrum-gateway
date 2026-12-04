//! Bounded, non-blocking OTLP/HTTP (JSON) trace exporter.
//!
//! The request path only does a `try_send` into a bounded queue. A dedicated
//! thread with its own current-thread Tokio runtime batches spans and posts
//! them with a hard per-export timeout. Overflow, failures and shutdown cut-offs
//! are counted in `otel_spans_dropped_total{reason}`.

use std::{
    pin::Pin,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering::Relaxed},
        mpsc as std_mpsc,
    },
    time::{Duration, Instant, SystemTime},
};

use bytes::Bytes;
use http::{Request, Uri, header};
use http_body_util::Full;
use hyper_util::rt::TokioIo;
use openssl::ssl::{SslConnector, SslMethod};
use serde_json::{Value, json};
use tokio::{
    net::TcpStream,
    sync::{Notify, mpsc},
    time::{sleep_until, timeout},
};

use crate::{
    Metrics, SpanDropReason,
    trace::{
        AttrValue, RequestSpanInfo, RequestTrace, Sampler, SpanData, TraceContext, hex,
        parse_traceparent,
    },
};

pub const MAX_QUEUE_SIZE: usize = 65_536;
const MAX_BATCH_SIZE: usize = 512;

/// Exporter and sampler settings. All fields are clamped by [`Tracer::new`].
#[derive(Clone, Debug)]
pub struct TracingConfig {
    /// `http://` or `https://` collector base URL; `/v1/traces` is appended
    /// unless the path already ends with it.
    pub endpoint: String,
    pub sampling_ratio: f64,
    pub queue_size: usize,
    pub timeout: Duration,
    pub service_name: String,
    pub batch_size: usize,
    pub flush_interval: Duration,
    /// Let a valid incoming `traceparent` sampled flag decide (default off).
    pub honor_parent_sampled: bool,
}

impl TracingConfig {
    pub fn new(
        endpoint: impl Into<String>,
        sampling_ratio: f64,
        queue_size: usize,
        timeout: Duration,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            sampling_ratio,
            queue_size,
            timeout,
            service_name: "ferrum-gateway".to_owned(),
            batch_size: 128,
            flush_interval: Duration::from_secs(2),
            honor_parent_sampled: false,
        }
    }
}

#[derive(Debug)]
pub struct TracingError(String);

impl std::fmt::Display for TracingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tracing setup failed: {}", self.0)
    }
}

impl std::error::Error for TracingError {}

#[derive(Clone)]
struct Target {
    https: bool,
    host: String,
    port: u16,
    authority: String,
    path: String,
}

fn parse_target(endpoint: &str) -> Result<Target, TracingError> {
    let bad = |why: &str| TracingError(format!("invalid OTLP endpoint: {why}"));
    let uri: Uri = endpoint.parse().map_err(|_| bad("not a URL"))?;
    let https = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err(bad("scheme must be http or https")),
    };
    let authority = uri.authority().ok_or_else(|| bad("missing host"))?;
    if authority.as_str().contains('@') {
        return Err(bad("userinfo is not allowed"));
    }
    if uri.query().is_some() {
        return Err(bad("query is not allowed"));
    }
    let host = authority.host().trim_matches(['[', ']']).to_owned();
    let port = authority.port_u16().unwrap_or(if https { 443 } else { 80 });
    let base = uri.path().trim_end_matches('/');
    let path = if base.ends_with("/v1/traces") {
        base.to_owned()
    } else {
        format!("{base}/v1/traces")
    };
    Ok(Target {
        https,
        host,
        port,
        authority: authority.as_str().to_owned(),
        path,
    })
}

struct Inner {
    sampler: Sampler,
    tx: mpsc::Sender<SpanData>,
    closing: AtomicBool,
    shutdown: Arc<Notify>,
    deadline: Arc<Mutex<Option<Instant>>>,
    done: Mutex<Option<std_mpsc::Receiver<()>>>,
    metrics: Metrics,
}

/// Request-path handle. Cloning is cheap; disabled by default.
#[derive(Clone, Default)]
pub struct Tracer(Option<Arc<Inner>>);

impl Tracer {
    /// A tracer that never samples or exports.
    pub fn disabled() -> Self {
        Self(None)
    }

    pub fn is_enabled(&self) -> bool {
        self.0.is_some()
    }

    /// Start the exporter thread.
    pub fn new(config: &TracingConfig, metrics: Metrics) -> Result<Self, TracingError> {
        let target = parse_target(&config.endpoint)?;
        let queue = config.queue_size.clamp(1, MAX_QUEUE_SIZE);
        let batch_size = config.batch_size.clamp(1, MAX_BATCH_SIZE.min(queue));
        let export_timeout = config.timeout.max(Duration::from_millis(1));
        let flush_interval = config.flush_interval.max(Duration::from_millis(10));
        let (tx, rx) = mpsc::channel(queue);
        let shutdown = Arc::new(Notify::new());
        let deadline = Arc::new(Mutex::new(None));
        let (done_tx, done_rx) = std_mpsc::channel();
        let worker = Worker {
            rx,
            target,
            service: config.service_name.clone(),
            batch_size,
            flush_interval,
            export_timeout,
            shutdown: Arc::clone(&shutdown),
            deadline: Arc::clone(&deadline),
            metrics: metrics.clone(),
        };
        std::thread::Builder::new()
            .name("ferrum-otlp".to_owned())
            .spawn(move || {
                if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    runtime.block_on(worker.run());
                }
                let _ = done_tx.send(());
            })
            .map_err(|error| TracingError(error.to_string()))?;
        Ok(Self(Some(Arc::new(Inner {
            sampler: Sampler::new(config.sampling_ratio, config.honor_parent_sampled),
            tx,
            closing: AtomicBool::new(false),
            shutdown,
            deadline,
            done: Mutex::new(Some(done_rx)),
            metrics,
        }))))
    }

    /// Begin tracing a request. `traceparent` is the single incoming header
    /// value, if any; malformed values are ignored and a new trace starts.
    /// Returns `None` when tracing is disabled or randomness is unavailable.
    pub fn start(&self, traceparent: Option<&str>) -> Option<RequestTrace> {
        let inner = self.0.as_ref()?;
        let parent: Option<TraceContext> = traceparent.and_then(parse_traceparent);
        let mut ids = [0u8; 32];
        openssl::rand::rand_bytes(&mut ids).ok()?;
        if ids[16..24] == [0; 8] || ids[24..] == [0; 8] || ids[..16] == [0; 16] {
            return None;
        }
        let mut probe = [0u8; 16];
        probe.copy_from_slice(&ids[..16]);
        let trace_id = parent.map_or(probe, |p| p.trace_id);
        let sampled = inner.sampler.should_sample(&trace_id, parent.as_ref());
        Some(RequestTrace::new(&ids, parent, sampled, SystemTime::now()))
    }

    /// Finish a request and enqueue its spans without blocking. A full queue
    /// drops the spans and counts them.
    pub fn finish(&self, trace: RequestTrace, info: &RequestSpanInfo<'_>) {
        let Some(inner) = &self.0 else { return };
        for span in trace.into_spans(info) {
            match inner.tx.try_send(span) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    inner
                        .metrics
                        .record_span_dropped(SpanDropReason::QueueFull, 1);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    inner
                        .metrics
                        .record_span_dropped(SpanDropReason::Shutdown, 1);
                }
            }
        }
    }

    /// Flush queued spans, waiting at most `deadline`. Returns true when the
    /// worker finished in time. Blocks the calling thread; call it from the
    /// shutdown path, not from a request. Spans not exported by the deadline
    /// are dropped and counted as `shutdown`.
    pub fn shutdown(&self, deadline: Duration) -> bool {
        let Some(inner) = &self.0 else { return true };
        if inner.closing.swap(true, Relaxed) {
            return true;
        }
        *inner
            .deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Instant::now() + deadline);
        inner.shutdown.notify_one();
        let done = inner
            .done
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // Small grace beyond the deadline so the worker can report its drops.
        done.is_none_or(|done| {
            done.recv_timeout(deadline + Duration::from_millis(250))
                .is_ok()
        })
    }
}

struct Worker {
    rx: mpsc::Receiver<SpanData>,
    target: Target,
    service: String,
    batch_size: usize,
    flush_interval: Duration,
    export_timeout: Duration,
    shutdown: Arc<Notify>,
    deadline: Arc<Mutex<Option<Instant>>>,
    metrics: Metrics,
}

impl Worker {
    async fn run(mut self) {
        let mut batch: Vec<SpanData> = Vec::with_capacity(self.batch_size);
        let mut flush_at: Option<Instant> = None;
        loop {
            let wake = flush_at.unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
            tokio::select! {
                biased;
                () = self.shutdown.notified() => {
                    self.drain(batch).await;
                    return;
                }
                message = self.rx.recv() => match message {
                    Some(span) => {
                        batch.push(span);
                        while batch.len() < self.batch_size {
                            match self.rx.try_recv() {
                                Ok(span) => batch.push(span),
                                Err(_) => break,
                            }
                        }
                        if batch.len() >= self.batch_size {
                            self.export(std::mem::take(&mut batch), self.export_timeout).await;
                            flush_at = None;
                        } else if flush_at.is_none() {
                            flush_at = Some(Instant::now() + self.flush_interval);
                        }
                    }
                    None => {
                        self.drain(batch).await;
                        return;
                    }
                },
                () = sleep_until(tokio::time::Instant::from_std(wake)), if flush_at.is_some() => {
                    self.export(std::mem::take(&mut batch), self.export_timeout).await;
                    flush_at = None;
                }
            }
        }
    }

    /// Export everything still queued until the shutdown deadline.
    async fn drain(&mut self, mut batch: Vec<SpanData>) {
        self.rx.close();
        let deadline = self
            .deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .unwrap_or_else(|| Instant::now() + self.export_timeout);
        loop {
            while batch.len() < self.batch_size {
                match self.rx.try_recv() {
                    Ok(span) => batch.push(span),
                    Err(_) => break,
                }
            }
            if batch.is_empty() {
                return;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                let mut dropped = batch.len() as u64;
                while self.rx.try_recv().is_ok() {
                    dropped += 1;
                }
                self.metrics
                    .record_span_dropped(SpanDropReason::Shutdown, dropped);
                return;
            }
            let full = std::mem::replace(&mut batch, Vec::with_capacity(self.batch_size));
            self.export(full, remaining.min(self.export_timeout)).await;
        }
    }

    async fn export(&self, spans: Vec<SpanData>, limit: Duration) {
        if spans.is_empty() {
            return;
        }
        let count = spans.len() as u64;
        let body = encode_batch(&self.service, &spans);
        match timeout(limit, post(&self.target, body)).await {
            Ok(Ok(())) => self.metrics.record_span_exported(count),
            _ => self
                .metrics
                .record_span_dropped(SpanDropReason::ExportFailed, count),
        }
    }
}

async fn post(target: &Target, body: Vec<u8>) -> Result<(), ()> {
    let tcp = TcpStream::connect((target.host.as_str(), target.port))
        .await
        .map_err(drop)?;
    let _ = tcp.set_nodelay(true);
    if target.https {
        let ssl = SslConnector::builder(SslMethod::tls())
            .map_err(drop)?
            .build()
            .configure()
            .map_err(drop)?
            .into_ssl(&target.host)
            .map_err(drop)?;
        let mut stream = tokio_openssl::SslStream::new(ssl, tcp).map_err(drop)?;
        Pin::new(&mut stream).connect().await.map_err(drop)?;
        send(TokioIo::new(stream), target, body).await
    } else {
        send(TokioIo::new(tcp), target, body).await
    }
}

async fn send<T>(io: T, target: &Target, body: Vec<u8>) -> Result<(), ()>
where
    T: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(drop)?;
    let connection = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::post(target.path.as_str())
        .header(header::HOST, target.authority.as_str())
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(body)))
        .map_err(drop)?;
    let result = sender.send_request(request).await;
    connection.abort();
    match result {
        Ok(response) if response.status().is_success() => Ok(()),
        _ => Err(()),
    }
}

fn attr_json(key: &str, value: &AttrValue) -> Value {
    match value {
        AttrValue::Str(text) => json!({"key": key, "value": {"stringValue": text}}),
        AttrValue::Int(number) => json!({"key": key, "value": {"intValue": number.to_string()}}),
    }
}

/// Encode spans as an OTLP/HTTP JSON `ExportTraceServiceRequest`.
pub(crate) fn encode_batch(service: &str, spans: &[SpanData]) -> Vec<u8> {
    let spans: Vec<Value> = spans
        .iter()
        .map(|span| {
            let attributes: Vec<Value> = span
                .attributes
                .iter()
                .map(|(key, value)| attr_json(key, value))
                .collect();
            let mut value = json!({
                "traceId": hex(&span.trace_id),
                "spanId": hex(&span.span_id),
                "name": span.name,
                "kind": span.kind,
                "startTimeUnixNano": span.start_unix_nanos.to_string(),
                "endTimeUnixNano": span.end_unix_nanos.to_string(),
                "attributes": attributes,
                "status": {"code": if span.error { 2 } else { 0 }},
            });
            if let (Some(parent), Some(map)) = (span.parent_span_id, value.as_object_mut()) {
                map.insert("parentSpanId".to_owned(), Value::String(hex(&parent)));
            }
            value
        })
        .collect();
    let document = json!({"resourceSpans": [{
        "resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": service}}
        ]},
        "scopeSpans": [{"scope": {"name": "ferrum-telemetry"}, "spans": spans}],
    }]});
    serde_json::to_vec(&document).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    /// Minimal HTTP server: records (path, body) per request, replies `status`
    /// after `delay`.
    async fn server(
        status: u16,
        delay: Duration,
    ) -> (
        String,
        tokio::sync::mpsc::UnboundedReceiver<(String, String)>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut data = Vec::new();
                    let mut buf = [0u8; 4096];
                    let (head_end, length) = loop {
                        let Ok(n) = socket.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        data.extend_from_slice(&buf[..n]);
                        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&data[..pos]).to_lowercase();
                            let length = head
                                .lines()
                                .find_map(|l| l.strip_prefix("content-length: "))
                                .and_then(|v| v.trim().parse::<usize>().ok())
                                .unwrap_or(0);
                            break (pos + 4, length);
                        }
                    };
                    while data.len() < head_end + length {
                        let Ok(n) = socket.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        data.extend_from_slice(&buf[..n]);
                    }
                    let head = String::from_utf8_lossy(&data[..head_end]).into_owned();
                    let path = head.split_whitespace().nth(1).unwrap_or("").to_owned();
                    let body = String::from_utf8_lossy(&data[head_end..]).into_owned();
                    let _ = tx.send((path, body));
                    tokio::time::sleep(delay).await;
                    let reply = format!(
                        "HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    );
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        (format!("http://{addr}"), rx)
    }

    fn info() -> RequestSpanInfo<'static> {
        RequestSpanInfo {
            route: Some("orders"),
            revision: 3,
            upstream: Some("api"),
            method: "GET",
            status: Some(200),
            total: Duration::from_millis(5),
            ..RequestSpanInfo::default()
        }
    }

    fn config(endpoint: &str, queue: usize) -> TracingConfig {
        let mut config = TracingConfig::new(endpoint, 1.0, queue, Duration::from_secs(2));
        config.flush_interval = Duration::from_millis(20);
        config
    }

    fn counter(metrics: &Metrics, line: &str) -> bool {
        metrics.render_prometheus().lines().any(|l| l == line)
    }

    #[test]
    fn disabled_tracer_is_inert() {
        let tracer = Tracer::disabled();
        assert!(!tracer.is_enabled());
        assert!(tracer.start(Some("garbage")).is_none());
        assert!(tracer.shutdown(Duration::from_millis(1)));
    }

    #[test]
    fn endpoint_validation() {
        assert!(parse_target("http://127.0.0.1:4318").is_ok());
        assert_eq!(
            parse_target("https://c.example/otlp/").unwrap().path,
            "/otlp/v1/traces"
        );
        assert_eq!(
            parse_target("http://c:1/v1/traces").unwrap().path,
            "/v1/traces"
        );
        for bad in [
            "ftp://x",
            "http://u:p@x",
            "http://x/?a=b",
            "nonsense",
            "/v1",
        ] {
            assert!(parse_target(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn exports_batches_to_local_collector() {
        let (url, mut rx) = server(200, Duration::ZERO).await;
        let metrics = Metrics::new(1);
        let tracer = Tracer::new(&config(&url, 64), metrics.clone()).unwrap();
        let parent = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
        let trace = tracer.start(Some(parent)).unwrap();
        assert!(
            trace
                .traceparent()
                .contains("0af7651916cd43dd8448eb211c80319c")
        );
        tracer.finish(trace, &info());
        let (path, body) = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(path, "/v1/traces");
        let json: Value = serde_json::from_str(&body).unwrap();
        let span = &json["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(span["traceId"], "0af7651916cd43dd8448eb211c80319c");
        assert_eq!(span["parentSpanId"], "b7ad6b7169203331");
        assert_eq!(span["name"], "orders");
        assert_eq!(
            json["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"],
            "ferrum-gateway"
        );
        assert!(!body.to_lowercase().contains("authorization"));
        let t2 = tracer.clone();
        assert!(
            tokio::task::spawn_blocking(move || t2.shutdown(Duration::from_secs(2)))
                .await
                .unwrap()
        );
        assert!(counter(&metrics, "otel_spans_exported_total 1"));
    }

    #[tokio::test]
    async fn queue_overflow_drops_and_counts_without_blocking() {
        // Collector that never answers keeps the worker busy; queue size 2.
        let (url, _rx) = server(200, Duration::from_secs(30)).await;
        let metrics = Metrics::new(1);
        let mut cfg = config(&url, 2);
        cfg.batch_size = 1;
        let tracer = Tracer::new(&cfg, metrics.clone()).unwrap();
        let started = Instant::now();
        for _ in 0..50 {
            let trace = tracer.start(None).unwrap();
            tracer.finish(trace, &info());
        }
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "request path blocked"
        );
        let dropped: u64 = metrics
            .render_prometheus()
            .lines()
            .find_map(|l| l.strip_prefix("otel_spans_dropped_total{reason=\"queue_full\"} "))
            .and_then(|v| v.parse().ok())
            .unwrap();
        // At most queue (2) + one in flight + one batched can be retained.
        assert!(dropped >= 45, "dropped {dropped}");
        tracer.shutdown(Duration::from_millis(50));
    }

    #[tokio::test]
    async fn collector_errors_and_timeouts_are_counted() {
        let (url, _rx) = server(500, Duration::ZERO).await;
        let metrics = Metrics::new(1);
        let tracer = Tracer::new(&config(&url, 8), metrics.clone()).unwrap();
        tracer.finish(tracer.start(None).unwrap(), &info());
        tokio::time::timeout(Duration::from_secs(5), async {
            while !counter(
                &metrics,
                "otel_spans_dropped_total{reason=\"export_failed\"} 1",
            ) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let (slow, _rx) = server(200, Duration::from_secs(30)).await;
        let metrics = Metrics::new(1);
        let mut cfg = config(&slow, 8);
        cfg.timeout = Duration::from_millis(100);
        let tracer = Tracer::new(&cfg, metrics.clone()).unwrap();
        tracer.finish(tracer.start(None).unwrap(), &info());
        tokio::time::timeout(Duration::from_secs(5), async {
            while !counter(
                &metrics,
                "otel_spans_dropped_total{reason=\"export_failed\"} 1",
            ) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn unreachable_collector_does_not_wedge_the_request_path() {
        let metrics = Metrics::new(1);
        let tracer = Tracer::new(&config("http://127.0.0.1:1", 4), metrics.clone()).unwrap();
        for _ in 0..20 {
            tracer.finish(tracer.start(None).unwrap(), &info());
        }
        assert!(tracer.shutdown(Duration::from_secs(2)));
    }

    #[tokio::test]
    async fn shutdown_flushes_pending_spans_within_deadline() {
        let (url, mut rx) = server(200, Duration::ZERO).await;
        let metrics = Metrics::new(1);
        let mut cfg = config(&url, 64);
        cfg.flush_interval = Duration::from_secs(60); // only shutdown can flush
        let tracer = Tracer::new(&cfg, metrics.clone()).unwrap();
        for _ in 0..3 {
            tracer.finish(tracer.start(None).unwrap(), &info());
        }
        let tracer2 = tracer.clone();
        let flushed = tokio::task::spawn_blocking(move || tracer2.shutdown(Duration::from_secs(3)))
            .await
            .unwrap();
        assert!(flushed);
        let (_, body) = rx.recv().await.unwrap();
        let json: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            json["resourceSpans"][0]["scopeSpans"][0]["spans"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert!(counter(&metrics, "otel_spans_exported_total 3"));
    }

    #[tokio::test]
    async fn shutdown_gives_up_at_the_deadline_and_counts_drops() {
        let (url, _rx) = server(200, Duration::from_secs(30)).await;
        let metrics = Metrics::new(1);
        let mut cfg = config(&url, 64);
        cfg.flush_interval = Duration::from_secs(60);
        let tracer = Tracer::new(&cfg, metrics.clone()).unwrap();
        for _ in 0..3 {
            tracer.finish(tracer.start(None).unwrap(), &info());
        }
        let started = Instant::now();
        let tracer2 = tracer.clone();
        tokio::task::spawn_blocking(move || tracer2.shutdown(Duration::from_millis(200)))
            .await
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        // Spans are never reported as exported and later spans are counted as drops.
        assert!(counter(&metrics, "otel_spans_exported_total 0"));
        tracer.finish(tracer.start(None).unwrap(), &info());
        assert!(counter(
            &metrics,
            "otel_spans_dropped_total{reason=\"shutdown\"} 1"
        ));
    }
}
