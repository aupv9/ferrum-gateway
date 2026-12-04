//! `/healthz`, `/readyz` and a hand-rolled text `/metrics` endpoint (design section 8).

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

/// Upper bounds (seconds) of the reconcile duration histogram.
const BOUNDS: [f64; 7] = [0.01, 0.05, 0.1, 0.5, 1.0, 5.0, 30.0];

#[derive(Default)]
pub struct Metrics {
    reconciles: AtomicU64,
    reconcile_errors: AtomicU64,
    duration_buckets: [AtomicU64; 8],
    duration_us_sum: AtomicU64,
    queue_depth: AtomicU64,
    revisions_written: AtomicU64,
    conflicts: AtomicU64,
    status_writes: AtomicU64,
    leader: AtomicBool,
    ready: AtomicBool,
    ack_lag: Mutex<HashMap<String, u64>>,
}

impl Metrics {
    pub fn observe_reconcile(&self, d: Duration, ok: bool) {
        self.reconciles.fetch_add(1, Ordering::Relaxed);
        if !ok {
            self.reconcile_errors.fetch_add(1, Ordering::Relaxed);
        }
        let secs = d.as_secs_f64();
        let idx = BOUNDS
            .iter()
            .position(|b| secs <= *b)
            .unwrap_or(BOUNDS.len());
        self.duration_buckets[idx].fetch_add(1, Ordering::Relaxed);
        self.duration_us_sum.fetch_add(
            d.as_micros().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }
    pub fn set_queue_depth(&self, n: usize) {
        self.queue_depth.store(n as u64, Ordering::Relaxed);
    }
    pub fn inc_revision_written(&self) {
        self.revisions_written.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_conflict(&self) {
        self.conflicts.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_status_write(&self) {
        self.status_writes.fetch_add(1, Ordering::Relaxed);
    }
    pub fn set_leader(&self, v: bool) {
        self.leader.store(v, Ordering::Relaxed);
    }
    pub fn set_ready(&self, v: bool) {
        self.ready.store(v, Ordering::Relaxed);
    }
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }
    /// Revisions between what the Secret says and what the slowest pod has applied.
    pub fn set_ack_lag(&self, gateway: &str, lag: u64) {
        let mut g = self.ack_lag.lock().unwrap_or_else(|p| p.into_inner());
        if lag == 0 {
            g.remove(gateway);
        } else {
            g.insert(gateway.to_string(), lag);
        }
    }
    pub fn forget_gateway(&self, gateway: &str) {
        self.ack_lag
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(gateway);
    }

    pub fn render(&self) -> String {
        let mut s = String::new();
        let c = |s: &mut String, name: &str, help: &str, v: u64| {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} counter\n{name} {v}");
        };
        let g = |s: &mut String, name: &str, help: &str, v: u64| {
            let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {v}");
        };
        c(
            &mut s,
            "ferrum_controller_reconcile_total",
            "Reconciles run.",
            self.reconciles.load(Ordering::Relaxed),
        );
        c(
            &mut s,
            "ferrum_controller_reconcile_errors_total",
            "Reconciles that returned an error.",
            self.reconcile_errors.load(Ordering::Relaxed),
        );
        let _ = writeln!(
            s,
            "# HELP ferrum_controller_reconcile_duration_seconds Reconcile duration.\n# TYPE ferrum_controller_reconcile_duration_seconds histogram"
        );
        let mut cum = 0u64;
        for (i, b) in BOUNDS.iter().enumerate() {
            cum += self.duration_buckets[i].load(Ordering::Relaxed);
            let _ = writeln!(
                s,
                "ferrum_controller_reconcile_duration_seconds_bucket{{le=\"{b}\"}} {cum}"
            );
        }
        cum += self.duration_buckets[BOUNDS.len()].load(Ordering::Relaxed);
        let _ = writeln!(
            s,
            "ferrum_controller_reconcile_duration_seconds_bucket{{le=\"+Inf\"}} {cum}"
        );
        let _ = writeln!(
            s,
            "ferrum_controller_reconcile_duration_seconds_sum {}",
            self.duration_us_sum.load(Ordering::Relaxed) as f64 / 1e6
        );
        let _ = writeln!(
            s,
            "ferrum_controller_reconcile_duration_seconds_count {cum}"
        );
        g(
            &mut s,
            "ferrum_controller_queue_depth",
            "Dirty keys waiting.",
            self.queue_depth.load(Ordering::Relaxed),
        );
        c(
            &mut s,
            "ferrum_controller_config_revisions_written_total",
            "Config Secret revisions written.",
            self.revisions_written.load(Ordering::Relaxed),
        );
        c(
            &mut s,
            "ferrum_controller_status_conflicts_total",
            "Status writes rejected with 409.",
            self.conflicts.load(Ordering::Relaxed),
        );
        c(
            &mut s,
            "ferrum_controller_status_writes_total",
            "Status patches sent.",
            self.status_writes.load(Ordering::Relaxed),
        );
        let lag = self
            .ack_lag
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .copied()
            .max()
            .unwrap_or(0);
        g(
            &mut s,
            "ferrum_controller_ack_lag_revisions",
            "Largest desired-minus-applied revision across Gateways.",
            lag,
        );
        g(
            &mut s,
            "ferrum_controller_leader",
            "1 when this replica holds the Lease.",
            u64::from(self.leader.load(Ordering::Relaxed)),
        );
        s
    }
}

fn respond(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = status;
    r
}

fn route(metrics: &Metrics, path: &str) -> Response<Full<Bytes>> {
    match path {
        "/healthz" => respond(StatusCode::OK, "ok\n".into()),
        "/readyz" => {
            if metrics.is_ready() {
                respond(StatusCode::OK, "ok\n".into())
            } else {
                respond(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "informers not synced\n".into(),
                )
            }
        }
        "/metrics" => respond(StatusCode::OK, metrics.render()),
        _ => respond(StatusCode::NOT_FOUND, "not found\n".into()),
    }
}

/// Serves until the listener fails. At most 64 concurrent connections, 10 s per connection.
pub async fn serve(listener: TcpListener, metrics: Arc<Metrics>) {
    let permits = Arc::new(Semaphore::new(64));
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "health accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue; // shed load: dropping the stream closes it
        };
        let m = metrics.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                let m = m.clone();
                async move { Ok::<_, Infallible>(route(&m, req.uri().path())) }
            });
            let conn = http1::Builder::new().serve_connection(TokioIo::new(stream), svc);
            let _ = tokio::time::timeout(Duration::from_secs(10), conn).await;
            drop(permit);
        });
    }
}

pub async fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn get(addr: SocketAddr, path: &str) -> String {
        let mut s = match tokio::net::TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(e) => return format!("connect error {e}"),
        };
        let _ = s
            .write_all(
                format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .await;
        let mut out = String::new();
        let _ = s.read_to_string(&mut out).await;
        out
    }

    #[tokio::test]
    async fn fr16_health_endpoints_and_metrics() {
        let metrics = Arc::new(Metrics::default());
        let l = bind(
            "127.0.0.1:0"
                .parse()
                .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0))),
        )
        .await
        .expect("bind");
        let addr = l.local_addr().expect("addr");
        tokio::spawn(serve(l, metrics.clone()));
        assert!(get(addr, "/healthz").await.starts_with("HTTP/1.1 200"));
        assert!(get(addr, "/readyz").await.starts_with("HTTP/1.1 503"));
        metrics.set_ready(true);
        assert!(get(addr, "/readyz").await.starts_with("HTTP/1.1 200"));
        assert!(get(addr, "/nope").await.starts_with("HTTP/1.1 404"));
        metrics.observe_reconcile(Duration::from_millis(20), true);
        metrics.observe_reconcile(Duration::from_secs(60), false);
        metrics.set_leader(true);
        metrics.set_ack_lag("ns/a", 2);
        let body = get(addr, "/metrics").await;
        assert!(
            body.contains("ferrum_controller_reconcile_total 2"),
            "{body}"
        );
        assert!(body.contains("ferrum_controller_reconcile_errors_total 1"));
        assert!(body.contains("le=\"0.05\"} 1"));
        assert!(body.contains("le=\"+Inf\"} 2"));
        assert!(body.contains("ferrum_controller_ack_lag_revisions 2"));
        assert!(body.contains("ferrum_controller_leader 1"));
    }
}
