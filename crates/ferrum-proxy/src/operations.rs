use std::{env, net::SocketAddr, sync::Arc, time::Duration};

use async_trait::async_trait;
use ferrum_config::RevisionManager;
use ferrum_telemetry::{Metrics, PROMETHEUS_CONTENT_TYPE};
use http::{Method, Response, StatusCode, header};
use pingora::{
    apps::http_app::ServeHttp,
    protocols::http::ServerSession,
    server::{ShutdownSignal, ShutdownSignalWatch, UnixShutdownSignalWatch},
};
use tokio::{
    sync::{Semaphore, watch},
    time::{sleep, timeout},
};

use crate::{
    SetupError, Snapshot,
    budget::{Counters, Readiness},
    tenant_listener::TenantListeners,
};

pub(crate) fn metrics_address() -> Result<Option<SocketAddr>, SetupError> {
    let Some(value) = env::var_os("FERRUM_METRICS_ADDR") else {
        return Ok(None);
    };
    let address: SocketAddr = value
        .to_str()
        .ok_or("FERRUM_METRICS_ADDR must be UTF-8")?
        .parse()?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err("FERRUM_METRICS_ADDR must be a loopback socket with a nonzero port".into());
    }
    Ok(Some(address))
}

pub(crate) fn render_metrics(
    metrics: &Metrics,
    revisions: &RevisionManager<Snapshot>,
    counters: &Counters,
    dedicated: &TenantListeners,
) -> String {
    let active = revisions.current();
    let healthy = active
        .value
        .upstreams
        .values()
        .map(|pool| pool.endpoints.eligible_count() as u64)
        .sum();
    metrics.set_healthy_endpoints(healthy);
    if let Some(tenants) = active.value.tenants.as_ref() {
        tenants.refresh_gauges(metrics);
    }
    let mut body = metrics.render_prometheus();
    body.push_str(&counters.render());
    body.push_str(&dedicated.render());
    body
}

pub(crate) struct Operations {
    pub metrics: Metrics,
    pub revisions: Arc<RevisionManager<Snapshot>>,
    pub permits: Arc<Semaphore>,
    pub readiness: Arc<Readiness>,
    pub counters: Arc<Counters>,
    pub dedicated: Arc<TenantListeners>,
}

#[async_trait]
impl ServeHttp for Operations {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        session.set_keepalive(None);
        let request = session.req_header();
        let plain = "text/plain; charset=utf-8";
        let (status, content_type, body) = match (&request.method, request.uri.path()) {
            (&Method::GET, "/healthz") => (StatusCode::OK, plain, b"ok\n".to_vec()),
            (&Method::GET, "/readyz") if self.permits.is_closed() => (
                StatusCode::SERVICE_UNAVAILABLE,
                plain,
                b"draining\n".to_vec(),
            ),
            // Ready only after every required listener is accepting, not merely configured.
            (&Method::GET, "/readyz") if !self.readiness.is_ready() => (
                StatusCode::SERVICE_UNAVAILABLE,
                plain,
                b"starting\n".to_vec(),
            ),
            (&Method::GET, "/readyz") => (StatusCode::OK, plain, b"ready\n".to_vec()),
            (&Method::GET, "/metrics") => {
                let body = render_metrics(
                    &self.metrics,
                    &self.revisions,
                    &self.counters,
                    &self.dedicated,
                );
                (StatusCode::OK, PROMETHEUS_CONTENT_TYPE, body.into_bytes())
            }
            _ => (StatusCode::NOT_FOUND, plain, b"not found\n".to_vec()),
        };
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, content_type)
            .header(header::CONTENT_LENGTH, body.len())
            .body(body)
            .expect("static operations response headers")
    }
}

/// One deployment-facing shutdown deadline. On SIGTERM the gateway, in order and all within
/// `grace` measured from the signal: reports unready and closes admission, stops accepting
/// connections, then waits for admitted requests. Requests still running at the deadline are
/// abandoned when Pingora proceeds to exit (its own allowances are zero). Any other shutdown
/// signal (SIGINT/Ctrl+C, SIGQUIT) runs the first two steps but does not wait: in-flight
/// requests are abandoned at once. Queued trace spans are flushed in either case.
pub(crate) struct DrainSignal {
    pub permits: Arc<Semaphore>,
    pub capacity: usize,
    pub stop_accepting: watch::Sender<bool>,
    pub grace: Duration,
    pub tracer: ferrum_telemetry::Tracer,
}

#[async_trait]
impl ShutdownSignalWatch for DrainSignal {
    async fn recv(&self) -> ShutdownSignal {
        let signal = UnixShutdownSignalWatch.recv().await;
        let begun = std::time::Instant::now();
        self.permits.close();
        self.stop_accepting.send_replace(true);
        if matches!(signal, ShutdownSignal::GracefulTerminate) {
            let drained = timeout(self.grace, async {
                while self.permits.available_permits() < self.capacity {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .is_ok();
            if !drained {
                let abandoned = self.capacity - self.permits.available_permits().min(self.capacity);
                eprintln!(
                    "Shutdown deadline of {:?} reached; abandoning {abandoned} in-flight request(s).",
                    self.grace
                );
            }
        }
        // Flush queued spans inside whatever is left of the single shutdown deadline.
        if self.tracer.is_enabled() {
            let remaining = self
                .grace
                .saturating_sub(begun.elapsed())
                .max(Duration::from_millis(100));
            let tracer = self.tracer.clone();
            let flushed = tokio::task::spawn_blocking(move || tracer.shutdown(remaining))
                .await
                .unwrap_or(false);
            if !flushed {
                eprintln!("Trace exporter did not flush before the shutdown deadline.");
            }
        }
        signal
    }
}
