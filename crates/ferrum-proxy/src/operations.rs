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

use crate::{SetupError, Snapshot};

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

pub(crate) struct Operations {
    pub metrics: Metrics,
    pub revisions: Arc<RevisionManager<Snapshot>>,
    pub permits: Arc<Semaphore>,
}

#[async_trait]
impl ServeHttp for Operations {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        session.set_keepalive(None);
        let request = session.req_header();
        let plain = "text/plain; charset=utf-8";
        let (status, content_type, body) = match (&request.method, request.uri.path()) {
            (&Method::GET, "/healthz") => (StatusCode::OK, plain, b"ok\n".to_vec()),
            (&Method::GET, "/readyz") if !self.permits.is_closed() => {
                (StatusCode::OK, plain, b"ready\n".to_vec())
            }
            (&Method::GET, "/readyz") => (
                StatusCode::SERVICE_UNAVAILABLE,
                plain,
                b"draining\n".to_vec(),
            ),
            (&Method::GET, "/metrics") => {
                let active = self.revisions.current();
                let healthy = active
                    .value
                    .upstreams
                    .values()
                    .map(|pool| pool.endpoints.eligible_count() as u64)
                    .sum();
                self.metrics.set_healthy_endpoints(healthy);
                (
                    StatusCode::OK,
                    PROMETHEUS_CONTENT_TYPE,
                    self.metrics.render_prometheus().into_bytes(),
                )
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

pub(crate) struct DrainSignal {
    pub permits: Arc<Semaphore>,
    pub capacity: usize,
    pub stop_accepting: watch::Sender<bool>,
}

#[async_trait]
impl ShutdownSignalWatch for DrainSignal {
    async fn recv(&self) -> ShutdownSignal {
        let signal = UnixShutdownSignalWatch.recv().await;
        self.permits.close();
        self.stop_accepting.send_replace(true);
        if matches!(signal, ShutdownSignal::GracefulTerminate) {
            let _ = timeout(Duration::from_secs(30), async {
                while self.permits.available_permits() < self.capacity {
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
        }
        signal
    }
}
