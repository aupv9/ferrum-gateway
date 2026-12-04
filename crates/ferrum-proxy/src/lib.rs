//! Pingora adapter and per-request context.

mod health;
mod operations;
mod reload;
mod transport;

use std::{
    collections::HashMap,
    error::Error as StdError,
    net::SocketAddr,
    num::NonZeroU32,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use bytes::Bytes;
use ferrum_config::{Revision, RevisionManager, read_certificates};
use ferrum_model::{Config, Limits, ListenerProtocol, Upstream};
use ferrum_router::{RouteIndex, normalize_authority};
use ferrum_telemetry::{AccessLog, AccessLogger, ActiveRequest, ErrorClass, Metrics};
use ferrum_upstream::WeightedPool;
use pingora::{
    ConnectError, ConnectNoRoute, ConnectRefused, ConnectTimedout, ConnectionClosed, Error,
    ErrorSource, HTTPStatus, InternalError, ReadError, ReadTimedout, Result, TLSHandshakeTimedout,
    WriteError, WriteTimedout,
    apps::HttpServerOptions,
    http::{RequestHeader, ResponseHeader},
    protocols::Digest,
    protocols::tls::CaType,
    proxy::{FailToProxy, ProxyHttp, Session, http_proxy},
    server::{RunArgs, Server, configuration::ServerConf},
    services::background::background_service,
    upstreams::peer::HttpPeer,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use health::{HealthService, ProbeTarget};
use operations::{DrainSignal, Operations, metrics_address};
use reload::ReloadService;
use transport::{BoundListener, tls_acceptor};

type SetupError = Box<dyn StdError + Send + Sync>;
const DEFAULT_TIMEOUT_MS: u64 = 30_000;
static UPSTREAM_POOL_GROUP: AtomicU64 = AtomicU64::new(1);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

struct Snapshot {
    routes: RouteIndex,
    upstreams: HashMap<String, Arc<UpstreamPool>>,
    limits: Limits,
}

impl Snapshot {
    fn compile(config: &Config, previous: Option<&Self>) -> std::result::Result<Self, SetupError> {
        let routes = RouteIndex::compile(&config.routes)?;
        let mut upstreams = HashMap::new();
        for settings in &config.upstreams {
            let old = previous.and_then(|state| state.upstreams.get(&settings.id));
            upstreams.insert(settings.id.clone(), UpstreamPool::compile(settings, old)?);
        }
        Ok(Self {
            routes,
            upstreams,
            limits: config.limits.clone(),
        })
    }

    fn probe_targets(&self) -> Arc<[ProbeTarget]> {
        self.upstreams
            .values()
            .filter_map(|pool| {
                pool.settings
                    .health_check
                    .as_ref()
                    .map(|check| (pool, check))
            })
            .flat_map(|(pool, check)| {
                let interval = Duration::from_millis(check.interval_ms);
                let timeout = Duration::from_millis(check.timeout_ms);
                let path: Arc<str> = Arc::from(check.path.as_str());
                pool.settings.endpoints.iter().map(move |endpoint| {
                    ProbeTarget::new(
                        pool.endpoints.clone(),
                        endpoint.address,
                        pool.peer(endpoint.address, timeout),
                        path.clone(),
                        interval,
                        timeout,
                    )
                })
            })
            .collect()
    }
}

struct UpstreamPool {
    settings: Upstream,
    endpoints: Arc<WeightedPool>,
    tls_name: Option<String>,
    ca: Option<Arc<CaType>>,
    group: u64,
    retry_credits: AtomicUsize,
}

impl UpstreamPool {
    fn compile(
        upstream: &Upstream,
        previous: Option<&Arc<Self>>,
    ) -> std::result::Result<Arc<Self>, SetupError> {
        let field = format!("upstream {} caFile", upstream.id);
        let ca = upstream
            .ca_file
            .as_deref()
            .map(|path| {
                read_certificates(path, &field).map(|certs| Arc::new(certs.into_boxed_slice()))
            })
            .transpose()?;
        if let Some(previous) = previous
            && previous.settings == *upstream
            && previous.ca.as_deref() == ca.as_deref()
        {
            return Ok(previous.clone());
        }
        let addresses = upstream
            .endpoints
            .iter()
            .map(|endpoint| {
                let weight = NonZeroU32::new(endpoint.weight)
                    .ok_or_else(|| format!("upstream {} has a zero weight", upstream.id))?;
                Ok((endpoint.address, weight))
            })
            .collect::<std::result::Result<Vec<_>, SetupError>>()?;
        let mut endpoints = WeightedPool::new(addresses);
        if let Some(check) = &upstream.health_check {
            endpoints = endpoints.with_health_check(
                NonZeroU32::new(check.unhealthy_threshold)
                    .ok_or("unhealthyThreshold must be positive")?,
                NonZeroU32::new(check.healthy_threshold)
                    .ok_or("healthyThreshold must be positive")?,
            );
        }
        Ok(Arc::new(Self {
            settings: upstream.clone(),
            endpoints: Arc::new(endpoints),
            tls_name: upstream
                .tls_name
                .as_deref()
                .map(|name| name.trim_end_matches('.').to_owned()),
            ca,
            group: UPSTREAM_POOL_GROUP.fetch_add(1, Ordering::Relaxed),
            retry_credits: AtomicUsize::new(0),
        }))
    }

    fn peer(&self, address: SocketAddr, timeout: Duration) -> HttpPeer {
        let mut peer = HttpPeer::new(
            address,
            self.tls_name.is_some(),
            self.tls_name.clone().unwrap_or_default(),
        );
        // Pingora does not include the per-peer CA in its connection reuse key.
        peer.group_key = self.group;
        peer.options.ca.clone_from(&self.ca);
        peer.options.set_http_version(1, 1);
        peer.options.total_connection_timeout = Some(timeout.min(Duration::from_secs(5)));
        peer.options.read_timeout = Some(timeout);
        peer.options.write_timeout = Some(timeout);
        peer
    }

    fn credit_request(&self) {
        let _ = self
            .retry_credits
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |credits| {
                (credits < 100).then_some(credits + 1)
            });
    }

    fn spend_retry(&self) -> bool {
        self.retry_credits
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |credits| {
                credits.checked_sub(10)
            })
            .is_ok()
    }
}

struct Gateway {
    listener: String,
    default_port: u16,
    revisions: Arc<RevisionManager<Snapshot>>,
    permits: Arc<Semaphore>,
    metrics: Metrics,
    access_logger: AccessLogger,
}

struct RequestContext {
    snapshot: Arc<Revision<Snapshot>>,
    id: u64,
    started: Instant,
    upstream_started: Option<Instant>,
    connect_started: Option<Instant>,
    route: Option<String>,
    upstream: Option<String>,
    endpoint: Option<SocketAddr>,
    deadline: Option<Instant>,
    replayable: bool,
    attempts: u8,
    body_bytes: u64,
    _permit: Option<OwnedSemaphorePermit>,
    _active: ActiveRequest,
}

impl RequestContext {
    fn new(snapshot: Arc<Revision<Snapshot>>, metrics: &Metrics) -> Self {
        Self {
            snapshot,
            id: NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed),
            started: Instant::now(),
            upstream_started: None,
            connect_started: None,
            route: None,
            upstream: None,
            endpoint: None,
            deadline: None,
            replayable: false,
            attempts: 0,
            body_bytes: 0,
            _permit: None,
            _active: metrics.begin_request(),
        }
    }

    fn upstream(&self) -> Option<&UpstreamPool> {
        let id = self.upstream.as_ref()?;
        self.snapshot.value.upstreams.get(id).map(Arc::as_ref)
    }

    fn remaining(&self) -> Result<Duration> {
        self.deadline
            .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| Error::explain(HTTPStatus(504), "route deadline elapsed"))
    }

    fn can_retry(&self, session: &Session) -> bool {
        self.replayable
            && self.attempts == 1
            && session.response_written().is_none()
            && self.remaining().is_ok()
    }
}

#[async_trait]
impl ProxyHttp for Gateway {
    type CTX = RequestContext;

    fn new_ctx(&self) -> Self::CTX {
        RequestContext::new(self.revisions.current(), &self.metrics)
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let request = session.req_header();
        let limits = &ctx.snapshot.value.limits;
        if header_bytes(request) > limits.max_header_bytes {
            return reject(session, 431).await;
        }
        if let Some(length) = request.headers.get("content-length") {
            let Ok(length) = length.to_str().unwrap_or_default().parse::<u64>() else {
                return reject(session, 400).await;
            };
            if length > limits.max_body_bytes {
                return reject(session, 413).await;
            }
        }

        let Some(authority) = request_authority(request, self.default_port) else {
            return reject(session, 400).await;
        };
        let route =
            match ctx
                .snapshot
                .value
                .routes
                .find(&self.listener, authority, request.uri.path())
            {
                Ok(Some(route)) => route,
                Ok(None) => return reject(session, 404).await,
                Err(_) => return reject(session, 400).await,
            };
        ctx.route = Some(route.id.clone());
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            return reject(session, 503).await;
        };

        ctx._permit = Some(permit);
        ctx.upstream = Some(route.upstream.clone());
        let timeout = Duration::from_millis(route.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS));
        ctx.deadline = Instant::now().checked_add(timeout);
        ctx.replayable = request.method.is_idempotent() && session.is_body_empty();
        session.as_downstream_mut().set_read_timeout(Some(timeout));
        session.as_downstream_mut().set_write_timeout(Some(timeout));
        Ok(false)
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if let Some(chunk) = body {
            ctx.body_bytes = ctx.body_bytes.saturating_add(chunk.len() as u64);
            if ctx.body_bytes > ctx.snapshot.value.limits.max_body_bytes {
                return Err(Error::explain(HTTPStatus(413), "request body too large"));
            }
        }
        session
            .as_downstream_mut()
            .set_read_timeout(Some(ctx.remaining()?));
        Ok(())
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let upstream = ctx
            .upstream()
            .ok_or_else(|| Error::explain(InternalError, "upstream missing from route snapshot"))?;
        let timeout = ctx.remaining()?;
        if ctx.attempts == 0 {
            upstream.credit_request();
        }
        let address = upstream
            .endpoints
            .select()
            .ok_or_else(|| Error::explain(HTTPStatus(503), "no available upstream endpoint"))?;
        let peer = upstream.peer(address, timeout);
        let now = Instant::now();
        ctx.upstream_started.get_or_insert(now);
        ctx.connect_started = Some(now);
        ctx.endpoint = Some(address);
        ctx.attempts += 1;
        Ok(Box::new(peer))
    }

    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        request: &mut RequestHeader,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        let untrusted = request
            .headers
            .keys()
            .filter(|name| {
                matches!(name.as_str(), "forwarded" | "x-real-ip")
                    || name.as_str().starts_with("x-forwarded-")
            })
            .cloned()
            .collect::<Vec<_>>();
        for name in &untrusted {
            request.remove_header(name);
        }
        Ok(())
    }

    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        _peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _socket: std::os::windows::io::RawSocket,
        _digest: Option<&Digest>,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if !reused {
            if let (Some(upstream), Some(endpoint)) = (ctx.upstream(), ctx.endpoint) {
                upstream.endpoints.record_connection_success(endpoint);
            }
            if let Some(started) = ctx.connect_started {
                self.metrics.record_upstream_connect(started.elapsed());
            }
        }
        Ok(())
    }

    async fn response_filter(
        &self,
        session: &mut Session,
        _response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        session
            .as_downstream_mut()
            .set_write_timeout(Some(ctx.remaining()?));
        Ok(())
    }

    fn response_body_filter(
        &self,
        session: &mut Session,
        _body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        session
            .as_downstream_mut()
            .set_write_timeout(Some(ctx.remaining()?));
        Ok(None)
    }

    fn fail_to_connect(
        &self,
        session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut error: Box<Error>,
    ) -> Box<Error> {
        let retry = if let (Some(upstream), Some(endpoint)) = (ctx.upstream(), ctx.endpoint) {
            upstream.endpoints.record_connection_failure(endpoint);
            matches!(
                error.etype(),
                ConnectRefused | ConnectTimedout | ConnectNoRoute | ConnectError
            ) && ctx.can_retry(session)
                && upstream.spend_retry()
        } else {
            false
        };
        error.set_retry(retry);
        error
    }

    fn error_while_proxy(
        &self,
        _peer: &HttpPeer,
        session: &mut Session,
        mut error: Box<Error>,
        ctx: &mut Self::CTX,
        client_reused: bool,
    ) -> Box<Error> {
        let retry = client_reused
            && matches!(error.esource(), ErrorSource::Upstream)
            && matches!(error.etype(), ReadError | WriteError | ConnectionClosed)
            && ctx.can_retry(session)
            && ctx.upstream().is_some_and(UpstreamPool::spend_retry);
        error.set_retry(retry);
        error
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        error: &Error,
        _ctx: &mut Self::CTX,
    ) -> FailToProxy {
        let code = match (error.etype(), error.esource()) {
            (HTTPStatus(code), _) => *code,
            (
                ReadTimedout | WriteTimedout | ConnectTimedout | TLSHandshakeTimedout,
                ErrorSource::Upstream,
            ) => 504,
            (_, ErrorSource::Upstream) => 502,
            (_, ErrorSource::Downstream) => 400,
            _ => 500,
        };
        if session.response_written().is_none() {
            let _ = reject(session, code).await;
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    fn suppress_error_log(&self, _session: &Session, _ctx: &Self::CTX, _error: &Error) -> bool {
        true
    }

    fn request_summary(&self, _session: &Session, ctx: &Self::CTX) -> String {
        format!("listener={} attempts={}", self.listener, ctx.attempts)
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX) {
        let status = session
            .response_written()
            .map(|response| response.status.as_u16());
        let elapsed = ctx.started.elapsed();
        self.metrics.record_request(
            ctx.route.as_deref(),
            session.req_header().method.as_str(),
            status,
            elapsed,
        );
        let error_class = match (status, error.map(Error::esource)) {
            (Some(504), _) => Some(ErrorClass::Timeout),
            (Some(500), _) => Some(ErrorClass::Internal),
            (Some(502..=503), _) | (_, Some(ErrorSource::Upstream)) => Some(ErrorClass::Upstream),
            (Some(400..=499), _) => Some(ErrorClass::Client),
            (_, Some(ErrorSource::Downstream)) => Some(ErrorClass::Cancelled),
            (_, Some(_)) => Some(ErrorClass::Internal),
            _ => None,
        };
        self.access_logger.log(&AccessLog {
            request_id: ctx.id,
            route: ctx.route.as_deref(),
            revision: ctx.snapshot.revision,
            upstream: ctx.upstream.as_deref(),
            status,
            total: elapsed,
            upstream_time: ctx.upstream_started.map(|started| started.elapsed()),
            bytes: session.body_bytes_sent() as u64,
            error_class,
        });
    }
}

async fn reject(session: &mut Session, status: u16) -> Result<bool> {
    session.set_keepalive(None);
    session.respond_error(status).await?;
    Ok(true)
}

fn header_bytes(request: &RequestHeader) -> u64 {
    let target_bytes = request
        .uri
        .path_and_query()
        .map_or(0, |uri| uri.as_str().len());
    let authority_bytes = request
        .uri
        .authority()
        .map_or(0, |host| host.as_str().len());
    let header_bytes: usize = request
        .headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
        .sum();
    (target_bytes + authority_bytes + request.method.as_str().len() + header_bytes + 16) as u64
}

fn request_authority(request: &RequestHeader, default_port: u16) -> Option<&str> {
    let mut hosts = request.headers.get_all("host").iter();
    let host = hosts.next().map(|value| value.to_str()).transpose().ok()?;
    if hosts.next().is_some() {
        return None;
    }
    let authority = request.uri.authority().map(|value| value.as_str());
    if let (Some(host), Some(authority)) = (host, authority) {
        let (host, host_port) = normalize_authority(host).ok()?;
        let (authority, authority_port) = normalize_authority(authority).ok()?;
        if host != authority
            || host_port.unwrap_or(default_port) != authority_port.unwrap_or(default_port)
        {
            return None;
        }
    }
    authority.or(host)
}

/// Start the configured listeners using a prevalidated standalone configuration.
pub fn run(config: Config, path: &Path) -> std::result::Result<(), SetupError> {
    let operations_address = metrics_address()?;
    let snapshot = Snapshot::compile(&config, None)?;
    let (probe_tx, probe_rx) = watch::channel(snapshot.probe_targets());
    let (stop_accepting, drain) = watch::channel(false);
    let permits = Arc::new(Semaphore::new(config.limits.max_in_flight));
    let connections = Arc::new(Semaphore::new(config.limits.max_connections));
    let revisions = Arc::new(RevisionManager::new(snapshot, 5));
    let metrics = Metrics::new(1);
    let access_logger = AccessLogger::stderr(&metrics)?;
    let mut server = Server::new_with_opt_and_conf(
        None,
        ServerConf {
            max_retries: 2,
            grace_period_seconds: Some(0),
            graceful_shutdown_timeout_seconds: Some(0),
            ..ServerConf::default()
        },
    );
    server.add_service(background_service(
        "ferrum-health",
        HealthService::new(probe_rx),
    ));
    let reload = ReloadService {
        path: std::path::absolute(path)?,
        listeners: config.listeners.clone(),
        max_in_flight: config.limits.max_in_flight,
        max_connections: config.limits.max_connections,
        revisions: revisions.clone(),
        probe_tx,
        metrics: metrics.clone(),
    };
    server.add_service(background_service("ferrum-reload", reload));

    let mut listener_handles = Vec::with_capacity(config.listeners.len());
    for (index, listener) in config.listeners.into_iter().enumerate() {
        let tls = match listener.protocol {
            ListenerProtocol::Http => None,
            ListenerProtocol::Https => {
                let references = listener
                    .tls
                    .as_ref()
                    .ok_or("HTTPS listener is missing TLS settings")?;
                Some(tls_acceptor(
                    references,
                    &format!("listeners[{index}].tls"),
                )?)
            }
        };

        let gateway = Gateway {
            listener: listener.name,
            default_port: if tls.is_some() { 443 } else { 80 },
            revisions: revisions.clone(),
            permits: permits.clone(),
            metrics: metrics.clone(),
            access_logger: access_logger.clone(),
        };
        let name = format!("ferrum-{}", gateway.listener);
        let mut options = HttpServerOptions::default();
        options.keepalive_request_limit = Some(1_000);
        options.h2_idle_timeout = Some(Duration::from_secs(60));
        let mut proxy = http_proxy(&server.configuration, gateway);
        proxy.server_options = Some(options);
        let service = BoundListener::bind(
            name,
            listener.bind,
            proxy,
            tls,
            connections.clone(),
            Some(drain.clone()),
        )?;
        listener_handles.push(server.add_service(service));
    }
    if let Some(address) = operations_address {
        let service = BoundListener::bind(
            "ferrum-operations".into(),
            address,
            Operations {
                metrics,
                revisions,
                permits: permits.clone(),
            },
            None,
            Arc::new(Semaphore::new(16)),
            None,
        )?;
        server
            .add_service(service)
            .add_dependencies(&listener_handles);
    }
    server.bootstrap();
    server.run(RunArgs {
        shutdown_signal: Box::new(DrainSignal {
            permits,
            capacity: config.limits.max_in_flight,
            stop_accepting,
        }),
    });
    Ok(())
}
