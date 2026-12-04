use std::{
    convert::Infallible,
    fmt,
    future::Future,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use ferrum_config::{config_digest, sha256_hex};
use ferrum_model::{AdminConfig, Config};
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Body, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::Semaphore,
};

use crate::{
    audit::{AuditRecord, AuditSink},
    redact::redact_config,
    service::{ConfigManager, ManagerError},
};

/// Produces the Prometheus text exposition for `GET /metrics`.
pub type MetricsFn = Arc<dyn Fn() -> String + Send + Sync>;

/// Request bodies the handler can read (hyper `Incoming`, `Full`, ...).
pub trait ReqBody:
    Body<Data: Send, Error: Into<Box<dyn std::error::Error + Send + Sync>>> + Send
{
}

impl<B> ReqBody for B where
    B: Body<Data: Send, Error: Into<Box<dyn std::error::Error + Send + Sync>>> + Send
{
}

const MAX_CONNECTIONS: usize = 64;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);
const MIN_TOKEN_BYTES: usize = 32;
const MAX_TOKEN_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminEndpoint {
    /// Must be a loopback address.
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

#[derive(Debug)]
pub enum AdminError {
    Config(String),
    Io(String),
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(m) => write!(f, "admin configuration error: {m}"),
            Self::Io(m) => write!(f, "admin I/O error: {m}"),
        }
    }
}

impl std::error::Error for AdminError {}

struct Inner {
    /// SHA-256 hex of the bearer token. Comparing digests keeps the compare
    /// constant-time regardless of the presented token's length.
    token_digest: String,
    endpoint: AdminEndpoint,
    max_body: usize,
    manager: Arc<dyn ConfigManager>,
    audit: Arc<dyn AuditSink>,
    metrics: Option<MetricsFn>,
    nonce: u64,
    counter: AtomicU64,
}

#[derive(Clone)]
pub struct AdminServer {
    inner: Arc<Inner>,
}

type Resp = Response<Full<Bytes>>;

impl AdminServer {
    /// Build from the `admin` config section. Fails closed: no usable token or a
    /// non-loopback bind means no server.
    pub fn from_config(
        config: &AdminConfig,
        manager: Arc<dyn ConfigManager>,
        audit: Arc<dyn AuditSink>,
        metrics: Option<MetricsFn>,
    ) -> Result<Self, AdminError> {
        if config.mtls.is_some() {
            return Err(AdminError::Config(
                "admin mTLS is not supported by this build; use loopback or a unix socket".into(),
            ));
        }
        let endpoint = match (&config.bind, &config.unix_socket) {
            (Some(addr), None) => AdminEndpoint::Tcp(*addr),
            #[cfg(unix)]
            (None, Some(path)) => AdminEndpoint::Unix(path.clone()),
            _ => {
                return Err(AdminError::Config(
                    "exactly one of admin.bind or admin.unixSocket is required".into(),
                ));
            }
        };
        let token = read_token(&config.auth_token_file)?;
        let max_body = usize::try_from(config.max_body_bytes).unwrap_or(usize::MAX);
        Self::new(token, endpoint, max_body, manager, audit, metrics)
    }

    pub fn new(
        token: Vec<u8>,
        endpoint: AdminEndpoint,
        max_body_bytes: usize,
        manager: Arc<dyn ConfigManager>,
        audit: Arc<dyn AuditSink>,
        metrics: Option<MetricsFn>,
    ) -> Result<Self, AdminError> {
        if token.len() < MIN_TOKEN_BYTES {
            return Err(AdminError::Config(format!(
                "admin token must be at least {MIN_TOKEN_BYTES} bytes"
            )));
        }
        if let AdminEndpoint::Tcp(addr) = &endpoint
            && !addr.ip().is_loopback()
        {
            return Err(AdminError::Config(
                "admin.bind must be a loopback address".into(),
            ));
        }
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ u64::from(std::process::id()) << 32;
        Ok(Self {
            inner: Arc::new(Inner {
                token_digest: sha256_hex(&token),
                endpoint,
                max_body: max_body_bytes,
                manager,
                audit,
                metrics,
                nonce,
                counter: AtomicU64::new(0),
            }),
        })
    }

    /// Bind the configured endpoint and serve until `shutdown` resolves.
    pub async fn run(&self, shutdown: impl Future<Output = ()> + Send) -> Result<(), AdminError> {
        match &self.inner.endpoint {
            AdminEndpoint::Tcp(addr) => {
                let listener = TcpListener::bind(addr)
                    .await
                    .map_err(|e| AdminError::Io(e.kind().to_string()))?;
                self.serve_tcp(listener, shutdown).await;
                Ok(())
            }
            #[cfg(unix)]
            AdminEndpoint::Unix(path) => {
                let listener = bind_unix(path)?;
                self.serve_unix(listener, shutdown).await;
                let _ = std::fs::remove_file(path);
                Ok(())
            }
        }
    }

    pub async fn serve_tcp(&self, listener: TcpListener, shutdown: impl Future<Output = ()>) {
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => return,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else { continue };
                    self.spawn_connection(stream, Some(peer.ip()), &permits);
                }
            }
        }
    }

    #[cfg(unix)]
    pub async fn serve_unix(
        &self,
        listener: tokio::net::UnixListener,
        shutdown: impl Future<Output = ()>,
    ) {
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                () = &mut shutdown => return,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    self.spawn_connection(stream, None, &permits);
                }
            }
        }
    }

    fn spawn_connection<S>(&self, stream: S, peer: Option<IpAddr>, permits: &Arc<Semaphore>)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        // Over the cap: drop the connection instead of queueing unbounded work.
        let Ok(permit) = Arc::clone(permits).try_acquire_owned() else {
            return;
        };
        let inner = Arc::clone(&self.inner);
        tokio::spawn(async move {
            let service = service_fn(move |req: Request<Incoming>| {
                let inner = Arc::clone(&inner);
                async move { Ok::<_, Infallible>(inner.handle(req, peer).await) }
            });
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_TIMEOUT);
            let connection = builder.serve_connection(TokioIo::new(stream), service);
            let _ = tokio::time::timeout(CONNECTION_TIMEOUT, connection).await;
            drop(permit);
        });
    }

    /// Handle one request without a socket (used by tests and embedders).
    pub async fn handle<B>(&self, req: Request<B>, peer: Option<IpAddr>) -> Response<Full<Bytes>>
    where
        B: ReqBody,
    {
        self.inner.handle(req, peer).await
    }
}

fn read_token(path: &std::path::Path) -> Result<Vec<u8>, AdminError> {
    use std::io::Read;
    let io = |e: std::io::Error| AdminError::Io(format!("auth token file: {}", e.kind()));
    let file = std::fs::File::open(path).map_err(io)?;
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() || meta.len() > MAX_TOKEN_BYTES {
        return Err(AdminError::Config(
            "auth token file must be a regular file of at most 4096 bytes".into(),
        ));
    }
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::mode(&meta) & 0o077 != 0 {
        return Err(AdminError::Config(
            "auth token file must not be accessible by group or others".into(),
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_TOKEN_BYTES)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes.pop();
    }
    Ok(bytes)
}

#[cfg(unix)]
fn bind_unix(path: &std::path::Path) -> Result<tokio::net::UnixListener, AdminError> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(path);
        } else {
            return Err(AdminError::Config(
                "admin.unixSocket exists and is not a socket".into(),
            ));
        }
    }
    let listener = tokio::net::UnixListener::bind(path)
        .map_err(|e| AdminError::Io(format!("unix socket: {}", e.kind())))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| AdminError::Io(format!("unix socket permissions: {}", e.kind())))?;
    Ok(listener)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct Ctx {
    request_id: String,
    actor: String,
}

impl Inner {
    fn next_request_id(&self) -> String {
        format!(
            "{:08x}-{:06x}",
            self.nonce & 0xffff_ffff,
            self.counter.fetch_add(1, Ordering::Relaxed) & 0xff_ffff
        )
    }

    fn audit(
        &self,
        ctx: &Ctx,
        action: &str,
        prior: Option<u64>,
        new: Option<u64>,
        digest: Option<String>,
        result: &str,
    ) {
        self.audit.record(AuditRecord {
            timestamp_ms: now_ms(),
            request_id: ctx.request_id.clone(),
            actor: ctx.actor.clone(),
            action: action.to_owned(),
            prior_revision: prior,
            new_revision: new,
            digest,
            result: result.to_owned(),
        });
    }

    async fn handle<B>(self: &Arc<Self>, req: Request<B>, peer: Option<IpAddr>) -> Resp
    where
        B: ReqBody,
    {
        let ctx = Ctx {
            request_id: self.next_request_id(),
            actor: match peer {
                Some(ip) => format!("token@{ip}"),
                None => "token@unix".to_owned(),
            },
        };
        let mut response = self.route(&ctx, req).await;
        if let Ok(value) = header::HeaderValue::from_str(&ctx.request_id) {
            response.headers_mut().insert("x-request-id", value);
        }
        response
    }

    async fn route<B>(self: &Arc<Self>, ctx: &Ctx, req: Request<B>) -> Resp
    where
        B: ReqBody,
    {
        let method = req.method().clone();
        let path = req.uri().path().to_owned();

        // Unauthenticated probes carry no configuration data.
        match path.as_str() {
            "/healthz" => {
                return match allow(&method, &[Method::GET, Method::HEAD], ctx) {
                    Some(r) => r,
                    None => json_resp(StatusCode::OK, &json!({"status": "ok"})),
                };
            }
            "/readyz" => {
                return match allow(&method, &[Method::GET, Method::HEAD], ctx) {
                    Some(r) => r,
                    None => {
                        let ready = self.manager.status().ready;
                        let status = if ready {
                            StatusCode::OK
                        } else {
                            StatusCode::SERVICE_UNAVAILABLE
                        };
                        json_resp(status, &json!({"ready": ready}))
                    }
                };
            }
            _ => {}
        }

        if let Err(denied) = self.authenticate(req.headers()) {
            let (status, code, message, result) = denied;
            self.audit(
                ctx,
                &format!("{method} {}", truncate(&path, 128)),
                None,
                None,
                None,
                result,
            );
            let mut r = error(ctx, status, code, message, None);
            if status == StatusCode::UNAUTHORIZED {
                r.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    header::HeaderValue::from_static("Bearer"),
                );
            }
            return r;
        }

        match path.as_str() {
            "/v1/config" => match method {
                Method::GET => self.get_config(),
                Method::PUT => self.put_config(ctx, req).await,
                _ => method_not_allowed(ctx, "GET, PUT"),
            },
            "/v1/config:validate" => match method {
                Method::POST => self.validate_config(ctx, req).await,
                _ => method_not_allowed(ctx, "POST"),
            },
            "/v1/config:rollback" => match method {
                Method::POST => self.rollback(ctx, req).await,
                _ => method_not_allowed(ctx, "POST"),
            },
            "/v1/status" => match method {
                Method::GET => self.status(),
                _ => method_not_allowed(ctx, "GET"),
            },
            "/metrics" => match method {
                Method::GET => match &self.metrics {
                    Some(metrics) => {
                        let body = metrics();
                        let mut r = Response::new(Full::new(Bytes::from(body)));
                        r.headers_mut().insert(
                            header::CONTENT_TYPE,
                            header::HeaderValue::from_static("text/plain; version=0.0.4"),
                        );
                        r
                    }
                    None => error(
                        ctx,
                        StatusCode::SERVICE_UNAVAILABLE,
                        "metrics_unavailable",
                        "no metrics exporter is attached",
                        None,
                    ),
                },
                _ => method_not_allowed(ctx, "GET"),
            },
            _ => error(
                ctx,
                StatusCode::NOT_FOUND,
                "not_found",
                "unknown path",
                None,
            ),
        }
    }

    /// 401: no/malformed credentials. 403: well-formed but wrong token.
    #[allow(clippy::type_complexity)]
    fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<(), (StatusCode, &'static str, &'static str, &'static str)> {
        let Some(value) = headers.get(header::AUTHORIZATION) else {
            return Err((
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "bearer token required",
                "unauthenticated",
            ));
        };
        let token = value
            .to_str()
            .ok()
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, t)| t.trim());
        let Some(token) = token.filter(|t| !t.is_empty()) else {
            return Err((
                StatusCode::UNAUTHORIZED,
                "unauthenticated",
                "expected an Authorization: Bearer header",
                "unauthenticated",
            ));
        };
        let presented = sha256_hex(token.as_bytes());
        if bool::from(presented.as_bytes().ct_eq(self.token_digest.as_bytes())) {
            Ok(())
        } else {
            Err((
                StatusCode::FORBIDDEN,
                "forbidden",
                "invalid admin token",
                "denied",
            ))
        }
    }

    fn get_config(&self) -> Resp {
        let view = self.manager.current();
        let mut r = json_resp(
            StatusCode::OK,
            &json!({"revision": view.revision, "config": redact_config(&view.config)}),
        );
        if let Ok(etag) = header::HeaderValue::from_str(&format!("\"{}\"", view.revision)) {
            r.headers_mut().insert(header::ETAG, etag);
        }
        r
    }

    fn status(&self) -> Resp {
        let s = self.manager.status();
        json_resp(
            StatusCode::OK,
            &json!({
                "committedRevision": s.committed_revision,
                "appliedRevision": s.applied_revision,
                "ready": s.ready,
                "retainedRevisions": s.retained_revisions,
                "persistence": s.persistence,
                "recoveredFromBackup": s.recovered_from_backup,
            }),
        )
    }

    async fn validate_config<B>(self: &Arc<Self>, ctx: &Ctx, req: Request<B>) -> Resp
    where
        B: ReqBody,
    {
        let current = self.manager.current().revision;
        let config = match self.read_config_body(ctx, req).await {
            Ok(c) => c,
            Err(r) => {
                self.audit(ctx, "validate", Some(current), None, None, "invalid");
                return r;
            }
        };
        let digest = config_digest(&config);
        let manager = Arc::clone(&self.manager);
        let outcome = run_blocking(move || manager.validate(&config))
            .await
            .and_then(|r| r);
        match outcome {
            Ok(()) => {
                self.audit(
                    ctx,
                    "validate",
                    Some(current),
                    None,
                    Some(digest.clone()),
                    "ok",
                );
                json_resp(StatusCode::OK, &json!({"valid": true, "digest": digest}))
            }
            Err(e) => {
                self.audit(
                    ctx,
                    "validate",
                    Some(current),
                    None,
                    Some(digest),
                    result_of(&e),
                );
                manager_error(ctx, &e)
            }
        }
    }

    async fn put_config<B>(self: &Arc<Self>, ctx: &Ctx, req: Request<B>) -> Resp
    where
        B: ReqBody,
    {
        let expected = match parse_if_match(req.headers(), ctx) {
            Ok(n) => n,
            Err(r) => return r,
        };
        let config = match self.read_config_body(ctx, req).await {
            Ok(c) => c,
            Err(r) => {
                self.audit(ctx, "apply", Some(expected), None, None, "invalid");
                return r;
            }
        };
        let digest = config_digest(&config);
        let manager = Arc::clone(&self.manager);
        let outcome = run_blocking(move || manager.apply(expected, config))
            .await
            .and_then(|r| r);
        self.finish_write(ctx, "apply", expected, Some(digest), outcome)
    }

    async fn rollback<B>(self: &Arc<Self>, ctx: &Ctx, req: Request<B>) -> Resp
    where
        B: ReqBody,
    {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        struct Body_ {
            target_revision: u64,
        }
        let expected = match parse_if_match(req.headers(), ctx) {
            Ok(n) => n,
            Err(r) => return r,
        };
        let bytes = match self.read_body(ctx, req).await {
            Ok(b) => b,
            Err(r) => return r,
        };
        let target = match serde_json::from_slice::<Body_>(&bytes) {
            Ok(b) => b.target_revision,
            Err(_) => {
                self.audit(ctx, "rollback", Some(expected), None, None, "invalid");
                return error(
                    ctx,
                    StatusCode::BAD_REQUEST,
                    "invalid_body",
                    "expected JSON {\"targetRevision\": <number>}",
                    Some("targetRevision"),
                );
            }
        };
        let manager = Arc::clone(&self.manager);
        let outcome = run_blocking(move || manager.rollback(expected, target))
            .await
            .and_then(|r| r);
        self.finish_write(ctx, "rollback", expected, None, outcome)
    }

    fn finish_write(
        &self,
        ctx: &Ctx,
        action: &str,
        expected: u64,
        digest: Option<String>,
        outcome: Result<crate::service::Applied, ManagerError>,
    ) -> Resp {
        match outcome {
            Ok(applied) => {
                self.audit(
                    ctx,
                    action,
                    Some(applied.previous_revision),
                    Some(applied.revision),
                    Some(applied.digest.clone()),
                    "ok",
                );
                json_resp(
                    StatusCode::OK,
                    &json!({
                        "revision": applied.revision,
                        "previousRevision": applied.previous_revision,
                        "digest": applied.digest,
                    }),
                )
            }
            Err(e) => {
                self.audit(ctx, action, Some(expected), None, digest, result_of(&e));
                manager_error(ctx, &e)
            }
        }
    }

    async fn read_body<B>(&self, ctx: &Ctx, req: Request<B>) -> Result<Bytes, Resp>
    where
        B: ReqBody,
    {
        let too_large = || {
            error(
                ctx,
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                &format!("body exceeds {} bytes", self.max_body),
                None,
            )
        };
        if let Some(len) = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            && len > self.max_body as u64
        {
            return Err(too_large());
        }
        let (_, body) = req.into_parts();
        match Limited::new(body, self.max_body).collect().await {
            Ok(collected) => Ok(collected.to_bytes()),
            Err(e)
                if e.downcast_ref::<http_body_util::LengthLimitError>()
                    .is_some() =>
            {
                Err(too_large())
            }
            Err(_) => Err(error(
                ctx,
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "could not read request body",
                None,
            )),
        }
    }

    /// 415 for odd content types, 400 for syntax errors, 422 for schema/semantic errors.
    async fn read_config_body<B>(&self, ctx: &Ctx, req: Request<B>) -> Result<Config, Resp>
    where
        B: ReqBody,
    {
        let json_body = match req.headers().get(header::CONTENT_TYPE) {
            None => false,
            Some(v) => {
                let v = v.to_str().unwrap_or("").to_ascii_lowercase();
                let essence = v.split(';').next().unwrap_or("").trim().to_owned();
                match essence.as_str() {
                    "application/json" => true,
                    "application/yaml" | "application/x-yaml" | "text/yaml" => false,
                    _ => {
                        return Err(error(
                            ctx,
                            StatusCode::UNSUPPORTED_MEDIA_TYPE,
                            "unsupported_media_type",
                            "use application/json or application/yaml",
                            None,
                        ));
                    }
                }
            }
        };
        let bytes = self.read_body(ctx, req).await?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Err(error(
                ctx,
                StatusCode::BAD_REQUEST,
                "empty_body",
                "a configuration document is required",
                None,
            ));
        }
        if json_body && serde_json::from_slice::<serde::de::IgnoredAny>(&bytes).is_err() {
            return Err(error(
                ctx,
                StatusCode::BAD_REQUEST,
                "invalid_syntax",
                "body is not valid JSON",
                None,
            ));
        }
        let bytes = bytes.to_vec();
        let parsed = match run_blocking(move || ferrum_config::parse(&bytes)).await {
            Ok(parsed) => parsed,
            Err(e) => return Err(manager_error(ctx, &e)),
        };
        match parsed {
            Ok(config) => Ok(config),
            Err(e) => {
                let text = e.to_string();
                let syntax = e.field() == "$"
                    && [
                        "invalid YAML",
                        "UTF-8",
                        "exactly one YAML",
                        "merge keys",
                        "exceeds",
                    ]
                    .iter()
                    .any(|needle| text.contains(needle));
                if syntax {
                    Err(error(
                        ctx,
                        StatusCode::BAD_REQUEST,
                        "invalid_syntax",
                        &text,
                        None,
                    ))
                } else {
                    Err(error(
                        ctx,
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "invalid_config",
                        &text,
                        Some(e.field()),
                    ))
                }
            }
        }
    }
}

/// Run blocking work (file I/O, OpenSSL) off the async threads.
async fn run_blocking<R: Send + 'static>(
    work: impl FnOnce() -> R + Send + 'static,
) -> Result<R, ManagerError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| ManagerError::Internal("admin worker failed".into()))
}

fn result_of(error: &ManagerError) -> &'static str {
    match error {
        ManagerError::Invalid { .. } => "invalid",
        ManagerError::Conflict { .. } => "conflict",
        ManagerError::NotRetained(_) => "not_found",
        ManagerError::Unavailable(_) => "unavailable",
        ManagerError::Internal(_) => "error",
    }
}

fn manager_error(ctx: &Ctx, error_: &ManagerError) -> Resp {
    match error_ {
        ManagerError::Invalid { field, message } => error(
            ctx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            message,
            Some(field),
        ),
        ManagerError::Conflict { .. } => error(
            ctx,
            StatusCode::PRECONDITION_FAILED,
            "revision_conflict",
            &error_.to_string(),
            None,
        ),
        ManagerError::NotRetained(_) => error(
            ctx,
            StatusCode::NOT_FOUND,
            "revision_not_retained",
            &error_.to_string(),
            Some("targetRevision"),
        ),
        ManagerError::Unavailable(m) => error(
            ctx,
            StatusCode::SERVICE_UNAVAILABLE,
            "apply_unavailable",
            m,
            None,
        ),
        ManagerError::Internal(_) => error(
            ctx,
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "internal error",
            None,
        ),
    }
}

/// If-Match must carry the revision number, bare or as a (weak) quoted entity tag.
fn parse_if_match(headers: &HeaderMap, ctx: &Ctx) -> Result<u64, Resp> {
    let Some(value) = headers.get(header::IF_MATCH) else {
        return Err(error(
            ctx,
            StatusCode::PRECONDITION_REQUIRED,
            "precondition_required",
            "If-Match with the expected revision is required",
            Some("If-Match"),
        ));
    };
    value
        .to_str()
        .ok()
        .map(|v| v.trim().trim_start_matches("W/").trim_matches('"'))
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or_else(|| {
            error(
                ctx,
                StatusCode::BAD_REQUEST,
                "invalid_if_match",
                "If-Match must be a revision number such as \"3\"",
                Some("If-Match"),
            )
        })
}

fn allow(method: &Method, allowed: &[Method], ctx: &Ctx) -> Option<Resp> {
    if allowed.contains(method) {
        None
    } else {
        Some(method_not_allowed(ctx, "GET, HEAD"))
    }
}

fn method_not_allowed(ctx: &Ctx, allow: &'static str) -> Resp {
    let mut r = error(
        ctx,
        StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "method not allowed for this path",
        None,
    );
    r.headers_mut()
        .insert(header::ALLOW, header::HeaderValue::from_static(allow));
    r
}

fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn json_resp(status: StatusCode, value: &Value) -> Resp {
    let body = serde_json::to_vec(value).unwrap_or_default();
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = status;
    let headers = r.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    r
}

/// The documented envelope: {code, message, field, requestId}.
fn error(ctx: &Ctx, status: StatusCode, code: &str, message: &str, field: Option<&str>) -> Resp {
    json_resp(
        status,
        &json!({
            "code": code,
            "message": truncate(message, 1024),
            "field": field,
            "requestId": ctx.request_id,
        }),
    )
}
