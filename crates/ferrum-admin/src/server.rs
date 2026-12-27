use std::{
    collections::HashMap,
    convert::Infallible,
    fmt,
    future::Future,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use ferrum_config::{config_digest, sha256_hex};
use ferrum_model::{AdminConfig, AdminIdentity, AdminMtls, AdminRole, Config};
use ferrum_tenancy::TenantId;
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Body, body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use openssl::{
    nid::Nid,
    pkey::PKey,
    ssl::{Ssl, SslAcceptor, SslMethod, SslVerifyMode},
    x509::{X509, X509PurposeId},
};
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
    redact::{redact_config, restore_redacted},
    service::{ConfigManager, ManagerError},
    tenant_http::tenants_subpath,
    tenants::{AuditRings, TenantService},
    throttle::Throttle,
};

/// Produces the Prometheus text exposition for `GET /metrics`.
pub type MetricsFn = Arc<dyn Fn() -> String + Send + Sync>;

/// `(status, code, message, audit result)` of a refused credential.
type Denial = (StatusCode, &'static str, &'static str, &'static str);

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
use crate::tenant_tokens::{MIN_TOKEN_BYTES, TokenEvent, TokenTable, read_token_file};
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PEM_BYTES: u64 = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminEndpoint {
    /// Must be a loopback address.
    Tcp(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

/// TLS server settings for a remote admin endpoint: the server certificate, the CA that client
/// certificates must chain to, and the identity-to-role table (RBAC).
pub struct AdminTls {
    acceptor: SslAcceptor,
    identities: HashMap<String, (AdminRole, Option<TenantId>)>,
}

/// Whom a request acts for (v0.4 design section 2.2). Derived from the authenticated
/// credential, never from the request: `Platform` may call everything, `Tenant(t)` only
/// `/v1/tenants/{t}/...`, `/healthz` and `/readyz`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminScope {
    Platform,
    Tenant(TenantId),
}

impl AdminScope {
    fn label(&self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Tenant(_) => "tenant",
        }
    }
}

impl fmt::Debug for AdminTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminTls")
            .field("identities", &self.identities.len())
            .finish_non_exhaustive()
    }
}

fn read_pem(path: &std::path::Path, what: &str) -> Result<Vec<u8>, AdminError> {
    use std::io::Read;
    let io = |e: std::io::Error| AdminError::Io(format!("{what}: {}", e.kind()));
    let file = std::fs::File::open(path).map_err(io)?;
    let mut bytes = Vec::new();
    file.take(MAX_PEM_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 > MAX_PEM_BYTES {
        return Err(AdminError::Config(format!("{what} is too large")));
    }
    Ok(bytes)
}

impl AdminTls {
    /// Read the PEM files named by `admin.mtls`.
    pub fn from_config(mtls: &AdminMtls) -> Result<Self, AdminError> {
        Self::new(
            &read_pem(&mtls.cert_file, "admin.mtls.certFile")?,
            &read_pem(&mtls.key_file, "admin.mtls.keyFile")?,
            &read_pem(&mtls.client_ca_file, "admin.mtls.clientCaFile")?,
            &mtls.identities,
        )
    }

    /// Build from PEM bytes. Fails closed: no identity, no client CA or an unusable
    /// certificate means no server. Client certificates are mandatory (`FAIL_IF_NO_PEER_CERT`)
    /// and must chain to `client_ca_pem` and be valid for the TLS client purpose (an extended
    /// key usage that excludes `clientAuth`, such as a server-only certificate, is refused);
    /// expired or untrusted certificates never complete the handshake. There is no CRL or OCSP
    /// support: revoke an identity by removing it from `admin.mtls.identities` or by rotating
    /// the client CA.
    pub fn new(
        cert_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: &[u8],
        identities: &[AdminIdentity],
    ) -> Result<Self, AdminError> {
        let config = |what: &str| AdminError::Config(format!("admin.mtls: {what}"));
        if identities.is_empty() {
            return Err(config("identities are required (fail closed)"));
        }
        let chain = X509::stack_from_pem(cert_pem).map_err(|_| config("invalid certFile"))?;
        let mut chain = chain.into_iter();
        let leaf = chain
            .next()
            .ok_or_else(|| config("certFile has no certificate"))?;
        let key = PKey::private_key_from_pem(key_pem).map_err(|_| config("invalid keyFile"))?;
        let cas =
            X509::stack_from_pem(client_ca_pem).map_err(|_| config("invalid clientCaFile"))?;
        if cas.is_empty() {
            return Err(config("clientCaFile has no certificate"));
        }
        let ssl = |_| config("TLS setup failed");
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).map_err(ssl)?;
        builder.set_certificate(&leaf).map_err(ssl)?;
        for intermediate in chain {
            builder.add_extra_chain_cert(intermediate).map_err(ssl)?;
        }
        builder.set_private_key(&key).map_err(ssl)?;
        builder
            .check_private_key()
            .map_err(|_| config("keyFile does not match certFile"))?;
        for ca in cas {
            builder.cert_store_mut().add_cert(ca).map_err(ssl)?;
        }
        builder.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        builder.set_verify_depth(4);
        builder
            .verify_param_mut()
            .set_purpose(X509PurposeId::SSL_CLIENT)
            .map_err(ssl)?;
        let mut table = HashMap::new();
        for identity in identities {
            let tenant = identity
                .tenant
                .as_deref()
                .map(TenantId::parse)
                .transpose()
                .map_err(|_| config("identity tenant is not a valid tenant id"))?;
            if table
                .insert(identity.subject.clone(), (identity.role, tenant))
                .is_some()
            {
                return Err(config("duplicate identity subject"));
            }
        }
        Ok(Self {
            acceptor: builder.build(),
            identities: table,
        })
    }

    /// Identity of a verified client certificate. Candidates are its SAN entries (DNS, URI,
    /// email) and subject CN, matched exactly. When several match, the LEAST privileged role
    /// wins. A verified certificate that matches nothing is unmapped (every request: 403).
    fn identity_of(&self, cert: &X509) -> ClientIdentity {
        let mut candidates: Vec<String> = Vec::new();
        if let Some(names) = cert.subject_alt_names() {
            for name in names.iter().take(64) {
                for text in [name.dnsname(), name.uri(), name.email()]
                    .into_iter()
                    .flatten()
                {
                    candidates.push(text.to_owned());
                }
            }
        }
        for entry in cert.subject_name().entries_by_nid(Nid::COMMONNAME).take(4) {
            if let Ok(text) = std::str::from_utf8(entry.data().as_slice()) {
                candidates.push(text.to_owned());
            }
        }
        // A subject with control characters (for example an embedded NUL) never matches.
        candidates.retain(|c| !c.chars().any(char::is_control));
        let mut best: Option<(&str, AdminRole)> = None;
        // Scope of the first match; a later match with a different scope makes the identity
        // ambiguous (every request: 403).
        let mut scope: Option<Option<&TenantId>> = None;
        let mut mixed = false;
        for candidate in &candidates {
            if let Some((role, tenant)) = self.identities.get(candidate.as_str()) {
                match scope {
                    None => scope = Some(tenant.as_ref()),
                    Some(first) if first != tenant.as_ref() => mixed = true,
                    Some(_) => {}
                }
                match (best, role) {
                    (None, _) | (Some((_, AdminRole::Write)), AdminRole::ReadOnly) => {
                        best = Some((candidate.as_str(), *role));
                    }
                    _ => {}
                }
            }
        }
        match best {
            Some((subject, role)) => ClientIdentity {
                actor: format!("mtls:{}", truncate(subject, 128)),
                subject: Some(truncate(subject, 128)),
                role: Some(role),
                tenant: scope.flatten().cloned(),
                mixed,
            },
            None => ClientIdentity {
                actor: format!(
                    "mtls:unmapped:{}",
                    truncate(candidates.first().map_or("no-subject", String::as_str), 128)
                ),
                subject: None,
                role: None,
                tenant: None,
                mixed: false,
            },
        }
    }

    /// Does any identity entry carry a tenant scope?
    fn has_tenant_identity(&self) -> bool {
        self.identities.values().any(|(_, tenant)| tenant.is_some())
    }

    fn tenant_ids(&self) -> impl Iterator<Item = &TenantId> {
        self.identities.values().filter_map(|(_, t)| t.as_ref())
    }
}

/// Who the TLS layer says is calling.
#[derive(Debug, Clone)]
struct ClientIdentity {
    actor: String,
    /// Matched identity subject (for tenant-scoped actors).
    subject: Option<String>,
    /// `None`: certificate verified but not mapped to a role.
    role: Option<AdminRole>,
    /// Tenant scope of the identity entry (`None`: platform).
    tenant: Option<TenantId>,
    /// Entries of different scopes matched the same certificate.
    mixed: bool,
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

/// Tenant bearer tokens (SHA-256 digests) and the service behind `/v1/tenants/...`.
pub(crate) struct TenancyRt {
    pub(crate) service: Arc<TenantService>,
    tokens: Mutex<TokenTable>,
    pub(crate) rings: AuditRings,
}

/// What `AdminServer` needs to run in multi-tenant mode: the service and the bearer token of
/// every tenant that has its own (tenant id, token bytes).
pub struct TenancyAuth {
    pub service: Arc<TenantService>,
    pub tokens: Vec<(String, Vec<u8>)>,
}

pub(crate) struct Inner {
    /// SHA-256 hex of the bearer token. Comparing digests keeps the compare
    /// constant-time regardless of the presented token's length.
    token_digest: String,
    pub(crate) tenancy: Option<TenancyRt>,
    endpoint: AdminEndpoint,
    tls: Option<AdminTls>,
    throttle: Mutex<Throttle>,
    pub(crate) max_body: usize,
    pub(crate) manager: Arc<dyn ConfigManager>,
    audit: Arc<dyn AuditSink>,
    pub(crate) metrics: Option<MetricsFn>,
    nonce: u64,
    counter: AtomicU64,
    /// Bounds the audit records written for failed TLS handshakes.
    handshake_audit: Mutex<HandshakeAudit>,
}

/// At most `HANDSHAKE_AUDIT_PER_SEC` handshake-denial records per second; the rest are counted
/// and reported on the next record, so an unauthenticated client cannot grow the audit log.
const HANDSHAKE_AUDIT_PER_SEC: u32 = 10;

struct HandshakeAudit {
    window: Instant,
    written: u32,
    suppressed: u64,
}

#[derive(Clone)]
pub struct AdminServer {
    inner: Arc<Inner>,
}

pub(crate) type Resp = Response<Full<Bytes>>;

impl AdminServer {
    /// Build from the `admin` config section. Fails closed: no usable token or a
    /// non-loopback bind means no server.
    pub fn from_config(
        config: &AdminConfig,
        manager: Arc<dyn ConfigManager>,
        audit: Arc<dyn AuditSink>,
        metrics: Option<MetricsFn>,
    ) -> Result<Self, AdminError> {
        Self::from_config_with_tenancy(config, manager, audit, metrics, None)
    }

    /// [`from_config`](Self::from_config) in multi-tenant mode: the bearer token of every tenant
    /// that declares a `tokenFile` is read here at start-up (a missing or unusable file is a
    /// start-up error). Afterwards the table follows the platform configuration and the files:
    /// see `tenant_tokens`.
    pub fn from_config_with_tenancy(
        config: &AdminConfig,
        manager: Arc<dyn ConfigManager>,
        audit: Arc<dyn AuditSink>,
        metrics: Option<MetricsFn>,
        tenancy: Option<Arc<TenantService>>,
    ) -> Result<Self, AdminError> {
        let tls = config
            .mtls
            .as_ref()
            .map(AdminTls::from_config)
            .transpose()
            .map_err(|e| AdminError::Config(format!("admin mTLS is unusable: {e}")))?;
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
        let tenancy = match tenancy {
            Some(service) => {
                let mut tokens = Vec::new();
                for (id, file) in service.token_files() {
                    tokens.push((id, read_token(&file)?));
                }
                Some(TenancyAuth { service, tokens })
            }
            None => None,
        };
        Self::new_with_tenancy(
            token, endpoint, max_body, manager, audit, metrics, tls, tenancy,
        )
    }

    /// Loopback or unix-socket server authenticated by the bearer token alone.
    pub fn new(
        token: Vec<u8>,
        endpoint: AdminEndpoint,
        max_body_bytes: usize,
        manager: Arc<dyn ConfigManager>,
        audit: Arc<dyn AuditSink>,
        metrics: Option<MetricsFn>,
    ) -> Result<Self, AdminError> {
        Self::new_with_tls(
            token,
            endpoint,
            max_body_bytes,
            manager,
            audit,
            metrics,
            None,
        )
    }

    /// With `tls`, the endpoint speaks TLS and requires a client certificate that maps to a
    /// role; a non-loopback bind is only accepted with it.
    pub fn new_with_tls(
        token: Vec<u8>,
        endpoint: AdminEndpoint,
        max_body_bytes: usize,
        manager: Arc<dyn ConfigManager>,
        audit: Arc<dyn AuditSink>,
        metrics: Option<MetricsFn>,
        tls: Option<AdminTls>,
    ) -> Result<Self, AdminError> {
        Self::new_with_tenancy(
            token,
            endpoint,
            max_body_bytes,
            manager,
            audit,
            metrics,
            tls,
            None,
        )
    }

    /// Everything above plus, with `tenancy`, the multi-tenant surface (`/v1/tenants/...`),
    /// tenant tokens and tenant-scoped identities.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_tenancy(
        token: Vec<u8>,
        endpoint: AdminEndpoint,
        max_body_bytes: usize,
        manager: Arc<dyn ConfigManager>,
        audit: Arc<dyn AuditSink>,
        metrics: Option<MetricsFn>,
        tls: Option<AdminTls>,
        tenancy: Option<TenancyAuth>,
    ) -> Result<Self, AdminError> {
        if token.len() < MIN_TOKEN_BYTES {
            return Err(AdminError::Config(format!(
                "admin token must be at least {MIN_TOKEN_BYTES} bytes"
            )));
        }
        if let AdminEndpoint::Tcp(addr) = &endpoint
            && !addr.ip().is_loopback()
            && tls.is_none()
        {
            return Err(AdminError::Config(
                "admin.bind must be a loopback address unless admin.mtls is configured".into(),
            ));
        }
        #[cfg(unix)]
        if matches!(endpoint, AdminEndpoint::Unix(_)) && tls.is_some() {
            return Err(AdminError::Config(
                "admin.mtls requires admin.bind, not a unix socket".into(),
            ));
        }
        let token_digest = sha256_hex(&token);
        let tenancy = match tenancy {
            Some(auth) => {
                let config = |what: String| AdminError::Config(format!("admin tenancy: {what}"));
                let mut tokens: Vec<(TenantId, String)> = Vec::new();
                for (id, bytes) in &auth.tokens {
                    let tenant = TenantId::parse(id)
                        .map_err(|_| config(format!("invalid tenant id {id:?}")))?;
                    if bytes.len() < MIN_TOKEN_BYTES {
                        return Err(config(format!(
                            "the token of tenant {id} must be at least {MIN_TOKEN_BYTES} bytes"
                        )));
                    }
                    let digest = sha256_hex(bytes);
                    // Platform and tenant tokens must all differ: a token selects its scope.
                    if digest == token_digest || tokens.iter().any(|(_, d)| *d == digest) {
                        return Err(config(
                            "the platform token and every tenant token must be distinct".into(),
                        ));
                    }
                    tokens.push((tenant, digest));
                }
                if let Some(tls) = &tls {
                    for tenant in tls.tenant_ids() {
                        if !auth.service.tenant_exists(tenant.as_str()) {
                            return Err(config(format!(
                                "identity names unknown tenant {}",
                                tenant.as_str()
                            )));
                        }
                    }
                }
                let table = TokenTable::new(&auth.service, token_digest.clone(), tokens);
                Some(TenancyRt {
                    service: auth.service,
                    tokens: Mutex::new(table),
                    rings: AuditRings::new(),
                })
            }
            None => {
                if tls.as_ref().is_some_and(AdminTls::has_tenant_identity) {
                    return Err(AdminError::Config(
                        "admin.mtls identities with a tenant need a tenancy section".into(),
                    ));
                }
                None
            }
        };
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ u64::from(std::process::id()) << 32;
        Ok(Self {
            inner: Arc::new(Inner {
                token_digest,
                tenancy,
                endpoint,
                tls,
                throttle: Mutex::new(Throttle::default()),
                max_body: max_body_bytes,
                manager,
                audit,
                metrics,
                nonce,
                counter: AtomicU64::new(0),
                handshake_audit: Mutex::new(HandshakeAudit {
                    window: Instant::now(),
                    written: 0,
                    suppressed: 0,
                }),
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
            let _permit = permit;
            let Some(tls) = &inner.tls else {
                inner.serve(stream, peer, None).await;
                return;
            };
            let accepted = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
                let ssl = Ssl::new(tls.acceptor.context()).map_err(drop)?;
                let mut secured = tokio_openssl::SslStream::new(ssl, stream).map_err(drop)?;
                Pin::new(&mut secured).accept().await.map_err(drop)?;
                Ok::<_, ()>(secured)
            })
            .await;
            match accepted {
                Ok(Ok(secured)) => {
                    let identity = secured.ssl().peer_certificate().map_or_else(
                        || ClientIdentity {
                            actor: "mtls:no-certificate".to_owned(),
                            subject: None,
                            role: None,
                            tenant: None,
                            mixed: false,
                        },
                        |cert| tls.identity_of(&cert),
                    );
                    inner.serve(secured, peer, Some(identity)).await;
                }
                // No/untrusted/expired client certificate, or a non-TLS client: never reaches
                // the HTTP layer. Recorded so operators can see probing.
                _ => {
                    let ctx = Ctx {
                        request_id: inner.next_request_id(),
                        actor: match peer {
                            Some(ip) => format!("tls-rejected@{ip}"),
                            None => "tls-rejected".to_owned(),
                        },
                        who: "tls-rejected".to_owned(),
                        cert_subject: None,
                        peer_text: String::new(),
                        role: AdminRole::ReadOnly,
                        unmapped: true,
                        mixed: false,
                        source: peer,
                        scope: None,
                    };
                    let suppressed = {
                        let mut gate = inner
                            .handshake_audit
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if gate.window.elapsed() >= Duration::from_secs(1) {
                            gate.window = Instant::now();
                            gate.written = 0;
                        }
                        if gate.written < HANDSHAKE_AUDIT_PER_SEC {
                            gate.written += 1;
                            Some(std::mem::take(&mut gate.suppressed))
                        } else {
                            gate.suppressed = gate.suppressed.saturating_add(1);
                            None
                        }
                    };
                    if let Some(suppressed) = suppressed {
                        let result = if suppressed == 0 {
                            "denied".to_owned()
                        } else {
                            format!("denied (+{suppressed} suppressed)")
                        };
                        inner.audit(&ctx, "tls_handshake", None, None, None, &result);
                    }
                }
            }
        });
    }

    /// Handle one request without a socket (used by tests and embedders).
    pub async fn handle<B>(&self, req: Request<B>, peer: Option<IpAddr>) -> Response<Full<Bytes>>
    where
        B: ReqBody,
    {
        self.inner.handle(req, peer, None).await
    }
}

fn read_token(path: &std::path::Path) -> Result<Vec<u8>, AdminError> {
    read_token_file(path).map(|(bytes, _)| bytes).map_err(|e| {
        if e.starts_with("token file:") {
            AdminError::Io(format!("auth {e}"))
        } else {
            AdminError::Config(format!("auth {e}"))
        }
    })
}

#[cfg(unix)]
fn bind_unix(path: &std::path::Path) -> Result<tokio::net::UnixListener, AdminError> {
    bind_unix_with(path, |_| {})
}

/// Bind `path` so that it is never reachable with looser permissions than 0600, not even for an
/// instant. The socket is created inside a fresh directory that only the owner can enter
/// (mode 0700, set at creation), restricted to 0600, and only then renamed to its final name
/// (an atomic replace). Doing `bind` followed by `chmod` instead leaves a window in which the
/// socket carries the process umask (typically world-connectable). No `umask` call is needed,
/// which keeps the process-wide umask untouched.
///
/// `staged` runs after the bind and before the permissions are tightened, with the staging
/// path; tests use it to inspect the window.
#[cfg(unix)]
fn bind_unix_with(
    path: &std::path::Path,
    staged: impl FnOnce(&std::path::Path),
) -> Result<tokio::net::UnixListener, AdminError> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
    let io = |what: &'static str| {
        move |e: std::io::Error| AdminError::Io(format!("{what}: {}", e.kind()))
    };
    let (Some(parent), Some(_)) = (path.parent(), path.file_name()) else {
        return Err(AdminError::Config(
            "admin.unixSocket needs a directory and a file name".into(),
        ));
    };
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            let _ = std::fs::remove_file(path);
        } else {
            return Err(AdminError::Config(
                "admin.unixSocket exists and is not a socket".into(),
            ));
        }
    }
    let parent = if parent.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        parent
    };
    // Short names: `sun_path` is only ~104 bytes and the staging path is longer than the
    // final one. A name clash (another process) just retries with a different suffix.
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos())
        ^ std::process::id();
    let mut created = None;
    for _ in 0..8 {
        let candidate = parent.join(format!(".f{:06x}", seed & 0xff_ffff));
        match std::fs::DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                created = Some(candidate);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            }
            Err(e) => return Err(io("unix socket staging directory")(e)),
        }
    }
    let stage_dir = created
        .ok_or_else(|| AdminError::Io("unix socket staging directory: name clash".into()))?;
    let result = (|| {
        let staging = stage_dir.join("s");
        let listener = tokio::net::UnixListener::bind(&staging).map_err(|e| {
            if e.kind() == std::io::ErrorKind::InvalidInput {
                AdminError::Config("admin.unixSocket path is too long for a unix socket".into())
            } else {
                io("unix socket")(e)
            }
        })?;
        staged(&staging);
        std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o600))
            .map_err(io("unix socket permissions"))?;
        std::fs::rename(&staging, path).map_err(io("unix socket publish"))?;
        Ok(listener)
    })();
    let _ = std::fs::remove_dir(&stage_dir);
    result
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone)]
pub(crate) struct Ctx {
    pub(crate) request_id: String,
    actor: String,
    /// `token` or `mtls:<subject>`.
    who: String,
    cert_subject: Option<String>,
    peer_text: String,
    pub(crate) role: AdminRole,
    /// TLS client certificate verified but not mapped to a role.
    unmapped: bool,
    /// The certificate matched identity entries of different scopes.
    mixed: bool,
    source: Option<IpAddr>,
    /// Known up front for certificate identities, after authentication otherwise.
    pub(crate) scope: Option<AdminScope>,
}

impl Ctx {
    /// `<who>@<peer>`; in a tenant scope `tenant:<id>:cert:<subject>@<peer>` or
    /// `tenant:<id>:token@<peer>`.
    fn actor_for(&self, scope: Option<&AdminScope>) -> String {
        match (scope, &self.cert_subject) {
            (Some(AdminScope::Tenant(t)), Some(subject)) => {
                format!("tenant:{}:cert:{subject}@{}", t.as_str(), self.peer_text)
            }
            (Some(AdminScope::Tenant(t)), None) => {
                format!("tenant:{}:token@{}", t.as_str(), self.peer_text)
            }
            _ => format!("{}@{}", self.who, self.peer_text),
        }
    }

    fn scoped(&self, scope: AdminScope) -> Self {
        let mut ctx = self.clone();
        ctx.actor = ctx.actor_for(Some(&scope));
        ctx.scope = Some(scope);
        ctx
    }

    /// The caller's tenant, when it acts in a tenant scope.
    pub(crate) fn scope_tenant(&self) -> Option<&str> {
        match &self.scope {
            Some(AdminScope::Tenant(t)) => Some(t.as_str()),
            _ => None,
        }
    }
}

impl Inner {
    async fn serve<S>(
        self: &Arc<Self>,
        stream: S,
        peer: Option<IpAddr>,
        identity: Option<ClientIdentity>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let inner = Arc::clone(self);
        let service = service_fn(move |req: Request<Incoming>| {
            let inner = Arc::clone(&inner);
            let identity = identity.clone();
            async move { Ok::<_, Infallible>(inner.handle(req, peer, identity).await) }
        });
        let mut builder = hyper::server::conn::http1::Builder::new();
        builder
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_TIMEOUT);
        let connection = builder.serve_connection(TokioIo::new(stream), service);
        let _ = tokio::time::timeout(CONNECTION_TIMEOUT, connection).await;
    }

    fn next_request_id(&self) -> String {
        format!(
            "{:08x}-{:06x}",
            self.nonce & 0xffff_ffff,
            self.counter.fetch_add(1, Ordering::Relaxed) & 0xff_ffff
        )
    }

    pub(crate) fn audit(
        &self,
        ctx: &Ctx,
        action: &str,
        prior: Option<u64>,
        new: Option<u64>,
        digest: Option<String>,
        result: &str,
    ) {
        self.audit_for(ctx, ctx.scope_tenant(), action, prior, new, digest, result);
    }

    /// Audit a call that concerns `tenant` (an existing tenant, so the per-tenant ring stays
    /// bounded by the tenant count). `tenant`/`scope` are written in tenancy mode only, so
    /// single-tenant audit lines are unchanged.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn audit_for(
        &self,
        ctx: &Ctx,
        tenant: Option<&str>,
        action: &str,
        prior: Option<u64>,
        new: Option<u64>,
        digest: Option<String>,
        result: &str,
    ) {
        let record = AuditRecord {
            timestamp_ms: now_ms(),
            request_id: ctx.request_id.clone(),
            actor: ctx.actor.clone(),
            action: action.to_owned(),
            prior_revision: prior,
            new_revision: new,
            digest,
            result: result.to_owned(),
            tenant: self.tenancy.as_ref().and(tenant).map(str::to_owned),
            scope: self
                .tenancy
                .as_ref()
                .and(ctx.scope.as_ref())
                .map(|s| s.label().to_owned()),
        };
        if let (Some(rt), Some(tenant)) = (&self.tenancy, &record.tenant)
            && rt.service.tenant_exists(tenant)
        {
            rt.rings.push(tenant, record.clone());
        }
        self.audit.record(record);
    }

    /// Record tenant token table changes (system actor; no secret, only the tenant and a reason).
    fn audit_token_events(&self, events: &[TokenEvent]) {
        for event in events {
            let record = AuditRecord {
                timestamp_ms: now_ms(),
                request_id: "-".to_owned(),
                actor: "system:tenant-token-reload".to_owned(),
                action: event.action.to_owned(),
                prior_revision: None,
                new_revision: None,
                digest: None,
                result: event.result.clone(),
                tenant: self
                    .tenancy
                    .as_ref()
                    .filter(|rt| rt.service.tenant_exists(&event.tenant))
                    .map(|_| event.tenant.clone()),
                scope: self.tenancy.as_ref().map(|_| "platform".to_owned()),
            };
            if let (Some(rt), Some(tenant)) = (&self.tenancy, &record.tenant) {
                rt.rings.push(tenant, record.clone());
            }
            self.audit.record(record);
        }
    }

    async fn handle<B>(
        self: &Arc<Self>,
        req: Request<B>,
        peer: Option<IpAddr>,
        identity: Option<ClientIdentity>,
    ) -> Resp
    where
        B: ReqBody,
    {
        let who = identity
            .as_ref()
            .map_or("token", |i| i.actor.as_str())
            .to_owned();
        let scope = identity.as_ref().and_then(|i| {
            (i.role.is_some() && !i.mixed).then(|| match &i.tenant {
                Some(t) => AdminScope::Tenant(t.clone()),
                None => AdminScope::Platform,
            })
        });
        let mut ctx = Ctx {
            request_id: self.next_request_id(),
            actor: String::new(),
            who,
            cert_subject: identity.as_ref().and_then(|i| i.subject.clone()),
            peer_text: peer.map_or_else(|| "unix".to_owned(), |ip| ip.to_string()),
            // Token-only endpoints (loopback, unix socket) keep full access: the filesystem or
            // loopback is the trust boundary there. With mTLS the certificate decides.
            role: identity
                .as_ref()
                .and_then(|i| i.role)
                .unwrap_or(AdminRole::Write),
            unmapped: identity.as_ref().is_some_and(|i| i.role.is_none()),
            mixed: identity.as_ref().is_some_and(|i| i.mixed),
            source: peer,
            scope,
        };
        ctx.actor = ctx.actor_for(ctx.scope.as_ref());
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
        let query = req.uri().query().map(str::to_owned);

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

        if ctx.mixed {
            self.audit(
                ctx,
                &format!("{method} {}", truncate(&path, 128)),
                None,
                None,
                None,
                "denied_scope",
            );
            return error(
                ctx,
                StatusCode::FORBIDDEN,
                "forbidden",
                "client certificate matches identities of different scopes",
                None,
            );
        }
        if ctx.unmapped {
            self.audit(
                ctx,
                &format!("{method} {}", truncate(&path, 128)),
                None,
                None,
                None,
                "denied_identity",
            );
            return error(
                ctx,
                StatusCode::FORBIDDEN,
                "forbidden",
                "client certificate is not authorized for the admin API",
                None,
            );
        }
        let blocked = self
            .throttle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .blocked(ctx.source, Instant::now());
        if let Some(wait) = blocked {
            self.audit(
                ctx,
                &format!("{method} {}", truncate(&path, 128)),
                None,
                None,
                None,
                "throttled",
            );
            let mut r = error(
                ctx,
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_failures",
                "too many failed authentication attempts; retry later",
                None,
            );
            let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            if let Ok(value) = header::HeaderValue::from_str(&secs.max(1).to_string()) {
                r.headers_mut().insert(header::RETRY_AFTER, value);
            }
            return r;
        }

        let authenticated = self.authenticate(req.headers(), ctx.scope.as_ref());
        {
            let mut throttle = self.throttle.lock().unwrap_or_else(|e| e.into_inner());
            match &authenticated {
                Ok(_) => throttle.success(ctx.source),
                // Only a presented-but-wrong token is a guess; a missing header is not.
                Err((StatusCode::FORBIDDEN, ..)) => {
                    throttle.failure(ctx.source, Instant::now());
                }
                Err(_) => {}
            }
        }
        let scope = match authenticated {
            Ok(scope) => scope,
            Err(denied) => return self.deny_auth(ctx, &method, &path, denied),
        };
        let scoped = ctx.scoped(scope);
        let ctx = &scoped;
        if self.tenancy.is_some() {
            if let Some(response) = self.tenancy_gate(ctx, &method, &path) {
                return response;
            }
            if let Some(rest) = tenants_subpath(&path) {
                return self.tenants_route(ctx, req, &method, rest).await;
            }
        }
        let needs_write = matches!(
            (&method, path.as_str()),
            (&Method::PUT, "/v1/config")
                | (&Method::POST, "/v1/config:rollback")
                | (&Method::POST, "/v1/config:validate")
        );
        if needs_write && ctx.role == AdminRole::ReadOnly {
            self.audit(
                ctx,
                &format!("{method} {}", truncate(&path, 128)),
                None,
                None,
                None,
                "denied_role",
            );
            return error(
                ctx,
                StatusCode::FORBIDDEN,
                "read_only_identity",
                "this client identity may only read; a write role is required",
                None,
            );
        }

        match path.as_str() {
            "/v1/config" => match method {
                Method::GET if self.tenancy.is_some() => {
                    self.get_config_tenancy(ctx, query.as_deref())
                }
                Method::GET => self.get_config(),
                Method::PUT if self.tenancy.is_some() => {
                    self.put_config_tenancy(ctx, req, query.as_deref()).await
                }
                Method::PUT => self.put_config(ctx, req).await,
                _ => method_not_allowed(ctx, "GET, PUT"),
            },
            "/v1/config:validate" => match method {
                Method::POST if self.tenancy.is_some() => {
                    self.validate_config_tenancy(ctx, req, query.as_deref())
                        .await
                }
                Method::POST => self.validate_config(ctx, req).await,
                _ => method_not_allowed(ctx, "POST"),
            },
            "/v1/config:rollback" => match method {
                Method::POST if self.tenancy.is_some() => self.rollback_tenancy(ctx, req).await,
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

    fn deny_auth(&self, ctx: &Ctx, method: &Method, path: &str, denied: Denial) -> Resp {
        let (status, code, message, result) = denied;
        self.audit(
            ctx,
            &format!("{method} {}", truncate(path, 128)),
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
        r
    }

    /// 401: no/malformed credentials. 403: well-formed but wrong token. On success, the scope the
    /// token belongs to: the platform token is `Platform`, a tenant's token is `Tenant(t)`. A
    /// certificate identity already has a scope and the token must belong to that same scope.
    /// Every digest is compared in constant time and none of the comparisons short-circuits.
    fn authenticate(
        &self,
        headers: &HeaderMap,
        identity_scope: Option<&AdminScope>,
    ) -> Result<AdminScope, Denial> {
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
        let mut token_scope = bool::from(presented.as_bytes().ct_eq(self.token_digest.as_bytes()))
            .then_some(AdminScope::Platform);
        if let Some(rt) = &self.tenancy {
            let mut events = Vec::new();
            let tenant = {
                let mut table = rt.tokens.lock().unwrap_or_else(|e| e.into_inner());
                table.resolve(&rt.service, &presented, &mut events)
            };
            self.audit_token_events(&events);
            if let (Some(tenant), true) = (tenant, token_scope.is_none()) {
                token_scope = Some(AdminScope::Tenant(tenant));
            }
        }
        let Some(token_scope) = token_scope else {
            return Err((
                StatusCode::FORBIDDEN,
                "forbidden",
                "invalid admin token",
                "denied",
            ));
        };
        match identity_scope {
            Some(identity) if *identity != token_scope => Err((
                StatusCode::FORBIDDEN,
                "forbidden",
                "the token does not belong to the scope of the client certificate",
                "denied_scope",
            )),
            _ => Ok(token_scope),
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
        let mut body = json!({
            "committedRevision": s.committed_revision,
            "appliedRevision": s.applied_revision,
            "ready": s.ready,
            "retainedRevisions": s.retained_revisions,
            "persistence": s.persistence,
            "recoveredFromBackup": s.recovered_from_backup,
        });
        if let (Some(rt), Some(map)) = (&self.tenancy, body.as_object_mut()) {
            map.insert(
                "tenancy".to_owned(),
                json!({
                    "platformRevision": rt.service.platform_revision(),
                    "tenants": rt.service.tenant_count(),
                }),
            );
        }
        json_resp(StatusCode::OK, &body)
    }

    async fn validate_config<B>(self: &Arc<Self>, ctx: &Ctx, req: Request<B>) -> Resp
    where
        B: ReqBody,
    {
        let view = self.manager.current();
        let current = view.revision;
        let config = match self
            .read_config_body(ctx, req)
            .await
            .and_then(|c| unredact(ctx, c, &view.config))
        {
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
            Err(r) => {
                self.manager.record_rejected();
                self.audit(ctx, "apply", None, None, None, "invalid");
                return r;
            }
        };
        let config = match self.read_config_body(ctx, req).await.and_then(|c| {
            let view = self.manager.current();
            if view.revision == expected {
                unredact(ctx, c, &view.config)
            } else {
                Ok(c) // refused as a conflict below
            }
        }) {
            Ok(c) => c,
            Err(r) => {
                self.manager.record_rejected();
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
            Err(r) => {
                self.manager.record_rejected();
                self.audit(ctx, "rollback", None, None, None, "invalid");
                return r;
            }
        };
        let bytes = match self.read_body(ctx, req).await {
            Ok(b) => b,
            Err(r) => {
                self.manager.record_rejected();
                self.audit(ctx, "rollback", Some(expected), None, None, "invalid");
                return r;
            }
        };
        let target = match serde_json::from_slice::<Body_>(&bytes) {
            Ok(b) => b.target_revision,
            Err(_) => {
                self.manager.record_rejected();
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

    pub(crate) async fn read_body<B>(&self, ctx: &Ctx, req: Request<B>) -> Result<Bytes, Resp>
    where
        B: ReqBody,
    {
        self.read_body_limited(ctx, req, self.max_body).await
    }

    pub(crate) async fn read_body_limited<B>(
        &self,
        ctx: &Ctx,
        req: Request<B>,
        limit: usize,
    ) -> Result<Bytes, Resp>
    where
        B: ReqBody,
    {
        let too_large = || {
            error(
                ctx,
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                &format!("body exceeds {limit} bytes"),
                None,
            )
        };
        if let Some(len) = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            && len > limit as u64
        {
            return Err(too_large());
        }
        let (_, body) = req.into_parts();
        match Limited::new(body, limit).collect().await {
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

    /// A JSON or YAML document body: 415 for odd content types, 400 for an empty body or a JSON
    /// syntax error.
    pub(crate) async fn read_document<B>(
        &self,
        ctx: &Ctx,
        req: Request<B>,
        limit: usize,
    ) -> Result<Bytes, Resp>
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
        let bytes = self.read_body_limited(ctx, req, limit).await?;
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
        Ok(bytes)
    }

    /// 415 for odd content types, 400 for syntax errors, 422 for schema/semantic errors.
    pub(crate) async fn read_config_body<B>(
        &self,
        ctx: &Ctx,
        req: Request<B>,
    ) -> Result<Config, Resp>
    where
        B: ReqBody,
    {
        let bytes = self.read_document(ctx, req, self.max_body).await?;
        let bytes = bytes.to_vec();
        let parsed = match run_blocking(move || ferrum_config::parse(&bytes)).await {
            Ok(parsed) => parsed,
            Err(e) => return Err(manager_error(ctx, &e)),
        };
        parsed.map_err(|e| config_error(ctx, &e))
    }
}

/// Put back the values that the view of `current` does not show (see `redact.rs`).
pub(crate) fn unredact<T: serde::Serialize + serde::de::DeserializeOwned>(
    ctx: &Ctx,
    candidate: T,
    current: &T,
) -> Result<T, Resp> {
    restore_redacted(candidate, current).map_err(|place| {
        error(
            ctx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "redacted_value",
            "the value is the redaction marker and the active configuration has no such entry; \
             send the real value",
            Some(&place),
        )
    })
}

/// 400 for syntax problems, 422 for schema and semantic errors of a parsed document.
pub(crate) fn config_error(ctx: &Ctx, e: &ferrum_config::ConfigError) -> Resp {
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
        error(ctx, StatusCode::BAD_REQUEST, "invalid_syntax", &text, None)
    } else {
        error(
            ctx,
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_config",
            &text,
            Some(e.field()),
        )
    }
}

/// Run blocking work (file I/O, OpenSSL) off the async threads.
pub(crate) async fn run_blocking<R: Send + 'static>(
    work: impl FnOnce() -> R + Send + 'static,
) -> Result<R, ManagerError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|_| ManagerError::Internal("admin worker failed".into()))
}

pub(crate) fn result_of(error: &ManagerError) -> &'static str {
    match error {
        ManagerError::Invalid { .. } => "invalid",
        ManagerError::Conflict { .. } => "conflict",
        ManagerError::NotRetained(_) => "not_found",
        ManagerError::Unavailable(_) => "unavailable",
        ManagerError::Internal(_) => "error",
    }
}

pub(crate) fn manager_error(ctx: &Ctx, error_: &ManagerError) -> Resp {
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
pub(crate) fn parse_if_match(headers: &HeaderMap, ctx: &Ctx) -> Result<u64, Resp> {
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

pub(crate) fn method_not_allowed(ctx: &Ctx, allow: &'static str) -> Resp {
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

pub(crate) fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

pub(crate) fn json_resp(status: StatusCode, value: &Value) -> Resp {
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
pub(crate) fn error(
    ctx: &Ctx,
    status: StatusCode,
    code: &str,
    message: &str,
    field: Option<&str>,
) -> Resp {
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

#[cfg(all(test, unix))]
mod unix_tests {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    use super::*;

    fn mode(path: &std::path::Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    // Finding: bind-then-chmod left a window in which the socket had the process umask.
    #[tokio::test]
    async fn admin_review_unix_socket_is_never_reachable_with_loose_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admin.sock");
        let seen = std::cell::Cell::new(false);
        let listener = bind_unix_with(&path, |staging| {
            seen.set(true);
            // The socket exists here with umask-derived permissions (typically 0755 or
            // 0777-ish) ...
            assert!(
                std::fs::symlink_metadata(staging)
                    .unwrap()
                    .file_type()
                    .is_socket()
            );
            // ... but only inside a directory nobody else can enter, and the final name does
            // not exist yet.
            let staging_dir = staging.parent().unwrap();
            assert_eq!(
                mode(staging_dir),
                0o700,
                "staging directory must be owner-only"
            );
            assert_ne!(staging_dir, dir.path());
            assert!(
                !path.exists(),
                "final path must not be published before it is restricted"
            );
        })
        .unwrap();
        assert!(seen.get());
        assert_eq!(mode(&path), 0o600);
        // No staging directory is left behind and the socket works.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, [std::ffi::OsString::from("admin.sock")]);
        let client = tokio::net::UnixStream::connect(&path).await.unwrap();
        let (_server_side, _) = listener.accept().await.unwrap();
        drop(client);
    }

    // The window is closed whatever the umask is.
    #[test]
    fn admin_review_unix_socket_mode_does_not_depend_on_the_directory_mode() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let path = dir.path().join("a.sock");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = rt.enter();
        let _listener = bind_unix(&path).unwrap();
        assert_eq!(mode(&path), 0o600);
        // Rebinding replaces a stale socket, but never a regular file.
        drop(_listener);
        let _again = bind_unix(&path).unwrap();
        assert_eq!(mode(&path), 0o600);
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        assert!(bind_unix(&file).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), b"x");
    }
}
