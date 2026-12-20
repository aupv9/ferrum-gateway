//! RL-05 tests: the data-plane wiring of FR-19 (design sections 3, 5 and 8).
//!
//! * Pure rules: [`resolve`] precedence, check budgets, `Retry-After` rounding, the capability
//!   check ([`plan`]) and what a compile starts.
//! * Acceptance matrix B against a real Pingora data plane on its own port, with a counting
//!   [`FakeStore`] behind every started client: exactly one check per eligible primary request,
//!   none for every early exit, mirrors, retries, stream duration or frames.
//! * Precedence 429 > 504 > 503 > continue on the wire, `Retry-After`, and store failures kept
//!   apart from upstream health.
//! * Reload: unchanged backend reuses the client, invalid candidates keep the last good
//!   revision, a changed backend starts a new client and retires the old one (bounded), and a
//!   real `RedisStore` closes in bounded time.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use bytes::Bytes;
use ferrum_model::{Config, FailureMode};
use ferrum_policy::{
    PolicyOutcome,
    distributed::{CheckError, CheckOutcome, CheckRequest, DistributedStore, FakeStore},
};
use ferrum_telemetry::{DistributedCheckResult, DistributedFailure, Metrics};

use super::*;
use crate::{Extras, ProxyPlane};

/// Public throwaway self-signed EC certificate (no key anywhere): only parsed, never trusted.
const TEST_CA: &str = "-----BEGIN CERTIFICATE-----
MIIBmjCCAT+gAwIBAgIUW0WzqROyAgv7AywNw0pzJkof4aAwCgYIKoZIzj0EAwIw
ITEfMB0GA1UEAwwWZmVycnVtLXRlc3QtY2EuaW52YWxpZDAgFw0yNjEyMjAxNTUy
MjlaGA8yMTI2MTEyNjE1NTIyOVowITEfMB0GA1UEAwwWZmVycnVtLXRlc3QtY2Eu
aW52YWxpZDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABD7jfyEx26/eLZ8VuQir
OoU/ZN5pFk+/25ZFT/ZOft6WCRssgMjZ1D6NFyCU5ahQTxYCJqKfmceyHBJCacEn
eSCjUzBRMB0GA1UdDgQWBBTyCgWdsj3pp+z0poy8RFsC1XcIHTAfBgNVHSMEGDAW
gBTyCgWdsj3pp+z0poy8RFsC1XcIHTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49
BAMCA0kAMEYCIQDpDlaKaxkHDMWqB057irOcgjXjOAIxSKdfooZgiwvHBgIhAPEK
Gm7t3wLL5X745xa78N019E4bE13QjZQtrTR142dG
-----END CERTIFICATE-----
";

/// JWT HMAC secret of the `jwt` route (test value, written to a temp file at run time).
const JWT_SECRET: [u8; 40] = [7u8; 40];

// ---------------------------------------------------------------------------------------------
// Counting store and factory
// ---------------------------------------------------------------------------------------------

/// The RL-01 [`FakeStore`] (counts calls, records requests, answers from a queue) plus an
/// adjustable delay applied after the call is counted.
struct Probe {
    fake: FakeStore,
    delay: Mutex<Duration>,
}

impl Probe {
    fn new() -> Self {
        Self {
            fake: FakeStore::allowing(),
            delay: Mutex::new(Duration::ZERO),
        }
    }

    fn set_delay(&self, delay: Duration) {
        *self.delay.lock().unwrap() = delay;
    }

    fn calls(&self) -> usize {
        self.fake.calls()
    }

    fn last(&self) -> CheckRequest {
        self.fake.requests().pop().expect("a recorded check")
    }
}

#[async_trait]
impl DistributedStore for Probe {
    async fn check(&self, request: CheckRequest) -> Result<CheckOutcome, CheckError> {
        let answer = self.fake.check(request).await;
        let delay = *self.delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        answer
    }
}

/// Counts started and closed clients; every started client is a fresh [`Probe`].
#[derive(Default)]
struct FakeFactory {
    started: Mutex<Vec<(Arc<Probe>, Duration)>>,
    closed: Arc<AtomicUsize>,
    /// The process metrics, as `run_with` hands them to the factory (a real client reports
    /// its pool and breaker there).
    metrics: Mutex<Option<Metrics>>,
}

impl FakeFactory {
    fn metrics(&self) -> Metrics {
        self.metrics
            .lock()
            .unwrap()
            .clone()
            .expect("run_with built the factory")
    }

    fn starts(&self) -> usize {
        self.started.lock().unwrap().len()
    }

    fn probe(&self, index: usize) -> Arc<Probe> {
        self.started.lock().unwrap()[index].0.clone()
    }

    fn closed(&self) -> usize {
        self.closed.load(Ordering::SeqCst)
    }
}

impl StoreFactory for FakeFactory {
    fn start(
        &self,
        settings: ClientSettings,
        secrets: BackendSecrets,
    ) -> Result<Started, SetupError> {
        assert_eq!(secrets.username, "ferrum-gw", "the username file is read");
        assert_eq!(secrets.ca.len(), 1, "the CA bundle is parsed");
        let probe = Arc::new(Probe::new());
        self.started
            .lock()
            .unwrap()
            .push((probe.clone(), settings.timeout));
        Ok(Started {
            store: probe,
            control: Arc::new(FakeControl {
                closed: self.closed.clone(),
            }),
        })
    }
}

struct FakeControl {
    closed: Arc<AtomicUsize>,
}

impl StoreControl for FakeControl {
    fn mute(&self) {}

    fn close_and_join(&self) {
        self.closed.fetch_add(1, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------------------------
// Files, backends and gateway
// ---------------------------------------------------------------------------------------------

/// Backend CA, username and password files plus the JWT secret, in a private temp dir.
struct Files {
    _dir: tempfile::TempDir,
    root: PathBuf,
}

fn files() -> Files {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    std::fs::write(root.join("ca.crt"), TEST_CA).unwrap();
    std::fs::write(root.join("username"), "ferrum-gw\n").unwrap();
    // A throwaway test value; nothing ever authenticates with it.
    let password: String = std::iter::repeat_n('p', 40).collect();
    for (name, bytes) in [
        ("password", password.as_bytes()),
        ("jwt-secret", JWT_SECRET.as_slice()),
    ] {
        let path = root.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    Files { _dir: dir, root }
}

/// A std-socket HTTP/1.1 backend. `/flaky` answers 503 once, then 200; `/sse` streams three
/// events with gaps; an upgrade answers 101 and then swallows bytes; anything else is 200.
struct Upstream {
    addr: SocketAddr,
    lines: Arc<Mutex<Vec<String>>>,
    upgraded_bytes: Arc<AtomicUsize>,
}

impl Upstream {
    fn hits(&self, path: &str) -> usize {
        self.lines
            .lock()
            .unwrap()
            .iter()
            .filter(|line| line.split_whitespace().nth(1) == Some(path))
            .count()
    }
}

fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut buffer = Vec::new();
    let mut byte = [0u8; 1];
    while !buffer.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => buffer.push(byte[0]),
            _ => return None,
        }
        if buffer.len() > 16 * 1024 {
            return None;
        }
    }
    Some(String::from_utf8_lossy(&buffer).into_owned())
}

fn upstream() -> Upstream {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let upgraded_bytes = Arc::new(AtomicUsize::new(0));
    let flaky = Arc::new(AtomicUsize::new(0));
    let state = (lines.clone(), upgraded_bytes.clone(), flaky);
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let (lines, upgraded, flaky) = state.clone();
            thread::spawn(move || {
                while let Some(head) = read_head(&mut stream) {
                    let line = head.lines().next().unwrap_or_default().to_owned();
                    lines.lock().unwrap().push(line.clone());
                    let path = line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or_default()
                        .to_owned();
                    if head.to_ascii_lowercase().contains("upgrade: websocket") {
                        let _ = stream.write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                        );
                        let mut sink = [0u8; 256];
                        while let Ok(n @ 1..) = stream.read(&mut sink) {
                            upgraded.fetch_add(n, Ordering::SeqCst);
                        }
                        return;
                    }
                    let ok = if path == "/sse" {
                        let mut ok = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n",
                            )
                            .is_ok();
                        for event in 1..=3 {
                            thread::sleep(Duration::from_millis(60));
                            let data = format!("data: {event}\n\n");
                            ok &= stream
                                .write_all(format!("{:x}\r\n{data}\r\n", data.len()).as_bytes())
                                .is_ok();
                        }
                        ok && stream.write_all(b"0\r\n\r\n").is_ok()
                    } else if path == "/flaky" && flaky.fetch_add(1, Ordering::SeqCst) == 0 {
                        stream
                            .write_all(b"HTTP/1.1 503 Service Unavailable\r\ncontent-length: 4\r\n\r\nbusy")
                            .is_ok()
                    } else {
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                            .is_ok()
                    };
                    if !ok {
                        return;
                    }
                }
            });
        }
    });
    Upstream {
        addr,
        lines,
        upgraded_bytes,
    }
}

/// h2c gRPC-style backend: echoes every DATA frame, then ends with `grpc-status: 0`.
fn grpc_upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    return;
                };
                let seen = seen.clone();
                tokio::spawn(async move {
                    let Ok(mut connection) = h2::server::handshake(socket).await else {
                        return;
                    };
                    while let Some(Ok((request, mut respond))) = connection.accept().await {
                        seen.fetch_add(1, Ordering::SeqCst);
                        tokio::spawn(async move {
                            let mut body = request.into_body();
                            let response = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(mut send) = respond.send_response(response, false) else {
                                return;
                            };
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                if send.send_data(chunk, false).is_err() {
                                    return;
                                }
                            }
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
                            let _ = send.send_trailers(trailers);
                        });
                    }
                });
            }
        });
    });
    (addr, calls)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_for(mut condition: impl FnMut() -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {what}");
}

/// Knobs of the generated configuration.
#[derive(Clone)]
struct Knobs {
    /// `requestsPerSecond` and `generation` of the `main` entry.
    main_rate: u32,
    main_generation: u32,
    /// `rateLimitBackend.timeoutMs`.
    timeout_ms: u64,
    /// `rateLimitBackend.caFile` (default: the valid one).
    ca_file: Option<PathBuf>,
    /// Keep the `distributedRateLimits` section.
    limits: bool,
    /// An extra unbound route (an unrelated change).
    extra_route: bool,
}

impl Default for Knobs {
    fn default() -> Self {
        Self {
            main_rate: 100,
            main_generation: 1,
            timeout_ms: 1000,
            ca_file: None,
            limits: true,
            extra_route: false,
        }
    }
}

/// One listener; platform routes bound to `main` (closed) or `open` (open); tenant `acme`
/// (local `rate` 1/s burst 2) bound as a whole to its `kind: tenant` entry (open); `unbound`
/// and the tenant redirect `acme/moved` never reach the store.
fn make_config(
    port: u16,
    files: &Path,
    app: SocketAddr,
    shadow: SocketAddr,
    grpc: SocketAddr,
    knobs: &Knobs,
) -> Config {
    let secret = files.join("jwt-secret").display().to_string();
    let ca = knobs
        .ca_file
        .clone()
        .unwrap_or_else(|| files.join("ca.crt"));
    let mut yaml = format!(
        "apiVersion: ferrum.io/v1alpha1
listeners:
  - {{name: web, bind: '127.0.0.1:{port}', protocol: http}}
routes:
  - {{id: plain, listener: web, host: b.test, path: /plain, upstream: app}}
  - {{id: open, listener: web, host: b.test, path: /open, upstream: app}}
  - {{id: slow, listener: web, host: b.test, path: /slow, upstream: app, timeoutMs: 300}}
  - {{id: jwt, listener: web, host: b.test, path: /jwt, upstream: app, auth: {{jwt: {{issuers: [i], audiences: [a], algorithms: [HS256], hmacSecretFile: '{secret}', preAuthRateLimit: {{requestsPerSecond: 1, burst: 2}}}}}}}}
  - {{id: limited, listener: web, host: b.test, path: /limited, upstream: app, rateLimit: {{requestsPerSecond: 1, burst: 1}}}}
  - {{id: cors, listener: web, host: b.test, path: /cors, upstream: app, cors: {{allowOrigins: ['https://ui.test'], allowMethods: [GET]}}}}
  - {{id: flaky, listener: web, host: b.test, path: /flaky, upstream: app, retry: {{maxExtraAttempts: 1, budgetPercent: 100, codes: [503]}}}}
  - {{id: mirror, listener: web, host: b.test, path: /mirror, upstream: app, mirrors: [{{upstream: shadow}}]}}
  - {{id: sse, listener: web, host: b.test, path: /sse, upstream: app, timeoutMs: 0}}
  - {{id: ws, listener: web, host: b.test, path: /ws, upstream: app, websocket: true}}
  - {{id: grpc, listener: web, host: '127.0.0.1', pathPrefix: /echo.Echo, upstream: grpc}}
  - {{id: empty, listener: web, host: b.test, path: /empty, upstream: dyn}}
  - {{id: unbound, listener: web, host: b.test, path: /unbound, upstream: app}}
  - {{id: acme/web, tenant: acme, listener: web, host: acme.test, pathPrefix: /, upstream: acme/app}}
  - {{id: acme/moved, tenant: acme, listener: web, host: acme.test, path: /moved, redirect: {{hostname: elsewhere.test, statusCode: 302}}}}
"
    );
    if knobs.extra_route {
        yaml.push_str(
            "  - {id: extra, listener: web, host: b.test, path: /extra, upstream: app}\n",
        );
    }
    yaml.push_str(&format!(
        "upstreams:
  - {{id: app, endpoints: [{{address: '{app}', weight: 1}}], circuitBreaker: {{failureThreshold: 2, openDurationMs: 60000}}}}
  - {{id: shadow, endpoints: [{{address: '{shadow}', weight: 1}}]}}
  - {{id: grpc, protocol: http2, endpoints: [{{address: '{grpc}', weight: 1}}]}}
  - {{id: dyn, dynamic: true, endpoints: []}}
  - {{id: acme/app, tenant: acme, endpoints: [{{address: '{app}', weight: 1}}]}}
tenancy:
  tenants:
    - id: acme
      hosts: [acme.test]
      listeners: [web]
      budgets: {{rate: {{requestsPerSecond: 1, burst: 2}}}}
      destinations: {{allowNetworks: ['127.0.0.1/32'], allowDeniedNetworks: ['127.0.0.1/32']}}
rateLimitBackend:
  realm: test
  endpoint: 'redis.invalid:6380'
  caFile: '{ca}'
  usernameFile: '{username}'
  passwordFile: '{password}'
  timeoutMs: {timeout}
",
        ca = ca.display(),
        username = files.join("username").display(),
        password = files.join("password").display(),
        timeout = knobs.timeout_ms,
    ));
    if knobs.limits {
        yaml.push_str(&format!(
            "distributedRateLimits:
  - {{id: main, routes: [plain, slow, jwt, limited, cors, flaky, mirror, sse, ws, grpc, empty], requestsPerSecond: {rate}, burst: 100, generation: {generation}, failureMode: closed}}
  - {{id: open, routes: [open], requestsPerSecond: 100, burst: 100, generation: 1, failureMode: open}}
  - {{id: acme-total, kind: tenant, owner: acme, requestsPerSecond: 100, burst: 100, generation: 1, failureMode: open}}
",
            rate = knobs.main_rate,
            generation = knobs.main_generation,
        ));
    }
    let config = ferrum_config::parse(yaml.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    ferrum_config::validate(&config).unwrap_or_else(|e| panic!("realistic test config: {e}"));
    config
}

struct Gateway {
    plane: ProxyPlane,
    addr: SocketAddr,
    factory: Arc<FakeFactory>,
    app: Upstream,
    shadow: Upstream,
    grpc_calls: Arc<AtomicUsize>,
    files: Files,
    grpc: SocketAddr,
}

impl Gateway {
    fn start() -> Self {
        let files = files();
        let (app, shadow) = (upstream(), upstream());
        let (grpc, grpc_calls) = grpc_upstream();
        let port = free_port();
        let config = make_config(
            port,
            &files.root,
            app.addr,
            shadow.addr,
            grpc,
            &Knobs::default(),
        );
        let addr = config.listeners[0].bind;
        let plane = ProxyPlane::new();
        let factory = Arc::new(FakeFactory::default());
        let extras = Extras {
            plane: plane.clone(),
            ..Extras::default()
        };
        let stores = factory.clone();
        thread::spawn(move || {
            let _ = crate::run_with(
                config,
                ferrum_config::TlsAssets::default(),
                Path::new("/nonexistent/ferrum.yaml"),
                extras,
                move |metrics| {
                    *stores.metrics.lock().unwrap() = Some(metrics.clone());
                    stores as Arc<dyn StoreFactory>
                },
            );
        });
        wait_for(
            || plane.is_ready() && TcpStream::connect(addr).is_ok(),
            "gateway readiness",
        );
        Self {
            plane,
            addr,
            factory,
            app,
            shadow,
            grpc_calls,
            files,
            grpc,
        }
    }

    fn config(&self, knobs: &Knobs) -> Config {
        make_config(
            self.addr.port(),
            &self.files.root,
            self.app.addr,
            self.shadow.addr,
            self.grpc,
            knobs,
        )
    }

    fn probe(&self) -> Arc<Probe> {
        self.factory.probe(self.factory.starts() - 1)
    }

    fn send(&self, request: &str) -> Reply {
        let mut stream = TcpStream::connect(self.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut data = Vec::new();
        let _ = stream.read_to_end(&mut data);
        Reply::parse(&data)
    }

    fn request(&self, method: &str, host: &str, path: &str, extra: &[(&str, &str)]) -> Reply {
        let mut request =
            format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        for (name, value) in extra {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        request.push_str("\r\n");
        self.send(&request)
    }

    fn get(&self, path: &str) -> Reply {
        self.request("GET", "b.test", path, &[])
    }

    /// Run `f` and return how many checks it caused on the current client.
    fn checks<R>(&self, f: impl FnOnce() -> R) -> (usize, R) {
        let probe = self.probe();
        let before = probe.calls();
        let result = f();
        (probe.calls() - before, result)
    }

    fn metrics(&self) -> String {
        self.plane.render_metrics()
    }
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn parse(data: &[u8]) -> Self {
        let text = String::from_utf8_lossy(data).into_owned();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);
        Self {
            status,
            head: head.to_owned(),
            body: body.to_owned(),
        }
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }
}

/// One h2c call with three request messages; returns the bytes echoed back and `grpc-status`.
fn grpc_call(addr: SocketAddr) -> (usize, String) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async move {
        let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (sender, connection) = h2::client::handshake(socket).await.unwrap();
        tokio::spawn(connection);
        let mut sender = sender.ready().await.unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("http://127.0.0.1:{}/echo.Echo/Bidi", addr.port()))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())
            .unwrap();
        let (response, mut send) = sender.send_request(request, false).unwrap();
        for index in 0..3u8 {
            let mut message = vec![0, 0, 0, 0, 4];
            message.extend_from_slice(&[index; 4]);
            send.send_data(Bytes::from(message), false).unwrap();
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        send.send_data(Bytes::new(), true).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), 200);
        let mut body = response.into_body();
        let mut echoed = 0;
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            echoed += chunk.len();
        }
        let trailers = body.trailers().await.unwrap().unwrap_or_default();
        let status = trailers
            .get("grpc-status")
            .map(|value| value.to_str().unwrap().to_owned())
            .unwrap_or_default();
        (echoed, status)
    })
}

fn metric_line(metrics: &str, prefix: &str) -> Option<u64> {
    metrics
        .lines()
        .find_map(|line| line.strip_prefix(prefix)?.trim().parse().ok())
}

// ---------------------------------------------------------------------------------------------
// Pure rules
// ---------------------------------------------------------------------------------------------

const DENIED: CheckOutcome = CheckOutcome::Denied {
    retry_after: Duration::from_millis(1500),
    stale: false,
};

#[test]
fn fr19_resolve_follows_the_precedence_429_504_503_continue() {
    use FailureMode::{Closed, Open};
    let too_many = Gate::Deny(PolicyOutcome::TooManyRequests {
        retry_after_secs: 2,
    });
    // A denial wins over an elapsed deadline, in both failure modes.
    for mode in [Closed, Open] {
        for (clipped, elapsed) in [(false, false), (true, true), (false, true)] {
            let (gate, result) = resolve(Ok(DENIED), mode, clipped, elapsed);
            assert_eq!(gate, too_many);
            assert_eq!(result, DistributedCheckResult::Denied { stale: false });
        }
    }
    // The deadline ended while checking: 504 even when the store allowed (token spent).
    for mode in [Closed, Open] {
        let allowed = Ok(CheckOutcome::Allowed { stale: false });
        assert_eq!(
            resolve(allowed, mode, false, true),
            (Gate::Deadline, DistributedCheckResult::Deadline)
        );
        assert_eq!(
            resolve(Err(CheckError::Connect), mode, false, true).0,
            Gate::Deadline
        );
        // A timeout of a budget the route deadline clipped is the deadline, not the store.
        assert_eq!(
            resolve(Err(CheckError::Timeout), mode, true, false),
            (Gate::Deadline, DistributedCheckResult::Deadline)
        );
    }
    // A timeout of the full `timeoutMs` is a store failure.
    assert_eq!(
        resolve(Err(CheckError::Timeout), Closed, false, false),
        (
            Gate::Unavailable {
                retry_after_secs: 1
            },
            DistributedCheckResult::FailedClosed(DistributedFailure::Timeout)
        )
    );
    assert_eq!(
        resolve(Err(CheckError::Timeout), Open, false, false),
        (
            Gate::Continue,
            DistributedCheckResult::FailedOpen(DistributedFailure::Timeout)
        )
    );
    // Breaker open: Retry-After is the rest of the open period, rounded up, at least 1 s.
    for (retry_after, secs) in [
        (Duration::from_millis(2300), 3),
        (Duration::from_secs(4), 4),
        (Duration::ZERO, 1),
        (Duration::from_millis(1), 1),
    ] {
        assert_eq!(
            resolve(
                Err(CheckError::BreakerOpen { retry_after }),
                Closed,
                false,
                false
            )
            .0,
            Gate::Unavailable {
                retry_after_secs: secs
            }
        );
    }
    // Every other failure: 503 with Retry-After 1 (closed), continue (open), with its reason.
    for (error, failure) in [
        (CheckError::Busy, DistributedFailure::Busy),
        (CheckError::Connect, DistributedFailure::Connect),
        (CheckError::Tls, DistributedFailure::Tls),
        (CheckError::Auth, DistributedFailure::Auth),
        (CheckError::Reply, DistributedFailure::Reply),
        (CheckError::Io, DistributedFailure::Io),
        (CheckError::Conflict, DistributedFailure::Conflict),
        (CheckError::Malformed, DistributedFailure::Malformed),
    ] {
        assert_eq!(
            resolve(Err(error), Closed, false, false),
            (
                Gate::Unavailable {
                    retry_after_secs: 1
                },
                DistributedCheckResult::FailedClosed(failure)
            )
        );
        assert_eq!(
            resolve(Err(error), Open, false, false),
            (Gate::Continue, DistributedCheckResult::FailedOpen(failure))
        );
    }
    let stale = Ok(CheckOutcome::Allowed { stale: true });
    assert_eq!(
        resolve(stale, Closed, false, false),
        (
            Gate::Continue,
            DistributedCheckResult::Allowed { stale: true }
        )
    );
}

#[test]
fn fr19_check_budget_is_the_smaller_of_timeout_and_route_deadline() {
    let files = files();
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let config = make_config(9, &files.root, addr, addr, addr, &Knobs::default());
    let factory = FakeFactory::default();
    let compiled = Distributed::compile(&config, None, Stores::Start(&factory)).unwrap();
    let binding = &compiled.routes["plain"];
    let full = Duration::from_millis(1000);
    assert_eq!(binding.budget(RouteTime::Unbounded), Some((full, false)));
    assert_eq!(
        binding.budget(RouteTime::Left(Duration::from_secs(30))),
        Some((full, false))
    );
    assert_eq!(
        binding.budget(RouteTime::Left(Duration::from_millis(250))),
        Some((Duration::from_millis(250), true))
    );
    // Deadline already elapsed: no check at all.
    assert_eq!(binding.budget(RouteTime::Elapsed), None);
}

#[test]
fn fr19_compile_binds_routes_and_starts_one_client_per_backend() {
    let files = files();
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let config = make_config(9, &files.root, addr, addr, addr, &Knobs::default());
    // Preflight: everything checked, nothing started, the placeholder never answers allowed.
    let factory = FakeFactory::default();
    let checked = Distributed::compile(&config, None, Stores::Check).unwrap();
    assert_eq!(factory.starts(), 0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert_eq!(
        runtime.block_on(checked.routes["plain"].check(Duration::from_millis(5))),
        Err(CheckError::Busy)
    );

    let compiled = Distributed::compile(&config, None, Stores::Start(&factory)).unwrap();
    assert_eq!(
        factory.starts(),
        1,
        "one client for every entry and listener"
    );
    assert_eq!(compiled.policies, 3);
    assert_eq!(
        factory.started.lock().unwrap()[0].1,
        Duration::from_millis(1000)
    );
    // Every bound route of an entry shares its binding; unbound and redirect routes have none
    // that a request could reach (the tenant redirect is answered before step 10).
    assert!(Arc::ptr_eq(
        &compiled.routes["plain"],
        &compiled.routes["grpc"]
    ));
    assert!(!compiled.routes.contains_key("unbound"));
    assert_eq!(compiled.routes["open"].failure_mode(), FailureMode::Open);
    assert_eq!(compiled.routes["plain"].failure_mode(), FailureMode::Closed);
    let tenant = &compiled.routes["acme/web"];
    assert_eq!(tenant.kind(), DistributedCheckKind::Tenant);
    assert_eq!(tenant.tenant().as_deref(), Some("acme"));
    assert!(compiled.routes["plain"].tenant().is_none());
    // Keys are computed once and differ per entry.
    assert_ne!(
        compiled.routes["plain"].key(),
        compiled.routes["open"].key()
    );
    assert!(compiled.routes["plain"].key().starts_with("ferrum:rl:"));
    let shared = compiled.backend.as_ref().unwrap().store();
    assert!(Arc::ptr_eq(compiled.routes["open"].store(), shared));

    // Backend without entries: valid, but no client and no binding (warm, unused).
    let knobs = Knobs {
        limits: false,
        ..Knobs::default()
    };
    let idle = make_config(9, &files.root, addr, addr, addr, &knobs);
    let compiled = Distributed::compile(&idle, None, Stores::Start(&factory)).unwrap();
    assert_eq!(factory.starts(), 1);
    assert!(compiled.backend.is_none() && compiled.routes.is_empty());
    assert_eq!(compiled.policies, 0);
}

#[test]
fn fr19_capability_check_refuses_what_it_cannot_enforce() {
    let files = files();
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let valid = make_config(9, &files.root, addr, addr, addr, &Knobs::default());
    assert!(plan(&valid).unwrap().is_some());

    let mut missing_backend = valid.clone();
    missing_backend.rate_limit_backend = None;
    assert_eq!(
        plan(&missing_backend).err().unwrap(),
        "distributedRateLimits: requires rateLimitBackend"
    );

    let mut ghost = valid.clone();
    ghost.distributed_rate_limits[0].routes.push("ghost".into());
    let error = plan(&ghost).err().unwrap();
    assert!(
        error.starts_with("distributedRateLimits[0].routes[11]"),
        "{error}"
    );

    let mut twice = valid.clone();
    twice.distributed_rate_limits[1].routes.push("plain".into());
    let error = plan(&twice).err().unwrap();
    assert!(error.contains("covered by more than one"), "{error}");

    let mut bad_client = valid.clone();
    bad_client
        .rate_limit_backend
        .as_mut()
        .unwrap()
        .max_connections = 0;
    assert!(plan(&bad_client).is_err());

    // Without either section there is nothing to check and nothing to start.
    let mut plain = valid.clone();
    plain.rate_limit_backend = None;
    plain.distributed_rate_limits.clear();
    assert!(plan(&plain).unwrap().is_none());
    let factory = FakeFactory::default();
    let compiled = Distributed::compile(&plain, None, Stores::Start(&factory)).unwrap();
    assert!(compiled.backend.is_none() && compiled.active.is_none());
    assert_eq!(factory.starts(), 0);

    // Backend files are checked by every compile (missing CA refused, nothing started).
    let mut no_ca = valid.clone();
    no_ca.rate_limit_backend.as_mut().unwrap().ca_file = files.root.join("missing.crt");
    let error = Distributed::compile(&no_ca, None, Stores::Start(&factory))
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("rateLimitBackend.caFile"), "{error}");
    assert_eq!(factory.starts(), 0);
}

// ---------------------------------------------------------------------------------------------
// Acceptance matrix B on a real data plane
// ---------------------------------------------------------------------------------------------

/// Exactly one check per eligible primary request; zero for every early exit; one per primary
/// request whatever happens after it (retries, mirrors, stream duration, frames).
#[test]
fn fr19_matrix_b_one_check_per_eligible_primary_request() {
    let gw = Gateway::start();
    assert_eq!(gw.factory.starts(), 1, "one client at boot");
    let probe = gw.probe();

    // Eligible: one check, with the entry's key, the platform owner and the full budget.
    let (checks, reply) = gw.checks(|| gw.get("/plain"));
    assert_eq!((checks, reply.status), (1, 200));
    let request = probe.last();
    assert_eq!(request.budget, Duration::from_millis(1000));
    assert_eq!(request.owner, OwnerClass::Platform);
    let main_key = request.key.clone();

    // Unbound routes and requests that match nothing never reach the store.
    let (checks, reply) = gw.checks(|| gw.get("/unbound"));
    assert_eq!((checks, reply.status), (0, 200));
    let (checks, reply) = gw.checks(|| gw.request("GET", "nobody.test", "/plain", &[]));
    assert_eq!((checks, reply.status), (0, 404));
    // Malformed request (two Host headers): 400 before route match.
    let (checks, reply) = gw.checks(|| {
        gw.send("GET /plain HTTP/1.1\r\nHost: b.test\r\nHost: c.test\r\nConnection: close\r\n\r\n")
    });
    assert_eq!((checks, reply.status), (0, 400));

    // JWT: a valid token is checked once; an invalid one (401) and a pre-auth denial (429)
    // never are.
    let token = crate::policy::tests::hs256(&JWT_SECRET, "alice");
    let bearer = format!("Bearer {token}");
    let (checks, reply) = gw.checks(|| {
        gw.request(
            "GET",
            "b.test",
            "/jwt",
            &[("authorization", bearer.as_str())],
        )
    });
    assert_eq!((checks, reply.status), (1, 200));
    let (checks, reply) = gw.checks(|| {
        gw.request(
            "GET",
            "b.test",
            "/jwt",
            &[("authorization", "Bearer not.a.jwt")],
        )
    });
    assert_eq!((checks, reply.status), (0, 401));
    let (checks, reply) = gw.checks(|| gw.get("/jwt"));
    assert_eq!(
        (checks, reply.status),
        (0, 429),
        "pre-auth limiter, burst 2"
    );

    // FR-13 route limit: the first request is checked, the local denial is not.
    let (checks, reply) = gw.checks(|| gw.get("/limited"));
    assert_eq!((checks, reply.status), (1, 200));
    let (checks, reply) = gw.checks(|| gw.get("/limited"));
    assert_eq!((checks, reply.status), (0, 429));

    // CORS preflight is answered locally.
    let (checks, reply) = gw.checks(|| {
        gw.request(
            "OPTIONS",
            "b.test",
            "/cors",
            &[
                ("origin", "https://ui.test"),
                ("access-control-request-method", "GET"),
            ],
        )
    });
    assert_eq!((checks, reply.status), (0, 204));

    // Dynamic upstream without endpoints: 503 before the check.
    let (checks, reply) = gw.checks(|| gw.get("/empty"));
    assert_eq!((checks, reply.status), (0, 503));

    // Retry on 503: two upstream attempts, one check.
    let (checks, reply) = gw.checks(|| gw.get("/flaky"));
    assert_eq!((checks, reply.status), (1, 200));
    assert_eq!(gw.app.hits("/flaky"), 2, "the retry reached the upstream");

    // Mirror: the primary is checked once, the copy never.
    let (checks, reply) = gw.checks(|| gw.get("/mirror"));
    assert_eq!((checks, reply.status), (1, 200));
    wait_for(|| gw.shadow.hits("/mirror") == 1, "the mirror copy");
    assert_eq!(probe.fake.requests().len(), probe.calls());

    // SSE (`timeoutMs: 0`): one check at request start, the full budget, none per event.
    let (checks, reply) = gw.checks(|| gw.get("/sse"));
    assert_eq!((checks, reply.status), (1, 200));
    assert!(reply.body.contains("data: 3"), "{}", reply.body);
    assert_eq!(probe.last().budget, Duration::from_millis(1000));

    // WebSocket: one check for the upgrade request, none for the bytes that follow.
    let (checks, mut stream) = gw.checks(|| {
        let mut stream = TcpStream::connect(gw.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        stream
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: b.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .unwrap();
        let head = read_head(&mut stream).unwrap_or_default();
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        stream
    });
    assert_eq!(checks, 1);
    let before = probe.calls();
    for _ in 0..5 {
        stream
            .write_all(&[0x81, 0x84, 1, 2, 3, 4, 5, 6, 7, 8])
            .unwrap();
    }
    wait_for(
        || gw.app.upgraded_bytes.load(Ordering::SeqCst) >= 50,
        "frames upstream",
    );
    assert_eq!(probe.calls(), before, "frames never debit");
    drop(stream);

    // gRPC: one check per call, none per message.
    let (checks, (echoed, status)) = gw.checks(|| grpc_call(gw.addr));
    assert_eq!(checks, 1);
    assert_eq!((echoed, status.as_str()), (27, "0"));
    let (checks, _) = gw.checks(|| grpc_call(gw.addr));
    assert_eq!(checks, 1);
    assert_eq!(gw.grpc_calls.load(Ordering::SeqCst), 2);

    // Tenant entry: the tenant's routes are checked with its owner class; its redirect and a
    // local tenant `rate` denial are not.
    let (checks, reply) = gw.checks(|| gw.request("GET", "acme.test", "/x", &[]));
    assert_eq!((checks, reply.status), (1, 200));
    let request = probe.last();
    assert_eq!(request.owner, OwnerClass::Tenant(Arc::from("acme")));
    assert_ne!(request.key, main_key);
    let (checks, reply) = gw.checks(|| gw.request("GET", "acme.test", "/moved", &[]));
    assert_eq!((checks, reply.status), (0, 302));
    let (checks, reply) = gw.checks(|| gw.request("GET", "acme.test", "/y", &[]));
    assert_eq!((checks, reply.status), (0, 429), "local tenant rate first");

    // Observability: the bindings gauge and one terminal observation per check.
    let metrics = gw.metrics();
    assert_eq!(
        metric_line(&metrics, "distributed_rate_limit_policies "),
        Some(3)
    );
    let route_allowed = metric_line(
        &metrics,
        "distributed_rate_limit_checks_total{kind=\"route\",outcome=\"allowed\",reason=\"none\"} ",
    );
    assert_eq!(route_allowed, Some(9), "{metrics}");
    assert_eq!(
        metric_line(
            &metrics,
            "tenant_distributed_rate_limit_checks_total{tenant=\"acme\",outcome=\"allowed\"} "
        ),
        Some(1)
    );
    assert_eq!(probe.calls(), 10);
}

/// 429 > 504 > 503 > continue on the wire, with `Retry-After`; store failures never touch the
/// upstream's breaker or endpoint health.
#[test]
fn fr19_precedence_and_failure_modes_on_the_wire() {
    let gw = Gateway::start();
    let probe = gw.probe();
    let slow_hits = || gw.app.hits("/slow");

    // A denial beats a deadline that ended while waiting.
    probe.set_delay(Duration::from_millis(500));
    probe.fake.push(Ok(DENIED));
    let reply = gw.get("/slow");
    assert_eq!(reply.status, 429);
    assert_eq!(reply.header("retry-after"), Some("2"));
    // Allowed after the deadline ended: 504, the upstream is never reached.
    let reply = gw.get("/slow");
    assert_eq!(reply.status, 504);
    probe.set_delay(Duration::ZERO);
    // The route deadline (300 ms) clips the 1000 ms budget; its timeout is a deadline.
    probe.fake.push(Err(CheckError::Timeout));
    let reply = gw.get("/slow");
    assert_eq!(reply.status, 504);
    let budget = probe.last().budget;
    assert!(
        budget <= Duration::from_millis(300) && budget > Duration::from_millis(200),
        "{budget:?}"
    );
    assert_eq!(slow_hits(), 0);
    assert_eq!(gw.get("/slow").status, 200);

    // Closed: 503 with Retry-After 1, or the rest of the breaker's open period.
    probe.fake.push(Err(CheckError::Timeout));
    let reply = gw.get("/plain");
    assert_eq!(reply.status, 503);
    assert_eq!(reply.header("retry-after"), Some("1"));
    probe.fake.push(Err(CheckError::BreakerOpen {
        retry_after: Duration::from_millis(2300),
    }));
    let reply = gw.get("/plain");
    assert_eq!(reply.status, 503);
    assert_eq!(reply.header("retry-after"), Some("3"));
    probe.fake.push(Ok(DENIED));
    let reply = gw.get("/plain");
    assert_eq!(reply.status, 429);
    assert_eq!(reply.header("retry-after"), Some("2"));

    // Open: a failure continues to the upstream; a denial is still a 429.
    let before = gw.app.hits("/open");
    probe.fake.push(Err(CheckError::Connect));
    assert_eq!(gw.get("/open").status, 200);
    assert_eq!(gw.app.hits("/open"), before + 1);
    probe.fake.push(Ok(DENIED));
    assert_eq!(gw.get("/open").status, 429);

    // A Redis outage is not an upstream fault: many fail-closed 503s later, the upstream's
    // breaker (threshold 2) is still closed and its endpoint still serves.
    for _ in 0..6 {
        probe.fake.push(Err(CheckError::Connect));
        assert_eq!(gw.get("/plain").status, 503);
    }
    let hits = gw.app.hits("/plain");
    assert_eq!(gw.get("/plain").status, 200);
    assert_eq!(gw.app.hits("/plain"), hits + 1);

    let metrics = gw.metrics();
    for (needle, count) in [
        ("outcome=\"denied\",reason=\"none\"} ", 3),
        ("outcome=\"deadline\",reason=\"deadline\"} ", 2),
        ("outcome=\"failed_closed\",reason=\"timeout\"} ", 1),
        ("outcome=\"failed_closed\",reason=\"breaker_open\"} ", 1),
        ("outcome=\"failed_closed\",reason=\"connect\"} ", 6),
        ("outcome=\"failed_open\",reason=\"connect\"} ", 1),
    ] {
        let prefix = format!("distributed_rate_limit_checks_total{{kind=\"route\",{needle}");
        assert_eq!(
            metric_line(&metrics, &prefix),
            Some(count),
            "{prefix}\n{metrics}"
        );
    }
    assert!(
        !metrics.contains("circuit_breaker_state{upstream=\"app\"} 1"),
        "upstream breaker untouched"
    );
}

/// A client that goes away while its check is in flight: one call, never retried, exactly one
/// terminal observation. (Pingora keeps an HTTP/1 request future running until the check
/// returns, so the observation is the store's answer; a dropped future is `cancelled`, which the
/// RL-04 guard tests cover.)
#[test]
fn fr19_client_gone_during_the_check_is_one_call_and_one_observation() {
    let gw = Gateway::start();
    let probe = gw.probe();
    probe.set_delay(Duration::from_millis(400));
    let mut stream = TcpStream::connect(gw.addr).unwrap();
    stream
        .write_all(b"GET /plain HTTP/1.1\r\nHost: b.test\r\n\r\n")
        .unwrap();
    wait_for(|| probe.calls() == 1, "the check to start");
    drop(stream);
    let needle = "distributed_rate_limit_checks_total{kind=\"route\",outcome=\"cancelled\",reason=\"none\"} 1";
    // Pingora notices the closed client at the latest when the check returns.
    wait_for(
        || {
            let metrics = gw.metrics();
            metrics.contains(needle)
                || metrics.contains(
                    "distributed_rate_limit_checks_total{kind=\"route\",outcome=\"allowed\",reason=\"none\"} 1",
                )
        },
        "a terminal observation",
    );
    thread::sleep(Duration::from_millis(500));
    assert_eq!(probe.calls(), 1, "never retried");
    let metrics = gw.metrics();
    let terminal: u64 = metrics
        .lines()
        .filter(|line| line.starts_with("distributed_rate_limit_checks_total{"))
        .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
        .sum();
    assert_eq!(terminal, 1, "exactly one terminal observation\n{metrics}");
}

// ---------------------------------------------------------------------------------------------
// Reload, last good, client reuse and retirement
// ---------------------------------------------------------------------------------------------

#[test]
fn fr19_reload_reuses_the_client_keeps_last_good_and_retires_changed_backends() {
    let gw = Gateway::start();
    let first = gw.probe();
    assert_eq!(gw.get("/plain").status, 200);
    let key = first.last().key;

    // Unrelated change: same client (no state reset), same key, checks continue on it.
    let unrelated = Knobs {
        extra_route: true,
        ..Knobs::default()
    };
    gw.plane.preflight(&gw.config(&unrelated)).unwrap();
    gw.plane.install(2, &gw.config(&unrelated)).unwrap();
    assert_eq!((gw.factory.starts(), gw.factory.closed()), (1, 0));
    assert_eq!(gw.get("/extra").status, 200);
    assert_eq!(gw.get("/plain").status, 200);
    assert_eq!(first.calls(), 2);
    assert_eq!(first.last().key, key);

    // Invalid candidates: refused by preflight and install alike; the last good one serves.
    let changed_rate = Knobs {
        main_rate: 50,
        ..unrelated.clone()
    };
    let missing_ca = Knobs {
        ca_file: Some(gw.files.root.join("missing.crt")),
        timeout_ms: 900,
        ..unrelated.clone()
    };
    for (knobs, needle) in [
        (&changed_rate, "generation"),
        (&missing_ca, "rateLimitBackend.caFile"),
    ] {
        let candidate = gw.config(knobs);
        let error = gw.plane.preflight(&candidate).expect_err("refused");
        assert!(error.contains(needle), "{error}");
        let error = gw.plane.install(3, &candidate).expect_err("refused");
        assert!(error.contains(needle), "{error}");
    }
    // A bump is accepted; going back to the lower generation is refused.
    let mut bumped = gw.config(&Knobs {
        main_rate: 50,
        main_generation: 2,
        ..unrelated.clone()
    });
    gw.plane.install(3, &bumped).unwrap();
    bumped.distributed_rate_limits[0].generation = 1;
    let error = gw.plane.install(4, &bumped).expect_err("lower generation");
    assert!(error.contains("generation"), "{error}");
    assert_eq!(gw.get("/plain").status, 200);
    assert_eq!((gw.factory.starts(), gw.factory.closed()), (1, 0));
    assert_eq!(first.last().args.rate, 50, "revision 3 serves");
    assert_eq!(first.last().key, key, "a bump keeps the bucket identity");

    // Changed backend block: preflight starts nothing; install starts a new client, the old
    // one is retired (closed once its last check can no longer be in flight), state stays in
    // the store.
    let moved = Knobs {
        main_rate: 50,
        main_generation: 2,
        timeout_ms: 200,
        ..unrelated.clone()
    };
    gw.plane.preflight(&gw.config(&moved)).unwrap();
    assert_eq!(gw.factory.starts(), 1);
    let retired_at = Instant::now();
    gw.plane.install(4, &gw.config(&moved)).unwrap();
    assert_eq!(gw.factory.starts(), 2);
    let second = gw.probe();
    assert_eq!(gw.get("/plain").status, 200);
    assert_eq!(second.calls(), 1);
    assert_eq!(second.last().key, key);
    assert_eq!(first.calls(), 3, "the retired client serves no new check");
    wait_for(|| gw.factory.closed() == 1, "the retired client to close");
    let waited = retired_at.elapsed();
    assert!(
        waited >= Duration::from_millis(1000) && waited < Duration::from_secs(5),
        "bounded retirement: {waited:?}"
    );

    // Removing every policy stops checks at once; the unused client is retired too.
    let removed = Knobs {
        limits: false,
        timeout_ms: 200,
        ..unrelated.clone()
    };
    gw.plane.install(5, &gw.config(&removed)).unwrap();
    assert_eq!(gw.get("/plain").status, 200);
    assert_eq!(second.calls(), 1);
    assert_eq!(
        metric_line(&gw.metrics(), "distributed_rate_limit_policies "),
        Some(0)
    );
    wait_for(|| gw.factory.closed() == 2, "the unused client to close");
    assert_eq!(gw.factory.starts(), 2);
}

/// RL-11 review fix: a retired client is muted, so when no client replaces it (every policy or
/// the whole backend removed) its last pool and breaker values used to stay in the gauges for
/// good, e.g. `distributed_rate_limit_breaker_state 2` alerting with no backend configured.
#[test]
fn fr19_removing_every_policy_resets_the_client_gauges() {
    use ferrum_telemetry::DistributedBreakerState;
    let gw = Gateway::start();
    assert_eq!(gw.get("/plain").status, 200);
    // What the running client last reported: pooled connections and an open breaker.
    let metrics = gw.factory.metrics();
    metrics.set_distributed_connections(3, 1);
    metrics.set_distributed_breaker_state(DistributedBreakerState::Open);
    let text = gw.metrics();
    assert_eq!(
        metric_line(&text, "distributed_rate_limit_breaker_state "),
        Some(2)
    );
    // An unrelated change keeps the client and so its gauges.
    let unrelated = Knobs {
        extra_route: true,
        ..Knobs::default()
    };
    gw.plane.install(2, &gw.config(&unrelated)).unwrap();
    let text = gw.metrics();
    assert_eq!(
        metric_line(&text, "distributed_rate_limit_connections{state=\"idle\"} "),
        Some(3)
    );
    assert_eq!(
        metric_line(&text, "distributed_rate_limit_breaker_state "),
        Some(2)
    );
    // No entry left: no client runs, so nothing is connected and no breaker is open.
    let removed = Knobs {
        limits: false,
        extra_route: true,
        ..Knobs::default()
    };
    gw.plane.install(3, &gw.config(&removed)).unwrap();
    let text = gw.metrics();
    for (series, value) in [
        ("distributed_rate_limit_policies ", 0),
        ("distributed_rate_limit_connections{state=\"idle\"} ", 0),
        ("distributed_rate_limit_connections{state=\"busy\"} ", 0),
        ("distributed_rate_limit_breaker_state ", 0),
    ] {
        assert_eq!(metric_line(&text, series), Some(value), "{series}");
    }
    wait_for(|| gw.factory.closed() == 1, "the unused client to close");
}

/// A real `RedisStore` against an endpoint that refuses connections: fail-closed answers come
/// fast, and closing the client is bounded.
#[test]
fn fr19_real_client_failure_and_bounded_close() {
    let files = files();
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let mut config = make_config(9, &files.root, addr, addr, addr, &Knobs::default());
    let backend = config.rate_limit_backend.as_mut().unwrap();
    backend.endpoint = "127.0.0.1:1".into();
    backend.server_name = Some("redis.test".into());
    backend.timeout_ms = 100;
    let metrics = Metrics::new(1);
    let factory = RedisFactory {
        metrics: metrics.clone(),
    };
    let compiled = Distributed::compile(&config, None, Stores::Start(&factory)).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let binding = compiled.routes["plain"].clone();
    let started = Instant::now();
    let result = runtime.block_on(binding.check(Duration::from_millis(100)));
    assert!(
        matches!(result, Err(CheckError::Connect | CheckError::Timeout)),
        "{result:?}"
    );
    assert!(started.elapsed() < Duration::from_millis(500));
    let closing = Instant::now();
    compiled.close();
    assert!(
        closing.elapsed() < Duration::from_secs(2),
        "bounded close: {:?}",
        closing.elapsed()
    );
    // After close, checks are refused without blocking.
    let result = runtime.block_on(binding.check(Duration::from_millis(100)));
    assert!(result.is_err());
    assert!(
        metrics
            .render_prometheus()
            .contains("distributed_rate_limit_connects_total{result=\"connect\"}")
    );
}
