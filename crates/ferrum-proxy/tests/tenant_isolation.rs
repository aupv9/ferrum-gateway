//! Data-plane tenant isolation (FR-17, F-029, F-030) against a real Pingora data plane with
//! local std-socket backends. Every test starts its own gateway on its own port.
//!
//! The tenant of a request is the compiled owner of the matched route; budgets are enforced
//! after route match; destination policy is re-checked at connect time.

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use ferrum_model::Config;
use ferrum_proxy::{Extras, ProxyPlane, run};

// ---------------------------------------------------------------------------------------------
// Backends
// ---------------------------------------------------------------------------------------------

struct Backend {
    addr: SocketAddr,
    /// Connections accepted.
    accepted: Arc<AtomicUsize>,
    /// Requests currently held by the gate.
    held: Arc<AtomicUsize>,
    /// Requests ever answered or held.
    seen: Arc<AtomicUsize>,
    gate: Arc<AtomicBool>,
    heads: Arc<Mutex<Vec<String>>>,
}

impl Backend {
    fn hold(&self, on: bool) {
        self.gate.store(on, Ordering::SeqCst);
    }

    fn wait_held(&self, count: usize) {
        wait_for(
            || self.held.load(Ordering::SeqCst) >= count,
            "held requests",
        );
    }

    fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }

    fn requests(&self) -> usize {
        self.seen.load(Ordering::SeqCst)
    }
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
    String::from_utf8(buffer).ok()
}

/// HTTP/1.1 keep-alive backend answering `body`. A request with a WebSocket upgrade gets a 101
/// and the connection is then held open until the client closes it.
fn backend(body: &'static str) -> Backend {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");
    let accepted = Arc::new(AtomicUsize::new(0));
    let held = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new(AtomicBool::new(false));
    let heads = Arc::new(Mutex::new(Vec::new()));
    let state = (
        accepted.clone(),
        held.clone(),
        seen.clone(),
        gate.clone(),
        heads.clone(),
    );
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let (accepted, held, seen, gate, heads) = state.clone();
            accepted.fetch_add(1, Ordering::SeqCst);
            thread::spawn(move || {
                while let Some(head) = read_head(&mut stream) {
                    seen.fetch_add(1, Ordering::SeqCst);
                    let lower = head.to_ascii_lowercase();
                    heads.lock().expect("heads").push(head);
                    if lower.contains("upgrade: websocket") {
                        let _ = stream.write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                        );
                        let mut sink = [0u8; 64];
                        while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
                        return;
                    }
                    if gate.load(Ordering::SeqCst) {
                        held.fetch_add(1, Ordering::SeqCst);
                        while gate.load(Ordering::SeqCst) {
                            thread::sleep(Duration::from_millis(5));
                        }
                        held.fetch_sub(1, Ordering::SeqCst);
                    }
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if stream.write_all(response.as_bytes()).is_err() {
                        return;
                    }
                }
            });
        }
    });
    Backend {
        addr,
        accepted,
        held,
        seen,
        gate,
        heads,
    }
}

// ---------------------------------------------------------------------------------------------
// Gateway
// ---------------------------------------------------------------------------------------------

struct Gateway {
    plane: ProxyPlane,
    addr: SocketAddr,
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("probe port")
        .local_addr()
        .expect("probe addr")
        .port()
}

fn parse(yaml: &str) -> Config {
    ferrum_config::parse(yaml.as_bytes()).unwrap_or_else(|e| panic!("test config invalid: {e}"))
}

fn start(config: Config) -> Gateway {
    let addr = config.listeners[0].bind;
    // The configurations are plain HTTP (no TLS assets) and `run` does not validate, so a test
    // can start a snapshot the publish-time checks would refuse (defence in depth).
    let assets = ferrum_config::TlsAssets::default();
    let plane = ProxyPlane::new();
    let extras = Extras {
        plane: plane.clone(),
        ..Extras::default()
    };
    thread::spawn(move || {
        let _ = run(
            config,
            assets,
            Path::new("/nonexistent/ferrum.yaml"),
            extras,
        );
    });
    wait_for(
        || plane.is_ready() && TcpStream::connect(addr).is_ok(),
        "gateway readiness",
    );
    Gateway { plane, addr }
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }
}

fn raw(addr: SocketAddr, host: &str, path: &str, extra: &[(&str, &str)]) -> Reply {
    let mut stream = TcpStream::connect(addr).expect("connect gateway");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("timeout");
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (name, value) in extra {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).expect("send");
    let mut data = Vec::new();
    let _ = stream.read_to_end(&mut data);
    let text = String::from_utf8_lossy(&data).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    Reply {
        status,
        head: head.to_owned(),
        body: body.to_owned(),
    }
}

impl Gateway {
    fn get(&self, host: &str, path: &str) -> Reply {
        raw(self.addr, host, path, &[])
    }

    fn get_with(&self, host: &str, path: &str, extra: &[(&str, &str)]) -> Reply {
        raw(self.addr, host, path, extra)
    }

    /// A request that blocks on a held backend; the join handle yields its reply.
    fn get_async(&self, host: &'static str, path: &'static str) -> thread::JoinHandle<Reply> {
        let addr = self.addr;
        thread::spawn(move || raw(addr, host, path, &[]))
    }

    fn metrics(&self) -> String {
        self.plane.render_metrics()
    }

    /// Request counters are recorded in the logging phase, just after the response; wait for them.
    fn eventually(&self, needle: &str) -> String {
        wait_for(|| self.metrics().contains(needle), needle);
        self.metrics()
    }

    fn usage(&self, tenant: &str) -> (usize, usize) {
        self.plane
            .tenant_usage()
            .into_iter()
            .find(|usage| usage.tenant == tenant)
            .map_or((0, 0), |usage| (usage.in_flight, usage.websockets))
    }

    fn open_websocket(&self, host: &str) -> (TcpStream, u16) {
        let mut stream = TcpStream::connect(self.addr).expect("connect gateway");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("timeout");
        let request = format!(
            "GET /ws HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).expect("send upgrade");
        let head = read_head(&mut stream).unwrap_or_default();
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);
        (stream, status)
    }
}

/// Description of one tenant in a generated configuration.
struct TenantSpec {
    id: &'static str,
    host: &'static str,
    backend: SocketAddr,
    budgets: String,
    websocket: bool,
}

fn tenant(id: &'static str, host: &'static str, backend: &Backend, budgets: &str) -> TenantSpec {
    TenantSpec {
        id,
        host,
        backend: backend.addr,
        budgets: budgets.to_owned(),
        websocket: false,
    }
}

/// Composed configuration: a platform route (`p.test` -> `platform_backend`) plus each tenant's
/// route `<id>/web` on its host, `<id>/ws` for WebSocket and `<id>/only` (path `/only`).
fn config_yaml(
    port: u16,
    max_in_flight: usize,
    reserve: Option<usize>,
    platform_backend: &Backend,
    tenants: &[TenantSpec],
) -> String {
    let mut yaml = format!(
        "apiVersion: ferrum.io/v1alpha1\nlisteners:\n  - {{name: web, bind: '127.0.0.1:{port}', protocol: http}}\n\
         limits: {{maxInFlight: {max_in_flight}}}\nroutes:\n  - {{id: platform, listener: web, host: p.test, pathPrefix: /, upstream: plat}}\n"
    );
    for t in tenants {
        let id = t.id;
        let host = t.host;
        yaml.push_str(&format!(
            "  - {{id: '{id}/web', tenant: {id}, listener: web, host: {host}, pathPrefix: /, upstream: '{id}/app'}}\n"
        ));
        yaml.push_str(&format!(
            "  - {{id: '{id}/only', tenant: {id}, listener: web, host: {host}, path: /only, upstream: '{id}/app'}}\n"
        ));
        if t.websocket {
            yaml.push_str(&format!(
                "  - {{id: '{id}/ws', tenant: {id}, listener: web, host: {host}, path: /ws, upstream: '{id}/app', websocket: true}}\n"
            ));
        }
    }
    yaml.push_str(&format!(
        "upstreams:\n  - {{id: plat, endpoints: [{{address: '{}', weight: 1}}]}}\n",
        platform_backend.addr
    ));
    for t in tenants {
        let id = t.id;
        yaml.push_str(&format!(
            "  - {{id: '{id}/app', tenant: {id}, endpoints: [{{address: '{}', weight: 1}}]}}\n",
            t.backend
        ));
    }
    yaml.push_str("tenancy:\n");
    if let Some(reserve) = reserve {
        yaml.push_str(&format!("  platform: {{reserveInFlight: {reserve}}}\n"));
    }
    yaml.push_str("  tenants:\n");
    for t in tenants {
        let id = t.id;
        let host = t.host;
        let budgets = &t.budgets;
        yaml.push_str(&format!(
            "    - id: {id}\n      hosts: ['{host}']\n      listeners: [web]\n      budgets: {{{budgets}}}\n      \
             destinations:\n        allowNetworks: ['127.0.0.1/32']\n        allowDeniedNetworks: ['127.0.0.1/32']\n"
        ));
    }
    yaml
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

/// FR-17: the tenant is the compiled owner of the route. A forged `X-Tenant`, another tenant's
/// `X-Forwarded-Host`/`Forwarded`, and another tenant's name in `Host` cannot change the
/// attribution, the upstream or reach a route the sender does not own.
#[test]
fn fr17_f030_header_spoof_cannot_change_tenant_or_upstream() {
    let (plat, a, b) = (backend("PLAT"), backend("A"), backend("B"));
    let specs = [
        tenant("a", "a.test", &a, "maxInFlight: 50"),
        tenant("b", "b.test", &b, "maxInFlight: 50"),
    ];
    let gw = start(parse(&config_yaml(free_port(), 1000, None, &plat, &specs)));

    // positive controls
    assert_eq!(gw.get("a.test", "/x").body, "A");
    assert_eq!(gw.get("b.test", "/x").body, "B");
    assert_eq!(gw.get("p.test", "/x").body, "PLAT");

    // forged headers on a's own route stay on a's upstream and are attributed to a
    let before_b = b.requests();
    let spoof = gw.get_with(
        "a.test",
        "/x",
        &[
            ("X-Tenant", "b"),
            ("X-Forwarded-Host", "b.test"),
            ("X-Forwarded-For", "10.9.9.9"),
            ("Forwarded", "host=b.test;for=10.9.9.9"),
            ("X-Ferrum-Tenant", "b"),
        ],
    );
    assert_eq!((spoof.status, spoof.body.as_str()), (200, "A"));
    assert_eq!(
        b.requests(),
        before_b,
        "b's upstream must not see a's request"
    );
    let head = a
        .heads
        .lock()
        .expect("heads")
        .last()
        .cloned()
        .unwrap_or_default();
    let lower = head.to_ascii_lowercase();
    assert!(
        !lower.contains("x-forwarded-host"),
        "untrusted forwarding header stripped"
    );
    assert!(
        !lower.contains("forwarded: host"),
        "untrusted Forwarded stripped"
    );

    // a path only a owns, requested with b's Host: no route, never a's upstream
    let a_before = a.requests();
    let confused = gw.get_with("b.test", "/only", &[("X-Tenant", "a")]);
    assert_eq!(confused.body, "B", "b's catch-all route serves it");
    assert_eq!(a.requests(), a_before);
    let unknown = gw.get_with(
        "evil.test",
        "/only",
        &[("X-Tenant", "a"), ("Host-Override", "a.test")],
    );
    assert_eq!(unknown.status, 404);
    assert_eq!(a.requests(), a_before);

    // attribution in metrics: requests are counted for the route owner only
    gw.eventually("tenant_requests_total{tenant=\"a\",status_class=\"2xx\"} 2");
    let metrics = gw.eventually("tenant_requests_total{tenant=\"b\",status_class=\"2xx\"} 2");
    assert!(!metrics.contains("tenant=\"evil"));
    assert!(!metrics.contains("tenant=\"x\""));
}

/// F-029: the per-tenant in-flight cap answers 429 + Retry-After, counts the rejection, never
/// touches another tenant or the platform, and recovers when requests finish.
#[test]
fn f029_tenant_in_flight_cap_rejects_with_429_and_isolates_others() {
    let (plat, a, b) = (backend("PLAT"), backend("A"), backend("B"));
    let specs = [
        tenant("a", "a.test", &a, "maxInFlight: 2"),
        tenant("b", "b.test", &b, "maxInFlight: 50"),
    ];
    let gw = start(parse(&config_yaml(free_port(), 1000, None, &plat, &specs)));
    assert_eq!(
        gw.get("a.test", "/").status,
        200,
        "positive control below the cap"
    );

    a.hold(true);
    let held = [
        gw.get_async("a.test", "/slow1"),
        gw.get_async("a.test", "/slow2"),
    ];
    a.wait_held(2);
    assert_eq!(gw.usage("a").0, 2);

    let rejected = gw.get("a.test", "/third");
    assert_eq!(rejected.status, 429);
    assert_eq!(rejected.header("retry-after"), Some("1"));
    // another tenant and the platform keep being served while a is saturated
    assert_eq!(gw.get("b.test", "/").body, "B");
    assert_eq!(gw.get("p.test", "/").body, "PLAT");

    let metrics = gw.metrics();
    assert!(
        metrics.contains("tenant_rejected_total{tenant=\"a\",reason=\"in_flight\"} 1"),
        "{metrics}"
    );
    assert!(
        metrics.contains("tenant_rejected_total{tenant=\"b\",reason=\"in_flight\"} 0"),
        "{metrics}"
    );
    assert!(
        metrics.contains("tenant_in_flight{tenant=\"a\"} 2"),
        "{metrics}"
    );

    a.hold(false);
    for handle in held {
        assert_eq!(handle.join().expect("join").status, 200);
    }
    wait_for(|| gw.usage("a").0 == 0, "permits released");
    assert_eq!(
        gw.get("a.test", "/again").status,
        200,
        "recovered after release"
    );
}

/// F-029/F-030: a noisy tenant at its cap does not starve another tenant of the same pool.
#[test]
fn f030_noisy_tenant_does_not_starve_another_tenant() {
    let (plat, a, b) = (backend("PLAT"), backend("A"), backend("B"));
    let specs = [
        tenant("a", "a.test", &a, "maxInFlight: 3"),
        tenant("b", "b.test", &b, "maxInFlight: 3"),
    ];
    let gw = start(parse(&config_yaml(free_port(), 1000, None, &plat, &specs)));
    a.hold(true);
    let held: Vec<_> = (0..3).map(|_| gw.get_async("a.test", "/noisy")).collect();
    a.wait_held(3);
    for _ in 0..10 {
        assert_eq!(gw.get("a.test", "/more").status, 429);
        assert_eq!(gw.get("b.test", "/").status, 200, "b is not starved by a");
    }
    a.hold(false);
    for handle in held {
        assert_eq!(handle.join().expect("join").status, 200);
    }
}

/// F-029: the aggregate tenant pool (`maxInFlight - reserve`) answers 503 once tenant-attributed
/// requests fill it, and the platform reserve keeps the platform route served.
#[test]
fn f029_aggregate_pool_503_keeps_platform_reserve() {
    let (plat, a, b) = (backend("PLAT"), backend("A"), backend("B"));
    // maxInFlight 10, reserve 6 => pool of 4; each tenant alone may take 3.
    let specs = [
        tenant("a", "a.test", &a, "maxInFlight: 3"),
        tenant("b", "b.test", &b, "maxInFlight: 3"),
    ];
    let gw = start(parse(&config_yaml(free_port(), 10, Some(6), &plat, &specs)));
    a.hold(true);
    b.hold(true);
    let mut held: Vec<_> = (0..3).map(|_| gw.get_async("a.test", "/h")).collect();
    held.push(gw.get_async("b.test", "/h"));
    a.wait_held(3);
    b.wait_held(1);

    // pool exhausted (4 of 4): b is below its own cap but gets 503, not 429
    let rejected = gw.get("b.test", "/over");
    assert_eq!(rejected.status, 503);
    // the platform reserve is intact
    assert_eq!(gw.get("p.test", "/").body, "PLAT");
    let metrics = gw.metrics();
    assert!(
        metrics.contains("tenant_rejected_total{tenant=\"b\",reason=\"pool\"} 1"),
        "{metrics}"
    );

    a.hold(false);
    b.hold(false);
    for handle in held {
        assert_eq!(handle.join().expect("join").status, 200);
    }
    wait_for(
        || gw.usage("a").0 + gw.usage("b").0 == 0,
        "permits released",
    );
    assert_eq!(gw.get("b.test", "/ok").status, 200);
}

/// F-029: WebSocket connections are capped per tenant for the connection's life; the permit is
/// released when the connection closes; the zero-budget case is pinned by the tenant runtime unit test.
#[test]
fn f029_websocket_cap_holds_for_connection_life() {
    let (plat, a, b) = (backend("PLAT"), backend("A"), backend("B"));
    let mut spec_a = tenant(
        "a",
        "a.test",
        &a,
        "maxInFlight: 50, maxWebsocketConnections: 1",
    );
    spec_a.websocket = true;
    let spec_b = tenant(
        "b",
        "b.test",
        &b,
        "maxInFlight: 50, maxWebsocketConnections: 0",
    );
    let gw = start(parse(&config_yaml(
        free_port(),
        1000,
        None,
        &plat,
        &[spec_a, spec_b],
    )));

    let (first, status) = gw.open_websocket("a.test");
    assert_eq!(
        status, 101,
        "positive control: first upgrade within the cap"
    );
    wait_for(|| gw.usage("a").1 == 1, "websocket permit held");
    let (_second, status) = gw.open_websocket("a.test");
    assert_eq!(status, 429);
    assert_eq!(
        gw.get("a.test", "/plain").status,
        200,
        "plain traffic is unaffected"
    );
    assert!(
        gw.metrics()
            .contains("tenant_rejected_total{tenant=\"a\",reason=\"websocket\"} 1")
    );

    drop(first);
    wait_for(
        || gw.usage("a").1 == 0,
        "websocket permit released on close",
    );
    let (_third, status) = gw.open_websocket("a.test");
    assert_eq!(status, 101, "recovered after the connection closed");
}

/// F-029: the aggregate rate bucket answers 429 for the tenant only.
#[test]
fn f029_tenant_rate_bucket_limits_only_that_tenant() {
    let (plat, a, b) = (backend("PLAT"), backend("A"), backend("B"));
    let specs = [
        tenant(
            "a",
            "a.test",
            &a,
            "maxInFlight: 50, rate: {requestsPerSecond: 1, burst: 2}",
        ),
        tenant("b", "b.test", &b, "maxInFlight: 50"),
    ];
    let gw = start(parse(&config_yaml(free_port(), 1000, None, &plat, &specs)));
    let statuses: Vec<u16> = (0..6)
        .map(|i| gw.get("a.test", &format!("/{i}")).status)
        .collect();
    assert_eq!(
        &statuses[..2],
        &[200, 200],
        "burst of 2 passes: {statuses:?}"
    );
    assert!(
        statuses[2..].contains(&429),
        "over the burst is limited: {statuses:?}"
    );
    let limited = gw.get("a.test", "/limited");
    if limited.status == 429 {
        assert!(limited.header("retry-after").is_some());
    }
    for _ in 0..6 {
        assert_eq!(gw.get("b.test", "/").status, 200);
        assert_eq!(gw.get("p.test", "/").status, 200);
    }
    assert!(
        gw.metrics()
            .contains("tenant_rejected_total{tenant=\"a\",reason=\"rate\"} ")
    );
    assert!(
        !gw.metrics()
            .contains("tenant_rejected_total{tenant=\"b\",reason=\"rate\"} 1")
    );
}

/// FR-17: a tenant upstream endpoint the destination policy denies is never connected to (the
/// check at connect time is defence in depth beyond compose/publish), answers 502 and counts
/// `reason="destination"`. Platform-owned upstreams are never filtered.
#[test]
fn fr17_connect_time_destination_denial_never_connects() {
    let (plat, a, b) = (backend("PLAT"), backend("A"), backend("B"));
    let specs = [
        tenant("a", "a.test", &a, "maxInFlight: 50"),
        tenant("b", "b.test", &b, "maxInFlight: 50"),
    ];
    let mut config = parse(&config_yaml(free_port(), 1000, None, &plat, &specs));
    // A policy change the publish-time checks did not see: a may now reach 10.0.0.0/8 only.
    let tenancy = config.tenancy.as_mut().expect("tenancy");
    for t in &mut tenancy.tenants {
        if t.id == "a" {
            t.destinations.allow_networks = vec!["10.0.0.0/8".to_owned()];
        }
    }
    let gw = start(config);
    let reply = gw.get("a.test", "/x");
    assert_eq!(reply.status, 502);
    assert!(!reply.body.contains("127.0.0.1"), "address never echoed");
    assert_eq!(a.accepted(), 0, "no connection was attempted");
    assert_eq!(a.requests(), 0);
    // positive controls: another tenant and the platform reach their upstreams
    assert_eq!(gw.get("b.test", "/x").body, "B");
    assert_eq!(gw.get("p.test", "/x").body, "PLAT");
    let metrics = gw.metrics();
    assert!(
        metrics.contains("tenant_rejected_total{tenant=\"a\",reason=\"destination\"} 1"),
        "{metrics}"
    );
    // a gateway-generated denial is neutral for the breaker/health: a second try is still a 502
    assert_eq!(gw.get("a.test", "/y").status, 502);
}

/// F-030: two tenants with byte-identical endpoint settings never share idle upstream
/// connections; within one tenant connections are reused (positive control).
#[test]
fn f030_pool_two_tenants_never_share_idle_connections() {
    let (plat, shared) = (backend("PLAT"), backend("SHARED"));
    let specs = [
        tenant("a", "a.test", &shared, "maxInFlight: 50"),
        tenant("b", "b.test", &shared, "maxInFlight: 50"),
    ];
    let gw = start(parse(&config_yaml(free_port(), 1000, None, &plat, &specs)));
    let settle = || thread::sleep(Duration::from_millis(150));

    assert_eq!(gw.get("a.test", "/1").status, 200);
    settle();
    assert_eq!(shared.accepted(), 1);
    // same tenant, other route, same upstream: the idle connection is reused
    assert_eq!(gw.get("a.test", "/only").status, 200);
    settle();
    assert_eq!(
        shared.accepted(),
        1,
        "same tenant reuses its idle connection"
    );
    // other tenant, identical endpoint: must open its own connection
    assert_eq!(gw.get("b.test", "/1").status, 200);
    settle();
    assert_eq!(
        shared.accepted(),
        2,
        "tenant b must not reuse tenant a's connection"
    );
    // each keeps reusing its own
    assert_eq!(gw.get("a.test", "/2").status, 200);
    assert_eq!(gw.get("b.test", "/2").status, 200);
    settle();
    assert_eq!(shared.accepted(), 2);
}

/// F-029: tenant budgets are reused across a reload when unchanged and replaced when changed.
#[test]
fn f029_budgets_reused_across_reload_and_replaced_on_change() {
    let (plat, a, b) = (backend("PLAT"), backend("A"), backend("B"));
    let port = free_port();
    let yaml = |cap: usize| {
        let specs = [
            tenant("a", "a.test", &a, &format!("maxInFlight: {cap}")),
            tenant("b", "b.test", &b, "maxInFlight: 50"),
        ];
        config_yaml(port, 1000, None, &plat, &specs)
    };
    let gw = start(parse(&yaml(2)));
    a.hold(true);
    let held = [gw.get_async("a.test", "/1"), gw.get_async("a.test", "/2")];
    a.wait_held(2);
    assert_eq!(gw.get("a.test", "/3").status, 429);

    // Unchanged budget: the same semaphore survives the reload, so the two held permits still
    // count and a third request is still refused.
    gw.plane
        .install(2, &parse(&yaml(2)))
        .expect("reload same budget");
    assert_eq!(
        gw.get("a.test", "/4").status,
        429,
        "state was reused, not reset"
    );
    assert_eq!(gw.usage("a").0, 2);

    // Changed budget: a new semaphore with the new capacity replaces it (the held permits drain
    // into the old one; a transient overshoot of at most one old cap is documented).
    gw.plane
        .install(3, &parse(&yaml(3)))
        .expect("reload new budget");
    a.hold(false);
    for handle in held {
        assert_eq!(handle.join().expect("join").status, 200);
    }
    assert_eq!(gw.get("a.test", "/5").status, 200);
    assert_eq!(gw.get("b.test", "/").status, 200);
}

/// F-029: global tenant series use the single route label `tenant:<id>`; tenant route ids never
/// appear in the shared metrics; the tenant view contains nothing of any other tenant.
#[test]
fn f029_metrics_use_tenant_route_label_and_tenant_view_is_filtered() {
    let (plat, a, b) = (backend("PLAT"), backend("A"), backend("B"));
    let specs = [
        tenant("a", "a.test", &a, "maxInFlight: 50"),
        tenant("b", "b.test", &b, "maxInFlight: 50"),
    ];
    let gw = start(parse(&config_yaml(free_port(), 1000, None, &plat, &specs)));
    assert_eq!(gw.get("a.test", "/x").status, 200);
    assert_eq!(gw.get("a.test", "/only").status, 200);
    assert_eq!(gw.get("b.test", "/x").status, 200);
    assert_eq!(gw.get("p.test", "/x").status, 200);
    assert_eq!(gw.get("nobody.test", "/x").status, 404);

    gw.eventually("requests_total{route=\"<unmatched>\"");
    gw.eventually(
        "requests_total{route=\"platform\",method_class=\"read\",status_class=\"2xx\"} 1",
    );
    gw.eventually(
        "requests_total{route=\"tenant:b\",method_class=\"read\",status_class=\"2xx\"} 1",
    );
    let global = gw.eventually(
        "requests_total{route=\"tenant:a\",method_class=\"read\",status_class=\"2xx\"} 2",
    );
    assert!(
        global.contains(
            "requests_total{route=\"tenant:b\",method_class=\"read\",status_class=\"2xx\"} 1"
        ),
        "{global}"
    );
    assert!(global.contains(
        "requests_total{route=\"platform\",method_class=\"read\",status_class=\"2xx\"} 1"
    ));
    assert!(global.contains("requests_total{route=\"<unmatched>\""));
    assert!(
        !global.contains("route=\"a/"),
        "tenant route ids stay out of the shared labels"
    );
    assert!(
        !global.contains("tenant_route_requests_total"),
        "route detail is tenant-view only"
    );
    // budget gauges are published from the compiled snapshot
    assert!(
        global.contains("tenant_budget_limit{tenant=\"a\",resource=\"routes\"} 100"),
        "{global}"
    );
    assert!(
        global.contains("tenant_budget_usage{tenant=\"a\",resource=\"routes\"} 2"),
        "{global}"
    );
    assert!(
        global.contains("tenant_budget_usage{tenant=\"a\",resource=\"upstreams\"} 1"),
        "{global}"
    );
    assert!(
        global.contains("tenant_budget_usage{tenant=\"a\",resource=\"endpoints\"} 1"),
        "{global}"
    );

    wait_for(
        || {
            gw.plane
                .render_tenant_metrics("a")
                .contains("route=\"only\",status_class=\"2xx\"} 1")
        },
        "tenant route detail",
    );
    let view = gw.plane.render_tenant_metrics("a");
    assert!(
        view.contains(
            "tenant_route_requests_total{tenant=\"a\",route=\"web\",status_class=\"2xx\"} 1"
        ),
        "{view}"
    );
    assert!(
        view.contains(
            "tenant_route_requests_total{tenant=\"a\",route=\"only\",status_class=\"2xx\"} 1"
        ),
        "{view}"
    );
    for line in view.lines().filter(|l| !l.starts_with('#')) {
        assert!(
            line.contains("tenant=\"a\""),
            "foreign series in a's view: {line}"
        );
    }
    for forbidden in [
        "tenant=\"b\"",
        "platform",
        "nobody",
        "<unmatched>",
        "b.test",
    ] {
        assert!(!view.contains(forbidden), "leaked {forbidden}");
    }
    assert!(gw.plane.render_tenant_metrics("nobody").is_empty());
    assert!(gw.plane.render_tenant_metrics("_overflow").is_empty());
    assert_eq!(gw.plane.tenant_usage().len(), 2);
    assert_eq!(gw.plane.tenant_usage()[0].tenant, "a");
}

/// FR-17: without `tenancy` nothing changes: no tenant series, no tenant usage, no filtering.
#[test]
fn fr17_single_tenant_mode_is_unchanged() {
    let (plat, _a) = (backend("PLAT"), backend("A"));
    let yaml = format!(
        "apiVersion: ferrum.io/v1alpha1\nlisteners:\n  - {{name: web, bind: '127.0.0.1:{}', protocol: http}}\n\
         routes:\n  - {{id: platform, listener: web, host: p.test, pathPrefix: /, upstream: plat}}\n\
         upstreams:\n  - {{id: plat, endpoints: [{{address: '{}', weight: 1}}]}}\n",
        free_port(),
        plat.addr
    );
    let gw = start(parse(&yaml));
    // loopback upstreams are fine for the platform, as in v0.3
    assert_eq!(gw.get("p.test", "/").body, "PLAT");
    gw.eventually(
        "requests_total{route=\"platform\",method_class=\"read\",status_class=\"2xx\"} 1",
    );
    assert!(gw.plane.tenant_usage().is_empty());
    assert!(gw.plane.render_tenant_metrics("a").is_empty());
    let metrics = gw.metrics();
    assert!(
        !metrics
            .lines()
            .any(|l| !l.starts_with('#') && l.contains("tenant")),
        "{metrics}"
    );
    assert!(metrics.contains(
        "requests_total{route=\"platform\",method_class=\"read\",status_class=\"2xx\"} 1"
    ));
}
