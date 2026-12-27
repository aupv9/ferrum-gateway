//! FR-17 / F-029 / F-030, package B: multi-tenant admin control plane (design sections 2.2, 4.2).
//! Real `ferrum_config::tenancy::compose`, real `ConfigService` and sidecar, recording applier;
//! requests go through `AdminServer::handle` (token scopes) or real mTLS sockets (certificate
//! scopes).

use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use ferrum_admin::{
    AdminEndpoint, AdminServer, AdminTls, ConfigApplier, ConfigManager, ConfigService,
    MemoryAuditSink, NoopApplier, TenancyAuth, TenantHooks, TenantOptions, TenantService,
};
use ferrum_config::StateStore;
use ferrum_model::{AdminIdentity, AdminRole, Config};
use ferrum_tenancy::TenantRuntimeUsage;
use http::{Request, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    ssl::{SslConnector, SslMethod, SslVerifyMode},
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, SubjectAlternativeName},
    },
};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "0123456789abcdef0123456789abcdef-admin-token";
const ACME_TOKEN: &str = "acme-token-0123456789abcdef0123456789abcdef";
const GLOBEX_TOKEN: &str = "globex-token-0123456789abcdef0123456789abcdef";
const PEER: &str = "127.0.0.1";

// ---------------------------------------------------------------- fixtures

#[derive(Clone)]
struct Cfg {
    /// maxWritesPerMinute of acme.
    acme_writes: u32,
    acme_max_config_bytes: Option<usize>,
    /// Add an https listener and let acme use it.
    tls: bool,
    /// Add an `admin` section with this token file (created).
    admin_token: Option<&'static str>,
}

impl Default for Cfg {
    fn default() -> Self {
        Self {
            acme_writes: 30,
            acme_max_config_bytes: None,
            tls: false,
            admin_token: None,
        }
    }
}

fn write_cert(dir: &Path, stem: &str, sans: &[&str]) -> Vec<u8> {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "ignored.invalid").unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    if !sans.is_empty() {
        let mut san = SubjectAlternativeName::new();
        for n in sans {
            san.dns(n);
        }
        let san = san.build(&b.x509v3_context(None, None)).unwrap();
        b.append_extension(san).unwrap();
    }
    b.sign(&key, MessageDigest::sha256()).unwrap();
    fs::create_dir_all(dir).unwrap();
    let cert = b.build().to_pem().unwrap();
    fs::write(dir.join(format!("{stem}.pem")), &cert).unwrap();
    fs::write(
        dir.join(format!("{stem}.key")),
        key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    cert
}

fn platform_config(dir: &Path, cfg: &Cfg) -> Config {
    let mut listeners = vec![json!({"name": "web", "bind": "127.0.0.1:18080", "protocol": "http"})];
    let mut acme_listeners = vec!["web"];
    if cfg.tls {
        let p = dir.join("platform");
        write_cert(&p, "platform", &["platform.example.com"]);
        listeners.push(json!({
            "name": "secure", "bind": "127.0.0.1:18443", "protocol": "https",
            "tls": {"certFile": p.join("platform.pem"), "keyFile": p.join("platform.key")}
        }));
        acme_listeners.push("secure");
    }
    let mut acme_budgets = json!({"maxWritesPerMinute": cfg.acme_writes});
    if let Some(bytes) = cfg.acme_max_config_bytes {
        acme_budgets["maxConfigBytes"] = json!(bytes);
    }
    let mut value = json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": listeners,
        "tenancy": {"tenants": [
            {"id": "acme", "hosts": ["acme.example.com", "*.acme.example.com"],
             "listeners": acme_listeners, "budgets": acme_budgets,
             "destinations": {"allowNetworks": ["10.20.0.0/16"]}},
            {"id": "globex", "hosts": ["globex.example.com"], "listeners": ["web"],
             "destinations": {"allowNetworks": ["10.30.0.0/16"]}},
        ]},
        "routes": [{"id": "platform-health", "listener": "web", "host": "platform.example.com",
                    "pathPrefix": "/healthz", "upstream": "shared"}],
        "upstreams": [{"id": "shared", "endpoints": [{"address": "10.0.9.1:8080", "weight": 1}]}],
    });
    if let Some(name) = cfg.admin_token {
        use std::os::unix::fs::PermissionsExt;
        let file = dir.join(name);
        fs::write(&file, TOKEN).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        value["admin"] = json!({"bind": "127.0.0.1:9901", "authTokenFile": file, "persistenceDir": state_dir(dir)});
    }
    ferrum_config::parse(value.to_string().as_bytes()).expect("fixture parses")
}

fn acme_slice(path: &str) -> String {
    json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "routes": [{"id": "r", "listener": "web", "host": "acme.example.com",
                    "pathPrefix": path, "upstream": "u"}],
        "upstreams": [{"id": "u", "endpoints": [{"address": "10.20.0.5:8080", "weight": 1}]}],
    })
    .to_string()
}

fn globex_slice(path: &str) -> String {
    json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "routes": [{"id": "r", "listener": "web", "host": "globex.example.com",
                    "pathPrefix": path, "upstream": "u"}],
        "upstreams": [{"id": "u", "endpoints": [{"address": "10.30.0.5:8080", "weight": 1}]}],
    })
    .to_string()
}

struct Recorder {
    applied: Mutex<Vec<u64>>,
    fail: AtomicBool,
}

impl ConfigApplier for Recorder {
    fn apply(&self, revision: u64, _: &Arc<Config>) -> Result<(), String> {
        self.applied.lock().unwrap().push(revision);
        if self.fail.load(Ordering::SeqCst) {
            Err("listener reload failed".into())
        } else {
            Ok(())
        }
    }
}

struct Env {
    server: AdminServer,
    service: Arc<TenantService>,
    manager: Arc<ConfigService>,
    audit: Arc<MemoryAuditSink>,
    recorder: Arc<Recorder>,
}

fn state_dir(dir: &Path) -> PathBuf {
    dir.join("state")
}

type Opened = (Arc<ConfigService>, Arc<TenantService>, Arc<Recorder>);

fn open_service(dir: &Path, cfg: &Cfg, hooks: TenantHooks) -> Result<Opened, String> {
    let config = platform_config(dir, cfg);
    let initial =
        TenantService::startup_config(&config, &state_dir(dir), &[]).map_err(|e| e.to_string())?;
    let recorder = Arc::new(Recorder {
        applied: Mutex::new(Vec::new()),
        fail: AtomicBool::new(false),
    });
    let store = StateStore::open(state_dir(dir)).unwrap();
    let manager = Arc::new(
        ConfigService::open(initial, 10, Some(store), recorder.clone())
            .map_err(|e| e.to_string())?,
    );
    let service = TenantService::open(
        config,
        manager.clone(),
        TenantOptions {
            persistence_dir: state_dir(dir),
            history_size: 10,
            reserved: Vec::new(),
            hooks,
        },
    )
    .map_err(|e| e.to_string())?;
    Ok((manager, Arc::new(service), recorder))
}

fn build_server(
    manager: &Arc<ConfigService>,
    service: &Arc<TenantService>,
    audit: &Arc<MemoryAuditSink>,
) -> AdminServer {
    AdminServer::new_with_tenancy(
        TOKEN.as_bytes().to_vec(),
        AdminEndpoint::Tcp("127.0.0.1:0".parse().unwrap()),
        1 << 20,
        manager.clone(),
        audit.clone(),
        None,
        None,
        Some(TenancyAuth {
            service: service.clone(),
            tokens: vec![
                ("acme".into(), ACME_TOKEN.as_bytes().to_vec()),
                ("globex".into(), GLOBEX_TOKEN.as_bytes().to_vec()),
            ],
        }),
    )
    .unwrap()
}

fn env_in(dir: &Path, cfg: &Cfg, hooks: TenantHooks) -> Env {
    let (manager, service, recorder) = open_service(dir, cfg, hooks).expect("open");
    let audit = Arc::new(MemoryAuditSink::new(2000));
    let server = build_server(&manager, &service, &audit);
    Env {
        server,
        service,
        manager,
        audit,
        recorder,
    }
}

struct Reply {
    status: u16,
    headers: http::HeaderMap,
    body: String,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("bad json {e}: {}", self.body))
    }

    /// The envelope without the per-request id (everything else must be identical).
    fn envelope(&self) -> Value {
        let mut v = self.json();
        v["requestId"] = Value::Null;
        v
    }

    fn code(&self) -> String {
        self.json()["code"].as_str().unwrap_or_default().to_owned()
    }
}

async fn call(
    server: &AdminServer,
    token: Option<&str>,
    method: &str,
    path: &str,
    if_match: Option<&str>,
    body: &[u8],
) -> Reply {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "admin")
        .header("content-type", "application/json");
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    if let Some(m) = if_match {
        req = req.header("if-match", m);
    }
    let response = server
        .handle(
            req.body(Full::new(Bytes::copy_from_slice(body))).unwrap(),
            Some(PEER.parse().unwrap()),
        )
        .await;
    let (parts, body) = response.into_parts();
    Reply {
        status: parts.status.as_u16(),
        headers: parts.headers,
        body: String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).into_owned(),
    }
}

impl Env {
    async fn platform(&self, method: &str, path: &str, im: Option<&str>, body: &str) -> Reply {
        call(&self.server, Some(TOKEN), method, path, im, body.as_bytes()).await
    }

    async fn acme(&self, method: &str, path: &str, im: Option<&str>, body: &str) -> Reply {
        call(
            &self.server,
            Some(ACME_TOKEN),
            method,
            path,
            im,
            body.as_bytes(),
        )
        .await
    }

    async fn globex(&self, method: &str, path: &str, im: Option<&str>, body: &str) -> Reply {
        call(
            &self.server,
            Some(GLOBEX_TOKEN),
            method,
            path,
            im,
            body.as_bytes(),
        )
        .await
    }

    async fn put_acme(&self, revision: u64, slice: &str) -> Reply {
        self.acme(
            "PUT",
            "/v1/tenants/acme/config",
            Some(&format!("\"{revision}\"")),
            slice,
        )
        .await
    }

    fn composed_route_ids(&self) -> Vec<String> {
        self.manager
            .current()
            .config
            .routes
            .iter()
            .map(|r| r.id.clone())
            .collect()
    }
}

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().unwrap()
}

// ------------------------------------------------------------ scope: tokens

#[tokio::test]
async fn f030_admin_scope_matrix_for_tokens() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());

    // Platform scope reaches everything, including the tenant list.
    assert_eq!(
        env.platform("GET", "/v1/tenants", None, "").await.status,
        200
    );
    assert_eq!(
        env.platform("GET", "/v1/config", None, "").await.status,
        200
    );
    assert_eq!(
        env.platform("GET", "/v1/status", None, "").await.status,
        200
    );
    assert_eq!(
        env.platform("GET", "/v1/tenants/acme/status", None, "")
            .await
            .status,
        200
    );

    // Tenant scope: platform-only endpoints answer 403 `platform_only`.
    for path in [
        "/v1/tenants",
        "/v1/config",
        "/v1/config:validate",
        "/v1/config:rollback",
        "/v1/status",
        "/metrics",
    ] {
        let method = if path.contains(':') { "POST" } else { "GET" };
        let r = env.acme(method, path, None, "").await;
        assert_eq!(
            (r.status, r.code().as_str()),
            (403, "platform_only"),
            "{path}"
        );
    }
    // Own tenant works; probes need no credential.
    assert_eq!(
        env.acme("GET", "/v1/tenants/acme", None, "").await.status,
        200
    );
    assert_eq!(
        env.acme("GET", "/v1/tenants/acme/status", None, "")
            .await
            .status,
        200
    );
    assert_eq!(
        call(&env.server, None, "GET", "/healthz", None, b"")
            .await
            .status,
        200
    );
    assert_eq!(
        call(&env.server, None, "GET", "/readyz", None, b"")
            .await
            .status,
        200
    );

    // 404 vs 403 uniformity: another tenant and an unknown tenant answer byte for byte the
    // same (apart from the request id); the platform gets a real 404 for an unknown tenant.
    let other = env.acme("GET", "/v1/tenants/globex/config", None, "").await;
    let unknown = env.acme("GET", "/v1/tenants/nosuch/config", None, "").await;
    assert_eq!((other.status, unknown.status), (404, 404));
    assert_eq!(other.envelope(), unknown.envelope());
    assert_eq!(other.envelope()["code"], "not_found");
    // ... and the same as any unknown path, so there is no oracle at all.
    let nowhere = env.acme("GET", "/v1/nowhere", None, "").await;
    assert_eq!(other.envelope(), nowhere.envelope());
    let real = env
        .platform("GET", "/v1/tenants/nosuch/config", None, "")
        .await;
    assert_eq!((real.status, real.code().as_str()), (404, "not_found"));
    assert_eq!(real.json()["message"], "tenant not found");
    // The tenant segment is validated before any lookup: malformed ids are plain 404s.
    for bad in [
        "ACME",
        "..",
        "a%2Fb",
        "-acme",
        "platform",
        "xn--a",
        &"a".repeat(40),
    ] {
        let r = env
            .platform("GET", &format!("/v1/tenants/{bad}/config"), None, "")
            .await;
        assert_eq!(
            (r.status, r.envelope()["message"].clone()),
            (404, json!("unknown path")),
            "{bad}"
        );
    }

    // Wrong or missing tokens.
    assert_eq!(
        call(&env.server, None, "GET", "/v1/config", None, b"")
            .await
            .status,
        401
    );
    assert_eq!(
        call(
            &env.server,
            Some("x".repeat(40).as_str()),
            "GET",
            "/v1/tenants/acme",
            None,
            b""
        )
        .await
        .status,
        403
    );
    // Denials are audited with the scope and never carry a token.
    let records = env.audit.records();
    assert!(
        records
            .iter()
            .any(|r| r.result == "denied_scope" && r.scope.as_deref() == Some("tenant"))
    );
    assert!(
        records
            .iter()
            .any(|r| r.actor == "tenant:acme:token@127.0.0.1")
    );
    let dump = format!("{records:?}");
    assert!(!dump.contains(ACME_TOKEN) && !dump.contains(TOKEN) && !dump.contains(GLOBEX_TOKEN));
}

#[tokio::test]
async fn fr17_tenant_cannot_touch_another_tenant() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
    assert_eq!(
        env.globex(
            "PUT",
            "/v1/tenants/globex/config",
            Some("\"1\""),
            &globex_slice("/")
        )
        .await
        .status,
        200
    );
    let before = env.service.tenant_slice("globex").unwrap();
    let composed_before = env.manager.current().revision;
    let pem = write_cert(&d.path().join("scratch"), "x", &["x.example.com"]);

    let attempts: Vec<(&str, &str, Option<&str>, Vec<u8>)> = vec![
        ("GET", "/v1/tenants/globex", None, vec![]),
        ("GET", "/v1/tenants/globex/config", None, vec![]),
        (
            "PUT",
            "/v1/tenants/globex/config",
            Some("\"2\""),
            acme_slice("/").into_bytes(),
        ),
        (
            "POST",
            "/v1/tenants/globex/config:validate",
            None,
            acme_slice("/").into_bytes(),
        ),
        (
            "POST",
            "/v1/tenants/globex/config:rollback",
            Some("\"2\""),
            br#"{"targetRevision":1}"#.to_vec(),
        ),
        (
            "PUT",
            "/v1/tenants/globex/assets/evil.pem",
            None,
            pem.clone(),
        ),
        ("GET", "/v1/tenants/globex/assets", None, vec![]),
        ("DELETE", "/v1/tenants/globex/assets/evil.pem", None, vec![]),
        ("GET", "/v1/tenants/globex/status", None, vec![]),
        ("GET", "/v1/tenants/globex/audit", None, vec![]),
        ("GET", "/v1/tenants/globex/metrics", None, vec![]),
    ];
    let baseline = env
        .acme("GET", "/v1/tenants/nosuch", None, "")
        .await
        .envelope();
    for (method, path, im, body) in attempts {
        let r = call(&env.server, Some(ACME_TOKEN), method, path, im, &body).await;
        assert_eq!(r.status, 404, "{method} {path}");
        assert_eq!(r.envelope(), baseline, "{method} {path}");
    }
    // Nothing of globex changed; no new composed revision was published; no file was written.
    assert_eq!(env.service.tenant_slice("globex").unwrap().0, before.0);
    assert_eq!(env.manager.current().revision, composed_before);
    assert!(!d.path().join("state/tenants/globex/evil.pem").exists());
    // Positive control: globex can do all of that on itself.
    assert_eq!(
        env.globex("GET", "/v1/tenants/globex/config", None, "")
            .await
            .status,
        200
    );
}

#[tokio::test]
async fn f030_throttle_also_covers_tenant_tokens() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
    for _ in 0..5 {
        let r = call(
            &env.server,
            Some("wrong-wrong-wrong-wrong-wrong-wrong-wrong"),
            "GET",
            "/v1/tenants/acme",
            None,
            b"",
        )
        .await;
        assert_eq!(r.status, 403);
    }
    // Source is now backing off: even a valid tenant token is refused for a moment.
    let r = env.acme("GET", "/v1/tenants/acme", None, "").await;
    assert_eq!((r.status, r.code().as_str()), (429, "too_many_failures"));
    assert!(r.headers.contains_key(header::RETRY_AFTER));
}

// ----------------------------------------------------------- scope: mTLS

struct Ca {
    cert: X509,
    key: PKey<Private>,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn cn(name: &str) -> openssl::x509::X509Name {
    let mut n = X509NameBuilder::new().unwrap();
    n.append_entry_by_text("CN", name).unwrap();
    n.build()
}

impl Ca {
    fn new(name: &str) -> Self {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        let n = cn(name);
        b.set_subject_name(&n).unwrap();
        b.set_issuer_name(&n).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::from_unix(now() - 3600).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::from_unix(now() + 86_400).unwrap())
            .unwrap();
        b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        Self {
            cert: b.build(),
            key,
        }
    }

    fn leaf(&self, name: &str, dns: &[&str]) -> (X509, PKey<Private>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&cn(name)).unwrap();
        b.set_issuer_name(self.cert.subject_name()).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::from_unix(now() - 60).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::from_unix(now() + 3600).unwrap())
            .unwrap();
        if !dns.is_empty() {
            let mut san = SubjectAlternativeName::new();
            for d in dns {
                san.dns(d);
            }
            let ext = san
                .build(&b.x509v3_context(Some(&self.cert), None))
                .unwrap();
            b.append_extension(ext).unwrap();
        }
        b.sign(&self.key, MessageDigest::sha256()).unwrap();
        (b.build(), key)
    }
}

struct Remote {
    addr: SocketAddr,
    server_ca: X509,
    ca: Ca,
    audit: Arc<MemoryAuditSink>,
    service: Arc<TenantService>,
    _dir: tempfile::TempDir,
}

fn identity(subject: &str, role: AdminRole, tenant: Option<&str>) -> AdminIdentity {
    AdminIdentity {
        subject: subject.into(),
        role,
        tenant: tenant.map(str::to_owned),
    }
}

async fn remote() -> Remote {
    let d = tmp();
    let ca = Ca::new("client ca");
    let server_ca = Ca::new("server ca");
    let (server_cert, server_key) = {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(3).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&cn("admin")).unwrap();
        b.set_issuer_name(server_ca.cert.subject_name()).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::from_unix(now() - 60).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::from_unix(now() + 3600).unwrap())
            .unwrap();
        let san = SubjectAlternativeName::new()
            .ip("127.0.0.1")
            .build(&b.x509v3_context(Some(&server_ca.cert), None))
            .unwrap();
        b.append_extension(san).unwrap();
        b.sign(&server_ca.key, MessageDigest::sha256()).unwrap();
        (b.build(), key)
    };
    let identities = vec![
        identity("ops", AdminRole::Write, None),
        identity("acme-ci", AdminRole::Write, Some("acme")),
        identity("acme-reader", AdminRole::ReadOnly, Some("acme")),
        identity("globex-ci", AdminRole::Write, Some("globex")),
    ];
    let tls = AdminTls::new(
        &server_cert.to_pem().unwrap(),
        &server_key.private_key_to_pem_pkcs8().unwrap(),
        &ca.cert.to_pem().unwrap(),
        &identities,
    )
    .unwrap();
    let (manager, service, _) =
        open_service(d.path(), &Cfg::default(), TenantHooks::default()).unwrap();
    let audit = Arc::new(MemoryAuditSink::new(500));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = AdminServer::new_with_tenancy(
        TOKEN.as_bytes().to_vec(),
        AdminEndpoint::Tcp(addr),
        1 << 20,
        manager,
        audit.clone(),
        None,
        Some(tls),
        Some(TenancyAuth {
            service: service.clone(),
            tokens: vec![
                ("acme".into(), ACME_TOKEN.as_bytes().to_vec()),
                ("globex".into(), GLOBEX_TOKEN.as_bytes().to_vec()),
            ],
        }),
    )
    .unwrap();
    tokio::spawn(async move {
        server.serve_tcp(listener, std::future::pending()).await;
    });
    Remote {
        addr,
        server_ca: server_ca.cert,
        ca,
        audit,
        service,
        _dir: d,
    }
}

async fn tls_call(
    remote: &Remote,
    client: &(X509, PKey<Private>),
    method: &str,
    path: &str,
    token: &str,
    if_match: Option<&str>,
    body: &str,
) -> (u16, String) {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).unwrap();
    builder.set_verify(SslVerifyMode::PEER);
    builder
        .cert_store_mut()
        .add_cert(remote.server_ca.clone())
        .unwrap();
    builder.set_certificate(&client.0).unwrap();
    builder.set_private_key(&client.1).unwrap();
    let ssl = builder
        .build()
        .configure()
        .and_then(|c| c.into_ssl("127.0.0.1"))
        .unwrap();
    let tcp = TcpStream::connect(remote.addr).await.unwrap();
    let mut tls = tokio_openssl::SslStream::new(ssl, tcp).unwrap();
    Pin::new(&mut tls).connect().await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "admin")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"));
    if let Some(m) = if_match {
        request = request.header("if-match", m);
    }
    let response = tokio::time::timeout(
        Duration::from_secs(5),
        sender.send_request(
            request
                .body(Full::new(Bytes::from(body.to_owned())))
                .unwrap(),
        ),
    )
    .await
    .unwrap()
    .unwrap();
    let status = response.status().as_u16();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[tokio::test]
async fn f030_admin_scope_matrix_for_certificates() {
    let r = remote().await;
    let ops = r.ca.leaf("ops", &[]);
    let acme = r.ca.leaf("acme-ci", &[]);
    let acme_ro = r.ca.leaf("acme-reader", &[]);
    let globex = r.ca.leaf("globex-ci", &[]);
    let mixed = r.ca.leaf("mixed", &["ops", "acme-ci"]);
    let unmapped = r.ca.leaf("stranger", &[]);

    // Positive controls: each certificate with ITS scope's token.
    let (s, _) = tls_call(&r, &ops, "GET", "/v1/tenants", TOKEN, None, "").await;
    assert_eq!(s, 200);
    let (s, _) = tls_call(
        &r,
        &acme,
        "GET",
        "/v1/tenants/acme/status",
        ACME_TOKEN,
        None,
        "",
    )
    .await;
    assert_eq!(s, 200);
    let (s, _) = tls_call(
        &r,
        &globex,
        "GET",
        "/v1/tenants/globex/status",
        GLOBEX_TOKEN,
        None,
        "",
    )
    .await;
    assert_eq!(s, 200);

    // A tenant certificate presenting the platform token (or another tenant's token) is 403.
    for token in [TOKEN, GLOBEX_TOKEN] {
        let (s, body) =
            tls_call(&r, &acme, "GET", "/v1/tenants/acme/status", token, None, "").await;
        assert_eq!(s, 403, "{body}");
    }
    // A platform certificate presenting a tenant token is 403 too.
    let (s, _) = tls_call(&r, &ops, "GET", "/v1/tenants", ACME_TOKEN, None, "").await;
    assert_eq!(s, 403);
    // A certificate with entries of different scopes is refused whatever the token.
    for token in [TOKEN, ACME_TOKEN] {
        let (s, body) = tls_call(
            &r,
            &mixed,
            "GET",
            "/v1/tenants/acme/status",
            token,
            None,
            "",
        )
        .await;
        assert_eq!(s, 403, "{body}");
    }
    // Unmapped certificate stays 403 `denied_identity`.
    let (s, _) = tls_call(
        &r,
        &unmapped,
        "GET",
        "/v1/tenants/acme/status",
        ACME_TOKEN,
        None,
        "",
    )
    .await;
    assert_eq!(s, 403);

    // Tenant certificate: own scope only, 403 for platform endpoints, 404 for other tenants.
    let (s, body) = tls_call(&r, &acme, "GET", "/v1/status", ACME_TOKEN, None, "").await;
    assert_eq!(s, 403);
    assert!(body.contains("platform_only"));
    let (s, _) = tls_call(
        &r,
        &acme,
        "GET",
        "/v1/tenants/globex/status",
        ACME_TOKEN,
        None,
        "",
    )
    .await;
    assert_eq!(s, 404);

    // ReadOnly role inside a tenant scope: reads work, every write is 403.
    let (s, _) = tls_call(
        &r,
        &acme_ro,
        "GET",
        "/v1/tenants/acme/config",
        ACME_TOKEN,
        None,
        "",
    )
    .await;
    assert_eq!(s, 200);
    let slice = acme_slice("/");
    for (method, path, im, body) in [
        (
            "PUT",
            "/v1/tenants/acme/config",
            Some("\"1\""),
            slice.as_str(),
        ),
        (
            "POST",
            "/v1/tenants/acme/config:validate",
            None,
            slice.as_str(),
        ),
        (
            "POST",
            "/v1/tenants/acme/config:rollback",
            Some("\"1\""),
            r#"{"targetRevision":1}"#,
        ),
        ("PUT", "/v1/tenants/acme/assets/a.pem", None, "x"),
        ("DELETE", "/v1/tenants/acme/assets/a.pem", None, ""),
    ] {
        let (s, body) = tls_call(&r, &acme_ro, method, path, ACME_TOKEN, im, body).await;
        assert_eq!(s, 403, "{method} {path}");
        assert!(body.contains("read_only_identity"), "{body}");
    }
    assert_eq!(r.service.tenant_slice("acme").unwrap().0, 1);

    // Write role in scope: PUT works and the audit actor names scope, subject and peer.
    let (s, body) = tls_call(
        &r,
        &acme,
        "PUT",
        "/v1/tenants/acme/config",
        ACME_TOKEN,
        Some("\"1\""),
        &slice,
    )
    .await;
    assert_eq!(s, 200, "{body}");
    let records = r.audit.records();
    assert!(
        records
            .iter()
            .any(|a| a.actor == "tenant:acme:cert:acme-ci@127.0.0.1"
                && a.action == "tenant.apply"
                && a.tenant.as_deref() == Some("acme")
                && a.scope.as_deref() == Some("tenant")),
        "{records:?}"
    );
    assert!(records.iter().any(|a| a.result == "denied_scope"));
    assert!(records.iter().any(|a| a.result == "denied_identity"));
    assert!(records.iter().any(|a| a.result == "denied_role"));
    // Platform actors keep the v0.3 shape.
    assert!(records.iter().any(|a| a.actor == "mtls:ops@127.0.0.1"));
}

// -------------------------------------------------------- revisions & writes

#[tokio::test]
async fn f029_revisions_are_independent_and_if_match_is_per_tenant() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
    let platform = env.platform("GET", "/v1/config", None, "").await;
    assert_eq!(platform.headers["etag"], "\"1\"");
    let tenant = env.acme("GET", "/v1/tenants/acme/config", None, "").await;
    assert_eq!(tenant.headers["etag"], "\"1\"");

    // A tenant write does not stale the platform If-Match.
    let put = env.put_acme(1, &acme_slice("/v1")).await;
    assert_eq!(put.status, 200, "{}", put.body);
    let body = put.json();
    assert_eq!(body["tenantRevision"], 2);
    assert_eq!(body["composedRevision"], 2);
    assert_eq!(body["usage"]["routes"], 1);
    assert_eq!(body["excluded"], json!([]));
    assert_eq!(env.composed_route_ids(), ["platform-health", "acme/r"]);

    let mut base: Value =
        env.platform("GET", "/v1/config", None, "").await.json()["config"].clone();
    assert!(
        base["routes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["id"] != "acme/r")
    );
    base["routes"][0]["pathPrefix"] = json!("/changed");
    let platform_put = env
        .platform("PUT", "/v1/config", Some("\"1\""), &base.to_string())
        .await;
    assert_eq!(platform_put.status, 200, "{}", platform_put.body);
    assert_eq!(platform_put.json()["platformRevision"], 2);
    assert_eq!(platform_put.json()["composedRevision"], 3);
    // ... and the platform write did not stale the tenant's.
    assert_eq!(
        env.acme("GET", "/v1/tenants/acme/config", None, "")
            .await
            .headers["etag"],
        "\"2\""
    );
    assert_eq!(env.put_acme(2, &acme_slice("/v2")).await.status, 200);

    // 428 / 400 / 412, as on the platform endpoints.
    let r = env
        .acme("PUT", "/v1/tenants/acme/config", None, &acme_slice("/"))
        .await;
    assert_eq!(
        (r.status, r.code().as_str()),
        (428, "precondition_required")
    );
    let r = env
        .acme(
            "PUT",
            "/v1/tenants/acme/config",
            Some("\"x\""),
            &acme_slice("/"),
        )
        .await;
    assert_eq!((r.status, r.code().as_str()), (400, "invalid_if_match"));
    let r = env.put_acme(1, &acme_slice("/")).await;
    assert_eq!((r.status, r.code().as_str()), (412, "revision_conflict"));
    // Platform stale If-Match is still 412 and does not touch tenants.
    let r = env
        .platform("PUT", "/v1/config", Some("\"1\""), &base.to_string())
        .await;
    assert_eq!(r.status, 412);
    assert_eq!(env.service.tenant_slice("acme").unwrap().0, 3);
}

#[tokio::test]
async fn f030_one_tenants_invalid_slice_never_blocks_another() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
    // acme submits routes for a host it does not own and an upstream outside its networks.
    let bad = json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "routes": [
            {"id": "steal", "listener": "web", "host": "globex.example.com", "pathPrefix": "/", "upstream": "u"},
            {"id": "ssrf", "listener": "web", "host": "acme.example.com", "pathPrefix": "/m", "upstream": "meta"},
        ],
        "upstreams": [
            {"id": "u", "endpoints": [{"address": "10.20.0.5:8080", "weight": 1}]},
            {"id": "meta", "endpoints": [{"address": "169.254.169.254:80", "weight": 1}]},
        ],
    })
    .to_string();
    let r = env.put_acme(1, &bad).await;
    assert_eq!(
        (r.status, r.code().as_str()),
        (422, "invalid_slice"),
        "{}",
        r.body
    );
    let violations = r.json()["violations"].as_array().unwrap().clone();
    assert!(
        violations.len() >= 2 && violations.len() <= 20,
        "{violations:?}"
    );
    // Nothing was stored or published, and the message does not name the other tenant's
    // objects beyond the reason.
    assert_eq!(env.service.tenant_slice("acme").unwrap().0, 1);
    assert_eq!(env.manager.current().revision, 1);
    // globex carries on.
    let ok = env
        .globex(
            "PUT",
            "/v1/tenants/globex/config",
            Some("\"1\""),
            &globex_slice("/"),
        )
        .await;
    assert_eq!(ok.status, 200, "{}", ok.body);
    assert!(env.composed_route_ids().contains(&"globex/r".to_owned()));
    // Lenient path: the platform removes acme's listener; acme's route is excluded with a
    // visible status, globex keeps being served and the publish succeeds.
    assert_eq!(env.put_acme(1, &acme_slice("/v1")).await.status, 200);
    let mut base = env.platform("GET", "/v1/config", None, "").await.json()["config"].clone();
    base["tenancy"]["tenants"][0]["listeners"] = json!([]);
    let r = env
        .platform("PUT", "/v1/config", Some("\"1\""), &base.to_string())
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let excluded = r.json()["excluded"].as_array().unwrap().clone();
    assert!(
        excluded
            .iter()
            .any(|e| e["tenant"] == "acme" && e["kind"] == "route"),
        "{excluded:?}"
    );
    assert!(env.composed_route_ids().contains(&"globex/r".to_owned()));
    assert!(!env.composed_route_ids().contains(&"acme/r".to_owned()));
    let status = env
        .acme("GET", "/v1/tenants/acme/status", None, "")
        .await
        .json();
    assert!(
        status["excluded"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["reason"] == "listenerNotPermitted")
    );
    // The tenant's view never lists other tenants' exclusions.
    assert!(
        status["excluded"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["tenant"] == "acme")
    );
}

#[tokio::test]
async fn f029_validate_is_a_strict_dry_run() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
    let ok = env
        .acme(
            "POST",
            "/v1/tenants/acme/config:validate",
            None,
            &acme_slice("/"),
        )
        .await;
    assert_eq!(ok.status, 200, "{}", ok.body);
    assert_eq!(ok.json()["valid"], true);
    assert_eq!(ok.json()["usage"]["routes"], 1);
    let bad = env
        .acme(
            "POST",
            "/v1/tenants/acme/config:validate",
            None,
            &globex_slice("/"),
        )
        .await;
    assert_eq!((bad.status, bad.code().as_str()), (422, "invalid_slice"));
    // Nothing stored or published.
    assert_eq!(env.service.tenant_slice("acme").unwrap().0, 1);
    assert_eq!(env.manager.current().revision, 1);
    assert!(env.recorder.applied.lock().unwrap().is_empty());
    // Bad documents: 415, 400 (empty, syntax), 422 (unknown field).
    let r = env
        .server
        .handle(
            Request::builder()
                .method("POST")
                .uri("/v1/tenants/acme/config:validate")
                .header("authorization", format!("Bearer {ACME_TOKEN}"))
                .header("content-type", "text/plain")
                .body(Full::new(Bytes::from("x")))
                .unwrap(),
            None,
        )
        .await;
    assert_eq!(r.status().as_u16(), 415);
    let r = env
        .acme("POST", "/v1/tenants/acme/config:validate", None, "")
        .await;
    assert_eq!(r.status, 400);
    let r = env
        .acme("POST", "/v1/tenants/acme/config:validate", None, "{")
        .await;
    assert_eq!(r.status, 400);
    let r = env
        .acme(
            "POST",
            "/v1/tenants/acme/config:validate",
            None,
            r#"{"apiVersion":"ferrum.io/v1alpha1","tenant":"globex"}"#,
        )
        .await;
    assert_eq!(r.status, 422);
}

#[tokio::test]
async fn f029_tenant_body_is_capped_by_the_tenants_config_budget() {
    let d = tmp();
    let cfg = Cfg {
        acme_max_config_bytes: Some(2048),
        ..Cfg::default()
    };
    let env = env_in(d.path(), &cfg, TenantHooks::default());
    let padding = json!({"apiVersion": "ferrum.io/v1alpha1", "pad": "x".repeat(4000)}).to_string();
    let r = env.put_acme(1, &padding).await;
    assert_eq!((r.status, r.code().as_str()), (413, "payload_too_large"));
    // globex (default 256 KiB budget) is not capped by acme's.
    let r = env
        .globex("POST", "/v1/tenants/globex/config:validate", None, &padding)
        .await;
    assert_ne!(r.status, 413);
}

#[tokio::test]
async fn f029_validate_spends_the_tenant_write_budget() {
    // Review fix R2: a validate is a full compose + preflight, so it is rate limited too.
    let d = tmp();
    let cfg = Cfg {
        acme_writes: 3,
        ..Cfg::default()
    };
    let env = env_in(d.path(), &cfg, TenantHooks::default());
    let body = acme_slice("/v");
    let mut statuses = Vec::new();
    for _ in 0..6 {
        statuses.push(
            env.acme("POST", "/v1/tenants/acme/config:validate", None, &body)
                .await
                .status,
        );
    }
    assert!(statuses[..3].iter().all(|s| *s == 200), "{statuses:?}");
    assert!(statuses[3..].iter().all(|s| *s == 429), "{statuses:?}");
    // Positive control: another tenant's validate is unaffected.
    let r = env
        .globex(
            "POST",
            "/v1/tenants/globex/config:validate",
            None,
            &globex_slice("/"),
        )
        .await;
    assert_eq!(r.status, 200);
}

#[tokio::test]
async fn f029_write_rate_bucket_per_tenant() {
    let d = tmp();
    let cfg = Cfg {
        acme_writes: 2,
        ..Cfg::default()
    };
    let env = env_in(d.path(), &cfg, TenantHooks::default());
    let mut statuses = Vec::new();
    for i in 1..=4u64 {
        statuses.push(env.put_acme(i, &acme_slice(&format!("/v{i}"))).await.status);
    }
    assert_eq!(statuses, [200, 200, 429, 429]);
    let r = env.put_acme(3, &acme_slice("/z")).await;
    assert_eq!((r.status, r.code().as_str()), (429, "write_rate_exceeded"));
    assert!(
        r.headers[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= 1
    );
    // Assets and rollback draw from the same bucket.
    assert_eq!(
        env.acme("PUT", "/v1/tenants/acme/assets/a.pem", None, "x")
            .await
            .status,
        429
    );
    assert_eq!(
        env.acme(
            "POST",
            "/v1/tenants/acme/config:rollback",
            Some("\"3\""),
            r#"{"targetRevision":1}"#
        )
        .await
        .status,
        429
    );
    // Another tenant and the platform are unaffected; reads are never limited.
    assert_eq!(
        env.globex(
            "PUT",
            "/v1/tenants/globex/config",
            Some("\"1\""),
            &globex_slice("/")
        )
        .await
        .status,
        200
    );
    assert_eq!(
        env.platform(
            "PUT",
            "/v1/tenants/acme/config",
            Some("\"3\""),
            &acme_slice("/p")
        )
        .await
        .status,
        200
    );
    assert_eq!(
        env.acme("GET", "/v1/tenants/acme/config", None, "")
            .await
            .status,
        200
    );
    // The refusals are audited as quota and the served slice is the last accepted one.
    assert!(
        env.audit
            .records()
            .iter()
            .any(|a| a.result == "quota" && a.tenant.as_deref() == Some("acme"))
    );
}

#[tokio::test]
async fn fr17_tenant_rollback_is_a_new_revision_of_its_own_slice() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
    assert_eq!(env.put_acme(1, &acme_slice("/a")).await.status, 200);
    assert_eq!(env.put_acme(2, &acme_slice("/b")).await.status, 200);
    assert_eq!(
        env.globex(
            "PUT",
            "/v1/tenants/globex/config",
            Some("\"1\""),
            &globex_slice("/g")
        )
        .await
        .status,
        200
    );
    let r = env
        .acme(
            "POST",
            "/v1/tenants/acme/config:rollback",
            Some("\"3\""),
            r#"{"targetRevision":2}"#,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["tenantRevision"], 4);
    let slice = env
        .acme("GET", "/v1/tenants/acme/config", None, "")
        .await
        .json();
    assert_eq!(slice["config"]["routes"][0]["pathPrefix"], "/a");
    assert_eq!(slice["revision"], 4);
    // globex untouched by acme's rollback.
    assert_eq!(env.service.tenant_slice("globex").unwrap().0, 2);
    // Unknown target 404, stale If-Match 412, malformed body 400.
    let r = env
        .acme(
            "POST",
            "/v1/tenants/acme/config:rollback",
            Some("\"4\""),
            r#"{"targetRevision":99}"#,
        )
        .await;
    assert_eq!(
        (r.status, r.code().as_str()),
        (404, "revision_not_retained")
    );
    let r = env
        .acme(
            "POST",
            "/v1/tenants/acme/config:rollback",
            Some("\"1\""),
            r#"{"targetRevision":1}"#,
        )
        .await;
    assert_eq!(r.status, 412);
    let r = env
        .acme(
            "POST",
            "/v1/tenants/acme/config:rollback",
            Some("\"4\""),
            r#"{"target":1}"#,
        )
        .await;
    assert_eq!(r.status, 400);
}

#[tokio::test]
async fn f030_platform_rollback_leaves_tenant_slices_untouched() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
    assert_eq!(env.put_acme(1, &acme_slice("/a")).await.status, 200); // composed 2
    let mut base = env.platform("GET", "/v1/config", None, "").await.json()["config"].clone();
    base["routes"][0]["pathPrefix"] = json!("/changed");
    let r = env
        .platform("PUT", "/v1/config", Some("\"1\""), &base.to_string())
        .await;
    assert_eq!(r.status, 200, "{}", r.body); // composed 3, platform 2
    assert_eq!(
        env.manager.current().config.routes[0]
            .path_prefix
            .as_deref(),
        Some("/changed")
    );

    // Roll the platform back to composed revision 1 (before acme existed).
    let r = env
        .platform(
            "POST",
            "/v1/config:rollback",
            Some("\"2\""),
            r#"{"targetRevision":1}"#,
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["platformRevision"], 3);
    let current = env.manager.current().config;
    assert_eq!(
        current.routes[0].path_prefix.as_deref(),
        Some("/healthz"),
        "platform content restored"
    );
    assert!(
        current.routes.iter().any(|route| route.id == "acme/r"),
        "the tenant's route was not reverted"
    );
    assert_eq!(env.service.tenant_slice("acme").unwrap().0, 2);
    assert_eq!(
        env.acme("GET", "/v1/tenants/acme/config", None, "")
            .await
            .json()["config"]["routes"][0]["pathPrefix"],
        "/a"
    );
    // Stale If-Match 412; unretained 404.
    let r = env
        .platform(
            "POST",
            "/v1/config:rollback",
            Some("\"1\""),
            r#"{"targetRevision":1}"#,
        )
        .await;
    assert_eq!(r.status, 412);
    let r = env
        .platform(
            "POST",
            "/v1/config:rollback",
            Some("\"3\""),
            r#"{"targetRevision":999}"#,
        )
        .await;
    assert_eq!(
        (r.status, r.code().as_str()),
        (404, "revision_not_retained")
    );
}

#[tokio::test]
async fn f029_remove_tenants_guard_and_platform_path_rules() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
    assert_eq!(env.put_acme(1, &acme_slice("/a")).await.status, 200);
    let base = env.platform("GET", "/v1/config", None, "").await.json()["config"].clone();

    // Dropping a tenant that still owns objects needs ?removeTenants.
    let mut without_acme = base.clone();
    without_acme["tenancy"]["tenants"] = json!([base["tenancy"]["tenants"][1].clone()]);
    let r = env
        .platform(
            "PUT",
            "/v1/config",
            Some("\"1\""),
            &without_acme.to_string(),
        )
        .await;
    assert_eq!(
        (r.status, r.code().as_str()),
        (422, "tenant_not_empty"),
        "{}",
        r.body
    );
    assert_eq!(env.service.platform_revision(), 1);
    // removeTenants naming a tenant that stays is refused; malformed ids are 400.
    let r = env
        .platform(
            "PUT",
            "/v1/config?removeTenants=acme,globex",
            Some("\"1\""),
            &without_acme.to_string(),
        )
        .await;
    assert_eq!(
        (r.status, r.code().as_str()),
        (422, "invalid_remove_tenants")
    );
    let r = env
        .platform(
            "PUT",
            "/v1/config?removeTenants=A/B",
            Some("\"1\""),
            &without_acme.to_string(),
        )
        .await;
    assert_eq!(r.status, 400);
    // With the explicit list the tenant and its slice go away, composed config included.
    let r = env
        .platform(
            "PUT",
            "/v1/config?removeTenants=acme",
            Some("\"1\""),
            &without_acme.to_string(),
        )
        .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(!env.composed_route_ids().contains(&"acme/r".to_owned()));
    assert_eq!(
        env.platform("GET", "/v1/tenants/acme", None, "")
            .await
            .status,
        404
    );
    // Token hot reload: the removed tenant's token is dead at once (403), not merely scoped to
    // a tenant that is gone (it used to be 404 while tokens were fixed at start-up).
    assert_eq!(
        env.acme("GET", "/v1/tenants/acme", None, "").await.status,
        403
    );
    // An empty tenant needs no list.
    let mut without_globex = without_acme.clone();
    without_globex["tenancy"]["tenants"] = json!([]);
    let r = env
        .platform(
            "PUT",
            "/v1/config",
            Some("\"2\""),
            &without_globex.to_string(),
        )
        .await;
    assert_ne!(r.status, 412, "{}", r.body);

    // Tagged objects are refused on the platform path; tenancy cannot be removed.
    let env2 = env_in(tmp().path(), &Cfg::default(), TenantHooks::default());
    // A tenant-tagged route that fails the ownership checks is refused at parse time; a
    // well-formed composed form (which a Kubernetes provider or a hand-written file may carry)
    // is refused on the admin platform path by name.
    let mut tagged = base.clone();
    tagged["routes"][0]["tenant"] = json!("acme");
    let r = env2
        .platform("PUT", "/v1/config", Some("\"1\""), &tagged.to_string())
        .await;
    assert_eq!(r.status, 422, "{}", r.body);
    let mut composed_form = base.clone();
    composed_form["routes"] = json!([
        {"id": "platform-health", "listener": "web", "host": "platform.example.com", "pathPrefix": "/healthz", "upstream": "shared"},
        {"id": "acme/r", "tenant": "acme", "listener": "web", "host": "acme.example.com", "pathPrefix": "/", "upstream": "acme/u"},
    ]);
    composed_form["upstreams"] = json!([
        {"id": "shared", "endpoints": [{"address": "10.0.9.1:8080", "weight": 1}]},
        {"id": "acme/u", "tenant": "acme", "endpoints": [{"address": "10.20.0.5:8080", "weight": 1}]},
    ]);
    let r = env2
        .platform(
            "PUT",
            "/v1/config",
            Some("\"1\""),
            &composed_form.to_string(),
        )
        .await;
    assert_eq!(
        (r.status, r.code().as_str()),
        (422, "tenant_objects_not_allowed"),
        "{}",
        r.body
    );
    assert!(!env2.composed_route_ids().contains(&"acme/r".to_owned()));
    let mut no_tenancy = base.clone();
    no_tenancy.as_object_mut().unwrap().remove("tenancy");
    let r = env2
        .platform("PUT", "/v1/config", Some("\"1\""), &no_tenancy.to_string())
        .await;
    assert_eq!(r.status, 422, "{}", r.body);
}

// -------------------------------------------------------------- reads

#[tokio::test]
async fn fr17_reads_are_redacted_and_platform_view_strips_tenant_objects() {
    let d = tmp();
    let cfg = Cfg {
        tls: true,
        ..Cfg::default()
    };
    let env = env_in(d.path(), &cfg, TenantHooks::default());
    // A tenant certificate through the asset API, referenced by its slice.
    let pem = write_cert(&d.path().join("scratch"), "web", &["acme.example.com"]);
    let key = fs::read(d.path().join("scratch/web.key")).unwrap();
    assert_eq!(
        call(
            &env.server,
            Some(ACME_TOKEN),
            "PUT",
            "/v1/tenants/acme/assets/web.pem",
            None,
            &pem
        )
        .await
        .status,
        200
    );
    assert_eq!(
        call(
            &env.server,
            Some(ACME_TOKEN),
            "PUT",
            "/v1/tenants/acme/assets/web.key",
            None,
            &key
        )
        .await
        .status,
        200
    );
    let slice = json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "routes": [{"id": "r", "listener": "secure", "host": "acme.example.com", "pathPrefix": "/", "upstream": "u"}],
        "upstreams": [{"id": "u", "endpoints": [{"address": "10.20.0.5:8080", "weight": 1}]}],
        "certificates": [{"id": "web", "certFile": "web.pem", "keyFile": "web.key",
                          "hosts": ["acme.example.com"], "listeners": ["secure"]}],
    })
    .to_string();
    let r = env.put_acme(1, &slice).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["excluded"], json!([]), "{}", r.body);

    // The slice shows asset names only: no directory of the host leaks.
    let got = env.acme("GET", "/v1/tenants/acme/config", None, "").await;
    assert_eq!(
        got.json()["config"]["certificates"][0]["certFile"],
        "web.pem"
    );
    assert!(
        !got.body.contains(d.path().to_str().unwrap()),
        "{}",
        got.body
    );
    // Platform base: tenant objects stripped, tenancy kept; composed view has them qualified.
    let base = env.platform("GET", "/v1/config", None, "").await.json();
    assert!(
        base["config"]["routes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["id"] == "platform-health")
    );
    assert!(base["config"]["tenancy"].is_object());
    assert!(
        base["config"]["listeners"][1]["tls"]["certificates"].is_null()
            || base["config"]["listeners"][1]["tls"]["certificates"]
                .as_array()
                .is_some_and(Vec::is_empty)
    );
    let composed = env
        .platform("GET", "/v1/config?view=composed", None, "")
        .await
        .json();
    assert!(
        composed["config"]["routes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["id"] == "acme/r")
    );
    assert_eq!(composed["view"], "composed");
    assert_eq!(
        env.platform("GET", "/v1/config?view=bogus", None, "")
            .await
            .status,
        400
    );
    // No secret material anywhere.
    for text in [&got.body, &base.to_string(), &composed.to_string()] {
        assert!(
            !text.contains("PRIVATE KEY") && !text.contains(TOKEN) && !text.contains(ACME_TOKEN)
        );
    }
}

#[tokio::test]
async fn f030_tenant_status_audit_and_metrics_hooks() {
    let d = tmp();
    let hooks = TenantHooks {
        usage: Some(Arc::new(|| {
            vec![
                TenantRuntimeUsage {
                    tenant: "acme".into(),
                    in_flight: 7,
                    websockets: 2,
                },
                TenantRuntimeUsage {
                    tenant: "globex".into(),
                    in_flight: 99,
                    websockets: 99,
                },
            ]
        })),
        metrics: Some(Arc::new(|t| {
            format!("tenant_in_flight{{tenant=\"{t}\"}} 1\n")
        })),
    };
    // 300 validates below fill the audit ring; they spend the write budget (review fix R2).
    let cfg = Cfg {
        acme_writes: 6_000,
        ..Cfg::default()
    };
    let env = env_in(d.path(), &cfg, hooks);
    assert_eq!(env.put_acme(1, &acme_slice("/a")).await.status, 200);
    let status = env
        .acme("GET", "/v1/tenants/acme/status", None, "")
        .await
        .json();
    assert_eq!(status["runtime"], json!({"inFlight": 7, "websockets": 2}));
    assert_eq!(status["tenantRevision"], 2);
    assert_eq!(status["composedRevision"], 2);
    assert_eq!(status["appliedRevision"], 2);
    assert_eq!(status["ready"], true);
    assert_eq!(status["usage"]["routes"], 1);
    assert_eq!(status["budgets"]["maxRoutes"], 100);
    assert_eq!(status["excludedTruncated"], false);

    // Metrics are the tenant-filtered exposition of the caller's own tenant.
    let m = env.acme("GET", "/v1/tenants/acme/metrics", None, "").await;
    assert_eq!(m.body, "tenant_in_flight{tenant=\"acme\"} 1\n");
    assert!(!m.body.contains("globex"));
    assert_eq!(
        env.acme("GET", "/v1/tenants/globex/metrics", None, "")
            .await
            .status,
        404
    );

    // Audit ring: only this tenant's records, newest last, bounded at 256, `limit` validated.
    for _ in 0..300 {
        let r = env
            .acme(
                "POST",
                "/v1/tenants/acme/config:validate",
                None,
                &acme_slice("/a"),
            )
            .await;
        assert_eq!(r.status, 200);
    }
    let all = env
        .acme("GET", "/v1/tenants/acme/audit?limit=256", None, "")
        .await
        .json();
    let all = all.as_array().unwrap();
    assert_eq!(all.len(), 256);
    assert!(
        all.iter()
            .all(|r| r["tenant"] == "acme" && r["scope"] == "tenant")
    );
    let few = env
        .acme("GET", "/v1/tenants/acme/audit?limit=3", None, "")
        .await
        .json();
    assert_eq!(few.as_array().unwrap().len(), 3);
    for bad in ["0", "257", "x"] {
        let r = env
            .acme(
                "GET",
                &format!("/v1/tenants/acme/audit?limit={bad}"),
                None,
                "",
            )
            .await;
        assert_eq!(
            (r.status, r.code().as_str()),
            (400, "invalid_query"),
            "{bad}"
        );
    }
    let other = env
        .globex("GET", "/v1/tenants/globex/audit", None, "")
        .await
        .json();
    assert!(
        other.as_array().unwrap().is_empty(),
        "globex sees none of acme's records"
    );
    // The platform acting on acme's slice shows up in acme's ring, with platform scope.
    assert_eq!(
        env.platform(
            "PUT",
            "/v1/tenants/acme/config",
            Some("\"2\""),
            &acme_slice("/p")
        )
        .await
        .status,
        200
    );
    let ring = env
        .acme("GET", "/v1/tenants/acme/audit?limit=1", None, "")
        .await
        .json();
    assert_eq!(ring[0]["scope"], "platform");
    assert_eq!(ring[0]["tenant"], "acme");
    // Bodies, digests of other tenants and secrets are never recorded.
    let dump = format!("{:?}", env.audit.records());
    assert!(!dump.contains("10.20.0.5") && !dump.contains(ACME_TOKEN));
    // Platform list shows both tenants with usage, budgets and excluded counts.
    let list = env.platform("GET", "/v1/tenants", None, "").await.json();
    assert_eq!(list.as_array().unwrap().len(), 2);
    assert_eq!(list[0]["id"], "acme");
    assert!(list[0]["excludedCount"].is_number() && list[0]["budgets"]["maxRoutes"].is_number());
}

// -------------------------------------------------------------- assets

#[tokio::test]
async fn fr17_assets_are_write_only_confined_and_bounded() {
    let d = tmp();
    let cfg = Cfg {
        tls: true,
        acme_writes: 1000,
        ..Cfg::default()
    };
    let env = env_in(d.path(), &cfg, TenantHooks::default());
    let pem = write_cert(&d.path().join("scratch"), "web", &["acme.example.com"]);
    let key = fs::read(d.path().join("scratch/web.key")).unwrap();

    let r = call(
        &env.server,
        Some(ACME_TOKEN),
        "PUT",
        "/v1/tenants/acme/assets/web.pem",
        None,
        &pem,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let info = r.json();
    assert_eq!(info["name"], "web.pem");
    assert_eq!(info["sha256"].as_str().unwrap().len(), 64);
    assert!(info["notAfter"].as_i64().unwrap() > now());
    let path = state_dir(d.path()).join("tenants/acme/web.pem");
    assert_eq!(fs::read(&path).unwrap(), pem);
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Contents are never readable: the list has names, digests and sizes only.
    let list = env.acme("GET", "/v1/tenants/acme/assets", None, "").await;
    assert!(!list.body.contains("BEGIN") && !list.body.contains("MII"));
    assert_eq!(list.json()[0]["name"], "web.pem");
    let get = env
        .acme("GET", "/v1/tenants/acme/assets/web.pem", None, "")
        .await;
    assert_eq!(get.status, 405);
    assert!(!get.body.contains("BEGIN"));
    assert_eq!(globex_assets(&env).await, 0, "assets are per tenant");

    // Names: only [a-z0-9._-]{1,64}, no leading dot; traversal never reaches the filesystem.
    for bad in [
        "UP.pem",
        ".hidden",
        "..",
        "x%2F..%2Fy",
        &"a".repeat(65),
        "caf%C3%A9",
    ] {
        let r = call(
            &env.server,
            Some(ACME_TOKEN),
            "PUT",
            &format!("/v1/tenants/acme/assets/{bad}"),
            None,
            &pem,
        )
        .await;
        assert!(matches!(r.status, 404 | 422), "{bad}: {}", r.status);
    }
    let r = call(
        &env.server,
        Some(ACME_TOKEN),
        "PUT",
        "/v1/tenants/acme/assets/a/b.pem",
        None,
        &pem,
    )
    .await;
    assert_eq!(r.status, 404);
    assert!(!state_dir(d.path()).join("tenants/acme/a").exists());
    // PEM only, size bounded.
    let r = call(
        &env.server,
        Some(ACME_TOKEN),
        "PUT",
        "/v1/tenants/acme/assets/junk.pem",
        None,
        b"not a pem",
    )
    .await;
    assert_eq!((r.status, r.code().as_str()), (422, "invalid_asset"));
    let big = vec![b'A'; (1 << 20) + 1];
    let r = call(
        &env.server,
        Some(ACME_TOKEN),
        "PUT",
        "/v1/tenants/acme/assets/big.pem",
        None,
        &big,
    )
    .await;
    assert_eq!(r.status, 413);

    // A referenced asset cannot be deleted; an unreferenced one can.
    assert_eq!(
        call(
            &env.server,
            Some(ACME_TOKEN),
            "PUT",
            "/v1/tenants/acme/assets/web.key",
            None,
            &key
        )
        .await
        .status,
        200
    );
    let slice = json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "certificates": [{"id": "web", "certFile": "web.pem", "keyFile": "web.key",
                          "hosts": ["acme.example.com"], "listeners": ["secure"]}],
    })
    .to_string();
    let r = env.put_acme(1, &slice).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = env
        .acme("DELETE", "/v1/tenants/acme/assets/web.pem", None, "")
        .await;
    assert_eq!((r.status, r.code().as_str()), (409, "asset_in_use"));
    assert!(path.exists());
    // Replacing a referenced asset republishes the composed config (certificate rotation).
    let revision = env.manager.current().revision;
    let r = call(
        &env.server,
        Some(ACME_TOKEN),
        "PUT",
        "/v1/tenants/acme/assets/web.pem",
        None,
        &pem,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(r.json()["composedRevision"].as_u64().unwrap() > revision);
    assert_eq!(
        call(
            &env.server,
            Some(ACME_TOKEN),
            "PUT",
            "/v1/tenants/acme/assets/spare.pem",
            None,
            &pem
        )
        .await
        .status,
        200
    );
    assert_eq!(
        env.acme("DELETE", "/v1/tenants/acme/assets/spare.pem", None, "")
            .await
            .status,
        200
    );
    assert_eq!(
        env.acme("DELETE", "/v1/tenants/acme/assets/spare.pem", None, "")
            .await
            .status,
        404
    );

    // Count bound: 32 assets per tenant.
    for i in 0..40 {
        let r = call(
            &env.server,
            Some(ACME_TOKEN),
            "PUT",
            &format!("/v1/tenants/acme/assets/c{i}.pem"),
            None,
            &pem,
        )
        .await;
        if r.status != 200 {
            assert_eq!((r.status, r.code().as_str()), (422, "asset_quota_exceeded"));
            assert!(i >= 28, "limit reached after {i} extra assets");
            return;
        }
    }
    panic!("the asset count is not bounded");
}

impl Env {
    async fn acme_asset(&self, name: &str, bytes: &[u8]) -> Reply {
        let path = format!("/v1/tenants/acme/assets/{name}");
        call(&self.server, Some(ACME_TOKEN), "PUT", &path, None, bytes).await
    }

    fn acme_file(&self, dir: &Path, name: &str) -> Vec<u8> {
        fs::read(state_dir(dir).join("tenants/acme").join(name)).unwrap()
    }

    fn acme_excluded(&self) -> Vec<String> {
        let status = self.service.tenant_status("acme").unwrap();
        status.excluded.iter().map(|e| e.id.clone()).collect()
    }
}

/// `(certificate, key)` in PEM.
fn credentials(dir: &Path, stem: &str, host: &str) -> (Vec<u8>, Vec<u8>) {
    let cert = write_cert(dir, stem, &[host]);
    (cert, fs::read(dir.join(format!("{stem}.key"))).unwrap())
}

// The API takes one file per request, so a rotation to a new key passes through a state in which
// the files do not match. The served certificate must survive it.
#[tokio::test]
async fn fr17_rotating_a_certificate_to_a_new_key_never_drops_it() {
    let d = tmp();
    let cfg = Cfg {
        tls: true,
        ..Cfg::default()
    };
    let env = env_in(d.path(), &cfg, TenantHooks::default());
    let scratch = d.path().join("scratch");
    let (old_cert, old_key) = credentials(&scratch, "old", "acme.example.com");
    let (cert, key) = credentials(&scratch, "new", "acme.example.com");
    assert_eq!(env.acme_asset("web.pem", &old_cert).await.status, 200);
    assert_eq!(env.acme_asset("web.key", &old_key).await.status, 200);
    let slice = json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "certificates": [{"id": "web", "certFile": "web.pem", "keyFile": "web.key",
                          "hosts": ["acme.example.com"], "listeners": ["secure"]}],
    })
    .to_string();
    assert_eq!(env.put_acme(1, &slice).await.status, 200);
    let revision = env.manager.current().revision;

    let r = env.acme_asset("web.pem", &cert).await;
    assert_eq!((r.status, r.json()["pending"].clone()), (202, json!(true)));
    assert!(
        r.json()["message"].as_str().unwrap().contains("web.key"),
        "{}",
        r.body
    );
    assert_eq!(
        env.manager.current().revision,
        revision,
        "nothing published"
    );
    assert_eq!(env.acme_file(d.path(), "web.pem"), old_cert);
    assert_eq!(env.acme_excluded(), Vec::<String>::new());
    let list = env.acme("GET", "/v1/tenants/acme/assets", None, "").await;
    let pending: Vec<_> = list
        .json()
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["name"].clone(), a["pending"].clone()))
        .collect();
    assert_eq!(
        pending,
        [
            (json!("web.key"), Value::Null),
            (json!("web.pem"), json!(true))
        ]
    );

    let r = env.acme_asset("web.key", &key).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["composedRevision"], json!(revision + 1));
    assert_eq!(env.acme_file(d.path(), "web.pem"), cert);
    assert_eq!(env.acme_file(d.path(), "web.key"), key);
    assert_eq!(env.acme_excluded(), Vec::<String>::new());
    let left = fs::read_dir(state_dir(d.path()).join("tenants/acme")).unwrap();
    assert_eq!(left.count(), 2, "no pending file is left");

    // A complete pair that cannot serve the host is refused, and the old one stays.
    let (other_cert, other_key) = credentials(&scratch, "other", "elsewhere.example.com");
    assert_eq!(env.acme_asset("web.pem", &other_cert).await.status, 202);
    let r = env.acme_asset("web.key", &other_key).await;
    assert_eq!((r.status, r.code().as_str()), (422, "asset_unusable"));
    assert_eq!(env.acme_file(d.path(), "web.pem"), cert);
    assert_eq!(env.acme_file(d.path(), "web.key"), key);
    assert_eq!(env.acme_excluded(), Vec::<String>::new());
    // So is a file of the wrong kind.
    let r = env.acme_asset("web.pem", &key).await;
    assert_eq!((r.status, r.code().as_str()), (422, "asset_unusable"));
}

// JWT for tenants: the default quota has no JWKS URLs, so the keys have to come from an asset.
#[tokio::test]
async fn fr12_fr17_a_tenant_can_upload_jwks_and_hmac_files() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
    let secret = "a-shared-secret-of-more-than-32-bytes";
    let jwks = |kid: &str| {
        json!({"keys": [{"kty": "EC", "kid": kid, "crv": "P-256", "alg": "ES256",
                         "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
                         "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]})
        .to_string()
    };
    let r = env.acme_asset("idp.json", jwks("one").as_bytes()).await;
    assert_eq!((r.status, r.json()["kind"].clone()), (200, json!("jwks")));
    let r = env.acme_asset("hmac", secret.as_bytes()).await;
    assert_eq!((r.status, r.json()["kind"].clone()), (200, json!("secret")));
    let route = |id: &str, jwt: Value| {
        json!({"id": id, "listener": "web", "host": "acme.example.com",
               "pathPrefix": format!("/{id}"), "upstream": "u",
               "auth": {"jwt": jwt}})
    };
    let common = |mut jwt: Value| {
        jwt["issuers"] = json!(["https://idp.example.com"]);
        jwt["audiences"] = json!(["api"]);
        jwt
    };
    let slice = json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "routes": [
            route("ec", common(json!({"algorithms": ["ES256"], "jwks": {"file": "idp.json"}}))),
            route("hs", common(json!({"algorithms": ["HS256"], "hmacSecretFile": "hmac"}))),
        ],
        "upstreams": [{"id": "u", "endpoints": [{"address": "10.20.0.5:8080", "weight": 1}]}],
    })
    .to_string();
    let r = env.put_acme(1, &slice).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["excluded"], json!([]), "{}", r.body);

    // Rotation publishes a new revision; a file that would take the route out is refused.
    let revision = env.manager.current().revision;
    let r = env.acme_asset("idp.json", jwks("two").as_bytes()).await;
    assert_eq!(r.json()["composedRevision"], json!(revision + 1));
    let r = env.acme_asset("idp.json", secret.as_bytes()).await;
    assert_eq!((r.status, r.code().as_str()), (422, "asset_unusable"));
    assert_eq!(env.acme_file(d.path(), "idp.json"), jwks("two").as_bytes());
    assert_eq!(env.acme_excluded(), Vec::<String>::new());

    // Neither the secret nor its digest leaves the process.
    let digest = ferrum_config::sha256_hex(secret.as_bytes());
    let list = env.acme("GET", "/v1/tenants/acme/assets", None, "").await;
    let audit = format!("{:?}", env.audit.records());
    for text in [&list.body, &audit] {
        assert!(!text.contains(secret) && !text.contains(&digest), "{text}");
    }
}

// The view hides credential headers; editing it and sending it back keeps them.
#[tokio::test]
async fn fr14_fr17_credential_headers_are_hidden_and_survive_an_edit() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
    let slice = json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "routes": [{"id": "r", "listener": "web", "host": "acme.example.com", "pathPrefix": "/",
                    "upstream": "u", "headers": {"request": {
                        "set": [{"name": "x-api-key", "value": "upstream-credential"}]}}}],
        "upstreams": [{"id": "u", "endpoints": [{"address": "10.20.0.5:8080", "weight": 1}]}],
    });
    assert_eq!(env.put_acme(1, &slice.to_string()).await.status, 200);
    let view = env.acme("GET", "/v1/tenants/acme/config", None, "").await;
    let composed = env
        .platform("GET", "/v1/config?view=composed", None, "")
        .await;
    for r in [&view, &composed] {
        assert!(r.body.contains("[redacted]"), "{}", r.body);
        assert!(!r.body.contains("upstream-credential"), "{}", r.body);
    }
    let mut edited = view.json()["config"].clone();
    edited["routes"][0]["pathPrefix"] = json!("/v2");
    let r = env.put_acme(2, &edited.to_string()).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let route = &env.service.tenant_slice("acme").unwrap().1.routes[0];
    let set = &route
        .headers
        .as_ref()
        .unwrap()
        .request
        .as_ref()
        .unwrap()
        .set;
    assert_eq!(set[0].value, "upstream-credential");
    // The marker never becomes a value.
    edited["routes"][0]["id"] = json!("renamed");
    let r = env.put_acme(3, &edited.to_string()).await;
    assert_eq!((r.status, r.code().as_str()), (422, "redacted_value"));
}

async fn globex_assets(env: &Env) -> usize {
    env.globex("GET", "/v1/tenants/globex/assets", None, "")
        .await
        .json()
        .as_array()
        .unwrap()
        .len()
}

// ------------------------------------------------------------ persistence

#[tokio::test]
async fn f030_sidecar_recovers_slices_and_repairs_a_crash_between_commit_and_apply() {
    let d = tmp();
    let cfg = Cfg::default();
    {
        let env = env_in(d.path(), &cfg, TenantHooks::default());
        assert_eq!(env.put_acme(1, &acme_slice("/first")).await.status, 200);
    }
    // Snapshot of the composed state as of "first".
    let state = state_dir(d.path());
    let saved = fs::read(state.join("state.json")).unwrap();
    {
        let env = env_in(d.path(), &cfg, TenantHooks::default());
        // Clean restart: slice recovered from the sidecar, no new revision needed.
        assert_eq!(env.service.tenant_slice("acme").unwrap().0, 2);
        assert_eq!(env.manager.current().revision, 2);
        assert_eq!(env.put_acme(2, &acme_slice("/second")).await.status, 200);
        assert_eq!(
            env.globex(
                "PUT",
                "/v1/tenants/globex/config",
                Some("\"1\""),
                &globex_slice("/g")
            )
            .await
            .status,
            200
        );
    }
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(state.join("tenancy-state.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(state.join("tenancy-state.prev.json").exists());
    }
    // Simulate the crash: the sidecar committed "second"/globex, state.json is still "first".
    fs::write(state.join("state.json"), &saved).unwrap();
    let _ = fs::remove_file(state.join("state.prev.json"));
    let env = env_in(d.path(), &cfg, TenantHooks::default());
    assert_eq!(env.service.tenant_slice("acme").unwrap().0, 3);
    assert_eq!(env.service.tenant_slice("globex").unwrap().0, 2);
    let current = env.manager.current();
    assert!(
        current.revision > 2,
        "recomposed config was published as a new revision"
    );
    let ids: Vec<_> = current
        .config
        .routes
        .iter()
        .map(|r| r.id.as_str())
        .collect();
    assert!(
        ids.contains(&"acme/r") && ids.contains(&"globex/r"),
        "{ids:?}"
    );
    let acme_route = current
        .config
        .routes
        .iter()
        .find(|r| r.id == "acme/r")
        .unwrap();
    assert_eq!(acme_route.path_prefix.as_deref(), Some("/second"));
    assert_eq!(
        env.manager.status().committed_revision,
        env.manager.status().applied_revision
    );
    // The revision survives yet another restart without churn.
    let revision = current.revision;
    drop(env);
    let env = env_in(d.path(), &cfg, TenantHooks::default());
    assert_eq!(env.manager.current().revision, revision);
}

// A restart with a changed `admin` section: the sidecar and state.json still hold the old one, and
// composing from it would make the data plane refuse every later tenant write.
#[tokio::test]
async fn f030_a_restart_adopts_the_admin_section_of_the_file() {
    let d = tmp();
    let cfg = |name| Cfg {
        admin_token: Some(name),
        ..Cfg::default()
    };
    {
        let env = env_in(d.path(), &cfg("old.token"), TenantHooks::default());
        assert_eq!(env.put_acme(1, &acme_slice("/first")).await.status, 200);
    }
    let env = env_in(d.path(), &cfg("new.token"), TenantHooks::default());
    let running = platform_config(d.path(), &cfg("new.token")).admin;
    assert_eq!(env.manager.current().config.admin, running);
    assert_eq!(env.manager.current().revision, 2, "no revision churn");
    assert_eq!(env.service.platform_view().1.admin, running);

    assert_eq!(env.put_acme(2, &acme_slice("/second")).await.status, 200);
    assert_eq!(env.manager.current().config.admin, running);
    let platform = env.service.platform_revision();
    env.service
        .rollback_platform(platform, 1)
        .expect("rollback");
    assert_eq!(env.manager.current().config.admin, running);
}

// Same for the listeners: composing from the persisted platform base would bring the old set back.
#[tokio::test]
async fn f030_a_restart_adopts_the_listeners_of_the_file() {
    let d = tmp();
    {
        let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
        assert_eq!(env.put_acme(1, &acme_slice("/first")).await.status, 200);
    }
    let with_tls = Cfg {
        tls: true,
        ..Cfg::default()
    };
    let env = env_in(d.path(), &with_tls, TenantHooks::default());
    let names = |config: &Config| -> Vec<String> {
        config.listeners.iter().map(|l| l.name.clone()).collect()
    };
    let current = env.manager.current();
    assert_eq!(names(&current.config), ["web", "secure"]);
    assert_eq!(current.revision, 3);
    assert_eq!(current.config.routes.len(), 2, "the tenant route survives");
    let (platform, base) = env.service.platform_view();
    assert_eq!(
        (platform, names(&base)),
        (2, vec!["web".into(), "secure".into()])
    );
    assert_eq!(env.put_acme(2, &acme_slice("/second")).await.status, 200);
    drop(env);

    let env = env_in(d.path(), &with_tls, TenantHooks::default());
    assert_eq!(env.manager.current().revision, 4, "no churn");
    assert_eq!(env.service.platform_revision(), 2);
}

#[tokio::test]
async fn f030_sidecar_falls_back_to_prev_and_fails_closed_when_all_generations_are_damaged() {
    let d = tmp();
    let cfg = Cfg::default();
    {
        let env = env_in(d.path(), &cfg, TenantHooks::default());
        assert_eq!(env.put_acme(1, &acme_slice("/one")).await.status, 200);
        assert_eq!(env.put_acme(2, &acme_slice("/two")).await.status, 200);
    }
    let state = state_dir(d.path());
    fs::write(state.join("tenancy-state.json"), b"{ truncated").unwrap();
    {
        let env = env_in(d.path(), &cfg, TenantHooks::default());
        // The previous generation holds "/one" (one write behind).
        assert_eq!(env.service.tenant_slice("acme").unwrap().0, 2);
    }
    fs::write(state.join("tenancy-state.json"), b"{ truncated").unwrap();
    fs::write(state.join("tenancy-state.prev.json"), b"also broken").unwrap();
    let error = open_service(d.path(), &cfg, TenantHooks::default())
        .err()
        .expect("must fail closed");
    assert!(error.contains("corrupt"), "{error}");
}

#[tokio::test]
async fn f030_apply_failure_after_commit_is_503_and_the_slice_is_kept() {
    let d = tmp();
    let env = env_in(d.path(), &Cfg::default(), TenantHooks::default());
    env.recorder.fail.store(true, Ordering::SeqCst);
    let r = env.put_acme(1, &acme_slice("/a")).await;
    assert_eq!(
        (r.status, r.code().as_str()),
        (503, "apply_unavailable"),
        "{}",
        r.body
    );
    // Committed, not applied: the stored slice moved and a later write fixes forward.
    assert_eq!(env.service.tenant_slice("acme").unwrap().0, 2);
    env.recorder.fail.store(false, Ordering::SeqCst);
    assert_eq!(env.put_acme(2, &acme_slice("/b")).await.status, 200);
    assert_eq!(
        env.manager.status().committed_revision,
        env.manager.status().applied_revision
    );
}

#[tokio::test]
async fn fr17_sentinel_secrets_never_reach_the_sidecar_or_audit() {
    let d = tmp();
    let cfg = Cfg {
        tls: true,
        ..Cfg::default()
    };
    let env = env_in(d.path(), &cfg, TenantHooks::default());
    write_cert(&d.path().join("scratch"), "web", &["acme.example.com"]);
    let private = fs::read_to_string(d.path().join("scratch/web.key")).unwrap();
    let body: Vec<u8> = private.clone().into_bytes();
    assert_eq!(
        call(
            &env.server,
            Some(ACME_TOKEN),
            "PUT",
            "/v1/tenants/acme/assets/web.key",
            None,
            &body
        )
        .await
        .status,
        200
    );
    assert_eq!(env.put_acme(1, &acme_slice("/a")).await.status, 200);
    let inner: String = private
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    let sidecar = fs::read_to_string(state_dir(d.path()).join("tenancy-state.json")).unwrap();
    let audit = format!("{:?}", env.audit.records());
    for haystack in [&sidecar, &audit] {
        assert!(!haystack.contains(&inner[..40]), "key material leaked");
        for token in [TOKEN, ACME_TOKEN, GLOBEX_TOKEN] {
            assert!(!haystack.contains(token), "token leaked");
        }
    }
}

// ----------------------------------------------------- construction rules

#[tokio::test]
async fn fr17_tenant_tokens_must_be_distinct_long_and_known() {
    let d = tmp();
    let (manager, service, _) =
        open_service(d.path(), &Cfg::default(), TenantHooks::default()).unwrap();
    let build = |tokens: Vec<(&str, &str)>, tls: Option<AdminTls>| {
        AdminServer::new_with_tenancy(
            TOKEN.as_bytes().to_vec(),
            AdminEndpoint::Tcp("127.0.0.1:0".parse().unwrap()),
            1 << 20,
            manager.clone(),
            Arc::new(MemoryAuditSink::new(10)),
            None,
            tls,
            Some(TenancyAuth {
                service: service.clone(),
                tokens: tokens
                    .into_iter()
                    .map(|(t, v)| (t.to_owned(), v.as_bytes().to_vec()))
                    .collect(),
            }),
        )
        .err()
        .map(|e| e.to_string())
    };
    assert!(
        build(vec![("acme", TOKEN)], None)
            .unwrap()
            .contains("distinct")
    );
    assert!(
        build(vec![("acme", ACME_TOKEN), ("globex", ACME_TOKEN)], None)
            .unwrap()
            .contains("distinct")
    );
    assert!(
        build(vec![("acme", "short")], None)
            .unwrap()
            .contains("at least")
    );
    assert!(
        build(vec![("Acme", ACME_TOKEN)], None)
            .unwrap()
            .contains("invalid tenant id")
    );
    assert!(build(vec![("acme", ACME_TOKEN), ("globex", GLOBEX_TOKEN)], None).is_none());

    // A certificate identity naming an unknown tenant, or a tenant without tenancy.
    let ca = Ca::new("c");
    let (cert, key) = ca.leaf("srv", &[]);
    let tls = |tenant: &str| {
        AdminTls::new(
            &cert.to_pem().unwrap(),
            &key.private_key_to_pem_pkcs8().unwrap(),
            &ca.cert.to_pem().unwrap(),
            &[identity("x", AdminRole::Write, Some(tenant))],
        )
        .unwrap()
    };
    assert!(
        build(vec![], Some(tls("nosuch")))
            .unwrap()
            .contains("unknown tenant")
    );
    assert!(build(vec![], Some(tls("acme"))).is_none());
    let without = AdminServer::new_with_tls(
        TOKEN.as_bytes().to_vec(),
        AdminEndpoint::Tcp("127.0.0.1:0".parse().unwrap()),
        1 << 20,
        manager.clone(),
        Arc::new(MemoryAuditSink::new(10)),
        None,
        Some(tls("acme")),
    )
    .err()
    .map(|e| e.to_string());
    assert!(without.unwrap().contains("tenancy"));
    // An invalid tenant id in an identity is refused at TLS construction.
    let bad = AdminTls::new(
        &cert.to_pem().unwrap(),
        &key.private_key_to_pem_pkcs8().unwrap(),
        &ca.cert.to_pem().unwrap(),
        &[identity("x", AdminRole::Write, Some("Not A Tenant"))],
    );
    assert!(bad.is_err());
}

// --------------------------------------------- tenancy absent: unchanged

#[tokio::test]
async fn fr17_tenancy_absent_keeps_v03_behaviour_byte_for_byte() {
    let config = ferrum_config::parse(
        br#"{"apiVersion":"ferrum.io/v1alpha1",
"listeners":[{"name":"public","bind":"127.0.0.1:8080","protocol":"http"}],
"routes":[{"id":"r","listener":"public","host":"a.example.com","pathPrefix":"/one","upstream":"u"}],
"upstreams":[{"id":"u","endpoints":[{"address":"127.0.0.1:9001","weight":1}]}]}"#,
    )
    .unwrap();
    let manager = Arc::new(ConfigService::open(config, 5, None, Arc::new(NoopApplier)).unwrap());
    let audit = Arc::new(MemoryAuditSink::new(50));
    let server = AdminServer::new(
        TOKEN.as_bytes().to_vec(),
        AdminEndpoint::Tcp("127.0.0.1:0".parse().unwrap()),
        1 << 20,
        manager.clone(),
        audit.clone(),
        None,
    )
    .unwrap();
    // The tenant surface does not exist: same answer as any unknown path.
    let nowhere = call(&server, Some(TOKEN), "GET", "/v1/nowhere", None, b"").await;
    for path in [
        "/v1/tenants",
        "/v1/tenants/acme",
        "/v1/tenants/acme/config",
        "/v1/tenants/acme/assets/x",
    ] {
        let r = call(&server, Some(TOKEN), "GET", path, None, b"").await;
        assert_eq!(r.status, 404, "{path}");
        assert_eq!(r.envelope(), nowhere.envelope());
    }
    // A tenant-looking token is just a wrong token.
    assert_eq!(
        call(&server, Some(ACME_TOKEN), "GET", "/v1/config", None, b"")
            .await
            .status,
        403
    );
    // Status keeps exactly the v0.3 keys; audit lines carry neither `tenant` nor `scope`.
    let status = call(&server, Some(TOKEN), "GET", "/v1/status", None, b"")
        .await
        .json();
    let mut keys: Vec<_> = status.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "appliedRevision",
            "committedRevision",
            "persistence",
            "ready",
            "recoveredFromBackup",
            "retainedRevisions"
        ]
    );
    let get = call(&server, Some(TOKEN), "GET", "/v1/config", None, b"").await;
    assert_eq!(get.headers["etag"], "\"1\"");
    let mut keys: Vec<_> = get.json().as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["config", "revision"]);
    let put = call(
        &server,
        Some(TOKEN),
        "PUT",
        "/v1/config",
        Some("\"1\""),
        get.json()["config"].to_string().as_bytes(),
    )
    .await;
    assert_eq!(put.status, 200);
    let mut keys: Vec<_> = put.json().as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["digest", "previousRevision", "revision"]);
    for record in audit.records() {
        let line = serde_json::to_string(&record).unwrap();
        assert!(
            !line.contains("\"tenant\"") && !line.contains("\"scope\""),
            "{line}"
        );
    }
    assert!(!audit.records().is_empty());
}
