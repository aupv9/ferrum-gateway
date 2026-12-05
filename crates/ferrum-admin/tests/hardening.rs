//! Admin hardening: remote mTLS with RBAC, auth throttling, failure accounting (TDD section 9;
//! findings recorded in docs/ACCEPTANCE.md section 3).

use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use ferrum_admin::{
    AdminEndpoint, AdminServer, AdminTls, ConfigApplier, ConfigManager, ConfigService,
    ManagerError, MemoryAuditSink, NoopApplier,
};
use ferrum_model::{AdminIdentity, AdminRole, Config};
use http::{Method, Request};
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
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "0123456789abcdef0123456789abcdef-admin-token";

fn config_json(prefix: &str) -> String {
    format!(
        r#"{{"apiVersion":"ferrum.io/v1alpha1",
"listeners":[{{"name":"public","bind":"127.0.0.1:8080","protocol":"http"}}],
"routes":[{{"id":"r","listener":"public","host":"a.example.com","pathPrefix":"{prefix}","upstream":"u"}}],
"upstreams":[{{"id":"u","endpoints":[{{"address":"127.0.0.1:9001","weight":1}}]}}]}}"#
    )
}

fn parse(prefix: &str) -> Config {
    ferrum_config::parse(config_json(prefix).as_bytes()).unwrap()
}

// ---- throwaway PKI ------------------------------------------------------------------------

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

fn name(cn: &str) -> openssl::x509::X509Name {
    let mut n = X509NameBuilder::new().unwrap();
    n.append_entry_by_text("CN", cn).unwrap();
    n.build()
}

impl Ca {
    fn new(cn: &str) -> Self {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        let n = name(cn);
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

    fn leaf(
        &self,
        cn: &str,
        sans: &[(&str, &str)],
        not_before: i64,
        not_after: i64,
    ) -> (X509, PKey<Private>) {
        self.leaf_eku(cn, sans, not_before, not_after, None)
    }

    fn leaf_eku(
        &self,
        cn: &str,
        sans: &[(&str, &str)],
        not_before: i64,
        not_after: i64,
        eku: Option<&str>,
    ) -> (X509, PKey<Private>) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        b.set_subject_name(&name(cn)).unwrap();
        b.set_issuer_name(self.cert.subject_name()).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::from_unix(now() + not_before).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::from_unix(now() + not_after).unwrap())
            .unwrap();
        if !sans.is_empty() {
            let mut san = SubjectAlternativeName::new();
            for (kind, value) in sans {
                match *kind {
                    "dns" => san.dns(value),
                    "ip" => san.ip(value),
                    "uri" => san.uri(value),
                    _ => san.email(value),
                };
            }
            let ext = san
                .build(&b.x509v3_context(Some(&self.cert), None))
                .unwrap();
            b.append_extension(ext).unwrap();
        }
        if let Some(usage) = eku {
            let mut ext = openssl::x509::extension::ExtendedKeyUsage::new();
            match usage {
                "server" => ext.server_auth(),
                _ => ext.client_auth(),
            };
            b.append_extension(ext.build().unwrap()).unwrap();
        }
        b.sign(&self.key, MessageDigest::sha256()).unwrap();
        (b.build(), key)
    }
}

fn pem(cert: &X509) -> Vec<u8> {
    cert.to_pem().unwrap()
}

type ClientCert = Option<(X509, PKey<Private>)>;

// ---- mTLS harness -------------------------------------------------------------------------

struct Remote {
    addr: SocketAddr,
    server_ca: X509,
    audit: Arc<MemoryAuditSink>,
    manager: Arc<ConfigService>,
    ca: Ca,
}

fn identities() -> Vec<AdminIdentity> {
    vec![
        AdminIdentity {
            subject: "ops-writer".into(),
            role: AdminRole::Write,
            tenant: None,
        },
        AdminIdentity {
            subject: "ops-reader".into(),
            role: AdminRole::ReadOnly,
            tenant: None,
        },
        AdminIdentity {
            subject: "spiffe://corp/admin".into(),
            role: AdminRole::Write,
            tenant: None,
        },
    ]
}

async fn remote() -> Remote {
    let ca = Ca::new("admin client ca");
    let server_ca = Ca::new("admin server ca");
    let (server_cert, server_key) = server_ca.leaf("admin", &[("ip", "127.0.0.1")], -60, 3600);
    let tls = AdminTls::new(
        &pem(&server_cert),
        &server_key.private_key_to_pem_pkcs8().unwrap(),
        &pem(&ca.cert),
        &identities(),
    )
    .unwrap();
    let manager =
        Arc::new(ConfigService::open(parse("/one"), 5, None, Arc::new(NoopApplier)).unwrap());
    let audit = Arc::new(MemoryAuditSink::new(200));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = AdminServer::new_with_tls(
        TOKEN.as_bytes().to_vec(),
        AdminEndpoint::Tcp(addr),
        1 << 20,
        manager.clone(),
        audit.clone(),
        None,
        Some(tls),
    )
    .unwrap();
    tokio::spawn(async move {
        server.serve_tcp(listener, std::future::pending()).await;
    });
    Remote {
        addr,
        server_ca: server_ca.cert,
        audit,
        manager,
        ca,
    }
}

/// One request over mTLS. `Err` means the connection or handshake failed.
async fn call(
    remote: &Remote,
    client: &ClientCert,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<String>,
    if_match: Option<u64>,
) -> Result<(u16, String), String> {
    let mut builder = SslConnector::builder(SslMethod::tls_client()).map_err(|e| e.to_string())?;
    builder.set_verify(SslVerifyMode::PEER);
    builder
        .cert_store_mut()
        .add_cert(remote.server_ca.clone())
        .map_err(|e| e.to_string())?;
    if let Some((cert, key)) = client {
        builder.set_certificate(cert).map_err(|e| e.to_string())?;
        builder.set_private_key(key).map_err(|e| e.to_string())?;
    }
    let ssl = builder
        .build()
        .configure()
        .and_then(|c| c.into_ssl("127.0.0.1"))
        .map_err(|e| e.to_string())?;
    let tcp = TcpStream::connect(remote.addr)
        .await
        .map_err(|e| e.to_string())?;
    let mut tls = tokio_openssl::SslStream::new(ssl, tcp).map_err(|e| e.to_string())?;
    Pin::new(&mut tls)
        .connect()
        .await
        .map_err(|e| format!("handshake: {e}"))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("host", "admin")
        .header("content-type", "application/json");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    if let Some(rev) = if_match {
        request = request.header("if-match", format!("\"{rev}\""));
    }
    let request = request
        .body(Full::new(Bytes::from(body.unwrap_or_default())))
        .map_err(|e| e.to_string())?;
    let response = tokio::time::timeout(Duration::from_secs(5), sender.send_request(request))
        .await
        .map_err(|_| "timeout".to_owned())?
        .map_err(|e| format!("request: {e}"))?;
    let status = response.status().as_u16();
    let bytes = response
        .into_body()
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

fn client(ca: &Ca, cn: &str, sans: &[(&str, &str)]) -> ClientCert {
    Some(ca.leaf(cn, sans, -60, 3600))
}

// ---- item 1: remote admin with mTLS and RBAC ---------------------------------------------

#[tokio::test]
async fn admin_review_mtls_requires_a_client_certificate() {
    let r = remote().await;
    // No certificate at all.
    let outcome = call(
        &r,
        &None,
        Method::GET,
        "/v1/status",
        Some(TOKEN),
        None,
        None,
    )
    .await;
    assert!(
        outcome.is_err(),
        "no client certificate must not get an answer: {outcome:?}"
    );
    // Certificate from a CA the server does not trust.
    let other = Ca::new("rogue ca");
    let rogue = client(&other, "ops-writer", &[]);
    let outcome = call(
        &r,
        &rogue,
        Method::GET,
        "/v1/status",
        Some(TOKEN),
        None,
        None,
    )
    .await;
    assert!(
        outcome.is_err(),
        "wrong-CA certificate must be refused: {outcome:?}"
    );
    // Expired certificate from the right CA.
    let expired = Some(r.ca.leaf("ops-writer", &[], -7200, -3600));
    let outcome = call(
        &r,
        &expired,
        Method::GET,
        "/v1/status",
        Some(TOKEN),
        None,
        None,
    )
    .await;
    assert!(
        outcome.is_err(),
        "expired certificate must be refused: {outcome:?}"
    );
    // The probes are refused too: nothing is served without a verified certificate.
    let outcome = call(&r, &None, Method::GET, "/healthz", None, None, None).await;
    assert!(outcome.is_err());
    // Each refusal is audited.
    let denied = r
        .audit
        .records()
        .iter()
        .filter(|rec| rec.action == "tls_handshake" && rec.result == "denied")
        .count();
    assert!(denied >= 3, "handshake refusals are audited, saw {denied}");
}

#[tokio::test]
async fn admin_review_mtls_read_only_identity_cannot_write() {
    let r = remote().await;
    let reader = client(&r.ca, "ops-reader", &[]);
    let (status, body) = call(
        &r,
        &reader,
        Method::GET,
        "/v1/config",
        Some(TOKEN),
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{body}");
    let (status, _) = call(
        &r,
        &reader,
        Method::GET,
        "/v1/status",
        Some(TOKEN),
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    // Validation names server files in its errors (an existence oracle), so it needs Write.
    let (status, body) = call(
        &r,
        &reader,
        Method::POST,
        "/v1/config:validate",
        Some(TOKEN),
        Some(config_json("/two")),
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        (status, body.contains("read_only_identity")),
        (403, true),
        "{body}"
    );
    // PUT and rollback are writes.
    let (status, body) = call(
        &r,
        &reader,
        Method::PUT,
        "/v1/config",
        Some(TOKEN),
        Some(config_json("/two")),
        Some(1),
    )
    .await
    .unwrap();
    assert_eq!(
        (status, body.contains("read_only_identity")),
        (403, true),
        "{body}"
    );
    let (status, body) = call(
        &r,
        &reader,
        Method::POST,
        "/v1/config:rollback",
        Some(TOKEN),
        Some(r#"{"targetRevision":1}"#.into()),
        Some(1),
    )
    .await
    .unwrap();
    assert_eq!(
        (status, body.contains("read_only_identity")),
        (403, true),
        "{body}"
    );
    assert_eq!(r.manager.current().revision, 1, "nothing was applied");
    // Audit names the identity and the denial.
    let denied: Vec<_> = r
        .audit
        .records()
        .into_iter()
        .filter(|rec| rec.result == "denied_role")
        .collect();
    assert_eq!(denied.len(), 3);
    assert!(
        denied
            .iter()
            .all(|rec| rec.actor == "mtls:ops-reader@127.0.0.1"),
        "{denied:?}"
    );
}

#[tokio::test]
async fn admin_review_mtls_write_identity_applies_and_is_audited() {
    let r = remote().await;
    // Identity from the CN.
    let writer = client(&r.ca, "ops-writer", &[]);
    let (status, body) = call(
        &r,
        &writer,
        Method::PUT,
        "/v1/config",
        Some(TOKEN),
        Some(config_json("/two")),
        Some(1),
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{body}");
    assert_eq!(r.manager.current().revision, 2);
    // Identity from a URI SAN (SPIFFE style), CN is something unrelated.
    let spiffe = client(&r.ca, "irrelevant", &[("uri", "spiffe://corp/admin")]);
    let (status, _) = call(
        &r,
        &spiffe,
        Method::POST,
        "/v1/config:rollback",
        Some(TOKEN),
        Some(r#"{"targetRevision":1}"#.into()),
        Some(2),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    let actors: Vec<_> = r
        .audit
        .records()
        .into_iter()
        .filter(|rec| rec.result == "ok")
        .map(|rec| rec.actor)
        .collect();
    assert_eq!(
        actors,
        [
            "mtls:ops-writer@127.0.0.1",
            "mtls:spiffe://corp/admin@127.0.0.1"
        ]
    );
}

#[tokio::test]
async fn admin_review_mtls_unmapped_identity_and_token_are_still_required() {
    let r = remote().await;
    // Valid certificate, no role: every request is 403, even the reads.
    let stranger = client(&r.ca, "stranger", &[("dns", "ops-writer.evil.example")]);
    let (status, _) = call(
        &r,
        &stranger,
        Method::GET,
        "/v1/status",
        Some(TOKEN),
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, 403);
    let (status, _) = call(&r, &stranger, Method::GET, "/healthz", None, None, None)
        .await
        .unwrap();
    assert_eq!(
        status, 200,
        "probes carry no data and need only a verified certificate"
    );
    assert!(
        r.audit
            .records()
            .iter()
            .any(|rec| rec.result == "denied_identity" && rec.actor.starts_with("mtls:unmapped:")),
    );
    // A mapped certificate still needs the bearer token (defence in depth).
    let writer = client(&r.ca, "ops-writer", &[]);
    let (status, _) = call(&r, &writer, Method::GET, "/v1/status", None, None, None)
        .await
        .unwrap();
    assert_eq!(status, 401);
    let (status, _) = call(
        &r,
        &writer,
        Method::GET,
        "/v1/status",
        Some("x".repeat(40).as_str()),
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, 403);
    // A certificate matching two identities gets the least privileged role.
    let both = client(&r.ca, "ops-writer", &[("dns", "ops-reader")]);
    let (status, _) = call(
        &r,
        &both,
        Method::PUT,
        "/v1/config",
        Some(TOKEN),
        Some(config_json("/x")),
        Some(1),
    )
    .await
    .unwrap();
    assert_eq!(status, 403);
}

#[test]
fn admin_review_remote_bind_requires_mtls_and_roles() {
    let manager: Arc<dyn ConfigManager> =
        Arc::new(ConfigService::open(parse("/one"), 5, None, Arc::new(NoopApplier)).unwrap());
    let audit = Arc::new(MemoryAuditSink::new(4));
    let remote_addr: SocketAddr = "10.0.0.5:9901".parse().unwrap();
    // Plain token auth on a non-loopback address is refused.
    let plain = AdminServer::new(
        TOKEN.as_bytes().to_vec(),
        AdminEndpoint::Tcp(remote_addr),
        1024,
        manager.clone(),
        audit.clone(),
        None,
    );
    assert!(plain.err().unwrap().to_string().contains("loopback"));
    // With mTLS it is accepted.
    let ca = Ca::new("ca");
    let (cert, key) = ca.leaf("admin", &[], -60, 3600);
    let tls = |ids: &[AdminIdentity]| {
        AdminTls::new(
            &pem(&cert),
            &key.private_key_to_pem_pkcs8().unwrap(),
            &pem(&ca.cert),
            ids,
        )
    };
    let ok = AdminServer::new_with_tls(
        TOKEN.as_bytes().to_vec(),
        AdminEndpoint::Tcp(remote_addr),
        1024,
        manager,
        audit,
        None,
        Some(tls(&identities()).unwrap()),
    );
    assert!(ok.is_ok());
    // No identities: fail closed. Garbage material: fail closed.
    assert!(tls(&[]).is_err());
    assert!(AdminTls::new(b"x", b"y", b"z", &identities()).is_err());
    let dup = [identities(), identities()].concat();
    assert!(tls(&dup).is_err());
    // A key that does not match the certificate is refused.
    let other = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    assert!(
        AdminTls::new(
            &pem(&cert),
            &other.private_key_to_pem_pkcs8().unwrap(),
            &pem(&ca.cert),
            &identities()
        )
        .is_err()
    );
}

// ---- item 2: bearer-token brute force ----------------------------------------------------

fn get_status(token: &str) -> Request<Full<Bytes>> {
    Request::builder()
        .uri("/v1/status")
        .header("authorization", format!("Bearer {token}"))
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn loopback_server() -> (AdminServer, Arc<MemoryAuditSink>) {
    let manager: Arc<dyn ConfigManager> =
        Arc::new(ConfigService::open(parse("/one"), 5, None, Arc::new(NoopApplier)).unwrap());
    let audit = Arc::new(MemoryAuditSink::new(100));
    let server = AdminServer::new(
        TOKEN.as_bytes().to_vec(),
        AdminEndpoint::Tcp("127.0.0.1:9".parse().unwrap()),
        1024,
        manager,
        audit.clone(),
        None,
    )
    .unwrap();
    (server, audit)
}

#[tokio::test]
async fn admin_review_token_guessing_is_throttled_per_source() {
    let (server, audit) = loopback_server();
    let attacker: Option<IpAddr> = Some("203.0.113.7".parse().unwrap());
    let bystander: Option<IpAddr> = Some("198.51.100.1".parse().unwrap());
    for i in 0..5 {
        let r = server
            .handle(get_status(&format!("guess-{i}")), attacker)
            .await;
        assert_eq!(r.status(), 403, "guess {i}");
    }
    // Backoff is in force: even the CORRECT token is refused until it elapses (the response
    // must not reveal whether a guess was right).
    let r = server.handle(get_status(TOKEN), attacker).await;
    assert_eq!(r.status(), 429);
    assert!(r.headers().contains_key("retry-after"));
    let r = server.handle(get_status("another-guess"), attacker).await;
    assert_eq!(r.status(), 429);
    // Other sources are unaffected, and a missing header never counts as a guess.
    assert_eq!(
        server.handle(get_status(TOKEN), bystander).await.status(),
        200
    );
    let anonymous = Request::builder()
        .uri("/v1/status")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(server.handle(anonymous, bystander).await.status(), 401);
    assert!(audit.records().iter().any(|r| r.result == "throttled"));
    // The unix socket is one source of its own.
    for _ in 0..5 {
        server.handle(get_status("nope"), None).await;
    }
    assert_eq!(server.handle(get_status(TOKEN), None).await.status(), 429);
}

#[tokio::test]
async fn admin_review_success_resets_the_failure_count() {
    let (server, _) = loopback_server();
    let peer: Option<IpAddr> = Some("203.0.113.9".parse().unwrap());
    for round in 0..4 {
        for _ in 0..4 {
            assert_eq!(
                server.handle(get_status("wrong"), peer).await.status(),
                403,
                "{round}"
            );
        }
        assert_eq!(server.handle(get_status(TOKEN), peer).await.status(), 200);
    }
}

// ---- item 4: failures count in reload_total ----------------------------------------------

#[derive(Default)]
struct Counting {
    applies: AtomicUsize,
    rejected: AtomicUsize,
    fail_apply: std::sync::atomic::AtomicBool,
}

impl ConfigApplier for Counting {
    fn apply(&self, _: u64, _: &Arc<Config>) -> Result<(), String> {
        self.applies.fetch_add(1, Ordering::SeqCst);
        if self.fail_apply.load(Ordering::SeqCst) {
            Err("boom".into())
        } else {
            Ok(())
        }
    }
    fn record_rejected(&self) {
        self.rejected.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn admin_review_rejected_writes_are_reported_to_the_applier() {
    let applier = Arc::new(Counting::default());
    let service = ConfigService::open(parse("/one"), 5, None, applier.clone()).unwrap();
    let rejected = || applier.rejected.load(Ordering::SeqCst);

    // Success: not a rejection.
    service.apply(1, parse("/two")).unwrap();
    assert_eq!(rejected(), 0);
    // Revision conflict.
    assert!(matches!(
        service.apply(1, parse("/three")),
        Err(ManagerError::Conflict { .. })
    ));
    assert_eq!(rejected(), 1);
    // Semantically invalid config.
    let mut invalid = parse("/x");
    invalid.routes[0].upstream = "missing".into();
    assert!(matches!(
        service.apply(2, invalid),
        Err(ManagerError::Invalid { .. })
    ));
    assert_eq!(rejected(), 2);
    // Rollback: unknown target, and conflict.
    assert!(matches!(
        service.rollback(2, 99),
        Err(ManagerError::NotRetained(99))
    ));
    assert!(matches!(
        service.rollback(1, 1),
        Err(ManagerError::Conflict { .. })
    ));
    assert_eq!(rejected(), 4);
    // Request-level refusals (bad body, missing If-Match) are reported through the manager.
    ConfigManager::record_rejected(&service);
    assert_eq!(rejected(), 5);
    // A failure inside the applier is the applier's to count (the proxy's `install` does):
    // the service must not count it a second time.
    applier.fail_apply.store(true, Ordering::SeqCst);
    assert!(matches!(
        service.apply(2, parse("/four")),
        Err(ManagerError::Unavailable(_))
    ));
    assert_eq!(rejected(), 5);
    assert_eq!(applier.applies.load(Ordering::SeqCst), 2);
    // Successful rollback is not a rejection either.
    applier.fail_apply.store(false, Ordering::SeqCst);
    let current = service.current().revision;
    service.rollback(current, 1).unwrap();
    assert_eq!(rejected(), 5);
}

// ---- item 5b: rollback restores the validated certificate bytes --------------------------

#[derive(Default)]
struct AssetRecorder {
    /// DER of the first listener's leaf certificate, per applied revision.
    leaf_der: std::sync::Mutex<Vec<(u64, Vec<u8>)>>,
}

fn leaf_der(assets: &ferrum_config::TlsAssets) -> Vec<u8> {
    assets.listener("tls").unwrap().certificates[0].chain[0]
        .to_der()
        .unwrap()
}

impl ConfigApplier for AssetRecorder {
    fn apply(&self, _: u64, _: &Arc<Config>) -> Result<(), String> {
        Err("apply without assets must not be used".into())
    }
    fn apply_with_assets(
        &self,
        revision: u64,
        _: &Arc<Config>,
        assets: Option<&ferrum_config::TlsAssets>,
    ) -> Result<(), String> {
        let assets = assets.ok_or("assets are always passed by ConfigService")?;
        self.leaf_der
            .lock()
            .unwrap()
            .push((revision, leaf_der(assets)));
        Ok(())
    }
}

fn tls_config(dir: &std::path::Path, prefix: &str) -> Config {
    let json = format!(
        r#"{{"apiVersion":"ferrum.io/v1alpha1",
"listeners":[{{"name":"tls","bind":"127.0.0.1:8443","protocol":"https",
  "tls":{{"certificates":[{{"certFile":"{c}","keyFile":"{k}"}}]}}}}],
"routes":[{{"id":"r","listener":"tls","host":"a.test","pathPrefix":"{prefix}","upstream":"u"}}],
"upstreams":[{{"id":"u","endpoints":[{{"address":"127.0.0.1:9001","weight":1}}]}}]}}"#,
        c = dir.join("tls.pem").display(),
        k = dir.join("tls.key").display(),
    );
    ferrum_config::parse(json.as_bytes()).unwrap()
}

fn write_cert(dir: &std::path::Path, ca: &Ca) -> Vec<u8> {
    use std::os::unix::fs::PermissionsExt;
    let (cert, key) = ca.leaf("a.test", &[("dns", "a.test")], -60, 3600);
    std::fs::write(dir.join("tls.pem"), pem(&cert)).unwrap();
    let key_path = dir.join("tls.key");
    std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    cert.to_der().unwrap()
}

// FR-04 review: an admin rollback re-applies the certificate that was validated for the target
// revision, not whatever the files hold now.
#[test]
fn fr04_review_rollback_restores_the_exact_validated_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("tls ca");
    let original = write_cert(dir.path(), &ca);
    let applier = Arc::new(AssetRecorder::default());
    let service =
        ConfigService::open(tls_config(dir.path(), "/one"), 5, None, applier.clone()).unwrap();
    // What ferrum-bin does at startup: the assets the data plane booted with.
    service.remember_assets(
        1,
        ferrum_config::collect_assets(&service.current().config).unwrap(),
    );

    // Rotate the files, then publish revision 2: it carries the NEW certificate.
    let rotated = write_cert(dir.path(), &ca);
    assert_ne!(original, rotated);
    service.apply(1, tls_config(dir.path(), "/two")).unwrap();
    // The files rotate again behind the service's back (revision 3 never sees this one).
    let on_disk_now = write_cert(dir.path(), &ca);
    assert!(on_disk_now != original && on_disk_now != rotated);

    // Rolling back to revision 1 restores revision 1's certificate, not the file's.
    service.rollback(2, 1).unwrap();
    // Rolling back to revision 2 restores revision 2's certificate.
    service.rollback(3, 2).unwrap();
    let applied = applier.leaf_der.lock().unwrap().clone();
    assert_eq!(
        applied,
        vec![(2, rotated.clone()), (3, original), (4, rotated)],
        "each rollback re-applies the validated bytes of its target"
    );
}

// Beyond the retained window (or after a restart) the files named by the revision are used.
#[test]
fn fr04_review_rollback_falls_back_to_the_files_without_retained_assets() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("tls ca");
    write_cert(dir.path(), &ca);
    let applier = Arc::new(AssetRecorder::default());
    // Nothing remembered for revision 1 (as after a restart).
    let service =
        ConfigService::open(tls_config(dir.path(), "/one"), 5, None, applier.clone()).unwrap();
    service.apply(1, tls_config(dir.path(), "/two")).unwrap();
    let on_disk = write_cert(dir.path(), &ca);
    service.rollback(2, 1).unwrap();
    let applied = applier.leaf_der.lock().unwrap().clone();
    assert_eq!(applied.last(), Some(&(3, on_disk)));
}

// Retention is bounded: assets of revisions older than the window come from the files again.
#[test]
fn fr04_review_retained_assets_are_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("tls ca");
    write_cert(dir.path(), &ca);
    let applier = Arc::new(AssetRecorder::default());
    let service =
        ConfigService::open(tls_config(dir.path(), "/p"), 40, None, applier.clone()).unwrap();
    let applies = ferrum_admin::MAX_RETAINED_TLS_ASSETS + 4;
    for i in 0..applies {
        let revision = service.current().revision;
        write_cert(dir.path(), &ca);
        service
            .apply(revision, tls_config(dir.path(), &format!("/p{i}")))
            .unwrap();
    }
    let on_disk = write_cert(dir.path(), &ca);
    let newest = service.current().revision;
    // Revision 2 was evicted from the asset window: its certificate is read from the file.
    service.rollback(newest, 2).unwrap();
    assert_eq!(
        applier
            .leaf_der
            .lock()
            .unwrap()
            .last()
            .map(|(_, d)| d.clone()),
        Some(on_disk)
    );
    // A recent revision still restores its own bytes.
    let recent = newest - 1;
    let expected = applier
        .leaf_der
        .lock()
        .unwrap()
        .iter()
        .find(|(r, _)| *r == recent)
        .map(|(_, d)| d.clone())
        .unwrap();
    service.rollback(newest + 1, recent).unwrap();
    assert_eq!(
        applier
            .leaf_der
            .lock()
            .unwrap()
            .last()
            .map(|(_, d)| d.clone()),
        Some(expected)
    );
}

fn write_short_cert(dir: &std::path::Path, ca: &Ca, valid_secs: i64) {
    use std::os::unix::fs::PermissionsExt;
    let (cert, key) = ca.leaf("a.test", &[("dns", "a.test")], -60, valid_secs);
    std::fs::write(dir.join("tls.pem"), pem(&cert)).unwrap();
    let key_path = dir.join("tls.key");
    std::fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

// FR-04 review finding 1: a rollback must not reinstall a retained certificate that has expired
// since it was validated, even though the files on disk now hold a valid one.
#[test]
fn fr04_review_rollback_refuses_an_expired_retained_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("tls ca");
    write_short_cert(dir.path(), &ca, 2);
    let applier = Arc::new(AssetRecorder::default());
    let service =
        ConfigService::open(tls_config(dir.path(), "/one"), 5, None, applier.clone()).unwrap();
    service.remember_assets(
        1,
        ferrum_config::collect_assets(&service.current().config).unwrap(),
    );
    write_cert(dir.path(), &ca); // long-lived certificate on disk
    service.apply(1, tls_config(dir.path(), "/two")).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(3));
    let error = service.rollback(2, 1).unwrap_err();
    assert!(
        matches!(&error, ManagerError::Invalid { message, .. } if message.contains("validity")),
        "{error:?}"
    );
    assert_eq!(service.current().revision, 2, "nothing was applied");
    assert_eq!(applier.leaf_der.lock().unwrap().len(), 1);
}

// FR-04 review finding 1 (inverse): the retained bytes are what is validated, so a rollback
// still works when the old files were removed from disk.
#[test]
fn fr04_review_rollback_validates_retained_bytes_not_the_disk() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new("tls ca");
    let original = write_cert(dir.path(), &ca);
    let applier = Arc::new(AssetRecorder::default());
    let service =
        ConfigService::open(tls_config(dir.path(), "/one"), 5, None, applier.clone()).unwrap();
    service.remember_assets(
        1,
        ferrum_config::collect_assets(&service.current().config).unwrap(),
    );
    write_cert(dir.path(), &ca);
    service.apply(1, tls_config(dir.path(), "/two")).unwrap();
    std::fs::remove_file(dir.path().join("tls.pem")).unwrap();
    std::fs::remove_file(dir.path().join("tls.key")).unwrap();
    service.rollback(2, 1).unwrap();
    assert_eq!(
        applier
            .leaf_der
            .lock()
            .unwrap()
            .last()
            .map(|(_, d)| d.clone()),
        Some(original)
    );
}

// Finding 9: a certificate whose extended key usage excludes clientAuth (a server certificate)
// is not a client credential, even when its CN maps to an identity; clientAuth still works.
#[tokio::test]
async fn admin_review_mtls_requires_client_auth_key_usage() {
    let r = remote().await;
    let server_only = Some(r.ca.leaf_eku("ops-writer", &[], -60, 3600, Some("server")));
    let result = call(
        &r,
        &server_only,
        Method::GET,
        "/v1/status",
        Some(TOKEN),
        None,
        None,
    )
    .await;
    // TLS 1.3 reports a client-certificate failure on the first read, TLS 1.2 on connect.
    assert!(
        !matches!(result, Ok((200, _))),
        "server-only certificate must not authenticate: {result:?}"
    );
    let client_auth = Some(r.ca.leaf_eku("ops-writer", &[], -60, 3600, Some("client")));
    let (status, body) = call(
        &r,
        &client_auth,
        Method::GET,
        "/v1/status",
        Some(TOKEN),
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, 200, "{body}");
}

// Finding 9: failed handshakes write a bounded number of audit records.
#[tokio::test]
async fn admin_review_failed_handshake_audit_is_rate_limited() {
    use tokio::io::AsyncWriteExt;
    let r = remote().await;
    for _ in 0..60 {
        if let Ok(mut tcp) = TcpStream::connect(r.addr).await {
            let _ = tcp.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
        }
    }
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let denied = r
        .audit
        .records()
        .into_iter()
        .filter(|rec| rec.action == "tls_handshake")
        .count();
    assert!(denied >= 1, "probing is still recorded");
    assert!(denied <= 25, "unbounded handshake audit: {denied} records");
}
