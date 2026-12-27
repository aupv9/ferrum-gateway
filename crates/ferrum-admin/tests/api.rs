//! FR-14 / TDD section 9: in-process HTTP tests of every admin endpoint and status code.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use ferrum_admin::{
    AdminEndpoint, AdminServer, ConfigApplier, ConfigManager, ConfigService, FileAuditSink,
    ManagerError, MemoryAuditSink, NoopApplier,
};
use ferrum_config::{StateStore, config_digest, sha256_hex};
use ferrum_model::Config;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const TOKEN: &str = "0123456789abcdef0123456789abcdef-admin-token";
const JSON: (&str, &str) = ("content-type", "application/json");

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

fn service(applier: Arc<dyn ConfigApplier>) -> Arc<ConfigService> {
    Arc::new(ConfigService::open(parse("/one"), 5, None, applier).unwrap())
}

struct FlakyApplier(AtomicBool);

impl ConfigApplier for FlakyApplier {
    fn apply(&self, _: u64, _: &Arc<Config>) -> Result<(), String> {
        if self.0.load(Ordering::SeqCst) {
            Err("listener reload failed".into())
        } else {
            Ok(())
        }
    }
}

struct Harness {
    addr: SocketAddr,
    audit: Arc<MemoryAuditSink>,
    manager: Arc<ConfigService>,
}

async fn start_with(
    manager: Arc<ConfigService>,
    max_body: usize,
    metrics: Option<ferrum_admin::MetricsFn>,
) -> Harness {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let audit = Arc::new(MemoryAuditSink::new(100));
    let server = AdminServer::new(
        TOKEN.as_bytes().to_vec(),
        AdminEndpoint::Tcp(addr),
        max_body,
        manager.clone(),
        audit.clone(),
        metrics,
    )
    .unwrap();
    tokio::spawn(async move {
        server.serve_tcp(listener, std::future::pending()).await;
    });
    Harness {
        addr,
        audit,
        manager,
    }
}

async fn start() -> Harness {
    start_with(service(Arc::new(NoopApplier)), 1 << 20, None).await
}

struct Reply {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

impl Reply {
    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("bad json {e}: {}", self.body))
    }
}

async fn send(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Reply {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut request = format!("{method} {path} HTTP/1.1\r\nhost: admin\r\nconnection: close\r\n");
    for (k, v) in headers {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str(&format!("content-length: {}\r\n\r\n", body.len()));
    stream.write_all(request.as_bytes()).await.unwrap();
    let _ = stream.write_all(body).await;
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    parse_reply(&raw)
}

fn parse_reply(raw: &[u8]) -> Reply {
    let text = String::from_utf8_lossy(raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("complete response");
    let mut lines = head.lines();
    let status = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Reply {
        status,
        headers,
        body: body.to_owned(),
    }
}

async fn authed(
    h: &Harness,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Reply {
    let bearer = format!("Bearer {TOKEN}");
    let mut headers = vec![("authorization", bearer.as_str())];
    headers.extend_from_slice(extra);
    send(h.addr, method, path, &headers, body).await
}

fn assert_envelope(reply: &Reply, status: u16, code: &str) {
    assert_eq!(reply.status, status, "{}", reply.body);
    let v = reply.json();
    assert_eq!(v["code"], code, "{}", reply.body);
    assert!(v["message"].is_string());
    assert!(v.get("field").is_some());
    assert_eq!(v["requestId"], reply.headers["x-request-id"]);
}

#[tokio::test]
async fn probes_are_unauthenticated() {
    let h = start().await;
    let r = send(h.addr, "GET", "/healthz", &[], b"").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["status"], "ok");
    let r = send(h.addr, "GET", "/readyz", &[], b"").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["ready"], true);
    assert_eq!(send(h.addr, "POST", "/healthz", &[], b"").await.status, 405);
}

#[tokio::test]
async fn auth_failures_401_403_and_are_audited_without_secrets() {
    let h = start().await;
    for path in [
        "/v1/config",
        "/v1/status",
        "/metrics",
        "/v1/config:validate",
    ] {
        let r = send(h.addr, "GET", path, &[], b"").await;
        assert_envelope(&r, 401, "unauthenticated");
        assert_eq!(r.headers["www-authenticate"], "Bearer");
    }
    let r = send(
        h.addr,
        "GET",
        "/v1/config",
        &[("authorization", "Basic abc")],
        b"",
    )
    .await;
    assert_envelope(&r, 401, "unauthenticated");
    let r = send(
        h.addr,
        "GET",
        "/v1/config",
        &[("authorization", "Bearer wrong-token")],
        b"",
    )
    .await;
    assert_envelope(&r, 403, "forbidden");
    // A token differing only in the last byte is rejected too.
    let near = format!("Bearer {}x", &TOKEN[..TOKEN.len() - 1]);
    let r = send(
        h.addr,
        "GET",
        "/v1/status",
        &[("authorization", &near)],
        b"",
    )
    .await;
    assert_eq!(r.status, 403);
    // Unknown paths do not leak existence to unauthenticated callers.
    assert_eq!(send(h.addr, "GET", "/nope", &[], b"").await.status, 401);

    let records = h.audit.records();
    assert!(records.iter().any(|r| r.result == "denied"));
    assert!(records.iter().any(|r| r.result == "unauthenticated"));
    let dump = format!("{records:?}");
    assert!(!dump.contains("wrong-token") && !dump.contains(TOKEN));
}

#[tokio::test]
async fn get_config_returns_redacted_config_with_revision_and_etag() {
    let h = start().await;
    let r = authed(&h, "GET", "/v1/config", &[], b"").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.headers["etag"], "\"1\"");
    let v = r.json();
    assert_eq!(v["revision"], 1);
    assert_eq!(v["config"]["routes"][0]["pathPrefix"], "/one");
    assert_eq!(v["config"]["apiVersion"], "ferrum.io/v1alpha1");
}

#[tokio::test]
async fn get_config_redacts_secrets_but_keeps_paths() {
    let dir = tempfile::tempdir().unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&config_json("/one")).unwrap();
    value["admin"] = serde_json::json!({
        "bind": "127.0.0.1:9901",
        "authTokenFile": dir.path().join("admin.token"),
    });
    let config = ferrum_config::parse(value.to_string().as_bytes()).unwrap();
    let manager = Arc::new(ConfigService::open(config, 2, None, Arc::new(NoopApplier)).unwrap());
    let h = start_with(manager, 1 << 20, None).await;
    let r = authed(&h, "GET", "/v1/config", &[], b"").await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("admin.token"), "paths stay visible");
    assert!(!r.body.contains(TOKEN));
}

#[tokio::test]
async fn validate_endpoint_distinguishes_400_422_415_413() {
    let h = start_with(service(Arc::new(NoopApplier)), 1024, None).await;
    let ok = authed(
        &h,
        "POST",
        "/v1/config:validate",
        &[JSON],
        config_json("/two").as_bytes(),
    )
    .await;
    assert_eq!(ok.status, 200, "{}", ok.body);
    assert_eq!(ok.json()["valid"], true);
    assert_eq!(ok.json()["digest"].as_str().unwrap().len(), 64);
    // validate does not mutate
    let s = authed(&h, "GET", "/v1/status", &[], b"").await.json();
    assert_eq!(s["committedRevision"], 1);

    let r = authed(&h, "POST", "/v1/config:validate", &[JSON], b"{not json").await;
    assert_envelope(&r, 400, "invalid_syntax");

    let r = authed(&h, "POST", "/v1/config:validate", &[], b"").await;
    assert_envelope(&r, 400, "empty_body");

    let bad = config_json("/x").replace("\"upstream\":\"u\"", "\"upstream\":\"missing\"");
    let r = authed(&h, "POST", "/v1/config:validate", &[JSON], bad.as_bytes()).await;
    assert_envelope(&r, 422, "invalid_config");
    assert!(
        r.json()["field"].as_str().unwrap().contains("routes[0]"),
        "{}",
        r.body
    );

    let unknown = config_json("/x").replace("\"routes\"", "\"bogus\":1,\"routes\"");
    let r = authed(
        &h,
        "POST",
        "/v1/config:validate",
        &[JSON],
        unknown.as_bytes(),
    )
    .await;
    assert_envelope(&r, 422, "invalid_config");
    assert_eq!(r.json()["field"], "bogus");

    let r = authed(
        &h,
        "POST",
        "/v1/config:validate",
        &[("content-type", "text/plain")],
        b"x",
    )
    .await;
    assert_envelope(&r, 415, "unsupported_media_type");

    let big = vec![b' '; 4096];
    let r = authed(&h, "POST", "/v1/config:validate", &[JSON], &big).await;
    assert_envelope(&r, 413, "payload_too_large");
}

#[tokio::test]
async fn put_requires_if_match_and_detects_conflicts() {
    let h = start().await;
    let body = config_json("/two");
    let r = authed(&h, "PUT", "/v1/config", &[JSON], body.as_bytes()).await;
    assert_envelope(&r, 428, "precondition_required");
    let r = authed(
        &h,
        "PUT",
        "/v1/config",
        &[JSON, ("if-match", "abc")],
        body.as_bytes(),
    )
    .await;
    assert_envelope(&r, 400, "invalid_if_match");
    let r = authed(
        &h,
        "PUT",
        "/v1/config",
        &[JSON, ("if-match", "\"7\"")],
        body.as_bytes(),
    )
    .await;
    assert_envelope(&r, 412, "revision_conflict");
    assert!(
        r.json()["message"]
            .as_str()
            .unwrap()
            .contains("active revision is 1")
    );

    let r = authed(
        &h,
        "PUT",
        "/v1/config",
        &[JSON, ("if-match", "\"1\"")],
        body.as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let v = r.json();
    assert_eq!(
        (v["revision"].as_u64(), v["previousRevision"].as_u64()),
        (Some(2), Some(1))
    );
    assert_eq!(v["digest"], config_digest(&parse("/two")));

    let g = authed(&h, "GET", "/v1/config", &[], b"").await.json();
    assert_eq!(g["revision"], 2);
    assert_eq!(g["config"]["routes"][0]["pathPrefix"], "/two");

    // Replaying the same If-Match is now stale.
    let r = authed(
        &h,
        "PUT",
        "/v1/config",
        &[JSON, ("if-match", "1")],
        body.as_bytes(),
    )
    .await;
    assert_envelope(&r, 412, "revision_conflict");

    // Semantically invalid replacement: 422 and nothing changes.
    let bad = config_json("/x").replace("\"upstream\":\"u\"", "\"upstream\":\"gone\"");
    let r = authed(
        &h,
        "PUT",
        "/v1/config",
        &[JSON, ("if-match", "2")],
        bad.as_bytes(),
    )
    .await;
    assert_envelope(&r, 422, "invalid_config");
    assert_eq!(h.manager.current().revision, 2);
    // Syntax error: 400.
    let r = authed(&h, "PUT", "/v1/config", &[JSON, ("if-match", "2")], b"{").await;
    assert_envelope(&r, 400, "invalid_syntax");
}

#[tokio::test]
async fn yaml_bodies_are_accepted() {
    let h = start().await;
    let yaml = "apiVersion: ferrum.io/v1alpha1\nlisteners:\n  - {name: public, bind: '127.0.0.1:8080', protocol: http}\nroutes:\n  - {id: r, listener: public, host: a.example.com, pathPrefix: /yaml, upstream: u}\nupstreams:\n  - {id: u, endpoints: [{address: '127.0.0.1:9001', weight: 1}]}\n";
    let r = authed(
        &h,
        "PUT",
        "/v1/config",
        &[("content-type", "application/yaml"), ("if-match", "1")],
        yaml.as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    let r = authed(
        &h,
        "POST",
        "/v1/config:validate",
        &[("content-type", "application/yaml")],
        b"{ unclosed: [",
    )
    .await;
    assert_envelope(&r, 400, "invalid_syntax");
}

#[tokio::test]
async fn rollback_publishes_history_as_a_new_revision() {
    let h = start().await;
    for (rev, prefix) in [("1", "/two"), ("2", "/three")] {
        let r = authed(
            &h,
            "PUT",
            "/v1/config",
            &[JSON, ("if-match", rev)],
            config_json(prefix).as_bytes(),
        )
        .await;
        assert_eq!(r.status, 200);
    }
    let rb = |headers: Vec<(&'static str, &'static str)>, body: &'static str| {
        let h = &h;
        async move { authed(h, "POST", "/v1/config:rollback", &headers, body.as_bytes()).await }
    };
    assert_envelope(
        &rb(vec![JSON], r#"{"targetRevision":1}"#).await,
        428,
        "precondition_required",
    );
    assert_envelope(
        &rb(vec![JSON, ("if-match", "2")], r#"{"targetRevision":1}"#).await,
        412,
        "revision_conflict",
    );
    assert_envelope(
        &rb(vec![JSON, ("if-match", "3")], r#"{"targetRevision":"one"}"#).await,
        400,
        "invalid_body",
    );
    assert_envelope(
        &rb(
            vec![JSON, ("if-match", "3")],
            r#"{"targetRevision":1,"x":1}"#,
        )
        .await,
        400,
        "invalid_body",
    );
    assert_envelope(
        &rb(vec![JSON, ("if-match", "3")], r#"{"targetRevision":99}"#).await,
        404,
        "revision_not_retained",
    );

    let r = rb(vec![JSON, ("if-match", "3")], r#"{"targetRevision":1}"#).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["revision"], 4, "rollback must mint a NEW revision");
    assert_eq!(r.json()["previousRevision"], 3);
    let g = authed(&h, "GET", "/v1/config", &[], b"").await.json();
    assert_eq!(g["revision"], 4);
    assert_eq!(g["config"]["routes"][0]["pathPrefix"], "/one");
    let s = authed(&h, "GET", "/v1/status", &[], b"").await.json();
    assert_eq!(s["retainedRevisions"], serde_json::json!([1, 2, 3]));
}

#[tokio::test]
async fn status_and_readyz_report_apply_failure_as_503() {
    let flaky = Arc::new(FlakyApplier(AtomicBool::new(false)));
    let h = start_with(service(flaky.clone()), 1 << 20, None).await;
    let s = authed(&h, "GET", "/v1/status", &[], b"").await.json();
    assert_eq!(s["ready"], true);
    assert_eq!(s["persistence"], false);

    flaky.0.store(true, Ordering::SeqCst);
    let r = authed(
        &h,
        "PUT",
        "/v1/config",
        &[JSON, ("if-match", "1")],
        config_json("/two").as_bytes(),
    )
    .await;
    assert_envelope(&r, 503, "apply_unavailable");
    assert!(
        r.json()["message"]
            .as_str()
            .unwrap()
            .contains("revision 2 is committed")
    );
    let s = authed(&h, "GET", "/v1/status", &[], b"").await.json();
    assert_eq!(
        (
            s["committedRevision"].as_u64(),
            s["appliedRevision"].as_u64()
        ),
        (Some(2), Some(1))
    );
    assert_eq!(s["ready"], false);
    assert_eq!(send(h.addr, "GET", "/readyz", &[], b"").await.status, 503);

    // Fix forward.
    flaky.0.store(false, Ordering::SeqCst);
    let r = authed(
        &h,
        "PUT",
        "/v1/config",
        &[JSON, ("if-match", "2")],
        config_json("/three").as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(send(h.addr, "GET", "/readyz", &[], b"").await.status, 200);
    assert!(h.audit.records().iter().any(|r| r.result == "unavailable"));
}

#[tokio::test]
async fn metrics_hook_405_404() {
    let h = start_with(
        service(Arc::new(NoopApplier)),
        1 << 20,
        Some(Arc::new(|| "ferrum_up 1\n".to_owned())),
    )
    .await;
    let r = authed(&h, "GET", "/metrics", &[], b"").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, "ferrum_up 1\n");
    assert!(r.headers["content-type"].starts_with("text/plain"));
    let r = authed(&h, "POST", "/metrics", &[], b"").await;
    assert_envelope(&r, 405, "method_not_allowed");
    assert_eq!(r.headers["allow"], "GET");
    assert_envelope(
        &authed(&h, "DELETE", "/v1/config", &[], b"").await,
        405,
        "method_not_allowed",
    );
    assert_envelope(
        &authed(&h, "GET", "/nope", &[], b"").await,
        404,
        "not_found",
    );

    let none = start().await;
    assert_envelope(
        &authed(&none, "GET", "/metrics", &[], b"").await,
        503,
        "metrics_unavailable",
    );
}

#[tokio::test]
async fn audit_trail_records_actor_revisions_digest_and_result_only() {
    let h = start().await;
    let body = config_json("/two");
    let hdr = [JSON, ("if-match", "1")];
    assert_eq!(
        authed(&h, "PUT", "/v1/config", &hdr, body.as_bytes())
            .await
            .status,
        200
    );
    assert_eq!(
        authed(&h, "PUT", "/v1/config", &hdr, body.as_bytes())
            .await
            .status,
        412
    );
    let records = h.audit.records();
    let ok = records
        .iter()
        .find(|r| r.action == "apply" && r.result == "ok")
        .unwrap();
    assert_eq!((ok.prior_revision, ok.new_revision), (Some(1), Some(2)));
    assert_eq!(
        ok.digest.as_deref(),
        Some(config_digest(&parse("/two")).as_str())
    );
    assert!(ok.actor.starts_with("token@127.0.0.1"));
    assert!(ok.timestamp_ms > 1_600_000_000_000);
    let conflict = records.iter().find(|r| r.result == "conflict").unwrap();
    assert_eq!(conflict.new_revision, None);
    assert!(!format!("{records:?}").contains(TOKEN));
    assert_eq!(sha256_hex(b"abc").len(), 64);
}

#[tokio::test]
async fn file_audit_sink_writes_json_lines() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let sink = Arc::new(FileAuditSink::open(&path, 1 << 20).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = AdminServer::new(
        TOKEN.as_bytes().to_vec(),
        AdminEndpoint::Tcp(addr),
        1 << 20,
        service(Arc::new(NoopApplier)),
        sink.clone(),
        None,
    )
    .unwrap();
    tokio::spawn(async move { server.serve_tcp(listener, std::future::pending()).await });
    let bearer = format!("Bearer {TOKEN}");
    let r = send(
        addr,
        "PUT",
        "/v1/config",
        &[("authorization", &bearer), JSON, ("if-match", "1")],
        config_json("/two").as_bytes(),
    )
    .await;
    assert_eq!(r.status, 200);
    let mut text = String::new();
    for _ in 0..100 {
        text = std::fs::read_to_string(&path).unwrap_or_default();
        if text.contains("\"apply\"") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let line: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    assert_eq!(line["action"], "apply");
    assert_eq!(line["newRevision"], 2);
    assert_eq!(line["result"], "ok");
    assert!(!text.contains(TOKEN));
    assert_eq!(sink.dropped(), 0);
}

#[tokio::test]
async fn fr14_credential_headers_are_hidden_and_survive_a_put_of_the_view() {
    let h = start().await;
    let with_key = br#"{"apiVersion":"ferrum.io/v1alpha1","listeners":[{"name":"web","bind":"127.0.0.1:18080","protocol":"http"}],
        "routes":[{"id":"r","listener":"web","host":"*","pathPrefix":"/","upstream":"u",
        "headers":{"request":{"set":[{"name":"x-api-key","value":"upstream-credential"}]}}}],
        "upstreams":[{"id":"u","endpoints":[{"address":"127.0.0.1:1","weight":1}]}]}"#;
    let put = async |revision: &str, body: &[u8]| {
        authed(
            &h,
            "PUT",
            "/v1/config",
            &[JSON, ("if-match", revision)],
            body,
        )
        .await
    };
    assert_eq!(put("1", with_key).await.status, 200);
    let view = authed(&h, "GET", "/v1/config", &[], b"").await;
    assert!(!view.body.contains("upstream-credential"), "{}", view.body);
    let mut edited = view.json()["config"].clone();
    edited["routes"][0]["pathPrefix"] = serde_json::json!("/v2");
    let r = put("2", edited.to_string().as_bytes()).await;
    assert_eq!(r.status, 200, "{}", r.body);
    let config = serde_json::to_string(&*h.manager.current().config).unwrap();
    assert!(config.contains("upstream-credential") && config.contains("/v2"));
    edited["routes"][0]["id"] = serde_json::json!("renamed");
    let r = put("3", edited.to_string().as_bytes()).await;
    assert_eq!(
        (r.status, r.json()["code"].clone()),
        (422, "redacted_value".into())
    );
}

// Every refused write leaves a record, also when it is refused before the body is parsed.
#[tokio::test]
async fn fr14_writes_refused_early_are_audited() {
    let h = start_with(service(Arc::new(NoopApplier)), 64, None).await;
    let long = [b' '; 100];
    for (method, path, headers, body, status) in [
        ("PUT", "/v1/config", vec![JSON], &b"{}"[..], 428),
        (
            "PUT",
            "/v1/config",
            vec![JSON, ("if-match", "x")],
            b"{}",
            400,
        ),
        ("POST", "/v1/config:rollback", vec![JSON], b"{}", 428),
        (
            "POST",
            "/v1/config:rollback",
            vec![JSON, ("if-match", "1")],
            &long,
            413,
        ),
    ] {
        let before = h.audit.records().len();
        let r = authed(&h, method, path, &headers, body).await;
        assert_eq!(r.status, status, "{path}: {}", r.body);
        let records = h.audit.records();
        assert_eq!(records.len(), before + 1, "{path} {status}");
        assert_eq!(records[before].result, "invalid");
    }
}

#[test]
fn fr14_a_sighup_reload_is_audited() {
    let service =
        Arc::new(ConfigService::open(parse("/one"), 5, None, Arc::new(NoopApplier)).unwrap());
    let audit = Arc::new(MemoryAuditSink::new(10));
    let reload = ferrum_admin::FileReload::new(service, None, audit.clone());
    assert_eq!(reload.submit(Ok(parse("/two"))), Ok(2));
    let mut invalid = parse("/three");
    invalid.routes[0].upstream = "missing".into();
    assert!(reload.submit(Ok(invalid)).is_err());
    assert!(reload.submit(Err("cannot read the file".into())).is_err());
    let seen: Vec<_> = audit
        .records()
        .into_iter()
        .map(|r| {
            assert_eq!(
                (r.actor.as_str(), r.action.as_str()),
                ("system:sighup", "reload")
            );
            (
                r.prior_revision,
                r.new_revision,
                r.digest.is_some(),
                r.result,
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            (Some(1), Some(2), true, "ok".to_owned()),
            (Some(2), None, true, "invalid".to_owned()),
            (Some(2), None, false, "invalid".to_owned()),
        ]
    );
}

// The process runs with the `admin` section of the file, so a recovered revision (and its
// history, for rollback) describes that one and everything else stays as committed.
#[test]
fn fr14_recovered_state_takes_the_admin_section_of_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    let with_admin = |prefix: &str, token: &str| {
        let mut config = parse(prefix);
        let file = token_file(dir.path(), token, TOKEN, 0o600);
        config.admin = Some(admin_cfg(
            serde_json::json!({"bind": "127.0.0.1:9901"}),
            &file,
        ));
        config
    };
    let open = |initial: Config| {
        ConfigService::open(
            initial,
            5,
            Some(StateStore::open(&state).unwrap()),
            Arc::new(NoopApplier),
        )
        .unwrap()
    };
    let first = open(with_admin("/one", "old.token"));
    first.apply(1, with_admin("/two", "old.token")).unwrap();
    drop(first);
    // The old token is gone after the rotation; recovery must not need it.
    std::fs::remove_file(dir.path().join("old.token")).unwrap();

    let running = with_admin("/from-file", "new.token");
    let service = open(running.clone());
    let current = service.current();
    assert_eq!(current.revision, 2);
    assert_eq!(current.config.admin, running.admin);
    assert_eq!(
        current.config.routes[0].path_prefix.as_deref(),
        Some("/two")
    );
    service.rollback(2, 1).unwrap();
    let rolled_back = service.current();
    assert_eq!(rolled_back.config.admin, running.admin);
    assert_eq!(
        rolled_back.config.routes[0].path_prefix.as_deref(),
        Some("/one")
    );
}

// A changed listener is refused by every reload with "restart the process", so the restart has to
// apply it although the persisted state wins otherwise.
#[test]
fn fr14_a_restart_applies_the_listeners_and_limits_of_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let open = |initial: Config| {
        ConfigService::open(
            initial,
            5,
            Some(StateStore::open(dir.path()).unwrap()),
            Arc::new(NoopApplier),
        )
        .unwrap()
    };
    let first = open(parse("/one"));
    first.apply(1, parse("/two")).unwrap();
    drop(first);

    let mut file = parse("/from-file");
    let mut extra = file.listeners[0].clone();
    extra.name = "extra".into();
    extra.bind.set_port(extra.bind.port() + 1);
    file.listeners.push(extra);
    file.limits.max_in_flight = 321;
    let service = open(file.clone());
    let current = service.current();
    assert_eq!(current.revision, 3, "a new revision, not a silent change");
    assert_eq!(current.config.listeners, file.listeners);
    assert_eq!(current.config.limits.max_in_flight, 321);
    assert_eq!(
        current.config.routes[0].path_prefix.as_deref(),
        Some("/two"),
        "everything that reloads live stays as persisted"
    );
    // The file is now applicable without another restart, and so is every retained revision.
    service.rollback(3, 1).unwrap();
    assert_eq!(service.current().config.listeners, file.listeners);
    drop(service);
    assert_eq!(
        open(file).current().revision,
        4,
        "no churn on the next start"
    );
}

// TDD section 8: persist before publish; recover the committed revision after a crash.
#[tokio::test]
async fn persistence_recovers_last_known_good_after_restart() {
    let dir = tempfile::tempdir().unwrap();
    let open = |initial: Config| {
        ConfigService::open(
            initial,
            5,
            Some(StateStore::open(dir.path()).unwrap()),
            Arc::new(NoopApplier),
        )
        .unwrap()
    };
    {
        let service = open(parse("/one"));
        service.apply(1, parse("/two")).unwrap();
        service.apply(2, parse("/three")).unwrap();
    } // "crash"

    // Restart with a different file config: the committed state wins.
    let service = Arc::new(open(parse("/from-file")));
    assert_eq!(service.current().revision, 3);
    assert_eq!(
        service.current().config.routes[0].path_prefix.as_deref(),
        Some("/three")
    );
    let status = service.status();
    assert_eq!(status.retained_revisions, vec![1, 2]);
    assert!(status.persistence && !status.recovered_from_backup);

    // History survived: rollback to revision 1 still works and gets a new number.
    let h = start_with(service, 1 << 20, None).await;
    let r = authed(
        &h,
        "POST",
        "/v1/config:rollback",
        &[JSON, ("if-match", "3")],
        br#"{"targetRevision":1}"#,
    )
    .await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(r.json()["revision"], 4);
}

#[test]
fn crash_between_persist_and_publish_recovers_committed_revision() {
    let dir = tempfile::tempdir().unwrap();
    let store = StateStore::open(dir.path()).unwrap();
    let svc =
        ConfigService::open(parse("/one"), 5, Some(store.clone()), Arc::new(NoopApplier)).unwrap();
    // Simulate a writer that committed revision 2 to disk and died before publishing.
    let previous = ferrum_config::RevisionManager::new(parse("/one"), 1).current();
    let committed = ferrum_config::Revision {
        revision: 2,
        value: Arc::new(parse("/two")),
    };
    store.commit(&committed, &[previous]).unwrap();
    std::fs::write(dir.path().join("state.json.tmp"), b"torn write").unwrap();
    drop(svc);

    let recovered =
        ConfigService::open(parse("/one"), 5, Some(store), Arc::new(NoopApplier)).unwrap();
    assert_eq!(recovered.current().revision, 2);
    assert_eq!(
        recovered.current().config.routes[0].path_prefix.as_deref(),
        Some("/two")
    );
}

#[test]
fn corrupt_persistence_fails_startup_instead_of_serving_defaults() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("state.json"), b"{broken").unwrap();
    let store = StateStore::open(dir.path()).unwrap();
    let err = ConfigService::open(parse("/one"), 5, Some(store), Arc::new(NoopApplier))
        .err()
        .unwrap();
    assert!(matches!(err, ManagerError::Unavailable(_)), "{err}");
}

fn admin_cfg(extra: serde_json::Value, token_path: &std::path::Path) -> ferrum_model::AdminConfig {
    let mut v = serde_json::json!({"authTokenFile": token_path});
    v.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    serde_json::from_value(v).unwrap()
}

fn token_file(dir: &std::path::Path, name: &str, content: &str, mode: u32) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, content).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

#[test]
fn from_config_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let token = token_file(dir.path(), "t", &format!("{TOKEN}\n"), 0o600);
    let manager: Arc<dyn ConfigManager> = service(Arc::new(NoopApplier));
    let audit = Arc::new(MemoryAuditSink::new(4));
    let build = |extra: serde_json::Value, path: &std::path::Path| {
        AdminServer::from_config(
            &admin_cfg(extra, path),
            manager.clone(),
            audit.clone(),
            None,
        )
        .err()
        .map(|e| e.to_string())
    };
    let bind = |addr: &str| serde_json::json!({ "bind": addr });

    assert!(build(bind("127.0.0.1:9901"), &token).is_none());
    assert!(build(bind("[::1]:9901"), &token).is_none());
    assert!(
        build(bind("0.0.0.0:9901"), &token)
            .unwrap()
            .contains("loopback")
    );
    assert!(
        build(bind("10.0.0.5:9901"), &token)
            .unwrap()
            .contains("loopback")
    );
    let mtls = serde_json::json!({"bind": "127.0.0.1:9901",
        "mtls": {"certFile": "/c", "keyFile": "/k", "clientCaFile": "/ca"}});
    assert!(build(mtls, &token).unwrap().contains("mTLS"));

    let short = token_file(dir.path(), "short", "tiny", 0o600);
    assert!(
        build(bind("127.0.0.1:9901"), &short)
            .unwrap()
            .contains("32")
    );
    let open = token_file(dir.path(), "open", TOKEN, 0o644);
    assert!(
        build(bind("127.0.0.1:9901"), &open)
            .unwrap()
            .contains("group")
    );
    assert!(build(bind("127.0.0.1:9901"), &dir.path().join("missing")).is_some());
}

#[tokio::test]
async fn unix_socket_endpoint_serves_with_owner_only_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let token = token_file(dir.path(), "t", TOKEN, 0o600);
    let socket = dir.path().join("a.sock");
    let cfg = admin_cfg(serde_json::json!({"unixSocket": socket}), &token);
    let server = AdminServer::from_config(
        &cfg,
        service(Arc::new(NoopApplier)),
        Arc::new(MemoryAuditSink::new(4)),
        None,
    )
    .unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server
            .run(async {
                let _ = stop_rx.await;
            })
            .await
            .unwrap();
    });
    for _ in 0..100 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let req = format!(
        "GET /v1/status HTTP/1.1\r\nhost: a\r\nconnection: close\r\nauthorization: Bearer {TOKEN}\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    let r = parse_reply(&raw);
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["committedRevision"], 1);
    let _ = stop_tx.send(());
    task.await.unwrap();
    assert!(!socket.exists(), "socket removed on shutdown");
}

struct RefusingPreflight;

impl ConfigApplier for RefusingPreflight {
    fn apply(&self, _: u64, _: &Arc<Config>) -> Result<(), String> {
        panic!("must not be applied");
    }
    fn preflight(&self, _: &Config) -> Result<(), String> {
        Err("listener configuration changed; restart the process".into())
    }
}

#[tokio::test]
async fn applier_preflight_rejects_before_anything_is_committed() {
    // FR-14: a candidate the data plane cannot take is 422 and never reaches persistence.
    let h = start_with(service(Arc::new(RefusingPreflight)), 1 << 20, None).await;
    let r = authed(
        &h,
        "PUT",
        "/v1/config",
        &[JSON, ("if-match", "1")],
        config_json("/two").as_bytes(),
    )
    .await;
    assert_envelope(&r, 422, "invalid_config");
    let s = authed(&h, "GET", "/v1/status", &[], b"").await.json();
    assert_eq!(s["committedRevision"], 1);
}
