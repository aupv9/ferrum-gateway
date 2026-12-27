//! FR-17 / F-029: tenant bearer tokens follow the platform configuration and the token files
//! without restarting the admin server (hot reload), fail closed and are audited.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use bytes::Bytes;
use ferrum_admin::{
    AdminEndpoint, AdminServer, ConfigService, MemoryAuditSink, NoopApplier, TenancyAuth,
    TenantOptions, TenantService,
};
use ferrum_config::StateStore;
use ferrum_model::Config;
use http::Request;
use http_body_util::Full;
use serde_json::{Value, json};

const ADMIN: &str = "0123456789abcdef0123456789abcdef-admin-token";
const ACME: &str = "acme-token-0123456789abcdef0123456789abcdef";
const GLOBEX: &str = "globex-token-0123456789abcdef0123456789abcdef";

fn put_token(dir: &Path, name: &str, token: &str, mode: u32) -> PathBuf {
    let path = dir.join(name);
    let tmp = dir.join(format!("{name}.tmp"));
    fs::write(&tmp, format!("{token}\n")).unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).unwrap();
    // A rename changes the inode, which is how orchestrators rotate secrets.
    fs::rename(&tmp, &path).unwrap();
    path
}

fn platform(tenants: &[(&str, &Path, &str)]) -> Config {
    let list: Vec<Value> = tenants
        .iter()
        .map(|(id, file, host)| {
            json!({"id": id, "hosts": [host], "listeners": ["web"], "tokenFile": file})
        })
        .collect();
    let value = json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "web", "bind": "127.0.0.1:18080", "protocol": "http"}],
        "tenancy": {"tenants": list},
        "routes": [], "upstreams": [],
    });
    ferrum_config::parse(value.to_string().as_bytes()).expect("fixture parses")
}

struct Env {
    server: AdminServer,
    service: Arc<TenantService>,
    audit: Arc<MemoryAuditSink>,
    dir: PathBuf,
    _tmp: tempfile::TempDir,
}

fn env() -> Env {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let acme = put_token(&dir, "acme.token", ACME, 0o600);
    let config = platform(&[("acme", &acme, "acme.example.com")]);
    let state = dir.join("state");
    let initial = TenantService::startup_config(&config, &state, &[]).unwrap();
    let manager = Arc::new(
        ConfigService::open(
            initial,
            10,
            Some(StateStore::open(&state).unwrap()),
            Arc::new(NoopApplier),
        )
        .unwrap(),
    );
    let service = Arc::new(
        TenantService::open(
            config,
            manager.clone(),
            TenantOptions {
                persistence_dir: state,
                history_size: 10,
                reserved: Vec::new(),
                hooks: Default::default(),
            },
        )
        .unwrap(),
    );
    let audit = Arc::new(MemoryAuditSink::new(500));
    let server = AdminServer::new_with_tenancy(
        ADMIN.as_bytes().to_vec(),
        AdminEndpoint::Tcp("127.0.0.1:0".parse().unwrap()),
        1 << 20,
        manager,
        audit.clone(),
        None,
        None,
        Some(TenancyAuth {
            service: service.clone(),
            tokens: vec![("acme".into(), ACME.as_bytes().to_vec())],
        }),
    )
    .unwrap();
    Env {
        server,
        service,
        audit,
        dir,
        _tmp: tmp,
    }
}

/// Every call comes from a fresh source address so the failed-attempt throttle (keyed by
/// source) never masks what the token table decided.
fn fresh_peer() -> std::net::IpAddr {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    std::net::IpAddr::from([10, 1, (n >> 8) as u8, n as u8])
}

async fn status(env: &Env, token: &str) -> u16 {
    status_of(env, "acme", token).await
}

async fn status_of(env: &Env, tenant: &str, token: &str) -> u16 {
    let req = Request::builder()
        .uri(format!("/v1/tenants/{tenant}/config"))
        .header("host", "admin")
        .header("authorization", format!("Bearer {token}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    env.server
        .handle(req, Some(fresh_peer()))
        .await
        .status()
        .as_u16()
}

fn actions(env: &Env) -> Vec<(String, Option<String>, String)> {
    env.audit
        .records()
        .into_iter()
        .filter(|r| r.action.starts_with("tenant:token:"))
        .map(|r| (r.action, r.tenant, r.result))
        .collect()
}

fn publish(env: &Env, tenants: &[(&str, &Path, &str)], remove: &[&str]) {
    let remove: Vec<String> = remove.iter().map(|s| (*s).to_owned()).collect();
    env.service
        .put_platform(None, platform(tenants), &remove)
        .expect("platform write");
}

#[tokio::test]
async fn fr17_a_tenant_added_at_runtime_gets_a_working_token_without_restart() {
    let env = env();
    assert_eq!(status(&env, ACME).await, 200);
    assert_eq!(status_of(&env, "globex", GLOBEX).await, 403);
    let acme = env.dir.join("acme.token");
    let globex = put_token(&env.dir, "globex.token", GLOBEX, 0o600);
    publish(
        &env,
        &[
            ("acme", &acme, "acme.example.com"),
            ("globex", &globex, "globex.example.com"),
        ],
        &[],
    );
    assert_eq!(status_of(&env, "globex", GLOBEX).await, 200);
    assert_eq!(status(&env, ACME).await, 200);
    assert!(
        actions(&env)
            .iter()
            .any(|(a, t, r)| a == "tenant:token:loaded"
                && t.as_deref() == Some("globex")
                && r == "ok")
    );
}

#[tokio::test]
async fn fr17_a_removed_tenants_token_stops_working_immediately() {
    let env = env();
    let acme = env.dir.join("acme.token");
    let globex = put_token(&env.dir, "globex.token", GLOBEX, 0o600);
    publish(
        &env,
        &[
            ("acme", &acme, "acme.example.com"),
            ("globex", &globex, "globex.example.com"),
        ],
        &[],
    );
    assert_eq!(status_of(&env, "globex", GLOBEX).await, 200);
    publish(&env, &[("acme", &acme, "acme.example.com")], &["globex"]);
    assert_eq!(status_of(&env, "globex", GLOBEX).await, 403);
    assert_eq!(status(&env, ACME).await, 200);
    let removed: Vec<_> = actions(&env)
        .into_iter()
        .filter(|(a, ..)| a == "tenant:token:removed")
        .collect();
    assert_eq!(removed.len(), 1);
    // The tenant no longer exists, so the record carries no tenant (it never lands in a ring).
    assert_eq!(removed[0].2, "tenant removed");
}

#[tokio::test]
async fn fr17_a_rotated_token_file_replaces_the_old_token_at_once() {
    let env = env();
    assert_eq!(status(&env, ACME).await, 200);
    let new = "acme-rotated-0123456789abcdef0123456789abcdef";
    put_token(&env.dir, "acme.token", new, 0o600);
    assert_eq!(status(&env, ACME).await, 403, "the old token is dead");
    assert_eq!(status(&env, new).await, 200);
    let rotated = actions(&env)
        .into_iter()
        .filter(|(a, ..)| a == "tenant:token:rotated")
        .count();
    assert_eq!(rotated, 1);
    // No secret reaches the audit trail.
    let blob = format!("{:?}", env.audit.records());
    assert!(!blob.contains(new) && !blob.contains(ACME));
}

#[tokio::test]
async fn fr17_an_unusable_token_file_fails_closed_and_recovers_when_fixed() {
    let env = env();
    // Group-readable: rejected, and the previous token does not linger.
    put_token(&env.dir, "acme.token", ACME, 0o640);
    assert_eq!(status(&env, ACME).await, 403);
    assert!(
        actions(&env)
            .iter()
            .any(|(a, t, _)| a == "tenant:token:rejected" && t.as_deref() == Some("acme"))
    );
    // Too short.
    put_token(&env.dir, "acme.token", "short", 0o600);
    assert_eq!(status(&env, "short").await, 403);
    assert_eq!(status(&env, ACME).await, 403);
    // Fixed.
    put_token(&env.dir, "acme.token", ACME, 0o600);
    assert_eq!(status(&env, ACME).await, 200);
    // Equal to the platform token: refused.
    put_token(&env.dir, "acme.token", ADMIN, 0o600);
    assert_eq!(status(&env, ACME).await, 403);
    // A missing file also fails closed.
    fs::remove_file(env.dir.join("acme.token")).unwrap();
    assert_eq!(status(&env, ACME).await, 403);
    // The platform token is unaffected throughout.
    assert_eq!(status(&env, ADMIN).await, 200);
}

/// `chmod` leaves content, size and mtime alone.
fn chmod(env: &Env, name: &str, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(env.dir.join(name), fs::Permissions::from_mode(mode)).unwrap();
}

#[tokio::test]
async fn fr17_a_mode_change_alone_disables_and_restores_a_token() {
    let env = env();
    assert_eq!(status(&env, ACME).await, 200);
    chmod(&env, "acme.token", 0o644);
    assert_eq!(status(&env, ACME).await, 403, "readable by others");
    chmod(&env, "acme.token", 0o600);
    assert_eq!(
        status(&env, ACME).await,
        200,
        "fixed without rewriting the file"
    );
    let rejected = actions(&env)
        .iter()
        .filter(|(a, _, _)| a == "tenant:token:rejected")
        .count();
    assert_eq!(rejected, 1);
}

#[tokio::test]
async fn fr17_a_token_refused_as_a_duplicate_works_once_the_other_one_is_replaced() {
    let env = env();
    let acme = env.dir.join("acme.token");
    let globex = put_token(&env.dir, "globex.token", GLOBEX, 0o600);
    publish(
        &env,
        &[
            ("globex", &globex, "globex.example.com"),
            ("acme", &acme, "acme.example.com"),
        ],
        &[],
    );
    assert_eq!(status(&env, ACME).await, 200);
    // Globex's file becomes a copy of acme's token and is refused.
    put_token(&env.dir, "globex.token", ACME, 0o600);
    assert_eq!(status(&env, GLOBEX).await, 403);
    // Acme moves on; nobody touches globex's file again.
    put_token(&env.dir, "acme.token", GLOBEX, 0o600);
    let owner = |token: &'static str, tenant: &'static str| {
        let server = &env.server;
        async move {
            let req = Request::builder()
                .uri(format!("/v1/tenants/{tenant}/config"))
                .header("host", "admin")
                .header("authorization", format!("Bearer {token}"))
                .body(Full::new(Bytes::new()))
                .unwrap();
            server
                .handle(req, Some("127.0.0.1".parse().unwrap()))
                .await
                .status()
                .as_u16()
        }
    };
    assert_eq!(owner(ACME, "globex").await, 200, "no longer a duplicate");
    assert_eq!(owner(GLOBEX, "acme").await, 200);
    assert_ne!(owner(ACME, "acme").await, 200);
}

#[tokio::test]
async fn fr17_a_flood_of_unknown_tokens_does_not_lock_out_a_rotated_token() {
    // Review fix: unknown-token syncs are rate bounded; legitimate rotation still gets through
    // within one refill period once the flood stops.
    let env = env();
    for i in 0..200 {
        assert_eq!(status(&env, &format!("bad-token-{i:0>40}")).await, 403);
    }
    let new = "acme-rotated-0123456789abcdef0123456789abcdef";
    put_token(&env.dir, "acme.token", new, 0o600);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(status(&env, new).await, 200);
    assert_eq!(status(&env, ACME).await, 403);
}

#[tokio::test]
async fn fr17_a_tenant_token_never_opens_a_platform_or_other_tenant_scope_after_reload() {
    let env = env();
    let acme = env.dir.join("acme.token");
    let globex = put_token(&env.dir, "globex.token", GLOBEX, 0o600);
    publish(
        &env,
        &[
            ("acme", &acme, "acme.example.com"),
            ("globex", &globex, "globex.example.com"),
        ],
        &[],
    );
    // Globex's token is unusable for acme's slice.
    let req = Request::builder()
        .uri("/v1/tenants/acme/config")
        .header("host", "admin")
        .header("authorization", format!("Bearer {GLOBEX}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let status = env
        .server
        .handle(req, Some("127.0.0.1".parse().unwrap()))
        .await
        .status()
        .as_u16();
    assert!(matches!(status, 403 | 404), "got {status}");
}
