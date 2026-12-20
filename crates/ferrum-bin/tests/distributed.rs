//! FR-19 (RL-05) end to end through the `ferrum` binary: the capability checks that replaced
//! the RL-01 activation guard (`check`, `check --deep`, boot, recovered admin state), and the
//! enforcement path with Redis absent (fail-closed 503, fail-open continue, unbound traffic
//! untouched, bounded shutdown).
//!
//! `fr19_real_redis_*` (ignored: needs `redis-server` 7.0.15 and `python3`) runs one process
//! against the RL-08 fixture: one script execution per request, the denial answers 429.

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Public throwaway self-signed EC certificate (no key anywhere): parsed, never trusted.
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

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn ferrum(args: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ferrum"))
        .args(args)
        .env_remove("FERRUM_METRICS_ADDR")
        .output()
        .unwrap()
}

/// Backend CA, username and password files (test values) in `dir`.
fn backend_files(dir: &Path) -> serde_json::Value {
    use std::os::unix::fs::PermissionsExt;
    fs::write(dir.join("ca.crt"), TEST_CA).unwrap();
    fs::write(dir.join("username"), "ferrum-gw\n").unwrap();
    let password = dir.join("password");
    let value: String = std::iter::repeat_n('p', 40).collect();
    fs::write(&password, value).unwrap();
    fs::set_permissions(&password, fs::Permissions::from_mode(0o600)).unwrap();
    serde_json::json!({
        "caFile": dir.join("ca.crt"),
        "usernameFile": dir.join("username"),
        "passwordFile": password,
    })
}

/// A plain HTTP/1.1 upstream answering 200 `ok`; counts requests.
fn upstream() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let seen = seen.clone();
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                loop {
                    let mut line = String::new();
                    let mut head = 0;
                    while reader.read_line(&mut line).is_ok_and(|n| n > 0) {
                        head += 1;
                        if line == "\r\n" {
                            break;
                        }
                        line.clear();
                    }
                    if head == 0 {
                        return;
                    }
                    seen.fetch_add(1, Ordering::SeqCst);
                    if stream
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (addr, hits)
}

/// Routes `closed`, `open` (bound) and `free` (unbound) on one listener.
fn gateway_config(port: u16, app: SocketAddr, backend: serde_json::Value) -> serde_json::Value {
    let route = |id: &str| {
        serde_json::json!({"id": id, "listener": "web", "host": "localhost",
                           "path": format!("/{id}"), "upstream": "app"})
    };
    serde_json::json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "web", "bind": format!("127.0.0.1:{port}"), "protocol": "http"}],
        "routes": [route("closed"), route("open"), route("free"), route("warm")],
        "upstreams": [{"id": "app", "endpoints": [{"address": app.to_string(), "weight": 1}]}],
        "rateLimitBackend": backend,
        "distributedRateLimits": [
            {"id": "closed", "routes": ["closed"], "requestsPerSecond": 1, "burst": 2,
             "generation": 1, "failureMode": "closed"},
            {"id": "open", "routes": ["open"], "requestsPerSecond": 100, "burst": 100,
             "generation": 1, "failureMode": "open"},
            {"id": "warm", "routes": ["warm"], "requestsPerSecond": 100, "burst": 100,
             "generation": 1, "failureMode": "closed"},
        ],
    })
}

struct Process {
    child: Child,
    port: u16,
    metrics: u16,
}

impl Process {
    fn start(path: &Path, port: u16) -> Self {
        let metrics = free_port();
        let child = Command::new(env!("CARGO_BIN_EXE_ferrum"))
            .arg("run")
            .arg(path)
            .env("FERRUM_METRICS_ADDR", format!("127.0.0.1:{metrics}"))
            .env("FERRUM_SHUTDOWN_GRACE_MS", "500")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut process = Self {
            child,
            port,
            metrics,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(Instant::now() < deadline, "gateway did not start listening");
            assert!(
                process.child.try_wait().unwrap().is_none(),
                "gateway exited"
            );
            thread::sleep(Duration::from_millis(50));
        }
        process
    }

    fn get(&self, path: &str) -> (u16, String) {
        http_get(self.port, path)
    }

    fn metrics(&self) -> String {
        http_get(self.metrics, "/metrics").1
    }

    /// SIGTERM, then wait for the exit: drain grace (500 ms) plus the bounded client close.
    fn terminate(mut self) -> Duration {
        let started = Instant::now();
        let status = Command::new("kill")
            .arg("-TERM")
            .arg(self.child.id().to_string())
            .status()
            .unwrap();
        assert!(status.success());
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "clean exit: {status:?}");
                return started.elapsed();
            }
            assert!(started.elapsed() < Duration::from_secs(10), "no exit");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One `Connection: close` GET; returns the status and the head plus body.
fn http_get(port: u16, path: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut text = String::new();
    let _ = stream.read_to_string(&mut text);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, text)
}

fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
    let head = response.split("\r\n\r\n").next()?;
    head.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim().eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn write_config(dir: &Path, config: &serde_json::Value) -> PathBuf {
    let path = dir.join("ferrum.json");
    fs::write(&path, config.to_string()).unwrap();
    path
}

// ---------------------------------------------------------------------------------------------

/// What the RL-01 guard used to refuse is accepted when it is enforceable; what cannot be
/// enforced (missing route, no backend, unreadable credentials) is refused with the field path
/// and exit code 1, never with file contents.
#[test]
fn fr19_check_accepts_enforceable_limits_and_refuses_the_rest() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let mut backend = backend_files(dir.path());
    backend["realm"] = "test".into();
    backend["endpoint"] = "redis.internal.example:6380".into();
    let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let valid = gateway_config(free_port(), addr, backend.clone());
    let path = write_config(dir.path(), &valid);
    for args in [
        vec!["check".as_ref(), path.as_os_str()],
        vec!["check".as_ref(), "--deep".as_ref(), path.as_os_str()],
    ] {
        let output = ferrum(&args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let refused = |config: &serde_json::Value, deep: bool, needle: &str| {
        let path = write_config(dir.path(), config);
        let mut args = vec!["check".as_ref()];
        if deep {
            args.push("--deep".as_ref());
        }
        args.push(path.as_os_str());
        let output = ferrum(&args);
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_eq!(output.status.code(), Some(1), "{needle}: {stderr}");
        assert!(stderr.contains(needle), "{needle}: {stderr}");
        assert!(!stderr.contains("pppppppp"), "no credential in errors");
    };
    let mut ghost = valid.clone();
    ghost["distributedRateLimits"][0]["routes"] = serde_json::json!(["ghost"]);
    refused(&ghost, false, "distributedRateLimits[0].routes[0]");
    let mut twice = valid.clone();
    twice["distributedRateLimits"][1]["routes"] = serde_json::json!(["open", "closed"]);
    refused(&twice, false, "covered by more than one distributed limit");
    let mut no_backend = valid.clone();
    no_backend
        .as_object_mut()
        .unwrap()
        .remove("rateLimitBackend");
    refused(&no_backend, false, "distributedRateLimits");
    // Deep: the credential files must be usable (a world-readable password is refused).
    let password = dir.path().join("password");
    fs::set_permissions(&password, fs::Permissions::from_mode(0o644)).unwrap();
    refused(&valid, true, "rateLimitBackend.passwordFile");
    // The plain check reads no file and still passes; `run` reads them and refuses to boot.
    let path = write_config(dir.path(), &valid);
    assert!(
        ferrum(&["check".as_ref(), path.as_os_str()])
            .status
            .success()
    );
    let output = ferrum(&["run".as_ref(), path.as_os_str()]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("rateLimitBackend.passwordFile"), "{stderr}");
    fs::set_permissions(&password, fs::Permissions::from_mode(0o600)).unwrap();

    // A backend without limits stays valid and activates nothing.
    let mut idle = valid.clone();
    idle.as_object_mut()
        .unwrap()
        .remove("distributedRateLimits");
    let path = write_config(dir.path(), &idle);
    let output = ferrum(&["check".as_ref(), "--deep".as_ref(), path.as_os_str()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Redis absent (nothing listens on the endpoint): a fail-closed route answers 503 with
/// `Retry-After`, a fail-open one reaches its upstream, unbound traffic never notices, and the
/// process exits promptly on SIGTERM (the client close is bounded).
#[test]
fn fr19_redis_absent_closed_answers_503_open_continues_and_shutdown_is_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let mut backend = backend_files(dir.path());
    backend["realm"] = "test".into();
    backend["endpoint"] = format!("127.0.0.1:{}", free_port()).into();
    backend["serverName"] = "redis.test".into();
    backend["timeoutMs"] = 100.into();
    let (app, hits) = upstream();
    let port = free_port();
    let path = write_config(dir.path(), &gateway_config(port, app, backend));
    let gateway = Process::start(&path, port);

    let (status, response) = gateway.get("/closed");
    assert_eq!(status, 503, "{response}");
    assert_eq!(header(&response, "retry-after"), Some("1"), "{response}");
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "fail-closed never reaches the upstream"
    );
    assert_eq!(gateway.get("/open").0, 200);
    assert_eq!(gateway.get("/free").0, 200);
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    let metrics = gateway.metrics();
    assert!(
        metrics.contains("\ndistributed_rate_limit_policies 3\n"),
        "{metrics}"
    );
    assert!(
        metrics.contains(
            "distributed_rate_limit_checks_total{kind=\"route\",outcome=\"failed_closed\",reason=\"connect\"} 1"
        ),
        "{metrics}"
    );
    assert!(
        metrics.contains(
            "distributed_rate_limit_checks_total{kind=\"route\",outcome=\"failed_open\",reason=\"connect\"} 1"
        ),
        "{metrics}"
    );
    assert!(
        metrics.contains("distributed_rate_limit_connects_total{result=\"connect\"}"),
        "{metrics}"
    );
    let waited = gateway.terminate();
    assert!(
        waited < Duration::from_secs(5),
        "bounded shutdown: {waited:?}"
    );
}

/// Persisted (admin) state is JSON written by an earlier process: a recovered revision with a
/// distributed limit goes through the same checks as any other revision. Unusable backend files
/// are refused; usable ones are served.
#[test]
fn fr19_recovered_state_with_a_distributed_limit_is_checked_like_any_revision() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let files = dir.path().join("backend");
    fs::create_dir(&files).unwrap();
    let mut backend = backend_files(&files);
    backend["realm"] = "test".into();
    backend["endpoint"] = format!("127.0.0.1:{}", free_port()).into();
    backend["serverName"] = "redis.test".into();
    let token = dir.path().join("admin.token");
    fs::write(&token, "0123456789abcdef0123456789abcdef-admin").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let state = dir.path().join("state");
    let (app, _) = upstream();
    let port = free_port();
    let admin = serde_json::json!({
        "bind": format!("127.0.0.1:{}", free_port()),
        "authTokenFile": token,
        "persistenceDir": state,
    });
    // The served file has no distributed limit; the recovered revision (7) has three.
    let mut file = gateway_config(port, app, backend);
    let mut recovered = file.clone();
    file.as_object_mut().unwrap().remove("rateLimitBackend");
    file.as_object_mut()
        .unwrap()
        .remove("distributedRateLimits");
    file["admin"] = admin.clone();
    recovered["admin"] = admin;
    let path = write_config(dir.path(), &file);
    let recovered: ferrum_model::Config = serde_json::from_value(recovered).unwrap();
    ferrum_config::validate(&recovered).expect("the recovered revision is valid");
    ferrum_config::StateStore::open(&state)
        .unwrap()
        .commit(
            &ferrum_config::Revision {
                revision: 7,
                value: Arc::new(recovered),
            },
            &[],
        )
        .unwrap();

    // Missing CA: the process refuses to serve the recovered revision.
    fs::rename(files.join("ca.crt"), files.join("ca.moved")).unwrap();
    let output = ferrum(&["run".as_ref(), path.as_os_str()]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("rateLimitBackend.caFile"), "{stderr}");

    // Files back: the recovered revision is served and enforced (Redis absent, fail closed).
    fs::rename(files.join("ca.moved"), files.join("ca.crt")).unwrap();
    let gateway = Process::start(&path, port);
    assert_eq!(gateway.get("/closed").0, 503);
    assert_eq!(gateway.get("/open").0, 200);
    let metrics = gateway.metrics();
    assert!(
        metrics.contains("\ndistributed_rate_limit_policies 3\n"),
        "{metrics}"
    );
}

// ---------------------------------------------------------------------------------------------
// Real Redis (RL-08 fixture)
// ---------------------------------------------------------------------------------------------

/// The RL-08 fixture process; EOF on its stdin tears Redis down.
struct Fixture {
    child: Child,
    descriptor: serde_json::Value,
}

impl Fixture {
    fn start(base: &Path) -> Self {
        let script =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/integration/redis_fixture.py");
        let mut child = Command::new("python3")
            .arg("-B")
            .arg(script)
            .arg("run")
            .arg("--stdin-lifetime")
            .arg("--admin-credentials")
            .arg("--base-dir")
            .arg(base)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("python3");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let descriptor = serde_json::from_str(&line).expect("fixture descriptor");
        Self { child, descriptor }
    }

    /// Script executions Redis counted (`INFO commandstats`, independent of the gateway).
    fn evalsha(&self) -> u64 {
        use std::os::unix::net::UnixStream;
        let control = self.descriptor["control"].as_str().unwrap();
        let mut stream = UnixStream::connect(control).unwrap();
        stream.write_all(b"{\"op\": \"executions\"}\n").unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let reply: serde_json::Value = serde_json::from_str(&line).unwrap();
        reply["commandstats"]["evalsha"]["calls"]
            .as_u64()
            .unwrap_or(0)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if self.child.try_wait().ok().flatten().is_some() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One ferrum process against a real TLS Redis: each eligible request executes the script
/// exactly once (counted by Redis), the bucket denies with 429 and `Retry-After`, the denied
/// request never reaches the upstream.
#[test]
#[ignore = "needs redis-server 7.0.15 and python3 (RL-08 fixture)"]
fn fr19_real_redis_debits_once_per_request_and_denies_with_429() {
    let base = tempfile::tempdir().unwrap();
    let fixture = Fixture::start(base.path());
    let mut backend = fixture.descriptor["rateLimitBackend"].clone();
    backend["timeoutMs"] = 1000.into();
    let (app, hits) = upstream();
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let path = write_config(dir.path(), &gateway_config(port, app, backend));
    let gateway = Process::start(&path, port);

    // Warm the pool and load the script through another bucket.
    assert_eq!(gateway.get("/warm").0, 200);
    let before = fixture.evalsha();
    let upstream_before = hits.load(Ordering::SeqCst);
    let replies: Vec<(u16, String)> = (0..3).map(|_| gateway.get("/closed")).collect();
    let statuses: Vec<u16> = replies.iter().map(|(status, _)| *status).collect();
    assert_eq!(statuses, [200, 200, 429], "burst 2 at 1/s");
    assert_eq!(header(&replies[2].1, "retry-after"), Some("1"));
    assert_eq!(fixture.evalsha() - before, 3, "one execution per request");
    assert_eq!(hits.load(Ordering::SeqCst) - upstream_before, 2);
    let metrics = gateway.metrics();
    assert!(
        metrics.contains(
            "distributed_rate_limit_checks_total{kind=\"route\",outcome=\"denied\",reason=\"none\"} 1"
        ),
        "{metrics}"
    );
    let waited = gateway.terminate();
    assert!(
        waited < Duration::from_secs(5),
        "bounded shutdown: {waited:?}"
    );
}
