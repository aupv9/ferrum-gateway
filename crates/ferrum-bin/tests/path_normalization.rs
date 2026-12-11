//! Security regression: a route's policy cannot be skipped by spelling the path differently.
//!
//! A JWT-protected `/admin` prefix sits next to a public `/` catch-all. Before the fix,
//! `/%61dmin/x`, `/./admin/x`, `//admin/x`, `/x/../admin/x`, `/admin%2Fx` and `/admin;x/y` were
//! routed to the catch-all and forwarded unchanged, so a backend that normalizes the path served
//! `/admin/x` without a token. The gateway now routes one canonical path and forwards that path.
//! Runs the real `ferrum` binary against a local backend that records request targets.

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use serde_json::json;

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Gateway {
    child: Child,
    port: u16,
    _dir: tempfile::TempDir,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// HTTP/1.1 backend that answers 200 to every request and records its request target.
fn spawn_backend() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let record = record.clone();
            thread::spawn(move || serve(stream, &record));
        }
    });
    (port, seen)
}

fn serve(stream: TcpStream, record: &Mutex<Vec<String>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let target = line
            .split_whitespace()
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        loop {
            let mut header = String::new();
            if reader.read_line(&mut header).unwrap_or(0) == 0 {
                return;
            }
            if header == "\r\n" {
                break;
            }
        }
        record.lock().unwrap().push(target);
        if writer
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
            .is_err()
        {
            return;
        }
    }
}

fn start_gateway(backend: u16, limits: serde_json::Value) -> Gateway {
    let port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("secret.key");
    std::fs::write(&secret, "path-normalization-test-secret-0123456789").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": format!("127.0.0.1:{port}"), "protocol": "http"}],
        "routes": [
            {
                "id": "admin", "listener": "http", "host": "*", "pathPrefix": "/admin",
                "upstream": "backend",
                "auth": {"jwt": {
                    "issuers": ["https://issuer.test/"], "audiences": ["admin"],
                    "algorithms": ["HS256"], "hmacSecretFile": "secret.key",
                }},
            },
            {"id": "public", "listener": "http", "host": "*", "pathPrefix": "/", "upstream": "backend"},
        ],
        "upstreams": [{
            "id": "backend",
            "endpoints": [{"address": format!("127.0.0.1:{backend}"), "weight": 1}],
            "tls": false,
        }],
        "limits": limits,
    });
    let path = dir.path().join("ferrum.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_ferrum"))
        .arg("run")
        .arg(&path)
        .env_remove("FERRUM_METRICS_ADDR")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut gateway = Gateway {
        child,
        port,
        _dir: dir,
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "gateway did not start listening");
        assert!(
            gateway.child.try_wait().unwrap().is_none(),
            "gateway exited"
        );
        thread::sleep(Duration::from_millis(50));
    }
    gateway
}

/// Status code of `GET target` sent verbatim (no client-side path normalization).
fn status(gateway: &Gateway, target: &str) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", gateway.port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "GET {target} HTTP/1.1\r\nHost: gw.test\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("no status for {target}: {response:?}"))
}

fn take(seen: &Mutex<Vec<String>>) -> Vec<String> {
    std::mem::take(&mut *seen.lock().unwrap())
}

#[test]
fn alternative_spellings_cannot_reach_a_protected_prefix() {
    let (backend, seen) = spawn_backend();
    let gateway = start_gateway(backend, json!({}));

    // Equivalent spellings route to `/admin` and meet its JWT policy.
    for target in ["/admin/x", "/%61dmin/x", "/%61%64%6d%69%6e/x"] {
        assert_eq!(status(&gateway, target), 401, "{target}");
    }
    // Spellings a backend could resolve to other segments are refused.
    for target in [
        "/./admin/x",
        "/x/../admin/x",
        "/%2E%2E/admin/x",
        "/public/%2e%2e/admin/x",
        "//admin/x",
        "/admin//x",
        "/admin%2Fx",
        "/admin%5cx",
        "/admin;x/y",
        "/admin%3Bx",
    ] {
        assert_eq!(status(&gateway, target), 400, "{target}");
    }
    assert_eq!(
        take(&seen),
        Vec::<String>::new(),
        "no bypass reached the backend"
    );

    // The backend receives the canonical path it was routed by; the query is untouched.
    for (target, forwarded) in [
        ("/public/x", "/public/x"),
        ("/%7Euser/file", "/~user/file"),
        ("/caf%c3%a9?q=%7e", "/caf%C3%A9?q=%7e"),
    ] {
        assert_eq!(status(&gateway, target), 200, "{target}");
        assert_eq!(take(&seen), vec![forwarded.to_owned()], "{target}");
    }
}

#[test]
fn escaped_slashes_can_be_kept_for_apis_that_need_them() {
    let (backend, seen) = spawn_backend();
    let gateway = start_gateway(backend, json!({"escapedSlashes": "keep"}));

    assert_eq!(status(&gateway, "/repo/group%2fproject"), 200);
    assert_eq!(take(&seen), vec!["/repo/group%2Fproject".to_owned()]);
    // Dot segments stay refused, also when only an escaped slash delimits them.
    for target in [
        "/repo/..%2Fadmin",
        "/repo/%2E%2E%2Fadmin",
        "/./admin",
        "/admin;x",
    ] {
        assert_eq!(status(&gateway, target), 400, "{target}");
    }
    // The documented trade-off of `keep`: `%2F` stays inside one segment.
    assert_eq!(status(&gateway, "/admin%2Fx"), 200);
    assert_eq!(take(&seen), vec!["/admin%2Fx".to_owned()]);
}
