//! FR-19 RL-01 activation guard, end to end: until the enforcement path exists (RL-05) the
//! binary refuses a configuration with a distributed rate limit at `check` and at boot, with
//! the documented exit code and the field path, instead of serving it without the limit.

use std::fs;
use std::net::TcpListener;
use std::process::Command;

const EXAMPLE: &str = include_str!("../../../config/examples/standalone-http.yaml");

const BACKEND: &str = "rateLimitBackend:
  realm: prod-eu1
  endpoint: redis.internal.example:6380
  caFile: /nonexistent/ca.crt
  usernameFile: /nonexistent/username
  passwordFile: /nonexistent/password
";

fn config(extra: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = free.local_addr().unwrap().to_string();
    drop(free);
    let route = EXAMPLE
        .lines()
        .find_map(|l| l.trim_start().strip_prefix("- id: "))
        .expect("example has a route")
        .trim()
        .to_owned();
    let limits = format!(
        "distributedRateLimits:\n  - {{id: shared, routes: [{route}], requestsPerSecond: 1, burst: 8, generation: 1, failureMode: closed}}\n"
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ferrum.yaml");
    let body = format!(
        "{}\n{BACKEND}{}",
        EXAMPLE.replace("0.0.0.0:8080", &addr),
        if extra == "limits" {
            limits
        } else {
            String::new()
        }
    );
    fs::write(&path, body).unwrap();
    (dir, path)
}

fn ferrum(args: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ferrum"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn fr19_check_and_boot_refuse_an_active_distributed_limit() {
    let (_dir, path) = config("limits");
    for args in [
        vec!["check".as_ref(), path.as_os_str()],
        vec!["check".as_ref(), "--deep".as_ref(), path.as_os_str()],
        vec!["run".as_ref(), path.as_os_str()],
    ] {
        let output = ferrum(&args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(
            stderr.contains(
                "distributedRateLimits: distributed rate limits are not supported by this build"
            ),
            "{args:?}: {stderr}"
        );
    }
}

#[test]
fn fr19_backend_without_limits_passes_check() {
    let (_dir, path) = config("");
    let output = ferrum(&["check".as_ref(), path.as_os_str()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // The deep check reads the backend files.
    let output = ferrum(&["check".as_ref(), "--deep".as_ref(), path.as_os_str()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("rateLimitBackend.caFile"));
}

/// Persisted (admin) state is JSON written by an earlier process: a recovered revision with a
/// distributed limit must still be refused.
#[test]
fn fr19_recovered_state_with_a_distributed_limit_is_not_served() {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    let (dir, path) = config("");
    let token = dir.path().join("admin.token");
    fs::write(&token, "0123456789abcdef0123456789abcdef-admin").unwrap();
    fs::set_permissions(&token, fs::Permissions::from_mode(0o600)).unwrap();
    let state = dir.path().join("state");
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let admin_addr = free.local_addr().unwrap();
    drop(free);
    let admin = format!(
        "admin:\n  bind: '{admin_addr}'\n  authTokenFile: {}\n  persistenceDir: {}\n",
        token.display(),
        state.display()
    );
    // The served file has no backend (its files do not exist); the recovered revision has one.
    let file = fs::read_to_string(&path).unwrap();
    let file = file.split("rateLimitBackend:").next().unwrap().to_owned();
    fs::write(&path, format!("{file}{admin}")).unwrap();
    let mut recovered = ferrum_config::load(&path).expect("file config is valid");
    let mut with_limit = ferrum_config::parse(
        format!(
            "{}{BACKEND}",
            EXAMPLE.replace("0.0.0.0:8080", "127.0.0.1:1")
        )
        .as_bytes(),
    )
    .expect("backend-only config is valid");
    with_limit.distributed_rate_limits = serde_json::from_str(
        r#"[{"id":"shared","routes":["orders"],"requestsPerSecond":1,"burst":8,"generation":1,"failureMode":"open"}]"#,
    )
    .unwrap();
    recovered.rate_limit_backend = with_limit.rate_limit_backend;
    recovered.distributed_rate_limits = with_limit.distributed_rate_limits;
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

    let output = ferrum(&["run".as_ref(), path.as_os_str()]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    // `StateStore::recover` validates every persisted revision, so the state is refused before
    // the data plane is built.
    assert!(
        stderr.contains("admin state:")
            && stderr.contains(
                "distributedRateLimits: distributed rate limits are not supported by this build"
            ),
        "{stderr}"
    );
}
