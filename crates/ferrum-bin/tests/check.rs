use std::fs;
use std::net::TcpListener;
use std::process::Command;

const EXAMPLE: &str = include_str!("../../../config/examples/standalone-http.yaml");

#[test]
fn check_does_not_bind_listener() {
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    fs::write(
        &config,
        EXAMPLE.replace("0.0.0.0:8080", &occupied.local_addr().unwrap().to_string()),
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ferrum"))
        .arg("check")
        .arg(&config)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn check_reports_invalid_config_with_path_and_exit_code() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    fs::write(&config, EXAMPLE.replace("weight: 1", "weight: 0")).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_ferrum"))
        .arg("check")
        .arg(&config)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("upstreams[0].endpoints[0].weight"));
}

fn ferrum(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ferrum"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn exit_codes_are_stable_for_usage_and_version() {
    // 0 success, 1 invalid config/startup, 2 usage (documented in docs/configuration.md).
    assert_eq!(ferrum(&["version"]).status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ferrum(&["--version"]).stdout).starts_with("ferrum "));
    assert_eq!(ferrum(&["--help"]).status.code(), Some(0));
    assert_eq!(ferrum(&[]).status.code(), Some(0));
    assert_eq!(ferrum(&["bogus"]).status.code(), Some(2));
    assert_eq!(ferrum(&["check"]).status.code(), Some(2));
    assert_eq!(ferrum(&["run"]).status.code(), Some(2));
    assert_eq!(ferrum(&["check", "--deep"]).status.code(), Some(2));
    assert_eq!(ferrum(&["check", "a", "b"]).status.code(), Some(2));
    assert_eq!(
        ferrum(&["check", "/nonexistent/ferrum.yaml"]).status.code(),
        Some(1)
    );
    assert_eq!(
        ferrum(&["run", "/nonexistent/ferrum.yaml"]).status.code(),
        Some(1)
    );
}

#[test]
fn check_covers_v02_fields_and_deep_check_reads_referenced_files() {
    let example = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/examples/api-gateway.yaml"
    );
    // Shallow check needs no secrets: the example references files that do not exist.
    let shallow = ferrum(&["check", example]);
    assert_eq!(shallow.status.code(), Some(0), "{shallow:?}");
    // The deep check is what `run` does before serving, so it fails on the missing files.
    let deep = ferrum(&["check", "--deep", example]);
    assert_eq!(deep.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&deep.stderr).contains("jwks"),
        "{deep:?}"
    );
    // And run refuses the same config before binding anything.
    assert_eq!(ferrum(&["run", example]).status.code(), Some(1));
}

#[test]
fn check_rejects_invalid_v02_fields_with_field_paths() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.yaml");
    let bad = EXAMPLE.replace(
        "    timeoutMs: 30000\n",
        "    timeoutMs: 30000\n    rateLimit:\n      requestsPerSecond: 0\n      burst: 1\n",
    );
    fs::write(&config, bad).unwrap();
    let output = ferrum(&["check", config.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("routes[0].rateLimit.requestsPerSecond")
    );
}
