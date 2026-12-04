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
