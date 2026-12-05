//! FR-17 delegated mode in the binary: `ferrum check` accepts tenancy configs, `--deep` checks the
//! tenant token files (same rules as the admin token, and all tokens must differ), and delegated
//! mode refuses to start without `admin.persistenceDir`.

use std::{fs, path::Path, process::Command};

fn token(dir: &Path, name: &str, content: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, content).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    path.display().to_string()
}

fn config(dir: &Path, tenant_token: &str, persistence: bool) -> std::path::PathBuf {
    let admin = token(
        dir,
        "admin.token",
        "platform-token-0123456789abcdef0123456789abcdef",
    );
    let persistence = if persistence {
        format!("  persistenceDir: {}\n", dir.join("state").display())
    } else {
        String::new()
    };
    let yaml = format!(
        r#"apiVersion: ferrum.io/v1alpha1
listeners:
  - {{name: web, bind: '127.0.0.1:18490', protocol: http}}
admin:
  bind: '127.0.0.1:19911'
  authTokenFile: {admin}
{persistence}tenancy:
  tenants:
    - id: acme
      hosts: ['acme.example.com']
      listeners: [web]
      tokenFile: {tenant_token}
      destinations: {{allowNetworks: ['10.20.0.0/16']}}
upstreams:
  - {{id: shared, endpoints: [{{address: '10.0.9.1:8080', weight: 1}}]}}
routes:
  - {{id: health, listener: web, host: platform.example.com, pathPrefix: /h, upstream: shared}}
"#
    );
    let path = dir.join("config.yaml");
    fs::write(&path, yaml).unwrap();
    path
}

fn ferrum(args: &[&std::ffi::OsStr]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ferrum"))
        .args(args)
        .output()
        .unwrap()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn fr17_check_accepts_tenancy_and_deep_checks_tenant_tokens() {
    let dir = tempfile::tempdir().unwrap();
    let good = token(
        dir.path(),
        "acme.token",
        "acme-token-0123456789abcdef0123456789abcdef-x",
    );
    let cfg = config(dir.path(), &good, true);
    let ok = ferrum(&["check".as_ref(), cfg.as_os_str()]);
    assert!(ok.status.success(), "{}", stderr(&ok));
    let deep = ferrum(&["check".as_ref(), "--deep".as_ref(), cfg.as_os_str()]);
    assert!(deep.status.success(), "{}", stderr(&deep));

    // Same token as the platform: refused by --deep, naming the field (never the token).
    let same = token(
        dir.path(),
        "same.token",
        "platform-token-0123456789abcdef0123456789abcdef",
    );
    let cfg = config(dir.path(), &same, true);
    let deep = ferrum(&["check".as_ref(), "--deep".as_ref(), cfg.as_os_str()]);
    assert_eq!(deep.status.code(), Some(1));
    assert!(
        stderr(&deep).contains("tenancy.tenants[0].tokenFile"),
        "{}",
        stderr(&deep)
    );
    assert!(!stderr(&deep).contains("platform-token-0123"));

    // Short token and a token file readable by others are refused as well.
    let short = token(dir.path(), "short.token", "too-short");
    let cfg = config(dir.path(), &short, true);
    let deep = ferrum(&["check".as_ref(), "--deep".as_ref(), cfg.as_os_str()]);
    assert_eq!(deep.status.code(), Some(1), "{}", stderr(&deep));
    let loose = dir.path().join("loose.token");
    fs::write(&loose, "loose-token-0123456789abcdef0123456789abcdef").unwrap();
    let cfg = config(dir.path(), &loose.display().to_string(), true);
    let deep = ferrum(&["check".as_ref(), "--deep".as_ref(), cfg.as_os_str()]);
    assert_eq!(deep.status.code(), Some(1), "{}", stderr(&deep));
}

#[test]
fn fr17_delegated_mode_requires_persistence_dir() {
    let dir = tempfile::tempdir().unwrap();
    let good = token(
        dir.path(),
        "acme.token",
        "acme-token-0123456789abcdef0123456789abcdef-x",
    );
    let cfg = config(dir.path(), &good, false);
    for args in [["check"], ["run"]] {
        let out = ferrum(&[args[0].as_ref(), cfg.as_os_str()]);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {}", stderr(&out));
        assert!(stderr(&out).contains("persistenceDir"), "{}", stderr(&out));
    }
}
