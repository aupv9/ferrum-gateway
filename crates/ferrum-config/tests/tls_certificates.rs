//! FR-04: several certificates per HTTPS listener, host derivation, default selection and
//! validation errors with field paths.

use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use ferrum_config::load_with_assets;
use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
};

struct Spec<'a> {
    stem: &'a str,
    cn: &'a str,
    sans: &'a [&'a str],
    /// Seconds relative to now.
    from: i64,
    until: i64,
}

impl<'a> Spec<'a> {
    fn new(stem: &'a str, sans: &'a [&'a str]) -> Self {
        Self {
            stem,
            cn: "ignored.invalid",
            sans,
            from: -3600,
            until: 86_400,
        }
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn key() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn write(dir: &Path, spec: &Spec) {
    let key = key();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", spec.cn).unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::from_unix(now() + spec.from).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::from_unix(now() + spec.until).unwrap())
        .unwrap();
    if !spec.sans.is_empty() {
        let mut san = SubjectAlternativeName::new();
        for name in spec.sans {
            san.dns(name);
        }
        let san = san.build(&builder.x509v3_context(None, None)).unwrap();
        builder.append_extension(san).unwrap();
    }
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    fs::write(
        dir.join(format!("{}.pem", spec.stem)),
        builder.build().to_pem().unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join(format!("{}.key", spec.stem)),
        key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
}

fn config(tls: &str) -> String {
    format!(
        r#"
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: https
    bind: "127.0.0.1:18443"
    protocol: https
    tls:
{tls}
routes:
  - {{id: r, listener: https, host: a.test, pathPrefix: /, upstream: u}}
upstreams:
  - id: u
    endpoints: [{{address: "127.0.0.1:9", weight: 1}}]
"#
    )
}

fn load(
    dir: &Path,
    tls: &str,
) -> Result<(ferrum_model::Config, ferrum_config::TlsAssets), ferrum_config::ConfigError> {
    let path = dir.join("ferrum.yaml");
    fs::write(&path, config(tls)).unwrap();
    load_with_assets(&path)
}

fn error(dir: &Path, tls: &str) -> (String, String) {
    let error = load(dir, tls).unwrap_err();
    (error.field().to_owned(), error.to_string())
}

#[test]
fn hosts_default_to_sans_and_the_first_entry_is_the_default() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), &Spec::new("a", &["A.Test", "alias.test"]));
    write(dir.path(), &Spec::new("b", &["*.b.test"]));
    let (_, assets) = load(
        dir.path(),
        "      strictSni: true\n      certificates:\n        - {certFile: a.pem, keyFile: a.key}\n        - {certFile: b.pem, keyFile: b.key}",
    )
    .unwrap();
    let listener = assets.listener("https").unwrap();
    assert_eq!(listener.default, 0);
    assert!(listener.strict_sni);
    assert_eq!(listener.certificates[0].hosts, ["a.test", "alias.test"]);
    assert_eq!(listener.certificates[1].hosts, ["*.b.test"]);
    assert!(listener.earliest_not_after().unwrap() > now());
}

#[test]
fn legacy_pair_is_the_default_and_coexists_with_certificates() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), &Spec::new("d", &["default.test"]));
    write(dir.path(), &Spec::new("a", &["a.test"]));
    let (_, assets) = load(
        dir.path(),
        "      certFile: d.pem\n      keyFile: d.key\n      certificates:\n        - {certFile: a.pem, keyFile: a.key}",
    )
    .unwrap();
    let listener = assets.listener("https").unwrap();
    assert_eq!(listener.default, 0);
    assert_eq!(listener.certificates.len(), 2);
    assert_eq!(listener.certificates[0].hosts, ["default.test"]);
    assert!(!listener.strict_sni);
}

#[test]
fn explicit_default_marker_selects_the_default() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), &Spec::new("a", &["a.test"]));
    write(dir.path(), &Spec::new("b", &["b.test"]));
    let (_, assets) = load(
        dir.path(),
        "      certificates:\n        - {certFile: a.pem, keyFile: a.key}\n        - {certFile: b.pem, keyFile: b.key, default: true}",
    )
    .unwrap();
    assert_eq!(assets.listener("https").unwrap().default, 1);
}

#[test]
fn default_markers_are_validated() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), &Spec::new("a", &["a.test"]));
    write(dir.path(), &Spec::new("b", &["b.test"]));
    let both = "        - {certFile: a.pem, keyFile: a.key, default: true}\n        - {certFile: b.pem, keyFile: b.key, default: true}";
    assert_eq!(
        error(dir.path(), &format!("      certificates:\n{both}")).0,
        "listeners[0].tls.certificates[1].default"
    );
    assert_eq!(
        error(
            dir.path(),
            "      certFile: a.pem\n      keyFile: a.key\n      certificates:\n        - {certFile: b.pem, keyFile: b.key, default: true}"
        )
        .0,
        "listeners[0].tls.certificates[0].default"
    );
}

#[test]
fn cn_is_used_only_when_there_is_no_san() {
    let dir = tempfile::tempdir().unwrap();
    let mut spec = Spec::new("cn", &[]);
    spec.cn = "Only-CN.test";
    write(dir.path(), &spec);
    let mut spec = Spec::new("san", &["san.test"]);
    spec.cn = "ignored.test";
    write(dir.path(), &spec);
    let (_, assets) = load(
        dir.path(),
        "      certificates:\n        - {certFile: cn.pem, keyFile: cn.key}\n        - {certFile: san.pem, keyFile: san.key}",
    )
    .unwrap();
    let listener = assets.listener("https").unwrap();
    assert_eq!(listener.certificates[0].hosts, ["only-cn.test"]);
    assert_eq!(listener.certificates[1].hosts, ["san.test"]);
}

#[test]
fn explicit_hosts_must_be_covered_by_the_certificate() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        &Spec::new("w", &["*.example.test", "exact.test"]),
    );
    let (_, assets) = load(
        dir.path(),
        "      certificates:\n        - {certFile: w.pem, keyFile: w.key, hosts: [A.Example.Test, '*.example.test', exact.test]}",
    )
    .unwrap();
    assert_eq!(
        assets.listener("https").unwrap().certificates[0].hosts,
        ["a.example.test", "*.example.test", "exact.test"]
    );
    for bad in [
        "other.test",
        "a.b.example.test",
        "example.test",
        "*.exact.test",
        "*.test",
        "bad_name",
        "*",
    ] {
        let tls = format!(
            "      certificates:\n        - {{certFile: w.pem, keyFile: w.key, hosts: ['{bad}']}}"
        );
        assert_eq!(
            error(dir.path(), &tls).0,
            "listeners[0].tls.certificates[0].hosts[0]",
            "{bad}"
        );
    }
    let duplicate = "      certificates:\n        - {certFile: w.pem, keyFile: w.key, hosts: [exact.test, EXACT.test]}";
    assert_eq!(
        error(dir.path(), duplicate).0,
        "listeners[0].tls.certificates[0].hosts[1]"
    );
}

#[test]
fn duplicate_hosts_across_certificates_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), &Spec::new("a", &["shared.test", "a.test"]));
    write(dir.path(), &Spec::new("b", &["SHARED.test"]));
    let (field, message) = error(
        dir.path(),
        "      certificates:\n        - {certFile: a.pem, keyFile: a.key}\n        - {certFile: b.pem, keyFile: b.key}",
    );
    assert_eq!(field, "listeners[0].tls.certificates[1].certFile");
    assert!(message.contains("shared.test"), "{message}");
}

#[test]
fn certificate_without_names_must_be_the_default() {
    let dir = tempfile::tempdir().unwrap();
    let mut nameless = Spec::new("n", &[]);
    nameless.cn = "not a dns name";
    write(dir.path(), &nameless);
    write(dir.path(), &Spec::new("a", &["a.test"]));
    assert_eq!(
        error(
            dir.path(),
            "      certificates:\n        - {certFile: a.pem, keyFile: a.key}\n        - {certFile: n.pem, keyFile: n.key}"
        )
        .0,
        "listeners[0].tls.certificates[1].certFile"
    );
    // As the default it is accepted and serves unmatched names only.
    let (_, assets) = load(
        dir.path(),
        "      certificates:\n        - {certFile: n.pem, keyFile: n.key}\n        - {certFile: a.pem, keyFile: a.key}",
    )
    .unwrap();
    assert!(
        assets.listener("https").unwrap().certificates[0]
            .hosts
            .is_empty()
    );
}

#[test]
fn key_mismatch_and_bad_pem_are_rejected_with_field_paths() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), &Spec::new("a", &["a.test"]));
    write(dir.path(), &Spec::new("b", &["b.test"]));
    assert_eq!(
        error(
            dir.path(),
            "      certificates:\n        - {certFile: a.pem, keyFile: b.key}"
        )
        .0,
        "listeners[0].tls.certificates[0].keyFile"
    );
    fs::write(dir.path().join("b.pem"), "secret fixture text").unwrap();
    let (field, message) = error(
        dir.path(),
        "      certificates:\n        - {certFile: a.pem, keyFile: a.key}\n        - {certFile: b.pem, keyFile: b.key}",
    );
    assert_eq!(field, "listeners[0].tls.certificates[1].certFile");
    assert!(!message.contains("secret fixture"));
    fs::write(dir.path().join("a.key"), "not a key").unwrap();
    assert_eq!(
        error(
            dir.path(),
            "      certificates:\n        - {certFile: a.pem, keyFile: a.key}"
        )
        .0,
        "listeners[0].tls.certificates[0].keyFile"
    );
}

#[test]
fn expired_and_not_yet_valid_certificates_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let mut expired = Spec::new("old", &["old.test"]);
    expired.from = -7200;
    expired.until = -3600;
    write(dir.path(), &expired);
    let mut future = Spec::new("new", &["new.test"]);
    future.from = 3600;
    future.until = 7200;
    write(dir.path(), &future);
    write(dir.path(), &Spec::new("ok", &["ok.test"]));
    for stem in ["old", "new"] {
        let tls = format!(
            "      certificates:\n        - {{certFile: ok.pem, keyFile: ok.key}}\n        - {{certFile: {stem}.pem, keyFile: {stem}.key}}"
        );
        let (field, message) = error(dir.path(), &tls);
        assert_eq!(field, "listeners[0].tls.certificates[1].certFile");
        assert!(message.contains("validity"), "{message}");
    }
}

#[test]
fn certificate_count_is_capped() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), &Spec::new("a", &["a.test"]));
    let entries = vec!["        - {certFile: a.pem, keyFile: a.key}"; 65].join("\n");
    let (field, message) = error(dir.path(), &format!("      certificates:\n{entries}"));
    assert_eq!(field, "listeners[0].tls.certificates");
    assert!(message.contains("64"), "{message}");
}

#[test]
fn oversized_certificate_file_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), &Spec::new("a", &["a.test"]));
    fs::write(dir.path().join("a.pem"), vec![b'-'; (1 << 20) + 1]).unwrap();
    let (field, message) = error(
        dir.path(),
        "      certificates:\n        - {certFile: a.pem, keyFile: a.key}",
    );
    assert_eq!(field, "listeners[0].tls.certificates[0].certFile");
    assert!(message.contains("exceeds"), "{message}");
}

#[test]
fn shape_errors_report_field_paths() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), &Spec::new("a", &["a.test"]));
    assert_eq!(
        error(dir.path(), "      certFile: a.pem").0,
        "listeners[0].tls.keyFile"
    );
    assert_eq!(
        error(dir.path(), "      keyFile: a.key").0,
        "listeners[0].tls.certFile"
    );
    assert_eq!(
        error(dir.path(), "      strictSni: true").0,
        "listeners[0].tls"
    );
    assert_eq!(
        error(
            dir.path(),
            "      certificates:\n        - {certFile: a.pem, keyFile: a.key, bogus: 1}"
        )
        .0,
        "listeners[0].tls.certificates[0].bogus"
    );
}

#[test]
fn relative_paths_resolve_against_the_config_directory() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), &Spec::new("a", &["a.test"]));
    let (config, _) = load(
        dir.path(),
        "      certificates:\n        - {certFile: a.pem, keyFile: a.key}",
    )
    .unwrap();
    let entry = &config.listeners[0].tls.as_ref().unwrap().certificates[0];
    assert_eq!(entry.cert_file, dir.path().join("a.pem"));
    assert_eq!(entry.key_file, dir.path().join("a.key"));
}

/// FR-16: a compiled Kubernetes revision stays loadable when a certificate in it expires; every
/// other entry point still refuses it.
#[test]
fn fr16_only_a_compiled_configuration_takes_an_expired_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let mut spec = Spec::new("old", &["a.test"]);
    (spec.from, spec.until) = (-7200, -3600);
    write(dir.path(), &spec);
    let tls = "      certFile: old.pem\n      keyFile: old.key";
    let (field, message) = error(dir.path(), tls);
    assert_eq!(field, "listeners[0].tls.certFile");
    assert!(message.contains("validity"), "{message}");
    let path = dir.path().join("ferrum.yaml");
    let (config, assets) = ferrum_config::load_with_assets_limited(&path, 1 << 20).unwrap();
    let certificate = &assets.listener("https").unwrap().certificates[0];
    assert!(certificate.not_after < now());
    assert!(ferrum_config::validate(&config).is_err());
    // The exception is only for time.
    write(dir.path(), &Spec::new("other", &["a.test"]));
    fs::copy(dir.path().join("other.key"), dir.path().join("old.key")).unwrap();
    let error = ferrum_config::load_with_assets_limited(&path, 1 << 20).unwrap_err();
    assert!(error.to_string().contains("does not match"), "{error}");
}
