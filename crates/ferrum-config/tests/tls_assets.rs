//! Security-review blocker 5: applied TLS state comes from the single bounded read made during
//! validation, never from reopening the files afterwards.

use std::{fs, path::Path};

use ferrum_config::load_with_assets;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::PKey,
    rsa::Rsa,
    x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
};

fn write_identity(dir: &Path) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "localhost").unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    let san = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&builder.x509v3_context(None, None))
        .unwrap();
    builder.append_extension(san).unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = builder.build();
    fs::write(dir.join("cert.pem"), cert.to_pem().unwrap()).unwrap();
    fs::write(dir.join("key.pem"), key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    fs::write(dir.join("ca.pem"), cert.to_pem().unwrap()).unwrap();
}

const CONFIG: &str = r#"
apiVersion: ferrum.io/v1alpha1
listeners:
  - {name: https, bind: "127.0.0.1:18443", protocol: https, tls: {certFile: cert.pem, keyFile: key.pem}}
routes:
  - {id: r, listener: https, host: localhost, pathPrefix: /, upstream: u}
upstreams:
  - id: u
    endpoints: [{address: "127.0.0.1:9", weight: 1}]
    tls: true
    tlsName: localhost
    caFile: ca.pem
"#;

#[test]
fn applied_tls_state_survives_file_replacement_after_validation() {
    // Blocker 5: assets are parsed from one bounded read; later changes to the files cannot alter them.
    let dir = tempfile::tempdir().unwrap();
    write_identity(dir.path());
    let config_path = dir.path().join("ferrum.yaml");
    fs::write(&config_path, CONFIG).unwrap();
    let (_, assets) = load_with_assets(&config_path).unwrap();
    let before = assets.listener("https").unwrap().certificates[0].chain[0]
        .to_der()
        .unwrap();

    fs::write(dir.path().join("cert.pem"), b"garbage").unwrap();
    fs::write(dir.path().join("key.pem"), vec![b'x'; 3 << 20]).unwrap();
    fs::write(dir.path().join("ca.pem"), vec![b'x'; 3 << 20]).unwrap();

    let after = assets.listener("https").unwrap().certificates[0].chain[0]
        .to_der()
        .unwrap();
    assert_eq!(before, after);
    assert_eq!(assets.upstream_ca("u").unwrap().len(), 1);
    assert!(assets.listener("missing").is_none());
}

#[test]
fn oversized_pem_assets_are_rejected_before_parsing() {
    // Blocker 5: unbounded reads are impossible; each PEM is capped at 1 MiB.
    let dir = tempfile::tempdir().unwrap();
    write_identity(dir.path());
    let config_path = dir.path().join("ferrum.yaml");
    fs::write(&config_path, CONFIG).unwrap();
    fs::write(dir.path().join("ca.pem"), vec![b'-'; (1 << 20) + 1]).unwrap();
    let error = load_with_assets(&config_path).unwrap_err();
    assert!(error.to_string().contains("exceeds"), "{error}");
    assert_eq!(error.field(), "upstreams[0].caFile");
}
