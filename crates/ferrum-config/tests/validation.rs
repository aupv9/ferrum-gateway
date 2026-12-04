use std::fs;

use ferrum_config::{MAX_CONFIG_BYTES, MAX_ROUTES, load, parse, validate};
use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    pkey::PKey,
    rsa::Rsa,
    x509::{X509, X509NameBuilder},
};

const EXAMPLE: &str = include_str!("../../../config/examples/standalone-http.yaml");

#[test]
fn reference_yaml_is_valid() {
    let config = parse(EXAMPLE.as_bytes()).unwrap();
    assert_eq!(config.routes[0].path_prefix.as_deref(), Some("/orders"));
    assert_eq!(config.upstreams[0].endpoints[1].weight, 3);
    assert_eq!(config.limits.max_in_flight, 10_000);
}

#[test]
fn shape_errors_name_the_field() {
    for (old, new, field) in [
        ("ferrum.io/v1alpha1", "ferrum.io/v2", "apiVersion"),
        ("protocol: http", "protocol: smtp", "listeners[0].protocol"),
        ("protocol: http", "typo: http", "listeners[0].typo"),
        (
            "weight: 1",
            "weight: nope",
            "upstreams[0].endpoints[0].weight",
        ),
        (
            "weight: 1",
            "weight: 1\n        weight: 2",
            "upstreams[0].endpoints[0].weight",
        ),
        ("0.0.0.0:8080", "0.0.0.0:65536", "listeners[0].bind"),
    ] {
        let error = parse(EXAMPLE.replace(old, new).as_bytes()).unwrap_err();
        assert_eq!(error.field(), field, "{error}");
    }
}

#[test]
fn semantic_errors_name_the_field() {
    for (old, new, field) in [
        ("0.0.0.0:8080", "0.0.0.0:0", "listeners[0].bind"),
        (
            "listener: public",
            "listener: unknown",
            "routes[0].listener",
        ),
        (
            "upstream: order-service",
            "upstream: missing",
            "routes[0].upstream",
        ),
        ("weight: 1", "weight: 0", "upstreams[0].endpoints[0].weight"),
        (
            "pathPrefix: /orders",
            "pathPrefix: /orders?query=1",
            "routes[0].pathPrefix",
        ),
        (
            "pathPrefix: /orders",
            "path: /orders\n    pathPrefix: /orders",
            "routes[0].path",
        ),
        (
            "127.0.0.1:9002",
            "127.0.0.1:9001",
            "upstreams[0].endpoints[1].address",
        ),
        ("protocol: http", "protocol: https", "listeners[0].tls"),
        ("tls: false", "tls: true", "upstreams[0].tlsName"),
        ("maxInFlight: 10000", "maxInFlight: 0", "limits.maxInFlight"),
    ] {
        let error = parse(EXAMPLE.replace(old, new).as_bytes()).unwrap_err();
        assert_eq!(error.field(), field, "{error}");
    }
}

#[test]
fn duplicate_routes_and_precedence_conflicts_are_distinct() {
    let mut config = parse(EXAMPLE.as_bytes()).unwrap();
    config.routes.push(config.routes[0].clone());
    assert_eq!(validate(&config).unwrap_err().field(), "routes[1].id");

    config.routes[1].id = "duplicate-match".into();
    config.routes[1].host = "API.EXAMPLE.COM.".into();
    assert_eq!(
        validate(&config).unwrap_err().field(),
        "routes[1].pathPrefix"
    );

    config.routes[1].path = config.routes[1].path_prefix.take();
    assert!(validate(&config).is_ok());
}

#[test]
fn caps_config_bytes_and_route_count() {
    assert_eq!(
        parse(&vec![b' '; MAX_CONFIG_BYTES + 1])
            .unwrap_err()
            .field(),
        "$"
    );
    let mut config = parse(EXAMPLE.as_bytes()).unwrap();
    config
        .routes
        .resize(MAX_ROUTES + 1, config.routes[0].clone());
    assert_eq!(validate(&config).unwrap_err().field(), "routes");
}

#[test]
fn invalid_relative_certificate_is_reported_without_echoing_file_contents() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("ferrum.yaml");
    fs::write(
        &config_path,
        EXAMPLE.replace(
            "protocol: http",
            "protocol: https\n    tls:\n      certFile: bad.pem\n      keyFile: missing.key",
        ),
    )
    .unwrap();
    fs::write(directory.path().join("bad.pem"), "private fixture text").unwrap();
    let error = load(&config_path).unwrap_err();
    assert_eq!(error.field(), "listeners[0].tls.certFile");
    assert!(!error.to_string().contains("private fixture text"));
}

#[test]
fn https_assets_resolve_from_config_directory_and_must_match() {
    let directory = tempfile::tempdir().unwrap();
    let config_path = directory.path().join("ferrum.yaml");
    let cert_path = directory.path().join("cert.pem");
    let key_path = directory.path().join("key.pem");

    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "api.example.com").unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();

    fs::write(&cert_path, cert.build().to_pem().unwrap()).unwrap();
    fs::write(&key_path, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    fs::write(
        &config_path,
        EXAMPLE.replace(
            "protocol: http",
            "protocol: https\n    tls:\n      certFile: cert.pem\n      keyFile: key.pem",
        ),
    )
    .unwrap();
    let config = load(&config_path).unwrap();
    let tls = config.listeners[0].tls.as_ref().unwrap();
    assert_eq!(tls.cert_file.as_deref(), Some(cert_path.as_path()));
    assert_eq!(tls.key_file.as_deref(), Some(key_path.as_path()));

    let other_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    fs::write(&key_path, other_key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    assert_eq!(
        load(&config_path).unwrap_err().field(),
        "listeners[0].tls.keyFile"
    );
}
