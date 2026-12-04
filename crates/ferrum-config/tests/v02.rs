//! v0.2 config contract: FR-12 (JWT), FR-13 (rate limit), FR-14 (admin), FR-15 (websocket),
//! TDD sections 7, 9, 10, 13.

use std::fs;

use ferrum_config::{parse, validate_assets};

const EXAMPLE: &str = include_str!("../../../config/examples/api-gateway.yaml");

fn field_for(old: &str, new: &str) -> String {
    assert!(EXAMPLE.contains(old), "fixture drift: {old}");
    parse(EXAMPLE.replace(old, new).as_bytes())
        .expect_err(new)
        .field()
        .to_owned()
}

#[test]
fn api_gateway_example_is_valid() {
    let config = parse(EXAMPLE.as_bytes()).unwrap();
    let jwt = config.routes[0]
        .auth
        .as_ref()
        .unwrap()
        .jwt
        .as_ref()
        .unwrap();
    assert_eq!(jwt.algorithms.len(), 3);
    assert!(config.routes[1].websocket);
    assert!(config.admin.is_some());
    assert!(!config.telemetry.unwrap().otel.unwrap().enabled);
}

#[test]
fn v01_configs_stay_valid_with_defaults() {
    let config = parse(include_bytes!(
        "../../../config/examples/standalone-http.yaml"
    ))
    .unwrap();
    assert!(config.admin.is_none() && config.telemetry.is_none());
    assert!(config.routes[0].auth.is_none() && !config.routes[0].websocket);
}

// FR-12
#[test]
fn jwt_rejects_bad_settings() {
    for (old, new, field) in [
        (
            "algorithms: [RS256, ES256, EdDSA]",
            "algorithms: [none]",
            "routes[0].auth.jwt.algorithms[0]",
        ),
        (
            "algorithms: [RS256, ES256, EdDSA]",
            "algorithms: []",
            "routes[0].auth.jwt.algorithms",
        ),
        (
            "algorithms: [RS256, ES256, EdDSA]",
            "algorithms: [RS256, RS256]",
            "routes[0].auth.jwt.algorithms[1]",
        ),
        (
            "algorithms: [RS256, ES256, EdDSA]",
            "algorithms: [HS256]",
            "routes[0].auth.jwt.hmacSecretFile",
        ),
        (
            "algorithms: [RS256, ES256, EdDSA]",
            "algorithms: [RS256, HS256]\n        hmacSecretFile: s",
            "routes[0].auth.jwt.algorithms",
        ),
        (
            "audiences: ['orders-api']",
            "audiences: []",
            "routes[0].auth.jwt.audiences",
        ),
        (
            "issuers: ['https://issuer.example.com/']",
            "issuers: ['']",
            "routes[0].auth.jwt.issuers[0]",
        ),
        (
            "url: https://issuer.example.com/.well-known/jwks.json",
            "url: http://issuer.example.com/jwks.json",
            "routes[0].auth.jwt.jwks.url",
        ),
        (
            "url: https://issuer.example.com/.well-known/jwks.json",
            "url: https://user:pw@issuer.example.com/jwks",
            "routes[0].auth.jwt.jwks.url",
        ),
        (
            "url: https://issuer.example.com/.well-known/jwks.json",
            "url: https://issuer.example.com/jwks?x=1",
            "routes[0].auth.jwt.jwks.url",
        ),
        (
            "refreshIntervalSecs: 300",
            "refreshIntervalSecs: 1",
            "routes[0].auth.jwt.jwks.refreshIntervalSecs",
        ),
        (
            "maxKeys: 32",
            "maxKeys: 0",
            "routes[0].auth.jwt.jwks.maxKeys",
        ),
        (
            "clockSkewSecs: 60",
            "clockSkewSecs: 3600",
            "routes[0].auth.jwt.clockSkewSecs",
        ),
        (
            "header: authorization",
            "header: host",
            "routes[0].auth.jwt.tokenSource.header",
        ),
        (
            "header: authorization",
            "header: 'bad name'",
            "routes[0].auth.jwt.tokenSource.header",
        ),
        ("clockSkewSecs: 60", "typo: 1", "routes[0].auth.jwt.typo"),
    ] {
        assert_eq!(field_for(old, new), field, "{new}");
    }
}

#[test]
fn jwt_hmac_requires_secret_file_and_no_jwks() {
    let yaml = EXAMPLE
        .replace("algorithms: [RS256, ES256, EdDSA]", "algorithms: [HS256]\n        hmacSecretFile: hs.key")
        .replace("        jwks:\n          file: jwks.json\n          url: https://issuer.example.com/.well-known/jwks.json\n          refreshIntervalSecs: 300\n          fetchTimeoutMs: 2000\n          maxKeys: 32\n          maxBytes: 262144\n", "");
    parse(yaml.as_bytes()).unwrap();
    let error = parse(yaml.replace("hmacSecretFile: hs.key", "").as_bytes()).unwrap_err();
    assert_eq!(error.field(), "routes[0].auth.jwt.hmacSecretFile");
}

#[test]
fn jwks_requires_a_source() {
    let yaml = EXAMPLE.replace("          file: jwks.json\n", "").replace(
        "          url: https://issuer.example.com/.well-known/jwks.json\n",
        "",
    );
    assert_eq!(
        parse(yaml.as_bytes()).unwrap_err().field(),
        "routes[0].auth.jwt.jwks"
    );
}

// FR-13
#[test]
fn rate_limit_rejects_bad_settings() {
    for (old, new, field) in [
        (
            "requestsPerSecond: 100",
            "requestsPerSecond: 0",
            "routes[0].rateLimit.requestsPerSecond",
        ),
        ("burst: 200", "burst: 0", "routes[0].rateLimit.burst"),
        ("key: clientIp", "key: bogus", "routes[0].rateLimit.key"),
        ("key: clientIp", "key: header", "routes[0].rateLimit.header"),
        (
            "key: clientIp",
            "key: route\n      header: x-a",
            "routes[0].rateLimit.header",
        ),
        (
            "maxKeys: 10000",
            "maxKeys: 0",
            "routes[0].rateLimit.maxKeys",
        ),
        (
            "header: x-api-key",
            "header: content-length",
            "routes[1].rateLimit.header",
        ),
    ] {
        assert_eq!(field_for(old, new), field, "{new}");
    }
}

// TDD section 7
#[test]
fn upstream_resilience_rejects_bad_settings() {
    for (old, new, field) in [
        (
            "failureThreshold: 5",
            "failureThreshold: 0",
            "upstreams[0].circuitBreaker.failureThreshold",
        ),
        (
            "openDurationMs: 30000",
            "openDurationMs: 1",
            "upstreams[0].circuitBreaker.openDurationMs",
        ),
        (
            "halfOpenMaxProbes: 2",
            "halfOpenMaxProbes: 0",
            "upstreams[0].circuitBreaker.halfOpenMaxProbes",
        ),
        (
            "loadBalancing: leastActiveRequests",
            "loadBalancing: random",
            "upstreams[0].loadBalancing",
        ),
        (
            "maxExtraAttempts: 1",
            "maxExtraAttempts: 2",
            "routes[0].retry.maxExtraAttempts",
        ),
        (
            "budgetPercent: 20",
            "budgetPercent: 0",
            "routes[0].retry.budgetPercent",
        ),
    ] {
        assert_eq!(field_for(old, new), field, "{new}");
    }
}

#[test]
fn load_balancing_defaults_to_weighted_round_robin() {
    let config = parse(
        EXAMPLE
            .replace("    loadBalancing: leastActiveRequests\n", "")
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(
        config.upstreams[0].load_balancing,
        ferrum_model::LoadBalancing::WeightedRoundRobin
    );
}

#[test]
fn header_transforms_reject_unsafe_rules() {
    for (old, new, field) in [
        (
            "name: x-gateway",
            "name: host",
            "routes[0].headers.request.set[0].name",
        ),
        (
            "name: x-gateway",
            "name: Content-Length",
            "routes[0].headers.request.set[0].name",
        ),
        (
            "name: x-gateway",
            "name: Transfer-Encoding",
            "routes[0].headers.request.set[0].name",
        ),
        (
            "name: x-gateway",
            "name: connection",
            "routes[0].headers.request.set[0].name",
        ),
        (
            "name: x-gateway",
            "name: 'bad name'",
            "routes[0].headers.request.set[0].name",
        ),
        (
            "value: ferrum\n        add",
            "value: \"a\\r\\nInjected: 1\"\n        add",
            "routes[0].headers.request.set[0].value",
        ),
        (
            "remove: [x-internal-debug]",
            "remove: [upgrade]",
            "routes[0].headers.request.remove[0]",
        ),
        (
            "remove: [x-internal-debug]",
            "remove: [x-gateway]",
            "routes[0].headers.request.remove[0]",
        ),
        (
            "remove: [server]",
            "remove: [server, Server]",
            "routes[0].headers.response.remove[1]",
        ),
        (
            "name: strict-transport-security",
            "name: trailer",
            "routes[0].headers.response.set[0].name",
        ),
    ] {
        assert_eq!(field_for(old, new), field, "{new}");
    }
}

#[test]
fn header_rule_lists_are_capped() {
    let many = (0..33)
        .map(|i| format!("x-h{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    let field = field_for("remove: [x-internal-debug]", &format!("remove: [{many}]"));
    assert_eq!(field, "routes[0].headers.request.remove");
    let long = "v".repeat(4097);
    let field = field_for(
        "value: ferrum\n        add",
        &format!("value: {long}\n        add"),
    );
    assert_eq!(field, "routes[0].headers.request.set[0].value");
}

// FR-14
#[test]
fn admin_rejects_unsafe_settings() {
    for (old, new, field) in [
        (
            "bind: '127.0.0.1:9901'",
            "bind: '0.0.0.0:9901'",
            "admin.bind",
        ),
        (
            "bind: '127.0.0.1:9901'",
            "bind: '127.0.0.1:0'",
            "admin.bind",
        ),
        (
            "bind: '127.0.0.1:9901'",
            "bind: '127.0.0.1:9901'\n  unixSocket: /run/ferrum.sock",
            "admin.unixSocket",
        ),
        (
            "bind: '127.0.0.1:9901'",
            "unixSocket: relative.sock",
            "admin.unixSocket",
        ),
        (
            "bind: '127.0.0.1:9901'",
            "bind: '127.0.0.1:8080'",
            "admin.bind",
        ),
        ("historySize: 20", "historySize: 0", "admin.historySize"),
        ("historySize: 20", "historySize: 1001", "admin.historySize"),
        (
            "maxBodyBytes: 1048576\ntelemetry",
            "maxBodyBytes: 0\ntelemetry",
            "admin.maxBodyBytes",
        ),
        (
            "  authTokenFile: /etc/ferrum/admin.token\n",
            "",
            "admin.authTokenFile",
        ),
        ("historySize: 20", "password: hunter2", "admin.password"),
    ] {
        assert_eq!(field_for(old, new), field, "{new}");
    }
}

#[test]
fn admin_accepts_unix_socket_and_mtls_only_with_bind() {
    let socket = EXAMPLE.replace(
        "bind: '127.0.0.1:9901'",
        "unixSocket: /run/ferrum/admin.sock",
    );
    parse(socket.as_bytes()).unwrap();
    let mtls = "\n  mtls:\n    certFile: a.pem\n    keyFile: a.key\n    clientCaFile: ca.pem";
    let remote = EXAMPLE.replace(
        "bind: '127.0.0.1:9901'",
        &format!("bind: '10.0.0.5:9901'{mtls}"),
    );
    parse(remote.as_bytes()).unwrap();
    let both = socket.replace("  historySize", &format!("{}\n  historySize", &mtls[1..]));
    assert_eq!(parse(both.as_bytes()).unwrap_err().field(), "admin.mtls");
}

#[test]
fn admin_is_disabled_when_absent() {
    let cut = EXAMPLE.split("admin:\n").next().unwrap();
    let config = parse(cut.as_bytes()).unwrap();
    assert!(config.admin.is_none());
}

// TDD section 13
#[test]
fn otel_rejects_bad_settings() {
    for (old, new, field) in [
        (
            "endpoint: http://127.0.0.1:4318/v1/traces",
            "endpoint: ftp://c/v1",
            "telemetry.otel.endpoint",
        ),
        (
            "endpoint: http://127.0.0.1:4318/v1/traces",
            "endpoint: http://u:p@c/v1",
            "telemetry.otel.endpoint",
        ),
        (
            "endpoint: http://127.0.0.1:4318/v1/traces",
            "endpoint: http://c:99999/v1",
            "telemetry.otel.endpoint",
        ),
        (
            "samplingRatio: 0.05",
            "samplingRatio: 1.5",
            "telemetry.otel.samplingRatio",
        ),
        (
            "samplingRatio: 0.05",
            "samplingRatio: -0.1",
            "telemetry.otel.samplingRatio",
        ),
        (
            "queueSize: 2048",
            "queueSize: 0",
            "telemetry.otel.queueSize",
        ),
        (
            "queueSize: 2048",
            "queueSize: 1000000",
            "telemetry.otel.queueSize",
        ),
        (
            "timeoutMs: 3000\n",
            "timeoutMs: 0\n",
            "telemetry.otel.timeoutMs",
        ),
    ] {
        assert_eq!(field_for(old, new), field, "{new}");
    }
}

#[test]
fn otel_is_disabled_by_default() {
    let yaml = EXAMPLE.replace("    enabled: false\n", "");
    assert!(
        !parse(yaml.as_bytes())
            .unwrap()
            .telemetry
            .unwrap()
            .otel
            .unwrap()
            .enabled
    );
}

#[test]
fn assets_are_checked_without_echoing_contents() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("ferrum.yaml");
    let yaml = EXAMPLE
        .replace("/etc/ferrum/admin.token", "admin.token")
        .replace("/var/lib/ferrum", "state");
    fs::write(&config_path, yaml).unwrap();
    fs::write(
        dir.path().join("jwks.json"),
        r#"{"keys":[{"kty":"oct","k":"secret"}]}"#,
    )
    .unwrap();
    fs::write(dir.path().join("admin.token"), "short").unwrap();
    let config = ferrum_config::load(&config_path).unwrap();
    assert_eq!(
        config.admin.as_ref().unwrap().auth_token_file,
        dir.path().join("admin.token")
    );

    let error = validate_assets(&config).unwrap_err();
    assert_eq!(error.field(), "admin.authTokenFile");
    assert!(!error.to_string().contains("short"));

    fs::write(dir.path().join("admin.token"), "t".repeat(40)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.path().join("admin.token");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            validate_assets(&config).unwrap_err().field(),
            "admin.authTokenFile"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    validate_assets(&config).unwrap();

    fs::write(dir.path().join("jwks.json"), r#"{"keys":[]}"#).unwrap();
    assert_eq!(
        validate_assets(&config).unwrap_err().field(),
        "routes[0].auth.jwt.jwks.file"
    );
}
