//! FR-16 validation of the v0.3 route fields.

use ferrum_config::{parse, validate};

fn config(route_extra: &str, upstream_extra: &str) -> String {
    format!(
        r#"apiVersion: ferrum.io/v1alpha1
listeners:
  - {{name: public, bind: '0.0.0.0:8080', protocol: http}}
routes:
  - {{id: r, listener: public, host: '*', pathPrefix: /a, {route_extra}}}
upstreams:
  - {{id: u, endpoints: [{{address: '127.0.0.1:9001', weight: 1}}]}}
  - {{id: d, endpoints: [], dynamic: true{upstream_extra}}}
"#
    )
}

fn yaml_field(yaml: &str) -> Option<String> {
    match parse(yaml.as_bytes()) {
        Ok(config) => validate(&config).err().map(|e| e.field().to_owned()),
        Err(error) => Some(error.field().to_owned()),
    }
}

fn field(route_extra: &str) -> Option<String> {
    let config = parse(config(route_extra, "").as_bytes());
    match config {
        Ok(config) => validate(&config).err().map(|e| e.field().to_owned()),
        Err(error) => Some(error.field().to_owned()),
    }
}

#[test]
fn fr16_valid_v03_routes() {
    for extra in [
        "upstream: u",
        "upstream: d, method: GET, headerMatches: [{name: X-A, value: '1'}], queryMatches: [{name: q, value: v}], order: 3, label: ns/r/0",
        "backends: [{upstream: u, weight: 3}, {upstream: d}, {weight: 1}]",
        "redirect: {scheme: https, hostname: example.com, port: 8443, statusCode: 301, path: {type: replaceFullPath, value: /x}}",
        "upstream: u, rewrite: {hostname: backend.local, path: {type: replacePrefixMatch, value: /x}}",
    ] {
        assert_eq!(field(extra), None, "{extra}");
    }
}

#[test]
fn fr16_invalid_v03_routes_name_the_field() {
    for (extra, expected) in [
        ("", "routes[0].upstream"),
        (
            "upstream: u, redirect: {scheme: https}",
            "routes[0].upstream",
        ),
        (
            "upstream: u, backends: [{upstream: u}]",
            "routes[0].upstream",
        ),
        (
            "backends: [{upstream: u}], redirect: {scheme: https}",
            "routes[0].upstream",
        ),
        ("upstream: nope", "routes[0].upstream"),
        (
            "backends: [{upstream: nope}]",
            "routes[0].backends[0].upstream",
        ),
        ("backends: [{upstream: u, weight: 0}]", "routes[0].backends"),
        (
            "backends: [{upstream: u, weight: 1000001}]",
            "routes[0].backends[0].weight",
        ),
        ("upstream: u, method: get", "routes[0].method"),
        ("upstream: u, method: BREW", "routes[0].method"),
        (
            "upstream: u, headerMatches: [{name: 'a b', value: x}]",
            "routes[0].headerMatches[0].name",
        ),
        (
            "upstream: u, headerMatches: [{name: A, value: x}, {name: a, value: y}]",
            "routes[0].headerMatches[1].name",
        ),
        (
            "upstream: u, queryMatches: [{name: q, value: x}, {name: q, value: y}]",
            "routes[0].queryMatches[1].name",
        ),
        (
            "upstream: u, queryMatches: [{name: '', value: x}]",
            "routes[0].queryMatches[0].name",
        ),
        (
            "redirect: {statusCode: 200}",
            "routes[0].redirect.statusCode",
        ),
        ("redirect: {port: 0}", "routes[0].redirect.port"),
        (
            "redirect: {hostname: 'bad host'}",
            "routes[0].redirect.hostname",
        ),
        (
            "redirect: {path: {type: replaceFullPath, value: nope}}",
            "routes[0].redirect.path.value",
        ),
        (
            "redirect: {scheme: https}, rewrite: {hostname: h.test}",
            "routes[0].rewrite",
        ),
        ("upstream: u, rewrite: {}", "routes[0].rewrite"),
        ("upstream: u, label: ''", "routes[0].label"),
    ] {
        assert_eq!(field(extra).as_deref(), Some(expected), "{extra}");
    }
}

#[test]
fn fr16_replace_prefix_match_requires_path_prefix() {
    let yaml = config(
        "upstream: u, rewrite: {path: {type: replacePrefixMatch, value: /x}}",
        "",
    )
    .replace("pathPrefix: /a", "path: /a");
    assert_eq!(
        yaml_field(&yaml).as_deref(),
        Some("routes[0].rewrite.path.type")
    );
}

#[test]
fn fr16_empty_endpoints_need_dynamic() {
    let yaml = config("upstream: u", "").replace(", dynamic: true", "");
    assert_eq!(yaml_field(&yaml).as_deref(), Some("upstreams[1].endpoints"));
}

#[test]
fn fr16_match_count_caps() {
    let many = (0..17)
        .map(|i| format!("{{name: h{i}, value: x}}"))
        .collect::<Vec<_>>()
        .join(", ");
    assert_eq!(
        field(&format!("upstream: u, headerMatches: [{many}]")).as_deref(),
        Some("routes[0].headerMatches")
    );
}

#[test]
fn fr16_identical_matchers_conflict_but_different_ones_coexist() {
    let base = config("upstream: u, method: GET", "");
    let two = base.replace(
        "upstreams:",
        "  - {id: r2, listener: public, host: '*', pathPrefix: /a, upstream: u, method: GET}\nupstreams:",
    );
    assert_eq!(yaml_field(&two).as_deref(), Some("routes[1].pathPrefix"));
    let ok = base.replace(
        "upstreams:",
        "  - {id: r2, listener: public, host: '*', pathPrefix: /a, upstream: u, method: POST}\nupstreams:",
    );
    assert_eq!(yaml_field(&ok), None);
}

// ---------------------------------------------------------------------------------------------
// Foundation fields for mirrors, CORS, retry codes and backend timeouts (FR-16 extended)
// ---------------------------------------------------------------------------------------------

#[test]
fn fr16_ext_valid_mirror_cors_retry_timeout_routes() {
    for extra in [
        "upstream: u, mirrors: [{upstream: u}]",
        "upstream: u, mirrors: [{upstream: u, percent: 0}, {upstream: d, fraction: {numerator: 1, denominator: 3}}]",
        "upstream: u, mirrors: [{upstream: u, fraction: {numerator: 5}}]",
        "backends: [{upstream: u}], mirrors: [{upstream: u, percent: 100}]",
        "upstream: u, cors: {allowOrigins: ['https://*.example.com', 'http://localhost:3000'], allowMethods: [GET, POST], allowHeaders: [X-A], exposeHeaders: ['*'], maxAge: 600, allowCredentials: true}",
        "upstream: u, cors: {allowOrigins: ['*'], allowMethods: ['*']}",
        "upstream: u, timeoutMs: 5000, backendTimeoutMs: 5000",
        "upstream: u, backendTimeoutMs: 100",
        "upstream: u, retry: {maxExtraAttempts: 3, codes: [502, 503, 504], backoffMs: 25}",
        "upstream: u, retry: {maxExtraAttempts: 1, backoffMs: 5000}",
    ] {
        assert_eq!(field(extra), None, "{extra}");
    }
}

// F-046: `timeoutMs: 0` removes the end-to-end deadline (it was refused, and Gateway API's `0s`
// fell back to the 30 s default); a backend timeout under it has no total to exceed.
#[test]
fn f046_zero_route_timeout_is_valid() {
    for extra in [
        "upstream: u, timeoutMs: 0",
        "upstream: u, timeoutMs: 0, backendTimeoutMs: 60000",
    ] {
        assert_eq!(field(extra), None, "{extra}");
    }
}

#[test]
fn fr16_ext_invalid_mirror_cors_retry_timeout_routes_name_the_field() {
    for (extra, expected) in [
        (
            "upstream: u, mirrors: [{upstream: nope}]",
            "routes[0].mirrors[0].upstream",
        ),
        (
            "upstream: u, mirrors: [{upstream: u, percent: 101}]",
            "routes[0].mirrors[0].percent",
        ),
        (
            "upstream: u, mirrors: [{upstream: u, percent: 5, fraction: {numerator: 1}}]",
            "routes[0].mirrors[0]",
        ),
        (
            "upstream: u, mirrors: [{upstream: u, fraction: {numerator: 4, denominator: 3}}]",
            "routes[0].mirrors[0].fraction.numerator",
        ),
        (
            "upstream: u, mirrors: [{upstream: u, fraction: {numerator: 0, denominator: 0}}]",
            "routes[0].mirrors[0].fraction.denominator",
        ),
        (
            "redirect: {scheme: https}, mirrors: [{upstream: u}]",
            "routes[0].mirrors",
        ),
        ("upstream: u, cors: {}", "routes[0].cors.allowOrigins"),
        (
            "upstream: u, cors: {allowOrigins: ['example.com']}",
            "routes[0].cors.allowOrigins[0]",
        ),
        (
            "upstream: u, cors: {allowOrigins: ['*'], allowMethods: [get]}",
            "routes[0].cors.allowMethods[0]",
        ),
        (
            "upstream: u, cors: {allowOrigins: ['*'], allowMethods: ['*', GET]}",
            "routes[0].cors.allowMethods",
        ),
        (
            "upstream: u, cors: {allowOrigins: ['*'], allowHeaders: ['bad header']}",
            "routes[0].cors.allowHeaders[0]",
        ),
        (
            "upstream: u, cors: {allowOrigins: ['*'], exposeHeaders: ['*', X-A]}",
            "routes[0].cors.exposeHeaders",
        ),
        (
            "upstream: u, cors: {allowOrigins: ['*'], maxAge: 0}",
            "routes[0].cors.maxAge",
        ),
        (
            "upstream: u, backendTimeoutMs: 0",
            "routes[0].backendTimeoutMs",
        ),
        (
            "upstream: u, timeoutMs: 1000, backendTimeoutMs: 1001",
            "routes[0].backendTimeoutMs",
        ),
        (
            "upstream: u, retry: {maxExtraAttempts: 2}",
            "routes[0].retry.maxExtraAttempts",
        ),
        (
            "upstream: u, retry: {maxExtraAttempts: 4, codes: [502]}",
            "routes[0].retry.maxExtraAttempts",
        ),
        (
            "upstream: u, retry: {codes: [200]}",
            "routes[0].retry.codes[0]",
        ),
        (
            "upstream: u, retry: {codes: [502, 502]}",
            "routes[0].retry.codes[1]",
        ),
        (
            "upstream: u, retry: {backoffMs: 0}",
            "routes[0].retry.backoffMs",
        ),
        (
            "upstream: u, retry: {backoffMs: 5001}",
            "routes[0].retry.backoffMs",
        ),
        ("upstream: u, mirror: []", "routes[0]"),
    ] {
        let got = field(extra);
        assert!(
            got.as_deref()
                .is_some_and(|f| f == expected || f.starts_with(expected)),
            "{extra}: {got:?}, expected {expected}"
        );
    }
}

#[test]
fn fr16_ext_new_fields_are_absent_from_existing_serialisation() {
    let config = parse(config("upstream: u", "").as_bytes()).unwrap();
    let json = serde_json::to_string(&config).unwrap();
    for key in ["mirrors", "cors", "backendTimeoutMs", "codes", "backoffMs"] {
        assert!(!json.contains(key), "{key} leaked into {json}");
    }
}

/// Security regression: route paths must use the canonical spelling that requests are
/// normalized to, so no other spelling can reach a route without its policy. The check is per
/// route, so the Kubernetes translator can reject one route instead of the whole config.
#[test]
fn route_paths_must_be_canonical() {
    for (prefix, valid) in [
        ("/a", true),
        ("/a%20b", true),
        ("/a/../b", false),
        ("/a//b", false),
        ("/a;b", false),
        ("/%61", false),
        ("/a%2Fb", false),
        ("/caf%c3%a9", false),
    ] {
        let yaml = config("upstream: u", "")
            .replace("pathPrefix: /a,", &format!("pathPrefix: '{prefix}',"));
        let expected = (!valid).then(|| "routes[0].pathPrefix".to_owned());
        assert_eq!(yaml_field(&yaml), expected, "{prefix}");
    }
    let mut route = ferrum_model::Route {
        id: "r".into(),
        listener: "public".into(),
        host: "*".into(),
        path: Some("/a/./b".into()),
        upstream: "u".into(),
        ..ferrum_model::Route::default()
    };
    let error = ferrum_config::validate_route_fragment(&route, &|_| true).unwrap_err();
    assert_eq!(error.field(), "route.path");
    route.path = Some("/a/b".into());
    assert!(ferrum_config::validate_route_fragment(&route, &|_| true).is_ok());
}

#[test]
fn escaped_slashes_is_a_limits_setting() {
    let with_limits = |limits: &str| config("upstream: u", "") + &format!("limits: {{{limits}}}\n");
    let parsed = parse(with_limits("escapedSlashes: keep").as_bytes()).unwrap();
    assert_eq!(
        parsed.limits.escaped_slashes,
        ferrum_model::EscapedSlashes::Keep
    );
    assert_eq!(
        yaml_field(&with_limits("escapedSlashes: decode")),
        Some("limits.escapedSlashes".to_owned())
    );
}
