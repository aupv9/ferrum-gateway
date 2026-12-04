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
