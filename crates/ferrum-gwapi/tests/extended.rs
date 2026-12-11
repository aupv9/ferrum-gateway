//! Gateway API v1.7.0 Extended features (GATEWAY-HTTP): each test mirrors the request/response
//! cases of the upstream conformance test named in its comment, run through the translator and the
//! real `ferrum_router` index. Manifests are the vendored copies (testdata/conformance-v1.7.0).

mod common;

use common::*;
use ferrum_gwapi::GatewayOutcome;
use ferrum_model::{PathModifier, RedirectScheme, Route, UpstreamProtocol};
use ferrum_router::{RequestView, RouteIndex};
use http::{HeaderMap, HeaderName, HeaderValue, Method};

const INFRA: &str = "gateway-conformance-infra";

fn outcome(scenario: &str, gateway: &str) -> GatewayOutcome {
    let view = FixtureView::load(&format!("{scenario}.yaml"));
    let outcome = view.translate(INFRA, gateway);
    assert!(outcome.owned);
    assert_loads(&outcome, scenario);
    outcome
}

fn accepted(outcome: &GatewayOutcome, route: &str) {
    let c = parent_conditions(outcome, INFRA, route);
    assert!(
        c.contains(&"Accepted=True/Accepted".to_owned())
            && c.contains(&"ResolvedRefs=True/ResolvedRefs".to_owned()),
        "{route}: {c:?}"
    );
}

/// Which route would serve this request? Mirrors the data plane lookup (`find_request`).
fn pick<'a>(
    index: &'a RouteIndex,
    host: &str,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
) -> Option<&'a Route> {
    pick_on(index, "p80", host, method, target, headers)
}

fn pick_on<'a>(
    index: &'a RouteIndex,
    listener: &str,
    host: &str,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
) -> Option<&'a Route> {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    let method = Method::from_bytes(method.as_bytes()).unwrap();
    index
        .find_request(
            listener,
            &RequestView {
                authority: host,
                path,
                query,
                method: &method,
                headers: &map,
            },
        )
        .unwrap()
}

fn backend(route: Option<&Route>) -> Option<&str> {
    route.map(|r| r.upstream.rsplit_once(':').map_or("", |(svc, _)| svc))
}

type Headers = &'static [(&'static str, &'static str)];

const V1: &str = "gateway-conformance-infra/infra-backend-v1";
const V2: &str = "gateway-conformance-infra/infra-backend-v2";
const V3: &str = "gateway-conformance-infra/infra-backend-v3";

// HTTPRouteMethodMatching (httproute-method-matching.go)
#[test]
fn fr16_ext_http_route_method_matching() {
    let o = outcome("httproute-method-matching", "same-namespace");
    accepted(&o, "method-matching");
    let index = RouteIndex::compile(&o.config.routes).unwrap();
    let cases: &[(&str, &str, Headers, Option<&str>)] = &[
        ("POST", "/", &[], Some(V1)),
        ("GET", "/", &[], Some(V2)),
        ("HEAD", "/", &[], None),
        ("GET", "/path1", &[], Some(V1)),
        ("PUT", "/", &[("version", "one")], Some(V2)),
        ("POST", "/path2", &[("version", "two")], Some(V3)),
        ("PATCH", "/path3", &[], Some(V1)),
        ("DELETE", "/path4", &[("version", "three")], Some(V1)),
        ("PUT", "/", &[], None),
        ("DELETE", "/path4", &[], None),
        ("PATCH", "/path5", &[], Some(V1)),
        ("PATCH", "/", &[("version", "four")], Some(V2)),
    ];
    for (method, path, headers, want) in cases {
        let got = backend(pick(&index, "example.com", method, path, headers));
        assert_eq!(got, *want, "{method} {path} {headers:?}");
    }
}

// HTTPRouteQueryParamMatching (httproute-query-param-matching.go)
#[test]
fn fr16_ext_http_route_query_param_matching() {
    let o = outcome("httproute-query-param-matching", "same-namespace");
    accepted(&o, "query-param-matching");
    let index = RouteIndex::compile(&o.config.routes).unwrap();
    let cases: &[(&str, Headers, Option<&str>)] = &[
        ("/?animal=whale", &[], Some(V1)),
        ("/?animal=dolphin", &[], Some(V2)),
        ("/?animal=dolphin&color=blue", &[], Some(V3)),
        ("/?ANIMAL=Whale", &[], Some(V3)),
        ("/?animal=whale&otherparam=irrelevant", &[], Some(V1)),
        ("/?animal=dolphin&color=yellow", &[], Some(V2)),
        ("/?color=blue", &[], None),
        ("/?animal=dog", &[], None),
        ("/?animal=whaledolphin", &[], None),
        ("/", &[], None),
        ("/path1?animal=whale", &[], Some(V1)),
        ("/?animal=whale", &[("version", "one")], Some(V2)),
        ("/path2?animal=whale", &[("version", "two")], Some(V3)),
        ("/path3?animal=shark", &[], Some(V1)),
        ("/path4?animal=kraken", &[("version", "three")], Some(V1)),
        ("/?animal=shark", &[], None),
        ("/path4?animal=kraken", &[], None),
        ("/path5?animal=hydra", &[], Some(V1)),
        ("/?animal=hydra", &[("version", "four")], Some(V3)),
    ];
    for (target, headers, want) in cases {
        let got = backend(pick(&index, "example.com", "GET", target, headers));
        assert_eq!(got, *want, "{target} {headers:?}");
    }
}

fn routes_by_prefix<'a>(o: &'a GatewayOutcome, prefix: &str) -> Vec<&'a Route> {
    o.config
        .routes
        .iter()
        .filter(|r| r.path_prefix.as_deref() == Some(prefix))
        .collect()
}

// HTTPRouteResponseHeaderModification (httproute-response-header-modifier.go)
#[test]
fn fr16_ext_http_route_response_header_modification() {
    let o = outcome("httproute-response-header-modifier", "same-namespace");
    accepted(&o, "response-header-modifier");
    let rules = |prefix: &str| {
        let r = routes_by_prefix(&o, prefix);
        assert_eq!(r.len(), 1, "{prefix}");
        r[0].headers
            .as_ref()
            .and_then(|h| h.response.clone())
            .unwrap()
    };
    let set = rules("/set");
    assert_eq!(set.set[0].name, "X-Header-Set");
    assert_eq!(set.set[0].value, "set-overwrites-values");
    assert_eq!(rules("/add").add[0].value, "add-appends-values");
    assert_eq!(rules("/remove").remove, vec!["X-Header-Remove"]);
    let multi = rules("/multiple");
    assert_eq!(
        (multi.add.len(), multi.set.len(), multi.remove.len()),
        (3, 2, 2)
    );
    // Mixed-case names are carried verbatim; the data plane compares case-insensitively.
    let case = rules("/case-insensitivity");
    assert!(case.add.iter().any(|h| h.name == "x-Mixedcase-ADD-1"));
}

// HTTPRouteBackendRequestHeaderModification (httproute-request-header-modifier.go and
// httproute-request-header-modifier-backend-weights.go): rule filters and per-backendRef filters.
#[test]
fn fr16_ext_http_route_backend_request_header_modification() {
    let o = outcome("httproute-request-header-modifier", "same-namespace");
    accepted(&o, "request-header-modifier");
    let r = routes_by_prefix(&o, "/set");
    assert_eq!(
        r[0].headers.as_ref().unwrap().request.as_ref().unwrap().set[0].name,
        "X-Header-Set"
    );

    let o = outcome(
        "httproute-request-header-modifier-backend-weights",
        "same-namespace",
    );
    accepted(&o, "request-header-modifier-backend-weights");
    let r = routes_by_prefix(&o, "/");
    assert_eq!(r.len(), 1);
    let backends = &r[0].backends;
    assert!(backends.len() >= 2, "{backends:?}");
    assert!(
        backends.iter().all(|b| b.headers.is_some()),
        "every weighted backend carries its own request header rules: {backends:?}"
    );
    assert!(
        r[0].upstream.is_empty(),
        "weighted backends replace the single upstream"
    );
}

// HTTPRoutePathRedirect (httproute-redirect-path.go)
#[test]
fn fr16_ext_http_route_path_redirect() {
    let o = outcome("httproute-redirect-path", "same-namespace");
    accepted(&o, "redirect-path");
    let redirect = |prefix: &str| routes_by_prefix(&o, prefix)[0].redirect.clone().unwrap();
    assert_eq!(
        redirect("/original-prefix").path,
        Some(PathModifier::ReplacePrefixMatch {
            value: "/replacement-prefix".into()
        })
    );
    assert_eq!(
        redirect("/full").path,
        Some(PathModifier::ReplaceFullPath {
            value: "/full-path-replacement".into()
        })
    );
    let r = redirect("/path-and-host");
    assert_eq!(r.hostname.as_deref(), Some("example.org"));
    assert_eq!(redirect("/path-and-status").status_code, 301);
    assert_eq!(redirect("/full-path-and-status").status_code, 301);
}

// HTTPRouteSchemeRedirect (httproute-redirect-scheme.go)
#[test]
fn fr16_ext_http_route_scheme_redirect() {
    let o = outcome("httproute-redirect-scheme", "same-namespace");
    accepted(&o, "redirect-scheme");
    for (prefix, host, status) in [
        ("/scheme", None, 302),
        ("/scheme-and-host", Some("example.org"), 302),
        ("/scheme-and-status", None, 301),
        ("/scheme-and-host-and-status", Some("example.org"), 302),
    ] {
        let r = routes_by_prefix(&o, prefix)[0].redirect.clone().unwrap();
        assert_eq!(r.scheme, Some(RedirectScheme::Https), "{prefix}");
        assert_eq!(r.hostname.as_deref(), host, "{prefix}");
        assert_eq!(r.status_code, status, "{prefix}");
        assert_eq!(r.port, None);
    }
}

// HTTPRoutePortRedirect (httproute-redirect-port.go) and GatewayPort8080 (the 8080 listener of
// httproute-redirect-port-and-scheme.go)
#[test]
fn fr16_ext_http_route_port_redirect_and_gateway_port_8080() {
    let o = outcome("httproute-redirect-port", "same-namespace");
    accepted(&o, "redirect-port");
    for (prefix, host, status) in [
        ("/port", None, 302),
        ("/port-and-host", Some("example.org"), 302),
        ("/port-and-status", None, 301),
        ("/port-and-host-and-status", Some("example.org"), 302),
    ] {
        let r = routes_by_prefix(&o, prefix)[0].redirect.clone().unwrap();
        assert_eq!(r.port, Some(8083), "{prefix}");
        assert_eq!(r.hostname.as_deref(), host, "{prefix}");
        assert_eq!(r.status_code, status, "{prefix}");
    }

    let o = outcome(
        "httproute-redirect-port-and-scheme",
        "same-namespace-with-http-listener-on-8080",
    );
    assert_eq!(o.config.listeners.len(), 1);
    assert_eq!(
        o.config.listeners[0].bind.port(),
        8080,
        "GatewayPort8080: a listener on 8080 is served"
    );
    assert!(o.config.routes.iter().all(|r| r.listener == "p8080"));
    let r = routes_by_prefix(&o, "/scheme-nil-and-port-8080");
    assert!(r.is_empty() || r[0].redirect.as_ref().unwrap().port == Some(8080));
}

// HTTPRoute303RedirectStatusCode / 307 / 308 (httproute-303-redirect.go, ...)
#[test]
fn fr16_ext_http_route_303_307_308_redirect_status_codes() {
    for (code, scenario, prefix) in [
        (303, "httproute-303-redirect", "/see-other"),
        (307, "httproute-307-redirect", "/temporary"),
        (308, "httproute-308-redirect", "/permanent"),
    ] {
        let o = outcome(scenario, "same-namespace");
        let routes = routes_by_prefix(&o, prefix);
        assert_eq!(routes.len(), 1, "{scenario}: {:?}", o.config.routes);
        assert_eq!(
            routes[0].redirect.as_ref().unwrap().status_code,
            code,
            "{scenario}"
        );
        assert!(routes[0].upstream.is_empty() && routes[0].backends.is_empty());
    }
}

// HTTPRouteHostRewrite (httproute-rewrite-host.go)
#[test]
fn fr16_ext_http_route_host_rewrite() {
    let o = outcome("httproute-rewrite-host", "same-namespace");
    accepted(&o, "rewrite-host");
    let host = |prefix: &str| {
        routes_by_prefix(&o, prefix)[0]
            .rewrite
            .as_ref()
            .and_then(|r| r.hostname.clone())
    };
    assert_eq!(host("/one").as_deref(), Some("one.example.org"));
    assert_eq!(host("/").as_deref(), Some("example.org"));
    assert_eq!(
        host("/rewrite-host-and-modify-headers").as_deref(),
        Some("test.example.org")
    );
    // A host rewrite never changes the path.
    assert!(
        routes_by_prefix(&o, "/one")[0]
            .rewrite
            .as_ref()
            .unwrap()
            .path
            .is_none()
    );
}

// HTTPRoutePathRewrite (httproute-rewrite-path.go)
#[test]
fn fr16_ext_http_route_path_rewrite() {
    let o = outcome("httproute-rewrite-path", "same-namespace");
    accepted(&o, "rewrite-path");
    let path = |prefix: &str| {
        routes_by_prefix(&o, prefix)[0]
            .rewrite
            .as_ref()
            .unwrap()
            .path
            .clone()
    };
    assert_eq!(
        path("/prefix/one"),
        Some(PathModifier::ReplacePrefixMatch {
            value: "/one".into()
        })
    );
    assert_eq!(
        path("/strip-prefix"),
        Some(PathModifier::ReplacePrefixMatch { value: "/".into() })
    );
    assert_eq!(
        path("/full/one"),
        Some(PathModifier::ReplaceFullPath {
            value: "/one".into()
        })
    );
}

// HTTPRouteRequestTimeout (httproute-timeout-request.go)
#[test]
fn fr16_ext_http_route_request_timeout() {
    let o = outcome("httproute-timeout-request", "same-namespace");
    accepted(&o, "request-timeout");
    assert_eq!(
        routes_by_prefix(&o, "/request-timeout")[0].timeout_ms,
        Some(500)
    );
    // `request: 0s` disables the timeout: `0`, no end-to-end deadline (F-046). It used to be
    // dropped, which left the gateway's 30 s default in place.
    assert_eq!(
        routes_by_prefix(&o, "/disable-request-timeout")[0].timeout_ms,
        Some(0)
    );
}

// HTTPRouteNamedRouteRule (httproute-named-rule.go)
#[test]
fn fr16_ext_http_route_named_route_rule() {
    let o = outcome("httproute-named-rule", "same-namespace");
    accepted(&o, "http-named-rules");
    assert_eq!(
        routes_by_prefix(&o, "/named")[0].label.as_deref(),
        Some("gateway-conformance-infra/http-named-rules/named-rule")
    );
    assert_eq!(
        routes_by_prefix(&o, "/unnamed")[0].label.as_deref(),
        Some("gateway-conformance-infra/http-named-rules/r1")
    );
}

// HTTPRouteParentRefPort (httproute-listener-port-matching.go)
#[test]
fn fr16_ext_http_route_parent_ref_port() {
    let view = FixtureView::load("httproute-listener-port-matching.yaml");
    let o = view.translate(INFRA, "httproute-listener-port-matching");
    let o_ports = view.translate(INFRA, "httproute-listener-port-matching");
    let ports: std::collections::BTreeSet<_> =
        o.config.listeners.iter().map(|l| l.bind.port()).collect();
    assert!(ports.contains(&8080) && ports.contains(&8090), "{ports:?}");
    // backend-v2 is attached with parentRef port 8080, backend-v3 with 8090.
    assert!(
        o.config
            .routes
            .iter()
            .any(|r| r.id.contains("/backend-v2/") && r.listener == "p8080")
    );
    assert!(
        o.config
            .routes
            .iter()
            .all(|r| !(r.id.contains("/backend-v2/") && r.listener == "p8090"))
    );
    assert!(
        o.config
            .routes
            .iter()
            .any(|r| r.id.contains("/backend-v3/") && r.listener == "p8090")
    );
    assert!(
        o.config
            .routes
            .iter()
            .all(|r| !(r.id.contains("/backend-v3/") && r.listener == "p8080"))
    );
    // Request level (the `Host: foo.com:8080` cases of the Go test): the data plane picks the
    // listener by the connection's port and matches the hostname without the port.
    let index = RouteIndex::compile(&o_ports.config.routes).unwrap();
    let go = |listener: &str, host: &str| {
        backend(pick_on(&index, listener, host, "GET", "/", &[])).map(str::to_owned)
    };
    assert_eq!(go("p80", "foo.com").as_deref(), Some(V1));
    assert_eq!(go("p8080", "foo.com").as_deref(), Some(V2));
    assert_eq!(go("p8080", "bar.com").as_deref(), Some(V2));
    assert_eq!(go("p8090", "foo.com").as_deref(), Some(V3));
    assert_eq!(
        go("p8090", "bar.com"),
        None,
        "listener-5 has no route attached"
    );
    // A parentRef port that no listener serves is not accepted (httproute-invalid-parentref-*-port).
    let view = FixtureView::load("httproute-invalid-parentref-section-name-not-matching-port.yaml");
    let o = view.translate(
        INFRA,
        "gateway-with-one-not-matching-port-and-section-name-route",
    );
    let c = parent_conditions(
        &o,
        INFRA,
        "httproute-listener-section-name-not-matching-port",
    );
    assert!(
        c.contains(&"Accepted=False/NoMatchingParent".to_owned()),
        "{c:?}"
    );
}

// HTTPRouteBackendProtocolH2C (httproute-backend-protocol-h2c.go): Service port with
// appProtocol kubernetes.io/h2c is spoken with prior-knowledge HTTP/2.
#[test]
fn fr16_ext_http_route_backend_protocol_h2c() {
    let o = outcome("httproute-backend-protocol-h2c", "same-namespace");
    accepted(&o, "backend-protocol-h2c");
    let upstream = o
        .config
        .upstreams
        .iter()
        .find(|u| u.id.ends_with(":8081"))
        .unwrap();
    assert_eq!(upstream.protocol, UpstreamProtocol::Http2);
    assert!(!upstream.tls);
    assert!(!o.config.routes[0].websocket);
}

// HTTPRouteBackendProtocolWebSocket (httproute-backend-protocol-websocket.go): appProtocol
// kubernetes.io/ws opts the route in to WebSocket upgrades over HTTP/1.1.
#[test]
fn fr16_ext_http_route_backend_protocol_websocket() {
    let o = outcome("httproute-backend-protocol-websocket", "same-namespace");
    accepted(&o, "backend-protocol-ws");
    let upstream = o
        .config
        .upstreams
        .iter()
        .find(|u| u.id.ends_with(":8082"))
        .unwrap();
    assert_eq!(upstream.protocol, UpstreamProtocol::Http1);
    assert!(o.config.routes[0].websocket);
    // Routes of other scenarios (plain HTTP backends) never enable it.
    let o = outcome("httproute-timeout-request", "same-namespace");
    assert!(o.config.routes.iter().all(|r| !r.websocket));
}

// GatewayHTTPListenerIsolation (gateway-http-listener-isolation.go, both manifests): same test
// table against the compiled route index for both Gateways.
#[test]
fn fr16_ext_gateway_http_listener_isolation() {
    let cases: &[(&str, &str, Option<&str>)] = &[
        ("bar.com", "/empty-hostname", Some("empty-hostname")),
        ("bar.com", "/wildcard-example-com", None),
        ("bar.com", "/wildcard-foo-example-com", None),
        ("bar.com", "/abc-foo-example-com", None),
        ("bar.example.com", "/empty-hostname", None),
        (
            "bar.example.com",
            "/wildcard-example-com",
            Some("wildcard-example-com"),
        ),
        ("bar.example.com", "/wildcard-foo-example-com", None),
        ("bar.example.com", "/abc-foo-example-com", None),
        ("bar.foo.example.com", "/empty-hostname", None),
        ("bar.foo.example.com", "/wildcard-example-com", None),
        (
            "bar.foo.example.com",
            "/wildcard-foo-example-com",
            Some("wildcard-foo-example-com"),
        ),
        ("bar.foo.example.com", "/abc-foo-example-com", None),
        ("abc.foo.example.com", "/empty-hostname", None),
        ("abc.foo.example.com", "/wildcard-example-com", None),
        ("abc.foo.example.com", "/wildcard-foo-example-com", None),
        (
            "abc.foo.example.com",
            "/abc-foo-example-com",
            Some("abc-foo-example-com"),
        ),
    ];
    for (scenario, gateway, suffix) in [
        (
            "gateway-http-listener-isolation",
            "http-listener-isolation",
            "",
        ),
        (
            "gateway-http-listener-isolation-with-hostname-intersection",
            "http-listener-isolation-with-hostname-intersection",
            "-with-hostname-intersection",
        ),
    ] {
        let o = outcome(scenario, gateway);
        assert!(o.config.routes.iter().all(|r| r.scope.is_some()));
        let index = RouteIndex::compile(&o.config.routes).unwrap();
        for (host, path, want) in cases {
            let got = pick(&index, host, "GET", path, &[]).map(|r| {
                r.id.split('/')
                    .nth(1)
                    .unwrap()
                    .trim_start_matches("attaches-to-")
                    .to_owned()
            });
            let want = want.map(|w| format!("{w}{suffix}"));
            assert_eq!(got, want, "{scenario}: {host}{path}");
        }
    }
}

// Isolation is only compiled where several listener hostnames share a port: single-listener
// Gateways keep unscoped routes (no behaviour change for Core).
#[test]
fn fr16_ext_listener_isolation_only_on_ports_with_several_hostnames() {
    let o = outcome("httproute-simple-same-namespace", "same-namespace");
    assert!(o.config.routes.iter().all(|r| r.scope.is_none()));
}

// ---- v1.7.0 features added by lane H (candidates, not claimed) -------------------------------

const V1_UP: &str = "gateway-conformance-infra/infra-backend-v1:8080";
const V2_UP: &str = "gateway-conformance-infra/infra-backend-v2:8080";
const V3_UP: &str = "gateway-conformance-infra/infra-backend-v3:8080";

fn one<'a>(o: &'a GatewayOutcome, prefix: &str) -> &'a Route {
    let r = routes_by_prefix(o, prefix);
    assert_eq!(r.len(), 1, "{prefix}");
    r[0]
}

// HTTPRouteRequestMirror (httproute-request-mirror.go)
#[test]
fn fr16_ext_http_route_request_mirror() {
    let o = outcome("httproute-request-mirror", "same-namespace");
    accepted(&o, "request-mirror");
    let plain = one(&o, "/mirror");
    assert_eq!(plain.upstream, V1_UP);
    assert_eq!(plain.mirrors.len(), 1);
    assert_eq!(plain.mirrors[0].upstream, V2_UP);
    assert_eq!(
        (plain.mirrors[0].percent, plain.mirrors[0].fraction),
        (None, None)
    );
    let modified = one(&o, "/mirror-and-modify-headers");
    assert_eq!(modified.mirrors[0].upstream, V2_UP);
    let request = modified.headers.as_ref().unwrap().request.as_ref().unwrap();
    assert_eq!(request.set[0].name, "X-Header-Set");
}

// HTTPRouteRequestMultipleMirrors (httproute-request-multiple-mirrors.go)
#[test]
fn fr16_ext_http_route_request_multiple_mirrors() {
    let o = outcome("httproute-request-multiple-mirrors", "same-namespace");
    accepted(&o, "request-multiple-mirrors");
    let multi = one(&o, "/multi-mirror");
    assert_eq!(multi.upstream, V1_UP);
    let targets: Vec<&str> = multi.mirrors.iter().map(|m| m.upstream.as_str()).collect();
    assert_eq!(targets, [V2_UP, V3_UP]);
    let modified = one(&o, "/multi-mirror-and-modify-request-headers");
    assert_eq!(modified.mirrors.len(), 2);
    assert!(modified.headers.is_some());
}

// HTTPRouteRequestPercentageMirror (httproute-request-percentage-mirror.go)
#[test]
fn fr16_ext_http_route_request_percentage_mirror() {
    let o = outcome("httproute-request-percentage-mirror", "same-namespace");
    accepted(&o, "request-percentage-mirror");
    assert_eq!(one(&o, "/percent-mirror").mirrors[0].percent, Some(20));
    let fraction = one(&o, "/percent-mirror-fraction").mirrors[0]
        .fraction
        .unwrap();
    assert_eq!((fraction.numerator, fraction.denominator), (25, 50));
    assert_eq!(
        one(&o, "/percent-mirror-and-modify-headers").mirrors[0].percent,
        Some(35)
    );
}

fn inline(route_rules: &str) -> GatewayOutcome {
    let route = format!(
        "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata:\n  name: inline\n  \
         namespace: gateway-conformance-infra\nspec:\n  parentRefs:\n  - name: same-namespace\n  rules:\n{route_rules}"
    );
    let view = FixtureView::from_texts(&[testdata("base-manifests.yaml")], &[route]);
    view.translate(INFRA, "same-namespace")
}

const BACKEND: &str = "    backendRefs:\n    - name: infra-backend-v1\n      port: 8080\n";

#[test]
fn fr16_ext_mirror_to_missing_backend_is_dropped_and_reported() {
    let o = inline(&format!(
        "  - filters:\n    - type: RequestMirror\n      requestMirror:\n        backendRef:\n          name: nope\n          port: 8080\n{BACKEND}"
    ));
    let c = parent_conditions(&o, INFRA, "inline");
    assert!(
        c.contains(&"ResolvedRefs=False/BackendNotFound".to_owned()),
        "{c:?}"
    );
    assert!(o.config.routes.iter().all(|r| r.mirrors.is_empty()));
}

#[test]
fn fr16_ext_mirror_with_both_percent_and_fraction_is_unsupported() {
    let o = inline(&format!(
        "  - filters:\n    - type: RequestMirror\n      requestMirror:\n        backendRef:\n          name: infra-backend-v2\n          port: 8080\n        percent: 10\n        fraction:\n          numerator: 1\n{BACKEND}"
    ));
    let c = parent_conditions(&o, INFRA, "inline");
    assert!(
        c.contains(&"Accepted=False/UnsupportedValue".to_owned()),
        "{c:?}"
    );
}

// HTTPRouteCORS (httproute-cors.go)
#[test]
fn fr16_ext_http_route_cors() {
    let o = outcome("httproute-cors", "same-namespace");
    for name in [
        "cors-multiple-origins-methods-headers",
        "cors-wildcard-methods",
        "cors-wildcard-origin",
        "cors-wildcard-methods-headers",
    ] {
        accepted(&o, name);
    }
    let c = one(&o, "/cors-1").cors.as_ref().unwrap();
    assert_eq!(
        c.allow_origins,
        ["https://www.foo.com", "https://*.bar.com"]
    );
    assert_eq!(c.allow_methods, ["GET", "OPTIONS"]);
    assert_eq!(c.allow_headers, ["x-header-1", "x-header-2"]);
    assert_eq!(c.expose_headers, ["x-header-3", "x-header-4"]);
    assert_eq!((c.max_age, c.allow_credentials), (Some(3600), true));
    assert_eq!(
        one(&o, "/cors-2").cors.as_ref().unwrap().allow_methods,
        ["*"]
    );
    let any = one(&o, "/cors-wildcard-origin").cors.as_ref().unwrap();
    assert_eq!(
        (any.allow_origins.as_slice(), any.allow_credentials),
        (&["*".to_owned()][..], false)
    );
    assert!(
        one(&o, "/cors-wildcard-methods-headers")
            .cors
            .as_ref()
            .unwrap()
            .allow_credentials
    );
    assert!(
        !one(&o, "/cors-wildcard-methods-headers-unauth")
            .cors
            .as_ref()
            .unwrap()
            .allow_credentials
    );
}

#[test]
fn fr16_ext_cors_with_bad_origin_is_unsupported_not_fatal() {
    let o = inline(&format!(
        "  - filters:\n    - type: CORS\n      cors:\n        allowOrigins:\n        - \"not-an-origin\"\n{BACKEND}"
    ));
    let c = parent_conditions(&o, INFRA, "inline");
    assert!(
        c.contains(&"Accepted=False/UnsupportedValue".to_owned()),
        "{c:?}"
    );
}

// HTTPRouteRetryCodes (httproute-retry.go)
#[test]
fn fr16_ext_http_route_retry_codes() {
    let o = outcome("httproute-retry", "same-namespace");
    accepted(&o, "retries");
    let r = one(&o, "/retry/code-500-attempts-3").retry.clone().unwrap();
    assert_eq!((r.max_extra_attempts, r.codes.as_slice()), (3, &[500][..]));
    let r = one(&o, "/retry/code-all-attempts-2").retry.clone().unwrap();
    assert_eq!(
        (r.max_extra_attempts, r.codes.as_slice()),
        (2, &[500, 502, 503, 504][..])
    );
    let r = one(&o, "/retry/code-all-attempts-0").retry.clone().unwrap();
    assert_eq!((r.max_extra_attempts, r.codes.is_empty()), (0, true));
    // Finding 8: a real budget, not 100 percent.
    assert_eq!((r.budget_percent, r.min_retries_per_second), (20, 50));
}

// HTTPRouteRetryConnectionError (httproute-retry-connection-error.go): `attempts: 100` and no
// codes. Without codes the FR-08 limit of one retry stands.
#[test]
fn fr16_ext_http_route_retry_connection_error() {
    let o = outcome("httproute-retry-connection-error", "same-namespace");
    accepted(&o, "retries-connection-error");
    let r = one(&o, "/retry-on-connection-errors")
        .retry
        .clone()
        .unwrap();
    assert_eq!((r.max_extra_attempts, r.codes.is_empty()), (1, true));
}

// retry with request and backend timeouts (httproute-retry-with-timeouts.go)
#[test]
fn fr16_ext_http_route_retry_with_timeouts() {
    let o = outcome("httproute-retry-with-timeouts", "same-namespace");
    accepted(&o, "retries-with-timeouts");
    let first = one(&o, "/retry/request-timeout-500ms");
    assert_eq!(first.timeout_ms, Some(500));
    // attempts: 5 is bounded by MAX_RETRY_ATTEMPTS.
    assert_eq!(first.retry.as_ref().unwrap().max_extra_attempts, 3);
    let second = one(&o, "/retry/backend-timeout-500ms");
    assert_eq!(
        (second.timeout_ms, second.backend_timeout_ms),
        (Some(15_000), Some(500))
    );
}

// HTTPRouteBackendTimeout (httproute-timeout-backend-request.go)
#[test]
fn fr16_ext_http_route_backend_timeout() {
    let o = outcome("httproute-timeout-backend-request", "same-namespace");
    accepted(&o, "backend-request-timeout");
    assert_eq!(one(&o, "/backend-timeout").backend_timeout_ms, Some(500));
    // `backendRequest: 0s` disables the timeout.
    assert_eq!(one(&o, "/disable-backend-timeout").backend_timeout_ms, None);
}

#[test]
fn fr16_ext_retry_and_backend_timeout_with_unusable_values_are_unsupported() {
    let o = inline(&format!(
        "  - retry:\n      codes: [200]\n      attempts: 1\n{BACKEND}"
    ));
    let c = parent_conditions(&o, INFRA, "inline");
    assert!(
        c.contains(&"Accepted=False/UnsupportedValue".to_owned()),
        "{c:?}"
    );
    let o = inline(&format!(
        "  - timeouts:\n      backendRequest: 1.5s\n{BACKEND}"
    ));
    let c = parent_conditions(&o, INFRA, "inline");
    assert!(
        c.contains(&"Accepted=False/UnsupportedValue".to_owned()),
        "{c:?}"
    );
}
