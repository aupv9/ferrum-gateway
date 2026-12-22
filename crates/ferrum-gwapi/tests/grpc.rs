//! GRPCRoute (GATEWAY-GRPC profile): lowering to the HTTPRoute model plus the translation the
//! lowered routes get. Fixtures under testdata/grpc follow the shape of the Gateway API v1.7.0 GRPCRoute
//! conformance manifests (authored, not verbatim: they could not be fetched offline).
//!
//! The lowered routes keep their origin marker, so these tests also pin the translator's GRPCRoute
//! integration (listener supportedKinds, h2 forcing, ReferenceGrant `from.kind`).

mod common;

use std::path::Path;
use std::sync::Arc;

use common::*;
use ferrum_gwapi::grpc::{self, GRPCRoute};
use ferrum_gwapi::{HTTPRoute, ObjectKey};
use ferrum_model::UpstreamProtocol;

const INFRA: &str = "gateway-conformance-infra";

fn grpc_testdata(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/grpc")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// Base manifests + grpc-infra.yaml, and every GRPCRoute of `routes_file` lowered and added.
/// Returns the view and the lowered routes (with the marker still attached).
fn load(routes_file: &str) -> (FixtureView, Vec<Arc<HTTPRoute>>) {
    let mut view = FixtureView::from_texts(
        &[testdata("base-manifests.yaml")],
        &[grpc_testdata("grpc-infra.yaml")],
    );
    let text = grpc_testdata(routes_file);
    let docs: Vec<serde_json::Value> = serde_saphyr::from_multiple(&text).expect("parse yaml");
    let mut parsed: Vec<Arc<GRPCRoute>> = Vec::new();
    for doc in docs {
        let mut r: GRPCRoute = serde_json::from_value(doc).expect("GRPCRoute");
        r.metadata.generation.get_or_insert(1);
        parsed.push(Arc::new(r));
    }
    let (lowered, failed) = grpc::translate_grpc_routes(&parsed);
    assert!(failed.is_empty(), "{failed:?}");
    for route in &lowered {
        view.routes.push(route.clone());
    }
    (view, lowered)
}

/// Translate with GRPCRoute advertised in the supported features.
fn translate(view: &FixtureView, ns: &str, name: &str) -> ferrum_gwapi::GatewayOutcome {
    let mut opts = common::options();
    opts.supported_features.push("GRPCRoute".to_owned());
    ferrum_gwapi::translate_gateway(
        view,
        &ObjectKey {
            namespace: ns.into(),
            name: name.into(),
        },
        &opts,
    )
}

fn route_name(origin: &str) -> String {
    format!("grpcroute_{origin}")
}

#[test]
fn fr15_grpc_exact_method_matching_paths_and_h2c() {
    let (view, lowered) = load("grpc-exact-method-matching.yaml");
    assert_eq!(lowered.len(), 1);
    let o = translate(&view, INFRA, "grpc-gw");
    assert_eq!(
        parent_conditions(&o, INFRA, &route_name("exact-matching")),
        vec!["Accepted=True/Accepted", "ResolvedRefs=True/ResolvedRefs"]
    );
    assert_loads(&o, "grpc-exact-method-matching");
    let svc = "gateway_api_conformance.echo_basic.grpcecho.GrpcEcho";
    let exact: Vec<&str> = o
        .config
        .routes
        .iter()
        .filter_map(|r| r.path.as_deref())
        .collect();
    for m in ["Echo", "EchoTwo", "EchoThree"] {
        assert!(exact.contains(&format!("/{svc}/{m}").as_str()), "{exact:?}");
    }
    assert!(
        o.config.routes.iter().any(|r| r.path_prefix.as_deref()
            == Some("/gateway_api_conformance.echo_basic.grpcecho.OtherService")),
        "service-only match is a path prefix"
    );
    assert_eq!(o.config.routes.len(), 4);
    // appProtocol kubernetes.io/h2c on the Service port selects HTTP/2 upstreams.
    assert!(
        o.config
            .upstreams
            .iter()
            .all(|u| u.protocol == UpstreamProtocol::Http2)
    );
    // Every rule has its own upstream; v1 and v2 are both used.
    assert_eq!(o.config.upstreams.len(), 2);
}

#[test]
fn fr15_grpc_header_matching() {
    let (view, _) = load("grpc-header-matching.yaml");
    let o = translate(&view, INFRA, "grpc-gw");
    assert_eq!(
        parent_conditions(&o, INFRA, &route_name("header-matching")),
        vec!["Accepted=True/Accepted", "ResolvedRefs=True/ResolvedRefs"]
    );
    let two = o
        .config
        .routes
        .iter()
        .find(|r| r.header_matches.len() == 2)
        .expect("two-header route");
    let mut names: Vec<_> = two.header_matches.iter().map(|h| h.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["animal", "color"]);
    assert_eq!(two.path_prefix.as_deref(), Some("/"));
}

#[test]
fn fr15_grpc_listener_hostname_matching() {
    let (view, _) = load("grpc-listener-hostname-matching.yaml");
    let o = translate(&view, INFRA, "grpc-gw-hostname");
    assert_eq!(
        parent_conditions(&o, INFRA, &route_name("foo-route"))[0],
        "Accepted=True/Accepted"
    );
    assert_eq!(
        parent_conditions(&o, INFRA, &route_name("wrong-host-route"))[0],
        "Accepted=False/NoMatchingListenerHostname"
    );
    assert!(
        o.config.routes.iter().all(|r| r.host == "foo.example.com"),
        "{:?}",
        o.config.routes.iter().map(|r| &r.host).collect::<Vec<_>>()
    );
}

#[test]
fn fr15_grpc_weights_and_unsupported_regex() {
    let (view, _) = load("grpc-weight-and-regex.yaml");
    let o = translate(&view, INFRA, "grpc-gw");
    assert_eq!(
        parent_conditions(&o, INFRA, &route_name("weighted"))[0],
        "Accepted=True/Accepted"
    );
    let weighted = o
        .config
        .routes
        .iter()
        .find(|r| r.path_prefix.as_deref() == Some("/pkg.Weighted"))
        .expect("weighted route");
    let mut weights: Vec<u32> = weighted.backends.iter().map(|b| b.weight).collect();
    weights.sort_unstable();
    assert_eq!(weights, [30, 70]);
    // RegularExpression methods are not implemented: UnsupportedValue, never silently dropped.
    let c = parent_conditions(&o, INFRA, &route_name("regex-method"));
    assert_eq!(c[0], "Accepted=False/UnsupportedValue", "{c:?}");
    assert_loads(&o, "grpc-weight-and-regex");
}

#[test]
fn fr15_lowered_route_keys_round_trip() {
    let (_, lowered) = load("grpc-exact-method-matching.yaml");
    let key = grpc::origin_key(&lowered[0]).expect("origin");
    assert_eq!(
        key,
        ObjectKey {
            namespace: INFRA.into(),
            name: "exact-matching".into()
        }
    );
    assert_eq!(
        lowered[0].metadata.name.as_deref(),
        Some(grpc::lowered_key(&key).name.as_str())
    );
}

#[test]
fn fr15_grpc_kind_is_advertised_only_when_claimed() {
    let (view, _) = load("grpc-exact-method-matching.yaml");
    let o = translate(&view, INFRA, "grpc-gw");
    let kinds: Vec<String> = o
        .gateway
        .listeners
        .iter()
        .flat_map(|l| l.supported_kinds.iter().map(|(_, k)| k.clone()))
        .collect();
    assert!(kinds.iter().any(|k| k == "GRPCRoute"), "{kinds:?}");
    assert!(kinds.iter().any(|k| k == "HTTPRoute"), "{kinds:?}");
    // Without the claim the listeners do not admit a GRPCRoute (NotAllowedByListeners).
    let mut opts = common::options();
    opts.supported_features.clear();
    let o = ferrum_gwapi::translate_gateway(
        &view,
        &ObjectKey {
            namespace: INFRA.into(),
            name: "grpc-gw".into(),
        },
        &opts,
    );
    assert_eq!(
        parent_conditions(&o, INFRA, &route_name("exact-matching"))[0],
        "Accepted=False/NotAllowedByListeners"
    );
}

// F-047: a GRPCRoute has no timeouts, so every call, streams included, ended at the gateway's
// 30 s default. Platform GRPCRoutes now get no end-to-end deadline (`timeoutMs: 0`); each idle
// gap stays bounded, and clients carry their own deadline (`grpc-timeout`).
#[test]
fn f047_grpc_routes_have_no_end_to_end_deadline() {
    let (view, _) = load("grpc-exact-method-matching.yaml");
    let o = translate(&view, INFRA, "grpc-gw");
    assert_loads(&o, "grpc-exact-method-matching");
    let routes: Vec<_> = o
        .config
        .routes
        .iter()
        .filter(|r| r.id.contains(&route_name("exact-matching")))
        .collect();
    assert!(!routes.is_empty());
    for r in routes {
        assert_eq!(r.timeout_ms, Some(0), "{}", r.id);
    }
}

// ---------------------------------------------------------------------------------------------
// F-049: an HTTPRoute and a GRPCRoute to one Service port shared one upstream, so one of the two
// was sent with the other's protocol (an HTTP/1.1-only backend answered the HTTPRoute with 502).
// ---------------------------------------------------------------------------------------------

/// A Gateway and the Service `echo`, whose port 8080 carries `port_extra` (e.g. an `appProtocol`).
fn echo_infra(port_extra: &str) -> String {
    format!(
        r#"
apiVersion: v1
kind: Namespace
metadata: {{name: default, labels: {{ferrum.io/tenant: acme}}}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {{name: gw, namespace: default}}
spec:
  gatewayClassName: ferrum
  listeners: [{{name: http, port: 80, protocol: HTTP}}]
---
apiVersion: v1
kind: Service
metadata: {{name: echo, namespace: default}}
spec: {{ports: [{{name: main, port: 8080, targetPort: 8080{port_extra}}}]}}
"#
    )
}

const OLD: &str = "2026-01-01T00:00:00Z";
const NEW: &str = "2026-01-02T00:00:00Z";

/// Route `web` (HTTPRoute) or `rpc` (GRPCRoute): a plain backend, a weighted rule and a mirror.
fn add_echo_route(view: &mut FixtureView, kind: &str, created: &str) {
    let (name, paths) = match kind {
        "HTTPRoute" => (
            "web",
            ["/a", "/b"].map(|p| format!("path: {{type: PathPrefix, value: {p}}}")),
        ),
        _ => (
            "rpc",
            ["pkg.A", "pkg.B"].map(|s| format!("method: {{service: {s}}}")),
        ),
    };
    let doc: serde_json::Value = serde_saphyr::from_str(&format!(
        r#"
apiVersion: gateway.networking.k8s.io/v1
kind: {kind}
metadata: {{name: {name}, namespace: default, generation: 1, creationTimestamp: "{created}"}}
spec:
  parentRefs: [{{name: gw}}]
  hostnames: [api.example.com]
  rules:
  - matches: [{{{}}}]
    filters: [{{type: RequestMirror, requestMirror: {{backendRef: {{name: echo, port: 8080}}}}}}]
    backendRefs: [{{name: echo, port: 8080}}]
  - matches: [{{{}}}]
    backendRefs: [{{name: echo, port: 8080, weight: 3}}, {{name: gone, port: 8080, weight: 1}}]
"#,
        paths[0], paths[1]
    ))
    .expect("yaml");
    if kind == "HTTPRoute" {
        view.routes
            .push(Arc::new(serde_json::from_value(doc).expect("HTTPRoute")));
        return;
    }
    let route: GRPCRoute = serde_json::from_value(doc).expect("GRPCRoute");
    let (lowered, failed) = grpc::translate_grpc_routes(&[Arc::new(route)]);
    assert!(failed.is_empty(), "{failed:?}");
    view.routes.extend(lowered);
}

fn echo_view(port_extra: &str, routes: &[(&str, &str)]) -> FixtureView {
    let mut view = FixtureView::from_texts(&[], &[echo_infra(port_extra)]);
    for (kind, created) in routes {
        add_echo_route(&mut view, kind, created);
    }
    view
}

/// (id, protocol) of every published upstream.
fn protocols(o: &ferrum_gwapi::GatewayOutcome) -> Vec<(&str, UpstreamProtocol)> {
    o.config
        .upstreams
        .iter()
        .map(|u| (u.id.as_str(), u.protocol))
        .collect()
}

/// Every upstream id used by the routes of one kind: backend, weighted backends and mirrors.
fn used_by(o: &ferrum_gwapi::GatewayOutcome, grpc: bool) -> Vec<&str> {
    let routes: Vec<_> = o
        .config
        .routes
        .iter()
        .filter(|r| r.id.contains(grpc::LOWERED_NAME_PREFIX) == grpc)
        .collect();
    let mut ids: Vec<&str> = routes
        .iter()
        .map(|r| r.upstream.as_str())
        .filter(|id| !id.is_empty())
        .collect();
    assert_eq!(ids.len(), 1, "one single-backend route");
    ids.extend(
        routes
            .iter()
            .flat_map(|r| &r.backends)
            .filter_map(|b| b.upstream.as_deref()),
    );
    ids.extend(
        routes
            .iter()
            .flat_map(|r| &r.mirrors)
            .map(|m| m.upstream.as_str()),
    );
    assert_eq!(ids.len(), 3, "backend, weighted backend and mirror");
    ids.dedup();
    ids
}

#[test]
fn f049_http_and_grpc_routes_to_one_service_port_keep_their_own_protocol() {
    // Whichever route is older, and with an explicit `http` as without `appProtocol`.
    for port_extra in ["", ", appProtocol: http"] {
        for (http, grpc) in [(OLD, NEW), (NEW, OLD)] {
            let view = echo_view(port_extra, &[("HTTPRoute", http), ("GRPCRoute", grpc)]);
            let o = translate(&view, "default", "gw");
            assert_loads(&o, "f049 shared");
            assert_eq!(
                protocols(&o),
                [
                    ("default/echo:8080", UpstreamProtocol::Http1),
                    ("default/echo:8080.h2c", UpstreamProtocol::Http2),
                ]
            );
            assert_eq!(used_by(&o, false), ["default/echo:8080"]);
            assert_eq!(used_by(&o, true), ["default/echo:8080.h2c"]);
            let ups = &o.config.upstreams;
            assert!(!ups[0].endpoints.is_empty());
            assert_eq!(ups[0].endpoints, ups[1].endpoints);
        }
    }
}

#[test]
fn f049_h2c_app_protocol_keeps_one_http2_upstream_for_both_kinds() {
    let view = echo_view(
        ", appProtocol: kubernetes.io/h2c",
        &[("HTTPRoute", OLD), ("GRPCRoute", NEW)],
    );
    let o = translate(&view, "default", "gw");
    assert_loads(&o, "f049 h2c");
    assert_eq!(
        protocols(&o),
        [("default/echo:8080", UpstreamProtocol::Http2)]
    );
    assert_eq!(used_by(&o, false), used_by(&o, true));
}

#[test]
fn f049_a_service_port_used_by_one_kind_keeps_the_plain_upstream_id() {
    for (kind, protocol) in [
        ("GRPCRoute", UpstreamProtocol::Http2),
        ("HTTPRoute", UpstreamProtocol::Http1),
    ] {
        let o = translate(&echo_view("", &[(kind, OLD)]), "default", "gw");
        assert_loads(&o, "f049 unshared");
        assert_eq!(protocols(&o), [("default/echo:8080", protocol)]);
        assert_eq!(used_by(&o, kind == "GRPCRoute"), ["default/echo:8080"]);
    }
    // An HTTPRoute that is not served does not make the port shared.
    let mut view = echo_view("", &[("HTTPRoute", OLD), ("GRPCRoute", NEW)]);
    let web = Arc::make_mut(&mut view.routes[0]);
    web.spec.hostnames = Some(vec!["not a host".to_owned()]);
    let o = translate(&view, "default", "gw");
    assert_eq!(
        parent_conditions(&o, "default", "web")[0],
        "Accepted=False/UnsupportedValue"
    );
    assert_eq!(
        protocols(&o),
        [("default/echo:8080", UpstreamProtocol::Http2)]
    );
}

#[test]
fn f049_both_upstreams_count_towards_the_tenant_budgets() {
    let run = |view: &FixtureView, budgets: serde_json::Value| {
        let policy = serde_json::from_value(serde_json::json!({
            "tenants": [{"id": "acme", "hosts": ["api.example.com"],
                "destinations": {"allowNetworks": ["10.0.0.0/8"]}, "budgets": budgets}]
        }))
        .expect("policy");
        let mut opts = common::options();
        opts.supported_features.push("GRPCRoute".to_owned());
        opts.tenancy = Some(Arc::new(policy));
        let key = ObjectKey {
            namespace: "default".into(),
            name: "gw".into(),
        };
        let o = ferrum_gwapi::translate_gateway(view, &key, &opts);
        // The data plane counts the upstreams again: a published config never exceeds the budget.
        assert_loads(&o, "f049 tenant");
        o
    };
    let quota = "Accepted=False/TenantQuotaExceeded";
    let shared = echo_view("", &[("HTTPRoute", OLD), ("GRPCRoute", NEW)]);

    let o = run(&shared, serde_json::json!({"maxUpstreams": 2}));
    assert_eq!(
        protocols(&o),
        [
            ("acme/default.echo.8080", UpstreamProtocol::Http1),
            ("acme/default.echo.8080.h2c", UpstreamProtocol::Http2),
        ]
    );
    let endpoints = o.config.upstreams[0].endpoints.len();
    assert!(endpoints > 0);

    // One upstream, or the endpoints of one: the older route stays, the newer is refused.
    for budgets in [
        serde_json::json!({"maxUpstreams": 1}),
        serde_json::json!({"maxEndpoints": endpoints}),
    ] {
        let o = run(&shared, budgets.clone());
        assert_eq!(
            parent_conditions(&o, "default", &route_name("rpc"))[0],
            quota
        );
        assert_eq!(
            protocols(&o),
            [("acme/default.echo.8080", UpstreamProtocol::Http1)]
        );
        // The refused HTTPRoute leaves the GRPCRoute the plain id.
        let grpc_first = echo_view("", &[("HTTPRoute", NEW), ("GRPCRoute", OLD)]);
        let o = run(&grpc_first, budgets.clone());
        assert_eq!(parent_conditions(&o, "default", "web")[0], quota);
        assert_eq!(
            protocols(&o),
            [("acme/default.echo.8080", UpstreamProtocol::Http2)]
        );
        // `kubernetes.io/h2c` needs one upstream only.
        let h2c = echo_view(
            ", appProtocol: kubernetes.io/h2c",
            &[("HTTPRoute", OLD), ("GRPCRoute", NEW)],
        );
        let o = run(&h2c, budgets);
        assert_eq!(
            protocols(&o),
            [("acme/default.echo.8080", UpstreamProtocol::Http2)]
        );
    }
}
