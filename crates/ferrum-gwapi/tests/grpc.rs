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

/// An HTTPRoute and a GRPCRoute with a backendRef to the same Service port. `http_first`: the
/// HTTPRoute is the older of the two (it is translated first). Each route uses the Service as a
/// plain backend, as a mirror and as a weighted backend (beside a Service that does not exist).
fn shared_view(app_protocol: Option<&str>, http_first: bool) -> FixtureView {
    let app_protocol = app_protocol.map_or_else(String::new, |p| format!(", appProtocol: {p}"));
    let (http_year, grpc_year) = if http_first {
        (2025, 2026)
    } else {
        (2026, 2025)
    };
    let cluster = format!(
        r#"
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {{name: gw, namespace: app}}
spec:
  gatewayClassName: ferrum
  listeners: [{{name: http, port: 80, protocol: HTTP}}]
---
apiVersion: v1
kind: Service
metadata: {{name: echo, namespace: app}}
spec: {{ports: [{{port: 8080{app_protocol}}}]}}
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {{name: echo-1, namespace: app, labels: {{kubernetes.io/service-name: echo}}}}
addressType: IPv4
ports: [{{name: "", port: 8080, protocol: TCP}}]
endpoints: [{{addresses: ["10.0.0.7"], conditions: {{ready: true}}}}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {{name: web, namespace: app, creationTimestamp: "{http_year}-01-01T00:00:00Z"}}
spec:
  parentRefs: [{{name: gw}}]
  hostnames: [web.test]
  rules:
  - matches: [{{path: {{type: PathPrefix, value: /a}}}}]
    filters: [{{type: RequestMirror, requestMirror: {{backendRef: {{name: echo, port: 8080}}}}}}]
    backendRefs: [{{name: echo, port: 8080}}]
  - matches: [{{path: {{type: PathPrefix, value: /b}}}}]
    backendRefs: [{{name: echo, port: 8080, weight: 3}}, {{name: gone, port: 8080, weight: 1}}]
"#
    );
    let grpc_route = serde_json::from_value(serde_json::json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GRPCRoute",
        "metadata": {"name": "web", "namespace": "app", "generation": 1,
            "creationTimestamp": format!("{grpc_year}-01-01T00:00:00Z")},
        "spec": {"parentRefs": [{"name": "gw"}], "hostnames": ["grpc.test"],
            "rules": [
                {"matches": [{"method": {"service": "pkg.A"}}],
                    "filters": [{"type": "RequestMirror",
                        "requestMirror": {"backendRef": {"name": "echo", "port": 8080}}}],
                    "backendRefs": [{"name": "echo", "port": 8080}]},
                {"matches": [{"method": {"service": "pkg.B"}}],
                    "backendRefs": [{"name": "echo", "port": 8080, "weight": 3},
                        {"name": "gone", "port": 8080, "weight": 1}]}]}
    }));
    let mut view = FixtureView::from_texts(&[], &[cluster]);
    let (lowered, failed) = grpc::translate_grpc_routes(&[Arc::new(grpc_route.expect("route"))]);
    assert!(failed.is_empty(), "{failed:?}");
    view.routes.extend(lowered);
    view
}

fn shared_service(app_protocol: Option<&str>, http_first: bool) -> ferrum_gwapi::GatewayOutcome {
    translate(&shared_view(app_protocol, http_first), "app", "gw")
}

/// The one upstream that `host` uses as its plain backend, mirror and weighted backend.
fn upstream_of<'a>(o: &'a ferrum_gwapi::GatewayOutcome, host: &str) -> &'a ferrum_model::Upstream {
    let mut ids: Vec<&str> = Vec::new();
    for route in o.config.routes.iter().filter(|r| r.host == host) {
        let weighted = route.backends.iter().filter_map(|b| b.upstream.as_deref());
        let mirrors = route.mirrors.iter().map(|m| m.upstream.as_str());
        let plain = Some(route.upstream.as_str()).filter(|id| !id.is_empty());
        ids.extend(plain.into_iter().chain(weighted).chain(mirrors));
    }
    assert_eq!(
        ids.len(),
        3,
        "backend, mirror and weighted backend: {ids:?}"
    );
    ids.dedup();
    assert_eq!(ids.len(), 1, "{host} uses one upstream: {ids:?}");
    let upstream = o.config.upstreams.iter().find(|u| u.id == ids[0]);
    upstream.expect("upstream")
}

// FR-15: a GRPCRoute must not turn the HTTPRoute's backend connections into HTTP/2 (502 from an
// HTTP/1.1 server), nor the HTTPRoute the GRPCRoute's into HTTP/1.1, whichever route is older.
#[test]
fn fr15_http_and_grpc_routes_sharing_a_service_keep_their_own_protocol() {
    let mut configs = Vec::new();
    for http_first in [true, false] {
        for app_protocol in [None, Some("http")] {
            let o = shared_service(app_protocol, http_first);
            let (web, grpc) = (upstream_of(&o, "web.test"), upstream_of(&o, "grpc.test"));
            assert_eq!(web.protocol, UpstreamProtocol::Http1, "{http_first}");
            assert_eq!(grpc.protocol, UpstreamProtocol::Http2, "{http_first}");
            assert_eq!(web.endpoints, grpc.endpoints);
            assert_eq!(web.endpoints.len(), 1);
            configs.push(serde_json::to_value(&o.config.upstreams).expect("json"));
        }
    }
    assert!(
        configs.windows(2).all(|w| w[0] == w[1]),
        "the upstreams do not depend on the order of the routes"
    );
    // appProtocol h2c: both speak HTTP/2 to it and share one upstream.
    for http_first in [true, false] {
        let o = shared_service(Some("kubernetes.io/h2c"), http_first);
        assert_eq!(o.config.upstreams.len(), 1);
        for host in ["web.test", "grpc.test"] {
            assert_eq!(upstream_of(&o, host).protocol, UpstreamProtocol::Http2);
        }
    }
}

// FR-17: the two upstreams of a shared Service port, and the endpoints of each, count towards the
// budgets of the tenant that owns it. At the limit the older route stays and the newer is refused.
#[test]
fn fr17_k8s_both_upstreams_of_a_shared_service_count_towards_the_tenant_budgets() {
    const HTTP: (&str, UpstreamProtocol) = ("acme/app.echo.8080", UpstreamProtocol::Http1);
    const GRPC: (&str, UpstreamProtocol) = ("acme/app.echo.8080-h2c", UpstreamProtocol::Http2);
    let run = |app_protocol: Option<&str>, http_first: bool, budgets: &serde_json::Value| {
        let mut view = shared_view(app_protocol, http_first);
        let labels = view.namespaces.entry("app".to_owned()).or_default();
        labels.insert("ferrum.io/tenant".to_owned(), "acme".to_owned());
        let policy = serde_json::from_value(serde_json::json!({
            "tenants": [{"id": "acme", "hosts": ["web.test", "grpc.test"],
                "destinations": {"allowNetworks": ["10.0.0.0/8"]}, "budgets": budgets}]
        }));
        let mut opts = common::options();
        opts.supported_features.push("GRPCRoute".to_owned());
        opts.tenancy = Some(Arc::new(policy.expect("policy")));
        let gateway = ObjectKey {
            namespace: "app".into(),
            name: "gw".into(),
        };
        let o = ferrum_gwapi::translate_gateway(&view, &gateway, &opts);
        // The data plane counts again: a published config never exceeds the budget.
        assert_loads(&o, "tenant budgets");
        let accepted = |name: &str| parent_conditions(&o, "app", name)[0].clone();
        let upstreams = o.config.upstreams.iter();
        let upstreams: Vec<_> = upstreams.map(|u| (u.id.clone(), u.protocol)).collect();
        (accepted("web"), accepted(&route_name("web")), upstreams)
    };
    let ids = |expected: &[(&str, UpstreamProtocol)]| -> Vec<_> {
        let expected = expected.iter();
        expected.map(|(id, p)| ((*id).to_owned(), *p)).collect()
    };
    let (ok, quota) = (
        "Accepted=True/Accepted",
        "Accepted=False/TenantQuotaExceeded",
    );

    // The Service has one endpoint.
    for budget in ["maxUpstreams", "maxEndpoints"] {
        let (one, two) = (
            serde_json::json!({ budget: 1 }),
            serde_json::json!({ budget: 2 }),
        );
        for http_first in [true, false] {
            let (web, grpc, upstreams) = run(None, http_first, &two);
            assert_eq!((web.as_str(), grpc.as_str()), (ok, ok), "{two}");
            assert_eq!(upstreams, ids(&[HTTP, GRPC]));

            let (web, grpc, upstreams) = run(None, http_first, &one);
            let (expected, left) = if http_first {
                ((ok, quota), HTTP)
            } else {
                ((quota, ok), GRPC)
            };
            assert_eq!((web.as_str(), grpc.as_str()), expected, "{one}");
            assert_eq!(upstreams, ids(&[left]));

            // `kubernetes.io/h2c` needs one upstream only.
            let (web, grpc, upstreams) = run(Some("kubernetes.io/h2c"), http_first, &one);
            assert_eq!((web.as_str(), grpc.as_str()), (ok, ok), "{one}");
            assert_eq!(upstreams, ids(&[(HTTP.0, UpstreamProtocol::Http2)]));
        }
    }
}
