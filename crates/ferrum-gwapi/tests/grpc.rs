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
