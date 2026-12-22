//! JWT authentication on Kubernetes Gateways (ADR 0009): a bound route object is authenticated on
//! every compiled route and every Gateway, or not served; everything else is byte-identical.

mod common;

use std::sync::Arc;

use common::*;
use ferrum_config::TargetKind;
use ferrum_gwapi::grpc::{self, GRPCRoute};
use ferrum_gwapi::{
    GatewayOutcome, JwtBinding, JwtPolicy, JwtPolicyEntry, ObjectKey, Options, TargetRef,
    translate_gateway,
};
use ferrum_k8s_contract::Asset;
use ferrum_model::{Config, JwksConfig, JwtAlgorithm, JwtAuth, PreAuthRateLimit, Route};
use serde_json::{Value, json};

/// `shop/orders` (HTTPRoute): two hosts, two matches, a redirect rule, attached to `public` and
/// `internal`. `shop/orders` (GRPCRoute) and `shop/catalog` (HTTPRoute) on `public`.
const CLUSTER: &str = r#"
apiVersion: v1
kind: Namespace
metadata: {name: infra}
---
apiVersion: v1
kind: Namespace
metadata: {name: shop}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: infra}
spec:
  gatewayClassName: ferrum
  listeners:
  - {name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
  - {name: alt, port: 8080, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: internal, namespace: infra}
spec:
  gatewayClassName: ferrum
  listeners:
  - {name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
---
apiVersion: v1
kind: Service
metadata: {name: backend, namespace: shop}
spec: {ports: [{name: http, port: 80, targetPort: 8080}]}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: orders, namespace: shop, creationTimestamp: "2026-01-01T00:00:00Z"}
spec:
  parentRefs: [{name: public, namespace: infra}, {name: internal, namespace: infra}]
  hostnames: [api.example.com, shop.example.com]
  rules:
  - matches: [{path: {type: PathPrefix, value: /orders}}, {path: {type: Exact, value: /new}, method: POST}]
    backendRefs: [{name: backend, port: 80}]
  - matches: [{path: {type: PathPrefix, value: /old}}]
    filters: [{type: RequestRedirect, requestRedirect: {hostname: new.example.com, statusCode: 301}}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: catalog, namespace: shop, creationTimestamp: "2026-01-02T00:00:00Z"}
spec:
  parentRefs: [{name: public, namespace: infra}]
  hostnames: [catalog.example.com]
  rules:
  - backendRefs: [{name: backend, port: 80}]
"#;

const GRPC_ORDERS: &str = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: GRPCRoute
metadata: {name: orders, namespace: shop, creationTimestamp: "2026-01-03T00:00:00Z"}
spec:
  parentRefs: [{name: public, namespace: infra}]
  hostnames: [grpc.example.com]
  rules:
  - backendRefs: [{name: backend, port: 80}]
"#;

fn view() -> FixtureView {
    let mut view = FixtureView::from_texts(&[], &[CLUSTER.to_owned()]);
    let docs: Vec<Value> = serde_saphyr::from_multiple(GRPC_ORDERS).expect("yaml");
    let grpc: Vec<Arc<GRPCRoute>> = docs
        .into_iter()
        .map(|d| {
            let mut r: GRPCRoute = serde_json::from_value(d).expect("GRPCRoute");
            r.metadata.generation.get_or_insert(1);
            Arc::new(r)
        })
        .collect();
    let (lowered, failed) = grpc::translate_grpc_routes(&grpc);
    assert!(failed.is_empty(), "{failed:?}");
    view.routes.extend(lowered);
    view
}

fn target(kind: TargetKind, name: &str) -> TargetRef {
    TargetRef {
        kind,
        key: ObjectKey {
            namespace: "shop".into(),
            name: name.into(),
        },
    }
}

fn auth(jwks: JwksConfig) -> JwtAuth {
    JwtAuth {
        issuers: vec!["https://idp.example.com".into()],
        audiences: vec!["shop".into()],
        algorithms: vec![JwtAlgorithm::RS256],
        jwks: Some(jwks),
        hmac_secret_file: None,
        clock_skew_secs: 60,
        required_claims: vec![],
        token_source: Default::default(),
        pre_auth_rate_limit: None,
    }
}

fn entry(name: &str, targets: Vec<TargetRef>) -> JwtPolicyEntry {
    JwtPolicyEntry {
        name: name.into(),
        targets,
        auth: auth(JwksConfig::from_url("https://idp.example.com/jwks.json")),
        jwks: None,
    }
}

fn policy(policies: Vec<JwtPolicyEntry>) -> JwtPolicy {
    let policy = JwtPolicy { policies };
    policy.validate().expect("valid policy");
    policy
}

fn run(view: &FixtureView, gw: &str, opts: &Options) -> GatewayOutcome {
    let key = ObjectKey {
        namespace: "infra".into(),
        name: gw.into(),
    };
    translate_gateway(view, &key, opts)
}

fn with(policy: JwtPolicy) -> Options {
    Options {
        jwt: Some(Arc::new(policy)),
        supported_features: vec!["GRPCRoute".into()],
        ..options()
    }
}

fn plain() -> Options {
    Options {
        jwt: None,
        ..with(JwtPolicy::default())
    }
}

fn bytes(config: &Config) -> String {
    serde_json::to_string(config).expect("json")
}

fn host_is(route: &Route, hosts: &[&str]) -> bool {
    hosts.contains(&route.host.as_str())
}

const ORDERS_HOSTS: [&str; 2] = ["api.example.com", "shop.example.com"];

fn accepted(out: &GatewayOutcome, name: &str) -> (bool, String, String) {
    let status = out.routes.iter().find(|r| r.route.name == name);
    let c = &status.expect("route status").parents[0].conditions[0];
    assert_eq!(c.type_, "Accepted");
    (c.status, c.reason.clone(), c.message.clone())
}

#[test]
fn fr12_every_compiled_route_of_a_bound_object_is_authenticated_on_every_gateway() {
    let view = view();
    let opts = with(policy(vec![entry(
        "shop",
        vec![target(TargetKind::HttpRoute, "orders")],
    )]));
    for (gw, compiled) in [("public", 2 * 3 * 2), ("internal", 3 * 2)] {
        let out = run(&view, gw, &opts);
        let bound: Vec<&Route> = out
            .config
            .routes
            .iter()
            .filter(|r| host_is(r, &ORDERS_HOSTS))
            .collect();
        assert_eq!(bound.len(), compiled, "{gw}: ports x matches x hosts");
        assert!(
            bound.iter().any(|r| r.redirect.is_some()),
            "redirect rules are covered too"
        );
        for route in bound {
            let jwt = route.auth.as_ref().and_then(|a| a.jwt.as_ref());
            assert_eq!(
                jwt,
                Some(&auth(JwksConfig::from_url(
                    "https://idp.example.com/jwks.json"
                )))
            );
        }
        assert!(
            out.config
                .routes
                .iter()
                .filter(|r| !host_is(r, &ORDERS_HOSTS))
                .all(|r| r.auth.is_none()),
            "{gw}: the GRPCRoute of the same name and other routes are not bound"
        );
        assert_eq!(
            out.jwt_bindings,
            vec![JwtBinding {
                target: 0,
                route: ObjectKey {
                    namespace: "shop".into(),
                    name: "orders".into()
                },
                emitted: true
            }]
        );
        assert!(accepted(&out, "orders").0);
        ferrum_config::validate(&out.config).expect("the pods accept the config");
    }
}

#[test]
fn fr12_grpc_routes_are_bound_by_their_own_kind() {
    let opts = with(policy(vec![entry(
        "grpc",
        vec![target(TargetKind::GrpcRoute, "orders")],
    )]));
    let out = run(&view(), "public", &opts);
    let (grpc, other): (Vec<&Route>, Vec<&Route>) = out
        .config
        .routes
        .iter()
        .partition(|r| r.host == "grpc.example.com");
    assert!(!grpc.is_empty());
    assert!(grpc.iter().all(|r| r.auth.is_some()));
    assert!(other.iter().all(|r| r.auth.is_none()));
    assert!(out.jwt_bindings[0].emitted);
}

#[test]
fn fr12_output_is_byte_identical_without_a_bound_route() {
    let view = view();
    let ghost = policy(vec![entry(
        "ghost",
        vec![target(TargetKind::HttpRoute, "no-such-route")],
    )]);
    for gw in ["public", "internal"] {
        let base = run(&view, gw, &plain());
        assert!(base.config.routes.iter().all(|r| r.auth.is_none()));
        for opts in [with(JwtPolicy::default()), with(ghost.clone())] {
            let out = run(&view, gw, &opts);
            assert_eq!(bytes(&out.config), bytes(&base.config));
            assert_eq!(out.assets, base.assets);
            assert_eq!(out.routes, base.routes);
            assert_eq!(out.listener_hash, base.listener_hash);
            assert!(out.jwt_bindings.is_empty());
        }
    }
}

#[test]
fn fr12_only_auth_differs_for_a_bound_route() {
    let view = view();
    let opts = with(policy(vec![entry(
        "shop",
        vec![target(TargetKind::HttpRoute, "orders")],
    )]));
    let base = run(&view, "public", &plain());
    let mut out = run(&view, "public", &opts);
    assert_eq!(
        out.listener_hash, base.listener_hash,
        "enabling a policy never restarts the data plane"
    );
    for route in &mut out.config.routes {
        route.auth = None;
    }
    assert_eq!(bytes(&out.config), bytes(&base.config));
}

#[test]
fn fr12_inline_keys_travel_as_one_asset_and_only_when_used() {
    let asset = Asset::new(br#"{"keys":[]}"#.to_vec());
    let file = format!("assets/{}", asset.id);
    let mut shop = entry(
        "shop",
        vec![
            target(TargetKind::HttpRoute, "orders"),
            target(TargetKind::HttpRoute, "catalog"),
        ],
    );
    shop.auth = auth(JwksConfig::from_file(&file));
    shop.jwks = Some(asset.clone());
    let mut ghost = shop.clone();
    ghost.name = "ghost".into();
    ghost.targets = vec![target(TargetKind::HttpRoute, "ghost")];
    let unused = Asset::new(b"{\"keys\":[1]}".to_vec());
    ghost.auth = auth(JwksConfig::from_file(format!("assets/{}", unused.id)));
    ghost.jwks = Some(unused);
    let out = run(&view(), "public", &with(policy(vec![shop, ghost])));
    assert_eq!(out.assets, vec![asset]);
    let files: std::collections::BTreeSet<_> = out
        .config
        .routes
        .iter()
        .filter_map(|r| r.auth.as_ref()?.jwt.as_ref()?.jwks.as_ref()?.file.clone())
        .collect();
    assert_eq!(files.len(), 1);
    assert!(files.contains(std::path::Path::new(&file)));
    assert_eq!(out.jwt_bindings.len(), 2);
}

/// Delegated mode: the namespace `shop` belongs to `acme`.
fn delegated(policy: JwtPolicy, hosts: &[&str], budgets: Value) -> (FixtureView, Options) {
    let mut view = view();
    view.namespaces
        .get_mut("shop")
        .expect("namespace")
        .insert("ferrum.io/tenant".into(), "acme".into());
    let tenancy = serde_json::from_value(json!({
        "tenants": [{"id": "acme", "hosts": ["*.example.com"], "gateways": ["infra/public", "infra/internal"],
            "destinations": {"allowNetworks": ["10.0.0.0/8"], "jwksHosts": hosts}, "budgets": budgets}],
        "platformNamespaces": ["infra"]
    }))
    .expect("tenancy");
    let opts = Options {
        tenancy: Some(Arc::new(tenancy)),
        ..with(policy)
    };
    (view, opts)
}

/// The tenant's own rules apply to the fetch and the limiter, and a violation refuses the route:
/// it is never emitted without the policy.
#[test]
fn fr12_a_tenant_route_whose_policy_is_not_permitted_is_refused_not_opened() {
    let orders = || vec![target(TargetKind::HttpRoute, "orders")];
    let mut limited = entry("shop", orders());
    limited.auth.pre_auth_rate_limit = Some(PreAuthRateLimit {
        requests_per_second: 5,
        burst: 5,
        max_keys: 1000,
    });
    let idp = ["idp.example.com"];
    // `orders` compiles to six routes on `internal`.
    for (entry, hosts, budgets, expected) in [
        (
            entry("shop", orders()),
            &idp[..],
            json!({"maxJwksUrls": 6}),
            None,
        ),
        (
            entry("shop", orders()),
            &idp[..],
            json!({"maxJwksUrls": 5}),
            Some("JWKS URL budget (5)"),
        ),
        (
            entry("shop", orders()),
            &idp[..],
            json!({}),
            Some("JWKS URL budget (0)"),
        ),
        (
            entry("shop", orders()),
            &["other.example.com"][..],
            json!({"maxJwksUrls": 6}),
            Some("jwksHosts"),
        ),
        (
            limited.clone(),
            &idp[..],
            json!({"maxJwksUrls": 6, "maxRateLimitKeys": 6000}),
            None,
        ),
        (
            limited,
            &idp[..],
            json!({"maxJwksUrls": 6, "maxRateLimitKeys": 5999}),
            Some("rate-limit key budget"),
        ),
    ] {
        let (view, opts) = delegated(policy(vec![entry]), hosts, budgets);
        let out = run(&view, "internal", &opts);
        let (ok, reason, message) = accepted(&out, "orders");
        match expected {
            None => {
                assert!(ok, "{message}");
                assert_eq!(out.config.routes.len(), 6);
                assert!(out.config.routes.iter().all(|r| r.auth.is_some()));
                ferrum_config::validate(&out.config).expect("the pods accept the config");
            }
            Some(text) => {
                assert!(!ok);
                assert_eq!(reason, "TenantQuotaExceeded");
                assert!(message.contains(text), "{message}");
                assert!(out.config.routes.is_empty(), "never served unauthenticated");
            }
        }
        assert_eq!(out.jwt_bindings[0].emitted, expected.is_none());
    }
}

#[test]
fn fr12_document_rules() {
    let orders = target(TargetKind::HttpRoute, "orders");
    let fail = |policies: Vec<JwtPolicyEntry>| {
        let policy = JwtPolicy { policies };
        policy.validate().expect_err("invalid")
    };
    let ok = entry("a", vec![orders.clone()]);
    for (policies, expected) in [
        (vec![entry("Bad", vec![orders.clone()])], "policies[0].name"),
        (vec![entry("a", vec![])], "policies[0].targetRefs:"),
        (
            vec![entry("a", vec![orders.clone(), orders.clone()])],
            "policies[0].targetRefs[1]: duplicate",
        ),
        (
            vec![ok.clone(), entry("b", vec![orders.clone()])],
            "policies[1].targetRefs[0]: the route is already bound by policy \"a\"",
        ),
        (vec![ok.clone(), ok.clone()], "policies[1].name: duplicate"),
    ] {
        let error = fail(policies);
        assert!(error.starts_with(expected), "{error}");
    }
    let edit = |f: &dyn Fn(&mut JwtAuth)| {
        let mut e = ok.clone();
        f(&mut e.auth);
        fail(vec![e])
    };
    assert!(edit(&|a| a.algorithms = vec![JwtAlgorithm::HS256]).contains("HS*"));
    assert!(edit(&|a| a.hmac_secret_file = Some("s".into())).contains("HS*"));
    assert!(edit(&|a| a.issuers.clear()).starts_with("policies[0].issuers"));
    assert!(edit(&|a| a.audiences.clear()).starts_with("policies[0].audiences"));
    assert!(
        edit(&|a| a.jwks = Some(JwksConfig::from_url("http://idp.example.com/jwks")))
            .starts_with("policies[0].jwks.url")
    );
    // the same name under both kinds is two targets
    policy(vec![entry(
        "a",
        vec![orders, target(TargetKind::GrpcRoute, "orders")],
    )]);
}
