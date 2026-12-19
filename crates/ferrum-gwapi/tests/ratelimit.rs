//! FR-19 distributed rate limits on Kubernetes Gateways (design
//! `docs/distributed-rate-limiting-design.md` sections 7.3, 7.4 and 9): target resolution by
//! original identity, deterministic IDs, `no_backend` refusals, delegated owners, and
//! byte-equivalence of every Gateway without bound targets.
//! Update the golden with `UPDATE_GOLDEN=1 cargo test -p ferrum-gwapi --test ratelimit`.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use common::*;
use ferrum_config::{ConfigErrorKind, TargetKind};
use ferrum_gwapi::grpc::{self, GRPCRoute};
use ferrum_gwapi::{
    ClusterView, GatewayLimits, GatewayOutcome, ObjectKey, Options, PolicyBackend, PolicyBinding,
    PolicyEntry, RateLimitBindings, RateLimitInput, RateLimitPolicy, Readiness, TargetRef,
    TargetState, gateway_limits, translate_gateway_with_rate_limits,
};
use ferrum_model::{Config, DistributedKind, FailureMode, TenancyConfig};
use serde_json::{Value, json};

const T0: &str = "2026-01-01T00:00:00Z";
const T1: &str = "2026-01-02T00:00:00Z";
const T2: &str = "2026-01-03T00:00:00Z";

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

/// Three Gateways in `infra`: `public` (port 80 and a `*.example.com` listener on 8080),
/// `internal` and `other` (no backend entry in the policies below). In `shop`: the HTTPRoute
/// `orders` (two hosts, three rules, a method match, a redirect rule; attached to all three
/// Gateways), the unbound HTTPRoute `catalog`, and a GRPCRoute also named `orders`.
const PLATFORM: &str = r#"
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
  - {name: alt, port: 8080, protocol: HTTP, hostname: "*.example.com", allowedRoutes: {namespaces: {from: All}}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: internal, namespace: infra}
spec:
  gatewayClassName: ferrum
  listeners:
  - {name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: other, namespace: infra}
spec:
  gatewayClassName: ferrum
  listeners:
  - {name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
---
apiVersion: v1
kind: Service
metadata: {name: orders, namespace: shop}
spec: {ports: [{name: http, port: 80, targetPort: 8080}]}
---
apiVersion: v1
kind: Service
metadata: {name: catalog, namespace: shop}
spec: {ports: [{name: http, port: 80, targetPort: 8080}]}
---
apiVersion: v1
kind: Service
metadata: {name: orders-grpc, namespace: shop}
spec: {ports: [{name: grpc, port: 50051, targetPort: 50051}]}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: orders, namespace: shop, creationTimestamp: "2026-01-01T00:00:00Z"}
spec:
  parentRefs: [{name: public, namespace: infra}, {name: internal, namespace: infra}, {name: other, namespace: infra}]
  hostnames: [api.example.com, shop.example.com]
  rules:
  - matches: [{path: {type: PathPrefix, value: /orders}}, {path: {type: Exact, value: /orders/new}, method: POST}]
    backendRefs: [{name: orders, port: 80}]
  - matches: [{path: {type: PathPrefix, value: /v2}, method: GET}]
    backendRefs: [{name: orders, port: 80}]
  - matches: [{path: {type: PathPrefix, value: /old}}]
    filters: [{type: RequestRedirect, requestRedirect: {hostname: new.example.com, statusCode: 301}}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: catalog, namespace: shop, creationTimestamp: "2026-01-02T00:00:00Z"}
spec:
  parentRefs: [{name: public, namespace: infra}, {name: other, namespace: infra}]
  hostnames: [catalog.example.com]
  rules:
  - backendRefs: [{name: catalog, port: 80}]
"#;

const GRPC_ORDERS: &str = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: GRPCRoute
metadata: {name: orders, namespace: shop, creationTimestamp: "2026-01-03T00:00:00Z"}
spec:
  parentRefs: [{name: public, namespace: infra}]
  hostnames: [grpc.example.com]
  rules:
  - matches: [{method: {service: shop.Orders, method: Get}}]
    backendRefs: [{name: orders-grpc, port: 50051}]
"#;

fn platform_view() -> FixtureView {
    let mut view = FixtureView::from_texts(&[], &[PLATFORM.to_owned()]);
    add_grpc(&mut view, GRPC_ORDERS);
    view
}

fn add_grpc(view: &mut FixtureView, text: &str) {
    let docs: Vec<Value> = serde_saphyr::from_multiple(text).expect("parse yaml");
    let parsed: Vec<Arc<GRPCRoute>> = docs
        .into_iter()
        .map(|d| {
            let mut r: GRPCRoute = serde_json::from_value(d).expect("GRPCRoute");
            r.metadata.generation.get_or_insert(1);
            Arc::new(r)
        })
        .collect();
    let (lowered, failed) = grpc::translate_grpc_routes(&parsed);
    assert!(failed.is_empty(), "{failed:?}");
    view.routes.extend(lowered);
}

fn grpc_options() -> Options {
    let mut opts = options();
    opts.supported_features.push("GRPCRoute".to_owned());
    opts
}

fn key(ns: &str, name: &str) -> ObjectKey {
    ObjectKey {
        namespace: ns.into(),
        name: name.into(),
    }
}

fn backend(ns: &str, name: &str) -> PolicyBackend {
    let mut b = PolicyBackend::new(
        key(ns, name),
        &format!("redis-{name}-v1"),
        "prod-eu1",
        "redis-primary.cache.svc.cluster.local:6380",
    );
    b.backend.timeout_ms = 40;
    b
}

fn target(kind: TargetKind, ns: &str, name: &str) -> TargetRef {
    TargetRef {
        kind,
        key: key(ns, name),
    }
}

fn route_policy(name: &str, refs: Vec<TargetRef>) -> PolicyEntry {
    PolicyEntry {
        name: name.into(),
        binding: PolicyBinding::Routes(refs),
        requests_per_second: 100,
        burst: 200,
        generation: 1,
        failure_mode: FailureMode::Closed,
    }
}

fn tenant_policy(name: &str, tenant: &str) -> PolicyEntry {
    PolicyEntry {
        name: name.into(),
        binding: PolicyBinding::Tenant(tenant.into()),
        requests_per_second: 1000,
        burst: 2000,
        generation: 3,
        failure_mode: FailureMode::Open,
    }
}

/// `orders` on both kinds plus a target that matches nothing; backends for `public` and
/// `internal` only.
fn platform_policy() -> RateLimitPolicy {
    let policy = RateLimitPolicy {
        backends: vec![backend("infra", "public"), backend("infra", "internal")],
        policies: vec![
            route_policy(
                "orders",
                vec![
                    target(TargetKind::HttpRoute, "shop", "orders"),
                    target(TargetKind::GrpcRoute, "shop", "orders"),
                ],
            ),
            route_policy(
                "ghost",
                vec![target(TargetKind::HttpRoute, "shop", "ghost")],
            ),
        ],
    };
    policy.validate().expect("valid policy");
    policy
}

struct Run {
    outcome: GatewayOutcome,
    bindings: RateLimitBindings,
    limits: GatewayLimits,
}

impl Run {
    /// The config as the controller would publish it.
    fn published(&self) -> Config {
        let mut config = self.outcome.config.clone();
        self.limits.apply(&mut config).expect("valid candidate");
        config
    }
    fn state(&self, id: &str) -> Option<TargetState> {
        self.limits
            .targets
            .iter()
            .find(|t| t.id == id)
            .map(|t| t.state)
    }
}

fn run(
    view: &FixtureView,
    opts: &Options,
    policy: &RateLimitPolicy,
    secret_present: bool,
    gw: (&str, &str),
) -> Run {
    let gw = key(gw.0, gw.1);
    let input = RateLimitInput {
        policy,
        backend_secret_present: secret_present,
    };
    let (outcome, bindings) = translate_gateway_with_rate_limits(view, &gw, opts, &input);
    let limits = gateway_limits(policy, &gw, &bindings, &outcome.config, Readiness::Ready);
    Run {
        outcome,
        bindings,
        limits,
    }
}

fn plain(view: &FixtureView, opts: &Options, gw: (&str, &str)) -> GatewayOutcome {
    ferrum_gwapi::translate_gateway(view, &key(gw.0, gw.1), opts)
}

fn bytes(config: &Config) -> Vec<u8> {
    serde_json::to_vec(config).expect("serialize")
}

/// Everything observable of an outcome (config bytes, assets, hash, statuses, deps).
fn fingerprint(o: &GatewayOutcome) -> Value {
    json!({
        "summary": summarize(o),
        "config": serde_json::to_value(&o.config).unwrap(),
        "assets": o.assets.iter().map(|a| a.id.clone()).collect::<Vec<_>>(),
        "listenerHash": o.listener_hash,
        "routes": o.routes.iter().map(|r| format!("{:?}", r)).collect::<Vec<_>>(),
        "deps": format!("{:?}", o.deps),
        "excluded": o.tenant_excluded,
    })
}

fn accepted(o: &GatewayOutcome, ns: &str, name: &str) -> Vec<(bool, String, String)> {
    o.routes
        .iter()
        .filter(|r| r.route.namespace == ns && r.route.name == name)
        .flat_map(|r| &r.parents)
        .flat_map(|p| p.conditions.iter().filter(|c| c.type_ == "Accepted"))
        .map(|c| (c.status, c.reason.clone(), c.message.clone()))
        .collect()
}

fn ids_with_prefix(config: &Config, prefix: &str, redirects: bool) -> Vec<String> {
    config
        .routes
        .iter()
        .filter(|r| r.id.starts_with(prefix) && (redirects || r.redirect.is_none()))
        .map(|r| r.id.clone())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Platform mode (tenancy off)
// ---------------------------------------------------------------------------------------------

#[test]
fn fr19_one_identity_per_target_across_rules_methods_hosts_and_listeners() {
    let view = platform_view();
    let opts = grpc_options();
    let policy = platform_policy();
    let r = run(&view, &opts, &policy, true, ("infra", "public"));
    let config = r.published();
    let entries: Vec<(&str, DistributedKind, Option<&str>)> = config
        .distributed_rate_limits
        .iter()
        .map(|l| (l.id.as_str(), l.kind, l.owner.as_deref()))
        .collect();
    assert_eq!(
        entries,
        vec![
            ("orders/httproute/shop/orders", DistributedKind::Route, None),
            ("orders/grpcroute/shop/orders", DistributedKind::Route, None),
        ]
    );
    // Every compiled route of the HTTPRoute except the redirect rule, in config order: 3 matches
    // x 2 hosts x 2 listeners (ports 80 and 8080).
    let http = &config.distributed_rate_limits[0];
    assert_eq!(http.routes, ids_with_prefix(&config, "shop/orders/", false));
    assert_eq!(http.routes.len(), 12);
    assert_eq!(ids_with_prefix(&config, "shop/orders/", true).len(), 16);
    for want in [
        "shop/orders/r0m0/p80/api.example.com",
        "shop/orders/r0m1/p8080/shop.example.com",
        "shop/orders/r1m0/p80/shop.example.com",
    ] {
        assert!(http.routes.iter().any(|id| id == want), "{want}");
    }
    assert!(http.routes.iter().all(|id| !id.contains("/r2m")));
    // The GRPCRoute of the same name is a distinct target with its own routes.
    let grpc = &config.distributed_rate_limits[1];
    assert_eq!(
        grpc.routes,
        ids_with_prefix(&config, "shop/grpcroute_orders/", false)
    );
    assert_eq!(grpc.routes.len(), 2);
    assert!(http.routes.iter().all(|id| !grpc.routes.contains(id)));
    assert_eq!(
        (grpc.requests_per_second, grpc.burst, grpc.generation),
        (100, 200, 1)
    );
    assert_eq!(grpc.failure_mode, FailureMode::Closed);
    let backend = config.rate_limit_backend.as_ref().expect("backend");
    assert_eq!(backend.gateway.as_deref(), Some("infra/public"));
    assert_eq!(backend.timeout_ms, 40);
    assert_eq!(
        backend.password_file,
        Path::new("/etc/ferrum/ratelimit-backend/password")
    );
    // The candidate is what the data plane validates; the full validator refuses it in this
    // build (RL-01 activation guard) as unsupported, never as accepted-and-skipped.
    ferrum_config::validate_distributed(&config).expect("valid distributed fields");
    let err = ferrum_config::validate(&config).expect_err("activation guard");
    assert_eq!(err.kind(), ConfigErrorKind::Unsupported, "{err}");
    // The unmatched target produces nothing on any Gateway.
    assert_eq!(r.state("ghost/httproute/shop/ghost"), None);
    assert_eq!(r.limits.count(TargetState::Active), 2);
}

#[test]
fn fr19_bound_gateway_keeps_every_compiled_route_byte_for_byte() {
    let view = platform_view();
    let opts = grpc_options();
    let policy = platform_policy();
    for gw in [("infra", "public"), ("infra", "internal")] {
        let r = run(&view, &opts, &policy, true, gw);
        let old = plain(&view, &opts, gw);
        // Translation output (routes, owners, order, statuses) is unchanged; only the two new
        // fields are added after the lookup.
        assert_eq!(fingerprint(&r.outcome), fingerprint(&old), "{gw:?}");
        let mut published = r.published();
        assert!(!published.distributed_rate_limits.is_empty());
        published.rate_limit_backend = None;
        published.distributed_rate_limits.clear();
        assert_eq!(bytes(&published), bytes(&old.config), "{gw:?}");
    }
}

#[test]
fn fr19_translation_is_deterministic() {
    let opts = grpc_options();
    let policy = platform_policy();
    let render = || {
        let view = platform_view();
        ["public", "internal", "other"]
            .iter()
            .map(|gw| {
                let r = run(&view, &opts, &policy, true, ("infra", gw));
                let mut text = bytes(&r.outcome.config);
                text.extend(format!("{:?}{:?}", r.bindings, r.limits).bytes());
                text.extend(bytes(&r.published()));
                text
            })
            .collect::<Vec<_>>()
    };
    let first = render();
    for _ in 0..3 {
        assert_eq!(render(), first);
    }
}

#[test]
fn fr19_golden_kubernetes_translation() {
    let view = platform_view();
    let opts = grpc_options();
    let policy = platform_policy();
    let mut doc = serde_json::Map::new();
    for (gw, secret) in [("public", true), ("internal", false), ("other", true)] {
        let r = run(&view, &opts, &policy, secret, ("infra", gw));
        let config = r.published();
        doc.insert(
            format!("infra/{gw} (backend Secret present: {secret})"),
            json!({
                "rateLimitBackend": config.rate_limit_backend,
                "distributedRateLimits": config.distributed_rate_limits,
                "targets": r.limits.targets.iter().map(|t| json!({
                    "index": t.index, "id": t.id, "owner": t.owner, "state": t.state.as_str(),
                    "routes": t.routes, "message": t.message,
                })).collect::<Vec<_>>(),
                "ordersAccepted": accepted(&r.outcome, "shop", "orders"),
                "catalogAccepted": accepted(&r.outcome, "shop", "catalog"),
                "compiledRoutes": config.routes.iter().map(|r| r.id.clone()).collect::<Vec<_>>(),
            }),
        );
    }
    let text = serde_json::to_string_pretty(&Value::Object(doc)).unwrap() + "\n";
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/fr19-ratelimit.json");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, &text).unwrap();
        return;
    }
    let want = std::fs::read_to_string(&path).expect("golden");
    assert_eq!(text, want, "golden {} differs", path.display());
}

#[test]
fn fr19_route_on_a_gateway_without_backend_is_refused_never_served_unlimited() {
    let view = platform_view();
    let opts = grpc_options();
    let policy = platform_policy();
    let want_message = "distributed rate limit \"orders\" has no backend on this Gateway";
    // `other` has no backend entry; `internal` has one but its Secret is missing.
    for (gw, secret) in [("other", true), ("internal", false)] {
        let r = run(&view, &opts, &policy, secret, ("infra", gw));
        let old = plain(&view, &opts, ("infra", gw));
        assert_eq!(
            accepted(&r.outcome, "shop", "orders"),
            vec![(
                false,
                "UnsupportedValue".to_owned(),
                want_message.to_owned()
            )],
            "{gw}"
        );
        assert!(ids_with_prefix(&r.outcome.config, "shop/orders/", true).is_empty());
        assert_eq!(
            r.state("orders/httproute/shop/orders"),
            Some(TargetState::NoBackend)
        );
        assert!(r.limits.limits.is_empty() && r.limits.backend.is_none());
        let config = r.published();
        assert!(config.rate_limit_backend.is_none());
        // Other routes of the Gateway are untouched.
        let others = |c: &Config| -> Vec<Vec<u8>> {
            c.routes
                .iter()
                .filter(|r| !r.id.starts_with("shop/orders/"))
                .map(|r| serde_json::to_vec(r).unwrap())
                .collect()
        };
        assert_eq!(others(&config), others(&old.config), "{gw}");
        assert_eq!(
            accepted(&r.outcome, "shop", "catalog"),
            accepted(&old, "shop", "catalog")
        );
        let listener = |o: &GatewayOutcome| o.gateway.listeners[0].attached_routes;
        assert_eq!(listener(&r.outcome), listener(&old) - 1, "{gw}");
    }
}

#[test]
fn fr19_gateways_without_bound_targets_are_byte_identical() {
    // A policy with backends everywhere and targets nowhere in the conformance scenarios.
    let policy = |gateways: &[ObjectKey]| RateLimitPolicy {
        backends: gateways
            .iter()
            .map(|g| {
                PolicyBackend::new(
                    g.clone(),
                    "redis-v1",
                    "prod-eu1",
                    "redis.cache.svc.cluster.local:6380",
                )
            })
            .collect(),
        policies: vec![
            route_policy(
                "orders",
                vec![target(TargetKind::HttpRoute, "shop", "orders")],
            ),
            tenant_policy("acme-total", "acme"),
        ],
    };
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/conformance-v1.7.0");
    let mut scenarios: Vec<String> = std::fs::read_dir(&golden)
        .expect("golden dir")
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            e.file_name()
                .to_str()?
                .strip_suffix(".json")
                .map(str::to_owned)
        })
        .filter(|name| testdata.join(format!("{name}.yaml")).exists())
        .collect();
    scenarios.sort();
    assert!(scenarios.len() > 40, "{scenarios:?}");
    let opts = options();
    let mut compared = 0;
    for name in &scenarios {
        let view = FixtureView::load(&format!("{name}.yaml"));
        let mut gateways: BTreeSet<ObjectKey> = view.scenario_gateways.iter().cloned().collect();
        for route in &view.routes {
            let rns = route.metadata.namespace.clone().unwrap_or_default();
            for parent in route.spec.parent_refs.iter().flatten() {
                gateways.insert(key(
                    &parent.namespace.clone().unwrap_or_else(|| rns.clone()),
                    &parent.name,
                ));
            }
        }
        let gateways: Vec<ObjectKey> = gateways
            .into_iter()
            .filter(|g| view.gateway(g).is_some())
            .collect();
        let policy = policy(&gateways);
        for gw in &gateways {
            for secret in [true, false] {
                let input = RateLimitInput {
                    policy: &policy,
                    backend_secret_present: secret,
                };
                let (outcome, bindings) =
                    translate_gateway_with_rate_limits(&view, gw, &opts, &input);
                let old = ferrum_gwapi::translate_gateway(&view, gw, &opts);
                assert_eq!(fingerprint(&outcome), fingerprint(&old), "{name} {gw:?}");
                let limits =
                    gateway_limits(&policy, gw, &bindings, &outcome.config, Readiness::Ready);
                assert_eq!(limits, GatewayLimits::default(), "{name} {gw:?}");
                let mut config = outcome.config.clone();
                limits.apply(&mut config).expect("nothing to apply");
                assert_eq!(bytes(&config), bytes(&old.config), "{name} {gw:?}");
                compared += 1;
            }
        }
    }
    assert!(compared > 80, "{compared}");
}

#[test]
fn fr19_policy_stays_attached_through_admission_and_overflow() {
    let view = platform_view();
    let opts = grpc_options();
    let policy = platform_policy();
    let r = run(&view, &opts, &policy, true, ("infra", "public"));
    let full = r.limits.clone();
    let lookup = |config: &Config| {
        gateway_limits(
            &policy,
            &key("infra", "public"),
            &r.bindings,
            config,
            Readiness::Ready,
        )
    };
    // Another route object left out by the route or size cap: the entries are unchanged.
    let mut capped = r.outcome.config.clone();
    capped.routes.retain(|x| !x.id.starts_with("shop/catalog/"));
    assert_eq!(lookup(&capped), full);
    // The bound object itself left out: its entry goes, the GRPCRoute's entry is unchanged and
    // no other route is touched.
    let mut capped = r.outcome.config.clone();
    capped.routes.retain(|x| !x.id.starts_with("shop/orders/"));
    let without = lookup(&capped);
    assert_eq!(without.limits.len(), 1);
    assert_eq!(without.limits[0], full.limits[1]);
    assert_eq!(without.state("orders/httproute/shop/orders"), None);
    let mut published = capped.clone();
    without.apply(&mut published).expect("valid");
    assert_eq!(published.routes, capped.routes);
    ferrum_config::validate_distributed(&published).expect("valid after overflow");
    // A partially published object: the bucket covers exactly the published routes.
    let mut partial = r.outcome.config.clone();
    partial.routes.retain(|x| !x.id.contains("/p8080/"));
    let part = lookup(&partial);
    assert_eq!(part.limits[0].routes.len(), 6);
    assert_eq!(
        part.limits[0].routes,
        ids_with_prefix(&partial, "shop/orders/", false)
    );
    // Not rolled out yet: pending, nothing published, routes unchanged.
    let pending = gateway_limits(
        &policy,
        &key("infra", "public"),
        &r.bindings,
        &r.outcome.config,
        Readiness::Pending,
    );
    assert_eq!(pending.count(TargetState::Pending), 2);
    assert!(pending.limits.is_empty() && pending.backend.is_none());
}

trait StateOf {
    fn state(&self, id: &str) -> Option<TargetState>;
}

impl StateOf for GatewayLimits {
    fn state(&self, id: &str) -> Option<TargetState> {
        self.targets.iter().find(|t| t.id == id).map(|t| t.state)
    }
}

#[test]
fn fr19_deleted_and_unattached_targets_leave_other_entries_alone() {
    let opts = grpc_options();
    let policy = platform_policy();
    let before = run(&platform_view(), &opts, &policy, true, ("infra", "public"));
    // Delete the GRPCRoute.
    let view = FixtureView::from_texts(&[], &[PLATFORM.to_owned()]);
    let after = run(&view, &opts, &policy, true, ("infra", "public"));
    assert_eq!(after.limits.limits.len(), 1);
    assert_eq!(after.limits.limits[0], before.limits.limits[0]);
    assert_eq!(after.state("orders/grpcroute/shop/orders"), None);
    let strip = |c: &Config| -> Vec<Vec<u8>> {
        c.routes
            .iter()
            .filter(|r| !r.id.starts_with("shop/grpcroute_orders/"))
            .map(|r| serde_json::to_vec(r).unwrap())
            .collect()
    };
    assert_eq!(strip(&after.outcome.config), strip(&before.outcome.config));
    // A GRPCRoute target only binds the GRPCRoute: the same-name HTTPRoute is unbound.
    let grpc_only = RateLimitPolicy {
        backends: vec![backend("infra", "public")],
        policies: vec![route_policy(
            "rpc",
            vec![target(TargetKind::GrpcRoute, "shop", "orders")],
        )],
    };
    let r = run(
        &platform_view(),
        &opts,
        &grpc_only,
        true,
        ("infra", "public"),
    );
    let ids: Vec<&str> = r.limits.limits.iter().map(|l| l.id.as_str()).collect();
    assert_eq!(ids, vec!["rpc/grpcroute/shop/orders"]);
    // ... and on a Gateway without a backend only the GRPCRoute would be refused (it is not
    // attached there, so nothing is refused at all).
    let r = run(
        &platform_view(),
        &opts,
        &grpc_only,
        true,
        ("infra", "other"),
    );
    assert!(r.bindings.blocked.is_empty());
    assert_eq!(
        fingerprint(&r.outcome),
        fingerprint(&plain(&platform_view(), &opts, ("infra", "other")))
    );
}

// ---------------------------------------------------------------------------------------------
// Delegated tenancy
// ---------------------------------------------------------------------------------------------

/// `infra` is the platform; `ns-acme` belongs to acme, `ns-acme2` to globex (relabeled by the
/// tests), `ns-globex` to globex. Gateway `infra/shared`.
const DELEGATED: &str = r#"
apiVersion: v1
kind: Namespace
metadata: {name: infra}
---
apiVersion: v1
kind: Namespace
metadata: {name: ns-acme, labels: {ferrum.io/tenant: acme}}
---
apiVersion: v1
kind: Namespace
metadata: {name: ns-acme2, labels: {ferrum.io/tenant: globex}}
---
apiVersion: v1
kind: Namespace
metadata: {name: ns-globex, labels: {ferrum.io/tenant: globex}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: shared, namespace: infra}
spec:
  gatewayClassName: ferrum
  listeners:
  - {name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
"#;

fn svc(ns: &str, name: &str) -> String {
    format!(
        "---\napiVersion: v1\nkind: Service\nmetadata: {{name: {name}, namespace: {ns}}}\nspec: {{ports: [{{name: http, port: 80, targetPort: 8080}}]}}\n"
    )
}

fn tenant_route(ns: &str, name: &str, hosts: &[&str], ts: &str) -> String {
    format!(
        "---\napiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {{name: {name}, namespace: {ns}, creationTimestamp: \"{ts}\"}}\nspec:\n  parentRefs: [{{name: shared, namespace: infra}}]\n  hostnames: [{}]\n  rules:\n  - matches: [{{path: {{type: PathPrefix, value: /a}}}}, {{path: {{type: PathPrefix, value: /b}}}}]\n    backendRefs: [{{name: web, port: 80}}]\n",
        hosts.join(", ")
    )
}

fn delegated_view() -> FixtureView {
    let parts = [
        DELEGATED.to_owned(),
        svc("ns-acme", "web"),
        svc("ns-acme2", "web"),
        svc("ns-globex", "web"),
        tenant_route(
            "ns-acme",
            "web",
            &["web.acme.example.com", "web.globex.example.com"],
            T0,
        ),
        tenant_route(
            "ns-acme2",
            "api",
            &["api.acme.example.com", "api.globex.example.com"],
            T1,
        ),
        tenant_route("ns-globex", "web", &["www.globex.example.com"], T2),
    ];
    FixtureView::from_texts(&[], &[parts.concat()])
}

fn tenancy(max_routes: Option<usize>) -> TenancyConfig {
    let mut acme = json!({"id": "acme", "hosts": ["acme.example.com", "*.acme.example.com"],
        "gateways": ["infra/shared"], "destinations": {"allowNetworks": ["10.0.0.0/8"]}});
    if let Some(n) = max_routes {
        acme["budgets"] = json!({"maxRoutes": n});
    }
    serde_json::from_value(json!({
        "tenants": [acme,
            {"id": "globex", "hosts": ["globex.example.com", "*.globex.example.com"],
             "gateways": ["infra/shared"], "destinations": {"allowNetworks": ["10.0.0.0/8"]}}],
        "platformNamespaces": ["infra"]
    }))
    .expect("tenancy")
}

fn delegated_opts(max_routes: Option<usize>) -> Options {
    Options {
        tenancy: Some(Arc::new(tenancy(max_routes))),
        ..options()
    }
}

fn relabel(view: &mut FixtureView, ns: &str, tenant: Option<&str>) {
    let labels = view.namespaces.get_mut(ns).expect("namespace");
    match tenant {
        Some(t) => labels.insert("ferrum.io/tenant".into(), t.into()),
        None => labels.remove("ferrum.io/tenant"),
    };
}

fn delegated_policy(policies: Vec<PolicyEntry>) -> RateLimitPolicy {
    let policy = RateLimitPolicy {
        backends: vec![backend("infra", "shared")],
        policies,
    };
    policy.validate().expect("valid policy");
    policy
}

const SHARED: (&str, &str) = ("infra", "shared");

#[test]
fn fr19_delegated_owner_follows_the_namespace_and_relabeling_changes_identity() {
    let policy = delegated_policy(vec![route_policy(
        "web",
        vec![target(TargetKind::HttpRoute, "ns-acme", "web")],
    )]);
    let opts = delegated_opts(None);
    let mut view = delegated_view();
    let r = run(&view, &opts, &policy, true, SHARED);
    let config = r.published();
    let [entry] = config.distributed_rate_limits.as_slice() else {
        panic!("one entry: {:?}", config.distributed_rate_limits);
    };
    assert_eq!(entry.id, "web/httproute/ns-acme/web");
    assert_eq!(entry.owner.as_deref(), Some("acme"));
    assert_eq!(
        entry.routes,
        vec![
            "acme/ns-acme/web/r0m0/p80/web.acme.example.com",
            "acme/ns-acme/web/r0m1/p80/web.acme.example.com",
        ]
    );
    // The compiled owner tags are preserved: the entry owner is the routes' tenant tag.
    for id in &entry.routes {
        let route = config.routes.iter().find(|r| &r.id == id).expect("route");
        assert_eq!(route.tenant.as_deref(), Some("acme"));
    }
    ferrum_config::validate_distributed(&config).expect("valid");
    assert_eq!(
        fingerprint(&r.outcome),
        fingerprint(&plain(&view, &opts, SHARED))
    );

    // Relabel to globex: same id, new owner (so a new bucket identity), globex hosts.
    relabel(&mut view, "ns-acme", Some("globex"));
    let r = run(&view, &opts, &policy, true, SHARED);
    let config = r.published();
    let [moved] = config.distributed_rate_limits.as_slice() else {
        panic!("one entry");
    };
    assert_eq!(moved.id, entry.id);
    assert_eq!(moved.owner.as_deref(), Some("globex"));
    assert_eq!(
        moved.routes,
        vec![
            "globex/ns-acme/web/r0m0/p80/web.globex.example.com",
            "globex/ns-acme/web/r0m1/p80/web.globex.example.com",
        ]
    );
    ferrum_config::validate_distributed(&config).expect("valid");

    // Unassigned: the route is not admitted at all, so nothing is served unlimited.
    relabel(&mut view, "ns-acme", None);
    let r = run(&view, &opts, &policy, true, SHARED);
    assert_eq!(
        accepted(&r.outcome, "ns-acme", "web")[0].1,
        "TenantNotPermitted"
    );
    assert!(r.limits.targets.is_empty());
    assert!(
        r.outcome
            .config
            .routes
            .iter()
            .all(|x| !x.id.contains("ns-acme/web/"))
    );
}

#[test]
fn fr19_tenant_budget_covers_the_tenant_and_conflicts_are_refused() {
    let opts = delegated_opts(None);
    let mut view = delegated_view();
    relabel(&mut view, "ns-acme2", Some("acme"));
    let tenant_only = delegated_policy(vec![tenant_policy("acme-total", "acme")]);
    let r = run(&view, &opts, &tenant_only, true, SHARED);
    let config = r.published();
    let [entry] = config.distributed_rate_limits.as_slice() else {
        panic!("one entry");
    };
    assert_eq!(
        (entry.id.as_str(), entry.kind, entry.owner.as_deref()),
        ("acme-total/tenant", DistributedKind::Tenant, Some("acme"))
    );
    assert!(entry.routes.is_empty());
    ferrum_config::validate_distributed(&config).expect("valid");
    assert_eq!(
        fingerprint(&r.outcome),
        fingerprint(&plain(&view, &opts, SHARED))
    );

    // A route policy on one of acme's routes meets the tenant budget: that route is refused
    // (never served under only one of the two), the budget still covers acme's other route.
    let both = delegated_policy(vec![
        route_policy(
            "api",
            vec![target(TargetKind::HttpRoute, "ns-acme2", "api")],
        ),
        tenant_policy("acme-total", "acme"),
    ]);
    let r = run(&view, &opts, &both, true, SHARED);
    let refused = accepted(&r.outcome, "ns-acme2", "api");
    assert!(!refused[0].0);
    assert_eq!(refused[0].1, "UnsupportedValue");
    assert!(
        refused[0].2.contains("\"api\"") && refused[0].2.contains("\"acme-total\""),
        "{}",
        refused[0].2
    );
    assert_eq!(
        r.state("api/httproute/ns-acme2/api"),
        Some(TargetState::Invalid)
    );
    assert_eq!(r.state("acme-total/tenant"), Some(TargetState::Active));
    let config = r.published();
    assert_eq!(config.distributed_rate_limits.len(), 1);
    ferrum_config::validate_distributed(&config).expect("valid");
    let old = plain(&view, &opts, SHARED);
    let keep = |c: &Config| -> Vec<Vec<u8>> {
        c.routes
            .iter()
            .filter(|x| !x.id.contains("/ns-acme2/api/"))
            .map(|x| serde_json::to_vec(x).unwrap())
            .collect()
    };
    assert_eq!(keep(&config), keep(&old.config));
}

#[test]
fn fr19_privilege_change_cannot_silently_strip_enforcement() {
    let policy = delegated_policy(vec![
        route_policy(
            "api",
            vec![target(TargetKind::HttpRoute, "ns-acme2", "api")],
        ),
        tenant_policy("acme-total", "acme"),
    ]);
    let opts = delegated_opts(None);
    let mut view = delegated_view();
    // ns-acme2 belongs to globex: the route policy applies alone.
    let r = run(&view, &opts, &policy, true, SHARED);
    assert_eq!(
        r.state("api/httproute/ns-acme2/api"),
        Some(TargetState::Active)
    );
    assert_eq!(r.state("acme-total/tenant"), Some(TargetState::Active));
    // Moving the namespace into acme (which has a budget) refuses the route instead of
    // silently enforcing only one of the two limits.
    relabel(&mut view, "ns-acme2", Some("acme"));
    let r = run(&view, &opts, &policy, true, SHARED);
    assert_eq!(
        r.state("api/httproute/ns-acme2/api"),
        Some(TargetState::Invalid)
    );
    assert!(
        r.outcome
            .config
            .routes
            .iter()
            .all(|x| !x.id.contains("/ns-acme2/api/"))
    );
    // Losing the backend Secret refuses every bound route, tenant budget included.
    let r = run(&view, &opts, &policy, false, SHARED);
    assert_eq!(r.state("acme-total/tenant"), Some(TargetState::NoBackend));
    assert_eq!(
        accepted(&r.outcome, "ns-acme", "web")[0],
        (
            false,
            "UnsupportedValue".to_owned(),
            "distributed rate limit \"acme-total\" has no backend on this Gateway".to_owned()
        )
    );
    assert!(r.published().distributed_rate_limits.is_empty());
    // globex is not budgeted and keeps serving.
    assert!(accepted(&r.outcome, "ns-globex", "web")[0].0);
}

#[test]
fn fr19_tenant_route_budget_admission_and_dormant_bindings() {
    // acme may publish one route object's worth (2 compiled routes): the newer acme route is
    // refused by tenancy, so its route policy has no target on the Gateway.
    let policy = delegated_policy(vec![
        route_policy("web", vec![target(TargetKind::HttpRoute, "ns-acme", "web")]),
        route_policy(
            "api",
            vec![target(TargetKind::HttpRoute, "ns-acme2", "api")],
        ),
        tenant_policy("initech-total", "initech"),
    ]);
    let mut view = delegated_view();
    relabel(&mut view, "ns-acme2", Some("acme"));
    let opts = delegated_opts(Some(2));
    let r = run(&view, &opts, &policy, true, SHARED);
    assert_eq!(
        accepted(&r.outcome, "ns-acme2", "api")[0].1,
        "TenantQuotaExceeded"
    );
    assert_eq!(
        r.state("web/httproute/ns-acme/web"),
        Some(TargetState::Active)
    );
    assert_eq!(r.state("api/httproute/ns-acme2/api"), None);
    // A tenant policy for a tenant the tenancy policy does not declare is dormant.
    assert_eq!(r.state("initech-total/tenant"), None);
    ferrum_config::validate_distributed(&r.published()).expect("valid");
    assert_eq!(
        fingerprint(&r.outcome),
        fingerprint(&plain(&view, &opts, SHARED))
    );

    // Tenancy off: tenant budgets are dormant and the output is the v0.3 translation.
    let tenant_only = delegated_policy(vec![tenant_policy("acme-total", "acme")]);
    let off = options();
    let r = run(&view, &off, &tenant_only, true, SHARED);
    assert!(r.limits.targets.is_empty());
    assert_eq!(
        bytes(&r.published()),
        bytes(&plain(&view, &off, SHARED).config)
    );
}

#[test]
fn fr19_unmatched_count_over_gateways() {
    let view = platform_view();
    let opts = grpc_options();
    let policy = platform_policy();
    let mut present = BTreeSet::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for gw in ["public", "internal", "other"] {
        let r = run(&view, &opts, &policy, true, ("infra", gw));
        for (index, state) in r.limits.states() {
            present.insert(index);
            *counts.entry(state.as_str()).or_default() += 1;
        }
    }
    // public: http + grpc active; internal: http active; other: http no_backend.
    assert_eq!(counts, BTreeMap::from([("active", 3), ("no_backend", 1)]));
    assert_eq!(
        ferrum_gwapi::ratelimit::unmatched_count(&policy, &present),
        1
    );
}
