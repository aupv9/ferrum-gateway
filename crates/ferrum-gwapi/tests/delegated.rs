//! Delegated multi-tenancy in the translator (v0.4 design sections 2.3, 5.1, 6, 7, 10): FR-17,
//! F-029, F-030. Every deny assertion has a positive control next to it.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;

use common::*;
use ferrum_gwapi::{GatewayOutcome, ObjectKey, Options};
use ferrum_model::{Config, TenancyConfig};
use proptest::prelude::*;
use serde_json::{Value, json};

const CERT_B64: &str = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t";

/// Namespaces: `infra` platform, `ns-acme` -> acme, `ns-globex` -> globex, `ns-free` unlabeled,
/// `ns-rogue` labelled with an unknown tenant.
const NAMESPACES: &str = r#"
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
metadata: {name: ns-acme2, labels: {ferrum.io/tenant: acme}}
---
apiVersion: v1
kind: Namespace
metadata: {name: ns-globex, labels: {ferrum.io/tenant: globex}}
---
apiVersion: v1
kind: Namespace
metadata: {name: ns-free}
---
apiVersion: v1
kind: Namespace
metadata: {name: ns-rogue, labels: {ferrum.io/tenant: nobody}}
"#;

const SHARED_GW: &str = r#"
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

fn route(ns: &str, name: &str, hosts: &[&str], backend: (&str, &str), ts: &str) -> String {
    route_to(ns, name, hosts, backend, ts, "infra", "shared")
}

fn route_to(
    ns: &str,
    name: &str,
    hosts: &[&str],
    backend: (&str, &str),
    ts: &str,
    gw_ns: &str,
    gw: &str,
) -> String {
    let hostnames = if hosts.is_empty() {
        String::new()
    } else {
        format!("  hostnames: [{}]\n", hosts.join(", "))
    };
    format!(
        "---\napiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {{name: {name}, namespace: {ns}, creationTimestamp: \"{ts}\"}}\nspec:\n  parentRefs: [{{name: {gw}, namespace: {gw_ns}}}]\n{hostnames}  rules:\n  - backendRefs: [{{name: {}, namespace: {}, port: 80}}]\n",
        backend.1, backend.0
    )
}

fn ref_grant(in_ns: &str, from_ns: &str, svc_name: &str) -> String {
    format!(
        "---\napiVersion: gateway.networking.k8s.io/v1beta1\nkind: ReferenceGrant\nmetadata: {{name: allow-{from_ns}, namespace: {in_ns}}}\nspec:\n  from: [{{group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: {from_ns}}}]\n  to: [{{group: \"\", kind: Service, name: {svc_name}}}]\n"
    )
}

fn policy_json(extra: Value) -> Value {
    let mut base = json!({
        "tenants": [
            {"id": "acme", "hosts": ["acme.example.com", "*.acme.example.com"],
             "gateways": ["infra/shared"], "destinations": {"allowNetworks": ["10.0.0.0/8"]}},
            {"id": "globex", "hosts": ["globex.example.com"],
             "gateways": ["infra/shared"], "destinations": {"allowNetworks": ["10.0.0.0/8"]}}
        ],
        "platformNamespaces": ["infra"]
    });
    if let (Some(b), Some(e)) = (base.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            b.insert(k.clone(), v.clone());
        }
    }
    base
}

fn policy(extra: Value) -> TenancyConfig {
    serde_json::from_value(policy_json(extra)).expect("policy")
}

fn scenario(parts: &[String]) -> FixtureView {
    let mut text = String::from(NAMESPACES);
    text.push_str("---\n");
    text.push_str(SHARED_GW);
    for p in parts {
        text.push_str(p);
    }
    FixtureView::from_texts(&[], &[text])
}

fn run(view: &FixtureView, policy: Option<TenancyConfig>) -> GatewayOutcome {
    run_gw(view, policy, "infra", "shared")
}

fn run_gw(
    view: &FixtureView,
    policy: Option<TenancyConfig>,
    ns: &str,
    name: &str,
) -> GatewayOutcome {
    let opts = Options {
        tenancy: policy.map(Arc::new),
        ..options()
    };
    ferrum_gwapi::translate_gateway(
        view,
        &ObjectKey {
            namespace: ns.into(),
            name: name.into(),
        },
        &opts,
    )
}

/// (status, reason) of a condition on the first parent of a route.
fn cond_of(out: &GatewayOutcome, ns: &str, name: &str, ty: &str) -> Option<(bool, String)> {
    out.routes
        .iter()
        .find(|r| r.route.namespace == ns && r.route.name == name)?
        .parents
        .first()?
        .conditions
        .iter()
        .find(|c| c.type_ == ty)
        .map(|c| (c.status, c.reason.clone()))
}

fn accepted(out: &GatewayOutcome, ns: &str, name: &str) -> (bool, String) {
    cond_of(out, ns, name, "Accepted").expect("route has an Accepted condition")
}

fn resolved(out: &GatewayOutcome, ns: &str, name: &str) -> (bool, String) {
    cond_of(out, ns, name, "ResolvedRefs").expect("route has a ResolvedRefs condition")
}

fn emitted_for<'a>(out: &'a GatewayOutcome, ns: &str, name: &str) -> Vec<&'a ferrum_model::Route> {
    out.config
        .routes
        .iter()
        .filter(|r| r.id.contains(&format!("{ns}/{name}/")))
        .collect()
}

const T0: &str = "2026-01-01T00:00:00Z";

// ---------------------------------------------------------------------------------------------
// Identity: namespace -> tenant
// ---------------------------------------------------------------------------------------------

#[test]
fn fr17_k8s_unlabeled_namespace_route_is_not_accepted() {
    let view = scenario(&[
        svc("ns-free", "web"),
        route(
            "ns-free",
            "r",
            &["acme.example.com"],
            ("ns-free", "web"),
            T0,
        ),
        svc("ns-acme", "web"),
        route(
            "ns-acme",
            "r",
            &["acme.example.com"],
            ("ns-acme", "web"),
            T0,
        ),
    ]);
    let out = run(&view, Some(policy(json!({}))));
    assert_eq!(
        accepted(&out, "ns-free", "r"),
        (false, "TenantNotPermitted".into())
    );
    assert!(emitted_for(&out, "ns-free", "r").is_empty());
    // positive control: the labelled namespace of tenant acme is accepted and tagged
    assert_eq!(accepted(&out, "ns-acme", "r"), (true, "Accepted".into()));
    let routes = emitted_for(&out, "ns-acme", "r");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].tenant.as_deref(), Some("acme"));
    assert!(
        routes[0].id.starts_with("acme/ns-acme/r/"),
        "{}",
        routes[0].id
    );
    assert_eq!(
        out.tenant_excluded.get(ferrum_gwapi::UNASSIGNED_TENANT),
        Some(&1)
    );
}

#[test]
fn fr17_k8s_label_naming_an_unknown_tenant_is_unassigned() {
    let view = scenario(&[
        svc("ns-rogue", "web"),
        route(
            "ns-rogue",
            "r",
            &["acme.example.com"],
            ("ns-rogue", "web"),
            T0,
        ),
    ]);
    let out = run(&view, Some(policy(json!({}))));
    assert_eq!(
        accepted(&out, "ns-rogue", "r"),
        (false, "TenantNotPermitted".into())
    );
    assert!(out.config.routes.is_empty());
}

#[test]
fn fr17_k8s_platform_namespace_cannot_be_reassigned_by_label() {
    // `infra` is a platform namespace even when somebody labels it as a tenant.
    let relabelled = NAMESPACES.replace(
        "metadata: {name: infra}",
        "metadata: {name: infra, labels: {ferrum.io/tenant: acme}}",
    );
    let mut text = relabelled;
    text.push_str("---\n");
    text.push_str(SHARED_GW);
    text.push_str(&svc("infra", "status"));
    text.push_str(&route(
        "infra",
        "status",
        &["status.platform.example.com"],
        ("infra", "status"),
        T0,
    ));
    let view = FixtureView::from_texts(&[], &[text]);
    let out = run(&view, Some(policy(json!({}))));
    assert_eq!(accepted(&out, "infra", "status"), (true, "Accepted".into()));
    let routes = emitted_for(&out, "infra", "status");
    assert_eq!(routes.len(), 1);
    assert_eq!(routes[0].tenant, None, "platform routes stay untagged");
    assert!(
        routes[0].id.starts_with("infra/status/"),
        "{}",
        routes[0].id
    );
}

#[test]
fn fr17_k8s_platform_route_cannot_squat_a_tenant_host() {
    let mut parts = vec![
        svc("infra", "status"),
        route(
            "infra",
            "squat",
            &["acme.example.com"],
            ("infra", "status"),
            T0,
        ),
        route(
            "infra",
            "ok",
            &["status.example.org"],
            ("infra", "status"),
            T0,
        ),
    ];
    parts.insert(0, String::new());
    let view = scenario(&parts);
    let out = run(&view, Some(policy(json!({}))));
    assert_eq!(
        accepted(&out, "infra", "squat"),
        (false, "HostNotOwned".into())
    );
    assert_eq!(accepted(&out, "infra", "ok"), (true, "Accepted".into()));
}

// ---------------------------------------------------------------------------------------------
// Attachment
// ---------------------------------------------------------------------------------------------

#[test]
fn fr17_k8s_foreign_gateway_is_tenant_not_permitted() {
    let private = r#"
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: private, namespace: ns-globex}
spec:
  gatewayClassName: ferrum
  listeners:
  - {name: http, port: 8080, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
"#;
    let view = scenario(&[
        private.to_owned(),
        svc("ns-acme", "web"),
        route_to(
            "ns-acme",
            "intruder",
            &["acme.example.com"],
            ("ns-acme", "web"),
            T0,
            "ns-globex",
            "private",
        ),
        svc("ns-globex", "web"),
        route_to(
            "ns-globex",
            "owner",
            &["globex.example.com"],
            ("ns-globex", "web"),
            T0,
            "ns-globex",
            "private",
        ),
    ]);
    let own_gateway_only = policy(json!({"tenants": [
        {"id": "acme", "hosts": ["acme.example.com"], "gateways": ["infra/shared"],
         "destinations": {"allowNetworks": ["10.0.0.0/8"]}},
        {"id": "globex", "hosts": ["globex.example.com"],
         "destinations": {"allowNetworks": ["10.0.0.0/8"]}}
    ]}));
    let out = run_gw(&view, Some(own_gateway_only), "ns-globex", "private");
    assert_eq!(
        accepted(&out, "ns-acme", "intruder"),
        (false, "TenantNotPermitted".into())
    );
    assert!(emitted_for(&out, "ns-acme", "intruder").is_empty());
    // positive control: the Gateway's own tenant attaches without any `gateways` entry
    assert_eq!(
        accepted(&out, "ns-globex", "owner"),
        (true, "Accepted".into())
    );
    let owner = emitted_for(&out, "ns-globex", "owner");
    assert_eq!(owner[0].tenant.as_deref(), Some("globex"));
    // the published tenancy subset names this Gateway for the tenant, with no standalone listeners
    let tenancy = out.config.tenancy.as_ref().expect("tenancy subset");
    let globex = tenancy
        .tenants
        .iter()
        .find(|t| t.id == "globex")
        .expect("globex");
    assert_eq!(globex.gateways, vec!["ns-globex/private".to_owned()]);
    assert!(globex.listeners.is_empty());
}

#[test]
fn fr17_k8s_gateway_allowed_routes_still_applies_on_top_of_tenant_gateways() {
    // acme lists infra/shared, but the listener only admits its own namespace.
    let strict = SHARED_GW.replace("{namespaces: {from: All}}", "{namespaces: {from: Same}}");
    let mut text = String::from(NAMESPACES);
    text.push_str("---\n");
    text.push_str(&strict);
    text.push_str(&svc("ns-acme", "web"));
    text.push_str(&route(
        "ns-acme",
        "r",
        &["acme.example.com"],
        ("ns-acme", "web"),
        T0,
    ));
    let view = FixtureView::from_texts(&[], &[text]);
    let out = run(&view, Some(policy(json!({}))));
    assert_eq!(
        accepted(&out, "ns-acme", "r"),
        (false, "NotAllowedByListeners".into())
    );
}

// ---------------------------------------------------------------------------------------------
// Host claims
// ---------------------------------------------------------------------------------------------

#[test]
fn fr17_k8s_host_not_owned_is_refused_and_owned_hosts_survive() {
    let view = scenario(&[
        svc("ns-acme", "web"),
        route(
            "ns-acme",
            "hijack",
            &["globex.example.com"],
            ("ns-acme", "web"),
            T0,
        ),
        route(
            "ns-acme",
            "mixed",
            &["www.acme.example.com", "globex.example.com", "evil.org"],
            ("ns-acme", "web"),
            T0,
        ),
        route(
            "ns-acme",
            "own",
            &["acme.example.com"],
            ("ns-acme", "web"),
            T0,
        ),
    ]);
    let out = run(&view, Some(policy(json!({}))));
    assert_eq!(
        accepted(&out, "ns-acme", "hijack"),
        (false, "HostNotOwned".into())
    );
    assert!(emitted_for(&out, "ns-acme", "hijack").is_empty());
    // a route with some owned hostnames is accepted and serves only those
    assert_eq!(
        accepted(&out, "ns-acme", "mixed"),
        (true, "Accepted".into())
    );
    let hosts: Vec<&str> = emitted_for(&out, "ns-acme", "mixed")
        .iter()
        .map(|r| r.host.as_str())
        .collect();
    assert_eq!(hosts, vec!["www.acme.example.com"]);
    assert_eq!(accepted(&out, "ns-acme", "own"), (true, "Accepted".into()));
}

#[test]
fn fr17_k8s_catch_all_needs_a_star_claim() {
    let view = scenario(&[
        svc("ns-acme", "web"),
        route("ns-acme", "catchall", &[], ("ns-acme", "web"), T0),
    ]);
    let out = run(&view, Some(policy(json!({}))));
    assert_eq!(
        accepted(&out, "ns-acme", "catchall"),
        (false, "HostNotOwned".into())
    );
    // positive control: a tenant that claims `*` may serve the catch-all
    let star = policy(json!({"tenants": [
        {"id": "acme", "hosts": ["*"], "gateways": ["infra/shared"],
         "destinations": {"allowNetworks": ["10.0.0.0/8"]}}
    ]}));
    let out = run(&view, Some(star));
    assert_eq!(
        accepted(&out, "ns-acme", "catchall"),
        (true, "Accepted".into())
    );
    assert_eq!(emitted_for(&out, "ns-acme", "catchall")[0].host, "*");
}

// ---------------------------------------------------------------------------------------------
// Cross-tenant references
// ---------------------------------------------------------------------------------------------

fn cross_scenario(with_reference_grant: bool) -> FixtureView {
    let mut parts = vec![
        svc("ns-globex", "backend"),
        route(
            "ns-acme",
            "r",
            &["acme.example.com"],
            ("ns-globex", "backend"),
            T0,
        ),
    ];
    if with_reference_grant {
        parts.push(ref_grant("ns-globex", "ns-acme", "backend"));
    }
    scenario(&parts)
}

fn grant(owner: &str, name: &str, to: &str) -> Value {
    json!({"grants": [{"owner": owner, "kind": "upstream", "name": name, "to": to}]})
}

#[test]
fn fr17_k8s_cross_tenant_backend_needs_reference_grant_and_platform_grant() {
    // neither
    let out = run(&cross_scenario(false), Some(policy(json!({}))));
    assert_eq!(
        resolved(&out, "ns-acme", "r"),
        (false, "RefNotPermitted".into())
    );
    // ReferenceGrant only
    let out = run(&cross_scenario(true), Some(policy(json!({}))));
    assert_eq!(
        resolved(&out, "ns-acme", "r"),
        (false, "RefNotPermitted".into())
    );
    // platform Grant only
    let out = run(
        &cross_scenario(false),
        Some(policy(grant("globex", "backend", "acme"))),
    );
    assert_eq!(
        resolved(&out, "ns-acme", "r"),
        (false, "RefNotPermitted".into())
    );
    // a Grant to somebody else, or for another service, does not help
    for g in [
        grant("globex", "backend", "globex"),
        grant("globex", "other", "acme"),
        grant("acme", "backend", "globex"),
    ] {
        let out = run(&cross_scenario(true), Some(policy(g)));
        assert_eq!(
            resolved(&out, "ns-acme", "r"),
            (false, "RefNotPermitted".into())
        );
    }
    // both: resolved; the upstream belongs to the Service's tenant and the route to its own
    let out = run(
        &cross_scenario(true),
        Some(policy(grant("globex", "backend", "acme"))),
    );
    assert_eq!(
        resolved(&out, "ns-acme", "r"),
        (true, "ResolvedRefs".into())
    );
    let route = emitted_for(&out, "ns-acme", "r");
    assert_eq!(route[0].tenant.as_deref(), Some("acme"));
    assert_eq!(route[0].upstream, "globex/ns-globex.backend.80");
    assert_eq!(out.config.upstreams.len(), 1);
    assert_eq!(out.config.upstreams[0].tenant.as_deref(), Some("globex"));
    // the published subset carries one exact grant for that reference
    let tenancy = out.config.tenancy.as_ref().expect("tenancy");
    assert_eq!(tenancy.grants.len(), 1);
    assert_eq!(tenancy.grants[0].owner, "globex");
    assert_eq!(tenancy.grants[0].to, "acme");
    assert_eq!(tenancy.grants[0].name, "ns-globex.backend.80");
    // wildcard grant
    let out = run(
        &cross_scenario(true),
        Some(policy(grant("globex", "*", "acme"))),
    );
    assert_eq!(
        resolved(&out, "ns-acme", "r"),
        (true, "ResolvedRefs".into())
    );
    // and the composed config passes the publish-time ownership re-check
    ferrum_config::validate(&out.config).expect("composed config validates");
}

// The HTTP/2 upstream of a GRPCRoute (`-h2c`) is a tenant-local id like the others: it stays with
// the Service's owner, gets its own exact grant and the composed config validates.
#[test]
fn fr17_k8s_grpc_backend_shared_with_an_http_route_follows_the_same_ownership() {
    let mut parts = vec![
        svc("ns-globex", "backend"),
        ref_grant("ns-globex", "ns-acme", "backend"),
        ref_grant("ns-globex", "ns-acme", "backend")
            .replace("name: allow-ns-acme", "name: allow-grpc")
            .replace("kind: HTTPRoute", "kind: GRPCRoute"),
    ];
    let hosts = ["acme.example.com"];
    parts.push(route("ns-acme", "r", &hosts, ("ns-globex", "backend"), T0));
    let mut view = scenario(&parts);
    let grpc = serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GRPCRoute",
        "metadata": {"name": "g", "namespace": "ns-acme", "creationTimestamp": T0},
        "spec": {"parentRefs": [{"name": "shared", "namespace": "infra"}],
            "hostnames": ["grpc.acme.example.com"],
            "rules": [{"backendRefs": [{"name": "backend", "namespace": "ns-globex", "port": 80}]}]}
    }));
    let grpc = Arc::new(grpc.expect("GRPCRoute"));
    view.routes
        .extend(ferrum_gwapi::grpc::translate_grpc_routes(&[grpc]).0);
    let opts = Options {
        tenancy: Some(Arc::new(policy(grant("globex", "backend", "acme")))),
        supported_features: vec!["GRPCRoute".to_owned()],
        ..options()
    };
    let gateway = ObjectKey {
        namespace: "infra".into(),
        name: "shared".into(),
    };
    let out = ferrum_gwapi::translate_gateway(&view, &gateway, &opts);
    let upstreams: Vec<_> = out.config.upstreams.iter().collect();
    let ids: Vec<&str> = upstreams.iter().map(|u| u.id.as_str()).collect();
    let local = ["ns-globex.backend.80", "ns-globex.backend.80-h2c"];
    assert_eq!(ids, local.map(|l| format!("globex/{l}")));
    assert!(
        upstreams
            .iter()
            .all(|u| u.tenant.as_deref() == Some("globex"))
    );
    let tenancy = out.config.tenancy.as_ref().expect("tenancy");
    let granted: Vec<&str> = tenancy.grants.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(granted, local);
    ferrum_config::validate(&out.config).expect("composed config validates");
}

#[test]
fn fr17_k8s_platform_namespace_service_is_shared_only_by_grant() {
    let parts = |rg: bool| {
        let mut p = vec![
            svc("infra", "auth"),
            route("ns-acme", "r", &["acme.example.com"], ("infra", "auth"), T0),
        ];
        if rg {
            p.push(ref_grant("infra", "ns-acme", "auth"));
        }
        scenario(&p)
    };
    let out = run(&parts(true), Some(policy(json!({}))));
    assert_eq!(
        resolved(&out, "ns-acme", "r"),
        (false, "RefNotPermitted".into())
    );
    let out = run(
        &parts(true),
        Some(policy(grant("platform", "auth", "acme"))),
    );
    assert_eq!(
        resolved(&out, "ns-acme", "r"),
        (true, "ResolvedRefs".into())
    );
    // the upstream stays platform-owned: untagged, unqualified id
    assert_eq!(out.config.upstreams[0].id, "infra.auth.80");
    assert_eq!(out.config.upstreams[0].tenant, None);
    let tenancy = out.config.tenancy.as_ref().expect("tenancy");
    assert_eq!(tenancy.grants[0].owner, "platform");
    ferrum_config::validate(&out.config).expect("composed config validates");
}

#[test]
fn fr17_k8s_same_tenant_cross_namespace_backend_needs_only_the_reference_grant() {
    let mk = |rg: bool| {
        let mut p = vec![
            svc("ns-acme2", "shared-backend"),
            route(
                "ns-acme",
                "r",
                &["acme.example.com"],
                ("ns-acme2", "shared-backend"),
                T0,
            ),
        ];
        if rg {
            p.push(ref_grant("ns-acme2", "ns-acme", "shared-backend"));
        }
        scenario(&p)
    };
    let out = run(&mk(false), Some(policy(json!({}))));
    assert_eq!(
        resolved(&out, "ns-acme", "r"),
        (false, "RefNotPermitted".into())
    );
    let out = run(&mk(true), Some(policy(json!({}))));
    assert_eq!(
        resolved(&out, "ns-acme", "r"),
        (true, "ResolvedRefs".into())
    );
    assert_eq!(out.config.upstreams[0].tenant.as_deref(), Some("acme"));
    assert!(
        out.config
            .tenancy
            .as_ref()
            .expect("tenancy")
            .grants
            .is_empty()
    );
}

fn secret_scenario(
    secret_ns: &str,
    gw_ns: &str,
    reference_grant: bool,
) -> (FixtureView, &'static str) {
    let gw = format!(
        r#"
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {{name: tlsgw, namespace: {gw_ns}}}
spec:
  gatewayClassName: ferrum
  listeners:
  - name: https
    port: 443
    protocol: HTTPS
    tls: {{mode: Terminate, certificateRefs: [{{name: cert, namespace: {secret_ns}}}]}}
    allowedRoutes: {{namespaces: {{from: All}}}}
---
apiVersion: v1
kind: Secret
metadata: {{name: cert, namespace: {secret_ns}}}
type: kubernetes.io/tls
data: {{tls.crt: {CERT_B64}, tls.key: {CERT_B64}}}
"#
    );
    let mut parts = vec![gw];
    if reference_grant {
        parts.push(format!(
            "---\napiVersion: gateway.networking.k8s.io/v1beta1\nkind: ReferenceGrant\nmetadata: {{name: g, namespace: {secret_ns}}}\nspec:\n  from: [{{group: gateway.networking.k8s.io, kind: Gateway, namespace: {gw_ns}}}]\n  to: [{{group: \"\", kind: Secret}}]\n"
        ));
    }
    (scenario(&parts), "tlsgw")
}

fn listener_resolved(out: &GatewayOutcome) -> (bool, String) {
    let l = &out.gateway.listeners[0];
    let c = l
        .conditions
        .iter()
        .find(|c| c.type_ == "ResolvedRefs")
        .expect("ResolvedRefs");
    (c.status, c.reason.clone())
}

fn listener_programmed(out: &GatewayOutcome) -> (bool, String) {
    let l = &out.gateway.listeners[0];
    let c = l
        .conditions
        .iter()
        .find(|c| c.type_ == "Programmed")
        .expect("Programmed");
    (c.status, c.reason.clone())
}

#[test]
fn fr17_k8s_cross_tenant_secret_is_always_denied_even_with_a_reference_grant() {
    for rg in [false, true] {
        let (view, gw) = secret_scenario("ns-globex", "ns-acme", rg);
        let out = run_gw(&view, Some(policy(json!({}))), "ns-acme", gw);
        assert_eq!(
            listener_resolved(&out),
            (false, "RefNotPermitted".into()),
            "rg={rg}"
        );
        assert_eq!(
            listener_programmed(&out),
            (false, "Invalid".into()),
            "rg={rg}"
        );
        assert!(
            out.assets.is_empty(),
            "no key material may be emitted (rg={rg})"
        );
        assert!(out.config.listeners.is_empty());
    }
    // a platform Gateway cannot take a tenant's Secret either
    let (view, gw) = secret_scenario("ns-acme", "infra", true);
    let out = run_gw(&view, Some(policy(json!({}))), "infra", gw);
    assert_eq!(listener_resolved(&out), (false, "RefNotPermitted".into()));
    // controls: same-namespace Secret
    let (view, gw) = secret_scenario("ns-acme", "ns-acme", false);
    let out = run_gw(&view, Some(policy(json!({}))), "ns-acme", gw);
    assert_eq!(listener_resolved(&out), (true, "ResolvedRefs".into()));
    assert_eq!(listener_programmed(&out), (true, "Programmed".into()));
    // control: a platform-namespace Secret follows the plain ReferenceGrant rules
    let (view, gw) = secret_scenario("infra", "ns-acme", false);
    let out = run_gw(&view, Some(policy(json!({}))), "ns-acme", gw);
    assert_eq!(listener_resolved(&out), (false, "RefNotPermitted".into()));
    let (view, gw) = secret_scenario("infra", "ns-acme", true);
    let out = run_gw(&view, Some(policy(json!({}))), "ns-acme", gw);
    assert_eq!(listener_resolved(&out), (true, "ResolvedRefs".into()));
    // v0.3 behaviour without tenancy: the cross-namespace Secret with a ReferenceGrant resolves
    let (view, gw) = secret_scenario("ns-globex", "ns-acme", true);
    let out = run_gw(&view, None, "ns-acme", gw);
    assert_eq!(listener_resolved(&out), (true, "ResolvedRefs".into()));
}

// ---------------------------------------------------------------------------------------------
// Destination policy on EndpointSlice addresses
// ---------------------------------------------------------------------------------------------

fn manual_endpoints(ns: &str, name: &str, addrs: &[&str], family: &str) -> String {
    let list: Vec<String> = addrs
        .iter()
        .map(|a| format!("{{addresses: [\"{a}\"], conditions: {{ready: true}}}}"))
        .collect();
    format!(
        "---\napiVersion: discovery.k8s.io/v1\nkind: EndpointSlice\nmetadata:\n  name: {name}-manual\n  namespace: {ns}\n  labels: {{kubernetes.io/service-name: {name}}}\naddressType: {family}\nendpoints: [{}]\nports: [{{name: http, port: 8080, protocol: TCP}}]\n",
        list.join(", ")
    )
}

fn selectorless(ns: &str, name: &str) -> String {
    svc(ns, name)
}

#[test]
fn fr17_k8s_metadata_and_loopback_endpoints_are_dropped() {
    let view = scenario(&[
        selectorless("ns-acme", "sneaky"),
        manual_endpoints(
            "ns-acme",
            "sneaky",
            &[
                "169.254.169.254",
                "127.0.0.1",
                "10.2.3.4",
                "100.100.100.200",
                "169.254.170.2",
            ],
            "IPv4",
        ),
        route(
            "ns-acme",
            "r",
            &["acme.example.com"],
            ("ns-acme", "sneaky"),
            T0,
        ),
    ]);
    let out = run(&view, Some(policy(json!({}))));
    let addrs: Vec<String> = out.config.upstreams[0]
        .endpoints
        .iter()
        .map(|e| e.address.to_string())
        .collect();
    assert_eq!(
        addrs,
        vec!["10.2.3.4:8080"],
        "only the allowed address survives"
    );
    // without tenancy (v0.3) nothing is filtered
    let out = run(&view, None);
    assert_eq!(out.config.upstreams[0].endpoints.len(), 5);
}

#[test]
fn fr17_k8s_ipv6_ula_and_mapped_endpoints_are_dropped() {
    let view = scenario(&[
        selectorless("ns-acme", "v6"),
        manual_endpoints(
            "ns-acme",
            "v6",
            &[
                "fd00:ec2::254",
                "::1",
                "::ffff:169.254.169.254",
                "64:ff9b::a9fe:a9fe",
            ],
            "IPv6",
        ),
        route("ns-acme", "r", &["acme.example.com"], ("ns-acme", "v6"), T0),
    ]);
    // even a tenant allowed to reach all of ::/0 cannot reach the built-in denied ranges
    let wide = policy(json!({"tenants": [
        {"id": "acme", "hosts": ["acme.example.com"], "gateways": ["infra/shared"],
         "destinations": {"allowNetworks": ["::/0", "0.0.0.0/0"]}}
    ]}));
    let out = run(&view, Some(wide));
    assert!(
        out.config.upstreams[0].endpoints.is_empty(),
        "{:?}",
        out.config.upstreams[0].endpoints
    );
}

#[test]
fn fr17_k8s_tenant_without_allowed_networks_gets_no_endpoints_and_platform_is_unfiltered() {
    let view = scenario(&[
        svc("ns-acme", "web"),
        route(
            "ns-acme",
            "r",
            &["acme.example.com"],
            ("ns-acme", "web"),
            T0,
        ),
        selectorless("infra", "metadata-ish"),
        manual_endpoints("infra", "metadata-ish", &["169.254.169.254"], "IPv4"),
        route(
            "infra",
            "p",
            &["platform.example.org"],
            ("infra", "metadata-ish"),
            T0,
        ),
    ]);
    let closed = policy(json!({"tenants": [
        {"id": "acme", "hosts": ["acme.example.com"], "gateways": ["infra/shared"]}
    ]}));
    let out = run(&view, Some(closed));
    let acme_up = out
        .config
        .upstreams
        .iter()
        .find(|u| u.tenant.as_deref() == Some("acme"))
        .expect("acme upstream");
    assert!(
        acme_up.endpoints.is_empty(),
        "deny by default without allowNetworks"
    );
    // platform-owned upstreams are not subject to tenant policy
    let platform_up = out
        .config
        .upstreams
        .iter()
        .find(|u| u.tenant.is_none())
        .expect("platform upstream");
    assert_eq!(platform_up.endpoints.len(), 1);
}

#[test]
fn fr17_k8s_platform_deny_networks_and_ports_apply() {
    let view = scenario(&[
        selectorless("ns-acme", "web"),
        manual_endpoints("ns-acme", "web", &["10.96.0.1", "10.2.3.4"], "IPv4"),
        route(
            "ns-acme",
            "r",
            &["acme.example.com"],
            ("ns-acme", "web"),
            T0,
        ),
    ]);
    let p = policy(json!({"platform": {"denyNetworks": ["10.96.0.0/12"]}}));
    let out = run(&view, Some(p));
    let addrs: Vec<String> = out.config.upstreams[0]
        .endpoints
        .iter()
        .map(|e| e.address.to_string())
        .collect();
    assert_eq!(addrs, vec!["10.2.3.4:8080"]);
    // port policy: 8080 is outside an explicit range
    let narrow = policy(json!({"tenants": [
        {"id": "acme", "hosts": ["acme.example.com"], "gateways": ["infra/shared"],
         "destinations": {"allowNetworks": ["10.0.0.0/8"], "allowPorts": [{"from": 9000, "to": 9100}]}}
    ]}));
    let out = run(&view, Some(narrow));
    assert!(out.config.upstreams[0].endpoints.is_empty());
}

// ---------------------------------------------------------------------------------------------
// Budgets
// ---------------------------------------------------------------------------------------------

#[test]
fn f029_k8s_quota_excludes_the_newest_routes_first_and_recovers() {
    let parts = vec![
        svc("ns-acme", "web"),
        // creation order: a (oldest), b, c; names are deliberately not in that order
        route(
            "ns-acme",
            "c-newest",
            &["c.acme.example.com"],
            ("ns-acme", "web"),
            "2026-03-01T00:00:00Z",
        ),
        route(
            "ns-acme",
            "a-oldest",
            &["a.acme.example.com"],
            ("ns-acme", "web"),
            "2026-01-01T00:00:00Z",
        ),
        route(
            "ns-acme",
            "b-middle",
            &["b.acme.example.com"],
            ("ns-acme", "web"),
            "2026-02-01T00:00:00Z",
        ),
        svc("ns-globex", "web"),
        route(
            "ns-globex",
            "g",
            &["globex.example.com"],
            ("ns-globex", "web"),
            "2026-04-01T00:00:00Z",
        ),
    ];
    let view = scenario(&parts);
    let small = policy(json!({"tenants": [
        {"id": "acme", "hosts": ["acme.example.com", "*.acme.example.com"], "gateways": ["infra/shared"],
         "destinations": {"allowNetworks": ["10.0.0.0/8"]}, "budgets": {"maxRoutes": 2}},
        {"id": "globex", "hosts": ["globex.example.com"], "gateways": ["infra/shared"],
         "destinations": {"allowNetworks": ["10.0.0.0/8"]}}
    ]}));
    let out = run(&view, Some(small));
    assert_eq!(
        accepted(&out, "ns-acme", "a-oldest"),
        (true, "Accepted".into())
    );
    assert_eq!(
        accepted(&out, "ns-acme", "b-middle"),
        (true, "Accepted".into())
    );
    assert_eq!(
        accepted(&out, "ns-acme", "c-newest"),
        (false, "TenantQuotaExceeded".into())
    );
    assert!(emitted_for(&out, "ns-acme", "c-newest").is_empty());
    // another tenant is unaffected by acme's quota
    assert_eq!(accepted(&out, "ns-globex", "g"), (true, "Accepted".into()));
    assert_eq!(out.tenant_excluded.get("acme"), Some(&1));
    assert_eq!(out.tenant_excluded.get("globex"), None);
    let attached = out.gateway.listeners[0].attached_routes;
    assert_eq!(attached, 3, "the excluded route is not attached");
    ferrum_config::validate(&out.config).expect("composed config validates");
    // recovery: the platform raises the budget
    let out = run(&view, Some(policy(json!({}))));
    assert_eq!(
        accepted(&out, "ns-acme", "c-newest"),
        (true, "Accepted".into())
    );
    assert!(out.tenant_excluded.is_empty());
}

#[test]
fn f029_k8s_platform_total_route_budget_and_upstream_budget() {
    let view = scenario(&[
        svc("ns-acme", "web1"),
        svc("ns-acme", "web2"),
        svc("ns-globex", "web"),
        route(
            "ns-acme",
            "one",
            &["one.acme.example.com"],
            ("ns-acme", "web1"),
            "2026-01-01T00:00:00Z",
        ),
        route(
            "ns-acme",
            "two",
            &["two.acme.example.com"],
            ("ns-acme", "web2"),
            "2026-01-02T00:00:00Z",
        ),
        route(
            "ns-globex",
            "g",
            &["globex.example.com"],
            ("ns-globex", "web"),
            "2026-01-03T00:00:00Z",
        ),
    ]);
    // platform-wide cap of two tenant routes: the third (newest) is excluded
    let out = run(
        &view,
        Some(policy(json!({"platform": {"maxTenantRoutes": 2}}))),
    );
    assert!(accepted(&out, "ns-acme", "one").0);
    assert!(accepted(&out, "ns-acme", "two").0);
    assert_eq!(
        accepted(&out, "ns-globex", "g"),
        (false, "TenantQuotaExceeded".into())
    );
    // upstream budget of one: the second distinct Service of acme is refused
    let p = policy(json!({"tenants": [
        {"id": "acme", "hosts": ["acme.example.com", "*.acme.example.com"], "gateways": ["infra/shared"],
         "destinations": {"allowNetworks": ["10.0.0.0/8"]}, "budgets": {"maxUpstreams": 1}},
        {"id": "globex", "hosts": ["globex.example.com"], "gateways": ["infra/shared"],
         "destinations": {"allowNetworks": ["10.0.0.0/8"]}}
    ]}));
    let out = run(&view, Some(p));
    assert!(accepted(&out, "ns-acme", "one").0);
    assert_eq!(
        accepted(&out, "ns-acme", "two"),
        (false, "TenantQuotaExceeded".into())
    );
    assert!(accepted(&out, "ns-globex", "g").0);
}

#[test]
fn f029_k8s_timeout_cap_and_websocket_flag_are_budgets() {
    let long_timeout = "---\napiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {name: slow, namespace: ns-acme, creationTimestamp: \"2026-01-01T00:00:00Z\"}\nspec:\n  parentRefs: [{name: shared, namespace: infra}]\n  hostnames: [slow.acme.example.com]\n  rules:\n  - timeouts: {request: 120s}\n    backendRefs: [{name: web, port: 80}]\n".to_owned();
    let view = scenario(&[svc("ns-acme", "web"), long_timeout]);
    let out = run(&view, Some(policy(json!({}))));
    assert_eq!(
        accepted(&out, "ns-acme", "slow"),
        (false, "TenantQuotaExceeded".into())
    );
    let roomy = policy(json!({"tenants": [
        {"id": "acme", "hosts": ["*.acme.example.com"], "gateways": ["infra/shared"],
         "destinations": {"allowNetworks": ["10.0.0.0/8"]}, "budgets": {"maxTimeoutMs": 300000}}
    ]}));
    let out = run(&view, Some(roomy));
    assert_eq!(accepted(&out, "ns-acme", "slow"), (true, "Accepted".into()));
    ferrum_config::validate(&out.config).expect("validates");
}

// F-046: `request: 0s` removes a route's end-to-end deadline; a tenant may not, whatever its
// budget.
#[test]
fn f046_k8s_tenant_route_cannot_disable_its_deadline() {
    let forever = "---\napiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {name: forever, namespace: ns-acme, creationTimestamp: \"2026-01-01T00:00:00Z\"}\nspec:\n  parentRefs: [{name: shared, namespace: infra}]\n  hostnames: [forever.acme.example.com]\n  rules:\n  - timeouts: {request: 0s}\n    backendRefs: [{name: web, port: 80}]\n".to_owned();
    let view = scenario(&[svc("ns-acme", "web"), forever]);
    let roomy = policy(json!({"tenants": [
        {"id": "acme", "hosts": ["*.acme.example.com"], "gateways": ["infra/shared"],
         "destinations": {"allowNetworks": ["10.0.0.0/8"]}, "budgets": {"maxTimeoutMs": 3600000}}
    ]}));
    let out = run(&view, Some(roomy));
    assert_eq!(
        accepted(&out, "ns-acme", "forever"),
        (false, "TenantQuotaExceeded".into())
    );
}

// ---------------------------------------------------------------------------------------------
// tenancy: None is the v0.3 translation
// ---------------------------------------------------------------------------------------------

#[test]
fn fr17_k8s_tenancy_none_is_identical_to_v03() {
    let view = scenario(&[
        svc("ns-acme", "web"),
        route(
            "ns-acme",
            "r",
            &["acme.example.com"],
            ("ns-acme", "web"),
            T0,
        ),
        svc("ns-free", "web"),
        route(
            "ns-free",
            "r",
            &["anything.example.org"],
            ("ns-free", "web"),
            T0,
        ),
    ]);
    let out = run(&view, None);
    // every namespace (labelled or not) is served exactly as before
    assert_eq!(accepted(&out, "ns-acme", "r"), (true, "Accepted".into()));
    assert_eq!(accepted(&out, "ns-free", "r"), (true, "Accepted".into()));
    let json = serde_json::to_string(&out.config).expect("json");
    assert!(
        !json.contains("tenant"),
        "no tenant field may appear: {json}"
    );
    assert_eq!(out.config.tenancy, None);
    assert!(
        out.config
            .routes
            .iter()
            .all(|r| r.tenant.is_none() && !r.id.starts_with("acme/"))
    );
    assert!(
        out.config
            .upstreams
            .iter()
            .all(|u| u.tenant.is_none() && u.id.starts_with("ns-") && u.id.contains('/'))
    );
    assert!(out.deps.tenant_namespaces.is_empty());
    assert!(out.tenant_excluded.is_empty());
    // repeatable: same input, same output
    let again = run(&view, None);
    assert_eq!(serde_json::to_string(&again.config).expect("json"), json);
    assert_eq!(again.listener_hash, out.listener_hash);
}

#[test]
fn fr17_k8s_delegated_dependencies_name_every_consulted_namespace() {
    let view = cross_scenario(true);
    let out = run(&view, Some(policy(grant("globex", "backend", "acme"))));
    for ns in ["infra", "ns-acme", "ns-globex"] {
        assert!(
            out.deps.tenant_namespaces.contains(ns),
            "{ns}: {:?}",
            out.deps.tenant_namespaces
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Whole-config checks
// ---------------------------------------------------------------------------------------------

#[test]
fn fr17_k8s_output_passes_validate_and_tampering_is_caught() {
    let view = scenario(&[
        svc("ns-acme", "web"),
        route(
            "ns-acme",
            "r",
            &["acme.example.com"],
            ("ns-acme", "web"),
            T0,
        ),
        svc("ns-globex", "web"),
        route(
            "ns-globex",
            "r",
            &["globex.example.com"],
            ("ns-globex", "web"),
            T0,
        ),
    ]);
    let out = run(&view, Some(policy(json!({}))));
    ferrum_config::validate(&out.config).expect("the translated config validates");
    let tenancy = out.config.tenancy.as_ref().expect("tenancy subset");
    assert_eq!(tenancy.tenants.len(), 2);
    assert!(tenancy.tenants.iter().all(|t| t.listeners.is_empty()));
    assert!(tenancy.platform_namespaces.is_empty());
    // hijack: retag acme's route onto globex's host -> verify_composed refuses
    let mut bad: Config = out.config.clone();
    let route = bad
        .routes
        .iter_mut()
        .find(|r| r.tenant.as_deref() == Some("acme"))
        .expect("acme route");
    route.host = "globex.example.com".into();
    assert!(
        ferrum_config::validate(&bad).is_err(),
        "host hijack must not validate"
    );
    // cross-tenant upstream without a grant
    let mut bad: Config = out.config.clone();
    let globex_up = bad
        .upstreams
        .iter()
        .find(|u| u.tenant.as_deref() == Some("globex"))
        .expect("up")
        .id
        .clone();
    let route = bad
        .routes
        .iter_mut()
        .find(|r| r.tenant.as_deref() == Some("acme"))
        .expect("acme route");
    route.upstream = globex_up;
    assert!(
        ferrum_config::validate(&bad).is_err(),
        "ungranted upstream must not validate"
    );
    // endpoint into the metadata range
    let mut bad: Config = out.config.clone();
    let up = bad
        .upstreams
        .iter_mut()
        .find(|u| u.tenant.as_deref() == Some("acme"))
        .expect("acme up");
    up.endpoints[0].address = "169.254.169.254:80".parse().expect("addr");
    assert!(
        ferrum_config::validate(&bad).is_err(),
        "metadata endpoint must not validate"
    );
}

#[test]
fn f030_k8s_two_tenants_with_identical_names_never_share_ids() {
    let view = scenario(&[
        svc("ns-acme", "web"),
        route(
            "ns-acme",
            "r",
            &["acme.example.com"],
            ("ns-acme", "web"),
            T0,
        ),
        svc("ns-globex", "web"),
        route(
            "ns-globex",
            "r",
            &["globex.example.com"],
            ("ns-globex", "web"),
            T0,
        ),
    ]);
    let out = run(&view, Some(policy(json!({}))));
    let ids: BTreeSet<&str> = out.config.routes.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids.len(), out.config.routes.len());
    let up_ids: BTreeSet<&str> = out.config.upstreams.iter().map(|u| u.id.as_str()).collect();
    assert_eq!(up_ids.len(), 2);
    for r in &out.config.routes {
        let t = r.tenant.as_deref().expect("tagged");
        assert!(r.id.starts_with(&format!("{t}/")));
        let up = out
            .config
            .upstreams
            .iter()
            .find(|u| u.id == r.upstream)
            .expect("upstream");
        assert_eq!(
            up.tenant.as_deref(),
            Some(t),
            "a route only reaches its own tenant's upstream"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Property: no generated delegated scenario leaks across tenants or fails validation
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Gen {
    /// per namespace index: 0 platform, 1 acme, 2 globex, 3 unlabeled
    routes: Vec<(usize, usize, usize, usize)>, // (route ns, host idx, svc ns, grants/refgrants mask)
    grants: Vec<(usize, usize)>, // (owner idx 0..3, to idx 1..2)
    wildcard_grant: bool,
    max_routes: usize,
}

const NS: [&str; 4] = ["infra", "ns-acme", "ns-globex", "ns-free"];
const HOSTS: [&str; 6] = [
    "acme.example.com",
    "x.acme.example.com",
    "globex.example.com",
    "evil.example.org",
    "status.example.org",
    "unowned.example.net",
];

fn gen_strategy() -> impl Strategy<Value = Gen> {
    (
        proptest::collection::vec((0usize..4, 0usize..6, 0usize..4, 0usize..4), 1..10),
        proptest::collection::vec((0usize..3, 1usize..3), 0..4),
        any::<bool>(),
        1usize..6,
    )
        .prop_map(|(routes, grants, wildcard_grant, max_routes)| Gen {
            routes,
            grants,
            wildcard_grant,
            max_routes,
        })
}

fn owner_name(i: usize) -> &'static str {
    ["platform", "acme", "globex"][i]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn f030_k8s_generated_scenarios_validate_and_never_leak(g in gen_strategy()) {
        let mut parts = Vec::new();
        for ns in NS {
            parts.push(svc(ns, "web"));
        }
        for (i, (rns, host, sns, mask)) in g.routes.iter().enumerate() {
            parts.push(route(
                NS[*rns],
                &format!("r{i}"),
                &[HOSTS[*host]],
                (NS[*sns], "web"),
                &format!("2026-01-{:02}T00:00:00Z", i + 1),
            ));
            if mask & 1 == 1 && rns != sns {
                parts.push(format!(
                    "---\napiVersion: gateway.networking.k8s.io/v1beta1\nkind: ReferenceGrant\nmetadata: {{name: rg{i}, namespace: {}}}\nspec:\n  from: [{{group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: {}}}]\n  to: [{{group: \"\", kind: Service}}]\n",
                    NS[*sns], NS[*rns]
                ));
            }
        }
        let grants: Vec<Value> = g
            .grants
            .iter()
            .map(|(o, t)| json!({"owner": owner_name(*o), "kind": "upstream",
                "name": if g.wildcard_grant { "*" } else { "web" }, "to": owner_name(*t)}))
            .filter(|v| v["owner"] != v["to"])
            .collect();
        let pol = policy(json!({
            "grants": grants,
            "tenants": [
                {"id": "acme", "hosts": ["acme.example.com", "*.acme.example.com"], "gateways": ["infra/shared"],
                 "destinations": {"allowNetworks": ["10.0.0.0/8"]}, "budgets": {"maxRoutes": g.max_routes}},
                {"id": "globex", "hosts": ["globex.example.com"], "gateways": ["infra/shared"],
                 "destinations": {"allowNetworks": ["10.0.0.0/8"]}, "budgets": {"maxRoutes": g.max_routes}}
            ]
        }));
        let view = scenario(&parts);
        let out = run(&view, Some(pol.clone()));
        // 1. the translated config always validates (tenancy re-check included)
        prop_assert!(ferrum_config::validate(&out.config).is_ok(), "{:?}", ferrum_config::validate(&out.config));
        // 2. independent leak check
        for r in &out.config.routes {
            if let Some(t) = r.tenant.as_deref() {
                let tenant = pol.tenants.iter().find(|x| x.id == t).expect("known tenant");
                prop_assert!(ferrum_tenancy::covered_by_any(&tenant.hosts, &r.host), "host {} not claimed by {t}", r.host);
                if r.upstream.is_empty() {
                    continue; // unresolved backend: the route answers 500 and reaches nothing
                }
                let up = out.config.upstreams.iter().find(|u| u.id == r.upstream).expect("upstream emitted");
                if let Some(owner) = up.tenant.as_deref() {
                    if owner != t {
                        prop_assert!(
                            pol.grants.iter().any(|gr| gr.owner == owner && gr.to == t),
                            "route of {t} reaches {owner} without a grant"
                        );
                    }
                } else {
                    prop_assert!(
                        pol.grants.iter().any(|gr| gr.owner == "platform" && gr.to == t),
                        "route of {t} reaches a platform upstream without a grant"
                    );
                }
            } else {
                // platform routes never use a tenant claimed host
                prop_assert!(!pol.tenants.iter().any(|x| ferrum_tenancy::covered_by_any(&x.hosts, &r.host)));
            }
        }
        for t in ["acme", "globex"] {
            let n = out.config.routes.iter().filter(|r| r.tenant.as_deref() == Some(t)).count();
            prop_assert!(n <= g.max_routes, "{t} has {n} routes over budget {}", g.max_routes);
        }
        // 3. unlabeled namespaces never get a route emitted
        for (i, (rns, ..)) in g.routes.iter().enumerate() {
            if *rns == 3 {
                let name = format!("r{i}");
                prop_assert!(emitted_for(&out, "ns-free", &name).is_empty());
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// One object never invalidates the whole Gateway: what the pods check is refused per route
// ---------------------------------------------------------------------------------------------

fn message(out: &GatewayOutcome, ns: &str, name: &str) -> String {
    let route = out
        .routes
        .iter()
        .find(|r| r.route.namespace == ns && r.route.name == name);
    route.expect("route").parents[0].conditions[0]
        .message
        .clone()
}

#[test]
fn fr17_k8s_platform_route_is_charged_to_the_owner_of_its_service() {
    let budget = |max: usize| {
        let mut p = policy(json!({}));
        p.tenants[0].budgets.max_endpoints = max;
        p
    };
    let view = scenario(&[
        svc("ns-acme", "web"),
        manual_endpoints("ns-acme", "web", &["10.1.0.1", "10.1.0.2"], "IPv4"),
        ref_grant("ns-acme", "infra", "web"),
        route(
            "infra",
            "over",
            &["www.example.org"],
            ("ns-acme", "web"),
            T0,
        ),
        svc("ns-globex", "web"),
        route(
            "ns-globex",
            "ok",
            &["globex.example.com"],
            ("ns-globex", "web"),
            T0,
        ),
    ]);
    let out = run(&view, Some(budget(1)));
    assert_eq!(
        accepted(&out, "infra", "over"),
        (false, "TenantQuotaExceeded".into())
    );
    assert!(message(&out, "infra", "over").contains("endpoint budget"));
    assert_eq!(accepted(&out, "ns-globex", "ok"), (true, "Accepted".into()));
    ferrum_config::validate(&out.config).expect("only the route over budget is left out");
    // Positive control: within the budget the platform route is served.
    let out = run(&view, Some(budget(2)));
    assert_eq!(accepted(&out, "infra", "over"), (true, "Accepted".into()));
    ferrum_config::validate(&out.config).expect("valid");
}

#[test]
fn fr17_k8s_long_service_names_can_be_granted() {
    let ns = format!("infra-{}", "n".repeat(57));
    let name = format!("s{}", "v".repeat(62));
    let other = format!("s{}w", "v".repeat(61));
    assert_eq!((ns.len(), name.len(), other.len()), (63, 63, 63));
    let grant = |n: &str| json!({"owner": "platform", "kind": "upstream", "name": n, "to": "acme"});
    let policy = policy(json!({
        "platformNamespaces": ["infra", &ns],
        "grants": [grant(&name), grant(&other)]
    }));
    let view = scenario(&[
        format!("---\napiVersion: v1\nkind: Namespace\nmetadata: {{name: {ns}}}\n"),
        svc(&ns, &name),
        svc(&ns, &other),
        ref_grant(&ns, "ns-acme", &name),
        ref_grant(&ns, "ns-acme", &other).replace("allow-", "allow-other-"),
        route("ns-acme", "r1", &["acme.example.com"], (&ns, &name), T0),
        route("ns-acme", "r2", &["a.acme.example.com"], (&ns, &other), T0),
    ]);
    let out = run(&view, Some(policy));
    for r in ["r1", "r2"] {
        assert_eq!(accepted(&out, "ns-acme", r), (true, "Accepted".into()));
        assert_eq!(resolved(&out, "ns-acme", r), (true, "ResolvedRefs".into()));
    }
    // `<ns>.<name>.80` has 130 characters, 128 is the limit; the two ids stay distinct.
    assert_eq!(out.config.upstreams.len(), 2);
    assert!(out.config.upstreams.iter().all(|u| u.id.len() == 128));
    ferrum_config::validate(&out.config).expect("the emitted Grants are valid");
}

#[test]
fn fr17_k8s_grant_limit_refuses_the_route_that_would_exceed_it() {
    let per_route = 60;
    let routes = ferrum_model::MAX_GRANTS / per_route + 1;
    let mut parts = vec![
        "---\napiVersion: gateway.networking.k8s.io/v1beta1\nkind: ReferenceGrant\nmetadata: {name: g, namespace: infra}\nspec:\n  from: [{group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: ns-acme}]\n  to: [{group: \"\", kind: Service}]\n".to_owned(),
    ];
    for r in 0..routes {
        // One Service per route, one upstream per port.
        let ports: Vec<String> = (1..=per_route)
            .map(|p| format!("{{name: p{p}, port: {p}, targetPort: 8080}}"))
            .collect();
        parts.push(format!(
            "---\napiVersion: v1\nkind: Service\nmetadata: {{name: s{r}, namespace: infra}}\nspec: {{ports: [{}]}}\n",
            ports.join(", ")
        ));
        let refs: Vec<String> = (1..=per_route)
            .map(|p| format!("{{name: s{r}, namespace: infra, port: {p}}}"))
            .collect();
        parts.push(format!(
            "---\napiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {{name: r{r:02}, namespace: ns-acme, creationTimestamp: \"{T0}\"}}\nspec:\n  parentRefs: [{{name: shared, namespace: infra}}]\n  hostnames: [r{r}.acme.example.com]\n  rules:\n  - backendRefs: [{}]\n",
            refs.join(", ")
        ));
    }
    let policy = policy(json!({
        "grants": [{"owner": "platform", "kind": "upstream", "name": "*", "to": "acme"}]
    }));
    let out = run(&scenario(&parts), Some(policy));
    let last = format!("r{:02}", routes - 1);
    assert_eq!(accepted(&out, "ns-acme", "r00"), (true, "Accepted".into()));
    assert_eq!(
        accepted(&out, "ns-acme", &last),
        (false, "TenantQuotaExceeded".into())
    );
    assert!(message(&out, "ns-acme", &last).contains("1024 references"));
    ferrum_config::validate(&out.config).expect("the other routes are published");
}

#[test]
fn fr17_k8s_whole_route_policy_is_checked_per_route() {
    let with = |name: &str, host: &str, extra: &str| {
        route("ns-acme", name, &[host], ("ns-acme", "web"), T0)
            .trim_end()
            .to_owned()
            + &format!("\n    {extra}\n")
    };
    let view = scenario(&[
        svc("ns-acme", "web"),
        with(
            "cors",
            "a.acme.example.com",
            "filters: [{type: CORS, cors: {allowOrigins: [\"*\"], allowCredentials: true}}]",
        ),
        with(
            "slow",
            "b.acme.example.com",
            "timeouts: {backendRequest: 3600s}",
        ),
        with("ok", "c.acme.example.com", "timeouts: {backendRequest: 1s}"),
    ]);
    let out = run(&view, Some(policy(json!({}))));
    for (name, why) in [("cors", "allowCredentials"), ("slow", "backendTimeoutMs")] {
        assert_eq!(
            accepted(&out, "ns-acme", name),
            (false, "TenantQuotaExceeded".into()),
            "{name}"
        );
        let text = message(&out, "ns-acme", name);
        assert!(text.contains(why), "{name}: {text}");
    }
    assert_eq!(accepted(&out, "ns-acme", "ok"), (true, "Accepted".into()));
    ferrum_config::validate(&out.config).expect("valid");
}

#[test]
fn fr16_wildcard_over_an_ipv4_address_is_reported_by_the_translator() {
    let view = scenario(&[
        svc("infra", "web"),
        route("infra", "bad", &["\"*.10.0.0.1\""], ("infra", "web"), T0),
        route("infra", "ok", &["www.example.org"], ("infra", "web"), T0),
    ]);
    let out = run(&view, None);
    assert_eq!(
        accepted(&out, "infra", "bad"),
        (false, "UnsupportedValue".into())
    );
    assert_eq!(accepted(&out, "infra", "ok"), (true, "Accepted".into()));
    ferrum_config::validate(&out.config).expect("valid");
}
