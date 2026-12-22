//! GRPCRoute (`gateway.networking.k8s.io/v1`) translation (GATEWAY-GRPC profile).
//!
//! A GRPCRoute is *lowered* to the HTTPRoute that means exactly the same thing on the wire: gRPC is
//! HTTP/2 `POST /<service>/<method>`, so a method match is a path match, header matches, filters,
//! weighted `backendRefs`, hostnames, `parentRefs` (sectionName/port), `ReferenceGrant`s and the
//! status conditions are the HTTPRoute machinery verbatim. [`translate_grpc_routes`] is pure and
//! total; the lowered routes are fed to [`crate::translate_gateway`] through
//! `ClusterView::routes_for_gateway` next to the real HTTPRoutes.
//!
//! # Mapping (GRPCRoute spec, `matches[].method`)
//!
//! | GRPCRoute match                              | HTTP path match                      |
//! |----------------------------------------------|--------------------------------------|
//! | Exact, service + method                      | `Exact /<service>/<method>`          |
//! | Exact, service only                          | `PathPrefix /<service>`              |
//! | Exact, method only                           | `RegularExpression` (see below)      |
//! | RegularExpression                            | `RegularExpression /<svc>/<method>`  |
//! | no `method`                                  | `PathPrefix /`                       |
//!
//! Ferrum has no regular-expression matcher (v0.3 design section 7: it is not safe to hand a user
//! regex to the data plane without a linear-time engine and budget), so the translator answers
//! every `RegularExpression` path or header match with `Accepted=False/UnsupportedValue` on the
//! parents of that route. This is the same decision as for HTTPRoute `RegularExpression`; a
//! method-only Exact match has no path-prefix representation and takes the same route.
//!
//! # Precedence
//!
//! Within and across GRPCRoutes the spec orders by matching service/method characters, header
//! matches, creation time and `{namespace}/{name}`. The lowered paths make that the existing
//! HTTP ordering: Exact beats prefix, longer prefix beats shorter, more header matches win, then
//! the oldest route, then the name (the translator sorts routes that way before emitting).
//!
//! # HTTPRoute / GRPCRoute on the same listener and host
//!
//! The spec lets an implementation (MAY) reject one of two routes of different kinds with
//! intersecting hostnames. Ferrum accepts both: gRPC paths (`/pkg.Service/Method`) and HTTP paths
//! are disjoint in practice and the specificity order above resolves overlaps deterministically
//! (an Exact/service-prefix gRPC match is always more specific than an HTTP `/` prefix). Neither
//! route is ever merged with a rule of the other kind: each emitted route keeps its own id
//! (`<namespace>/grpcroute_<name>/...`), so the two kinds cannot collide even with equal names.
//!
//! # Hooks for the integration in `translate.rs`
//!
//! A lowered route carries the annotation [`LOWERED_FROM_ANNOTATION`]`=GRPCRoute`; use
//! [`is_grpc`] / [`origin_kind`]:
//! 1. `resolve_backend`: when `is_grpc(route)`, force `UpstreamProtocol::Http2` (gRPC needs
//!    HTTP/2 even if the Service port has no `appProtocol`). TLS upstreams negotiate h2 by ALPN.
//!    An HTTPRoute to the same port without `appProtocol: kubernetes.io/h2c` keeps HTTP/1.1: the
//!    GRPCRoute then uses a second upstream, `<upstream id>.h2c` (F-049). Both count towards the
//!    `maxUpstreams` and `maxEndpoints` budgets of the tenant that owns the Service.
//! 2. Listener `supported_kinds` (HTTP and HTTPS listeners): add `(GATEWAY_GROUP, "GRPCRoute")`
//!    beside `HTTPRoute`; with an explicit `allowedRoutes.kinds` honour `GRPCRoute` the way
//!    `HTTPRoute` is honoured, and in `attach` accept the route when the listener supports
//!    `origin_kind(route)` (not the hard-coded `"HTTPRoute"`). A listener that lists only
//!    HTTPRoute yields `NotAllowedByListeners` for a GRPCRoute, and vice versa.
//! 3. `grant_allows` (backend ReferenceGrant check, `from.kind`): use `origin_kind(route)` so a
//!    grant `from: GRPCRoute` is honoured and one `from: HTTPRoute` is not.
//! 4. Route status stays keyed by the lowered `ObjectKey`; the controller maps it back with
//!    [`origin_key`] and writes `GRPCRoute.status.parents`.

use std::sync::Arc;

use serde_json::{Map, Value, json};

pub use gateway_api::apis::standard::grpcroutes::GrpcRoute as GRPCRoute;

use crate::{HTTPRoute, ObjectKey};

/// Marks a route produced by [`translate_grpc_routes`]; the value is the origin kind.
pub const LOWERED_FROM_ANNOTATION: &str = "ferrum.io/lowered-from";
/// Original `metadata.name` of the lowered route.
pub const ORIGIN_NAME_ANNOTATION: &str = "ferrum.io/origin-name";
/// Prefix of a lowered route's `metadata.name` (keeps ids of the two kinds apart).
pub const LOWERED_NAME_PREFIX: &str = "grpcroute_";
/// Origin kind of a lowered route.
pub const GRPC_ROUTE_KIND: &str = "GRPCRoute";

const MAX_RULES: usize = 64;

/// Key under which the lowered form of the GRPCRoute `key` is known to the translator.
pub fn lowered_key(key: &ObjectKey) -> ObjectKey {
    ObjectKey {
        namespace: key.namespace.clone(),
        name: format!("{LOWERED_NAME_PREFIX}{}", key.name),
    }
}

/// True for a route produced from a GRPCRoute. Both the annotation and the lowered-name prefix
/// are required: the prefix contains `_`, which is not valid in a Kubernetes object name, so a
/// user-authored HTTPRoute can neither carry it nor collide with a lowered key (a copied
/// annotation alone changes nothing).
pub fn is_grpc(route: &HTTPRoute) -> bool {
    route
        .metadata
        .name
        .as_deref()
        .is_some_and(|n| n.starts_with(LOWERED_NAME_PREFIX))
        && route
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(LOWERED_FROM_ANNOTATION))
            .is_some_and(|v| v == GRPC_ROUTE_KIND)
}

/// Kind of the object a route was read from (`"GRPCRoute"` or `"HTTPRoute"`).
pub fn origin_kind(route: &HTTPRoute) -> &'static str {
    if is_grpc(route) {
        GRPC_ROUTE_KIND
    } else {
        "HTTPRoute"
    }
}

/// Key of the GRPCRoute a lowered route came from; `None` for an ordinary HTTPRoute.
pub fn origin_key(route: &HTTPRoute) -> Option<ObjectKey> {
    if !is_grpc(route) {
        return None;
    }
    let name = route
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(ORIGIN_NAME_ANNOTATION))
        .cloned()
        .or_else(|| {
            route
                .metadata
                .name
                .as_deref()
                .and_then(|n| n.strip_prefix(LOWERED_NAME_PREFIX))
                .map(str::to_owned)
        })?;
    Some(ObjectKey {
        namespace: route.metadata.namespace.clone().unwrap_or_default(),
        name,
    })
}

/// Lowers every GRPCRoute. Pure; output order follows the input. A route that cannot be
/// represented at all (never for a CRD-valid object) is returned in the second vector with the
/// reason; the caller logs it and gives the route no status.
pub fn translate_grpc_routes(
    routes: &[Arc<GRPCRoute>],
) -> (Vec<Arc<HTTPRoute>>, Vec<(ObjectKey, String)>) {
    let mut lowered = Vec::with_capacity(routes.len());
    let mut failed = Vec::new();
    for route in routes {
        match lower_grpc_route(route) {
            Ok(r) => lowered.push(Arc::new(r)),
            Err(why) => failed.push((
                ObjectKey {
                    namespace: route.metadata.namespace.clone().unwrap_or_default(),
                    name: route.metadata.name.clone().unwrap_or_default(),
                },
                why,
            )),
        }
    }
    (lowered, failed)
}

/// Lowers one GRPCRoute to its HTTPRoute equivalent.
pub fn lower_grpc_route(route: &GRPCRoute) -> Result<HTTPRoute, String> {
    let mut object = serde_json::to_value(route).map_err(|e| e.to_string())?;
    let origin_name = route.metadata.name.clone().unwrap_or_default();

    let mut metadata = match object.get_mut("metadata").map(Value::take) {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    metadata.insert(
        "name".into(),
        Value::String(format!("{LOWERED_NAME_PREFIX}{origin_name}")),
    );
    let mut annotations = match metadata.remove("annotations") {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    annotations.insert(LOWERED_FROM_ANNOTATION.into(), json!(GRPC_ROUTE_KIND));
    annotations.insert(ORIGIN_NAME_ANNOTATION.into(), json!(origin_name));
    metadata.insert("annotations".into(), Value::Object(annotations));
    // Server-side bookkeeping that must not leak into the lowered object.
    metadata.remove("managedFields");

    let mut spec = match object.get_mut("spec").map(Value::take) {
        Some(Value::Object(s)) => s,
        _ => Map::new(),
    };
    if let Some(Value::Array(rules)) = spec.get_mut("rules") {
        if rules.len() > MAX_RULES {
            return Err(format!("more than {MAX_RULES} rules"));
        }
        for rule in rules {
            lower_rule(rule);
        }
    }

    serde_json::from_value(json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": Value::Object(metadata),
        "spec": Value::Object(spec),
    }))
    .map_err(|e| e.to_string())
}

fn lower_rule(rule: &mut Value) {
    let Some(rule) = rule.as_object_mut() else {
        return;
    };
    let matches = match rule.remove("matches") {
        Some(Value::Array(m)) => m,
        _ => Vec::new(),
    };
    // No matches: the rule matches every gRPC request (an HTTPRoute rule without matches does too).
    if matches.is_empty() {
        return;
    }
    let lowered: Vec<Value> = matches.into_iter().map(lower_match).collect();
    rule.insert("matches".into(), Value::Array(lowered));
}

fn lower_match(m: Value) -> Value {
    let Value::Object(mut m) = m else {
        return json!({ "path": { "type": "PathPrefix", "value": "/" } });
    };
    let path = match m.remove("method") {
        Some(Value::Object(method)) => method_path(&method),
        _ => json!({ "type": "PathPrefix", "value": "/" }),
    };
    let mut out = Map::new();
    out.insert("path".into(), path);
    if let Some(headers) = m.remove("headers") {
        out.insert("headers".into(), headers);
    }
    Value::Object(out)
}

fn method_path(method: &Map<String, Value>) -> Value {
    let service = method
        .get("service")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let name = method
        .get("method")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let regex = method.get("type").and_then(Value::as_str) == Some("RegularExpression");
    if regex {
        return json!({
            "type": "RegularExpression",
            "value": format!("/{}/{}", service.unwrap_or("[^/]+"), name.unwrap_or("[^/]+")),
        });
    }
    match (service, name) {
        (Some(s), Some(m)) => json!({ "type": "Exact", "value": format!("/{s}/{m}") }),
        (Some(s), None) => json!({ "type": "PathPrefix", "value": format!("/{s}") }),
        // Method without a service: no path-prefix form; answered UnsupportedValue downstream.
        (None, Some(m)) => json!({ "type": "RegularExpression", "value": format!("/[^/]+/{m}") }),
        (None, None) => json!({ "type": "PathPrefix", "value": "/" }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grpc(spec: Value) -> GRPCRoute {
        serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GRPCRoute",
            "metadata": {"name": "r", "namespace": "ns", "generation": 3},
            "spec": spec,
        }))
        .expect("valid GRPCRoute")
    }

    fn path_of(route: &HTTPRoute, rule: usize, m: usize) -> (String, String) {
        let p = route.spec.rules.as_ref().unwrap()[rule]
            .matches
            .as_ref()
            .unwrap()[m]
            .path
            .as_ref()
            .unwrap();
        (
            format!("{:?}", p.r#type.clone().unwrap()),
            p.value.clone().unwrap(),
        )
    }

    #[test]
    fn fr15_grpc_lowering_marks_origin_and_renames() {
        let r = lower_grpc_route(&grpc(json!({"parentRefs": [{"name": "gw"}]}))).unwrap();
        assert!(is_grpc(&r));
        assert_eq!(origin_kind(&r), "GRPCRoute");
        assert_eq!(r.metadata.name.as_deref(), Some("grpcroute_r"));
        assert_eq!(
            origin_key(&r),
            Some(ObjectKey {
                namespace: "ns".into(),
                name: "r".into()
            })
        );
        assert_eq!(r.metadata.generation, Some(3));
        assert_eq!(
            lowered_key(&origin_key(&r).unwrap()),
            ObjectKey {
                namespace: "ns".into(),
                name: "grpcroute_r".into()
            }
        );
    }

    #[test]
    fn fr15_grpc_method_matches_become_paths() {
        let r = lower_grpc_route(&grpc(json!({"rules": [
            {"matches": [
                {"method": {"service": "a.B", "method": "C"}},
                {"method": {"service": "a.B"}},
                {"method": {"method": "C"}},
                {"method": {"type": "RegularExpression", "service": "a\\..*"}},
                {"headers": [{"name": "x-k", "value": "v"}]}
            ], "backendRefs": [{"name": "svc", "port": 50051, "weight": 7}]}
        ]})))
        .unwrap();
        assert_eq!(path_of(&r, 0, 0), ("Exact".into(), "/a.B/C".into()));
        assert_eq!(path_of(&r, 0, 1), ("PathPrefix".into(), "/a.B".into()));
        assert_eq!(path_of(&r, 0, 2).0, "RegularExpression");
        assert_eq!(
            path_of(&r, 0, 3),
            ("RegularExpression".into(), "/a\\..*/[^/]+".into())
        );
        assert_eq!(path_of(&r, 0, 4), ("PathPrefix".into(), "/".into()));
        let rule = &r.spec.rules.as_ref().unwrap()[0];
        assert_eq!(
            rule.matches.as_ref().unwrap()[4]
                .headers
                .as_ref()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(rule.backend_refs.as_ref().unwrap()[0].weight, Some(7));
    }

    #[test]
    fn fr15_grpc_filters_and_hostnames_carry_over() {
        let r = lower_grpc_route(&grpc(json!({
            "hostnames": ["g.example.com"],
            "parentRefs": [{"name": "gw", "sectionName": "l", "port": 80}],
            "rules": [{"name": "named", "filters": [
                {"type": "RequestHeaderModifier",
                 "requestHeaderModifier": {"set": [{"name": "x", "value": "1"}]}},
                {"type": "ResponseHeaderModifier",
                 "responseHeaderModifier": {"remove": ["y"]}}
            ]}]
        })))
        .unwrap();
        assert_eq!(
            r.spec.hostnames.as_deref(),
            Some(&["g.example.com".to_owned()][..])
        );
        let parent = &r.spec.parent_refs.as_ref().unwrap()[0];
        assert_eq!(parent.section_name.as_deref(), Some("l"));
        assert_eq!(parent.port, Some(80));
        let rule = &r.spec.rules.as_ref().unwrap()[0];
        assert_eq!(rule.name.as_deref(), Some("named"));
        assert_eq!(rule.filters.as_ref().unwrap().len(), 2);
    }

    #[test]
    fn fr15_ordinary_httproute_is_not_grpc() {
        let r: HTTPRoute = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
            "metadata": {"name": "h", "namespace": "ns"}, "spec": {}
        }))
        .unwrap();
        assert!(!is_grpc(&r));
        assert_eq!(origin_kind(&r), "HTTPRoute");
        assert_eq!(origin_key(&r), None);
    }

    #[test]
    fn fr15_forged_lowered_annotation_on_an_httproute_is_ignored() {
        // Review fix: a user-authored HTTPRoute may copy the annotations, but not the `_` in the
        // lowered name, so it is never treated as a GRPCRoute (kind, grants, h2c).
        for name in ["h", "grpcroute.x", "grpcroute-x"] {
            let r: HTTPRoute = serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                "metadata": {"name": name, "namespace": "ns", "annotations": {
                    LOWERED_FROM_ANNOTATION: GRPC_ROUTE_KIND, ORIGIN_NAME_ANNOTATION: "x"}},
                "spec": {}
            }))
            .unwrap();
            assert!(!is_grpc(&r), "{name}");
            assert_eq!(origin_kind(&r), "HTTPRoute");
            assert_eq!(origin_key(&r), None);
        }
    }

    #[test]
    fn fr15_lowered_key_cannot_collide_with_an_httproute_name() {
        let key = ObjectKey {
            namespace: "ns".into(),
            name: "x".into(),
        };
        // `_` is not allowed in a Kubernetes DNS subdomain name.
        assert!(lowered_key(&key).name.contains('_'));
        assert_ne!(lowered_key(&key).name, "grpcroute.x");
    }

    #[test]
    fn fr15_translate_grpc_routes_keeps_order() {
        let a = Arc::new(grpc(json!({})));
        let (ok, bad) = translate_grpc_routes(&[a.clone(), a]);
        assert_eq!(ok.len(), 2);
        assert!(bad.is_empty());
    }
}
