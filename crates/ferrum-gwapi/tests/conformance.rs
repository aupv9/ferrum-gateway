//! Golden tests over the vendored Gateway API v1.7.0 conformance manifests (testdata/conformance-v1.7.0,
//! checksums in SHA256SUMS), plus hand-written assertions of the statuses the Go tests expect.
//! Update goldens with `UPDATE_GOLDEN=1 cargo test -p ferrum-gwapi --test conformance`; review the diff.

mod common;

use std::collections::BTreeSet;
use std::path::Path;

use common::*;
use serde_json::{Map, Value};

/// Every scenario file we vendored (Phase 1 first, then Phase 2 candidates).
const SCENARIOS: &[&str] = &[
    "httproute-simple-same-namespace",
    "httproute-cross-namespace",
    "httproute-exact-path-matching",
    "httproute-matching",
    "httproute-matching-across-routes",
    "httproute-path-match-order",
    "httproute-header-matching",
    "httproute-hostname-intersection",
    "httproute-listener-hostname-matching",
    "httproute-listener-port-matching",
    "httproute-multiple-gateways",
    "httproute-multiple-routes-attachment-same-hostname-intersection",
    "httproute-rule-order",
    "httproute-omitted-backendrefs",
    "httproute-service-types",
    "httproute-request-header-modifier",
    "httproute-request-header-modifier-backend-weights",
    "httproute-weight",
    "httproute-redirect-host-and-status",
    "httproute-https-listener",
    "httproute-disallowed-kind",
    "httproute-reference-grant",
    "httproute-invalid-backendref-unknown-kind",
    "httproute-invalid-cross-namespace-backend-ref",
    "httproute-invalid-cross-namespace-parent-ref",
    "httproute-invalid-nonexistent-backendref",
    "httproute-invalid-parentref-not-matching-listener-port",
    "httproute-invalid-parentref-not-matching-section-name",
    "httproute-invalid-parentref-section-name-not-matching-port",
    "httproute-invalid-reference-grant",
    "httproute-partially-invalid-via-invalid-reference-grant",
    "httproute-redirect-path",
    "httproute-redirect-port-and-scheme",
    "httproute-rewrite-path",
    "httproute-rewrite-host",
    "httproute-response-header-modifier",
    "httproute-method-matching",
    "httproute-query-param-matching",
    "gateway-invalid-route-kind",
    "gateway-invalid-tls-configuration",
    "gateway-invalid-listeners-unsupported-protocol",
    "gateway-modify-listeners",
    "gateway-with-attached-routes",
    "gateway-secret-invalid-reference-grant",
    "gateway-secret-missing-reference-grant",
    "gateway-secret-reference-grant-all-in-namespace",
    "gateway-secret-reference-grant-specific",
    "gateway-http-listener-isolation",
    "gateway-http-listener-isolation-with-hostname-intersection",
    "gateway-name-maximum-length",
    "httproute-303-redirect",
    "httproute-307-redirect",
    "httproute-308-redirect",
    "httproute-backend-protocol-h2c",
    "httproute-backend-protocol-websocket",
    "httproute-named-rule",
    "httproute-redirect-port",
    "httproute-redirect-scheme",
    "httproute-timeout-request",
    "gateway-infrastructure",
    "gateway-invalid-parameters-ref",
];

fn golden_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(format!("{name}.json"))
}

fn scenario_summary(name: &str) -> (Value, Vec<(String, ferrum_gwapi::GatewayOutcome)>) {
    let view = FixtureView::load(&format!("{name}.yaml"));
    let mut wanted: BTreeSet<(String, String)> = view
        .scenario_gateways
        .iter()
        .map(|k| (k.namespace.clone(), k.name.clone()))
        .collect();
    for route in &view.routes {
        let rns = route.metadata.namespace.clone().unwrap_or_default();
        for parent in route.spec.parent_refs.iter().flatten() {
            wanted.insert((
                parent.namespace.clone().unwrap_or_else(|| rns.clone()),
                parent.name.clone(),
            ));
        }
    }
    let mut doc = Map::new();
    let mut outcomes = Vec::new();
    for (ns, gw) in wanted {
        if view
            .gateway(&ObjectKey {
                namespace: ns.clone(),
                name: gw.clone(),
            })
            .is_none()
        {
            continue;
        }
        let outcome = view.translate(&ns, &gw);
        doc.insert(format!("{ns}/{gw}"), summarize(&outcome));
        outcomes.push((format!("{ns}/{gw}"), outcome));
    }
    (Value::Object(doc), outcomes)
}

use ferrum_gwapi::{ClusterView, ObjectKey};

#[test]
fn fr16_golden_conformance_scenarios() {
    let update = std::env::var_os("UPDATE_GOLDEN").is_some();
    let mut failures = Vec::new();
    for name in SCENARIOS {
        let (doc, outcomes) = scenario_summary(name);
        for (gw, outcome) in &outcomes {
            assert_loads(outcome, &format!("{name} {gw}"));
        }
        let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
        let path = golden_path(name);
        if update {
            std::fs::write(&path, &text).unwrap();
            continue;
        }
        match std::fs::read_to_string(&path) {
            Ok(want) if want == text => {}
            Ok(_) => failures.push(format!("{name}: output differs from {}", path.display())),
            Err(e) => failures.push(format!("{name}: cannot read golden: {e}")),
        }
    }
    assert!(
        failures.is_empty(),
        "golden mismatches:\n{}",
        failures.join("\n")
    );
}

#[test]
fn fr16_manifests_match_recorded_checksums() {
    // Guard against silently edited vendored manifests (they must stay verbatim upstream copies).
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/conformance-v1.7.0");
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap();
    let lines = sums.lines().count();
    assert!(lines >= 40, "SHA256SUMS lists {lines} files");
    for line in sums.lines() {
        let (hash, file) = line.split_once("  ").expect("sha256sum format");
        let bytes = std::fs::read(dir.join(file)).unwrap();
        assert_eq!(ferrum_k8s_contract::sha256_hex(&bytes), hash, "{file}");
    }
}

// ---- hand-written expectations taken from the Go conformance tests ---------------------------

fn load(name: &str) -> FixtureView {
    FixtureView::load(&format!("{name}.yaml"))
}

#[test]
fn fr16_gateway_unsupported_protocol_statuses() {
    let view = load("gateway-invalid-listeners-unsupported-protocol");
    let only = view.translate(
        "gateway-conformance-infra",
        "gateway-only-unsupported-protocols",
    );
    assert!(!only.gateway.conditions[0].status);
    assert_eq!(only.gateway.conditions[0].reason, "ListenersNotValid");
    let l = &only.gateway.listeners[0];
    assert!(l.supported_kinds.is_empty());
    assert!(
        listener_conditions(&only, "invalid")
            .contains(&"Accepted=False/UnsupportedProtocol".to_owned())
    );

    let mixed = view.translate(
        "gateway-conformance-infra",
        "gateway-supported-and-unsupported-protocols",
    );
    assert!(mixed.gateway.conditions[0].status);
    assert_eq!(mixed.gateway.conditions[0].reason, "ListenersNotValid");
    assert!(listener_conditions(&mixed, "http").contains(&"Accepted=True/Accepted".to_owned()));
    assert!(
        listener_conditions(&mixed, "invalid")
            .contains(&"Accepted=False/UnsupportedProtocol".to_owned())
    );
    assert_eq!(mixed.config.listeners.len(), 1);
}

#[test]
fn fr16_gateway_invalid_route_kind_statuses() {
    let view = load("gateway-invalid-route-kind");
    let only = view.translate(
        "gateway-conformance-infra",
        "gateway-only-invalid-route-kind",
    );
    assert!(only.gateway.listeners[0].supported_kinds.is_empty());
    assert!(
        listener_conditions(&only, "http")
            .contains(&"ResolvedRefs=False/InvalidRouteKinds".to_owned())
    );
    let both = view.translate(
        "gateway-conformance-infra",
        "gateway-supported-and-invalid-route-kind",
    );
    assert_eq!(
        both.gateway.listeners[0].supported_kinds,
        vec![(
            "gateway.networking.k8s.io".to_owned(),
            "HTTPRoute".to_owned()
        )]
    );
    assert!(
        listener_conditions(&both, "http")
            .contains(&"ResolvedRefs=False/InvalidRouteKinds".to_owned())
    );
}

#[test]
fn fr16_gateway_invalid_tls_configuration_statuses() {
    let view = load("gateway-invalid-tls-configuration");
    for gw in [
        "gateway-certificate-nonexistent-secret",
        "gateway-certificate-unsupported-group",
        "gateway-certificate-unsupported-kind",
        "gateway-certificate-malformed-secret",
    ] {
        let outcome = view.translate("gateway-conformance-infra", gw);
        let conditions = listener_conditions(&outcome, "https");
        assert!(
            conditions.contains(&"ResolvedRefs=False/InvalidCertificateRef".to_owned()),
            "{gw}: {conditions:?}"
        );
        assert!(
            conditions.contains(&"Programmed=False/Invalid".to_owned()),
            "{gw}: {conditions:?}"
        );
        assert_eq!(
            outcome.gateway.listeners[0].supported_kinds.len(),
            1,
            "{gw}"
        );
        assert!(
            outcome.config.listeners.is_empty(),
            "{gw}: an invalid listener is not compiled"
        );
        assert!(outcome.assets.is_empty());
    }
}

#[test]
fn fr16_gateway_secret_reference_grants() {
    for (name, gw, reason) in [
        (
            "gateway-secret-invalid-reference-grant",
            "gateway-secret-invalid-reference-grant",
            "ResolvedRefs=False/RefNotPermitted",
        ),
        (
            "gateway-secret-missing-reference-grant",
            "gateway-secret-missing-reference-grant",
            "ResolvedRefs=False/RefNotPermitted",
        ),
        (
            "gateway-secret-reference-grant-all-in-namespace",
            "gateway-secret-reference-grant-all-in-namespace",
            "ResolvedRefs=True/ResolvedRefs",
        ),
        (
            "gateway-secret-reference-grant-specific",
            "gateway-secret-reference-grant-specific",
            "ResolvedRefs=True/ResolvedRefs",
        ),
    ] {
        let view = load(name);
        let outcome = view.translate("gateway-conformance-infra", gw);
        let conditions = listener_conditions(&outcome, "https");
        assert!(
            conditions.contains(&reason.to_owned()),
            "{name}: {conditions:?}"
        );
        assert!(
            outcome
                .deps
                .grant_namespaces
                .contains("gateway-conformance-web-backend")
                || outcome.deps.grant_namespaces.len() == 1
        );
    }
}

#[test]
fn fr16_httproute_reference_grant_and_backend_reasons() {
    let route = |name: &str, route: &str| {
        let view = load(name);
        let outcome = view.translate("gateway-conformance-infra", "same-namespace");
        parent_conditions(&outcome, "gateway-conformance-infra", route)
    };
    let c = route("httproute-invalid-reference-grant", "reference-grant");
    assert!(
        c.contains(&"Accepted=True/Accepted".to_owned())
            && c.contains(&"ResolvedRefs=False/RefNotPermitted".to_owned()),
        "{c:?}"
    );
    let c = route(
        "httproute-invalid-cross-namespace-backend-ref",
        "invalid-cross-namespace-backend-ref",
    );
    assert!(
        c.contains(&"ResolvedRefs=False/RefNotPermitted".to_owned()),
        "{c:?}"
    );
    let c = route(
        "httproute-invalid-backendref-unknown-kind",
        "invalid-backend-ref-unknown-kind",
    );
    assert!(
        c.contains(&"Accepted=True/Accepted".to_owned())
            && c.contains(&"ResolvedRefs=False/InvalidKind".to_owned()),
        "{c:?}"
    );
    let c = route(
        "httproute-invalid-nonexistent-backendref",
        "invalid-nonexistent-backend-ref",
    );
    assert!(
        c.contains(&"ResolvedRefs=False/BackendNotFound".to_owned()),
        "{c:?}"
    );
    let c = route("httproute-reference-grant", "reference-grant");
    assert!(
        c.contains(&"ResolvedRefs=True/ResolvedRefs".to_owned()),
        "{c:?}"
    );
    let c = route(
        "httproute-partially-invalid-via-invalid-reference-grant",
        "invalid-reference-grant",
    );
    assert!(
        c.contains(&"ResolvedRefs=False/RefNotPermitted".to_owned()),
        "{c:?}"
    );
}

#[test]
fn fr16_httproute_parent_ref_rejections() {
    let infra = "gateway-conformance-infra";
    let view = load("httproute-invalid-parentref-not-matching-section-name");
    let c = parent_conditions(
        &view.translate(infra, "same-namespace"),
        infra,
        "httproute-listener-not-matching-section-name",
    );
    assert!(
        c.contains(&"Accepted=False/NoMatchingParent".to_owned()),
        "{c:?}"
    );

    let view = load("httproute-invalid-parentref-not-matching-listener-port");
    let c = parent_conditions(
        &view.translate(infra, "same-namespace"),
        infra,
        "httproute-listener-not-matching-route-port",
    );
    assert!(
        c.contains(&"Accepted=False/NoMatchingParent".to_owned()),
        "{c:?}"
    );
    assert!(
        c.contains(&"ResolvedRefs=True/ResolvedRefs".to_owned()),
        "{c:?}"
    );

    let view = load("httproute-invalid-parentref-section-name-not-matching-port");
    let c = parent_conditions(
        &view.translate(
            infra,
            "gateway-with-one-not-matching-port-and-section-name-route",
        ),
        infra,
        "httproute-listener-section-name-not-matching-port",
    );
    assert!(
        c.contains(&"Accepted=False/NoMatchingParent".to_owned()),
        "{c:?}"
    );

    let view = load("httproute-invalid-cross-namespace-parent-ref");
    let c = parent_conditions(
        &view.translate(infra, "same-namespace"),
        "gateway-conformance-web-backend",
        "invalid-cross-namespace-parent-ref",
    );
    assert!(
        c.contains(&"Accepted=False/NotAllowedByListeners".to_owned()),
        "{c:?}"
    );
    assert!(
        c.contains(&"ResolvedRefs=True/ResolvedRefs".to_owned()),
        "{c:?}"
    );

    let view = load("httproute-disallowed-kind");
    let c = parent_conditions(
        &view.translate(infra, "tlsroutes-only"),
        infra,
        "disallowed-kind",
    );
    assert!(
        c.contains(&"Accepted=False/NotAllowedByListeners".to_owned()),
        "{c:?}"
    );
    assert!(
        c.contains(&"ResolvedRefs=True/ResolvedRefs".to_owned()),
        "{c:?}"
    );
}

#[test]
fn fr16_gateway_with_attached_routes_counts() {
    let infra = "gateway-conformance-infra";
    let view = load("gateway-with-attached-routes");
    let one = view.translate(infra, "gateway-with-one-attached-route");
    assert_eq!(one.gateway.listeners[0].attached_routes, 1);
    let two = view.translate(infra, "gateway-with-two-attached-routes");
    assert_eq!(two.gateway.listeners[0].attached_routes, 2);
    let c = parent_conditions(&two, infra, "http-route-not-accepted");
    assert!(
        c.contains(&"Accepted=False/NoMatchingListenerHostname".to_owned()),
        "{c:?}"
    );
    // Routes attach even when the listener's certificate cannot be resolved.
    let unresolved = view.translate(
        infra,
        "unresolved-gateway-with-one-attached-unresolved-route",
    );
    let l = &unresolved.gateway.listeners[0];
    assert_eq!(l.attached_routes, 1);
    assert!(
        l.conditions
            .iter()
            .any(|c| c.type_ == "Programmed" && !c.status)
    );
    assert!(
        l.conditions
            .iter()
            .any(|c| c.type_ == "ResolvedRefs" && !c.status)
    );
    let c = parent_conditions(&unresolved, infra, "http-route-4");
    assert!(
        c.iter().any(|c| c.starts_with("ResolvedRefs=False")),
        "{c:?}"
    );
}

#[test]
fn fr16_https_listener_compiles_certificates_and_validates() {
    let infra = "gateway-conformance-infra";
    let view = load("httproute-https-listener");
    let outcome = view.translate(infra, "same-namespace-with-https-listener");
    // One distinct certificate shared by four listeners: a single entry, default, names from SANs.
    assert_eq!(outcome.config.listeners.len(), 1);
    let tls = outcome.config.listeners[0].tls.as_ref().unwrap();
    assert_eq!(tls.certificates.len(), 1);
    assert!(tls.certificates[0].default && tls.certificates[0].hosts.is_empty());
    assert_eq!(outcome.assets.len(), 2);
    assert_loads(&outcome, "https listener");
    assert!(!format!("{:?}", outcome.config).contains("PRIVATE KEY"));
}
