//! Regression tests for the independent review findings (FR-16).

mod common;

use common::{FixtureView, assert_loads, testdata};

const NS: &str = "gateway-conformance-infra";

fn view(scenario: &str) -> FixtureView {
    FixtureView::from_texts(&[testdata("base-manifests.yaml")], &[scenario.to_owned()])
}

fn route_doc(name: &str, filter: &str) -> String {
    format!(
        r#"
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {{name: {name}, namespace: {NS}}}
spec:
  parentRefs: [{{name: same-namespace}}]
  rules:
  - {filter}
    backendRefs: [{{name: infra-backend-v1, port: 8080}}]
"#
    )
}

fn accepted(out: &ferrum_gwapi::GatewayOutcome, route: &str) -> (bool, String) {
    let r = out
        .routes
        .iter()
        .find(|r| r.route.name == route)
        .expect("route status");
    let c = r.parents[0]
        .conditions
        .iter()
        .find(|c| c.type_ == "Accepted")
        .expect("Accepted");
    (c.status, c.reason.clone())
}

#[test]
fn fr16_review_header_values_ferrum_rejects_do_not_poison_the_gateway() {
    // CRD-valid, ferrum_config-invalid: non-ASCII value, forbidden header name, bad match value.
    let docs = [
        route_doc(
            "bad-set",
            r#"filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: X-Greeting, value: "héllo"}]}}]"#,
        ),
        route_doc(
            "bad-forbidden",
            r#"filters: [{type: ResponseHeaderModifier, responseHeaderModifier: {add: [{name: Transfer-Encoding, value: chunked}]}}]"#,
        ),
        route_doc(
            "bad-match",
            r#"matches: [{headers: [{name: x-v, value: "wörld"}]}]"#,
        ),
        route_doc(
            "good",
            r#"filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: X-Ok, value: fine}]}}]"#,
        ),
    ]
    .join("---\n");
    let out = view(&docs).translate(NS, "same-namespace");
    for bad in ["bad-set", "bad-forbidden", "bad-match"] {
        assert_eq!(
            accepted(&out, bad),
            (false, "UnsupportedValue".to_owned()),
            "{bad}"
        );
    }
    assert!(accepted(&out, "good").0);
    assert!(
        out.config.routes.iter().all(|r| !r.id.contains("/bad-")),
        "rejected routes are not emitted"
    );
    assert!(!out.config.routes.is_empty());
    assert_loads(&out, "config with rejected tenant routes");
}

#[test]
fn fr16_review_reserved_operations_port_is_not_claimable() {
    let gw = format!(
        r#"
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {{name: ops-clash, namespace: {NS}}}
spec:
  gatewayClassName: ferrum
  listeners:
  - {{name: clash, port: 9090, protocol: HTTP}}
  - {{name: fine, port: 8080, protocol: HTTP}}
"#
    );
    let out = view(&gw).translate(NS, "ops-clash");
    let clash = out
        .gateway
        .listeners
        .iter()
        .find(|l| l.name == "clash")
        .expect("listener");
    assert!(
        clash
            .conditions
            .iter()
            .any(|c| c.type_ == "Accepted" && !c.status && c.reason == "PortUnavailable")
    );
    assert!(out.config.listeners.iter().all(|l| l.bind.port() != 9090));
    assert_eq!(
        out.service_ports.iter().map(|p| p.port).collect::<Vec<_>>(),
        vec![8080]
    );
}
