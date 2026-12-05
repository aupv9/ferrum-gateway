//! GatewayInfrastructure (Gateway API v1.7.0): translation of `spec.infrastructure`. The Go tests
//! are GatewayInfrastructureMetadata and GatewayInvalidParametersRef; manifests are the vendored
//! copies (testdata/conformance-v1.7.0).

mod common;

use common::*;

const INFRA: &str = "gateway-conformance-infra";

fn gateway_text(infrastructure: &str) -> String {
    format!(
        "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata:\n  name: gw\n  namespace: {INFRA}\nspec:\n  gatewayClassName: {{GATEWAY_CLASS_NAME}}\n  listeners:\n  - name: http\n    port: 80\n    protocol: HTTP\n{infrastructure}"
    )
}

fn translate_inline(infrastructure: &str) -> ferrum_gwapi::GatewayOutcome {
    let base = testdata("base-manifests.yaml");
    let view = FixtureView::from_texts(&[base], &[gateway_text(infrastructure)]);
    view.translate(INFRA, "gw")
}

#[test]
fn fr16_infra_metadata_manifest_propagates_labels_and_annotations() {
    // GatewayInfrastructureMetadata
    let view = FixtureView::load("gateway-infrastructure.yaml");
    let o = view.translate(INFRA, "gateway-with-infrastructure-metadata");
    assert!(o.owned);
    assert_eq!(
        o.infrastructure.annotations.get("key1").map(String::as_str),
        Some("value1")
    );
    assert_eq!(
        o.infrastructure.labels.get("key2").map(String::as_str),
        Some("value2")
    );
    assert_eq!(o.gateway.conditions[0].type_, "Accepted");
    assert!(
        o.gateway.conditions[0].status,
        "{:?}",
        o.gateway.conditions[0]
    );
}

#[test]
fn fr16_infra_invalid_parameters_ref_is_accepted_false_invalid_parameters() {
    // GatewayInvalidParametersRef
    let view = FixtureView::load("gateway-invalid-parameters-ref.yaml");
    let o = view.translate(INFRA, "gateway-invalid-parameters-ref");
    assert!(o.owned);
    let c = &o.gateway.conditions[0];
    assert_eq!(
        (c.type_.as_str(), c.status, c.reason.as_str()),
        ("Accepted", false, "InvalidParameters")
    );
    assert!(c.message.contains("invalid.io"), "{}", c.message);
    // the rest of the status is still produced (listeners are fine)
    assert_eq!(o.gateway.listeners.len(), 1);
}

#[test]
fn fr16_infra_reserved_keys_are_dropped_and_ordinary_ones_kept() {
    let o = translate_inline(
        "  infrastructure:\n    labels:\n      app.kubernetes.io/managed-by: evil\n      ferrum.io/gateway-hash: deadbeef\n      gateway.networking.k8s.io/gateway-name: other\n      team: web\n    annotations:\n      ferrum.io/gateway: other/gw\n      ferrum.io/listener-hash: x\n      example.com/owner: me\n      service.beta.kubernetes.io/aws-load-balancer-type: nlb\n",
    );
    assert_eq!(
        o.infrastructure.labels.len(),
        1,
        "{:?}",
        o.infrastructure.labels
    );
    assert_eq!(o.infrastructure.labels["team"], "web");
    assert_eq!(
        o.infrastructure.annotations.len(),
        2,
        "{:?}",
        o.infrastructure.annotations
    );
    assert!(
        o.infrastructure
            .annotations
            .contains_key("example.com/owner")
    );
    assert!(o.gateway.conditions[0].status);
}

#[test]
fn fr16_infra_absent_means_empty_and_parameters_ref_beats_nothing_else() {
    let o = translate_inline("");
    assert!(o.infrastructure.labels.is_empty() && o.infrastructure.annotations.is_empty());
    assert!(o.gateway.conditions[0].status);
    // labels still propagate even when parametersRef makes the Gateway not Accepted
    let o = translate_inline(
        "  infrastructure:\n    labels:\n      team: web\n    parametersRef:\n      group: example.com\n      kind: Params\n      name: p\n",
    );
    assert_eq!(o.gateway.conditions[0].reason, "InvalidParameters");
    assert_eq!(o.infrastructure.labels["team"], "web");
}
