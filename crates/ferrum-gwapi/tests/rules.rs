//! Unit tests per translation rule (design section 7.1) on small inline manifests.

mod common;

use common::*;
use ferrum_gwapi::{ClusterView, GatewayOutcome, ObjectKey};
use proptest::prelude::*;

const BASE: &str = r#"
apiVersion: v1
kind: Namespace
metadata: {name: default}
---
apiVersion: v1
kind: Namespace
metadata: {name: other, labels: {env: prod}}
---
apiVersion: v1
kind: Namespace
metadata: {name: dev, labels: {env: dev}}
---
apiVersion: v1
kind: Service
metadata: {name: svc, namespace: default}
spec: {ports: [{name: http, port: 80, targetPort: 8080}]}
---
apiVersion: v1
kind: Service
metadata: {name: svc2, namespace: default}
spec: {ports: [{name: http, port: 80, targetPort: 8080}]}
---
apiVersion: v1
kind: Service
metadata: {name: h2, namespace: default}
spec: {ports: [{name: http, port: 80, targetPort: 8080, appProtocol: kubernetes.io/h2c}]}
---
apiVersion: v1
kind: Service
metadata: {name: ws, namespace: default}
spec: {ports: [{name: http, port: 80, targetPort: 8080, appProtocol: kubernetes.io/ws}]}
---
apiVersion: v1
kind: Service
metadata: {name: weird, namespace: default}
spec: {ports: [{name: http, port: 80, targetPort: 8080, appProtocol: "example.com/foo"}]}
---
apiVersion: v1
kind: Service
metadata: {name: remote, namespace: other}
spec: {ports: [{name: http, port: 80, targetPort: 8080}]}
"#;

const GW: &str = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: gw, namespace: default}
spec:
  gatewayClassName: ferrum
  listeners:
  - {name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}
"#;

fn view(extra: &str) -> FixtureView {
    FixtureView::from_texts(&[BASE.to_owned()], &[extra.to_owned()])
}

fn run(extra: &str) -> GatewayOutcome {
    let outcome = view(extra).translate("default", "gw");
    assert_loads(&outcome, "inline scenario");
    outcome
}

fn route(name: &str, body: &str) -> String {
    format!(
        "---\napiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {{name: {name}, namespace: default}}\nspec:\n  parentRefs: [{{name: gw}}]\n{body}\n"
    )
}

fn rules(r: &str) -> String {
    format!("{GW}{}", route("r", &format!("  rules:\n{r}")))
}

#[test]
fn fr16_path_prefix_trailing_slash_is_ignored() {
    let o = run(&rules(
        "  - matches: [{path: {type: PathPrefix, value: /a/}}, {path: {type: PathPrefix, value: /}}, {path: {type: Exact, value: /e/}}]\n    backendRefs: [{name: svc, port: 80}]",
    ));
    let paths: Vec<_> = o
        .config
        .routes
        .iter()
        .map(|r| (r.path.clone(), r.path_prefix.clone()))
        .collect();
    assert_eq!(
        paths,
        vec![
            (None, Some("/a".into())),
            (None, Some("/".into())),
            (Some("/e/".into()), None)
        ]
    );
}

#[test]
fn fr16_default_match_is_prefix_slash_and_single_backend_is_upstream() {
    let o = run(&rules("  - backendRefs: [{name: svc, port: 80}]"));
    let r = &o.config.routes[0];
    assert_eq!(r.path_prefix.as_deref(), Some("/"));
    assert_eq!(r.upstream, "default/svc:80");
    assert!(r.backends.is_empty());
    assert_eq!(r.host, "*");
    assert_eq!(r.listener, "p80");
    assert_eq!(r.label.as_deref(), Some("default/r/r0"));
    assert_eq!(o.service_ports.len(), 1);
    assert_eq!(o.config.listeners[0].bind.to_string(), "0.0.0.0:80");
}

#[test]
fn fr16_weights_zero_and_invalid_backends() {
    let o = run(&rules(
        "  - backendRefs: [{name: svc, port: 80, weight: 3}, {name: svc2, port: 80, weight: 0}, {name: missing, port: 80, weight: 7}]",
    ));
    let b = &o.config.routes[0].backends;
    assert_eq!(b.len(), 3);
    assert_eq!(
        (b[0].weight, b[0].upstream.as_deref()),
        (3, Some("default/svc:80"))
    );
    assert_eq!(
        (b[1].weight, b[1].upstream.as_deref()),
        (0, Some("default/svc2:80"))
    );
    assert_eq!((b[2].weight, b[2].upstream.as_deref()), (7, None));
    let c = parent_conditions(&o, "default", "r");
    assert!(
        c.contains(&"ResolvedRefs=False/BackendNotFound".to_owned()),
        "{c:?}"
    );
    assert!(c.contains(&"Accepted=True/Accepted".to_owned()), "{c:?}");
    assert!(o.deps.services.contains(&ObjectKey {
        namespace: "default".into(),
        name: "missing".into()
    }));
}

#[test]
fn fr16_all_zero_weights_and_omitted_backends_answer_500() {
    for body in [
        "  - backendRefs: [{name: svc, port: 80, weight: 0}]",
        "  - matches: [{path: {value: /x}}]",
        "  - filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: a, value: b}]}}]",
    ] {
        let o = run(&rules(body));
        let r = &o.config.routes[0];
        assert!(r.upstream.is_empty(), "{body}");
        assert_eq!(r.backends.len(), 1, "{body}");
        assert_eq!(r.backends[0].upstream, None, "{body}");
        assert!(o.config.upstreams.is_empty(), "{body}");
    }
}

#[test]
fn fr16_unsupported_regex_match_rejects_route() {
    let o = run(&rules(
        "  - matches: [{path: {type: RegularExpression, value: '/a.*'}}]\n    backendRefs: [{name: svc, port: 80}]",
    ));
    let c = parent_conditions(&o, "default", "r");
    assert!(
        c.contains(&"Accepted=False/UnsupportedValue".to_owned()),
        "{c:?}"
    );
    assert!(o.config.routes.is_empty());
    assert_eq!(o.gateway.listeners[0].attached_routes, 0);
}

#[test]
fn fr16_unsupported_filters_answer_500() {
    for filter in [
        "{type: RequestMirror, requestMirror: {backendRef: {name: svc, port: 80}}}",
        "{type: ExtensionRef, extensionRef: {group: example.com, kind: Foo, name: x}}",
    ] {
        let o = run(&rules(&format!(
            "  - filters: [{filter}]\n    backendRefs: [{{name: svc, port: 80}}]"
        )));
        assert_eq!(o.config.routes[0].backends[0].upstream, None, "{filter}");
        assert!(o.config.routes[0].upstream.is_empty());
    }
    let o = run(&rules(
        "  - timeouts: {backendRequest: 1s}\n    backendRefs: [{name: svc, port: 80}]",
    ));
    assert_eq!(o.config.routes[0].backends[0].upstream, None);
}

#[test]
fn fr16_redirect_and_rewrite_mapping() {
    let o = run(&rules(
        "  - matches: [{path: {value: /r}}]\n    filters: [{type: RequestRedirect, requestRedirect: {scheme: https, hostname: Example.ORG, port: 8443, statusCode: 301, path: {type: ReplaceFullPath, replaceFullPath: /new}}}]\n  - matches: [{path: {value: /w}}]\n    filters: [{type: URLRewrite, urlRewrite: {hostname: back.internal.io, path: {type: ReplacePrefixMatch, replacePrefixMatch: /x}}}]\n    backendRefs: [{name: svc, port: 80}]",
    ));
    let redirect = o.config.routes[0].redirect.as_ref().unwrap();
    assert_eq!(redirect.status_code, 301);
    assert_eq!(redirect.port, Some(8443));
    assert_eq!(redirect.hostname.as_deref(), Some("example.org"));
    assert!(o.config.routes[0].upstream.is_empty() && o.config.routes[0].backends.is_empty());
    let rewrite = o.config.routes[1].rewrite.as_ref().unwrap();
    assert_eq!(rewrite.hostname.as_deref(), Some("back.internal.io"));
    assert_eq!(o.config.routes[1].upstream, "default/svc:80");
}

#[test]
fn fr16_prefix_replacement_needs_prefix_match() {
    let o = run(&rules(
        "  - matches: [{path: {type: Exact, value: /w}}]\n    filters: [{type: URLRewrite, urlRewrite: {path: {type: ReplacePrefixMatch, replacePrefixMatch: /x}}}]\n    backendRefs: [{name: svc, port: 80}]",
    ));
    assert!(
        parent_conditions(&o, "default", "r")
            .contains(&"Accepted=False/UnsupportedValue".to_owned())
    );
    assert!(o.config.routes.is_empty());
}

#[test]
fn fr16_header_modifiers_methods_headers_queries_and_timeout() {
    let o = run(&rules(
        "  - matches: [{method: GET, headers: [{name: X-One, value: a}, {name: x-one, value: b}, {name: Yy, value: c}], queryParams: [{name: q, value: '1'}, {name: q, value: '2'}]}]\n    filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: A, value: '1'}], add: [{name: B, value: '2'}], remove: [C]}}, {type: ResponseHeaderModifier, responseHeaderModifier: {set: [{name: R, value: x}]}}]\n    timeouts: {request: 1m30s}\n    backendRefs: [{name: svc, port: 80, filters: [{type: RequestHeaderModifier, requestHeaderModifier: {set: [{name: Backend, value: v1}]}}]}]",
    ));
    let r = &o.config.routes[0];
    assert_eq!(r.method.as_deref(), Some("GET"));
    assert_eq!(
        r.header_matches
            .iter()
            .map(|h| (h.name.as_str(), h.value.as_str()))
            .collect::<Vec<_>>(),
        vec![("x-one", "a"), ("yy", "c")]
    );
    assert_eq!(r.query_matches.len(), 1);
    assert_eq!(r.query_matches[0].value, "1");
    assert_eq!(r.timeout_ms, Some(90_000));
    let h = r.headers.as_ref().unwrap();
    assert_eq!(h.request.as_ref().unwrap().set[0].name, "A");
    assert_eq!(h.request.as_ref().unwrap().remove, vec!["C"]);
    assert_eq!(h.response.as_ref().unwrap().set[0].name, "R");
    assert_eq!(r.backends[0].headers.as_ref().unwrap().set[0].value, "v1");
}

#[test]
fn fr16_backend_app_protocols() {
    let o = run(&rules(
        "  - matches: [{path: {value: /h}}]\n    backendRefs: [{name: h2, port: 80}]\n  - matches: [{path: {value: /w}}]\n    backendRefs: [{name: ws, port: 80}]\n  - matches: [{path: {value: /x}}]\n    backendRefs: [{name: weird, port: 80}]",
    ));
    let h2 = o
        .config
        .upstreams
        .iter()
        .find(|u| u.id == "default/h2:80")
        .unwrap();
    assert_eq!(h2.protocol, ferrum_model::UpstreamProtocol::Http2);
    assert!(o.config.routes[1].websocket);
    assert!(!o.config.routes[0].websocket);
    assert_eq!(o.config.routes[2].backends[0].upstream, None);
    assert!(
        parent_conditions(&o, "default", "r")
            .contains(&"ResolvedRefs=False/UnsupportedProtocol".to_owned())
    );
}

#[test]
fn fr16_endpoint_selection() {
    let slices = r#"
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: a, namespace: default, labels: {kubernetes.io/service-name: svc}}
addressType: IPv4
ports: [{name: http, port: 8080}, {name: other, port: 9}]
endpoints:
- {addresses: ["10.0.0.2"], conditions: {ready: true}}
- {addresses: ["10.0.0.1"]}
- {addresses: ["10.0.0.3"], conditions: {ready: false}}
- {addresses: ["10.0.0.4"], conditions: {ready: true, terminating: true}}
- {addresses: ["10.0.0.2"], conditions: {ready: true}}
- {addresses: ["not-an-ip"]}
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: b, namespace: default, labels: {kubernetes.io/service-name: svc}}
addressType: IPv6
ports: [{name: http, port: 8080}]
endpoints: [{addresses: ["fd00::5"], conditions: {ready: true}}]
---
apiVersion: discovery.k8s.io/v1
kind: EndpointSlice
metadata: {name: c, namespace: default, labels: {kubernetes.io/service-name: svc}}
addressType: FQDN
ports: [{name: http, port: 8080}]
endpoints: [{addresses: ["example.com"]}]
"#;
    let o = run(&format!(
        "{GW}{}{slices}",
        route("r", "  rules:\n  - backendRefs: [{name: svc, port: 80}]")
    ));
    let addrs: Vec<String> = o.config.upstreams[0]
        .endpoints
        .iter()
        .map(|e| e.address.to_string())
        .collect();
    assert_eq!(
        addrs,
        vec!["10.0.0.1:8080", "10.0.0.2:8080", "[fd00::5]:8080"]
    );
    assert!(o.config.upstreams[0].dynamic);
    assert!(o.deps.services.contains(&ObjectKey {
        namespace: "default".into(),
        name: "svc".into()
    }));
}

#[test]
fn fr16_cross_namespace_backend_needs_grant() {
    let r = route(
        "r",
        "  rules:\n  - backendRefs: [{name: remote, port: 80, namespace: other}]",
    );
    let denied = run(&format!("{GW}{r}"));
    assert!(
        parent_conditions(&denied, "default", "r")
            .contains(&"ResolvedRefs=False/RefNotPermitted".to_owned())
    );
    assert_eq!(denied.config.routes[0].backends[0].upstream, None);
    assert!(denied.deps.grant_namespaces.contains("other"));
    let grant = |to: &str| {
        format!(
            "---\napiVersion: gateway.networking.k8s.io/v1beta1\nkind: ReferenceGrant\nmetadata: {{name: g, namespace: other}}\nspec:\n  from: [{{group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: default}}]\n  to: [{{group: '', kind: Service{to}}}]\n"
        )
    };
    for to in ["", ", name: remote"] {
        let ok = run(&format!("{GW}{r}{}", grant(to)));
        assert!(
            parent_conditions(&ok, "default", "r")
                .contains(&"ResolvedRefs=True/ResolvedRefs".to_owned()),
            "{to}"
        );
        assert_eq!(ok.config.routes[0].upstream, "other/remote:80");
    }
    let wrong = run(&format!("{GW}{r}{}", grant(", name: other-name")));
    assert!(
        parent_conditions(&wrong, "default", "r")
            .contains(&"ResolvedRefs=False/RefNotPermitted".to_owned())
    );
}

#[test]
fn fr16_listener_conflicts() {
    let gw = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: gw, namespace: default}
spec:
  gatewayClassName: ferrum
  listeners:
  - {name: a, port: 80, protocol: HTTP, hostname: x.example.com}
  - {name: b, port: 80, protocol: HTTP, hostname: x.example.com}
  - {name: c, port: 80, protocol: HTTP, hostname: y.example.com}
  - {name: d, port: 80, protocol: HTTPS, hostname: z.example.com, tls: {certificateRefs: [{name: nope}]}}
"#;
    let o = run(gw);
    assert!(listener_conditions(&o, "a").contains(&"Conflicted=False/NoConflicts".to_owned()));
    assert!(listener_conditions(&o, "b").contains(&"Conflicted=True/HostnameConflict".to_owned()));
    assert!(listener_conditions(&o, "c").contains(&"Conflicted=False/NoConflicts".to_owned()));
    assert!(listener_conditions(&o, "d").contains(&"Conflicted=True/ProtocolConflict".to_owned()));
    assert!(listener_conditions(&o, "b").contains(&"Programmed=False/Invalid".to_owned()));
    assert_eq!(o.config.listeners.len(), 1);
}

#[test]
fn fr16_allowed_routes_namespaces() {
    let gw = |from: &str| {
        format!(
            "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata: {{name: gw, namespace: default}}\nspec:\n  gatewayClassName: ferrum\n  listeners:\n  - name: http\n    port: 80\n    protocol: HTTP\n    allowedRoutes: {{namespaces: {from}}}\n"
        )
    };
    let route_in = |ns: &str| {
        format!(
            "---\napiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {{name: r, namespace: {ns}}}\nspec:\n  parentRefs: [{{name: gw, namespace: default}}]\n  rules: [{{backendRefs: [{{name: remote, port: 80, namespace: other}}]}}]\n"
        )
    };
    let attached = |from: &str, ns: &str| {
        let o = view(&format!("{}{}", gw(from), route_in(ns))).translate("default", "gw");
        (
            o.gateway.listeners[0].attached_routes,
            o.deps.uses_namespace_selector,
        )
    };
    assert_eq!(attached("{from: Same}", "other"), (0, false));
    assert_eq!(attached("{}", "other"), (0, false));
    assert_eq!(attached("{from: Same}", "default"), (1, false));
    assert_eq!(attached("{from: All}", "other"), (1, false));
    assert_eq!(
        attached(
            "{from: Selector, selector: {matchLabels: {env: prod}}}",
            "other"
        ),
        (1, true)
    );
    assert_eq!(
        attached(
            "{from: Selector, selector: {matchLabels: {env: prod}}}",
            "dev"
        ),
        (0, true)
    );
    assert_eq!(
        attached(
            "{from: Selector, selector: {matchExpressions: [{key: env, operator: In, values: [dev, qa]}]}}",
            "dev"
        ),
        (1, true)
    );
    assert_eq!(
        attached(
            "{from: Selector, selector: {matchExpressions: [{key: env, operator: NotIn, values: [dev]}]}}",
            "dev"
        ),
        (0, true)
    );
    assert_eq!(attached("{from: Selector}", "other"), (0, true));
}

#[test]
fn fr16_rejected_cases_for_gateway_and_class() {
    use ferrum_gwapi::{GatewayClass, translate_class};
    let other = FixtureView::from_texts(
        &[BASE.to_owned()],
        &["apiVersion: gateway.networking.k8s.io/v1\nkind: GatewayClass\nmetadata: {name: foreign}\nspec: {controllerName: example.com/other}\n---\napiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata: {name: f, namespace: default}\nspec: {gatewayClassName: foreign, listeners: [{name: http, port: 80, protocol: HTTP}]}\n---\napiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata: {name: m, namespace: default}\nspec: {gatewayClassName: missing, listeners: [{name: http, port: 80, protocol: HTTP}]}\n---\napiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata: {name: addr, namespace: default}\nspec: {gatewayClassName: ferrum, addresses: [{value: 1.2.3.4}], listeners: [{name: http, port: 80, protocol: HTTP}]}\n"
            .to_owned()],
    );
    for name in ["f", "m", "absent"] {
        let o = other.translate("default", name);
        assert!(!o.owned, "{name}");
        assert!(o.config.listeners.is_empty() && o.config.routes.is_empty() && o.assets.is_empty());
    }
    let addr = other.translate("default", "addr");
    assert!(addr.owned);
    assert_eq!(addr.gateway.conditions[0].reason, "UnsupportedAddress");
    assert!(!addr.gateway.conditions[0].status);

    let mut opts = options();
    opts.supported_features = vec!["B".into(), "A".into(), "B".into()];
    let foreign: std::sync::Arc<GatewayClass> = other.gateway_class("foreign").unwrap();
    assert!(!translate_class(&foreign, &opts).owned);
    let ours = other.gateway_class("ferrum").unwrap();
    let out = translate_class(&ours, &opts);
    assert!(out.owned && out.accepted.status);
    assert_eq!(out.supported_features, vec!["A", "B"]);
    let mut with_params = (*ours).clone();
    with_params.spec.parameters_ref = Some(Default::default());
    let out = translate_class(&with_params, &opts);
    assert_eq!(
        (out.accepted.status, out.accepted.reason.as_str()),
        (false, "InvalidParameters")
    );
}

#[test]
fn fr16_section_name_and_port_select_listeners() {
    let gw = r#"
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: gw, namespace: default}
spec:
  gatewayClassName: ferrum
  listeners:
  - {name: a, port: 80, protocol: HTTP, hostname: a.example.com}
  - {name: b, port: 8080, protocol: HTTP}
"#;
    let r = |parent: &str| {
        format!(
            "---\napiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {{name: r, namespace: default}}\nspec:\n  parentRefs: [{parent}]\n  rules: [{{backendRefs: [{{name: svc, port: 80}}]}}]\n"
        )
    };
    let hosts = |parent: &str| {
        let o = run(&format!("{gw}{}", r(parent)));
        o.config
            .routes
            .iter()
            .map(|r| format!("{}|{}", r.listener, r.host))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        hosts("{name: gw, sectionName: a}"),
        vec!["p80|a.example.com"]
    );
    assert_eq!(hosts("{name: gw, port: 8080}"), vec!["p8080|*"]);
    assert_eq!(hosts("{name: gw}"), vec!["p80|a.example.com", "p8080|*"]);
    assert!(hosts("{name: gw, sectionName: a, port: 8080}").is_empty());
}

#[test]
fn fr16_route_precedence_follows_age_then_name() {
    let r = |name: &str, ts: &str| {
        format!(
            "---\napiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nmetadata: {{name: {name}, namespace: default, creationTimestamp: '{ts}'}}\nspec:\n  parentRefs: [{{name: gw}}]\n  rules: [{{backendRefs: [{{name: svc, port: 80}}]}}]\n"
        )
    };
    let o = run(&format!(
        "{GW}{}{}{}",
        r("zeta", "2020-01-01T00:00:00Z"),
        r("alpha", "2021-01-01T00:00:00Z"),
        r("beta", "2021-01-01T00:00:00Z")
    ));
    let order: Vec<_> = o
        .config
        .routes
        .iter()
        .map(|r| r.id.split('/').nth(1).unwrap().to_owned())
        .collect();
    assert_eq!(order, vec!["zeta", "alpha", "beta"]);
    assert_eq!(
        o.config
            .routes
            .iter()
            .map(|r| r.order.unwrap())
            .collect::<Vec<_>>(),
        vec![0, 10_000, 20_000]
    );
}

fn permuted(view: &FixtureView, perm: &[usize]) -> serde_json::Value {
    let v = FixtureView {
        classes: view.classes.clone(),
        gateways: view.gateways.clone(),
        routes: perm.iter().map(|&i| view.routes[i].clone()).collect(),
        services: view.services.clone(),
        slices: view.slices.clone(),
        namespaces: view.namespaces.clone(),
        ..Default::default()
    };
    summarize(&v.translate("default", "gw"))
}

proptest! {
    #[test]
    fn fr16_translation_is_deterministic_under_input_shuffle(perm in Just((0..4usize).collect::<Vec<_>>()).prop_shuffle()) {
        let mut text = GW.to_owned();
        for (i, host) in ["a.example.com", "b.example.com", "*.example.com", "a.example.com"].iter().enumerate() {
            text.push_str(&route(
                &format!("r{i}"),
                &format!("  hostnames: ['{host}']\n  rules:\n  - matches: [{{path: {{value: /p{i}}}}}]\n    backendRefs: [{{name: svc, port: 80}}]"),
            ));
        }
        let v = view(&text);
        let reference = permuted(&v, &[0, 1, 2, 3]);
        prop_assert_eq!(permuted(&v, &perm), reference);
    }

    #[test]
    fn fr16_output_always_passes_config_validation(
        prefix in "/[a-z]{1,5}(/[a-z]{1,5}){0,2}/?",
        weights in proptest::collection::vec(0u32..5, 1..4),
        host in proptest::option::of("[a-z]{1,6}\\.example\\.com"),
    ) {
        let backends: Vec<String> = weights.iter().enumerate()
            .map(|(i, w)| format!("{{name: {}, port: 80, weight: {w}}}", ["svc", "svc2", "missing", "weird"][i]))
            .collect();
        let hostnames = host.map(|h| format!("  hostnames: [{h}]\n")).unwrap_or_default();
        let text = format!("{GW}{}", route("r", &format!("{hostnames}  rules:\n  - matches: [{{path: {{value: {prefix}}}}}]\n    backendRefs: [{}]", backends.join(", "))));
        let o = view(&text).translate("default", "gw");
        assert_loads(&o, "proptest");
    }
}
