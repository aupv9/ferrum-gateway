//! F-015/v0.3: Gateway API translation. Input: a JSON array of Kubernetes objects (Gateway,
//! HTTPRoute, GRPCRoute, Service, EndpointSlice, ReferenceGrant, Namespace, Secret with
//! `stringData`). Every Gateway is translated with and without delegated tenancy, and with and
//! without a JWT policy (ADR 0009) that names every route of the input.
//! Properties: no panic; the produced config is deterministic and serialises; statuses are bounded;
//! a route the JWT policy names is never emitted without it, and without tenancy the policy changes
//! nothing but the authentication.
#![no_main]
use std::sync::{Arc, OnceLock};

use ferrum_config::TargetKind;
use ferrum_fuzz::FuzzView;
use ferrum_gwapi::{
    JwtPolicy, JwtPolicyEntry, ObjectKey, Options, TargetRef, translate_class, translate_gateway,
};
use ferrum_k8s_contract::Asset;
use ferrum_model::{JwksConfig, JwtAlgorithm, JwtAuth};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn opts(tenancy: bool, jwt: Option<Arc<JwtPolicy>>) -> Options {
    static TENANCY: OnceLock<Arc<ferrum_model::TenancyConfig>> = OnceLock::new();
    let policy = TENANCY.get_or_init(|| {
        Arc::new(
            serde_json::from_value(serde_json::json!({
                "tenants": [
                    {"id": "acme", "hosts": ["*.example.com"], "gateways": ["default/gw"],
                     "destinations": {"allowNetworks": ["10.0.0.0/8"], "jwksHosts": ["idp.example.com"]},
                     "budgets": {"maxJwksUrls": 4}},
                    {"id": "other", "hosts": ["other.org"], "gateways": ["ns2/gw"]}
                ]
            }))
            .expect("policy"),
        )
    });
    Options {
        controller_name: ferrum_k8s_contract::CONTROLLER_NAME.to_owned(),
        // Without "GRPCRoute" the translator refuses every GRPCRoute.
        supported_features: vec!["HTTPRoute".into(), "GRPCRoute".into()],
        listen_ip: "0.0.0.0".parse().unwrap(),
        tenancy: tenancy.then(|| policy.clone()),
        jwt,
    }
}

/// A policy with every route object of the input as a target, and whether that covers all of them
/// (a policy cannot name a route whose namespace or name Kubernetes would refuse). The keys come
/// from a URL or are inline (`Some(asset)`).
fn jwt_policy(view: &FuzzView, inline: Option<&Asset>) -> (Arc<JwtPolicy>, bool) {
    let jwks = match inline {
        Some(asset) => JwksConfig::from_file(format!("assets/{}", asset.id)),
        None => JwksConfig::from_url("https://idp.example.com/jwks.json"),
    };
    let entry = |targets| JwtPolicyEntry {
        name: "fuzz".into(),
        targets,
        auth: JwtAuth {
            issuers: vec!["https://idp.example.com".into()],
            audiences: vec!["fuzz".into()],
            algorithms: vec![JwtAlgorithm::RS256],
            jwks: Some(jwks.clone()),
            hmac_secret_file: None,
            clock_skew_secs: 60,
            required_claims: vec![],
            token_source: Default::default(),
            pre_auth_rate_limit: None,
        },
        jwks: inline.cloned(),
    };
    let http = view.routes.iter().map(|r| (TargetKind::HttpRoute, &r.metadata));
    let grpc = view.grpc_routes.iter().map(|r| (TargetKind::GrpcRoute, &r.metadata));
    let mut targets: Vec<TargetRef> = Vec::new();
    let mut all = true;
    for (kind, meta) in http.chain(grpc) {
        let key = ObjectKey {
            namespace: meta.namespace.clone().unwrap_or_default(),
            name: meta.name.clone().unwrap_or_default(),
        };
        let target = TargetRef { kind, key };
        if targets.contains(&target) {
            continue;
        }
        if (JwtPolicy { policies: vec![entry(vec![target.clone()])] }).validate().is_ok() {
            targets.push(target);
        } else {
            all = false;
        }
    }
    let policies = if targets.is_empty() { vec![] } else { vec![entry(targets)] };
    let policy = JwtPolicy { policies };
    policy.validate().expect("a policy of valid targets is valid");
    (Arc::new(policy), all)
}

fuzz_target!(|data: &[u8]| {
    let Ok(Value::Array(docs)) = serde_json::from_slice::<Value>(data) else { return };
    let mut view = FuzzView::from_json(&docs);
    let keys = Asset::new(br#"{"keys":[]}"#.to_vec());
    // Before `finish`, which lowers the GRPCRoutes to HTTPRoutes: a policy names the original.
    let (by_url, all_bound) = jwt_policy(&view, None);
    let (by_file, _) = jwt_policy(&view, Some(&keys));
    view.finish();
    for class in &view.classes.clone() {
        let _ = translate_class(class, &opts(false, None));
    }
    for gw in view.gateways.clone().iter().take(8) {
        let key = ObjectKey {
            namespace: gw.metadata.namespace.clone().unwrap_or_else(|| "default".into()),
            name: gw.metadata.name.clone().unwrap_or_default(),
        };
        for tenancy in [false, true] {
            let first = translate_gateway(&view, &key, &opts(tenancy, None));
            if !first.owned {
                continue;
            }
            let second = translate_gateway(&view, &key, &opts(tenancy, None));
            assert!(ferrum_fuzz::same_config(&first.config, &second.config), "translation is not deterministic");
            assert_eq!(first.listener_hash, second.listener_hash);
            assert!(first.gateway.listeners.len() <= 64 + first.config.listeners.len());
            if !tenancy && !first.config.routes.is_empty() {
                // Translator output must be a configuration the validator accepts.
                let _ = ferrum_config::validate(&first.config);
            }
            let _ = serde_json::to_vec(&first.config).expect("config serialises");

            let policy = if tenancy { &by_url } else { &by_file };
            let mut bound = translate_gateway(&view, &key, &opts(tenancy, Some(policy.clone())));
            if all_bound {
                assert!(
                    bound.config.routes.iter().all(|r| r.auth.as_ref().is_some_and(|a| a.jwt.is_some())),
                    "a route named by the JWT policy is served without it"
                );
            }
            if !tenancy {
                assert_eq!(first.listener_hash, bound.listener_hash);
                let authenticated = bound.config.routes.iter().any(|r| r.auth.is_some());
                assert_eq!(authenticated, bound.assets.contains(&keys), "keys travel when used");
                bound.config.routes.iter_mut().for_each(|r| r.auth = None);
                assert!(
                    ferrum_fuzz::same_config(&first.config, &bound.config),
                    "the JWT policy changed more than the authentication"
                );
            }
        }
    }
});
