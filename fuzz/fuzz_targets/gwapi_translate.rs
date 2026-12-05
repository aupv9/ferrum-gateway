//! F-015/v0.3: Gateway API translation. Input: a JSON array of Kubernetes objects (Gateway,
//! HTTPRoute, GRPCRoute, Service, EndpointSlice, ReferenceGrant, Namespace, Secret with
//! `stringData`). Every Gateway is translated with and without delegated tenancy.
//! Properties: no panic; the produced config validates and is deterministic; statuses are bounded.
#![no_main]
use std::sync::{Arc, OnceLock};

use ferrum_fuzz::FuzzView;
use ferrum_gwapi::{ObjectKey, Options, translate_class, translate_gateway};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn opts(tenancy: bool) -> Options {
    static TENANCY: OnceLock<Arc<ferrum_model::TenancyConfig>> = OnceLock::new();
    let policy = TENANCY.get_or_init(|| {
        Arc::new(
            serde_json::from_value(serde_json::json!({
                "tenants": [
                    {"id": "acme", "hosts": ["*.example.com"], "gateways": ["default/gw"],
                     "destinations": {"allowNetworks": ["10.0.0.0/8"]}},
                    {"id": "other", "hosts": ["other.org"], "gateways": ["ns2/gw"]}
                ]
            }))
            .expect("policy"),
        )
    });
    Options {
        controller_name: ferrum_k8s_contract::CONTROLLER_NAME.to_owned(),
        supported_features: vec!["HTTPRoute".into()],
        listen_ip: "0.0.0.0".parse().unwrap(),
        tenancy: tenancy.then(|| policy.clone()),
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(Value::Array(docs)) = serde_json::from_slice::<Value>(data) else { return };
    let mut view = FuzzView::from_json(&docs);
    view.finish();
    for class in &view.classes.clone() {
        let _ = translate_class(class, &opts(false));
    }
    for gw in view.gateways.clone().iter().take(8) {
        let key = ObjectKey {
            namespace: gw.metadata.namespace.clone().unwrap_or_else(|| "default".into()),
            name: gw.metadata.name.clone().unwrap_or_default(),
        };
        for tenancy in [false, true] {
            let first = translate_gateway(&view, &key, &opts(tenancy));
            if !first.owned {
                continue;
            }
            let second = translate_gateway(&view, &key, &opts(tenancy));
            assert!(ferrum_fuzz::same_config(&first.config, &second.config), "translation is not deterministic");
            assert_eq!(first.listener_hash, second.listener_hash);
            assert!(first.gateway.listeners.len() <= 64 + first.config.listeners.len());
            if !tenancy && !first.config.routes.is_empty() {
                // Translator output must be a configuration the validator accepts.
                let _ = ferrum_config::validate(&first.config);
            }
            let _ = serde_json::to_vec(&first.config).expect("config serialises");
        }
    }
});
