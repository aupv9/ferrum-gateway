//! Shared helpers for the cargo-fuzz targets (F-015). Not part of the product.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use ferrum_gwapi::{
    ClusterView, EndpointSlice, Gateway, GatewayClass, HTTPRoute, ObjectKey, ReferenceGrant,
    SecretLookup, Service, TlsSecret,
};
use serde_json::{Value, json};

/// Split `data` at every 0x1E (ASCII record separator) into at most `max` parts. Text-based seed
/// corpora stay valid under byte-level mutation this way.
pub fn split_records(data: &[u8], max: usize) -> Vec<&[u8]> {
    data.splitn(max, |b| *b == 0x1E).collect()
}

/// Pick a pooled string for `pick` (so collisions between routes/requests are likely) or fall
/// back to `raw`.
pub fn pooled<'a>(pool: &'a [&'a str], pick: u8, raw: &'a str) -> &'a str {
    match pool.get(usize::from(pick) % (pool.len() + 2)) {
        Some(item) => item,
        None => raw,
    }
}

/// A `ClusterView` built from a JSON array of Kubernetes objects (the fuzz input).
#[derive(Default)]
pub struct FuzzView {
    pub classes: Vec<Arc<GatewayClass>>,
    pub gateways: Vec<Arc<Gateway>>,
    pub routes: Vec<Arc<HTTPRoute>>,
    pub grpc_routes: Vec<Arc<ferrum_gwapi::grpc::GRPCRoute>>,
    pub grants: Vec<(String, Arc<ReferenceGrant>)>,
    pub services: BTreeMap<ObjectKey, Arc<Service>>,
    pub slices: Vec<(ObjectKey, Arc<EndpointSlice>)>,
    pub namespaces: BTreeMap<String, BTreeMap<String, String>>,
    pub secrets: BTreeMap<ObjectKey, (Vec<u8>, Vec<u8>)>,
}

fn ns_of(v: &Value) -> String {
    v["metadata"]["namespace"].as_str().unwrap_or("default").to_owned()
}

fn name_of(v: &Value) -> String {
    v["metadata"]["name"].as_str().unwrap_or("").to_owned()
}

impl FuzzView {
    /// Always has a GatewayClass owned by this controller. Objects that do not deserialize are
    /// skipped (the API server would have refused them).
    pub fn from_json(docs: &[Value]) -> Self {
        let mut view = FuzzView::default();
        if let Ok(class) = serde_json::from_value(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
            "metadata": {"name": "ferrum", "generation": 1},
            "spec": {"controllerName": ferrum_k8s_contract::CONTROLLER_NAME}
        })) {
            view.classes.push(Arc::new(class));
        }
        for doc in docs.iter().take(64) {
            view.add(doc.clone());
        }
        view
    }

    fn add(&mut self, doc: Value) {
        let kind = doc["kind"].as_str().unwrap_or("").to_owned();
        let key = ObjectKey { namespace: ns_of(&doc), name: name_of(&doc) };
        match kind.as_str() {
            "Namespace" => {
                let mut labels: BTreeMap<String, String> = doc["metadata"]["labels"]
                    .as_object()
                    .map(|m| {
                        m.iter()
                            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_owned()))
                            .collect()
                    })
                    .unwrap_or_default();
                labels.insert("kubernetes.io/metadata.name".into(), name_of(&doc));
                self.namespaces.insert(name_of(&doc), labels);
            }
            "GatewayClass" => {
                if let Ok(c) = serde_json::from_value(doc) {
                    self.classes.push(Arc::new(c));
                }
            }
            "Gateway" => {
                if let Ok(g) = serde_json::from_value::<Gateway>(doc) {
                    self.gateways.push(Arc::new(g));
                }
            }
            "HTTPRoute" => {
                if let Ok(r) = serde_json::from_value::<HTTPRoute>(doc) {
                    self.routes.push(Arc::new(r));
                }
            }
            "GRPCRoute" => {
                if let Ok(r) = serde_json::from_value::<ferrum_gwapi::grpc::GRPCRoute>(doc) {
                    self.grpc_routes.push(Arc::new(r));
                }
            }
            "ReferenceGrant" => {
                if let Ok(g) = serde_json::from_value(doc) {
                    self.grants.push((key.namespace, Arc::new(g)));
                }
            }
            "Service" => {
                if let Ok(s) = serde_json::from_value(doc) {
                    self.services.insert(key, Arc::new(s));
                }
            }
            "EndpointSlice" => {
                if let Ok(slice) = serde_json::from_value::<EndpointSlice>(doc) {
                    let svc = slice
                        .metadata
                        .labels
                        .as_ref()
                        .and_then(|l| l.get("kubernetes.io/service-name"))
                        .cloned()
                        .unwrap_or_default();
                    let owner = ObjectKey {
                        namespace: slice.metadata.namespace.clone().unwrap_or_default(),
                        name: svc,
                    };
                    self.slices.push((owner, Arc::new(slice)));
                }
            }
            "Secret" => {
                let cert = doc["stringData"]["tls.crt"].as_str().unwrap_or("").as_bytes().to_vec();
                let key_pem = doc["stringData"]["tls.key"].as_str().unwrap_or("").as_bytes().to_vec();
                self.secrets.insert(key, (cert, key_pem));
            }
            _ => {}
        }
    }

    /// GRPCRoutes lowered exactly as the controller does, merged with the HTTPRoutes.
    pub fn finish(&mut self) {
        let (lowered, _failed) = ferrum_gwapi::grpc::translate_grpc_routes(&self.grpc_routes);
        self.routes.extend(lowered);
    }
}

impl ClusterView for FuzzView {
    fn gateway_class(&self, name: &str) -> Option<Arc<GatewayClass>> {
        self.classes.iter().find(|c| c.metadata.name.as_deref() == Some(name)).cloned()
    }
    fn gateway(&self, key: &ObjectKey) -> Option<Arc<Gateway>> {
        self.gateways
            .iter()
            .find(|g| {
                g.metadata.name.as_deref() == Some(&key.name)
                    && g.metadata.namespace.as_deref().unwrap_or("default") == key.namespace
            })
            .cloned()
    }
    fn routes_for_gateway(&self, gw: &ObjectKey) -> Vec<Arc<HTTPRoute>> {
        self.routes
            .iter()
            .filter(|r| {
                let rns = r.metadata.namespace.clone().unwrap_or_default();
                r.spec.parent_refs.iter().flatten().any(|p| {
                    p.name == gw.name && p.namespace.as_deref().unwrap_or(&rns) == gw.namespace
                })
            })
            .cloned()
            .collect()
    }
    fn reference_grants(&self, namespace: &str) -> Vec<Arc<ReferenceGrant>> {
        self.grants.iter().filter(|(ns, _)| ns == namespace).map(|(_, g)| g.clone()).collect()
    }
    fn service(&self, key: &ObjectKey) -> Option<Arc<Service>> {
        self.services.get(key).cloned()
    }
    fn endpoint_slices(&self, service: &ObjectKey) -> Vec<Arc<EndpointSlice>> {
        self.slices.iter().filter(|(k, _)| k == service).map(|(_, s)| s.clone()).collect()
    }
    fn namespace_labels(&self, namespace: &str) -> Option<BTreeMap<String, String>> {
        self.namespaces.get(namespace).cloned()
    }
    fn tls_secret(&self, key: &ObjectKey) -> SecretLookup {
        match self.secrets.get(key) {
            Some((c, k)) if c.is_empty() && k.is_empty() => SecretLookup::WrongType,
            Some((c, k)) => SecretLookup::Found(TlsSecret { cert_pem: c.clone(), key_pem: k.clone() }),
            None => SecretLookup::NotFound,
        }
    }
}

/// `ferrum_model::Config` has no `PartialEq`; compare canonical JSON instead.
pub fn same_config(a: &ferrum_model::Config, b: &ferrum_model::Config) -> bool {
    serde_json::to_value(a).ok() == serde_json::to_value(b).ok()
}
