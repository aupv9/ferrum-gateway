//! Test fixtures: a `ClusterView` loaded from multi-document YAML (vendored conformance manifests).
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use ferrum_gwapi::{
    ClusterView, EndpointSlice, Gateway, GatewayClass, GatewayOutcome, HTTPRoute, ObjectKey,
    Options, ReferenceGrant, SecretLookup, Service, TlsSecret,
};
use k8s_openapi::api::core::v1::Secret;
use openssl::{
    asn1::Asn1Time,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{X509, X509NameBuilder, extension::SubjectAlternativeName},
};
use serde_json::{Value, json};

pub const CLASS: &str = "ferrum";

#[derive(Default)]
pub struct FixtureView {
    pub classes: Vec<Arc<GatewayClass>>,
    pub gateways: Vec<Arc<Gateway>>,
    pub routes: Vec<Arc<HTTPRoute>>,
    pub grants: Vec<(String, Arc<ReferenceGrant>)>,
    pub services: BTreeMap<ObjectKey, Arc<Service>>,
    pub slices: Vec<(ObjectKey, Arc<EndpointSlice>)>,
    pub namespaces: BTreeMap<String, BTreeMap<String, String>>,
    pub secrets: BTreeMap<ObjectKey, SecretKind>,
    /// Gateway names defined by the scenario file itself (not the base manifests).
    pub scenario_gateways: Vec<ObjectKey>,
}

pub enum SecretKind {
    Valid,
    Pem(TlsSecret),
    Wrong,
    Malformed(String),
}

fn ns_of(v: &Value) -> String {
    v["metadata"]["namespace"]
        .as_str()
        .unwrap_or("default")
        .to_owned()
}
fn name_of(v: &Value) -> String {
    v["metadata"]["name"].as_str().unwrap_or("").to_owned()
}

pub fn testdata(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("testdata/conformance-v1.7.0")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

impl FixtureView {
    /// Load YAML documents. `scenario` marks which text defines the scenario's own Gateways.
    pub fn from_texts(base: &[String], scenario: &[String]) -> Self {
        let mut view = FixtureView::default();
        view.classes.push(Arc::new(
            serde_json::from_value(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
                "metadata": {"name": CLASS, "generation": 1},
                "spec": {"controllerName": ferrum_k8s_contract::CONTROLLER_NAME}
            }))
            .unwrap(),
        ));
        for (text, is_scenario) in base
            .iter()
            .map(|t| (t, false))
            .chain(scenario.iter().map(|t| (t, true)))
        {
            let text = text.replace("{GATEWAY_CLASS_NAME}", CLASS);
            let docs: Vec<Value> = serde_saphyr::from_multiple(&text).expect("parse fixture yaml");
            for doc in docs {
                view.add(doc, is_scenario);
            }
        }
        view.synthesize_endpoints();
        view
    }

    pub fn load(scenario_file: &str) -> Self {
        Self::from_texts(
            &[testdata("base-manifests.yaml")],
            &[testdata(scenario_file)],
        )
    }

    pub fn add(&mut self, doc: Value, is_scenario: bool) {
        let kind = doc["kind"].as_str().unwrap_or("").to_owned();
        match kind.as_str() {
            "Namespace" => {
                let labels = doc["metadata"]["labels"]
                    .as_object()
                    .map(|m| {
                        m.iter()
                            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_owned()))
                            .collect()
                    })
                    .unwrap_or_default();
                let mut labels: BTreeMap<String, String> = labels;
                // The API server adds this label to every namespace.
                labels.insert("kubernetes.io/metadata.name".into(), name_of(&doc));
                self.namespaces.insert(name_of(&doc), labels);
            }
            "GatewayClass" => self
                .classes
                .push(Arc::new(serde_json::from_value(doc).expect("GatewayClass"))),
            "Gateway" => {
                let key = ObjectKey {
                    namespace: ns_of(&doc),
                    name: name_of(&doc),
                };
                if is_scenario {
                    self.scenario_gateways.push(key);
                }
                let mut gw: Gateway = serde_json::from_value(doc).expect("Gateway");
                gw.metadata.generation.get_or_insert(1);
                self.gateways.push(Arc::new(gw));
            }
            "HTTPRoute" => {
                let mut route: HTTPRoute = serde_json::from_value(doc).expect("HTTPRoute");
                route.metadata.generation.get_or_insert(1);
                self.routes.push(Arc::new(route));
            }
            "ReferenceGrant" => {
                let ns = ns_of(&doc);
                self.grants.push((
                    ns,
                    Arc::new(serde_json::from_value(doc).expect("ReferenceGrant")),
                ));
            }
            "Service" => {
                let key = ObjectKey {
                    namespace: ns_of(&doc),
                    name: name_of(&doc),
                };
                self.services
                    .insert(key, Arc::new(serde_json::from_value(doc).expect("Service")));
            }
            "EndpointSlice" => {
                let slice: EndpointSlice = serde_json::from_value(doc).expect("EndpointSlice");
                let svc = slice
                    .metadata
                    .labels
                    .as_ref()
                    .and_then(|l| l.get("kubernetes.io/service-name"))
                    .cloned()
                    .unwrap_or_default();
                let key = ObjectKey {
                    namespace: slice.metadata.namespace.clone().unwrap_or_default(),
                    name: svc,
                };
                self.slices.push((key, Arc::new(slice)));
            }
            "Secret" => {
                let secret: Secret = serde_json::from_value(doc).expect("Secret");
                let key = ObjectKey {
                    namespace: secret.metadata.namespace.clone().unwrap_or_default(),
                    name: secret.metadata.name.clone().unwrap_or_default(),
                };
                let data = secret.data.unwrap_or_default();
                let kind = match (data.get("tls.crt"), data.get("tls.key")) {
                    (Some(c), Some(k))
                        if c.0.starts_with(b"-----BEGIN") && k.0.starts_with(b"-----BEGIN") =>
                    {
                        SecretKind::Valid
                    }
                    _ => SecretKind::Malformed("not PEM".into()),
                };
                self.secrets.insert(key, kind);
            }
            _ => {}
        }
    }

    /// One ready endpoint per Service port unless the fixture ships its own slices.
    fn synthesize_endpoints(&mut self) {
        let keys: Vec<ObjectKey> = self.services.keys().cloned().collect();
        for (i, key) in keys.iter().enumerate() {
            if self.slices.iter().any(|(k, _)| k == key) {
                continue;
            }
            let service = &self.services[key];
            let ports: Vec<Value> = service
                .spec
                .as_ref()
                .and_then(|s| s.ports.as_ref())
                .into_iter()
                .flatten()
                .map(|p| {
                    let target = match &p.target_port {
                        Some(k8s_openapi::apimachinery::pkg::util::intstr::IntOrString::Int(n)) => *n,
                        _ => p.port,
                    };
                    json!({"name": p.name.clone().unwrap_or_default(), "port": target, "protocol": "TCP"})
                })
                .collect();
            let slice: EndpointSlice = serde_json::from_value(json!({
                "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
                "metadata": {"name": format!("{}-x", key.name), "namespace": key.namespace},
                "addressType": "IPv4",
                "endpoints": [{"addresses": [format!("10.1.{}.1", i + 1)], "conditions": {"ready": true}}],
                "ports": ports
            }))
            .unwrap();
            self.slices.push((key.clone(), Arc::new(slice)));
        }
    }

    pub fn translate(&self, ns: &str, name: &str) -> GatewayOutcome {
        ferrum_gwapi::translate_gateway(
            self,
            &ObjectKey {
                namespace: ns.into(),
                name: name.into(),
            },
            &options(),
        )
    }
}

pub fn options() -> Options {
    Options {
        controller_name: ferrum_k8s_contract::CONTROLLER_NAME.to_owned(),
        supported_features: vec![],
        listen_ip: "0.0.0.0".parse().unwrap(),
        tenancy: None,
        jwt: None,
    }
}

impl ClusterView for FixtureView {
    fn gateway_class(&self, name: &str) -> Option<Arc<GatewayClass>> {
        self.classes
            .iter()
            .find(|c| c.metadata.name.as_deref() == Some(name))
            .cloned()
    }
    fn gateway(&self, key: &ObjectKey) -> Option<Arc<Gateway>> {
        self.gateways
            .iter()
            .find(|g| {
                g.metadata.name.as_deref() == Some(&key.name)
                    && g.metadata.namespace.as_deref() == Some(&key.namespace)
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
        self.grants
            .iter()
            .filter(|(ns, _)| ns == namespace)
            .map(|(_, g)| g.clone())
            .collect()
    }
    fn service(&self, key: &ObjectKey) -> Option<Arc<Service>> {
        self.services.get(key).cloned()
    }
    fn endpoint_slices(&self, service: &ObjectKey) -> Vec<Arc<EndpointSlice>> {
        self.slices
            .iter()
            .filter(|(k, _)| k == service)
            .map(|(_, s)| s.clone())
            .collect()
    }
    fn namespace_labels(&self, namespace: &str) -> Option<BTreeMap<String, String>> {
        self.namespaces.get(namespace).cloned()
    }
    fn tls_secret(&self, key: &ObjectKey) -> SecretLookup {
        match self.secrets.get(key) {
            Some(SecretKind::Valid) => SecretLookup::Found(test_cert()),
            Some(SecretKind::Pem(secret)) => SecretLookup::Found(copy(secret)),
            Some(SecretKind::Wrong) => SecretLookup::WrongType,
            Some(SecretKind::Malformed(why)) => SecretLookup::Malformed(why.clone()),
            // Created by the conformance Go code at run time, not by a manifest.
            None if (key.name == "tls-validity-checks-certificate"
                && key.namespace == "gateway-conformance-infra")
                || (key.name == "certificate"
                    && key.namespace == "gateway-conformance-web-backend") =>
            {
                SecretLookup::Found(test_cert())
            }
            None => SecretLookup::NotFound,
        }
    }
}

static CERT: OnceLock<(Vec<u8>, Vec<u8>)> = OnceLock::new();

/// A self-signed certificate for every host the conformance manifests use (generated with the
/// `openssl` command line tool, once per test process).
pub fn test_cert() -> TlsSecret {
    let (cert, key) = CERT.get_or_init(|| {
        let dir = scratch_dir("cert");
        let (c, k) = (dir.join("c.pem"), dir.join("k.pem"));
        let status = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "3650"])
            .args(["-subj", "/CN=abc.example.com"])
            .args(["-addext", "subjectAltName=DNS:abc.example.com,DNS:second-example.org,DNS:*.wildcard.org,DNS:fourth-example.wildcard.org"])
            .arg("-keyout")
            .arg(&k)
            .arg("-out")
            .arg(&c)
            .output()
            .expect("the openssl command line tool is required by the TLS tests");
        assert!(status.status.success(), "openssl failed: {}", String::from_utf8_lossy(&status.stderr));
        let pair = (std::fs::read(&c).unwrap(), std::fs::read(&k).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        pair
    });
    TlsSecret {
        cert_pem: cert.clone(),
        key_pem: key.clone(),
    }
}

/// A self-signed certificate for `sans`, valid from `from` to `until` (days relative to now).
pub fn make_cert(sans: &[&str], key: &PKey<Private>, from: i64, until: i64) -> TlsSecret {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let at = |days: i64| Asn1Time::from_unix(now + days * 86_400).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    // A CN that is no DNS name, so that it never stands in for a missing SAN.
    name.append_entry_by_text("CN", "ferrum test").unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(key).unwrap();
    builder.set_not_before(&at(from)).unwrap();
    builder.set_not_after(&at(until)).unwrap();
    if !sans.is_empty() {
        let mut san = SubjectAlternativeName::new();
        for name in sans {
            san.dns(name);
        }
        let san = san.build(&builder.x509v3_context(None, None)).unwrap();
        builder.append_extension(san).unwrap();
    }
    builder.sign(key, MessageDigest::sha256()).unwrap();
    TlsSecret {
        cert_pem: builder.build().to_pem().unwrap(),
        key_pem: key.private_key_to_pem_pkcs8().unwrap(),
    }
}

/// `TlsSecret` is deliberately not `Clone`: it holds a private key.
pub fn copy(secret: &TlsSecret) -> TlsSecret {
    TlsSecret {
        cert_pem: secret.cert_pem.clone(),
        key_pem: secret.key_pem.clone(),
    }
}

pub fn ec_key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub fn scratch_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ferrum-gwapi-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// The produced config (plus assets) must pass the real `ferrum_config` validation, loaded from disk
/// exactly as the data plane does. Configs without a listener are not loadable and are skipped.
pub fn assert_loads(outcome: &GatewayOutcome, what: &str) {
    if outcome.config.listeners.is_empty() {
        return;
    }
    let dir = scratch_dir("cfg");
    std::fs::create_dir_all(dir.join("assets")).unwrap();
    for asset in &outcome.assets {
        std::fs::write(dir.join("assets").join(&asset.id), &asset.bytes).unwrap();
    }
    let path = dir.join("ferrum.json");
    std::fs::write(&path, serde_json::to_vec(&outcome.config).unwrap()).unwrap();
    let result = ferrum_config::load_with_assets_limited(&path, 8 * 1024 * 1024);
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(error) = result {
        panic!("{what}: translated config rejected by ferrum_config: {error:?}");
    }
}

/// Stable, reviewable summary of an outcome (no key material).
pub fn summarize(outcome: &GatewayOutcome) -> Value {
    let cond = |c: &ferrum_gwapi::Condition| {
        format!(
            "{}={}/{}",
            c.type_,
            if c.status { "True" } else { "False" },
            c.reason
        )
    };
    let mut doc = json!({
        "owned": outcome.owned,
        "gatewayConditions": outcome.gateway.conditions.iter().map(cond).collect::<Vec<_>>(),
        "listeners": outcome.gateway.listeners.iter().map(|l| json!({
            "name": l.name,
            "supportedKinds": l.supported_kinds.iter().map(|(g, k)| format!("{g}/{k}")).collect::<Vec<_>>(),
            "attachedRoutes": l.attached_routes,
            "conditions": l.conditions.iter().map(cond).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "routes": outcome.routes.iter().map(|r| json!({
            "route": format!("{}/{}", r.route.namespace, r.route.name),
            "parents": r.parents.iter().map(|p| json!({
                "parentRef": p.parent_ref,
                "conditions": p.conditions.iter().map(cond).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "servicePorts": outcome.service_ports.iter().map(|p| p.port).collect::<Vec<_>>(),
        "listenerConfig": outcome.config.listeners.iter().map(|l| {
            // Asset ids are content hashes of a per-process test certificate: mask them.
            let mut v = serde_json::to_value(l).unwrap();
            if let Some(certs) = v.pointer_mut("/tls/certificates").and_then(|c| c.as_array_mut()) {
                for cert in certs {
                    cert["certFile"] = "assets/<cert>".into();
                    cert["keyFile"] = "assets/<key>".into();
                }
            }
            v
        }).collect::<Vec<_>>(),
        "ferrumRoutes": outcome.config.routes.iter().map(|r| {
            let mut v = serde_json::to_value(r).unwrap();
            if let Some(o) = v.as_object_mut() { o.remove("label"); }
            v
        }).collect::<Vec<_>>(),
        "upstreams": outcome.config.upstreams.iter().map(|u| serde_json::to_value(u).unwrap()).collect::<Vec<_>>(),
        "assetCount": outcome.assets.len(),
    });
    let infra = &outcome.infrastructure;
    if !infra.labels.is_empty() || !infra.annotations.is_empty() {
        doc["infrastructure"] = json!({"labels": infra.labels, "annotations": infra.annotations});
    }
    doc
}

pub fn parent_conditions(outcome: &GatewayOutcome, ns: &str, route: &str) -> Vec<String> {
    outcome
        .routes
        .iter()
        .filter(|r| r.route.namespace == ns && r.route.name == route)
        .flat_map(|r| r.parents.iter())
        .flat_map(|p| p.conditions.iter())
        .map(|c| {
            format!(
                "{}={}/{}",
                c.type_,
                if c.status { "True" } else { "False" },
                c.reason
            )
        })
        .collect()
}

pub fn listener_conditions(outcome: &GatewayOutcome, listener: &str) -> Vec<String> {
    outcome
        .gateway
        .listeners
        .iter()
        .filter(|l| l.name == listener)
        .flat_map(|l| l.conditions.iter())
        .map(|c| {
            format!(
                "{}={}/{}",
                c.type_,
                if c.status { "True" } else { "False" },
                c.reason
            )
        })
        .collect()
}
