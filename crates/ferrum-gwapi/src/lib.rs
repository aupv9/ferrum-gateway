//! Pure Gateway API -> Ferrum translation (v0.3 design section 7). The public API below is frozen
//! by the design document.
#![forbid(unsafe_code)]

mod delegated;
pub mod grpc;
mod hostname;
pub mod jwt;
pub mod ratelimit;
mod translate;

pub use hostname::{effective_hosts, intersect as intersect_hostnames};
pub use jwt::{JwtBinding, JwtPolicy, JwtPolicyEntry, JwtTargetState};
pub use ratelimit::{
    GatewayLimits, PolicyBackend, PolicyBinding, PolicyEntry, RateLimitBindings, RateLimitInput,
    RateLimitPolicy, Readiness, TargetRef, TargetState, TargetStatus, gateway_limits,
};

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

pub use gateway_api::apis::standard::gatewayclasses::GatewayClass;
pub use gateway_api::apis::standard::gateways::Gateway;
pub use gateway_api::apis::standard::httproutes::HttpRoute as HTTPRoute;
pub use gateway_api::apis::standard::referencegrants::ReferenceGrant;
pub use k8s_openapi::api::core::v1::Service;
pub use k8s_openapi::api::discovery::v1::EndpointSlice;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectKey {
    pub namespace: String,
    pub name: String,
}

pub enum SecretLookup {
    Found(TlsSecret),
    NotFound,
    WrongType,
    Malformed(String),
}

/// Key bytes must never be logged: no `Debug` impl.
pub struct TlsSecret {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

/// Read-only world. The controller's informer-backed view and the test fixture view implement it.
pub trait ClusterView {
    fn gateway_class(&self, name: &str) -> Option<Arc<GatewayClass>>;
    fn gateway(&self, key: &ObjectKey) -> Option<Arc<Gateway>>;
    /// Any route with a parentRef naming `gw`.
    fn routes_for_gateway(&self, gw: &ObjectKey) -> Vec<Arc<HTTPRoute>>;
    /// Grants living in `namespace`.
    fn reference_grants(&self, namespace: &str) -> Vec<Arc<ReferenceGrant>>;
    fn service(&self, key: &ObjectKey) -> Option<Arc<Service>>;
    fn endpoint_slices(&self, service: &ObjectKey) -> Vec<Arc<EndpointSlice>>;
    fn namespace_labels(&self, namespace: &str) -> Option<BTreeMap<String, String>>;
    fn tls_secret(&self, key: &ObjectKey) -> SecretLookup;
}

#[derive(Clone, Debug)]
pub struct Options {
    pub controller_name: String,
    /// Advertised; sorted by the crate.
    pub supported_features: Vec<String>,
    /// 0.0.0.0
    pub listen_ip: IpAddr,
    /// Delegated multi-tenancy policy (v0.4 design section 10). `None` = the v0.3 translation,
    /// byte for byte. `Some` activates tenant resolution, attach/host/backend/Secret checks,
    /// destination filtering and budgets.
    pub tenancy: Option<Arc<ferrum_model::TenancyConfig>>,
    /// JWT authentication policy (ADR 0009). `None` = no route is authenticated by Ferrum.
    pub jwt: Option<Arc<JwtPolicy>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServicePort {
    pub name: String,
    pub port: u16,
    /// Always "TCP" in v0.3.
    pub protocol: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dependencies {
    pub services: BTreeSet<ObjectKey>,
    pub secrets: BTreeSet<ObjectKey>,
    pub grant_namespaces: BTreeSet<String>,
    pub uses_namespace_selector: bool,
    /// Namespaces whose tenant mapping (policy plus `ferrum.io/tenant` label) was consulted;
    /// a label change in one of them dirties this Gateway. Empty without tenancy.
    pub tenant_namespaces: BTreeSet<String>,
}

/// Neutral status condition; the controller converts it and adds `lastTransitionTime`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    pub type_: String,
    pub status: bool,
    pub reason: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerStatusOut {
    pub name: String,
    /// (group, kind)
    pub supported_kinds: Vec<(String, String)>,
    pub attached_routes: i32,
    pub conditions: Vec<Condition>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayStatusOut {
    /// Object generation observed.
    pub generation: i64,
    pub conditions: Vec<Condition>,
    pub listeners: Vec<ListenerStatusOut>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParentStatusOut {
    /// Verbatim spec parentRef.
    pub parent_ref: serde_json::Value,
    pub conditions: Vec<Condition>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RouteStatusOut {
    pub route: ObjectKey,
    pub generation: i64,
    pub parents: Vec<ParentStatusOut>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassOutcome {
    /// False: the class is not ours; the controller must not touch it.
    pub owned: bool,
    pub accepted: Condition,
    pub generation: i64,
    /// Sorted advertised features.
    pub supported_features: Vec<String>,
}

/// `GatewayInfrastructure`: labels and annotations of `Gateway.spec.infrastructure` that the
/// controller copies to every provisioned object (except the config Secret) and to the pod
/// template. Reserved keys (see [`is_reserved_infrastructure_key`]) are already removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Infrastructure {
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
}

/// Keys the controller owns: user input for them is ignored so it can neither break the pod
/// selector, the ownership bookkeeping nor spoof the Gateway API / Ferrum namespaces.
pub fn is_reserved_infrastructure_key(key: &str) -> bool {
    use ferrum_k8s_contract::{
        ANN_DIGEST, ANN_GATEWAY_REF, ANN_LISTENER_HASH, ANN_REVISION, LABEL_GATEWAY_HASH,
        LABEL_GATEWAY_NAME, LABEL_MANAGED_BY,
    };
    const EXACT: [&str; 7] = [
        LABEL_MANAGED_BY,
        LABEL_GATEWAY_HASH,
        LABEL_GATEWAY_NAME,
        ANN_GATEWAY_REF,
        ANN_LISTENER_HASH,
        ANN_REVISION,
        ANN_DIGEST,
    ];
    EXACT.contains(&key)
        || key.starts_with("ferrum.io/")
        || key.starts_with("gateway.networking.k8s.io/")
}

pub struct GatewayOutcome {
    /// Sanitized `spec.infrastructure` labels/annotations.
    pub infrastructure: Infrastructure,
    /// False: class missing or not ours; the controller must not touch anything.
    pub owned: bool,
    /// Complete config; admin None, telemetry None, default limits.
    pub config: ferrum_model::Config,
    /// TLS material; ids referenced by `config` as `assets/<id>`.
    pub assets: Vec<ferrum_k8s_contract::Asset>,
    pub listener_hash: String,
    pub service_ports: Vec<ServicePort>,
    pub gateway: GatewayStatusOut,
    /// One per attached route; all parents belonging to this gateway.
    pub routes: Vec<RouteStatusOut>,
    pub deps: Dependencies,
    /// Delegated mode: HTTPRoutes of this Gateway refused by tenancy (reason TenantNotPermitted,
    /// HostNotOwned, TenantQuotaExceeded or RefNotPermitted), per owning tenant. Unassigned
    /// namespaces are counted under [`UNASSIGNED_TENANT`]. Keys are bounded by the policy.
    pub tenant_excluded: BTreeMap<String, u64>,
    /// JWT policy targets present on this Gateway (`Options::jwt`), in route order.
    pub jwt_bindings: Vec<JwtBinding>,
}

/// Pseudo tenant label for objects of namespaces no tenant owns.
pub const UNASSIGNED_TENANT: &str = "_unassigned";

/// Namespace label naming the tenant of a namespace (honoured only for ids in the policy).
pub const TENANT_LABEL: &str = "ferrum.io/tenant";

pub fn translate_class(class: &GatewayClass, opts: &Options) -> ClassOutcome {
    let owned = class.spec.controller_name == opts.controller_name;
    let mut features = opts.supported_features.clone();
    features.sort();
    features.dedup();
    let accepted = if class.spec.parameters_ref.is_some() {
        translate::cond(
            "Accepted",
            false,
            "InvalidParameters",
            "parametersRef is not supported",
        )
    } else {
        translate::cond("Accepted", true, "Accepted", "the GatewayClass is accepted")
    };
    ClassOutcome {
        owned,
        accepted,
        generation: class.metadata.generation.unwrap_or(0),
        supported_features: features,
    }
}

pub fn translate_gateway(view: &dyn ClusterView, gw: &ObjectKey, opts: &Options) -> GatewayOutcome {
    translate::translate(view, gw, opts, None).0
}

/// [`translate_gateway`] with the FR-19 policy of the Gateway (design
/// `docs/distributed-rate-limiting-design.md` section 7.3). Routes bound to a policy that cannot be
/// enforced on this Gateway (no backend, conflicting bindings) are `Accepted=False/UnsupportedValue`
/// and not emitted; everything else is the output of [`translate_gateway`], byte for byte. The
/// bindings feed [`gateway_limits`] once the controller has selected the published routes.
pub fn translate_gateway_with_rate_limits(
    view: &dyn ClusterView,
    gw: &ObjectKey,
    opts: &Options,
    rate_limits: &RateLimitInput<'_>,
) -> (GatewayOutcome, RateLimitBindings) {
    translate::translate(view, gw, opts, Some(rate_limits))
}
