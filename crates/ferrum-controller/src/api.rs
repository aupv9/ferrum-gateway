//! The only seam between the controller logic and the Kubernetes API for writes and on-demand
//! reads. JSON values in and out so that tests can use an in-memory fake (`fake.rs`).

use std::future::Future;
use std::pin::Pin;

use kube::api::{Api, ApiResource, DeleteParams, DynamicObject, Patch, PatchParams, PostParams};
use kube::core::GroupVersionKind;
use serde_json::Value;

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub const FIELD_MANAGER: &str = "ferrum-controller";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    Deployment,
    Service,
    ServiceAccount,
    Role,
    RoleBinding,
    PodDisruptionBudget,
    Secret,
    ConfigMap,
    Gateway,
    HttpRoute,
    GrpcRoute,
    GatewayClass,
    Lease,
}

impl Kind {
    /// (group, version, kind, plural, namespaced)
    pub fn gvk(self) -> (&'static str, &'static str, &'static str, &'static str, bool) {
        match self {
            Kind::Deployment => ("apps", "v1", "Deployment", "deployments", true),
            Kind::Service => ("", "v1", "Service", "services", true),
            Kind::ServiceAccount => ("", "v1", "ServiceAccount", "serviceaccounts", true),
            Kind::Role => ("rbac.authorization.k8s.io", "v1", "Role", "roles", true),
            Kind::RoleBinding => (
                "rbac.authorization.k8s.io",
                "v1",
                "RoleBinding",
                "rolebindings",
                true,
            ),
            Kind::PodDisruptionBudget => (
                "policy",
                "v1",
                "PodDisruptionBudget",
                "poddisruptionbudgets",
                true,
            ),
            Kind::Secret => ("", "v1", "Secret", "secrets", true),
            Kind::ConfigMap => ("", "v1", "ConfigMap", "configmaps", true),
            Kind::Gateway => (
                "gateway.networking.k8s.io",
                "v1",
                "Gateway",
                "gateways",
                true,
            ),
            Kind::HttpRoute => (
                "gateway.networking.k8s.io",
                "v1",
                "HTTPRoute",
                "httproutes",
                true,
            ),
            Kind::GrpcRoute => (
                "gateway.networking.k8s.io",
                "v1",
                "GRPCRoute",
                "grpcroutes",
                true,
            ),
            Kind::GatewayClass => (
                "gateway.networking.k8s.io",
                "v1",
                "GatewayClass",
                "gatewayclasses",
                false,
            ),
            Kind::Lease => ("coordination.k8s.io", "v1", "Lease", "leases", true),
        }
    }

    pub fn api_version(self) -> String {
        let (g, v, ..) = self.gvk();
        if g.is_empty() {
            v.to_string()
        } else {
            format!("{g}/{v}")
        }
    }

    pub fn kind_name(self) -> &'static str {
        self.gvk().2
    }
}

#[derive(Clone, Debug)]
pub struct ApiError {
    /// HTTP status; 0 for transport errors.
    pub code: u16,
    pub reason: String,
    pub message: String,
}

impl ApiError {
    pub fn is_conflict(&self) -> bool {
        self.code == 409
    }
    pub fn is_not_found(&self) -> bool {
        self.code == 404
    }
    /// The replica is not (or can no longer prove it is) the leader; the write was not issued or
    /// was abandoned. Never retried against the API server.
    pub fn not_leader() -> Self {
        Self {
            code: 0,
            reason: "NotLeader".into(),
            message: "this replica is not the leader".into(),
        }
    }
    pub fn is_not_leader(&self) -> bool {
        self.code == 0 && self.reason == "NotLeader"
    }
    pub fn other(message: impl Into<String>) -> Self {
        Self {
            code: 0,
            reason: String::new(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "api error {} {}: {}",
            self.code, self.reason, self.message
        )
    }
}

impl std::error::Error for ApiError {}

/// Writes (and the few reads that are not served by informers). Namespace is `None` for
/// cluster-scoped kinds.
pub trait KubeApi: Send + Sync {
    fn get<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
    ) -> BoxFut<'a, Result<Option<Value>, ApiError>>;

    fn create<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        body: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>>;

    /// PUT; `body.metadata.resourceVersion` is the precondition (409 on mismatch).
    fn replace<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        body: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>>;

    /// Server-side apply with force, field manager `ferrum-controller`.
    fn apply<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        body: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>>;

    /// JSON merge patch; `status` selects the `/status` subresource.
    fn merge_patch<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        status: bool,
        patch: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>>;

    /// A missing object is success.
    fn delete<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
    ) -> BoxFut<'a, Result<(), ApiError>>;
}

pub struct RealApi {
    client: kube::Client,
}

impl RealApi {
    pub fn new(client: kube::Client) -> Self {
        Self { client }
    }

    fn api(&self, kind: Kind, ns: Option<&str>) -> Api<DynamicObject> {
        let (g, v, k, plural, _) = kind.gvk();
        let ar = ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(g, v, k), plural);
        match ns {
            Some(ns) => Api::namespaced_with(self.client.clone(), ns, &ar),
            None => Api::all_with(self.client.clone(), &ar),
        }
    }
}

fn convert(e: kube::Error) -> ApiError {
    match e {
        kube::Error::Api(s) => ApiError {
            code: s.code,
            reason: s.reason.clone(),
            message: s.message.clone(),
        },
        other => ApiError::other(other.to_string()),
    }
}

fn to_value(o: DynamicObject) -> Result<Value, ApiError> {
    serde_json::to_value(o).map_err(|e| ApiError::other(e.to_string()))
}

fn to_dynamic(v: &Value) -> Result<DynamicObject, ApiError> {
    serde_json::from_value(v.clone()).map_err(|e| ApiError::other(e.to_string()))
}

impl KubeApi for RealApi {
    fn get<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
    ) -> BoxFut<'a, Result<Option<Value>, ApiError>> {
        Box::pin(async move {
            match self.api(kind, ns).get_opt(name).await.map_err(convert)? {
                Some(o) => Ok(Some(to_value(o)?)),
                None => Ok(None),
            }
        })
    }

    fn create<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        body: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>> {
        Box::pin(async move {
            let obj = to_dynamic(body)?;
            let r = self
                .api(kind, ns)
                .create(&PostParams::default(), &obj)
                .await
                .map_err(convert)?;
            to_value(r)
        })
    }

    fn replace<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        body: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>> {
        Box::pin(async move {
            let obj = to_dynamic(body)?;
            let r = self
                .api(kind, ns)
                .replace(name, &PostParams::default(), &obj)
                .await
                .map_err(convert)?;
            to_value(r)
        })
    }

    fn apply<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        body: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>> {
        Box::pin(async move {
            let pp = PatchParams::apply(FIELD_MANAGER).force();
            let r = self
                .api(kind, ns)
                .patch(name, &pp, &Patch::Apply(body))
                .await
                .map_err(convert)?;
            to_value(r)
        })
    }

    fn merge_patch<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
        status: bool,
        patch: &'a Value,
    ) -> BoxFut<'a, Result<Value, ApiError>> {
        Box::pin(async move {
            let api = self.api(kind, ns);
            let pp = PatchParams::default();
            let r = if status {
                api.patch_status(name, &pp, &Patch::Merge(patch)).await
            } else {
                api.patch(name, &pp, &Patch::Merge(patch)).await
            }
            .map_err(convert)?;
            to_value(r)
        })
    }

    fn delete<'a>(
        &'a self,
        kind: Kind,
        ns: Option<&'a str>,
        name: &'a str,
    ) -> BoxFut<'a, Result<(), ApiError>> {
        Box::pin(async move {
            match self
                .api(kind, ns)
                .delete(name, &DeleteParams::default())
                .await
            {
                Ok(_) => Ok(()),
                Err(e) => {
                    let e = convert(e);
                    if e.is_not_found() { Ok(()) } else { Err(e) }
                }
            }
        })
    }
}
