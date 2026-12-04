//! Reconcile of one Gateway (design section 3, steps 1-5) and of GatewayClass status.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ferrum_gwapi::{
    ClassOutcome, ClusterView, Condition, GatewayClass, GatewayOutcome, ObjectKey, Options,
};
use ferrum_k8s_contract::{
    ContractError, FORMAT, ResourceNames, SecretMeta, decode_secret, digest, encode_secret,
};
use k8s_openapi::api::core::v1::Secret;
use serde_json::{Value, json};

use crate::acks::{self, PodAck, ProgrammedInput};
use crate::api::{ApiError, Kind, KubeApi};
use crate::health::Metrics;
use crate::provision::{self, Objects, Spec, body_hash};
use crate::status::{self, StatusError, StatusWriter};
use crate::stores::{
    Index, Key, Live, SecretCache, StoreView, Stores, object_key, parse_tls_secret,
};

/// Seam over the translator so that tests can drive the reconciler without it.
pub type GatewayTranslator =
    Arc<dyn Fn(&dyn ClusterView, &ObjectKey, &Options) -> GatewayOutcome + Send + Sync>;
pub type ClassTranslator = Arc<dyn Fn(&GatewayClass, &Options) -> ClassOutcome + Send + Sync>;

/// Maximum translate/fetch-secrets rounds per reconcile.
const MAX_TRANSLATE_ROUNDS: usize = 3;

/// An ACK may be ahead of the Secret by at most this many revisions (a controller restart that
/// lost its state); anything beyond is a corrupt or hostile ACK.
const MAX_ACK_REVISION_AHEAD: u64 = 10_000;

#[derive(Debug)]
pub enum ReconcileError {
    /// 409 on a write: the object changed under us; requeue.
    Conflict,
    Api(ApiError),
    Internal(String),
}

impl std::fmt::Display for ReconcileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReconcileError::Conflict => f.write_str("conflict, requeueing"),
            ReconcileError::Api(e) => e.fmt(f),
            ReconcileError::Internal(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ReconcileError {}

impl From<ApiError> for ReconcileError {
    fn from(e: ApiError) -> Self {
        if e.is_conflict() {
            ReconcileError::Conflict
        } else {
            ReconcileError::Api(e)
        }
    }
}

impl From<StatusError> for ReconcileError {
    fn from(e: StatusError) -> Self {
        match e {
            StatusError::Conflict => ReconcileError::Conflict,
            StatusError::Api(e) => ReconcileError::Api(e),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub image: String,
    pub replicas: i32,
    pub service_type: String,
}

#[derive(Default)]
struct GwState {
    revision: u64,
    digest: String,
    /// resourceVersion of the config Secret as last written or verified by us.
    secret_rv: Option<String>,
    /// kind -> (hash of the desired body, resourceVersion returned by the apply)
    applied: HashMap<Kind, (u64, String)>,
    /// Routes whose status holds entries of ours for this Gateway. `None` until first reconcile.
    known_routes: Option<BTreeSet<ObjectKey>>,
}

enum SecretSync {
    Ready {
        revision: u64,
    },
    /// The compiled config cannot be stored; message for the `Programmed` condition.
    Invalid(String),
}

pub struct Reconciler {
    pub api: Arc<dyn KubeApi>,
    pub stores: Arc<Stores>,
    pub index: Arc<Index>,
    pub live: Arc<Live>,
    pub secret_cache: Arc<SecretCache>,
    pub writer: Arc<StatusWriter>,
    pub opts: Options,
    pub settings: Settings,
    pub metrics: Arc<Metrics>,
    pub translate_gateway: GatewayTranslator,
    pub translate_class: ClassTranslator,
    state: Mutex<HashMap<ObjectKey, GwState>>,
}

impl Reconciler {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        api: Arc<dyn KubeApi>,
        stores: Arc<Stores>,
        index: Arc<Index>,
        live: Arc<Live>,
        writer: Arc<StatusWriter>,
        opts: Options,
        settings: Settings,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            api,
            stores,
            index,
            live,
            secret_cache: Arc::new(SecretCache::default()),
            writer,
            opts,
            settings,
            metrics,
            translate_gateway: Arc::new(|v, k, o| ferrum_gwapi::translate_gateway(v, k, o)),
            translate_class: Arc::new(ferrum_gwapi::translate_class),
            state: Mutex::new(HashMap::new()),
        }
    }

    fn with_state<R>(&self, gw: &ObjectKey, f: impl FnOnce(&mut GwState) -> R) -> R {
        let mut g = self.state.lock().unwrap_or_else(|p| p.into_inner());
        f(g.entry(gw.clone()).or_default())
    }

    fn forget(&self, gw: &ObjectKey) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(gw);
        self.index.forget_gateway(gw);
        self.metrics
            .forget_gateway(&format!("{}/{}", gw.namespace, gw.name));
    }

    /// Entry point of the workers.
    pub async fn handle(&self, key: &Key) -> Result<(), ReconcileError> {
        let t = Instant::now();
        let r = match key {
            Key::Class(name) => self.reconcile_class(name).await,
            Key::Gateway(gw) => self.reconcile_gateway(gw).await,
        };
        self.metrics.observe_reconcile(t.elapsed(), r.is_ok());
        r
    }

    pub async fn reconcile_class(&self, name: &str) -> Result<(), ReconcileError> {
        let Some(class) = self.stores.class(name) else {
            return Ok(());
        };
        let out = (self.translate_class)(&class, &self.opts);
        if !out.owned {
            return Ok(());
        }
        let live =
            serde_json::to_value(&*class).map_err(|e| ReconcileError::Internal(e.to_string()))?;
        let key = object_key(None, name);
        self.writer
            .write(Kind::GatewayClass, &key, live, |old, now| {
                status::class_status(old, &out, now)
            })
            .await?;
        Ok(())
    }

    /// Translates, fetching any TLS Secret data the translator asked for and translating again.
    ///
    /// A failed Secret fetch is an error: treating the Secret as missing would drop the listener
    /// (and restart the data plane) because of a transient API failure.
    async fn translate(&self, gw: &ObjectKey) -> Result<GatewayOutcome, ReconcileError> {
        let mut round = 0;
        loop {
            round += 1;
            let (outcome, misses) = {
                let view = StoreView::new(self.stores.clone(), self.secret_cache.clone());
                let o = (self.translate_gateway)(&view, gw, &self.opts);
                (o, view.take_misses())
            };
            if misses.is_empty() || round >= MAX_TRANSLATE_ROUNDS {
                return Ok(outcome);
            }
            self.fetch_secrets(&misses).await?;
        }
    }

    async fn fetch_secrets(&self, keys: &BTreeSet<ObjectKey>) -> Result<(), ReconcileError> {
        for k in keys {
            match self
                .api
                .get(Kind::Secret, Some(&k.namespace), &k.name)
                .await
            {
                Ok(Some(v)) => {
                    let (rv, cached) = parse_tls_secret(&v);
                    self.secret_cache
                        .put(k.clone(), rv.unwrap_or_default(), cached, &self.stores);
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!(
                        secret = %format!("{}/{}", k.namespace, k.name),
                        code = e.code,
                        "fetching TLS secret failed"
                    );
                    return Err(e.into());
                }
            }
        }
        Ok(())
    }

    pub async fn reconcile_gateway(&self, gw: &ObjectKey) -> Result<(), ReconcileError> {
        let Some(gw_obj) = self.stores.gateway(gw) else {
            // Garbage collection removes the data plane; only the route status is ours to clear.
            let r = self.write_route_statuses(gw, &[]).await;
            if r.is_ok() {
                self.forget(gw);
            }
            return r;
        };
        if gw_obj.metadata.deletion_timestamp.is_some() {
            return Ok(()); // garbage collection removes everything we own
        }
        let uid = gw_obj.metadata.uid.clone().unwrap_or_default();

        let outcome = self.translate(gw).await?;
        if !outcome.owned {
            return self.release(gw).await;
        }
        self.index.set_deps(gw, outcome.deps.clone());

        let (programmed, address) = self.provision(gw, &uid, &outcome).await?;
        let live =
            serde_json::to_value(&*gw_obj).map_err(|e| ReconcileError::Internal(e.to_string()))?;
        let first = self
            .writer
            .write(Kind::Gateway, gw, live, |old, now| {
                status::gateway_status(old, &outcome.gateway, &programmed, address.as_deref(), now)
            })
            .await
            .map(|_| ())
            .map_err(ReconcileError::from);
        let routes = self.write_route_statuses(gw, &outcome.routes).await;
        first.and(routes)
    }

    /// A Gateway that was ours stopped being ours (class changed or deleted, controllerName
    /// changed): remove the data plane and the config Secret (which can hold TLS keys) and our
    /// route status entries. Only objects the informers saw as ours (`Live`) are deleted.
    async fn release(&self, gw: &ObjectKey) -> Result<(), ReconcileError> {
        let names = ResourceNames::for_gateway(&gw.namespace, &gw.name);
        let ns = Some(gw.namespace.as_str());
        let mut first_err: Option<ReconcileError> = None;
        for (kind, name) in [
            (Kind::Deployment, &names.deployment),
            (Kind::Service, &names.service),
            (Kind::PodDisruptionBudget, &names.pdb),
            (Kind::Secret, &names.config_secret),
            (Kind::ConfigMap, &names.status_configmap),
            (Kind::RoleBinding, &names.role_binding),
            (Kind::Role, &names.role),
            (Kind::ServiceAccount, &names.service_account),
        ] {
            let key = object_key(ns, name);
            if self.live.get(kind, &key).is_some() {
                match self.api.delete(kind, ns, name).await {
                    Ok(()) => self.live.remove(kind, &key),
                    Err(e) => {
                        first_err.get_or_insert(e.into());
                    }
                }
            }
        }
        if let Err(e) = self.write_route_statuses(gw, &[]).await {
            first_err.get_or_insert(e);
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        self.forget(gw);
        Ok(())
    }

    /// Applies the data plane objects and returns the Gateway-level `Programmed` and address.
    async fn provision(
        &self,
        gw: &ObjectKey,
        uid: &str,
        outcome: &GatewayOutcome,
    ) -> Result<(Condition, Option<String>), ReconcileError> {
        let programmed = |status: bool, reason: &str, message: String| Condition {
            type_: "Programmed".into(),
            status,
            reason: reason.into(),
            message,
        };
        let names = ResourceNames::for_gateway(&gw.namespace, &gw.name);
        let ns = Some(gw.namespace.as_str());

        if outcome.service_ports.is_empty() {
            // Nothing to serve: remove a data plane that an earlier, valid spec created.
            for (kind, name) in [
                (Kind::Deployment, &names.deployment),
                (Kind::Service, &names.service),
                (Kind::PodDisruptionBudget, &names.pdb),
            ] {
                let known = self.with_state(gw, |s| s.applied.remove(&kind).is_some())
                    || self.live.get(kind, &object_key(ns, name)).is_some();
                if known {
                    self.api.delete(kind, ns, name).await?;
                }
            }
            return Ok((
                programmed(false, "Invalid", "no listener can be programmed".into()),
                None,
            ));
        }

        let objs = provision::build(&Spec {
            gw,
            gw_uid: uid,
            image: &self.settings.image,
            replicas: self.settings.replicas,
            service_type: &self.settings.service_type,
            listener_hash: &outcome.listener_hash,
            ports: &outcome.service_ports,
        });
        let Objects { names, .. } = &objs;

        self.apply_owned(
            gw,
            Kind::ServiceAccount,
            &names.service_account,
            &objs.service_account,
        )
        .await?;
        self.apply_owned(gw, Kind::Role, &names.role, &objs.role)
            .await?;
        self.apply_owned(
            gw,
            Kind::RoleBinding,
            &names.role_binding,
            &objs.role_binding,
        )
        .await?;
        self.apply_owned(
            gw,
            Kind::ConfigMap,
            &names.status_configmap,
            &objs.status_configmap,
        )
        .await?;

        // ACKs first: the highest revision any pod has seen bounds the next revision.
        let cm_key = object_key(ns, &names.status_configmap);
        let (acks, bad) = match self.stores.configmap(&cm_key) {
            Some(cm) => acks::parse_acks(&cm.data.clone().unwrap_or_default()),
            None => (Vec::new(), Vec::new()),
        };

        let revision = match self
            .sync_secret(gw, uid, names, outcome, acks::max_reported_revision(&acks))
            .await?
        {
            SecretSync::Ready { revision } => revision,
            SecretSync::Invalid(msg) => {
                return Ok((programmed(false, "Invalid", msg), None));
            }
        };

        let svc = self
            .apply_owned(gw, Kind::Service, &names.service, &objs.service)
            .await?;
        self.apply_owned(gw, Kind::Deployment, &names.deployment, &objs.deployment)
            .await?;
        match &objs.pdb {
            Some(pdb) => {
                self.apply_owned(gw, Kind::PodDisruptionBudget, &names.pdb, pdb)
                    .await?;
            }
            None => {
                let known = self.with_state(gw, |s| {
                    s.applied.remove(&Kind::PodDisruptionBudget).is_some()
                }) || self
                    .live
                    .get(Kind::PodDisruptionBudget, &object_key(ns, &names.pdb))
                    .is_some();
                if known {
                    self.api
                        .delete(Kind::PodDisruptionBudget, ns, &names.pdb)
                        .await?;
                }
            }
        }

        let cluster_ip = svc
            .and_then(|v| v["spec"]["clusterIP"].as_str().map(str::to_string))
            .or_else(|| {
                self.stores
                    .service(&object_key(ns, &names.service))
                    .and_then(|s| s.spec.as_ref().and_then(|sp| sp.cluster_ip.clone()))
            })
            .filter(|ip| !ip.is_empty() && ip != "None");

        let pods = self.stores.pods_of(gw);
        let cond = acks::programmed(&ProgrammedInput {
            cluster_ip: cluster_ip.as_deref(),
            desired_revision: revision,
            listener_hash: &outcome.listener_hash,
            replicas: self.settings.replicas,
            pods: &pods,
            acks: &acks,
        });
        self.record_ack_lag(gw, revision, &pods, &acks);
        self.prune_acks(&names.status_configmap, gw, &acks, &bad, &pods)
            .await;
        Ok((cond, cluster_ip))
    }

    fn record_ack_lag(
        &self,
        gw: &ObjectKey,
        revision: u64,
        pods: &[acks::PodInfo],
        acks: &[PodAck],
    ) {
        let slowest = pods
            .iter()
            .map(|p| {
                acks.iter()
                    .find(|a| a.pod == p.name && a.record.pod_uid == p.uid)
                    .map(|a| a.record.applied_revision)
                    .unwrap_or(0)
            })
            .min();
        let lag = slowest.map_or(0, |s| revision.saturating_sub(s));
        self.metrics
            .set_ack_lag(&format!("{}/{}", gw.namespace, gw.name), lag);
    }

    async fn prune_acks(
        &self,
        cm_name: &str,
        gw: &ObjectKey,
        acks: &[PodAck],
        bad: &[String],
        pods: &[acks::PodInfo],
    ) {
        let keys: Vec<String> = acks.iter().map(|a| a.pod.clone()).collect();
        let stale = acks::stale_keys(&keys, bad, pods);
        if stale.is_empty() {
            return;
        }
        let nulls: serde_json::Map<String, Value> =
            stale.iter().map(|k| (k.clone(), Value::Null)).collect();
        let patch = json!({"data": nulls});
        if let Err(e) = self
            .api
            .merge_patch(Kind::ConfigMap, Some(&gw.namespace), cm_name, false, &patch)
            .await
        {
            tracing::warn!(gateway = %format!("{}/{}", gw.namespace, gw.name), code = e.code, "pruning ACK keys failed");
        }
    }

    /// SSA of one provisioned object unless it is unchanged and undisturbed. Returns the server's
    /// copy, or `None` when the apply was skipped.
    async fn apply_owned(
        &self,
        gw: &ObjectKey,
        kind: Kind,
        name: &str,
        body: &Value,
    ) -> Result<Option<Value>, ReconcileError> {
        let key = object_key(Some(&gw.namespace), name);
        let h = body_hash(body);
        let live_rv = self.live.get(kind, &key);
        let skip = self.with_state(gw, |s| {
            s.applied
                .get(&kind)
                .is_some_and(|(ph, prv)| *ph == h && live_rv.as_deref() == Some(prv.as_str()))
        });
        if skip {
            return Ok(None);
        }
        let resp = self
            .api
            .apply(kind, Some(&gw.namespace), name, body)
            .await?;
        let rv = resp["metadata"]["resourceVersion"]
            .as_str()
            .unwrap_or("")
            .to_string();
        self.with_state(gw, |s| {
            s.applied.insert(kind, (h, rv));
        });
        Ok(Some(resp))
    }

    async fn sync_secret(
        &self,
        gw: &ObjectKey,
        uid: &str,
        names: &ResourceNames,
        outcome: &GatewayOutcome,
        acks_max: u64,
    ) -> Result<SecretSync, ReconcileError> {
        let config_json = serde_json::to_vec(&outcome.config)
            .map_err(|e| ReconcileError::Internal(format!("serializing config: {e}")))?;
        let dig = digest(&config_json, &outcome.assets);
        let skey = object_key(Some(&gw.namespace), &names.config_secret);
        let store_rv = self
            .stores
            .secret_meta(&skey)
            .and_then(|m| m.metadata.resource_version.clone());

        let fast = self.with_state(gw, |s| {
            (s.digest == dig && s.revision > 0 && s.secret_rv.is_some() && s.secret_rv == store_rv)
                .then_some(s.revision)
        });
        if let Some(revision) = fast {
            return Ok(SecretSync::Ready { revision });
        }

        let existing = self
            .api
            .get(Kind::Secret, Some(&gw.namespace), &names.config_secret)
            .await?;
        let mut prev_revision = 0u64;
        let mut cur_rv: Option<String> = None;
        if let Some(v) = &existing {
            cur_rv = v["metadata"]["resourceVersion"]
                .as_str()
                .map(str::to_string);
            let raw = raw_data(v);
            match decode_secret(&raw) {
                Ok(d) => {
                    prev_revision = d.meta.revision;
                    if d.meta.digest == dig {
                        self.with_state(gw, |s| {
                            s.revision = d.meta.revision;
                            s.digest = dig.clone();
                            s.secret_rv = cur_rv.clone();
                        });
                        return Ok(SecretSync::Ready {
                            revision: d.meta.revision,
                        });
                    }
                }
                Err(_) => {
                    // Corrupted by hand or by a bug: keep whatever revision can still be read so
                    // that pods (which ignore revision <= current) accept the replacement.
                    prev_revision = raw
                        .get(ferrum_k8s_contract::KEY_META)
                        .and_then(|b| serde_json::from_slice::<SecretMeta>(b).ok())
                        .map_or(0, |m| m.revision);
                    tracing::warn!(gateway = %format!("{}/{}", gw.namespace, gw.name), "config Secret is invalid; rewriting");
                }
            }
        }

        // ACK data is written by the pods and is not trusted: a revision far above anything we
        // issued is ignored instead of wedging the Gateway (and the sum cannot overflow).
        let base = self.with_state(gw, |s| s.revision).max(prev_revision);
        let acks_max = if acks_max > base.saturating_add(MAX_ACK_REVISION_AHEAD) {
            tracing::warn!(gateway = %format!("{}/{}", gw.namespace, gw.name), "ignoring implausible ACK revision");
            0
        } else {
            acks_max
        };
        let revision = base.max(acks_max).saturating_add(1);
        let meta = SecretMeta {
            format: FORMAT,
            revision,
            digest: dig.clone(),
            listener_hash: outcome.listener_hash.clone(),
            generation: outcome.gateway.generation,
        };
        let data = match encode_secret(&meta, &outcome.config, &outcome.assets) {
            Ok(d) => d,
            Err(ContractError::TooLarge { what, limit }) => {
                return Ok(SecretSync::Invalid(format!(
                    "compiled configuration is too large to distribute ({what} exceeds {limit} bytes)"
                )));
            }
            Err(e) => {
                return Err(ReconcileError::Internal(format!(
                    "encoding config Secret: {e}"
                )));
            }
        };
        let body = provision::config_secret(gw, uid, names, &meta, data, cur_rv.as_deref());
        let resp = if existing.is_some() {
            self.api
                .replace(
                    Kind::Secret,
                    Some(&gw.namespace),
                    &names.config_secret,
                    &body,
                )
                .await?
        } else {
            self.api
                .create(Kind::Secret, Some(&gw.namespace), &body)
                .await?
        };
        self.metrics.inc_revision_written();
        let new_rv = resp["metadata"]["resourceVersion"]
            .as_str()
            .map(str::to_string);
        self.with_state(gw, |s| {
            s.revision = revision;
            s.digest = dig;
            s.secret_rv = new_rv;
        });
        Ok(SecretSync::Ready { revision })
    }

    async fn write_route_statuses(
        &self,
        gw: &ObjectKey,
        outcome_routes: &[ferrum_gwapi::RouteStatusOut],
    ) -> Result<(), ReconcileError> {
        let current: BTreeSet<ObjectKey> = outcome_routes.iter().map(|r| r.route.clone()).collect();
        let known = self.with_state(gw, |s| s.known_routes.clone());
        let known = match known {
            Some(k) => k,
            None => self.routes_with_our_entries(gw),
        };
        let mut first_err: Option<ReconcileError> = None;
        let targets: BTreeSet<ObjectKey> = current.union(&known).cloned().collect();
        for rk in &targets {
            let Some(route) = self.stores.route(rk) else {
                continue;
            };
            let out = outcome_routes.iter().find(|r| &r.route == rk);
            let parents = out.map(|r| r.parents.clone()).unwrap_or_default();
            let generation = out
                .map(|r| r.generation)
                .or(route.metadata.generation)
                .unwrap_or(0);
            let live = match serde_json::to_value(&*route) {
                Ok(v) => v,
                Err(e) => {
                    first_err.get_or_insert(ReconcileError::Internal(e.to_string()));
                    continue;
                }
            };
            let controller = self.writer.controller.clone();
            let r = self
                .writer
                .write(Kind::HttpRoute, rk, live, |old, now| {
                    status::route_status(
                        old,
                        &rk.namespace,
                        gw,
                        &parents,
                        generation,
                        &controller,
                        now,
                    )
                })
                .await;
            if let Err(e) = r {
                first_err.get_or_insert(e.into());
            }
        }
        if first_err.is_none() {
            self.with_state(gw, |s| s.known_routes = Some(current));
        }
        first_err.map_or(Ok(()), Err)
    }

    /// Routes whose `status.parents` already contain an entry of ours for `gw` (startup / after
    /// losing the in-memory set).
    fn routes_with_our_entries(&self, gw: &ObjectKey) -> BTreeSet<ObjectKey> {
        let controller = &self.writer.controller;
        self.stores
            .routes
            .state()
            .iter()
            .filter(|r| {
                let ns = r.metadata.namespace.clone().unwrap_or_default();
                let st = serde_json::to_value(&r.status).unwrap_or(Value::Null);
                st["parents"].as_array().is_some_and(|ps| {
                    ps.iter().any(|p| {
                        p["controllerName"].as_str() == Some(controller.as_str())
                            && status::parent_names_gateway(&p["parentRef"], &ns, gw)
                    })
                })
            })
            .map(|r| crate::stores::key_of(r.as_ref()))
            .collect()
    }
}

/// `data` of a Secret as raw bytes (the API returns base64; `ByteString` decodes it).
fn raw_data(v: &Value) -> BTreeMap<String, Vec<u8>> {
    serde_json::from_value::<Secret>(v.clone())
        .ok()
        .and_then(|s| s.data)
        .map(|d| d.into_iter().map(|(k, b)| (k, b.0)).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::{FakeApi, FixedClock};
    use crate::stores::Writers;
    use crate::stores::testutil::{obj, put};
    use ferrum_gwapi::{
        GatewayStatusOut, ListenerStatusOut, ParentStatusOut, RouteStatusOut, SecretLookup,
        ServicePort,
    };
    use ferrum_k8s_contract::{Asset, KEY_META, gateway_hash, listener_hash};

    const NS: &str = "apps";
    const GW: &str = "web";
    const CONTROLLER: &str = "ferrum.io/gateway-controller";

    #[derive(Clone)]
    struct Plan {
        owned: bool,
        ports: Vec<u16>,
        routes: Vec<String>,
        tls_secret: Option<ObjectKey>,
    }

    struct H {
        rec: Reconciler,
        api: Arc<FakeApi>,
        w: Writers,
        plan: Arc<Mutex<Plan>>,
        names: ResourceNames,
    }

    fn gw_key() -> ObjectKey {
        object_key(Some(NS), GW)
    }

    fn config_for(ports: &[u16]) -> ferrum_model::Config {
        ferrum_model::Config {
            api_version: "ferrum.io/v1alpha1".into(),
            listeners: ports
                .iter()
                .map(|p| ferrum_model::Listener {
                    name: format!("p{p}"),
                    bind: std::net::SocketAddr::from(([0, 0, 0, 0], *p)),
                    protocol: ferrum_model::ListenerProtocol::Http,
                    tls: None,
                })
                .collect(),
            routes: vec![],
            upstreams: vec![],
            limits: Default::default(),
            admin: None,
            telemetry: None,
        }
    }

    fn cond(t: &str, s: bool, r: &str) -> Condition {
        Condition {
            type_: t.into(),
            status: s,
            reason: r.into(),
            message: String::new(),
        }
    }

    fn outcome_for(plan: &Plan, view: &dyn ClusterView) -> GatewayOutcome {
        let config = config_for(&plan.ports);
        let mut assets = vec![];
        if let Some(k) = &plan.tls_secret
            && let SecretLookup::Found(t) = view.tls_secret(k)
        {
            assets.push(Asset::new(t.cert_pem));
        }
        GatewayOutcome {
            owned: plan.owned,
            listener_hash: listener_hash(&config),
            service_ports: plan
                .ports
                .iter()
                .map(|p| ServicePort {
                    name: format!("p{p}"),
                    port: *p,
                    protocol: "TCP".into(),
                })
                .collect(),
            gateway: GatewayStatusOut {
                generation: 1,
                conditions: vec![
                    cond("Accepted", true, "Accepted"),
                    cond("Programmed", false, "Pending"),
                ],
                listeners: plan
                    .ports
                    .iter()
                    .map(|p| ListenerStatusOut {
                        name: format!("p{p}"),
                        supported_kinds: vec![(
                            "gateway.networking.k8s.io".into(),
                            "HTTPRoute".into(),
                        )],
                        attached_routes: plan.routes.len() as i32,
                        conditions: vec![cond("Programmed", true, "Programmed")],
                    })
                    .collect(),
            },
            routes: plan
                .routes
                .iter()
                .map(|r| RouteStatusOut {
                    route: object_key(Some(NS), r),
                    generation: 1,
                    parents: vec![ParentStatusOut {
                        parent_ref: json!({"name": GW}),
                        conditions: vec![
                            cond("Accepted", true, "Accepted"),
                            cond("ResolvedRefs", true, "ResolvedRefs"),
                        ],
                    }],
                })
                .collect(),
            deps: Default::default(),
            config,
            assets,
        }
    }

    fn harness_with(plan: Plan, api: Arc<FakeApi>, stores: Arc<Stores>, w: Writers) -> H {
        let metrics = Arc::new(Metrics::default());
        let writer = Arc::new(StatusWriter::new(
            api.clone(),
            Arc::new(FixedClock("2026-12-04T10:00:00Z")),
            metrics.clone(),
            CONTROLLER.into(),
        ));
        let mut rec = Reconciler::new(
            api.clone(),
            stores.clone(),
            Arc::new(Index::default()),
            Arc::new(Live::default()),
            writer,
            Options {
                controller_name: CONTROLLER.into(),
                supported_features: vec![],
                listen_ip: std::net::IpAddr::from([0, 0, 0, 0]),
            },
            Settings {
                image: "ferrum:test".into(),
                replicas: 2,
                service_type: "ClusterIP".into(),
            },
            metrics,
        );
        let plan = Arc::new(Mutex::new(plan));
        let p2 = plan.clone();
        rec.translate_gateway = Arc::new(move |view, _k, _o| {
            let p = p2.lock().unwrap_or_else(|e| e.into_inner()).clone();
            outcome_for(&p, view)
        });
        rec.translate_class = Arc::new(|c, _o| ClassOutcome {
            owned: c.spec.controller_name == CONTROLLER,
            accepted: cond("Accepted", true, "Accepted"),
            generation: 1,
            supported_features: vec!["Gateway".into()],
        });
        H {
            rec,
            api,
            w,
            plan,
            names: ResourceNames::for_gateway(NS, GW),
        }
    }

    fn harness() -> H {
        let (stores, w) = Stores::new();
        let h = harness_with(
            Plan {
                owned: true,
                ports: vec![80],
                routes: vec![],
                tls_secret: None,
            },
            Arc::new(FakeApi::new()),
            Arc::new(stores),
            w,
        );
        seed_gateway(&h);
        h
    }

    fn seed_gateway(h: &H) {
        h.api.put(
            Kind::Gateway,
            Some(NS),
            GW,
            json!({"metadata": {"namespace": NS, "generation": 1}, "spec": {}}),
        );
    }

    /// Pushes the fake's current Gateway into the store (needs `&mut Writers`).
    fn sync_gateway(h: &mut H) {
        let rv = h
            .api
            .peek(Kind::Gateway, Some(NS), GW)
            .map(|v| v["metadata"]["resourceVersion"].clone())
            .unwrap_or_default();
        put(
            &mut h.w.gateways,
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
                "metadata": {"namespace": NS, "name": GW, "uid": "gw-uid", "generation": 1, "resourceVersion": rv},
                "spec": {"gatewayClassName": "ferrum", "listeners": []}
            })),
        );
    }

    fn start() -> H {
        let mut h = harness();
        sync_gateway(&mut h);
        h
    }

    fn set_plan(h: &H, f: impl FnOnce(&mut Plan)) {
        f(&mut h.plan.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// Mirrors what the informers would show after the controller's writes.
    fn echo(h: &mut H) {
        let n = &h.names;
        for (kind, name) in [
            (Kind::ServiceAccount, &n.service_account),
            (Kind::Role, &n.role),
            (Kind::RoleBinding, &n.role_binding),
            (Kind::ConfigMap, &n.status_configmap),
            (Kind::Service, &n.service),
            (Kind::Deployment, &n.deployment),
            (Kind::PodDisruptionBudget, &n.pdb),
            (Kind::Secret, &n.config_secret),
        ] {
            if let Some(v) = h.api.peek(kind, Some(NS), name) {
                let rv = v["metadata"]["resourceVersion"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                h.rec.live.set(kind, object_key(Some(NS), name), rv.clone());
                match kind {
                    Kind::Service => put(&mut h.w.services, obj(v.clone())),
                    Kind::ConfigMap => put(&mut h.w.configmaps, obj(v.clone())),
                    Kind::Secret => put(
                        &mut h.w.secrets,
                        obj(
                            json!({"metadata": {"namespace": NS, "name": name, "resourceVersion": rv}}),
                        ),
                    ),
                    _ => {}
                }
            }
        }
    }

    fn secret_rev(h: &H) -> Option<u64> {
        let v = h.api.peek(Kind::Secret, Some(NS), &h.names.config_secret)?;
        decode_secret(&raw_data(&v)).ok().map(|d| d.meta.revision)
    }

    fn gw_status(h: &H) -> Value {
        h.api
            .peek(Kind::Gateway, Some(NS), GW)
            .map(|v| v["status"].clone())
            .unwrap_or_default()
    }

    fn programmed(h: &H) -> Value {
        gw_status(h)["conditions"]
            .as_array()
            .and_then(|c| c.iter().find(|c| c["type"] == "Programmed").cloned())
            .unwrap_or_default()
    }

    fn current_hash() -> String {
        listener_hash(&config_for(&[80]))
    }

    fn ack_json(uid: &str, desired: u64, applied: u64, result: &str, hash: &str) -> String {
        json!({
            "format": 1, "podUid": uid, "desiredRevision": desired, "appliedRevision": applied,
            "result": result, "digest": "d", "listenerHash": hash, "reason": null,
            "message": "bad route table", "observedAt": "2026-12-04T10:00:00Z", "ferrumVersion": "0.3.0"
        })
        .to_string()
    }

    fn seed_pod(h: &mut H, name: &str, ready: bool) {
        put(
            &mut h.w.pods,
            obj(json!({
                "metadata": {"namespace": NS, "name": name, "uid": format!("uid-{name}"),
                    "labels": {"ferrum.io/gateway-hash": gateway_hash(NS, GW)}},
                "status": {"conditions": [{"type": "Ready", "status": if ready {"True"} else {"False"}}]}
            })),
        );
    }

    fn seed_acks(h: &mut H, entries: &[(&str, String)]) {
        let data: serde_json::Map<String, Value> = entries
            .iter()
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect();
        h.api.put(
            Kind::ConfigMap,
            Some(NS),
            &h.names.status_configmap,
            json!({"metadata": {"namespace": NS}, "data": data}),
        );
        echo(h);
    }

    #[tokio::test]
    async fn fr16_reconcile_creates_data_plane_secret_and_status() {
        let h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        let n = &h.names;
        for (kind, name) in [
            (Kind::ServiceAccount, &n.service_account),
            (Kind::Role, &n.role),
            (Kind::RoleBinding, &n.role_binding),
            (Kind::ConfigMap, &n.status_configmap),
            (Kind::Service, &n.service),
            (Kind::Deployment, &n.deployment),
            (Kind::PodDisruptionBudget, &n.pdb),
            (Kind::Secret, &n.config_secret),
        ] {
            let v = h.api.peek(kind, Some(NS), name).unwrap_or_default();
            assert!(!v.is_null(), "{kind:?} {name} not created");
            assert_eq!(v["metadata"]["ownerReferences"][0]["uid"], "gw-uid");
            assert_eq!(
                v["metadata"]["annotations"]["ferrum.io/gateway"],
                "apps/web"
            );
        }
        assert_eq!(secret_rev(&h), Some(1));
        let dep = h
            .api
            .peek(Kind::Deployment, Some(NS), &n.deployment)
            .unwrap_or_default();
        assert_eq!(
            dep["spec"]["template"]["metadata"]["annotations"]["ferrum.io/listener-hash"],
            current_hash()
        );
        let st = gw_status(&h);
        let p = programmed(&h);
        assert_eq!(p["status"], "False");
        assert_eq!(p["reason"], "Pending");
        assert_eq!(st["addresses"][0]["type"], "IPAddress");
        assert!(
            st["addresses"][0]["value"]
                .as_str()
                .is_some_and(|v| v.starts_with("10."))
        );
        assert_eq!(st["listeners"][0]["name"], "p80");
        let accepted = st["conditions"]
            .as_array()
            .and_then(|c| c.iter().find(|c| c["type"] == "Accepted").cloned())
            .unwrap_or_default();
        assert_eq!(accepted["observedGeneration"], 1);
        assert_eq!(accepted["lastTransitionTime"], "2026-12-04T10:00:00Z");
    }

    #[tokio::test]
    async fn fr16_second_reconcile_is_a_complete_no_op() {
        let mut h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        echo(&mut h);
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("second");
        assert_eq!(h.api.calls(), vec![], "no API call expected");
        assert_eq!(secret_rev(&h), Some(1));
    }

    #[tokio::test]
    async fn fr16_config_change_bumps_revision_and_restarts_via_listener_hash() {
        let mut h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        echo(&mut h);
        set_plan(&h, |p| p.ports = vec![80, 8080]);
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("second");
        assert_eq!(secret_rev(&h), Some(2));
        let sec = h
            .api
            .peek(Kind::Secret, Some(NS), &h.names.config_secret)
            .unwrap_or_default();
        assert_eq!(sec["metadata"]["annotations"]["ferrum.io/revision"], "2");
        let dep = h
            .api
            .peek(Kind::Deployment, Some(NS), &h.names.deployment)
            .unwrap_or_default();
        assert_eq!(
            dep["spec"]["template"]["metadata"]["annotations"]["ferrum.io/listener-hash"],
            listener_hash(&config_for(&[80, 8080]))
        );
        let svc = h
            .api
            .peek(Kind::Service, Some(NS), &h.names.service)
            .unwrap_or_default();
        assert_eq!(svc["spec"]["ports"].as_array().map(Vec::len), Some(2));
        // unchanged objects were not touched
        assert_eq!(h.api.count("apply", Kind::Role), 0);
        assert_eq!(h.api.count("apply", Kind::ServiceAccount), 0);
        assert_eq!(h.api.count("replace", Kind::Secret), 1);
    }

    #[tokio::test]
    async fn fr16_hand_corrupted_secret_is_restored_with_a_higher_revision() {
        let mut h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        echo(&mut h);
        // someone replaces the data with garbage but a plausible meta.json claiming revision 9
        let mut sec = h
            .api
            .peek(Kind::Secret, Some(NS), &h.names.config_secret)
            .unwrap_or_default();
        let meta = json!({"format":1,"revision":9,"digest":"x","listenerHash":"y","generation":1})
            .to_string();
        sec["data"] = json!({
            KEY_META: k8s_openapi::ByteString(meta.into_bytes()),
            "config.json.gz": k8s_openapi::ByteString(b"not gzip".to_vec()),
        });
        h.api
            .put(Kind::Secret, Some(NS), &h.names.config_secret, sec);
        echo(&mut h);
        h.rec.reconcile_gateway(&gw_key()).await.expect("repair");
        assert_eq!(
            secret_rev(&h),
            Some(10),
            "must exceed the revision still readable in the corrupt Secret"
        );
    }

    #[tokio::test]
    async fn fr16_secret_deleted_after_restart_never_goes_backwards() {
        let mut h = start();
        seed_pod(&mut h, "p1", true);
        seed_acks(
            &mut h,
            &[("p1", ack_json("uid-p1", 5, 5, "applied", &current_hash()))],
        );
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        // fresh process: no in-memory state, the Secret does not exist yet
        assert_eq!(secret_rev(&h), Some(6));
    }

    #[tokio::test]
    async fn fr16_programmed_true_when_a_ready_pod_applied_the_desired_revision() {
        let mut h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        echo(&mut h);
        seed_pod(&mut h, "p1", true);
        seed_pod(&mut h, "p2", true);
        seed_acks(
            &mut h,
            &[("p1", ack_json("uid-p1", 1, 1, "applied", &current_hash()))],
        );
        h.rec.reconcile_gateway(&gw_key()).await.expect("second");
        let p = programmed(&h);
        assert_eq!(p["status"], "True");
        assert_eq!(p["reason"], "Programmed");
        assert_eq!(p["message"], "1 of 2 replicas at revision 1");
        assert!(p["lastTransitionTime"].is_string());
    }

    #[tokio::test]
    async fn fr16_programmed_invalid_when_every_pod_rejects_and_message_is_sanitized() {
        let mut h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        echo(&mut h);
        seed_pod(&mut h, "p1", false);
        seed_acks(
            &mut h,
            &[("p1", ack_json("uid-p1", 1, 0, "rejected", &current_hash()))],
        );
        h.rec.reconcile_gateway(&gw_key()).await.expect("second");
        let p = programmed(&h);
        assert_eq!(p["status"], "False");
        assert_eq!(p["reason"], "Invalid");
        assert!(
            p["message"]
                .as_str()
                .is_some_and(|m| m.contains("bad route table"))
        );
    }

    #[tokio::test]
    async fn fr16_ack_keys_of_vanished_pods_and_garbage_are_pruned() {
        let mut h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        echo(&mut h);
        seed_pod(&mut h, "alive", true);
        seed_acks(
            &mut h,
            &[
                (
                    "alive",
                    ack_json("uid-alive", 1, 1, "applied", &current_hash()),
                ),
                (
                    "gone",
                    ack_json("uid-gone", 1, 1, "applied", &current_hash()),
                ),
                ("junk", "{broken".to_string()),
            ],
        );
        h.rec.reconcile_gateway(&gw_key()).await.expect("second");
        let cm = h
            .api
            .peek(Kind::ConfigMap, Some(NS), &h.names.status_configmap)
            .unwrap_or_default();
        let keys: Vec<&String> = cm["data"]
            .as_object()
            .map(|m| m.keys().collect())
            .unwrap_or_default();
        assert_eq!(keys, vec!["alive"]);
    }

    #[tokio::test]
    async fn fr16_foreign_class_or_missing_gateway_touches_nothing() {
        let h = start();
        set_plan(&h, |p| p.owned = false);
        h.rec.reconcile_gateway(&gw_key()).await.expect("not owned");
        assert_eq!(h.api.calls(), vec![]);
        let h2 = harness();
        h2.rec.reconcile_gateway(&gw_key()).await.expect("missing");
        assert_eq!(h2.api.calls(), vec![]);
    }

    #[tokio::test]
    async fn fr16_no_programmable_listener_removes_the_data_plane_and_reports_invalid() {
        let mut h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        echo(&mut h);
        set_plan(&h, |p| p.ports = vec![]);
        h.rec.reconcile_gateway(&gw_key()).await.expect("second");
        for (kind, name) in [
            (Kind::Deployment, &h.names.deployment),
            (Kind::Service, &h.names.service),
            (Kind::PodDisruptionBudget, &h.names.pdb),
        ] {
            assert!(
                h.api.peek(kind, Some(NS), name).is_none(),
                "{kind:?} should be deleted"
            );
        }
        let p = programmed(&h);
        assert_eq!(p["status"], "False");
        assert_eq!(p["reason"], "Invalid");
        assert!(gw_status(&h).get("addresses").is_none() || gw_status(&h)["addresses"].is_null());
    }

    #[tokio::test]
    async fn fr16_status_conflict_requeues_and_next_attempt_succeeds() {
        let h = start();
        h.api.fail_next(
            "merge_patch",
            1,
            ApiError {
                code: 409,
                reason: "Conflict".into(),
                message: "rv".into(),
            },
        );
        let r = h.rec.reconcile_gateway(&gw_key()).await;
        assert!(matches!(r, Err(ReconcileError::Conflict)), "{r:?}");
        h.rec.reconcile_gateway(&gw_key()).await.expect("retry");
        assert_eq!(programmed(&h)["reason"], "Pending");
    }

    #[tokio::test]
    async fn fr16_api_failure_while_provisioning_is_an_error_not_a_panic() {
        let h = start();
        h.api.fail_next("apply", 1, ApiError::other("boom"));
        let r = h.rec.reconcile_gateway(&gw_key()).await;
        assert!(matches!(r, Err(ReconcileError::Api(_))));
        assert!(
            h.api
                .peek(Kind::Secret, Some(NS), &h.names.config_secret)
                .is_none()
        );
    }

    fn seed_route(h: &mut H, name: &str, parents: Value) {
        h.api.put(
            Kind::HttpRoute,
            Some(NS),
            name,
            json!({"metadata": {"namespace": NS, "generation": 1}, "spec": {}, "status": {"parents": parents.clone()}}),
        );
        let rv = h
            .api
            .peek(Kind::HttpRoute, Some(NS), name)
            .map(|v| v["metadata"]["resourceVersion"].clone())
            .unwrap_or_default();
        put(
            &mut h.w.routes,
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                "metadata": {"namespace": NS, "name": name, "generation": 1, "resourceVersion": rv},
                "spec": {"parentRefs": [{"name": GW}]},
                "status": {"parents": parents}
            })),
        );
    }

    #[tokio::test]
    async fn fr16_route_status_preserves_foreign_parents_and_drops_stale_ones() {
        let mut h = start();
        let foreign = json!({"parentRef": {"name": "other"}, "controllerName": "example.com/other", "conditions": []});
        let stale = json!({"parentRef": {"name": GW, "sectionName": "old"}, "controllerName": CONTROLLER, "conditions": []});
        seed_route(&mut h, "r1", json!([foreign.clone(), stale]));
        set_plan(&h, |p| p.routes = vec!["r1".into()]);
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        let r = h
            .api
            .peek(Kind::HttpRoute, Some(NS), "r1")
            .unwrap_or_default();
        let parents = r["status"]["parents"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(parents.len(), 2);
        assert_eq!(parents[0], foreign);
        assert_eq!(parents[1]["controllerName"], CONTROLLER);
        assert_eq!(parents[1]["conditions"][0]["type"], "Accepted");
        assert_eq!(parents[1]["conditions"][0]["observedGeneration"], 1);
        // the route detaches: our entry goes, the foreign one stays
        set_plan(&h, |p| p.routes = vec![]);
        h.rec.reconcile_gateway(&gw_key()).await.expect("second");
        let r = h
            .api
            .peek(Kind::HttpRoute, Some(NS), "r1")
            .unwrap_or_default();
        assert_eq!(r["status"]["parents"], json!([foreign]));
    }

    #[tokio::test]
    async fn fr16_tls_secret_data_is_fetched_on_demand_cached_and_lands_only_in_the_config_secret()
    {
        let mut h = start();
        let tls = object_key(Some(NS), "tls");
        h.api.put(
            Kind::Secret,
            Some(NS),
            "tls",
            json!({"metadata": {"namespace": NS}, "type": "kubernetes.io/tls",
                   "data": {"tls.crt": k8s_openapi::ByteString(b"CERT-SENTINEL".to_vec()),
                            "tls.key": k8s_openapi::ByteString(b"KEY-SENTINEL".to_vec())}}),
        );
        let rv = h
            .api
            .peek(Kind::Secret, Some(NS), "tls")
            .map(|v| v["metadata"]["resourceVersion"].clone())
            .unwrap_or_default();
        put(
            &mut h.w.secrets,
            obj(json!({"metadata": {"namespace": NS, "name": "tls", "resourceVersion": rv}})),
        );
        set_plan(&h, |p| p.tls_secret = Some(tls.clone()));
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        let sec = h
            .api
            .peek(Kind::Secret, Some(NS), &h.names.config_secret)
            .unwrap_or_default();
        let dec = decode_secret(&raw_data(&sec)).expect("decode");
        assert_eq!(dec.assets.len(), 1);
        assert_eq!(dec.assets[0].bytes, b"CERT-SENTINEL");
        // key material never reaches status, annotations or labels of any object
        let st = gw_status(&h).to_string();
        assert!(!st.contains("SENTINEL"));
        let mut meta_only = sec.clone();
        meta_only["data"] = Value::Null;
        assert!(!meta_only.to_string().contains("SENTINEL"));
        // tls fetched once (plus the miss-triggered re-translation), not once per translate
        let gets_before = h.api.count("get", Kind::Secret);
        echo(&mut h);
        h.rec.reconcile_gateway(&gw_key()).await.expect("second");
        assert_eq!(
            h.api.count("get", Kind::Secret),
            gets_before,
            "cache and fast path avoid re-reading"
        );
        assert_eq!(h.rec.secret_cache.len(), 1);
    }

    #[tokio::test]
    async fn fr16_missing_tls_secret_is_reported_by_the_translator_not_fetched_forever() {
        let h = start();
        set_plan(&h, |p| p.tls_secret = Some(object_key(Some(NS), "absent")));
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        // unknown to the metadata store: no fetch attempt at all
        assert_eq!(
            h.api.count("get", Kind::Secret),
            1,
            "only the config Secret lookup"
        );
    }

    #[tokio::test]
    async fn fr16_review_unowned_gateway_releases_data_plane_and_config_secret() {
        let mut h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        echo(&mut h);
        assert!(secret_rev(&h).is_some());
        set_plan(&h, |p| p.owned = false);
        h.rec.reconcile_gateway(&gw_key()).await.expect("release");
        let n = &h.names;
        for (kind, name) in [
            (Kind::Deployment, &n.deployment),
            (Kind::Service, &n.service),
            (Kind::PodDisruptionBudget, &n.pdb),
            (Kind::Secret, &n.config_secret),
            (Kind::ConfigMap, &n.status_configmap),
            (Kind::Role, &n.role),
            (Kind::RoleBinding, &n.role_binding),
            (Kind::ServiceAccount, &n.service_account),
        ] {
            assert!(
                h.api.peek(kind, Some(NS), name).is_none(),
                "{kind:?} {name} must be deleted"
            );
        }
        // a second pass has nothing left to do
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("again");
        assert_eq!(h.api.calls(), vec![]);
    }

    #[tokio::test]
    async fn fr16_review_poisoned_ack_revision_does_not_wedge_the_gateway() {
        let mut h = start();
        seed_pod(&mut h, "evil", true);
        seed_acks(
            &mut h,
            &[(
                "evil",
                ack_json("uid-evil", u64::MAX, u64::MAX, "applied", &current_hash()),
            )],
        );
        h.rec
            .reconcile_gateway(&gw_key())
            .await
            .expect("must not fail on a hostile ACK");
        assert_eq!(secret_rev(&h), Some(1), "the bogus ACK is ignored");
        assert!(
            gw_status(&h)["conditions"].is_array(),
            "status still written"
        );
    }

    #[tokio::test]
    async fn fr16_review_tls_secret_fetch_error_changes_nothing() {
        let mut h = start();
        let tls = object_key(Some(NS), "tls");
        h.api.put(
            Kind::Secret,
            Some(NS),
            "tls",
            json!({"metadata": {"namespace": NS}, "type": "kubernetes.io/tls",
                   "data": {"tls.crt": k8s_openapi::ByteString(b"C".to_vec()),
                            "tls.key": k8s_openapi::ByteString(b"K".to_vec())}}),
        );
        let rv = h
            .api
            .peek(Kind::Secret, Some(NS), "tls")
            .map(|v| v["metadata"]["resourceVersion"].clone())
            .unwrap_or_default();
        put(
            &mut h.w.secrets,
            obj(json!({"metadata": {"namespace": NS, "name": "tls", "resourceVersion": rv}})),
        );
        set_plan(&h, |p| p.tls_secret = Some(tls.clone()));
        h.api.fail_next(
            "get",
            1,
            ApiError {
                code: 503,
                reason: "ServiceUnavailable".into(),
                message: "blip".into(),
            },
        );
        let r = h.rec.reconcile_gateway(&gw_key()).await;
        assert!(
            r.is_err(),
            "a fetch error must requeue, not translate without the Secret"
        );
        for op in ["create", "replace", "apply"] {
            assert_eq!(h.api.count(op, Kind::Secret), 0);
            assert_eq!(h.api.count(op, Kind::Deployment), 0);
        }
        assert!(
            h.api
                .peek(Kind::Secret, Some(NS), &h.names.config_secret)
                .is_none()
        );
        // the retry succeeds and carries the certificate
        h.rec.reconcile_gateway(&gw_key()).await.expect("retry");
        let sec = h
            .api
            .peek(Kind::Secret, Some(NS), &h.names.config_secret)
            .unwrap_or_default();
        assert_eq!(
            decode_secret(&raw_data(&sec)).expect("decode").assets.len(),
            1
        );
    }

    #[tokio::test]
    async fn fr16_gateway_class_status_accepted_and_features() {
        let mut h = harness();
        let class = |controller: &str, name: &str, rv: &Value| -> ferrum_gwapi::GatewayClass {
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GatewayClass",
                "metadata": {"name": name, "generation": 1, "resourceVersion": rv},
                "spec": {"controllerName": controller}
            }))
        };
        for (name, controller) in [("ferrum", CONTROLLER), ("theirs", "example.com/other")] {
            h.api.put(
                Kind::GatewayClass,
                None,
                name,
                json!({"metadata": {"generation": 1}, "spec": {}}),
            );
            let rv = h
                .api
                .peek(Kind::GatewayClass, None, name)
                .map(|v| v["metadata"]["resourceVersion"].clone())
                .unwrap_or_default();
            put(&mut h.w.classes, class(controller, name, &rv));
        }
        h.rec.reconcile_class("ferrum").await.expect("ours");
        h.rec.reconcile_class("theirs").await.expect("theirs");
        h.rec.reconcile_class("missing").await.expect("missing");
        let ours = h
            .api
            .peek(Kind::GatewayClass, None, "ferrum")
            .unwrap_or_default();
        assert_eq!(ours["status"]["conditions"][0]["type"], "Accepted");
        assert_eq!(ours["status"]["conditions"][0]["status"], "True");
        assert_eq!(ours["status"]["supportedFeatures"][0]["name"], "Gateway");
        let theirs = h
            .api
            .peek(Kind::GatewayClass, None, "theirs")
            .unwrap_or_default();
        assert!(
            theirs.get("status").is_none(),
            "must not touch classes of other controllers"
        );
        assert_eq!(h.api.count("merge_patch", Kind::GatewayClass), 1);
        // unchanged: no second write
        h.rec.reconcile_class("ferrum").await.expect("again");
        assert_eq!(h.api.count("merge_patch", Kind::GatewayClass), 1);
    }
}
