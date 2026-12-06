//! Informers, the `ClusterView` over them, the dependency index and the event -> dirty-key mapping
//! (design section 8, "Watched resources").

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Debug;
use std::hash::Hash;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ferrum_gwapi::grpc::{self, GRPCRoute};
use ferrum_gwapi::{
    ClusterView, Dependencies, EndpointSlice, Gateway, GatewayClass, HTTPRoute, ObjectKey,
    ReferenceGrant, SecretLookup, Service, TlsSecret,
};
use ferrum_k8s_contract::{
    ANN_GATEWAY_REF, ANN_LISTENER_HASH, LABEL_GATEWAY_HASH, LABEL_MANAGED_BY, gateway_hash,
};
use futures::{Stream, StreamExt};
use k8s_openapi::api::core::v1::{ConfigMap, Namespace, Pod, Secret};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::Api;
use kube::core::PartialObjectMeta;
use kube::runtime::reflector::{self, ObjectRef, Store};
use kube::runtime::watcher::{self, Event};
use kube::runtime::{WatchStreamExt, reflector as reflect_fn};
use kube::{Resource, ResourceExt};
use serde::de::DeserializeOwned;
use tokio::time::Instant;

use crate::acks::PodInfo;
use crate::api::Kind;
use crate::policy::PolicyHandle;
use crate::queue::WorkQueue;

pub const MANAGED_SELECTOR: &str = "app.kubernetes.io/managed-by=ferrum-controller";
const GATEWAY_GROUP: &str = "gateway.networking.k8s.io";
const SERVICE_NAME_LABEL: &str = "kubernetes.io/service-name";

/// Work queue key. Gateways and classes share one queue.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    Class(String),
    Gateway(ObjectKey),
}

pub fn object_key(ns: Option<&str>, name: &str) -> ObjectKey {
    ObjectKey {
        namespace: ns.unwrap_or("").to_string(),
        name: name.to_string(),
    }
}

pub fn key_of<K: ResourceExt>(o: &K) -> ObjectKey {
    object_key(o.namespace().as_deref(), &o.name_any())
}

/// Parses the `ferrum.io/gateway` annotation (`ns/name`).
pub fn owner_of(meta: &ObjectMeta) -> Option<ObjectKey> {
    let v = meta.annotations.as_ref()?.get(ANN_GATEWAY_REF)?;
    let (ns, name) = v.split_once('/')?;
    (!ns.is_empty() && !name.is_empty()).then(|| object_key(Some(ns), name))
}

pub fn is_managed(meta: &ObjectMeta) -> bool {
    meta.labels
        .as_ref()
        .and_then(|l| l.get(LABEL_MANAGED_BY))
        .is_some_and(|v| v == "ferrum-controller")
}

/// Gateways named by the route's parentRefs.
pub fn route_parent_gateways(r: &HTTPRoute) -> BTreeSet<ObjectKey> {
    let route_ns = r.metadata.namespace.clone().unwrap_or_default();
    let mut out = BTreeSet::new();
    for p in r.spec.parent_refs.iter().flatten() {
        let group_ok = p.group.as_deref().is_none_or(|g| g == GATEWAY_GROUP);
        let kind_ok = p.kind.as_deref().is_none_or(|k| k == "Gateway");
        if group_ok && kind_ok {
            out.insert(ObjectKey {
                namespace: p.namespace.clone().unwrap_or_else(|| route_ns.clone()),
                name: p.name.clone(),
            });
        }
    }
    out
}

pub struct Stores {
    pub classes: Store<GatewayClass>,
    pub gateways: Store<Gateway>,
    pub routes: Store<HTTPRoute>,
    pub grpc_routes: Store<GRPCRoute>,
    pub grants: Store<ReferenceGrant>,
    pub services: Store<Service>,
    pub slices: Store<EndpointSlice>,
    pub namespaces: Store<PartialObjectMeta<Namespace>>,
    pub secrets: Store<PartialObjectMeta<Secret>>,
    pub configmaps: Store<ConfigMap>,
    pub pods: Store<Pod>,
}

pub struct Writers {
    pub classes: reflector::store::Writer<GatewayClass>,
    pub gateways: reflector::store::Writer<Gateway>,
    pub routes: reflector::store::Writer<HTTPRoute>,
    pub grpc_routes: reflector::store::Writer<GRPCRoute>,
    pub grants: reflector::store::Writer<ReferenceGrant>,
    pub services: reflector::store::Writer<Service>,
    pub slices: reflector::store::Writer<EndpointSlice>,
    pub namespaces: reflector::store::Writer<PartialObjectMeta<Namespace>>,
    pub secrets: reflector::store::Writer<PartialObjectMeta<Secret>>,
    pub configmaps: reflector::store::Writer<ConfigMap>,
    pub pods: reflector::store::Writer<Pod>,
}

impl Stores {
    pub fn new() -> (Stores, Writers) {
        let (classes, wc) = reflector::store();
        let (gateways, wg) = reflector::store();
        let (routes, wr) = reflector::store();
        let (grpc_routes, wgr_) = reflector::store();
        let (grants, wgr) = reflector::store();
        let (services, ws) = reflector::store();
        let (slices, wsl) = reflector::store();
        let (namespaces, wn) = reflector::store();
        let (secrets, wse) = reflector::store();
        let (configmaps, wcm) = reflector::store();
        let (pods, wp) = reflector::store();
        (
            Stores {
                classes,
                gateways,
                routes,
                grpc_routes,
                grants,
                services,
                slices,
                namespaces,
                secrets,
                configmaps,
                pods,
            },
            Writers {
                classes: wc,
                gateways: wg,
                routes: wr,
                grpc_routes: wgr_,
                grants: wgr,
                services: ws,
                slices: wsl,
                namespaces: wn,
                secrets: wse,
                configmaps: wcm,
                pods: wp,
            },
        )
    }

    pub fn gateway(&self, k: &ObjectKey) -> Option<Arc<Gateway>> {
        self.gateways
            .get(&ObjectRef::<Gateway>::new(&k.name).within(&k.namespace))
    }

    pub fn class(&self, name: &str) -> Option<Arc<GatewayClass>> {
        self.classes.get(&ObjectRef::<GatewayClass>::new(name))
    }

    pub fn route(&self, k: &ObjectKey) -> Option<Arc<HTTPRoute>> {
        self.routes
            .get(&ObjectRef::<HTTPRoute>::new(&k.name).within(&k.namespace))
    }

    pub fn grpc_route(&self, k: &ObjectKey) -> Option<Arc<GRPCRoute>> {
        self.grpc_routes
            .get(&ObjectRef::<GRPCRoute>::new(&k.name).within(&k.namespace))
    }

    /// Every GRPCRoute, lowered to the HTTPRoute model (see `ferrum_gwapi::grpc`). A route that
    /// cannot be lowered (never for a CRD-valid object) is logged and skipped.
    pub fn lowered_grpc_routes(&self) -> Vec<Arc<HTTPRoute>> {
        let (lowered, failed) = grpc::translate_grpc_routes(&self.grpc_routes.state());
        for (key, why) in failed {
            tracing::warn!(route = %format!("{}/{}", key.namespace, key.name), error = %why, "GRPCRoute cannot be translated");
        }
        lowered
    }

    pub fn service(&self, k: &ObjectKey) -> Option<Arc<Service>> {
        self.services
            .get(&ObjectRef::<Service>::new(&k.name).within(&k.namespace))
    }

    pub fn configmap(&self, k: &ObjectKey) -> Option<Arc<ConfigMap>> {
        self.configmaps
            .get(&ObjectRef::<ConfigMap>::new(&k.name).within(&k.namespace))
    }

    pub fn secret_meta(&self, k: &ObjectKey) -> Option<Arc<PartialObjectMeta<Secret>>> {
        self.secrets
            .get(&ObjectRef::<PartialObjectMeta<Secret>>::new(&k.name).within(&k.namespace))
    }

    /// Gateways whose `spec.gatewayClassName` is `class`.
    pub fn gateways_of_class(&self, class: &str) -> Vec<ObjectKey> {
        self.gateways
            .state()
            .iter()
            .filter(|g| g.spec.gateway_class_name == class)
            .map(|g| key_of(g.as_ref()))
            .collect()
    }

    /// Current (non-terminating) pods of a Gateway's data plane.
    pub fn pods_of(&self, gw: &ObjectKey) -> Vec<PodInfo> {
        let hash = gateway_hash(&gw.namespace, &gw.name);
        let mut v: Vec<PodInfo> = self
            .pods
            .state_filter(|p| {
                p.metadata.namespace.as_deref() == Some(gw.namespace.as_str())
                    && p.metadata.deletion_timestamp.is_none()
                    && p.metadata
                        .labels
                        .as_ref()
                        .and_then(|l| l.get(LABEL_GATEWAY_HASH))
                        .is_some_and(|h| *h == hash)
            })
            .into_iter()
            .map(|p| PodInfo {
                name: p.name_any(),
                uid: p.metadata.uid.clone().unwrap_or_default(),
                listener_hash: p
                    .metadata
                    .annotations
                    .as_ref()
                    .and_then(|a| a.get(ANN_LISTENER_HASH))
                    .cloned(),
                ready: p
                    .status
                    .as_ref()
                    .and_then(|s| s.conditions.as_ref())
                    .is_some_and(|c| c.iter().any(|c| c.type_ == "Ready" && c.status == "True")),
            })
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name));
        v
    }
}

/// Resource versions of the objects the controller provisioned (drift detection and no-op skipping).
#[derive(Default)]
pub struct Live {
    m: Mutex<HashMap<(Kind, ObjectKey), String>>,
}

impl Live {
    pub fn set(&self, kind: Kind, key: ObjectKey, rv: String) {
        self.m
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((kind, key), rv);
    }
    pub fn remove(&self, kind: Kind, key: &ObjectKey) {
        self.m
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&(kind, key.clone()));
    }
    pub fn get(&self, kind: Kind, key: &ObjectKey) -> Option<String> {
        self.m
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&(kind, key.clone()))
            .cloned()
    }
}

#[derive(Default)]
struct IndexInner {
    deps: BTreeMap<ObjectKey, Dependencies>,
    route_parents: HashMap<ObjectKey, BTreeSet<ObjectKey>>,
}

/// What each Gateway depends on, rebuilt from every `GatewayOutcome.deps`, plus the last known
/// parents of every route (so that removing a parentRef still dirties the old Gateway).
#[derive(Default)]
pub struct Index {
    inner: Mutex<IndexInner>,
}

impl Index {
    fn lock(&self) -> std::sync::MutexGuard<'_, IndexInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn set_deps(&self, gw: &ObjectKey, deps: Dependencies) {
        self.lock().deps.insert(gw.clone(), deps);
    }

    pub fn forget_gateway(&self, gw: &ObjectKey) {
        self.lock().deps.remove(gw);
    }

    pub fn gateways_for_service(&self, svc: &ObjectKey) -> Vec<ObjectKey> {
        self.pick(|d| d.services.contains(svc))
    }

    /// Every Secret any Gateway currently depends on.
    pub fn referenced_secrets(&self) -> BTreeSet<ObjectKey> {
        self.lock()
            .deps
            .values()
            .flat_map(|d| d.secrets.iter().cloned())
            .collect()
    }

    pub fn gateways_for_secret(&self, s: &ObjectKey) -> Vec<ObjectKey> {
        self.pick(|d| d.secrets.contains(s))
    }

    pub fn gateways_for_grant_namespace(&self, ns: &str) -> Vec<ObjectKey> {
        self.pick(|d| d.grant_namespaces.contains(ns))
    }

    pub fn gateways_using_namespace_selector(&self) -> Vec<ObjectKey> {
        self.pick(|d| d.uses_namespace_selector)
    }

    /// Gateways whose translation consulted the tenant of `ns` (delegated multi-tenancy).
    pub fn gateways_for_tenant_namespace(&self, ns: &str) -> Vec<ObjectKey> {
        self.pick(|d| d.tenant_namespaces.contains(ns))
    }

    fn pick(&self, f: impl Fn(&Dependencies) -> bool) -> Vec<ObjectKey> {
        self.lock()
            .deps
            .iter()
            .filter(|(_, d)| f(d))
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// Stores the route's current parents and returns previous union current.
    pub fn swap_route_parents(
        &self,
        route: &ObjectKey,
        now: BTreeSet<ObjectKey>,
    ) -> BTreeSet<ObjectKey> {
        let mut g = self.lock();
        let prev = if now.is_empty() {
            g.route_parents.remove(route)
        } else {
            g.route_parents.insert(route.clone(), now.clone())
        };
        let mut all = now;
        all.extend(prev.unwrap_or_default());
        all
    }

    pub fn forget_route(&self, route: &ObjectKey) -> BTreeSet<ObjectKey> {
        self.lock().route_parents.remove(route).unwrap_or_default()
    }
}

/// Maps informer events to dirty queue keys.
pub struct Events {
    pub stores: Arc<Stores>,
    pub index: Arc<Index>,
    pub live: Arc<Live>,
    pub queue: Arc<WorkQueue<Key>>,
    generations: Mutex<HashMap<(Kind, ObjectKey), i64>>,
    /// Fingerprint of the semantic content of each status ConfigMap (heartbeats excluded).
    ack_fingerprints: Mutex<HashMap<ObjectKey, u64>>,
    /// Multi-tenancy policy; `None` = tenancy off.
    policy: Option<Arc<PolicyHandle>>,
    /// The policy ConfigMap as the informer last listed it (re-lists are not delivered as events).
    policy_store: std::sync::OnceLock<Store<ConfigMap>>,
}

impl Events {
    pub fn new(
        stores: Arc<Stores>,
        index: Arc<Index>,
        live: Arc<Live>,
        queue: Arc<WorkQueue<Key>>,
    ) -> Self {
        Self {
            stores,
            index,
            live,
            queue,
            generations: Mutex::new(HashMap::new()),
            ack_fingerprints: Mutex::new(HashMap::new()),
            policy: None,
            policy_store: std::sync::OnceLock::new(),
        }
    }

    /// Enables policy ConfigMap handling (`Events::policy`).
    pub fn with_policy(mut self, policy: Arc<PolicyHandle>) -> Self {
        self.policy = Some(policy);
        self
    }

    fn mark_gateways(&self, gws: impl IntoIterator<Item = ObjectKey>) {
        for g in gws {
            self.queue.mark(Key::Gateway(g));
        }
    }

    /// True when the generation is new for this object (status-only updates return false).
    fn generation_changed(&self, kind: Kind, key: &ObjectKey, gen_now: Option<i64>) -> bool {
        let mut g = self.generations.lock().unwrap_or_else(|p| p.into_inner());
        let gen_now = gen_now.unwrap_or(0);
        g.insert((kind, key.clone()), gen_now) != Some(gen_now)
    }

    fn forget_generation(&self, kind: Kind, key: &ObjectKey) {
        self.generations
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&(kind, key.clone()));
    }

    /// Marks every class and Gateway (initial sync, watch re-list, periodic resync).
    pub fn all(&self) {
        // A (re-)list may have changed the policy without delivering an event: read the store.
        if let (Some(p), Some(store)) = (&self.policy, self.policy_store.get()) {
            for cm in store.state() {
                p.apply(&cm, false);
            }
        }
        self.index_listed_routes();
        for c in self.stores.classes.state() {
            self.queue.mark(Key::Class(c.name_any()));
        }
        for g in self.stores.gateways.state() {
            self.queue.mark(Key::Gateway(key_of(g.as_ref())));
        }
    }

    pub fn class(&self, c: &GatewayClass, deleted: bool) {
        let name = c.name_any();
        if !deleted
            && !self.generation_changed(
                Kind::GatewayClass,
                &object_key(None, &name),
                c.metadata.generation,
            )
        {
            return;
        }
        if deleted {
            self.forget_generation(Kind::GatewayClass, &object_key(None, &name));
        }
        self.queue.mark(Key::Class(name.clone()));
        self.mark_gateways(self.stores.gateways_of_class(&name));
    }

    pub fn gateway(&self, g: &Gateway, deleted: bool) {
        let key = key_of(g);
        if deleted {
            self.forget_generation(Kind::Gateway, &key);
            self.index.forget_gateway(&key);
            self.queue.mark(Key::Gateway(key));
        } else if self.generation_changed(Kind::Gateway, &key, g.metadata.generation) {
            self.queue.mark(Key::Gateway(key));
        }
    }

    pub fn route(&self, r: &HTTPRoute, deleted: bool) {
        let key = key_of(r);
        if deleted {
            self.forget_generation(Kind::HttpRoute, &key);
            let prev = self.index.forget_route(&key);
            self.mark_gateways(prev);
            return;
        }
        if !self.generation_changed(Kind::HttpRoute, &key, r.metadata.generation) {
            return;
        }
        let parents = self
            .index
            .swap_route_parents(&key, route_parent_gateways(r));
        self.mark_gateways(parents);
    }

    /// A GRPCRoute event: tracked under the key of its lowered HTTPRoute form, so the route
    /// index, generation bookkeeping and status keys never collide with an HTTPRoute of the same name.
    /// F-043: routes delivered by the initial list (after a controller restart or a leader change)
    /// or a re-list arrive as `InitApply`, which does not reach `route`/`grpc_route`, so their
    /// route-to-Gateway parents were never indexed. Deleting such a route then found no parent
    /// Gateway to dirty and the deletion (and the slot it frees at the route cap) was only applied
    /// by the next unrelated event. Called from `all()`, i.e. on every (re-)list, after the store
    /// swap: records parents and generations exactly as an `Apply` event would.
    fn index_listed_routes(&self) {
        for r in self.stores.routes.state() {
            let key = key_of(r.as_ref());
            self.generation_changed(Kind::HttpRoute, &key, r.metadata.generation);
            self.index
                .swap_route_parents(&key, route_parent_gateways(&r));
        }
        for g in self.stores.grpc_routes.state() {
            let key = grpc::lowered_key(&key_of(g.as_ref()));
            self.generation_changed(Kind::GrpcRoute, &key, g.metadata.generation);
            let parents = match grpc::lower_grpc_route(&g) {
                Ok(lowered) => route_parent_gateways(&lowered),
                Err(_) => BTreeSet::new(),
            };
            self.index.swap_route_parents(&key, parents);
        }
    }

    pub fn grpc_route(&self, r: &GRPCRoute, deleted: bool) {
        let origin = key_of(r);
        let key = grpc::lowered_key(&origin);
        if deleted {
            self.forget_generation(Kind::GrpcRoute, &key);
            let prev = self.index.forget_route(&key);
            self.mark_gateways(prev);
            return;
        }
        if !self.generation_changed(Kind::GrpcRoute, &key, r.metadata.generation) {
            return;
        }
        let parents = match grpc::lower_grpc_route(r) {
            Ok(lowered) => route_parent_gateways(&lowered),
            Err(_) => BTreeSet::new(),
        };
        let prev = self.index.swap_route_parents(&key, parents);
        self.mark_gateways(prev);
    }

    pub fn grant(&self, g: &ReferenceGrant) {
        let ns = g.namespace().unwrap_or_default();
        self.mark_gateways(self.index.gateways_for_grant_namespace(&ns));
    }

    pub fn service(&self, s: &Service) {
        self.mark_gateways(self.index.gateways_for_service(&key_of(s)));
    }

    pub fn slice(&self, s: &EndpointSlice) {
        let Some(name) = s.labels().get(SERVICE_NAME_LABEL) else {
            return;
        };
        let key = object_key(s.namespace().as_deref(), name);
        self.mark_gateways(self.index.gateways_for_service(&key));
    }

    pub fn secret(&self, s: &PartialObjectMeta<Secret>) {
        self.mark_gateways(self.index.gateways_for_secret(&key_of(s)));
    }

    pub fn namespace(&self, name: &str) {
        self.mark_gateways(self.index.gateways_using_namespace_selector());
        // A relabelled namespace changes its tenant: every Gateway that consulted it is dirty.
        self.mark_gateways(self.index.gateways_for_tenant_namespace(name));
    }

    /// The tenancy policy ConfigMap changed: a new valid policy dirties every Gateway; an invalid
    /// or deleted one keeps the last good policy (see `PolicyHandle::apply`).
    pub fn policy(&self, cm: &ConfigMap, deleted: bool) {
        if let Some(p) = &self.policy
            && p.apply(cm, deleted)
        {
            self.all();
        }
    }

    /// Provisioned objects (labelled): track the resourceVersion and dirty the owning Gateway so
    /// drift is repaired immediately.
    pub fn owned(&self, kind: Kind, meta: &ObjectMeta, deleted: bool) {
        self.owned_inner(kind, meta, deleted, true);
    }

    /// A status ConfigMap event. Pods rewrite their ACK every 30 s as a heartbeat (only
    /// `observedAt` changes); that must not run a full Gateway reconcile. The resourceVersion is
    /// still tracked (drift detection) but the Gateway is dirtied only when something other than
    /// a heartbeat timestamp changed: ACK content, labels, annotations, ownerReferences, deletion.
    pub fn status_configmap(&self, cm: &ConfigMap, deleted: bool) {
        let key = key_of(cm);
        let changed = {
            let mut g = self
                .ack_fingerprints
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if deleted {
                g.remove(&key);
                true
            } else {
                let fp = configmap_fingerprint(cm);
                g.insert(key, fp) != Some(fp)
            }
        };
        self.owned_inner(Kind::ConfigMap, &cm.metadata, deleted, changed);
    }

    fn owned_inner(&self, kind: Kind, meta: &ObjectMeta, deleted: bool, mark: bool) {
        if !is_managed(meta) {
            return;
        }
        let key = object_key(
            meta.namespace.as_deref(),
            meta.name.as_deref().unwrap_or(""),
        );
        if deleted {
            self.live.remove(kind, &key);
        } else if let Some(rv) = &meta.resource_version {
            self.live.set(kind, key, rv.clone());
        }
        if mark && let Some(owner) = owner_of(meta) {
            self.queue.mark(Key::Gateway(owner));
        }
    }
}

/// Hash of everything in a status ConfigMap that matters to reconciling, ignoring the heartbeat
/// timestamp (`observedAt`) inside each ACK record.
pub fn configmap_fingerprint(cm: &ConfigMap) -> u64 {
    use std::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    let mut feed = |s: &str| {
        h.write(s.as_bytes());
        h.write_u8(0xff);
    };
    feed(&format!("{:?}", cm.metadata.labels));
    feed(&format!("{:?}", cm.metadata.annotations));
    feed(&format!("{:?}", cm.metadata.owner_references));
    feed(&format!("{:?}", cm.metadata.deletion_timestamp));
    for (k, v) in cm.data.iter().flatten() {
        feed(k);
        match serde_json::from_str::<serde_json::Value>(v) {
            Ok(mut j) => {
                if let Some(o) = j.as_object_mut() {
                    o.remove("observedAt");
                }
                feed(&j.to_string());
            }
            Err(_) => feed(v),
        }
    }
    for (k, v) in cm.binary_data.iter().flatten() {
        feed(k);
        feed(&v.0.len().to_string());
    }
    h.finish()
}

/// Outstanding initial lists. `/readyz` and the workers wait for all of them.
#[derive(Default)]
pub struct Synced {
    total: AtomicUsize,
    done: AtomicUsize,
}

impl Synced {
    pub fn register(&self) {
        self.total.fetch_add(1, Ordering::SeqCst);
    }
    pub fn mark_done(&self) {
        self.done.fetch_add(1, Ordering::SeqCst);
    }
    pub fn all_done(&self) -> bool {
        let t = self.total.load(Ordering::SeqCst);
        t > 0 && self.done.load(Ordering::SeqCst) >= t
    }
}

pub enum Ev<'a, K> {
    Apply(&'a K),
    Delete(&'a K),
}

async fn drive<K, S>(
    name: &'static str,
    stream: S,
    synced: Arc<Synced>,
    events: Arc<Events>,
    optional: bool,
    h: impl Fn(Ev<'_, K>),
) where
    S: Stream<Item = watcher::Result<Event<K>>>,
{
    let mut stream = std::pin::pin!(stream);
    let mut first_sync = true;
    while let Some(item) = stream.next().await {
        match item {
            // Initial-list objects are not in the store until InitDone: do not dirty yet.
            Ok(Event::Apply(o)) => h(Ev::Apply(&o)),
            Ok(Event::Delete(o)) => h(Ev::Delete(&o)),
            Ok(Event::InitDone) => {
                if first_sync {
                    first_sync = false;
                    synced.mark_done();
                }
                // Every (re-)list: mark all Gateways dirty.
                events.all();
            }
            Ok(Event::Init) | Ok(Event::InitApply(_)) => {}
            Err(e) => {
                // An optional kind whose CRD is not installed (404 on the initial list) must not
                // keep the controller unready forever; it is retried with backoff and starts
                // working (and dirties every Gateway) as soon as the CRD appears.
                if optional && first_sync && is_not_found(&e) {
                    first_sync = false;
                    synced.mark_done();
                    tracing::warn!(
                        watcher = name,
                        "CRD not installed; the kind is ignored until it is"
                    );
                } else {
                    tracing::warn!(watcher = name, error = %e, "watch error, retrying");
                }
            }
        }
    }
    tracing::error!(watcher = name, "watch stream ended");
}

fn is_not_found(e: &watcher::Error) -> bool {
    matches!(
        e,
        watcher::Error::InitialListFailed(kube::Error::Api(status)) if status.code == 404
    )
}

/// Like [`spawn_watch`] for a kind whose CRD may be absent (GRPCRoute on a cluster that installed
/// an older or partial Gateway API bundle).
#[allow(clippy::too_many_arguments)]
fn spawn_watch_optional<K>(
    name: &'static str,
    api: Api<K>,
    cfg: watcher::Config,
    writer: Option<reflector::store::Writer<K>>,
    synced: &Arc<Synced>,
    events: &Arc<Events>,
    h: impl Fn(Ev<'_, K>) + Send + 'static,
) where
    K: Resource + Clone + DeserializeOwned + Debug + Send + Sync + 'static,
    K::DynamicType: Default + Eq + Hash + Clone,
{
    spawn_watch_inner(name, api, cfg, writer, synced, events, true, h);
}

/// `metadata.managedFields` is bookkeeping for server-side apply; nothing here reads it and it is often a large share
/// of an object (docs/benchmarks/memory.md). Dropped before the object enters the store.
fn strip_managed_fields<K: Resource>(o: &mut K) {
    o.meta_mut().managed_fields = None;
}

/// Spawns one informer. `writer` is `Some` when the objects are kept in a store.
#[allow(clippy::too_many_arguments)]
fn spawn_watch<K>(
    name: &'static str,
    api: Api<K>,
    cfg: watcher::Config,
    writer: Option<reflector::store::Writer<K>>,
    synced: &Arc<Synced>,
    events: &Arc<Events>,
    h: impl Fn(Ev<'_, K>) + Send + 'static,
) where
    K: Resource + Clone + DeserializeOwned + Debug + Send + Sync + 'static,
    K::DynamicType: Default + Eq + Hash + Clone,
{
    spawn_watch_inner(name, api, cfg, writer, synced, events, false, h);
}

#[allow(clippy::too_many_arguments)]
fn spawn_watch_inner<K>(
    name: &'static str,
    api: Api<K>,
    cfg: watcher::Config,
    writer: Option<reflector::store::Writer<K>>,
    synced: &Arc<Synced>,
    events: &Arc<Events>,
    optional: bool,
    h: impl Fn(Ev<'_, K>) + Send + 'static,
) where
    K: Resource + Clone + DeserializeOwned + Debug + Send + Sync + 'static,
    K::DynamicType: Default + Eq + Hash + Clone,
{
    synced.register();
    let (synced, events) = (synced.clone(), events.clone());
    let stream = watcher::watcher(api, cfg)
        .default_backoff()
        .modify(strip_managed_fields);
    tokio::spawn(async move {
        match writer {
            Some(w) => drive(name, reflect_fn(w, stream), synced, events, optional, h).await,
            None => drive(name, stream, synced, events, optional, h).await,
        }
    });
}

/// Starts every informer of design section 8.
pub fn spawn_watchers(
    client: &kube::Client,
    writers: Writers,
    events: &Arc<Events>,
    synced: &Arc<Synced>,
) {
    let all = watcher::Config::default();
    let managed = watcher::Config::default().labels(MANAGED_SELECTOR);
    let c = client.clone();
    let ev = events.clone();
    spawn_watch(
        "gatewayclasses",
        Api::<GatewayClass>::all(c.clone()),
        all.clone(),
        Some(writers.classes),
        synced,
        events,
        {
            let ev = ev.clone();
            move |e| match e {
                Ev::Apply(o) => ev.class(o, false),
                Ev::Delete(o) => ev.class(o, true),
            }
        },
    );
    spawn_watch(
        "gateways",
        Api::<Gateway>::all(c.clone()),
        all.clone(),
        Some(writers.gateways),
        synced,
        events,
        {
            let ev = ev.clone();
            move |e| match e {
                Ev::Apply(o) => ev.gateway(o, false),
                Ev::Delete(o) => ev.gateway(o, true),
            }
        },
    );
    spawn_watch(
        "httproutes",
        Api::<HTTPRoute>::all(c.clone()),
        all.clone(),
        Some(writers.routes),
        synced,
        events,
        {
            let ev = ev.clone();
            move |e| match e {
                Ev::Apply(o) => ev.route(o, false),
                Ev::Delete(o) => ev.route(o, true),
            }
        },
    );
    spawn_watch_optional(
        "grpcroutes",
        Api::<GRPCRoute>::all(c.clone()),
        all.clone(),
        Some(writers.grpc_routes),
        synced,
        events,
        {
            let ev = ev.clone();
            move |e| match e {
                Ev::Apply(o) => ev.grpc_route(o, false),
                Ev::Delete(o) => ev.grpc_route(o, true),
            }
        },
    );
    spawn_watch(
        "referencegrants",
        Api::<ReferenceGrant>::all(c.clone()),
        all.clone(),
        Some(writers.grants),
        synced,
        events,
        {
            let ev = ev.clone();
            move |e| match e {
                Ev::Apply(o) | Ev::Delete(o) => ev.grant(o),
            }
        },
    );
    spawn_watch(
        "services",
        Api::<Service>::all(c.clone()),
        all.clone(),
        Some(writers.services),
        synced,
        events,
        {
            let ev = ev.clone();
            move |e| match e {
                Ev::Apply(o) => {
                    ev.service(o);
                    ev.owned(Kind::Service, &o.metadata, false);
                }
                Ev::Delete(o) => {
                    ev.service(o);
                    ev.owned(Kind::Service, &o.metadata, true);
                }
            }
        },
    );
    spawn_watch(
        "endpointslices",
        Api::<EndpointSlice>::all(c.clone()),
        all.clone(),
        Some(writers.slices),
        synced,
        events,
        {
            let ev = ev.clone();
            move |e| match e {
                Ev::Apply(o) | Ev::Delete(o) => ev.slice(o),
            }
        },
    );
    spawn_watch(
        "namespaces",
        Api::<PartialObjectMeta<Namespace>>::all(c.clone()),
        all.clone(),
        Some(writers.namespaces),
        synced,
        events,
        {
            let ev = ev.clone();
            move |e| match e {
                Ev::Apply(o) | Ev::Delete(o) => ev.namespace(&o.name_any()),
            }
        },
    );
    // Secrets: metadata only. Data is fetched on demand and never stored beyond the in-memory cache.
    spawn_watch(
        "secrets",
        Api::<PartialObjectMeta<Secret>>::all(c.clone()),
        all.clone(),
        Some(writers.secrets),
        synced,
        events,
        {
            let ev = ev.clone();
            move |e| match e {
                Ev::Apply(o) => {
                    ev.secret(o);
                    ev.owned(Kind::Secret, &o.metadata, false);
                }
                Ev::Delete(o) => {
                    ev.secret(o);
                    ev.owned(Kind::Secret, &o.metadata, true);
                }
            }
        },
    );
    spawn_watch(
        "status-configmaps",
        Api::<ConfigMap>::all(c.clone()),
        managed.clone(),
        Some(writers.configmaps),
        synced,
        events,
        {
            let ev = ev.clone();
            move |e| match e {
                Ev::Apply(o) => ev.status_configmap(o, false),
                Ev::Delete(o) => ev.status_configmap(o, true),
            }
        },
    );
    // Pods are watched in full (label filtered) because Programmed needs the Ready condition.
    spawn_watch(
        "pods",
        Api::<Pod>::all(c.clone()),
        managed.clone(),
        Some(writers.pods),
        synced,
        events,
        {
            let ev = ev.clone();
            move |e| match e {
                Ev::Apply(o) | Ev::Delete(o) => {
                    if let Some(owner) = owner_of(&o.metadata) {
                        ev.queue.mark(Key::Gateway(owner));
                    }
                }
            }
        },
    );
    macro_rules! owned_meta {
        ($name:literal, $ty:ty, $kind:expr) => {
            spawn_watch(
                $name,
                Api::<PartialObjectMeta<$ty>>::all(c.clone()),
                managed.clone(),
                None,
                synced,
                events,
                {
                    let ev = ev.clone();
                    move |e| match e {
                        Ev::Apply(o) => ev.owned($kind, &o.metadata, false),
                        Ev::Delete(o) => ev.owned($kind, &o.metadata, true),
                    }
                },
            );
        };
    }
    owned_meta!(
        "deployments",
        k8s_openapi::api::apps::v1::Deployment,
        Kind::Deployment
    );
    owned_meta!(
        "serviceaccounts",
        k8s_openapi::api::core::v1::ServiceAccount,
        Kind::ServiceAccount
    );
    owned_meta!("roles", k8s_openapi::api::rbac::v1::Role, Kind::Role);
    owned_meta!(
        "rolebindings",
        k8s_openapi::api::rbac::v1::RoleBinding,
        Kind::RoleBinding
    );
    owned_meta!(
        "poddisruptionbudgets",
        k8s_openapi::api::policy::v1::PodDisruptionBudget,
        Kind::PodDisruptionBudget
    );
}

/// Watches the one tenancy policy ConfigMap (field selector on its name).
pub fn spawn_policy_watch(
    client: &kube::Client,
    namespace: &str,
    name: &str,
    events: &Arc<Events>,
    synced: &Arc<Synced>,
) {
    let cfg = watcher::Config::default().fields(&format!("metadata.name={name}"));
    let ev = events.clone();
    let (store, writer) = reflector::store();
    let _ = events.policy_store.set(store);
    spawn_watch(
        "tenancy-policy",
        Api::<ConfigMap>::namespaced(client.clone(), namespace),
        cfg,
        Some(writer),
        synced,
        events,
        move |e| match e {
            Ev::Apply(o) => ev.policy(o, false),
            Ev::Delete(o) => ev.policy(o, true),
        },
    );
}

/// A fetched TLS Secret, kept in memory only.
#[derive(Clone)]
pub enum Cached {
    Found { cert: Vec<u8>, key: Vec<u8> },
    WrongType,
    Malformed(String),
}

impl Cached {
    /// Overwrites the key material in place (best effort; the memory is then freed by drop).
    fn scrub(self) {
        if let Cached::Found { mut cert, mut key } = self {
            for b in cert.iter_mut().chain(key.iter_mut()) {
                *b = 0;
            }
            std::hint::black_box((&cert, &key));
        }
    }

    fn lookup(&self) -> SecretLookup {
        match self {
            Cached::Found { cert, key } => SecretLookup::Found(TlsSecret {
                cert_pem: cert.clone(),
                key_pem: key.clone(),
            }),
            Cached::WrongType => SecretLookup::WrongType,
            Cached::Malformed(m) => SecretLookup::Malformed(m.clone()),
        }
    }
}

/// Parses a fetched Secret. Messages never contain data bytes.
pub fn parse_tls_secret(v: &serde_json::Value) -> (Option<String>, Cached) {
    let rv = v["metadata"]["resourceVersion"]
        .as_str()
        .map(str::to_string);
    let typed: Secret = match serde_json::from_value(v.clone()) {
        Ok(s) => s,
        Err(_) => return (rv, Cached::Malformed("unreadable Secret".into())),
    };
    if typed.type_.as_deref() != Some("kubernetes.io/tls") {
        return (rv, Cached::WrongType);
    }
    let data = typed.data.unwrap_or_default();
    let get = |k: &str| data.get(k).map(|b| b.0.clone()).filter(|b| !b.is_empty());
    let cached = match (get("tls.crt"), get("tls.key")) {
        (Some(cert), Some(key)) => Cached::Found { cert, key },
        (None, _) => Cached::Malformed("tls.crt is missing or empty".into()),
        (_, None) => Cached::Malformed("tls.key is missing or empty".into()),
    };
    (rv, cached)
}

/// Longest a parsed TLS Secret (private key bytes) stays in controller memory.
pub const SECRET_CACHE_TTL: Duration = Duration::from_secs(600);
/// An entry younger than this is never evicted as "unreferenced": a concurrent reconcile may
/// have just fetched it for a Gateway whose dependencies are not recorded yet.
pub const SECRET_CACHE_FRESH: Duration = Duration::from_secs(5);

struct Entry {
    rv: String,
    cached: Cached,
    at: Instant,
}

/// (key, resourceVersion) -> parsed Secret, in memory only.
///
/// Key material is held only while some Gateway references the Secret (`retain_referenced`,
/// called by the reconciler whenever dependencies change and by a periodic sweep) and never longer
/// than `ttl` (a stale entry is a miss and is dropped). Evicted key bytes are overwritten before
/// being freed (best effort: copies handed to the translator for one translation are short-lived
/// and out of reach). Bounded in size.
pub struct SecretCache {
    m: Mutex<HashMap<ObjectKey, Entry>>,
    ttl: Duration,
    fresh: Duration,
}

impl Default for SecretCache {
    fn default() -> Self {
        Self::with_limits(SECRET_CACHE_TTL, SECRET_CACHE_FRESH)
    }
}

const SECRET_CACHE_MAX: usize = 1024;

impl SecretCache {
    pub fn with_limits(ttl: Duration, fresh: Duration) -> Self {
        Self {
            m: Mutex::new(HashMap::new()),
            ttl,
            fresh,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ObjectKey, Entry>> {
        self.m.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn get(&self, key: &ObjectKey, rv: &str) -> Option<Cached> {
        let mut g = self.lock();
        let expired = g.get(key).is_some_and(|e| e.at.elapsed() >= self.ttl);
        if expired && let Some(e) = g.remove(key) {
            e.cached.scrub();
            return None;
        }
        g.get(key).filter(|e| e.rv == rv).map(|e| e.cached.clone())
    }

    pub fn put(&self, key: ObjectKey, rv: String, c: Cached, stores: &Stores) {
        let mut g = self.lock();
        if g.len() >= SECRET_CACHE_MAX {
            let gone: Vec<ObjectKey> = g
                .keys()
                .filter(|k| stores.secret_meta(k).is_none())
                .cloned()
                .collect();
            for k in gone {
                if let Some(e) = g.remove(&k) {
                    e.cached.scrub();
                }
            }
            if g.len() >= SECRET_CACHE_MAX {
                for (_, e) in g.drain() {
                    e.cached.scrub();
                }
            }
        }
        if let Some(old) = g.insert(
            key,
            Entry {
                rv,
                cached: c,
                at: Instant::now(),
            },
        ) {
            old.cached.scrub();
        }
    }

    /// Drops every entry no Gateway references (except entries fetched moments ago) and every
    /// entry past its lifetime. Returns how many were evicted.
    pub fn retain_referenced(&self, referenced: &BTreeSet<ObjectKey>) -> usize {
        let mut g = self.lock();
        let doomed: Vec<ObjectKey> = g
            .iter()
            .filter(|(k, e)| {
                let age = e.at.elapsed();
                age >= self.ttl || (!referenced.contains(*k) && age >= self.fresh)
            })
            .map(|(k, _)| k.clone())
            .collect();
        for k in &doomed {
            if let Some(e) = g.remove(k) {
                e.cached.scrub();
            }
        }
        doomed.len()
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `ClusterView` over the informer stores, valid for one translation. Secret data comes from the
/// cache; keys that are not cached (or are stale) are recorded in `misses` and reported as
/// `NotFound` so that the caller can fetch them and translate again.
pub struct StoreView {
    stores: Arc<Stores>,
    cache: Arc<SecretCache>,
    misses: Mutex<BTreeSet<ObjectKey>>,
}

impl StoreView {
    pub fn new(stores: Arc<Stores>, cache: Arc<SecretCache>) -> Self {
        Self {
            stores,
            cache,
            misses: Mutex::new(BTreeSet::new()),
        }
    }

    pub fn take_misses(&self) -> BTreeSet<ObjectKey> {
        std::mem::take(&mut *self.misses.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

impl ClusterView for StoreView {
    fn gateway_class(&self, name: &str) -> Option<Arc<GatewayClass>> {
        self.stores.class(name)
    }

    fn gateway(&self, key: &ObjectKey) -> Option<Arc<Gateway>> {
        self.stores.gateway(key)
    }

    fn routes_for_gateway(&self, gw: &ObjectKey) -> Vec<Arc<HTTPRoute>> {
        let mut v: Vec<Arc<HTTPRoute>> = self
            .stores
            .routes
            .state()
            .into_iter()
            .filter(|r| route_parent_gateways(r).contains(gw))
            .collect();
        v.extend(
            self.stores
                .lowered_grpc_routes()
                .into_iter()
                .filter(|r| route_parent_gateways(r).contains(gw)),
        );
        v.sort_by_key(|r| key_of(r.as_ref()));
        v
    }

    fn reference_grants(&self, namespace: &str) -> Vec<Arc<ReferenceGrant>> {
        let mut v = self
            .stores
            .grants
            .state_filter(|g| g.metadata.namespace.as_deref() == Some(namespace));
        v.sort_by_key(|g| key_of(g.as_ref()));
        v
    }

    fn service(&self, key: &ObjectKey) -> Option<Arc<Service>> {
        self.stores.service(key)
    }

    fn endpoint_slices(&self, service: &ObjectKey) -> Vec<Arc<EndpointSlice>> {
        let mut v = self.stores.slices.state_filter(|s| {
            s.metadata.namespace.as_deref() == Some(service.namespace.as_str())
                && s.labels()
                    .get(SERVICE_NAME_LABEL)
                    .is_some_and(|n| *n == service.name)
        });
        v.sort_by_key(|s| key_of(s.as_ref()));
        v
    }

    fn namespace_labels(&self, namespace: &str) -> Option<BTreeMap<String, String>> {
        self.stores
            .namespaces
            .get(&ObjectRef::<PartialObjectMeta<Namespace>>::new(namespace))
            .map(|n| n.metadata.labels.clone().unwrap_or_default())
    }

    fn tls_secret(&self, key: &ObjectKey) -> SecretLookup {
        let Some(meta) = self.stores.secret_meta(key) else {
            return SecretLookup::NotFound;
        };
        let rv = meta.metadata.resource_version.clone().unwrap_or_default();
        match self.cache.get(key, &rv) {
            Some(c) => c.lookup(),
            None => {
                self.misses
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .insert(key.clone());
                SecretLookup::NotFound
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;
    use kube::runtime::watcher::Event;

    pub fn obj<K: DeserializeOwned>(v: serde_json::Value) -> K {
        serde_json::from_value(v).expect("test object")
    }

    pub fn put<K>(w: &mut reflector::store::Writer<K>, o: K)
    where
        K: Resource + Clone,
        K::DynamicType: Eq + Hash + Clone + Default,
    {
        w.apply_watcher_event(&Event::Apply(o));
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn f033_informer_objects_drop_managed_fields_but_keep_identity() {
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::ManagedFieldsEntry;
        let mut svc = Service::default();
        svc.metadata.name = Some("s".into());
        svc.metadata.namespace = Some("n".into());
        svc.metadata.resource_version = Some("9".into());
        svc.metadata.labels = Some(BTreeMap::from([("a".to_string(), "b".to_string())]));
        svc.metadata.managed_fields = Some(vec![ManagedFieldsEntry::default()]);
        strip_managed_fields(&mut svc);
        assert!(svc.metadata.managed_fields.is_none());
        assert_eq!(svc.metadata.resource_version.as_deref(), Some("9"));
        assert_eq!(svc.metadata.name.as_deref(), Some("s"));
        assert!(svc.metadata.labels.is_some());
    }
    use crate::queue::QueueConfig;
    use serde_json::json;

    fn gw(ns: &str, name: &str, class: &str, gen_: i64) -> Gateway {
        obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
            "metadata": {"namespace": ns, "name": name, "generation": gen_, "uid": "u"},
            "spec": {"gatewayClassName": class, "listeners": []}
        }))
    }

    fn route(ns: &str, name: &str, parents: serde_json::Value, gen_: i64) -> HTTPRoute {
        obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
            "metadata": {"namespace": ns, "name": name, "generation": gen_},
            "spec": {"parentRefs": parents}
        }))
    }

    type Setup = (
        Arc<Stores>,
        Writers,
        Arc<Events>,
        Arc<WorkQueue<Key>>,
        Arc<Index>,
    );

    fn setup() -> Setup {
        let (stores, writers) = Stores::new();
        let stores = Arc::new(stores);
        let q = Arc::new(WorkQueue::new(QueueConfig::default()));
        let index = Arc::new(Index::default());
        let ev = Arc::new(Events::new(
            stores.clone(),
            index.clone(),
            Arc::new(Live::default()),
            q.clone(),
        ));
        (stores, writers, ev, q, index)
    }

    fn gw_key(ns: &str, name: &str) -> Key {
        Key::Gateway(object_key(Some(ns), name))
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_route_events_dirty_current_and_previous_parents() {
        let (_s, _w, ev, q, _i) = setup();
        let r1 = route(
            "a",
            "r",
            json!([{"name": "g1"}, {"name": "g2", "namespace": "b"}]),
            1,
        );
        ev.route(&r1, false);
        let mut got = vec![q.next().await, q.next().await];
        got.sort();
        assert_eq!(got, vec![gw_key("a", "g1"), gw_key("b", "g2")]);
        q.done(&got[0], true);
        q.done(&got[1], true);
        // parentRef g1 removed: g1 must still be dirtied (its route status must lose the entry)
        let r2 = route("a", "r", json!([{"name": "g2", "namespace": "b"}]), 2);
        ev.route(&r2, false);
        assert_eq!(q.len(), 2);
        // status-only echo (same generation) is ignored
        q.next().await;
        q.next().await;
        ev.route(&r2, false);
        assert_eq!(q.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn f043_deleting_a_route_from_the_initial_list_dirties_its_gateway() {
        // a restarted controller learns its routes from the initial list (no Apply event per route)
        let (_s, mut w, ev, q, _i) = setup();
        let r = route("a", "r", json!([{"name": "g1"}]), 1);
        put(&mut w.routes, r.clone());
        let g: GRPCRoute = obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GRPCRoute",
            "metadata": {"namespace": "a", "name": "gr", "generation": 1},
            "spec": {"parentRefs": [{"name": "g2"}],
                     "rules": [{"matches": [{"method": {"service": "p.S", "method": "M"}}]}]}
        }));
        put(&mut w.grpc_routes, g.clone());
        ev.all(); // InitDone
        while !q.is_empty() {
            let k = q.next().await;
            q.done(&k, true);
        }
        let wait = std::time::Duration::from_secs(5);
        ev.route(&r, true);
        let k = tokio::time::timeout(wait, q.next())
            .await
            .expect("deleting a listed HTTPRoute must dirty its Gateway");
        assert_eq!(k, gw_key("a", "g1"));
        q.done(&k, true);
        ev.grpc_route(&g, true);
        let k = tokio::time::timeout(wait, q.next())
            .await
            .expect("deleting a listed GRPCRoute must dirty its Gateway");
        assert_eq!(k, gw_key("a", "g2"));
    }

    #[tokio::test(start_paused = true)]
    async fn fr15_grpcroute_events_dirty_parents_and_lowered_routes_join_the_view() {
        let (stores, mut w, ev, q, _i) = setup();
        let g: GRPCRoute = obj(json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GRPCRoute",
            "metadata": {"namespace": "a", "name": "r", "generation": 1},
            "spec": {"parentRefs": [{"name": "g1"}],
                     "rules": [{"matches": [{"method": {"service": "p.S", "method": "M"}}]}]}
        }));
        ev.grpc_route(&g, false);
        let first = q.next().await;
        assert_eq!(first, gw_key("a", "g1"));
        q.done(&first, true);
        // an HTTPRoute of the same name does not share generation bookkeeping or the route index
        ev.route(&route("a", "r", json!([{"name": "g2"}]), 1), false);
        let second = q.next().await;
        assert_eq!(second, gw_key("a", "g2"));
        q.done(&second, true);
        put(&mut w.grpc_routes, g.clone());
        let view = StoreView::new(stores.clone(), Arc::new(SecretCache::default()));
        let seen = view.routes_for_gateway(&object_key(Some("a"), "g1"));
        assert_eq!(seen.len(), 1);
        assert!(grpc::is_grpc(&seen[0]));
        assert_eq!(seen[0].metadata.name.as_deref(), Some("grpcroute_r"));
        assert!(
            view.routes_for_gateway(&object_key(Some("a"), "g2"))
                .is_empty()
        );
        ev.grpc_route(&g, true);
        assert_eq!(q.next().await, gw_key("a", "g1"));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_foreign_parent_kinds_are_ignored() {
        let r = route(
            "a",
            "r",
            json!([{"name": "svc", "kind": "Service", "group": ""}, {"name": "g", "group": "gateway.networking.k8s.io", "kind": "Gateway"}]),
            1,
        );
        let p = route_parent_gateways(&r);
        assert_eq!(p.len(), 1);
        assert!(p.contains(&object_key(Some("a"), "g")));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_service_slice_secret_grant_events_use_the_dependency_index() {
        let (_s, _w, ev, q, index) = setup();
        let g = object_key(Some("a"), "g");
        let mut deps = Dependencies::default();
        deps.services.insert(object_key(Some("a"), "svc"));
        deps.secrets.insert(object_key(Some("a"), "tls"));
        deps.grant_namespaces.insert("b".into());
        deps.uses_namespace_selector = true;
        index.set_deps(&g, deps);

        let svc: Service = obj(json!({"metadata": {"namespace": "a", "name": "svc"}}));
        ev.service(&svc);
        assert_eq!(q.len(), 1);
        q.next().await;
        q.done(&Key::Gateway(g.clone()), true);

        let other: Service = obj(json!({"metadata": {"namespace": "a", "name": "unrelated"}}));
        ev.service(&other);
        assert_eq!(q.len(), 0);

        let slice: EndpointSlice = obj(json!({
            "metadata": {"namespace": "a", "name": "svc-xyz", "labels": {"kubernetes.io/service-name": "svc"}},
            "addressType": "IPv4", "endpoints": []}));
        ev.slice(&slice);
        assert_eq!(q.len(), 1);
        q.next().await;
        q.done(&Key::Gateway(g.clone()), true);

        let sec: PartialObjectMeta<Secret> =
            obj(json!({"metadata": {"namespace": "a", "name": "tls"}}));
        ev.secret(&sec);
        assert_eq!(q.len(), 1);
        q.next().await;
        q.done(&Key::Gateway(g.clone()), true);

        let grant: ReferenceGrant = obj(
            json!({"metadata": {"namespace": "b", "name": "rg"}, "spec": {"from": [], "to": []}}),
        );
        ev.grant(&grant);
        assert_eq!(q.len(), 1);
        q.next().await;
        q.done(&Key::Gateway(g.clone()), true);

        ev.namespace("a");
        assert_eq!(q.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fr17_relabelled_namespace_dirties_only_gateways_that_consulted_it() {
        let (_s, _w, ev, q, index) = setup();
        let (g1, g2) = (object_key(Some("a"), "g1"), object_key(Some("b"), "g2"));
        let mut d1 = Dependencies::default();
        d1.tenant_namespaces.insert("ns-acme".into());
        index.set_deps(&g1, d1);
        index.set_deps(&g2, Dependencies::default());
        // an unrelated namespace dirties nothing
        ev.namespace("elsewhere");
        assert_eq!(q.len(), 0);
        // relabelling ns-acme dirties exactly the Gateway whose translation read it
        ev.namespace("ns-acme");
        assert_eq!(q.len(), 1);
        assert_eq!(q.next().await, Key::Gateway(g1.clone()));
        q.done(&Key::Gateway(g1), true);
        // selector users are still dirtied (v0.3)
        let d2 = Dependencies {
            uses_namespace_selector: true,
            ..Default::default()
        };
        index.set_deps(&g2, d2);
        ev.namespace("elsewhere");
        assert_eq!(q.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fr17_policy_change_dirties_every_gateway_and_invalid_one_does_not() {
        let (stores, mut w, _ev, q, index) = setup();
        put(&mut w.gateways, gw("a", "g1", "ferrum", 1));
        put(&mut w.gateways, gw("b", "g2", "ferrum", 1));
        let metrics = Arc::new(crate::health::Metrics::default());
        let initial =
            crate::policy::parse_policy("tenants: [{id: acme, hosts: [acme.example.com]}]\n")
                .expect("policy");
        let ev = Events::new(stores.clone(), index, Arc::new(Live::default()), q.clone())
            .with_policy(Arc::new(PolicyHandle::new(initial, metrics.clone())));
        let cm = |text: &str| -> ConfigMap {
            serde_json::from_value(json!({
                "metadata": {"name": "p", "namespace": "ferrum-system"},
                "data": {"tenancy.yaml": text}
            }))
            .expect("cm")
        };
        // unchanged and invalid documents change nothing
        ev.policy(
            &cm("tenants: [{id: acme, hosts: [acme.example.com]}]\n"),
            false,
        );
        ev.policy(&cm("tenants: ["), false);
        ev.policy(
            &cm("tenants: [{id: acme, hosts: [acme.example.com]}]\n"),
            true,
        );
        assert_eq!(q.len(), 0);
        // a valid change dirties all Gateways
        ev.policy(
            &cm("tenants: [{id: acme, hosts: ['*.acme.example.com']}]\n"),
            false,
        );
        assert_eq!(q.len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_gateway_generation_filter_and_class_fanout() {
        let (stores, mut w, ev, q, _i) = setup();
        put(&mut w.gateways, gw("a", "g1", "ferrum", 1));
        put(&mut w.gateways, gw("a", "g2", "other", 1));
        let class: GatewayClass = obj(json!({
            "metadata": {"name": "ferrum", "generation": 1},
            "spec": {"controllerName": "ferrum.io/gateway-controller"}}));
        assert_eq!(stores.gateways_of_class("ferrum").len(), 1);
        ev.class(&class, false);
        let mut keys = vec![q.next().await, q.next().await];
        keys.sort();
        assert_eq!(keys, vec![Key::Class("ferrum".into()), gw_key("a", "g1")]);
        for k in &keys {
            q.done(k, true);
        }
        // gateway: first sighting dirties, status-only echo does not, a new generation does
        ev.gateway(&gw("a", "g1", "ferrum", 1), false);
        assert_eq!(q.len(), 1);
        q.next().await;
        q.done(&gw_key("a", "g1"), true);
        ev.gateway(&gw("a", "g1", "ferrum", 1), false);
        assert_eq!(q.len(), 0);
        ev.gateway(&gw("a", "g1", "ferrum", 2), false);
        assert_eq!(q.len(), 1);
        // delete always dirties (cleanup) and resets the filter
        q.next().await;
        q.done(&gw_key("a", "g1"), true);
        ev.gateway(&gw("a", "g1", "ferrum", 2), true);
        assert_eq!(q.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_owned_object_events_dirty_the_owner_and_track_resource_version() {
        let (_s, _w, ev, q, _i) = setup();
        let meta: ObjectMeta = obj(json!({
            "namespace": "a", "name": "fg-x-config", "resourceVersion": "9",
            "labels": {"app.kubernetes.io/managed-by": "ferrum-controller"},
            "annotations": {"ferrum.io/gateway": "a/g"}}));
        ev.owned(Kind::Secret, &meta, false);
        assert_eq!(
            ev.live
                .get(Kind::Secret, &object_key(Some("a"), "fg-x-config"))
                .as_deref(),
            Some("9")
        );
        assert_eq!(q.len(), 1);
        ev.owned(Kind::Secret, &meta, true);
        assert!(
            ev.live
                .get(Kind::Secret, &object_key(Some("a"), "fg-x-config"))
                .is_none()
        );
        // unlabelled objects (user Secrets) are not ours
        let foreign: ObjectMeta =
            obj(json!({"namespace": "a", "name": "tls", "resourceVersion": "1"}));
        q.next().await;
        q.done(&gw_key("a", "g"), true);
        ev.owned(Kind::Secret, &foreign, false);
        assert_eq!(q.len(), 0);
    }

    #[tokio::test]
    async fn fr16_view_reads_stores_and_secret_cache_protocol() {
        let (stores, mut w, _ev, _q, _i) = setup();
        put(&mut w.gateways, gw("a", "g", "ferrum", 1));
        put(&mut w.routes, route("a", "r1", json!([{"name": "g"}]), 1));
        put(
            &mut w.routes,
            route("a", "r2", json!([{"name": "other"}]), 1),
        );
        put(
            &mut w.grants,
            obj(
                json!({"metadata": {"namespace": "b", "name": "rg"}, "spec": {"from": [], "to": []}}),
            ),
        );
        put(
            &mut w.slices,
            obj(json!({
            "metadata": {"namespace": "a", "name": "s1", "labels": {"kubernetes.io/service-name": "svc"}},
            "addressType": "IPv4", "endpoints": []})),
        );
        put(
            &mut w.slices,
            obj(json!({
            "metadata": {"namespace": "a", "name": "s2", "labels": {"kubernetes.io/service-name": "zzz"}},
            "addressType": "IPv4", "endpoints": []})),
        );
        put(
            &mut w.namespaces,
            obj(json!({"metadata": {"name": "a", "labels": {"team": "x"}}})),
        );
        put(
            &mut w.secrets,
            obj(json!({"metadata": {"namespace": "a", "name": "tls", "resourceVersion": "5"}})),
        );
        let cache = Arc::new(SecretCache::default());
        let view = StoreView::new(stores.clone(), cache.clone());
        let g = object_key(Some("a"), "g");
        assert!(view.gateway(&g).is_some());
        assert_eq!(view.routes_for_gateway(&g).len(), 1);
        assert_eq!(view.reference_grants("b").len(), 1);
        assert!(view.reference_grants("a").is_empty());
        assert_eq!(view.endpoint_slices(&object_key(Some("a"), "svc")).len(), 1);
        assert_eq!(
            view.namespace_labels("a")
                .and_then(|l| l.get("team").cloned())
                .as_deref(),
            Some("x")
        );
        assert!(view.namespace_labels("nope").is_none());

        // unknown secret
        let missing = object_key(Some("a"), "absent");
        assert!(matches!(view.tls_secret(&missing), SecretLookup::NotFound));
        assert!(view.take_misses().is_empty());
        // known but not cached: NotFound + miss recorded
        let tls = object_key(Some("a"), "tls");
        assert!(matches!(view.tls_secret(&tls), SecretLookup::NotFound));
        assert_eq!(
            view.take_misses().into_iter().collect::<Vec<_>>(),
            vec![tls.clone()]
        );
        // cached at the right resourceVersion
        cache.put(
            tls.clone(),
            "5".into(),
            Cached::Found {
                cert: b"c".to_vec(),
                key: b"k".to_vec(),
            },
            &stores,
        );
        assert!(matches!(view.tls_secret(&tls), SecretLookup::Found(_)));
        // stale cache entry (the Secret changed to rv 6) is a miss again
        put(
            &mut w.secrets,
            obj(json!({"metadata": {"namespace": "a", "name": "tls", "resourceVersion": "6"}})),
        );
        assert!(matches!(view.tls_secret(&tls), SecretLookup::NotFound));
        assert_eq!(view.take_misses().len(), 1);
    }

    #[test]
    fn fr16_parse_tls_secret_classifies_without_leaking_bytes() {
        let ok = json!({"metadata": {"resourceVersion": "3"}, "type": "kubernetes.io/tls",
            "data": {"tls.crt": "Y2VydA==", "tls.key": "a2V5"}});
        let (rv, c) = parse_tls_secret(&ok);
        assert_eq!(rv.as_deref(), Some("3"));
        assert!(
            matches!(c, Cached::Found { ref cert, ref key } if cert == b"cert" && key == b"key")
        );
        let opaque = json!({"metadata": {}, "type": "Opaque", "data": {"tls.crt": "Y2VydA=="}});
        assert!(matches!(parse_tls_secret(&opaque).1, Cached::WrongType));
        let nokey =
            json!({"metadata": {}, "type": "kubernetes.io/tls", "data": {"tls.crt": "Y2VydA=="}});
        assert!(
            matches!(parse_tls_secret(&nokey).1, Cached::Malformed(ref m) if m.contains("tls.key"))
        );
        let empty = json!({"metadata": {}, "type": "kubernetes.io/tls", "data": {"tls.crt": "", "tls.key": "a2V5"}});
        assert!(matches!(parse_tls_secret(&empty).1, Cached::Malformed(_)));
    }

    #[test]
    fn fr16_pods_of_filters_by_gateway_and_reports_readiness() {
        let (stores, mut w, _e, _q, _i) = setup();
        let hash = gateway_hash("a", "g");
        let pod = |name: &str, h: &str, ready: &str, deleting: bool| -> Pod {
            let mut v = json!({
                "metadata": {"namespace": "a", "name": name, "uid": format!("uid-{name}"),
                    "labels": {"ferrum.io/gateway-hash": h}},
                "status": {"conditions": [{"type": "Ready", "status": ready}]}});
            if deleting {
                v["metadata"]["deletionTimestamp"] = json!("2026-12-04T10:00:00Z");
            }
            obj(v)
        };
        put(&mut w.pods, pod("p-ready", &hash, "True", false));
        put(&mut w.pods, pod("p-notready", &hash, "False", false));
        put(&mut w.pods, pod("p-deleting", &hash, "True", true));
        put(&mut w.pods, pod("p-other", "deadbeef", "True", false));
        let pods = stores.pods_of(&object_key(Some("a"), "g"));
        let names: Vec<(&str, bool)> = pods.iter().map(|p| (p.name.as_str(), p.ready)).collect();
        assert_eq!(names, vec![("p-notready", false), ("p-ready", true)]);
        assert_eq!(pods[1].uid, "uid-p-ready");
    }

    #[test]
    fn fr16_synced_requires_every_registered_watch() {
        let s = Synced::default();
        assert!(!s.all_done());
        s.register();
        s.register();
        s.mark_done();
        assert!(!s.all_done());
        s.mark_done();
        assert!(s.all_done());
    }

    fn status_cm(data: serde_json::Value, rv: &str) -> ConfigMap {
        obj(json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"namespace": "a", "name": "fg-x-status", "resourceVersion": rv,
                "labels": {"app.kubernetes.io/managed-by": "ferrum-controller"},
                "annotations": {"ferrum.io/gateway": "a/g"}},
            "data": data
        }))
    }

    fn ack(rev: u64, at: &str) -> String {
        json!({"format": 1, "podUid": "u1", "desiredRevision": rev, "appliedRevision": rev,
            "result": "applied", "digest": "d", "listenerHash": "h", "reason": null,
            "message": "", "observedAt": at, "ferrumVersion": "0.3.0"})
        .to_string()
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_ack_heartbeat_does_not_dirty_the_gateway_but_content_changes_do() {
        let (_s, _w, ev, q, _i) = setup();
        let cm_key = object_key(Some("a"), "fg-x-status");
        // first sighting dirties
        ev.status_configmap(
            &status_cm(json!({"p1": ack(1, "2026-12-04T10:00:00Z")}), "1"),
            false,
        );
        assert_eq!(q.len(), 1);
        q.next().await;
        q.done(&gw_key("a", "g"), true);

        // 30 s heartbeats: only observedAt moves, the resourceVersion advances
        for (i, at) in ["2026-12-04T10:00:30Z", "2026-12-04T10:01:00Z"]
            .iter()
            .enumerate()
        {
            ev.status_configmap(
                &status_cm(json!({"p1": ack(1, at)}), &format!("{}", i + 2)),
                false,
            );
            assert_eq!(q.len(), 0, "a heartbeat must not run a Gateway reconcile");
        }
        // drift detection still sees the newest resourceVersion
        assert_eq!(ev.live.get(Kind::ConfigMap, &cm_key).as_deref(), Some("3"));

        // a real change (new revision applied) dirties
        ev.status_configmap(
            &status_cm(json!({"p1": ack(2, "2026-12-04T10:01:30Z")}), "4"),
            false,
        );
        assert_eq!(q.len(), 1);
        q.next().await;
        q.done(&gw_key("a", "g"), true);
        // a second pod appears
        ev.status_configmap(
            &status_cm(json!({"p1": ack(2, "x"), "p2": ack(2, "y")}), "5"),
            false,
        );
        assert_eq!(q.len(), 1);
        q.next().await;
        q.done(&gw_key("a", "g"), true);
        // a spoofed/garbage entry is content too
        ev.status_configmap(
            &status_cm(
                json!({"p1": ack(2, "x"), "p2": ack(2, "y"), "bad": "{nope"}),
                "6",
            ),
            false,
        );
        assert_eq!(q.len(), 1);
        q.next().await;
        q.done(&gw_key("a", "g"), true);
        // someone strips our labels/annotations: drift, dirties
        let mut stripped = status_cm(
            json!({"p1": ack(2, "x"), "p2": ack(2, "y"), "bad": "{nope"}),
            "7",
        );
        stripped.metadata.labels = None;
        ev.status_configmap(&stripped, false);
        // (unmanaged now: ignored entirely, like every unlabelled object)
        assert_eq!(q.len(), 0);
        // deletion always dirties
        ev.status_configmap(&status_cm(json!({}), "8"), true);
        assert_eq!(q.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_secret_cache_entries_expire_and_unreferenced_ones_are_evicted() {
        let (stores, _w, _e, _q, _i) = setup();
        let cache = SecretCache::with_limits(Duration::from_secs(600), Duration::from_secs(5));
        let k1 = object_key(Some("a"), "tls1");
        let k2 = object_key(Some("a"), "tls2");
        let found = || Cached::Found {
            cert: b"c".to_vec(),
            key: b"k".to_vec(),
        };
        cache.put(k1.clone(), "1".into(), found(), &stores);
        cache.put(k2.clone(), "1".into(), found(), &stores);
        let refs: BTreeSet<ObjectKey> = [k1.clone()].into();
        // fresh entries survive a sweep even when unreferenced (a reconcile may be mid-flight)
        assert_eq!(cache.retain_referenced(&refs), 0);
        tokio::time::sleep(Duration::from_secs(6)).await;
        // now k2 is unreferenced and old enough: gone, k1 stays
        assert_eq!(cache.retain_referenced(&refs), 1);
        assert!(cache.get(&k2, "1").is_none());
        assert!(cache.get(&k1, "1").is_some());
        // a referenced entry still has a bounded lifetime
        tokio::time::sleep(Duration::from_secs(600)).await;
        assert!(cache.get(&k1, "1").is_none(), "expired entries are misses");
        assert_eq!(cache.len(), 0, "and are dropped on access");
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_index_reports_every_referenced_secret() {
        let (_s, _w, _e, _q, index) = setup();
        let mut d1 = Dependencies::default();
        d1.secrets.insert(object_key(Some("a"), "s1"));
        let mut d2 = Dependencies::default();
        d2.secrets.insert(object_key(Some("b"), "s2"));
        index.set_deps(&object_key(Some("a"), "g1"), d1);
        index.set_deps(&object_key(Some("b"), "g2"), d2);
        assert_eq!(index.referenced_secrets().len(), 2);
        index.forget_gateway(&object_key(Some("a"), "g1"));
        assert_eq!(
            index.referenced_secrets().into_iter().collect::<Vec<_>>(),
            vec![object_key(Some("b"), "s2")]
        );
    }
}
