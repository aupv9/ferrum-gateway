//! Reconcile of one Gateway (design section 3, steps 1-5) and of GatewayClass status.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ferrum_gwapi::{
    ClassOutcome, ClusterView, Condition, GatewayClass, GatewayLimits, GatewayOutcome, ObjectKey,
    Options, RateLimitBindings, RateLimitInput, RateLimitPolicy, Readiness, TargetState,
};
use ferrum_k8s_contract::{
    ContractError, FORMAT, ResourceNames, SecretMeta, decode_secret, digest, encode_secret,
};
use k8s_openapi::api::core::v1::Secret;
use serde_json::{Value, json};

use crate::acks::{self, PodAck, ProgrammedInput};
use crate::api::{ApiError, Kind, KubeApi};
use crate::fence::Fence;
use crate::health::Metrics;
use crate::policy::PolicyHandle;
use crate::provision::{self, Objects, Spec, body_hash};
use crate::status::{self, StatusError, StatusWriter};
use crate::stores::{
    Index, Key, Live, SecretCache, StoreView, Stores, object_key, parse_tls_secret,
};
use crate::util::sanitize_message;
use crate::validate;

/// Seam over the translator so that tests can drive the reconciler without it.
pub type GatewayTranslator =
    Arc<dyn Fn(&dyn ClusterView, &ObjectKey, &Options) -> GatewayOutcome + Send + Sync>;
pub type ClassTranslator = Arc<dyn Fn(&GatewayClass, &Options) -> ClassOutcome + Send + Sync>;
/// FR-19 seam: [`ferrum_gwapi::translate_gateway_with_rate_limits`] (used only with a policy).
pub type RateLimitTranslator = Arc<
    dyn Fn(
            &dyn ClusterView,
            &ObjectKey,
            &Options,
            &RateLimitInput<'_>,
        ) -> (GatewayOutcome, RateLimitBindings)
        + Send
        + Sync,
>;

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
    /// Pull Secrets of the data-plane pods (`--data-plane-image-pull-secrets`).
    pub image_pull_secrets: Vec<String>,
    pub replicas: i32,
    pub service_type: String,
    /// Operator-configured data-plane resources (`--data-plane-resources`, already validated by
    /// `provision::parse_data_plane_resources`); `None` = the built-in default.
    pub data_plane_resources: Option<Value>,
}

#[derive(Default)]
struct GwState {
    revision: u64,
    digest: String,
    /// Digest of the unfiltered compiled config last seen, and the routes that were excluded
    /// from it, so an unchanged config is not validated again.
    raw_digest: String,
    excluded: BTreeMap<ObjectKey, Excl>,
    /// resourceVersion of the config Secret as last written or verified by us.
    secret_rv: Option<String>,
    /// kind -> (hash of the desired body, resourceVersion returned by the apply)
    applied: HashMap<Kind, (u64, String)>,
    /// Routes whose status holds entries of ours for this Gateway. `None` until first reconcile.
    known_routes: Option<BTreeSet<ObjectKey>>,
    /// Fingerprints (namespace/name + uid, so a deleted and recreated route is a new object) of
    /// the route objects in the last published config: the in-memory half of the sticky
    /// admission set (the other half is the routes' own status, which survives a restart).
    admitted: HashSet<u64>,
    /// FR-19: the last publication left distributed rate limit targets `pending` (data plane not
    /// rolled out). The unchanged-config fast path is skipped so that the rollout publishes them.
    ratelimit_pending: bool,
}

/// FR-19: the immutable distributed rate limit view of one Gateway reconcile (design
/// `docs/distributed-rate-limiting-design.md` sections 7.3 to 7.6). The policy is the one loaded at
/// boot (never re-read: a change rolls the controller); the Secret presence is sampled once from
/// the metadata-only Secret watch, so translation, provisioning and publication agree.
struct RateLimitView {
    policy: Arc<RateLimitPolicy>,
    /// The Gateway's backend Secret per the policy (`None`: no `backends` entry for the Gateway).
    secret: Option<ObjectKey>,
    /// The Secret exists (metadata watch). Its contents are never read by the controller.
    secret_present: bool,
    /// Filled in by the translation of this reconcile.
    bindings: RateLimitBindings,
}

impl RateLimitView {
    /// Name of the backend Secret to mount: a backend entry whose Secret exists. A backend entry
    /// without targets (staging) is mounted too, so the data plane has rolled out with the
    /// credentials before a policy needs them; a missing entry or Secret mounts nothing.
    fn mounted_secret(&self) -> Option<&str> {
        self.secret
            .as_ref()
            .filter(|_| self.secret_present)
            .map(|s| s.name.as_str())
    }
}

enum SecretSync {
    Ready {
        revision: u64,
        /// HTTPRoutes left out of the published config because they made it invalid (review
        /// finding 3: one tenant's conflicting route must not freeze the Gateway for the others).
        excluded: BTreeMap<ObjectKey, Excl>,
    },
    /// The compiled config cannot be stored; message for the `Programmed` condition and the
    /// routes the problem is attributable to.
    Invalid {
        message: String,
        routes: BTreeSet<ObjectKey>,
        /// Route objects of the Gateway that are not in the last published Secret (so not served):
        /// their status must not read `Accepted=True` while the config is not published
        /// (review finding 15.7 #5). Filled in by `sync_secret`.
        unpublished: BTreeSet<ObjectKey>,
    },
}

/// What `select_routes` decided to publish.
struct Selected {
    config: ferrum_model::Config,
    excluded: BTreeMap<ObjectKey, Excl>,
    admitted: HashSet<u64>,
}

/// The admitted route set of a Gateway, computed on first use (only an overflow needs it).
struct Established<'a> {
    gw: &'a ObjectKey,
    config: Option<&'a ferrum_model::Config>,
    /// The Gateway's config Secret as read for this pass (decoded only if an overflow needs it).
    published: Option<&'a Value>,
    cell: OnceCell<BTreeSet<ObjectKey>>,
}

impl<'a> Established<'a> {
    fn lazy(
        gw: &'a ObjectKey,
        config: &'a ferrum_model::Config,
        published: Option<&'a Value>,
    ) -> Self {
        Self {
            gw,
            config: Some(config),
            published,
            cell: OnceCell::new(),
        }
    }

    #[cfg(test)]
    fn fixed(gw: &'a ObjectKey, set: BTreeSet<ObjectKey>) -> Self {
        let cell = OnceCell::new();
        let _ = cell.set(set);
        Self {
            gw,
            config: None,
            published: None,
            cell,
        }
    }

    fn get(&self, rec: &Reconciler) -> &BTreeSet<ObjectKey> {
        self.cell.get_or_init(|| match self.config {
            Some(c) => rec.established(self.gw, c, self.published),
            None => BTreeSet::new(),
        })
    }
}

fn fingerprint(key: &ObjectKey, uid: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    uid.hash(&mut h);
    h.finish()
}

/// Result of provisioning one Gateway.
struct Provisioned {
    programmed: Condition,
    address: Option<String>,
    /// Routes left out of the published config (invalid rules, or over the route/size limit).
    invalid_routes: BTreeMap<ObjectKey, Excl>,
}

/// Reason of `Programmed=False` when the compiled config cannot take effect (refused before
/// publication, or rejected by the pods, see `acks`): the last good revision keeps serving.
const REASON_CONFIG_INVALID: &str = "Invalid";

/// Reason of `Accepted=False` on a route that is not published because the Gateway is full
/// (F-032). Not one of the Gateway API reasons; the field is an open CamelCase string.
pub const REASON_ROUTE_LIMIT: &str = "RouteLimitExceeded";

/// A route object left out of the published configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Excl {
    reason: &'static str,
    message: String,
    /// Rewrite only parents that currently read `Accepted=True` (a parent that is rejected for
    /// its own reason keeps that reason).
    only_accepted: bool,
}

impl Excl {
    fn invalid(why: &str) -> Self {
        Self {
            reason: "UnsupportedValue",
            message: format!("the route makes the Gateway configuration invalid: {why}"),
            only_accepted: false,
        }
    }
    /// A route that is not in the last published Secret while the current config cannot be
    /// published and no route is to blame (review finding 15.7 #5).
    fn unpublished(why: &str) -> Self {
        Self {
            reason: "Pending",
            message: format!(
                "the route is not part of the last published revision and the current Gateway configuration is invalid and was not published: {why}"
            ),
            only_accepted: true,
        }
    }
    fn over_limit(limit: String) -> Self {
        Self {
            reason: REASON_ROUTE_LIMIT,
            message: format!(
                "the Gateway is at its {limit}; this route was left out because routes are kept oldest first (creationTimestamp, then namespace/name); it is published again when room frees up"
            ),
            only_accepted: false,
        }
    }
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
    /// Leadership fence: a reconcile is abandoned when the fence closes (`None` = unfenced).
    fence: Option<Arc<Fence>>,
    /// Multi-tenancy policy (`None` = tenancy off, the v0.3 translation).
    policy: Option<Arc<PolicyHandle>>,
    /// FR-19 translation seam (used only when `rate_limits` is set).
    pub translate_gateway_with_rate_limits: RateLimitTranslator,
    /// FR-19 distributed rate limit policy loaded at boot (`None` = feature off: the v0.4
    /// translation, byte for byte).
    rate_limits: Option<Arc<RateLimitPolicy>>,
    state: Mutex<HashMap<ObjectKey, GwState>>,
    /// Gateway -> route objects currently left out because of the route/size limit (F-032).
    overflow: Mutex<BTreeMap<String, usize>>,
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
            fence: None,
            policy: None,
            translate_gateway_with_rate_limits: Arc::new(|v, k, o, rl| {
                ferrum_gwapi::translate_gateway_with_rate_limits(v, k, o, rl)
            }),
            rate_limits: None,
            state: Mutex::new(HashMap::new()),
            overflow: Mutex::new(BTreeMap::new()),
        }
    }

    /// Translates in delegated multi-tenant mode with the (hot-reloadable) policy.
    pub fn with_policy(mut self, policy: Arc<PolicyHandle>) -> Self {
        self.set_policy(policy);
        self
    }

    pub fn set_policy(&mut self, policy: Arc<PolicyHandle>) {
        self.policy = Some(policy);
    }

    /// FR-19: enforces the distributed rate limit policy loaded at boot (`--rate-limit-policy`).
    pub fn with_rate_limits(mut self, policy: Arc<RateLimitPolicy>) -> Self {
        self.rate_limits = Some(policy);
        self
    }

    /// The FR-19 view of one reconcile of `gw` (`None` = feature off).
    fn rate_limit_view(&self, gw: &ObjectKey) -> Option<RateLimitView> {
        let policy = self.rate_limits.clone()?;
        let secret = policy.backend_secret(gw);
        let secret_present = secret
            .as_ref()
            .is_some_and(|s| self.stores.secret_meta(s).is_some());
        Some(RateLimitView {
            policy,
            secret,
            secret_present,
            bindings: RateLimitBindings::default(),
        })
    }

    /// Translator options with the current policy applied.
    fn current_opts(&self) -> std::borrow::Cow<'_, Options> {
        match &self.policy {
            None => std::borrow::Cow::Borrowed(&self.opts),
            Some(p) => {
                let mut o = self.opts.clone();
                o.tenancy = Some(p.current());
                std::borrow::Cow::Owned(o)
            }
        }
    }

    /// Workers stop (in-flight reconciles are dropped) as soon as `fence` closes. The same fence
    /// must also wrap the `KubeApi` handed to `new` (`FencedApi`) so that no write escapes.
    pub fn with_fence(mut self, fence: Arc<Fence>) -> Self {
        self.fence = Some(fence);
        self
    }

    /// Drops cached TLS key material no Gateway references any more (and anything past its
    /// lifetime). Cheap; called after dependency changes and periodically.
    pub fn sweep_secrets(&self) -> usize {
        self.secret_cache
            .retain_referenced(&self.index.referenced_secrets())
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
        self.record_overflow(gw, 0);
        self.metrics
            .forget_gateway(&format!("{}/{}", gw.namespace, gw.name));
        self.sweep_secrets();
    }

    /// Records how many route objects of `gw` are left out because of the route or size limit.
    fn record_overflow(&self, gw: &ObjectKey, n: usize) {
        let label = format!("{}/{}", gw.namespace, gw.name);
        self.metrics.set_route_overflow(&label, n as u64);
        let mut g = self.overflow.lock().unwrap_or_else(|p| p.into_inner());
        if n == 0 {
            g.remove(&label);
        } else {
            g.insert(label, n);
        }
    }

    /// Route objects left out of the published configuration because the Gateway is at its
    /// route or size limit, per `namespace/name` of the Gateway (F-032).
    pub fn route_overflow(&self) -> BTreeMap<String, usize> {
        self.overflow
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// `creationTimestamp` and uid of the HTTPRoute or GRPCRoute behind a compiled route key
    /// (`None`: the object is not in the store).
    fn route_meta(
        &self,
        key: &ObjectKey,
    ) -> Option<(
        Option<k8s_openapi::apimachinery::pkg::apis::meta::v1::Time>,
        String,
    )> {
        let pick = |m: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta| {
            (
                m.creation_timestamp.clone(),
                m.uid.clone().unwrap_or_default(),
            )
        };
        match grpc_origin(key) {
            Some(origin) => Some(pick(&self.stores.grpc_route(&origin)?.metadata)),
            None => Some(pick(&self.stores.route(key)?.metadata)),
        }
    }

    /// `status` of the route object behind a compiled route key, as JSON.
    fn route_status_json(&self, key: &ObjectKey) -> Value {
        match grpc_origin(key) {
            Some(origin) => self
                .stores
                .grpc_route(&origin)
                .and_then(|r| serde_json::to_value(&r.status).ok()),
            None => self
                .stores
                .route(key)
                .and_then(|r| serde_json::to_value(&r.status).ok()),
        }
        .unwrap_or(Value::Null)
    }

    /// The route objects of `config` that are currently admitted on `gw` (sticky admission,
    /// F-036): in the last config this process published (matched by namespace/name AND uid), or,
    /// after a restart or leader change, those whose own status holds an `Accepted=True` entry of
    /// this controller for `gw`. Both are durable or derived from durable state: left-out routes
    /// are always written `Accepted=False`, so the status set equals the published set.
    ///
    /// A third source covers the window between the Secret publish and the status write (a
    /// leader change inside it, review finding 15.7 #4): when this process has no memory of the
    /// Gateway (`admitted` empty: restart or new leader), the route objects present in the
    /// currently published config Secret also count, matched by namespace/name only because the
    /// compiled config carries no uid. The weaker identity is accepted for exactly this case: a
    /// route deleted and recreated under the same name inside that window keeps the slot of its
    /// predecessor until the next recompute, which is bounded and cannot exceed the caps.
    fn established(
        &self,
        gw: &ObjectKey,
        config: &ferrum_model::Config,
        published: Option<&Value>,
    ) -> BTreeSet<ObjectKey> {
        let mem = self.with_state(gw, |s| s.admitted.clone());
        let in_secret = if mem.is_empty() {
            published_route_keys(published)
        } else {
            BTreeSet::new()
        };
        let controller = &self.writer.controller;
        let mut out = BTreeSet::new();
        let mut seen: BTreeSet<ObjectKey> = BTreeSet::new();
        for r in &config.routes {
            let Some(k) = validate::route_key(r) else {
                continue;
            };
            if !seen.insert(k.clone()) {
                continue;
            }
            let Some((_, uid)) = self.route_meta(&k) else {
                continue;
            };
            let origin = grpc_origin(&k);
            let ns = origin.as_ref().map_or(&k.namespace, |o| &o.namespace);
            if mem.contains(&fingerprint(&k, &uid))
                || in_secret.contains(&k)
                || status::status_admits(&self.route_status_json(&k), ns, gw, controller)
            {
                out.insert(k);
            }
        }
        out
    }

    /// Fingerprints of the route objects kept in `config`, for the next `established`.
    fn fingerprints(&self, config: &ferrum_model::Config) -> HashSet<u64> {
        let mut out = HashSet::new();
        for r in &config.routes {
            if let Some(k) = validate::route_key(r)
                && let Some((_, uid)) = self.route_meta(&k)
            {
                out.insert(fingerprint(&k, &uid));
            }
        }
        out
    }

    /// The route objects of `config` in publication order, each with its number of compiled
    /// routes. Sticky admission (F-036): routes already admitted on the Gateway (`est`) come
    /// first, so a newcomer never displaces one regardless of timestamps (same-second ties
    /// included); within each group the order is oldest `creationTimestamp` first, ties by
    /// namespace/name (the Gateway API conflict-resolution order, also the translator's). When
    /// the admitted routes alone no longer fit (a spec grew), the newest admitted are shed first.
    /// The second value counts compiled routes of no known object.
    fn publication_order(
        &self,
        est: &Established,
        config: &ferrum_model::Config,
    ) -> (Vec<(ObjectKey, usize)>, usize) {
        let mut counts: BTreeMap<ObjectKey, usize> = BTreeMap::new();
        let mut unkeyed = 0usize;
        for r in &config.routes {
            match validate::route_key(r) {
                Some(k) => *counts.entry(k).or_insert(0) += 1,
                None => unkeyed += 1,
            }
        }
        let est = est.get(self);
        let mut v: Vec<_> = counts
            .into_iter()
            .map(|(k, n)| {
                (
                    !est.contains(&k),
                    self.route_meta(&k).and_then(|m| m.0),
                    k,
                    n,
                )
            })
            .collect();
        // Option<Time>: None (unknown object) sorts first, like the translator's sort.
        v.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });
        (v.into_iter().map(|(_, _, k, n)| (k, n)).collect(), unkeyed)
    }

    /// Keeps the route objects beyond `MAX_ROUTES` compiled routes out (F-032): the longest prefix
    /// of the publication order that fits. Everything else is published as before.
    fn cap_route_count(
        &self,
        est: &Established,
        config: &ferrum_model::Config,
    ) -> (ferrum_model::Config, BTreeMap<ObjectKey, Excl>) {
        if config.routes.len() <= ferrum_config::MAX_ROUTES {
            return (config.clone(), BTreeMap::new());
        }
        let (order, unkeyed) = self.publication_order(est, config);
        let budget = ferrum_config::MAX_ROUTES.saturating_sub(unkeyed);
        let mut used = 0usize;
        let mut keep = 0usize;
        for (_, n) in &order {
            if used + n > budget {
                break;
            }
            used += n;
            keep += 1;
        }
        let limit = format!("limit of {} routes", ferrum_config::MAX_ROUTES);
        let excluded = order[keep..]
            .iter()
            .map(|(k, _)| (k.clone(), Excl::over_limit(limit.clone())))
            .collect();
        (keep_first(config, &order, keep), excluded)
    }

    /// When the Secret would exceed the size cap, keeps the longest prefix of the publication
    /// order that encodes under it (binary search, at most ~log2(objects) encodes). Outer `Err`:
    /// internal failure. Inner `Err`: even no route fits (certificates alone are too large), the
    /// message for the Gateway condition.
    #[allow(clippy::type_complexity)]
    fn cap_secret_bytes(
        &self,
        est: &Established,
        config: ferrum_model::Config,
        assets: &[ferrum_k8s_contract::Asset],
    ) -> Result<Result<(ferrum_model::Config, BTreeMap<ObjectKey, Excl>), String>, ReconcileError>
    {
        let fits = |cfg: &ferrum_model::Config| secret_fits(cfg, assets);
        if fits(&config)? {
            return Ok(Ok((config, BTreeMap::new())));
        }
        let (order, _) = self.publication_order(est, &config);
        let n = order.len();
        if !fits(&keep_first(&config, &order, 0))? {
            return Ok(Err(format!(
                "compiled configuration is too large to distribute even without routes (limit {} bytes)",
                ferrum_k8s_contract::MAX_SECRET_BYTES
            )));
        }
        // Invariant: `lo` objects fit (verified), `hi` do not.
        let (mut lo, mut hi) = (0usize, n);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if fits(&keep_first(&config, &order, mid))? {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let limit = format!(
            "configuration size limit of {} bytes",
            ferrum_k8s_contract::MAX_SECRET_BYTES
        );
        let excluded = order[lo..]
            .iter()
            .map(|(k, _)| (k.clone(), Excl::over_limit(limit.clone())))
            .collect();
        Ok(Ok((keep_first(&config, &order, lo), excluded)))
    }

    /// Chooses what is published: invalid routes are filtered out FIRST (they never use a slot),
    /// then the route-count and size caps keep admitted routes before newcomers (F-036). When
    /// invalid routes sat inside the kept prefix, the freed slots go to the next routes in order
    /// (bounded rounds). Inner `Err`: the `SecretSync::Invalid` to return.
    fn select_routes(
        &self,
        gw: &ObjectKey,
        raw: &ferrum_model::Config,
        assets: &[ferrum_k8s_contract::Asset],
        published: Option<&Value>,
    ) -> Result<Result<Selected, SecretSync>, ReconcileError> {
        let est = Established::lazy(gw, raw, published);
        let mut base: Cow<'_, ferrum_model::Config> = Cow::Borrowed(raw);
        let mut invalid_all: BTreeMap<ObjectKey, Excl> = BTreeMap::new();
        let mut round = 0usize;
        let (config, mut excluded) = loop {
            round += 1;
            let (capped, over) = self.cap_route_count(&est, &base);
            let (cfg, inv) = match filter_invalid_routes(&capped) {
                Ok(v) => v,
                Err(inv) => {
                    tracing::warn!(
                        gateway = %format!("{}/{}", gw.namespace, gw.name),
                        error = %inv.message,
                        "compiled configuration failed whole-config validation; keeping the last good Secret"
                    );
                    return Ok(Err(SecretSync::Invalid {
                        message: format!(
                            "compiled configuration is invalid and was not published (the last good revision keeps serving): {}",
                            inv.message
                        ),
                        routes: inv.routes,
                        unpublished: BTreeSet::new(),
                    }));
                }
            };
            let invalid: BTreeMap<ObjectKey, Excl> = inv
                .into_iter()
                .map(|(k, why)| (k, Excl::invalid(&why)))
                .collect();
            if invalid.is_empty() || over.is_empty() || round >= MAX_EXCLUSION_ROUNDS {
                invalid_all.extend(invalid);
                break (cfg, over);
            }
            // Invalid routes used slots of the kept prefix: drop them and cap again.
            let mut b = base.into_owned();
            b.routes
                .retain(|r| validate::route_key(r).is_none_or(|k| !invalid.contains_key(&k)));
            base = Cow::Owned(b);
            invalid_all.extend(invalid);
        };
        excluded.extend(invalid_all);
        let (config, by_size) = match self.cap_secret_bytes(&est, config, assets)? {
            Ok(v) => v,
            Err(message) => {
                return Ok(Err(SecretSync::Invalid {
                    message,
                    routes: BTreeSet::new(),
                    unpublished: BTreeSet::new(),
                }));
            }
        };
        excluded.extend(by_size);
        let admitted = self.fingerprints(&config);
        Ok(Ok(Selected {
            config,
            excluded,
            admitted,
        }))
    }

    /// Entry point of the workers.
    pub async fn handle(&self, key: &Key) -> Result<(), ReconcileError> {
        let t = Instant::now();
        let work = async {
            match key {
                Key::Class(name) => self.reconcile_class(name).await,
                Key::Gateway(gw) => self.reconcile_gateway(gw).await,
            }
        };
        let r = match &self.fence {
            None => work.await,
            Some(f) => {
                let epoch = f.current()?;
                // In-flight work is dropped at its next await point once leadership is gone.
                tokio::select! {
                    biased;
                    _ = f.lost(epoch) => Err(ReconcileError::Api(ApiError::not_leader())),
                    r = work => r,
                }
            }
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
    async fn translate(
        &self,
        gw: &ObjectKey,
        mut rl: Option<&mut RateLimitView>,
    ) -> Result<GatewayOutcome, ReconcileError> {
        let mut round = 0;
        loop {
            round += 1;
            let (outcome, misses) = {
                let view = StoreView::new(self.stores.clone(), self.secret_cache.clone());
                let o = match rl.as_deref_mut() {
                    None => (self.translate_gateway)(&view, gw, &self.current_opts()),
                    Some(v) => {
                        let input = RateLimitInput {
                            policy: &v.policy,
                            backend_secret_present: v.secret_present,
                        };
                        let (o, bindings) = (self.translate_gateway_with_rate_limits)(
                            &view,
                            gw,
                            &self.current_opts(),
                            &input,
                        );
                        v.bindings = bindings;
                        o
                    }
                };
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

        let mut rl = self.rate_limit_view(gw);
        let outcome = self.translate(gw, rl.as_mut()).await?;
        if !outcome.owned {
            return self.release(gw).await;
        }
        let mut deps = outcome.deps.clone();
        if let Some(secret) = rl.as_ref().and_then(|v| v.secret.clone()) {
            // FR-19: the backend Secret appearing, disappearing or changing (metadata-only watch)
            // re-reconciles the Gateway. Its data is never fetched.
            deps.secrets.insert(secret);
        }
        self.index.set_deps(gw, deps);
        self.metrics.set_tenant_excluded(
            &format!("{}/{}", gw.namespace, gw.name),
            &outcome.tenant_excluded,
        );
        self.sweep_secrets();

        let Provisioned {
            mut programmed,
            address,
            invalid_routes,
        } = self.provision(gw, &uid, &outcome, rl.as_ref()).await?;
        let overflow = invalid_routes
            .values()
            .filter(|e| e.reason == REASON_ROUTE_LIMIT)
            .count();
        self.record_overflow(gw, overflow);
        if let Some(policy) = &self.opts.jwt {
            crate::jwt_policy::record_gateway(
                &self.metrics,
                gw,
                policy,
                &outcome.jwt_bindings,
                programmed.reason != REASON_CONFIG_INVALID,
                &invalid_routes.keys().collect(),
            );
        }
        if overflow > 0 {
            programmed.message = sanitize_message(
                &format!(
                    "{} (WARNING: {overflow} route(s) were left out because the Gateway is at its route or size limit; see their Accepted condition, reason {REASON_ROUTE_LIMIT})",
                    programmed.message
                ),
                1024,
            );
        }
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
        let route_status = mark_invalid_routes(&outcome.routes, &invalid_routes);
        let routes = self.write_route_statuses(gw, &route_status).await;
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
        rl: Option<&RateLimitView>,
    ) -> Result<Provisioned, ReconcileError> {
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
            return Ok(Provisioned {
                programmed: programmed(false, "Invalid", "no listener can be programmed".into()),
                address: None,
                invalid_routes: BTreeMap::new(),
            });
        }

        let resources = self
            .settings
            .data_plane_resources
            .clone()
            .unwrap_or_else(provision::default_data_plane_resources);
        let objs = provision::build_with_resources(
            &Spec {
                gw,
                gw_uid: uid,
                image: &self.settings.image,
                image_pull_secrets: &self.settings.image_pull_secrets,
                replicas: self.settings.replicas,
                service_type: &self.settings.service_type,
                listener_hash: &outcome.listener_hash,
                ports: &outcome.service_ports,
                infra: &outcome.infrastructure,
                ratelimit_secret: rl.and_then(RateLimitView::mounted_secret),
            },
            &resources,
        );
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

        // ACKs first: the highest revision any pod has seen bounds the next revision. The ACK
        // ConfigMap is writable by every pod of the Gateway, so only records backed by the API
        // server's view of the live pods are believed (acks::trusted).
        let cm_key = object_key(ns, &names.status_configmap);
        let (parsed, mut bad) = match self.stores.configmap(&cm_key) {
            Some(cm) => acks::parse_acks(&cm.data.clone().unwrap_or_default()),
            None => (Vec::new(), Vec::new()),
        };
        let pods = self.stores.pods_of(gw);
        let (acks, untrusted) = acks::trusted(parsed, &pods);
        if !untrusted.is_empty() {
            tracing::warn!(
                gateway = %format!("{}/{}", gw.namespace, gw.name),
                count = untrusted.len(),
                "ignoring ACK records that no live pod of this Gateway backs"
            );
            bad.extend(untrusted);
        }

        let excluded_routes: BTreeMap<ObjectKey, Excl>;
        let revision = match self.sync_secret(gw, uid, names, outcome, &acks, rl).await? {
            SecretSync::Ready { revision, excluded } => {
                excluded_routes = excluded;
                revision
            }
            SecretSync::Invalid {
                message,
                routes,
                unpublished,
            } => {
                let reason = sanitize_message(&message, 256);
                let mut invalid_routes: BTreeMap<ObjectKey, Excl> = unpublished
                    .into_iter()
                    .map(|r| (r, Excl::unpublished(&reason)))
                    .collect();
                // attributable routes keep the stronger, route-specific reason
                invalid_routes.extend(routes.into_iter().map(|r| (r, Excl::invalid(&reason))));
                return Ok(Provisioned {
                    programmed: programmed(false, REASON_CONFIG_INVALID, message),
                    // The last good revision keeps serving at this address: DNS automation must
                    // not see it disappear. Without a Service nothing was ever published.
                    address: self.stored_cluster_ip(ns, names),
                    invalid_routes,
                });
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
            .filter(|ip| is_cluster_ip(ip))
            .or_else(|| self.stored_cluster_ip(ns, names));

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
        Ok(Provisioned {
            programmed: cond,
            address: cluster_ip,
            invalid_routes: excluded_routes,
        })
    }

    /// ClusterIP of the Gateway's Service as last seen in the cluster.
    fn stored_cluster_ip(&self, ns: Option<&str>, names: &ResourceNames) -> Option<String> {
        self.stores
            .service(&object_key(ns, &names.service))
            .and_then(|s| s.spec.as_ref().and_then(|spec| spec.cluster_ip.clone()))
            .filter(|ip| is_cluster_ip(ip))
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
        acks: &[PodAck],
        rl: Option<&RateLimitView>,
    ) -> Result<SecretSync, ReconcileError> {
        let raw_json = serde_json::to_vec(&outcome.config)
            .map_err(|e| ReconcileError::Internal(format!("serializing config: {e}")))?;
        let raw_dig = digest(&raw_json, &outcome.assets);
        let skey = object_key(Some(&gw.namespace), &names.config_secret);
        let store_rv = self
            .stores
            .secret_meta(&skey)
            .and_then(|m| m.metadata.resource_version.clone());

        let fast = self.with_state(gw, |s| {
            (s.raw_digest == raw_dig
                && s.revision > 0
                && s.secret_rv.is_some()
                && s.secret_rv == store_rv
                && !s.ratelimit_pending)
                .then(|| (s.revision, s.excluded.clone()))
        });
        if let Some((revision, excluded)) = fast {
            return Ok(SecretSync::Ready { revision, excluded });
        }

        // The pods run the same whole-config validation and would NACK; never write a Secret
        // they cannot apply. A route that makes the config invalid is left out (it gets
        // Accepted=False) so the other tenants' changes keep flowing; an error that cannot be
        // attributed to a route keeps the last good Secret serving.
        // The published Secret is read first (the same single GET as before, only earlier): the
        // sticky admission set and the status of unpublished routes both depend on it.
        let existing = self
            .api
            .get(Kind::Secret, Some(&gw.namespace), &names.config_secret)
            .await?;
        let Selected {
            config,
            excluded,
            admitted,
        } = match self.select_routes(gw, &outcome.config, &outcome.assets, existing.as_ref())? {
            Ok(v) => v,
            Err(SecretSync::Invalid {
                message, routes, ..
            }) => {
                return Ok(SecretSync::Invalid {
                    message,
                    routes,
                    unpublished: unpublished_routes(outcome, existing.as_ref()),
                });
            }
            Err(other) => return Ok(other),
        };
        if !excluded.is_empty() {
            tracing::warn!(
                gateway = %format!("{}/{}", gw.namespace, gw.name),
                routes = excluded.len(),
                "left routes out of the published configuration (invalid rules or route/size limit)"
            );
        }
        // FR-19: the distributed rate limit fields, from the routes actually selected (after
        // admission, invalid-route filtering and both caps). An invalid or oversized candidate
        // goes through the established rejection path: nothing is written, the last good revision
        // keeps serving, `Programmed=False/Invalid`.
        let (config, ratelimit_pending) = match rl {
            None => (config, false),
            Some(v) => {
                let published = existing.as_ref();
                match rate_limited_config(&self.metrics, gw, v, config, &outcome.assets, || {
                    self.rate_limit_readiness(gw, v, published)
                })? {
                    Ok(applied) => applied,
                    Err(message) => {
                        tracing::warn!(
                            gateway = %format!("{}/{}", gw.namespace, gw.name),
                            error = %message,
                            "distributed rate limit candidate refused; keeping the last good Secret"
                        );
                        return Ok(SecretSync::Invalid {
                            message: format!(
                                "compiled configuration is invalid and was not published (the last good revision keeps serving): {message}"
                            ),
                            routes: BTreeSet::new(),
                            unpublished: unpublished_routes(outcome, existing.as_ref()),
                        });
                    }
                }
            }
        };
        let config_json = serde_json::to_vec(&config)
            .map_err(|e| ReconcileError::Internal(format!("serializing config: {e}")))?;
        let dig = digest(&config_json, &outcome.assets);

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
                            s.raw_digest = raw_dig.clone();
                            s.excluded = excluded.clone();
                            s.admitted = admitted.clone();
                            s.secret_rv = cur_rv.clone();
                            s.ratelimit_pending = ratelimit_pending;
                        });
                        return Ok(SecretSync::Ready {
                            revision: d.meta.revision,
                            excluded,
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

        // Even trusted ACKs are pod-written data: a record claiming a revision far above anything
        // we issued is ignored on its own (the rest still count) instead of wedging the Gateway,
        // and the sum cannot overflow.
        let base = self.with_state(gw, |s| s.revision).max(prev_revision);
        let ceiling = base.saturating_add(MAX_ACK_REVISION_AHEAD);
        if acks
            .iter()
            .any(|a| a.record.desired_revision.max(a.record.applied_revision) > ceiling)
        {
            tracing::warn!(gateway = %format!("{}/{}", gw.namespace, gw.name), "ignoring implausible ACK revision");
        }
        let acks_max = acks::max_reported_revision(acks, ceiling);

        let revision = base.max(acks_max).saturating_add(1);
        let meta = SecretMeta {
            format: FORMAT,
            revision,
            digest: dig.clone(),
            listener_hash: outcome.listener_hash.clone(),
            generation: outcome.gateway.generation,
        };
        let data = match encode_secret(&meta, &config, &outcome.assets) {
            Ok(d) => d,
            Err(ContractError::TooLarge { what, limit }) => {
                return Ok(SecretSync::Invalid {
                    message: format!(
                        "compiled configuration is too large to distribute ({what} exceeds {limit} bytes)"
                    ),
                    routes: BTreeSet::new(),
                    unpublished: unpublished_routes(outcome, existing.as_ref()),
                });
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
            s.raw_digest = raw_dig;
            s.excluded = excluded.clone();
            s.admitted = admitted;
            s.secret_rv = new_rv;
            s.ratelimit_pending = ratelimit_pending;
        });
        Ok(SecretSync::Ready { revision, excluded })
    }

    /// FR-19 publication gate (design section 9): distributed entries reach a Gateway only once
    /// every pod of its data plane can enforce them, or when the published config already carries
    /// entries (a backend Secret rotation then never drops enforcement mid-rollout).
    ///
    /// "Rolled out to the current template" is read from the pods the API server reports for the
    /// Gateway (the controller already watches them in full; its ClusterRole has no `get` on
    /// Deployments and is not widened for this): every pod, terminating ones included, runs the
    /// configured data-plane image and mounts the backend Secret under its current (versioned)
    /// name, and at least `replicas` of them are Ready. A pod of an older template therefore keeps
    /// the targets `pending`.
    fn rate_limit_readiness(
        &self,
        gw: &ObjectKey,
        view: &RateLimitView,
        published: Option<&Value>,
    ) -> Readiness {
        if published_has_limits(published) {
            return Readiness::Ready;
        }
        let Some(secret) = view.mounted_secret() else {
            return Readiness::Pending;
        };
        let hash = ferrum_k8s_contract::gateway_hash(&gw.namespace, &gw.name);
        let pods = self.stores.pods.state_filter(|p| {
            p.metadata.namespace.as_deref() == Some(gw.namespace.as_str())
                && p.metadata
                    .labels
                    .as_ref()
                    .and_then(|l| l.get(ferrum_k8s_contract::LABEL_GATEWAY_HASH))
                    .is_some_and(|h| *h == hash)
        });
        let capable = |p: &k8s_openapi::api::core::v1::Pod| {
            let Some(spec) = &p.spec else {
                return false;
            };
            let image_ok = spec
                .containers
                .iter()
                .find(|c| c.name == "ferrum")
                .is_some_and(|c| c.image.as_deref() == Some(self.settings.image.as_str()));
            let mount_ok = spec.volumes.iter().flatten().any(|v| {
                v.name == ferrum_gwapi::ratelimit::BACKEND_VOLUME
                    && v.secret.as_ref().and_then(|s| s.secret_name.as_deref()) == Some(secret)
            });
            image_ok && mount_ok
        };
        let ready = |p: &k8s_openapi::api::core::v1::Pod| {
            p.metadata.deletion_timestamp.is_none()
                && p.status
                    .as_ref()
                    .and_then(|s| s.conditions.as_ref())
                    .is_some_and(|c| c.iter().any(|c| c.type_ == "Ready" && c.status == "True"))
        };
        let all_capable = pods.iter().all(|p| capable(p));
        let ready_capable = pods.iter().filter(|p| ready(p) && capable(p)).count();
        if all_capable && ready_capable >= usize::try_from(self.settings.replicas).unwrap_or(0) {
            Readiness::Ready
        } else {
            Readiness::Pending
        }
    }

    async fn write_route_statuses(
        &self,
        gw: &ObjectKey,
        outcome_routes: &[ferrum_gwapi::RouteStatusOut],
    ) -> Result<(), ReconcileError> {
        let current: BTreeSet<ObjectKey> = outcome_routes.iter().map(|r| r.route.clone()).collect();
        let by_route: HashMap<&ObjectKey, &ferrum_gwapi::RouteStatusOut> =
            outcome_routes.iter().map(|r| (&r.route, r)).collect();
        let known = self.with_state(gw, |s| s.known_routes.clone());
        let known = match known {
            Some(k) => k,
            None => self.routes_with_our_entries(gw),
        };
        let mut first_err: Option<ReconcileError> = None;
        let targets: BTreeSet<ObjectKey> = current.union(&known).cloned().collect();
        for rk in &targets {
            // A lowered GRPCRoute (see `ferrum_gwapi::grpc`) is keyed by its lowered name; its status
            // lives on the GRPCRoute object under the original key.
            let origin = grpc_origin(rk);
            // The writer reads only `metadata.resourceVersion` and `status` of the live object:
            // hand it those instead of a full JSON copy of the route (spec included).
            let slim = |m: &k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta,
                        status: serde_json::Result<Value>| {
                status.map(|st| {
                    json!({
                        "metadata": {"resourceVersion": m.resource_version},
                        "status": st,
                    })
                })
            };
            let (kind, target, live_obj, live_generation) = match &origin {
                Some(ok) => {
                    let Some(route) = self.stores.grpc_route(ok) else {
                        continue;
                    };
                    (
                        Kind::GrpcRoute,
                        ok,
                        slim(&route.metadata, serde_json::to_value(&route.status)),
                        route.metadata.generation,
                    )
                }
                None => {
                    let Some(route) = self.stores.route(rk) else {
                        continue;
                    };
                    (
                        Kind::HttpRoute,
                        rk,
                        slim(&route.metadata, serde_json::to_value(&route.status)),
                        route.metadata.generation,
                    )
                }
            };
            let out = by_route.get(rk).copied();
            let parents: &[ferrum_gwapi::ParentStatusOut] =
                out.map_or(&[], |r| r.parents.as_slice());
            let generation = out.map(|r| r.generation).or(live_generation).unwrap_or(0);
            let live = match live_obj {
                Ok(v) => v,
                Err(e) => {
                    first_err.get_or_insert(ReconcileError::Internal(e.to_string()));
                    continue;
                }
            };
            let controller = self.writer.controller.clone();
            let r = self
                .writer
                .write(kind, target, live, |old, now| {
                    status::route_status(
                        old,
                        &target.namespace,
                        gw,
                        parents,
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
        let ours = |ns: &str, status: Value| {
            status["parents"].as_array().is_some_and(|ps| {
                ps.iter().any(|p| {
                    p["controllerName"].as_str() == Some(controller.as_str())
                        && status::parent_names_gateway(&p["parentRef"], ns, gw)
                })
            })
        };
        let mut found: BTreeSet<ObjectKey> = self
            .stores
            .routes
            .state()
            .iter()
            .filter(|r| {
                let ns = r.metadata.namespace.clone().unwrap_or_default();
                ours(&ns, serde_json::to_value(&r.status).unwrap_or(Value::Null))
            })
            .map(|r| crate::stores::key_of(r.as_ref()))
            .collect();
        found.extend(
            self.stores
                .grpc_routes
                .state()
                .iter()
                .filter(|r| {
                    let ns = r.metadata.namespace.clone().unwrap_or_default();
                    ours(&ns, serde_json::to_value(&r.status).unwrap_or(Value::Null))
                })
                .map(|r| ferrum_gwapi::grpc::lowered_key(&crate::stores::key_of(r.as_ref()))),
        );
        found
    }
}

/// Whether `config` and `assets` encode under the Secret size cap.
fn secret_fits(
    cfg: &ferrum_model::Config,
    assets: &[ferrum_k8s_contract::Asset],
) -> Result<bool, ReconcileError> {
    let assets_len: usize = assets.iter().map(|a| a.bytes.len() + a.id.len() + 16).sum();
    let json = serde_json::to_vec(cfg)
        .map_err(|e| ReconcileError::Internal(format!("serializing config: {e}")))?;
    // gzip never makes a config bigger than this margin: skip the probe for small configs.
    if json.len() + assets_len + 4096 <= ferrum_k8s_contract::MAX_SECRET_BYTES {
        return Ok(true);
    }
    let meta = SecretMeta {
        format: FORMAT,
        revision: u64::MAX,
        digest: digest(&json, assets),
        listener_hash: String::new(),
        generation: i64::MAX,
    };
    match encode_secret(&meta, cfg, assets) {
        Ok(_) => Ok(true),
        Err(ContractError::TooLarge { .. }) => Ok(false),
        Err(e) => Err(ReconcileError::Internal(format!(
            "encoding config Secret: {e}"
        ))),
    }
}

/// FR-19: applies the distributed rate limit fields of one Gateway to the selected `config`
/// (design section 7.6) and records its targets in `ferrum_controller_ratelimit_targets`.
///
/// `readiness` is asked only when something would be emitted (it may read the pods); `Pending`
/// publishes the config without the entries. Inner `Err`: the candidate is invalid
/// (`validate::validate_config`) or no longer fits the Secret once the entries are added; every
/// target present on the Gateway is then `invalid` and the caller keeps the last good revision.
/// The second value is true when targets are `pending`.
fn rate_limited_config(
    metrics: &Metrics,
    gw: &ObjectKey,
    view: &RateLimitView,
    mut config: ferrum_model::Config,
    assets: &[ferrum_k8s_contract::Asset],
    readiness: impl FnOnce() -> Readiness,
) -> Result<Result<(ferrum_model::Config, bool), String>, ReconcileError> {
    let gateway_limits =
        |r| ferrum_gwapi::gateway_limits(&view.policy, gw, &view.bindings, &config, r);
    let mut limits = gateway_limits(Readiness::Ready);
    if !limits.limits.is_empty() && readiness() == Readiness::Pending {
        limits = gateway_limits(Readiness::Pending);
    }
    let pending = limits.count(TargetState::Pending) > 0;
    let refuse = |limits: &mut GatewayLimits, message: String| {
        for t in limits
            .targets
            .iter_mut()
            .filter(|t| t.state == TargetState::Active)
        {
            t.state = TargetState::Invalid;
            t.message = message.clone();
        }
        limits.limits.clear();
        limits.backend = None;
        crate::ratelimit_policy::record_gateway(metrics, gw, limits);
        Ok(Err(message))
    };
    if let Err(e) = limits.apply(&mut config) {
        crate::ratelimit_policy::record_gateway(metrics, gw, &limits);
        return Ok(Err(format!("distributed rate limits: {e}")));
    }
    if !config.distributed_rate_limits.is_empty() {
        // Route selection above was validated without the entries; the applied candidate gets
        // the full check the pods run (`ferrum_config::validate`, which includes
        // `validate_distributed`; RL-05 removed the RL-01 activation guard).
        if let Err(inv) = validate::validate_config(&config) {
            return refuse(
                &mut limits,
                format!("distributed rate limits: {}", inv.message),
            );
        }
        // The caps ran without the entries (they list every bound route ID again).
        if !secret_fits(&config, assets)? {
            return refuse(
                &mut limits,
                format!(
                    "the configuration with its distributed rate limits is too large to distribute (limit {} bytes)",
                    ferrum_k8s_contract::MAX_SECRET_BYTES
                ),
            );
        }
    }
    crate::ratelimit_policy::record_gateway(metrics, gw, &limits);
    Ok(Ok((config, pending)))
}

/// Whether the published config Secret already carries distributed rate limit entries.
fn published_has_limits(secret: Option<&Value>) -> bool {
    let Some(v) = secret else {
        return false;
    };
    let Ok(d) = decode_secret(&raw_data(v)) else {
        return false;
    };
    serde_json::from_slice::<ferrum_model::Config>(&d.config_json)
        .is_ok_and(|c| !c.distributed_rate_limits.is_empty())
}

/// The route objects present in the config of a published config Secret (`None` or an
/// undecodable Secret: none). Bounded by the Secret size cap; used only when needed.
fn published_route_keys(secret: Option<&Value>) -> BTreeSet<ObjectKey> {
    let Some(v) = secret else {
        return BTreeSet::new();
    };
    let Ok(d) = decode_secret(&raw_data(v)) else {
        return BTreeSet::new();
    };
    let Ok(cfg) = serde_json::from_slice::<ferrum_model::Config>(&d.config_json) else {
        return BTreeSet::new();
    };
    cfg.routes.iter().filter_map(validate::route_key).collect()
}

/// Route objects of this reconcile that are not in the published Secret.
fn unpublished_routes(outcome: &GatewayOutcome, secret: Option<&Value>) -> BTreeSet<ObjectKey> {
    let published = published_route_keys(secret);
    outcome
        .routes
        .iter()
        .map(|r| r.route.clone())
        .filter(|k| !published.contains(k))
        .collect()
}

/// Key of the GRPCRoute behind a lowered route key (`None` for an HTTPRoute key).
fn grpc_origin(key: &ObjectKey) -> Option<ObjectKey> {
    let name = key
        .name
        .strip_prefix(ferrum_gwapi::grpc::LOWERED_NAME_PREFIX)?;
    (!name.is_empty()).then(|| ObjectKey {
        namespace: key.namespace.clone(),
        name: name.to_owned(),
    })
}

/// `config` restricted to the first `keep` route objects of `order`; upstreams that only the
/// dropped routes used are dropped with them (they would otherwise still count towards the size).
fn keep_first(
    config: &ferrum_model::Config,
    order: &[(ObjectKey, usize)],
    keep: usize,
) -> ferrum_model::Config {
    let kept: BTreeSet<&ObjectKey> = order[..keep.min(order.len())]
        .iter()
        .map(|(k, _)| k)
        .collect();
    retain_objects(config, |k| kept.contains(k))
}

/// `config` without the routes of the objects `keep` refuses, and without the upstreams that only
/// those routes used.
fn retain_objects(
    config: &ferrum_model::Config,
    keep: impl Fn(&ObjectKey) -> bool,
) -> ferrum_model::Config {
    let mut cfg = config.clone();
    let (mut dropped, mut still_used): (BTreeSet<String>, BTreeSet<String>) =
        (BTreeSet::new(), BTreeSet::new());
    cfg.routes.retain(|r| {
        let keep = validate::route_key(r).is_none_or(|k| keep(&k));
        let ids = validate::upstream_ids(r).map(str::to_owned);
        if keep {
            still_used.extend(ids);
        } else {
            dropped.extend(ids);
        }
        keep
    });
    cfg.upstreams
        .retain(|u| !dropped.contains(&u.id) || still_used.contains(&u.id));
    cfg
}

/// Validate `config`; while the error is attributable to route objects, leave them out and try
/// again. Returns the config to publish and the routes that were left out.
///
/// Every object that is invalid on its own goes at once, so their number does not matter. The
/// rounds after that are bounded: they only find errors between objects, one per round, and the
/// translator does not produce those (each object has its own `order`, and it charges the budgets).
fn filter_invalid_routes(
    config: &ferrum_model::Config,
) -> Result<(ferrum_model::Config, BTreeMap<ObjectKey, String>), validate::Invalid> {
    if validate::validate_config(config).is_ok() {
        return Ok((config.clone(), BTreeMap::new()));
    }
    let mut excluded = validate::invalid_objects(config);
    let mut cfg = retain_objects(config, |k| !excluded.contains_key(k));
    for _ in 0..MAX_EXCLUSION_ROUNDS {
        let inv = match validate::validate_config(&cfg) {
            Ok(()) => return Ok((cfg, excluded)),
            Err(inv) => inv,
        };
        let before = cfg.routes.len();
        cfg = retain_objects(&cfg, |k| !inv.routes.contains(k));
        for key in &inv.routes {
            excluded.insert(key.clone(), sanitize_message(&inv.message, 256));
        }
        if cfg.routes.len() == before {
            return Err(inv);
        }
    }
    match validate::validate_config(&cfg) {
        Ok(()) => Ok((cfg, excluded)),
        Err(inv) => Err(inv),
    }
}

const MAX_EXCLUSION_ROUNDS: usize = 64;

/// A Service without an address yet has none or an empty one; a headless one has `None`.
fn is_cluster_ip(ip: &str) -> bool {
    !ip.is_empty() && ip != "None"
}

/// Route status with `Accepted=False` on every parent of the routes that were left out (reason
/// `UnsupportedValue` for rules that make the config invalid, `RouteLimitExceeded` for overflow).
fn mark_invalid_routes<'a>(
    routes: &'a [ferrum_gwapi::RouteStatusOut],
    invalid: &BTreeMap<ObjectKey, Excl>,
) -> Cow<'a, [ferrum_gwapi::RouteStatusOut]> {
    if invalid.is_empty() {
        return Cow::Borrowed(routes);
    }
    let mut out = routes.to_vec();
    for r in &mut out {
        let Some(ex) = invalid.get(&r.route) else {
            continue;
        };
        for p in &mut r.parents {
            if ex.only_accepted
                && !p
                    .conditions
                    .iter()
                    .any(|c| c.type_ == "Accepted" && c.status)
            {
                continue;
            }
            p.conditions.retain(|c| c.type_ != "Accepted");
            p.conditions.insert(
                0,
                Condition {
                    type_: "Accepted".into(),
                    status: false,
                    reason: ex.reason.into(),
                    message: ex.message.clone(),
                },
            );
        }
    }
    Cow::Owned(out)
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
        /// Routes placed in the compiled config (whole-config validation tests).
        cfg_routes: Vec<ferrum_model::Route>,
        /// Duplicate the first listener (an error no route is to blame for).
        dup_listener: bool,
        infra: ferrum_gwapi::Infrastructure,
        /// Last octet of the single upstream endpoint (an endpoint change).
        ep: u8,
        /// FR-19: an extra asset (size-cap tests).
        asset: Option<Vec<u8>>,
        /// FR-19: the fake rate-limit translator binds every compiled route to target 0 (a
        /// translator bug that the full validation of the candidate must catch).
        rl_misbind: bool,
        jwt_bindings: Vec<ferrum_gwapi::JwtBinding>,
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
                    tenant: None,
                    max_connections: None,
                })
                .collect(),
            routes: vec![],
            upstreams: vec![],
            limits: Default::default(),
            admin: None,
            telemetry: None,
            tenancy: None,
            rate_limit_backend: None,
            distributed_rate_limits: Vec::new(),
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
        let mut config = config_for(&plan.ports);
        if plan.dup_listener {
            let l = config.listeners[0].clone();
            config.listeners.push(l);
        }
        if !plan.cfg_routes.is_empty() {
            config.routes = plan.cfg_routes.clone();
            config.upstreams = vec![ferrum_model::Upstream {
                id: "u".into(),
                endpoints: vec![ferrum_model::Endpoint {
                    address: std::net::SocketAddr::from(([10, 0, 0, plan.ep], 8080)),
                    weight: 1,
                }],
                ..Default::default()
            }];
        }
        let mut assets = vec![];
        if let Some(k) = &plan.tls_secret
            && let SecretLookup::Found(t) = view.tls_secret(k)
        {
            assets.push(Asset::new(t.cert_pem));
        }
        if let Some(a) = &plan.asset {
            assets.push(Asset::new(a.clone()));
        }
        GatewayOutcome {
            infrastructure: plan.infra.clone(),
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
            deps: ferrum_gwapi::Dependencies {
                secrets: plan.tls_secret.iter().cloned().collect(),
                ..Default::default()
            },
            config,
            assets,
            tenant_excluded: Default::default(),
            jwt_bindings: plan.jwt_bindings.clone(),
        }
    }

    fn harness_with(
        plan: Plan,
        api: Arc<FakeApi>,
        stores: Arc<Stores>,
        w: Writers,
        fence: Option<Arc<Fence>>,
    ) -> H {
        let metrics = Arc::new(Metrics::default());
        let kapi: Arc<dyn KubeApi> = match &fence {
            Some(f) => Arc::new(crate::fence::FencedApi::new(api.clone(), f.clone())),
            None => api.clone(),
        };
        let writer = Arc::new(StatusWriter::new(
            kapi.clone(),
            Arc::new(FixedClock("2026-12-04T10:00:00Z")),
            metrics.clone(),
            CONTROLLER.into(),
        ));
        let mut rec = Reconciler::new(
            kapi,
            stores.clone(),
            Arc::new(Index::default()),
            Arc::new(Live::default()),
            writer,
            Options {
                controller_name: CONTROLLER.into(),
                supported_features: vec![],
                listen_ip: std::net::IpAddr::from([0, 0, 0, 0]),
                tenancy: None,
                jwt: None,
            },
            Settings {
                image: "ferrum:test".into(),
                image_pull_secrets: vec![],
                replicas: 2,
                service_type: "ClusterIP".into(),
                data_plane_resources: None,
            },
            metrics,
        );
        if let Some(f) = fence {
            rec = rec.with_fence(f);
        }
        let plan = Arc::new(Mutex::new(plan));
        let p2 = plan.clone();
        rec.translate_gateway = Arc::new(move |view, _k, _o| {
            let p = p2.lock().unwrap_or_else(|e| e.into_inner()).clone();
            outcome_for(&p, view)
        });
        let p3 = plan.clone();
        rec.translate_gateway_with_rate_limits = Arc::new(move |view, gw, _o, input| {
            let p = p3.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let mut out = outcome_for(&p, view);
            let bindings = fake_bindings(&mut out, gw, input, p.rl_misbind);
            (out, bindings)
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
                cfg_routes: vec![],
                dup_listener: false,
                infra: Default::default(),
                ep: 1,
                asset: None,
                rl_misbind: false,
                jwt_bindings: Vec::new(),
            },
            Arc::new(FakeApi::new()),
            Arc::new(stores),
            w,
            None,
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
                    "labels": {"ferrum.io/gateway-hash": gateway_hash(NS, GW)},
                    "annotations": {"ferrum.io/listener-hash": current_hash()}},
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
    async fn fr16_infra_metadata_propagates_through_reconcile_and_follows_changes() {
        // GatewayInfrastructure: labels/annotations on SA, Service, Deployment + pod template
        let mut h = start();
        set_plan(&h, |p| {
            p.infra.labels.insert("team".into(), "web".into());
            p.infra
                .annotations
                .insert("example.com/owner".into(), "me".into());
        });
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        let n = &h.names;
        for (kind, name) in [
            (Kind::ServiceAccount, &n.service_account),
            (Kind::Service, &n.service),
            (Kind::Deployment, &n.deployment),
        ] {
            let v = h.api.peek(kind, Some(NS), name).unwrap_or_default();
            assert_eq!(v["metadata"]["labels"]["team"], "web", "{kind:?}");
            assert_eq!(
                v["metadata"]["annotations"]["example.com/owner"], "me",
                "{kind:?}"
            );
            assert_eq!(
                v["metadata"]["labels"]["gateway.networking.k8s.io/gateway-name"],
                GW
            );
        }
        let dep = h
            .api
            .peek(Kind::Deployment, Some(NS), &n.deployment)
            .unwrap_or_default();
        assert_eq!(dep["spec"]["template"]["metadata"]["labels"]["team"], "web");
        // the Secret (TLS keys) stays clean
        let sec = h
            .api
            .peek(Kind::Secret, Some(NS), &n.config_secret)
            .unwrap_or_default();
        assert!(sec["metadata"]["labels"].get("team").is_none());

        // a change is applied to the existing objects
        echo(&mut h);
        set_plan(&h, |p| {
            p.infra.labels.insert("team".into(), "edge".into());
        });
        h.rec.reconcile_gateway(&gw_key()).await.expect("second");
        let svc = h
            .api
            .peek(Kind::Service, Some(NS), &h.names.service)
            .unwrap_or_default();
        assert_eq!(svc["metadata"]["labels"]["team"], "edge");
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
    async fn fr15_grpcroute_status_is_written_to_the_grpcroute_under_its_original_name() {
        let mut h = start();
        // A GRPCRoute and an HTTPRoute with the same name: the lowered key keeps them apart.
        h.api.put(
            Kind::GrpcRoute,
            Some(NS),
            "same",
            json!({"metadata": {"namespace": NS, "generation": 4}, "spec": {}}),
        );
        let rv = h
            .api
            .peek(Kind::GrpcRoute, Some(NS), "same")
            .map(|v| v["metadata"]["resourceVersion"].clone())
            .unwrap_or_default();
        put(
            &mut h.w.grpc_routes,
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "GRPCRoute",
                "metadata": {"namespace": NS, "name": "same", "generation": 4, "resourceVersion": rv},
                "spec": {"parentRefs": [{"name": GW}]}
            })),
        );
        seed_route(&mut h, "same", json!([]));
        set_plan(&h, |p| p.routes = vec!["grpcroute_same".into()]);
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        let g = h
            .api
            .peek(Kind::GrpcRoute, Some(NS), "same")
            .unwrap_or_default();
        let parents = g["status"]["parents"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(parents.len(), 1, "{g}");
        assert_eq!(parents[0]["controllerName"], CONTROLLER);
        assert_eq!(parents[0]["conditions"][0]["type"], "Accepted");
        // The same-named HTTPRoute gets no entry from the GRPCRoute's outcome.
        let http = h
            .api
            .peek(Kind::HttpRoute, Some(NS), "same")
            .unwrap_or_default();
        assert_eq!(http["status"]["parents"], json!([]));
        assert_eq!(
            grpc_origin(&object_key(Some(NS), "grpcroute_same")),
            Some(object_key(Some(NS), "same"))
        );
        assert_eq!(grpc_origin(&object_key(Some(NS), "web")), None);
    }

    fn test_policy(max_routes: usize) -> ferrum_model::TenancyConfig {
        serde_json::from_value(json!({
            "tenants": [{"id": "acme", "hosts": ["acme.example.com"],
                         "gateways": ["apps/web"],
                         "budgets": {"maxRoutes": max_routes}}],
            "platformNamespaces": ["apps"]
        }))
        .expect("policy")
    }

    #[tokio::test]
    async fn fr17_policy_reaches_the_translator_and_follows_hot_reloads() {
        let mut h = start();
        let seen: Arc<Mutex<Vec<Option<usize>>>> = Arc::default();
        let (seen2, plan) = (seen.clone(), h.plan.clone());
        h.rec.translate_gateway = Arc::new(move |view, _k, o| {
            seen2
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(o.tenancy.as_ref().map(|t| t.tenants[0].budgets.max_routes));
            let p = plan.lock().unwrap_or_else(|e| e.into_inner()).clone();
            outcome_for(&p, view)
        });
        // without a policy handle the translator sees tenancy: None (v0.3)
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        assert_eq!(*seen.lock().unwrap_or_else(|e| e.into_inner()), vec![None]);
        // with a policy handle every translation sees the current policy
        let handle = Arc::new(crate::policy::PolicyHandle::new(
            test_policy(7),
            h.rec.metrics.clone(),
        ));
        h.rec.set_policy(handle.clone());
        h.rec.reconcile_gateway(&gw_key()).await.expect("second");
        let cm: k8s_openapi::api::core::v1::ConfigMap = serde_json::from_value(json!({
            "metadata": {"name": "p", "namespace": "ferrum-system"},
            "data": {"tenancy.yaml": "tenants: [{id: acme, hosts: [acme.example.com], gateways: ['apps/web'], budgets: {maxRoutes: 9}}]\nplatformNamespaces: [apps]\n"}
        }))
        .expect("cm");
        assert!(handle.apply(&cm, false));
        h.rec.reconcile_gateway(&gw_key()).await.expect("third");
        let seen = seen.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert_eq!(seen, vec![None, Some(7), Some(9)]);
    }

    #[tokio::test]
    async fn fr17_tenancy_reasons_are_written_to_route_status_and_counted() {
        let mut h = start();
        seed_route(&mut h, "r1", json!([]));
        let plan = h.plan.clone();
        set_plan(&h, |p| p.routes = vec!["r1".into()]);
        h.rec.translate_gateway = Arc::new(move |view, _k, _o| {
            let p = plan.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let mut out = outcome_for(&p, view);
            for r in &mut out.routes {
                r.parents[0].conditions[0] = cond("Accepted", false, "TenantQuotaExceeded");
                r.parents[0].conditions[1] = cond("ResolvedRefs", false, "RefNotPermitted");
            }
            out.tenant_excluded.insert("acme".into(), 1);
            out
        });
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        let r = h
            .api
            .peek(Kind::HttpRoute, Some(NS), "r1")
            .unwrap_or_default();
        let conds = &r["status"]["parents"][0]["conditions"];
        assert_eq!(conds[0]["reason"], "TenantQuotaExceeded");
        assert_eq!(conds[0]["status"], "False");
        assert_eq!(conds[1]["reason"], "RefNotPermitted");
        let rendered = h.rec.metrics.render();
        // metrics are only rendered while a policy is active
        assert!(!rendered.contains("ferrum_controller_tenant_excluded"));
        h.rec.metrics.set_tenancy_policy_loaded(true);
        let rendered = h.rec.metrics.render();
        assert!(
            rendered.contains("ferrum_controller_tenant_excluded{tenant=\"acme\"} 1"),
            "{rendered}"
        );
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
        set_plan(&h, |p| {
            p.owned = false;
            p.tls_secret = None;
        });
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

    // ---- hardening: fencing, whole-config validation, ACK trust, secret cache ----

    fn fenced_start(fence: &Arc<Fence>) -> H {
        let (stores, w) = Stores::new();
        let mut h = harness_with(
            Plan {
                owned: true,
                ports: vec![80],
                routes: vec![],
                tls_secret: None,
                cfg_routes: vec![],
                dup_listener: false,
                infra: Default::default(),
                ep: 1,
                asset: None,
                rl_misbind: false,
                jwt_bindings: Vec::new(),
            },
            Arc::new(FakeApi::new()),
            Arc::new(stores),
            w,
            Some(fence.clone()),
        );
        seed_gateway(&h);
        sync_gateway(&mut h);
        h
    }

    fn cfg_route(ns: &str, name: &str, host: &str, path: &str) -> ferrum_model::Route {
        ferrum_model::Route {
            id: format!("{ns}/{name}/r0m0/p80/{host}"),
            listener: "p80".into(),
            host: host.into(),
            path: Some(path.into()),
            upstream: "u".into(),
            ..Default::default()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_deposed_leader_issues_no_secret_status_or_provisioning_write() {
        let fence = Arc::new(Fence::new());
        let h = fenced_start(&fence);
        // never leader: nothing may be written
        let r = h.rec.handle(&Key::Gateway(gw_key())).await;
        assert!(
            matches!(r, Err(ReconcileError::Api(ref e)) if e.is_not_leader()),
            "{r:?}"
        );
        let writes: Vec<_> = h
            .api
            .calls()
            .into_iter()
            .filter(|(op, ..)| *op != "get")
            .collect();
        assert_eq!(writes, vec![]);

        // leader: the same reconcile works
        fence.grant(tokio::time::Instant::now() + std::time::Duration::from_secs(12));
        h.rec
            .handle(&Key::Gateway(gw_key()))
            .await
            .expect("leader reconciles");
        assert_eq!(secret_rev(&h), Some(1));

        // deposed (lease taken): every further reconcile is refused before any write
        fence.revoke();
        set_plan(&h, |p| p.ports = vec![80, 8080]);
        h.api.clear_calls();
        let r = h.rec.handle(&Key::Gateway(gw_key())).await;
        assert!(matches!(r, Err(ReconcileError::Api(ref e)) if e.is_not_leader()));
        assert!(
            h.api.calls().iter().all(|(op, ..)| *op == "get"),
            "{:?}",
            h.api.calls()
        );
        assert_eq!(secret_rev(&h), Some(1), "the Secret was not touched");
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_fence_lease_expiry_mid_reconcile_stops_before_the_secret_write() {
        let fence = Arc::new(Fence::new());
        let h = fenced_start(&fence);
        fence.grant(tokio::time::Instant::now() + std::time::Duration::from_secs(12));
        // the reconcile is slow (apiserver latency) and the window ends while it runs
        h.api.set_delay(std::time::Duration::from_secs(5));
        let r = h.rec.handle(&Key::Gateway(gw_key())).await;
        assert!(
            matches!(r, Err(ReconcileError::Api(ref e)) if e.is_not_leader()),
            "{r:?}"
        );
        // whatever was written before the window closed is bounded by it: no Secret revision
        // is written after expiry
        assert!(
            h.api
                .peek(Kind::Secret, Some(NS), &h.names.config_secret)
                .is_none()
                || secret_rev(&h) == Some(1)
        );
        let after: Vec<_> = h.api.calls();
        h.api.clear_calls();
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        assert_eq!(
            h.api.calls(),
            vec![],
            "nothing continues in the background ({after:?})"
        );
    }

    // Review finding 3: a conflicting route of one tenant is left out (Accepted=False) and does
    // not freeze the Gateway for everybody else.
    #[tokio::test]
    async fn fr16_review_conflicting_route_is_excluded_and_does_not_freeze_the_gateway() {
        let mut h = start();
        seed_route(&mut h, "web", json!([]));
        seed_route(&mut h, "evil", json!([]));
        seed_route(&mut h, "other", json!([]));
        set_plan(&h, |p| {
            p.routes = vec!["web".into(), "evil".into(), "other".into()];
            p.cfg_routes = vec![cfg_route(NS, "web", "x.example.com", "/api")];
        });
        h.rec.reconcile_gateway(&gw_key()).await.expect("good");
        echo(&mut h);
        assert_eq!(secret_rev(&h), Some(1));

        // another tenant's route collides on host+path: precedence conflict
        set_plan(&h, |p| {
            p.cfg_routes = vec![
                cfg_route(NS, "web", "x.example.com", "/api"),
                cfg_route(NS, "evil", "x.example.com", "/api"),
            ];
        });
        h.api.clear_calls();
        h.rec
            .reconcile_gateway(&gw_key())
            .await
            .expect("an excluded route is a status, not an error");
        // what is published equals the good config, so nothing is rewritten
        assert_eq!(h.api.count("replace", Kind::Secret), 0);
        assert_eq!(secret_rev(&h), Some(1));
        assert_ne!(programmed(&h)["reason"], "Invalid");
        let evil = h
            .api
            .peek(Kind::HttpRoute, Some(NS), "evil")
            .unwrap_or_default();
        let acc = &evil["status"]["parents"][0]["conditions"][0];
        assert_eq!(acc["type"], "Accepted");
        assert_eq!(acc["status"], "False");
        assert_eq!(acc["reason"], "UnsupportedValue");
        let web = h
            .api
            .peek(Kind::HttpRoute, Some(NS), "web")
            .unwrap_or_default();
        assert_eq!(
            web["status"]["parents"][0]["conditions"][0]["status"],
            "True"
        );

        // a third tenant's new route is still published while the conflict persists
        set_plan(&h, |p| {
            p.cfg_routes = vec![
                cfg_route(NS, "web", "x.example.com", "/api"),
                cfg_route(NS, "evil", "x.example.com", "/api"),
                cfg_route(NS, "other", "y.example.com", "/"),
            ];
        });
        for r in ["web", "evil", "other"] {
            let cur = h
                .api
                .peek(Kind::HttpRoute, Some(NS), r)
                .map(|v| v["status"]["parents"].clone())
                .unwrap_or_default();
            seed_route(&mut h, r, cur);
        }
        sync_gateway(&mut h);
        echo(&mut h);
        h.rec.reconcile_gateway(&gw_key()).await.expect("other");
        assert_eq!(secret_rev(&h), Some(2), "other tenants keep flowing");
        let v = h
            .api
            .peek(Kind::Secret, Some(NS), &h.names.config_secret)
            .unwrap_or_default();
        let d = decode_secret(&raw_data(&v)).expect("decodes");
        let cfg: ferrum_model::Config = serde_json::from_slice(&d.config_json).expect("config");
        let ids: Vec<&str> = cfg.routes.iter().map(|r| r.id.as_str()).collect();
        assert!(
            ids.iter().any(|i| i.starts_with(&format!("{NS}/web/"))),
            "{ids:?}"
        );
        assert!(
            ids.iter().any(|i| i.starts_with(&format!("{NS}/other/"))),
            "{ids:?}"
        );
        assert!(
            !ids.iter().any(|i| i.starts_with(&format!("{NS}/evil/"))),
            "{ids:?}"
        );
    }

    // An error that no route is to blame for still keeps the last good Secret serving.
    #[tokio::test]
    async fn fr16_review_unattributable_invalid_config_keeps_last_good_secret() {
        let mut h = start();
        set_plan(&h, |p| {
            p.cfg_routes = vec![cfg_route(NS, "web", "x.example.com", "/api")];
        });
        h.rec.reconcile_gateway(&gw_key()).await.expect("good");
        echo(&mut h);
        assert_eq!(secret_rev(&h), Some(1));
        set_plan(&h, |p| p.dup_listener = true);
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("status");
        assert_eq!(h.api.count("replace", Kind::Secret), 0);
        assert_eq!(secret_rev(&h), Some(1));
        let p = programmed(&h);
        assert_eq!(
            (p["status"].clone(), p["reason"].clone()),
            (json!("False"), json!("Invalid"))
        );
    }

    // DNS automation reads the address: it stays while the last good revision serves behind it.
    #[tokio::test]
    async fn fr16_refused_config_keeps_the_address_of_the_serving_gateway() {
        let mut h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("good");
        echo(&mut h);
        let address = gw_status(&h)["addresses"][0]["value"].clone();
        assert!(address.is_string(), "{address}");
        set_plan(&h, |p| p.dup_listener = true);
        h.rec.reconcile_gateway(&gw_key()).await.expect("status");
        assert_eq!(programmed(&h)["reason"], "Invalid");
        assert_eq!(gw_status(&h)["addresses"][0]["value"], address);
    }

    /// However many route objects are invalid, they alone are left out.
    #[test]
    fn fr16_any_number_of_invalid_routes_is_left_out() {
        let mut config = config_for(&[80]);
        config.upstreams = vec![ferrum_model::Upstream {
            id: "u".into(),
            dynamic: true,
            ..Default::default()
        }];
        config
            .routes
            .push(cfg_route(NS, "good", "good.example.com", "/"));
        for i in 0..500 {
            let mut bad = cfg_route(NS, &format!("bad{i}"), "x.example.com", &format!("/{i}"));
            match i % 3 {
                0 => bad.host = "*.10.0.0.1".into(),
                1 => bad.path = Some("no-slash".into()),
                _ => bad.upstream = "missing".into(),
            }
            config.routes.push(bad);
        }
        let (kept, excluded) = filter_invalid_routes(&config).expect("publishable");
        assert_eq!(kept.routes.len(), 1);
        assert_eq!(excluded.len(), 500);
        assert!(!excluded.contains_key(&object_key(Some(NS), "good")));
        assert!(excluded.values().all(|why| !why.is_empty()));
    }

    /// An error in an upstream is one of the routes that use it.
    #[test]
    fn fr16_an_invalid_upstream_leaves_out_its_routes_only() {
        let mut config = config_for(&[80]);
        let upstream = |id: &str, dynamic| ferrum_model::Upstream {
            id: id.into(),
            dynamic,
            ..Default::default()
        };
        // Without endpoints an upstream must be dynamic.
        config.upstreams = vec![upstream("u", true), upstream("broken", false)];
        config.routes = vec![cfg_route(NS, "good", "a.example.com", "/")];
        for name in ["r1", "r2"] {
            let mut route = cfg_route(NS, name, &format!("{name}.example.com"), "/");
            route.upstream = "broken".into();
            config.routes.push(route);
        }
        let (kept, excluded) = filter_invalid_routes(&config).expect("publishable");
        assert_eq!(kept.routes.len(), 1);
        assert_eq!(kept.upstreams.len(), 1);
        let names: Vec<&str> = excluded.keys().map(|k| k.name.as_str()).collect();
        assert_eq!(names, ["r1", "r2"]);
    }

    // The gauge tells an enforced JWT policy from one the published config does not carry.
    #[tokio::test]
    async fn fr12_jwt_targets_follow_what_is_published() {
        let policy = crate::jwt_policy::parse_policy(&crate::jwt_policy::tests::document());
        let policy = Arc::new(policy.expect("policy"));
        let mut h = start();
        h.rec.metrics.set_jwt_policy(Some(policy.target_count()));
        h.rec.opts.jwt = Some(policy);
        set_plan(&h, |p| {
            p.cfg_routes = vec![cfg_route(NS, "web", "x.example.com", "/api")];
            p.jwt_bindings = vec![ferrum_gwapi::JwtBinding {
                target: 0,
                route: object_key(Some(NS), "web"),
                emitted: true,
            }];
        });
        // active | refused | not_applied | unmatched
        h.rec.reconcile_gateway(&gw_key()).await.expect("good");
        assert_eq!(h.rec.metrics.jwt_target_counts(), Some([1, 0, 0, 1]));
        // a config that cannot be published: the last good revision serves on
        echo(&mut h);
        set_plan(&h, |p| p.dup_listener = true);
        sync_gateway(&mut h);
        h.rec.reconcile_gateway(&gw_key()).await.expect("status");
        assert_eq!(h.rec.metrics.jwt_target_counts(), Some([0, 0, 1, 1]));
        // the bound route is the invalid one: left out, so refused
        set_plan(&h, |p| {
            p.dup_listener = false;
            p.cfg_routes[0].path = Some("no-slash".into());
        });
        sync_gateway(&mut h);
        h.rec.reconcile_gateway(&gw_key()).await.expect("left out");
        assert_eq!(h.rec.metrics.jwt_target_counts(), Some([0, 1, 0, 1]));
        // the Gateway stops being ours
        set_plan(&h, |p| p.owned = false);
        sync_gateway(&mut h);
        h.rec.reconcile_gateway(&gw_key()).await.expect("released");
        assert_eq!(h.rec.metrics.jwt_target_counts(), Some([0, 0, 0, 2]));
    }

    #[tokio::test]
    async fn fr16_validate_whole_config_invalid_first_config_writes_no_secret_and_no_deployment() {
        let h = start();
        set_plan(&h, |p| p.dup_listener = true);
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        assert!(
            h.api
                .peek(Kind::Secret, Some(NS), &h.names.config_secret)
                .is_none()
        );
        assert!(
            h.api
                .peek(Kind::Deployment, Some(NS), &h.names.deployment)
                .is_none()
        );
        assert_eq!(programmed(&h)["reason"], "Invalid");
    }

    #[tokio::test]
    async fn fr16_ack_spoof_foreign_ack_cannot_fake_programmed_or_bump_revisions() {
        let mut h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        echo(&mut h);
        seed_pod(&mut h, "p1", true);
        seed_pod(&mut h, "p2", true);
        // p1 (compromised) fabricates records under p2's key with a guessed uid, a record for a
        // pod that does not exist and an absurd revision; its own record is honest but old
        seed_acks(
            &mut h,
            &[
                (
                    "p2",
                    ack_json("uid-guess", 1, 1, "applied", &current_hash()),
                ),
                (
                    "ghost",
                    ack_json("uid-ghost", 1, 1, "applied", &current_hash()),
                ),
                ("p1", ack_json("uid-p1", 0, 0, "rejected", &current_hash())),
            ],
        );
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        let p = programmed(&h);
        assert_eq!(
            p["status"], "False",
            "spoofed ACKs must not program the Gateway: {p}"
        );
        // foreign keys are pruned from the ConfigMap
        let cm = h
            .api
            .peek(Kind::ConfigMap, Some(NS), &h.names.status_configmap)
            .unwrap_or_default();
        assert!(cm["data"].get("ghost").is_none_or(|v| v.is_null()));
        assert!(cm["data"].get("p2").is_none_or(|v| v.is_null()));
        // a pod whose record names another generation of the Deployment is not believed either
        seed_acks(
            &mut h,
            &[(
                "p1",
                ack_json("uid-p1", 1, 1, "applied", "some-other-listener-hash"),
            )],
        );
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        assert_eq!(programmed(&h)["status"], "False");
        // the honest record of the right pod, uid and generation programs it
        seed_acks(
            &mut h,
            &[("p1", ack_json("uid-p1", 1, 1, "applied", &current_hash()))],
        );
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        assert_eq!(programmed(&h)["status"], "True");
    }

    #[tokio::test]
    async fn fr16_ack_spoof_hostile_revision_does_not_discard_honest_acks() {
        let mut h = start();
        seed_pod(&mut h, "good", true);
        seed_pod(&mut h, "evil", true);
        seed_acks(
            &mut h,
            &[
                (
                    "good",
                    ack_json("uid-good", 7, 7, "applied", &current_hash()),
                ),
                (
                    "evil",
                    ack_json("uid-evil", u64::MAX, u64::MAX, "applied", &current_hash()),
                ),
            ],
        );
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        // restart case: the honest ACK still lifts the revision past 7, the hostile one is clamped
        assert_eq!(secret_rev(&h), Some(8));
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_secret_cache_evicted_when_no_gateway_references_it() {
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
        h.rec.reconcile_gateway(&gw_key()).await.expect("with tls");
        assert_eq!(h.rec.secret_cache.len(), 1);
        echo(&mut h);

        // still referenced: kept, even long after the grace period
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        assert_eq!(h.rec.sweep_secrets(), 0);
        assert_eq!(h.rec.secret_cache.len(), 1);

        // the listener stops referencing it: the very next reconcile drops the key bytes
        set_plan(&h, |p| p.tls_secret = None);
        h.rec
            .reconcile_gateway(&gw_key())
            .await
            .expect("without tls");
        assert_eq!(h.rec.secret_cache.len(), 0, "key material evicted");
    }

    #[tokio::test(start_paused = true)]
    async fn fr16_secret_cache_evicted_when_the_gateway_goes_away() {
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
        put(
            &mut h.w.secrets,
            obj(json!({"metadata": {"namespace": NS, "name": "tls", "resourceVersion": "1"}})),
        );
        set_plan(&h, |p| p.tls_secret = Some(tls.clone()));
        h.rec.reconcile_gateway(&gw_key()).await.expect("with tls");
        assert_eq!(h.rec.secret_cache.len(), 1);
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        // the Gateway stops being ours
        set_plan(&h, |p| {
            p.owned = false;
            p.tls_secret = None;
        });
        h.rec.reconcile_gateway(&gw_key()).await.expect("release");
        assert_eq!(h.rec.secret_cache.len(), 0);
    }

    // ---- F-032: per-route overflow instead of whole-Gateway NACK -------------------------

    fn seed_route_at(h: &mut H, name: &str, ts: &str) {
        seed_route_uid(h, name, ts, &format!("uid-{name}"));
    }

    fn seed_route_uid(h: &mut H, name: &str, ts: &str, uid: &str) {
        let cur = h
            .api
            .peek(Kind::HttpRoute, Some(NS), name)
            .map(|v| v["status"]["parents"].clone())
            .unwrap_or(json!([]));
        seed_route(h, name, cur);
        let rv = h
            .api
            .peek(Kind::HttpRoute, Some(NS), name)
            .map(|v| v["metadata"]["resourceVersion"].clone())
            .unwrap_or_default();
        put(
            &mut h.w.routes,
            obj(json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                "metadata": {"namespace": NS, "name": name, "generation": 1, "uid": uid,
                    "resourceVersion": rv, "creationTimestamp": ts},
                "spec": {"parentRefs": [{"name": GW}]},
                "status": {"parents": h.api.peek(Kind::HttpRoute, Some(NS), name)
                    .map(|v| v["status"]["parents"].clone()).unwrap_or(json!([]))}
            })),
        );
    }

    const TS: [(&str, &str); 7] = [
        // same second as "b", sorts before it by name
        ("a0", "2026-01-03T00:00:00Z"),
        ("bulk", "2026-01-01T00:00:00Z"),
        ("a", "2026-01-02T00:00:00Z"),
        ("b", "2026-01-03T00:00:00Z"),
        ("c", "2026-01-04T00:00:00Z"),
        ("d", "2026-01-05T00:00:00Z"),
        ("old", "2025-12-31T00:00:00Z"),
    ];

    /// Refreshes the informer copies of the fixture routes after the controller wrote statuses.
    fn resync(h: &mut H) {
        for (n, ts) in TS {
            if h.api.peek(Kind::HttpRoute, Some(NS), n).is_some() {
                seed_route_at(h, n, ts);
            }
        }
        sync_gateway(h);
        echo(h);
    }

    /// `n` compiled routes of the HTTPRoute `name`, each on its own host.
    fn bulk_routes(name: &str, n: usize) -> Vec<ferrum_model::Route> {
        (0..n)
            .map(|i| {
                let host = format!("h{i}-{name}.example.com");
                ferrum_model::Route {
                    id: format!("{NS}/{name}/r{i}m0/p80/{host}"),
                    listener: "p80".into(),
                    host,
                    path: Some("/".into()),
                    upstream: "u".into(),
                    ..Default::default()
                }
            })
            .collect()
    }

    fn published(h: &H) -> ferrum_model::Config {
        let v = h
            .api
            .peek(Kind::Secret, Some(NS), &h.names.config_secret)
            .unwrap_or_default();
        let d = decode_secret(&raw_data(&v)).expect("decodes");
        serde_json::from_slice(&d.config_json).expect("config")
    }

    fn published_objects(h: &H) -> BTreeSet<String> {
        published(h)
            .routes
            .iter()
            .filter_map(|r| validate::route_key(r).map(|k| k.name))
            .collect()
    }

    fn accepted_of(h: &H, name: &str) -> Value {
        h.api
            .peek(Kind::HttpRoute, Some(NS), name)
            .map(|v| v["status"]["parents"][0]["conditions"][0].clone())
            .unwrap_or_default()
    }

    const BULK: usize = ferrum_config::MAX_ROUTES - 2;

    /// Overflow fixture: `bulk` (oldest, MAX_ROUTES - 2 routes), `a`, `b`, then the newest `c`.
    fn overflow_start() -> H {
        let mut h = start();
        seed_route_at(&mut h, "bulk", "2026-01-01T00:00:00Z");
        seed_route_at(&mut h, "a", "2026-01-02T00:00:00Z");
        seed_route_at(&mut h, "b", "2026-01-03T00:00:00Z");
        seed_route_at(&mut h, "c", "2026-01-04T00:00:00Z");
        set_plan(&h, |p| {
            p.routes = ["bulk", "a", "b", "c"].map(String::from).to_vec();
            let mut r = bulk_routes("bulk", BULK);
            for n in ["a", "b", "c"] {
                r.extend(bulk_routes(n, 1));
            }
            p.cfg_routes = r;
        });
        h
    }

    #[tokio::test]
    async fn f032_route_count_overflow_publishes_the_oldest_and_reports_the_rest() {
        let mut h = overflow_start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        assert_eq!(secret_rev(&h), Some(1), "published, not NACKed");
        let cfg = published(&h);
        assert_eq!(cfg.routes.len(), ferrum_config::MAX_ROUTES);
        assert_eq!(
            published_objects(&h),
            ["bulk", "a", "b"].map(String::from).into()
        );
        // the excluded route object: Accepted=False with a reason and a message naming the limit
        let c = accepted_of(&h, "c");
        assert_eq!(c["status"], "False");
        assert_eq!(c["reason"], REASON_ROUTE_LIMIT);
        let msg = c["message"].as_str().unwrap_or("");
        assert!(msg.contains("10000 routes"), "{msg}");
        assert!(msg.contains("oldest first"), "{msg}");
        assert_eq!(accepted_of(&h, "b")["status"], "True");
        assert_eq!(accepted_of(&h, "bulk")["status"], "True");
        // Gateway-level visibility and the counter
        let p = programmed(&h);
        assert!(
            p["message"]
                .as_str()
                .unwrap_or("")
                .contains("1 route(s) were left out"),
            "{p}"
        );
        assert_eq!(
            h.rec.route_overflow(),
            BTreeMap::from([(format!("{NS}/{GW}"), 1)])
        );
    }

    #[tokio::test]
    async fn f032_a_newer_route_never_evicts_an_established_one() {
        let mut h = overflow_start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        let before = published_objects(&h);

        // another, newer route appears: published set and revision stay put
        resync(&mut h);
        seed_route_at(&mut h, "d", "2026-01-05T00:00:00Z");
        set_plan(&h, |p| {
            p.routes.push("d".into());
            p.cfg_routes.extend(bulk_routes("d", 1));
        });
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        assert_eq!(h.api.count("replace", Kind::Secret), 0, "nothing rewritten");
        assert_eq!(secret_rev(&h), Some(1));
        assert_eq!(published_objects(&h), before);
        assert_eq!(accepted_of(&h, "d")["reason"], REASON_ROUTE_LIMIT);
        assert_eq!(
            h.rec.route_overflow(),
            BTreeMap::from([(format!("{NS}/{GW}"), 2)])
        );

        // an OLDER newcomer no longer takes precedence: admitted routes are sticky (F-036)
        resync(&mut h);
        seed_route_at(&mut h, "old", "2025-12-31T00:00:00Z");
        set_plan(&h, |p| {
            p.routes.push("old".into());
            p.cfg_routes.extend(bulk_routes("old", 1));
        });
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        assert_eq!(h.api.count("replace", Kind::Secret), 0, "nothing rewritten");
        assert_eq!(secret_rev(&h), Some(1));
        assert_eq!(published_objects(&h), before);
        assert_eq!(accepted_of(&h, "old")["reason"], REASON_ROUTE_LIMIT);
        assert_eq!(accepted_of(&h, "b")["status"], "True");

        // removing routes frees the room: everything is published again
        resync(&mut h);
        set_plan(&h, |p| {
            p.routes = vec!["bulk".into(), "a".into(), "b".into()];
            p.cfg_routes = {
                let mut r = bulk_routes("bulk", BULK);
                r.extend(bulk_routes("a", 1));
                r.extend(bulk_routes("b", 1));
                r
            };
        });
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        assert_eq!(h.rec.route_overflow(), BTreeMap::new());
    }

    #[tokio::test]
    async fn f032_endpoint_change_of_an_included_route_publishes_while_routes_are_excluded() {
        let mut h = overflow_start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        assert_eq!(secret_rev(&h), Some(1));
        set_plan(&h, |p| p.ep = 9);
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        assert_eq!(secret_rev(&h), Some(2), "the endpoint update flows");
        let cfg = published(&h);
        assert_eq!(cfg.routes.len(), ferrum_config::MAX_ROUTES);
        assert_eq!(
            cfg.upstreams[0].endpoints[0].address.ip().to_string(),
            "10.0.0.9"
        );
        assert_eq!(accepted_of(&h, "c")["reason"], REASON_ROUTE_LIMIT);
    }

    #[tokio::test]
    async fn f032_overflow_with_a_genuinely_invalid_config_keeps_the_last_good_secret() {
        let mut h = overflow_start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        set_plan(&h, |p| p.dup_listener = true);
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("status");
        assert_eq!(h.api.count("replace", Kind::Secret), 0);
        assert_eq!(secret_rev(&h), Some(1));
        let p = programmed(&h);
        assert_eq!(p["reason"], "Invalid");
        assert_eq!(h.rec.route_overflow(), BTreeMap::new());
    }

    /// Incompressible text of `n` bytes (hex of an xorshift stream).
    fn noise(seed: u64, n: usize) -> String {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut out = String::with_capacity(n + 16);
        while out.len() < n {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.push_str(&format!("{x:016x}"));
        }
        out.truncate(n);
        out
    }

    #[tokio::test]
    async fn f032_secret_byte_cap_keeps_the_largest_oldest_prefix() {
        let mut h = start();
        let names: Vec<String> = (0..12).map(|i| format!("big{i:02}")).collect();
        for (i, n) in names.iter().enumerate() {
            seed_route_at(&mut h, n, &format!("2026-01-{:02}T00:00:00Z", i + 1));
        }
        // each object carries 400 KB of hex noise (>= 200 KB gzipped under any zlib backend, which differs between per-crate and workspace feature unification): 12 of them exceed 1 MB
        set_plan(&h, |p| {
            p.routes = names.clone();
            p.cfg_routes = names
                .iter()
                .enumerate()
                .map(|(i, n)| {
                    let mut r = bulk_routes(n, 1).remove(0);
                    r.id = format!("{}/{}", r.id, noise(i as u64 + 1, 400_000));
                    r
                })
                .collect();
        });
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        assert_eq!(secret_rev(&h), Some(1), "published, not NACKed");
        let kept = published_objects(&h);
        assert!(kept.len() < names.len() && !kept.is_empty(), "{kept:?}");
        // a strict prefix of the oldest-first order
        let prefix: BTreeSet<String> = names[..kept.len()].iter().cloned().collect();
        assert_eq!(kept, prefix);
        let v = h
            .api
            .peek(Kind::Secret, Some(NS), &h.names.config_secret)
            .unwrap_or_default();
        assert!(
            raw_data(&v).values().map(Vec::len).sum::<usize>()
                <= ferrum_k8s_contract::MAX_SECRET_BYTES
        );
        // and it is the LARGEST such prefix: one more object would not fit
        let one_more = {
            let gw = gw_key();
            let est = Established::fixed(&gw, BTreeSet::new());
            let (order, _) = h.rec.publication_order(&est, &outcome_cfg(&h));
            keep_first(&outcome_cfg(&h), &order, kept.len() + 1)
        };
        assert!(
            matches!(
                h.rec
                    .cap_secret_bytes(&Established::fixed(&gw_key(), BTreeSet::new()), one_more, &[])
                    .map(|r| r.map(|(_, e)| e.len())),
                Ok(Ok(n)) if n > 0
            ),
            "one more object must not fit"
        );
        let last_out = &names[kept.len()];
        let acc = accepted_of(&h, last_out);
        assert_eq!(acc["reason"], REASON_ROUTE_LIMIT);
        assert!(acc["message"].as_str().unwrap_or("").contains("size limit"));
        assert_eq!(
            h.rec.route_overflow()[&format!("{NS}/{GW}")],
            names.len() - kept.len()
        );
        // a stable second pass publishes nothing new
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("again");
        assert_eq!(h.api.count("replace", Kind::Secret), 0);
    }

    // ---- F-036: sticky route admission ---------------------------------------------------

    /// Publishes `overflow_start` (bulk, a, b admitted; c left out) and refreshes the informers.
    async fn published_overflow() -> H {
        let mut h = overflow_start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        resync(&mut h);
        assert_eq!(secret_rev(&h), Some(1));
        assert_eq!(
            published_objects(&h),
            ["bulk", "a", "b"].map(String::from).into()
        );
        h
    }

    fn forget_in_memory_state(h: &H) {
        h.rec
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    #[tokio::test]
    async fn f036_same_second_tie_cannot_evict_an_admitted_route() {
        let mut h = published_overflow().await;
        // "a0" is created in the same second as the boundary route "b" and sorts before it
        seed_route_at(&mut h, "a0", "2026-01-03T00:00:00Z");
        set_plan(&h, |p| {
            p.routes.push("a0".into());
            p.cfg_routes.extend(bulk_routes("a0", 1));
        });
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        assert_eq!(h.api.count("replace", Kind::Secret), 0, "nothing rewritten");
        assert_eq!(
            published_objects(&h),
            ["bulk", "a", "b"].map(String::from).into()
        );
        assert_eq!(accepted_of(&h, "a0")["reason"], REASON_ROUTE_LIMIT);
        assert_eq!(accepted_of(&h, "b")["status"], "True");
    }

    #[tokio::test]
    async fn f036_restart_recovery_keeps_the_same_set_from_route_status() {
        let mut h = published_overflow().await;
        // an older newcomer and a same-second newcomer, and the controller forgot everything
        seed_route_at(&mut h, "old", "2025-12-31T00:00:00Z");
        seed_route_at(&mut h, "a0", "2026-01-03T00:00:00Z");
        set_plan(&h, |p| {
            p.routes.push("old".into());
            p.routes.push("a0".into());
            p.cfg_routes.extend(bulk_routes("old", 1));
            p.cfg_routes.extend(bulk_routes("a0", 1));
        });
        forget_in_memory_state(&h);
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        assert_eq!(h.api.count("replace", Kind::Secret), 0, "no reshuffle");
        assert_eq!(secret_rev(&h), Some(1));
        assert_eq!(
            published_objects(&h),
            ["bulk", "a", "b"].map(String::from).into()
        );
        assert_eq!(accepted_of(&h, "old")["reason"], REASON_ROUTE_LIMIT);
        assert_eq!(accepted_of(&h, "a0")["reason"], REASON_ROUTE_LIMIT);
        assert_eq!(accepted_of(&h, "c")["reason"], REASON_ROUTE_LIMIT);
    }

    #[tokio::test]
    async fn f036_deleted_and_recreated_route_is_a_newcomer() {
        let mut h = published_overflow().await;
        // "a" is deleted and recreated (new uid, no status, new timestamp) before the next pass
        h.api.put(
            Kind::HttpRoute,
            Some(NS),
            "a",
            json!({"metadata": {"namespace": NS, "generation": 1}, "spec": {}, "status": {"parents": []}}),
        );
        seed_route_uid(&mut h, "a", "2026-01-06T00:00:00Z", "uid-a-recreated");
        // the demotion is applied when the Gateway's config is next recomputed (here: an
        // endpoint change); an identical config keeps the published set as is
        set_plan(&h, |p| p.ep = 9);
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        // "bulk" and "b" keep their slots; "c" (older than the recreated "a") takes the free one
        assert_eq!(
            published_objects(&h),
            ["bulk", "b", "c"].map(String::from).into()
        );
        assert_eq!(accepted_of(&h, "a")["reason"], REASON_ROUTE_LIMIT);
        assert_eq!(accepted_of(&h, "c")["status"], "True");
    }

    #[tokio::test]
    async fn f036_invalid_routes_do_not_consume_slots() {
        let mut h = overflow_start();
        // "b" collides with "a" on host and path: invalid, and it sits inside the oldest prefix
        set_plan(&h, |p| {
            let mut bad = bulk_routes("b", 1).remove(0);
            bad.host = "h0-a.example.com".into();
            bad.id = format!("{NS}/b/r0m0/p80/h0-a.example.com");
            for r in &mut p.cfg_routes {
                if r.id.starts_with(&format!("{NS}/b/")) {
                    *r = bad.clone();
                }
            }
        });
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        assert_eq!(secret_rev(&h), Some(1));
        // the slot "b" would have used goes to "c"
        assert_eq!(
            published_objects(&h),
            ["bulk", "a", "c"].map(String::from).into()
        );
        assert_eq!(published(&h).routes.len(), ferrum_config::MAX_ROUTES);
        assert_eq!(accepted_of(&h, "b")["reason"], "UnsupportedValue");
        assert_eq!(accepted_of(&h, "c")["status"], "True");
        assert_eq!(h.rec.route_overflow(), BTreeMap::new());
    }

    #[tokio::test]
    async fn f036_growing_admitted_route_stays_and_the_newest_admitted_is_shed() {
        let mut h = published_overflow().await;
        // "a" (admitted) grows by one compiled route: the whole no longer fits
        set_plan(&h, |p| {
            p.cfg_routes.extend(bulk_routes("a", 2).split_off(1));
        });
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        assert_eq!(secret_rev(&h), Some(2));
        assert_eq!(
            published_objects(&h),
            ["bulk", "a"].map(String::from).into()
        );
        assert_eq!(published(&h).routes.len(), ferrum_config::MAX_ROUTES);
        assert_eq!(accepted_of(&h, "a")["status"], "True");
        assert_eq!(accepted_of(&h, "b")["reason"], REASON_ROUTE_LIMIT);
        assert_eq!(accepted_of(&h, "c")["reason"], REASON_ROUTE_LIMIT);
    }

    #[tokio::test]
    async fn f036_endpoint_update_flows_after_a_restart_with_a_tie_newcomer() {
        let mut h = published_overflow().await;
        seed_route_at(&mut h, "a0", "2026-01-03T00:00:00Z");
        set_plan(&h, |p| {
            p.ep = 9;
            p.routes.push("a0".into());
            p.cfg_routes.extend(bulk_routes("a0", 1));
        });
        forget_in_memory_state(&h);
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        assert_eq!(secret_rev(&h), Some(2));
        assert_eq!(
            published_objects(&h),
            ["bulk", "a", "b"].map(String::from).into()
        );
        assert_eq!(
            published(&h).upstreams[0].endpoints[0]
                .address
                .ip()
                .to_string(),
            "10.0.0.9"
        );
    }

    #[tokio::test]
    async fn f036_byte_cap_keeps_the_admitted_set_when_an_older_newcomer_arrives() {
        let mut h = start();
        let names: Vec<String> = (0..12).map(|i| format!("big{i:02}")).collect();
        for (i, n) in names.iter().enumerate() {
            seed_route_at(&mut h, n, &format!("2026-01-{:02}T00:00:00Z", i + 2));
        }
        let big = |i: usize, n: &str| {
            let mut r = bulk_routes(n, 1).remove(0);
            r.id = format!("{}/{}", r.id, noise(i as u64 + 1, 400_000));
            r
        };
        set_plan(&h, |p| {
            p.routes = names.clone();
            p.cfg_routes = names.iter().enumerate().map(|(i, n)| big(i, n)).collect();
        });
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        let kept = published_objects(&h);
        assert!(kept.len() < names.len() && !kept.is_empty(), "{kept:?}");
        for (i, n) in names.iter().enumerate() {
            seed_route_at(&mut h, n, &format!("2026-01-{:02}T00:00:00Z", i + 2));
        }
        // an OLDER object arrives; the controller restarted (status is the only memory)
        seed_route_at(&mut h, "bigold", "2025-12-01T00:00:00Z");
        set_plan(&h, |p| {
            p.routes.push("bigold".into());
            p.cfg_routes.push(big(99, "bigold"));
        });
        forget_in_memory_state(&h);
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("again");
        assert_eq!(h.api.count("replace", Kind::Secret), 0, "no reshuffle");
        assert_eq!(published_objects(&h), kept);
        assert_eq!(accepted_of(&h, "bigold")["reason"], REASON_ROUTE_LIMIT);
    }

    /// The published Secret is durable; the route status may not be written yet (a leader change
    /// between the Secret publish and the status write, review finding 15.7 #4).
    fn blank_status(h: &mut H, names: &[&str]) {
        for n in names {
            h.api.put(
                Kind::HttpRoute,
                Some(NS),
                n,
                json!({"metadata": {"namespace": NS, "generation": 1}, "spec": {}, "status": {"parents": []}}),
            );
        }
        resync(h);
    }

    #[tokio::test]
    async fn f044_leader_change_before_status_write_keeps_the_published_routes() {
        let mut h = published_overflow().await;
        // the old leader published the Secret but died before writing any route status
        blank_status(&mut h, &["bulk", "a", "b"]);
        seed_route_at(&mut h, "old", "2025-12-31T00:00:00Z");
        set_plan(&h, |p| {
            p.routes.push("old".into());
            p.cfg_routes.extend(bulk_routes("old", 1));
        });
        forget_in_memory_state(&h);
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        assert_eq!(h.api.count("replace", Kind::Secret), 0, "no reshuffle");
        assert_eq!(
            published_objects(&h),
            ["bulk", "a", "b"].map(String::from).into(),
            "an older newcomer must not evict a published route"
        );
        assert_eq!(accepted_of(&h, "old")["reason"], REASON_ROUTE_LIMIT);
        assert_eq!(accepted_of(&h, "b")["status"], "True");
    }

    #[tokio::test]
    async fn f044_published_route_recreated_while_the_leader_runs_is_still_a_newcomer() {
        // the published-Secret fallback applies only to a process with no memory of the Gateway:
        // with memory, identity stays namespace/name + uid (F-036)
        let mut h = published_overflow().await;
        h.api.put(
            Kind::HttpRoute,
            Some(NS),
            "a",
            json!({"metadata": {"namespace": NS, "generation": 1}, "spec": {}, "status": {"parents": []}}),
        );
        seed_route_uid(&mut h, "a", "2026-01-06T00:00:00Z", "uid-a-recreated");
        set_plan(&h, |p| p.ep = 9);
        h.rec.reconcile_gateway(&gw_key()).await.expect("reconcile");
        echo(&mut h);
        assert_eq!(
            published_objects(&h),
            ["bulk", "b", "c"].map(String::from).into()
        );
    }

    #[tokio::test]
    async fn f044_unattributable_invalid_config_at_the_cap_leaves_no_accepted_true_on_unpublished_routes()
     {
        let mut h = published_overflow().await;
        assert_eq!(accepted_of(&h, "c")["reason"], REASON_ROUTE_LIMIT);
        set_plan(&h, |p| p.dup_listener = true);
        h.api.clear_calls();
        h.rec.reconcile_gateway(&gw_key()).await.expect("status");
        assert_eq!(h.api.count("replace", Kind::Secret), 0);
        // "c" is not in the last good Secret: it must not read Accepted=True
        assert_eq!(accepted_of(&h, "c")["status"], "False");
        // the published routes keep serving and keep Accepted=True
        for n in ["bulk", "a", "b"] {
            assert_eq!(accepted_of(&h, n)["status"], "True", "{n}");
        }
        // once the config is valid again nothing was reshuffled by the interim status
        set_plan(&h, |p| p.dup_listener = false);
        seed_route_at(&mut h, "old", "2025-12-31T00:00:00Z");
        set_plan(&h, |p| {
            p.routes.push("old".into());
            p.cfg_routes.extend(bulk_routes("old", 1));
        });
        resync(&mut h);
        forget_in_memory_state(&h);
        h.rec
            .reconcile_gateway(&gw_key())
            .await
            .expect("valid again");
        assert_eq!(
            published_objects(&h),
            ["bulk", "a", "b"].map(String::from).into()
        );
    }

    #[tokio::test]
    async fn fr16_image_pull_secrets_reach_the_data_plane_pods() {
        let mut h = start();
        let pod_spec = |h: &H| {
            let dep = h
                .api
                .peek(Kind::Deployment, Some(NS), &h.names.deployment)
                .unwrap_or_default();
            dep["spec"]["template"]["spec"].clone()
        };
        h.rec.reconcile_gateway(&gw_key()).await.expect("default");
        assert!(
            pod_spec(&h).get("imagePullSecrets").is_none(),
            "an upgrade must not roll the pods of an installation without pull Secrets"
        );
        h.rec.settings.image_pull_secrets = vec!["regcred".into(), "second".into()];
        h.rec
            .reconcile_gateway(&gw_key())
            .await
            .expect("configured");
        assert_eq!(
            pod_spec(&h)["imagePullSecrets"],
            json!([{"name": "regcred"}, {"name": "second"}])
        );
    }

    #[tokio::test]
    async fn fr16_configured_data_plane_resources_reach_the_deployment_via_settings() {
        let mut h = start();
        h.rec.reconcile_gateway(&gw_key()).await.expect("default");
        let dep = h
            .api
            .peek(Kind::Deployment, Some(NS), &h.names.deployment)
            .unwrap_or_default();
        assert_eq!(
            dep["spec"]["template"]["spec"]["containers"][0]["resources"],
            provision::default_data_plane_resources()
        );
        h.rec.settings.data_plane_resources =
            Some(json!({"requests": {"cpu": "50m", "memory": "128Mi"}}));
        h.rec
            .reconcile_gateway(&gw_key())
            .await
            .expect("configured");
        let dep = h
            .api
            .peek(Kind::Deployment, Some(NS), &h.names.deployment)
            .unwrap_or_default();
        assert_eq!(
            dep["spec"]["template"]["spec"]["containers"][0]["resources"]["requests"]["cpu"],
            "50m"
        );
    }

    // ---- hot-spot timing harness (run manually, see docs/benchmarks/k8s-scale.md) ---------

    /// Seeds `n` routes (one compiled route each) and times `reconcile_gateway`: the first pass
    /// (translate output, validate, encode, write statuses) and a steady second pass. Run with
    /// `cargo test -p ferrum-controller --all-features --release --lib f036_hotspot -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "timing harness, not a pass/fail test"]
    async fn f036_hotspot_timing_at_10000_routes() {
        let mut h = start();
        let n = ferrum_config::MAX_ROUTES;
        let names: Vec<String> = (0..n).map(|i| format!("r{i:05}")).collect();
        for (i, name) in names.iter().enumerate() {
            seed_route_at(
                &mut h,
                name,
                &format!(
                    "2026-01-01T{:02}:{:02}:{:02}Z",
                    i / 3600 % 24,
                    i / 60 % 60,
                    i % 60
                ),
            );
        }
        set_plan(&h, |p| {
            p.routes = names.clone();
            p.cfg_routes = names.iter().flat_map(|n| bulk_routes(n, 1)).collect();
        });
        let t = Instant::now();
        h.rec.reconcile_gateway(&gw_key()).await.expect("first");
        let first = t.elapsed();
        echo(&mut h);
        for (i, name) in names.iter().enumerate() {
            seed_route_at(
                &mut h,
                name,
                &format!(
                    "2026-01-01T{:02}:{:02}:{:02}Z",
                    i / 3600 % 24,
                    i / 60 % 60,
                    i % 60
                ),
            );
        }
        sync_gateway(&mut h);
        echo(&mut h);
        let t = Instant::now();
        h.rec.reconcile_gateway(&gw_key()).await.expect("second");
        let second = t.elapsed();
        set_plan(&h, |p| p.ep = 9);
        let t = Instant::now();
        h.rec.reconcile_gateway(&gw_key()).await.expect("third");
        let third = t.elapsed();
        eprintln!(
            "F036_TIMING routes={n} first_ms={} steady_ms={} endpoint_change_ms={}",
            first.as_millis(),
            second.as_millis(),
            third.as_millis()
        );
    }

    fn outcome_cfg(h: &H) -> ferrum_model::Config {
        let p = h.plan.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut c = config_for(&p.ports);
        c.routes = p.cfg_routes.clone();
        c.upstreams = vec![ferrum_model::Upstream {
            id: "u".into(),
            endpoints: vec![ferrum_model::Endpoint {
                address: std::net::SocketAddr::from(([10, 0, 0, p.ep], 8080)),
                weight: 1,
            }],
            ..Default::default()
        }];
        c
    }

    #[test]
    fn f032_keep_first_drops_upstreams_only_the_dropped_routes_used() {
        let mut cfg = config_for(&[80]);
        let mk = |name: &str, up: &str| ferrum_model::Route {
            id: format!("{NS}/{name}/r0m0/p80/{name}.example.com"),
            listener: "p80".into(),
            host: format!("{name}.example.com"),
            path: Some("/".into()),
            upstream: up.into(),
            ..Default::default()
        };
        cfg.routes = vec![mk("a", "ua"), mk("b", "ub"), mk("c", "ua")];
        cfg.upstreams = ["ua", "ub", "idle"]
            .map(|id| ferrum_model::Upstream {
                id: id.into(),
                ..Default::default()
            })
            .to_vec();
        let order: Vec<(ObjectKey, usize)> = ["a", "b", "c"]
            .map(|n| (object_key(Some(NS), n), 1))
            .to_vec();
        let kept = keep_first(&cfg, &order, 1);
        assert_eq!(kept.routes.len(), 1);
        let ups: Vec<&str> = kept.upstreams.iter().map(|u| u.id.as_str()).collect();
        assert_eq!(
            ups,
            vec!["ua", "idle"],
            "ub is gone, ua is still used, idle was never used"
        );
    }

    // ---------------------------------------------------------------------------------------------
    // FR-19 (RL-07): distributed rate limits through the reconciler
    // ---------------------------------------------------------------------------------------------

    use ferrum_gwapi::ratelimit::{Refusal, Target};

    const RL_SECRET: &str = "ferrum-redis-web-v1";
    const CANARY: &str = "CANARY-7f3c-hunter2-do-not-publish";

    /// A backend for apps/web and one route policy on HTTPRoute apps/orders.
    const RL_POLICY: &str = "\
backends:
  - gateway: apps/web
    realm: prod-eu1
    endpoint: redis-primary.cache.svc.cluster.local:6380
    secretName: ferrum-redis-web-v1
policies:
  - name: orders
    targetRefs:
      - {kind: HTTPRoute, namespace: apps, name: orders}
    requestsPerSecond: 100
    burst: 200
    generation: 1
    failureMode: closed
";

    /// The translator's view of the policy, in the controller's tests: routes of a bound HTTPRoute
    /// are recorded, or refused (`no_backend`) when the backend is not usable.
    fn fake_bindings(
        out: &mut GatewayOutcome,
        gw: &ObjectKey,
        input: &RateLimitInput<'_>,
        misbind: bool,
    ) -> RateLimitBindings {
        let usable = input.policy.backend_for(gw).is_some() && input.backend_secret_present;
        let targets = input.policy.targets();
        let mut b = RateLimitBindings {
            backend_usable: usable,
            ..Default::default()
        };
        let mut refused = BTreeSet::new();
        for r in &out.config.routes {
            let Some(k) = validate::route_key(r) else {
                continue;
            };
            let hit = targets.iter().find(|t| {
                misbind
                    || matches!(t.target, Target::Route(tr)
                        if tr.kind == ferrum_config::TargetKind::HttpRoute && tr.key == k)
            });
            let Some(t) = hit else { continue };
            if usable {
                b.routes.insert(r.id.clone(), t.index);
            } else {
                b.blocked.insert(
                    t.index,
                    Refusal {
                        state: TargetState::NoBackend,
                        owner: None,
                        message: "no backend".into(),
                    },
                );
                refused.insert(k);
            }
        }
        out.config
            .routes
            .retain(|r| validate::route_key(r).is_none_or(|k| !refused.contains(&k)));
        b
    }

    fn rl_policy(doc: &str) -> Arc<RateLimitPolicy> {
        Arc::new(crate::ratelimit_policy::parse_policy(doc).expect("policy"))
    }

    /// `start()` with a policy and two routes: apps/orders (bound) and apps/web (free).
    fn rl_start(doc: &str) -> H {
        let mut h = start();
        let policy = rl_policy(doc);
        h.rec
            .metrics
            .set_ratelimit_policy(Some(policy.target_count()));
        h.rec.rate_limits = Some(policy);
        set_plan(&h, |p| {
            p.cfg_routes = vec![
                cfg_route(NS, "orders", "x.example.com", "/orders"),
                cfg_route(NS, "web", "x.example.com", "/"),
            ];
        });
        h
    }

    /// The backend Secret as the operator creates it: data in the API, metadata in the store.
    fn seed_backend_secret(h: &mut H, name: &str) {
        let b64 = |v: &str| {
            serde_json::to_value(k8s_openapi::ByteString(v.as_bytes().to_vec())).unwrap_or_default()
        };
        h.api.put(
            Kind::Secret,
            Some(NS),
            name,
            json!({"metadata": {"namespace": NS},
                   "data": {"ca.crt": b64(CANARY), "username": b64("ferrum-web"), "password": b64(CANARY)}}),
        );
        put(
            &mut h.w.secrets,
            obj(json!({"metadata": {"namespace": NS, "name": name, "resourceVersion": "1"}})),
        );
    }

    /// A data-plane pod of `apps/web` with `image` and the backend Secret `secret` mounted.
    fn seed_rl_pod(h: &mut H, name: &str, ready: bool, image: &str, secret: Option<&str>) {
        let mut volumes = vec![json!({"name": "run", "emptyDir": {}})];
        if let Some(s) = secret {
            volumes.push(json!({"name": "ratelimit-backend", "secret": {"secretName": s}}));
        }
        put(
            &mut h.w.pods,
            obj(json!({
                "metadata": {"namespace": NS, "name": name, "uid": format!("uid-{name}"),
                    "labels": {"ferrum.io/gateway-hash": gateway_hash(NS, GW)},
                    "annotations": {"ferrum.io/listener-hash": current_hash()}},
                "spec": {"containers": [{"name": "ferrum", "image": image}], "volumes": volumes},
                "status": {"conditions": [{"type": "Ready", "status": if ready {"True"} else {"False"}}]}
            })),
        );
    }

    fn published_rl(h: &H) -> (ferrum_k8s_contract::SecretMeta, ferrum_model::Config) {
        let v = h
            .api
            .peek(Kind::Secret, Some(NS), &h.names.config_secret)
            .expect("config Secret");
        let d = decode_secret(&raw_data(&v)).expect("decode");
        let cfg = serde_json::from_slice(&d.config_json).expect("config");
        (d.meta, cfg)
    }

    /// One reconcile, then the informers' view of the Gateway (its status resourceVersion moved).
    async fn rl_reconcile(h: &mut H, what: &str) {
        h.rec.reconcile_gateway(&gw_key()).await.expect(what);
        sync_gateway(h);
    }

    fn j<T: serde::Serialize>(v: &T) -> Value {
        serde_json::to_value(v).unwrap_or_default()
    }

    fn deployment(h: &H) -> Value {
        h.api
            .peek(Kind::Deployment, Some(NS), &h.names.deployment)
            .unwrap_or_default()
    }

    fn mounted_secret(h: &H) -> Option<String> {
        deployment(h)["spec"]["template"]["spec"]["volumes"]
            .as_array()?
            .iter()
            .find(|v| v["name"] == "ratelimit-backend")
            .and_then(|v| v["secret"]["secretName"].as_str().map(str::to_owned))
    }

    /// Restarts the controller (fresh in-memory state, same API and stores) with another policy.
    fn restart_with(h: H, doc: Option<&str>) -> H {
        let plan = h.plan.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let stores = h.rec.stores.clone();
        let mut n = harness_with(plan, h.api.clone(), stores, h.w, None);
        if let Some(doc) = doc {
            let policy = rl_policy(doc);
            n.rec
                .metrics
                .set_ratelimit_policy(Some(policy.target_count()));
            n.rec.rate_limits = Some(policy);
        }
        n
    }

    #[tokio::test]
    async fn fr19_without_bound_targets_the_published_objects_are_byte_identical() {
        let routes = vec![
            cfg_route(NS, "orders", "x.example.com", "/orders"),
            cfg_route(NS, "web", "x.example.com", "/"),
        ];
        let run = |doc: Option<&'static str>, secret: bool| {
            let routes = routes.clone();
            async move {
                let mut h = start();
                if let Some(doc) = doc {
                    h.rec.rate_limits = Some(rl_policy(doc));
                }
                if secret {
                    seed_backend_secret(&mut h, RL_SECRET);
                }
                set_plan(&h, |p| p.cfg_routes = routes);
                rl_reconcile(&mut h, "reconcile").await;
                let secret = h
                    .api
                    .peek(Kind::Secret, Some(NS), &h.names.config_secret)
                    .expect("secret");
                let mut status = gw_status(&h);
                // the fake API allocates cluster IPs from its write counter
                status["addresses"] = Value::Null;
                (
                    secret["data"].clone(),
                    deployment(&h)["spec"].clone(),
                    status,
                )
            }
        };
        let base = run(None, false).await;
        // the Helm default document: loaded, nothing bound
        assert_eq!(
            run(Some(crate::ratelimit_policy::fixtures::EMPTY), false).await,
            base
        );
        // a policy for other Gateways and routes that are not on this one
        let other = "\
backends:
  - {gateway: infra/public, realm: prod-eu1, endpoint: 'redis.example:6380', secretName: ferrum-redis-public-v1}
policies:
  - name: ghost
    targetRefs: [{kind: HTTPRoute, namespace: apps, name: ghost}]
    requestsPerSecond: 5
    burst: 5
    generation: 1
    failureMode: open
";
        assert_eq!(run(Some(other), true).await, base);
    }

    #[tokio::test]
    async fn fr19_staging_backend_entry_mounts_the_secret_and_a_missing_entry_or_secret_does_not() {
        let staging = "\
backends:
  - {gateway: apps/web, realm: prod-eu1, endpoint: 'redis.example:6380', secretName: ferrum-redis-web-v1}
policies: []
";
        // backend entry, Secret present, no policy yet: the pods roll out with the credentials,
        // the config carries nothing (byte-identical to no policy)
        let mut h = start();
        let plain = {
            rl_reconcile(&mut h, "plain").await;
            published_rl(&h)
        };
        let mut h2 = restart_with(h, Some(staging));
        seed_backend_secret(&mut h2, RL_SECRET);
        rl_reconcile(&mut h2, "staging").await;
        assert_eq!(mounted_secret(&h2).as_deref(), Some(RL_SECRET));
        let (meta, cfg) = published_rl(&h2);
        assert_eq!(j(&cfg), j(&plain.1));
        assert_eq!(meta.digest, plain.0.digest);
        assert!(cfg.rate_limit_backend.is_none());
        assert_eq!(
            deployment(&h2)["spec"]["template"]["spec"]["securityContext"]["fsGroup"],
            65532
        );
        assert_eq!(h2.rec.metrics.ratelimit_target_counts(), Some([0; 5]));
        // the Secret is a dependency: its deletion re-reconciles the Gateway
        assert_eq!(
            h2.rec
                .index
                .gateways_for_secret(&object_key(Some(NS), RL_SECRET)),
            vec![gw_key()]
        );
        // entry present but Secret missing: nothing is mounted (a pod could not start)
        let mut h3 = restart_with(h2, Some(staging));
        h3.w.secrets
            .apply_watcher_event(&kube::runtime::watcher::Event::Delete(obj(
                json!({"metadata": {"namespace": NS, "name": RL_SECRET}}),
            )));
        rl_reconcile(&mut h3, "missing secret").await;
        assert_eq!(mounted_secret(&h3), None);
        // no entry for this Gateway: nothing either
        let mut h4 = restart_with(h3, Some(crate::ratelimit_policy::fixtures::EMPTY));
        seed_backend_secret(&mut h4, RL_SECRET);
        rl_reconcile(&mut h4, "no entry").await;
        assert_eq!(mounted_secret(&h4), None);
        assert!(
            h4.rec
                .index
                .gateways_for_secret(&object_key(Some(NS), RL_SECRET))
                .is_empty()
        );
    }

    #[tokio::test]
    async fn fr19_targets_stay_pending_until_the_data_plane_rolled_out_then_publish() {
        let mut h = rl_start(RL_POLICY);
        seed_backend_secret(&mut h, RL_SECRET);
        rl_reconcile(&mut h, "first").await;
        echo(&mut h);
        // no capable pod yet: published without the entries, target pending
        let (meta1, cfg1) = published_rl(&h);
        assert_eq!(meta1.revision, 1);
        assert!(cfg1.distributed_rate_limits.is_empty());
        assert!(cfg1.rate_limit_backend.is_none());
        assert_eq!(mounted_secret(&h).as_deref(), Some(RL_SECRET));
        assert_eq!(
            h.rec.metrics.ratelimit_target_counts(),
            Some([0, 1, 0, 0, 0])
        );
        // pods of an older template (image, or no mount) and a half-ready rollout keep it pending
        for (image, mount, ready2) in [
            ("ferrum:old", Some(RL_SECRET), true),
            ("ferrum:test", None, true),
            ("ferrum:test", Some("ferrum-redis-web-v0"), true),
            ("ferrum:test", Some(RL_SECRET), false),
        ] {
            seed_rl_pod(&mut h, "p1", true, "ferrum:test", Some(RL_SECRET));
            seed_rl_pod(&mut h, "p2", ready2, image, mount);
            h.api.clear_calls();
            rl_reconcile(&mut h, "pending").await;
            assert_eq!(h.api.count("replace", Kind::Secret), 0, "{image} {mount:?}");
            assert_eq!(secret_rev(&h), Some(1));
            assert_eq!(
                h.rec.metrics.ratelimit_target_counts(),
                Some([0, 1, 0, 0, 0])
            );
        }
        // fully rolled out: the entries are published in a new revision; the listener hash and
        // the Deployment do not move (no policy value enters the listener hash)
        seed_rl_pod(&mut h, "p2", true, "ferrum:test", Some(RL_SECRET));
        let dep_before = deployment(&h);
        h.api.clear_calls();
        rl_reconcile(&mut h, "ready").await;
        echo(&mut h);
        let (meta2, cfg2) = published_rl(&h);
        assert_eq!(meta2.revision, 2);
        assert_eq!(meta2.listener_hash, meta1.listener_hash);
        assert_eq!(meta2.listener_hash, listener_hash(&cfg2));
        assert_eq!(deployment(&h)["spec"], dep_before["spec"]);
        assert_eq!(h.api.count("apply", Kind::Deployment), 0);
        let backend = cfg2.rate_limit_backend.clone().expect("backend");
        assert_eq!(backend.gateway.as_deref(), Some("apps/web"));
        assert_eq!(
            backend.password_file,
            std::path::Path::new("/etc/ferrum/ratelimit-backend/password")
        );
        let ids: Vec<(&str, Vec<&str>)> = cfg2
            .distributed_rate_limits
            .iter()
            .map(|l| (l.id.as_str(), l.routes.iter().map(String::as_str).collect()))
            .collect();
        assert_eq!(
            ids,
            vec![(
                "orders/httproute/apps/orders",
                vec!["apps/orders/r0m0/p80/x.example.com"]
            )]
        );
        assert_eq!(j(&cfg2.routes), j(&cfg1.routes));
        assert_eq!(
            h.rec.metrics.ratelimit_target_counts(),
            Some([1, 0, 0, 0, 0])
        );
        // unchanged: a complete no-op
        h.api.clear_calls();
        rl_reconcile(&mut h, "noop").await;
        assert_eq!(h.api.count("replace", Kind::Secret), 0);
        // once published, an older pod (a later rollout) no longer withdraws the entries
        seed_rl_pod(&mut h, "p3", false, "ferrum:old", None);
        set_plan(&h, |p| p.ep = 2);
        rl_reconcile(&mut h, "endpoint change").await;
        let (meta3, cfg3) = published_rl(&h);
        assert_eq!(meta3.revision, 3);
        assert_eq!(
            j(&cfg3.distributed_rate_limits),
            j(&cfg2.distributed_rate_limits)
        );
        // the controller never read the backend Secret, and its contents are nowhere
        assert!(
            !h.api
                .calls()
                .iter()
                .any(|(_, k, n)| *k == Kind::Secret && n == RL_SECRET)
        );
        let mut seen = vec![
            deployment(&h).to_string(),
            serde_json::to_string(&cfg3).unwrap_or_default(),
            serde_json::to_string(&meta3).unwrap_or_default(),
            h.api
                .peek(Kind::Secret, Some(NS), &h.names.config_secret)
                .unwrap_or_default()
                .to_string(),
            gw_status(&h).to_string(),
            h.rec.metrics.render(),
        ];
        for kind in [
            Kind::Service,
            Kind::Role,
            Kind::ConfigMap,
            Kind::ServiceAccount,
        ] {
            let name = match kind {
                Kind::Service => &h.names.service,
                Kind::Role => &h.names.role,
                Kind::ConfigMap => &h.names.status_configmap,
                _ => &h.names.service_account,
            };
            seen.push(
                h.api
                    .peek(kind, Some(NS), name)
                    .unwrap_or_default()
                    .to_string(),
            );
        }
        let b64 = serde_json::to_string(&k8s_openapi::ByteString(CANARY.as_bytes().to_vec()))
            .unwrap_or_default();
        for text in seen {
            assert!(!text.contains(CANARY), "{text}");
            assert!(!text.contains(b64.trim_matches('"')), "{text}");
        }
    }

    #[tokio::test]
    async fn fr19_policy_only_change_publishes_a_new_revision_and_rotation_rolls_the_pods() {
        let mut h = rl_start(RL_POLICY);
        seed_backend_secret(&mut h, RL_SECRET);
        seed_rl_pod(&mut h, "p1", true, "ferrum:test", Some(RL_SECRET));
        seed_rl_pod(&mut h, "p2", true, "ferrum:test", Some(RL_SECRET));
        rl_reconcile(&mut h, "first").await;
        echo(&mut h);
        let (meta1, cfg1) = published_rl(&h);
        assert_eq!(cfg1.distributed_rate_limits[0].requests_per_second, 100);
        let dep1 = deployment(&h);
        // a policy change rolls the controller (checksum): fresh state, same cluster
        let changed = RL_POLICY
            .replace("requestsPerSecond: 100", "requestsPerSecond: 150")
            .replace("generation: 1", "generation: 2");
        let changed: &'static str = Box::leak(changed.into_boxed_str());
        let mut h = restart_with(h, Some(changed));
        rl_reconcile(&mut h, "policy change").await;
        echo(&mut h);
        let (meta2, cfg2) = published_rl(&h);
        assert_eq!(meta2.revision, meta1.revision + 1);
        assert_ne!(meta2.digest, meta1.digest);
        assert_eq!(meta2.listener_hash, meta1.listener_hash);
        assert_eq!(cfg2.distributed_rate_limits[0].requests_per_second, 150);
        assert_eq!(cfg2.distributed_rate_limits[0].generation, 2);
        assert_eq!(j(&cfg2.routes), j(&cfg1.routes));
        assert_eq!(
            deployment(&h)["spec"],
            dep1["spec"],
            "no pod roll for a policy value"
        );
        // rotation: a new versioned Secret name changes the pod template; enforcement continues
        // while the pods roll (the published config already carries the entries)
        let rotated = RL_POLICY.replace(RL_SECRET, "ferrum-redis-web-v2");
        let rotated: &'static str = Box::leak(rotated.into_boxed_str());
        let mut h = restart_with(h, Some(rotated));
        seed_backend_secret(&mut h, "ferrum-redis-web-v2");
        rl_reconcile(&mut h, "rotation").await;
        assert_eq!(mounted_secret(&h).as_deref(), Some("ferrum-redis-web-v2"));
        assert_ne!(deployment(&h)["spec"]["template"], dep1["spec"]["template"]);
        let (meta3, cfg3) = published_rl(&h);
        assert_eq!(
            j(&cfg3.distributed_rate_limits),
            j(&cfg1.distributed_rate_limits)
        );
        assert_eq!(meta3.listener_hash, meta1.listener_hash);
        assert_eq!(
            h.rec.metrics.ratelimit_target_counts(),
            Some([1, 0, 0, 0, 0])
        );
    }

    #[tokio::test]
    async fn fr19_missing_backend_secret_refuses_bound_routes_and_never_publishes_unenforced() {
        let mut h = rl_start(RL_POLICY);
        rl_reconcile(&mut h, "no secret").await;
        let (_, cfg) = published_rl(&h);
        // the bound route is not programmed; the free route is
        let ids: Vec<&str> = cfg.routes.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, vec!["apps/web/r0m0/p80/x.example.com"]);
        assert!(cfg.distributed_rate_limits.is_empty());
        assert_eq!(mounted_secret(&h), None);
        assert_eq!(
            h.rec.metrics.ratelimit_target_counts(),
            Some([0, 0, 0, 1, 0])
        );
        // the Secret appears: watched, so the Gateway is re-reconciled and the mount added
        assert_eq!(
            h.rec
                .index
                .gateways_for_secret(&object_key(Some(NS), RL_SECRET)),
            vec![gw_key()]
        );
        seed_backend_secret(&mut h, RL_SECRET);
        rl_reconcile(&mut h, "secret").await;
        assert_eq!(mounted_secret(&h).as_deref(), Some(RL_SECRET));
        assert_eq!(
            h.rec.metrics.ratelimit_target_counts(),
            Some([0, 1, 0, 0, 0])
        );
    }

    #[tokio::test]
    async fn fr19_invalid_candidate_is_refused_and_the_last_good_revision_kept() {
        let mut h = rl_start(RL_POLICY);
        seed_backend_secret(&mut h, RL_SECRET);
        seed_rl_pod(&mut h, "p1", true, "ferrum:test", Some(RL_SECRET));
        seed_rl_pod(&mut h, "p2", true, "ferrum:test", Some(RL_SECRET));
        rl_reconcile(&mut h, "good").await;
        echo(&mut h);
        assert_eq!(secret_rev(&h), Some(1));
        let good = published_rl(&h);
        // a translator bug binds a route of another object to the target: the full validation
        // of the candidate refuses it, nothing is written
        set_plan(&h, |p| {
            p.rl_misbind = true;
            p.ep = 9;
        });
        h.api.clear_calls();
        rl_reconcile(&mut h, "refused").await;
        assert_eq!(h.api.count("replace", Kind::Secret), 0);
        assert_eq!(j(&published_rl(&h)), j(&good));
        let p = programmed(&h);
        assert_eq!(
            (p["status"].clone(), p["reason"].clone()),
            (json!("False"), json!("Invalid"))
        );
        assert!(
            p["message"]
                .as_str()
                .is_some_and(|m| m.contains("distributed rate limits")),
            "{p}"
        );
        assert_eq!(
            h.rec.metrics.ratelimit_target_counts(),
            Some([0, 0, 0, 0, 1])
        );
        // fixed: published again
        set_plan(&h, |p| p.rl_misbind = false);
        rl_reconcile(&mut h, "fixed").await;
        assert_eq!(secret_rev(&h), Some(2));
        assert_eq!(
            h.rec.metrics.ratelimit_target_counts(),
            Some([1, 0, 0, 0, 0])
        );
    }

    #[tokio::test]
    async fn fr19_entries_that_overflow_the_secret_are_refused_not_truncated() {
        // 120 compiled routes of the bound HTTPRoute: the entry lists every one of them again
        let routes: Vec<ferrum_model::Route> = (0..120)
            .map(|i| {
                let host = format!(
                    "h{i:03}-{:08x}.example.com",
                    (i as u32).wrapping_mul(2_654_435_761)
                );
                ferrum_model::Route {
                    id: format!("{NS}/orders/r{i}m0/p80/{host}"),
                    listener: "p80".into(),
                    host,
                    path: Some("/".into()),
                    upstream: "u".into(),
                    ..Default::default()
                }
            })
            .collect();
        // Calibrate an asset so the Secret fits without the entries and not with them.
        let mut probe = rl_start(RL_POLICY);
        seed_backend_secret(&mut probe, RL_SECRET);
        set_plan(&probe, |p| p.cfg_routes = routes.clone());
        let plan = probe.plan.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let view = StoreView::new(probe.rec.stores.clone(), probe.rec.secret_cache.clone());
        let policy = probe.rec.rate_limits.clone().expect("policy");
        let mut out = outcome_for(&plan, &view);
        let input = RateLimitInput {
            policy: &policy,
            backend_secret_present: true,
        };
        let bindings = fake_bindings(&mut out, &gw_key(), &input, false);
        let mut with = out.config.clone();
        ferrum_gwapi::gateway_limits(
            &policy,
            &gw_key(),
            &bindings,
            &with.clone(),
            Readiness::Ready,
        )
        .apply(&mut with)
        .expect("apply");
        let size = |cfg: &ferrum_model::Config| {
            let json = serde_json::to_vec(cfg).unwrap_or_default();
            let meta = SecretMeta {
                format: FORMAT,
                revision: 2,
                digest: digest(&json, &[]),
                listener_hash: listener_hash(cfg),
                generation: 1,
            };
            encode_secret(&meta, cfg, &[])
                .expect("encode")
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>()
        };
        let (without, with_len) = (size(&out.config), size(&with));
        assert!(with_len > without + 200, "{without} {with_len}");
        let key = ferrum_k8s_contract::KEY_ASSET_PREFIX.len() + Asset::new(vec![0]).id.len();
        let asset =
            vec![b'a'; ferrum_k8s_contract::MAX_SECRET_BYTES - (without + with_len) / 2 - key];
        drop(probe);

        let mut h = rl_start(RL_POLICY);
        seed_backend_secret(&mut h, RL_SECRET);
        set_plan(&h, |p| {
            p.cfg_routes = routes.clone();
            p.asset = Some(asset);
        });
        // pending: published without the entries, every route included
        rl_reconcile(&mut h, "pending").await;
        echo(&mut h);
        let good = published_rl(&h);
        assert_eq!(good.1.routes.len(), 120);
        assert!(good.1.distributed_rate_limits.is_empty());
        // rolled out: the entries do not fit; refused as a whole (no route is silently shed and
        // no target silently dropped), the last good revision keeps serving
        seed_rl_pod(&mut h, "p1", true, "ferrum:test", Some(RL_SECRET));
        seed_rl_pod(&mut h, "p2", true, "ferrum:test", Some(RL_SECRET));
        h.api.clear_calls();
        rl_reconcile(&mut h, "too large").await;
        assert_eq!(h.api.count("replace", Kind::Secret), 0);
        assert_eq!(j(&published_rl(&h)), j(&good));
        let p = programmed(&h);
        assert_eq!(p["reason"], "Invalid");
        assert!(
            p["message"]
                .as_str()
                .is_some_and(|m| m.contains("too large")),
            "{p}"
        );
        assert_eq!(
            h.rec.metrics.ratelimit_target_counts(),
            Some([0, 0, 0, 0, 1])
        );
    }

    #[test]
    fn fr19_rl06_status_and_unmatched_cases_through_the_publication_step() {
        use crate::ratelimit_policy::fixtures::{policy, status_cases};
        let p = Arc::new(policy());
        for case in status_cases() {
            let metrics = Metrics::default();
            metrics.set_ratelimit_policy(Some(p.target_count()));
            let mut refused = 0;
            for g in case.gateways {
                let view = RateLimitView {
                    policy: p.clone(),
                    secret: p.backend_secret(&g.gateway),
                    secret_present: g.bindings.backend_usable,
                    bindings: g.bindings,
                };
                let readiness = g.readiness;
                match rate_limited_config(
                    &metrics,
                    &g.gateway,
                    &view,
                    g.config.clone(),
                    &[],
                    || readiness,
                )
                .expect("internal")
                {
                    Ok((cfg, pending)) => {
                        assert_eq!(pending, readiness == Readiness::Pending, "{}", case.name);
                        assert_eq!(
                            cfg.rate_limit_backend.is_some(),
                            !cfg.distributed_rate_limits.is_empty(),
                            "{}",
                            case.name
                        );
                        assert_eq!(j(&cfg.routes), j(&g.config.routes), "{}", case.name);
                    }
                    Err(_) => refused += 1,
                }
            }
            assert_eq!(
                metrics.ratelimit_target_counts(),
                Some(case.expect),
                "{}",
                case.name
            );
            assert_eq!(refused, case.refused, "{}", case.name);
        }
    }
}
