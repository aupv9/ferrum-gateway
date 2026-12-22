//! FR-19 distributed rate limits on Kubernetes Gateways (design
//! `docs/distributed-rate-limiting-design.md` sections 6, 7.3, 7.4 and 9). Pure: no I/O.
//!
//! The platform policy document (parsed by the controller) is turned into per-Gateway config in
//! two steps, both deterministic:
//!
//! 1. **Translation** ([`crate::translate_gateway_with_rate_limits`]). Targets are resolved by the
//!    original object identity (kind, namespace and name of the HTTPRoute or GRPCRoute, before any
//!    route is emitted) and the owner the translator computed for the route's namespace. A route
//!    bound to a policy on a Gateway without a usable backend (no `backends` entry, or its Secret
//!    is missing) is `Accepted=False/UnsupportedValue` and not programmed there ([`TargetState::NoBackend`]);
//!    a route bound by more than one policy (a route policy plus its tenant's budget, after a
//!    namespace relabel) is refused the same way ([`TargetState::Invalid`]). Enforcement is
//!    never dropped silently: a bound route is either enforced or not served. The translation
//!    records which compiled route belongs to which target in [`RateLimitBindings`].
//! 2. **Lookup** ([`gateway_limits`]), after route admission and overflow (the controller's
//!    route selection): the `rateLimitBackend` and `distributedRateLimits` of the published
//!    config, built from the routes that are actually published, plus one [`TargetStatus`] per
//!    target present on the Gateway for status and the `ferrum_controller_ratelimit_targets` gauge.
//!
//! IDs follow the frozen section 7.3 format ([`ferrum_config::TranslatedId`]):
//! `<policy>/<httproute|grpcroute>/<namespace>/<name>` for a route target (every compiled route
//! expanded from that object on the Gateway except redirect rules, in config order) and
//! `<policy>/tenant` for a tenant budget. A Gateway without bound targets gets no new field, so its
//! config is byte-identical to the translation without a policy.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use ferrum_config::{TargetKind, TranslatedId};
use ferrum_model::{
    Config, DistributedKind, DistributedRateLimit, FailureMode, Limits, MAX_DISTRIBUTED_BURST,
    MAX_DISTRIBUTED_RATE, MAX_DISTRIBUTED_RATE_LIMITS, RateLimitBackend, Route,
};
use ferrum_tenancy::{PLATFORM_OWNER, TenantId};

use crate::ObjectKey;
use crate::delegated::Owner;

/// Pod volume of the backend Secret (design section 7.5).
pub const BACKEND_VOLUME: &str = "ratelimit-backend";
/// Read-only mount of the backend Secret in the data-plane pod.
pub const BACKEND_MOUNT_DIR: &str = "/etc/ferrum/ratelimit-backend";
/// Keys of the backend Secret (one file each under [`BACKEND_MOUNT_DIR`]).
pub const BACKEND_CA_KEY: &str = "ca.crt";
pub const BACKEND_USERNAME_KEY: &str = "username";
pub const BACKEND_PASSWORD_KEY: &str = "password";

/// Gateway API group of route targets.
const ROUTE_GROUP: &str = "gateway.networking.k8s.io";
/// Longest `distributedRateLimits[].id` (`ferrum_config` rule).
const MAX_ID_BYTES: usize = 253;

/// The platform policy document (design section 7.1), as the controller parsed it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RateLimitPolicy {
    /// At most one entry per Gateway.
    pub backends: Vec<PolicyBackend>,
    /// Document order; determines the order of the emitted entries.
    pub policies: Vec<PolicyEntry>,
}

/// One `backends[]` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyBackend {
    pub gateway: ObjectKey,
    /// Secret in the Gateway's namespace holding `ca.crt`, `username` and `password`.
    pub secret_name: String,
    /// The block written into the Gateway's config: `gateway` is `<namespace>/<name>`, the files
    /// are under [`BACKEND_MOUNT_DIR`] (see [`PolicyBackend::new`]).
    pub backend: RateLimitBackend,
}

impl PolicyBackend {
    /// Backend of `gateway` with every tunable at its default and the files of the mount.
    pub fn new(gateway: ObjectKey, secret_name: &str, realm: &str, endpoint: &str) -> Self {
        let file = |key: &str| PathBuf::from(format!("{BACKEND_MOUNT_DIR}/{key}"));
        let backend = RateLimitBackend {
            realm: realm.to_owned(),
            gateway: Some(format!("{}/{}", gateway.namespace, gateway.name)),
            endpoint: endpoint.to_owned(),
            server_name: None,
            ca_file: file(BACKEND_CA_KEY),
            username_file: file(BACKEND_USERNAME_KEY),
            password_file: file(BACKEND_PASSWORD_KEY),
            timeout_ms: ferrum_model::DEFAULT_BACKEND_TIMEOUT_MS,
            connect_timeout_ms: ferrum_model::DEFAULT_BACKEND_CONNECT_TIMEOUT_MS,
            max_connections: ferrum_model::DEFAULT_BACKEND_MAX_CONNECTIONS,
            tenant_share_percent: ferrum_model::DEFAULT_BACKEND_TENANT_SHARE_PERCENT,
            platform_reserve_percent: ferrum_model::DEFAULT_BACKEND_PLATFORM_RESERVE_PERCENT,
            breaker: ferrum_model::BackendBreaker::default(),
        };
        Self {
            gateway,
            secret_name: secret_name.to_owned(),
            backend,
        }
    }
}

/// One `policies[]` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyEntry {
    /// DNS label, unique in the document; the first segment of every ID it produces.
    pub name: String,
    pub binding: PolicyBinding,
    pub requests_per_second: u32,
    pub burst: u32,
    pub generation: u32,
    pub failure_mode: FailureMode,
}

/// What a policy attaches to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyBinding {
    /// One bucket per listed route object (listing two routes does not share a budget).
    Routes(Vec<TargetRef>),
    /// One budget for every route of the tenant (delegated mode only).
    Tenant(String),
}

/// An HTTPRoute or GRPCRoute, by its original identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetRef {
    pub kind: TargetKind,
    pub key: ObjectKey,
}

impl TargetRef {
    pub(crate) fn rank(&self) -> (u8, &str, &str) {
        let kind = match self.kind {
            TargetKind::HttpRoute => 0,
            TargetKind::GrpcRoute => 1,
        };
        (kind, &self.key.namespace, &self.key.name)
    }
}

/// One target of the document: a target reference of a route policy, or a tenant policy.
/// `index` is its position in [`RateLimitPolicy::targets`] (stable for one document).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyTarget<'a> {
    pub index: usize,
    pub policy: &'a PolicyEntry,
    /// The `distributedRateLimits[].id` (section 7.3).
    pub id: String,
    pub target: Target<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target<'a> {
    Route(&'a TargetRef),
    Tenant(&'a str),
}

/// State of one target (label `state` of `ferrum_controller_ratelimit_targets`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetState {
    /// Emitted into the Gateway's config.
    Active,
    /// Would be emitted, but the Gateway's data plane has not rolled out to the current template
    /// yet (section 9): published without it.
    Pending,
    /// On no Gateway: the route does not exist, is not admitted, or the tenant has no route.
    /// Nothing is emitted and the route is unaffected. Only counted across Gateways.
    Unmatched,
    /// Bound routes are on a Gateway without a backend entry or whose backend Secret is missing:
    /// `Accepted=False/UnsupportedValue`, not programmed there.
    NoBackend,
    /// Conflicting bindings (refused like `NoBackend`), or the Gateway's candidate failed
    /// `ferrum_config::validate_distributed` (the controller's rejection path keeps the last good
    /// revision).
    Invalid,
}

impl TargetState {
    pub const ALL: [TargetState; 5] = [
        TargetState::Active,
        TargetState::Pending,
        TargetState::Unmatched,
        TargetState::NoBackend,
        TargetState::Invalid,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            TargetState::Active => "active",
            TargetState::Pending => "pending",
            TargetState::Unmatched => "unmatched",
            TargetState::NoBackend => "no_backend",
            TargetState::Invalid => "invalid",
        }
    }
}

impl RateLimitPolicy {
    /// The backend entry of `gateway`.
    pub fn backend_for(&self, gateway: &ObjectKey) -> Option<&PolicyBackend> {
        self.backends.iter().find(|b| &b.gateway == gateway)
    }

    /// The backend Secret the controller must find (metadata-only watch) and mount for `gateway`.
    pub fn backend_secret(&self, gateway: &ObjectKey) -> Option<ObjectKey> {
        self.backend_for(gateway).map(|b| ObjectKey {
            namespace: gateway.namespace.clone(),
            name: b.secret_name.clone(),
        })
    }

    /// Every target in document order (policies, then their target references).
    pub fn targets(&self) -> Vec<PolicyTarget<'_>> {
        let mut out = Vec::new();
        for policy in &self.policies {
            match &policy.binding {
                PolicyBinding::Routes(refs) => {
                    for target in refs {
                        out.push(PolicyTarget {
                            index: out.len(),
                            policy,
                            id: route_id(&policy.name, target),
                            target: Target::Route(target),
                        });
                    }
                }
                PolicyBinding::Tenant(tenant) => out.push(PolicyTarget {
                    index: out.len(),
                    policy,
                    id: TranslatedId::Tenant {
                        policy: &policy.name,
                    }
                    .to_string(),
                    target: Target::Tenant(tenant),
                }),
            }
        }
        out
    }

    /// Number of targets (the base of the `unmatched` count).
    pub fn target_count(&self) -> usize {
        self.policies
            .iter()
            .map(|p| match &p.binding {
                PolicyBinding::Routes(refs) => refs.len(),
                PolicyBinding::Tenant(_) => 1,
            })
            .sum()
    }

    /// True when a policy budgets a tenant (requires delegated tenancy in the controller).
    pub fn has_tenant_policies(&self) -> bool {
        self.policies
            .iter()
            .any(|p| matches!(p.binding, PolicyBinding::Tenant(_)))
    }

    /// The document rules that do not depend on the cluster (section 7.1). Errors name the field
    /// path only. An invalid document never becomes active: the controller refuses to start.
    pub fn validate(&self) -> Result<(), String> {
        let mut gateways = BTreeSet::new();
        for (i, b) in self.backends.iter().enumerate() {
            let base = format!("backends[{i}]");
            if !is_label(&b.gateway.namespace) || !is_object_name(&b.gateway.name) {
                return Err(format!("{base}.gateway: expected <namespace>/<name>"));
            }
            if !gateways.insert(&b.gateway) {
                return Err(format!(
                    "{base}.gateway: a Gateway has at most one backend entry"
                ));
            }
            if !is_object_name(&b.secret_name) {
                return Err(format!("{base}.secretName: expected a Secret name"));
            }
            let want = format!("{}/{}", b.gateway.namespace, b.gateway.name);
            if b.backend.gateway.as_deref() != Some(want.as_str()) {
                return Err(format!("{base}.gateway: does not match the backend block"));
            }
            let stand_in = Config {
                rate_limit_backend: Some(b.backend.clone()),
                ..empty_config()
            };
            ferrum_config::validate_distributed(&stand_in).map_err(|e| {
                let field = e
                    .field()
                    .strip_prefix("rateLimitBackend")
                    .map_or_else(|| e.field().to_owned(), |rest| format!("{base}{rest}"));
                format!("{field}: {}", e.message())
            })?;
        }
        let mut names = BTreeSet::new();
        let mut bound: BTreeMap<(u8, &str, &str), &str> = BTreeMap::new();
        let mut tenants = BTreeSet::new();
        for (i, p) in self.policies.iter().enumerate() {
            let base = format!("policies[{i}]");
            if !is_label(&p.name) {
                return Err(format!("{base}.name: expected a DNS label"));
            }
            if !names.insert(p.name.as_str()) {
                return Err(format!("{base}.name: duplicate policy name"));
            }
            for (field, value, max) in [
                (
                    "requestsPerSecond",
                    p.requests_per_second,
                    MAX_DISTRIBUTED_RATE,
                ),
                ("burst", p.burst, MAX_DISTRIBUTED_BURST),
                ("generation", p.generation, u32::MAX),
            ] {
                if value == 0 || value > max {
                    return Err(format!("{base}.{field}: expected between 1 and {max}"));
                }
            }
            match &p.binding {
                PolicyBinding::Routes(refs) => {
                    if refs.is_empty() {
                        return Err(format!(
                            "{base}.targetRefs: expected at least one target (or tenant)"
                        ));
                    }
                    for (j, t) in refs.iter().enumerate() {
                        let field = format!("{base}.targetRefs[{j}]");
                        if !is_label(&t.key.namespace) || !is_object_name(&t.key.name) {
                            return Err(format!(
                                "{field}: expected a namespace and an object name"
                            ));
                        }
                        let id = route_id(&p.name, t);
                        if id.len() > MAX_ID_BYTES {
                            return Err(format!(
                                "{field}: the target id would exceed {MAX_ID_BYTES} bytes"
                            ));
                        }
                        if let Some(other) = bound.insert(t.rank(), p.name.as_str()) {
                            return Err(if other == p.name {
                                format!("{field}: duplicate target")
                            } else {
                                format!(
                                    "{field}: the route is already bound by policy \"{other}\" (a route takes at most one distributed limit)"
                                )
                            });
                        }
                    }
                }
                PolicyBinding::Tenant(tenant) => {
                    if tenant == PLATFORM_OWNER || TenantId::parse(tenant).is_err() {
                        return Err(format!("{base}.tenant: expected a tenant id"));
                    }
                    if !tenants.insert(tenant.as_str()) {
                        return Err(format!(
                            "{base}.tenant: the tenant already has a tenant policy"
                        ));
                    }
                }
            }
        }
        if self.target_count() > MAX_DISTRIBUTED_RATE_LIMITS {
            return Err(format!(
                "policies: expected at most {MAX_DISTRIBUTED_RATE_LIMITS} targets in total"
            ));
        }
        Ok(())
    }
}

/// `<policy>/<httproute|grpcroute>/<namespace>/<name>`.
fn route_id(policy: &str, target: &TargetRef) -> String {
    TranslatedId::Route {
        policy,
        target: target.kind,
        namespace: &target.key.namespace,
        name: &target.key.name,
    }
    .to_string()
}

/// Parses a target reference `kind` (`group` must be the Gateway API group when given).
pub fn target_kind(group: Option<&str>, kind: &str) -> Option<TargetKind> {
    if group.is_some_and(|g| g != ROUTE_GROUP) {
        return None;
    }
    match kind {
        "HTTPRoute" => Some(TargetKind::HttpRoute),
        "GRPCRoute" => Some(TargetKind::GrpcRoute),
        _ => None,
    }
}

/// DNS label (RFC 1123).
pub(crate) fn is_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    let edge = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes.first().is_some_and(edge)
        && bytes.last().is_some_and(edge)
}

/// Kubernetes object name (DNS subdomain).
pub(crate) fn is_object_name(value: &str) -> bool {
    value.len() <= MAX_ID_BYTES && value.split('.').all(is_label)
}

fn empty_config() -> Config {
    Config {
        api_version: ferrum_model::API_VERSION.to_owned(),
        listeners: Vec::new(),
        routes: Vec::new(),
        upstreams: Vec::new(),
        limits: Limits::default(),
        admin: None,
        telemetry: None,
        tenancy: None,
        rate_limit_backend: None,
        distributed_rate_limits: Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------------
// Step 1: translation
// ---------------------------------------------------------------------------------------------

/// Per-Gateway input of the translation.
#[derive(Clone, Copy, Debug)]
pub struct RateLimitInput<'a> {
    pub policy: &'a RateLimitPolicy,
    /// The Secret named by this Gateway's backend entry ([`RateLimitPolicy::backend_secret`])
    /// exists according to the controller's metadata-only Secret watch. Ignored without an entry.
    pub backend_secret_present: bool,
}

/// What the translation of one Gateway recorded for [`gateway_limits`]. Plain data: the
/// controller keeps it next to the outcome of the same translation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RateLimitBindings {
    /// The Gateway has a backend entry and its Secret exists.
    pub backend_usable: bool,
    /// Emitted compiled route ID -> index of the route target ([`RateLimitPolicy::targets`]) that
    /// binds its object. Routes covered by a tenant budget are found by their `tenant` tag instead.
    pub routes: BTreeMap<String, usize>,
    /// Targets whose routes were refused on this Gateway.
    pub blocked: BTreeMap<usize, Refusal>,
}

/// Why the routes of a target were refused on a Gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// [`TargetState::NoBackend`] or [`TargetState::Invalid`].
    pub state: TargetState,
    /// Compiled owner of the refused route (`None` = platform).
    pub owner: Option<String>,
    /// The `Accepted=False/UnsupportedValue` message written on the route's parents.
    pub message: String,
}

/// Target lookup by original identity, built once per Gateway translation.
pub(crate) struct Binder<'a> {
    targets: Vec<PolicyTarget<'a>>,
    by_route: BTreeMap<(u8, &'a str, &'a str), Vec<usize>>,
    by_tenant: BTreeMap<&'a str, usize>,
    pub(crate) bindings: RateLimitBindings,
}

/// The binding decision for one route object.
pub(crate) enum Bind {
    /// No policy applies.
    Free,
    /// Bound and enforceable; `Some(target)` for a route target (tenant budgets need no record).
    Bound(Option<usize>),
    /// Refused on this Gateway: (targets, state, message).
    Refused(Vec<usize>, TargetState, String),
}

impl<'a> Binder<'a> {
    pub(crate) fn new(input: &RateLimitInput<'a>, gateway: &ObjectKey) -> Self {
        let targets = input.policy.targets();
        let mut by_route: BTreeMap<(u8, &'a str, &'a str), Vec<usize>> = BTreeMap::new();
        let mut by_tenant = BTreeMap::new();
        for t in &targets {
            match t.target {
                Target::Route(r) => by_route.entry(r.rank()).or_default().push(t.index),
                Target::Tenant(tenant) => {
                    by_tenant.entry(tenant).or_insert(t.index);
                }
            }
        }
        let backend_usable =
            input.policy.backend_for(gateway).is_some() && input.backend_secret_present;
        Self {
            targets,
            by_route,
            by_tenant,
            bindings: RateLimitBindings {
                backend_usable,
                ..RateLimitBindings::default()
            },
        }
    }

    /// Decides for one route object (original kind and key) owned by `owner`.
    pub(crate) fn bind(&self, kind: TargetKind, key: &ObjectKey, owner: &Owner) -> Bind {
        let probe = TargetRef {
            kind,
            key: key.clone(),
        };
        let mut hits: Vec<usize> = self
            .by_route
            .get(&probe.rank())
            .cloned()
            .unwrap_or_default();
        let route_hits = hits.len();
        if let Owner::Tenant(t) = owner
            && let Some(&index) = self.by_tenant.get(t.as_str())
        {
            hits.push(index);
        }
        match hits.as_slice() {
            [] => Bind::Free,
            [only] if self.bindings.backend_usable => {
                Bind::Bound((route_hits == 1).then_some(*only))
            }
            [only] => Bind::Refused(
                vec![*only],
                TargetState::NoBackend,
                format!(
                    "distributed rate limit \"{}\" has no backend on this Gateway",
                    self.targets[*only].policy.name
                ),
            ),
            many => {
                let names: Vec<String> = many
                    .iter()
                    .map(|i| format!("\"{}\"", self.targets[*i].policy.name))
                    .collect();
                // The tenant budget stays valid for the tenant's other routes; only the route
                // targets (at least one is present when two bindings meet) are in conflict.
                Bind::Refused(
                    many[..route_hits].to_vec(),
                    TargetState::Invalid,
                    format!(
                        "distributed rate limits {} all apply to this route; a route takes at most one",
                        names.join(", ")
                    ),
                )
            }
        }
    }

    /// Records a refusal that changed at least one parent of the route.
    pub(crate) fn refused(
        &mut self,
        targets: &[usize],
        state: TargetState,
        owner: &Owner,
        message: &str,
    ) {
        let owner = match owner {
            Owner::Tenant(t) => Some(t.clone()),
            _ => None,
        };
        for &t in targets {
            self.bindings.blocked.entry(t).or_insert_with(|| Refusal {
                state,
                owner: owner.clone(),
                message: message.to_owned(),
            });
        }
    }

    /// Records the compiled routes emitted for a bound route object.
    pub(crate) fn emitted(&mut self, target: usize, routes: &[Route]) {
        for r in routes {
            self.bindings.routes.insert(r.id.clone(), target);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Step 2: lookup for the selected Gateway
// ---------------------------------------------------------------------------------------------

/// Whether the Gateway's data plane may receive distributed entries (design section 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Readiness {
    /// The Deployment has fully rolled out to the current template, or the currently published
    /// config already carries distributed entries (every pod running it is capable).
    Ready,
    /// Pods may still run an older image: targets are `pending` and nothing is emitted.
    Pending,
}

/// One target present on the Gateway.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetStatus {
    /// Index in [`RateLimitPolicy::targets`].
    pub index: usize,
    pub id: String,
    /// Compiled owner (`None` = platform).
    pub owner: Option<String>,
    pub state: TargetState,
    /// Compiled routes the bucket covers (route targets; `0` for tenant budgets and refusals).
    pub routes: usize,
    /// Short reason for logs and status (never document content beyond policy names).
    pub message: String,
}

/// The result of [`gateway_limits`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GatewayLimits {
    /// `Config.rate_limit_backend`: `Some` exactly when `limits` is not empty.
    pub backend: Option<RateLimitBackend>,
    /// `Config.distributed_rate_limits`, in target order.
    pub limits: Vec<DistributedRateLimit>,
    /// Targets present on this Gateway, in target order.
    pub targets: Vec<TargetStatus>,
    /// The candidate failed `ferrum_config::validate_distributed` (field path and reason): every
    /// target is `invalid`, `backend` and `limits` are empty, and the controller must not publish
    /// (established rejection path, last good revision kept).
    pub error: Option<String>,
}

impl GatewayLimits {
    /// Writes the fields into `config` (both stay absent when nothing is active, so an unbound
    /// Gateway keeps its bytes). Refuses when the candidate is invalid.
    pub fn apply(&self, config: &mut Config) -> Result<(), String> {
        if let Some(e) = &self.error {
            return Err(e.clone());
        }
        config.rate_limit_backend = self.backend.clone();
        config.distributed_rate_limits = self.limits.clone();
        Ok(())
    }

    /// Targets of this Gateway in `state`.
    pub fn count(&self, state: TargetState) -> usize {
        self.targets.iter().filter(|t| t.state == state).count()
    }

    /// (target index, state) pairs for the controller gauge.
    pub fn states(&self) -> Vec<(usize, TargetState)> {
        self.targets.iter().map(|t| (t.index, t.state)).collect()
    }
}

/// The distributed rate limit fields of one Gateway's config, from the routes actually published
/// (`config`: after route admission and overflow; only routes are read). Pure and deterministic.
pub fn gateway_limits(
    policy: &RateLimitPolicy,
    gateway: &ObjectKey,
    bindings: &RateLimitBindings,
    config: &Config,
    readiness: Readiness,
) -> GatewayLimits {
    let targets = policy.targets();
    // Route targets: published, non-redirect routes in config order.
    let mut route_sets: BTreeMap<usize, Vec<&Route>> = BTreeMap::new();
    let mut tenants_present: BTreeSet<&str> = BTreeSet::new();
    for route in &config.routes {
        if let Some(t) = route.tenant.as_deref() {
            tenants_present.insert(t);
        }
        if route.redirect.is_none()
            && let Some(&target) = bindings.routes.get(&route.id)
        {
            route_sets.entry(target).or_default().push(route);
        }
    }
    let mut out = GatewayLimits::default();
    for t in &targets {
        if let Some(refusal) = bindings.blocked.get(&t.index) {
            out.targets.push(TargetStatus {
                index: t.index,
                id: t.id.clone(),
                owner: refusal.owner.clone(),
                state: refusal.state,
                routes: 0,
                message: refusal.message.clone(),
            });
            continue;
        }
        if !bindings.backend_usable {
            continue;
        }
        let entry = |owner: Option<String>, kind, routes: Vec<String>| DistributedRateLimit {
            id: t.id.clone(),
            kind,
            owner,
            routes,
            requests_per_second: t.policy.requests_per_second,
            burst: t.policy.burst,
            generation: t.policy.generation,
            failure_mode: t.policy.failure_mode,
        };
        let limit = match t.target {
            Target::Route(_) => {
                let Some(routes) = route_sets.get(&t.index) else {
                    continue;
                };
                let owner = routes.first().and_then(|r| r.tenant.clone());
                entry(
                    owner,
                    DistributedKind::Route,
                    routes.iter().map(|r| r.id.clone()).collect(),
                )
            }
            Target::Tenant(tenant) => {
                if !tenants_present.contains(tenant) {
                    continue;
                }
                entry(Some(tenant.to_owned()), DistributedKind::Tenant, Vec::new())
            }
        };
        out.targets.push(TargetStatus {
            index: t.index,
            id: t.id.clone(),
            owner: limit.owner.clone(),
            state: TargetState::Active,
            routes: limit.routes.len(),
            message: String::new(),
        });
        out.limits.push(limit);
    }
    if out.limits.is_empty() {
        return out;
    }
    let backend = policy
        .backend_for(gateway)
        .map(|b| b.backend.clone())
        .filter(|_| bindings.backend_usable);
    // Validate the candidate exactly as the data plane will (only listed routes and the tenancy
    // section matter to this validator, so a stand-in config with those is equivalent).
    let listed: BTreeSet<&str> = out
        .limits
        .iter()
        .flat_map(|l| l.routes.iter().map(String::as_str))
        .collect();
    let candidate = Config {
        routes: config
            .routes
            .iter()
            .filter(|r| listed.contains(r.id.as_str()))
            .cloned()
            .collect(),
        tenancy: config.tenancy.clone(),
        rate_limit_backend: backend.clone(),
        distributed_rate_limits: out.limits.clone(),
        ..empty_config()
    };
    if let Err(e) = ferrum_config::validate_distributed(&candidate) {
        let message = e.to_string();
        for status in out
            .targets
            .iter_mut()
            .filter(|s| s.state == TargetState::Active)
        {
            status.state = TargetState::Invalid;
            status.message = message.clone();
        }
        out.limits.clear();
        out.error = Some(message);
        return out;
    }
    if readiness == Readiness::Pending {
        for status in out
            .targets
            .iter_mut()
            .filter(|s| s.state == TargetState::Active)
        {
            status.state = TargetState::Pending;
            status.message =
                "waiting for the data plane to roll out before enabling the limit".to_owned();
        }
        out.limits.clear();
        return out;
    }
    out.backend = backend;
    out
}

/// `unmatched` count: targets of the document present on no Gateway (`present` = the target
/// indices any Gateway reported, see [`GatewayLimits::states`]).
pub fn unmatched_count(policy: &RateLimitPolicy, present: &BTreeSet<usize>) -> usize {
    let total = policy.target_count();
    total - present.iter().filter(|i| **i < total).count()
}
