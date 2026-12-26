//! Delegated multi-tenancy for the translator (v0.4 design sections 2.3, 5.1, 6, 7 and 10).
//!
//! Everything here is inert unless `Options.tenancy` is `Some`: the translator only creates a
//! [`Delegation`] in that case, so the v0.3 output stays byte-identical.
//!
//! Trust model: the tenant of an object is the tenant of its namespace, which is the value of the
//! namespace label `ferrum.io/tenant` *if and only if* the policy lists that tenant. Namespaces
//! named in `platformNamespaces` are platform-owned and cannot be re-assigned by a label.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ferrum_config::tenancy::{jwks_url, rate_limit_keys, tenant_route_violation, url_host};
use ferrum_k8s_contract::sha256_hex;
use ferrum_model::{
    DestinationPolicy, Grant, GrantKind, MAX_GRANTS, PlatformPolicy, Route, TenancyConfig, Tenant,
    TenantBudgets, Upstream,
};
use ferrum_tenancy::{
    CompiledDestination, MAX_LOCAL_ID, PLATFORM_OWNER, Verdict, covered_by_any, qualify,
};

use crate::{ObjectKey, TENANT_LABEL, UNASSIGNED_TENANT};

/// Who owns a namespace.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Owner {
    Platform,
    Tenant(String),
    /// No label, an unknown tenant id, or a label on a platform-less cluster: no rights.
    Unassigned,
}

impl Owner {
    /// Label used by metrics and counters.
    pub(crate) fn label(&self) -> Option<String> {
        match self {
            Owner::Platform => None,
            Owner::Tenant(t) => Some(t.clone()),
            Owner::Unassigned => Some(UNASSIGNED_TENANT.to_owned()),
        }
    }
}

#[derive(Default)]
struct Usage {
    routes: usize,
    upstreams: usize,
    endpoints: usize,
    jwks_urls: usize,
    rate_keys: usize,
}

pub(crate) struct Delegation {
    policy: Arc<TenancyConfig>,
    owners: BTreeMap<String, Owner>,
    /// `None` = the tenant's destination policy does not compile: nothing is allowed.
    dests: BTreeMap<String, Option<CompiledDestination>>,
    usage: BTreeMap<String, Usage>,
    total_routes: usize,
    counted_upstreams: BTreeSet<String>,
    /// Cross-owner references of the accepted routes, `(upstream id, tenant)`: one Grant each.
    granted: BTreeSet<(String, String)>,
    /// Owner of every upstream the translator created (by emitted id).
    pub(crate) upstream_owner: BTreeMap<String, Owner>,
    pub(crate) excluded: BTreeMap<String, u64>,
}

impl Delegation {
    pub(crate) fn new(policy: Arc<TenancyConfig>) -> Self {
        Self {
            policy,
            owners: BTreeMap::new(),
            dests: BTreeMap::new(),
            usage: BTreeMap::new(),
            total_routes: 0,
            counted_upstreams: BTreeSet::new(),
            granted: BTreeSet::new(),
            upstream_owner: BTreeMap::new(),
            excluded: BTreeMap::new(),
        }
    }

    fn tenant(&self, id: &str) -> Option<&Tenant> {
        self.policy.tenants.iter().find(|t| t.id == id)
    }

    /// Resolves (and caches) the owner of `ns` from its labels.
    pub(crate) fn resolve_owner(
        &mut self,
        ns: &str,
        labels: Option<&BTreeMap<String, String>>,
    ) -> Owner {
        if let Some(owner) = self.owners.get(ns) {
            return owner.clone();
        }
        let owner = if self.policy.platform_namespaces.iter().any(|p| p == ns) {
            Owner::Platform
        } else {
            match labels.and_then(|l| l.get(TENANT_LABEL)) {
                Some(id) if self.tenant(id).is_some() => Owner::Tenant(id.clone()),
                _ => Owner::Unassigned,
            }
        };
        self.owners.insert(ns.to_owned(), owner.clone());
        owner
    }

    /// May a route of `route_owner` attach to the Gateway `gw` living in a namespace of `gw_owner`?
    pub(crate) fn attach_permitted(
        &self,
        route_owner: &Owner,
        gw: &ObjectKey,
        gw_owner: &Owner,
    ) -> bool {
        match route_owner {
            Owner::Platform => true,
            Owner::Unassigned => false,
            Owner::Tenant(t) => {
                gw_owner == route_owner
                    || self.tenant(t).is_some_and(|tenant| {
                        let want = format!("{}/{}", gw.namespace, gw.name);
                        tenant.gateways.contains(&want)
                    })
            }
        }
    }

    /// Keeps the hosts `owner` may serve: a tenant only hosts covered by its claims, the platform
    /// only hosts no tenant claim covers.
    pub(crate) fn visible_hosts(&self, owner: &Owner, hosts: Vec<String>) -> Vec<String> {
        hosts
            .into_iter()
            .filter(|host| match owner {
                Owner::Platform => !self
                    .policy
                    .tenants
                    .iter()
                    .any(|t| covered_by_any(&t.hosts, host)),
                Owner::Tenant(t) => self
                    .tenant(t)
                    .is_some_and(|tenant| covered_by_any(&tenant.hosts, host)),
                Owner::Unassigned => false,
            })
            .collect()
    }

    /// Platform `Grant{owner, upstream, name | "*", to}`.
    pub(crate) fn grant_allows(
        &self,
        svc_owner: &Owner,
        svc_name: &str,
        route_tenant: &str,
    ) -> bool {
        let owner = match svc_owner {
            Owner::Platform => PLATFORM_OWNER,
            Owner::Tenant(t) => t.as_str(),
            Owner::Unassigned => return false,
        };
        self.policy.grants.iter().any(|g| {
            g.kind == GrantKind::Upstream
                && g.owner == owner
                && g.to == route_tenant
                && (g.name == "*" || g.name == svc_name)
        })
    }

    /// Verdict of the owning tenant's destination policy for an EndpointSlice address. Platform
    /// services are not subject to tenant policy; unassigned ones allow nothing.
    pub(crate) fn endpoint_allowed(&mut self, owner: &Owner, addr: std::net::SocketAddr) -> bool {
        let Owner::Tenant(t) = owner else {
            return matches!(owner, Owner::Platform);
        };
        matches!(
            self.destination(t).map(|d| d.check(addr)),
            Some(Verdict::Allowed)
        )
    }

    /// Compiled (and cached) destination policy of tenant `t`.
    fn destination(&mut self, t: &str) -> Option<&CompiledDestination> {
        if !self.dests.contains_key(t) {
            let compiled = self.tenant(t).and_then(|tenant| {
                let policy: &DestinationPolicy = &tenant.destinations;
                let platform: &PlatformPolicy = &self.policy.platform;
                CompiledDestination::compile(policy, platform, &[]).ok()
            });
            self.dests.insert(t.to_owned(), compiled);
        }
        self.dests.get(t).and_then(Option::as_ref)
    }

    /// Qualified id and tag of an upstream owned by `owner`.
    ///
    /// The published Grants name upstreams, so the id must be a slice-local one. A namespace and a
    /// Service of 63 characters each exceed its length: such an id ends in a digest instead.
    pub(crate) fn upstream_identity(owner: &Owner, plain_id: &str) -> (String, Option<String>) {
        const DIGEST: usize = 16;
        let local = if plain_id.len() > MAX_LOCAL_ID {
            let head: String = plain_id.chars().take(MAX_LOCAL_ID - DIGEST - 1).collect();
            format!("{head}.{}", &sha256_hex(plain_id.as_bytes())[..DIGEST])
        } else {
            plain_id.to_owned()
        };
        match owner {
            Owner::Tenant(t) => (qualify(t, &local), Some(t.clone())),
            _ => (local, None),
        }
    }

    /// Budget pass for one HTTPRoute (called in precedence order). `probe` are the Ferrum routes it
    /// would emit. Returns the reason when the route must be excluded; on success the usage is
    /// charged.
    ///
    /// Everything the publish-time check (`verify_composed`) counts is counted here, for routes of
    /// every owner: what it finds in the whole config cannot be blamed on one route.
    pub(crate) fn charge(
        &mut self,
        owner: &Owner,
        probe: &[Route],
        upstreams: &BTreeMap<String, Upstream>,
    ) -> Option<String> {
        let tenant_id = match owner {
            Owner::Tenant(t) => Some(t.as_str()),
            // A platform route has no budget of its own, but a tenant's Service it uses counts
            // against that tenant.
            Owner::Platform | Owner::Unassigned => None,
        };
        if let Some(why) = tenant_id.and_then(|t| self.tenant_refusal(t, probe)) {
            return Some(why);
        }
        // Upstreams newly referenced by this route are charged to their owners.
        let mut fresh: BTreeSet<&str> = BTreeSet::new();
        let mut granted: BTreeSet<(String, String)> = BTreeSet::new();
        for route in probe {
            for id in crate::translate::route_upstream_ids(route) {
                if id.is_empty() {
                    continue;
                }
                if !self.counted_upstreams.contains(id) {
                    fresh.insert(id);
                }
                if let Some(to) = tenant_id
                    && self.upstream_owner.get(id).is_some_and(|o| o != owner)
                {
                    let grant = (id.to_owned(), to.to_owned());
                    if !self.granted.contains(&grant) {
                        granted.insert(grant);
                    }
                }
            }
        }
        if self.granted.len() + granted.len() > MAX_GRANTS {
            return Some(format!(
                "the Gateway has reached its limit of {MAX_GRANTS} references to Services of other owners"
            ));
        }
        let mut add: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        for id in &fresh {
            if let Some(Owner::Tenant(u)) = self.upstream_owner.get(*id) {
                let entry = add.entry(u.clone()).or_default();
                entry.0 += 1;
                entry.1 += upstreams.get(*id).map_or(0, |up| up.endpoints.len());
            }
        }
        for (u, (n_up, n_ep)) in &add {
            let Some(b) = self.tenant(u).map(|t| &t.budgets) else {
                continue;
            };
            let cur = self.usage.get(u);
            if cur.map_or(0, |c| c.upstreams) + n_up > b.max_upstreams {
                return Some("the tenant upstream budget is exhausted".to_owned());
            }
            if cur.map_or(0, |c| c.endpoints) + n_ep > b.max_endpoints {
                return Some("the tenant endpoint budget is exhausted".to_owned());
            }
        }
        // Commit.
        if let Some(t) = tenant_id {
            let entry = self.usage.entry(t.to_owned()).or_default();
            entry.routes += probe.len();
            entry.jwks_urls += probe.iter().filter_map(jwks_url).count();
            entry.rate_keys += probe.iter().map(rate_limit_keys).sum::<usize>();
            self.total_routes += probe.len();
        }
        for (u, (n_up, n_ep)) in add {
            let entry = self.usage.entry(u).or_default();
            entry.upstreams += n_up;
            entry.endpoints += n_ep;
        }
        for id in fresh {
            self.counted_upstreams.insert(id.to_owned());
        }
        self.granted.append(&mut granted);
        None
    }

    /// Why the policy and the route budgets of `tenant_id` do not admit `probe`.
    fn tenant_refusal(&mut self, tenant_id: &str, probe: &[Route]) -> Option<String> {
        let budgets: TenantBudgets = match self.tenant(tenant_id) {
            Some(t) => t.budgets.clone(),
            None => return Some("the tenant is not configured".to_owned()),
        };
        // `0` would remove the route's deadline altogether (F-046): within no budget.
        if probe.iter().any(|r| {
            r.timeout_ms
                .is_some_and(|ms| ms == 0 || ms > budgets.max_timeout_ms)
        }) {
            return Some("the route timeout exceeds the tenant timeout cap".to_owned());
        }
        if budgets.max_websocket_connections == 0 && probe.iter().any(|r| r.websocket) {
            return Some("WebSocket routes are not permitted for this tenant".to_owned());
        }
        // JWT policy (ADR 0009): the platform binds it, but the fetch runs in the shared data
        // plane, so the tenant's JWKS hosts and budgets apply as they do in the pods.
        let jwks_urls: Vec<&str> = probe.iter().filter_map(jwks_url).collect();
        if !jwks_urls.is_empty() {
            let dest = self.destination(tenant_id);
            let allowed = |url: &&str| {
                dest.zip(url_host(url))
                    .is_some_and(|(d, host)| d.jwks_host_allowed(host))
            };
            if !jwks_urls.iter().all(allowed) {
                return Some(
                    "the JWKS host of the route's JWT policy is not in the tenant's jwksHosts"
                        .to_owned(),
                );
            }
        }
        let used = self.usage.get(tenant_id);
        if used.map_or(0, |u| u.jwks_urls) + jwks_urls.len() > budgets.max_jwks_urls {
            return Some(format!(
                "the tenant JWKS URL budget ({}) is exhausted",
                budgets.max_jwks_urls
            ));
        }
        let rate_keys: usize = probe.iter().map(rate_limit_keys).sum();
        if used.map_or(0, |u| u.rate_keys) + rate_keys > budgets.max_rate_limit_keys {
            return Some(format!(
                "the tenant rate-limit key budget ({}) is exhausted",
                budgets.max_rate_limit_keys
            ));
        }
        let routes_after = used.map_or(0, |u| u.routes) + probe.len();
        if routes_after > budgets.max_routes {
            return Some(format!(
                "the tenant route budget ({}) is exhausted",
                budgets.max_routes
            ));
        }
        if let Some(cap) = self.policy.platform.max_tenant_routes
            && self.total_routes + probe.len() > cap
        {
            return Some("the platform tenant route budget is exhausted".to_owned());
        }
        // The rest of the policy, from the function the publish-time check uses.
        self.destination(tenant_id);
        match (
            self.tenant(tenant_id),
            self.dests.get(tenant_id).and_then(Option::as_ref),
        ) {
            (Some(tenant), Some(dest)) => probe
                .iter()
                .find_map(|route| tenant_route_violation(route, tenant, dest)),
            _ => Some("the tenant's destination policy is not usable".to_owned()),
        }
    }

    pub(crate) fn note_excluded(&mut self, owner: &Owner) {
        if let Some(label) = owner.label() {
            *self.excluded.entry(label).or_insert(0) += 1;
        }
    }

    /// The `Config.tenancy` subset the data plane needs: the tenants that own something in this
    /// Gateway's config, their budgets, destinations, host claims and Gateways as configured,
    /// `listeners` empty, and one exact grant per cross-owner upstream reference actually emitted.
    pub(crate) fn tenancy_subset(
        &self,
        gateway: &ObjectKey,
        routes: &[Route],
        upstreams: &[Upstream],
    ) -> Option<ferrum_model::TenancyConfig> {
        let mut present: BTreeSet<&str> = BTreeSet::new();
        for t in routes.iter().filter_map(|r| r.tenant.as_deref()) {
            present.insert(t);
        }
        for t in upstreams.iter().filter_map(|u| u.tenant.as_deref()) {
            present.insert(t);
        }
        if present.is_empty() {
            return None;
        }
        let tenants: Vec<Tenant> = self
            .policy
            .tenants
            .iter()
            .filter(|t| present.contains(t.id.as_str()))
            .map(|t| Tenant {
                listeners: Vec::new(),
                asset_dir: None,
                token_file: None,
                // A tenant that owns the Gateway's namespace needs no `gateways` entry in the
                // policy; the published subset names this Gateway so that Kubernetes-style
                // tenants (no `listeners`, some `gateways`) skip the standalone listener check.
                gateways: if t.gateways.is_empty() {
                    vec![format!("{}/{}", gateway.namespace, gateway.name)]
                } else {
                    t.gateways.clone()
                },
                ..t.clone()
            })
            .collect();
        let owner_of: BTreeMap<&str, Option<&str>> = upstreams
            .iter()
            .map(|u| (u.id.as_str(), u.tenant.as_deref()))
            .collect();
        let mut grants: BTreeSet<(String, String, String)> = BTreeSet::new();
        for route in routes {
            let Some(to) = route.tenant.as_deref() else {
                continue;
            };
            for id in crate::translate::route_upstream_ids(route) {
                match owner_of.get(id) {
                    None => {}
                    Some(Some(owner)) if *owner == to => {}
                    Some(Some(owner)) => {
                        let local = id
                            .strip_prefix(owner)
                            .and_then(|r| r.strip_prefix('/'))
                            .unwrap_or(id);
                        grants.insert(((*owner).to_owned(), local.to_owned(), to.to_owned()));
                    }
                    Some(None) => {
                        grants.insert((PLATFORM_OWNER.to_owned(), id.to_owned(), to.to_owned()));
                    }
                }
            }
        }
        Some(ferrum_model::TenancyConfig {
            tenants,
            grants: grants
                .into_iter()
                .map(|(owner, name, to)| Grant {
                    owner,
                    kind: GrantKind::Upstream,
                    name,
                    to,
                })
                .collect(),
            platform: self.policy.platform.clone(),
            max_tenant_labels: self.policy.max_tenant_labels,
            platform_namespaces: Vec::new(),
        })
    }
}
