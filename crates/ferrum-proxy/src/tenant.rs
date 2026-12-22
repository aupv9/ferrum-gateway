//! Delegated multi-tenancy in the data plane (FR-17, F-029, F-030).
//!
//! The tenant of a request is the `tenant` tag of the matched route, fixed when the snapshot is
//! compiled. Nothing in the request (header, SNI, host, path) selects a tenant.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use ferrum_model::{
    Config, DestinationPolicy, PlatformPolicy, RateLimit, RateLimitKey, TenancyConfig,
    TenantBudgets, TenantRate,
};
use ferrum_policy::RateLimiter;
use ferrum_telemetry::{Metrics, MirrorOutcome, TenantResource};
use ferrum_tenancy::{CompiledDestination, TenantRuntimeUsage, Verdict};
use tokio::sync::Semaphore;

use crate::SetupError;

/// Loopback operations port the destination policy always reserves (design section 6).
const OPERATIONS_PORT: u16 = 9090;

/// Everything that decides a tenant's destination verdicts; equal inputs reuse the compiled form.
#[derive(Clone, PartialEq)]
struct DestinationSpec {
    policy: DestinationPolicy,
    platform: PlatformPolicy,
    reserved: Vec<SocketAddr>,
}

/// Permits a tenant holds for one mirrored copy, released when the copy ends.
pub(crate) struct MirrorAdmission {
    _slot: tokio::sync::OwnedSemaphorePermit,
    _in_flight: tokio::sync::OwnedSemaphorePermit,
}

/// Runtime state of one tenant. Shared by every route of the tenant and reused across reloads
/// while the relevant budget is unchanged.
pub(crate) struct TenantRuntime {
    pub id: String,
    /// Admitted requests (`maxInFlight`), 429 when exhausted.
    pub in_flight: Arc<Semaphore>,
    /// Upgraded connections held for their lifetime (`maxWebsocketConnections`), 429.
    pub websockets: Arc<Semaphore>,
    /// Mirrored copies in flight for this tenant's routes (`MAX_TENANT_MIRRORS`); a copy over
    /// the budget is dropped. Mirrors are fire-and-forget, so they never use `in_flight`.
    pub mirrors: Arc<Semaphore>,
    /// Aggregate requests-per-second bucket over all of the tenant's routes.
    pub rate: Option<Arc<RateLimiter>>,
    /// Separate bucket for mirrored copies: `MIRROR_RATE_DIVISOR`th of `rate`, so a mirror can
    /// never take a token a primary request needs.
    mirror_rate: Option<Arc<RateLimiter>>,
    /// A tenant `rate` below `MIRROR_RATE_DIVISOR` cannot be divided into whole requests per
    /// second, so such a tenant samples instead: one in `MIRROR_RATE_DIVISOR` mirror candidates
    /// is admitted. Copies then never exceed a quarter of the primary rate.
    mirror_sampled: bool,
    mirror_seen: AtomicU64,
    pub dest: Arc<CompiledDestination>,
    in_flight_cap: usize,
    websocket_cap: usize,
    rate_config: Option<TenantRate>,
    spec: DestinationSpec,
}

impl TenantRuntime {
    /// A runtime with default budgets and an empty destination policy (tests).
    #[cfg(test)]
    pub(crate) fn for_test(id: &str) -> Arc<Self> {
        let spec = DestinationSpec {
            policy: DestinationPolicy::default(),
            platform: PlatformPolicy::default(),
            reserved: Vec::new(),
        };
        Self::compile(id, &TenantBudgets::default(), spec, None).expect("test tenant")
    }

    /// A runtime with the given budgets (tests).
    #[cfg(test)]
    pub(crate) fn for_test_with(id: &str, budgets: &TenantBudgets) -> Arc<Self> {
        let spec = DestinationSpec {
            policy: DestinationPolicy::default(),
            platform: PlatformPolicy::default(),
            reserved: Vec::new(),
        };
        Self::compile(id, budgets, spec, None).expect("test tenant")
    }

    fn compile(
        id: &str,
        budgets: &TenantBudgets,
        spec: DestinationSpec,
        previous: Option<&Arc<Self>>,
    ) -> Result<Arc<Self>, SetupError> {
        let cap = |value: usize| value.min(Semaphore::MAX_PERMITS);
        let in_flight_cap = cap(budgets.max_in_flight);
        let websocket_cap = cap(budgets.max_websocket_connections);
        let same = |old: &Arc<Self>| old.id == id;
        let old = previous.filter(|old| same(old));
        let in_flight = old
            .filter(|old| old.in_flight_cap == in_flight_cap)
            .map_or_else(
                || Arc::new(Semaphore::new(in_flight_cap)),
                |old| old.in_flight.clone(),
            );
        let websockets = old
            .filter(|old| old.websocket_cap == websocket_cap)
            .map_or_else(
                || Arc::new(Semaphore::new(websocket_cap)),
                |old| old.websockets.clone(),
            );
        let mirrors = old.map_or_else(
            || Arc::new(Semaphore::new(crate::mirror::MAX_TENANT_MIRRORS)),
            |old| old.mirrors.clone(),
        );
        let rate = budgets.rate.as_ref().map(|rate| {
            old.filter(|old| old.rate_config.as_ref() == Some(rate))
                .and_then(|old| old.rate.clone())
                .unwrap_or_else(|| {
                    RateLimiter::from_config(&RateLimit {
                        requests_per_second: rate.requests_per_second,
                        burst: rate.burst,
                        key: RateLimitKey::Route,
                        header: None,
                        max_keys: 1,
                        claim: None,
                    })
                })
        });
        let mirror_sampled = budgets
            .rate
            .as_ref()
            .is_some_and(|rate| rate.requests_per_second < crate::mirror::MIRROR_RATE_DIVISOR);
        let mirror_rate = budgets
            .rate
            .as_ref()
            .filter(|_| !mirror_sampled)
            .map(|rate| {
                old.filter(|old| old.rate_config.as_ref() == Some(rate))
                    .and_then(|old| old.mirror_rate.clone())
                    .unwrap_or_else(|| {
                        RateLimiter::from_config(&RateLimit {
                            requests_per_second: rate.requests_per_second
                                / crate::mirror::MIRROR_RATE_DIVISOR,
                            burst: (rate.burst / crate::mirror::MIRROR_RATE_DIVISOR).max(1),
                            key: RateLimitKey::Route,
                            header: None,
                            max_keys: 1,
                            claim: None,
                        })
                    })
            });
        let dest = match old.filter(|old| old.spec == spec) {
            Some(old) => old.dest.clone(),
            None => Arc::new(
                CompiledDestination::compile(&spec.policy, &spec.platform, &spec.reserved)
                    .map_err(|error| format!("tenant {id}: destination policy: {error}"))?,
            ),
        };
        Ok(Arc::new(Self {
            id: id.to_owned(),
            in_flight,
            websockets,
            mirrors,
            rate,
            mirror_rate,
            mirror_sampled,
            mirror_seen: AtomicU64::new(0),
            dest,
            in_flight_cap,
            websocket_cap,
            rate_config: budgets.rate.clone(),
            spec,
        }))
    }

    /// Admit one mirrored copy of this tenant's request without ever waiting (FR-16/FR-17).
    ///
    /// A copy needs, in order: a slot of the tenant's mirror pool (`MAX_TENANT_MIRRORS`), one
    /// `maxInFlight` permit, held for the copy's lifetime and granted only while at least half
    /// of `maxInFlight` stays free afterwards, and finally a token of the tenant's mirror rate
    /// bucket (`rate / 4` rounded down; a tenant with `rate` below 4 admits one candidate in
    /// four instead; no limit when the tenant has no rate). The token is taken last, so a copy
    /// that loses a race for the permit never burns one. A copy therefore can never
    /// take the capacity a primary request needs; when anything is missing it is dropped.
    pub(crate) fn admit_mirror(&self) -> Result<MirrorAdmission, MirrorOutcome> {
        let slot = self
            .mirrors
            .clone()
            .try_acquire_owned()
            .map_err(|_| MirrorOutcome::DropTenantFull)?;
        // `available - 1` must still be at least half of the cap after taking the permit.
        if self.in_flight.available_permits().saturating_sub(1) * 2 < self.in_flight_cap {
            return Err(MirrorOutcome::DropTenantInFlight);
        }
        let in_flight = self
            .in_flight
            .clone()
            .try_acquire_owned()
            .map_err(|_| MirrorOutcome::DropTenantInFlight)?;
        // The rate decision comes last: a token is only spent by a copy that will be sent (a
        // refusal above or here releases the permits by dropping them).
        if self.mirror_sampled {
            let seen = self.mirror_seen.fetch_add(1, Ordering::Relaxed);
            if !seen.is_multiple_of(u64::from(crate::mirror::MIRROR_RATE_DIVISOR)) {
                return Err(MirrorOutcome::DropTenantRate);
            }
        } else if let Some(rate) = &self.mirror_rate
            && !rate.check_now(&rate.key_for(None, None)).allowed
        {
            return Err(MirrorOutcome::DropTenantRate);
        }
        Ok(MirrorAdmission {
            _slot: slot,
            _in_flight: in_flight,
        })
    }

    /// True when the connect target of an upstream owned by this tenant is permitted.
    pub(crate) fn allows(&self, address: SocketAddr) -> bool {
        self.dest.check(address) == Verdict::Allowed
    }

    pub(crate) fn usage(&self) -> TenantRuntimeUsage {
        TenantRuntimeUsage {
            tenant: self.id.clone(),
            in_flight: self
                .in_flight_cap
                .saturating_sub(self.in_flight.available_permits()),
            websockets: self
                .websocket_cap
                .saturating_sub(self.websockets.available_permits()),
        }
    }
}

/// Tenant runtimes of one snapshot plus the aggregate tenant pool.
pub(crate) struct TenantSet {
    by_id: HashMap<String, Arc<TenantRuntime>>,
    /// Sorted tenant ids (bounded by the tenant count).
    ids: Vec<String>,
    /// Aggregate admission for tenant-attributed requests: `maxInFlight - reserve` permits.
    pub pool: Arc<Semaphore>,
    pool_cap: usize,
    label_cap: usize,
    limits: Vec<(String, TenantBudgets, [u64; 7])>,
}

impl TenantSet {
    pub(crate) fn compile(
        config: &Config,
        tenancy: &TenancyConfig,
        previous: Option<&Self>,
    ) -> Result<Self, SetupError> {
        let reserved = reserved_addresses(config);
        let max_in_flight = config.limits.max_in_flight;
        let reserve = tenancy
            .platform
            .reserve_in_flight
            .unwrap_or_else(|| (max_in_flight / 10).max(1));
        let pool_cap = max_in_flight
            .saturating_sub(reserve)
            .clamp(1, Semaphore::MAX_PERMITS);
        let pool = previous.filter(|old| old.pool_cap == pool_cap).map_or_else(
            || Arc::new(Semaphore::new(pool_cap)),
            |old| old.pool.clone(),
        );
        let slices = ferrum_config::tenancy::split_tenant_objects(config).1;
        let mut by_id = HashMap::with_capacity(tenancy.tenants.len());
        let mut ids = Vec::with_capacity(tenancy.tenants.len());
        let mut limits = Vec::with_capacity(tenancy.tenants.len());
        for tenant in &tenancy.tenants {
            let spec = DestinationSpec {
                policy: tenant.destinations.clone(),
                platform: tenancy.platform.clone(),
                reserved: reserved.clone(),
            };
            let old = previous.and_then(|old| old.by_id.get(&tenant.id));
            let runtime = TenantRuntime::compile(&tenant.id, &tenant.budgets, spec, old)?;
            let config_bytes = slices.get(&tenant.id).map_or(0, |slice| {
                ferrum_config::tenancy::slice_canonical_bytes(slice).len()
            });
            let usage = usage_of(config, &tenant.id, config_bytes as u64);
            limits.push((tenant.id.clone(), tenant.budgets.clone(), usage));
            ids.push(tenant.id.clone());
            by_id.insert(tenant.id.clone(), runtime);
        }
        ids.sort();
        limits.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Self {
            by_id,
            ids,
            pool,
            pool_cap,
            label_cap: tenancy.max_tenant_labels,
            limits,
        })
    }

    pub(crate) fn get(&self, id: &str) -> Option<&Arc<TenantRuntime>> {
        self.by_id.get(id)
    }

    /// Sorted by tenant, bounded by the tenant count.
    pub(crate) fn usage(&self) -> Vec<TenantRuntimeUsage> {
        self.ids
            .iter()
            .filter_map(|id| self.by_id.get(id))
            .map(|runtime| runtime.usage())
            .collect()
    }

    /// Publish budget gauges (usage computed from the compiled configuration) and register
    /// the tenant labels; series of tenants that are gone are dropped.
    pub(crate) fn publish(&self, metrics: &Metrics) {
        metrics.set_tenant_label_cap(self.label_cap);
        metrics.retain_tenants(&self.ids);
        for (tenant, budgets, usage) in &self.limits {
            let limits = [
                budgets.max_routes as u64,
                budgets.max_upstreams as u64,
                budgets.max_endpoints as u64,
                budgets.max_certificates as u64,
                budgets.max_config_bytes as u64,
                budgets.max_rate_limit_keys as u64,
                budgets.max_jwks_urls as u64,
            ];
            for ((resource, used), limit) in RESOURCES.iter().zip(usage).zip(limits) {
                metrics.set_tenant_budget(tenant, *resource, *used, limit);
            }
        }
        self.refresh_gauges(metrics);
    }

    /// Refresh the live in-flight gauges (called when metrics are rendered).
    pub(crate) fn refresh_gauges(&self, metrics: &Metrics) {
        for usage in self.usage() {
            metrics.set_tenant_in_flight(&usage.tenant, usage.in_flight as u64);
        }
    }
}

const RESOURCES: [TenantResource; 7] = [
    TenantResource::Routes,
    TenantResource::Upstreams,
    TenantResource::Endpoints,
    TenantResource::Certificates,
    TenantResource::ConfigBytes,
    TenantResource::RateLimitKeys,
    TenantResource::JwksUrls,
];

/// The process's own listener, admin and operations addresses (always denied to tenants).
fn reserved_addresses(config: &Config) -> Vec<SocketAddr> {
    let mut reserved: Vec<SocketAddr> = config.listeners.iter().map(|l| l.bind).collect();
    if let Some(bind) = config.admin.as_ref().and_then(|admin| admin.bind) {
        reserved.push(bind);
    }
    reserved.push(SocketAddr::from(([127, 0, 0, 1], OPERATIONS_PORT)));
    reserved.push(SocketAddr::from((
        [0, 0, 0, 0, 0, 0, 0, 1],
        OPERATIONS_PORT,
    )));
    if let Some(value) = std::env::var_os("FERRUM_METRICS_ADDR")
        && let Some(Ok(address)) = value.to_str().map(str::parse::<SocketAddr>)
    {
        reserved.push(address);
    }
    reserved
}

/// Counts for the budget gauges, computed from the compiled configuration.
fn usage_of(config: &Config, tenant: &str, config_bytes: u64) -> [u64; 7] {
    let owned = |tag: &Option<String>| tag.as_deref() == Some(tenant);
    let routes = config.routes.iter().filter(|r| owned(&r.tenant));
    let mut route_count = 0u64;
    let mut rate_keys = 0u64;
    let mut jwks_urls = 0u64;
    for route in routes {
        route_count += 1;
        rate_keys += route.rate_limit.as_ref().map_or(0, |r| r.max_keys as u64);
        if let Some(jwt) = route.auth.as_ref().and_then(|auth| auth.jwt.as_ref()) {
            rate_keys += jwt
                .pre_auth_rate_limit
                .as_ref()
                .map_or(0, |r| r.max_keys as u64);
            jwks_urls += u64::from(jwt.jwks.as_ref().is_some_and(|j| j.url.is_some()));
        }
    }
    let upstreams = config.upstreams.iter().filter(|u| owned(&u.tenant));
    let mut upstream_count = 0u64;
    let mut endpoints = 0u64;
    for upstream in upstreams {
        upstream_count += 1;
        endpoints += upstream.endpoints.len() as u64;
    }
    let certificates = config
        .listeners
        .iter()
        .filter_map(|l| l.tls.as_ref())
        .flat_map(|tls| &tls.certificates)
        .filter(|c| owned(&c.tenant))
        .count() as u64;
    [
        route_count,
        upstream_count,
        endpoints,
        certificates,
        config_bytes,
        rate_keys,
        jwks_urls,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrum_model::PortRange;

    fn spec(allow: &[&str]) -> DestinationSpec {
        DestinationSpec {
            policy: DestinationPolicy {
                allow_networks: allow.iter().map(|s| (*s).to_owned()).collect(),
                allow_ports: vec![PortRange {
                    from: 8000,
                    to: 9000,
                }],
                allow_denied_networks: Vec::new(),
                jwks_hosts: Vec::new(),
            },
            platform: PlatformPolicy::default(),
            reserved: Vec::new(),
        }
    }

    fn budgets(in_flight: usize, ws: usize, rate: Option<u32>) -> TenantBudgets {
        TenantBudgets {
            max_in_flight: in_flight,
            max_websocket_connections: ws,
            rate: rate.map(|rps| TenantRate {
                requests_per_second: rps,
                burst: rps,
            }),
            ..TenantBudgets::default()
        }
    }

    // F-029: unchanged budgets keep the same semaphores and limiter across reloads; a changed
    // budget replaces exactly the affected one.
    #[test]
    fn f029_tenant_runtime_is_reused_when_unchanged_and_replaced_on_change() {
        let first = TenantRuntime::compile(
            "acme",
            &budgets(4, 2, Some(10)),
            spec(&["10.0.0.0/8"]),
            None,
        )
        .unwrap();
        let same = TenantRuntime::compile(
            "acme",
            &budgets(4, 2, Some(10)),
            spec(&["10.0.0.0/8"]),
            Some(&first),
        )
        .unwrap();
        assert!(Arc::ptr_eq(&first.in_flight, &same.in_flight));
        assert!(Arc::ptr_eq(&first.websockets, &same.websockets));
        assert!(Arc::ptr_eq(
            first.rate.as_ref().unwrap(),
            same.rate.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(&first.dest, &same.dest));

        let wider = TenantRuntime::compile(
            "acme",
            &budgets(8, 2, Some(10)),
            spec(&["10.0.0.0/8"]),
            Some(&first),
        )
        .unwrap();
        assert!(!Arc::ptr_eq(&first.in_flight, &wider.in_flight));
        assert_eq!(wider.in_flight.available_permits(), 8);
        assert!(Arc::ptr_eq(&first.websockets, &wider.websockets));
        assert!(Arc::ptr_eq(
            first.rate.as_ref().unwrap(),
            wider.rate.as_ref().unwrap()
        ));

        let faster = TenantRuntime::compile(
            "acme",
            &budgets(4, 2, Some(20)),
            spec(&["10.0.0.0/8"]),
            Some(&first),
        )
        .unwrap();
        assert!(!Arc::ptr_eq(
            first.rate.as_ref().unwrap(),
            faster.rate.as_ref().unwrap()
        ));
        assert!(Arc::ptr_eq(&first.in_flight, &faster.in_flight));

        let narrower = TenantRuntime::compile(
            "acme",
            &budgets(4, 2, Some(10)),
            spec(&["10.1.0.0/16"]),
            Some(&first),
        )
        .unwrap();
        assert!(!Arc::ptr_eq(&first.dest, &narrower.dest));
        assert!(!narrower.allows(SocketAddr::from(([10, 2, 0, 1], 8080))));
        assert!(first.allows(SocketAddr::from(([10, 2, 0, 1], 8080))));

        // a runtime of another tenant is never taken over, even with identical budgets
        let other = TenantRuntime::compile(
            "globex",
            &budgets(4, 2, Some(10)),
            spec(&["10.0.0.0/8"]),
            Some(&first),
        )
        .unwrap();
        assert!(!Arc::ptr_eq(&first.in_flight, &other.in_flight));
    }

    // F-029: permits already handed out drain into the old semaphore after a replacement and
    // the usage view reports the live holders.
    #[test]
    fn f029_usage_counts_held_permits() {
        let runtime =
            TenantRuntime::compile("acme", &budgets(3, 1, None), spec(&["10.0.0.0/8"]), None)
                .unwrap();
        let a = runtime.in_flight.clone().try_acquire_owned().unwrap();
        let b = runtime.websockets.clone().try_acquire_owned().unwrap();
        let usage = runtime.usage();
        assert_eq!((usage.in_flight, usage.websockets), (1, 1));
        drop((a, b));
        let usage = runtime.usage();
        assert_eq!((usage.in_flight, usage.websockets), (0, 0));
        // zero websocket budget disables upgrades
        let none =
            TenantRuntime::compile("acme", &budgets(3, 0, None), spec(&["10.0.0.0/8"]), None)
                .unwrap();
        assert!(none.websockets.clone().try_acquire_owned().is_err());
    }

    // ----- snapshot-level tests -----

    use crate::{Snapshot, UpstreamPool};
    use ferrum_model::{Endpoint, Upstream};

    fn tenancy_yaml(extra_route: &str, upstream_extra: &str) -> String {
        format!(
            "apiVersion: ferrum.io/v1alpha1\n\
             listeners:\n  - {{name: web, bind: '127.0.0.1:18080', protocol: http}}\n\
             routes:\n  - {{id: 'a/web', tenant: a, listener: web, host: a.test, pathPrefix: /, upstream: 'a/app'{extra_route}}}\n\
             upstreams:\n  - {{id: plat, endpoints: [{{address: '127.0.0.1:20003', weight: 1}}], healthCheck: {{path: /h, intervalMs: 1000, timeoutMs: 500, unhealthyThreshold: 2, healthyThreshold: 1}}}}\n  \
             - {{id: 'a/app', tenant: a, endpoints: [{{address: '127.0.0.1:20001', weight: 1}}, {{address: '127.0.0.1:20002', weight: 1}}], healthCheck: {{path: /h, intervalMs: 1000, timeoutMs: 500, unhealthyThreshold: 2, healthyThreshold: 1}}{upstream_extra}}}\n\
             tenancy:\n  tenants:\n    - id: a\n      hosts: ['a.test']\n      listeners: [web]\n      \
             destinations:\n        allowNetworks: ['127.0.0.1/32']\n        allowDeniedNetworks: ['127.0.0.1/32']\n        jwksHosts: ['idp.example.com']\n      budgets: {{maxJwksUrls: 1}}\n"
        )
    }

    fn compile(config: &Config) -> Result<Snapshot, SetupError> {
        Snapshot::compile(
            config,
            &ferrum_config::TlsAssets::default(),
            None,
            crate::distributed::Stores::Check,
        )
    }

    // F-030: health probes are request primitives; endpoints a tenant's policy denies are not
    // probed, platform-owned upstreams never are filtered.
    #[test]
    fn f030_probe_targets_skip_denied_tenant_endpoints_only() {
        let mut config = ferrum_config::parse(tenancy_yaml("", "").as_bytes()).expect("config");
        let all = compile(&config).expect("compile").probe_targets();
        assert_eq!(all.len(), 3, "positive control: every endpoint is probed");
        config.tenancy.as_mut().expect("tenancy").tenants[0]
            .destinations
            .allow_ports = vec![ferrum_model::PortRange {
            from: 20001,
            to: 20001,
        }];
        let filtered = compile(&config).expect("compile").probe_targets();
        let mut ports: Vec<u16> = filtered.iter().map(|t| t.address().port()).collect();
        ports.sort_unstable();
        assert_eq!(
            ports,
            vec![20001, 20003],
            "denied tenant endpoint skipped, platform kept"
        );
    }

    // F-030: tenant identity is part of the pool compile identity: identical settings of another
    // tenant (or the platform) never take over an existing pool and have their own pool group.
    #[test]
    fn f030_pool_compile_identity_includes_tenant() {
        let upstream = |tenant: Option<&str>| Upstream {
            id: "x".into(),
            endpoints: vec![Endpoint {
                address: SocketAddr::from(([127, 0, 0, 1], 20001)),
                weight: 1,
            }],
            tenant: tenant.map(str::to_owned),
            ..Upstream::default()
        };
        let assets = ferrum_config::TlsAssets::default();
        let a = UpstreamPool::compile(&upstream(Some("a")), &assets, None).expect("a");
        let same = UpstreamPool::compile(&upstream(Some("a")), &assets, Some(&a)).expect("same");
        assert!(
            Arc::ptr_eq(&a, &same),
            "positive control: unchanged settings are reused"
        );
        let b = UpstreamPool::compile(&upstream(Some("b")), &assets, Some(&a)).expect("b");
        assert!(!Arc::ptr_eq(&a, &b));
        assert_ne!(a.group, b.group);
        let platform = UpstreamPool::compile(&upstream(None), &assets, Some(&a)).expect("platform");
        assert!(!Arc::ptr_eq(&a, &platform));
        assert_ne!(a.group, platform.group);
        let other = UpstreamPool::compile(&upstream(Some("b")), &assets, None).expect("other");
        assert_ne!(
            b.group, other.group,
            "every compiled pool has its own group"
        );
    }

    // FR-17: a tenant route whose jwks.url host is not in the tenant's jwksHosts does not compile
    // (defence in depth behind config validation).
    #[test]
    fn fr17_tenant_jwks_host_must_be_listed() {
        let route = ", auth: {jwt: {issuers: ['i'], audiences: ['a'], algorithms: [RS256], jwks: {url: 'https://idp.example.com/jwks.json'}}}";
        let mut config = ferrum_config::parse(tenancy_yaml(route, "").as_bytes()).expect("config");
        assert!(
            compile(&config).is_ok(),
            "positive control: listed host compiles"
        );
        config.tenancy.as_mut().expect("tenancy").tenants[0]
            .destinations
            .jwks_hosts = vec!["other.example.com".to_owned()];
        let error = compile(&config).err().expect("must fail").to_string();
        assert!(error.contains("jwks.url host"), "{error}");
        assert!(
            !error.contains("idp.example.com"),
            "no host echo in the error: {error}"
        );
    }

    // Stores are shared by source, but never across destination policies: a tenant's fetch keeps
    // its own address guard even when the platform uses the same URL.
    #[test]
    fn fr17_jwks_stores_are_not_shared_across_owners() {
        let auth = ", auth: {jwt: {issuers: ['i'], audiences: ['a'], algorithms: [RS256], jwks: {url: 'https://idp.example.com/jwks.json'}}}";
        let mut config = ferrum_config::parse(tenancy_yaml(auth, "").as_bytes()).expect("config");
        let mut platform = config.routes[0].clone();
        assert!(platform.tenant.take().is_some());
        platform.id = "plat".into();
        platform.host = "plat.test".into();
        platform.upstream = "plat".into();
        config.routes.push(platform);
        let snapshot = compile(&config).expect("compile");
        assert_eq!(snapshot.policies.stores.len(), 2);
    }

    // FR-17/F-030: the JWKS store of a tenant route is bound to the tenant's destination policy:
    // a fetch to a denied address fails closed before any connection.
    #[tokio::test]
    async fn fr17_f030_tenant_jwks_fetch_is_bound_to_the_destination_policy() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let route = format!(
            ", auth: {{jwt: {{issuers: ['i'], audiences: ['a'], algorithms: [RS256], jwks: {{url: 'https://idp.example.com:{port}/jwks.json'}}}}}}"
        );
        let mut config = ferrum_config::parse(tenancy_yaml(&route, "").as_bytes()).expect("config");
        // Point the fetch at loopback with an allow-listed literal host the policy denies.
        config.routes[0]
            .auth
            .as_mut()
            .and_then(|a| a.jwt.as_mut())
            .and_then(|j| j.jwks.as_mut())
            .expect("jwks")
            .url = Some(format!("https://127.0.0.1:{port}/jwks.json"));
        let tenant = &mut config.tenancy.as_mut().expect("tenancy").tenants[0];
        tenant.destinations.jwks_hosts = vec!["127.0.0.1".to_owned()];
        tenant.destinations.allow_networks = vec!["10.0.0.0/8".to_owned()];
        let snapshot = compile(&config).expect("compile");
        let store = snapshot.policies.stores.first().expect("store").clone();
        let error = store.refresh().await.expect_err("denied address must fail");
        assert!(
            error.to_string().contains("destination not permitted"),
            "{error}"
        );
        assert!(
            listener.accept().is_err(),
            "the denied address was never connected to"
        );
    }

    // FR-17: a route or upstream naming a tenant that is not configured fails closed.
    #[test]
    fn fr17_unknown_tenant_tag_fails_closed() {
        let mut config = ferrum_config::parse(tenancy_yaml("", "").as_bytes()).expect("config");
        config.routes[0].tenant = Some("ghost".to_owned());
        assert!(compile(&config).is_err());
        let mut config = ferrum_config::parse(tenancy_yaml("", "").as_bytes()).expect("config");
        config.upstreams[1].tenant = Some("ghost".to_owned());
        assert!(compile(&config).is_err());
        // and a tenant tag without tenancy is refused as well
        let mut config = ferrum_config::parse(tenancy_yaml("", "").as_bytes()).expect("config");
        config.tenancy = None;
        assert!(compile(&config).is_err());
    }

    // FR-17 review finding: a tenant whose `rate` is below 4 cannot be given a whole-request
    // quarter bucket; it samples one candidate in four, so copies never exceed 25% of primaries.
    #[test]
    fn fr17_mirror_low_rate_tenant_is_sampled_at_a_quarter() {
        for rate in [1, 2, 3] {
            let tenant = TenantRuntime::for_test_with("acme", &budgets(64, 2, Some(rate)));
            let admitted = (0..100).filter(|_| tenant.admit_mirror().is_ok()).count();
            assert_eq!(admitted, 25, "rate {rate}");
        }
        // A rate of 4 or more keeps the token bucket: 4/4 = 1 token burst, then dropped.
        let tenant = TenantRuntime::for_test_with("acme", &budgets(64, 2, Some(4)));
        assert!(tenant.admit_mirror().is_ok());
        assert!(matches!(
            tenant.admit_mirror().map(|_| ()),
            Err(MirrorOutcome::DropTenantRate)
        ));
    }

    // FR-17 review finding: the mirror token is the last step, so copies refused for headroom
    // (or a lost permit race) never spend it.
    #[test]
    fn fr17_mirror_rate_token_is_not_spent_by_refused_copies() {
        let tenant = TenantRuntime::for_test_with("acme", &budgets(8, 2, Some(8)));
        // Hold more than half of maxInFlight: every copy is refused for headroom.
        let held: Vec<_> = (0..5)
            .map(|_| tenant.in_flight.clone().try_acquire_owned().unwrap())
            .collect();
        for _ in 0..10 {
            assert!(matches!(
                tenant.admit_mirror().map(|_| ()),
                Err(MirrorOutcome::DropTenantInFlight)
            ));
        }
        drop(held);
        // rate 8 -> mirror bucket 2/s with burst 2: both tokens are still there.
        let first = tenant.admit_mirror().expect("first copy");
        let second = tenant.admit_mirror().expect("second copy");
        drop((first, second));
        assert!(tenant.admit_mirror().is_err());
    }
}
