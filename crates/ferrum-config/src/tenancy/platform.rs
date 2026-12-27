//! Platform part of the tenancy validation (design section 3.1) and the deep (file) checks.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ferrum_model::{
    Config, MAX_GRANTS, MAX_TENANT_CERTIFICATES, MAX_TENANT_CONFIG_BYTES, MAX_TENANT_ENDPOINTS,
    MAX_TENANT_IN_FLIGHT, MAX_TENANT_JWKS_URLS, MAX_TENANT_LABELS, MAX_TENANT_LIST_ENTRIES,
    MAX_TENANT_RATE_LIMIT_KEYS, MAX_TENANT_ROUTES, MAX_TENANT_TIMEOUT_MS, MAX_TENANT_UPSTREAMS,
    MAX_TENANT_WEBSOCKETS, MAX_TENANT_WRITES_PER_MINUTE, MAX_TENANTS, MIN_TENANT_LABELS,
    TenancyConfig, Tenant,
};
use ferrum_tenancy::{
    Cidr, CompiledDestination, PLATFORM_OWNER, TenantId, confine_path, is_local_id, normalize_host,
    split_qualified,
};

use super::policy::gateway_tenant;
use crate::{ConfigError, MAX_LISTENER_CERTIFICATES};

type Result<T> = std::result::Result<T, ConfigError>;

fn err<T>(field: impl Into<String>, message: impl Into<String>) -> Result<T> {
    Err(ConfigError::new(field, message))
}

/// Default timeout a route without `timeoutMs` uses; a tenant cap below it would exclude every
/// route that relies on the default.
pub(crate) const DEFAULT_ROUTE_TIMEOUT_MS: u64 = 30_000;

/// Host claims of all tenants, for overlap detection and "is this host inside a claim" queries.
#[derive(Default)]
pub(crate) struct ClaimIndex {
    star: Option<String>,
    exact: BTreeMap<String, String>,
    wild: BTreeMap<String, String>,
}

/// Proper suffixes of a dotted name: `a.b.c` gives `b.c`, `c`.
fn proper_suffixes(name: &str) -> impl Iterator<Item = &str> {
    name.match_indices('.').map(move |(i, _)| &name[i + 1..])
}

impl ClaimIndex {
    /// Insert a normalized claim. `Err` when another tenant already holds the identical claim.
    fn insert(&mut self, tenant: &str, host: &str) -> std::result::Result<(), ()> {
        let slot = if host == "*" {
            if let Some(owner) = &self.star {
                return if owner == tenant { Ok(()) } else { Err(()) };
            }
            self.star = Some(tenant.to_owned());
            return Ok(());
        } else if let Some(suffix) = host.strip_prefix("*.") {
            self.wild.entry(suffix.to_owned())
        } else {
            self.exact.entry(host.to_owned())
        };
        let owner = slot.or_insert_with(|| tenant.to_owned());
        if owner == tenant { Ok(()) } else { Err(()) }
    }

    /// True when a claim of a tenant other than `tenant` covers or is covered by `host`.
    fn conflicts(&self, tenant: &str, host: &str) -> bool {
        let foreign = |owner: &String| owner != tenant;
        if self.star.as_ref().is_some_and(foreign) {
            return true;
        }
        if host == "*" {
            return self.exact.values().chain(self.wild.values()).any(foreign);
        }
        // Narrower foreign claims are found from their own side (each claim checks its proper
        // suffixes), so only the wider direction is scanned here.
        let name = host.strip_prefix("*.").unwrap_or(host);
        proper_suffixes(name).any(|s| self.wild.get(s).is_some_and(foreign))
    }

    /// True when some claim covers `host` (a normalized exact name or `*.suffix`).
    pub(crate) fn covers(&self, host: &str) -> bool {
        if self.star.is_some() {
            return true;
        }
        match host.strip_prefix("*.") {
            Some(name) => {
                self.wild.contains_key(name)
                    || proper_suffixes(name).any(|s| self.wild.contains_key(s))
            }
            None => {
                self.exact.contains_key(host)
                    || proper_suffixes(host).any(|s| self.wild.contains_key(s))
            }
        }
    }
}

fn check_cidrs(items: &[String], field: &str) -> Result<()> {
    if items.len() > MAX_TENANT_LIST_ENTRIES {
        return err(
            field,
            format!("expected at most {MAX_TENANT_LIST_ENTRIES} entries"),
        );
    }
    for (i, item) in items.iter().enumerate() {
        Cidr::parse(item).map_err(|e| ConfigError::new(format!("{field}[{i}]"), e.to_string()))?;
    }
    Ok(())
}

fn bounded(value: u64, min: u64, max: u64, field: String) -> Result<()> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        err(field, format!("expected between {min} and {max}"))
    }
}

/// Platform-level validity of `config.tenancy` (and of platform objects against it).
pub fn validate_tenancy(config: &Config) -> Result<()> {
    let Some(tenancy) = &config.tenancy else {
        return Ok(());
    };
    validate_tenants(config, tenancy)?;
    validate_grants(tenancy)?;
    validate_platform_objects(config, tenancy)
}

fn validate_tenants(config: &Config, tenancy: &TenancyConfig) -> Result<()> {
    if tenancy.tenants.is_empty() || tenancy.tenants.len() > MAX_TENANTS {
        return err(
            "tenancy.tenants",
            format!("expected between 1 and {MAX_TENANTS} tenants"),
        );
    }
    if !(MIN_TENANT_LABELS..=MAX_TENANT_LABELS).contains(&tenancy.max_tenant_labels) {
        return err(
            "tenancy.maxTenantLabels",
            format!("expected between {MIN_TENANT_LABELS} and {MAX_TENANT_LABELS}"),
        );
    }
    let platform = &tenancy.platform;
    check_cidrs(&platform.deny_networks, "tenancy.platform.denyNetworks")?;
    if platform.max_tenant_routes == Some(0) {
        return err(
            "tenancy.platform.maxTenantRoutes",
            "expected a positive number",
        );
    }
    let max_in_flight = config.limits.max_in_flight;
    let reserve = platform
        .reserve_in_flight
        .unwrap_or_else(|| (max_in_flight / 10).max(1));
    if reserve == 0 || reserve >= max_in_flight {
        return err(
            "tenancy.platform.reserveInFlight",
            "expected at least 1 and less than limits.maxInFlight",
        );
    }
    let listeners: BTreeSet<&str> = config.listeners.iter().map(|l| l.name.as_str()).collect();
    let mut ids = BTreeSet::new();
    let mut claims = ClaimIndex::default();
    let mut normalized: Vec<Vec<String>> = Vec::with_capacity(tenancy.tenants.len());
    for (i, tenant) in tenancy.tenants.iter().enumerate() {
        let base = format!("tenancy.tenants[{i}]");
        TenantId::parse(&tenant.id).map_err(|e| {
            ConfigError::new(format!("{base}.id"), format!("invalid tenant id ({e})"))
        })?;
        if !ids.insert(tenant.id.as_str()) {
            return err(format!("{base}.id"), "duplicate tenant id");
        }
        if tenant.hosts.is_empty() || tenant.hosts.len() > MAX_TENANT_LIST_ENTRIES {
            return err(
                format!("{base}.hosts"),
                format!("expected between 1 and {MAX_TENANT_LIST_ENTRIES} host claims"),
            );
        }
        let mut hosts = Vec::with_capacity(tenant.hosts.len());
        for (j, host) in tenant.hosts.iter().enumerate() {
            let Some(norm) = normalize_host(host) else {
                return err(
                    format!("{base}.hosts[{j}]"),
                    "expected a DNS name, a *.suffix wildcard or *",
                );
            };
            if claims.insert(&tenant.id, &norm).is_err() {
                return err(
                    format!("{base}.hosts[{j}]"),
                    "host claim overlaps another tenant's claim",
                );
            }
            hosts.push(norm);
        }
        normalized.push(hosts);
        if tenant.listeners.len() > MAX_TENANT_LIST_ENTRIES
            || tenant.gateways.len() > MAX_TENANT_LIST_ENTRIES
        {
            return err(base, "too many listeners or gateways");
        }
        for (j, name) in tenant.listeners.iter().enumerate() {
            if !listeners.contains(name.as_str()) {
                return err(format!("{base}.listeners[{j}]"), "listener does not exist");
            }
        }
        for (j, gateway) in tenant.gateways.iter().enumerate() {
            if split_qualified(gateway).is_none() {
                return err(format!("{base}.gateways[{j}]"), "expected namespace/name");
            }
        }
        if tenant
            .asset_dir
            .as_ref()
            .is_some_and(|p| p.as_os_str().is_empty())
            || tenant
                .token_file
                .as_ref()
                .is_some_and(|p| p.as_os_str().is_empty())
        {
            return err(base, "expected a non-empty path");
        }
        validate_budgets(tenant, &base, max_in_flight - reserve)?;
        validate_destinations(tenant, tenancy, &base)?;
    }
    // Review fix R1: shared caps must not be oversubscribed, otherwise one tenant growing
    // its slice would evict another tenant's accepted objects at compose time.
    // Only the platform's own routes shrink the pool: in a composed config the tenants' routes
    // are what the pool is for. The tenants of a Gateway (see `gateway_tenant`) share no pool with
    // its platform routes: there the controller holds back whole routes at the cap, and failing
    // the whole config would freeze the Gateway for a sum that the policy load already accepted.
    let platform_routes = if tenancy.tenants.iter().all(gateway_tenant) {
        0
    } else {
        config.routes.iter().filter(|r| r.tenant.is_none()).count()
    };
    let route_pool = platform
        .max_tenant_routes
        .unwrap_or(usize::MAX)
        .min(crate::MAX_ROUTES.saturating_sub(platform_routes));
    let route_sum = tenancy
        .tenants
        .iter()
        .fold(0usize, |a, t| a.saturating_add(t.budgets.max_routes));
    if route_sum > route_pool {
        return err(
            "tenancy.tenants",
            format!(
                "the sum of tenant maxRoutes ({route_sum}) exceeds the platform route pool ({route_pool})"
            ),
        );
    }
    for listener in config.listeners.iter().filter(|l| l.tls.is_some()) {
        let carried = listener.tls.as_ref().map_or(0, |tls| {
            tls.certificates
                .iter()
                .filter(|c| c.tenant.is_none())
                .count()
                + usize::from(tls.cert_file.is_some())
        });
        let sum = tenancy
            .tenants
            .iter()
            .filter(|t| t.listeners.contains(&listener.name))
            .fold(0usize, |a, t| a.saturating_add(t.budgets.max_certificates));
        if sum > 0 && carried.saturating_add(sum) > MAX_LISTENER_CERTIFICATES {
            return err(
                "tenancy.tenants",
                format!(
                    "the sum of tenant maxCertificates on listener {} exceeds its certificate cap",
                    listener.name
                ),
            );
        }
    }
    // Review fix R5: asset directories must be disjoint (equal or nested roots share confinement).
    for (i, a) in tenancy.tenants.iter().enumerate() {
        let Some(pa) = &a.asset_dir else { continue };
        for (j, b) in tenancy.tenants.iter().enumerate().skip(i + 1) {
            let Some(pb) = &b.asset_dir else { continue };
            if pa.starts_with(pb) || pb.starts_with(pa) {
                return err(
                    format!("tenancy.tenants[{j}].assetDir"),
                    "assetDir equals or nests another tenant's assetDir",
                );
            }
        }
    }
    // Overlap across tenants: each claim against the claims of all other tenants.
    for (i, tenant) in tenancy.tenants.iter().enumerate() {
        for (j, host) in normalized[i].iter().enumerate() {
            if claims.conflicts(&tenant.id, host) {
                return err(
                    format!("tenancy.tenants[{i}].hosts[{j}]"),
                    "host claim overlaps another tenant's claim",
                );
            }
        }
    }
    Ok(())
}

fn validate_budgets(tenant: &Tenant, base: &str, in_flight_cap: usize) -> Result<()> {
    let b = &tenant.budgets;
    let f = |name: &str| format!("{base}.budgets.{name}");
    bounded(
        b.max_routes as u64,
        1,
        MAX_TENANT_ROUTES as u64,
        f("maxRoutes"),
    )?;
    bounded(
        b.max_upstreams as u64,
        1,
        MAX_TENANT_UPSTREAMS as u64,
        f("maxUpstreams"),
    )?;
    bounded(
        b.max_endpoints as u64,
        1,
        MAX_TENANT_ENDPOINTS as u64,
        f("maxEndpoints"),
    )?;
    let cert_cap = MAX_TENANT_CERTIFICATES.min(MAX_LISTENER_CERTIFICATES);
    bounded(
        b.max_certificates as u64,
        0,
        cert_cap as u64,
        f("maxCertificates"),
    )?;
    bounded(
        b.max_config_bytes as u64,
        1,
        MAX_TENANT_CONFIG_BYTES as u64,
        f("maxConfigBytes"),
    )?;
    bounded(
        b.max_in_flight as u64,
        1,
        MAX_TENANT_IN_FLIGHT as u64,
        f("maxInFlight"),
    )?;
    if b.max_in_flight > in_flight_cap {
        return err(
            f("maxInFlight"),
            "exceeds limits.maxInFlight minus the platform reserve",
        );
    }
    bounded(
        b.max_websocket_connections as u64,
        0,
        MAX_TENANT_WEBSOCKETS as u64,
        f("maxWebsocketConnections"),
    )?;
    bounded(
        b.max_rate_limit_keys as u64,
        0,
        MAX_TENANT_RATE_LIMIT_KEYS as u64,
        f("maxRateLimitKeys"),
    )?;
    bounded(
        b.max_jwks_urls as u64,
        0,
        MAX_TENANT_JWKS_URLS as u64,
        f("maxJwksUrls"),
    )?;
    bounded(
        b.max_timeout_ms,
        DEFAULT_ROUTE_TIMEOUT_MS,
        MAX_TENANT_TIMEOUT_MS,
        f("maxTimeoutMs"),
    )?;
    bounded(
        u64::from(b.max_writes_per_minute),
        1,
        u64::from(MAX_TENANT_WRITES_PER_MINUTE),
        f("maxWritesPerMinute"),
    )?;
    if let Some(rate) = &b.rate
        && (rate.requests_per_second == 0 || rate.burst == 0)
    {
        return err(f("rate"), "expected positive requestsPerSecond and burst");
    }
    Ok(())
}

fn validate_destinations(tenant: &Tenant, tenancy: &TenancyConfig, base: &str) -> Result<()> {
    let d = &tenant.destinations;
    check_cidrs(
        &d.allow_networks,
        &format!("{base}.destinations.allowNetworks"),
    )?;
    check_cidrs(
        &d.allow_denied_networks,
        &format!("{base}.destinations.allowDeniedNetworks"),
    )?;
    for (i, h) in d.jwks_hosts.iter().enumerate() {
        if h.is_empty() || normalize_host(h).is_none_or(|n| n.starts_with('*')) {
            return err(
                format!("{base}.destinations.jwksHosts[{i}]"),
                "expected an exact DNS name",
            );
        }
    }
    CompiledDestination::compile(d, &tenancy.platform, &[])
        .map(|_| ())
        .map_err(|e| ConfigError::new(format!("{base}.destinations"), e.to_string()))
}

fn validate_grants(tenancy: &TenancyConfig) -> Result<()> {
    if tenancy.grants.len() > MAX_GRANTS {
        return err(
            "tenancy.grants",
            format!("expected at most {MAX_GRANTS} grants"),
        );
    }
    let known: BTreeSet<&str> = tenancy.tenants.iter().map(|t| t.id.as_str()).collect();
    for (i, grant) in tenancy.grants.iter().enumerate() {
        let base = format!("tenancy.grants[{i}]");
        if grant.owner != PLATFORM_OWNER && !known.contains(grant.owner.as_str()) {
            return err(format!("{base}.owner"), "unknown tenant");
        }
        if !known.contains(grant.to.as_str()) {
            return err(format!("{base}.to"), "unknown tenant");
        }
        if grant.owner == grant.to {
            return err(format!("{base}.to"), "a tenant cannot grant to itself");
        }
        if grant.name != "*" && !is_local_id(&grant.name) {
            return err(format!("{base}.name"), "expected a local id or *");
        }
    }
    Ok(())
}

/// Dedicated listeners (`listeners[].tenant`) and their connection caps.
fn validate_dedicated_listeners(config: &Config, tenancy: &TenancyConfig) -> Result<()> {
    for (i, listener) in config.listeners.iter().enumerate() {
        let base = format!("listeners[{i}]");
        let Some(owner) = listener.tenant.as_deref() else {
            if listener.max_connections.is_some() {
                return err(
                    format!("{base}.maxConnections"),
                    "maxConnections requires a dedicated listener (tenant)",
                );
            }
            continue;
        };
        let Some(tenant) = tenancy.tenants.iter().find(|t| t.id == owner) else {
            return err(format!("{base}.tenant"), "unknown tenant");
        };
        let k8s_style = tenant.listeners.is_empty() && !tenant.gateways.is_empty();
        if !k8s_style && !tenant.listeners.contains(&listener.name) {
            return err(
                format!("{base}.tenant"),
                "the tenant must list its dedicated listener in tenancy.tenants[].listeners",
            );
        }
        if let Some(other) = tenancy
            .tenants
            .iter()
            .find(|t| t.id != owner && t.listeners.contains(&listener.name))
        {
            return err(
                format!("{base}.tenant"),
                format!(
                    "listener is dedicated to {owner} but also listed by tenant {}",
                    other.id
                ),
            );
        }
        if let Some(max) = listener.max_connections {
            if !(1..=config.limits.max_connections).contains(&max) {
                return err(
                    format!("{base}.maxConnections"),
                    format!(
                        "expected between 1 and limits.maxConnections ({})",
                        config.limits.max_connections
                    ),
                );
            }
            if let Some(budget) = tenant.budgets.max_connections
                && max > budget
            {
                return err(
                    format!("{base}.maxConnections"),
                    format!("exceeds the tenant's budgets.maxConnections ({budget})"),
                );
            }
        }
    }
    // Tenant-wide connection budget: only attributable on dedicated listeners, so the tenant
    // must own at least one; shared listeners are bounded by maxInFlight/rate only.
    for (i, tenant) in tenancy.tenants.iter().enumerate() {
        let Some(budget) = tenant.budgets.max_connections else {
            continue;
        };
        let field = format!("tenancy.tenants[{i}].budgets.maxConnections");
        if !(1..=config.limits.max_connections).contains(&budget) {
            return err(
                field,
                format!(
                    "expected between 1 and limits.maxConnections ({})",
                    config.limits.max_connections
                ),
            );
        }
        if !config
            .listeners
            .iter()
            .any(|l| l.tenant.as_deref() == Some(tenant.id.as_str()))
        {
            return err(
                field,
                "requires at least one dedicated listener (listeners[].tenant); connections on shared listeners cannot be attributed before routing",
            );
        }
    }
    Ok(())
}

fn validate_platform_objects(config: &Config, tenancy: &TenancyConfig) -> Result<()> {
    validate_dedicated_listeners(config, tenancy)?;
    let mut claims = ClaimIndex::default();
    for tenant in &tenancy.tenants {
        for host in &tenant.hosts {
            if let Some(norm) = normalize_host(host) {
                let _ = claims.insert(&tenant.id, &norm);
            }
        }
    }
    let tenant_ids: BTreeSet<&str> = tenancy.tenants.iter().map(|t| t.id.as_str()).collect();
    let owned_prefix = |id: &str| split_qualified(id).is_some_and(|(p, _)| tenant_ids.contains(p));
    for (i, route) in config.routes.iter().enumerate() {
        if route.tenant.is_some() {
            continue;
        }
        if config
            .listeners
            .iter()
            .any(|l| l.name == route.listener && l.tenant.is_some())
        {
            return err(
                format!("routes[{i}].listener"),
                "platform routes cannot attach to a tenant-dedicated listener",
            );
        }
        if owned_prefix(&route.id) {
            return err(
                format!("routes[{i}].id"),
                "platform object ids must not start with a tenant id and '/'",
            );
        }
        if normalize_host(&route.host).is_some_and(|h| claims.covers(&h)) {
            return err(
                format!("routes[{i}].host"),
                "host is inside a tenant's host claims",
            );
        }
    }
    for (i, upstream) in config.upstreams.iter().enumerate() {
        if upstream.tenant.is_none() && owned_prefix(&upstream.id) {
            return err(
                format!("upstreams[{i}].id"),
                "platform object ids must not start with a tenant id and '/'",
            );
        }
    }
    Ok(())
}

/// The confinement root of a tenant, when file references must be confined (not Kubernetes style).
fn asset_root_of(tenant: &Tenant) -> Option<Option<&Path>> {
    if tenant.listeners.is_empty() && !tenant.gateways.is_empty() {
        return None;
    }
    Some(tenant.asset_dir.as_deref())
}

/// Confine an absolute (composed) path to `root`: lexical or canonical prefix, then
/// `confine_path` (symlinks followed).
pub(crate) fn confine_absolute(root: &Path, path: &Path) -> std::result::Result<PathBuf, String> {
    let relative = match path.strip_prefix(root) {
        Ok(rel) => rel.to_path_buf(),
        Err(_) => {
            let canonical = root
                .canonicalize()
                .map_err(|_| "tenant asset directory is unavailable".to_owned())?;
            path.strip_prefix(&canonical)
                .map(Path::to_path_buf)
                .map_err(|_| "path is outside the tenant asset directory".to_owned())?
        }
    };
    confine_path(root, &relative).map_err(|e| e.to_string())
}

/// Deep checks for tenancy: tenant token files, distinct credentials, and confinement of every
/// file reference of tenant-tagged objects.
pub(crate) fn validate_tenancy_assets(config: &Config) -> Result<()> {
    let Some(tenancy) = &config.tenancy else {
        return Ok(());
    };
    let mut digests: Vec<String> = Vec::new();
    if let Some(admin) = &config.admin
        && let Ok(bytes) = crate::read_limited(
            &admin.auth_token_file,
            crate::v02::MAX_SECRET_BYTES,
            "admin.authTokenFile",
        )
    {
        digests.push(crate::sha256_hex(bytes.trim_ascii()));
    }
    for (i, tenant) in tenancy.tenants.iter().enumerate() {
        let Some(path) = &tenant.token_file else {
            continue;
        };
        let field = format!("tenancy.tenants[{i}].tokenFile");
        crate::v02::check_secret_file(path, &field)?;
        let bytes = crate::read_limited(path, crate::v02::MAX_SECRET_BYTES, &field)?;
        let digest = crate::sha256_hex(bytes.trim_ascii());
        if digests.contains(&digest) {
            return err(field, "token duplicates another credential");
        }
        digests.push(digest);
    }
    let by_id: BTreeMap<&str, &Tenant> =
        tenancy.tenants.iter().map(|t| (t.id.as_str(), t)).collect();
    let confine = |tenant: &str, path: &Path, field: String| -> Result<()> {
        let Some(t) = by_id.get(tenant) else {
            return err(field, "unknown tenant");
        };
        let Some(root) = asset_root_of(t) else {
            return Ok(());
        };
        let Some(root) = root else {
            return err(field, "tenant asset directory is not configured");
        };
        confine_absolute(root, path)
            .map(|_| ())
            .map_err(|message| ConfigError::new(field, message))
    };
    for (i, route) in config.routes.iter().enumerate() {
        let Some(tenant) = &route.tenant else {
            continue;
        };
        let Some(jwt) = route.auth.as_ref().and_then(|a| a.jwt.as_ref()) else {
            continue;
        };
        let base = format!("routes[{i}].auth.jwt");
        if let Some(file) = jwt.jwks.as_ref().and_then(|j| j.file.as_ref()) {
            confine(tenant, file, format!("{base}.jwks.file"))?;
        }
        if let Some(file) = &jwt.hmac_secret_file {
            confine(tenant, file, format!("{base}.hmacSecretFile"))?;
        }
    }
    for (i, upstream) in config.upstreams.iter().enumerate() {
        if let (Some(tenant), Some(ca)) = (&upstream.tenant, &upstream.ca_file) {
            confine(tenant, ca, format!("upstreams[{i}].caFile"))?;
        }
    }
    for (i, listener) in config.listeners.iter().enumerate() {
        let Some(tls) = &listener.tls else { continue };
        for (j, cert) in tls.certificates.iter().enumerate() {
            let Some(tenant) = &cert.tenant else { continue };
            let base = format!("listeners[{i}].tls.certificates[{j}]");
            confine(tenant, &cert.cert_file, format!("{base}.certFile"))?;
            confine(tenant, &cert.key_file, format!("{base}.keyFile"))?;
            if cert.hosts.is_empty()
                && let Some(t) = by_id.get(tenant.as_str())
            {
                let (chain, _) = crate::read_credentials(&cert.cert_file, &cert.key_file, &base)?;
                let names = chain
                    .first()
                    .map(crate::certificate_names)
                    .unwrap_or_default();
                if names.is_empty()
                    || !names
                        .iter()
                        .all(|n| ferrum_tenancy::covered_by_any(&t.hosts, n))
                {
                    return err(
                        format!("{base}.certFile"),
                        "certificate names are not covered by the tenant's host claims",
                    );
                }
            }
        }
    }
    Ok(())
}
