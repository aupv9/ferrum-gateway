//! Policy checks shared by `compose` (per slice object) and `verify_composed` (per tagged
//! object), so the two can never disagree.

use ferrum_model::{Config, Route, TenancyConfig, Tenant, Upstream, parse_route_host};
use ferrum_tenancy::{
    CompiledDestination, DenyReason, ExclusionReason, PLATFORM_OWNER, Verdict, covered_by_any,
    normalize_host,
};

/// A policy violation: stable reason, field path relative to the object, short message.
#[derive(Clone, Debug)]
pub(crate) struct Violation {
    pub reason: ExclusionReason,
    pub field: String,
    pub message: String,
}

pub(crate) fn viol(
    reason: ExclusionReason,
    field: impl Into<String>,
    message: impl Into<String>,
) -> Violation {
    Violation {
        reason,
        field: field.into(),
        message: message.into(),
    }
}

/// True when `grant` `(owner, name)` lets tenant `to` use the upstream.
pub(crate) fn grant_allows(tenancy: &TenancyConfig, owner: &str, names: &[&str], to: &str) -> bool {
    tenancy.grants.iter().any(|g| {
        g.owner == owner && g.to == to && (g.name == "*" || names.iter().any(|n| *n == g.name))
    })
}

/// Listener permission. Kubernetes-style tenants (no `listeners`, some `gateways`) skip the check
/// because the translator owns it.
pub(crate) fn listener_permitted(tenant: &Tenant, listener: &str) -> bool {
    if tenant.listeners.is_empty() && !tenant.gateways.is_empty() {
        return true;
    }
    tenant.listeners.iter().any(|l| l == listener)
}

/// Upstream ids referenced by a route (single upstream, weighted backends and mirrors).
pub(crate) fn route_refs(route: &Route) -> impl Iterator<Item = (String, &str)> {
    let single =
        (!route.upstream.is_empty()).then(|| ("upstream".to_owned(), route.upstream.as_str()));
    let backends = route.backends.iter().enumerate().filter_map(|(i, b)| {
        b.upstream
            .as_deref()
            .map(|u| (format!("backends[{i}].upstream"), u))
    });
    let mirrors = route
        .mirrors
        .iter()
        .enumerate()
        .map(|(i, m)| (format!("mirrors[{i}].upstream"), m.upstream.as_str()));
    single.into_iter().chain(backends).chain(mirrors)
}

/// Sum of `rateLimit.maxKeys` and `preAuthRateLimit.maxKeys`.
pub fn rate_limit_keys(route: &Route) -> usize {
    let own = route.rate_limit.as_ref().map_or(0, |r| r.max_keys);
    let pre = route
        .auth
        .as_ref()
        .and_then(|a| a.jwt.as_ref())
        .and_then(|j| j.pre_auth_rate_limit.as_ref())
        .map_or(0, |p| p.max_keys);
    own.saturating_add(pre)
}

/// The JWKS URL a route fetches its keys from.
pub fn jwks_url(route: &Route) -> Option<&str> {
    route
        .auth
        .as_ref()?
        .jwt
        .as_ref()?
        .jwks
        .as_ref()?
        .url
        .as_deref()
}

/// Host part of an `https://` URL (brackets removed), without port.
pub fn url_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    if let Some(v6) = authority.strip_prefix('[') {
        return v6.split_once(']').map(|(ip, _)| ip);
    }
    let host = authority.split(':').next()?;
    (!host.is_empty()).then_some(host)
}

fn deny_text(reason: DenyReason) -> &'static str {
    match reason {
        DenyReason::BuiltinRange => "address is in a range that is always denied",
        DenyReason::PlatformRange => "address is in a platform-denied range",
        DenyReason::NotAllowedNetwork => "address is outside the tenant's allowed networks",
        DenyReason::PortNotAllowed => "port is not allowed for this tenant",
        DenyReason::NoAllowedNetworks => "tenant has no allowed networks",
    }
}

/// Destination check of every endpoint of an upstream (`field` is relative to the upstream).
pub(crate) fn endpoint_violation(
    dest: &CompiledDestination,
    upstream: &Upstream,
) -> Option<Violation> {
    for (i, endpoint) in upstream.endpoints.iter().enumerate() {
        if let Verdict::Denied(reason) = dest.check(endpoint.address) {
            return Some(viol(
                ExclusionReason::DestinationDenied,
                format!("endpoints[{i}].address"),
                deny_text(reason),
            ));
        }
    }
    None
}

/// Route policy independent of references: host claim, timeout cap, websocket flag, JWKS URL.
/// `field` is relative to the route.
pub(crate) fn route_policy_violation(
    route: &Route,
    tenant: &Tenant,
    dest: &CompiledDestination,
) -> Option<Violation> {
    let claimed = normalize_host(&route.host).is_some_and(|host| {
        parse_route_host(&host).is_ok() && covered_by_any(&tenant.hosts, &host)
    });
    if !claimed {
        return Some(viol(
            ExclusionReason::HostNotOwned,
            "host",
            "host is not covered by the tenant's host claims",
        ));
    }
    // `timeoutMs: 0` would remove the deadline altogether (F-046): not within any budget.
    if let Some(ms) = route.timeout_ms
        && (ms == 0 || ms > tenant.budgets.max_timeout_ms)
    {
        return Some(viol(
            ExclusionReason::QuotaExceeded,
            "timeoutMs",
            "timeout exceeds the tenant's maxTimeoutMs",
        ));
    }
    if let Some(ms) = route.backend_timeout_ms
        && ms > tenant.budgets.max_timeout_ms
    {
        return Some(viol(
            ExclusionReason::QuotaExceeded,
            "backendTimeoutMs",
            "timeout exceeds the tenant's maxTimeoutMs",
        ));
    }
    if let Some(cors) = &route.cors
        && cors.allow_credentials
        && cors.allow_origins.iter().any(|o| o == "*")
    {
        return Some(viol(
            ExclusionReason::FeatureNotPermitted,
            "cors.allowCredentials",
            "allowOrigins * cannot be combined with allowCredentials for a tenant route",
        ));
    }
    if route.websocket && tenant.budgets.max_websocket_connections == 0 {
        return Some(viol(
            ExclusionReason::FeatureNotPermitted,
            "websocket",
            "WebSocket routes are not permitted for this tenant",
        ));
    }
    if let Some(url) = jwks_url(route) {
        let field = "auth.jwt.jwks.url";
        if tenant.budgets.max_jwks_urls == 0 {
            return Some(viol(
                ExclusionReason::FeatureNotPermitted,
                field,
                "fetching a JWKS URL is not permitted for this tenant",
            ));
        }
        let Some(host) = url_host(url) else {
            return Some(viol(
                ExclusionReason::InvalidSlice,
                field,
                "expected an https URL",
            ));
        };
        if !dest.jwks_host_allowed(host) {
            return Some(viol(
                ExclusionReason::FeatureNotPermitted,
                field,
                "JWKS host is not in the tenant's jwksHosts",
            ));
        }
        if let Ok(ip) = host.parse::<std::net::IpAddr>()
            && let Verdict::Denied(reason) = dest.check_ip(ip)
        {
            return Some(viol(
                ExclusionReason::DestinationDenied,
                field,
                deny_text(reason),
            ));
        }
    }
    None
}

/// Compile a tenant's destination policy against the platform policy.
pub(crate) fn compile_destination(
    tenant: &Tenant,
    config: &Config,
    reserved: &[std::net::SocketAddr],
) -> Result<CompiledDestination, String> {
    let platform = config
        .tenancy
        .as_ref()
        .map(|t| t.platform.clone())
        .unwrap_or_default();
    CompiledDestination::compile(&tenant.destinations, &platform, reserved)
        .map_err(|error| error.to_string())
}

pub(crate) const PLATFORM: &str = PLATFORM_OWNER;

/// Dedicated-listener rule: a listener owned by tenant `T` accepts only routes tagged `T`.
/// `route_tenant` is `None` for platform routes. Returns false when the route may not attach.
pub(crate) fn listener_dedication_allows(
    config: &Config,
    listener: &str,
    route_tenant: Option<&str>,
) -> bool {
    match config
        .listeners
        .iter()
        .find(|l| l.name == listener)
        .and_then(|l| l.tenant.as_deref())
    {
        None => true,
        Some(owner) => route_tenant == Some(owner),
    }
}
