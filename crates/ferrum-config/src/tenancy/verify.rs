//! Publish-time ownership re-check of tenant-tagged objects (design section 3.1).

use std::collections::BTreeMap;
use std::net::SocketAddr;

use ferrum_model::{Config, TenancyConfig, Tenant, Upstream};
use ferrum_tenancy::{
    CompiledDestination, ExclusionReason, covered_by_any, normalize_host, qualify,
};

use super::policy::{
    PLATFORM, Violation, compile_destination, endpoint_violation, grant_allows, jwks_url,
    listener_dedication_allows, listener_permitted, rate_limit_keys, route_policy_violation,
    route_refs, viol,
};
use crate::ConfigError;

type Result<T> = std::result::Result<T, ConfigError>;

fn fail<T>(field: String, v: Violation) -> Result<T> {
    Err(ConfigError::new(
        format!("{field}.{}", v.field)
            .trim_end_matches('.')
            .to_owned(),
        v.message,
    ))
}

#[derive(Default)]
struct Counts {
    routes: usize,
    upstreams: usize,
    endpoints: usize,
    certificates: usize,
    rate_keys: usize,
    jwks: usize,
}

/// Check every tenant-tagged object of `config` against `config.tenancy`.
pub fn verify_composed(config: &Config, reserved: &[SocketAddr]) -> Result<()> {
    let Some(tenancy) = &config.tenancy else {
        return super::slice::reject_tenant_fields(config);
    };
    let tenants: BTreeMap<&str, &Tenant> =
        tenancy.tenants.iter().map(|t| (t.id.as_str(), t)).collect();
    let mut dests: BTreeMap<&str, CompiledDestination> = BTreeMap::new();
    for (i, tenant) in tenancy.tenants.iter().enumerate() {
        let dest = compile_destination(tenant, config, reserved)
            .map_err(|m| ConfigError::new(format!("tenancy.tenants[{i}].destinations"), m))?;
        dests.insert(tenant.id.as_str(), dest);
    }
    let upstreams: BTreeMap<&str, &Upstream> = config
        .upstreams
        .iter()
        .map(|u| (u.id.as_str(), u))
        .collect();
    let mut counts: BTreeMap<&str, Counts> = BTreeMap::new();
    let tenant_of =
        |field: String, name: &Option<String>| -> Result<Option<(&Tenant, &CompiledDestination)>> {
            match name {
                None => Ok(None),
                Some(n) => match (tenants.get(n.as_str()), dests.get(n.as_str())) {
                    (Some(t), Some(d)) => Ok(Some((*t, d))),
                    _ => Err(ConfigError::new(field, "unknown tenant")),
                },
            }
        };

    for (i, upstream) in config.upstreams.iter().enumerate() {
        let base = format!("upstreams[{i}]");
        let Some((tenant, dest)) = tenant_of(format!("{base}.tenant"), &upstream.tenant)? else {
            continue;
        };
        if let Some(v) = endpoint_violation(dest, upstream) {
            return fail(base, v);
        }
        let c = counts.entry(tenant.id.as_str()).or_default();
        c.upstreams += 1;
        c.endpoints = c.endpoints.saturating_add(upstream.endpoints.len());
        if c.upstreams > tenant.budgets.max_upstreams {
            return fail(
                base,
                viol(
                    ExclusionReason::QuotaExceeded,
                    "id",
                    "tenant upstream budget exceeded",
                ),
            );
        }
        if c.endpoints > tenant.budgets.max_endpoints {
            return fail(
                base,
                viol(
                    ExclusionReason::QuotaExceeded,
                    "endpoints",
                    "tenant endpoint budget exceeded",
                ),
            );
        }
    }

    let mut total_routes = 0usize;
    for (i, route) in config.routes.iter().enumerate() {
        let base = format!("routes[{i}]");
        let Some((tenant, dest)) = tenant_of(format!("{base}.tenant"), &route.tenant)? else {
            continue;
        };
        if !config.listeners.iter().any(|l| l.name == route.listener) {
            return fail(
                base,
                viol(
                    ExclusionReason::UnknownListener,
                    "listener",
                    "listener does not exist",
                ),
            );
        }
        if !listener_permitted(tenant, &route.listener) {
            return fail(
                base,
                viol(
                    ExclusionReason::ListenerNotPermitted,
                    "listener",
                    "listener is not permitted for the tenant",
                ),
            );
        }
        if !listener_dedication_allows(config, &route.listener, Some(&tenant.id)) {
            return fail(
                base,
                viol(
                    ExclusionReason::ListenerNotPermitted,
                    "listener",
                    "listener is dedicated to another tenant",
                ),
            );
        }
        if let Some(v) = route_policy_violation(route, tenant, dest) {
            return fail(base, v);
        }
        for (field, reference) in route_refs(route) {
            if let Some(v) = ref_violation(tenancy, tenant, reference, &upstreams, &field) {
                return fail(base, v);
            }
        }
        let c = counts.entry(tenant.id.as_str()).or_default();
        c.routes += 1;
        c.rate_keys = c.rate_keys.saturating_add(rate_limit_keys(route));
        c.jwks += usize::from(jwks_url(route).is_some());
        total_routes += 1;
        let b = &tenant.budgets;
        let over = if c.routes > b.max_routes {
            Some(("id", "tenant route budget exceeded"))
        } else if c.rate_keys > b.max_rate_limit_keys {
            Some(("rateLimit", "tenant rate-limit key budget exceeded"))
        } else if c.jwks > b.max_jwks_urls {
            Some(("auth.jwt.jwks.url", "tenant JWKS URL budget exceeded"))
        } else if tenancy
            .platform
            .max_tenant_routes
            .is_some_and(|m| total_routes > m)
        {
            Some(("id", "platform tenant route budget exceeded"))
        } else {
            None
        };
        if let Some((field, message)) = over {
            return fail(base, viol(ExclusionReason::QuotaExceeded, field, message));
        }
    }

    for (i, listener) in config.listeners.iter().enumerate() {
        let Some(tls) = &listener.tls else { continue };
        for (j, cert) in tls.certificates.iter().enumerate() {
            let base = format!("listeners[{i}].tls.certificates[{j}]");
            let Some((tenant, _)) = tenant_of(format!("{base}.tenant"), &cert.tenant)? else {
                continue;
            };
            if cert.default {
                return fail(
                    base,
                    viol(
                        ExclusionReason::ListenerNotPermitted,
                        "default",
                        "a tenant certificate cannot be the default",
                    ),
                );
            }
            if listener.protocol != ferrum_model::ListenerProtocol::Https
                || !listener_permitted(tenant, &listener.name)
            {
                return fail(
                    base,
                    viol(
                        ExclusionReason::ListenerNotPermitted,
                        "tenant",
                        "listener is not permitted for the tenant",
                    ),
                );
            }
            for (k, host) in cert.hosts.iter().enumerate() {
                let ok = normalize_host(host).is_some_and(|h| covered_by_any(&tenant.hosts, &h));
                if !ok {
                    return fail(
                        base,
                        viol(
                            ExclusionReason::HostNotOwned,
                            format!("hosts[{k}]"),
                            "host is not covered by the tenant's host claims",
                        ),
                    );
                }
            }
            let c = counts.entry(tenant.id.as_str()).or_default();
            c.certificates += 1;
            if c.certificates > tenant.budgets.max_certificates {
                return fail(
                    base,
                    viol(
                        ExclusionReason::QuotaExceeded,
                        "tenant",
                        "tenant certificate budget exceeded",
                    ),
                );
            }
        }
    }
    Ok(())
}

/// Grant rule for a reference found in a composed route of `tenant`.
fn ref_violation(
    tenancy: &TenancyConfig,
    tenant: &Tenant,
    reference: &str,
    upstreams: &BTreeMap<&str, &Upstream>,
    field: &str,
) -> Option<Violation> {
    let Some(target) = upstreams.get(reference) else {
        return Some(viol(
            ExclusionReason::RefNotFound,
            field,
            "upstream does not exist",
        ));
    };
    match target.tenant.as_deref() {
        Some(owner) if owner == tenant.id => None,
        Some(owner) => {
            let qualified = qualify(owner, "");
            let local = reference.strip_prefix(&qualified).unwrap_or(reference);
            if grant_allows(tenancy, owner, &[reference, local], &tenant.id) {
                None
            } else {
                Some(viol(
                    ExclusionReason::RefNotPermitted,
                    field,
                    "upstream belongs to another owner and is not granted",
                ))
            }
        }
        None => {
            if grant_allows(tenancy, PLATFORM, &[reference], &tenant.id) {
                None
            } else {
                Some(viol(
                    ExclusionReason::RefNotPermitted,
                    field,
                    "upstream belongs to another owner and is not granted",
                ))
            }
        }
    }
}
