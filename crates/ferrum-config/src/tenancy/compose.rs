//! Composition of a platform base and tenant slices into one ordinary configuration
//! (design section 4.1). Pure apart from reading asset files named by slices.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ferrum_model::{
    API_VERSION, Config, ListenerCertificate, ListenerProtocol, Route, Tenant, TenantSlice,
};
use ferrum_tenancy::{
    CompiledDestination, Exclusion, ExclusionReason, ObjectKind, RefTarget, TenantComposition,
    classify_ref, confine_path, covered_by_any, is_local_id, qualify,
};

use super::policy::{
    PLATFORM, Violation, compile_destination, endpoint_violation, grant_allows, jwks_url,
    listener_permitted, rate_limit_keys, route_policy_violation, route_refs, viol,
};
use super::{ComposeContext, ComposeError, Composed, SliceError};
use crate::{ConfigError, MAX_CERTIFICATE_HOSTS, MAX_LISTENER_CERTIFICATES, MAX_ROUTES};

/// Attributable post-validation exclusions before compose gives up.
const MAX_RETRIES: usize = 64;
/// Violations listed in a strict `SliceError`.
const MAX_STRICT_VIOLATIONS: usize = 20;

type ObjKey = (String, &'static str, String);
type Extra = BTreeMap<ObjKey, Exclusion>;

fn key(tenant: &str, kind: ObjectKind, id: &str) -> ObjKey {
    (tenant.to_owned(), kind.as_str(), id.to_owned())
}

struct Built {
    config: Config,
    statuses: BTreeMap<String, TenantComposition>,
    /// Owner (tenant, local id) per composed route / upstream index; `None` = platform.
    routes: Vec<Option<(String, String)>>,
    upstreams: Vec<Option<(String, String)>>,
    /// Owner per (listener index, certificate index).
    certs: BTreeMap<(usize, usize), (String, String)>,
}

struct State {
    comp: TenantComposition,
    /// Local ids of accepted upstreams.
    upstreams: BTreeSet<String>,
    dest: CompiledDestination,
    dir: PathBuf,
    slice_ok: bool,
    routes: usize,
}

pub fn compose(
    base: &Config,
    slices: &BTreeMap<String, TenantSlice>,
    ctx: &ComposeContext<'_>,
) -> Result<Composed, ComposeError> {
    super::validate_tenancy(base).map_err(ComposeError::Platform)?;
    super::reject_tenant_objects(base).map_err(ComposeError::Platform)?;
    let Some(tenancy) = &base.tenancy else {
        return Err(ComposeError::Platform(ConfigError::new(
            "tenancy",
            "the tenancy section is required to compose",
        )));
    };
    if let Some(strict) = ctx.strict_tenant
        && !tenancy.tenants.iter().any(|t| t.id == strict)
    {
        return Err(ComposeError::Slice(SliceError {
            field: "$".into(),
            reason: ExclusionReason::InvalidSlice,
            message: "unknown tenant".into(),
            violations: Vec::new(),
        }));
    }
    let mut extra = Extra::new();
    loop {
        let built = build(base, slices, ctx, &extra).map_err(ComposeError::Platform)?;
        match crate::validate(&built.config) {
            Ok(()) => return finish(built, ctx),
            Err(error) => {
                let Some((k, exclusion)) = attribute(&built, &error) else {
                    return Err(ComposeError::Platform(error));
                };
                if extra.len() >= MAX_RETRIES || extra.contains_key(&k) {
                    return Err(ComposeError::Platform(ConfigError::new(
                        "tenancy",
                        "too many tenant objects were rejected while composing",
                    )));
                }
                extra.insert(k, exclusion);
            }
        }
    }
}

fn finish(built: Built, ctx: &ComposeContext<'_>) -> Result<Composed, ComposeError> {
    if let Some(strict) = ctx.strict_tenant
        && let Some(status) = built.statuses.get(strict)
        && let Some(first) = status.excluded.first()
    {
        return Err(ComposeError::Slice(SliceError {
            field: first.field.clone().unwrap_or_else(|| "$".into()),
            reason: first.reason,
            message: first.message.clone(),
            violations: status
                .excluded
                .iter()
                .take(MAX_STRICT_VIOLATIONS)
                .cloned()
                .collect(),
        }));
    }
    Ok(Composed {
        config: built.config,
        statuses: built.statuses,
    })
}

/// Index inside `prefix[N]` at the start of `field`, and the rest after the closing bracket.
fn leading_index<'a>(field: &'a str, prefix: &str) -> Option<(usize, &'a str)> {
    let rest = field.strip_prefix(prefix)?.strip_prefix('[')?;
    let (digits, tail) = rest.split_once(']')?;
    Some((digits.parse().ok()?, tail.trim_start_matches('.')))
}

/// Map a `validate` error on the composed config to a tenant-owned object, if it is one.
fn attribute(built: &Built, error: &ConfigError) -> Option<(ObjKey, Exclusion)> {
    let field = error.field();
    let (kind, owner, rest) = if let Some((i, rest)) = leading_index(field, "routes") {
        (ObjectKind::Route, built.routes.get(i)?.clone()?, rest)
    } else if let Some((i, rest)) = leading_index(field, "upstreams") {
        (ObjectKind::Upstream, built.upstreams.get(i)?.clone()?, rest)
    } else if let Some((l, rest)) = leading_index(field, "listeners") {
        let rest = rest.strip_prefix("tls.")?;
        let (j, rest) = leading_index(rest, "certificates")?;
        (
            ObjectKind::Certificate,
            built.certs.get(&(l, j))?.clone(),
            rest,
        )
    } else {
        return None;
    };
    let reason =
        if rest.ends_with("certFile") || rest.ends_with("keyFile") || rest.ends_with("caFile") {
            ExclusionReason::AssetUnavailable
        } else {
            ExclusionReason::InvalidSlice
        };
    let (tenant, id) = owner;
    let exclusion = Exclusion::new(
        tenant.clone(),
        kind,
        id.clone(),
        reason,
        Some(rest.to_owned()),
        error.message(),
    );
    Some((key(&tenant, kind, &id), exclusion))
}

fn from_config_error(e: &ConfigError, reason: ExclusionReason) -> Violation {
    viol(reason, e.field(), e.message())
}

fn absolute(base: &str, v: Violation) -> Violation {
    let field = if v.field.is_empty() {
        base.to_owned()
    } else {
        format!("{base}.{}", v.field)
    };
    Violation { field, ..v }
}

/// Confine a slice-relative file reference to the tenant asset dir; the file must be regular.
fn confine_ref(dir: &Path, relative: &Path, field: &str) -> Result<PathBuf, Violation> {
    use ferrum_tenancy::ConfineError as C;
    let abs = confine_path(dir, relative).map_err(|e| {
        let reason = match e {
            C::NotFound | C::RootUnavailable | C::Io => ExclusionReason::AssetUnavailable,
            _ => ExclusionReason::PathNotConfined,
        };
        viol(reason, field, e.to_string())
    })?;
    match abs.metadata() {
        Ok(m) if m.is_file() => Ok(abs),
        _ => Err(viol(
            ExclusionReason::AssetUnavailable,
            field,
            "file not found in the tenant asset directory",
        )),
    }
}

fn exclude(state: &mut State, tenant: &str, kind: ObjectKind, id: &str, v: Violation) {
    state.comp.push_exclusion(Exclusion::new(
        tenant,
        kind,
        id,
        v.reason,
        Some(v.field),
        &v.message,
    ));
}

fn build(
    base: &Config,
    slices: &BTreeMap<String, TenantSlice>,
    ctx: &ComposeContext<'_>,
    extra: &Extra,
) -> Result<Built, ConfigError> {
    let tenancy = base
        .tenancy
        .as_ref()
        .ok_or_else(|| ConfigError::new("tenancy", "the tenancy section is required"))?;
    let mut config = base.clone();
    let mut routes_owner: Vec<Option<(String, String)>> = vec![None; base.routes.len()];
    let mut upstreams_owner: Vec<Option<(String, String)>> = vec![None; base.upstreams.len()];
    let mut certs_owner: BTreeMap<(usize, usize), (String, String)> = BTreeMap::new();

    // Pin the resolved asset directory so the composed config is self-describing.
    if let Some(composed) = &mut config.tenancy {
        for tenant in &mut composed.tenants {
            if tenant.asset_dir.is_none() {
                tenant.asset_dir = Some(ctx.asset_root.join(&tenant.id));
            }
        }
    }
    let mut order: Vec<&Tenant> = tenancy.tenants.iter().collect();
    order.sort_by(|a, b| a.id.cmp(&b.id));

    let mut states: BTreeMap<String, State> = BTreeMap::new();
    for (i, tenant) in tenancy.tenants.iter().enumerate() {
        let dest = compile_destination(tenant, base, ctx.reserved)
            .map_err(|m| ConfigError::new(format!("tenancy.tenants[{i}].destinations"), m))?;
        states.insert(
            tenant.id.clone(),
            State {
                comp: TenantComposition::default(),
                upstreams: BTreeSet::new(),
                dest,
                dir: tenant
                    .asset_dir
                    .clone()
                    .unwrap_or_else(|| ctx.asset_root.join(&tenant.id)),
                slice_ok: true,
                routes: 0,
            },
        );
    }

    let empty = TenantSlice {
        api_version: API_VERSION.to_owned(),
        ..TenantSlice::default()
    };

    // Phase A: slice-level checks, upstreams and certificates of every tenant.
    for tenant in &order {
        let t = tenant.id.as_str();
        let slice = slices.get(t).unwrap_or(&empty);
        let Some(state) = states.get_mut(t) else {
            continue;
        };
        let bytes = super::slice_canonical_bytes(slice).len();
        state.comp.usage.config_bytes = bytes;
        if slice.api_version != API_VERSION {
            state.slice_ok = false;
            exclude(
                state,
                t,
                ObjectKind::Slice,
                "slice",
                viol(
                    ExclusionReason::InvalidSlice,
                    "apiVersion",
                    format!("expected {API_VERSION}"),
                ),
            );
            continue;
        }
        if bytes > tenant.budgets.max_config_bytes {
            state.slice_ok = false;
            exclude(
                state,
                t,
                ObjectKind::Slice,
                "slice",
                viol(
                    ExclusionReason::QuotaExceeded,
                    "$",
                    "slice exceeds the tenant's maxConfigBytes",
                ),
            );
            continue;
        }
        let mut seen = BTreeSet::new();
        for (i, upstream) in slice.upstreams.iter().enumerate() {
            let field = format!("upstreams[{i}]");
            if let Some(e) = extra.get(&key(t, ObjectKind::Upstream, &upstream.id)) {
                state.comp.push_exclusion(e.clone());
                continue;
            }
            match check_upstream(state, tenant, upstream, &field, &mut seen) {
                Ok(accepted) => {
                    state.comp.usage.upstreams += 1;
                    state.comp.usage.endpoints += accepted.endpoints.len();
                    state.upstreams.insert(upstream.id.clone());
                    upstreams_owner.push(Some((t.to_owned(), upstream.id.clone())));
                    config.upstreams.push(accepted);
                }
                Err(v) => exclude(state, t, ObjectKind::Upstream, &upstream.id, v),
            }
        }
        let mut seen = BTreeSet::new();
        for (j, cert) in slice.certificates.iter().enumerate() {
            let field = format!("certificates[{j}]");
            if let Some(e) = extra.get(&key(t, ObjectKind::Certificate, &cert.id)) {
                state.comp.push_exclusion(e.clone());
                continue;
            }
            match check_certificate(state, tenant, cert, &field, &mut seen, &config) {
                Ok(entries) => {
                    state.comp.usage.certificates += 1;
                    for (listener_name, entry) in entries {
                        let Some(l) = config
                            .listeners
                            .iter()
                            .position(|x| x.name == listener_name)
                        else {
                            continue;
                        };
                        if let Some(tls) = &mut config.listeners[l].tls {
                            certs_owner.insert(
                                (l, tls.certificates.len()),
                                (t.to_owned(), cert.id.clone()),
                            );
                            tls.certificates.push(entry);
                        }
                    }
                }
                Err(v) => exclude(state, t, ObjectKind::Certificate, &cert.id, v),
            }
        }
    }

    // Phase B: routes, now that every tenant's accepted upstreams are known.
    let all_upstreams: BTreeSet<String> = config.upstreams.iter().map(|u| u.id.clone()).collect();
    let base_upstreams: BTreeSet<&str> = base.upstreams.iter().map(|u| u.id.as_str()).collect();
    let accepted_by_tenant: BTreeMap<String, BTreeSet<String>> = states
        .iter()
        .map(|(k, s)| (k.clone(), s.upstreams.clone()))
        .collect();
    let route_cap = tenancy
        .platform
        .max_tenant_routes
        .unwrap_or(usize::MAX)
        .min(MAX_ROUTES.saturating_sub(base.routes.len()));
    let mut total_routes = 0usize;
    for tenant in &order {
        let t = tenant.id.as_str();
        let slice = slices.get(t).unwrap_or(&empty);
        let Some(state) = states.get_mut(t) else {
            continue;
        };
        if !state.slice_ok {
            continue;
        }
        let mut seen = BTreeSet::new();
        let mut rate_keys = 0usize;
        let mut jwks = 0usize;
        for (i, route) in slice.routes.iter().enumerate() {
            let field = format!("routes[{i}]");
            if let Some(e) = extra.get(&key(t, ObjectKind::Route, &route.id)) {
                state.comp.push_exclusion(e.clone());
                continue;
            }
            let env = RouteEnv {
                tenancy,
                accepted: &accepted_by_tenant,
                base_upstreams: &base_upstreams,
                all_upstreams: &all_upstreams,
                config: base,
            };
            let result = check_route(state, tenant, route, &field, &mut seen, &env).and_then(|q| {
                let keys = rate_limit_keys(&q);
                let has_jwks = jwks_url(&q).is_some();
                let b = &tenant.budgets;
                let quota = |msg: &str, f: &str| {
                    Err(absolute(
                        &field,
                        viol(ExclusionReason::QuotaExceeded, f, msg),
                    ))
                };
                if state.routes >= b.max_routes {
                    return quota("tenant route budget exceeded", "id");
                }
                if total_routes >= route_cap {
                    return quota("platform tenant route budget exceeded", "id");
                }
                if rate_keys.saturating_add(keys) > b.max_rate_limit_keys {
                    return quota("tenant rate-limit key budget exceeded", "rateLimit");
                }
                if jwks + usize::from(has_jwks) > b.max_jwks_urls {
                    return quota("tenant JWKS URL budget exceeded", "auth.jwt.jwks.url");
                }
                rate_keys += keys;
                jwks += usize::from(has_jwks);
                Ok(q)
            });
            match result {
                Ok(q) => {
                    state.routes += 1;
                    total_routes += 1;
                    state.comp.usage.routes += 1;
                    state.comp.usage.rate_limit_keys = rate_keys;
                    state.comp.usage.jwks_urls = jwks;
                    routes_owner.push(Some((t.to_owned(), route.id.clone())));
                    config.routes.push(q);
                }
                Err(v) => exclude(state, t, ObjectKind::Route, &route.id, v),
            }
        }
    }

    prune_distributed(&mut config);
    let statuses = states.into_iter().map(|(k, s)| (k, s.comp)).collect();
    Ok(Built {
        config,
        statuses,
        routes: routes_owner,
        upstreams: upstreams_owner,
        certs: certs_owner,
    })
}

/// FR-19 (RL-05, design section 8): a platform `distributedRateLimits` entry owned by a tenant
/// names that tenant's routes by their composed IDs (`<tenant>/<route>`). A route of the owner that
/// the composition does not contain (removed from the slice, or excluded) is not served, so it
/// needs no check: its reference is dropped, and an entry left without routes is dropped. A tenant
/// therefore can neither be blocked from deleting its own route nor make the platform composition
/// fail. Platform-owned entries, tenant-kind entries and references outside the owner's namespace
/// are left alone, so a platform typo or a forged owner still fails validation.
///
/// Applied to a platform base alone (`ferrum check`, which does not read the slices), it leaves
/// what the base itself binds: the references deferred by [`crate::validate_platform`] are the
/// ones it drops.
pub fn prune_distributed(config: &mut Config) {
    if config.distributed_rate_limits.is_empty() {
        return;
    }
    let composed: BTreeSet<String> = config.routes.iter().map(|r| r.id.clone()).collect();
    config.distributed_rate_limits.retain_mut(|limit| {
        let Some(owner) = limit.owner.as_deref() else {
            return true;
        };
        if limit.kind != ferrum_model::DistributedKind::Route || limit.routes.is_empty() {
            return true;
        }
        limit.routes.retain(|id| {
            let own = id
                .strip_prefix(owner)
                .is_some_and(|rest| rest.starts_with('/'));
            !own || composed.contains(id)
        });
        !limit.routes.is_empty()
    });
}

fn check_id(id: &str, seen: &mut BTreeSet<String>, field: &str) -> Result<(), Violation> {
    if !is_local_id(id) {
        return Err(viol(
            ExclusionReason::InvalidSlice,
            format!("{field}.id"),
            "expected 1 to 128 characters of [A-Za-z0-9._-] starting with a letter or digit",
        ));
    }
    if !seen.insert(id.to_owned()) {
        return Err(viol(
            ExclusionReason::InvalidSlice,
            format!("{field}.id"),
            "duplicate identifier",
        ));
    }
    Ok(())
}

fn check_upstream(
    state: &State,
    tenant: &Tenant,
    upstream: &ferrum_model::Upstream,
    field: &str,
    seen: &mut BTreeSet<String>,
) -> Result<ferrum_model::Upstream, Violation> {
    if upstream.tenant.is_some() {
        return Err(viol(
            ExclusionReason::InvalidSlice,
            format!("{field}.tenant"),
            "the tenant tag is set by the platform",
        ));
    }
    check_id(&upstream.id, seen, field)?;
    if upstream.dynamic {
        return Err(viol(
            ExclusionReason::FeatureNotPermitted,
            format!("{field}.dynamic"),
            "dynamic upstreams are not available to tenants",
        ));
    }
    super::validate_upstream_fragment(upstream, field)
        .map_err(|e| from_config_error(&e, ExclusionReason::InvalidSlice))?;
    if let Some(v) = endpoint_violation(&state.dest, upstream) {
        return Err(absolute(field, v));
    }
    let b = &tenant.budgets;
    if state.comp.usage.upstreams >= b.max_upstreams {
        return Err(viol(
            ExclusionReason::QuotaExceeded,
            format!("{field}.id"),
            "tenant upstream budget exceeded",
        ));
    }
    if state
        .comp
        .usage
        .endpoints
        .saturating_add(upstream.endpoints.len())
        > b.max_endpoints
    {
        return Err(viol(
            ExclusionReason::QuotaExceeded,
            format!("{field}.endpoints"),
            "tenant endpoint budget exceeded",
        ));
    }
    let mut accepted = upstream.clone();
    if let Some(ca) = &upstream.ca_file {
        accepted.ca_file = Some(confine_ref(&state.dir, ca, &format!("{field}.caFile"))?);
    }
    accepted.id = qualify(&tenant.id, &upstream.id);
    accepted.tenant = Some(tenant.id.clone());
    Ok(accepted)
}

fn check_certificate(
    state: &State,
    tenant: &Tenant,
    cert: &ferrum_model::TenantCertificate,
    field: &str,
    seen: &mut BTreeSet<String>,
    config: &Config,
) -> Result<Vec<(String, ListenerCertificate)>, Violation> {
    check_id(&cert.id, seen, field)?;
    if cert.listeners.is_empty() || cert.listeners.len() > 64 {
        return Err(viol(
            ExclusionReason::InvalidSlice,
            format!("{field}.listeners"),
            "expected 1 to 64 listeners",
        ));
    }
    let mut names: Vec<&str> = Vec::new();
    for (k, name) in cert.listeners.iter().enumerate() {
        let lf = format!("{field}.listeners[{k}]");
        let Some(listener) = config.listeners.iter().find(|l| &l.name == name) else {
            return Err(viol(
                ExclusionReason::UnknownListener,
                lf,
                "listener does not exist",
            ));
        };
        if listener.protocol != ListenerProtocol::Https || !listener_permitted(tenant, name) {
            return Err(viol(
                ExclusionReason::ListenerNotPermitted,
                lf,
                "listener is not permitted for the tenant",
            ));
        }
        if names.contains(&name.as_str()) {
            return Err(viol(
                ExclusionReason::InvalidSlice,
                lf,
                "duplicate listener",
            ));
        }
        names.push(name);
    }
    let cert_file = confine_ref(&state.dir, &cert.cert_file, &format!("{field}.certFile"))?;
    let key_file = confine_ref(&state.dir, &cert.key_file, &format!("{field}.keyFile"))?;
    let (chain, _key) = crate::read_credentials(&cert_file, &key_file, field)
        .map_err(|e| from_config_error(&e, ExclusionReason::AssetUnavailable))?;
    let Some(leaf) = chain.first() else {
        return Err(viol(
            ExclusionReason::AssetUnavailable,
            format!("{field}.certFile"),
            "expected at least one PEM certificate",
        ));
    };
    let leaf_names = crate::certificate_names(leaf);
    let hosts = if cert.hosts.is_empty() {
        if leaf_names.len() > MAX_CERTIFICATE_HOSTS {
            return Err(viol(
                ExclusionReason::InvalidSlice,
                format!("{field}.hosts"),
                "certificate lists too many names; set hosts",
            ));
        }
        leaf_names
    } else {
        crate::explicit_hosts(&cert.hosts, &leaf_names, field)
            .map_err(|e| from_config_error(&e, ExclusionReason::InvalidSlice))?
    };
    if hosts.is_empty() {
        return Err(viol(
            ExclusionReason::InvalidSlice,
            format!("{field}.hosts"),
            "certificate has no DNS names; set hosts",
        ));
    }
    if !hosts.iter().all(|h| covered_by_any(&tenant.hosts, h)) {
        return Err(viol(
            ExclusionReason::HostNotOwned,
            format!("{field}.hosts"),
            "host is not covered by the tenant's host claims",
        ));
    }
    if state.comp.usage.certificates >= tenant.budgets.max_certificates {
        return Err(viol(
            ExclusionReason::QuotaExceeded,
            format!("{field}.id"),
            "tenant certificate budget exceeded",
        ));
    }
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let carried = config
            .listeners
            .iter()
            .find(|l| l.name == name)
            .and_then(|l| l.tls.as_ref())
            .map_or(0, |tls| {
                tls.certificates.len() + usize::from(tls.cert_file.is_some())
            });
        if carried + 1 > MAX_LISTENER_CERTIFICATES {
            return Err(viol(
                ExclusionReason::QuotaExceeded,
                format!("{field}.listeners"),
                "the listener carries too many certificates",
            ));
        }
        out.push((
            name.to_owned(),
            ListenerCertificate {
                cert_file: cert_file.clone(),
                key_file: key_file.clone(),
                hosts: hosts.clone(),
                default: false,
                tenant: Some(tenant.id.clone()),
            },
        ));
    }
    Ok(out)
}

struct RouteEnv<'a> {
    tenancy: &'a ferrum_model::TenancyConfig,
    accepted: &'a BTreeMap<String, BTreeSet<String>>,
    base_upstreams: &'a BTreeSet<&'a str>,
    all_upstreams: &'a BTreeSet<String>,
    config: &'a Config,
}

fn resolve_ref(
    env: &RouteEnv<'_>,
    tenant: &str,
    reference: &str,
    field: &str,
) -> Result<String, Violation> {
    let own = |id: &str| -> Result<String, Violation> {
        if env.accepted.get(tenant).is_some_and(|s| s.contains(id)) {
            Ok(qualify(tenant, id))
        } else {
            Err(viol(
                ExclusionReason::RefNotFound,
                field,
                "upstream does not exist",
            ))
        }
    };
    match classify_ref(reference) {
        None => Err(viol(
            ExclusionReason::InvalidSlice,
            field,
            "malformed upstream reference",
        )),
        Some(RefTarget::Local(id)) => own(id),
        Some(RefTarget::Foreign { owner, id }) if owner == tenant => own(id),
        Some(RefTarget::Foreign { owner, id }) => {
            if !grant_allows(env.tenancy, owner, &[id], tenant) {
                return Err(viol(
                    ExclusionReason::RefNotPermitted,
                    field,
                    "upstream belongs to another owner and is not granted",
                ));
            }
            if owner == PLATFORM {
                if env.base_upstreams.contains(id) {
                    Ok(id.to_owned())
                } else {
                    Err(viol(
                        ExclusionReason::RefNotFound,
                        field,
                        "upstream does not exist",
                    ))
                }
            } else if env.accepted.get(owner).is_some_and(|s| s.contains(id)) {
                Ok(qualify(owner, id))
            } else {
                Err(viol(
                    ExclusionReason::RefNotFound,
                    field,
                    "upstream does not exist",
                ))
            }
        }
    }
}

fn check_route(
    state: &State,
    tenant: &Tenant,
    route: &Route,
    field: &str,
    seen: &mut BTreeSet<String>,
    env: &RouteEnv<'_>,
) -> Result<Route, Violation> {
    let t = tenant.id.as_str();
    if route.tenant.is_some() {
        return Err(viol(
            ExclusionReason::InvalidSlice,
            format!("{field}.tenant"),
            "the tenant tag is set by the platform",
        ));
    }
    check_id(&route.id, seen, field)?;
    if route.scope.is_some() {
        return Err(viol(
            ExclusionReason::FeatureNotPermitted,
            format!("{field}.scope"),
            "listener isolation scope is not available to tenants",
        ));
    }
    if !env
        .config
        .listeners
        .iter()
        .any(|l| l.name == route.listener)
    {
        return Err(viol(
            ExclusionReason::UnknownListener,
            format!("{field}.listener"),
            "listener does not exist",
        ));
    }
    if !listener_permitted(tenant, &route.listener) {
        return Err(viol(
            ExclusionReason::ListenerNotPermitted,
            format!("{field}.listener"),
            "listener is not permitted for the tenant",
        ));
    }
    if !crate::tenancy::policy::listener_dedication_allows(
        env.config,
        &route.listener,
        Some(&tenant.id),
    ) {
        return Err(viol(
            ExclusionReason::ListenerNotPermitted,
            format!("{field}.listener"),
            "listener is dedicated to another tenant",
        ));
    }
    if let Some(v) = route_policy_violation(route, tenant, &state.dest) {
        return Err(absolute(field, v));
    }
    let mut q = route.clone();
    let mut resolved: Vec<(String, String)> = Vec::new();
    for (name, reference) in route_refs(route) {
        let target = resolve_ref(env, t, reference, &format!("{field}.{name}"))?;
        resolved.push((name, target));
    }
    for (name, target) in resolved {
        if name == "upstream" {
            q.upstream = target;
        } else if let Some(index) = name
            .strip_prefix("backends[")
            .and_then(|s| s.strip_suffix("].upstream"))
            .and_then(|s| s.parse::<usize>().ok())
            && let Some(backend) = q.backends.get_mut(index)
        {
            backend.upstream = Some(target);
        } else if let Some(index) = name
            .strip_prefix("mirrors[")
            .and_then(|s| s.strip_suffix("].upstream"))
            .and_then(|s| s.parse::<usize>().ok())
            && let Some(mirror) = q.mirrors.get_mut(index)
        {
            mirror.upstream = target;
        }
    }
    crate::validate_route_fragment(&q, &|id| env.all_upstreams.contains(id)).map_err(|e| {
        let rest = e.field().strip_prefix("route").unwrap_or(e.field());
        viol(
            ExclusionReason::InvalidSlice,
            format!("{field}{rest}"),
            e.message(),
        )
    })?;
    if let Some(jwt) = q.auth.as_mut().and_then(|a| a.jwt.as_mut()) {
        let base = format!("{field}.auth.jwt");
        if let Some(jwks) = jwt.jwks.as_mut()
            && let Some(file) = jwks.file.as_mut()
        {
            let abs = confine_ref(&state.dir, file, &format!("{base}.jwks.file"))?;
            crate::v02::check_jwks_file(&abs, jwks, &format!("{base}.jwks.file"))
                .map_err(|e| from_config_error(&e, ExclusionReason::AssetUnavailable))?;
            jwks.file = Some(abs);
        }
        if let Some(file) = jwt.hmac_secret_file.as_mut() {
            let abs = confine_ref(&state.dir, file, &format!("{base}.hmacSecretFile"))?;
            crate::v02::check_secret_file(&abs, &format!("{base}.hmacSecretFile"))
                .map_err(|e| from_config_error(&e, ExclusionReason::AssetUnavailable))?;
            *file = abs;
        }
    }
    q.id = qualify(t, &route.id);
    q.tenant = Some(t.to_owned());
    Ok(q)
}
