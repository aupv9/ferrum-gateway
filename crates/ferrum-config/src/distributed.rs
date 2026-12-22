//! FR-19 distributed rate limits (design docs/distributed-rate-limiting-design.md, sections 2, 7.3
//! and 8).
//!
//! * [`validate_distributed`]: the one validator for `rateLimitBackend` and both kinds of
//!   `distributedRateLimits` entries (pure, no file access). Run by [`crate::validate`].
//! * [`read_backend_files`]: the file checks of `rateLimitBackend` (CA bundle, credentials), run
//!   by [`crate::validate_assets`].
//! * [`check_generations`]: the local generation fence between the active and a candidate
//!   configuration, run by the data plane's preflight (`ferrum_proxy`, RL-05) on every apply path.
//! * [`TranslatedId`]: the frozen Kubernetes translator ID format (section 7.3).
//!
//! Errors name the field path only, never file contents.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ferrum_model::{
    Config, DISTRIBUTED_PLATFORM_OWNER, DistributedKind, DistributedRateLimit,
    MAX_DISTRIBUTED_BURST, MAX_DISTRIBUTED_RATE, MAX_DISTRIBUTED_RATE_LIMITS,
    MAX_DISTRIBUTED_ROUTES, RateLimitBackend, Route, dns_name,
};
use ferrum_tenancy::{IdError, TenantId, is_local_id};
use openssl::x509::X509;

use crate::{ConfigError, read_limited};

type Result<T> = std::result::Result<T, ConfigError>;

fn err<T>(field: impl Into<String>, message: impl Into<String>) -> Result<T> {
    Err(ConfigError::new(field, message))
}

/// Section name used in field paths.
const LIMITS: &str = "distributedRateLimits";
const BACKEND: &str = "rateLimitBackend";
/// Longest `distributedRateLimits[].id` and `rateLimitBackend.gateway`.
const MAX_ID_BYTES: usize = 253;
const MAX_REALM_BYTES: usize = 32;
/// `caFile` limits.
pub const MAX_BACKEND_CA_BYTES: usize = 64 * 1024;
pub const MAX_BACKEND_CA_CERTIFICATES: usize = 16;
/// `usernameFile` limit (after removing one trailing newline).
pub const MAX_BACKEND_USERNAME_BYTES: usize = 128;
/// `passwordFile` limits (after removing one trailing newline).
pub const MIN_BACKEND_PASSWORD_BYTES: usize = 32;
pub const MAX_BACKEND_PASSWORD_BYTES: usize = 4096;
/// `passwordFile` permission bits that must be clear: group write/execute and any access by
/// others. Group read stays allowed for kubelet-owned `root:<fsGroup> 0440` Secret files.
pub const BACKEND_PASSWORD_FORBIDDEN_MODE: u32 = 0o037;

/// Kubernetes translator kind of a route target (design section 7.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetKind {
    HttpRoute,
    GrpcRoute,
}

impl TargetKind {
    fn segment(self) -> &'static str {
        match self {
            Self::HttpRoute => "httproute",
            Self::GrpcRoute => "grpcroute",
        }
    }
}

/// A `distributedRateLimits[].id` as the Kubernetes translator emits it (frozen, section 7.3):
/// `<policy>/<httproute|grpcroute>/<namespace>/<name>` for a route target, `<policy>/tenant`
/// for a tenant policy. One policy legitimately fans out into one entry per target; on a
/// Kubernetes Gateway every ID must have this shape and names exactly one target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TranslatedId<'a> {
    Route {
        policy: &'a str,
        target: TargetKind,
        namespace: &'a str,
        name: &'a str,
    },
    Tenant {
        policy: &'a str,
    },
}

impl<'a> TranslatedId<'a> {
    /// Parse a translator ID; `None` when `id` does not have the shape.
    pub fn parse(id: &'a str) -> Option<Self> {
        let parts: Vec<&str> = id.split('/').collect();
        match parts.as_slice() {
            [policy, "tenant"] if is_label(policy) => Some(Self::Tenant { policy }),
            [policy, kind, namespace, name]
                if is_label(policy) && is_label(namespace) && is_object_name(name) =>
            {
                let target = match *kind {
                    "httproute" => TargetKind::HttpRoute,
                    "grpcroute" => TargetKind::GrpcRoute,
                    _ => return None,
                };
                Some(Self::Route {
                    policy,
                    target,
                    namespace,
                    name,
                })
            }
            _ => None,
        }
    }

    /// The entry kind this ID requires.
    pub fn kind(&self) -> DistributedKind {
        match self {
            Self::Route { .. } => DistributedKind::Route,
            Self::Tenant { .. } => DistributedKind::Tenant,
        }
    }

    /// Prefix every compiled route ID expanded from the target starts with, before the owner
    /// qualification (`<tenant>/`) of delegated mode: `<ns>/<name>/` for an HTTPRoute and
    /// `<ns>/grpcroute_<name>/` for a GRPCRoute (the translator's lowered key).
    pub fn route_prefix(&self) -> Option<String> {
        match self {
            Self::Route {
                target: TargetKind::HttpRoute,
                namespace,
                name,
                ..
            } => Some(format!("{namespace}/{name}/")),
            Self::Route {
                target: TargetKind::GrpcRoute,
                namespace,
                name,
                ..
            } => Some(format!("{namespace}/grpcroute_{name}/")),
            Self::Tenant { .. } => None,
        }
    }
}

impl fmt::Display for TranslatedId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Route {
                policy,
                target,
                namespace,
                name,
            } => write!(f, "{policy}/{}/{namespace}/{name}", target.segment()),
            Self::Tenant { policy } => write!(f, "{policy}/tenant"),
        }
    }
}

/// DNS label (RFC 1123): 1..=63 of `[a-z0-9-]`, alphanumeric at both ends.
fn is_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    let edge = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=63).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes.first().is_some_and(edge)
        && bytes.last().is_some_and(edge)
}

/// Kubernetes object name (DNS subdomain): dot-separated labels, at most 253 bytes.
fn is_object_name(value: &str) -> bool {
    value.len() <= MAX_ID_BYTES && value.split('.').all(is_label)
}

/// True when the backend belongs to a Kubernetes Gateway (`gateway: <namespace>/<name>`, set by
/// the translator). Entry IDs must then be [`TranslatedId`]s.
fn is_kubernetes_gateway(backend: &RateLimitBackend) -> bool {
    backend.gateway.as_deref().is_some_and(|g| g.contains('/'))
}

/// Which configuration a validation pass sees.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Scope {
    /// The configuration that is served: a standalone file, a composed delegated-mode
    /// configuration, a recovered or retained revision, a Kubernetes revision. Every rule of
    /// design section 2.2 applies to every reference.
    Final,
    /// The platform base of delegated (tenancy) mode before composition: tenant routes live in
    /// the slices, so a reference of a tenant-owned entry to `<owner>/<local id>` that the base
    /// does not contain is deferred to the composed configuration ([`Scope::Final`]), where it
    /// must exist or is pruned by composition. Every other rule still applies.
    PlatformBase,
}

/// Validate `rateLimitBackend` and every `distributedRateLimits` entry against the compiled
/// routes and the tenancy section (design section 2.2). One function for both kinds; pure. This
/// is the rule set for a configuration that is served (composed, in delegated mode).
pub fn validate_distributed(config: &Config) -> Result<()> {
    validate_scoped(config, Scope::Final)
}

/// [`validate_distributed`] for `scope`.
pub(crate) fn validate_scoped(config: &Config, scope: Scope) -> Result<()> {
    if let Some(backend) = &config.rate_limit_backend {
        validate_backend(backend)?;
    }
    let limits = &config.distributed_rate_limits;
    if limits.is_empty() {
        return Ok(());
    }
    if limits.len() > MAX_DISTRIBUTED_RATE_LIMITS {
        return err(
            LIMITS,
            format!("expected at most {MAX_DISTRIBUTED_RATE_LIMITS} entries"),
        );
    }
    let Some(backend) = &config.rate_limit_backend else {
        return err(LIMITS, "requires rateLimitBackend");
    };
    let kubernetes = is_kubernetes_gateway(backend);
    let routes: HashMap<&str, &Route> = config.routes.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut seen: HashSet<(&str, &str)> = HashSet::new();
    let mut translated_owner: HashMap<&str, &str> = HashMap::new();
    let mut tenant_owners: HashMap<&str, usize> = HashMap::new();
    for (index, limit) in limits.iter().enumerate() {
        let base = format!("{LIMITS}[{index}]");
        validate_entry(config, limit, &base)?;
        let owner = limit.owner_name();
        if !seen.insert((owner, limit.id.as_str())) {
            return err(format!("{base}.id"), "duplicate id for this owner");
        }
        if kubernetes {
            let Some(translated) = TranslatedId::parse(&limit.id) else {
                return err(
                    format!("{base}.id"),
                    "expected a translator id (<policy>/<httproute|grpcroute>/<namespace>/<name> \
                     or <policy>/tenant) on a Kubernetes gateway",
                );
            };
            if translated.kind() != limit.kind {
                return err(
                    format!("{base}.id"),
                    "conflicting id: its shape names another kind",
                );
            }
            // One target has one owner: the same translated ID under two owners is reuse, not
            // fan-out.
            if let Some(other) = translated_owner.insert(limit.id.as_str(), owner)
                && other != owner
            {
                return err(
                    format!("{base}.id"),
                    "conflicting id: already used by another owner on this gateway",
                );
            }
        }
        if limit.kind == DistributedKind::Tenant && tenant_owners.insert(owner, index).is_some() {
            return err(
                format!("{base}.owner"),
                "the tenant already has a distributed limit of kind tenant",
            );
        }
    }
    let mut covered: HashMap<&str, usize> = HashMap::new();
    for (index, limit) in limits.iter().enumerate() {
        if limit.kind != DistributedKind::Route {
            continue;
        }
        let base = format!("{LIMITS}[{index}]");
        let owner = limit.owner.as_deref();
        let prefix = if kubernetes {
            TranslatedId::parse(&limit.id).and_then(|t| t.route_prefix())
        } else {
            None
        };
        let mut listed = HashSet::new();
        for (j, id) in limit.routes.iter().enumerate() {
            let field = format!("{base}.routes[{j}]");
            if !listed.insert(id.as_str()) {
                return err(field, "duplicate route");
            }
            match routes.get(id.as_str()) {
                Some(route) => {
                    if route.redirect.is_some() {
                        return err(field, "redirect routes cannot carry a distributed limit");
                    }
                    if route.tenant.as_deref() != owner {
                        return err(field, "owner mismatch");
                    }
                }
                // Design section 2.3: a tenant-owned entry names the owner's routes by their
                // composed IDs, which the platform base does not contain yet. The owner is
                // still checked against the ID's tenant prefix (forged ownership).
                None if scope == Scope::PlatformBase => match composed_owner(config, id) {
                    Some(tenant) if Some(tenant) == owner => {}
                    Some(_) => return err(field, "owner mismatch"),
                    None => return err(field, "route does not exist"),
                },
                None => return err(field, "route does not exist"),
            }
            if let Some(prefix) = &prefix {
                let local = match owner {
                    Some(tenant) => id
                        .strip_prefix(tenant)
                        .and_then(|rest| rest.strip_prefix('/')),
                    None => Some(id.as_str()),
                };
                if !local.is_some_and(|local| local.starts_with(prefix.as_str())) {
                    return err(field, "route does not belong to the target named by id");
                }
            }
            if covered.insert(id.as_str(), index).is_some()
                || tenant_owners.contains_key(limit.owner_name())
            {
                return err(field, "route covered by more than one distributed limit");
            }
        }
    }
    Ok(())
}

/// The declared tenant whose composed route ID `id` would be (`<tenant>/<local id>`, standalone
/// delegated mode, docs/v0.4-multitenancy-design.md section 4.1), if any.
fn composed_owner<'a>(config: &Config, id: &'a str) -> Option<&'a str> {
    let (tenant, local) = id.split_once('/')?;
    let declared = config
        .tenancy
        .as_ref()?
        .tenants
        .iter()
        .any(|t| t.id == tenant);
    (declared && is_local_id(local)).then_some(tenant)
}

fn validate_entry(config: &Config, limit: &DistributedRateLimit, base: &str) -> Result<()> {
    validate_id(&limit.id, &format!("{base}.id"))?;
    if !(1..=MAX_DISTRIBUTED_RATE).contains(&limit.requests_per_second) {
        return err(
            format!("{base}.requestsPerSecond"),
            format!("expected between 1 and {MAX_DISTRIBUTED_RATE}"),
        );
    }
    if !(1..=MAX_DISTRIBUTED_BURST).contains(&limit.burst) {
        return err(
            format!("{base}.burst"),
            format!("expected between 1 and {MAX_DISTRIBUTED_BURST}"),
        );
    }
    if limit.generation == 0 {
        return err(
            format!("{base}.generation"),
            format!("expected between 1 and {}", u32::MAX),
        );
    }
    match limit.kind {
        DistributedKind::Tenant => {
            if config.tenancy.is_none() {
                return err(
                    format!("{base}.kind"),
                    "kind tenant requires the tenancy section",
                );
            }
            if !limit.routes.is_empty() {
                return err(format!("{base}.routes"), "forbidden for kind tenant");
            }
            if limit.owner.is_none() {
                return err(format!("{base}.owner"), "required for kind tenant");
            }
        }
        DistributedKind::Route => {
            if !(1..=MAX_DISTRIBUTED_ROUTES).contains(&limit.routes.len()) {
                return err(
                    format!("{base}.routes"),
                    format!("expected 1 to {MAX_DISTRIBUTED_ROUTES} route ids"),
                );
            }
        }
    }
    if let Some(owner) = &limit.owner {
        validate_owner(config, owner, &format!("{base}.owner"))?;
    }
    Ok(())
}

/// The owner is the platform (absent) or a declared tenant; never a reserved name.
fn validate_owner(config: &Config, owner: &str, field: &str) -> Result<()> {
    if owner == DISTRIBUTED_PLATFORM_OWNER {
        return err(
            field,
            "reserved owner name; omit owner for a platform-owned limit",
        );
    }
    if matches!(TenantId::parse(owner), Err(IdError::Reserved)) {
        return err(field, "reserved owner name");
    }
    let Some(tenancy) = &config.tenancy else {
        return err(field, "owner requires the tenancy section");
    };
    if !tenancy.tenants.iter().any(|t| t.id == owner) {
        return err(field, "owner is not a declared tenant");
    }
    Ok(())
}

/// `[A-Za-z0-9._/-]`, 1..=253 bytes, no leading or trailing `/`.
fn validate_id(id: &str, field: &str) -> Result<()> {
    let valid = (1..=MAX_ID_BYTES).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
        && !id.starts_with('/')
        && !id.ends_with('/');
    if valid {
        Ok(())
    } else {
        err(
            field,
            format!(
                "expected 1 to {MAX_ID_BYTES} characters of [A-Za-z0-9._/-] without a leading or trailing /"
            ),
        )
    }
}

fn validate_backend(backend: &RateLimitBackend) -> Result<()> {
    if !is_realm(&backend.realm) {
        return err(
            format!("{BACKEND}.realm"),
            format!(
                "expected 1 to {MAX_REALM_BYTES} characters of [a-z0-9-], alphanumeric at both ends"
            ),
        );
    }
    if let Some(gateway) = &backend.gateway {
        let valid = gateway.len() <= MAX_ID_BYTES
            && match gateway.split_once('/') {
                Some((namespace, name)) => is_label(namespace) && is_object_name(name),
                None => is_label(gateway),
            };
        if !valid {
            return err(
                format!("{BACKEND}.gateway"),
                "expected a DNS label or <namespace>/<name>",
            );
        }
    }
    let host = endpoint_host(&backend.endpoint)
        .map_err(|message| ConfigError::new(format!("{BACKEND}.endpoint"), message))?;
    match &backend.server_name {
        Some(name) => {
            if dns_name(name).is_none() || name.parse::<IpAddr>().is_ok() {
                return err(format!("{BACKEND}.serverName"), "expected a DNS name");
            }
        }
        None if host.is_ip() => {
            return err(
                format!("{BACKEND}.serverName"),
                "required when endpoint is an IP address",
            );
        }
        None => {}
    }
    for (path, field) in [
        (&backend.ca_file, "caFile"),
        (&backend.username_file, "usernameFile"),
        (&backend.password_file, "passwordFile"),
    ] {
        crate::v02::validate_path(path, &format!("{BACKEND}.{field}"))?;
    }
    let range = crate::v02::range;
    range(
        backend.timeout_ms,
        1,
        1_000,
        &format!("{BACKEND}.timeoutMs"),
    )?;
    range(
        backend.connect_timeout_ms,
        100,
        10_000,
        &format!("{BACKEND}.connectTimeoutMs"),
    )?;
    range(
        backend.max_connections as u64,
        1,
        64,
        &format!("{BACKEND}.maxConnections"),
    )?;
    range(
        u64::from(backend.tenant_share_percent),
        1,
        100,
        &format!("{BACKEND}.tenantSharePercent"),
    )?;
    range(
        u64::from(backend.platform_reserve_percent),
        0,
        90,
        &format!("{BACKEND}.platformReservePercent"),
    )?;
    range(
        u64::from(backend.breaker.failures),
        1,
        100,
        &format!("{BACKEND}.breaker.failures"),
    )?;
    range(
        backend.breaker.open_ms,
        100,
        60_000,
        &format!("{BACKEND}.breaker.openMs"),
    )
}

/// `^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`
fn is_realm(value: &str) -> bool {
    value.len() <= MAX_REALM_BYTES && is_label(value)
}

#[derive(Debug, Eq, PartialEq)]
enum EndpointHost<'a> {
    Dns(&'a str),
    Ip,
}

impl EndpointHost<'_> {
    fn is_ip(&self) -> bool {
        matches!(self, Self::Ip)
    }
}

/// `host:port` with a DNS name, an IPv4 literal or a bracketed IPv6 literal.
fn endpoint_host(endpoint: &str) -> std::result::Result<EndpointHost<'_>, &'static str> {
    if endpoint.contains("://") {
        return Err("expected host:port without a scheme");
    }
    if endpoint.contains('@') {
        return Err("expected host:port without credentials");
    }
    let (host, port) = endpoint.rsplit_once(':').ok_or("expected host:port")?;
    if port.is_empty()
        || !port.bytes().all(|b| b.is_ascii_digit())
        || !port.parse::<u16>().is_ok_and(|p| p != 0)
    {
        return Err("expected a port between 1 and 65535");
    }
    if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return ip
            .parse::<Ipv6Addr>()
            .map(|_| EndpointHost::Ip)
            .map_err(|_| "invalid bracketed IPv6 address");
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(EndpointHost::Ip);
    }
    dns_name(host)
        .filter(|name| !name.is_empty())
        .map(EndpointHost::Dns)
        .ok_or("expected a DNS name or an IP address (IPv6 in brackets)")
}

/// Contents of the backend files after validation. The password is never printed.
pub struct BackendFiles {
    /// Trust anchors from `caFile` (1..=16 certificates).
    pub ca: Vec<X509>,
    /// `usernameFile` without one trailing newline.
    pub username: String,
    /// `passwordFile` without one trailing newline.
    pub password: Vec<u8>,
}

impl fmt::Debug for BackendFiles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendFiles")
            .field("ca", &self.ca.len())
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Read and check the files of `rateLimitBackend` (design section 2.2): the CA bundle parses,
/// the username is 1..=128 visible ASCII bytes, the password is 32..=4096 bytes without control
/// characters and its file grants nothing beyond group read (`mode & 0o037 == 0`). One trailing
/// newline (`\n` or `\r\n`) is removed from each credential. Never connects anywhere.
pub fn read_backend_files(backend: &RateLimitBackend) -> Result<BackendFiles> {
    let ca_field = format!("{BACKEND}.caFile");
    let bytes = read_limited(&backend.ca_file, MAX_BACKEND_CA_BYTES, &ca_field)?;
    let ca = X509::stack_from_pem(&bytes)
        .map_err(|_| ConfigError::new(&ca_field, "could not parse PEM certificates"))?;
    if !(1..=MAX_BACKEND_CA_CERTIFICATES).contains(&ca.len()) {
        return err(
            ca_field,
            format!("expected 1 to {MAX_BACKEND_CA_CERTIFICATES} PEM certificates"),
        );
    }
    let user_field = format!("{BACKEND}.usernameFile");
    let raw = read_limited(
        &backend.username_file,
        MAX_BACKEND_USERNAME_BYTES + 2,
        &user_field,
    )?;
    let user = strip_newline(&raw);
    if !(1..=MAX_BACKEND_USERNAME_BYTES).contains(&user.len())
        || !user.iter().all(|b| b.is_ascii_graphic())
    {
        return err(
            user_field,
            format!(
                "expected a username of 1 to {MAX_BACKEND_USERNAME_BYTES} visible ASCII characters"
            ),
        );
    }
    let username = String::from_utf8(user.to_vec())
        .map_err(|_| ConfigError::new(&user_field, "expected ASCII"))?;
    let password = read_password(&backend.password_file, &format!("{BACKEND}.passwordFile"))?;
    Ok(BackendFiles {
        ca,
        username,
        password,
    })
}

fn read_password(path: &Path, field: &str) -> Result<Vec<u8>> {
    let raw = read_limited(path, MAX_BACKEND_PASSWORD_BYTES + 2, field)?;
    let password = strip_newline(&raw);
    if !(MIN_BACKEND_PASSWORD_BYTES..=MAX_BACKEND_PASSWORD_BYTES).contains(&password.len())
        || password.iter().any(u8::is_ascii_control)
    {
        return err(
            field,
            format!(
                "expected a secret of {MIN_BACKEND_PASSWORD_BYTES} to {MAX_BACKEND_PASSWORD_BYTES} bytes without control characters"
            ),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = path
            .metadata()
            .map_err(|e| ConfigError::new(field, format!("cannot access file ({e})")))?
            .permissions()
            .mode();
        if mode & BACKEND_PASSWORD_FORBIDDEN_MODE != 0 {
            return err(
                field,
                "secret file must not be writable by group or accessible by others (chmod 600 or 640)",
            );
        }
    }
    Ok(password.to_vec())
}

fn strip_newline(bytes: &[u8]) -> &[u8] {
    bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(bytes)
}

/// Local half of the generation fence (design sections 4.4 and 8), for preflight against the
/// active configuration: for every bucket identity `(realm, gateway, owner, kind, id)` present in
/// both, the candidate's generation may never decrease, and must increase when
/// `requestsPerSecond` or `burst` changed. A `failureMode` change needs no bump. Identities only
/// in one of the two configurations are unconstrained (a new identity is a new bucket).
pub fn check_generations(active: &Config, candidate: &Config) -> Result<()> {
    let (Some(old_backend), Some(new_backend)) =
        (&active.rate_limit_backend, &candidate.rate_limit_backend)
    else {
        return Ok(());
    };
    let identity = |backend: &'_ RateLimitBackend, limit: &'_ DistributedRateLimit| {
        (
            backend.realm.clone(),
            backend.gateway_name().to_owned(),
            limit.owner_name().to_owned(),
            limit.kind,
            limit.id.clone(),
        )
    };
    let previous: HashMap<_, &DistributedRateLimit> = active
        .distributed_rate_limits
        .iter()
        .map(|limit| (identity(old_backend, limit), limit))
        .collect();
    for (index, limit) in candidate.distributed_rate_limits.iter().enumerate() {
        let Some(old) = previous.get(&identity(new_backend, limit)) else {
            continue;
        };
        let field = format!("{LIMITS}[{index}].generation");
        if limit.generation < old.generation {
            return err(
                field,
                format!(
                    "generation must not decrease (active generation {})",
                    old.generation
                ),
            );
        }
        let changed =
            limit.requests_per_second != old.requests_per_second || limit.burst != old.burst;
        if changed && limit.generation == old.generation {
            return err(
                field,
                format!(
                    "requestsPerSecond or burst changed: generation must be higher than {}",
                    old.generation
                ),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr19_endpoint_forms() {
        assert_eq!(
            endpoint_host("redis.internal.example:6380"),
            Ok(EndpointHost::Dns("redis.internal.example"))
        );
        assert_eq!(endpoint_host("10.0.0.1:6380"), Ok(EndpointHost::Ip));
        assert_eq!(endpoint_host("[::1]:6380"), Ok(EndpointHost::Ip));
        for bad in [
            "redis",
            "redis:",
            "redis:0",
            "redis:65536",
            "redis:+1",
            "rediss://redis:6380",
            "user:pass@redis:6380",
            "::1:6380",
            "[::1:6380",
            ":6380",
            "bad_host:6380",
        ] {
            assert!(endpoint_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn fr19_translated_ids_round_trip() {
        for id in [
            "orders/httproute/shop/orders",
            "orders/grpcroute/shop/orders.v1",
            "acme-total/tenant",
        ] {
            let parsed = TranslatedId::parse(id).unwrap();
            assert_eq!(parsed.to_string(), id);
        }
        assert_eq!(
            TranslatedId::parse("orders/httproute/shop/orders")
                .unwrap()
                .route_prefix()
                .as_deref(),
            Some("shop/orders/")
        );
        assert_eq!(
            TranslatedId::parse("orders/grpcroute/shop/orders")
                .unwrap()
                .route_prefix()
                .as_deref(),
            Some("shop/grpcroute_orders/")
        );
        for bad in [
            "orders",
            "orders/route/shop/x",
            "Orders/tenant",
            "orders/httproute/shop",
            "orders/httproute/shop/x/y",
            "orders/httproute/Shop/x",
            "/tenant",
        ] {
            assert_eq!(TranslatedId::parse(bad), None, "{bad}");
        }
    }

    /// Revision digests of the shipped examples, recorded at the pre-FR-19 baseline (`00ba881`).
    /// The FR-19 fields are skipped when empty, so the serialized form, and with it the digest
    /// every persisted revision and Kubernetes ACK refers to, must not change. If an example is
    /// edited on purpose, recompute its digest and update the entry.
    const EXAMPLE_DIGESTS: &[(&str, &str)] = &[
        (
            "api-gateway.yaml",
            "6d5697a33726daefb03147c6795b4224a357e2e86a0ca91c0d91db2fe0d5722e",
        ),
        (
            "demo-local.yaml",
            "0fc77db5d392df7136bf047a96008fb147850b31c5959efa07b27a3af2b84058",
        ),
        (
            "docker-http.yaml",
            "989f2dfdc2308ba1d2ef8d415726ce52faaca1e206202e3d6089d1c04ef85709",
        ),
        (
            "grpc.yaml",
            "999d5b4a358d5ecc1fd4dcfb7b32c74357bd0fa9c557cba8c7924106f0fc9764",
        ),
        (
            "standalone-http.yaml",
            "15b31c12545ee7974d78f5968d26218035faba0c7f4189829cbb69fdfd4155c7",
        ),
        (
            "standalone-https.yaml",
            "75d39fcb670ce17927af065b1787b0082746ab64e2991cc71d010329affdf35a",
        ),
        (
            "tenancy.yaml",
            "11ecedd6c6239ba7b718f7d92365e3d0216bc677367af1da23347f447f1ae7df",
        ),
    ];

    #[test]
    fn fr19_example_digests_and_serialization_are_unchanged() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config/examples");
        for (name, digest) in EXAMPLE_DIGESTS {
            let bytes = std::fs::read(dir.join(name)).unwrap();
            let config = crate::decode(&bytes).unwrap();
            assert!(
                config.rate_limit_backend.is_none() && config.distributed_rate_limits.is_empty()
            );
            assert_eq!(crate::config_digest(&config), *digest, "{name}");
            // Old serialized config round-trips byte for byte (persisted state, admin, Secret).
            let json = serde_json::to_vec(&config).unwrap();
            let text = String::from_utf8_lossy(&json);
            assert!(!text.contains("rateLimitBackend") && !text.contains("distributedRateLimits"));
            let again: Config = serde_json::from_slice(&json).unwrap();
            assert_eq!(serde_json::to_vec(&again).unwrap(), json, "{name}");
        }
    }

    #[test]
    fn fr19_realm_and_label_rules() {
        for good in ["a", "prod-eu1", "0", &"a".repeat(32)] {
            assert!(is_realm(good), "{good}");
        }
        for bad in ["", "-a", "a-", "A", "a_b", "a.b", &"a".repeat(33)] {
            assert!(!is_realm(bad), "{bad}");
        }
    }
}
