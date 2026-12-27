//! Read and validate a standalone Ferrum configuration without binding sockets.

mod distributed;
mod revision;
pub mod tenancy;
mod v02;
mod v03;

pub use distributed::{
    BACKEND_PASSWORD_FORBIDDEN_MODE, BackendFiles, MAX_BACKEND_CA_BYTES,
    MAX_BACKEND_CA_CERTIFICATES, MAX_BACKEND_PASSWORD_BYTES, MAX_BACKEND_USERNAME_BYTES,
    MIN_BACKEND_PASSWORD_BYTES, TargetKind, TranslatedId, check_generations, read_backend_files,
    validate_distributed,
};
pub use revision::{
    RecoveredState, Revision, RevisionError, RevisionManager, StateStore, StoreError,
    config_digest, sha256_hex,
};
pub use tenancy::validate_upstream_fragment;
pub use v02::{validate_assets, validate_jwt_auth};

use std::{
    collections::{HashMap, HashSet},
    fmt,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use distributed::Scope;
use ferrum_model::{
    API_VERSION, Config, Listener, ListenerProtocol, ListenerTls, Upstream, dns_name,
    validate_route_path,
};
use ferrum_router::RouteIndex;
use openssl::{
    asn1::Asn1Time,
    nid::Nid,
    pkey::{PKey, Private},
    ssl::{SslAcceptor, SslMethod},
    x509::X509,
};
use serde_saphyr::{Error as YamlError, MergeKeyPolicy};

pub const MAX_CONFIG_BYTES: usize = 1024 * 1024;
pub const MAX_ROUTES: usize = 10_000;
const MAX_PEM_BYTES: usize = 1024 * 1024;
/// Certificates (legacy pair included) one HTTPS listener may carry.
pub const MAX_LISTENER_CERTIFICATES: usize = 64;
/// Names one certificate may serve on a listener.
pub const MAX_CERTIFICATE_HOSTS: usize = 256;
const MAX_IN_FLIGHT: usize = usize::MAX >> 3;

#[derive(Debug)]
pub struct ConfigError {
    field: String,
    message: String,
    kind: ConfigErrorKind,
}

/// Why a configuration was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigErrorKind {
    /// The configuration is malformed or violates a rule.
    Invalid,
    /// The configuration is valid but asks for a capability this build cannot enforce. It must be
    /// refused like an invalid one, never accepted and skipped. No current rule produces it: the
    /// RL-01 activation guard for FR-19 distributed rate limits was replaced by the enforcement
    /// path (RL-05).
    Unsupported,
}

impl ConfigError {
    fn new(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            message: message.into(),
            kind: ConfigErrorKind::Invalid,
        }
    }

    pub fn field(&self) -> &str {
        &self.field
    }

    pub fn kind(&self) -> ConfigErrorKind {
        self.kind
    }

    /// The message without the field path (never contains file contents or secrets).
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for ConfigError {}

/// Load one UTF-8 YAML document; relative TLS paths are relative to the config file.
///
/// The file is what an operator writes: in delegated (tenancy) mode it is the platform base, so
/// it is validated like [`validate_platform`]. The configuration that is served is the composed
/// one, which [`tenancy::compose`] validates with [`validate`].
pub fn load(path: impl AsRef<Path>) -> Result<Config, ConfigError> {
    load_with_assets(path).map(|(config, _)| config)
}

/// Parsed, validated TLS material captured while validating one configuration.
///
/// Each PEM file is opened and read exactly once (size-bounded) during validation. The
/// proxy builds its applied TLS state from these parsed objects, so the state that was
/// validated is the state that is published, with no second open of the files.
#[derive(Clone, Debug, Default)]
pub struct TlsAssets {
    listeners: HashMap<String, ListenerCertificates>,
    upstream_cas: HashMap<String, Vec<X509>>,
    /// Previously validated material reused instead of re-reading files (rollback).
    reuse: Option<Box<TlsAssets>>,
    /// Take listener certificates outside their validity period (the Kubernetes source).
    any_validity: bool,
}

/// One validated server certificate of an HTTPS listener.
#[derive(Clone, Debug)]
pub struct ServerCertificate {
    /// Certificate chain, leaf first.
    pub chain: Vec<X509>,
    pub key: PKey<Private>,
    /// Normalised (lowercase) exact names or single-label wildcards (`*.example.com`) this
    /// certificate is selected for. Empty only for a default certificate without names.
    pub hosts: Vec<String>,
    /// Leaf `notAfter` as seconds since the Unix epoch.
    pub not_after: i64,
}

/// All validated certificates of one HTTPS listener.
#[derive(Clone, Debug)]
pub struct ListenerCertificates {
    pub certificates: Vec<ServerCertificate>,
    /// Index into `certificates` served without SNI or for an unmatched name.
    pub default: usize,
    pub strict_sni: bool,
}

impl ListenerCertificates {
    /// Earliest leaf expiry across the listener's certificates (seconds since the epoch).
    pub fn earliest_not_after(&self) -> Option<i64> {
        self.certificates.iter().map(|c| c.not_after).min()
    }
}

impl TlsAssets {
    /// Validated certificates for the named HTTPS listener.
    pub fn listener(&self, name: &str) -> Option<&ListenerCertificates> {
        self.listeners.get(name)
    }

    /// Names of the HTTPS listeners that have validated certificates.
    pub fn listener_names(&self) -> impl Iterator<Item = &str> {
        self.listeners.keys().map(String::as_str)
    }

    /// Trusted CA certificates for the named upstream, when it configures `caFile`.
    pub fn upstream_ca(&self, id: &str) -> Option<&[X509]> {
        self.upstream_cas.get(id).map(Vec::as_slice)
    }
}

/// Like [`load`], but also returns the TLS material that validation read.
pub fn load_with_assets(path: impl AsRef<Path>) -> Result<(Config, TlsAssets), ConfigError> {
    load_scoped(
        path.as_ref(),
        MAX_CONFIG_BYTES,
        Scope::PlatformBase,
        TlsAssets::default(),
    )
}

/// [`load_with_assets`] of a compiled configuration that is served as it is (the Kubernetes
/// source), with a caller-chosen size cap (it accepts larger compiled configs than a
/// hand-written standalone file). Validated like [`validate`]: nothing is deferred to a
/// composition.
///
/// Unlike the other loaders it takes a listener certificate outside its validity period. One
/// Gateway carries the certificates of many owners, and time alone must not turn a published
/// revision into one that no pod can start from or that blocks every later change. Clients still
/// refuse the certificate, and `tls_certificate_expiry_timestamp_seconds` reports it.
pub fn load_with_assets_limited(
    path: impl AsRef<Path>,
    max_bytes: usize,
) -> Result<(Config, TlsAssets), ConfigError> {
    let assets = TlsAssets {
        any_validity: true,
        ..TlsAssets::default()
    };
    load_scoped(path.as_ref(), max_bytes, Scope::Final, assets)
}

fn load_scoped(
    path: &Path,
    max_bytes: usize,
    scope: Scope,
    mut assets: TlsAssets,
) -> Result<(Config, TlsAssets), ConfigError> {
    let bytes = read_limited(path, max_bytes, "$")?;
    let mut config = decode_limited(&bytes, max_bytes)?;
    if let Some(base) = path.parent() {
        for listener in &mut config.listeners {
            if let Some(tls) = &mut listener.tls {
                if let Some(path) = &mut tls.cert_file {
                    resolve_path(base, path);
                }
                if let Some(path) = &mut tls.key_file {
                    resolve_path(base, path);
                }
                for certificate in &mut tls.certificates {
                    resolve_path(base, &mut certificate.cert_file);
                    resolve_path(base, &mut certificate.key_file);
                }
            }
        }
        for route in &mut config.routes {
            let Some(jwt) = route.auth.as_mut().and_then(|auth| auth.jwt.as_mut()) else {
                continue;
            };
            if let Some(file) = jwt.jwks.as_mut().and_then(|jwks| jwks.file.as_mut()) {
                resolve_path(base, file);
            }
            if let Some(file) = &mut jwt.hmac_secret_file {
                resolve_path(base, file);
            }
        }
        if let Some(admin) = &mut config.admin {
            resolve_path(base, &mut admin.auth_token_file);
            if let Some(dir) = &mut admin.persistence_dir {
                resolve_path(base, dir);
            }
            if let Some(socket) = &mut admin.unix_socket {
                resolve_path(base, socket);
            }
            if let Some(mtls) = &mut admin.mtls {
                resolve_path(base, &mut mtls.cert_file);
                resolve_path(base, &mut mtls.key_file);
                resolve_path(base, &mut mtls.client_ca_file);
            }
        }
        for upstream in &mut config.upstreams {
            if let Some(ca_file) = &mut upstream.ca_file {
                resolve_path(base, ca_file);
            }
        }
        if let Some(tenancy) = &mut config.tenancy {
            for tenant in &mut tenancy.tenants {
                if let Some(dir) = &mut tenant.asset_dir {
                    resolve_path(base, dir);
                }
                if let Some(file) = &mut tenant.token_file {
                    resolve_path(base, file);
                }
            }
        }
        if let Some(backend) = &mut config.rate_limit_backend {
            resolve_path(base, &mut backend.ca_file);
            resolve_path(base, &mut backend.username_file);
            resolve_path(base, &mut backend.password_file);
        }
    }
    validate_with_assets(&config, &mut assets, scope)?;
    Ok((config, assets))
}

/// Validate `config` and capture its TLS material, for configs that did not come from
/// [`load_with_assets`] (admin API uploads, recovered state). Paths must already be
/// absolute or relative to the working directory.
pub fn collect_assets(config: &Config) -> Result<TlsAssets, ConfigError> {
    let mut assets = TlsAssets::default();
    validate_with_assets(config, &mut assets, Scope::Final)?;
    Ok(assets)
}

/// Validate `config` against previously validated (retained) TLS material instead of the files
/// on disk: the retained certificates must still be inside their validity period, and files
/// that have since been rotated, replaced or deleted are not consulted. Listeners or upstream
/// CAs the retained set does not cover are read from disk as usual.
pub fn revalidate_retained(
    config: &Config,
    retained: &TlsAssets,
) -> Result<TlsAssets, ConfigError> {
    let mut assets = TlsAssets {
        reuse: Some(Box::new(TlsAssets {
            listeners: retained.listeners.clone(),
            upstream_cas: retained.upstream_cas.clone(),
            ..TlsAssets::default()
        })),
        ..TlsAssets::default()
    };
    validate_with_assets(config, &mut assets, Scope::Final)?;
    assets.reuse = None;
    Ok(assets)
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Parse and validate an in-memory configuration. Relative file references use the working directory.
///
/// Like [`load`], this is a submitted document (the admin API body), so it is validated like
/// [`validate_platform`]; whatever is served from it is validated again with [`validate`]
/// (composed in delegated mode, or as it is by the admin service).
pub fn parse(bytes: &[u8]) -> Result<Config, ConfigError> {
    let config = decode(bytes)?;
    validate_platform(&config)?;
    Ok(config)
}

fn resolve_path(base: &Path, path: &mut PathBuf) {
    if path.is_relative() && !path.as_os_str().is_empty() {
        *path = base.join(&*path);
    }
}

fn decode(bytes: &[u8]) -> Result<Config, ConfigError> {
    decode_limited(bytes, MAX_CONFIG_BYTES)
}

fn decode_limited(bytes: &[u8], max_bytes: usize) -> Result<Config, ConfigError> {
    decode_yaml(bytes, max_bytes)
}

/// Strict single-document YAML decode with field-path errors (JSON is a YAML subset).
fn decode_yaml<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<T, ConfigError> {
    if bytes.len() > max_bytes {
        return Err(ConfigError::new(
            "$",
            format!("config exceeds {max_bytes} bytes"),
        ));
    }
    let input = std::str::from_utf8(bytes)
        .map_err(|_| ConfigError::new("$", "expected a UTF-8 YAML document"))?;
    let options = serde_saphyr::options! {
        merge_keys: MergeKeyPolicy::Error,
        reject_unsupported_tags: true,
        strict_booleans: true,
        with_snippet: false,
    };
    let mut field = String::new();
    serde_saphyr::with_deserializer_from_str_with_options(input, options, |deserializer| {
        serde_path_to_error::deserialize(deserializer).map_err(|error| {
            field = error.path().to_string();
            error.into_inner()
        })
    })
    .map_err(|error| schema_error(&field, error))
}

fn schema_error(path: &str, error: YamlError) -> ConfigError {
    let path = path.strip_suffix(".?").unwrap_or(path);
    let path = if matches!(path, "" | "." | "?") {
        "$"
    } else {
        path
    };
    let (key, summary) = match &error {
        YamlError::SerdeUnknownField { field, .. } => (Some(field.as_str()), "unknown field"),
        YamlError::SerdeMissingField { field, .. } => (Some(*field), "required field missing"),
        YamlError::DuplicateMappingKey { key, .. } => (key.as_deref(), "duplicate field"),
        YamlError::MultipleDocuments { .. } => (None, "expected exactly one YAML document"),
        YamlError::MergeKeyNotAllowed { .. } => (None, "YAML merge keys are unsupported"),
        _ => (None, "invalid YAML or value for this field"),
    };
    let field = match key {
        // Report an unknown field without printing arbitrary text or secret material.
        Some(key) if is_field_name(key) && path == "$" => key.to_owned(),
        Some(key) if is_field_name(key) && path.rsplit('.').next() != Some(key) => {
            format!("{path}.{key}")
        }
        _ => path.to_owned(),
    };
    let message = match error.location() {
        Some(location) => format!(
            "{summary} at line {}, column {}",
            location.line(),
            location.column()
        ),
        None => summary.to_owned(),
    };
    ConfigError::new(field, message)
}

fn is_field_name(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 80
        && key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

/// Validate references, route precedence, and TLS assets without starting the proxy. This is the
/// check of a configuration that is served (in delegated mode: the composed configuration).
pub fn validate(config: &Config) -> Result<(), ConfigError> {
    validate_with_assets(config, &mut TlsAssets::default(), Scope::Final)
}

/// [`validate`] for the platform base of delegated (tenancy) mode, before tenant slices are
/// composed in: a `distributedRateLimits` entry owned by a declared tenant may name that
/// tenant's routes by their composed IDs (`<tenant>/<route>`, design section 2.3) although the
/// base does not contain them. Shape, owner, forged ownership (the ID's tenant prefix), coverage
/// and every reference to a route the base does contain are checked as by [`validate`]. The
/// composition validates the result with [`validate`], after pruning the references to routes
/// the tenant does not serve ([`tenancy::compose`]). Without `tenancy` this is [`validate`].
pub fn validate_platform(config: &Config) -> Result<(), ConfigError> {
    validate_with_assets(config, &mut TlsAssets::default(), Scope::PlatformBase)
}

/// Validates one route in isolation with exactly the checks `validate` applies to it (match
/// syntax, header rules, redirect/rewrite, backends), given a predicate for upstream existence.
/// Used by the Kubernetes translator so that one tenant's route cannot make a whole config invalid.
pub fn validate_route_fragment(
    route: &ferrum_model::Route,
    upstream_exists: &dyn Fn(&str) -> bool,
) -> Result<(), ConfigError> {
    validate_scope(route, "route")?;
    // `timeoutMs: 0` removes the route's end-to-end deadline (F-046); a tenant's route can't
    // (tenancy policy).
    v03::validate_route(route, "route", upstream_exists)?;
    v02::validate_route(route, "route")
}

/// Every route of `config` that would make it invalid whatever the other routes are, by index, in
/// one pass: what [`validate`] reports one at a time. Errors between routes (duplicate ids,
/// precedence conflicts, budgets) are not listed.
pub fn invalid_routes(config: &Config) -> Vec<(usize, ConfigError)> {
    let listeners: HashSet<&str> = config.listeners.iter().map(|l| l.name.as_str()).collect();
    let upstreams: HashSet<&str> = config.upstreams.iter().map(|u| u.id.as_str()).collect();
    let policy = tenancy::RoutePolicy::new(config);
    let check = |route: &ferrum_model::Route| -> Result<(), ConfigError> {
        if !listeners.contains(route.listener.as_str()) {
            return Err(ConfigError::new(
                "route.listener",
                "listener does not exist",
            ));
        }
        validate_route_fragment(route, &|id| upstreams.contains(id))?;
        RouteIndex::compile(std::slice::from_ref(route))
            .map_err(|error| ConfigError::new(format!("route.{}", error.field), error.message))?;
        policy.check(route)
    };
    config
        .routes
        .iter()
        .enumerate()
        .filter_map(|(index, route)| check(route).err().map(|error| (index, error)))
        .collect()
}

/// The listener-isolation scope is a host pattern (`Route::scope`).
fn validate_scope(route: &ferrum_model::Route, base: &str) -> Result<(), ConfigError> {
    match route.scope.as_deref() {
        Some(scope) => ferrum_model::parse_route_host(scope)
            .map(|_| ())
            .map_err(|message| ConfigError::new(format!("{base}.scope"), message)),
        None => Ok(()),
    }
}

fn validate_with_assets(
    config: &Config,
    assets: &mut TlsAssets,
    scope: Scope,
) -> Result<(), ConfigError> {
    if config.api_version != API_VERSION {
        return Err(ConfigError::new(
            "apiVersion",
            format!("expected {API_VERSION}"),
        ));
    }
    if config.routes.len() > MAX_ROUTES {
        return Err(ConfigError::new(
            "routes",
            format!("expected at most {MAX_ROUTES} routes"),
        ));
    }
    validate_limits(config)?;
    match &config.tenancy {
        Some(_) => tenancy::validate_tenancy(config)?,
        None => tenancy::reject_tenant_fields(config)?,
    }
    v02::validate_admin(config)?;
    v02::validate_telemetry(config)?;
    let listeners = validate_listeners(&config.listeners, assets)?;
    let upstreams = validate_upstreams(&config.upstreams, assets)?;
    let mut route_ids = HashSet::new();
    for (index, route) in config.routes.iter().enumerate() {
        let base = format!("routes[{index}]");
        unique_id(&mut route_ids, &route.id, format!("{base}.id"))?;
        if !listeners.contains(route.listener.as_str()) {
            return Err(ConfigError::new(
                format!("{base}.listener"),
                "listener does not exist",
            ));
        }
        validate_scope(route, &base)?;
        v03::validate_route(route, &base, &|id| upstreams.contains(id))?;
        v02::validate_route(route, &base)?;
    }
    RouteIndex::compile(&config.routes).map_err(|error| {
        ConfigError::new(
            format!("routes[{}].{}", error.route_index, error.field),
            error.message,
        )
    })?;
    if config.tenancy.is_some() {
        tenancy::verify_composed(config, &[])?;
    }
    distributed::validate_scoped(config, scope)
}

fn validate_limits(config: &Config) -> Result<(), ConfigError> {
    for (field, bytes) in [
        ("limits.maxHeaderBytes", config.limits.max_header_bytes),
        ("limits.maxBodyBytes", config.limits.max_body_bytes),
    ] {
        if bytes == 0 {
            return Err(ConfigError::new(field, "expected a positive byte limit"));
        }
    }
    for (field, limit) in [
        ("limits.maxInFlight", config.limits.max_in_flight),
        ("limits.maxConnections", config.limits.max_connections),
    ] {
        if !(1..=MAX_IN_FLIGHT).contains(&limit) {
            return Err(ConfigError::new(
                field,
                format!("expected between 1 and {MAX_IN_FLIGHT}"),
            ));
        }
    }
    Ok(())
}

fn validate_listeners<'a>(
    listeners: &'a [Listener],
    assets: &mut TlsAssets,
) -> Result<HashSet<&'a str>, ConfigError> {
    if listeners.is_empty() {
        return Err(ConfigError::new(
            "listeners",
            "expected at least one listener",
        ));
    }
    let mut names = HashSet::new();
    let mut addresses = HashSet::new();
    let mut bindings = HashMap::new();
    for (index, listener) in listeners.iter().enumerate() {
        let base = format!("listeners[{index}]");
        unique_id(&mut names, &listener.name, format!("{base}.name"))?;
        let bind = listener.bind;
        if bind.port() == 0 {
            return Err(ConfigError::new(
                format!("{base}.bind"),
                "expected a nonzero port",
            ));
        }
        let wildcard = bind.ip().is_unspecified();
        let group = (bind.is_ipv6(), bind.port());
        let overlaps = bindings
            .insert(group, wildcard)
            .is_some_and(|prior| prior || wildcard);
        if overlaps || !addresses.insert(bind) {
            return Err(ConfigError::new(
                format!("{base}.bind"),
                "listener binding conflicts",
            ));
        }
        match (&listener.protocol, &listener.tls) {
            (ListenerProtocol::Http, None) => {}
            (ListenerProtocol::Https, Some(tls)) => {
                let reused = assets
                    .reuse
                    .as_ref()
                    .and_then(|r| r.listeners.get(&listener.name))
                    .cloned();
                let certificates = match reused {
                    Some(certificates) => {
                        let now = unix_now();
                        if certificates.certificates.iter().any(|c| c.not_after <= now) {
                            return Err(ConfigError::new(
                                format!("{base}.tls.certFile"),
                                "certificate is outside its validity period",
                            ));
                        }
                        certificates
                    }
                    None => read_listener_tls(tls, &format!("{base}.tls"), assets.any_validity)?,
                };
                assets.listeners.insert(listener.name.clone(), certificates);
            }
            (ListenerProtocol::Http, Some(_)) => {
                return Err(ConfigError::new(
                    format!("{base}.tls"),
                    "TLS requires HTTPS",
                ));
            }
            (ListenerProtocol::Https, None) => {
                return Err(ConfigError::new(
                    format!("{base}.tls"),
                    "HTTPS requires certFile and keyFile, or certificates",
                ));
            }
        }
    }
    Ok(names)
}

fn validate_upstreams<'a>(
    upstreams: &'a [Upstream],
    assets: &mut TlsAssets,
) -> Result<HashSet<&'a str>, ConfigError> {
    let mut ids = HashSet::new();
    for (index, upstream) in upstreams.iter().enumerate() {
        let base = format!("upstreams[{index}]");
        unique_id(&mut ids, &upstream.id, format!("{base}.id"))?;
        validate_upstream_item(upstream, &base, Some(&mut *assets))?;
    }
    Ok(ids)
}

/// Every check `validate` applies to one upstream after its id. With `assets` the CA file is
/// read and captured; without, only the shape is checked (fragments).
fn validate_upstream_item(
    upstream: &Upstream,
    base: &str,
    assets: Option<&mut TlsAssets>,
) -> Result<(), ConfigError> {
    if upstream.endpoints.is_empty() && !upstream.dynamic {
        return Err(ConfigError::new(
            format!("{base}.endpoints"),
            "expected at least one endpoint unless the upstream is dynamic",
        ));
    }
    let mut addresses = HashSet::new();
    for (endpoint_index, endpoint) in upstream.endpoints.iter().enumerate() {
        let endpoint_base = format!("{base}.endpoints[{endpoint_index}]");
        if endpoint.address.port() == 0 || endpoint.address.ip().is_unspecified() {
            return Err(ConfigError::new(
                format!("{endpoint_base}.address"),
                "expected a destination IP address and nonzero port",
            ));
        }
        if !addresses.insert(endpoint.address) {
            return Err(ConfigError::new(
                format!("{endpoint_base}.address"),
                "duplicate endpoint address",
            ));
        }
        if endpoint.weight == 0 {
            return Err(ConfigError::new(
                format!("{endpoint_base}.weight"),
                "expected a positive weight",
            ));
        }
    }
    validate_upstream_tls(upstream, base, assets)?;
    if let Some(breaker) = &upstream.circuit_breaker {
        v02::validate_circuit_breaker(breaker, &format!("{base}.circuitBreaker"))?;
    }
    if let Some(health) = &upstream.health_check {
        let base = format!("{base}.healthCheck");
        validate_route_path(&health.path)
            .map_err(|error| ConfigError::new(format!("{base}.path"), error))?;
        for (field, value) in [
            ("intervalMs", health.interval_ms),
            ("timeoutMs", health.timeout_ms),
            ("unhealthyThreshold", u64::from(health.unhealthy_threshold)),
            ("healthyThreshold", u64::from(health.healthy_threshold)),
        ] {
            if value == 0 {
                return Err(ConfigError::new(
                    format!("{base}.{field}"),
                    "expected a positive value",
                ));
            }
        }
        if health.timeout_ms > health.interval_ms {
            return Err(ConfigError::new(
                format!("{base}.timeoutMs"),
                "health check timeout exceeds interval",
            ));
        }
    }
    Ok(())
}

fn unique_id<'a>(
    values: &mut HashSet<&'a str>,
    value: &'a str,
    field: String,
) -> Result<(), ConfigError> {
    if value.is_empty()
        || value
            .chars()
            .any(|char| char.is_whitespace() || char.is_control())
    {
        return Err(ConfigError::new(
            field,
            "expected an identifier without whitespace",
        ));
    }
    if !values.insert(value) {
        return Err(ConfigError::new(field, "duplicate identifier"));
    }
    Ok(())
}

fn validate_upstream_tls(
    upstream: &Upstream,
    base: &str,
    assets: Option<&mut TlsAssets>,
) -> Result<(), ConfigError> {
    if upstream.tls {
        if upstream.tls_name.as_deref().and_then(dns_name).is_none() {
            return Err(ConfigError::new(
                format!("{base}.tlsName"),
                "upstream TLS requires a valid verification hostname",
            ));
        }
        if let Some(ca_file) = &upstream.ca_file
            && let Some(assets) = assets
        {
            let reused = assets
                .reuse
                .as_ref()
                .and_then(|r| r.upstream_cas.get(&upstream.id))
                .cloned();
            let certificates = match reused {
                Some(certificates) => certificates,
                None => read_certificates(ca_file, &format!("{base}.caFile"))?,
            };
            assets
                .upstream_cas
                .insert(upstream.id.clone(), certificates);
        }
    } else if upstream.tls_name.is_some() {
        return Err(ConfigError::new(
            format!("{base}.tlsName"),
            "tlsName requires upstream TLS",
        ));
    } else if upstream.ca_file.is_some() {
        return Err(ConfigError::new(
            format!("{base}.caFile"),
            "caFile requires upstream TLS",
        ));
    }
    Ok(())
}

/// Read and validate every certificate of one HTTPS listener (single bounded read each).
fn read_listener_tls(
    tls: &ListenerTls,
    base: &str,
    any_validity: bool,
) -> Result<ListenerCertificates, ConfigError> {
    let legacy = match (&tls.cert_file, &tls.key_file) {
        (Some(cert), Some(key)) => Some((cert, key)),
        (None, None) => None,
        (Some(_), None) => {
            return Err(ConfigError::new(
                format!("{base}.keyFile"),
                "certFile requires keyFile",
            ));
        }
        (None, Some(_)) => {
            return Err(ConfigError::new(
                format!("{base}.certFile"),
                "keyFile requires certFile",
            ));
        }
    };
    let total = tls.certificates.len() + usize::from(legacy.is_some());
    if total == 0 {
        return Err(ConfigError::new(
            base,
            "expected certFile and keyFile, or certificates",
        ));
    }
    if total > MAX_LISTENER_CERTIFICATES {
        return Err(ConfigError::new(
            format!("{base}.certificates"),
            format!("expected at most {MAX_LISTENER_CERTIFICATES} certificates per listener"),
        ));
    }
    let mut default = None;
    for (index, entry) in tls.certificates.iter().enumerate() {
        if !entry.default {
            continue;
        }
        if legacy.is_some() || default.is_some() {
            return Err(ConfigError::new(
                format!("{base}.certificates[{index}].default"),
                "the listener already has a default certificate",
            ));
        }
        default = Some(index);
    }
    // Legacy pair is entry 0 when present; otherwise the marked or first entry is default.
    let default = default.unwrap_or(0);

    let mut certificates = Vec::with_capacity(total);
    let mut owners: HashMap<String, usize> = HashMap::new();
    let mut sources: Vec<(String, Option<&[String]>)> = Vec::with_capacity(total);
    let mut files: Vec<(&Path, &Path)> = Vec::with_capacity(total);
    if let Some((cert, key)) = legacy {
        sources.push((base.to_owned(), None));
        files.push((cert, key));
    }
    for (index, entry) in tls.certificates.iter().enumerate() {
        sources.push((
            format!("{base}.certificates[{index}]"),
            Some(entry.hosts.as_slice()),
        ));
        files.push((&entry.cert_file, &entry.key_file));
    }
    for (position, ((field_base, explicit), (cert_file, key_file))) in
        sources.iter().zip(files).enumerate()
    {
        let (chain, key) = read_key_pair(cert_file, key_file, field_base, any_validity)?;
        let names = certificate_names(&chain[0]);
        let is_default = position == default;
        let (hosts, hosts_field) = match explicit {
            Some(hosts) if !hosts.is_empty() => {
                (explicit_hosts(hosts, &names, field_base)?, "hosts")
            }
            _ => {
                if names.len() > MAX_CERTIFICATE_HOSTS {
                    return Err(ConfigError::new(
                        format!("{field_base}.certFile"),
                        format!(
                            "certificate lists more than {MAX_CERTIFICATE_HOSTS} names; set hosts"
                        ),
                    ));
                }
                (names, "certFile")
            }
        };
        if hosts.is_empty() && !is_default {
            return Err(ConfigError::new(
                format!("{field_base}.certFile"),
                "certificate has no DNS names and is not the default certificate",
            ));
        }
        for host in &hosts {
            if owners
                .insert(host.clone(), position)
                .is_some_and(|prior| prior != position)
            {
                return Err(ConfigError::new(
                    format!("{field_base}.{hosts_field}"),
                    format!("host {host} is already served by another certificate"),
                ));
            }
        }
        let not_after = not_after_epoch(&chain[0]).ok_or_else(|| {
            ConfigError::new(format!("{field_base}.certFile"), "unreadable notAfter")
        })?;
        certificates.push(ServerCertificate {
            chain,
            key,
            hosts,
            not_after,
        });
    }
    Ok(ListenerCertificates {
        certificates,
        default,
        strict_sni: tls.strict_sni,
    })
}

/// Normalise a host pattern: lowercase exact DNS name or `*.` plus a DNS name with a dot.
pub fn normalize_host_pattern(value: &str) -> Option<String> {
    let lower = value.to_ascii_lowercase();
    let lower = lower.strip_suffix('.').unwrap_or(&lower);
    match lower.strip_prefix("*.") {
        Some(rest) => (rest.contains('.') && dns_name(rest).is_some()).then(|| lower.to_owned()),
        None => dns_name(lower).map(str::to_owned),
    }
}

/// True when certificate name `name` (exact or `*.` wildcard) covers `host` (exact or the
/// identical wildcard).
pub fn name_covers(name: &str, host: &str) -> bool {
    if name == host {
        return true;
    }
    match (name.strip_prefix("*."), host.split_once('.')) {
        (Some(suffix), Some((label, rest))) => label != "*" && !label.is_empty() && rest == suffix,
        _ => false,
    }
}

fn explicit_hosts(
    requested: &[String],
    names: &[String],
    base: &str,
) -> Result<Vec<String>, ConfigError> {
    if requested.len() > MAX_CERTIFICATE_HOSTS {
        return Err(ConfigError::new(
            format!("{base}.hosts"),
            format!("expected at most {MAX_CERTIFICATE_HOSTS} hosts"),
        ));
    }
    let mut hosts: Vec<String> = Vec::with_capacity(requested.len());
    for (index, host) in requested.iter().enumerate() {
        let field = format!("{base}.hosts[{index}]");
        let Some(host) = normalize_host_pattern(host) else {
            return Err(ConfigError::new(
                field,
                "expected a DNS name or a single-label wildcard such as *.example.com",
            ));
        };
        if !names.iter().any(|name| name_covers(name, &host)) {
            return Err(ConfigError::new(
                field,
                "host is not covered by the certificate's subject alternative names",
            ));
        }
        if hosts.contains(&host) {
            return Err(ConfigError::new(field, "duplicate host"));
        }
        hosts.push(host);
    }
    Ok(hosts)
}

/// SAN DNS names of the leaf, or its CN only when it has no SAN DNS names.
fn certificate_names(leaf: &X509) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if let Some(alternatives) = leaf.subject_alt_names() {
        for name in alternatives.iter().filter_map(|name| name.dnsname()) {
            if let Some(name) = normalize_host_pattern(name)
                && !names.contains(&name)
            {
                names.push(name);
            }
        }
    }
    if names.is_empty() {
        for entry in leaf.subject_name().entries_by_nid(Nid::COMMONNAME) {
            let Ok(common) = entry.data().to_string() else {
                continue;
            };
            if let Some(name) = normalize_host_pattern(&common)
                && !names.contains(&name)
            {
                names.push(name);
            }
        }
    }
    names
}

fn not_after_epoch(leaf: &X509) -> Option<i64> {
    let epoch = Asn1Time::from_unix(0).ok()?;
    let diff = epoch.diff(leaf.not_after()).ok()?;
    Some(i64::from(diff.days) * 86_400 + i64::from(diff.secs))
}

/// Read a size-bounded PEM chain and its matching, unencrypted private key.
pub fn read_credentials(
    cert_file: &Path,
    key_file: &Path,
    base: &str,
) -> Result<(Vec<X509>, PKey<Private>), ConfigError> {
    read_key_pair(cert_file, key_file, base, false)
}

/// [`read_credentials`]; with `any_validity` the validity period of the leaf is not checked.
fn read_key_pair(
    cert_file: &Path,
    key_file: &Path,
    base: &str,
    any_validity: bool,
) -> Result<(Vec<X509>, PKey<Private>), ConfigError> {
    let cert_field = format!("{base}.certFile");
    let certificates = read_certificates(cert_file, &cert_field)?;
    if !any_validity {
        check_validity(&certificates[0], &cert_field)?;
    }
    let key_field = format!("{base}.keyFile");
    let key_bytes = read_limited(key_file, MAX_PEM_BYTES, &key_field)?;
    let private_key = matching_key(&certificates[0], &key_bytes, &cert_field, &key_field)?;
    Ok((certificates, private_key))
}

/// Checks an in-memory PEM chain and private key exactly as a pod does before it serves them (the
/// chain parses, the key is unencrypted and matches the leaf, OpenSSL takes both for a server),
/// except for the validity period, and returns the DNS names the certificate is selected for.
///
/// For the Kubernetes translator, which must leave one unusable Secret out instead of publishing
/// a configuration every pod refuses. Messages never contain key material.
pub fn check_server_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Vec<String>, String> {
    let chain = parse_certificates(cert_pem, "tls.crt").map_err(|e| e.message)?;
    let key = matching_key(&chain[0], key_pem, "tls.crt", "tls.key").map_err(|e| e.message)?;
    // The same calls as the data plane's acceptor: OpenSSL refuses weak keys and digests here.
    let accepts = || -> Result<(), openssl::error::ErrorStack> {
        let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        builder.set_certificate(&chain[0])?;
        for intermediate in &chain[1..] {
            builder.add_extra_chain_cert(intermediate.clone())?;
        }
        builder.set_private_key(&key)?;
        builder.check_private_key()
    };
    accepts().map_err(|error| {
        let reason = error.errors().first().and_then(|e| e.reason());
        format!(
            "OpenSSL refuses the certificate or key for a TLS server ({})",
            reason.unwrap_or("no reason given")
        )
    })?;
    Ok(certificate_names(&chain[0]))
}

fn check_validity(leaf: &X509, cert_field: &str) -> Result<(), ConfigError> {
    let now = Asn1Time::days_from_now(0)
        .map_err(|_| ConfigError::new(cert_field, "could not read current certificate time"))?;
    let is_valid = leaf
        .not_before()
        .compare(&now)
        .is_ok_and(|order| !order.is_gt())
        && leaf
            .not_after()
            .compare(&now)
            .is_ok_and(|order| order.is_gt());
    if !is_valid {
        return Err(ConfigError::new(
            cert_field,
            "certificate is outside its validity period",
        ));
    }
    Ok(())
}

/// The unencrypted private key in `key_pem`, which must belong to `leaf`.
fn matching_key(
    leaf: &X509,
    key_pem: &[u8],
    cert_field: &str,
    key_field: &str,
) -> Result<PKey<Private>, ConfigError> {
    let public_key = leaf
        .public_key()
        .map_err(|_| ConfigError::new(cert_field, "certificate has no usable public key"))?;
    let private_key = PKey::private_key_from_pem_callback(key_pem, |_| Ok(0))
        .map_err(|_| ConfigError::new(key_field, "expected an unencrypted PEM private key"))?;
    if !public_key.public_eq(&private_key) {
        return Err(ConfigError::new(
            key_field,
            "private key does not match certificate",
        ));
    }
    Ok(private_key)
}

/// Read one regular PEM certificate file, capped at one MiB.
pub fn read_certificates(path: &Path, field: &str) -> Result<Vec<X509>, ConfigError> {
    parse_certificates(&read_limited(path, MAX_PEM_BYTES, field)?, field)
}

fn parse_certificates(bytes: &[u8], field: &str) -> Result<Vec<X509>, ConfigError> {
    let certificates = X509::stack_from_pem(bytes)
        .map_err(|_| ConfigError::new(field, "could not parse PEM certificates"))?;
    if certificates.is_empty() {
        return Err(ConfigError::new(
            field,
            "expected at least one PEM certificate",
        ));
    }
    Ok(certificates)
}

fn read_limited(path: &Path, limit: usize, field: &str) -> Result<Vec<u8>, ConfigError> {
    let metadata = path
        .metadata()
        .map_err(|error| ConfigError::new(field, format!("cannot access file ({error})")))?;
    if !metadata.is_file() {
        return Err(ConfigError::new(field, "expected a regular file"));
    }
    if metadata.len() > limit as u64 {
        return Err(ConfigError::new(
            field,
            format!("file exceeds {limit} bytes"),
        ));
    }
    let mut file = File::open(path)
        .map_err(|error| ConfigError::new(field, format!("cannot open file ({error})")))?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| ConfigError::new(field, format!("cannot read file ({error})")))?;
    if bytes.len() > limit {
        return Err(ConfigError::new(
            field,
            format!("file exceeds {limit} bytes"),
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod scope_tests {
    use super::*;

    fn config(scope: &str) -> Result<Config, ConfigError> {
        let yaml = format!(
            "apiVersion: ferrum.io/v1alpha1\nlisteners:\n  - {{name: public, bind: '0.0.0.0:8080', protocol: http}}\nroutes:\n  - {{id: r, listener: public, host: '*', pathPrefix: /a, upstream: u, scope: '{scope}'}}\nupstreams:\n  - {{id: u, endpoints: [{{address: '127.0.0.1:9001', weight: 1}}]}}\n"
        );
        parse(yaml.as_bytes())
    }

    // GatewayHTTPListenerIsolation: the scope is a host pattern.
    #[test]
    fn fr16_ext_route_scope_must_be_a_host_pattern() {
        for good in ["*", "*.example.com", "abc.foo.example.com"] {
            validate(&config(good).unwrap()).unwrap();
        }
        let error = config("not a host").unwrap_err();
        assert_eq!(error.field(), "routes[0].scope");
    }
}
