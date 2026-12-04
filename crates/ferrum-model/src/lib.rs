//! Versioned configuration types shared by standalone and future providers.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

pub const API_VERSION: &str = "ferrum.io/v1alpha1";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub api_version: String,
    pub listeners: Vec<Listener>,
    pub routes: Vec<Route>,
    pub upstreams: Vec<Upstream>,
    #[serde(default)]
    pub limits: Limits,
    /// v0.2 admin API. Absent means the admin API is disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<AdminConfig>,
    /// v0.2 telemetry export. Absent means all exporters are disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<TelemetryConfig>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Listener {
    pub name: String,
    pub bind: SocketAddr,
    pub protocol: ListenerProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ListenerTls>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ListenerProtocol {
    Http,
    Https,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListenerTls {
    /// Legacy single-certificate form. When set together with `key_file` this is the
    /// listener's default certificate (served without SNI or for an unmatched name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_file: Option<PathBuf>,
    /// Additional (or, without the legacy pair, all) certificates selected by SNI.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<ListenerCertificate>,
    /// Abort the handshake for an SNI name no certificate serves, instead of presenting
    /// the default certificate.
    #[serde(default, skip_serializing_if = "is_false")]
    pub strict_sni: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListenerCertificate {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// Names served by this certificate; default: the certificate's SAN DNS names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// Mark this certificate as the default. Not allowed together with the legacy
    /// certFile/keyFile pair (which is then the default); without either marker the first
    /// entry is the default.
    #[serde(default, skip_serializing_if = "is_false")]
    pub default: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Route {
    pub id: String,
    pub listener: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_prefix: Option<String>,
    /// Single upstream id; empty means unset (then `backends` or `redirect` is used).
    #[serde(default)]
    pub upstream: String,
    /// v0.3 request method match (uppercase token).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// v0.3 exact header matches (names case-insensitive).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_matches: Vec<HeaderMatch>,
    /// v0.3 exact query parameter matches (names case-sensitive).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub query_matches: Vec<QueryMatch>,
    /// Listener isolation scope (Gateway API `GatewayHTTPListenerIsolation`): the hostname of the
    /// Gateway listener this route is attached through (`*` for a listener without hostname).
    /// When any route of a listener carries a scope, a request is first assigned to the most
    /// specific scope matching its host (exact, then longest wildcard, then `*`) and only routes
    /// of that scope are considered: there is no fall-through to a less specific scope. All
    /// routes of one listener must either carry a scope or none must.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// v0.3 final tie-break, lower wins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub order: Option<u64>,
    /// v0.3 weighted backends; exclusive with `upstream` and `redirect`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backends: Vec<RouteBackend>,
    /// v0.3 redirect; exclusive with `upstream` and `backends`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect: Option<RouteRedirect>,
    /// v0.3 request rewrite; only with upstream/backends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<RouteRewrite>,
    /// v0.3 metrics/log label; defaults to `id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// v0.2 route authentication (FR-12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<RouteAuth>,
    /// v0.2 local rate limit (FR-13).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimit>,
    /// v0.2 request/response header transforms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<HeaderTransforms>,
    /// Retry policy override; absent keeps the TDD section 7 defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry: Option<RetryPolicy>,
    /// Opt in to WebSocket upgrades on this route (FR-15). Default false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub websocket: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HeaderMatch {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QueryMatch {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteBackend {
    /// `None` is an invalid backend; requests selecting it answer 500.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream: Option<String>,
    #[serde(default = "default_backend_weight")]
    pub weight: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<HeaderRules>,
}

fn default_backend_weight() -> u32 {
    1
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RedirectScheme {
    Http,
    Https,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteRedirect {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<RedirectScheme>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathModifier>,
    #[serde(default = "default_redirect_status")]
    pub status_code: u16,
}

fn default_redirect_status() -> u16 {
    302
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteRewrite {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathModifier>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase", deny_unknown_fields)]
pub enum PathModifier {
    ReplaceFullPath { value: String },
    ReplacePrefixMatch { value: String },
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteAuth {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<JwtAuth>,
}

/// JWT verification policy. `none` is not representable; HS* needs `hmac_secret_file`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JwtAuth {
    pub issuers: Vec<String>,
    pub audiences: Vec<String>,
    pub algorithms: Vec<JwtAlgorithm>,
    /// Public key set. Required unless only HS* algorithms with `hmac_secret_file` are used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<JwksConfig>,
    /// File holding the shared secret for HS* algorithms. Never inlined in YAML.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hmac_secret_file: Option<PathBuf>,
    #[serde(default = "default_clock_skew_secs")]
    pub clock_skew_secs: u64,
    /// Claims that must be present besides exp (which is always required).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_claims: Vec<String>,
    #[serde(default)]
    pub token_source: JwtTokenSource,
    /// Optional per-client-IP limit evaluated BEFORE signature verification, to bound the CPU
    /// an unauthenticated client can burn on JWT verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_auth_rate_limit: Option<PreAuthRateLimit>,
}

/// Pre-authentication limiter: always keyed by client IP.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreAuthRateLimit {
    pub requests_per_second: u32,
    pub burst: u32,
    #[serde(default = "default_rate_limit_max_keys")]
    pub max_keys: usize,
}

fn default_clock_skew_secs() -> u64 {
    60
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum JwtAlgorithm {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    EdDSA,
    HS256,
    HS384,
    HS512,
}

impl JwtAlgorithm {
    pub fn is_hmac(self) -> bool {
        matches!(self, Self::HS256 | Self::HS384 | Self::HS512)
    }
}

/// JWKS location: a local file and/or an https URL, with bounded caching.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JwksConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    /// Must be https. Fetched by the gateway only; tokens can never select a URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default = "default_jwks_refresh_secs")]
    pub refresh_interval_secs: u64,
    #[serde(default = "default_jwks_timeout_ms")]
    pub fetch_timeout_ms: u64,
    #[serde(default = "default_jwks_max_keys")]
    pub max_keys: usize,
    #[serde(default = "default_jwks_max_bytes")]
    pub max_bytes: usize,
    /// Keys older than this (since the last successful load) are no longer trusted: tokens are
    /// rejected until a refresh succeeds. Absent means keys never expire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_key_age_secs: Option<u64>,
}

fn default_jwks_refresh_secs() -> u64 {
    300
}
fn default_jwks_timeout_ms() -> u64 {
    2_000
}
fn default_jwks_max_keys() -> usize {
    32
}
fn default_jwks_max_bytes() -> usize {
    262_144
}

/// Where the bearer token comes from: `header` (lowercase-insensitive) minus `prefix`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JwtTokenSource {
    #[serde(default = "default_token_header")]
    pub header: String,
    /// Scheme prefix such as `Bearer`; empty means the whole header value is the token.
    #[serde(default = "default_token_prefix")]
    pub prefix: String,
}

impl Default for JwtTokenSource {
    fn default() -> Self {
        Self {
            header: default_token_header(),
            prefix: default_token_prefix(),
        }
    }
}

fn default_token_header() -> String {
    "authorization".into()
}
fn default_token_prefix() -> String {
    "Bearer".into()
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimit {
    pub requests_per_second: u32,
    pub burst: u32,
    #[serde(default)]
    pub key: RateLimitKey,
    /// Header name; required when `key` is `header`, forbidden otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,
    /// Cap on tracked keys; least-recently-used keys are evicted beyond it.
    #[serde(default = "default_rate_limit_max_keys")]
    pub max_keys: usize,
    /// Claim name; required when `key` is `jwtClaim` (needs JWT auth on the route).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
}

fn default_rate_limit_max_keys() -> usize {
    10_000
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RateLimitKey {
    /// One shared bucket for the route.
    #[default]
    Route,
    ClientIp,
    /// Attacker-selectable unless the route is behind a trusted proxy; see `docs/TDD.md`.
    Header,
    /// A claim of the verified JWT (for example `sub`). Requests without it share one bucket.
    JwtClaim,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HeaderTransforms {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<HeaderRules>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<HeaderRules>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HeaderRules {
    /// Replace any existing values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set: Vec<HeaderEntry>,
    /// Append a value, keeping existing ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub add: Vec<HeaderEntry>,
    /// Header names to delete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remove: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HeaderEntry {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RetryPolicy {
    /// Additional attempts after the first; 0 disables retries, 1 is the maximum.
    #[serde(default = "default_extra_attempts")]
    pub max_extra_attempts: u32,
    /// Retry budget as a percentage of recent requests (1..=100).
    #[serde(default = "default_retry_budget_percent")]
    pub budget_percent: u32,
}

fn default_extra_attempts() -> u32 {
    1
}
fn default_retry_budget_percent() -> u32 {
    20
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CircuitBreaker {
    /// Consecutive failures that open the circuit.
    pub failure_threshold: u32,
    /// How long the circuit stays open before probing.
    pub open_duration_ms: u64,
    /// Concurrent probes allowed while half-open.
    #[serde(default = "default_half_open_probes")]
    pub half_open_max_probes: u32,
}

fn default_half_open_probes() -> u32 {
    1
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LoadBalancing {
    #[default]
    WeightedRoundRobin,
    LeastActiveRequests,
}

/// Admin API. Bind a loopback address or a unix socket, unless `mtls` is set.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bind: Option<SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_socket: Option<PathBuf>,
    /// File with the bearer token (>= 32 bytes, owner-only). No default credentials exist.
    pub auth_token_file: PathBuf,
    /// Required to bind a non-loopback address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtls: Option<AdminMtls>,
    /// Directory for the last-known-good config and history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persistence_dir: Option<PathBuf>,
    /// Revisions kept for rollback (1..=1000).
    #[serde(default = "default_history_size")]
    pub history_size: usize,
    /// Cap on a config upload body.
    #[serde(default = "default_admin_max_body_bytes")]
    pub max_body_bytes: u64,
}

fn default_history_size() -> usize {
    20
}
fn default_admin_max_body_bytes() -> u64 {
    1_048_576
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminMtls {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub client_ca_file: PathBuf,
    /// Client identities allowed to call the admin API and their role. A client whose
    /// certificate verifies but matches no entry is refused (403). Required with `mtls`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identities: Vec<AdminIdentity>,
}

/// Maps a verified client certificate to an admin role. `subject` is matched exactly against
/// the certificate's SAN entries (DNS, URI, email) and then its subject common name.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminIdentity {
    pub subject: String,
    pub role: AdminRole,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AdminRole {
    /// GET endpoints and `config:validate` only.
    ReadOnly,
    /// Everything, including PUT config and rollback.
    Write,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TelemetryConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub otel: Option<OtelConfig>,
}

/// OTLP/HTTP trace export; export is asynchronous with a bounded queue.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OtelConfig {
    #[serde(default)]
    pub enabled: bool,
    /// http:// or https:// collector base URL, e.g. https://collector:4318/v1/traces.
    pub endpoint: String,
    /// Fraction of requests sampled, in [0, 1].
    #[serde(default = "default_sampling_ratio")]
    pub sampling_ratio: f64,
    #[serde(default = "default_otel_queue_size")]
    pub queue_size: usize,
    #[serde(default = "default_otel_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_sampling_ratio() -> f64 {
    0.01
}
fn default_otel_queue_size() -> usize {
    2_048
}
fn default_otel_timeout_ms() -> u64 {
    3_000
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Upstream {
    pub id: String,
    pub endpoints: Vec<Endpoint>,
    #[serde(default)]
    pub tls: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_check: Option<HealthCheck>,
    /// v0.2 per-upstream circuit breaker; absent disables it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub circuit_breaker: Option<CircuitBreaker>,
    #[serde(default, skip_serializing_if = "is_default_lb")]
    pub load_balancing: LoadBalancing,
    /// Wire protocol to the upstream. `http2` speaks h2 (ALPN over TLS, prior-knowledge
    /// h2c otherwise) and is what gRPC upstreams need (FR-15).
    #[serde(default, skip_serializing_if = "is_default_protocol")]
    pub protocol: UpstreamProtocol,
    /// v0.3: endpoints are supplied by a controller; empty `endpoints` is valid and yields 503.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dynamic: bool,
}

fn is_default_protocol(value: &UpstreamProtocol) -> bool {
    *value == UpstreamProtocol::Http1
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UpstreamProtocol {
    #[default]
    Http1,
    Http2,
}

fn is_default_lb(value: &LoadBalancing) -> bool {
    *value == LoadBalancing::WeightedRoundRobin
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Endpoint {
    pub address: SocketAddr,
    pub weight: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HealthCheck {
    pub path: String,
    pub interval_ms: u64,
    pub timeout_ms: u64,
    pub unhealthy_threshold: u32,
    pub healthy_threshold: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Limits {
    pub max_header_bytes: u64,
    pub max_body_bytes: u64,
    pub max_in_flight: usize,
    pub max_connections: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 32_768,
            max_body_bytes: 10_485_760,
            max_in_flight: 10_000,
            max_connections: 10_000,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteHost<'a> {
    Exact(&'a str),
    Wildcard(&'a str),
    Any,
}

/// Parse a host matcher. The strings of DNS matchers exclude the optional root dot.
pub fn parse_route_host(value: &str) -> Result<RouteHost<'_>, &'static str> {
    if value == "*" {
        return Ok(RouteHost::Any);
    }
    if let Some(ip) = value
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        return ip
            .parse::<Ipv6Addr>()
            .map(|_| RouteHost::Exact(value))
            .map_err(|_| "invalid bracketed IPv6 host");
    }
    if let Some(suffix) = value.strip_prefix("*.") {
        return dns_name(suffix)
            .filter(|suffix| suffix.parse::<Ipv4Addr>().is_err())
            .map(RouteHost::Wildcard)
            .ok_or("expected a wildcard with a valid DNS suffix");
    }
    dns_name(value)
        .map(RouteHost::Exact)
        .ok_or("expected a DNS name, IP address, wildcard, or *")
}

/// Validate an ASCII DNS hostname and omit its optional root dot.
pub fn dns_name(value: &str) -> Option<&str> {
    let name = value.strip_suffix('.').unwrap_or(value);
    if name.len() > 253 {
        return None;
    }
    name.split('.')
        .all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        .then_some(name)
}

/// Validate the literal URI path. Escapes remain encoded during matching.
pub fn validate_route_path(value: &str) -> Result<(), &'static str> {
    if !value.starts_with('/') {
        return Err("expected a path beginning with /");
    }
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
            {
                return Err("expected two hexadecimal digits after %");
            }
        } else if !byte.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/".contains(&byte) {
            return Err("path contains unsupported characters");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr16_route_v03_fields_round_trip() {
        let json = r#"{"id":"r","listener":"l","host":"*","pathPrefix":"/a","method":"GET",
          "headerMatches":[{"name":"X-A","value":"1"}],"queryMatches":[{"name":"q","value":"v"}],
          "order":3,"label":"ns/r/0",
          "backends":[{"upstream":"u","weight":5},{"upstream":"v"},{}],
          "rewrite":{"hostname":"h","path":{"type":"replacePrefixMatch","value":"/x"}}}"#;
        let route: Route = serde_json::from_str(json).unwrap();
        assert_eq!(route.upstream, "");
        assert_eq!(route.backends[1].weight, 1);
        assert_eq!(route.backends[2].upstream, None);
        let again: Route = serde_json::from_str(&serde_json::to_string(&route).unwrap()).unwrap();
        assert_eq!(again.backends, route.backends);
        assert_eq!(again.rewrite, route.rewrite);
        assert_eq!(again.header_matches, route.header_matches);
        assert_eq!(again.order, Some(3));
    }

    #[test]
    fn fr16_redirect_defaults_and_unknown_fields() {
        let r: RouteRedirect = serde_json::from_str(
            r#"{"scheme":"https","path":{"type":"replaceFullPath","value":"/"}}"#,
        )
        .unwrap();
        assert_eq!(r.status_code, 302);
        assert_eq!(r.scheme, Some(RedirectScheme::Https));
        assert!(serde_json::from_str::<RouteRedirect>(r#"{"bogus":1}"#).is_err());
        assert!(serde_json::from_str::<HeaderMatch>(r#"{"name":"a","value":"b","x":1}"#).is_err());
    }

    #[test]
    fn fr16_existing_route_and_upstream_serialize_unchanged() {
        let route: Route =
            serde_json::from_str(r#"{"id":"r","listener":"l","host":"*","upstream":"u"}"#).unwrap();
        let out = serde_json::to_string(&route).unwrap();
        for key in [
            "method",
            "headerMatches",
            "backends",
            "redirect",
            "rewrite",
            "label",
            "order",
        ] {
            assert!(!out.contains(key), "{key} leaked into {out}");
        }
        let up: Upstream = serde_json::from_str(r#"{"id":"u","endpoints":[]}"#).unwrap();
        assert!(!up.dynamic);
        assert!(!serde_json::to_string(&up).unwrap().contains("dynamic"));
        let dynamic: Upstream =
            serde_json::from_str(r#"{"id":"u","endpoints":[],"dynamic":true}"#).unwrap();
        assert!(dynamic.dynamic);
    }
}
