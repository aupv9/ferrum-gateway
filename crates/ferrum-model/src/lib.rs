//! Versioned configuration types shared by standalone and future providers.

use std::borrow::Cow;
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
    /// v0.4 delegated multi-tenancy. Absent means the single-tenant v0.3 behaviour.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenancy: Option<TenancyConfig>,
    /// FR-19 shared store for distributed rate limits (platform-authored). Absent means no
    /// store: no connection is ever opened. Required when `distributed_rate_limits` is non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_backend: Option<RateLimitBackend>,
    /// FR-19 distributed rate limits (platform-authored). Empty means none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub distributed_rate_limits: Vec<DistributedRateLimit>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Listener {
    pub name: String,
    pub bind: SocketAddr,
    pub protocol: ListenerProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ListenerTls>,
    /// v0.4 dedicated listener (delegated mode only): the listener belongs to this tenant. Only
    /// that tenant's routes may attach; platform routes may not. Platform-authored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Connection cap of a dedicated listener; it becomes the owning tenant's connection cap.
    /// Requires `tenant`; at most one capped listener per tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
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
    /// v0.4 multi-tenancy owner tag; set by the composer or translator, never by a tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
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
    /// End-to-end deadline of a request; absent: the gateway default (30 s). `0`: none, for
    /// long-lived responses (Server-Sent Events, gRPC streams); each idle gap is still bounded.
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
    /// Timeout of one attempt to a backend (Gateway API `timeouts.backendRequest`), distinct from
    /// `timeoutMs`, which bounds the whole request. Must not exceed `timeoutMs` when both are set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_timeout_ms: Option<u64>,
    /// Request mirroring (Gateway API `RequestMirror`): fire-and-forget copies of the request.
    /// At most `MAX_ROUTE_MIRRORS`; only with `upstream` or `backends`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mirrors: Vec<RouteMirror>,
    /// CORS policy (Gateway API `CORS` filter).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cors: Option<RouteCors>,
    /// v0.4 multi-tenancy owner tag; set by the composer or translator, never by a tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

/// Maximum mirrors per route.
pub const MAX_ROUTE_MIRRORS: usize = 8;
/// Maximum entries in each CORS list (Gateway API caps origins and headers at 64, methods at 9).
pub const MAX_CORS_ENTRIES: usize = 64;
/// Gateway API default `maxAge` in seconds, applied when `cors.maxAge` is absent.
pub const DEFAULT_CORS_MAX_AGE_SECS: u32 = 5;

/// One mirror target. Without `percent` and `fraction` every request is mirrored.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteMirror {
    /// Upstream id receiving the copy (tenant slices use local ids).
    pub upstream: String,
    /// Integer percentage 0..=100; exclusive with `fraction`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percent: Option<u32>,
    /// Fraction of requests; exclusive with `percent`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fraction: Option<MirrorFraction>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MirrorFraction {
    /// 0..=`denominator`.
    pub numerator: u32,
    /// 1..=`MAX_MIRROR_DENOMINATOR`; default 100.
    #[serde(default = "default_mirror_denominator")]
    pub denominator: u32,
}

/// Largest accepted `fraction.denominator`.
pub const MAX_MIRROR_DENOMINATOR: u32 = 1_000_000;

fn default_mirror_denominator() -> u32 {
    100
}

/// Gateway API `HTTPCORSFilter`. Origin rules: `*`, or `scheme://host[:port]` with scheme `http`
/// or `https`, where the host may be `*` or start with a `*.` wildcard label.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteCors {
    /// 1..=64 origin rules.
    #[serde(default)]
    pub allow_origins: Vec<String>,
    /// Uppercase HTTP methods or a single `*`, at most 9.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_methods: Vec<String>,
    /// Header names or a single `*`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_headers: Vec<String>,
    /// Header names or a single `*`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expose_headers: Vec<String>,
    /// Preflight cache lifetime in seconds, 1..=`MAX_CORS_MAX_AGE_SECS`; default 5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<u32>,
    /// Emit `Access-Control-Allow-Credentials: true`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_credentials: bool,
}

/// Largest accepted `cors.maxAge` (one day).
pub const MAX_CORS_MAX_AGE_SECS: u32 = 86_400;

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

/// Default `clockSkewSecs`.
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 60;

fn default_clock_skew_secs() -> u64 {
    DEFAULT_CLOCK_SKEW_SECS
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

impl JwksConfig {
    /// Keys fetched from `url`, every tunable at its default.
    pub fn from_url(url: impl Into<String>) -> Self {
        Self {
            file: None,
            url: Some(url.into()),
            refresh_interval_secs: default_jwks_refresh_secs(),
            fetch_timeout_ms: default_jwks_timeout_ms(),
            max_keys: default_jwks_max_keys(),
            max_bytes: default_jwks_max_bytes(),
            max_key_age_secs: None,
        }
    }

    /// Keys read from `file`, every tunable at its default.
    pub fn from_file(file: impl Into<PathBuf>) -> Self {
        Self {
            file: Some(file.into()),
            url: None,
            ..Self::from_url("")
        }
    }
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
    /// Retry floor: retries per second per upstream that are allowed even when the percentage
    /// budget is spent (0..=`MAX_RETRY_FLOOR_PER_SECOND`, default 0 = no floor). Lets low-traffic
    /// routes retry while a burst of failures stays bounded by `floor` plus the budget.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub min_retries_per_second: u32,
    /// Upstream response status codes (400..=599) that trigger a retry, in addition to connect
    /// errors. Never makes a non-replayable request replayable (FR-08). Setting it raises the
    /// `maxExtraAttempts` limit from 1 to `MAX_RETRY_ATTEMPTS`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub codes: Vec<u16>,
    /// Delay before each retry in milliseconds, 1..=`MAX_RETRY_BACKOFF_MS`; absent retries at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backoff_ms: Option<u64>,
}

/// Largest accepted `retry.minRetriesPerSecond`.
pub const MAX_RETRY_FLOOR_PER_SECOND: u32 = 100;
fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// `maxExtraAttempts` limit when `codes` is set.
pub const MAX_RETRY_ATTEMPTS: u32 = 3;
/// Largest accepted `retry.backoffMs`.
pub const MAX_RETRY_BACKOFF_MS: u64 = 5_000;
/// Maximum entries in `retry.codes`.
pub const MAX_RETRY_CODES: usize = 32;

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
    /// v0.4: absent = platform scope; present = that tenant's scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AdminRole {
    /// GET endpoints only. Every write, including `config:validate`, is refused with 403
    /// `read_only_identity`.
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
    /// v0.4 multi-tenancy owner tag; set by the composer or translator, never by a tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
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
    /// Request paths with `%2F` or `%5C`: rejected unless set to `keep`.
    pub escaped_slashes: EscapedSlashes,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 32_768,
            max_body_bytes: 10_485_760,
            max_in_flight: 10_000,
            max_connections: 10_000,
            escaped_slashes: EscapedSlashes::Reject,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// v0.4 multi-tenancy (design docs/v0.4-multitenancy-design.md section 3)
// ---------------------------------------------------------------------------------------------

/// Maximum number of tenants in one configuration.
pub const MAX_TENANTS: usize = 256;
/// Maximum number of platform grants.
pub const MAX_GRANTS: usize = 1024;
/// Hard upper bound of `TenantBudgets.max_routes`.
pub const MAX_TENANT_ROUTES: usize = 10_000;
/// Hard upper bound of `TenantBudgets.max_upstreams`.
pub const MAX_TENANT_UPSTREAMS: usize = 10_000;
/// Hard upper bound of `TenantBudgets.max_endpoints`.
pub const MAX_TENANT_ENDPOINTS: usize = 100_000;
/// Hard upper bound of `TenantBudgets.max_certificates`.
pub const MAX_TENANT_CERTIFICATES: usize = 64;
/// Hard upper bound of `TenantBudgets.max_config_bytes` (1 MiB).
pub const MAX_TENANT_CONFIG_BYTES: usize = 1_048_576;
/// Hard upper bound of `TenantBudgets.max_in_flight`.
pub const MAX_TENANT_IN_FLIGHT: usize = 1_000_000;
/// Hard upper bound of `TenantBudgets.max_websocket_connections`.
pub const MAX_TENANT_WEBSOCKETS: usize = 1_000_000;
/// Hard upper bound of `TenantBudgets.max_rate_limit_keys`.
pub const MAX_TENANT_RATE_LIMIT_KEYS: usize = 1_000_000;
/// Hard upper bound of `TenantBudgets.max_jwks_urls`.
pub const MAX_TENANT_JWKS_URLS: usize = 1_000;
/// Hard upper bound of `TenantBudgets.max_timeout_ms` (one hour).
pub const MAX_TENANT_TIMEOUT_MS: u64 = 3_600_000;
/// Hard upper bound of `TenantBudgets.max_writes_per_minute`.
pub const MAX_TENANT_WRITES_PER_MINUTE: u32 = 6_000;
/// Smallest and largest allowed `TenancyConfig.max_tenant_labels`.
pub const MIN_TENANT_LABELS: usize = 1;
pub const MAX_TENANT_LABELS: usize = 256;
/// Default `TenancyConfig.max_tenant_labels`.
pub const DEFAULT_TENANT_LABELS: usize = 64;
/// Maximum entries in the CIDR, port and host lists of one tenant.
pub const MAX_TENANT_LIST_ENTRIES: usize = 256;

fn default_max_tenant_labels() -> usize {
    DEFAULT_TENANT_LABELS
}

fn is_default_budgets(value: &TenantBudgets) -> bool {
    *value == TenantBudgets::default()
}

/// Platform-authored tenancy policy. Its presence turns delegated mode on.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenancyConfig {
    /// 1..=`MAX_TENANTS`.
    pub tenants: Vec<Tenant>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grants: Vec<Grant>,
    #[serde(default, skip_serializing_if = "is_default_platform")]
    pub platform: PlatformPolicy,
    #[serde(default = "default_max_tenant_labels")]
    pub max_tenant_labels: usize,
    /// Kubernetes only: namespaces owned by the platform.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub platform_namespaces: Vec<String>,
}

impl Default for TenancyConfig {
    fn default() -> Self {
        Self {
            tenants: Vec::new(),
            grants: Vec::new(),
            platform: PlatformPolicy::default(),
            max_tenant_labels: DEFAULT_TENANT_LABELS,
            platform_namespaces: Vec::new(),
        }
    }
}

fn is_default_platform(value: &PlatformPolicy) -> bool {
    *value == PlatformPolicy::default()
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlatformPolicy {
    /// `None` = 10% of `limits.maxInFlight` (minimum 1); must be below `maxInFlight`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserve_in_flight: Option<usize>,
    /// CIDRs always denied to tenants (for example the cluster API or admin ranges).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_networks: Vec<String>,
    /// Total emitted routes across all tenants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tenant_routes: Option<usize>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tenant {
    pub id: String,
    /// Host claims: exact, `*.suffix` or `*`. Non-empty and disjoint across tenants.
    pub hosts: Vec<String>,
    /// Standalone: platform listeners the tenant may attach routes and certificates to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listeners: Vec<String>,
    /// Kubernetes: `namespace/name` Gateways the tenant may attach to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<String>,
    /// Confinement root for file references (default `<assetRoot>/<id>`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_dir: Option<PathBuf>,
    /// Optional per-tenant admin bearer token file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "is_default_budgets")]
    pub budgets: TenantBudgets,
    #[serde(default, skip_serializing_if = "is_default_destinations")]
    pub destinations: DestinationPolicy,
}

fn is_default_destinations(value: &DestinationPolicy) -> bool {
    *value == DestinationPolicy::default()
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantBudgets {
    pub max_routes: usize,
    pub max_upstreams: usize,
    pub max_endpoints: usize,
    pub max_certificates: usize,
    pub max_config_bytes: usize,
    pub max_in_flight: usize,
    pub max_websocket_connections: usize,
    pub max_rate_limit_keys: usize,
    pub max_jwks_urls: usize,
    pub max_timeout_ms: u64,
    pub max_writes_per_minute: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate: Option<TenantRate>,
    /// Tenant-wide client connection budget, counted across ALL of the tenant's dedicated
    /// listeners at accept time (platform-set; requires at least one dedicated listener).
    /// `None`: no tenant-wide cap (per-listener caps still apply).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
}

impl Default for TenantBudgets {
    fn default() -> Self {
        Self {
            max_routes: 100,
            max_upstreams: 20,
            max_endpoints: 200,
            max_certificates: 8,
            max_config_bytes: 262_144,
            max_in_flight: 256,
            max_websocket_connections: 64,
            max_rate_limit_keys: 50_000,
            max_jwks_urls: 0,
            max_timeout_ms: 60_000,
            max_writes_per_minute: 30,
            rate: None,
            max_connections: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantRate {
    pub requests_per_second: u32,
    pub burst: u32,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DestinationPolicy {
    /// CIDRs; EMPTY means the tenant may not define any endpoint (deny by default).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_networks: Vec<String>,
    /// EMPTY means 80, 443 and 1024..=65535.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_ports: Vec<PortRange>,
    /// Explicit opt-out of the built-in deny list for these (narrow) CIDRs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_denied_networks: Vec<String>,
    /// Exact DNS names the gateway may fetch `jwks.url` from.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jwks_hosts: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    pub from: u16,
    pub to: u16,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Grant {
    /// Tenant id or `platform`.
    pub owner: String,
    pub kind: GrantKind,
    /// Local object id or `*`.
    pub name: String,
    /// Tenant id.
    pub to: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum GrantKind {
    /// Certificates and secrets are never shareable across tenants.
    Upstream,
}

/// Tenant-owned slice: the admin API body and what the composer consumes.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantSlice {
    pub api_version: String,
    /// `Route.tenant` must be absent; ids and references are slice-local.
    #[serde(default)]
    pub routes: Vec<Route>,
    /// `Upstream.tenant` must be absent; `dynamic` must be false.
    #[serde(default)]
    pub upstreams: Vec<Upstream>,
    #[serde(default)]
    pub certificates: Vec<TenantCertificate>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantCertificate {
    pub id: String,
    /// RELATIVE name inside the tenant asset dir.
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// Default: the leaf SAN DNS names. Every host must be covered by the tenant claims.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// https listeners (must be in `Tenant.listeners`).
    pub listeners: Vec<String>,
}

// ---------------------------------------------------------------------------------------------
// FR-19 distributed rate limiting (design docs/distributed-rate-limiting-design.md section 2)
// ---------------------------------------------------------------------------------------------

/// Maximum entries in `distributedRateLimits`.
pub const MAX_DISTRIBUTED_RATE_LIMITS: usize = 1024;
/// Largest accepted `distributedRateLimits[].requestsPerSecond`.
pub const MAX_DISTRIBUTED_RATE: u32 = 1_000_000;
/// Largest accepted `distributedRateLimits[].burst`.
pub const MAX_DISTRIBUTED_BURST: u32 = 1_000_000;
/// Maximum route IDs one `kind: route` entry may list.
pub const MAX_DISTRIBUTED_ROUTES: usize = 10_000;
/// Owner of an entry without `owner` (equal to `ferrum_tenancy::PLATFORM_OWNER`).
pub const DISTRIBUTED_PLATFORM_OWNER: &str = "platform";
/// Gateway of a backend without `gateway`.
pub const DISTRIBUTED_STANDALONE_GATEWAY: &str = "standalone";

/// Default `rateLimitBackend.timeoutMs`.
pub const DEFAULT_BACKEND_TIMEOUT_MS: u64 = 50;
/// Default `rateLimitBackend.connectTimeoutMs`.
pub const DEFAULT_BACKEND_CONNECT_TIMEOUT_MS: u64 = 1_000;
/// Default `rateLimitBackend.maxConnections`.
pub const DEFAULT_BACKEND_MAX_CONNECTIONS: usize = 8;
/// Default `rateLimitBackend.tenantSharePercent`.
pub const DEFAULT_BACKEND_TENANT_SHARE_PERCENT: u8 = 50;
/// Default `rateLimitBackend.platformReservePercent`.
pub const DEFAULT_BACKEND_PLATFORM_RESERVE_PERCENT: u8 = 25;
/// Default `rateLimitBackend.breaker.failures`.
pub const DEFAULT_BACKEND_BREAKER_FAILURES: u32 = 5;
/// Default `rateLimitBackend.breaker.openMs`.
pub const DEFAULT_BACKEND_BREAKER_OPEN_MS: u64 = 5_000;

/// One Redis primary shared by every data-plane process of a Gateway (or standalone fleet).
/// TLS is mandatory; credentials are only ever read from files.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RateLimitBackend {
    /// Key prefix and ACL boundary, `^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`.
    pub realm: String,
    /// `<namespace>/<name>` of the Kubernetes Gateway (set by the translator), or a DNS label.
    /// Absent means [`DISTRIBUTED_STANDALONE_GATEWAY`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// `host:port` of one Redis primary; no scheme, no credentials.
    pub endpoint: String,
    /// SNI and verified hostname; default: the host of `endpoint` (required for an IP literal).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// PEM bundle with the only trusted CA certificates (the system store is not used).
    pub ca_file: PathBuf,
    pub username_file: PathBuf,
    pub password_file: PathBuf,
    /// Whole check budget: waiting for a connection, sending and reading the reply.
    #[serde(default = "default_backend_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_backend_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    /// Sockets per process.
    #[serde(default = "default_backend_max_connections")]
    pub max_connections: usize,
    /// Share of connections and waiters one tenant owner may hold.
    #[serde(default = "default_backend_tenant_share_percent")]
    pub tenant_share_percent: u8,
    /// Share of connections and waiters kept for platform-owned checks.
    #[serde(default = "default_backend_platform_reserve_percent")]
    pub platform_reserve_percent: u8,
    #[serde(default)]
    pub breaker: BackendBreaker,
}

impl RateLimitBackend {
    /// The gateway part of a bucket identity.
    pub fn gateway_name(&self) -> &str {
        self.gateway
            .as_deref()
            .unwrap_or(DISTRIBUTED_STANDALONE_GATEWAY)
    }
}

fn default_backend_timeout_ms() -> u64 {
    DEFAULT_BACKEND_TIMEOUT_MS
}
fn default_backend_connect_timeout_ms() -> u64 {
    DEFAULT_BACKEND_CONNECT_TIMEOUT_MS
}
fn default_backend_max_connections() -> usize {
    DEFAULT_BACKEND_MAX_CONNECTIONS
}
fn default_backend_tenant_share_percent() -> u8 {
    DEFAULT_BACKEND_TENANT_SHARE_PERCENT
}
fn default_backend_platform_reserve_percent() -> u8 {
    DEFAULT_BACKEND_PLATFORM_RESERVE_PERCENT
}

/// Process-wide breaker of the backend client.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct BackendBreaker {
    /// Consecutive failures that open the breaker.
    pub failures: u32,
    /// How long it stays open before one probe is admitted.
    pub open_ms: u64,
}

impl Default for BackendBreaker {
    fn default() -> Self {
        Self {
            failures: DEFAULT_BACKEND_BREAKER_FAILURES,
            open_ms: DEFAULT_BACKEND_BREAKER_OPEN_MS,
        }
    }
}

/// One shared token bucket.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DistributedRateLimit {
    /// `[A-Za-z0-9._/-]`, 1..=253 bytes, unique per owner.
    pub id: String,
    #[serde(default, skip_serializing_if = "is_default_distributed_kind")]
    pub kind: DistributedKind,
    /// A declared tenant; absent means the platform. Required for `kind: tenant`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// `kind: route`: compiled route IDs sharing the bucket. Forbidden for `kind: tenant`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    pub requests_per_second: u32,
    pub burst: u32,
    /// Fences parameter changes across processes; must increase when rate or burst changes.
    pub generation: u32,
    /// Required: there is no default (FR-19 asks for an explicit policy).
    pub failure_mode: FailureMode,
}

impl DistributedRateLimit {
    /// The owner part of a bucket identity ([`DISTRIBUTED_PLATFORM_OWNER`] when absent).
    pub fn owner_name(&self) -> &str {
        self.owner.as_deref().unwrap_or(DISTRIBUTED_PLATFORM_OWNER)
    }
}

fn is_default_distributed_kind(value: &DistributedKind) -> bool {
    *value == DistributedKind::Route
}

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "camelCase")]
pub enum DistributedKind {
    /// The listed routes share one bucket.
    #[default]
    Route,
    /// Every route owned by the tenant shares one bucket.
    Tenant,
}

impl DistributedKind {
    /// Wire name, as used in bucket identities and metric labels.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Route => "route",
            Self::Tenant => "tenant",
        }
    }
}

/// What a check that cannot reach a decision does.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum FailureMode {
    /// Continue to the upstream (counted).
    Open,
    /// Answer 503.
    Closed,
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

/// What a request path may do with `%2F` (`/`) and `%5C` (`\`) (`limits.escapedSlashes`).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum EscapedSlashes {
    /// Answer 400. A backend that decodes them would split the path into other segments than
    /// the router matched, which can move a request past a route's policy.
    #[default]
    Reject,
    /// Forward them encoded, for APIs that carry `/` inside one segment (`group%2Fproject`).
    /// Safe only when every backend behind the gateway keeps them encoded too.
    Keep,
}

const PATH_PUNCTUATION: &[u8] = b"-._~!$&'()*+,=:@/";

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn hex_digit(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|digit| digit as u8)
}

fn escape_at(bytes: &[u8], at: usize) -> Result<u8, &'static str> {
    match (
        bytes.get(at + 1).copied().and_then(hex_digit),
        bytes.get(at + 2).copied().and_then(hex_digit),
    ) {
        (Some(high), Some(low)) => Ok(high << 4 | low),
        _ => Err("expected two hexadecimal digits after %"),
    }
}

/// Check that `value` is a canonical path: what [`normalize_request_path`] returns.
fn check_canonical_path(value: &str, escaped_slashes: EscapedSlashes) -> Result<(), &'static str> {
    let Some(rest) = value.strip_prefix('/') else {
        return Err("expected a path beginning with /");
    };
    let bytes = value.as_bytes();
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        if byte == b'%' {
            let decoded = escape_at(bytes, at)?;
            if bytes[at + 1..at + 3].iter().any(u8::is_ascii_lowercase) {
                return Err("percent escapes must use uppercase hexadecimal digits");
            }
            if is_unreserved(decoded) {
                return Err("percent-encoded letter, digit or -._~; write it literally");
            }
            match decoded {
                b';' => return Err("path contains ; (path parameters are not supported)"),
                b'/' | b'\\' if escaped_slashes == EscapedSlashes::Reject => {
                    return Err("path contains an encoded slash or backslash (%2F or %5C)");
                }
                _ => {}
            }
            at += 3;
        } else if byte == b';' {
            return Err("path contains ; (path parameters are not supported)");
        } else if byte.is_ascii_alphanumeric() || PATH_PUNCTUATION.contains(&byte) {
            at += 1;
        } else {
            return Err("path contains unsupported characters");
        }
    }
    let mut segments = rest.split('/').peekable();
    while let Some(segment) = segments.next() {
        // With escaped slashes kept, `..%2F` is still a dot segment to a backend that decodes.
        if segment
            .split("%2F")
            .flat_map(|piece| piece.split("%5C"))
            .any(|piece| piece == "." || piece == "..")
        {
            return Err("path contains a . or .. segment");
        }
        if segment.is_empty() && segments.peek().is_some() {
            return Err("path contains an empty segment (//)");
        }
    }
    Ok(())
}

/// Validate a configured path (route match, rewrite, health check): the canonical form of
/// [`normalize_request_path`], without `%2F` or `%5C`.
pub fn validate_route_path(value: &str) -> Result<(), &'static str> {
    check_canonical_path(value, EscapedSlashes::Reject)
}

/// Validate a request path the router is asked to match: canonical, with `%2F` and `%5C`
/// allowed (whether they are accepted is the caller's [`EscapedSlashes`] decision).
pub fn validate_request_path(value: &str) -> Result<(), &'static str> {
    check_canonical_path(value, EscapedSlashes::Keep)
}

/// Bring a request path into the one canonical form that is matched and forwarded upstream.
///
/// Escapes of letters, digits and `-._~` are decoded and other escapes get uppercase hex digits;
/// both are equivalent spellings (RFC 3986 section 6.2.2). Paths that a backend could resolve
/// to other segments than the router matched are rejected: `.` and `..` segments (also when
/// encoded), empty segments (`//`), `;` and `%3B` (servlet path parameters), and `%2F` or
/// `%5C` unless `escaped_slashes` is [`EscapedSlashes::Keep`]. The input is returned borrowed
/// when it is already canonical.
pub fn normalize_request_path(
    value: &str,
    escaped_slashes: EscapedSlashes,
) -> Result<Cow<'_, str>, &'static str> {
    let path = if value.contains('%') {
        let bytes = value.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while let Some(&byte) = bytes.get(at) {
            if byte == b'%' {
                let decoded = escape_at(bytes, at)?;
                if is_unreserved(decoded) {
                    out.push(decoded);
                } else {
                    out.push(b'%');
                    out.extend(bytes[at + 1..at + 3].iter().map(u8::to_ascii_uppercase));
                }
                at += 3;
            } else {
                out.push(byte);
                at += 1;
            }
        }
        if out == bytes {
            Cow::Borrowed(value)
        } else {
            // Only ASCII bytes were replaced by ASCII bytes, so this stays valid UTF-8.
            Cow::Owned(String::from_utf8(out).map_err(|_| "invalid path encoding")?)
        }
    } else {
        Cow::Borrowed(value)
    };
    check_canonical_path(&path, escaped_slashes)?;
    Ok(path)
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

    #[test]
    fn fr17_absent_tenancy_fields_serialize_to_old_json() {
        let cfg: Config = serde_json::from_str(
            r#"{"apiVersion":"ferrum.io/v1alpha1","listeners":[],"routes":[{"id":"r","listener":"l","host":"*","upstream":"u"}],"upstreams":[{"id":"u","endpoints":[]}]}"#,
        )
        .unwrap();
        assert!(cfg.tenancy.is_none());
        let out = serde_json::to_string(&cfg).unwrap();
        assert!(!out.contains("tenan"), "{out}");
        let id: AdminIdentity = serde_json::from_str(r#"{"subject":"a","role":"write"}"#).unwrap();
        assert_eq!(id.tenant, None);
        assert_eq!(
            serde_json::to_string(&id).unwrap(),
            r#"{"subject":"a","role":"write"}"#
        );
        let cert: ListenerCertificate =
            serde_json::from_str(r#"{"certFile":"a","keyFile":"b"}"#).unwrap();
        assert!(!serde_json::to_string(&cert).unwrap().contains("tenant"));
    }

    #[test]
    fn fr19_absent_distributed_fields_serialize_to_old_json() {
        let json = r#"{"apiVersion":"ferrum.io/v1alpha1","listeners":[],"routes":[],"upstreams":[],"limits":{"maxHeaderBytes":32768,"maxBodyBytes":10485760,"maxInFlight":10000,"maxConnections":10000,"escapedSlashes":"reject"}}"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        assert!(cfg.rate_limit_backend.is_none());
        assert!(cfg.distributed_rate_limits.is_empty());
        assert_eq!(serde_json::to_string(&cfg).unwrap(), json);
    }

    #[test]
    fn fr19_distributed_fields_round_trip_with_defaults() {
        let json = r#"{"apiVersion":"ferrum.io/v1alpha1","listeners":[],"routes":[],"upstreams":[],
          "rateLimitBackend":{"realm":"prod-eu1","endpoint":"redis.example:6380",
            "caFile":"/ca.crt","usernameFile":"/u","passwordFile":"/p"},
          "distributedRateLimits":[
            {"id":"orders","routes":["orders"],"requestsPerSecond":100,"burst":200,"generation":1,"failureMode":"closed"},
            {"id":"acme-total","kind":"tenant","owner":"acme","requestsPerSecond":1,"burst":2,"generation":3,"failureMode":"open"}]}"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        let backend = cfg.rate_limit_backend.as_ref().unwrap();
        assert_eq!(backend.gateway_name(), DISTRIBUTED_STANDALONE_GATEWAY);
        assert_eq!(backend.timeout_ms, 50);
        assert_eq!(backend.connect_timeout_ms, 1_000);
        assert_eq!(backend.max_connections, 8);
        assert_eq!(backend.tenant_share_percent, 50);
        assert_eq!(backend.platform_reserve_percent, 25);
        assert_eq!(backend.breaker, BackendBreaker::default());
        assert_eq!(backend.breaker.failures, 5);
        assert_eq!(backend.breaker.open_ms, 5_000);
        let [route, tenant] = cfg.distributed_rate_limits.as_slice() else {
            panic!("two entries");
        };
        assert_eq!(route.kind, DistributedKind::Route);
        assert_eq!(route.owner_name(), "platform");
        assert_eq!(route.failure_mode, FailureMode::Closed);
        assert_eq!(tenant.kind.as_str(), "tenant");
        assert_eq!(tenant.owner_name(), "acme");
        let out = serde_json::to_string(&cfg).unwrap();
        // The default kind is not written; an explicit tenant kind is.
        assert_eq!(out.matches("\"kind\"").count(), 1, "{out}");
        let again: Config = serde_json::from_str(&out).unwrap();
        assert_eq!(again.rate_limit_backend, cfg.rate_limit_backend);
        assert_eq!(again.distributed_rate_limits, cfg.distributed_rate_limits);
    }

    #[test]
    fn fr19_distributed_fields_are_strict() {
        let entry = r#""id":"a","routes":["r"],"requestsPerSecond":1,"burst":1,"generation":1"#;
        // failureMode has no default.
        assert!(serde_json::from_str::<DistributedRateLimit>(&format!("{{{entry}}}")).is_err());
        let ok = format!(r#"{{{entry},"failureMode":"open"}}"#);
        serde_json::from_str::<DistributedRateLimit>(&ok).unwrap();
        for bad in [
            format!(r#"{{{entry},"failureMode":"open","x":1}}"#),
            format!(r#"{{{entry},"failureMode":"sometimes"}}"#),
            format!(r#"{{{entry},"failureMode":"open","kind":"client"}}"#),
            format!(r#"{{{entry},"failureMode":"Open"}}"#),
        ] {
            assert!(
                serde_json::from_str::<DistributedRateLimit>(&bad).is_err(),
                "{bad}"
            );
        }
        let backend =
            r#""realm":"r","endpoint":"h:1","caFile":"c","usernameFile":"u","passwordFile":"p""#;
        serde_json::from_str::<RateLimitBackend>(&format!("{{{backend}}}")).unwrap();
        for bad in [
            format!(r#"{{{backend},"password":"inline"}}"#),
            format!(r#"{{{backend},"breaker":{{"failures":1,"x":1}}}}"#),
            format!(r#"{{{backend},"tenantSharePercent":300}}"#),
        ] {
            assert!(
                serde_json::from_str::<RateLimitBackend>(&bad).is_err(),
                "{bad}"
            );
        }
        // Tenants have nowhere to write a distributed limit.
        assert!(
            serde_json::from_str::<TenantSlice>(
                r#"{"apiVersion":"ferrum.io/v1alpha1","distributedRateLimits":[]}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<Route>(
                r#"{"id":"r","listener":"l","host":"*","distributedRateLimits":[]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn fr17_tenant_tag_round_trips() {
        let route: Route = serde_json::from_str(
            r#"{"id":"acme/r","listener":"l","host":"a.example","upstream":"acme/u","tenant":"acme"}"#,
        )
        .unwrap();
        assert_eq!(route.tenant.as_deref(), Some("acme"));
        let again: Route = serde_json::from_str(&serde_json::to_string(&route).unwrap()).unwrap();
        assert_eq!(again.tenant, route.tenant);
        let up: Upstream =
            serde_json::from_str(r#"{"id":"u","endpoints":[],"tenant":"b"}"#).unwrap();
        assert_eq!(up.tenant.as_deref(), Some("b"));
    }

    #[test]
    fn fr17_tenant_rejects_unknown_fields() {
        assert!(
            serde_json::from_str::<Tenant>(r#"{"id":"a","hosts":["a.example"],"bogus":1}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<TenantBudgets>(r#"{"maxRoutes":1,"x":2}"#).is_err());
        assert!(serde_json::from_str::<TenancyConfig>(r#"{"tenants":[],"x":1}"#).is_err());
        assert!(serde_json::from_str::<TenantSlice>(r#"{"apiVersion":"v","x":1}"#).is_err());
        assert!(serde_json::from_str::<PortRange>(r#"{"from":1,"to":2,"x":1}"#).is_err());
        let ok: Tenant = serde_json::from_str(r#"{"id":"a","hosts":["a.example"]}"#).unwrap();
        assert_eq!(ok.budgets, TenantBudgets::default());
        assert!(ok.destinations.allow_networks.is_empty());
    }

    #[test]
    fn f029_tenant_budget_defaults() {
        let b = TenantBudgets::default();
        assert_eq!(b.max_routes, 100);
        assert_eq!(b.max_upstreams, 20);
        assert_eq!(b.max_endpoints, 200);
        assert_eq!(b.max_certificates, 8);
        assert_eq!(b.max_config_bytes, 262_144);
        assert_eq!(b.max_in_flight, 256);
        assert_eq!(b.max_websocket_connections, 64);
        assert_eq!(b.max_rate_limit_keys, 50_000);
        assert_eq!(b.max_jwks_urls, 0);
        assert_eq!(b.max_timeout_ms, 60_000);
        assert_eq!(b.max_writes_per_minute, 30);
        assert!(b.rate.is_none());
        assert!(b.max_connections.is_none());
        assert!(
            !serde_json::to_string(&b)
                .unwrap()
                .contains("maxConnections")
        );
        let partial: TenantBudgets = serde_json::from_str(r#"{"maxRoutes":5}"#).unwrap();
        assert_eq!(partial.max_routes, 5);
        assert_eq!(partial.max_in_flight, 256);
        assert_eq!(MAX_TENANTS, 256);
        assert!(b.max_certificates <= MAX_TENANT_CERTIFICATES);
        assert!(b.max_config_bytes <= MAX_TENANT_CONFIG_BYTES);
    }

    #[test]
    fn fr17_tenancy_config_round_trip() {
        let json = r#"{"tenants":[{"id":"acme","hosts":["*.acme.example"],"listeners":["public"],
          "budgets":{"maxRoutes":50,"rate":{"requestsPerSecond":10,"burst":20}},
          "destinations":{"allowNetworks":["10.0.0.0/8"],"allowPorts":[{"from":8000,"to":9000}]}}],
          "grants":[{"owner":"platform","kind":"upstream","name":"*","to":"acme"}],
          "platform":{"reserveInFlight":5,"denyNetworks":["10.96.0.0/12"]}}"#;
        let cfg: TenancyConfig = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.max_tenant_labels, 64);
        assert_eq!(cfg.grants[0].kind, GrantKind::Upstream);
        let again: TenancyConfig =
            serde_json::from_str(&serde_json::to_string(&cfg).unwrap()).unwrap();
        assert_eq!(again, cfg);
    }

    #[test]
    fn route_paths_must_be_canonical() {
        for valid in [
            "/",
            "/api",
            "/api/",
            "/a-b/c.d/e_f/~g",
            "/caf%C3%A9",
            "/a%20b",
            "/x:y@z",
        ] {
            assert_eq!(validate_route_path(valid), Ok(()), "{valid}");
        }
        for invalid in [
            "",
            "api",
            "/a b",
            "/a\\b",
            "/a#b",
            "/a?b",
            "/%4",
            "/%zz",
            "/caf%c3%a9",
            "/%61dmin",
            "/%7Euser",
            "/%2E",
            "//",
            "/a//b",
            "/a/./b",
            "/a/../b",
            "/..",
            "/a/.",
            "/a;b",
            "/a%3Bb",
            "/a%2Fb",
            "/a%5Cb",
        ] {
            assert!(validate_route_path(invalid).is_err(), "{invalid}");
        }
        // Request paths may carry escaped slashes; accepting them is the caller's choice.
        assert_eq!(validate_request_path("/a%2Fb%5Cc"), Ok(()));
        assert!(validate_request_path("/a%2fb").is_err());
    }

    #[test]
    fn request_paths_normalize_to_one_spelling_or_are_rejected() {
        use EscapedSlashes::{Keep, Reject};
        for (raw, canonical) in [
            ("/admin/users", "/admin/users"),
            ("/%61dmin/users", "/admin/users"),
            ("/%7Euser/%7e", "/~user/~"),
            ("/caf%c3%a9", "/caf%C3%A9"),
            ("/a%20b", "/a%20b"),
            ("/%2541", "/%2541"),
            ("/api/", "/api/"),
        ] {
            assert_eq!(
                normalize_request_path(raw, Reject).as_deref(),
                Ok(canonical),
                "{raw}"
            );
            // Idempotent: the canonical form is returned borrowed.
            assert!(matches!(
                normalize_request_path(canonical, Reject),
                Ok(Cow::Borrowed(_))
            ));
        }
        for bypass in [
            "/./admin",
            "/x/../admin",
            "/%2E%2E/admin",
            "/%2e/admin",
            "//admin",
            "/admin//x",
            "/admin;x/y",
            "/admin%3bx",
            "/admin%2Fx",
            "/admin%5cx",
            "admin",
            "/%G1",
            "/%4",
        ] {
            assert!(normalize_request_path(bypass, Reject).is_err(), "{bypass}");
        }
        assert_eq!(
            normalize_request_path("/repo/group%2fproject", Keep).as_deref(),
            Ok("/repo/group%2Fproject")
        );
        assert!(normalize_request_path("/repo/%2E%2E%2Fx", Keep).is_err());
        assert!(normalize_request_path("/a;b", Keep).is_err());
    }

    #[test]
    fn escaped_slashes_default_to_reject_and_parse_keep() {
        assert_eq!(Limits::default().escaped_slashes, EscapedSlashes::Reject);
        let limits: Limits = serde_json::from_str(r#"{"escapedSlashes":"keep"}"#).unwrap();
        assert_eq!(limits.escaped_slashes, EscapedSlashes::Keep);
        assert!(serde_json::from_str::<Limits>(r#"{"escapedSlashes":"decode"}"#).is_err());
    }
}
