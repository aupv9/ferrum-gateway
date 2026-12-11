//! The overlay's content: user-facing descriptions and the per-field rules of the validators, per model type.
//!
//! Conventions:
//! - Descriptions are written for operators (camelCase keys, units, defaults that matter, what `ferrum check` adds).
//!   They follow `docs/book/src/reference/configuration.md` and the tenancy tables of `docs/configuration.md`.
//! - Limits use the validators' constants; the validator and this file name the same `const`, so they cannot drift.
//! - A rule is written only when the validator enforces it on that object alone; checks across objects (uniqueness
//!   across a list, references, comparisons between two numbers, file contents, tenant policy) stay in code.
//! - A rule may be looser than the validator, never stricter: the schema may miss an error, it must not invent one.
//!   Patterns therefore describe a superset where the exact grammar does not fit a regular expression.
//! - Optional fields are `null` or absent when unset, so conditions use `set`/`unset`, which treat both alike.
//! - Patterns mean the same in ECMA-262 and in Rust's `regex`: anchored, `[0-9]` for digits, no look-around.

use ferrum_model::{
    API_VERSION, MAX_CORS_ENTRIES, MAX_CORS_MAX_AGE_SECS, MAX_DNS_LABEL_BYTES, MAX_DNS_NAME_BYTES,
    MAX_GRANTS, MAX_MIRROR_DENOMINATOR, MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_MS, MAX_RETRY_CODES,
    MAX_RETRY_FLOOR_PER_SECOND, MAX_ROUTE_MIRRORS, MAX_TENANT_CERTIFICATES,
    MAX_TENANT_CONFIG_BYTES, MAX_TENANT_ENDPOINTS, MAX_TENANT_IN_FLIGHT, MAX_TENANT_JWKS_URLS,
    MAX_TENANT_LABELS, MAX_TENANT_LIST_ENTRIES, MAX_TENANT_RATE_LIMIT_KEYS, MAX_TENANT_ROUTES,
    MAX_TENANT_TIMEOUT_MS, MAX_TENANT_UPSTREAMS, MAX_TENANT_WEBSOCKETS,
    MAX_TENANT_WRITES_PER_MINUTE, MAX_TENANTS, MIN_TENANT_LABELS,
};
use ferrum_tenancy::{MAX_LOCAL_ID, MAX_TENANT_ID};
use serde_json::{Value, json};

use super::Document;
use super::overlay::{
    Def, at_most_one_of, def, exactly_one_of, field_is, if_then, if_then_else, requires, set, unset,
};
use crate::tenancy::DEFAULT_ROUTE_TIMEOUT_MS;
use crate::v02::{
    BREAKER_FAILURES, BREAKER_OPEN_MS, BREAKER_PROBES, JWKS_BYTES, JWKS_FETCH_TIMEOUT_MS,
    JWKS_KEY_AGE_SECS, JWKS_KEYS, JWKS_REFRESH_SECS, MAX_ADMIN_BODY_BYTES, MAX_ADMIN_HISTORY,
    MAX_ADMIN_IDENTITIES, MAX_CLAIM_NAME_BYTES, MAX_CLOCK_SKEW_SECS, MAX_HEADER_NAME_BYTES,
    MAX_HEADER_RULES, MAX_HEADER_VALUE_BYTES, MAX_JWT_LIST, MAX_JWT_TEXT_BYTES, MAX_PATH_BYTES,
    MAX_RETRY_ATTEMPTS_WITHOUT_CODES, MAX_TOKEN_PREFIX_BYTES, MAX_URL_BYTES, OTEL_QUEUE_SIZE,
    OTEL_TIMEOUT_MS, RATE_BURST, RATE_KEYS, RATE_PER_SECOND, RETRY_BUDGET_PERCENT,
};
use crate::v03::{
    MAX_BACKEND_WEIGHT, MAX_BACKENDS, MAX_LABEL_BYTES, MAX_MATCHES, MAX_MIRROR_PERCENT, METHODS,
    REDIRECT_STATUSES,
};
use crate::{MAX_CERTIFICATE_HOSTS, MAX_IN_FLIGHT, MAX_LISTENER_CERTIFICATES, MAX_ROUTES};

/// The schema's title.
pub fn title(document: Document) -> &'static str {
    match document {
        Document::Config => "Ferrum Gateway configuration (ferrum.io/v1alpha1)",
        Document::TenantSlice => "Ferrum Gateway tenant slice (ferrum.io/v1alpha1)",
        Document::Tenancy => "Ferrum Gateway tenancy policy (ferrum.io/v1alpha1)",
    }
}

/// Every definition's edits.
pub fn overlay() -> Vec<Def> {
    vec![
        config(),
        tenant_slice(),
        tenant_route(),
        tenant_upstream(),
        listener(),
        listener_protocol(),
        listener_tls(),
        listener_certificate(),
        route(),
        route_backend(),
        header_match(),
        query_match(),
        route_mirror(),
        mirror_fraction(),
        route_redirect(),
        redirect_scheme(),
        route_rewrite(),
        path_modifier(),
        route_cors(),
        route_auth(),
        jwt_auth(),
        jwt_algorithm(),
        jwt_token_source(),
        jwks_config(),
        pre_auth_rate_limit(),
        rate_limit(),
        rate_limit_key(),
        header_transforms(),
        header_rules(),
        header_entry(),
        retry_policy(),
        upstream(),
        endpoint(),
        health_check(),
        circuit_breaker(),
        load_balancing(),
        upstream_protocol(),
        limits(),
        escaped_slashes(),
        admin_config(),
        admin_mtls(),
        admin_identity(),
        admin_role(),
        telemetry_config(),
        otel_config(),
        tenancy_config(),
        platform_policy(),
        tenant(),
        tenant_budgets(),
        tenant_rate(),
        destination_policy(),
        port_range(),
        grant(),
        grant_kind(),
        tenant_certificate(),
    ]
}

// ---------------------------------------------------------------------------------------------
// Patterns. Each is looser than, or equal to, what the validators accept.
// ---------------------------------------------------------------------------------------------

/// A DNS label (`ferrum_model::dns_name`): letters, digits and inner hyphens, at most 63 bytes.
fn dns_label() -> String {
    format!(
        "[A-Za-z0-9](?:[A-Za-z0-9-]{{0,{}}}[A-Za-z0-9])?",
        MAX_DNS_LABEL_BYTES - 2
    )
}

/// A DNS name with an optional trailing dot (`dns_name`); the total length is a separate `maxLength`.
fn dns_name_pattern() -> String {
    let label = dns_label();
    format!(r"^{label}(?:\.{label})*\.?$")
}

/// A route host (`parse_route_host`): `*`, a bracketed IPv6 address, `*.suffix`, a DNS name or an IPv4 address.
fn route_host_pattern() -> String {
    let label = dns_label();
    format!(r"^(?:\*|\[[0-9A-Fa-f:.]+\]|(?:\*\.)?{label}(?:\.{label})*\.?)$")
}

/// A DNS name without a trailing dot (redirect and rewrite hostnames).
fn hostname_pattern() -> String {
    let label = dns_label();
    format!(r"^{label}(?:\.{label})*$")
}

/// A certificate host (`normalize_host_pattern`): a DNS name or `*.` and a DNS name.
fn certificate_host_pattern() -> String {
    let label = dns_label();
    format!(r"^(?:\*\.)?{label}(?:\.{label})*\.?$")
}

/// `ip:port` as `std::net::SocketAddr` reads it, with a port that is not 0.
const SOCKET_ADDRESS: &str =
    r"^(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.%]+\]):[0-9]*[1-9][0-9]*$";
const SOCKET_ADDRESS_MESSAGE: &str =
    "Expected ip:port with a nonzero port, for example 0.0.0.0:8080 or [::1]:8080.";

/// A bare address or `address/prefix`.
const CIDR: &str = r"^[0-9A-Fa-f:.]+(?:/[0-9]{1,3})?$";
const CIDR_MESSAGE: &str = "Expected an IP address or a network such as 10.0.0.0/8.";

/// An RFC 9110 token (a header name).
const TOKEN: &str = r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$";
const TOKEN_MESSAGE: &str = "Expected a header name: letters, digits and !#$%&'*+-.^_`|~.";

/// Visible ASCII and tab, the characters a header value may carry.
const HEADER_VALUE: &str = r"^[\t\x20-\x7e]*$";
const HEADER_VALUE_MESSAGE: &str = "Expected visible ASCII characters without control characters.";

/// No ASCII control or space characters and no no-break space (a subset of what the validators reject).
const NO_BLANKS: &str = r"^[^\x00-\x20\x7f-\xa0]+$";
const NO_BLANKS_MESSAGE: &str = "Expected a value without whitespace or control characters.";
const MAYBE_NO_BLANKS: &str = r"^[^\x00-\x20\x7f-\xa0]*$";

/// A canonical route path (`validate_route_path`): starts with `/`, only unreserved characters, sub-delims, `:`, `@`
/// and `%` escapes. The finer rules (dot segments, escapes, `;`) stay with `ferrum check`.
const PATH: &str = r"^/[A-Za-z0-9._~!$&'()*+,=:@/%-]*$";
const PATH_MESSAGE: &str = "Expected a path that starts with / and uses only URL path characters.";

/// A tenant id (`TenantId::parse` without the reserved names).
fn tenant_id_pattern() -> String {
    r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$".to_owned()
}
const TENANT_ID_MESSAGE: &str =
    "Expected lowercase letters, digits and hyphens, starting and ending with a letter or digit.";

/// A slice-local object id (`is_local_id`), without anchors.
fn local_id_body() -> String {
    format!("[A-Za-z0-9][A-Za-z0-9._-]{{0,{}}}", MAX_LOCAL_ID - 1)
}

fn local_id_pattern() -> String {
    format!("^{}$", local_id_body())
}
const LOCAL_ID_MESSAGE: &str =
    "Expected letters, digits, dot, underscore and hyphen, starting with a letter or digit.";

/// A CORS origin (`valid_cors_origin`): `*`, or `http(s)://host[:port]` with a host of `*`, a name or `*.name`.
fn cors_origin_pattern() -> String {
    let label = "[A-Za-z0-9_-]{1,63}";
    format!(r"^(?:\*|https?://(?:\*|(?:\*\.)?{label}(?:\.{label})*)(?::[0-9]{{1,5}})?)$")
}

fn methods() -> Vec<&'static str> {
    METHODS.to_vec()
}

/// A condition: the object has a value at `path` (object keys) matching `leaf`; a null or missing step never matches.
fn at(path: &[&str], leaf: Value) -> Value {
    match path.split_first() {
        None => leaf,
        Some((head, rest)) => json!({
            "type": "object",
            "required": [head],
            "properties": { (*head): at(rest, leaf) },
        }),
    }
}

/// `field` holds a list with at least one entry.
fn non_empty(field: &str) -> Value {
    json!({ "required": [field], "properties": { field: { "minItems": 1 } } })
}

fn size(value: usize) -> u64 {
    value as u64
}

// ---------------------------------------------------------------------------------------------
// Documents
// ---------------------------------------------------------------------------------------------

// lib.rs validate_with_assets, validate_limits
fn config() -> Def {
    def("Config")
        .describe(
            "A Ferrum Gateway configuration: listeners, routes, upstreams and optional sections for limits, the admin \
             API, tracing and multi-tenancy. `ferrum check` also verifies references, uniqueness and files, which \
             this schema does not.",
        )
        .prop("apiVersion", |p| {
            p.describe("Must be `ferrum.io/v1alpha1`.").constant(API_VERSION)
        })
        .prop("listeners", |p| {
            p.describe("Sockets the gateway accepts connections on. At least one is required.")
                .min_items(1)
        })
        .prop("routes", |p| {
            p.describe(
                "Rules that match a request (host, path, optional method, headers, query) and send it to an \
                 upstream, split it across weighted backends, or answer with a redirect. At most 10,000; may be empty.",
            )
            .max_items(MAX_ROUTES)
        })
        .prop("upstreams", |p| {
            p.describe("Groups of backend endpoints that routes forward to. May be empty when every route redirects.")
        })
        .prop("limits", |p| {
            p.describe("Request, connection and concurrency limits of the whole process. Every key has a default.")
        })
        .prop("admin", |p| {
            p.describe("The admin API for reading and replacing the configuration at runtime. Absent means the admin API is off.")
        })
        .prop("telemetry", |p| {
            p.describe("Trace export settings. Absent means no exporter runs.")
        })
        .prop("tenancy", |p| {
            p.describe(
                "Delegated multi-tenancy: the tenants, what each may use, and the platform policy. Without this \
                 section any `tenant` field is an error.",
            )
        })
}

// tenancy/slice.rs parse_slice, tenancy/compose.rs check_id, check_certificate
fn tenant_slice() -> Def {
    def("TenantSlice")
        .describe(
            "What one tenant manages: its routes, upstreams and certificates. Ids are local to the tenant; the \
             platform qualifies them as `tenant/id`. Listeners, `tenant` tags, `scope` and dynamic upstreams are not \
             available to tenants.",
        )
        .prop("apiVersion", |p| p.describe("Must be `ferrum.io/v1alpha1`.").constant(API_VERSION))
        .prop("routes", |p| {
            p.describe("The tenant's routes. They may attach only to listeners the platform permits and match only the tenant's hosts.")
        })
        .prop("upstreams", |p| {
            p.describe("The tenant's upstreams. Endpoints must fall inside the tenant's allowed networks and ports.")
        })
        .prop("certificates", |p| {
            p.describe("Certificates the tenant serves on the HTTPS listeners it may use. Files are relative names inside the tenant's asset directory.")
        })
}

fn tenant_route() -> Def {
    def("TenantRoute").prop("id", |p| {
        p.pattern(&local_id_pattern(), LOCAL_ID_MESSAGE)
            .describe("Identifier of the route within this slice: letters, digits, dot, underscore and hyphen, at most 128 characters, starting with a letter or digit.")
    })
}

fn tenant_upstream() -> Def {
    def("TenantUpstream").prop("id", |p| {
        p.pattern(&local_id_pattern(), LOCAL_ID_MESSAGE)
            .describe("Identifier of the upstream within this slice: letters, digits, dot, underscore and hyphen, at most 128 characters, starting with a letter or digit.")
    })
}

fn tenant_certificate() -> Def {
    def("TenantCertificate")
        .describe("A certificate and key a tenant serves on one or more HTTPS listeners.")
        .prop("id", |p| {
            p.pattern(&local_id_pattern(), LOCAL_ID_MESSAGE)
                .describe("Identifier of the certificate within this slice: letters, digits, dot, underscore and hyphen, at most 128 characters, starting with a letter or digit.")
        })
        .prop("certFile", |p| {
            p.describe("PEM certificate chain, leaf first. A relative file name inside the tenant's asset directory.")
        })
        .prop("keyFile", |p| {
            p.describe("Unencrypted PEM private key matching the leaf. A relative file name inside the tenant's asset directory.")
        })
        .prop("hosts", |p| {
            p.describe(
                "Names this certificate serves; each must be covered by the certificate and by the tenant's host \
                 claims. Default: the certificate's DNS names. At most 256.",
            )
            .max_items(MAX_CERTIFICATE_HOSTS)
            .item_pattern(&certificate_host_pattern(), "Expected a DNS name or a *.name wildcard.")
        })
        .prop("listeners", |p| {
            p.describe("Names of the HTTPS listeners that serve this certificate (1 to 64). The tenant must be allowed to use them.")
                .min_items(1)
                .max_items(64)
        })
}

// ---------------------------------------------------------------------------------------------
// Listeners
// ---------------------------------------------------------------------------------------------

// lib.rs validate_listeners, tenancy/platform.rs validate_dedicated_listeners
fn listener() -> Def {
    def("Listener")
        .describe("A socket the gateway accepts client connections on.")
        .prop("name", |p| {
            p.describe(
                "Unique identifier without whitespace. Routes refer to it, and metrics use it as the `listener` label.",
            )
            .pattern(NO_BLANKS, NO_BLANKS_MESSAGE)
        })
        .prop("bind", |p| {
            p.describe("Address to listen on, as `ip:port` (for example `0.0.0.0:8080`). The port must not be 0, and two listeners cannot share a binding.")
                .pattern(SOCKET_ADDRESS, SOCKET_ADDRESS_MESSAGE)
        })
        .prop("protocol", |p| {
            p.describe("`http` also accepts prior-knowledge HTTP/2 (h2c). `https` needs `tls` and negotiates h2 or http/1.1.")
        })
        .prop("tls", |p| {
            p.describe("Certificates of an HTTPS listener. Required for `https`, not allowed for `http`.")
        })
        .prop("tenant", |p| {
            p.describe("Dedicates this listener to one tenant: only that tenant's routes may attach. Needs the `tenancy` section; set by the platform.")
        })
        .prop("maxConnections", |p| {
            p.describe(
                "Connection cap of a dedicated listener, from 1 up to `limits.maxConnections`. Needs `tenant`.",
            )
            .min(1)
        })
        .rule(if_then(
            field_is("protocol", json!("http")),
            unset(&["tls"]),
            "tls requires an https listener",
        ))
        .rule(if_then(
            field_is("protocol", json!("https")),
            set("tls"),
            "an https listener requires tls",
        ))
        .rule(requires(
            "maxConnections",
            &["tenant"],
            "maxConnections requires a dedicated listener (tenant)",
        ))
}

fn listener_protocol() -> Def {
    def("ListenerProtocol").describe("Whether the listener speaks plain HTTP or HTTPS.")
}

// lib.rs read_listener_tls
fn listener_tls() -> Def {
    def("ListenerTls")
        .describe(
            "Certificates of an HTTPS listener: the legacy `certFile` and `keyFile` pair, a `certificates` list \
             chosen by SNI, or both. At most 64 certificates per listener, the pair included.",
        )
        .prop("certFile", |p| {
            p.describe("PEM certificate chain, leaf first. With `keyFile` it is the listener's default certificate. Files over 1 MiB are rejected.")
        })
        .prop("keyFile", |p| p.describe("Unencrypted PEM private key matching `certFile`."))
        .prop("certificates", |p| {
            p.describe("Further certificates, selected by the SNI name the client sends. At most 64.")
                .max_items(MAX_LISTENER_CERTIFICATES)
        })
        .prop("strictSni", |p| {
            p.describe("Abort the handshake when the client's SNI name matches no certificate, instead of presenting the default one. Default `false`.")
        })
        .rule(requires("certFile", &["keyFile"], "certFile requires keyFile"))
        .rule(requires("keyFile", &["certFile"], "keyFile requires certFile"))
        .rule(json!({
            "anyOf": [set("certFile"), non_empty("certificates")],
            "errorMessage": "expected certFile and keyFile, or certificates",
        }))
        .rule(if_then(
            set("certFile"),
            json!({ "properties": { "certificates": { "items": { "properties": { "default": { "const": false } } } } } }),
            "the listener already has a default certificate",
        ))
}

fn listener_certificate() -> Def {
    def("ListenerCertificate")
        .describe("One certificate of an HTTPS listener, selected by the SNI name.")
        .prop("certFile", |p| {
            p.describe("PEM certificate chain, leaf first. Files over 1 MiB are rejected; the leaf must be inside its validity period.")
        })
        .prop("keyFile", |p| p.describe("Unencrypted PEM private key matching the leaf."))
        .prop("hosts", |p| {
            p.describe("Names this certificate serves; each must be covered by the certificate. Default: the certificate's DNS names. At most 256; `*.example.com` matches exactly one label.")
                .max_items(MAX_CERTIFICATE_HOSTS)
                .item_pattern(&certificate_host_pattern(), "Expected a DNS name or a *.name wildcard.")
        })
        .prop("default", |p| {
            p.describe("Serve this certificate when the client sends no SNI name or an unmatched one. Not allowed with the legacy `certFile`/`keyFile` pair or on a second entry. Without any marker the first entry is the default.")
        })
        .prop("tenant", |p| {
            p.describe("Owner tag set by the platform when it composes tenant certificates. Tenants never write it.")
        })
}

// ---------------------------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------------------------

// v03.rs validate_route and friends, lib.rs validate_scope, ferrum-router RouteIndex::compile
fn route() -> Def {
    let redirect_prefix = at(
        &["redirect", "path", "type"],
        json!({ "const": "replacePrefixMatch" }),
    );
    let rewrite_prefix = at(
        &["rewrite", "path", "type"],
        json!({ "const": "replacePrefixMatch" }),
    );
    def("Route")
        .describe(
            "A rule that matches requests by host, path and optional method, headers and query, then forwards them \
             (`upstream` or `backends`) or answers with a `redirect`. Exactly one of those three is required.",
        )
        .prop("id", |p| {
            p.describe("Unique identifier without whitespace.").pattern(NO_BLANKS, NO_BLANKS_MESSAGE)
        })
        .prop("listener", |p| p.describe("Name of the listener the route attaches to."))
        .prop("host", |p| {
            p.describe("Host to match: an exact DNS name, an IP address, a bracketed IPv6 address, `*.example.com` for subdomains, or `*` for any host.")
                .max_length(MAX_DNS_NAME_BYTES + 1)
                .pattern(&route_host_pattern(), "Expected a DNS name, IP address, *.suffix wildcard or *.")
        })
        .prop("path", |p| {
            p.describe("Exact path to match. Set exactly one of `path` and `pathPrefix`. Paths start with `/` and must be canonical: no `.` or `..` segments, no empty segments, no `;`, no `%2F` or `%5C`, and uppercase hex in escapes.")
                .pattern(PATH, PATH_MESSAGE)
        })
        .prop("pathPrefix", |p| {
            p.describe("Path prefix to match on segment boundaries. Set exactly one of `path` and `pathPrefix`. Same canonical form as `path`.")
                .pattern(PATH, PATH_MESSAGE)
        })
        .prop("upstream", |p| {
            p.describe("Id of the upstream that receives the request. Leave out (or empty) when you use `backends` or `redirect`.")
        })
        .prop("method", |p| {
            p.describe("Match only this HTTP method (uppercase). Default: any method.")
                .one_of_values(&methods())
        })
        .prop("headerMatches", |p| {
            p.describe("Exact request header matches that must all hold. At most 16, names case-insensitive and unique.")
                .max_items(MAX_MATCHES)
        })
        .prop("queryMatches", |p| {
            p.describe("Exact query parameter matches that must all hold. At most 16, names case-sensitive and unique.")
                .max_items(MAX_MATCHES)
        })
        .prop("scope", |p| {
            p.describe("Listener-isolation hostname used by the Gateway API controller (`*` for a listener without hostname). Either every route of a listener has a scope or none does.")
                .max_length(MAX_DNS_NAME_BYTES + 1)
                .pattern(&route_host_pattern(), "Expected a DNS name, *.suffix wildcard or *.")
        })
        .prop("order", |p| {
            p.describe("Final tie-break between routes that otherwise match equally; the lower number wins.")
        })
        .prop("backends", |p| {
            p.describe("Weighted backends that share the traffic, for canaries and blue/green. At most 64; at least one needs a positive weight. Use instead of `upstream`.")
                .max_items(MAX_BACKENDS)
        })
        .prop("redirect", |p| {
            p.describe("Answer with an HTTP redirect instead of forwarding. Not combinable with `upstream`, `backends`, `rewrite`, `mirrors` or `backendTimeoutMs`.")
        })
        .prop("rewrite", |p| {
            p.describe("Rewrite the host or path before forwarding. Needs `upstream` or `backends`; not with `redirect`.")
        })
        .prop("label", |p| {
            p.describe("Value of the `route` label in metrics and the access log. Default: the route's `id`. 1 to 253 characters, no control characters.")
                .max_length(MAX_LABEL_BYTES)
                .pattern(r"^[^\x00-\x1f\x7f-\x9f]+$", "Expected 1 to 253 characters without control characters.")
        })
        .prop("timeoutMs", |p| {
            p.describe("Deadline for the whole request in milliseconds, measured from its start. Default 30000. `0` removes the deadline (each idle gap is then bounded by 5 minutes), for streams; tenant routes may not use 0.")
        })
        .prop("auth", |p| p.describe("Authentication required before the request is forwarded."))
        .prop("rateLimit", |p| {
            p.describe("Limits the request rate of this route, over the limit the gateway answers 429 with `Retry-After`.")
        })
        .prop("headers", |p| p.describe("Header changes applied to the request and the response."))
        .prop("retry", |p| {
            p.describe("Retry policy for failed attempts. Without it the built-in defaults apply (a retry budget of 10%).")
        })
        .prop("websocket", |p| p.describe("Allow WebSocket upgrades on this route. Default `false`."))
        .prop("backendTimeoutMs", |p| {
            p.describe("Deadline of one attempt to a backend, in milliseconds. Positive, not above a non-zero `timeoutMs`, and not with `redirect`.")
                .min(1)
        })
        .prop("mirrors", |p| {
            p.describe("Copies of a share of the requests sent to other upstreams; their responses are discarded. At most 8; not with `redirect`.")
                .max_items(MAX_ROUTE_MIRRORS)
        })
        .prop("cors", |p| {
            p.describe("Cross-origin policy. The gateway answers preflight requests itself, before authentication and the rate limit.")
        })
        .prop("tenant", |p| {
            p.describe("Owner tag set by the platform when it composes tenant routes. Tenants never write it.")
        })
        .rule(exactly_one_of(&["path", "pathPrefix"], "specify exactly one of path and pathPrefix"))
        .rule(json!({
            "oneOf": [
                { "required": ["upstream"], "properties": { "upstream": { "minLength": 1 } } },
                non_empty("backends"),
                set("redirect"),
            ],
            "errorMessage": "specify exactly one of upstream, backends and redirect",
        }))
        .rule(if_then(
            set("redirect"),
            json!({
                "allOf": [
                    unset(&["rewrite", "backendTimeoutMs"]),
                    { "properties": { "mirrors": { "maxItems": 0 } } },
                ],
            }),
            "redirect cannot combine with rewrite, mirrors or backendTimeoutMs",
        ))
        .rule(if_then(
            json!({ "anyOf": [redirect_prefix, rewrite_prefix] }),
            set("pathPrefix"),
            "replacePrefixMatch requires a route with pathPrefix",
        ))
        .rule(if_then(
            at(&["rateLimit", "key"], json!({ "const": "jwtClaim" })),
            at(&["auth", "jwt"], json!({ "type": "object" })),
            "rate limit key jwtClaim requires auth.jwt on the route",
        ))
}

fn route_backend() -> Def {
    def("RouteBackend")
        .describe("One weighted destination of a route.")
        .prop("upstream", |p| {
            p.describe("Id of the upstream. A backend without it answers 500 when selected.")
        })
        .prop("weight", |p| {
            p.describe("Relative share of the traffic, 0 to 1,000,000. Default 1. At least one backend needs a positive weight.")
                .range(0, MAX_BACKEND_WEIGHT)
        })
        .prop("headers", |p| {
            p.describe("Request header changes applied only when this backend is chosen.")
        })
}

fn header_match() -> Def {
    def("HeaderMatch")
        .describe("An exact match on a request header.")
        .prop("name", |p| {
            p.describe("Header name, case-insensitive, at most 128 characters.")
                .max_length(MAX_HEADER_NAME_BYTES)
                .pattern(TOKEN, TOKEN_MESSAGE)
        })
        .prop("value", |p| {
            p.describe("Exact header value, at most 4096 visible ASCII characters.")
                .max_length(MAX_HEADER_VALUE_BYTES)
                .pattern(HEADER_VALUE, HEADER_VALUE_MESSAGE)
        })
}

fn query_match() -> Def {
    def("QueryMatch")
        .describe("An exact match on a query parameter.")
        .prop("name", |p| {
            p.describe("Parameter name, case-sensitive, 1 to 4096 bytes.")
                .min_length(1)
                .max_length(MAX_HEADER_VALUE_BYTES)
        })
        .prop("value", |p| {
            p.describe("Exact parameter value, at most 4096 bytes.")
                .max_length(MAX_HEADER_VALUE_BYTES)
        })
}

// v03.rs validate_mirrors
fn route_mirror() -> Def {
    def("RouteMirror")
        .describe("Sends a copy of some requests to another upstream. The mirror's response is discarded.")
        .prop("upstream", |p| p.describe("Id of the upstream that receives the copies."))
        .prop("percent", |p| {
            p.describe("Share of requests to mirror, 0 to 100. Exclusive with `fraction`. With neither, every request is mirrored.")
                .range(0, MAX_MIRROR_PERCENT)
        })
        .prop("fraction", |p| {
            p.describe("Share of requests to mirror as a fraction, for shares below 1%. Exclusive with `percent`.")
        })
        .rule(at_most_one_of(&["percent", "fraction"], "percent and fraction are mutually exclusive"))
}

fn mirror_fraction() -> Def {
    def("MirrorFraction")
        .describe("A share of requests written as numerator over denominator.")
        .prop("numerator", |p| {
            p.describe(
                "Requests mirrored out of every `denominator`. From 0 up to the denominator.",
            )
        })
        .prop("denominator", |p| {
            p.describe("Size of the group, 1 to 1,000,000. Default 100.")
                .range(1, MAX_MIRROR_DENOMINATOR)
        })
}

// v03.rs validate_route (redirect)
fn route_redirect() -> Def {
    def("RouteRedirect")
        .describe("Answer with an HTTP redirect. Keys you leave out keep the value of the request.")
        .prop("scheme", |p| p.describe("New scheme, `http` or `https`. Default: keep the request's."))
        .prop("hostname", |p| {
            p.describe("New DNS hostname, without a trailing dot. Default: keep the request's.")
                .max_length(MAX_DNS_NAME_BYTES)
                .pattern(&hostname_pattern(), "Expected a DNS hostname without a trailing dot.")
        })
        .prop("port", |p| {
            p.describe("New port, 1 to 65535. Default: keep the request's.")
                .range(1, 65_535)
        })
        .prop("path", |p| {
            p.describe("How to change the path: `replaceFullPath`, or `replacePrefixMatch` (the route then needs a `pathPrefix`). Default: keep the request's path.")
        })
        .prop("statusCode", |p| {
            p.describe("Redirect status: 301, 302, 303, 307 or 308. Default 302.")
                .one_of_values(REDIRECT_STATUSES)
        })
}

fn redirect_scheme() -> Def {
    def("RedirectScheme").describe("The scheme of a redirect target.")
}

// v03.rs validate_route (rewrite)
fn route_rewrite() -> Def {
    def("RouteRewrite")
        .describe("Rewrites the host or path before the request is forwarded. Set at least one of the two.")
        .prop("hostname", |p| {
            p.describe("Host header to send to the upstream, a DNS name without a trailing dot.")
                .max_length(MAX_DNS_NAME_BYTES)
                .pattern(&hostname_pattern(), "Expected a DNS hostname without a trailing dot.")
        })
        .prop("path", |p| {
            p.describe("How to change the path: `replaceFullPath`, or `replacePrefixMatch` (the route then needs a `pathPrefix`).")
        })
        .rule(json!({
            "anyOf": [set("hostname"), set("path")],
            "errorMessage": "expected a hostname or a path",
        }))
}

// v03.rs validate_path_modifier
fn path_modifier() -> Def {
    def("PathModifier")
        .describe("A path change: `type` is `replaceFullPath` (use `value` as the whole path) or `replacePrefixMatch` (swap the matched prefix for `value`; needs a route with `pathPrefix`). `value` starts with `/` and is canonical.")
        .rule(json!({
            "properties": {
                "value": { "type": "string", "pattern": PATH, "patternErrorMessage": PATH_MESSAGE },
            },
        }))
}

// v03.rs validate_cors
fn route_cors() -> Def {
    def("RouteCors")
        .describe("Cross-origin resource sharing policy of a route.")
        .prop("allowOrigins", |p| {
            p.describe("Origins allowed to call the route: `*`, or `http(s)://host[:port]` where the host is `*`, a name, or `*.` and a name. 1 to 64 entries.")
                .min_items(1)
                .max_items(MAX_CORS_ENTRIES)
                .item_pattern(&cors_origin_pattern(), "Expected *, or http(s)://host[:port] (the host may be * or *.name).")
        })
        .prop("allowMethods", |p| {
            p.describe("Methods allowed in cross-origin requests: uppercase method names (at most 9) or a lone `*`.")
                .max_items(METHODS.len())
                .item_values(&[METHODS, &["*"]].concat())
        })
        .prop("allowHeaders", |p| {
            p.describe("Request headers allowed in cross-origin requests: header names (at most 64) or a lone `*`.")
                .max_items(MAX_CORS_ENTRIES)
                .item_max_length(MAX_HEADER_NAME_BYTES)
                .item_pattern(TOKEN, TOKEN_MESSAGE)
        })
        .prop("exposeHeaders", |p| {
            p.describe("Response headers that scripts may read: header names (at most 64) or a lone `*`.")
                .max_items(MAX_CORS_ENTRIES)
                .item_max_length(MAX_HEADER_NAME_BYTES)
                .item_pattern(TOKEN, TOKEN_MESSAGE)
        })
        .prop("maxAge", |p| {
            p.describe("How long browsers may cache a preflight answer, in seconds, 1 to 86,400. Default 5.")
                .range(1, MAX_CORS_MAX_AGE_SECS)
        })
        .prop("allowCredentials", |p| {
            p.describe("Allow cookies and credentials. With `allowOrigins: ['*']` every origin is reflected; tenant routes may not do this. Default `false`.")
        })
        .rule(lone_star("allowMethods"))
        .rule(lone_star("allowHeaders"))
        .rule(lone_star("exposeHeaders"))
}

/// `*` cannot be combined with other entries of the list.
fn lone_star(field: &str) -> Value {
    json!({
        "properties": {
            field: { "anyOf": [{ "maxItems": 1 }, { "items": { "not": { "const": "*" } } }] },
        },
        "errorMessage": "* cannot combine with other entries",
    })
}

// ---------------------------------------------------------------------------------------------
// Authentication, rate limits, headers, retry
// ---------------------------------------------------------------------------------------------

fn route_auth() -> Def {
    def("RouteAuth")
        .describe("Authentication of a route.")
        .prop("jwt", |p| {
            p.describe("Verify a JSON Web Token on every request. Bad signatures answer 401, wrong issuer, audience or claims answer 403.")
        })
}

// v02.rs validate_jwt, validate_text_list
fn jwt_auth() -> Def {
    let hmac = json!({ "enum": ["HS256", "HS384", "HS512"] });
    def("JwtAuth")
        .describe("JWT verification. The `exp` claim is always required. HS* and asymmetric algorithms cannot be mixed on one route.")
        .prop("issuers", |p| {
            p.describe("Accepted `iss` values: 1 to 16 entries of 1 to 256 characters without whitespace.")
                .min_items(1)
                .max_items(MAX_JWT_LIST)
                .unique_items()
                .item_max_length(MAX_JWT_TEXT_BYTES)
                .item_pattern(NO_BLANKS, NO_BLANKS_MESSAGE)
        })
        .prop("audiences", |p| {
            p.describe("Accepted `aud` values: 1 to 16 entries of 1 to 256 characters without whitespace.")
                .min_items(1)
                .max_items(MAX_JWT_LIST)
                .unique_items()
                .item_max_length(MAX_JWT_TEXT_BYTES)
                .item_pattern(NO_BLANKS, NO_BLANKS_MESSAGE)
        })
        .prop("algorithms", |p| {
            p.describe("Signature algorithms accepted. At least one, no duplicates. Either all HS* (with `hmacSecretFile`) or all asymmetric (with `jwks`). `none` cannot be written.")
                .min_items(1)
                .unique_items()
        })
        .prop("jwks", |p| {
            p.describe("Where to get the public keys. Required with asymmetric algorithms, not allowed with HS*.")
        })
        .prop("hmacSecretFile", |p| {
            p.describe("File with the shared secret (32 to 4096 bytes, not accessible by group or others). Required with HS* algorithms, not allowed otherwise.")
                .min_length(1)
                .max_length(MAX_PATH_BYTES)
        })
        .prop("clockSkewSecs", |p| {
            p.describe("Tolerance for `exp` and `nbf`, in seconds, 0 to 300. Default 60.")
                .range(0, MAX_CLOCK_SKEW_SECS)
        })
        .prop("requiredClaims", |p| {
            p.describe("Claims that must be present besides `exp`. At most 16, each 1 to 64 characters without whitespace.")
                .max_items(MAX_JWT_LIST)
                .unique_items()
                .item_max_length(MAX_CLAIM_NAME_BYTES)
                .item_pattern(NO_BLANKS, NO_BLANKS_MESSAGE)
        })
        .prop("tokenSource", |p| {
            p.describe("Where to read the token. Default: the `Authorization` header with the `Bearer` prefix.")
        })
        .prop("preAuthRateLimit", |p| {
            p.describe("Per-client-IP limit applied before signature verification, to bound the CPU spent on unauthenticated requests.")
        })
        .rule(json!({
            "anyOf": [
                {
                    "required": ["hmacSecretFile"],
                    "properties": {
                        "algorithms": { "items": hmac.clone() },
                        "hmacSecretFile": { "not": { "type": "null" } },
                        "jwks": { "type": "null" },
                    },
                },
                {
                    "required": ["jwks"],
                    "properties": {
                        "algorithms": { "items": { "not": hmac } },
                        "hmacSecretFile": { "type": "null" },
                        "jwks": { "not": { "type": "null" } },
                    },
                },
            ],
            "errorMessage": "HS* algorithms need hmacSecretFile and no jwks; asymmetric algorithms need jwks and no hmacSecretFile; do not mix them",
        }))
}

fn jwt_algorithm() -> Def {
    def("JwtAlgorithm")
        .describe("A JWT signature algorithm. HS* are shared-secret; the others are public-key.")
}

fn jwt_token_source() -> Def {
    def("JwtTokenSource")
        .describe("Where the token travels in the request.")
        .prop("header", |p| {
            p.describe("Header that carries the token. Default `authorization`.")
                .min_length(1)
                .max_length(MAX_HEADER_NAME_BYTES)
                .pattern(TOKEN, TOKEN_MESSAGE)
        })
        .prop("prefix", |p| {
            p.describe("Scheme prefix in front of the token, up to 32 characters without whitespace. Default `Bearer`. Empty means the whole value is the token.")
                .max_length(MAX_TOKEN_PREFIX_BYTES)
                .pattern(MAYBE_NO_BLANKS, NO_BLANKS_MESSAGE)
        })
}

// v02.rs validate_jwks
fn jwks_config() -> Def {
    def("JwksConfig")
        .describe("The JSON Web Key Set that verifies tokens. Set `file`, `url` or both.")
        .prop("file", |p| {
            p.describe("Local JWKS file.").min_length(1).max_length(MAX_PATH_BYTES)
        })
        .prop("url", |p| {
            p.describe("`https://` URL of the key set, up to 2048 characters, without credentials, query or fragment. Only the gateway fetches it.")
                .max_length(MAX_URL_BYTES)
                .pattern(
                    r"^https://[\x21-\x22\x24-\x3e\x40-\x7e]+$",
                    "Expected an https:// URL without a query or fragment.",
                )
        })
        .prop("refreshIntervalSecs", |p| {
            p.describe("How often to refetch the keys, in seconds, 10 to 86,400. Default 300.")
                .within(&JWKS_REFRESH_SECS)
        })
        .prop("fetchTimeoutMs", |p| {
            p.describe("Timeout of one fetch, in milliseconds, 1 to 30,000. Default 2000.")
                .within(&JWKS_FETCH_TIMEOUT_MS)
        })
        .prop("maxKeys", |p| {
            p.describe("Most keys accepted in the set, 1 to 256. Default 32.").within(&JWKS_KEYS)
        })
        .prop("maxBytes", |p| {
            p.describe("Largest key set accepted, in bytes, 1,024 to 1,048,576. Default 262144.")
                .within(&JWKS_BYTES)
        })
        .prop("maxKeyAgeSecs", |p| {
            p.describe("Stop trusting keys this many seconds after the last successful load, 60 to 2,592,000 and at least `refreshIntervalSecs`. Default: no limit.")
                .within(&JWKS_KEY_AGE_SECS)
        })
        .rule(json!({
            "anyOf": [set("file"), set("url")],
            "errorMessage": "expected file and/or url",
        }))
}

fn pre_auth_rate_limit() -> Def {
    def("PreAuthRateLimit")
        .describe("A per-client-IP rate limit applied before the token is verified.")
        .prop("requestsPerSecond", |p| {
            p.describe("Sustained requests per second per client IP, 1 to 1,000,000.")
                .within(&RATE_PER_SECOND)
        })
        .prop("burst", |p| {
            p.describe("Extra requests a client may send at once, 1 to 10,000,000.")
                .within(&RATE_BURST)
        })
        .prop("maxKeys", |p| {
            p.describe("Client IPs tracked at once, 1 to 1,000,000. Default 10000. Least recently used entries are evicted beyond it.")
                .within(&RATE_KEYS)
        })
}

// v02.rs validate_rate_limit
fn rate_limit() -> Def {
    def("RateLimit")
        .describe("A token-bucket rate limit. Over the limit the gateway answers 429 with `Retry-After`.")
        .prop("requestsPerSecond", |p| {
            p.describe("Sustained requests per second per bucket, 1 to 1,000,000.")
                .within(&RATE_PER_SECOND)
        })
        .prop("burst", |p| {
            p.describe("Requests a bucket can hold, so a client may send this many at once, 1 to 10,000,000.")
                .within(&RATE_BURST)
        })
        .prop("key", |p| {
            p.describe("What gets its own bucket: the whole `route` (default), each `clientIp`, each value of a `header` (selectable by clients unless a trusted proxy sets it), or each value of a `jwtClaim`.")
        })
        .prop("header", |p| {
            p.describe("Header whose value picks the bucket. Required with `key: header`, not allowed otherwise.")
                .min_length(1)
                .max_length(MAX_HEADER_NAME_BYTES)
                .pattern(TOKEN, TOKEN_MESSAGE)
        })
        .prop("maxKeys", |p| {
            p.describe("Buckets tracked at once, 1 to 1,000,000. Default 10000. Least recently used buckets are evicted beyond it.")
                .within(&RATE_KEYS)
        })
        .prop("claim", |p| {
            p.describe("Claim whose value picks the bucket, up to 64 characters. Required with `key: jwtClaim` (the route needs `auth.jwt`), not allowed otherwise. Requests without the claim share one bucket.")
                .min_length(1)
                .max_length(MAX_CLAIM_NAME_BYTES)
                .pattern(NO_BLANKS, NO_BLANKS_MESSAGE)
        })
        .rule(if_then_else(
            field_is("key", json!("header")),
            set("header"),
            unset(&["header"]),
            "key header requires header, and header requires key: header",
        ))
        .rule(if_then_else(
            field_is("key", json!("jwtClaim")),
            set("claim"),
            unset(&["claim"]),
            "key jwtClaim requires claim, and claim requires key: jwtClaim",
        ))
}

fn rate_limit_key() -> Def {
    def("RateLimitKey").describe("What a rate limit counts separately: the route as a whole, each client IP, each header value or each JWT claim value.")
}

fn header_transforms() -> Def {
    def("HeaderTransforms")
        .describe("Header changes for one route.")
        .prop("request", |p| {
            p.describe("Changes applied to the request before it is forwarded.")
        })
        .prop("response", |p| {
            p.describe("Changes applied to the response before it is sent to the client.")
        })
}

// v02.rs validate_rules
fn header_rules() -> Def {
    def("HeaderRules")
        .describe("Header edits: `set` replaces, `add` appends, `remove` deletes. Hop-by-hop headers, `host` and `content-length` cannot be changed.")
        .prop("set", |p| {
            p.describe("Headers to replace or create. At most 32; a name cannot appear twice.")
                .max_items(MAX_HEADER_RULES)
        })
        .prop("add", |p| {
            p.describe("Headers to append, keeping existing values. At most 32.")
                .max_items(MAX_HEADER_RULES)
        })
        .prop("remove", |p| {
            p.describe("Names of headers to delete. At most 32, no duplicates, none also set or added.")
                .max_items(MAX_HEADER_RULES)
                .item_max_length(MAX_HEADER_NAME_BYTES)
                .item_pattern(TOKEN, TOKEN_MESSAGE)
        })
}

fn header_entry() -> Def {
    def("HeaderEntry")
        .describe("A header name and the value to write.")
        .prop("name", |p| {
            p.describe("Header name, 1 to 128 characters.")
                .max_length(MAX_HEADER_NAME_BYTES)
                .pattern(TOKEN, TOKEN_MESSAGE)
        })
        .prop("value", |p| {
            p.describe("Header value, at most 4096 visible ASCII characters.")
                .max_length(MAX_HEADER_VALUE_BYTES)
                .pattern(HEADER_VALUE, HEADER_VALUE_MESSAGE)
        })
}

// v02.rs validate_retry
fn retry_policy() -> Def {
    def("RetryPolicy")
        .describe(
            "Retries of a failed attempt on another endpoint. Only replayable requests are retried (idempotent \
             methods with a body that fits the replay buffer), within a budget so retries cannot amplify an outage.",
        )
        .prop("maxExtraAttempts", |p| {
            p.describe(
                "Attempts after the first. 0 disables retries. At most 1 unless `codes` is set, then at most 3. \
                 Default 1.",
            )
            .range(0, MAX_RETRY_ATTEMPTS)
        })
        .prop("budgetPercent", |p| {
            p.describe("Retries allowed as a percentage of recent requests to the upstream (1 to 100). Default 20.")
                .within(&RETRY_BUDGET_PERCENT)
        })
        .prop("minRetriesPerSecond", |p| {
            p.describe(
                "Retries per second per upstream allowed even when the percentage budget is spent, so low-traffic \
                 routes can retry. 0 (the default) means no floor.",
            )
            .range(0, MAX_RETRY_FLOOR_PER_SECOND)
        })
        .prop("codes", |p| {
            p.describe(
                "Upstream status codes (400 to 599) that also trigger a retry, besides connection errors. Setting \
                 it allows up to 3 extra attempts. It never makes a non-replayable request replayable.",
            )
            .max_items(MAX_RETRY_CODES)
            .unique_items()
            .item_range(400, 599)
        })
        .prop("backoffMs", |p| {
            p.describe("Delay before each retry, in milliseconds. Absent: retry at once.")
                .range(1, MAX_RETRY_BACKOFF_MS)
        })
        .rule(if_then(
            json!({ "not": { "required": ["codes"], "properties": { "codes": { "minItems": 1 } } } }),
            json!({ "properties": { "maxExtraAttempts": { "maximum": MAX_RETRY_ATTEMPTS_WITHOUT_CODES } } }),
            "maxExtraAttempts is at most 1 unless codes is set",
        ))
}

// ---------------------------------------------------------------------------------------------
// Upstreams
// ---------------------------------------------------------------------------------------------

// lib.rs validate_upstream_item, validate_upstream_tls
fn upstream() -> Def {
    def("Upstream")
        .describe("A group of endpoints that routes forward to, with load balancing, optional TLS, health checks and a circuit breaker.")
        .prop("id", |p| {
            p.describe("Unique identifier without whitespace. Routes refer to it.")
                .pattern(NO_BLANKS, NO_BLANKS_MESSAGE)
        })
        .prop("endpoints", |p| {
            p.describe("Backend servers as `address` (IP and port, no DNS names) and `weight`. At least one unless `dynamic` is true; addresses are unique per upstream.")
        })
        .prop("tls", |p| {
            p.describe("Use TLS to the endpoints. Certificates and hostnames are always verified. Default `false`.")
        })
        .prop("tlsName", |p| {
            p.describe("DNS name the endpoint certificate must match. Required with `tls: true`, not allowed without it.")
                .max_length(MAX_DNS_NAME_BYTES + 1)
                .pattern(&dns_name_pattern(), "Expected a DNS name.")
        })
        .prop("caFile", |p| {
            p.describe("PEM bundle of the certificate authorities that sign the endpoint certificates (up to 1 MiB). Needs `tls: true`; default: the built-in trust roots.")
        })
        .prop("healthCheck", |p| {
            p.describe("Active HTTP probe of each endpoint. Absent means no active checks.")
        })
        .prop("circuitBreaker", |p| {
            p.describe("Per-endpoint circuit breaker. Absent means disabled. When every circuit of an upstream is open the gateway answers 503.")
        })
        .prop("loadBalancing", |p| {
            p.describe("How endpoints are chosen. Default `weightedRoundRobin`.")
        })
        .prop("protocol", |p| {
            p.describe("`http2` is h2 over TLS (ALPN) or prior-knowledge h2c, needed for gRPC. Default `http1`.")
        })
        .prop("dynamic", |p| {
            p.describe("Endpoints come from a controller; an empty `endpoints` list is then valid and answers 503. Default `false`.")
        })
        .prop("tenant", |p| {
            p.describe("Owner tag set by the platform when it composes tenant upstreams. Tenants never write it.")
        })
        .rule(if_then(
            json!({ "not": field_is("dynamic", json!(true)) }),
            json!({ "properties": { "endpoints": { "minItems": 1 } } }),
            "expected at least one endpoint unless the upstream is dynamic",
        ))
        .rule(if_then_else(
            field_is("tls", json!(true)),
            set("tlsName"),
            unset(&["tlsName", "caFile"]),
            "tls requires tlsName; tlsName and caFile require tls",
        ))
}

fn endpoint() -> Def {
    def("Endpoint")
        .describe("One backend server.")
        .prop("address", |p| {
            p.describe("IP address and port, for example `10.0.0.10:8080`. DNS names are not supported; the port must not be 0 and the address not unspecified.")
                .pattern(SOCKET_ADDRESS, SOCKET_ADDRESS_MESSAGE)
        })
        .prop("weight", |p| {
            p.describe("Relative share of the traffic; a positive whole number.").min(1)
        })
}

// lib.rs validate_upstream_item
fn health_check() -> Def {
    def("HealthCheck")
        .describe("An active HTTP probe. Every key is required and positive.")
        .prop("path", |p| {
            p.describe("Path to request, starting with `/`.")
                .pattern(PATH, PATH_MESSAGE)
        })
        .prop("intervalMs", |p| {
            p.describe("Time between probes, in milliseconds.").min(1)
        })
        .prop("timeoutMs", |p| {
            p.describe("Timeout of one probe, in milliseconds. Must not exceed `intervalMs`.")
                .min(1)
        })
        .prop("unhealthyThreshold", |p| {
            p.describe("Consecutive failures that mark an endpoint unhealthy.")
                .min(1)
        })
        .prop("healthyThreshold", |p| {
            p.describe("Consecutive successes that mark an endpoint healthy again.")
                .min(1)
        })
}

// v02.rs validate_circuit_breaker
fn circuit_breaker() -> Def {
    def("CircuitBreaker")
        .describe("Stops sending requests to an endpoint that keeps failing, then probes it before trusting it again.")
        .prop("failureThreshold", |p| {
            p.describe("Consecutive failures that open the circuit, 1 to 1,000.")
                .within(&BREAKER_FAILURES)
        })
        .prop("openDurationMs", |p| {
            p.describe("How long the circuit stays open before probing, in milliseconds, 100 to 3,600,000.")
                .within(&BREAKER_OPEN_MS)
        })
        .prop("halfOpenMaxProbes", |p| {
            p.describe("Concurrent probe requests while half-open, 1 to 100. Default 1.")
                .within(&BREAKER_PROBES)
        })
}

fn load_balancing() -> Def {
    def("LoadBalancing").describe(
        "Endpoint selection: by weight in turn, or the endpoint with the fewest active requests.",
    )
}

fn upstream_protocol() -> Def {
    def("UpstreamProtocol").describe("The HTTP version used towards the endpoints.")
}

// ---------------------------------------------------------------------------------------------
// Limits, admin, telemetry
// ---------------------------------------------------------------------------------------------

// lib.rs validate_limits
fn limits() -> Def {
    def("Limits")
        .describe("Process-wide limits. Every key has a default; change `maxInFlight` and `maxConnections` only with a restart.")
        .prop("maxHeaderBytes", |p| {
            p.describe("Largest request header block, in bytes. Positive. Default 32768.").min(1)
        })
        .prop("maxBodyBytes", |p| {
            p.describe("Largest request body, in bytes (for gRPC, all request message bytes of a call). Positive. Default 10485760 (10 MiB).")
                .min(1)
        })
        .prop("maxInFlight", |p| {
            p.describe("Requests handled at once per process; beyond it requests get 503. At least 1. Default 10000. Needs a restart to change.")
                .range(1, MAX_IN_FLIGHT as u64)
        })
        .prop("maxConnections", |p| {
            p.describe("Client connections open at once per process; further connections are closed at accept. At least 1. Default 10000. Needs a restart to change.")
                .range(1, MAX_IN_FLIGHT as u64)
        })
        .prop("escapedSlashes", |p| {
            p.describe("What to do with `%2F` or `%5C` in request paths: `reject` answers 400 (default); `keep` forwards them encoded inside one segment.")
        })
}

fn escaped_slashes() -> Def {
    def("EscapedSlashes").describe("Whether request paths with an encoded slash or backslash are refused or passed on encoded.")
}

// v02.rs validate_admin
fn admin_config() -> Def {
    def("AdminConfig")
        .describe("The admin API. Set exactly one of `bind` and `unixSocket`. A bind that is not loopback requires `mtls`.")
        .prop("bind", |p| {
            p.describe("TCP address to serve the admin API on, as `ip:port`. A non-loopback address requires `mtls`. Exclusive with `unixSocket`.")
                .pattern(SOCKET_ADDRESS, SOCKET_ADDRESS_MESSAGE)
        })
        .prop("unixSocket", |p| {
            p.describe("Absolute path of a Unix socket (created with mode 0600). Exclusive with `bind`; not with `mtls`.")
                .max_length(MAX_PATH_BYTES)
                .pattern(r"^/.+$", "Expected an absolute socket path.")
        })
        .prop("authTokenFile", |p| {
            p.describe("File with the bearer token (32 to 4096 bytes, not accessible by group or others).")
                .min_length(1)
                .max_length(MAX_PATH_BYTES)
        })
        .prop("mtls", |p| {
            p.describe("Mutual TLS for the admin listener. Needs `bind`.")
        })
        .prop("persistenceDir", |p| {
            p.describe("Directory for the last known good configuration and `audit.jsonl`. Required when `tenancy` is set.")
                .min_length(1)
                .max_length(MAX_PATH_BYTES)
        })
        .prop("historySize", |p| {
            p.describe("Revisions kept for rollback, 1 to 1000. Default 20.")
                .range(1, size(MAX_ADMIN_HISTORY))
        })
        .prop("maxBodyBytes", |p| {
            p.describe("Largest upload accepted, in bytes, 1 to 16,777,216. Default 1048576.")
                .range(1, MAX_ADMIN_BODY_BYTES)
        })
        .rule(exactly_one_of(&["bind", "unixSocket"], "set exactly one of bind and unixSocket"))
        .rule(if_then(set("unixSocket"), unset(&["mtls"]), "mTLS requires bind"))
}

fn admin_mtls() -> Def {
    def("AdminMtls")
        .describe("Mutual TLS of the admin listener: the server certificate, the CA of accepted clients, and who may do what.")
        .prop("certFile", |p| {
            p.describe("Server certificate chain of the admin listener.")
                .min_length(1)
                .max_length(MAX_PATH_BYTES)
        })
        .prop("keyFile", |p| {
            p.describe("Private key of the server certificate.")
                .min_length(1)
                .max_length(MAX_PATH_BYTES)
        })
        .prop("clientCaFile", |p| {
            p.describe("CA bundle that signs the accepted client certificates.")
                .min_length(1)
                .max_length(MAX_PATH_BYTES)
        })
        .prop("identities", |p| {
            p.describe("Client identities and their roles, at most 64. A valid certificate without an entry gets 403. At least one entry is required at start-up.")
                .max_items(MAX_ADMIN_IDENTITIES)
        })
}

fn admin_identity() -> Def {
    def("AdminIdentity")
        .describe("A client certificate subject and what it may do.")
        .prop("subject", |p| {
            p.describe("Matched exactly against the certificate's SAN entries, then its common name. 1 to 256 characters without whitespace.")
                .max_length(MAX_JWT_TEXT_BYTES)
                .pattern(NO_BLANKS, NO_BLANKS_MESSAGE)
        })
        .prop("role", |p| p.describe("`write` may change the configuration; `readOnly` may only read."))
        .prop("tenant", |p| {
            p.describe("Limits this identity to one tenant's slice. Needs the `tenancy` section.")
        })
}

fn admin_role() -> Def {
    def("AdminRole")
        .describe("`readOnly` may only read; `write` may also change the configuration.")
}

fn telemetry_config() -> Def {
    def("TelemetryConfig")
        .describe("Telemetry export.")
        .prop("otel", |p| {
            p.describe("OTLP/HTTP JSON trace export. Spans never carry headers, URLs or tokens.")
        })
}

// v02.rs validate_otel
fn otel_config() -> Def {
    def("OtelConfig")
        .describe("OTLP/HTTP JSON trace export to a collector.")
        .prop("enabled", |p| p.describe("Turn the export on. Default `false`."))
        .prop("endpoint", |p| {
            p.describe("Collector base URL, `http://` or `https://`, without credentials, query or fragment; `/v1/traces` is appended.")
                .max_length(MAX_URL_BYTES)
                .pattern(
                    r"^https?://[\x21-\x22\x24-\x3e\x40-\x7e]+$",
                    "Expected an http:// or https:// URL without a query or fragment.",
                )
        })
        .prop("samplingRatio", |p| {
            p.describe("Share of requests traced, 0 to 1. Default 0.01. A valid incoming `traceparent` keeps its trace id, but the client's sampled flag does not force sampling.")
                .range(0.0, 1.0)
        })
        .prop("queueSize", |p| {
            p.describe("Spans buffered for export, 1 to 65,536. Default 2048. A full queue drops spans and never blocks requests.")
                .within(&OTEL_QUEUE_SIZE)
        })
        .prop("timeoutMs", |p| {
            p.describe("Timeout of one export request, in milliseconds, 1 to 60,000. Default 3000.")
                .within(&OTEL_TIMEOUT_MS)
        })
}

// ---------------------------------------------------------------------------------------------
// Tenancy
// ---------------------------------------------------------------------------------------------

// tenancy/platform.rs validate_tenants, validate_grants
fn tenancy_config() -> Def {
    def("TenancyConfig")
        .describe("Delegated multi-tenancy: which tenants exist, what they may use, and the platform's own policy. Tenants share one process, so this is logical isolation only.")
        .prop("tenants", |p| {
            p.describe("The tenants, 1 to 256. Host claims of different tenants must not overlap.")
                .min_items(1)
                .max_items(MAX_TENANTS)
        })
        .prop("grants", |p| {
            p.describe("Permissions to use another owner's upstream, authored by the platform. At most 1024.")
                .max_items(MAX_GRANTS)
        })
        .prop("platform", |p| p.describe("Policy that applies to every tenant."))
        .prop("maxTenantLabels", |p| {
            p.describe("Most tenant label values kept in metrics, 1 to 256. Default 64. Further tenants share the `_overflow` series.")
                .range(size(MIN_TENANT_LABELS), size(MAX_TENANT_LABELS))
        })
        .prop("platformNamespaces", |p| {
            p.describe("Kubernetes namespaces that belong to the platform rather than to a tenant. Kubernetes only.")
        })
}

// tenancy/platform.rs validate_tenants
fn platform_policy() -> Def {
    def("PlatformPolicy")
        .describe("Rules the platform imposes on all tenants.")
        .prop("reserveInFlight", |p| {
            p.describe("In-flight requests that tenant traffic can never take, so the platform keeps working. At least 1 and below `limits.maxInFlight`. Default: 10% of `limits.maxInFlight`, minimum 1.")
                .min(1)
        })
        .prop("denyNetworks", |p| {
            p.describe("Networks (CIDR) tenants may never reach, with no opt-out. At most 256.")
                .max_items(MAX_TENANT_LIST_ENTRIES)
                .item_pattern(CIDR, CIDR_MESSAGE)
        })
        .prop("maxTenantRoutes", |p| {
            p.describe("Most routes all tenants may have together; positive. Default: only the global limit of 10,000 routes applies.")
                .min(1)
        })
}

// tenancy/platform.rs validate_tenants
fn tenant() -> Def {
    def("Tenant")
        .describe("A tenant: the hosts it owns, where it may attach, how much it may use and where its upstreams may point.")
        .prop("id", |p| {
            p.describe("Identifier: 1 to 32 characters, lowercase letters, digits and hyphens, starting and ending with a letter or digit. `platform`, `system`, `ferrum`, `default` and names starting `xn--` are reserved.")
                .max_length(MAX_TENANT_ID)
                .pattern(&tenant_id_pattern(), TENANT_ID_MESSAGE)
        })
        .prop("hosts", |p| {
            p.describe("Hosts the tenant owns: exact names, `*.suffix` wildcards or `*`. 1 to 256 entries. Claims of different tenants must not overlap, and a platform route cannot sit inside a claim.")
                .min_items(1)
                .max_items(MAX_TENANT_LIST_ENTRIES)
                .item_max_length(MAX_DNS_NAME_BYTES + 1)
                .item_pattern(&route_host_pattern(), "Expected a DNS name, *.suffix wildcard or *.")
        })
        .prop("listeners", |p| {
            p.describe("Platform listeners the tenant may attach routes and certificates to. At most 256. A listener with `tenant` set to this id is dedicated to it.")
                .max_items(MAX_TENANT_LIST_ENTRIES)
        })
        .prop("gateways", |p| {
            p.describe("Kubernetes Gateways the tenant owns, as `namespace/name`. At most 256.")
                .max_items(MAX_TENANT_LIST_ENTRIES)
                .item_pattern(r"^[^/]+/[\s\S]+$", "Expected namespace/name.")
        })
        .prop("assetDir", |p| {
            p.describe("Directory that confines the tenant's files (certificates, keys, CA and JWKS files). Default: `<persistenceDir>/tenants/<id>`. Must not equal or nest another tenant's.")
                .min_length(1)
        })
        .prop("tokenFile", |p| {
            p.describe("File with the tenant's admin bearer token, same rules as `admin.authTokenFile`. All tokens must differ.")
                .min_length(1)
        })
        .prop("budgets", |p| {
            p.describe("What the tenant may use. Every key has a default.")
        })
        .prop("destinations", |p| {
            p.describe("Where the tenant's upstreams and JWKS URLs may point (protection against server-side request forgery).")
        })
}

// tenancy/platform.rs validate_budgets
fn tenant_budgets() -> Def {
    def("TenantBudgets")
        .describe("Limits for one tenant. Counts are enforced when the tenant submits a slice; concurrency, WebSocket and rate limits at request time. Hard upper limits apply.")
        .prop("maxRoutes", |p| {
            p.describe("Routes the tenant may have, 1 to 10,000. Default 100. The sum over all tenants must fit the platform route pool.")
                .range(1, size(MAX_TENANT_ROUTES))
        })
        .prop("maxUpstreams", |p| {
            p.describe("Upstreams the tenant may have, 1 to 10,000. Default 20.")
                .range(1, size(MAX_TENANT_UPSTREAMS))
        })
        .prop("maxEndpoints", |p| {
            p.describe("Endpoints across the tenant's upstreams, 1 to 100,000. Default 200.")
                .range(1, size(MAX_TENANT_ENDPOINTS))
        })
        .prop("maxCertificates", |p| {
            p.describe("Certificates the tenant may serve, 0 to 64. Default 8. The sum on one listener plus the listener's own certificates must stay within 64.")
                .range(0, size(MAX_TENANT_CERTIFICATES.min(MAX_LISTENER_CERTIFICATES)))
        })
        .prop("maxConfigBytes", |p| {
            p.describe("Largest slice, in bytes, 1 to 1,048,576. Default 262144.")
                .range(1, size(MAX_TENANT_CONFIG_BYTES))
        })
        .prop("maxInFlight", |p| {
            p.describe("Requests the tenant may have in flight, 1 to 1,000,000 and at most `limits.maxInFlight` minus the platform reserve. Default 256; beyond it the tenant gets 429.")
                .range(1, size(MAX_TENANT_IN_FLIGHT))
        })
        .prop("maxWebsocketConnections", |p| {
            p.describe("Concurrent WebSocket connections, 0 to 1,000,000. Default 64. 0 forbids WebSocket routes.")
                .range(0, size(MAX_TENANT_WEBSOCKETS))
        })
        .prop("maxRateLimitKeys", |p| {
            p.describe("Rate-limit buckets the tenant's routes may track in total, 0 to 1,000,000. Default 50000.")
                .range(0, size(MAX_TENANT_RATE_LIMIT_KEYS))
        })
        .prop("maxJwksUrls", |p| {
            p.describe("JWKS URLs the tenant may use, 0 to 1,000. Default 0, which forbids `jwks.url`.")
                .range(0, size(MAX_TENANT_JWKS_URLS))
        })
        .prop("maxTimeoutMs", |p| {
            p.describe("Longest `timeoutMs` a tenant route may set, in milliseconds, 30,000 to 3,600,000. Default 60000.")
                .range(DEFAULT_ROUTE_TIMEOUT_MS, MAX_TENANT_TIMEOUT_MS)
        })
        .prop("maxWritesPerMinute", |p| {
            p.describe("Writes and validations the tenant may submit per minute, 1 to 6,000. Default 30.")
                .range(1, u64::from(MAX_TENANT_WRITES_PER_MINUTE))
        })
        .prop("rate", |p| {
            p.describe("Aggregate request rate of the tenant. Absent means no tenant-wide rate limit.")
        })
        .prop("maxConnections", |p| {
            p.describe("Connections across all of the tenant's dedicated listeners, at least 1 and at most `limits.maxConnections`. The tenant must own at least one dedicated listener. Absent means no tenant-wide cap.")
                .min(1)
        })
}

fn tenant_rate() -> Def {
    def("TenantRate")
        .describe("A tenant-wide token-bucket rate limit.")
        .prop("requestsPerSecond", |p| {
            p.describe("Sustained requests per second for the whole tenant. Positive.")
                .min(1)
        })
        .prop("burst", |p| {
            p.describe(
                "Requests the bucket can hold, so the tenant may send this many at once. Positive.",
            )
            .min(1)
        })
}

// tenancy/platform.rs validate_destinations; ferrum-tenancy destination.rs
fn destination_policy() -> Def {
    def("DestinationPolicy")
        .describe("Where a tenant's endpoints and JWKS fetches may connect. Addresses in the built-in deny list (loopback, link-local, metadata, multicast, reserved and similar) are refused unless opted out.")
        .prop("allowNetworks", |p| {
            p.describe("Networks (CIDR) the tenant's endpoints may use. Empty means the tenant may not define any endpoint. At most 256.")
                .max_items(MAX_TENANT_LIST_ENTRIES)
                .item_pattern(CIDR, CIDR_MESSAGE)
        })
        .prop("allowPorts", |p| {
            p.describe("Port ranges the tenant's endpoints may use, at most 256. Default: 80, 443 and 1024 to 65535.")
                .max_items(MAX_TENANT_LIST_ENTRIES)
        })
        .prop("allowDeniedNetworks", |p| {
            p.describe("Narrow networks (at most a /16 for IPv4, /48 for IPv6) the tenant may use although the built-in deny list refuses them. At most 256.")
                .max_items(MAX_TENANT_LIST_ENTRIES)
                .item_pattern(CIDR, CIDR_MESSAGE)
        })
        .prop("jwksHosts", |p| {
            p.describe("Exact DNS names a tenant's `jwks.url` may use. At most 256.")
                .max_items(MAX_TENANT_LIST_ENTRIES)
                .item_max_length(MAX_DNS_NAME_BYTES + 1)
                .item_pattern(&route_host_pattern(), "Expected an exact DNS name.")
        })
}

fn port_range() -> Def {
    def("PortRange")
        .describe("An inclusive range of ports.")
        .prop("from", |p| {
            p.describe("First port, from 1 up to `to`.").min(1)
        })
        .prop("to", |p| {
            p.describe("Last port, at most 65535 and not below `from`.")
                .min(1)
        })
}

// tenancy/platform.rs validate_grants
fn grant() -> Def {
    def("Grant")
        .describe("Lets one tenant (or the platform) share an upstream with another tenant. Authored by the platform; no self-grants.")
        .prop("owner", |p| {
            p.describe("Tenant id of the owner, or `platform` for a platform upstream.")
                .max_length(MAX_TENANT_ID)
                .pattern(&tenant_id_pattern(), TENANT_ID_MESSAGE)
        })
        .prop("kind", |p| p.describe("What is shared. Only `upstream` exists; certificates and secrets are never shareable."))
        .prop("name", |p| {
            p.describe("Local id of the upstream, or `*` for all of the owner's upstreams.")
                .pattern(&format!(r"^(?:\*|{})$", local_id_body()), "Expected a local id or *.")
        })
        .prop("to", |p| {
            p.describe("Tenant id that may use it.")
                .max_length(MAX_TENANT_ID)
                .pattern(&tenant_id_pattern(), TENANT_ID_MESSAGE)
        })
}

fn grant_kind() -> Def {
    def("GrantKind").describe("The kind of object a grant shares. Only upstreams can be shared.")
}
