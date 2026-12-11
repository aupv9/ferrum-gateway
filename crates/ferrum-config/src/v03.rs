//! Validation of the v0.3 route fields (FR-16, design section 6.2).

use std::collections::HashSet;

use ferrum_model::{
    MAX_CORS_ENTRIES, MAX_CORS_MAX_AGE_SECS, MAX_DNS_LABEL_BYTES, MAX_DNS_NAME_BYTES,
    MAX_MIRROR_DENOMINATOR, MAX_ROUTE_MIRRORS, PathModifier, Route, RouteCors, dns_name,
    validate_route_path,
};

use crate::{
    ConfigError,
    v02::{MAX_HEADER_NAME_BYTES, MAX_HEADER_VALUE_BYTES, validate_header_value, validate_rules},
};

pub const MAX_MATCHES: usize = 16;
pub const MAX_BACKENDS: usize = 64;
pub const MAX_BACKEND_WEIGHT: u32 = 1_000_000;
pub const MAX_LABEL_BYTES: usize = 253;
/// Largest mirror `percent`.
pub(crate) const MAX_MIRROR_PERCENT: u32 = 100;

pub(crate) const METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
];
pub(crate) const REDIRECT_STATUSES: &[u16] = &[301, 302, 303, 307, 308];

type Result<T> = std::result::Result<T, ConfigError>;

fn err<T>(field: impl Into<String>, message: impl Into<String>) -> Result<T> {
    Err(ConfigError::new(field, message))
}

fn is_token(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HEADER_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Validate method, matches, order, label, the single action and rewrite/redirect.
/// `upstream_exists` answers whether an upstream id is configured.
pub(crate) fn validate_route(
    route: &Route,
    base: &str,
    upstream_exists: &dyn Fn(&str) -> bool,
) -> Result<()> {
    // Checked per route (not only when the whole index compiles) so the Kubernetes translator
    // rejects one route with a non-canonical path instead of the whole configuration.
    for (field, path) in [("path", &route.path), ("pathPrefix", &route.path_prefix)] {
        if let Some(path) = path {
            validate_route_path(path)
                .map_err(|message| ConfigError::new(format!("{base}.{field}"), message))?;
        }
    }
    if let Some(method) = &route.method
        && !METHODS.contains(&method.as_str())
    {
        return err(
            format!("{base}.method"),
            "expected an uppercase HTTP method token such as GET or POST",
        );
    }
    validate_matches(route, base)?;
    if let Some(label) = &route.label
        && (label.is_empty()
            || label.len() > MAX_LABEL_BYTES
            || label.chars().any(char::is_control))
    {
        return err(
            format!("{base}.label"),
            format!("expected 1 to {MAX_LABEL_BYTES} characters without control characters"),
        );
    }

    let has_upstream = !route.upstream.is_empty();
    let actions = usize::from(has_upstream)
        + usize::from(!route.backends.is_empty())
        + usize::from(route.redirect.is_some());
    if actions != 1 {
        return err(
            format!("{base}.upstream"),
            "specify exactly one of upstream, backends and redirect",
        );
    }
    if has_upstream && !upstream_exists(&route.upstream) {
        return err(format!("{base}.upstream"), "upstream does not exist");
    }
    validate_backends(route, base, upstream_exists)?;
    validate_backend_timeout(route, base)?;
    validate_mirrors(route, base, upstream_exists)?;
    if let Some(cors) = &route.cors {
        validate_cors(cors, &format!("{base}.cors"))?;
    }

    if let Some(redirect) = &route.redirect {
        let field = format!("{base}.redirect");
        if route.rewrite.is_some() {
            return err(
                format!("{base}.rewrite"),
                "rewrite cannot combine with redirect",
            );
        }
        if !REDIRECT_STATUSES.contains(&redirect.status_code) {
            return err(
                format!("{field}.statusCode"),
                "expected one of 301, 302, 303, 307, 308",
            );
        }
        if let Some(hostname) = &redirect.hostname {
            validate_hostname(hostname, &format!("{field}.hostname"))?;
        }
        if redirect.port == Some(0) {
            return err(format!("{field}.port"), "expected a nonzero port");
        }
        if let Some(path) = &redirect.path {
            validate_path_modifier(path, route, &format!("{field}.path"))?;
        }
    }
    if let Some(rewrite) = &route.rewrite {
        let field = format!("{base}.rewrite");
        if rewrite.hostname.is_none() && rewrite.path.is_none() {
            return err(field, "expected a hostname or a path");
        }
        if let Some(hostname) = &rewrite.hostname {
            validate_hostname(hostname, &format!("{field}.hostname"))?;
        }
        if let Some(path) = &rewrite.path {
            validate_path_modifier(path, route, &format!("{field}.path"))?;
        }
    }
    Ok(())
}

fn validate_hostname(value: &str, field: &str) -> Result<()> {
    if dns_name(value).is_none() || value.ends_with('.') {
        return err(field, "expected a valid DNS hostname");
    }
    Ok(())
}

fn validate_path_modifier(path: &PathModifier, route: &Route, field: &str) -> Result<()> {
    let value = match path {
        PathModifier::ReplaceFullPath { value } => value,
        PathModifier::ReplacePrefixMatch { value } => {
            if route.path_prefix.is_none() {
                return err(
                    format!("{field}.type"),
                    "replacePrefixMatch requires a route with pathPrefix",
                );
            }
            value
        }
    };
    validate_route_path(value)
        .map_err(|message| ConfigError::new(format!("{field}.value"), message))
}

fn validate_matches(route: &Route, base: &str) -> Result<()> {
    if route.header_matches.len() > MAX_MATCHES {
        return err(
            format!("{base}.headerMatches"),
            format!("expected at most {MAX_MATCHES} matches"),
        );
    }
    let mut names = HashSet::new();
    for (index, matcher) in route.header_matches.iter().enumerate() {
        let field = format!("{base}.headerMatches[{index}]");
        if !is_token(&matcher.name) {
            return err(format!("{field}.name"), "invalid header name");
        }
        if !names.insert(matcher.name.to_ascii_lowercase()) {
            return err(format!("{field}.name"), "duplicate header match");
        }
        validate_header_value(&matcher.value, &format!("{field}.value"))?;
    }
    if route.query_matches.len() > MAX_MATCHES {
        return err(
            format!("{base}.queryMatches"),
            format!("expected at most {MAX_MATCHES} matches"),
        );
    }
    let mut names = HashSet::new();
    for (index, matcher) in route.query_matches.iter().enumerate() {
        let field = format!("{base}.queryMatches[{index}]");
        if matcher.name.is_empty()
            || matcher.name.len() > MAX_HEADER_VALUE_BYTES
            || matcher.value.len() > MAX_HEADER_VALUE_BYTES
        {
            return err(
                format!("{field}.name"),
                format!("expected a name and a value of at most {MAX_HEADER_VALUE_BYTES} bytes"),
            );
        }
        if !names.insert(matcher.name.as_str()) {
            return err(format!("{field}.name"), "duplicate query match");
        }
    }
    Ok(())
}

fn validate_backends(
    route: &Route,
    base: &str,
    upstream_exists: &dyn Fn(&str) -> bool,
) -> Result<()> {
    if route.backends.len() > MAX_BACKENDS {
        return err(
            format!("{base}.backends"),
            format!("expected at most {MAX_BACKENDS} backends"),
        );
    }
    let mut total = 0u64;
    for (index, backend) in route.backends.iter().enumerate() {
        let field = format!("{base}.backends[{index}]");
        if let Some(upstream) = &backend.upstream
            && !upstream_exists(upstream)
        {
            return err(format!("{field}.upstream"), "upstream does not exist");
        }
        if backend.weight > MAX_BACKEND_WEIGHT {
            return err(
                format!("{field}.weight"),
                format!("expected between 0 and {MAX_BACKEND_WEIGHT}"),
            );
        }
        total += u64::from(backend.weight);
        if let Some(rules) = &backend.headers {
            validate_rules(rules, &format!("{field}.headers"))?;
        }
    }
    if !route.backends.is_empty() && total == 0 {
        return err(
            format!("{base}.backends"),
            "expected at least one backend with a positive weight",
        );
    }
    Ok(())
}

fn validate_backend_timeout(route: &Route, base: &str) -> Result<()> {
    let Some(backend) = route.backend_timeout_ms else {
        return Ok(());
    };
    if backend == 0 {
        return err(
            format!("{base}.backendTimeoutMs"),
            "expected a positive timeout",
        );
    }
    if route.redirect.is_some() {
        return err(
            format!("{base}.backendTimeoutMs"),
            "backendTimeoutMs cannot combine with redirect",
        );
    }
    // `timeoutMs: 0` has no end-to-end deadline to exceed.
    if route
        .timeout_ms
        .is_some_and(|total| total > 0 && backend > total)
    {
        return err(
            format!("{base}.backendTimeoutMs"),
            "backendTimeoutMs must not exceed timeoutMs",
        );
    }
    Ok(())
}

fn validate_mirrors(
    route: &Route,
    base: &str,
    upstream_exists: &dyn Fn(&str) -> bool,
) -> Result<()> {
    if route.mirrors.is_empty() {
        return Ok(());
    }
    if route.mirrors.len() > MAX_ROUTE_MIRRORS {
        return err(
            format!("{base}.mirrors"),
            format!("expected at most {MAX_ROUTE_MIRRORS} mirrors"),
        );
    }
    if route.redirect.is_some() {
        return err(
            format!("{base}.mirrors"),
            "mirrors cannot combine with redirect",
        );
    }
    for (index, mirror) in route.mirrors.iter().enumerate() {
        let field = format!("{base}.mirrors[{index}]");
        if !upstream_exists(&mirror.upstream) {
            return err(format!("{field}.upstream"), "upstream does not exist");
        }
        match (mirror.percent, &mirror.fraction) {
            (Some(_), Some(_)) => {
                return err(field, "percent and fraction are mutually exclusive");
            }
            (Some(percent), None) if percent > MAX_MIRROR_PERCENT => {
                return err(
                    format!("{field}.percent"),
                    format!("expected between 0 and {MAX_MIRROR_PERCENT}"),
                );
            }
            (None, Some(fraction)) => {
                if !(1..=MAX_MIRROR_DENOMINATOR).contains(&fraction.denominator) {
                    return err(
                        format!("{field}.fraction.denominator"),
                        format!("expected between 1 and {MAX_MIRROR_DENOMINATOR}"),
                    );
                }
                if fraction.numerator > fraction.denominator {
                    return err(
                        format!("{field}.fraction.numerator"),
                        "expected between 0 and the denominator",
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_cors(cors: &RouteCors, base: &str) -> Result<()> {
    if cors.allow_origins.is_empty() || cors.allow_origins.len() > MAX_CORS_ENTRIES {
        return err(
            format!("{base}.allowOrigins"),
            format!("expected 1 to {MAX_CORS_ENTRIES} origins"),
        );
    }
    for (index, origin) in cors.allow_origins.iter().enumerate() {
        if !valid_cors_origin(origin) {
            return err(
                format!("{base}.allowOrigins[{index}]"),
                "expected *, or http(s)://host[:port] where host is * or may start with *.",
            );
        }
    }
    if cors.allow_methods.len() > METHODS.len() {
        return err(
            format!("{base}.allowMethods"),
            format!("expected at most {} methods", METHODS.len()),
        );
    }
    for (index, method) in cors.allow_methods.iter().enumerate() {
        if method != "*" && !METHODS.contains(&method.as_str()) {
            return err(
                format!("{base}.allowMethods[{index}]"),
                "expected an uppercase HTTP method or *",
            );
        }
    }
    if cors.allow_methods.len() > 1 && cors.allow_methods.iter().any(|m| m == "*") {
        return err(
            format!("{base}.allowMethods"),
            "* cannot combine with other methods",
        );
    }
    for (name, list) in [
        ("allowHeaders", &cors.allow_headers),
        ("exposeHeaders", &cors.expose_headers),
    ] {
        if list.len() > MAX_CORS_ENTRIES {
            return err(
                format!("{base}.{name}"),
                format!("expected at most {MAX_CORS_ENTRIES} headers"),
            );
        }
        for (index, header) in list.iter().enumerate() {
            if header != "*" && !is_token(header) {
                return err(
                    format!("{base}.{name}[{index}]"),
                    "expected a header name or *",
                );
            }
        }
        if list.len() > 1 && list.iter().any(|h| h == "*") {
            return err(
                format!("{base}.{name}"),
                "* cannot combine with other headers",
            );
        }
    }
    if let Some(age) = cors.max_age
        && !(1..=MAX_CORS_MAX_AGE_SECS).contains(&age)
    {
        return err(
            format!("{base}.maxAge"),
            format!("expected between 1 and {MAX_CORS_MAX_AGE_SECS} seconds"),
        );
    }
    Ok(())
}

/// `*`, or `http|https://host[:port]`; host is `*`, a DNS name, or `*.` plus a DNS name.
fn valid_cors_origin(origin: &str) -> bool {
    if origin == "*" {
        return true;
    }
    let Some(rest) = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
    else {
        return false;
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    };
    if let Some(port) = port
        && (port.len() > 5
            || !port.bytes().all(|b| b.is_ascii_digit())
            || !port.parse::<u32>().is_ok_and(|v| (1..=65535).contains(&v)))
    {
        return false;
    }
    if host == "*" {
        return true;
    }
    let name = host.strip_prefix("*.").unwrap_or(host);
    !name.is_empty()
        && name.len() <= MAX_DNS_NAME_BYTES
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_DNS_LABEL_BYTES
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

#[cfg(test)]
mod tests {
    use super::valid_cors_origin;

    #[test]
    fn fr16_ext_cors_origin_rules() {
        for ok in [
            "*",
            "https://example.com",
            "http://example.com:8080",
            "https://*.example.com",
            "https://*",
            "http://localhost:3000",
        ] {
            assert!(valid_cors_origin(ok), "{ok}");
        }
        for bad in [
            "",
            "example.com",
            "ftp://example.com",
            "https://",
            "https://exa*mple.com",
            "https://*.*.example.com",
            "https://example.com/path",
            "https://example.com:0",
            "https://example.com:99999",
            "https://example.com:",
            "https://.example.com",
        ] {
            assert!(!valid_cors_origin(bad), "{bad}");
        }
    }
}
