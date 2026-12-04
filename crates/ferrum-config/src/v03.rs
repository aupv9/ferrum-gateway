//! Validation of the v0.3 route fields (FR-16, design section 6.2).

use std::collections::HashSet;

use ferrum_model::{PathModifier, Route, dns_name, validate_route_path};

use crate::{
    ConfigError,
    v02::{MAX_HEADER_NAME_BYTES, MAX_HEADER_VALUE_BYTES, validate_header_value, validate_rules},
};

pub const MAX_MATCHES: usize = 16;
pub const MAX_BACKENDS: usize = 64;
pub const MAX_BACKEND_WEIGHT: u32 = 1_000_000;
pub const MAX_LABEL_BYTES: usize = 253;

const METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
];
const REDIRECT_STATUSES: &[u16] = &[301, 302, 303, 307, 308];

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
