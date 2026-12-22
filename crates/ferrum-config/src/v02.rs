//! Validation of the v0.2 config sections (FR-12..FR-15, TDD sections 7, 9, 10, 13).
//!
//! `validate_*` functions here are pure (no file access) so `ferrum check` works on a config
//! without its secrets. File-backed material is checked by [`validate_assets`].

use std::{collections::HashSet, net::SocketAddr, path::Path};

use ferrum_model::{
    AdminConfig, AdminIdentity, CircuitBreaker, Config, HeaderRules, HeaderTransforms, JwksConfig,
    JwtAuth, MAX_RETRY_ATTEMPTS, MAX_RETRY_BACKOFF_MS, MAX_RETRY_CODES, OtelConfig, RateLimit,
    RateLimitKey, RetryPolicy, Route, dns_name,
};

use crate::{ConfigError, MAX_PEM_BYTES, read_certificates, read_credentials, read_limited};

pub const MAX_HEADER_RULES: usize = 32;
pub const MAX_HEADER_NAME_BYTES: usize = 128;
pub const MAX_HEADER_VALUE_BYTES: usize = 4096;
pub const MAX_JWT_LIST: usize = 16;
pub const MAX_URL_BYTES: usize = 2048;
pub const MIN_SECRET_BYTES: usize = 32;
pub const MAX_SECRET_BYTES: usize = 4096;
pub const MAX_ADMIN_HISTORY: usize = 1000;

/// Headers whose manipulation would break framing or proxy semantics.
const FORBIDDEN_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

type Result<T> = std::result::Result<T, ConfigError>;

fn err<T>(field: impl Into<String>, message: impl Into<String>) -> Result<T> {
    Err(ConfigError::new(field, message))
}

pub(crate) fn validate_route(route: &Route, base: &str) -> Result<()> {
    if let Some(auth) = &route.auth
        && let Some(jwt) = &auth.jwt
    {
        validate_jwt_auth(jwt, &format!("{base}.auth.jwt"))?;
    }
    if let Some(limit) = &route.rate_limit {
        let has_jwt = route.auth.as_ref().is_some_and(|a| a.jwt.is_some());
        validate_rate_limit(limit, has_jwt, &format!("{base}.rateLimit"))?;
    }
    if let Some(headers) = &route.headers {
        validate_headers(headers, &format!("{base}.headers"))?;
    }
    if let Some(retry) = &route.retry {
        validate_retry(retry, &format!("{base}.retry"))?;
    }
    Ok(())
}

fn validate_text_list(values: &[String], field: &str, max_len: usize, require: bool) -> Result<()> {
    if (require && values.is_empty()) || values.len() > MAX_JWT_LIST {
        return err(field, format!("expected 1 to {MAX_JWT_LIST} entries"));
    }
    let mut seen = HashSet::new();
    for (index, value) in values.iter().enumerate() {
        if value.is_empty()
            || value.len() > max_len
            || value.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return err(
                format!("{field}[{index}]"),
                format!("expected 1 to {max_len} characters without whitespace"),
            );
        }
        if !seen.insert(value.as_str()) {
            return err(format!("{field}[{index}]"), "duplicate entry");
        }
    }
    Ok(())
}

/// The `auth.jwt` rules of [`crate::validate`] for one policy; errors are prefixed with `base`.
pub fn validate_jwt_auth(jwt: &JwtAuth, base: &str) -> Result<()> {
    validate_text_list(&jwt.issuers, &format!("{base}.issuers"), 256, true)?;
    validate_text_list(&jwt.audiences, &format!("{base}.audiences"), 256, true)?;
    validate_text_list(
        &jwt.required_claims,
        &format!("{base}.requiredClaims"),
        64,
        false,
    )?;
    let field = format!("{base}.algorithms");
    if jwt.algorithms.is_empty() {
        return err(field, "expected at least one algorithm");
    }
    let mut seen = HashSet::new();
    for (index, algorithm) in jwt.algorithms.iter().enumerate() {
        if !seen.insert(*algorithm) {
            return err(format!("{field}[{index}]"), "duplicate algorithm");
        }
    }
    let hmac = jwt.algorithms.iter().filter(|a| a.is_hmac()).count();
    let asymmetric = jwt.algorithms.len() - hmac;
    if hmac > 0 && asymmetric > 0 {
        // Mixing key types enables algorithm-confusion attacks.
        return err(
            field,
            "do not mix HS* with asymmetric algorithms on one route",
        );
    }
    match (&jwt.hmac_secret_file, hmac > 0) {
        (None, true) => {
            return err(
                format!("{base}.hmacSecretFile"),
                "HS* algorithms require hmacSecretFile",
            );
        }
        (Some(_), false) => {
            return err(
                format!("{base}.hmacSecretFile"),
                "hmacSecretFile requires an HS* algorithm",
            );
        }
        (Some(path), true) => validate_path(path, &format!("{base}.hmacSecretFile"))?,
        (None, false) => {}
    }
    if asymmetric > 0 && jwt.jwks.is_none() {
        return err(format!("{base}.jwks"), "asymmetric algorithms require jwks");
    }
    if hmac > 0 && jwt.jwks.is_some() {
        return err(
            format!("{base}.jwks"),
            "jwks is not used with HS* algorithms",
        );
    }
    if let Some(jwks) = &jwt.jwks {
        validate_jwks(jwks, &format!("{base}.jwks"))?;
    }
    if let Some(limit) = &jwt.pre_auth_rate_limit {
        let field = format!("{base}.preAuthRateLimit");
        range(
            u64::from(limit.requests_per_second),
            1,
            1_000_000,
            &format!("{field}.requestsPerSecond"),
        )?;
        range(
            u64::from(limit.burst),
            1,
            10_000_000,
            &format!("{field}.burst"),
        )?;
        range(
            limit.max_keys as u64,
            1,
            1_000_000,
            &format!("{field}.maxKeys"),
        )?;
    }
    if jwt.clock_skew_secs > 300 {
        return err(format!("{base}.clockSkewSecs"), "expected at most 300");
    }
    let source = format!("{base}.tokenSource");
    validate_header_name(&jwt.token_source.header, &format!("{source}.header"))?;
    let prefix = &jwt.token_source.prefix;
    if prefix.len() > 32 || prefix.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return err(
            format!("{source}.prefix"),
            "expected at most 32 characters without whitespace",
        );
    }
    Ok(())
}

fn validate_jwks(jwks: &JwksConfig, base: &str) -> Result<()> {
    if jwks.file.is_none() && jwks.url.is_none() {
        return err(base, "expected file and/or url");
    }
    if let Some(file) = &jwks.file {
        validate_path(file, &format!("{base}.file"))?;
    }
    if let Some(url) = &jwks.url {
        validate_url(url, &format!("{base}.url"), true)?;
    }
    range(
        jwks.refresh_interval_secs,
        10,
        86_400,
        &format!("{base}.refreshIntervalSecs"),
    )?;
    range(
        jwks.fetch_timeout_ms,
        1,
        30_000,
        &format!("{base}.fetchTimeoutMs"),
    )?;
    range(jwks.max_keys as u64, 1, 256, &format!("{base}.maxKeys"))?;
    if let Some(age) = jwks.max_key_age_secs {
        range(age, 60, 30 * 86_400, &format!("{base}.maxKeyAgeSecs"))?;
        if age < jwks.refresh_interval_secs {
            return err(
                format!("{base}.maxKeyAgeSecs"),
                "expected at least refreshIntervalSecs",
            );
        }
    }
    range(
        jwks.max_bytes as u64,
        1024,
        1_048_576,
        &format!("{base}.maxBytes"),
    )
}

fn validate_rate_limit(limit: &RateLimit, has_jwt: bool, base: &str) -> Result<()> {
    range(
        u64::from(limit.requests_per_second),
        1,
        1_000_000,
        &format!("{base}.requestsPerSecond"),
    )?;
    range(
        u64::from(limit.burst),
        1,
        10_000_000,
        &format!("{base}.burst"),
    )?;
    range(
        limit.max_keys as u64,
        1,
        1_000_000,
        &format!("{base}.maxKeys"),
    )?;
    match (limit.key, &limit.claim) {
        (RateLimitKey::JwtClaim, Some(name)) => {
            if !has_jwt {
                return err(
                    format!("{base}.key"),
                    "key jwtClaim requires auth.jwt on the route",
                );
            }
            if name.is_empty()
                || name.len() > 64
                || name.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return err(
                    format!("{base}.claim"),
                    "expected 1 to 64 characters without whitespace",
                );
            }
        }
        (RateLimitKey::JwtClaim, None) => {
            return err(
                format!("{base}.claim"),
                "key jwtClaim requires a claim name",
            );
        }
        (_, Some(_)) => return err(format!("{base}.claim"), "claim requires key: jwtClaim"),
        (_, None) => {}
    }
    match (limit.key, &limit.header) {
        (RateLimitKey::Header, Some(name)) => {
            validate_header_name(name, &format!("{base}.header"))?;
        }
        (RateLimitKey::Header, None) => {
            return err(
                format!("{base}.header"),
                "key header requires a header name",
            );
        }
        (_, Some(_)) => {
            return err(format!("{base}.header"), "header requires key: header");
        }
        (_, None) => {}
    }
    Ok(())
}

fn validate_headers(headers: &HeaderTransforms, base: &str) -> Result<()> {
    if let Some(rules) = &headers.request {
        validate_rules(rules, &format!("{base}.request"))?;
    }
    if let Some(rules) = &headers.response {
        validate_rules(rules, &format!("{base}.response"))?;
    }
    Ok(())
}

pub(crate) fn validate_rules(rules: &HeaderRules, base: &str) -> Result<()> {
    for (kind, len) in [
        ("set", rules.set.len()),
        ("add", rules.add.len()),
        ("remove", rules.remove.len()),
    ] {
        if len > MAX_HEADER_RULES {
            return err(
                format!("{base}.{kind}"),
                format!("expected at most {MAX_HEADER_RULES} entries"),
            );
        }
    }
    let mut set_names = HashSet::new();
    for (kind, entries) in [("set", &rules.set), ("add", &rules.add)] {
        for (index, entry) in entries.iter().enumerate() {
            let field = format!("{base}.{kind}[{index}]");
            validate_header_name(&entry.name, &format!("{field}.name"))?;
            validate_header_value(&entry.value, &format!("{field}.value"))?;
            if kind == "set" && !set_names.insert(entry.name.to_ascii_lowercase()) {
                return err(
                    format!("{field}.name"),
                    "header already set by this rule list",
                );
            }
        }
    }
    let mut removed = HashSet::new();
    for (index, name) in rules.remove.iter().enumerate() {
        let field = format!("{base}.remove[{index}]");
        validate_header_name(name, &field)?;
        let lower = name.to_ascii_lowercase();
        if !removed.insert(lower.clone()) {
            return err(field, "duplicate header");
        }
        let touched = rules
            .set
            .iter()
            .chain(&rules.add)
            .any(|entry| entry.name.eq_ignore_ascii_case(&lower));
        if touched {
            return err(field, "header is both removed and set/added");
        }
    }
    Ok(())
}

/// RFC 9110 token, within the length cap and not a framing/hop-by-hop header.
fn validate_header_name(name: &str, field: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_HEADER_NAME_BYTES {
        return err(
            field,
            format!("expected 1 to {MAX_HEADER_NAME_BYTES} bytes"),
        );
    }
    let token = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !token {
        return err(field, "invalid header name");
    }
    if FORBIDDEN_HEADERS
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
    {
        return err(
            field,
            "header is managed by the proxy and cannot be configured",
        );
    }
    Ok(())
}

pub(crate) fn validate_header_value(value: &str, field: &str) -> Result<()> {
    if value.len() > MAX_HEADER_VALUE_BYTES {
        return err(
            field,
            format!("expected at most {MAX_HEADER_VALUE_BYTES} bytes"),
        );
    }
    if !value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
    {
        return err(field, "expected visible ASCII without control characters");
    }
    Ok(())
}

fn validate_retry(retry: &RetryPolicy, base: &str) -> Result<()> {
    // Without `codes` the FR-08 limit of one extra attempt stands; `codes` opts in to more.
    let max_attempts = if retry.codes.is_empty() {
        1
    } else {
        u64::from(MAX_RETRY_ATTEMPTS)
    };
    range(
        u64::from(retry.max_extra_attempts),
        0,
        max_attempts,
        &format!("{base}.maxExtraAttempts"),
    )?;
    if retry.codes.len() > MAX_RETRY_CODES {
        return err(
            format!("{base}.codes"),
            format!("expected at most {MAX_RETRY_CODES} codes"),
        );
    }
    for (index, code) in retry.codes.iter().enumerate() {
        if !(400..=599).contains(code) || retry.codes[..index].contains(code) {
            return err(
                format!("{base}.codes[{index}]"),
                "expected a unique status code between 400 and 599",
            );
        }
    }
    if let Some(backoff) = retry.backoff_ms {
        range(
            backoff,
            1,
            MAX_RETRY_BACKOFF_MS,
            &format!("{base}.backoffMs"),
        )?;
    }
    range(
        u64::from(retry.min_retries_per_second),
        0,
        u64::from(ferrum_model::MAX_RETRY_FLOOR_PER_SECOND),
        &format!("{base}.minRetriesPerSecond"),
    )?;
    range(
        u64::from(retry.budget_percent),
        1,
        100,
        &format!("{base}.budgetPercent"),
    )
}

pub(crate) fn validate_circuit_breaker(breaker: &CircuitBreaker, base: &str) -> Result<()> {
    range(
        u64::from(breaker.failure_threshold),
        1,
        1_000,
        &format!("{base}.failureThreshold"),
    )?;
    range(
        breaker.open_duration_ms,
        100,
        3_600_000,
        &format!("{base}.openDurationMs"),
    )?;
    range(
        u64::from(breaker.half_open_max_probes),
        1,
        100,
        &format!("{base}.halfOpenMaxProbes"),
    )
}

pub(crate) fn validate_admin(config: &Config) -> Result<()> {
    let Some(admin) = &config.admin else {
        return Ok(());
    };
    let base = "admin";
    match (&admin.bind, &admin.unix_socket) {
        (None, None) => return err("admin.bind", "expected bind or unixSocket"),
        (Some(_), Some(_)) => return err("admin.unixSocket", "set only one of bind or unixSocket"),
        (Some(bind), None) => validate_admin_bind(config, admin, *bind)?,
        (None, Some(path)) => {
            validate_path(path, "admin.unixSocket")?;
            if !path.is_absolute() || path.file_name().is_none() {
                return err("admin.unixSocket", "expected an absolute socket path");
            }
            if admin.mtls.is_some() {
                return err("admin.mtls", "mTLS requires bind");
            }
        }
    }
    validate_path(&admin.auth_token_file, &format!("{base}.authTokenFile"))?;
    if let Some(mtls) = &admin.mtls {
        for (name, path) in [
            ("certFile", &mtls.cert_file),
            ("keyFile", &mtls.key_file),
            ("clientCaFile", &mtls.client_ca_file),
        ] {
            validate_path(path, &format!("{base}.mtls.{name}"))?;
        }
        validate_admin_identities(config, &mtls.identities, &format!("{base}.mtls.identities"))?;
    }
    if let Some(dir) = &admin.persistence_dir {
        validate_path(dir, &format!("{base}.persistenceDir"))?;
    }
    range(
        admin.history_size as u64,
        1,
        MAX_ADMIN_HISTORY as u64,
        "admin.historySize",
    )?;
    range(
        admin.max_body_bytes,
        1,
        16 * 1024 * 1024,
        "admin.maxBodyBytes",
    )
}

fn validate_admin_identities(
    config: &Config,
    identities: &[AdminIdentity],
    field: &str,
) -> Result<()> {
    if identities.len() > 64 {
        return err(field, "expected at most 64 identities");
    }
    let mut seen = HashSet::new();
    for (index, identity) in identities.iter().enumerate() {
        let subject = &identity.subject;
        if subject.is_empty()
            || subject.len() > 256
            || subject.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return err(
                format!("{field}[{index}].subject"),
                "expected 1 to 256 characters without whitespace",
            );
        }
        if !seen.insert(subject.as_str()) {
            return err(format!("{field}[{index}].subject"), "duplicate identity");
        }
        if let Some(tenant) = &identity.tenant {
            match &config.tenancy {
                None => {
                    return err(
                        format!("{field}[{index}].tenant"),
                        "tenant identities require the tenancy section",
                    );
                }
                Some(tenancy) if !tenancy.tenants.iter().any(|t| &t.id == tenant) => {
                    return err(format!("{field}[{index}].tenant"), "unknown tenant");
                }
                Some(_) => {}
            }
        }
    }
    Ok(())
}

fn validate_admin_bind(config: &Config, admin: &AdminConfig, bind: SocketAddr) -> Result<()> {
    if bind.port() == 0 {
        return err("admin.bind", "expected a nonzero port");
    }
    if !bind.ip().is_loopback() && admin.mtls.is_none() {
        return err(
            "admin.bind",
            "non-loopback admin requires mtls; use loopback or unixSocket",
        );
    }
    let conflicts = config.listeners.iter().any(|listener| {
        listener.bind.port() == bind.port()
            && (listener.bind.ip() == bind.ip()
                || listener.bind.ip().is_unspecified()
                || bind.ip().is_unspecified())
    });
    if conflicts {
        return err("admin.bind", "admin binding conflicts with a listener");
    }
    Ok(())
}

pub(crate) fn validate_telemetry(config: &Config) -> Result<()> {
    let Some(otel) = config.telemetry.as_ref().and_then(|t| t.otel.as_ref()) else {
        return Ok(());
    };
    validate_otel(otel, "telemetry.otel")
}

fn validate_otel(otel: &OtelConfig, base: &str) -> Result<()> {
    validate_url(&otel.endpoint, &format!("{base}.endpoint"), false)?;
    if !otel.sampling_ratio.is_finite() || !(0.0..=1.0).contains(&otel.sampling_ratio) {
        return err(
            format!("{base}.samplingRatio"),
            "expected a number between 0 and 1",
        );
    }
    range(
        otel.queue_size as u64,
        1,
        65_536,
        &format!("{base}.queueSize"),
    )?;
    range(otel.timeout_ms, 1, 60_000, &format!("{base}.timeoutMs"))
}

pub(crate) fn range(value: u64, min: u64, max: u64, field: &str) -> Result<()> {
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        err(field, format!("expected between {min} and {max}"))
    }
}

pub(crate) fn validate_path(path: &Path, field: &str) -> Result<()> {
    if path.as_os_str().is_empty() || path.as_os_str().len() > 4096 {
        return err(field, "expected a non-empty file path");
    }
    Ok(())
}

/// Validate an absolute http(s) URL: no userinfo, query or fragment; DNS name or IP host.
fn validate_url(url: &str, field: &str, https_only: bool) -> Result<()> {
    if url.len() > MAX_URL_BYTES || url.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return err(field, "expected a URL of visible ASCII characters");
    }
    let rest = if let Some(rest) = url.strip_prefix("https://") {
        rest
    } else if let (false, Some(rest)) = (https_only, url.strip_prefix("http://")) {
        rest
    } else if https_only {
        return err(field, "expected an https:// URL");
    } else {
        return err(field, "expected an http:// or https:// URL");
    };
    if rest.contains(['#', '?']) {
        return err(field, "URL must not contain a query or fragment");
    }
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    if authority.contains('@') {
        return err(field, "URL must not contain credentials");
    }
    if path.contains("..") || path.contains('\\') {
        return err(field, "URL path is not allowed");
    }
    let host = if let Some(ipv6) = authority.strip_prefix('[') {
        let Some((ip, tail)) = ipv6.split_once(']') else {
            return err(field, "invalid bracketed IPv6 host");
        };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return err(field, "invalid bracketed IPv6 host");
        }
        check_port(tail.strip_prefix(':'), tail.is_empty(), field)?;
        ip
    } else {
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        check_port(port, port.is_none(), field)?;
        if host.parse::<std::net::Ipv4Addr>().is_err() && dns_name(host).is_none() {
            return err(field, "invalid URL host");
        }
        host
    };
    if host.is_empty() {
        return err(field, "URL requires a host");
    }
    Ok(())
}

fn check_port(port: Option<&str>, absent_ok: bool, field: &str) -> Result<()> {
    match port {
        None if absent_ok => Ok(()),
        Some(port) if port.parse::<u16>().is_ok_and(|p| p != 0) => Ok(()),
        _ => err(field, "invalid URL port"),
    }
}

/// Check the files referenced by the v0.2 sections: JWKS files, HMAC secrets, admin token and
/// mTLS material, plus the FR-19 `rateLimitBackend` CA and credential files. Separate from
/// [`crate::validate`] so a config can be linted without secrets; call it before serving or
/// applying a config. Errors never echo file contents.
pub fn validate_assets(config: &Config) -> Result<()> {
    for (index, route) in config.routes.iter().enumerate() {
        let Some(jwt) = route.auth.as_ref().and_then(|a| a.jwt.as_ref()) else {
            continue;
        };
        let base = format!("routes[{index}].auth.jwt");
        if let Some(jwks) = &jwt.jwks
            && let Some(file) = &jwks.file
        {
            check_jwks_file(file, jwks, &format!("{base}.jwks.file"))?;
        }
        if let Some(path) = &jwt.hmac_secret_file {
            check_secret_file(path, &format!("{base}.hmacSecretFile"))?;
        }
    }
    if let Some(admin) = &config.admin {
        check_secret_file(&admin.auth_token_file, "admin.authTokenFile")?;
        if let Some(mtls) = &admin.mtls {
            read_credentials(&mtls.cert_file, &mtls.key_file, "admin.mtls")?;
            read_certificates(&mtls.client_ca_file, "admin.mtls.clientCaFile")?;
            if mtls.identities.is_empty() {
                return err(
                    "admin.mtls.identities",
                    "expected at least one client identity with a role (fail closed)",
                );
            }
        }
        if let Some(dir) = &admin.persistence_dir
            && dir.exists()
            && !dir.is_dir()
        {
            return err("admin.persistenceDir", "expected a directory");
        }
    }
    if let Some(backend) = &config.rate_limit_backend {
        crate::read_backend_files(backend)?;
    }
    crate::tenancy::validate_tenancy_assets(config)
}

pub(crate) fn check_jwks_file(path: &Path, jwks: &JwksConfig, field: &str) -> Result<()> {
    let bytes = read_limited(path, jwks.max_bytes.min(MAX_PEM_BYTES), field)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| ConfigError::new(field, "expected a JSON Web Key Set"))?;
    match value.get("keys").and_then(|keys| keys.as_array()) {
        Some(keys) if !keys.is_empty() && keys.len() <= jwks.max_keys => Ok(()),
        _ => err(
            field,
            format!("expected a \"keys\" array of 1 to {} keys", jwks.max_keys),
        ),
    }
}

pub(crate) fn check_secret_file(path: &Path, field: &str) -> Result<()> {
    let bytes = read_limited(path, MAX_SECRET_BYTES, field)?;
    let len = bytes.trim_ascii().len();
    if len < MIN_SECRET_BYTES {
        return err(
            field,
            format!("expected a secret of at least {MIN_SECRET_BYTES} bytes"),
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
        if mode & 0o077 != 0 {
            return err(
                field,
                "secret file must not be accessible by group or others (chmod 600)",
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse;

    const EXAMPLE: &str = include_str!("../../../config/examples/api-gateway.yaml");

    fn field(old: &str, new: &str) -> Option<String> {
        assert!(EXAMPLE.contains(old), "fixture drift: {old}");
        parse(EXAMPLE.replace(old, new).as_bytes())
            .err()
            .map(|e| e.field().to_owned())
    }

    // FR-13 review: rate-limit key from a verified JWT claim.
    #[test]
    fn fr13_review_jwt_claim_key_needs_a_claim_name_and_a_jwt_route() {
        let ok = "key: jwtClaim\n      claim: sub\n      maxKeys: 10000";
        assert_eq!(field("key: clientIp\n      maxKeys: 10000", ok), None);
        assert_eq!(
            field(
                "key: clientIp\n      maxKeys: 10000",
                "key: jwtClaim\n      maxKeys: 10000"
            ),
            Some("routes[0].rateLimit.claim".into())
        );
        assert_eq!(
            field(
                "key: clientIp\n      maxKeys: 10000",
                "key: jwtClaim\n      claim: 'a b'\n      maxKeys: 10000"
            ),
            Some("routes[0].rateLimit.claim".into())
        );
        assert_eq!(
            field(
                "key: clientIp\n      maxKeys: 10000",
                "key: clientIp\n      claim: sub\n      maxKeys: 10000"
            ),
            Some("routes[0].rateLimit.claim".into())
        );
        // The events route has no auth.jwt: a claim key there can never be satisfied.
        assert_eq!(
            field(
                "key: header\n      header: x-api-key",
                "key: jwtClaim\n      claim: sub"
            ),
            Some("routes[1].rateLimit.key".into())
        );
    }

    // FR-12 review: optional pre-auth limiter and JWKS max key age.
    #[test]
    fn fr12_review_pre_auth_limit_and_max_key_age_are_validated() {
        let pre = |body: &str| {
            field(
                "        clockSkewSecs: 60",
                &format!("        clockSkewSecs: 60\n        preAuthRateLimit:\n{body}"),
            )
        };
        assert_eq!(
            pre("          requestsPerSecond: 20\n          burst: 40"),
            None
        );
        assert_eq!(
            pre("          requestsPerSecond: 0\n          burst: 40"),
            Some("routes[0].auth.jwt.preAuthRateLimit.requestsPerSecond".into())
        );
        assert_eq!(
            pre("          requestsPerSecond: 5\n          burst: 0"),
            Some("routes[0].auth.jwt.preAuthRateLimit.burst".into())
        );
        let age = |n: u64| {
            field(
                "          maxBytes: 262144",
                &format!("          maxBytes: 262144\n          maxKeyAgeSecs: {n}"),
            )
        };
        assert_eq!(age(3600), None);
        assert_eq!(age(300), None, "equal to the refresh interval is allowed");
        assert_eq!(
            age(120),
            Some("routes[0].auth.jwt.jwks.maxKeyAgeSecs".into())
        );
        assert_eq!(
            age(30),
            Some("routes[0].auth.jwt.jwks.maxKeyAgeSecs".into())
        );
        assert_eq!(
            age(100 * 86_400),
            Some("routes[0].auth.jwt.jwks.maxKeyAgeSecs".into())
        );
    }

    // TDD section 9 review: identities of the admin mTLS section.
    #[test]
    fn admin_review_identities_are_validated() {
        let mtls = |ids: &str| {
            let text = EXAMPLE.replace(
                "bind: '127.0.0.1:9901'",
                &format!("bind: '10.0.0.5:9901'\n  mtls:\n    certFile: a.pem\n    keyFile: a.key\n    clientCaFile: ca.pem\n{ids}"),
            );
            parse(text.as_bytes()).err().map(|e| e.field().to_owned())
        };
        assert_eq!(
            mtls(
                "    identities:\n      - {subject: ops, role: write}\n      - {subject: 'spiffe://x/y', role: readOnly}"
            ),
            None
        );
        assert_eq!(
            mtls(
                "    identities:\n      - {subject: ops, role: write}\n      - {subject: ops, role: readOnly}"
            ),
            Some("admin.mtls.identities[1].subject".into())
        );
        assert_eq!(
            mtls("    identities:\n      - {subject: '', role: write}"),
            Some("admin.mtls.identities[0].subject".into())
        );
        assert!(mtls("    identities:\n      - {subject: ops, role: root}").is_some());
        // Empty identities parse (the unix-socket and loopback shapes stay valid) but
        // validate_assets refuses them: see the integration test below.
        assert_eq!(mtls(""), None);
    }

    #[test]
    fn admin_review_mtls_without_identities_fails_asset_validation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, content: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, content).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            path
        };
        let token = write("token", &"t".repeat(40));
        // A throwaway certificate and key are needed for the file checks to pass first.
        let (cert, key) = self_signed();
        let cert_path = write("cert.pem", &cert);
        let key_path = write("cert.key", &key);
        let mut config = crate::parse(
            br#"{"apiVersion":"ferrum.io/v1alpha1","listeners":[{"name":"l","bind":"127.0.0.1:8080","protocol":"http"}],"routes":[],"upstreams":[]}"#,
        )
        .unwrap();
        config.admin = Some(ferrum_model::AdminConfig {
            bind: Some("127.0.0.1:9901".parse().unwrap()),
            unix_socket: None,
            auth_token_file: token,
            mtls: Some(ferrum_model::AdminMtls {
                cert_file: cert_path.clone(),
                key_file: key_path,
                client_ca_file: cert_path,
                identities: vec![],
            }),
            persistence_dir: None,
            history_size: 5,
            max_body_bytes: 1024,
        });
        let error = validate_assets(&config).unwrap_err();
        assert_eq!(error.field(), "admin.mtls.identities");
        config
            .admin
            .as_mut()
            .unwrap()
            .mtls
            .as_mut()
            .unwrap()
            .identities = vec![AdminIdentity {
            subject: "ops".into(),
            role: ferrum_model::AdminRole::Write,
            tenant: None,
        }];
        validate_assets(&config).unwrap();
    }

    fn self_signed() -> (String, String) {
        use openssl::{
            asn1::Asn1Time,
            hash::MessageDigest,
            pkey::PKey,
            rsa::Rsa,
            x509::{X509, X509NameBuilder},
        };
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "t").unwrap();
        let name = name.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(2).unwrap())
            .unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = b.build();
        (
            String::from_utf8(cert.to_pem().unwrap()).unwrap(),
            String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap(),
        )
    }
}
