//! Slice parsing, canonical bytes and the strip/split/reject helpers.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use ferrum_model::{
    API_VERSION, Config, ListenerCertificate, MAX_TENANT_CONFIG_BYTES, Route, Tenant,
    TenantCertificate, TenantSlice, Upstream,
};
use ferrum_tenancy::{is_local_id, qualify};

use crate::ConfigError;

type Result<T> = std::result::Result<T, ConfigError>;

fn tagged_error(config: &Config, message: &str) -> Result<()> {
    for (i, route) in config.routes.iter().enumerate() {
        if route.tenant.is_some() {
            return Err(ConfigError::new(format!("routes[{i}].tenant"), message));
        }
    }
    for (i, upstream) in config.upstreams.iter().enumerate() {
        if upstream.tenant.is_some() {
            return Err(ConfigError::new(format!("upstreams[{i}].tenant"), message));
        }
    }
    for (i, listener) in config.listeners.iter().enumerate() {
        let Some(tls) = &listener.tls else { continue };
        for (j, cert) in tls.certificates.iter().enumerate() {
            if cert.tenant.is_some() {
                return Err(ConfigError::new(
                    format!("listeners[{i}].tls.certificates[{j}].tenant"),
                    message,
                ));
            }
        }
    }
    Ok(())
}

/// Without a `tenancy` section no object may carry a tenant tag.
pub(crate) fn reject_tenant_fields(config: &Config) -> Result<()> {
    for (i, listener) in config.listeners.iter().enumerate() {
        if listener.tenant.is_some() {
            return Err(ConfigError::new(
                format!("listeners[{i}].tenant"),
                "dedicated listeners require the tenancy section",
            ));
        }
        if listener.max_connections.is_some() {
            return Err(ConfigError::new(
                format!("listeners[{i}].maxConnections"),
                "maxConnections requires a dedicated listener (tenant)",
            ));
        }
    }
    tagged_error(config, "tenant-owned objects require the tenancy section")
}

/// Admin platform path: tenant-tagged objects are refused.
pub fn reject_tenant_objects(config: &Config) -> Result<()> {
    tagged_error(config, "tenant-owned objects are not accepted here")
}

/// JSON or YAML, deny unknown fields, apiVersion checked, tags and dynamic upstreams refused.
pub fn parse_slice(bytes: &[u8]) -> Result<TenantSlice> {
    let slice: TenantSlice = crate::decode_yaml(bytes, MAX_TENANT_CONFIG_BYTES)?;
    if slice.api_version != API_VERSION {
        return Err(ConfigError::new(
            "apiVersion",
            format!("expected {API_VERSION}"),
        ));
    }
    for (i, route) in slice.routes.iter().enumerate() {
        if route.tenant.is_some() {
            return Err(ConfigError::new(
                format!("routes[{i}].tenant"),
                "the tenant tag is set by the platform",
            ));
        }
    }
    for (i, upstream) in slice.upstreams.iter().enumerate() {
        if upstream.tenant.is_some() {
            return Err(ConfigError::new(
                format!("upstreams[{i}].tenant"),
                "the tenant tag is set by the platform",
            ));
        }
        if upstream.dynamic {
            return Err(ConfigError::new(
                format!("upstreams[{i}].dynamic"),
                "dynamic upstreams are not available to tenants",
            ));
        }
    }
    Ok(slice)
}

/// Canonical bytes for `maxConfigBytes` and digests.
pub fn slice_canonical_bytes(slice: &TenantSlice) -> Vec<u8> {
    serde_json::to_vec(slice).unwrap_or_default()
}

/// Platform base: tenant objects stripped, `tenancy` kept.
pub fn strip_tenant_objects(config: &Config) -> Config {
    let mut base = config.clone();
    base.routes.retain(|r| r.tenant.is_none());
    base.upstreams.retain(|u| u.tenant.is_none());
    for listener in &mut base.listeners {
        if let Some(tls) = &mut listener.tls {
            tls.certificates.retain(|c| c.tenant.is_none());
        }
    }
    base
}

/// Path relative to the tenant asset directory (best effort; the composed form is absolute).
fn relativize(tenant: &Tenant, path: &Path) -> PathBuf {
    if let Some(dir) = &tenant.asset_dir
        && let Ok(rel) = path.strip_prefix(dir)
    {
        return rel.to_path_buf();
    }
    let parts: Vec<Component<'_>> = path.components().collect();
    if let Some(pos) = parts
        .iter()
        .rposition(|c| matches!(c, Component::Normal(n) if n.to_str() == Some(tenant.id.as_str())))
    {
        let rest: PathBuf = parts[pos + 1..].iter().collect();
        if !rest.as_os_str().is_empty() {
            return rest;
        }
    }
    path.file_name().map(PathBuf::from).unwrap_or_default()
}

/// Inverse of `compose` for accepted objects: local ids, slice-local references, relative files.
/// Certificate ids are not carried by the composed form, so they are recovered from the file stem.
pub fn split_tenant_objects(config: &Config) -> (Config, BTreeMap<String, TenantSlice>) {
    let base = strip_tenant_objects(config);
    let mut slices = BTreeMap::new();
    let Some(tenancy) = &config.tenancy else {
        return (base, slices);
    };
    let owner_of: BTreeMap<&str, Option<&str>> = config
        .upstreams
        .iter()
        .map(|u| (u.id.as_str(), u.tenant.as_deref()))
        .collect();
    for tenant in &tenancy.tenants {
        let t = tenant.id.as_str();
        let prefix = qualify(t, "");
        let local = |id: &str| id.strip_prefix(&prefix).unwrap_or(id).to_owned();
        let unref = |r: &str| -> String {
            match owner_of.get(r) {
                Some(Some(o)) if *o == t => local(r),
                Some(None) => format!("{}/{r}", ferrum_tenancy::PLATFORM_OWNER),
                _ => r.to_owned(),
            }
        };
        let mut slice = TenantSlice {
            api_version: API_VERSION.to_owned(),
            ..TenantSlice::default()
        };
        for route in config
            .routes
            .iter()
            .filter(|r| r.tenant.as_deref() == Some(t))
        {
            let mut r: Route = route.clone();
            r.id = local(&r.id);
            r.tenant = None;
            if !r.upstream.is_empty() {
                r.upstream = unref(&r.upstream);
            }
            for backend in &mut r.backends {
                if let Some(u) = &backend.upstream {
                    backend.upstream = Some(unref(u));
                }
            }
            if let Some(jwt) = r.auth.as_mut().and_then(|a| a.jwt.as_mut()) {
                if let Some(file) = jwt.jwks.as_mut().and_then(|j| j.file.as_mut()) {
                    *file = relativize(tenant, file);
                }
                if let Some(file) = &mut jwt.hmac_secret_file {
                    *file = relativize(tenant, file);
                }
            }
            slice.routes.push(r);
        }
        for upstream in config
            .upstreams
            .iter()
            .filter(|u| u.tenant.as_deref() == Some(t))
        {
            let mut u: Upstream = upstream.clone();
            u.id = local(&u.id);
            u.tenant = None;
            if let Some(ca) = &mut u.ca_file {
                *ca = relativize(tenant, ca);
            }
            slice.upstreams.push(u);
        }
        let mut certs: Vec<TenantCertificate> = Vec::new();
        for listener in &config.listeners {
            let Some(tls) = &listener.tls else { continue };
            for cert in tls
                .certificates
                .iter()
                .filter(|c| c.tenant.as_deref() == Some(t))
            {
                let cert_file = relativize(tenant, &cert.cert_file);
                let key_file = relativize(tenant, &cert.key_file);
                match certs.iter_mut().find(|c| {
                    c.cert_file == cert_file && c.key_file == key_file && c.hosts == cert.hosts
                }) {
                    Some(existing) => existing.listeners.push(listener.name.clone()),
                    None => {
                        let entry = cert_entry(&certs, cert, cert_file, key_file, &listener.name);
                        certs.push(entry);
                    }
                }
            }
        }
        slice.certificates = certs;
        if !slice.routes.is_empty() || !slice.upstreams.is_empty() || !slice.certificates.is_empty()
        {
            slices.insert(tenant.id.clone(), slice);
        }
    }
    (base, slices)
}

fn cert_entry(
    existing: &[TenantCertificate],
    cert: &ListenerCertificate,
    cert_file: PathBuf,
    key_file: PathBuf,
    listener: &str,
) -> TenantCertificate {
    let stem = cert_file
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| is_local_id(s))
        .map_or_else(|| format!("cert{}", existing.len() + 1), str::to_owned);
    let mut id = stem.clone();
    let mut n = 2;
    while existing.iter().any(|c| c.id == id) {
        id = format!("{stem}-{n}");
        n += 1;
    }
    TenantCertificate {
        id,
        cert_file,
        key_file,
        hosts: cert.hosts.clone(),
        listeners: vec![listener.to_owned()],
    }
}
