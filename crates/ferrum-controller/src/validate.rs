//! Whole-config validation in the controller (design amendment: the controller must never write
//! a Secret that every data-plane pod would reject).
//!
//! The translator already validates every route in isolation. What only the whole config can
//! reveal (route precedence conflicts between routes of different tenants, listener binding
//! conflicts, route table compilation) is checked here with the real `ferrum_config::validate`,
//! the same function the pods run.
//!
//! TLS material is deliberately not read here: key bytes never touch the controller's disk.
//! Listener TLS is replaced by plain HTTP in the copy that is validated (and upstream `caFile`
//! references are dropped); certificate parsing and SNI checks remain the job of the translator
//! (which parses the Secret with the pods' own function) and of the pods.

use std::collections::{BTreeMap, BTreeSet};

use ferrum_gwapi::ObjectKey;
use ferrum_model::{Config, ListenerProtocol};

use crate::util::sanitize_message;

#[derive(Debug, PartialEq, Eq)]
pub struct Invalid {
    /// Sanitized, bounded error text (never contains key material).
    pub message: String,
    /// HTTPRoutes the error is attributable to: `routes[N]` of the compiled config, or the users
    /// of `upstreams[N]`.
    pub routes: BTreeSet<ObjectKey>,
}

/// The copy of `config` that can be validated without TLS material (see module docs).
fn without_tls(config: &Config) -> Config {
    let mut copy = config.clone();
    for l in &mut copy.listeners {
        if l.tls.take().is_some() {
            l.protocol = ListenerProtocol::Http;
        }
    }
    for u in &mut copy.upstreams {
        u.ca_file = None;
    }
    copy
}

/// The route objects that are invalid on their own, each with its first error, in one pass.
/// Errors between objects are only found by [`validate_config`], one at a time.
pub fn invalid_objects(config: &Config) -> BTreeMap<ObjectKey, String> {
    let mut out = BTreeMap::new();
    for (index, error) in ferrum_config::invalid_routes(&without_tls(config)) {
        if let Some(key) = config.routes.get(index).and_then(route_key) {
            out.entry(key)
                .or_insert_with(|| sanitize_message(&error.to_string(), 256));
        }
    }
    out
}

/// `Ok` when the pods would accept this config (modulo TLS file contents, see module docs).
pub fn validate_config(config: &Config) -> Result<(), Invalid> {
    let copy = without_tls(config);
    let Err(e) = ferrum_config::validate(&copy) else {
        return Ok(());
    };
    let mut routes = BTreeSet::new();
    if let Some(i) = index_in(e.field(), "upstreams[")
        && let Some(upstream) = config.upstreams.get(i)
    {
        let users = config
            .routes
            .iter()
            .filter(|r| upstream_ids(r).any(|id| id == upstream.id));
        routes.extend(users.filter_map(route_key));
    }
    if let Some(i) = index_in(e.field(), "routes[")
        && let Some(r) = config.routes.get(i)
        && let Some(k) = route_key(r)
    {
        routes.insert(k);
    }
    Err(Invalid {
        message: sanitize_message(&e.to_string(), 256),
        routes,
    })
}

/// `routes[12].pathPrefix`, `routes[` -> 12
fn index_in(field: &str, list: &str) -> Option<usize> {
    let rest = field.strip_prefix(list)?;
    rest[..rest.find(']')?].parse().ok()
}

/// Ids of the upstreams a compiled route uses (single upstream, weighted backends, mirrors).
pub fn upstream_ids(route: &ferrum_model::Route) -> impl Iterator<Item = &str> {
    std::iter::once(route.upstream.as_str())
        .chain(route.backends.iter().filter_map(|b| b.upstream.as_deref()))
        .chain(route.mirrors.iter().map(|m| m.upstream.as_str()))
        .filter(|id| !id.is_empty())
}

/// The HTTPRoute a compiled route came from. Ids are `<namespace>/<name>/r<rule>m<match>/...` (see
/// the translator); tenant-owned routes carry a `<tenant>/` prefix in delegated mode.
pub fn route_key(route: &ferrum_model::Route) -> Option<ObjectKey> {
    let id = route.id.as_str();
    let id = match route.tenant.as_deref() {
        Some(t) => id.strip_prefix(t).and_then(|r| r.strip_prefix('/'))?,
        None => id,
    };
    route_key_of_id(id)
}

fn route_key_of_id(id: &str) -> Option<ObjectKey> {
    let mut it = id.splitn(3, '/');
    let (ns, name) = (it.next()?, it.next()?);
    (!ns.is_empty() && !name.is_empty()).then(|| ObjectKey {
        namespace: ns.to_string(),
        name: name.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferrum_model::{Endpoint, Listener, Route, Upstream};

    fn base() -> Config {
        Config {
            api_version: "ferrum.io/v1alpha1".into(),
            listeners: vec![Listener {
                name: "p80".into(),
                bind: std::net::SocketAddr::from(([0, 0, 0, 0], 80)),
                protocol: ListenerProtocol::Http,
                tls: None,
                tenant: None,
                max_connections: None,
            }],
            routes: vec![],
            upstreams: vec![Upstream {
                id: "u".into(),
                endpoints: vec![Endpoint {
                    address: std::net::SocketAddr::from(([10, 0, 0, 1], 8080)),
                    weight: 1,
                }],
                ..Default::default()
            }],
            limits: Default::default(),
            admin: None,
            telemetry: None,
            tenancy: None,
            rate_limit_backend: None,
            distributed_rate_limits: Vec::new(),
        }
    }

    fn route(ns: &str, name: &str, host: &str, path: &str) -> Route {
        Route {
            id: format!("{ns}/{name}/r0m0/p80/{host}"),
            listener: "p80".into(),
            host: host.into(),
            path: Some(path.into()),
            upstream: "u".into(),
            ..Default::default()
        }
    }

    #[test]
    fn fr16_validate_accepts_a_sound_config() {
        let mut c = base();
        c.routes.push(route("a", "r1", "x.example.com", "/"));
        c.routes.push(route("b", "r2", "x.example.com", "/other"));
        assert_eq!(validate_config(&c), Ok(()));
    }

    #[test]
    fn fr16_validate_precedence_conflict_between_tenants_names_the_later_route() {
        let mut c = base();
        c.routes
            .push(route("tenant-a", "web", "x.example.com", "/api"));
        c.routes
            .push(route("tenant-b", "evil", "x.example.com", "/api"));
        let e = validate_config(&c).expect_err("conflict");
        assert!(e.message.contains("conflicts"), "{}", e.message);
        assert_eq!(
            e.routes.into_iter().collect::<Vec<_>>(),
            vec![ObjectKey {
                namespace: "tenant-b".into(),
                name: "evil".into()
            }]
        );
    }

    #[test]
    fn fr16_validate_unattributable_error_has_no_routes() {
        let mut c = base();
        c.listeners.push(c.listeners[0].clone()); // duplicate listener
        let e = validate_config(&c).expect_err("duplicate");
        assert!(e.routes.is_empty());
    }

    #[test]
    fn fr16_validate_does_not_read_tls_files() {
        let mut c = base();
        c.listeners[0].protocol = ListenerProtocol::Https;
        c.listeners[0].tls = Some(ferrum_model::ListenerTls {
            cert_file: Some("assets/does-not-exist".into()),
            key_file: Some("assets/does-not-exist".into()),
            certificates: vec![],
            strict_sni: false,
        });
        assert_eq!(validate_config(&c), Ok(()));
    }

    #[test]
    fn fr17_validate_attributes_tenant_qualified_routes_to_their_httproute() {
        let mut c = base();
        c.routes
            .push(route("tenant-a", "web", "x.example.com", "/api"));
        let mut evil = route("tenant-b", "evil", "x.example.com", "/api");
        evil.id = format!("globex/{}", evil.id);
        evil.tenant = Some("globex".into());
        c.routes.push(evil.clone());
        let e = validate_config(&c).expect_err("conflict");
        assert_eq!(
            e.routes.into_iter().collect::<Vec<_>>(),
            vec![ObjectKey {
                namespace: "tenant-b".into(),
                name: "evil".into()
            }]
        );
        assert_eq!(
            route_key(&evil),
            Some(ObjectKey {
                namespace: "tenant-b".into(),
                name: "evil".into()
            })
        );
        // a tag that does not prefix the id is not attributable (never a panic)
        let mut odd = evil;
        odd.tenant = Some("acme".into());
        assert_eq!(route_key(&odd), None);
    }
}
