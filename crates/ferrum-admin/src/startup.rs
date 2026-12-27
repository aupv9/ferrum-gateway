//! Reconciles persisted state with the configuration file at start-up.
//!
//! The persisted state wins over the file, except for the settings the process reads once at
//! start: every reload that changes one of them is refused with "restart the process", so a
//! restart has to take them from the file. They are the `admin` section, the listener set with
//! each listener's bind, protocol, dedicated tenant and connection cap, `limits.maxInFlight`,
//! `limits.maxConnections` and the tenant connection budgets.

use std::collections::BTreeSet;

use ferrum_model::{Config, Listener};

/// What [`take_restart_only`] did to a recovered configuration.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Taken {
    /// The served configuration differs from the persisted one (the `admin` section, which is
    /// not part of what the data plane serves, does not count).
    pub changed: bool,
    /// Recovered routes that no listener of the file can carry; they were left out.
    pub dropped_routes: Vec<String>,
}

fn same_shape(a: &Listener, b: &Listener) -> bool {
    a.name == b.name
        && a.bind == b.bind
        && a.protocol == b.protocol
        && a.tenant == b.tenant
        && a.max_connections == b.max_connections
}

fn tenant_connections(config: &Config, id: &str) -> Option<usize> {
    let tenancy = config.tenancy.as_ref()?;
    let tenant = tenancy.tenants.iter().find(|t| t.id == id)?;
    tenant.budgets.max_connections
}

/// Replace the restart-only settings of `recovered` with those of `file`.
///
/// Everything that reloads live stays as persisted, including the certificates of a listener
/// that both sides have. A new listener, and one whose protocol changed, is taken whole.
pub(crate) fn take_restart_only(recovered: &mut Config, file: &Config) -> Taken {
    recovered.admin.clone_from(&file.admin);

    let budgets_differ = recovered.tenancy.as_ref().is_some_and(|tenancy| {
        tenancy
            .tenants
            .iter()
            .any(|t| t.budgets.max_connections != tenant_connections(file, &t.id))
    });
    let same_listeners = recovered.listeners.len() == file.listeners.len()
        && file
            .listeners
            .iter()
            .all(|wanted| recovered.listeners.iter().any(|l| same_shape(l, wanted)));
    if same_listeners
        && !budgets_differ
        && recovered.limits.max_in_flight == file.limits.max_in_flight
        && recovered.limits.max_connections == file.limits.max_connections
    {
        return Taken::default();
    }

    recovered.limits.max_in_flight = file.limits.max_in_flight;
    recovered.limits.max_connections = file.limits.max_connections;
    let persisted = std::mem::take(&mut recovered.listeners);
    recovered.listeners = file
        .listeners
        .iter()
        .map(|wanted| {
            let mut listener = wanted.clone();
            if let Some(old) = persisted
                .iter()
                .find(|l| l.name == wanted.name && l.protocol == wanted.protocol)
            {
                listener.tls.clone_from(&old.tls);
            }
            listener
        })
        .collect();
    adapt_tenants(recovered, file);

    let listeners = &recovered.listeners;
    let mut dropped_routes = Vec::new();
    recovered.routes.retain(|route| {
        let carried = listeners
            .iter()
            .any(|l| l.name == route.listener && (l.tenant.is_none() || l.tenant == route.tenant));
        if !carried {
            dropped_routes.push(route.id.clone());
        }
        carried
    });
    if !dropped_routes.is_empty() {
        let gone: BTreeSet<&str> = dropped_routes.iter().map(String::as_str).collect();
        recovered.distributed_rate_limits.retain_mut(|limit| {
            let before = limit.routes.len();
            limit.routes.retain(|id| !gone.contains(id.as_str()));
            before == limit.routes.len() || !limit.routes.is_empty()
        });
    }
    Taken {
        changed: true,
        dropped_routes,
    }
}

/// Keep the tenancy section consistent with the listeners just taken from the file: connection
/// budgets come from the file, and so do the owners of dedicated listeners.
fn adapt_tenants(recovered: &mut Config, file: &Config) {
    let listeners = &recovered.listeners;
    let Some(tenancy) = recovered.tenancy.as_mut() else {
        return;
    };
    for owner in listeners.iter().filter_map(|l| l.tenant.as_deref()) {
        if !tenancy.tenants.iter().any(|t| t.id == owner)
            && let Some(tenant) = file
                .tenancy
                .iter()
                .flat_map(|t| &t.tenants)
                .find(|t| t.id == owner)
        {
            tenancy.tenants.push(tenant.clone());
        }
    }
    for tenant in &mut tenancy.tenants {
        tenant.budgets.max_connections = tenant_connections(file, &tenant.id);
        let kubernetes = tenant.listeners.is_empty() && !tenant.gateways.is_empty();
        tenant.listeners.retain(|name| {
            listeners.iter().any(|l| {
                l.name == *name && l.tenant.as_ref().is_none_or(|owner| *owner == tenant.id)
            })
        });
        for listener in listeners {
            if !kubernetes
                && listener.tenant.as_ref() == Some(&tenant.id)
                && !tenant.listeners.contains(&listener.name)
            {
                tenant.listeners.push(listener.name.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn config(value: Value) -> Config {
        serde_json::from_value(value).expect("config")
    }

    fn base(listeners: Value, routes: Value) -> Config {
        config(json!({
            "apiVersion": "ferrum.io/v1alpha1",
            "listeners": listeners,
            "routes": routes,
            "upstreams": [{"id": "u", "endpoints": [{"address": "10.0.0.1:80", "weight": 1}]}],
        }))
    }

    fn route(id: &str, listener: &str) -> Value {
        json!({"id": id, "listener": listener, "host": "*", "pathPrefix": "/", "upstream": "u"})
    }

    #[test]
    fn fr14_an_equal_listener_set_leaves_the_recovered_state_alone() {
        let web = json!({"name": "web", "bind": "127.0.0.1:8080", "protocol": "http"});
        let mut recovered = base(json!([web]), json!([route("api", "web")]));
        let file = base(json!([web]), json!([route("from-file", "web")]));
        let before = recovered.clone();
        assert_eq!(take_restart_only(&mut recovered, &file), Taken::default());
        assert_eq!(
            ferrum_config::config_digest(&recovered),
            ferrum_config::config_digest(&before)
        );
    }

    #[test]
    fn fr14_listeners_and_process_limits_come_from_the_file() {
        let mut recovered = base(
            json!([
                {"name": "web", "bind": "127.0.0.1:8080", "protocol": "http"},
                {"name": "tls", "bind": "127.0.0.1:8443", "protocol": "https",
                 "tls": {"certFile": "/api.pem", "keyFile": "/api.key"}},
                {"name": "old", "bind": "127.0.0.1:8081", "protocol": "http"},
            ]),
            json!([route("a", "web"), route("b", "old"), route("c", "tls")]),
        );
        recovered.limits.max_body_bytes = 77;
        recovered.distributed_rate_limits = serde_json::from_value(json!([
            {"id": "gone", "requestsPerSecond": 5, "burst": 5, "generation": 1,
             "failureMode": "open", "routes": ["b"]},
            {"id": "kept", "requestsPerSecond": 5, "burst": 5, "generation": 1,
             "failureMode": "open", "routes": ["a", "b"]},
        ]))
        .expect("limits");
        let mut file = base(
            json!([
                {"name": "web", "bind": "127.0.0.1:9090", "protocol": "http"},
                {"name": "tls", "bind": "127.0.0.1:8443", "protocol": "https",
                 "tls": {"certFile": "/file.pem", "keyFile": "/file.key"}},
                {"name": "new", "bind": "127.0.0.1:8082", "protocol": "http"},
            ]),
            json!([]),
        );
        file.limits.max_in_flight = 123;
        file.limits.max_connections = 456;

        let taken = take_restart_only(&mut recovered, &file);
        assert!(taken.changed);
        assert_eq!(taken.dropped_routes, ["b"]);
        let names: Vec<_> = recovered
            .listeners
            .iter()
            .map(|l| (l.name.as_str(), l.bind.port()))
            .collect();
        assert_eq!(names, [("web", 9090), ("tls", 8443), ("new", 8082)]);
        // Certificates reload live, so the persisted ones stay.
        let tls = recovered.listeners[1].tls.as_ref().expect("tls");
        assert_eq!(tls.cert_file.as_deref(), Some("/api.pem".as_ref()));
        let ids: Vec<_> = recovered.routes.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["a", "c"]);
        assert_eq!(recovered.limits.max_in_flight, 123);
        assert_eq!(recovered.limits.max_connections, 456);
        assert_eq!(recovered.limits.max_body_bytes, 77, "reloads live");
        let limits: Vec<_> = recovered
            .distributed_rate_limits
            .iter()
            .map(|l| (l.id.as_str(), l.routes.len()))
            .collect();
        assert_eq!(limits, [("kept", 1)]);
    }

    #[test]
    fn fr17_tenants_follow_the_listeners_of_the_file() {
        let tenancy = |acme: Value| {
            json!({"tenants": [acme, {"id": "globex", "hosts": ["globex.example.com"],
                                      "listeners": ["web", "side"]}]})
        };
        let mut recovered = base(
            json!([{"name": "web", "bind": "127.0.0.1:8080", "protocol": "http"},
                   {"name": "side", "bind": "127.0.0.1:8081", "protocol": "http"}]),
            json!([]),
        );
        recovered.tenancy = serde_json::from_value(tenancy(
            json!({"id": "acme", "hosts": ["acme.example.com"], "listeners": ["web"]}),
        ))
        .expect("tenancy");
        let mut file = base(
            json!([{"name": "web", "bind": "127.0.0.1:8080", "protocol": "http"},
                   {"name": "side", "bind": "127.0.0.1:8081", "protocol": "http",
                    "tenant": "acme", "maxConnections": 10}]),
            json!([]),
        );
        file.tenancy = serde_json::from_value(tenancy(
            json!({"id": "acme", "hosts": ["acme.example.com"], "listeners": ["side"],
                   "budgets": {"maxConnections": 20}}),
        ))
        .expect("tenancy");

        assert!(take_restart_only(&mut recovered, &file).changed);
        let tenants = &recovered.tenancy.as_ref().expect("tenancy").tenants;
        assert_eq!(tenants[0].listeners, ["web", "side"]);
        assert_eq!(tenants[0].budgets.max_connections, Some(20));
        assert_eq!(tenants[1].listeners, ["web"], "side now belongs to acme");
        // A changed budget alone is restart-only too.
        file.tenancy.as_mut().expect("tenancy").tenants[0]
            .budgets
            .max_connections = Some(15);
        assert!(take_restart_only(&mut recovered, &file).changed);
        assert!(!take_restart_only(&mut recovered, &file).changed);
    }
}
