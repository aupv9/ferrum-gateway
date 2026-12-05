//! FR-17 / F-029: per-listener connection admission for tenant-dedicated listeners. The module
//! is compiled here directly; the integration agent wires it into `transport.rs` (see the
//! module documentation).

#[path = "../src/tenant_listener.rs"]
mod tenant_listener;

use std::sync::Arc;

use ferrum_model::Listener;
use tenant_listener::{ListenerAdmission, Refusal, TenantListeners};
use tokio::sync::Semaphore;

fn listeners() -> Vec<Listener> {
    let yaml = r#"
apiVersion: ferrum.io/v1alpha1
listeners:
  - {name: shared, bind: '127.0.0.1:18080', protocol: http}
  - {name: acme-web, bind: '127.0.0.1:18081', protocol: http, tenant: acme, maxConnections: 2}
  - {name: globex-web, bind: '127.0.0.1:18082', protocol: http, tenant: globex, maxConnections: 3}
  - {name: uncapped, bind: '127.0.0.1:18083', protocol: http, tenant: initech}
tenancy:
  tenants:
    - {id: acme, hosts: [acme.example.com], listeners: [acme-web]}
    - {id: globex, hosts: [globex.example.com], listeners: [globex-web]}
    - {id: initech, hosts: [initech.example.com], listeners: [uncapped]}
upstreams: []
routes: []
"#;
    ferrum_config::parse(yaml.as_bytes())
        .expect("config")
        .listeners
}

#[test]
fn fr17_listener_cap_is_enforced_per_listener_before_the_global_cap() {
    let global = Arc::new(Semaphore::new(100));
    let dedicated = TenantListeners::from_listeners(&listeners());
    let acme = dedicated.admission("acme-web", global.clone());
    let globex = dedicated.admission("globex-web", global.clone());
    let a1 = acme.try_admit().expect("1");
    let _a2 = acme.try_admit().expect("2");
    assert_eq!(acme.try_admit().unwrap_err(), Refusal::ListenerCap);
    // Acme's cap is acme's own: globex is unaffected and the global budget lost only 2.
    assert_eq!(global.available_permits(), 98);
    let _g: Vec<_> = (0..3)
        .map(|_| globex.try_admit().expect("globex"))
        .collect();
    assert_eq!(globex.try_admit().unwrap_err(), Refusal::ListenerCap);
    // Releasing a connection frees exactly one slot on acme's listener.
    drop(a1);
    assert!(acme.try_admit().is_ok());
}

#[test]
fn fr17_global_exhaustion_does_not_leak_the_listener_permit() {
    let global = Arc::new(Semaphore::new(1));
    let dedicated = TenantListeners::from_listeners(&listeners());
    let acme = dedicated.admission("acme-web", global.clone());
    let first = acme.try_admit().expect("first");
    assert_eq!(acme.try_admit().unwrap_err(), Refusal::Global);
    drop(first);
    // Both the global and the listener slot were returned; nothing was leaked by the refusal.
    assert!(acme.try_admit().is_ok());
    assert!(acme.try_admit().is_ok());
}

#[test]
fn fr17_listeners_without_a_cap_or_a_tenant_behave_as_before() {
    let global = Arc::new(Semaphore::new(5));
    let dedicated = TenantListeners::from_listeners(&listeners());
    for name in ["shared", "uncapped", "unknown"] {
        let admission = dedicated.admission(name, global.clone());
        let permits: Vec<_> = (0..5).map(|_| admission.try_admit().expect(name)).collect();
        assert_eq!(admission.try_admit().unwrap_err(), Refusal::Global);
        drop(permits);
    }
    let plain = ListenerAdmission::global_only(global.clone());
    assert!(plain.try_admit().is_ok());
}

#[test]
fn fr17_metrics_have_bounded_labels_and_a_tenant_sees_only_its_listeners() {
    let global = Arc::new(Semaphore::new(100));
    let dedicated = TenantListeners::from_listeners(&listeners());
    let acme = dedicated.admission("acme-web", global);
    let _held: Vec<_> = (0..2).map(|_| acme.try_admit().unwrap()).collect();
    let _ = acme.try_admit();
    let all = dedicated.render();
    assert!(all.contains("tenant_listener_connections{listener=\"acme-web\",tenant=\"acme\"} 2"));
    assert!(all.contains(
        "tenant_listener_connections_rejected_cap_total{listener=\"acme-web\",tenant=\"acme\"} 1"
    ));
    assert!(
        all.contains(
            "tenant_listener_connection_limit{listener=\"globex-web\",tenant=\"globex\"} 3"
        )
    );
    // Series count is bounded by the number of dedicated listeners, never by peers or requests.
    assert_eq!(
        all.lines()
            .filter(|l| l.starts_with("tenant_listener_connections{"))
            .count(),
        3
    );
    let own = dedicated.render_for_tenant("acme");
    assert!(own.contains("acme-web") && !own.contains("globex"));
    assert!(dedicated.render_for_tenant("nobody").is_empty());
    assert!(TenantListeners::from_listeners(&[]).render().is_empty());
}

fn config_with_budget() -> ferrum_model::Config {
    let yaml = r#"
apiVersion: ferrum.io/v1alpha1
listeners:
  - {name: shared, bind: '127.0.0.1:18080', protocol: http}
  - {name: acme-a, bind: '127.0.0.1:18081', protocol: http, tenant: acme, maxConnections: 3}
  - {name: acme-b, bind: '127.0.0.1:18082', protocol: http, tenant: acme, maxConnections: 3}
  - {name: globex-web, bind: '127.0.0.1:18083', protocol: http, tenant: globex}
tenancy:
  tenants:
    - {id: acme, hosts: [acme.example.com], listeners: [acme-a, acme-b], budgets: {maxConnections: 4}}
    - {id: globex, hosts: [globex.example.com], listeners: [globex-web]}
upstreams: []
routes: []
"#;
    ferrum_config::parse(yaml.as_bytes()).expect("config")
}

#[test]
fn fr17_tenant_budget_is_counted_across_all_dedicated_listeners() {
    let global = Arc::new(Semaphore::new(100));
    let dedicated = TenantListeners::from_config(&config_with_budget());
    let a = dedicated.admission("acme-a", global.clone());
    let b = dedicated.admission("acme-b", global.clone());
    let g = dedicated.admission("globex-web", global.clone());
    // Per-listener cap still applies (3 on acme-a) ...
    let a_held: Vec<_> = (0..3).map(|_| a.try_admit().expect("a")).collect();
    assert_eq!(a.try_admit().unwrap_err(), Refusal::ListenerCap);
    // ... and the tenant budget (4) is spent across both listeners: one more fits on acme-b.
    let b1 = b.try_admit().expect("b1");
    assert_eq!(b.try_admit().unwrap_err(), Refusal::TenantCap);
    // A refusal keeps no permit of an earlier level: only the 4 admitted ones are out.
    assert_eq!(global.available_permits(), 96);
    // Another tenant and a platform-only admission are unaffected.
    let _g: Vec<_> = (0..10).map(|_| g.try_admit().expect("globex")).collect();
    // Closing a connection anywhere frees the tenant budget.
    drop(b1);
    let b2 = b.try_admit().expect("b after free");
    drop(a_held);
    let _b3 = b.try_admit().expect("b3");
    let _b4 = b.try_admit().expect("b4");
    drop(b2);
    let m = dedicated.render();
    assert!(m.contains("tenant_connection_limit{tenant=\"acme\"} 4"));
    assert!(m.contains("tenant_connections{tenant=\"acme\"} 2"));
    assert!(m.contains("tenant_connections_rejected_total{tenant=\"acme\"} 1"));
    // A tenant without a budget has no tenant-level series; scoping hides other tenants.
    assert!(!m.contains("tenant_connections{tenant=\"globex\"}"));
    assert!(!dedicated.render_for_tenant("globex").contains("acme"));
    assert!(
        dedicated
            .render_for_tenant("acme")
            .contains("tenant_connections{")
    );
}

#[test]
fn fr17_tenant_budget_refusal_does_not_leak_when_global_refuses() {
    let global = Arc::new(Semaphore::new(1));
    let dedicated = TenantListeners::from_config(&config_with_budget());
    let a = dedicated.admission("acme-a", global);
    let first = a.try_admit().expect("first");
    assert_eq!(a.try_admit().unwrap_err(), Refusal::Global);
    drop(first);
    // Listener and tenant slots were both returned by the global refusal.
    let _x = a.try_admit().expect("x");
    assert!(
        dedicated
            .render()
            .contains("tenant_connections{tenant=\"acme\"} 1")
    );
}

#[test]
fn fr17_tenant_budget_reload_is_restart_required() {
    let base = config_with_budget();
    let dedicated = TenantListeners::from_config(&base);
    assert!(dedicated.check_reload(&base).is_ok());
    let mut changed = base.clone();
    changed.tenancy.as_mut().unwrap().tenants[0]
        .budgets
        .max_connections = Some(9);
    assert!(
        dedicated
            .check_reload(&changed)
            .unwrap_err()
            .contains("restart")
    );
    let mut removed = base.clone();
    removed.tenancy.as_mut().unwrap().tenants[0]
        .budgets
        .max_connections = None;
    assert!(dedicated.check_reload(&removed).is_err());
    let mut added = base.clone();
    added.tenancy.as_mut().unwrap().tenants[1]
        .budgets
        .max_connections = Some(2);
    assert!(dedicated.check_reload(&added).is_err());
    // Built without a configuration the guard is a no-op.
    assert!(
        TenantListeners::from_listeners(&base.listeners)
            .check_reload(&changed)
            .is_ok()
    );
}
