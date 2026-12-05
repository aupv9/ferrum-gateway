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
