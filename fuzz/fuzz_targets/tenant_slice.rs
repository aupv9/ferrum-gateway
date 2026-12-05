//! F-015/FR-17: tenant slice parse, compose (lenient and strict) and publish-time verify.
//! Input: up to three slices separated by 0x1E, assigned to tenants acme, globex and initech.
//! Properties: no panic; compose is deterministic; a composed config passes `verify_composed`.
#![no_main]
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::OnceLock;

use ferrum_config::tenancy::{
    ComposeContext, compose, parse_slice, slice_canonical_bytes, split_tenant_objects,
    verify_composed,
};
use ferrum_model::{Config, TenantSlice};
use libfuzzer_sys::fuzz_target;

const BASE: &str = r#"
apiVersion: ferrum.io/v1alpha1
listeners:
  - {name: web, bind: '127.0.0.1:18080', protocol: http}
  - {name: alt, bind: '127.0.0.1:18081', protocol: http}
tenancy:
  tenants:
    - id: acme
      hosts: ['acme.example.com', '*.acme.example.com']
      listeners: [web, alt]
      destinations: {allowNetworks: ['10.20.0.0/16']}
    - id: globex
      hosts: ['globex.example.com']
      listeners: [web]
      destinations: {allowNetworks: ['10.30.0.0/16'], jwksHosts: ['jwks.example.com']}
    - id: initech
      hosts: ['initech.example.com']
      listeners: [web]
upstreams:
  - {id: shared, endpoints: [{address: '10.0.9.1:8080', weight: 1}]}
routes:
  - {id: platform-health, listener: web, host: platform.example.com, pathPrefix: /healthz, upstream: shared}
"#;

fn base() -> &'static Config {
    static BASE_CONFIG: OnceLock<Config> = OnceLock::new();
    BASE_CONFIG.get_or_init(|| ferrum_config::parse(BASE.as_bytes()).expect("fixture base parses"))
}

fuzz_target!(|data: &[u8]| {
    let ids = ["acme", "globex", "initech"];
    let mut slices: BTreeMap<String, TenantSlice> = BTreeMap::new();
    for (id, part) in ids.iter().zip(data.splitn(3, |b| *b == 0x1E)) {
        if let Ok(slice) = parse_slice(part) {
            let canonical = slice_canonical_bytes(&slice);
            let reparsed = parse_slice(&canonical).expect("canonical bytes of an accepted slice parse");
            assert_eq!(reparsed, slice, "slice canonical round trip changed the slice");
            slices.insert((*id).to_owned(), slice);
        }
    }
    let reserved = ["127.0.0.1:18080".parse().unwrap(), "127.0.0.1:19090".parse().unwrap()];
    let root = Path::new("/nonexistent-ferrum-fuzz/tenants");
    for strict in [None, Some("acme"), Some("globex")] {
        let ctx = ComposeContext { asset_root: root, reserved: &reserved, strict_tenant: strict };
        let Ok(first) = compose(base(), &slices, &ctx) else { continue };
        let second = compose(base(), &slices, &ctx).expect("compose is deterministic");
        assert!(ferrum_fuzz::same_config(&first.config, &second.config), "compose is not deterministic");
        verify_composed(&first.config, &reserved).expect("a composed config must verify");
        let (_platform, split) = split_tenant_objects(&first.config);
        let _ = split.len();
        let _ = ferrum_admin::redact_config(&first.config);
    }
    for slice in slices.values() {
        let _ = ferrum_admin::redact_slice(slice);
    }
});
