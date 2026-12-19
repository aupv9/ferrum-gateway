//! Multi-tenancy policy (v0.4 design section 2.3): a platform-owned ConfigMap (key `tenancy.yaml`,
//! a `TenancyConfig` document) loaded at boot and watched afterwards.
//!
//! * boot: an absent, unreadable or invalid document is fatal (exit 1): the controller never starts
//!   in a weaker mode than the platform asked for;
//! * later: an invalid, truncated or deleted document keeps the last good policy, is logged
//!   (field path only, never document content) and counted in
//!   `ferrum_controller_tenancy_policy_invalid_total`;
//! * every accepted change dirties all Gateways (`Events::policy`).

use std::sync::{Arc, Mutex};

use ferrum_model::{Config, Limits, TenancyConfig};
use k8s_openapi::api::core::v1::ConfigMap;
use serde::Deserialize;

use crate::health::Metrics;

/// ConfigMap key holding the policy.
pub const POLICY_KEY: &str = "tenancy.yaml";
/// Upper bound of the policy document (a ConfigMap is limited to 1 MiB by Kubernetes anyway).
pub const MAX_POLICY_BYTES: usize = 256 * 1024;

fn dns_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.as_bytes()[s.len() - 1].is_ascii_alphanumeric()
}

/// Parses and validates a policy document. Errors carry a field path or a short reason, never
/// content of the document.
pub fn parse_policy(text: &str) -> Result<TenancyConfig, String> {
    if text.len() > MAX_POLICY_BYTES {
        return Err(format!("{POLICY_KEY} exceeds {MAX_POLICY_BYTES} bytes"));
    }
    let options = serde_saphyr::options! {
        reject_unsupported_tags: true,
        strict_booleans: true,
        with_snippet: false,
    };
    let policy: TenancyConfig =
        serde_saphyr::with_deserializer_from_str_with_options(text, options, |d| {
            TenancyConfig::deserialize(d)
        })
        .map_err(|e| format!("{POLICY_KEY} is not a valid tenancy policy: {}", short(&e)))?;
    validate_policy(&policy)?;
    Ok(policy)
}

pub(crate) fn short(e: &serde_saphyr::Error) -> String {
    // Single line, bounded: the YAML error text names a field or a position, not a secret.
    e.to_string()
        .lines()
        .next()
        .unwrap_or("")
        .chars()
        .take(200)
        .collect()
}

/// Shared validation (ferrum-config's platform rules on a stand-in config with default limits,
/// which is exactly what the translator emits) plus the Kubernetes-only rules.
pub fn validate_policy(policy: &TenancyConfig) -> Result<(), String> {
    for (i, ns) in policy.platform_namespaces.iter().enumerate() {
        if !dns_label(ns) {
            return Err(format!(
                "platformNamespaces[{i}] is not a valid namespace name"
            ));
        }
    }
    if policy.platform_namespaces.len() > ferrum_model::MAX_TENANT_LIST_ENTRIES {
        return Err("platformNamespaces has too many entries".to_owned());
    }
    for (t, tenant) in policy.tenants.iter().enumerate() {
        if !tenant.listeners.is_empty() {
            return Err(format!(
                "tenants[{t}].listeners is not used in Kubernetes mode (use gateways)"
            ));
        }
        for (g, gw) in tenant.gateways.iter().enumerate() {
            let ok = gw
                .split_once('/')
                .is_some_and(|(ns, name)| dns_label(ns) && !name.is_empty() && name.len() <= 253);
            if !ok {
                return Err(format!("tenants[{t}].gateways[{g}] is not namespace/name"));
            }
        }
        if tenant.token_file.is_some() || tenant.asset_dir.is_some() {
            return Err(format!(
                "tenants[{t}].tokenFile and assetDir are not used in Kubernetes mode"
            ));
        }
    }
    let stand_in = Config {
        api_version: ferrum_model::API_VERSION.to_owned(),
        listeners: Vec::new(),
        routes: Vec::new(),
        upstreams: Vec::new(),
        limits: Limits::default(),
        admin: None,
        telemetry: None,
        tenancy: Some(policy.clone()),
        rate_limit_backend: None,
        distributed_rate_limits: Vec::new(),
    };
    ferrum_config::tenancy::validate_tenancy(&stand_in)
        .map_err(|e| format!("invalid tenancy policy: {e}"))?;
    Ok(())
}

/// Reads `tenancy.yaml` out of the ConfigMap and parses it.
pub fn policy_from_configmap(cm: &ConfigMap) -> Result<TenancyConfig, String> {
    let text = cm
        .data
        .as_ref()
        .and_then(|d| d.get(POLICY_KEY))
        .ok_or_else(|| format!("the ConfigMap has no {POLICY_KEY} key"))?;
    parse_policy(text)
}

/// The policy the reconcilers translate with. Cheap to read; replaced atomically.
pub struct PolicyHandle {
    current: Mutex<Arc<TenancyConfig>>,
    metrics: Arc<Metrics>,
}

impl PolicyHandle {
    pub fn new(initial: TenancyConfig, metrics: Arc<Metrics>) -> Self {
        metrics.set_tenancy_policy_loaded(true);
        Self {
            current: Mutex::new(Arc::new(initial)),
            metrics,
        }
    }

    pub fn current(&self) -> Arc<TenancyConfig> {
        self.current
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// An informer event for the policy ConfigMap. Returns true when the effective policy
    /// changed (the caller then dirties every Gateway). Invalid or deleted: last good is kept.
    pub fn apply(&self, cm: &ConfigMap, deleted: bool) -> bool {
        if deleted {
            tracing::error!(
                "the tenancy policy ConfigMap was deleted; keeping the last good policy"
            );
            self.metrics.inc_tenancy_policy_invalid();
            return false;
        }
        match policy_from_configmap(cm) {
            Ok(next) => {
                let mut cur = self.current.lock().unwrap_or_else(|p| p.into_inner());
                if **cur == next {
                    return false;
                }
                *cur = Arc::new(next);
                tracing::info!("tenancy policy updated");
                true
            }
            Err(e) => {
                tracing::error!(error = %e, "invalid tenancy policy; keeping the last good policy");
                self.metrics.inc_tenancy_policy_invalid();
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const GOOD: &str = "\
tenants:
  - id: acme
    hosts: ['acme.example.com', '*.acme.example.com']
    gateways: ['ferrum-system/shared']
    destinations:
      allowNetworks: ['10.0.0.0/8']
  - id: globex
    hosts: ['globex.example.com']
platformNamespaces: ['ferrum-system']
";

    fn cm(text: &str) -> ConfigMap {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "ferrum-tenancy", "namespace": "ferrum-system"},
            "data": {POLICY_KEY: text},
        }))
        .expect("configmap")
    }

    #[test]
    fn fr17_policy_document_parses_and_applies_defaults() {
        let p = parse_policy(GOOD).expect("good policy");
        assert_eq!(p.tenants.len(), 2);
        assert_eq!(p.platform_namespaces, vec!["ferrum-system"]);
        assert_eq!(p.tenants[1].budgets.max_routes, 100);
    }

    #[test]
    fn fr17_policy_rejects_unknown_fields_and_kubernetes_misuse() {
        for bad in [
            "tenants: []\n",
            "tenants: [{id: a, hosts: [a.example.com], bogus: 1}]\n",
            "tenants: [{id: platform, hosts: [a.example.com]}]\n",
            "tenants: [{id: a, hosts: []}]\n",
            "tenants: [{id: a, hosts: [a.example.com]}, {id: b, hosts: ['*.example.com']}]\n",
            "tenants: [{id: a, hosts: [a.example.com], listeners: [public]}]\n",
            "tenants: [{id: a, hosts: [a.example.com], gateways: [nogateway]}]\n",
            "tenants: [{id: a, hosts: [a.example.com], tokenFile: /x}]\n",
            "tenants: [{id: a, hosts: [a.example.com]}]\nplatformNamespaces: ['Bad_NS']\n",
            "not: [valid",
        ] {
            assert!(parse_policy(bad).is_err(), "{bad}");
        }
        let big = "x".repeat(MAX_POLICY_BYTES + 1);
        assert!(parse_policy(&big).is_err());
    }

    #[test]
    fn fr17_invalid_policy_error_never_echoes_document_content() {
        let e = parse_policy(
            "tenants: [{id: a, hosts: [a.example.com], tokenFile: /super-secret-path}]\n",
        )
        .expect_err("invalid");
        assert!(!e.contains("super-secret-path"), "{e}");
    }

    #[test]
    fn fr17_policy_handle_keeps_last_good_and_counts_invalid() {
        let metrics = Arc::new(Metrics::default());
        let handle = PolicyHandle::new(parse_policy(GOOD).expect("good"), metrics.clone());
        // identical document: no change
        assert!(!handle.apply(&cm(GOOD), false));
        // broken document: kept, counted
        assert!(!handle.apply(&cm("tenants: ["), false));
        assert_eq!(handle.current().tenants.len(), 2);
        // missing key: kept, counted
        let mut empty = cm(GOOD);
        empty.data = None;
        assert!(!handle.apply(&empty, false));
        // deletion: kept, counted
        assert!(!handle.apply(&cm(GOOD), true));
        let rendered = metrics.render();
        assert!(
            rendered.contains("ferrum_controller_tenancy_policy_invalid_total 3"),
            "{rendered}"
        );
        // a valid change is applied
        let changed = GOOD.replace("globex", "initech");
        assert!(handle.apply(&cm(&changed), false));
        assert_eq!(handle.current().tenants[1].id, "initech");
        assert!(rendered.contains("ferrum_controller_tenancy_policy_loaded 1"));
    }
}
