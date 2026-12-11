//! Canonical text of configuration documents, so that two documents that mean the same print the same.
//!
//! A document is decoded into its model type and serialized back: keys come out in declaration order (`apiVersion`,
//! `listeners`, `routes`, ...), defaults are filled in, and empty optional parts are left out, exactly as the server
//! stores them. A document this client's model cannot decode (a newer server's field) is printed as plain JSON data
//! instead, with sorted keys; both sides of a diff then use that form.

use ferrum_config::redact::{redact_config, redact_slice};
use ferrum_model::{Config, TenantSlice};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::error::ClientError;

/// Which document a text holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A gateway (platform) configuration.
    Config,
    /// A tenant slice.
    Slice,
}

/// A document ready to be compared or printed.
#[derive(Clone, Debug, PartialEq)]
pub struct Canonical {
    /// The redacted document as JSON data.
    pub value: Value,
    /// Whether redaction changed the document: then two documents can look equal while their secrets differ.
    pub redacted: bool,
}

/// Decodes a local file with the gateway's own strict decoder and redacts it as `GET` does.
pub fn local(kind: Kind, bytes: &[u8]) -> Result<Canonical, ClientError> {
    let invalid = |e: ferrum_config::ConfigError| {
        ClientError::Invalid(format!("{}: {}", e.field(), e.message()))
    };
    match kind {
        Kind::Config => {
            let config = ferrum_config::decode(bytes).map_err(invalid)?;
            let plain =
                serde_json::to_value(&config).map_err(|e| ClientError::Invalid(e.to_string()))?;
            let value = redact_config(&config);
            Ok(Canonical {
                redacted: value != plain,
                value,
            })
        }
        Kind::Slice => {
            let slice = ferrum_config::tenancy::parse_slice(bytes).map_err(invalid)?;
            let plain =
                serde_json::to_value(&slice).map_err(|e| ClientError::Invalid(e.to_string()))?;
            let value = redact_slice(&slice);
            // `redact_slice` also reduces file paths to asset names, which is not a secret: only a changed
            // non-path value makes equality undecidable.
            let redacted = contains_redaction(&value) && !contains_redaction(&plain);
            Ok(Canonical { redacted, value })
        }
    }
}

fn contains_redaction(value: &Value) -> bool {
    match value {
        Value::String(text) => text.contains(ferrum_config::redact::REDACTED),
        Value::Array(items) => items.iter().any(contains_redaction),
        Value::Object(map) => map.values().any(contains_redaction),
        _ => false,
    }
}

/// YAML text of a document in canonical form.
pub fn yaml(kind: Kind, value: &Value) -> String {
    match kind {
        Kind::Config => typed_yaml::<Config>(value),
        Kind::Slice => typed_yaml::<TenantSlice>(value),
    }
}

fn typed_yaml<T: DeserializeOwned + Serialize>(value: &Value) -> String {
    match serde_json::from_value::<T>(value.clone()) {
        Ok(typed) => to_yaml(&typed),
        Err(_) => to_yaml(value),
    }
}

/// YAML text of any serializable value.
pub fn to_yaml<T: Serialize>(value: &T) -> String {
    serde_saphyr::to_string(value).unwrap_or_else(|e| format!("# cannot render as YAML: {e}\n"))
}

/// Pretty JSON text with a trailing newline.
pub fn to_json(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(value).unwrap_or_default();
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = r#"
apiVersion: ferrum.io/v1alpha1
upstreams:
  - id: u
    endpoints: [{address: "127.0.0.1:9001", weight: 1}]
listeners:
  - {name: web, bind: "127.0.0.1:8080", protocol: http}
routes:
  - {id: r, listener: web, host: api.example.com, pathPrefix: /, upstream: u}
"#;

    #[test]
    fn canonical_yaml_uses_declaration_order_and_defaults() {
        let local = local(Kind::Config, CONFIG.as_bytes()).unwrap();
        assert!(!local.redacted);
        let text = yaml(Kind::Config, &local.value);
        let order: Vec<usize> = ["apiVersion:", "listeners:", "routes:", "upstreams:"]
            .iter()
            .map(|key| {
                text.find(key)
                    .unwrap_or_else(|| panic!("{key} missing in\n{text}"))
            })
            .collect();
        assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
        // The same document in another key order and as JSON prints identically.
        let json = serde_json::to_string(&local.value).unwrap();
        let again = super::local(Kind::Config, json.as_bytes()).unwrap();
        assert_eq!(yaml(Kind::Config, &again.value), text);
    }

    #[test]
    fn decode_errors_name_the_field() {
        let error = local(Kind::Config, b"apiVersion: ferrum.io/v1alpha1\nlisteners: []\nroutes: []\nupstreams: []\nlistenrs: []\n")
            .unwrap_err();
        assert!(error.to_string().contains("listenrs"), "{error}");
    }

    #[test]
    fn credentials_in_urls_make_equality_undecidable() {
        let with_credentials = CONFIG.replace(
            "routes:",
            "telemetry:\n  otel:\n    enabled: true\n    endpoint: https://user:pw@collector.example.com/v1/traces\nroutes:",
        );
        let local = local(Kind::Config, with_credentials.as_bytes()).unwrap();
        assert!(local.redacted);
    }

    #[test]
    fn unknown_server_fields_fall_back_to_plain_data() {
        let value = serde_json::json!({"apiVersion": "ferrum.io/v1alpha1", "futureField": 1});
        let text = yaml(Kind::Config, &value);
        assert!(text.contains("futureField: 1"), "{text}");
    }
}
