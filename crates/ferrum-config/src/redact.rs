//! Redaction of configuration before it leaves the process through the admin API (`GET /v1/config`).
//!
//! Ferrum configs reference secrets by file path, so paths are kept (operators
//! need them) while any inline secret-looking string and URL credentials are
//! removed defensively, including in fields added by future schema versions.
//! The output stays a valid document: what `GET` returns can be edited and `PUT` back.
//! It lives here rather than in the admin server so a client can redact a local
//! document the same way before diffing it against the server's (ADR-008).

use ferrum_model::{Config, TenantSlice};
use serde_json::Value;

pub const REDACTED: &str = "[redacted]";

/// Serialize `config` for display with secrets removed.
pub fn redact_config(config: &Config) -> Value {
    let mut value = serde_json::to_value(config).unwrap_or(Value::Null);
    redact_value(&mut value);
    value
}

/// Serialize a tenant slice for its owner: like [`redact_config`], and file references are
/// reduced to the asset name (the directory layout of the host is never shown).
pub fn redact_slice(slice: &TenantSlice) -> Value {
    let mut value = serde_json::to_value(slice).unwrap_or(Value::Null);
    redact_value(&mut value);
    asset_names_only(&mut value);
    value
}

fn asset_names_only(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                match child {
                    Value::String(text) if key.to_ascii_lowercase().ends_with("file") => {
                        if let Some(name) = std::path::Path::new(text.as_str()).file_name() {
                            *text = name.to_string_lossy().into_owned();
                        }
                    }
                    other => asset_names_only(other),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(asset_names_only),
        _ => {}
    }
}

fn sensitive_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    // `fooFile` / `fooPath` name a file holding the secret; the path is safe to show.
    if key.ends_with("file") || key.ends_with("path") || key.ends_with("dir") {
        return false;
    }
    [
        "secret",
        "password",
        "passwd",
        "token",
        "apikey",
        "privatekey",
        "credential",
    ]
    .iter()
    .any(|needle| key.contains(needle))
}

fn redact_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter_mut() {
                // Only strings can hold a secret. Containers (e.g. `tokenSource: {header, prefix}`) are
                // recursed into, and booleans and numbers are kept (`cors.allowCredentials: true` matches
                // `credential`), so the output stays a valid config that can be edited and PUT back.
                if sensitive_key(key) && child.is_string() {
                    *child = Value::String(REDACTED.into());
                } else {
                    redact_value(child);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(redact_value),
        Value::String(text) => {
            if let Some(clean) = strip_userinfo(text) {
                *text = clean;
            }
        }
        _ => {}
    }
}

/// `scheme://user:pw@host/..` -> `scheme://[redacted]@host/..`
fn strip_userinfo(text: &str) -> Option<String> {
    let scheme_end = text.find("://")? + 3;
    let rest = &text[scheme_end..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let at = rest[..authority_end].rfind('@')?;
    Some(format!("{}{REDACTED}{}", &text[..scheme_end], &rest[at..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr17_slice_redaction_shows_asset_names_only() {
        let mut value = serde_json::json!({
            "certificates": [{"certFile": "/var/lib/ferrum/tenants/acme/web.pem", "keyFile": "key.pem"}],
            "routes": [{"pathPrefix": "/api", "jwks": {"file": "../etc/jwks.json"}}],
        });
        asset_names_only(&mut value);
        assert_eq!(value["certificates"][0]["certFile"], "web.pem");
        assert_eq!(value["certificates"][0]["keyFile"], "key.pem");
        assert_eq!(value["routes"][0]["jwks"]["file"], "jwks.json");
        assert_eq!(value["routes"][0]["pathPrefix"], "/api");
    }

    #[test]
    fn keeps_file_paths_and_removes_inline_secrets() {
        let mut value = serde_json::json!({
            "hmacSecretFile": "/etc/ferrum/hmac",
            "authTokenFile": "/etc/ferrum/token",
            "password": "hunter2",
            "nested": [{"bearerToken": "abc"}],
            "endpoint": "https://user:pw@collector.example.com:4318/v1/traces?x=1",
            "plain": "https://collector.example.com/a@b"
        });
        redact_value(&mut value);
        assert_eq!(value["hmacSecretFile"], "/etc/ferrum/hmac");
        assert_eq!(value["authTokenFile"], "/etc/ferrum/token");
        assert_eq!(value["password"], REDACTED);
        // FR-14: a structured, non-secret `tokenSource` object must survive redaction so that
        // GET /v1/config can be edited and PUT back.
        let mut config =
            serde_json::json!({"tokenSource": {"header": "authorization", "prefix": "Bearer"}});
        redact_value(&mut config);
        assert_eq!(config["tokenSource"]["header"], "authorization");
        assert_eq!(value["nested"][0]["bearerToken"], REDACTED);
        assert_eq!(
            value["endpoint"],
            "https://[redacted]@collector.example.com:4318/v1/traces?x=1"
        );
        assert_eq!(value["plain"], "https://collector.example.com/a@b");
    }

    #[test]
    fn non_string_values_under_sensitive_keys_are_kept() {
        let mut value = serde_json::json!({
            "allowCredentials": true,
            "maxTokens": 32,
            "tokenSource": {"header": "authorization"},
            "secret": "s3cr3t",
        });
        redact_value(&mut value);
        assert_eq!(value["allowCredentials"], true);
        assert_eq!(value["maxTokens"], 32);
        assert_eq!(value["tokenSource"]["header"], "authorization");
        assert_eq!(value["secret"], REDACTED);
    }

    /// What `GET /v1/config` returns decodes as a configuration again, with nothing changed when the document
    /// holds no inline secret; `allowCredentials: true` used to come back as the string "[redacted]".
    #[test]
    fn redacted_config_decodes_back_unchanged() {
        let document = br#"{
            "apiVersion": "ferrum.io/v1alpha1",
            "listeners": [{"name": "web", "bind": "127.0.0.1:8080", "protocol": "http"}],
            "routes": [{"id": "r", "listener": "web", "host": "api.example.com", "pathPrefix": "/", "upstream": "u",
                        "cors": {"allowOrigins": ["https://app.example.com"], "allowCredentials": true}}],
            "upstreams": [{"id": "u", "tls": false, "endpoints": [{"address": "127.0.0.1:9001", "weight": 1}]}]
        }"#;
        let config = crate::decode(document).expect("decode");
        let redacted = redact_config(&config);
        let again =
            crate::decode(redacted.to_string().as_bytes()).expect("redacted output decodes");
        assert_eq!(
            serde_json::to_value(&again).unwrap(),
            serde_json::to_value(&config).unwrap()
        );
        assert_eq!(redacted["routes"][0]["cors"]["allowCredentials"], true);
    }
}
