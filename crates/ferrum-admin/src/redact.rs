//! Redaction of configuration before it leaves the process through the admin API.
//!
//! Ferrum configs reference secrets by file path, so paths are kept (operators
//! need them) while any inline secret-looking value and URL credentials are
//! removed defensively, including in fields added by future schema versions.

use ferrum_model::Config;
use serde_json::Value;

pub const REDACTED: &str = "[redacted]";

/// Serialize `config` for display with secrets removed.
pub fn redact_config(config: &Config) -> Value {
    let mut value = serde_json::to_value(config).unwrap_or(Value::Null);
    redact_value(&mut value);
    value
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
                // Containers (e.g. `tokenSource: {header, prefix}`) are recursed into so the output stays
                // a valid config that can be edited and PUT back; only scalars are secrets.
                if sensitive_key(key) && !child.is_null() && !child.is_object() && !child.is_array()
                {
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
}
