//! Redaction of configuration before it leaves the process through the admin API.
//!
//! Ferrum configs reference secrets by file path, so paths are kept (operators
//! need them) while any inline secret-looking value and URL credentials are
//! removed defensively, including in fields added by future schema versions.
//! Header (and query) entries `{name, value}` are the one place where an inline secret is
//! normal, for example an API key added for the upstream: the value is removed when the name
//! says that it is a credential.
//!
//! A view is meant to be edited and sent back, so [`restore_redacted`] puts the removed values
//! back into a document that still carries the marker.

use std::collections::HashMap;

use ferrum_model::{Config, TenantSlice};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Map, Value};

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

/// Headers and query parameters that carry a credential, by the usual names.
fn sensitive_header(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "auth",
        "key",
        "token",
        "secret",
        "password",
        "passwd",
        "credential",
        "cookie",
        "session",
        "signature",
    ]
    .iter()
    .any(|needle| name.contains(needle))
}

/// `{name, value}` with both strings: a header or query entry.
fn entry_name(map: &Map<String, Value>) -> Option<&str> {
    map.get("value")?.as_str()?;
    map.get("name")?.as_str()
}

fn redact_value(value: &mut Value) {
    match value {
        Value::Object(map) => {
            if entry_name(map).is_some_and(sensitive_header) {
                map.insert("value".to_owned(), Value::String(REDACTED.into()));
                return;
            }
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

/// Replace every redacted entry value of `candidate` by the value the same entry has in
/// `current`. An entry is the same when it has the same name at the same place: route by id,
/// backend by upstream, then the list it is in. `Err` is the place of a marker without one, which
/// must be refused: accepting it would send the marker itself to the upstream.
pub(crate) fn restore_redacted<T: Serialize + DeserializeOwned>(
    candidate: T,
    current: &T,
) -> Result<T, String> {
    let mut value = serde_json::to_value(&candidate).unwrap_or(Value::Null);
    let mut wanted = Vec::new();
    each_entry(&mut value, "", &mut |place, entry| {
        if entry.as_str() == Some(REDACTED) {
            wanted.push(place.to_owned());
        }
    });
    if wanted.is_empty() {
        return Ok(candidate);
    }
    let mut known = HashMap::new();
    let mut source = serde_json::to_value(current).unwrap_or(Value::Null);
    each_entry(&mut source, "", &mut |place, entry| {
        known.insert(place.to_owned(), entry.take());
    });
    if let Some(missing) = wanted.iter().find(|place| !known.contains_key(*place)) {
        return Err(missing.clone());
    }
    each_entry(&mut value, "", &mut |place, entry| {
        if entry.as_str() == Some(REDACTED)
            && let Some(old) = known.get(place)
        {
            entry.clone_from(old);
        }
    });
    serde_json::from_value(value).map_err(|_| "$".to_owned())
}

/// Call `visit` with the place and the value of every `{name, value}` entry.
fn each_entry(value: &mut Value, place: &str, visit: &mut impl FnMut(&str, &mut Value)) {
    match value {
        Value::Object(map) => {
            if entry_name(map).is_some() {
                if let Some(entry) = map.get_mut("value") {
                    visit(place, entry);
                }
                return;
            }
            for (key, child) in map.iter_mut() {
                let place = if place.is_empty() {
                    key.clone()
                } else {
                    format!("{place}.{key}")
                };
                each_entry(child, &place, visit);
            }
        }
        Value::Array(items) => {
            let mut seen: HashMap<String, usize> = HashMap::new();
            for (index, item) in items.iter_mut().enumerate() {
                let label = ["id", "name", "upstream"]
                    .iter()
                    .find_map(|key| item.get(key)?.as_str())
                    .map_or_else(|| format!("#{index}"), str::to_ascii_lowercase);
                let nth = seen.entry(label.clone()).or_default();
                *nth += 1;
                let place = match *nth {
                    1 => format!("{place}[{label}]"),
                    n => format!("{place}[{label}:{n}]"),
                };
                each_entry(item, &place, visit);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_headers(headers: Value, backends: Value) -> Config {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "ferrum.io/v1alpha1",
            "listeners": [],
            "routes": [{"id": "r", "listener": "web", "host": "*", "pathPrefix": "/",
                        "headers": {"request": {"set": headers}}, "backends": backends}],
            "upstreams": [],
        }))
        .expect("config")
    }

    fn backend(upstream: &str, key: &str) -> Value {
        serde_json::json!({"upstream": upstream, "weight": 1,
            "headers": {"add": [{"name": "Authorization", "value": key}]}})
    }

    #[test]
    fn fr14_credential_headers_are_redacted_and_restored() {
        let current = with_headers(
            serde_json::json!([{"name": "X-Api-Key", "value": "s3cret-r"},
                               {"name": "x-frame-options", "value": "DENY"}]),
            serde_json::json!([backend("a", "s3cret-a"), backend("b", "s3cret-b")]),
        );
        let shown = redact_config(&current);
        assert!(!shown.to_string().contains("s3cret"), "{shown}");
        assert!(shown.to_string().contains("DENY"), "{shown}");

        // Sent back with the backends swapped: every key stays with its own upstream.
        let edited = with_headers(
            serde_json::json!([{"name": "x-frame-options", "value": "SAMEORIGIN"},
                               {"name": "X-Api-Key", "value": REDACTED}]),
            serde_json::json!([backend("b", REDACTED), backend("a", REDACTED)]),
        );
        let restored = restore_redacted(edited, &current).expect("restored");
        let route = serde_json::to_value(&restored.routes[0]).unwrap();
        assert_eq!(route["headers"]["request"]["set"][0]["value"], "SAMEORIGIN");
        assert_eq!(route["headers"]["request"]["set"][1]["value"], "s3cret-r");
        let key = |i: usize| route["backends"][i]["headers"]["add"][0]["value"].clone();
        assert_eq!((key(0), key(1)), ("s3cret-b".into(), "s3cret-a".into()));
    }

    #[test]
    fn fr14_a_redaction_marker_without_a_value_is_refused() {
        let current = with_headers(serde_json::json!([]), serde_json::json!([]));
        let candidate = with_headers(
            serde_json::json!([{"name": "x-api-key", "value": REDACTED}]),
            serde_json::json!([]),
        );
        assert_eq!(
            restore_redacted(candidate, &current).unwrap_err(),
            "routes[r].headers.request.set[x-api-key]"
        );
    }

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
}
