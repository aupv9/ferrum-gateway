//! F-015: configuration documents as they arrive on the admin API and leave it again: platform
//! and tenant-slice bodies (JSON or YAML) are parsed and then redacted for display.
//! Properties: no panic; redaction is idempotent and never leaves URL credentials in place.
#![no_main]
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn no_userinfo(value: &Value) {
    match value {
        Value::String(text) => {
            if let Some(i) = text.find("://") {
                let rest = &text[i + 3..];
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                if let Some(at) = rest[..end].rfind('@') {
                    assert_eq!(&rest[..at], ferrum_admin::REDACTED, "URL credentials survived redaction");
                }
            }
        }
        Value::Array(items) => items.iter().for_each(no_userinfo),
        Value::Object(map) => map.values().for_each(no_userinfo),
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(config) = ferrum_config::parse(data) {
        let once = ferrum_admin::redact_config(&config);
        no_userinfo(&once);
        // Redacted output is displayed, edited and PUT back, so it must itself be redaction-stable.
        if let Ok(back) = serde_json::from_value::<ferrum_model::Config>(once.clone()) {
            assert_eq!(ferrum_admin::redact_config(&back), once, "redaction is not idempotent");
        }
    }
    if let Ok(slice) = ferrum_config::tenancy::parse_slice(data) {
        let once = ferrum_admin::redact_slice(&slice);
        no_userinfo(&once);
    }
    let _ = serde_json::from_slice::<Value>(data);
});
