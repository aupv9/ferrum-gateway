//! The published JSON Schemas (ADR-008): generated equals committed, every property is described, documents the
//! gateway accepts are accepted, and each rejection the schema makes is one `ferrum check` makes too.
//!
//! Regenerate the committed files with `UPDATE_GOLDEN=1 cargo test -p ferrum-config --features schema --test schema`.

#[path = "schema/validator.rs"]
mod validator;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ferrum_config::schema::{self, Document};
use serde_json::{Value, json};
use validator::{KNOWN_KEYWORDS, Validator};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn schema_of(document: Document) -> Value {
    serde_json::from_str(document.text()).expect("committed schema is JSON")
}

/// The value an editor sees for a YAML document (YAML 1.2 core types, as serde-saphyr reads them).
fn yaml_value(text: &str) -> Value {
    serde_saphyr::from_str::<Value>(text).unwrap_or_else(|e| panic!("YAML: {e}"))
}

#[test]
fn committed_schemas_match_the_generator() {
    let update = std::env::var_os("UPDATE_GOLDEN").is_some();
    for document in Document::ALL {
        let generated = schema::render(document);
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("schema")
            .join(document.file_name());
        if update {
            std::fs::write(&path, &generated).expect("write golden schema");
            continue;
        }
        assert!(
            generated == document.text(),
            "{} is stale: run UPDATE_GOLDEN=1 cargo test -p ferrum-config --features schema --test schema",
            path.display()
        );
    }
}

#[test]
fn overlay_names_only_existing_definitions() {
    let mut known = BTreeSet::from([
        "Config".to_owned(),
        "TenantSlice".to_owned(),
        "TenancyConfig".to_owned(),
    ]);
    for document in Document::ALL {
        if let Some(Value::Object(definitions)) = schema::generate(document).get("definitions") {
            known.extend(definitions.keys().cloned());
        }
    }
    for name in schema::overlay_definitions() {
        assert!(
            known.contains(name),
            "overlay edits {name}, which no schema defines"
        );
    }
}

#[test]
fn schemas_use_only_known_keywords() {
    for document in Document::ALL {
        let mut used = BTreeSet::new();
        validator::keywords(&schema::generate(document), &mut used);
        let unknown: Vec<_> = used
            .iter()
            .filter(|key| !KNOWN_KEYWORDS.contains(&key.as_str()))
            .collect();
        assert!(
            unknown.is_empty(),
            "{}: keywords the test validator does not implement: {unknown:?}",
            document.name()
        );
    }
}

/// Every definition and every property carries a description: it is what an editor shows on hover.
#[test]
fn every_property_is_described() {
    let mut missing = Vec::new();
    for document in Document::ALL {
        let schema = schema::generate(document);
        let mut objects = vec![(document.name().to_owned(), &schema)];
        if let Some(Value::Object(definitions)) = schema.get("definitions") {
            objects.extend(definitions.iter().map(|(name, def)| (name.clone(), def)));
        }
        for (name, object) in objects {
            if object.get("properties").is_some()
                && object.get("description").is_none()
                && name != document.name()
            {
                missing.push(format!("{}: {name}", document.name()));
            }
            if let Some(Value::Object(properties)) = object.get("properties") {
                for (property, sub) in properties {
                    if sub.get("description").is_none() {
                        missing.push(format!("{}: {name}.{property}", document.name()));
                    }
                }
            }
        }
    }
    missing.sort();
    missing.dedup();
    assert!(
        missing.is_empty(),
        "{} undescribed:\n{}",
        missing.len(),
        missing.join("\n")
    );
}

/// Documents in the repository that the gateway accepts, and the schema they must satisfy.
fn accepted_documents() -> Vec<(PathBuf, Document)> {
    let mut out = Vec::new();
    for dir in [
        "config/examples",
        "fuzz/corpus/config_parse",
        "fuzz/corpus/tenant_slice",
    ] {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(repo().join(dir))
            .expect("read dir")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext == "yaml" || ext == "json")
            })
            .collect();
        entries.sort();
        for path in entries {
            let name = path.file_name().unwrap().to_string_lossy();
            let document = if dir.ends_with("tenant_slice") || name.contains("slice") {
                Document::TenantSlice
            } else {
                Document::Config
            };
            out.push((path, document));
        }
    }
    out
}

#[test]
fn repository_documents_satisfy_their_schema() {
    let mut failures = Vec::new();
    for (path, document) in accepted_documents() {
        let text = std::fs::read_to_string(&path).expect("read");
        let instance = yaml_value(&text);
        let schema = schema_of(document);
        let errors = Validator::new(&schema).errors(&instance);
        if !errors.is_empty() {
            failures.push(format!(
                "{} ({}):\n  {}",
                path.display(),
                document.name(),
                errors.join("\n  ")
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Complete documents shown in the book (blocks that start with `apiVersion: ferrum.io/v1alpha1`) are valid. A
/// block that is wrong on purpose says so with a `# schema: invalid` line.
#[test]
fn book_examples_satisfy_the_schema() {
    let config = schema_of(Document::Config);
    let slice = schema_of(Document::TenantSlice);
    let mut checked = 0;
    let mut failures = Vec::new();
    for path in markdown_files(&repo().join("docs/book/src")) {
        let text = std::fs::read_to_string(&path).expect("read");
        for (line, block) in yaml_blocks(&text) {
            if !block
                .trim_start()
                .starts_with("apiVersion: ferrum.io/v1alpha1")
                || block.contains("# schema: invalid")
            {
                continue;
            }
            checked += 1;
            let instance = yaml_value(&block);
            let as_config = Validator::new(&config).errors(&instance);
            let ok = as_config.is_empty()
                || (instance.get("listeners").is_none()
                    && Validator::new(&slice).is_valid(&instance));
            if !ok {
                failures.push(format!(
                    "{}:{line}:\n  {}",
                    path.display(),
                    as_config.join("\n  ")
                ));
            }
        }
    }
    assert!(checked > 0, "no book example found");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn markdown_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            out.extend(markdown_files(&path));
        } else if path.extension().is_some_and(|ext| ext == "md") {
            out.push(path);
        }
    }
    out.sort();
    out
}

fn yaml_blocks(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (index, line) in text.lines().enumerate() {
        match &mut current {
            None if line.trim_start() == "```yaml" => current = Some((index + 2, String::new())),
            Some(_) if line.trim_start() == "```" => out.push(current.take().unwrap()),
            Some((_, block)) => {
                block.push_str(line);
                block.push('\n');
            }
            None => {}
        }
    }
    out
}

/// A configuration the gateway accepts and the schema allows; rejection cases mutate it.
fn base_config() -> Value {
    json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{ "name": "web", "bind": "127.0.0.1:8080", "protocol": "http" }],
        "routes": [{ "id": "r", "listener": "web", "host": "api.example.com", "pathPrefix": "/", "upstream": "u" }],
        "upstreams": [{ "id": "u", "tls": false, "endpoints": [{ "address": "127.0.0.1:9001", "weight": 1 }] }],
    })
}

#[test]
fn base_config_is_accepted_by_both() {
    let config = base_config();
    ferrum_config::parse(config.to_string().as_bytes()).expect("ferrum accepts the base config");
    let schema = schema_of(Document::Config);
    assert_eq!(
        Validator::new(&schema).errors(&config),
        Vec::<String>::new()
    );
}

/// Each case breaks one rule. The schema must reject it, and so must `ferrum_config::parse`: the schema may miss
/// errors (it is advisory) but it must not invent them.
#[test]
fn schema_rejections_are_real_errors() {
    let schema = schema_of(Document::Config);
    let validator = Validator::new(&schema);
    let mut failures = Vec::new();
    for (name, mutate) in rejection_cases() {
        let mut config = base_config();
        mutate(&mut config);
        if validator.is_valid(&config) {
            failures.push(format!("{name}: the schema accepts it"));
        }
        if ferrum_config::parse(config.to_string().as_bytes()).is_ok() {
            failures.push(format!(
                "{name}: ferrum accepts it, so the schema must not reject it"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

type Mutation = fn(&mut Value);

fn rejection_cases() -> Vec<(&'static str, Mutation)> {
    vec![
        ("unknown top-level field", |c| c["listenrs"] = json!([])),
        ("wrong apiVersion", |c| {
            c["apiVersion"] = json!("ferrum.io/v1")
        }),
        ("no listener", |c| c["listeners"] = json!([])),
        ("listener port 0", |c| {
            c["listeners"][0]["bind"] = json!("127.0.0.1:0")
        }),
        ("listener bind is not ip:port", |c| {
            c["listeners"][0]["bind"] = json!("localhost:8080")
        }),
        ("https listener without tls", |c| {
            c["listeners"][0]["protocol"] = json!("https")
        }),
        ("tls on an http listener", |c| {
            c["listeners"][0]["tls"] = json!({ "certFile": "/c.pem", "keyFile": "/k.pem" })
        }),
        ("certFile without keyFile", |c| {
            c["listeners"][0]["protocol"] = json!("https");
            c["listeners"][0]["tls"] = json!({ "certFile": "/c.pem" });
        }),
        ("listener maxConnections without tenant", |c| {
            c["listeners"][0]["maxConnections"] = json!(10)
        }),
        ("route with path and pathPrefix", |c| {
            c["routes"][0]["path"] = json!("/exact")
        }),
        ("route with neither path nor pathPrefix", |c| {
            c["routes"][0].as_object_mut().unwrap().remove("pathPrefix");
        }),
        ("route host is not a host", |c| {
            c["routes"][0]["host"] = json!("bad host!")
        }),
        ("path without a leading slash", |c| {
            c["routes"][0]["pathPrefix"] = json!("api")
        }),
        ("lowercase method", |c| {
            c["routes"][0]["method"] = json!("get")
        }),
        ("route with upstream and redirect", |c| {
            c["routes"][0]["redirect"] = json!({ "statusCode": 301 })
        }),
        ("route without an action", |c| {
            c["routes"][0]["upstream"] = json!("")
        }),
        ("too many header matches", |c| {
            let matches: Vec<Value> = (0..17)
                .map(|i| json!({ "name": format!("x-{i}"), "value": "v" }))
                .collect();
            c["routes"][0]["headerMatches"] = json!(matches);
        }),
        ("header match name is not a token", |c| {
            c["routes"][0]["headerMatches"] = json!([{ "name": "bad name", "value": "v" }])
        }),
        ("redirect status 300", |c| {
            c["routes"][0]["upstream"] = json!("");
            c["routes"][0]["redirect"] = json!({ "statusCode": 300 });
        }),
        ("redirect with rewrite", |c| {
            c["routes"][0]["upstream"] = json!("");
            c["routes"][0]["redirect"] = json!({});
            c["routes"][0]["rewrite"] = json!({ "hostname": "example.org" });
        }),
        ("replacePrefixMatch on an exact-path route", |c| {
            let route = c["routes"][0].as_object_mut().unwrap();
            route.remove("pathPrefix");
            route.insert("path".into(), json!("/exact"));
            route.insert(
                "rewrite".into(),
                json!({ "path": { "type": "replacePrefixMatch", "value": "/x" } }),
            );
        }),
        ("empty rewrite", |c| c["routes"][0]["rewrite"] = json!({})),
        (
            "mirror with percent and fraction",
            |c| {
                c["routes"][0]["mirrors"] =
                    json!([{ "upstream": "u", "percent": 10, "fraction": { "numerator": 1 } }])
            },
        ),
        ("mirror percent above 100", |c| {
            c["routes"][0]["mirrors"] = json!([{ "upstream": "u", "percent": 101 }])
        }),
        ("rate limit burst 0", |c| {
            c["routes"][0]["rateLimit"] = json!({ "requestsPerSecond": 10, "burst": 0 })
        }),
        ("rate limit key header without a header", |c| {
            c["routes"][0]["rateLimit"] =
                json!({ "requestsPerSecond": 10, "burst": 10, "key": "header" })
        }),
        ("rate limit header without key header", |c| {
            c["routes"][0]["rateLimit"] =
                json!({ "requestsPerSecond": 10, "burst": 10, "header": "x-key" })
        }),
        ("rate limit key jwtClaim without jwt auth", |c| {
            c["routes"][0]["rateLimit"] =
                json!({ "requestsPerSecond": 10, "burst": 10, "key": "jwtClaim", "claim": "sub" })
        }),
        (
            "HS256 without a secret file",
            |c| {
                c["routes"][0]["auth"] = json!({ "jwt": { "issuers": ["i"], "audiences": ["a"], "algorithms": ["HS256"] } })
            },
        ),
        ("HS256 mixed with RS256", |c| {
            c["routes"][0]["auth"] = json!({ "jwt": {
                "issuers": ["i"], "audiences": ["a"], "algorithms": ["HS256", "RS256"],
                "hmacSecretFile": "/s", "jwks": { "file": "/k.json" },
            } })
        }),
        (
            "RS256 without jwks",
            |c| {
                c["routes"][0]["auth"] = json!({ "jwt": { "issuers": ["i"], "audiences": ["a"], "algorithms": ["RS256"] } })
            },
        ),
        (
            "jwks with neither file nor url",
            |c| c["routes"][0]["auth"] = json!({ "jwt": { "issuers": ["i"], "audiences": ["a"], "algorithms": ["RS256"], "jwks": {} } }),
        ),
        ("jwks url over http", |c| {
            c["routes"][0]["auth"] = json!({ "jwt": {
                "issuers": ["i"], "audiences": ["a"], "algorithms": ["RS256"], "jwks": { "url": "http://keys.example.com/jwks" },
            } })
        }),
        ("jwks refresh below 10 seconds", |c| {
            c["routes"][0]["auth"] = json!({ "jwt": {
                "issuers": ["i"], "audiences": ["a"], "algorithms": ["RS256"],
                "jwks": { "file": "/k.json", "refreshIntervalSecs": 5 },
            } })
        }),
        ("retry without codes allows one extra attempt", |c| {
            c["routes"][0]["retry"] = json!({ "maxExtraAttempts": 2 })
        }),
        ("retry code outside 400..=599", |c| {
            c["routes"][0]["retry"] = json!({ "maxExtraAttempts": 1, "codes": [302] })
        }),
        ("retry backoff above the maximum", |c| {
            c["routes"][0]["retry"] = json!({ "maxExtraAttempts": 1, "backoffMs": 60_000 })
        }),
        ("cors origin without a scheme", |c| {
            c["routes"][0]["cors"] = json!({ "allowOrigins": ["example.com"] })
        }),
        ("cors star combined with a method", |c| {
            c["routes"][0]["cors"] = json!({ "allowOrigins": ["*"], "allowMethods": ["*", "GET"] })
        }),
        ("cors max age 0", |c| {
            c["routes"][0]["cors"] = json!({ "allowOrigins": ["*"], "maxAge": 0 })
        }),
        ("upstream tls without tlsName", |c| {
            c["upstreams"][0]["tls"] = json!(true)
        }),
        ("upstream tlsName without tls", |c| {
            c["upstreams"][0]["tlsName"] = json!("backend.example.com")
        }),
        ("upstream without endpoints", |c| {
            c["upstreams"][0]["endpoints"] = json!([])
        }),
        ("endpoint port 0", |c| {
            c["upstreams"][0]["endpoints"][0]["address"] = json!("127.0.0.1:0")
        }),
        ("endpoint weight 0", |c| {
            c["upstreams"][0]["endpoints"][0]["weight"] = json!(0)
        }),
        ("circuit breaker threshold 0", |c| {
            c["upstreams"][0]["circuitBreaker"] =
                json!({ "failureThreshold": 0, "openDurationMs": 1000 })
        }),
        ("health check interval 0", |c| {
            c["upstreams"][0]["healthCheck"] = json!({
                "path": "/healthz", "intervalMs": 0, "timeoutMs": 0, "unhealthyThreshold": 1, "healthyThreshold": 1,
            })
        }),
        ("limits maxBodyBytes 0", |c| {
            c["limits"] = json!({ "maxBodyBytes": 0 })
        }),
        ("limits maxInFlight 0", |c| {
            c["limits"] = json!({ "maxInFlight": 0 })
        }),
        ("admin with neither bind nor unixSocket", |c| {
            c["admin"] = json!({ "authTokenFile": "/t" })
        }),
        (
            "admin with bind and unixSocket",
            |c| c["admin"] = json!({ "bind": "127.0.0.1:9000", "unixSocket": "/run/f.sock", "authTokenFile": "/t" }),
        ),
        (
            "admin history 0",
            |c| {
                c["admin"] =
                    json!({ "bind": "127.0.0.1:9000", "authTokenFile": "/t", "historySize": 0 })
            },
        ),
        (
            "otel sampling ratio above 1",
            |c| {
                c["telemetry"] =
                    json!({ "otel": { "endpoint": "http://collector:4318", "samplingRatio": 2 } })
            },
        ),
        ("otel endpoint is not http(s)", |c| {
            c["telemetry"] = json!({ "otel": { "endpoint": "ftp://collector:4318" } })
        }),
        ("tenant id with uppercase", |c| {
            c["tenancy"] = tenancy();
            c["tenancy"]["tenants"][0]["id"] = json!("Acme");
        }),
        ("tenant without hosts", |c| {
            c["tenancy"] = tenancy();
            c["tenancy"]["tenants"][0]["hosts"] = json!([]);
        }),
        ("tenant budget maxRoutes 0", |c| {
            c["tenancy"] = tenancy();
            c["tenancy"]["tenants"][0]["budgets"] = json!({ "maxRoutes": 0 });
        }),
        ("tenant allowNetworks entry is not a network", |c| {
            c["tenancy"] = tenancy();
            c["tenancy"]["tenants"][0]["destinations"] =
                json!({ "allowNetworks": ["not a network"] });
        }),
        ("grant name that is not a local id", |c| {
            c["tenancy"] = tenancy();
            c["tenancy"]["grants"] = json!([{ "owner": "platform", "kind": "upstream", "name": "bad name", "to": "acme" }]);
        }),
    ]
}

/// A valid tenancy section with one tenant.
fn tenancy() -> Value {
    json!({ "tenants": [{ "id": "acme", "hosts": ["acme.example.com"] }] })
}

#[test]
fn base_config_with_tenancy_is_accepted_by_both() {
    let mut config = base_config();
    config["tenancy"] = tenancy();
    ferrum_config::parse(config.to_string().as_bytes())
        .expect("ferrum accepts a valid tenancy section");
    assert_eq!(
        Validator::new(&schema_of(Document::Config)).errors(&config),
        Vec::<String>::new()
    );
}

/// A slice the gateway accepts.
fn base_slice() -> Value {
    json!({
        "apiVersion": "ferrum.io/v1alpha1",
        "routes": [{ "id": "r", "listener": "web", "host": "acme.example.com", "pathPrefix": "/", "upstream": "u" }],
        "upstreams": [{ "id": "u", "endpoints": [{ "address": "10.0.0.1:8080", "weight": 1 }] }],
    })
}

#[test]
fn slice_rejections_are_real_errors() {
    let schema = schema_of(Document::TenantSlice);
    let validator = Validator::new(&schema);
    ferrum_config::tenancy::parse_slice(base_slice().to_string().as_bytes())
        .expect("ferrum accepts the base slice");
    assert_eq!(validator.errors(&base_slice()), Vec::<String>::new());
    let cases: Vec<(&str, Mutation)> = vec![
        ("unknown field", |s| s["listeners"] = json!([])),
        ("wrong apiVersion", |s| {
            s["apiVersion"] = json!("ferrum.io/v2")
        }),
        ("dynamic upstream", |s| {
            s["upstreams"][0]["dynamic"] = json!(true)
        }),
    ];
    let mut failures = Vec::new();
    for (name, mutate) in cases {
        let mut slice = base_slice();
        mutate(&mut slice);
        if validator.is_valid(&slice) {
            failures.push(format!("{name}: the schema accepts it"));
        }
        if ferrum_config::tenancy::parse_slice(slice.to_string().as_bytes()).is_ok() {
            failures.push(format!(
                "{name}: ferrum accepts it, so the schema must not reject it"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
