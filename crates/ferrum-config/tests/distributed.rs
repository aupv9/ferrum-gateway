//! FR-19 RL-01: distributed rate-limit fields, the one validator for both kinds (design section
//! 2.2), backend file checks, the generation guard (section 8) and tenant-slice rejection (section
//! 2.3). RL-05 replaced the RL-01 activation guard with the enforcement path: a valid entry is now
//! accepted by every validation entry point and an invalid one refused by all of them (section 9).

use std::{fs, path::Path};

use ferrum_config::{
    ConfigError, ConfigErrorKind, TlsAssets, check_generations, collect_assets, load,
    load_with_assets, load_with_assets_limited, parse, read_backend_files, revalidate_retained,
    tenancy::parse_slice, validate, validate_assets, validate_distributed,
};
use ferrum_model::{
    Config, DistributedKind, DistributedRateLimit, FailureMode, MAX_DISTRIBUTED_RATE_LIMITS,
    RateLimitBackend, Route,
};
use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    pkey::PKey,
    rsa::Rsa,
    x509::{X509, X509NameBuilder},
};

const BASE: &str = "apiVersion: ferrum.io/v1alpha1
listeners:
  - {name: public, bind: '127.0.0.1:18080', protocol: http}
upstreams:
  - {id: u, endpoints: [{address: '127.0.0.1:9001', weight: 1}]}
routes:
  - {id: orders, listener: public, host: api.example.com, pathPrefix: /orders, upstream: u}
  - {id: orders-v2, listener: public, host: api.example.com, pathPrefix: /v2/orders, upstream: u}
  - {id: legacy, listener: public, host: api.example.com, pathPrefix: /legacy, redirect: {scheme: https}}
";

/// Two tenants with composed (tagged) routes, as the composer emits them.
const TENANCY: &str = "apiVersion: ferrum.io/v1alpha1
listeners:
  - {name: public, bind: '127.0.0.1:18080', protocol: http}
upstreams:
  - {id: u, endpoints: [{address: '127.0.0.1:9001', weight: 1}]}
  - {id: acme/u, tenant: acme, endpoints: [{address: '127.0.0.1:9002', weight: 1}]}
  - {id: globex/u, tenant: globex, endpoints: [{address: '127.0.0.1:9003', weight: 1}]}
routes:
  - {id: orders, listener: public, host: api.example.com, pathPrefix: /orders, upstream: u}
  - {id: acme/orders, tenant: acme, listener: public, host: acme.example.com, pathPrefix: /orders, upstream: acme/u}
  - {id: acme/carts, tenant: acme, listener: public, host: acme.example.com, pathPrefix: /carts, upstream: acme/u}
  - {id: globex/orders, tenant: globex, listener: public, host: globex.example.com, pathPrefix: /orders, upstream: globex/u}
tenancy:
  tenants:
    - id: acme
      hosts: [acme.example.com]
      listeners: [public]
      destinations: {allowNetworks: ['127.0.0.1/32'], allowDeniedNetworks: ['127.0.0.1/32']}
    - id: globex
      hosts: [globex.example.com]
      listeners: [public]
      destinations: {allowNetworks: ['127.0.0.1/32'], allowDeniedNetworks: ['127.0.0.1/32']}
";

const BACKEND_YAML: &str = "rateLimitBackend:
  realm: prod-eu1
  endpoint: redis.internal.example:6380
  caFile: /etc/ferrum/redis/ca.crt
  usernameFile: /etc/ferrum/redis/username
  passwordFile: /etc/ferrum/redis/password
";

const LIMITS_YAML: &str = "distributedRateLimits:
  - id: orders
    routes: [orders, orders-v2]
    requestsPerSecond: 100
    burst: 200
    generation: 1
    failureMode: closed
";

/// A named change applied to a copy of a fixture.
type Edit<T> = Box<dyn Fn(&mut T)>;

fn base() -> Config {
    parse(BASE.as_bytes()).expect("base config")
}

fn tenancy() -> Config {
    parse(TENANCY.as_bytes()).expect("tenancy config")
}

fn backend() -> RateLimitBackend {
    serde_json::from_value(serde_json::json!({
        "realm": "prod-eu1",
        "endpoint": "redis.internal.example:6380",
        "caFile": "/etc/ferrum/redis/ca.crt",
        "usernameFile": "/etc/ferrum/redis/username",
        "passwordFile": "/etc/ferrum/redis/password",
    }))
    .unwrap()
}

fn limit(id: &str, routes: &[&str]) -> DistributedRateLimit {
    DistributedRateLimit {
        id: id.to_owned(),
        kind: DistributedKind::Route,
        owner: None,
        routes: routes.iter().map(|r| (*r).to_owned()).collect(),
        requests_per_second: 100,
        burst: 200,
        generation: 1,
        failure_mode: FailureMode::Closed,
    }
}

fn owned(id: &str, owner: &str, routes: &[&str]) -> DistributedRateLimit {
    DistributedRateLimit {
        owner: Some(owner.to_owned()),
        ..limit(id, routes)
    }
}

fn tenant_limit(id: &str, owner: &str) -> DistributedRateLimit {
    DistributedRateLimit {
        kind: DistributedKind::Tenant,
        owner: Some(owner.to_owned()),
        routes: Vec::new(),
        failure_mode: FailureMode::Open,
        ..limit(id, &[])
    }
}

fn with(mut config: Config, limits: Vec<DistributedRateLimit>) -> Config {
    config.rate_limit_backend = Some(backend());
    config.distributed_rate_limits = limits;
    config
}

/// `(field, message)` of the validator's error.
fn rejected(config: &Config) -> (String, String) {
    let error = validate_distributed(config).expect_err("expected a validation error");
    assert_eq!(error.kind(), ConfigErrorKind::Invalid);
    // The same error comes out of the full validator: no other rule shadows it.
    let full = validate(config).expect_err("validate");
    assert_eq!(
        (full.field(), full.message()),
        (error.field(), error.message())
    );
    (error.field().to_owned(), error.message().to_owned())
}

fn assert_rejected(config: &Config, field: &str, message: &str) {
    let (got_field, got_message) = rejected(config);
    assert_eq!(got_field, field, "{got_message}");
    assert!(
        got_message.contains(message),
        "{field}: expected {message:?} in {got_message:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Backward compatibility
// ---------------------------------------------------------------------------------------------

#[test]
fn fr19_config_without_new_fields_serializes_without_them() {
    for config in [base(), tenancy()] {
        let json = serde_json::to_string(&config).unwrap();
        assert!(!json.contains("rateLimitBackend"), "{json}");
        assert!(!json.contains("distributedRateLimits"), "{json}");
        let again: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(serde_json::to_string(&again).unwrap(), json);
    }
}

#[test]
fn fr19_platform_owner_matches_tenancy() {
    assert_eq!(
        ferrum_model::DISTRIBUTED_PLATFORM_OWNER,
        ferrum_tenancy::PLATFORM_OWNER
    );
}

#[test]
fn fr19_backend_without_entries_is_valid_and_activates_nothing() {
    let config = with(base(), Vec::new());
    validate_distributed(&config).unwrap();
    validate(&config).unwrap();
    let yaml = format!("{BASE}{BACKEND_YAML}");
    let parsed = parse(yaml.as_bytes()).unwrap();
    assert_eq!(parsed.rate_limit_backend, Some(backend()));
    assert!(parsed.distributed_rate_limits.is_empty());
}

// ---------------------------------------------------------------------------------------------
// Capability (design section 2.2 rule 6 and section 9): RL-05 enforces what validation accepts
// ---------------------------------------------------------------------------------------------

/// Every entry point that accepts a configuration, in the order the binary, the admin API, the
/// persisted state and the Kubernetes provider use them.
fn entry_points(config: &Config, yaml: &str) -> Vec<(&'static str, Result<(), ConfigError>)> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ferrum.yaml");
    fs::write(&path, yaml).unwrap();
    let json = serde_json::to_vec(config).unwrap();
    vec![
        ("validate", validate(config)),
        ("collect_assets", collect_assets(config).map(drop)),
        (
            "revalidate_retained",
            revalidate_retained(config, &TlsAssets::default()).map(drop),
        ),
        ("parse", parse(yaml.as_bytes()).map(drop)),
        ("load", load(&path).map(drop)),
        ("load_with_assets", load_with_assets(&path).map(drop)),
        // The Kubernetes provider's loader.
        (
            "load_with_assets_limited",
            load_with_assets_limited(&path, 8 * 1024 * 1024).map(drop),
        ),
        // Serialized (admin API, persisted state) JSON goes through the same validator.
        ("json", parse(&json).map(drop)),
    ]
}

#[test]
fn fr19_valid_limits_are_accepted_on_every_validation_entry_point() {
    let route = with(base(), vec![limit("orders", &["orders", "orders-v2"])]);
    let yaml = format!("{BASE}{BACKEND_YAML}{LIMITS_YAML}");
    assert_eq!(
        parse(yaml.as_bytes()).unwrap().distributed_rate_limits,
        route.distributed_rate_limits
    );
    for (name, result) in entry_points(&route, &yaml) {
        result.unwrap_or_else(|e| panic!("{name}: {e}"));
    }
    let tenant = with(tenancy(), vec![tenant_limit("acme-total", "acme")]);
    validate(&tenant).unwrap();
    collect_assets(&tenant).unwrap();
    parse(&serde_json::to_vec(&tenant).unwrap()).unwrap();
}

#[test]
fn fr19_invalid_limits_are_refused_on_every_validation_entry_point() {
    let cases: [(&str, &str, &str, Edit<DistributedRateLimit>); 3] = [
        (
            "burst: 200",
            "burst: 0",
            "distributedRateLimits[0].burst",
            Box::new(|l| l.burst = 0),
        ),
        (
            "routes: [orders, orders-v2]",
            "routes: [orders, legacy]",
            "distributedRateLimits[0].routes[1]",
            Box::new(|l| l.routes[1] = "legacy".into()),
        ),
        (
            "routes: [orders, orders-v2]",
            "routes: [orders, ghost]",
            "distributedRateLimits[0].routes[1]",
            Box::new(|l| l.routes[1] = "ghost".into()),
        ),
    ];
    for (old, new, field, edit) in cases {
        let yaml = format!("{BASE}{BACKEND_YAML}{}", LIMITS_YAML.replace(old, new));
        let mut entry = limit("orders", &["orders", "orders-v2"]);
        edit(&mut entry);
        let config = with(base(), vec![entry]);
        for (name, result) in entry_points(&config, &yaml) {
            let error = result.expect_err(name);
            assert_eq!(error.kind(), ConfigErrorKind::Invalid, "{name}: {error}");
            assert_eq!(error.field(), field, "{name}: {error}");
        }
    }
    // Limits without a backend are refused the same way.
    let mut config = with(base(), vec![limit("orders", &["orders"])]);
    config.rate_limit_backend = None;
    assert_eq!(
        validate(&config).unwrap_err().field(),
        "distributedRateLimits"
    );
}

// ---------------------------------------------------------------------------------------------
// Schema: strict fields and field paths
// ---------------------------------------------------------------------------------------------

#[test]
fn fr19_schema_errors_name_the_field() {
    let cases = [
        (
            "failureMode: closed\n",
            "",
            "distributedRateLimits[0].failureMode",
        ),
        (
            "failureMode: closed",
            "failureMode: sometimes",
            "distributedRateLimits[0].failureMode",
        ),
        (
            "failureMode: closed",
            "failureMode: closed\n    bogus: 1",
            "distributedRateLimits[0].bogus",
        ),
        (
            "generation: 1",
            "generation: 4294967296",
            "distributedRateLimits[0].generation",
        ),
        (
            "generation: 1",
            "generation: -1",
            "distributedRateLimits[0].generation",
        ),
        (
            "routes: [orders, orders-v2]",
            "routes: [orders]\n    kind: client",
            "distributedRateLimits[0].kind",
        ),
    ];
    for (old, new, field) in cases {
        let yaml = format!("{BASE}{BACKEND_YAML}{}", LIMITS_YAML.replace(old, new));
        let error = parse(yaml.as_bytes()).unwrap_err();
        assert_eq!(error.field(), field, "{error}");
    }
    let yaml = format!(
        "{BASE}{}{LIMITS_YAML}",
        BACKEND_YAML.replace("realm: prod-eu1", "realm: prod-eu1\n  password: inline")
    );
    assert_eq!(
        parse(yaml.as_bytes()).unwrap_err().field(),
        "rateLimitBackend.password"
    );
    let yaml = format!(
        "{BASE}{}",
        BACKEND_YAML.replace(
            "realm: prod-eu1",
            "realm: prod-eu1\n  breaker: {failures: 1, x: 2}"
        )
    );
    assert_eq!(
        parse(yaml.as_bytes()).unwrap_err().field(),
        "rateLimitBackend.breaker.x"
    );
}

// ---------------------------------------------------------------------------------------------
// Entry bounds and modes
// ---------------------------------------------------------------------------------------------

#[test]
fn fr19_entry_bounds() {
    let field = |f: &str| format!("distributedRateLimits[0].{f}");
    let mutate = |change: &dyn Fn(&mut DistributedRateLimit)| {
        let mut entry = limit("orders", &["orders"]);
        change(&mut entry);
        with(base(), vec![entry])
    };
    assert_rejected(
        &mutate(&|l| l.requests_per_second = 0),
        &field("requestsPerSecond"),
        "between 1 and 1000000",
    );
    assert_rejected(
        &mutate(&|l| l.requests_per_second = 1_000_001),
        &field("requestsPerSecond"),
        "between 1 and 1000000",
    );
    assert_rejected(
        &mutate(&|l| l.burst = 0),
        &field("burst"),
        "between 1 and 1000000",
    );
    assert_rejected(
        &mutate(&|l| l.burst = 1_000_001),
        &field("burst"),
        "between 1 and 1000000",
    );
    assert_rejected(
        &mutate(&|l| l.generation = 0),
        &field("generation"),
        "between 1 and 4294967295",
    );
    for id in [
        "",
        "/orders",
        "orders/",
        "a b",
        "a:b",
        "ä",
        &"x".repeat(254),
    ] {
        let id = id.to_owned();
        assert_rejected(
            &mutate(&|l| l.id = id.clone()),
            &field("id"),
            "[A-Za-z0-9._/-]",
        );
    }
    assert_rejected(
        &mutate(&|l| l.routes.clear()),
        &field("routes"),
        "1 to 10000",
    );
    assert_rejected(
        &mutate(&|l| l.routes = vec!["orders".to_owned(); 10_001]),
        &field("routes"),
        "1 to 10000",
    );
    // Upper bounds are inclusive.
    let max = mutate(&|l| {
        l.requests_per_second = 1_000_000;
        l.burst = 1_000_000;
        l.generation = u32::MAX;
        l.id = "a".repeat(253);
    });
    validate_distributed(&max).unwrap();
}

#[test]
fn fr19_section_rules() {
    // Entries need a backend.
    let mut config = with(base(), vec![limit("orders", &["orders"])]);
    config.rate_limit_backend = None;
    assert_rejected(
        &config,
        "distributedRateLimits",
        "requires rateLimitBackend",
    );
    // At most 1024 entries.
    let many = (0..=MAX_DISTRIBUTED_RATE_LIMITS)
        .map(|i| limit(&format!("p{i}"), &["orders"]))
        .collect();
    assert_rejected(&with(base(), many), "distributedRateLimits", "at most 1024");
}

#[test]
fn fr19_tenant_kind_rules() {
    // Kind tenant needs tenancy, an owner and no routes.
    assert_rejected(
        &with(base(), vec![tenant_limit("t", "acme")]),
        "distributedRateLimits[0].kind",
        "requires the tenancy section",
    );
    let mut entry = tenant_limit("t", "acme");
    entry.routes = vec!["acme/orders".to_owned()];
    assert_rejected(
        &with(tenancy(), vec![entry]),
        "distributedRateLimits[0].routes",
        "forbidden for kind tenant",
    );
    let mut entry = tenant_limit("t", "acme");
    entry.owner = None;
    assert_rejected(
        &with(tenancy(), vec![entry]),
        "distributedRateLimits[0].owner",
        "required for kind tenant",
    );
    // One tenant budget per tenant.
    assert_rejected(
        &with(
            tenancy(),
            vec![tenant_limit("a", "acme"), tenant_limit("b", "acme")],
        ),
        "distributedRateLimits[1].owner",
        "already has a distributed limit of kind tenant",
    );
    validate_distributed(&with(
        tenancy(),
        vec![tenant_limit("a", "acme"), tenant_limit("a", "globex")],
    ))
    .unwrap();
}

// ---------------------------------------------------------------------------------------------
// Owners: reserved names, undeclared tenants, forged ownership
// ---------------------------------------------------------------------------------------------

#[test]
fn fr19_reserved_and_undeclared_owners() {
    let field = "distributedRateLimits[0].owner";
    assert_rejected(
        &with(tenancy(), vec![owned("o", "platform", &["orders"])]),
        field,
        "reserved owner name; omit owner",
    );
    for reserved in ["system", "ferrum", "default", "xn--abc"] {
        assert_rejected(
            &with(tenancy(), vec![owned("o", reserved, &["orders"])]),
            field,
            "reserved owner name",
        );
    }
    assert_rejected(
        &with(tenancy(), vec![owned("o", "initech", &["acme/orders"])]),
        field,
        "not a declared tenant",
    );
    assert_rejected(
        &with(base(), vec![owned("o", "acme", &["orders"])]),
        field,
        "requires the tenancy section",
    );
}

#[test]
fn fr19_forged_ownership_is_rejected() {
    // A platform entry cannot spend a tenant route's budget, and vice versa.
    assert_rejected(
        &with(tenancy(), vec![limit("o", &["orders", "acme/orders"])]),
        "distributedRateLimits[0].routes[1]",
        "owner mismatch",
    );
    assert_rejected(
        &with(
            tenancy(),
            vec![owned("o", "acme", &["acme/orders", "orders"])],
        ),
        "distributedRateLimits[0].routes[1]",
        "owner mismatch",
    );
    assert_rejected(
        &with(tenancy(), vec![owned("o", "acme", &["globex/orders"])]),
        "distributedRateLimits[0].routes[0]",
        "owner mismatch",
    );
    validate_distributed(&with(
        tenancy(),
        vec![owned("o", "acme", &["acme/orders", "acme/carts"])],
    ))
    .unwrap();
}

#[test]
fn fr19_route_references() {
    assert_rejected(
        &with(base(), vec![limit("o", &["orders", "missing"])]),
        "distributedRateLimits[0].routes[1]",
        "route does not exist",
    );
    assert_rejected(
        &with(base(), vec![limit("o", &["legacy"])]),
        "distributedRateLimits[0].routes[0]",
        "redirect routes",
    );
    assert_rejected(
        &with(base(), vec![limit("o", &["orders", "orders"])]),
        "distributedRateLimits[0].routes[1]",
        "duplicate route",
    );
}

// ---------------------------------------------------------------------------------------------
// IDs: duplicates, independent owners, coverage
// ---------------------------------------------------------------------------------------------

#[test]
fn fr19_duplicate_and_conflicting_ids() {
    assert_rejected(
        &with(
            base(),
            vec![limit("o", &["orders"]), limit("o", &["orders-v2"])],
        ),
        "distributedRateLimits[1].id",
        "duplicate id",
    );
    // A tenant entry and a route entry of one owner share the id namespace too.
    assert_rejected(
        &with(
            tenancy(),
            vec![
                owned("o", "acme", &["acme/orders"]),
                tenant_limit("o", "globex"),
                tenant_limit("o", "acme"),
            ],
        ),
        "distributedRateLimits[2].id",
        "duplicate id",
    );
    // Acceptance case C: the same id under different owners is two buckets.
    validate_distributed(&with(
        tenancy(),
        vec![
            limit("orders", &["orders"]),
            owned("orders", "acme", &["acme/orders"]),
            owned("orders", "globex", &["globex/orders"]),
        ],
    ))
    .unwrap();
}

#[test]
fn fr19_a_route_is_covered_at_most_once() {
    assert_rejected(
        &with(
            base(),
            vec![
                limit("a", &["orders"]),
                limit("b", &["orders-v2", "orders"]),
            ],
        ),
        "distributedRateLimits[1].routes[1]",
        "route covered by more than one distributed limit",
    );
    // A route entry for a route whose owner also has a tenant entry: two checks per request.
    for limits in [
        vec![
            tenant_limit("t", "acme"),
            owned("o", "acme", &["acme/orders"]),
        ],
        vec![
            owned("o", "acme", &["acme/orders"]),
            tenant_limit("t", "acme"),
        ],
    ] {
        let index = limits
            .iter()
            .position(|l| l.kind == DistributedKind::Route)
            .unwrap();
        assert_rejected(
            &with(tenancy(), limits),
            &format!("distributedRateLimits[{index}].routes[0]"),
            "route covered by more than one distributed limit",
        );
    }
    // Another tenant's budget does not cover acme's routes.
    validate_distributed(&with(
        tenancy(),
        vec![
            tenant_limit("t", "globex"),
            owned("o", "acme", &["acme/orders"]),
        ],
    ))
    .unwrap();
}

// ---------------------------------------------------------------------------------------------
// Kubernetes translator fan-out (design section 7.3)
// ---------------------------------------------------------------------------------------------

/// Routes as the translator names them: `<ns>/<name>/r<rule>m<match>/p<port>/<host>` and the
/// GRPCRoute's lowered key `<ns>/grpcroute_<name>/...`; delegated tenant routes carry `<t>/`.
fn kubernetes(extra: &[(&str, Option<&str>)]) -> Config {
    let mut config = tenancy();
    let template = config.routes[0].clone();
    for (index, (id, tenant)) in extra.iter().enumerate() {
        let mut route = Route {
            id: (*id).to_owned(),
            path_prefix: Some(format!("/k{index}")),
            ..template.clone()
        };
        if let Some(tenant) = tenant {
            route.tenant = Some((*tenant).to_owned());
            route.host = format!("{tenant}.example.com");
            route.upstream = format!("{tenant}/u");
        }
        config.routes.push(route);
    }
    config.rate_limit_backend = Some(RateLimitBackend {
        gateway: Some("infra/public".to_owned()),
        ..backend()
    });
    config
}

const HTTP_A: &str = "shop/orders/r0m0/p80/api.example.com";
const HTTP_B: &str = "shop/orders/r1m0/p80/api.example.com";
const GRPC: &str = "shop/grpcroute_orders/r0m0/p80/api.example.com";
const OTHER: &str = "shop/payments/r0m0/p80/api.example.com";
const ACME_HTTP: &str = "acme/shop/orders/r0m0/p80/acme.example.com";
const ACME_OWN: &str = "acme/acme-shop/orders/r0m0/p80/acme.example.com";

fn k8s(limits: Vec<DistributedRateLimit>) -> Config {
    let mut config = kubernetes(&[
        (HTTP_A, None),
        (HTTP_B, None),
        (GRPC, None),
        (OTHER, None),
        (ACME_HTTP, Some("acme")),
        (ACME_OWN, Some("acme")),
    ]);
    config.distributed_rate_limits = limits;
    config
}

#[test]
fn fr19_translator_fan_out_is_valid() {
    // One policy "orders" fans out into one entry per target: an HTTPRoute and the same-name
    // GRPCRoute are distinct targets; a delegated tenant's HTTPRoute is owned by the tenant; a
    // tenant policy yields `<policy>/tenant`.
    let config = k8s(vec![
        limit("orders/httproute/shop/orders", &[HTTP_A, HTTP_B]),
        limit("orders/grpcroute/shop/orders", &[GRPC]),
        owned("orders/httproute/acme-shop/orders", "acme", &[ACME_OWN]),
        tenant_limit("budget/tenant", "globex"),
    ]);
    validate_distributed(&config).unwrap();
    // It passes the full validator (RL-05 enforces it).
    validate(&config).unwrap();
}

#[test]
fn fr19_translator_id_reuse_is_rejected() {
    let field = "distributedRateLimits[0].id";
    // Free-form ids are standalone only.
    assert_rejected(
        &k8s(vec![limit("orders", &[HTTP_A])]),
        field,
        "expected a translator id",
    );
    // Shape and kind must agree.
    assert_rejected(
        &k8s(vec![limit("orders/tenant", &[HTTP_A])]),
        field,
        "conflicting id",
    );
    assert_rejected(
        &k8s(vec![DistributedRateLimit {
            id: "orders/httproute/shop/orders".to_owned(),
            ..tenant_limit("x", "acme")
        }]),
        field,
        "conflicting id",
    );
    // One target has one owner: the same translated id under two owners is reuse.
    assert_rejected(
        &k8s(vec![
            limit("orders/httproute/shop/orders", &[HTTP_A]),
            owned("orders/httproute/shop/orders", "acme", &[ACME_HTTP]),
        ]),
        "distributedRateLimits[1].id",
        "already used by another owner",
    );
    // One target, one entry.
    assert_rejected(
        &k8s(vec![
            limit("orders/httproute/shop/orders", &[HTTP_A]),
            limit("orders/httproute/shop/orders", &[HTTP_B]),
        ]),
        "distributedRateLimits[1].id",
        "duplicate id",
    );
    // An entry may only list routes expanded from the object its id names.
    for (id, route) in [
        ("orders/httproute/shop/orders", OTHER),
        ("orders/httproute/shop/orders", GRPC),
        ("orders/grpcroute/shop/orders", HTTP_A),
        ("orders/httproute/shop/order", HTTP_A),
    ] {
        assert_rejected(
            &k8s(vec![limit(id, &[route])]),
            "distributedRateLimits[0].routes[0]",
            "does not belong to the target",
        );
    }
    // The owner qualification is stripped before matching.
    validate_distributed(&k8s(vec![owned(
        "orders/httproute/shop/orders",
        "acme",
        &[ACME_HTTP],
    )]))
    .unwrap();
    // Standalone backends keep free-form ids.
    let mut standalone = k8s(vec![limit("orders", &[HTTP_A, OTHER])]);
    standalone.rate_limit_backend = Some(backend());
    validate_distributed(&standalone).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Backend fields
// ---------------------------------------------------------------------------------------------

#[test]
fn fr19_backend_bounds_and_forms() {
    let cases: Vec<(&str, Edit<RateLimitBackend>, &str)> = vec![
        ("realm", Box::new(|b| b.realm = "Prod".into()), "[a-z0-9-]"),
        ("realm", Box::new(|b| b.realm = "a".repeat(33)), "[a-z0-9-]"),
        ("realm", Box::new(|b| b.realm = "prod-".into()), "[a-z0-9-]"),
        ("realm", Box::new(|b| b.realm = "a:b".into()), "[a-z0-9-]"),
        (
            "gateway",
            Box::new(|b| b.gateway = Some("infra/".into())),
            "<namespace>/<name>",
        ),
        (
            "gateway",
            Box::new(|b| b.gateway = Some("a/b/c".into())),
            "<namespace>/<name>",
        ),
        (
            "gateway",
            Box::new(|b| b.gateway = Some("Infra".into())),
            "<namespace>/<name>",
        ),
        (
            "endpoint",
            Box::new(|b| b.endpoint = "rediss://r:6380".into()),
            "without a scheme",
        ),
        (
            "endpoint",
            Box::new(|b| b.endpoint = "u:p@r:6380".into()),
            "without credentials",
        ),
        (
            "endpoint",
            Box::new(|b| b.endpoint = "redis".into()),
            "host:port",
        ),
        (
            "endpoint",
            Box::new(|b| b.endpoint = "redis:0".into()),
            "between 1 and 65535",
        ),
        (
            "endpoint",
            Box::new(|b| b.endpoint = "::1:6380".into()),
            "IPv6 in brackets",
        ),
        (
            "serverName",
            Box::new(|b| b.endpoint = "10.0.0.1:6380".into()),
            "required when endpoint is an IP",
        ),
        (
            "serverName",
            Box::new(|b| b.endpoint = "[::1]:6380".into()),
            "required when endpoint is an IP",
        ),
        (
            "serverName",
            Box::new(|b| b.server_name = Some("10.0.0.1".into())),
            "DNS name",
        ),
        (
            "serverName",
            Box::new(|b| b.server_name = Some("bad name".into())),
            "DNS name",
        ),
        ("caFile", Box::new(|b| b.ca_file = "".into()), "file path"),
        (
            "usernameFile",
            Box::new(|b| b.username_file = "".into()),
            "file path",
        ),
        (
            "passwordFile",
            Box::new(|b| b.password_file = "".into()),
            "file path",
        ),
        (
            "timeoutMs",
            Box::new(|b| b.timeout_ms = 0),
            "between 1 and 1000",
        ),
        (
            "timeoutMs",
            Box::new(|b| b.timeout_ms = 1001),
            "between 1 and 1000",
        ),
        (
            "connectTimeoutMs",
            Box::new(|b| b.connect_timeout_ms = 99),
            "between 100 and 10000",
        ),
        (
            "connectTimeoutMs",
            Box::new(|b| b.connect_timeout_ms = 10_001),
            "between 100 and 10000",
        ),
        (
            "maxConnections",
            Box::new(|b| b.max_connections = 0),
            "between 1 and 64",
        ),
        (
            "maxConnections",
            Box::new(|b| b.max_connections = 65),
            "between 1 and 64",
        ),
        (
            "tenantSharePercent",
            Box::new(|b| b.tenant_share_percent = 0),
            "between 1 and 100",
        ),
        (
            "tenantSharePercent",
            Box::new(|b| b.tenant_share_percent = 101),
            "between 1 and 100",
        ),
        (
            "platformReservePercent",
            Box::new(|b| b.platform_reserve_percent = 91),
            "between 0 and 90",
        ),
        (
            "breaker.failures",
            Box::new(|b| b.breaker.failures = 0),
            "between 1 and 100",
        ),
        (
            "breaker.failures",
            Box::new(|b| b.breaker.failures = 101),
            "between 1 and 100",
        ),
        (
            "breaker.openMs",
            Box::new(|b| b.breaker.open_ms = 99),
            "between 100 and 60000",
        ),
        (
            "breaker.openMs",
            Box::new(|b| b.breaker.open_ms = 60_001),
            "between 100 and 60000",
        ),
    ];
    for (field, change, message) in cases {
        let mut config = with(base(), Vec::new());
        change(config.rate_limit_backend.as_mut().unwrap());
        assert_rejected(&config, &format!("rateLimitBackend.{field}"), message);
    }
    let valid: Vec<Edit<RateLimitBackend>> = vec![
        Box::new(|b| b.gateway = Some("infra/public".into())),
        Box::new(|b| b.gateway = Some("infra/public.gw".into())),
        Box::new(|b| b.gateway = Some("edge".into())),
        Box::new(|b| {
            b.endpoint = "10.0.0.1:6380".into();
            b.server_name = Some("redis.internal.example".into());
        }),
        Box::new(|b| {
            b.endpoint = "[fd00::1]:6380".into();
            b.server_name = Some("redis.internal.example".into());
        }),
        Box::new(|b| {
            b.timeout_ms = 1_000;
            b.connect_timeout_ms = 100;
            b.max_connections = 64;
            b.tenant_share_percent = 100;
            b.platform_reserve_percent = 0;
            b.breaker.failures = 100;
            b.breaker.open_ms = 60_000;
        }),
    ];
    for change in valid {
        let mut config = with(base(), Vec::new());
        change(config.rate_limit_backend.as_mut().unwrap());
        validate_distributed(&config).unwrap();
    }
}

// ---------------------------------------------------------------------------------------------
// Backend files (`ferrum check --deep`, boot, reload and admin apply run validate_assets)
// ---------------------------------------------------------------------------------------------

fn ca_pem() -> Vec<u8> {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "redis-ca.invalid").unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    b.sign(&key, MessageDigest::sha256()).unwrap();
    b.build().to_pem().unwrap()
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    // Replace the file: an earlier read-only mode stops everyone but root from rewriting it.
    let _ = fs::remove_file(path);
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

const PASSWORD: &str = "canary-secret-0123456789-abcdefghijklmnop";

struct Files {
    dir: tempfile::TempDir,
    backend: RateLimitBackend,
}

fn files() -> Files {
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.crt");
    let user = dir.path().join("username");
    let pass = dir.path().join("password");
    write_mode(&ca, &ca_pem(), 0o644);
    write_mode(&user, b"ferrum-gw\n", 0o644);
    write_mode(&pass, format!("{PASSWORD}\n").as_bytes(), 0o600);
    let backend = RateLimitBackend {
        ca_file: ca,
        username_file: user,
        password_file: pass,
        ..backend()
    };
    Files { dir, backend }
}

fn file_error(backend: &RateLimitBackend) -> ConfigError {
    let error = read_backend_files(backend).unwrap_err();
    assert!(!error.to_string().contains("canary"), "{error}");
    error
}

#[test]
fn fr19_backend_files_are_checked() {
    let f = files();
    let read = read_backend_files(&f.backend).unwrap();
    assert_eq!(read.ca.len(), 1);
    assert_eq!(read.username, "ferrum-gw");
    assert_eq!(read.password, PASSWORD.as_bytes());
    let debug = format!("{read:?}");
    assert!(
        !debug.contains("canary") && !debug.contains("ferrum-gw"),
        "{debug}"
    );
    // Kubelet-owned Secret files are root:<fsGroup> 0440: group read is allowed.
    let pass = &f.backend.password_file;
    for mode in [0o400, 0o440, 0o640] {
        write_mode(pass, PASSWORD.as_bytes(), mode);
        read_backend_files(&f.backend).unwrap();
    }
    for mode in [0o660, 0o604, 0o641, 0o650, 0o644] {
        write_mode(pass, PASSWORD.as_bytes(), mode);
        let error = file_error(&f.backend);
        assert_eq!(error.field(), "rateLimitBackend.passwordFile", "{mode:o}");
        assert!(
            error.message().contains("must not be writable by group"),
            "{error}"
        );
    }
    for bad in [
        "short".to_owned(),
        format!("{PASSWORD}\u{7}"),
        "x".repeat(4097),
    ] {
        write_mode(pass, bad.as_bytes(), 0o600);
        assert_eq!(
            file_error(&f.backend).field(),
            "rateLimitBackend.passwordFile"
        );
    }
    write_mode(pass, format!("{PASSWORD}\r\n").as_bytes(), 0o600);
    assert_eq!(
        read_backend_files(&f.backend).unwrap().password,
        PASSWORD.as_bytes()
    );

    let user = &f.backend.username_file;
    for bad in [
        "",
        "\n",
        "ferrum gw",
        "ferrum\tgw",
        "ferrum-gw\n\n",
        &"u".repeat(129),
    ] {
        fs::write(user, bad).unwrap();
        assert_eq!(
            file_error(&f.backend).field(),
            "rateLimitBackend.usernameFile",
            "{bad:?}"
        );
    }
    fs::write(user, "u".repeat(128)).unwrap();
    read_backend_files(&f.backend).unwrap();

    let ca = &f.backend.ca_file;
    fs::write(ca, "not a certificate").unwrap();
    assert_eq!(file_error(&f.backend).field(), "rateLimitBackend.caFile");
    let one = ca_pem();
    fs::write(ca, one.repeat(17)).unwrap();
    assert!(file_error(&f.backend).message().contains("1 to 16"));
    fs::write(ca, one.repeat(16)).unwrap();
    read_backend_files(&f.backend).unwrap();
    fs::write(ca, vec![b'#'; 64 * 1024 + 1]).unwrap();
    assert_eq!(file_error(&f.backend).field(), "rateLimitBackend.caFile");
    fs::remove_file(ca).unwrap();
    assert_eq!(file_error(&f.backend).field(), "rateLimitBackend.caFile");

    // validate_assets runs the same checks.
    let mut config = with(base(), Vec::new());
    config.rate_limit_backend = Some(f.backend.clone());
    assert_eq!(
        validate_assets(&config).unwrap_err().field(),
        "rateLimitBackend.caFile"
    );
    write_mode(ca, &one, 0o644);
    validate_assets(&config).unwrap();
    drop(f.dir);
}

#[test]
fn fr19_backend_paths_are_relative_to_the_config_file() {
    let f = files();
    let yaml = format!(
        "{BASE}rateLimitBackend:\n  realm: prod-eu1\n  endpoint: redis.internal.example:6380\n  caFile: ca.crt\n  usernameFile: username\n  passwordFile: password\n"
    );
    let path = f.dir.path().join("ferrum.yaml");
    fs::write(&path, yaml).unwrap();
    let config = load(&path).unwrap();
    let backend = config.rate_limit_backend.as_ref().unwrap();
    assert_eq!(backend.ca_file, f.dir.path().join("ca.crt"));
    assert_eq!(backend.password_file, f.dir.path().join("password"));
    validate_assets(&config).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Tenants may not author (design section 2.3)
// ---------------------------------------------------------------------------------------------

#[test]
fn fr19_tenant_slices_cannot_carry_distributed_fields() {
    let slice = include_str!("../../../config/examples/tenancy-slice.yaml");
    parse_slice(slice.as_bytes()).expect("positive control");
    let api = "apiVersion: ferrum.io/v1alpha1\n";
    let cases = [
        (format!("{api}{LIMITS_YAML}"), "distributedRateLimits"),
        (format!("{api}{BACKEND_YAML}"), "rateLimitBackend"),
        (format!("{slice}{LIMITS_YAML}"), "distributedRateLimits"),
        (
            format!("{api}routes:\n  - {{id: r, listener: public, host: a.example.com, upstream: u, distributedRateLimits: []}}\n"),
            "routes[0].distributedRateLimits",
        ),
        (
            format!("{api}upstreams:\n  - {{id: u, endpoints: [], rateLimitBackend: {{}}}}\n"),
            "upstreams[0].rateLimitBackend",
        ),
        (
            r#"{"apiVersion":"ferrum.io/v1alpha1","distributedRateLimits":[{"id":"x","routes":["r"],"requestsPerSecond":1,"burst":1,"generation":1,"failureMode":"open"}]}"#.to_owned(),
            "distributedRateLimits",
        ),
    ];
    for (body, field) in cases {
        let error = parse_slice(body.as_bytes()).unwrap_err();
        assert_eq!(error.field(), field, "{error}");
        assert!(error.message().contains("unknown field"), "{error}");
    }
}

// ---------------------------------------------------------------------------------------------
// Generation guard (design section 8)
// ---------------------------------------------------------------------------------------------

#[test]
fn fr19_generation_guard() {
    let active = with(
        tenancy(),
        vec![limit("orders", &["orders"]), tenant_limit("t", "acme")],
    );
    let change = |f: &dyn Fn(&mut Config)| {
        let mut candidate = active.clone();
        f(&mut candidate);
        check_generations(&active, &candidate)
    };
    let field_of = |r: Result<(), ConfigError>| r.unwrap_err().field().to_owned();
    // Unchanged, failure mode only, or a raised generation: fine.
    change(&|_| {}).unwrap();
    change(&|c| c.distributed_rate_limits[0].failure_mode = FailureMode::Open).unwrap();
    change(&|c| {
        c.distributed_rate_limits[0].requests_per_second = 5;
        c.distributed_rate_limits[0].generation = 2;
    })
    .unwrap();
    change(&|c| c.distributed_rate_limits[1].generation = 9).unwrap();
    // Parameter change without a bump.
    let error = change(&|c| c.distributed_rate_limits[1].burst = 1).unwrap_err();
    assert_eq!(error.field(), "distributedRateLimits[1].generation");
    assert!(error.message().contains("must be higher than 1"), "{error}");
    assert_eq!(
        field_of(change(
            &|c| c.distributed_rate_limits[0].requests_per_second = 1
        )),
        "distributedRateLimits[0].generation"
    );
    // The field path is the candidate's index.
    assert_eq!(
        field_of(change(&|c| {
            c.distributed_rate_limits.reverse();
            c.distributed_rate_limits[1].burst = 7;
        })),
        "distributedRateLimits[1].generation"
    );
    // Never decrease, even back to old parameters (rollback is roll-forward).
    let newer = with(
        tenancy(),
        vec![DistributedRateLimit {
            generation: 5,
            ..limit("orders", &["orders"])
        }],
    );
    let older = with(
        tenancy(),
        vec![DistributedRateLimit {
            generation: 4,
            ..limit("orders", &["orders"])
        }],
    );
    let error = check_generations(&newer, &older).unwrap_err();
    assert!(error.message().contains("must not decrease"), "{error}");
    // A different identity (realm, gateway, owner, kind or id) is a new bucket.
    let identity_changes: Vec<Edit<Config>> = vec![
        Box::new(|c| c.rate_limit_backend.as_mut().unwrap().realm = "staging".into()),
        Box::new(|c| c.rate_limit_backend.as_mut().unwrap().gateway = Some("edge".into())),
        Box::new(|c| c.distributed_rate_limits[0].id = "orders-2".into()),
        Box::new(|c| c.distributed_rate_limits[0].owner = Some("acme".into())),
        Box::new(|c| c.distributed_rate_limits.clear()),
    ];
    for f in identity_changes {
        let mut candidate = older.clone();
        f(&mut candidate);
        check_generations(&newer, &candidate).unwrap();
    }
    // Without a backend on either side nothing is constrained.
    check_generations(&base(), &newer).unwrap();
    check_generations(&newer, &base()).unwrap();
}
