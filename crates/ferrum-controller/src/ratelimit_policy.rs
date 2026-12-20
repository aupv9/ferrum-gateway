//! FR-19 distributed rate limit policy (design `docs/distributed-rate-limiting-design.md` section
//! 7.1): a platform-authored document (`ratelimit.yaml`), rendered by Helm into a ConfigMap of the
//! controller's namespace and **mounted** (not watched). A change rolls the controller, so every
//! reconcile sees one immutable view (`Arc<RateLimitPolicy>`).
//!
//! * [`parse_policy`] / [`load_policy`]: strict parsing (unknown fields, tags and non-boolean
//!   booleans are rejected) and validation. Errors carry a field path or a short reason, never
//!   document content. At boot a missing, unreadable or invalid file is fatal (exit 1), like the
//!   tenancy policy: an invalid document never becomes active.
//! * [`require_tenancy`]: `tenant:` policies need delegated tenancy (`--tenancy-configmap`).
//! * [`record_gateway`]: feeds one Gateway's [`GatewayLimits`] (from
//!   [`ferrum_gwapi::gateway_limits`]) into `ferrum_controller_ratelimit_targets` and logs targets
//!   that are not active (policy names and target ids only).
//!
//! The translation itself (target resolution, `no_backend` refusals, IDs) is pure and lives in
//! `ferrum_gwapi::ratelimit`.

use std::io::Read as _;
use std::path::Path;

use ferrum_gwapi::ratelimit::target_kind;
use ferrum_gwapi::{
    GatewayLimits, ObjectKey, PolicyBackend, PolicyBinding, PolicyEntry, RateLimitPolicy,
    TargetRef, TargetState,
};
use ferrum_model::{BackendBreaker, FailureMode};
use serde::Deserialize;

use crate::health::Metrics;
use crate::policy::short;

/// ConfigMap key and file name of the policy.
pub const POLICY_KEY: &str = "ratelimit.yaml";
/// Size cap of the document.
pub const MAX_POLICY_BYTES: usize = 256 * 1024;
/// Optional `apiVersion` of the document.
pub const POLICY_API_VERSION: &str = "ferrum.io/v1alpha1";
/// Optional `kind` of the document.
pub const POLICY_KIND: &str = "DistributedRateLimitPolicy";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Document {
    #[serde(default)]
    api_version: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    backends: Vec<BackendDoc>,
    #[serde(default)]
    policies: Vec<PolicyDoc>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BackendDoc {
    gateway: String,
    realm: String,
    endpoint: String,
    #[serde(default)]
    server_name: Option<String>,
    secret_name: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    connect_timeout_ms: Option<u64>,
    #[serde(default)]
    max_connections: Option<usize>,
    #[serde(default)]
    tenant_share_percent: Option<u8>,
    #[serde(default)]
    platform_reserve_percent: Option<u8>,
    #[serde(default)]
    breaker: Option<BackendBreaker>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyDoc {
    name: String,
    #[serde(default)]
    target_refs: Option<Vec<TargetRefDoc>>,
    #[serde(default)]
    tenant: Option<String>,
    requests_per_second: u32,
    burst: u32,
    generation: u32,
    failure_mode: FailureMode,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TargetRefDoc {
    #[serde(default)]
    group: Option<String>,
    kind: String,
    namespace: String,
    name: String,
}

/// Parses and validates a policy document.
pub fn parse_policy(text: &str) -> Result<RateLimitPolicy, String> {
    if text.len() > MAX_POLICY_BYTES {
        return Err(format!("{POLICY_KEY} exceeds {MAX_POLICY_BYTES} bytes"));
    }
    let options = serde_saphyr::options! {
        reject_unsupported_tags: true,
        strict_booleans: true,
        with_snippet: false,
    };
    let doc: Document = serde_saphyr::with_deserializer_from_str_with_options(text, options, |d| {
        Document::deserialize(d)
    })
    .map_err(|e| {
        format!(
            "{POLICY_KEY} is not a valid distributed rate limit policy: {}",
            short(&e)
        )
    })?;
    if doc
        .api_version
        .as_deref()
        .is_some_and(|v| v != POLICY_API_VERSION)
    {
        return Err(format!("apiVersion: expected {POLICY_API_VERSION}"));
    }
    if doc.kind.as_deref().is_some_and(|k| k != POLICY_KIND) {
        return Err(format!("kind: expected {POLICY_KIND}"));
    }
    let mut policy = RateLimitPolicy::default();
    for (i, b) in doc.backends.into_iter().enumerate() {
        let Some((namespace, name)) = b.gateway.split_once('/') else {
            return Err(format!(
                "backends[{i}].gateway: expected <namespace>/<name>"
            ));
        };
        let gateway = ObjectKey {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        };
        let mut entry = PolicyBackend::new(gateway, &b.secret_name, &b.realm, &b.endpoint);
        let backend = &mut entry.backend;
        backend.server_name = b.server_name;
        if let Some(v) = b.timeout_ms {
            backend.timeout_ms = v;
        }
        if let Some(v) = b.connect_timeout_ms {
            backend.connect_timeout_ms = v;
        }
        if let Some(v) = b.max_connections {
            backend.max_connections = v;
        }
        if let Some(v) = b.tenant_share_percent {
            backend.tenant_share_percent = v;
        }
        if let Some(v) = b.platform_reserve_percent {
            backend.platform_reserve_percent = v;
        }
        if let Some(v) = b.breaker {
            backend.breaker = v;
        }
        policy.backends.push(entry);
    }
    for (i, p) in doc.policies.into_iter().enumerate() {
        let binding = match (p.target_refs, p.tenant) {
            (Some(refs), None) => {
                let mut targets = Vec::with_capacity(refs.len());
                for (j, r) in refs.into_iter().enumerate() {
                    let Some(kind) = target_kind(r.group.as_deref(), &r.kind) else {
                        return Err(format!(
                            "policies[{i}].targetRefs[{j}].kind: expected HTTPRoute or GRPCRoute of gateway.networking.k8s.io"
                        ));
                    };
                    targets.push(TargetRef {
                        kind,
                        key: ObjectKey {
                            namespace: r.namespace,
                            name: r.name,
                        },
                    });
                }
                PolicyBinding::Routes(targets)
            }
            (None, Some(tenant)) => PolicyBinding::Tenant(tenant),
            _ => {
                return Err(format!(
                    "policies[{i}]: expected exactly one of targetRefs and tenant"
                ));
            }
        };
        policy.policies.push(PolicyEntry {
            name: p.name,
            binding,
            requests_per_second: p.requests_per_second,
            burst: p.burst,
            generation: p.generation,
            failure_mode: p.failure_mode,
        });
    }
    policy.validate()?;
    Ok(policy)
}

/// Reads and parses the mounted policy file (`--rate-limit-policy`).
pub fn load_policy(path: &Path) -> Result<RateLimitPolicy, String> {
    let file = std::fs::File::open(path).map_err(|e| {
        format!(
            "cannot open the distributed rate limit policy: {}",
            e.kind()
        )
    })?;
    let mut text = String::new();
    file.take(MAX_POLICY_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|e| {
            format!(
                "cannot read the distributed rate limit policy: {}",
                e.kind()
            )
        })?;
    parse_policy(&text)
}

/// `tenant:` policies need delegated tenancy; refuse to start without it.
pub fn require_tenancy(policy: &RateLimitPolicy, tenancy_enabled: bool) -> Result<(), String> {
    if policy.has_tenant_policies() && !tenancy_enabled {
        return Err(
            "the distributed rate limit policy budgets tenants (tenant:) but tenancy is off (--tenancy-configmap)"
                .to_owned(),
        );
    }
    Ok(())
}

/// Records one Gateway's targets in the gauge and logs the ones that are not active.
pub fn record_gateway(metrics: &Metrics, gateway: &ObjectKey, limits: &GatewayLimits) {
    let label = format!("{}/{}", gateway.namespace, gateway.name);
    metrics.set_ratelimit_targets(&label, &limits.states());
    for t in limits
        .targets
        .iter()
        .filter(|t| t.state != TargetState::Active)
    {
        tracing::warn!(
            gateway = %label,
            target = %t.id,
            state = t.state.as_str(),
            reason = %t.message,
            "distributed rate limit target is not active"
        );
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Reusable FR-19 status and gauge cases (for RL-07's reconcile tests too): a policy
    //! document, invalid documents, and per-Gateway inputs of [`ferrum_gwapi::gateway_limits`]
    //! with the expected `ferrum_controller_ratelimit_targets` values.

    use std::collections::BTreeMap;

    use ferrum_gwapi::ratelimit::Refusal;
    use ferrum_gwapi::{
        GatewayLimits, ObjectKey, RateLimitBindings, RateLimitPolicy, Readiness, TargetState,
    };
    use ferrum_model::{Config, Limits, Route, RouteRedirect, TenancyConfig};

    use crate::health::Metrics;

    /// Targets, in order: 0 `orders/httproute/shop/orders`, 1 `orders/grpcroute/shop/orders`,
    /// 2 `ghost/httproute/shop/ghost` (no such route), 3 `acme-total/tenant`.
    pub(crate) const POLICY: &str = "\
apiVersion: ferrum.io/v1alpha1
kind: DistributedRateLimitPolicy
backends:
  - gateway: infra/public
    realm: prod-eu1
    endpoint: redis-primary.cache.svc.cluster.local:6380
    serverName: redis-primary.cache.svc.cluster.local
    secretName: ferrum-redis-public-v1
    timeoutMs: 50
    maxConnections: 8
  - gateway: infra/internal
    realm: prod-eu1
    endpoint: redis-primary.cache.svc.cluster.local:6380
    secretName: ferrum-redis-internal-v1
policies:
  - name: orders
    targetRefs:
      - {kind: HTTPRoute, namespace: shop, name: orders}
      - {kind: GRPCRoute, namespace: shop, name: orders}
    requestsPerSecond: 100
    burst: 200
    generation: 1
    failureMode: closed
  - name: ghost
    targetRefs:
      - {group: gateway.networking.k8s.io, kind: HTTPRoute, namespace: shop, name: ghost}
    requestsPerSecond: 5
    burst: 5
    generation: 2
    failureMode: open
  - name: acme-total
    tenant: acme
    requestsPerSecond: 1000
    burst: 2000
    generation: 1
    failureMode: open
";

    /// The Helm default (`policy: {backends: [], policies: []}`).
    pub(crate) const EMPTY: &str = "backends: []\npolicies: []\n";

    /// (document, expected start of the error) of documents that must never become active.
    pub(crate) const INVALID: &[(&str, &str)] = &[
        ("policies: [{name: a}]\n", POLICY_ERR),
        ("bogus: 1\n", POLICY_ERR),
        ("kind: Other\n", "kind:"),
        ("apiVersion: v2\n", "apiVersion:"),
        (
            "policies: [{name: a, targetRefs: [{kind: HTTPRoute, namespace: s, name: r}], requestsPerSecond: 1, burst: 1, generation: 1}]\n",
            POLICY_ERR,
        ),
        (
            "policies: [{name: a, targetRefs: [{kind: HTTPRoute, namespace: s, name: r}], requestsPerSecond: 1, burst: 1, generation: 1, failureMode: maybe}]\n",
            POLICY_ERR,
        ),
        (
            "policies: [{name: a, requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[0]: expected exactly one",
        ),
        (
            "policies: [{name: a, tenant: acme, targetRefs: [], requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[0]: expected exactly one",
        ),
        (
            "policies: [{name: a, targetRefs: [], requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[0].targetRefs:",
        ),
        (
            "policies: [{name: a, targetRefs: [{kind: Service, namespace: s, name: r}], requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[0].targetRefs[0].kind:",
        ),
        (
            "policies: [{name: a, targetRefs: [{group: x.io, kind: HTTPRoute, namespace: s, name: r}], requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[0].targetRefs[0].kind:",
        ),
        (
            "policies: [{name: a, targetRefs: [{kind: HTTPRoute, namespace: S, name: r}], requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[0].targetRefs[0]:",
        ),
        (
            "policies: [{name: Bad, tenant: acme, requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[0].name:",
        ),
        (
            "policies: [{name: a, tenant: acme, requestsPerSecond: 0, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[0].requestsPerSecond:",
        ),
        (
            "policies: [{name: a, tenant: acme, requestsPerSecond: 1, burst: 1000001, generation: 1, failureMode: open}]\n",
            "policies[0].burst:",
        ),
        (
            "policies: [{name: a, tenant: acme, requestsPerSecond: 1, burst: 1, generation: 0, failureMode: open}]\n",
            "policies[0].generation:",
        ),
        (
            "policies: [{name: a, tenant: platform, requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[0].tenant:",
        ),
        (
            "policies: [{name: a, tenant: acme, requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}, {name: a, tenant: globex, requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[1].name:",
        ),
        (
            "policies: [{name: a, tenant: acme, requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}, {name: b, tenant: acme, requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[1].tenant:",
        ),
        (
            "policies: [{name: a, targetRefs: [{kind: HTTPRoute, namespace: s, name: r}, {kind: HTTPRoute, namespace: s, name: r}], requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[0].targetRefs[1]: duplicate",
        ),
        (
            "policies: [{name: a, targetRefs: [{kind: HTTPRoute, namespace: s, name: r}], requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}, {name: b, targetRefs: [{kind: HTTPRoute, namespace: s, name: r}], requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}]\n",
            "policies[1].targetRefs[0]: the route is already bound",
        ),
        (
            "backends: [{gateway: public, realm: r, endpoint: 'h:1', secretName: s}]\n",
            "backends[0].gateway:",
        ),
        (
            "backends: [{gateway: infra/public, realm: r, endpoint: 'h:1', secretName: s}, {gateway: infra/public, realm: r, endpoint: 'h:1', secretName: t}]\n",
            "backends[1].gateway:",
        ),
        (
            "backends: [{gateway: infra/public, realm: Prod, endpoint: 'h:1', secretName: s}]\n",
            "backends[0].realm:",
        ),
        (
            "backends: [{gateway: infra/public, realm: r, endpoint: 'redis://h:1', secretName: s}]\n",
            "backends[0].endpoint:",
        ),
        (
            "backends: [{gateway: infra/public, realm: r, endpoint: '10.0.0.1:6380', secretName: s}]\n",
            "backends[0].serverName:",
        ),
        (
            "backends: [{gateway: infra/public, realm: r, endpoint: 'h:1', secretName: s, timeoutMs: 5000}]\n",
            "backends[0].timeoutMs:",
        ),
        (
            "backends: [{gateway: infra/public, realm: r, endpoint: 'h:1', secretName: s, maxConnections: 0}]\n",
            "backends[0].maxConnections:",
        ),
        (
            "backends: [{gateway: infra/public, realm: r, endpoint: 'h:1', secretName: s, breaker: {failures: 0}}]\n",
            "backends[0].breaker.failures:",
        ),
        (
            "backends: [{gateway: infra/public, realm: r, endpoint: 'h:1', secretName: Bad_Name}]\n",
            "backends[0].secretName:",
        ),
        (
            "backends: [{gateway: infra/public, realm: r, endpoint: 'h:1', secretName: s, password: inline}]\n",
            POLICY_ERR,
        ),
        ("not: [valid", POLICY_ERR),
    ];

    const POLICY_ERR: &str = "ratelimit.yaml is not a valid distributed rate limit policy";

    pub(crate) fn policy() -> RateLimitPolicy {
        super::parse_policy(POLICY).expect("fixture policy")
    }

    pub(crate) fn gw(namespace: &str, name: &str) -> ObjectKey {
        ObjectKey {
            namespace: namespace.into(),
            name: name.into(),
        }
    }

    /// A compiled route with the translator's ID shape (`<ns>/<name>/r<rule>m0/p80/<host>`,
    /// `<tenant>/` qualified when `tenant` is set).
    pub(crate) fn route(object: &str, rule: usize, tenant: Option<&str>, redirect: bool) -> Route {
        let local = format!("{object}/r{rule}m0/p80/a.example.com");
        Route {
            id: match tenant {
                Some(t) => format!("{t}/{local}"),
                None => local,
            },
            listener: "p80".into(),
            // Tenant `acme` claims `a.example.com` (`acme_tenancy`); platform routes stay
            // outside the claim so the config is valid in delegated mode.
            host: if tenant.is_some() {
                "a.example.com"
            } else {
                "www.example.com"
            }
            .into(),
            path_prefix: Some(format!("/{object}/r{rule}")),
            upstream: match (redirect, tenant) {
                (true, _) => String::new(),
                (false, Some(t)) => format!("{t}/u"),
                (false, None) => "u".into(),
            },
            tenant: tenant.map(str::to_owned),
            redirect: redirect.then(|| RouteRedirect {
                scheme: None,
                hostname: Some("b.example.com".into()),
                port: None,
                path: None,
                status_code: 302,
            }),
            ..Default::default()
        }
    }

    /// A valid compiled config (listener `p80`, a dynamic upstream `u` or `<tenant>/u` per
    /// owner), so the applied candidate passes the full validation the pods run (RL-05).
    pub(crate) fn config(routes: Vec<Route>, tenancy: Option<TenancyConfig>) -> Config {
        let mut owners: Vec<Option<String>> = routes.iter().map(|r| r.tenant.clone()).collect();
        owners.sort();
        owners.dedup();
        let upstreams = owners
            .into_iter()
            .map(|tenant| {
                let id = tenant.as_ref().map_or("u".to_owned(), |t| format!("{t}/u"));
                serde_json::from_value(serde_json::json!({
                    "id": id, "tenant": tenant,
                    "dynamic": true, "endpoints": [],
                }))
                .expect("upstream")
            })
            .collect();
        Config {
            api_version: ferrum_model::API_VERSION.to_owned(),
            listeners: vec![
                serde_json::from_value(serde_json::json!(
                    {"name": "p80", "bind": "0.0.0.0:80", "protocol": "http"}
                ))
                .expect("listener"),
            ],
            routes,
            upstreams,
            limits: Limits::default(),
            admin: None,
            telemetry: None,
            tenancy,
            rate_limit_backend: None,
            distributed_rate_limits: Vec::new(),
        }
    }

    pub(crate) fn acme_tenancy() -> TenancyConfig {
        serde_json::from_value(serde_json::json!({
            "tenants": [{"id": "acme", "hosts": ["a.example.com"], "gateways": ["infra/public"]}]
        }))
        .expect("tenancy")
    }

    /// Bindings as the translator records them: `routes` maps compiled IDs to target indexes.
    pub(crate) fn bindings(
        usable: bool,
        routes: &[(&Route, usize)],
        blocked: &[(usize, TargetState, Option<&str>)],
    ) -> RateLimitBindings {
        RateLimitBindings {
            backend_usable: usable,
            routes: routes.iter().map(|(r, t)| (r.id.clone(), *t)).collect(),
            blocked: blocked
                .iter()
                .map(|(t, state, owner)| {
                    (
                        *t,
                        Refusal {
                            state: *state,
                            owner: owner.map(str::to_owned),
                            message: "refused".into(),
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>(),
        }
    }

    pub(crate) struct GatewayCase {
        pub gateway: ObjectKey,
        pub config: Config,
        pub bindings: RateLimitBindings,
        pub readiness: Readiness,
    }

    pub(crate) struct StatusCase {
        pub name: &'static str,
        pub gateways: Vec<GatewayCase>,
        /// Expected gauge in `TargetState::ALL` order: active, pending, unmatched, no_backend,
        /// invalid.
        pub expect: [u64; 5],
        /// Gateways whose candidate must be refused (`GatewayLimits::error`).
        pub refused: usize,
    }

    /// The status and unmatched-count cases over [`POLICY`].
    pub(crate) fn status_cases() -> Vec<StatusCase> {
        let public = gw("infra", "public");
        let internal = gw("infra", "internal");
        let http = [
            route("shop/orders", 0, None, false),
            route("shop/orders", 1, None, false),
            route("shop/orders", 2, None, true),
        ];
        let grpc = route("shop/grpcroute_orders", 0, None, false);
        let other = route("shop/other", 0, None, false);
        let acme = route("ns-acme/web", 0, Some("acme"), false);
        let bound = |usable| {
            bindings(
                usable,
                &[(&http[0], 0), (&http[1], 0), (&http[2], 0), (&grpc, 1)],
                &[],
            )
        };
        let all = || {
            let mut v = http.to_vec();
            v.push(grpc.clone());
            v.push(other.clone());
            v
        };
        vec![
            StatusCase {
                name: "route and grpc targets active, the rest unmatched",
                gateways: vec![GatewayCase {
                    gateway: public.clone(),
                    config: config(all(), None),
                    bindings: bound(true),
                    readiness: Readiness::Ready,
                }],
                expect: [2, 0, 2, 0, 0],
                refused: 0,
            },
            StatusCase {
                name: "data plane not rolled out: pending",
                gateways: vec![GatewayCase {
                    gateway: public.clone(),
                    config: config(all(), None),
                    bindings: bound(true),
                    readiness: Readiness::Pending,
                }],
                expect: [0, 2, 2, 0, 0],
                refused: 0,
            },
            StatusCase {
                name: "same targets on two Gateways count twice, unmatched once",
                gateways: vec![
                    GatewayCase {
                        gateway: public.clone(),
                        config: config(all(), None),
                        bindings: bound(true),
                        readiness: Readiness::Ready,
                    },
                    GatewayCase {
                        gateway: internal.clone(),
                        config: config(all(), None),
                        bindings: bound(true),
                        readiness: Readiness::Ready,
                    },
                ],
                expect: [4, 0, 2, 0, 0],
                refused: 0,
            },
            StatusCase {
                name: "Gateway without backend: refused routes are no_backend",
                gateways: vec![GatewayCase {
                    gateway: gw("infra", "other"),
                    config: config(vec![other.clone()], None),
                    bindings: bindings(
                        false,
                        &[],
                        &[
                            (0, TargetState::NoBackend, None),
                            (1, TargetState::NoBackend, None),
                        ],
                    ),
                    readiness: Readiness::Ready,
                }],
                expect: [0, 0, 2, 2, 0],
                refused: 0,
            },
            StatusCase {
                name: "route excluded by overflow: nothing emitted, unmatched",
                gateways: vec![GatewayCase {
                    gateway: public.clone(),
                    config: config(vec![other.clone()], None),
                    bindings: bound(true),
                    readiness: Readiness::Ready,
                }],
                expect: [0, 0, 4, 0, 0],
                refused: 0,
            },
            StatusCase {
                name: "tenant budget active in delegated mode",
                gateways: vec![GatewayCase {
                    gateway: public.clone(),
                    config: config(vec![acme.clone(), other.clone()], Some(acme_tenancy())),
                    bindings: bindings(true, &[], &[]),
                    readiness: Readiness::Ready,
                }],
                expect: [1, 0, 3, 0, 0],
                refused: 0,
            },
            StatusCase {
                name: "conflicting bindings refuse the route target, the tenant budget stays",
                gateways: vec![GatewayCase {
                    gateway: public.clone(),
                    config: config(vec![acme.clone()], Some(acme_tenancy())),
                    bindings: bindings(true, &[], &[(0, TargetState::Invalid, Some("acme"))]),
                    readiness: Readiness::Ready,
                }],
                expect: [1, 0, 2, 0, 1],
                refused: 0,
            },
            StatusCase {
                name: "candidate rejected by validate_distributed: every target invalid",
                gateways: vec![GatewayCase {
                    gateway: public.clone(),
                    // A tenant route without the tenancy section: kind tenant is invalid.
                    config: config(vec![http[0].clone(), acme.clone()], None),
                    bindings: bindings(true, &[(&http[0], 0)], &[]),
                    readiness: Readiness::Ready,
                }],
                expect: [0, 0, 2, 0, 2],
                refused: 1,
            },
        ]
    }

    /// Runs a case into `metrics` (one `record_gateway` per Gateway) and returns the lookups.
    pub(crate) fn run(
        case: &StatusCase,
        policy: &RateLimitPolicy,
        metrics: &Metrics,
    ) -> Vec<GatewayLimits> {
        metrics.set_ratelimit_policy(Some(policy.target_count()));
        case.gateways
            .iter()
            .map(|g| {
                let limits = ferrum_gwapi::gateway_limits(
                    policy,
                    &g.gateway,
                    &g.bindings,
                    &g.config,
                    g.readiness,
                );
                super::record_gateway(metrics, &g.gateway, &limits);
                limits
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::*;
    use super::*;
    use ferrum_gwapi::GatewayLimits;
    use ferrum_model::{DistributedKind, FailureMode};

    #[test]
    fn fr19_policy_document_parses_with_defaults_and_mount_paths() {
        let p = policy();
        assert_eq!(p.backends.len(), 2);
        let public = p.backend_for(&gw("infra", "public")).expect("public");
        assert_eq!(public.secret_name, "ferrum-redis-public-v1");
        assert_eq!(public.backend.gateway.as_deref(), Some("infra/public"));
        assert_eq!(
            public.backend.ca_file,
            Path::new("/etc/ferrum/ratelimit-backend/ca.crt")
        );
        assert_eq!(
            public.backend.password_file,
            Path::new("/etc/ferrum/ratelimit-backend/password")
        );
        assert_eq!(public.backend.connect_timeout_ms, 1_000);
        let internal = p.backend_for(&gw("infra", "internal")).expect("internal");
        assert_eq!(internal.backend.server_name, None);
        assert_eq!(
            p.backend_secret(&gw("infra", "internal")),
            Some(gw("infra", "ferrum-redis-internal-v1"))
        );
        assert_eq!(p.backend_secret(&gw("infra", "other")), None);
        let ids: Vec<String> = p.targets().into_iter().map(|t| t.id).collect();
        assert_eq!(
            ids,
            vec![
                "orders/httproute/shop/orders",
                "orders/grpcroute/shop/orders",
                "ghost/httproute/shop/ghost",
                "acme-total/tenant",
            ]
        );
        assert_eq!(p.target_count(), 4);
        assert_eq!(p.policies[1].failure_mode, FailureMode::Open);
        assert!(p.has_tenant_policies());
        let empty = parse_policy(EMPTY).expect("empty");
        assert_eq!(empty, RateLimitPolicy::default());
        assert!(!empty.has_tenant_policies());
    }

    #[test]
    fn fr19_invalid_documents_never_become_active() {
        for (doc, want) in INVALID {
            let e = parse_policy(doc).expect_err(doc);
            assert!(e.starts_with(want), "{doc}\n=> {e}");
        }
        let big = format!("{EMPTY}#{}", "x".repeat(MAX_POLICY_BYTES));
        assert!(parse_policy(&big).is_err());
        // more targets than one config may carry
        let refs: Vec<String> = (0..=ferrum_model::MAX_DISTRIBUTED_RATE_LIMITS)
            .map(|i| format!("{{kind: HTTPRoute, namespace: s, name: r{i}}}"))
            .collect();
        let doc = format!(
            "policies: [{{name: a, targetRefs: [{}], requestsPerSecond: 1, burst: 1, generation: 1, failureMode: open}}]\n",
            refs.join(", ")
        );
        assert!(
            parse_policy(&doc)
                .expect_err("too many")
                .starts_with("policies:")
        );
    }

    #[test]
    fn fr19_policy_errors_never_echo_document_content() {
        let e = parse_policy(
            "backends: [{gateway: infra/public, realm: r, endpoint: 'h:1', secretName: s, passwordFile: /super-secret-path}]\n",
        )
        .expect_err("unknown field");
        assert!(!e.contains("super-secret-path"), "{e}");
        let e = parse_policy(
            "backends: [{gateway: infra/public, realm: r, endpoint: 'user:hunter2@h:1', secretName: s}]\n",
        )
        .expect_err("credentials in endpoint");
        assert!(!e.contains("hunter2"), "{e}");
    }

    #[test]
    fn fr19_load_policy_reads_the_mounted_file_and_caps_its_size() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(POLICY_KEY);
        std::fs::write(&path, POLICY).expect("write");
        assert_eq!(load_policy(&path).expect("load"), policy());
        std::fs::write(&path, "x".repeat(MAX_POLICY_BYTES + 10)).expect("write");
        assert!(load_policy(&path).is_err());
        assert!(load_policy(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn fr19_tenant_policies_require_tenancy() {
        assert!(require_tenancy(&policy(), false).is_err());
        assert!(require_tenancy(&policy(), true).is_ok());
        assert!(require_tenancy(&parse_policy(EMPTY).expect("empty"), false).is_ok());
    }

    #[test]
    fn fr19_status_and_unmatched_count_cases() {
        let p = policy();
        for case in status_cases() {
            let metrics = Metrics::default();
            let out = run(&case, &p, &metrics);
            assert_eq!(
                metrics.ratelimit_target_counts(),
                Some(case.expect),
                "{}",
                case.name
            );
            assert_eq!(
                out.iter().filter(|l| l.error.is_some()).count(),
                case.refused,
                "{}",
                case.name
            );
            for limits in &out {
                // Something is published only when it is valid and active.
                assert_eq!(
                    limits.limits.len(),
                    limits.count(TargetState::Active),
                    "{}",
                    case.name
                );
                assert_eq!(limits.backend.is_some(), !limits.limits.is_empty());
            }
        }
    }

    #[test]
    fn fr19_lookup_emits_one_identity_per_target_without_redirects() {
        let p = policy();
        let cases = status_cases();
        let out: Vec<GatewayLimits> = run(&cases[0], &p, &Metrics::default());
        let limits = &out[0];
        let ids: Vec<(&str, DistributedKind, usize)> = limits
            .limits
            .iter()
            .map(|l| (l.id.as_str(), l.kind, l.routes.len()))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("orders/httproute/shop/orders", DistributedKind::Route, 2),
                ("orders/grpcroute/shop/orders", DistributedKind::Route, 1),
            ]
        );
        assert!(limits.limits[0].routes.iter().all(|r| !r.contains("r2m0")));
        let backend = limits.backend.as_ref().expect("backend");
        assert_eq!(backend.gateway.as_deref(), Some("infra/public"));
        let mut cfg = cases[0].gateways[0].config.clone();
        limits.apply(&mut cfg).expect("apply");
        ferrum_config::validate_distributed(&cfg).expect("valid candidate");
        // A refused candidate is never applied.
        let refused = run(&cases[7], &p, &Metrics::default());
        let mut cfg = cases[7].gateways[0].config.clone();
        assert!(refused[0].apply(&mut cfg).is_err());
        assert!(cfg.distributed_rate_limits.is_empty());
    }
}
