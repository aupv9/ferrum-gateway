//! JWT authentication policy (ADR 0009): a platform-authored document (`jwt.yaml`), rendered by
//! Helm into a ConfigMap of the controller's namespace and **mounted** (not watched), like the
//! FR-19 policy. A change rolls the controller, so every reconcile sees one immutable view.
//!
//! * [`parse_policy`]: strict parsing (unknown fields, tags and non-boolean booleans are rejected)
//!   and validation, the key set of an inline policy included: a document the data plane would
//!   reject or could verify nothing with never becomes active. Errors carry a field path or a
//!   short reason, never document content. At boot a missing, unreadable or invalid file is fatal
//!   (exit 1): the controller must not translate routes without the authentication asked for.
//! * [`record_gateway`]: feeds the targets of one Gateway into `ferrum_controller_jwt_targets` and
//!   logs the ones that are not active (policy names and route names only).
//!
//! The translation itself is pure and lives in `ferrum_gwapi::jwt`.

use std::collections::BTreeSet;

use ferrum_gwapi::ratelimit::target_kind;
use ferrum_gwapi::{JwtBinding, JwtPolicy, JwtPolicyEntry, JwtTargetState, ObjectKey, TargetRef};
use ferrum_k8s_contract::Asset;
use ferrum_model::{JwksConfig, JwtAlgorithm, JwtAuth, JwtTokenSource, PreAuthRateLimit};
use ferrum_policy::KeySet;
use serde::Deserialize;

use crate::health::Metrics;
use crate::policy::short;

/// ConfigMap key and file name of the policy.
pub const POLICY_KEY: &str = "jwt.yaml";
/// Size cap of the document.
pub const MAX_POLICY_BYTES: usize = 256 * 1024;
/// Size cap of one inline key set: it is copied into the config Secret of every Gateway using it.
pub const MAX_INLINE_JWKS_BYTES: usize = 64 * 1024;
/// Optional `apiVersion` of the document.
pub const POLICY_API_VERSION: &str = "ferrum.io/v1alpha1";
/// Optional `kind` of the document.
pub const POLICY_KIND: &str = "JwtPolicy";

/// JWK members that only exist in private or symmetric keys (RFC 7518).
const PRIVATE_MEMBERS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Document {
    #[serde(default)]
    api_version: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    policies: Vec<PolicyDoc>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PolicyDoc {
    name: String,
    target_refs: Vec<TargetRefDoc>,
    issuers: Vec<String>,
    audiences: Vec<String>,
    algorithms: Vec<JwtAlgorithm>,
    jwks: JwksDoc,
    #[serde(default)]
    clock_skew_secs: Option<u64>,
    #[serde(default)]
    required_claims: Vec<String>,
    #[serde(default)]
    token_source: JwtTokenSource,
    #[serde(default)]
    pre_auth_rate_limit: Option<PreAuthRateLimit>,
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

/// Exactly one of `url` and `inline`; the tunables belong to the fetch.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct JwksDoc {
    #[serde(default)]
    url: Option<String>,
    /// A JWKS document (JSON text) with public keys only.
    #[serde(default)]
    inline: Option<String>,
    #[serde(default)]
    refresh_interval_secs: Option<u64>,
    #[serde(default)]
    fetch_timeout_ms: Option<u64>,
    #[serde(default)]
    max_keys: Option<usize>,
    #[serde(default)]
    max_bytes: Option<usize>,
    #[serde(default)]
    max_key_age_secs: Option<u64>,
}

impl JwksDoc {
    fn build(self, algorithms: &[JwtAlgorithm]) -> Result<(JwksConfig, Option<Asset>), String> {
        match (self.url, self.inline) {
            (Some(url), None) => {
                let mut jwks = JwksConfig::from_url(url);
                if let Some(v) = self.refresh_interval_secs {
                    jwks.refresh_interval_secs = v;
                }
                if let Some(v) = self.fetch_timeout_ms {
                    jwks.fetch_timeout_ms = v;
                }
                if let Some(v) = self.max_keys {
                    jwks.max_keys = v;
                }
                if let Some(v) = self.max_bytes {
                    jwks.max_bytes = v;
                }
                jwks.max_key_age_secs = self.max_key_age_secs;
                Ok((jwks, None))
            }
            (None, Some(text)) => {
                if self.refresh_interval_secs.is_some()
                    || self.fetch_timeout_ms.is_some()
                    || self.max_keys.is_some()
                    || self.max_bytes.is_some()
                    || self.max_key_age_secs.is_some()
                {
                    return Err(": inline keys take no fetch settings".to_owned());
                }
                let asset = inline_asset(&text, algorithms).map_err(|e| format!(".inline: {e}"))?;
                let jwks = JwksConfig::from_file(format!("assets/{}", asset.id));
                Ok((jwks, Some(asset)))
            }
            _ => Err(": expected exactly one of url and inline".to_owned()),
        }
    }
}

/// Checks an inline key set as the data plane will parse it, and more strictly: private key
/// material is refused (the document is readable in a ConfigMap) and every algorithm of the policy
/// must have a usable key.
fn inline_asset(text: &str, algorithms: &[JwtAlgorithm]) -> Result<Asset, String> {
    if text.len() > MAX_INLINE_JWKS_BYTES {
        return Err(format!("expected at most {MAX_INLINE_JWKS_BYTES} bytes"));
    }
    let doc: serde_json::Value =
        serde_json::from_str(text).map_err(|_| "expected a JSON Web Key Set".to_owned())?;
    let private = |key: &serde_json::Value| PRIVATE_MEMBERS.iter().any(|m| key.get(m).is_some());
    if doc["keys"]
        .as_array()
        .is_some_and(|keys| keys.iter().any(private))
    {
        return Err(
            "contains private or symmetric key material; only public keys belong here".to_owned(),
        );
    }
    let limits = JwksConfig::from_file("");
    let keys = KeySet::parse(text.as_bytes(), limits.max_keys, MAX_INLINE_JWKS_BYTES)
        .map_err(|e| e.to_string())?;
    if let Some(alg) = algorithms
        .iter()
        .find(|a| !a.is_hmac() && !keys.supports(**a))
    {
        return Err(format!("no usable key for algorithm {alg:?}"));
    }
    Ok(Asset::new(text.as_bytes().to_vec()))
}

/// Parses and validates a policy document.
pub fn parse_policy(text: &str) -> Result<JwtPolicy, String> {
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
    .map_err(|e| format!("{POLICY_KEY} is not a valid JWT policy: {}", short(&e)))?;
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
    let mut policy = JwtPolicy::default();
    for (i, p) in doc.policies.into_iter().enumerate() {
        let mut targets = Vec::with_capacity(p.target_refs.len());
        for (j, r) in p.target_refs.into_iter().enumerate() {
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
        let (jwks, asset) = p
            .jwks
            .build(&p.algorithms)
            .map_err(|e| format!("policies[{i}].jwks{e}"))?;
        policy.policies.push(JwtPolicyEntry {
            name: p.name,
            targets,
            auth: JwtAuth {
                issuers: p.issuers,
                audiences: p.audiences,
                algorithms: p.algorithms,
                jwks: Some(jwks),
                hmac_secret_file: None,
                clock_skew_secs: p
                    .clock_skew_secs
                    .unwrap_or(ferrum_model::DEFAULT_CLOCK_SKEW_SECS),
                required_claims: p.required_claims,
                token_source: p.token_source,
                pre_auth_rate_limit: p.pre_auth_rate_limit,
            },
            jwks: asset,
        });
    }
    policy.validate()?;
    Ok(policy)
}

/// Records the targets present on one Gateway and logs the ones that are not active. `applicable`:
/// the candidate config was neither refused before publication nor rejected by the pods;
/// `left_out`: the routes missing from what is published.
pub fn record_gateway(
    metrics: &Metrics,
    gateway: &ObjectKey,
    policy: &JwtPolicy,
    bindings: &[JwtBinding],
    applicable: bool,
    left_out: &BTreeSet<&ObjectKey>,
) {
    let label = format!("{}/{}", gateway.namespace, gateway.name);
    let states: Vec<(usize, JwtTargetState)> = bindings
        .iter()
        .map(|b| {
            let state = if left_out.contains(&b.route) {
                JwtTargetState::Refused
            } else if !applicable {
                JwtTargetState::NotApplied
            } else if b.emitted {
                JwtTargetState::Active
            } else {
                JwtTargetState::Refused
            };
            (b.target, state)
        })
        .collect();
    for (index, state) in states.iter().filter(|(_, s)| *s != JwtTargetState::Active) {
        if let Some((entry, target)) = policy.targets().nth(*index) {
            tracing::warn!(
                gateway = %label,
                policy = %entry.name,
                route = %format!("{}/{}", target.key.namespace, target.key.name),
                state = state.as_str(),
                "JWT policy target is not active"
            );
        }
    }
    metrics.set_jwt_targets(&label, &states);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ferrum_config::TargetKind;

    /// The Ed25519 public key of RFC 8037 appendix A.2.
    const X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    const REST: &str = "issuers: [i], audiences: [a], algorithms: [EdDSA]";
    const TARGET: &str = "targetRefs: [{kind: HTTPRoute, namespace: shop, name: orders}]";
    const URL: &str = "jwks: {url: 'https://idp.example.com/jwks.json'}";

    fn inline(members: &str) -> String {
        format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{X}"{members}}}]}}"#)
    }

    /// Two targets: `shop/orders` (URL keys) and the GRPCRoute `shop/orders` (inline keys).
    pub(crate) fn document() -> String {
        format!(
            "\
apiVersion: ferrum.io/v1alpha1
kind: JwtPolicy
policies:
  - name: shop
    {TARGET}
    issuers: [https://idp.example.com]
    audiences: [shop]
    algorithms: [RS256, ES256]
    jwks: {{url: 'https://idp.example.com/jwks.json', refreshIntervalSecs: 60, maxKeyAgeSecs: 3600}}
    clockSkewSecs: 5
    requiredClaims: [sub]
    tokenSource: {{header: x-token, prefix: ''}}
    preAuthRateLimit: {{requestsPerSecond: 10, burst: 20}}
  - name: grpc
    targetRefs: [{{group: gateway.networking.k8s.io, kind: GRPCRoute, namespace: shop, name: orders}}]
    {}
    jwks:
      inline: |
        {}
",
            REST.replace(", ", "\n    "),
            inline("")
        )
    }

    #[test]
    fn fr12_document_becomes_route_policies_with_model_defaults() {
        let policy = parse_policy(&document()).expect("valid");
        assert_eq!(policy.target_count(), 2);
        let shop = &policy.policies[0];
        assert_eq!(shop.targets[0].kind, TargetKind::HttpRoute);
        assert!(shop.jwks.is_none());
        let jwks = shop.auth.jwks.as_ref().expect("jwks");
        assert_eq!(
            (jwks.refresh_interval_secs, jwks.fetch_timeout_ms),
            (60, 2000)
        );
        assert_eq!((jwks.max_keys, jwks.max_key_age_secs), (32, Some(3600)));
        assert_eq!(shop.auth.clock_skew_secs, 5);
        assert_eq!(shop.auth.token_source.header, "x-token");
        let grpc = &policy.policies[1];
        assert_eq!(grpc.targets[0].kind, TargetKind::GrpcRoute);
        assert_eq!(grpc.auth.clock_skew_secs, 60);
        assert_eq!(grpc.auth.token_source, JwtTokenSource::default());
        let asset = grpc.jwks.as_ref().expect("asset");
        assert_eq!(asset.bytes.trim_ascii(), inline("").as_bytes());
        let file = grpc.auth.jwks.as_ref().and_then(|j| j.file.clone());
        assert_eq!(file, Some(format!("assets/{}", asset.id).into()));
        assert_eq!(
            parse_policy("policies: []").expect("empty"),
            JwtPolicy::default()
        );
    }

    #[test]
    fn fr12_invalid_documents_never_become_active() {
        let one = |rest: &str| format!("policies: [{{name: a, {rest}}}]");
        let keys = |text: &str| one(&format!("{TARGET}, {REST}, jwks: {{inline: '{text}'}}"));
        let canary = "CANARY-private-exponent";
        let long = " ".repeat(MAX_INLINE_JWKS_BYTES + 1);
        let twice = format!(
            r#"{{"keys":[{0},{0}]}}"#,
            format_args!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{X}","kid":"k"}}"#)
        );
        for (text, expected) in [
            ("bogus: 1".to_owned(), "jwt.yaml is not a valid JWT policy"),
            ("kind: Other".to_owned(), "kind:"),
            ("apiVersion: v2".to_owned(), "apiVersion:"),
            (one(&format!("{TARGET}, {REST}")), "jwt.yaml is not"),
            (one(&format!("{REST}, {URL}")), "jwt.yaml is not"),
            (
                one(&format!("targetRefs: [], {REST}, {URL}")),
                "policies[0].targetRefs:",
            ),
            (
                one(&format!(
                    "targetRefs: [{{kind: Service, namespace: s, name: n}}], {REST}, {URL}"
                )),
                "policies[0].targetRefs[0].kind:",
            ),
            (
                one(&format!("{TARGET}, {REST}, jwks: {{}}")),
                "policies[0].jwks: expected exactly one",
            ),
            (
                one(&format!(
                    "{TARGET}, {REST}, jwks: {{url: 'https://i/', inline: '{{}}'}}"
                )),
                "policies[0].jwks: expected exactly one",
            ),
            (
                one(&format!(
                    "{TARGET}, {REST}, jwks: {{inline: '{{}}', maxKeyAgeSecs: 60}}"
                )),
                "policies[0].jwks: inline keys take no",
            ),
            (
                one(&format!(
                    "{TARGET}, {REST}, jwks: {{url: 'http://idp/jwks'}}"
                )),
                "policies[0].jwks.url:",
            ),
            (
                one(&format!(
                    "{TARGET}, {REST}, {URL}, hmacSecretFile: /etc/passwd"
                )),
                "jwt.yaml is not",
            ),
            (
                one(&format!(
                    "{TARGET}, issuers: [i], audiences: [a], algorithms: [HS256], {URL}"
                )),
                "policies[0].algorithms: HS*",
            ),
            (
                one(&format!(
                    "{TARGET}, issuers: [i], audiences: [a], algorithms: [none], {URL}"
                )),
                "jwt.yaml is not",
            ),
            (
                keys("nope"),
                "policies[0].jwks.inline: expected a JSON Web Key Set",
            ),
            (keys("{}"), "policies[0].jwks.inline: jwks parse error"),
            (
                keys(r#"{"keys":[]}"#),
                "policies[0].jwks.inline: no usable key for algorithm EdDSA",
            ),
            (
                keys(&inline(r#","use":"enc""#)),
                "policies[0].jwks.inline: no usable key",
            ),
            (
                keys(&twice),
                "policies[0].jwks.inline: jwks contains duplicate kid",
            ),
            (keys(&long), "policies[0].jwks.inline: expected at most"),
            (
                keys(&inline(&format!(r#","d":"{canary}""#))),
                "policies[0].jwks.inline: contains private",
            ),
            (
                keys(&format!(r#"{{"keys":[{{"kty":"oct","k":"{canary}"}}]}}"#)),
                "policies[0].jwks.inline: contains private",
            ),
            (" ".repeat(MAX_POLICY_BYTES + 1), "jwt.yaml exceeds"),
        ] {
            let error = parse_policy(&text).expect_err(expected);
            assert!(error.starts_with(expected), "{expected}: {error}");
            assert!(!error.contains(canary), "no document content in errors");
        }
    }

    #[test]
    fn fr12_target_states() {
        let policy = parse_policy(&document()).expect("valid");
        let gw = ObjectKey {
            namespace: "infra".into(),
            name: "public".into(),
        };
        let route = |name: &str| ObjectKey {
            namespace: "shop".into(),
            name: name.into(),
        };
        let bind = |target, name, emitted| JwtBinding {
            target,
            route: route(name),
            emitted,
        };
        let metrics = Metrics::default();
        assert_eq!(metrics.jwt_target_counts(), None);
        metrics.set_jwt_policy(Some(policy.target_count()));
        assert_eq!(metrics.jwt_target_counts(), Some([0, 0, 0, 2]));
        let left = route("grpc");
        let both = [bind(0, "orders", true), bind(1, "grpc", true)];
        let record = |b: &[JwtBinding], ok, out: &[&ObjectKey]| {
            record_gateway(
                &metrics,
                &gw,
                &policy,
                b,
                ok,
                &out.iter().copied().collect(),
            );
            metrics.jwt_target_counts().expect("loaded")
        };
        // active | refused | not_applied | unmatched
        assert_eq!(record(&both, true, &[]), [2, 0, 0, 0]);
        assert_eq!(record(&both[..1], true, &[]), [1, 0, 0, 1]);
        assert_eq!(record(&[bind(0, "orders", false)], true, &[]), [0, 1, 0, 1]);
        assert_eq!(record(&both, true, &[&left]), [1, 1, 0, 0]);
        assert_eq!(record(&both, false, &[&left]), [0, 1, 1, 0]);
        // per Gateway, and forgotten with it
        metrics.set_jwt_targets("infra/other", &[(0, JwtTargetState::Active)]);
        assert_eq!(metrics.jwt_target_counts(), Some([1, 1, 1, 0]));
        metrics.forget_gateway("infra/public");
        assert_eq!(metrics.jwt_target_counts(), Some([1, 0, 0, 1]));
        let text = metrics.render();
        assert!(text.contains("ferrum_controller_jwt_policy_loaded 1\n"));
        assert!(text.contains("ferrum_controller_jwt_targets{state=\"unmatched\"} 1\n"));
    }
}
