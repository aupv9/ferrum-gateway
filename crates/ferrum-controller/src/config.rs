//! Flags and environment (design section 8). Hand-parsed like the rest of the repo's binaries.
//! A flag wins over its environment variable.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use ferrum_gwapi::{JwtPolicy, RateLimitPolicy};
use ferrum_k8s_contract::{CONTROLLER_NAME, DEFAULT_CLASS_NAME};

pub const USAGE: &str = "\
ferrum-controller: Kubernetes Gateway API controller for Ferrum Gateway

Usage: ferrum-controller [flags]

Flags (environment variable in brackets):
  --controller-name <name>      GatewayClass controllerName to own [FERRUM_CONTROLLER_NAME]
                                (default ferrum.io/gateway-controller)
  --class-name <name>           Default class name, informational [FERRUM_CLASS_NAME] (default ferrum)
  --namespace <ns>              Controller namespace, holds the Lease [FERRUM_NAMESPACE, POD_NAMESPACE]
  --leader-election <bool>      Lease leader election [FERRUM_LEADER_ELECTION] (default true)
  --lease-name <name>           Lease name [FERRUM_LEASE_NAME] (default ferrum-controller-leader)
  --data-plane-image <image>    Image of provisioned data planes [FERRUM_DATA_PLANE_IMAGE] (required)
  --data-plane-image-pull-secrets <list>
                                Comma separated Secret names for the image pulls of provisioned data planes
                                [FERRUM_DATA_PLANE_IMAGE_PULL_SECRETS] (default none). Each must exist in the
                                namespace of every Gateway; the controller does not copy it
  --default-replicas <n>        Data-plane replicas per Gateway [FERRUM_DEFAULT_REPLICAS] (default 2)
  --data-plane-resources <json> Data-plane container resources, JSON object with requests and limits maps
                                [FERRUM_DATA_PLANE_RESOURCES] (default requests cpu 25m memory 96Mi, no limit)
  --service-type <type>         ClusterIP | NodePort | LoadBalancer [FERRUM_SERVICE_TYPE] (default ClusterIP)
  --supported-features <list>   Comma separated, advertised in GatewayClass status
                                [FERRUM_SUPPORTED_FEATURES] (default empty)
  --metrics-addr <addr>         /healthz /readyz /metrics bind [FERRUM_METRICS_ADDR] (default 0.0.0.0:8080)
  --debounce-ms <ms>            Work queue quiet period [FERRUM_DEBOUNCE_MS] (default 100)
  --log-format <text|json>      [FERRUM_LOG_FORMAT] (default text)
  --tenancy-configmap <ns/name> ConfigMap holding the multi-tenancy policy (key tenancy.yaml)
                                [FERRUM_TENANCY_CONFIGMAP] (default off: single-tenant v0.3 behaviour)
  --rate-limit-policy <path>    FR-19 distributed rate limit policy file (ratelimit.yaml), read once at start;
                                missing, unreadable or invalid exits 1 [FERRUM_RATE_LIMIT_POLICY] (default off)
  --jwt-policy <path>           JWT authentication policy file (jwt.yaml), read once at start; missing, unreadable
                                or invalid exits 1 [FERRUM_JWT_POLICY] (default off: no route is authenticated)
  -h, --help
";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub controller_name: String,
    pub class_name: String,
    pub namespace: String,
    pub leader_election: bool,
    pub lease_name: String,
    pub data_plane_image: String,
    /// Names of pull Secrets, looked up by the kubelet in the namespace of the Gateway.
    pub data_plane_image_pull_secrets: Vec<String>,
    pub default_replicas: i32,
    /// Validated resources for the provisioned data-plane container; `None` = built-in default.
    pub data_plane_resources: Option<serde_json::Value>,
    pub service_type: String,
    pub supported_features: Vec<String>,
    pub metrics_addr: SocketAddr,
    pub debounce_ms: u64,
    pub json_logs: bool,
    /// `(namespace, name)` of the tenancy policy ConfigMap; `None` = tenancy off.
    pub tenancy_configmap: Option<(String, String)>,
    /// FR-19: mounted distributed rate limit policy file; `None` = feature off (no gauge, no
    /// field, byte-identical output).
    pub rate_limit_policy: Option<PathBuf>,
    /// Mounted JWT authentication policy file; `None` = feature off (byte-identical output).
    pub jwt_policy: Option<PathBuf>,
}

/// Reads a mounted policy document (`what` names it in errors; at most `max` bytes and one more, so
/// that the parser reports an oversized one) and refuses a blank one: a zero-byte or comment-only
/// file is what a missing ConfigMap key or a broken render looks like, so it is a missing entry,
/// not the empty policy. The empty policy must be written out (`empty` says how, or `{}`), as the
/// Helm chart always does.
fn read_policy_document(
    path: &std::path::Path,
    what: &str,
    max: usize,
    empty: &str,
) -> Result<String, String> {
    use std::io::Read as _;
    let file =
        std::fs::File::open(path).map_err(|e| format!("cannot open the {what}: {}", e.kind()))?;
    let mut text = String::new();
    file.take(max as u64 + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read the {what}: {}", e.kind()))?;
    let blank = text.lines().all(|l| {
        let l = l.trim();
        l.is_empty() || l.starts_with('#')
    });
    if blank {
        return Err(format!(
            "the {what} is empty (write {empty} for an empty policy)"
        ));
    }
    Ok(text)
}

/// `ns/name` with DNS-1123 label parts (a ConfigMap name may also contain dots).
fn parse_configmap_ref(v: &str) -> Result<(String, String), String> {
    let (ns, name) = v
        .split_once('/')
        .ok_or_else(|| format!("{v:?} is not namespace/name"))?;
    let ok = |s: &str, max: usize, dots: bool| {
        !s.is_empty()
            && s.len() <= max
            && s.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || (dots && b == b'.')
            })
            && s.as_bytes()[0].is_ascii_alphanumeric()
            && s.as_bytes()[s.len() - 1].is_ascii_alphanumeric()
    };
    if !ok(ns, 63, false) || !ok(name, 253, true) {
        return Err(format!("{v:?} is not a valid namespace/name"));
    }
    Ok((ns.to_owned(), name.to_owned()))
}

#[derive(Debug, PartialEq, Eq)]
pub enum ParseError {
    Help,
    Usage(String),
}

fn parse_bool(s: &str) -> Result<bool, String> {
    match s {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(format!("invalid boolean {other:?}")),
    }
}

/// Comma separated Secret names (DNS subdomains), without duplicates.
fn parse_secret_names(list: &str) -> Result<Vec<String>, String> {
    let mut names: Vec<String> = Vec::new();
    for name in list.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        let valid = name.len() <= 253
            && name.split('.').all(|label| {
                !label.is_empty()
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            });
        if !valid {
            return Err(format!("{name:?} is not a Secret name"));
        }
        if !names.iter().any(|n| n == name) {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

const VALUE_FLAGS: &[&str] = &[
    "controller-name",
    "class-name",
    "namespace",
    "leader-election",
    "lease-name",
    "data-plane-image",
    "data-plane-image-pull-secrets",
    "default-replicas",
    "data-plane-resources",
    "service-type",
    "supported-features",
    "metrics-addr",
    "debounce-ms",
    "log-format",
    "tenancy-configmap",
    "rate-limit-policy",
    "jwt-policy",
];

impl Config {
    /// `args` excludes argv[0]. `env` looks up an environment variable.
    pub fn parse(
        args: &[String],
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Config, ParseError> {
        let mut flags: std::collections::BTreeMap<String, String> = Default::default();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if a == "-h" || a == "--help" {
                return Err(ParseError::Help);
            }
            let Some(rest) = a.strip_prefix("--") else {
                return Err(ParseError::Usage(format!("unexpected argument {a:?}")));
            };
            let (name, inline) = match rest.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (rest.to_string(), None),
            };
            if !VALUE_FLAGS.contains(&name.as_str()) {
                return Err(ParseError::Usage(format!("unknown flag --{name}")));
            }
            let value = match inline {
                Some(v) => v,
                None => {
                    // `--leader-election` alone means true
                    match args.get(i + 1) {
                        Some(v) if !v.starts_with("--") => {
                            i += 1;
                            v.clone()
                        }
                        _ if name == "leader-election" => "true".to_string(),
                        _ => {
                            return Err(ParseError::Usage(format!("flag --{name} needs a value")));
                        }
                    }
                }
            };
            flags.insert(name, value);
            i += 1;
        }
        let get = |flag: &str, var: &str| -> Option<String> {
            flags
                .get(flag)
                .cloned()
                .or_else(|| env(var))
                .filter(|v| !v.is_empty())
        };
        let usage = |m: String| ParseError::Usage(m);

        let controller_name = get("controller-name", "FERRUM_CONTROLLER_NAME")
            .unwrap_or_else(|| CONTROLLER_NAME.into());
        let class_name =
            get("class-name", "FERRUM_CLASS_NAME").unwrap_or_else(|| DEFAULT_CLASS_NAME.into());
        let namespace = get("namespace", "FERRUM_NAMESPACE")
            .or_else(|| env("POD_NAMESPACE").filter(|v| !v.is_empty()))
            .or_else(|| {
                std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| "default".into());
        let leader_election = match get("leader-election", "FERRUM_LEADER_ELECTION") {
            Some(v) => parse_bool(&v).map_err(|e| usage(format!("--leader-election: {e}")))?,
            None => true,
        };
        let lease_name = get("lease-name", "FERRUM_LEASE_NAME")
            .unwrap_or_else(|| "ferrum-controller-leader".into());
        let data_plane_image = get("data-plane-image", "FERRUM_DATA_PLANE_IMAGE")
            .ok_or_else(|| usage("--data-plane-image is required".into()))?;
        let data_plane_image_pull_secrets = get(
            "data-plane-image-pull-secrets",
            "FERRUM_DATA_PLANE_IMAGE_PULL_SECRETS",
        )
        .map(|v| parse_secret_names(&v))
        .transpose()
        .map_err(|e| usage(format!("--data-plane-image-pull-secrets: {e}")))?
        .unwrap_or_default();
        let default_replicas = match get("default-replicas", "FERRUM_DEFAULT_REPLICAS") {
            Some(v) => v
                .parse::<i32>()
                .ok()
                .filter(|n| (1..=100).contains(n))
                .ok_or_else(|| usage("--default-replicas must be 1..=100".into()))?,
            None => 2,
        };
        let data_plane_resources = match get("data-plane-resources", "FERRUM_DATA_PLANE_RESOURCES")
        {
            Some(v) => Some(
                crate::provision::parse_data_plane_resources(&v)
                    .map_err(|e| usage(format!("--data-plane-resources: {e}")))?,
            ),
            None => None,
        };
        let service_type =
            get("service-type", "FERRUM_SERVICE_TYPE").unwrap_or_else(|| "ClusterIP".into());
        if !["ClusterIP", "NodePort", "LoadBalancer"].contains(&service_type.as_str()) {
            return Err(usage(format!(
                "--service-type {service_type:?} is not supported"
            )));
        }
        let supported_features = get("supported-features", "FERRUM_SUPPORTED_FEATURES")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let metrics_addr = match get("metrics-addr", "FERRUM_METRICS_ADDR") {
            Some(v) => v
                .parse::<SocketAddr>()
                .map_err(|e| usage(format!("--metrics-addr: {e}")))?,
            None => SocketAddr::from(([0, 0, 0, 0], 8080)),
        };
        let debounce_ms = match get("debounce-ms", "FERRUM_DEBOUNCE_MS") {
            Some(v) => v
                .parse::<u64>()
                .ok()
                .filter(|n| *n <= 10_000)
                .ok_or_else(|| usage("--debounce-ms must be 0..=10000".into()))?,
            None => 100,
        };
        let json_logs = match get("log-format", "FERRUM_LOG_FORMAT").as_deref() {
            None | Some("text") => false,
            Some("json") => true,
            Some(o) => return Err(usage(format!("--log-format {o:?} must be text or json"))),
        };
        let tenancy_configmap = match get("tenancy-configmap", "FERRUM_TENANCY_CONFIGMAP") {
            Some(v) => Some(
                parse_configmap_ref(&v).map_err(|e| usage(format!("--tenancy-configmap: {e}")))?,
            ),
            None => None,
        };
        let rate_limit_policy =
            get("rate-limit-policy", "FERRUM_RATE_LIMIT_POLICY").map(PathBuf::from);
        let jwt_policy = get("jwt-policy", "FERRUM_JWT_POLICY").map(PathBuf::from);
        Ok(Config {
            controller_name,
            class_name,
            namespace,
            leader_election,
            lease_name,
            data_plane_image,
            data_plane_image_pull_secrets,
            default_replicas,
            data_plane_resources,
            service_type,
            supported_features,
            metrics_addr,
            debounce_ms,
            json_logs,
            tenancy_configmap,
            rate_limit_policy,
            jwt_policy,
        })
    }

    /// FR-19 startup validation (design `docs/distributed-rate-limiting-design.md` section 7.1):
    /// reads the mounted policy once. `Ok(None)`: no `--rate-limit-policy` (feature off). A missing,
    /// unreadable or invalid file, or `tenant:` policies without `--tenancy-configmap`, is an error
    /// and the controller exits 1 before it touches the cluster: an invalid document never becomes
    /// active and a policy is never silently ignored. An empty document (`backends: []`,
    /// `policies: []`, the Helm default) is a loaded policy with no targets, distinct from no flag.
    /// The result is immutable for the life of the process: a change rolls the controller.
    pub fn load_rate_limit_policy(&self) -> Result<Option<Arc<RateLimitPolicy>>, String> {
        let Some(path) = &self.rate_limit_policy else {
            return Ok(None);
        };
        let text = read_policy_document(
            path,
            "distributed rate limit policy",
            crate::ratelimit_policy::MAX_POLICY_BYTES,
            "`backends: []` and `policies: []`",
        )?;
        let policy = crate::ratelimit_policy::parse_policy(&text)?;
        crate::ratelimit_policy::require_tenancy(&policy, self.tenancy_configmap.is_some())?;
        Ok(Some(Arc::new(policy)))
    }

    /// Reads the mounted JWT policy once, with the rules of [`Config::load_rate_limit_policy`]. A
    /// missing or invalid file must stop the controller: translating without it would publish the
    /// bound routes unauthenticated.
    pub fn load_jwt_policy(&self) -> Result<Option<Arc<JwtPolicy>>, String> {
        let Some(path) = &self.jwt_policy else {
            return Ok(None);
        };
        let text = read_policy_document(
            path,
            "JWT policy",
            crate::jwt_policy::MAX_POLICY_BYTES,
            "`policies: []`",
        )?;
        crate::jwt_policy::parse_policy(&text).map(|p| Some(Arc::new(p)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    fn no_env(_: &str) -> Option<String> {
        None
    }

    #[test]
    fn fr16_defaults_need_only_the_image() {
        let c = Config::parse(&args(&["--data-plane-image", "img:1"]), &no_env).expect("parse");
        assert_eq!(c.controller_name, "ferrum.io/gateway-controller");
        assert_eq!(c.class_name, "ferrum");
        assert!(c.leader_election);
        assert_eq!(c.default_replicas, 2);
        assert_eq!(c.debounce_ms, 100);
        assert_eq!(c.service_type, "ClusterIP");
        assert!(c.supported_features.is_empty());
        assert_eq!(c.metrics_addr.port(), 8080);
        assert_eq!(c.lease_name, "ferrum-controller-leader");
    }

    #[test]
    fn fr16_flags_beat_env_and_forms_are_accepted() {
        let env = |k: &str| match k {
            "FERRUM_DEFAULT_REPLICAS" => Some("5".to_string()),
            "FERRUM_DATA_PLANE_IMAGE" => Some("env:1".to_string()),
            "POD_NAMESPACE" => Some("podns".to_string()),
            _ => None,
        };
        let c = Config::parse(
            &args(&[
                "--default-replicas=1",
                "--leader-election",
                "false",
                "--supported-features",
                "A, B,,C",
                "--debounce-ms=0",
                "--log-format=json",
            ]),
            &env,
        )
        .expect("parse");
        assert_eq!(c.default_replicas, 1);
        assert_eq!(c.data_plane_image, "env:1");
        assert_eq!(c.namespace, "podns");
        assert!(!c.leader_election);
        assert_eq!(c.supported_features, vec!["A", "B", "C"]);
        assert_eq!(c.debounce_ms, 0);
        assert!(c.json_logs);
        // bare --leader-election means true
        let c = Config::parse(&args(&["--leader-election"]), &env).expect("parse");
        assert!(c.leader_election);
    }

    #[test]
    fn fr16_image_pull_secrets_flag_is_a_list_of_secret_names() {
        let parse = |v: &str| {
            Config::parse(
                &args(&[
                    "--data-plane-image",
                    "i",
                    "--data-plane-image-pull-secrets",
                    v,
                ]),
                &no_env,
            )
            .map(|c| c.data_plane_image_pull_secrets)
        };
        assert_eq!(
            parse("regcred, ghcr.pull,regcred").expect("ok"),
            ["regcred", "ghcr.pull"]
        );
        let none = Config::parse(&args(&["--data-plane-image", "i"]), &no_env).expect("ok");
        assert!(none.data_plane_image_pull_secrets.is_empty());
        for bad in ["Upper", "ns/name", "-x", "a..b", "a b"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn nfr_dp_resources_flag_is_validated() {
        let ok = |v: &str| {
            Config::parse(
                &args(&["--data-plane-image", "i", "--data-plane-resources", v]),
                &no_env,
            )
        };
        let c = ok(r#"{"requests":{"memory":"128Mi"},"limits":{"memory":"256Mi"}}"#).expect("ok");
        assert_eq!(
            c.data_plane_resources.expect("set")["limits"]["memory"],
            "256Mi"
        );
        let none = Config::parse(&args(&["--data-plane-image", "i"]), &no_env).expect("ok");
        assert!(none.data_plane_resources.is_none());
        assert!(ok("not json").is_err());
        assert!(ok(r#"{"limits":{"memory":"64Mi"},"requests":{"memory":"128Mi"}}"#).is_err());
    }

    #[test]
    fn fr17_tenancy_configmap_flag_is_off_by_default_and_validated() {
        let c = Config::parse(&args(&["--data-plane-image", "i"]), &no_env).expect("parse");
        assert_eq!(c.tenancy_configmap, None);
        let c = Config::parse(
            &args(&[
                "--data-plane-image",
                "i",
                "--tenancy-configmap",
                "ferrum-system/ferrum-tenancy",
            ]),
            &no_env,
        )
        .expect("parse");
        assert_eq!(
            c.tenancy_configmap,
            Some(("ferrum-system".into(), "ferrum-tenancy".into()))
        );
        let env = |k: &str| (k == "FERRUM_TENANCY_CONFIGMAP").then(|| "a/b.c".to_string());
        let c = Config::parse(&args(&["--data-plane-image", "i"]), &env).expect("parse");
        assert_eq!(c.tenancy_configmap, Some(("a".into(), "b.c".into())));
        for bad in [
            "noslash", "/x", "x/", "UP/x", "a/b/c", "a.b/x", "-a/x", "a/-x",
        ] {
            assert!(
                matches!(
                    Config::parse(
                        &args(&["--data-plane-image", "i", "--tenancy-configmap", bad]),
                        &no_env
                    ),
                    Err(ParseError::Usage(_))
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn fr19_rate_limit_policy_flag_is_off_by_default_and_env_or_flag_sets_it() {
        let c = Config::parse(&args(&["--data-plane-image", "i"]), &no_env).expect("parse");
        assert_eq!(c.rate_limit_policy, None);
        assert!(c.load_rate_limit_policy().expect("off").is_none());
        let c = Config::parse(
            &args(&[
                "--data-plane-image",
                "i",
                "--rate-limit-policy=/etc/ferrum/ratelimit/ratelimit.yaml",
            ]),
            &no_env,
        )
        .expect("parse");
        assert_eq!(
            c.rate_limit_policy,
            Some(PathBuf::from("/etc/ferrum/ratelimit/ratelimit.yaml"))
        );
        let env = |k: &str| (k == "FERRUM_RATE_LIMIT_POLICY").then(|| "/p/r.yaml".to_string());
        let c = Config::parse(&args(&["--data-plane-image", "i"]), &env).expect("parse");
        assert_eq!(c.rate_limit_policy, Some(PathBuf::from("/p/r.yaml")));
        // the flag wins over the variable; an empty value is "not set" like every other flag
        let c = Config::parse(
            &args(&[
                "--data-plane-image",
                "i",
                "--rate-limit-policy",
                "/flag.yaml",
            ]),
            &env,
        )
        .expect("parse");
        assert_eq!(c.rate_limit_policy, Some(PathBuf::from("/flag.yaml")));
        let c = Config::parse(
            &args(&["--data-plane-image", "i", "--rate-limit-policy="]),
            &no_env,
        )
        .expect("parse");
        assert_eq!(c.rate_limit_policy, None);
        assert!(matches!(
            Config::parse(
                &args(&["--data-plane-image", "i", "--rate-limit-policy"]),
                &no_env
            ),
            Err(ParseError::Usage(_))
        ));
    }

    // A policy that cannot be read or parsed must stop the controller: without it the routes it
    // protects would be published open.
    #[test]
    fn fr12_jwt_policy_is_off_by_default_and_a_bad_file_is_fatal() {
        let load = |extra: &[&str]| {
            let a = args(&[&["--data-plane-image", "i"], extra].concat());
            Config::parse(&a, &no_env).expect("parse").load_jwt_policy()
        };
        assert!(load(&[]).expect("off").is_none());
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("jwt.yaml");
        let flag = format!("--jwt-policy={}", file.display());
        let e = load(&[&flag]).expect_err("missing");
        assert!(e.starts_with("cannot open the JWT policy"), "{e}");
        for (text, want) in [
            ("", "the JWT policy is empty"),
            ("# only a comment\n", "the JWT policy is empty"),
            (
                "policies: [{name: a}]\n",
                "jwt.yaml is not a valid JWT policy",
            ),
        ] {
            std::fs::write(&file, text).expect("write");
            let e = load(&[&flag]).expect_err(text);
            assert!(e.starts_with(want), "{e}");
        }
        std::fs::write(&file, "policies: []\n").expect("write");
        let empty = load(&[&flag]).expect("valid").expect("loaded");
        assert_eq!(empty.target_count(), 0);
        std::fs::write(&file, crate::jwt_policy::tests::document()).expect("write");
        let policy = load(&["--jwt-policy", &file.display().to_string()]);
        assert_eq!(policy.expect("valid").expect("loaded").target_count(), 2);
        let env = |k: &str| (k == "FERRUM_JWT_POLICY").then(|| "/p/jwt.yaml".to_string());
        let c = Config::parse(&args(&["--data-plane-image", "i"]), &env).expect("parse");
        assert_eq!(c.jwt_policy, Some(PathBuf::from("/p/jwt.yaml")));
    }

    fn with_policy(path: &std::path::Path, tenancy: bool) -> Config {
        let mut a = vec![
            "--data-plane-image".to_string(),
            "i".to_string(),
            format!("--rate-limit-policy={}", path.display()),
        ];
        if tenancy {
            a.push("--tenancy-configmap=ferrum-system/ferrum-tenancy".into());
        }
        Config::parse(&a, &no_env).expect("parse")
    }

    #[test]
    fn fr19_startup_validation_refuses_missing_unreadable_invalid_and_tenantless_policies() {
        use crate::ratelimit_policy::fixtures::{EMPTY, INVALID, POLICY};
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("ratelimit.yaml");
        // missing
        let e = with_policy(&file, false)
            .load_rate_limit_policy()
            .expect_err("missing");
        assert!(e.starts_with("cannot open"), "{e}");
        // unreadable (a directory where the file should be)
        let e = with_policy(dir.path(), false)
            .load_rate_limit_policy()
            .expect_err("directory");
        assert!(e.starts_with("cannot read"), "{e}");
        // invalid documents, including an inline credential (unknown field) and oversize
        for (doc, want) in INVALID {
            std::fs::write(&file, doc).expect("write");
            let e = with_policy(&file, true)
                .load_rate_limit_policy()
                .expect_err(doc);
            assert!(e.starts_with(want), "{doc} => {e}");
        }
        std::fs::write(&file, format!("{EMPTY}#{}", "x".repeat(300 * 1024))).expect("write");
        assert!(with_policy(&file, true).load_rate_limit_policy().is_err());
        // tenant budgets need delegated tenancy
        std::fs::write(&file, POLICY).expect("write");
        let e = with_policy(&file, false)
            .load_rate_limit_policy()
            .expect_err("tenancy off");
        assert!(e.contains("--tenancy-configmap"), "{e}");
        let p = with_policy(&file, true)
            .load_rate_limit_policy()
            .expect("valid")
            .expect("loaded");
        assert_eq!(p.target_count(), 4);
    }

    #[test]
    fn fr19_empty_staging_document_is_loaded_and_distinct_from_no_flag() {
        use crate::ratelimit_policy::fixtures::EMPTY;
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("ratelimit.yaml");
        // The Helm default renders an explicit empty document: loaded, zero targets.
        std::fs::write(&file, EMPTY).expect("write");
        let p = with_policy(&file, false)
            .load_rate_limit_policy()
            .expect("valid")
            .expect("loaded");
        assert_eq!(p.target_count(), 0);
        std::fs::write(&file, "{}\n").expect("write");
        assert!(with_policy(&file, false).load_rate_limit_policy().is_ok());
        // A zero-byte or comment-only file is a missing entry (for example a ConfigMap without the
        // key), not an empty policy: it never starts the controller.
        for blank in ["", "\n", "  # nothing\n\n"] {
            std::fs::write(&file, blank).expect("write");
            let e = with_policy(&file, false)
                .load_rate_limit_policy()
                .expect_err(blank);
            assert!(e.contains("is empty"), "{e}");
        }
    }

    #[test]
    fn fr16_bad_input_is_a_usage_error() {
        for bad in [
            vec!["--bogus", "x", "--data-plane-image", "i"],
            vec!["--data-plane-image", "i", "--default-replicas", "0"],
            vec!["--data-plane-image", "i", "--service-type", "ExternalName"],
            vec!["--data-plane-image", "i", "--metrics-addr", "nonsense"],
            vec!["--data-plane-image", "i", "--debounce-ms", "99999"],
            vec!["positional"],
            vec![],
        ] {
            assert!(
                matches!(
                    Config::parse(&args(&bad), &no_env),
                    Err(ParseError::Usage(_))
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            Config::parse(&args(&["--help"]), &no_env),
            Err(ParseError::Help)
        );
    }
}
