//! Flags and environment (design section 8). Hand-parsed like the rest of the repo's binaries.
//! A flag wins over its environment variable.

use std::net::SocketAddr;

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

const VALUE_FLAGS: &[&str] = &[
    "controller-name",
    "class-name",
    "namespace",
    "leader-election",
    "lease-name",
    "data-plane-image",
    "default-replicas",
    "data-plane-resources",
    "service-type",
    "supported-features",
    "metrics-addr",
    "debounce-ms",
    "log-format",
    "tenancy-configmap",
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
        Ok(Config {
            controller_name,
            class_name,
            namespace,
            leader_election,
            lease_name,
            data_plane_image,
            default_replicas,
            data_plane_resources,
            service_type,
            supported_features,
            metrics_addr,
            debounce_ms,
            json_logs,
            tenancy_configmap,
        })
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
