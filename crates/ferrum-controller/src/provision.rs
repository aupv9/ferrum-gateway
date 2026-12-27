//! Builders for the per-Gateway data plane (design section 9). Pure: JSON in, JSON out.

use std::collections::BTreeMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use ferrum_gwapi::{Infrastructure, ObjectKey, ServicePort};
use ferrum_k8s_contract::{
    ANN_DIGEST, ANN_GATEWAY_REF, ANN_LISTENER_HASH, ANN_REVISION, LABEL_GATEWAY_HASH,
    LABEL_GATEWAY_NAME, LABEL_MANAGED_BY, ResourceNames, SecretMeta, gateway_hash,
};
use k8s_openapi::ByteString;
use serde_json::{Value, json};

pub const MANAGED_BY_VALUE: &str = "ferrum-controller";
pub const OPS_ADDR: &str = "127.0.0.1:9090";
pub const MOUNT_PATH: &str = "/run/ferrum";

pub struct Spec<'a> {
    pub gw: &'a ObjectKey,
    pub gw_uid: &'a str,
    pub image: &'a str,
    /// Pull Secrets in the namespace of the Gateway; empty leaves the field out.
    pub image_pull_secrets: &'a [String],
    pub replicas: i32,
    pub service_type: &'a str,
    pub listener_hash: &'a str,
    pub ports: &'a [ServicePort],
    /// `Gateway.spec.infrastructure` (GatewayInfrastructure); already stripped of reserved keys.
    pub infra: &'a Infrastructure,
    /// FR-19: name of the Gateway's distributed rate limit backend Secret (same namespace), when
    /// the policy has a backend entry for the Gateway and the Secret exists. Mounted read-only at
    /// [`ferrum_gwapi::ratelimit::BACKEND_MOUNT_DIR`]; `None` leaves the Deployment unchanged.
    pub ratelimit_secret: Option<&'a str>,
}

/// FR-19 backend Secret volume mode (`0440`): kubelet-owned files are `root:65532 0440`, which the
/// data plane's `passwordFile` rule accepts (`mode & 0o037 == 0`).
pub const RATELIMIT_BACKEND_MODE: u32 = 0o440;
/// Pod `fsGroup` with a backend Secret mount (the pod already runs as 65532:65532).
pub const RATELIMIT_FS_GROUP: i64 = 65532;

pub struct Objects {
    pub names: ResourceNames,
    pub service_account: Value,
    pub role: Value,
    pub role_binding: Value,
    pub status_configmap: Value,
    pub service: Value,
    pub deployment: Value,
    /// Only when `replicas >= 2`.
    pub pdb: Option<Value>,
}

/// Labels carried by every provisioned object and used as the pod selector.
pub fn selector_labels(gw: &ObjectKey) -> BTreeMap<String, String> {
    let mut l = BTreeMap::new();
    l.insert(LABEL_MANAGED_BY.to_string(), MANAGED_BY_VALUE.to_string());
    l.insert(
        LABEL_GATEWAY_HASH.to_string(),
        gateway_hash(&gw.namespace, &gw.name),
    );
    l
}

/// User infrastructure labels first, the controller's own on top: ours always win.
fn all_labels(gw: &ObjectKey, infra: &Infrastructure) -> BTreeMap<String, String> {
    let mut l: BTreeMap<String, String> = infra
        .labels
        .iter()
        .filter(|(k, _)| !ferrum_gwapi::is_reserved_infrastructure_key(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    l.extend(selector_labels(gw));
    if gw.name.len() <= 63 {
        l.insert(LABEL_GATEWAY_NAME.to_string(), gw.name.clone());
    }
    l
}

pub fn gateway_ref(gw: &ObjectKey) -> String {
    format!("{}/{}", gw.namespace, gw.name)
}

/// User infrastructure annotations plus the controller's `extra` ones (which win).
fn all_annotations(infra: &Infrastructure, extra: &[(&str, String)]) -> BTreeMap<String, String> {
    let mut a: BTreeMap<String, String> = infra
        .annotations
        .iter()
        .filter(|(k, _)| !ferrum_gwapi::is_reserved_infrastructure_key(k))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    for (k, v) in extra {
        a.insert((*k).to_string(), v.clone());
    }
    a
}

fn meta(spec: &Spec<'_>, name: &str) -> Value {
    json!({
        "name": name,
        "namespace": spec.gw.namespace,
        "labels": all_labels(spec.gw, spec.infra),
        "annotations": all_annotations(spec.infra, &[(ANN_GATEWAY_REF, gateway_ref(spec.gw))]),
        "ownerReferences": [owner_ref(spec.gw, spec.gw_uid)],
    })
}

pub fn owner_ref(gw: &ObjectKey, uid: &str) -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "name": gw.name,
        "uid": uid,
        "controller": true,
        "blockOwnerDeletion": true,
    })
}

fn probe(path: &str, period: u32, failure: u32) -> Value {
    json!({
        "exec": {"command": ["curl", "--fail", "--max-time", "2", format!("http://{OPS_ADDR}{path}")]},
        "periodSeconds": period,
        "timeoutSeconds": 3,
        "failureThreshold": failure,
        "successThreshold": 1,
    })
}

/// Default data-plane resources: a request sized from the measured steady state, NO limit.
/// See docs/benchmarks/memory.md (round 6) for the derivation and the sizing formula.
pub fn default_data_plane_resources() -> Value {
    json!({"requests": {"cpu": "25m", "memory": "96Mi"}})
}

/// Quantity in milli-units (cpu "250m" = 250, "1" = 1000). Supports the Kubernetes decimal and binary
/// suffixes and plain or fractional decimals (3 digits); rejects everything else.
fn quantity_milli(q: &str) -> Option<u128> {
    let milli = q.strip_suffix('m');
    let (num, mult): (&str, u128) = if let Some(n) = milli {
        (n, 0)
    } else {
        [
            ("Ei", 1u128 << 60),
            ("Pi", 1 << 50),
            ("Ti", 1 << 40),
            ("Gi", 1 << 30),
            ("Mi", 1 << 20),
            ("Ki", 1 << 10),
            ("E", 10u128.pow(18)),
            ("P", 10u128.pow(15)),
            ("T", 10u128.pow(12)),
            ("G", 10u128.pow(9)),
            ("M", 10u128.pow(6)),
            ("k", 10u128.pow(3)),
        ]
        .iter()
        .find_map(|(suf, m)| q.strip_suffix(suf).map(|n| (n, *m)))
        .unwrap_or((q, 1))
    };
    let (int, frac) = num.split_once('.').unwrap_or((num, ""));
    if (int.is_empty() && frac.is_empty())
        || !int.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
        || int.len() > 18
        || frac.len() > 3
    {
        return None;
    }
    let whole: u128 = if int.is_empty() { 0 } else { int.parse().ok()? };
    if mult == 0 {
        // "m" suffix: the number is already milli-units; fractions of a milli are rejected
        return frac.is_empty().then_some(whole);
    }
    let mut f: u128 = if frac.is_empty() {
        0
    } else {
        frac.parse().ok()?
    };
    for _ in frac.len()..3 {
        f *= 10;
    }
    (whole * 1000 + f).checked_mul(mult)
}

/// Validate the `--data-plane-resources` JSON: `{"requests": {...}, "limits": {...}}` with only `cpu`,
/// `memory` and `ephemeral-storage` string quantities, non-zero, and limit >= request per resource.
pub fn parse_data_plane_resources(raw: &str) -> Result<Value, String> {
    let v: Value = serde_json::from_str(raw).map_err(|e| format!("not valid JSON: {e}"))?;
    let obj = v.as_object().ok_or("must be a JSON object")?;
    let mut out = serde_json::Map::new();
    for (section, body) in obj {
        if section != "requests" && section != "limits" {
            return Err(format!(
                "unknown key {section:?} (only requests and limits)"
            ));
        }
        let m = body
            .as_object()
            .ok_or_else(|| format!("{section} must be an object"))?;
        let mut clean = serde_json::Map::new();
        for (res, q) in m {
            if !["cpu", "memory", "ephemeral-storage"].contains(&res.as_str()) {
                return Err(format!(
                    "{section}.{res}: only cpu, memory, ephemeral-storage"
                ));
            }
            let qs = q
                .as_str()
                .ok_or_else(|| format!("{section}.{res} must be a string quantity"))?;
            match quantity_milli(qs) {
                Some(n) if n > 0 => {}
                _ => {
                    return Err(format!(
                        "{section}.{res}: {qs:?} is not a positive quantity"
                    ));
                }
            }
            clean.insert(res.clone(), Value::String(qs.to_string()));
        }
        if !clean.is_empty() {
            out.insert(section.clone(), Value::Object(clean));
        }
    }
    if let (Some(r), Some(l)) = (out.get("requests"), out.get("limits")) {
        for (res, rq) in r.as_object().into_iter().flatten() {
            if let (Some(lq), Some(rq)) = (l.get(res).and_then(Value::as_str), rq.as_str())
                && quantity_milli(lq) < quantity_milli(rq)
            {
                return Err(format!("limits.{res} {lq} is below requests.{res} {rq}"));
            }
        }
    }
    Ok(Value::Object(out))
}

/// Builds the data-plane objects with the built-in default resources; the reconciler passes the
/// operator-configured value (`Settings::data_plane_resources`) to [`build_with_resources`].
pub fn build(spec: &Spec<'_>) -> Objects {
    build_with_resources(spec, &default_data_plane_resources())
}

pub fn build_with_resources(spec: &Spec<'_>, resources: &Value) -> Objects {
    let names = ResourceNames::for_gateway(&spec.gw.namespace, &spec.gw.name);
    let sel = selector_labels(spec.gw);
    let labels = all_labels(spec.gw, spec.infra);
    let ns = &spec.gw.namespace;

    let service_account = json!({
        "apiVersion": "v1", "kind": "ServiceAccount",
        "metadata": meta(spec, &names.service_account),
    });

    let role = json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
        "metadata": meta(spec, &names.role),
        "rules": [
            {"apiGroups": [""], "resources": ["secrets"],
             "resourceNames": [names.config_secret], "verbs": ["get", "list", "watch"]},
            {"apiGroups": [""], "resources": ["configmaps"],
             "resourceNames": [names.status_configmap], "verbs": ["get", "patch"]},
        ],
    });

    let role_binding = json!({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
        "metadata": meta(spec, &names.role_binding),
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": names.role},
        "subjects": [{"kind": "ServiceAccount", "name": names.service_account, "namespace": ns}],
    });

    let status_configmap = json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": meta(spec, &names.status_configmap),
    });

    let svc_ports: Vec<Value> = spec
        .ports
        .iter()
        .map(|p| {
            json!({"name": p.name, "port": p.port, "targetPort": p.port, "protocol": p.protocol})
        })
        .collect();
    let service = json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": meta(spec, &names.service),
        "spec": {"type": spec.service_type, "selector": sel, "ports": svc_ports},
    });

    let container_ports: Vec<Value> = spec
        .ports
        .iter()
        .map(|p| json!({"containerPort": p.port, "protocol": p.protocol}))
        .collect();
    let mut pod_labels = labels.clone();
    pod_labels.extend(sel.clone());
    let mut volume_mounts = vec![json!({"name": "run", "mountPath": MOUNT_PATH})];
    let mut volumes =
        vec![json!({"name": "run", "emptyDir": {"medium": "Memory", "sizeLimit": "64Mi"}})];
    let mut security_context = json!({
        "runAsNonRoot": true,
        "runAsUser": 65532,
        "runAsGroup": 65532,
        "seccompProfile": {"type": "RuntimeDefault"},
        "sysctls": [{"name": "net.ipv4.ip_unprivileged_port_start", "value": "0"}],
    });
    if let Some(secret) = spec.ratelimit_secret {
        // FR-19 (design section 7.5): kubelet mounts the backend Secret, so the data-plane Role is
        // not widened. The versioned Secret name is part of the template: rotating it rolls the pods.
        volume_mounts.push(json!({
            "name": ferrum_gwapi::ratelimit::BACKEND_VOLUME,
            "mountPath": ferrum_gwapi::ratelimit::BACKEND_MOUNT_DIR,
            "readOnly": true,
        }));
        volumes.push(json!({
            "name": ferrum_gwapi::ratelimit::BACKEND_VOLUME,
            "secret": {"secretName": secret, "defaultMode": RATELIMIT_BACKEND_MODE},
        }));
        security_context["fsGroup"] = json!(RATELIMIT_FS_GROUP);
    }
    let mut deployment = json!({
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": meta(spec, &names.deployment),
        "spec": {
            "replicas": spec.replicas,
            "selector": {"matchLabels": sel},
            "strategy": {"type": "RollingUpdate",
                         "rollingUpdate": {"maxUnavailable": 0, "maxSurge": 1}},
            "template": {
                "metadata": {
                    "labels": pod_labels,
                    "annotations": all_annotations(spec.infra, &[
                        (ANN_LISTENER_HASH, spec.listener_hash.to_string()),
                        (ANN_GATEWAY_REF, gateway_ref(spec.gw)),
                    ]),
                },
                "spec": {
                    "serviceAccountName": names.service_account,
                    "automountServiceAccountToken": true,
                    "terminationGracePeriodSeconds": 45,
                    "securityContext": security_context,
                    "containers": [{
                        "name": "ferrum",
                        "image": spec.image,
                        "args": ["run",
                                 "--kubernetes-secret", format!("{ns}/{}", names.config_secret),
                                 "--kubernetes-status", format!("{ns}/{}", names.status_configmap)],
                        "env": [
                            {"name": "FERRUM_POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
                            {"name": "FERRUM_POD_NAMESPACE", "valueFrom": {"fieldRef": {"fieldPath": "metadata.namespace"}}},
                            {"name": "FERRUM_POD_UID", "valueFrom": {"fieldRef": {"fieldPath": "metadata.uid"}}},
                            {"name": "FERRUM_METRICS_ADDR", "value": OPS_ADDR},
                            {"name": "FERRUM_SHUTDOWN_GRACE_MS", "value": "30000"},
                        ],
                        "ports": container_ports,
                        "securityContext": {
                            "allowPrivilegeEscalation": false,
                            "readOnlyRootFilesystem": true,
                            "capabilities": {"drop": ["ALL"]},
                        },
                        "resources": resources,
                        "volumeMounts": volume_mounts,
                        "readinessProbe": probe("/readyz", 2, 3),
                        "startupProbe": probe("/readyz", 1, 60),
                        "livenessProbe": probe("/healthz", 10, 3),
                        "lifecycle": {"preStop": {"exec": {"command": ["sleep", "2"]}}},
                    }],
                    "volumes": volumes,
                },
            },
        },
    });

    if !spec.image_pull_secrets.is_empty() {
        let names = spec.image_pull_secrets.iter();
        deployment["spec"]["template"]["spec"]["imagePullSecrets"] =
            names.map(|name| json!({"name": name})).collect();
    }

    let pdb = (spec.replicas >= 2).then(|| {
        json!({
            "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
            "metadata": meta(spec, &names.pdb),
            "spec": {"minAvailable": 1, "selector": {"matchLabels": selector_labels(spec.gw)}},
        })
    });

    Objects {
        names,
        service_account,
        role,
        role_binding,
        status_configmap,
        service,
        deployment,
        pdb,
    }
}

/// Body of the per-Gateway config Secret. `data` comes from `encode_secret`. The key material in it
/// never leaves this object: annotations only mirror revision and digest.
pub fn config_secret(
    gw: &ObjectKey,
    gw_uid: &str,
    names: &ResourceNames,
    meta_rec: &SecretMeta,
    data: BTreeMap<String, Vec<u8>>,
    resource_version: Option<&str>,
) -> Value {
    let spec = Spec {
        gw,
        gw_uid,
        image: "",
        image_pull_secrets: &[],
        replicas: 0,
        service_type: "",
        listener_hash: "",
        ports: &[],
        // The Secret holds TLS keys: user labels/annotations (replicators, backup tools) stay off it.
        infra: &Infrastructure::default(),
        ratelimit_secret: None,
    };
    let mut md = meta(&spec, &names.config_secret);
    md["annotations"][ANN_REVISION] = json!(meta_rec.revision.to_string());
    md["annotations"][ANN_DIGEST] = json!(meta_rec.digest);
    if let Some(rv) = resource_version {
        md["resourceVersion"] = json!(rv);
    }
    let data: BTreeMap<String, ByteString> =
        data.into_iter().map(|(k, v)| (k, ByteString(v))).collect();
    json!({
        "apiVersion": "v1", "kind": "Secret", "type": "Opaque",
        "metadata": md,
        "data": data,
    })
}

/// Stable-within-a-process fingerprint of a desired object, used to skip no-op applies.
pub fn body_hash(v: &Value) -> u64 {
    let mut h = DefaultHasher::new();
    v.to_string().hash(&mut h);
    h.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gw() -> ObjectKey {
        ObjectKey {
            namespace: "apps".into(),
            name: "web".into(),
        }
    }

    fn ports() -> Vec<ServicePort> {
        vec![
            ServicePort {
                name: "p80".into(),
                port: 80,
                protocol: "TCP".into(),
            },
            ServicePort {
                name: "p443".into(),
                port: 443,
                protocol: "TCP".into(),
            },
        ]
    }

    fn objects(replicas: i32, lh: &str) -> Objects {
        let g = gw();
        let p = ports();
        build(&Spec {
            gw: &g,
            gw_uid: "uid-1",
            image: "ferrum:test",
            image_pull_secrets: &[],
            replicas,
            service_type: "ClusterIP",
            listener_hash: lh,
            ports: &p,
            infra: &Infrastructure::default(),
            ratelimit_secret: None,
        })
    }

    #[test]
    fn fr16_every_object_is_labelled_annotated_and_owned() {
        let o = objects(2, "h1");
        let mut all = vec![
            &o.service_account,
            &o.role,
            &o.role_binding,
            &o.status_configmap,
            &o.service,
            &o.deployment,
        ];
        if let Some(p) = &o.pdb {
            all.push(p);
        }
        for v in all {
            let m = &v["metadata"];
            assert_eq!(m["namespace"], "apps");
            assert_eq!(m["labels"][LABEL_MANAGED_BY], "ferrum-controller");
            assert_eq!(m["labels"][LABEL_GATEWAY_HASH], gateway_hash("apps", "web"));
            assert_eq!(m["labels"][LABEL_GATEWAY_NAME], "web");
            assert_eq!(m["annotations"][ANN_GATEWAY_REF], "apps/web");
            assert_eq!(m["ownerReferences"][0]["kind"], "Gateway");
            assert_eq!(m["ownerReferences"][0]["uid"], "uid-1");
            assert_eq!(m["ownerReferences"][0]["blockOwnerDeletion"], true);
            assert!(m["name"].as_str().is_some_and(|n| n.len() <= 63));
        }
    }

    #[test]
    fn fr16_deployment_follows_design_section_9() {
        let o = objects(2, "h1");
        let d = &o.deployment;
        assert_eq!(d["spec"]["replicas"], 2);
        assert_eq!(d["spec"]["strategy"]["rollingUpdate"]["maxUnavailable"], 0);
        assert_eq!(d["spec"]["strategy"]["rollingUpdate"]["maxSurge"], 1);
        let t = &d["spec"]["template"];
        assert_eq!(t["metadata"]["annotations"][ANN_LISTENER_HASH], "h1");
        let ps = &t["spec"];
        assert_eq!(ps["terminationGracePeriodSeconds"], 45);
        assert_eq!(ps["securityContext"]["runAsNonRoot"], true);
        assert_eq!(ps["securityContext"]["runAsUser"], 65532);
        assert_eq!(
            ps["securityContext"]["seccompProfile"]["type"],
            "RuntimeDefault"
        );
        assert_eq!(
            ps["securityContext"]["sysctls"][0]["name"],
            "net.ipv4.ip_unprivileged_port_start"
        );
        assert_eq!(ps["automountServiceAccountToken"], true);
        let c = &ps["containers"][0];
        assert_eq!(c["image"], "ferrum:test");
        assert_eq!(c["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(c["securityContext"]["capabilities"]["drop"][0], "ALL");
        assert_eq!(c["securityContext"]["allowPrivilegeEscalation"], false);
        let args: Vec<&str> = c["args"]
            .as_array()
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        assert_eq!(args[0], "run");
        assert_eq!(args[1], "--kubernetes-secret");
        assert_eq!(args[2], format!("apps/{}", o.names.config_secret));
        assert_eq!(args[3], "--kubernetes-status");
        assert_eq!(args[4], format!("apps/{}", o.names.status_configmap));
        let env = c["env"].as_array().cloned().unwrap_or_default();
        let has = |n: &str| env.iter().any(|e| e["name"] == n);
        assert!(has("FERRUM_POD_NAME") && has("FERRUM_POD_NAMESPACE") && has("FERRUM_POD_UID"));
        assert!(
            env.iter()
                .any(|e| e["name"] == "FERRUM_METRICS_ADDR" && e["value"] == "127.0.0.1:9090")
        );
        assert!(
            env.iter()
                .any(|e| e["name"] == "FERRUM_SHUTDOWN_GRACE_MS" && e["value"] == "30000")
        );
        assert_eq!(c["readinessProbe"]["periodSeconds"], 2);
        assert_eq!(c["startupProbe"]["failureThreshold"], 60);
        assert_eq!(c["livenessProbe"]["periodSeconds"], 10);
        assert_eq!(c["readinessProbe"]["exec"]["command"][0], "curl");
        assert_eq!(c["lifecycle"]["preStop"]["exec"]["command"][0], "sleep");
        assert_eq!(c["resources"]["requests"]["cpu"], "25m");
        assert_eq!(c["resources"]["requests"]["memory"], "96Mi");
        let vol = &ps["volumes"][0];
        assert_eq!(vol["emptyDir"]["medium"], "Memory");
        assert_eq!(vol["emptyDir"]["sizeLimit"], "64Mi");
        assert_eq!(c["volumeMounts"][0]["mountPath"], "/run/ferrum");
        // selector is a subset of pod labels and does not carry the (changeable) listener hash
        let sel = d["spec"]["selector"]["matchLabels"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        for (k, v) in sel {
            assert_eq!(t["metadata"]["labels"][&k], v);
        }
    }

    #[test]
    fn fr16_listener_hash_only_changes_the_pod_template_annotation() {
        let a = objects(2, "h1");
        let b = objects(2, "h2");
        assert_ne!(body_hash(&a.deployment), body_hash(&b.deployment));
        assert_eq!(body_hash(&a.service), body_hash(&b.service));
        assert_eq!(body_hash(&a.role), body_hash(&b.role));
    }

    #[test]
    fn fr16_data_plane_role_is_scoped_by_resource_names() {
        let o = objects(1, "h");
        let rules = o.role["rules"].as_array().cloned().unwrap_or_default();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["resources"][0], "secrets");
        assert_eq!(rules[0]["resourceNames"][0], o.names.config_secret);
        assert_eq!(rules[0]["verbs"], json!(["get", "list", "watch"]));
        assert_eq!(rules[1]["resources"][0], "configmaps");
        assert_eq!(rules[1]["resourceNames"][0], o.names.status_configmap);
        assert_eq!(rules[1]["verbs"], json!(["get", "patch"]));
        assert_eq!(
            o.role_binding["subjects"][0]["name"],
            o.names.service_account
        );
        assert_eq!(o.role_binding["roleRef"]["name"], o.names.role);
    }

    fn container_resources(o: &Objects) -> Value {
        o.deployment["spec"]["template"]["spec"]["containers"][0]["resources"].clone()
    }

    #[test]
    fn nfr_dp_resources_default_is_request_only_and_override_rolls_the_deployment() {
        let o = objects(1, "h");
        assert_eq!(container_resources(&o), default_data_plane_resources());
        assert!(container_resources(&o).get("limits").is_none());
        let g = gw();
        let p = ports();
        let inf = Infrastructure::default();
        let spec = Spec {
            gw: &g,
            gw_uid: "uid-1",
            image: "ferrum:test",
            image_pull_secrets: &[],
            replicas: 1,
            service_type: "ClusterIP",
            listener_hash: "h",
            ports: &p,
            infra: &inf,
            ratelimit_secret: None,
        };
        let r = parse_data_plane_resources(
            r#"{"requests":{"cpu":"100m","memory":"128Mi"},"limits":{"memory":"256Mi"}}"#,
        )
        .expect("valid");
        let o2 = build_with_resources(&spec, &r);
        assert_eq!(container_resources(&o2), r);
        // a different value changes the Deployment body, so the apply (keyed on body_hash) rolls it
        assert_ne!(body_hash(&o.deployment), body_hash(&o2.deployment));
        let o3 = build_with_resources(&spec, &r);
        assert_eq!(body_hash(&o2.deployment), body_hash(&o3.deployment));
    }

    #[test]
    fn nfr_dp_resources_validation() {
        for bad in [
            "",
            "[]",
            r#"{"request":{"memory":"1Mi"}}"#,
            r#"{"requests":{"gpu":"1"}}"#,
            r#"{"requests":{"memory":128}}"#,
            r#"{"requests":{"memory":"lots"}}"#,
            r#"{"requests":{"memory":"0"}}"#,
            r#"{"requests":{"cpu":"0.5m"}}"#,
            r#"{"requests":{"memory":"128Mi"},"limits":{"memory":"64Mi"}}"#,
            r#"{"requests":{"cpu":"1"},"limits":{"cpu":"500m"}}"#,
        ] {
            assert!(parse_data_plane_resources(bad).is_err(), "{bad}");
        }
        for good in [
            "{}",
            r#"{"requests":{"cpu":"0.5","memory":"1Gi"},"limits":{"cpu":"500m","memory":"1024Mi"}}"#,
            r#"{"limits":{"memory":"256Mi"}}"#,
        ] {
            assert!(parse_data_plane_resources(good).is_ok(), "{good}");
        }
        assert_eq!(quantity_milli("1Ki"), Some(1_024_000));
        assert_eq!(quantity_milli("1.5"), Some(1500));
        assert_eq!(quantity_milli("250m"), Some(250));
    }

    fn objects_with_infra(infra: &Infrastructure) -> Objects {
        let g = gw();
        let p = ports();
        build(&Spec {
            gw: &g,
            gw_uid: "uid-1",
            image: "ferrum:test",
            image_pull_secrets: &[],
            replicas: 2,
            service_type: "ClusterIP",
            listener_hash: "h1",
            ports: &p,
            infra,
            ratelimit_secret: None,
        })
    }

    fn infra() -> Infrastructure {
        Infrastructure {
            labels: [("team", "web"), ("app.kubernetes.io/managed-by", "evil")]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            annotations: [
                ("example.com/owner", "me"),
                ("ferrum.io/gateway", "other/gw"),
                ("ferrum.io/listener-hash", "evil"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        }
    }

    #[test]
    fn fr16_infra_labels_and_annotations_reach_every_object_and_the_pod_template() {
        // GatewayInfrastructure
        let o = objects_with_infra(&infra());
        let mut all = vec![
            &o.service_account,
            &o.role,
            &o.role_binding,
            &o.status_configmap,
            &o.service,
            &o.deployment,
        ];
        if let Some(p) = &o.pdb {
            all.push(p);
        }
        for v in all {
            let m = &v["metadata"];
            assert_eq!(m["labels"]["team"], "web", "{}", v["kind"]);
            assert_eq!(m["annotations"]["example.com/owner"], "me", "{}", v["kind"]);
        }
        let t = &o.deployment["spec"]["template"]["metadata"];
        assert_eq!(t["labels"]["team"], "web");
        assert_eq!(t["annotations"]["example.com/owner"], "me");
    }

    #[test]
    fn fr16_infra_reserved_keys_cannot_override_controller_metadata() {
        let o = objects_with_infra(&infra());
        let want_hash = gateway_hash("apps", "web");
        for m in [
            &o.service["metadata"],
            &o.deployment["metadata"],
            &o.deployment["spec"]["template"]["metadata"],
        ] {
            assert_eq!(m["labels"][LABEL_MANAGED_BY], "ferrum-controller");
            assert_eq!(m["labels"][LABEL_GATEWAY_HASH], want_hash);
            assert_eq!(m["annotations"][ANN_GATEWAY_REF], "apps/web");
        }
        assert_eq!(
            o.deployment["spec"]["template"]["metadata"]["annotations"][ANN_LISTENER_HASH],
            "h1"
        );
        // the selectors never carry user labels
        assert!(o.service["spec"]["selector"].get("team").is_none());
        assert!(
            o.deployment["spec"]["selector"]["matchLabels"]
                .get("team")
                .is_none()
        );
    }

    #[test]
    fn fr16_infra_never_lands_on_the_config_secret() {
        let g = gw();
        let names = ResourceNames::for_gateway("apps", "web");
        let meta_rec = SecretMeta {
            format: ferrum_k8s_contract::FORMAT,
            revision: 1,
            digest: "d".into(),
            listener_hash: "l".into(),
            generation: 1,
        };
        let body = config_secret(&g, "uid-1", &names, &meta_rec, BTreeMap::new(), None);
        assert!(body["metadata"]["labels"].get("team").is_none());
        assert!(
            body["metadata"]["annotations"]
                .get("example.com/owner")
                .is_none()
        );
    }

    #[test]
    fn fr16_infra_change_rolls_the_deployment_and_only_the_metadata_of_the_rest() {
        let plain = objects(2, "h1");
        let with = objects_with_infra(&infra());
        assert_ne!(body_hash(&plain.deployment), body_hash(&with.deployment));
        // the Service selector and ports are untouched
        assert_eq!(plain.service["spec"], with.service["spec"]);
    }

    fn objects_with_backend(secret: Option<&str>) -> Objects {
        let g = gw();
        let p = ports();
        build(&Spec {
            gw: &g,
            gw_uid: "uid-1",
            image: "ferrum:test",
            image_pull_secrets: &[],
            replicas: 2,
            service_type: "ClusterIP",
            listener_hash: "h1",
            ports: &p,
            infra: &Infrastructure::default(),
            ratelimit_secret: secret,
        })
    }

    #[test]
    fn fr19_backend_secret_is_mounted_read_only_with_group_read_and_fs_group() {
        use ferrum_gwapi::ratelimit::{BACKEND_MOUNT_DIR, BACKEND_VOLUME};
        let o = objects_with_backend(Some("ferrum-redis-web-v1"));
        let ps = &o.deployment["spec"]["template"]["spec"];
        assert_eq!(ps["securityContext"]["fsGroup"], 65532);
        assert_eq!(ps["securityContext"]["runAsUser"], 65532);
        assert_eq!(ps["securityContext"]["runAsGroup"], 65532);
        let vol = ps["volumes"]
            .as_array()
            .and_then(|v| v.iter().find(|v| v["name"] == BACKEND_VOLUME))
            .cloned()
            .expect("backend volume");
        assert_eq!(vol["secret"]["secretName"], "ferrum-redis-web-v1");
        assert_eq!(vol["secret"]["defaultMode"], 0o440);
        // never optional: a pod that cannot mount the backend does not start with a config that needs it
        assert!(vol["secret"].get("optional").is_none());
        let mount = ps["containers"][0]["volumeMounts"]
            .as_array()
            .and_then(|v| v.iter().find(|m| m["name"] == BACKEND_VOLUME))
            .cloned()
            .expect("backend mount");
        assert_eq!(mount["mountPath"], BACKEND_MOUNT_DIR);
        assert_eq!(mount["readOnly"], true);
        // the run dir is still there, the container args and env carry no Secret reference
        assert_eq!(
            ps["containers"][0]["volumeMounts"][0]["mountPath"],
            MOUNT_PATH
        );
        let c = &ps["containers"][0];
        assert!(!c["args"].to_string().contains("ferrum-redis"));
        assert!(!c["env"].to_string().contains("ferrum-redis"));
        // the data-plane Role is not widened: still only its config Secret and status ConfigMap
        assert_eq!(o.role, objects_with_backend(None).role);
        assert!(!o.role.to_string().contains("ferrum-redis"));
    }

    #[test]
    fn fr19_without_backend_the_deployment_is_unchanged_and_rotation_rolls_the_template() {
        let plain = objects_with_backend(None);
        let ps = &plain.deployment["spec"]["template"]["spec"];
        assert!(ps["securityContext"].get("fsGroup").is_none());
        assert_eq!(ps["volumes"].as_array().map(Vec::len), Some(1));
        assert!(!plain.deployment.to_string().contains("ratelimit"));
        // same body as the v0.3 builder (objects() predates FR-19)
        assert_eq!(plain.deployment, objects(2, "h1").deployment);
        let v1 = objects_with_backend(Some("ferrum-redis-web-v1"));
        let v2 = objects_with_backend(Some("ferrum-redis-web-v2"));
        // a versioned Secret name is part of the pod template: a new name rolls the pods
        assert_ne!(body_hash(&plain.deployment), body_hash(&v1.deployment));
        assert_ne!(body_hash(&v1.deployment), body_hash(&v2.deployment));
        assert_ne!(
            v1.deployment["spec"]["template"],
            v2.deployment["spec"]["template"]
        );
        // nothing else moves
        assert_eq!(body_hash(&v1.service), body_hash(&plain.service));
        assert_eq!(v1.role, plain.role);
        assert_eq!(v1.role_binding, plain.role_binding);
        assert_eq!(v1.status_configmap, plain.status_configmap);
        assert_eq!(v1.pdb, plain.pdb);
        assert_eq!(
            v1.deployment["spec"]["template"]["metadata"],
            plain.deployment["spec"]["template"]["metadata"]
        );
    }

    #[test]
    fn fr16_pdb_only_with_two_or_more_replicas() {
        assert!(objects(1, "h").pdb.is_none());
        let p = objects(2, "h").pdb.unwrap_or_default();
        assert_eq!(p["spec"]["minAvailable"], 1);
    }

    #[test]
    fn fr16_service_exposes_each_listener_port() {
        let o = objects(1, "h");
        let ports = o.service["spec"]["ports"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[1]["port"], 443);
        assert_eq!(ports[1]["targetPort"], 443);
        assert_eq!(o.service["spec"]["type"], "ClusterIP");
        assert!(o.service["spec"].get("clusterIP").is_none());
    }

    #[test]
    fn fr16_config_secret_round_trips_through_the_contract() {
        use ferrum_k8s_contract::{Asset, FORMAT, decode_secret, digest, encode_secret};
        let config = ferrum_model::Config {
            api_version: "ferrum.io/v1alpha1".into(),
            listeners: vec![],
            routes: vec![],
            upstreams: vec![],
            limits: Default::default(),
            admin: None,
            telemetry: None,
            tenancy: None,
            rate_limit_backend: None,
            distributed_rate_limits: Vec::new(),
        };
        let assets = vec![Asset::new(b"-----BEGIN PRIVATE KEY-----sentinel".to_vec())];
        let json = serde_json::to_vec(&config).unwrap_or_default();
        let meta_rec = SecretMeta {
            format: FORMAT,
            revision: 7,
            digest: digest(&json, &assets),
            listener_hash: "lh".into(),
            generation: 3,
        };
        let data = encode_secret(&meta_rec, &config, &assets).expect("encode");
        let g = gw();
        let names = ResourceNames::for_gateway("apps", "web");
        let body = config_secret(&g, "uid-1", &names, &meta_rec, data, Some("42"));
        assert_eq!(body["metadata"]["resourceVersion"], "42");
        assert_eq!(body["metadata"]["annotations"][ANN_REVISION], "7");
        // key bytes appear nowhere but in `data` (base64)
        let mut no_data = body.clone();
        no_data["data"] = Value::Null;
        assert!(!no_data.to_string().contains("sentinel"));
        // parse back as the typed Secret and decode
        let typed: k8s_openapi::api::core::v1::Secret =
            serde_json::from_value(body).expect("typed");
        let raw: BTreeMap<String, Vec<u8>> = typed
            .data
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| (k, v.0))
            .collect();
        let dec = decode_secret(&raw).expect("decode");
        assert_eq!(dec.meta.revision, 7);
        assert_eq!(dec.assets.len(), 1);
    }
}
