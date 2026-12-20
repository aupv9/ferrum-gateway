#!/usr/bin/env python3
"""FR-19 (RL-07): the chart's distributedRateLimit values (design docs/distributed-rate-limiting-design.md section 7.2).

Static render checks (helm template), skipped when helm or PyYAML is missing:
- disabled (the default): no ConfigMap, flag, mount, volume or checksum annotation; nothing mentions the feature;
- enabled with the default empty policy: ConfigMap ratelimit.yaml with `backends: []` and `policies: []`, the flag,
  a read-only mount at /etc/ferrum/ratelimit and a checksum annotation that follows the policy content only;
- enabled with a policy: the document is passed through (versioned backend Secret name included), tenant budgets
  without tenancy and a non-map policy fail the render;
- no Secret content can reach the controller: args carry a path only, the annotation is a digest of the policy.

With FERRUM_CONTROLLER=<path to the ferrum-controller binary> the rendered documents are also fed to the controller's
startup validation (--rate-limit-policy): a valid document gets past it (the process then fails on the missing cluster),
an invalid one exits 1 naming the policy, and an inline credential canary never appears in its output.
Environment: HELM=<path> overrides the helm binary.
"""
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

HELM = os.environ.get("HELM") or shutil.which("helm")
if not HELM:
    print("SKIP helm not installed")
    sys.exit(0)
try:
    import yaml
except ImportError:
    print("SKIP PyYAML not installed")
    sys.exit(0)
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".."))
CHART = "deploy/helm/ferrum-gateway"
CANARY = "CANARY-5b1d-hunter2-never-rendered"


def render(*extra, ok=True):
    p = subprocess.run([HELM, "template", "ferrum", CHART, "-n", "ferrum-system", *extra],
                       capture_output=True, text=True)
    if ok:
        assert p.returncode == 0, p.stderr
        return p.stdout
    assert p.returncode != 0, "render should have failed"
    return p.stderr


def docs(out):
    return [d for d in yaml.safe_load_all(out) if d]


def controller(out):
    deps = [d for d in docs(out) if d["kind"] == "Deployment"]
    assert len(deps) == 1
    return deps[0]


def policy_cm(out):
    cms = [d for d in docs(out) if d["kind"] == "ConfigMap" and "ratelimit.yaml" in d.get("data", {})]
    return cms[0] if cms else None


def with_values(values):
    f = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    yaml.safe_dump(values, f)
    f.close()
    return f.name


# --- disabled (default) ---
default = render()
assert "ratelimit" not in default.lower() and "rate-limit" not in default, "disabled render mentions FR-19"
assert policy_cm(default) is None
d = controller(default)
spec = d["spec"]["template"]["spec"]
assert "annotations" not in d["spec"]["template"]["metadata"]
assert "volumes" not in spec and "volumeMounts" not in spec["containers"][0]
assert render("--set", "distributedRateLimit.enabled=false") == default

# --- enabled, default empty policy ---
on = render("--set", "distributedRateLimit.enabled=true")
cm = policy_cm(on)
assert cm["metadata"]["name"] == "ferrum-ratelimit" and cm["metadata"]["namespace"] == "ferrum-system"
doc = yaml.safe_load(cm["data"]["ratelimit.yaml"])
assert doc == {"apiVersion": "ferrum.io/v1alpha1", "kind": "DistributedRateLimitPolicy",
               "backends": [], "policies": []}, doc
d = controller(on)
c = d["spec"]["template"]["spec"]["containers"][0]
assert "--rate-limit-policy=/etc/ferrum/ratelimit/ratelimit.yaml" in c["args"]
assert c["volumeMounts"] == [{"name": "ratelimit-policy", "mountPath": "/etc/ferrum/ratelimit", "readOnly": True}]
assert d["spec"]["template"]["spec"]["volumes"] == [{"name": "ratelimit-policy", "configMap": {
    "name": "ferrum-ratelimit", "items": [{"key": "ratelimit.yaml", "path": "ratelimit.yaml"}]}}]
sum_empty = d["spec"]["template"]["metadata"]["annotations"]["checksum/ratelimit-policy"]
assert sum_empty == hashlib.sha256(cm["data"]["ratelimit.yaml"].encode()).hexdigest()
# only the FR-19 parts differ from the disabled render
assert c["securityContext"] == controller(default)["spec"]["template"]["spec"]["containers"][0]["securityContext"]
# the ConfigMap name is a value
renamed = render("--set", "distributedRateLimit.enabled=true", "--set", "distributedRateLimit.configMapName=rl-x")
assert policy_cm(renamed)["metadata"]["name"] == "rl-x"
assert controller(renamed)["spec"]["template"]["spec"]["volumes"][0]["configMap"]["name"] == "rl-x"

# --- enabled with a policy (design section 7.1 example) ---
policy = {
    "backends": [{"gateway": "infra/public", "realm": "prod-eu1",
                  "endpoint": "redis-primary.cache.svc.cluster.local:6380",
                  "serverName": "redis-primary.cache.svc.cluster.local",
                  "secretName": "ferrum-redis-public-v1", "timeoutMs": 50, "maxConnections": 8}],
    "policies": [{"name": "orders",
                  "targetRefs": [{"kind": "HTTPRoute", "namespace": "shop", "name": "orders"},
                                 {"kind": "GRPCRoute", "namespace": "shop", "name": "orders"}],
                  "requestsPerSecond": 100, "burst": 200, "generation": 4294967295, "failureMode": "closed"}],
}
v1 = with_values({"distributedRateLimit": {"enabled": True, "policy": policy}})
out1 = render("-f", v1)
doc1 = yaml.safe_load(policy_cm(out1)["data"]["ratelimit.yaml"])
assert doc1["backends"] == policy["backends"] and doc1["policies"] == policy["policies"], doc1
assert "4294967295" in policy_cm(out1)["data"]["ratelimit.yaml"], "large integers must not turn into floats"
sum1 = controller(out1)["spec"]["template"]["metadata"]["annotations"]["checksum/ratelimit-policy"]
assert sum1 != sum_empty
assert render("-f", v1) == out1, "the render (and its checksum) is deterministic"
# a rotation is a new versioned Secret name: a new policy, so the controller rolls; it then rolls the data planes
policy["backends"][0]["secretName"] = "ferrum-redis-public-v2"
v2 = with_values({"distributedRateLimit": {"enabled": True, "policy": policy}})
out2 = render("-f", v2)
sum2 = controller(out2)["spec"]["template"]["metadata"]["annotations"]["checksum/ratelimit-policy"]
assert sum2 != sum1
assert "ferrum-redis-public-v2" in policy_cm(out2)["data"]["ratelimit.yaml"]
# Secret contents never reach the controller: args name a file, annotations are a digest, the chart creates no Secret
args = " ".join(controller(out2)["spec"]["template"]["spec"]["containers"][0]["args"])
assert "ferrum-redis-public" not in args and "secretName" not in args
assert not [x for x in docs(out2) if x["kind"] == "Secret"], "the chart never creates backend Secrets"
# the controller's RBAC is unchanged by the feature (metadata-only Secret watch already exists)
rbac = lambda out: [x for x in docs(out) if x["kind"] in ("ClusterRole", "Role", "RoleBinding", "ClusterRoleBinding")]
assert rbac(out2) == rbac(default)

# tenant budgets need tenancy
tenant = {"backends": [], "policies": [{"name": "acme-total", "tenant": "acme", "requestsPerSecond": 1000,
                                        "burst": 2000, "generation": 1, "failureMode": "open"}]}
vt = with_values({"distributedRateLimit": {"enabled": True, "policy": tenant}})
assert "tenant budgets need tenancy.enabled=true" in render("-f", vt, ok=False)
outt = render("-f", vt, "--set", "tenancy.enabled=true", "--set", "tenancy.policy=tenants: []")
assert "--tenancy-configmap=ferrum-system/ferrum-tenancy" in controller(outt)["spec"]["template"]["spec"]["containers"][0]["args"]
# the policy is a map
assert "must be a map" in render("--set", "distributedRateLimit.enabled=true",
                                  "--set", "distributedRateLimit.policy=oops", ok=False)

# --- optional: the controller's startup validation on the rendered documents ---
binary = os.environ.get("FERRUM_CONTROLLER")
if binary:
    inline = {"backends": [dict(policy["backends"][0], password=CANARY)], "policies": []}
    vi = with_values({"distributedRateLimit": {"enabled": True, "policy": inline}})
    cases = [(on, True), (out1, True), (out2, True), (render("-f", vi), False)]
    env = dict(os.environ, KUBECONFIG="/nonexistent/kubeconfig", KUBERNETES_SERVICE_HOST="", RUST_LOG="info")
    for out, valid in cases:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "ratelimit.yaml")
            with open(path, "w") as f:
                f.write(policy_cm(out)["data"]["ratelimit.yaml"])
            p = subprocess.run([binary, "--data-plane-image", "x", "--leader-election=false",
                                "--rate-limit-policy", path], capture_output=True, text=True, env=env, timeout=60)
            text = p.stdout + p.stderr
            assert p.returncode == 1, (p.returncode, text)
            assert CANARY not in text, text
            if valid:
                assert "distributed rate limit policy loaded" in text, text
                assert "--rate-limit-policy:" not in text, text
            else:
                assert "--rate-limit-policy:" in text, text
    print("controller startup validation ok")
print("helm distributed rate limit ok")
