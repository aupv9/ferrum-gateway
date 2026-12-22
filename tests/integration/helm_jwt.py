#!/usr/bin/env python3
"""ADR 0009: the chart's jwt values.

Static render checks (helm template), skipped when helm or PyYAML is missing:
- disabled (the default): no ConfigMap, flag, mount, volume or checksum annotation;
- enabled with the default empty policy: ConfigMap jwt.yaml with `policies: []`, the flag, a read-only mount at
  /etc/ferrum/jwt and a checksum annotation that follows the policy content only;
- enabled with a policy: the document is passed through, inline JWKS text included; a non-map policy fails the render;
- together with distributedRateLimit: both policies are mounted, each with its own checksum.

With FERRUM_CONTROLLER=<path to the ferrum-controller binary> the rendered documents are also fed to the controller's
startup validation (--jwt-policy): a valid document gets past it (the process then fails on the missing cluster), an
invalid one exits 1 naming the policy, and private key material never appears in its output.
Environment: HELM=<path> overrides the helm binary.
"""
import hashlib
import json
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
CANARY = "CANARY-private-exponent"
TMP = tempfile.TemporaryDirectory()


def render(*extra, ok=True):
    p = subprocess.run([HELM, "template", "ferrum", CHART, "-n", "ferrum-system", *extra],
                       capture_output=True, text=True)
    assert (p.returncode == 0) == ok, p.stderr
    return p.stdout if ok else p.stderr


def docs(out):
    return [d for d in yaml.safe_load_all(out) if d]


def pod(out):
    deps = [d for d in docs(out) if d["kind"] == "Deployment"]
    assert len(deps) == 1
    return deps[0]["spec"]["template"]


def policy_text(out):
    cms = [d for d in docs(out) if d["kind"] == "ConfigMap" and "jwt.yaml" in d.get("data", {})]
    assert len(cms) == 1
    return cms[0]["data"]["jwt.yaml"]


def with_values(name, values):
    path = os.path.join(TMP.name, name)
    with open(path, "w") as f:
        yaml.safe_dump(values, f)
    return path


# --- disabled (default) ---
default = render()
assert "jwt" not in default.lower(), "the disabled render mentions JWT"
assert "annotations" not in pod(default)["metadata"] and "volumes" not in pod(default)["spec"]
assert render("--set", "jwt.enabled=false") == default

# --- enabled, default empty policy ---
on = render("--set", "jwt.enabled=true")
assert yaml.safe_load(policy_text(on)) == {"apiVersion": "ferrum.io/v1alpha1", "kind": "JwtPolicy", "policies": []}
spec = pod(on)["spec"]
container = spec["containers"][0]
assert "--jwt-policy=/etc/ferrum/jwt/jwt.yaml" in container["args"]
assert container["volumeMounts"] == [{"name": "jwt-policy", "mountPath": "/etc/ferrum/jwt", "readOnly": True}]
assert spec["volumes"] == [{"name": "jwt-policy", "configMap": {
    "name": "ferrum-jwt", "items": [{"key": "jwt.yaml", "path": "jwt.yaml"}]}}]
assert pod(on)["metadata"]["annotations"] == {
    "checksum/jwt-policy": hashlib.sha256(policy_text(on).encode()).hexdigest()}
renamed = render("--set", "jwt.enabled=true", "--set", "jwt.configMapName=jwt-x")
assert pod(renamed)["spec"]["volumes"][0]["configMap"]["name"] == "jwt-x"

# --- enabled with a policy ---
key = {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "kid": "k1"}
common = {"issuers": ["https://idp.example.com"], "audiences": ["shop"], "algorithms": ["EdDSA"]}
policy = {"policies": [
    dict(common, name="shop", targetRefs=[{"kind": "HTTPRoute", "namespace": "shop", "name": "orders"}],
         jwks={"url": "https://idp.example.com/jwks.json", "refreshIntervalSecs": 60}),
    dict(common, name="grpc", targetRefs=[{"kind": "GRPCRoute", "namespace": "shop", "name": "orders"}],
         jwks={"inline": json.dumps({"keys": [key]}, indent=2)})]}
values = with_values("policy.yaml", {"jwt": {"enabled": True, "policy": policy}})
full = render("-f", values)
assert yaml.safe_load(policy_text(full))["policies"] == policy["policies"]
assert pod(full)["metadata"]["annotations"] != pod(on)["metadata"]["annotations"]
assert render("-f", values) == full, "the render (and its checksum) is deterministic"
rbac = lambda out: [d for d in docs(out) if "Role" in d["kind"]]
assert rbac(full) == rbac(default), "the feature needs no permission"
assert "must be a map" in render("--set", "jwt.enabled=true", "--set", "jwt.policy=oops", ok=False)

# --- values of an older release (helm upgrade --reuse-values): the key is missing ---
assert render("--set", "jwt=null") == default

# --- together with the FR-19 policy ---
both = pod(render("-f", values, "--set", "distributedRateLimit.enabled=true"))
assert set(both["metadata"]["annotations"]) == {"checksum/jwt-policy", "checksum/ratelimit-policy"}
assert [v["name"] for v in both["spec"]["volumes"]] == ["ratelimit-policy", "jwt-policy"]
assert [m["name"] for m in both["spec"]["containers"][0]["volumeMounts"]] == ["ratelimit-policy", "jwt-policy"]

# --- optional: the controller's startup validation on the rendered documents ---
binary = os.environ.get("FERRUM_CONTROLLER")
if binary:
    private = dict(policy["policies"][1], jwks={"inline": json.dumps({"keys": [dict(key, d=CANARY)]})})
    bad = render("-f", with_values("private.yaml", {"jwt": {"enabled": True, "policy": {"policies": [private]}}}))
    env = dict(os.environ, KUBECONFIG="/nonexistent/kubeconfig", KUBERNETES_SERVICE_HOST="", RUST_LOG="info")
    for out, valid in [(on, True), (full, True), (bad, False)]:
        path = os.path.join(TMP.name, "jwt.yaml")
        with open(path, "w") as f:
            f.write(policy_text(out))
        p = subprocess.run([binary, "--data-plane-image", "x", "--leader-election=false", "--jwt-policy", path],
                           capture_output=True, text=True, env=env, timeout=60)
        text = p.stdout + p.stderr
        assert p.returncode == 1, (p.returncode, text)
        assert CANARY not in text, text
        assert ("JWT policy loaded" in text) == valid, text
        assert ("--jwt-policy:" in text) != valid, text
    print("controller startup validation ok")
print("helm jwt ok")
