#!/usr/bin/env python3
"""FR-19 (RL-10) acceptance cases F and G on a k3d cluster (driven by tests/k8s/distributed_rate_limit.sh).

The shell entry point creates the cluster objects (chart, Redis, Secrets, fixtures) and exports:
  DRL_CTX, DRL_NS, DRL_SYS, DRL_REALM, DRL_REDIS_HOST, DRL_HELM (JSON argv prefix of
  `helm upgrade`), DRL_WORK (0700 run directory: material/, values), DRL_EVIDENCE (JSON path),
  DRL_POD_CIDR.
Usage: drl_suite.py [F] [G]          (default: F G)

Every traffic step runs inside the cluster (pod `drl-load`): HTTP/1.1 from Python, gRPC with
curl, both bracketed with Redis server TIME read on an admin connection. Allows are checked
against `burst + floor(rate * elapsed_us / 1e6)` from one origin per fixed-policy epoch, and per
segment; healthy unchanged-policy windows must consume at least 95% of the replenished tokens
with no errors. Before a phase is declared active every serving pod must have ACKed `applied` at
the published revision and report the expected `distributed_rate_limit_policies`.
"""

import base64
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from drl import analyse, bound  # noqa: E402

CTX = os.environ["DRL_CTX"]
NS = os.environ.get("DRL_NS", "drl-test")
SYS = os.environ.get("DRL_SYS", "ferrum-system")
REALM = os.environ["DRL_REALM"]
REDIS = os.environ.get("DRL_REDIS_HOST", "redis.drl-cache.svc.cluster.local")
HELM = json.loads(os.environ["DRL_HELM"])
WORK = Path(os.environ["DRL_WORK"])
EVIDENCE = Path(os.environ["DRL_EVIDENCE"])
POD_CIDR = os.environ.get("DRL_POD_CIDR", "10.42.0.0/16")
GW = "drl-gw"
GW_KEY = f"{NS}/{GW}"
PLATFORM, SHARED = "drl-platform", "drl-shared"
SHARED_KEY = f"{PLATFORM}/{SHARED}"
ENDPOINT = f"{REDIS}:6380"
LOAD_RATE, LOAD_BURST, LOAD_RPS = 20, 40, 60

RESULTS = {"passed": 0, "failed": 0, "failures": [], "skipped": []}
EV = {"schema": "ferrum-rl10-evidence/1", "realm_is_fresh": True, "cases": {}}


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def check(cond, name, detail=None):
    if cond:
        RESULTS["passed"] += 1
        log(f"PASS {name}")
    else:
        RESULTS["failed"] += 1
        RESULTS["failures"].append(name)
        log(f"FAIL {name}" + (f" :: {json.dumps(detail)[:600]}" if detail is not None else ""))
    return bool(cond)


def skip(name, reason):
    RESULTS["skipped"].append({"name": name, "reason": reason})
    log(f"SKIP {name}: {reason}")


# ------------------------------------------------------------------ kubectl / helm

def k(*args, ns=None, stdin=None, check_rc=True, timeout=120):
    cmd = ["kubectl", "--context", CTX] + (["-n", ns] if ns else []) + list(args)
    r = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=timeout)
    if check_rc and r.returncode:
        raise RuntimeError(f"kubectl {' '.join(args[:3])}: {r.stderr.strip()[-400:]}")
    return r.stdout


def kj(*args, ns=None):
    return json.loads(k(*args, "-o", "json", ns=ns))


def apply(yaml_text):
    k("apply", "-f", "-", stdin=yaml_text)


def helm(values, *, replicas, tenancy_file=None, timeout="4m", expect_fail=False):
    path = WORK / f"values-{time.time_ns()}.json"
    path.write_text(json.dumps(values))
    args = HELM + ["-f", str(path), "--set", f"dataPlane.replicas={replicas}", "--timeout", timeout]
    if tenancy_file:
        args += ["--set", "tenancy.enabled=true", "--set-file", f"tenancy.policy={tenancy_file}"]
    started = time.monotonic()
    r = subprocess.run(args, capture_output=True, text=True, timeout=900)
    seconds = round(time.monotonic() - started, 1)
    if r.returncode and not expect_fail:
        raise RuntimeError(f"helm upgrade failed after {seconds}s: {r.stderr.strip()[-600:]}")
    return {"rc": r.returncode, "seconds": seconds, "stderr": r.stderr.strip()[-300:]}


def gw_sel(ns, name):
    return "ferrum.io/gateway-hash=" + hashlib.sha256(f"{ns}/{name}".encode()).hexdigest()[:8]


def published(ns, name):
    """Revision, digest and decoded config of the Gateway's config Secret."""
    items = kj("get", "secret", "-l", gw_sel(ns, name), ns=ns)["items"]
    data = items[0]["data"]
    meta = json.loads(base64.b64decode(data["meta.json"]))
    config = json.loads(gzip.decompress(base64.b64decode(data["config.json.gz"])))
    return {"revision": meta["revision"], "digest": meta["digest"], "config": config}


def pods(ns, name):
    out = []
    for p in kj("get", "pods", "-l", gw_sel(ns, name), ns=ns)["items"]:
        if p["metadata"].get("deletionTimestamp"):
            continue
        st = p.get("status", {})
        cs = (st.get("containerStatuses") or [{}])[0]
        ready = any(c["type"] == "Ready" and c["status"] == "True" for c in st.get("conditions", []))
        secret = None
        for v in p["spec"].get("volumes", []):
            if v["name"] == "ratelimit-backend":
                secret = v["secret"]["secretName"]
        out.append({"name": p["metadata"]["name"], "uid": p["metadata"]["uid"],
                    "ip": st.get("podIP"), "node": p["spec"].get("nodeName"), "ready": ready,
                    "phase": st.get("phase"), "image": cs.get("image"), "imageID": cs.get("imageID"),
                    "restarts": cs.get("restartCount", 0), "backendSecret": secret})
    return sorted(out, key=lambda p: p["name"])


def acks(ns, name):
    items = kj("get", "configmap", "-l", gw_sel(ns, name), ns=ns)["items"]
    data = items[0].get("data") or {}
    out = {}
    for pod, text in data.items():
        try:
            out[pod] = json.loads(text)
        except ValueError:
            out[pod] = {"unparsable": True}
    return out


def metrics(ns, pod):
    text = k("exec", pod, "-c", "ferrum", "--", "curl", "-s", "--max-time", "3",
             "http://127.0.0.1:9090/metrics", ns=ns, check_rc=False, timeout=20)
    out = {}
    for line in text.splitlines():
        if line.startswith("#") or " " not in line:
            continue
        series, value = line.rsplit(" ", 1)
        try:
            out[series] = float(value)
        except ValueError:
            pass
    return out


def checks_total(m, outcome=None):
    total = 0.0
    for series, value in m.items():
        if series.startswith("distributed_rate_limit_checks_total{") and (
                outcome is None or f'outcome="{outcome}"' in series):
            total += value
    return total


def outcomes(m):
    out = {}
    for series, value in m.items():
        if series.startswith("distributed_rate_limit_checks_total{") and value:
            labels = series[series.index("{") + 1:-1]
            out[labels] = int(value)
    return out


def leader():
    holder = kj("get", "lease", "ferrum-controller-leader", ns=SYS)["spec"].get("holderIdentity", "")
    for p in kj("get", "pods", "-l", "app.kubernetes.io/name=ferrum-controller", ns=SYS)["items"]:
        if p["metadata"]["name"] in holder and not p["metadata"].get("deletionTimestamp"):
            return holder, p["metadata"]["name"]
    return holder, None


def controller_targets():
    _, pod = leader()
    if not pod:
        return {}
    text = k("get", "--raw", f"/api/v1/namespaces/{SYS}/pods/{pod}:8081/proxy/metrics", check_rc=False)
    out = {}
    for line in text.splitlines():
        if line.startswith("ferrum_controller_ratelimit_targets{") or line.startswith(
                "ferrum_controller_ratelimit_policy_loaded "):
            series, value = line.rsplit(" ", 1)
            out[series] = float(value)
    return out


def converge(ns, name, *, entries, replicas, secret=None, active=None, routes=(), timeout=240, what=""):
    """Wait until every serving pod ACKed `applied` at the published revision with `entries`
    distributed entries active. Returns the convergence record (also on timeout, with ok=False)."""
    started = time.monotonic()
    last = None
    while time.monotonic() - started < timeout:
        try:
            pub = published(ns, name)
            ps = pods(ns, name)
            ak = acks(ns, name)
            n_entries = len(pub["config"].get("distributedRateLimits", []))
            problems = []
            if n_entries != entries:
                problems.append(f"published entries {n_entries} != {entries}")
            ids = [r.get("id", "") for r in pub["config"].get("routes", [])]
            problems += [f"route {r} not published" for r in routes if not any(i.startswith(r) for i in ids)]
            if len(ps) != replicas:
                problems.append(f"{len(ps)} pods != {replicas}")
            for p in ps:
                a = ak.get(p["name"], {})
                if not p["ready"]:
                    problems.append(f"{p['name']} not ready")
                elif a.get("podUid") != p["uid"] or a.get("result") != "applied" or \
                        a.get("appliedRevision") != pub["revision"]:
                    problems.append(f"{p['name']} ack {a.get('result')}@{a.get('appliedRevision')}")
                elif secret and p["backendSecret"] != secret:
                    problems.append(f"{p['name']} mounts {p['backendSecret']}")
                else:
                    m = metrics(ns, p["name"])
                    gauge = m.get("distributed_rate_limit_policies", 0.0) if m else None
                    p["policies_gauge"] = gauge
                    if gauge != entries:
                        problems.append(f"{p['name']} policies gauge {gauge}")
            targets = controller_targets()
            if active is not None and targets.get('ferrum_controller_ratelimit_targets{state="active"}') != active:
                problems.append(f"controller active targets {targets}")
            last = {"revision": pub["revision"], "digest": pub["digest"], "pods": ps,
                    "acks": {p: {kk: a.get(kk) for kk in ("result", "appliedRevision",
                                                          "desiredRevision", "reason", "digest")}
                             for p, a in ak.items()},
                    "controller": targets, "problems": problems}
            if not problems:
                last.update(ok=True, seconds=round(time.monotonic() - started, 1))
                log(f"   converged {what or name}: revision {pub['revision']}, {len(ps)} pods, "
                    f"{entries} entries in {last['seconds']}s")
                return last
        except (RuntimeError, KeyError, IndexError, ValueError) as exc:
            last = {"error": str(exc)[-300:]}
        time.sleep(2)
    last = last or {}
    last.update(ok=False, seconds=timeout)
    log(f"   NOT converged {what or name}: {json.dumps(last.get('problems', last.get('error')))[:400]}")
    return last


# ------------------------------------------------------------------ in-cluster traffic

def drl(cmd, spec, timeout=900):
    spec = {"redis": REDIS, "serverName": REDIS, **spec}
    out = k("exec", "drl-load", "-c", "py", "--", "python3", "-B", "-I", "/drl/drl.py", cmd,
            json.dumps(spec), ns=NS, timeout=timeout)
    return json.loads(out)


class Background:
    def __init__(self, name, spec):
        self.name = name
        self.stop_file = f"/tmp/stop-{name}-{time.time_ns()}"
        spec = {"redis": REDIS, "serverName": REDIS, "stop_file": self.stop_file, **spec}
        self.proc = subprocess.Popen(
            ["kubectl", "--context", CTX, "-n", NS, "exec", "drl-load", "-c", "py", "--", "python3",
             "-B", "-I", "/drl/drl.py", "run", json.dumps(spec)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def finish(self):
        k("exec", "drl-load", "-c", "py", "--", "touch", self.stop_file, ns=NS)
        out, err = self.proc.communicate(timeout=120)
        if self.proc.returncode:
            raise RuntimeError(f"load {self.name} failed: {err.strip()[-400:]}")
        return json.loads(out)


def redis_time():
    return drl("time", {})["now_us"]


def buckets(identities):
    return drl("buckets", {"realm": REALM, "identities": identities})


def ident(name, gateway, ident_id, owner="platform", kind="route"):
    return {"name": name, "gateway": gateway, "owner": owner, "kind": kind, "id": ident_id}


def grpc_calls(urls):
    script = ('for u in "$@"; do curl -s -o /dev/null -w "%{http_code}\\n" --max-time 3 '
              '--http2-prior-knowledge -X POST -H "content-type: application/grpc" -H "te: trailers" '
              '--data-binary "" "$u"; done')
    out = k("exec", "drl-load", "-c", "curl", "--", "sh", "-c", script, "sh", *urls, ns=NS, timeout=120)
    return [int(x) for x in out.split()]


def counter_hits(ns=None):
    ns = ns or NS
    total = 0
    for p in kj("get", "pods", "-l", "app=counter", ns=ns)["items"]:
        if p["metadata"].get("deletionTimestamp"):
            continue
        out = k("exec", p["metadata"]["name"], "--", "python3", "-c",
                "import urllib.request;print(urllib.request.urlopen('http://127.0.0.1:8080/__count').read().decode())",
                ns=ns, check_rc=False, timeout=30)
        try:
            total += sum(json.loads(out).values())
        except ValueError:
            pass
    return total


def snapshot(ns, name):
    return {p["name"]: metrics(ns, p["name"]) for p in pods(ns, name)}


def per_pod_delta(before, after):
    out = {}
    for pod, m in after.items():
        if pod in before:
            out[pod] = {"checks": int(checks_total(m) - checks_total(before[pod])),
                        "allowed": int(checks_total(m, "allowed") - checks_total(before[pod], "allowed")),
                        "denied": int(checks_total(m, "denied") - checks_total(before[pod], "denied")),
                        "failed_open": int(checks_total(m, "failed_open") - checks_total(before[pod], "failed_open")),
                        "failed_closed": int(checks_total(m, "failed_closed") - checks_total(before[pod], "failed_closed"))}
    return out


def svc_ip(ns, name):
    return kj("get", "svc", "-l", gw_sel(ns, name), ns=ns)["items"][0]["spec"]["clusterIP"]


# ------------------------------------------------------------------ fixtures

def http_route(ns, name, parent, hosts, rules, parent_ns=None):
    pr = {"name": parent}
    if parent_ns:
        pr["namespace"] = parent_ns
    return {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
            "metadata": {"name": name, "namespace": ns},
            "spec": {"parentRefs": [pr], "hostnames": hosts, "rules": rules}}


def gateway(ns, name, from_all=False):
    listener = {"name": "http", "port": 80, "protocol": "HTTP"}
    if from_all:
        listener["allowedRoutes"] = {"namespaces": {"from": "All"}}
    return {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
            "metadata": {"name": name, "namespace": ns},
            "spec": {"gatewayClassName": "ferrum", "listeners": [listener]}}


def apply_objs(*objs):
    apply("\n---\n".join(json.dumps(o) for o in objs))


def backend(gw_key, secret):
    return {"gateway": gw_key, "realm": REALM, "endpoint": ENDPOINT, "serverName": REDIS,
            "secretName": secret, "timeoutMs": 250, "maxConnections": 8}


def route_policy(name, refs, rate, burst, generation=1, mode="closed"):
    return {"name": name, "targetRefs": [{"kind": kind, "namespace": ns, "name": n} for kind, ns, n in refs],
            "requestsPerSecond": rate, "burst": burst, "generation": generation, "failureMode": mode}


def base_policies(load=True, load_rate=LOAD_RATE, load_generation=1):
    out = [route_policy("orders", [("HTTPRoute", NS, "orders"), ("HTTPRoute", NS, "inventory")], 1, 6),
           route_policy("orders-grpc", [("GRPCRoute", NS, "orders")], 1, 4)]
    if load:
        out.append(route_policy("load", [("HTTPRoute", NS, "load")], load_rate, LOAD_BURST, load_generation))
    return out


def values(backends, policies):
    return {"distributedRateLimit": {"enabled": True, "policy": {"backends": backends, "policies": policies}}}


def bound_check(name, allowed, burst, rate, t0, t1, sent, *, exact_if_fast=True):
    b = bound(burst, rate, t1 - t0)
    lower = min(sent, burst)
    row = {"allowed": allowed, "bound": b, "lower": lower, "elapsed_us": t1 - t0, "sent": sent}
    check(lower <= allowed <= b, f"{name}: {lower} <= allows {allowed} <= bound {b} "
                                 f"(elapsed {round((t1 - t0) / 1e6, 3)}s)", row)
    if exact_if_fast and t1 - t0 < 1_000_000 and sent >= burst:
        check(allowed == burst, f"{name}: wave under 1s admits exactly burst {burst}", row)
    return row


# ------------------------------------------------------------------ case F

def case_f():
    ev = EV["cases"].setdefault("F", {})
    pods0 = pods(NS, GW)
    pub = published(NS, GW)
    entries = {e["id"]: e for e in pub["config"].get("distributedRateLimits", [])}
    ev["published"] = {"revision": pub["revision"], "digest": pub["digest"],
                       "entries": {i: {"owner": e.get("owner"), "kind": e.get("kind", "route"),
                                       "routes": e.get("routes", []), "rate": e["requestsPerSecond"],
                                       "burst": e["burst"], "generation": e["generation"]}
                                   for i, e in entries.items()},
                       "backend": {kk: v for kk, v in pub["config"].get("rateLimitBackend", {}).items()
                                   if kk in ("realm", "gateway", "endpoint", "serverName", "caFile",
                                             "usernameFile", "passwordFile", "timeoutMs")}}
    oid, iid, gid = (f"orders/httproute/{NS}/orders", f"orders/httproute/{NS}/inventory",
                     f"orders-grpc/grpcroute/{NS}/orders")
    check(set(entries) == {oid, iid, gid}, "F: published entries are exactly the three bound targets",
          sorted(entries))
    oroutes = entries.get(oid, {}).get("routes", [])
    check(len(oroutes) == 6 and all(r.startswith(f"{NS}/orders/") for r in oroutes),
          "F: HTTPRoute orders expands to 6 compiled routes (2 hosts x 3 matches) in one entry", oroutes)
    groutes = entries.get(gid, {}).get("routes", [])
    check(groutes and all(r.startswith(f"{NS}/grpcroute_orders/") for r in groutes),
          "F: GRPCRoute orders binds its lowered routes only (distinct from the HTTPRoute)", groutes)
    check(all("owner" not in e for e in entries.values()), "F: tenancy off: every entry is platform-owned")
    rb = pub["config"].get("rateLimitBackend", {})
    check(rb.get("gateway") == GW_KEY and rb.get("passwordFile") == "/etc/ferrum/ratelimit-backend/password",
          "F: backend block names the Gateway and the mounted Secret files", ev["published"]["backend"])
    check(not any(v in json.dumps(pub["config"]) for v in secrets_on_host()),
          "F: no credential in the published config")

    gwid = {"orders": ident("orders", GW_KEY, oid), "inventory": ident("inventory", GW_KEY, iid),
            "grpc": ident("grpc", GW_KEY, gid)}
    ip = svc_ip(NS, GW)
    targets = []
    for p in pods0:
        for host in ("a.drl.test", "b.drl.test"):
            for path, hdr in (("/v1/x", {}), ("/v2/x", {}), ("/alt", {"x-alt": "1"})):
                targets.append({"ip": p["ip"], "host": host, "path": path, "headers": hdr,
                                "tag": f"{p['name']}"})
    # --- F1 HTTPRoute, each pod directly then the Service
    before = snapshot(NS, GW)
    rb0 = buckets(list(gwid.values()))
    hits0 = counter_hits()
    check(rb0["realm_keys"] == 0, "F1: fresh realm has no keys before the first request", rb0["realm_keys"])
    direct = drl("burst", {"requests": targets, "concurrency": 24})
    service = drl("burst", {"requests": [{"ip": ip, "host": h, "path": "/v1/y", "tag": "service"}
                                         for h in ("a.drl.test", "b.drl.test") * 4], "concurrency": 8})
    after = snapshot(NS, GW)
    rb1 = buckets(list(gwid.values()))
    hits1 = counter_hits()
    delta = per_pod_delta(before, after)
    allowed = direct["total"]["allowed"] + service["total"]["allowed"]
    f1 = {"direct": direct, "service": service, "per_pod_checks": delta,
          "evalsha_delta": rb1["evalsha_calls"] - rb0["evalsha_calls"],
          "upstream_hits": hits1 - hits0, "bucket": rb1["buckets"]["orders"], "realm_keys": rb1["realm_keys"]}
    ev["F1_http"] = f1
    f1["bound_direct"] = bound_check(f"F1 direct pods ({len(targets)} requests, 2 pods x 2 hosts x 3 matches)",
                                     direct["total"]["allowed"], 6, 1, direct["t0_us"], direct["t1_us"], len(targets))
    f1["bound_cumulative"] = bound_check("F1 direct + Service, same origin", allowed, 6, 1, direct["t0_us"],
                                         service["t1_us"], len(targets) + 8, exact_if_fast=False)
    check(direct["total"]["other"] == 0 and service["total"]["other"] == 0,
          "F1: only 200 and 429 responses", [direct["total"]["status"], service["total"]["status"]])
    check(set(direct["total"]["retry_after"]) | set(service["total"]["retry_after"]) <= {"1"},
          "F1: every 429 carries Retry-After: 1")
    per_pod = len(targets) // len(pods0)
    sent = len(targets) + service["total"]["sent"]
    check(all(delta.get(p["name"], {}).get("checks", 0) >= per_pod for p in pods0),
          f"F1: every pod handled its {per_pod} direct attempts", {p: d["checks"] for p, d in delta.items()})
    check(sum(d["checks"] for d in delta.values()) == sent,
          f"F1: exactly one check per request across pods ({len(targets)} direct + {service['total']['sent']} Service)",
          sum(d["checks"] for d in delta.values()))
    check(f1["evalsha_delta"] == sent, f"F1: Redis executed exactly {sent} scripts (one per request)",
          [f1["evalsha_delta"], rb1.get("evalsha_failed")])
    check(f1["upstream_hits"] == allowed, "F1: upstream hits equal allows", [f1["upstream_hits"], allowed])
    check(rb1["buckets"]["orders"]["present"] and rb1["realm_keys"] == 1,
          "F1: one bucket for all 6 expansions on both pods and the Service", {"keys": rb1["realm_keys"]})
    b = rb1["buckets"]["orders"]
    check(b.get("rate") == 1 and b.get("burst") == 6 and b.get("generation") == 1,
          "F1: bucket holds the policy parameters", b)

    # --- distinct target in the same policy: inventory keeps its own full budget
    inv_t = [{"ip": p["ip"], "host": "inv.drl.test", "path": "/", "tag": p["name"]} for p in pods0] * 4
    before = snapshot(NS, GW)
    rb0 = buckets(list(gwid.values()))
    inv = drl("burst", {"requests": inv_t, "concurrency": 8})
    rb1 = buckets(list(gwid.values()))
    ev["F1_inventory"] = {"burst": inv, "per_pod_checks": per_pod_delta(before, snapshot(NS, GW)),
                          "buckets": rb1["buckets"], "realm_keys": rb1["realm_keys"]}
    bound_check("F1 inventory (second target of the same policy) has its own budget",
                inv["total"]["allowed"], 6, 1, inv["t0_us"], inv["t1_us"], 8)
    present = sum(1 for v in rb1["buckets"].values() if v["present"])
    check(rb1["buckets"]["inventory"]["present"] and rb1["realm_keys"] == present,
          "F1: inventory has its own key and no unexpected key exists", {"keys": rb1["realm_keys"], "named": present})

    # --- unbound route on the same Gateway: no Redis call
    rb0 = buckets([])
    free = drl("burst", {"requests": [{"ip": p["ip"], "host": "free.drl.test", "path": "/", "tag": p["name"]}
                                      for p in pods0] * 5, "concurrency": 10})
    rb1 = buckets([])
    ev["F1_unbound"] = {"burst": free["total"], "evalsha_delta": rb1["evalsha_calls"] - rb0["evalsha_calls"]}
    check(free["total"]["allowed"] == 10 and rb1["evalsha_calls"] == rb0["evalsha_calls"],
          "F1: unbound route serves every request without Redis", ev["F1_unbound"])

    # --- F1 GRPCRoute with the same name: own policy, own bucket
    before = snapshot(NS, GW)
    rb0 = buckets(list(gwid.values()))
    t0 = redis_time()
    codes_pods = grpc_calls([f"http://{p['ip']}/pkg.Echo/Say" for p in pods0 for _ in range(4)])
    codes_svc = grpc_calls([f"http://{ip}/pkg.Echo/Say"] * 4)
    t1 = redis_time()
    rb1 = buckets(list(gwid.values()))
    delta = per_pod_delta(before, snapshot(NS, GW))
    codes = codes_pods + codes_svc
    g_allowed = codes.count(200)
    ev["F1_grpc"] = {"codes_pods": codes_pods, "codes_service": codes_svc, "t0_us": t0, "t1_us": t1,
                     "per_pod_checks": delta, "evalsha_delta": rb1["evalsha_calls"] - rb0["evalsha_calls"],
                     "bucket": rb1["buckets"]["grpc"], "realm_keys": rb1["realm_keys"]}
    bound_check("F1 GRPCRoute orders (own policy 1/s burst 4), pods then Service", g_allowed, 4, 1, t0, t1,
                len(codes), exact_if_fast=False)
    check(set(codes) <= {200, 429}, "F1 gRPC: only 200 and 429", sorted(set(codes)))
    check(all(delta.get(p["name"], {}).get("checks", 0) >= 4 for p in pods0) and
          sum(d["checks"] for d in delta.values()) == len(codes),
          "F1 gRPC: every pod handled its direct calls, one check per call", {p: d["checks"] for p, d in delta.items()})
    check(ev["F1_grpc"]["evalsha_delta"] == len(codes), "F1 gRPC: one script per call",
          [ev["F1_grpc"]["evalsha_delta"], len(codes)])
    g = rb1["buckets"]["grpc"]
    check(g["present"] and g.get("burst") == 4, "F1 gRPC: own bucket with its own parameters (not the HTTPRoute's)", g)


def secrets_on_host():
    out = []
    for d in ("backend-v1", "backend-v2", "admin"):
        p = WORK / "material" / d / "password"
        if p.exists():
            out.append(p.read_text().strip())
    return out


def tenancy_file():
    path = WORK / "tenancy.yaml"
    path.write_text(json.dumps({
        "platformNamespaces": [PLATFORM],
        "tenants": [
            {"id": "acme", "hosts": ["acme.drl.test", "*.acme.drl.test"], "gateways": [SHARED_KEY],
             "destinations": {"allowNetworks": [POD_CIDR]}},
            {"id": "globex", "hosts": ["globex.drl.test", "*.globex.drl.test"], "gateways": [SHARED_KEY],
             "destinations": {"allowNetworks": [POD_CIDR]}}]}))
    return str(path)


def tenant_echo(ns, marker):
    return [{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "echo", "namespace": ns},
             "spec": {"replicas": 1, "selector": {"matchLabels": {"app": "echo"}},
                      "template": {"metadata": {"labels": {"app": "echo"}}, "spec": {
                          "terminationGracePeriodSeconds": 0,
                          "containers": [{"name": "echo", "image": "busybox:1.37", "imagePullPolicy": "IfNotPresent",
                                          "command": ["sh", "-c", f'for d in /www /www/p1 /www/p2 /www/z; do mkdir -p $d && echo "echo-{marker}" > $d/index.html; done && exec httpd -f -p 8080 -h /www'],
                                          "ports": [{"containerPort": 8080}],
                                          "readinessProbe": {"httpGet": {"path": "/", "port": 8080}, "periodSeconds": 1}}]}}}},
            {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "echo", "namespace": ns},
             "spec": {"selector": {"app": "echo"}, "ports": [{"port": 8080, "targetPort": 8080}]}}]


def case_f_delegated():
    ev = EV["cases"].setdefault("F", {})
    log("== F2) delegated tenancy: two tenants, several routes")
    for ns, tenant in ((PLATFORM, None), ("drl-acme", "acme"), ("drl-globex", "globex")):
        apply_objs({"apiVersion": "v1", "kind": "Namespace", "metadata": {
            "name": ns, **({"labels": {"ferrum.io/tenant": tenant}} if tenant else {})}})
    k("create", "secret", "generic", "drl-redis-shared-v1", *[
        f"--from-file={f}={WORK / 'material' / 'backend-v1' / f}" for f in ("ca.crt", "username", "password")],
      ns=PLATFORM)
    policies = base_policies() + [
        {"name": "acme-total", "tenant": "acme", "requestsPerSecond": 1, "burst": 6, "generation": 1,
         "failureMode": "closed"},
        route_policy("globex-web1", [("HTTPRoute", "drl-globex", "web1")], 1, 5)]
    backends = [backend(GW_KEY, "drl-redis-v1"), backend(SHARED_KEY, "drl-redis-shared-v1")]
    h = helm(values(backends, policies), replicas=2, tenancy_file=tenancy_file())
    ev["F2_helm"] = h
    apply_objs(gateway(PLATFORM, SHARED, from_all=True), *tenant_echo("drl-acme", "acme"),
               *tenant_echo("drl-globex", "globex"))
    be = [{"name": "echo", "port": 8080}]
    apply_objs(
        http_route("drl-acme", "web1", SHARED, ["a1.acme.drl.test"],
                   [{"matches": [{"path": {"type": "PathPrefix", "value": "/p1"}},
                                 {"path": {"type": "PathPrefix", "value": "/p2"}}], "backendRefs": be}], PLATFORM),
        http_route("drl-acme", "web2", SHARED, ["a2.acme.drl.test"], [{"backendRefs": be}], PLATFORM),
        http_route("drl-globex", "web1", SHARED, ["g1.globex.drl.test"], [{"backendRefs": be}], PLATFORM),
        http_route("drl-globex", "web2", SHARED, ["g2.globex.drl.test"], [{"backendRefs": be}], PLATFORM))
    for ns in ("drl-acme", "drl-globex"):
        k("rollout", "status", "deploy/echo", "--timeout=120s", ns=ns)
    conv = converge(PLATFORM, SHARED, entries=2, replicas=2, timeout=300, what="shared Gateway (delegated)",
                    routes=("acme/drl-acme/web1/", "acme/drl-acme/web2/", "globex/drl-globex/web1/",
                            "globex/drl-globex/web2/"))
    ev["F2_converge"] = conv
    if not check(conv.get("ok"), "F2: shared Gateway converged with 2 entries on every pod", conv.get("problems")):
        for ns in ("drl-acme", "drl-globex"):
            for r in ("web1", "web2"):
                st = k("get", "httproute", r, "-o", "jsonpath={.status.parents[0].conditions}", ns=ns, check_rc=False)
                log(f"   {ns}/{r}: {st[:400]}")
        return
    pub = published(PLATFORM, SHARED)
    entries = {e["id"]: e for e in pub["config"].get("distributedRateLimits", [])}
    ev["F2_published"] = {i: {"owner": e.get("owner"), "kind": e.get("kind", "route"), "routes": e.get("routes", [])}
                          for i, e in entries.items()}
    tid, rid = "acme-total/tenant", "globex-web1/httproute/drl-globex/web1"
    check(set(entries) == {tid, rid}, "F2: entries are the acme tenant budget and the globex route policy", sorted(entries))
    check(entries.get(tid, {}).get("kind") == "tenant" and entries.get(tid, {}).get("owner") == "acme",
          "F2: tenant entry is kind tenant, owner acme", ev["F2_published"].get(tid))
    check(entries.get(rid, {}).get("owner") == "globex" and
          all(r.startswith("globex/") or "drl-globex" in r for r in entries.get(rid, {}).get("routes", [])),
          "F2: route entry on a tenant route is owned by that tenant", ev["F2_published"].get(rid))
    pods2 = pods(PLATFORM, SHARED)
    ip = svc_ip(PLATFORM, SHARED)
    ids = [ident("acme", SHARED_KEY, tid, owner="acme", kind="tenant"),
           ident("globex-web1", SHARED_KEY, rid, owner="globex")]
    acme_t = []
    for p in pods2:
        for host, path in (("a1.acme.drl.test", "/p1/"), ("a1.acme.drl.test", "/p2/"), ("a2.acme.drl.test", "/"),
                           ("a2.acme.drl.test", "/z/")):
            acme_t += [{"ip": p["ip"], "host": host, "path": path, "tag": f"{host.split('.')[0]}"}] * 2
    before = snapshot(PLATFORM, SHARED)
    rb0 = buckets(ids)
    acme = drl("burst", {"requests": acme_t, "concurrency": 16})
    acme_svc = drl("burst", {"requests": [{"ip": ip, "host": h, "path": "/p1/" if h.startswith("a1") else "/",
                                           "tag": h.split(".")[0]} for h in ("a1.acme.drl.test", "a2.acme.drl.test") * 2],
                             "concurrency": 4})
    globex = drl("burst", {"requests": [{"ip": p["ip"], "host": "g1.globex.drl.test", "path": "/", "tag": p["name"]}
                                        for p in pods2] * 5, "concurrency": 10})
    rb1 = buckets(ids)
    free0 = rb1["evalsha_calls"]
    globex2 = drl("burst", {"requests": [{"ip": p["ip"], "host": "g2.globex.drl.test", "path": "/", "tag": p["name"]}
                                         for p in pods2] * 3, "concurrency": 6})
    rb2 = buckets(ids)
    delta = per_pod_delta(before, snapshot(PLATFORM, SHARED))
    ev["F2"] = {"acme_direct": acme, "acme_service": acme_svc, "globex_web1": globex, "globex_web2": globex2["total"],
                "per_pod_checks": delta, "buckets": rb1["buckets"], "realm_keys": rb1["realm_keys"],
                "evalsha_delta": rb1["evalsha_calls"] - rb0["evalsha_calls"],
                "unbound_evalsha_delta": rb2["evalsha_calls"] - free0}
    bound_check("F2 acme: two routes (3 hosts/matches) on both pods spend one tenant budget",
                acme["total"]["allowed"], 6, 1, acme["t0_us"], acme["t1_us"], len(acme_t))
    check(acme["by_tag"].get("a1", {}).get("allowed", 0) + acme["by_tag"].get("a2", {}).get("allowed", 0)
          == acme["total"]["allowed"], "F2 acme: allows split across web1 and web2 add up to one budget",
          {t: v["allowed"] for t, v in acme["by_tag"].items()})
    bound_check("F2 acme direct + Service, same origin", acme["total"]["allowed"] + acme_svc["total"]["allowed"],
                6, 1, acme["t0_us"], acme_svc["t1_us"], len(acme_t) + 4, exact_if_fast=False)
    bound_check("F2 globex web1 (route policy on a tenant route) independent of acme",
                globex["total"]["allowed"], 5, 1, globex["t0_us"], globex["t1_us"], 10)
    check(all(r["total"]["other"] == 0 for r in (acme, acme_svc, globex, globex2)),
          "F2: only 200 and 429 responses", [r["total"]["status"] for r in (acme, acme_svc, globex, globex2)])
    check(globex2["total"]["allowed"] == 6 and ev["F2"]["unbound_evalsha_delta"] == 0,
          "F2 globex web2 (unbound tenant route) serves everything without Redis", ev["F2"]["unbound_evalsha_delta"])
    check(all(delta.get(p["name"], {}).get("checks", 0) >= len(acme_t) // 2 for p in pods2),
          "F2: every pod handled direct attempts", {p: d["checks"] for p, d in delta.items()})
    check(rb1["buckets"]["acme"]["present"] and rb1["buckets"]["globex-web1"]["present"],
          "F2: one tenant bucket (acme) and one route bucket (globex) exist", rb1["buckets"])
    check(ev["F2"]["evalsha_delta"] == len(acme_t) + 4 + 10, "F2: one script per eligible request",
          [ev["F2"]["evalsha_delta"], len(acme_t) + 14])
    log("   restoring tenancy off")
    for ns in ("drl-acme", "drl-globex", PLATFORM):
        k("delete", "namespace", ns, "--wait=false", check_rc=False)
    ev["F2_restore_helm"] = helm(values([backend(GW_KEY, "drl-redis-v1")], base_policies()), replicas=2)


# ------------------------------------------------------------------ case G

class Epoch:
    def __init__(self, name):
        self.name = name
        self.origin = None
        self.segments = []

    def add(self, name, run, *, healthy=False, notes=None):
        if self.origin is None:
            self.origin = run["t0_us"]
        seg = {"name": name, "t0_us": run["t0_us"], "t1_us": run["t1_us"], "allowed": run["total"]["allowed"],
               "healthy": healthy, "window": run.get("window")}
        self.segments.append(seg)
        res = analyse({"burst": LOAD_BURST, "rate": LOAD_RATE, "origin_us": self.origin, "segments": self.segments})
        row = res["rows"][-1]
        row.update(sent=run["total"]["sent"], status=run["total"]["status"], errors=run["total"]["errors"],
                   by_tag={t: {"sent": v["sent"], "allowed": v["allowed"], "denied": v["denied"], "other": v["other"]}
                           for t, v in run["by_tag"].items()},
                   bodies=run["total"]["bodies"], notes=notes or {})
        span = (run["t1_us"] - run["t0_us"]) / 1e6
        row["segment_consumed_pct"] = round(100 * run["total"]["allowed"] / (LOAD_RATE * span), 1) if span else None
        check(row["within"], f"G {self.name}/{name}: cumulative {row['cumulative']} <= {row['cumulative_bound']}, "
                             f"segment {row['allowed']} <= {row['segment_bound']}"
              + (f", window {row['window']['allowed']}/{row['window']['replenished']} = "
                 f"{row['window']['consumed_pct']}% errors {row['window']['errors']}" if row.get("window") else ""),
              row)
        EV["cases"]["G"]["epochs"].setdefault(self.name, []).append(row)
        return row


def direct_targets(ps, weights=None):
    return [{"ip": p["ip"], "host": "load.drl.test", "path": "/", "tag": p["name"],
             "weight": (weights[i] if weights else 1)} for i, p in enumerate(ps)]


def pod_records(conv):
    """Per-pod identity and state: UID, node, image and digest, mounted Secret, ACKed revision and digest."""
    acks_ = conv.get("acks", {})
    return [{**{kk: p.get(kk) for kk in ("name", "uid", "node", "image", "imageID", "backendSecret", "restarts",
                                          "policies_gauge")},
             "appliedRevision": acks_.get(p["name"], {}).get("appliedRevision"),
             "digest": acks_.get(p["name"], {}).get("digest"), "result": acks_.get(p["name"], {}).get("result")}
            for p in conv.get("pods", [])]


def steady(epoch, name, ps, weights=None, window=60, secret=None):
    conv = converge(NS, GW, entries=4, replicas=len(ps), secret=secret, what=f"before {name}")
    check(conv.get("ok"), f"G {name}: every serving pod converged before the phase is active", conv.get("problems"))
    before = snapshot(NS, GW)
    hits0 = counter_hits()
    run = drl("run", {"targets": direct_targets(ps, weights), "rps": LOAD_RPS, "window_after_s": 4,
                      "window_s": window, "workers": 32})
    hits1 = counter_hits()
    delta = per_pod_delta(before, snapshot(NS, GW))
    row = epoch.add(name, run, healthy=True, notes={"per_pod_checks": delta, "counter_hits": hits1 - hits0,
                                                    "revision": conv.get("revision"), "pods": pod_records(conv)})
    check(all(delta.get(p["name"], {}).get("checks", 0) > 0 for p in ps),
          f"G {name}: every serving pod handled attempts", {p: d["checks"] for p, d in delta.items()})
    check(sum(d["failed_open"] + d["failed_closed"] for d in delta.values()) == 0,
          f"G {name}: no failed checks on any pod", delta)
    counted = run["total"]["bodies"].get("counter", 0)
    check(hits1 - hits0 == counted, f"G {name}: counting upstream saw every allowed request routed to it",
          [hits1 - hits0, counted])
    check(sum(d["allowed"] for d in delta.values()) == run["total"]["allowed"],
          f"G {name}: pod-side allowed decisions equal client 2xx", [sum(d['allowed'] for d in delta.values()),
                                                                    run["total"]["allowed"]])
    return row


def transition(epoch, name, action, *, via_service=True, ps=None):
    ip = svc_ip(NS, GW)
    tg = [{"ip": ip, "host": "load.drl.test", "path": "/", "tag": "service"}]
    before = snapshot(NS, GW)
    bg = Background(name, {"targets": tg, "rps": LOAD_RPS, "duration_s": 900, "workers": 32})
    time.sleep(3)
    started = time.monotonic()
    notes = {}
    try:
        notes = action() or {}
    except Exception as exc:  # noqa: BLE001 - recorded, the load is still stopped and analysed
        notes = {"action_error": str(exc)[-400:]}
        check(False, f"G {name}: action completed", notes)
    notes["action_seconds"] = round(time.monotonic() - started, 1)
    time.sleep(3)
    run = bg.finish()
    ps = pods(NS, GW)
    conv = converge(NS, GW, entries=4, replicas=len(ps), what=f"after {name}")
    notes.update(revision=conv.get("revision"), pods=pod_records(conv),
                 per_pod_checks=per_pod_delta(before, snapshot(NS, GW)))
    return epoch.add(name, run, notes=notes)


def case_g():
    ev = EV["cases"].setdefault("G", {"epochs": {}, "phases": {}})
    log("== G) sustained overloaded bucket through scaling, churn, failover, rotation and revisions")
    load_route = http_route(NS, "load", GW, ["load.drl.test"], [{"backendRefs": [
        {"name": "counter", "port": 8080, "weight": 90}, {"name": "echo", "port": 8080, "weight": 10}]}])
    apply_objs(load_route)
    conv = converge(NS, GW, entries=4, replicas=2, active=4, what="load route bound")
    ev["phases"]["bound"] = conv
    if not check(conv.get("ok"), "G: load route bound and every pod converged (4 entries)", conv.get("problems")):
        return
    lid = ident("load", GW_KEY, f"load/httproute/{NS}/load")
    check(not buckets([lid])["buckets"]["load"]["present"], "G: load bucket starts absent (full start)")
    e1 = Epoch("E1")
    ps = pods(NS, GW)
    ev["phases"]["S1_pods"] = ps
    steady(e1, "S1 steady 2 pods 50/50", ps)
    b = buckets([lid])["buckets"]["load"]
    check(b.get("rate") == LOAD_RATE and b.get("burst") == LOAD_BURST and b.get("generation") == 1,
          "G: bucket parameters 20/s burst 40 generation 1", b)
    steady(e1, "S2 90/10 split across 2 pods", ps, weights=[9, 1])

    good_values = values([backend(GW_KEY, "drl-redis-v1")], base_policies())

    def scale(n, secret="drl-redis-v1", vals=None):
        def act():
            h = helm(vals or good_values, replicas=n)
            c = converge(NS, GW, entries=4, replicas=n, secret=secret, timeout=300, what=f"{n} replicas")
            check(c.get("ok"), f"G: every pod converged at {n} replicas before the phase is active", c.get("problems"))
            ev["phases"][f"replicas_{n}_{len(ev['phases'])}"] = c
            return {"helm_seconds": h["seconds"], "converge_seconds": c.get("seconds"), "revision": c.get("revision")}
        return act

    transition(e1, "T1 scale 2 -> 5 (helm dataPlane.replicas)", scale(5))
    ps5 = pods(NS, GW)
    steady(e1, "S3 steady 5 pods", ps5)

    def churn():
        rev0 = published(NS, GW)["revision"]
        k("scale", "deploy/echo", "--replicas=3", ns=NS)
        k("rollout", "status", "deploy/echo", "--timeout=120s", ns=NS)
        time.sleep(5)
        mid = converge(NS, GW, entries=4, replicas=5, what="after endpoints 1 -> 3")
        k("scale", "deploy/echo", "--replicas=1", ns=NS)
        k("rollout", "status", "deploy/echo", "--timeout=120s", ns=NS)
        time.sleep(5)
        end = converge(NS, GW, entries=4, replicas=5, what="after endpoints 3 -> 1")
        check(mid.get("ok") and end.get("ok") and end["revision"] > rev0,
              "G T2: endpoint churn published new revisions and every pod applied them",
              [rev0, mid.get("revision"), end.get("revision")])
        return {"revisions": [rev0, mid.get("revision"), end.get("revision")]}

    transition(e1, "T2 endpoint churn (echo 1 -> 3 -> 1)", churn)

    def delete_pod():
        victim = pods(NS, GW)[0]["name"]
        k("delete", "pod", victim, "--wait=false", ns=NS)
        time.sleep(3)
        c = converge(NS, GW, entries=4, replicas=5, timeout=240, what="after pod deletion")
        check(c.get("ok") and victim not in [p["name"] for p in c.get("pods", [])],
              "G T3: replacement pod converged before the phase is active", c.get("problems"))
        return {"victim": victim, "converge_seconds": c.get("seconds")}

    transition(e1, "T3 data-plane pod deletion", delete_pod)

    def leader_change():
        rev0 = published(NS, GW)["revision"]
        holder, pod = leader()
        k("delete", "pod", pod, "--grace-period=0", "--force", ns=SYS, check_rc=False)
        t = time.monotonic()
        new = None
        while time.monotonic() - t < 60:
            h, p = leader()
            if h and h != holder and p:
                new = h
                break
            time.sleep(1)
        check(new is not None, "G T4: a new controller leader was elected", {"old": holder, "new": new})
        c = converge(NS, GW, entries=4, replicas=5, active=4, what="after leader change")
        check(c.get("ok"), "G T4: pods stay converged and the new leader reports 4 active targets",
              c.get("problems"))
        return {"old": holder, "new": new, "failover_seconds": round(time.monotonic() - t, 1),
                "revision_before": rev0, "revision_after": c.get("revision")}

    transition(e1, "T4 controller leader change", leader_change)

    hashes = json.loads((WORK / "material" / "hashes.json").read_text())

    def rotate():
        a = drl("acl", {"op": "add", "hash": hashes["v2"]})
        k("create", "secret", "generic", "drl-redis-v2", *[
            f"--from-file={f}={WORK / 'material' / 'backend-v2' / f}" for f in ("ca.crt", "username", "password")],
          ns=NS)
        v2 = values([backend(GW_KEY, "drl-redis-v2")], base_policies())
        h = helm(v2, replicas=5)
        c = converge(NS, GW, entries=4, replicas=5, secret="drl-redis-v2", timeout=420, what="Secret v2 mounted")
        check(c.get("ok"), "G T5: every pod rolled to the v2 Secret and converged", c.get("problems"))
        r = drl("acl", {"op": "remove", "hash": hashes["v1"]})
        check(a["has_hash"] and not r["has_hash"] and r["passwords"] == 1,
              "G T5: Redis accepted v2, then v1 was revoked", [a, r])
        time.sleep(10)
        k("delete", "secret", "drl-redis-v1", ns=NS, check_rc=False)
        return {"helm_seconds": h["seconds"], "converge_seconds": c.get("seconds"), "revision": c.get("revision")}

    transition(e1, "T5 Secret rotation v1 -> v2 (versioned name, pods roll)", rotate)
    after_rot = {p["name"]: outcomes(metrics(NS, p["name"])) for p in pods(NS, GW)}
    ev["phases"]["after_rotation_outcomes"] = after_rot
    check(not any("failed" in s or "auth" in s for o in after_rot.values() for s in o),
          "G T5: no failed checks (auth/connect) on the rotated pods", after_rot)
    v2_values = values([backend(GW_KEY, "drl-redis-v2")], base_policies())

    def rejected():
        pub0 = published(NS, GW)
        bad = values([backend(GW_KEY, "drl-redis-v2")], base_policies(load_rate=30))   # no generation bump
        h = helm(bad, replicas=5)
        rejected_ok = False
        t = time.monotonic()
        snap = {}
        while time.monotonic() - t < 180:
            pub = published(NS, GW)
            ak = acks(NS, GW)
            ps_now = pods(NS, GW)
            snap = {p["name"]: {kk: ak.get(p["name"], {}).get(kk) for kk in
                                ("result", "reason", "desiredRevision", "appliedRevision")} for p in ps_now}
            if pub["revision"] > pub0["revision"] and all(
                    s["result"] == "rejected" and s["desiredRevision"] == pub["revision"]
                    and s["appliedRevision"] == pub0["revision"] for s in snap.values()):
                rejected_ok = True
                break
            time.sleep(2)
        check(rejected_ok, "G T6: rate change without a generation bump is rejected by every pod, "
                           "which keeps serving the previous revision", snap)
        b = buckets([lid])["buckets"]["load"]
        check(b.get("rate") == LOAD_RATE and b.get("generation") == 1,
              "G T6: Redis state still carries the previous parameters (no pod used the rejected ones)", b)
        h2 = helm(v2_values, replicas=5)
        c = converge(NS, GW, entries=4, replicas=5, secret="drl-redis-v2", what="after restoring the policy")
        check(c.get("ok"), "G T6: restoring the policy publishes a newer revision every pod applies", c.get("problems"))
        return {"rejected_acks": snap, "previous_revision": pub0["revision"], "restored_revision": c.get("revision"),
                "helm_seconds": [h["seconds"], h2["seconds"]]}

    transition(e1, "T6 rejected update keeps the previous revision", rejected)
    transition(e1, "T7 scale 5 -> 2", scale(2, secret="drl-redis-v2", vals=v2_values))
    ps2 = pods(NS, GW)
    steady(e1, "S4 steady 2 pods after all transitions", ps2, secret="drl-redis-v2")
    ev["phases"]["final_pods"] = pods(NS, GW)

    # --- removal and reapply
    log("   policy removal")
    removed = values([backend(GW_KEY, "drl-redis-v2")], base_policies(load=False))
    helm(removed, replicas=2)
    c = converge(NS, GW, entries=3, replicas=2, secret="drl-redis-v2", what="load policy removed")
    check(c.get("ok"), "G R1: removal converged on every pod (3 entries left)", c.get("problems"))
    before = snapshot(NS, GW)
    rb0 = buckets([lid])
    run = drl("run", {"targets": direct_targets(pods(NS, GW)), "rps": LOAD_RPS, "duration_s": 10, "workers": 32})
    rb1 = buckets([lid])
    delta = per_pod_delta(before, snapshot(NS, GW))
    ev["phases"]["removed"] = {"run": run["total"], "evalsha_delta": rb1["evalsha_calls"] - rb0["evalsha_calls"],
                               "per_pod_checks": delta, "converge": c}
    check(run["total"]["allowed"] == run["total"]["sent"] and rb1["evalsha_calls"] == rb0["evalsha_calls"]
          and all(d["checks"] == 0 for d in delta.values()),
          "G R1: after removal the route is served by its local rules only (no 429, no Redis call)",
          ev["phases"]["removed"])
    log("   policy reapply")
    helm(v2_values, replicas=2)
    c = converge(NS, GW, entries=4, replicas=2, secret="drl-redis-v2", what="load policy reapplied")
    check(c.get("ok"), "G R2: reapply converged on every pod", c.get("problems"))
    e2 = Epoch("E2 (after reapply)")
    steady(e2, "S5 steady 2 pods after reapply", pods(NS, GW), secret="drl-redis-v2")
    ev["final_bucket"] = buckets([lid])["buckets"]["load"]


def leak_check():
    """Neither the application nor the admin credentials appear in any pod log of the run."""
    found = []
    for ns, sel in ((NS, "ferrum.io/gateway-hash"), (SYS, "app.kubernetes.io/name=ferrum-controller"),
                    ("drl-cache", "app=redis")):
        for p in kj("get", "pods", "-l", sel, ns=ns)["items"]:
            text = k("logs", p["metadata"]["name"], "--all-containers", "--tail=-1", ns=ns, check_rc=False,
                     timeout=60)
            found += [p["metadata"]["name"] for s in secrets_on_host() if s and s in text]
    check(not found, "no credential in controller, data-plane or Redis logs", found)


def main(argv):
    cases = argv or ["F", "G"]
    EV["started"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    EV["realm"] = "per-run (not recorded)"
    try:
        if "F" in cases:
            log("== F) Kubernetes targets: HTTPRoute expansions, same-name GRPCRoute, delegated tenants")
            c = converge(NS, GW, entries=3, replicas=2, active=3, what="initial")
            EV["cases"].setdefault("F", {})["converge"] = c
            if check(c.get("ok"), "F: every pod converged with 3 entries before traffic", c.get("problems")):
                case_f()
                case_f_delegated()
        if "G" in cases:
            case_g()
    except Exception:  # noqa: BLE001
        RESULTS["failed"] += 1
        RESULTS["failures"].append("suite aborted: " + traceback.format_exc()[-800:])
        log(traceback.format_exc())
    try:
        leak_check()
    except Exception as exc:  # noqa: BLE001
        check(False, "no credential in controller, data-plane or Redis logs", str(exc)[-300:])
    EV["results"] = RESULTS
    EV["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    text = json.dumps(EV, indent=1, sort_keys=True)
    leaked = [s for s in secrets_on_host() if s in text]
    if leaked:
        RESULTS["failed"] += 1
        RESULTS["failures"].append("credential found in evidence")
        text = "{}"
    EVIDENCE.write_text(text)
    log(f"passed={RESULTS['passed']} failed={RESULTS['failed']} skipped={len(RESULTS['skipped'])}")
    for f in RESULTS["failures"]:
        log(f"  failed: {f[:300]}")
    log(f"evidence: {EVIDENCE}")
    return 0 if RESULTS["failed"] == 0 and RESULTS["passed"] > 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
