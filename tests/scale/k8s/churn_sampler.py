#!/usr/bin/env python3
"""Once-a-minute RSS/restart sampler for churn_verify runs (indicative, single host).
usage: churn_sampler.py OUTFILE [--ns ferrum-churn2] [--gw churn] [--minutes N] [--ctx k3d-ferrum]
Per sample: controller pods (VmRSS/VmHWM of pid 1, restarts), data-plane pods in the gateway namespace (same), JSON lines."""
import argparse, hashlib, json, subprocess, sys, time

def sh(*a, t=20):
    try:
        return subprocess.run(a, capture_output=True, text=True, timeout=t).stdout
    except Exception:
        return ""

def status(ctx, ns, pod):
    out = sh("kubectl", "--context", ctx, "-n", ns, "exec", pod, "--", "sh", "-c", "grep -E 'VmRSS|VmHWM' /proc/1/status")
    d = {}
    for ln in out.splitlines():
        k, _, v = ln.partition(":")
        v = v.split()
        if v:
            d[k] = int(v[0])
    return d

def pods(ctx, ns, sel=None):
    a = ["kubectl", "--context", ctx, "-n", ns, "get", "pods", "-o", "json"] + (["-l", sel] if sel else [])
    try:
        items = json.loads(sh(*a))["items"]
    except Exception:
        return []
    r = []
    for p in items:
        cs = p["status"].get("containerStatuses", [])
        r.append({"name": p["metadata"]["name"], "restarts": sum(c.get("restartCount", 0) for c in cs),
                  "oom": any((c.get("lastState", {}).get("terminated", {}).get("reason") == "OOMKilled") for c in cs),
                  "phase": p["status"].get("phase")})
    return r

ap = argparse.ArgumentParser()
ap.add_argument("out"); ap.add_argument("--ns", default="ferrum-churn2"); ap.add_argument("--gw", default="churn")
ap.add_argument("--minutes", type=int, default=65); ap.add_argument("--ctx", default="k3d-ferrum")
a = ap.parse_args()
h = hashlib.sha256(f"{a.ns}/{a.gw}".encode()).hexdigest()[:8]
t_end = time.time() + a.minutes * 60
with open(a.out, "a") as f:
    while time.time() < t_end:
        t0 = time.time()
        rec = {"t": t0, "controller": [], "dataplane": []}
        for p in pods(a.ctx, "ferrum-system"):
            p.update(status(a.ctx, "ferrum-system", p["name"])); rec["controller"].append(p)
        for p in pods(a.ctx, a.ns, f"ferrum.io/gateway-hash={h}"):
            if p["phase"] == "Running":
                p.update(status(a.ctx, a.ns, p["name"]))
            rec["dataplane"].append(p)
        f.write(json.dumps(rec) + "\n"); f.flush()
        time.sleep(max(1, 60 - (time.time() - t0)))
