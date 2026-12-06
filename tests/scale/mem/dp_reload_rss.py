#!/usr/bin/env python3
"""Standalone data plane RSS across SIGHUP file reloads, no admin API (separates reload cost from admin-service cost).

usage: dp_reload_rss.py --name N --image IMG --routes 5000 --reloads 10 [--env K=V ...] [--out FILE]
Boots from an N-route file (no `admin` block), samples VmRSS after settle, then rewrites the file with all route ids
renamed and sends SIGHUP, `reloads` times, sampling after each. Reuses tests/scale/common.py read-only.
"""
import argparse, json, os, subprocess, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import common  # noqa: E402

def sh(*a, check=True, inp=None):
    r = subprocess.run(a, capture_output=True, text=True, input=inp)
    if check and r.returncode: raise RuntimeError(f"{a}: {r.stderr}")
    return r.stdout

def rss(name):
    d = {}
    for l in sh("docker", "exec", name, "cat", "/proc/1/status").splitlines():
        k, _, v = l.partition(":")
        if k in ("VmRSS", "VmHWM", "Threads"): d[k] = int(v.split()[0])
    return d

p = argparse.ArgumentParser()
p.add_argument("--name", required=True); p.add_argument("--image", default="ferrum-gateway:dev")
p.add_argument("--routes", type=int, default=5000); p.add_argument("--reloads", type=int, default=10)
p.add_argument("--settle", type=float, default=3); p.add_argument("--env", action="append", default=[]); p.add_argument("--out")
a = p.parse_args()
def cfg(i):
    c = common.gateway_config([8081], "127.0.0.1:9", routes=a.routes)
    for r in c["routes"]: r["id"] += f"-g{i}"
    return c
sh("docker", "rm", "-f", a.name, check=False)
sh("docker", "create", "--name", a.name, "--user", "root", *sum((["-e", e] for e in a.env), []),
   "-e", "FERRUM_METRICS_ADDR=127.0.0.1:9090", a.image, "run", "/tmp/cfg.json")
try:
    def put(i):
        json.dump(cfg(i), open("/tmp/ferrum-reload-cfg.json", "w"))
        sh("docker", "cp", "/tmp/ferrum-reload-cfg.json", f"{a.name}:/tmp/cfg.json")
    put(0); sh("docker", "start", a.name)
    for _ in range(100):
        if "200" in sh("docker", "exec", a.name, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:9090/readyz", check=False): break
        time.sleep(0.2)
    time.sleep(a.settle); out = [dict(reload=0, **rss(a.name))]
    for i in range(1, a.reloads + 1):
        put(i); sh("docker", "exec", a.name, "sh", "-c", "kill -HUP 1"); time.sleep(a.settle)
        out.append(dict(reload=i, **rss(a.name)))
    doc = {"image": a.image, "routes": a.routes, "env": a.env, "samples": out, "label": common.LABEL}
    (open(a.out, "w").write(json.dumps(doc)) if a.out else print(json.dumps(doc)))
finally:
    sh("docker", "rm", "-f", a.name, check=False)
