#!/usr/bin/env python3
"""Standalone data-plane memory under repeated config applies (lane M, docs/benchmarks/memory.md).

usage: dp_apply_rss.py --name NAME --applies 300 --routes 1000 [--rename-ids] [--env K=V ...] [--history N] [--image IMG] [--out FILE]

Starts the ferrum image as PID 1 of its own container (native arm64, root so the admin token file is 0600 root),
applies an N-route config via admin PUT /v1/config (If-Match) `applies` times, and every `--every` applies samples
VmRSS / VmHWM / Anonymous (smaps_rollup), thread count and the number of /metrics series lines.
--rename-ids gives every route a new id on every apply (tests per-route metric/label retention).
Reuses tests/scale/common.py read-only (config builder). Writes one JSON document. Removes its container.
INDICATIVE: single macOS laptop, colima VM; no client traffic.
"""
import argparse, json, os, subprocess, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import common  # noqa: E402

def sh(*a, inp=None, check=True):
    r = subprocess.run(a, input=inp, capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{a}: {r.stderr}")
    return r.stdout

def dexec(name, *cmd, inp=None, check=True):
    args = ["docker", "exec"] + (["-i"] if inp is not None else []) + [name] + list(cmd)
    return sh(*args, inp=inp, check=check)

def status(name):
    out = {}
    for line in dexec(name, "cat", "/proc/1/status").splitlines():
        k, _, v = line.partition(":")
        if k in ("VmRSS", "VmHWM", "Threads"):
            out[k] = int(v.split()[0])
    for line in dexec(name, "cat", "/proc/1/smaps_rollup").splitlines():
        k, _, v = line.partition(":")
        if k in ("Anonymous", "Private_Dirty", "Rss"):
            out["smaps_" + k] = int(v.split()[0])
    return out

def series(name):
    body = dexec(name, "curl", "-s", "--max-time", "5", "http://127.0.0.1:9090/metrics")
    return sum(1 for l in body.splitlines() if l and not l.startswith("#"))

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--name", required=True); p.add_argument("--image", default="ferrum-gateway:dev")
    p.add_argument("--applies", type=int, default=300); p.add_argument("--routes", type=int, default=1000)
    p.add_argument("--every", type=int, default=10); p.add_argument("--rename-ids", action="store_true")
    p.add_argument("--env", action="append", default=[]); p.add_argument("--history", type=int, default=5); p.add_argument("--boot-small", action="store_true", help="boot from a 1-route file (the file loader caps at 1 MiB), then PUT the full config"); p.add_argument("--save-logs", help="stop the gateway gracefully and save `docker logs` (jemalloc stats_print goes there)"); p.add_argument("--out")
    a = p.parse_args()
    admin = {"bind": "127.0.0.1:9091", "authTokenFile": "/tmp/tok", "persistenceDir": "/tmp/state", "historySize": a.history}
    def cfg(i):
        c = common.gateway_config([8081], "127.0.0.1:9", routes=a.routes, admin=admin, marker=f"m-{i}")
        if a.rename_ids:
            for r in c["routes"]:
                r["id"] = f"{r['id']}-g{i}"
        return c
    def small_cfg():
        return common.gateway_config([8081], "127.0.0.1:9", routes=1, admin=admin, marker="m-0")
    name = a.name
    sh("docker", "rm", "-f", name, check=False)
    envs = sum((["-e", e] for e in a.env), [])
    sh("docker", "create", "--name", name, "--user", "root", "--cpus", "2", "--memory", "2g",
       "-e", "FERRUM_METRICS_ADDR=127.0.0.1:9090", *envs, a.image, "run", "/tmp/cfg.json")
    try:
        with open("/tmp/ferrum-mem-cfg.json", "w") as f: json.dump(small_cfg() if a.boot_small else cfg(0), f)
        with open("/tmp/ferrum-mem-tok", "w") as f: f.write(common.ADMIN_TOKEN)
        os.chmod("/tmp/ferrum-mem-tok", 0o600)
        sh("docker", "cp", "/tmp/ferrum-mem-cfg.json", f"{name}:/tmp/cfg.json")
        sh("docker", "cp", "/tmp/ferrum-mem-tok", f"{name}:/tmp/tok")
        sh("docker", "start", name)
        for _ in range(100):
            if "200" in dexec(name, "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:9090/readyz", check=False):
                break
            time.sleep(0.2)
        auth = ["-H", f"Authorization: Bearer {common.ADMIN_TOKEN}"]
        st = json.loads(dexec(name, "curl", "-s", *auth, "http://127.0.0.1:9091/v1/status"))
        rev = st["committedRevision"]
        samples = [dict(applies=0, series=series(name), **status(name))]
        fails = 0
        for i in range(1, a.applies + 1):
            body = json.dumps(cfg(i))
            out = dexec(name, "curl", "-s", "-X", "PUT", *auth, "-H", "Content-Type: application/json", "-H", f'If-Match: "{rev}"',
                        "--data-binary", "@-", "-w", "\n%{http_code}", "http://127.0.0.1:9091/v1/config", inp=body)
            js, _, code = out.rpartition("\n")
            if code.strip() != "200":
                fails += 1
                if fails < 4: print("apply failed", i, code, js[:200], file=sys.stderr)
                continue
            rev = json.loads(js)["revision"]
            if i % a.every == 0:
                s = dict(applies=i, series=series(name), **status(name)); samples.append(s)
                print(json.dumps(s), flush=True)
        time.sleep(5)
        samples.append(dict(applies=a.applies, label="settled+5s", series=series(name), **status(name)))
        doc = {"name": name, "image": a.image, "routes": a.routes, "applies": a.applies, "rename_ids": a.rename_ids,
               "env": a.env, "failures": fails, "samples": samples, "label": common.LABEL}
        txt = json.dumps(doc)
        if a.out:
            open(a.out, "w").write(txt)
        else:
            print(txt)
    finally:
        if a.save_logs:
            sh("docker", "stop", "-t", "10", name, check=False)
            r = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
            open(a.save_logs, "w").write(r.stdout + r.stderr)
        sh("docker", "rm", "-f", name, check=False)

if __name__ == "__main__":
    main()
