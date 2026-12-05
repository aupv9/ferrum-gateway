#!/usr/bin/env python3
"""Gateway-local scenarios, run INSIDE the gateway container (docker exec).

  gwlocal.py rss   --upstream IP:PORT [--starts 3] [--settle 10] [--routes 1000]
  gwlocal.py apply --upstream IP:PORT --routes 1000 --applies 30 --mode admin|file

rss   : starts the gateway fresh (minimal config, then the N-route config), lets it settle idle
        and reads VmRSS/VmHWM from /proc/<pid>/status. No client traffic.
apply : time from "apply requested" to "new route serving traffic" with a standing N-route
        config. Admin mode: PUT /v1/config with If-Match; file mode: atomic rename + SIGHUP.
        The clock stops when GET /<marker> through the data-plane listener first returns 200
        (before the apply the marker path returns 404). Prints one JSON document.
"""
import argparse
import json
import os
import shutil
import signal
import statistics
import sys
import time
from http.client import HTTPConnection

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import common  # noqa: E402

DATA_PORT = 8081
WORK = "/scale/work"


def write_json(path, obj):
    tmp = path + ".next"
    with open(tmp, "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


def prepare(admin=False):
    os.makedirs(WORK, exist_ok=True)
    token = os.path.join(WORK, "admin.token")
    with open(token, "w") as f:
        f.write(common.ADMIN_TOKEN)
    os.chmod(token, 0o600)
    state = os.path.join(WORK, "state")
    # a persisted last-known-good config would override the file on the next start
    shutil.rmtree(state, ignore_errors=True)
    os.makedirs(state, exist_ok=True)
    return common.admin_block(state, token) if admin else None


def cmd_rss(a):
    prepare()
    cfg = os.path.join(WORK, "cfg.json")
    out = {"cases": []}
    for label, routes in (("minimal (1 listener, 1 route, 1 upstream)", 1),
                          (f"{a.routes} routes (1 listener, 1 upstream)", a.routes)):
        samples = []
        for n in range(a.starts):
            write_json(cfg, common.gateway_config([DATA_PORT], a.upstream, routes=routes))
            proc = common.spawn_gateway(cfg, common.gateway_env(), os.path.join(WORK, "gw.log"))
            try:
                common.wait_ready(proc)
                time.sleep(a.settle)
                st = common.proc_status(proc.pid)
                time.sleep(2)
                st2 = common.proc_status(proc.pid)
                samples.append({"start": n, "rss_kib_at_settle": st["VmRSS"],
                                "rss_kib_2s_later": st2["VmRSS"], "hwm_kib": st2["VmHWM"],
                                "threads": st2["Threads"], "fds": st2["fds"]})
            finally:
                common.stop_gateway(proc)
        rss = [s["rss_kib_2s_later"] for s in samples]
        out["cases"].append({
            "label": label, "routes": routes, "settle_s": a.settle, "samples": samples,
            "rss_mib_median": round(statistics.median(rss) / 1024, 2),
            "rss_mib_max": round(max(rss) / 1024, 2),
            "target_mib": 50 if routes == 1 else None,
        })
    print(json.dumps(out))


def serving(path):
    c = HTTPConnection("127.0.0.1", DATA_PORT, timeout=2)
    try:
        c.request("GET", path, headers={"Host": "localhost"})
        r = c.getresponse()
        r.read()
        return r.status
    except OSError:
        return None
    finally:
        c.close()


def admin(method, path, body=None, headers=None):
    h = {"Authorization": f"Bearer {common.ADMIN_TOKEN}", "Content-Type": "application/json"}
    h.update(headers or {})
    c = HTTPConnection("127.0.0.1", common.ADMIN_PORT, timeout=10)
    try:
        c.request(method, path, body=None if body is None else json.dumps(body), headers=h)
        r = c.getresponse()
        raw = r.read()
        return r.status, (json.loads(raw) if raw else None)
    finally:
        c.close()


def cmd_apply(a):
    admin_cfg = prepare(admin=True)
    cfg = os.path.join(WORK, "cfg.json")
    base = common.gateway_config([DATA_PORT], a.upstream, routes=a.routes, admin=admin_cfg, marker="m-0")
    write_json(cfg, base)
    proc = common.spawn_gateway(cfg, common.gateway_env(), os.path.join(WORK, "gw.log"))
    times, details, failures = [], [], 0
    try:
        common.wait_ready(proc)
        assert serving("/svc00000") == 200 and serving("/m-0") == 200
        revision = admin("GET", "/v1/status")[1]["committedRevision"]
        for i in range(1, a.applies + a.warmup + 1):
            marker = f"m-{i}"
            assert serving(f"/{marker}") == 404, "marker served before apply"
            nxt = common.gateway_config([DATA_PORT], a.upstream, routes=a.routes,
                                        admin=admin_cfg, marker=marker)
            t0 = time.perf_counter()
            if a.mode == "admin":
                status, data = admin("PUT", "/v1/config", nxt, {"If-Match": f'"{revision}"'})
                t_ret = time.perf_counter()
                if status != 200:
                    failures += 1
                    details.append({"i": i, "status": status, "body": data})
                    continue
                revision = data["revision"]
            else:
                write_json(cfg, nxt)
                os.kill(proc.pid, signal.SIGHUP)
                t_ret = None
            deadline = t0 + 10
            while serving(f"/{marker}") != 200:
                if time.perf_counter() > deadline:
                    failures += 1
                    details.append({"i": i, "error": "not serving within 10 s"})
                    break
                time.sleep(0.0005)
            else:
                t1 = time.perf_counter()
                if i > a.warmup:
                    times.append({"i": i, "serving_ms": (t1 - t0) * 1000,
                                  "call_return_ms": None if t_ret is None else (t_ret - t0) * 1000})
            time.sleep(a.gap)
        st = common.proc_status(proc.pid)
    finally:
        common.stop_gateway(proc)
    s = sorted(t["serving_ms"] for t in times)
    out = {
        "mode": a.mode, "routes": a.routes, "applies": len(s), "warmup_discarded": a.warmup,
        "failures": failures, "failure_details": details[:5],
        "serving_ms": {"p50": common.percentile(s, 50), "p95": common.percentile(s, 95),
                       "p99": common.percentile(s, 99), "max": s[-1] if s else None,
                       "min": s[0] if s else None},
        "config_bytes": len(json.dumps(base)), "target_p99_ms": 1000,
        "gateway_rss_kib_after": st["VmRSS"], "samples": times,
        "definition": "apply requested -> first 200 for the new marker route via the data-plane listener",
    }
    print(json.dumps(out))


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("rss")
    r.add_argument("--upstream", required=True)
    r.add_argument("--starts", type=int, default=3)
    r.add_argument("--settle", type=float, default=10)
    r.add_argument("--routes", type=int, default=1000)
    q = sub.add_parser("apply")
    q.add_argument("--upstream", required=True)
    q.add_argument("--routes", type=int, default=1000)
    q.add_argument("--applies", type=int, default=30)
    q.add_argument("--warmup", type=int, default=3)
    q.add_argument("--gap", type=float, default=0.2)
    q.add_argument("--mode", choices=["admin", "file"], default="admin")
    a = p.parse_args()
    {"rss": cmd_rss, "apply": cmd_apply}[a.cmd](a)


if __name__ == "__main__":
    main()
