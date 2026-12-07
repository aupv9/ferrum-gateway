"""Shared helpers for the scale harness: config builders, gateway process control, stats.

Stdlib only. Imported by scale.py (host), gwlocal.py and loadgen.py (inside containers).
`python3 common.py nginx-conf WORKERS` prints the fixture upstream's nginx.conf.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

BODY_BYTES = 1024
BIG_BODY_BYTES = 1024 * 1024
BIG_PATH_SUFFIX = "b1m"          # a request path ending in /b1m is answered with the 1 MiB body
BIG_BODY_FILE = "/usr/share/nginx/html/ferrum-scale-1m.bin"
GW_BIN = "/opt/ferrum/ferrum"
METRICS_PORT = 9090
ADMIN_PORT = 9091
ADMIN_TOKEN = "s" * 48
LABEL = ("INDICATIVE, NON-AUTHORITATIVE: single macOS laptop, colima Linux VM, load generator, "
         "gateway and upstream are containers on the same VM (docker bridge). Not a dedicated-host "
         "benchmark and not comparable to any NGINX or production result.")


def nginx_conf(workers):
    body = "x" * BODY_BYTES
    return f"""worker_processes {workers};
worker_rlimit_nofile 262144;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events {{ worker_connections 32768; }}
http {{
  access_log off;
  sendfile on;
  keepalive_timeout 3600s;
  keepalive_requests 100000000;
  server {{
    listen 8080 backlog=4096;
    location ~ /{BIG_PATH_SUFFIX}$ {{ default_type application/octet-stream; alias {BIG_BODY_FILE}; }}
    location / {{ default_type text/plain; return 200 "{body}"; }}
  }}
}}
"""


def gateway_config(ports, upstream, *, routes=1, tls=None, admin=None, max_conns=10000,
                   marker=None, host="localhost"):
    """Standalone config. One listener per port (named l0..), `routes` path-prefix routes per
    listener. `tls` = (cert, key) makes the listeners https. `marker` adds a route /<marker>."""
    listeners, rts = [], []
    for i, port in enumerate(ports):
        listener = {"name": f"l{i}", "bind": f"0.0.0.0:{port}", "protocol": "http"}
        if tls:
            listener["protocol"] = "https"
            listener["tls"] = {"certFile": tls[0], "keyFile": tls[1]}
        listeners.append(listener)
        if routes == 1:
            rts.append({"id": f"r-l{i}", "listener": f"l{i}", "host": host,
                        "pathPrefix": "/", "upstream": "u"})
        else:
            for k in range(routes):
                rts.append({"id": f"r-l{i}-{k:05d}", "listener": f"l{i}", "host": host,
                            "pathPrefix": f"/svc{k:05d}", "upstream": "u"})
        if marker:
            rts.append({"id": f"marker-l{i}", "listener": f"l{i}", "host": host,
                        "pathPrefix": f"/{marker}", "upstream": "u"})
    config = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": listeners,
        "routes": rts,
        "upstreams": [{"id": "u", "endpoints": [{"address": upstream, "weight": 1}]}],
        "limits": {"maxConnections": max_conns, "maxInFlight": max_conns},
    }
    if admin:
        config["admin"] = admin
    return config


def admin_block(state_dir, token_file):
    return {"bind": f"127.0.0.1:{ADMIN_PORT}", "authTokenFile": token_file,
            "persistenceDir": state_dir, "historySize": 5}


def gateway_env(extra=None):
    env = dict(os.environ)
    env["FERRUM_METRICS_ADDR"] = f"127.0.0.1:{METRICS_PORT}"
    env.update(extra or {})
    return env


def spawn_gateway(cfg_path, env, log_path, nofile=None):
    log = open(log_path, "ab")

    def limits():
        if nofile:
            import resource
            resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
    return subprocess.Popen([GW_BIN, "run", cfg_path], env=env, stdout=log, stderr=log,
                            preexec_fn=limits)


def http_get(url, timeout=2):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.status, r.read()


def wait_ready(proc, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"gateway exited with {proc.returncode}")
        try:
            if http_get(f"http://127.0.0.1:{METRICS_PORT}/readyz")[0] == 200:
                return
        except Exception:
            pass
        time.sleep(0.1)
    raise RuntimeError("gateway not ready")


def stop_gateway(proc, grace=10):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(grace)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def proc_status(pid):
    """VmRSS/VmHWM in KiB, thread and fd counts, from /proc (Linux)."""
    out = {}
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            k, _, v = line.partition(":")
            if k in ("VmRSS", "VmHWM", "Threads"):
                out[k] = int(v.split()[0])
    try:
        out["fds"] = len(os.listdir(f"/proc/{pid}/fd"))
    except OSError:
        out["fds"] = None
    return out


def percentile(sorted_values, p):
    if not sorted_values:
        return None
    k = max(0, min(len(sorted_values) - 1, int(round(p / 100.0 * len(sorted_values) + 0.5)) - 1))
    return sorted_values[k]


def summarize(values):
    s = sorted(values)
    return {"n": len(s), "p50": percentile(s, 50), "p95": percentile(s, 95),
            "p99": percentile(s, 99), "max": s[-1] if s else None,
            "mean": (sum(s) / len(s)) if s else None}


# --------------------------------------------------------------------------- pure analysis helpers
# (unit-tested in tests/scale/test_harness.py; no I/O)
def parse_sockstat(text):
    """`/proc/net/sockstat` -> {"tcp_inuse", "tcp_orphan", "tcp_tw", "tcp_alloc", "tcp_mem_pages"} (ints)."""
    out = {}
    for line in text.splitlines():
        if not line.startswith("TCP:"):
            continue
        f = line.split()[1:]
        kv = dict(zip(f[0::2], f[1::2]))
        for src, dst in (("inuse", "tcp_inuse"), ("orphan", "tcp_orphan"), ("tw", "tcp_tw"),
                         ("alloc", "tcp_alloc"), ("mem", "tcp_mem_pages")):
            if src in kv:
                out[dst] = int(kv[src])
    return out


def metric_total(text, name):
    """Sum of every sample of metric `name` (labelled or not) in Prometheus text."""
    total = 0.0
    for line in text.splitlines():
        if line.startswith(name) and line[len(name):len(name) + 1] in ("{", " "):
            try:
                total += float(line.rsplit(" ", 1)[1])
            except ValueError:
                pass
    return total


def route_counts(text):
    """requests_total summed over method/status, per route label (tenant:* rows excluded)."""
    out = {}
    for line in text.splitlines():
        if not line.startswith('requests_total{route="'):
            continue
        route = line[len('requests_total{route="'):].split('"', 1)[0]
        if route.startswith("tenant:"):
            continue
        out[route] = out.get(route, 0) + int(float(line.rsplit(" ", 1)[1]))
    return out


def count_delta(after, before):
    return {k: v - before.get(k, 0) for k, v in after.items() if v - before.get(k, 0) != 0}


OVERFLOW_ROUTE = "<overflow>"   # the gateway folds routes beyond MAX_ROUTE_LABELS (128) into this label


def route_spread(delta, expected_routes):
    """How evenly traffic landed on the configured routes (`expected_routes` = list of route ids), from the
    gateway's per-route requests_total delta. Above the gateway's 128 route-label cap the surplus is counted
    under `<overflow>`: `metric_label_cap_hit` is then True and the per-route numbers cover only the labelled routes."""
    vals = sorted(delta.get(r, 0) for r in expected_routes)
    if not vals:
        return {"routes_configured": 0}
    n = len(vals)
    med = vals[n // 2] if n % 2 else (vals[n // 2 - 1] + vals[n // 2]) / 2
    return {"routes_configured": n, "routes_with_traffic": sum(1 for v in vals if v > 0),
            "min": vals[0], "median": med, "max": vals[-1], "total": sum(vals),
            "overflow_label_requests": delta.get(OVERFLOW_ROUTE, 0),
            "metric_label_cap_hit": OVERFLOW_ROUTE in delta,
            "unexpected_routes": sorted(set(delta) - set(expected_routes) - {OVERFLOW_ROUTE})[:10]}


def path_spread(per_path_ok):
    """Generator-side spread over request paths (= routes): the check that still works above the label cap."""
    if not per_path_ok:
        return None
    v = sorted(per_path_ok)
    return {"paths": len(v), "min": v[0], "max": v[-1], "paths_with_zero_ok": sum(1 for x in v if x == 0)}


def spread_flags(spread, gen_spread, routes, ok_requests):
    """Flags for a route-count step: every route must have been hit (server metric where it is not capped, the
    generator's per-path counts otherwise) and no request may land on an unexpected route."""
    flags = []
    if routes <= 1:
        return flags
    if spread.get("unexpected_routes"):
        flags.append("route_spread:unexpected_routes")
    if not spread.get("metric_label_cap_hit") and spread.get("routes_with_traffic", 0) < routes:
        flags.append(f"route_spread:{spread.get('routes_with_traffic')}/{routes}_routes_hit_per_gateway_metric")
    if gen_spread and ok_requests >= 2 * routes and gen_spread["paths_with_zero_ok"]:
        flags.append(f"route_spread:{gen_spread['paths_with_zero_ok']}/{routes}_paths_without_ok_response")
    return flags


def tw_over(snap_by_ns, threshold):
    """Names of the namespaces whose TIME_WAIT count is above `threshold`."""
    return sorted(k for k, v in snap_by_ns.items() if isinstance(v, dict) and (v.get("tcp_tw") or 0) > threshold)


def route_ids(routes, listener=0):
    """Route ids gateway_config() generates for one listener."""
    return [f"r-l{listener}"] if routes == 1 else [f"r-l{listener}-{k:05d}" for k in range(routes)]


def verify_protocol(lg, proto, tls):
    """(ok, note): did the generator really speak `proto` ('h1'|'h2') with the gateway? Based on what the
    generator saw: the ALPN protocol the gateway selected (TLS) and, for h2, the HTTP/2 SETTINGS frames the
    gateway sent (one per connection; a non-h2 reply would have failed frame parsing)."""
    p = lg.get("protocol") or {}
    est = (lg.get("connections") or {}).get("established", 0)
    want_alpn = "h2" if proto == "h2" else "http/1.1"
    if p.get("mode") != ("h2" if proto == "h2" else "http1.1"):
        return False, f"generator mode {p.get('mode')!r}"
    if tls:
        alpn = p.get("alpn") or {}
        if not alpn or set(alpn) != {want_alpn}:
            return False, f"ALPN selected {alpn!r}, wanted only {want_alpn!r}"
    if proto == "h2":
        fr = p.get("frames") or {}
        if est and fr.get("settings", 0) < est:
            return False, f"server SETTINGS frames {fr.get('settings', 0)} < established connections {est}"
        if p.get("errors"):
            return False, f"h2 protocol errors {p['errors']}"
    return True, "ok"


if __name__ == "__main__":
    if sys.argv[1:2] == ["nginx-conf"]:
        sys.stdout.write(nginx_conf(int(sys.argv[2])))
    elif sys.argv[1:2] == ["body-file"]:
        sys.stdout.buffer.write(b"x" * BIG_BODY_BYTES)
    else:
        sys.exit("usage: common.py nginx-conf WORKERS | body-file (1 MiB to stdout)")
