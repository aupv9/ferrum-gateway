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
  keepalive_timeout 3600s;
  keepalive_requests 100000000;
  server {{
    listen 8080 backlog=4096;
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


if __name__ == "__main__":
    if sys.argv[1:2] == ["nginx-conf"]:
        sys.stdout.write(nginx_conf(int(sys.argv[2])))
    else:
        sys.exit("usage: common.py nginx-conf WORKERS")
