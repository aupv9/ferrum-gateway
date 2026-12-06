#!/usr/bin/env python3
"""Host-side orchestrator for the scale harness (run via `tests/linux/run.sh scale run ...`).

  scale.py conns   [--levels 10000,20000,50000,100000] [--rate 5000] [--hold 60]
  scale.py rss     [--starts 3] [--settle 10] [--routes 1000]
  scale.py apply   [--routes 1000] [--applies 30] [--mode admin|file|both]
  scale.py errors  [--rate 2000] [--duration 300] [--conns 200]
  scale.py sweep   [--rates 1000,2000,4000,8000,12000] [--warmup 5] [--duration 30 (measured window)] [--reps 1]
                   [--sweep-conns 200] [--tls both] [--protocol tdd16 (60 s warmup, 180 s window, 5 reps)]
  scale.py all     (every scenario; --quick for the small-scale dry run)

Needs `run.sh scale up` first. Writes one JSON per scenario plus meta.json into --out
(default target/scale-results/<UTC timestamp>). Every number is INDICATIVE (see common.LABEL).
"""
import argparse
import datetime
import hashlib
import json
import math
import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
import common  # noqa: E402

GW, LG, UP, NET = "ferrum-scale-gw", "ferrum-scale-lg", "ferrum-scale-up", "ferrum-scale-net"
DATA_PORT0 = 8081
WORK = "/scale/work"


def sh(cmd, inp=None, check=True, timeout=None):
    r = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd[:6])}... exit {r.returncode}: {r.stderr.strip()[-600:]}")
    return r


def dx(ctr, script, inp=None, check=True, timeout=None):
    return sh(["docker", "exec", "-i", ctr, "sh", "-c", script], inp=inp, check=check, timeout=timeout)


def ip_of(ctr):
    return sh(["docker", "inspect", "-f", f'{{{{(index .NetworkSettings.Networks "{NET}").IPAddress}}}}', ctr]).stdout.strip()


def label_of(ctr, key):
    return sh(["docker", "inspect", "-f", f'{{{{index .Config.Labels "{key}"}}}}', ctr]).stdout.strip()


class Env:
    """Addresses derived from the running containers."""
    lg_netns_hint = "?"

    def __init__(self):
        for c in (GW, LG, UP):
            if sh(["docker", "inspect", c], check=False).returncode != 0:
                sys.exit(f"container {c} missing: run `tests/linux/run.sh scale up` first")
        self.upstream = f"{ip_of(UP)}:8080"
        self.lg_netns = label_of(LG, "scale.lg_netns") or "bridge"
        self.gw_host = "127.0.0.1" if self.lg_netns == "gw" else ip_of(GW)


GW_ENV_EXTRA = {}   # --gw-env KEY=VALUE, applied to every gateway start (recorded in meta.command)


class Gateway:
    def __init__(self, env):
        self.env, self.pid, self.samples, self._stop = env, None, [], threading.Event()
        self.thread = None

    def start(self, config, extra_env=None, nofile=1048576):
        self.stop()
        dx(GW, f"mkdir -p {WORK}; rm -f {WORK}/gw.log; cat > {WORK}/cfg.json", inp=json.dumps(config))
        envs = " ".join(f"{k}={v}" for k, v in {"FERRUM_METRICS_ADDR": f"127.0.0.1:{common.METRICS_PORT}",
                                                  **(extra_env or {}), **GW_ENV_EXTRA}.items())
        sh(["docker", "exec", "-d", GW, "sh", "-c",
            f"ulimit -n {nofile}; exec env {envs} {common.GW_BIN} run {WORK}/cfg.json >>{WORK}/gw.log 2>&1"])
        deadline = time.time() + 90
        while time.time() < deadline:
            if dx(GW, f"curl -s -o /dev/null -w '%{{http_code}}' http://127.0.0.1:{common.METRICS_PORT}/readyz",
                  check=False).stdout.strip() == "200":
                break
            time.sleep(0.3)
        else:
            raise RuntimeError("gateway not ready: " + self.log_tail())
        # skip zombies: killed earlier gateways are reparented to the container's PID 1 (sleep) and never reaped
        self.pid = int(dx(GW, "for p in $(pgrep -x ferrum); do grep -q '^State:.*Z' /proc/$p/status || echo $p; done | tail -1").stdout.strip())
        self.nofile_limit = dx(GW, f"grep 'open files' /proc/{self.pid}/limits", check=False).stdout.strip()

    def stop(self):
        self.stop_sampling()
        dx(GW, "pkill -TERM -x ferrum; for i in $(seq 1 100); do pgrep -x ferrum >/dev/null || exit 0; sleep 0.2; done; pkill -KILL -x ferrum; true",
           check=False, timeout=60)
        self.pid = None

    def log_tail(self, n=20):
        return dx(GW, f"tail -n {n} {WORK}/gw.log", check=False).stdout

    def status(self):
        out = dx(GW, f"grep -E '^(VmRSS|VmHWM|Threads):' /proc/{self.pid}/status; "
                     f"echo fds: $(ls /proc/{self.pid}/fd | wc -l); "
                     f"awk '{{print \"jiffies:\", $14+$15}}' /proc/{self.pid}/stat; "
                     f"ss -s | sed -n 1,3p | tr '\\n' ' '", check=False).stdout
        res = {}
        for line in out.splitlines():
            if line.startswith("VmRSS"):
                res["rss_kib"] = int(line.split()[1])
            elif line.startswith("VmHWM"):
                res["hwm_kib"] = int(line.split()[1])
            elif line.startswith("Threads"):
                res["threads"] = int(line.split()[1])
            elif line.startswith("fds:"):
                res["fds"] = int(line.split()[1])
            elif line.startswith("jiffies:"):
                res["jiffies"] = int(line.split()[1])
            elif line.startswith("Total:"):
                res["ss"] = line.strip()
        return res

    def metrics(self):
        return dx(GW, f"curl -s http://127.0.0.1:{common.METRICS_PORT}/metrics", check=False).stdout

    def start_sampling(self, every=5.0):
        self.samples, self._stop = [], threading.Event()
        t0 = time.time()

        def loop():
            while not self._stop.wait(every):
                try:
                    s = self.status()
                    s["t"] = round(time.time() - t0, 1)
                    self.samples.append(s)
                except Exception:  # noqa: BLE001
                    pass
        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()

    def stop_sampling(self):
        self._stop.set()
        if self.thread:
            self.thread.join(timeout=15)
            self.thread = None


def status_sum(metrics_text, klass):
    total = 0
    for line in metrics_text.splitlines():
        if line.startswith("requests_total{") and f'status_class="{klass}"' in line:
            total += int(float(line.rsplit(" ", 1)[1]))
    return total


def run_loadgen(env, args, timeout):
    cmd = ["docker", "exec", LG, "python3", "/scale/loadgen.py"] + args
    r = sh(cmd, check=False, timeout=timeout)
    if r.returncode != 0:
        return {"error": f"loadgen exit {r.returncode}", "stderr": r.stderr[-800:]}
    return json.loads(r.stdout)


def gen_flags(res):
    g = res.get("generator", {})
    lag = g.get("dispatch_lag_ms", {}).get("p99")
    flags = []
    if lag is not None and lag > 5:
        flags.append(f"dispatch_lag_p99={lag}ms")
    if g.get("cpu_utilisation_of_cores", 0) > 0.85:
        flags.append("generator_cpu>85%")
    if res.get("requests", {}).get("skipped_generator_queue_full"):
        flags.append("generator_queue_overflow")
    return flags


def meta(args):
    def out(cmd):
        r = subprocess.run(cmd, capture_output=True, text=True)
        return r.stdout.strip() or r.stderr.strip()
    insp = json.loads(sh(["docker", "inspect", GW, LG, UP]).stdout)
    limits = {}
    for c in insp:
        h = c["HostConfig"]
        limits[c["Name"].lstrip("/")] = {"cpuset": h.get("CpusetCpus"), "memory_bytes": h.get("Memory"),
                                         "nano_cpus": h.get("NanoCpus"), "ulimits": h.get("Ulimits"),
                                         "sysctls": h.get("Sysctls"), "network_mode": h.get("NetworkMode")}
    gw = lambda s: dx(GW, s, check=False).stdout.strip()  # noqa: E731
    return {
        "label": common.LABEL,
        "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "command": " ".join(sys.argv),
        "git_head": out(["git", "-C", ROOT, "rev-parse", "HEAD"]),
        "git_dirty_paths": out(["git", "-C", ROOT, "status", "--porcelain", "--", "crates", "Cargo.toml", "Cargo.lock"]),
        "build_info": gw("cat /scale/BUILD_INFO"),
        "binary_sha256": gw(f"sha256sum {common.GW_BIN} | cut -d' ' -f1"),
        "binary_path": common.GW_BIN,
        "harness_sha256": {n: hashlib.sha256(open(os.path.join(HERE, n), "rb").read()).hexdigest()
                           for n in ("scale.py", "loadgen.py", "common.py", "gwlocal.py")},
        "ferrum_version": gw(f"{common.GW_BIN} --version"),
        "host": {"model": out(["sysctl", "-n", "machdep.cpu.brand_string"]),
                 "ncpu": out(["sysctl", "-n", "hw.ncpu"]), "mem_bytes": out(["sysctl", "-n", "hw.memsize"]),
                 "macos": out(["sw_vers", "-productVersion"])},
        "vm": {"docker_info": out(["docker", "info", "--format",
                                   "ncpu={{.NCPU}} mem={{.MemTotal}} kernel={{.KernelVersion}} os={{.OperatingSystem}} server={{.ServerVersion}}"]),
               "uname_gw": gw("uname -a")},
        "containers": limits,
        "in_gw": {"ulimit_n": gw("ulimit -n"), "port_range": gw("cat /proc/sys/net/ipv4/ip_local_port_range"),
                  "somaxconn": gw("cat /proc/sys/net/core/somaxconn"),
                  "nf_conntrack_max": gw("cat /proc/sys/net/netfilter/nf_conntrack_max 2>&1 | head -1"),
                  "nproc": gw("nproc")},
        "in_lg": {"nproc": dx(LG, "nproc", check=False).stdout.strip(),
                  "python": dx(LG, "python3 -V", check=False).stdout.strip()},
        "topology": "load generator / gateway / nginx upstream in three containers on one docker bridge "
                    "network, CPU-pinned to disjoint cpusets (see containers.*.cpuset); lg_netns=" + Env.lg_netns_hint,
    }


def write(out_dir, name, env, args, result):
    os.makedirs(out_dir, exist_ok=True)
    m = meta(args)
    if len(m.get("binary_sha256", "")) != 64:
        print(f"WARNING: binary sha256 not recorded ({m.get('binary_sha256')!r}); results are not attributable", file=sys.stderr)
    doc = {"scenario": name, "label": common.LABEL, "binary_sha256": m.get("binary_sha256"), "meta": m, "result": result}
    path = os.path.join(out_dir, f"{name}.json")
    with open(path, "w") as f:
        json.dump(doc, f, indent=1)
    print(f"wrote {path}", file=sys.stderr)


def ports_for(level, per_port=30000):
    """One listener port per `per_port` connections: a single client IP can open ~64k connections
    to one destination (ip, port) because of the ephemeral port range."""
    return [DATA_PORT0 + i for i in range(max(1, math.ceil(level / per_port)))]


def ensure_cert():
    dx(GW, f"mkdir -p {WORK}; [ -f {WORK}/cert.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 "
           f"-nodes -subj /CN=localhost -addext subjectAltName=DNS:localhost -days 2 -keyout {WORK}/key.pem -out {WORK}/cert.pem 2>/dev/null")
    return (f"{WORK}/cert.pem", f"{WORK}/key.pem")


# --------------------------------------------------------------------------- scenarios
def sc_conns(env, a):
    levels = [int(x) for x in a.levels.split(",")]
    gw = Gateway(env)
    results, limit = [], None
    for level in levels:
        ports = ports_for(level, a.conns_per_port)
        print(f"[conns] level {level} over {len(ports)} listener port(s)", file=sys.stderr)
        cfg = common.gateway_config(ports, env.upstream, max_conns=int(level * 1.1) + 1000)
        # Default gateway budgets unless --long-timeouts (F-031 is fixed, the workaround is optional).
        gw.start(cfg, dict(CONNS_LONG_ENV) if a.long_timeouts else None, nofile=a.gw_nofile)
        idle = gw.status()
        gw.start_sampling(every=max(3.0, a.hold / 6))
        before = gw.status()
        lg = run_loadgen(env, ["--target", ",".join(f"{env.gw_host}:{p}" for p in ports),
                               "--conns", str(level), "--rate", str(a.rate), "--duration", str(a.hold),
                               "--ramp-rate", str(a.ramp_rate), "--connect-timeout", "60"] + touch_args(a),
                         timeout=level / a.ramp_rate + a.hold + 240)
        gw.stop_sampling()
        after = gw.status() if gw.pid else {}
        row = {"level": level, "ports": ports, "gateway_idle_before": idle, "gateway_samples": gw.samples,
               "gateway_after": after, "loadgen": lg,
               "gateway_cpu_jiffies": (after.get("jiffies", 0) - before.get("jiffies", 0)),
               "gateway_log_tail": gw.log_tail(15)}
        conns = lg.get("connections", {})
        est, alive = conns.get("established", 0), conns.get("alive_at_end", 0)
        ok = "error" not in lg and est >= 0.99 * level and alive >= 0.99 * level
        row["held"] = ok
        row["generator_flags"] = gen_flags(lg) if "error" not in lg else ["loadgen_failed"]
        results.append(row)
        peak = max([s.get("rss_kib", 0) for s in gw.samples] + [after.get("rss_kib", 0)])
        print(f"[conns] {level}: established={est} alive_at_end={alive} held={ok} gw_rss_peak={peak/1024:.0f}MiB "
              f"err={lg.get('requests', {}).get('error_rate')}", file=sys.stderr)
        if not ok:
            limit = {"first_level_not_held": level,
                     "connect_failures": conns.get("connect_failures"),
                     "dropped_while_open": conns.get("dropped_while_open"),
                     "gateway_process_open_files_limit": gw.nofile_limit,
                     "gateway_fds_last": after.get("fds"),
                     "note": "root cause must be read from connect_failures errno + gateway_log_tail + meta.in_gw "
                             "(ulimit, port range, conntrack) and confirmed by a follow-up run; not inferred here"}
            break
        gw.stop()
    gw.stop()
    return {"levels": results, "limit": limit, "rate_rps": a.rate, "hold_s": a.hold,
            "gateway_timeouts": "raised (--long-timeouts workaround)" if a.long_timeouts else "defaults (header 10 s, keep-alive 30 s, handshake 5 s)",
            "keepalive_touch_idle_s": touch_idle(a),
            "note": "with default timeouts the generator sends an unmeasured request on any connection idle for "
                    "keepalive_touch_idle_s, otherwise a level whose rotation period (level / rate) exceeds the "
                    "gateway keep-alive budget would lose connections by design, not by limit"}


def touch_idle(a):
    """Seconds of idleness after which the generator touches a connection (0 = never)."""
    if a.touch_idle is not None:
        return a.touch_idle
    return 0 if a.long_timeouts else 15.0


def touch_args(a):
    t = touch_idle(a)
    return ["--touch-idle", str(t)] if t > 0 else []


def sc_rss(env, a):
    r = dx(GW, f"python3 /scale/gwlocal.py rss --upstream {env.upstream} --starts {a.starts} "
               f"--settle {a.settle} --routes {a.routes}", timeout=a.starts * (a.settle + 60) * 2 + 120)
    return json.loads(r.stdout)


def sc_apply(env, a):
    out = {}
    for mode in (["admin", "file"] if a.mode == "both" else [a.mode]):
        r = dx(GW, f"python3 /scale/gwlocal.py apply --upstream {env.upstream} --routes {a.routes} "
                   f"--applies {a.applies} --mode {mode}", timeout=600)
        out[mode] = json.loads(r.stdout)
    return out


def sc_errors(env, a, rate, duration):
    gw = Gateway(env)
    base_args = ["--conns", str(a.conns), "--rate", str(rate), "--warmup", "5", "--reconnect"]
    direct = run_loadgen(env, ["--target", env.upstream, "--duration", "20"] + base_args, timeout=120)
    gw.start(common.gateway_config([DATA_PORT0], env.upstream, max_conns=10000), WORKAROUND_ENV if a.long_timeouts else None)
    m0, s0 = gw.metrics(), gw.status()
    gw.start_sampling(every=15)
    lg = run_loadgen(env, ["--target", f"{env.gw_host}:{DATA_PORT0}", "--duration", str(duration)] + base_args,
                     timeout=duration + 180)
    gw.stop_sampling()
    m1, s1 = gw.metrics(), gw.status()
    req = lg.get("requests", {})
    total = req.get("ok", 0) + req.get("errors", 0)
    res = {
        "offered_rps": rate, "conns": a.conns, "duration_s": duration,
        "direct_to_upstream_baseline": {k: direct.get(k) for k in ("requests", "latency_ms", "error")},
        "via_gateway": lg, "generator_flags": gen_flags(lg) if "error" not in lg else ["loadgen_failed"],
        "client_observed_error_rate": req.get("error_rate"),
        "target_error_rate": 0.001, "long_timeouts_workaround": bool(a.long_timeouts),
        "within_target": (req.get("error_rate") is not None and req["error_rate"] < 0.001),
        "gateway_metric_5xx_delta": status_sum(m1, "5xx") - status_sum(m0, "5xx"),
        "gateway_metric_4xx_delta": status_sum(m1, "4xx") - status_sum(m0, "4xx"),
        "gateway_metric_2xx_delta": status_sum(m1, "2xx") - status_sum(m0, "2xx"),
        "requests_total_via_gateway": total,
        "gateway_rss_samples": gw.samples, "gateway_status_before": s0, "gateway_status_after": s1,
        "definition": "gateway-caused error = any non-2xx/3xx response, reset, or timeout seen by the client "
                      "while the upstream is a healthy nginx; the baseline run goes straight to the upstream "
                      "at the same rate to bound upstream/generator errors",
        "gateway_log_tail": gw.log_tail(10),
    }
    gw.stop()
    return res


def _med(vals):
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return None
    mid = len(vals) // 2
    return vals[mid] if len(vals) % 2 else round((vals[mid - 1] + vals[mid]) / 2, 4)


def rep_digest(lg, cpu_us):
    """The numbers of one repetition that the step summary is built from."""
    r, l = lg.get("requests", {}), lg.get("latency_ms", {})
    lag = lg.get("generator", {}).get("dispatch_lag_ms", {})
    return {"achieved_ok_rps": r.get("achieved_ok_rps"), "error_rate": r.get("error_rate"),
            "p50_ms": l.get("p50"), "p95_ms": l.get("p95"), "p99_ms": l.get("p99"),
            "generator_lag_p50_ms": lag.get("p50"), "generator_lag_p99_ms": lag.get("p99"),
            "generator_cpu_utilisation": lg.get("generator", {}).get("cpu_utilisation_of_cores"),
            "gateway_cpu_us_per_ok_request_approx": cpu_us, "flags": gen_flags(lg) if "error" not in lg else ["loadgen_failed"]}


def step_summary(digests):
    """Median and min..max over the repetitions of one sweep step (TDD section 16: median and variation),
    with the generator floor (dispatch lag) next to every latency percentile."""
    out = {"repetitions": len(digests)}
    for key in ("achieved_ok_rps", "error_rate", "p50_ms", "p95_ms", "p99_ms", "generator_lag_p50_ms",
                "generator_lag_p99_ms", "gateway_cpu_us_per_ok_request_approx"):
        vals = [d[key] for d in digests if d.get(key) is not None]
        out[key] = {"median": _med(vals), "min": min(vals) if vals else None, "max": max(vals) if vals else None}
    p50, p99 = out["p50_ms"]["median"], out["p99_ms"]["median"]
    lag50, lag99 = out["generator_lag_p50_ms"]["median"], out["generator_lag_p99_ms"]["median"]
    # latency within 2x of the generator's own dispatch lag is not interpretable as gateway latency
    out["latency_floor_dominated"] = bool(p99 is not None and lag99 is not None and p99 <= 2 * max(lag99, 1.0))
    out["p99_minus_generator_lag_p99_ms"] = round(p99 - lag99, 3) if p99 is not None and lag99 is not None else None
    out["p50_minus_generator_lag_p50_ms"] = round(p50 - lag50, 3) if p50 is not None and lag50 is not None else None
    out["flags"] = sorted({f for d in digests for f in d["flags"]})
    return out


def sc_sweep(env, a):
    gw, rows = Gateway(env), []
    modes = ["off", "on"] if a.tls == "both" else [a.tls]
    cert = ensure_cert() if "on" in modes else None
    rates = [float(x) for x in a.rates.split(",")]
    conn_list = [int(x) for x in (a.sweep_conns or str(a.conns)).split(",")]
    for mode in modes:
        cfg = common.gateway_config([DATA_PORT0], env.upstream, tls=cert if mode == "on" else None, max_conns=10000)
        gw.start(cfg, WORKAROUND_ENV if a.long_timeouts else None)
        for conns in conn_list:
            for rate in rates:
                reps, digests = [], []
                for n in range(a.reps):
                    s0 = gw.status()
                    args = ["--target", f"{env.gw_host}:{DATA_PORT0}", "--conns", str(conns), "--rate", str(rate),
                            "--duration", str(a.duration), "--warmup", str(a.warmup), "--reconnect"]
                    if mode == "on":
                        args.append("--tls")
                    lg = run_loadgen(env, args, timeout=a.warmup + a.duration + 240)
                    s1 = gw.status()
                    ok = lg.get("requests", {}).get("ok", 0)
                    window = lg.get("requests", {}).get("window_s", a.duration - a.warmup)
                    # `duration` includes the warmup; ok counts only the window after it. CPU covers the whole run
                    # incl. connection setup, so this is an approximation.
                    cpu_us = round((s1["jiffies"] - s0["jiffies"]) * 10000 / max(1, ok * (a.duration / window)), 1)
                    reps.append({"rep": n + 1, "loadgen": lg, "gateway_rss_kib": s1.get("rss_kib")})
                    digests.append(rep_digest(lg, cpu_us))
                    r = lg.get("requests", {})
                    lag = lg.get("generator", {}).get("dispatch_lag_ms", {})
                    print(f"[sweep] tls={mode} conns={conns} offered={rate:g} rep={n + 1}/{a.reps} "
                          f"achieved={r.get('achieved_ok_rps')} p99={lg.get('latency_ms', {}).get('p99')}ms "
                          f"lag_p99={lag.get('p99')}ms err={r.get('error_rate')}", file=sys.stderr)
                rows.append({"tls": mode, "conns": conns, "offered_rps": rate, "summary": step_summary(digests),
                             "repetition_digests": digests, "repetitions": reps})
        gw.stop()
    full = a.warmup >= 60 and a.duration - a.warmup >= 180 and a.reps >= 5
    return {"rows": rows, "response_bytes": common.BODY_BYTES, "protocol": "HTTP/1.1 keep-alive, GET, 1 KiB body",
            "sweep_protocol": {"warmup_s": a.warmup, "measured_window_s": a.duration - a.warmup, "repetitions": a.reps,
                               "conns": conn_list, "meets_tdd16_timing": full,
                               "gateway_timeouts": "raised (--long-timeouts)" if a.long_timeouts else "defaults"},
            "note": ("docs/TDD.md section 16 timing met (60 s warmup, >=180 s window, >=5 repetitions); still a single host, "
                     "generator and gateway share the VM" if full else
                     "SHORT sweep, not the TDD section 16 protocol (60 s warmup, >=180 s window, >=5 repetitions; use --protocol tdd16)")}


# Workaround for the keep-alive/header-timeout product bug (see docs/benchmarks/local-scale.md):
# raises the budgets so connections younger than 120 s are not killed. Opt-in, labelled in the results.
WORKAROUND_ENV = {"FERRUM_HEADER_TIMEOUT_MS": "120000", "FERRUM_KEEPALIVE_TIMEOUT_MS": "300000"}
CONNS_LONG_ENV = dict(WORKAROUND_ENV, FERRUM_HANDSHAKE_TIMEOUT_MS="30000")

SWEEP_PRESETS = {"tdd16": {"warmup": 60.0, "window": 180.0, "reps": 5}}

QUICK = {"levels": "500", "rate": 500, "hold": 15, "starts": 1, "settle": 3, "applies": 20,
         "errors_rate": 500, "errors_duration": 30, "sweep_rates": "500,1000", "sweep_duration": 8, "sweep_warmup": 2}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("scenario", choices=["conns", "rss", "apply", "errors", "sweep", "all"])
    p.add_argument("--out", default=None)
    p.add_argument("--quick", action="store_true", help="small-scale dry run values")
    p.add_argument("--levels", default=None)
    p.add_argument("--rate", type=float, default=None)
    p.add_argument("--hold", type=float, default=None)
    p.add_argument("--ramp-rate", type=float, default=4000)
    p.add_argument("--gw-nofile", type=int, default=1048576, help="ulimit -n for the gateway process (<= container hard limit)")
    p.add_argument("--conns-per-port", type=int, default=30000, help="listener ports are added per this many connections")
    p.add_argument("--starts", type=int, default=None)
    p.add_argument("--settle", type=float, default=None)
    p.add_argument("--routes", type=int, default=1000)
    p.add_argument("--applies", type=int, default=None)
    p.add_argument("--mode", default="both", choices=["admin", "file", "both"])
    p.add_argument("--err-rate", type=float, default=None, help="errors scenario offered rps (default 2000)")
    p.add_argument("--err-duration", type=float, default=None, help="errors scenario seconds (default 300)")
    p.add_argument("--duration", type=float, default=None, help="sweep: measured window seconds per step, excluding --warmup (default 30)")
    p.add_argument("--conns", type=int, default=200)
    p.add_argument("--rates", default=None)
    p.add_argument("--warmup", type=float, default=None)
    p.add_argument("--long-timeouts", action="store_true", help="conns/errors/sweep: raise header/keepalive budgets (optional; the F-031 workaround, off by default)")
    p.add_argument("--touch-idle", type=float, default=None, help="conns: generator touches connections idle this long (default 15 s with default timeouts, off with --long-timeouts; worst idle = this + timer granularity + generator stalls)")
    p.add_argument("--reps", type=int, default=None, help="sweep: repetitions per step (default 1; --protocol tdd16 = 5)")
    p.add_argument("--protocol", default=None, choices=["tdd16"], help="sweep: docs/TDD.md section 16 preset: warmup 60 s, window 180 s, 5 repetitions (explicit --warmup/--duration/--reps still win)")
    p.add_argument("--sweep-conns", default=None, help="sweep: comma list of connection counts to sweep (default: --conns)")
    p.add_argument("--tls", default="both", choices=["on", "off", "both"])
    p.add_argument("--gw-env", action="append", default=[], metavar="KEY=VALUE",
                   help="extra environment for the gateway process (repeatable), e.g. FERRUM_UPSTREAM_POOL_SIZE=2048")
    a = p.parse_args()
    for item in a.gw_env:
        key, _, value = item.partition("=")
        GW_ENV_EXTRA[key] = value
    q = QUICK if a.quick else {}
    full = {"levels": "10000,20000,50000,100000", "rate": 5000, "hold": 60, "starts": 3, "settle": 10, "applies": 30}
    pick = lambda name, key=None: getattr(a, name) if getattr(a, name) is not None else q.get(key or name, full.get(name))  # noqa: E731
    a.levels, a.rate, a.hold = pick("levels"), pick("rate"), pick("hold")
    a.starts, a.settle, a.applies = pick("starts"), pick("settle"), pick("applies")
    out_dir = a.out or os.path.join(ROOT, "target", "scale-results",
                                    datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    env = Env()
    Env.lg_netns_hint = env.lg_netns
    todo = ["conns", "rss", "apply", "errors", "sweep"] if a.scenario == "all" else [a.scenario]
    for name in todo:
        print(f"=== {name}", file=sys.stderr)
        if name == "conns":
            res = sc_conns(env, a)
        elif name == "rss":
            res = sc_rss(env, a)
        elif name == "apply":
            res = sc_apply(env, a)
        elif name == "errors":
            res = sc_errors(env, a, a.err_rate if a.err_rate is not None else q.get("errors_rate", 2000),
                            a.err_duration if a.err_duration is not None else q.get("errors_duration", 300))
        else:
            a.rates = a.rates or q.get("sweep_rates", "1000,2000,4000,8000,12000")
            preset = SWEEP_PRESETS.get(a.protocol or "", {})
            # `--duration` is the MEASURED WINDOW (as in TDD section 16); the loadgen run lasts warmup + window.
            window = a.duration if a.duration is not None else preset.get("window", q.get("sweep_duration", 30))
            a.warmup = a.warmup if a.warmup is not None else preset.get("warmup", q.get("sweep_warmup", 5))
            a.reps = a.reps if a.reps is not None else preset.get("reps", 1)
            a.duration = window + a.warmup  # loadgen --duration includes the warmup
            res = sc_sweep(env, a)
        write(out_dir, name, env, a, res)
    print(out_dir)


if __name__ == "__main__":
    main()
