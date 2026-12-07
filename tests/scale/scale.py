#!/usr/bin/env python3
"""Host-side orchestrator for the scale harness (run via `tests/linux/run.sh scale run ...`).

  scale.py conns   [--levels 10000,20000,50000,100000] [--rate 5000] [--hold 60]
  scale.py rss     [--starts 3] [--settle 10] [--routes 1000]
  scale.py apply   [--routes 1000] [--applies 30] [--mode admin|file|both]
  scale.py errors  [--rate 2000] [--duration 300] [--conns 200]
  scale.py sweep   [--rates 1000,2000,4000,8000,12000] [--warmup 5] [--duration 30 (measured window)] [--reps 1]
                   [--sweep-conns 200] [--tls both] [--protocol tdd16 (60 s warmup, 180 s window, 5 reps)]
  scale.py sweep matrix options (TDD section 16 dimensions; every default keeps the old behaviour):
                   [--protos h1,h2] [--body-sizes 1k,1m] [--rates-1m 50,100,200] [--sweep-routes 10,100,1000]
                   [--streams 10] [--plan (print the step list and the time estimate, run nothing)]
  scale.py all     (every scenario; --quick for the small-scale dry run)

TIME_WAIT drain: before every conns level/repetition and every sweep repetition the generator's and the
gateway's network namespaces must have TIME_WAIT <= --tw-threshold (default 1000; -1 disables), waited for at
most --tw-timeout seconds; sockstat of both is recorded at start and end of every run, and a run that starts
above the threshold is flagged (`started_above_time_wait_threshold`) in its raw JSON.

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

# FERRUM_SCALE_PREFIX (exported by tests/linux/run.sh from SCALE_PREFIX) selects a parallel harness instance.
PREFIX = os.environ.get("FERRUM_SCALE_PREFIX", "ferrum-scale")
GW, LG, UP, NET = f"{PREFIX}-gw", f"{PREFIX}-lg", f"{PREFIX}-up", f"{PREFIX}-net"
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


def sockstat(ctr):
    return common.parse_sockstat(dx(ctr, "cat /proc/net/sockstat", check=False).stdout)


def tw_snapshot(env):
    """TCP socket counters (incl. TIME_WAIT `tcp_tw`) of the generator's and the gateway's network namespaces."""
    return {"generator": sockstat(LG), "gateway": sockstat(GW),
            "generator_shares_gateway_netns": env.lg_netns == "gw", "t": round(time.time(), 1)}


def tw_gate(env, a, what):
    """Wait (bounded) until both namespaces have TIME_WAIT <= a.tw_threshold. Returns the record stored with the
    run: the snapshot before waiting, how long it waited, the snapshot the run starts from, and whether it
    still started above the threshold (timed out)."""
    thr = a.tw_threshold
    snap = tw_snapshot(env)
    rec = {"threshold": thr, "before_wait": snap, "waited_s": 0.0, "timed_out": False}
    if thr >= 0:
        t0 = time.time()
        over = common.tw_over(snap, thr)
        while over:
            if time.time() - t0 > a.tw_timeout:
                rec["timed_out"] = True
                print(f"[tw] TIMEOUT before {what}: TIME_WAIT still above {thr} in {over} after {a.tw_timeout:g} s "
                      f"(generator {snap['generator'].get('tcp_tw')}, gateway {snap['gateway'].get('tcp_tw')}); the run starts anyway and is "
                      "flagged started_above_time_wait_threshold", file=sys.stderr)
                break
            if time.time() - t0 < 1:
                print(f"[tw] waiting before {what}: TIME_WAIT above {thr} in {over} "
                      f"(generator {snap['generator'].get('tcp_tw')}, gateway {snap['gateway'].get('tcp_tw')})", file=sys.stderr)
            time.sleep(2)
            snap = tw_snapshot(env)
            over = common.tw_over(snap, thr)
        rec["waited_s"] = round(time.time() - t0, 1)
    rec["start"] = snap
    rec["started_above_threshold"] = bool(thr >= 0 and common.tw_over(snap, thr))
    rec["over_namespaces"] = common.tw_over(snap, thr) if thr >= 0 else []
    return rec


def tw_finish(env, rec):
    rec["end"] = tw_snapshot(env)
    return rec


def tw_flags(rec):
    return ["started_above_time_wait_threshold:" + "+".join(rec["over_namespaces"])] if rec.get("started_above_threshold") else []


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


def nginx_conf_text():
    return dx(UP, "cat /etc/nginx/ferrum-scale.conf", check=False).stdout


def harness_git():
    """Commit the harness runs from and whether the harness (or product) files differ from it."""
    def out(cmd):
        return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()
    paths = out(["git", "-C", ROOT, "status", "--porcelain", "--", "tests/scale", "tests/linux", "crates", "Cargo.toml", "Cargo.lock"])
    return {"head": out(["git", "-C", ROOT, "rev-parse", "HEAD"]), "dirty": bool(paths),
            "dirty_paths": paths.splitlines()}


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
        "harness_git": harness_git(),
        "nginx_conf_sha256": hashlib.sha256(nginx_conf_text().encode()).hexdigest(),
        "nginx_version": dx(UP, "nginx -v 2>&1", check=False).stdout.strip(),
        "python3_h2": dx(LG, "dpkg-query -W -f='${Version}' python3-h2 2>/dev/null", check=False).stdout.strip() or None,
        "build_info": gw("cat /scale/BUILD_INFO"),
        "binary_sha256": gw(f"sha256sum {common.GW_BIN} | cut -d' ' -f1"),
        "binary_path": common.GW_BIN,
        "harness_sha256": {n: hashlib.sha256(open(os.path.join(HERE, n), "rb").read()).hexdigest()
                           for n in ("scale.py", "loadgen.py", "common.py", "gwlocal.py", "summary.py")},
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
    reps = max(1, a.reps or 1)
    gw = Gateway(env)
    results, limit, stop = [], None, False
    for level in levels:
        for rep in range(reps):
            ports = ports_for(level, a.conns_per_port)
            print(f"[conns] level {level} rep {rep + 1}/{reps} over {len(ports)} listener port(s)", file=sys.stderr)
            tw = tw_gate(env, a, f"conns level {level} rep {rep + 1}")
            cfg = common.gateway_config(ports, env.upstream, max_conns=int(level * 1.1) + 1000)
            # Default gateway budgets unless --long-timeouts (F-031 is fixed, the workaround is optional).
            gw.start(cfg, dict(CONNS_LONG_ENV) if a.long_timeouts else None, nofile=a.gw_nofile)
            idle = gw.status()
            gw.start_sampling(every=max(3.0, a.hold / 6))
            before = gw.status()
            tw["start_after_gateway_start"] = tw_snapshot(env)
            lg = run_loadgen(env, ["--target", ",".join(f"{env.gw_host}:{p}" for p in ports),
                                   "--conns", str(level), "--rate", str(a.rate), "--duration", str(a.hold),
                                   "--ramp-rate", str(a.ramp_rate), "--connect-timeout", "60"] + touch_args(a),
                             timeout=level / a.ramp_rate + a.hold + 240)
            gw.stop_sampling()
            after = gw.status() if gw.pid else {}
            tw_finish(env, tw)
            row = {"level": level, "rep": rep + 1, "ports": ports, "gateway_idle_before": idle, "gateway_samples": gw.samples,
                   "gateway_after": after, "loadgen": lg, "time_wait": tw,
                   "binary_sha256": BINARY_SHA[0],
                   "gateway_cpu_jiffies": (after.get("jiffies", 0) - before.get("jiffies", 0)),
                   "gateway_log_tail": gw.log_tail(15)}
            conns = lg.get("connections", {})
            est, alive = conns.get("established", 0), conns.get("alive_at_end", 0)
            ok = "error" not in lg and est >= 0.99 * level and alive >= 0.99 * level
            row["held"] = ok
            row["generator_flags"] = (gen_flags(lg) if "error" not in lg else ["loadgen_failed"]) + tw_flags(tw)
            results.append(row)
            peak = max([x.get("rss_kib", 0) for x in gw.samples] + [after.get("rss_kib", 0)])
            print(f"[conns] {level}: established={est} alive_at_end={alive} held={ok} gw_rss_peak={peak/1024:.0f}MiB "
                  f"err={lg.get('requests', {}).get('error_rate')} time_wait start gen/gw="
                  f"{tw['start']['generator'].get('tcp_tw')}/{tw['start']['gateway'].get('tcp_tw')} "
                  f"end={tw['end']['generator'].get('tcp_tw')}/{tw['end']['gateway'].get('tcp_tw')}", file=sys.stderr)
            if not ok:
                limit = {"first_level_not_held": level,
                         "connect_failures": conns.get("connect_failures"),
                         "dropped_while_open": conns.get("dropped_while_open"),
                         "gateway_process_open_files_limit": gw.nofile_limit,
                         "gateway_fds_last": after.get("fds"),
                         "note": "root cause must be read from connect_failures errno + gateway_log_tail + meta.in_gw "
                                 "(ulimit, port range, conntrack) and confirmed by a follow-up run; not inferred here"}
                stop = True
                break
            gw.stop()
        if stop:
            break
    gw.stop()
    return {"levels": results, "limit": limit, "rate_rps": a.rate, "hold_s": a.hold, "repetitions": reps,
            "time_wait_threshold": a.tw_threshold,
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


def rep_digest(lg, cpu_us, extra=None):
    """The numbers of one repetition that the step summary is built from (`extra`: more numeric keys)."""
    r, l = lg.get("requests", {}), lg.get("latency_ms", {})
    lag = lg.get("generator", {}).get("dispatch_lag_ms", {})
    return {**(extra or {}),
            "achieved_ok_body_MBps": r.get("achieved_ok_body_MBps"),
            "client_connections_opened": r.get("client_connections_opened"),
            "requests_per_client_connection": r.get("requests_per_client_connection"),"achieved_ok_rps": r.get("achieved_ok_rps"), "error_rate": r.get("error_rate"),
            "p50_ms": l.get("p50"), "p95_ms": l.get("p95"), "p99_ms": l.get("p99"),
            "generator_lag_p50_ms": lag.get("p50"), "generator_lag_p99_ms": lag.get("p99"),
            "generator_cpu_utilisation": lg.get("generator", {}).get("cpu_utilisation_of_cores"),
            "gateway_cpu_us_per_ok_request_approx": cpu_us, "flags": gen_flags(lg) if "error" not in lg else ["loadgen_failed"]}


def step_summary(digests):
    """Median and min..max over the repetitions of one sweep step (TDD section 16: median and variation),
    with the generator floor (dispatch lag) next to every latency percentile."""
    out = {"repetitions": len(digests)}
    for key in ("achieved_ok_rps", "error_rate", "p50_ms", "p95_ms", "p99_ms", "generator_lag_p50_ms",
                "generator_lag_p99_ms", "gateway_cpu_us_per_ok_request_approx", "achieved_ok_body_MBps",
                "client_connections_opened", "requests_per_client_connection", "upstream_connections_opened",
                "requests_per_upstream_connection", "gateway_rss_kib"):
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


BINARY_SHA = [None]          # set once from the gateway container
CONFIGS = {}                 # sha256 -> {"what": ..., "content": ...}; written under result["configs"]


def register_config(what, text):
    sha = hashlib.sha256(text.encode()).hexdigest()
    CONFIGS.setdefault(sha, {"what": what, "content": text})
    return sha


def parse_list(text, allowed=None, cast=str):
    vals = [cast(x.strip()) for x in text.split(",") if x.strip()]
    if allowed is not None and any(v not in allowed for v in vals):
        sys.exit(f"bad list {text!r}: allowed {sorted(allowed)}")
    return vals


def sweep_plan(a):
    """The steps a sweep will run, in order, as dicts (pure; also used by --plan)."""
    modes = ["off", "on"] if a.tls == "both" else [a.tls]
    protos = parse_list(a.protos, {"h1", "h2"})
    bodies = parse_list(a.body_sizes, {"1k", "1m"})
    routes = parse_list(a.sweep_routes, cast=int) if a.sweep_routes else [1]
    conn_list = parse_list(a.sweep_conns or str(a.conns), cast=int)
    steps = []
    for mode in modes:
        for nroutes in routes:
            for proto in protos:
                for body in bodies:
                    rates = parse_list(a.rates_1m if (body == "1m" and a.rates_1m) else a.rates, cast=float)
                    for conns in conn_list:
                        for rate in rates:
                            steps.append({"tls": mode, "routes": nroutes, "proto": proto, "body": body, "conns": conns, "rate": rate})
    return steps


def print_plan(a):
    steps = sweep_plan(a)
    per_rep = a.duration + 12      # loadgen run (warmup + window) + drain/ramp/sampling overhead, TIME_WAIT wait excluded
    n_gw = len({(x["tls"], x["routes"]) for x in steps})
    total = len(steps) * a.reps * per_rep + n_gw * 10
    print(f"sweep plan: {len(steps)} steps x {a.reps} repetitions = {len(steps) * a.reps} runs of {a.duration:g} s "
          f"(warmup {a.warmup:g} + window {a.duration - a.warmup:g}), {n_gw} gateway start(s)")
    print(f"estimated wall time without TIME_WAIT waits: {total / 3600:.2f} h ({total:.0f} s)")
    for x in steps[:60]:
        print("  ", x)
    if len(steps) > 60:
        print(f"   ... {len(steps) - 60} more")


def probe_big_body(env):
    """The 1 MiB fixture must be served at /b1m (run.sh scale up creates it); fail early otherwise."""
    r = dx(LG, f"curl -s -o /dev/null -w '%{{http_code}} %{{size_download}}' http://{env.upstream}/{common.BIG_PATH_SUFFIX}", check=False)
    if r.stdout.strip() != f"200 {common.BIG_BODY_BYTES}":
        sys.exit(f"upstream /{common.BIG_PATH_SUFFIX} did not return {common.BIG_BODY_BYTES} bytes ({r.stdout.strip()!r}): "
                 "recreate the fixture with `tests/linux/run.sh scale up` (this harness version)")


def sc_sweep(env, a):
    gw, rows = Gateway(env), []
    steps = sweep_plan(a)
    modes = ["off", "on"] if a.tls == "both" else [a.tls]
    protos = parse_list(a.protos, {"h1", "h2"})
    bodies = parse_list(a.body_sizes, {"1k", "1m"})
    routes = parse_list(a.sweep_routes, cast=int) if a.sweep_routes else [1]
    conn_list = parse_list(a.sweep_conns or str(a.conns), cast=int)
    cert = ensure_cert() if "on" in modes else None
    if "1m" in bodies:
        probe_big_body(env)
    nginx_text = nginx_conf_text()
    nginx_sha = register_config("nginx fixture upstream", nginx_text)
    hg = harness_git()
    done = 0
    for mode in modes:
        for nroutes in routes:
            cfg = common.gateway_config([DATA_PORT0], env.upstream, routes=nroutes, tls=cert if mode == "on" else None, max_conns=10000)
            cfg_sha = register_config(f"gateway tls={mode} routes={nroutes}", json.dumps(cfg, indent=1, sort_keys=True))
            gw.start(cfg, WORKAROUND_ENV if a.long_timeouts else None)
            expected_routes = common.route_ids(nroutes)
            for proto in protos:
              for body in bodies:
                rates = parse_list(a.rates_1m if (body == "1m" and a.rates_1m) else a.rates, cast=float)
                for conns in conn_list:
                  for rate in rates:
                    reps, digests = [], []
                    for n in range(a.reps):
                        tw = tw_gate(env, a, f"sweep step {done + 1}/{len(steps)} rep {n + 1}")
                        s0, m0 = gw.status(), gw.metrics()
                        args = ["--target", f"{env.gw_host}:{DATA_PORT0}", "--conns", str(conns), "--rate", str(rate),
                                "--duration", str(a.duration), "--warmup", str(a.warmup), "--reconnect",
                                "--route-paths", str(nroutes)]
                        if body == "1m":
                            args += ["--path-suffix", common.BIG_PATH_SUFFIX]
                        if mode == "on":
                            args.append("--tls")
                        if proto == "h2":
                            args += ["--h2", "--streams", str(a.streams)]
                        lg = run_loadgen(env, args, timeout=a.warmup + a.duration + 240)
                        s1, m1 = gw.status(), gw.metrics()
                        tw_finish(env, tw)
                        ok = lg.get("requests", {}).get("ok", 0)
                        window = lg.get("requests", {}).get("window_s", a.duration - a.warmup)
                        # `duration` includes the warmup; ok counts only the window after it. CPU covers the whole run
                        # incl. connection setup, so this is an approximation.
                        cpu_us = round((s1["jiffies"] - s0["jiffies"]) * 10000 / max(1, ok * (a.duration / window)), 1)
                        rc = common.count_delta(common.route_counts(m1), common.route_counts(m0))
                        up_conns = common.metric_total(m1, "upstream_connect_duration_seconds_count") - \
                            common.metric_total(m0, "upstream_connect_duration_seconds_count")
                        gw_requests = sum(rc.values())
                        spread = common.route_spread(rc, expected_routes)
                        proto_ok, proto_note = common.verify_protocol(lg, proto, mode == "on") if "error" not in lg else (False, "loadgen failed")
                        extra = {"upstream_connections_opened": up_conns,
                                 "requests_per_upstream_connection": round(gw_requests / up_conns, 1) if up_conns else None,
                                 "gateway_rss_kib": s1.get("rss_kib"),
                                 "flags_protocol": [] if proto_ok else [f"protocol_not_verified:{proto_note}"]}
                        dg = rep_digest(lg, cpu_us, extra)
                        dg["flags"] = dg["flags"] + extra["flags_protocol"] + tw_flags(tw)
                        gspread = common.path_spread(lg.get("requests", {}).get("per_path_ok"))
                        dg["flags"] += common.spread_flags(spread, gspread, nroutes, ok)
                        reps.append({"rep": n + 1, "loadgen": lg, "gateway_rss_kib": s1.get("rss_kib"),
                                     "gateway_hwm_kib": s1.get("hwm_kib"), "gateway_status_before": s0, "gateway_status_after": s1,
                                     "gateway_requests_total_delta": gw_requests, "gateway_upstream_connects_delta": up_conns,
                                     "gateway_route_requests_delta": [rc.get(r, 0) for r in expected_routes] if nroutes > 1 else None,
                                     "route_spread": spread, "generator_path_spread": gspread, "protocol_verified": proto_ok, "protocol_verification": proto_note,
                                     "time_wait": tw})
                        digests.append(dg)
                        r = lg.get("requests", {})
                        lag = lg.get("generator", {}).get("dispatch_lag_ms", {})
                        print(f"[sweep] {done + 1}/{len(steps)} tls={mode} proto={proto} routes={nroutes} body={body} conns={conns} "
                              f"offered={rate:g} rep={n + 1}/{a.reps} achieved={r.get('achieved_ok_rps')} "
                              f"MBps={r.get('achieved_ok_body_MBps')} p99={lg.get('latency_ms', {}).get('p99')}ms "
                              f"lag_p99={lag.get('p99')}ms err={r.get('error_rate')} proto_ok={proto_ok} "
                              f"up_conns={up_conns:g} tw_start gen/gw={tw['start']['generator'].get('tcp_tw')}/"
                              f"{tw['start']['gateway'].get('tcp_tw')}", file=sys.stderr)
                    done += 1
                    rows.append({"tls": mode, "proto": proto, "h2_mode": (("h2 over TLS (ALPN)" if mode == "on" else "h2c prior knowledge") if proto == "h2" else None),
                                 "routes": nroutes, "body": body, "response_bytes": common.BIG_BODY_BYTES if body == "1m" else common.BODY_BYTES,
                                 "conns": conns, "streams_per_conn": a.streams if proto == "h2" else 1,
                                 "offered_rps": rate, "summary": step_summary(digests), "repetition_digests": digests,
                                 "binary_sha256": BINARY_SHA[0], "harness_git": hg, "gateway_config_sha256": cfg_sha,
                                 "nginx_conf_sha256": nginx_sha, "repetitions": reps})
            gw.stop()
    full = a.warmup >= 60 and a.duration - a.warmup >= 180 and a.reps >= 5
    return {"rows": rows, "response_bytes": {b: (common.BIG_BODY_BYTES if b == "1m" else common.BODY_BYTES) for b in bodies},
            "protocol": "GET, keep-alive; client protocols " + "+".join(protos) + " (h2: client side only, the gateway-to-upstream leg is HTTP/1.1)",
            "configs": CONFIGS,
            "sweep_protocol": {"warmup_s": a.warmup, "measured_window_s": a.duration - a.warmup, "repetitions": a.reps,
                               "conns": conn_list, "protos": protos, "body_sizes": bodies, "routes": routes, "tls": modes,
                               "streams_per_conn": a.streams, "time_wait_threshold": a.tw_threshold,
                               "meets_tdd16_timing": full,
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
    p.add_argument("--reps", type=int, default=None, help="sweep: repetitions per step (default 1; --protocol tdd16 = 5); conns: repetitions per level (default 1)")
    p.add_argument("--protocol", default=None, choices=["tdd16"], help="sweep: docs/TDD.md section 16 preset: warmup 60 s, window 180 s, 5 repetitions (explicit --warmup/--duration/--reps still win)")
    p.add_argument("--sweep-conns", default=None, help="sweep: comma list of connection counts to sweep (default: --conns)")
    p.add_argument("--tls", default="both", choices=["on", "off", "both"])
    p.add_argument("--protos", default="h1", help="sweep: client protocols, comma list of h1,h2 (h2 = ALPN h2 with TLS on, prior-knowledge h2c with TLS off)")
    p.add_argument("--streams", type=int, default=10, help="sweep h2: concurrent streams per connection")
    p.add_argument("--body-sizes", default="1k", help="sweep: response sizes, comma list of 1k,1m (1 MiB served by the nginx fixture at /b1m)")
    p.add_argument("--rates-1m", default=None, help="sweep: offered rps list used for the 1 MiB body instead of --rates (1 MiB x rps is bytes/s: keep it below the VM's copy speed)")
    p.add_argument("--sweep-routes", default=None, help="sweep: comma list of route counts (gateway restarted per count; requests spread uniformly over the routes; default 1 route)")
    p.add_argument("--plan", action="store_true", help="sweep: print the step list and the wall-time estimate and exit (no containers needed)")
    p.add_argument("--tw-threshold", type=int, default=1000, help="TIME_WAIT sockets tolerated in the generator's and the gateway's netns at the start of a run (-1: do not wait)")
    p.add_argument("--tw-timeout", type=float, default=150, help="longest wait for TIME_WAIT to drain below --tw-threshold before a run (then it starts flagged)")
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
    if a.plan:
        if a.scenario != "sweep":
            sys.exit("--plan applies to the sweep scenario")
        a.rates = a.rates or q.get("sweep_rates", "1000,2000,4000,8000,12000")
        preset = SWEEP_PRESETS.get(a.protocol or "", {})
        window = a.duration if a.duration is not None else preset.get("window", q.get("sweep_duration", 30))
        a.warmup = a.warmup if a.warmup is not None else preset.get("warmup", q.get("sweep_warmup", 5))
        a.reps = a.reps if a.reps is not None else preset.get("reps", 1)
        a.duration = window + a.warmup
        print_plan(a)
        return
    env = Env()
    Env.lg_netns_hint = env.lg_netns
    BINARY_SHA[0] = dx(GW, f"sha256sum {common.GW_BIN} | cut -d' ' -f1", check=False).stdout.strip() or None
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
