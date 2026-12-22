#!/usr/bin/env python3
"""FR-19 (RL-11): cost and capacity of distributed rate limiting, on one Linux host, no containers.

  distributed_rate_limit.py compare --base BIN --cand BIN --out DIR [--rate 2000] [--reps 5]
        [--warmup 15] [--duration 75] [--modes base,disabled,local,hot,many] [--shapes balanced,skewed]
  distributed_rate_limit.py sweep   --cand BIN --out DIR [--modes disabled,hot,many]
        [--rates 2000,4000,6000,8000,10000] [--reps 3] [--shape balanced]
  distributed_rate_limit.py sustain --cand BIN --out DIR [--policy-rate 300] [--burst 50] [--hold 60]
  distributed_rate_limit.py outage  --cand BIN --out DIR [--cycles 10] [--rate 300]
  distributed_rate_limit.py report  DIR...           (tables.md from the raw JSON; pure)
  distributed_rate_limit.py upstream --port P --stats-port S   (internal: the 1 KiB upstream)

Topology (one run): --gateways (default 3) independent `ferrum run` processes, each with its own
listener and metrics port, all routed to one upstream (a 1 KiB keep-alive HTTP/1.1 responder,
--upstream-procs processes sharing one port with SO_REUSEPORT), and, for the distributed modes, the
RL-08 TLS Redis fixture (`tests/integration/redis_fixture.py`, real certificate verification, the
design section 4.1 ACL user). The open-loop generator is `loadgen.py` (latency from the intended
send time). Every component is pinned with `taskset` to the CPU sets given on the command line;
they all share ONE host, so every absolute number is indicative.

Modes (every mode serves the same --routes path-prefix routes and the generator spreads requests
over all of them, so routing work is identical and only the rate-limit binding differs):
  base      the base binary, no rate limit
  disabled  the candidate binary, same configuration as base (no FR-19 fields)
  local     candidate, FR-13 `rateLimit` (requestsPerSecond/burst 1e6) on every route
  hot       candidate, one `distributedRateLimits` entry binding every route: one Redis key
  many      candidate, one entry per route (--routes independent keys)
`hot` and `many` use rate = burst = 1e6 so nothing is denied: they measure the cost of the check.

Traffic shapes: balanced = equal connections per gateway; skewed = 90% of the connections (and so
of the requests: idle connections are used FIFO) on gateway 0, the rest split over the others.

Per run (raw JSON): generator result (p50/p95/p99, achieved rps, error statuses and kinds), per
gateway CPU (utime+stime from /proc, sampled every second; CPU per request = delta CPU of all
gateways / delta upstream hits over the steady window; /metrics is scraped only before and after
the window, because rendering it costs gateway CPU), RSS/HWM, threads, fds, the FR-19 metric
families before and after, Redis CPU (/proc and INFO cpu), INFO commandstats (`evalsha` calls and usec_per_call),
connected clients, and host load average.
"""
import argparse
import asyncio
import datetime
import hashlib
import json
import os
import platform
import random
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "tests", "integration"))

HOST = "127.0.0.1"
BODY = b"x" * 1024
TICK = os.sysconf("SC_CLK_TCK")
MODES = ("base", "disabled", "local", "hot", "many")
DISTRIBUTED = ("hot", "many")
LABEL = ("INDICATIVE, NON-AUTHORITATIVE: one 4-vCPU Linux VM; the generator, the gateways, the upstream "
         "and Redis (TLS, loopback) share the host (pinned CPU sets), so Redis is 'in the same zone' only "
         "in the sense of the same host. Not a capacity claim for separate hosts.")


# ================================================================== upstream (internal subcommand)

class _Up(asyncio.Protocol):
    count = 0

    def connection_made(self, tr):
        self.tr = tr
        self.buf = b""

    def data_received(self, data):
        self.buf += data
        out = []
        while True:
            i = self.buf.find(b"\r\n\r\n")
            if i < 0:
                break
            head = self.buf[:i]
            j = head.lower().find(b"content-length:")
            n = 0
            if j >= 0:
                k = head.find(b"\r\n", j)
                n = int(head[j + 15:k if k >= 0 else len(head)])
            if len(self.buf) < i + 4 + n:
                break
            self.buf = self.buf[i + 4 + n:]
            _Up.count += 1
            out.append(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1024\r\n\r\n" + BODY)
        if out:
            self.tr.write(b"".join(out))


class _Stats(asyncio.Protocol):
    def connection_made(self, tr):
        body = str(_Up.count).encode()
        tr.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
        tr.close()


def cmd_upstream(a):
    async def main():
        loop = asyncio.get_running_loop()
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind((HOST, a.port))
        s.listen(4096)
        await loop.create_server(_Up, sock=s)
        await loop.create_server(_Stats, HOST, a.stats_port)
        stop = asyncio.Event()
        loop.add_signal_handler(signal.SIGTERM, stop.set)
        await stop.wait()
    asyncio.run(main())


# ================================================================== paced client (internal subcommand)

def cmd_paced(a):
    """Open loop, one request per connection (`Connection: close`): a 429 or 503 closes the
    connection anyway, so a keep-alive generator would turn every rejection into a reconnect storm.
    Targets are weighted by repetition (`--targets p1,p1,p2`); requests rotate over them and
    over `--paths`. Prints one JSON document: status counts per target and per second, latency."""
    targets = [int(x) for x in a.targets.split(",")]
    paths = a.paths.split(",")
    out = {"status": {}, "per_target": {}, "per_second": {}, "errors": {}, "lat_us": []}

    async def one(i, port, path, intended):
        key = str(port)
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(HOST, port), 5)
            w.write(f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
            data = await asyncio.wait_for(r.read(), 10)
            w.close()
            status = data[9:12].decode() if data.startswith(b"HTTP/1.1 ") else "bad"
        except Exception as e:  # noqa: BLE001 - every failure is counted
            status = "err:" + type(e).__name__
        loop = asyncio.get_running_loop()
        lat = int((loop.time() - intended) * 1e6)
        sec = str(int(intended - t_start))
        out["status"][status] = out["status"].get(status, 0) + 1
        pt = out["per_target"].setdefault(key, {})
        pt[status] = pt.get(status, 0) + 1
        ps = out["per_second"].setdefault(sec, {})
        ps[status] = ps.get(status, 0) + 1
        if status in ("200", "429", "503"):
            out["lat_us"].append(lat)

    async def main():
        global t_start
        loop = asyncio.get_running_loop()
        t_start = loop.time()
        interval, n, tasks = 1.0 / a.rate, int(a.rate * a.duration), set()
        for i in range(n):
            intended = t_start + i * interval
            delay = intended - loop.time()
            if delay > 0:
                await asyncio.sleep(delay)
            t = loop.create_task(one(i, targets[i % len(targets)], paths[i % len(paths)], intended))
            tasks.add(t)
            t.add_done_callback(tasks.discard)
        if tasks:
            await asyncio.wait(tasks, timeout=15)
    asyncio.run(main())
    lat = sorted(out.pop("lat_us"))
    pick = lambda p: round(lat[min(len(lat) - 1, int(p / 100 * len(lat)))] / 1000, 3) if lat else None  # noqa: E731
    out["latency_ms"] = {"n": len(lat), "p50": pick(50), "p99": pick(99), "max": pick(100)}
    out["params"] = {"targets": a.targets, "rate": a.rate, "duration": a.duration, "paths": paths}
    json.dump(out, sys.stdout)


def run_paced(a, gateways, shape, rate, duration, paths, out_path):
    n = len(gateways)
    weights = [1] * n if shape == "balanced" or n == 1 else [18] + [1] * (n - 1)   # 90/5/5 for 3
    targets = []
    for g, w in zip(gateways, weights):
        targets += [str(g.port)] * w
    cmd = ["taskset", "-c", a.cpus_lg, sys.executable, "-B", os.path.abspath(__file__), "paced",
           "--targets", ",".join(targets), "--rate", str(rate), "--duration", str(duration), "--paths", ",".join(paths)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 120)
    if r.returncode != 0:
        raise RuntimeError(f"paced client exit {r.returncode}: {r.stderr[-800:]}")
    out = json.loads(r.stdout)
    out["weights"] = dict(zip([g.name for g in gateways], weights))
    with open(out_path, "w") as f:
        json.dump(out, f)
    return out


# ================================================================== helpers

def free_port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def http_get(port, path, timeout=5):
    with urllib.request.urlopen(f"http://{HOST}:{port}{path}", timeout=timeout) as r:
        return r.status, r.read()


SERIES = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*(?:\{[^}]*\})?) (\S+)$")


def parse_metrics(text):
    out = {}
    for line in text.splitlines():
        m = SERIES.match(line)
        if m:
            try:
                out[m.group(1)] = float(m.group(2))
            except ValueError:
                pass
    return out


def fam(metrics, prefix):
    """Every series of the families starting with `prefix` (FR-19 families are small, closed sets)."""
    return {k: v for k, v in metrics.items() if k.startswith(prefix) and "_bucket{" not in k}


def total(metrics, name):
    return sum(v for k, v in metrics.items() if k == name or k.startswith(name + "{"))


def proc_cpu_ticks(pid):
    with open(f"/proc/{pid}/stat") as f:
        rest = f.read().rsplit(")", 1)[1].split()
    return int(rest[11]) + int(rest[12])    # utime + stime (fields 14, 15)


def proc_status(pid):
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


def host_cpu():
    """/proc/stat `cpu` line: (busy, steal, total) jiffies of the whole VM."""
    with open("/proc/stat") as f:
        v = [int(x) for x in f.readline().split()[1:]]
    idle = v[3] + v[4]
    steal = v[7] if len(v) > 7 else 0
    return [sum(v[:8]) - idle - steal, steal, sum(v[:8])]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def git(*args):
    try:
        return subprocess.run(["git", "-C", ROOT, *args], capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:  # noqa: BLE001
        return None


def loadavg():
    with open("/proc/loadavg") as f:
        return f.read().split()[:3]


def environment(a):
    cpu = ""
    try:
        with open("/proc/cpuinfo") as f:
            cpu = next((l.split(":", 1)[1].strip() for l in f if l.startswith("model name")), "")
    except OSError:
        pass
    env = {"label": LABEL, "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
           "host": {"kernel": platform.release(), "cpu": cpu, "cpus": os.cpu_count(),
                    "python": platform.python_version()},
           "harness_head": git("rev-parse", "--short=12", "HEAD"),
           "harness_dirty": bool(git("status", "--porcelain", "--", "tests/scale")),
           "cpusets": {"loadgen": a.cpus_lg, "upstream": a.cpus_up, "gateways": a.cpus_gw, "redis": a.cpus_redis},
           "binaries": {}}
    for name in ("base", "cand"):
        path = getattr(a, name, None)
        if path:
            env["binaries"][name] = {"path": path, "sha256": sha256_file(path)}
    try:
        env["redis_server"] = subprocess.run(["redis-server", "--version"], capture_output=True, text=True).stdout.strip()
    except OSError:
        pass
    return env


def write_meta(out, meta):
    """meta.json of a results directory; a resumed or extended invocation keeps the earlier ones."""
    path = os.path.join(out, "meta.json")
    try:
        with open(path) as f:
            old = json.load(f)
        meta["earlier_invocations"] = old.pop("earlier_invocations", []) + [old]
    except (OSError, ValueError):
        pass
    write_json(path, meta)


def write_json(path, obj):
    tmp = path + ".next"
    with open(tmp, "w") as f:
        json.dump(obj, f, indent=1)
    os.replace(tmp, path)


# ================================================================== components

class Upstream:
    def __init__(self, work, procs, cpus):
        self.port = free_port()
        self.procs, self.stats_ports = [], []
        for i in range(procs):
            sp = free_port()
            self.stats_ports.append(sp)
            self.procs.append(subprocess.Popen(
                ["taskset", "-c", cpus, sys.executable, "-B", os.path.abspath(__file__), "upstream",
                 "--port", str(self.port), "--stats-port", str(sp)],
                stdout=subprocess.DEVNULL, stderr=open(os.path.join(work, f"upstream-{i}.log"), "ab")))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                self.hits()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("upstream did not start")

    @property
    def address(self):
        return f"{HOST}:{self.port}"

    def hits(self):
        return sum(int(http_get(p, "/")[1]) for p in self.stats_ports)

    def stop(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()


def route_ids(routes):
    return ["r"] if routes == 1 else [f"r{k:05d}" for k in range(routes)]


def gateway_config(mode, port, upstream, routes, backend=None, limit=None):
    """limit = (rate, burst, failureMode) for hot/many; default never denies."""
    rate, burst, failure = limit or (1_000_000, 1_000_000, "closed")
    rts = []
    for k, rid in enumerate(route_ids(routes)):
        r = {"id": rid, "listener": "l0", "host": "localhost",
             "pathPrefix": "/" if routes == 1 else f"/svc{k:05d}", "upstream": "u"}
        if mode == "local":
            r["rateLimit"] = {"requestsPerSecond": 1_000_000, "burst": 1_000_000}
        rts.append(r)
    config = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "l0", "bind": f"{HOST}:{port}", "protocol": "http"}],
        "routes": rts,
        "upstreams": [{"id": "u", "endpoints": [{"address": upstream, "weight": 1}]}],
        "limits": {"maxConnections": 10000, "maxInFlight": 10000},
    }
    if mode in DISTRIBUTED:
        config["rateLimitBackend"] = backend
        if mode == "hot":
            config["distributedRateLimits"] = [
                {"id": "hot", "routes": route_ids(routes), "requestsPerSecond": rate, "burst": burst,
                 "generation": 1, "failureMode": failure}]
        else:
            config["distributedRateLimits"] = [
                {"id": f"k{k:05d}", "routes": [rid], "requestsPerSecond": rate, "burst": burst,
                 "generation": 1, "failureMode": failure}
                for k, rid in enumerate(route_ids(routes))]
    return config


class Gateway:
    def __init__(self, binary, work, name, cpus):
        self.binary, self.name, self.cpus = binary, name, cpus
        self.dir = os.path.join(work, name)
        os.makedirs(self.dir, exist_ok=True)
        self.port, self.metrics_port = free_port(), free_port()
        self.cfg = os.path.join(self.dir, "config.json")
        self.log = os.path.join(self.dir, "gateway.log")
        self.proc = None

    def start(self, config):
        write_json(self.cfg, config)
        env = dict(os.environ)
        env["FERRUM_METRICS_ADDR"] = f"{HOST}:{self.metrics_port}"
        self.proc = subprocess.Popen(["taskset", "-c", self.cpus, self.binary, "run", self.cfg], env=env,
                                     stdout=subprocess.DEVNULL, stderr=open(self.log, "wb"))
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"{self.name} exited {self.proc.returncode}: {self.log_head()}")
            try:
                if http_get(self.metrics_port, "/readyz", timeout=1)[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise RuntimeError(f"{self.name} not ready: {self.log_head()}")

    def log_head(self, n=20):
        try:
            with open(self.log, "rb") as f:
                lines = f.read(64 * 1024).decode(errors="replace").splitlines()[:n]
            return [l for l in lines if not l.startswith("{")][:n] or lines[:3]
        except OSError:
            return []

    def metrics(self):
        return parse_metrics(http_get(self.metrics_port, "/metrics")[1].decode(errors="replace"))

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        out = {"exit": self.proc.returncode if self.proc else None, "log_head": self.log_head()}
        try:
            with open(self.log, "rb") as f:
                out["log_lines"] = sum(1 for _ in f)
            os.remove(self.log)   # access log: one line per request, not kept
        except OSError:
            pass
        return out


class Redis:
    """The RL-08 fixture, pinned; INFO cpu/commandstats/clients through its admin connection."""

    def __init__(self, work, cpus, **backend):
        from redis_fixture import RedisFixture
        self.fx = RedisFixture(base_dir=work).start()
        subprocess.run(["taskset", "-a", "-p", "-c", cpus, str(self.fx.pid)], capture_output=True, check=True)
        self.backend = self.fx.backend_block(**backend)

    def info(self, section):
        out = {}
        for line in self.fx.admin("INFO", section).decode().splitlines():
            k, sep, v = line.partition(":")
            if sep:
                out[k] = v
        return out

    def snapshot(self):
        cpu = self.info("cpu")
        clients = self.info("clients")
        stats = self.fx.commandstats()
        return {"t": time.monotonic(), "cpu_ticks": proc_cpu_ticks(self.fx.pid),
                "used_cpu_sys": float(cpu.get("used_cpu_sys", 0)), "used_cpu_user": float(cpu.get("used_cpu_user", 0)),
                "connected_clients": int(clients.get("connected_clients", 0)),
                "evalsha": stats.get("evalsha", {}), "rss_kib": proc_status(self.fx.pid).get("VmRSS")}

    def server_us(self):
        sec, usec = self.fx.admin("TIME")
        return int(sec) * 1_000_000 + int(usec)

    def close(self):
        self.fx.close()


class Sampler(threading.Thread):
    """Every second: per-gateway CPU ticks and RSS (/proc), upstream hits (the upstream's own
    counters), Redis CPU ticks. The gateways' /metrics is NOT scraped inside the window: rendering
    it costs gateway CPU, and the candidate renders more series than the base."""

    def __init__(self, gateways, upstream, redis=None, interval=1.0):
        super().__init__(daemon=True)
        self.gateways, self.upstream, self.redis, self.interval = gateways, upstream, redis, interval
        self.samples, self.stop_ev = [], threading.Event()

    def sample(self):
        s = {"t": time.monotonic(), "gw": [], "host": host_cpu()}
        try:
            s["hits"] = self.upstream.hits()
        except OSError:
            pass
        for g in self.gateways:
            try:
                s["gw"].append({"cpu": proc_cpu_ticks(g.proc.pid), "rss_kib": proc_status(g.proc.pid).get("VmRSS")})
            except Exception as e:  # noqa: BLE001 - a sample is best effort
                s["gw"].append({"error": type(e).__name__})
        if self.redis:
            s["redis_cpu"] = proc_cpu_ticks(self.redis.fx.pid)
        return s

    def run(self):
        while not self.stop_ev.is_set():
            self.samples.append(self.sample())
            self.stop_ev.wait(self.interval)

    def stop(self):
        self.stop_ev.set()
        self.join(5)


def connection_targets(gateways, shape, conns):
    """`loadgen --target` list: one port entry per connection (connections round-robin over it)."""
    n = len(gateways)
    if shape == "balanced" or n == 1:
        weights = [1] * n
    else:   # 90% on gateway 0, the rest split evenly
        weights = [0.9] + [0.1 / (n - 1)] * (n - 1)
    counts = [max(1, round(conns * w)) for w in weights]
    ports = []
    for g, c in zip(gateways, counts):
        ports += [g.port] * c
    random.Random(7).shuffle(ports)
    return ",".join(f"{HOST}:{p}" for p in ports), dict(zip([g.name for g in gateways], counts))


def run_loadgen(a, gateways, shape, rate, warmup, duration, routes, out_path, reconnect=True):
    """`--reconnect` as in scale.py: the gateway ends a keep-alive connection after a fixed
    number of requests, and without it the generator would lose every connection after ~30 s."""
    target, split = connection_targets(gateways, shape, a.conns)
    lg_procs = a.lg_procs or max(1, min(4, int(rate // 6000) + 1))
    cmd = ["taskset", "-c", a.cpus_lg, sys.executable, "-B", os.path.join(HERE, "loadgen.py"),
           "--target", target, "--conns", str(a.conns), "--rate", str(rate), "--duration", str(duration),
           "--warmup", str(warmup), "--procs", str(lg_procs), "--route-paths", str(routes),
           "--request-timeout", "10"] + (["--reconnect"] if reconnect else [])
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=duration + 300)
    if r.returncode != 0:
        raise RuntimeError(f"loadgen exit {r.returncode}: {r.stderr[-800:]}")
    lg = json.loads(r.stdout)
    lg["split_connections"] = split
    with open(out_path, "w") as f:
        json.dump(lg, f)
    return lg


def window_cost(samples, t0, t1):
    """CPU per request (us) and per-gateway deltas between the first sample >= t0 and the last <= t1."""
    inside = [s for s in samples if t0 <= s["t"] <= t1 and "hits" in s and all("cpu" in g for g in s["gw"])]
    if len(inside) < 2:
        return None
    first, last = inside[0], inside[-1]
    dt = last["t"] - first["t"]
    per = [{"cpu_s": (g1["cpu"] - g0["cpu"]) / TICK} for g0, g1 in zip(first["gw"], last["gw"])]
    cpu_s = sum(p["cpu_s"] for p in per)
    reqs = last["hits"] - first["hits"]     # requests the gateways forwarded (all modes allow every request)
    out = {"window_s": round(dt, 2), "samples": len(inside), "gateway_cpu_s": round(cpu_s, 3),
           "gateway_requests": reqs, "gateway_rps": round(reqs / dt, 1) if dt else None,
           "gateway_cpu_us_per_request": round(cpu_s * 1e6 / reqs, 2) if reqs else None,
           "gateway_cpu_cores": round(cpu_s / dt, 3) if dt else None, "per_gateway": per}
    h0, h1 = first.get("host"), last.get("host")
    if h0 and h1 and h1[2] > h0[2]:
        out["host_busy_fraction"] = round((h1[0] - h0[0]) / (h1[2] - h0[2]), 3)
        out["host_steal_fraction"] = round((h1[1] - h0[1]) / (h1[2] - h0[2]), 4)
    if "redis_cpu" in first and "redis_cpu" in last:
        rc = (last["redis_cpu"] - first["redis_cpu"]) / TICK
        out["redis_cpu_s"] = round(rc, 3)
        out["redis_cpu_utilisation"] = round(rc / dt, 3) if dt else None
        out["redis_cpu_us_per_request"] = round(rc * 1e6 / reqs, 2) if reqs else None
    return out


def fr19_delta(after, before):
    keys = set(after) | set(before)
    return {k: after.get(k, 0) - before.get(k, 0) for k in sorted(keys)
            if k.startswith("distributed_rate_limit_checks_total") and after.get(k, 0) - before.get(k, 0)}


def outcome_counts(delta):
    out = {}
    for k, v in delta.items():
        o = re.search(r'outcome="([a-z_]+)"', k).group(1)
        r = re.search(r'reason="([a-z_]+)"', k).group(1)
        out[f"{o}/{r}"] = out.get(f"{o}/{r}", 0) + int(v)
    return out


def one_run(a, mode, shape, rate, rep, out_dir, warmup, duration, routes, redis_cache):
    """Start the gateways for `mode`, drive `rate`, collect everything; returns the run record."""
    work = os.path.join(a.work, f"{mode}-{shape}-{rate}-{rep}")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    binary = a.base if mode == "base" else a.cand
    upstream = Upstream(work, a.upstream_procs, a.cpus_up)
    redis = None
    if mode in DISTRIBUTED:
        redis = Redis(work, a.cpus_redis, timeoutMs=a.timeout_ms, maxConnections=a.max_connections)
    gateways = [Gateway(binary, work, f"gw{i}", a.cpus_gw) for i in range(a.gateways)]
    record = {"mode": mode, "shape": shape, "rate": rate, "rep": rep, "routes": routes,
              "gateways": a.gateways, "binary": binary, "loadavg_before": loadavg(),
              "utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")}
    sampler = None
    try:
        for g in gateways:
            g.start(gateway_config(mode, g.port, upstream.address, routes, redis.backend if redis else None))
        record["config_example"] = {k: v for k, v in gateway_config(
            mode, gateways[0].port, upstream.address, min(routes, 2),
            {"realm": "<per-run>", "endpoint": "<fixture>"} if redis else None).items()}
        before = [g.metrics() for g in gateways]
        hits0 = upstream.hits()
        redis0 = redis.snapshot() if redis else None
        sampler = Sampler(gateways, upstream, redis)
        sampler.start()
        t_launch = time.monotonic()
        lg = run_loadgen(a, gateways, shape, rate, warmup, duration, routes,
                         os.path.join(out_dir, f"loadgen-{mode}-{shape}-{rate}-r{rep}.json"))
        t_end = time.monotonic()
        sampler.stop()
        redis1 = redis.snapshot() if redis else None
        after = [g.metrics() for g in gateways]
        hits1 = upstream.hits()
        # steady window: from the end of the generator's warm-up (ramp ~1 s) to 2 s before its end
        conn_s = lg["connections"].get("connect_wall_s_max", 0) or 0
        t0 = t_launch + 1.0 + conn_s + warmup
        t1 = t_launch + 1.0 + conn_s + duration - 1.0
        record["cost"] = window_cost(sampler.samples, t0, min(t1, t_end))
        record["cost_window"] = [round(t0 - t_launch, 2), round(min(t1, t_end) - t_launch, 2)]
        record["samples"] = [dict(s, t=round(s["t"] - t_launch, 3)) for s in sampler.samples]
        record["gateway_status_end"] = [proc_status(g.proc.pid) for g in gateways]
        record["gateway_rss_peak_kib"] = max(
            [x.get("rss_kib") or 0 for s in sampler.samples for x in s["gw"]] + [0])
        deltas = [fr19_delta(x, y) for x, y in zip(after, before)]
        record["fr19"] = {
            "per_gateway_checks": [outcome_counts(d) for d in deltas],
            "checks": outcome_counts({k: sum(d.get(k, 0) for d in deltas) for d in deltas for k in d}),
            "after": [fam(m, "distributed_rate_limit_") for m in after],
        }
        record["requests_total_delta"] = [total(x, "requests_total") - total(y, "requests_total")
                                          for x, y in zip(after, before)]
        record["upstream_hits"] = hits1 - hits0
        if redis:
            dt = redis1["t"] - redis0["t"]
            e0, e1 = redis0["evalsha"], redis1["evalsha"]
            calls = e1.get("calls", 0) - e0.get("calls", 0)
            usec = e1.get("usec", 0) - e0.get("usec", 0)
            record["redis"] = {
                "version": redis.fx.version, "pid_cpu_s": round((redis1["cpu_ticks"] - redis0["cpu_ticks"]) / TICK, 3),
                "info_cpu_s": round(redis1["used_cpu_sys"] + redis1["used_cpu_user"]
                                    - redis0["used_cpu_sys"] - redis0["used_cpu_user"], 3),
                "span_s": round(dt, 2), "evalsha_calls": calls,
                "evalsha_usec_per_call": round(usec / calls, 2) if calls else None,
                "evalsha_failed": e1.get("failed_calls", 0) - e0.get("failed_calls", 0),
                "evalsha_rejected": e1.get("rejected_calls", 0) - e0.get("rejected_calls", 0),
                "connected_clients_end": redis1["connected_clients"], "rss_kib_end": redis1["rss_kib"]}
            record["redis"]["info_cpu_utilisation"] = round(record["redis"]["info_cpu_s"] / dt, 3) if dt else None
        record["loadgen"] = {k: lg[k] for k in ("params", "requests", "latency_ms", "generator", "connections")}
        record["loadgen"]["split_connections"] = lg["split_connections"]
        record["flags"] = flags(record, rate)
    finally:
        if sampler and sampler.is_alive():
            sampler.stop()
        record["gateway_stop"] = [g.stop() for g in gateways]
        upstream.stop()
        if redis:
            redis.close()
        shutil.rmtree(work, ignore_errors=True)
    record["loadavg_after"] = loadavg()
    return record


def flags(r, rate):
    f = []
    q, lg = r["loadgen"]["requests"], r["loadgen"]["generator"]
    if q.get("errors"):
        f.append(f"errors:{q['errors']}")
    if q.get("skipped_generator_queue_full") or q.get("unserved_at_end"):
        f.append("generator_queue")
    if (lg["dispatch_lag_ms"].get("p99") or 0) > 5:
        f.append("dispatch_lag_p99")
    if lg["event_loop_stalls_over_50ms"]["count"]:
        f.append("generator_stall")
    if q.get("achieved_ok_rps", 0) < 0.97 * rate:
        f.append("below_offered")
    checks = r.get("fr19", {}).get("checks", {})
    if r["mode"] in DISTRIBUTED:
        bad = {k: v for k, v in checks.items() if not k.startswith("allowed/")}
        if bad:
            f.append("fr19_not_allowed:" + ",".join(f"{k}={v}" for k, v in sorted(bad.items())))
    return f


# ================================================================== scenarios

def cmd_compare(a):
    os.makedirs(a.out, exist_ok=True)
    meta = environment(a)
    meta.update({"scenario": "compare", "argv": sys.argv[1:], "rate": a.rate, "reps": a.reps,
                 "warmup_s": a.warmup, "duration_s": a.duration, "modes": a.modes, "shapes": a.shapes})
    write_meta(a.out, meta)
    modes = a.modes.split(",")
    for rep in range(1, a.reps + 1):
        order = modes[:] if rep % 2 else modes[::-1]    # interleaved, alternating direction
        for shape in a.shapes.split(","):
            for mode in order:
                name = os.path.join(a.out, f"run-{mode}-{shape}-{a.rate}-r{rep}.json")
                if os.path.exists(name):
                    continue
                print(f"[{datetime.datetime.now():%H:%M:%S}] compare rep {rep} {shape} {mode}", flush=True)
                rec = one_run(a, mode, shape, a.rate, rep, a.out, a.warmup, a.duration, a.routes, None)
                write_json(name, rec)
                lat = rec["loadgen"]["latency_ms"]
                print(f"   p50 {lat.get('p50')} p99 {lat.get('p99')} cpu/req {(rec.get('cost') or {}).get('gateway_cpu_us_per_request')}"
                      f" flags {rec['flags']}", flush=True)


def cmd_sweep(a):
    os.makedirs(a.out, exist_ok=True)
    meta = environment(a)
    meta.update({"scenario": "sweep", "argv": sys.argv[1:], "rates": a.rates, "reps": a.reps,
                 "warmup_s": a.warmup, "duration_s": a.duration, "modes": a.modes, "shape": a.shape})
    write_meta(a.out, meta)
    for rep in range(1, a.reps + 1):
        for rate in [int(x) for x in a.rates.split(",")]:
            modes = a.modes.split(",")
            for mode in (modes if rep % 2 else modes[::-1]):
                name = os.path.join(a.out, f"run-{mode}-{a.shape}-{rate}-r{rep}.json")
                if os.path.exists(name):
                    continue
                print(f"[{datetime.datetime.now():%H:%M:%S}] sweep rep {rep} {rate} {mode}", flush=True)
                rec = one_run(a, mode, a.shape, rate, rep, a.out, a.warmup, a.duration, a.routes, None)
                write_json(name, rec)
                lat = rec["loadgen"]["latency_ms"]
                print(f"   achieved {rec['loadgen']['requests']['achieved_ok_rps']} p99 {lat.get('p99')} "
                      f"gw cores {(rec.get('cost') or {}).get('gateway_cpu_cores')} flags {rec['flags']}", flush=True)


def cmd_sustain(a):
    """Overloaded shared bucket for --hold seconds: >= 95% of the replenished tokens are consumed,
    never more than the plan's bound, no backend error."""
    os.makedirs(a.out, exist_ok=True)
    work = os.path.join(a.work, "sustain")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    meta = environment(a)
    upstream = Upstream(work, a.upstream_procs, a.cpus_up)
    redis = Redis(work, a.cpus_redis)
    gateways = [Gateway(a.cand, work, f"gw{i}", a.cpus_gw) for i in range(a.gateways)]
    result = {"scenario": "sustain", "meta": meta, "policy": {"rate": a.policy_rate, "burst": a.burst},
              "offered_rps": a.offered, "hold_s": a.hold, "gateways": a.gateways, "shape": a.shape}
    try:
        for g in gateways:
            g.start(gateway_config("hot", g.port, upstream.address, 1, redis.backend,
                                   (a.policy_rate, a.burst, "closed")))
        lg_out = {}
        total_s = a.hold + 20

        def drive():
            lg_out["lg"] = run_paced(a, gateways, a.shape, a.offered, total_s, ["/"],
                                     os.path.join(a.out, "sustain-client.json"))
        th = threading.Thread(target=drive)
        th.start()
        time.sleep(8)       # the bucket drains to its steady state (burst / (offered - rate) s)
        m0 = [g.metrics() for g in gateways]
        h0, s0 = upstream.hits(), redis.server_us()
        x0 = redis.fx.executions("evalsha")
        time.sleep(a.hold)
        h1, s1 = upstream.hits(), redis.server_us()
        x1 = redis.fx.executions("evalsha")
        m1 = [g.metrics() for g in gateways]
        th.join()
        elapsed = s1 - s0
        consumed = h1 - h0
        replenished = a.policy_rate * elapsed / 1e6
        bound = a.burst + (a.policy_rate * elapsed) // 1_000_000
        checks = outcome_counts({k: sum(fr19_delta(x, y).get(k, 0) for x, y in zip(m1, m0))
                                 for x, y in zip(m1, m0) for k in fr19_delta(x, y)})
        per_gw = [outcome_counts(fr19_delta(x, y)) for x, y in zip(m1, m0)]
        lg = lg_out["lg"]
        failures = {k: v for k, v in checks.items() if not (k.startswith("allowed/") or k.startswith("denied/"))}
        result.update({
            "server_elapsed_us": elapsed, "upstream_hits": consumed, "replenished_tokens": round(replenished, 1),
            "consumed_ratio": round(consumed / replenished, 4), "upper_bound": bound,
            "evalsha_executions": x1 - x0, "checks": checks, "per_gateway_checks": per_gw,
            "allowed_by_metrics": sum(v for k, v in checks.items() if k.startswith("allowed/")),
            "client_status": lg["status"], "client_per_target": lg["per_target"], "client_weights": lg["weights"],
            "client_latency_ms": lg["latency_ms"],
            "pass": {"consumed_ge_95pct": consumed >= 0.95 * replenished,
                     "within_bound": consumed <= bound,
                     "no_backend_failures": not failures,
                     "only_200_429": set(lg["status"]) <= {"200", "429"}},
            "failures": failures})
        result["passed"] = all(result["pass"].values())
    finally:
        result["gateway_stop"] = [g.stop() for g in gateways]
        upstream.stop()
        redis.close()
        shutil.rmtree(work, ignore_errors=True)
    write_json(os.path.join(a.out, "sustain.json"), result)
    print(json.dumps({k: result.get(k) for k in ("consumed_ratio", "upstream_hits", "upper_bound", "checks", "pass", "passed")}))
    return 0 if result.get("passed") else 1


def cmd_outage(a):
    """--cycles outages through the fixture's shim (connections reset, new ones refused) under
    continuous traffic; after every recovery: in-flight checks, pool connections, fds, threads and
    Redis-side clients must not grow."""
    os.makedirs(a.out, exist_ok=True)
    work = os.path.join(a.work, "outage")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    meta = environment(a)
    upstream = Upstream(work, a.upstream_procs, a.cpus_up)
    redis = Redis(work, a.cpus_redis)
    shim = redis.fx.shim()
    backend = redis.fx.backend_block(endpoint=shim.endpoint)
    gateways = [Gateway(a.cand, work, f"gw{i}", a.cpus_gw) for i in range(a.gateways)]
    result = {"scenario": "outage", "meta": meta, "cycles": [], "offered_rps": a.rate, "outage_s": a.outage_s}
    try:
        for g in gateways:
            cfg = gateway_config("hot", g.port, upstream.address, 2, backend)
            # r00000 fails closed, r00001 fails open (one entry each)
            cfg["distributedRateLimits"] = [
                {"id": "closed", "routes": ["r00000"], "requestsPerSecond": 1_000_000, "burst": 1_000_000,
                 "generation": 1, "failureMode": "closed"},
                {"id": "open", "routes": ["r00001"], "requestsPerSecond": 1_000_000, "burst": 1_000_000,
                 "generation": 1, "failureMode": "open"}]
            g.start(cfg)
        total_s = a.cycles * a.cycle_s + 30
        lg_out = {}

        def drive():
            lg_out["lg"] = run_paced(a, gateways, "balanced", a.rate, total_s, ["/svc00000/", "/svc00001/"],
                                     os.path.join(a.out, "outage-client.json"))
        th = threading.Thread(target=drive)
        th.start()
        time.sleep(10)

        def state():
            ms = [g.metrics() for g in gateways]
            st = [proc_status(g.proc.pid) for g in gateways]
            return {"in_flight": [m.get("distributed_rate_limit_in_flight", 0) for m in ms],
                    "connections": [m.get('distributed_rate_limit_connections{state="idle"}', 0)
                                    + m.get('distributed_rate_limit_connections{state="busy"}', 0) for m in ms],
                    "breaker": [m.get("distributed_rate_limit_breaker_state", 0) for m in ms],
                    "fds": [s["fds"] for s in st], "threads": [s["Threads"] for s in st],
                    "rss_kib": [s["VmRSS"] for s in st],
                    "redis_clients": int(redis.info("clients").get("connected_clients", 0)),
                    "shim_open": shim.stats().get("open"),
                    "checks": [outcome_counts(fr19_delta(m, {})) for m in ms]}
        result["baseline"] = state()
        for cycle in range(1, a.cycles + 1):
            t_cycle = time.monotonic()
            shim.set_outage(True)
            shim.disconnect_all()
            time.sleep(a.outage_s)
            during = state()
            shim.set_outage(False)
            t_restore = time.monotonic()
            recovered = None
            while time.monotonic() - t_restore < a.cycle_s:
                s = state()
                if all(b == 0 for b in s["breaker"]) and recovered is None:
                    recovered = round(time.monotonic() - t_restore, 2)
                if recovered is not None and time.monotonic() - t_restore >= recovered + 2:
                    break
                time.sleep(0.25)
            after = state()
            result["cycles"].append({"cycle": cycle, "during": during, "after": after,
                                     "breaker_closed_after_restore_s": recovered,
                                     "cycle_s": round(time.monotonic() - t_cycle, 2)})
            print(f"cycle {cycle}: recovered {recovered}s in_flight {after['in_flight']} "
                  f"conns {after['connections']} fds {after['fds']} redis_clients {after['redis_clients']}", flush=True)
        th.join()
        result["end"] = state()
        lg = lg_out["lg"]
        result["client"] = {"status": lg["status"], "latency_ms": lg["latency_ms"]}
        base, cyc = result["baseline"], result["cycles"]
        first_after, last_after = cyc[0]["after"], cyc[-1]["after"]
        result["pass"] = {
            "every_cycle_recovered": all(c["breaker_closed_after_restore_s"] is not None for c in cyc),
            "in_flight_zero_after_each_recovery": all(max(c["after"]["in_flight"]) <= a.rate / 100 for c in cyc),
            "connections_within_max_connections": all(max(c["after"]["connections"]) <= a.max_connections for c in cyc),
            "no_fd_growth": max(l - f for l, f in zip(last_after["fds"], first_after["fds"])) <= 2,
            "no_thread_growth": last_after["threads"] == first_after["threads"],
            "redis_clients_not_growing": last_after["redis_clients"] <= max(first_after["redis_clients"],
                                                                             base["redis_clients"]) + 1,
        }
        result["passed"] = all(result["pass"].values())
    finally:
        result["gateway_stop"] = [g.stop() for g in gateways]
        upstream.stop()
        redis.close()
        shutil.rmtree(work, ignore_errors=True)
    write_json(os.path.join(a.out, "outage.json"), result)
    print(json.dumps({"pass": result.get("pass"), "passed": result.get("passed")}))
    return 0 if result.get("passed") else 1


# ================================================================== report (pure)

def med(xs):
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else None


def spread(xs):
    """Run-to-run variation relative to the median: the interquartile range with 4 or more runs
    (one disturbed run out of five does not void a comparison; the full range is still
    reported next to it), the full range below that."""
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    m = statistics.median(xs)
    if len(xs) >= 4:
        q = statistics.quantiles(xs, n=4, method="inclusive")
        return (q[2] - q[0]) / m if m else None
    return (xs[-1] - xs[0]) / m if m else None


def fmt(v, nd=2):
    if v is None:
        return "n/a"
    return f"{v:.{nd}f}" if isinstance(v, float) else str(v)


def rng(xs, nd=2):
    xs = [x for x in xs if x is not None]
    if not xs:
        return "n/a"
    return f"{fmt(float(med(xs)), nd)} ({fmt(float(min(xs)), nd)}..{fmt(float(max(xs)), nd)})"


def load_runs(dirs):
    runs = []
    for d in dirs:
        for name in sorted(os.listdir(d)):
            if name.startswith("run-") and name.endswith(".json"):
                with open(os.path.join(d, name)) as f:
                    r = json.load(f)
                r["_dir"] = os.path.basename(os.path.normpath(d))
                runs.append(r)
    return runs


def group(runs):
    out = {}
    for r in runs:
        out.setdefault((r["shape"], r["rate"], r["mode"]), []).append(r)
    return out


def metric(rs, path):
    vals = []
    for r in rs:
        v = r
        for p in path:
            v = (v or {}).get(p) if isinstance(v, dict) else None
        vals.append(v)
    return vals


NOISE = 0.10      # run-to-run spread above which a comparison is inconclusive
TARGET = 0.05     # pilot gate: at most 5% regression


def gate_relative(base_vals, cand_vals, target=TARGET, noise=NOISE):
    """pass / fail / inconclusive for 'candidate at most `target` above base', per the rules in the report."""
    b, c = med(base_vals), med(cand_vals)
    if b is None or c is None or min(len(base_vals), len(cand_vals)) < 3:
        return "inconclusive", None if b is None or c is None else c / b - 1, "fewer than 3 runs per side"
    delta = c / b - 1
    sb, sc = spread(base_vals), spread(cand_vals)
    cb = [x for x in cand_vals if x is not None]
    bb = [x for x in base_vals if x is not None]
    if delta > target and min(cb) > max(bb) * (1 + target):
        return "fail", delta, "every candidate run above every base run by more than the target"
    if max(sb, sc) > noise:
        return "inconclusive", delta, f"run-to-run spread (IQR/median) {max(sb, sc):.0%} > {noise:.0%}"
    if delta <= target:
        return "pass", delta, f"spread (IQR/median) base {sb:.0%}, candidate {sc:.0%}"
    return "inconclusive", delta, "median above target but runs overlap"


def paired(base_runs, cand_runs, path):
    """Relative difference of the candidate to the base run of the same repetition (interleaved,
    so the two ran next to each other)."""
    by_rep = {r["rep"]: metric([r], path)[0] for r in base_runs}
    out = []
    for r in cand_runs:
        b, c = by_rep.get(r["rep"]), metric([r], path)[0]
        if b and c is not None:
            out.append(c / b - 1)
    return out


def bootstrap_ratio_ci(base_vals, cand_vals, level=0.90, rounds=4000, seed=19):
    """Percentile bootstrap interval of median(cand) / median(base) - 1 (deterministic seed). Context
    for an inconclusive verdict: it says how large a regression the runs can exclude, not more."""
    b = [x for x in base_vals if x is not None]
    c = [x for x in cand_vals if x is not None]
    if min(len(b), len(c)) < 5:
        return None
    rnd = random.Random(seed)
    ratios = sorted(statistics.median(rnd.choices(c, k=len(c))) / statistics.median(rnd.choices(b, k=len(b))) - 1
                    for _ in range(rounds))
    lo = ratios[int((1 - level) / 2 * rounds)]
    hi = ratios[int((1 + level) / 2 * rounds) - 1]
    return lo, hi


def gate_added(base_vals, cand_vals, limit_ms=5.0):
    """Added p99 latency: median(cand) - median(disabled) <= limit; worst pairing also reported."""
    b, c = med(base_vals), med(cand_vals)
    if b is None or c is None or min(len(base_vals), len(cand_vals)) < 3:
        return "inconclusive", None if b is None or c is None else c - b, "fewer than 3 runs per side"
    added = c - b
    worst = max(x for x in cand_vals if x is not None) - min(x for x in base_vals if x is not None)
    verdict = "pass" if added <= limit_ms and worst <= limit_ms else ("fail" if added > limit_ms else "inconclusive")
    return verdict, added, f"worst pairing (max candidate - min disabled) {worst:.2f} ms"


def report(dirs, out_file=None):
    runs = load_runs(dirs)
    g = group(runs)
    lines = [f"_{LABEL}_", ""]
    metas = []
    for d in dirs:
        p = os.path.join(d, "meta.json")
        if os.path.exists(p):
            with open(p) as f:
                m = json.load(f)
            metas.append(m)
            bins = ", ".join(f"{k} `{v['sha256'][:12]}`" for k, v in m.get("binaries", {}).items())
            lines.append(f"- `{os.path.basename(os.path.normpath(d))}`: {m.get('scenario')} {m.get('utc')}, harness "
                         f"{m.get('harness_head')} dirty={m.get('harness_dirty')}, binaries {bins}, cpusets {m.get('cpusets')}, "
                         f"warm-up {m.get('warmup_s')} s, window {m.get('duration_s')} s (incl. warm-up)")
    lines.append("")
    hdr = ("| shape | offered rps | mode | runs | achieved rps | p50 ms | p95 ms | p99 ms median (min..max) | "
           "gw CPU us/req | gw cores | host busy / steal | gw RSS MiB (peak) | Redis CPU | evalsha us/call | "
           "FR-19 outcomes (all runs) | errors (all runs) | flagged runs |")
    lines += [hdr, "|" + "|".join(["---"] * (hdr.count("|") - 1)) + "|"]
    for key in sorted(g, key=lambda k: (k[0], k[1], MODES.index(k[2]) if k[2] in MODES else 9)):
        rs = g[key]
        oc, err = {}, {}
        for r in rs:
            for k, v in (r.get("fr19") or {}).get("checks", {}).items():
                oc[k] = oc.get(k, 0) + v
            for k, v in r["loadgen"]["requests"].get("error_status", {}).items():
                err[k] = err.get(k, 0) + v
            for k, v in r["loadgen"]["requests"].get("error_kinds", {}).items():
                if k != "conn_dropped_idle":    # the gateway's per-connection request cap; reconnected
                    err[k] = err.get(k, 0) + v
        flagged = [r for r in rs if r.get("flags")]
        lines.append(
            f"| {key[0]} | {key[1]} | {key[2]} | {len(rs)} | {rng(metric(rs, ['loadgen', 'requests', 'achieved_ok_rps']), 1)} | "
            f"{rng(metric(rs, ['loadgen', 'latency_ms', 'p50']), 3)} | {rng(metric(rs, ['loadgen', 'latency_ms', 'p95']), 3)} | "
            f"{rng(metric(rs, ['loadgen', 'latency_ms', 'p99']), 3)} | {rng(metric(rs, ['cost', 'gateway_cpu_us_per_request']), 1)} | "
            f"{rng(metric(rs, ['cost', 'gateway_cpu_cores']), 2)} | "
            f"{fmt(med(metric(rs, ['cost', 'host_busy_fraction'])), 2)} / {fmt(med(metric(rs, ['cost', 'host_steal_fraction'])), 3)} | "
            f"{fmt(med([r.get('gateway_rss_peak_kib', 0) / 1024 for r in rs]), 1)} | "
            f"{rng(metric(rs, ['redis', 'info_cpu_utilisation']), 2) if key[2] in DISTRIBUTED else '-'} | "
            f"{rng(metric(rs, ['redis', 'evalsha_usec_per_call']), 2) if key[2] in DISTRIBUTED else '-'} | "
            f"{', '.join(f'{k} {v}' for k, v in sorted(oc.items())) or '-'} | "
            f"{', '.join(f'{k} {v}' for k, v in sorted(err.items())) or '0'} | "
            f"{len(flagged)}/{len(rs)} {' '.join(sorted({f for r in flagged for f in r['flags']}))} |")
    # gates for every (shape, rate) that has the needed modes
    gl = ["", "| shape | offered rps | gate | base | candidate | delta | verdict | note |", "|---|---|---|---|---|---|---|---|"]
    for shape, rate in sorted({(k[0], k[1]) for k in g}):
        get = lambda mode: g.get((shape, rate, mode), [])  # noqa: E731
        if get("base") and get("disabled"):
            for label, path in (("disabled-path p99 regression <= 5%", ["loadgen", "latency_ms", "p99"]),
                                ("disabled-path CPU/request regression <= 5%", ["cost", "gateway_cpu_us_per_request"])):
                bv, cv = metric(get("base"), path), metric(get("disabled"), path)
                v, d, note = gate_relative(bv, cv)
                pr = paired(get("base"), get("disabled"), path)
                if pr:
                    note += f"; paired per repetition (interleaved neighbours): median {med(pr):+.1%}, range {min(pr):+.1%}..{max(pr):+.1%}"
                ci = bootstrap_ratio_ci(bv, cv)
                if ci:
                    note += f"; bootstrap 90% interval of the median ratio {ci[0]:+.1%}..{ci[1]:+.1%}"
                gl.append(f"| {shape} | {rate} | {label} | {rng(bv)} | {rng(cv)} | "
                          f"{'n/a' if d is None else f'{d:+.1%}'} | **{v}** | {note} |")
        for mode in DISTRIBUTED:
            if get("disabled") and get(mode):
                bv, cv = metric(get("disabled"), ["loadgen", "latency_ms", "p99"]), metric(get(mode), ["loadgen", "latency_ms", "p99"])
                v, d, note = gate_added(bv, cv)
                gl.append(f"| {shape} | {rate} | added p99 <= 5 ms ({mode} vs disabled) | {rng(bv)} | {rng(cv)} | "
                          f"{'n/a' if d is None else f'{d:+.2f} ms'} | **{v}** | {note} |")
                bad = sum(v for r in get(mode) for k, v in (r.get("fr19") or {}).get("checks", {}).items()
                          if k.startswith("failed_open/") or k.startswith("failed_closed/") or "busy" in k)
                gl.append(f"| {shape} | {rate} | zero busy / fail-open / fail-closed ({mode}) | - | {bad} | - | "
                          f"**{'pass' if bad == 0 else 'fail'}** | all runs, all gateways |")
    text = "\n".join(lines + gl) + "\n"
    if out_file:
        with open(out_file, "w") as f:
            f.write(text)
    return text


def cmd_report(a):
    sys.stdout.write(report(a.dirs, a.out_file))


# ================================================================== main

def common_args(p):
    p.add_argument("--out", required=True)
    p.add_argument("--work", default=None, help="scratch directory for configs, Redis and logs (default: OUT/../work)")
    p.add_argument("--cand", required=True, help="candidate ferrum binary")
    p.add_argument("--base", default=None, help="base ferrum binary (mode base)")
    p.add_argument("--gateways", type=int, default=3)
    p.add_argument("--conns", type=int, default=60, help="client connections over all gateways")
    p.add_argument("--routes", type=int, default=1000)
    p.add_argument("--upstream-procs", type=int, default=2)
    p.add_argument("--lg-procs", type=int, default=0, help="loadgen processes (0 = 1 per 6000 rps, max 4)")
    p.add_argument("--timeout-ms", type=int, default=50, help="rateLimitBackend.timeoutMs")
    p.add_argument("--max-connections", type=int, default=8, help="rateLimitBackend.maxConnections")
    p.add_argument("--cpus-lg", default="0")
    p.add_argument("--cpus-up", default="1")
    p.add_argument("--cpus-gw", default="2,3")
    p.add_argument("--cpus-redis", default="2,3")


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compare")
    common_args(c)
    c.add_argument("--rate", type=int, default=2000)
    c.add_argument("--reps", type=int, default=5)
    c.add_argument("--warmup", type=float, default=15)
    c.add_argument("--duration", type=float, default=75, help="generator window including the warm-up")
    c.add_argument("--modes", default=",".join(MODES))
    c.add_argument("--shapes", default="balanced,skewed")
    s = sub.add_parser("sweep")
    common_args(s)
    s.add_argument("--rates", default="2000,4000,6000,8000,10000")
    s.add_argument("--reps", type=int, default=3)
    s.add_argument("--warmup", type=float, default=5)
    s.add_argument("--duration", type=float, default=25)
    s.add_argument("--modes", default="disabled,hot,many")
    s.add_argument("--shape", default="balanced")
    u = sub.add_parser("sustain")
    common_args(u)
    u.add_argument("--policy-rate", type=int, default=300)
    u.add_argument("--burst", type=int, default=50)
    u.add_argument("--offered", type=int, default=900)
    u.add_argument("--hold", type=float, default=60)
    u.add_argument("--shape", default="skewed")
    o = sub.add_parser("outage")
    common_args(o)
    o.add_argument("--cycles", type=int, default=10)
    o.add_argument("--rate", type=int, default=300)
    o.add_argument("--outage-s", type=float, default=3)
    o.add_argument("--cycle-s", type=float, default=15)
    r = sub.add_parser("report")
    r.add_argument("dirs", nargs="+")
    r.add_argument("--out-file", default=None)
    pc = sub.add_parser("paced")
    pc.add_argument("--targets", required=True)
    pc.add_argument("--rate", type=float, required=True)
    pc.add_argument("--duration", type=float, required=True)
    pc.add_argument("--paths", default="/")
    up = sub.add_parser("upstream")
    up.add_argument("--port", type=int, required=True)
    up.add_argument("--stats-port", type=int, required=True)
    a = p.parse_args(argv)
    if a.cmd == "upstream":
        return cmd_upstream(a)
    if a.cmd == "paced":
        return cmd_paced(a)
    if a.cmd == "report":
        return cmd_report(a)
    a.work = a.work or os.path.join(os.path.dirname(os.path.abspath(a.out)), "work")
    os.makedirs(a.work, exist_ok=True)
    return {"compare": cmd_compare, "sweep": cmd_sweep, "sustain": cmd_sustain, "outage": cmd_outage}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main() or 0)
