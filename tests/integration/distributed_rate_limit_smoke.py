#!/usr/bin/env python3
"""FR-19 (RL-09): the distributed rate-limit contract through real processes.

Runs independent `ferrum run` processes against the RL-08 TLS Redis fixture
(`redis_fixture.py`) and counting upstreams, and exercises acceptance matrix A-E of
docs/distributed-rate-limiting-plan.md:

  A  shared budget: four processes, one target (1/s, burst 8), a barrier, balanced and skewed
     waves bracketed with Redis `TIME`; exact counts in less than one second, then refill.
  B  ordering: every early exit makes no store call, every eligible primary request exactly
     one (retries with several upstream attempts, mirror, SSE, WebSocket included).
  C  isolation: tenants with the same policy id, a granted upstream, forged tenant headers, two
     Gateways and two realms on one Redis; unbound traffic and the admin API never reach Redis.
  D  failure and recovery through the fault shim: reply delay beyond the check budget and beyond
     the route deadline, drop after commit and before write, bad reply, malformed and conflicting
     state, ACL revocation, wrong CA, wrong password, pool saturation, outage cycles.
  E  revisions: exhaustion survives SIGHUP, admin apply and restart; generation bump, guard
     rejections, a stale writer, roll forward, interrupted requests.

Each Redis-side count is read from Redis (`INFO commandstats`), each upstream hit from the
upstream itself, independently of the HTTP status the client saw. Real-time cases apply the plan's
bound `allows <= burst + floor(rate * elapsed_us / 1_000_000)` with server timestamps and a lower
bound, so a reject-everything bug fails too.

Usage (stdlib only, Python 3.10+, `redis-server` from $FERRUM_REDIS_SERVER or PATH):

  python3 -B tests/integration/distributed_rate_limit_smoke.py target/debug/ferrum
      [--cases A,B,C,D,E] [--evidence FILE] [--work-dir DIR] [--keep]

Exit status: 0 when every selected case passed; 1 when a case failed (case A: three inconclusive
waves count as a failure) or no case ran; 2 for usage errors. Evidence (per-process attempts and
outcomes, aggregates, Redis executions, server elapsed time, recovery times) is written as JSON to
--evidence (default: a new file in the system temp directory); its path is printed at the end.
Neither credentials nor Redis keys are printed or recorded; the run fails if one reaches the
output, the evidence or a gateway log.

Not exercised here (reasons in the evidence): gRPC streaming (no HTTP/2 client or server in the
Python standard library; one debit per call is pinned by RL-05's counting-fake tests) and a Redis
process restart (the fixture's outage switch stands in for it: state is not persisted anyway).
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback

sys.path.insert(0, str(Path(__file__).resolve().parent))
from redis_fixture import APP_COMMANDS, APP_USER, KEY_PREFIX, RedisFixture, bucket_key  # noqa: E402
import redis_fixture  # noqa: E402
from tenant_common import (  # noqa: E402
    PLATFORM_TOKEN, api, platform_config, put_platform, put_slice, slice_for,
    tenant_entry,
)
from tenant_common import route as tenant_route  # noqa: E402
from tenant_common import upstream as tenant_upstream  # noqa: E402

HOST = "127.0.0.1"
SCHEMA = "ferrum-rl09-evidence/1"
CASES = ("A", "B", "C", "D", "E")
A_ATTEMPTS = 3
JWT_ISSUER = "https://issuer.rl09.test/"
JWT_AUDIENCE = "rl09"
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

_OUTPUT = []          # everything this script printed, scanned for secrets at the end
_SECRETS = set()      # credential values that must never appear anywhere
_KEYS = set()         # Redis keys (and their hashes) that must never appear anywhere


def say(text):
    _OUTPUT.append(text)
    print(text, flush=True)


class Inconclusive(Exception):
    """A real-time precondition did not hold (case A: the wave took one second or more)."""


def check(condition, name, detail=None):
    """Fail the case with `name` (and a detail without secrets) unless `condition` holds."""
    if not condition:
        raise AssertionError(f"{name}: {detail!r}" if detail is not None else name)
    say(f"  ok   {name}")


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


def wait_until(predicate, what, timeout=10.0, interval=0.05):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = predicate()
        if last:
            return last
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {what} (last: {last!r})")


def bound(burst, rate, elapsed_us):
    """Plan: the most a bucket that started full may admit within `elapsed_us`."""
    return burst + (rate * max(0, elapsed_us)) // 1_000_000


# ------------------------------------------------------------------ HTTP client

class Response:
    def __init__(self, status=0, headers=None, body=b"", error=None, seconds=0.0):
        self.status = status
        self.headers = headers or {}
        self.body = body
        self.error = error
        self.seconds = seconds

    @property
    def retry_after(self):
        return self.headers.get("retry-after")

    def record(self, **extra):
        out = {"status": self.status, "ms": round(self.seconds * 1000, 1)}
        if self.retry_after is not None:
            out["retryAfter"] = self.retry_after
        if self.error:
            out["error"] = self.error
        out.update(extra)
        return out


def encode_request(method, path, host="localhost", headers=None, body=None):
    lines = [f"{method} {path} HTTP/1.1", f"Host: {host}", "Connection: close"]
    for name, value in (headers or {}).items():
        lines.append(f"{name}: {value}")
    body = body or b""
    if body or method in ("POST", "PUT"):
        lines.append(f"Content-Length: {len(body)}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


def read_response(sock, started):
    data = bytearray()
    try:
        while chunk := sock.recv(65536):
            data += chunk
    except OSError as error:
        if not data:
            return Response(error=type(error).__name__, seconds=time.monotonic() - started)
    head, _, body = bytes(data).partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return Response(error="no response" if not data else "bad response",
                        seconds=time.monotonic() - started)
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return Response(status, headers, body, seconds=time.monotonic() - started)


def http(port, path, *, method="GET", host="localhost", headers=None, body=None, timeout=10):
    """One request on a fresh connection, read to EOF. Transport errors give status 0."""
    started = time.monotonic()
    try:
        with socket.create_connection((HOST, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(encode_request(method, path, host, headers, body))
            return read_response(sock, started)
    except OSError as error:
        return Response(error=type(error).__name__, seconds=time.monotonic() - started)


def jwt_hs256(secret, **claims):
    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
    body = {"iss": JWT_ISSUER, "aud": JWT_AUDIENCE, "exp": int(time.time()) + 300, "sub": "u1"}
    body.update(claims)
    signing = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + "." + b64(
        json.dumps(body).encode())
    signature = hmac.new(secret.encode(), signing.encode(), hashlib.sha256).digest()
    return f"{signing}.{b64(signature)}"


# ------------------------------------------------------------------ counting upstream

class UpstreamHandler(BaseHTTPRequestHandler):
    """Counts every request it reads, whatever it answers.

    Paths: `.../fail...` answers 500, `.../sse...` streams five events 100 ms apart, `.../hold...`
    waits for `release`, a WebSocket upgrade answers 101 and echoes bytes, anything else 200."""

    protocol_version = "HTTP/1.1"

    def setup(self):
        super().setup()
        self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def handle(self):
        try:
            super().handle()
        except OSError:
            pass

    def _count(self):
        self.server.count(self.path.split("?", 1)[0])

    def do_GET(self):
        self._count()
        if self.headers.get("Upgrade", "").lower() == "websocket":
            return self._websocket()
        if "/sse" in self.path:
            return self._sse()
        if "/hold" in self.path:
            self.server.release.wait(timeout=10)
        status = 500 if "/fail" in self.path else 200
        body = self.server.name.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.do_GET()

    def _sse(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for index in range(5):
            if index:
                time.sleep(0.1)
            event = f"data: {index}\n\n".encode()
            self.wfile.write(b"%x\r\n%s\r\n" % (len(event), event))
            self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")
        self.wfile.flush()

    def _websocket(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True
        sock = self.connection
        sock.settimeout(5)
        try:
            while data := sock.recv(4096):
                sock.sendall(data)
        except OSError:
            pass

    def log_message(self, *_):
        pass


class Upstream(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, name):
        super().__init__((HOST, 0), UpstreamHandler)
        self.name = name
        self.release = threading.Event()
        self._lock = threading.Lock()
        self._hits = {}
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()

    @property
    def address(self):
        return f"{HOST}:{self.server_port}"

    def count(self, path):
        with self._lock:
            self._hits[path] = self._hits.get(path, 0) + 1

    def hits(self, prefix=""):
        with self._lock:
            return sum(n for path, n in self._hits.items() if path.startswith(prefix))

    def handle_error(self, *_):
        pass

    def stop(self):
        self.release.set()
        self.shutdown()
        self.server_close()


# ------------------------------------------------------------------ configuration

def rt(ident, prefix=None, upstream="app", **extra):
    route = {"id": ident, "listener": "http", "host": "localhost",
             "pathPrefix": prefix or f"/{ident}", "upstream": upstream}
    route.update(extra)
    return route


def dl(ident, routes, rate, burst, generation=1, mode="closed", **extra):
    entry = {"id": ident, "routes": list(routes), "requestsPerSecond": rate, "burst": burst,
             "generation": generation, "failureMode": mode}
    entry.update(extra)
    return entry


def tl(ident, owner, rate, burst, generation=1, mode="closed"):
    """A `kind: tenant` entry: every route of `owner` spends one bucket."""
    return {"id": ident, "kind": "tenant", "owner": owner, "requestsPerSecond": rate,
            "burst": burst, "generation": generation, "failureMode": mode}


def gateway_config(port, upstreams, routes, *, backend=None, limits=(), **extra):
    config = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{port}", "protocol": "http"}],
        "routes": list(routes),
        "upstreams": [{"id": name, "endpoints": [{"address": up.address, "weight": 1}]}
                      for name, up in upstreams.items()],
    }
    if backend is not None:
        config["rateLimitBackend"] = backend
    if limits:
        config["distributedRateLimits"] = list(limits)
    config.update(extra)
    return config


def write_json(path, value):
    staging = path.with_suffix(".next")
    staging.write_text(json.dumps(value))
    staging.replace(path)


def write_secret(path, value):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w") as handle:
        handle.write(value)
    os.chmod(path, 0o600)


# ------------------------------------------------------------------ metrics

SERIES = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*(?:\{[^}]*\})?) (\S+)$")


def parse_metrics(text):
    out = {}
    for line in text.splitlines():
        match = SERIES.match(line)
        if match:
            try:
                out[match.group(1)] = float(match.group(2))
            except ValueError:
                pass
    return out


def checks(metrics, outcome=None, reason=None, kind="route"):
    """Sum of distributed_rate_limit_checks_total over the matching series."""
    total = 0.0
    for series, value in metrics.items():
        if not series.startswith("distributed_rate_limit_checks_total{"):
            continue
        if kind and f'kind="{kind}"' not in series:
            continue
        if outcome and f'outcome="{outcome}"' not in series:
            continue
        if reason and f'reason="{reason}"' not in series:
            continue
        total += value
    return total


def delta(after, before, fn, *args, **kwargs):
    return fn(after, *args, **kwargs) - fn(before, *args, **kwargs)


def gauge(metrics, series):
    return metrics.get(series, 0.0)


def connections(metrics):
    return (gauge(metrics, 'distributed_rate_limit_connections{state="idle"}')
            + gauge(metrics, 'distributed_rate_limit_connections{state="busy"}'))


# ------------------------------------------------------------------ gateway process

class Gateway:
    """One `ferrum run` process: own directory, config file, metrics port and stderr log."""

    def __init__(self, binary, directory, name, build, *, admin=False):
        self.binary = binary
        self.name = name
        self.directory = Path(directory) / name
        self.directory.mkdir(parents=True, exist_ok=True)
        self.port = free_port()
        self.metrics_port = free_port()
        self.admin_port = free_port() if admin else None
        self.path = self.directory / "ferrum.json"
        self.log = self.directory / "gateway.stderr"
        self.process = None
        self.config = None
        self.build = build
        self.attempts = []
        self.reconfigure(build(self))

    def admin_block(self):
        token = self.directory / "admin.token"
        write_secret(token, PLATFORM_TOKEN)
        state = self.directory / "state"
        state.mkdir(exist_ok=True)
        return {"bind": f"{HOST}:{self.admin_port}", "authTokenFile": str(token),
                "persistenceDir": str(state), "historySize": 20}

    def reconfigure(self, config):
        self.config = config
        write_json(self.path, config)

    def start(self):
        env = os.environ.copy()
        env["FERRUM_METRICS_ADDR"] = f"{HOST}:{self.metrics_port}"
        env["FERRUM_SHUTDOWN_GRACE_MS"] = "500"
        with open(self.log, "ab") as sink:
            self.process = subprocess.Popen([str(self.binary), "run", str(self.path)], env=env,
                                            stdout=sink, stderr=sink)
        for port in (self.port, self.metrics_port, self.admin_port):
            if port is None:
                continue
            deadline = time.monotonic() + 15
            while True:
                if self.process.poll() is not None:
                    raise AssertionError(f"{self.name} exited with {self.process.returncode} "
                                         f"before listening (log: {self.log})")
                try:
                    with socket.create_connection((HOST, port), timeout=0.2):
                        break
                except OSError:
                    if time.monotonic() > deadline:
                        raise AssertionError(f"{self.name} did not listen on {port}") from None
                    time.sleep(0.05)
        return self

    def stop(self):
        """SIGTERM and wait; returns the seconds to exit (bounded shutdown evidence)."""
        if self.process is None or self.process.poll() is not None:
            return None
        started = time.monotonic()
        self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            return None
        return round(time.monotonic() - started, 3)

    def kill(self):
        if self.process is not None and self.process.poll() is None:
            self.process.kill()
            self.process.wait()

    def metrics(self):
        response = http(self.metrics_port, "/metrics")
        if response.status != 200:
            raise AssertionError(f"{self.name} metrics: {response.status} {response.error}")
        return parse_metrics(response.body.decode(errors="replace"))

    def reload(self, config):
        """Write `config`, SIGHUP, wait for the reload counter; True when it was applied."""
        before = self.metrics()
        self.reconfigure(config)
        self.process.send_signal(signal.SIGHUP)

        def done():
            now = self.metrics()
            ok = gauge(now, 'reload_total{result="success"}') - gauge(
                before, 'reload_total{result="success"}')
            bad = gauge(now, 'reload_total{result="failure"}') - gauge(
                before, 'reload_total{result="failure"}')
            return ("applied" if ok else "rejected") if ok or bad else None
        return wait_until(done, f"{self.name} reload") == "applied"

    def get(self, path, **kwargs):
        response = http(self.port, path, **kwargs)
        self.attempts.append(response.record(path=path.split("?", 1)[0]))
        return response

    def access_log(self):
        lines = []
        try:
            text = self.log.read_text(errors="replace")
        except OSError:
            return lines
        for line in text.splitlines():
            if line.startswith("{") and '"request_id"' in line:
                try:
                    lines.append(json.loads(line))
                except ValueError:
                    pass
        return lines


class Run:
    """Shared state of one suite run: binary, directories, fixtures, processes, evidence."""

    def __init__(self, binary, work):
        self.binary = binary
        self.work = work
        self.gateways = []

    def gateway(self, stack, name, build, **kwargs):
        gateway = Gateway(self.binary, self.work, name, build, **kwargs)
        self.gateways.append(gateway)
        stack.callback(gateway.kill)
        return gateway

    def fixture(self, stack):
        fixture = stack.enter_context(RedisFixture(base_dir=str(self.work / "redis")))
        _SECRETS.add(fixture.files["passwordFile"].read_text())
        _SECRETS.add(fixture._admin_password)  # test-only read of the fixture's own secret
        return fixture

    def upstream(self, stack, name):
        upstream = Upstream(name)
        stack.callback(upstream.stop)
        return upstream


def server_us(redis):
    seconds, micros = redis.admin("TIME")
    return int(seconds) * 1_000_000 + int(micros)


def key_of(redis, *, gateway="standalone", owner="platform", kind="route", ident, realm=None):
    key = bucket_key(realm or redis.realm, gateway, owner, kind, ident)
    _KEYS.add(key)
    _KEYS.add(key.rsplit(":", 1)[1])
    return key


def bucket_state(redis, key):
    """Parsed stored state (design 4.3) without the key: None when absent."""
    value = redis.admin("GET", key)
    if value is None:
        return None
    parts = value.decode(errors="replace").split(":")
    if len(parts) != 6 or parts[0] != "1":
        return {"raw": "unparsable"}
    _, generation, rate, burst, micro, updated = (int(p) for p in parts)
    return {"generation": generation, "rate": rate, "burst": burst, "microTokens": micro,
            "updatedUs": updated}


def parallel(calls):
    """Run `calls` (zero-argument callables) at once behind a barrier; results in order."""
    barrier = threading.Barrier(len(calls))

    def run(call):
        barrier.wait(timeout=30)
        return call()
    with ThreadPoolExecutor(max_workers=len(calls)) as pool:
        return [future.result(timeout=60) for future in [pool.submit(run, c) for c in calls]]


def statuses(responses):
    out = {}
    for response in responses:
        out[str(response.status)] = out.get(str(response.status), 0) + 1
    return out


# ================================================================== case A

def case_a(run, evidence):
    """Shared budget across four processes (exact counts in < 1 s), balanced and skewed."""
    with ExitStack() as stack:
        redis = run.fixture(stack)
        app = run.upstream(stack, "app")
        idents = {"balanced": [f"a{n}" for n in range(1, A_ATTEMPTS + 1)],
                  "skewed": [f"s{n}" for n in range(1, A_ATTEMPTS + 1)]}
        targets = [i for ids in idents.values() for i in ids]
        backend = redis.backend_block(timeoutMs=1000, maxConnections=8)

        def build(gw):
            routes = [rt("warm")] + [rt(t, retry={"maxExtraAttempts": 0}) for t in targets]
            limits = [dl("warm", ["warm"], 100000, 100000)] + [dl(t, [t], 1, 8) for t in targets]
            return gateway_config(gw.port, {"app": app}, routes, backend=backend, limits=limits)
        gateways = [run.gateway(stack, f"a-p{n}", build) for n in range(4)]
        for gw in gateways:
            gw.start()
        evidence["realm"] = redis.realm
        evidence["processes"] = [{"name": g.name, "pid": g.process.pid} for g in gateways]

        # Warm every process's pool (and load the script) through another bucket identity.
        for gw in gateways:
            for _ in range(2):
                warm = parallel([lambda gw=gw: http(gw.port, "/warm")] * 8)
                check(all(r.status == 200 for r in warm), f"{gw.name} warm-up through 'warm'",
                      statuses(warm))
        check(redis.executions("script|load") >= 1, "the script was loaded during warm-up")

        waves = {}
        for shape, split in (("balanced", [8, 8, 8, 8]), ("skewed", [20, 4, 4, 4])):
            attempts = []
            for attempt, ident in enumerate(idents[shape], start=1):
                try:
                    result = wave(redis, app, gateways, ident, split)
                    result["attempt"] = attempt
                    attempts.append(result)
                    break
                except Inconclusive as reason:
                    say(f"  ..   case A {shape} wave {attempt} inconclusive: {reason}")
                    attempts.append({"attempt": attempt, "result": "inconclusive",
                                     "reason": str(reason)})
            waves[shape] = attempts
            evidence[f"wave_{shape}"] = attempts
            if attempts[-1].get("result") != "pass":
                raise AssertionError(f"case A {shape}: {A_ATTEMPTS} inconclusive waves (each "
                                     "took one second or more of server time)")
        evidence["inconclusive"] = sum(1 for ws in waves.values() for w in ws
                                       if w.get("result") == "inconclusive")

        # Refill, verified on a second process: one token per second under the server clock.
        balanced = waves["balanced"][-1]
        ident = balanced["identity"]
        wait_until(lambda: server_us(redis) >= balanced["serverEndUs"] + 1_050_000,
                   "one second of server time after the wave", timeout=5)
        first = gateways[1].get(f"/{ident}")
        second = gateways[2].get(f"/{ident}")
        end = server_us(redis)
        refill_allows = sum(1 for r in (first, second) if r.status == 200)
        total_allows = balanced["allowed"] + refill_allows
        elapsed = end - balanced["serverStartUs"]
        evidence["refill"] = {"process": gateways[1].name, "first": first.record(),
                              "second": second.record(), "elapsedUs": elapsed,
                              "allowsTotal": total_allows, "bound": bound(8, 1, elapsed)}
        check(first.status == 200, "refill: a second process is admitted after one second",
              first.record())
        check(all(r.status in (200, 429) for r in (first, second)), "refill: no errors")
        check(total_allows <= bound(8, 1, elapsed),
              "refill: allows <= burst + floor(rate * elapsed) on server time",
              (total_allows, bound(8, 1, elapsed)))
        evidence["perProcess"] = {g.name: g.attempts for g in gateways}


def wave(redis, app, gateways, ident, split):
    """One barrier wave; raises Inconclusive when it took one second or more of server time."""
    path = f"/{ident}"
    total = sum(split)
    before = [g.metrics() for g in gateways]
    executions = redis.executions("evalsha")
    hits = app.hits(path)
    sockets = []
    try:
        for gw, count in zip(gateways, split):
            for _ in range(count):
                sock = socket.create_connection((HOST, gw.port), timeout=10)
                sock.settimeout(10)
                sockets.append((gw, sock))
        request = encode_request("GET", path)
        start = server_us(redis)

        def one(gw, sock):
            started = time.monotonic()
            try:
                sock.sendall(request)
                return gw, read_response(sock, started)
            except OSError as error:
                return gw, Response(error=type(error).__name__)
        results = parallel([lambda g=g, s=s: one(g, s) for g, s in sockets])
        end = server_us(redis)
    finally:
        for _, sock in sockets:
            sock.close()
    elapsed = end - start
    executed = redis.executions("evalsha") - executions
    upstream = app.hits(path) - hits
    after = [g.metrics() for g in gateways]
    per_process = []
    for gw, count, b, a in zip(gateways, split, before, after):
        mine = [r for g, r in results if g is gw]
        gw.attempts.extend(r.record(path=path) for r in mine)
        per_process.append({"process": gw.name, "attempts": count, "statuses": statuses(mine),
                            "allowedMetric": delta(a, b, checks, "allowed"),
                            "deniedMetric": delta(a, b, checks, "denied")})
    responses = [r for _, r in results]
    allowed = sum(1 for r in responses if r.status == 200)
    denied = [r for r in responses if r.status == 429]
    errors = [r.record() for r in responses if r.status not in (200, 429)]
    result = {"identity": ident, "split": split, "serverStartUs": start, "serverEndUs": end,
              "elapsedUs": elapsed, "attempts": total, "allowed": allowed,
              "denied": len(denied), "errors": errors, "upstreamHits": upstream,
              "evalshaExecutions": executed, "perProcess": per_process,
              "retryAfter": sorted({r.retry_after for r in denied if r.retry_after}),
              "bound": bound(8, 1, elapsed)}
    if elapsed >= 1_000_000:
        raise Inconclusive(f"wave took {elapsed} us of server time")
    name = f"A {'balanced' if len(set(split)) == 1 else 'skewed'} {split}"
    check(not errors, f"{name}: zero errors", errors)
    check(allowed == 8, f"{name}: exactly 8 successful responses", allowed)
    check(len(denied) == total - 8, f"{name}: exactly {total - 8} HTTP 429", len(denied))
    check(all(r.retry_after == "1" for r in denied), f"{name}: every 429 has Retry-After: 1",
          result["retryAfter"])
    check(upstream == 8, f"{name}: exactly 8 upstream hits", upstream)
    check(executed == total, f"{name}: exactly {total} script executions at Redis", executed)
    check(allowed <= bound(8, 1, elapsed) and allowed >= min(total, 8),
          f"{name}: within the real-time bound and its lower bound", (allowed, elapsed))
    check(sum(p["allowedMetric"] for p in per_process) == 8
          and sum(p["deniedMetric"] for p in per_process) == total - 8,
          f"{name}: process metrics agree (allowed/denied)", per_process)
    result["result"] = "pass"
    say(f"  ..   {name}: {allowed} x 200, {len(denied)} x 429, {upstream} upstream hits, "
        f"{executed} executions in {elapsed} us of server time")
    return result


# ================================================================== case B

def case_b(run, evidence):
    """Ordering: zero store calls for early exits, exactly one per eligible primary request."""
    with ExitStack() as stack:
        redis = run.fixture(stack)
        app = run.upstream(stack, "app")
        mirror = run.upstream(stack, "mirror")
        secret = secrets.token_hex(24)
        _SECRETS.add(secret)
        directory = run.work / "b"
        directory.mkdir(parents=True, exist_ok=True)
        secret_file = directory / "jwt.secret"
        write_secret(secret_file, secret)
        jwt = {"issuers": [JWT_ISSUER], "audiences": [JWT_AUDIENCE], "algorithms": ["HS256"],
               "hmacSecretFile": str(secret_file)}
        cors = {"allowOrigins": ["https://www.rl09.test"], "allowMethods": ["GET", "OPTIONS"],
                "allowHeaders": ["x-one"], "maxAge": 60}
        bound_routes = ["ok", "jwt", "preauth", "local", "cors", "retry", "mirror", "sse", "ws",
                        "post"]

        def build(gw):
            routes = [
                rt("warm"), rt("ok"), rt("free"), rt("post"),
                rt("jwt", auth={"jwt": jwt}),
                rt("preauth", auth={"jwt": dict(jwt, preAuthRateLimit={
                    "requestsPerSecond": 1, "burst": 1})}),
                rt("local", rateLimit={"requestsPerSecond": 1, "burst": 1}),
                rt("cors", cors=cors),
                {"id": "redirect", "listener": "http", "host": "localhost",
                 "pathPrefix": "/redirect", "redirect": {"statusCode": 302}},
                rt("retry", retry={"maxExtraAttempts": 3, "budgetPercent": 100, "codes": [500]}),
                rt("mirror", mirrors=[{"upstream": "mirror"}]),
                rt("sse", timeoutMs=0),
                rt("ws", websocket=True),
            ]
            limits = [dl("warm", ["warm"], 100000, 100000),
                      dl("b-main", bound_routes, 100000, 100000)]
            return gateway_config(gw.port, {"app": app, "mirror": mirror}, routes,
                                  backend=redis.backend_block(timeoutMs=1000), limits=limits)
        gw = run.gateway(stack, "b-p0", build).start()
        check(gw.get("/warm").status == 200, "warm-up through 'warm' (script loaded)")

        rows = []

        def step(name, expect_status, expect_calls, action, *, upstream_path=None,
                 expect_hits=None):
            before = redis.executions("evalsha")
            hits = app.hits(upstream_path) if upstream_path else None
            response = action()
            calls = redis.executions("evalsha") - before
            row = {"step": name, "calls": calls, "expectedCalls": expect_calls,
                   **response.record()}
            if upstream_path:
                row["upstreamHits"] = app.hits(upstream_path) - hits
            rows.append(row)
            check(response.status == expect_status, f"B {name}: status {expect_status}",
                  response.record())
            check(calls == expect_calls, f"B {name}: {expect_calls} store call(s)", calls)
            if expect_hits is not None:
                check(row["upstreamHits"] == expect_hits,
                      f"B {name}: {expect_hits} upstream hit(s)", row["upstreamHits"])
            return response

        bearer = lambda token: {"Authorization": f"Bearer {token}"}  # noqa: E731
        step("invalid JWT", 401, 0, lambda: gw.get("/jwt", headers=bearer("not.a.jwt")),
             upstream_path="/jwt", expect_hits=0)
        step("missing JWT", 401, 0, lambda: gw.get("/jwt"), upstream_path="/jwt", expect_hits=0)
        step("expired JWT", 401, 0,
             lambda: gw.get("/jwt", headers=bearer(jwt_hs256(secret, exp=int(time.time()) - 3600))),
             upstream_path="/jwt", expect_hits=0)
        step("valid JWT", 200, 1, lambda: gw.get("/jwt", headers=bearer(jwt_hs256(secret))),
             upstream_path="/jwt", expect_hits=1)
        step("pre-auth budget spent on a bad token", 401, 0,
             lambda: gw.get("/preauth", headers=bearer("bad.token.x")))
        step("pre-auth denial", 429, 0,
             lambda: gw.get("/preauth", headers=bearer(jwt_hs256(secret))),
             upstream_path="/preauth", expect_hits=0)
        step("local route limit admits", 200, 1, lambda: gw.get("/local"),
             upstream_path="/local", expect_hits=1)
        step("local route denial (FR-13)", 429, 0, lambda: gw.get("/local"),
             upstream_path="/local", expect_hits=0)
        step("unmatched host", 404, 0, lambda: gw.get("/ok", host="nowhere.test"))
        step("malformed path (escaped slash)", 400, 0, lambda: gw.get("/ok/a%2Fb"))
        step("malformed path (bad escape)", 400, 0, lambda: gw.get("/ok/%zz"))
        step("oversized header", 431, 0, lambda: gw.get("/ok", headers={"X-Big": "x" * 40000}))
        step("CORS preflight", 204, 0,
             lambda: gw.get("/cors", method="OPTIONS", headers={
                 "Origin": "https://www.rl09.test", "Access-Control-Request-Method": "GET"}),
             upstream_path="/cors", expect_hits=0)
        step("CORS actual request", 200, 1,
             lambda: gw.get("/cors", headers={"Origin": "https://www.rl09.test"}),
             upstream_path="/cors", expect_hits=1)
        step("redirect answered locally", 302, 0, lambda: gw.get("/redirect/x"))
        step("success", 200, 1, lambda: gw.get("/ok"), upstream_path="/ok", expect_hits=1)
        step("POST with a body", 200, 1, lambda: gw.get("/post", method="POST", body=b"x" * 64),
             upstream_path="/post", expect_hits=1)
        step("unbound route", 200, 0, lambda: gw.get("/free"), upstream_path="/free",
             expect_hits=1)
        step("retry with several upstream attempts", 500, 1, lambda: gw.get("/retry/fail"),
             upstream_path="/retry", expect_hits=4)
        mirrored = mirror.hits("/mirror")
        step("mirrored request", 200, 1, lambda: gw.get("/mirror/x"), upstream_path="/mirror",
             expect_hits=1)
        wait_until(lambda: mirror.hits("/mirror") == mirrored + 1, "the mirror copy")
        sse = step("SSE stream (5 events over 0.4 s)", 200, 1, lambda: gw.get("/sse"),
                   upstream_path="/sse", expect_hits=1)
        check(sse.body.count(b"data: ") == 5, "B SSE: every event delivered", sse.body[:200])
        ws = {}
        step("WebSocket upgrade and 5 frames", 101, 1, lambda: websocket(gw.port, "/ws", ws),
             upstream_path="/ws", expect_hits=1)
        check(ws.get("echoed") == 5, "B WebSocket: five frames echoed after the upgrade", ws)
        before = redis.executions("evalsha")
        time.sleep(0.5)
        check(redis.executions("evalsha") == before,
              "B no late store calls (mirror copies, stream frames, retries)")
        evidence["steps"] = rows
        evidence["notRun"] = [{"step": "gRPC streaming", "reason":
                               "no HTTP/2 client or server in the Python standard library; one "
                               "debit per call is covered by RL-05's counting-fake tests"},
                              {"step": "route deadline elapsed before the check", "reason":
                               "cannot be timed from outside the process; RL-05 unit tests"}]

        # Access log: bound routes carry the decision, unbound routes and early exits do not.
        def routes_logged():
            logs = gw.access_log()
            seen = {line.get("route") for line in logs}
            return logs if {"ok", "free", "ws"} <= seen else None
        logs = wait_until(routes_logged, "access log lines")
        by_route = {}
        for line in logs:
            by_route.setdefault(line.get("route"), []).append(line)
        check(all("rate_limit_distributed" not in l for l in by_route.get("free", [])),
              "B access log: unbound route has no distributed fields")
        ok_lines = by_route.get("ok", [])
        check(ok_lines and all(l.get("rate_limit_distributed") == "allowed"
                               and l.get("rate_limit_distributed_reason") == "none"
                               for l in ok_lines),
              "B access log: bound route logs outcome allowed, reason none", ok_lines[-1:])
        evidence["perProcess"] = {gw.name: gw.attempts}
        evidence["shutdownSeconds"] = gw.stop()


def websocket(port, path, out):
    """Upgrade, send five masked text frames 100 ms apart, read the echoes, close."""
    started = time.monotonic()
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    request = encode_request("GET", path, headers={
        "Upgrade": "websocket", "Sec-WebSocket-Key": key, "Sec-WebSocket-Version": "13"})
    request = request.replace(b"Connection: close", b"Connection: Upgrade")
    with socket.create_connection((HOST, port), timeout=5) as sock:
        sock.settimeout(5)
        sock.sendall(request)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(4096)
            if not chunk:
                break
            head += chunk
        head, _, rest = head.partition(b"\r\n\r\n")
        lines = head.decode(errors="replace").split("\r\n")
        try:
            status = int(lines[0].split()[1])
        except (IndexError, ValueError):
            return Response(error="no upgrade response")
        echoed = 0
        if status == 101:
            for index in range(5):
                payload = f"frame {index}".encode()
                mask = secrets.token_bytes(4)
                frame = bytes([0x81, 0x80 | len(payload)]) + mask + bytes(
                    b ^ mask[i % 4] for i, b in enumerate(payload))
                sock.sendall(frame)
                received = rest
                while len(received) < len(frame):
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    received += chunk
                rest = received[len(frame):]
                echoed += received[:len(frame)] == frame
                time.sleep(0.1)
        out["echoed"] = echoed
        return Response(status, {}, b"", seconds=time.monotonic() - started)


# ================================================================== case C

def case_c(run, evidence):
    """Isolation by owner, kind, Gateway and realm; grants follow route ownership."""
    with ExitStack() as stack:
        redis = run.fixture(stack)
        ups = {name: run.upstream(stack, name) for name in ("acme", "globex", "initech", "plat")}
        directory = run.work / "c"
        directory.mkdir(parents=True, exist_ok=True)
        backend = redis.backend_block(timeoutMs=1000)

        def tenancy_build(gw):
            tenants = [
                tenant_entry("acme", directory, ["acme.test"]),
                tenant_entry("globex", directory, ["globex.test"]),
                tenant_entry("initech", directory, ["initech.test"],
                             budgets={"rate": {"requestsPerSecond": 1, "burst": 1}}),
            ]
            config = platform_config(
                directory, gw.port, gw.admin_port, Path(gw.directory / "state"), tenants,
                grants=[{"owner": "acme", "kind": "upstream", "name": "ua", "to": "globex"}],
                extra_routes=[tenant_route("plat", "platform.test", "/plat", "plat-up"),
                              tenant_route("warm", "platform.test", "/warm", "plat-up")],
                upstreams=[tenant_upstream("plat-up", ups["plat"].server_port)])
            (gw.directory / "state").mkdir(exist_ok=True)
            config["rateLimitBackend"] = backend
            config["distributedRateLimits"] = [
                tl("orders", "acme", 1, 3), tl("orders", "globex", 1, 3),
                tl("orders", "initech", 1, 3), dl("orders", ["plat"], 1, 3),
                dl("warm", ["warm"], 100000, 100000),
            ]
            return config
        gw = run.gateway(stack, "c-tenancy", tenancy_build, admin=True).start()
        keys = {owner: key_of(redis, owner=owner, kind="tenant", ident="orders")
                for owner in ("acme", "globex", "initech")}
        keys["platform"] = key_of(redis, ident="orders")

        # The admin API (with its write throttles) and unbound traffic never reach Redis.
        before = redis.executions("evalsha")
        put_slice(gw.admin_port, "acme", slice_for(
            [tenant_upstream("ua", ups["acme"].server_port)],
            [tenant_route("app", "acme.test", "/app", "ua")]))
        put_slice(gw.admin_port, "globex", slice_for(
            [tenant_upstream("ug", ups["globex"].server_port)],
            [tenant_route("app", "globex.test", "/app", "ug"),
             tenant_route("borrowed", "globex.test", "/borrowed", "acme/ua")]))
        put_slice(gw.admin_port, "initech", slice_for(
            [tenant_upstream("ui", ups["initech"].server_port)],
            [tenant_route("app", "initech.test", "/app", "ui")]))
        for path in ("/v1/config", "/v1/status", "/metrics", "/v1/tenants"):
            api(gw.admin_port, "GET", path)
        unmatched = gw.get("/app", host="nobody.test")
        check(unmatched.status == 404, "C unmatched host answers 404", unmatched.record())
        check(redis.executions("evalsha") == before,
              "C admin API writes/reads and unmatched traffic make no store call",
              redis.executions("evalsha") - before)
        check(gw.get("/warm", host="platform.test").status == 200, "C warm-up")

        # Grant: globex's route on acme's upstream spends globex's bucket, not acme's.
        acme_hits = ups["acme"].hits("/borrowed")
        borrowed = gw.get("/borrowed", host="globex.test")
        check(borrowed.status == 200 and borrowed.body == b"acme",
              "C granted upstream reached through globex's route", borrowed.record())
        check(ups["acme"].hits("/borrowed") == acme_hits + 1, "C the grant's owner upstream hit")
        state = {o: bucket_state(redis, k) for o, k in keys.items()}
        check(state["globex"] is not None and state["acme"] is None,
              "C a granted reference debits the route owner's bucket (globex), not acme's",
              {o: s is not None for o, s in state.items()})

        # Exhaust acme (forged tenant headers included); every other owner keeps its budget.
        start = server_us(redis)
        acme = [gw.get("/app", host="acme.test") for _ in range(4)]
        for header in ({"X-Tenant": "globex"}, {"X-Ferrum-Tenant": "globex"},
                       {"X-Forwarded-Host": "globex.test"}, {"Forwarded": "host=globex.test"}):
            acme.append(gw.get("/app", host="acme.test", headers=header))
        end = server_us(redis)
        allowed = sum(1 for r in acme if r.status == 200)
        check(all(r.status in (200, 429) for r in acme), "C acme: only 200/429", statuses(acme))
        check(3 <= allowed <= bound(3, 1, end - start),
              "C acme: burst 3 within the real-time bound and its lower bound",
              (allowed, end - start))
        check(acme[-1].status == 429 and acme[-1].retry_after,
              "C forged tenant headers still spend acme's (exhausted) bucket", acme[-1].record())
        globex_before = bucket_state(redis, keys["globex"])
        globex = [gw.get("/app", host="globex.test") for _ in range(2)]
        plat = [gw.get("/plat", host="platform.test") for _ in range(3)]
        check(all(r.status == 200 for r in globex),
              "C globex (same policy id, other owner) unaffected by acme's exhaustion",
              statuses(globex))
        check(all(r.status == 200 for r in plat),
              "C platform (same policy id, platform owner) unaffected", statuses(plat))
        check(globex_before["generation"] == 1, "C globex state is generation 1")

        # Local tenant rate (FR-17) answers first: no store call for its denial.
        before = redis.executions("evalsha")
        first = gw.get("/app", host="initech.test")
        mid = redis.executions("evalsha")
        second = gw.get("/app", host="initech.test")
        check(first.status == 200 and mid - before == 1, "C initech: first request one store call",
              (first.record(), mid - before))
        check(second.status == 429 and redis.executions("evalsha") == mid,
              "C initech: local tenant rate denial makes no store call", second.record())
        check(len({k for k in keys.values()}) == 4 and all(bucket_state(redis, k) is not None
                                                           for k in keys.values()),
              "C four owners with policy id 'orders' hold four distinct buckets")
        evidence["tenancy"] = {"acme": statuses(acme), "globex": statuses(globex),
                               "platform": statuses(plat), "elapsedUs": end - start,
                               "initech": [first.record(), second.record()]}

        # Design 2.3: a platform entry of kind route attaches to a tenant's routes by their
        # composed IDs. Replace initech's tenant-kind entry with one naming `initech/app`.
        candidate = json.loads(json.dumps(gw.config))
        candidate["distributedRateLimits"][2] = dl("orders-route", ["initech/app"], 1, 3,
                                                   owner="initech")
        status, body = put_platform(gw.admin_port, candidate, expect=None)
        evidence["tenantRouteEntry"] = {
            "status": status, "field": body.get("field") if isinstance(body, dict) else None}
        gw.stop()
        tenant_route_entry = status == 200

        # Two Gateways (rateLimitBackend.gateway) and a second realm on the same Redis.
        realm2 = f"rl09-{secrets.token_hex(4)}"
        user2 = "ferrum-gw-2"
        password2 = secrets.token_hex(32)
        _SECRETS.add(password2)
        files2 = directory / "realm2"
        files2.mkdir(exist_ok=True)
        (files2 / "username").write_text(user2)
        write_secret(files2 / "password", password2)
        redis.admin("ACL", "SETUSER", user2, "on",
                    "#" + hashlib.sha256(password2.encode()).hexdigest(), "resetkeys",
                    f"~{KEY_PREFIX}{realm2}:*", "resetchannels", "-@all",
                    *(f"+{c}" for c in APP_COMMANDS))
        app = run.upstream(stack, "app")

        def gateway_build(name, realm=None):
            def build(g):
                block = redis.backend_block(timeoutMs=1000, gateway=name)
                if realm:
                    block.update(realm=realm, usernameFile=str(files2 / "username"),
                                 passwordFile=str(files2 / "password"))
                return gateway_config(g.port, {"app": app}, [rt("orders"), rt("warm")],
                                      backend=block, limits=[dl("orders", ["orders"], 1, 3),
                                                             dl("warm", ["warm"], 1000, 1000)])
            return build
        gw_a = run.gateway(stack, "c-gw-a", gateway_build("gw-a")).start()
        gw_b = run.gateway(stack, "c-gw-b", gateway_build("gw-b")).start()
        gw_r = run.gateway(stack, "c-gw-a-realm2", gateway_build("gw-a", realm2)).start()
        for g in (gw_a, gw_b, gw_r):
            check(g.get("/warm").status == 200, f"C {g.name} warm-up")
        start = server_us(redis)
        exhaust = [gw_a.get("/orders") for _ in range(5)]
        others = {g.name: [g.get("/orders") for _ in range(3)] for g in (gw_b, gw_r)}
        end = server_us(redis)
        allowed = sum(1 for r in exhaust if r.status == 200)
        check(3 <= allowed <= bound(3, 1, end - start) and exhaust[-1].status == 429,
              "C gateway gw-a exhausted (bound and lower bound)", statuses(exhaust))
        check(all(r.status == 200 for r in others["c-gw-b"]),
              "C same route and policy id on Gateway gw-b keeps its own budget",
              statuses(others["c-gw-b"]))
        check(all(r.status == 200 for r in others["c-gw-a-realm2"]),
              "C same Gateway, route and policy id in another realm keeps its own budget",
              statuses(others["c-gw-a-realm2"]))
        k_a = key_of(redis, gateway="gw-a", ident="orders")
        k_b = key_of(redis, gateway="gw-b", ident="orders")
        k_r = key_of(redis, gateway="gw-a", ident="orders", realm=realm2)
        check(all(bucket_state(redis, k) is not None for k in (k_a, k_b, k_r)),
              "C three distinct keys (gateway, realm) hold state")
        evidence["gateways"] = {"gw-a": statuses(exhaust), **{
            n: statuses(r) for n, r in others.items()}, "elapsedUs": end - start}
        evidence["perProcess"] = {g.name: g.attempts for g in (gw, gw_a, gw_b, gw_r)}
        # Checked last so that every other isolation check above still runs and is recorded.
        check(tenant_route_entry,
              "C a tenant-owned kind:route entry naming a composed route id (initech/app) is "
              "accepted by the platform PUT in delegated mode (design 2.3)",
              evidence["tenantRouteEntry"])


# ================================================================== case D

class BadReplyServer:
    """TLS endpoint with the fixture's server certificate: accepts AUTH, answers EVALSHA with a
    reply of the wrong shape (design section 5: `reply`)."""

    def __init__(self, cert, key):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(str(cert), str(key))
        self.listener = socket.socket()
        self.listener.bind((HOST, 0))
        self.listener.listen(16)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.commands = 0
        self.closed = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.closed:
            try:
                raw, _ = self.listener.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                return
            threading.Thread(target=self._serve, args=(raw,), daemon=True).start()

    def _serve(self, raw):
        try:
            with self.context.wrap_socket(raw, server_side=True) as tls:
                tls.settimeout(5)
                client = redis_fixture.RespClient(tls)
                while True:
                    argv = client.read_reply()
                    if not isinstance(argv, list) or not argv:
                        return
                    self.commands += 1
                    if argv[0].upper() == b"AUTH":
                        tls.sendall(b"+OK\r\n")
                    else:
                        tls.sendall(b"*2\r\n:1\r\n:2\r\n")
        except (OSError, ConnectionError, ssl.SSLError):
            pass

    def close(self):
        self.closed = True
        self.listener.close()


def case_d(run, evidence):
    """Failure and recovery through the fault shim (design section 5)."""
    with ExitStack() as stack:
        redis = run.fixture(stack)
        shim = redis.shim()
        app = run.upstream(stack, "app")
        directory = run.work / "d"
        directory.mkdir(parents=True, exist_ok=True)
        bad_password = directory / "bad.password"
        wrong = secrets.token_hex(32)
        _SECRETS.add(wrong)
        write_secret(bad_password, wrong)
        breaker = {"failures": 3, "openMs": 1000}
        healthy = redis.backend_block(endpoint=shim.endpoint, timeoutMs=300, maxConnections=2,
                                      connectTimeoutMs=500, breaker=breaker)

        def build_with(backend):
            routes = [rt("warm"), rt("closed"), rt("open"), rt("deny"), rt("free"),
                      rt("tight", timeoutMs=120)]
            limits = [dl("warm", ["warm"], 100000, 100000),
                      dl("closed", ["closed", "tight"], 100000, 100000),
                      dl("open", ["open"], 100000, 100000, mode="open"),
                      dl("deny", ["deny"], 1, 1)]
            return gateway_config(free_port_of[0], {"app": app}, routes, backend=backend,
                                  limits=limits)
        free_port_of = [None]

        def build(gw):
            free_port_of[0] = gw.port
            return build_with(healthy)
        gw = run.gateway(stack, "d-p0", build).start()
        rows = []
        sampled = []

        def observe(name, path, *, expect, outcome, reason, calls=None, hits=0, kind="route",
                    retry_after="1", max_ms=None):
            before_m = gw.metrics()
            before_x = redis.executions("evalsha")
            before_h = app.hits(f"/{path.strip('/').split('/')[0]}")
            response = gw.get(path)
            time.sleep(0.05)
            after_m = gw.metrics()
            executed = redis.executions("evalsha") - before_x
            upstream = app.hits(f"/{path.strip('/').split('/')[0]}") - before_h
            counted = delta(after_m, before_m, checks, outcome, reason, kind)
            sampled.append(connections(after_m))
            row = {"case": name, **response.record(), "calls": executed, "upstreamHits": upstream,
                   "metric": f"{outcome}/{reason}", "metricDelta": counted}
            rows.append(row)
            check(response.status == expect, f"D {name}: status {expect}", row)
            if retry_after is not None and expect in (429, 503):
                check(response.retry_after == retry_after,
                      f"D {name}: Retry-After {retry_after}", row)
            check(counted == 1, f"D {name}: counted as {outcome}/{reason}", row)
            check(upstream == hits, f"D {name}: {hits} upstream hit(s)", row)
            if calls is not None:
                check(executed == calls, f"D {name}: {calls} script execution(s) at Redis", row)
            if max_ms is not None:
                check(response.seconds * 1000 <= max_ms, f"D {name}: answered within {max_ms} ms",
                      row)
            return response

        def recover(name, path="/closed"):
            """Healthy traffic until the closed route is admitted; seconds it took."""
            started = time.monotonic()
            wait_until(lambda: http(gw.port, path).status == 200, f"recovery after {name}",
                       timeout=15, interval=0.05)
            seconds = round(time.monotonic() - started, 3)
            check(gauge(gw.metrics(), "distributed_rate_limit_breaker_state") == 0,
                  f"D {name}: breaker closed again")
            return seconds

        recovery = {}
        check(gw.get("/warm").status == 200, "D warm-up through the shim")
        observe("healthy allow", "/closed", expect=200, outcome="allowed", reason="none",
                calls=1, hits=1)
        observe("allow before denial", "/deny", expect=200, outcome="allowed", reason="none",
                calls=1, hits=1)
        observe("definitive denial", "/deny", expect=429, outcome="denied", reason="none",
                calls=1, hits=0)

        # Reply delayed beyond the check budget (timeoutMs 300): the command ran at Redis.
        shim.set_fault("delay", count=1, delay_ms=900)
        observe("reply after the check budget, closed", "/closed", expect=503,
                outcome="failed_closed", reason="timeout", calls=1, hits=0, max_ms=700)
        shim.set_fault("delay", count=1, delay_ms=900)
        observe("reply after the check budget, open", "/open", expect=200,
                outcome="failed_open", reason="timeout", calls=1, hits=1, max_ms=700)
        recovery["timeout"] = recover("timeout")
        # Reply delayed beyond the route deadline (timeoutMs 120 < check budget 300).
        shim.set_fault("delay", count=1, delay_ms=900)
        observe("reply after the route deadline", "/tight", expect=504, outcome="deadline",
                reason="deadline", calls=1, hits=0, retry_after=None, max_ms=600)
        recovery["deadline"] = recover("deadline")
        # Reply lost after commit: exactly one execution, never replayed.
        shim.set_fault("drop_after_commit", count=1)
        observe("reply lost after commit", "/closed", expect=503, outcome="failed_closed",
                reason="io", calls=1, hits=0)
        before = redis.executions("evalsha")
        time.sleep(0.5)
        check(redis.executions("evalsha") == before, "D no replay after a lost reply")
        recovery["drop_after_commit"] = recover("drop_after_commit")
        # Dropped before write: Redis never saw the command.
        shim.set_fault("drop_before_write", count=1)
        observe("connection lost before write", "/closed", expect=503, outcome="failed_closed",
                reason="io", calls=0, hits=0)
        recovery["drop_before_write"] = recover("drop_before_write")

        # Stored state Redis cannot decide on: malformed and conflicting; breaker neutral.
        key = key_of(redis, ident="closed")
        redis.admin("SET", key, "garbage")
        for n in range(4):
            observe(f"malformed state {n + 1}", "/closed", expect=503, outcome="failed_closed",
                    reason="malformed", calls=1, hits=0)
        check(gauge(gw.metrics(), "distributed_rate_limit_breaker_state") == 0,
              "D malformed replies neither trip nor reset the breaker (4 > failures 3)")
        state_value = f"1:1:7:100000:{100000 * 1_000_000}:{server_us(redis) + 3_600_000_000}"
        redis.admin("SET", key, state_value)
        for n in range(4):
            observe(f"conflicting state {n + 1}", "/closed", expect=503, outcome="failed_closed",
                    reason="conflict", calls=1, hits=0)
        check(redis.admin("GET", key).decode() == state_value, "D a conflict writes nothing")
        check(gauge(gw.metrics(), "distributed_rate_limit_breaker_state") == 0,
              "D conflict replies neither trip nor reset the breaker")
        redis.admin("DEL", key)
        recovery["state"] = recover("malformed/conflict")

        # ACL revocation: EVALSHA refused, then a command inside the script refused.
        try:
            redis.admin("ACL", "SETUSER", APP_USER, "-evalsha")
            observe("ACL revoked (EVALSHA), closed", "/closed", expect=503,
                    outcome="failed_closed", reason="auth", calls=0, hits=0)
            observe("ACL revoked (EVALSHA), open", "/open", expect=200, outcome="failed_open",
                    reason="auth", calls=0, hits=1)
        finally:
            redis.admin("ACL", "SETUSER", APP_USER, "+evalsha")
        recovery["acl_evalsha"] = recover("ACL restore (EVALSHA)")
        try:
            redis.admin("ACL", "SETUSER", APP_USER, "-set")
            before_state = bucket_state(redis, key)
            observe("ACL revoked inside the script (SET)", "/closed", expect=503,
                    outcome="failed_closed", reason="auth", calls=1, hits=0)
            check(bucket_state(redis, key) == before_state,
                  "D a script refused at its write leaves no partial state")
        finally:
            redis.admin("ACL", "SETUSER", APP_USER, "+set")
        recovery["acl_set"] = recover("ACL restore (SET)")

        # Broken TLS (wrong CA), wrong password, bad reply: each a new client via SIGHUP.
        for name, overrides, reason in (
                ("wrong CA", {"caFile": str(redis.files["wrongCaFile"])}, "tls"),
                ("wrong password", {"passwordFile": str(bad_password)}, "auth")):
            check(gw.reload(build_with(dict(healthy, **overrides))),
                  f"D SIGHUP to a backend with a {name} applies")
            before_m = gw.metrics()
            observe(f"{name}, closed", "/closed", expect=503, outcome="failed_closed",
                    reason=reason, calls=0, hits=0)
            observe(f"{name}, open", "/open", expect=200, outcome="failed_open", reason=reason,
                    calls=0, hits=1)
            check(delta(gw.metrics(), before_m, gauge,
                        f'distributed_rate_limit_connects_total{{result="{reason}"}}') >= 1,
                  f"D {name}: connects_total{{result={reason}}} counted")
            check(gw.reload(build_with(healthy)), f"D SIGHUP back to the healthy backend ({name})")
            recovery[name] = recover(f"{name} restore")
        bad = BadReplyServer(redis.files["serverCert"], redis.workdir / "pki" / "server.key")
        stack.callback(bad.close)
        check(gw.reload(build_with(dict(healthy, endpoint=f"{HOST}:{bad.port}"))),
              "D SIGHUP to a backend that answers with a bad reply applies")
        observe("bad reply shape, closed", "/closed", expect=503, outcome="failed_closed",
                reason="reply", calls=0, hits=0)
        check(gw.reload(build_with(healthy)), "D SIGHUP back to the healthy backend (bad reply)")
        recovery["bad_reply"] = recover("bad reply restore")

        # Pool saturation: maxConnections 2 gives 2 x 33 tickets; 90 concurrent checks while
        # every reply is held. Excess checks fail at once with `busy`; no pool growth.
        shim.set_fault("delay", delay_ms=1500)
        before_m = gw.metrics()
        before_x = redis.executions("evalsha")
        before_h = app.hits("/closed")
        stop = threading.Event()

        def sample():
            peak = 0.0
            while not stop.is_set():
                try:
                    peak = max(peak, connections(gw.metrics()))
                except AssertionError:
                    pass
                time.sleep(0.02)
            return peak
        with ThreadPoolExecutor(max_workers=1) as sampler:
            peak = sampler.submit(sample)
            wave = parallel([lambda: http(gw.port, "/closed")] * 90)
            stop.set()
            peak = peak.result()
        shim.clear()
        shim.disconnect_all()
        after_m = gw.metrics()
        busy = delta(after_m, before_m, checks, "failed_closed", "busy")
        executed = redis.executions("evalsha") - before_x
        saturation = {"requests": 90, "statuses": statuses(wave), "busy": busy,
                      "timeout": delta(after_m, before_m, checks, "failed_closed", "timeout"),
                      "breakerOpen": delta(after_m, before_m, checks, "failed_closed",
                                           "breaker_open"),
                      "peakConnections": peak, "executions": executed,
                      "upstreamHits": app.hits("/closed") - before_h}
        check(all(r.status == 503 and r.retry_after for r in wave),
              "D pool saturation: every check fails closed with 503 and Retry-After",
              saturation)
        check(busy >= 90 - 66, "D pool saturation: checks beyond the ticket cap answer busy",
              saturation)
        check(peak <= 2, "D pool saturation: connections gauge never above maxConnections",
              saturation)
        check(1 <= executed <= saturation["timeout"] and saturation["upstreamHits"] == 0,
              "D pool saturation: each command that reached Redis belongs to a distinct "
              "timed-out check (no replay); no closed request reached the upstream", saturation)
        evidence["saturation"] = saturation
        recovery["saturation"] = recover("saturation")
        wait_until(lambda: gauge(gw.metrics(), "distributed_rate_limit_in_flight") == 0,
                   "in-flight checks back to 0 after saturation")

        # Outage and recovery, three cycles: fail fast, breaker opens, healthy traffic closes it.
        cycles = []
        for cycle in range(1, 4):
            shim.set_outage(True)
            shim.disconnect_all()
            before_x = redis.executions("evalsha")
            before_h = app.hits("/closed")
            seen = []
            opened = None
            for _ in range(12):
                response = gw.get("/closed")
                seen.append(response.record())
                if response.status != 503:
                    break
                metrics = gw.metrics()
                if gauge(metrics, "distributed_rate_limit_breaker_state") == 2:
                    opened = response
                    break
            before_breaker = gw.metrics()
            breaker_reply = gw.get("/closed")
            seen.append(breaker_reply.record())
            counted_open = delta(gw.metrics(), before_breaker, checks, "failed_closed",
                                 "breaker_open")
            open_reply = gw.get("/open")
            free_reply = gw.get("/free")
            metrics = gw.metrics()
            check(all(s["status"] == 503 for s in seen),
                  f"D outage {cycle}: the closed route fails closed with 503", seen)
            check(opened is not None, f"D outage {cycle}: the breaker opens", seen)
            check(counted_open == 1 and int(breaker_reply.retry_after or 0) >= 1,
                  f"D outage {cycle}: the open breaker answers 503 breaker_open with "
                  "Retry-After >= 1 without trying Redis", (breaker_reply.record(), counted_open))
            check(open_reply.status == 200 and free_reply.status == 200,
                  f"D outage {cycle}: fail-open and unbound routes keep serving",
                  (open_reply.record(), free_reply.record()))
            check(redis.executions("evalsha") == before_x
                  and app.hits("/closed") == before_h,
                  f"D outage {cycle}: no command reached Redis, no closed request the upstream")
            restored = time.monotonic()
            shim.set_outage(False)
            seconds = recover(f"outage {cycle}")
            after = gw.metrics()
            cycles.append({"cycle": cycle, "attempts": seen, "recoverySeconds": seconds,
                           "sinceRestoreSeconds": round(time.monotonic() - restored, 3),
                           "connections": connections(after),
                           "inFlight": gauge(after, "distributed_rate_limit_in_flight"),
                           "breakerOpenCounted": checks(after, "failed_closed", "breaker_open")})
            check(connections(after) <= 2 and gauge(after, "distributed_rate_limit_in_flight") == 0,
                  f"D outage {cycle}: no connection or in-flight growth after recovery",
                  cycles[-1])
        evidence["outageCycles"] = cycles
        check(max(sampled) <= 2, "D connections gauge never above maxConnections", max(sampled))
        evidence["rows"] = rows
        evidence["recoverySeconds"] = recovery
        evidence["shimStats"] = {k: v for k, v in shim.stats().items()
                                 if k not in ("connectionsDetail", "rules")}
        evidence["notRun"] = [{"step": "stop and restart redis-server", "reason":
                               "the fixture keeps one Redis per run; the shim outage stands in "
                               "(no state is persisted, so a restart only adds key loss)"}]
        evidence["shutdownSeconds"] = gw.stop()
        check(evidence["shutdownSeconds"] is not None and evidence["shutdownSeconds"] < 5,
              "D bounded shutdown", evidence["shutdownSeconds"])
        evidence["perProcess"] = {gw.name: gw.attempts}


# ================================================================== case E

def case_e(run, evidence):
    """Revisions: reload, apply, restart, generation bump, guard, stale writer, roll forward."""
    with ExitStack() as stack:
        redis = run.fixture(stack)
        app = run.upstream(stack, "app")
        backend = redis.backend_block(timeoutMs=1000, maxConnections=4)
        burst = 20

        def config_for(gw, *, rate=1, generation=1, extra=(), admin=True):
            routes = [rt("warm"), rt("rev")] + [rt(name) for name in extra]
            limits = [dl("warm", ["warm"], 100000, 100000),
                      dl("rev", ["rev"], rate, burst, generation=generation)]
            config = gateway_config(gw.port, {"app": app}, routes, backend=backend, limits=limits)
            if admin:
                config["admin"] = gw.admin_block()
            return config
        p1 = run.gateway(stack, "e-p1", lambda g: config_for(g), admin=True).start()
        key = key_of(redis, ident="rev")
        ledger = []   # (server_us, allowed) for every /rev answer, all processes
        phases = []

        def burst_of(gw, count, label):
            responses = [gw.get("/rev") for _ in range(count)]
            now = server_us(redis)
            check(all(r.status in (200, 429) for r in responses),
                  f"E {label}: only 200 or 429 ({count} requests)", statuses(responses))
            ledger.extend((now, r.status == 200) for r in responses)
            allowed = sum(1 for r in responses if r.status == 200)
            phases.append({"phase": label, "process": gw.name, "attempts": count,
                           "allowed": allowed, "serverUs": now,
                           "state": strip_time(bucket_state(redis, key))})
            return allowed

        def within_bound(label, rate_at):
            """Total allows since the origin within the piecewise real-time bound."""
            now = server_us(redis)
            refill = 0
            for (start, rate), nxt in zip(rate_at, rate_at[1:] + [(now, None)]):
                refill += rate * (min(nxt[0], now) - start)
            limit = burst + refill // 1_000_000
            allows = sum(1 for _, ok in ledger if ok)
            check(allows <= limit, f"E {label}: allows {allows} <= bound {limit}",
                  (allows, limit))
            return allows, limit

        check(p1.get("/warm").status == 200, "E warm-up")
        origin = server_us(redis)
        rates = [(origin, 1)]
        allowed = burst_of(p1, burst + 5, "exhaust")
        check(allowed >= burst, "E exhaust: a full bucket admits at least its burst", allowed)
        within_bound("exhaust", rates)

        # Unrelated reload (SIGHUP): same client, no new burst.
        connects = gauge(p1.metrics(), 'distributed_rate_limit_connects_total{result="ok"}')
        check(p1.reload(config_for(p1, extra=["extra1"])), "E SIGHUP with an unrelated change")
        check(p1.get("/extra1").status == 200, "E the unrelated change serves")
        burst_of(p1, 5, "after SIGHUP")
        check(gauge(p1.metrics(), 'distributed_rate_limit_connects_total{result="ok"}')
              == connects, "E unrelated SIGHUP reuses the running client (no new connection)")
        within_bound("after SIGHUP", rates)

        # Unrelated admin apply.
        status, data = put_platform(p1.admin_port, config_for(p1, extra=["extra1", "extra2"]),
                                    expect=None)
        check(status == 200, "E admin PUT with an unrelated change", (status, data))
        check(p1.get("/extra2").status == 200, "E the applied change serves")
        burst_of(p1, 5, "after admin apply")
        within_bound("after admin apply", rates)

        # Restart: persisted revision, Redis state survives; no new burst.
        p1.stop()
        p1.start()
        check(p1.get("/extra2").status == 200, "E the persisted revision serves after restart")
        allowed = burst_of(p1, 8, "after restart")
        within_bound("after restart", rates)
        check(allowed < burst // 2, "E restart grants no new burst", allowed)

        # Rate change without a generation bump: rejected by the guard (admin and SIGHUP).
        status, data = put_platform(p1.admin_port,
                                    config_for(p1, rate=2, extra=["extra1", "extra2"]),
                                    expect=None)
        check(status == 422 and "distributedRateLimits" in json.dumps(data),
              "E admin PUT changing the rate without a generation bump is rejected (422)",
              (status, data.get("code") if isinstance(data, dict) else data))
        check(not p1.reload(config_for(p1, rate=2, extra=["extra1", "extra2"])),
              "E SIGHUP changing the rate without a generation bump is rejected")
        state = bucket_state(redis, key)
        check(state and state["generation"] == 1 and state["rate"] == 1,
              "E the rejected candidates left the stored parameters alone", strip_time(state))

        # Generation bump: rate 2, generation 2; carried tokens are not topped up.
        status, data = put_platform(p1.admin_port,
                                    config_for(p1, rate=2, generation=2,
                                               extra=["extra1", "extra2"]), expect=None)
        check(status == 200, "E admin PUT rate 2 with generation 2 applies", (status, data))
        bumped = server_us(redis)
        rates.append((bumped, 2))
        allowed = burst_of(p1, 10, "after generation bump")
        state = bucket_state(redis, key)
        check(state["generation"] == 2 and state["rate"] == 2,
              "E Redis adopted generation 2 (rate 2)", strip_time(state))
        check(allowed < burst // 2, "E a generation bump grants no fresh burst", allowed)
        within_bound("after generation bump", rates)

        # Stale writer: a process still at generation 1 (boot has no local guard).
        p2 = run.gateway(stack, "e-p2-stale", lambda g: config_for(g, admin=False)).start()
        check(p2.get("/warm").status == 200, "E stale writer warm-up")
        time.sleep(1.1)
        burst_of(p2, 4, "stale writer (generation 1)")
        state = bucket_state(redis, key)
        check(state["generation"] == 2 and state["rate"] == 2,
              "E the stale writer cannot overwrite generation 2", strip_time(state))
        check(gauge(p2.metrics(), "distributed_rate_limit_stale_generation_total") >= 1,
              "E the stale writer's decisions are counted as stale")
        within_bound("stale writer", rates)

        # Invalid candidates keep the prior snapshot.
        before_policies = gauge(p1.metrics(), "distributed_rate_limit_policies")
        status, data = put_platform(p1.admin_port,
                                    config_for(p1, rate=1, generation=1,
                                               extra=["extra1", "extra2"]), expect=None)
        check(status == 422, "E rollback with a lower generation is rejected (422)", status)
        _, status_data, _ = api(p1.admin_port, "GET", "/v1/status")
        retained = sorted(status_data.get("retainedRevisions", []))
        old = [r for r in retained if r < max(retained)]
        rollback_status = None
        if old:
            revision = int(api(p1.admin_port, "GET", "/v1/config")[2]["etag"].strip('"'))
            rollback_status, body, _ = api(p1.admin_port, "POST", "/v1/config:rollback",
                                           {"targetRevision": old[0]}, if_match=revision)
            check(rollback_status == 422,
                  "E admin rollback to a revision with the older generation is rejected",
                  (rollback_status, body.get("code") if isinstance(body, dict) else body))
        broken = config_for(p1, rate=2, generation=2, extra=["extra1", "extra2"])
        broken["distributedRateLimits"][1]["routes"] = ["ghost"]
        status, data = put_platform(p1.admin_port, broken, expect=None)
        check(status == 422, "E a candidate naming a missing route is rejected (422)", status)
        check(gauge(p1.metrics(), "distributed_rate_limit_policies") == before_policies,
              "E the prior snapshot keeps serving its policies")
        time.sleep(1.1)
        allowed = burst_of(p1, 3, "after rejected candidates")
        check(allowed >= 1, "E after rejected candidates the bucket still refills (lower bound)",
              allowed)
        within_bound("after rejected candidates", rates)

        # Roll forward: the old parameters with a higher generation.
        status, data = put_platform(p1.admin_port,
                                    config_for(p1, rate=1, generation=3,
                                               extra=["extra1", "extra2"]), expect=None)
        check(status == 200, "E roll forward: rate 1 with generation 3 applies", (status, data))
        first = p1.get("/rev")
        adopted = server_us(redis)
        ledger.append((adopted, first.status == 200))
        rates.append((adopted, 1))   # adopted by this request at the latest
        burst_of(p1, 2, "after roll forward")
        state = bucket_state(redis, key)
        check(state["generation"] == 3 and state["rate"] == 1,
              "E Redis adopted generation 3 (rate 1)", strip_time(state))
        within_bound("after roll forward", rates)

        # Interrupted requests: the client hangs up right after sending; nothing leaks.
        before_x = redis.executions("evalsha")
        before_h = app.hits("/rev")
        before_m = p1.metrics()
        for _ in range(20):
            with socket.create_connection((HOST, p1.port), timeout=5) as sock:
                sock.sendall(encode_request("GET", "/rev"))
        time.sleep(1.0)
        metrics = p1.metrics()
        interrupted = {"requests": 20, "executions": redis.executions("evalsha") - before_x,
                       "upstreamHits": app.hits("/rev") - before_h,
                       "inFlight": gauge(metrics, "distributed_rate_limit_in_flight"),
                       "connections": connections(metrics),
                       "allowed": delta(metrics, before_m, checks, "allowed"),
                       "cancelled": delta(metrics, before_m, checks, "cancelled")}
        check(interrupted["executions"] <= 20, "E interrupted: at most one store call each",
              interrupted)
        check(interrupted["inFlight"] == 0 and interrupted["connections"] <= 4,
              "E interrupted: no in-flight check or connection leaked", interrupted)
        for _ in range(int(interrupted["allowed"])):
            ledger.append((server_us(redis), True))   # admitted while the client was gone
        time.sleep(1.1)
        allowed = burst_of(p1, 2, "after interrupted requests")
        check(allowed >= 1, "E after interrupted requests the bucket refills (lower bound)",
              allowed)
        within_bound("after interrupted requests", rates)
        evidence["phases"] = phases
        evidence["interrupted"] = interrupted
        evidence["rollbackStatus"] = rollback_status
        evidence["allowsTotal"] = sum(1 for _, ok in ledger if ok)
        evidence["serverElapsedUs"] = server_us(redis) - origin
        evidence["perProcess"] = {g.name: g.attempts for g in (p1, p2)}
        evidence["shutdownSeconds"] = {g.name: g.stop() for g in (p1, p2)}


def strip_time(state):
    if not state:
        return state
    return {k: v for k, v in state.items() if k != "updatedUs"}


# ================================================================== runner

CASE_FUNCTIONS = {"A": case_a, "B": case_b, "C": case_c, "D": case_d, "E": case_e}


def leaks(paths, extra_texts):
    """Names of the places where a credential or a Redis key shows up."""
    needles = [s for s in _SECRETS if s] + sorted(_KEYS) + [KEY_PREFIX]
    found = []
    for path in paths:
        try:
            text = Path(path).read_text(errors="replace")
        except OSError:
            continue
        if any(needle in text for needle in needles):
            found.append(str(path))
    for name, text in extra_texts.items():
        if any(needle in text for needle in needles):
            found.append(name)
    return found


def git_revision():
    try:
        result = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                                timeout=10, check=False,
                                cwd=Path(__file__).resolve().parent)
        return result.stdout.strip() or None
    except OSError:
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("binary", type=Path)
    parser.add_argument("--cases", default=",".join(CASES))
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--work-dir", type=Path, help="parent of the run's temporary directory")
    parser.add_argument("--keep", action="store_true", help="keep the run directory")
    args = parser.parse_args(argv)
    selected = [c.strip().upper() for c in args.cases.split(",") if c.strip()]
    if not selected or any(c not in CASES for c in selected):
        parser.error(f"--cases: choose from {','.join(CASES)}")
    binary = args.binary.resolve()
    if not binary.is_file():
        parser.error(f"{args.binary}: not a file")
    if args.work_dir:
        args.work_dir.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="rl09-", dir=args.work_dir))
    evidence_path = args.evidence or Path(tempfile.gettempdir()) / (
        f"ferrum-rl09-evidence-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}"
        f"-{os.getpid()}.json")
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    run = Run(binary, work)
    try:
        version = redis_fixture.redis_version(
            shutil.which(os.environ.get("FERRUM_REDIS_SERVER") or "redis-server") or "")
    except redis_fixture.FixtureError:
        version = None   # every case then fails when it starts its fixture
    report = {"schema": SCHEMA, "revision": git_revision(), "binary": str(binary),
              "redisVersion": version, "python": sys.version.split()[0],
              "startedAt": time.time(), "cases": {}}
    executed = failed = 0
    for case in selected:
        say(f"CASE {case}: {CASE_FUNCTIONS[case].__doc__.strip()}")
        record = {"startedAt": time.time()}
        report["cases"][case] = record
        started = time.monotonic()
        try:
            CASE_FUNCTIONS[case](run, record)
            record["result"] = "pass"
            say(f"PASS {case}")
        except AssertionError as error:
            record["result"] = "fail"
            record["failure"] = str(error)
            say(f"FAIL {case}: {error}")
            say(traceback.format_exc().rstrip())
        except Exception as error:  # noqa: BLE001 - an infrastructure error fails the case
            record["result"] = "fail"
            record["failure"] = f"{type(error).__name__}: {error}"
            say(f"FAIL {case} (error): {type(error).__name__}: {error}")
            say(traceback.format_exc().rstrip())
        executed += 1
        failed += record["result"] != "pass"
        record["seconds"] = round(time.monotonic() - started, 2)

    logs = [g.log for g in run.gateways]
    report["finishedAt"] = time.time()
    report["summary"] = {"executed": executed, "passed": executed - failed, "failed": failed,
                         "inconclusiveWaves": report["cases"].get("A", {}).get("inconclusive")}
    report["gatewayLogs"] = [str(p) for p in logs] if args.keep else "removed"
    text = json.dumps(report, indent=1, sort_keys=True, default=str)
    found = leaks(logs, {"evidence": text, "output": "\n".join(_OUTPUT)})
    if found:
        failed += 1
        report["summary"]["failed"] = failed
        report["leaks"] = found
        say(f"FAIL credential or Redis key found in: {', '.join(found)}")
        text = json.dumps(report, indent=1, sort_keys=True, default=str)
    else:
        say("PASS no credential or Redis key in output, evidence or gateway logs")
    evidence_path.write_text(text + "\n")
    if not args.keep:
        shutil.rmtree(work, ignore_errors=True)
    else:
        say(f"run directory kept: {work}")
    say(f"evidence: {evidence_path}")
    if executed == 0:
        say("FAIL no case executed")
        return 1
    if failed:
        say(f"FAILED {failed} of {executed} cases")
        return 1
    say(f"ALL DISTRIBUTED RATE LIMIT CASES PASSED ({executed})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
