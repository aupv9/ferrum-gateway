#!/usr/bin/env python3
"""FR-19 (RL-10) cluster helpers for tests/k8s/distributed_rate_limit.sh (stdlib only).

Host side:
  drl.py material --dir DIR --server-name NAME --realm REALM
      Generates the per-run Redis material with tests/integration/redis_fixture.py's PKI and ACL
      rules: a CA and server certificate (SAN = NAME only), the ACL file (default user off, an
      admin user, the scoped `ferrum-gw` user of design section 4.1 holding SHA-256 hashes only),
      redis.conf (TLS only), and the Secret layouts backend-v1/, backend-v2/ (rotation), admin/.
      Passwords are random, written once to 0600 files in the 0700 DIR and never printed;
      `hashes.json` holds the SHA-256 of the two application passwords (for ACL SETUSER).
  drl.py analyse SPEC.json
      Pure bound arithmetic over recorded phases (used by the shell script, also unit-tested).

In-cluster side (the `drl-load` pod mounts this file and redis_fixture.py from a ConfigMap and
the admin Secret at /etc/drl-admin):
  drl.py time | buckets SPEC | acl SPEC | burst SPEC | run SPEC | serve-counter
Every command prints one JSON document. Redis keys and credentials are never printed: buckets
are named by the caller and reported as presence, parameters and tokens only.
"""

import argparse
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import queue
import secrets
import shutil
import sys
import threading
import time

HERE = Path(__file__).resolve().parent
for candidate in (HERE, Path(__file__).parent, HERE.parent.parent.parent / "integration"):
    if (candidate / "redis_fixture.py").exists():
        sys.path.insert(0, str(candidate))
        break
import redis_fixture as rf  # noqa: E402

ADMIN_DIR = Path(os.environ.get("DRL_ADMIN_DIR", "/etc/drl-admin"))
ADMIN_USER = "drl-admin"
REDIS_PORT = 6380


# ------------------------------------------------------------------ host: material

def _write_secret(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(value)


def material(args):
    root = Path(args.dir)
    root.mkdir(mode=0o700, parents=True, exist_ok=False)
    pki = root / "pki"
    pki.mkdir(mode=0o700)
    made = rf.generate_pki(pki, args.server_name)
    digest = lambda secret: hashlib.sha256(secret.encode()).hexdigest()  # noqa: E731
    app = {"v1": secrets.token_hex(32), "v2": secrets.token_hex(32)}
    admin_password = secrets.token_hex(32)
    for version, password in app.items():
        d = root / f"backend-{version}"
        d.mkdir(mode=0o700)
        shutil.copyfile(made["ca"], d / "ca.crt")
        (d / "username").write_text(rf.APP_USER)
        _write_secret(d / "password", password)
    admin = root / "admin"
    admin.mkdir(mode=0o700)
    shutil.copyfile(made["ca"], admin / "ca.crt")
    (admin / "username").write_text(ADMIN_USER)
    _write_secret(admin / "password", admin_password)
    server = root / "server"
    server.mkdir(mode=0o700)
    for name in ("cert", "key"):
        shutil.copyfile(made[name], server / f"server.{'crt' if name == 'cert' else 'key'}")
    shutil.copyfile(made["ca"], server / "ca.crt")
    # Same rules as RedisFixture._start: default user off, admin, scoped application user.
    acl = (
        "user default off resetpass resetkeys resetchannels -@all\n"
        f"user {ADMIN_USER} on #{digest(admin_password)} ~* &* +@all\n"
        f"user {rf.APP_USER} on #{digest(app['v1'])} resetkeys ~{rf.KEY_PREFIX}{args.realm}:* "
        "resetchannels -@all " + " ".join(f"+{c}" for c in rf.APP_COMMANDS) + "\n"
    )
    _write_secret(server / "users.acl", acl)
    (server / "redis.conf").write_text("\n".join([
        "bind * -::*", "protected-mode no", "port 0", f"tls-port {REDIS_PORT}",
        "tls-cert-file /conf/server.crt", "tls-key-file /conf/server.key",
        "tls-ca-cert-file /conf/ca.crt", "tls-auth-clients no",
        'tls-protocols "TLSv1.2 TLSv1.3"', "aclfile /conf/users.acl", "dir /data",
        'save ""', "appendonly no", "daemonize no", "databases 1", 'logfile ""', "",
    ]))
    (root / "hashes.json").write_text(json.dumps({v: digest(p) for v, p in app.items()}))
    for path in (made["ca"], made["other_ca"], made["cert"], made["key"]):
        Path(path).unlink(missing_ok=True)
    pki.rmdir()
    print(json.dumps({"ok": True, "realm": args.realm, "serverName": args.server_name}))


# ------------------------------------------------------------------ in-cluster: Redis admin

def admin_client(redis_host, server_name):
    client = rf.RespClient.connect(REDIS_PORT, ca_file=ADMIN_DIR / "ca.crt",
                                   server_name=server_name, host=redis_host)
    client.call("AUTH", (ADMIN_DIR / "username").read_text().strip(),
                (ADMIN_DIR / "password").read_text().strip())
    return client


def redis_time_us(client):
    sec, usec = client.call("TIME")
    return int(sec) * 1_000_000 + int(usec)


def cmd_time(spec):
    with admin_client(spec["redis"], spec["serverName"]) as client:
        return {"now_us": redis_time_us(client)}


def cmd_buckets(spec):
    """Presence and state of named bucket identities; SCAN count of the realm (no keys printed)."""
    realm = spec["realm"]
    out = {"buckets": {}}
    with admin_client(spec["redis"], spec["serverName"]) as client:
        out["now_us"] = redis_time_us(client)
        for ident in spec["identities"]:
            key = rf.bucket_key(realm, ident["gateway"], ident["owner"], ident["kind"], ident["id"])
            value = client.call("GET", key)
            entry = {"present": value is not None}
            if value is not None:
                parts = value.decode().split(":")
                if len(parts) == 6:
                    entry.update(generation=int(parts[1]), rate=int(parts[2]), burst=int(parts[3]),
                                 tokens=int(parts[4]) / 1e6, updated_us=int(parts[5]))
                else:
                    entry["malformed"] = True
                entry["pttl_ms"] = client.call("PTTL", key)
            out["buckets"][ident["name"]] = entry
        cursor, count = b"0", 0
        while True:
            cursor, keys = client.call("SCAN", cursor, "MATCH", f"{rf.KEY_PREFIX}{realm}:*",
                                       "COUNT", 1000)
            count += len(keys)
            if cursor in (b"0", "0"):
                break
        out["realm_keys"] = count
        stats = client.call("INFO", "commandstats").decode()
        for line in stats.splitlines():
            if line.startswith("cmdstat_evalsha:"):
                fields = dict(f.split("=", 1) for f in line.split(":", 1)[1].split(","))
                # `calls` also counts EVALSHA answered NOSCRIPT (failed_calls): the script did not
                # run, the client loads it and resends once (design 4.1). Executions = the rest.
                out["evalsha_failed"] = int(fields.get("failed_calls", 0))
                out["evalsha_calls"] = int(fields["calls"]) - out["evalsha_failed"]
        out.setdefault("evalsha_calls", 0)
        out.setdefault("evalsha_failed", 0)
    return out


def cmd_acl(spec):
    """Add (`#hash`) or remove (`!hash`) one password hash of the application user."""
    digest = spec["hash"]
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise SystemExit("acl: hash must be 64 lowercase hex characters")
    rule = ("#" if spec["op"] == "add" else "!") + digest
    with admin_client(spec["redis"], spec["serverName"]) as client:
        client.call("ACL", "SETUSER", rf.APP_USER, rule)
        listed = client.call("ACL", "GETUSER", rf.APP_USER)
        fields = dict(zip(listed[0::2], listed[1::2]))
        hashes = [h.decode() for h in fields.get(b"passwords", [])]
    return {"ok": True, "passwords": len(hashes), "has_hash": digest in hashes}


# ------------------------------------------------------------------ in-cluster: traffic

def classify(status, body):
    if status != 200:
        return None
    text = body[:64].decode(errors="replace").strip()
    if text.startswith("counter"):
        return "counter"
    if text.startswith("echo-"):
        return "echo"
    return "other"


class Sender:
    """Keep-alive connections per (host, port); reconnects after an error."""

    def __init__(self, timeout=3.0):
        self.timeout = timeout
        self.conns = {}

    def send(self, target):
        key = (target["ip"], target.get("port", 80))
        started = time.monotonic()
        for attempt in (0, 1):
            conn = self.conns.get(key)
            fresh = conn is None
            if fresh:
                conn = http.client.HTTPConnection(key[0], key[1], timeout=self.timeout)
                self.conns[key] = conn
            try:
                headers = {"Host": target["host"], **target.get("headers", {})}
                conn.request("GET", target.get("path", "/"), headers=headers)
                resp = conn.getresponse()
                body = resp.read()
                if resp.getheader("connection", "").lower() == "close":
                    conn.close()
                    self.conns.pop(key, None)
                return {"status": resp.status, "retry_after": resp.getheader("retry-after"),
                        "body": classify(resp.status, body),
                        "ms": round((time.monotonic() - started) * 1000, 1)}
            except (OSError, http.client.HTTPException) as exc:
                conn.close()
                self.conns.pop(key, None)
                # A keep-alive connection the server closed meanwhile is retried once on a fresh
                # one; any other failure is reported as an error, never counted as an allow.
                if fresh or attempt == 1:
                    return {"status": 0, "error": type(exc).__name__,
                            "ms": round((time.monotonic() - started) * 1000, 1)}
        return {"status": 0, "error": "unreachable"}


def summarise(results):
    out = {"sent": len(results), "status": {}, "errors": {}, "bodies": {}, "retry_after": {}}
    for r in results:
        out["status"][str(r["status"])] = out["status"].get(str(r["status"]), 0) + 1
        if r.get("error"):
            out["errors"][r["error"]] = out["errors"].get(r["error"], 0) + 1
        if r.get("body"):
            out["bodies"][r["body"]] = out["bodies"].get(r["body"], 0) + 1
        if r["status"] == 429:
            ra = str(r.get("retry_after"))
            out["retry_after"][ra] = out["retry_after"].get(ra, 0) + 1
    out["allowed"] = out["status"].get("200", 0)
    out["denied"] = out["status"].get("429", 0)
    out["other"] = out["sent"] - out["allowed"] - out["denied"]
    return out


def cmd_burst(spec):
    """Concurrent requests behind a barrier, bracketed with Redis TIME.

    `concurrency` threads each take every n-th request, wait at one barrier, then send their
    share back to back on one keep-alive connection per target.
    """
    requests = spec["requests"]
    n = max(1, min(len(requests), spec.get("concurrency", 16)))
    barrier = threading.Barrier(n)
    results = [None] * len(requests)

    def worker(index):
        sender = Sender()
        try:
            barrier.wait(timeout=30)
        except threading.BrokenBarrierError:
            pass
        for i in range(index, len(requests), n):
            result = sender.send(requests[i])
            result["tag"] = requests[i].get("tag", "")
            results[i] = result

    with admin_client(spec["redis"], spec["serverName"]) as client:
        t0 = redis_time_us(client)
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        t1 = redis_time_us(client)
    by_tag = {}
    for r in results:
        by_tag.setdefault(r["tag"], []).append(r)
    return {"t0_us": t0, "t1_us": t1, "barrier_broken": barrier.broken, "total": summarise(results),
            "by_tag": {tag: summarise(rs) for tag, rs in sorted(by_tag.items())}}


def cmd_run(spec):
    """Open-loop load at `rps` over weighted targets until `duration_s` or the stop file.

    With `window_after_s`, Redis TIME is sampled when the window opens; requests sent from then
    on form the window (the run ends `window_s` later), so a drained bucket starts the window.
    """
    targets = spec["targets"]
    weights = [t.get("weight", 1) for t in targets]
    total_w = sum(weights)
    # Deterministic weighted interleaving (smooth weighted round robin).
    current = [0] * len(targets)

    def pick():
        for i, w in enumerate(weights):
            current[i] += w
        best = max(range(len(targets)), key=lambda i: current[i])
        current[best] -= total_w
        return best

    rps = float(spec["rps"])
    duration = float(spec.get("duration_s", 600))
    stop_file = spec.get("stop_file")
    window_after = spec.get("window_after_s")
    window_len = spec.get("window_s")
    if window_after is not None:
        duration = window_after + window_len
    work = queue.Queue()
    results = []
    lock = threading.Lock()
    window = {}

    def worker():
        sender = Sender()
        while True:
            item = work.get()
            if item is None:
                return
            index, due, in_window, second = item
            delay = due - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            result = sender.send(targets[index])
            result.update(tag=targets[index].get("tag", ""), window=in_window, second=second)
            with lock:
                results.append(result)

    workers = [threading.Thread(target=worker, daemon=True)
               for _ in range(int(spec.get("workers", 32)))]
    for w in workers:
        w.start()
    with admin_client(spec["redis"], spec["serverName"]) as client:
        t0 = redis_time_us(client)
        start = time.monotonic()
        n = 0
        in_window = False
        while True:
            due = start + n / rps
            now = time.monotonic()
            elapsed = due - start
            if elapsed >= duration or (stop_file and n % 10 == 0 and os.path.exists(stop_file)):
                break
            if window_after is not None and not in_window and elapsed >= window_after:
                # Let every request sent before the window finish its decision first.
                settle = time.monotonic() + 5
                while time.monotonic() < settle:
                    with lock:
                        if len(results) >= n:
                            break
                    time.sleep(0.001)
                window["w0_us"] = redis_time_us(client)
                in_window = True
            if due > now:
                time.sleep(min(due - now, 0.05))
                continue
            work.put((pick(), due, in_window, int(elapsed)))
            n += 1
        for _ in workers:
            work.put(None)
        for w in workers:
            w.join(timeout=30)
        t1 = redis_time_us(client)
    if in_window:
        window["w1_us"] = t1
        window.update(summarise([r for r in results if r["window"]]))
    by_tag = {}
    timeline = {}
    for r in results:
        by_tag.setdefault(r["tag"], []).append(r)
        if r["status"] == 200:
            timeline[r["second"]] = timeline.get(r["second"], 0) + 1
    return {"t0_us": t0, "t1_us": t1, "rps": rps, "total": summarise(results),
            "by_tag": {tag: summarise(rs) for tag, rs in sorted(by_tag.items())},
            "window": window or None,
            "allowed_per_second": [timeline.get(s, 0) for s in range(max(timeline, default=-1) + 1)]}


# ------------------------------------------------------------------ in-cluster: counting upstream

class CounterHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    counts = {}
    lock = threading.Lock()

    def do_GET(self):  # noqa: N802
        if self.path == "/__count":
            with self.lock:
                body = json.dumps(self.counts).encode()
        else:
            with self.lock:
                host = self.headers.get("host", "")
                self.counts[host] = self.counts.get(host, 0) + 1
            body = b"counter\n"
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def serve_counter():
    server = ThreadingHTTPServer(("0.0.0.0", 8080), CounterHandler)
    server.daemon_threads = True
    server.serve_forever()


# ------------------------------------------------------------------ host: bound arithmetic

def bound(burst, rate, elapsed_us):
    """Plan: allows <= burst + floor(rate * elapsed_us / 1_000_000)."""
    return burst + (rate * elapsed_us) // 1_000_000


def analyse(spec):
    """Checks for one epoch: cumulative bound at every segment end, per-segment bound, windows."""
    burst, rate, origin = spec["burst"], spec["rate"], spec["origin_us"]
    cumulative = 0
    rows = []
    ok = True
    for seg in spec["segments"]:
        cumulative += seg["allowed"]
        cum_bound = bound(burst, rate, seg["t1_us"] - origin)
        seg_bound = bound(burst, rate, seg["t1_us"] - seg["t0_us"])
        row = {"name": seg["name"], "allowed": seg["allowed"], "cumulative": cumulative,
               "cumulative_bound": cum_bound, "segment_bound": seg_bound,
               "elapsed_s": round((seg["t1_us"] - origin) / 1e6, 3),
               "within": cumulative <= cum_bound and seg["allowed"] <= seg_bound}
        win = seg.get("window")
        if win:
            span = win["w1_us"] - win["w0_us"]
            replenished = rate * span / 1e6
            row["window"] = {"seconds": round(span / 1e6, 3), "allowed": win["allowed"],
                             "replenished": round(replenished, 1),
                             "consumed_pct": round(100 * win["allowed"] / replenished, 2),
                             "bound": bound(burst, rate, span),
                             "errors": win["other"]}
            row["within"] = row["within"] and win["allowed"] <= bound(burst, rate, span)
            if seg.get("healthy"):
                row["window"]["healthy_ok"] = (win["allowed"] >= 0.95 * replenished
                                               and win["other"] == 0)
                row["within"] = row["within"] and row["window"]["healthy_ok"]
        ok = ok and row["within"]
        rows.append(row)
    return {"ok": ok, "rows": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("material")
    m.add_argument("--dir", required=True)
    m.add_argument("--server-name", required=True)
    m.add_argument("--realm", required=True)
    for name in ("time", "buckets", "acl", "burst", "run", "analyse"):
        p = sub.add_parser(name)
        p.add_argument("spec", help="JSON text, or @FILE")
    sub.add_parser("serve-counter")
    args = parser.parse_args(argv)
    if args.cmd == "material":
        return material(args)
    if args.cmd == "serve-counter":
        return serve_counter()
    text = args.spec
    if text.startswith("@"):
        text = Path(text[1:]).read_text()
    spec = json.loads(text)
    handler = {"time": cmd_time, "buckets": cmd_buckets, "acl": cmd_acl, "burst": cmd_burst,
               "run": cmd_run, "analyse": analyse}[args.cmd]
    print(json.dumps(handler(spec)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
