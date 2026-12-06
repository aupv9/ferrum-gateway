#!/usr/bin/env python3
"""Gateway descriptors per client connection and upstream pool shape (INDICATIVE, Linux only).

Reproduces the table in docs/benchmarks/local-scale.md ("Gateway fds per client connection and the upstream pool").
Needs /proc (Linux). Standard library only. Prints one JSON document on stdout, progress on stderr.

  docker run --rm --user 0 --ulimit nofile=1048576:1048576 -v ferrum-scale-bin:/opt/ferrum:ro -v "$PWD/tests/scale:/s:ro" --entrypoint python3 ferrum-scale:local /s/fd_pairing.py /opt/ferrum/ferrum > result.json

Steps (all against one gateway, one upstream that counts accept()ed connections):
  baseline            fds of the idle gateway
  idle_clients        N client connections, no request: fds
  sequential          one request on each connection, then 3 more rounds (4N requests): upstream connections opened
  concurrent          N simultaneous requests against an upstream that answers after 0.3 s: upstream connections opened, peak fds
  after_close         all clients closed, then +settle s and +2*settle s: fds (31 + idle pooled upstream connections)
The expected shape and its causes are in the doc; this file only measures.
"""
import argparse
import collections
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"
DELAY = {"s": 0.0}


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if DELAY["s"]:
            time.sleep(DELAY["s"])
        # headers and body in ONE write: two writes hit Nagle plus delayed ACK (about 40 ms per request) and the idle client
        # connections then outlive the gateway's 10 s header timeout before their first request
        self.wfile.write(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")

    def log_message(self, *_):
        pass


class Counting(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 2048
    accepted = 0

    def get_request(self):
        conn = super().get_request()
        Counting.accepted += 1
        return conn

    def handle_error(self, request, client_address):
        pass


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


def fds(pid):
    return len(os.listdir(f"/proc/{pid}/fd"))


def get(sock):
    """One GET; returns the status, or None if the gateway had closed the connection (counted, not fatal)."""
    try:
        sock.settimeout(30)
        sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        data = b""
        while b"\r\n\r\n" not in data or not data.endswith(b"ok"):
            chunk = sock.recv(4096)
            if not chunk:
                return None
            data += chunk
        return int(data.split(b" ", 2)[1])
    except OSError:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--clients", type=int, default=400)
    ap.add_argument("--settle", type=float, default=15.0)
    ap.add_argument("--pause", type=float, default=2.0, help="seconds between opening the idle connections and counting fds")
    a = ap.parse_args()
    if not os.path.isdir("/proc/self/fd"):
        sys.exit("needs Linux /proc")
    upstream = Counting((HOST, 0), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    gport = free_port()
    config = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{gport}", "protocol": "http"}],
        "routes": [{"id": "r", "listener": "http", "host": "localhost", "pathPrefix": "/", "upstream": "up"}],
        "upstreams": [{"id": "up", "endpoints": [{"address": f"{HOST}:{upstream.server_address[1]}", "weight": 1}]}],
    }
    path = Path(tempfile.mkdtemp(prefix="fdpair-")) / "ferrum.json"
    path.write_text(json.dumps(config))
    proc = subprocess.Popen([a.binary, "run", str(path)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    out = {"binary": a.binary, "binary_sha256": hashlib.sha256(Path(a.binary).read_bytes()).hexdigest(),
           "clients": a.clients, "settle_s": a.settle, "label": "INDICATIVE: single host, not a benchmark"}
    try:
        for _ in range(200):
            try:
                socket.create_connection((HOST, gport), timeout=0.3).close()
                break
            except OSError:
                time.sleep(0.05)
        else:
            sys.exit("gateway did not start")
        pid = proc.pid
        # prime once so lazily created descriptors exist, then let the probe connection close
        with socket.create_connection((HOST, gport)) as warm:
            assert get(warm) == 200
        time.sleep(1.0)
        pool_after_warm = fds(pid)
        out["baseline"] = {"fds": pool_after_warm, "note": "after one warm-up request (one idle pooled upstream connection included)"}
        clients = [socket.create_connection((HOST, gport), timeout=30) for _ in range(a.clients)]
        time.sleep(a.pause)
        n = fds(pid)
        out["idle_clients"] = {"fds": n, "delta": n - pool_after_warm, "fds_per_client": round((n - pool_after_warm) / a.clients, 3)}
        before = Counting.accepted
        ok = 0
        per_round = []
        t_seq = time.monotonic()
        for _round in range(4):
            got = 0
            for c in clients:
                got += get(c) == 200
            per_round.append(got)
            ok += got
        out["sequential"] = {"requests": 4 * a.clients, "ok": ok, "ok_per_round": per_round,
                             "wall_s": round(time.monotonic() - t_seq, 2),
                             "upstream_connections_opened": Counting.accepted - before, "fds": fds(pid)}
        DELAY["s"] = 0.3
        before = Counting.accepted
        peak = [0]
        stop = threading.Event()

        def sample():
            while not stop.is_set():
                peak[0] = max(peak[0], fds(pid))
                time.sleep(0.02)

        threading.Thread(target=sample, daemon=True).start()
        results = []

        def one(c):
            results.append(get(c))

        threads = [threading.Thread(target=one, args=(c,)) for c in clients]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        stop.set()
        DELAY["s"] = 0.0
        out["concurrent"] = {"requests": a.clients, "ok": sum(r == 200 for r in results),
                             "outcomes": {str(k): v for k, v in sorted(collections.Counter(results).items(), key=lambda kv: str(kv[0]))},
                             "upstream_delay_s": 0.3,
                             "upstream_connections_opened": Counting.accepted - before, "peak_fds": peak[0]}
        for c in clients:
            c.close()
        time.sleep(a.settle)
        f1 = fds(pid)
        time.sleep(a.settle)
        f2 = fds(pid)
        out["after_close"] = {"fds_after_settle": f1, "fds_after_2x_settle": f2,
                              "idle_pooled_upstream_estimate": f2 - (pool_after_warm - 1),
                              "note": "estimate = fds minus the idle gateway baseline measured before the warm-up connection"}
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
