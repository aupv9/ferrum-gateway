"""FR-08 black-box: safe retry only for idempotent empty-body requests, bounded by route budget."""

from contextlib import closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Thread, Lock

from failure_smoke import gateway, replace_config
from pingora_smoke import HOST
import socket


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def respond(self):
        length = int(self.headers.get("content-length") or 0)
        if length:
            self.rfile.read(length)
        with self.server.lock:
            self.server.seen.append(self.command)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = respond

    def log_message(self, *_):
        pass


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


def call(port, method, path, body=None):
    with closing(HTTPConnection(HOST, port, timeout=3)) as c:
        c.request(method, path, body=body, headers={"Host": "localhost"})
        r = c.getresponse()
        r.read()
        return r.status


def main(binary):
    dead = free_port()
    live = ThreadingHTTPServer((HOST, 0), Backend)
    live.seen, live.lock = [], Lock()
    Thread(target=live.serve_forever, daemon=True).start()
    port = free_port()
    routes = [
        {"id": "full", "pathPrefix": "/full", "upstream": "mixed",
         "retry": {"maxExtraAttempts": 1, "budgetPercent": 100}},
        {"id": "tight", "pathPrefix": "/tight", "upstream": "mixed",
         "retry": {"maxExtraAttempts": 1, "budgetPercent": 1}},
        {"id": "floor", "pathPrefix": "/floor", "upstream": "mixed",
         "retry": {"maxExtraAttempts": 1, "budgetPercent": 1, "minRetriesPerSecond": 50}},
        {"id": "floorlow", "pathPrefix": "/floorlow", "upstream": "mixed",
         "retry": {"maxExtraAttempts": 1, "budgetPercent": 1, "minRetriesPerSecond": 1}},
    ]
    cfg = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{port}", "protocol": "http"}],
        "routes": [dict(r, listener="http", host="localhost") for r in routes],
        "upstreams": [{"id": "mixed", "endpoints": [
            {"address": f"{HOST}:{dead}", "weight": 1},
            {"address": f"{HOST}:{live.server_port}", "weight": 1}]}],
    }
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "ferrum.yaml"
        replace_config(path, cfg)
        with gateway(binary, path, port, quiet=True):
            gets = [call(port, "GET", "/full/x") for _ in range(20)]
            assert gets == [200] * 20, gets
            print("PASS idempotent GET is retried past a refused endpoint (budget 100%)")

            with live.lock:
                live.seen.clear()
            posts = [call(port, "POST", "/full/x", b"payload") for _ in range(20)]
            ok = posts.count(200)
            assert 0 < ok < 20 and posts.count(502) == 20 - ok, posts
            with live.lock:
                assert live.seen.count("POST") == ok, "a POST was replayed"
            print("PASS POST is never replayed after a connect error")

            # About half of the first attempts hit the refused endpoint; at most 10 banked retries
            # (earned by the calls above) can hide that.
            tight = [call(port, "GET", "/tight/x") for _ in range(60)]
            assert tight.count(502) >= 15, tight
            print("PASS route.retry.budgetPercent bounds retries")

            # FR-08 floor: with the same 1% budget, `minRetriesPerSecond` lets a low-traffic route
            # retry (every GET succeeds), but only as many as the floor allows within the burst.
            floored = [call(port, "GET", "/floor/x") for _ in range(20)]
            assert floored.count(200) >= 18, floored
            print("PASS route.retry.minRetriesPerSecond floor lets a low-traffic route retry")
            burst = [call(port, "GET", "/floorlow/x") for _ in range(30)]
            assert burst.count(502) >= 8, burst  # floor of 1/s cannot cover ~15 failures
            print("PASS the retry floor is bounded: a failure burst beyond it is not amplified")
            # Review finding: a route with a low floor on the same upstream must not shrink the
            # bucket of the route with the high floor (FR-08).
            again = [call(port, "GET", "/floor/x") for _ in range(20)]
            assert again.count(200) >= 18, again
            print("PASS a low floor on the same upstream does not shrink a high floor")
    live.shutdown()


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
