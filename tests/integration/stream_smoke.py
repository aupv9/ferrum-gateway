"""F-046 black-box: a route with `timeoutMs: 0` streams past the gateway's 30 s default deadline.

A Server-Sent Events upstream sends one event every 7 s for 35 s. Three routes read it at once:
`timeoutMs: 0` must deliver the whole stream, a route that keeps the default must be cut at 30 s,
and an explicit `timeoutMs` must still be enforced. The 5-minute idle bound of `timeoutMs: 0`
is pinned by a unit test (`f046_zero_route_timeout_bounds_idle_gaps_only`), not here.
Runs for about 35 s.
"""

from contextlib import closing
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time

from failure_smoke import gateway, replace_config
from pingora_smoke import HOST

EVENTS = 6  # at 0, 7, ..., 35 s: the last one is past the 30 s default deadline
GAP = 7.0
DEFAULT_DEADLINE = 30.0
SHORT_TIMEOUT_MS = 2000


class EventStream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        try:
            for index in range(EVENTS):
                if index:
                    time.sleep(GAP)
                event = f"data: {index}\n\n".encode()
                self.wfile.write(b"%x\r\n%s\r\n" % (len(event), event))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
        except OSError:
            pass  # the gateway cut the stream (default and short routes)

    def log_message(self, *_):
        pass


class Upstream(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, *_):
        pass  # a stream cut by the gateway resets the connection; that is the expected outcome


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


def read_stream(port, path, results):
    """Record (seconds until the stream ended, events received, ended cleanly)."""
    started = time.monotonic()
    body, complete = b"", False
    with closing(HTTPConnection(HOST, port, timeout=DEFAULT_DEADLINE + 2 * GAP)) as connection:
        try:
            connection.request("GET", path, headers={"Host": "localhost", "Accept": "text/event-stream"})
            response = connection.getresponse()
            assert response.status == 200, (path, response.status)
            while chunk := response.read1(4096):
                body += chunk
            complete = True
        except (HTTPException, OSError):
            pass
    results[path] = (time.monotonic() - started, body.count(b"data: "), complete)


def main(binary):
    upstream = Upstream((HOST, 0), EventStream)
    Thread(target=upstream.serve_forever, daemon=True).start()
    port = free_port()
    routes = [
        {"id": "unbounded", "pathPrefix": "/unbounded", "timeoutMs": 0},
        {"id": "default", "pathPrefix": "/default"},
        {"id": "short", "pathPrefix": "/short", "timeoutMs": SHORT_TIMEOUT_MS},
    ]
    cfg = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{port}", "protocol": "http"}],
        "routes": [dict(r, listener="http", host="localhost", upstream="events") for r in routes],
        "upstreams": [{"id": "events", "endpoints": [
            {"address": f"{HOST}:{upstream.server_port}", "weight": 1}]}],
    }
    try:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "ferrum.yaml"
            replace_config(path, cfg)
            with gateway(binary, path, port, quiet=True):
                results = {}
                readers = [Thread(target=read_stream, args=(port, f"/{r['id']}", results))
                           for r in routes]
                for reader in readers:
                    reader.start()
                for reader in readers:
                    reader.join()

                seconds, events, complete = results["/unbounded"]
                assert complete and events == EVENTS and seconds > DEFAULT_DEADLINE, results
                print(f"PASS timeoutMs: 0 streams past the 30 s default "
                      f"({events}/{EVENTS} events in {seconds:.1f} s)")

                seconds, events, complete = results["/default"]
                assert not complete and events < EVENTS, results
                assert DEFAULT_DEADLINE - 1 < seconds < DEFAULT_DEADLINE + GAP - 1, results
                print(f"PASS a route without timeoutMs keeps the 30 s default "
                      f"(cut at {seconds:.1f} s after {events} events)")

                seconds, events, complete = results["/short"]
                assert not complete and events == 1, results
                assert seconds < SHORT_TIMEOUT_MS / 1000 + 1, results
                print(f"PASS an explicit timeoutMs is still enforced (cut at {seconds:.1f} s)")
    finally:
        upstream.shutdown()


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
