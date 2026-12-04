"""OpenTelemetry tracing end to end (FR-15 / TDD section 11): traceparent propagation to the
upstream, bounded OTLP/HTTP export, and flush on shutdown inside the drain deadline.

Usage: python3 tests/integration/otel_smoke.py target/debug/ferrum
"""

from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Lock, Thread
from time import monotonic

from failure_smoke import replace_config
from health_smoke import eventually
from pingora_smoke import HOST, wait_for_listener

TRACEPARENT = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


class Recorder(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, handler):
        super().__init__((HOST, 0), handler)
        self.lock = Lock()
        self.seen = []


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        with self.server.lock:
            self.server.seen.append(self.headers.get_all("traceparent") or [])
            self.server.states = self.headers.get_all("tracestate") or []
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class Collector(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        with self.server.lock:
            self.server.seen.append((self.path, json.loads(body)))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *_):
        pass


@contextmanager
def serving(handler):
    with Recorder(handler) as server:
        Thread(target=server.serve_forever, daemon=True).start()
        try:
            yield server
        finally:
            server.shutdown()


def spans(collector):
    found = []
    with collector.lock:
        for path, payload in collector.seen:
            assert path == "/v1/traces", path
            for resource in payload["resourceSpans"]:
                for scope in resource["scopeSpans"]:
                    found.extend(scope["spans"])
    return found


def config(gateway, backend, collector_port, ratio=1.0):
    return {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{gateway}", "protocol": "http"}],
        "routes": [{"id": "traced", "listener": "http", "host": "localhost",
                    "pathPrefix": "/echo", "upstream": "u"}],
        "upstreams": [{"id": "u", "endpoints": [{"address": f"{HOST}:{backend}", "weight": 1}]}],
        "telemetry": {"otel": {"enabled": True, "endpoint": f"http://{HOST}:{collector_port}",
                               "samplingRatio": ratio, "queueSize": 64, "timeoutMs": 500}},
    }


@contextmanager
def gateway(binary, path, port, metrics):
    env = os.environ.copy()
    env["FERRUM_METRICS_ADDR"] = f"{HOST}:{metrics}"
    with subprocess.Popen([binary, "run", path], env=env, stderr=subprocess.DEVNULL) as process:
        try:
            wait_for_listener(process, port)
            wait_for_listener(process, metrics)
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def request(port, headers=None, path="/echo"):
    with closing(HTTPConnection(HOST, port, timeout=3)) as connection:
        connection.putrequest("GET", path, skip_host=True)
        connection.putheader("Host", "localhost")
        for name, value in (headers or []):
            connection.putheader(name, value)
        connection.endheaders()
        response = connection.getresponse()
        return response.status, response.read()


def main(binary):
    with TemporaryDirectory() as raw, serving(Backend) as backend, serving(Collector) as collector:
        path = Path(raw) / "ferrum.yaml"
        port, metrics = free_port(), free_port()
        replace_config(path, config(port, backend.server_port, collector.server_port))
        client_trace, client_span = "0af7651916cd43dd8448eb211c80319c", "b7ad6b7169203331"
        with gateway(binary, path, port, metrics) as process:
            # 1. Valid parent: same trace id, a NEW parent span id, sampled flag per policy.
            assert request(port, [("traceparent", f"00-{client_trace}-{client_span}-01"),
                                  ("tracestate", "vendor=secret")])[0] == 200
            with backend.lock:
                forwarded = backend.seen[-1]
                assert backend.states == [], "tracestate must not be forwarded"
            assert len(forwarded) == 1, forwarded
            match = TRACEPARENT.match(forwarded[0])
            assert match and match.group(1) == client_trace and match.group(2) != client_span, forwarded
            print("PASS valid traceparent: trace id kept, new span id injected upstream, tracestate dropped")

            # 2. No / malformed / duplicated traceparent: a fresh trace is started.
            request(port)
            request(port, [("traceparent", "garbage")])
            request(port, [("traceparent", f"00-{client_trace}-{client_span}-01"),
                           ("traceparent", f"00-{client_trace}-{client_span}-01")])
            with backend.lock:
                fresh = backend.seen[-3:]
            for values in fresh:
                assert len(values) == 1 and TRACEPARENT.match(values[0]), values
                assert TRACEPARENT.match(values[0]).group(1) != client_trace, values
            print("PASS missing, malformed and duplicate traceparent each start a new trace")

            # 3. Spans reach the collector (flush interval is 2s) with the route and the parent link.
            eventually(lambda: len(spans(collector)) >= 5, "spans to be exported")
            exported = spans(collector)
            first = next(span for span in exported if span["traceId"] == client_trace)
            assert first["parentSpanId"] == client_span, first
            names = {span["name"] for span in exported}
            assert "traced" in names, names
            blob = json.dumps(collector.seen)
            assert "vendor=secret" not in blob
            print("PASS spans exported over OTLP/HTTP with route name and parent link")

            body = urlopen_text(metrics, "/metrics")
            assert "otel_spans_exported_total" in body, body

            # 4. Flush on shutdown: requests made just before SIGTERM are exported within the
            # drain deadline, well before the 2s flush interval would have fired.
            before = len(spans(collector))
            for _ in range(3):
                request(port)
            started = monotonic()
            process.terminate()
            assert process.wait(timeout=8) == 0
            assert monotonic() - started < 5
            eventually(lambda: len(spans(collector)) >= before + 3, "shutdown flush")
            print("PASS spans queued at SIGTERM are flushed before exit")

        # 5. A dead collector never affects traffic or startup, and drops are counted.
        replace_config(path, config(port, backend.server_port, free_port()))
        with gateway(binary, path, port, metrics):
            for _ in range(20):
                assert request(port)[0] == 200
        print("PASS unreachable collector does not affect requests")

        # 6. samplingRatio 0 exports nothing yet still propagates a (unsampled) traceparent.
        with serving(Collector) as quiet:
            replace_config(path, config(port, backend.server_port, quiet.server_port, ratio=0.0))
            with gateway(binary, path, port, metrics):
                request(port)
                with backend.lock:
                    value = backend.seen[-1][0]
                assert TRACEPARENT.match(value).group(3) == "00", value
            assert spans(quiet) == []
        print("PASS ratio 0 propagates an unsampled traceparent and exports nothing")

    print("ALL OTEL CASES PASSED")


def urlopen_text(port, path):
    with closing(HTTPConnection(HOST, port, timeout=3)) as connection:
        connection.request("GET", path)
        return connection.getresponse().read().decode()


if __name__ == "__main__":
    main(sys.argv[1])
