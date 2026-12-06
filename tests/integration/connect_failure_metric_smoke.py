"""F-037: upstream connect failures are visible on /metrics by kind.

A refused upstream (nothing listening) increments `upstream_connect_failures_total{kind="refused"}`;
a healthy upstream does not. The counter has exactly four series (no endpoint or route labels).

Usage: python3 tests/integration/connect_failure_metric_smoke.py target/debug/ferrum
"""
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST = "127.0.0.1"


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


class Ok(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_):
        pass


def get(port, host):
    with socket.create_connection((HOST, port), timeout=5) as conn:
        conn.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while chunk := conn.recv(65536):
            data += chunk
    return int(data.split(b" ", 2)[1])


def metrics(port):
    with socket.create_connection((HOST, port), timeout=3) as conn:
        conn.sendall(b"GET /metrics HTTP/1.0\r\n\r\n")
        body = b""
        while chunk := conn.recv(65536):
            body += chunk
    series = {}
    for line in body.decode().splitlines():
        if line.startswith("upstream_connect_failures_total{"):
            label, value = line.rsplit(" ", 1)
            series[label.split('kind="')[1].rstrip('"}')] = int(float(value))
    return series


def main(binary):
    healthy = ThreadingHTTPServer((HOST, 0), Ok)
    healthy.daemon_threads = True
    threading.Thread(target=healthy.serve_forever, daemon=True).start()
    dead_port = free_port()  # nothing listens here: connect is refused
    gateway, metrics_port = free_port(), free_port()
    config = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{gateway}", "protocol": "http"}],
        "routes": [
            {"id": "good", "listener": "http", "host": "good.test", "pathPrefix": "/", "upstream": "good"},
            {"id": "bad", "listener": "http", "host": "bad.test", "pathPrefix": "/", "upstream": "bad"},
        ],
        "upstreams": [
            {"id": "good", "endpoints": [{"address": f"{HOST}:{healthy.server_address[1]}", "weight": 1}]},
            {"id": "bad", "endpoints": [{"address": f"{HOST}:{dead_port}", "weight": 1}]},
        ],
    }
    path = Path(tempfile.mkdtemp(prefix="f037-")) / "ferrum.json"
    path.write_text(json.dumps(config))
    env = dict(os.environ, FERRUM_METRICS_ADDR=f"{HOST}:{metrics_port}")
    process = subprocess.Popen([binary, "run", str(path)], env=env, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    try:
        for port in (gateway, metrics_port):
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    socket.create_connection((HOST, port), timeout=0.3).close()
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise AssertionError(f"port {port} never came up")
        base = metrics(metrics_port)
        assert sorted(base) == ["other", "refused", "timeout", "unreachable"], base
        for _ in range(5):
            assert get(gateway, "good.test") == 200
        after_good = metrics(metrics_port)
        assert after_good == base, f"a healthy upstream must not count failures: {base} -> {after_good}"
        status = get(gateway, "bad.test")
        assert status in (502, 503), status
        after_bad = metrics(metrics_port)
        assert after_bad["refused"] > after_good["refused"], f"refused connect not counted: {after_bad}"
        assert after_bad["timeout"] == after_good["timeout"]
        print(f"PASS f037 connect failure metric: healthy {after_good}, refused {after_bad}")
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        healthy.shutdown()


if __name__ == "__main__":
    main(sys.argv[1])
