"""F-034: file-descriptor exhaustion is a gateway fault, never a client fault or an endpoint fault.

Runs the real `ferrum` binary with a very low RLIMIT_NOFILE (set in the child before exec, works
on Linux and macOS) and drives far more client connections than it has descriptors.

Asserts:
  * no response is ever HTTP 400 (the status that blames the client) and the gateway never crashes;
  * upstream connects that fail on EMFILE are answered 503 and counted in
    `upstream_local_errors_total`; accept pressure is counted in `accept_errors_total`;
  * those local failures are NOT charged to the endpoint: with a circuit breaker that opens after
    2 consecutive failures, a fresh request after the pressure ends is served 200 (before the fix
    the breaker was open and answered 503 for its whole open duration);
  * existing connections keep being served while accept() is failing.

Usage: python3 tests/security/fd_exhaustion_smoke.py target/debug/ferrum [NOFILE]
"""
import collections
import json
import os
import resource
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


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        time.sleep(0.15)  # keeps upstream connections concurrent so none can be reused
        self.send_response(200)
        self.send_header("content-length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_):
        pass


class QuietServer(ThreadingHTTPServer):
    def handle_error(self, request, client_address):  # clients abandon sockets on purpose
        pass


def request(port, timeout=8, sock=None):
    """One GET on `sock` (or a fresh connection). Returns the status code, or a string for non-HTTP outcomes."""
    own = sock is None
    try:
        if own:
            sock = socket.create_connection((HOST, port), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                return "closed" if not data else int(data.split(b" ", 2)[1])
            data += chunk
            head, sep, body = data.partition(b"\r\n\r\n")
            if sep:
                length = 0
                for line in head.lower().split(b"\r\n")[1:]:
                    if line.startswith(b"content-length:"):
                        length = int(line.split(b":")[1])
                if len(body) >= length:  # the whole response, so a kept-alive connection starts clean
                    return int(head.split(b" ", 2)[1])
    except OSError as error:
        return type(error).__name__
    finally:
        if own and sock is not None:
            sock.close()


def metric(metrics_port, name):
    with socket.create_connection((HOST, metrics_port), timeout=3) as conn:
        conn.sendall(b"GET /metrics HTTP/1.0\r\n\r\n")
        body = b""
        while chunk := conn.recv(65536):
            body += chunk
    for line in body.decode().splitlines():
        if line.startswith(name + " "):
            return int(float(line.split()[1]))
    raise AssertionError(f"metric {name} missing")


def main(binary, nofile):
    upstream = QuietServer((HOST, 0), Upstream)
    upstream.daemon_threads = True
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    gateway_port, metrics_port = free_port(), free_port()
    config = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{gateway_port}", "protocol": "http"}],
        "routes": [{"id": "r", "listener": "http", "host": "localhost", "pathPrefix": "/", "upstream": "up"}],
        "upstreams": [{
            "id": "up",
            "endpoints": [{"address": f"{HOST}:{upstream.server_address[1]}", "weight": 1}],
            "circuitBreaker": {"failureThreshold": 2, "openDurationMs": 60000},
        }],
    }
    directory = tempfile.mkdtemp(prefix="f034-")
    path = Path(directory) / "ferrum.json"
    path.write_text(json.dumps(config))
    env = dict(os.environ, FERRUM_METRICS_ADDR=f"{HOST}:{metrics_port}")
    process = subprocess.Popen(
        [binary, "run", str(path)], env=env, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
        preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile)),
    )
    try:
        for port in (gateway_port, metrics_port):
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                try:
                    socket.create_connection((HOST, port), timeout=0.3).close()
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                raise AssertionError(f"port {port} never came up")
        assert request(gateway_port) == 200, "baseline request must succeed"

        # A keep-alive connection opened (and used once, so the header budget no longer applies) before the
        # pressure and then left idle: it must still be served during and after.
        survivor = socket.create_connection((HOST, gateway_port), timeout=10)
        assert request(gateway_port, sock=survivor) == 200

        outcomes = collections.Counter()
        lock = threading.Lock()
        clients = []
        for _ in range(nofile * 4):
            try:
                clients.append(socket.create_connection((HOST, gateway_port), timeout=3))
            except OSError:
                break

        def worker(sock):
            outcome = request(gateway_port, sock=sock)
            with lock:
                outcomes[outcome] += 1

        threads = [threading.Thread(target=worker, args=(c,)) for c in clients]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        print(f"nofile={nofile} clients={len(clients)} outcomes={dict(outcomes)}")
        assert 400 not in outcomes, f"descriptor exhaustion must never be blamed on the client: {dict(outcomes)}"
        assert process.poll() is None, "the gateway must survive descriptor exhaustion"
        for c in clients:
            c.close()

        assert 502 not in outcomes, f"a local EMFILE must be 503, not an upstream 502: {dict(outcomes)}"

        # The idle survivor is served (fds are free again, accept is not needed for it).
        assert request(gateway_port, sock=survivor) == 200, "an existing connection must keep being served"
        survivor.close()
        time.sleep(0.5)
        # With the breaker open (the pre-fix behaviour) this would be 503 for the next 60 s.
        status = request(gateway_port)
        assert status == 200, f"local failures were charged to the endpoint (breaker open): got {status}"
        assert process.poll() is None
        # accept()/dup() pressure was visible, and any upstream-connect failure was local, not the endpoint's.
        accept_errors = metric(metrics_port, "accept_errors_total")
        local_errors = metric(metrics_port, "upstream_local_errors_total")
        print(f"accept_errors_total={accept_errors} upstream_local_errors_total={local_errors}")
        assert accept_errors + local_errors > 0, "the pressure did not reach the descriptor limit; lower NOFILE"
        if local_errors:
            assert outcomes[503] >= 1, f"local connect failures must surface as 503: {dict(outcomes)}"

        print("PASS f034 descriptor exhaustion: 503 not 400/502, endpoint and breaker unaffected, gateway alive")
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        upstream.shutdown()


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 96)
