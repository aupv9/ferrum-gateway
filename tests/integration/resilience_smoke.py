"""Black-box checks of failure handling around long-lived and slow requests: half-open trials that
do not end (FR-14), `backendTimeoutMs` on WebSockets (FR-15), retries that leave the failed endpoint
(FR-08), slow uploads that must not open a circuit (FR-14), CORS headers on the gateway's own answers
and the HTTP version of mirrored requests (FR-16)."""

import base64
from contextlib import closing
import hashlib
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time

from pingora_smoke import HOST
from policy_smoke import eventually, free_port, gateway, metrics, write_config

ORIGIN = "https://app.example"


class Server:
    """Raw TCP server: `handler(connection, head)` runs per HTTP/1 request head."""

    def __init__(self, handler):
        self.handler, self.heads = handler, []
        self.socket = socket.create_server((HOST, 0))
        self.port = self.socket.getsockname()[1]
        Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                connection, _ = self.socket.accept()
            except OSError:
                return
            Thread(target=self.serve, args=(connection,), daemon=True).start()

    def serve(self, connection):
        with closing(connection):
            try:
                head = read_head(connection)
                if head:
                    self.heads.append(head)
                    self.handler(connection, head)
            except OSError:
                pass


def read_head(connection):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = connection.recv(1)
        if not chunk:
            return None
        data += chunk
    return data.decode()


def answer(connection, status, body=b"ok", extra=""):
    connection.sendall(f"HTTP/1.1 {status} X\r\nContent-Length: {len(body)}\r\nConnection: close\r\n{extra}\r\n".encode() + body)


def upgrade(connection, head):
    key = next(line.split(":", 1)[1].strip() for line in head.split("\r\n") if line.lower().startswith("sec-websocket-key"))
    accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    connection.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                        f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())


def send(port, path, method="GET", headers=None, timeout=5):
    """Open a connection, send a request head and return the socket."""
    connection = socket.create_connection((HOST, port), timeout=timeout)
    lines = {"Host": "localhost", **(headers or {})}
    connection.sendall((f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in lines.items()) + "\r\n").encode())
    return connection


def websocket(port, path):
    connection = send(port, path, headers={
        "Connection": "Upgrade", "Upgrade": "websocket", "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": base64.b64encode(b"0123456789abcdef").decode()})
    head = read_head(connection)
    assert head and " 101 " in head, head
    return connection


def get(port, path, **kwargs):
    with closing(send(port, path, **kwargs)) as connection:
        head = read_head(connection)
        assert head, f"{path}: connection closed without an answer"
        names = {k.strip().lower(): v.strip() for k, _, v in (l.partition(":") for l in head.split("\r\n")[1:])}
        return int(head.split()[1]), names


def check_half_open_stream(port, metrics_port, flaky, fail):
    """One endless response in the trial slot used to answer every other request with 503."""
    for kind, start in {
        "WebSocket": lambda: websocket(port, "/breaker/ws"),
        "event stream": lambda: send(port, "/breaker/stream"),
    }.items():
        fail.set()
        for _ in range(3):
            assert get(port, "/breaker/x")[0] == 500
        assert get(port, "/breaker/x")[0] == 503, "the circuit is open"
        fail.clear()
        time.sleep(0.6)
        with closing(start()) as stream:
            if kind == "event stream":
                assert " 200 " in read_head(stream)
            assert [get(port, "/breaker/x")[0] for _ in range(5)] == [200] * 5, kind
            eventually(lambda: 'circuit_breaker_state{upstream="flaky"} 0' in metrics(metrics_port), "the circuit to close")
        print(f"PASS FR-14 a half-open trial that is a long-lived {kind} closes the circuit when it is answered")


def check_websocket_backend_timeout(port):
    with closing(websocket(port, "/ws/x")) as connection:
        # Active for longer than backendTimeoutMs (400 ms), then quiet for longer than it.
        for pause in [0.15] * 5 + [0.9]:
            time.sleep(pause)
            connection.sendall(b"ping")
            assert connection.recv(4) == b"ping"
    status, _ = get(port, "/ws/slow")
    assert status == 504, status
    print("PASS FR-15 backendTimeoutMs does not cut an open WebSocket and still bounds plain requests")


def check_retry_leaves_endpoint(port):
    for path in ("/wrr/x", "/least/x"):
        statuses = [get(port, path)[0] for _ in range(24)]
        assert statuses == [200] * 24, (path, statuses)
    print("PASS FR-08 a retry goes to another endpoint with weights 3:1 and with least-active balancing")


def check_slow_upload(port, metrics_port):
    """Uploads that outlast the route deadline are the client's doing."""
    for _ in range(3):
        with closing(send(port, "/upload/x", "POST", {"Content-Length": "1000"})) as connection:
            try:
                for _ in range(12):
                    connection.sendall(b"x")
                    time.sleep(0.05)
            except OSError:
                pass  # the gateway has answered and closed
    for _ in range(2):
        with closing(send(port, "/upload/x", "POST", {"Content-Length": "1000"})) as connection:
            connection.sendall(b"x")
            connection.settimeout(3)
            try:
                connection.recv(100)
            except OSError:
                pass
    status, _ = get(port, "/upload/x")
    assert status == 200, status
    assert 'circuit_breaker_state{upstream="upload"} 0' in metrics(metrics_port)
    # A backend that has the whole request and stays silent is still charged.
    for _ in range(2):
        assert get(port, "/upload/hang")[0] == 504
    assert get(port, "/upload/x")[0] == 503
    print("PASS FR-14 slow uploads do not open a healthy backend's circuit; a silent backend does")


def check_cors_on_errors(port):
    cases = {"/cors/jwt": 401, "/cors/limited": 429, "/cors/dead": 502, "/cors/hang": 504, "/cors/empty": 503, "/cors/moved": 302}
    get(port, "/cors/limited", headers={"Origin": ORIGIN})  # takes the only token
    for path, expected in cases.items():
        status, headers = get(port, path, headers={"Origin": ORIGIN})
        assert status == expected, (path, status)
        assert headers.get("access-control-allow-origin") == ORIGIN, (path, headers)
        assert "Origin" in headers.get("vary", ""), (path, headers)
        _, headers = get(port, path, headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in headers, (path, headers)
        _, headers = get(port, path)
        assert "access-control-allow-origin" not in headers, (path, headers)
    print("PASS FR-16 401, 429, 502, 503, 504 and redirects made by the gateway carry the CORS headers")


def h2c_primary(connection):
    """Answers every HTTP/2 request with an empty 200."""
    data = b""
    connection.sendall(b"\0\0\0\4\0\0\0\0\0")  # SETTINGS
    preface = False
    while chunk := connection.recv(65536):
        data += chunk
        if not preface:
            if len(data) < 24:
                continue
            data, preface = data[24:], True
        while len(data) >= 9 and len(data) >= 9 + int.from_bytes(data[:3], "big"):
            size, kind, flags = int.from_bytes(data[:3], "big"), data[3], data[4]
            stream = data[5:9]
            data = data[9 + size:]
            if kind == 4 and not flags & 1:
                connection.sendall(b"\0\0\0\4\1\0\0\0\0")
            elif kind == 1:
                connection.sendall(b"\0\0\1\1\5" + stream + b"\x88")  # HEADERS :status 200


def check_mirror_version(port, mirror):
    assert get(port, "/mirror/x")[0] == 200
    eventually(lambda: mirror.heads, "the mirrored request")
    assert mirror.heads[0].startswith("GET /mirror/x HTTP/1.1\r\n"), mirror.heads
    print("PASS FR-16 an HTTP/1 mirror of an HTTP/2 upstream gets an HTTP/1.1 request")


class H2Server(Server):
    def serve(self, connection):
        with closing(connection):
            try:
                h2c_primary(connection)
            except OSError:
                pass


def main(binary):
    fail, stop = Event(), Event()

    def flaky_handler(connection, head):
        if "/breaker/ws" in head:
            upgrade(connection, head)
            stop.wait(20)
        elif "/breaker/stream" in head:
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n5\r\ndata\n\r\n")
            stop.wait(20)
        else:
            answer(connection, 500 if fail.is_set() else 200)

    def plain_handler(connection, head):
        if "upgrade: websocket" in head.lower():
            upgrade(connection, head)
            while data := connection.recv(100):
                connection.sendall(data)
        elif "/slow" in head or "/hang" in head:
            stop.wait(3)
        elif head.startswith("POST"):
            while connection.recv(1000):
                pass
        else:
            answer(connection, 200)

    flaky, plain = Server(flaky_handler), Server(plain_handler)
    mirror, primary = Server(lambda c, _: answer(c, 200)), H2Server(None)
    port, metrics_port, dead = free_port(), free_port(), free_port()
    breaker = lambda n, ms: {"failureThreshold": n, "openDurationMs": ms, "halfOpenMaxProbes": 1}
    ends = lambda *pairs: [{"address": f"{HOST}:{p}", "weight": w} for p, w in pairs]
    cors = {"allowOrigins": [ORIGIN]}
    full = {"maxExtraAttempts": 1, "budgetPercent": 100}
    with TemporaryDirectory() as directory:
        directory = Path(directory)
        (directory / "secret").write_text("s" * 40)
        (directory / "secret").chmod(0o600)
        routes = [
            {"id": "breaker", "pathPrefix": "/breaker", "upstream": "flaky", "websocket": True, "timeoutMs": 0},
            {"id": "ws", "pathPrefix": "/ws", "upstream": "plain", "websocket": True, "backendTimeoutMs": 400},
            {"id": "wrr", "pathPrefix": "/wrr", "upstream": "wrr", "retry": full},
            {"id": "least", "pathPrefix": "/least", "upstream": "least", "retry": full},
            {"id": "upload", "pathPrefix": "/upload", "upstream": "upload", "timeoutMs": 300},
            {"id": "c-jwt", "path": "/cors/jwt", "upstream": "plain", "cors": cors,
             "auth": {"jwt": {"hmacSecretFile": str(directory / "secret"), "issuers": ["i"], "audiences": ["a"], "algorithms": ["HS256"]}}},
            {"id": "c-limited", "path": "/cors/limited", "upstream": "plain", "cors": cors,
             "rateLimit": {"requestsPerSecond": 1, "burst": 1}},
            {"id": "c-dead", "path": "/cors/dead", "upstream": "dead", "cors": cors},
            {"id": "c-hang", "path": "/cors/hang", "upstream": "plain", "cors": cors, "timeoutMs": 200},
            {"id": "c-empty", "path": "/cors/empty", "upstream": "empty", "cors": cors},
            {"id": "c-moved", "path": "/cors/moved", "redirect": {}, "cors": cors},
            {"id": "mirror", "pathPrefix": "/mirror", "upstream": "h2", "mirrors": [{"upstream": "mirror"}]},
        ]
        config = {
            "apiVersion": "ferrum.io/v1alpha1",
            "listeners": [{"name": "http", "bind": f"{HOST}:{port}", "protocol": "http"}],
            "routes": [dict(r, listener="http", host="localhost") for r in routes],
            "upstreams": [
                {"id": "flaky", "endpoints": ends((flaky.port, 1)), "circuitBreaker": breaker(3, 500)},
                {"id": "plain", "endpoints": ends((plain.port, 1))},
                {"id": "wrr", "endpoints": ends((dead, 3), (plain.port, 1))},
                {"id": "least", "endpoints": ends((dead, 100), (plain.port, 1)), "loadBalancing": "leastActiveRequests"},
                {"id": "upload", "endpoints": ends((plain.port, 1)), "circuitBreaker": breaker(2, 60_000)},
                {"id": "dead", "endpoints": ends((dead, 1))},
                {"id": "empty", "dynamic": True, "endpoints": []},
                {"id": "h2", "protocol": "http2", "endpoints": ends((primary.port, 1))},
                {"id": "mirror", "endpoints": ends((mirror.port, 1))},
            ],
        }
        write_config(directory / "gateway.json", config)
        check = subprocess.run([binary, "check", directory / "gateway.json"], capture_output=True, text=True)
        assert check.returncode == 0, check.stderr
        with gateway(binary, directory / "gateway.json", port, metrics_port, directory / "gateway.log"):
            checks = [
                lambda: check_half_open_stream(port, metrics_port, flaky, fail),
                lambda: check_websocket_backend_timeout(port),
                lambda: check_retry_leaves_endpoint(port),
                lambda: check_slow_upload(port, metrics_port),
                lambda: check_cors_on_errors(port),
                lambda: check_mirror_version(port, mirror),
            ]
            failed = []
            for check in checks:
                try:
                    check()
                except (AssertionError, OSError) as error:
                    failed.append(f"{type(error).__name__}: {error}")
                    print("FAIL", failed[-1])
        stop.set()
    assert not failed, failed
    print("ALL RESILIENCE CASES PASSED")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "target/debug/ferrum")
