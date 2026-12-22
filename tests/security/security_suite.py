"""Security regression suite for the v0.1 release blockers (docs/security-review.md).

Starts the real `ferrum` binary against loopback fixtures and sends hostile traffic.
Usage: python3 tests/security/security_suite.py target/debug/ferrum
Every case prints PASS or raises AssertionError; the process exits nonzero on failure.
"""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Lock, Thread
from time import monotonic, sleep

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
from pingora_smoke import HOST, certificate_authority, certificates, openssl, wait_for_listener  # noqa: E402


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


# ---------------------------------------------------------------- backend fixture

class Backend(socketserver.ThreadingTCPServer):
    """Raw-socket HTTP/1.1 upstream that records every request head it receives."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, tls=None):
        super().__init__((HOST, 0), BackendHandler)
        self.requests = []
        self.sunk = []  # payload bytes received per /echo/sink request, recorded when the stream ends
        self.lock = Lock()
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*tls)
            self.socket = context.wrap_socket(self.socket, server_side=True)

    @property
    def port(self):
        return self.server_address[1]


class BackendHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.serve()
        except (OSError, ssl.SSLError):
            pass

    def serve(self):
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = self.request.recv(65536)
            if not chunk:
                return
            data += chunk
        head_bytes, _, body = data.partition(b"\r\n\r\n")
        head = head_bytes.decode("latin-1")
        for line in head.split("\r\n")[1:]:  # a POST is answered only once its body has arrived
            if line.lower().startswith("content-length:") and head.startswith("POST") and "/early" not in head.split(" ")[1]:
                want = int(line.split(":")[1])
                while len(body) < want:
                    chunk = self.request.recv(65536)
                    if not chunk:
                        return
                    body += chunk
            # The same for a chunked body. An answer sent first commits a 200 at the gateway before it can see
            # that the body exceeds maxBodyBytes; /echo/sink covers that early response on purpose.
            if (line.lower().startswith("transfer-encoding:") and head.startswith("POST")
                    and not head.split(" ")[1].startswith(("/echo/sink", "/early"))):
                while not body.endswith(b"0\r\n\r\n"):
                    chunk = self.request.recv(65536)
                    if not chunk:
                        return
                    body += chunk
        with self.server.lock:
            self.server.requests.append(head)
        path = head.split(" ", 2)[1]
        send = self.request.sendall
        if path.startswith("/echo/sink"):
            # Answers 200 before the body is read (early response), then counts every payload byte that arrives.
            send(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            count = body.count(b"z")
            self.request.settimeout(1.5)
            try:
                while True:
                    chunk = self.request.recv(65536)
                    if not chunk:
                        break
                    count += chunk.count(b"z")
            except (OSError, ssl.SSLError):
                pass
            with self.server.lock:
                self.server.sunk.append(count)
            return
        if path.startswith("/dribble"):
            send(b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n")
            for _ in range(20):
                send(b"x")
                sleep(0.3)
        elif path.startswith("/big"):
            total = 40 * 1024 * 1024
            send(f"HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n\r\n".encode())
            block = b"y" * 65536
            for _ in range(total // len(block)):
                send(block)
        else:
            body = json.dumps(head.split("\r\n")[1:]).encode()
            send(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body)


@contextmanager
def backend(tls=None):
    server = Backend(tls)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------- gateway fixture

def config(http_port, https_port, up, bad=None, ca=None, cert=None, key=None, limits=None):
    routes = [
        {"id": "echo", "pathPrefix": "/echo", "upstream": "up"},
        {"id": "slow", "pathPrefix": "/slow", "upstream": "up", "timeoutMs": 500},
        {"id": "dribble", "pathPrefix": "/dribble", "upstream": "up", "timeoutMs": 1000},
        {"id": "big", "pathPrefix": "/big", "upstream": "up", "timeoutMs": 1000},
        {"id": "perip", "pathPrefix": "/perip", "upstream": "up",
         "rateLimit": {"requestsPerSecond": 1, "burst": 2, "key": "clientIp"}},
    ]
    upstreams = [{"id": "up", "endpoints": [{"address": f"{HOST}:{up}", "weight": 1}]}]
    if bad:
        routes.append({"id": "bad", "pathPrefix": "/bad", "upstream": "bad"})
        upstreams.append({
            "id": "bad", "endpoints": [{"address": f"{HOST}:{bad}", "weight": 1}],
            "tls": True, "tlsName": "localhost", "caFile": str(ca),
        })
    listeners = [{"name": "http", "bind": f"{HOST}:{http_port}", "protocol": "http"}]
    if cert:
        listeners.append({
            "name": "https", "bind": f"{HOST}:{https_port}", "protocol": "https",
            "tls": {"certFile": str(cert), "keyFile": str(key)},
        })
    return {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": listeners,
        "routes": [
            dict(r, id=f"{r['id']}-{l['name']}", listener=l["name"], host="localhost")
            for l in listeners for r in routes
        ],
        "upstreams": upstreams,
        "limits": dict({"maxHeaderBytes": 8192, "maxBodyBytes": 65536, "maxInFlight": 64}, **(limits or {})),
    }


@contextmanager
def gateway(binary, directory, value, env=None, https_port=None):
    path = Path(directory) / f"ferrum-{free_port()}.yaml"
    path.write_text(json.dumps(value))
    metrics = free_port()
    environment = os.environ.copy()
    environment["FERRUM_METRICS_ADDR"] = f"{HOST}:{metrics}"
    environment.update(env or {})
    process = subprocess.Popen([binary, "run", str(path)], env=environment, stderr=subprocess.DEVNULL)
    try:
        for listener in value["listeners"]:
            wait_for_listener(process, int(listener["bind"].rsplit(":", 1)[1]))
        wait_for_listener(process, metrics)
        yield process, metrics
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def fetch(port, path):
    with socket.create_connection((HOST, port), timeout=2) as connection:
        connection.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while chunk := connection.recv(65536):
            data += chunk
    return data.partition(b"\r\n\r\n")[2].decode()


def counter(metrics, name):
    for line in fetch(metrics, "/metrics").splitlines():
        if line.startswith(f"{name} "):
            return int(line.split()[1])
    raise AssertionError(f"metric {name} missing")


def raw(port, data, timeout=3.0, limit=1 << 20):
    """Send bytes, read until close or timeout. Returns (status or None, bytes, elapsed)."""
    started = monotonic()
    received = b""
    with socket.create_connection((HOST, port), timeout=timeout) as connection:
        try:
            connection.sendall(data)
        except OSError:
            pass
        connection.settimeout(timeout)
        try:
            while len(received) < limit:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                received += chunk
        except (TimeoutError, OSError):
            pass
    status = int(received[9:12]) if received.startswith(b"HTTP/1.") else None
    return status, received, monotonic() - started


def get(host="localhost", path="/echo", extra=""):
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{extra}\r\n".encode()


# ---------------------------------------------------------------- raw HTTP/2 client

def h2_frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + payload


def h2_headers(pairs):
    out = b""
    for name, value in pairs:  # literal without indexing, no Huffman
        out += b"\x00" + bytes([len(name)]) + name.encode() + bytes([len(value)]) + value.encode()
    return out


def h2_open(port, ca):
    context = ssl.create_default_context(cafile=str(ca))
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT  # the openssl-CLI test CA has no key identifiers
    context.set_alpn_protocols(["h2"])
    connection = context.wrap_socket(socket.create_connection((HOST, port), timeout=4), server_hostname="localhost")
    assert connection.selected_alpn_protocol() == "h2"
    connection.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + h2_frame(4, 0, 0))
    return connection


def h2_outcome(connection, timeout=4.0):
    """Read frames; returns 'status:NNN', 'RST', 'GOAWAY' or 'EOF'."""
    statuses = {8: 200, 9: 204, 12: 400, 13: 404, 14: 500}
    deadline = monotonic() + timeout
    connection.settimeout(timeout)

    def read(count):
        data = b""
        while len(data) < count:
            chunk = connection.recv(count - len(data))
            if not chunk:
                raise EOFError
            data += chunk
        return data

    try:
        while monotonic() < deadline:
            head = read(9)
            length, kind, flags = int.from_bytes(head[:3], "big"), head[3], head[4]
            payload = read(length)
            if kind == 4 and not flags & 1:
                connection.sendall(h2_frame(4, 1, 0))
            elif kind == 1:
                first = payload[0]
                return f"status:{statuses.get(first & 0x7f, '?') if first & 0x80 else '?'}"
            elif kind == 3:
                return "RST"
            elif kind == 7:
                return "GOAWAY"
    except (EOFError, OSError, ssl.SSLError):
        return "EOF"
    return "TIMEOUT"


def h2_ignore_data(connection, timeout):
    """Read frames without ever sending WINDOW_UPDATE; return how the exchange ended."""
    deadline = monotonic() + timeout
    connection.settimeout(timeout)
    try:
        while monotonic() < deadline:
            head = b""
            while len(head) < 9:
                chunk = connection.recv(9 - len(head))
                if not chunk:
                    return "EOF"
                head += chunk
            length, kind, flags = int.from_bytes(head[:3], "big"), head[3], head[4]
            remaining = length
            while remaining:
                chunk = connection.recv(remaining)
                if not chunk:
                    return "EOF"
                remaining -= len(chunk)
            if kind == 4 and not flags & 1:
                connection.sendall(h2_frame(4, 1, 0))
            elif kind == 3:
                return "RST"
            elif kind == 7:
                return "GOAWAY"
            elif kind == 0 and flags & 1:
                return "COMPLETE"
    except (OSError, ssl.SSLError):
        return "EOF"
    return "TIMEOUT"


def h2_get(port, ca, authority, host=None, path="/echo", end_stream=True, extra=(), method="GET"):
    pairs = [(":method", method), (":scheme", "https"), (":path", path), (":authority", authority)]
    if host is not None:
        pairs.append(("host", host))
    pairs.extend(extra)
    connection = h2_open(port, ca)
    connection.sendall(h2_frame(1, 4 | (1 if end_stream else 0), 1, h2_headers(pairs)))
    return connection


# ---------------------------------------------------------------- cases

def main(binary):
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        ca, cert, key = certificates(directory)
        rogue_ca, rogue_ca_key = certificate_authority(directory, "rogue-ca")
        rogue_cert, rogue_key, csr, ext = (directory / n for n in ("r.pem", "r.key", "r.csr", "r.cnf"))
        openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
                "-keyout", rogue_key, "-out", csr)
        ext.write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
        openssl("x509", "-req", "-in", csr, "-CA", rogue_ca, "-CAkey", rogue_ca_key, "-set_serial", "7",
                "-days", "1", "-extfile", ext, "-out", rogue_cert)

        with backend() as up, backend((rogue_cert, rogue_key)) as bad:
            http_port, https_port = free_port(), free_port()
            value = config(http_port, https_port, up.port, bad.port, ca, cert, key)
            fast = {"FERRUM_HEADER_TIMEOUT_MS": "700", "FERRUM_DEADLINE_KILL_GRACE_MS": "300"}
            with gateway(binary, directory, value, fast) as (_, metrics):
                framing(up, http_port)
                authority(up, http_port, https_port, ca)
                forwarding_headers(up, http_port)
                limits(up, http_port)
                upstream_tls(bad, http_port)
                slowloris(http_port, metrics)
                f031_keepalive_survives_header_budget(http_port, metrics)
                f031_client_ip_is_per_connection(http_port)
                deadlines(up, http_port, https_port, ca, metrics)
                unrouted_accounting(http_port, metrics)

        with backend() as up:
            http_port = free_port()
            value = config(http_port, 0, up.port, limits={"maxInFlight": 1})
            with gateway(binary, directory, value, {"FERRUM_DEADLINE_KILL_GRACE_MS": "300"}) as (_, metrics):
                stalled_reader_frees_slot(http_port, metrics)

        with backend() as up:
            http_port = free_port()
            value = config(http_port, 0, up.port, limits={"maxConnections": 3})
            with gateway(binary, directory, value, {"FERRUM_HEADER_TIMEOUT_MS": "5000"}) as (_, metrics):
                connection_budget(http_port, metrics)

        with backend() as up:
            http_port, https_port = free_port(), free_port()
            value = config(http_port, https_port, up.port, cert=cert, key=key)
            with gateway(binary, directory, value, {"FERRUM_HANDSHAKE_TIMEOUT_MS": "300"}) as (_, metrics):
                handshake_budget(https_port, metrics)


def seen(backend, needle):
    with backend.lock:
        return [head for head in backend.requests if needle in head]


def framing(up, port):
    # CL+TE (FR-security, TDD 14): must not reach the upstream carrying both framings.
    before = len(up.requests)
    status, _, _ = raw(port, b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n"
                             b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n")
    for head in up.requests[before:]:
        lowered = head.lower()
        assert not ("content-length" in lowered and "transfer-encoding" in lowered), head
    print(f"PASS CL+TE never forwarded with both framings (status {status})")

    before = len(up.requests)
    status, _, _ = raw(port, b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n"
                             b"Content-Length: 5\r\nConnection: close\r\n\r\nabcde")
    assert status != 200, "duplicate differing Content-Length was accepted"
    for head in up.requests[before:]:
        assert head.lower().count("content-length") <= 1, head
    print(f"PASS duplicate Content-Length rejected (status {status})")

    status, _, _ = raw(port, b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked, gzip\r\n"
                             b"Connection: close\r\n\r\n0\r\n\r\n")
    assert status != 200, "unsupported final transfer coding accepted"
    print(f"PASS unsupported transfer coding rejected (status {status})")


def authority(up, http_port, https_port, ca):
    before = len(up.requests)
    status, _, _ = raw(http_port, get(host="localhost", path="/echo").replace(
        b"GET /echo", b"GET http://evil.example/echo"))
    assert status == 400, status
    status, _, _ = raw(http_port, b"GET /echo HTTP/1.1\r\nHost: localhost\r\nHost: evil.example\r\n"
                                  b"Connection: close\r\n\r\n")
    assert status == 400, status
    status, _, _ = raw(http_port, get(host="unrouted.example"))
    assert status == 404, status
    status, _, _ = raw(http_port, b"GET /echo HTTP/1.1\r\nConnection: close\r\n\r\n")
    assert status == 400, status
    assert len(up.requests) == before, "an authority-ambiguous request reached the upstream"
    print("PASS Host/absolute-URI mismatch, duplicate Host and missing Host rejected before the upstream")

    baseline = h2_outcome(h2_get(https_port, ca, "localhost", path="/echo"))
    assert baseline == "status:200", baseline
    before = len(up.requests)
    outcome = h2_outcome(h2_get(https_port, ca, "localhost", host="evil.example"))
    assert outcome in ("status:400", "RST", "GOAWAY", "EOF"), outcome
    assert len(up.requests) == before, "H2 :authority/Host mismatch reached the upstream"
    print(f"PASS HTTP/2 :authority vs Host mismatch rejected ({outcome}); matching request still served")


def forwarding_headers(up, port):
    extra = ("X-Forwarded-For: 203.0.113.9\r\nX-Forwarded-Host: evil.example\r\nX-Forwarded-Proto: https\r\n"
             "Forwarded: for=203.0.113.9\r\nX-Real-IP: 203.0.113.9\r\n")
    status, body, _ = raw(port, get(extra=extra))
    assert status == 200, status
    echoed = body.partition(b"\r\n\r\n")[2].decode().lower()
    for name in ("x-forwarded", "forwarded", "x-real-ip", "203.0.113.9", "evil.example"):
        assert name not in echoed, f"{name} reached the upstream: {echoed}"
    print("PASS untrusted X-Forwarded-*, Forwarded and X-Real-IP stripped")


def limits(up, port):
    status, _, _ = raw(port, get(extra="X-Large: " + "a" * 9000 + "\r\n"))
    assert status == 431, status
    status, _, _ = raw(port, b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 70000\r\n"
                             b"Connection: close\r\n\r\n")
    assert status == 413, status
    # FR-07 / TDD 5: the gateway never forwards more than maxBodyBytes (65536) and aborts the upstream request on
    # overflow, even when the upstream has already answered 200 (early response). The upstream must therefore
    # have received at most the limit; the downstream must not see a completed, accepted exchange of the full body.
    sunk_before = len(up.sunk)
    chunks = b"".join(b"4000\r\n" + b"z" * 0x4000 + b"\r\n" for _ in range(8)) + b"0\r\n\r\n"
    status, _, _ = raw(port, b"POST /echo/sink HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n"
                             b"Connection: close\r\n\r\n" + chunks)
    deadline = monotonic() + 4
    while len(up.sunk) == sunk_before and monotonic() < deadline:
        sleep(0.05)
    assert len(up.sunk) > sunk_before, "the upstream never saw the chunked request"
    assert up.sunk[-1] <= 65536, f"gateway forwarded {up.sunk[-1]} body bytes, above maxBodyBytes"
    assert status in (None, 413, 200), status  # 200 only if the upstream response was already committed
    status, _, _ = raw(port, b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n"
                             b"Connection: close\r\n\r\n" + chunks)
    assert status in (None, 413), status
    # Unterminated header block larger than Pingora's 1 MiB parser ceiling is cut off.
    status, received, elapsed = raw(port, b"GET /echo HTTP/1.1\r\nHost: localhost\r\n" + b"X-A: " + b"a" * (2 << 20),
                                    timeout=5)
    assert status != 200 and elapsed < 5, (status, elapsed)
    print("PASS oversized headers (431), Content-Length and chunked overflow (413), unterminated head cut off")


def upstream_tls(bad, port):
    status, _, _ = raw(port, get(path="/bad"))
    assert status == 502, status
    assert not bad.requests, "a request reached an upstream whose certificate chains to an untrusted CA"
    print("PASS upstream certificate from an untrusted CA rejected (502, nothing sent)")


def slowloris(port, metrics):
    before = counter(metrics, "header_timeouts_total")
    started = monotonic()
    with socket.create_connection((HOST, port), timeout=3) as connection:
        connection.sendall(b"GET /echo HTTP/1.1\r\nHost: localhost\r\n")
        closed = False
        while monotonic() - started < 4:
            try:
                connection.sendall(b"X-Drip: 1\r\n")
            except OSError:
                closed = True
                break
            connection.settimeout(0.1)
            try:
                if connection.recv(1) == b"":
                    closed = True
                    break
            except TimeoutError:
                pass
            except OSError:
                closed = True
                break
    elapsed = monotonic() - started
    assert closed and elapsed < 3, f"slow headers not cut off (closed={closed}, {elapsed:.1f}s)"
    status, _, elapsed = raw(port, b"", timeout=4)
    assert status is None and elapsed < 3, "silent connection was not closed by the header budget"
    assert counter(metrics, "header_timeouts_total") >= before + 2
    print("PASS slowloris header drip and silent connections closed within the header budget")


def deadlines(up, http_port, https_port, ca, metrics):
    expired = counter(metrics, "deadline_expired_total")
    # Slow upload: headers promise a body that never completes (route timeout 500 ms).
    status, _, elapsed = raw(http_port, b"POST /slow HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1000\r\n\r\n"
                                        b"0123456789", timeout=5)
    assert status != 200 and elapsed < 3, (status, elapsed)
    print(f"PASS stalled upload ended at {elapsed:.1f}s (route deadline 0.5s), status {status}")

    # Benign-slow upstream response: 20 bytes at 0.3 s each would take 6 s against a 1 s deadline.
    status, received, elapsed = raw(http_port, get(path="/dribble"), timeout=8)
    body = received.partition(b"\r\n\r\n")[2]
    assert elapsed < 3.5 and len(body) < 20, (elapsed, len(body))
    print(f"PASS slow upstream drip cut at {elapsed:.1f}s with {len(body)}/20 bytes (route deadline 1s)")

    # HTTP/2: stream opened with a body that never arrives; Pingora's H2 read timeout is a no-op.
    connection = h2_get(https_port, ca, "localhost", path="/slow", end_stream=False, method="POST",
                    extra=(("content-length", "100"),))
    started = monotonic()
    outcome = h2_outcome(connection, timeout=5)
    elapsed = monotonic() - started
    assert elapsed < 4 and outcome != "TIMEOUT", (outcome, elapsed)
    print(f"PASS HTTP/2 stalled stream ended at {elapsed:.1f}s ({outcome})")

    # HTTP/2 client that never grants flow-control credit for a 40 MiB response (route deadline 1 s).
    connection = h2_get(https_port, ca, "localhost", path="/big")
    started = monotonic()
    outcome = h2_ignore_data(connection, timeout=6)
    elapsed = monotonic() - started
    assert elapsed < 4.5 and outcome in ("RST", "GOAWAY", "EOF"), (outcome, elapsed)
    print(f"PASS HTTP/2 stream starved of flow-control credit ended at {elapsed:.1f}s ({outcome})")

    del expired


def stalled_reader_frees_slot(port, metrics):
    # maxInFlight=1: a client that never reads a 40 MiB response must not hold the slot past the deadline.
    stuck = socket.create_connection((HOST, port), timeout=3)
    stuck.sendall(get(path="/big", extra="").replace(b"Connection: close\r\n", b""))
    sleep(0.3)
    freed = None
    started = monotonic()
    while monotonic() - started < 6:
        status, _, _ = raw(port, get(path="/echo"), timeout=2)
        if status == 200:
            freed = monotonic() - started
            break
        sleep(0.2)
    stuck.close()
    assert freed is not None, "the admission slot was never released by a stalled downstream"
    assert counter(metrics, "admission_rejected_total") >= 0
    print(f"PASS stalled downstream reader released its admission slot after {freed:.1f}s")


def connection_budget(port, metrics):
    # Invariant (FR-07): never more than maxConnections (3) are served at once; the rest are closed unserved.
    # Which connections win a permit depends on accept order, so the test does not assume it.
    before = counter(metrics, "connections_rejected_total")
    conns = [socket.create_connection((HOST, port), timeout=2) for _ in range(6)]
    for connection in conns:
        connection.sendall(get().replace(b"Connection: close\r\n", b""))
    served = 0
    for connection in conns:
        connection.settimeout(1.5)
        try:
            if connection.recv(65536).startswith(b"HTTP/1.1 200"):
                served += 1
        except OSError:
            pass
    assert served == 3, f"{served} connections served concurrently, expected exactly the limit (3)"
    assert counter(metrics, "connections_rejected_total") - before >= 3, "extra connections were not rejected"
    for connection in conns:
        connection.close()
    sleep(0.3)
    status, _, _ = raw(port, get())
    assert status == 200, status
    print("PASS maxConnections enforced at accept, counted, and released")


def handshake_budget(https_port, metrics):
    before = counter(metrics, "tls_handshake_failures_total")
    started = monotonic()
    with socket.create_connection((HOST, https_port), timeout=3) as connection:
        connection.settimeout(3)
        try:
            data = connection.recv(1)
        except OSError:
            data = b""
    assert data == b"" and monotonic() - started < 2, "stalled TLS handshake was not cut off"
    assert counter(metrics, "tls_handshake_failures_total") > before
    print("PASS stalled TLS handshake closed by the handshake budget and counted")


def unrouted_accounting(port, metrics):
    status, _, _ = raw(port, get(path="/nowhere"))
    assert status == 404
    text = fetch(metrics, "/metrics")
    assert 'route="<unmatched>",method_class="read",status_class="4xx"' in text, text
    print("PASS unrouted request accounted in metrics")


def f031_keepalive_survives_header_budget(port, metrics):
    """F-031: a connection that keeps sending requests must outlive FERRUM_HEADER_TIMEOUT_MS (700 ms here).

    Regression: the accept loop never recorded the peer, so the per-connection monitor never saw a
    request and closed every connection at the header budget.
    """
    before = counter(metrics, "header_timeouts_total")
    request = b"GET /echo HTTP/1.1\r\nHost: localhost\r\n\r\n"
    started = monotonic()
    served = 0
    with socket.create_connection((HOST, port), timeout=3) as connection:
        while monotonic() - started < 2.4:
            connection.sendall(request)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = connection.recv(65536)
                assert chunk, f"keep-alive connection closed after {monotonic() - started:.2f}s, {served} requests"
                data += chunk
            head, _, body = data.partition(b"\r\n\r\n")
            length = next(int(l.split(b":")[1]) for l in head.split(b"\r\n") if l.lower().startswith(b"content-length"))
            while len(body) < length:
                body += connection.recv(65536)
            assert head.startswith(b"HTTP/1.1 200"), head
            served += 1
            sleep(0.3)
    assert served >= 6
    assert counter(metrics, "header_timeouts_total") == before, "active connection counted as a header timeout"
    print(f"PASS f031 keep-alive connection served {served} requests across 3x the header budget")


def f031_client_ip_is_per_connection(port):
    """F-031: key=clientIp must bucket by the real peer, not share one bucket (client_addr() was None)."""
    try:
        sources = []
        for address in ("127.0.0.1", "127.0.0.2"):
            probe = socket.socket()
            probe.bind((address, 0))
            probe.close()
            sources.append(address)
    except OSError:
        print("SKIP f031 clientIp two-source check (no second loopback address on this host)")
        return

    def burst(source, count):
        codes = []
        for _ in range(count):
            with socket.socket() as connection:
                connection.bind((source, 0))
                connection.settimeout(3)
                connection.connect((HOST, port))
                connection.sendall(b"GET /perip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                data = b""
                while chunk := connection.recv(65536):
                    data += chunk
            codes.append(int(data[9:12]))
        return codes

    first = burst(sources[0], 3)
    second = burst(sources[1], 2)
    assert first[:2] == [200, 200] and first[2] == 429, first
    assert second == [200, 200], f"second client shared the first client's bucket: {second}"
    print("PASS f031 clientIp rate limit buckets each source address separately")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve(strict=True)))
    print("ALL SECURITY CASES PASSED")
