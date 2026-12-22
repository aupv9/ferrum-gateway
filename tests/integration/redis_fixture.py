#!/usr/bin/env python3
"""FR-19 (RL-08): pinned, isolated TLS Redis fixture and loopback fault shim.

Starts one Redis primary for one test run, with
  * TLS only (`port 0`, `tls-port` on 127.0.0.1, TLS 1.2 and 1.3), a CA and server certificate
    generated per run (SAN = the server name only, so a client must verify `serverName`, not the
    IP), plus an unrelated CA for negative tests;
  * a unique realm per run and the design section 4.1 ACL: user `ferrum-gw` limited to
    `~ferrum:rl:v1:<realm>:*` and `+evalsha +script|load +time +get +set`, the default user off,
    and an admin user whose password exists only in this process's memory;
  * ephemeral random passwords: the ACL file holds SHA-256 hashes only, the application password
    is written once to a 0600 file, and nothing secret is printed or passed on a command line;
  * backend files laid out for a ferrum `rateLimitBackend` block (ca.crt, username, password),
    meeting `ferrum_config::read_backend_files`;
  * independent execution counting from `INFO commandstats` on the admin connection;
  * optional TCP fault shims (TLS passes through untouched) with bounded delay,
    drop-before-write and drop-after-commit, switchable at runtime.

Command line (stdlib only, Python 3.10+; `redis-server` from $FERRUM_REDIS_SERVER or PATH):

  python3 -B tests/integration/redis_fixture.py --self-test [--expect-version 7.0.15]
  python3 -B tests/integration/redis_fixture.py run [--shims N] [--descriptor FILE]
      [--stdin-lifetime] [--realm R] [--server-name NAME] [--keep] [--admin-credentials]
  python3 -B tests/integration/redis_fixture.py ctl --control SOCK '{"op": "executions"}'

Common options for all three: --redis-server PATH, --expect-version V ($FERRUM_REDIS_VERSION),
--base-dir DIR ($FERRUM_FIXTURE_DIR, default the system temp dir).

`run` prints one JSON descriptor line on stdout (and writes it to --descriptor), then serves until
SIGTERM/SIGINT, a `shutdown` control request, or (with --stdin-lifetime) EOF on stdin. Control
requests are JSON lines on the Unix socket named in the descriptor (`control`):
  {"op": "descriptor"} | {"op": "executions"} | {"op": "shutdown"}
  {"op": "fault", "shim": 0, "mode": "drop_after_commit", "count": 1, "skip": 1,
   "connection": null, "delay_ms": 0, "direction": "reply"}
  {"op": "clear", "shim": 0} | {"op": "stats", "shim": 0} | {"op": "disconnect", "shim": 0}
  {"op": "outage", "shim": 0, "on": true}
  {"op": "admin", "argv": ["GET", "<key>"]}   (allow-listed admin commands only)
Each reply is one JSON line: {"ok": true, ...} or {"error": "..."}.

TEST ONLY: `--admin-credentials` (Python: `RedisFixture(admin_files=True)`) also writes the admin
user's name and password to `admin/username` and `admin/password` (0600, in the 0700 run
directory, removed at teardown) and names them in the descriptor (`adminUsernameFile`,
`adminPasswordFile`), for lanes that need an admin connection of their own (RL-02's real-store
lane: DEL/HSET/PTTL/TYPE, throwaway ACL users). Without the flag the admin password stays in this
process's memory only. Never use it outside a throwaway test run.

Python API (RL-09 adds `tests/integration` to `sys.path`):

  from redis_fixture import RedisFixture
  with RedisFixture() as redis:            # starts; tears down on exit, also on exceptions
      shim = redis.shim()                  # FaultShim in front of Redis
      backend = redis.backend_block(endpoint=shim.endpoint, timeoutMs=50)
      before = redis.executions("evalsha")
      shim.set_fault("drop_after_commit", count=1)
      ...
      assert redis.executions("evalsha") - before == 1

Fault semantics. The shim parses TLS record headers only (it never terminates TLS). A *command* is
one client application-data flight after the handshake (the TLS 1.3 encrypted Finished and
records of at most 22 bytes - encrypted alerts, KeyUpdate - are not commands); it ends when the
server sends application data back. This matches the design's one-command-in-flight connections.
Command 1 on a connection is AUTH, so rules skip it by default (`skip=1`). Modes:
  drop_before_write  close both sides without forwarding the command: Redis never sees it;
  drop_after_commit  forward the command, discard the reply when it arrives (so Redis executed
                     it), close both sides;
  delay              hold the reply (direction "reply": the command executes on time) or the
                     command (direction "request") for delay_ms (0..=30000). A client that hangs
                     up while its command is held cancels it: the held bytes are discarded and
                     Redis never executes it;
  pass               consume the rule without a fault.
Rules apply in creation order; `count` limits how many commands a rule affects (None = until
`clear()`), `connection` limits it to one shim connection id (see `stats()` / `connection_id`).
`set_outage(True)` resets every new connection before any byte is forwarded; `disconnect_all()`
closes the open ones.

CI pins Redis 7.0.15 built from the release tarball verified by SHA-256
(.github/workflows/distributed-ratelimit.yml); the self-test checks the version when
--expect-version is given.
"""

from collections import deque
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import select
import selectors
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

HOST = "127.0.0.1"
SCHEMA = "ferrum-redis-fixture/1"
KEY_PREFIX = "ferrum:rl:v1:"
APP_USER = "ferrum-gw"
ADMIN_USER = "fixture-admin"
# Design section 4.1: the only commands the data plane may run (inside the script, too).
APP_COMMANDS = ("evalsha", "script|load", "time", "get", "set")
DEFAULT_SERVER_NAME = "redis.ferrum.test"
MAX_DELAY_MS = 30_000
FAULT_MODES = ("pass", "delay", "drop_before_write", "drop_after_commit")
DIRECTIONS = ("reply", "request")
REALM_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$")
DNS_LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
DNS_RE = re.compile(rf"^(?=.{{1,253}}$){DNS_LABEL}(\.{DNS_LABEL})*$")
ENV_SERVER = "FERRUM_REDIS_SERVER"
ENV_VERSION = "FERRUM_REDIS_VERSION"
ENV_DIR = "FERRUM_FIXTURE_DIR"
# Admin commands reachable through the control socket (subcommands where a set is given).
CONTROL_ADMIN = {
    "TIME": None, "GET": None, "SET": None, "DEL": None, "PTTL": None, "TYPE": None,
    "EXISTS": None, "LPUSH": None, "DBSIZE": None, "INFO": None,
    "SCRIPT": {"FLUSH", "EXISTS", "LOAD"}, "CLIENT": {"LIST", "KILL"}, "ACL": {"LOG", "GETUSER"},
}
TLS_CONTENT_TYPES = (20, 21, 22, 23, 24)
TLS_HANDSHAKE = 22
TLS_APPDATA = 23
# Largest TLS 1.3 application-data record that cannot be a RESP command: an encrypted alert is
# 2 + 1 + 16 bytes and a KeyUpdate 5 + 1 + 16; the shortest RESP command is 11 + 17.
TLS13_CONTROL_RECORD_MAX = 22

# Secrets generated in this process; only the self-test's leak check reads this.
_ISSUED_SECRETS = []

# Runs redis-server as its child and stops it when the fixture's pipe closes, so a fixture
# process that dies (even by SIGKILL) cannot leave Redis behind. Unless the fixture wrote
# "stop" first (orderly close), it also removes the run directory. Prints the Redis PID.
WATCHDOG = r"""
import os, shutil, signal, subprocess, sys, threading
cleanup, argv = sys.argv[1], sys.argv[2:]
child = subprocess.Popen(argv, stdin=subprocess.DEVNULL)
print(child.pid, flush=True)
stopping = threading.Event()
def reap():
    code = child.wait()
    if not stopping.is_set():
        os._exit(code if code >= 0 else 128 - code)
threading.Thread(target=reap, daemon=True).start()
def on_signal(*_):
    raise SystemExit(0)
signal.signal(signal.SIGTERM, on_signal)
signal.signal(signal.SIGINT, on_signal)
orderly = False
try:
    data = b""
    while True:
        chunk = sys.stdin.buffer.read1(64)
        if not chunk:
            break
        data += chunk
    orderly = b"stop" in data
finally:
    stopping.set()
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
    if not orderly and cleanup:
        shutil.rmtree(cleanup, ignore_errors=True)
"""


class FixtureError(RuntimeError):
    """The fixture could not be started or used. Messages never contain secrets."""


class RedisError(Exception):
    """An error reply such as `-NOPERM ...`."""


# ------------------------------------------------------------------ RESP2 over TLS

def encode(*args):
    parts = [b"*%d\r\n" % len(args)]
    for arg in args:
        if isinstance(arg, int):
            arg = str(arg)
        if isinstance(arg, str):
            arg = arg.encode()
        parts.append(b"$%d\r\n%s\r\n" % (len(arg), arg))
    return b"".join(parts)


def tls_context(ca_file, version=None):
    """Verify the chain against `ca_file` only and the hostname; TLS 1.2 or newer."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=str(ca_file))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if version is not None:
        context.minimum_version = context.maximum_version = version
    return context


class RespClient:
    """Minimal blocking RESP2 client: one command in flight, like the data plane."""

    def __init__(self, sock):
        self.sock = sock
        self._buffer = bytearray()

    @classmethod
    def connect(cls, port, *, ca_file, server_name, host=HOST, timeout=5.0, tls_version=None):
        raw = socket.create_connection((host, port), timeout=timeout)
        try:
            context = tls_context(ca_file, tls_version)
            return cls(context.wrap_socket(raw, server_hostname=server_name))
        except BaseException:
            raw.close()
            raise

    @property
    def local_port(self):
        return self.sock.getsockname()[1]

    @property
    def tls_version(self):
        return self.sock.version()

    def peer_certificate(self):
        return self.sock.getpeercert(binary_form=True)

    def settimeout(self, timeout):
        self.sock.settimeout(timeout)

    def send(self, *args):
        self.sock.sendall(encode(*args))

    def command(self, *args):
        """Send one command; return the reply (error replies as RedisError objects)."""
        self.send(*args)
        return self.read_reply()

    def call(self, *args):
        """Send one command; return the reply or raise RedisError."""
        reply = self.command(*args)
        if isinstance(reply, RedisError):
            raise reply
        return reply

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed by peer")
        self._buffer += chunk

    def _line(self):
        while True:
            end = self._buffer.find(b"\r\n")
            if end >= 0:
                line = bytes(self._buffer[:end])
                del self._buffer[:end + 2]
                return line
            if len(self._buffer) > 1 << 20:
                raise ConnectionError("protocol error: line too long")
            self._fill()

    def _exact(self, size):
        while len(self._buffer) < size + 2:
            self._fill()
        data = bytes(self._buffer[:size])
        del self._buffer[:size + 2]
        return data

    def read_reply(self):
        line = self._line()
        kind, rest = line[:1], line[1:]
        if kind == b"+":
            return rest.decode()
        if kind == b"-":
            return RedisError(rest.decode(errors="replace"))
        if kind == b":":
            return int(rest)
        if kind == b"$":
            size = int(rest)
            return None if size < 0 else self._exact(size)
        if kind == b"*":
            size = int(rest)
            return None if size < 0 else [self.read_reply() for _ in range(size)]
        raise ConnectionError(f"protocol error: reply type {kind!r}")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


# ------------------------------------------------------------------ helpers

def bucket_key(realm, gateway, owner, kind, ident):
    """Design section 4.2 key: ferrum:rl:v1:<realm>:<first 32 hex of SHA-256(encoding)>."""
    def field(value):
        data = value.encode()
        return len(data).to_bytes(2, "big") + data
    encoding = b"ferrum-rl-v1\x00" + field(gateway) + field(owner) + field(kind) + field(ident)
    return f"{KEY_PREFIX}{realm}:{hashlib.sha256(encoding).hexdigest()[:32]}"


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


def port_open(port):
    try:
        with socket.create_connection((HOST, port), timeout=1):
            return True
    except OSError:
        return False


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    if Path(f"/proc/{pid}/stat").exists():   # a zombie is not alive
        return Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1][:1] != "Z"
    return True


def _reset(sock):
    """Close with RST so the peer fails at once."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    sock.close()


def _openssl(*args):
    result = subprocess.run(
        ["openssl", *map(str, args)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        text=True, timeout=30, check=False,
    )
    if result.returncode:
        raise FixtureError(f"openssl {args[0]} failed: {result.stderr.strip()[-300:]}")


def _authority(directory, name):
    key, cert = directory / f"{name}.key", directory / f"{name}.crt"
    _openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-days", "2", "-subj", f"/CN=Ferrum RL-08 {name} {secrets.token_hex(4)}",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             "-keyout", key, "-out", cert)
    return cert, key


def generate_pki(directory, server_name):
    """Fresh CA, server certificate (SAN = server_name only) and an unrelated CA.

    CA keys are deleted after issuing; returns paths of ca, other_ca, cert and key.
    """
    ca, ca_key = _authority(directory, "ca")
    other_ca, other_key = _authority(directory, "other-ca")
    key, csr, ext, cert = (directory / name for name in
                           ("server.key", "server.csr", "server.ext", "server.crt"))
    _openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
             "-subj", f"/CN={server_name}", "-keyout", key, "-out", csr)
    ext.write_text(
        f"subjectAltName=DNS:{server_name}\nextendedKeyUsage=serverAuth\n"
        "keyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
    )
    _openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
             "-set_serial", str(secrets.randbits(63) | 1), "-days", "2",
             "-extfile", ext, "-out", cert)
    for path in (ca_key, other_key, csr, ext):
        path.unlink()
    return {"ca": ca, "other_ca": other_ca, "cert": cert, "key": key}


def redis_version(binary):
    try:
        result = subprocess.run([binary, "--version"], capture_output=True, text=True,
                                timeout=10, check=False)
    except OSError as error:
        raise FixtureError(f"cannot run redis-server {binary!r}: {error}") from None
    match = re.search(r"\bv=(\d+\.\d+\.\d+)", result.stdout)
    if result.returncode or not match:
        raise FixtureError(f"{binary!r} is not a redis-server (exit {result.returncode})")
    return match.group(1)


def _jsonable(value):
    if isinstance(value, bytes):
        return value.decode(errors="backslashreplace")
    if isinstance(value, list):
        return [_jsonable(item) for item in value]
    if isinstance(value, RedisError):
        return {"error": str(value)}
    return value


def _negotiated_tls13(record):
    """From a ServerHello (or HelloRetryRequest) record: True for TLS 1.3, False for older,
    None when the record is not a ServerHello."""
    body = record[5:]
    if len(body) < 39 or body[0] != 2:
        return None
    pos = 4 + 2 + 32
    pos += 1 + body[pos] + 2 + 1          # session id, cipher suite, compression
    if len(body) < pos + 2:
        return False
    end = min(len(body), pos + 2 + int.from_bytes(body[pos:pos + 2], "big"))
    pos += 2
    while pos + 4 <= end:
        ext_type = int.from_bytes(body[pos:pos + 2], "big")
        ext_len = int.from_bytes(body[pos + 2:pos + 4], "big")
        pos += 4
        if ext_type == 0x002B and ext_len == 2:   # supported_versions
            return body[pos:pos + 2] == b"\x03\x04"
        pos += ext_len
    return False


def _take_records(buffer):
    records = []
    while len(buffer) >= 5:
        size = 5 + int.from_bytes(buffer[3:5], "big")
        if len(buffer) < size:
            break
        records.append(bytes(buffer[:size]))
        del buffer[:size]
    return records


# ------------------------------------------------------------------ fault shim

class _ShimConnection:
    """One client connection and its upstream; one thread, one selector."""

    def __init__(self, shim, ident, client, upstream):
        self.shim = shim
        self.id = ident
        self.client = client
        self.upstream = upstream
        self.client_port = client.getpeername()[1]
        self.tls13 = None
        self.opaque = False
        self.client_appdata = 0
        self.commands = 0
        self.in_command = False
        self.action = None
        self.reply_release = None
        self.request_release = None
        self.faults = []
        self.open = True
        self.closed_reason = None
        self.kill = threading.Event()
        self._client_buffer = bytearray()
        self._server_buffer = bytearray()
        self._to_server = deque()   # [release time, bytes, first record of a command]
        self._to_client = deque()
        self._drop = None
        self._server_eof = False
        self.thread = threading.Thread(target=self._run, name=f"shim-{ident}", daemon=True)

    def snapshot(self):
        return {
            "id": self.id, "clientPort": self.client_port, "tls13": self.tls13,
            "commands": self.commands, "faults": [list(f) for f in self.faults],
            "open": self.open, "closedReason": self.closed_reason,
        }

    def _run(self):
        reason = "error"
        selector = selectors.DefaultSelector()
        try:
            selector.register(self.client, selectors.EVENT_READ, "client")
            selector.register(self.upstream, selectors.EVENT_READ, "server")
            reason = self._loop(selector)
        except OSError as error:
            reason = f"io error ({error.__class__.__name__})"
        finally:
            selector.close()
            self.client.close()
            self.upstream.close()
            self.closed_reason = reason
            self.open = False

    def _loop(self, selector):
        while True:
            if self.kill.is_set():
                return "disconnected"
            now = time.monotonic()
            self._flush(self._to_server, self.upstream, now, True)
            self._flush(self._to_client, self.client, now, False)
            if self._server_eof and not self._to_client:
                return "server closed"
            timeout = 0.1
            for queue in (self._to_server, self._to_client):
                if queue:
                    timeout = max(0.0, min(timeout, queue[0][0] - now))
            for key, _ in selector.select(timeout):
                try:
                    data = key.fileobj.recv(65536)
                except ConnectionError:
                    data = b""
                if key.data == "client":
                    if not data:
                        held = sum(1 for item in self._to_server if item[2])
                        if held:
                            self.shim._count("discarded_requests", held)
                        return "client closed"
                    self._from_client(data)
                elif data:
                    self._from_server(data)
                else:
                    self._server_eof = True
                    selector.unregister(self.upstream)
                if self._drop:
                    return self._drop

    def _flush(self, queue, sock, now, upstream):
        while queue and queue[0][0] <= now:
            _, data, first = queue.popleft()
            sock.sendall(data)
            if first and upstream:
                self.shim._count("forwarded_commands")

    def _from_client(self, data):
        if not self.opaque and not self._client_buffer and self.client_appdata == 0 \
                and data[0] not in TLS_CONTENT_TYPES:
            self.opaque = True          # not TLS: pass through, no command accounting
        if self.opaque:
            self._to_server.append([time.monotonic(), data, False])
            return
        self._client_buffer += data
        for record in _take_records(self._client_buffer):
            self._client_record(record)
            if self._drop:
                return

    def _client_record(self, record):
        command = False
        if record[0] == TLS_APPDATA:
            self.client_appdata += 1
            control = self.tls13 and (self.client_appdata == 1
                                      or len(record) - 5 <= TLS13_CONTROL_RECORD_MAX)
            command = not control
        first = False
        if command and not self.in_command:
            first = True
            self.in_command = True
            self.commands += 1
            self.reply_release = self.request_release = None
            self.action = self.shim._decide(self)
            if self.action:
                mode = self.action["mode"]
                self.faults.append((self.commands, mode))
                if mode == "drop_before_write":
                    self.shim._count("dropped_before_write")
                    self._drop = "dropped before write"
                    return
                self.shim._count("delayed" if mode == "delay" else "armed_after_commit")
                if mode == "delay" and self.action["direction"] == "request":
                    self.request_release = time.monotonic() + self.action["delay_ms"] / 1000
        release = self.request_release if command else None
        self._to_server.append([release or time.monotonic(), record, first])

    def _from_server(self, data):
        if self.opaque:
            self._to_client.append([time.monotonic(), data, False])
            return
        self._server_buffer += data
        for record in _take_records(self._server_buffer):
            if record[0] == TLS_HANDSHAKE and self.tls13 is None:
                self.tls13 = _negotiated_tls13(record)
            if record[0] == TLS_APPDATA and self.in_command:
                self.in_command = False
                action, self.action = self.action, None
                if action and action["mode"] == "drop_after_commit":
                    self.shim._count("dropped_after_commit")
                    self._drop = "dropped after commit"
                    return
                if action and action["mode"] == "delay" and action["direction"] == "reply":
                    self.reply_release = time.monotonic() + action["delay_ms"] / 1000
            release = self.reply_release if record[0] == TLS_APPDATA else None
            self._to_client.append([release or time.monotonic(), record, False])


class FaultShim:
    """Loopback TCP proxy in front of one Redis port with runtime-switchable faults."""

    COUNTERS = ("connections", "refused", "upstream_failed", "commands", "forwarded_commands",
                "dropped_before_write", "armed_after_commit", "dropped_after_commit", "delayed",
                "discarded_requests")

    def __init__(self, upstream_port, *, upstream_host=HOST, index=0):
        self.index = index
        self.upstream = (upstream_host, upstream_port)
        self._lock = threading.Lock()
        self._rules = []
        self._next_rule = 1
        self._next_connection = 1
        self._connections = {}
        self._counters = dict.fromkeys(self.COUNTERS, 0)
        self._outage = False
        self._closed = False
        self._listener = socket.socket()
        self._listener.bind((HOST, 0))
        self._listener.listen(128)
        self._listener.settimeout(0.1)
        self.port = self._listener.getsockname()[1]
        self.endpoint = f"{HOST}:{self.port}"
        self._thread = threading.Thread(target=self._accept, name=f"shim-accept-{self.port}",
                                        daemon=True)
        self._thread.start()

    # -- control
    def set_fault(self, mode, *, count=None, skip=1, connection=None, delay_ms=0,
                  direction="reply"):
        """Add a rule for the next commands; returns its id. See the module docstring."""
        if mode not in FAULT_MODES:
            raise ValueError(f"mode must be one of {', '.join(FAULT_MODES)}")
        if direction not in DIRECTIONS:
            raise ValueError("direction must be reply or request")
        for name, value, low in (("count", count, 1), ("connection", connection, 1)):
            if value is not None and (type(value) is not int or value < low):
                raise ValueError(f"{name} must be an integer >= {low} or null")
        if type(skip) is not int or skip < 0:
            raise ValueError("skip must be an integer >= 0")
        if type(delay_ms) is not int or not 0 <= delay_ms <= MAX_DELAY_MS:
            raise ValueError(f"delay_ms must be an integer in 0..={MAX_DELAY_MS}")
        if mode == "delay" and delay_ms == 0:
            raise ValueError("delay needs delay_ms > 0")
        with self._lock:
            rule = {"id": self._next_rule, "mode": mode, "remaining": count, "skip": skip,
                    "connection": connection, "delay_ms": delay_ms, "direction": direction,
                    "applied": 0}
            self._next_rule += 1
            self._rules.append(rule)
            return rule["id"]

    def clear(self):
        with self._lock:
            self._rules.clear()

    def set_outage(self, on):
        with self._lock:
            self._outage = bool(on)

    def disconnect_all(self):
        with self._lock:
            connections = list(self._connections.values())
        for connection in connections:
            connection.kill.set()
        for connection in connections:
            connection.thread.join(timeout=2)

    def connection_id(self, client_port):
        """Shim connection id of the client whose local port is `client_port`, or None."""
        with self._lock:
            for connection in self._connections.values():
                if connection.client_port == client_port:
                    return connection.id
        return None

    def stats(self):
        with self._lock:
            return {
                "index": self.index, "endpoint": self.endpoint, "port": self.port,
                "outage": self._outage, **self._counters,
                "open": sum(1 for c in self._connections.values() if c.open),
                "rules": [dict(rule) for rule in self._rules],
                "connectionsDetail": [c.snapshot() for c in self._connections.values()],
            }

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._thread.join(timeout=2)
        self._listener.close()
        self.disconnect_all()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    # -- internals
    def _count(self, name, amount=1):
        with self._lock:
            self._counters[name] += amount

    def _decide(self, connection):
        with self._lock:
            self._counters["commands"] += 1
            for rule in self._rules:
                if rule["remaining"] == 0 or connection.commands <= rule["skip"]:
                    continue
                if rule["connection"] is not None and rule["connection"] != connection.id:
                    continue
                if rule["remaining"] is not None:
                    rule["remaining"] -= 1
                rule["applied"] += 1
                return None if rule["mode"] == "pass" else dict(rule)
        return None

    def _accept(self):
        while not self._closed:
            try:
                client, _ = self._listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            with self._lock:
                closed, outage = self._closed, self._outage
                if outage:
                    self._counters["refused"] += 1
            if closed or outage:
                _reset(client)
                continue
            try:
                upstream = socket.create_connection(self.upstream, timeout=5)
            except OSError:
                self._count("upstream_failed")
                _reset(client)
                continue
            client.settimeout(5)
            for sock in (client, upstream):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with self._lock:
                connection = _ShimConnection(self, self._next_connection, client, upstream)
                self._next_connection += 1
                self._connections[connection.id] = connection
                self._counters["connections"] += 1
            connection.thread.start()


# ------------------------------------------------------------------ Redis fixture

class RedisFixture:
    """One isolated TLS Redis primary for one run. Use as a context manager."""

    def __init__(self, *, base_dir=None, realm=None, server_name=DEFAULT_SERVER_NAME,
                 redis_server=None, expect_version=None, keep=False, startup_timeout=15.0,
                 admin_files=False):
        if realm is not None and not REALM_RE.match(realm):
            raise ValueError("realm must match ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$")
        if not DNS_RE.match(server_name):
            raise ValueError("server_name must be a lower-case DNS name")
        self.realm = realm or f"fx-{secrets.token_hex(6)}"
        self.server_name = server_name
        self.redis_server = redis_server or os.environ.get(ENV_SERVER) or "redis-server"
        self.expect_version = expect_version or os.environ.get(ENV_VERSION) or None
        self.base_dir = base_dir or os.environ.get(ENV_DIR) or None
        self.keep = keep
        self.admin_files = admin_files
        self.startup_timeout = startup_timeout
        self.version = None
        self.workdir = None
        self.port = None
        self.process = None
        self.redis_pid = None
        self.files = {}
        self._admin_password = None
        self._admin = None
        self._admin_lock = threading.Lock()
        self._shims = []
        self._control = None
        self._closed = False

    # -- lifecycle
    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *_):
        self.close()

    def start(self):
        try:
            self._start()
        except BaseException:
            self.close()
            raise
        return self

    def _start(self):
        binary = shutil.which(self.redis_server)
        if binary is None:
            raise FixtureError(f"redis-server not found: {self.redis_server!r} "
                               f"(set {ENV_SERVER} or --redis-server)")
        self.version = redis_version(binary)
        if self.expect_version and self.version != self.expect_version:
            raise FixtureError(f"redis-server is {self.version}, expected {self.expect_version}")
        if self.base_dir:
            Path(self.base_dir).mkdir(parents=True, exist_ok=True)
        self.workdir = Path(tempfile.mkdtemp(prefix="frx-", dir=self.base_dir))
        pki = self.workdir / "pki"
        backend = self.workdir / "backend"
        negative = self.workdir / "negative"
        for directory in (pki, backend, negative):
            directory.mkdir(mode=0o700)
        material = generate_pki(pki, self.server_name)
        shutil.move(material["ca"], backend / "ca.crt")
        shutil.move(material["other_ca"], negative / "other-ca.crt")
        app_password = secrets.token_hex(32)
        self._admin_password = secrets.token_hex(32)
        _ISSUED_SECRETS.extend((app_password, self._admin_password))
        (backend / "username").write_text(APP_USER)
        password_file = backend / "password"
        descriptor = os.open(password_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w") as handle:
            handle.write(app_password)
        self.files = {
            "caFile": backend / "ca.crt", "usernameFile": backend / "username",
            "passwordFile": password_file, "wrongCaFile": negative / "other-ca.crt",
            "serverCert": material["cert"], "log": self.workdir / "redis.log",
        }
        if self.admin_files:
            # Test only (see the module docstring): admin credentials for an external lane.
            admin = self.workdir / "admin"
            admin.mkdir(mode=0o700)
            (admin / "username").write_text(ADMIN_USER)
            handle = os.open(admin / "password", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(handle, "w") as stream:
                stream.write(self._admin_password)
            self.files["adminUsernameFile"] = admin / "username"
            self.files["adminPasswordFile"] = admin / "password"
        acl = self.workdir / "users.acl"
        digest = lambda secret: hashlib.sha256(secret.encode()).hexdigest()  # noqa: E731
        acl.write_text(
            "user default off resetpass resetkeys resetchannels -@all\n"
            f"user {ADMIN_USER} on #{digest(self._admin_password)} ~* &* +@all\n"
            f"user {APP_USER} on #{digest(app_password)} resetkeys ~{KEY_PREFIX}{self.realm}:* "
            "resetchannels -@all " + " ".join(f"+{c}" for c in APP_COMMANDS) + "\n"
        )
        os.chmod(acl, 0o600)
        del app_password
        last = None
        for _ in range(5):
            self.port = free_port()
            config = self.workdir / "redis.conf"
            config.write_text("\n".join([
                f"bind {HOST}", "port 0", f"tls-port {self.port}",
                f"tls-cert-file {material['cert']}", f"tls-key-file {material['key']}",
                f"tls-ca-cert-file {self.files['caFile']}", "tls-auth-clients no",
                'tls-protocols "TLSv1.2 TLSv1.3"', f"aclfile {acl}", f"dir {self.workdir}",
                f"logfile {self.files['log']}", 'save ""', "appendonly no", "daemonize no",
                "databases 1", "",
            ]))
            self.process = subprocess.Popen(
                [sys.executable, "-I", "-c", WATCHDOG, "" if self.keep else str(self.workdir),
                 binary, str(config)],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )
            line = self.process.stdout.readline()
            if not line.strip().isdigit():
                last = "watchdog did not start redis-server"
                break
            self.redis_pid = int(line)
            last = self._wait_ready()
            if last is None:
                return
            self._stop_process()
            if "Address already in use" not in last:
                break
        raise FixtureError(f"redis-server did not start: {last}")

    def _wait_ready(self):
        """None when the admin user can run commands; otherwise a reason."""
        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                return f"exited with {self.process.returncode}; log: {self._log_tail()}"
            try:
                if self.admin("PING") == "PONG":
                    return None
            except (OSError, RedisError):
                time.sleep(0.05)
        return f"not ready after {self.startup_timeout}s; log: {self._log_tail()}"

    def _log_tail(self):
        try:
            return " | ".join(self.files["log"].read_text(errors="replace").splitlines()[-5:])
        except OSError:
            return "(no log)"

    def _stop_process(self):
        """Orderly stop: tell the watchdog, which stops Redis; SIGKILL both as a last resort."""
        process, self.process = self.process, None
        if process is None:
            return
        try:
            process.stdin.write(b"stop\n")
            process.stdin.close()
        except OSError:
            pass
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)
            if self.redis_pid and _pid_alive(self.redis_pid):
                os.kill(self.redis_pid, signal.SIGKILL)
        process.stdout.close()

    def close(self):
        """Idempotent teardown: shims, control socket, admin connection, Redis, workdir."""
        if self._closed:
            return
        self._closed = True
        for shim in self._shims:
            shim.close()
        if self._control is not None:
            self._control.close()
        with self._admin_lock:
            if self._admin is not None:
                self._admin.close()
                self._admin = None
        self._stop_process()
        if self.workdir is not None and not self.keep:
            shutil.rmtree(self.workdir, ignore_errors=True)

    # -- data for the system under test
    @property
    def pid(self):
        """PID of redis-server while it runs."""
        return self.redis_pid if self.process else None

    @property
    def endpoint(self):
        return f"{HOST}:{self.port}"

    @property
    def key_prefix(self):
        return f"{KEY_PREFIX}{self.realm}:"

    def key(self, gateway="standalone", owner="platform", kind="route", ident="fixture"):
        return bucket_key(self.realm, gateway, owner, kind, ident)

    def backend_block(self, **overrides):
        """A `rateLimitBackend` mapping (design section 2.1); overrides win (camelCase)."""
        block = {
            "realm": self.realm, "endpoint": self.endpoint, "serverName": self.server_name,
            "caFile": str(self.files["caFile"]), "usernameFile": str(self.files["usernameFile"]),
            "passwordFile": str(self.files["passwordFile"]),
        }
        block.update(overrides)
        return block

    @property
    def descriptor(self):
        """Everything a client needs, without secrets."""
        return {
            "schema": SCHEMA, "redisVersion": self.version, "realm": self.realm,
            "keyPrefix": self.key_prefix, "host": HOST, "port": self.port,
            "endpoint": self.endpoint, "serverName": self.server_name,
            "username": APP_USER, "aclCommands": list(APP_COMMANDS),
            **{name: str(self.files[name]) for name in
               ("caFile", "usernameFile", "passwordFile", "wrongCaFile")},
            "rateLimitBackend": self.backend_block(),
            "shims": [{"index": s.index, "endpoint": s.endpoint, "port": s.port}
                      for s in self._shims],
            "control": str(self._control.path) if self._control else None,
            "workdir": str(self.workdir), "redisPid": self.pid, "fixturePid": os.getpid(),
            **{name: str(self.files[name]) for name in ("adminUsernameFile", "adminPasswordFile")
               if name in self.files},
        }

    # -- clients
    def connect(self, port=None, *, auth=True, ca_file=None, server_name=None, tls_version=None,
                timeout=5.0, username=APP_USER, password=None):
        """A RespClient to Redis (or to a shim port), authenticated as the app user."""
        client = RespClient.connect(
            port or self.port, ca_file=ca_file or self.files["caFile"],
            server_name=server_name or self.server_name, timeout=timeout,
            tls_version=tls_version,
        )
        if auth:
            try:
                if password is None:
                    password = self.files["passwordFile"].read_text()
                client.call("AUTH", username, password)
            except BaseException:
                client.close()
                raise
        return client

    def admin(self, *args):
        """Run one command as the fixture admin (credentials never leave this object)."""
        with self._admin_lock:
            if self._admin is None:
                client = RespClient.connect(self.port, ca_file=self.files["caFile"],
                                            server_name=self.server_name, timeout=5)
                try:
                    client.call("AUTH", ADMIN_USER, self._admin_password)
                except BaseException:
                    client.close()
                    raise
                self._admin = client
            try:
                return self._admin.call(*args)
            except RedisError:
                raise
            except BaseException:
                self._admin.close()
                self._admin = None
                raise

    def commandstats(self):
        """{command: {"calls", "failed_calls", "rejected_calls", "usec"}} from INFO commandstats.

        `calls` counts executions. A command refused before running (NOPERM, arity) only moves
        `rejected_calls`; one that ran and replied with an error also moves `failed_calls`.
        """
        stats = {}
        for line in self.admin("INFO", "commandstats").decode().splitlines():
            if not line.startswith("cmdstat_"):
                continue
            name, _, fields = line[len("cmdstat_"):].partition(":")
            values = dict(field.split("=", 1) for field in fields.split(","))
            stats[name] = {k: int(float(values.get(k, 0)))
                           for k in ("calls", "failed_calls", "rejected_calls", "usec")}
        return stats

    def executions(self, command="evalsha"):
        """How many times Redis executed `command` (independent of any client's view)."""
        return self.commandstats().get(command, {}).get("calls", 0)

    def shim(self):
        """Start a FaultShim in front of this Redis; it is closed with the fixture."""
        shim = FaultShim(self.port, index=len(self._shims))
        self._shims.append(shim)
        return shim

    @property
    def shims(self):
        return list(self._shims)

    def serve_control(self):
        if self._control is None:
            self._control = ControlServer(self, self.workdir / "control.sock")
        return self._control


# ------------------------------------------------------------------ control socket

class ControlServer:
    """JSON-lines control socket (mode 0600, inside the 0700 workdir) for `run`."""

    def __init__(self, fixture, path):
        self._short_dir = None
        if len(str(path).encode()) > 100:     # sun_path holds 108 bytes
            self._short_dir = Path(tempfile.mkdtemp(prefix="frx-ctl-"))
            path = self._short_dir / "control.sock"
        self.fixture = fixture
        self.path = path
        self.shutdown_requested = threading.Event()
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(path))
        os.chmod(path, 0o600)
        self._sock.listen(8)
        self._sock.settimeout(0.1)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, name="fixture-control", daemon=True)
        self._thread.start()

    def close(self):
        self._stop.set()
        self._thread.join(timeout=2)
        self._sock.close()
        Path(self.path).unlink(missing_ok=True)
        if self._short_dir is not None:
            shutil.rmtree(self._short_dir, ignore_errors=True)

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn):
        with conn, conn.makefile("rwb") as stream:
            for line in stream:
                try:
                    request = json.loads(line)
                    if not isinstance(request, dict):
                        raise ValueError("request must be a JSON object")
                    reply = {"ok": True, **self.dispatch(request)}
                except (ValueError, KeyError, TypeError, IndexError, FixtureError, RedisError,
                        OSError) as error:
                    reply = {"error": f"{error.__class__.__name__}: {error}"}
                stream.write(json.dumps(reply, sort_keys=True).encode() + b"\n")
                stream.flush()

    def _shim(self, request):
        index = request.get("shim", 0)
        if type(index) is not int or not 0 <= index < len(self.fixture.shims):
            raise ValueError(f"no shim {index!r}")
        return self.fixture.shims[index]

    def dispatch(self, request):
        op = request.get("op")
        if op == "descriptor":
            return {"descriptor": self.fixture.descriptor}
        if op == "executions":
            return {"commandstats": self.fixture.commandstats()}
        if op == "shutdown":
            self.shutdown_requested.set()
            return {}
        if op == "admin":
            argv = request["argv"]
            if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
                raise ValueError("argv must be a non-empty list of strings")
            name = argv[0].upper()
            allowed = CONTROL_ADMIN.get(name, False)
            if allowed is False or (allowed and (len(argv) < 2 or argv[1].upper() not in allowed)):
                raise ValueError(f"admin command {' '.join(argv[:2])!r} is not allowed")
            return {"reply": _jsonable(self.fixture.admin(*argv))}
        if op in ("fault", "clear", "stats", "outage", "disconnect"):
            shim = self._shim(request)
            if op == "fault":
                return {"rule": shim.set_fault(
                    request["mode"], count=request.get("count"), skip=request.get("skip", 1),
                    connection=request.get("connection"), delay_ms=request.get("delay_ms", 0),
                    direction=request.get("direction", "reply"))}
            if op == "clear":
                shim.clear()
            elif op == "outage":
                shim.set_outage(request["on"] is True)
            elif op == "disconnect":
                shim.disconnect_all()
            return {"stats": shim.stats()}
        raise ValueError(f"unknown op {op!r}")


def control_request(path, request, timeout=10.0):
    """Send one control request to a running `run` fixture; returns the reply object."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(path))
        sock.sendall(json.dumps(request).encode() + b"\n")
        data = b""
        while not data.endswith(b"\n"):
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError("control socket closed")
            data += chunk
    return json.loads(data)


# ------------------------------------------------------------------ CLI

def _run(args):
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    fixture = RedisFixture(base_dir=args.base_dir, realm=args.realm, server_name=args.server_name,
                           redis_server=args.redis_server, expect_version=args.expect_version,
                           keep=args.keep, admin_files=args.admin_credentials)
    written = None
    with fixture:
        for _ in range(args.shims):
            fixture.shim()
        control = fixture.serve_control()
        text = json.dumps(fixture.descriptor, sort_keys=True)
        if args.descriptor:
            written = Path(args.descriptor)
            temporary = written.with_name(written.name + ".tmp")
            temporary.write_text(text + "\n")
            temporary.replace(written)
        print(text, flush=True)
        if args.stdin_lifetime:
            def watch_stdin():
                while sys.stdin.buffer.read(4096):
                    pass
                stop.set()
            threading.Thread(target=watch_stdin, daemon=True).start()
        while not stop.is_set() and not control.shutdown_requested.is_set():
            stop.wait(0.1)
    if written is not None:
        written.unlink(missing_ok=True)
    print("redis fixture stopped", file=sys.stderr, flush=True)
    return 0


def _ctl(args):
    path = args.control
    if path is None:
        if args.descriptor is None:
            raise SystemExit("ctl needs --control SOCK or --descriptor FILE")
        path = json.loads(Path(args.descriptor).read_text())["control"]
    reply = control_request(path, json.loads(args.request))
    print(json.dumps(reply, sort_keys=True))
    return 0 if reply.get("ok") else 1


def _common_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--redis-server", default=None,
                        help=f"redis-server binary (default ${ENV_SERVER} or PATH)")
    common.add_argument("--expect-version", default=None,
                        help=f"fail unless redis-server reports this version (${ENV_VERSION})")
    common.add_argument("--base-dir", default=None,
                        help=f"parent of the per-run directories (${ENV_DIR}, default system temp)")
    return common


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    common = _common_parser()
    if argv[:1] == ["--self-test"]:
        parser = argparse.ArgumentParser(prog="redis_fixture.py --self-test", parents=[common])
        return self_test(parser.parse_args(argv[1:]))
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", parents=[common], help="serve a fixture until stopped")
    run.add_argument("--shims", type=int, default=0, help="fault shims to start (default 0)")
    run.add_argument("--descriptor", help="also write the JSON descriptor to this file")
    run.add_argument("--realm", default=None, help="realm (default: random per run)")
    run.add_argument("--server-name", default=DEFAULT_SERVER_NAME)
    run.add_argument("--keep", action="store_true", help="keep the run directory")
    run.add_argument("--stdin-lifetime", action="store_true", help="stop at EOF on stdin")
    run.add_argument("--admin-credentials", action="store_true",
                     help="TEST ONLY: also write the admin username/password files (0600)")
    ctl = commands.add_parser("ctl", help="send one JSON control request")
    ctl.add_argument("--control", default=None, help="control socket path")
    ctl.add_argument("--descriptor", default=None, help="descriptor file naming the socket")
    ctl.add_argument("request", help="JSON request, e.g. '{\"op\": \"executions\"}'")
    commands.add_parser("self-test", parents=[common], help="same as --self-test")
    args = parser.parse_args(argv)
    if args.command == "run":
        if args.shims < 0 or args.shims > 16:
            parser.error("--shims must be 0..=16")
        return _run(args)
    if args.command == "ctl":
        return _ctl(args)
    return self_test(args)


# ------------------------------------------------------------------ self-test

COUNTER_SCRIPT = """\
local t = redis.call('TIME')
local n = (tonumber(redis.call('GET', KEYS[1])) or 0) + 1
redis.call('SET', KEYS[1], tostring(n), 'PX', 600000)
return {n, tonumber(t[1])}
"""


class _Recorder(io.TextIOBase):
    """Tee for stdout/stderr so the self-test can prove no secret was printed."""

    def __init__(self, stream, sink):
        self.stream, self.sink = stream, sink

    def write(self, text):
        self.sink.append(text)
        return self.stream.write(text)

    def flush(self):
        self.stream.flush()


class _Report:
    def __init__(self):
        self.cases = []

    def check(self, condition, name, detail=""):
        if not condition:
            raise AssertionError(f"{name}: {detail}")
        self.cases.append(name)
        print(f"PASS {name}" + (f" ({detail})" if detail else ""), flush=True)


class _Boom(Exception):
    pass


def _eventually(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while True:
        value = predicate()
        if value or time.monotonic() > deadline:
            return value
        time.sleep(0.05)


def _closed_by_peer(action):
    """True when `action` fails because the connection went away (not a timeout)."""
    try:
        action()
    except TimeoutError:
        return False
    except OSError:
        return True
    return False


def _tls_rejected(fixture, **kwargs):
    try:
        fixture.connect(auth=False, **kwargs).close()
    except ssl.SSLCertVerificationError as error:
        return error.verify_message
    return None


def _counter(fixture, key):
    value = fixture.admin("GET", key)
    return int(value) if value is not None else 0


def _check_backend_files(fixture):
    """The rules of ferrum_config::read_backend_files (RL-01)."""
    ca = fixture.files["caFile"].read_bytes()
    username = fixture.files["usernameFile"].read_bytes()
    password = fixture.files["passwordFile"].read_bytes()
    mode = fixture.files["passwordFile"].stat().st_mode & 0o777
    certificates = ca.count(b"-----BEGIN CERTIFICATE-----")
    return (len(ca) <= 64 * 1024 and 1 <= certificates <= 16
            and 1 <= len(username) <= 128 and all(0x21 <= b <= 0x7E for b in username)
            and 32 <= len(password) <= 4096 and not any(b < 0x20 or b == 0x7F for b in password)
            and mode & 0o037 == 0), \
        f"{certificates} CA cert, user {username.decode()}, mode {mode:o}"


def _self_test_core(report, base, expect_version, redis_server):
    with RedisFixture(base_dir=base, redis_server=redis_server,
                      expect_version=expect_version) as fixture:
        report.check(not expect_version or fixture.version == expect_version, "pinned version",
                     f"redis-server {fixture.version}")
        descriptor = fixture.descriptor
        text = json.dumps(descriptor)
        password = fixture.files["passwordFile"].read_text()
        report.check(REALM_RE.match(fixture.realm) and fixture.realm in text
                     and password not in text and descriptor["port"] == fixture.port,
                     "descriptor without secrets", f"realm {fixture.realm}, {fixture.endpoint}")
        ok, detail = _check_backend_files(fixture)
        report.check(ok, "backend files meet read_backend_files rules", detail)
        report.check(bucket_key("prod-eu1", "standalone", "platform", "route", "orders")
                     == "ferrum:rl:v1:prod-eu1:9c5355850ed6d9b973c5e67b1add53ae",
                     "key schema matches design vector")

        # TLS only, verified against the run's CA and server name.
        tls_port = fixture.admin("CONFIG", "GET", "tls-port")[1]
        report.check(fixture.admin("CONFIG", "GET", "port") == [b"port", b"0"]
                     and tls_port == str(fixture.port).encode(),
                     "no plaintext port", "port 0, tls-port only")
        with socket.create_connection((HOST, fixture.port), timeout=3) as plain:
            plain.sendall(encode("PING"))
            try:
                answer = plain.recv(64)
            except OSError:
                answer = b""
        report.check(b"PONG" not in answer, "plaintext RESP refused on the TLS port")
        with fixture.connect(auth=False) as client:
            names = [v for k, v in client.sock.getpeercert().get("subjectAltName", ())]
            report.check(names == [fixture.server_name] and client.tls_version in
                         ("TLSv1.2", "TLSv1.3"), "TLS verified with CA and server name",
                         f"{client.tls_version}, SAN {names}")
            direct_cert = client.peer_certificate()
        reason = _tls_rejected(fixture, ca_file=fixture.files["wrongCaFile"])
        report.check(reason, "TLS rejected with unrelated CA", reason)
        for name in ("localhost", HOST):
            reason = _tls_rejected(fixture, server_name=name)
            report.check(reason, f"TLS rejected for server name {name}", reason)
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with fixture.connect(tls_version=version) as client:
                report.check(client.tls_version == version.name.replace("_", "."),
                             f"{client.tls_version} negotiates")

        # ACL.
        with fixture.connect(auth=False) as client:
            noauth = client.command("GET", fixture.key_prefix + "x")
            default = client.command("AUTH", "default", "x" * 32)
            wrong = client.command("AUTH", APP_USER, "y" * 64)
        report.check(isinstance(noauth, RedisError) and str(noauth).startswith("NOAUTH")
                     and isinstance(default, RedisError) and str(default).startswith("WRONGPASS")
                     and isinstance(wrong, RedisError) and str(wrong).startswith("WRONGPASS"),
                     "default user off, wrong password refused")
        key = fixture.key(ident="self-test")
        with fixture.connect() as client:
            sha = client.call("SCRIPT", "LOAD", COUNTER_SCRIPT).decode()
            result = client.call("EVALSHA", sha, 1, key)
            direct = [client.command("TIME"), client.command("GET", key),
                      client.command("SET", fixture.key_prefix + "direct", "1")]
            report.check(result[0] == 1 and not any(isinstance(r, RedisError) for r in direct),
                         "ACL allows SCRIPT LOAD, EVALSHA (TIME, GET, SET) in the realm",
                         f"key {key}")
            other_realm = f"{KEY_PREFIX}other-{fixture.realm}:{'0' * 32}"
            denied = [
                ("EVAL", "return 1", 0), ("PING",), ("KEYS", "*"), ("FLUSHALL",),
                ("CONFIG", "GET", "port"), ("SCRIPT", "FLUSH"), ("SCRIPT", "EXISTS", sha),
                ("DEL", key), ("HSET", key, "f", "v"), ("INFO",), ("SELECT", "0"),
                ("CLIENT", "LIST"), ("ACL", "WHOAMI"), ("PUBLISH", "c", "m"),
                ("GET", "other:key"), ("GET", other_realm), ("SET", other_realm, "1"),
                ("EVALSHA", sha, 1, other_realm), ("EVALSHA", sha, 1, "ferrum:rl:v2:x"),
            ]
            refused = [(c, client.command(*c)) for c in denied]
            bad = [c for c, r in refused if not (isinstance(r, RedisError)
                                                 and str(r).startswith("NOPERM"))]
            report.check(not bad, "ACL denies other commands, keys and realms",
                         f"{len(denied)} commands NOPERM" if not bad else f"allowed: {bad}")
        user = fixture.admin("ACL", "GETUSER", APP_USER)
        fields = dict(zip(user[::2], user[1::2]))
        commands = set(fields[b"commands"].decode().split())
        report.check(commands == {"-@all", *(f"+{c}" for c in APP_COMMANDS)}
                     and fields[b"keys"].decode() == f"~{fixture.key_prefix}*"
                     and fields[b"channels"] in (b"", [])
                     and b"on" in fields[b"flags"],
                     "ACL user is exactly the design set", " ".join(sorted(commands)))
        default_flags = dict(zip(*[iter(fixture.admin("ACL", "GETUSER", "default"))] * 2))[b"flags"]
        report.check(b"off" in default_flags, "default user disabled")

        # Independent counting.
        before, value = fixture.executions(), _counter(fixture, key)
        with fixture.connect() as client:
            for _ in range(5):
                client.call("EVALSHA", sha, 1, key)
        report.check(fixture.executions() - before == 5 and _counter(fixture, key) == value + 5,
                     "commandstats counts executions", "5 EVALSHA -> calls +5, counter +5")

        _self_test_shim(report, fixture, sha, key, direct_cert)

        log = fixture.files["log"].read_text(errors="replace")
        report.check(password not in log and fixture._admin_password not in log,
                     "redis log holds no credentials")
        workdir = fixture.workdir
    report.check(not workdir.exists(), "workdir removed at teardown")


def _self_test_shim(report, fixture, sha, key, direct_cert):
    shim = fixture.shim()
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        before = fixture.executions()
        with fixture.connect(shim.port, tls_version=version) as client:
            same_cert = client.peer_certificate() == direct_cert
            for _ in range(3):
                client.call("EVALSHA", sha, 1, key)
            ident = shim.connection_id(client.local_port)
        conn = next(c for c in shim.stats()["connectionsDetail"] if c["id"] == ident)
        report.check(same_cert and conn["commands"] == 4
                     and conn["tls13"] == (version == ssl.TLSVersion.TLSv1_3)
                     and fixture.executions() - before == 3,
                     f"shim passes {version.name} through untouched",
                     "server certificate end to end, AUTH + 3 commands counted, 3 executions")

    def one(port=shim.port, timeout=5.0):
        client = fixture.connect(port, timeout=timeout)
        return client, lambda: client.call("EVALSHA", sha, 1, key)

    # drop before write
    before, value = fixture.executions(), _counter(fixture, key)
    shim.set_fault("drop_before_write", count=1)
    client, action = one()
    with client:
        closed = _closed_by_peer(action)
    time.sleep(0.2)
    stats = shim.stats()
    report.check(closed and fixture.executions() == before and _counter(fixture, key) == value
                 and stats["dropped_before_write"] == 1,
                 "drop-before-write: client sees close, Redis executed 0",
                 f"executions +{fixture.executions() - before}, counter {value}")
    client, action = one()
    with client:
        action()
    report.check(fixture.executions() == before + 1, "fault rule consumed after count",
                 "next command executes normally")
    shim.clear()

    # drop after commit
    before, value = fixture.executions(), _counter(fixture, key)
    shim.set_fault("drop_after_commit", count=1)
    client, action = one()
    with client:
        closed = _closed_by_peer(action)
    report.check(closed and _eventually(lambda: fixture.executions() == before + 1)
                 and _counter(fixture, key) == value + 1
                 and shim.stats()["dropped_after_commit"] == 1,
                 "drop-after-commit: client sees close, Redis executed exactly 1",
                 f"counter {value} -> {value + 1}")
    shim.clear()

    # bounded delay of the reply
    before = fixture.executions()
    shim.set_fault("delay", delay_ms=250, count=1)
    client, action = one()
    with client:
        start = time.monotonic()
        action()
        elapsed = time.monotonic() - start
    report.check(0.25 <= elapsed < 2.0 and fixture.executions() == before + 1,
                 "delay: reply held for the bound", f"{elapsed * 1000:.0f} ms for 250 ms")

    # delayed reply past the client's timeout: executed anyway
    before = fixture.executions()
    shim.set_fault("delay", delay_ms=1000, count=1)
    client, action = one()
    with client:
        client.settimeout(0.2)
        try:
            action()
            timed_out = False
        except TimeoutError:
            timed_out = True
    report.check(timed_out and _eventually(lambda: fixture.executions() == before + 1),
                 "delayed reply + client timeout: executed once", "timeout at 200 ms")

    # delayed request cancelled by the client: never executed
    before = fixture.executions()
    discarded = shim.stats()["discarded_requests"]
    shim.set_fault("delay", delay_ms=800, direction="request", count=1)
    client, action = one()
    with client:
        client.settimeout(0.2)
        try:
            action()
            timed_out = False
        except TimeoutError:
            timed_out = True
    time.sleep(1.0)
    report.check(timed_out and fixture.executions() == before
                 and shim.stats()["discarded_requests"] == discarded + 1,
                 "delayed request + client hang-up: executed 0")

    # bounds and validation
    errors, rules = 0, len(shim.stats()["rules"])
    for kwargs in ({"mode": "delay", "delay_ms": MAX_DELAY_MS + 1}, {"mode": "delay"},
                   {"mode": "explode"}, {"mode": "pass", "count": 0},
                   {"mode": "pass", "direction": "sideways"}, {"mode": "pass", "skip": -1}):
        try:
            shim.set_fault(**kwargs)
        except ValueError:
            errors += 1
    report.check(errors == 6 and len(shim.stats()["rules"]) == rules,
                 "fault parameters are bounded", f"delay_ms <= {MAX_DELAY_MS}")

    # next N commands, across connections
    before = fixture.executions()
    shim.set_fault("drop_after_commit", count=2)
    results = []
    for _ in range(3):
        client, action = one()
        with client:
            results.append(_closed_by_peer(action))
    report.check(results == [True, True, False]
                 and _eventually(lambda: fixture.executions() == before + 3),
                 "next-N rule: 2 dropped after commit, then normal", f"closed {results}")
    shim.clear()

    # ordinal within a connection: skip AUTH and the first EVALSHA
    before = fixture.executions()
    shim.set_fault("drop_before_write", count=1, skip=2)
    client, action = one()
    with client:
        action()
        closed = _closed_by_peer(action)
    report.check(closed and fixture.executions() == before + 1,
                 "skip selects the command ordinal on a connection", "2nd EVALSHA dropped")
    shim.clear()

    # one connection only
    before = fixture.executions()
    client_a, action_a = one()
    client_b, action_b = one()
    with client_a, client_b:
        shim.set_fault("drop_before_write", connection=shim.connection_id(client_a.local_port))
        action_b()
        action_b()
        closed = _closed_by_peer(action_a)
    report.check(closed and fixture.executions() == before + 2,
                 "per-connection rule leaves other connections alone")
    shim.clear()

    # outage and disconnect
    shim.set_outage(True)
    try:
        fixture.connect(shim.port).close()
        refused = False
    except OSError:
        refused = True
    shim.set_outage(False)
    client, action = one()
    with client:
        action()
        shim.disconnect_all()
        closed = _closed_by_peer(action)
    report.check(refused and closed and shim.stats()["refused"] >= 1,
                 "outage resets new connections; disconnect closes open ones")


def _self_test_isolation(report, base, expect_version, redis_server):
    fixtures = [RedisFixture(base_dir=base, redis_server=redis_server,
                             expect_version=expect_version) for _ in range(2)]
    errors = []

    def start(fixture):
        try:
            fixture.start()
        except BaseException as error:  # noqa: BLE001 - reported below
            errors.append(error)
    threads = [threading.Thread(target=start, args=(f,)) for f in fixtures]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        if errors:
            raise errors[0]
        a, b = fixtures
        shims = [a.shim(), b.shim()]
        ports = {a.port, b.port, *(s.port for s in shims)}
        with a.connect() as client:
            client.call("SET", a.key_prefix + "x", "a")
        with b.connect() as client:
            client.call("SET", b.key_prefix + "x", "b")
        cross = a.connect(b.port, auth=False, ca_file=b.files["caFile"])
        with cross:
            cross_reply = cross.command("AUTH", APP_USER, a.files["passwordFile"].read_text())
        report.check(len(ports) == 4 and a.realm != b.realm and a.workdir != b.workdir
                     and a.pid != b.pid and isinstance(cross_reply, RedisError)
                     and a.admin("GET", a.key_prefix + "x") == b"a"
                     and b.admin("EXISTS", a.key_prefix + "x") == 0,
                     "parallel fixtures are isolated",
                     f"ports {a.port}/{b.port}, realms {a.realm}/{b.realm}, credentials differ")
    finally:
        for fixture in fixtures:
            fixture.close()


def _self_test_teardown(report, base, expect_version, redis_server):
    area = Path(tempfile.mkdtemp(prefix="teardown-", dir=base))
    try:
        with RedisFixture(base_dir=area, redis_server=redis_server,
                          expect_version=expect_version) as fixture:
            pid, port, workdir = fixture.pid, fixture.port, fixture.workdir
            shim_port = fixture.shim().port
            raise _Boom()
    except _Boom:
        pass
    report.check(not _pid_alive(pid) and not workdir.exists() and not port_open(port)
                 and not port_open(shim_port),
                 "teardown after a failing test body", "Redis stopped, ports closed, dir removed")

    failures = []
    fake = Path(tempfile.mkdtemp(prefix="fake-", dir=base)) / "redis-server"
    fake.write_text("#!/bin/sh\necho 'Redis server v=7.0.15 sha=0 malloc=libc bits=64'\n"
                    "[ \"$1\" = --version ] && exit 0\nexit 3\n")
    fake.chmod(0o700)
    for label, kwargs in (("missing binary", {"redis_server": str(area / "nope")}),
                          ("not redis", {"redis_server": "/bin/false"}),
                          ("version mismatch", {"redis_server": redis_server,
                                                "expect_version": "0.0.1"}),
                          ("server exits", {"redis_server": str(fake), "startup_timeout": 5})):
        try:
            RedisFixture(base_dir=area, **kwargs).start()
            failures.append(f"{label}: started")
        except FixtureError:
            pass
        if any(area.iterdir()):
            failures.append(f"{label}: left {[p.name for p in area.iterdir()]}")
    report.check(not failures, "failed start cleans up", "; ".join(failures) or
                 "missing binary, not redis, version mismatch, server exits")

    fixture = RedisFixture(base_dir=area, redis_server=redis_server,
                           expect_version=expect_version).start()
    os.kill(fixture.pid, signal.SIGKILL)
    workdir = fixture.workdir
    fixture.close()
    fixture.close()
    report.check(not workdir.exists() and not any(area.iterdir()),
                 "teardown after Redis was killed", "close() idempotent")
    shutil.rmtree(area, ignore_errors=True)


def _start_cli(base, expect_version, redis_server, *extra):
    command = [sys.executable, "-B", str(Path(__file__).resolve()), "run", "--base-dir", str(base),
               *extra]
    if expect_version:
        command += ["--expect-version", expect_version]
    if redis_server:
        command += ["--redis-server", redis_server]
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    ready, _, _ = select.select([process.stdout], [], [], 30)
    line = process.stdout.readline() if ready else b""
    if not line:
        process.kill()
        _, err = process.communicate(timeout=10)
        raise FixtureError(f"`run` printed no descriptor: {err.decode(errors='replace')[-500:]}")
    return process, json.loads(line)


def _self_test_cli(report, base, expect_version, redis_server):
    descriptor_file = Path(base) / "descriptor.json"
    process, descriptor = _start_cli(base, expect_version, redis_server, "--shims", "1",
                                     "--descriptor", str(descriptor_file))
    outputs = []
    try:
        password = Path(descriptor["passwordFile"]).read_text()
        control = descriptor["control"]
        report.check(json.loads(descriptor_file.read_text()) == descriptor
                     and len(descriptor["shims"]) == 1 and Path(control).exists(),
                     "CLI run prints and writes the descriptor", f"control {control}")
        fault = control_request(control, {"op": "fault", "shim": 0, "mode": "drop_after_commit",
                                          "count": 1, "skip": 2})   # AUTH, SCRIPT LOAD pass
        client = RespClient.connect(descriptor["shims"][0]["port"], ca_file=descriptor["caFile"],
                                    server_name=descriptor["serverName"])
        with client:
            client.call("AUTH", Path(descriptor["usernameFile"]).read_text(), password)
            sha = client.call("SCRIPT", "LOAD", COUNTER_SCRIPT).decode()
            key = descriptor["keyPrefix"] + "c" * 32
            closed = _closed_by_peer(lambda: client.call("EVALSHA", sha, 1, key))
        stats = control_request(control, {"op": "executions"})["commandstats"]
        value = control_request(control, {"op": "admin", "argv": ["GET", key]})
        denied = control_request(control, {"op": "admin", "argv": ["FLUSHALL"]})
        bad = control_request(control, {"op": "fault", "shim": 0, "mode": "delay",
                                        "delay_ms": MAX_DELAY_MS + 1})
        shim = control_request(control, {"op": "stats", "shim": 0})["stats"]
        ctl = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "ctl",
                              "--descriptor", str(descriptor_file), '{"op": "executions"}'],
                             capture_output=True, text=True, timeout=30, check=False)
        report.check(fault.get("ok") and closed and stats["evalsha"]["calls"] == 1
                     and value["reply"] == "1" and "error" in denied and "error" in bad
                     and shim["dropped_after_commit"] == 1 and ctl.returncode == 0
                     and json.loads(ctl.stdout)["commandstats"]["evalsha"]["calls"] == 1,
                     "control socket: faults, executions, allow-listed admin",
                     "drop-after-commit -> evalsha calls 1, value 1; FLUSHALL refused")
        control_request(control, {"op": "shutdown"})
        out, err = process.communicate(timeout=20)
        outputs.append(out + err)
        report.check(process.returncode == 0 and not Path(descriptor["workdir"]).exists()
                     and not descriptor_file.exists() and not _pid_alive(descriptor["redisPid"]),
                     "CLI shutdown request tears down", "exit 0, Redis gone, dir removed")
    finally:
        _stop_cli(process)

    for how in ("SIGTERM", "stdin EOF"):
        process, descriptor = _start_cli(base, expect_version, redis_server, "--stdin-lifetime")
        try:
            password = Path(descriptor["passwordFile"]).read_text()
            if how == "SIGTERM":
                process.send_signal(signal.SIGTERM)
            out, err = process.communicate(timeout=20)   # closes stdin
            outputs.append(out + err)
            report.check(process.returncode == 0 and not Path(descriptor["workdir"]).exists()
                         and not _pid_alive(descriptor["redisPid"])
                         and password.encode() not in out + err,
                         f"CLI {how} tears down", "exit 0, Redis gone, dir removed")
        finally:
            _stop_cli(process)

    process, descriptor = _start_cli(base, expect_version, redis_server, "--stdin-lifetime",
                                     "--admin-credentials")
    try:
        admin_file = Path(descriptor["adminPasswordFile"])
        admin_password = admin_file.read_text()
        client = RespClient.connect(descriptor["port"], ca_file=descriptor["caFile"],
                                    server_name=descriptor["serverName"])
        with client:
            client.call("AUTH", Path(descriptor["adminUsernameFile"]).read_text(), admin_password)
            whoami = client.call("ACL", "WHOAMI")
        mode = admin_file.stat().st_mode & 0o777
        out, err = process.communicate(timeout=20)
        outputs.append(out + err)
        report.check(whoami in (ADMIN_USER, ADMIN_USER.encode()) and mode == 0o600
                     and admin_password.encode() not in out + err
                     and admin_password not in json.dumps(descriptor)
                     and not Path(descriptor["workdir"]).exists(),
                     "CLI --admin-credentials writes a 0600 admin password file (test only)",
                     "admin AUTH works, password absent from output, removed at teardown")
    finally:
        _stop_cli(process)

    process, descriptor = _start_cli(base, expect_version, redis_server)
    try:
        report.check("adminPasswordFile" not in descriptor
                     and not (Path(descriptor["workdir"]) / "admin").exists(),
                     "admin credentials stay in memory by default", "no admin files")
        process.kill()
        out, err = process.communicate(timeout=20)
        outputs.append(out + err)
        report.check(_eventually(lambda: not _pid_alive(descriptor["redisPid"])
                                 and not Path(descriptor["workdir"]).exists(), timeout=15),
                     "CLI killed with SIGKILL: watchdog stops Redis", "Redis gone, dir removed")
    finally:
        _stop_cli(process)
    return outputs


def _stop_cli(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=10)


def self_test(args):
    captured = []
    stdout, stderr = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = _Recorder(stdout, captured), _Recorder(stderr, captured)
    report = _Report()
    base_parent = args.base_dir or os.environ.get(ENV_DIR) or None
    if base_parent:
        Path(base_parent).mkdir(parents=True, exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix="frx-selftest-", dir=base_parent))
    redis_server = args.redis_server or os.environ.get(ENV_SERVER) or "redis-server"
    expect_version = args.expect_version or os.environ.get(ENV_VERSION) or None
    status = 1
    try:
        print(f"redis fixture self-test: {shutil.which(redis_server) or redis_server}, "
              f"expected version {expect_version or '(any)'}", flush=True)
        _self_test_core(report, base, expect_version, redis_server)
        _self_test_isolation(report, base, expect_version, redis_server)
        _self_test_teardown(report, base, expect_version, redis_server)
        outputs = _self_test_cli(report, base, expect_version, redis_server)
        text = "".join(captured).encode() + b"".join(outputs)
        leaked = [s for s in _ISSUED_SECRETS if s.encode() in text]
        report.check(_ISSUED_SECRETS and not leaked, "no credentials in output",
                     f"{len(_ISSUED_SECRETS)} generated secrets absent from all output")
        if not report.cases:
            raise AssertionError("zero cases executed")
        print(f"ALL REDIS FIXTURE CASES PASSED ({len(report.cases)})", flush=True)
        status = 0
    except BaseException as error:  # noqa: BLE001 - every failure must fail the run
        traceback.print_exc()
        print(f"FAIL {error.__class__.__name__}: {error} (after {len(report.cases)} passed cases)",
              flush=True)
    finally:
        shutil.rmtree(base, ignore_errors=True)
        sys.stdout, sys.stderr = stdout, stderr
    return status


if __name__ == "__main__":
    sys.exit(main())
