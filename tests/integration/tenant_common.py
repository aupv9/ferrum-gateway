"""Shared helpers for the v0.4 multi-tenancy end-to-end scripts (FR-17, F-029, F-030).

Everything runs against a real `ferrum run` process on loopback with free ports and temporary
directories. No docker, no fixed ports. Imported by `tenant_isolation_smoke.py`,
`tenant_ssrf_smoke.py`, `tests/security/tenant_security_suite.py` and
`tests/pilot/tenant_pilot.py` (the last two add `tests/integration` to `sys.path`).
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPSConnection
import copy
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
import time

HOST = "127.0.0.1"
PLATFORM_TOKEN = "p" * 48
TENANT_TOKENS = {"acme": "a" * 48, "globex": "g" * 48, "initech": "i" * 48}


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


class Report:
    """One PASS line per case; any failure aborts with the case name."""

    def __init__(self, title):
        self.title = title
        self.cases = []

    def passed(self, name):
        self.cases.append(name)
        print(f"PASS {name}", flush=True)

    def check(self, condition, name, detail=None):
        if not condition:
            raise AssertionError(f"FAIL {name}: {detail!r}")
        self.passed(name)

    def done(self):
        print(f"ALL {self.title} CASES PASSED ({len(self.cases)})", flush=True)


def eventually(predicate, description, timeout=8.0, interval=0.05):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except (OSError, AssertionError, ValueError) as error:
            last = error
        time.sleep(interval)
    raise AssertionError(f"timed out waiting for {description} (last: {last!r})")


# ------------------------------------------------------------------ HTTP clients

def http(port, method, path, *, host="localhost", headers=None, body=None, timeout=5):
    """One data-plane request: (status, body bytes, headers dict lower-cased)."""
    headers = dict(headers or {})
    headers.setdefault("Host", host)
    with closing(HTTPConnection(HOST, port, timeout=timeout)) as connection:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        data = response.read()
        return response.status, data, {k.lower(): v for k, v in response.getheaders()}


def serve(port, host, path="/echo", **kwargs):
    status, body, headers = http(port, "GET", path, host=host, **kwargs)
    return status, body.decode(errors="replace"), headers


def api(port, method, path, body=None, *, token=PLATFORM_TOKEN, if_match=None, raw=None,
        content_type="application/json", extra=None):
    """One admin request: (status, parsed JSON or text, headers dict lower-cased)."""
    headers = dict(extra or {})
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if if_match is not None:
        headers["If-Match"] = f'"{if_match}"'
    payload = raw
    if body is not None:
        payload = json.dumps(body).encode()
    if payload is not None:
        headers["Content-Type"] = content_type
    with closing(HTTPConnection(HOST, port, timeout=10)) as connection:
        try:
            connection.request(method, path, body=payload, headers=headers)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the server answered (for example 413) and closed while the body was still being sent
        try:
            response = connection.getresponse()
        except (ConnectionError, OSError):
            return 0, "connection closed before a response", {}
        data = response.read()
        lowered = {k.lower(): v for k, v in response.getheaders()}
        try:
            return response.status, json.loads(data), lowered
        except ValueError:
            return response.status, data.decode(errors="replace"), lowered


def revision_of(admin, token, path):
    status, data, headers = api(admin, "GET", path, token=token)
    assert status == 200, (path, status, data)
    return int(headers["etag"].strip('"'))


def put_slice(admin, tenant, slice_body, *, token=None, expect=200, if_match=None):
    """PUT a tenant slice with the current revision as If-Match. Returns (status, body)."""
    token = token or TENANT_TOKENS[tenant]
    path = f"/v1/tenants/{tenant}/config"
    revision = if_match if if_match is not None else revision_of(admin, token, path)
    status, data, _ = api(admin, "PUT", path, slice_body, token=token, if_match=revision)
    if expect is not None:
        assert status == expect, (tenant, status, data)
    return status, data


def put_platform(admin, config, *, expect=200, query="", token=PLATFORM_TOKEN):
    revision = revision_of(admin, token, "/v1/config")
    status, data, _ = api(admin, "PUT", f"/v1/config{query}", config, token=token, if_match=revision)
    if expect is not None:
        assert status == expect, (status, data)
    return status, data


def violations(data):
    return [(v.get("reason"), v.get("kind"), v.get("id")) for v in data.get("violations", [])]


def reasons(data):
    out = {v.get("reason") for v in data.get("violations", [])}
    if data.get("code"):
        out.add(data["code"])
    return out


# ------------------------------------------------------------------ fixtures

def write_secret(path, value):
    path.write_text(value + "\n")
    path.chmod(0o600)


def slice_for(upstreams=(), routes=(), certificates=()):
    return {"apiVersion": "ferrum.io/v1alpha1", "upstreams": list(upstreams),
            "routes": list(routes), "certificates": list(certificates)}


def upstream(uid, *ports, host=HOST):
    return {"id": uid, "endpoints": [{"address": f"{host}:{port}", "weight": 1} for port in ports]}


def route(rid, host, prefix, up, **extra):
    return dict({"id": rid, "listener": "http", "host": host, "pathPrefix": prefix,
                 "upstream": up}, **extra)


LOOPBACK_POLICY = {"allowNetworks": ["127.0.0.1/32"], "allowDeniedNetworks": ["127.0.0.1/32"]}


def tenant_entry(tenant, directory, hosts, *, budgets=None, destinations=None, listeners=("http",)):
    token_file = directory / f"{tenant}.token"
    write_secret(token_file, TENANT_TOKENS[tenant])
    entry = {"id": tenant, "hosts": list(hosts), "listeners": list(listeners),
             "tokenFile": str(token_file),
             "destinations": copy.deepcopy(LOOPBACK_POLICY if destinations is None else destinations)}
    if budgets:
        entry["budgets"] = budgets
    return entry


def platform_config(directory, gateway_port, admin_port, state, tenants, *, grants=None,
                    extra_routes=(), upstreams=(), limits=None, platform=None, listeners=None):
    """Platform base (no tenant objects) with the given tenant entries."""
    token_file = directory / "admin.token"
    write_secret(token_file, PLATFORM_TOKEN)
    tenancy = {"tenants": tenants}
    if grants:
        tenancy["grants"] = grants
    if platform:
        tenancy["platform"] = platform
    config = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": listeners or [{"name": "http", "bind": f"{HOST}:{gateway_port}", "protocol": "http"}],
        "routes": list(extra_routes),
        "upstreams": list(upstreams),
        "admin": {"bind": f"{HOST}:{admin_port}", "authTokenFile": str(token_file),
                  "persistenceDir": str(state), "historySize": 10},
        "tenancy": tenancy,
    }
    if limits:
        config["limits"] = limits
    return config


def write_config(path, config):
    staging = path.with_suffix(".next")
    staging.write_text(json.dumps(config))
    staging.replace(path)


def wait_for_port(process, port, timeout=8.0):
    deadline = time.monotonic() + timeout
    while process.poll() is None and time.monotonic() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"listener {port} did not start (exit status {process.poll()})")


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=6)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


@contextmanager
def gateway(binary, path, gateway_port, admin_port, metrics_port, *, quiet=True, extra_env=None):
    env = os.environ.copy()
    env["FERRUM_METRICS_ADDR"] = f"{HOST}:{metrics_port}"
    env["FERRUM_SHUTDOWN_GRACE_MS"] = "1500"
    env.update(extra_env or {})
    stderr = subprocess.DEVNULL if quiet else None
    with subprocess.Popen([str(binary), "run", str(path)], env=env, stderr=stderr) as process:
        try:
            wait_for_port(process, gateway_port)
            wait_for_port(process, admin_port)
            yield process
        finally:
            stop(process)


# ------------------------------------------------------------------ backends

class Backends:
    """Named echo backends from failure_smoke.fixture (answer their name; /echo/hold blocks)."""

    def __init__(self):
        from contextlib import ExitStack
        self._stack = ExitStack()
        self.servers = {}

    def start(self, *names):
        from failure_smoke import fixture
        for name in names:
            self.servers[name] = self._stack.enter_context(fixture(name))
        return self

    def port(self, name):
        return self.servers[name].server_port

    def release_all(self):
        for server in self.servers.values():
            server.release.set()

    def close(self):
        self.release_all()
        self._stack.close()


@contextmanager
def backends(*names):
    holder = Backends().start(*names)
    try:
        yield holder
    finally:
        holder.close()


# ------------------------------------------------------------------ TLS helpers

def openssl(*args):
    subprocess.run(["openssl", *args], check=True, timeout=20, stdout=subprocess.DEVNULL,
                   stderr=subprocess.PIPE, text=True)


def self_signed(directory, stem, dns):
    cert, key = directory / f"{stem}.pem", directory / f"{stem}.key"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", f"/CN={stem}",
            "-addext", f"subjectAltName=DNS:{dns}", "-keyout", str(key), "-out", str(cert))
    key.chmod(0o600)
    return cert, key


def served_certificate(port, sni):
    """DER of the certificate the listener presents for `sni` (verification disabled)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((HOST, port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=sni) as tls:
            return tls.getpeercert(binary_form=True)


def https_get(port, sni, path="/echo", headers=None):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with closing(HTTPSConnection(HOST, port, timeout=5, context=context)) as connection:
        connection.request("GET", path, headers={"Host": sni, **(headers or {})})
        response = connection.getresponse()
        return response.status, response.read().decode(errors="replace")


# ------------------------------------------------------------------ stack

class Stack:
    """A running delegated-mode gateway plus its temp directory, ports and backends."""

    def __init__(self, binary, directory, config, backends_):
        self.binary = binary
        self.directory = directory
        self.config = config
        self.path = directory / "ferrum.yaml"
        self.gateway_port = int(config["listeners"][0]["bind"].rsplit(":", 1)[1])
        self.admin_port = int(config["admin"]["bind"].rsplit(":", 1)[1])
        self.metrics_port = free_port()
        self.state = Path(config["admin"]["persistenceDir"])
        self.backends = backends_
        self.process = None
        self.stderr_path = directory / "gateway.stderr"
        write_config(self.path, config)

    def start(self, **kwargs):
        env = os.environ.copy()
        env["FERRUM_METRICS_ADDR"] = f"{HOST}:{self.metrics_port}"
        env["FERRUM_SHUTDOWN_GRACE_MS"] = "1500"
        self.stderr_path = self.directory / "gateway.stderr"
        with open(self.stderr_path, "ab") as sink:
            self.process = subprocess.Popen([str(self.binary), "run", str(self.path)], env=env,
                                            stderr=sink)
        wait_for_port(self.process, self.gateway_port)
        wait_for_port(self.process, self.admin_port)
        return self

    def stop(self):
        if self.process is not None:
            stop(self.process)

    def hup(self):
        self.process.send_signal(signal.SIGHUP)

    def serve(self, host, path="/echo", **kwargs):
        return serve(self.gateway_port, host, path, **kwargs)

    def api(self, method, path, body=None, **kwargs):
        return api(self.admin_port, method, path, body, **kwargs)

    def slice(self, tenant, body, **kwargs):
        return put_slice(self.admin_port, tenant, body, **kwargs)

    def platform(self, config, **kwargs):
        return put_platform(self.admin_port, config, **kwargs)

    def metrics(self):
        status, body, _ = self.api("GET", "/metrics")
        assert status == 200
        return body if isinstance(body, str) else body.decode()


@contextmanager
def stack(binary, build, *, names=("one", "two", "plat")):
    """Start backends and a delegated-mode gateway.

    `build(directory, backends, gateway_port, admin_port, state)` returns the platform config."""
    with TemporaryDirectory() as raw, backends(*names) as bk:
        directory = Path(raw)
        state = directory / "state"
        state.mkdir()
        gateway_port, admin_port = free_port(), free_port()
        config = build(directory, bk, gateway_port, admin_port, state)
        s = Stack(binary, directory, config, bk)
        s.start()
        try:
            yield s
        finally:
            s.stop()


def parallel(count, function, *args):
    with ThreadPoolExecutor(max_workers=count) as pool:
        futures = [pool.submit(function, *args) for _ in range(count)]
        return [future.result(timeout=20) for future in futures]


# ------------------------------------------------------------------ connection-cap helpers

def open_idle(port, count, *, timeout=3):
    """Open `count` TCP connections that stay idle (an admitted idle connection holds a permit)."""
    sockets = []
    try:
        for _ in range(count):
            sockets.append(socket.create_connection((HOST, port), timeout=timeout))
    except OSError:
        close_all(sockets)
        raise
    return sockets


def close_all(sockets):
    for sock in sockets:
        try:
            sock.close()
        except OSError:
            pass


def admitted(port, host="localhost", path="/echo", timeout=3):
    """True when a fresh connection is admitted and answered, False when it is closed at accept.

    A connection refused by a connection cap is accepted by the kernel and then closed with no
    bytes, so "no response" (EOF or reset) means refused."""
    request = f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
    try:
        with socket.create_connection((HOST, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(request)
            data = sock.recv(256)
    except (ConnectionError, socket.timeout, OSError):
        return False
    return data.startswith(b"HTTP/1.1 ")


def metric_value(text, name, **labels):
    """Value of the series `name{labels}` in Prometheus text (None when absent)."""
    wanted = [f'{key}="{value}"' for key, value in labels.items()]
    for line in text.splitlines():
        if not line.startswith(name + "{"):
            continue
        body, _, value = line.rpartition(" ")
        if all(item in body for item in wanted):
            return float(value)
    return None


def fetch_metrics(port):
    status, body, _ = http(port, "GET", "/metrics", host="localhost")
    assert status == 200, status
    return body.decode()
