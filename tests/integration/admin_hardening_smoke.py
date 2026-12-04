"""Admin hardening end to end (TDD section 9; findings in docs/ACCEPTANCE.md section 3).

On the real binary: remote-capable admin over mTLS with RBAC (no certificate, wrong CA, an
unmapped identity, a read-only identity attempting PUT, a write identity), per-source
throttling of wrong bearer tokens with recovery, the unix socket created owner-only, and admin
and SIGHUP failures feeding the same reload_total counter without double counting.

Usage: python3 tests/integration/admin_hardening_smoke.py target/debug/ferrum
"""

from contextlib import closing
from http.client import HTTPConnection, HTTPSConnection
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from admin_smoke import TOKEN, api, config, free_port, gateway
from failure_smoke import fixture, replace_config
from health_smoke import eventually
from pingora_smoke import HOST, certificate_authority, openssl, wait_for_listener


def leaf(directory, ca, ca_key, stem, cn, sans, serial):
    key, csr, ext, cert = (directory / f"{stem}{s}" for s in (".key", ".csr", ".ext", ".pem"))
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={cn}",
            "-keyout", key, "-out", csr)
    lines = ["extendedKeyUsage=serverAuth,clientAuth"]
    if sans:
        lines.append("subjectAltName=" + ",".join(sans))
    ext.write_text("\n".join(lines) + "\n")
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-set_serial", str(serial),
            "-days", "1", "-extfile", ext, "-out", cert)
    key.chmod(0o600)
    return cert, key


def mtls(port, server_ca, client, method, path, body=None, token=TOKEN, if_match=None):
    """One request over mTLS: (status, parsed body). Raises on handshake/connection failure."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(str(server_ca))
    context.check_hostname = False
    if client:
        context.load_cert_chain(str(client[0]), str(client[1]))
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if if_match is not None:
        headers["If-Match"] = f'"{if_match}"'
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    with closing(HTTPSConnection(HOST, port, timeout=5, context=context)) as connection:
        connection.request(method, path, body=payload, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        try:
            return response.status, json.loads(raw)
        except ValueError:
            return response.status, raw


def refused(*args, **kwargs):
    try:
        mtls(*args, **kwargs)
    except (ssl.SSLError, ConnectionError, OSError):
        return True
    return False


def metrics_text(admin):
    status, body, _ = api(admin, "GET", "/metrics")
    assert status == 200
    return body.decode()


def counter(admin, line):
    for text in metrics_text(admin).splitlines():
        if text.startswith(line):
            return int(text.rsplit(" ", 1)[1])
    raise AssertionError(line)


def unix_request(path, method, url, token=TOKEN):
    with closing(socket.socket(socket.AF_UNIX)) as sock:
        sock.settimeout(5)
        sock.connect(str(path))
        sock.sendall(f"{method} {url} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {token}\r\n"
                     "Connection: close\r\n\r\n".encode())
        data = b""
        while chunk := sock.recv(4096):
            data += chunk
    return int(data.split(b" ", 2)[1])


def mtls_section(binary, directory, backend):
    client_ca, client_ca_key = certificate_authority(directory, "client-ca")
    server_ca, server_ca_key = certificate_authority(directory, "server-ca")
    rogue_ca, rogue_ca_key = certificate_authority(directory, "rogue-ca")
    server = leaf(directory, server_ca, server_ca_key, "server", "admin", ["IP:127.0.0.1"], 1)
    writer = leaf(directory, client_ca, client_ca_key, "writer", "ops-writer", [], 2)
    reader = leaf(directory, client_ca, client_ca_key, "reader", "ops-reader", [], 3)
    stranger = leaf(directory, client_ca, client_ca_key, "stranger", "stranger", [], 4)
    rogue = leaf(directory, rogue_ca, rogue_ca_key, "rogue", "ops-writer", [], 5)

    token_file = directory / "admin.token"
    token_file.write_text(TOKEN + "\n")
    token_file.chmod(0o600)
    state = directory / "state"
    state.mkdir()
    gateway_port, admin, metrics = free_port(), free_port(), free_port()
    base = config(gateway_port, admin, state, backend.server_port)
    base["admin"]["mtls"] = {
        "certFile": str(server[0]), "keyFile": str(server[1]), "clientCaFile": str(client_ca),
        "identities": [{"subject": "ops-writer", "role": "write"},
                       {"subject": "ops-reader", "role": "readOnly"}],
    }
    path = directory / "ferrum.yaml"
    replace_config(path, base)

    # Config rules: a remote bind needs mTLS, and mTLS needs identities (fail closed).
    remote = json.loads(json.dumps(base))
    remote["admin"]["bind"] = "10.255.0.1:9901"
    replace_config(directory / "remote.yaml", remote)
    assert subprocess.run([binary, "check", directory / "remote.yaml"], capture_output=True,
                          timeout=10).returncode == 0
    no_mtls = json.loads(json.dumps(remote))
    del no_mtls["admin"]["mtls"]
    replace_config(directory / "no-mtls.yaml", no_mtls)
    refused_check = subprocess.run([binary, "check", directory / "no-mtls.yaml"],
                                   capture_output=True, text=True, timeout=10)
    assert refused_check.returncode != 0 and "mtls" in refused_check.stderr + refused_check.stdout
    no_ids = json.loads(json.dumps(base))
    no_ids["admin"]["mtls"]["identities"] = []
    replace_config(directory / "no-ids.yaml", no_ids)
    started = subprocess.run([binary, "run", directory / "no-ids.yaml"], capture_output=True,
                             text=True, timeout=10)
    assert started.returncode != 0, "mTLS without identities must not start"
    print("PASS non-loopback admin bind requires mtls; mtls without identities refuses startup")

    with gateway(binary, path, gateway_port, admin, metrics):
        s = server_ca
        assert refused(admin, s, None, "GET", "/v1/status"), "no client certificate"
        assert refused(admin, s, rogue, "GET", "/v1/status"), "certificate from the wrong CA"
        assert mtls(admin, s, stranger, "GET", "/v1/status")[0] == 403, "unmapped identity"
        print("PASS mTLS: no certificate and wrong CA are refused, unmapped identity is 403")

        status, view = mtls(admin, s, reader, "GET", "/v1/config")
        assert status == 200, view
        revision = view["revision"]
        candidate = view["config"]
        candidate["routes"][0]["pathPrefix"] = "/echo2"
        # validate echoes file errors (an existence oracle), so it needs the write role
        status, data = mtls(admin, s, reader, "POST", "/v1/config:validate", candidate)
        assert status == 403 and data["code"] == "read_only_identity", data
        status, data = mtls(admin, s, writer, "POST", "/v1/config:validate", candidate)
        assert status == 200, data
        status, data = mtls(admin, s, reader, "PUT", "/v1/config", candidate, if_match=revision)
        assert status == 403 and data["code"] == "read_only_identity", data
        status, data = mtls(admin, s, reader, "POST", "/v1/config:rollback",
                            {"targetRevision": revision}, if_match=revision)
        assert status == 403, data
        assert mtls(admin, s, reader, "GET", "/v1/status")[1]["committedRevision"] == revision
        assert mtls(admin, s, writer, "GET", "/v1/status", token=None)[0] == 401, "token too"
        status, data = mtls(admin, s, writer, "PUT", "/v1/config", candidate, if_match=revision)
        assert status == 200, data
        print("PASS read-only identity cannot PUT/rollback, write identity can; token still needed")

        audit = [json.loads(line) for line in
                 (state / "audit.jsonl").read_text().splitlines() if line.strip()]
        actors = {(r["actor"].split("@")[0], r["result"]) for r in audit}
        assert ("mtls:ops-reader", "denied_role") in actors, actors
        assert ("mtls:ops-writer", "ok") in actors, actors
        assert any(r["action"] == "tls_handshake" and r["result"] == "denied" for r in audit)
        assert TOKEN not in json.dumps(audit)
        print("PASS audit records the client identity, denied roles and refused handshakes")


def throttle_and_socket_section(binary, directory, backend):
    token_file = directory / "admin.token"
    token_file.write_text(TOKEN + "\n")
    token_file.chmod(0o600)
    state = directory / "state"
    state.mkdir()
    gateway_port, admin, metrics = free_port(), free_port(), free_port()
    base = config(gateway_port, admin, state, backend.server_port)
    path = directory / "ferrum.yaml"
    replace_config(path, base)
    with gateway(binary, path, gateway_port, admin, metrics) as process:
        # Brute force: five wrong tokens, then backoff (even the right token waits), then recovery.
        for _ in range(5):
            assert api(admin, "GET", "/v1/status", token="w" * 48)[0] == 403
        status, _, response = api(admin, "GET", "/v1/status")
        assert status == 429 and response.getheader("Retry-After"), status
        time.sleep(1.3)
        assert api(admin, "GET", "/v1/status")[0] == 200, "backoff elapsed; success resets"
        assert api(admin, "GET", "/v1/status", token="w" * 48)[0] == 403
        print("PASS wrong-token flood is throttled with Retry-After and recovers")

        # Counter parity: admin failures and SIGHUP failures use reload_total{result=...}.
        def counts():
            return (counter(admin, 'reload_total{result="success"}'),
                    counter(admin, 'reload_total{result="failure"}'))
        ok0, bad0 = counts()
        status, view, _ = api(admin, "GET", "/v1/config")
        revision, current = view["revision"], view["config"]
        invalid = json.loads(json.dumps(current))
        invalid["routes"][0]["upstream"] = "missing"
        assert api(admin, "PUT", "/v1/config", invalid,
                   headers={"If-Match": f'"{revision}"'})[0] == 422
        assert api(admin, "PUT", "/v1/config", b"{not json",
                   headers={"If-Match": f'"{revision}"'})[0] == 400
        assert api(admin, "PUT", "/v1/config", current, headers={"If-Match": '"999"'})[0] == 412
        assert api(admin, "POST", "/v1/config:rollback", {"targetRevision": 999},
                   headers={"If-Match": f'"{revision}"'})[0] == 404
        assert counts() == (ok0, bad0 + 4), (counts(), ok0, bad0)
        process.send_signal(signal.SIGHUP)  # file unchanged and valid: a success, once
        eventually(lambda: counts()[0] == ok0 + 1, "SIGHUP success")
        assert counts() == (ok0 + 1, bad0 + 4), "SIGHUP success must not be counted twice"
        path.write_text("not: [valid")
        process.send_signal(signal.SIGHUP)
        eventually(lambda: counts()[1] == bad0 + 5, "SIGHUP failure")
        assert counts() == (ok0 + 1, bad0 + 5), "SIGHUP failure must not be counted twice"
        replace_config(path, base)
        status, view, _ = api(admin, "GET", "/v1/config")
        assert api(admin, "PUT", "/v1/config", view["config"],
                   headers={"If-Match": f'"{view["revision"]}"'})[0] == 200
        assert counts() == (ok0 + 2, bad0 + 5)
        print("PASS admin and SIGHUP failures/successes feed reload_total once each")

    # Unix socket: owner-only from the first instant it is visible.
    socket_dir = directory / "sock"
    socket_dir.mkdir()
    socket_dir.chmod(0o755)
    sock_path = socket_dir / "admin.sock"
    unix = json.loads(json.dumps(base))
    del unix["admin"]["bind"]
    unix["admin"]["unixSocket"] = str(sock_path)
    gateway_port, metrics = free_port(), free_port()
    unix["listeners"][0]["bind"] = f"{HOST}:{gateway_port}"
    unix_path = directory / "unix.yaml"
    replace_config(unix_path, unix)
    env = os.environ.copy()
    env["FERRUM_METRICS_ADDR"] = f"{HOST}:{metrics}"
    with subprocess.Popen([binary, "run", unix_path], env=env, stderr=subprocess.DEVNULL) as proc:
        try:
            seen_loose = []
            deadline = time.time() + 15
            while time.time() < deadline and not sock_path.exists():
                # Poll the directory as fast as possible: nothing may ever be visible with
                # group/other access, neither the final name nor a staging entry.
                for entry in socket_dir.iterdir():
                    try:
                        mode = stat.S_IMODE(entry.lstat().st_mode)
                    except FileNotFoundError:
                        continue
                    if entry.name == "admin.sock" and mode & 0o077:
                        seen_loose.append((entry.name, oct(mode)))
            assert sock_path.exists(), "socket never appeared"
            assert not seen_loose, seen_loose
            assert stat.S_IMODE(sock_path.lstat().st_mode) == 0o600
            eventually(lambda: [e.name for e in socket_dir.iterdir()] == ["admin.sock"],
                       "staging directory removed")
            assert unix_request(sock_path, "GET", "/v1/status") == 200
            print("PASS unix socket is 0600 when it appears, no staging leftovers, works")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def main(binary):
    with fixture("one") as backend:
        with TemporaryDirectory() as raw:
            mtls_section(binary, Path(raw), backend)
        with TemporaryDirectory() as raw:
            throttle_and_socket_section(binary, Path(raw), backend)
    print("ALL ADMIN HARDENING CASES PASSED")


if __name__ == "__main__":
    main(sys.argv[1])
