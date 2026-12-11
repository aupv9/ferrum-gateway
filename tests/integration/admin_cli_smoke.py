"""`ferrum admin` against a running `ferrum run` (ADR-008, docs/config-tooling-design.md section 3).

Covers status, get, diff, apply (unchanged, dry run, confirmation, conflict), rollback, error reporting and exit
codes over loopback HTTP, a Unix socket and mutual TLS, and the tenant commands against a tenancy gateway.

Usage: python3 tests/integration/admin_cli_smoke.py target/debug/ferrum
"""

import json
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

from admin_hardening_smoke import leaf
from admin_smoke import TOKEN, api, config, free_port, gateway
from failure_smoke import fixture, get, replace_config
from health_smoke import eventually
from pingora_smoke import HOST, certificate_authority
import tenant_common as tc


def run(binary, *args, env=None, stdin=subprocess.DEVNULL, timeout=20):
    return subprocess.run([str(binary), "admin", *map(str, args)], env=env, stdin=stdin,
                          capture_output=True, text=True, timeout=timeout)


def expect(result, code, *needles, stream="stdout"):
    text = getattr(result, stream)
    assert result.returncode == code, (
        f"exit {result.returncode}, expected {code}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}")
    for needle in needles:
        assert needle in text, f"{needle!r} not in {stream}:\n{text}\nother stream:\n{result.stderr if stream == 'stdout' else result.stdout}"
    return result


def client_env(url, token_file=None, **extra):
    env = {k: v for k, v in os.environ.items() if not k.startswith("FERRUM_ADMIN_")}
    env["FERRUM_ADMIN_URL"] = url
    env["NO_COLOR"] = "1"
    if token_file is not None:
        env["FERRUM_ADMIN_TOKEN_FILE"] = str(token_file)
    env.update(extra)
    return env


def write_token(path, value):
    path.write_text(value + "\n")
    path.chmod(0o600)
    return path


def committed(admin):
    status, data, _ = api(admin, "GET", "/v1/status")
    assert status == 200, data
    return data["committedRevision"]


def platform_section(binary, directory, backend):
    token = write_token(directory / "admin.token", TOKEN)
    state = directory / "state"
    state.mkdir()
    gateway_port, admin, metrics = free_port(), free_port(), free_port()
    base = config(gateway_port, admin, state, backend.server_port)
    path = directory / "ferrum.yaml"
    replace_config(path, base)
    env = client_env(f"http://{HOST}:{admin}", token)
    with gateway(binary, path, gateway_port, admin, metrics):
        expect(run(binary, "status", env=env), 0, "ready:      yes", "committed 1, applied 1")
        got = expect(run(binary, "get", env=env), 0, "apiVersion: ferrum.io/v1alpha1", "pathPrefix: /echo")
        assert "revision 1" in got.stderr, got.stderr
        as_json = json.loads(expect(run(binary, "get", "-o", "json", env=env), 0).stdout)
        assert as_json["routes"][0]["pathPrefix"] == "/echo", as_json

        # The live document written back is unchanged: diff is empty and apply writes nothing.
        live = directory / "live.yaml"
        live.write_text(got.stdout)
        expect(run(binary, "diff", "-f", live, env=env), 0)
        expect(run(binary, "apply", "-f", live, "--yes", env=env), 0, "unchanged")
        assert committed(admin) == 1, "an unchanged apply must not mint a revision"
        # The original JSON file means the same as the YAML the server shows.
        expect(run(binary, "diff", "-f", path, env=env), 0)

        changed = directory / "changed.yaml"
        changed.write_text(got.stdout.replace("pathPrefix: /echo", "pathPrefix: /v2"))
        expect(run(binary, "diff", "-f", changed, env=env), 3, "-  pathPrefix: /echo", "+  pathPrefix: /v2",
               "--- live configuration (revision 1)")
        expect(run(binary, "apply", "-f", changed, "--dry-run", env=env), 3, "dry run: the server accepts")
        assert committed(admin) == 1
        expect(run(binary, "apply", "-f", changed, env=env), 2, "pass --yes", stream="stderr")
        expect(run(binary, "apply", "-f", changed, "--yes", env=env), 0, "applied: revision 1 -> 2")
        assert get(gateway_port, "/v2/x")[0] == 200, "the applied route serves"
        expect(run(binary, "diff", "-f", changed, env=env), 0)

        conflict_section(binary, directory, admin, env, changed)

        # Rollback to the first revision's content (a new revision), and refusals.
        expect(run(binary, "status", env=env), 0, "rollback:   1, 2")
        expect(run(binary, "rollback", "--to", "1", "--yes", env=env), 0, "content of revision 1 is now revision 4")
        eventually(lambda: get(gateway_port)[0] == 200, "rolled-back route serves")
        expect(run(binary, "rollback", "--to", "99", "--yes", env=env), 2, "not retained", stream="stderr")
        expect(run(binary, "rollback", "--to", "1", env=env), 2, "pass --yes", stream="stderr")

        # Errors carry the server's code, and map to exit 1; usage errors to 2.
        bad = directory / "bad.yaml"
        bad.write_text(got.stdout.replace("upstream: u", "upstream: missing"))
        expect(run(binary, "validate", "-f", bad, env=env), 1, "invalid_config", "routes[0].upstream",
               stream="stderr")
        expect(run(binary, "apply", "-f", bad, "--yes", env=env), 1, "invalid_config", stream="stderr")
        typo = directory / "typo.yaml"
        typo.write_text(got.stdout + "listenrs: []\n")
        expect(run(binary, "diff", "-f", typo, env=env), 1, "listenrs", stream="stderr")
        expect(run(binary, "validate", "-f", live, env=env), 0, "valid (digest")
        wrong = write_token(directory / "wrong.token", "w" * 48)
        expect(run(binary, "status", env=client_env(f"http://{HOST}:{admin}", wrong)), 1, "forbidden",
               stream="stderr")
        expect(run(binary, "get", env=client_env(f"http://{HOST}:{admin}")), 1, "unauthenticated", stream="stderr")
        expect(run(binary, "status", env=client_env("http://10.255.0.1:9901", token)), 2, "not loopback",
               stream="stderr")
        expect(run(binary, "bogus", env=env), 2, "unknown command", stream="stderr")
        expect(run(binary, "status", "--to", "1", env=env), 2, "does not take --to", stream="stderr")
        unreachable = client_env(f"http://{HOST}:{free_port()}", token)
        expect(run(binary, "status", env=unreachable), 1, "cannot reach the admin API", stream="stderr")
        print("PASS platform: status, get, diff, apply (unchanged, dry run, confirm, write), rollback, errors")


def conflict_section(binary, directory, admin, env, changed):
    """Another writer between the diff and the write: the apply stops with exit 4 instead of overwriting."""
    target = directory / "conflict.yaml"
    target.write_text(changed.read_text().replace("pathPrefix: /v2", "pathPrefix: /v3"))
    master, slave = pty.openpty()
    process = subprocess.Popen([str(binary), "admin", "apply", "-f", str(target)], env=env, stdin=slave,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    os.close(slave)
    try:
        output = b""
        deadline = time.monotonic() + 10
        while b"[y/N]" not in output:
            assert time.monotonic() < deadline, f"no confirmation prompt: {output!r}"
            ready, _, _ = select.select([process.stdout], [], [], 0.2)
            if ready:
                chunk = os.read(process.stdout.fileno(), 4096)
                assert chunk, f"apply exited early: {output!r} {process.stderr.read()!r}"
                output += chunk
        assert b"at revision 2" in output, output
        # Someone else writes revision 3 while the prompt waits.
        status, data, response = api(admin, "GET", "/v1/config")
        assert status == 200, data
        body = data["config"]
        body["routes"][0]["pathPrefix"] = "/other"
        status, data, _ = api(admin, "PUT", "/v1/config", body, headers={"If-Match": response.getheader("ETag")})
        assert status == 200, data
        os.write(master, b"y\n")
        _, stderr = process.communicate(timeout=15)
    finally:
        os.close(master)
        if process.poll() is None:
            process.kill()
    assert process.returncode == 4, (process.returncode, stderr)
    assert b"revision_conflict" in stderr and b"run the command again" in stderr, stderr
    assert committed(admin) == 3, "the stale apply must not have written"
    print("PASS conflict: a concurrent write between diff and confirm stops apply with exit 4")


def socket_section(binary, directory, backend):
    token = write_token(directory / "socket.token", TOKEN)
    state = directory / "socket-state"
    state.mkdir()
    socket_path = directory / "admin.sock"
    gateway_port, metrics = free_port(), free_port()
    base = config(gateway_port, free_port(), state, backend.server_port)
    del base["admin"]["bind"]
    base["admin"]["unixSocket"] = str(socket_path)
    base["admin"]["authTokenFile"] = str(token)
    path = directory / "socket.yaml"
    replace_config(path, base)
    env = client_env(f"unix://{socket_path}", token)
    with gateway(binary, path, gateway_port, gateway_port, metrics):
        eventually(socket_path.exists, "admin socket")
        expect(run(binary, "status", env=env), 0, "ready:      yes")
        expect(run(binary, "get", env=env), 0, "pathPrefix: /echo")
    print("PASS unix socket: status and get over unix://")


def mtls_section(binary, directory, backend):
    client_ca, client_ca_key = certificate_authority(directory, "client-ca")
    server_ca, server_ca_key = certificate_authority(directory, "server-ca")
    server = leaf(directory, server_ca, server_ca_key, "server", "admin", ["IP:127.0.0.1", "DNS:admin.test"], 1)
    writer = leaf(directory, client_ca, client_ca_key, "writer", "ops-writer", [], 2)
    reader = leaf(directory, client_ca, client_ca_key, "reader", "ops-reader", [], 3)
    token = write_token(directory / "mtls.token", TOKEN)
    state = directory / "mtls-state"
    state.mkdir()
    gateway_port, admin, metrics = free_port(), free_port(), free_port()
    base = config(gateway_port, admin, state, backend.server_port)
    base["admin"]["authTokenFile"] = str(token)
    base["admin"]["mtls"] = {
        "certFile": str(server[0]), "keyFile": str(server[1]), "clientCaFile": str(client_ca),
        "identities": [{"subject": "ops-writer", "role": "write"}, {"subject": "ops-reader", "role": "readOnly"}],
    }
    path = directory / "mtls.yaml"
    replace_config(path, base)
    url = f"https://{HOST}:{admin}"
    as_writer = client_env(url, token, FERRUM_ADMIN_CACERT=str(server_ca), FERRUM_ADMIN_CERT=str(writer[0]),
                           FERRUM_ADMIN_KEY=str(writer[1]))
    as_reader = dict(as_writer, FERRUM_ADMIN_CERT=str(reader[0]), FERRUM_ADMIN_KEY=str(reader[1]))
    with gateway(binary, path, gateway_port, admin, metrics):
        got = expect(run(binary, "get", env=as_writer), 0, "pathPrefix: /echo")
        changed = directory / "mtls-changed.yaml"
        changed.write_text(got.stdout.replace("pathPrefix: /echo", "pathPrefix: /m"))
        expect(run(binary, "get", env=as_reader), 0, "pathPrefix: /echo")
        expect(run(binary, "apply", "-f", changed, "--yes", env=as_reader), 1, "read_only_identity", stream="stderr")
        expect(run(binary, "apply", "-f", changed, "--yes", env=as_writer), 0, "applied: revision 1 -> 2")
        # The server certificate names 127.0.0.1 and admin.test; any other name is refused.
        expect(run(binary, "status", "--tls-server-name", "admin.test", env=as_writer), 0)
        expect(run(binary, "status", "--tls-server-name", "other.test", env=as_writer), 1, "TLS handshake failed",
               stream="stderr")
        untrusted = {k: v for k, v in as_writer.items() if k != "FERRUM_ADMIN_CACERT"}
        expect(run(binary, "status", env=untrusted), 1, "not trusted", stream="stderr")
        no_cert = {k: v for k, v in as_writer.items() if k not in ("FERRUM_ADMIN_CERT", "FERRUM_ADMIN_KEY")}
        expect(run(binary, "status", env=no_cert), 1, stream="stderr")
    print("PASS mTLS: verified server, writer applies, read-only identity refused, wrong name and CA refused")


def tenant_section(binary, directory):
    with tc.backends("acme") as servers:
        gateway_port, admin, metrics = free_port(), free_port(), free_port()
        state = directory / "tenancy-state"
        state.mkdir()
        tenants = [tc.tenant_entry("acme", directory, ["acme.example.com"])]
        platform = tc.platform_config(directory, gateway_port, admin, state, tenants)
        path = directory / "tenancy.yaml"
        tc.write_config(path, platform)
        url = f"http://{HOST}:{admin}"
        platform_env = client_env(url, FERRUM_ADMIN_TOKEN=tc.PLATFORM_TOKEN)
        acme = client_env(url, FERRUM_ADMIN_TOKEN=tc.TENANT_TOKENS["acme"], FERRUM_ADMIN_TENANT="acme")
        with tc.gateway(binary, path, gateway_port, admin, metrics):
            expect(run(binary, "status", env=platform_env), 0, "tenancy:    platform revision 1, 1 tenant(s)")
            expect(run(binary, "tenants", env=platform_env), 0, "acme")
            port = servers.port("acme")
            slice_file = directory / "acme.yaml"
            slice_file.write_text(json.dumps(tc.slice_for(
                upstreams=[tc.upstream("web", port)],
                routes=[tc.route("home", "acme.example.com", "/", "web")])))
            expect(run(binary, "tenant", "diff", "-f", slice_file, env=acme), 3, "+- id: home")
            expect(run(binary, "tenant", "apply", "-f", slice_file, "--yes", env=acme), 0,
                   "applied: tenant revision 1 -> 2")
            expect(run(binary, "tenant", "diff", "-f", slice_file, env=acme), 0)
            expect(run(binary, "tenant", "apply", "-f", slice_file, "--yes", env=acme), 0, "unchanged")
            expect(run(binary, "tenant", "get", env=acme), 0, "acme.example.com")
            expect(run(binary, "tenant", "status", env=acme), 0, "tenantRevision: 2")
            expect(run(binary, "tenant", "audit", "--limit", "5", env=acme), 0, "acme")
            expect(run(binary, "tenant", "assets", "list", env=acme), 0)
            # A tenant cannot reach another tenant or the platform.
            expect(run(binary, "tenant", "get", "--tenant", "globex", env=acme), 1, "not_found", stream="stderr")
            expect(run(binary, "get", env=acme), 1, "platform_only", stream="stderr")
            expect(run(binary, "tenant", "get", env=client_env(url, FERRUM_ADMIN_TOKEN=tc.PLATFORM_TOKEN)), 2,
                   "--tenant", stream="stderr")
            # Platform view of the composed configuration includes the tenant's route.
            expect(run(binary, "get", "--composed", env=platform_env), 0, "acme/home")
    print("PASS tenants: list, diff/apply/unchanged, get, status, audit, assets, scope refusals, composed view")


def main(binary):
    binary = Path(binary).resolve()
    with TemporaryDirectory() as raw, fixture("cli") as backend:
        directory = Path(raw)
        platform_section(binary, directory, backend)
        socket_section(binary, directory, backend)
        mtls_section(binary, directory, backend)
        tenant_section(binary, directory)
    print("admin CLI smoke: all sections passed")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
