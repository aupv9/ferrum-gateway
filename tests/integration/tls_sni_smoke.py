"""FR-04 end to end: SNI certificate selection and live certificate hot swap.

Generates a throwaway CA and leaf certificates at runtime (nothing is committed), then checks
on the real binary that
  * one HTTPS listener serves a different certificate per SNI name (exact, wildcard, default,
    no SNI) and negotiates h2 through ALPN on every SNI-selected context;
  * strictSni aborts the handshake for an unmatched name;
  * rotating certificate files in place plus SIGHUP changes what new handshakes present while
    an established keep-alive connection keeps working;
  * an invalid replacement (key mismatch) is rejected: old certificates stay, the reload
    failure counter moves, routing is unchanged;
  * the same rotation, a strictSni change and a rollback apply through the admin API without
    restarting the listener, and a listener bind change is still rejected.

Usage: python3 tests/integration/tls_sni_smoke.py target/debug/ferrum
"""

from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import shutil
import signal
import ssl
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory

from admin_smoke import TOKEN, api, free_port
from failure_smoke import fixture, replace_config
from health_smoke import eventually
from pingora_smoke import HOST, certificate_authority, openssl, wait_for_listener

HOSTS = ["localhost", "a.test", "b.test", "x.w.test"]


def issue(directory, ca, ca_key, target, cn, sans, serial):
    """Issue a leaf and copy it over `target` (.pem/.key) in place, as a rotation would."""
    work = directory / f"work-{target.stem}-{serial}"
    key, csr, ext, cert = (work.with_suffix(s) for s in (".key", ".csr", ".ext", ".pem"))
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={cn}",
            "-keyout", key, "-out", csr)
    ext.write_text(f"subjectAltName={','.join('DNS:' + s for s in sans)}\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-set_serial", str(serial),
            "-days", "1", "-extfile", ext, "-out", cert)
    shutil.copyfile(cert, target.with_suffix(".pem"))
    shutil.copyfile(key, target.with_suffix(".key"))


def fingerprint(path):
    return sha256(ssl.PEM_cert_to_DER_cert(Path(path).read_text())).hexdigest()


def handshake(port, name, alpn=("http/1.1",)):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_alpn_protocols(list(alpn))
    sock = socket.create_connection((HOST, port), timeout=5)
    try:
        tls = context.wrap_socket(sock, server_hostname=name)
    except BaseException:
        sock.close()
        raise
    return sha256(tls.getpeercert(True)).hexdigest(), tls.selected_alpn_protocol(), tls


def served(port, name):
    digest, _, tls = handshake(port, name)
    tls.close()
    return digest


def new_session(port, name, version):
    """Full handshake pinned to one TLS version; returns (context, session, cert digest)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = version
    sock = socket.create_connection((HOST, port), timeout=5)
    tls = context.wrap_socket(sock, server_hostname=name)
    assert not tls.session_reused
    # TLS 1.3 delivers the session ticket after the handshake: exchange a request first.
    assert get_on(port, tls) == (200, b"one")
    session, digest = tls.session, sha256(tls.getpeercert(True)).hexdigest()
    tls.close()
    return context, session, digest


def resume(port, name, context, session):
    """Offer `session`; returns (was it resumed, certificate digest the server presented)."""
    sock = socket.create_connection((HOST, port), timeout=5)
    tls = context.wrap_socket(sock, server_hostname=name, session=session)
    result = tls.session_reused, sha256(tls.getpeercert(True)).hexdigest()
    tls.close()
    return result


def refused(port, name):
    try:
        handshake(port, name)[2].close()
    except (ssl.SSLError, ConnectionError):
        return True
    return False


def get_on(port, tls):
    connection = HTTPConnection(HOST, port, timeout=5)
    connection.sock = tls
    connection.request("GET", "/echo", headers={"Host": "localhost"})
    response = connection.getresponse()
    return response.status, response.read()


def curl_h2(ca, port, name):
    result = subprocess.run([
        "curl", "-q", "--silent", "--show-error", "--noproxy", "*", "--max-time", "5", "--http2",
        "--connect-to", f"{name}:{port}:{HOST}:{port}", "--cacert", str(ca),
        "--write-out", "\n%{http_code} %{http_version}", f"https://{name}:{port}/echo",
    ], capture_output=True, timeout=10)
    assert result.returncode == 0, result.stderr.decode()
    body, _, meta = result.stdout.rpartition(b"\n")
    assert meta == b"200 2" and body == b"one", (name, meta, body)


def metric(port, line_prefix):
    with closing(HTTPConnection(HOST, port, timeout=5)) as connection:
        connection.request("GET", "/metrics")
        text = connection.getresponse().read().decode()
    for line in text.splitlines():
        if line.startswith(line_prefix):
            return int(line.rsplit(" ", 1)[1])
    raise AssertionError(f"{line_prefix} not in metrics")


def tls_listener(name, port, certificates, strict=False):
    tls = {"certificates": certificates}
    if strict:
        tls["strictSni"] = True
    return {"name": name, "bind": f"{HOST}:{port}", "protocol": "https", "tls": tls}


def build_config(paths, ports, backend, token_file, state, *, strict_https=False):
    def entry(stem, **extra):
        return {"certFile": str(paths[stem].with_suffix(".pem")),
                "keyFile": str(paths[stem].with_suffix(".key")), **extra}
    listeners = [
        tls_listener("https", ports["https"], [
            entry("a"), entry("b"), entry("w"), entry("d", default=True)], strict_https),
        tls_listener("strict", ports["strict"], [entry("a")], True),
    ]
    return {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": listeners,
        "routes": [
            {"id": f"{listener['name']}-{host}", "listener": listener["name"], "host": host,
             "pathPrefix": "/echo", "upstream": "u"}
            for listener in listeners for host in HOSTS
        ],
        "upstreams": [{"id": "u", "endpoints": [{"address": f"{HOST}:{backend}", "weight": 1}]}],
        "admin": {"bind": f"{HOST}:{ports['admin']}", "authTokenFile": str(token_file),
                  "persistenceDir": str(state), "historySize": 5},
    }


def main(binary):
    with TemporaryDirectory() as raw, fixture("one") as backend:
        directory = Path(raw)
        ca, ca_key = certificate_authority(directory, "ca")
        paths = {stem: directory / stem for stem in ("a", "b", "w", "d")}
        issue(directory, ca, ca_key, paths["a"], "a.test", ["a.test"], 11)
        issue(directory, ca, ca_key, paths["b"], "b.test", ["b.test"], 12)
        issue(directory, ca, ca_key, paths["w"], "w.test", ["*.w.test"], 13)
        issue(directory, ca, ca_key, paths["d"], "default.test", ["default.test"], 14)
        fp = {stem: fingerprint(path.with_suffix(".pem")) for stem, path in paths.items()}
        assert len(set(fp.values())) == 4

        token_file = directory / "admin.token"
        token_file.write_text(TOKEN + "\n")
        token_file.chmod(0o600)
        state = directory / "state"
        state.mkdir()
        ports = {name: free_port() for name in ("https", "strict", "admin", "metrics")}
        config_path = directory / "ferrum.yaml"
        config = build_config(paths, ports, backend.server_port, token_file, state)
        replace_config(config_path, config)
        subprocess.run([binary, "check", config_path], check=True, timeout=5)

        env = os.environ.copy()
        env["FERRUM_METRICS_ADDR"] = f"{HOST}:{ports['metrics']}"
        with subprocess.Popen([binary, "run", config_path], env=env,
                              stderr=subprocess.DEVNULL) as process:
            try:
                for name in ("https", "strict", "admin", "metrics"):
                    wait_for_listener(process, ports[name])
                run_checks(process, ports, ca, ca_key, directory, paths, fp, config_path, state)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
    print("ALL TLS SNI CASES PASSED")


def run_checks(process, ports, ca, ca_key, directory, paths, fp, config_path, state):
    https, strict, admin, metrics = (ports[n] for n in ("https", "strict", "admin", "metrics"))

    # SNI selection.
    assert served(https, "a.test") == fp["a"]
    assert served(https, "b.test") == fp["b"]
    assert served(https, "A.TEST") == fp["a"]
    assert served(https, "x.w.test") == fp["w"]
    assert served(https, "y.w.test") == fp["w"]
    assert served(https, "deep.x.w.test") == fp["d"], "wildcard is one label only"
    assert served(https, "unknown.test") == fp["d"]
    assert served(https, None) == fp["d"]
    print("PASS SNI picks a, b, wildcard; unmatched and missing SNI get the default")

    # ALPN stays h2-capable on SNI-selected contexts; a verified curl proves chain and name.
    for name in ("a.test", "b.test", "unknown.test", None):
        digest, protocol, tls = handshake(https, name, ("h2", "http/1.1"))
        tls.close()
        assert protocol == "h2", (name, protocol)
    curl_h2(ca, https, "a.test")
    curl_h2(ca, https, "b.test")
    print("PASS h2 via ALPN on every selected context; curl verifies a.test and b.test over h2")

    # strictSni.
    assert served(strict, "a.test") == fp["a"]
    assert served(strict, None) == fp["a"], "no SNI still gets the default under strictSni"
    assert refused(strict, "unknown.test"), "strictSni must abort an unmatched name"
    assert refused(strict, "b.test")
    print("PASS strictSni aborts unmatched names and serves the default without SNI")

    # Metrics: expiry gauge by listener only, no hostnames.
    with closing(HTTPConnection(HOST, metrics, timeout=5)) as connection:
        connection.request("GET", "/metrics")
        text = connection.getresponse().read().decode()
    tls_lines = [line for line in text.splitlines() if line.startswith("tls_certificate")]
    assert any(line.startswith('tls_certificate_expiry_timestamp_seconds{listener="https"}')
               for line in tls_lines), tls_lines
    assert not any(host in line for line in tls_lines for host in ("a.test", "b.test", "default")), tls_lines
    reloads = metric(metrics, "tls_certificate_reloads_total")
    ok_reloads = metric(metrics, 'reload_total{result="success"}')
    print("PASS expiry gauge is labelled by listener only")

    # Session resumption works while nothing changes (otherwise the rotation check below
    # would prove nothing).
    versions = {"1.2": ssl.TLSVersion.TLSv1_2, "1.3": ssl.TLSVersion.TLSv1_3}
    sessions = {}
    for label, version in versions.items():
        context, session, digest = new_session(https, "a.test", version)
        assert digest == fp["a"]
        assert resume(https, "a.test", context, session) == (True, fp["a"]), label
        sessions[label] = (context, session)
    print("PASS TLS 1.2 and 1.3 sessions resume while the certificates are unchanged")

    # Rotation in place + SIGHUP.
    stale_digest, _, stale = handshake(https, "a.test")
    assert get_on(https, stale) == (200, b"one")
    issue(directory, ca, ca_key, paths["a"], "a.test", ["a.test"], 21)
    issue(directory, ca, ca_key, paths["d"], "default.test", ["default.test"], 22)
    fp["a2"], fp["d2"] = (fingerprint(paths[s].with_suffix(".pem")) for s in ("a", "d"))
    process.send_signal(signal.SIGHUP)
    eventually(lambda: metric(metrics, 'reload_total{result="success"}') == ok_reloads + 1,
               "SIGHUP reload")
    assert served(https, "a.test") == fp["a2"] != stale_digest
    assert served(https, None) == fp["d2"], "the default certificate rotates too"
    assert served(https, "unknown.test") == fp["d2"]
    assert served(https, "b.test") == fp["b"]
    assert served(strict, "a.test") == fp["a2"]
    assert get_on(https, stale) == (200, b"one"), "established connection keeps its session"
    assert get_on(https, stale) == (200, b"one")
    stale.close()
    assert metric(metrics, "tls_certificate_reloads_total") == reloads + 2  # both listeners
    print("PASS rotated cert files + SIGHUP: new handshakes get new certs, old connection lives")

    # FR-04 review: a session issued before the rotation must not resume (it would skip the
    # new certificate and its trust decision); sessions issued afterwards resume again.
    for label, (context, session) in sessions.items():
        reused, digest = resume(https, "a.test", context, session)
        assert (reused, digest) == (False, fp["a2"]), (label, reused)
        context, session, digest = new_session(https, "a.test", versions[label])
        assert digest == fp["a2"]
        assert resume(https, "a.test", context, session) == (True, fp["a2"]), label
        sessions[label] = (context, session)
    print("PASS sessions from before the rotation re-handshake with the new certificate")

    # Invalid replacement: key that does not match the certificate.
    reloads = metric(metrics, "tls_certificate_reloads_total")
    failed = metric(metrics, 'reload_total{result="failure"}')
    good_key = paths["a"].with_suffix(".key").read_bytes()
    issue(directory, ca, ca_key, paths["b"], "b.test", ["b.test"], 31)  # valid new b ...
    paths["a"].with_suffix(".key").write_bytes(paths["b"].with_suffix(".key").read_bytes())  # ... bad a key
    process.send_signal(signal.SIGHUP)
    eventually(lambda: metric(metrics, 'reload_total{result="failure"}') == failed + 1,
               "failed reload to be counted")
    assert served(https, "a.test") == fp["a2"], "old certificate stays active"
    assert served(https, "b.test") == fp["b"], "no partial apply: b was not swapped either"
    assert metric(metrics, "tls_certificate_reloads_total") == reloads
    assert process.poll() is None
    paths["a"].with_suffix(".key").write_bytes(good_key)
    print("PASS invalid replacement keeps old certs, counts a reload failure, applies nothing")

    # Admin API: same rotation without restart, plus strictSni and rollback.
    status, view, response = api(admin, "GET", "/v1/config")
    assert status == 200, view
    revision = view["revision"]
    text = json.dumps(view)
    assert "PRIVATE KEY" not in text and str(paths["a"].with_suffix(".pem")) in text
    candidate = view["config"]
    # b's files were replaced by the (rejected) reload above; the first successful apply
    # below is what publishes them.
    fp["b2"] = fingerprint(paths["b"].with_suffix(".pem"))
    b_key = paths["b"].with_suffix(".key").read_bytes()
    issue(directory, ca, ca_key, paths["a"], "a.test", ["a.test"], 41)
    fp["a3"] = fingerprint(paths["a"].with_suffix(".pem"))
    candidate["listeners"][0]["tls"]["strictSni"] = True
    status, data, _ = api(admin, "PUT", "/v1/config", candidate,
                          headers={"If-Match": f'"{revision}"'})
    assert status == 200, data
    assert served(https, "a.test") == fp["a3"]
    assert served(https, "b.test") == fp["b2"]
    assert refused(https, "unknown.test"), "strictSni applied live through the admin API"
    assert served(https, None) == fp["d2"]
    print("PASS admin PUT rotates a, enables strictSni live; no restart")

    # Invalid replacement through the admin API is rejected before commit.
    bad = json.loads(json.dumps(candidate))
    paths["b"].with_suffix(".key").write_bytes(paths["a"].with_suffix(".key").read_bytes())
    failures = metric(metrics, 'reload_total{result="failure"}')
    status, data, _ = api(admin, "PUT", "/v1/config", bad,
                          headers={"If-Match": f'"{revision + 1}"'})
    assert status == 422 and "keyFile" in data["field"], data
    # Admin failures feed the same counter as SIGHUP failures.
    assert metric(metrics, 'reload_total{result="failure"}') == failures + 1
    status, data, _ = api(admin, "POST", "/v1/config:rollback", {"targetRevision": 999},
                          headers={"If-Match": f'"{revision + 1}"'})
    assert status == 404, data
    assert metric(metrics, 'reload_total{result="failure"}') == failures + 2
    assert served(https, "b.test") == fp["b2"]
    assert api(admin, "GET", "/v1/status")[1]["committedRevision"] == revision + 1
    paths["b"].with_suffix(".key").write_bytes(b_key)
    status, data, _ = api(admin, "PUT", "/v1/config", candidate, headers={"If-Match": '"1"'})
    assert status == 412, data
    assert metric(metrics, 'reload_total{result="failure"}') == failures + 3
    print("PASS invalid admin PUT (key mismatch) is a 422 and nothing changes; admin failures "
          "(422, 404, 412) all count in reload_total")

    # Listener bind changes still require a restart.
    moved = json.loads(json.dumps(candidate))
    moved["listeners"][0]["bind"] = f"{HOST}:{free_port()}"
    status, data, _ = api(admin, "PUT", "/v1/config", moved,
                          headers={"If-Match": f'"{revision + 1}"'})
    assert status == 422 and "restart" in data["message"], data
    print("PASS changing a listener bind is still rejected (restart required)")

    # Rollback to the original content re-applies live (strictSni off again).
    status, data, _ = api(admin, "POST", "/v1/config:rollback", {"targetRevision": revision},
                          headers={"If-Match": f'"{revision + 1}"'})
    assert status == 200, data
    assert served(https, "unknown.test") == fp["d2"]
    # FR-04 review: the rollback restores the certificates validated for the target revision
    # (a2, b), not the files on disk now (a3, b2 were published by the PUT above).
    assert served(https, "a.test") == fp["a2"], "rollback restores the exact validated bytes"
    assert served(https, "b.test") == fp["b"], "rollback restores the exact validated bytes"
    assert fingerprint(paths["a"].with_suffix(".pem")) == fp["a3"], "files on disk differ"
    print("PASS admin rollback applies live without restart, restoring the validated cert bytes")
    assert process.poll() is None


if __name__ == "__main__":
    main(sys.argv[1])
