"""Admin API wired into `ferrum run` (FR-14, TDD sections 8-9) end to end.

Covers auth, If-Match, validate/apply/rollback publishing atomically through the same path
as SIGHUP, the audit log, readiness/metrics consistency, and last-known-good persistence
recovered on startup.

Usage: python3 tests/integration/admin_smoke.py target/debug/ferrum
"""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory

from failure_smoke import fixture, get, replace_config
from health_smoke import eventually
from pingora_smoke import HOST, wait_for_listener

TOKEN = "t" * 48


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


def api(port, method, path, body=None, token=TOKEN, headers=None):
    headers = dict(headers or {})
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    payload = None
    if body is not None:
        payload = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers.setdefault("Content-Type", "application/json")
    with closing(HTTPConnection(HOST, port, timeout=5)) as connection:
        connection.request(method, path, body=payload, headers=headers)
        response = connection.getresponse()
        raw = response.read()
        try:
            data = json.loads(raw)
        except ValueError:
            data = raw
        return response.status, data, response


def config(gateway, admin, state, backend, *, route_path="/echo"):
    return {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{gateway}", "protocol": "http"}],
        "routes": [{"id": "r", "listener": "http", "host": "localhost",
                    "pathPrefix": route_path, "upstream": "u"}],
        "upstreams": [{"id": "u", "endpoints": [{"address": f"{HOST}:{backend}", "weight": 1}]}],
        "admin": {"bind": f"{HOST}:{admin}", "authTokenFile": str(state.parent / "admin.token"),
                  "persistenceDir": str(state), "historySize": 5},
    }


@contextmanager
def gateway(binary, path, gateway_port, admin_port, metrics_port):
    env = os.environ.copy()
    env["FERRUM_METRICS_ADDR"] = f"{HOST}:{metrics_port}"
    env["FERRUM_SHUTDOWN_GRACE_MS"] = "1500"
    with subprocess.Popen([binary, "run", path], env=env, stderr=subprocess.DEVNULL) as process:
        try:
            wait_for_listener(process, gateway_port)
            wait_for_listener(process, admin_port)
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def served_by(port):
    return get(port)[1].decode()


def main(binary):
    with TemporaryDirectory() as raw, fixture("one") as one, fixture("two") as two:
        directory = Path(raw)
        token_file = directory / "admin.token"
        token_file.write_text(TOKEN + "\n")
        token_file.chmod(0o600)
        state = directory / "state"
        state.mkdir()
        gateway_port, admin, metrics = free_port(), free_port(), free_port()
        path = directory / "ferrum.yaml"
        first = config(gateway_port, admin, state, one.server_port)
        replace_config(path, first)

        # An admin token file readable by others must stop startup (fail closed).
        token_file.chmod(0o644)
        refused = subprocess.run([binary, "run", path], capture_output=True, text=True, timeout=10)
        assert refused.returncode == 1 and TOKEN not in refused.stderr + refused.stdout, refused
        token_file.chmod(0o600)
        print("PASS group-readable admin token file refuses startup (exit 1) without echoing it")

        with gateway(binary, path, gateway_port, admin, metrics) as process:
            assert served_by(gateway_port) == "one"
            # Probes and auth.
            assert api(admin, "GET", "/healthz", token=None)[0] == 200
            assert api(admin, "GET", "/readyz", token=None)[0] == 200
            assert api(admin, "GET", "/v1/config", token=None)[0] == 401
            assert api(admin, "GET", "/v1/config", token="x" * 48)[0] == 403
            assert api(admin, "GET", "/v1/nothing", token=None)[0] == 401
            status, view, response = api(admin, "GET", "/v1/config")
            assert status == 200 and view["revision"] == 1 and response.getheader("ETag") == '"1"'
            assert TOKEN not in json.dumps(view)
            status, data, _ = api(admin, "GET", "/v1/status")
            assert status == 200 and data["ready"] and data["committedRevision"] == 1, data
            print("PASS admin auth, probes, redacted config view, status at revision 1")

            # /metrics on the admin port is the data plane's metrics.
            status, body, _ = api(admin, "GET", "/metrics")
            assert status == 200 and b"config_revision 1" in body and b"requests_total" in body, body
            print("PASS admin /metrics serves the gateway metrics")

            # validate does not change anything.
            second = config(gateway_port, admin, state, two.server_port)
            status, data, _ = api(admin, "POST", "/v1/config:validate", second)
            assert status == 200 and data["valid"] is True, data
            assert served_by(gateway_port) == "one"
            bad = json.loads(json.dumps(second))
            bad["routes"][0]["upstream"] = "missing"
            status, data, _ = api(admin, "POST", "/v1/config:validate", bad)
            assert status == 422 and "upstream" in data["field"], data
            print("PASS validate accepts good and rejects bad configs without applying")

            # If-Match semantics.
            assert api(admin, "PUT", "/v1/config", second)[0] == 428
            assert api(admin, "PUT", "/v1/config", second, headers={"If-Match": "abc"})[0] == 400
            assert api(admin, "PUT", "/v1/config", second, headers={"If-Match": '"9"'})[0] == 412
            assert api(admin, "PUT", "/v1/config", bad, headers={"If-Match": '"1"'})[0] == 422
            assert served_by(gateway_port) == "one"
            # Listener changes need a restart: rejected before anything is committed.
            moved = json.loads(json.dumps(second))
            moved["listeners"][0]["bind"] = f"{HOST}:{free_port()}"
            status, data, _ = api(admin, "PUT", "/v1/config", moved, headers={"If-Match": '"1"'})
            assert status == 422 and "restart" in data["message"], data
            assert api(admin, "GET", "/v1/status")[1]["committedRevision"] == 1
            print("PASS If-Match 428/400/412, invalid 422, listener change rejected before commit")

            # So does the admin section: the running admin server would keep honouring the old one.
            other_token = directory / "other.token"
            other_token.write_text("o" * 48)
            other_token.chmod(0o600)
            rotated = json.loads(json.dumps(second))
            rotated["admin"]["authTokenFile"] = str(other_token)
            removed = {key: value for key, value in second.items() if key != "admin"}
            for candidate in (rotated, removed):
                for method, target in (("PUT", "/v1/config"), ("POST", "/v1/config:validate")):
                    status, data, _ = api(admin, method, target, candidate, headers={"If-Match": '"1"'})
                    assert status == 422 and "restart" in data["message"], (method, data)
            assert api(admin, "GET", "/v1/status")[1]["committedRevision"] == 1
            assert api(admin, "GET", "/v1/config", token="o" * 48)[0] == 403
            print("PASS admin section change rejected with 422 on PUT and validate, nothing committed")

            # Apply publishes atomically to the data plane.
            status, data, _ = api(admin, "PUT", "/v1/config", second, headers={"If-Match": '"1"'})
            assert status == 200 and data["revision"] == 2 and data["previousRevision"] == 1, data
            assert served_by(gateway_port) == "two"
            assert api(admin, "GET", "/v1/status")[1]["appliedRevision"] == 2
            assert b"config_revision 2" in api(admin, "GET", "/metrics")[1]
            print("PASS PUT applies revision 2 to live traffic")

            # Roll back publishes the old content as a NEW revision.
            status, data, _ = api(admin, "POST", "/v1/config:rollback", {"targetRevision": 1},
                                  headers={"If-Match": '"2"'})
            assert status == 200 and data["revision"] == 3, data
            assert served_by(gateway_port) == "one"
            assert api(admin, "POST", "/v1/config:rollback", {"targetRevision": 77},
                       headers={"If-Match": '"3"'})[0] == 404
            print("PASS rollback to revision 1 becomes revision 3; unknown target 404")

            # SIGHUP reload goes through the same path: the file now routes to "two".
            replace_config(path, config(gateway_port, admin, state, two.server_port))
            process.send_signal(signal.SIGHUP)
            eventually(lambda: served_by(gateway_port) == "two", "SIGHUP to publish")
            status, view, _ = api(admin, "GET", "/v1/config")
            assert view["revision"] == 4, view
            print("PASS SIGHUP reload is a config-service revision (4) visible through the API")

            # Audit log has the actions and no secrets or bodies.
            audit = (state / "audit.jsonl").read_text()
            for action in ("apply", "rollback", "validate", "reload"):
                assert f'"action":"{action}"' in audit, audit
            assert TOKEN not in audit and "pathPrefix" not in audit
            print("PASS audit log records apply/rollback/validate/reload without secrets or bodies")

            # Persist a state that differs from the file, then restart.
            api(admin, "PUT", "/v1/config", config(gateway_port, admin, state, one.server_port),
                headers={"If-Match": '"4"'})
            assert served_by(gateway_port) == "one"

            # Readiness drops at the shutdown signal while the process drains.
            with ThreadPoolExecutor(max_workers=1) as worker:
                in_flight = worker.submit(get, gateway_port, "/echo/hold", 8)
                assert one.entered.wait(timeout=3)
                process.terminate()
                eventually(lambda: get(metrics, "/readyz")[0] == 503, "operations readiness drop")
                assert api(admin, "GET", "/readyz", token=None)[0] == 503
                one.release.set()
                assert in_flight.result(timeout=4) == (200, b"one")
                assert process.wait(timeout=5) == 0
            print("PASS admin /readyz agrees with the proxy: 503 while draining, clean exit 0")

        # File says "two"; persisted last-known-good says "one" and must win.
        assert json.loads(path.read_text())["upstreams"][0]["endpoints"][0]["address"].endswith(f":{two.server_port}")
        with gateway(binary, path, gateway_port, admin, metrics) as process:
            assert served_by(gateway_port) == "one"
            status, view, _ = api(admin, "GET", "/v1/config")
            assert view["revision"] == 5, view
        print("PASS persisted last-known-good (revision 5) wins over the file on restart")

        # Rotating the admin token file name needs a restart. The persisted state still names the old
        # one; writes, SIGHUP and rollback must work with the section the process now runs with.
        moved = config(gateway_port, admin, state, two.server_port)
        moved["admin"]["authTokenFile"] = str(other_token)
        replace_config(path, moved)
        token_file.unlink()
        with gateway(binary, path, gateway_port, admin, metrics) as process:
            new = "o" * 48
            assert api(admin, "GET", "/v1/config")[0] == 403
            status, view, _ = api(admin, "GET", "/v1/config", token=new)
            assert status == 200 and view["revision"] == 5, view
            assert view["config"]["admin"]["authTokenFile"] == str(other_token), view
            assert served_by(gateway_port) == "one"
            process.send_signal(signal.SIGHUP)
            eventually(lambda: served_by(gateway_port) == "two", "SIGHUP after the admin change")
            status, data, _ = api(admin, "POST", "/v1/config:rollback", {"targetRevision": 5}, token=new,
                                  headers={"If-Match": '"6"'})
            assert status == 200 and served_by(gateway_port) == "one", data
        print("PASS restart with a new admin section: old token refused, SIGHUP and rollback still work")

        # A listener change is refused by every reload with "restart the process", so the restart has
        # to apply it. Everything that reloads live still comes from the persisted state until SIGHUP.
        extra_port = free_port()
        moved["listeners"].append({"name": "extra", "bind": f"{HOST}:{extra_port}", "protocol": "http"})
        moved["routes"].append(dict(moved["routes"][0], id="extra", listener="extra"))
        moved["limits"] = {"maxInFlight": 777}
        with gateway(binary, path, gateway_port, admin, metrics) as process:
            replace_config(path, moved)
            process.send_signal(signal.SIGHUP)
            eventually(lambda: '"result":"invalid"' in (state / "audit.jsonl").read_text().splitlines()[-1],
                       "the refused reload in the audit log")
            assert api(admin, "GET", "/v1/status", token=new)[1]["committedRevision"] == 7
        with gateway(binary, path, gateway_port, admin, metrics) as process:
            wait_for_listener(process, extra_port)
            status, view, _ = api(admin, "GET", "/v1/config", token=new)
            assert view["revision"] == 8 and view["config"]["limits"]["maxInFlight"] == 777, view
            assert served_by(gateway_port) == "one" and get(extra_port)[0] == 404
            process.send_signal(signal.SIGHUP)
            eventually(lambda: get(extra_port)[0] == 200, "SIGHUP after the listener change")
            assert served_by(extra_port) == "two" and served_by(gateway_port) == "two"
        print("PASS restart applies a new listener and maxInFlight (revision 8), SIGHUP the rest")

        # Damaged current generation falls back to the previous generation.
        (state / "state.json").write_text("{ truncated")
        with gateway(binary, path, gateway_port, admin, metrics):
            status, data, _ = api(admin, "GET", "/v1/status", token="o" * 48)
            assert data["recoveredFromBackup"] is True, data
        print("PASS corrupt state.json recovers from state.prev.json")

        # Every generation damaged: refuse to start rather than silently use the file.
        for name in ("state.json", "state.prev.json"):
            if (state / name).exists():
                (state / name).write_text("garbage")
        result = subprocess.run([binary, "run", path], capture_output=True, text=True, timeout=15)
        assert result.returncode == 1, result
        print("PASS all state generations corrupt: startup fails with exit 1")

    print("ALL ADMIN CASES PASSED")


if __name__ == "__main__":
    main(sys.argv[1])
