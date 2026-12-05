"""v0.4 SSRF destination policy end to end (FR-17, design section 6).

Deny at submit (loopback, metadata, ULA, IPv4-mapped, NAT64, port, CIDR, platform deny range, no
allowed networks), the narrow explicit opt-out, connect-time denial for a hand-edited composed
file configuration, and JWKS fetch denial observed at a fake endpoint that counts TCP accepts.

Gap stated, not hidden: DNS rebinding is not exercised end to end because it needs a controllable
resolver; the guard resolves once and connects to the checked address (unit tests in ferrum-policy).

Usage: python3 -B tests/integration/tenant_ssrf_smoke.py target/debug/ferrum
"""

from contextlib import closing, contextmanager
import json
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time

from tenant_common import (
    HOST, TENANT_TOKENS, Report, api, backends, eventually, free_port, gateway, http,
    platform_config, put_platform, reasons, route, serve, slice_for, stack, tenant_entry, upstream,
    write_config, write_secret,
)

JWKS_FETCH_WAIT_SECONDS = 15


class Counter:
    """Plain TCP listener that only counts accepted connections (v4 and v6 on one port)."""

    def __init__(self):
        self.count = 0
        self.stop = Event()
        self.sockets = []
        v4 = socket.socket(socket.AF_INET)
        v4.bind((HOST, 0))
        self.port = v4.getsockname()[1]
        self.sockets.append(v4)
        try:
            v6 = socket.socket(socket.AF_INET6)
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            v6.bind(("::1", self.port))
            self.sockets.append(v6)
        except OSError:
            pass
        for sock in self.sockets:
            sock.listen(16)
            sock.settimeout(0.2)
            Thread(target=self.loop, args=(sock,), daemon=True).start()

    def loop(self, sock):
        while not self.stop.is_set():
            try:
                conn, _ = sock.accept()
            except (socket.timeout, OSError):
                continue
            self.count += 1
            conn.close()

    def close(self):
        self.stop.set()
        for sock in self.sockets:
            sock.close()


WIDE = ["127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "10.0.0.0/8", "::/0"]


def build(counters):
    def inner(directory, bk, gateway_port, admin_port, state):
        tenants = [
            tenant_entry("acme", directory, ["acme.test"], destinations={"allowNetworks": WIDE},
                         budgets={"maxJwksUrls": 1, "maxWritesPerMinute": 600}),
            tenant_entry("globex", directory, ["globex.test"],
                         destinations={"allowNetworks": ["127.0.0.1/32", "::1/128"],
                                       "allowDeniedNetworks": ["127.0.0.1/32", "::1/128"],
                                       "jwksHosts": ["localhost"]},
                         budgets={"maxJwksUrls": 1, "maxWritesPerMinute": 600}),
            tenant_entry("initech", directory, ["initech.test"], destinations={},
                         budgets={"maxWritesPerMinute": 600}),
        ]
        tenants[0]["destinations"]["jwksHosts"] = ["localhost", "127.0.0.1"]
        return platform_config(
            directory, gateway_port, admin_port, state, tenants,
            platform={"denyNetworks": ["10.20.5.0/24"]},
        )
    return inner


def jwt_route(rid, host, up, url):
    return route(rid, host, "/jwt", up, auth={"jwt": {
        "issuers": ["i"], "audiences": ["a"], "algorithms": ["RS256"],
        "jwks": {"url": url, "refreshIntervalSecs": 10, "fetchTimeoutMs": 1000}}})


def main(binary):
    r = Report("TENANT SSRF")
    acme_jwks, globex_jwks = Counter(), Counter()
    try:
        with stack(binary, build(None), names=("one",)) as s:
            one = s.backends.port("one")

            def try_upstream(tenant, address):
                body = slice_for([{"id": "u", "endpoints": [{"address": address, "weight": 1}]}], [])
                return s.slice(tenant, body, expect=None)

            # ---- deny at submit -----------------------------------------------------------
            for label, address in [
                ("loopback", f"127.0.0.1:{one}"),
                ("IPv6 loopback", f"[::1]:{one}"),
                ("cloud metadata 169.254.169.254", "169.254.169.254:80"),
                ("ECS metadata 169.254.170.2", "169.254.170.2:80"),
                ("link-local range", "169.254.1.1:8080"),
                ("Alibaba metadata 100.100.100.200", "100.100.100.200:80"),
                ("IPv6 ULA metadata fd00:ec2::254", "[fd00:ec2::254]:80"),
                ("IPv6 link-local", "[fe80::1]:8080"),
                ("IPv4-mapped metadata", "[::ffff:169.254.169.254]:80"),
                ("IPv4-mapped loopback", f"[::ffff:127.0.0.1]:{one}"),
                ("NAT64 metadata", "[64:ff9b::a9fe:a9fe]:80"),
                ("multicast", "224.0.0.1:8080"),
                ("platform deny range 10.20.5.0/24", "10.20.5.9:8080"),
            ]:
                status, data = try_upstream("acme", address)
                r.check(status == 422 and "destinationDenied" in reasons(data), f"submit denies {label}", (status, data))
            status, data = try_upstream("acme", "0.0.0.0:8080")
            r.check(status == 422, "submit denies the unspecified address", (status, data))
            status, data = try_upstream("initech", "10.20.1.1:8080")
            r.check(status == 422 and "destinationDenied" in reasons(data), "a tenant without allowNetworks cannot define endpoints")
            status, data = try_upstream("globex", "10.99.0.1:8080")
            r.check(status == 422 and "destinationDenied" in reasons(data), "address outside the allowed CIDRs is denied")
            status, data = try_upstream("acme", "10.20.1.1:22")
            r.check(status == 422 and "destinationDenied" in reasons(data), "port 22 is outside the default port policy")
            status, data = try_upstream("acme", "10.20.1.1:81")
            r.check(status == 422, "port 81 is outside the default port policy")
            r.check(try_upstream("acme", "10.20.1.1:8080")[0] == 200, "positive control: allowed network and port is accepted")
            r.check(try_upstream("acme", "10.20.1.1:443")[0] == 200, "positive control: port 443 is accepted")
            status, data, _ = api(s.admin_port, "POST", "/v1/tenants/acme/config:validate",
                                  slice_for([upstream("u", 80, host="169.254.169.254")], []),
                                  token=TENANT_TOKENS["acme"])
            r.check(status == 422 and "destinationDenied" in reasons(data), "config:validate shows the same denial as PUT", (status, data))
            status, data = try_upstream("acme", "10.20.1.1:8080")
            # One violating endpoint excludes the whole upstream: a multi-endpoint upstream with one bad address.
            body = slice_for([{"id": "m", "endpoints": [{"address": "10.20.1.1:8080", "weight": 1},
                                                          {"address": "169.254.169.254:80", "weight": 1}]}], [])
            status, data = s.slice("acme", body, expect=None)
            r.check(status == 422, "one violating endpoint rejects the whole upstream", (status, data))

            # ---- the explicit, narrow opt-out ---------------------------------------------
            s.slice("globex", slice_for([upstream("ug", one)], [route("app", "globex.test", "/app", "ug")]))
            r.check(s.serve("globex.test", "/app")[:2] == (200, "one"), "explicit narrow opt-out reaches a loopback backend")
            wide = json.loads(json.dumps(s.config))
            wide["tenancy"]["tenants"][1]["destinations"]["allowDeniedNetworks"] = ["127.0.0.0/8"]
            status, data = s.platform(wide, expect=None)
            r.check(status == 422 and "opt-out" in json.dumps(data), "an opt-out wider than /16 is rejected", (status, data))
            bad_file = Path(s.directory) / "wide.yaml"
            write_config(bad_file, wide)
            check = subprocess.run([binary, "check", str(bad_file)], capture_output=True, text=True, timeout=15)
            r.check(check.returncode != 0 and "destinations" in check.stdout + check.stderr, "ferrum check refuses a wide opt-out")
            deny = json.loads(json.dumps(s.config))
            deny["tenancy"]["platform"] = {"denyNetworks": ["127.0.0.1/32"]}
            s.platform(deny)
            r.check(s.serve("globex.test", "/app")[0] in (404, 502, 503),
                    "a platform deny range overrides the tenant opt-out for live traffic (object excluded)")
            status, st, _ = api(s.admin_port, "GET", "/v1/tenants/globex/status", token=TENANT_TOKENS["globex"])
            r.check(any(e["reason"] == "destinationDenied" for e in st["excluded"]), "the exclusion is visible to the tenant", st)
            s.platform(s.config)
            eventually(lambda: s.serve("globex.test", "/app")[:2] == (200, "one"), "recovery after the platform deny range is removed")
            r.passed("removing the platform deny range restores service")

            # ---- JWKS fetch denial ----------------------------------------------------------
            acme_url = f"https://localhost:{acme_jwks.port}/jwks.json"
            globex_url = f"https://localhost:{globex_jwks.port}/jwks.json"
            status, data = s.slice("acme", slice_for(
                [upstream("u", 80, host="10.20.1.1")], [jwt_route("j", "acme.test", "u", acme_url)]), expect=None)
            r.check(status == 200, "acme may name a listed JWKS host (resolved at fetch time)", (status, data))
            status, data = s.slice("globex", slice_for(
                [upstream("ug", one)], [route("app", "globex.test", "/app", "ug"),
                                        jwt_route("j", "globex.test", "ug", globex_url)]), expect=None)
            r.check(status == 200, "globex (opt-out) may name a listed JWKS host", (status, data))
            status, data = s.slice("acme", slice_for(
                [upstream("u", 80, host="10.20.1.1")],
                [jwt_route("j", "acme.test", "u", "https://169.254.169.254/jwks.json")]), expect=None)
            r.check(status == 422, "a JWKS URL whose host is not listed is denied at submit", (status, data))
            status, data = s.slice("acme", slice_for(
                [upstream("u", 80, host="10.20.1.1")],
                [jwt_route("j", "acme.test", "u", "https://127.0.0.1/jwks.json")]), expect=None)
            r.check(status == 422 and "destinationDenied" in reasons(data), "a listed IP-literal JWKS host still passes the network policy", (status, data))
            s.slice("acme", slice_for(
                [upstream("u", 80, host="10.20.1.1")], [jwt_route("j", "acme.test", "u", acme_url)]))
            for host in ("acme.test", "globex.test"):
                http(s.gateway_port, "GET", "/jwt", host=host, headers={"Authorization": "Bearer a.b.c"})
            deadline = time.monotonic() + JWKS_FETCH_WAIT_SECONDS
            while time.monotonic() < deadline and globex_jwks.count == 0:
                time.sleep(0.25)
            time.sleep(1.0)
            r.check(globex_jwks.count >= 1, "positive control: the opted-out tenant's JWKS fetch connects", globex_jwks.count)
            r.check(acme_jwks.count == 0, "JWKS fetch to a denied (loopback) address never connects", acme_jwks.count)
            status, _, _ = http(s.gateway_port, "GET", "/jwt", host="acme.test", headers={"Authorization": "Bearer a.b.c"})[:3]
            r.check(status in (401, 503), "requests on the route are rejected without keys", status)
    finally:
        acme_jwks.close()
        globex_jwks.close()

    connect_time(binary, r)
    r.done()


def connect_time(binary, r):
    """Hand-edited composed file configuration: a tagged upstream that points at the gateway itself."""
    with TemporaryDirectory() as raw, backends("one") as bk:
        directory = Path(raw)
        gateway_port, metrics = free_port(), free_port()
        tenancy = {"tenants": [{"id": "acme", "hosts": ["acme.test"], "listeners": ["http"],
                                "assetDir": str(directory),
                                "destinations": {"allowNetworks": ["127.0.0.1/32"],
                                                 "allowDeniedNetworks": ["127.0.0.1/32"]}}]}

        def config(target):
            return {
                "apiVersion": "ferrum.io/v1alpha1",
                "listeners": [{"name": "http", "bind": f"{HOST}:{gateway_port}", "protocol": "http"}],
                "routes": [dict(route("acme/app", "acme.test", "/app", "acme/u"), tenant="acme")],
                "upstreams": [{"id": "acme/u", "tenant": "acme",
                               "endpoints": [{"address": f"{HOST}:{target}", "weight": 1}]}],
                "tenancy": tenancy,
            }

        # Positive control: the tagged upstream points at an allowed backend.
        path = directory / "ok.yaml"
        write_config(path, config(bk.port("one")))
        check = subprocess.run([binary, "check", str(path)], capture_output=True, text=True, timeout=15)
        r.check(check.returncode == 0, "a hand-written composed file passes `ferrum check`", check.stderr)
        with _plain(binary, path, gateway_port, metrics):
            r.check(serve(gateway_port, "acme.test", "/app")[:2] == (200, "one"), "composed file: tagged route reaches its allowed upstream")

        # The upstream points at the gateway's own listener (a reserved address).
        path = directory / "self.yaml"
        write_config(path, config(gateway_port))
        process = subprocess.Popen([str(binary), "run", str(path)], stderr=subprocess.PIPE, text=True,
                                   env={**__import__("os").environ, "FERRUM_METRICS_ADDR": f"{HOST}:{metrics}"})
        try:
            started = False
            for _ in range(60):
                if process.poll() is not None:
                    break
                try:
                    with socket.create_connection((HOST, gateway_port), timeout=0.2):
                        started = True
                        break
                except OSError:
                    time.sleep(0.1)
            if started:
                status, body, _ = http(gateway_port, "GET", "/app", host="acme.test")
                r.check(status == 502, "connect-time guard: a tenant upstream pointing at the gateway answers 502", (status, body))
                text = http(metrics, "GET", "/metrics")[1].decode()
                r.check('tenant_rejected_total{tenant="acme",reason="destination"}' in text,
                        "connect-time denial is counted as tenant_rejected_total{reason=destination}")
            else:
                err = process.stderr.read() if process.stderr else ""
                r.check(process.returncode not in (None, 0) and "acme" in err + "reserved" + "tenant",
                        "publish-time preflight refuses a tenant upstream that points at the gateway", err[-300:])
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
            if process.stderr:
                process.stderr.close()


@contextmanager
def _plain(binary, path, gateway_port, metrics):
    import os
    env = {**os.environ, "FERRUM_METRICS_ADDR": f"{HOST}:{metrics}", "FERRUM_SHUTDOWN_GRACE_MS": "1500"}
    with subprocess.Popen([str(binary), "run", str(path)], env=env, stderr=subprocess.DEVNULL) as process:
        try:
            for _ in range(80):
                try:
                    with socket.create_connection((HOST, gateway_port), timeout=0.2):
                        break
                except OSError:
                    time.sleep(0.1)
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()


if __name__ == "__main__":
    main(sys.argv[1])
