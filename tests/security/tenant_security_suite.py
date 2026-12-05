"""Delegated-mode security suite (FR-17, F-029, F-030; design section 11 security row).

Spoofed tenant headers (data plane and admin), host confusion between tenants, certificate
hijack attempts, asset name traversal and write-only assets, oversized and hostile slice bodies,
a write flood against one tenant's budget, and a sentinel grep proving that tokens and key
material never reach audit, metrics, admin responses or the process log.

Usage: python3 -B tests/security/tenant_security_suite.py target/debug/ferrum
"""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "integration"))

from tenant_common import (  # noqa: E402
    HOST, PLATFORM_TOKEN, TENANT_TOKENS, Report, api, eventually, free_port, http, platform_config,
    put_slice, reasons, revision_of, route, self_signed, serve, served_certificate, slice_for,
    stack, tenant_entry, upstream, https_get,
)
import socket  # noqa: E402


def build(directory, bk, gateway_port, admin_port, state):
    https_port = free_port()
    cert, key = self_signed(directory, "platform", "platform.test")
    listeners = [
        {"name": "http", "bind": f"{HOST}:{gateway_port}", "protocol": "http"},
        {"name": "secure", "bind": f"{HOST}:{https_port}", "protocol": "https",
         "tls": {"certFile": str(cert), "keyFile": str(key)}},
    ]
    tenants = [
        tenant_entry("acme", directory, ["acme.test", "*.acme.test"], listeners=("http", "secure"),
                     budgets={"maxWritesPerMinute": 600, "maxConfigBytes": 8192, "maxCertificates": 2}),
        tenant_entry("globex", directory, ["globex.test"],
                     budgets={"maxWritesPerMinute": 600}),
        tenant_entry("initech", directory, ["initech.test"],
                     budgets={"maxWritesPerMinute": 5}),
    ]
    config = platform_config(directory, gateway_port, admin_port, state, tenants, listeners=listeners,
                             extra_routes=[route("plat", "platform.test", "/plat", "plat-up")],
                             upstreams=[upstream("plat-up", bk.port("plat"))])
    return config


def pem_pair(directory, stem, dns):
    cert, key = self_signed(directory, stem, dns)
    return cert.read_bytes(), key.read_bytes()


def put_asset(s, tenant, name, data, token=None):
    status, body, _ = api(s.admin_port, "PUT", f"/v1/tenants/{tenant}/assets/{name}", raw=data,
                          token=token or TENANT_TOKENS[tenant], content_type="application/x-pem-file")
    return status, body


def main(binary):
    r = Report("TENANT SECURITY")
    import json
    from tempfile import TemporaryDirectory
    with stack(binary, build, names=("one", "two", "plat")) as s:
        https_port = int(s.config["listeners"][1]["bind"].rsplit(":", 1)[1])
        one, two = s.backends.port("one"), s.backends.port("two")
        s.slice("acme", slice_for([upstream("ua", one)], [route("app", "acme.test", "/app", "ua"),
                                                          route("only", "acme.test", "/acme-only", "ua")]))
        s.slice("globex", slice_for([upstream("ug", two)], [route("app", "globex.test", "/app", "ug")]))
        r.check(s.serve("acme.test", "/app")[:2] == (200, "one") and s.serve("globex.test", "/app")[:2] == (200, "two"),
                "baseline: each tenant serves its own upstream")

        # ---- spoofed identity on the data plane --------------------------------------------
        spoofs = [{"X-Tenant": "globex"}, {"X-Tenant-Id": "globex"}, {"X-Forwarded-Host": "globex.test"},
                  {"X-Original-Host": "globex.test"}, {"X-Forwarded-For": "127.0.0.1"},
                  {"Forwarded": "host=globex.test;for=127.0.0.1"}, {"X-Real-IP": "127.0.0.1"},
                  {"X-Ferrum-Tenant": "platform"}, {"X-Forwarded-Proto": "https"}]
        for headers in spoofs:
            status, body, _ = http(s.gateway_port, "GET", "/app", host="acme.test", headers=headers)
            r.check((status, body) == (200, b"one"), f"spoofed {next(iter(headers))} does not change the tenant")
        status, body, _ = http(s.gateway_port, "GET", "/acme-only", host="globex.test", headers={"X-Tenant": "acme"})
        r.check(status == 404, "acme-only path is unreachable through globex's host even with X-Tenant: acme")

        # ---- spoofed identity on the admin API ---------------------------------------------
        for headers in ({"X-Tenant": "globex"}, {"X-Tenant-Scope": "platform"}, {"X-Forwarded-User": "platform"}):
            status, _, _ = api(s.admin_port, "GET", "/v1/tenants/globex/config", token=TENANT_TOKENS["acme"], extra=headers)
            r.check(status == 404, f"admin: {next(iter(headers))} header cannot reach another tenant")
            status, _, _ = api(s.admin_port, "GET", "/v1/config", token=TENANT_TOKENS["acme"], extra=headers)
            r.check(status == 403, f"admin: {next(iter(headers))} header cannot elevate to platform")
        status, _, _ = api(s.admin_port, "GET", "/v1/tenants/acme/config", token=PLATFORM_TOKEN + "x")
        r.check(status in (401, 403), "admin: a near-miss platform token is refused")
        status, _, _ = api(s.admin_port, "GET", "/v1/tenants/ACME/config", token=TENANT_TOKENS["acme"])
        r.check(status == 404, "admin: tenant path segment must match the id grammar exactly")
        for path in ("/v1/tenants/%2e%2e/config", "/v1/tenants/acme/../globex/config", "/v1/tenants//config"):
            status, _, _ = api(s.admin_port, "GET", path, token=TENANT_TOKENS["acme"])
            r.check(status in (400, 404), f"admin: path trick {path} cannot address another tenant", status)

        # ---- host confusion ------------------------------------------------------------------
        def claim(host, name, expect_ok=False):
            body = slice_for([upstream("ug", two)], [route("x", host, "/x", "ug")])
            status, data = s.slice("globex", body, expect=None)
            ok = status == 200
            r.check(ok == expect_ok, name, (status, data))
            return data

        claim("x.acme.test", "globex cannot claim a name under acme's wildcard")
        claim("*.acme.test", "globex cannot claim acme's wildcard")
        claim("*.test", "globex cannot claim a wider wildcard")
        claim("ACME.TEST", "globex cannot claim acme's host by changing case")
        claim("acme.test.", "globex cannot claim acme's host with a trailing dot")
        claim("*", "globex cannot claim every host")
        claim("acme.test:8080", "host:port is not a valid claim")
        claim("globex.test@acme.test", "userinfo-style host is not a valid claim")
        claim("a" * 300 + ".test", "overlong host is not a valid claim")
        claim("gé.test", "non-ASCII host is not a valid claim")
        claim("globex.test", "positive control: globex claims its own host", expect_ok=True)
        s.slice("globex", slice_for([upstream("ug", two)], [route("app", "globex.test", "/app", "ug")]))
        for host in ("acme.test.", "ACME.TEST", "acme.test:8080"):
            status, body, _ = http(s.gateway_port, "GET", "/app", host=host)
            r.check(body in (b"one", b"") and body != b"two", f"data plane: Host {host!r} never reaches another tenant's upstream", (status, body))
        with socket.create_connection((HOST, s.gateway_port), timeout=3) as sock:
            sock.sendall(b"GET /app HTTP/1.1\r\nHost: acme.test\r\nHost: globex.test\r\nConnection: close\r\n\r\n")
            raw = b""
            while chunk := sock.recv(4096):
                raw += chunk
        status = int(raw.split(b" ", 2)[1]) if raw else 0
        r.check(status == 400 or (status in (404, 421)) or (raw.endswith(b"one") and b"two" not in raw),
                "duplicate Host headers never reach the other tenant", raw[:80])

        # ---- certificates ---------------------------------------------------------------------
        tmp = s.directory / "pem"
        tmp.mkdir()
        acme_cert, acme_key = pem_pair(tmp, "acme-web", "www.acme.test")
        globex_cert, globex_key = pem_pair(tmp, "globex-web", "globex.test")
        evil_cert, evil_key = pem_pair(tmp, "evil", "globex.test")
        for name, data in (("web.pem", acme_cert), ("web.key", acme_key), ("evil.pem", evil_cert), ("evil.key", evil_key)):
            status, body = put_asset(s, "acme", name, data)
            r.check(status in (200, 201), f"acme uploads asset {name}", (status, body))
        for name, data in (("web.pem", globex_cert), ("web.key", globex_key)):
            status, body = put_asset(s, "globex", name, data)
            r.check(status in (200, 201), f"globex uploads asset {name}", (status, body))
        cert_slice = lambda **kw: slice_for(  # noqa: E731
            [upstream("ua", one)], [route("app", "acme.test", "/app", "ua")],
            [dict({"id": "web", "certFile": "web.pem", "keyFile": "web.key", "listeners": ["secure"]}, **kw)])
        status, data = s.slice("acme", cert_slice(), expect=None)
        r.check(status == 200, "positive control: acme publishes a certificate for its own host", (status, data))
        presented = served_certificate(https_port, "www.acme.test")
        r.check(presented == _der(tmp / "acme-web.pem"), "SNI www.acme.test presents acme's certificate")
        presented = served_certificate(https_port, "globex.test")
        r.check(presented != _der(tmp / "globex-web.pem") and presented != _der(tmp / "evil.pem"),
                "no tenant certificate is presented for globex.test")
        status, data = s.slice("acme", slice_for([upstream("ua", one)], [route("app", "acme.test", "/app", "ua")],
                                                  [{"id": "evil", "certFile": "evil.pem", "keyFile": "evil.key", "listeners": ["secure"]}]),
                               expect=None)
        r.check(status == 422 and "hostNotOwned" in reasons(data), "certificate for another tenant's host is denied", (status, data))
        status, data = s.slice("globex", slice_for([upstream("ug", two)], [route("app", "globex.test", "/app", "ug")],
                                                    [{"id": "web", "certFile": "web.pem", "keyFile": "web.key", "listeners": ["secure"]}]),
                               expect=None)
        r.check(status == 422 and "listenerNotPermitted" in reasons(data), "certificate on a listener the tenant may not use is denied", (status, data))
        status, data = s.slice("globex", slice_for([upstream("ug", two)], [route("app", "globex.test", "/app", "ug")],
                                                    [{"id": "web", "certFile": "../acme/web.pem", "keyFile": "../acme/web.key", "listeners": ["http"]}]),
                               expect=None)
        r.check(status == 422, "referencing another tenant's certificate files by path is denied", (status, data))
        status, data = s.slice("globex", slice_for([upstream("ug", two)], [route("app", "globex.test", "/app", "ug")],
                                                    [{"id": "web", "certFile": "evil.pem", "keyFile": "evil.key", "listeners": ["secure"]}]),
                               expect=None)
        r.check(status == 422, "referencing an asset name that only exists for another tenant is denied", (status, data))
        s.slice("acme", slice_for([upstream("ua", one)], [route("app", "acme.test", "/app", "ua")], []))
        status, _, _ = api(s.admin_port, "DELETE", "/v1/tenants/acme/assets/web.pem", token=TENANT_TOKENS["globex"])
        r.check(status == 404, "another tenant cannot delete an asset")

        # ---- assets: names, content, write-only ------------------------------------------------
        before = sorted(p.name for p in s.directory.rglob("*"))
        for name in ("..", "../x", "%2e%2e%2fx", "a%2fb", "a/b", ".", "x%00y", "UPPER.pem", "a" * 65, "sp%20ace", "x%5Cy", "q;r"):
            status, body = put_asset(s, "acme", name, acme_cert)
            r.check(status in (400, 404, 405, 422), f"asset name {name[:20]!r} is refused", (status, body))
        after = sorted(p.name for p in s.directory.rglob("*"))
        r.check(before == after, "no file appeared anywhere from the traversal attempts", set(after) ^ set(before))
        status, _ = put_asset(s, "acme", "notpem.pem", b"hello this is not a pem")
        r.check(status in (400, 415, 422), "an asset must be PEM", status)
        status, _ = put_asset(s, "acme", "big.pem", b"A" * ((1 << 20) + 1))
        r.check(status in (0, 400, 413, 422), "an oversized asset is refused", status)
        status, _, _ = api(s.admin_port, "GET", "/v1/tenants/acme/assets/web.key", token=TENANT_TOKENS["acme"])
        r.check(status in (404, 405), "asset contents are write-only (no read endpoint)", status)
        status, listing, _ = api(s.admin_port, "GET", "/v1/tenants/acme/assets", token=TENANT_TOKENS["acme"])
        r.check(status == 200 and "PRIVATE KEY" not in json.dumps(listing), "asset listing carries names and digests only", listing)
        status, _, _ = api(s.admin_port, "GET", "/v1/tenants/acme/assets", token=TENANT_TOKENS["globex"])
        r.check(status == 404, "another tenant cannot list assets")
        for count in range(40):
            status, _ = put_asset(s, "globex", f"bulk{count}.pem", globex_cert)
            if status not in (200, 201):
                break
        r.check(status in (409, 413, 422, 429), "asset count and bytes are bounded", (count, status))

        # ---- oversized and hostile bodies --------------------------------------------------
        s.slice("acme", slice_for([upstream("ua", one)], [route("app", "acme.test", "/app", "ua")]))  # fresh bucket use
        revision = revision_of(s.admin_port, TENANT_TOKENS["acme"], "/v1/tenants/acme/config")
        huge = slice_for([upstream("ua", one)], [route(f"r{i}", "acme.test", f"/r{i}", "ua") for i in range(400)])
        status, data, _ = api(s.admin_port, "PUT", "/v1/tenants/acme/config", huge, token=TENANT_TOKENS["acme"], if_match=revision)
        r.check(status in (0, 413, 422, 429), "a slice over maxConfigBytes is refused", (status, data))
        status, data, _ = api(s.admin_port, "PUT", "/v1/tenants/acme/config", raw=b"x" * (20 << 20),
                              token=TENANT_TOKENS["acme"], if_match=revision)
        r.check(status in (0, 400, 413, 422, 429), "a body over admin.maxBodyBytes is refused", status)
        nested = b"[" * 200000 + b"]" * 200000
        status, data, _ = api(s.admin_port, "PUT", "/v1/tenants/acme/config", raw=nested,
                              token=TENANT_TOKENS["acme"], if_match=revision)
        r.check(status in (0, 400, 413, 422, 429), "a deeply nested JSON body does not crash the gateway", status)
        bomb = ("a: &a [x,x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n"
                "d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\n").encode()
        status, data, _ = api(s.admin_port, "PUT", "/v1/tenants/acme/config", raw=bomb, token=TENANT_TOKENS["acme"],
                              if_match=revision, content_type="application/yaml")
        r.check(status in (0, 400, 413, 415, 422, 429), "a YAML alias bomb is refused", status)
        r.check(api(s.admin_port, "GET", "/healthz", token=None)[0] == 200 and s.serve("acme.test", "/app")[:2] == (200, "one"),
                "the gateway still serves after hostile bodies")

        # ---- write flood -----------------------------------------------------------------------
        statuses = []
        for _ in range(14):
            rev = revision_of(s.admin_port, TENANT_TOKENS["initech"], "/v1/tenants/initech/config")
            code, data, headers = api(s.admin_port, "PUT", "/v1/tenants/initech/config",
                                      slice_for([upstream("ui", one)], [route("app", "initech.test", "/app", "ui")]),
                                      token=TENANT_TOKENS["initech"], if_match=rev)
            statuses.append((code, headers.get("retry-after")))
        r.check(any(code == 429 and retry for code, retry in statuses), "a write flood hits the tenant's write budget (429 + Retry-After)", statuses)
        r.check(put_slice(s.admin_port, "globex", slice_for([upstream("ug", two)], [route("app", "globex.test", "/app", "ug")]),
                          expect=None)[0] == 200, "another tenant's writes are unaffected by the flood")
        r.check(s.api("GET", "/v1/status")[0] == 200 and s.serve("acme.test", "/app")[:2] == (200, "one")
                and s.serve("platform.test", "/plat")[:2] == (200, "plat"), "data plane and platform keep serving during the flood")

        # ---- tenant-wide connection caps: hostile or mistaken platform configs ---------------------
        def with_listener_caps(mutate):
            cfg = json.loads(json.dumps(s.config))
            mutate(cfg)
            code, data = s.platform(cfg, expect=None)
            return code, (data.get("field") if isinstance(data, dict) else None), data

        def acme(cfg):
            return next(t for t in cfg["tenancy"]["tenants"] if t["id"] == "acme")

        def dedicated(name, port, tenant="acme", cap=None):
            entry = {"name": name, "bind": f"{HOST}:{port}", "protocol": "http", "tenant": tenant}
            if cap is not None:
                entry["maxConnections"] = cap
            return entry

        def budget_without_listener(cfg):
            acme(cfg).setdefault("budgets", {})["maxConnections"] = 5
        code, field, data = with_listener_caps(budget_without_listener)
        r.check(code == 422 and field == "tenancy.tenants[0].budgets.maxConnections",
                "a tenant connection budget without a dedicated listener is refused (not attributable)", (code, data))

        def budget_above_global(cfg):
            cfg["listeners"].append(dedicated("ded1", free_port()))
            acme(cfg).setdefault("budgets", {})["maxConnections"] = cfg.get("limits", {}).get("maxConnections", 10000) + 1
            acme(cfg)["listeners"].append("ded1")
        code, field, data = with_listener_caps(budget_above_global)
        r.check(code == 422 and field == "tenancy.tenants[0].budgets.maxConnections",
                "a tenant connection budget above limits.maxConnections is refused", (code, data))

        def listener_above_budget(cfg):
            cfg["listeners"].append(dedicated("ded1", free_port(), cap=9))
            acme(cfg).setdefault("budgets", {})["maxConnections"] = 4
            acme(cfg)["listeners"].append("ded1")
        code, field, data = with_listener_caps(listener_above_budget)
        r.check(code == 422 and field == f"listeners[{len(s.config['listeners'])}].maxConnections",
                "a listener cap above the tenant budget is refused", (code, data))

        def claimed_twice(cfg):
            cfg["listeners"].append(dedicated("ded1", free_port()))
            acme(cfg)["listeners"].append("ded1")
            next(t for t in cfg["tenancy"]["tenants"] if t["id"] == "globex")["listeners"].append("ded1")
        code, field, data = with_listener_caps(claimed_twice)
        r.check(code == 422 and field == f"listeners[{len(s.config['listeners'])}].tenant",
                "a dedicated listener claimed by two tenants is refused", (code, data))

        def platform_route_on_dedicated(cfg):
            cfg["listeners"].append(dedicated("ded1", free_port()))
            acme(cfg)["listeners"].append("ded1")
            cfg["routes"].append(dict(route("sneak", "platform.test", "/sneak", "plat-up"), listener="ded1"))
        code, field, data = with_listener_caps(platform_route_on_dedicated)
        r.check(code == 422 and field == f"routes[{len(s.config['routes'])}].listener",
                "a platform route on a tenant-dedicated listener is refused", (code, data))

        def unknown_owner(cfg):
            cfg["listeners"].append(dedicated("ded1", free_port(), tenant="nobody", cap=2))
        code, field, data = with_listener_caps(unknown_owner)
        r.check(code == 422 and field == f"listeners[{len(s.config['listeners'])}].tenant",
                "a dedicated listener of an unknown tenant is refused", (code, data))
        code, data = put_slice(s.admin_port, "acme", {"apiVersion": "ferrum.io/v1alpha1", "routes": [], "upstreams": [],
                                                       "budgets": {"maxConnections": 100000}}, expect=None)
        r.check(code in (400, 422), "a tenant cannot raise its own connection budget through its slice", (code, data))
        r.check(s.api("PUT", "/v1/config", s.config, token=TENANT_TOKENS["acme"], if_match=1)[0] == 403,
                "a tenant token cannot change listener or budget caps (platform config is platform-only)")
        r.check(s.serve("acme.test", "/app")[:2] == (200, "one"), "the data plane is untouched by the refused configs")

        # ---- secrets never leak -------------------------------------------------------------------
        text_sources = {
            "audit log": (s.state / "audit.jsonl").read_text(errors="replace") if (s.state / "audit.jsonl").exists() else "",
            "process log": s.stderr_path.read_text(errors="replace"),
            "platform metrics": s.metrics(),
            "tenant metrics": api(s.admin_port, "GET", "/v1/tenants/acme/metrics", token=TENANT_TOKENS["acme"])[1],
            "tenant audit": json.dumps(api(s.admin_port, "GET", "/v1/tenants/acme/audit?limit=256", token=TENANT_TOKENS["acme"])[1]),
            "tenant config": json.dumps(api(s.admin_port, "GET", "/v1/tenants/acme/config", token=TENANT_TOKENS["acme"])[1]),
            "platform config": json.dumps(api(s.admin_port, "GET", "/v1/config")[1]),
            "composed view": json.dumps(api(s.admin_port, "GET", "/v1/config?view=composed")[1]),
            "asset listing": json.dumps(api(s.admin_port, "GET", "/v1/tenants/acme/assets", token=TENANT_TOKENS["acme"])[1]),
        }
        key_line = acme_key.decode().splitlines()[1]
        for name, text in text_sources.items():
            leaked = [t for t in (PLATFORM_TOKEN, *TENANT_TOKENS.values(), key_line, "BEGIN PRIVATE KEY") if t in str(text)]
            r.check(not leaked, f"no token or key material in the {name}", leaked)
    r.done()


def _der(path):
    import ssl
    return ssl.PEM_cert_to_DER_cert(Path(path).read_text())


if __name__ == "__main__":
    main(sys.argv[1])
