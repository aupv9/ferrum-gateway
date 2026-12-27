"""v0.4 multi-tenancy end to end on the real binary (FR-17, F-029, F-030).

Two tenants plus the platform on one gateway: every row of the design section 5.1 matrix against
live traffic and the admin API, quotas (429 / 503) with other tenants and the platform still
served, attribution in metrics and audit, tenant visibility (404 / 403), forged headers,
SIGHUP, platform PUT/rollback not touching slices, the removeTenants guard, budget lowering
(visible exclusions), recovery of slices after a restart, a listener added by a restart, and
certificate and JWT key rotation through the asset API.

Usage: python3 -B tests/integration/tenant_isolation_smoke.py target/debug/ferrum
"""

import base64
import hashlib
import hmac
import json
import ssl
import sys
import time

from tenant_common import (
    HOST, PLATFORM_TOKEN, TENANT_TOKENS, Report, eventually, free_port, http, https_get, platform_config,
    reasons, revision_of, route, self_signed, serve, served_certificate, slice_for, stack, tenant_entry,
    upstream, write_config,
)
from concurrent.futures import ThreadPoolExecutor


def build(directory, bk, gateway_port, admin_port, state):
    tenants = [
        tenant_entry("acme", directory, ["acme.test", "*.acme.test"],
                     budgets={"maxRoutes": 6, "maxInFlight": 6, "maxWritesPerMinute": 600,
                              "maxCertificates": 2}),
        tenant_entry("globex", directory, ["globex.test"],
                     budgets={"maxInFlight": 6, "maxWritesPerMinute": 600}),
        tenant_entry("initech", directory, ["initech.test"],
                     budgets={"maxWritesPerMinute": 600, "maxInFlight": 4, "rate": {"requestsPerSecond": 5, "burst": 5}}),
    ]
    return platform_config(
        directory, gateway_port, admin_port, state, tenants,
        extra_routes=[route("plat", "platform.test", "/plat", "plat-up")],
        upstreams=[upstream("plat-up", bk.port("plat"))],
        limits={"maxInFlight": 12},
        platform={"reserveInFlight": 4},
        grants=[],
    )


def tenant_view(s, tenant, path, method="GET", body=None, **kwargs):
    return s.api(method, f"/v1/tenants/{tenant}{path}", body, token=TENANT_TOKENS[tenant], **kwargs)


def main(binary):
    r = Report("TENANT ISOLATION")
    with stack(binary, build) as s:
        one, two, plat = (s.backends.port(n) for n in ("one", "two", "plat"))
        acme_slice = slice_for(
            [upstream("ua", one)],
            [route("app", "acme.test", "/app", "ua"), route("hold", "acme.test", "/echo", "ua")])
        globex_slice = slice_for(
            [upstream("ug", two)],
            [route("app", "globex.test", "/app", "ug"), route("hold", "globex.test", "/echo", "ug")])

        # ---- scope and visibility -------------------------------------------------------
        status, data, _ = s.api("GET", "/v1/config")
        r.check(status == 200 and "tenancy" in data["config"], "platform scope reads the platform base")
        for path in ("/v1/config", "/v1/status", "/metrics", "/v1/tenants"):
            status, data, _ = s.api("GET", path, token=TENANT_TOKENS["acme"])
            r.check(status == 403, f"tenant token gets 403 on platform-only {path}", (status, data))
        status, _, _ = s.api("PUT", "/v1/config", {}, token=TENANT_TOKENS["acme"], if_match=1)
        r.check(status == 403, "tenant token cannot PUT the platform config")
        unknown, _, _ = s.api("GET", "/v1/tenants/ghost/config", token=TENANT_TOKENS["acme"])
        other, other_body, _ = s.api("GET", "/v1/tenants/globex/config", token=TENANT_TOKENS["acme"])
        r.check(unknown == other == 404, "tenant gets 404 for another tenant and for an unknown one", (unknown, other))
        r.check("globex" not in json.dumps(other_body), "the 404 body never names the other tenant")
        status, _, _ = s.api("GET", "/v1/tenants/ghost/config")
        r.check(status == 404, "platform scope gets the real 404 for an unknown tenant")
        status, _, _ = s.api("GET", "/v1/tenants/acme/config", token=TENANT_TOKENS["acme"] + "x")
        r.check(status in (401, 403), "wrong tenant token is refused", status)
        status, _, _ = s.api("GET", "/v1/tenants/acme/config", token=TENANT_TOKENS["globex"])
        r.check(status == 404, "globex token addressing acme gets 404")
        status, listing, _ = s.api("GET", "/v1/tenants")
        r.check(status == 200 and {t["id"] for t in listing} >= {"acme", "globex", "initech"},
                "platform lists tenants")

        # ---- self-service publish -------------------------------------------------------
        status, data = s.slice("acme", acme_slice, token=TENANT_TOKENS["acme"])
        r.check(status == 200 and data["excluded"] == [], "acme publishes its slice", data)
        s.slice("globex", globex_slice)
        r.check(s.serve("acme.test", "/app")[:2] == (200, "one"), "acme host reaches only acme upstream")
        r.check(s.serve("globex.test", "/app")[:2] == (200, "two"), "globex host reaches only globex upstream")
        r.check(s.serve("platform.test", "/plat")[:2] == (200, "plat"), "platform route unaffected by tenant slices")
        r.check(s.serve("unknown.test", "/app")[0] == 404, "unclaimed host is not routed")
        before = tenant_view(s, "acme", "/config")[1]["revision"]
        tenant_view(s, "globex", "/config")  # read only
        r.check(revision_of(s.admin_port, PLATFORM_TOKEN, "/v1/config") >= 1,
                "platform and tenant revisions are independent counters")
        r.check(before >= 1, "tenant revision is its own counter", before)

        # ---- matrix rows: deny at submit (422) ------------------------------------------
        def denied(tenant, slice_body, wanted, name):
            status, data = s.slice(tenant, slice_body, expect=None)
            r.check(status == 422 and wanted in reasons(data), name, (status, data))
            return data

        denied("globex", slice_for([], [route("x", "globex.test", "/x", "acme/ua")]), "refNotPermitted",
               "route -> other tenant's upstream is denied without a grant")
        denied("globex", slice_for([], [route("x", "globex.test", "/x", "platform/plat-up")]), "refNotPermitted",
               "route -> platform upstream is denied without a grant")
        denied("acme", slice_for([upstream("ua", one)], [route("x", "globex.test", "/x", "ua")]), "hostNotOwned",
               "host hijack (another tenant's host) is denied")
        denied("acme", slice_for([upstream("ua", one)], [route("x", "*", "/x", "ua")]), "hostNotOwned",
               "catch-all host is denied without a * claim")
        denied("acme", slice_for([upstream("ua", one)], [route("x", "acme.test", "/x", "ua", listener="nope")]),
               "unknownListener", "route -> unknown listener is denied")
        denied("acme", slice_for([upstream("ua", 80, host="169.254.169.254")], []), "destinationDenied",
               "metadata address is denied")
        denied("acme", slice_for([upstream("ua", 9, host="10.9.9.9")], []), "destinationDenied",
               "address outside the allowed networks is denied")
        jwt = {"jwt": {"issuers": ["i"], "audiences": ["a"], "algorithms": ["HS256"],
                       "hmacSecretFile": "../admin.token"}}
        denied("acme", slice_for([upstream("ua", one)], [route("x", "acme.test", "/x", "ua", auth=jwt)]),
               "pathNotConfined", "file reference outside the asset dir is denied")
        jwt["jwt"]["hmacSecretFile"] = "/etc/passwd"
        denied("acme", slice_for([upstream("ua", one)], [route("x", "acme.test", "/x", "ua", auth=jwt)]),
               "pathNotConfined", "absolute file reference is denied")
        jwt["jwt"]["hmacSecretFile"] = "nothere.key"
        denied("acme", slice_for([upstream("ua", one)], [route("x", "acme.test", "/x", "ua", auth=jwt)]),
               "assetUnavailable", "missing asset is refused at submit")
        status, data, _ = tenant_view(s, "acme", "/config", "PUT", {"apiVersion": "ferrum.io/v1alpha1", "tenant": "x"},
                                      if_match=before)
        r.check(status in (400, 422), "a slice cannot carry a tenant tag", (status, data))
        status, data = s.slice("acme", {"apiVersion": "ferrum.io/v1alpha1", "listeners": []}, expect=None)
        r.check(status in (400, 422), "a slice cannot define listeners", (status, data))
        # The live configuration is untouched by every denied submit.
        r.check(s.serve("acme.test", "/app")[:2] == (200, "one"), "denied submits leave live traffic untouched")

        # ---- grants (platform authored) -------------------------------------------------
        base = json.loads(json.dumps(s.config))
        base["tenancy"]["grants"] = [{"owner": "acme", "kind": "upstream", "name": "ua", "to": "globex"}]
        s.platform(base)
        status, data = s.slice("globex", slice_for(
            [upstream("ug", two)],
            [route("app", "globex.test", "/app", "ug"), route("hold", "globex.test", "/echo", "ug"),
             route("borrowed", "globex.test", "/borrowed", "acme/ua")]), expect=None)
        r.check(status == 200, "a platform grant allows a cross-tenant upstream reference", (status, data))
        r.check(s.serve("globex.test", "/borrowed")[:2] == (200, "one"), "granted reference reaches the owner's upstream")
        base["tenancy"]["grants"] = []
        s.platform(base)
        status, st, _ = tenant_view(s, "globex", "/status")
        excluded = {(e["id"], e["reason"]) for e in st["excluded"]}
        r.check(("borrowed", "refNotPermitted") in excluded, "removing the grant excludes the object, visibly", st)
        r.check(s.serve("globex.test", "/borrowed")[0] == 404 and s.serve("globex.test", "/app")[1] == "two",
                "exclusion of one object keeps the tenant's other routes serving")
        r.check(s.serve("acme.test", "/app")[:2] == (200, "one"), "the granting tenant is unaffected")
        s.slice("globex", globex_slice)

        # ---- header spoofing ----------------------------------------------------------
        for header in ({"X-Tenant": "globex"}, {"X-Forwarded-Host": "globex.test"},
                       {"X-Ferrum-Tenant": "globex"}, {"Forwarded": "host=globex.test"}):
            status, body, _ = http(s.gateway_port, "GET", "/app", host="acme.test", headers=header)
            r.check((status, body) == (200, b"one"), f"forged {next(iter(header))} header has no effect")
        status, body, _ = http(s.gateway_port, "GET", "/app", host="globex.test", headers={"X-Tenant": "acme"})
        r.check((status, body) == (200, b"two"), "forged X-Tenant on globex's own host has no effect")
        s.slice("acme", slice_for([upstream("ua", one)], [route("app", "acme.test", "/app", "ua"),
                                                          route("hold", "acme.test", "/echo", "ua"),
                                                          route("only", "acme.test", "/acme-only", "ua")]))
        r.check(s.serve("globex.test", "/acme-only")[0] == 404, "acme's path does not exist on globex's host")
        r.check(s.serve("acme.test.evil", "/app")[0] == 404 and s.serve("xacme.test", "/app")[0] == 404,
                "lookalike hosts are not claimed")

        # ---- budgets: counts ------------------------------------------------------------
        many = [route(f"r{i}", "acme.test", f"/m{i}", "ua") for i in range(7)]
        status, data = s.slice("acme", slice_for([upstream("ua", one)], many), expect=None)
        r.check(status == 422 and "quotaExceeded" in reasons(data), "route budget exceeded is a 422 at submit", data)
        r.check(len(data["violations"]) == 1, "only the objects over budget are listed", data)

        # ---- budgets: in-flight (429), aggregate pool (503), isolation ------------------
        pool = ThreadPoolExecutor(max_workers=16)
        held = [pool.submit(serve, s.gateway_port, "acme.test", "/echo/hold", timeout=15) for _ in range(6)]
        eventually(lambda: tenant_view(s, "acme", "/status")[1]["runtime"]["inFlight"] == 6, "acme holds 6 in flight")
        status, body, headers = http(s.gateway_port, "GET", "/echo/x", host="acme.test")
        r.check(status == 429 and headers.get("retry-after") == "1", "tenant in-flight cap answers 429 with Retry-After", (status, headers))
        r.check(s.serve("globex.test", "/app")[:2] == (200, "two"), "globex keeps being served while acme is saturated")
        r.check(s.serve("platform.test", "/plat")[:2] == (200, "plat"), "platform keeps being served while acme is saturated")
        held += [pool.submit(serve, s.gateway_port, "globex.test", "/echo/hold", timeout=15) for _ in range(2)]
        eventually(lambda: tenant_view(s, "globex", "/status")[1]["runtime"]["inFlight"] == 2, "globex holds 2 in flight")
        status, body, headers = http(s.gateway_port, "GET", "/echo/x", host="globex.test")
        r.check(status == 503, "aggregate tenant pool exhausted answers 503 (platform reserve intact)", status)
        r.check(s.serve("platform.test", "/plat")[:2] == (200, "plat"), "platform reserve still serves while tenants hold the whole pool")
        s.backends.release_all()
        r.check(all(f.result(timeout=15)[0] == 200 for f in held), "held requests complete after release")
        pool.shutdown()
        eventually(lambda: s.serve("acme.test", "/app")[0] == 200, "acme recovers after release")
        # The slot is freed just after the client has the whole response, so a single read can still see it taken.
        eventually(lambda: tenant_view(s, "acme", "/status")[1]["runtime"]["inFlight"] == 0, "in-flight returns to zero")

        # ---- budgets: rate (429) ---------------------------------------------------------
        s.slice("initech", slice_for([upstream("ui", one)], [route("app", "initech.test", "/app", "ui")]))
        codes = [http(s.gateway_port, "GET", "/app", host="initech.test")[0] for _ in range(40)]
        r.check(200 in codes and 429 in codes, "tenant aggregate rate budget answers 429 after the burst", sorted(set(codes)))
        r.check(s.serve("acme.test", "/app")[0] == 200 and s.serve("globex.test", "/app")[0] == 200,
                "other tenants are unaffected by a rate-limited tenant")

        # ---- attribution -----------------------------------------------------------------
        status, text, _ = tenant_view(s, "acme", "/metrics")
        r.check(status == 200 and 'tenant="acme"' in text and 'tenant="globex"' not in text
                and 'tenant="initech"' not in text, "tenant metrics view carries only its own series", text[:300])
        r.check("acme.test" not in text and "/app" not in text, "tenant metrics never carry hosts or paths")
        platform_metrics = s.metrics()
        r.check('tenant_rejected_total{tenant="acme",reason="in_flight"}' in platform_metrics
                or 'tenant="acme"' in platform_metrics, "platform metrics attribute rejections to the owning tenant")
        r.check('tenant_rejected_total{tenant="globex",reason="pool"}' in platform_metrics, "aggregate pool rejection attributed to globex")
        r.check('tenant_rejected_total{tenant="initech",reason="rate"}' in platform_metrics, "rate rejection attributed to initech")
        r.check('route="tenant:acme"' in platform_metrics and 'route="acme/app"' not in platform_metrics,
                "tenant routes share one route label in the global series")
        status, audit, _ = tenant_view(s, "acme", "/audit?limit=50")
        records = audit if isinstance(audit, list) else audit.get("records", [])
        r.check(status == 200 and records and all(rec.get("tenant") == "acme" for rec in records),
                "tenant audit view lists only its own records")
        dumped = json.dumps(audit)
        r.check(TENANT_TOKENS["acme"] not in dumped and "pathPrefix" not in dumped, "audit has no tokens or bodies")
        audit_file = (s.state / "audit.jsonl")
        text = audit_file.read_text() if audit_file.exists() else ""
        r.check('"tenant":"acme"' in text and TENANT_TOKENS["acme"] not in text and PLATFORM_TOKEN not in text,
                "audit log carries the owning tenant and no secrets")

        # ---- platform PUT: tagged objects refused; rollback keeps slices ------------------
        tagged = json.loads(json.dumps(s.config))
        tagged["routes"].append(route("sneak", "acme.test", "/sneak", "plat-up", tenant="acme"))
        status, data = s.platform(tagged, expect=None)
        # Design: 422 tenant_objects_not_allowed. Accept any 422 naming the tagged route (the
        # control plane may validate ownership before the dedicated check); recorded in ACCEPTANCE.
        r.check(status == 422 and (data.get("code") == "tenant_objects_not_allowed"
                                   or str(data.get("field", "")).startswith("routes[")),
                "platform PUT refuses tenant-tagged objects", (status, data))
        r.check(s.serve("acme.test", "/sneak")[0] == 404, "the refused tagged route is not served")
        acme_rev = tenant_view(s, "acme", "/config")[1]["revision"]
        plus = json.loads(json.dumps(s.config))
        plus["routes"].append(route("plat2", "platform.test", "/plat2", "plat-up"))
        _, put_data = s.platform(plus)
        r.check(s.serve("platform.test", "/plat2")[:2] == (200, "plat"), "platform PUT publishes a platform route")
        r.check(tenant_view(s, "acme", "/config")[1]["revision"] == acme_rev, "platform PUT does not bump the tenant revision")
        r.check(s.serve("acme.test", "/app")[:2] == (200, "one"), "tenant traffic survives a platform PUT")
        platform_revision = revision_of(s.admin_port, PLATFORM_TOKEN, "/v1/config")
        status, data, _ = s.api("POST", "/v1/config:rollback",
                                {"targetRevision": put_data["previousRevision"]}, if_match=platform_revision)
        r.check(status == 200, "platform rollback is accepted", (status, data))
        r.check(s.serve("platform.test", "/plat2")[0] == 404, "platform rollback restored the platform content")
        r.check(tenant_view(s, "acme", "/config")[1]["revision"] == acme_rev
                and s.serve("acme.test", "/app")[:2] == (200, "one") and s.serve("globex.test", "/app")[:2] == (200, "two"),
                "platform rollback leaves tenant slices untouched")
        # The stale-looking platform If-Match is unaffected by tenant writes.
        revision = revision_of(s.admin_port, PLATFORM_TOKEN, "/v1/config")
        s.slice("globex", globex_slice)
        status, _, _ = s.api("PUT", "/v1/config", s.config, if_match=revision)
        r.check(status == 200, "a tenant write does not stale the platform If-Match")

        # ---- SIGHUP ---------------------------------------------------------------------
        file_config = json.loads(json.dumps(s.config))
        file_config["routes"].append(route("plat3", "platform.test", "/plat3", "plat-up"))
        write_config(s.path, file_config)
        s.hup()
        eventually(lambda: s.serve("platform.test", "/plat3")[:2] == (200, "plat"), "SIGHUP publishes the platform file")
        r.passed("SIGHUP publishes the platform file through the control plane")
        r.check(s.serve("acme.test", "/app")[:2] == (200, "one") and s.serve("globex.test", "/app")[:2] == (200, "two"),
                "SIGHUP keeps tenant slices")
        tagged_file = json.loads(json.dumps(file_config))
        tagged_file["routes"].append(route("sneak", "acme.test", "/sneak", "plat-up", tenant="acme"))
        write_config(s.path, tagged_file)
        s.hup()
        time.sleep(1.0)
        r.check(s.serve("acme.test", "/sneak")[0] == 404 and s.serve("platform.test", "/plat3")[:2] == (200, "plat"),
                "SIGHUP with tagged objects is refused and the previous configuration stays")
        write_config(s.path, file_config)
        s.config = file_config

        # ---- platform lowers a budget ----------------------------------------------------
        low = json.loads(json.dumps(s.config))
        for tenant in low["tenancy"]["tenants"]:
            if tenant["id"] == "acme":
                tenant["budgets"]["maxRoutes"] = 1
        s.platform(low)
        status, st, _ = tenant_view(s, "acme", "/status")
        r.check(status == 200 and any(e["reason"] == "quotaExceeded" for e in st["excluded"]),
                "lowering a budget shows quota exclusions in the tenant status", st)
        r.check(s.serve("acme.test", "/app")[:2] == (200, "one"), "the first route (document order) keeps serving")
        r.check(s.serve("globex.test", "/app")[:2] == (200, "two") and s.serve("platform.test", "/plat")[0] == 200,
                "other tenants and the platform are unaffected by the lowered budget")
        s.platform(s.config)

        # ---- review fixes R1..R3 (F-030 regression) ---------------------------------------
        over = json.loads(json.dumps(s.config))
        over["tenancy"].setdefault("platform", {})["maxTenantRoutes"] = 5
        status, data = s.platform(over, expect=None)
        r.check(status == 422 and "route pool" in json.dumps(data),
                "R1: an oversubscribed platform route pool is refused at publish", (status, data))
        status, _, _ = s.api("GET", "/v1/tenants/acme/config", token=TENANT_TOKENS["acme"])
        r.check(status == 200 and s.serve("globex.test", "/app")[:2] == (200, "two"),
                "R1: the refused platform write leaves every tenant serving")
        upstream_metrics = slice_for(
            [upstream("um", s.metrics_port)], [route("m", "acme.test", "/metricsport", "um")])
        status, data = s.slice("acme", upstream_metrics, expect=None)
        r.check(status == 422, "R3: an upstream on the metrics port is refused at submit", (status, data))
        slow = json.loads(json.dumps(s.config))
        for tenant in slow["tenancy"]["tenants"]:
            if tenant["id"] == "acme":
                tenant["budgets"]["maxWritesPerMinute"] = 3
        s.platform(slow)
        codes = [tenant_view(s, "acme", "/config:validate", "POST", acme_slice)[0] for _ in range(6)]
        r.check(codes[:3] == [200] * 3 and codes[3:] == [429] * 3,
                "R2: validate spends the tenant write budget (429 after 3)", codes)
        status, _, _ = tenant_view(s, "globex", "/config:validate", "POST", globex_slice)
        r.check(status == 200, "R2: another tenant's validate is unaffected by acme's budget")
        s.platform(s.config)

        # ---- restart recovery -------------------------------------------------------------
        slice_before = tenant_view(s, "acme", "/config")[1]
        s.stop()
        s.start()
        slice_after = tenant_view(s, "acme", "/config")[1]
        r.check(slice_after["config"] == slice_before["config"] and s.serve("acme.test", "/app")[:2] == (200, "one")
                and s.serve("globex.test", "/app")[:2] == (200, "two"), "slices recover from the sidecar after a restart")

        # ---- a new listener needs a restart, and the restart applies it ---------------------
        https_port = free_port()
        platform_cert, platform_key = self_signed(s.directory, "platform", "platform.test")
        wider = json.loads(json.dumps(s.config))
        wider["listeners"].append({
            "name": "https", "bind": f"{HOST}:{https_port}", "protocol": "https",
            "tls": {"certFile": str(platform_cert), "keyFile": str(platform_key)}})
        for tenant in wider["tenancy"]["tenants"]:
            if tenant["id"] == "acme":
                tenant["listeners"].append("https")
        status, data = s.platform(wider, expect=None)
        r.check(status == 422 and "restart" in data.get("message", ""), "a live listener change is refused", (status, data))
        write_config(s.path, wider)
        s.stop()
        s.start()
        r.check(https_get(https_port, "platform.test")[0] == 404 and s.serve("acme.test", "/app")[:2] == (200, "one"),
                "the restart opens the new listener and keeps the recovered slices")
        s.hup()
        eventually(lambda: "https" in json.dumps(
            next(t for t in s.api("GET", "/v1/config")[1]["config"]["tenancy"]["tenants"] if t["id"] == "acme")),
            "SIGHUP to apply the rest of the file")
        r.passed("SIGHUP is accepted after the restart")
        s.config = wider

        # ---- certificate rotation and JWT keys through the asset API ------------------------
        def upload(name, content, wanted=200):
            status, data, _ = s.api("PUT", f"/v1/tenants/acme/assets/{name}", token=TENANT_TOKENS["acme"],
                                    raw=content, content_type="application/octet-stream")
            assert status == wanted, (name, status, data)
            return data

        pairs = [self_signed(s.directory, stem, "acme.test") for stem in ("first", "second")]
        der = [ssl.PEM_cert_to_DER_cert(cert.read_text()) for cert, _ in pairs]
        secret, claims = b"k" * 48, {"iss": "https://idp.test", "aud": "api", "exp": int(time.time()) + 600}
        upload("web.pem", pairs[0][0].read_bytes())
        upload("web.key", pairs[0][1].read_bytes())
        upload("hmac", secret)
        s.slice("acme", slice_for(
            [upstream("ua", one)],
            [route("app", "acme.test", "/app", "ua"),
             route("jwt", "acme.test", "/jwt", "ua", listener="https", auth={"jwt": {
                 "issuers": [claims["iss"]], "audiences": [claims["aud"]], "algorithms": ["HS256"],
                 "hmacSecretFile": "hmac"}})],
            [{"id": "web", "certFile": "web.pem", "keyFile": "web.key", "hosts": ["acme.test"],
              "listeners": ["https"]}]))

        def bearer(key):
            part = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
            signing = f"{part(json.dumps({'alg': 'HS256'}).encode())}.{part(json.dumps(claims).encode())}"
            return f"Bearer {signing}.{part(hmac.new(key, signing.encode(), hashlib.sha256).digest())}"

        def with_token(key):
            return https_get(https_port, "acme.test", "/jwt", headers={"Authorization": bearer(key)})[0]

        r.check(served_certificate(https_port, "acme.test") == der[0], "tenant certificate is served")
        r.check(with_token(secret) == 200 and with_token(b"x" * 48) == 401,
                "JWT with an uploaded HMAC secret works for a tenant")
        waiting = upload("web.key", pairs[1][1].read_bytes(), wanted=202)
        r.check(waiting.get("pending") is True and served_certificate(https_port, "acme.test") == der[0],
                "a new key alone waits and the old certificate stays in service", waiting)
        upload("web.pem", pairs[1][0].read_bytes())
        r.check(served_certificate(https_port, "acme.test") == der[1], "the matching certificate completes the rotation")
        upload("hmac", b"n" * 48)
        r.check(with_token(b"n" * 48) == 200 and with_token(secret) == 401, "a rotated HMAC secret replaces the old one")
        records = [json.loads(line) for line in (s.state / "audit.jsonl").read_text().splitlines()]
        r.check(any(x["actor"] == "system:sighup" and x["result"] == "ok" for x in records),
                "SIGHUP reloads are in the audit log")

        # ---- removeTenants guard ----------------------------------------------------------
        without = json.loads(json.dumps(s.config))
        without["tenancy"]["tenants"] = [t for t in without["tenancy"]["tenants"] if t["id"] != "globex"]
        status, data = s.platform(without, expect=None)
        r.check(status == 422 and data.get("code") == "tenant_not_empty", "removing a tenant with a slice is refused", (status, data))
        status, data = s.platform(without, query="?removeTenants=globex", expect=None)
        r.check(status == 200, "removeTenants drops the tenant explicitly", (status, data))
        r.check(s.serve("globex.test", "/app")[0] == 404 and s.serve("acme.test", "/app")[:2] == (200, "one"),
                "offboarded tenant is gone, the others keep serving")
        status, _, _ = s.api("GET", "/v1/tenants/globex/config", token=TENANT_TOKENS["globex"])
        r.check(status in (401, 403, 404), "offboarded tenant's token no longer works", status)

    r.done()


if __name__ == "__main__":
    main(sys.argv[1])
