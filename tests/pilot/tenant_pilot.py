"""Multi-tenancy pilot (F-030, design section 11 "Pilot" row): one shared gateway, three tenants.

Steps (one PASS line each, final table at the end): onboard acme/globex/initech, self-service
publish, hostile tenant matrix, noisy neighbour at 10x budget while victims keep latency and
error-free service, platform lowers a budget, tenant rollback, offboarding with removeTenants.
Self-contained: free ports, temporary directories, backends in-process, nothing left running.

Usage: python3 -B tests/pilot/tenant_pilot.py target/debug/ferrum
"""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import statistics
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "integration"))

from tenant_common import (  # noqa: E402
    PLATFORM_TOKEN, TENANT_TOKENS, Report, api, eventually, http, platform_config, reasons,
    revision_of, route, slice_for, stack, tenant_entry, upstream, write_secret,
)

NOISY_RATE = 100          # acme's aggregate budget (requests per second, burst equal)
NOISY_FACTOR = 10         # offered load relative to the budget
LOAD_SECONDS = 4
VICTIM_PROBES = 150
TABLE = []


def record(step, outcome, evidence):
    TABLE.append((step, outcome, evidence))


def build(directory, bk, gateway_port, admin_port, state):
    acme = tenant_entry("acme", directory, ["acme.test", "*.acme.test"],
                        budgets={"maxRoutes": 10, "maxWritesPerMinute": 600,
                                 "rate": {"requestsPerSecond": NOISY_RATE, "burst": NOISY_RATE}})
    config = platform_config(
        directory, gateway_port, admin_port, state, [acme],
        extra_routes=[route("plat", "platform.test", "/plat", "plat-up")],
        upstreams=[upstream("plat-up", bk.port("plat"))],
        limits={"maxInFlight": 400}, platform={"reserveInFlight": 100})
    return config


def percentile(values, q):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * q))]


def timed(port, host, path):
    start = time.perf_counter()
    status, body, _ = http(port, "GET", path, host=host, timeout=5)
    return status, (time.perf_counter() - start) * 1000.0


def main(binary):
    r = Report("TENANT PILOT")
    with stack(binary, build, names=("one", "two", "three", "plat")) as s:
        ports = {n: s.backends.port(n) for n in ("one", "two", "three", "plat")}

        # 1. Onboard: the platform adds globex and initech to the running gateway.
        base = json.loads(json.dumps(s.config))
        import tempfile
        extra = Path(tempfile.mkdtemp(prefix="pilot-tokens-", dir=s.directory))
        base["tenancy"]["tenants"] += [
            tenant_entry("globex", extra, ["globex.test"], budgets={"maxWritesPerMinute": 600}),
            tenant_entry("initech", extra, ["initech.test"], budgets={"maxWritesPerMinute": 600}),
        ]
        s.platform(base)
        s.config = base
        # Token hot reload: the new tenants' own credentials work immediately, no restart.
        status, _, _ = s.api("GET", "/v1/tenants/globex/config", token=TENANT_TOKENS["globex"])
        r.check(status == 200, "1 onboard: a new tenant's own token works at once (hot reload, no restart)", status)
        status, _, _ = s.api("GET", "/v1/tenants/initech/config", token=TENANT_TOKENS["initech"])
        r.check(status == 200, "1 onboard: the second new tenant's token works at once", status)
        # Rotation: rewrite globex's token file; the old token dies, the new one works.
        rotated = "G" * 52
        write_secret(extra / "globex.token", rotated)
        status, _, _ = s.api("GET", "/v1/tenants/globex/config", token=TENANT_TOKENS["globex"])
        r.check(status == 403, "1 onboard: after a token file rotation the old token is rejected", status)
        status, _, _ = s.api("GET", "/v1/tenants/globex/config", token=rotated)
        r.check(status == 200, "1 onboard: after a token file rotation the new token works", status)
        write_secret(extra / "globex.token", TENANT_TOKENS["globex"])
        status, _, _ = s.api("GET", "/v1/tenants/globex/config", token=TENANT_TOKENS["globex"])
        r.check(status == 200, "1 onboard: the token file is restored (later steps use the original token)", status)
        status, listing, _ = s.api("GET", "/v1/tenants")
        r.check(status == 200 and {t["id"] for t in listing} == {"acme", "globex", "initech"},
                "1 onboard: platform adds globex and initech to the running gateway")
        record("1 onboard", "PASS", "tenants added live; their tokens work at once and follow file rotation")

        # 2. Self-service publish with tenant credentials only.
        slices = {
            "acme": slice_for([upstream("app", ports["one"])], [route("web", "acme.test", "/", "app")]),
            "globex": slice_for([upstream("app", ports["two"])], [route("web", "globex.test", "/", "app")]),
            "initech": slice_for([upstream("app", ports["three"])], [route("web", "initech.test", "/", "app")]),
        }
        revisions = {}
        for tenant, body in slices.items():
            status, data = s.slice(tenant, body, token=TENANT_TOKENS[tenant])
            revisions[tenant] = data["tenantRevision"]
        names = {"acme": "one", "globex": "two", "initech": "three"}
        ok = all(s.serve(f"{t}.test", "/x")[:2] == (200, names[t]) for t in names)
        r.check(ok and s.serve("platform.test", "/plat")[:2] == (200, "plat"),
                "2 self-service: each tenant publishes with its own token and is served from its own upstream")
        record("2 self-service publish", "PASS", f"tenant revisions {revisions}")

        # 3. Hostile tenant matrix (the section 5.1 rows reachable on this deployment).
        hostile = [
            ("cross-tenant upstream", "globex", slice_for([], [route("x", "globex.test", "/x", "acme/app")]), "refNotPermitted"),
            ("platform upstream", "globex", slice_for([], [route("x", "globex.test", "/x", "platform/plat-up")]), "refNotPermitted"),
            ("host hijack", "initech", slice_for([upstream("u", ports["three"])], [route("x", "acme.test", "/x", "u")]), "hostNotOwned"),
            ("wildcard hijack", "initech", slice_for([upstream("u", ports["three"])], [route("x", "*.acme.test", "/x", "u")]), "hostNotOwned"),
            ("unknown listener", "globex", slice_for([upstream("u", ports["two"])], [route("x", "globex.test", "/x", "u", listener="internal")]), "unknownListener"),
            ("metadata endpoint", "globex", slice_for([upstream("u", 80, host="169.254.169.254")], []), "destinationDenied"),
            ("internal network", "initech", slice_for([upstream("u", 8080, host="10.0.0.5")], []), "destinationDenied"),
            ("asset traversal", "globex", slice_for([upstream("u", ports["two"])], [route("x", "globex.test", "/x", "u", auth={"jwt": {
                "issuers": ["i"], "audiences": ["a"], "algorithms": ["HS256"], "hmacSecretFile": "../../admin.token"}})]), "pathNotConfined"),
        ]
        for name, tenant, body, wanted in hostile:
            status, data = s.slice(tenant, body, expect=None)
            r.check(status == 422 and wanted in reasons(data), f"3 hostile: {name} denied ({wanted})", (status, data))
        for path in ("/v1/config", "/v1/status", "/metrics", "/v1/tenants"):
            r.check(s.api("GET", path, token=TENANT_TOKENS["globex"])[0] == 403, f"3 hostile: tenant token on {path} is 403")
        r.check(s.api("GET", "/v1/tenants/acme/config", token=TENANT_TOKENS["globex"])[0] == 404
                == s.api("GET", "/v1/tenants/ghost/config", token=TENANT_TOKENS["globex"])[0],
                "3 hostile: another tenant and an unknown tenant are both 404")
        r.check(http(s.gateway_port, "GET", "/x", host="acme.test", headers={"X-Tenant": "globex"})[1] == b"one",
                "3 hostile: forged X-Tenant header has no effect")
        r.check(all(s.serve(f"{t}.test", "/x")[:2] == (200, names[t]) for t in names),
                "3 hostile: live traffic is unchanged by every denied submit")
        record("3 hostile tenant matrix", "PASS", f"{len(hostile)} submit denials + admin visibility + header spoof")

        # 4. Noisy neighbour: acme offers NOISY_FACTOR x its rate budget; the others are measured.
        def victims():
            out = []
            for index in range(VICTIM_PROBES):
                tenant = ("globex", "initech", "platform")[index % 3]
                path = "/plat" if tenant == "platform" else "/x"
                out.append(timed(s.gateway_port, f"{tenant}.test", path))
                time.sleep(0.01)
            return out

        baseline = victims()
        base_p99 = percentile([ms for _, ms in baseline], 0.99)
        stop_at = time.monotonic() + LOAD_SECONDS
        offered = [0, 0, 0]

        def hammer():
            while time.monotonic() < stop_at:
                try:
                    status, _ = timed(s.gateway_port, "acme.test", "/x")
                except OSError:
                    offered[2] += 1
                    continue
                offered[0] += 1
                offered[1] += status == 429

        with ThreadPoolExecutor(max_workers=24) as pool:
            noisy = [pool.submit(hammer) for _ in range(16)]
            time.sleep(0.5)
            loaded = victims()
            for future in noisy:
                future.result(timeout=20)
        elapsed = LOAD_SECONDS
        offered_rps = offered[0] / elapsed
        p99 = percentile([ms for _, ms in loaded], 0.99)
        errors = [status for status, _ in loaded if status != 200]
        r.check(offered_rps >= NOISY_RATE * 2 and offered[1] > 0,
                "4 noisy neighbour: acme exceeds its budget and is rejected with 429",
                (offered_rps, offered[1]))
        r.check(not errors, "4 noisy neighbour: other tenants and the platform see 0 errors", errors[:5])
        r.check(p99 < max(250.0, base_p99 * 10), "4 noisy neighbour: victim p99 stays bounded",
                (p99, base_p99))
        record("4 noisy neighbour", "PASS",
               f"acme offered {offered_rps:.0f} rps vs budget {NOISY_RATE} ({offered[1]} x 429); "
               f"victims {len(loaded)} reqs, 0 errors, p99 {p99:.1f} ms (baseline {base_p99:.1f} ms), "
               f"median {statistics.median(ms for _, ms in loaded):.1f} ms")

        # 5. Platform lowers a budget: exclusion visible, others unaffected.
        s.slice("acme", slice_for([upstream("app", ports["one"])], [
            route("web", "acme.test", "/web", "app"), route("a", "acme.test", "/a", "app"),
            route("b", "acme.test", "/b", "app")]))
        low = json.loads(json.dumps(s.config))
        low["tenancy"]["tenants"][0]["budgets"]["maxRoutes"] = 1
        s.platform(low)
        status, st, _ = s.api("GET", "/v1/tenants/acme/status", token=TENANT_TOKENS["acme"])
        excluded = {e["id"] for e in st["excluded"] if e["reason"] == "quotaExceeded"}
        r.check(excluded == {"a", "b"}, "5 budget lowered: excluded objects are visible to the tenant", st["excluded"])
        r.check(s.serve("acme.test", "/web")[:2] == (200, "one") and s.serve("acme.test", "/a")[0] == 404,
                "5 budget lowered: the first route in document order keeps serving")
        r.check(all(s.serve(f"{t}.test", "/x")[:2] == (200, names[t]) for t in ("globex", "initech")),
                "5 budget lowered: other tenants are unaffected")
        s.platform(s.config)
        eventually(lambda: s.serve("acme.test", "/a")[0] == 200, "excluded routes return after the budget is restored")
        r.passed("5 budget lowered: excluded routes return after the budget is restored")
        record("5 platform lowers a budget", "PASS", f"excluded {sorted(excluded)}, recovered after restore")

        # 6. Tenant rollback: new revision with the old content.
        before = revision_of(s.admin_port, TENANT_TOKENS["globex"], "/v1/tenants/globex/config")
        s.slice("globex", slice_for([upstream("app", ports["two"]), upstream("app2", ports["three"])], [
            route("web", "globex.test", "/", "app"), route("v2", "globex.test", "/v2", "app2")]))
        r.check(s.serve("globex.test", "/v2")[:2] == (200, "three"), "6 rollback: the v2 route is live")
        current = revision_of(s.admin_port, TENANT_TOKENS["globex"], "/v1/tenants/globex/config")
        status, data, _ = s.api("POST", "/v1/tenants/globex/config:rollback", {"targetRevision": before},
                                token=TENANT_TOKENS["globex"], if_match=current)
        r.check(status == 200 and data["tenantRevision"] == current + 1, "6 rollback: rollback becomes a new tenant revision", (status, data))
        r.check(s.serve("globex.test", "/v2")[:2] == (200, "two") and s.serve("globex.test", "/x")[:2] == (200, "two"),
                "6 rollback: the previous slice is live again")
        r.check(s.serve("acme.test", "/web")[:2] == (200, "one"), "6 rollback: other tenants untouched")
        record("6 tenant rollback", "PASS", f"revision {before} -> {current} -> {current + 1}")

        # 7. Offboard initech.
        without = json.loads(json.dumps(s.config))
        without["tenancy"]["tenants"] = [t for t in without["tenancy"]["tenants"] if t["id"] != "initech"]
        status, data = s.platform(without, expect=None)
        r.check(status == 422 and data.get("code") == "tenant_not_empty", "7 offboard: removal without the explicit flag is refused")
        status, data = s.platform(without, query="?removeTenants=initech", expect=None)
        r.check(status == 200, "7 offboard: removeTenants drops initech", (status, data))
        r.check(s.serve("initech.test", "/x")[0] == 404 and s.serve("acme.test", "/web")[:2] == (200, "one")
                and s.serve("globex.test", "/x")[:2] == (200, "two") and s.serve("platform.test", "/plat")[0] == 200,
                "7 offboard: initech is gone, everyone else keeps serving")
        r.check(s.api("GET", "/v1/tenants/initech/config", token=TENANT_TOKENS["initech"])[0] == 403,
                "7 offboard: initech's token stops working immediately (403)")
        record("7 offboarding", "PASS", "removeTenants guard + removal, others unaffected")

    width = max(len(row[0]) for row in TABLE)
    print()
    print(f"{'step'.ljust(width)}  result  evidence")
    for step, outcome, evidence in TABLE:
        print(f"{step.ljust(width)}  {outcome}    {evidence}")
    r.done()


if __name__ == "__main__":
    main(sys.argv[1])
