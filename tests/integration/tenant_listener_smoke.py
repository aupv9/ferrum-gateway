"""Tenant-wide connection caps on dedicated listeners, on the real binary (FR-17, F-029).

Tenant acme owns two dedicated listeners (`ded-a`, `ded-b`, each capped at 3) and a tenant-wide
budget of 4 (`tenancy.tenants[].budgets.maxConnections`). Tenant globex owns `ded-g` and the
platform has the shared `http` listener. Idle and active (held) connections prove: (a) the
per-listener cap, (b) the tenant budget counted across both listeners, (c) other tenants and the
platform are unaffected, (d) closing connections frees the budget, (e) metrics show the counts,
(f) a reload (SIGHUP and admin PUT) that changes a listener cap or the tenant budget is refused
as restart-required and the old caps stay in force.

Usage: python3 -B tests/integration/tenant_listener_smoke.py target/debug/ferrum
"""

from concurrent.futures import ThreadPoolExecutor
import copy
import sys
import time

from tenant_common import (
    HOST, Report, admitted, close_all, eventually, fetch_metrics, free_port, http, metric_value,
    open_idle, platform_config, route, slice_for, stack, tenant_entry, upstream, write_config,
)

LISTENER_CAP = 3
TENANT_CAP = 4


def build(directory, bk, gateway_port, admin_port, state):
    ports = {name: free_port() for name in ("ded-a", "ded-b", "ded-g")}
    listeners = [
        {"name": "http", "bind": f"{HOST}:{gateway_port}", "protocol": "http"},
        {"name": "ded-a", "bind": f"{HOST}:{ports['ded-a']}", "protocol": "http",
         "tenant": "acme", "maxConnections": LISTENER_CAP},
        {"name": "ded-b", "bind": f"{HOST}:{ports['ded-b']}", "protocol": "http",
         "tenant": "acme", "maxConnections": LISTENER_CAP},
        {"name": "ded-g", "bind": f"{HOST}:{ports['ded-g']}", "protocol": "http",
         "tenant": "globex", "maxConnections": 2},
    ]
    tenants = [
        tenant_entry("acme", directory, ["acme.test"], listeners=("ded-a", "ded-b"),
                     budgets={"maxConnections": TENANT_CAP, "maxWritesPerMinute": 600}),
        tenant_entry("globex", directory, ["globex.test"], listeners=("ded-g",),
                     budgets={"maxWritesPerMinute": 600}),
    ]
    config = platform_config(
        directory, gateway_port, admin_port, state, tenants,
        extra_routes=[route("plat", "platform.test", "/echo", "plat-up")],
        upstreams=[upstream("plat-up", bk.port("plat"))],
        listeners=listeners,
    )
    config["_ports"] = ports  # stripped before use, see main()
    return config


def held(metrics, listener):
    return metric_value(metrics, "tenant_listener_connections", listener=listener)


def tenant_held(metrics, tenant="acme"):
    return metric_value(metrics, "tenant_connections", tenant=tenant)


def main(binary):
    r = Report("TENANT LISTENER")
    with stack(binary, build_clean) as s:
        ports = PORTS
        a, b, g, shared = ports["ded-a"], ports["ded-b"], ports["ded-g"], s.gateway_port
        one, two = s.backends.port("one"), s.backends.port("two")
        s.slice("acme", slice_for(
            [upstream("ua", one)],
            [route("ra", "acme.test", "/echo", "ua", listener="ded-a"),
             route("rb", "acme.test", "/echo", "ua", listener="ded-b")]))
        s.slice("globex", slice_for(
            [upstream("ug", two)],
            [route("rg", "globex.test", "/echo", "ug", listener="ded-g")]))
        eventually(lambda: admitted(a, "acme.test") and admitted(b, "acme.test")
                   and admitted(g, "globex.test") and admitted(shared, "platform.test"),
                   "every listener serves")
        r.passed("two dedicated listeners of one tenant, another tenant and a shared listener all serve")

        def m():
            return fetch_metrics(s.metrics_port)

        eventually(lambda: tenant_held(m()) == 0, "baseline releases")
        base = m()
        r.check(metric_value(base, "tenant_connection_limit", tenant="acme") == TENANT_CAP,
                "metrics expose the tenant-wide limit")
        r.check(metric_value(base, "tenant_listener_connection_limit", listener="ded-a") == LISTENER_CAP
                and metric_value(base, "tenant_listener_connection_limit", listener="ded-b") == LISTENER_CAP,
                "metrics expose the per-listener limits")
        r.check(metric_value(base, "tenant_connection_limit", tenant="globex") is None,
                "a tenant without a budget has no tenant-wide series")

        # ---- (a) per-listener cap with idle and active connections ----------------------------
        pool = ThreadPoolExecutor(max_workers=4)
        holds = [pool.submit(http, a, "GET", "/echo/hold", host="acme.test", timeout=20)
                 for _ in range(2)]
        eventually(lambda: held(m(), "ded-a") == 2, "two active (held) requests on ded-a")
        idle_a = open_idle(a, 1)
        eventually(lambda: held(m(), "ded-a") == LISTENER_CAP, "idle + active fill ded-a")
        r.check(not admitted(a, "acme.test"), "ded-a refuses a connection beyond its own cap")
        mid = m()
        r.check(metric_value(mid, "tenant_listener_connections_rejected_cap_total", listener="ded-a") >= 1,
                "the refusal is counted as a listener cap rejection")
        r.check(tenant_held(mid) == LISTENER_CAP, "tenant-wide gauge counts ded-a connections")

        # ---- (b) tenant-wide cap across both listeners ------------------------------------------
        idle_b = open_idle(b, 1)
        eventually(lambda: tenant_held(m()) == TENANT_CAP, "tenant budget fully used (3 on a + 1 on b)")
        r.check(held(m(), "ded-b") == 1, "ded-b holds one connection")
        r.check(not admitted(b, "acme.test"),
                "ded-b refuses although its own cap (3) is not reached: the tenant budget (4) is")
        full = m()
        r.check(metric_value(full, "tenant_connections_rejected_total", tenant="acme") >= 1,
                "the refusal is counted against the tenant budget")
        r.check(metric_value(full, "tenant_listener_connections_rejected_cap_total", listener="ded-b") == 0,
                "ded-b's own cap did not refuse anything")
        r.check(not admitted(a, "acme.test"), "ded-a stays refused too")

        # ---- (c) other tenant and platform unaffected -------------------------------------------
        r.check(admitted(g, "globex.test"), "another tenant's dedicated listener still serves")
        r.check(admitted(shared, "platform.test"), "the shared platform listener still serves")
        idle_g = open_idle(g, 2)
        eventually(lambda: held(m(), "ded-g") == 2, "globex fills its own cap")
        r.check(not admitted(g, "globex.test") and tenant_held(m()) == TENANT_CAP
                and metric_value(m(), "tenant_listener_connection_limit", listener="ded-g") == 2,
                "globex's cap is its own and does not touch acme's budget")
        r.check(admitted(shared, "platform.test") and tenant_held(m()) == TENANT_CAP,
                "platform listener still serves with every tenant saturated")
        close_all(idle_g)

        # ---- (f) a reload cannot change a cap -----------------------------------------------------
        def canary_served():
            return http(shared, "GET", "/canary", host="platform.test")[0] == 200

        def reload_with(mutate):
            changed = copy.deepcopy(s.config)
            changed["routes"].append(route("canary", "platform.test", "/canary", "plat-up"))
            mutate(changed)
            write_config(s.path, changed)
            s.hup()
            return changed

        # Positive control: a reload that changes no cap IS applied (the canary appears).
        reload_with(lambda c: None)
        eventually(canary_served, "an unchanged-cap reload is applied")
        r.passed("control: a reload that keeps every cap is applied")
        write_config(s.path, s.config)
        s.hup()
        eventually(lambda: not canary_served(), "control reload removed")

        def refused_reload(mutate, label):
            changed = reload_with(mutate)
            time.sleep(1.0)
            r.check(not canary_served(), f"{label}: SIGHUP is refused (the canary route was not applied)")
            revision = int(s.api("GET", "/v1/config")[2]["etag"].strip('"'))
            status, data, _ = s.api("PUT", "/v1/config", changed, if_match=revision)
            r.check(status >= 400 and "restart" in str(data), f"{label}: admin PUT is refused as restart-required",
                    (status, data))
            r.check(not canary_served(), f"{label}: the PUT did not apply it either")
            write_config(s.path, s.config)

        def raise_listener_cap(c):
            for listener in c["listeners"]:
                if listener["name"] == "ded-a":
                    listener["maxConnections"] = TENANT_CAP

        def raise_tenant_budget(c):
            c["tenancy"]["tenants"][0]["budgets"]["maxConnections"] = 9

        def drop_tenant_budget(c):
            del c["tenancy"]["tenants"][0]["budgets"]["maxConnections"]

        refused_reload(raise_listener_cap, "listener cap change")
        refused_reload(raise_tenant_budget, "tenant budget change")
        refused_reload(drop_tenant_budget, "tenant budget removal")
        after = m()
        r.check(tenant_held(after) == TENANT_CAP
                and metric_value(after, "tenant_connection_limit", tenant="acme") == TENANT_CAP
                and metric_value(after, "tenant_listener_connection_limit", listener="ded-a") == LISTENER_CAP,
                "the old limits are still reported after the refused reloads")
        r.check(not admitted(b, "acme.test") and not admitted(a, "acme.test"),
                "the old tenant-wide cap is still enforced after the refused reloads")

        # ---- (d) closing connections frees the budget ---------------------------------------------
        close_all(idle_a)
        eventually(lambda: tenant_held(m()) == TENANT_CAP - 1, "closing an idle connection frees a slot")
        r.check(eventually(lambda: admitted(b, "acme.test"), "ded-b admits again"),
                "a freed slot on one listener is usable on the other (tenant-wide budget)")
        s.backends.release_all()
        for future in holds:
            status, body, _ = future.result(timeout=20)
            r.check(status == 200 and body == b"one", "the active requests completed normally")
        close_all(idle_b)
        eventually(lambda: tenant_held(m()) == 0 and held(m(), "ded-a") == 0 and held(m(), "ded-b") == 0,
                   "all budgets are released")
        r.passed("closing every connection returns the whole budget")
        burst = open_idle(a, LISTENER_CAP)
        eventually(lambda: held(m(), "ded-a") == LISTENER_CAP, "ded-a can be refilled")
        close_all(burst)
        eventually(lambda: tenant_held(m()) == 0, "refill released")
        pool.shutdown(wait=True)

        # ---- (e) metrics through the admin endpoint and per tenant ---------------------------------
        admin_view = s.metrics()
        r.check(metric_value(admin_view, "tenant_connection_limit", tenant="acme") == TENANT_CAP
                and metric_value(admin_view, "tenant_listener_connections_accepted_total", listener="ded-a") >= 3,
                "the admin /metrics body carries the same counters")
        series = [line for line in admin_view.splitlines()
                  if line.startswith(("tenant_connections{", "tenant_listener_connections{"))]
        r.check(len(series) == 4, "series count is bounded by tenants and listeners", series)
    r.done()


PORTS = {}


def build_clean(directory, bk, gateway_port, admin_port, state):
    config = build(directory, bk, gateway_port, admin_port, state)
    PORTS.update(config.pop("_ports"))
    return config


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "target/debug/ferrum")
