"""F-2 fix evidence: the RL-11 reproduction (`stale_idle.py`) against the binary before the fix
and the binary with it, plus a variant that idles past the pool's idle cap first.

Same simulation as `stale_idle.py`: warm the pool to maxConnections through the fixture's TCP
shim, then make every EXISTING shim connection hold its replies for 30 s (shim rule `delay`, per
connection id). New connections are untouched, so Redis and the path to it are healthy. Then one
request every 100 ms for 30 s to a failureMode=closed route (timeoutMs 50, breaker 5 / 5000 ms).

Variants:
- `closed-fin`: control, the existing connections are closed (FIN) instead.
- `blackhole`: the RL-11 variant; traffic starts 0.5 s after the stall (connections idle ~2 s).
- `blackhole-aged`: traffic starts 35 s after the stall, i.e. after an idle period longer than
  the pool's idle cap (30 s), which is how a NAT or load balancer idle timeout actually hits.

The shim stalls at the application layer, so TCP keepalive probes are still answered by the
loopback kernel: keepalive itself is not exercised here (unit test `new_connections_enable_tcp_keepalive`).

Usage: stale_idle_fix.py BEFORE_BINARY AFTER_BINARY OUT_JSON
"""
import collections, json, os, shutil, sys, threading, time
sys.path.insert(0, "/home/user/ferrum-gateway/tests/scale")
sys.path.insert(0, "/home/user/ferrum-gateway/tests/integration")
import distributed_rate_limit as d
from redis_fixture import RedisFixture

B = "/tmp/claude-0/s/238244565509/scratchpad/F2"
BEFORE = sys.argv[1] if len(sys.argv) > 1 else "/tmp/claude-0/s/238244565509/scratchpad/RL-11/bin/ferrum-cand"
AFTER = sys.argv[2] if len(sys.argv) > 2 else f"{B}/bin/ferrum-fix"
OUT = sys.argv[3] if len(sys.argv) > 3 else f"{B}/stale_idle_fix.json"
work = f"{B}/work-stale"
VARIANTS = ("closed-fin", "blackhole", "blackhole-aged")


def http_get_host(port, path="/", timeout=5):
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request("GET", path, headers={"Host": "localhost"})
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def get(port, path):
    t = time.monotonic()
    try:
        s = http_get_host(port, path)[0]
    except Exception as e:
        s = type(e).__name__
    return s, round((time.monotonic() - t) * 1000, 1)


def scenario(fx, up, binary, label, variant):
    shim = fx.shim()
    g = d.Gateway(binary, work, f"gw-{label}-{variant}", "0-3")
    cfg = d.gateway_config("hot", g.port, up.address, 1, fx.backend_block(endpoint=shim.endpoint))
    g.start(cfg)
    try:
        stop = threading.Event()

        def hammer():
            while not stop.is_set():
                get(g.port, "/")
        ths = [threading.Thread(target=hammer) for _ in range(16)]
        for t in ths:
            t.start()
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            m = g.metrics()
            if m.get('distributed_rate_limit_connections{state="idle"}', 0) + \
                    m.get('distributed_rate_limit_connections{state="busy"}', 0) >= 8:
                break
            time.sleep(0.2)
        time.sleep(1)
        stop.set()
        for t in ths:
            t.join()
        time.sleep(1)
        before = g.metrics()
        existing = [c["id"] for c in shim.stats()["connectionsDetail"] if c["open"]]
        if variant.startswith("blackhole"):
            for cid in existing:
                shim.set_fault("delay", connection=cid, delay_ms=30_000, skip=0, direction="reply")
        else:
            shim.disconnect_all()
        idle_wait = 35.0 if variant == "blackhole-aged" else 0.5
        time.sleep(idle_wait)
        t0 = time.monotonic()
        rows = []
        while time.monotonic() - t0 < 30:
            s, ms = get(g.port, "/")
            rows.append([round(time.monotonic() - t0, 2), s, ms])
            time.sleep(0.1)
        after = g.metrics()
        delta = d.fr19_delta(after, before)
        bad = [r for r in rows if r[1] != 200]
        lat = sorted(r[2] for r in rows)
        return {
            "binary": label, "variant": variant, "idle_before_traffic_s": idle_wait,
            "existing_connections": len(existing),
            "pool_before": {k: v for k, v in before.items() if k.startswith("distributed_rate_limit_connections")},
            "requests": len(rows), "non_200": len(bad),
            "first_non_200_s": bad[0][0] if bad else None, "last_non_200_s": bad[-1][0] if bad else None,
            "statuses": dict(collections.Counter(str(r[1]) for r in rows)),
            "latency_ms": {"max": lat[-1], "p50": lat[len(lat) // 2]},
            "first_requests": rows[:10],
            "breaker_transitions": {k: after.get(k, 0) - before.get(k, 0) for k in after
                                    if "breaker" in k and after.get(k, 0) != before.get(k, 0)},
            "connects": {k: after.get(k, 0) - before.get(k, 0) for k in after
                         if k.startswith("distributed_rate_limit_connect") and after.get(k, 0) != before.get(k, 0)},
            "outcomes": d.outcome_counts(delta),
            "shim": {k: v for k, v in shim.stats().items() if k in ("delayed", "commands", "connections", "open")},
            "timeline_non_200": bad[:60],
        }
    finally:
        g.stop()
        shim.close()


shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)
res = {"before": {"path": BEFORE, "sha256": d.sha256_file(BEFORE)},
       "after": {"path": AFTER, "sha256": d.sha256_file(AFTER)}, "runs": []}
with RedisFixture(base_dir=work) as fx:
    up = d.Upstream(work, 1, "0-3")
    try:
        for label, binary in (("before", BEFORE), ("after", AFTER)):
            for v in VARIANTS:
                r = scenario(fx, up, binary, label, v)
                res["runs"].append(r)
                print(json.dumps({k: r[k] for k in ("binary", "variant", "existing_connections", "requests",
                                                     "non_200", "first_non_200_s", "last_non_200_s",
                                                     "latency_ms", "outcomes", "connects")}), flush=True)
    finally:
        up.stop()
shutil.rmtree(work, ignore_errors=True)
d.write_json(OUT, res)
