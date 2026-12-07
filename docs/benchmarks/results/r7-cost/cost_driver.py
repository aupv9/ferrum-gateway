#!/usr/bin/env python3
"""Lane C: CPU per request vs number of open connections (INDICATIVE, shared single host).

  cost_driver.py --binary ferrum-base --mode hot|rotate --levels 200,10000,50000,100000 --rate 5000 --out DIR

Needs `cost_env.sh up` (containers ferrum-c-*). The gateway runs with raised budgets (--long-timeouts equivalent:
header 120 s, keep-alive 300 s, handshake 30 s) so no keep-alive touch traffic exists.
  rotate: stock loadgen, N connections, requests rotate over all N (each connection is used every N/rate s).
  hot:    N-200 idle connections held by a second generator process + 200 hot connections carrying the offered rate.
Cost = delta(gateway utime+stime jiffies) / delta(gateway requests_total) over the steady window, both sampled every
2 s from /proc/<pid>/stat and /metrics inside the gateway container (the generator is not involved in the numerator
or denominator). Before every run the generator container's TIME_WAIT count must be below --tw-max (drain wait).
"""
import argparse, json, os, subprocess, sys, threading, time

SC = os.environ.get("SCALE_COPY") or os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../../target/r7-cost-scale"))
sys.path.insert(0, SC)
import common, scale  # noqa: E402

LONG_ENV = {"FERRUM_HEADER_TIMEOUT_MS": "120000", "FERRUM_KEEPALIVE_TIMEOUT_MS": "300000", "FERRUM_HANDSHAKE_TIMEOUT_MS": "30000"}


def tw(ctr):
    out = scale.dx(ctr, "grep '^TCP:' /proc/net/sockstat", check=False).stdout.split()
    return int(out[out.index("tw") + 1]) if "tw" in out else -1


def wait_drain(a):
    t0 = time.time()
    while tw(scale.LG) > a.tw_max or tw(scale.GW) > a.tw_max:
        if time.time() - t0 > 240:
            return {"drained": False, "waited_s": round(time.time() - t0)}
        time.sleep(3)
    return {"drained": True, "waited_s": round(time.time() - t0), "gen_tw": tw(scale.LG), "gw_tw": tw(scale.GW)}


def req_total(gw):
    txt = gw.metrics()
    n = 0
    for line in txt.splitlines():
        if line.startswith("requests_total{"):
            n += int(float(line.rsplit(" ", 1)[1]))
    return n


def sampler(gw, series, stop, every=2.0):
    base = gw.pid
    while not stop.wait(every):
        try:
            t = time.time()
            out = scale.dx(scale.GW, f"awk '{{print $14+$15}}' /proc/{base}/stat; grep '^TCP:' /proc/net/sockstat | awk '{{print $3}}'; grep -E '^VmRSS' /proc/{base}/status; cat /proc/loadavg",
                           check=False).stdout.split("\n")
            series.append({"t": t, "jiffies": int(out[0]), "tcp_inuse": int(out[1]), "rss_kib": int(out[2].split()[1]),
                           "vm_loadavg": out[3].split()[:3], "requests": req_total(gw)})
        except Exception:  # noqa: BLE001
            pass


def window_cost(series, rate, warm_s, level=0):
    """Steady window: samples whose request rate is >= 0.9 x offered, after `warm_s` of them."""
    pts, start = [], None
    for prev, cur in zip(series, series[1:]):
        r = (cur["requests"] - prev["requests"]) / (cur["t"] - prev["t"])
        if r >= 0.9 * rate and prev["tcp_inuse"] >= 0.97 * level:   # all connections established (ramp primes are requests too)
            start = start if start is not None else prev["t"]
            if cur["t"] - start >= warm_s:
                pts.append((prev, cur))
        else:
            if pts:
                break
            start = None
    if len(pts) < 3:
        return None
    a, b = pts[0][0], pts[-1][1]
    dj, dr, dt = b["jiffies"] - a["jiffies"], b["requests"] - a["requests"], b["t"] - a["t"]
    return {"window_s": round(dt, 1), "requests": dr, "rps": round(dr / dt, 1), "jiffies": dj,
            "jiffies_per_s": round(dj / dt, 2), "us_per_request": round(dj * 10000 / dr, 1),
            "rss_kib_end": b["rss_kib"], "tcp_inuse_end": b["tcp_inuse"], "vm_loadavg_end": b["vm_loadavg"]}


def perf_thread(gw, series, a, level):
    """Wait for the steady window, then perf-record the gateway from a privileged throwaway container sharing its pid namespace."""
    t0 = time.time()
    while time.time() - t0 < level / 4000 + 240:
        if len(series) >= 4 and all((c["requests"] - p["requests"]) / (c["t"] - p["t"]) >= 0.9 * a.rate
                                    for p, c in zip(series[-4:], series[-3:])):
            break
        time.sleep(1)
    time.sleep(a.perf_after)
    out = os.path.abspath(a.perf_out)
    os.makedirs(out, exist_ok=True)
    tag = f"{a.mode}-{a.binary}-{level}"
    cmd = (f"cp /x/{a.binary} /tmp/ferrum; perf record -F 499 -g --call-graph fp -p {gw.pid} -o /tmp/p.data -- sleep {a.perf_dur} 2>&1 | tail -2; "
           f"perf report -i /tmp/p.data --no-children --sort symbol --stdio -g none 2>/dev/null | head -400 > /out/{tag}.flat.txt; "
           f"perf report -i /tmp/p.data --children --sort symbol --stdio -g none 2>/dev/null | head -600 > /out/{tag}.children.txt; "
           f"perf report -i /tmp/p.data --no-children --sort dso --stdio -g none 2>/dev/null | head -20 > /out/{tag}.dso.txt; "
           f"cp /tmp/p.data /out/{tag}.perf.data; perf report -i /tmp/p.data --no-children --sort comm --stdio -g none 2>/dev/null | head -20 > /out/{tag}.comm.txt")
    r = subprocess.run(["docker", "run", "--rm", "--privileged", f"--pid=container:{scale.GW}", "-v", "ferrum-c-bin:/x:ro", "-v", f"{out}:/out",
                        "ferrum-c-perf", "sh", "-c", cmd], capture_output=True, text=True)
    open(os.path.join(out, tag + ".log"), "w").write(r.stdout + r.stderr)


def run_level(env, a, level):
    drain = wait_drain(a)
    gw = scale.Gateway(env)
    ports = scale.ports_for(level, 30000) if not a.ports else [scale.DATA_PORT0 + i for i in range(a.ports)]
    cfg = common.gateway_config(ports, env.upstream, max_conns=int(level * 1.1) + 1000)
    gw.start(cfg, dict(LONG_ENV), nofile=1048576)
    series, stop = [], threading.Event()
    th = threading.Thread(target=sampler, args=(gw, series, stop), daemon=True)
    base_status = gw.status()
    th.start()
    if a.perf_out:
        threading.Thread(target=perf_thread, args=(gw, series, a, level), daemon=True).start()
    tgt = ",".join(f"{env.gw_host}:{p}" for p in ports)
    hot_ports = f"{env.gw_host}:{ports[0]}"
    res, idle_cost = {}, None
    if a.mode == "rotate" or level <= a.hot_conns:
        args = ["--target", tgt, "--conns", str(level), "--rate", str(a.rate), "--duration", str(a.hold), "--warmup", "5",
                "--ramp-rate", "4000", "--connect-timeout", "60"]
        lg = scale.run_loadgen(env, args, timeout=level / 4000 + a.hold + 240)
        res = {"loadgen": lg}
    else:
        idle_n = level - a.hot_conns
        holder = subprocess.Popen(["docker", "exec", scale.LG, "python3", "/scale/loadgen.py", "--target", tgt, "--conns", str(idle_n),
                                   "--rate", "0", "--duration", "1", "--hold-after", str(idle_n / 4000 + a.hold + 90),
                                   "--ramp-rate", "4000", "--connect-timeout", "60"], stdout=subprocess.PIPE, text=True)
        t0 = time.time()
        while time.time() - t0 < idle_n / 4000 + 120:
            if series and series[-1]["tcp_inuse"] >= idle_n:
                break
            time.sleep(2)
        time.sleep(10)
        i0 = len(series)
        time.sleep(a.idle_s)                       # idle baseline: N connections, no traffic
        seg = series[i0:]
        if len(seg) >= 2:
            idle_cost = {"jiffies_per_s": round((seg[-1]["jiffies"] - seg[0]["jiffies"]) / (seg[-1]["t"] - seg[0]["t"]), 2),
                         "tcp_inuse": seg[-1]["tcp_inuse"], "rss_kib": seg[-1]["rss_kib"]}
        args = ["--target", hot_ports, "--conns", str(a.hot_conns), "--rate", str(a.rate), "--duration", str(a.hold), "--warmup", "5"]
        lg = scale.run_loadgen(env, args, timeout=a.hold + 240)
        res = {"loadgen_hot": lg}
        out = holder.communicate(timeout=a.hold + idle_n / 4000 + 300)[0]
        try:
            res["loadgen_holder"] = json.loads(out)
        except Exception:  # noqa: BLE001
            res["loadgen_holder"] = {"error": "unparsed"}
    stop.set(); th.join(timeout=10)
    cost = window_cost(series, a.rate, 6, level)
    if cost and idle_cost:
        net = cost["jiffies_per_s"] - idle_cost["jiffies_per_s"]
        cost["idle_jiffies_per_s"] = idle_cost["jiffies_per_s"]
        cost["net_us_per_request"] = round(net * 10000 / cost["rps"], 1)
    row = {"level": level, "mode": a.mode, "binary": a.binary, "gw_env": a.gw_env, "ports": ports, "drain": drain, "cost": cost, "idle": idle_cost,
           "gateway_base": base_status, "series": series, **res}
    gw.stop()
    return row


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--binary", required=True); p.add_argument("--mode", choices=["hot", "rotate"], default="hot")
    p.add_argument("--levels", default="200,10000,50000,100000"); p.add_argument("--rate", type=float, default=5000)
    p.add_argument("--hold", type=float, default=40); p.add_argument("--hot-conns", type=int, default=200)
    p.add_argument("--idle-s", type=float, default=20); p.add_argument("--tw-max", type=int, default=200)
    p.add_argument("--gw-env", action="append", default=[], metavar="KEY=VALUE", help="extra gateway environment (repeatable)")
    p.add_argument("--ports", type=int, default=0, help="force this many listener ports (default: one per 30000 connections)")
    p.add_argument("--perf-out", default=None); p.add_argument("--perf-dur", type=int, default=20); p.add_argument("--perf-after", type=float, default=6)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    for kv in a.gw_env:
        scale.GW_ENV_EXTRA[kv.split("=", 1)[0]] = kv.split("=", 1)[1]
    common.GW_BIN = "/tmp/ferrum"          # process name must be `ferrum` (scale.Gateway uses pgrep/pkill -x ferrum)
    os.makedirs(a.out, exist_ok=True)
    env = scale.Env()
    scale.dx(scale.GW, f"cp /opt/ferrum/{a.binary} /tmp/ferrum && chmod +x /tmp/ferrum")
    sha = scale.dx(scale.GW, f"sha256sum {common.GW_BIN}").stdout.split()[0]
    for level in [int(x) for x in a.levels.split(",")]:
        row = run_level(env, a, level)
        row["binary_sha256"] = sha
        row["host_loadavg_start"] = open("/proc/loadavg").read() if os.path.exists("/proc/loadavg") else None
        path = os.path.join(a.out, f"{a.mode}-{a.binary}-{level}.json")
        json.dump(row, open(path, "w"))
        c = row["cost"] or {}
        print(f"[{a.binary} {a.mode} {level}] us/req={c.get('us_per_request')} net={c.get('net_us_per_request')} rps={c.get('rps')} "
              f"jiffies/s={c.get('jiffies_per_s')} idle_j/s={c.get('idle_jiffies_per_s')} rss={c.get('rss_kib_end')} drain={row['drain']}", flush=True)


if __name__ == "__main__":
    main()
