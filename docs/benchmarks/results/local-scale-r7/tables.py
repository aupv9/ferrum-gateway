#!/usr/bin/env python3
"""Builds the round-7 markdown tables of docs/benchmarks/local-scale.md from the raw JSON in this directory."""
import json, os, statistics as st
H = os.path.dirname(os.path.abspath(__file__))
def mm(v, f="{:g}"):
    v = [x for x in v if x is not None]
    if not v: return "n/a"
    return f"{f.format(st.median(v))} ({f.format(min(v))}..{f.format(max(v))})"
def sweep(name):
    d = json.load(open(os.path.join(H, name, "sweep.json")))
    print(f"\n#### {name} (binary {d['binary_sha256'][:12]}, {d['meta']['utc']}, harness HEAD {d['meta']['harness_git']['head'][:8]} dirty={d['meta']['harness_git']['dirty']}, meets_tdd16_timing={d['result']['sweep_protocol']['meets_tdd16_timing']})\n")
    print("| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for r in d["result"]["rows"]:
        reps = r["repetitions"]; dg = r["repetition_digests"]; s = r["summary"]
        err = sum(x["loadgen"]["requests"]["errors"] for x in reps); ok = sum(x["loadgen"]["requests"]["ok"] for x in reps)
        flags = sorted({f for x in dg for f in x["flags"]}); nfl = sum(1 for x in dg if x["flags"])
        lag = [x["generator_lag_p99_ms"] for x in dg]
        rss = [x["gateway_rss_kib"] / 1024 for x in dg if x.get("gateway_rss_kib")]
        recon = [x["loadgen"]["requests"]["client_reconnects"] for x in reps]
        pv = sum(1 for x in reps if x["protocol_verified"])
        print(f"| {r['tls']} | {r['proto']}{'/'+r['h2_mode'] if r.get('h2_mode') else ''} | {r['routes']} | {r['body']} | {r['conns']} | {r['offered_rps']:g} | {s['achieved_ok_rps']['median']:g} ({s['achieved_ok_rps']['min']:g}..{s['achieved_ok_rps']['max']:g}) | {err} / {ok} | "
              f"{s['p50_ms']['median']} | {s['p95_ms']['median']} | {s['p99_ms']['median']} ({s['p99_ms']['min']}..{s['p99_ms']['max']}) | {s['generator_lag_p99_ms']['median']} ({max(lag)}) | "
              f"{mm([x['gateway_cpu_us_per_ok_request_approx'] for x in dg], '{:.1f}')} | {st.median(rss):.1f} | {s['achieved_ok_body_MBps']['median']} | {min(recon)}..{max(recon)} | {s['requests_per_upstream_connection']['median']} | {nfl}/5 {','.join(f.split('=')[0] for f in flags)} | {pv}/5 |")
def conns():
    print("\n#### 100k connections, default gateway timeouts, `--levels 100000 --rate 5000 --hold 60`\n")
    print("| run | start TIME_WAIT gen/gw (after drain) | waited s | established / alive at end | errors | ok in window | p50 ms | p95 ms | p99 ms | max ms | gen lag p99 ms | gen stalls >50 ms (n, total s) | gw RSS peak MiB | gw cpu jiffies (total) | connect p99 ms | generator flags |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for i in (1, 2, 3):
        d = json.load(open(os.path.join(H, f"f-100k-run{i}", "conns.json"))); lv = d["result"]["levels"][0]; lg = lv["loadgen"]; q = lg["requests"]; tw = lv["time_wait"]
        b = tw["before_wait"]
        rss = max(x["rss_kib"] for x in lv["gateway_samples"]) / 1024
        stalls = lg["generator"]["event_loop_stalls_over_50ms"]
        print(f"| {i} | {tw['start']['generator']['tcp_tw']}/{tw['start']['gateway']['tcp_tw']} (before drain {b['generator']['tcp_tw']}/{b['gateway']['tcp_tw']}) | {tw['waited_s']} | {lg['connections']['established']} / {lg['connections']['alive_at_end']} | {q['errors']} | {q['ok']} | "
              f"{lg['latency_ms']['p50']} | {lg['latency_ms']['p95']} | {lg['latency_ms']['p99']} | {lg['latency_ms']['max']} | {lg['generator']['dispatch_lag_ms']['p99']} | {stalls['count']}, {stalls['total_s']} | {rss:.0f} | {lv['gateway_cpu_jiffies']} | {lg['connections']['connect_ms']['p99']} | {lv.get('generator_flags')} |")
if __name__ == "__main__":
    for n in ("a-h1-1k", "b-h1-1m", "c-h2", "d-routes", "e-conns1000"):
        sweep(n)
    conns()
