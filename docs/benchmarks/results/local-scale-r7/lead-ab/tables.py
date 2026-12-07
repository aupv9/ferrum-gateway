#!/usr/bin/env python3
"""Table of the round-7 lead A/B (round-6 source vs round-7 source at 100k connections) from the raw JSON here.

Binaries: binaries.sha256 (A = ferrum-ab-r6 from `git archive fa6bdb2`, B = ferrum-ab-r7 from the final tree,
both `cargo build --locked --release -p ferrum-bin` in ferrum-linux-ci:local-arm64). Order A B B A A B.
"""
import glob, json, os, re, statistics as st

HERE = os.path.dirname(os.path.abspath(__file__))
rows = []
for f in glob.glob(os.path.join(HERE, "run*", "conns.json")):
    name = os.path.basename(os.path.dirname(f))
    d = json.load(open(f))
    lv = d["result"]["levels"][0]
    lg = lv["loadgen"]
    tw = lv["time_wait"]["start"]
    rows.append({
        "n": int(re.match(r"run(\d+)", name).group(1)), "run": name, "binary": d.get("binary_sha256", "")[:16],
        "p99": lg["latency_ms"]["p99"], "max": lg["latency_ms"]["max"], "lag": lg["generator"]["dispatch_lag_ms"]["p99"],
        "jiffies": lv["gateway_cpu_jiffies"], "ok": lg["requests"]["ok"], "err": lg["requests"]["errors"],
        "alive": lg["connections"]["alive_at_end"], "tw": f"{tw['generator']['tcp_tw']}/{tw['gateway']['tcp_tw']}",
    })
rows.sort(key=lambda r: r["n"])
print("| run | binary | alive | errors | p99 ms | max ms | gen lag p99 ms | gw jiffies | TIME_WAIT start gen/gw |")
print("|---|---|---|---|---|---|---|---|---|")
for r in rows:
    print(f"| {r['run']} | {r['binary']} | {r['alive']} | {r['err']} | {r['p99']} | {r['max']} | {r['lag']} | {r['jiffies']} | {r['tw']} |")
for tag in ("r6", "r7"):
    sel = [r for r in rows if r["run"].endswith(tag)]
    print(f"{tag}: jiffies mean {st.mean(r['jiffies'] for r in sel):.0f} ({min(r['jiffies'] for r in sel)}..{max(r['jiffies'] for r in sel)}), "
          f"p99 {min(r['p99'] for r in sel)}..{max(r['p99'] for r in sel)} ms")
