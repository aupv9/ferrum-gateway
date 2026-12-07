#!/usr/bin/env python3
"""Recompute cost per request from the raw run JSONs (series of gateway jiffies / requests_total / tcp_inuse every ~2 s).
Steady window = consecutive samples with request rate >= 0.9 x offered AND (rotate/hot, level >= 1000) tcp_inuse >= 0.97 x level
(all connections established; the ramp phase also exceeds 0.9 x 5000 rps at times because primes are requests).
usage: analyze.py FILE.json...   prints one TSV row per file."""
import json, sys

def cost(d, rate=5000.0, warm=6):
    s, lvl = d["series"], d["level"]
    pts, start = [], None
    for p, c in zip(s, s[1:]):
        r = (c["requests"] - p["requests"]) / (c["t"] - p["t"])
        full = p["tcp_inuse"] >= 0.97 * lvl
        if r >= 0.9 * rate and full:
            start = start if start is not None else p["t"]
            if c["t"] - start >= warm:
                pts.append((p, c))
        else:
            if pts:
                break
            start = None
    if len(pts) < 3:
        return None
    a, b = pts[0][0], pts[-1][1]
    dj, dr, dt = b["jiffies"] - a["jiffies"], b["requests"] - a["requests"], b["t"] - a["t"]
    per = [round((c["jiffies"] - p["jiffies"]) * 10000 / (c["requests"] - p["requests"]), 1) for p, c in pts]
    per_sorted = sorted(per)
    return {"window_s": round(dt, 1), "rps": round(dr / dt, 1), "jiffies_per_s": round(dj / dt, 2),
            "us_per_request": round(dj * 10000 / dr, 1), "median_sample_us": per_sorted[len(per) // 2],
            "min_sample_us": per_sorted[0], "max_sample_us": per_sorted[-1], "samples": len(per), "rss_mib": round(b["rss_kib"] / 1024),
            "inuse": b["tcp_inuse"], "vm_loadavg": b["vm_loadavg"]}

if __name__ == "__main__":
    print("file\tbinary\tmode\tlevel\twindow_s\trps\tus_per_request\tmedian_sample_us\tmin\tmax\tsamples\trss_mib\ttcp_inuse\tvm_load1/5/15")
    for f in sys.argv[1:]:
        d = json.load(open(f)); c = cost(d)
        if not c:
            print(f"{f}\t{d['binary']}\t{d['mode']}\t{d['level']}\tNO-STEADY-WINDOW"); continue
        print("\t".join(str(x) for x in [f, d["binary"], d["mode"], d["level"], c["window_s"], c["rps"], c["us_per_request"], c["median_sample_us"],
                                         c["min_sample_us"], c["max_sample_us"], c["samples"], c["rss_mib"], c["inuse"], "/".join(c["vm_loadavg"])]))
