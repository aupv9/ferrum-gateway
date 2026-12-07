#!/usr/bin/env python3
"""Per-run VM CPU usage and steal from vm-proc-stat.txt (1 s samples of /proc/stat inside the gateway container = whole VM).
fields after the cpu name: user nice system idle iowait irq softirq steal.  busy = 100 - idle - iowait."""
import sys, json, glob, os
def load(p):
    snaps = []; cur = None
    for line in open(p):
        if line.startswith("T "):
            cur = {"t": int(line.split()[1])}; snaps.append(cur)
        elif line.startswith("cpu") and cur is not None:
            f = line.split(); cur[f[0]] = list(map(int, f[1:]))
    return [s for s in snaps if "cpu5" in s]
out = {}
for d in sorted(glob.glob(os.path.join(os.path.dirname(os.path.abspath(__file__)), "run*"))):
    s = load(os.path.join(d, "vm-proc-stat.txt"))
    res = {"samples": len(s), "seconds": s[-1]["t"] - s[0]["t"]}
    for grp, cpus in (("generator_cpus_0_1", ["cpu0", "cpu1"]), ("gateway_cpus_2_3", ["cpu2", "cpu3"]), ("upstream_cpus_4_5", ["cpu4", "cpu5"])):
        steal = soft = busy = tot = 0; w_busy = 0.0; n_sat = 0; w_steal = 0.0
        for a, b in zip(s, s[1:]):
            for c in cpus:
                da = [y - x for x, y in zip(a[c], b[c])]
                dt = sum(da[:8])
                if not dt: continue
                bz = dt - da[3] - da[4]
                steal += da[7]; soft += da[6]; busy += bz; tot += dt
                w_busy = max(w_busy, bz / dt); w_steal = max(w_steal, da[7] / dt)
                if bz / dt > 0.95: n_sat += 1
        res[grp] = {"busy_pct_mean": round(100 * busy / tot, 1), "softirq_pct_mean": round(100 * soft / tot, 1), "steal_pct_mean": round(100 * steal / tot, 2),
                    "steal_pct_worst_1s": round(100 * w_steal, 1), "busy_pct_worst_1s": round(100 * w_busy, 1), "cpu_seconds_over_95pct_busy": n_sat}
    out[os.path.basename(d)] = res
print(json.dumps(out, indent=1))
