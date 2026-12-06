#!/usr/bin/env python3
"""Print the markdown tables of docs/benchmarks/memory.md from the raw files in docs/benchmarks/results/memory/.
usage: summarize.py [results_dir]"""
import glob, json, os, sys
R = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../../docs/benchmarks/results/memory")
mib = lambda k: f"{k/1024:.0f}"

print("### standalone: admin PUT applies (1000 routes, history 5)\n")
print("| run | allocator / env | applies | RSS@10 | RSS@100 | RSS@200 | RSS@300 | settled+5s | VmHWM | threads | metric series first/last |\n|---|---|---|---|---|---|---|---|---|---|---|")
for f in sorted(glob.glob(f"{R}/dp-*.json")):
    d = json.load(open(f)); s = {x["applies"]: x for x in d["samples"] if "label" not in x}
    if d["applies"] != 300: continue
    last = d["samples"][-1]
    print(f"| {os.path.basename(f)[3:-5]} | {d['image']} {' '.join(d['env']) or '-'} | {d['applies']} | " + " | ".join(mib(s[a]["VmRSS"]) for a in (10, 100, 200, 300)) +
          f" | {mib(last['VmRSS'])} | {mib(last['VmHWM'])} | {last['Threads']} | {d['samples'][0]['series']}/{last['series']} |")
print("\n### standalone: SIGHUP reloads, 5000 routes, no admin API (RSS MiB after each reload)\n")
for f in sorted(glob.glob(f"{R}/dp5k-reload-*.json")):
    d = json.load(open(f))
    print(f"- {os.path.basename(f)[:-5]} ({d['image']} {' '.join(d['env']) or '-'}): " + " ".join(mib(x["VmRSS"]) for x in d["samples"]))
print("\n### Kubernetes ramp (RSS MiB / VmHWM MiB; leader, follower, data plane)\n")
for run in ("k8s-baseline", "k8s-A-fixes-glibc", "k8s-B-fixes-jemalloc", "k8s-C-final-limits", "k8s-C-cycles"):
    p = f"{R}/{run}/samples.jsonl"
    if not os.path.exists(p): continue
    print(f"**{run}**\n\n| step | leader | follower | data plane |\n|---|---|---|---|")
    steps = {}
    for l in open(p):
        d = json.loads(l); steps.setdefault(d["step"], {})[d["kind"]] = f"{mib(d['vmrss_kib'])} / {mib(d['vmhwm_kib'])}"
    for st, v in steps.items():
        print(f"| {st} | {v.get('controller-leader','')} | {v.get('controller-follower','')} | {v.get('dataplane','')} |")
    print()
