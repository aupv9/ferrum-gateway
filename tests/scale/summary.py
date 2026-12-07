#!/usr/bin/env python3
"""Render a markdown summary table from a directory of scale-harness JSON results.

  python3 tests/scale/summary.py target/scale-results/<run> [--out FILE]
Every table is prefixed with the INDICATIVE label carried in the JSON.
"""
import argparse
import glob
import json
import os
import sys


def f(v, nd=2):
    return "n/a" if v is None else (f"{v:.{nd}f}" if isinstance(v, float) else str(v))


def conns(r):
    rows = ["| level | established | alive at end | held | gw RSS peak MiB | gw fds | req err rate | p99 ms | achieved rps | generator flags |",
            "|---|---|---|---|---|---|---|---|---|---|"]
    for l in r["levels"]:
        lg = l["loadgen"]
        c, q = lg.get("connections", {}), lg.get("requests", {})
        samples = l.get("gateway_samples", []) + [l.get("gateway_after", {})]
        peak = max([s.get("rss_kib", 0) for s in samples] + [0]) / 1024
        fds = max([s.get("fds", 0) or 0 for s in samples] + [0])
        rows.append(f"| {l['level']} | {c.get('established')} | {c.get('alive_at_end')} | {l['held']} | {peak:.0f} | {fds} | "
                    f"{f(q.get('error_rate'), 5)} | {f(lg.get('latency_ms', {}).get('p99'))} | {q.get('achieved_ok_rps')} | "
                    f"{', '.join(l.get('generator_flags', [])) or '-'} |")
    if r.get("limit"):
        rows.append(f"\nFirst level not held: **{r['limit']['first_level_not_held']}**; connect failures "
                    f"`{r['limit']['connect_failures']}`, dropped while open `{r['limit']['dropped_while_open']}`.")
    return "\n".join(rows)


def rss(r):
    rows = ["| case | routes | starts | RSS MiB median | RSS MiB max | target MiB |", "|---|---|---|---|---|---|"]
    for c in r["cases"]:
        rows.append(f"| {c['label']} | {c['routes']} | {len(c['samples'])} | {c['rss_mib_median']} | {c['rss_mib_max']} | {c['target_mib'] or '-'} |")
    return "\n".join(rows)


def apply(r):
    rows = ["| mode | routes | applies | failures | p50 ms | p95 ms | p99 ms | max ms | target p99 ms |", "|---|---|---|---|---|---|---|---|---|"]
    for mode, a in r.items():
        s = a["serving_ms"]
        rows.append(f"| {mode} | {a['routes']} | {a['applies']} | {a['failures']} | {f(s['p50'])} | {f(s['p95'])} | {f(s['p99'])} | {f(s['max'])} | {a['target_p99_ms']} |")
    return "\n".join(rows)


def errors(r):
    v, d = r["via_gateway"], r["direct_to_upstream_baseline"]
    q = v.get("requests", {})
    return "\n".join([
        "| offered rps | duration s | requests | errors | client error rate | upstream-direct error rate | gateway 5xx metric delta | within <0.1% |",
        "|---|---|---|---|---|---|---|---|",
        f"| {r['offered_rps']} | {r['duration_s']} | {r['requests_total_via_gateway']} | {q.get('errors')} | "
        f"{f(r['client_observed_error_rate'], 6)} | {f((d.get('requests') or {}).get('error_rate'), 6)} | "
        f"{r['gateway_metric_5xx_delta']} | {r['within_target']} |",
        f"\nerror kinds: `{q.get('error_kinds')}` statuses: `{q.get('error_status')}` generator flags: `{r['generator_flags'] or '-'}`"])


def sweep(r):
    sp = r.get("sweep_protocol", {})
    head = (f"warmup {sp.get('warmup_s')} s, window {sp.get('measured_window_s')} s, repetitions {sp.get('repetitions')}, "
            f"TDD section 16 timing met: {sp.get('meets_tdd16_timing')}; gateway timeouts: {sp.get('gateway_timeouts')}\n\n") if sp else ""
    rows = ["| TLS | proto | routes | body | conns | offered rps | reps | achieved ok rps (median, min..max) | MB/s | p50 ms | p95 ms | p99 ms (median, min..max) | "
            "generator lag p50 / p99 ms | latency floor-dominated | error rate (median, max) | gw CPU us/req (approx) | gw RSS MiB | "
            "req/client conn | upstream conns opened | flags |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for x in r["rows"]:
        if "summary" not in x:  # pre-protocol result files
            lg = x["loadgen"]
            q, l = lg.get("requests", {}), lg.get("latency_ms", {})
            rows.append(f"| {x['tls']} | h1 | 1 | 1k | - | {x['offered_rps']:g} | 1 | {q.get('achieved_ok_rps')} | n/a | {f(l.get('p50'))} | {f(l.get('p95'))} | "
                        f"{f(l.get('p99'))} | n/a | n/a | {f(q.get('error_rate'), 5)} | {x['gateway_cpu_us_per_ok_request_approx']} | n/a | n/a | n/a | "
                        f"{', '.join(x['generator_flags']) or '-'} |")
            continue
        m = x["summary"]
        rng = lambda k, nd=2: f"{f(m[k]['median'], nd)} ({f(m[k]['min'], nd)}..{f(m[k]['max'], nd)})"  # noqa: E731
        med = lambda k, nd=1: f(m.get(k, {}).get("median"), nd)  # noqa: E731
        rss = m.get("gateway_rss_kib", {}).get("median")
        proto = x.get("proto", "h1") + ({"h2 over TLS (ALPN)": " (ALPN)", "h2c prior knowledge": " (h2c)"}.get(x.get("h2_mode"), ""))
        rows.append(f"| {x['tls']} | {proto} | {x.get('routes', 1)} | {x.get('body', '1k')} | {x['conns']} | {x['offered_rps']:g} | {m['repetitions']} | "
                    f"{rng('achieved_ok_rps', 1)} | {med('achieved_ok_body_MBps', 2)} | "
                    f"{f(m['p50_ms']['median'])} | {f(m['p95_ms']['median'])} | {rng('p99_ms')} | "
                    f"{f(m['generator_lag_p50_ms']['median'])} / {f(m['generator_lag_p99_ms']['median'])} | "
                    f"{m['latency_floor_dominated']} | {f(m['error_rate']['median'], 5)}, {f(m['error_rate']['max'], 5)} | "
                    f"{f(m['gateway_cpu_us_per_ok_request_approx']['median'], 1)} | {f(rss / 1024, 1) if rss else 'n/a'} | "
                    f"{med('requests_per_client_connection')} | {med('upstream_connections_opened', 0)} | {', '.join(m['flags']) or '-'} |")
    return head + "\n".join(rows)


RENDER = {"conns": conns, "rss": rss, "apply": apply, "errors": errors, "sweep": sweep}
TITLE = {"conns": "Connection scale (PRD: 10k MVP, 100k stretch)", "rss": "Idle RSS (PRD: <= 50 MiB minimal config)",
         "apply": "Config apply time (PRD: p99 <= 1 s for 1k routes)", "errors": "Gateway-caused error rate (PRD: < 0.1%)",
         "sweep": "Throughput / latency sweep (indicative)"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--out")
    a = ap.parse_args()
    out = []
    for name in RENDER:
        path = os.path.join(a.dir, f"{name}.json")
        if not os.path.exists(path):
            continue
        doc = json.load(open(path))
        out.append(f"### {TITLE[name]}\n\n> {doc['label']}\n> run {doc['meta']['utc']}, binary {doc['meta']['binary_sha256'][:12]}, "
                   f"{doc['meta']['build_info']}\n\n{RENDER[name](doc['result'])}\n")
    text = "\n".join(out)
    if a.out:
        open(a.out, "w").write(text)
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
