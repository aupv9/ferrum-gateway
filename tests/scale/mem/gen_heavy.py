#!/usr/bin/env python3
"""Emit N 'heavy' HTTPRoutes (multi-doc YAML) to push the config Secret toward MAX_SECRET_BYTES with few routes.

usage: gen_heavy.py <start> <count> [--ns ferrum-scale] [--gateway scale] [--rules 2] [--matches 4] [--headers 8] [--query 8]
Route i: one ~200 character hostname (3 labels of 60 hex characters, sha1-derived so gzip cannot flatter it),
`rules` rules x `matches` matches, every match with a 180-char path, `headers` Exact header matches and `query`
Exact query matches whose names/values are hex. Backend rotates be-a/be-b (never the endpoint-less 'churn' Service).
"""
import argparse, hashlib

def hx(tag, n):
    out, k = "", 0
    while len(out) < n:
        out += hashlib.sha1(f"{tag}-{k}".encode()).hexdigest(); k += 1
    return out[:n]

def route(i, a):
    host = ".".join(hx(f"h{i}-{j}", 60) for j in range(3)) + ".heavy.test"
    rules = []
    for r in range(a.rules):
        matches = []
        for m in range(a.matches):
            t = f"{i}-{r}-{m}"
            hdr = ", ".join(f'{{name: "x-{hx(t+"hn"+str(k),20)}", value: "{hx(t+"hv"+str(k),100)}"}}' for k in range(a.headers))
            qp = ", ".join(f'{{name: "q{hx(t+"qn"+str(k),20)}", value: "{hx(t+"qv"+str(k),100)}"}}' for k in range(a.query))
            matches.append(f'{{path: {{type: PathPrefix, value: "/{hx(t+"p",180)}"}}, headers: [{hdr}], queryParams: [{qp}]}}')
        rules.append("    - matches: [" + ",\n      ".join(matches) + f"]\n      backendRefs: [{{name: {'be-a' if i % 2 == 0 else 'be-b'}, port: 8080}}]")
    return f"""apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: heavy-{i:05d}
  namespace: {a.ns}
  labels: {{ferrum-scale: "heavy"}}
spec:
  parentRefs: [{{name: {a.gateway}}}]
  hostnames: ["{host}"]
  rules:
""" + "\n".join(rules) + "\n"

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("start", type=int); ap.add_argument("count", type=int)
    ap.add_argument("--ns", default="ferrum-scale"); ap.add_argument("--gateway", default="scale")
    ap.add_argument("--rules", type=int, default=2); ap.add_argument("--matches", type=int, default=4)
    ap.add_argument("--headers", type=int, default=8); ap.add_argument("--query", type=int, default=8)
    a = ap.parse_args()
    for i in range(a.start, a.start + a.count):
        print("---\n" + route(i, a), end="")
