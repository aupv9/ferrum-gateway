#!/usr/bin/env python3
"""Emit N HTTPRoutes (YAML, one multi-doc stream) for the k8s scale test.

usage: gen_routes.py <start> <count> [--ns ferrum-scale] [--gateway scale] [--prefix r]
Route i has a pseudo-random (sha1-derived, so gzip is not flattered) hostname and path; backends rotate
be-a / be-b / churn by i % 3 (churn = selector-less Service whose EndpointSlices the churn driver mutates).
Each route has two rules (a path rule with a ReplacePrefixMatch rewrite, and a catch-all) to be realistic.
"""
import argparse, hashlib

BACKENDS = ["be-a", "be-b", "churn"]

def host(i):  return "h%s.scale.test" % hashlib.sha1(b"host%d" % i).hexdigest()[:12]
def path(i):  return "/%s" % hashlib.sha1(b"path%d" % i).hexdigest()[:8]

def route(i, ns, gw, prefix):
    be = BACKENDS[i % 3]
    return f"""apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: {prefix}-{i:05d}
  namespace: {ns}
  labels: {{ferrum-scale: "1"}}
spec:
  parentRefs: [{{name: {gw}}}]
  hostnames: ["{host(i)}"]
  rules:
    - matches: [{{path: {{type: PathPrefix, value: {path(i)}}}}}]
      filters: [{{type: URLRewrite, urlRewrite: {{path: {{type: ReplacePrefixMatch, replacePrefixMatch: /}}}}}}]
      backendRefs: [{{name: {be}, port: 8080}}]
    - backendRefs: [{{name: {be}, port: 8080}}]
"""

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("start", type=int); ap.add_argument("count", type=int)
    ap.add_argument("--ns", default="ferrum-scale"); ap.add_argument("--gateway", default="scale")
    ap.add_argument("--prefix", default="r"); ap.add_argument("--hosts", action="store_true", help="print hostnames only")
    a = ap.parse_args()
    for i in range(a.start, a.start + a.count):
        print(host(i) if a.hosts else "---\n" + route(i, a.ns, a.gateway, a.prefix), end="\n" if a.hosts else "")
