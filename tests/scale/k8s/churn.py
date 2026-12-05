#!/usr/bin/env python3
"""Endpoint-churn driver: N EndpointSlice changes per second for a duration, via `kubectl proxy`.

usage: churn.py <proxy-port> <ns> <rate/s> <seconds> <ip,ip,ip> [log]
Selector-less Service `churn` (port 8080) owns EndpointSlice `churn-a` (managed-by ferrum-scale-churn) listing a rotating
non-empty subset of the given real pod IPs (so traffic to it never has zero endpoints). 80% of the changes PATCH
churn-a (new subset), 10% DELETE churn-b, 10% CREATE churn-b (a second slice, one address) -> create/patch/delete mix.
Prints one JSON line per 60 s (changes done, errors, p50/p99 ms of the API call) and a final summary.
"""
import http.client, json, random, sys, time

port, ns, rate, secs, ips = int(sys.argv[1]), sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), sys.argv[5].split(",")
random.seed(7)
c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
BASE = f"/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices"
LBL = {"kubernetes.io/service-name": "churn", "endpointslice.kubernetes.io/managed-by": "ferrum-scale-churn"}

def req(method, path, body=None, ctype="application/json"):
    global c
    h = {"Content-Type": ctype}
    for attempt in (0, 1):
        try:
            c.request(method, path, json.dumps(body) if body is not None else None, h)
            r = c.getresponse(); data = r.read()
            return r.status, data
        except Exception:
            c.close(); c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    return 0, b""

def eps(sub): return [{"addresses": [a], "conditions": {"ready": True}} for a in sub]
def slice_body(name, sub):
    return {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": {"name": name, "namespace": ns, "labels": LBL},
            "addressType": "IPv4", "ports": [{"name": "", "port": 8080, "protocol": "TCP"}], "endpoints": eps(sub)}

cur = list(ips)
st, _ = req("GET", f"{BASE}/churn-a")
if st == 404: req("POST", BASE, slice_body("churn-a", cur))
b_exists = req("GET", f"{BASE}/churn-b")[0] == 200
t0 = time.time(); n = 0; errs = 0; lat = []; wn = 0; werr = 0; wstart = t0; total_lat = []
interval = 1.0 / rate
while time.time() - t0 < secs:
    due = t0 + n * interval
    now = time.time()
    if due > now: time.sleep(due - now)
    r = random.random(); ts = time.time()
    if r < 0.8:
        while True:
            k = random.randint(1, len(ips)); sub = random.sample(ips, k)
            if sorted(sub) != sorted(cur): break
        st, _ = req("PATCH", f"{BASE}/churn-a", {"endpoints": eps(sub)}, "application/merge-patch+json"); ok = st == 200
        if ok: cur = sub
    elif b_exists:
        st, _ = req("DELETE", f"{BASE}/churn-b"); ok = st in (200, 404); b_exists = False
    else:
        st, _ = req("POST", BASE, slice_body("churn-b", [random.choice(ips)])); ok = st in (201, 409); b_exists = True
    ms = (time.time() - ts) * 1000; lat.append(ms); total_lat.append(ms)
    n += 1; wn += 1
    if not ok: errs += 1; werr += 1
    if time.time() - wstart >= 60:
        s = sorted(lat)
        print(json.dumps({"t": int(time.time()), "changes": wn, "errors": werr, "rate": round(wn / (time.time() - wstart), 2),
                          "p50_ms": round(s[len(s)//2], 1), "p99_ms": round(s[int(len(s)*.99)], 1)}), flush=True)
        lat = []; wn = 0; werr = 0; wstart = time.time()
s = sorted(total_lat) or [0]
print(json.dumps({"summary": True, "changes": n, "errors": errs, "elapsed_s": round(time.time() - t0, 1),
                  "p50_ms": round(s[len(s)//2], 1), "p99_ms": round(s[int(len(s)*.99)], 1), "max_ms": round(s[-1], 1)}), flush=True)
