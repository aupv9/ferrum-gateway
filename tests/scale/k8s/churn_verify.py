#!/usr/bin/env python3
"""Endpoint-correctness churn soak for the Ferrum Gateway Kubernetes data plane (indicative, single host).

Round 4's churn soak proved control-plane stability only. This harness checks that the data plane routes to the CURRENT
endpoint set while endpoints really change:

  * self-identifying busybox backends (body `pod=<name> ip=<ip>`) behind N HTTPRoutes (default 100) that rotate over four Services:
      be-static  Deployment, never changes (control)
      be-scale   Deployment, scaled up/down at random: pods and their IPs disappear
      be-ready   Deployment, readiness toggled per pod (CGI /cgi-bin/ctl?off|on): endpoints flip ready=false, the pod keeps serving
      ghost      selector-less Service, hand-managed EndpointSlice over a pool of standalone pods: addresses are added, removed,
                 and removed-then-killed (pod deleted, grace 0, so the old IP no longer serves) and the pool is refilled with new IPs
  * a single in-cluster driver pod (one clock for every timestamp) that runs the churn actors, three watches (EndpointSlices, Pods)
    that record the valid endpoint set per Service with a timestamp, and an OPEN-LOOP load generator (fixed schedule, N worker
    threads with keep-alive connections, latency measured from the real send, schedule lag recorded)
  * offline analysis: per response, was the backend in the valid set at send time; measured convergence delay; errors attributable
    to stale endpoints; verdict with explicit thresholds.

usage (host):
  churn_verify.py run     [--ns ferrum-churn2] [--routes 100] [--duration 3600] [--rate 150] [--conns 24] [--interval 3]
                          [--out DIR] [--keep]        deploy, run, collect, analyse, delete the namespace
                          [--no-connect-sampling] [--negative-control [--nc-delay 30] [--nc-freeze 60]
                           [--controller-ns ferrum-system] [--controller-deploy ferrum-controller]]
  churn_verify.py analyze DIR [--window 5] [--allow-no-connect-signal]   re-run the analysis on collected output
  Normal runs also sample the data plane's upstream_connect_failures_total{kind} about once per second (host side,
  `kubectl exec` into the data-plane pod: the ops port is loopback by design) into connect_failures.jsonl.
  --negative-control freezes endpoint propagation (controller Deployment scaled to 0 for --nc-freeze s while churn continues,
  always restored) and requires the verdict to FAIL on both serving-removed and kill-type staleness.
  (churn_verify.py incluster  is the entry point inside the driver pod; it is not for manual use)
Output in DIR: requests.csv.gz, events.jsonl, meta.json, results.json, results.txt (small: ~3 MB for an hour at 150 req/s).
"""
import argparse, bisect, collections, gzip, hashlib, http.client, json, os, random, re, signal, socket, ssl, subprocess, sys, threading, time

_WALL0, _MONO0 = time.time(), time.monotonic()


def now():
    """Wall-clock-anchored MONOTONIC time. Every timestamp (requests, watch events, churn actions) uses this one clock, so a
    VM wall-clock step during the run cannot produce negative latencies or reorder events (the 60 min run recorded steps of about
    0.1 s with time.time(); see docs/benchmarks/k8s-churn-verify.md section 8)."""
    return _WALL0 + (time.monotonic() - _MONO0)


HERE = os.path.dirname(os.path.abspath(__file__))
SERVICES = ["be-static", "be-scale", "be-ready", "ghost"]
BACKEND_PORT = 8080
IDENT = re.compile(rb"pod=(\S+) ip=(\S+)")
BACKEND_SCRIPT = r"""
mkdir -p /www/cgi-bin
echo "pod=$POD_NAME ip=$POD_IP" > /www/index.html
printf '#!/bin/sh\nif [ "$QUERY_STRING" = off ]; then touch /tmp/notready; fi\nif [ "$QUERY_STRING" = on ]; then rm -f /tmp/notready; fi\nif [ -e /tmp/notready ]; then echo "Status: 503 Service Unavailable"; echo "Content-Type: text/plain"; echo; echo notready; else echo "Content-Type: text/plain"; echo; echo ready; fi\n' > /www/cgi-bin/ctl
chmod +x /www/cgi-bin/ctl
exec httpd -f -p 8080 -h /www
"""


# ----------------------------------------------------------------------------------------------------------------- manifests
def hash8(ns, gw): return hashlib.sha256(f"{ns}/{gw}".encode()).hexdigest()[:8]
def host(i): return "h%05d.churn.test" % i
def svc_of(i): return SERVICES[i % len(SERVICES)]


def pod_template(app, env_name=True):
    return {"terminationGracePeriodSeconds": 0, "containers": [{
        "name": "echo", "image": "busybox:1.37", "imagePullPolicy": "IfNotPresent", "command": ["sh", "-c", BACKEND_SCRIPT],
        "env": [{"name": "POD_NAME", "valueFrom": {"fieldRef": {"fieldPath": "metadata.name"}}},
                {"name": "POD_IP", "valueFrom": {"fieldRef": {"fieldPath": "status.podIP"}}}],
        "ports": [{"containerPort": BACKEND_PORT}],
        "readinessProbe": {"httpGet": {"path": "/cgi-bin/ctl", "port": BACKEND_PORT}, "periodSeconds": 1, "failureThreshold": 1}}]}


def manifests(ns, gw, routes, driver_image):
    items = [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "driver", "namespace": ns}},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "driver", "namespace": ns}, "rules": [
            {"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list", "watch", "create", "delete"]},
            {"apiGroups": [""], "resources": ["services"], "verbs": ["get", "list"]},
            {"apiGroups": ["apps"], "resources": ["deployments", "deployments/scale"], "verbs": ["get", "list", "patch", "update"]},
            {"apiGroups": ["discovery.k8s.io"], "resources": ["endpointslices"],
             "verbs": ["get", "list", "watch", "create", "update", "patch", "delete"]}]},
        {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "driver", "namespace": ns},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "driver"},
         "subjects": [{"kind": "ServiceAccount", "name": "driver", "namespace": ns}]},
        {"apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway", "metadata": {"name": gw, "namespace": ns},
         "spec": {"gatewayClassName": "ferrum", "listeners": [
             {"name": "http", "port": 80, "protocol": "HTTP", "allowedRoutes": {"namespaces": {"from": "Same"}}}]}},
    ]
    for name, reps in (("be-static", 2), ("be-scale", 3), ("be-ready", 4)):
        items.append({"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": name, "namespace": ns},
                      "spec": {"replicas": reps, "selector": {"matchLabels": {"app": name}},
                               "template": {"metadata": {"labels": {"app": name}}, "spec": pod_template(name)}}})
        items.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": name, "namespace": ns},
                      "spec": {"selector": {"app": name}, "ports": [{"port": BACKEND_PORT, "targetPort": BACKEND_PORT}]}})
    items.append({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "ghost", "namespace": ns},
                  "spec": {"ports": [{"port": BACKEND_PORT, "targetPort": BACKEND_PORT}]}})
    for i in range(routes):
        items.append({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                      "metadata": {"name": "r-%05d" % i, "namespace": ns, "labels": {"churn-verify": "1"}},
                      "spec": {"parentRefs": [{"name": gw}], "hostnames": [host(i)],
                               "rules": [{"backendRefs": [{"name": svc_of(i), "port": BACKEND_PORT}]}]}})
    return {"apiVersion": "v1", "kind": "List", "items": items}


def driver_pod(ns, image, args_json):
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "driver", "namespace": ns, "labels": {"app": "driver"}},
            "spec": {"serviceAccountName": "driver", "terminationGracePeriodSeconds": 0, "restartPolicy": "Never",
                     "containers": [{"name": "driver", "image": image, "imagePullPolicy": "IfNotPresent",
                                     "command": ["sh", "-c", "python3 -u /scripts/churn_verify.py incluster > /out/driver.log 2>&1; touch /out/DONE; sleep 3600"],
                                     "env": [{"name": "CV_CFG", "value": args_json}],
                                     "volumeMounts": [{"name": "scripts", "mountPath": "/scripts"}, {"name": "out", "mountPath": "/out"}]}],
                     "volumes": [{"name": "scripts", "configMap": {"name": "churn-verify-script"}}, {"name": "out", "emptyDir": {}}]}}


# ------------------------------------------------------------------------------------------------------- in-cluster driver
class K8s:
    def __init__(self):
        sa = "/var/run/secrets/kubernetes.io/serviceaccount"
        self.token = open(sa + "/token").read().strip()
        self.ctx = ssl.create_default_context(cafile=sa + "/ca.crt")
        self.host = os.environ["KUBERNETES_SERVICE_HOST"]; self.port = int(os.environ.get("KUBERNETES_SERVICE_PORT", "443"))
        self.ns = open(sa + "/namespace").read().strip()

    def _conn(self, timeout):
        return http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=self.ctx)

    def call(self, method, path, body=None, ctype="application/json", timeout=15):
        c = self._conn(timeout)
        try:
            c.request(method, path, json.dumps(body) if body is not None else None,
                      {"Authorization": "Bearer " + self.token, "Content-Type": ctype, "Accept": "application/json"})
            r = c.getresponse(); data = r.read()
            return r.status, (json.loads(data) if data else {})
        finally:
            c.close()

    def watch(self, path, on_event, stop):
        """list + watch loop; on_event(type, obj, initial). Reconnects until stop is set."""
        while not stop.is_set():
            try:
                st, lst = self.call("GET", path)
                if st != 200: time.sleep(1); continue
                for o in lst.get("items", []): on_event("ADDED", o, True)
                rv = lst["metadata"]["resourceVersion"]
                c = self._conn(330)
                c.request("GET", f"{path}?watch=true&allowWatchBookmarks=true&timeoutSeconds=300&resourceVersion={rv}",
                          headers={"Authorization": "Bearer " + self.token})
                r = c.getresponse()
                while not stop.is_set():
                    line = r.readline()
                    if not line: break
                    ev = json.loads(line)
                    if ev["type"] == "ERROR": break
                    if ev["type"] != "BOOKMARK": on_event(ev["type"], ev["object"], False)
                c.close()
            except Exception as e:
                if not stop.is_set(): time.sleep(1)


class Recorder:
    """Thread-safe JSONL event log."""
    def __init__(self, path): self.f = open(path, "w"); self.lock = threading.Lock()
    def log(self, **kw):
        kw.setdefault("t", now())
        with self.lock: self.f.write(json.dumps(kw, separators=(",", ":")) + "\n"); self.f.flush()


def incluster():
    cfg = json.loads(os.environ["CV_CFG"]); cm = json.load(open("/scripts/cfg.json"))
    cfg.update(cm)
    out = "/out"; k = K8s(); ns = k.ns; rec = Recorder(out + "/events.jsonl"); stop = threading.Event()
    rng = random.Random(cfg["seed"])
    BASE = f"/api/v1/namespaces/{ns}"; EPS = f"/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices"

    # ---- watches: valid set per Service (EndpointSlices) and pod lifecycle (Pods)
    slices = {}; sets = {s: None for s in SERVICES}; lock = threading.Lock(); pods = {}
    def on_slice(typ, o, initial):
        svc = o["metadata"].get("labels", {}).get("kubernetes.io/service-name")
        if svc not in sets: return
        name = o["metadata"]["name"]
        with lock:
            if typ == "DELETED": slices.pop(name, None)
            else:
                ready = set()
                for e in o.get("endpoints") or []:
                    if (e.get("conditions") or {}).get("ready", True) is not False: ready.update(e.get("addresses") or [])
                slices[name] = (svc, ready)
            cur = set()
            for sv, ips in slices.values():
                if sv == svc: cur |= ips
            if sets[svc] is None or cur != sets[svc]:
                sets[svc] = cur; rec.log(kind="valid_set", svc=svc, ips=sorted(cur))
    def on_pod(typ, o, initial):
        md = o["metadata"]; st = o.get("status", {}); name = md["name"]; ip = st.get("podIP")
        ready = any(c["type"] == "Ready" and c["status"] == "True" for c in st.get("conditions", []))
        term = bool(md.get("deletionTimestamp")); app = md.get("labels", {}).get("app")
        prev = pods.get(name)
        if typ == "DELETED":
            pods.pop(name, None); rec.log(kind="pod", ev="deleted", name=name, ip=ip, app=app); return
        cur = (ip, ready, term)
        pods[name] = {"ip": ip, "ready": ready, "term": term, "app": app}
        if prev is None or (prev["ip"], prev["ready"], prev["term"]) != cur:
            ev = "terminating" if term and (prev is None or not prev["term"]) else ("ready" if ready and (prev is None or not prev["ready"]) else "seen")
            rec.log(kind="pod", ev=ev, name=name, ip=ip, app=app, ready=ready)
    threads = [threading.Thread(target=k.watch, args=(EPS, on_slice, stop), daemon=True),
               threading.Thread(target=k.watch, args=(BASE + "/pods", on_pod, stop), daemon=True)]
    for t in threads: t.start()

    # ---- ghost pool (standalone pods) + hand-managed EndpointSlice
    counter = [0]
    def new_ghost():
        counter[0] += 1; name = f"ghost-{counter[0]}"
        k.call("POST", BASE + "/pods", {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "labels": {"app": "ghost"}},
                                        "spec": pod_template("ghost")})
        return name
    def ghost_ready(exclude=()):
        with lock: return sorted((p["ip"], n) for n, p in pods.items() if p["app"] == "ghost" and p["ready"] and not p["term"] and p["ip"] and p["ip"] not in exclude)
    def ghost_alive():
        with lock: return sum(1 for p in pods.values() if p["app"] == "ghost" and not p["term"])
    for _ in range(cfg["ghost_pool"]): new_ghost()
    def pool_manager():
        while not stop.is_set():
            try:
                if ghost_alive() < cfg["ghost_pool"]: new_ghost()
            except Exception: pass
            time.sleep(0.5)
    threading.Thread(target=pool_manager, daemon=True).start()
    def eps(ips): return [{"addresses": [a], "conditions": {"ready": True}} for a in ips]
    def wait_for(pred, secs, what):
        end = now() + secs
        while now() < end:
            if pred(): return True
            time.sleep(0.5)
        print("TIMEOUT waiting for", what, flush=True); return False
    wait_for(lambda: len(ghost_ready()) >= 3, 120, "ghost pods")
    slice_ips = [ip for ip, _ in ghost_ready()[:3]]
    k.call("POST", EPS, {"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "metadata": {
        "name": "ghost-a", "namespace": ns, "labels": {"kubernetes.io/service-name": "ghost", "endpointslice.kubernetes.io/managed-by": "churn-verify"}},
        "addressType": "IPv4", "ports": [{"name": "", "port": BACKEND_PORT, "protocol": "TCP"}], "endpoints": eps(slice_ips)})
    # ---- data plane address, then wait until every Service has a valid set and every route serves
    dp = None
    def find_dp():
        nonlocal dp
        st, o = k.call("GET", BASE + f"/services?labelSelector=ferrum.io/gateway-hash%3D{cfg['gw_hash']}")
        if st == 200 and o.get("items"): dp = o["items"][0]["spec"]["clusterIP"]
        return dp is not None
    wait_for(find_dp, 120, "data plane service")
    wait_for(lambda: all(v for v in sets.values()), 120, "valid sets")
    hosts = cfg["hosts"]; hsvc = cfg["host_svc"]
    def probe(h):
        try:
            c = http.client.HTTPConnection(dp, 80, timeout=3); c.request("GET", "/", headers={"Host": h}); r = c.getresponse(); r.read(); c.close()
            return r.status == 200
        except Exception: return False
    ok = wait_for(lambda: all(probe(h) for h in hosts[: max(8, len(SERVICES) * 2)]) , 180, "routes serving")
    pending = set(hosts); end = now() + 180
    while pending and now() < end:
        pending = {h for h in pending if not probe(h)}
        if pending: time.sleep(1)
    print("warmup: routes not yet serving:", len(pending), flush=True)

    # ---- load generator (open loop)
    t_start = now() + 2; t_end = t_start + cfg["duration"]; rate = cfg["rate"]
    out_gz = gzip.open(out + "/requests.csv.gz", "wt", compresslevel=6); gz_lock = threading.Lock()
    out_gz.write("t,code,ip,lat_ms,err,host,lag_ms\n")
    counter_n = [0]; ncl = threading.Lock(); identity = {}; stats = collections.Counter()
    def worker(wid):
        r = random.Random(cfg["seed"] * 1000 + wid); buf = []; conn = None
        while True:
            with ncl: n = counter_n[0]; counter_n[0] += 1
            due = t_start + n / rate
            if due >= t_end: break
            d = due - now()
            if d > 0: time.sleep(d)
            hi = r.randrange(len(hosts)); ts = now(); lag = (ts - due) * 1000
            code = 0; ip = ""; err = ""
            try:
                if conn is None: conn = http.client.HTTPConnection(dp, 80, timeout=cfg["timeout"])
                conn.request("GET", "/", headers={"Host": hosts[hi]}); resp = conn.getresponse(); body = resp.read(); code = resp.status
                m = IDENT.search(body)
                if m: ip = m.group(2).decode(); identity.setdefault(ip, m.group(1).decode())
                if code == 200 and not m: err = "badbody"
                elif code != 200: err = "http%d" % code
                if resp.will_close: conn.close(); conn = None
            except socket.timeout: err = "timeout"; conn = None
            except ConnectionResetError: err = "reset"; conn = None
            except ConnectionRefusedError: err = "refused"; conn = None
            except (http.client.RemoteDisconnected, BrokenPipeError): err = "closed"; conn = None
            except Exception as e: err = "exc_" + type(e).__name__; conn = None
            lat = (now() - ts) * 1000
            buf.append("%.3f,%d,%s,%.1f,%s,%d,%.1f\n" % (ts, code, ip, lat, err, hi, lag))
            if len(buf) >= 64:
                with gz_lock: out_gz.write("".join(buf))
                buf = []
        with gz_lock: out_gz.write("".join(buf))
    wthreads = [threading.Thread(target=worker, args=(i,)) for i in range(cfg["conns"])]
    for t in wthreads: t.start()

    # ---- churn actors (sequential), after a quiet lead-in, stopping before the end so late changes can converge
    rec.log(kind="run", ev="start", t_start=t_start, t_end=t_end, dp=dp)
    open(out + "/STARTED", "w").write(str(t_start))
    def act(kind, svc, fn):
        ti = now()
        try: detail = fn()
        except Exception as e: detail = {"error": repr(e)}
        rec.log(kind="action", action=kind, svc=svc, t_issue=ti, t_ack=now(), **(detail or {}))
    flagged = set()
    def a_scale():
        st, o = k.call("GET", BASE.replace("/api/v1", "/apis/apps/v1") + "/deployments/be-scale/scale")
        cur = o["spec"]["replicas"]; n = rng.choice([x for x in range(2, 7) if x != cur])
        st, _ = k.call("PATCH", BASE.replace("/api/v1", "/apis/apps/v1") + "/deployments/be-scale/scale", {"spec": {"replicas": n}}, "application/merge-patch+json")
        return {"from": cur, "to": n, "status": st}
    def a_ready():
        with lock: cand = sorted((p["ip"], nme) for nme, p in pods.items() if p["app"] == "be-ready" and p["ip"] and not p["term"])
        flagged.intersection_update({c[0] for c in cand})
        ready_now = [c for c in cand if c[0] not in flagged and c[0] in (sets["be-ready"] or set())]
        if flagged and (len(ready_now) <= 1 or rng.random() < 0.5):
            ip = rng.choice(sorted(flagged)); mode = "on"
        elif len(ready_now) >= 2:
            ip = rng.choice(ready_now)[0]; mode = "off"
        else: return {"skipped": "no candidate"}
        c = http.client.HTTPConnection(ip, BACKEND_PORT, timeout=3)
        try: c.request("GET", "/cgi-bin/ctl?" + mode); c.getresponse().read()
        finally: c.close()
        (flagged.add if mode == "off" else flagged.discard)(ip)
        return {"ip": ip, "mode": mode}
    def put_slice(ips):
        st, _ = k.call("PATCH", EPS + "/ghost-a", {"endpoints": eps(ips)}, "application/merge-patch+json"); return st
    def a_slice():
        avail = ghost_ready(exclude=slice_ips)
        ops = []
        if avail and len(slice_ips) < cfg["ghost_pool"] - 1: ops += ["add", "add"]
        if len(slice_ips) > 1: ops += ["remove", "kill", "kill"]
        if not ops: return {"skipped": "no op"}
        op = rng.choice(ops)
        if op == "add":
            ip = rng.choice(avail)[0]; slice_ips.append(ip); return {"op": "add", "ip": ip, "status": put_slice(slice_ips)}
        ip = rng.choice(slice_ips); slice_ips.remove(ip); st = put_slice(slice_ips)
        if op == "kill":
            with lock: nm = next((n for n, p in pods.items() if p["ip"] == ip), None)
            if nm: k.call("DELETE", BASE + f"/pods/{nm}?gracePeriodSeconds=0", {"gracePeriodSeconds": 0})
            return {"op": "kill", "ip": ip, "pod": nm, "status": st, "dead_after_remove": True}
        return {"op": "remove", "ip": ip, "status": st}
    plan = [("scale", "be-scale", a_scale), ("ready", "be-ready", a_ready), ("slice", "ghost", a_slice)]
    quiet = min(10.0, cfg["duration"] * 0.1); tail = min(10.0, cfg["duration"] * 0.1)
    time.sleep(max(0, t_start + quiet - now())); i = 0
    while now() < t_end - tail:
        kind, svc, fn = plan[i % len(plan)]; i += 1
        act(kind, svc, fn)
        time.sleep(max(0.05, cfg["interval"] * rng.uniform(0.75, 1.25)))
    for t in wthreads: t.join()
    time.sleep(3)
    out_gz.close(); stop.set()
    rec.log(kind="run", ev="end")
    json.dump({"cfg": cfg, "identity": identity, "t_start": t_start, "t_end": t_end, "dp": dp, "actions": i, "n_requests": counter_n[0],
               "pods_final": pods}, open(out + "/meta.json", "w"))
    print("driver finished: actions", i, "requests", counter_n[0], flush=True)


# ----------------------------------------------------------------------------------------------------------------- analysis
def pct(v, p):
    if not v: return None
    s = sorted(v); return round(s[min(len(s) - 1, int(len(s) * p / 100.0))], 3)

def dist(v):
    return {"n": len(v), "min": pct(v, 0), "p50": pct(v, 50), "p90": pct(v, 90), "p99": pct(v, 99), "max": round(max(v), 3) if v else None}

CONNECT_KINDS = ("refused", "timeout", "unreachable", "other")

def merge_windows(ws):
    out = []
    for a, b in sorted(ws):
        if out and a <= out[-1][1]: out[-1][1] = max(out[-1][1], b)
        else: out.append([a, b])
    return out

def connect_failure_report(rows, windows, t_lo, t_hi, slack=1.0, max_gap=3.0):
    """Attribute data-plane connect-failure counter deltas to time intervals.

    rows: samples {"t", "pod", "counts": {kind: cumulative}} (empty or missing counts = failed scrape, ignored).
    windows: [(start, end)] during which a connect failure is an expected kill-race cost (a dead address was removed or its pod
    died less than the convergence window ago). A delta between two samples (t0, t1] is `in_window` if the whole interval lies
    inside a window extended by `slack` on both sides (watch latency, sampling period), `stale_after_window` if it lies entirely outside every window (the failure happened after
    removal + convergence window: a stale endpoint), `straddling` if it overlaps a window edge (benefit of the doubt: reported, not
    counted as stale). Counter decreases (pod restart) count the new value as the delta and are reported."""
    wins = merge_windows([(a - slack, b + slack) for a, b in windows])
    bypod = collections.defaultdict(list)
    for r in rows:
        if r.get("counts"): bypod[r["pod"]].append((r["t"], r["counts"]))
    tot = collections.Counter(); inw = collections.Counter(); stale = collections.Counter(); strad = collections.Counter()
    restarts = 0; n_samples = 0; covered = 0.0; gaps = 0; stale_events = []
    for pod, ss in bypod.items():
        ss.sort(key=lambda x: x[0]); n_samples += len(ss)
        for (t0, c0), (t1, c1) in zip(ss, ss[1:]):
            if t1 < t_lo or t0 > t_hi: continue
            if t1 - t0 <= max_gap: covered += min(t1, t_hi) - max(t0, t_lo)
            else: gaps += 1
            for kd in CONNECT_KINDS:
                dv = c1.get(kd, 0) - c0.get(kd, 0)
                if dv < 0: dv = c1.get(kd, 0); restarts += 1
                if dv <= 0: continue
                tot[kd] += dv
                inside = any(a <= t0 and t1 <= b for a, b in wins)
                outside = not any(a < t1 and t0 < b for a, b in wins)
                if inside: inw[kd] += dv
                elif outside: stale[kd] += dv; stale_events.append({"t0": round(t0, 3), "t1": round(t1, 3), "pod": pod, "kind": kd, "n": dv})
                else: strad[kd] += dv
    span = max(t_hi - t_lo, 1e-9)
    wcov = sum(max(0.0, min(b, t_hi) - max(a, t_lo)) for a, b in wins) / span
    return {"samples": n_samples, "sample_coverage": round(min(1.0, covered / span), 3), "gaps_over_max": gaps, "counter_resets": restarts,
            "total": dict(tot), "in_window": dict(inw), "straddling": dict(strad), "stale_after_window": dict(stale),
            "stale_after_window_total": sum(stale.values()), "window_coverage_of_run": round(min(1.0, wcov), 3),
            "stale_events_sample": stale_events[:10], "slack_s": slack}

def analyze(d, window=5.0, max_unexplained=0.001, max_stale_err=0.01, early_tol=1.0, min_rate=1.0, require_connect_signal=True):
    meta = json.load(open(d + "/meta.json")); cfg = meta["cfg"]; hsvc = cfg["host_svc"]
    events = [json.loads(l) for l in open(d + "/events.jsonl")]
    # valid-set timelines (watch receive time; one clock)
    tl = {s: [] for s in SERVICES}
    for e in events:
        if e["kind"] == "valid_set": tl[e["svc"]].append((e["t"], frozenset(e["ips"])))
    times = {s: [x[0] for x in v] for s, v in tl.items()}
    def valid_at(svc, t):
        i = bisect.bisect_right(times[svc], t) - 1
        return tl[svc][i][1] if i >= 0 else frozenset()
    # removals / additions per service
    removed = []; added = []
    for s in SERVICES:
        prev = frozenset()
        for idx, (t, cur) in enumerate(tl[s]):
            if idx == 0: prev = cur; continue
            for ip in prev - cur: removed.append((s, ip, t))
            for ip in cur - prev: added.append((s, ip, t))
            prev = cur
    # dead-ip times (pod terminating/deleted) and removal windows during which errors are attributable
    dead = {}
    for e in events:
        if e["kind"] == "pod" and e["ev"] in ("terminating", "deleted") and e.get("ip"): dead.setdefault(e["ip"], e["t"])
    for e in events:
        if e["kind"] == "action" and e.get("dead_after_remove") and e.get("ip"): dead[e["ip"]] = min(dead.get(e["ip"], 1e18), e["t_issue"])
    ip_svc_hist = collections.defaultdict(list)       # ip -> [(svc, t_add, t_remove)]
    # requests
    reqs = []
    with gzip.open(d + "/requests.csv.gz", "rt") as f:
        next(f)
        for line in f:
            t, code, ip, lat, err, h, lag = line.rstrip("\n").split(",")
            reqs.append((float(t), int(code), ip, float(lat), err, int(h), float(lag)))
    reqs.sort()
    per_svc_reqs = {s: [] for s in SERVICES}          # (t, ip) of 200 responses
    nreq = len(reqs); errs = []; stale = []; early = []; foreign = 0; valid = 0; per_svc_n = collections.Counter()
    ever = {s: set().union(*[x[1] for x in tl[s]]) if tl[s] else set() for s in SERVICES}
    last_removal = {}                                   # (svc, ip) -> times removed (sorted)
    for s, ip, t in removed: last_removal.setdefault((s, ip), []).append(t)
    first_add = {}
    for s, ip, t in added: first_add.setdefault((s, ip), []).append(t)
    first_seen = {s: {ip: tl[s][0][0] for ip in tl[s][0][1]} if tl[s] else {} for s in SERVICES}
    for t, code, ip, lat, err, h, lag in reqs:
        svc = hsvc[h]; per_svc_n[svc] += 1
        if code != 200 or err:
            errs.append((t, svc, err or "http%d" % code)); continue
        per_svc_reqs[svc].append((t, ip))
        vs = valid_at(svc, t)
        if ip in vs: valid += 1; continue
        rem = [x for x in last_removal.get((svc, ip), []) if x <= t]
        if rem: stale.append((t, svc, ip, t - rem[-1])); continue
        adds = [x for x in first_add.get((svc, ip), []) if x > t]
        if adds: early.append((t, svc, ip, adds[0] - t)); continue
        if ip in first_seen[svc] and first_seen[svc][ip] > t: early.append((t, svc, ip, first_seen[svc][ip] - t)); continue
        foreign += 1
    # convergence: removals (last request to the removed backend after the removal, until it is re-added) and additions
    rem_delay = {s: [] for s in SERVICES}; add_delay = {s: [] for s in SERVICES}; never_seen = []; rem_censored = 0
    t_run_end = max((r[0] for r in reqs), default=0)
    for s in SERVICES:
        rq = per_svc_reqs[s]; byip = collections.defaultdict(list)
        for t, ip in rq: byip[ip].append(t)
        for ip, ts in byip.items(): ts.sort()
        for (sv, ip, tc) in removed:
            if sv != s: continue
            nxt = min([x for x in first_add.get((s, ip), []) if x > tc], default=1e18)
            if nxt - tc < 0.5: continue
            ts = byip.get(ip, []); lo = bisect.bisect_left(ts, tc); hi = bisect.bisect_left(ts, nxt)
            if t_run_end - tc < window: rem_censored += 1; continue
            rem_delay[s].append(max(0.0, ts[hi - 1] - tc) if hi > lo else 0.0)
        for (sv, ip, tc) in added:
            if sv != s: continue
            nxt = min([x for x in last_removal.get((s, ip), []) if x > tc], default=1e18)
            ts = byip.get(ip, []); lo = bisect.bisect_left(ts, tc)
            if lo < len(ts) and ts[lo] < nxt: add_delay[s].append(ts[lo] - tc)
            elif min(nxt, t_run_end) - tc >= window and t_run_end - tc >= window: never_seen.append((s, ip, tc, round(min(nxt, t_run_end) - tc, 1)))
    # errors: attributable to a stale endpoint if inside [removal, removal + window] of a removal of a dead IP for that service,
    # or [pod death, +window] of a backend of that service
    wins = collections.defaultdict(list)
    for s, ip, t in removed:
        if ip in dead and abs(dead[ip] - t) <= 10: wins[s].append((min(t, dead[ip]), t + window))
    for e in events:
        if e["kind"] == "pod" and e["ev"] == "terminating" and e.get("ip"):
            for s in SERVICES:
                if e["ip"] in ever[s]: wins[s].append((e["t"], e["t"] + window))
    stale_err = []; unexplained = []
    for t, s, kind in errs:
        (stale_err if any(a <= t <= b for a, b in wins[s]) else unexplained).append((t, s, kind))
    lat_ok = [r[3] for r in reqs if r[1] == 200 and not r[4]]; lags = [r[6] for r in reqs]
    span = (reqs[-1][0] - reqs[0][0]) if reqs else 0
    actions = collections.Counter((e["action"], e.get("op") or e.get("mode") or "") for e in events if e["kind"] == "action" and not e.get("skipped"))
    act_err = [e for e in events if e["kind"] == "action" and (e.get("error") or e.get("status") not in (None, 200))]
    stale_buckets = collections.Counter()
    for _, _, _, age in stale:
        stale_buckets["<0.5s" if age < .5 else "<1s" if age < 1 else "<2s" if age < 2 else "<5s" if age < 5 else ">=5s"] += 1
    stale_over = [x for x in stale if x[3] >= window]
    early_over = [x for x in early if x[3] > early_tol]
    all_rem = [x for s in SERVICES for x in rem_delay[s]]; all_add = [x for s in SERVICES for x in add_delay[s]]
    low_rate = {s: round(per_svc_n[s] / span, 2) for s in SERVICES if span and per_svc_n[s] / span < min_rate}
    # data-plane view: connect failures sampled from the gateway's own counter (kind-type staleness is masked from clients by retries)
    allwins = [w for s in SERVICES for w in wins[s]]
    t_lo = min((r[0] for r in reqs), default=0); t_hi = max((r[0] for r in reqs), default=0)
    cf = None
    if os.path.exists(d + "/connect_failures.jsonl"):
        cf = connect_failure_report([json.loads(l) for l in open(d + "/connect_failures.jsonl") if l.strip()], allwins, t_lo, t_hi)
    if cf is None:
        cf_checks = [("stale_connect_failures_after_window", "not measured (no connect_failures.jsonl)", "== 0 failures after removal + window; absent signal fails unless --allow-no-connect-signal", not require_connect_signal)]
    else:
        cf_checks = [
            ("stale_connect_failures_after_window", cf["stale_after_window_total"], f"== 0 (upstream_connect_failures_total delta in a sample interval entirely after removal + {window}s window of every dead address)", cf["stale_after_window_total"] == 0),
            ("connect_failure_sampling_coverage", cf["sample_coverage"], ">= 0.9 of the run covered by sample intervals <= 3 s", cf["sample_coverage"] >= 0.9),
        ]
    checks = [
        ("requests_to_removed_backend_after_window", len(stale_over), f"== 0 (sent >= {window}s after the endpoint left the valid set)", len(stale_over) == 0),
        ("max_removal_convergence_s", max(all_rem) if all_rem else None, f"<= {window}", (max(all_rem) <= window) if all_rem else False),
        ("p99_addition_first_seen_s", pct(all_add, 99), f"<= {window} (sampling-limited upper bound)", (pct(all_add, 99) is not None and pct(all_add, 99) <= window)),
        ("added_backends_never_seen", len(never_seen), "== 0 (alive >= window yet never answered)", len(never_seen) == 0),
        ("responses_from_unknown_backend", foreign + len(early_over), f"== 0 (never in any valid set, or > {early_tol}s before the watch saw it)", foreign + len(early_over) == 0),
        ("unexplained_error_rate", round(len(unexplained) / nreq, 6) if nreq else None, f"<= {max_unexplained}", nreq > 0 and len(unexplained) / nreq <= max_unexplained),
        ("stale_attributable_error_rate", round(len(stale_err) / nreq, 6) if nreq else None, f"<= {max_stale_err}", nreq > 0 and len(stale_err) / nreq <= max_stale_err),
        ("service_request_rate_sufficient", low_rate or "ok", f">= {min_rate} req/s per Service", not low_rate),
        ("churn_actions_failed", len(act_err), "== 0", len(act_err) == 0),
        ("generator_lag_p99_ms", pct(lags, 99), "< 250 (open loop held)", (pct(lags, 99) or 0) < 250),
    ] + cf_checks
    res = {
        "verdict": "PASS" if all(c[3] for c in checks) else "FAIL",
        "checks": [{"name": n, "value": v, "threshold": th, "pass": p} for n, v, th, p in checks],
        "window_s": window, "requests": nreq, "span_s": round(span, 1), "rate_req_s": round(nreq / span, 1) if span else None,
        "requests_per_service": dict(per_svc_n), "valid_responses": valid,
        "errors": {"total": len(errs), "stale_attributable": len(stale_err), "unexplained": len(unexplained),
                   "by_kind": dict(collections.Counter(k for _, _, k in errs)),
                   "unexplained_sample": [(round(t, 2), s, k) for t, s, k in unexplained[:10]]},
        "stale_responses": {"total": len(stale), "by_age": dict(stale_buckets), "max_age_s": round(max([x[3] for x in stale], default=0), 3)},
        "early_responses": {"total": len(early), "max_s": round(max([x[3] for x in early], default=0), 3)},
        "removal_convergence_s": {"all": dist(all_rem), **{s: dist(rem_delay[s]) for s in SERVICES}, "censored_near_end": rem_censored},
        "addition_first_seen_s": {"all": dist(all_add), **{s: dist(add_delay[s]) for s in SERVICES}},
        "never_seen": never_seen[:10],
        "valid_set_changes": {s: max(0, len(tl[s]) - 1) for s in SERVICES},
        "removals": {s: sum(1 for x in removed if x[0] == s) for s in SERVICES},
        "additions": {s: sum(1 for x in added if x[0] == s) for s in SERVICES},
        "actions": {"%s:%s" % k: v for k, v in sorted(actions.items())}, "actions_failed_sample": act_err[:5],
        "connect_failures": cf,
        "latency_ms_200": dist(lat_ok), "generator_lag_ms": dist(lags),
        "notes": ["one clock (driver pod); valid-set time = EndpointSlice watch receive time, so +-tens of ms of watch latency is inside every delay",
                  "removal delay = last 200 from the removed backend after the change (0 if none), a lower bound on the true convergence time",
                  "addition delay = first 200 from the added backend after the change, bounded below by load-balancer sampling gaps",
                  "kill-type staleness (removed AND dead address still held by the data plane) is masked from clients by connect retries; it is detected "
                  "through the gateway's upstream_connect_failures_total{kind} (sampled ~1/s). The counter has no per-endpoint label, so a failure is "
                  "attributed to a stale endpoint only when its sample interval lies entirely outside every removal-of-a-dead-address window "
                  "(removal or pod death, plus the convergence window and 1 s sampling slack); window_coverage_of_run says how much of the run that excludes. "
                  "Failures inside the windows are the expected kill-race cost and are reported separately"],
    }
    json.dump(res, open(d + "/results.json", "w"), indent=1)
    lines = [f"verdict: {res['verdict']}  ({nreq} requests over {res['span_s']} s = {res['rate_req_s']} req/s, window {window} s)"]
    for c in res["checks"]: lines.append(f"  [{'ok' if c['pass'] else 'FAIL'}] {c['name']} = {c['value']}   (threshold {c['threshold']})")
    lines.append("removal convergence s (all): %s" % json.dumps(res["removal_convergence_s"]["all"]))
    lines.append("addition first-seen s (all): %s" % json.dumps(res["addition_first_seen_s"]["all"]))
    lines.append("errors: %s ; stale responses: %s" % (json.dumps(res["errors"]["by_kind"]), json.dumps(res["stale_responses"])))
    if cf: lines.append("connect failures (data plane counter): total %s ; in window %s ; straddling %s ; stale after window %s ; sample coverage %s ; window coverage %s ; counter resets %s" % (
        json.dumps(cf["total"]), json.dumps(cf["in_window"]), json.dumps(cf["straddling"]), json.dumps(cf["stale_after_window"]), cf["sample_coverage"], cf["window_coverage_of_run"], cf["counter_resets"]))
    lines.append("actions: %s" % json.dumps(res["actions"]))
    open(d + "/results.txt", "w").write("\n".join(lines) + "\n"); print("\n".join(lines))
    return res


# --------------------------------------------------------------------------------------------------------------- host side
def sh(*a, inp=None, check=True, **kw):
    return subprocess.run(a, input=inp, capture_output=True, check=check, **kw)

class ConnSampler(threading.Thread):
    """Host-side sampler of the data plane's upstream_connect_failures_total{kind}, about once per second.

    The ops listener is loopback-only by design (v0.3 design: port 9090), so the only way to read it is inside the pod: one long
    `kubectl exec` per data-plane pod runs a shell loop that prints the pod's own `date +%s.%N` (the VM clock, the one the driver
    pod's timestamps are anchored to) and the counter lines. Rows go to connect_failures.jsonl."""
    SCRIPT = ('while :; do echo "T $(date +%s.%N)"; '
              'curl -s --max-time 2 http://127.0.0.1:9090/metrics | grep "^upstream_connect_failures_total{"; echo E; sleep 1; done')

    def __init__(self, ctx, ns, selector, path, log):
        super().__init__(daemon=True); self.ctx, self.ns, self.sel, self.log = ctx, ns, selector, log
        self.f = open(path, "w"); self.lock = threading.Lock(); self.stop_ev = threading.Event(); self.procs = {}; self.pods = set()

    def emit(self, **kw):
        with self.lock: self.f.write(json.dumps(kw, separators=(",", ":")) + "\n"); self.f.flush()

    def one_pod(self, pod):
        while not self.stop_ev.is_set():
            p = subprocess.Popen(["kubectl", "--context", self.ctx, "-n", self.ns, "exec", pod, "--", "sh", "-c", self.SCRIPT],
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            self.procs[pod] = p; t = None; counts = {}
            for line in p.stdout:
                line = line.strip()
                if line.startswith("T "):
                    try: t = float(line[2:])
                    except ValueError: t = None
                    counts = {}
                elif line.startswith("upstream_connect_failures_total{"):
                    try: counts[line.split('kind="')[1].split('"')[0]] = int(float(line.rsplit(" ", 1)[1]))
                    except (IndexError, ValueError): pass
                elif line == "E" and t is not None:
                    self.emit(t=t, pod=pod, counts=counts)
            p.wait()
            if not self.stop_ev.is_set():
                self.emit(t=time.time(), pod=pod, event="exec_ended", rc=p.returncode); time.sleep(1)

    def run(self):
        threads = []
        while not self.stop_ev.is_set():
            r = subprocess.run(["kubectl", "--context", self.ctx, "-n", self.ns, "get", "pods", "-l", self.sel, "-o", "jsonpath={.items[*].metadata.name}"],
                               capture_output=True, text=True)
            for pod in r.stdout.split():
                if pod not in self.pods:
                    self.pods.add(pod); self.log("connect-failure sampler attached to data-plane pod " + pod)
                    t = threading.Thread(target=self.one_pod, args=(pod,), daemon=True); t.start(); threads.append(t)
            self.stop_ev.wait(5)

    def stop(self):
        self.stop_ev.set()
        for p in list(self.procs.values()):
            try: p.terminate()
            except Exception: pass
        time.sleep(0.5); self.f.close()


def negative_control_verdict(res):
    """The control passes only if the analysis flags BOTH kinds of staleness."""
    failed = {c["name"] for c in res["checks"] if not c["pass"]}
    serving = "requests_to_removed_backend_after_window" in failed
    kill = "stale_connect_failures_after_window" in failed
    return {"detected_serving_removed": serving, "detected_kill_type": kill, "verdict_fail": res["verdict"] == "FAIL",
            "control_result": "PASS" if (serving and kill and res["verdict"] == "FAIL") else "FAIL",
            "failed_checks": sorted(failed)}


def freeze_controllers(a, k, vm_date, out, log):
    """Scale the controller Deployment to 0 for a bounded period, then restore it. Runs in its own thread; the caller's finally
    block calls restore_controllers() too, so the controllers come back even if this thread or the run dies."""
    info = {"deployment": f"{a.controller_ns}/{a.controller_deploy}", "freeze_s": a.nc_freeze}
    path = os.path.join(out, "negative_control.json")
    def save(): json.dump(info, open(path, "w"), indent=1)
    cur = k("-n", a.controller_ns, "get", "deploy", a.controller_deploy, "-o", "jsonpath={.spec.replicas}").stdout.decode().strip()
    info["original_replicas"] = int(cur or 1); save()
    return info, save


def restore_controllers(a, k, info, save, vm_date, log):
    n = info.get("original_replicas")
    if n is None or info.get("restored"): return
    log("restoring controller Deployment to %d replicas" % n)
    k("-n", a.controller_ns, "scale", "deploy", a.controller_deploy, f"--replicas={n}", check=False)
    r = k("-n", a.controller_ns, "rollout", "status", f"deploy/{a.controller_deploy}", "--timeout=300s", check=False)
    info["restored"] = r.returncode == 0; info["t_ready"] = vm_date(); info["rollout_status"] = r.stdout.decode()[-200:]; save()
    log("controller restore %s" % ("complete" if info["restored"] else "NOT confirmed Ready: check the Deployment by hand"))

def run(a):
    rc = [0]
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    ctx = "k3d-" + a.cluster; ns = a.ns; gw = "churn"
    k = lambda *x, **kw: sh("kubectl", "--context", ctx, *x, **kw)
    kn = lambda *x, **kw: k("-n", ns, *x, **kw)
    out = a.out or "/private/tmp/ferrum-churn-verify"; os.makedirs(out, exist_ok=True)
    def log(m): print("[%s] %s" % (time.strftime("%H:%M:%S"), m), flush=True)
    nc = a.negative_control
    if nc and a.duration < a.nc_delay + a.nc_freeze + 60: raise SystemExit("--negative-control needs --duration >= nc-delay + nc-freeze + 60 s of recovery")
    cfg = {"seed": a.seed, "duration": a.duration, "rate": a.rate, "conns": a.conns, "interval": a.interval, "timeout": a.timeout,
           "ghost_pool": 6, "gw_hash": hash8(ns, gw), "hosts": [host(i) for i in range(a.routes)],
           "host_svc": [svc_of(i) for i in range(a.routes)], "git_script_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest()}
    sampler = None; nc_info = None; nc_save = None; nc_thread = None
    def vm_date():
        r = kn("exec", "driver", "--", "date", "+%s.%N", check=False)
        try: return float(r.stdout.decode().strip())
        except ValueError: return time.time()
    try:
        k("create", "namespace", ns)
        k("apply", "-f", "-", inp=json.dumps(manifests(ns, gw, a.routes, a.image)).encode())
        cmf = os.path.join(out, "cfg.json"); json.dump(cfg, open(cmf, "w"))
        kn("create", "configmap", "churn-verify-script", f"--from-file=churn_verify.py={os.path.abspath(__file__)}", f"--from-file=cfg.json={cmf}")
        log("waiting for backends and Gateway")
        for d in ("be-static", "be-scale", "be-ready"): kn("rollout", "status", f"deploy/{d}", "--timeout=180s")
        kn("wait", "--for=condition=Programmed", f"gateway/{gw}", "--timeout=240s")
        kn("apply", "-f", "-", inp=json.dumps(driver_pod(ns, a.image, json.dumps({}))).encode())
        if not a.no_connect_sampling:
            sampler = ConnSampler(ctx, ns, "ferrum.io/gateway-hash=" + hash8(ns, gw), os.path.join(out, "connect_failures.jsonl"), log); sampler.start()
        if nc:
            nc_info, nc_save = freeze_controllers(a, k, vm_date, out, log)
            def nc_run():
                try:
                    while kn("exec", "driver", "--", "test", "-f", "/out/STARTED", check=False).returncode != 0: time.sleep(1)
                    time.sleep(a.nc_delay)
                    nc_info["t_freeze_start"] = vm_date(); nc_save()
                    log("NEGATIVE CONTROL: scaling controller to 0 for %ss (endpoint propagation frozen)" % a.nc_freeze)
                    k("-n", a.controller_ns, "scale", "deploy", a.controller_deploy, "--replicas=0")
                    time.sleep(a.nc_freeze); nc_info["t_freeze_end"] = vm_date(); nc_save()
                finally:
                    restore_controllers(a, k, nc_info, nc_save, vm_date, log)
            nc_thread = threading.Thread(target=nc_run, daemon=True); nc_thread.start()
        log("driver started: duration %ss rate %s req/s conns %s interval %ss routes %s" % (a.duration, a.rate, a.conns, a.interval, a.routes))
        end = now() + a.duration + 600
        while now() < end:
            if kn("exec", "driver", "--", "test", "-f", "/out/DONE", check=False).returncode == 0: break
            time.sleep(10)
        else:
            log("driver did not finish in time");
        for fn in ("requests.csv.gz", "events.jsonl", "meta.json", "driver.log"):
            r = kn("exec", "driver", "--", "cat", "/out/" + fn, check=False)
            open(os.path.join(out, fn), "wb").write(r.stdout)
        log("driver log tail: " + open(os.path.join(out, "driver.log")).read()[-300:].replace("\n", " | "))
        if nc_thread: nc_thread.join()
        if sampler: sampler.stop(); sampler = None
        res = analyze(out, a.window, require_connect_signal=not a.no_connect_sampling)
        if nc:
            ncv = negative_control_verdict(res); json.dump({**nc_info, **ncv}, open(os.path.join(out, "negative_control.json"), "w"), indent=1)
            log("negative control: %s" % json.dumps(ncv))
            if ncv["control_result"] != "PASS": rc[0] = 3
    finally:
        if nc_info is not None:
            try: restore_controllers(a, k, nc_info, nc_save, vm_date, log)   # always, even on error or interrupt
            except Exception as e: log("controller restore raised: %r" % e)
        if sampler: sampler.stop()
        if not a.keep:
            log("deleting namespace %s" % ns); k("delete", "namespace", ns, "--wait=true", "--timeout=300s", check=False)
    return rc[0]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run"); r.add_argument("--ns", default="ferrum-churn2"); r.add_argument("--cluster", default=os.environ.get("K3D_CLUSTER", "ferrum"))
    r.add_argument("--routes", type=int, default=100); r.add_argument("--duration", type=float, default=3600)
    r.add_argument("--rate", type=float, default=150); r.add_argument("--conns", type=int, default=24)
    r.add_argument("--interval", type=float, default=3.0, help="seconds between churn actions (+-25%%)")
    r.add_argument("--timeout", type=float, default=5.0); r.add_argument("--seed", type=int, default=7)
    r.add_argument("--window", type=float, default=5.0); r.add_argument("--out"); r.add_argument("--keep", action="store_true")
    r.add_argument("--image", default="python:3.12-alpine")
    r.add_argument("--no-connect-sampling", action="store_true", help="do not sample the data plane counter (the connect check then reports not measured)")
    r.add_argument("--negative-control", action="store_true", help="freeze endpoint propagation (controller scaled to 0) and require a FAIL verdict")
    r.add_argument("--nc-delay", type=float, default=30.0, help="seconds after load starts before the freeze")
    r.add_argument("--nc-freeze", type=float, default=60.0, help="seconds the controller stays at 0 replicas")
    r.add_argument("--controller-ns", default="ferrum-system"); r.add_argument("--controller-deploy", default="ferrum-controller")
    an = sub.add_parser("analyze"); an.add_argument("dir"); an.add_argument("--window", type=float, default=5.0); an.add_argument("--allow-no-connect-signal", action="store_true")
    sub.add_parser("incluster")
    a = ap.parse_args()
    if a.cmd == "run": sys.exit(run(a))
    elif a.cmd == "analyze": analyze(a.dir, a.window, require_connect_signal=not a.allow_no_connect_signal)
    else: incluster()


if __name__ == "__main__":
    main()
