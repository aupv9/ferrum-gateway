#!/usr/bin/env python3
"""Round-6 cluster verification of F-036 (sticky route admission) at the 10,000 compiled-route cap.

usage: k8s_sticky.py run <outdir>      (needs `k8s_churn.sh setup` done first: namespace ferrum-scale, Gateway scale, client pod)
       k8s_sticky.py cleanup           (deletes namespace ferrum-scale and waits)

Steps (events are JSON lines in <outdir>/events.jsonl; INDICATIVE, single macOS laptop, k3d in colima):
 1. grow to 4999 HTTPRoutes (r-00000..r-04998, 2 rules each), wait Accepted and served
 2. create r-04999 (exactly 10,000 compiled = the cap), then 0.4 s later newcomers a-00000..a-00002 (lexicographically smaller
    names, same creationTimestamp second as r-04999 when the clock allows); r-04999 must keep Accepted=True
 3. leader RSS/VmHWM at the cap after a settle
 4. restart (delete) the controller leader; the full per-route Accepted set must be identical afterwards
 5. endpoint change (scale be-a 1->2) must reach the data plane on an admitted route
 6. delete-and-recreate an established route (documented behaviour: it becomes a newcomer)
 7. control: a cross-namespace duplicate host/path route is ACCEPTED in this version (round 6 finding; the router orders identical
    host/path routes, it does not reject them), so it is not an invalid route
 8. (round 7) invalid routes: the translator rejects a route whose rule the real config validator rejects (here a header value with
    non-ASCII text, which the CRD admits) with Accepted=False reason UnsupportedValue BEFORE it reaches the compiled config.
    8a: waiting newcomers w-07000..w-07002 (the first two fill the cap exactly, w-07002 waits); an admitted route inside the kept prefix (r-00010, oldest) is edited to
        be invalid: its two compiled slots must go to the waiting w-07002, not stay reserved; the invalid route reads UnsupportedValue
    8b: an invalid NEW route at the full cap reads UnsupportedValue (not RouteLimitExceeded)
"""
import json, subprocess, sys, time, hashlib, os, datetime

CTX, NS, SYS, GW = "k3d-ferrum", "ferrum-scale", "ferrum-system", "scale"
HERE = os.path.dirname(os.path.abspath(__file__))
GEN = os.path.join(HERE, "..", "k8s", "gen_routes.py")
OUT = None


def sh(args, inp=None, check=False, timeout=600):
    p = subprocess.run(args, input=inp, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f"{args}: {p.stderr}")
    return p.stdout


def kn(*a, **kw):
    return sh(["kubectl", "--context", CTX, "-n", NS, *a], **kw)


def ks(*a, **kw):
    return sh(["kubectl", "--context", CTX, "-n", SYS, *a], **kw)


def ev(name, **d):
    d["event"] = name
    d["t"] = time.time()
    with open(os.path.join(OUT, "events.jsonl"), "a") as f:
        f.write(json.dumps(d) + "\n")
    print(json.dumps(d)[:400], flush=True)


def gen(prefix, start, count):
    return sh([sys.executable, GEN, str(start), str(count), "--prefix", prefix])


def host(i):
    return "h%s.scale.test" % hashlib.sha1(b"host%d" % i).hexdigest()[:12]


def hash8():
    return hashlib.sha256(f"{NS}/{GW}".encode()).hexdigest()[:8]


def dp_ip():
    return kn("get", "svc", "-l", f"ferrum.io/gateway-hash={hash8()}", "-o", "jsonpath={.items[0].spec.clusterIP}").strip()


def dp_pods():
    return kn("get", "pods", "-l", f"ferrum.io/gateway-hash={hash8()}", "-o", "jsonpath={.items[*].metadata.name}").split()


def code(h, ip):
    return kn("exec", "client", "--", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "3",
              "-H", f"Host: {h}", f"http://{ip}/").strip()


def body(h, ip):
    return kn("exec", "client", "--", "curl", "-s", "--max-time", "3", "-H", f"Host: {h}", f"http://{ip}/").strip()


def routes():
    """name -> (accepted status, reason, creationTimestamp, uid)"""
    items = json.loads(kn("get", "httproute", "-o", "json"))["items"]
    out = {}
    for r in items:
        st, rs = "", ""
        for p in r.get("status", {}).get("parents", []):
            for c in p.get("conditions", []):
                if c["type"] == "Accepted":
                    st, rs = c["status"], c["reason"]
        m = r["metadata"]
        out[m["name"]] = (st, rs, m["creationTimestamp"], m["uid"])
    return out


def acc_state(rt):
    return {n: (v[0], v[1]) for n, v in rt.items()}


def leader():
    return ks("get", "lease", "ferrum-controller-leader", "-o", "jsonpath={.spec.holderIdentity}").strip().split("_")[0]


def rss(ns, pod):
    o = sh(["kubectl", "--context", CTX, "-n", ns, "exec", pod, "--", "cat", "/proc/1/status"])
    r = h = 0
    for l in o.splitlines():
        if l.startswith("VmRSS"):
            r = int(l.split()[1])
        if l.startswith("VmHWM"):
            h = int(l.split()[1])
    return r, h


def sample(label):
    lead = leader()
    for p in ks("get", "pods", "-o", "jsonpath={.items[*].metadata.name}").split():
        r, h = rss(SYS, p)
        rc = ks("get", "pod", p, "-o", "jsonpath={.status.containerStatuses[0].restartCount},{.status.containerStatuses[0].lastState.terminated.reason}").strip()
        ev("sample", label=label, kind="controller-leader" if p == lead else "controller-follower", pod=p,
           vmrss_mib=round(r / 1024, 1), vmhwm_mib=round(h / 1024, 1), restarts_lastreason=rc)
    for p in dp_pods():
        r, h = rss(NS, p)
        ev("sample", label=label, kind="dataplane", pod=p, vmrss_mib=round(r / 1024, 1), vmhwm_mib=round(h / 1024, 1))


def wait(cond, timeout, step=2):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = cond()
        if v:
            return v
        time.sleep(step)
    return None


def secret_rev():
    d = json.loads(kn("get", "secret", "-l", f"ferrum.io/gateway-hash={hash8()}", "-o", "json"))["items"][0]
    return d["metadata"]["resourceVersion"], d["metadata"].get("annotations", {})


def counts():
    rt = routes()
    a = sum(1 for v in rt.values() if v[0] == "True")
    ex = sum(1 for v in rt.values() if v[1] == "RouteLimitExceeded")
    return len(rt), a, ex


def run(out):
    global OUT
    OUT = out
    os.makedirs(out, exist_ok=True)
    open(os.path.join(out, "events.jsonl"), "w").close()
    img = ks("get", "deploy", "ferrum-controller", "-o", "jsonpath={.spec.template.spec.containers[0].image}")
    ev("start", image=img, leader=leader())
    sample("baseline")
    # 1. base set
    N = 4999
    t0 = time.time()
    sh(["kubectl", "--context", CTX, "-n", NS, "apply", "-f", "-"], inp=gen("r", 0, N), check=True)
    ip = dp_ip()
    lastbase = host(N - 1)
    wait(lambda: counts()[1] >= N, 1500, 3)
    wait(lambda: code(lastbase, ip) == "200" or code(lastbase, ip) == "503", 600, 3)
    ev("base_ready", seconds=round(time.time() - t0), counts=counts())
    time.sleep(20)
    # 2. boundary route and smaller-name newcomers created in the same creationTimestamp second (retried: the second can roll over
    #    between two kubectl calls; a failed attempt deletes its routes and tries again with the next boundary index)
    apply = ["kubectl", "--context", CTX, "-n", NS, "apply", "-f", "-"]
    boundary_name = None
    for attempt in range(8):
        bi = N + attempt
        bname = "r-%05d" % bi
        sh(apply, inp=gen("r", bi, 1), check=True)
        time.sleep(0.15)
        sh(apply, inp=gen("a", 0, 3), check=True)
        rt = routes()
        tss = {rt[n][2] for n in (bname, "a-00000", "a-00001", "a-00002")}
        ev("same_second_attempt", attempt=attempt, boundary=bname, creation_timestamps=sorted(tss), same_second=len(tss) == 1)
        if len(tss) == 1:
            boundary_name = bname
            break
        kn("delete", "httproute", bname, "a-00000", "a-00001", "a-00002", "--wait=true")
        time.sleep(15)
    time.sleep(25)
    rt = routes()
    boundary = rt.get(boundary_name or "r-04999")
    newc = {n: rt[n] for n in ("a-00000", "a-00001", "a-00002") if n in rt}
    same_sec = boundary_name is not None
    ev("same_second_newcomers", boundary_name=boundary_name, boundary=boundary[:3], newcomers={n: v[:3] for n, v in newc.items()},
       same_creation_second=same_sec, counts=counts(), secret=secret_rev()[0])
    pre = acc_state(rt)
    # 3. leader memory at the cap
    time.sleep(40)
    sample("at_cap")
    # 4. restart the leader
    old = leader()
    rv0 = secret_rev()[0]
    ev("restart_leader", pod=old)
    ks("delete", "pod", old, "--wait=true", timeout=300)
    wait(lambda: leader() not in ("", old) and ks("get", "pods", "-o", "jsonpath={.items[*].status.phase}").split().count("Running") >= 2, 300, 3)
    ev("leader_after_restart", leader=leader())
    time.sleep(90)
    post = acc_state(routes())
    diff = {n: (pre.get(n), post.get(n)) for n in set(pre) | set(post) if pre.get(n) != post.get(n)}
    ev("restart_set_comparison", routes=len(post), changed=len(diff), changed_sample=dict(list(diff.items())[:10]),
       secret_rv_before=rv0, secret_rv_after=secret_rev()[0], counts=counts())
    sample("after_restart")
    # 4b. F-043: deleting an established route after the restart must reach the Gateway promptly and free its slot
    h30 = host(30)
    before30 = code(h30, ip)
    kn("delete", "httproute", "r-00030", "--wait=true")
    td = time.time()
    got = wait(lambda: routes().get("a-00000", ("",))[0] == "True", 60, 1)
    secs = round(time.time() - td, 1)
    ev("delete_after_restart", route="r-00030", host_code_before=before30, newcomer_a_00000_admitted=bool(got),
       seconds_to_admit=secs if got else None, host_code_after=code(h30, ip), counts=counts())
    # 5. endpoint change
    h0 = host(0)
    before = sorted({body(h0, ip) for _ in range(6)})
    kn("scale", "deploy", "be-a", "--replicas=2")
    te = time.time()
    seen = []
    while time.time() - te < 180:
        seen = sorted({body(h0, ip) for _ in range(12)})
        if len([s for s in seen if s]) >= 2:
            break
        time.sleep(1)
    ev("endpoint_change", before=before, after=seen, seconds_to_second_pod=round(time.time() - te, 1),
       newcomers_still_excluded=[n for n, v in routes().items() if n.startswith("a-") and v[1] == "RouteLimitExceeded"])
    kn("scale", "deploy", "be-a", "--replicas=1")
    # 6. delete and recreate an established route
    rt = routes()
    old_uid = rt["r-00020"][3]
    kn("delete", "httproute", "r-00020", "--wait=true")
    sh(["kubectl", "--context", CTX, "-n", NS, "apply", "-f", "-"], inp=gen("r", 20, 1), check=True)
    time.sleep(30)
    rt = routes()
    ev("delete_recreate", route="r-00020", uid_changed=rt["r-00020"][3] != old_uid, recreated=rt["r-00020"][:3],
       a_00000=rt["a-00000"][:3], a_00001=rt["a-00001"][:3], a_00002=rt["a-00002"][:3], counts=counts())
    # 7. invalid route inside the prefix. A cross-namespace route with the same host and path as an admitted route fails
    #    whole-config validation (precedence conflict names the later route; namespace zzx sorts after ferrum-scale).
    kn("delete", "httproute", "a-00002", "r-00020", "--wait=true", "--ignore-not-found")
    kn("delete", "httproute", "a-00000", "--wait=true")
    time.sleep(20)
    ev("before_invalid_test", counts=counts())
    sh(["kubectl", "--context", CTX, "create", "namespace", "zzx"])
    kn("patch", "gateway", GW, "--type=merge", "-p", '{"spec":{"listeners":[{"name":"http","port":80,"protocol":"HTTP","allowedRoutes":{"namespaces":{"from":"All"}}}]}}')
    time.sleep(8)
    xapply = ["kubectl", "--context", CTX, "-n", "zzx", "apply", "-f", "-"]
    sys.path.insert(0, os.path.join(HERE, "..", "k8s"))
    import gen_routes  # same host and path derivation as r-00005
    bad = f"""apiVersion: v1
kind: Service
metadata: {{name: be-x, namespace: zzx}}
spec: {{ports: [{{port: 8080, targetPort: 8080}}]}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {{name: inv-00005, namespace: zzx}}
spec:
  parentRefs: [{{name: {GW}, namespace: {NS}}}]
  hostnames: ["{gen_routes.host(5)}"]
  rules:
    - matches: [{{path: {{type: PathPrefix, value: {gen_routes.path(5)}}}}}]
      backendRefs: [{{name: be-x, port: 8080}}]
    - backendRefs: [{{name: be-x, port: 8080}}]
"""
    sh(xapply, inp=bad, check=True)
    time.sleep(2)
    sh(apply, inp=gen("good", 6000, 1), check=True)
    time.sleep(25)
    inv = json.loads(sh(["kubectl", "--context", CTX, "-n", "zzx", "get", "httproute", "inv-00005", "-o", "json"]))
    ic = [c for p_ in inv.get("status", {}).get("parents", []) for c in p_["conditions"] if c["type"] == "Accepted"]
    rt = routes()
    ev("invalid_and_valid_newcomers", inv_zzx=[(c["status"], c["reason"], c["message"][:120]) for c in ic], good=rt["good-06000"][:3],
       counts=counts(), good_host_code=code(host(6000), ip))
    sh(["kubectl", "--context", CTX, "delete", "namespace", "zzx", "--wait=true"])
    kn("patch", "gateway", GW, "--type=merge", "-p", '{"spec":{"listeners":[{"name":"http","port":80,"protocol":"HTTP","allowedRoutes":{"namespaces":{"from":"Same"}}}]}}')
    # 8. invalid routes (round 7)
    kn("delete", "httproute", "good-06000", "a-00001", "--wait=true", "--ignore-not-found")
    time.sleep(25)
    ev("before_invalid_r7", counts=counts())

    def bad_route(name, i):
        return f"""apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {{name: {name}, namespace: {NS}, labels: {{ferrum-scale: "1"}}}}
spec:
  parentRefs: [{{name: {GW}}}]
  hostnames: ["{gen_routes.host(i)}"]
  rules:
    - matches: [{{path: {{type: PathPrefix, value: {gen_routes.path(i)}}}}}]
      filters:
        - type: RequestHeaderModifier
          requestHeaderModifier: {{set: [{{name: X-Round7, value: "caf\\u00e9"}}]}}
      backendRefs: [{{name: be-a, port: 8080}}]
    - backendRefs: [{{name: be-a, port: 8080}}]
"""

    def cond_of(name):
        o = json.loads(kn("get", "httproute", name, "-o", "json"))
        return [(c["status"], c["reason"], c["message"][:160]) for p_ in o.get("status", {}).get("parents", [])
                for c in p_["conditions"] if c["type"] == "Accepted"]
    # 8a. two waiters (2 rules each = 2 compiled), then r-00010 (admitted, oldest prefix) is edited to an invalid rule
    sh(apply, inp=gen("w", 7000, 3), check=True)  # base is 4998 routes: w-07000/07001 fill the cap exactly, w-07002 waits
    time.sleep(25)
    pre = counts()
    h10, hw0, hw1 = host(10), host(7000), host(7002)
    before = {"r-00010": code(h10, ip), "w-07000": code(hw0, ip), "w-07002": code(hw1, ip)}
    sh(apply, inp=bad_route("r-00010", 10), check=True)
    wait(lambda: routes().get("r-00010", ("",))[1] == "UnsupportedValue", 60, 1)
    wait(lambda: routes().get("w-07002", ("",))[0] == "True", 60, 1)
    time.sleep(20)
    rt = routes()
    ev("invalid_in_prefix", counts_before=pre, counts_after=counts(), r_00010=cond_of("r-00010"), host_codes_before=before,
       host_codes_after={"r-00010": code(h10, ip), "w-07000": code(hw0, ip), "w-07002": code(hw1, ip)},
       w_07000=rt["w-07000"][:2], w_07001=rt["w-07001"][:2], w_07002=rt["w-07002"][:2], secret=secret_rev()[0])
    # 8b. an invalid new route while the Gateway is full
    sh(apply, inp=bad_route("inv-r7", 7003), check=True)
    time.sleep(25)
    ev("invalid_newcomer_at_full_cap", inv_r7=cond_of("inv-r7"), counts=counts(), secret=secret_rev()[0])
    kn("delete", "httproute", "inv-r7", "w-07000", "w-07001", "w-07002", "--wait=true", "--ignore-not-found")
    sh(apply, inp=gen("r", 10, 1), check=True)  # r-00010 valid again (it is a newcomer now, documented)
    time.sleep(20)
    ev("restored", r_00010=cond_of("r-00010"), counts=counts())
    sample("final")
    ev("end")


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "run":
        run(sys.argv[2])
    elif sys.argv[1:2] == ["cleanup"]:
        sh(["kubectl", "--context", CTX, "delete", "namespace", NS, "--wait=true", "--timeout=1200s"])
    else:
        print(__doc__)
        sys.exit(2)
