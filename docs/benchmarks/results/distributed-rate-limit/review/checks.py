"""RL-11 review spot checks against the release candidate binary and the RL-08 fixture.

1. TLS hostname verification: serverName that the certificate does not name -> every check fails
   with reason tls (closed route 503), never allowed, no EVALSHA executed.
2. CA pinning: the fixture's unrelated CA -> tls.
3. passwordFile mode rule: 0640 accepted, 0644 / 0660 refused by `ferrum check --deep`.
4. Mixed versions: the base binary refuses a config with the FR-19 fields (exit 1).
"""
import json, os, shutil, stat, subprocess, sys, time
sys.path.insert(0, "/home/user/ferrum-gateway/tests/scale")
sys.path.insert(0, "/home/user/ferrum-gateway/tests/integration")
import distributed_rate_limit as d
from redis_fixture import RedisFixture


def http_get_host(port, path="/", timeout=5):
    """GET with `Host: localhost` (the scenario's routes match that host); returns (status, body)."""
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        c.request("GET", path, headers={"Host": "localhost"})
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()

B = "/tmp/claude-0/s/238244565509/scratchpad/RL-11"
CAND, BASE = f"{B}/bin/ferrum-cand", f"{B}/bin/ferrum-base"
work = f"{B}/review/work"
shutil.rmtree(work, ignore_errors=True); os.makedirs(work)
out = {}
with RedisFixture(base_dir=work) as fx:
    up = d.Upstream(work, 1, "0-3")
    try:
        for label, override in (("wrong serverName", {"serverName": "wrong.ferrum.test"}),
                                ("unrelated CA", {"caFile": str(fx.files["wrongCaFile"])}),
                                ("correct", {})):
            g = d.Gateway(CAND, work, "gw-" + label.replace(" ", "-"), "0-3")
            g.start(d.gateway_config("hot", g.port, up.address, 1, fx.backend_block(**override)))
            x0 = fx.executions("evalsha")
            statuses = []
            for _ in range(6):
                try:
                    statuses.append(http_get_host(g.port, "/")[0])
                except Exception as e:  # urllib raises on 503
                    statuses.append(getattr(e, "code", type(e).__name__))
            m = g.metrics()
            out[label] = {"statuses": statuses, "evalsha": fx.executions("evalsha") - x0,
                          "checks": d.outcome_counts(d.fr19_delta(m, {})),
                          "connects": {k: v for k, v in m.items() if k.startswith("distributed_rate_limit_connects_total")}}
            g.stop()
    finally:
        up.stop()
    # password file mode rule (check --deep reads the files, never connects)
    cfgdir = os.path.join(work, "mode"); os.makedirs(cfgdir)
    pw = os.path.join(cfgdir, "password"); shutil.copy(fx.files["passwordFile"], pw)
    backend = fx.backend_block(passwordFile=pw)
    cfg = os.path.join(cfgdir, "c.json")
    with open(cfg, "w") as f:
        json.dump(d.gateway_config("hot", 18081, "127.0.0.1:9", 1, backend), f)
    modes = {}
    for mode in (0o600, 0o640, 0o440, 0o644, 0o660, 0o604):
        os.chmod(pw, mode)
        r = subprocess.run([CAND, "check", "--deep", cfg], capture_output=True, text=True)
        modes[oct(mode)] = {"exit": r.returncode, "message": (r.stdout + r.stderr).strip().splitlines()[-1][-160:]}
    out["passwordFile modes (check --deep)"] = modes
    r = subprocess.run([BASE, "check", cfg], capture_output=True, text=True)
    out["base binary check"] = {"exit": r.returncode, "message": (r.stdout + r.stderr).strip()[-200:]}
    r = subprocess.run([CAND, "check", cfg], capture_output=True, text=True)
    out["candidate binary check"] = {"exit": r.returncode, "message": (r.stdout + r.stderr).strip()[-200:]}
shutil.rmtree(work, ignore_errors=True)
print(json.dumps(out, indent=1))
d.write_json(f"{B}/review/checks.json", out)
