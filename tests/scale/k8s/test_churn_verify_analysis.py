"""Unit tests of churn_verify.py analysis on synthetic event logs (no cluster).

Covers: a clean run, a stale SERVING response (removed address still answers 8 s later), a stale kill-type connect failure
(counter moves after removal + window while clients still see 200), failures inside the window (expected kill-race cost),
a missing counter signal, counter resets, and the negative-control decision rule.

Run: python3 -I tests/scale/k8s/test_churn_verify_analysis.py
"""
import gzip, importlib.util, json, os, sys, tempfile, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("churn_verify", os.path.join(HERE, "churn_verify.py"))
cv = importlib.util.module_from_spec(spec); sys.modules["churn_verify"] = cv; spec.loader.exec_module(cv)

T0 = 1_000_000.0
RUN = 120


def make_dir(*, serve_removed_until=None, cf_rows="clean", extra_events=()):
    """Run of RUN s, 20 req/s over 4 hosts (one per Service). Service ghost has IPs A,B,C; D is added at T0+20 and B is removed (and killed) at T0+40."""
    d = tempfile.mkdtemp(prefix="cv-test-")
    hosts = ["h0", "h1", "h2", "h3"]; svcs = cv.SERVICES
    meta = {"cfg": {"host_svc": svcs, "hosts": hosts}}
    json.dump(meta, open(d + "/meta.json", "w"))
    ev = []
    for s in svcs:
        ips = ["10.0.0.1", "10.0.0.2", "10.0.0.3"] if s == "ghost" else ["10.0.1.1", "10.0.1.2"]
        ev.append({"kind": "valid_set", "svc": s, "ips": ips, "t": T0})
    ev.append({"kind": "valid_set", "svc": "ghost", "ips": ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"], "t": T0 + 20})
    ev.append({"kind": "valid_set", "svc": "ghost", "ips": ["10.0.0.1", "10.0.0.3", "10.0.0.4"], "t": T0 + 40})
    ev.append({"kind": "action", "action": "slice", "svc": "ghost", "op": "kill", "ip": "10.0.0.2", "t_issue": T0 + 40, "t_ack": T0 + 40.1, "status": 200, "dead_after_remove": True, "t": T0 + 40.1})
    ev.append({"kind": "pod", "ev": "deleted", "name": "ghost-2", "ip": "10.0.0.2", "app": "ghost", "t": T0 + 40.5})
    ev.extend(extra_events)
    with open(d + "/events.jsonl", "w") as f:
        for e in sorted(ev, key=lambda e: e["t"]): f.write(json.dumps(e) + "\n")
    with gzip.open(d + "/requests.csv.gz", "wt") as f:
        f.write("t,code,ip,lat_ms,err,host,lag_ms\n")
        for n in range(RUN * 20):
            t = T0 + n / 20.0; h = n % 4; svc = svcs[h]
            if svc == "ghost":
                pool = ["10.0.0.1", "10.0.0.3", "10.0.0.4"] if t >= T0 + 40 else ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"] if t >= T0 + 20 else ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
                if serve_removed_until and T0 + 40 <= t < T0 + serve_removed_until and (n // 4) % 2 == 0: ip = "10.0.0.2"
                else: ip = pool[(n // 4) % len(pool)]
            else: ip = "10.0.1.%d" % (1 + (n // 4) % 2)
            f.write("%.3f,200,%s,1.0,,%d,0.5\n" % (t, ip, h))
    if cf_rows is not None:
        with open(d + "/connect_failures.jsonl", "w") as f:
            refused = 0
            for i in range(RUN + 1):
                t = T0 + i
                if cf_rows == "window" and 40 <= i <= 42: refused += 1            # inside the kill-race window
                if cf_rows == "stale" and i in (60, 61, 62, 63): refused += 1     # 20+ s after removal, window is 5 s
                if cf_rows == "reset" and i == 70: refused = 0
                if cf_rows == "reset" and i < 70 and i in (10, 11): refused += 1  # failures at t=10 are NOT in a window
                f.write(json.dumps({"t": t, "pod": "dp-1", "counts": {"refused": refused, "timeout": 0, "unreachable": 0, "other": 0}}) + "\n")
    return d


def check(res, name):
    return next(c for c in res["checks"] if c["name"] == name)


class ChurnAnalysis(unittest.TestCase):
    def test_clean_run_passes_with_flat_counter(self):
        res = cv.analyze(make_dir(), 5.0)
        self.assertEqual(res["verdict"], "PASS", res["checks"])
        self.assertEqual(check(res, "stale_connect_failures_after_window")["value"], 0)
        self.assertEqual(res["stale_responses"]["total"], 0)

    def test_stale_serving_response_fails_verdict(self):
        res = cv.analyze(make_dir(serve_removed_until=50), 5.0)   # removed address still answers up to 10 s after removal
        self.assertEqual(res["verdict"], "FAIL")
        self.assertFalse(check(res, "requests_to_removed_backend_after_window")["pass"])
        self.assertTrue(check(res, "stale_connect_failures_after_window")["pass"])

    def test_stale_kill_type_connect_failure_fails_verdict_while_clients_see_200(self):
        res = cv.analyze(make_dir(cf_rows="stale"), 5.0)          # every client response is a valid 200
        self.assertEqual(res["errors"]["total"], 0)
        self.assertEqual(res["stale_responses"]["total"], 0)
        self.assertEqual(res["verdict"], "FAIL")
        self.assertFalse(check(res, "stale_connect_failures_after_window")["pass"])
        self.assertEqual(res["connect_failures"]["stale_after_window"], {"refused": 4})

    def test_failures_inside_window_are_reported_separately_and_pass(self):
        res = cv.analyze(make_dir(cf_rows="window"), 5.0)
        cf = res["connect_failures"]
        self.assertEqual(res["verdict"], "PASS", res["checks"])
        self.assertEqual(cf["stale_after_window_total"], 0)
        self.assertEqual(sum(cf["in_window"].values()) + sum(cf["straddling"].values()), 3)

    def test_failure_with_no_dead_address_nearby_is_stale(self):
        res = cv.analyze(make_dir(cf_rows="reset"), 5.0)          # failures at t+10 s, 30 s before the only removal
        self.assertFalse(check(res, "stale_connect_failures_after_window")["pass"])
        self.assertEqual(res["connect_failures"]["counter_resets"], 1)

    def test_missing_signal_is_not_a_pass_unless_allowed(self):
        d = make_dir(cf_rows=None)
        self.assertEqual(cv.analyze(d, 5.0)["verdict"], "FAIL")
        self.assertEqual(cv.analyze(d, 5.0, require_connect_signal=False)["verdict"], "PASS")

    def test_sampling_gap_fails_coverage(self):
        d = make_dir()
        rows = [json.loads(l) for l in open(d + "/connect_failures.jsonl")]
        with open(d + "/connect_failures.jsonl", "w") as f:
            for r in rows:
                if r["t"] - T0 < 20 or r["t"] - T0 > 110 or int(r["t"] - T0) % 10 == 0: f.write(json.dumps(r) + "\n")
        res = cv.analyze(d, 5.0)
        self.assertFalse(check(res, "connect_failure_sampling_coverage")["pass"])

    def test_negative_control_requires_both_kinds_flagged(self):
        both = cv.analyze(make_dir(serve_removed_until=50, cf_rows="stale"), 5.0)
        v = cv.negative_control_verdict(both)
        self.assertEqual((v["detected_serving_removed"], v["detected_kill_type"], v["control_result"]), (True, True, "PASS"))
        serving_only = cv.negative_control_verdict(cv.analyze(make_dir(serve_removed_until=50), 5.0))
        self.assertEqual(serving_only["control_result"], "FAIL")
        kill_only = cv.negative_control_verdict(cv.analyze(make_dir(cf_rows="stale"), 5.0))
        self.assertEqual(kill_only["control_result"], "FAIL")
        clean = cv.negative_control_verdict(cv.analyze(make_dir(), 5.0))
        self.assertEqual(clean["control_result"], "FAIL")


if __name__ == "__main__":
    unittest.main()
