#!/usr/bin/env python3
"""Unit tests for the pure parts of the scale harness (no containers needed) and, when the `h2` package is
importable (Debian python3-h2, present in the scale image), an HTTP/2 loopback test of loadgen.py --h2.

  python3 -B tests/scale/test_harness.py                     # host: pure tests, h2 test skipped without python3-h2
  docker exec ferrum-scale-lg python3 -B /scale/test_harness.py   # inside the scale image: includes the h2 loopback
"""
import argparse
import asyncio
import json
import os
import subprocess
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import common  # noqa: E402
import distributed_rate_limit as drl  # noqa: E402
import loadgen  # noqa: E402
import scale  # noqa: E402

SOCKSTAT = """sockets: used 190
TCP: inuse 5 orphan 1 tw 65536 alloc 70000 mem 12
UDP: inuse 0 mem 0
"""

METRICS = """requests_total{route="r-l0-00001",method_class="read",status_class="2xx"} 7
requests_total{route="r-l0-00001",method_class="other",status_class="2xx"} 1
requests_total{route="r-l0-00002",method_class="read",status_class="2xx"} 5
requests_total{route="tenant:acme",method_class="read",status_class="2xx"} 99
requests_total{route="<overflow>",method_class="read",status_class="2xx"} 4
upstream_connect_duration_seconds_count 12
upstream_connect_duration_seconds_sum 0.5
"""


def ns(**kw):
    base = dict(tls="both", protos="h1", body_sizes="1k", sweep_routes=None, sweep_conns=None, conns=200,
                rates="1000,2000", rates_1m=None, reps=1, warmup=2.0, duration=10.0)
    base.update(kw)
    return argparse.Namespace(**base)


class Analysis(unittest.TestCase):
    def test_nfr_tdd16_parse_sockstat(self):
        s = common.parse_sockstat(SOCKSTAT)
        self.assertEqual((s["tcp_inuse"], s["tcp_tw"], s["tcp_alloc"]), (5, 65536, 70000))
        self.assertEqual(common.parse_sockstat("garbage"), {})

    def test_nfr_tdd16_time_wait_gate_names_namespaces_over_threshold(self):
        snap = {"generator": {"tcp_tw": 65000}, "gateway": {"tcp_tw": 10}, "generator_shares_gateway_netns": False, "t": 1.0}
        self.assertEqual(common.tw_over(snap, 1000), ["generator"])
        self.assertEqual(common.tw_over(snap, 70000), [])
        self.assertEqual(scale.tw_flags({"started_above_threshold": True, "over_namespaces": ["generator"]}),
                         ["started_above_time_wait_threshold:generator"])
        self.assertEqual(scale.tw_flags({"started_above_threshold": False, "over_namespaces": []}), [])

    def test_nfr_tdd16_metrics_parsing(self):
        self.assertEqual(common.metric_total(METRICS, "upstream_connect_duration_seconds_count"), 12)
        rc = common.route_counts(METRICS)
        self.assertEqual(rc["r-l0-00001"], 8)
        self.assertNotIn("tenant:acme", rc)
        self.assertEqual(common.count_delta({"a": 5, "b": 2}, {"a": 5}), {"b": 2})

    def test_nfr_tdd16_route_spread_and_flags(self):
        ids = common.route_ids(3)
        self.assertEqual(ids, ["r-l0-00000", "r-l0-00001", "r-l0-00002"])
        self.assertEqual(common.route_ids(1), ["r-l0"])
        sp = common.route_spread({"r-l0-00000": 4, "r-l0-00001": 4}, ids)
        self.assertEqual((sp["routes_with_traffic"], sp["min"], sp["max"]), (2, 0, 4))
        self.assertIn("route_spread:2/3_routes_hit_per_gateway_metric", common.spread_flags(sp, None, 3, 8))
        # above the gateway's 128-label cap the metric cannot prove coverage; the generator's per-path counts do
        capped = common.route_spread({"r-l0-00000": 4, common.OVERFLOW_ROUTE: 8}, ids)
        self.assertTrue(capped["metric_label_cap_hit"])
        self.assertEqual(capped["unexpected_routes"], [])
        gen = common.path_spread([4, 4, 0])
        self.assertEqual(common.spread_flags(capped, gen, 3, 8), ["route_spread:1/3_paths_without_ok_response"])
        self.assertEqual(common.spread_flags(capped, common.path_spread([4, 4, 4]), 3, 12), [])
        self.assertEqual(common.spread_flags(sp, None, 1, 0), [])
        self.assertEqual(common.spread_flags({"unexpected_routes": ["x"], "routes_with_traffic": 3}, None, 3, 3), ["route_spread:unexpected_routes"])

    def test_nfr_tdd16_verify_protocol(self):
        h2 = {"protocol": {"mode": "h2", "alpn": {"h2": 4}, "frames": {"settings": 4}, "errors": {}}, "connections": {"established": 4}}
        self.assertEqual(common.verify_protocol(h2, "h2", True), (True, "ok"))
        h2c = {"protocol": {"mode": "h2", "alpn": {}, "frames": {"settings": 4}, "errors": {}}, "connections": {"established": 4}}
        self.assertTrue(common.verify_protocol(h2c, "h2", False)[0])
        self.assertFalse(common.verify_protocol(dict(h2c, connections={"established": 5}), "h2", False)[0])
        down = {"protocol": {"mode": "h2", "alpn": {"http/1.1": 4}, "frames": {"settings": 4}}, "connections": {"established": 4}}
        self.assertFalse(common.verify_protocol(down, "h2", True)[0])
        h1 = {"protocol": {"mode": "http1.1", "alpn": {"http/1.1": 4}}, "connections": {"established": 4}}
        self.assertTrue(common.verify_protocol(h1, "h1", True)[0])
        self.assertFalse(common.verify_protocol(h1, "h2", True)[0])

    def test_nfr_tdd16_sweep_plan_dimensions(self):
        self.assertEqual(len(scale.sweep_plan(ns())), 4)   # old default: tls off/on x 2 rates, h1, 1 KiB, 1 route
        steps = scale.sweep_plan(ns(protos="h1,h2", body_sizes="1k,1m", sweep_routes="10,100,1000", rates_1m="50", tls="on"))
        self.assertEqual(len(steps), 1 * 3 * 2 * (2 + 1))
        self.assertTrue(all(x["rate"] == 50 for x in steps if x["body"] == "1m"))
        self.assertEqual({x["routes"] for x in steps}, {10, 100, 1000})
        with self.assertRaises(SystemExit):
            scale.sweep_plan(ns(protos="h3"))

    def test_nfr_tdd16_digest_and_summary_carry_new_dimensions(self):
        lg = {"requests": {"achieved_ok_rps": 100, "error_rate": 0, "achieved_ok_body_MBps": 1.5,
                           "client_connections_opened": 10, "requests_per_client_connection": 50.0},
              "latency_ms": {"p50": 1, "p95": 2, "p99": 3}, "generator": {"dispatch_lag_ms": {"p50": .1, "p99": .5}}}
        d = scale.rep_digest(lg, 80.0, {"upstream_connections_opened": 3.0, "requests_per_upstream_connection": 40.0, "gateway_rss_kib": 3000})
        out = scale.step_summary([d, d])
        self.assertEqual(out["achieved_ok_body_MBps"]["median"], 1.5)
        self.assertEqual(out["upstream_connections_opened"]["median"], 3.0)
        self.assertEqual(out["requests_per_client_connection"]["max"], 50.0)

    def test_nfr_tdd16_nginx_fixture_serves_1mib_at_b1m(self):
        conf = common.nginx_conf(2)
        self.assertIn("/b1m$", conf)
        self.assertIn(common.BIG_BODY_FILE, conf)
        self.assertEqual(common.BIG_BODY_BYTES, 1 << 20)

    def test_nfr_tdd16_loadgen_route_paths(self):
        a = loadgen.parse_args(["--target", "h:1", "--route-paths", "3", "--path-suffix", "b1m"])
        self.assertEqual(loadgen.request_paths(a), ["/svc00000/", "/svc00001/", "/svc00002/"])
        a = loadgen.parse_args(["--target", "h:1", "--route-paths", "1"])
        self.assertEqual(loadgen.request_paths(a), ["/"])
        a = loadgen.parse_args(["--target", "h:1", "--paths", "/a,/b"])
        self.assertEqual(loadgen.request_paths(a), ["/a", "/b"])


try:
    import h2.config
    import h2.connection
    import h2.events
    HAVE_H2 = True
except ImportError:
    HAVE_H2 = False


class H2Server(asyncio.Protocol):
    """Minimal h2c prior-knowledge server: answers every GET with `BODY` bytes and counts requests per path."""
    BODY = b"y" * 100000
    seen = {}

    def connection_made(self, tr):
        self.tr = tr
        self.c = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False))
        self.c.initiate_connection()
        self.c.update_settings({h2.settings.SettingCodes.MAX_CONCURRENT_STREAMS: 4})
        tr.write(self.c.data_to_send())
        self.pending = {}

    def data_received(self, data):
        for ev in self.c.receive_data(data):
            if isinstance(ev, h2.events.RequestReceived):
                path = dict(ev.headers)[b":path"].decode()
                H2Server.seen[path] = H2Server.seen.get(path, 0) + 1
                self.c.send_headers(ev.stream_id, [(":status", "200"), ("content-length", str(len(self.BODY)))])
                self.pending[ev.stream_id] = self.BODY
            elif isinstance(ev, h2.events.WindowUpdated):
                pass
        self.flush()

    def flush(self):
        for sid, body in list(self.pending.items()):
            n = min(len(body), self.c.local_flow_control_window(sid), self.c.max_outbound_frame_size)
            while n > 0:
                self.c.send_data(sid, body[:n], end_stream=(n == len(body)))
                body = body[n:]
                if not body:
                    del self.pending[sid]
                    break
                self.pending[sid] = body
                n = min(len(body), self.c.local_flow_control_window(sid), self.c.max_outbound_frame_size)
        self.tr.write(self.c.data_to_send())
        if self.pending:
            asyncio.get_event_loop().call_later(0.001, self.flush)


@unittest.skipUnless(HAVE_H2, "python3-h2 not installed here (runs inside the scale image)")
class H2Loopback(unittest.TestCase):
    def test_nfr_tdd16_loadgen_h2_open_loop_against_loopback_server(self):
        ready, port = threading.Event(), []

        def serve():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            srv = loop.run_until_complete(loop.create_server(H2Server, "127.0.0.1", 0))
            port.append(srv.sockets[0].getsockname()[1])
            ready.set()
            loop.run_forever()
        threading.Thread(target=serve, daemon=True).start()
        self.assertTrue(ready.wait(5))
        r = subprocess.run([sys.executable, os.path.join(HERE, "loadgen.py"), "--target", f"127.0.0.1:{port[0]}", "--h2",
                            "--streams", "8", "--conns", "4", "--rate", "200", "--duration", "4", "--warmup", "1", "--procs", "1",
                            "--route-paths", "5"], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        q, p = out["requests"], out["protocol"]
        self.assertEqual(p["mode"], "h2")
        self.assertGreaterEqual(p["frames"]["settings"], 4)
        self.assertEqual(p["server_max_concurrent_streams_seen"], [4])        # the cap is honoured
        self.assertEqual(q["errors"], 0, q)
        self.assertGreater(q["achieved_ok_rps"], 150)
        self.assertEqual(q["ok_response_body_bytes"], q["ok"] * len(H2Server.BODY))
        self.assertEqual(len(q["per_path_ok"]), 5)
        self.assertTrue(all(x > 0 for x in q["per_path_ok"]))
        self.assertTrue(common.verify_protocol(out, "h2", False)[0])


class DistributedRateLimitVerdicts(unittest.TestCase):
    """RL-11 report rules (docs/benchmarks/distributed-rate-limit.md, Method)."""

    def test_fr19_relative_gate_needs_three_runs_and_low_spread(self):
        self.assertEqual(drl.gate_relative([1.0, 1.0], [1.0, 1.0])[0], "inconclusive")
        self.assertEqual(drl.gate_relative([100, 101, 99, 100], [102, 103, 101, 102])[0], "pass")
        # median +2% but a 30% spread on one side: noise, not a verdict
        self.assertEqual(drl.gate_relative([100, 70, 130, 100, 100], [102, 102, 102, 102, 102])[0], "pass")
        self.assertEqual(drl.gate_relative([100, 60, 140, 80, 120], [102, 102, 102, 102, 102])[0], "inconclusive")
        # every candidate run more than 5% above every base run
        self.assertEqual(drl.gate_relative([100, 101, 99], [120, 121, 119])[0], "fail")

    def test_fr19_spread_uses_iqr_from_four_runs(self):
        self.assertAlmostEqual(drl.spread([1, 2, 3]), 1.0)                 # range / median
        self.assertLess(drl.spread([100, 100, 100, 100, 200]), 0.01)      # one outlier out of five

    def test_fr19_added_latency_gate(self):
        self.assertEqual(drl.gate_added([2.0, 2.1, 2.2], [3.0, 3.1, 3.2])[0], "pass")
        self.assertEqual(drl.gate_added([2.0, 2.1, 2.2], [7.5, 7.6, 7.7])[0], "fail")
        self.assertEqual(drl.gate_added([2.0, 2.1, 2.2], [3.0, 3.1, 7.2])[0], "inconclusive")

    def test_fr19_bootstrap_interval_is_deterministic_and_brackets_the_ratio(self):
        b, c = [100, 102, 98, 101, 99, 100], [110, 112, 108, 111, 109, 110]
        lo, hi = drl.bootstrap_ratio_ci(b, c)
        self.assertEqual((lo, hi), drl.bootstrap_ratio_ci(b, c))
        self.assertLessEqual(lo, 0.10)
        self.assertGreaterEqual(hi, 0.10)
        self.assertIsNone(drl.bootstrap_ratio_ci(b[:4], c[:4]))


if __name__ == "__main__":
    unittest.main()
