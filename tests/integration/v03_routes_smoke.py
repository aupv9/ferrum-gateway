"""End-to-end checks for v0.3 data-plane route features (FR-16, F-024..F-028): method/header/query
matches, weighted backends, per-backend headers, RequestRedirect, URLRewrite, route labels and
dynamic upstreams without endpoints. Runs against target/debug/ferrum."""

from contextlib import closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import time
from urllib.parse import parse_qs, urlsplit

from policy_smoke import free_port, gateway, write_config
from pingora_smoke import HOST


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def respond(self):
        self.server.hits += 1
        query = parse_qs(urlsplit(self.path).query)
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        self.server.log.append({"method": self.command, "target": self.path, "body": raw,
                                "headers": {k.lower(): v for k, v in self.headers.items()}})
        if self.server.delay:
            time.sleep(self.server.delay)
        delay = query.get("delay")
        if delay:
            time.sleep(float(delay[0]))
        # ?status=N&until=K&id=X: answer N for the first K requests carrying id X, then 200
        status = 200
        if query.get("status"):
            key = query.get("id", [""])[0]
            seen_count = self.server.counts[key] = self.server.counts.get(key, 0) + 1
            if seen_count <= int(query.get("until", ["1"])[0]):
                status = int(query["status"][0])
        body = json.dumps({
            "name": self.server.name,
            "method": self.command,
            "target": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        }).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("x-drop", "1")
        self.send_header("x-over", "old")
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_OPTIONS = respond

    def log_message(self, *_):
        pass


@contextmanager
def backend(name, delay=0):
    with ThreadingHTTPServer((HOST, 0), Backend) as server:
        server.name, server.hits, server.log, server.counts, server.delay = name, 0, [], {}, delay
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def request(port, path, method="GET", headers=None, host="app.test"):
    with closing(HTTPConnection(HOST, port, timeout=5)) as connection:
        connection.request(method, path, headers={"Host": host, **(headers or {})})
        response = connection.getresponse()
        return response.status, response.read(), response


def seen(port, path, **kwargs):
    status, body, _ = request(port, path, **kwargs)
    assert status == 200, (path, status, body)
    return json.loads(body)


def upstream(name, server, **extra):
    return dict({"id": name, "endpoints": [{"address": f"{HOST}:{server.server_port}", "weight": 1}]}, **extra)


def route(id, **fields):
    return dict({"id": id, "listener": "http", "host": "app.test"}, **fields)


def config(port, servers):
    ups = [upstream(name, server) for name, server in servers.items()]
    ups.append({"id": "empty", "dynamic": True, "endpoints": []})
    routes = [
        # matches: same path, different predicates
        route("m-base", path="/m", upstream="base"),
        route("m-post", path="/m", method="POST", upstream="post"),
        route("m-hdr", path="/m", headerMatches=[{"name": "X-Ver", "value": "2"}], upstream="hdr"),
        route("m-qry", path="/m", queryMatches=[{"name": "q", "value": "a b"}], upstream="qry"),
        # weighted backends, a zero weight and per-backend headers
        route("w", pathPrefix="/w", label="ns/weighted/rule-0", backends=[
            {"upstream": "a", "weight": 3, "headers": {"set": [{"name": "x-backend", "value": "a"}]}},
            {"upstream": "b", "weight": 1, "headers": {"set": [{"name": "x-backend", "value": "b"}]}},
            {"upstream": "c", "weight": 0},
        ], headers={"request": {"set": [{"name": "x-route", "value": "w"}, {"name": "x-backend", "value": "route"}]}}),
        route("bad", pathPrefix="/bad", backends=[{"upstream": None, "weight": 1}]),
        route("dyn", pathPrefix="/dyn", upstream="empty"),
        # redirects
        route("r-default", path="/r/default", redirect={}),
        route("r-full", path="/r/full", redirect={
            "scheme": "https", "hostname": "other.test", "port": 8443,
            "path": {"type": "replaceFullPath", "value": "/new"}, "statusCode": 301}),
        route("r-prefix", pathPrefix="/r/prefix", redirect={
            "hostname": "p.test", "path": {"type": "replacePrefixMatch", "value": "/x"}, "statusCode": 307}),
        route("r-scheme", pathPrefix="/r/scheme", redirect={"scheme": "https", "statusCode": 308}),
        # rewrites
        route("u-prefix", pathPrefix="/u/p", upstream="base",
              rewrite={"path": {"type": "replacePrefixMatch", "value": "/v"}}),
        route("u-root", pathPrefix="/u/r", upstream="base",
              rewrite={"path": {"type": "replacePrefixMatch", "value": "/"}}),
        route("u-full", pathPrefix="/u/f", upstream="base",
              rewrite={"path": {"type": "replaceFullPath", "value": "/fixed"}}),
        route("u-host", pathPrefix="/u/h", upstream="base", rewrite={"hostname": "rewritten.test"}),
        route("u-none", pathPrefix="/u/n", upstream="base"),
        # Extended Gateway API features: status codes, response headers, request timeout
        route("x-303", pathPrefix="/x/303", redirect={"statusCode": 303}),
        route("x-307", pathPrefix="/x/307", redirect={"scheme": "https", "statusCode": 307}),
        route("x-resp", pathPrefix="/x/resp", upstream="base", headers={"response": {
            "set": [{"name": "x-set", "value": "set"}, {"name": "x-over", "value": "new"}],
            "add": [{"name": "x-add", "value": "one"}, {"name": "x-add", "value": "two"}],
            "remove": ["x-drop"]}}),
        # FR-16 R2-1: ResponseHeaderModifier also applies to a RequestRedirect response
        route("x-redir-hdr", pathPrefix="/x/redir-hdr", redirect={"statusCode": 302}, headers={"response": {
            "set": [{"name": "x-set", "value": "set"}], "add": [{"name": "x-add", "value": "one"}]}}),
        route("x-timeout", pathPrefix="/x/timeout", upstream="base", timeoutMs=500),
        route("x-no-timeout", pathPrefix="/x/slow-ok", upstream="base"),
    ]
    return {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{port}", "protocol": "http"}],
        "routes": routes,
        "upstreams": ups,
    }


def check_matches(port):
    assert seen(port, "/m")["name"] == "base"
    assert seen(port, "/m", method="POST")["name"] == "post"
    assert seen(port, "/m", headers={"X-Ver": "2"})["name"] == "hdr"
    assert seen(port, "/m", headers={"X-Ver": "3"})["name"] == "base"
    assert seen(port, "/m?q=a%20b")["name"] == "qry"
    assert seen(port, "/m?q=other")["name"] == "base"
    # method outranks header and query matches
    assert seen(port, "/m", method="POST", headers={"X-Ver": "2"})["name"] == "post"
    print("PASS FR-16 method/header/query matches select the right route")


def check_weighted(port, servers):
    counts = {"a": 0, "b": 0}
    for _ in range(40):
        body = seen(port, "/w/x")
        counts[body["name"]] += 1
        assert body["headers"]["x-backend"] == body["name"], body["headers"]  # backend rule after route rule
        assert body["headers"]["x-route"] == "w"
    assert counts == {"a": 30, "b": 10}, counts
    assert servers["c"].hits == 0
    print("PASS F-024 smooth weighted backends 3:1, zero weight unused, per-backend headers applied last")
    status, _, _ = request(port, "/bad")
    assert status == 500, status
    status, _, _ = request(port, "/dyn")
    assert status == 503, status
    print("PASS F-024 invalid backend answers 500; dynamic upstream without endpoints answers 503")


def check_redirects(port, servers):
    before = sum(s.hits for s in servers.values())
    cases = [
        ("/r/default?x=1", 302, f"http://app.test:{port}/r/default?x=1"),
        ("/r/full?x=1", 301, "https://other.test:8443/new?x=1"),
        ("/r/prefix/a/b?k=v", 307, f"http://p.test:{port}/x/a/b?k=v"),
        ("/r/prefix", 307, f"http://p.test:{port}/x"),
        ("/r/scheme/z", 308, "https://app.test/r/scheme/z"),
    ]
    for path, status, location in cases:
        got, _, response = request(port, path)
        assert got == status and response.getheader("location") == location, (path, got, response.getheader("location"))
    assert sum(s.hits for s in servers.values()) == before, "redirect reached an upstream"
    print("PASS F-025 RequestRedirect scheme/host/port/path/status and query, no upstream contact")


def check_rewrites(port):
    body = seen(port, "/u/p/a?x=1&y=2")
    assert body["target"] == "/v/a?x=1&y=2" and body["headers"]["host"] == "app.test", body
    assert seen(port, "/u/p")["target"] == "/v"
    assert seen(port, "/u/r/a/b")["target"] == "/a/b"
    assert seen(port, "/u/r")["target"] == "/"
    assert seen(port, "/u/f/deep?q=1")["target"] == "/fixed?q=1"
    body = seen(port, "/u/h/a")
    assert body["target"] == "/u/h/a" and body["headers"]["host"] == "rewritten.test", body
    assert seen(port, "/u/n/a")["headers"]["host"] == "app.test"
    print("PASS F-026 URLRewrite prefix/full/hostname with query preserved; default keeps Host")


def check_extended(port):
    for path, status, location in [
        ("/x/303/a?k=v", 303, f"http://app.test:{port}/x/303/a?k=v"),
        ("/x/307/a", 307, "https://app.test/x/307/a"),
    ]:
        got, _, response = request(port, path)
        assert got == status and response.getheader("location") == location, (path, got, response.getheader("location"))
    print("PASS HTTPRoute303/307RedirectStatusCode redirect status codes")
    got, _, response = request(port, "/x/resp")
    assert got == 200
    assert response.getheader("x-set") == "set" and response.getheader("x-over") == "new"
    assert response.getheader("x-add") == "one, two", response.getheader("x-add")
    assert response.getheader("x-drop") is None
    print("PASS HTTPRouteResponseHeaderModification set/add/remove")
    got, _, response = request(port, "/x/redir-hdr/a")
    assert got == 302 and response.getheader("location"), (got, response.getheader("location"))
    assert response.getheader("x-set") == "set" and response.getheader("x-add") == "one"
    print("PASS FR-16 R2-1 ResponseHeaderModifier applied to RequestRedirect responses")
    started = time.monotonic()
    got, _, _ = request(port, "/x/timeout?delay=2")
    elapsed = time.monotonic() - started
    assert got == 504 and elapsed < 1.9, (got, elapsed)
    assert request(port, "/x/timeout")[0] == 200
    assert request(port, "/x/slow-ok?delay=1")[0] == 200  # no request timeout: default 30s
    print("PASS HTTPRouteRequestTimeout 504 after the route timeout; fast and untimed requests succeed")


def eventually(check, what, seconds=5.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.05)
    raise AssertionError(what)


CORS = {"allowOrigins": ["https://www.foo.com", "https://*.bar.com"], "allowMethods": ["GET", "OPTIONS"],
        "allowHeaders": ["x-header-1", "x-header-2"], "exposeHeaders": ["x-header-3"],
        "allowCredentials": True, "maxAge": 3600}


def lane_h_routes(dead):
    retry = lambda extra, codes, **more: dict({"maxExtraAttempts": extra, "budgetPercent": 100, "codes": codes}, **more)
    return [
        route("k-mirror", pathPrefix="/k/mirror", upstream="base", mirrors=[
            {"upstream": "mir1"}, {"upstream": "mir2", "percent": 50}]),
        route("k-mirror-slow", pathPrefix="/k/mslow", upstream="base", mirrors=[{"upstream": "slowmir"}]),
        route("k-mirror-dead", pathPrefix="/k/mdead", upstream="base", mirrors=[{"upstream": "deadmir"}]),
        route("k-retry", pathPrefix="/k/retry", upstream="flaky", retry=retry(3, [500, 503], backoffMs=50)),
        route("k-retry-500", pathPrefix="/k/r500", upstream="flaky", retry=retry(3, [500])),
        route("k-retry-0", pathPrefix="/k/r0", upstream="flaky", retry=retry(0, [500])),
        route("k-retry-deadline", pathPrefix="/k/rdl", upstream="flaky", timeoutMs=500,
              retry=retry(3, [500], backoffMs=300)),
        route("k-conn", pathPrefix="/k/conn", upstream="half", retry={"maxExtraAttempts": 1, "budgetPercent": 100}),
        route("k-bto", pathPrefix="/k/bto", upstream="base", timeoutMs=5000, backendTimeoutMs=500),
        route("k-bto-off", pathPrefix="/k/btoff", upstream="base", timeoutMs=5000),
        route("k-cors", pathPrefix="/k/cors", upstream="base", cors=CORS),
    ]


def lane_h_upstreams(servers, dead):
    addr = lambda server: {"address": f"{HOST}:{server.server_port}", "weight": 1}
    # mir1, mir2, slowmir and flaky are declared with every backend by config().
    return [
        {"id": "deadmir", "endpoints": [{"address": f"{HOST}:{dead}", "weight": 1}]},
        {"id": "half", "endpoints": [{"address": f"{HOST}:{dead}", "weight": 1}, addr(servers["base"])]},
    ]


def check_mirrors(port, servers):
    mir1, mir2 = servers["mir1"], servers["mir2"]
    for _ in range(20):
        body = seen(port, "/k/mirror/a?x=1", headers={"X-Custom": "1"})
        assert body["name"] == "base"
    eventually(lambda: len(mir1.log) == 20 and len(mir2.log) == 10, f"mirror counts {len(mir1.log)}/{len(mir2.log)}")
    first = mir1.log[0]
    assert first["method"] == "GET" and first["target"] == "/k/mirror/a?x=1", first
    assert first["headers"]["host"] == "app.test" and first["headers"]["x-custom"] == "1", first
    print("PASS HTTPRouteRequestMirror / MultipleMirrors: every request copied to each mirror, path, query, host kept")
    print("PASS HTTPRouteRequestPercentageMirror: percent 50 mirrors exactly half of 20 requests")
    status, _, _ = request(port, "/k/mirror/p", method="POST", headers={"Content-Type": "text/plain"})
    assert status == 200
    n = len(mir1.log)
    with closing(HTTPConnection(HOST, port, timeout=5)) as connection:
        connection.request("POST", "/k/mirror/body", body=b"hello mirror", headers={"Host": "app.test"})
        response = connection.getresponse()
        assert response.status == 200
        assert json.loads(response.read())["name"] == "base"
    eventually(lambda: len(mir1.log) > n and mir1.log[-1]["target"] == "/k/mirror/body", "POST mirrored")
    assert mir1.log[-1]["body"] == b"hello mirror" and mir1.log[-1]["method"] == "POST", mir1.log[-1]
    n = len(mir1.log)
    with closing(HTTPConnection(HOST, port, timeout=5)) as connection:
        connection.request("POST", "/k/mirror/big", body=b"x" * 70000, headers={"Host": "app.test"})
        assert connection.getresponse().status == 200
    time.sleep(0.5)
    assert len(mir1.log) == n, "a body over the mirror bound must not be mirrored"
    print("PASS mirror bodies are copied up to the bound; larger bodies are not mirrored; primary unaffected")
    started = time.monotonic()
    assert request(port, "/k/mslow/a")[0] == 200
    assert time.monotonic() - started < 1.0, "a slow mirror delayed the primary response"
    started = time.monotonic()
    assert request(port, "/k/mdead/a")[0] == 200
    assert time.monotonic() - started < 1.0
    print("PASS mirror failures and slowness never affect the primary response or its latency")


def check_retries(port, servers, metrics_port):
    flaky = servers["flaky"]
    count = lambda key: flaky.counts.get(key, 0)
    started = time.monotonic()
    assert request(port, "/k/retry/a?status=500&until=2&id=t1")[0] == 200
    elapsed = time.monotonic() - started
    assert count("t1") == 3 and elapsed >= 0.1, (count("t1"), elapsed)  # backoff 50ms then 100ms, jitter <= 25%
    assert request(port, "/k/retry/a?status=500&until=4&id=t2")[0] == 500 and count("t2") == 4, count("t2")
    assert request(port, "/k/retry/a?status=503&until=1&id=t3")[0] == 200 and count("t3") == 2
    assert request(port, "/k/r500/a?status=503&until=1&id=t4")[0] == 503 and count("t4") == 1
    assert request(port, "/k/r500/a?status=500&until=3&id=t5")[0] == 200 and count("t5") == 4
    assert request(port, "/k/r0/a?status=500&until=1&id=t6")[0] == 500 and count("t6") == 1
    print("PASS HTTPRouteRetryCodes: listed codes retried up to attempts, others and attempts 0 are not, final answer passes through")
    status, _, _ = request(port, "/k/retry/a?status=500&until=1&id=t7", method="POST")
    assert status == 500 and count("t7") == 1, (status, count("t7"))
    print("PASS FR-08 a non-replayable request (POST) is never retried even for a listed code")
    def decisions():
        text = request(metrics_port, "/metrics", host="localhost")[1].decode()
        return sum(metric_value(text, f'retry_budget_total{{result="{r}"}}')
                   for r in ("allowed", "exhausted"))

    before = decisions()
    started = time.monotonic()
    status, _, _ = request(port, "/k/rdl/a?status=500&until=9&id=t8")
    elapsed = time.monotonic() - started
    assert status == 504 and elapsed < 1.5 and count("t8") == 2, (status, elapsed, count("t8"))
    # Review finding: the first retry fit and was budgeted; the second could not finish inside
    # the deadline, so it ended in the 504 without spending (or counting) any budget.
    assert decisions() - before == 1, decisions() - before
    print("PASS retry backoff never exceeds the route deadline: 504 instead of a retry that cannot finish")
    for _ in range(10):
        assert request(port, "/k/conn/a")[0] == 200
    print("PASS HTTPRouteRetryConnectionError: a refused endpoint is retried on the healthy one")


def check_backend_timeout(port):
    started = time.monotonic()
    assert request(port, "/k/bto/a?delay=1")[0] == 504
    assert time.monotonic() - started < 1.4
    assert request(port, "/k/bto/a")[0] == 200
    assert request(port, "/k/btoff/a?delay=1")[0] == 200
    print("PASS HTTPRouteBackendTimeout: 504 after the backend timeout, inside the request timeout; unset means none")


def check_cors(port, servers):
    base = servers["base"]
    hits = base.hits
    flight = {"Origin": "https://www.foo.com", "Access-Control-Request-Method": "GET",
              "Access-Control-Request-Headers": "x-header-1, x-header-2"}
    status, _, response = request(port, "/k/cors/a", method="OPTIONS", headers=flight)
    assert status == 204, status
    h = response.getheader
    assert h("access-control-allow-origin") == "https://www.foo.com"
    assert h("access-control-allow-methods") == "GET, OPTIONS"
    assert h("access-control-allow-headers") == "x-header-1, x-header-2"
    assert h("access-control-expose-headers") == "x-header-3" and h("access-control-max-age") == "3600"
    assert h("access-control-allow-credentials") == "true" and "Origin" in h("vary")
    status, _, response = request(port, "/k/cors/a", method="OPTIONS", headers=dict(flight, Origin="https://a.b.bar.com"))
    assert status == 204 and response.getheader("access-control-allow-origin") == "https://a.b.bar.com"
    status, _, response = request(port, "/k/cors/a", method="OPTIONS", headers=dict(flight, Origin="https://foobar.com"))
    assert status in (200, 204, 403) and response.getheader("access-control-allow-origin") is None
    assert base.hits == hits, "a preflight reached the backend"
    print("PASS HTTPRouteCORS preflight: exact/wildcard origin allowed, other origin gets no CORS header, backend not contacted")
    status, body, response = request(port, "/k/cors/a", headers={"Origin": "https://www.foo.com"})
    assert status == 200 and json.loads(body)["name"] == "base"
    assert response.getheader("access-control-allow-origin") == "https://www.foo.com"
    assert response.getheader("access-control-allow-credentials") == "true"
    assert response.getheader("access-control-expose-headers") == "x-header-3"
    status, _, response = request(port, "/k/cors/a", headers={"Origin": "https://foobar.com"})
    assert status == 200 and response.getheader("access-control-allow-origin") is None
    status, _, response = request(port, "/k/cors/a")
    assert status == 200 and response.getheader("access-control-allow-origin") is None
    print("PASS HTTPRouteCORS simple requests: headers only for allowed origins")


def check_isolation(port, servers):
    """GatewayHTTPListenerIsolation: the most specific scope owns the request (no fall-through)."""
    cases = [
        ("bar.com", "/empty", "base"), ("bar.com", "/wild", None),
        ("bar.example.com", "/empty", None), ("bar.example.com", "/wild", "post"),
        ("bar.example.com", "/abc", None),
        ("abc.foo.example.com", "/abc", "hdr"), ("abc.foo.example.com", "/wild", None),
        ("abc.foo.example.com", "/empty", None),
    ]
    for host, path, want in cases:
        status, body, _ = request(port, path, host=host)
        if want is None:
            assert status == 404, (host, path, status)
        else:
            assert status == 200 and json.loads(body)["name"] == want, (host, path, status, body)
    print("PASS GatewayHTTPListenerIsolation most specific listener hostname owns the request")


def check_label(port, metrics_port):
    _, body, _ = request(metrics_port, "/metrics", host="localhost")
    text = body.decode()
    assert 'route="ns/weighted/rule-0"' in text, text[:2000]
    assert 'route="w"' not in text
    print("PASS F-027 metrics route label comes from Route.label")


def metric_value(text, series):
    for line in text.splitlines():
        if line.startswith(series + " "):
            return int(line.rsplit(" ", 1)[1])
    raise AssertionError(f"missing {series}")


def check_accounting_metrics(metrics_port):
    """FR-16/FR-08 accounting: mirror copies and retry budget decisions are exported with fixed labels."""
    def scrape():
        return request(metrics_port, "/metrics", host="localhost")[1].decode()

    eventually(lambda: metric_value(scrape(), 'mirror_failed_total{reason="connect"}') >= 1,
               "dead mirror counted as a connect failure")
    text = scrape()
    assert metric_value(text, "mirror_dispatched_total") >= 30, text[:3000]
    assert metric_value(text, 'mirror_dropped_total{reason="body_too_large"}') >= 1
    assert metric_value(text, 'retry_budget_total{result="allowed"}') >= 5
    labels = {line.split("{")[1].split("}")[0] for line in text.splitlines()
              if line.startswith(("mirror_", "retry_budget_"))and "{" in line}
    assert len(labels) <= 16, labels  # fixed label set: nothing comes from traffic
    print("PASS mirror dispatched/dropped/failed and retry budget counters exported with bounded labels")


def isolation_routes():
    def scoped(id, scope, host, path, upstream):
        return {"id": id, "listener": "iso", "host": host, "scope": scope, "pathPrefix": path, "upstream": upstream}
    return [
        scoped("i-empty", "*", "*", "/empty", "base"),
        scoped("i-wild", "*.example.com", "*.example.com", "/wild", "post"),
        scoped("i-abc", "abc.foo.example.com", "abc.foo.example.com", "/abc", "hdr"),
    ]


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "../../target/debug/ferrum"
    names = ["base", "post", "hdr", "qry", "a", "b", "c", "mir1", "mir2", "flaky"]
    with TemporaryDirectory() as directory:
        from contextlib import ExitStack
        with ExitStack() as stack:
            servers = {name: stack.enter_context(backend(name)) for name in names}
            servers["slowmir"] = stack.enter_context(backend("slowmir", delay=3))
            dead = free_port()
            port, metrics_port, iso_port = free_port(), free_port(), free_port()
            path = Path(directory) / "config.json"
            cfg = config(port, servers)
            cfg["listeners"].append({"name": "iso", "bind": f"{HOST}:{iso_port}", "protocol": "http"})
            cfg["routes"].extend(isolation_routes())
            cfg["routes"].extend(lane_h_routes(dead))
            cfg["upstreams"].extend(lane_h_upstreams(servers, dead))
            write_config(path, cfg)
            with gateway(binary, str(path), port, metrics_port, Path(directory) / "gw.log"):
                check_matches(port)
                check_weighted(port, servers)
                check_redirects(port, servers)
                check_rewrites(port)
                check_extended(port)
                check_isolation(iso_port, servers)
                check_mirrors(port, servers)
                check_retries(port, servers, metrics_port)
                check_backend_timeout(port)
                check_cors(port, servers)
                check_label(port, metrics_port)
                check_accounting_metrics(metrics_port)
    print("ALL V0.3 ROUTE CHECKS PASSED")


if __name__ == "__main__":
    main()
