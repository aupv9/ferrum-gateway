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
        body = json.dumps({
            "name": self.server.name,
            "method": self.command,
            "target": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
        }).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = respond

    def log_message(self, *_):
        pass


@contextmanager
def backend(name):
    with ThreadingHTTPServer((HOST, 0), Backend) as server:
        server.name, server.hits = name, 0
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


def check_label(port, metrics_port):
    _, body, _ = request(metrics_port, "/metrics", host="localhost")
    text = body.decode()
    assert 'route="ns/weighted/rule-0"' in text, text[:2000]
    assert 'route="w"' not in text
    print("PASS F-027 metrics route label comes from Route.label")


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "../../target/debug/ferrum"
    names = ["base", "post", "hdr", "qry", "a", "b", "c"]
    with TemporaryDirectory() as directory:
        from contextlib import ExitStack
        with ExitStack() as stack:
            servers = {name: stack.enter_context(backend(name)) for name in names}
            port, metrics_port = free_port(), free_port()
            path = Path(directory) / "config.json"
            write_config(path, config(port, servers))
            with gateway(binary, str(path), port, metrics_port, Path(directory) / "gw.log"):
                check_matches(port)
                check_weighted(port, servers)
                check_redirects(port, servers)
                check_rewrites(port)
                check_label(port, metrics_port)
    print("ALL V0.3 ROUTE CHECKS PASSED")


if __name__ == "__main__":
    main()
