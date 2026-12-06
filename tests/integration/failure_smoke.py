"""Exercise upstream failures, in-flight reload, and SIGTERM on loopback."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from errno import ECONNREFUSED
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import time
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread

from health_smoke import eventually
from pingora_smoke import HOST, wait_for_listener


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if self.path == "/echo/close":
            self.close_connection = True
            return
        if self.path in ("/echo/hold", "/echo/slow"):
            self.server.entered.set()
            if not self.server.release.wait(timeout=10):
                self.close_connection = True
                return
        body = self.server.name.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@contextmanager
def fixture(name):
    with ThreadingHTTPServer((HOST, 0), Backend) as server:
        server.name = name
        server.entered = Event()
        server.release = Event()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.release.set()
            server.shutdown()
            thread.join()


def get(port, path="/echo", timeout=2):
    with closing(HTTPConnection(HOST, port, timeout=timeout)) as connection:
        connection.request("GET", path, headers={"Host": "localhost"})
        response = connection.getresponse()
        return response.status, response.read()


def config(gateway, active, slow, refused):
    routes = [
        {"id": "regular", "pathPrefix": "/echo", "upstream": "current"},
        {"id": "slow", "path": "/echo/slow", "upstream": "slow", "timeoutMs": 200},
        {"id": "refused", "path": "/echo/refused", "upstream": "refused"},
    ]
    return {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{gateway}", "protocol": "http"}],
        "routes": [dict(route, listener="http", host="localhost") for route in routes],
        "upstreams": [
            {"id": name, "endpoints": [{"address": f"{HOST}:{port}", "weight": 1}]}
            for name, port in (("current", active), ("slow", slow), ("refused", refused))
        ],
    }


def replace_config(config_path, contents):
    staging = config_path.with_suffix(".next")
    staging.write_text(json.dumps(contents))
    staging.replace(config_path)


@contextmanager
def gateway(binary, config_path, port, *, metrics_port=None, quiet=False):
    environment = os.environ.copy()
    environment.pop("FERRUM_METRICS_ADDR", None)
    if metrics_port is not None:
        environment["FERRUM_METRICS_ADDR"] = f"{HOST}:{metrics_port}"
    stderr = subprocess.DEVNULL if quiet else None
    with subprocess.Popen([binary, "run", config_path], env=environment, stderr=stderr) as process:
        try:
            wait_for_listener(process, port)
            if metrics_port is not None:
                wait_for_listener(process, metrics_port)
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def rejects_new_work(port):
    try:
        return get(port, timeout=0.3)[0] == 503
    except (ConnectionError, TimeoutError):
        return True


def run(binary, config_path, port, refused_port, metrics_port, first, second, slow):
    initial = config(port, first.server_port, slow.server_port, refused_port)
    replace_config(config_path, initial)
    with gateway(binary, config_path, port, metrics_port=metrics_port) as process, ThreadPoolExecutor(max_workers=1) as worker:
        assert get(port) == (200, b"first")
        assert get(port, "/echo/refused")[0] == 502
        assert get(port, "/echo/close")[0] == 502
        assert get(port, "/echo/slow")[0] == 504
        assert slow.entered.is_set(), "the timeout case did not reach the slow backend"
        slow.release.set()
        print("PASS connection refusal, early upstream close and response timeout")

        invalid = config(port, second.server_port, slow.server_port, refused_port)
        invalid["routes"][0]["upstream"] = "missing"
        replace_config(config_path, invalid)
        process.send_signal(signal.SIGHUP)
        eventually(
            lambda: b'reload_total{result="failure"} 1' in get(metrics_port, "/metrics")[1].splitlines(),
            "the invalid reload rejection",
        )
        assert b"config_revision 1" in get(metrics_port, "/metrics")[1].splitlines()
        assert get(port) == (200, b"first")
        print("PASS invalid reload keeps the current revision and route")

        in_flight = worker.submit(get, port, "/echo/hold", 8)
        try:
            assert first.entered.wait(timeout=3), "the first backend never received the held request"
            replace_config(config_path, config(port, second.server_port, slow.server_port, refused_port))
            process.send_signal(signal.SIGHUP)
            eventually(lambda: get(port) == (200, b"second"), "the new routing snapshot")
        finally:
            first.release.set()
        assert in_flight.result(timeout=3) == (200, b"first")
        print("PASS SIGHUP applies the new route while the in-flight request finishes on its original backend")

        in_flight = worker.submit(get, port, "/echo/hold", 8)
        try:
            assert second.entered.wait(timeout=3), "the second backend never received the held request"
            process.terminate()
            eventually(lambda: get(metrics_port, "/readyz")[0] == 503, "readiness to report draining")
            eventually(lambda: rejects_new_work(port), "admission to stop during shutdown")
            assert process.poll() is None, "gateway exited before the held request completed"
        finally:
            second.release.set()
        assert in_flight.result(timeout=3) == (200, b"second")
        assert process.wait(timeout=5) == 0
        print("PASS SIGTERM stops new work and drains the held request")


def check_connection_limit(binary, config_path):
    with fixture("limited") as backend:
        with socket.socket() as listener:
            listener.bind((HOST, 0))
            port = listener.getsockname()[1]
        value = config(port, backend.server_port, backend.server_port, backend.server_port)
        value["limits"] = {"maxConnections": 1}
        replace_config(config_path, value)
        with gateway(binary, config_path, port), ThreadPoolExecutor(max_workers=1) as worker:
            # wait_for_listener's probe connection holds the only slot until the gateway sees it
            # close (released asynchronously), so a held request sent too early is refused: retry it.
            deadline = time.time() + 5
            while True:
                in_flight = worker.submit(get, port, "/echo/hold", 8)
                while not backend.entered.is_set() and not in_flight.done() and time.time() < deadline:
                    backend.entered.wait(timeout=0.05)
                if backend.entered.is_set():
                    break
                assert time.time() < deadline, "the held request never acquired the connection slot"
                refused = in_flight.exception()
                assert isinstance(refused, ConnectionError) or (refused is None and in_flight.result()[0] == 503), (
                    refused or in_flight.result()
                )
                time.sleep(0.05)
            try:
                assert rejects_new_work(port), "an extra connection was serviced above maxConnections"
            finally:
                backend.release.set()
            assert in_flight.result(timeout=3) == (200, b"limited")
            # the slot is released asynchronously after the client closes its socket
            deadline = time.time() + 3
            while True:
                try:
                    result = get(port)
                except ConnectionError:
                    result = None
                if result == (200, b"limited") or time.time() > deadline:
                    break
                time.sleep(0.05)
            assert result == (200, b"limited"), result
        print("PASS configured connection cap and slot release")


def check_client_abort(binary, config_path):
    """F-035: a client that hangs up while the upstream is still answering is a cancellation,
    not a 400 written into the dead connection and counted as a client error."""
    with fixture("abandoned") as backend:
        with socket.socket() as listener, socket.socket() as operations:
            listener.bind((HOST, 0))
            port = listener.getsockname()[1]
            operations.bind((HOST, 0))
            metrics_port = operations.getsockname()[1]
        replace_config(config_path, config(port, backend.server_port, backend.server_port, backend.server_port))
        with gateway(binary, config_path, port, metrics_port=metrics_port):
            with socket.create_connection((HOST, port), timeout=2) as client:
                client.sendall(b"GET /echo/hold HTTP/1.1\r\nHost: localhost\r\n\r\n")
                assert backend.entered.wait(timeout=3), "the held request never reached the backend"
            prefix = b'requests_total{route="regular",method_class="read",status_class='
            recorded = lambda: [line for line in get(metrics_port, "/metrics")[1].splitlines() if line.startswith(prefix)]
            eventually(lambda: recorded(), "the abandoned request to be recorded")
            backend.release.set()
            assert recorded() == [prefix + b'"none"} 1'], recorded()
    print("PASS a client that abandons its request is recorded as cancelled, not as a 400")


def check_bind_conflict(binary, config_path):
    environment = os.environ.copy()
    environment.pop("FERRUM_METRICS_ADDR", None)
    with socket.socket() as occupied:
        occupied.bind((HOST, 0))
        occupied.listen()
        port = occupied.getsockname()[1]
        replace_config(config_path, config(port, 1, 1, 1))
        result = subprocess.run(
            [binary, "run", config_path], env=environment, capture_output=True, text=True, timeout=5,
        )
        assert result.returncode != 0 and f"{HOST}:{port}" in result.stderr, result.stderr
        print("PASS an occupied listener prevents startup")


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve(strict=True)
    with TemporaryDirectory() as temporary:
        with socket.socket() as listener, socket.socket() as unbound, socket.socket() as operations:
            listener.bind((HOST, 0))
            port = listener.getsockname()[1]
            unbound.bind((HOST, 0))
            refused_port = unbound.getsockname()[1]
            operations.bind((HOST, 0))
            metrics_port = operations.getsockname()[1]
        with socket.socket() as connection:
            connection.settimeout(0.5)
            assert connection.connect_ex((HOST, refused_port)) == ECONNREFUSED
        config_path = Path(temporary) / "ferrum.yaml"
        with fixture("first") as first, fixture("second") as second, fixture("slow") as slow:
            run(binary, config_path, port, refused_port, metrics_port, first, second, slow)
        check_connection_limit(binary, config_path)
        check_client_abort(binary, config_path)
        check_bind_conflict(binary, config_path)
