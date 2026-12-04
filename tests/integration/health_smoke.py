"""Verify FR-06 endpoint admission, removal and recovery on loopback."""

from contextlib import contextmanager
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic, sleep

from pingora_smoke import Echo, HOST, certificates, request, wait_for_listener


class HealthEcho(Echo):
    def do_GET(self):
        healthy = self.path == "/health" and self.server.healthy.is_set()
        self.send_response(204 if healthy else 503)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        if self.path == "/echo/client-error":
            self.send_error(404)
        else:
            super().do_POST()


@contextmanager
def health_echo(cert=None, key=None):
    with ThreadingHTTPServer((HOST, 0), HealthEcho) as server:
        server.healthy = Event()
        if cert is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def reply(gateway_port, target="/echo"):
    response = request(gateway_port, target=target, payload=b"ping")
    assert response.returncode == 0, response.stderr.decode()
    body, _, metadata = response.stdout.rpartition(b"\n")
    status, version = metadata.split()
    assert version == b"1.1", metadata
    endpoint = json.loads(body)["port"] if status == b"200" else None
    return int(status), endpoint


def eventually(predicate, description):
    deadline = monotonic() + 5
    while monotonic() < deadline:
        if predicate():
            return
        sleep(0.03)
    raise AssertionError(f"timed out waiting for {description}")


def run(binary, directory, first, second, ca_file=None):
    with socket.socket() as listener:
        listener.bind((HOST, 0))
        gateway_port = listener.getsockname()[1]
    config = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{gateway_port}", "protocol": "http"}],
        "routes": [
            {"id": "echo", "listener": "http", "host": "localhost", "pathPrefix": "/echo", "upstream": "echo"},
        ],
        "upstreams": [{
            "id": "echo",
            "endpoints": [
                {"address": f"{HOST}:{server.server_port}", "weight": 1}
                for server in (first, second)
            ],
            "healthCheck": {
                "path": "/health", "intervalMs": 200, "timeoutMs": 150,
                "unhealthyThreshold": 2, "healthyThreshold": 2,
            },
        }],
    }
    if ca_file is not None:
        config["upstreams"][0].update({"tls": True, "tlsName": "localhost", "caFile": ca_file.name})
    config_path = directory / "ferrum.yaml"
    config_path.write_text(json.dumps(config))

    with subprocess.Popen([binary, "run", config_path]) as process:
        try:
            wait_for_listener(process, gateway_port)
            assert reply(gateway_port) == (503, None)
            print("PASS startup excludes endpoints without successful probes")

            first_reply = (200, first.server_port)
            second_reply = (200, second.server_port)
            first.healthy.set()
            second.healthy.set()
            eventually(
                lambda: {reply(gateway_port), reply(gateway_port)} == {first_reply, second_reply},
                "both endpoints admitted after successful probes",
            )

            first.healthy.clear()
            eventually(
                lambda: all(reply(gateway_port) == second_reply for _ in range(4)),
                "the first endpoint removed after failed probes",
            )
            print("PASS unhealthy endpoint stops receiving traffic")

            for _ in range(4):
                assert reply(gateway_port, "/echo/client-error") == (404, None)
            assert reply(gateway_port) == second_reply
            print("PASS application 404 responses preserve upstream eligibility")

            second.healthy.clear()
            eventually(lambda: reply(gateway_port) == (503, None), "no eligible endpoints")
            first.healthy.set()
            eventually(lambda: reply(gateway_port) == first_reply, "the recovered endpoint re-admitted")
            print("PASS all-unhealthy 503 and active-probe recovery")
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve(strict=True)
    with TemporaryDirectory() as temp:
        directory = Path(temp)
        with health_echo() as first, health_echo() as second:
            run(binary, directory, first, second)
        ca_file, cert, key = certificates(directory)
        with health_echo(cert, key) as first, health_echo(cert, key) as second:
            run(binary, directory, first, second, ca_file)
        print("PASS active health through verified upstream TLS")
