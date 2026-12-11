"""Verify the standalone CLI and routed data plane against local fixtures."""

from collections import Counter
import json
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory

from pingora_smoke import HOST, PAYLOAD, TARGET, certificates, echo_server, request, wait_for_listener


def check_reply(result, code, version="1.1"):
    assert result.returncode == 0, result.stderr.decode()
    body, _, metadata = result.stdout.rpartition(b"\n")
    assert metadata == f"{code} {version}".encode(), metadata
    return body


def run(binary, directory, upstreams):
    ca, cert, key = certificates(directory)
    with socket.socket() as http, socket.socket() as https:
        http.bind((HOST, 0))
        https.bind((HOST, 0))
        http_port, https_port = http.getsockname()[1], https.getsockname()[1]

    config = {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [
            {"name": "http", "bind": f"{HOST}:{http_port}", "protocol": "http"},
            {
                "name": "https", "bind": f"{HOST}:{https_port}", "protocol": "https",
                "tls": {"certFile": cert.name, "keyFile": key.name},
            },
        ],
        "routes": [
            {
                "id": name, "listener": name, "host": "localhost",
                "pathPrefix": "/echo", "upstream": "echo",
            }
            for name in ("http", "https")
        ],
        "upstreams": [{
            "id": "echo",
            "endpoints": [{"address": address, "weight": weight} for address, weight in upstreams],
            "tls": False,
        }],
        # TARGET carries an encoded slash; `keep` checks that it is forwarded unchanged.
        "limits": {
            "maxHeaderBytes": 8192, "maxBodyBytes": 262144, "maxInFlight": 32,
            "escapedSlashes": "keep",
        },
    }
    config_path = directory / "ferrum.yaml"
    config_path.write_text(json.dumps(config))
    subprocess.run([binary, "check", config_path], check=True, timeout=5)

    with subprocess.Popen([binary, "run", config_path]) as process:
        try:
            wait_for_listener(process, http_port)
            wait_for_listener(process, https_port)
            hits = Counter()
            for _ in range(8):
                result = request(http_port, payload=b"hello")
                reply = json.loads(check_reply(result, 200))
                assert reply["method"] == "POST" and reply["target"] == TARGET
                assert bytes.fromhex(reply["body"]) == b"hello"
                hits[reply["port"]] += 1
            assert [hits[int(address.rsplit(":", 1)[1])] for address, _ in upstreams] == [2, 6]
            print("PASS routed HTTP/1.1 and 1:3 weighted distribution")

            reply = json.loads(check_reply(request(
                https_port, tls=True, h2=True, ca=ca,
                headers=("Forwarded: for=192.0.2.1", "X-Forwarded-For: 192.0.2.1"),
            ), 200, "2"))
            assert reply["target"] == TARGET and bytes.fromhex(reply["body"]) == PAYLOAD
            assert reply["forwarding_headers"] == []
            print("PASS configured HTTPS and HTTP/2 route with forwarded headers stripped")

            check_reply(request(http_port, target="/echoish", payload=b""), 404)
            check_reply(request(http_port, target="/echo;v=1/segment", payload=b""), 400)
            check_reply(request(http_port, payload=PAYLOAD + b"x"), 413)
            check_reply(request(http_port, payload=b"", headers=("X-Large: " + "x" * 8192,)), 431)
            print("PASS segment-prefix boundary and request limits")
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
    with TemporaryDirectory() as temp, echo_server() as a, echo_server() as b:
        run(binary, Path(temp), [(a, 1), (b, 3)])
