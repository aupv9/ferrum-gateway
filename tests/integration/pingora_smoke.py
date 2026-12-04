"""Run the F-002 protocol matrix against an isolated loopback echo server."""

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import signal
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, sleep


HOST = "127.0.0.1"
TARGET = "/echo/segment%2Fvalue?item=a%2Bb&item=c"
PAYLOAD = bytes(range(256)) * 1024


class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        response = json.dumps({
            "method": self.command,
            "target": self.path,
            "protocol": self.request_version,
            "tls": isinstance(self.connection, ssl.SSLSocket),
            "body": body.hex(),
            "port": self.server.server_port,
            "forwarding_headers": sorted(
                name.lower() for name in self.headers
                if name.lower() in ("forwarded", "x-real-ip")
                or name.lower().startswith("x-forwarded-")
            ),
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, *_):
        pass


def openssl(*args):
    subprocess.run(
        ["openssl", *args], check=True, timeout=15, stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE, text=True,
    )


def certificate_authority(directory, name):
    ca = directory / f"{name}.pem"
    ca_key = directory / f"{name}.key"
    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", f"/CN=Ferrum F-002 {name}", "-addext", "basicConstraints=critical,CA:TRUE",
            "-keyout", ca_key, "-out", ca)
    return ca, ca_key


def certificates(directory):
    ca, ca_key = certificate_authority(directory, "trusted-ca")
    cert, key, csr, extensions = (
        directory / path for path in ("cert.pem", "cert.key", "cert.csr", "extensions.cnf")
    )
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-subj", "/CN=localhost", "-keyout", key, "-out", csr)
    extensions.write_text("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-set_serial", "1",
            "-days", "1", "-extfile", extensions, "-out", cert)
    return ca, cert, key


@contextmanager
def echo_server(cert=None, key=None):
    with ThreadingHTTPServer((HOST, 0), Echo) as server:
        if cert:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"{HOST}:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def wait_for_listener(process, port):
    deadline = monotonic() + 5
    while process.poll() is None and monotonic() < deadline:
        try:
            with socket.create_connection((HOST, port), timeout=0.2):
                return
        except OSError:
            sleep(0.05)
    raise RuntimeError(f"Pingora listener {port} did not start (exit status {process.poll()})")


@contextmanager
def proxy(binary, upstream, cert, key, *upstream_tls):
    with socket.socket() as http, socket.socket() as https:
        http.bind((HOST, 0))
        https.bind((HOST, 0))
        http_port, https_port = http.getsockname()[1], https.getsockname()[1]
    with subprocess.Popen([
        binary, f"{HOST}:{http_port}", f"{HOST}:{https_port}", upstream, cert, key, *upstream_tls,
    ]) as process:
        try:
            wait_for_listener(process, http_port)
            wait_for_listener(process, https_port)
            yield http_port, https_port
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGINT)
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def request(port, *, h2=False, tls=False, ca=None, target=TARGET, payload=PAYLOAD, headers=()):
    flags = ["--http2" if h2 else "--http1.1"]
    if ca:
        flags.extend(["--cacert", str(ca)])
    for header in headers:
        flags.extend(["--header", header])
    scheme = "https" if tls else "http"
    return subprocess.run([
        "curl", "-q", "--silent", "--show-error", "--noproxy", "*", "--max-time", "5",
        "--resolve", f"localhost:{port}:{HOST}", "--data-binary", "@-",
        "--write-out", "\n%{http_code} %{http_version}", *flags,
        f"{scheme}://localhost:{port}{target}",
    ], input=payload, capture_output=True, timeout=7)


def check_echo(result, version, upstream_tls):
    assert result.returncode == 0, result.stderr.decode()
    body, _, metadata = result.stdout.rpartition(b"\n")
    assert metadata.decode() == f"200 {version}", metadata
    echoed = json.loads(body)
    assert echoed["method"] == "POST" and echoed["target"] == TARGET
    assert echoed["protocol"] == "HTTP/1.1" and echoed["tls"] is upstream_tls
    assert bytes.fromhex(echoed["body"]) == PAYLOAD


def check_bad_gateway(port):
    result = request(port)
    assert result.returncode == 0, result.stderr.decode()
    assert result.stdout.endswith(b"\n502 1.1"), result.stdout[-100:]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    binary = parser.parse_args().binary.resolve(strict=True)
    curl_info = subprocess.check_output(["curl", "-V"], text=True)
    if "HTTP2" not in curl_info:
        raise SystemExit("The protocol matrix requires curl built with HTTP/2 support.")

    with TemporaryDirectory() as temp:
        ca, cert, key = certificates(Path(temp))
        wrong_ca, _ = certificate_authority(Path(temp), "wrong-ca")
        with echo_server() as upstream, proxy(binary, upstream, cert, key) as (http, https):
            check_echo(request(http), "1.1", upstream_tls=False)
            print("PASS HTTP/1.1 -> HTTP/1.1")
            check_echo(request(https, tls=True, ca=ca), "1.1", upstream_tls=False)
            print("PASS TLS + HTTP/1.1 -> HTTP/1.1")
            check_echo(request(https, h2=True, tls=True, ca=ca), "2", upstream_tls=False)
            print("PASS TLS + HTTP/2 (ALPN) -> HTTP/1.1")
            untrusted = request(https, tls=True)
            assert untrusted.returncode == 60, untrusted.stderr.decode()
            print("PASS client rejects untrusted certificate")

        with echo_server(cert, key) as upstream:
            with proxy(binary, upstream, cert, key, ca, "localhost") as (_, https):
                check_echo(request(https, h2=True, tls=True, ca=ca), "2", upstream_tls=True)
                print("PASS TLS + HTTP/2 -> verified TLS + HTTP/1.1")
            with proxy(binary, upstream, cert, key, ca, "wrong.localhost") as (http, _):
                check_bad_gateway(http)
                print("PASS proxy rejects upstream certificate with wrong hostname")
            with proxy(binary, upstream, cert, key, wrong_ca, "localhost") as (http, _):
                check_bad_gateway(http)
                print("PASS proxy rejects upstream certificate signed by untrusted CA")


if __name__ == "__main__":
    main()
