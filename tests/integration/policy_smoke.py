"""End-to-end checks for v0.2 data-plane policies: FR-12 JWT, FR-13 rate limit, FR-14 circuit
breaker, FR-05 least-active balancing and header transforms. Runs against target/debug/ferrum."""

from base64 import urlsafe_b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import hashlib
import hmac
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import sleep, time

from health_smoke import eventually
from pingora_smoke import HOST, wait_for_listener

ISS = "https://issuer.test/"
AUD = "orders-api"


def b64(data):
    if isinstance(data, str):
        data = data.encode()
    return urlsafe_b64encode(data).rstrip(b"=").decode()


def openssl(*args, stdin=None):
    return subprocess.run(["openssl", *args], input=stdin, check=True, capture_output=True).stdout


class Key:
    def __init__(self, directory, kid):
        self.kid = kid
        self.path = Path(directory) / f"{kid}.pem"
        openssl("genrsa", "-out", str(self.path), "2048")
        modulus = openssl("rsa", "-in", str(self.path), "-noout", "-modulus").decode().strip()
        self.n = b64(bytes.fromhex(modulus.split("=", 1)[1]))

    def jwk(self):
        return {"kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256", "n": self.n, "e": "AQAB"}

    def token(self, alg="RS256", **overrides):
        claims = {"iss": ISS, "aud": AUD, "exp": int(time()) + 300, "sub": "u1"}
        claims.update(overrides)
        header = {"alg": alg, "typ": "JWT", "kid": self.kid}
        signing = f"{b64(json.dumps(header))}.{b64(json.dumps(claims))}"
        if alg == "RS256":
            signature = openssl("dgst", "-sha256", "-sign", str(self.path), stdin=signing.encode())
        elif alg == "none":
            return signing + "."
        else:  # forged HS256 using the public modulus as secret (algorithm confusion attempt)
            signature = hmac.new(self.n.encode(), signing.encode(), hashlib.sha256).digest()
        return f"{signing}.{b64(signature)}"


class Backend(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:
            super().handle()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        self.server.hits += 1
        if self.path.endswith("/hold"):
            self.server.entered.set()
            self.server.release.wait(timeout=10)
        status = 500 if self.server.fail.is_set() else 200
        body = json.dumps({"name": self.server.name, "headers": {k.lower(): v for k, v in self.headers.items()}}).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Backend", self.server.name)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@contextmanager
def backend(name):
    with ThreadingHTTPServer((HOST, 0), Backend) as server:
        server.name, server.hits = name, 0
        server.entered, server.release, server.fail = Event(), Event(), Event()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.release.set()
            server.shutdown()
            thread.join()


def get(port, path, headers=None, timeout=5):
    with closing(HTTPConnection(HOST, port, timeout=timeout)) as connection:
        connection.request("GET", path, headers={"Host": "localhost", **(headers or {})})
        response = connection.getresponse()
        return response.status, response.read(), response


def free_port():
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        return probe.getsockname()[1]


def endpoints(*servers):
    return [{"address": f"{HOST}:{s.server_port}", "weight": 1} for s in servers]


def build_config(port, jwks_path, secret_path, upstreams):
    jwt = {
        "issuers": [ISS],
        "audiences": [AUD],
        "algorithms": ["RS256"],
        "jwks": {"file": str(jwks_path)},
    }
    routes = [
        {"id": "secure", "pathPrefix": "/secure", "upstream": "plain",
         "auth": {"jwt": jwt},
         "headers": {
             "request": {"set": [{"name": "x-gateway", "value": "ferrum"}],
                         "add": [{"name": "x-added", "value": "one"}],
                         "remove": ["x-internal-debug"]},
             "response": {"set": [{"name": "x-served-by", "value": "ferrum"}], "remove": ["server"]},
         }},
        {"id": "limited", "pathPrefix": "/limited", "upstream": "plain",
         "rateLimit": {"requestsPerSecond": 1, "burst": 3}},
        {"id": "preauth", "pathPrefix": "/preauth", "upstream": "plain",
         "auth": {"jwt": dict(jwt, preAuthRateLimit={"requestsPerSecond": 1, "burst": 2})}},
        {"id": "claimkey", "pathPrefix": "/claimkey", "upstream": "plain",
         "auth": {"jwt": jwt},
         "rateLimit": {"requestsPerSecond": 1, "burst": 2, "key": "jwtClaim", "claim": "sub"}},
        {"id": "hmac", "pathPrefix": "/hmac", "upstream": "plain",
         "auth": {"jwt": {"issuers": [ISS], "audiences": [AUD], "algorithms": ["HS256"],
                          "hmacSecretFile": str(secret_path)}}},
        {"id": "flaky", "pathPrefix": "/flaky", "upstream": "flaky"},
        {"id": "balanced", "pathPrefix": "/balanced", "upstream": "balanced"},
    ]
    return {
        "apiVersion": "ferrum.io/v1alpha1",
        "listeners": [{"name": "http", "bind": f"{HOST}:{port}", "protocol": "http"}],
        "routes": [dict(r, listener="http", host="localhost") for r in routes],
        "upstreams": [dict(u) for u in upstreams],
    }


def write_secret(path, text):
    staging = path.with_suffix(".next")
    staging.write_text(text)
    staging.chmod(0o600)
    staging.replace(path)


def write_config(path, value):
    staging = path.with_suffix(".next")
    staging.write_text(json.dumps(value))
    staging.replace(path)


@contextmanager
def gateway(binary, config_path, port, metrics_port, log_path):
    environment = os.environ.copy()
    environment["FERRUM_METRICS_ADDR"] = f"{HOST}:{metrics_port}"
    with open(log_path, "wb") as log, subprocess.Popen(
        [binary, "run", config_path], env=environment, stderr=log
    ) as process:
        try:
            wait_for_listener(process, port)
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


def metrics(port):
    return get(port, "/metrics")[1].decode()


def check_jwt(port, metrics_port, key1, key2, process, jwks_path, config_path, config):
    ok = lambda token: get(port, "/secure", {"Authorization": f"Bearer {token}", "X-Internal-Debug": "1", "X-Gateway": "evil"})
    status, body, response = ok(key1.token())
    assert status == 200, status
    seen = json.loads(body)["headers"]
    assert seen["x-gateway"] == "ferrum" and seen["x-added"] == "one" and "x-internal-debug" not in seen, seen
    assert response.getheader("x-served-by") == "ferrum" and response.getheader("server") is None
    print("PASS FR-12 valid token passes; request/response header transforms apply")

    status, _, response = get(port, "/secure")
    assert status == 401 and response.getheader("www-authenticate", "").startswith("Bearer"), status
    cases = {
        "wrong issuer": (key1.token(iss="https://evil/"), 403),
        "wrong audience": (key1.token(aud="other"), 403),
        "expired": (key1.token(exp=int(time()) - 3600), 401),
        "alg none": (key1.token(alg="none"), 401),
        "alg confusion HS256": (key1.token(alg="HS256"), 401),
        "bad signature": (key1.token()[:-6] + "AAAAAA", 401),
        "wrong key": (key2.token(), 401),
        "garbage": ("not.a.jwt", 401),
    }
    for name, (token, expected) in cases.items():
        status, _, response = get(port, "/secure", {"Authorization": f"Bearer {token}"})
        assert status == expected, f"{name}: {status} != {expected}"
        if expected == 401:
            assert response.getheader("www-authenticate"), name
    text = metrics(metrics_port)
    # Two or more cases may share a reason; none of them may fall back to `other`.
    for reason in ("missing_credentials", "issuer", "audience", "expired", "algorithm", "signature", "invalid_token"):
        assert f'policy_reject_total{{reason="{reason}"}}' in text, (reason, text)
    assert 'policy_reject_total{reason="other"} ' not in text or 'policy_reject_total{reason="other"} 0' in text, text
    print("PASS FR-12 wrong iss/aud/exp/alg/signature/key and missing token are rejected")

    # JWKS rotation: swap to key2 only, SIGHUP, verify the switch.
    jwks_path.write_text(json.dumps({"keys": [key2.jwk()]}))
    process.send_signal(signal.SIGHUP)
    eventually(lambda: get(port, "/secure", {"Authorization": f"Bearer {key2.token()}"})[0] == 200, "the rotated key")
    assert get(port, "/secure", {"Authorization": f"Bearer {key1.token()}"})[0] == 401
    print("PASS FR-12 JWKS rotation applies on reload and retires the old key")


def check_hmac_rotation(port, process, secret_path, old, new):
    def call(secret):
        claims = {"iss": ISS, "aud": AUD, "exp": int(time()) + 300, "sub": "u1"}
        signing = f"{b64(json.dumps({'alg': 'HS256', 'typ': 'JWT'}))}.{b64(json.dumps(claims))}"
        signature = hmac.new(secret.encode(), signing.encode(), hashlib.sha256).digest()
        return get(port, "/hmac", {"Authorization": f"Bearer {signing}.{b64(signature)}"})[0]

    assert (call(old), call(new)) == (200, 401)
    # Same path, unchanged config: only the content of the file differs.
    write_secret(secret_path, new)
    process.send_signal(signal.SIGHUP)
    eventually(lambda: call(new) == 200, "the rotated HMAC secret")
    assert call(old) == 401, "the replaced HMAC secret is still accepted"
    print("PASS FR-12 HMAC secret rotated in place applies on reload and retires the old secret")


def check_rate_limit(port, metrics_port):
    statuses = [get(port, "/limited")[0] for _ in range(3)]
    assert statuses == [200, 200, 200], statuses
    status, _, response = get(port, "/limited")
    assert status == 429, status
    assert int(response.getheader("retry-after")) >= 1
    assert 'rate_limited_total{route="limited"}' in metrics(metrics_port)
    sleep(1.2)
    assert get(port, "/limited")[0] == 200
    print("PASS FR-13 burst then 429 with Retry-After, then refill")


def check_pre_auth_and_claim_key(port, metrics_port, key):
    # FR-12/13 review: the per-IP pre-auth limiter fires before any token is verified.
    garbage = {"Authorization": "Bearer not.a.jwt"}
    assert [get(port, "/preauth", garbage)[0] for _ in range(2)] == [401, 401]
    status, _, response = get(port, "/preauth", garbage)
    assert status == 429 and int(response.getheader("retry-after")) >= 1, status
    # Even a valid token is refused while the IP is over its pre-auth budget.
    assert get(port, "/preauth", {"Authorization": f"Bearer {key.token()}"})[0] == 429
    print("PASS FR-12 review: pre-auth per-IP limit fires before JWT verification")

    # The claim key comes from the verified token; a spoofed header cannot choose the bucket.
    def call(sub, **extra):
        headers = {"Authorization": f"Bearer {key.token(sub=sub)}"}
        headers.update(extra)
        return get(port, "/claimkey", headers)[0]

    assert [call("alice", **{"X-Api-Key": str(i)}) for i in range(2)] == [200, 200]
    assert call("alice", **{"X-Api-Key": "fresh"}) == 429
    assert call("bob") == 200
    assert 'rate_limited_total{route="claimkey"}' in metrics(metrics_port)
    print("PASS FR-13 review: jwtClaim-keyed limit is per verified subject and not header-evadable")


def check_breaker(port, metrics_port, flaky):
    flaky.fail.set()
    for _ in range(3):
        assert get(port, "/flaky")[0] == 500
    eventually(lambda: 'circuit_breaker_state{upstream="flaky"} 2' in metrics(metrics_port), "the breaker to open")
    hits = flaky.hits
    assert get(port, "/flaky")[0] == 503
    assert flaky.hits == hits, "an open circuit still reached the backend"
    sleep(1.2)  # half-open: a failing probe reopens the circuit
    assert get(port, "/flaky")[0] == 500
    eventually(lambda: get(port, "/flaky")[0] == 503, "the failed probe to reopen the circuit")
    flaky.fail.clear()
    sleep(1.2)
    assert get(port, "/flaky")[0] == 200  # successful probe closes it
    eventually(lambda: 'circuit_breaker_state{upstream="flaky"} 0' in metrics(metrics_port), "the breaker to close")
    assert all(get(port, "/flaky")[0] == 200 for _ in range(5))
    print("PASS FR-14 circuit opens, rejects with 503, re-opens on failed probe and recovers")


def check_least_active(port, a, b):
    with ThreadPoolExecutor(max_workers=1) as worker:
        held = worker.submit(get, port, "/balanced/hold", None, 10)
        eventually(lambda: a.entered.is_set() or b.entered.is_set(), "the held request to reach a backend")
        busy, idle = (a, b) if a.entered.is_set() else (b, a)
        before = (busy.hits, idle.hits)
        for _ in range(6):
            assert get(port, "/balanced")[0] == 200
        assert busy.hits == before[0] and idle.hits == before[1] + 6, (busy.hits, idle.hits)
        busy.release.set()
        assert held.result(timeout=5)[0] == 200
    print("PASS FR-05 least-active routes around a busy endpoint")


def check_secrets_not_logged(log_path, token):
    text = log_path.read_bytes().decode(errors="replace")
    assert token not in text and "Bearer " not in text, "credential material appeared in logs"
    print("PASS credentials never appear in gateway logs")


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "target/debug/ferrum"
    with TemporaryDirectory() as directory, backend("plain") as plain, backend("flaky") as flaky, backend("a") as a, backend("b") as b:
        directory = Path(directory)
        key1, key2 = Key(directory, "k1"), Key(directory, "k2")
        jwks_path = directory / "jwks.json"
        jwks_path.write_text(json.dumps({"keys": [key1.jwk()]}))
        secret_path = directory / "hmac.secret"
        write_secret(secret_path, "a" * 48)
        port, metrics_port = free_port(), free_port()
        upstreams = [
            {"id": "plain", "endpoints": endpoints(plain)},
            {"id": "flaky", "endpoints": endpoints(flaky),
             "circuitBreaker": {"failureThreshold": 3, "openDurationMs": 1000, "halfOpenMaxProbes": 1}},
            {"id": "balanced", "endpoints": endpoints(a, b), "loadBalancing": "leastActiveRequests"},
        ]
        config = build_config(port, jwks_path, secret_path, upstreams)
        config_path = directory / "gateway.json"
        write_config(config_path, config)
        log_path = directory / "gateway.log"
        with gateway(binary, config_path, port, metrics_port, log_path) as process:
            token = key1.token()
            check_jwt(port, metrics_port, key1, key2, process, jwks_path, config_path, config)
            check_hmac_rotation(port, process, secret_path, "a" * 48, "b" * 48)
            check_rate_limit(port, metrics_port)
            check_pre_auth_and_claim_key(port, metrics_port, key2)
            check_breaker(port, metrics_port, flaky)
            check_least_active(port, a, b)
        check_secrets_not_logged(log_path, token)
    print("ALL POLICY CASES PASSED")


if __name__ == "__main__":
    main()
