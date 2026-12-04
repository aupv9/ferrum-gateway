"""Print an HS256 JWT for the local demo: python3 tests/demo_jwt.py /tmp/ferrum-demo/hmac.secret [aud]"""
import base64, hashlib, hmac, json, sys, time


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


secret = open(sys.argv[1], "rb").read().strip()
aud = sys.argv[2] if len(sys.argv) > 2 else "demo-api"
head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
body = b64(json.dumps({"iss": "demo-issuer", "aud": aud, "sub": "alice", "exp": int(time.time()) + 600}).encode())
sig = b64(hmac.new(secret, f"{head}.{body}".encode(), hashlib.sha256).digest())
print(f"{head}.{body}.{sig}")
