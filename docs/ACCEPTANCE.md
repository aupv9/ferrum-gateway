# Acceptance guide

Audience: product owner. Scope: PRD FR-01..FR-15 (v0.1 + v0.2). Everything below was run locally
on macOS (aarch64) against `target/debug/ferrum`. No Linux, soak, benchmark or cluster evidence
exists yet; see "Not done".

## 1. One-shot gate

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked          # 193 tests
cargo build -p ferrum-bin --locked --examples
cd tests/integration
for t in standalone_smoke health_smoke failure_smoke lifecycle_smoke policy_smoke admin_smoke otel_smoke retry_smoke tls_sni_smoke; do
  python3 -B $t.py ../../target/debug/ferrum || break; done
python3 -B pingora_smoke.py ../../target/debug/examples/pingora_spike
cd ../security && python3 -B security_suite.py ../../target/debug/ferrum   # ALL SECURITY CASES PASSED
```

(Run the Python scripts with `-B` and from their own directory; they import sibling modules.)

## 2. Requirement status

| FR | Requirement | Status | Evidence (name / command) |
|---|---|---|---|
| FR-01 | Config validation (`ferrum check`) | Met | `cargo test -p ferrum-bin --test check` (5); `ferrum-config` tests (35); `lifecycle_smoke.py` check_bind_failures |
| FR-02 | HTTP/1.1 + HTTPS/H2 reverse proxy | Met | `standalone_smoke.py`, `pingora_smoke.py`, `security_suite.py` (framing, duplicate Content-Length) |
| FR-03 | Host/path routing, segment-prefix boundary | Met | `cargo test -p ferrum-router` (6); `standalone_smoke.py` (`/api` vs `/apix`); `ferrum-proxy/tests/parse_fuzz.rs` |
| FR-04 | TLS and SNI | Met | Upstream verify (untrusted CA, wrong host rejected): `pingora_smoke.py`, `security_suite.py`. SNI selection (exact, wildcard, default, no SNI, `strictSni`), h2 via ALPN on selected contexts, in-place certificate rotation by SIGHUP and by admin PUT/rollback with an established connection surviving, rejected invalid replacement with old certs kept: `tls_sni_smoke.py`. Unit: `ferrum-config` `tls_certificates` (14), `ferrum-proxy` `tls::tests` (4). Gaps: no Linux run; rotation of the admin mTLS listener certificate is not hot (admin mTLS is not implemented) |
| FR-05 | Weighted RR and least-active balancing | Met | `ferrum-upstream` tests (`distributes_ten_thousand_requests_one_to_three`, `select_excluding_finds_low_weight_endpoint`); `standalone_smoke.py`; `policy_smoke.py` |
| FR-06 | Active/passive health checks | Met | `health_smoke.py` |
| FR-07 | Timeouts, slowloris, connection/handshake budgets | Met locally | `security_suite.py`, `failure_smoke.py` (connection cap), `ferrum-proxy` budget tests. Linux / 10k-connection evidence missing |
| FR-08 | Safe retry with budget | Met (this round) | `retry_smoke.py`: GET retried past a refused endpoint, POST never replayed, `budgetPercent` bounds retries; unit `retry_budget_follows_budget_percent`. PUT/DELETE with an empty body are also replayed (RFC 9110 idempotent) |
| FR-09 | Atomic reload, last-known-good | Met | `ferrum-config` revision tests; `failure_smoke.py`; `admin_smoke.py` |
| FR-10 | Graceful drain | Met | `lifecycle_smoke.py` check_shutdown; `failure_smoke.py` SIGTERM case |
| FR-11 | Metrics, access logs, tracing | Met | `cargo test -p ferrum-telemetry` (20); `otel_smoke.py`; `policy_smoke.py` (no credentials in logs) |
| FR-12 | JWT/JWKS auth | Met | `cargo test -p ferrum-policy` (39); `policy_smoke.py` (wrong iss/aud/exp/alg/key rejected, JWKS rotation). Gaps: https JWKS fetch has no real-TLS test; no max key age |
| FR-13 | Local rate limit | Met | `ferrum-policy` ratelimit tests; `policy_smoke.py` (429 + Retry-After + refill) |
| FR-14 | Admin API, rollback, circuit breaker | Met | `cargo test -p ferrum-admin` (19); `admin_smoke.py`; breaker: `policy_smoke.py`, `balance.rs` tests |
| FR-15 | WebSocket and gRPC | Met | `cargo test -p ferrum-bin --test fr15` (11). Not claimed: gRPC to TLS upstream, gRPC-Web, RFC 8441 |

## 3. Fixes in this round (from independent review)

| Finding | Fix | Regression test |
|---|---|---|
| JWKS refresher tasks leaked on reload/shutdown | inner task wrapped in an abort-on-drop guard | `aborting_outer_task_stops_inner_refresher` |
| WRR + circuit breaker returned 503 with skewed weights (>256) | selection excludes breaker-rejected endpoints (`WeightedPool::select_excluding`); at most one attempt per endpoint | `skewed_weights_with_open_heavy_circuit_still_pick_light_endpoint`, `select_excluding_finds_low_weight_endpoint` |
| Gateway-generated 5xx (deadline 504) charged to breaker | `breaker_verdict`: Internal/Downstream errors are neutral | `local_errors_are_breaker_neutral` |
| `retry.budgetPercent` ignored | per-route percent drives retry credit | `retry_budget_follows_budget_percent`, `retry_smoke.py` |
| Admin `GET /v1/config` could not be PUT back (JWT `tokenSource` object redacted as a string) | redaction only masks scalar values | `redact` unit test; verified by the demo below |
| Revision committed before data plane applies it | **Not changed, by design**: committed vs applied is documented (TDD); `/v1/status` and `/readyz` show the gap, the next successful write fixes forward (`status_and_readyz_report_apply_failure_as_503`) | existing |
| FR-04 review: TLS session tickets survive certificate rotation (low) | **Not changed, documented**: resumed sessions keep the old trust until the ticket lifetime ends; restart to invalidate. Not a medium+ issue (`strictSni` is still enforced on resumption) | n/a |
| FR-04 review: routing publish and TLS swap not one atomic step (low) | **Rejected as a defect**: all writers (admin PUT/rollback and SIGHUP via the reload hook) hold the config service writer mutex, so publish/swap pairs cannot interleave; only a microsecond window of new routes with old certs remains, documented | n/a |
| FR-04 review: rollback re-reads certificate files, not old bytes (low) | **Not changed, documented**: rollback restores configuration (paths, hosts, `strictSni`); certificate content is re-read from those paths | n/a |
| Rate limit only after JWT; header-keyed buckets attacker-chosen; no admin token throttling; unix socket chmod window | **Not changed** (low severity, hardening). Use `key: clientIp`/`route` for abuse-prone routes; admin is loopback/unix only; use a high-entropy token | n/a |

## 4. Quick-start demo (5 minutes)

```sh
cargo build -p ferrum-bin
mkdir -p /tmp/ferrum-demo/state /tmp/ferrum-demo/www/open /tmp/ferrum-demo/www/secure && cd /tmp/ferrum-demo
openssl rand -hex 24 > hmac.secret; openssl rand -hex 24 > admin.token; chmod 600 hmac.secret admin.token
echo open > www/open/index.html; echo secret > www/secure/index.html
(cd www && python3 -m http.server 9001 --bind 127.0.0.1 &)      # upstream
cd -  # back to the repo root
./target/debug/ferrum check --deep config/examples/demo-local.yaml
./target/debug/ferrum run config/examples/demo-local.yaml &      # :8080 data plane, :9901 admin
```

JWT (route `/secure`):

```sh
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: localhost' localhost:8080/secure/index.html          # 401
T=$(python3 tests/demo_jwt.py /tmp/ferrum-demo/hmac.secret)
curl -s -H 'Host: localhost' -H "Authorization: Bearer $T" localhost:8080/secure/index.html             # secret
B=$(python3 tests/demo_jwt.py /tmp/ferrum-demo/hmac.secret wrong-audience)
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: localhost' -H "Authorization: Bearer $B" localhost:8080/secure/index.html   # 403
```

Rate limit (route `/open`, 1 rps, burst 3):

```sh
for i in 1 2 3 4 5; do curl -s -o /dev/null -w '%{http_code} ' -H 'Host: localhost' localhost:8080/open/index.html; done; echo
# 200 200 200 429 429   (Retry-After header on 429)
```

Admin PUT and rollback:

```sh
A="Authorization: Bearer $(cat /tmp/ferrum-demo/admin.token)"
curl -s -D- -o /dev/null -H "$A" localhost:9901/v1/config | grep -i etag        # etag: "1"
curl -s -H "$A" localhost:9901/v1/config | python3 -c "import json,sys;d=json.load(sys.stdin)['config'];d['routes'][0]['rateLimit']['burst']=50;print(json.dumps(d))" > /tmp/ferrum-demo/new.json
curl -s -X PUT  -H "$A" -H 'Content-Type: application/json' -H 'If-Match: "1"' --data @/tmp/ferrum-demo/new.json localhost:9901/v1/config      # revision 2
curl -s -X POST -H "$A" -H 'Content-Type: application/json' -H 'If-Match: "2"' -d '{"targetRevision":1}' 'localhost:9901/v1/config:rollback'  # revision 3 (content of 1)
curl -s -H "$A" localhost:9901/v1/status
```

Clean up: `pkill -f 'ferrum run'; pkill -f 'http.server 9001'; rm -rf /tmp/ferrum-demo`.

## 5. Not done / out of scope

- **v0.3 Kubernetes**: Gateway API controller, CRDs, Helm. Not started (`ferrum-controller` crate is reserved).
- **v0.4 multi-tenancy**: tenant isolation, quotas, RBAC. Not started.
- **72-hour soak**: `tests/integration/soak.py` exists but was not run; needs a Linux host.
- **Linux and benchmark evidence**: all runs are macOS. No dedicated-host benchmarks (`benchmarks/`), no 10k-connection test.
- **Supply chain**: no SBOM, no image signing, no `cargo audit`/`cargo deny` run, no fuzzing campaign (only proptests).
- **Admin**: no mTLS, no remote bind, no failed-auth throttling.
- **Policy**: no https JWKS real-TLS test, no max key age, no distributed rate limiting (local only).
- **Protocols**: no gRPC to TLS upstream, no gRPC-Web, no RFC 8441, no HTTP/3.
