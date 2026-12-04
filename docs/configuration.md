# Configuration reference

YAML, one document, `apiVersion: ferrum.io/v1alpha1`, camelCase keys, unknown fields rejected,
at most 1 MiB. Relative file paths in a config file resolve against that file's directory.
Errors carry field paths such as `routes[0].auth.jwt.algorithms[0]`.

Examples: `config/examples/api-gateway.yaml` (every v0.2 field), `config/examples/grpc.yaml`
(gRPC and WebSocket), `standalone-http.yaml`, `standalone-https.yaml`, `docker-http.yaml`.

## CLI and exit codes

| Command | Behaviour |
|---|---|
| `ferrum check <config>` | schema and cross-reference validation; reads TLS files but no secrets; binds nothing |
| `ferrum check --deep <config>` | also what `run` checks before serving: JWKS files, HMAC secret and admin token files (size, `chmod 600`), admin mTLS material |
| `ferrum run <config>` | load, deep-check, recover persisted admin state if any, start; SIGHUP reloads; SIGTERM/SIGINT drains |
| `ferrum version`, `--version`, `--help` | |

Exit codes: **0** success; **1** invalid config, failed asset check, failed startup (bind failure,
bad admin token, unrecoverable state) or abnormal runtime failure; **2** usage error.
(`crates/ferrum-bin/tests/check.rs`.)

## Environment

| Variable | Default | Purpose |
|---|---|---|
| `FERRUM_METRICS_ADDR` | off | loopback `host:port` for `/healthz`, `/readyz`, `/metrics` |
| `FERRUM_SHUTDOWN_GRACE_MS` | 30000 | single shutdown deadline (drain, then trace flush) |
| `FERRUM_HEADER_TIMEOUT_MS`, `FERRUM_KEEPALIVE_TIMEOUT_MS`, `FERRUM_HANDSHAKE_TIMEOUT_MS`, `FERRUM_DEADLINE_KILL_GRACE_MS` | 10000, 30000, 5000, 1000 | connection budgets |

## Top level

`listeners`, `routes`, `upstreams`, `limits`, and the optional `admin` and `telemetry`
sections. Listener, `limits.maxInFlight` and `limits.maxConnections` changes need a restart.

## Routes

`id`, `listener`, `host`, `path` or `pathPrefix`, `upstream`, `timeoutMs` (default 30000),
plus optional policies applied in this order: JWT, rate limit, request header transforms
(then response header transforms on the way back).

- `auth.jwt` (FR-12): `issuers`, `audiences`, `algorithms` (RS/PS/ES/EdDSA/HS families; `none`
  is unrepresentable; HS* cannot be mixed with asymmetric and needs `hmacSecretFile`),
  `jwks` (`file` and/or https `url`, `refreshIntervalSecs` 300, `fetchTimeoutMs` 2000,
  `maxKeys` 32, `maxBytes` 262144), `clockSkewSecs` (60, max 300), `requiredClaims`,
  `tokenSource` (`header: authorization`, `prefix: Bearer`). `exp` is always required.
  401 for authenticity failures (with `WWW-Authenticate`), 403 for issuer/audience/claims.
- `rateLimit` (FR-13): `requestsPerSecond`, `burst`, `key: route|clientIp|header` (+ `header`),
  `maxKeys` (10000, LRU-bounded). 429 with `Retry-After`.
- `headers.request|response`: `set`, `add`, `remove` (hop-by-hop, `host`, `content-length`
  are forbidden).
- `retry`: `maxExtraAttempts` 0 or 1 (0 disables retry). `budgetPercent` (1..=100) caps retries
  as a percentage of requests (a route without `retry` keeps 10%).
- `websocket: true` (FR-15): opt in to WebSocket upgrades. See below.

## Upstreams

`id`, `endpoints[{address, weight}]`, `tls`, `tlsName`, `caFile`, `healthCheck`,
`loadBalancing: weightedRoundRobin|leastActiveRequests`, `circuitBreaker`
(`failureThreshold`, `openDurationMs`, `halfOpenMaxProbes`; per endpoint, 503 when every
circuit is open) and `protocol: http1|http2` (default `http1`).

## gRPC and WebSocket qualification (FR-15)

Qualified by `crates/ferrum-bin/tests/fr15.rs`, which runs the real binary against local test
servers (11 tests, all passing):

| Capability | Evidence |
|---|---|
| gRPC over cleartext h2 (client h2c to gateway, `protocol: http2` upstream h2c): unary, bidirectional streaming (replies arrive while the request stream is open), `te: trailers` forwarded, `grpc-status`/`grpc-message` and custom trailers preserved, 512 KiB messages with 8 concurrent streams on one connection | `grpc_unary_*`, `grpc_error_status_*`, `grpc_bidirectional_*`, `grpc_large_message_*` |
| gRPC through a TLS listener (ALPN h2) to an h2c upstream | `grpc_over_tls_listener_negotiates_h2_by_alpn` |
| WebSocket: text, binary, 1 MiB message, ping/pong, close; handshake honours route policies (rate limit tested); opt-in per route; backend refusal passes through | `websocket_*`, `backend_that_declines_*` |

Behaviour to know:

- `Upgrade` is refused with 400 unless it is one clean HTTP/1.1 `GET` with
  `Connection: upgrade` and `Upgrade: websocket` on a route with `websocket: true`
  (h2c upgrade and any other token are refused; HTTP/2 extended CONNECT is not supported).
- After the 101, the route `timeoutMs` bounds each idle gap rather than the total lifetime; an
  upgraded connection holds one `maxInFlight` permit for its life.
- gRPC: set `timeoutMs` for the longest stream; `limits.maxBodyBytes` counts the total of
  request message bytes on a call. Retries never apply (POST, non-replayable).
- Plain listeners accept prior-knowledge h2c.
- **Not qualified / not claimed:** gRPC to an upstream over TLS (`tls: true` with
  `protocol: http2`, ALPN h2) has no test; gRPC-Web; HTTP/2 WebSockets (RFC 8441); h2 health
  probes against real gRPC health services.

## admin

See [admin-api.md](admin-api.md).

## telemetry.otel (OTLP/HTTP JSON traces)

`enabled` (default false), `endpoint` (`http://` or `https://`; `/v1/traces` is appended),
`samplingRatio` (0.01), `queueSize` (2048), `timeoutMs` (3000).

- A valid single incoming `traceparent` keeps its trace id; the gateway always sends its own
  `traceparent` upstream (new parent span id) and drops `tracestate`. Missing, malformed or
  duplicated headers start a new trace. The client's sampled flag does not force sampling.
- The exporter runs on its own thread with a bounded queue; a full queue, a slow or dead
  collector never block requests (drops are counted in `otel_spans_dropped_total{reason}`,
  exports in `otel_spans_exported_total`).
- On SIGTERM queued spans are flushed inside the shutdown deadline
  (`tests/integration/otel_smoke.py`). The https endpoint path is untested against a real
  TLS collector.
- Spans carry only route id, revision, upstream id, method, status and timings; never headers,
  URLs or tokens.
