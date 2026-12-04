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
| `ferrum run --kubernetes-secret <ns>/<name> [--kubernetes-status <ns>/<name>]` | Kubernetes mode (build feature `kubernetes`; see below). Excludes a config path |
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

## Kubernetes mode (v0.3, FR-16)

Built with `--features kubernetes` (the container image does). `ferrum run --kubernetes-secret
<ns>/<name>` is mutually exclusive with a config path; a build without the feature, a malformed
`<ns>/<name>`, or `--kubernetes-status` without pod identity exits **2**. The per-Gateway Secret is
written by `ferrum-controller` (contract: `docs/v0.3-kubernetes-design.md` section 4).

- Boot: GET the Secret (retry with backoff for up to 120 s, then exit 1), decode and verify size caps and
  digest, write `ferrum.json` and `assets/<id>` under `$FERRUM_K8S_RUN_DIR/rev-<n>/` (directory 0700, files
  0600), validate exactly like `ferrum run <config>` (relative paths resolve against that directory), start at
  the Secret's revision. A rejected boot config is reported (ACK `rejected`) and the process exits 1.
- Updates: a watch on the Secret. A new revision goes through the same preflight and install as SIGHUP and
  the admin API, so failure keeps the last good configuration. Revisions that are not newer, or whose digest
  equals the applied one, are ignored. If the Secret is deleted the process keeps serving. Watch loss
  resumes or re-lists automatically. The admin API is not available (a config with an `admin` section is
  rejected). Only the current and previous revision directories are kept.
- Listener changes cannot be applied live: the revision is rejected with reason `restart-required` and the
  controller rolls the pods.
- ACK/NACK: with `--kubernetes-status`, the pod merge-patches only its own key (`FERRUM_POD_NAME`) of that
  ConfigMap with an `AckRecord` (`applied`/`rejected`, `appliedRevision`, `desiredRevision`, `digest`,
  `listenerHash`, reason `invalid-config` | `asset-error` | `restart-required` | `internal`, message of at most
  512 bytes). Written on every apply or reject, re-sent every 30 s, and coalesced to at most one write per second.
- The standalone loader limit of 1 MiB for the decompressed config applies in this mode as well.

| Variable | Default | Purpose |
|---|---|---|
| `FERRUM_POD_NAME`, `FERRUM_POD_NAMESPACE`, `FERRUM_POD_UID` | required with `--kubernetes-status` | pod identity from the downward API |
| `FERRUM_K8S_RUN_DIR` | `/run/ferrum` | materialisation root (an in-memory emptyDir in the provisioned pods) |

The Kubernetes client uses the in-cluster service account; outside a cluster it falls back to `KUBECONFIG`
(used by the tests in `crates/ferrum-bin/tests/kubernetes.rs` and `crates/ferrum-k8s-provider/tests/`).

## Top level

`listeners`, `routes`, `upstreams`, `limits`, and the optional `admin` and `telemetry`
sections. Changing the listener set, a listener's `name`, `bind` or `protocol`, `limits.maxInFlight`
or `limits.maxConnections` needs a restart. Listener TLS material does not (see below).

## HTTPS listeners and certificates (FR-04)

An `https` listener takes `tls` with one of these shapes (both may be combined):

```yaml
tls:                                  # legacy single certificate, unchanged
  certFile: server-chain.pem
  keyFile: server-key.pem
```

```yaml
tls:
  strictSni: false                    # default false
  certificates:                       # up to 64 per listener (legacy pair included)
    - certFile: api-chain.pem         # PEM chain, leaf first; key unencrypted PEM
      keyFile: api-key.pem
      hosts: [api.example.com]        # optional; default: the leaf's SAN DNS names
    - certFile: wild-chain.pem
      keyFile: wild-key.pem           # hosts default to e.g. "*.example.com"
    - certFile: fallback-chain.pem
      keyFile: fallback-key.pem
      default: true                   # served without SNI or for an unmatched name
```

- **Default certificate**: the legacy `certFile`/`keyFile` pair if present; otherwise the entry
  with `default: true`; otherwise the first entry. `default: true` together with the legacy pair,
  or on more than one entry, is rejected. A default certificate may have no names.
- **Hosts**: when `hosts` is omitted they are the leaf's SAN DNS names (the CN is used only when
  there are no SAN DNS names). Explicit `hosts` must each be covered by a SAN (an exact SAN, or a
  `*.` SAN for exactly one label; `*.example.com` may only be listed if the SAN is
  `*.example.com`). A non-default certificate with no names is rejected.
- **Matching**: case-insensitive, one trailing dot ignored; an exact name beats a wildcard;
  `*.example.com` matches exactly one extra label (`a.example.com`, not `example.com` or
  `a.b.example.com`). The same name on two certificates of one listener is rejected.
- **Unmatched SNI / no SNI**: the default certificate is served. With `strictSni: true` an
  unmatched, present SNI name aborts the handshake (`unrecognized_name`); a client that sends no
  SNI still gets the default.
- **Validation** (`ferrum check`, startup, SIGHUP, admin): unparsable PEM, key that does not match
  the leaf, a leaf outside its validity period, files over 1 MiB, more than 64 certificates and
  duplicate names are rejected with a field path such as
  `listeners[0].tls.certificates[1].keyFile`. Each file is read once; the applied state is built
  from those validated bytes and never from a second open.
- **Hot swap**: certificate content rotated in place under the same path, added/removed
  certificates, changed `hosts` and `strictSni` are applied by SIGHUP and by the admin API
  (`PUT /v1/config`, rollback) without restarting listeners. The new TLS contexts are compiled
  before anything is published; if any part fails, both the previous routing snapshot and the
  previous certificates stay active (SIGHUP counts `reload_total{result="failure"}`; the admin API
  answers 422 before committing). Established connections keep their negotiated session, new
  handshakes use the new certificates. Certificate paths appear in admin config views; key
  material never does.
- **Rotation caveats**: certificate content is read from the configured paths at each apply, so a
  rollback re-applies the *current* file contents with the old configuration, not the old
  certificate bytes. TLS session tickets are keyed per listener at startup and are not rotated
  with certificates; a client holding a ticket may resume until it expires (restart to
  invalidate). Routing and certificates are published one after the other (writers are
  serialized), so a handshake in that instant may see new routes with the old certificate.
- **Metrics**: `tls_certificate_expiry_timestamp_seconds{listener}` (earliest leaf `notAfter` per
  HTTPS listener, Unix seconds) and `tls_certificate_reloads_total` (applied changes to a
  listener's served certificate set). No hostname labels.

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
