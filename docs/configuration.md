# Configuration reference

YAML, one document, `apiVersion: ferrum.io/v1alpha1`, camelCase keys, unknown fields rejected,
at most 1 MiB. Relative file paths in a config file resolve against that file's directory.
Errors carry field paths such as `routes[0].auth.jwt.algorithms[0]`.

> The documentation book has a curated key-by-key reference with defaults and limits:
> [docs/book/src/reference/configuration.md](book/src/reference/configuration.md). This file keeps the design notes and
> evidence links.

Examples: `config/examples/api-gateway.yaml` (every v0.2 field), `config/examples/grpc.yaml`
(gRPC and WebSocket), `standalone-http.yaml`, `standalone-https.yaml`, `docker-http.yaml`.

## CLI and exit codes

| Command | Behaviour |
|---|---|
| `ferrum check <config>` | schema and cross-reference validation; reads TLS files but no secrets; binds nothing |
| `ferrum check --deep <config>` | also what `run` checks before serving: JWKS files, HMAC secret and admin token files (size, `chmod 600`), admin mTLS material, the FR-19 `rateLimitBackend` CA and credential files (never connects to Redis) |
| `ferrum run <config>` | load, deep-check, recover persisted admin state if any, start; SIGHUP reloads; SIGTERM drains (closes admission, stops accepting, waits for admitted requests within `FERRUM_SHUTDOWN_GRACE_MS`); SIGINT closes admission and stops accepting without waiting |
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
| `FERRUM_UPSTREAM_POOL_SIZE` | 1024 | idle upstream connections kept per listener (1..65535); raised from Pingora's 128 to avoid connect/close churn and TIME_WAIT exhaustion at high connection counts (F-041) |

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

GRPCRoute (when `GRPCRoute` is in `controller.supportedFeatures`) is lowered by the controller to an internal
HTTPRoute keyed `<namespace>/grpcroute_<name>`; the `_` is not valid in a Kubernetes object name, so a user
HTTPRoute can neither collide with a lowered key nor be mistaken for one (a copied `ferrum.io/lowered-from`
annotation is ignored). Lowered routes force h2c to their backends. Unless the Service port says
`appProtocol: kubernetes.io/h2c`, the compiled upstream of a GRPCRoute backend is `<namespace>/<service>:<port>-h2c`,
separate from the HTTP/1.1 upstream `<namespace>/<service>:<port>` of an HTTPRoute with the same backendRef.

| Variable | Default | Purpose |
|---|---|---|
| `FERRUM_POD_NAME`, `FERRUM_POD_NAMESPACE`, `FERRUM_POD_UID` | required with `--kubernetes-status` | pod identity from the downward API |
| `FERRUM_K8S_RUN_DIR` | `/run/ferrum` | materialisation root (an in-memory emptyDir in the provisioned pods) |

The Kubernetes client uses the in-cluster service account; outside a cluster it falls back to `KUBECONFIG`
(used by the tests in `crates/ferrum-bin/tests/kubernetes.rs` and `crates/ferrum-k8s-provider/tests/`).

## Top level

`listeners`, `routes`, `upstreams`, `limits`, and the optional `admin`, `telemetry`, `tenancy`,
`rateLimitBackend` and `distributedRateLimits` ([FR-19](#distributed-rate-limits-fr-19)) sections. Changing the listener set, a listener's `name`, `bind`, `protocol`, `tenant` or `maxConnections`,
`limits.maxInFlight` or `limits.maxConnections` needs a restart (a reload that changes them is refused: the
per-listener admission caps are built once at startup). Listener TLS material does not (see below).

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
- **Rotation caveats**: certificate content is read from the configured paths at each apply; an admin
  rollback restores the exact certificate bytes that were validated for the target revision
  (`revalidate_retained`, checked by `tests/integration/tls_sni_smoke.py`), not the current file contents. TLS session tickets are keyed per listener at startup and are not rotated
  with certificates; a client holding a ticket may resume until it expires (restart to
  invalidate). Routing and certificates are published one after the other (writers are
  serialized), so a handshake in that instant may see new routes with the old certificate.
- **Metrics**: `tls_certificate_expiry_timestamp_seconds{listener}` (earliest leaf `notAfter` per
  HTTPS listener, Unix seconds) and `tls_certificate_reloads_total` (applied changes to a
  listener's served certificate set). No hostname labels.

## Routes

Request paths are normalized before routing and forwarded in that form: escapes of letters,
digits and `-._~` are decoded and other escapes get uppercase hex; `.`/`..` segments (also
encoded), `//`, `;`/`%3B` and (unless `limits.escapedSlashes: keep`) `%2F`/`%5C` get `400`.
Route `path`/`pathPrefix` values must be in that canonical form.

`id`, `listener`, `host`, `path` or `pathPrefix`, `upstream`, `timeoutMs` (default 30000; `0`
removes the end-to-end deadline and bounds each idle gap by 5 minutes instead, for Server-Sent
Events and long streams; not on tenant routes), plus optional policies applied in this order: JWT, rate limit, request header transforms
(then response header transforms on the way back).

- `auth.jwt` (FR-12): `issuers`, `audiences`, `algorithms` (RS/PS/ES/EdDSA/HS families; `none`
  is unrepresentable; HS* cannot be mixed with asymmetric and needs `hmacSecretFile`),
  `jwks` (`file` and/or https `url`, `refreshIntervalSecs` 300, `fetchTimeoutMs` 2000,
  `maxKeys` 32, `maxBytes` 262144), `clockSkewSecs` (60, max 300), `requiredClaims`,
  `tokenSource` (`header: authorization`, `prefix: Bearer`). `exp` is always required.
  401 for authenticity failures (with `WWW-Authenticate`), 403 for issuer/audience/claims.
  Routes with the same `jwks` block with a `url` only (and the same tenant) share one key store and refresher.
  On Kubernetes the controller writes this block from `--jwt-policy` (ADR-009).
- `rateLimit` (FR-13): `requestsPerSecond`, `burst`, `key: route|clientIp|header|jwtClaim` (+ `header`, or `claim` for
  `jwtClaim`, which needs `auth.jwt` on the route),
  `maxKeys` (10000, LRU-bounded). 429 with `Retry-After`.
- `headers.request|response`: `set`, `add`, `remove` (hop-by-hop, `host`, `content-length`
  are forbidden).
- `retry`: `maxExtraAttempts` 0 or 1 (0 disables retry). `budgetPercent` (1..=100) caps retries
  as a percentage of requests (a route without `retry` keeps 10%).
  Extended fields (Gateway API `HTTPRouteRetry`): `codes` (unique upstream status codes 400..=599, at most 32;
  setting it raises the `maxExtraAttempts` limit to 3) and `backoffMs` (1..=5000, delay before each retry).
  **Safety decision (FR-08):** `codes`, `maxExtraAttempts` and `backoffMs` only widen *when* a replayable
  request is retried. A request that is not replayable (POST/PATCH or any request with a body already sent
  upstream, a response already started, or an upgraded connection) is never retried, even if the status code
  is listed. Retries stay bounded by the route deadline (`timeoutMs`) and the per-request attempt cap.
  **Retry budget.** `budgetPercent` is a credit budget kept per upstream: every first attempt earns
  `budgetPercent` percent of the retries the route allows (`maxExtraAttempts`), a retry costs one whole retry, and
  at most 10 retries are banked. With one extra attempt it is simply "retries are at most `budgetPercent`% of
  requests"; with 3 attempts and 20% a sustained total outage costs at most 1.6 upstream requests per request
  (1 + 0.2 x 3), never 4. `minRetriesPerSecond` (0..=100, default 0 = none) is an optional floor so a low-traffic
  route can still retry: when the percentage credit is spent a retry may take a token of a per-upstream bucket that
  holds one second of the floor and refills continuously. There is one bucket per distinct floor value on the
  upstream (at most 100), so a route with a low floor can never shrink the guarantee of a route with a high floor,
  and a high floor never widens a low one; routes of the same upstream that ask for the same value share their
  bucket. Total retries are therefore bounded by
  `requests x budgetPercent% x maxExtraAttempts + banked 10 + the sum of the distinct minRetriesPerSecond values per second`
  per upstream. The credits and the buckets survive a reload that recompiles the upstream (a settings change); a
  process restart starts them fresh, which allows a one-off burst of at most one second of each floor (at most 100
  per distinct value). A retry whose backoff would not fit in the time the route deadline has left is refused
  before it spends any budget (it is neither retried nor counted as `allowed`). A
  route lowered from a Gateway API `HTTPRoute` retry rule (which has no budget of its own, finding 8) uses
  `budgetPercent: 20` and `minRetriesPerSecond: 50`; the floor is what lets the conformance tests
  (HTTPRouteRetryCodes, HTTPRouteRetryConnectionError, HTTPRouteBackendTimeout) retry two or three times per
  request in quick succession. Every decision is counted in `retry_budget_total{result="allowed|exhausted"}`.
  The retry backoff sleep holds the request's in-flight permit.
  Upstream connects that fail against an endpoint (before any retry decision) are counted in
  `upstream_connect_failures_total{kind="refused|timeout|unreachable|other"}` (closed label set, no endpoint or route
  label); a connect that fails on a local resource (descriptors, memory) is counted in `upstream_local_errors_total`
  instead and never here. A retried request that eventually succeeds still shows its failed attempts, which makes a dead
  endpoint visible even when clients only see 200.
- `backendTimeoutMs` (positive; must not exceed a non-zero `timeoutMs`; not with `redirect`): timeout of one
  attempt to a backend (Gateway API `timeouts.backendRequest`). `timeoutMs` keeps bounding the whole request.
  Limit: before response headers the attempt is cut exactly at the bound (504). After headers the bound is
  enforced per read of the upstream (read timeout equals the bound) and at the next body chunk, so a backend that
  drips bytes can exceed it by up to one read interval, and the cut is a connection reset (the status line was
  already sent), not a 504. On a WebSocket handshake it bounds the connect and a declined upgrade only; an open
  WebSocket is bounded by its idle gaps (`timeoutMs`).
- `mirrors[]` (at most 8; only with `upstream`/`backends`): `upstream` (must exist; tenant slices may use local or
  granted references) plus optional `percent` (0..=100) **or** `fraction` (`numerator` 0..=`denominator`, `denominator`
  1..=1000000, default 100); neither means every request. Mirror responses are discarded. Mirrors run on a shared
  pool of 64 in-flight copies per process and at most 8 in flight per tenant (charged to the tenant owning the
  primary route). A copy over any bound is dropped, never queued, and never delays, refuses or slows the primary.
  A copy of a **tenant** route also respects the tenant's budgets without consuming what primaries need: it is
  metered by a mirror bucket of its own sized at a quarter of the tenant `rate` (requests per second and burst, rounded down; the primaries' bucket
  is untouched, so the tenant's total is at most 125% of `rate`). A tenant with `rate` below 4 cannot be split
  into whole requests, so it admits one mirror candidate in four instead (again at most 25%). A copy takes
  one `maxInFlight` permit (held until the copy ends) only while at least half of `maxInFlight` stays free
  afterwards, so with `maxInFlight` 1 a tenant's routes are never mirrored; the rate token is taken after the
  permit, so a refused copy never spends one. Mirror copies do hold tenant `maxInFlight` permits while they run
  (at most 8 for 10 s each), so a hanging mirror backend raises that tenant's in-flight gauge and
  `tenant_budget` usage by up to 8 even with no primary load; the half-free rule keeps the primaries' headroom.
  The aggregate tenant pool is not charged.
  Metrics (fixed labels, no route or traffic-derived labels): `mirror_dispatched_total`,
  `mirror_dropped_total{reason=process_full|budget_slots|budget_rate|budget_in_flight|body_too_large|other}` and
  `mirror_failed_total{reason=connect|timeout|io|status_4xx|status_5xx|other}`; with tenancy on the same families
  exist as `tenant_mirror_*_total{tenant=...}` (bounded by the tenant label cap) and appear in the tenant's own
  `/metrics` view.
- `cors` (Gateway API `HTTPCORSFilter`): `allowOrigins` (1..=64; `*`, or `http(s)://host[:port]` where host is `*` or
  may start with a `*.` label, e.g. `https://*.example.com`), `allowMethods` (uppercase methods or a lone `*`),
  `allowHeaders` / `exposeHeaders` (header names or a lone `*`, at most 64), `maxAge` (seconds, 1..=86400, default 5),
  `allowCredentials` (bool, default false). **`allowOrigins: ["*"]` with `allowCredentials: true` reflects every
  request `Origin` with credentials allowed**; it is accepted on platform routes (Gateway API conformance requires
  it) but refused for tenant routes (`FeatureNotPermitted`, field `cors.allowCredentials`). Prefer explicit origins.
  A CORS preflight (`OPTIONS` with `Origin` and `Access-Control-Request-Method`) is answered by the gateway before the
  route's authentication and route-level rate limit (browsers send no credentials on a preflight); tenant
  admission and the tenant rate limit still apply, and the request never reaches the backend.
- gRPC matching needs no new field: use `path: /pkg.Service/Method` (exact) or `pathPrefix: /pkg.Service`, plus
  `headerMatches`; route to an upstream with `protocol: http2`. A method match without a service has no
  representation.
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
- gRPC: set `timeoutMs` for the longest call, or `0` for streams; `limits.maxBodyBytes` counts the total of
  request message bytes on a call. Retries never apply (POST, non-replayable).
- Plain listeners accept prior-knowledge h2c.
- **Not qualified / not claimed:** gRPC to an upstream over TLS (`tls: true` with
  `protocol: http2`, ALPN h2) has no test; gRPC-Web; HTTP/2 WebSockets (RFC 8441); h2 health
  probes against real gRPC health services.

## Multi-tenancy (v0.4)

Optional and additive: without a `tenancy` section nothing changes and any `tenant` field on a route, upstream,
listener certificate or admin identity is a validation error (`routes[0].tenant: tenant-owned objects require the
tenancy section`). Design: [v0.4-multitenancy-design.md](v0.4-multitenancy-design.md), decision
[ADR-007](adr/0007-multi-tenancy.md). Example: `config/examples/tenancy.yaml` and `tenancy-slice.yaml`.

**Shared process = logical isolation only.** Tenants share the process, its CPU, file descriptors, memory and TLS/HTTP
parsers. A parser bug, panic or resource exhaustion in the shared process can affect every tenant. Budgets bound the
ordinary cases; a dedicated Gateway (Kubernetes) or a dedicated process is the answer for hostile tenants.

### Platform policy: `tenancy`

| Field | Default | Meaning |
|---|---|---|
| `tenants[]` | required, 1..=256 | tenant definitions (below) |
| `grants[]` | none (max 1024) | `{owner: <tenant>\|platform, kind: upstream, name: <local id>\|*, to: <tenant>}`; platform-authored only; the only kind is `upstream` (certificates and secrets are never shareable); no self-grants |
| `platform.reserveInFlight` | 10% of `limits.maxInFlight`, min 1 | in-flight permits tenant traffic can never take; must be below `maxInFlight`, and each tenant `maxInFlight` must be at most `maxInFlight - reserve` |
| `platform.denyNetworks[]` | none | CIDRs always denied to tenants (no opt-out) |
| `platform.maxTenantRoutes` | none (and never more than fits `MAX_ROUTES`) | total tenant routes, counted in tenant id order then document order |
| `maxTenantLabels` | 64 (1..=256) | tenant label cap in metrics; overflow series is `_overflow` |
| `platformNamespaces[]` | none | Kubernetes only |

Tenant: `id` (1..=32 chars `[a-z0-9-]`, not `platform`, `system`, `ferrum`, `default`), `hosts[]` (required: exact name,
`*.suffix` or `*`; claims of different tenants must not overlap, and a platform route may not sit inside a claim),
`listeners[]` (platform listeners the tenant may attach routes and certificates to; a listener with `tenant: <id>` is
**dedicated** to that tenant: only that tenant's routes may attach, platform routes and other tenants may not, the
tenant must list it and no other tenant may; a tenant may own **several** dedicated listeners; optional per-listener
`maxConnections` (1..=`limits.maxConnections`, requires `tenant`, and at most the tenant's `budgets.maxConnections` when
that is set) caps the connections of **that listener**; both listener fields need `tenancy`), `gateways[]` (Kubernetes
`namespace/name`), `assetDir` (confinement root, default `<persistenceDir>/tenants/<id>`), `tokenFile` (per-tenant admin
bearer token, same rules as `admin.authTokenFile`; tokens must all differ), `budgets`, `destinations`.

#### Tenant-wide connection budget

`tenants[].budgets.maxConnections` (optional, 1..=`limits.maxConnections`, absent by default so nothing changes unless
set) is one budget counted across **all** of the tenant's dedicated listeners, at accept time, before TLS and routing.
It requires the tenant to own at least one dedicated listener (`listeners[].tenant`). Admission order per connection:
the listener's own `maxConnections`, then the tenant budget, then global `limits.maxConnections`; a refusal at one
level releases the permits of the earlier ones. Refused connections are closed at accept. Metrics (bounded by the
number of listeners and tenants): `tenant_listener_connections{listener,tenant}`, `tenant_listener_connection_limit`,
`tenant_listener_connections_accepted_total`, `..._rejected_cap_total`, `..._rejected_global_total` and, for tenants
with a budget, `tenant_connections{tenant}`, `tenant_connection_limit{tenant}`, `tenant_connections_rejected_total{tenant}`.
Listener caps and tenant budgets are built once at startup: a reload (SIGHUP or `PUT /v1/config`) that changes,
adds or removes one is refused as restart-required and the old caps stay in force.

**Shared listeners.** A connection on a shared (non-dedicated) listener cannot be attributed to a tenant before the
request is routed, so tenants are bounded there only by `maxInFlight`, `rate` and the global `limits.maxConnections`.
Consequently a tenant-wide `budgets.maxConnections` is only accepted for a tenant that owns at least one dedicated
listener; Kubernetes delegated tenants (`gateways[]` only, on shared listeners) have no tenant-wide connection bound.
Upgrade note: the Gateway API controller always emits `minRetriesPerSecond` on retry rules and `RetryPolicy` rejects
unknown fields, so a new controller must not push configuration to data-plane pods running an older image; roll
both from the same image tag (the Helm chart does).
A tenant that needs a connection bound uses a dedicated listener (or a dedicated process or Gateway).

### Delegated mode and composition

The platform configuration is edited by the platform only. Each tenant edits a **slice** (`apiVersion`, `routes`,
`upstreams`, `certificates`; no listeners, no `tenant` tags, no `dynamic` upstreams, no listener `scope`) with slice-local
ids. `compose` qualifies ids as `<tenant>/<id>`, rewrites references, tags objects with the owner and appends
certificates to the named https listeners (never as default) to produce one ordinary configuration.

* Strict on submit: a PUT or validate with any violation in the submitting tenant's slice is refused (422, the first 20
  violations are listed). Lenient on compose: a previously accepted slice that later becomes invalid (budget lowered,
  grant removed, asset deleted) only has the offending objects excluded, with a visible status; other tenants and the
  platform keep publishing. Only platform-level invalidity fails a publish.
* References: a bare id is the tenant's own object; `<tenant>/<id>` or `platform/<id>` needs a matching grant. Files
  (`caFile`, `jwks.file`, `hmacSecretFile`, certificate and key) are RELATIVE names resolved with symlink-safe
  confinement inside the tenant asset directory; the composed configuration carries the confined absolute paths and
  pins `assetDir` for every tenant.
* A composed or hand-written configuration with tagged objects is re-checked on every publish (`validate`): owner exists,
  listener permitted, host covered, upstream owned or granted, destinations allowed, budgets respected.

### Destination policy (SSRF)

`destinations.allowNetworks[]` (CIDRs, **empty = the tenant may not define any endpoint**), `allowPorts[]`
(`{from, to}`, default 80, 443 and 1024-65535), `allowDeniedNetworks[]` (explicit opt-out of the built-in deny list for
narrow CIDRs, at most /16 for IPv4 and /48 for IPv6), `jwksHosts[]` (exact DNS names `jwks.url` may use).

Verdict order: the built-in deny list (`0.0.0.0/8`, loopback, link-local including the cloud metadata addresses, carrier
NAT metadata `100.100.100.200`, `192.0.0.0/24`, multicast, reserved, `::`, `::1`, `fe80::/10`, `fc00::/7`, `ff00::/8`,
`2002::/16`, and IPv4-mapped and NAT64 forms, which are unwrapped and re-checked), then `platform.denyNetworks` and the
process's own listener and admin addresses (no opt-out), then `allowNetworks`, then the port rule. RFC 1918 ranges are
not built-in denied: a tenant reaches them only through an explicit `allowNetworks` entry. Checked at compose, at
publish, at connect time, for health probes and for JWKS fetches.

### Budgets

Per tenant (`budgets`, defaults): `maxRoutes` 100, `maxUpstreams` 20, `maxEndpoints` 200, `maxCertificates` 8,
`maxConfigBytes` 262144, `maxInFlight` 256 (429 when exceeded), `maxWebsocketConnections` 64 (0 forbids WebSocket
routes), `maxRateLimitKeys` 50000, `maxJwksUrls` 0 (0 forbids `jwks.url`), `maxTimeoutMs` 60000 (at least 30000, the
default route timeout), `maxWritesPerMinute` 30, `rate` (aggregate requests per second and burst, optional). Hard upper
limits are enforced when the platform configuration is validated. Counts are enforced at submit and compose (exclusion
reason `quotaExceeded`, document order); concurrency, WebSocket and rate budgets at the data plane after route matching.

Shared pools must not be oversubscribed: the sum of tenant `maxRoutes` must not exceed
`min(platform.maxTenantRoutes, 10000 - platform routes)`, the sum of `maxCertificates` of the tenants on one TLS listener plus
the listener's platform certificates must not exceed 64, and tenant `assetDir` values must not be equal or nested. A platform
configuration that violates this is rejected (422), so one tenant growing its slice can never evict another tenant's routes. With
the default `maxRoutes` of 100 this allows about 100 tenants; lower the budgets for larger fleets. `config:validate` spends the
same `maxWritesPerMinute` bucket as a write.

Known gaps: client connection caps are not attributable to a tenant before routing and are not per-tenant; traffic that
matches no route still consumes global permits; platform-provisioned asset directories are checked at publish
(time-of-check to time-of-use); recomposing costs CPU shared by all tenants (bounded by `maxWritesPerMinute`).

## Distributed rate limits (FR-19)

Optional and additive: one token bucket per **target**, shared by every process of a standalone fleet or every
data-plane pod of a Kubernetes Gateway, through one atomic Redis script call per eligible request. Without the two
top-level sections below nothing changes: no socket, no task, the same revision digest. Design:
[distributed-rate-limiting-design.md](distributed-rate-limiting-design.md), decision
[ADR-008](adr/0008-distributed-rate-limiting.md), operator guide
[docs/book/src/guide/distributed-rate-limiting.md](book/src/guide/distributed-rate-limiting.md), runbook
[docs/book/src/operations/distributed-rate-limiting.md](book/src/operations/distributed-rate-limiting.md), pilot
verdict [distributed-rate-limiting-pilot.md](distributed-rate-limiting-pilot.md).

```yaml
rateLimitBackend:                        # required when distributedRateLimits is non-empty
  realm: prod-eu1                        # Redis key prefix ferrum:rl:v1:<realm>: and ACL boundary
  endpoint: redis.internal.example:6380  # host:port of ONE Redis primary; TLS only
  serverName: redis.internal.example     # SNI and verified name; default the endpoint host
  caFile: /etc/ferrum/redis/ca.crt       # the ONLY trust anchors (the system store is not used)
  usernameFile: /etc/ferrum/redis/username
  passwordFile: /etc/ferrum/redis/password
distributedRateLimits:
  - id: orders                           # kind route (default): the listed routes share one bucket
    routes: [orders, orders-v2]
    requestsPerSecond: 100
    burst: 200
    generation: 1                        # raise it whenever requestsPerSecond or burst changes
    failureMode: closed                  # required: open | closed
  - id: acme-total                       # kind tenant: every route owned by tenant acme
    kind: tenant
    owner: acme
    requestsPerSecond: 1000
    burst: 2000
    generation: 1
    failureMode: open
```

`rateLimitBackend`:

| Field | Default | Rule |
|---|---|---|
| `realm` | required | 1..=32 of `[a-z0-9-]`, alphanumeric at both ends. Keys are `ferrum:rl:v1:<realm>:<32 hex>`; one realm (and one ACL user) per environment at least |
| `gateway` | `standalone` | DNS label or `<namespace>/<name>`. Written by the Kubernetes translator; leave it out in standalone files. Part of the bucket identity |
| `endpoint` | required | `host:port`, no scheme and no credentials, port 1..=65535 |
| `serverName` | host of `endpoint` | DNS name; required when `endpoint` is an IP address |
| `caFile` | required | PEM, 1..=16 certificates, at most 64 KiB |
| `usernameFile` | required | 1..=128 visible ASCII bytes after removing one trailing newline |
| `passwordFile` | required | 32..=4096 bytes after removing one trailing newline, no control characters; mode must not grant write or execute to the group or anything to others (`mode & 0o037 == 0`: 0600, 0640 and 0440 pass, 0644 fails; checked on a symlink's target) |
| `timeoutMs` | 50 | 1..=1000. Whole budget of one check: waiting for a connection, sending, reading the reply. Clipped to the route's remaining deadline |
| `connectTimeoutMs` | 1000 | 100..=10000, per connection attempt (TCP, TLS, `AUTH`) |
| `maxConnections` | 8 | 1..=64 sockets per process, one command in flight each; at most 32 waiters per connection |
| `tenantSharePercent` | 50 | 1..=100: share of connections and waiters one tenant owner may hold |
| `platformReservePercent` | 25 | 0..=90: share kept for platform-owned checks while tenants saturate |
| `breaker.failures`, `breaker.openMs` | 5, 5000 | 1..=100 consecutive failures open the process-wide breaker for 100..=60000 ms |

`distributedRateLimits[]` (at most 1024 entries):

| Field | Default | Rule |
|---|---|---|
| `id` | required | 1..=253 of `[A-Za-z0-9._/-]`, no leading or trailing `/`; unique per owner (the same `id` under two owners is two buckets). On a Kubernetes backend (`gateway: <ns>/<name>`) it must be a translator id (below) |
| `kind` | `route` | `route` or `tenant` |
| `owner` | platform | a tenant declared in `tenancy.tenants`; required for `kind: tenant`; the literal `platform` is refused (leave the field out) |
| `routes` | — | `kind: route` only: 1..=10000 existing route ids, no duplicates, no `redirect` routes, each owned by `owner` (a tenant route by its composed id `<tenant>/<id>`); forbidden for `kind: tenant` |
| `requestsPerSecond`, `burst` | required | 1..=1000000 each |
| `generation` | required | 1..=4294967295 |
| `failureMode` | required | `open` (continue to the upstream when the store cannot answer) or `closed` (503); no default |

Validation (one validator for `ferrum check`, boot, SIGHUP, the admin API and the Kubernetes data plane; errors name
the field path only, for example `distributedRateLimits[1].routes[0]: owner mismatch`):

- `distributedRateLimits` needs `rateLimitBackend`; a backend without entries is valid and starts nothing.
- A route may be covered by **at most one** entry (listed twice, or listed by a route entry while its owner also has
  a `kind: tenant` entry: `route covered by more than one distributed limit`), so a request makes at most one check.
- A tenant has at most one `kind: tenant` entry; `kind: tenant` needs the `tenancy` section.
- `ferrum check` validates fields and never connects to Redis; `ferrum check --deep` also reads and checks the CA,
  username and password files. Boot, SIGHUP and every admin apply read them too.
- **Generation guard** (every reload and admin apply against the active configuration): for the same identity
  (realm, gateway, owner, kind, id) a generation may never decrease, and a change of `requestsPerSecond` or `burst`
  needs a higher generation (`requestsPerSecond or burst changed: generation must be higher than N`). A `failureMode`
  change needs none. A refused candidate leaves the last good configuration serving. Boot has no active configuration;
  there the Redis script's own `stale`/`conflict` rules are the fence.

**Platform-authored only.** `Route`, `Tenant` and `TenantSlice` gain nothing, so a tenant cannot write, select or
reference a distributed limit; a slice that contains either section is refused at submit (422). Platform entries
attach to tenant routes by their composed ids (`acme/orders`). In delegated mode the platform document is validated
with those references deferred, and the composition **prunes** references to tenant routes that are not served (yet):
an entry on a route the tenant has not published binds nothing until the tenant publishes it, and an entry whose
references are all pruned is left out of the served configuration (it stays in the platform base). `ferrum check`
binds what the base itself binds. See the runbook's known limitations for the consequence on a platform rollback.

**Kubernetes.** The controller writes both sections from the platform policy file (`--rate-limit-policy`, Helm
`distributedRateLimit`), never from a route or tenant object: `gateway: <namespace>/<name>` of the Gateway, the backend
files under `/etc/ferrum/ratelimit-backend/`, and one entry per target with the id
`<policy>/<httproute|grpcroute>/<namespace>/<name>` (all compiled routes expanded from that object on that Gateway) or
`<policy>/tenant`. See [docs/book/src/kubernetes/distributed-rate-limiting.md](book/src/kubernetes/distributed-rate-limiting.md).

**Request path.** After every local phase (admission, route match, tenant budgets, CORS preflight, JWT, FR-13
`rateLimit`, redirects, backend pick) and before mirrors: exactly one check per eligible primary request, none for
early exits, retries, mirror copies or stream frames (a WebSocket upgrade and a gRPC call are one check each).
Response precedence **429** (denied, `Retry-After` from the store) > **504** (route deadline) > **503**
(`failureMode: closed` and the store could not decide, `Retry-After: 1`, or the rest of the breaker's open period) >
continue. Every distributed 429 and 503 closes the client connection. The access log carries
`rate_limit_distributed` (outcome) and `rate_limit_distributed_reason`; metrics in
[docs/book/src/reference/metrics.md](book/src/reference/metrics.md#distributed-rate-limits-fr-19).

**State lives in Redis only.** A reload never resets a bucket. A Redis restart without persistence, a `FLUSHALL` or a
deleted key gives every target a fresh, full bucket (up to `burst` extra requests per target). Removing an entry stops
its checks at once; its key expires after it would have refilled (at most `burst / requestsPerSecond + 1` s).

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
