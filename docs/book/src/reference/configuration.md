# Configuration reference

This page lists every key of the standalone YAML configuration, with its type, default and validation limit. Use it when you write or review a config file. For a guided introduction read [Configuration overview](../guide/configuration.md) first.

The tables are written from the schema in `crates/ferrum-config` and `crates/ferrum-model`. Long-form behaviour notes (retry budget arithmetic, mirror budgets, tenant slices, the Kubernetes-mode contract) live in [`docs/configuration.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/configuration.md), which is maintained next to the code. This page does not copy it, so the two cannot drift.

## File format and rules

- One YAML document, `apiVersion: ferrum.io/v1alpha1`, camelCase keys, at most 1 MiB.
- Unknown keys, duplicate keys, YAML merge keys (`<<`) and a second document are rejected.
- Relative file paths (certificates, keys, JWKS, secrets) resolve against the directory of the config file. Files uploaded through the admin API resolve against the process working directory, so use absolute paths there.
- Errors carry a field path, for example `routes[0].auth.jwt.algorithms[0]: duplicate algorithm`.
- Validate a file without starting the gateway: `ferrum check config.yaml` (add `--deep` to read secrets). See [Command line](cli.md).

Examples you can start from, all in [`config/examples/`](https://github.com/aupv9/ferrum-gateway/tree/main/config/examples): `standalone-http.yaml`, `standalone-https.yaml`, `api-gateway.yaml` (JWT, rate limit, headers, retry, circuit breaker, admin, OTLP), `grpc.yaml`, `tenancy.yaml`.

### What a reload can change

SIGHUP and the [admin API](admin-api.md) apply a new config without dropping listeners. These changes are refused on reload (the old config stays active) and need a restart:

- the set of listeners, or a listener's `name`, `bind`, `protocol`, `tenant` or `maxConnections`;
- `limits.maxInFlight` and `limits.maxConnections`;
- the `admin` section.

Certificate content, `hosts` and `strictSni` of a listener, routes, upstreams and the other limits are applied live.

## Top level

| Key | Type | Default | Description |
|---|---|---|---|
| `apiVersion` | string | required | Must be `ferrum.io/v1alpha1`. |
| `listeners` | list | required | At least one [listener](#listeners). |
| `routes` | list | required | At most 10,000 [routes](#routes). May be empty. |
| `upstreams` | list | required | [Upstreams](#upstreams). May be empty. |
| `limits` | map | see [limits](#limits) | Request and connection limits. |
| `admin` | map | absent (admin API off) | [Admin API](#admin). |
| `telemetry` | map | absent | [Trace export](#telemetryotel). |
| `tenancy` | map | absent | [Delegated multi-tenancy](#tenancy). |
| `rateLimitBackend` | map | absent | [Redis backend of distributed rate limits](#ratelimitbackend). Required when `distributedRateLimits` is not empty. |
| `distributedRateLimits` | list | empty | At most 1024 [distributed rate limits](#distributedratelimits) shared by every process. |

## Listeners

```yaml
listeners:
  - name: public
    bind: '0.0.0.0:8080'
    protocol: http
```

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | required | Unique identifier without whitespace. Routes refer to it. Metrics use it as the `listener` label. |
| `bind` | `ip:port` | required | Port must not be 0. Two listeners cannot share a bind. |
| `protocol` | `http` or `https` | required | `http` also accepts prior-knowledge HTTP/2 (h2c). `https` negotiates h2 or http/1.1 by ALPN. |
| `tls` | map | none | Required for `https`, rejected for `http`. |
| `tenant` | string | none | Dedicates the listener to one tenant (needs `tenancy`). |
| `maxConnections` | int | none | Connection cap of a dedicated listener. Needs `tenant`. Range 1 to `limits.maxConnections`. |

### `listeners[].tls`

Give either the legacy pair `certFile` and `keyFile`, or a `certificates` list, or both. At most 64 certificates per listener, including the legacy pair.

| Key | Type | Default | Description |
|---|---|---|---|
| `certFile` | path | none | PEM chain, leaf first. Needs `keyFile`. With the legacy pair present it is the default certificate. |
| `keyFile` | path | none | Unencrypted PEM private key. Needs `certFile`. |
| `certificates` | list | none | Extra certificates selected by SNI. |
| `strictSni` | bool | `false` | Abort the handshake when the client sends an SNI name no certificate serves. A client that sends no SNI still gets the default certificate. |

Each `certificates[]` entry:

| Key | Type | Default | Description |
|---|---|---|---|
| `certFile`, `keyFile` | path | required | PEM chain and key. Files over 1 MiB are rejected. The key must match the leaf, and the leaf must be inside its validity period. |
| `hosts` | list of names | the leaf's SAN DNS names | Explicit names must each be covered by a SAN. At most 256 per certificate. A wildcard `*.example.com` matches exactly one label. |
| `default` | bool | `false` | Serve this certificate without SNI or for an unmatched name. Not allowed together with the legacy pair, or on more than one entry. Without any marker the first entry is the default. |

The same name on two certificates of one listener is rejected. Details and rotation caveats: [Listeners and TLS](../guide/tls.md).

## Routes

A route has a match (`host`, `path` or `pathPrefix`, plus optional `method`, `headerMatches`, `queryMatches`) and exactly one action (`upstream`, `backends` or `redirect`).

| Key | Type | Default | Description |
|---|---|---|---|
| `id` | string | required | Unique identifier without whitespace. |
| `listener` | string | required | Name of an existing listener. |
| `host` | string | required | Exact DNS name, IP address, bracketed IPv6, `*.suffix` or `*`. |
| `path` | string | none | Exact path. Set exactly one of `path` and `pathPrefix`. |
| `pathPrefix` | string | none | Segment prefix. Paths must start with `/` and be canonical: no `.`/`..` or empty segments, no `;`, no `%2F`/`%5C`, no escaped letters, digits or `-._~`, and uppercase hex in other escapes. Requests are normalized to the same form before matching. |
| `method` | string | any | Uppercase method: GET, HEAD, POST, PUT, DELETE, CONNECT, OPTIONS, TRACE or PATCH. |
| `headerMatches` | list of `{name, value}` | none | Exact matches, at most 16, names case-insensitive and unique. |
| `queryMatches` | list of `{name, value}` | none | Exact matches, at most 16, names case-sensitive and unique. |
| `scope` | string | none | Listener-isolation hostname (used by the Gateway API controller). Either every route of a listener has a scope or none does. |
| `order` | int | none | Final tie-break, lower wins. |
| `label` | string | the `id` | Value of the `route` label in metrics and the access log. 1 to 253 characters, no control characters. |
| `upstream` | string | none | Id of an existing upstream. |
| `backends` | list | none | Weighted backends, at most 64. See below. |
| `redirect` | map | none | Answer with a redirect. See below. |
| `rewrite` | map | none | Rewrite host or path before forwarding. Not with `redirect`. |
| `timeoutMs` | int | 30000 | Deadline for the whole request, measured from its start. `0` removes it: each idle gap (no bytes either way) is bounded by 5 minutes instead, for Server-Sent Events and long streams. Not `0` on tenant routes. |
| `backendTimeoutMs` | int | none | Deadline of one attempt to a backend. Positive, not above a non-zero `timeoutMs`, not with `redirect`. |
| `websocket` | bool | `false` | Allow WebSocket upgrades on this route. |
| `auth.jwt` | map | none | [JWT verification](#routesauthjwt). |
| `rateLimit` | map | none | [Rate limit](#routesratelimit). |
| `headers` | map | none | [Header transforms](#routesheaders). |
| `retry` | map | built-in defaults | [Retry policy](#routesretry). |
| `mirrors` | list | none | [Request mirroring](#routesmirrors), at most 8. |
| `cors` | map | none | [CORS policy](#routescors). |
| `tenant` | string | none | Owner tag set by the composer. Tenants never write it. |

Policies run in this order: JWT, rate limit, request header transforms, then response header transforms on the way back.

### `routes[].backends[]`

| Key | Type | Default | Description |
|---|---|---|---|
| `upstream` | string | none | Existing upstream id. A backend without it answers 500 when selected. |
| `weight` | int | 1 | 0 to 1,000,000. At least one backend needs a positive weight. |
| `headers` | map | none | `set`, `add` and `remove` rules applied to the request when this backend is chosen. |

### `routes[].redirect`

| Key | Type | Default | Description |
|---|---|---|---|
| `scheme` | `http` or `https` | keep | New scheme. |
| `hostname` | string | keep | New DNS hostname. |
| `port` | int | keep | Non-zero port. |
| `path` | map | keep | `type` is `replaceFullPath` or `replacePrefixMatch` (the latter needs a `pathPrefix` route), plus `value`. |
| `statusCode` | int | 302 | One of 301, 302, 303, 307, 308. |

### `routes[].rewrite`

`hostname` (DNS name) and `path` (same shape as the redirect `path`). Set at least one.

### `routes[].auth.jwt`

`exp` is always required. Authenticity failures answer 401 with `WWW-Authenticate`; issuer, audience and claim failures answer 403.

| Key | Type | Default | Description |
|---|---|---|---|
| `issuers` | list | required | 1 to 16 entries, each 1 to 256 characters without whitespace. |
| `audiences` | list | required | Same limits. |
| `algorithms` | list | required | Any of RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, EdDSA, HS256, HS384, HS512. `none` cannot be written. HS* cannot be mixed with asymmetric algorithms. |
| `jwks` | map | none | Required with asymmetric algorithms, rejected with HS*. |
| `hmacSecretFile` | path | none | Required with HS* algorithms, rejected otherwise. 32 to 4096 bytes, `chmod 600`. Read at startup and on every reload, so a file replaced in place takes effect on `SIGHUP`. |
| `clockSkewSecs` | int | 60 | 0 to 300. |
| `requiredClaims` | list | none | Claims that must be present besides `exp`. At most 16, each up to 64 characters. |
| `tokenSource.header` | string | `authorization` | Header carrying the token. |
| `tokenSource.prefix` | string | `Bearer` | Scheme prefix, up to 32 characters. Empty means the whole value is the token. |
| `preAuthRateLimit` | map | none | Per-client-IP limit applied before signature verification, to bound CPU spent on unauthenticated requests. Keys: `requestsPerSecond` (1 to 1,000,000), `burst` (1 to 10,000,000), `maxKeys` (default 10,000, 1 to 1,000,000). |

`jwks`:

| Key | Type | Default | Description |
|---|---|---|---|
| `file` | path | none | Local JWKS file. Set `file`, `url` or both. |
| `url` | string | none | `https://` URL, up to 2048 characters. Only the gateway fetches it. |
| `refreshIntervalSecs` | int | 300 | 10 to 86,400. |
| `fetchTimeoutMs` | int | 2000 | 1 to 30,000. |
| `maxKeys` | int | 32 | 1 to 256. |
| `maxBytes` | int | 262144 | 1,024 to 1,048,576. |
| `maxKeyAgeSecs` | int | none | 60 to 2,592,000 and at least `refreshIntervalSecs`. Keys older than this since the last successful load are no longer trusted. |

### `routes[].rateLimit`

| Key | Type | Default | Description |
|---|---|---|---|
| `requestsPerSecond` | int | required | 1 to 1,000,000. |
| `burst` | int | required | 1 to 10,000,000. |
| `key` | `route`, `clientIp`, `header`, `jwtClaim` | `route` | What gets its own bucket. `header` is attacker-selectable unless a trusted proxy sets it. |
| `header` | string | none | Required with `key: header`, forbidden otherwise. |
| `claim` | string | none | Required with `key: jwtClaim` (the route needs `auth.jwt`), forbidden otherwise. Up to 64 characters. Requests without the claim share one bucket. |
| `maxKeys` | int | 10000 | 1 to 1,000,000. Least recently used keys are evicted beyond it. |

Over the limit the gateway answers 429 with `Retry-After`.

### `routes[].headers`

`request` and `response`, each with `set` (replace), `add` (append) and `remove` (names). At most 32 entries per list, names up to 128 bytes, values up to 4096 bytes. A name cannot appear twice in `set`. Hop-by-hop headers, `host` and `content-length` are forbidden.

### `routes[].retry`

A route without a `retry` block uses the built-in defaults (a 10% retry budget). The defaults below apply to keys you omit inside a `retry` block.

| Key | Type | Default | Description |
|---|---|---|---|
| `maxExtraAttempts` | int | 1 | 0 disables retry. Maximum 1, or 3 when `codes` is set. |
| `budgetPercent` | int | 20 | 1 to 100. Retries as a percentage of requests, kept per upstream. |
| `minRetriesPerSecond` | int | 0 | 0 to 100. A floor so low-traffic routes can still retry. |
| `codes` | list of int | none | Upstream status codes 400 to 599 that trigger a retry, unique, at most 32. |
| `backoffMs` | int | none | 1 to 5000. Delay before each retry. |

Only replayable requests are retried; a POST or a request whose body was already sent is never retried. See [Health checks, retries and circuit breaking](../guide/resilience.md).

### `routes[].mirrors[]`

| Key | Type | Default | Description |
|---|---|---|---|
| `upstream` | string | required | Existing upstream. Mirror responses are discarded. |
| `percent` | int | none | 0 to 100. Exclusive with `fraction`. |
| `fraction` | map | none | `numerator` (0 to `denominator`) and `denominator` (1 to 1,000,000, default 100). |

Neither `percent` nor `fraction` means every request. Mirrors need `upstream` or `backends`.

### `routes[].cors`

| Key | Type | Default | Description |
|---|---|---|---|
| `allowOrigins` | list | required | 1 to 64 entries: `*`, or `http(s)://host[:port]` where host is `*` or starts with a `*.` label. |
| `allowMethods` | list | none | Uppercase methods (at most 9) or a lone `*`. |
| `allowHeaders`, `exposeHeaders` | list | none | Header names (at most 64) or a lone `*`. |
| `maxAge` | int | 5 | Seconds, 1 to 86,400. |
| `allowCredentials` | bool | `false` | `allowOrigins: ['*']` with `allowCredentials: true` reflects every origin; tenant routes may not use it. |

A preflight is answered by the gateway before authentication and the route rate limit.

### Example

This file (checked with `ferrum check`) combines weighted backends, a rewrite, extended retry, a mirror, a redirect, CORS and a claim-keyed rate limit.

```yaml
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: public
    bind: '0.0.0.0:8080'
    protocol: http
routes:
  - id: checkout
    listener: public
    host: shop.example.com
    pathPrefix: /checkout
    method: POST
    headerMatches:
      - name: x-tenant
        value: acme
    backends:
      - upstream: shop-v1
        weight: 9
      - upstream: shop-v2
        weight: 1
    rewrite:
      path:
        type: replacePrefixMatch
        value: /v2/checkout
    timeoutMs: 20000
    backendTimeoutMs: 5000
    retry:
      maxExtraAttempts: 2
      budgetPercent: 20
      minRetriesPerSecond: 5
      codes: [502, 503]
      backoffMs: 50
    mirrors:
      - upstream: shop-v2
        percent: 10
  - id: http-to-https
    listener: public
    host: shop.example.com
    pathPrefix: /
    order: 100
    redirect:
      scheme: https
      statusCode: 301
  - id: public-api
    listener: public
    host: api.example.com
    pathPrefix: /v1
    upstream: shop-v1
    cors:
      allowOrigins: ['https://app.example.com', 'https://*.example.org']
      allowMethods: [GET, POST]
      allowHeaders: [content-type, authorization]
      exposeHeaders: [x-request-id]
      maxAge: 600
    auth:
      jwt:
        issuers: ['https://issuer.example.com/']
        audiences: ['shop']
        algorithms: [HS256]
        hmacSecretFile: /etc/ferrum/jwt-hmac.key
        preAuthRateLimit:
          requestsPerSecond: 50
          burst: 100
    rateLimit:
      requestsPerSecond: 20
      burst: 40
      key: jwtClaim
      claim: sub
upstreams:
  - id: shop-v1
    endpoints:
      - address: '10.0.0.10:8443'
        weight: 1
    tls: true
    tlsName: shop.internal.example.com
  - id: shop-v2
    endpoints:
      - address: '10.0.0.20:8080'
        weight: 1
    protocol: http2
```

## Upstreams

| Key | Type | Default | Description |
|---|---|---|---|
| `id` | string | required | Unique identifier without whitespace. |
| `endpoints` | list | required | `{address, weight}`. At least one unless `dynamic: true`. Addresses are IP and non-zero port (no DNS names), unique per upstream. `weight` is a required positive integer. |
| `tls` | bool | `false` | Use TLS to the endpoints. Certificates and hostnames are always verified. |
| `tlsName` | string | none | Required with `tls: true`: the DNS name that the endpoint certificate must match. Rejected without `tls`. |
| `caFile` | path | none | PEM CA bundle (up to 1 MiB) used to verify the endpoint certificates. Needs `tls: true`. |
| `protocol` | `http1` or `http2` | `http1` | `http2` is h2 over TLS (ALPN) or prior-knowledge h2c. Needed for gRPC. |
| `loadBalancing` | `weightedRoundRobin` or `leastActiveRequests` | `weightedRoundRobin` | Endpoint selection. |
| `healthCheck` | map | none (no active checks) | Active HTTP probe. |
| `circuitBreaker` | map | none (disabled) | Per-endpoint breaker. |
| `dynamic` | bool | `false` | Endpoints come from a controller. An empty `endpoints` list is then valid and answers 503. |
| `tenant` | string | none | Owner tag set by the composer. |

`healthCheck` (every key required, all positive):

| Key | Description |
|---|---|
| `path` | Probe path, starts with `/`. |
| `intervalMs` | Time between probes. |
| `timeoutMs` | Per-probe timeout. Must not exceed `intervalMs`. |
| `unhealthyThreshold` | Consecutive failures that mark an endpoint unhealthy. |
| `healthyThreshold` | Consecutive successes that mark it healthy again. |

`circuitBreaker`:

| Key | Type | Default | Description |
|---|---|---|---|
| `failureThreshold` | int | required | Consecutive failures that open the circuit. 1 to 1,000. |
| `openDurationMs` | int | required | Time open before probing. 100 to 3,600,000. |
| `halfOpenMaxProbes` | int | 1 | Concurrent probes while half-open. 1 to 100. |

When every circuit of an upstream is open the gateway answers 503.

## Limits

| Key | Type | Default | Description |
|---|---|---|---|
| `limits.maxHeaderBytes` | int | 32768 | Maximum request header size. Positive. |
| `limits.maxBodyBytes` | int | 10485760 | Maximum request body size (10 MiB). Positive. For gRPC it counts all request message bytes on a call. |
| `limits.maxInFlight` | int | 10000 | Concurrent admitted requests per process. Beyond it requests get 503. Restart to change. |
| `limits.maxConnections` | int | 10000 | Concurrent client connections per process. Further connections are closed at accept. Restart to change. |
| `limits.escapedSlashes` | `reject` or `keep` | `reject` | Request paths with `%2F` or `%5C`. `reject` answers `400`. `keep` forwards them encoded inside one segment, for APIs such as `group%2Fproject`; use it only when every backend keeps them encoded. Dot segments, `//` and `;` are rejected either way. |

`maxInFlight` and `maxConnections` must be at least 1 (the upper bound, one eighth of the largest `usize`, is far above any usable value). Connection timeouts are not config keys; they are [environment variables](environment.md).

## admin

Omit the section to disable the admin API. Endpoints: [Admin API reference](admin-api.md).

| Key | Type | Default | Description |
|---|---|---|---|
| `bind` | `ip:port` | none | Set exactly one of `bind` and `unixSocket`. A non-loopback bind requires `mtls`. |
| `unixSocket` | absolute path | none | Socket created with mode 0600. Not with `mtls`. |
| `authTokenFile` | path | required | Bearer token file, 32 to 4096 bytes, not group or world accessible. |
| `persistenceDir` | path | none | Last-known-good state and `audit.jsonl`. Required when `tenancy` is set. |
| `historySize` | int | 20 | Revisions kept for rollback, 1 to 1000. |
| `maxBodyBytes` | int | 1048576 | Upload cap, 1 to 16,777,216. |
| `mtls.certFile`, `mtls.keyFile` | path | required with `mtls` | Server certificate and key of the admin listener. |
| `mtls.clientCaFile` | path | required with `mtls` | CA that signs accepted client certificates. |
| `mtls.identities` | list | required with `mtls` | At most 64 entries `{subject, role, tenant}`. `subject` is matched exactly against SAN entries, then the common name. `role` is `write` or `readOnly`. `tenant` needs `tenancy`. A valid certificate without an entry gets 403. |

A config with an `admin` section is rejected in Kubernetes mode.

## telemetry.otel

OTLP/HTTP JSON trace export. Spans never carry headers, URLs or tokens.

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `false` | Turn export on. |
| `endpoint` | string | required | `http://` or `https://` collector base URL. `/v1/traces` is appended. No userinfo, query or fragment. |
| `samplingRatio` | number | 0.01 | 0 to 1. A valid incoming `traceparent` keeps its trace id; the client's sampled flag does not force sampling. |
| `queueSize` | int | 2048 | 1 to 65,536. A full queue drops spans and never blocks requests. |
| `timeoutMs` | int | 3000 | 1 to 60,000. |

## tenancy

Delegated multi-tenancy is optional. Without the section any `tenant` field is a validation error. The table lists the platform keys; per-tenant budgets, grants and the destination (SSRF) policy are in [Multi-tenancy](../guide/multi-tenancy.md) and in the [full reference](https://github.com/aupv9/ferrum-gateway/blob/main/docs/configuration.md#multi-tenancy-v04).

| Key | Type | Default | Description |
|---|---|---|---|
| `tenants` | list | required | 1 to 256 tenants: `id`, `hosts`, `listeners`, `gateways`, `assetDir`, `tokenFile`, `budgets`, `destinations`. |
| `grants` | list | none | At most 1024 `{owner, kind: upstream, name, to}` entries, platform-authored. |
| `platform.reserveInFlight` | int | 10% of `maxInFlight`, minimum 1 | Permits tenant traffic can never take. Must be below `maxInFlight`. |
| `platform.denyNetworks` | list of CIDR | none | Always denied to tenants. |
| `platform.maxTenantRoutes` | int | none | Total tenant routes. |
| `maxTenantLabels` | int | 64 | 1 to 256. Cap on tenant label values in metrics. |
| `platformNamespaces` | list | none | Kubernetes only. |

## rateLimitBackend

The Redis primary that holds the buckets of [distributed rate limits](../guide/distributed-rate-limiting.md). Platform-authored only; a tenant slice cannot contain it. Without `distributedRateLimits` entries it is valid and starts nothing. A reload that changes any key, or the contents of the three files, starts a new client and retires the old one; bucket state in Redis is kept.

| Key | Type | Default | Description |
|---|---|---|---|
| `realm` | string | required | 1 to 32 characters of `[a-z0-9-]`, alphanumeric at both ends. Keys are `ferrum:rl:v1:<realm>:<hash>`; use it as the ACL key pattern. |
| `gateway` | string | `standalone` | A DNS label or `<namespace>/<name>`. Part of every bucket's identity. Set by the Kubernetes controller; leave it out in standalone files. |
| `endpoint` | `host:port` | required | One Redis primary. No scheme, no credentials. TLS only. |
| `serverName` | string | the endpoint host | Name sent as SNI and verified in the server certificate. Required when `endpoint` is an IP address. |
| `caFile` | path | required | PEM file with 1 to 16 CA certificates, at most 64 KiB. The only trust anchors; the system store is not used. |
| `usernameFile` | path | required | ACL username, 1 to 128 visible ASCII characters (one trailing newline is ignored). |
| `passwordFile` | path | required | 32 to 4096 bytes, no control characters (one trailing newline is ignored). Must not be writable by the group or accessible by others: 0600, 0640 and 0440 pass. |
| `timeoutMs` | int | 50 | 1 to 1,000. Whole budget of one check (waiting for a connection, sending, reading), clipped to the route's remaining deadline. |
| `connectTimeoutMs` | int | 1000 | 100 to 10,000, per connection attempt (TCP, TLS and `AUTH`). |
| `maxConnections` | int | 8 | 1 to 64 connections per process, one command in flight each. At most 32 waiters per connection; beyond that a check fails as `busy`. |
| `tenantSharePercent` | int | 50 | 1 to 100. Share of connections and waiters one tenant may hold. |
| `platformReservePercent` | int | 25 | 0 to 90. Share kept for platform-owned checks. |
| `breaker.failures` | int | 5 | 1 to 100 consecutive failures open the breaker. |
| `breaker.openMs` | int | 5000 | 100 to 60,000. How long the breaker stays open before one probe. |

`ferrum check` validates these keys; `ferrum check --deep`, boot and every reload also read the three files. `ferrum check` never connects to Redis, and a running gateway starts its Redis client only when at least one entry exists.

## distributedRateLimits

Each entry is one shared token bucket. Platform-authored only.

| Key | Type | Default | Description |
|---|---|---|---|
| `id` | string | required | 1 to 253 characters of `[A-Za-z0-9._/-]`, no leading or trailing `/`. Unique per owner; the same `id` for two owners is two buckets. On a Kubernetes backend the controller writes `<policy>/<httproute\|grpcroute>/<namespace>/<name>` or `<policy>/tenant`. |
| `kind` | `route` or `tenant` | `route` | `route`: the listed routes share one bucket. `tenant`: every route of `owner` shares one bucket. |
| `owner` | string | platform | A tenant id from `tenancy.tenants`. Required for `kind: tenant`. The literal `platform` is refused; leave the key out. |
| `routes` | list of route ids | none | `kind: route` only: 1 to 10,000 existing route ids, no duplicates, no `redirect` routes, each owned by `owner` (tenant routes by their composed id, for example `acme/orders`). Forbidden for `kind: tenant`. |
| `requestsPerSecond` | int | required | 1 to 1,000,000. |
| `burst` | int | required | 1 to 1,000,000. |
| `generation` | int | required | 1 to 4,294,967,295. Raise it whenever `requestsPerSecond` or `burst` changes; never lower it. |
| `failureMode` | `open` or `closed` | required | What happens when the store cannot decide: `open` continues to the backend, `closed` answers 503. |

Rules checked together:

- `distributedRateLimits` needs `rateLimitBackend`. A tenant has at most one `kind: tenant` entry, and `kind: tenant` needs `tenancy`.
- A route is covered by at most one entry. A route listed by a route entry while its owner also has a `kind: tenant` entry is refused (`route covered by more than one distributed limit`).
- A reload or admin apply that changes `requestsPerSecond` or `burst` without a higher `generation`, or lowers a `generation`, is refused against the running configuration. `failureMode` changes need no bump.
- In delegated tenancy, entries may name tenant routes the tenant has not published yet; they bind nothing until the routes are served.

Over the limit the gateway answers 429 with `Retry-After`. The full failure matrix and the operational rules are in the [runbook](../operations/distributed-rate-limiting.md).
