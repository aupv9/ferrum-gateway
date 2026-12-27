# Authentication, rate limits and transforms

Policies are per-route controls that the gateway enforces before a request reaches a backend: JWT authentication, rate limiting, header changes and CORS. This page shows how to configure each, what responses clients see, and in which order they run. It is for anyone protecting or shaping API traffic. The key-by-key reference is the [configuration reference](../reference/configuration.md).

All policies hang off a route, so each route can have its own. There is no global policy block.

## Evaluation order

For a request that matched a route, the gateway applies, in order:

```text
route match
  -> tenant admission (only with multi-tenancy)
  -> CORS preflight answered (OPTIONS with Origin and Access-Control-Request-Method)
  -> pre-auth rate limit (per client IP)
  -> JWT authentication
  -> route rate limit
  -> redirect response (redirect routes stop here)
  -> forward: strip client-supplied forwarding headers, apply request header rules,
     then the selected backend's header rules, then rewrite
  <- response: apply response header rules, then add CORS response headers
```

Consequences worth knowing:

- A rate limit rejects before the backend is contacted and after authentication, so an unauthenticated flood is stopped by the pre-auth limit or by `401`, and cannot drain the per-user buckets.
- A CORS preflight is answered before authentication, because browsers send no credentials on a preflight. It never reaches the backend.
- `redirect` routes still run authentication and rate limits first.
- Header rules run after authentication, so they cannot be used to forge a credential the route is checking.

## JWT authentication

`auth.jwt` verifies a bearer token on every request to the route. Requests without a valid token get `401` or `403` and never reach the backend. This section uses the standalone configuration. Behind a Kubernetes `Gateway` the platform binds the same policy to routes through Helm: [JWT authentication on Kubernetes](../kubernetes/jwt-authentication.md).

### With a JWKS (RS256, ES256, EdDSA)

```yaml
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: public
    bind: '0.0.0.0:8080'
    protocol: http
routes:
  - id: orders
    listener: public
    host: api.example.com
    pathPrefix: /orders
    upstream: order-service
    auth:
      jwt:
        issuers: ['https://issuer.example.com/']
        audiences: ['orders-api']
        algorithms: [RS256, ES256]
        jwks:
          file: jwks.json
          url: https://issuer.example.com/.well-known/jwks.json
          refreshIntervalSecs: 300
          maxKeyAgeSecs: 86400
        clockSkewSecs: 60
        requiredClaims: [sub, scope]
        preAuthRateLimit:
          requestsPerSecond: 50
          burst: 100
upstreams:
  - id: order-service
    endpoints:
      - {address: '127.0.0.1:9001', weight: 1}
```

| Key | Default | Meaning |
|---|---|---|
| `issuers` | required | Accepted `iss` values (1 to 16). |
| `audiences` | required | Accepted `aud` values (1 to 16). A token passes if any of its audiences matches. |
| `algorithms` | required | Allowed signature algorithms: `RS256/384/512`, `PS256/384/512`, `ES256/384`, `EdDSA`, `HS256/384/512`. `none` cannot be expressed. |
| `jwks` | none | Public keys: `file` and/or `url` (https only). Required for asymmetric algorithms. |
| `hmacSecretFile` | none | Shared secret for `HS*` algorithms. |
| `clockSkewSecs` | 60 | Tolerance for `exp` and `nbf`, at most 300. |
| `requiredClaims` | none | Claims that must be present (up to 16 names). |
| `tokenSource` | `authorization` / `Bearer` | `header` and `prefix` the token is read from. An empty `prefix` means the whole header value is the token. |
| `preAuthRateLimit` | none | Per-client-IP limit evaluated before signature verification. |

Behavior:

- `exp` is always required. `nbf` is honored when present.
- A token that cannot be proven authentic is `401` with a `WWW-Authenticate: Bearer realm="ferrum"` header (with `error="invalid_token"` when a token was presented). That covers a missing or malformed token, a bad signature, an unknown key, a disallowed algorithm, and an expired or not-yet-valid token.
- A token with a valid signature that is not meant for this route is `403`: wrong issuer, wrong audience or a missing required claim.
- Several credential headers, an oversized token (over 16 KiB) or a token in the wrong header is rejected.
- The algorithm comes from your configuration, not from the token. A token that claims an algorithm the route does not allow is rejected.
- `HS*` and asymmetric algorithms cannot be mixed on one route, which prevents algorithm-confusion attacks.
- Tokens are **not** removed before forwarding. The backend still receives the `Authorization` header. To strip it, add a request header rule (`remove: [authorization]`).

### JWKS sources

- `file` is read at startup. When it is the only source, it is re-read every `refreshIntervalSecs`, and a new file that does not parse leaves the previous keys active. When a `url` is also set, the file only seeds the keys at startup and the URL provides every later refresh.
- `url` must be `https://` with no query, fragment or credentials. The gateway fetches it in the background every `refreshIntervalSecs` (10 to 86400) with a `fetchTimeoutMs` (default 2000) and size caps `maxBytes` (default 262144) and `maxKeys` (default 32). A token that names an unknown `kid` triggers an early refresh, rate-limited so it cannot be used to flood the issuer.
- A URL-only route has no keys until the first fetch succeeds, and it rejects every token until then (it fails closed). A failed refresh is logged as `JWKS refresh from <host> failed: <reason>`, once per distinct reason.
- Routes with the same `url` and the same settings share one set of keys and one background refresh. A route added by a reload uses the keys already loaded.
- `maxKeyAgeSecs` makes the gateway distrust keys older than this since the last successful load: tokens are rejected until a refresh succeeds. Without it, keys never expire. It must be at least `refreshIntervalSecs`.
- Rotating a key: publish the new key in the JWKS, keep the old one until its tokens expire, then remove it. With a file, edit it and send `SIGHUP` or wait for the refresh. `tests/integration/policy_smoke.py` pins that rotation applies and that the retired key stops working.

### With a shared secret (HS256)

```yaml
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: public
    bind: '0.0.0.0:8080'
    protocol: http
routes:
  - id: internal
    listener: public
    host: internal.example.com
    pathPrefix: /
    upstream: app
    auth:
      jwt:
        issuers: ['internal-issuer']
        audiences: ['internal-api']
        algorithms: [HS256]
        hmacSecretFile: hmac.secret
        tokenSource:
          header: x-auth-token
          prefix: ''
upstreams:
  - id: app
    endpoints:
      - {address: '127.0.0.1:9001', weight: 1}
```

The secret file must hold at least 32 bytes and be readable only by its owner (`chmod 600`), or `ferrum check --deep` and `ferrum run` fail. `ferrum check` without `--deep` does not read it. `hmacSecretFile` requires an `HS*` algorithm, and `jwks` is not allowed with one.

The secret is read at startup and on every reload or admin API write, never in between. To rotate it, replace the file and send `SIGHUP`: the same path is enough, the configuration does not have to change. A route has one secret, so tokens signed with the old one are rejected from that moment. A secret file that cannot be used rejects the reload and leaves the old secret active. To overlap two keys during a rotation, use a JWKS.

### API keys and other schemes

The gateway has no built-in API key, basic-auth or external-authorization mechanism. Use JWTs, or authenticate in front of or behind the gateway. A rate limit keyed on a header (below) is a throttle, not authentication.

## Rate limits

`rateLimit` is a token-bucket limiter. It refills at `requestsPerSecond` and holds up to `burst` tokens. A request that finds the bucket empty gets `429 Too Many Requests` with a `Retry-After` header (whole seconds, at least 1).

```yaml
routes:
  - id: search
    listener: public
    host: api.example.com
    pathPrefix: /search
    upstream: search
    rateLimit:
      requestsPerSecond: 20
      burst: 40
      key: clientIp
      maxKeys: 10000
```

| Key | Default | Meaning |
|---|---|---|
| `requestsPerSecond` | required | Refill rate, 1 to 1,000,000. |
| `burst` | required | Bucket size, 1 to 10,000,000. |
| `key` | `route` | What one bucket is per: `route`, `clientIp`, `header` or `jwtClaim`. |
| `header` | none | Header name. Required with `key: header`, forbidden otherwise. |
| `claim` | none | Claim name. Required with `key: jwtClaim`, forbidden otherwise. The route must have `auth.jwt`. |
| `maxKeys` | 10000 | Number of buckets tracked. Least-recently-used keys are evicted beyond it, so memory stays bounded. |

Choosing a key:

- `route`: one shared bucket for the whole route. Good for protecting a backend's total capacity.
- `clientIp`: one bucket per TCP peer address. It uses the connection's address, not `X-Forwarded-For`, so behind another proxy or load balancer all clients share one bucket.
- `jwtClaim`: one bucket per verified claim value, for example `sub`. The value comes from the verified token, so a client cannot choose it. Requests without the claim share one bucket.
- `header`: one bucket per header value. The client chooses the header, so a client can rotate values to evade the limit unless the gateway sits behind a trusted proxy that sets the header. Treat it as a convenience, not a security control.

Limits are local to one gateway process. Running several replicas multiplies the effective rate, because buckets are not shared. For one budget across every replica, add a [distributed rate limit](distributed-rate-limiting.md) (Redis-backed, pilot status); local limits still run first. A limiter's state survives a reload when its settings are unchanged. The metric `rate_limited_total{route}` counts rejections.

`jwt.preAuthRateLimit` has the same fields minus `key` (it is always per client IP) and runs before signature verification, bounding the CPU an unauthenticated client can spend on token checks.

## Header transforms

`headers.request` changes what the backend receives. `headers.response` changes what the client receives. Each has `set`, `add` and `remove`:

```yaml
routes:
  - id: web
    listener: public
    host: www.example.com
    pathPrefix: /
    upstream: web
    headers:
      request:
        set:
          - {name: x-gateway, value: ferrum}
        add:
          - {name: x-request-source, value: edge}
        remove: [x-internal-debug]
      response:
        set:
          - {name: strict-transport-security, value: 'max-age=31536000'}
        remove: [server]
```

- Rules apply in this order: `remove`, then `set` (replaces any existing value), then `add` (appends another value).
- Names are case-insensitive. A name cannot appear twice in `set`, and a name cannot be both removed and set or added. Each list has at most 32 entries, names at most 128 bytes, values at most 4096 bytes of visible ASCII.
- These headers cannot be configured because the proxy manages them: `connection`, `keep-alive`, `proxy-authenticate`, `proxy-authorization`, `proxy-connection`, `te`, `trailer`, `transfer-encoding`, `upgrade`, `host` and `content-length`. To change the host, use [`rewrite.hostname`](routing.md#rewrite-the-request).
- Values are static strings. There are no variables or templates.
- `Forwarded`, `X-Real-IP` and `X-Forwarded-*` headers sent by a client are always removed before forwarding, and the gateway does not add its own. If your backend needs the client address, add it at an outer proxy that you control.
- Per-backend request rules (`backends[].headers`) run after the route rules, see [Routing](routing.md#split-traffic-between-upstreams).

## CORS

`cors` makes the gateway answer browser preflight requests and add CORS headers to responses, so the backend does not have to.

```yaml
routes:
  - id: public-api
    listener: public
    host: api.example.com
    pathPrefix: /v1
    upstream: api
    cors:
      allowOrigins: ['https://app.example.com', 'https://*.example.org']
      allowMethods: [GET, POST]
      allowHeaders: [authorization, content-type]
      exposeHeaders: [x-request-id]
      maxAge: 600
      allowCredentials: false
```

| Key | Default | Meaning |
|---|---|---|
| `allowOrigins` | required | 1 to 64 entries: `*`, or `http(s)://host[:port]` where the host may be `*` or start with `*.`. |
| `allowMethods` | none | Uppercase methods, or a lone `*`. |
| `allowHeaders`, `exposeHeaders` | none | Header names (up to 64), or a lone `*`. |
| `maxAge` | 5 | Seconds the browser may cache a preflight, 1 to 86400. |
| `allowCredentials` | false | Allow credentialed requests. |

> **Warning:** `allowOrigins: ['*']` together with `allowCredentials: true` reflects every request `Origin` with credentials allowed. Prefer explicit origins. In multi-tenant mode this combination is refused for tenant routes.

A preflight is an `OPTIONS` request with `Origin` and `Access-Control-Request-Method`. The gateway answers it itself, before route authentication and the route rate limit, and it never reaches the backend. Other requests with an `Origin` get the CORS response headers added and `Vary: Origin`, also on answers the gateway makes itself (redirects, `401`, `403`, `429` and `5xx`), so a page can read the status. To let it read `Retry-After` or `WWW-Authenticate` as well, list them in `exposeHeaders`.

## Next steps

- [Distributed rate limiting](distributed-rate-limiting.md)
- [Health checks, retries and circuit breaking](resilience.md)
- [WebSocket and gRPC](websocket-grpc.md)
- [Security hardening](../operations/security.md)
