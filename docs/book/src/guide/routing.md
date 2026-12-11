# Routing

A route decides which requests it takes and what happens to them. This page explains how requests are matched (host, path, method, headers, query), which route wins when several match, and how to forward, rewrite, redirect, split and mirror traffic. It is for anyone writing `routes` in a standalone configuration. The key-by-key reference is the [configuration reference](../reference/configuration.md).

## The shape of a route

Every route has an `id`, a `listener`, a `host`, exactly one path matcher (`path` or `pathPrefix`) and exactly one action (`upstream`, `backends` or `redirect`).

```yaml
routes:
  - id: orders
    listener: public
    host: api.example.com
    pathPrefix: /orders
    upstream: order-service
    timeoutMs: 30000
```

| Key | Meaning |
|---|---|
| `id` | Unique identifier. Used in metrics, logs and traces unless `label` is set. |
| `listener` | Name of the listener the route attaches to. The route only sees requests that arrive there. |
| `host` | Exact name, `*.suffix` wildcard, IP literal or `*`. |
| `path` or `pathPrefix` | Exactly one. Both start with `/`. |
| `method`, `headerMatches`, `queryMatches` | Optional extra conditions. |
| `order` | Optional tie-break, lower wins. |
| `upstream`, `backends`, `redirect` | Exactly one action. |
| `rewrite` | Optional, only with `upstream` or `backends`. |
| `timeoutMs` | Whole-request deadline, default 30000; `0` for none (idle gaps stay bounded). See [Health checks, retries and circuit breaking](resilience.md#timeouts). |
| `label` | Optional name for metrics, traces and logs. Defaults to `id`. |

A request that matches no route gets `404`. A request with no `Host` header, several `Host` headers, or a `Host` that disagrees with an absolute-form request target gets `400`.

## Matching

### Host

Host matching is case-insensitive, ignores one trailing dot and ignores the port in the request (`api.example.com:8080` matches `host: api.example.com`).

| Pattern | Matches |
|---|---|
| `api.example.com` | That name only. |
| `*.example.com` | Any name with one or more labels in front: `a.example.com` and `a.b.example.com`, but not `example.com`. Wildcards never match IP literals. |
| `*` | Everything (catch-all). |
| `[2001:db8::1]` | An IPv6 literal, in brackets. |

> **Note:** The wildcard rule for route hosts differs from the one for TLS certificates. A route wildcard `*.example.com` matches several labels. A certificate wildcard matches exactly one. See [Listeners and TLS](tls.md#sni-certificate-selection).

### Path

- `path: /health` matches that exact path only.
- `pathPrefix: /orders` matches `/orders` and anything below it on a segment boundary (`/orders/42`), not `/orders-old`.
- A trailing slash in a prefix is significant: `pathPrefix: /orders/` matches `/orders/` and below, but not `/orders`.
- `pathPrefix: /` matches every path.

Paths are case-sensitive and the query string is ignored for the path match. Before routing, the gateway brings the request path into one canonical spelling, matches that, and forwards that same path upstream:

- Percent escapes of letters, digits and `-._~` are decoded (`/%61dmin` is `/admin`) and other escapes get uppercase hex digits (`%c3%a9` becomes `%C3%A9`). Both are equivalent spellings ([RFC 3986, section 6.2.2](https://www.rfc-editor.org/rfc/rfc3986#section-6.2.2)).
- `.` and `..` segments (also as `%2E`), empty segments (`//`), `;` and `%3B`, and encoded slashes `%2F` and `%5C` are rejected with `400`. A backend could otherwise resolve them to other segments than the router matched, and serve a resource under a route whose policy (for example JWT) never ran. Set [`limits.escapedSlashes: keep`](../reference/configuration.md#limits) for APIs that carry `/` inside one segment (`group%2Fproject`), and only when every backend keeps `%2F` encoded too.
- A path with other unsupported characters is rejected with `400`.

Route `path` and `pathPrefix` values must already be canonical; `ferrum check` names the field otherwise.

### Method, headers and query

```yaml
routes:
  - id: reads-from-replica
    listener: public
    host: api.example.com
    pathPrefix: /orders
    method: GET
    headerMatches:
      - name: x-region
        value: eu
    queryMatches:
      - name: view
        value: summary
    upstream: replica
```

- `method` is an uppercase method name (`GET`, `POST`, ...). Without it, every method matches.
- `headerMatches` are exact value matches. Names are case-insensitive. A header sent on several lines is compared as its values joined with `, `. At most 16.
- `queryMatches` are exact matches on the percent-decoded value. Names are case-sensitive and the first occurrence of a name counts. At most 16.

All conditions on a route must hold for the route to match. There is no regular expression or prefix matching for headers and query parameters.

## Precedence

Routing is deterministic and does not depend on the order in the file, except as the last tie-break. The gateway resolves a request in this order:

1. **Host.** An exact host wins over the longest matching wildcard, which wins over `*`. If no route under that host class matches the rest of the request, the gateway falls through to the next class.
2. **Path.** Within a host, an exact `path` wins over a `pathPrefix`. Among prefixes, the longest wins.
3. **Extra conditions.** Among routes with the same path, the route that has a `method` beats one without, then more `headerMatches` beat fewer, then more `queryMatches` beat fewer, then the lower `order` wins, then the route that appears first in the file.
4. The first candidate in that order whose method, header and query conditions all hold takes the request. If none holds, the gateway tries the shorter prefixes, then the next host class.

Two routes on one listener that no request could tell apart (same host, same path, same method, same headers, same query, same `order`) are a configuration error, reported by `ferrum check` as `conflicts with an earlier route on this listener`. Add a distinguishing condition or an `order` to resolve it.

Worked example. Given these routes on one listener:

```yaml
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: public
    bind: '0.0.0.0:8080'
    protocol: http
routes:
  - id: catch-all
    listener: public
    host: '*'
    pathPrefix: /
    upstream: web
  - id: api
    listener: public
    host: api.example.com
    pathPrefix: /
    upstream: api
  - id: api-orders
    listener: public
    host: api.example.com
    pathPrefix: /orders
    upstream: orders
  - id: api-orders-post
    listener: public
    host: api.example.com
    pathPrefix: /orders
    method: POST
    upstream: orders-writer
  - id: api-health
    listener: public
    host: api.example.com
    path: /orders/health
    upstream: orders
upstreams:
  - id: web
    endpoints: [{address: '127.0.0.1:9001', weight: 1}]
  - id: api
    endpoints: [{address: '127.0.0.1:9002', weight: 1}]
  - id: orders
    endpoints: [{address: '127.0.0.1:9003', weight: 1}]
  - id: orders-writer
    endpoints: [{address: '127.0.0.1:9004', weight: 1}]
```

| Request | Route | Why |
|---|---|---|
| `GET api.example.com/orders/health` | `api-health` | Exact path beats any prefix. |
| `POST api.example.com/orders/7` | `api-orders-post` | Same prefix as `api-orders`, but it has a method. |
| `GET api.example.com/orders/7` | `api-orders` | Longest prefix. |
| `GET api.example.com/users` | `api` | Exact host, shorter prefix. |
| `GET other.example.com/orders` | `catch-all` | No route for that host except `*`. |

## Forward to an upstream

`upstream: <id>` sends matching requests to one upstream. See [Upstreams and load balancing](upstreams.md) for how an endpoint is chosen. Policies that attach to the route (authentication, rate limits, header transforms, retries, CORS) are described in [Authentication, rate limits and transforms](policies.md) and [Health checks, retries and circuit breaking](resilience.md).

## Rewrite the request

`rewrite` changes the host or the path before the request goes to the backend. It works with `upstream` and `backends`, not with `redirect`. Set `hostname`, `path`, or both. The query string is preserved.

```yaml
routes:
  - id: legacy-orders
    listener: public
    host: api.example.com
    pathPrefix: /v1/orders
    upstream: order-service
    rewrite:
      hostname: orders.internal
      path:
        type: replacePrefixMatch
        value: /orders
```

| `path.type` | Effect |
|---|---|
| `replaceFullPath` | The whole path becomes `value`. |
| `replacePrefixMatch` | The matched `pathPrefix` is replaced by `value`, and the rest of the path is kept. Requires a route with `pathPrefix`. |

With the route above, `GET /v1/orders/42?x=1` reaches the backend as `GET /orders/42?x=1` with `Host: orders.internal`.

## Redirect

A `redirect` route answers itself and never contacts an upstream. Policies on the route (authentication, rate limit) run first.

```yaml
routes:
  - id: old-docs
    listener: public
    host: example.com
    pathPrefix: /docs-old
    redirect:
      hostname: docs.example.com
      path:
        type: replacePrefixMatch
        value: /docs
      statusCode: 301
```

| Key | Meaning |
|---|---|
| `scheme` | `http` or `https`. Default: the scheme of the listener the request arrived on. |
| `hostname` | New host. Default: the request host. |
| `port` | New port. Default: the listener port, or the well-known port when `scheme` is set. The port is omitted from `Location` when it is the default for the scheme. |
| `path` | `replaceFullPath` or `replacePrefixMatch`, as for `rewrite`. |
| `statusCode` | `301`, `302` (default), `303`, `307` or `308`. |

The query string is kept in `Location`. A common use is redirecting HTTP to HTTPS (see [Listeners and TLS](tls.md#a-complete-https-example)).

## Split traffic between upstreams

Use `backends` instead of `upstream` to share traffic between several upstreams by weight, for canary releases or blue/green moves. The split is a smooth weighted round robin, so a 9:1 split sends exactly nine of every ten requests to the first backend.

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
    backends:
      - upstream: checkout-stable
        weight: 9
      - upstream: checkout-canary
        weight: 1
        headers:
          add:
            - name: x-canary
              value: 'true'
upstreams:
  - id: checkout-stable
    endpoints: [{address: '127.0.0.1:9001', weight: 1}]
  - id: checkout-canary
    endpoints: [{address: '127.0.0.1:9002', weight: 1}]
```

- `weight` defaults to 1, can be 0 to 1,000,000, and a backend with weight 0 never receives traffic. At least one backend needs a positive weight. At most 64 backends.
- Each backend may carry its own `headers` rules: `set`, `add` and `remove`, applied to the request that goes to that backend, after the route's request rules. Backend rules do not touch the response.
- A backend without an `upstream` is invalid and answers `500` when selected.
- `upstream`, `backends` and `redirect` are mutually exclusive.

The split is per request, not sticky per client. To pin a client to the canary, add a route with a `headerMatches` condition that points straight at the canary upstream.

## Mirror requests

`mirrors` sends fire-and-forget copies of requests to another upstream, for example to test a new version against live traffic. The client never sees the mirror response, and a slow or failing mirror never delays or fails the primary request.

```yaml
routes:
  - id: orders
    listener: public
    host: api.example.com
    pathPrefix: /orders
    upstream: order-service
    mirrors:
      - upstream: order-service-next
        percent: 10
```

- Up to 8 mirrors per route. `percent` (0 to 100) or `fraction` (`numerator` over `denominator`, denominator up to 1,000,000) selects a share of requests. With neither, every request is mirrored. `percent` and `fraction` are mutually exclusive.
- Copies run on a shared pool of 64 in-flight copies per process. A copy over the bound is dropped, not queued. WebSocket upgrades are never mirrored.
- Mirrors cannot be combined with `redirect`.
- Metrics: `mirror_dispatched_total`, `mirror_dropped_total{reason}` and `mirror_failed_total{reason}`. The metric names carry no route label.

## Deadlines and per-attempt timeouts

`timeoutMs` is the deadline for the whole request. `backendTimeoutMs` bounds one attempt against a backend and must not exceed `timeoutMs`. Both are covered in [Health checks, retries and circuit breaking](resilience.md#timeouts).

## Platform-only matching features

Two route keys exist mainly for the Kubernetes controller. `scope` implements Gateway API listener isolation and has no use in a hand-written standalone file. `tenant` is set by the multi-tenancy composer and is rejected unless a `tenancy` section is present. See [Routes in Kubernetes](../kubernetes/routes.md) and [Multi-tenancy](multi-tenancy.md).

## Next steps

- [Upstreams and load balancing](upstreams.md)
- [Authentication, rate limits and transforms](policies.md)
- [Configuration reference](../reference/configuration.md)
