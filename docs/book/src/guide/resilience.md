# Health checks, retries and circuit breaking

This page covers how the gateway keeps traffic away from broken backends and how it limits the damage when something fails: active and passive health checks, safe retries with a budget, per-endpoint circuit breakers, timeouts and request limits. Read it before you put the gateway in front of more than one backend. The key-by-key reference is the [configuration reference](../reference/configuration.md).

All settings on this page live on the `upstream` (health checks, circuit breaker) or on the `route` (retries, timeouts). The following configuration uses all of them and passes `ferrum check`:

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
    timeoutMs: 10000
    backendTimeoutMs: 3000
    retry:
      maxExtraAttempts: 2
      budgetPercent: 20
      minRetriesPerSecond: 5
      backoffMs: 50
      codes: [502, 503]
upstreams:
  - id: order-service
    endpoints:
      - {address: '10.0.1.10:9001', weight: 1}
      - {address: '10.0.1.11:9001', weight: 1}
    healthCheck:
      path: /healthz
      intervalMs: 5000
      timeoutMs: 1000
      unhealthyThreshold: 3
      healthyThreshold: 2
    circuitBreaker:
      failureThreshold: 5
      openDurationMs: 30000
      halfOpenMaxProbes: 2
limits:
  maxHeaderBytes: 32768
  maxBodyBytes: 10485760
  maxInFlight: 10000
  maxConnections: 10000
```

## Health checks

### Active checks

With `healthCheck` set, the gateway probes every endpoint on a schedule with `GET <path>` and treats a `2xx` answer as a pass. Anything else, a connection failure, or no answer within `timeoutMs` is a failure.

| Key | Meaning |
|---|---|
| `path` | Request path, starts with `/`. |
| `intervalMs` | Time between probes of one endpoint. Probes are jittered so endpoints are not all probed at once. |
| `timeoutMs` | Time allowed for one probe. Must not exceed `intervalMs`. |
| `unhealthyThreshold` | Consecutive failures that mark an endpoint unhealthy. |
| `healthyThreshold` | Consecutive passes that mark it healthy again. |

All values must be positive. Probes use the upstream's TLS and protocol settings, so a backend with a bad certificate fails its probes. At most 32 probes run at the same time.

Two behaviors matter operationally:

- **Endpoints start unproven.** When an upstream has a `healthCheck`, each endpoint receives no traffic until it has passed `healthyThreshold` probes. After a start or a reload that recompiles the upstream, the first requests can get `503` until the first probes succeed. Without a `healthCheck`, every endpoint is considered healthy at all times.
- **Application errors are not health signals.** A `404` or `500` returned to a real request does not mark an endpoint unhealthy. Only probes and connection failures do (`tests/integration/health_smoke.py`).

When every endpoint is unhealthy the gateway answers `503` without trying a backend, and traffic resumes as soon as probes pass.

### Passive checks

When a `healthCheck` is configured, failed attempts to open a connection to an endpoint also count. After `unhealthyThreshold` consecutive connect failures the endpoint is marked unhealthy without waiting for the next probe, and a successful new connection resets the streak. A passive failure never marks an endpoint healthy: only active probes do that. Endpoints are not ejected for slow or erroring responses. Use the circuit breaker for that.

## Retries

The gateway can retry a failed attempt. The retry goes to an endpoint this request has not tried yet, and to the same one again only when no other is available. Retries are conservative by design: they never replay a request that might have side effects.

### What is retried

A request is retried only when all of these hold:

1. The method is idempotent (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`, `TRACE`) **and the request has no body**. A `POST` or `PATCH`, or any request with a body, is never retried.
2. No part of a response has been sent to the client.
3. The route still has time left on `timeoutMs`.
4. The route has attempts left and the upstream's retry budget allows it.
5. The failure qualifies: a connection failure (refused, timed out, no route), or a read or write error on a reused connection that the backend closed. With `retry.codes`, an upstream response with a listed status code also qualifies.

An upgraded connection (WebSocket) is never retried. `tests/integration/retry_smoke.py` pins these rules, including that a `POST` is not replayed after a connect error.

### Settings

A route without a `retry` block still retries once with a 10% budget. Set `retry` to change that.

| Key | Default | Meaning |
|---|---|---|
| `maxExtraAttempts` | 1 | Retries after the first attempt. `0` disables retries. Up to 1, or up to 3 when `codes` is set. |
| `budgetPercent` | 20 | Caps retries as a percentage of the retries the route allows, 1 to 100. |
| `minRetriesPerSecond` | 0 | Optional floor, 0 to 100, so a quiet route can still retry. |
| `codes` | none | Upstream status codes (400 to 599, at most 32) that trigger a retry. |
| `backoffMs` | none | Base delay before a retry, 1 to 5000. It doubles per retry and is jittered down by up to a quarter. |

> **Note:** `retry.codes` and `maxExtraAttempts` widen when a replayable request is retried. They never make an unsafe request retryable.

### The retry budget

Retries can multiply load on a struggling backend. The budget prevents that. It is kept per upstream: every first attempt earns `budgetPercent` percent of the retries the route allows (`maxExtraAttempts`), a retry costs one whole retry, and at most 10 retries are banked. With one extra attempt and `budgetPercent: 20`, retries are at most about 20% of requests, even during a total outage. `minRetriesPerSecond` adds a small separate allowance so a low-traffic route can still retry. A retry whose backoff would not fit before the route deadline is refused without spending budget.

Every decision is counted in `retry_budget_total{result="allowed|exhausted"}`. Connect failures against an endpoint are counted in `upstream_connect_failures_total{kind}` even when the retry hides them from clients. See [Observability](observability.md#useful-queries).

## Circuit breaker

A circuit breaker stops sending requests to an endpoint that keeps failing and tests it again after a pause. Breakers are per endpoint, configured per upstream:

| Key | Default | Range | Meaning |
|---|---|---|---|
| `failureThreshold` | required | 1 to 1000 | Consecutive failures that open the circuit. |
| `openDurationMs` | required | 100 to 3600000 | How long the circuit stays open. |
| `halfOpenMaxProbes` | 1 | 1 to 100 | Concurrent trial requests while half-open. |

States:

```text
closed --(failureThreshold consecutive failures)--> open
open --(openDurationMs elapsed)--> half-open
half-open --(trial request answered below 500)--> closed
half-open --(trial request fails)--> open (timer restarts)
```

A trial is decided when the response headers arrive (for a WebSocket, the `101`), so a long-lived stream does not keep other requests waiting. The circuit then closes on probation: until one request has completed successfully, a single failure opens it again.

- A **failure** is an upstream error (connection failure, reset, upstream timeout) or a `5xx` response. A `4xx` is a success for the breaker, and a success resets the failure streak.
- Errors the gateway generates itself (route deadline `504`, body over the limit `413`, internal faults) and clients that disconnect are neutral. So is a backend that stays silent while the client is still sending the request body. An elapsed `backendTimeoutMs` is a failure.
- While an endpoint's circuit is open, the gateway skips it. If every endpoint of the upstream is open (or unhealthy), the request gets `503`.
- The gauge `circuit_breaker_state{upstream}` reports the worst state among the upstream's endpoints: 0 closed, 1 half-open, 2 open.

A breaker complements health checks: probes catch an endpoint that is down, and the breaker catches one that answers probes but fails real traffic. `tests/integration/policy_smoke.py` pins the full cycle.

## Timeouts

| Setting | Default | Effect |
|---|---|---|
| `routes[].timeoutMs` | 30000 | Deadline for the whole request, from arrival to the last response byte, across retries. Passing it before response headers answers `504`. `0` removes it: each idle gap (no bytes either way) is bounded by 5 minutes instead, for Server-Sent Events and long gRPC streams. |
| `routes[].backendTimeoutMs` | none | Deadline of one attempt to a backend. Must be positive and at most `timeoutMs` (any value when `timeoutMs` is `0`). Not allowed with `redirect`. |
| connect timeout | `min(timeoutMs, 5 s)` | Time to connect to a backend. |

`backendTimeoutMs` is exact before the backend sends response headers: the attempt is cut at the bound and the client receives `504`. After headers have been sent, the bound applies to each read from the backend and at each body chunk. A backend that drips bytes can therefore exceed it by up to one read interval, and the cut is a connection reset, not a `504`, because the status line has already been sent.

`tests/integration/stream_smoke.py` pins `timeoutMs: 0`: a Server-Sent Events stream outlives the 30 s default, a route without `timeoutMs` is still cut at 30 s, and an explicit `timeoutMs` is still enforced.

For WebSocket routes, `timeoutMs` bounds the handshake and each idle gap afterward. `backendTimeoutMs` then limits only the time to connect (still at most 5 s), and the response of a backend that declines the upgrade. See [WebSocket and gRPC](websocket-grpc.md). Connection-level budgets (header arrival, keep-alive, TLS handshake) are environment variables, see [Reload, drain and lifecycle](lifecycle.md#runtime-budgets).

## Limits that protect the gateway

The `limits` section bounds what one gateway process accepts:

| Key | Default | Over the limit |
|---|---|---|
| `maxHeaderBytes` | 32768 | `431` |
| `maxBodyBytes` | 10485760 | `413` (checked on `Content-Length` and while streaming) |
| `maxInFlight` | 10000 | `503`, and `admission_rejected_total` increases |
| `maxConnections` | 10000 | The connection is closed at accept, `connections_rejected_total` increases |

`maxInFlight` and `maxConnections` cannot change on a running gateway. Changing them needs a restart, and a reload that changes them is refused. Per-client limits are rate limits, covered in [Authentication, rate limits and transforms](policies.md#rate-limits).

## Next steps

- [Authentication, rate limits and transforms](policies.md)
- [Observability](observability.md) for the metrics named above
