# Upstreams and load balancing

An upstream is a named group of backend endpoints that routes forward to. This page shows how to define one, how the gateway chooses an endpoint, how connections to backends are pooled, and which timeouts apply. It is for anyone connecting the gateway to application servers. The key-by-key reference is the [configuration reference](../reference/configuration.md).

## Define an upstream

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
upstreams:
  - id: order-service
    loadBalancing: weightedRoundRobin
    endpoints:
      - address: '10.0.1.10:9001'
        weight: 3
      - address: '10.0.1.11:9001'
        weight: 1
```

| Key | Default | Meaning |
|---|---|---|
| `id` | required | Unique identifier that routes refer to. |
| `endpoints[].address` | required | `IP:port`. Hostnames are not resolved. The port must be nonzero and the IP must not be unspecified. Duplicate addresses are rejected. |
| `endpoints[].weight` | required | Positive integer. Relative share of traffic. |
| `loadBalancing` | `weightedRoundRobin` | `weightedRoundRobin` or `leastActiveRequests`. |
| `protocol` | `http1` | `http1` or `http2`. Use `http2` for gRPC backends. |
| `tls`, `tlsName`, `caFile` | off | TLS to the backend. See [Listeners and TLS](tls.md#tls-to-upstreams). |
| `healthCheck` | none | Active probes. See [Health checks, retries and circuit breaking](resilience.md#health-checks). |
| `circuitBreaker` | none | Per-endpoint circuit breaker. See [resilience](resilience.md#circuit-breaker). |

An upstream needs at least one endpoint. Endpoints cannot be added at runtime except by replacing the configuration (SIGHUP or the [Admin API](admin-api.md)); there is no DNS or service discovery in standalone mode. In Kubernetes the controller supplies endpoints from `EndpointSlice` objects, see [Gateways and routes](../kubernetes/routes.md).

An upstream is shared by every route that names it. Health state, circuit breakers and the retry budget are kept per upstream.

## Load balancing

### Weighted round robin

The default. The gateway cycles through endpoints in proportion to their weights, using a smooth algorithm that interleaves endpoints instead of sending bursts to one. With weights 3 and 1, every four requests contain three for the first endpoint and one for the second, spread out instead of in a run. Endpoints that are unhealthy or whose circuit is open are skipped.

### Least active requests

`leastActiveRequests` sends each request to the eligible endpoint with the fewest requests in flight relative to its weight (lowest `active / weight`). Ties rotate. Use it when request durations vary a lot, because a slow endpoint stops attracting new work while it is busy.

```yaml
upstreams:
  - id: report-service
    loadBalancing: leastActiveRequests
    endpoints:
      - {address: '10.0.2.10:9000', weight: 1}
      - {address: '10.0.2.11:9000', weight: 1}
```

`tests/integration/policy_smoke.py` pins that least-active routes around a busy endpoint.

### When no endpoint is available

If every endpoint is unhealthy, the gateway answers `503` without contacting a backend. If healthy endpoints exist but all of their circuits are open, it also answers `503`. A request that fails to connect is answered `502` (or `504` when the connect times out), after any retry the route allows. See [Health checks, retries and circuit breaking](resilience.md).

## Connection pooling

The gateway keeps idle connections to backends and reuses them across requests. Connections are never shared between two upstreams, even when they point at the same addresses, and they are not shared across different TLS trust settings.

One setting is user-facing:

| Variable | Default | Range | Meaning |
|---|---|---|---|
| `FERRUM_UPSTREAM_POOL_SIZE` | 1024 | 1 to 65535 | Idle upstream connections kept per listener. |

The default is higher than the underlying Pingora default of 128. A burst wider than the pool opens that many backend connections and then closes the surplus, and every closed connection leaves a `TIME_WAIT` socket on the gateway. At very high connection counts that churn exhausts ephemeral ports. Raise the value if you see connect churn under bursty load. An invalid value stops startup with an error. See the [environment reference](../reference/environment.md).

```sh
FERRUM_UPSTREAM_POOL_SIZE=4096 ferrum run gateway.yaml
```

## Timeouts

| Timeout | Setting | Default | Applies to |
|---|---|---|---|
| Whole request | `routes[].timeoutMs` | 30000 | From request start to the end of the response, including retries and body transfer. `0`: none; each idle gap is bounded by 5 minutes. |
| One backend attempt | `routes[].backendTimeoutMs` | none | A single attempt against a backend. Must be at most `timeoutMs`. |
| Connect | derived | `min(timeoutMs, 5 s)` | Establishing the TCP (and TLS) connection to a backend. |
| Health probe | `healthCheck.timeoutMs` | required | One probe. Must be at most `intervalMs`. |

When the whole-request deadline passes before response headers, the client gets `504`. Details and limits of `backendTimeoutMs`, and the client-side connection budgets, are in [Health checks, retries and circuit breaking](resilience.md#timeouts) and [Reload, drain and lifecycle](lifecycle.md#runtime-budgets).

## Upstream TLS

Set `tls: true`, `tlsName` and optionally `caFile`. The backend certificate and name are always verified. See [Listeners and TLS](tls.md#tls-to-upstreams).

## HTTP/2 backends

`protocol: http2` makes the gateway speak HTTP/2 to the endpoints: prior-knowledge h2c over cleartext and ALPN `h2` over TLS. gRPC needs it. See [WebSocket and gRPC](websocket-grpc.md).

## Next steps

- [Health checks, retries and circuit breaking](resilience.md)
- [Routing](routing.md#split-traffic-between-upstreams) to split traffic between upstreams
