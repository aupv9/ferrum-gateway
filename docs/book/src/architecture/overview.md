# Overview

This page describes how a request flows through Ferrum, how the components fit together, and how the standalone and Kubernetes deployments differ. It is for readers who want to understand the design before relying on it or contributing to it. Decisions are recorded in [Design decisions](decisions.md).

## Request path

Pingora accepts the connection and parses the protocol. Ferrum code runs in the proxy callbacks.

```text
Client
  |
  v
Listener (Pingora): connection cap, TLS handshake (SNI cert), header deadline
  |
  v
Request context: pin the current snapshot, assign request id, admission (maxInFlight)
  |
  v
Route match: host, then path, from the pinned snapshot
  |
  v
Policy chain: auth (JWT) -> rate limit -> request header transforms
  |                 (a policy may answer locally: 401 / 403 / 429)
  v
Load balancer: pick a healthy endpoint, retry rules, circuit breaker
  |
  v
Upstream connection pool (Pingora) --> Backend
  |
  v
Response header transforms -> Client
  |
  v
Metrics, access log line, trace span (recorded once per request)
```

Properties of this path:

- **No synchronous control-plane calls.** The data plane never waits on a database, Redis or the Kubernetes API to serve a request.
- **Streaming with backpressure.** Request and response bodies are streamed, not buffered whole.
- **One snapshot per request.** The request keeps the snapshot it started with, even if a reload publishes a new one.
- **Local rejection.** A request with no route is a `404`, no healthy endpoint is `503`, an upstream connect or protocol failure is `502`, an upstream deadline is `504`, and the admission limit answers with a local rejection. Once a response has started, an upstream failure aborts the stream instead of sending a second status.
- **Safe retries.** Only requests that are replayable (idempotent method, body not yet sent upstream, no response started) are retried, within the route deadline and a retry budget.

## Components

```text
                        +--------------------------------------------+
  YAML file  --------+  |  ferrum process                            |
  SIGHUP             |  |                                            |
  admin API  --------+->|  validate -> compile -> preflight          |
  K8s Secret         |  |        |                                   |
  (watch)  ----------+  |        v                                   |
                        |  atomic snapshot (ArcSwap) <---------------+--- requests pin one
                        |        ^                                   |
                        |  health checker, pools, rate buckets       |
                        |  (mutable, bounded, outside the snapshot)  |
                        |                                            |
                        |  metrics / access log / traces             |
                        +--------------------------------------------+
```

- **Configuration providers** (file with `SIGHUP`, admin API, Kubernetes Secret) all feed one validate-and-compile path. They produce a `Config`, and the same code validates it. There is no second routing engine for Kubernetes.
- **Snapshot.** The compiled config is an immutable routing index published through `ArcSwap`. Publication is serialized by a single writer.
- **Mutable state** (endpoint health, connection pools, rate-limit buckets, circuit state) is kept apart from snapshots, with bounded cardinality, so a reload does not reset more than it must.
- **Telemetry.** Prometheus metrics have fixed, bounded label sets. Access logs go through a bounded queue to standard error and are dropped (and counted in `access_log_dropped_total`) rather than slowing requests.

See the [Crate map](crates.md) for which crate owns each piece.

## Configuration lifecycle

```text
read -> parse -> schema validate -> resolve -> compile -> preflight -> publish -> observe
```

A failure at any step before publish leaves the running snapshot untouched. With the admin API and `persistenceDir`, each committed revision is persisted, so a restart recovers it. See [Core concepts](../getting-started/concepts.md#from-file-to-live-traffic).

## Runtime and process model

A standalone gateway is a single multi-threaded process (Pingora's runtime). Listeners run on worker threads. A bounded writer thread handles access logs. On Linux the allocator is jemalloc, and the process raises its file-descriptor soft limit to the hard limit at start, because each proxied client connection uses two descriptors.

Runtime budgets are set by environment variables read once at startup: `FERRUM_HEADER_TIMEOUT_MS`, `FERRUM_KEEPALIVE_TIMEOUT_MS`, `FERRUM_HANDSHAKE_TIMEOUT_MS`, `FERRUM_DEADLINE_KILL_GRACE_MS`, `FERRUM_SHUTDOWN_GRACE_MS` and `FERRUM_UPSTREAM_POOL_SIZE`. See the [environment reference](../reference/environment.md).

## Key design properties

| Property | How it is achieved |
|---|---|
| Consistent routing across reloads | Immutable snapshots, one pinned per request |
| A bad config never takes the gateway down | Validate, compile and preflight before an atomic publish; last-known-good persistence |
| Bounded resource use | Caps on connections, in-flight requests, headers, body size, metric labels, rate-limit keys, retries (budget), mirrors and access-log queue |
| No dependency on external stores | No database or Redis on the request path |
| Predictable failure behavior | Explicit 404, 429, 502, 503 and 504 mapping; deadlines on every request |

## Deployment topologies

### Standalone

```text
Clients --> ferrum (1..n processes) --> upstream servers
               ^
               +-- ferrum.yaml, SIGHUP, optional admin API
```

You run one or more independent `ferrum` processes and manage their files yourself. Rate limits are local to each process.

### Kubernetes

```text
Kubernetes API server
  ^   GatewayClass, Gateway, HTTPRoute, GRPCRoute, Service/EndpointSlice, Secret
  | watch
ferrum-controller (leader elected; replicas for failover)
  |  compile full Ferrum config per Gateway
  |--> per-Gateway objects: Deployment, Service, ServiceAccount, Role, RoleBinding,
  |                         config Secret, status ConfigMap (and a PDB for 2+ replicas)
  |
  |   config Secret (revision, digest, TLS material)
  |        |  watch (pull)
  |        v
  |   ferrum pods (ferrum run --kubernetes-secret ns/name)
  |        |  preflight + install (same atomic path as SIGHUP)
  |        v
  |   status ConfigMap: each pod patches only its own key with ACK/NACK
  |        |
  +<-------+  controller reads ACKs, writes Gateway and route status
```

- **One data plane per Gateway.** Each Gateway gets its own Deployment and Service, so each has its own address and can use overlapping ports.
- **Pull, not push.** Pods watch their Secret through the Kubernetes API. There is no remote admin endpoint and no kubelet volume sync delay. The Secret carries a monotonic revision and a content digest.
- **ACK/NACK.** A pod reports `applied` or `rejected` with the revision. The controller computes `Programmed` from these records, and trusts an ACK only from a live pod of that Gateway.
- **Listener changes roll pods.** A listener-set change cannot be applied live, so the controller changes a pod-template annotation and the Deployment rolls. A pod rejects such a revision with the reason `restart-required`.
- **Leader election.** Controller replicas all watch, but only the leader writes. The leader exits if it loses its Lease.

The admin API is not available in Kubernetes mode. The design is in [ADR-006](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0006-kubernetes-config-distribution.md) and the [v0.3 Kubernetes design](https://github.com/aupv9/ferrum-gateway/blob/main/docs/v0.3-kubernetes-design.md). Operationally, see [Gateway API controller](../kubernetes/overview.md) and [Data-plane provisioning](../kubernetes/data-plane.md).

## Next steps

- [Crate map](crates.md)
- [Design decisions](decisions.md)
