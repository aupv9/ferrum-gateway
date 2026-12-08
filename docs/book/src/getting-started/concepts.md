# Core concepts

This page defines the vocabulary used throughout the book: the objects you configure, how configuration becomes live traffic handling, and how the standalone and Kubernetes modes relate. Read it after a quick start.

## Configuration objects

A Ferrum configuration is one YAML document (`apiVersion: ferrum.io/v1alpha1`) with these top-level sections.

### Listeners

A **listener** is a socket the gateway accepts connections on. It has a `name`, a `bind` address and a `protocol` (`http` or `https`). An `https` listener carries the TLS certificates, selected by SNI. A listener can have its own connection cap. Listeners are fixed for the life of a process: changing them needs a restart.

### Routes

A **route** decides which upstream handles a request. It names a `listener` and matches on `host` and a `path` or `pathPrefix`. Matching rules are strict and documented in [Routing](../guide/routing.md): an exact host beats a wildcard host, the longest path wins, prefixes match whole path segments (`/api` matches `/api/x` but not `/apix`), and a route that conflicts with an earlier one on the same listener is rejected by validation. A route can also carry policies: JWT authentication, a rate limit, header transforms, retries, timeouts, mirrors and CORS.

A request that matches no route gets `404`.

### Upstreams and endpoints

An **upstream** is a named group of backends. Each **endpoint** is a literal `address` (IP and port, not a host name) with a `weight`. An upstream defines how to balance (`weightedRoundRobin` or `leastActiveRequests`), whether to use TLS and which CA to trust, the protocol (`http1` or `http2`), an optional active **health check** and an optional **circuit breaker**.

Only healthy endpoints are eligible. With none, the gateway answers `503`. A connect or protocol failure to the upstream is `502`, and an upstream deadline is `504`.

### Policies

A **policy** is behavior attached to a route that runs before the request reaches the upstream, such as authentication and rate limiting, or around it, such as header transforms. They run in a fixed order: authentication, rate limit, request header transforms, then response header transforms on the way back. A policy can reject a request locally (`401`, `403`, `429`). See [Authentication, rate limits and transforms](../guide/policies.md).

### Limits, admin and telemetry

`limits` sets process-wide bounds (header size, body size, in-flight requests). The optional `admin` section enables the [admin API](../guide/admin-api.md). The optional `telemetry` section configures tracing.

## From file to live traffic

### Snapshots and atomic reload

Ferrum never edits routing state in place. Each configuration is read, parsed, validated, compiled and checked, and only then published as one immutable **snapshot**. Every request captures the current snapshot when it starts and keeps it until it ends, so a request is never routed with half of an old configuration and half of a new one.

Publication is atomic: the process swaps one pointer. If any earlier step fails, nothing changes and the previous snapshot keeps serving. This is why a bad `SIGHUP` reload is rejected safely. Long-lived streams keep their old snapshot until they finish.

State that changes constantly, such as endpoint health, connection pools and rate-limit buckets, lives outside the snapshot and has bounded size.

### Revisions

Every published snapshot has a monotonically increasing **revision** (`config_revision` metric, `revision` field in each access log line). A rollback publishes the old content under a new, higher revision. The admin API compares an expected revision, so two writers cannot silently overwrite each other.

### Last-known-good

With `admin.persistenceDir` set, the gateway writes each committed revision to disk (temporary file, fsync, rename) and, after a crash or restart, recovers and validates it before serving. That persisted state is the **last-known-good** configuration. Without the admin API, the YAML file you started with is the source of truth.

### What a reload can and cannot change

Routes, upstreams, policies, TLS certificate content and most limits reload live. Listeners, `limits.maxInFlight`, `limits.maxConnections` and the `admin` section need a restart, and a reload that changes them is refused. See [Reload, drain and lifecycle](../guide/lifecycle.md).

## Data plane and control plane

The **data plane** is the part that handles requests: `ferrum`. The **control plane** decides what configuration the data plane runs.

- In **standalone** mode, the control plane is you: a YAML file, `SIGHUP` and optionally the admin API. One process does everything.
- In **Kubernetes** mode, the control plane is `ferrum-controller`. It turns Gateway API objects into a Ferrum configuration and delivers it to the data-plane pods.

The data plane never calls the control plane while handling a request. If the controller is down, the gateways keep serving the last configuration they applied.

## Gateway API mapping

In Kubernetes, you write Gateway API objects instead of Ferrum YAML.

| Gateway API | Ferrum |
|---|---|
| `GatewayClass` `ferrum` | Selects this controller (`controllerName: ferrum.io/gateway-controller`). |
| `Gateway` | One data-plane Deployment, one Service and one configuration. Each `listeners[]` entry becomes a listener. |
| `HTTPRoute`, `GRPCRoute` | Routes. Matches, filters and weighted `backendRefs` map onto route fields and upstreams. |
| `backendRefs` to a `Service` | An upstream whose endpoints come from the Service's EndpointSlices. |
| `ReferenceGrant` | Permission for a route to reference a Service in another namespace. |

The controller compiles a complete Ferrum configuration for each Gateway and writes it to a per-Gateway Secret. Each pod applies a new revision through the same validate-and-publish path as a standalone reload, then reports **ACK** (applied) or **NACK** (rejected) into a status ConfigMap. The Gateway reports `Programmed=True` only when the pods have acknowledged the current revision. See [Gateway API controller](../kubernetes/overview.md) and [Architecture overview](../architecture/overview.md).

## Tenants

A **tenant** is a delegated party that owns a slice of the configuration: some hosts, a route budget, a rate, and the networks its upstreams may reach. A platform team defines tenants in a `tenancy` section (standalone) or in a policy ConfigMap (Kubernetes). A tenant's routes are validated against its claims and budgets before they are published, and a bad tenant route is excluded instead of blocking everyone else.

Tenants are off by default. When on, isolation is logical inside one shared process: tenants share CPU and memory. A tenant that needs hard isolation should own its own Gateway, and therefore its own data plane. See [Multi-tenancy](../guide/multi-tenancy.md).

## Next steps

- [Configuration overview](../guide/configuration.md)
- [Architecture overview](../architecture/overview.md)
