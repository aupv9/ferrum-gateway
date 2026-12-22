# FAQ

Short answers to common questions, with links to the pages that cover each topic in depth.

## Is Ferrum production ready?

Not yet. Ferrum is version 0.1.0 and pre-1.0, and the configuration schema (`ferrum.io/v1alpha1`) can still change. It has an extensive automated test suite, security and integration suites, and Gateway API conformance results. It has not had a 72-hour soak test or dedicated-host benchmarks. Evaluate it in a test environment first. See [Roadmap and status](roadmap.md) and the [Production checklist](../operations/production.md).

## How does it compare with NGINX or Envoy?

There is no measured comparison. No NGINX or Envoy benchmark has been run, so this book makes no performance claim against either. Qualitatively:

- NGINX and Envoy have years of production use, large feature sets and ecosystems. Ferrum does not.
- Ferrum's differences are its Rust and Pingora foundation, immutable-snapshot atomic reloads, a small single-binary footprint with no external dependencies, and a native Gateway API controller.
- Ferrum does not read NGINX syntax and has no plugin system (WASM and HTTP/3 are not implemented).

The repository records single-host, indicative load results. See [Performance and limits](../operations/performance.md).

## Why Pingora?

Pingora is Cloudflare's Rust proxy framework. It handles protocol parsing, listeners, the proxy lifecycle and upstream connection pooling, which are the parts that are hard to get right. Ferrum builds configuration, routing, policies and the Kubernetes integration on top and does not fork Pingora. The version is pinned exactly. See the [Overview](../architecture/overview.md) and [design decisions](../architecture/decisions.md).

## Which Gateway API features are supported?

The controller targets Gateway API v1.7.0, standard channel, and claims 31 features for the `GATEWAY-HTTP` and `GATEWAY-GRPC` profiles (Core and Extended), including request mirroring, CORS, retries, backend timeouts, redirects, rewrites, `GRPCRoute` and `ReferenceGrant`. The authoritative list is [`tests/conformance/features.txt`](https://github.com/aupv9/ferrum-gateway/blob/main/tests/conformance/features.txt). See [Conformance and supported features](../kubernetes/conformance.md). Only HTTP and gRPC routes are supported. There is no TCP, UDP or TLS route support.

## Does it need a database or Redis?

Not by default. Without distributed rate limits the request path has no database, Redis or synchronous control-plane dependency, and standalone configuration is a file, optionally persisted by the admin API to a local directory. Local rate limits apply per process, so N requests per second is per gateway instance, not across a fleet.

If you configure a [distributed rate limit](../guide/distributed-rate-limiting.md) (FR-19, pilot status), the routes it binds make one call per request to a single Redis 7 primary over TLS, and you choose per limit what happens when Redis is unavailable (`failureMode: open` or `closed`). Unbound routes, health checks, readiness and the admin API never need Redis. See the [runbook](../operations/distributed-rate-limiting.md).

## How do I reload configuration without downtime?

Edit the file, run `ferrum check`, then send `SIGHUP`. The gateway builds and validates a new snapshot and swaps it in atomically. A rejected file leaves the running configuration untouched. You can also apply changes through the [admin API](../guide/admin-api.md). Changes to listeners, `limits.maxInFlight`, `limits.maxConnections` and the `admin` section need a restart. See [Reload, drain and lifecycle](../guide/lifecycle.md) and the [standalone quick start](../getting-started/quickstart-standalone.md).

## Where are the prebuilt binaries and images?

Since v0.1.0, each release publishes a linux/amd64 and linux/arm64 image (`ghcr.io/aupv9/ferrum-gateway`), the Helm chart (`oci://ghcr.io/aupv9/charts/ferrum-gateway`) and Linux binaries on the [Releases page](https://github.com/aupv9/ferrum-gateway/releases), all signed with keyless cosign. See [Installation](../getting-started/installation.md#install-a-release) and [Building and releasing](../operations/release.md).

## What level of tenant isolation does multi-tenancy give?

Logical isolation inside one shared process. Tenants get host claims, route and rate budgets, a destination network allow-list and per-tenant metrics, but they share CPU, memory and the process. It is not a hard security boundary against a hostile tenant. For hard isolation, give a tenant its own Gateway (its own data plane) on Kubernetes, or its own process. See [Multi-tenancy](../guide/multi-tenancy.md).

## Which platforms are supported?

Linux amd64 and arm64: both build, pass the tests and the integration suites in CI on native runners. macOS (arm64) is used for development. Other platforms are untested. The container image is Debian-based.

## Which protocols are supported?

HTTP/1.1 and HTTP/2 from clients (HTTP/2 on HTTPS listeners through ALPN), HTTP/1.1 or HTTP/2 to upstreams, TLS on both sides, WebSocket upgrades and gRPC. HTTP/3 and QUIC are not supported.

## Can endpoints be host names?

Not currently. Upstream endpoints are literal IP and port pairs. In Kubernetes, the controller fills them in from `EndpointSlices`, so Services work as backends. In standalone mode, resolve the addresses yourself.

## How do I observe it?

Set `FERRUM_METRICS_ADDR` to a loopback address to serve `/healthz`, `/readyz` and Prometheus `/metrics`. Access logs are JSON on standard error. OpenTelemetry traces are optional. See [Observability](../guide/observability.md).

## How do I secure the admin API?

It is off unless you configure an `admin` section, and there are no default credentials. It binds to loopback or a unix socket with a bearer token file, or to a non-loopback address only with mutual TLS. See [Admin API](../guide/admin-api.md) and [Security hardening](../operations/security.md).

## What is the license?

Apache-2.0. See [`LICENSE`](https://github.com/aupv9/ferrum-gateway/blob/main/LICENSE).

## How do I report a bug or a vulnerability?

See [Contributing](contributing.md) for bugs and the [Security policy](security.md) for vulnerabilities.
