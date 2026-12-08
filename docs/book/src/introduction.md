# Introduction

<img src="images/ferrum-logo.svg" alt="Ferrum Gateway" width="420">

Ferrum Gateway is a reverse proxy and API gateway written in Rust on top of [Pingora](https://github.com/cloudflare/pingora), Cloudflare's proxy framework. This book is for operators and developers who want to evaluate, run or extend it.

Ferrum ships two programs from one workspace:

- **`ferrum`** is the standalone gateway. It reads one YAML file, validates it, and serves HTTP and HTTPS traffic. It can also run as the data plane of a Kubernetes Gateway.
- **`ferrum-controller`** is a Kubernetes controller for the [Gateway API](https://gateway-api.sigs.k8s.io/). It watches `Gateway`, `HTTPRoute` and `GRPCRoute` objects and provisions one `ferrum` Deployment per Gateway.

Pingora handles protocol parsing, listeners, the proxy lifecycle and upstream connection pooling. Ferrum adds the configuration model, routing, policies, health checking, resilience, observability and the Kubernetes integration.

## Features

### Traffic management

- Host, path, method, header and query matching with segment-aware prefixes. Exact hosts beat wildcards, and the longest path match wins.
- HTTP/1.1 and HTTP/2 listeners, HTTPS with SNI certificate selection and hot certificate rotation.
- Weighted round-robin and least-active-requests load balancing.
- Request and response header transforms, redirects, rewrites, request mirroring and CORS (used mainly through the Kubernetes mapping).
- WebSocket upgrades and gRPC proxying.

### Security

- JWT authentication with JWKS or HMAC keys (issuer, audience, expiry and algorithm checks).
- Local token-bucket rate limits per route, client IP, header or JWT claim.
- Connection, header, handshake and body budgets, with TLS to upstreams verified against a CA.
- Strict configuration parsing: unknown fields are rejected and secrets are never echoed.

### Resilience

- Active and passive health checks.
- Safe retries: only replayable requests, at most a small number of extra attempts, bounded by a retry budget.
- Per-endpoint circuit breaking.
- Per-route timeouts and bounded in-flight requests.

### Operations

- `ferrum check` validates a file without binding sockets.
- Atomic reload on `SIGHUP`: a bad file is rejected and the running configuration keeps serving.
- Graceful drain on `SIGTERM`.
- An optional admin API to validate, apply and roll back configuration, with a persisted last-known-good revision.
- Prometheus metrics, structured JSON access logs, health and readiness endpoints, and OpenTelemetry tracing.

### Kubernetes

- Gateway API v1.7.0, standard channel. The controller claims the `GATEWAY-HTTP` and `GATEWAY-GRPC` conformance profiles, Core and Extended features. See [Conformance and supported features](kubernetes/conformance.md).
- A Helm chart that installs the controller, RBAC, the Gateway API CRDs and a `GatewayClass`.
- Config distribution through a per-Gateway Secret with ACK/NACK reporting, so `Programmed` reflects what the pods applied.

### Multi-tenancy

- An optional delegated mode in which a platform team assigns hosts, budgets and destination networks to tenants.
- Isolation is logical, inside one shared process. See [Multi-tenancy](guide/multi-tenancy.md) for what that does and does not protect against.

## Project status and maturity

Ferrum is version 0.1.0 and pre-1.0. Expect changes to the configuration schema (`apiVersion: ferrum.io/v1alpha1`).

What exists today:

- A large automated test suite and Python integration and security suites run on every push. Continuous integration is green on native Linux amd64 and arm64.
- The Kubernetes controller passes the Gateway API v1.7.0 conformance suite for the claimed profiles on a k3d cluster.
- Single-host, indicative load results (up to 100,000 held connections, 47 million requests with zero errors in one study) are recorded in the repository. They are not dedicated-host benchmarks.

What does not exist yet:

- **No published binaries or container images.** The release workflow has never run. You build from source or build the image yourself. See [Installation](getting-started/installation.md).
- **No 72-hour soak test.**
- **No dedicated-host benchmarks and no comparison with NGINX or Envoy.**
- Development happens mostly on macOS. Linux is the deployment target and the CI platform.

Treat Ferrum as a project to evaluate and test, not as a drop-in replacement for a battle-tested proxy. [Roadmap and status](project/roadmap.md) has the details.

## How this book is organised

| Part | What you find there |
|---|---|
| [Getting started](getting-started/installation.md) | Install, run a gateway in five minutes (standalone or Kubernetes), learn the vocabulary. |
| [User guide](guide/configuration.md) | Task-oriented guides for listeners, routing, upstreams, resilience, policies, lifecycle, the admin API, observability and multi-tenancy. |
| [Kubernetes](kubernetes/overview.md) | The controller, Helm, routes, conformance, data-plane provisioning, tenants and troubleshooting. |
| [Operations](operations/production.md) | Production checklist, hardening, performance limits, building and releasing. |
| [Reference](reference/configuration.md) | Every configuration key, CLI command, environment variable, metric and flag. |
| [Architecture](architecture/overview.md) | How the request path and the components fit together, crate map, design decisions. |
| [Project](project/roadmap.md) | Roadmap, contributing, security policy, changelog and FAQ. |

New here? Start with [Installation](getting-started/installation.md), then [Quick start: standalone gateway](getting-started/quickstart-standalone.md) or [Quick start: Kubernetes](getting-started/quickstart-kubernetes.md).

The source is at <https://github.com/aupv9/ferrum-gateway> and is licensed under Apache-2.0.
