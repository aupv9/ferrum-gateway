<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo/ferrum-logo-dark.svg">
    <img src="docs/assets/logo/ferrum-logo.svg" alt="Ferrum Gateway" width="460">
  </picture>
</p>

<p align="center">
  <strong>A Rust reverse proxy, API gateway and Kubernetes Gateway API controller, built on Pingora.</strong>
</p>

<p align="center">
  <a href="https://github.com/aupv9/ferrum-gateway/actions/workflows/ci.yml"><img src="https://github.com/aupv9/ferrum-gateway/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/aupv9/ferrum-gateway/actions/workflows/supply-chain.yml"><img src="https://github.com/aupv9/ferrum-gateway/actions/workflows/supply-chain.yml/badge.svg?branch=main" alt="Supply chain"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License: Apache-2.0"></a>
  <a href="rust-toolchain.toml"><img src="https://img.shields.io/badge/rust-1.98.1-orange?logo=rust" alt="Rust 1.98.1"></a>
  <a href="docs/book/src/kubernetes/conformance.md"><img src="https://img.shields.io/badge/Gateway%20API-v1.7.0%20conformant-326ce5?logo=kubernetes&logoColor=white" alt="Gateway API v1.7.0"></a>
  <img src="https://img.shields.io/badge/status-pre--1.0-yellow" alt="Status: pre-1.0">
</p>

<p align="center">
  <a href="docs/book/src/introduction.md">Documentation</a> ·
  <a href="docs/book/src/getting-started/quickstart-standalone.md">Quick start</a> ·
  <a href="docs/book/src/kubernetes/overview.md">Kubernetes</a> ·
  <a href="docs/book/src/reference/configuration.md">Configuration</a> ·
  <a href="docs/book/src/project/roadmap.md">Roadmap</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

Ferrum Gateway is a memory-safe edge proxy for HTTP and gRPC traffic. One binary, `ferrum`, runs as a standalone reverse proxy and API gateway configured from a YAML file. A second binary, `ferrum-controller`, turns it into a Kubernetes [Gateway API](https://gateway-api.sigs.k8s.io/) implementation that provisions and configures a data plane for every `Gateway`. Both are built on Cloudflare's [Pingora](https://github.com/cloudflare/pingora) framework and need no database or external cache.

## Features

**Traffic management**
- HTTP/1.1 and HTTP/2 proxying with streaming bodies; qualified WebSocket and gRPC (h2 and h2c).
- Host, path, method and header routing compiled into immutable snapshots.
- Weighted and least-active load balancing with connection pooling.

**Resilience**
- Active and passive health checks, safe retries with a retry budget, circuit breaking.
- Per-route timeouts and overflow limits; header, keep-alive, handshake and shutdown budgets against slow clients.
- Atomic reload on `SIGHUP` with last-known-good fallback, graceful drain on `SIGTERM`.

**Security**
- TLS termination with SNI certificate selection and certificate hot swap.
- JWT/JWKS authentication, local rate limits, header transforms.
- Admin API protected by token or mTLS, with an audit log and persisted last-known-good config.

**Observability**
- Prometheus metrics, structured JSON access logs, OpenTelemetry tracing (OTLP/HTTP).

**Kubernetes**
- Gateway API v1.7.0: GATEWAY-HTTP Core and Extended (mirroring, CORS, retries, backend timeouts and more) and GATEWAY-GRPC Core and Extended conformance, all passing.
- One data-plane Deployment per `Gateway`, config distributed through a Secret with ACK/NACK status, leader election, a Helm chart.

**Multi-tenancy (alpha)**
- Tenant-owned routes and upstreams, per-tenant budgets, SSRF destination policy and tenant-scoped admin tokens, with logical isolation inside one process.

## Status

Ferrum Gateway is **pre-1.0**. The current release is [v0.1.0](https://github.com/aupv9/ferrum-gateway/releases/tag/v0.1.0): a signed image and Helm chart on `ghcr.io` and Linux binaries ([installation](docs/book/src/getting-started/installation.md)). The feature set above is implemented and tested: more than 900 Rust tests plus integration, security and tenant suites run in CI on native Linux amd64 and arm64, and the Kubernetes controller passes the Gateway API conformance suite. What is still missing before a stable release: a 72-hour soak and benchmarks on dedicated hosts against an NGINX baseline. Until then, evaluate it outside critical paths. See [Roadmap and status](docs/book/src/project/roadmap.md).

## Quick start

### Standalone

You need the Rust toolchain (selected by [`rust-toolchain.toml`](rust-toolchain.toml)) and the native build dependencies: a C compiler, CMake and OpenSSL headers ([details](docs/book/src/getting-started/installation.md)).

```sh
cargo build --release --locked -p ferrum-bin

./target/release/ferrum check config/examples/standalone-http.yaml   # validate the configuration
./target/release/ferrum run   config/examples/standalone-http.yaml   # SIGHUP reloads, SIGTERM drains
```

The [standalone quick start](docs/book/src/getting-started/quickstart-standalone.md) walks through a first route, metrics, reload and shutdown.

### Kubernetes

Install the released chart; it uses the matching multi-arch image from `ghcr.io` and also installs the Gateway API v1.7.0 CRDs.

```sh
helm install ferrum oci://ghcr.io/aupv9/charts/ferrum-gateway --version 0.1.0 --namespace ferrum-system --create-namespace
```

To run a development build instead, build the image with the `kubernetes` feature, load it into every node and install the chart from the checkout ([Installing with Helm](docs/book/src/kubernetes/helm.md)).

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: web}
spec:
  gatewayClassName: ferrum
  listeners: [{name: http, port: 80, protocol: HTTP}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: web}
spec:
  parentRefs: [{name: web}]
  rules: [{backendRefs: [{name: my-service, port: 8080}]}]
```

The [Kubernetes quick start](docs/book/src/getting-started/quickstart-kubernetes.md) covers a complete local setup with k3d.

## Architecture

```mermaid
flowchart LR
  subgraph cp[Control plane]
    C[ferrum-controller] -->|watches| API[(Kubernetes API<br/>Gateway, HTTPRoute, GRPCRoute)]
    C -->|compiled config| S[config Secret]
  end
  subgraph dp[Data plane, one Deployment per Gateway]
    F[ferrum] -->|routes| U1[Service A]
    F --> U2[Service B]
  end
  S -->|watch, validate, swap| F
  F -->|ACK / NACK| CM[status ConfigMap]
  Client((Clients)) --> F
```

In standalone mode the same `ferrum` binary reads a YAML file instead of a Secret. Each configuration is validated and compiled into an immutable routing snapshot that is swapped atomically, so in-flight requests finish on the version they started with. More in [Architecture](docs/book/src/architecture/overview.md).

## Documentation

The documentation is an [mdBook](https://rust-lang.github.io/mdBook/) in [`docs/book`](docs/book/src/SUMMARY.md). Read it on GitHub or build it locally with `mdbook serve docs/book`.

| | |
|---|---|
| [Getting started](docs/book/src/getting-started/installation.md) | Installation, standalone and Kubernetes quick starts, core concepts |
| [User guide](docs/book/src/guide/configuration.md) | Routing, TLS, upstreams, resilience, policies, lifecycle, admin API, observability, multi-tenancy |
| [Kubernetes](docs/book/src/kubernetes/overview.md) | Controller, Helm, routes, conformance, data planes, troubleshooting |
| [Operations](docs/book/src/operations/production.md) | Production checklist, security hardening, performance and limits, releases |
| [Reference](docs/book/src/reference/configuration.md) | Configuration, CLI, environment variables, metrics, admin API, controller and Helm values |

Design and evidence: [product requirements](docs/PRD.md), [technical design](docs/TDD.md), [architecture decisions](docs/adr/README.md), [acceptance evidence](docs/ACCEPTANCE.md) and [benchmarks](docs/benchmarks/).

## Performance

Measurements so far are **indicative, from one shared laptop host**, and are not a substitute for dedicated-host benchmarks: on that host the gateway held 100,000 concurrent connections at default timeouts, and the TDD test matrix (HTTP/1.1 rates up to 12,000 requests/s, 1 MiB bodies, HTTP/2, up to 1,000 routes and 1,000 connections) completed with 0 errors in 47.4 million requests. Methods, raw results and limits are in [Performance and limits](docs/book/src/operations/performance.md). No NGINX comparison has been run yet.

## Project layout

| Path | Contents |
|---|---|
| [`crates/`](crates) | The workspace: `ferrum-bin` (CLI), `ferrum-proxy` (Pingora data plane), `ferrum-config`, `ferrum-router`, `ferrum-upstream`, `ferrum-policy`, `ferrum-telemetry`, `ferrum-admin`, `ferrum-tenancy`, `ferrum-model`, and the Kubernetes crates `ferrum-controller`, `ferrum-gwapi`, `ferrum-k8s-contract`, `ferrum-k8s-provider` ([crate map](docs/book/src/architecture/crates.md)) |
| [`config/examples/`](config/examples) | Example configurations for the standalone gateway and tenant slices |
| [`deploy/`](deploy) | Container image build and the Helm chart |
| [`tests/`](tests) | Integration, security, tenant, Kubernetes smoke, conformance, fuzzing and scale suites |
| [`docs/`](docs) | Documentation book, design documents, ADRs and evidence |

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the development setup and the checks a pull request must pass, and follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

Ferrum Gateway is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
