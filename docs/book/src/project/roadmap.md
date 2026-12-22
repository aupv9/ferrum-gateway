# Roadmap and status

Ferrum Gateway is pre-1.0; the first release is v0.1.0. This page summarizes what is implemented, what blocks a stable release, and what is planned later. The detailed engineering roadmap with evidence for every item is [docs/ROADMAP.md](https://github.com/aupv9/ferrum-gateway/blob/main/docs/ROADMAP.md); the acceptance evidence is [docs/ACCEPTANCE.md](https://github.com/aupv9/ferrum-gateway/blob/main/docs/ACCEPTANCE.md).

## Implemented

| Area | Status |
|---|---|
| Standalone gateway: routing, TLS with SNI, load balancing, health checks, retries, circuit breaking, reload and drain | Implemented, covered by unit, integration and failure tests |
| API gateway: JWT/JWKS, local rate limits, header transforms, admin API with audit and last-known-good | Implemented |
| Observability: Prometheus metrics, JSON access logs, OpenTelemetry tracing | Implemented |
| WebSocket and gRPC proxying | Qualified against local servers |
| Kubernetes Gateway API controller and Helm chart | Gateway API v1.7.0 HTTP and gRPC Core and Extended conformance passing |
| Multi-tenancy | Alpha: logical isolation inside one shared process |
| JWT authentication on Kubernetes (FR-12) | Implemented ([guide](../kubernetes/jwt-authentication.md)) |
| Distributed rate limiting (FR-19) | Pilot: GO WITH CONDITIONS for an isolated canary ([guide](../guide/distributed-rate-limiting.md), [pilot verdict](https://github.com/aupv9/ferrum-gateway/blob/main/docs/distributed-rate-limiting-pilot.md)); single-host evidence |
| Platforms | CI green on native Linux amd64 and arm64; macOS used for development |
| Releases | Signed multi-arch image and Helm chart on ghcr.io, Linux binaries, SBOMs (v0.1.0 onwards) |

## Before a stable release

These gates from the product requirements are still open:

- **72-hour soak** on a dedicated host with no unexplained memory growth or crash. Only shorter soaks (up to 60 minutes) have run so far.
- **Benchmarks on dedicated hosts against an NGINX baseline** with the same topology. Existing numbers are single-host and indicative ([Performance and limits](../operations/performance.md)).
- For distributed rate limiting also: the disabled-path regression measured on a quiet dedicated host, and Redis over a real network.

## Later (P2)

Planned after the stable line, each behind its own design and acceptance criteria:

- Distributed rate limiting follow-ups: per-identity keys, budgets shared across Gateways, other stores (the base feature is in pilot, above).
- HTTP caching with RFC 9111 semantics and bounded storage.
- WASM plugins with signed or allowlisted modules and bounded resources.
- L4 (TCP) forwarding.
- HTTP/3, only after an independent feasibility spike.

Out of scope: service mesh, developer portal, billing, NGINX module compatibility and arbitrary script execution.
