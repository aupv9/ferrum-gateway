# Changelog

All notable changes to Ferrum Gateway are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Ferrum Gateway follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html); until 1.0, minor versions may contain breaking changes.

## [Unreleased]

### Added

- JSON Schemas (draft-07) for the gateway configuration, the tenant slice and the tenancy policy, so editors such as VS Code with yaml-language-server complete keys, explain them and flag mistakes while you type. `ferrum schema config|tenant-slice|tenancy` prints them; releases attach them; `config/examples/` reference them. They are derived from the model types and the validators' own limits, and cover structure and per-object rules; `ferrum check` stays authoritative for references, conflicts and files (ADR-008).
- `ferrum admin`, a client for the admin API: `status`, `get`, `validate`, `diff`, `apply`, `rollback`, `metrics` and the tenant commands, over loopback HTTP, mutual TLS or a Unix socket. `apply` shows a diff of the canonical documents, asks before writing (or takes `--yes`), writes nothing when nothing changed, and sends `If-Match` with the revision it compared against, so a concurrent change stops it with exit code 4 instead of being overwritten. See the new guide page "Managing a running gateway with `ferrum admin`".

### Fixed

- `GET /v1/config` output can be written back again when a route sets `cors.allowCredentials: true`. Redaction turned that boolean into the string `"[redacted]"` (its key contains `credential`), so the edited document was refused with 422. Only strings are redacted now.
- Admin API documentation: a read-only identity cannot call `config:validate` (403), a tenant's `config:validate` spends the tenant's write budget, a request without `Content-Type` is read as YAML (which accepts JSON), and configuration bodies are capped at 1 MiB whatever `maxBodyBytes` says.

## [0.1.0] - 2026-12-11

First release. It summarizes the initial development line.

### Added

**Standalone gateway (`ferrum`)**
- YAML configuration with `ferrum check` (schema and cross-references) and `ferrum check --deep` (also referenced files), and exit codes 0/1/2.
- HTTP/1.1 and HTTP/2 proxying on Pingora with streaming bodies; HTTPS listeners with SNI certificate selection and certificate hot swap.
- Host, path and header routing compiled into immutable routing snapshots.
- Weighted and least-active load balancing, active and passive health checks, safe retries with a retry budget, circuit breaking, per-route timeouts and overflow limits.
- JWT/JWKS authentication, local rate limits and header transforms.
- Qualified WebSocket and gRPC (h2 and h2c) proxying.
- Atomic configuration reload on SIGHUP with last-known-good fallback; graceful drain on SIGTERM; header, keep-alive, handshake and shutdown budgets.
- Prometheus metrics, structured JSON access logs (written in batches) and OpenTelemetry tracing over OTLP/HTTP.
- Admin API with token or mTLS authentication, an audit log and a persisted last-known-good configuration.

**Kubernetes (`ferrum-controller` and Helm chart)**
- Gateway API controller that provisions one data-plane Deployment and Service per `Gateway` and distributes compiled configuration through a per-Gateway Secret, with ACK/NACK reporting through a status ConfigMap and leader election.
- Gateway API v1.7.0 conformance: GATEWAY-HTTP Core and Extended (including request mirroring, CORS, retries and backend timeouts) and GATEWAY-GRPC Core and Extended, all passing.
- Route admission at the compiled-route cap: admitted routes keep their slots across restarts and leader changes; excess routes report `Accepted=False` with reason `RouteLimitExceeded`.
- Helm chart with RBAC, PodDisruptionBudget, ServiceMonitor and configurable data-plane resources.

**Multi-tenancy (alpha)**
- Tenant ownership of routes and upstreams, per-tenant budgets (routes, upstreams, endpoints, certificates, in-flight requests, WebSocket connections, request rate and configuration write rate), destination policy against SSRF, delegated configuration and tenant-scoped admin tokens. Isolation is logical, inside one shared process.

**Project**
- CI on native Linux amd64 and arm64; supply-chain checks (`cargo audit`, `cargo deny`, CycloneDX SBOMs, system OpenSSL linkage).
- Fuzzing targets for configuration parsing, tenant slices, routing, host normalization, Gateway API translation, the Kubernetes config contract, JWT verification and admin request bodies; integration, security, tenant and pilot test suites.
- Single-host, indicative scale and soak evidence (100k concurrent connections held, TDD section 16 matrix, churn soaks) in `docs/benchmarks/`.
- Apache License 2.0, documentation book (`docs/book`), logo and community health files.
- Release workflow: a linux/amd64 and linux/arm64 image on ghcr.io (each platform built natively, with build provenance and a CycloneDX SBOM attestation), the Helm chart as an OCI artifact on ghcr.io, Linux binaries and `SHA256SUMS`, all signed keylessly with cosign. The chart installs the image of its own release by default.

### Fixed

- Gateway API `timeouts.request: 0s` now disables the request timeout, as the specification and this documentation say. It was dropped, so the 30-second default applied and ended every Server-Sent Events stream after 30 seconds (F-046). `timeoutMs: 0`, previously refused, means the same in standalone configurations: no end-to-end deadline, each idle gap bounded by 5 minutes. Tenant routes can't use it.
- Platform GRPCRoutes get no end-to-end deadline. A GRPCRoute has no `timeouts`, so every call, streaming ones included, ended at the 30-second default, which clients saw as an HTTP/2 reset (`UNKNOWN`); gRPC clients carry their own deadline (F-047).

### Security

- Request paths are normalized before routing, and the normalized path is forwarded upstream. Before this, a route's policy (for example JWT on `pathPrefix: /admin`) could be skipped by spelling the path differently (`/%61dmin`, `/./admin`, `//admin`, `/x/../admin`, `/admin;x`, `/admin%2Fx`) when a catch-all route existed and the backend normalized paths. Escapes of unreserved characters are now decoded and other escapes uppercased; dot segments, empty segments, `;` and encoded slashes (`%2F`, `%5C`) are rejected with `400`.
- **Behavior change:** such paths now get `400`, and route `path`/`pathPrefix` values must be canonical. APIs that need `%2F` inside a segment can set `limits.escapedSlashes: keep`.

### Known gaps before a stable release

- No 72-hour soak, no dedicated-host benchmarks and no NGINX baseline comparison yet.

[Unreleased]: https://github.com/aupv9/ferrum-gateway/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/aupv9/ferrum-gateway/releases/tag/v0.1.0
