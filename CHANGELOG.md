# Changelog

All notable changes to Ferrum Gateway are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Ferrum Gateway follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html); until 1.0, minor versions may contain breaking changes.

## [Unreleased]

### Added

- **Distributed rate limits (FR-19), pilot.** One token bucket shared by every gateway process or data-plane pod that serves a route (or a delegated tenant), kept in a Redis 7 primary over TLS with a scoped ACL user. One atomic `EVALSHA` per eligible request; each limit declares `failureMode: open` or `closed`, and a bounded connection pool, per-check timeout and circuit breaker keep a slow or failed Redis from stalling traffic. Standalone: top-level `rateLimitBackend` and `distributedRateLimits`. Kubernetes: the platform policy file in the Helm values `distributedRateLimit.*` (controller flag `--rate-limit-policy`), with targets per HTTPRoute, GRPCRoute or tenant and a per-Gateway credentials Secret. Generations fence parameter changes; rollback is a roll-forward with a higher generation. New metrics `distributed_rate_limit_*`, `tenant_distributed_rate_limit_checks_total`, `ferrum_controller_ratelimit_policy_loaded` and `ferrum_controller_ratelimit_targets`. Off by default; configurations without these keys behave exactly as before. No new crates and no cargo feature.
- **JWT authentication on Kubernetes (FR-12).** The Helm values `jwt.*` (controller flag `--jwt-policy`) bind JWT policies to HTTPRoutes and GRPCRoutes by name. Keys come from an https JWKS URL or are given inline (public keys only). A targeted route is served with its policy or refused, tenant limits (`jwksHosts`, `maxJwksUrls`, `maxRateLimitKeys`) apply, and an invalid policy stops the controller at start. New metrics `ferrum_controller_jwt_policy_loaded` and `ferrum_controller_jwt_targets`. Off by default. Routes that no policy names stay unauthenticated; read [the guide](https://github.com/aupv9/ferrum-gateway/blob/main/docs/book/src/kubernetes/jwt-authentication.md) before relying on it.
- Book pages: [Distributed rate limiting](https://github.com/aupv9/ferrum-gateway/blob/main/docs/book/src/guide/distributed-rate-limiting.md), [on Kubernetes](https://github.com/aupv9/ferrum-gateway/blob/main/docs/book/src/kubernetes/distributed-rate-limiting.md) and the [runbook](https://github.com/aupv9/ferrum-gateway/blob/main/docs/book/src/operations/distributed-rate-limiting.md); configuration, controller and metrics references updated.

- A tenant can upload JSON Web Key Sets and HMAC secrets as assets, so `auth.jwt` works in a tenant slice with `jwks.file` or `hmacSecretFile`. Only PEM files were accepted, and the default budget does not allow a JWKS URL.

### Changed

- Routes with the same JWKS URL and settings share one key store and one background refresh, instead of one per route. A route added by a reload starts with the keys already loaded.
- A failed JWKS refresh is logged on stderr when the outcome changes. It was silent before.

### Fixed

- **Private registries on Kubernetes:** `imagePullSecrets` now reach the data-plane pods, through the new controller flag `--data-plane-image-pull-secrets`. They were set on the controller only, so every Gateway stayed in `ImagePullBackOff`. The Secret must exist in the namespace of each Gateway; `dataPlane.imagePullSecrets` overrides the names. An installation that sets `imagePullSecrets` rolls its data planes once on upgrade.
- An HTTPRoute and a GRPCRoute with the same Service port no longer share one upstream protocol. The older route decided it for both, so an HTTP/1.1 server answered `502` on the HTTPRoute, or gRPC calls went out over HTTP/1.1. The upstream of a GRPCRoute backend without `appProtocol: kubernetes.io/h2c` is now named `<namespace>/<service>:<port>-h2c`: adjust dashboards that select it by the `upstream` label, and tenants' `maxUpstreams` and `maxEndpoints` if a Service is shared this way.
- One bad object no longer stops all changes to a Kubernetes Gateway:
  - A TLS Secret the data plane cannot serve (broken PEM, wrong or encrypted key, weak key) refuses its listener with `InvalidCertificateRef`. Two certificates with a common DNS name on one port work: the name goes to the listener with that `hostname`, else to the first one.
  - An expired certificate stays served instead of blocking every later revision and keeping new pods from starting. Watch `tls_certificate_expiry_timestamp_seconds`. The standalone gateway still refuses expired certificates.
  - More than 64 invalid routes are left out like any smaller number.
  - A platform route to a tenant's Service counts against that tenant's `maxUpstreams` and `maxEndpoints`, and is refused with `TenantQuotaExceeded` when they are exhausted.
  - Service references between tenants work when namespace and Service name together are longer than about 120 characters. The upstream id of such a Service now ends in a digest.
- `status.addresses` of a Gateway is kept while an invalid configuration leaves the last good revision serving. It was removed, which made DNS automation drop the records.
- Tenant routes no longer count twice against the route pool, which refused valid configurations when the tenants' `maxRoutes` almost filled it (standalone and Kubernetes).
- **Security:** an `hmacSecretFile` replaced in place now takes effect on reload. The reload was reported as applied, but the old secret stayed valid and tokens signed with the new one got `401` until a restart or another change to the route's `jwt` section.
- **Security:** a reload or admin API write that changes, adds or removes the `admin` section is refused (`422` on the API), as documented. It was reported as applied while the running admin server kept accepting the old token and identities. Clients that `PUT` a configuration without the `admin` section must now include it unchanged; `GET /v1/config` returns it.
- After a restart, the `admin` section of the configuration file replaces the one in the persisted state and its history, so `GET /v1/config` shows the section in use and writes and rollbacks keep working after it was changed.
- Tenant-route references are validated against the composed configuration (found by the FR-19 integration suite).
- A circuit breaker decides a half-open trial when the response headers arrive. One long-lived response (WebSocket, event stream, gRPC stream) used to hold the trial slot, and every other request got `503` until it ended.
- Slow uploads no longer open the circuit of a healthy backend: a `504` or `413` the gateway makes itself is neutral, and so is a read timeout while the client is still sending. An elapsed `backendTimeoutMs` after the response headers now counts as a failure; it counted as a success.
- `backendTimeoutMs` no longer cuts an open WebSocket. For a WebSocket handshake it now bounds the connect only; `timeoutMs` bounds the wait for the `101`.
- A retry goes to an endpoint the request has not tried yet. With unequal weights or `leastActiveRequests` it could return to the one that had just failed.
- Answers the gateway makes itself (redirects, `401`, `403`, `429`, `5xx`) carry the route's CORS headers. Without them a browser hides the status from the page.
- `policy_reject_total` reports the documented reasons. Every JWT refusal except `expired`, `not_yet_valid` and `missing_claim` was counted as `other`; alerts that match `other` need an update.
- A request mirrored from an HTTP/2 upstream to an HTTP/1 one is sent as `HTTP/1.1`. Its request line said `HTTP/2`.
- Idle Redis connections that a middlebox dropped silently are no longer reused: TCP keepalive (15 s / 5 s), a 30 s idle cap, and a silent loss after at least 1 s idle no longer counts towards the breaker (FR-19 F-2).
- With `admin.persistenceDir`, a restart applies the listeners, `limits.maxInFlight` and `limits.maxConnections` of the configuration file. The persisted ones came back, and a reload with the new ones was refused with "restart the process", so they could never be changed.
- A tenant that rotates a certificate to a new key no longer loses it between the two uploads. The first file waits (`202`, `pending`) and the old pair stays in service until the second one arrives. An upload that would take a served certificate or route out is refused with `422 asset_unusable`; it was accepted with `200`.
- **Security:** `GET /v1/config` and the tenant views hide the values of credential headers such as `x-api-key`. A view that is edited and sent back keeps them.
- **Security:** `chmod` alone on a tenant token file is noticed: a token file that becomes readable by others is disabled at once, and one that is fixed works again. Both needed a rewrite of the file.
- **Security:** SIGHUP reloads, and admin API writes refused for their `If-Match`, query or body size, are recorded in the audit log.

### Known limitations

- FR-19 is a pilot feature: the [pilot verdict](https://github.com/aupv9/ferrum-gateway/blob/main/docs/distributed-rate-limiting-pilot.md) is GO WITH CONDITIONS for an isolated canary only. Evidence is single-host; the disabled-path regression gate is inconclusive.
- In delegated mode, a platform rollback restores distributed entries already pruned with a tenant route; re-apply the intended platform document.
- Downgrading to a binary without FR-19 makes it read the persisted admin state as corrupt (exit 1); move `state.json` and `state.prev.json` aside first. See the runbook.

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
