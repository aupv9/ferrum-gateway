# Ferrum Gateway — Product Requirements Document

Version: 0.1 | Status: Proposed | 2026-12-04

## 1. Executive summary
Ferrum is a Rust-native, self-hosted reverse proxy and API gateway, built on Pingora. Its initial differentiator is predictable resource usage, atomic configuration publication and operational simplicity. Kubernetes integration and tenant isolation follow after a stable standalone proxy. It is not an NGINX configuration-compatible rewrite.

## 2. Users and jobs to be done
| Persona | Job | Success |
|---|---|---|
| Backend engineer | Route APIs and protect services | Deploy one binary and configure without code |
| Platform engineer | Operate shared gateways | Validate, audit and roll back routing changes |
| SRE | Diagnose traffic failures | Identify upstream, route and latency cause |
| SaaS operator | Delegate routing per tenant | Prevent unauthorized cross-tenant references |

## 3. Scope and releases
P0/v0.1: standalone HTTP/1.1 and HTTP/2 reverse proxy, TLS termination, host/path routing, weighted round-robin, active/passive health checks, bounded streaming, timeout, graceful drain, atomic route reload, CLI validation, access logs and Prometheus. HTTP/2 is enabled only after dependency security and interoperability gates.
P1/v0.2: JWT/JWKS, local rate limiting, circuit breaker, admin API, OTel, WebSocket/gRPC qualification, header transforms, least-active-request balancing.
P1/v0.3: Kubernetes controller, GatewayClass/Gateway/HTTPRoute/ReferenceGrant, EndpointSlice discovery, TLS Secret rotation, status and conformance.
P2/v0.4+: scoped multi-tenancy, distributed rate limits, HTTP cache, WASM, L4 forwarding; HTTP/3 requires independent feasibility spike. No service mesh, developer portal, billing, NGINX module compatibility or arbitrary script execution in MVP.

## 4. Functional requirements
| ID | Priority | Requirement | Acceptance |
|---|---|---|---|
| FR-01 | P0 | CLI run/check/version | Invalid config returns nonzero with field path; no listeners opened by check |
| FR-02 | P0 | HTTP listener and upstream proxy | HTTP method, query and streaming body preserved; hop-by-hop headers handled correctly |
| FR-03 | P0 | Host and segment-prefix routes | Deterministic exact/wildcard precedence; /api does not match /apix |
| FR-04 | P0 | TLS and SNI | Valid certificate selected; upstream verification default on; bad certificate rejected |
| FR-05 | P0 | Weighted balancing | 1:3 distribution within statistical tolerance on 10k requests to healthy targets |
| FR-06 | P0 | Health management | Unhealthy endpoint removed within configured threshold; recovered endpoint reintroduced |
| FR-07 | P0 | Timeouts and backpressure | Bounded buffers under slow peer; exhausted capacity rejected; deadline errors mapped correctly |
| FR-08 | P0 | Safe retry | No automatic replay of POST or committed response; bounded attempts for eligible replayable requests |
| FR-09 | P0 | Atomic config updates | Bad or conflicting revision never replaces active snapshot; request pins one revision |
| FR-10 | P0 | Drain and shutdown | Stop accepting new work, finish existing requests within drain deadline |
| FR-11 | P0 | Observability | Route/status/latency metrics and structured logs; no credentials or unbounded metric labels |
| FR-12 | P1 | JWT authentication | Reject wrong issuer, audience, expiry, algorithm or signature; key rotation supported |
| FR-13 | P1 | Local rate limiting | Token bucket enforces configured burst and refill; 429 on rejection |
| FR-14 | P1 | Admin API | Authenticated revisioned config updates and rollback; audit records |
| FR-15 | P1 | gRPC and WebSocket | Streaming/trailers and upgrade tests pass before advertised support |
| FR-16 | P1 | Kubernetes integration | Standard core conformance suite passes for pinned Gateway API release |
| FR-17 | P2 | Tenant isolation | Unauthorized routes, secrets, quota and upstream references denied |
| FR-18 | P2 | WASM plugin lifecycle | Signed/allowlisted modules, bounded CPU/memory/host calls and trap handling |
| FR-19 | P2 | Distributed rate limiting | Explicit fail-open/closed policy, timeout and tenant namespace |
| FR-20 | P2 | Cache | RFC 9111 semantics, bounded storage and no private response leakage |

## 5. User workflows
Standalone: author YAML -> ferrum check -> run -> inspect metrics -> validate new revision -> atomically publish -> observe -> rollback on regression.
Kubernetes: operator creates GatewayClass and Gateway; app team attaches HTTPRoute; controller verifies permissions, compiles revision, pushes to replicas, reports actual application status. Deleted routes are removed after reconciliation.

## 6. Nonfunctional requirements and measurement
Proposed targets, not measured claims. Baseline NGINX and Ferrum on same dedicated Linux hosts, CPU allocation, TLS settings, log level, upstream and connection reuse. At matched offered load below saturation: p99 <= 1.10x baseline, throughput >= 0.90x, CPU/request <= 1.10x; stretch goal outperform baseline. 10k concurrent connections MVP, 100k stretch with documented OS limits. Idle RSS target <= 50 MiB for minimal config (validate runtime overhead). Config apply p99 <= 1s for 1k routes on test host excluding distribution. 72h soak before stable release, no unexplained monotonic memory growth or process crash. Gateway-caused errors <0.1% during controlled healthy-upstream test. No availability guarantee for single replica; production run at least two replicas. Avoid benchmark claims until reproducible results exist.

## 7. Security and privacy
TLS verification on, no public admin endpoint, least privilege, no default credentials, no raw authorization/cookie logging, redact sensitive query parameters, sanitize forwarding headers based on trusted proxies. Enforce header/body/connection limits. Treat config as privileged input; restrict destinations in delegated tenant mode. Supply-chain checks (SBOM, cargo audit, dependency pinning, signed images). CVE triage and security disclosure policy before public exposure. Safe Rust reduces but does not eliminate vulnerabilities.

## 8. UX / configuration
Single binary and declarative versioned YAML. Explicit error locations; unknown fields rejected. Dry run never changes active state. Document examples for Docker and Linux. No GUI requirement for MVP. Stable exit codes and documented migration notes.

## 9. Metrics of adoption
Time to first proxy <10 min in usability trial; number of external successful pilot deployments; regression-free config updates; issue response time. No fabricated demand or market share assumptions. OSS core first; hosted control plane/enterprise features are hypotheses, not committed scope.

## 10. Release gates
Alpha: P0 acceptance tests, reproducible build, dependency review, HTTP security regression tests, config rollback demo. Beta: 72h soak, failure injection, load reports and at least two pilot scenarios. Stable: documented upgrade/rollback, threat model review, no known unresolved critical vulnerabilities, operational runbook. Kubernetes support separately gated by conformance.

## 11. Risks and decisions
Pingora version compatibility, protocol edge cases, operational complexity of dynamic TLS, feature creep, competitor maturity. Start with one deployable binary, no mandatory DB/Redis, no HTTP/3 commitment until spike. Apache-2.0 and product name are proposed; check trademark and dependency licenses before release. Roadmap assumes one full-time senior engineer, not a promise.

## References
- https://github.com/cloudflare/pingora
- https://github.com/cloudflare/pingora/blob/main/docs/user_guide/index.md
- https://github.com/cloudflare/pingora/security/advisories
- https://gateway-api.sigs.k8s.io/
- https://www.rfc-editor.org/rfc/rfc9110
- https://www.rfc-editor.org/rfc/rfc9111
