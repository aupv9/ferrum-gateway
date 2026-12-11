# Ferrum Gateway — Technical Design Document

Version 0.1 | Proposed | 2026-12-04

## 1. Architectural decisions
ADR-001: Pingora owns protocol parsing, listeners, proxy lifecycle and upstream pooling. Ferrum owns routing, policies and configuration. Pin a security-patched released version after compatibility spike; do not fork initially.
ADR-002: Single process standalone, multi-threaded runtime; separate Kubernetes reconciler later. No database or Redis on default request path.
ADR-003: Immutable compiled routing snapshot in ArcSwap; mutable health, pools and quota state live separately with bounded cardinality.
ADR-004: YAML first, versioned JSON-compatible schema; no NGINX syntax compatibility. Admin API uses JSON. Kubernetes is an alternate configuration provider, not a second routing engine.
ADR-005: TLS backend selected after testing supported Pingora features, certificate hot swap and platform build. HTTP/3, WASM and cache are optional later modules.

## 2. Architecture
```mermaid
flowchart TD
 C[Client] --> L[Pingora listener TLS HTTP]
 L --> R[Request context and route matcher]
 R --> P[Policy chain]
 P --> B[Load balancer]
 B --> U[Pingora upstream pool]
 U --> S[Backend services]
 F[File or admin provider] --> V[Validate and compile]
 K[Kubernetes reconciler] --> V
 V --> A[Atomic snapshot]
 A -.-> R
 H[Health scheduler] --> B
 R --> M[Metrics logs traces]
```
Data plane never synchronously calls control plane. Config publication is serialized; each request captures an Arc snapshot. Listener changes requiring socket replacement use controlled upgrade, not ordinary route hot reload.

## 3. Workspace
```text
ferrum/
  Cargo.toml
  Cargo.lock
  crates/
    ferrum-bin/         # bootstrap, CLI, shutdown
    ferrum-model/       # serde config types, IDs, validation errors
    ferrum-config/      # providers, compiler, revision manager
    ferrum-router/      # immutable host/path index
    ferrum-upstream/    # health, weights, pool identity
    ferrum-policy/      # policy contracts and implementations
    ferrum-proxy/       # Pingora adapter, request context
    ferrum-telemetry/   # metrics, logs, traces
    ferrum-admin/       # optional admin API
    ferrum-controller/  # later, kube-rs reconciler
  config/examples/
  tests/{integration,security,conformance}/
  benchmarks/
  deploy/{docker,helm}/
  docs/adr/
```
Dependencies flow model <- config/router/upstream/policy <- proxy <- bin. Controller consumes model and transport contracts, not Pingora internals. Use Cargo workspace, Tokio, Serde, ArcSwap, tracing, Prometheus exporter, Axum admin (later), kube-rs (later). Select versions via lockfile and compatibility tests.

## 4. Config contract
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
    timeoutMs: 30000
upstreams:
  - id: order-service
    endpoints:
      - address: '127.0.0.1:9001'
        weight: 1
      - address: '127.0.0.1:9002'
        weight: 3
    tls: false
    healthCheck:
      path: /health
      intervalMs: 5000
      timeoutMs: 1000
      unhealthyThreshold: 3
      healthyThreshold: 2
limits:
  maxHeaderBytes: 32768
  maxBodyBytes: 10485760
  maxInFlight: 10000
```
Schema rejects unknown fields, duplicate IDs, invalid ports/weights, dangling references, conflicting routes and invalid certificates. Limit config size and route count. Secrets use file references; do not embed key material in logs or API responses. Public TLS listener example to be added after backend selection. Example above is local HTTP only.

## 5. Routing and request flow
Normalize host case and validated authority; reject ambiguous or malformed authority. Exact host > longest matching wildcard > explicit catch-all; exact path > longest segment prefix; explicit priority only where defined; reject unresolved ties. Query string preserved. The request path is normalized once and the normalized path is both matched and forwarded: escapes of unreserved characters are decoded and other escapes uppercased; dot segments (also encoded), empty segments, `;`/`%3B` and, by default, `%2F`/`%5C` are rejected with 400 (`limits.escapedSlashes: keep` forwards encoded slashes undecoded instead). Encoded slashes are never decoded. Route paths must be canonical. Kubernetes route precedence is compiled according to Gateway API, not standalone custom precedence.

1. Accept connection with connection cap, header deadline and TLS policy.
2. Create request context, pin snapshot, assign request ID, enforce header/body constraints.
3. Sanitize hop-by-hop and untrusted forwarding headers; resolve host/path.
4. Evaluate auth, quota and routing policies; reject locally when needed.
5. Select eligible endpoint, acquire bounded concurrency permit and establish/reuse peer connection.
6. Stream request/response with backpressure; avoid buffering full body.
7. Release permit on success, error or cancellation; record status and timing once.

## 6. Rust contracts (illustrative, not compiled)
```rust
struct Snapshot {
    revision: u64,
    routes: RouteIndex,
    upstreams: UpstreamIndex,
}
struct RequestContext {
    snapshot: std::sync::Arc<Snapshot>,
    route_id: Option<RouteId>,
    attempt: u8,
    deadline: std::time::Instant,
}
trait ConfigCompiler {
    fn compile(&self, raw: RawConfig) -> Result<Snapshot, ConfigError>;
}
```
ProxyHttp integration: new_ctx creates context; request_filter validates and evaluates policies; upstream_peer resolves peer; upstream_request_filter applies forwarding transforms; response_filter handles response policies; logging records outcome. Retry/error callbacks must be mapped to the pinned library API during spike. Avoid holding locks over await. Use RAII for active requests and cancellation. No unsafe code in first-party crates unless reviewed and documented.

## 7. Upstream, health and resilience
Weighted round robin selects only healthy endpoints. Health state uses endpoint identity including TLS policy; removed endpoints drain, then expire. Active checker with jitter and bounded concurrent probes, consecutive thresholds; passive failures classify connection errors separately from application 4xx. Initial state unknown: conservative health policy with startup readiness and bounded probes. No healthy endpoints -> 503. Connect/protocol failures -> 502; upstream deadline -> 504; no matching route -> 404; admission limit -> 429 or 503 by policy. Once response committed, abort stream rather than fabricate a second status.
Retry default off for unsafe methods; allow at most one additional attempt for eligible idempotent requests with replayable body, remaining deadline and no response commitment. Never replay partially sent non-idempotent data automatically. Limit retry amplification by budget. Circuit breaker (v0.2) closed/open/half-open per upstream, bounded half-open probes. Connection pool keys include destination, SNI, trust and tenant isolation context; verify Pingora semantics before relying on reuse.

## 8. Configuration lifecycle
Read -> parse -> schema validate -> resolve -> compile -> preflight -> publish -> observe. Single writer serializes updates; compare expected revision. ArcSwap publication makes request routing consistent within a process. Persist last known good via temp file, fsync and rename when admin persistence enabled; recover and validate on startup. Define committed vs applied revisions; if crash between persistence and publication, recover from committed revision. Rollback publishes old content under a new monotonically increasing revision. Restrict snapshot retention; in-flight long streams hold old snapshots and require memory monitoring. Security revocations may require targeted connection termination; ordinary reload is not immediate revocation.

## 9. Admin API (v0.2)
| Method/path | Semantics |
|---|---|
| GET /v1/config | Redacted config and current revision |
| POST /v1/config:validate | Validate without mutation |
| PUT /v1/config | Full replacement, If-Match revision required |
| POST /v1/config:rollback | Publish historical revision as new revision |
| GET /v1/status | Applied revision, health and readiness |
| GET /healthz | Process liveness |
| GET /readyz | Valid active config and initialized listener |
| GET /metrics | Prometheus on restricted listener |
Default bind Unix socket or loopback; remote admin requires mTLS and RBAC. 400 syntax, 422 semantic invalidity, 409 revision conflict (or 412 for If-Match), 401/403 auth, 503 apply unavailable. Standardize one status per case before freeze. Error envelope: {code,message,field,requestId}. Audit actor, timestamp, prior/new revision and digest; never secrets. No default public admin access.

## 10. Policy design
Ordered phases: pre-route sanitization, route-specific authentication, tenant quota, upstream transforms, response filters and final logging. Short circuit response explicit. JWT verify issuer/audience/expiry/algorithm/signature; bounded JWKS cache and refresh, no arbitrary token-specified JWKS URLs. Local token bucket with monotonic time, capped key storage and eviction; quota per instance documented. Distributed Redis only later: atomic token bucket, tenant-prefixed keys, explicit timeouts and fail policy. WASM later with deny-by-default host capabilities, fuel, memory and wall-time limits, bounded async calls; plugin cannot bypass required security policy.

## 11. Kubernetes design (v0.3)
Controller watches GatewayClass, Gateway, HTTPRoute, Service, EndpointSlice, Secret, ReferenceGrant; scope RBAC and watch only allowed resources where possible. Work queue coalesces events; idempotent reconcile from full desired state, leader election for multiple controller replicas. Validate allowedRoutes and cross-namespace references before resolution. Compile a complete desired revision; push over authenticated transport or mounted config mechanism (spike chooses). Each data plane ACK/NACK reports revision; keep last good on invalid revisions. No claim of atomic multi-replica rollout: report convergence and support rollback. Set status conditions and observedGeneration from actual reconcile/apply results according to spec. Run pinned official Gateway API conformance profile; advertise only passing features. Handle deletion and stale endpoint events, resync after watch loss. Kubernetes Secrets not persisted in general config snapshots.

## 12. Multi-tenancy (v0.4)
Tenant ID derived from authenticated control-plane identity, not untrusted request headers. Namespace route, certificate, upstream and quota IDs. Check ownership at compile and publish; restrict cross-tenant references and upstream networks. Reserve platform-level resource budgets, cap tenant routes and connections; pool keys isolate trust boundaries. Shared process is logical isolation, not hard security isolation: dedicated deployment for untrusted workloads needing strong isolation.

## 13. Observability and operations
Metrics: requests_total{route,method_class,status_class}, request_duration_seconds histogram, upstream_connect_duration_seconds, active_requests, healthy_endpoints, config_revision, reload_total{result}, policy_reject_total{reason}, upstream_connect_failures_total{kind=refused|timeout|unreachable|other} (endpoint-attributable connect failures, fixed label set, no endpoint or route label; local resource errors are upstream_local_errors_total instead). Restrict route label cardinality; avoid raw host/path/customer IDs. JSON logs: timestamp, request_id, route, revision, upstream, status, total_ms, upstream_ms, bytes, error_class; redact secrets. OTel sampling configurable; bounded queues with drop metrics; no synchronous export. Liveness independent of backend; readiness validates serving ability. SIGTERM marks unready, stops acceptance, drains within deadline, then closes. Kubernetes termination grace exceeds drain deadline. Two or more replicas for HA.

## 14. Threat model
Assets: private keys, config authority, service network, tenant data, availability. Boundaries: client->proxy, proxy->backend, admin->config, controller->data plane. Mitigations: strict HTTP framing, Host/authority consistency, header stripping, TLS verification, slow-client deadlines, body caps, connection quotas, restricted admin, SSRF destination policy for delegated tenants, dependency audit. Regression-test known Pingora advisories including H2 authority mismatch. Treat parser CVEs as release blockers; patch promptly. Do not advertise WAF-grade protection from basic limits.

## 15. Test-driven implementation plan
| Layer | Cases | Tools / gate |
|---|---|---|
| Unit | Host/path precedence, config errors, weights, retry eligibility, quota clock | cargo test; deterministic fake clock |
| Property | Route determinism, malformed config, weight bounds | proptest |
| Integration | H1/H2, TLS, trailers, streaming, timeout, header handling | local test upstream, curl/h2 clients |
| Concurrency | Reload during active traffic, cancellation, endpoint removal | Tokio tests, stress harness |
| Security | Ambiguous framing/authority, untrusted forwarding, invalid cert, admin auth | regression suite, cargo fuzz |
| Failure injection | backend restart, half-close, slow peer, invalid config, SIGTERM | container network fault harness |
| Performance | H1/H2, TLS, small and large payload, keepalive, slow upstream | wrk2/h2load/k6, dedicated Linux |
| Kubernetes | permissions, status, reconciliation and official core suite | kind plus conformance runner |
Write failing acceptance test before implementation for each FR, implement minimal behavior, refactor and retain test. CI: fmt, clippy, unit/property/integration, dependency review, SBOM, signed image; scheduled fuzz and performance jobs. Critical paths must have explicit regression tests; coverage percentage alone is not release evidence.

## 16. Benchmark protocol
Separate load generator, gateway and upstream hosts; same topology and CPU/memory limits for baseline NGINX. Warm up 60s, measure >= 180s, repeat >= 5 times, report median and variation; run open-loop to avoid coordinated omission. Sweep concurrency and offered RPS; measure achieved throughput, errors, p50/p95/p99, CPU/request, RSS and connection reuse. Include 1KiB and 1MiB responses, TLS on/off, H1/H2, 10/100/1000 routes. Match buffering, logging, TLS, retry and pool settings. Report raw configs and commit hashes. Do not compare Linux production results to macOS development results.

## 17. Deployment and release
Build OCI multi-arch images, non-root user, read-only root FS with explicit writable state, restricted capabilities, health checks. Pin dependency versions and image digests; run Linux CI on amd64 and arm64. Local macOS development uses native build where supported or Linux container. Rolling upgrades with canary, readiness and rollback; avoid incompatible config schema updates in same release. Publish migration and security notes.

## 18. Open questions / spikes
Pingora patched release and TLS backend; certificate replacement without listener restart; WebSocket and gRPC edge behavior; dynamic DNS and pool eviction; HTTP/3 integration; config distribution transport; NGINX compatibility importer scope. These are unvalidated design assumptions, not implemented features.

## References
https://github.com/cloudflare/pingora
https://github.com/cloudflare/pingora/blob/main/docs/user_guide/phase.md
https://github.com/cloudflare/pingora/blob/main/docs/user_guide/graceful.md
https://github.com/cloudflare/pingora/security/advisories
https://github.com/cloudflare/pingora/issues/905
https://gateway-api.sigs.k8s.io/reference/api-spec/main/spec/
https://www.rfc-editor.org/rfc/rfc9110
https://www.rfc-editor.org/rfc/rfc9112
https://www.rfc-editor.org/rfc/rfc9113
