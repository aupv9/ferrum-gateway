# ADR-007 Multi-tenancy (tenant foundations)

**Status** — Accepted (implemented as v0.4-alpha; see [v0.4-multitenancy-design.md](../v0.4-multitenancy-design.md), and [ACCEPTANCE](../ACCEPTANCE.md) section 9 for deviations and open gaps).
Requirement FR-17, roadmap F-029/F-030, TDD section 12.

## Context

TDD section 12 fixes the principles (tenant from authenticated control-plane identity, namespaced IDs, ownership checks
at compile and publish, destination restriction, platform budgets, pool keys that isolate trust boundaries, shared
process = logical isolation only). It leaves open how a tenant is identified per provider, how tenant-owned objects reach
one validated snapshot, and where limits are enforced. Constraints from v0.1-v0.3:

- One immutable `Snapshot` per process (ADR-003); one write path with committed vs applied revisions (ADR-004, ADR-006);
  `ferrum_config::validate` is the choke point every provider (file, SIGHUP, admin API, Kubernetes) already crosses.
- The admin API has one shared bearer token plus optional mTLS identities with roles `ReadOnly`/`Write`
  (`AdminIdentity {subject, role}`); there is no scoping by object.
- Kubernetes mode compiles one `Config` per Gateway in a pure translator (`ferrum-gwapi`) and a bad tenant route is
  excluded with a status, never allowed to freeze the Gateway (v0.3 hardening, finding 3).
- Admission (`maxInFlight`) happens before routing, so the tenant of a request is unknown at accept time.
- Upstream endpoints are literal IPs (`Endpoint.address: SocketAddr`); the gateway itself dials other hosts only for
  JWKS URLs (`jwks.url`), which is an SSRF vector once tenants author policy.

## Decision

1. **Tenancy is an optional, additive layer.** `Config.tenancy: Option<TenancyConfig>` (platform-authored). Absent: every
   code path is the v0.3 path, byte for byte. Present: the process is in *delegated mode*; objects tagged
   `tenant: Some(id)` are tenant-owned, untagged objects are platform-owned.
2. **Tenant identity is derived, never presented.** Standalone: an admin credential maps to a scope
   (`Platform` or `Tenant(id)`): an mTLS identity entry gains `tenant`, and a tenant may have its own bearer token file.
   Kubernetes: the tenant of an object is the tenant of its namespace, taken from the namespace label
   `ferrum.io/tenant`, honoured only when the platform policy lists that tenant. Data plane: the tenant is a compile-time
   property of the matched route. No request header, host name, SNI value or query parameter ever selects a tenant.
3. **Tenants edit slices; the platform composes.** A tenant owns a `TenantSlice` (routes, upstreams, certificates) with
   slice-local IDs and its own `If-Match` revision (`PUT /v1/tenants/{t}/config`). A pure composer in `ferrum-config`
   qualifies IDs (`<tenant>/<id>`), rewrites local references, applies the deny-by-default matrix and budgets and produces
   one ordinary `Config`, which goes through the unchanged validate/persist/publish/install path. The platform config
   (`PUT /v1/config`) keeps its own revision and never contains tenant objects in admin mode.
4. **Strict at submit, lenient at compose.** A tenant submission with any violation is rejected (422, nothing stored).
   When a previously accepted slice becomes violating (platform lowered a budget, removed a listener...), the composer
   excludes only the offending objects, records `Exclusion`s visible in tenant status, and publishes everyone else
   (same philosophy as the Kubernetes translator). Platform-level invalidity is the only thing that fails a publish.
5. **Ownership is re-verified at publish.** `ferrum_config::validate` calls `tenancy::verify_composed` whenever
   `tenancy` is present, so file configs, Kubernetes configs and composed configs are all checked by the same code: host
   claims, reference matrix, destination policy, budgets, ID collisions.
6. **Destination policy is a pure value (`CompiledDestination`) used three times:** at compile (endpoint IPs, JWKS hosts),
   at connect time (picked endpoint address, health probes), and at JWKS resolution time (the resolved address is checked
   and then used for the connection, so DNS rebinding has no gap). Built-in denies (loopback, link-local/metadata,
   unspecified, multicast, ULA/NAT64/mapped forms, platform ranges) apply even when a tenant allow-list would cover them.
7. **Budgets split by where they can be enforced.** Counts (routes, upstreams, endpoints, certificates, config bytes,
   rate-limit keys, JWKS URLs, timeouts) at compile/submit; rates and concurrency (in-flight, WebSocket, aggregate RPS,
   writes per minute) at admission after route match. Platform reserve: tenant-attributed in-flight is capped by an
   aggregate semaphore of `maxInFlight - reserve`. Client connection caps are not tenant-attributable at accept time and are
   not claimed (documented residual; dedicated listener = dedicated `maxConnections`).
8. **Runtime state is already per route/upstream, and IDs are now tenant-qualified,** so rate-limit buckets, JWKS stores,
   breakers, health state and Pingora pool groups (`group_key` unique per compiled `UpstreamPool`) cannot be shared across
   tenants by accident; a test pins this. A platform upstream granted to several tenants is shared on purpose and says so.
9. **Metrics, logs, admin reads and audit carry the owning tenant only.** Tenant label cardinality is capped
   (default 64, max 256, overflow `_overflow`). Tenant identities can read only their slice, status, own audit ring and
   tenant-filtered metrics. Platform-wide endpoints are platform-only.
10. **Shared process is logical isolation.** Memory safety, CPU starvation by pathological TLS/regex-free but costly
    configs, reload cost (every publish recompiles the snapshot) and kernel-level resources are shared. Untrusted tenants
    needing hard isolation get a dedicated Gateway/Deployment (Kubernetes) or process (standalone). Documented, tested
    where measurable (reload write-rate cap).

## Consequences

- One new leaf crate `ferrum-tenancy` (types, IDs, CIDR/destination, host claims, path confinement, report types);
  model gains optional fields only (`apiVersion` stays `ferrum.io/v1alpha1`, unknown fields still rejected).
- Admin write path gains a `TenantService` that serialises writers, persists a sidecar (source of truth for slices) and
  feeds the unchanged `ConfigService`. Platform rollback restores only platform-owned content; tenants roll back their own
  slices. Rationale: a platform rollback must never silently revert tenant changes.
- Tenant-attributed metrics replace per-route global labels for tenant routes (one `route="tenant:<id>"` series) so a
  noisy tenant cannot exhaust the 128 route-label budget of everyone else.
- Grants are platform-authored in the alpha (owner consent by the platform), kind `Upstream` only. Certificates and
  secrets are never shareable across tenants. Tenant-authored grants and CRD-based policy are post-alpha.
- Kubernetes: ReferenceGrant stays necessary for cross-namespace references; across tenants a platform `Grant` is also
  required. Endpoint addresses of tenant Services pass the destination policy (a Service without selector plus a
  hand-written EndpointSlice is an SSRF primitive).

## Not decided / out of scope

Distributed rate limits, cache, WASM, L4, HTTP/3; tenant-visible access logs; per-tenant TLS listeners/binds as a
dynamic feature; billing; hard CPU/memory isolation inside one process.
