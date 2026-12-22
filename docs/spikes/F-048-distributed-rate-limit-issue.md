# F-048 issue brief: distributed rate limiting (FR-19)

**Status** — proposed. Written for the feature request template
(`.github/ISSUE_TEMPLATE/feature_request.yml`) as [CONTRIBUTING](../../CONTRIBUTING.md) asks for
changes that add configuration surface, Kubernetes behavior and a new runtime dependency (Redis).
Paste the sections below into a new issue; labels `enhancement`.

**Title:** FR-19: shared token bucket across data-plane replicas (Redis, fail-open/closed)

## Problem

FR-13 `rateLimit` and the FR-17 tenant `rate` budget are enforced per process. A Gateway runs two
data-plane replicas by default (ADR-006) and standalone fleets run several processes, so a
configured "100 requests per second" admits up to 100 × replicas, and how much each replica admits
depends on how the load balancer in front of it spreads traffic. Operators who need a contractual
or backend-protecting limit on an HTTPRoute, a GRPCRoute or a whole tenant cannot express it today.
FR-19 requires an explicit fail-open/closed policy, a timeout and tenant namespacing.

## Proposal

Per-request atomic debit against one Redis primary, as frozen in
[the design](../distributed-rate-limiting-design.md) and [ADR-008](../adr/0008-distributed-rate-limiting.md):

```yaml
rateLimitBackend:
  realm: prod-eu1
  endpoint: redis.internal.example:6380
  caFile: /etc/ferrum/redis/ca.crt
  usernameFile: /etc/ferrum/redis/username
  passwordFile: /etc/ferrum/redis/password
distributedRateLimits:
  - id: orders
    routes: [orders]
    requestsPerSecond: 100
    burst: 200
    generation: 1
    failureMode: closed
```

- One check per eligible request after all local guards; 429 with `Retry-After` on denial, 503 or
  continue on store failure as configured, 504 when the route deadline runs out.
- Route and tenant budgets, keys hashed from `(realm, gateway, owner, kind, id)`, generation fencing
  for parameter changes, mandatory verified TLS and a scoped ACL user
  (`+evalsha +script|load +time +get +set`).
- Kubernetes: platform-authored policy file (Helm values) attached to HTTPRoute/GRPCRoute or a
  tenant, per-Gateway backend Secret mounted into the data plane. Tenants cannot author policies.
- No new crates, no cargo feature; configurations without the fields are byte-identical.

Delivery follows the [plan](../distributed-rate-limiting-plan.md): RL-01 contracts, then the
algorithm, backend, telemetry, Kubernetes and fixture lanes, integration, cluster QA, performance
review and a pilot verdict.

## Alternatives considered

- Divide the limit locally by the replica count: under-admits on skewed traffic (about 60% of the
  limit for a 90/10 split over two replicas) and over-admits on scaling events.
- Token leasing: fewer store calls, but stranded leases break exact small-burst behavior; kept as a
  follow-up for very hot targets.
- `redis` crate 1.8.5 or `fred` 10.1.0 as the client: see the [spike](F-048-distributed-rate-limit.md)
  (TLS backend divergence and runtime affinity; default command replay in `fred`).

## Additional context

- Spike on Redis 7.0.15 with TLS: exact 8-of-16 admission across two runtimes, no replay after a
  lost reply, one primary saturated at about 40–54k checks/s on a shared 4-vCPU host (indicative).
- Out of scope: per-client distributed keys, budgets shared across Gateways, Redis Cluster or
  failover guarantees, rates below 1/s.
- Similar features elsewhere: Envoy's global rate limit service and descriptor-based limits;
  the pinned Gateway API v1.7.0 standard channel has no rate-limit policy resource.
