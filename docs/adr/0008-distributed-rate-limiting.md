# ADR-008 Distributed rate limiting

**Status** — Proposed (RL-00). Requirement FR-19; design
[distributed-rate-limiting-design.md](../distributed-rate-limiting-design.md); evidence
[F-048 spike](../spikes/F-048-distributed-rate-limit.md). Nothing here is implemented.

## Context

FR-13 limits are per process ([ratelimit.rs](../../crates/ferrum-policy/src/ratelimit.rs)) and FR-17 tenant
`rate` budgets are per process too. With several data-plane replicas per Gateway (ADR-006 runs two
by default) a configured "100 per second" admits up to 100 × replicas, and the share each replica
sees depends on the load balancer in front of it. FR-19 asks for a shared limit with an explicit
fail-open/closed policy, a timeout and tenant namespacing. Constraints:

- ADR-002: no Redis on the default request path. A configuration without the feature must not
  open a socket, spawn a task or change its digest.
- ADR-003: mutable limiter state stays outside snapshots; ADR-004/006: one validator for every
  provider; ADR-007: owner is a compile-time property of the route, never a request value.
- ADR-005: OpenSSL is the TLS backend. ADR-001: Pingora runs each listener on its own runtime.
- The acceptance matrix needs an exact result for a small burst (case A: 8 of 32 across four
  processes) and stability under skewed traffic and replica changes (case G).

## Options

Notation: `N` processes, rate `r`, burst `b`, measured loopback figures from the spike.

| | Per-request atomic debit | Local division (`r/N`, `b/N` per process) | Token leasing (fetch `L` tokens per call) |
|---|---|---|---|
| Skew | none: one bucket, any traffic split | a process with more than `1/N` of the traffic is capped at `r/N`; 90/10 over two processes at offered `r` admits about `0.6 r` | tokens leased by cold processes are stranded: up to `N × L` tokens unusable, false denials while the central bucket is empty |
| Overshoot | none on a healthy store (`allows ≤ b + r·t`, verified concurrently: exactly 8 of 16) | every scale event can add `b/N` per new process; `b/N` rounding (`8/5`) under- or over-shoots; needs a live, agreed `N` | none if leases are pre-debited; a crashed process loses its lease (under-admission) |
| Latency | +1 round trip per eligible request: p50 79 µs / p99 170 µs at low load, p99 0.4–1.8 ms near the Redis thread's saturation (loopback TLS) | none | +1 round trip every `L` requests, or none with background prefetch |
| Store load | 1 script per request; one primary saturated at about 40–54k checks/s on the spike host | none | `1/L` of atomic |
| Failure | explicit open/closed per check, breaker | none needed | leases soften short outages, then same as atomic |
| Complexity | one script, one key | replica count distribution, rebalancing | lease size, expiry, return on shutdown, fairness between processes |

## Decision

1. **Per-request atomic debit** in one Redis primary: a single-key Lua script that reads server
   `TIME`, refills in integer micro-tokens, debits one token and writes state and TTL with one `SET
   … PX`. One check per eligible primary request, after every local guard (FR-13, FR-17), never for
   early exits, mirrors, retries or stream frames.
2. **Identity** `(realm, gateway, owner, kind, id)`, hashed into `ferrum:rl:v1:<realm>:<hex32>`. Two kinds:
   route (a target's routes share a bucket) and tenant. At most one bucket per request.
3. **Generation fencing** in the bucket state: higher generation adopts parameters without a new
   burst, lower generation obeys the stored parameters, equal generation with different parameters
   is a `conflict`. A local guard rejects parameter changes without a generation increase.
4. **Explicit failure policy** per policy (`failureMode`, no default), per-check budget
   `timeoutMs` (default 50 ms) clipped to the route deadline, process-wide breaker, no command
   replay. 429 > 504 > 503 precedence.
5. **Own minimal client**: RESP2 over `tokio-openssl`, one command per connection, owned by a
   dedicated background runtime; no new crates and no cargo feature.
6. **Platform-authored only**: standalone top-level `distributedRateLimits` and `rateLimitBackend`;
   Kubernetes policy file mounted into the controller, per-Gateway backend Secret mounted into the
   data plane. Tenants cannot author or select policies.

## Alternatives rejected

- Local division: cannot meet case A or skewed traffic (case G), needs replica-count distribution.
- Token leasing: kept as the follow-up for a single target above the measured envelope; it trades
  accuracy at small bursts (case A) for store load.
- `redis` crate 1.8.5: correct in the spike (no replay, cancel-safe multiplexing), but native-tls
  diverges from ADR-005 on macOS, its driver task is bound to the runtime that created it, a timed
  out exchange keeps the multiplexed connection busy, and it adds 76 crates to the tree.
- `fred` 10.1.0: replays in-flight commands after a disconnect by default (`max_command_attempts: 3`),
  which double-debits after a lost reply; last release February 2025.
- Redis Cluster, a second store, CRD-based policy attachment: out of scope for the pilot.

## Consequences

- An eligible request pays one store round trip; Redis becomes a dependency of bound routes only,
  with a fail-open or fail-closed outcome chosen per policy and visible in metrics.
- The capacity of one target is bounded by one Redis primary thread (TLS plus script). Hot targets
  above the envelope need leasing or sharding later.
- A lost reply after commit is a spent token whatever the response; fail-open can then admit a
  request whose token was also spent (no double debit, possible single over-count per failure).
- Rollback of parameters is roll-forward with a higher generation.
- Mixed fleets are safe by construction: older binaries reject the new fields as unknown, and the
  controller publishes policy only to fully rolled-out Gateways.
