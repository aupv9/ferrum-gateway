# FR-19 distributed rate limiting: design

**Status** — implemented by RL-01 to RL-11 (last code commit `1f610c7`) and in pilot: see the
[pilot verdict](distributed-rate-limiting-pilot.md) and the operator documentation
([configuration](configuration.md#distributed-rate-limits-fr-19),
[runbook](book/src/operations/distributed-rate-limiting.md)). The text below is the design as
frozen at RL-00 with the decisions recorded during implementation; the *(proposed)* markers and
the baseline commit `0c4b4b8` are kept as written then. Where this document and the code or the
operator documentation differ, the code and the operator documentation are authoritative.

Requirement [FR-19](PRD.md) ("explicit fail-open/closed policy, timeout and tenant namespace"),
roadmap option "distributed quota" ([ROADMAP](ROADMAP.md), 3–5 weeks), [TDD](TDD.md) section 10
("atomic token bucket, tenant-prefixed keys, explicit timeouts and fail policy"). Decision record:
[ADR-008](adr/0008-distributed-rate-limiting.md). Evidence: [F-048 spike](spikes/F-048-distributed-rate-limit.md).
Work breakdown: [implementation plan](distributed-rate-limiting-plan.md) (RL-00..RL-12).

## 1. Scope

### 1.1 Goals

- One shared token bucket per **target**, enforced by every data-plane process of a Gateway (or
  of a standalone fleet) through a single atomic Redis transaction per eligible request.
- Two kinds: a **route** budget (one HTTPRoute, one GRPCRoute, or an explicit list of standalone
  routes) and a **tenant** budget (every route of one tenant), the distributed counterparts of
  FR-13 `rateLimit` and FR-17 `budgets.rate`.
- Explicit, per-policy `failureMode: open | closed`, a bounded per-check timeout and a breaker.
- Keys namespaced by realm, Gateway, owner and kind, derived from compiled identity only.
- Standalone YAML and Kubernetes (platform-authored policy file attached to HTTPRoute and
  GRPCRoute, delegated tenancy) through the same `ferrum_model::Config` and the same validator.
- Additive: a configuration without the new fields serializes byte for byte as before (same
  revision digest) and never opens a Redis connection. ADR-002 still holds: the default request
  path has no Redis.

### 1.2 Non-goals (backlog)

- Per-client distributed keys (`clientIp`, `header`, `jwtClaim`): keep using FR-13 locally.
- One budget shared across several Gateways; Redis Cluster, Sentinel, replicas as read targets,
  or any store other than a single Redis primary.
- More than one distributed bucket per request (route **and** tenant at once); weighted costs;
  rates below one request per second.
- Token leasing / local pre-allocation ([ADR-008](adr/0008-distributed-rate-limiting.md) keeps it as the follow-up for hot keys).
- Tenant-authored policies, CRDs, Gateway API `BackendTrafficPolicy`-style attachment.

### 1.3 Terminology

| Term | Meaning |
|---|---|
| **Policy ID** | `distributedRateLimits[].id`. Unique per owner within one `Config`. In Kubernetes the translator builds it from the policy name and the target (section 7.3). |
| **Owner** | `platform` (`ferrum_tenancy::PLATFORM_OWNER`) or a declared tenant ID. For a route it is the compiled `Route.tenant` (absent = platform). Never taken from a request. |
| **Kind** | `route` (the listed routes share one bucket) or `tenant` (every route whose owner is the tenant shares one bucket). |
| **Realm** | `rateLimitBackend.realm`: operator-chosen namespace in Redis (`[a-z0-9-]{1,32}`), for example one per environment. Also the ACL key-pattern boundary. |
| **Gateway** | `rateLimitBackend.gateway`: `<namespace>/<name>` of the Kubernetes Gateway, set by the translator; `standalone` when absent. Two Gateways never share a bucket. |
| **Target** | What a bucket protects: a standalone route list, one HTTPRoute, one GRPCRoute, or one tenant. Every compiled route expanded from a target carries the same identity. |
| **Generation** | `distributedRateLimits[].generation`, `1..=4294967295`. Fences parameter changes across processes (section 4.4). Must increase whenever `requestsPerSecond` or `burst` changes. |
| **Identity** | The tuple `(realm, gateway, owner, kind, id)`. The Redis key is a hash of it (section 4.2). Generation, rate and burst are **not** part of the identity: they live in the bucket state. |
| **Check** | One `EVALSHA` of the bucket script for one request. |
| **Eligible primary request** | A request that matched a route bound to a distributed policy and passed every earlier phase (section 3). Mirror copies, retries and stream frames are not primary requests. |

## 2. Configuration

### 2.1 Standalone YAML

Two new optional top-level sections *(proposed)*. Both are platform-authored. Neither field is
added to `Route`, `Tenant` or `TenantSlice`, so an existing route, tenant or slice document cannot
express a distributed limit at all.

```yaml
apiVersion: ferrum.io/v1alpha1
listeners: [...]
routes:
  - id: orders
    listener: public
    host: api.example.com
    pathPrefix: /orders
    upstream: orders
    rateLimit: {requestsPerSecond: 50, burst: 100}   # FR-13, per process, unchanged
upstreams: [...]

rateLimitBackend:                       # proposed; required when distributedRateLimits is non-empty
  realm: prod-eu1                       # [a-z0-9-]{1,32}; Redis key prefix and ACL boundary
  endpoint: redis.internal.example:6380 # host:port of ONE Redis primary; TLS is mandatory
  serverName: redis.internal.example    # optional; default = host of endpoint; required for an IP endpoint
  caFile: /etc/ferrum/redis/ca.crt      # PEM bundle; the ONLY trust anchors (system store not used)
  usernameFile: /etc/ferrum/redis/username
  passwordFile: /etc/ferrum/redis/password
  timeoutMs: 50                         # whole check budget: wait for a connection + send + reply
  connectTimeoutMs: 1000
  maxConnections: 8                     # per process
  tenantSharePercent: 50
  platformReservePercent: 25
  breaker: {failures: 5, openMs: 5000}

distributedRateLimits:                  # proposed
  - id: orders                          # route kind: the listed routes share one bucket
    routes: [orders, orders-v2]
    requestsPerSecond: 100
    burst: 200
    generation: 1
    failureMode: closed                 # required: open | closed
  - id: acme-total                      # tenant kind: every route owned by tenant acme
    kind: tenant
    owner: acme
    requestsPerSecond: 1000
    burst: 2000
    generation: 3
    failureMode: open
```

### 2.2 Fields, bounds and defaults

`RateLimitBackend` *(proposed, `ferrum_model`)*:

| Field | Type | Default | Bounds / rule |
|---|---|---|---|
| `realm` | string | required | `^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$` |
| `gateway` | string | absent = `standalone` | DNS label, or `<label>/<label>` (set by the Kubernetes translator); at most 253 bytes |
| `endpoint` | string | required | `host:port`; host is a DNS name or IP literal, port 1..=65535; no scheme, no credentials |
| `serverName` | string | host of `endpoint` | DNS name; required when `endpoint` is an IP literal; used for SNI and hostname verification |
| `caFile` | path | required | readable PEM with 1..=16 certificates, at most 64 KiB; parsed at validation |
| `usernameFile` | path | required | 1..=128 bytes after trimming one trailing newline, visible ASCII, no spaces |
| `passwordFile` | path | required | `ferrum_config` `check_secret_file` rules (32..=4096 bytes); mode must not grant write/execute to group or any access to others (`mode & 0o037 == 0`, see 7.5) |
| `timeoutMs` | u64 | 50 | 1..=1000 |
| `connectTimeoutMs` | u64 | 1000 | 100..=10000 |
| `maxConnections` | usize | 8 | 1..=64 |
| `tenantSharePercent` | u8 | 50 | 1..=100 |
| `platformReservePercent` | u8 | 25 | 0..=90 |
| `breaker.failures` | u32 | 5 | 1..=100 consecutive failures |
| `breaker.openMs` | u64 | 5000 | 100..=60000 |

`DistributedRateLimit` *(proposed)*:

| Field | Type | Default | Bounds / rule |
|---|---|---|---|
| `id` | string | required | `[A-Za-z0-9._/-]`, 1..=253 bytes, no leading/trailing `/`; unique per owner |
| `kind` | enum | `route` | `route` \| `tenant` |
| `owner` | string | absent = platform | a tenant ID declared in `tenancy.tenants`; required for `kind: tenant`; the literal `platform` is rejected (write nothing instead) |
| `routes` | list of route IDs | — | `kind: route`: 1..=10000 existing compiled route IDs, no duplicates; forbidden for `kind: tenant` |
| `requestsPerSecond` | u32 | required | 1..=1000000 |
| `burst` | u32 | required | 1..=1000000 |
| `generation` | u32 | required | 1..=4294967295 |
| `failureMode` | enum | **required** | `open` \| `closed`; no default (FR-19 asks for an explicit policy) |

Section-level rules (all in `ferrum_config::validate`, one validator for both kinds):

1. At most 1024 entries *(proposed `MAX_DISTRIBUTED_RATE_LIMITS`)*. `distributedRateLimits` non-empty
   requires `rateLimitBackend`; `rateLimitBackend` without entries is valid (warm, unused).
2. Duplicate `(owner, id)`: error `duplicate id`. The same `id` under two different owners is valid
   and gives two independent buckets (acceptance case C).
3. Every route listed in `routes` must exist, must not be a redirect route (`Route.redirect`), and
   its compiled owner (`Route.tenant`, absent = platform) must equal the entry's owner. A mismatch
   is error `owner mismatch` (forged ownership). **(RL-09 fix)** These rules apply to the
   configuration that is served (in delegated mode: the composition, section 2.3). The standalone
   platform base, validated on its own before composing, defers only a tenant-owned reference
   `<owner>/<local id>` that it does not contain; a reference naming another tenant's or the
   platform's namespace is `owner mismatch` there too, and every other rule applies unchanged.
4. A route may be covered by **at most one** entry: listed twice, or listed by a route entry while
   its owner also has a tenant entry, is error `route covered by more than one distributed limit`.
   This is what keeps "exactly one check per eligible request" literal.
5. `kind: tenant` requires `tenancy` to be present and the owner to be a declared tenant.
6. A `Config` with these fields is invalid in a build without the enforcement path (the RL-01
   activation guard, replaced by real checks in RL-05). No build may accept an active policy and skip it.

Error messages follow existing practice: field path plus reason, never file contents
(`distributedRateLimits[1].routes[0]: owner mismatch`).

### 2.3 Tenants may not author

- `TenantSlice` keeps `deny_unknown_fields` and gains nothing: a slice that contains
  `distributedRateLimits` or `rateLimitBackend` at any level is rejected at submit (`PUT
  /v1/tenants/{t}/config`, 422) and when a slice is parsed on its own (RL-01 test).
- `Route` gains nothing, so a tenant route cannot reference a policy. Platform entries attach
  *to* tenant routes by their composed IDs (`acme/orders`), the same IDs the composer emits
  ([v0.4 design](v0.4-multitenancy-design.md) section 4.1). **(RL-09 fix)** In standalone
  delegated mode the platform document (file, SIGHUP, admin `PUT`/`:validate`, sidecar platform
  base) is validated with `validate_platform`, which defers those references; the composition
  then prunes the ones the tenant does not serve (section 8) and validates the result with the
  full rules, so an entry on a route the tenant does not serve yet is accepted and binds nothing
  until the tenant publishes it. A first start keeps the file as the platform base rather than
  the base split back out of its (pruned) composition.
- In Kubernetes the policy file lives in the controller's namespace and is rendered from Helm
  values (section 7). A tenant namespace has no object that can create, change or select a policy.
- The owner is derived (route `tenant` tag, or the platform-checked `owner` field); a request
  header, host, SNI or query parameter never influences identity, key or owner.

### 2.4 Backward compatibility

- Both fields are `#[serde(default, skip_serializing_if = ...)]` (`Vec::is_empty`, `Option::is_none`),
  so every existing example and persisted revision round-trips byte for byte and keeps its
  digest. `apiVersion` stays `ferrum.io/v1alpha1`.
- Older binaries reject the new fields as unknown (`deny_unknown_fields` on `Config`). That is the
  intended behavior of a mixed fleet (section 9): an old process can never accept the policy and
  silently skip it.
- FR-13 `rateLimit`, `jwt.preAuthRateLimit` and FR-17 `budgets.rate` are unchanged and still run
  first (section 3).

## 3. Enforcement order

The order below is the order of `Gateway::request_filter` in `crates/ferrum-proxy/src/lib.rs` at
`0c4b4b8`, with the new step inserted. "Debit" means one check against Redis.

| # | Phase (existing unless marked) | Early exit | Debit |
|---|---|---|---|
| 1 | Global admission permit (`limits.maxInFlight`) | 503 | 0 |
| 2 | Header/body limits, path normalization, authority | 431 / 413 / 400 | 0 |
| 3 | Route match (`routes.find_request`) | 404 / 400 / 500 | 0 |
| 4 | Tenant pool and in-flight permits, upgrade validation, tenant WebSocket permit, FR-17 local tenant `rate` | 503 / 429 / 400 | 0 |
| 5 | Route deadline armed (`timeoutMs`; `0` = idle bound) | — | 0 |
| 6 | CORS preflight answered locally | 204 | 0 |
| 7 | `RoutePolicy::enforce`: pre-auth limiter, JWT, FR-13 route `rateLimit` | 429 / 401 / 403 | 0 |
| 8 | Redirect answered locally (redirect routes cannot be bound, rule 2.2-3) | 3xx | 0 |
| 9 | Backend pick, empty dynamic upstream | 500 / 503 | 0 |
| **10** | **Distributed check** *(RL-05)* | 429 / 503 / 504 | **1** |
| 11 | Mirror sampling (copies are never debited) | — | 0 |
| 12 | `upstream_peer`, retries, streaming, `logging` | — | 0 |

Rules:

- **Exactly one check per eligible primary request**, zero for every early exit above. Local
  limits run first, so a client that a local guard rejects never reaches Redis.
- The binding lives in the per-route runtime *(proposed `RouteRuntime::distributed:
  Option<Arc<DistributedBinding>>`)*, not in `RoutePolicy`. `Policies::compile_for` drops trivial
  policies (`RoutePolicy::is_trivial`); a distributed-only route must still be checked.
- **Deadline before the await**: `RequestContext::remaining()`; elapsed → 504 without a check. The
  check budget is `min(timeoutMs, remaining)`; with `timeoutMs: 0` routes (idle bound) it is `timeoutMs`.
- **Deadline after the await**: if the route deadline elapsed while waiting, the request ends with
  504 even when the reply allowed it (the token stays spent). A definitive denial still answers 429.
- **Retries** (`fail_to_connect`, `error_while_proxy`, `route.retry.codes`) and **multiple upstream
  attempts** happen after step 10 and never debit again. The retry budget (`retry_budget_total`)
  and endpoint health are untouched by distributed outcomes and vice versa.
- **Mirrors**: the primary is debited once; `MirrorHub` copies are not (they keep their own FR-17
  mirror bucket).
- **Streaming**: SSE, long responses, WebSocket (one debit for the upgrade request) and gRPC
  (one debit per call, which is one HTTP/2 request) are debited once at request start. Stream
  duration and frames never debit.
- **Unbound traffic** (no binding on the matched route) never touches the client, so admin write
  throttles (`ferrum-admin` `throttle.rs`), unmatched requests and FR-13-only routes work with Redis
  absent.
- **Client cancellation** while waiting (Pingora drops the request future): the request has no
  status (F-035 `cancelled`), the check is observed once as `cancelled`, and whether the debit
  happened depends on whether the command already reached Redis. It is never retried.
- **Implemented details (RL-05)** (`crates/ferrum-proxy/src/distributed.rs`, step 10 of
  `request_filter`):
  - The check runs after the empty-dynamic-upstream 503 and before mirror sampling; every early
    exit above it, including a CORS preflight and a tenant route answered by a redirect (a
    `kind: tenant` entry covers all of the tenant's routes), makes no call.
  - An `allowed` reply that arrives after the route deadline ended answers 504 and is observed as
    `deadline` (the token stays spent); a `timeout` of a budget the route deadline clipped is
    `deadline` too. Deadline already elapsed before the call: 504, `deadline`, no call.
  - Pingora does not drop an HTTP/1 request future while `request_filter` awaits, so a client that
    disconnects during the check normally sees the check finish (one call, observed with the store's
    answer; the request then logs `cancelled`). `cancelled` is observed when the future itself is
    dropped.
  - The 429 is the FR-13 policy response (`Retry-After` from the reply); the fail-closed 503 is the
    standard error response plus `Retry-After`. The access log carries `rate_limit_distributed` and
    `rate_limit_distributed_reason`; the server span carries the same decision.

## 4. Redis transaction

### 4.1 Commands and connection protocol

- One Redis **primary**, RESP2, TLS 1.2+ with certificate chain and hostname verification against
  `caFile` / `serverName` only. No plaintext mode.
- Per connection: `AUTH <username> <password>` once, then only `EVALSHA` (and `SCRIPT LOAD` after a
  `NOSCRIPT` reply). No `HELLO`, `CLIENT SETINFO`, `PING`, `SELECT` or pipelining: exactly one
  command in flight per connection.
- `NOSCRIPT` means the script did not run: the client sends `SCRIPT LOAD`, then the same
  `EVALSHA` once, inside the same check budget. This is the only resend and it cannot double-debit.
- Minimal ACL (verified in the spike):

  ```text
  user ferrum-gw on >… resetkeys ~ferrum:rl:v1:<realm>:* resetchannels -@all +evalsha +script|load +time +get +set
  ```

  `+time +get +set` are needed because Redis checks commands run inside a script against the
  calling user. `EVAL`, `PING`, `HELLO` (allowed anyway) and `CLIENT` are not granted. A leaked
  credential can read and write keys of its realm directly (Redis 7 ACLs cannot restrict a
  command to scripts); use one realm and user per environment at least, per Gateway for least privilege.

### 4.2 Key derivation

```text
key = "ferrum:rl:v1:" + realm + ":" + lowerhex(SHA-256(encoding))[0..32]
encoding = "ferrum-rl-v1" 0x00 || field(gateway) || field(owner) || field(kind) || field(id)
field(s) = u16 big-endian byte length of s || UTF-8 bytes of s
```

Inputs are compiled values only (section 1.3). No request data, no raw route or tenant names in
the keyspace, no generation. SHA-256 comes from the `openssl` crate already used by `ferrum-policy`.
Fixed vectors (computed with Python `hashlib`; RL-01's identity builder must reproduce them):

| realm | gateway | owner | kind | id | key |
|---|---|---|---|---|---|
| `prod-eu1` | `standalone` | `platform` | `route` | `orders` | `ferrum:rl:v1:prod-eu1:9c5355850ed6d9b973c5e67b1add53ae` |
| `prod-eu1` | `standalone` | `acme` | `route` | `orders` | `ferrum:rl:v1:prod-eu1:5d824dc048fd1c6f2dafa18ffbf9b0d0` |
| `prod-eu1` | `standalone` | `globex` | `route` | `orders` | `ferrum:rl:v1:prod-eu1:b05299e59c0e3626e82d330d82bceb97` |
| `prod-eu1` | `standalone` | `acme` | `tenant` | `acme-total` | `ferrum:rl:v1:prod-eu1:6085c842c697d1c4bc3be6c00e21768b` |
| `prod-eu1` | `infra/public` | `platform` | `route` | `orders/httproute/shop/orders` | `ferrum:rl:v1:prod-eu1:cc966e85c988e4a3e4f5f0f8fc220dcf` |
| `prod-eu1` | `infra/public` | `platform` | `route` | `orders/grpcroute/shop/orders` | `ferrum:rl:v1:prod-eu1:bfaf12b656908eb4bbd2da184f3e8133` |
| `prod-eu1` | `infra/internal` | `platform` | `route` | `orders/httproute/shop/orders` | `ferrum:rl:v1:prod-eu1:3159430ada4d3cef2bb6a3074d1a32b7` |
| `staging` | `infra/public` | `platform` | `route` | `orders/httproute/shop/orders` | `ferrum:rl:v1:staging:cc966e85c988e4a3e4f5f0f8fc220dcf` |

Encoding of the first row (hex): `66657272756d2d726c2d763100000a7374616e64616c6f6e650008706c6174666f726d0005726f75746500066f7264657273`.

### 4.3 Script contract (protocol 1)

`EVALSHA <sha1> 1 <key> 1 <rate> <burst> <generation>`

| Argument | Format |
|---|---|
| `ARGV[1]` | protocol, exactly `1` |
| `ARGV[2]` rate | decimal `^[1-9][0-9]*$`, 1..=1000000 tokens per second |
| `ARGV[3]` burst | decimal, 1..=1000000 tokens |
| `ARGV[4]` generation | decimal, 1..=4294967295 |

Reply: array of exactly six integers `{code, allowed, micro_tokens, retry_after_us, now_us, generation}`.

| `code` | Name | Meaning | Writes |
|---|---|---|---|
| 0 | `ok` | Decision under the request's (or adopted) parameters | on allow, on first use, on generation adoption |
| 1 | `stale` | Request generation lower than stored: stored parameters decided | on allow |
| 2 | `conflict` | Same generation, different rate or burst | never |
| 3 | `malformed` | State unparsable, out of bounds or a non-string key (`WRONGTYPE`) | never |
| 4 | `bad_args` | Arguments fail the formats above | never |

Any other Redis error (ACL `NOPERM`, OOM, script error) is returned as an error reply, never folded
into `malformed` (the spike found exactly that bug in a `pcall`-based first draft). A reply that is
not six integers, has `allowed` outside 0..=1, or a `code` outside 0..=4 is a client-side `reply`
failure. The client never needs `now_us` for its decision; it is returned for evidence and tests.

State: one string value written with `SET key value PX ttl` (state and TTL in one command):

```text
"1:<generation>:<rate>:<burst>:<micro_tokens>:<updated_us>"
```

Arithmetic (Lua 5.1 doubles, all integers below 2^53, verified in the spike):

1. `now_us = TIME[0] * 1000000 + TIME[1]` (server clock only; data-plane clocks never matter).
2. Absent key: a full bucket `micro_tokens = burst * 1000000`, `updated_us = now_us`.
3. Refill under the **stored** parameters: if `now_us > updated_us` and the bucket is not full,
   `fill_us = ceil((cap - micro_tokens) / rate)` with an exact integer ceiling; if
   `elapsed >= fill_us` then full, else `micro_tokens += elapsed * rate` (one token per second is
   one micro-token per microsecond, so refill is exact). `updated_us = max(updated_us, now_us)`:
   time never runs backwards and an earlier clock adds nothing.
4. Generation (section 4.4).
5. Debit: `micro_tokens >= 1000000` allows and subtracts 1000000; otherwise deny with
   `retry_after_us = ceil((1000000 - micro_tokens) / rate)`. HTTP `Retry-After` is
   `max(1, ceil(retry_after_us / 1e6))` seconds, the same rounding as `Decision::outcome` in
   [ratelimit.rs](../crates/ferrum-policy/src/ratelimit.rs).
6. Write: the single `SET` is the last command. TTL `= ceil(ceil((cap - micro_tokens) / rate) / 1000) + 1000` ms:
   the key expires only after it would be full anyway, so expiry never mints tokens.
   A denial without generation adoption writes nothing, so a denial can never mint tokens.

Because the only write is last, an error earlier in the script (for example an ACL change between
`GET` and `SET`) leaves no partial state; Redis does not roll back earlier writes of a failed script.

Backwards server clock (RL-02): if the Redis clock steps back by more than the TTL slack, stored
`updated_us` can be ahead of `TIME` and the key may expire before the frozen state would have
refilled. Measured in real time it still never admits early; the TTL deliberately does not include
`updated_us - now_us`, which would let a far-future timestamp freeze a bucket.

### 4.4 Generation fencing

| Stored vs request | Behavior | Reply code |
|---|---|---|
| no state | create with request parameters | 0 |
| equal generation, equal parameters | normal decision | 0 |
| request generation **higher** | refill under stored parameters, then adopt request parameters; carried tokens are clamped to the new burst and **never topped up**; always written | 0 |
| request generation **lower** | stored (newer) parameters decide; stored generation kept; written only on allow | 1 `stale` |
| equal generation, **different** rate or burst | no decision, no write | 2 `conflict` |
| malformed state | no decision, no write; key left for the operator (runbook: delete the key) | 3 `malformed` |

Consequences: old processes obey new parameters as soon as one new process wrote them; a stale
process can never overwrite live state; a parameter change cannot grant a fresh burst. Configuration
validation adds the local half of the fence (section 8).

### 4.5 Fixed test vectors

Run against Redis 7.0.15 in the spike. "Frozen" means `updated_us` is stored one hour ahead of
server time, which disables refill and makes the vector deterministic.

| # | Stored state | ARGV (rate, burst, gen) | Reply (without `now_us`) | State after |
|---|---|---|---|---|
| V1 | absent | 1, 8, 1 | `0,1,7000000,0,gen 1` | `1:1:1:8:7000000:<now>`, PTTL ≈ 2000 |
| V2 | `1:1:1:8:0:F` | 1, 8, 1 | `0,0,0,1000000,gen 1` | unchanged |
| V3 | `1:1:3:8:999999:F` | 3, 8, 1 | `0,0,999999,1,gen 1` | unchanged |
| V4 | `1:2:1:8:5000000:F` | 2, 8, 2 | `2,0,0,0,gen 2` | unchanged |
| V5 | `1:3:1:8:5000000:F` | 100, 100, 2 | `1,1,4000000,0,gen 3` | `1:3:1:8:4000000:F` |
| V6 | `1:1:1:8:6000000:F` | 1, 4, 2 | `0,1,3000000,0,gen 2` | `1:2:1:4:3000000:F` |
| V7 | `1:1:1:2:2000000:F` | 1, 10, 2 | `0,1,1000000,0,gen 2` | `1:2:1:10:1000000:F` |
| V8 | `garbage`; a hash; `1:1:1:8:9000000:F` | 1, 8, 1 | `3,0,0,0,gen 0` | unchanged |
| V9 | any | `0`, `1e3`, `-1`, `01`, ` 1`, burst 1000001, gen 4294967296, protocol 2, 3 or 5 args | `4,0,0,0,0,0` | nothing written |
| V10 | `1:1:1:8:0:<now−2.5 s>` | 1, 8, 1 | allowed, tokens `= (now_us − updated_us) − 1000000` exactly | written with `now_us` |
| V11 | absent | 1, 8, 1 | `now_us` within `[TIME before, TIME after]`, equal to stored `updated_us` | — |
| V12 | absent | 1000000, 1000000, 4294967295 | `0,1,999999000000,0,gen 4294967295` | exact digits stored |

`F` is the frozen timestamp. RL-02 turns these into unit vectors against a reference integer model
and the real-store lane (RL-08).

## 5. Failure matrix

Precedence of the response: **429** (a definitive denial) > **504** (route deadline) > **503**
(fail-closed failure) > continue. Fail-open continues to the upstream and is counted.

| Case | Command sent? | Connection afterwards | `reason` | Closed | Open | Breaker |
|---|---|---|---|---|---|---|
| Reply `allowed` | yes | reused | — | continue | continue | success |
| Reply `denied` | yes | reused | — | 429, `Retry-After` from reply | 429 | success |
| Route deadline already elapsed (before) | no | — | `deadline` | 504 | 504 | not counted |
| Check budget ends because the route deadline ends | maybe | destroyed | `deadline` | 504 | 504 | not counted |
| Timeout (`timeoutMs`) waiting for the reply | maybe | **destroyed** (ambiguous) | `timeout` | 503 | continue | failure (neutral on a long-idle connection with no reply byte, RL-03 details) |
| No connection or queue slot (pool, waiter cap or owner share exhausted) | no | — | `busy` | 503 | continue | not counted |
| TCP connect / DNS failure | no | — | `connect` | 503 | continue | failure |
| TLS handshake or verification failure | no | — | `tls` | 503 | continue | failure |
| `AUTH` refused, `NOPERM`, or the script's `ERR The user executing the script can't run this command or subcommand` | no / yes | destroyed | `auth` | 503 | continue | failure |
| Bad reply (shape, size > 1 KiB, error reply, `bad_args`) | yes | destroyed | `reply` | 503 | continue | failure |
| Reply lost after commit (EOF, reset after send) | yes | destroyed | `io` | 503 | continue | failure (neutral on a long-idle connection with no reply byte, RL-03 details) |
| Redis down / restarting | no | — | `connect` | 503 | continue | failure |
| `conflict` / `malformed` reply | yes | reused | `conflict` / `malformed` | 503 | continue | neutral |
| Breaker open, or half-open with the probe taken | no | — | `breaker_open` | 503, `Retry-After` = rest of open period (≥ 1 s) | continue | — |

- Every other 503 carries `Retry-After: 1`. Bodies are the existing `respond_error` bodies.
- **No command replay**: after a send, a failure is final for that request. The only resend is the
  `NOSCRIPT` path (section 4.1). An ambiguous connection is closed, never returned to the pool.
- **Breaker** *(proposed, process-wide, one per backend)*: `breaker.failures` consecutive failures
  open it for `breaker.openMs`; then half-open admits exactly one real check as the probe; success
  closes, failure reopens. `busy`, `deadline`, `conflict` and `malformed` neither trip nor reset it.
  It is separate from `ferrum-upstream` `CircuitBreaker` and endpoint health: a Redis outage never
  ejects an endpoint, opens an upstream breaker, or spends `retry_budget_total`.
- **Implemented details (RL-03)**:
  - A cancelled check and a timeout clipped by the request deadline are also neutral for the
    breaker. Results count only within the breaker period in which the check was admitted.
  - Tickets total `33 × maxConnections` (queue plus in flight). The same shares apply to
    connections: one tenant at most 50%, all tenants together at most 75%, so the platform keeps
    25% of the connections while a tenant saturates.
  - Budget ends while waiting for a connection: `busy` if any connection is established,
    `timeout` if none is (still connecting).
  - No connection and the connect backoff (100 ms doubling to 5 s, at most 2 concurrent connects)
    is running: fail at once with the last connect error (`connect`, `tls`, `auth`). The half-open
    probe bypasses the backoff.
  - `CALLER_GRACE` = 5 ms: the runtime always answers at the budget; the caller stops waiting
    5 ms later only if the runtime thread is stalled.
  - Idle connections (review finding F-2). Every socket has `TCP_NODELAY` and TCP keepalive
    (first probe after 15 s idle, then every 5 s, the system's probe count), which keeps
    middlebox flow state alive and lets the kernel fail a connection whose path is gone; such a
    connection is then discarded unused by the stale check before reuse. The pool reuses idle
    connections last-in-first-out; at every checkout it first closes, unused, each idle connection
    idle for longer than `IDLE_MAX` = 30 s (below common NAT and load-balancer idle timeouts), so
    the pool shrinks to what the traffic uses and a connection a middlebox may have dropped is
    never written to. The check then takes a younger idle connection or waits for a fresh connect
    (TCP, TLS, `AUTH`) inside its own budget; after a quiet period the first checks pay that
    connect. No `PING` and no new command: nothing is sent on a connection before it is chosen.
  - Silent loss on a long-idle connection: a `timeout` or `io` on a connection that was idle for
    at least `IDLE_SUSPECT` = 1 s before the check, with no reply byte received, is answered as
    usual (`timeout`/`io`, the route's failure mode applies, nothing is resent) but is **neutral**
    for the breaker: it most likely is a flow dropped by a middlebox while Redis is healthy. The
    connection is destroyed, so this applies at most once per connection that was idle when the
    outage began; failures on fresh connections, on connections used within the last second, or
    after any reply byte (including the `NOSCRIPT` path) count as before. A real outage therefore
    opens the breaker after at most `maxConnections` additional failures.
- **Capacity**: `maxConnections` sockets, one command each; at most `32 × maxConnections` waiters
  (each waiter is also bounded by its check budget); beyond that `busy` immediately. A tenant owner
  may hold at most `tenantSharePercent` of (connections + waiters); all tenant owners together at most
  `100 − platformReservePercent` percent. New connections: at most 2 concurrent connect attempts,
  exponential backoff 100 ms → 5 s after failures, `connectTimeoutMs` each. A connect started by a
  check that times out finishes in the background and warms the pool.
- Readiness and liveness never depend on Redis.
- **Implemented details (RL-05)**: `resolve` in `crates/ferrum-proxy/src/distributed.rs` maps a
  store answer to the response. The 429, 504 and 503 of step 10 are answered before any upstream
  attempt, so they are neutral for the upstream breaker, endpoint health and the retry budget
  (tested: repeated fail-closed 503s leave a breaker with threshold 2 closed).

## 6. Metrics, access log and traces

Data-plane families *(proposed, `ferrum-telemetry`, owner RL-04)*. Label values are closed sets;
there is no route, policy, key, endpoint or user-derived label.

| Family | Type | Labels |
|---|---|---|
| `distributed_rate_limit_checks_total` | counter | `kind` = route \| tenant; `outcome` = allowed \| denied \| failed_open \| failed_closed \| deadline \| cancelled; `reason` = none \| timeout \| busy \| connect \| tls \| auth \| reply \| io \| breaker_open \| conflict \| malformed \| deadline |
| `distributed_rate_limit_stale_generation_total` | counter | — (decisions made under newer stored parameters) |
| `distributed_rate_limit_check_duration_seconds` | histogram | — (queue wait + round trip; same buckets as `request_duration_seconds`) |
| `distributed_rate_limit_in_flight` | gauge | — (checks waiting or running; 0 after cancellation) |
| `distributed_rate_limit_connections` | gauge | `state` = idle \| busy |
| `distributed_rate_limit_connects_total` | counter | `result` = ok \| connect \| tls \| auth |
| `distributed_rate_limit_breaker_state` | gauge | — (0 closed, 1 half-open, 2 open; same order as `circuit_breaker_state`) |
| `distributed_rate_limit_policies` | gauge | — (bindings in the active snapshot; used to verify every pod converged) |
| `tenant_distributed_rate_limit_checks_total` | counter | `tenant` (existing tenant cap and `_overflow`), `outcome` |

Exactly one terminal `checks_total` observation per check. The existing `rate_limited_total{route}`
and `policy_reject_total{reason}` keep counting FR-13 only (no double counting).

Controller *(proposed, owner RL-06)*: `ferrum_controller_ratelimit_policy_loaded` (0/1, like
`ferrum_controller_tenancy_policy_loaded`) and `ferrum_controller_ratelimit_targets{state}` with
`state` = active \| pending \| unmatched \| no_backend \| invalid, summed over Gateways.

Access log (`AccessLog` / `JsonLine`, snake_case keys): `rate_limit_distributed` (the `outcome`
value) and `rate_limit_distributed_reason`, both absent for unbound routes. Trace span attributes:
`ferrum.rate_limit.distributed.outcome` and `.reason`.

Never in metrics, logs, traces, ACK messages, admin responses or errors: credentials or file
contents, the Redis key or its hash, the endpoint password, raw driver or server error text (map to
`reason`), request values. Configuration errors name the field path only.

## 7. Kubernetes

### 7.1 Policy document

A platform-authored file *(proposed `ratelimit.yaml`)*, rendered by Helm into a ConfigMap in the
controller namespace and **mounted** into the controller (not watched): a change rolls the
controller through a checksum annotation, and each reconcile sees one immutable view.

```yaml
apiVersion: ferrum.io/v1alpha1
kind: DistributedRateLimitPolicy
backends:
  - gateway: infra/public                 # Gateway namespace/name; one entry per Gateway
    realm: prod-eu1
    endpoint: redis-primary.cache.svc.cluster.local:6380
    serverName: redis-primary.cache.svc.cluster.local
    secretName: ferrum-redis-public-v1    # Secret in the Gateway namespace: ca.crt, username, password
    timeoutMs: 50
    maxConnections: 8
policies:
  - name: orders                          # DNS label, unique in the document
    targetRefs:
      - {kind: HTTPRoute, namespace: shop, name: orders}
      - {kind: GRPCRoute, namespace: shop, name: orders}
    requestsPerSecond: 100
    burst: 200
    generation: 1
    failureMode: closed
  - name: acme-total
    tenant: acme                          # delegated mode only; exclusive with targetRefs
    requestsPerSecond: 1000
    burst: 2000
    generation: 1
    failureMode: open
```

Controller flag *(proposed)*: `--rate-limit-policy <path>` [`FERRUM_RATE_LIMIT_POLICY`]. At boot a
missing, unreadable or invalid file exits 1, like `--tenancy-configmap`. `kind: tenant` policies
require `--tenancy-configmap`. Size cap 256 KiB.

### 7.2 Helm values *(implemented by RL-07)*

```yaml
distributedRateLimit:
  enabled: false                 # off: no flag, no ConfigMap, controller output byte-identical
  configMapName: ferrum-ratelimit
  policy: {backends: [], policies: []}
```

Enabled: the chart writes the ConfigMap (key `ratelimit.yaml`), mounts it read-only at
`/etc/ferrum/ratelimit/`, passes `--rate-limit-policy` and annotates the controller pod template
with `checksum/ratelimit-policy`. The backend Secrets are created by the operator, never by the chart.

**(RL-07)** `policy` is a map rendered with `apiVersion` and `kind` added (values win) and passed
through unchanged otherwise, so unknown fields reach the controller's strict parser. The render
fails for a non-map `policy` and for `tenant:` policies without `tenancy.enabled`. The checksum is
the SHA-256 of the rendered document. Disabled, the rendered chart is byte-identical to the previous
release; enabled with the empty default, only the ConfigMap, flag, mount and annotation are added.
The per-Gateway backend Secret reference is `policy.backends[].secretName` (versioned name; see 7.5).
No RBAC changes: the controller already watches Secret metadata cluster-wide.

### 7.3 Owner and target mapping (frozen)

For each Gateway `G` the pure translator (`ferrum-gwapi`) adds, after route admission and overflow:

- `rateLimitBackend` from the `backends` entry of `G`, with `gateway: <ns>/<name>` of `G` and the
  file paths of the mount (section 7.5).
- For each policy with `targetRefs`, for each targetRef that resolves to a route **admitted on G**:
  one entry with `id = <policy>/<httproute|grpcroute>/<ns>/<name>`, `kind: route`, `owner` = the
  compiled owner of that route (platform, or the namespace's tenant in delegated mode), and
  `routes` = every compiled route ID expanded from that object on `G` (all rules, matches, hosts,
  listeners and isolation scopes: `<ns>/<name>/r<rule>m<match>/p<port>/<host>[@scope]`), except
  redirect rules. A GRPCRoute resolves to its lowered key `<ns>/grpcroute_<name>`; an HTTPRoute and a
  GRPCRoute with the same name are distinct targets with distinct buckets.
- For each policy with `tenant: T`: one entry `id = <policy>/tenant`, `kind: tenant`, `owner: T`, if
  `G` has at least one admitted route of `T`.
- Each targetRef is its own bucket; listing two routes in one policy does **not** share a budget
  (use a tenant policy for that). Two Gateways never share a bucket (`gateway` is in the identity).
- Namespace relabeling that moves a route to another owner changes its identity (new bucket);
  documented, not prevented.

Target states for `ferrum_controller_ratelimit_targets`: `active` (emitted), `unmatched` (no such
route or not attached to any owned Gateway; nothing emitted, the route is unaffected), `no_backend`
(the route is admitted on a Gateway without a `backends` entry, or the named Secret does not exist
according to the controller's metadata-only Secret watch), `pending` (section 9), `invalid`.
`no_backend` must not silently drop enforcement: that parent reports the route `Accepted=False`,
reason `UnsupportedValue`, message `distributed rate limit "<policy>" has no backend on this
Gateway`, and the route is not programmed on that Gateway. Other Gateways and other routes are
unaffected; the output of a Gateway without bound policies is byte-identical to today.

### 7.4 Status and revisions

- Policy-only changes produce a new config revision (new digest) through the existing Secret
  write path; no policy value enters the `listenerHash`.
- Data planes apply or NACK exactly as today (`AckRecord`, reasons `invalid-config` …); a rejected
  revision keeps the last good one. `AckRecord` is unchanged (it is `deny_unknown_fields`).
- Oversized or invalid candidates go through the established rejection path
  (`Programmed=False, reason=Invalid`).

### 7.5 Per-Gateway Secret mount

When `G` has a backend entry and its Secret exists, the provisioned Deployment
(`crates/ferrum-controller/src/provision.rs`) gains a read-only Secret volume `ratelimit-backend`
mounted at `/etc/ferrum/ratelimit-backend/` with `defaultMode: 0440` and pod `fsGroup: 65532`
(the pod already runs as 65532:65532), and the translator writes
`caFile: /etc/ferrum/ratelimit-backend/ca.crt`, `usernameFile: …/username`, `passwordFile: …/password`.
Kubelet-owned files are `root:65532 0440`; that is why `passwordFile` allows group read
(`mode & 0o037 == 0`) instead of the stricter `check_secret_file` 0600 rule. The data-plane Role is
not widened (kubelet mounts the volume). Rotation uses a new versioned Secret name, which changes
the pod template and rolls the pods; contents never appear in controller arguments, annotations,
the config Secret or logs.

### 7.6 Translator and controller interface (RL-06)

Implemented in `ferrum-gwapi::ratelimit` and `ferrum-controller::ratelimit_policy`:

- `translate_gateway_with_rate_limits(view, gw, opts, &RateLimitInput { policy, backend_secret_present })`
  returns `(GatewayOutcome, RateLimitBindings)`. Output for a Gateway without bound targets is
  byte-identical to `translate_gateway`.
- `gateway_limits(policy, gw, &bindings, &selected_config, Readiness::{Ready, Pending})` runs after
  route selection and overflow and returns `GatewayLimits { backend, limits, targets, error }`;
  `limits.apply(&mut config)` sets both fields and fails when the candidate fails
  `validate_distributed` (rejection path, last good revision kept).
- `TargetState` = `active | pending | unmatched | no_backend | invalid`. `invalid` marks a route
  covered by both a route policy and its tenant's budget (refused with `Accepted=False`).
- Mount constants `ratelimit::BACKEND_VOLUME` (`ratelimit-backend`) and `BACKEND_MOUNT_DIR`
  (`/etc/ferrum/ratelimit-backend`), keys `ca.crt`, `username`, `password`.
- `Readiness::Ready` only once the Deployment has rolled out to the current template, or when the
  published config already carries distributed entries (so a Secret rotation never drops
  enforcement mid-rollout).

### 7.7 Controller delivery (RL-07)

Implemented in `crates/ferrum-controller/src/{config,main,reconcile,provision,validate}.rs`:

- **Startup.** `Config::load_rate_limit_policy` runs first in `run`, before the Kubernetes client:
  missing (`cannot open`), unreadable (`cannot read`), blank, invalid or oversized documents and
  `tenant:` policies without `--tenancy-configmap` exit 1 (`--rate-limit-policy: <reason>`, field
  path only). An **empty staging document** (`backends: []`, `policies: []`, or `{}`; the Helm
  default) is a loaded policy with no targets (`ferrum_controller_ratelimit_policy_loaded 1`); a
  **missing entry** (zero-byte or comment-only file, e.g. a ConfigMap without the key) is an error,
  never read as the empty policy. No flag means the feature is off and the gauge reads 0.
- **Per-reconcile view.** Each Gateway reconcile takes the boot-time `Arc<RateLimitPolicy>` and
  samples the backend Secret's presence once from the metadata-only Secret watch; translation,
  provisioning and publication use that one view. The backend Secret is added to the Gateway's
  dependency index (its creation, deletion or change re-reconciles the Gateway); its data is never
  fetched.
- **Mount.** A Gateway with a `backends` entry whose Secret exists gets the 7.5 mount, also when no
  policy binds a route yet (a **staging backend entry**), so the data plane has rolled out with the
  credentials before a policy needs them. No entry, or no Secret, mounts nothing (a missing Secret
  volume would keep pods from starting); bound routes are then `no_backend` (refused, 7.3).
- **Publication.** After route selection (invalid-route filtering, route-count and size caps, all on
  the config **without** entries) the controller calls `gateway_limits`, then `apply`, then checks
  the applied candidate with `validate_distributed` and the Secret size cap again (the entries list
  every bound route ID once more). A failure of any of them is the established rejection path:
  nothing is written, the last good revision keeps serving, `Programmed=False/Invalid`, every target
  of the Gateway reads `invalid`; routes are never shed to make the entries fit. **RL-05:** while
  `ferrum_config::validate` carries the RL-01 activation guard, the controller cannot run it on a
  candidate with entries; once RL-05 removes the guard the applied candidate gets the full
  `validate::validate_config` (marked `RL-05:` in `reconcile.rs`). Until then data planes NACK any
  published entries (`invalid-config`), which is explicit, never a silent skip.
- **Readiness (section 9).** `Readiness::Ready` when the published config Secret already carries
  entries, or when every pod of the Gateway (terminating ones included) runs the configured
  data-plane image and mounts the backend Secret under its current name, and at least `replicas`
  of them are Ready. The controller reads this from its existing full Pod watch instead of the
  Deployment status: its ClusterRole has no `get` on Deployments and is not widened. While targets
  are `pending` the unchanged-config fast path is skipped, so the rollout itself publishes them.
- **Revisions.** Policy values never enter the `listenerHash` (it covers listeners and limits
  only); a policy-only change (controller rollout) publishes a new revision with a new digest and
  leaves the Deployment untouched. A new versioned `secretName` changes the pod template (rolling
  the pods) and, because the published config already carries entries, keeps enforcement on during
  the rollout.

## 8. Reload, apply and rollback

- `ferrum check` validates fields, parses `caFile` and checks the credential files; it never
  connects to Redis.
- Boot, SIGHUP, admin `PUT /v1/config`, tenant slice publishes and Kubernetes revisions all go
  through `ProxyPlane::preflight` + `install`. Preflight builds the candidate bindings and backend
  settings; install swaps them atomically with the snapshot. Requests pin one revision, including
  its bindings.
- **Generation guard** *(proposed, in preflight)*: against the active snapshot, an identity whose
  `requestsPerSecond` or `burst` changed must have a higher `generation`, and a generation may
  never decrease. Violations reject the candidate with a field path; the last good revision keeps
  serving. A `failureMode` change needs no bump (it is not stored in Redis).
- **Rollback** (`POST /v1/config:rollback`, Kubernetes revert) is roll-forward: restore the old
  parameters with a generation higher than any used. A plain rollback to an older revision with a
  lower generation is rejected by the guard. After a process restart the script's `stale` rule is
  the remaining fence.
- **Client reuse**: an unchanged `rateLimitBackend` (fields plus the digest of CA and credential
  file contents) reuses the running client, pool and breaker. A changed block builds a new client;
  the old one finishes in-flight checks (each bounded by its budget) and then closes. Bucket state
  lives in Redis and is never reset by a reload.
- Removing a policy stops checks immediately; its key expires after its TTL (at most
  `burst / rate + 1` s). Re-adding within the TTL continues from the stored state (generation rules apply).
- Shutdown: the client stops taking checks once admission closes, in-flight checks finish within
  their budget, then connections close (bounded, inside `FERRUM_SHUTDOWN_GRACE_MS`).
- **Implemented details (RL-05)**:
  - Capability check `ferrum_proxy::check_distributed` (pure): the client settings RL-03 accepts,
    one bucket identity per entry, the routes each entry binds, every route at most once. `ferrum
    check` runs it; `check --deep` also reads the backend files. Every snapshot compile runs it
    plus the backend file checks: boot, recovered admin state (also checked explicitly in
    `admin_host`), SIGHUP, admin validate/apply/rollback and tenant publishes (all through
    `ProxyPlane::preflight` and `install`), and the Kubernetes provider (which also runs it in
    `load_dir`, NACK `invalid-config`). The generation guard runs in every compile that has an
    active snapshot (preflight, install, SIGHUP, rollback); boot and recovered state have none, so
    the script's `stale` rule is the fence there.
  - A preflight never starts a client. Install and SIGHUP start one only when the backend has at
    least one entry and its fingerprint changed (every field of the block plus a SHA-256 over the
    CA certificates and the credential bytes, kept in memory only); otherwise the running client
    is reused, so an unrelated reload resets nothing. After the new snapshot is published the old
    client stops feeding the connection and breaker gauges at once and is closed after
    `timeoutMs + 5 ms + 1 s` (no request pinned to the old snapshot can still be checking), its
    close bounded by the client's 1 s drain. A candidate that fails after starting a client drops
    it. A backend without entries starts nothing.
  - Shutdown closes the active client after Pingora's server loop returns (requests drained).
  - `distributed_rate_limit_policies` is the number of entries in the active snapshot.
  - Tenant composition (decision of RL-05 on the RL-01 note): composing drops a tenant-owned
    entry's references to that tenant's routes the composition left out (for example a slice
    that removed a route), and drops the entry when none remain, so a tenant publish cannot make
    the platform's configuration invalid. Platform-owned entries and references outside the
    owner's namespace are not pruned and still fail validation.

## 9. Mixed generations and upgrade

Mixed-generation rules are those of section 4.4 plus the local guard of section 8. Mixed binaries:

| Process | Sees a config with distributed fields | Result |
|---|---|---|
| Binary before RL-01 | unknown field | rejected (`ferrum check` and boot exit 1, reload/NACK keeps last good) |
| RL-01 .. RL-04 build | activation guard | rejected the same way, explicitly "not supported by this build" |
| RL-05 and later | enforced | applied |

Upgrade sequence (Kubernetes; standalone is the same without the controller):

1. Upgrade the chart with `distributedRateLimit.enabled: false`. The new controller rolls every
   Gateway's data plane to the capable image. Nothing else changes (byte-identical config).
2. Create the Redis ACL user and the per-Gateway backend Secrets.
3. Enable the policy. The controller emits entries for Gateway `G` only once `G`'s Deployment has
   fully rolled out to the current template (`observedGeneration` current, `updatedReplicas ==
   replicas == availableReplicas`); until then those targets are `pending` (gauge and log) and the
   Secret is published without them. Never publish to a Gateway whose pods may run an older image.
4. Verify per pod: ACK `applied` at the new revision and `distributed_rate_limit_policies` > 0.

Downgrade: first disable the policy (or remove the targets) and wait for all ACKs, then roll the
images back. Rolling a data-plane image back while the published revision still contains
distributed fields makes new pods reject their boot config and crash-loop; the runbook must say so.

## 10. Security

- Threats: credential theft (files only, no inline secrets, redaction rules of section 6), Redis
  impersonation (mandatory TLS with a pinned CA and hostname), cross-tenant budget interference
  (owner in identity, owner checks at validation, tenant shares of the pool), forged ownership
  (validation rule 3, no request-derived identity), keyspace disclosure (hashed keys), resource
  exhaustion (bounded pool, waiters, reply size, connects, breaker), downgrade bypass (section 9).
- A tenant cannot author, select or observe a policy, a key or the backend; tenant metrics views
  get only `tenant_distributed_rate_limit_checks_total` for their own tenant.
- Shared Redis is a shared dependency: one realm per environment at least; per-Gateway ACL users
  for least privilege. Fail-open means a Redis outage removes the shared limit (FR-13 and FR-17
  local limits still apply); choose `closed` where over-admission is worse than unavailability.
- A compromised data plane can spend or mint tokens in its realm (section 4.1); Redis is not a
  security boundary between Gateways that share a realm and ACL user.
- No new third-party crates (section 11); the dependency review is unchanged.

## 11. Runtime packaging and client (decisions from the spike)

- **No driver dependency.** A minimal RESP2 client *(proposed `ferrum_policy::distributed`)* on
  `tokio-openssl` 0.6 / `openssl` 0.10 (already dependencies of `ferrum-policy`), OpenSSL as in
  [ADR-005](adr/0005-tls-backend-selection.md). `redis` 1.8.5 was verified (no replay, cancel-safe)
  but brings native-tls (Security.framework on macOS), its own driver task affinity, a multiplexed
  connection that keeps stalled exchanges open, and 76 crates in its dependency tree (with `tokio-native-tls-comp`). `fred` 10.1.0 replays in-flight
  commands after a disconnect by default (`max_command_attempts: 3`). See the spike report.
- **No cargo feature.** The code is always built; without `rateLimitBackend` no task, socket or
  thread exists.
- **Runtime.** Pingora gives every listener service its own runtime (`ServerConf::threads` 1,
  work stealing). The client runs on its own background service runtime *(proposed
  `ferrum-ratelimit`)* that owns every socket; listener runtimes submit checks over a bounded queue
  with a oneshot reply. Sockets are created on the runtime that polls them, one pool and one breaker
  serve all listeners, and a cancelled request only drops its oneshot receiver.
- **Defaults** (section 2.2): `timeoutMs` 50, `maxConnections` 8, waiters `32 × maxConnections`,
  tenant share 50%, platform reserve 25%, breaker 5 failures / 5 s. One command per connection,
  no pipelining.

## 12. Acceptance matrix mapping

| Case ([plan](distributed-rate-limiting-plan.md#acceptance-matrix)) | Design sections | First owner |
|---|---|---|
| A shared budget | 4.3, 4.5 (V1, V10), 11 | RL-09 |
| B ordering, exactly one debit | 3 | RL-05 (fake), RL-09 |
| C isolation | 1.3, 2.2 rules 2–4, 4.2, 7.3 | RL-01, RL-06, RL-09 |
| D failure and recovery | 5, 6 | RL-03, RL-09 |
| E revisions | 4.4, 8 | RL-02, RL-05, RL-09 |
| F Kubernetes targets | 7.3, 7.5 | RL-06, RL-10 |
| G scaling and rollback | 8, 9 | RL-07, RL-10 |

## 13. Interfaces for RL-01

Proposed by RL-00 and landed by RL-01 with the refinements marked **(RL-01)**. Everything else in
this document stays pending until its owner lands it.

- `ferrum-model`: `Config::rate_limit_backend: Option<RateLimitBackend>`,
  `Config::distributed_rate_limits: Vec<DistributedRateLimit>`, `RateLimitBackend`,
  `BackendBreaker { failures, open_ms }`, `DistributedRateLimit`, `DistributedKind { Route, Tenant }`,
  `FailureMode { Open, Closed }`, constants `MAX_DISTRIBUTED_RATE_LIMITS = 1024`,
  `MAX_DISTRIBUTED_RATE = 1_000_000`, `MAX_DISTRIBUTED_BURST = 1_000_000`,
  `MAX_DISTRIBUTED_ROUTES = 10_000`. **(RL-01)** Also `DISTRIBUTED_PLATFORM_OWNER` (`platform`),
  `DISTRIBUTED_STANDALONE_GATEWAY` (`standalone`), `DEFAULT_BACKEND_*` defaults,
  `RateLimitBackend::gateway_name()`, `DistributedRateLimit::owner_name()` and
  `DistributedKind::as_str()`: the single source of the identity defaults. Rust types follow
  section 2.2 (`u8` percentages, `usize` `maxConnections`, `u32` generation with `0` rejected by
  validation). `kind: route` is not serialized (default).
- `ferrum-config`: validation rules 2.2 (one function for both kinds), the activation guard
  (removed by RL-05, see below),
  `passwordFile` mode rule, generation guard helper used by preflight (RL-05 wires it).
  **(RL-01)** Names: `validate_distributed(&Config)` (pure, run by `validate`);
  `read_backend_files(&RateLimitBackend) -> BackendFiles` (CA, username, password; run by
  `validate_assets`, so by `ferrum check --deep`, boot, SIGHUP, admin apply and the Kubernetes
  provider; never connects); `check_generations(active, candidate)`;
  `reject_unsupported_distributed(&Config)`, run last by every validation entry point, returns a
  `ConfigError` whose new `kind()` is `ConfigErrorKind::Unsupported` (message
  `DISTRIBUTED_UNSUPPORTED`); `TranslatedId` / `TargetKind` parse and print the section 7.3 IDs.
  **(RL-05)** `reject_unsupported_distributed` and `DISTRIBUTED_UNSUPPORTED` are removed; every
  validation entry point now ends with `validate_distributed`. `ConfigErrorKind::Unsupported`
  stays (no rule produces it). The controller's `RL-05:` call sites run the full
  `validate::validate_config` on the applied candidate.
  **(RL-09 fix)** `validate_platform(&Config)`: `validate` of a delegated-mode platform base
  (section 2.2 rule 3). `parse`, `load` and `load_with_assets` (operator documents) use it;
  `validate`, `validate_distributed`, `collect_assets`, `revalidate_retained` and
  `load_with_assets_limited` (the Kubernetes loader) keep the full rules, and so do
  `tenancy::compose` and every revision the admin service applies or recovers. Without `tenancy`
  both are the same. `tenancy::prune_distributed` is public (`ferrum check` binds what the base
  itself binds in delegated mode); a process without the admin API composes nothing and runs
  `validate_distributed` on the file at boot and SIGHUP.
  Rule refinements: a backend whose `gateway` is `<namespace>/<name>` (the translator's form; the
  name part may be a DNS subdomain) requires every `id` to be a `TranslatedId` whose shape matches
  `kind`, the same translated `id` under two owners is `conflicting id`, and every route of a
  translated route entry must be expanded from the named object (its ID, without the `<tenant>/`
  qualification, starts with `<ns>/<name>/` or `<ns>/grpcroute_<name>/`); a tenant has at most one
  `kind: tenant` entry; one trailing newline (`\n` or `\r\n`) is removed from the credential files;
  the password must not contain control characters.
- `ferrum-policy::distributed` (module boundaries only in RL-01): `BucketIdentity { realm, gateway,
  owner, kind, id }` with `key()`; `CheckArgs { rate, burst, generation }`; `ReplyCode`;
  `CheckOutcome { Allowed { stale }, Denied { retry_after, stale } }`;
  `CheckError { Timeout, Busy, Connect, Tls, Auth, Reply, Io, BreakerOpen { retry_after }, Conflict, Malformed }`;
  `#[async_trait] trait DistributedStore { async fn check(&self, req: CheckRequest) -> Result<CheckOutcome, CheckError>; }`
  with `CheckRequest { key, args, owner: OwnerClass, budget: Duration }`; a counting `FakeStore`.
  **(RL-01)** `BucketIdentity` fields are private: `new(realm, gateway, owner, kind, id) ->
  Result<_, IdentityError>` (realm 1..=32 of `[a-z0-9-]`, other parts 1..=65535 bytes, so `key()`
  is infallible), `from_config(&RateLimitBackend, &DistributedRateLimit)`, accessors,
  `encoding()`, `owner_class()`. `CheckRequest::key` is `Arc<str>`; `OwnerClass { Platform,
  Tenant(Arc<str>) }`; `DistributedStore: Send + Sync`; `CheckArgs::from_config`,
  `ReplyCode::{from_code, code}`, `CheckOutcome::policy_outcome()` (same `Retry-After` rounding as
  `Decision::outcome`) and `CheckError::reason()` (the section 6 label). `FakeStore`:
  `allowing()`, `answering(result)`, `with_delay(d)`, `push(result)`, `calls()`, `requests()`.
  Predeclared files: `bucket.rs` (`PROTOCOL`, `REPLY_LEN`, `SCRIPT`) and `bucket.lua` (a
  placeholder that answers every call with an error reply and touches no key) for RL-02;
  `client.rs`, `pool.rs`, `breaker.rs` (empty, documented) for RL-03.
- Dependencies: none new. `ferrum-policy` already has `openssl`, `tokio-openssl`, `tokio`;
  `async-trait` is a workspace dependency to add to `ferrum-policy`. `Cargo.lock` gains no package.
  **(RL-01)** Verified: the lockfile diff is the single `async-trait` edge of `ferrum-policy`.

## 14. Open questions

1. Pilot envelope: one Redis primary handled about 40–54k checks/s with TLS on a shared 4-vCPU host
   before its thread saturated. RL-11 must measure on separate hosts before a capacity claim.
2. Whether `no_backend` should exclude the route (chosen, strict) or serve it unlimited with a condition.
3. Rates below 1/s (`period`) and weighted costs.
4. Breaker backoff growth (fixed open period chosen) and whether `busy` should count after a sustained period.
5. Redis Cluster / failover: a replica promoted after an asynchronous replication gap can lose recent
   debits (over-admission bounded by the lost window). Out of scope for the pilot; documented.
6. A default backend for every Gateway of the class instead of one entry per Gateway.
