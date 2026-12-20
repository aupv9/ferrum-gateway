# Distributed rate limiting (FR-19): independent correctness review (RL-11)

Reviewed revision: `9628a17` on `claude/busy-faraday-aw4w9t` (the RL-10 head), plus the fix listed
under "Fixed in this change". The review read the code; it did not rely on the earlier bots'
reports. Claims marked "reproduced" were run against the release binary of `9628a17`
(`ferrum-cand`, sha256 `bc838832c1f0...`) and the RL-08 fixture (`tests/integration/redis_fixture.py`,
Redis over TLS on loopback, optional TCP fault shim). The performance side is in
[`distributed-rate-limit.md`](distributed-rate-limit.md).

Code read: `crates/ferrum-policy/src/distributed/**` (client, pool, connection, RESP parser,
breaker, admission, bucket script), `crates/ferrum-proxy/src/distributed.rs` and its call sites in
`lib.rs`, `plane.rs` and `reload.rs`, `crates/ferrum-config/src/distributed.rs`,
`crates/ferrum-gwapi/src/ratelimit.rs`, `crates/ferrum-controller/src/{ratelimit_policy,reconcile,provision}.rs`,
`deploy/helm/ferrum-gateway`.

## Findings

| ID | Severity | Area | Summary | Owner | Status |
|---|---|---|---|---|---|
| F-1 | Low | Observability | Removing every entry (or the whole backend) leaves the retired client's connection and breaker gauges behind for good; an open breaker keeps alerting with no backend configured | RL-05 | **fixed here**, with a regression test |
| F-2 | Medium | Bounded workload / resilience | Pooled Redis connections have no TCP keepalive, no health check and no idle age limit; connections that die silently (NAT or load-balancer idle timeout) are reused, each costs a full timeout counted as a breaker failure, and the breaker opens while Redis is healthy | RL-03 | **fixed** in `740445d` (F-2 status update) |

Observations (no defect, recorded for the operator guide, RL-12):

- **O-1. Every distributed 429 and 503 closes the client connection.** All reject paths call
  `session.set_keepalive(None)` (`reject_policy` and `reject_unavailable` in
  `crates/ferrum-proxy/src/lib.rs`). This is the existing behaviour of the local limits too, so not
  new, but with a shared budget it matters more: a fleet-wide denial or a fail-closed outage turns
  every rejected request into a new TCP (and possibly TLS) handshake for the client. Seen in the
  measurements: a keep-alive generator against a denying policy degenerated into a reconnect storm
  (about 62k denials in 10 s) and had to be replaced by a one-request-per-connection client.
- **O-2. Gauge ownership has two harmless windows.** (a) `TelemetryObserver` checks `muted` and then
  stores, so a retired client that is mid-update when it is muted can still write one value after
  the new snapshot published its own; the next event of the live client corrects it. (b) A client
  started by a compile whose install then fails (for example a lost revision race) publishes
  `connections 0/0` and `breaker closed` at start; the live client corrects the connection gauge on
  its next lease and the breaker gauge on its next transition (at most `openMs` when it was open).
  Both are below what an alert would notice; not changed.
- **O-3. The outage fixture reports `tls`, not `connect`.** During an outage the shim accepts and
  closes, so the gateway classifies the failed connects as `tls`. With a real refused or
  unreachable endpoint the reason is `connect`. Only matters when reading the outage evidence.

### F-1: stale client gauges after the last entry or the backend is removed (Low, fixed)

- **Where.** `crates/ferrum-proxy/src/distributed.rs` `retire()` mutes the old client's
  `TelemetryObserver` so that a newer client owns `distributed_rate_limit_connections{state}` and
  `distributed_rate_limit_breaker_state`. When the new snapshot has **no** client (no
  `rateLimitBackend`, or a backend without any `distributedRateLimits` entry), nothing owns the
  gauges any more and they keep the retired client's last values.
- **Reproduction.** Unit level: the new test `fr19_removing_every_policy_resets_the_client_gauges`
  in `crates/ferrum-proxy/src/distributed/tests.rs` sets the running client's gauges (3 idle
  connections, breaker open), applies an unrelated change (values kept, correct) and then a config
  without entries. On `9628a17` it fails with the idle-connection gauge still at 3 (run with the
  fix reverted); with the fix it passes. In a process the same happens when the breaker is open
  (Redis unreachable) and the operator removes the entries or the backend:
  `distributed_rate_limit_policies` drops to 0 while `distributed_rate_limit_breaker_state` stays 2
  until the process restarts (from the code; not run against a binary).
- **Impact.** An alert on `breaker_state == 2` (the runbook signal for an unreachable store) fires
  forever after an operator removes the feature as the remedy; dashboards show pooled connections
  that no longer exist. No effect on traffic.
- **Fix.** `Snapshot::publish_distributed_metrics` (`crates/ferrum-proxy/src/lib.rs`) resets the
  connection gauges to 0 and the breaker gauge to closed when the snapshot has no client, and both
  publish sites (`plane.rs` apply, `reload.rs` reload) now call it after `distributed::retire`, so
  the muted client can no longer overwrite the reset. A reload that keeps the client (unrelated
  change) keeps its values; the test checks both cases.

### F-2: silently dead pooled connections open the breaker while Redis is healthy (Medium, fixed)

- **Where.** `crates/ferrum-policy/src/distributed/client/conn.rs` opens the socket with
  `TCP_NODELAY` only (no `SO_KEEPALIVE`). `Conn::is_stale` (polled before every reuse) detects only
  a connection that already received a FIN/RST or stray bytes. `pool.rs` `take_live_idle` reuses
  idle connections LIFO (`idle.pop()`), with no idle age limit and no `PING`. A timeout after the
  send counts as a breaker failure (`breaker.rs` `Verdict::of`), five consecutive failures open the
  breaker for `openMs`.
- **Trigger.** Anything between the gateway and Redis that drops idle flows without telling either
  end: a NAT gateway, a cloud load balancer or firewall with an idle timeout (several managed
  Redis offerings document a fronting load balancer with a 10-minute idle timeout and recommend
  keepalives), or a Redis failover that moves the address. During quiet periods (night traffic,
  a canary with little traffic) the LIFO pool keeps the bottom connections idle the longest, so
  these are exactly the connections that die.
- **Reproduction (reproduced).** `stale_idle.py` (evidence below): warm the pool to 8 connections
  through the fixture's shim, then make every existing shim connection hold its replies (shim
  `delay` rule per connection id; new connections pass untouched, so the store and the path to it
  are healthy), then send one request every 100 ms to a `failureMode: closed` route for 30 s.
  Control: the same, but the existing connections are closed (FIN) instead.

  | variant | requests | non-200 | first / last non-200 | FR-19 outcomes |
  |---|---|---|---|---|
  | control: existing connections closed (FIN) | 294 | 0 | - | 294 `allowed` (`is_stale` discards all 8, one new connection) |
  | existing connections silently stalled | 292 | 204 (all 503) | 0.05 s / 20.93 s | 88 `allowed`, 8 `failed_closed/timeout`, 196 `failed_closed/breaker_open` |

  In the stalled variant the first five requests each waited the full 50 ms timeout on a dead
  connection and opened the breaker; each of the next three half-open probes (the first at 5.8 s,
  then one per `openMs`) took the next dead idle connection, timed out and reopened it. Only after
  all 8 dead connections had been destroyed did the probe open a fresh connection (one connect in total) and
  close the breaker: about 21 s of 503 on a fail-closed route with a healthy Redis, from 8 timeouts.
  The control shows the designed path works for connections that are closed visibly.
- **Impact.** After an idle period longer than the middlebox timeout, fail-closed routes answer 503
  and fail-open routes bypass the shared limit for one or more `openMs` periods although Redis is
  reachable; repeated every quiet period. With `timeoutMs` 50 the requests that meet a dead
  connection also take the full timeout.
- **Suggested fix (RL-03).** Enable TCP keepalive on the Redis socket (for example 30 s idle, 10 s
  interval, 3 probes, via `socket2` or `TcpSocket` before connect), and either cap idle age
  (close connections idle longer than about 60 s on checkout, which also makes the pool shrink at
  night) or reuse FIFO so all idle connections stay warm. Optionally do not count a timeout on a
  connection idle for longer than a threshold as a breaker failure, but retry once on a fresh
  connection only where the script makes that safe (it does not for a timeout after the send:
  the debit may have committed). Keepalive plus an idle age cap is the simple, safe part. Not
  fixed here: not trivial (socket options, a configuration decision on the timeouts and new
  tests against the fake store).
- **Status update: fixed** (RL-03 follow-up, commit `740445d` on `claude/busy-faraday-aw4w9t`). What changed
  (design section 5, RL-03 "Implemented details"):
  - **TCP keepalive** on every Redis socket (`client/conn.rs`, `socket2::SockRef` on the tokio
    stream after connect; `socket2` was already in `Cargo.lock`): first probe after 15 s idle,
    then every 5 s, the system's probe count. It keeps middlebox flow state alive and lets the
    kernel fail a dead path, which the existing stale check then discards before any send.
  - **Idle age cap** (`pool.rs`): every checkout first closes, unused, each idle connection idle
    for longer than `IDLE_MAX` = 30 s (below common NAT and load-balancer idle timeouts), on the
    injected clock; the check takes a younger connection or a fresh connect inside its own
    budget. The pool stays LIFO and now shrinks to what the traffic uses. Nothing new is ever
    sent (no `PING`): a connection is written to only once it was chosen, as before.
  - **Silent loss on a long-idle connection is neutral for the breaker** (`client.rs`): a
    `timeout` or `io` on a connection idle for at least `IDLE_SUSPECT` = 1 s before the check,
    with no reply byte received, still answers `timeout`/`io` (the route's failure mode applies,
    nothing is resent) but does not count. The connection is destroyed, so this applies at most
    once per connection that was idle when the loss began; fresh or recently used connections,
    and any failure after a reply byte (including the `NOSCRIPT` path), count as before, so a real
    outage opens the breaker after at most `maxConnections` additional failures.
  - Invariants kept: one command per connection, no pipelining, `NOSCRIPT` the only resend, no
    replay after a send, bounded pool, waiters and connects (at most 2 at once), owner shares and
    the platform reserve (the cap only removes idle connections; shares are unchanged).
  - Tests (`client/tests.rs`, fake TLS server and `ManualClock`):
    `idle_connections_past_the_age_cap_are_closed_without_a_send` (29 s idle is reused, 31 s idle
    closes the whole idle pool with zero commands on the old connections and one fresh connect),
    `a_silent_loss_on_a_long_idle_connection_does_not_count_for_the_breaker` (EOF and timeout on
    long-idle connections neutral with `breaker.failures` 1, the next fresh-connection timeout
    opens it, every check sent once), `failures_on_recently_used_or_answering_connections_still_count`
    (idle 999 ms, and a timeout after a `NOSCRIPT` reply, both open it) and
    `new_connections_enable_tcp_keepalive` (`SO_KEEPALIVE` on, keepalive timer due within 15 s in
    `/proc/net/tcp`). With the cap or the neutral rule disabled, the first two tests fail.
  - **Reproduction after the fix** (`stale_idle_fix.py`, `stale_idle_fix.json`; release binaries
    of `9628a17` (`bc838832c1f0...`, before) and of the fix (`860016052e91...`, after), same
    fixture, shim and workload as above; `blackhole-aged` waits 35 s after the stall, longer than
    the idle cap, before the traffic starts, which is how an idle timeout actually hits):

    | binary | variant | requests | non-200 | first / last non-200 | FR-19 outcomes | max latency |
    |---|---|---|---|---|---|---|
    | before | control (FIN) | 294 | 0 | - | 294 `allowed` | 6.1 ms |
    | before | stalled, traffic after 0.5 s | 293 | 204 (503) | 0.05 s / 20.92 s | 89 `allowed`, 8 `timeout`, 196 `breaker_open` | 52.9 ms |
    | before | stalled, traffic after 35 s idle | 293 | 204 (503) | 0.05 s / 20.92 s | 89 `allowed`, 8 `timeout`, 196 `breaker_open` | 52.7 ms |
    | after | control (FIN) | 294 | 0 | - | 294 `allowed` | 5.2 ms |
    | after | stalled, traffic after 0.5 s | 291 | 8 (503) | 0.05 s / 1.12 s | 283 `allowed`, 8 `timeout`, 0 `breaker_open` | 52.8 ms |
    | after | stalled, traffic after 35 s idle | 295 | 0 | - | 295 `allowed` | 7.0 ms |

    After an idle period longer than the cap the 503 window is gone: the first request closed
    all 8 idle connections unused (the shim delayed nothing), opened one connection and was
    answered in 7.0 ms. When the connections die younger than the cap (the RL-11 variant, about
    2 s idle) the window is bounded to one 50 ms timeout per dead connection (8 requests within
    1.1 s) and the breaker stays closed, against 204 responses over 20.9 s before. The shim
    stalls at the application layer, so the kernel still answers keepalive probes: keepalive is
    covered by the unit test only.
  - Checks at `740445d` (`CARGO_INCREMENTAL=0`, `--locked --offline`, after touching every crate
    source): fmt, clippy with all features and with default features (`-D warnings`), full
    workspace test with all features 939 passed / 0 failed / 12 ignored (935 before plus the four
    tests above), build, the five smokes, the fixture self-test (Redis 7.0.15) and
    `distributed_rate_limit_smoke.py` (5 of 5 cases) all pass.

## Areas checked and found consistent with the design

Each area lists what was checked; "reproduced" means a run against the release binary, otherwise
code reading (with the unit and integration tests that cover it).

- **Request cancellation.** The check future is wrapped so the metrics guard records exactly one
  observation whether the check completes, times out or is dropped (proxy `distributed.rs`). In
  the client a caller that goes away before the send releases its ticket and leaves the connection
  in the pool; after the send the connection is destroyed (an ambiguous reply must not be read by
  the next caller), and the admission ticket and connection slot are released on drop. HTTP/1
  request futures are not dropped during `request_filter` in Pingora (the client's disconnect is
  only noticed on the next read), so cancellation mid-check needs HTTP/2 to happen at all; not run
  here (no HTTP/2 client cancellation harness), covered by the client's unit tests with dropped
  futures.
- **State fencing and generations.** `bucket.lua` stores generation, rate and burst with the
  tokens. A higher generation takes over with the carried tokens clamped to the new burst (never
  topped up); a lower one is debited under the stored, newer parameters (`stale`); the same
  generation with other parameters is a `conflict` and writes nothing. Refill is exact integer
  arithmetic in micro-tokens with `ceil` for the retry time, and the TTL covers a full refill, as in
  design section 4.4. On the gateway, `check_generations` (`ferrum-config/src/distributed.rs`)
  refuses a candidate that lowers a generation, or changes rate or burst without raising it,
  against the active snapshot; reload and apply keep the last good snapshot on refusal. The key is SHA-256 of realm, gateway, owner, kind and id, so a policy
  rename or a different owner never shares a bucket.
- **TLS verification (reproduced).** The connector uses only the configured CA bundle
  (`set_cert_store` replaces the default store), `SslVerifyMode::PEER`, hostname verification
  through `into_ssl(serverName)` and TLS 1.2 as the minimum. Against the fixture: a `serverName`
  the certificate does not name and an unrelated CA both fail every check with reason `tls`
  (closed route 503), with zero `EVALSHA` executed. Result (`checks.json`): wrong `serverName` and
  unrelated CA each gave 6 of 6 requests 503 (`failed_closed/tls` 5, then `breaker_open` 1), one
  `tls` connect, zero `EVALSHA`; the correct settings gave 6 of 6 200 with 7 `EVALSHA` (the first
  one meets `NOSCRIPT` and is resent).
- **Secret mounts and file permissions (reproduced).** `passwordFile` must not grant anything beyond
  group read (`mode & 0o037 == 0`, checked on the target of a symlink, as Kubernetes Secret volumes
  are symlinks). The controller mounts the per-Gateway Secret with `defaultMode` 0440 and sets
  `fsGroup` 65532 (the pod already runs as 65532), so the mounted file passes the check. The
  data-plane pod reads the backend Secret only through that mount: its per-Gateway Role is pinned
  by `resourceNames` to its config Secret and status ConfigMap (`provision.rs`). The controller's
  cluster-wide Secret access in the chart predates FR-19 (TLS Secrets in any namespace). `ferrum
  check --deep` against the fixture password file: 0600, 0640 and 0440 accepted
  (exit 0); 0644, 0660 and 0604 refused (exit 1, "secret file must not be writable by group or
  accessible by others").
- **Bounded workload.** One `ferrum-ratelimit` current-thread runtime per process; admission
  tickets 33 x `maxConnections`, tenant share 50%, platform reserve 25%, waiter cap and per-owner
  shares enforced both at admission and in the pool; reply size capped before parsing (RESP parser
  refuses oversized and nested replies); connects limited per pool and backed off. Measured: under
  10 outage cycles in-flight checks returned to 0-1, connections to 1 per gateway, fds, threads and
  Redis clients did not grow (`outage.json`). The breaker hands exactly one half-open probe out per
  epoch, and a stale epoch's result cannot close a newer open period.
- **Policy and tenant isolation.** Owner is part of the key and of the admission share; tenant ids
  `platform`, `system`, `ferrum` and `default` are reserved, so a tenant cannot name itself into the
  platform's buckets or share. Config validation refuses an entry whose routes belong to another
  owner ("owner mismatch", also against the tenant prefix of composed route IDs) and an owner that
  is not a declared tenant. The Gateway API translation (`ferrum-gwapi/src/ratelimit.rs`,
  controller `ratelimit_policy.rs`) resolves targets by the original route object and the owner
  computed for its namespace, puts `<namespace>/<name>` of the Gateway into the key, and refuses
  (does not serve) a route bound by two policies or bound on a Gateway without a usable backend,
  so enforcement is never dropped silently.
- **Mixed-version rollout (design section 9, reproduced).** The base binary (`0c4b4b8`) refuses a
  config with FR-19 fields (`ferrum check` exit 1, "unknown field `rateLimitBackend`"), the
  candidate accepts it (exit 0), and `check --deep` fails when a referenced file is missing. The
  controller publishes entries for a Gateway only when every pod runs the capable image with the
  Secret mounted (`reconcile.rs` `rate_limit_readiness`); until then the targets are `pending` and
  served without the shared limit (by design). The two limitations already recorded for RL-12 are
  not repeated as findings and were not re-tested here: (a) a platform rollback restores entries
  as already pruned; (b) a downgrade from a build with distributed limits makes persisted state
  "corrupt". The downgrade order of design section 9 (disable, wait for ACKs, then roll images
  back) is the documented way around (b).

## Fixed in this change

| Finding | Files | Regression test |
|---|---|---|
| F-1 | `crates/ferrum-proxy/src/lib.rs` (`publish_distributed_metrics`), `plane.rs`, `reload.rs` (call order) | `fr19_removing_every_policy_resets_the_client_gauges` in `crates/ferrum-proxy/src/distributed/tests.rs` |
| F-2 (follow-up commit `740445d`) | `crates/ferrum-policy/src/distributed/{pool.rs,client.rs,client/conn.rs}`, `crates/ferrum-policy/Cargo.toml` (`socket2`, already locked) | four tests in `crates/ferrum-policy/src/distributed/client/tests.rs` (F-2 status update) |

The measured binaries do not contain this fix (it touches only gauge publication on apply and
reload, never the request path).

## Evidence

- `docs/benchmarks/results/distributed-rate-limit/review/stale_idle_fix.json` (script
  `stale_idle_fix.py`): F-2 reproduction before and after the fix, plus the 35 s idle variant.
- `docs/benchmarks/results/distributed-rate-limit/review/stale_idle.json`: F-2 reproduction and
  control (statuses per request, FR-19 outcome deltas, shim counters).
- `docs/benchmarks/results/distributed-rate-limit/review/checks.json`: TLS, CA, file mode and
  mixed-binary spot checks.
- `docs/benchmarks/results/distributed-rate-limit/review/*.py`: the two scripts (they import the
  scale scenario and the RL-08 fixture; paths at the top point at the RL-11 scratch binaries).
- `docs/benchmarks/results/distributed-rate-limit/outage/outage.json`: ten outage cycles.

## Not checked

- HTTP/2 client cancellation during a check (no harness here; covered only by unit tests).
- A real NAT or load balancer idle timeout for F-2 (simulated with the shim).
- Kubernetes Secret rotation and rollout ordering on a cluster (RL-10's lane ran cases F and G).
- Redis Cluster, Sentinel or a replica failover (out of scope for the pilot; single primary).
