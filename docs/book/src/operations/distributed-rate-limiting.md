# Runbook: distributed rate limits

This runbook is for operators who run distributed rate limits (FR-19) in a pilot. It covers Redis access control and TLS, the failure trade-offs, what each response means, the breaker and connection pool, alerts, state loss, generation-aware rollback, an isolated canary procedure, upgrades and downgrades, and the known limitations. Set the feature up with [Distributed rate limiting](../guide/distributed-rate-limiting.md) (standalone) or [Distributed rate limiting on Kubernetes](../kubernetes/distributed-rate-limiting.md).

> **Status:** approved for an isolated pilot with conditions, not for general production. The conditions and the evidence behind them are in the [pilot verdict](https://github.com/aupv9/ferrum-gateway/blob/main/docs/distributed-rate-limiting-pilot.md). The project's stable-release gates (a 72-hour soak, dedicated-host benchmarks against an NGINX baseline) are still open and are separate from this pilot.

## Before you start

- [ ] **One Redis 7 primary per environment**, reachable over TLS from every gateway, ideally in the same zone. Replicas, Sentinel and Redis Cluster are not supported: the gateway talks to one primary. A failover that promotes a replica can lose the most recent debits (bounded over-admission).
- [ ] **A dedicated ACL user per realm**, and per Gateway where you want least privilege (below).
- [ ] **`maxmemory-policy noeviction`**, or enough memory that buckets are never evicted. Each target is one small string key with a TTL.
- [ ] **Capacity.** On the measured 4-vCPU host one Redis core served roughly 40,000 to 50,000 checks per second, far above the gateways' own limit; each check cost the gateway about 55 to 125 µs of CPU and added 0.4 to 1.2 ms at p99 with Redis on the same host ([RL-11 report](https://github.com/aupv9/ferrum-gateway/blob/main/docs/benchmarks/distributed-rate-limit.md)). Add one network round trip to Redis per checked request on a real network.
- [ ] **Alerts** from the table below, on every gateway process.
- [ ] **An explicit `failureMode`** per entry, agreed with the route's owner.

## Redis access control

Grant the gateway user exactly what the bucket script needs, on its realm's key prefix only:

```text
user ferrum-gw on #<sha256 of the password> resetkeys ~ferrum:rl:v1:<realm>:* resetchannels -@all +evalsha +script|load +time +get +set
```

- `+evalsha` runs the script; `+script|load` loads it after a restart (`NOSCRIPT`). `+time +get +set` are required because Redis checks the commands a script runs against the calling user. Do not grant `EVAL`, `KEYS`, `FLUSHALL`, `CONFIG` or `CLIENT`.
- Store only the SHA-256 hash (`#...`) in ACL files and `ACL SETUSER` commands, never the password.
- Switch the `default` user off and keep an administrative user separate from the gateway user.
- **Make ACL changes durable.** `ACL SETUSER` changes only the running server. With an `aclfile`, run `ACL SAVE` after each change; when the ACL file comes from a read-only source (a Kubernetes Secret or ConfigMap, configuration management), update that source as well. Otherwise a Redis restart brings back the old passwords, which after a rotation means `auth` failures on every gateway.
- **An ACL denial is reported as `auth`.** A refused `AUTH`, a `NOPERM` reply, and the script's `ERR The user executing the script can't run this command or subcommand` all map to `reason="auth"`, a breaker failure. If `auth` failures start after an ACL change, compare the user's rules with the line above (`ACL GETUSER ferrum-gw`).
- **Blast radius.** Redis 7 cannot restrict a command to scripts, so the gateway's credential can read and write its realm's keys directly. A leaked credential can spend or mint tokens of every bucket in its realm, never another realm's. Use one realm and user per environment at least, and per Gateway for least privilege. Redis is not a security boundary between Gateways that share a realm and a user.

## TLS

- TLS only, 1.2 or newer. There is no plaintext mode. Configure Redis with `port 0` and a `tls-port`.
- The gateway trusts **only** the certificates in `caFile` (1 to 16 PEM certificates), never the system store, and verifies the server certificate's name against `serverName` (default: the endpoint host). With an IP endpoint, `serverName` is required and must be in the certificate's SAN.
- The gateway does not present a client certificate: set `tls-auth-clients no` (or `optional`) on Redis. Authentication is `AUTH` with the username and password files.
- **CA rotation:** put the old and new CA in `caFile`, reload (standalone) or roll the Secret (Kubernetes), switch the Redis server certificate, then remove the old CA.
- Wrong `serverName` or an unrelated CA fails every check with `reason="tls"` and sends nothing to Redis (verified in the RL-11 review).

## `failureMode`: open or closed

When Redis cannot decide, a `closed` entry answers 503 and an `open` entry lets the request continue to the backend without the shared limit (FR-13 and FR-17 local limits still apply). Every case:

| Case | `reason` | `closed` | `open` | Breaker |
|---|---|---|---|---|
| Allowed | — | continue | continue | success |
| Denied (bucket empty) | — | **429**, `Retry-After` from the store | **429** | success |
| Route deadline already over, or over during the check | `deadline` | **504** | **504** | not counted |
| No reply within `timeoutMs` | `timeout` | 503 | continue | failure* |
| No free connection or waiter slot (pool, waiter cap or tenant share) | `busy` | 503 | continue | not counted |
| TCP connect or DNS failure, Redis down | `connect` | 503 | continue | failure |
| TLS handshake or verification failure | `tls` | 503 | continue | failure |
| `AUTH` refused, `NOPERM`, ACL denial inside the script | `auth` | 503 | continue | failure |
| Malformed or oversized reply, error reply, `bad_args` | `reply` | 503 | continue | failure |
| Connection lost after the command was sent | `io` | 503 | continue | failure* |
| Same generation, different parameters in Redis | `conflict` | 503 | continue | not counted |
| Unparsable bucket state | `malformed` | 503 | continue | not counted |
| Breaker open, or half-open with the probe taken | `breaker_open` | 503, `Retry-After` = rest of the open period | continue | — |

\* Not counted when the connection had been idle for at least 1 s and no reply byte arrived (a flow a middlebox dropped silently; see the pool section).

- **Precedence:** 429 > 504 > 503 > continue. A definitive denial wins over a deadline; a deadline wins over a store failure.
- Every other 503 carries `Retry-After: 1`. Bodies are the gateway's standard error bodies.
- **No replay.** After a command was sent, a failure is final for that request; the only resend is the `NOSCRIPT` path, which cannot debit twice. A reply lost after Redis committed is a spent token: with `open`, that request may also go through (a single over-count per lost reply, never a double debit).
- Store outcomes never touch upstream health, the upstream circuit breakers or the retry budget.
- **Choose `closed`** where over-admission is worse than refusing traffic (a hard backend capacity, a paid quota), and run a highly available Redis. **Choose `open`** where availability matters more, alert on the bypass rate, and keep local limits as the floor.
- `readyz` and `healthz` never depend on Redis.

## Breaker, pool and timeouts

- **Budget.** A check waits at most `timeoutMs` (default 50 ms) in total, clipped to the route's remaining deadline. With a 50 ms budget a store outage adds at most about 50 ms to the first requests before the breaker opens.
- **Breaker.** Process-wide, one per backend. `breaker.failures` (default 5) consecutive failures open it for `breaker.openMs` (default 5 s); then exactly one real check is admitted as the half-open probe; success closes it, failure reopens it. `busy`, `deadline`, `conflict`, `malformed` and cancelled checks neither trip nor reset it. Gauge `distributed_rate_limit_breaker_state`: **0 closed, 1 half-open, 2 open** (the same order as `circuit_breaker_state`). In RL-11's ten outage cycles the breaker closed on the first half-open probe every time.
- **Pool.** At most `maxConnections` (default 8) connections per process, one command in flight each, no pipelining; at most 32 waiters per connection; beyond that `busy` at once. At most 2 connects at a time, backing off 100 ms to 5 s after failures; during a backoff checks fail at once with the last connect error. A tenant owner may hold at most `tenantSharePercent` (50%) of connections and waiters, all tenants together at most `100 - platformReservePercent` (75%).
- **Idle connections** (review finding F-2, fixed). Every connection has TCP keepalive (first probe after 15 s idle, then every 5 s) and the pool closes, unused, every connection idle for more than **30 s** before handing one out. After a quiet period the first checks therefore pay a fresh connect (TCP, TLS, `AUTH`) inside their budget. A `timeout` or `io` on a connection that was idle for at least 1 s, with no reply byte, still fails that request but does not count for the breaker, and the connection is destroyed.
- **Trade-off of that rule.** In a real outage the silent losses on idle connections are not counted, so the breaker opens after at most `maxConnections` extra failures (8 by default) — each costing one request up to `timeoutMs` — instead of after `breaker.failures`. In exchange, a middlebox that drops idle flows no longer opens the breaker while Redis is healthy (before the fix: 204 of 293 requests answered 503 over 21 s; after: 0 when the idle period exceeded the cap, at most one 50 ms timeout per dead connection otherwise).
- **NAT and load balancers.** Keep any NAT, firewall or load-balancer idle timeout between the gateways and Redis **above 30 s** (most default to several minutes), or make sure TCP keepalive probes every 15 s keep the flow alive. Only the unit tests exercise keepalive; no real middlebox was tested.

## Alerts

Gateway metrics have no prefix; the controller's start with `ferrum_controller_`. Thresholds are starting points, not tuned against production traffic.

| Signal | PromQL sketch | Meaning and first action |
|---|---|---|
| Breaker open | `max by (instance) (distributed_rate_limit_breaker_state) == 2` for 1 minute | The store is unreachable or refusing. Fail-closed routes answer 503. See [When the breaker opens](#when-the-breaker-opens). |
| Fail-open bypass | `sum(rate(distributed_rate_limit_checks_total{outcome="failed_open"}[5m])) / sum(rate(distributed_rate_limit_checks_total[5m])) > 0.01` | Requests passing without the shared limit. |
| Fail-closed refusals | `sum(rate(distributed_rate_limit_checks_total{outcome="failed_closed"}[5m])) > 0` | Requests refused because the store could not decide. |
| Pool saturated | `sum(rate(distributed_rate_limit_checks_total{reason="busy"}[5m])) > 0` | More concurrent checks than connections and waiters. RL-11 saw zero up to 20,000 rps; any `busy` is unexpected. Check gateway CPU and Redis latency before raising `maxConnections`. |
| Backend errors | `sum by (reason) (rate(distributed_rate_limit_checks_total{reason=~"timeout|connect|tls|auth|reply|io"}[5m])) > 0` | Network, TLS, ACL or protocol failures. `auth` after an ACL or credential change; `tls` after a certificate change. |
| Connect failures | `sum by (result) (rate(distributed_rate_limit_connects_total{result!="ok"}[5m])) > 0` | The reason class of failed connects. |
| Parameter conflict or bad state | `sum(rate(distributed_rate_limit_checks_total{reason=~"conflict|malformed"}[5m])) > 0` | Two configurations with the same generation and different values, or a corrupted key. |
| Slow checks | `histogram_quantile(0.99, sum by (le) (rate(distributed_rate_limit_check_duration_seconds_bucket[5m]))) > 0.025` | Redis or network latency approaching the budget. |
| Deadline hits | `sum(rate(distributed_rate_limit_checks_total{outcome="deadline"}[5m])) > 0` | Routes whose deadline runs out during the check (504). |
| Policy not converged (any) | `max by (job) (distributed_rate_limit_policies) != min by (job) (distributed_rate_limit_policies)` for 5 minutes, with `job` grouping the processes of one fleet or Gateway | Processes enforce different numbers of entries. |
| Policy not converged (Kubernetes) | `sum(ferrum_controller_ratelimit_targets{state=~"pending|no_backend|invalid"}) > 0` for 10 minutes, or `ferrum_controller_ack_lag_revisions > 0` for 5 minutes | Targets not enforced, refused routes, or pods behind. |
| Policy missing | `ferrum_controller_ratelimit_policy_loaded == 0` where you expect one | The controller started without `--rate-limit-policy`. |
| Store load | Redis `INFO commandstats` `cmdstat_evalsha` `usec_per_call` and CPU | Plan capacity before Redis's thread saturates. |

The FR-19 families appear on a gateway once it has a binding or has made a check; after that every series is always present. Tenants see only `tenant_distributed_rate_limit_checks_total` for themselves. No metric, log line, trace or error carries a Redis key, a credential or a request value.

## When the breaker opens

1. Read the reason: `distributed_rate_limit_checks_total` by `reason` and `distributed_rate_limit_connects_total` by `result` (`connect`: network or Redis down; `tls`: certificate or `serverName`; `auth`: password or ACL).
2. Check Redis from the gateway's network: `redis-cli --tls --cacert <ca> --sni <serverName> -h <host> -p <port> --user <admin> PING`.
3. If the outage lasts and fail-closed 503s hurt more than over-admission, switch the affected entries to `failureMode: open` (no generation bump needed) and reload, or remove the entries. Local limits stay in force.
4. Recovery needs no action: once Redis answers, the next half-open probe closes the breaker (at most `openMs` later).
5. After the recovery, expect a fresh full bucket on every target if Redis lost its data ([State loss](#state-loss)).

## State loss

Bucket state exists only in Redis. A Redis restart without persistence, a `FLUSHALL`/`FLUSHDB`, an eviction, a deleted key or a failover to a replica that missed recent writes gives the affected targets a **fresh, full bucket**: up to `burst` extra requests per target immediately, then the normal rate. The standalone walkthrough shows it: after a restart eight requests passed at once on a bucket that was empty before. This is by design; persistence (RDB or AOF) narrows it but is not required. Reloads, admin applies and Kubernetes revisions never reset a bucket.

## Changing limits and rolling back

- **Every change of `requestsPerSecond` or `burst` needs a higher `generation`.** Reloads, admin applies and Kubernetes data planes refuse a change without one, and refuse any lower generation, against the configuration they are running. The last good configuration keeps serving.
- **Rollback is roll-forward.** To restore old values, write them with a generation higher than any used. Restoring an old file, `POST /v1/config:rollback` to a revision with a lower generation, or `helm rollback` of the values are refused (`generation must not decrease`).
- **Same generation, different values is a `conflict`.** Redis keeps the parameters of the generation it stored. A process that starts (no active configuration to compare against) with the same generation but other values disagrees with the processes that kept the stored values: every check whose parameters differ from those stored in Redis gets `conflict` (no decision, 503 for `closed`, a counted bypass for `open`). Which side that is depends on who wrote the key last: once the key has expired (an idle bucket expires when it would have refilled), the next writer's parameters win and the other side gets `conflict`. Keep one monotonic generation per entry, under version control.
- **Mixed generations are safe.** A process that still sends a lower generation is decided by the newer stored parameters (`distributed_rate_limit_stale_generation_total`). A higher generation adopts the new parameters with the carried tokens clamped to the new burst, never topped up.
- **Removing** an entry stops its checks at once. Its key expires after at most `burst / requestsPerSecond + 1` seconds. Re-adding it within that time continues from the stored state.

## Isolated canary procedure

Run the pilot on a canary that cannot affect other traffic:

1. **Isolate the store.** A realm and ACL user for the canary only (`realm: canary-<env>`), ideally a Redis primary that serves nothing else.
2. **Isolate the traffic.** Standalone: a separate gateway fleet (or one extra process behind a weighted split) with the new configuration. Kubernetes: a dedicated canary `Gateway`, so the backend entry, Secret and data-plane pods belong to it alone; other Gateways stay byte-identical.
3. **Start fail-open and generous.** `failureMode: open` with a limit well above current traffic; confirm the checks are all `allowed`, zero `busy`, zero `failed_open`, and that the check latency fits the budget.
4. **Prove the shared budget** with the real limit on one route: the sum of 2xx across all processes stays within `burst + requestsPerSecond × seconds`, and every process reports the same `distributed_rate_limit_policies`.
5. **Rehearse the failure modes** on the canary: stop Redis (or block it) for a minute, confirm the alerts fire, the breaker opens and closes on recovery, and the expected 503s or bypasses; rotate the credentials once; roll a parameter change back with a higher generation.
6. **Then switch to the intended `failureMode`** and widen the canary step by step, watching the alert table.
7. **Exit:** remove the entries (or set `distributedRateLimit.enabled=false`) and confirm `distributed_rate_limit_policies 0` on every process.

## Upgrades and downgrades

- **Upgrade:** roll every process to a build with FR-19 first, with no FR-19 fields. A process without the feature rejects the fields as unknown, so an old process can never accept a policy and skip it; on Kubernetes the controller additionally waits for the rollout before publishing ([Readiness](../kubernetes/distributed-rate-limiting.md#readiness)).
- **Downgrade:** first remove the entries and the backend (or turn the feature off) and wait until every process runs without them (every Kubernetes pod ACKed), then roll the binaries or images back. An older data plane given a configuration with FR-19 fields refuses it: at boot it exits 1, on Kubernetes the pod crash-loops.
- **Admin persistence on downgrade:** see known limitation 2 below; the order above is not enough on its own when the admin API persists state.

## Known limitations

1. **A platform rollback in delegated mode restores entries as already pruned.** `POST /v1/config:rollback` (delegated tenancy) rebuilds the platform base from the target's *composed* revision. Composition drops references to tenant routes that were not served at that time, so the restored base lacks them: an entry that named `acme/a` and `acme/b` when only `acme/a` existed comes back as `acme/a` only, and `acme/b` is then served without the shared limit even after acme publishes it. An entry with no served route at the target revision disappears. Reproduced in RL-12 (`/b` went from 3 × 200 then 429 to 6 × 200 with zero store calls).
   **Procedure:** prefer `PUT /v1/config` of the intended platform document (with a higher generation where parameters change) over `config:rollback` for platform documents with tenant-route entries. After any platform rollback, `GET /v1/config`, compare `distributedRateLimits` with the intended document, and `PUT` the intended entries back. Reproduced: the re-`PUT` restored `[acme/a, acme/b]` and the 429s.
2. **A downgrade makes persisted admin state "corrupt".** The admin API persists the active configuration **and** its history (`historySize`, default 20) in `state.json` and `state.prev.json`. A build without FR-19 cannot parse a revision that contains `rateLimitBackend` or `distributedRateLimits`, treats both files as corrupt, and exits 1 at start (`admin state: persisted configuration is corrupt: .../state.json: unknown field 'rateLimitBackend'`), even when the active revision no longer has the fields. Reproduced in RL-12 with the pre-FR-19 base binary.
   **Procedure:** before the downgrade, remove the FR-19 sections through the admin API (or SIGHUP) and make sure the configuration file holds the configuration you want to keep (admin changes live only in the persisted state; `GET /v1/config` shows them), checked with `ferrum check --deep`. Stop the process. Move `state.json` and `state.prev.json` out of `admin.persistenceDir` (keep them as a backup; keep `audit.jsonl`). Start the older binary from the file: it starts at revision 1 with an empty rollback history. Reproduced: the base binary then served 200, and the FR-19 build later recovered the base binary's state normally. In delegated mode the tenancy sidecar (`tenancy-state.json`) also holds the platform base; remove the FR-19 sections from the platform base with a platform `PUT` before stopping, so the sidecar is clean (not reproduced in RL-12). Moving the sidecar aside would lose the tenant slices.
3. **Every distributed 429 and 503 closes the client connection** (as the local limits do). During a fleet-wide denial or a fail-closed outage, keep-alive clients reconnect for every request: a reconnect storm. Size the load balancer and TLS termination for it, and use `Retry-After`.
4. **Gauge windows.** For a moment after a reload that replaces the client, the connection and breaker gauges can show the retired client's last value; the live client corrects them on its next event (at most `openMs` for the breaker). Not enough to trigger an alert with a `for:` clause.
5. **Outage evidence uses the fixture's shim**, which accepts and then closes connections, so outage connects show as `tls`; a real refused or unreachable endpoint shows `connect`.
6. **A refused Kubernetes parameter change** (no generation bump) leaves the refused revision published. A pod that starts before you fix it (restart, eviction, scale-up, node drain) boots that revision and ACKs it as `applied`, while the other pods keep the previous one: the Gateway then runs two parameter sets with one generation, and the checks of whichever side does not match the stored state answer `conflict`. Reproduced in RL-12 on k3d (fail-closed route, 1/s burst 5 changed to burst 8 at generation 1, one of two pods deleted): the new pod applied the refused revision and, the idle key having expired, wrote burst 8; the old pod then answered `conflict` (503) on every check, so clients saw `200 503 200 503 200 200 503 503`. Raising the generation (`helm upgrade` with generation 2) brought both pods to the new revision and ended it. Fix a refused change at once; the Gateway shows `Programmed=False`, reason `Invalid`, while it lasts.
7. **Not verified:** separate hosts and a real network round trip to Redis; the full TDD section 16 timing (the disabled-path regression gate is inconclusive on the shared host); HTTP/2 client cancellation during a check; gRPC streaming end to end through a distributed check outside Kubernetes; a real NAT or load-balancer idle timeout; Redis failover, replicas, Sentinel or Cluster; the GitHub workflow `distributed-ratelimit.yml`, which has never run on GitHub.

## Next steps

- [Distributed rate limiting](../guide/distributed-rate-limiting.md)
- [Distributed rate limiting on Kubernetes](../kubernetes/distributed-rate-limiting.md)
- [Metrics](../reference/metrics.md#distributed-rate-limits-fr-19)
- [Production checklist](production.md)
