# FR-19 distributed rate limiting: pilot verdict (RL-12)

**Verdict: GO WITH CONDITIONS** for an **isolated canary pilot**: one dedicated Gateway (or one
standalone gateway group), a few routes whose owners agreed, one Redis 7 primary in the same zone,
and the conditions below. This is **not** a stable-release or general-availability verdict, and it
is **NO-GO** for enabling FR-19 on shared production Gateways until the pilot conditions are met.

Decided on 2026-12-20 at commit `1f610c7` (the code under test; RL-12 changed documentation only).
Inputs: the [plan](distributed-rate-limiting-plan.md#pilot-decision), the
[design](distributed-rate-limiting-design.md), the RL-11
[cost and capacity report](benchmarks/distributed-rate-limit.md) and its
[independent review](benchmarks/distributed-rate-limit-review.md), and the evidence table in
[ACCEPTANCE section 17](ACCEPTANCE.md#17-fr-19-distributed-rate-limiting-pilot-evidence-rl-12).

## Rationale

Every correctness case (A to G) passed on the tested revision with real processes, a real TLS Redis
with a scoped ACL and a real three-node k3d cluster, and the exact counts that the plan demands
(case A: 8 x 200, 24 x 429 with `Retry-After: 1`, 8 upstream hits, 32 store executions, 0 errors,
re-run twice at `1f610c7`); the failure matrix of design section 5 matched in every row; ten
outage/recovery cycles showed no growth; the one product bug found by RL-09 and the two RL-11
findings (F-1, F-2) are fixed with regression evidence; dependency checks are clean; and the
operator guide was reproduced as written, standalone and on a cluster (section "Reproduction" below).
Two things keep this from a plain GO. First, the evidence is from **one shared 4-vCPU host**
(loopback to Redis, generator on the same machine). The A-E suite also passes on a GitHub runner,
but Redis is local there too, so nothing yet shows the behaviour over a real network or on separate
hosts. Second, one proposed performance gate, the **disabled-path regression of at most 5%**, is
**inconclusive**: the host's run-to-run spread (12-30%) is larger than what the gate must resolve.
No regression is visible at the 10-15% this host can resolve, and the code path for a route without
a binding adds one `Option` test, so the target is kept and its measurement moves to the pilot
(condition P-3) and to the stable-release requirements, rather than being declared met. A missing
measurement is recorded as missing, not as a pass.

## Pilot-decision gates and results

The four bullets of the plan's [pilot decision](distributed-rate-limiting-plan.md#pilot-decision),
each with its result. Commits, commands and raw artefacts are in
[ACCEPTANCE 17](ACCEPTANCE.md#17-fr-19-distributed-rate-limiting-pilot-evidence-rl-12).

### Correctness: PASS

| Requirement | Result |
|---|---|
| Case A, shared budget (exact) | **Pass**, 2 of 2 runs at `1f610c7` (RL-12) and 2 of 2 at the RL-09 tree: 8 x 200, 24 x 429 each with `Retry-After: 1`, 8 upstream hits, 32 `EVALSHA`, 0 errors; waves of 33-60 ms of Redis server time (limit: under 1 s); the skewed 20/4/4/4 split gives the same counts. Refill verified on a second process. |
| Cases B, C, E (ordering, isolation, revisions) | **Pass**, same runs: zero store calls for early exits, one per eligible primary request (retries, mirrors, SSE and WebSocket included); exhaustion stays within owner, kind, realm and Gateway; reload, admin apply and restart keep the bucket; stale writers do not overwrite; rollback below the stored generation is refused (422); after interrupted requests allows 27 <= bound 27. 331 checks per run, 0 failed. |
| Case D, failure matrix | **Pass**: every row of design section 5 (status, counter, upstream hits); a reply lost after commit is executed once and never replayed. |
| Cases F and G, Kubernetes (RL-10) | **Pass**, 99 checks, 0 failed, at `9628a17` (k3s v1.35.11): one bucket per HTTPRoute across 2 hosts x 3 matches, a same-name GRPCRoute separate, every pod handled attempts, two delegated tenants each spend one budget. Scaling 2 -> 5 -> 2 with a 90/10 split, pod deletion, endpoint churn, controller leader change: S1 1,319 <= bound 1,319, cumulative 7,750 <= 7,894, healthy-phase consumption at least 99.99%. Re-run at `1f610c7` by RL-12: 99 / 0 again (S1 1,319 <= 1,319; final cumulative 7,675 <= 7,816). |
| No unexplained over-admission or duplicate debit on a healthy primary | **Pass**: every checkpoint inside `burst + floor(rate x elapsed)`; sustained 60 s: 18,001 hits for 18,000.5 tokens (bound 18,050). |
| Public responses for denials and integrity failures | **Pass**: 429 with `Retry-After` for denials; 503 (fail-closed) or served (fail-open) for backend failures, ACL revocation, wrong CA, malformed and conflicting state; 504 when the reply arrives after the route deadline (case D, one check per row). The precedence 429 > 504 > 503 follows design section 5. |
| Failure cases and bypasses reported separately | **Pass**: `distributed_rate_limit_checks_total{outcome,reason}` separates `allowed`, `denied`, `busy`, `failed_open`, `failed_closed`, `bypass`; the gates never count a bypass as a healthy debit. |
| Bug found on the way | RL-09 found tenant-route references that were not checked against the composed config (fixed in `fbb000f`, regression tests added). |

### Resilience: PASS

| Requirement | Result |
|---|---|
| Bounded checks under a stalled backend | **Pass** (RL-09 case D, RL-03): a stall beyond `timeoutMs` answers within the check budget (503 closed / served open); a stall beyond the route deadline answers 504; no upstream hit for a denial, a closed failure or an expired deadline. |
| Recovery on the first successful half-open probe | **Pass**: one half-open probe per recovery (RL-03 real store); in RL-11 every one of 10 cycles closed the breaker 2.27-2.28 s after the restore, on the first probe. |
| Continued service on unbound routes | **Pass**: unbound routes and admin throttles need no Redis (case C; outage cycles; RL-12 standalone outage step). |
| No net growth after ten outage/recovery cycles | **Pass**: after every cycle in-flight 0-1, 1 pool connection per gateway, fds 37 (one gateway 38 after cycle 10), threads 10, Redis clients 4. |
| Idle connection loss (F-2) | **Fixed** in `740445d`: before the fix a silently dropped idle connection gave 204 of 293 requests 503 over about 21 s while Redis was healthy; after it, 0. Trade-off: a real outage that starts on long-idle connections opens the breaker after at most `maxConnections` extra failures. |

### Performance: PASS WITH ONE INCONCLUSIVE GATE (revised into pilot condition P-3)

All on one shared 4-vCPU host, Redis over loopback ([RL-11](benchmarks/distributed-rate-limit.md)).

| Gate (proposed in the plan) | Result | Disposition |
|---|---|---|
| Added p99 at most 5 ms with Redis in the same zone, at pilot RPS | **Pass**: +1.22 ms (hot key) and +1.07 ms (1000 keys) at 2,000 rps balanced, +0.62/+0.38 ms skewed; worst single pairing 2.80 ms; at most +1.2 ms up to 10,000 rps. | Met on the same host. A real network adds at least one RTT per checked request: re-measured in the pilot (P-4). |
| Zero unexpected `busy` or fail-open | **Pass**: 0 of 3,003,587 checks; 0 at every sweep point up to 20,000 rps; 0 in the 60 s sustained run. | Met. |
| Disabled-path p99 and CPU per request at most 5% versus the base | **Inconclusive**: medians +3.4% / +0.6% (p99, balanced / skewed), +2.4% / -10.7% (CPU); spread 12-30% IQR/median; bootstrap intervals exclude regressions above about 10-15%, not 5%. | **Target kept, measurement moved**: P-3 for the pilot; the TDD section 16 run on a quiet dedicated host stays a stable-release requirement. Rationale: no comparison shows a regression; the unbound path adds one `Option` test and `None` checks when logging; access-log lines are byte-identical to the base's. |
| Sustained 60 s at least 95% of replenished tokens, no backend errors | **Pass**: 100.0% (18,001 of 18,000.5), 0 backend errors, only 200 and 429. | Met. |
| Capacity (context, not a gate) | Three gateways and Redis on 2 shared vCPUs serve about 10,000 checked rps at p99 at most 3.1 ms and saturate at 14,000-16,000; gateway CPU 55-125 us per check (about double the per-request CPU at low rates); Redis 15-37 us per `EVALSHA`; RSS +2-3 MiB per gateway. On this host the gateways' CPU per check is the limit, not Redis. | Size the pilot from these numbers with headroom (P-5). |

### Operations: PASS ON A SINGLE HOST AND ONE CLUSTER; GITHUB LANE NOT RUN

| Requirement | Result |
|---|---|
| All serving pods ACK | **Pass**: RL-10 waited for every pod's ACK before each phase; RL-12 verified per-pod ACKs, `distributed_rate_limit_policies` and the controller target gauge with the commands of the [Kubernetes page](book/src/kubernetes/distributed-rate-limiting.md). |
| Alert signals | **Pass (defined and observed, not wired to a live alerting stack)**: the [runbook](book/src/operations/distributed-rate-limiting.md#alerts) defines breaker open, fail-open/bypass rate, `busy`, backend errors, duration and policy convergence; RL-12 saw the breaker state, `failed_closed` / `failed_open`, the `connect`, `auth` and `conflict` reasons, the per-pod policy count and the controller target gauge change as the alerts expect; `busy` and the duration threshold were never reached (RL-11: 0 `busy` in about 3 million checks), so those two alerts are untested. |
| Secret rotation | **Pass**: RL-10 T5 (v1 -> v2 with ACL revocation of v1, no authentication failure); RL-12 standalone and cluster reproductions. |
| Rollback | **Pass with known limitations**: rollback is a roll-forward with a higher generation (RL-09 E, RL-10 T6, RL-12); the same generation with other parameters is refused. Limitations (a) and (b) below were reproduced by RL-12 and have documented procedures. |
| RBAC | **Reviewed**: no RBAC change (the controller already watches Secret metadata; kubelet mounts the per-Gateway Secret; the data-plane Role is not widened). |
| Dependency results | **Pass**: `cargo audit` 0 vulnerabilities (the three ignored advisories are the CI's existing ones), `cargo deny` advisories, bans, licenses and sources ok, `Cargo.lock` unchanged; no new crates (ADR decision 5). |
| Pending findings | None open from RL-09 or RL-11. Observations O-1 (a 429 closes the client connection), O-2 and O-3 (metric reasons during fixture-refused connects show as `tls`) are documented in the runbook. |
| Per-tenant isolation | **Pass**: case C, case F (delegated), tenant share and platform reserve (RL-03: tenant saturation leaves the reserve usable). |
| Kubernetes run (blocks the multi-replica verdict if missing) | **Present**: RL-10 at `9628a17` and the RL-12 re-run at `1f610c7`. Single k3d cluster on the same host. |
| CI | **Partly met** (P-1). At `1f610c7` the FR-19 lane ([run 50684493784](https://github.com/aupv9/ferrum-gateway/actions/runs/50684493784)) and the supply-chain workflow ([run 50684493737](https://github.com/aupv9/ferrum-gateway/actions/runs/50684493737)) are green on GitHub. `ci.yml` failed on every pushed commit from RL-01 to `1f610c7`: `fr19_backend_files_are_checked` rewrote a mode 0400 file, which only root can do, so it passed in the root sessions and failed on the runners. This is a defect of the test, not of the product; it is fixed after `1f610c7`, and the suite passes as a non-root user (939 / 0 / 12). |

## Pilot conditions

Before pilot traffic:

- **P-1. Run the CI lane on GitHub.** One green run of `.github/workflows/distributed-ratelimit.yml`
  (fixture self-test and the A-E suite, twice) and of `ci.yml` and `supply-chain.yml` at the pilot
  commit. The first and the last were green at `1f610c7`; `ci.yml` was red until the test fix
  described under Operations, so check all three on the commit that is deployed.
- **P-2. Isolated canary.** Follow the runbook's
  [isolated canary procedure](book/src/operations/distributed-rate-limiting.md#isolated-canary-procedure):
  a dedicated Gateway (or gateway group) and realm, a dedicated ACL user, the alerts in place
  before the first policy, start with `failureMode: open` unless the route must fail closed, and
  the stated stop criteria.

During the pilot:

- **P-3. Disabled-path regression (revised gate).** Compare the canary Gateway's p99 and CPU per
  request with the new image and no binding against the previous image for at least one week of
  normal traffic (or a TDD section 16 run on a quiet host). Stop and investigate if p99 or CPU per
  request regresses by more than 5% at equal load. Closing this gate for a stable release still
  needs the TDD section 16 protocol on a dedicated host.
- **P-4. Added latency over a real network.** Alert when the p99 of
  `distributed_rate_limit_check_duration_seconds` exceeds 25 ms or the route's p99 rises by more
  than 5 ms after binding; record the RTT to Redis. RL-11 measured loopback only.
- **P-5. Capacity headroom.** Keep checked traffic per gateway below about half of the measured
  envelope (RL-11: about 10,000 checked rps for three gateways on 2 shared vCPUs), and budget
  55-125 us of gateway CPU per checked request.
- **P-6. Network path to Redis.** Any NAT or load balancer between gateways and Redis must have an
  idle timeout above 30 s, or rely on the 15 s TCP keepalive (F-2).
- **P-7. Accepted known limitations**, each with its runbook procedure: (a) a platform rollback in
  delegated mode restores distributed entries already pruned; (b) a binary downgrade reads the
  persisted admin state as corrupt; (c) in Kubernetes, a pod that starts while a refused
  same-generation change is published boots it, and the pods whose parameters differ from the
  stored ones answer `conflict` (503 fail-closed) until the generation is raised (reproduced); (d) a Redis flush, restart or failover gives every bucket a fresh full burst (no
  persistence or replica is relied on); (e) a single Redis primary, no failover tested.

Exit criteria for the pilot (to move towards a stable release): no unexplained over-admission or
duplicate debit, no unexpected `busy` or fail-open, P-3 and P-4 within target, every alert fired
at least once in a drill, and the stable-release requirements below.

## Stable-release requirements that remain

The pilot does not change the project's separate stable-release bar ([ROADMAP](ROADMAP.md) v0.1
stable candidate, [release.md](release.md)), which is still open for the whole gateway and now
also covers FR-19:

- the **72 h soak** (PRD) has not been run, with or without FR-19;
- the **NGINX baseline** and dedicated-host performance targets have not been measured;
- the TDD section 16 protocol on a quiet dedicated host (closes the disabled-path gate);
- separate hosts for generator, gateway, upstream and Redis, with a real RTT;
- HTTP/2 and client-side TLS load, a CPU profile of the per-check cost;
- a Redis failover and a real idle-timeout middlebox (F-2 was reproduced with the fixture shim).

## Reproduction (RL-12)

The written guides were followed literally; where reality differed, the guide was fixed.

- **Standalone** ([guide](book/src/guide/distributed-rate-limiting.md), steps 1-9): two complete
  runs at `1f610c7` with Redis 7.0.15 (TLS, scoped ACL, own PKI), both exit 0 with identical
  outputs: shared budget across two gateways, outage (503 closed / 200 open, breaker 2,
  `Retry-After: 5`, recovery), state loss after a Redis restart (key count 1 -> 0, full burst),
  credential rotation (no `auth` failures), a same-generation change refused on SIGHUP and a
  roll-forward with a higher generation, removal (policies 0, breaker 0).
- **Known limitations (a) and (b)**: reproduced with the candidate and the base binary; both
  documented procedures restore service (details in ACCEPTANCE 17).
- **Kubernetes** ([page](book/src/kubernetes/distributed-rate-limiting.md)): the cluster lane
  re-run at `1f610c7` passed 99 / 0, then the page's procedure was followed on the same k3d cluster
  with two data-plane pods: staging backend (controller restarted, pods rolled once, Secret mounted
  0440, policy loaded), policy added (pods not replaced, both ACK `applied`, leader gauge `active 1`),
  one shared budget across both pods (`200 x 5`, then 429 with `Retry-After: 1`; an unbound route
  kept serving 200), Redis outage (503 fail-closed, unbound route 200) and recovery with a full
  bucket, a same-generation change refused by both pods (`Programmed=False/Invalid`, traffic on the
  previous revision), roll-forward with generation 2, a `helm rollback` to a lower generation
  refused, rotation v1 -> v2 with the old password revoked and `auth` 0, and disable (ConfigMap,
  flag, Secret mount and FR-19 fields gone, policy loaded 0, no 429). The first attempt failed for
  an environment reason (kubelet image garbage collection on the full host disk removed the Redis
  image), recorded in ACCEPTANCE 17.3.
- **Documentation fixed by the reproductions**: wrong predicted outputs in the standalone guide;
  the controller target gauge must be read on the leader; the behaviour after a pod restart during a
  refused change (whichever side does not match the stored parameters gets `conflict`; reproduced);
  the exact refusal messages; ACL changes must be made durable before a Redis restart; missing
  `--rate-limit-policy` flag reference and a wrong chart version in the controller reference.

## Follow-up backlog

Kept out of the pilot ([ROADMAP](ROADMAP.md)): per-identity distributed keys (per client, user or
API key), shared budgets across Gateways, alternative stores (Redis Cluster, Valkey, other
protocols), fixes for limitations (a) and (b), and the unrun checks listed above.
