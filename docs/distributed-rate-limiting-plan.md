# FR-19 implementation and bot handoff

**Planning status** — RL-00 to RL-12 delivered (last code commit `1f610c7`). Pilot verdict:
**GO WITH CONDITIONS** for an isolated canary; see the [pilot verdict](distributed-rate-limiting-pilot.md)
and the evidence table in [ACCEPTANCE section 17](ACCEPTANCE.md#17-fr-19-distributed-rate-limiting-pilot-evidence-rl-12).
Read the [design](distributed-rate-limiting-design.md) for the YAML, enforcement order, Redis
transaction, failure matrix and upgrade sequence. Baseline commit `0c4b4b8` identifies the code
reviewed. Base each change on the latest integrated prerequisites.

The first user-visible milestone is one shared quota on an ordinary Kubernetes HTTPRoute across
multiple data-plane pods, with tenancy disabled. The pilot also covers a shared tenant budget
and GRPCRoute. Keep existing FR-13 and FR-17 behavior available throughout.

## Dispatch board

One row is one independently assignable work package. Give the bot its ID, the two documents
and the merged prerequisite revisions. Days are estimated engineering effort including tests,
not a schedule promise. Total estimate is **22 engineer-days** within the
[roadmap's 3–5 week estimate](ROADMAP.md) for a single engineer. Re-estimate after RL-00.

| ID | Owner | Requires | Days | Deliverable |
|---|---|---|---:|---|
| RL-00 | Design lead | — | 1.5 | Driver spike, proposed ADR, decisions and fixtures |
| RL-01 | Contracts | RL-00 | 2 | Shared types, validation, manifests, safe activation guard |
| RL-02 | Algorithm | RL-01 | 1.5 | Atomic script, vectors and reference model |
| RL-03 | Backend | RL-02, RL-08 | 2.5 | Async TLS client, capacity, timeout and breaker |
| RL-04 | Telemetry | RL-01 | 1 | Metrics and safe event fields |
| RL-05 | Data plane | RL-03, RL-04 | 2 | Enforcement, boot, apply, reload and rollback |
| RL-06 | Kubernetes policy | RL-01 | 2 | Target resolution and deterministic translation |
| RL-07 | Kubernetes delivery | RL-06 | 1.5 | Controller boot, per-Gateway Secret mount and Helm |
| RL-08 | Test infrastructure | RL-01 | 1.5 | Reproducible Redis/TLS fixture and fault controls |
| RL-09 | Integration | RL-05, RL-08 | 2 | Multi-process traffic and failure suite |
| RL-10 | Cluster QA | RL-07, RL-09 | 2 | Real multi-pod, scaling, rotation and conformance evidence |
| RL-11 | Performance and review | RL-09 | 1.5 | Comparative load report and independent correctness review |
| RL-12 | Release lead | RL-10, RL-11 | 1 | Operator guide, pilot verdict and rollback evidence |

### Parallel work and merge order

1. Merge RL-00, then RL-01. RL-01 owns all Cargo manifests, `Cargo.lock`,
   public interfaces, module declarations, shared struct-literal updates and baseline fixtures.
2. Dispatch **RL-02, RL-04, RL-06 and RL-08 together**. Continue the backend lane with RL-03,
   then RL-05. Continue the controller lane with RL-07. The fixture owner publishes the
   invocation early so RL-02 and RL-03 can run their real-store checks as soon as it lands.
   RL-02 can merge its deterministic checks first. RL-03 verifies both against real Redis.
3. Run RL-09 against the integrated backend and proxy. Integrate both lanes before running
   RL-10. RL-11 can run alongside RL-10 on separate resources. Finish with RL-12.
4. Keep the feature on an integration branch until enforcement and provisioning work together.
   Never ship a build that accepts an active policy and silently skips it. Gate controller
   publication until the capable data-plane version has rolled out. Coordinate shared-file
   changes through their owner and record contract changes in the design before dependents merge.

### Copyable task prompt

```text
Implement only <RL-ID> from docs/distributed-rate-limiting-plan.md.
Use docs/distributed-rate-limiting-design.md as the proposed FR-19 contract.
Prerequisite revisions: <SHAs>. Read the named code and existing tests first.
Stay within the assigned files. Coordinate any shared interface or dependency change
with RL-01. Add regression tests for this ticket's acceptance criteria.
Return changed paths, decisions, exact commands and outcomes, evidence paths,
unrun checks with reasons, and any interface impact on the next ticket.
Treat every proposed metric, field and command as pending until verified in code.
```

## Work packages

### RL-00 — Freeze the design and test the integration risk

- Prepare an issue brief following [CONTRIBUTING](../CONTRIBUTING.md), a proposed ADR in
  `docs/adr/` and a short spike report under `docs/spikes/`. Update the ADR index. Compare
  per-request atomic debit with local division and token leasing on skew, overshoot and latency.
- In a disposable harness, use two Tokio clients against a pinned Redis primary with real
  certificate verification. Prove `TIME` in Lua, exact timestamp round trips, ACL requirements,
  connection teardown on cancellation and one execution after a lost response. Measure the
  cost of a single hot key. Check the actual driver for implicit retries and runtime affinity.
- **Exit** — publish exact client and server versions, enabled features, required ACL commands,
  evidence and decisions on runtime packaging, timeout, pool sizing and pool fairness. Freeze the
  owner/target mapping and mixed-generation rules. If the client replays debits or loses reply
  alignment, resolve that before RL-01 pins it.

### RL-01 — Establish interfaces and backward compatibility

- Own `crates/ferrum-model/src/lib.rs`, `ferrum-config/src/{lib,v02,tenancy/*}.rs`, shared
  `ferrum-policy` types and exports, dependency declarations and the lockfile. Coordinate the
  temporary boot/apply guard with RL-05. Use one policy validator for route and tenant limits.
- Add the strict fields from design §2, the compiled identity builder, the async client interface,
  typed errors and a fake. Predeclare working module boundaries for the algorithm and client.
  Source validation must distinguish legitimate translator fan-out from accidental ID reuse.
  Reject tenant-authored distributed fields even when parsing a slice independently.
- **Exit** — existing examples and old serialized config round-trip without new fields or digest
  changes. Test field paths, invalid bounds and modes, duplicate/conflicting IDs, reserved owner
  names, forged ownership and unsupported activation. Verify both standalone and Kubernetes
  builds. Record dependency review and any packaging changes.

### RL-02 — Implement atomic debit semantics

- Own `crates/ferrum-policy/src/distributed/{bucket.lua,bucket.rs}` and algorithm tests.
  Encode the single-key request and typed reply from design §4. Keep the reference clock in
  tests. Use the same production arithmetic in the test script adapter.
- Property-test arbitrary interleavings, idle saturation, sub-token refill, backwards time,
  expiry, rounding and boundary integers. Compare decisions and balances against an independent
  integer oracle. Test higher, lower and conflicting generations and malformed state.
- **Exit** — every fixed vector matches. A denial cannot mint tokens. State and TTL change
  together. The real-store lane verifies concurrent clients, server time and the absence of
  partial writes on rejected input. Pass the script contract and error codes to RL-03.

### RL-03 — Build the bounded backend

- Own the remaining `ferrum-policy/src/distributed/` runtime files. Load the operator files,
  validate TLS and ACL inputs, redact diagnostics and implement the frozen async interface.
  Initialize I/O on the serving runtime. Share one pool and breaker across all listeners.
- Bound connection attempts, pool use, tenant share, reply size and backoff. Test cancellation
  while acquiring, connecting and reading. Destroy a connection with an ambiguous response.
  Disable automatic command replay. Use a clock-controlled breaker test with one recovery probe.
- **Exit** — one send at most per check, no leaked permit or stale reply, no unbounded queue.
  Reject invalid CA/hostname and credentials. Verify against RL-08 before backend integration
  is declared complete. Record peak connections during outage and recovery. Saturate one tenant
  and show that another tenant and the platform still have access to the reserved capacity.

### RL-04 — Make decisions observable

- Own `crates/ferrum-telemetry/src/{metrics,access,trace}.rs` and matching tests. Implement
  the data-plane families from design §6 with a small typed recording API. RL-06 owns the
  controller gauge. Coordinate any access-event struct updates with RL-05.
- **Exit** — fixed series counts under changing user inputs, exactly one terminal observation
  per check, zero in-flight after cancellation, no double-counting of old counters. A synthetic
  canary credential, raw key and arbitrary driver error are absent from metrics, logs and traces.

### RL-05 — Integrate the request and configuration paths

- Own `crates/ferrum-proxy/src/{lib,policy,route,tenant,plane,reload}.rs`,
  `ferrum-bin/src/{main,admin_host}.rs` and `ferrum-k8s-provider/src/{lib,state}.rs`.
  Replace the temporary activation guard with real checks. Wire the same capability validation
  into CLI, recovered state, SIGHUP, admin and provider paths. Keep reload atomic.
- Implement design §§3 and 5. A distributed-only rule must run even if no local policy compiled.
  Check the remaining deadline before and after the await. Keep pool errors separate from
  endpoint health and upstream retry accounting.
- **Exit** — use a counting fake to prove zero or one call for each path in test matrix B.
  Verify 429, 503 and 504 precedence, last-good retention on invalid updates, no state reset on
  unrelated reload and bounded shutdown. Both local-only builds work with Redis absent.

### RL-06 — Resolve Kubernetes policy targets

- Own `crates/ferrum-gwapi/src/{lib,translate,delegated,grpc}.rs`, a new controller policy parser,
  controller `policy.rs` and `health.rs`. Expose a pure lookup for a selected Gateway to RL-07.
  Use original object identity before emission. Preserve compiled owner tags and ordering.
- Test multiple rules, methods, hosts and listeners, identical HTTPRoute and GRPCRoute names,
  delegated owners and namespace relabeling. Cover dormant, conflicting and deleted bindings.
  Keep policy attached through route admission and overflow without changing other routes.
- **Exit** — golden output has one identity per intended target. Translation is deterministic,
  unrelated Gateways are byte-equivalent to the old output, privilege changes cannot silently
  strip required enforcement and invalid documents cannot become active. Supply status and
  unmatched-count test cases to RL-07.

### RL-07 — Deliver through Helm and the controller

- Own `crates/ferrum-controller/src/{main,config,reconcile,provision,validate}.rs`,
  `deploy/helm/ferrum-gateway/`, the Kubernetes design amendment and contract test fixtures.
  Add the policy mount, checksum rollout, startup validation, immutable per-reconcile view and
  data-plane backend mount. Distinguish an empty staging entry from a missing entry.
- Verify no policy values enter the listener hash. Policy-only updates publish a new config
  revision. A versioned backend Secret reference changes the Deployment template. Keep existing
  Secret and status RBAC bounds. Surface oversized or invalid candidates through the established
  rejection path. Retain the last good revision.
- **Exit** — `helm lint`, default and enabled render tests, fake API reconciliation, contract
  encode/decode, size limits, owner conflict and invalid startup tests pass. Secret contents
  are absent from controller arguments, annotations and generated configuration.

### RL-08 — Provide the store fixture and CI lane

- Own `tests/integration/redis_fixture.py` and a dedicated integration CI job. Supply a pinned,
  isolated Redis primary with verified TLS, scoped ACLs and ephemeral credentials. Provide a
  loopback fault shim supporting bounded delay, drop-before-write and drop-after-commit.
- Publish the commands below as the interface to RL-09. Keep the default Cargo suite independent
  of external services. In the dedicated lane an unavailable Redis fixture fails the job.
  Start the CI job with an actual fixture self-test and add the proxy suite when RL-09 lands.
- **Exit** — two runs from clean state pass, parallel fixtures use distinct ports and realms,
  teardown handles failure, no credentials in output. The fixture can prove how many commands
  reached Redis independently of what clients observed.

### RL-09 — Prove the contract through real processes

- Own `tests/integration/distributed_rate_limit_smoke.py`. Start independent Ferrum processes,
  the RL-08 fixture and counting upstreams. Exercise matrix A–E. Pass traffic directly to each
  process, including skewed load. Warm connections using a separate policy identity.
- **Exit** — record per-process attempts and outcomes, aggregate allows, denials, errors,
  upstream hits, server elapsed time, Redis executions and recovery. Preserve test assertion
  failures and runner exit codes. Re-run local policy, tenant, retry and streaming regressions.

### RL-10 — Prove Kubernetes scaling and upgrades

- Own `tests/k8s/distributed_rate_limit.sh` and dedicated fixtures. Use the existing k3d helpers
  with an isolated test cluster. Validate ordinary HTTPRoute first, then GRPCRoute, then delegated
  tenancy. Run matrix F and G. Collect pod UID, image, revision, digest and traffic per pod.
- **Exit** — direct pod tests and Service traffic both succeed. Show shared enforcement while
  changing desired replicas through the controller, retaining state across restart, rejecting
  invalid updates and rotating credentials. Restore default values, run the existing Kubernetes
  smoke and both conformance profiles. Report infrastructure skips explicitly.

### RL-11 — Measure the cost and challenge the design

- Own a scenario in `tests/scale/` and a report in `docs/benchmarks/`. Compare the base commit,
  candidate disabled, local-only, shared hot key and many independent policy IDs. Run both
  balanced and skewed traffic. Use the [TDD §16 protocol](TDD.md) for comparable runs.
- Independently review request cancellation, state fencing, TLS, Secret mounts, bounded workload,
  policy isolation and mixed-version rollout. Report findings with reproduction and impact to
  the owning bot. Recheck fixes against the integrated revision.
- **Exit** — give the release lead the capacity envelope, p50/p95/p99, achieved RPS, CPU/request,
  RSS, Redis saturation, bypasses and error distribution. Apply the pilot gates below.

### RL-12 — Prepare the pilot decision

- Own operator examples and updates to `docs/configuration.md`, the book, FAQ, operational
  runbook, `docs/ACCEPTANCE.md`, roadmap and changelog. Update release wiring if RL-00 selected
  a feature gate. Document explicit trade-offs, state loss, generation-aware rollback, ACL
  setup and alerts. Use an isolated canary. Never include live credentials in examples.
- **Exit** — reproduce the install, enable, outage, rotation and rollback sequence from the
  written guide. Link actual results to each gate. Give an explicit go/no-go verdict for a
  pilot. Keep the project's separate stable-release soak and baseline requirements visible.

## Acceptance matrix

Use a fresh test realm per run. Count primary upstream requests independently of HTTP status.
Record the revision, policy ID, generation, start and end times, each pod's attempts and the
combined result. Avoid logging raw Redis keys or credentials. Capture every non-2xx response,
including infrastructure errors. Each row needs evidence from the tested revision.

| Case | Stimulus | Pass condition |
|---|---|---|
| A · Shared budget | Four processes, same target, 1/s, burst 8. Warm transport on a different key. Issue eight requests per process behind a barrier with an echo backend and retries off. Bracket the wave with server `TIME`. | In **less than one second** exactly 8 successful responses, 24 HTTP 429 with `Retry-After: 1`, 8 upstream hits, 32 single attempts at Redis and zero errors. A longer wave is inconclusive. Verify refill on a second process. |
| B · Ordering | Exercise invalid JWT, pre-auth denial, local tenant/route denial, malformed route, preflight, redirect, success, retry, mirrored copy, SSE, WebSocket and gRPC streaming. | Zero store calls for early exits. Exactly one per eligible primary request, including a request with multiple upstream attempts. No extra debit for mirror, stream duration or frames. |
| C · Isolation | Bind two tenants with the same policy ID and use the same route name on two Gateways. Exercise another tenant's granted upstream and a forged tenant header. | Exhaustion stays within the compiled owner, kind, realm and Gateway. Grants follow route ownership. Existing admin write throttles and unbound traffic need no Redis. |
| D · Failure and recovery | Delay beyond quota and route timeouts separately. Drop a reply after commit. Saturate the pool, break TLS, revoke ACL, inject a bad reply, stop and restore Redis. | The design §5 status and counter match every case. No replay after a lost reply. No upstream hit for deny, closed failure or expired deadline. No pool growth or credential leakage. Breaker recovers under healthy traffic. |
| E · Revisions | Exhaust a bucket, reload unrelated YAML, apply via admin, restart a process, then change rate, race stale writers and roll back with a higher generation. Include invalid updates and interrupted requests. | No new burst on unchanged identity. No stale overwrite of live state. Invalid candidates retain the prior snapshot. Old and new pods obey the documented migration rules. No leaked capacity. |
| F · Kubernetes | With tenancy off, bind an HTTPRoute with two hosts and multiple matches. Add a same-name GRPCRoute with its own policy. Exercise each pod directly, then the Service. Repeat with two delegated tenants and multiple routes. | One bucket per intended target across all expansions. Verify every pod handled attempts. Distinct targets remain independent. In delegated mode two routes belonging to one tenant spend one budget. |
| G · Scaling and rollback | Drive a sustained overloaded bucket at 2 → 5 → 2 **data-plane** replicas, including a 90/10 traffic split, endpoint churn, pod deletion, controller leader change, Secret rotation and a policy remove/reapply cycle. | Continuous tracking during unchanged-policy phases stays inside the envelope below. No per-pod burst. Every serving pod converges before a new phase is declared active. A rejected update keeps the previous revision. Removal restores local guards. |

For real-time tests, bracket request batches with server timestamps. With fixed policy and a
full start, the total at each checkpoint must satisfy
`allows <= burst + floor(rate × elapsed_us / 1_000_000)`. Preserve the same origin and counter
through scaling and restart. Also test successive intervals. A test that rejects everything
would satisfy only the upper bound. Require exact case A and, during sustained healthy load,
at least 95% of the replenished tokens consumed over 60 s with no backend errors. Report any
unmeasured transition separately. Never count bypassed requests as healthy debit successes.

### Commands and environment

Run from the repository root with its pinned Rust toolchain, native dependencies and Python 3.
The normal local lane must pass without a Redis service. Follow [CONTRIBUTING](../CONTRIBUTING.md)
for the full regression set. Run focused tests during development and these checks on integration.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
cargo build --workspace --all-features --locked
python3 -B tests/integration/standalone_smoke.py target/debug/ferrum
python3 -B tests/integration/policy_smoke.py target/debug/ferrum
python3 -B tests/integration/tenant_isolation_smoke.py target/debug/ferrum
python3 -B tests/integration/retry_smoke.py target/debug/ferrum
python3 -B tests/integration/stream_smoke.py target/debug/ferrum
cargo deny --all-features check
cargo audit
```

In the onboarded Cloud environment, fetch locked dependencies first. For the local-only Cargo
test command use the setup's scoped override for loopback Kubernetes fixtures and token-file
permission tests.

```sh
cargo fetch --locked
(umask 022; env -u HTTPS_PROXY -u https_proxy cargo test --workspace --all-features --locked --offline --no-fail-fast)
```

The next two commands are **interfaces to add** in RL-08 and RL-09. Provision the isolated
fixture on a runner with its pinned Redis runtime. Fail the lane on zero cases executed.

```sh
python3 -B tests/integration/redis_fixture.py --self-test
python3 -B tests/integration/distributed_rate_limit_smoke.py target/debug/ferrum
```

Run the cluster lane on a disposable k3d runner with Docker, kubectl and Helm. The third command
is **added by RL-10** and restores the original chart values on exit. Keep test credentials in
the fixture. The conformance command uses the repository's pinned HTTP and gRPC profiles.

```sh
helm lint deploy/helm/ferrum-gateway
tests/conformance/k3d-up.sh
tests/k8s/distributed_rate_limit.sh
tests/k8s/run.sh
tests/conformance/run.sh
```

### Pilot decision

- **Correctness** — A–G pass. Zero unexplained over-admission or duplicate debits on a healthy
  primary. Every denial and integrity failure has the expected public response. Report failure
  cases and bypasses separately.
- **Resilience** — demonstrate bounded checks under a stalled backend, recovery on the first
  successful half-open probe, continued service on unbound routes, and no net growth in active
  permits or connections after ten outage/recovery cycles.
- **Performance** — proposed targets to validate in RL-00 and measure in RL-11. At equal
  sub-saturation load, target at most 5% regression in disabled-path p99 and CPU per request
  versus the base. With Redis in the same zone, target p99 added latency ≤ 5 ms at the
  agreed pilot RPS and zero unexpected `busy` or fail-open outcomes. Record topology, latency
  to Redis, pool size, client concurrency and raw runs. Treat noisy results as inconclusive.
- **Operations** — verify all serving pod ACKs, alert signals, Secret rotation and rollback.
  Review RBAC, dependency results, pending findings and per-tenant isolation. A missing
  Kubernetes run blocks the multi-replica pilot verdict. Any missed target needs a measured
  fix or an explicit revision of the proposed target with rationale.

The final evidence table should include case ID, commit, environment, command, pass/fail/skip
counts, raw artifact location, owner and unresolved limitations. Keep per-identity distributed
keys, shared cross-Gateway budgets and alternative stores in a follow-up backlog.

Result (RL-12): [pilot verdict](distributed-rate-limiting-pilot.md); the final evidence table is
[ACCEPTANCE section 17](ACCEPTANCE.md#17-fr-19-distributed-rate-limiting-pilot-evidence-rl-12); the follow-up backlog is in the
[ROADMAP](ROADMAP.md) (F-048 and the FR-19 follow-up rows).
