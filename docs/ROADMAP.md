# Ferrum Gateway — Engineering Roadmap

Planning baseline: one full-time senior engineer; 32 weeks nominal, 4 weeks contingency. Estimates are not delivery commitments. AI assistance may reduce boilerplate, not validation and production risk.

## Milestones
| Weeks | Release | Deliverable | Exit gate |
|---|---|---|---|
| 1–2 | M0 | Feasibility and baseline | H1/H2/TLS prototype, patched dependency, NGINX baseline |
| 3–6 | v0.1-alpha | Standalone routing proxy | Config, routing, TLS, streaming, weighted LB tests |
| 7–10 | v0.1-beta | Reliable standalone | Health checks, retries, reload, drain, telemetry, failure tests |
| 11–14 | v0.1 | Stable candidate | 72h soak, security review, benchmark report, docs, pilot |
| 15–20 | v0.2 | API gateway | JWT, quota, admin, circuit breaker, OTel, protocol qualification |
| 21–28 | v0.3 | Kubernetes | Controller, permissions, status, ACK/NACK, conformance |
| 29–32 | v0.4-alpha | Tenant foundations | Scoped config, quotas, isolation tests |
| 33–36 | Buffer | Remediation | Resolve security, performance and conformance gaps |

## Backlog and dependencies
| Epic / issue | Estimate (engineer days) | Depends on | Done when |
|---|---:|---|---|
| F-001 workspace, CI, lint, ADRs | 2 | none | clean build and CI |
| F-002 Pingora TLS/H1/H2 spike | 5 | F-001 | protocol matrix and advisory review |
| F-003 baseline load harness | 3 | F-001 | repeatable Linux results |
| F-004 schema and CLI validation | 4 | F-001 | FR-01 tests |
| F-005 router compiler | 4 | F-004 | FR-03 tests and property cases |
| F-006 proxy adapter/streaming | 5 | F-002,F-005 | FR-02,FR-04 |
| F-007 weighted LB | 3 | F-006 | FR-05 |
| F-008 initial examples and smoke tests | 4 | F-006 | Docker smoke works |
| F-009 health and pool lifecycle | 4 | F-007 | FR-06 |
| F-010 timeouts, caps, safe retries | 5 | F-006,F-009 | FR-07,FR-08 |
| F-011 atomic config and rollback | 4 | F-004,F-005 | FR-09 |
| F-012 graceful drain | 2 | F-006 | FR-10 |
| F-013 metrics and logs | 3 | F-006 | FR-11 |
| F-014 chaos, soak and regression | 6 | F-009–013 | published failure matrix. Partial: failure matrix and ~36 min soaks; 1 h k3d churn soak at 1100 routes (indicative, ACCEPTANCE 13.3); 60 min endpoint-correctness churn soak at 150 req/s, 540,000 requests, 0 errors, worst removal convergence 0.23 s (indicative, single run, kill-type staleness is a documented blind spot, ACCEPTANCE 14.7); 100k connections: round 6 held 3 of 3 at default timeouts on a shared host (cause of the round-5 collapse found, F-041), not a demonstrated rate (ACCEPTANCE 15.6); kill-type staleness negative control run (ACCEPTANCE 15.5); TDD section 16 matrix measured at TDD timing on one shared host in round 7 (`local-scale.md` "Round 7: TDD section 16 timing runs": 12 sweep steps, 0 errors in 47,401,881 ok requests, 100k held 3 of 3; 12000 rps latency not interpreted); 72 h soak NOT done |
| F-015 security review and fuzz | 5 | F-006,F-010 | no critical findings; fuzz campaign done (8 targets x 10 min, 26.6M execs, 0 findings, `docs/fuzzing.md`; limited by 10 min/target, unpinned runner, no dictionaries). The scale lane found and fixed F-031 (accept loop never recorded the peer; keep-alive killed at the header timeout, shared clientIp bucket), regression tests in `cargo test` and `security_suite.py` |
| F-016 performance tuning | 5 | F-003,F-013 | target comparison documented. Partial: indicative single-host results vs each PRD target in ACCEPTANCE 13.2 (`docs/benchmarks/local-scale.md`); NGINX-relative and dedicated-host targets NOT measured; no tuning or CPU profile done |
| F-017 release docs and pilot | 6 | F-014–016 | v0.1 gate |
| F-018 JWT/JWKS | 5 | F-017 | FR-12 |
| F-019 local quota | 4 | F-017 | FR-13 |
| F-020 admin API and audit | 6 | F-011,F-017 | FR-14 |
| F-021 circuit breaker and LB options | 4 | F-009 | failure recovery tests |
| F-022 OTel and gRPC/WebSocket | 6 | F-013,F-017 | FR-15 and bounded exporters |
| FR-04 SNI and certificate hot swap | done | `ferrum-config` `tls_certificates` tests; `ferrum-proxy` `tls::tests`; `tests/integration/tls_sni_smoke.py`; [configuration.md](configuration.md#https-listeners-and-certificates-fr-04) |
| F-023 v0.2 qualification | 5 | F-018–022 | release gates |
| F-024 kube controller and watch | done (Core) | `ferrum-controller` unit tests (idempotent no-op reconcile); smoke a-j; see ACCEPTANCE section 6. Extended features not claimed |
| F-025 Gateway API mapping | done (Core) | `ferrum-gwapi` golden and rule tests; conformance Core 40/40; see ACCEPTANCE section 6. Extended features not claimed |
| F-026 references, Secret and EndpointSlice | done (Core) | `ferrum-gwapi` and `ferrum-controller` tests; smoke c (TLS rotation); conformance ReferenceGrant cases; see ACCEPTANCE section 6. Extended features not claimed |
| F-027 revision distribution and status | done (Core) | `ferrum-k8s-contract` and `ferrum-k8s-provider` tests; smoke d, e (NACK, restore), i; see ACCEPTANCE section 6. Extended features not claimed |
| F-028 Helm and conformance | done (Core) | Helm chart `deploy/helm/ferrum-gateway`; conformance report `ferrum-20261204-224824.yaml`: Core 40/0/0; see ACCEPTANCE section 6. Extended features not claimed |
| F-029 tenant ownership and budgets | done (alpha, standalone) | `ferrum-config` `tenancy` tests (48), `ferrum-tenancy` (35), `ferrum-admin` `tenants` (22), `ferrum-proxy` `tenant_isolation` (11), `tenant_isolation_smoke.py` (89 PASS); independent review R1-R5 fixed (ACCEPTANCE 7.4). k8s smoke a-p 126/0 and conformance Core 40 / Extended 24 are from before the review fixes (not re-run, disk guard) |
| F-030 tenant regression/pilot | done (alpha) | `tenant_ssrf_smoke.py` (39), `tenant_security_suite.py` (87), `tests/pilot/tenant_pilot.py` (33), all pre-existing suites green; k8s smoke `n`-`p` green; see ACCEPTANCE section 7 |
| F-032 route overflow instead of Gateway NACK | done | oldest-first prefix published, rest `Accepted=False/RouteLimitExceeded`, `ferrum_controller_routes_excluded`; `f032_*` tests, cluster check at 10,000 compiled routes; see ACCEPTANCE section 14 |
| F-033 memory retention at the route cap | done (indicative) | jemalloc, managedFields stripping, slim status cache, proxy snapshot history 0, chart request 256Mi (192Mi when validated) / limit 512Mi; `f033_*` tests, `docs/benchmarks/memory.md`; see ACCEPTANCE section 14 |
| F-034 fd exhaustion is a gateway fault | done (the round-4 400 is F-035) | local EMFILE no longer ejects endpoints or opens breakers, `accept_errors_total`, `upstream_local_errors_total`; `f034_*` test and `fd_exhaustion_smoke.py`; see ACCEPTANCE section 14 |
| F-035 abandoned request logged as 400 | done | a client that hangs up mid-request is recorded as `cancelled` with no status instead of a 400 written into the dead socket (`failure_status()` in ferrum-proxy); `f035_*` unit test and `failure_smoke.py` `check_client_abort`; see ACCEPTANCE 14.1 and 14.10 |
| F-036 sticky route admission at the cap | done (unit tests; cluster check in ACCEPTANCE 15) | admitted routes keep their slots (in-memory fingerprint plus `Accepted=True` in route status), newcomers are ordered after them, invalid routes are filtered before the cap; `f036_*` tests in `ferrum-controller`; also reconcile hot spots (slim status writer, HashMap outcome lookup) |
| F-037 kill-type stale endpoints invisible to churn verdict | done (signal, unit tests; negative control run on the cluster and detected a 60 s freeze, ACCEPTANCE 15.5; the 60 min soak's kill-type check is vacuous) | `upstream_connect_failures_total{kind}` on the data plane, churn harness samples it and fails the verdict on out-of-window failures; `f037_*` unit test, `connect_failure_metric_smoke.py`, `test_churn_verify_analysis.py` |
| F-039 data plane soft RLIMIT_NOFILE 1024 | done | `raise_nofile_limit()` in `ferrum-bin` raises the soft limit to min(hard, 1048576) (safe `nix` API); EMFILE had killed the pod via the liveness probe at about 500 held connections; `nfr_nofile_soft_limit_is_raised_to_hard_or_target`; chart `dataPlane.resources` default request 25m/96Mi, no limit |
| F-040 two fds per client connection | done | killable stream wrapper (`ferrum-proxy/src/killable.rs`) replaces the dup'd socket; 1.00 fd per client connection (`tests/scale/fd_pairing.py`); `f040_*` tests |
| F-041 upstream idle-pool churn | done (default 1024, knob `FERRUM_UPSTREAM_POOL_SIZE`) | pool 128 made bursts open/close upstream connections, exhausting ephemeral ports with TIME_WAIT; `f041_*` test; see local-scale.md Round 6 |
| F-042 redundant per-request watchdog | done | no second watchdog task when the route keeps the default deadline; `f042_*` test |
| F-043 route deletion after a controller restart not propagated | done | routes from the initial list (restart, leader change, re-list) were never indexed to their parent Gateway, so deleting one dirtied no Gateway and its slot was freed only by the next unrelated event; found by the round-6 leader-restart cluster check; `Events::index_listed_routes` in `stores.rs`, test `f043_deleting_a_route_from_the_initial_list_dirties_its_gateway` (fails without the fix); cluster: after a leader restart at the cap, deleting `r-00030` returned 404 and admitted the waiting newcomer in 3.6 s |
| F-044 admission edges after a leader change and an unattributable invalid config | done | (a) after a restart or leader change, routes present in the published config Secret count as established (`reconcile.rs` `Reconciler::established`), so a leader change between the Secret publish and the status write no longer evicts an admitted route; (b) when the config is invalid with no attributable route, routes not in the last good Secret read `Accepted=False` reason `Pending` instead of the translator's `Accepted=True` (`SecretSync::Invalid.unpublished`); tests `f044_*` in ferrum-controller; cluster: round-6 sticky checks repeated plus an attributable invalid route (non-ASCII header value, translator-rejected) at the cap that takes no slot (`docs/benchmarks/results/r7-sticky/`). Unit-tested only, not on the cluster: the leader-change fix (a) and the unattributable-invalid `Pending` marking (b); conformance never exercises `Pending` |
| F-045 access-log writer: one futex wake and one `write(2)` per request | done | the writer coalesces for 2 ms and writes batches (`ferrum-telemetry/src/access.rs`), and skips the 2 ms wait while a backlog is queued (lead review: without that the writer was capped near one 64 KiB batch per 2 ms, about 100k-160k lines/s for 200-300 byte lines, and dropped lines above it; test `f045_access_log_writer_drains_a_backlog_without_sleeping_per_batch`); 16.7% of gateway CPU samples at 200 connections, about -17% CPU per request at 200/10k/50k connections (interleaved, single shared host, indicative); tests `f045_*`; see `docs/benchmarks/per-request-cost.md` |
| F-046 Gateway API `timeouts.request: 0s` kept the 30 s default | done | the controller dropped `0s` (disabled) and the data plane then applied its 30 s default, ending Server-Sent Events streams after 30 s; found by running NotifyKit (SSE, WebSocket, gRPC streams) behind Ferrum. `0s` now lowers to `timeoutMs: 0`, which removes the end-to-end deadline and bounds each idle gap by 5 minutes (`ferrum-proxy` `RouteDeadline::Idle`, `STREAM_IDLE_TIMEOUT`); standalone `timeoutMs: 0` is accepted with the same meaning; tenant routes may not use it (both budget checks). Tests `f046_*` |
| F-047 GRPCRoute calls cut at 30 s | done | a GRPCRoute has no `timeouts`, so streaming calls ended at the default deadline as an HTTP/2 reset (clients saw `UNKNOWN`); platform GRPCRoutes now lower to `timeoutMs: 0` (`translate.rs` `analyze_rule`), tenant GRPCRoutes keep the default within their budget. Test `f047_grpc_routes_have_no_end_to_end_deadline` |
| F-048 FR-19 distributed rate limiting | done for an isolated canary pilot: **GO WITH CONDITIONS** ([pilot verdict](distributed-rate-limiting-pilot.md)); not a stable-release claim | design, ADR-008 and plan RL-00 to RL-12 ([plan](distributed-rate-limiting-plan.md)); acceptance cases A-G pass (`tests/integration/distributed_rate_limit_smoke.py` 5/5 twice at `1f610c7`, `tests/k8s/distributed_rate_limit.sh` F and G on k3d); RL-11 gates: added p99 and zero `busy`/fail-open pass, disabled-path regression at most 5% **inconclusive** on the shared host (moved to pilot condition P-3); [ACCEPTANCE 17](ACCEPTANCE.md#17-fr-19-distributed-rate-limiting-pilot-evidence-rl-12). Gaps: single shared host; no real network path to Redis |
| F-049 HTTPRoute and GRPCRoute to one Service port shared an upstream | done (unit tests; not re-run on a cluster) | without `appProtocol` the older route set the protocol for both, so an HTTP/1.1-only backend answered the HTTPRoute with 502; the GRPCRoute now gets its own `.h2c` upstream when the port is shared (`translate.rs` `resolve_backend`, `merge_unshared_grpc_upstreams`), and both count towards tenant budgets. Tests `f049_*` |
| FR-19 follow-up: per-identity distributed keys | open (backlog) | a shared budget per client, user or API key (today: per route object or per tenant only); needs a bounded key space and a cardinality limit |
| FR-19 follow-up: shared budgets across Gateways | open (backlog) | today the Gateway is part of the bucket identity, so two Gateways never share a budget |
| FR-19 follow-up: alternative stores | open (backlog) | one Redis 7 primary over TLS only; Redis Cluster, Sentinel/failover, Valkey or other stores are not supported or tested |
| FR-19 follow-up: platform rollback restores pruned entries (limitation a) | open | delegated mode: `rollback_platform` derives the base from the retained composed revision, so entries pruned with a tenant route come back pruned; procedure: re-apply the intended platform document ([runbook](book/src/operations/distributed-rate-limiting.md#known-limitations)) |
| FR-19 follow-up: downgrade reads persisted admin state as corrupt (limitation b) | open | an older binary refuses `state.json` that holds FR-19 fields, also in the history; procedure: move `state.json` and `state.prev.json` aside before the downgrade ([runbook](book/src/operations/distributed-rate-limiting.md#upgrades-and-downgrades)) |
| FR-19 follow-up: unrun checks | open | GitHub run of the FR-19 lane; separate hosts with a real RTT to Redis; TDD section 16 on a quiet host (disabled-path gate); HTTP/2 and client TLS load; CPU profile per check; Redis failover; real idle-timeout middlebox; gRPC streaming end to end through a bound route |

Backlog totals approximately 160 engineer days; work can be reprioritized, estimates exclude contingency. Weekly sprint review; no later feature begins if earlier security gate fails.

## First sprint: implementation order
Day 1: workspace, dependency policy, ADRs, CI. Day 2–3: minimal Pingora proxy with local echo server; H1/TLS. Day 4–5: H2 compatibility and security patch verification. Day 6–7: streaming, failure behavior and graceful lifecycle spike. Day 8–9: baseline NGINX/Pingora benchmark harness. Day 10: publish ADR results, decide TLS backend and pin dependencies, go/no-go.

## Definition of done
Reviewed implementation, tests linked to requirement IDs, no new critical vulnerabilities, docs/examples updated, telemetry and failure behavior documented, no uncontrolled memory growth, reproducible CI, acceptance gate evidence attached to release. Benchmark targets are hypotheses until measured.

## Post-MVP options (not committed)
HTTP cache 4–8 weeks; distributed quota 3–5 weeks (FR-19 built as F-048, in pilot); WASM 6–10 weeks; L4 TCP/UDP 4–8 weeks; HTTP/3 6–12+ weeks depending on feasibility. Do not attempt simultaneously as solo engineer. Prioritize based on pilot demand. HTTP/3 and TLS dynamic reload must pass protocol feasibility before commitments.

## Risk register
| Risk | Impact | Mitigation / trigger |
|---|---|---|
| Pingora vulnerability | Critical | patch gate and advisory monitoring |
| HTTP interoperability | High | protocol matrix before advertising |
| Hot reload inconsistency | High | atomic per-process snapshots, ACK and rollback |
| Poor performance | High | early baseline, profiling, no unverified claims |
| K8s conformance delay | High | separate release gate and buffer |
| Feature creep | High | freeze P0 until stable candidate |
| Solo-maintainer burnout | High | limit simultaneous epics; defer optional capabilities |

## Go/no-go criteria
M0: no blocker in core library, build and protocol path. v0.1: reliable standalone under measurable load, security and stability gates. v0.2: demonstrably safe auth/quota behavior. v0.3: official conformance evidence for advertised profile. If gates fail, delay milestone rather than relax requirements silently.

## Status and evidence (updated after the v0.2 integration)

Evidence is a test name or command; "partial" lists what is missing. Nothing below is claimed
without a passing test.

| Item | Status | Evidence / gap |
|---|---|---|
| F-018 JWT/JWKS (FR-12) | done | `ferrum-policy` 39 tests; `tests/integration/policy_smoke.py` (rotation by file + SIGHUP). Gap: https JWKS fetch has no real-TLS test; no max key age |
| F-019 local quota (FR-13) | done | `ferrum-policy` ratelimit tests; `policy_smoke.py` (429, Retry-After, refill, metric) |
| F-020 admin API and audit (FR-14) | done; remote bind with mTLS and per-identity roles (ReadOnly/Write) | `ferrum-admin/tests/api.rs` (18); `tests/integration/admin_smoke.py`; [admin-api.md](admin-api.md). Gap: no CRL/OCSP; throttle is per source address (see ACCEPTANCE 3d) |
| F-021 circuit breaker and LB options | done | `ferrum-upstream` 17 tests; `policy_smoke.py` open/half-open/close and least-active. |
| F-022 OTel (FR-15 part) | done for http collectors | `ferrum-telemetry` 20 tests; `tests/integration/otel_smoke.py` (traceparent propagation, export, flush on SIGTERM, dead collector, ratio 0). Gap: https OTLP untested |
| F-022 WebSocket and gRPC (FR-15) | qualified for the matrix in [configuration.md](configuration.md) | `cargo test -p ferrum-bin --test fr15` (11 tests). Gap: gRPC to TLS upstream, gRPC-Web, RFC 8441 not tested/claimed |
| F-023 v0.2 qualification | open | needs soak, benchmark and security review of the v0.2 surface on Linux amd64/arm64 |
| CLI exit codes | done | `crates/ferrum-bin/tests/check.rs` |
