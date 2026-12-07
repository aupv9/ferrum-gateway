# Kubernetes scale and endpoint-churn soak (indicative)

Status: single-host, indicative measurements. Load generator (curl in a client pod), gateway data plane, controller, backends and
the Kubernetes API server all share one macOS laptop (Apple M4, 10 cores, 24 GiB) through a k3d cluster (3 nodes: 1 server,
2 agents; k3s v1.35.11) inside a colima Linux VM (6 vCPU, 11.65 GiB, arm64 native). This is NOT a dedicated-host benchmark and no
comparison with any other gateway is made. Commit 6fe9a74 (working tree with uncommitted lane work), chart image `ferrum-gateway:dev`,
controller: 2 replicas, requests 50m/64Mi, memory limit 256Mi (the chart default AT MEASUREMENT TIME; the chart default has since been raised to request 128Mi / limit 1Gi, see the OOM finding); data plane: 1 replica, requests 25m/48Mi, no limit.

Scripts: `tests/scale/k8s_churn.sh` (steps setup, scale, overflow, churn, cleanup), `tests/scale/k8s/gen_routes.py`,
`tests/scale/k8s/churn.py`, `tests/scale/k8s/traffic.sh`. Raw data: `docs/benchmarks/results/k8s-scale/`.

Workload: one Gateway (`scale`, one HTTP listener, Same-namespace routes). Each HTTPRoute has a pseudo-random hostname and 2 rules
(PathPrefix + URLRewrite ReplacePrefixMatch, and a catch-all) = 2 compiled routes per HTTPRoute; backends rotate by index over
be-a / be-b (busybox httpd) / `churn` (selector-less Service with a hand-managed EndpointSlice).

## 1. Scale (commands: `k8s_churn.sh setup`, `k8s_churn.sh scale`, `k8s_churn.sh overflow 4000 ...`)

| step | kubectl apply | all Accepted+ResolvedRefs | last route serving (200) |
|---|---|---|---|
| 1000 HTTPRoutes (one `kubectl apply -f`) | 19.31 s | 21.14 s | 21.47 s |
| +100 burst (1100 total) | 2.54 s | 4.02 s | 4.29 s |
| +2900 (4000 total) | 28.92 s | 42.00 s | 42.17 s |

Config Secret (gzip `config.json.gz` + meta): 1000 routes 41,489 B; 1100 routes ~45.6 KB; 4000 routes 164,034 B; 5000 routes 204,859 B
(config.json.gz 204,660 B, 2,536,639 B uncompressed, ~12x). For THIS synthetic route shape the Secret size limit is not the binding one:
the compiled-route cap (`MAX_ROUTES = 10_000`, crates/ferrum-config/src/lib.rs:37, checked at lib.rs:384) is hit first, at ~205 KB.
Caveats (review finding, accepted): the enforced Secret cap is `MAX_SECRET_BYTES = 1_000_000` bytes
(crates/ferrum-k8s-contract/src/lib.rs:35), not 1 MiB; the ~12x gzip ratio comes from pseudo-random hostnames with two rules of
identical shape, and a 10,000-route config with header/query/regex-like matches, long names or TLS material compresses less and could reach
the byte cap before the route cap. That path used to return `SecretSync::Invalid`. **Round 4 behaviour (superseded in round 5, F-032):** the route cap NACKed the
whole Gateway, so one extra HTTPRoute from any namespace froze updates for every other route and endpoint until the surplus was removed
(recovery took ~35 s). **Since F-032 neither cap NACKs the Gateway any more; see "Round 5" below.**

Resource use (kubectl top, metrics-server): idle controller leader 17 Mi / 1m, data plane 10 Mi; at 1000 routes data plane 68 Mi
(49m); at 5000 routes data plane 248 Mi, controller leader 142 Mi; at 1100 routes after shrinking from 8000, controller leader
230 Mi, data plane 261 Mi (neither returned memory after shrink).

Controller reconcile metrics (leader, delta over the 1000+100 step, 26 reconciles): 0 <=10 ms, 3 <=50 ms, 4 <=100 ms, 11 <=500 ms,
24 <=1 s, 26 <=5 s. Over the whole scale phase (986 reconciles) total 55.1 s, 251 Secret revisions, 9 reconcile errors.

PRD target "config apply p99 <= 1 s for 1k routes": what is measurable here is end to end from `kubectl apply` of 1000 objects to
every route Accepted and serving: 21 s, dominated by the API server absorbing 1000 object creates (kubectl apply alone is 19 s
on this laptop). The controller-side reconcile histogram for the burst has 24 of 26 reconciles <= 1 s and 2 in 1-5 s, so p99 of a
single reconcile at 1000+ routes is NOT demonstrated <= 1 s (n=26, tail between 1 and 5 s). The data-plane reload itself
(`reload_total{result="success"}` 8302, 0 failures during the soak) has no duration histogram exported, so apply-to-serving of the
data plane alone is not separable from the above. Verdict: not shown to meet the target; honest upper bound for the whole
pipeline at 100-route burst is 4.3 s.

### Route-count limit behaviour (cap bracketing) - ROUND 4, HISTORICAL (superseded by F-032, see Round 5)

| HTTPRoutes (compiled routes) | Gateway condition |
|---|---|
| 4000 (8000) | Programmed=True |
| 8000 (16000) | Accepted=True, Programmed=False: "compiled configuration is invalid and was not published (the last good revision keeps serving): routes: expected at most 10000 routes" |
| 5001 (10002) | same NACK message |
| 5000 (10000) | Programmed=True, "1 of 1 replicas at revision 48" (recovered ~35 s after deleting the 5001st route) |

The controller NACKs cleanly through a Gateway condition, keeps the last good revision serving, and recovers on its own when the
set shrinks. No crash from the cap itself.

Finding (bug, resource limit; ROUND 4, historical: fixed and re-validated in round 5, F-033, see below): both controller replicas were OOMKilled (exit 137, `lastState.terminated.reason=OOMKilled`) at the
chart's 256Mi memory limit while holding/churning 5k-8k routes (restartCount 4 each, finishedAt 12:02:54Z and 12:43:04Z, i.e. during the
overflow and shrink phases of this lane; the previous agent's run). The leader sits at 230 Mi after the 8000-route phase, i.e.
within 26 Mi of the limit even at 1100 routes. The default limit is deploy/helm values.yaml:53 (`limits: {memory: 256Mi}`).
Memory is not released when the route set shrinks (allocator retention or cached state), so a transient overflow leaves the
controller near its limit. Recommendation: raise the default limit (or make it scale with routes) and investigate retention in
reconcile (crates/ferrum-controller/src/reconcile.rs, the compile/encode path near line 740-770). Not fixed in the lane that measured this
(no product edits). Follow-up: the chart default was raised to request 128Mi / limit 1Gi (`deploy/helm/ferrum-gateway/values.yaml`), a
MITIGATION only. The 1Gi figure is a headroom guess from this one observation (OOM at 256Mi with 5k-8k routes, 230 Mi retained at 1.1k routes),
not derived from profiling; it was NOT validated against the maximum 10,000-compiled-route configuration, and the retention in the
compile/encode path is not investigated. Treat it as unproven until a run at the cap shows the peak working set.

## Round 5: overflow behaviour and memory limits on the integrated image (F-032, F-033)

INDICATIVE, single host (macOS laptop, Apple M4; k3d 1 server + 2 agents in a colima 6 vCPU VM, native arm64; generator,
gateway, controller and cluster share it). Image `ferrum-gateway:dev` built from the round-5 tree (jemalloc on Linux, proxy snapshot
history 0). Chart controller resources are now request 50m/256Mi and limit 512Mi (this run was made with a 192Mi request; the request was raised to 256Mi afterwards in review because the leader's steady RSS reached 207-216 MiB, and the limit behaviour was not changed or re-run) (`deploy/helm/ferrum-gateway/values.yaml`; derivation
and the 4-cycle validation in [memory.md](memory.md)). Command: `tests/scale/mem/k8s_overflow.sh run docs/benchmarks/results/round5-overflow 5000`;
raw lines in `docs/benchmarks/results/round5-overflow/events.jsonl`.

**Over-cap behaviour (F-032).** Above 10,000 compiled routes, or a Secret above `MAX_SECRET_BYTES` (1,000,000), the Gateway is no
longer NACKed. The oldest route objects (creationTimestamp, then namespace/name) are published, a route object is never split, and the
rest get `Accepted=False`, reason `RouteLimitExceeded` (a custom reason; the field is an open string) on every parentRef, with a message
naming the limit. `Programmed` stays True and its message gains `(WARNING: N route(s) were left out because the Gateway is at its route
or size limit; ...)`. The controller exposes the gauge `ferrum_controller_routes_excluded` (sum over Gateways). Genuinely unattributable
invalid configs still NACK and keep the last good revision. Endpoint and route updates of included routes keep flowing.

Cluster verification (5000 HTTPRoutes x 2 rules = 10,000 compiled routes, exactly at the cap, Programmed at revision 53):

| step | observed |
|---|---|
| add one newest route `r-05000` (10,002 compiled) | `r-05000`: Accepted=False / RouteLimitExceeded within 2 s ("the Gateway is at its limit of 10000 routes; ... kept oldest first ..."); its host answers 404; oldest `r-00000` and last included `r-04999` stay Accepted=True; Secret and revision 53 unchanged; `Programmed` True with the WARNING for 1 route; metric `ferrum_controller_routes_excluded` 0 to 1 |
| scale backend `be-a` 1 to 2 replicas while `r-05000` exists | the second pod answered on an included route 4 s later (revision advanced); `r-05000` still excluded |
| add a second newest route `r-05001` (2 excluded, metric 2), then delete the older `r-00001` | `r-05000` readmitted (Accepted=True, host now served, 503 because its backend has no endpoints by design of the generator) within 2 s; `r-05001` still excluded; metric 1 |
| delete both extra routes | metric 0 within 2 s, `Programmed` message back to "1 of 1 replicas at revision 57", Secret 205,207 B |

(Route `r-00001` was deleted in step 3, so the final set is 4999 routes; the namespace was then deleted and the deletion awaited.)
**Round 6 admission semantics (F-036, supersedes the oldest-first-only rule above; the cluster steps in the table above were measured under the round-5 rule; the round-6 cluster check is in the paragraph below).**
Admission is now sticky. A route object currently admitted on a Gateway keeps its slot ahead of any newcomer regardless of
`creationTimestamp`, so a same-second tie can no longer displace an established boundary route, and an older newcomer no longer evicts
a newer admitted route (step 3 of the table above is unchanged: deleting `r-00001` frees room, and the oldest newcomer takes it). Newcomers are admitted in (creationTimestamp, namespace/name) order while capacity remains.
The admitted set is read from (a) the set of route objects (namespace/name plus uid) in the config this process last published, and
(b) after a restart or leader change, the route's own status: an `Accepted=True` entry of this controller for the Gateway
(`status::status_admits`). Both are consistent because every route left out is written `Accepted=False`, so the status set equals the published set;
`observedGeneration` is deliberately not consulted (a spec edit must not demote a route). Consequences, all covered by `f036_*` tests in
`crates/ferrum-controller/src/reconcile.rs`: a same-second newcomer cannot evict; the same set is kept after the in-memory state is dropped (restart);
a deleted and recreated route is a new object (new uid, no status) and queues as a newcomer, with the demotion applied the next time the
Gateway's config is recomputed (an identical config keeps the published set); if an admitted route's spec grows so the admitted set no longer fits, the
admitted route stays and the newest admitted routes are shed first; invalid routes are filtered out BEFORE the caps, so they never use a slot (the freed slots go to the
next routes in order, bounded rounds); the byte cap uses the same order (admitted first, then newcomers); endpoint updates of admitted routes keep producing
revisions. Status reasons and messages are unchanged (the over-limit message still says routes are kept oldest first; within newcomers that is still true,
among admitted routes it is "admitted first"). Delegated tenant quotas are charged by the translator before this stage and are unaffected.
Hot spots: see "Reconcile hot spots (F-036)" below.

**Round 6 cluster verification (integrated image, single k3d cluster in colima, indicative; raw `docs/benchmarks/results/r6-sticky/events.jsonl`, driver `tests/scale/mem/k8s_sticky.py`).**
4999 HTTPRoutes of 2 rules, boundary route `r-05000` (10,000 compiled) and newcomers `a-00000..a-00002` (smaller names) created in the same second: the boundary route kept Accepted=True and all three newcomers were RouteLimitExceeded (5000 admitted of 5003). Restarting the leader left the whole per-route Accepted map and the Secret resourceVersion unchanged. An endpoint change (`be-a` 1 to 2 replicas) reached the data plane in 2.2 s through an admitted route. A deleted and recreated route became a newcomer and lost its slot to the older waiting newcomer (documented behaviour). Leader at the cap: VmRSS 180 MiB, VmHWM 256 MiB (one run; the aborted first run 262 MiB; round 5 had 276-298 MiB; a single-run difference, not a claim). The check also found F-043 (route deletion not propagated on a restarted controller, fixed in `stores.rs`, after the fix `r-00030` was removed from the data plane and a newcomer admitted within 3.6 s). The "invalid route does not consume a slot" case could not be produced on the cluster in round 6 (a cross-namespace duplicate host/path route was accepted); round 7 (below) demonstrates the translator-level case and explains why the controller-level case is unreachable with HTTPRoutes.

**Round 7 cluster verification (single k3d cluster in colima, indicative; raw `docs/benchmarks/results/r7-sticky/`, driver `tests/scale/mem/k8s_sticky.py`).**
Image `ferrum-gateway:dev` built from the working tree of 2026-12-06 (lane B changes in `reconcile.rs`, `provision.rs`, `main.rs`; other lanes' edits may be in the tree): `ferrum` sha256 `ea6f16990ddecd9f404597508ff756b41d1a2d8b300a38f0872aee4f68bc551f`, `ferrum-controller` sha256 `cb41bd32de001abc16e30a1188bd1444b83b545019c32327ddaa374d4db14ba1`. Colima was shared with another lane's profiling, so timings are not clean. `events.jsonl` is the run reported here (run 2); `events-run1-invalid-step-not-at-cap.jsonl` is run 1, kept because its invalid-route step ran with room left (both waiters were admitted, so it proved nothing about slots) and the driver was fixed before run 2.
- Round-6 sticky checks repeated on the new image, all as before: the boundary route `r-05002` (10,000 compiled) kept Accepted=True against three same-second smaller-name newcomers (5000 admitted of 5003; the first three attempts missed the same second and were retried by the driver); leader restart left the per-route Accepted map (5003 routes, 0 changed) and the Secret resourceVersion (689617) unchanged; deleting `r-00030` after the restart returned 404 and admitted the waiting newcomer in 3.4 s; the endpoint change (`be-a` 1 to 2) reached the data plane in 2.3 s; a deleted and recreated route became a newcomer (RouteLimitExceeded). Leader VmRSS 186 MiB, VmHWM 279 MiB at the cap (one run), controllers 0 restarts.
- **Which routes are invalid in this version.** The translator already runs the real `ferrum_config::validate_route_fragment` on every route it would emit (`invalid_for_ferrum`, `crates/ferrum-gwapi/src/translate.rs`), so a route with a rule the validator rejects (and which the CRD admits, e.g. a non-ASCII header value) is reported `Accepted=False`, reason `UnsupportedValue`, and is never emitted into the compiled config: it cannot take a slot. What reaches `filter_invalid_routes` in the controller is only what the whole config reveals, i.e. router conflicts. A cross-namespace route with the same host and path as an admitted route is NOT one in this version (the router orders identical host/path routes by the translator's `order`, it does not reject them; the control in the driver again shows it `Accepted=True`). Router conflicts need identical (method, order, headers, query) keys, which the translator does not produce, so on the cluster the controller-level filter stays unreachable with HTTPRoutes; it rests on the unit test `f036_invalid_routes_do_not_consume_slots`. This is a finding about reachability, not a claim that the filter is dead code (it guards a translator or validator that changes later).
- **Invalid route inside the kept prefix (cluster, at the cap).** 4998 base routes plus `w-07000`..`w-07002` (2 rules each): 5001 routes, 5000 admitted (10,000 compiled), `w-07002` RouteLimitExceeded (host 404). `r-00010` (admitted, among the oldest) was edited to carry a header value `"caf\u00e9"`: it became `Accepted=False UnsupportedValue` ("route.headers.request.set[0].value: expected visible ASCII without control characters"), its host went 200 to 404, and its two compiled slots went to `w-07002` (Accepted=True, host 404 to 200); counts 5000 admitted and 0 RouteLimitExceeded afterwards. A new invalid route (`inv-r7`) at the full cap read `UnsupportedValue`, not RouteLimitExceeded, and used no slot (5002 routes, 5000 admitted, 0 over limit). Restoring `r-00010` to a valid spec after the waiters were deleted was admitted again.
- Unit tests (fake API, `crates/ferrum-controller/src/reconcile.rs`): `f044_leader_change_before_status_write_keeps_the_published_routes` (Secret published, statuses blank, in-memory state dropped, older newcomer: failed before the fix with a Secret rewrite that evicted `b`; passes after), `f044_published_route_recreated_while_the_leader_runs_is_still_a_newcomer` (the published-Secret fallback is not used when the process has memory), `f044_unattributable_invalid_config_at_the_cap_leaves_no_accepted_true_on_unpublished_routes` (failed before the fix: `c`, RouteLimitExceeded, was rewritten `Accepted=True`; passes after, and a restart plus an older newcomer afterwards reshuffles nothing), `fr16_configured_data_plane_resources_reach_the_deployment_via_settings` (the OnceLock replacement). The leader-change fix itself was not exercised on the cluster (killing the leader inside the sub-second publish-to-status window cannot be timed reliably); the cluster leader restart above covers the status-derived path only.

A heavy-shape Secret cap run (about 10 KB per route; byte cap binds near
790 compiled routes) is in [memory.md](memory.md): 99 of 100 routes published at 996,872 B, the rest `RouteLimitExceeded`, 0 restarts.

**Memory at the 5000-route step with the chart limits (F-033).** RSS from `/proc/1/status` in kubectl exec, `top` is metrics-server:

| pod | at the cap, after 60 s settle (VmRSS / VmHWM / top) | after the overflow steps, 30 s after recovery |
|---|---|---|
| controller leader | 215.6 MiB / 276.0 MiB / 200 Mi | 192.9 MiB / 298.4 MiB / 208 Mi |
| controller follower | 58.0 MiB / 58.0 MiB / 42 Mi | 58.0 MiB / 58.0 MiB / 42 Mi |
| data plane | 65.2 MiB / 188.8 MiB / 53 Mi | 67.1 MiB / 188.8 MiB / 55 Mi |

Restart count 0 and no OOMKilled `lastState` on every controller and data-plane pod; the leader peak (VmHWM 298 MiB) is 58% of the
512Mi limit but above the 192Mi request used in this run (raised to 256Mi in review), so the request is a scheduling hint, not a peak. The data plane has no limit in the
chart (pod template unchanged; peak 189 MiB observed). One run: a slow drift is not excluded (4 cycles in memory.md; no multi-hour soak).

## 2. Endpoint-churn soak (command: `OUT=... k8s_churn.sh churn 60`)

Setup: 1100 HTTPRoutes (Accepted/ResolvedRefs 1100/1100, Programmed at revision 741 before start). 366 routes (a third) are backed
by the `churn` Service. `churn.py` drives 10 EndpointSlice changes/s for 3600 s through `kubectl proxy`: 80% PATCH of slice
`churn-a` to a new non-empty subset of the 3 real pod IPs, 10% DELETE `churn-b`, 10% CREATE `churn-b`. Traffic: `traffic.sh` in the
client pod, ~4.85 req/s round-robin over 100 sampled hosts (a third churn-backed), sequential curl, 3 s timeout. Memory sampled each
minute: `kubectl top` working set for controller pods and data plane, plus data-plane `/proc/1/status` VmRSS.

| measure | result |
|---|---|
| duration, changes issued | 3600.0 s, 36,001 changes at 10.00/s |
| change API errors | 0 (p50 3.4 ms, p99 14.2 ms, max 237.8 ms per API call) |
| traffic requests | 17,751 OK, 4 non-200 (all 503, all within the first 3 s, see below), max latency in any minute-window 11 ms |
| restarts during soak | controllers 4/4 unchanged (all prior), data plane 0 |
| controller reconciles | 9509 in the hour (10,211 - 702), 0 errors, 0 status conflicts, 8724-696 = 8028 status writes |
| reconcile duration | 9430 of 9509 <= 100 ms, 3943 <= 50 ms, all <= 500 ms (sum 509.7 s, mean 53.6 ms) |
| config revisions written | 7562 Secret revisions for 36,001 changes (changes coalesced ~4.8:1) |
| data-plane reloads | 8302 success, 0 failure (`reload_total`), config_revision 8303 |
| NACKs | 0 (no invalid-config condition, no failed reloads, 0 ACK errors) |
| Secret size | 45.6 KB constant (45,582-45,595 B) |

RSS over time (minute: leader controller working set / data-plane working set / data-plane VmRSS):
0: 230 Mi / 258 Mi / 278,944 kB; 12: 231 / 260 / 279,592; 24: 231 / 259 / 279,616; 36: 231 / 259 / 279,632;
48: 231 / 259 / 279,632; 60: 231 / 259 / 279,632 (full series in rss.tsv). The non-leader controller stays at 89 Mi.
CPU during churn: leader controller ~100-116 m, data plane ~70-96 m (both at 1000+ routes with 10 recompiles/s and reloads).

Verdict on monotonic growth: none. Controller working set flat (230 to 231 Mi), data-plane VmRSS rose 688 kB (0.25%) in the first
12 minutes and was then exactly flat (279,632 kB for the last 30+ minutes). Caveat: the soak started with the controller already at its
high-water mark (230 Mi left from the 5k-8k route phase, see OOM finding), so growth from a cold baseline was not observed;
a flat line at that level shows no leak under churn but does not prove the retained memory is reclaimable ("did not leak" cannot be proven from a
start at the high-water mark). The 4 x 503 are a harness
artifact: the selector-less `churn` Service has no EndpointSlice until churn.py creates `churn-a`, and traffic started before the
first slice existed; no errors after second 3 of the hour.

### What this soak does and does not show (independent review, accepted)

- It shows control-plane stability under endpoint churn: 0 reconcile errors, 0 NACKs, 0 failed reloads, flat controller and data-plane memory, no restarts.
- It does NOT show endpoint correctness. `churn-a` is always patched to a non-empty subset of three live pod IPs and `churn-b` flips between
  create and delete, so a request can never reach a dead endpoint by construction and "no errors" is guaranteed by the setup. `traffic.sh` is a single
  sequential curl loop at about 4.85 req/s that only checks for HTTP 200: it never verifies that the answering backend belongs to the current
  endpoint set, never measures how long the data plane takes to reflect a change, and has no concurrency. "Max 11 ms" is a single-stream value.
- The `reload_total{result="success"}` 8302 figure is the cumulative counter since pod start, not the soak hour (the end summary has no start value).
  The soak hour itself wrote 7562 Secret revisions (revision 741 at start, 8303 at end).
- The data-plane apply time is not separable (no reload-duration histogram), see section 1.

## 3. Reproduce

```
tests/scale/k8s_churn.sh setup && tests/scale/k8s_churn.sh scale     # needs k3d cluster "ferrum", chart installed, ferrum-gateway:dev loaded
tests/scale/k8s_churn.sh overflow 2000 4000                          # grows past 1100 routes, prints Secret size + conditions
OUT=/tmp/churn tests/scale/k8s_churn.sh churn 60 ; tests/scale/k8s_churn.sh cleanup
```
Note: deleting thousands of HTTPRoutes is slow here (~5-10 objects/s through finalizer-less delete + controller reconcile); trimming 8000 to 1100 took ~25 minutes.

## Reconcile hot spots at 10,000 compiled routes (F-036)

Read from code in round 5, profiled in round 6 with an `#[ignore]`d harness
(`reconcile::tests::f036_hotspot_timing_at_10000_routes`: fake API, 10,000 HTTPRoutes of one compiled route each, `reconcile_gateway` on one Gateway;
"first" = first pass including Secret encode and 10,000 status writes, "steady" = unchanged inputs, "endpoint" = one endpoint change).
Single-host, indicative: macOS laptop (Apple M4), load average about 14 from three other parallel lanes during the runs, native arm64 release build
(`cargo test -p ferrum-controller --all-features --release --lib f036_hotspot -- --ignored --nocapture`). Before = HEAD d4373f9 with only the harness added; after = this change.
Fixes: `write_route_statuses` handed the status writer a full `serde_json::to_value(&route)` per route although the writer reads only `metadata.resourceVersion` and `status`
(now a slim object with those two); the `outcome_routes.iter().find` per route (O(n^2)) is a `HashMap`; `mark_invalid_routes` no longer copies every route status when nothing is excluded.
The status writer's other behaviour is unchanged (existing tests pass).

| run (ms) | first, before | first, after | steady, before | steady, after | endpoint, before | endpoint, after |
|---|---|---|---|---|---|---|
| 1 | 462 | 191 | 284 | 93 | 308 | 118 |
| 2 | 365 | 183 | 264 | 87 | 292 | 118 |
| 3 | 366 | 181 | 271 | 88 | 291 | 121 |
| 4 | 360 | 374 (load outlier) | 266 | 85 | 295 | 117 |
| 5 | 376 | 183 | 322 | 92 | 347 | 118 |
| 6 | 365 | 179 | 266 | 91 | 295 | 121 |

Medians: first 366 to 183 ms, steady 268 to 90 ms, endpoint change 295 to 118 ms (about 2x, 3x, 2.5x). Peak RSS of the whole test process (`/usr/bin/time -l`, includes the
10,000 seeded objects): 244.5 / 255.4 MB before, 241.8 / 237.1 MB after (two runs each; not a controller VmHWM, the integration run measures that on the cluster).
The remaining time is JSON serialisation of the config (twice per recompute), whole-config validation, gzip and the 10,000 status comparisons (not further optimised).
The sticky-set lookup adds one store lookup per route per recompute (included in the "after" numbers).
