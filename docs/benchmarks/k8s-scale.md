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
the byte cap before the route cap. That path is handled by returning `SecretSync::Invalid` (reconcile.rs:759-767) but was NOT exercised
here. The route cap NACKs the whole Gateway (reconcile.rs:680; the violation is not attributable to one route), so one extra HTTPRoute from
any namespace that attaches to the Gateway freezes updates for every other route and endpoint on it until the surplus is removed
(recovery took ~35 s after the 5001st route was deleted).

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

### Route-count limit behaviour (cap bracketing)

| HTTPRoutes (compiled routes) | Gateway condition |
|---|---|
| 4000 (8000) | Programmed=True |
| 8000 (16000) | Accepted=True, Programmed=False: "compiled configuration is invalid and was not published (the last good revision keeps serving): routes: expected at most 10000 routes" |
| 5001 (10002) | same NACK message |
| 5000 (10000) | Programmed=True, "1 of 1 replicas at revision 48" (recovered ~35 s after deleting the 5001st route) |

The controller NACKs cleanly through a Gateway condition, keeps the last good revision serving, and recovers on its own when the
set shrinks. No crash from the cap itself.

Finding (bug, resource limit): both controller replicas were OOMKilled (exit 137, `lastState.terminated.reason=OOMKilled`) at the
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
