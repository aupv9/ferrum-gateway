# Endpoint-correctness churn soak (method and one 60 minute result)

Status: one 60-minute run completed (kill-type staleness check added later, section 10) (section 8, verdict PASS); the 90 s dry run is section 6. One run only: it shows no defect, it does not prove absence. All numbers here are
single-host and indicative (macOS laptop, Apple M4, colima Linux VM, k3d cluster `ferrum`; load generator, gateway, controller and
backends share the VM). They say nothing about dedicated hardware or any other proxy.

## 1. Why

Round 4's churn soak (`k8s-scale.md` section 2) showed control-plane stability only. Its endpoint set could never contain a dead
address, traffic was one sequential curl at about 4.85 req/s that only checked for HTTP 200, and the time the data plane takes to
reflect a change was never measured. This harness checks the property the design promises (`v0.3-kubernetes-design.md` test plan
item 1(b): "endpoint scale up/down is reflected within 5 s"): while endpoints really change, requests go to the current set.

## 2. Setup (`tests/scale/k8s/churn_verify.py`)

Everything lives in namespace `ferrum-churn2` (own Gateway `churn`), which the script deletes at the end (`--keep` to inspect).

Backends are busybox httpd pods that answer `pod=<name> ip=<ip>` (downward API) and expose a CGI `/cgi-bin/ctl` used as the readiness probe
(`?off` / `?on` toggle it; unready pods keep answering `/`, so a gateway that still routes to them is caught by the validity check,
not hidden by an error). Routes (default 100) have one hostname each and rotate over four Services:

| Service | endpoints | churn |
|---|---|---|
| `be-static` | Deployment, 2 pods | none (control) |
| `be-scale` | Deployment | scaled at random between 2 and 6 replicas: pods and IPs appear and disappear (grace 0) |
| `be-ready` | Deployment, 4 pods | readiness toggled per pod (at least 1 stays ready): endpoints flip `ready=false`/`true`, pods stay alive |
| `ghost` | selector-less, hand-managed EndpointSlice `ghost-a` over a pool of 6 standalone pods | add an address; remove an address; remove an address then delete the pod at once (the old IP no longer serves); the pool is refilled with pods with new IPs |

One driver pod (python:3.12-alpine, ServiceAccount with a namespace Role) does all of it, so there is one clock for every timestamp:
- two list+watch loops (EndpointSlices, Pods) record the valid set per Service with a receive timestamp (`valid_set` events) and the pod lifecycle (`terminating`, `deleted`);
- a churn actor runs one action every `--interval` s (+-25%), rotating scale / readiness / slice, after a quiet lead-in and stopping 10 s (or 10% of the run) before the end so late changes can converge; each action is logged with issue and ack time;
- an open-loop load generator: request n is scheduled at `t0 + n/rate` regardless of earlier responses, executed by `--conns` threads with keep-alive connections (default 150 req/s, 24 connections, Host header random per request, 5 s timeout, no retries). Per request it logs: send time, status, backend IP (from the body), latency from the real send, error kind (`timeout`, `reset`, `refused`, `closed`, `httpNNN`, `badbody`), host index and schedule lag.

Output is small: `requests.csv.gz` (about 3 MB per hour at 150 req/s), `events.jsonl`, `meta.json`, `results.json`, `results.txt`.

## 3. Analysis (offline, `churn_verify.py analyze DIR`)

- Valid set at time t for a Service = last `valid_set` event at or before t (ready addresses of all its EndpointSlices; `ready` unset counts as ready).
- Every 200 response is classified: valid; stale (backend left the set earlier; age = send time minus removal time); early (backend enters the set later, i.e. the gateway knew before our watch did); unknown (never in any set).
- Convergence, per removal event: delay = last 200 from the removed backend sent after the change and before it is re-added (0 if none); this is a lower bound on the true time. Per addition event: delay = first 200 from the new backend after the change; it includes load-balancer sampling gaps, so it overstates the gateway's own latency. An added backend alive for at least the window that never answers is reported (`never_seen`).
- Errors (non-200, resets, timeouts) are `stale-attributable` if they fall inside `[change, change + window]` of a removal of a dead address for that Service, or `[pod terminating, +window]` of one of its pods; otherwise `unexplained`.
- The convergence window is not assumed: the report gives the measured distribution (min/p50/p90/p99/max, per Service). The 5 s `--window` only sets the pass bar and the attribution window.
- Watch latency (tens of ms) is inside every delay; the report says so.

## 4. Verdict thresholds (provisional, justify again after the first real run)

| check | threshold | reason |
|---|---|---|
| requests sent `>= window` after the backend left the valid set | 0 | design target: endpoint change reflected within 5 s |
| max removal convergence | `<= 5 s` | same |
| p99 addition first-seen | `<= 5 s` | same, sampling limited |
| added backends never seen | 0 | a live endpoint that never serves is a correctness bug |
| responses from backends never in a valid set (or more than 1 s before the watch) | 0 | gateway routing to a foreign address |
| unexplained error rate | `<= 0.1%` | no change in flight explains it; allowance for generic noise on a shared host |
| stale-attributable error rate | `<= 1%` | errors while an address is dying are expected during the window; unbounded loss is not |
| per-Service request rate | `>= 1 req/s` | otherwise convergence cannot be measured |
| failed churn actions | 0 | the run must actually have churned |
| generator lag p99 | `< 250 ms` | confirms the generator stayed open loop |

The two error-rate bars are engineering judgement, not a design requirement; the 5 s ones come from the design.

## 5. Commands

```
# 60 minute run (next phase, quiet host): 100 routes, 150 req/s, 24 connections, an action every 3 s
python3 tests/scale/k8s/churn_verify.py run --duration 3600 --out /private/tmp/ferrum-churn-verify
# same through the wrapper
OUT=... tests/scale/k8s_churn.sh verify --duration 3600
# re-analyse
python3 tests/scale/k8s/churn_verify.py analyze DIR --window 5
```
Needs the k3d cluster `ferrum` with the chart installed and `python:3.12-alpine` and `busybox:1.37` pullable or loaded.
Record with each result: the harness sha256 (`cfg.json` in the ConfigMap carries it), the data-plane image digest, and the raw output directory.

## 6. Dry run (harness check, not a result)

`run --routes 20 --duration 90 --rate 100 --conns 20 --interval 2` on 2026-12-05 against the running cluster, namespace removed afterwards.
9,000 requests (2.2-2.3k per Service), 38 churn actions (scale 13, readiness off 8 / on 5, slice add 5 / remove 2 / kill 5), 0 errors,
22 stale responses all younger than 0.5 s, removal convergence n=26 p50 0.052 s, p99 0.171 s, max 0.171 s, addition first-seen n=23 p50 0.27 s,
p99 0.54 s, latency p50 0.7 ms / p99 23 ms, generator lag p99 7 ms; verdict PASS. A 90 s run at 100 req/s is far too short to
support any claim; it only shows the harness classifies and cleans up. Raw files were not committed (scratchpad).

## 7. Known limits

- Pod IPs are used as backend identity; an IP reused by a new pod within a run would be mistaken for the old backend (not seen so far).
- In `slice` kills the address is removed before the pod dies (the order the Kubernetes endpoints controller uses); a pod that dies while its address is still listed is a cluster-side fault the gateway cannot fix and is not simulated.
- Scale-down uses grace 0, so the endpoints controller and the kill race; errors in that interval are classified stale-attributable.
- Python threads cap the generator at a few hundred req/s on one core; the lag column shows when that happens.
- **Kill-type staleness was masked in the 60 minute run (section 8) and the first dry runs; closed for new runs by section 10.** An address that was removed AND whose pod is dead
  (`slice:kill`, scale-down) but that the data plane still holds refuses or times out; the gateway retries connect errors on another endpoint, so the client sees a valid 200
  and neither a stale response nor an error was recorded. The section 8 verdict detected only removed addresses that still SERVE (`ready:off`, `slice:remove`; confirmed by mutating a copy of the
  data: one response from a removed ghost IP 8 s after removal turned the verdict to FAIL). The section 8 data has no connect-failure signal, so its PASS covers serving-removed staleness only.
- Clock: until the fix below every timestamp used `time.time()` (wall clock). See section 8 for what that did to the 60 minute data.

## 8. Result: 60 minute run (single host, indicative)

Run on 2026-12-06 09:57:43 to 10:57:53 local time, repo commit a94b32d plus the uncommitted working tree (round 5 integrated image `ferrum-gateway:dev` on k3d `ferrum`;
macOS laptop, Apple M4, colima VM 6 vCPU, generator, gateway, controller and backends share it). Harness sha256 `999ae8f5...b691787` (equals `git_script_sha256` in `cfg.json`),
seed 7. Command (wrapped in the disk guard, 12 GB floor): `python3 -I tests/scale/k8s/churn_verify.py run --duration 3600 --out <dir>`; defaults: 100 routes, 150 req/s open loop,
24 keep-alive connections, 5 s timeout, no retries, one churn action every 3 s (+-25%). Memory sampled once a minute by `tests/scale/k8s/churn_sampler.py`
(VmRSS/VmHWM of pid 1 via `kubectl exec`, restart counts and OOMKilled flag from pod status), 64 samples. Raw files: `docs/benchmarks/results/k8s-churn-verify/`
(`results.json`, `results.txt`, `cfg.json`, `meta.json`, `events.jsonl`, `requests.csv.gz` with one row per request, `rss.jsonl`). The data plane ran as one pod (default chart replicas for this Gateway), so this does not exercise cross-replica skew.

Verdict: PASS, all ten checks (section 4) green.

| item | value |
|---|---|
| requests | 540,000 (be-static 135,226; be-scale 135,047; be-ready 134,869; ghost 134,858) |
| 200 responses from a backend in the valid set | 539,009 |
| stale-endpoint responses (backend left the valid set earlier) | 991, all younger than 0.5 s, max age 0.230 s |
| responses sent 5 s or more after the backend left the set | 0 |
| responses from a backend never in any valid set / early | 0 / 0 |
| errors (non-200, reset, timeout, refused) | 0 (by kind: none; stale-attributable 0, unexplained 0) |
| churn actions | 1,198, 0 failed: ready off 200 / on 199, scale 400, slice add 199 / remove 69 / kill 131 |
| valid-set changes | be-scale 725, be-ready 399, ghost 399, be-static 0 |
| added backends never seen | 0 |

Convergence (seconds, watch latency included, removal is a lower bound, addition includes load-balancer sampling):

| | n | min | p50 | p90 | p99 | max |
|---|---|---|---|---|---|---|
| removal, all | 807 | 0.000 | 0.068 | 0.105 | 0.148 | 0.230 |
| removal, be-scale | 407 | 0.000 | 0.056 | 0.110 | 0.143 | 0.228 |
| removal, be-ready | 200 | 0.000 | 0.076 | 0.104 | 0.221 | 0.230 |
| removal, ghost | 200 | 0.000 | 0.071 | 0.104 | 0.118 | 0.148 |
| addition, all | 804 | 0.007 | 0.168 | 0.279 | 0.402 | 0.573 |
| addition, be-scale | 406 | 0.087 | 0.192 | 0.316 | 0.416 | 0.573 |
| addition, be-ready | 199 | 0.016 | 0.150 | 0.213 | 0.302 | 0.321 |
| addition, ghost | 199 | 0.007 | 0.153 | 0.231 | 0.350 | 0.381 |

Against the 5 s design target (v0.3 design test plan 1(b)): worst removal 0.23 s, worst addition first-seen 0.57 s, so about 20x margin on this host. The 991 stale
responses are requests already in flight or routed in the sub-0.25 s window while the data plane applied the change; none was an error.
Request latency of 200s (client side, in-cluster): p50 0.9 ms, p90 1.8 ms, p99 4.1 ms, max 324 ms. Generator lag p99 1.9 ms (max 221 ms), so the generator stayed open loop.

Memory and restarts (RSS in MiB, VmRSS of pid 1):

| process | first 10 samples avg | last 10 samples avg | min-max in run | note |
|---|---|---|---|---|
| controller leader (`...ppbcw`) | 88.1 | 85.7 | 82.6-90.5 | VmHWM 298 MiB is a pre-run peak (round-5 overflow test); it did not rise during the run |
| controller follower (`...67vkr`) | 41.4 | 33.9 | 33.8-44.7 | VmHWM 57 MiB |
| data plane | 33.7 | 36.1 | 32.9-36.5 | slow rise of about 2.5 MiB over 60 min while 725 + 399 + 399 set changes were applied; 3 MiB-scale, not a leak claim from one hour |

Restarts: 0 for both controllers and the data plane over the whole run; no OOMKilled. NACKs: the controller logs held no NACK entries in the window; the only
WARN lines tied to this namespace were two `ignoring ACK records that no live pod of this Gateway backs` at teardown (namespace deletion), expected.
Namespace `ferrum-churn2` was deleted by the harness and confirmed gone; afterwards `tests/k8s/run.sh a` passed 4/0.

Limits of this result and harness quirks:
- One run, one seed, one data-plane replica, 150 req/s; tens of ms of watch latency are inside every delay.
- `latency_ms_200` min is negative (-116 ms) and generator lag min is -121 ms in the raw data. Cause (read from the code and the raw rows in review): the driver stamped every
  event with `time.time()`, the wall clock, and the VM's clock stepped backwards by about 0.1 s several times during the hour. The raw data shows it: 10 of 540,000
  rows have a negative latency of -99 to -116 ms, at run offsets 1302, 1392, 1412, 1702, 1792, 1892, 2072, 2322, 2882 and 3142 s (all with the same sub-second
  phase, about .45), and 1334 rows around offset 1192 s have a schedule lag of -107 to -121 ms. The same clock stamps the valid-set events, so every convergence delay
  in this section carries an uncertainty of about 0.1 to 0.12 s from those steps; against the 5 s bar and the worst delays (0.23 s removal, 0.57 s addition) that does not
  change the verdict, but the exact figures are not clock-step free. Fix applied after the run: `churn_verify.py` now uses `now()` = wall clock at start plus
  `time.monotonic()` elapsed for every timestamp. The 60 minute run used the earlier script (sha256 above) and was NOT repeated for that change; a short dry run of the new script is
  recorded in section 9.
- The 0.1% and 1% error bars were never exercised (0 errors). The thresholds stay provisional.
- No product defect was observed, so none is reported.

## 9. Dry run of the monotonic-clock harness (review fix, harness check only, not a result)

After the review (finding: wall-clock timestamps, section 8 limits) `churn_verify.py` stamps every event with `now()` = wall clock at start plus `time.monotonic()` elapsed, and `results.json` notes the kill-type blind spot (section 7).
Script sha256 `60748dcc9a8f5470f8b8dde3ec34c8e8512031078a01607a02e3ba3940f8270b`. Command (2026-12-06, same single host, indicative, image `ferrum-gateway:dev`):
`python3 -I tests/scale/k8s/churn_verify.py run --routes 20 --duration 90 --rate 100 --conns 20 --interval 2 --out <scratchpad>/dry2` under `diskguard.sh 12`.
Result: 9000 requests, 38 actions (0 failed), verdict PASS, 0 errors, 22 stale responses (max age 0.141 s), removal convergence n=26 p50 0.036 s max 0.141 s, addition first-seen n=23 p50 0.222 s max 0.428 s,
generator lag p99 2.1 ms, 0 rows with negative latency and 0 with negative lag in 9000 rows. Namespace `ferrum-churn2` deleted by the harness and confirmed gone. A 90 s run supports no claim
beyond "the changed script runs and analyses"; the raw files were not committed. The 60 minute run in section 8 used the earlier script and was not repeated.

## 10. Kill-type staleness: gateway connect-failure counter, sampler, negative control (round 6)

Status: implemented and unit-tested on synthetic logs; one 120 s normal-mode dry run (section 10.5). The negative control WAS run later on the cluster (section 11.1): verdict FAIL as intended, so the harness detected both serving-removed and kill-type staleness on a 60 s controller freeze. The 60 minute soak with the signal is section 11.2; its kill-type check is vacuous (0 connect failures over 131 kills).

### 10.1 Product signal

`upstream_connect_failures_total{kind="refused|timeout|unreachable|other"}` (crates/ferrum-telemetry `Metrics::record_upstream_connect_failure`, called from `fail_to_connect` in crates/ferrum-proxy/src/lib.rs).
Closed label set (4 series, no endpoint or route label, so cardinality is constant). Kind comes from the Pingora error type: `ConnectRefused` -> refused, `ConnectTimedout` -> timeout, `ConnectNoRoute` -> unreachable, anything else -> other.
It counts every failed connect attempt against an endpoint, including attempts that a retry then masks. Local resource errors (F-034, EMFILE and similar) return early and are only in `upstream_local_errors_total`: no double counting.
Tests: unit `f037_upstream_connect_failures_are_counted_by_bounded_kind`; `tests/integration/connect_failure_metric_smoke.py target/debug/ferrum` (healthy upstream: all four series unchanged after 5 requests; refused upstream: `refused` increments).
Documented in `docs/configuration.md` (retry section) and `docs/TDD.md` section 16.

### 10.2 Sampling

The data plane's ops listener is loopback-only by design (port 9090), so it cannot be scraped from the driver pod. `run` therefore starts a host-side sampler per data-plane pod (selector `ferrum.io/gateway-hash=<hash>`): one long
`kubectl exec <pod> -- sh -c 'while :; do echo "T $(date +%s.%N)"; curl -s --max-time 2 http://127.0.0.1:9090/metrics | grep ^upstream_connect_failures_total{; echo E; sleep 1; done'`
(the data-plane image has curl; the same one the readiness probe uses). Timestamps are the pod's own clock, i.e. the VM clock the driver pod's `now()` is anchored to (a different container, same kernel; a VM wall-clock step during the run, seen as about 0.1 s in section 8, is far below the 1 s slack used). Rows are written to `connect_failures.jsonl` in the output directory. `--no-connect-sampling` disables it (the connect check then reports "not measured" and FAILS, unless analysing legacy data with `analyze --allow-no-connect-signal`).

### 10.3 Analysis and verdict

A counter delta between two consecutive samples (t0, t1] is classified against the windows `[removal or pod death, removal + window]` of every dead address (the same windows as the error attribution in section 3), each widened by 1 s on both sides for watch latency and the sampling period:
- entirely inside a window: expected kill-race cost, reported as `in_window` (not a failure);
- entirely outside every window: `stale_after_window`: the gateway connected to an address that had been removed (or died) more than window + 1 s earlier, or to a live address that refused;
- overlapping a window edge: `straddling`, reported, benefit of the doubt (not counted as stale).
A counter decrease (pod restart) uses the new value as the delta and is counted in `counter_resets`.
New verdict checks (total now 12): `stale_connect_failures_after_window == 0`, and `connect_failure_sampling_coverage >= 0.9` (fraction of the run covered by sample intervals of at most 3 s). `results.json` has a `connect_failures` object (totals by kind, in window, straddling, stale, sample coverage, window coverage of the run, up to 10 stale intervals).
Limit that matters: the counter has no per-endpoint label, so this check cannot tell which address failed. `window_coverage_of_run` is the share of the run time inside some window; with a churn action every 2-3 s and 7 of every 24 actions killing or scaling down, it is large (0.711 in the dry run), and a stale failure that happens inside a window of an unrelated removal is not flagged. The check is therefore sensitive to persistent staleness (a dead address kept for longer than the window) rather than to a single late failure. Assumption (hypothesis, not tested): in this harness no live backend refuses connections, so any failure outside the windows is a stale endpoint.

### 10.4 Negative control (`run --negative-control`)

Freezes endpoint propagation and asserts the verdict FAILS on both kinds of staleness, then always restores the controllers.
- Procedure: the driver writes `/out/STARTED` when load starts; after `--nc-delay` (default 30 s) the host scales Deployment `--controller-ns/--controller-deploy` (default `ferrum-system/ferrum-controller`) to 0 for `--nc-freeze` seconds (default 60) while churn and load continue, then scales it back to the recorded original replica count and waits for `rollout status` Ready. Required `--duration >= nc-delay + nc-freeze + 60`. Data-plane pods and the Gateway are untouched; only propagation of EndpointSlice changes stops.
- Restore is in a thread `finally` and again in the `run` `finally` (also on SIGTERM and Ctrl-C), and `negative_control.json` records original replicas, freeze start and end, and whether Ready was confirmed. If the restore is not confirmed Ready the log says so; check the Deployment by hand.
- Result rule (`negative_control_verdict`): control PASS only if the verdict is FAIL, `requests_to_removed_backend_after_window` failed (serving-removed staleness seen) and `stale_connect_failures_after_window` failed (kill-type staleness seen). If only one is detected the control FAILS and the exit status is 3; this is the evidence that a check is blind.
- Expected during the freeze (prediction, not yet observed): `ready:off` and `slice:remove` addresses keep answering (stale responses older than 5 s) and killed addresses keep being tried (refused counter moves outside the windows) until passive health ejection stops it. Command for the later run: `python3 -I tests/scale/k8s/churn_verify.py run --negative-control --duration 240 --routes 100 --out <dir>` under the disk guard, alone on the cluster.
- Unit tests of the analysis on synthetic logs (no cluster): `python3 -I tests/scale/k8s/test_churn_verify_analysis.py` (8 tests: clean run, stale serving response, stale kill-type failure while all client responses are 200, failures inside the window, failure with no dead address nearby, missing signal, sampling gap, the control decision rule).

### 10.5 Dry run of the new harness (normal mode, not a result)

2026-12-06 14:16:30 to 14:19:07 +07, single host (macOS laptop, Apple M4, colima VM, k3d `ferrum`; lane C was using the same host concurrently, so latencies may be disturbed), data-plane image `ferrum-gateway:dev` built at 14:14 +07 that already contained the counter.
Command: `python3 -I tests/scale/k8s/churn_verify.py run --routes 20 --duration 120 --rate 100 --conns 20 --interval 2 --out <scratchpad>/dry` under `diskguard.sh 12`. Script sha256 `01cbac64ca5359b15ff07ceeed8db25ccddd3fabe982be892f097da5c3d46f67`.
Result: 12,000 requests, 51 churn actions (0 failed: ready off 9 / on 8, scale 17, slice add 8 / remove 2 / kill 7), verdict PASS, 0 errors, 49 stale responses all younger than 0.5 s (max 0.31 s), removal convergence n=35 p50 0.074 s max 0.31 s, addition first-seen n=32 p99 0.596 s, generator lag p99 66.4 ms.
Connect-failure counter: 130 samples from the one data-plane pod, sample coverage 1.0, all four counters stayed 0 throughout (no connect to a dead address in 7 kills plus scale-downs: the gateway dropped removed addresses faster than it tried them), window coverage 0.711. So this run shows the sampler and analysis work end to end; it shows nothing about detection power (that needs the negative control). Namespace deleted by the harness and confirmed gone. Raw files were not committed (scratchpad).

## 11. Round 6: negative control run and 60 minute soak with connect-failure attribution (single host, indicative)

Host: macOS laptop (Apple M4), colima Linux VM, k3d cluster `ferrum` (3 nodes), integrated round-6 image `ferrum-gateway:dev` (data plane with `upstream_connect_failures_total`), harness `tests/scale/k8s/churn_verify.py` sha256 `01cbac64ca5359b15ff07ceeed8db25ccddd3fabe982be892f097da5c3d46f67` (unchanged, no harness fix was needed). The load generator (in-cluster driver pod), gateway, backends and controllers all share this one host: indicative only, not a dedicated-host or NGINX-relative result. Raw files: `docs/benchmarks/results/k8s-churn-verify-r6/` (`negative-control/`, `soak-60min/`).

### 11.1 Negative control (2026-12-06 18:51 to 18:56 +07)

Command: `diskguard.sh 12 python3 -I tests/scale/k8s/churn_verify.py run --negative-control --duration 240 --routes 100 --out <dir>` (defaults: delay 30 s, freeze 60 s). Controller Deployment `ferrum-system/ferrum-controller` scaled 2 to 0 at 18:52:08 for 60 s, restored at 18:53:09.
- Verdict FAIL, control result PASS (`negative_control.json`: `detected_serving_removed` true, `detected_kill_type` true).
- Failed checks: requests_to_removed_backend_after_window = 89 (stale responses up to 25.6 s old), stale_connect_failures_after_window = 62, max_removal_convergence 25.56 s, p99 addition first-seen 7.42 s, added_backends_never_seen 6, unexplained_error_rate 0.0046, generator_lag_p99 32.2 s (the open loop stalled on timeouts to dead addresses).
- Connect-failure counter totals: refused 2, timeout 270, unreachable 16. In window: refused 2 / timeout 186 / unreachable 3; straddling an edge: timeout 33 / unreachable 2 (reported, not counted); stale after window: timeout 51 / unreachable 11. Sample coverage 1.0, window coverage 0.564, no counter resets.
- Errors: timeout 228, http504 18, http502 16; stale responses 272 (<0.5 s 62, <1 s 22, <2 s 34, <5 s 65, >=5 s 89).
- Note: the dead addresses mostly produced timeouts and unreachable (killed pod IPs not answering), not refused; the earlier prediction in 10.4 that "refused" would move was only partly right (refused 2 of 288). The check keys on the sum of all kinds, so detection is unaffected.
- Restore checked, not assumed: afterwards `kubectl get deploy` showed 2/2 ready, both controller pods 1/1 Running with 0 restarts, `rollout status` recorded "successfully rolled out", namespace `ferrum-churn2` deleted. The controller-side log shows a transient 403 "unable to create new content in namespace" for the terminating test namespace at teardown (benign teardown race, not a defect in the run).
- This is the first cluster evidence that the harness detects both serving-removed and kill-type staleness (previously synthetic tests only).

### 11.2 60 minute soak, normal mode (2026-12-06 18:56:44 to 19:57:00 +07)

Command: `diskguard.sh 12 python3 -I tests/scale/k8s/churn_verify.py run --duration 3600 --routes 100 --out <dir>` (defaults: 150 req/s open loop, 24 connections, churn action every 3 s +-25%, window 5 s, seed default). Alone on the cluster. Side sampler (not part of the harness, scratchpad `mon.sh`, per about 45-60 s): pod restart counts and `VmRSS/VmHWM` of PID 1 via `kubectl exec` for both controller pods and the data-plane pod (`soak-60min/rss_restarts.log`, 233 lines).

Verdict PASS, 12 of 12 checks:
- Requests 540,000 over 3600 s (150.0 req/s), 0 errors of any kind, generator lag p99 1.9 ms.
- Churn actions 1196, 0 failed (ready off 200 / on 199, scale 399, slice add 199 / remove 68 / kill 131).
- Stale responses 927, all younger than 0.5 s (max 0.207 s); requests to a removed backend after the 5 s window: 0; responses from an unknown backend: 0.
- Connect failures (data-plane counter): total 0 in all four kinds; stale after window 0; in window 0; straddling 0. Sample coverage 1.0, window coverage 0.549, counter resets 0. So the 131 kills produced no connect attempt at all to a dead address; the data plane dropped endpoints before trying them.
- Removal convergence (n=803): min 0.0, p50 0.060, p90 0.102, p99 0.140, max 0.207 s. Addition first-seen (n=804, sampling-limited upper bound): p50 0.171, p90 0.282, p99 0.409, max 0.508 s. Target 5 s: met with about 24x margin on max removal.
- Restarts: 0 for both controller pods and the data-plane pod in all 233 samples. NACKs: none seen (no "nack" in controller logs over the window); controller WARN lines were only "ignoring ACK records that no live pod of this Gateway backs" at namespace teardown.
- Memory (VmRSS kB, first / last sample): leader controller `bxk6l` 35,096 / 41,272 (peak VmRSS 45,460, peak VmHWM 45,460; sampled values moved 35 to 45 MB and fell back to 41 MB at the end, so no monotonic growth is shown, but no proof of a plateau either; a longer run is needed before claiming a bound); follower `gczcv` 26,928 / 27,348 (flat); data-plane pod 33,720 / 36,008 (peak 36,184, about +2.5 MB, flattening after the first 10 minutes).

Review note: the soak's kill-type check proves nothing positive, because the counters stayed 0 and window coverage was 0.549; its PASS covers serving-removed staleness plus the absence of any connect failure. `negative-control/requests.csv.gz` has a later mtime (19:59) than the rest of that run (18:56); re-analysis reproduces `results.json` byte for byte.

Comparison with the earlier 60 minute run (section 8): same verdict, now with the kill-type signal included (section 8 predates it), and its serving-removed result is reproduced (0 late requests).

Honest limits: the counter has no per-endpoint label, so a single stale failure inside an unrelated removal window is not flagged (section 10); window coverage was 0.549, so the check is stronger against persistent staleness. The control (11.1) shows it detects a 60 s propagation freeze, not subtle one-off late failures. No dead-address-refusing live backend exists in the harness, assumed not to occur. One run, one seed, shared host.

### 11.3 Cleanup

Namespace `ferrum-churn2` deleted by the harness after both runs and confirmed gone. `tests/k8s/run.sh a` run afterwards: passed=4 failed=0 (cluster smoke-ready), `ferrum-controller` 2/2 ready, 0 restarts.
