# Endpoint-correctness churn soak (method and one 60 minute result)

Status: one 60-minute run completed (section 8, verdict PASS); the 90 s dry run is section 6. One run only: it shows no defect, it does not prove absence. All numbers here are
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
- **Blind spot (found in independent review, confirmed by reading the data path, not by a mutation run): kill-type staleness is masked.** An address that was removed
  from the EndpointSlice AND whose pod is dead (`slice:kill`, scale-down) but that the data plane still holds would refuse or time out; the
  gateway retries connect errors on another endpoint, so the client sees a valid 200 and neither a stale response nor an error is recorded. The
  verdict therefore detects only removed addresses that still SERVE (`ready:off`, `slice:remove`; confirmed by mutating a copy of the 60 minute data:
  one response from a removed ghost IP 8 s after removal turned the verdict to FAIL). The gateway's own endpoint view is not queried and no
  negative control for kill-type staleness exists. Closing this needs a gateway-side signal (per-endpoint retry or connect-failure counters, or
  a debug endpoint listing the live endpoint set) that the product does not export yet; recorded as not done. `results.json` notes now state it.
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
