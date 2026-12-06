# Memory retention: data plane and controller (F-033)

INDICATIVE, NON-AUTHORITATIVE: single macOS laptop (Apple M4), colima Linux VM with 6 vCPU, native arm64; load generator
(none here), gateway, controller and k3d cluster share the VM. Nothing below is a dedicated-host result and nothing is
compared to NGINX. Raw files: `docs/benchmarks/results/memory/`. Scripts: `tests/scale/mem/`. Date 2026-12-05, tree at
a94b32d plus the uncommitted round-5 edits.

## Question (ACCEPTANCE 13.7 "Not done")

Round 4 saw: controller replicas OOMKilled at the old 256Mi limit during 5k-8k HTTPRoutes; the leader kept about 230Mi
after shrinking to 1100 routes; the data plane sat at 248Mi at 5000 routes and did not shrink; standalone RSS after 33
applies of 1000 routes was 57-78 MiB against 26 MiB idle (retention versus leak undetermined); the chart limit (1Gi) was
a guess. Also the Secret byte cap was never exercised.

## Image builds used (all from the working tree, `docker build`, native arm64)

| tag | contents |
|---|---|
| `dev` before this work | round-4 image (glibc malloc), the baseline |
| memA | tree + controller fixes (informer managedFields strip, slim status cache), glibc malloc (jemalloc `global_allocator` lines removed by a `sed` in a scratch Dockerfile) |
| memB | memA + jemalloc (the tree as committed to the working copy) |
| memC | memB + `RevisionManager::restore(.., 5)` changed to `0` in `crates/ferrum-proxy/src/lib.rs:1616` by a `perl` step in a scratch Dockerfile (the file belongs to another lane; this is the proposed integrator diff, see below) |

Scratch Dockerfiles are not committed (they are `deploy/docker/Dockerfile` plus one `RUN` line). The cluster's `ferrum-gateway:dev`
is currently memC (sha256 `6d774e06d40ce5a952f337cc627d9702129eaf9fc0d807cc6735bcf1da256f4e`), imported into k3d.

## 1. Data plane (standalone container, no client traffic)

Commands (host side, driving `docker exec`):

```
python3 tests/scale/mem/dp_apply_rss.py --name ferrum-mem-dp --applies 300 --rename-ids [--env K=V] --out FILE   # admin PUT /v1/config
python3 tests/scale/mem/dp_reload_rss.py --name ferrum-mem-dp --image IMG --routes 5000 --reloads N --out FILE   # SIGHUP, no admin
```

`dp_apply_rss.py` applies a 1000-route config 300 times (every route id renamed on each apply with `--rename-ids`, to test
per-route label retention) and samples VmRSS, VmHWM, smaps_rollup Anonymous, threads and the number of `/metrics` series every
10 applies. `dp_reload_rss.py` boots from an N-route file without an admin block and reloads with SIGHUP.

### Classification: plateau, not a leak

- 300 applies of 1000 routes: RSS reaches its plateau by apply 10 and stays flat (same ids: 58 MiB flat; renamed ids: 57 MiB flat,
  then a one-off step to 72 MiB when a new thread (blocking-pool thread, thread count 12 to 13) allocated in a fresh glibc arena;
  a monotonic leak would keep growing every 10 applies and does not).
- Prometheus series stay constant (62 first and last, 64 with jemalloc) after replacing all 1000 route ids 300 times: no
  per-route metric label is retained for routes that disappeared.
- Allocator knobs on glibc: `MALLOC_ARENA_MAX=2` alone did not help (57 to 74); `MALLOC_ARENA_MAX=2 MALLOC_TRIM_THRESHOLD_=131072`
  held 53 MiB. So part of the plateau is allocator retention.

### Where the live memory actually is (found by experiment, not assumed)

SIGHUP reloads of a 5000-route file, jemalloc with `dirty_decay_ms:0` (so RSS is almost all live heap): RSS 43, 56, 67, 79, 91, 103,
107, 109, 109 MiB: **about 12 MiB per reload for the first six reloads, then flat**. That is a bounded ring of retained revisions:
`crates/ferrum-proxy/src/lib.rs:1616` builds `RevisionManager::restore(.., snapshot, Vec::new(), 5)`, so the plane keeps the last
five compiled `Snapshot`s alive. Nothing in `ferrum-proxy` ever calls `rollback` on that manager (admin rollback goes through the
separate `RevisionManager<Config>` in `ferrum-admin`, which then calls `install`), so the five old snapshots are dead weight.
With the history set to 0 the same test stays at 49-51 MiB (43 MiB boot). In the Kubernetes data plane this ring is about half the
resident set.

Raw data:

### standalone: admin PUT applies (1000 routes, history 5)

| run | allocator / env | applies | RSS@10 | RSS@100 | RSS@200 | RSS@300 | settled+5s | VmHWM | threads | metric series first/last |
|---|---|---|---|---|---|---|---|---|---|---|
| arena2-renameids | ferrum-gateway:dev MALLOC_ARENA_MAX=2 | 300 | 57 | 62 | 74 | 74 | 74 | 74 | 13 | 62/62 |
| default-renameids | ferrum-gateway:dev - | 300 | 58 | 58 | 58 | 72 | 72 | 72 | 13 | 62/62 |
| default-sameids | ferrum-gateway:dev - | 300 | 58 | 58 | 58 | 58 | 58 | 58 | 12 | 62/62 |
| jemalloc-bgthread-renameids | ferrum-gateway:memB _RJEM_MALLOC_CONF=background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:0 | 300 | 65 | 66 | 65 | 65 | 60 | 67 | 16 | 64/64 |
| jemalloc-renameids | ferrum-gateway:memB - | 300 | 65 | 70 | 68 | 68 | 68 | 71 | 12 | 64/64 |
| trim-renameids | ferrum-gateway:dev MALLOC_TRIM_THRESHOLD_=131072 MALLOC_ARENA_MAX=2 | 300 | 53 | 53 | 53 | 53 | 53 | 56 | 13 | 62/62 |

### standalone: SIGHUP reloads, 5000 routes, no admin API (RSS MiB after each reload)

- dp5k-reload-glibc-hist5 (ferrum-gateway:memA -): 42 56 74 87 100 113 126 139 140 140 140 140 140 140 140 140 140 140 140 140 140
- dp5k-reload-jemalloc-decay0-hist0 (ferrum-gateway:memC _RJEM_MALLOC_CONF=dirty_decay_ms:0,muzzy_decay_ms:0,background_thread:true): 43 49 50 50 51 50 51 51 51
- dp5k-reload-jemalloc-decay0 (ferrum-gateway:memB _RJEM_MALLOC_CONF=dirty_decay_ms:0,muzzy_decay_ms:0,background_thread:true): 43 56 67 79 91 103 107 109 109
- dp5k-reload-jemalloc-default-hist0 (ferrum-gateway:memC -): 46 63 75 82 80 76 76 76 81 77 81 81 80 77 78 77 77 78 81 77 77

### Kubernetes ramp (RSS MiB / VmHWM MiB; leader, follower, data plane)

**k8s-baseline**

| step | leader | follower | data plane |
|---|---|---|---|
| baseline | 22 / 22 | 21 / 21 | 27 / 27 |
| routes1000-77 | 92 / 92 | 34 / 34 | 67 / 67 |
| routes2000-147 | 171 / 171 | 46 / 46 | 113 / 113 |
| routes3000-217 | 239 / 239 | 58 / 58 | 163 / 163 |
| routes4000-287 | 358 / 358 | 70 / 70 | 216 / 216 |
| routes5000-359 | 419 / 419 | 83 / 83 | 268 / 268 |
| routes1000-429 | 456 / 456 | 83 / 83 | 270 / 270 |

**k8s-A-fixes-glibc**

| step | leader | follower | data plane |
|---|---|---|---|
| baseline | 22 / 22 | 21 / 21 | 26 / 26 |
| routes1000-71 | 67 / 67 | 28 / 28 | 54 / 54 |
| routes2000-140 | 129 / 129 | 34 / 34 | 98 / 98 |
| routes3000-209 | 197 / 197 | 40 / 40 | 141 / 141 |
| routes4000-280 | 270 / 270 | 48 / 48 | 266 / 266 |
| routes5000-351 | 435 / 435 | 54 / 54 | 282 / 327 |
| routes1000-420 | 406 / 447 | 54 / 54 | 293 / 327 |

**k8s-B-fixes-jemalloc**

| step | leader | follower | data plane |
|---|---|---|---|
| baseline | 25 / 25 | 24 / 24 | 29 / 29 |
| routes1000-72 | 62 / 70 | 30 / 30 | 52 / 54 |
| routes2000-142 | 95 / 142 | 37 / 37 | 89 / 101 |
| routes3000-211 | 137 / 193 | 42 / 42 | 121 / 145 |
| routes4000-281 | 148 / 228 | 50 / 50 | 157 / 190 |
| routes5000-352 | 157 / 252 | 56 / 56 | 195 / 246 |
| routes1000-421 | 146 / 252 | 52 / 55 | 107 / 246 |

**k8s-C-final-limits**

| step | leader | follower | data plane |
|---|---|---|---|
| baseline | 25 / 25 | 24 / 24 | 29 / 29 |
| routes1000-72 | 77 / 92 | 30 / 30 | 40 / 48 |
| routes3000-146 | 115 / 173 | 42 / 42 | 58 / 86 |
| routes5000-221 | 139 / 237 | 55 / 55 | 74 / 133 |
| routes1000-290 | 93 / 237 | 52 / 54 | 45 / 133 |
| routes5000-375 | 168 / 266 | 72 / 72 | 75 / 133 |
| routes1000-445 | 127 / 266 | 68 / 72 | 47 / 133 |

**k8s-C-cycles**

| step | leader | follower | data plane |
|---|---|---|---|
| baseline | 25 / 25 | 24 / 24 | 29 / 29 |
| routes5000-79 | 154 / 257 | 55 / 55 | 73 / 122 |
| routes1000-132 | 120 / 257 | 51 / 54 | 46 / 122 |
| routes5000-203 | 170 / 257 | 56 / 56 | 75 / 125 |
| routes1000-259 | 159 / 257 | 45 / 56 | 45 / 125 |
| routes5000-333 | 156 / 269 | 56 / 56 | 77 / 129 |
| routes1000-389 | 162 / 269 | 53 / 56 | 46 / 129 |
| routes5000-465 | 207 / 269 | 59 / 59 | 67 / 187 |
| routes1000-521 | 165 / 269 | 53 / 58 | 77 / 187 |



(`ferrum-gateway:dev` in the standalone table is the round-4 glibc image; memA glibc + fixes; memB jemalloc; memC jemalloc +
snapshot history 0.)

Admin-mode note: with the admin API at 5000 routes a 1 MiB body cap (`payload_too_large`) and a 1 MiB file cap limit a standalone
config to about 5500 routes of this shape, so the standalone runs stop at 5000 routes; the 10,000-route cap was measured only
through Kubernetes (below).

## 2. Controller and data plane on k3d: 1k to 5000 HTTPRoutes to 1k

`tests/scale/mem/k8s_mem.sh run OUTDIR [steps]` builds on `tests/scale/k8s_churn.sh setup` and `tests/scale/k8s/gen_routes.py`
(read-only reuse): each step applies or deletes routes to reach N HTTPRoutes (2 rules each, so 2N compiled routes; 5000 gives
the 10,000 compiled-route cap), waits until all are Accepted and the last one is served (never the endpoint-less `churn`
backend), settles 60 s (45 s in the cycles run), then reads `/proc/1/status` VmRSS and VmHWM of every controller and data-plane
pod plus `kubectl top` and restart counts. The controller replicas start fresh before every run (a first baseline run was
discarded because the leader still held 312 MiB from an aborted earlier ramp, raw file kept in
`results/memory/k8s-baseline-contaminated/`; it is itself evidence of retention).

Findings:

1. Followers run the same informers as the leader but stay small (83 MiB at 5000 routes in the baseline). The leader is 5x bigger,
   so the memory is **reconcile working set (translate, serialize, status patch), not the reflector stores**.
2. With glibc the leader kept 456 MiB after shrinking to 1000 routes and the data plane 270 MiB: **allocator retention**
   (per-thread arenas keep the peak of each reconcile / apply).
3. Fixes found by reading the code, each with a unit test (`f033_*`):
   - `crates/ferrum-controller/src/stores.rs:723,762`: informer objects keep `metadata.managedFields` (nothing reads it); now stripped before
     the reflector store. Follower 83 to 53 MiB at 5000 routes (glibc, memA).
   - `crates/ferrum-controller/src/status.rs:319,415`: the status writer cached the entire API response (spec, managedFields) of up to
     4096 objects; only `metadata.resourceVersion` and `status` are read back, so only those are cached.
   - jemalloc as global allocator on Linux (`crates/ferrum-bin/src/main.rs`, `crates/ferrum-controller/src/main.rs`, dependency
     `tikv-jemallocator 0.7`, MIT, passes `cargo deny --all-features check`; `tikv-jemalloc-ctl` was rejected because it pulls the
     unmaintained `paste` crate, RUSTSEC-2024-0436). Measured before/after on both processes: leader at 5000 routes
     419 to 157 MiB (memB), after shrink 456 to 146; data plane at 5000 routes 268 to 195 MiB, after shrink 270 to 107 MiB, i.e.
     jemalloc gives memory back to the OS and glibc did not.
   - Not applied (other lane's file): data plane `Snapshot` history, see "Integrator" below. memC: data plane 74 MiB at 5000 routes
     (HWM 133) against 268 MiB baseline.
4. The leader's VmHWM (transient peak) at the cap is 252-269 MiB (jemalloc builds). Remaining unfixed transient cost, from code
   reading and not profiled: `reconcile.rs:1044,1055` `serde_json::to_value(&*route)` copies every route per status pass and
   `reconcile.rs:1060` `outcome_routes.iter().find(..)` is O(n^2) in the number of routes.
5. Cycle test (memC, chart limits 192Mi/512Mi, 5000 to 1000 four times, no restarts, no OOMKill): the leader at 5000 routes was 154,
   170, 156, 207 MiB and at 1000 routes 120, 159, 162, 165 MiB; VmHWM 257 then 269 MiB; data plane HWM 122 to 187 MiB.
   A slow upward drift cannot be excluded from four cycles (follower 55 to 59 MiB); a long soak at the cap is not done.

## 3. Chart requests and limits (`deploy/helm/ferrum-gateway/values.yaml`)

| | before | after | derivation |
|---|---|---|---|
| controller request | 128Mi | 256Mi (192Mi when validated, raised in review) | leader steady RSS at the cap 139-207 MiB in lane M, 216 MiB in the integration run; 256Mi covers the highest steady reading |
| controller limit | 1Gi (guess) | 512Mi | lane M peak VmHWM 269 MiB x 1.9; against the highest peak seen later (298 MiB after the overflow steps) the headroom is 1.7x, not 2x |

Validation (run with the 192Mi request; a request does not change memory behaviour, and the 256Mi request was not re-run): with the values installed (`tests/conformance/install.sh`) the 5000-HTTPRoute step ran twice in `k8s-C-final-limits`
and four times in `k8s-C-cycles` with 0 restarts and no OOMKilled `lastState`. The limit assumes the jemalloc build: the glibc
leader peaked at 456-466 MiB with the same load, which would be at the edge of 512Mi, so reverting the allocator needs the limit
back at 1Gi. (Round 6 added the knob, see the last section; at round 5 the data plane had no chart knob: the controller wrote a pod template with request 48Mi / 25m, no limit, tmpfs run
dir 64Mi); measured with memC: 26-29 MiB idle, 74 MiB steady and 133-187 MiB peak at the cap, plus about 22 KiB per held client
connection (docs/benchmarks/local-scale.md). A limit was deliberately not added because connection memory is workload-specific.

## 4. Secret byte cap with a heavy route shape

`tests/scale/mem/gen_heavy.py` / `secret_cap.sh`: each HTTPRoute has one 200-character hostname and 2 rules x 4 matches, every match a
180-character path plus 8 header and 8 query-parameter Exact matches with hex (incompressible) names and values: about 10.1 KB of
Secret per HTTPRoute (8 compiled routes, about 1.26 KB each), `MAX_SECRET_BYTES` = 1,000,000
(`crates/ferrum-k8s-contract/src/lib.rs:35`).

- Round-4 image (whole-Gateway behavior): 75 routes published (755,385 B); at 100 routes the Gateway went `Programmed=False,
  reason Invalid` ("compiled configuration is too large to distribute (secret exceeds 1000000 bytes)"), the last good revision 56
  kept serving, and all 100 to 200 HTTPRoutes still said `Accepted=True` although none past 75 was served. No crash, 0 restarts.
  Raw: `secret-cap-old-image.jsonl`.
- Final image (lane B's per-route overflow in the tree): 99 of 100 routes published at 996,872 B; at 125, 150, 200 routes the
  Secret stays at 996,872 B (revision 141), 99 routes Accepted and the rest `RouteLimitExceeded` ("the Gateway is at its
  configuration size limit of 1000000 bytes"), Gateway `Programmed=True` with a WARNING message. 0 restarts.
  Raw: `secret-cap-final-image.jsonl`. At about 1,000,000 B / 1.26 KB the byte cap binds near 790 compiled routes for this shape,
  far below the 10,000-route cap.

## Integrator actions (files owned by other lanes or shared)

1. `crates/ferrum-proxy/src/lib.rs:1616`: change the last argument of `RevisionManager::restore(.., Vec::new(), 5)` to `0` (data plane keeps no
   dead compiled-snapshot history; measured 108 to 50 MiB at 5000 routes after repeated reloads). Needs a proxy-side unit test that
   reload still works and in-flight requests keep their `Arc<Snapshot>`.
2. `Cargo.lock` changed (tikv-jemallocator 0.7.0, tikv-jemalloc-sys 0.7.1); `crates/ferrum-bin/Cargo.toml` and
   `crates/ferrum-controller/Cargo.toml` gained a Linux-only dependency. The builder image needs `make` (the rust slim image
   builds it; verified).
3. Optional: `ENV _RJEM_MALLOC_CONF=background_thread:true` in `deploy/docker/Dockerfile` makes idle purging prompt (standalone 300
   applies: 68 to 60 MiB after settle). Not needed for the limits above.
4. `reconcile.rs:1044,1055,1060` as in finding 4.
5. ID: this work used F-033 (lane B uses F-032).

## Not done

- 72 h / multi-hour soak at the cap (cycle drift not excluded); no heap profiler or counting-allocator build (jemalloc `stats` feature is
  off, so allocated versus resident was inferred from decay-0 runs); standalone cannot reach 10,000 routes (1 MiB cap).
- Data plane request/limit in the chart: done in round 6 (below).

## Integration note (round 5)

The data-plane history change recommended above is applied in the tree: `crates/ferrum-proxy/src/lib.rs` now passes
`PROXY_SNAPSHOT_HISTORY` (0) to `RevisionManager::restore`, with the regression test
`f033_zero_snapshot_history_still_publishes_and_pins_in_flight_revisions`. `ferrum-gateway:dev` was rebuilt from the integrated
tree and the 5000-route step was re-run at the chart limits (request 192Mi / limit 512Mi): see `docs/benchmarks/k8s-scale.md`
"Round 5" and `docs/benchmarks/results/round5-overflow/events.jsonl` (leader VmHWM 276-298 MiB, data plane peak 189 MiB, 0 restarts).
The defect ids are F-032 (route overflow), F-033 (this lane) and F-034 (descriptor exhaustion).

## Round 6: data-plane resources, held-connection limit test, controller ramp at the final chart

All numbers: single macOS laptop (Apple M4), colima Linux VM (6 vCPU), k3d cluster `ferrum`; load generator, gateway, backends
and other lanes' work share it (host load average 4-8 during the runs), so they are **indicative**, not dedicated-host
results, and say nothing relative to NGINX. Raw files: `docs/benchmarks/results/memory/r6/`. Image `ferrum-gateway:dev`
(arm64, built by `tests/conformance/build-images.sh --only ferrum` from the shared working tree, other lanes' in-progress
edits included): `ferrum` sha256 `2885cdcca33c17925d663fc8b3451a43f84857ce3445d0c0421e8246895fd451`, `ferrum-controller`
sha256 `1488da2ed2bc9a5d5268491cd69f5bbc2e453dbfea5ba46b2f00b4399bb80e78`, image id
`sha256:53262ca5c9aecd844c9976da6bdfcd53b1dd3ca6aba1f35d0ebb3e037e4e039e`.

### What changed

- `--data-plane-resources` / `FERRUM_DATA_PLANE_RESOURCES` on the controller (JSON `{"requests":{..},"limits":{..}}`; keys cpu,
  memory, ephemeral-storage; positive Kubernetes quantities; limit >= request; anything else is a startup usage error).
  Chart value `dataPlane.resources` (rendered with `toJson`). Applied to the provisioned container in
  `crates/ferrum-controller/src/provision.rs`; the value is part of the Deployment body, so changing it changes the pod template
  and rolls every data-plane Deployment (observed: `1 old replicas are pending termination` on each helm upgrade below).
  Tests: `nfr_dp_resources_default_is_request_only_and_override_rolls_the_deployment`, `nfr_dp_resources_validation` (provision.rs),
  `nfr_dp_resources_flag_is_validated` (config.rs), `tests/integration/helm_dataplane_resources.py` (helm template).
- Per-Gateway override: **not supported**. The only Gateway-level infrastructure input is `spec.infrastructure` labels and
  annotations; `infrastructure.parametersRef` is rejected by design (Accepted=False/InvalidParameters, ferrum-gwapi
  `fr16_infra_invalid_parameters_ref_is_accepted_false_invalid_parameters`), so resources are chart-wide. Documented in the chart README.
- Default: `requests {cpu: 25m, memory: 96Mi}`, **no limit** (was 25m / 48Mi hard-coded). Derivation, from the measurements in
  this file and `local-scale.md`: 26-29 MiB idle, 67-74 MiB steady at 5000 HTTPRoutes (10,000 compiled), 133-189 MiB transient peak
  while a snapshot is applied, and (measured below) about 26 KiB per held proxied connection. A request only drives scheduling, so
  it is set at the steady state at the cap (about 74 MiB) plus a margin, rounded to 96Mi. No limit by default because the
  transient peak and the connection term are workload-specific, and an OOMKill under a connection spike (shown below) is worse
  than an unbounded pod. Sizing formula for operators who want a limit (a heuristic built on these numbers, not a guarantee):
  `limit = 1.25 * (30 MiB + 16 KiB * compiled routes + 26 KiB * peak concurrent connections) + tmpfs use`. 16 KiB per compiled
  route is the transient peak ((189-27) MiB / 10,000), the steady value is about 4.7 KiB. The memory-backed `/run/ferrum` tmpfs
  (sizeLimit 64Mi) is charged to the pod cgroup and therefore counts toward a limit.

### Finding F-039 (fixed): data plane died at about 500 held connections (soft RLIMIT_NOFILE 1024)

The first held-connection attempts did not test memory at all. A data-plane container starts with soft `RLIMIT_NOFILE` 1024
(`Max open files 1024 524288`, `/proc/1/limits` in the pod; `docker run --entrypoint sh ferrum-gateway:dev -c 'ulimit -n'` also
prints 1024). Each proxied client connection holds two descriptors (`fd_pairing.py`: 2.00 per connection), so about 500
concurrent connections exhaust it. Accept then fails with EMFILE on **every** listener, including the operations listener, so
`/healthz` timed out and the **liveness probe killed the pod** (exit 0, reason Completed, restart count 1). With 2000 clients the
raw file `dp-limit-256Mi-attempt5-2000conns-nofile1024-liveness-restart/samples.jsonl` shows `/healthz` returning `000` after 5 s
at t=18-36 s, 1 restart, 0 of 2000 connections established; attempt 4 (5000 clients) restarted the same way. F-034 (round 5)
made EMFILE a neutral error but nothing raised the limit. Fix: `raise_nofile_limit()` in `crates/ferrum-bin/src/main.rs` raises
the soft limit to `min(hard, 1,048,576)` for `ferrum run` (both modes) with the safe `nix` API (new direct dependency of
ferrum-bin with `default-features = false, features = ["resource"]`; `nix 0.31.4` was already in `Cargo.lock` through pingora,
the lock diff is one line; `cargo deny --all-features check`: advisories, bans, licenses, sources ok), logs the change on stderr,
warns when the limit stays below 8192. Test: `nfr_nofile_soft_limit_is_raised_to_hard_or_target`. After the fix the same load
held all 5000 connections with 0 restarts. The k8s data-plane pod cannot raise a limit through the pod spec, which is why this is
done in the process.

### Data plane with a memory limit: 4999 routes + held connections

Setup (`tests/scale/mem/k8s_dp_limit.sh`): gateway `ferrum-scale/scale`, 1 replica, 4999 HTTPRoutes of the scale shape (2 rules
each, 9998 compiled) plus one `hold` route (1 rule, 9999 compiled; the 5000th scale route had to be removed because 5000 two-rule
routes fill the 10,000 cap and the newest route is then left out with `RouteLimitExceeded`, observed). `hold` points at a
dedicated nginx backend (`worker_connections 65536`, `keepalive_timeout 300s`; kept because it is what the measured runs used). `helm upgrade` with
`dataPlane.resources.limits.memory=<L>` (this rolls the data plane), then `rollout restart` for a fresh pod, then
`tests/scale/loadgen.py` in a pod (image `ferrum-scale:local`, imported into k3d and removed again): `--conns 5000 --rate 200
--duration 90 --touch-idle 10 --procs 2 --ramp-rate 250`, default gateway timeouts. Sampled every 5 s: `/proc/1/status`
VmRSS/VmHWM, cgroup `memory.current`/`memory.peak`, restartCount/lastState, `/healthz` latency. (The first sample of each run
can read the outgoing pod; use the `pods.txt` file and the later rows.)

| run | limit | held connections (established / alive at end) | loadgen errors | data plane VmRSS / VmHWM | cgroup memory.peak | restarts / OOMKilled |
|---|---|---|---|---|---|---|
| `dp-limit-256Mi-5000conns` | 256Mi | 5000 / 5000 | 0 of 18,000 measured requests (p99 5.35 ms) | 201 / 201 MiB (73 MiB before load) | 211 MiB (82% of the limit) | 0 / no |
| `dp-limit-128Mi-too-small-5000conns` (controlled failure) | 128Mi | 0 / 0 (4214 dropped, 387 refused, 213 timeouts) | n/a | 113 / 118 MiB at the kill | 109 MiB | 2 / **OOMKilled, exit 137**, twice in 10 s, then crash-looping |

Slope: (201 - 73) MiB / 5000 = about 26 KiB per held proxied connection (RSS; each connection is one client socket plus one
pooled upstream connection; in-kernel socket memory is charged to the cgroup on top, 211 vs 201 MiB). This is higher than the
22 KiB in `local-scale.md` (which measured the client side of idle connections through a different harness); both are single-run
indicative values. The 256Mi limit holds 5000 connections at the cap with 1.2x headroom, so it is **not** a recommended default:
10,000 connections at the same limit would be expected to OOM (extrapolation, not run). The too-small run was deliberately
destructive and then restored: `tests/scale/mem/k8s_dp_limit.sh restore` (chart defaults, no limit), namespace `ferrum-scale`
deleted and waited, imported images removed from the k3d nodes.

Failed attempts kept as evidence of the harness traps (all earlier than the fd fix): `attempt1`/`attempt2` held only
about 900-1100 of 5000 connections with 503s on the shared busybox backends; I first blamed the backends, but about 1000
connections is what the 1024-descriptor limit allows and 503 `error_class=internal` is how F-034 reports local EMFILE, so the
descriptor limit is the likely cause (inferred afterwards, not separately verified), and the dedicated nginx backend and the
redirect experiment turned out to be unnecessary; `attempt3` used a RequestRedirect route and the gateway answers it with `Connection: close`, so nothing is
held (an observation, not a defect); `attempt4`/`attempt5` are the descriptor-limit restarts above.

### Controller ramp at the final chart (item 3)

`tests/scale/mem/k8s_mem.sh run docs/benchmarks/results/memory/r6/ramp-default` (1000 -> 5000 -> 1000 HTTPRoutes, 60 s settle,
chart controller request **256Mi**, limit **512Mi**, data plane at the new default 96Mi request / no limit). Raw:
`ramp-default/samples.jsonl`. RSS / VmHWM in MiB (`kubectl top` working set in the file):

| step | leader | follower | data plane |
|---|---|---|---|
| baseline | 24 / 24 | 23 / 23 | 29 / 29 |
| 1000 | 63 / 79 | 30 / 30 | 40 / 47 |
| 2000 | 99 / 180 | 37 / 37 | 51 / 89 |
| 3000 | 115 / 225 | 42 / 42 | 65 / 116 |
| 4000 | 164 / 232 | 50 / 50 | 63 / 157 |
| 5000 | 202 / 284 | 56 / 56 | 67 / 182 |
| back to 1000 | 139 / 284 | 44 / 55 | 46 / 187 |

Controller restarts 0, no OOMKilled (`restarts_lastreason` `0,` on every row). The leader's peak (284 MiB) is above the 256Mi
request and 0.55x of the 512Mi limit, consistent with the round-5 range (252-298 MiB). One ramp, one pass: this does not show
that a longer soak stays flat. No connection load was applied during this ramp; the data-plane column matches the earlier 74 MiB steady / 133-189 MiB peak figures.

### Honest limits

Single runs per cell. The sizing formula's route term (16 KiB) is the transient peak at the cap and its connection term comes
from one 5000-connection run; neither was measured at other route counts or with TLS. Held connections used the plain HTTP
listener and a trivial backend. Memory was not sampled with the CPU-contended host quiet; the authoritative numbers belong to a
later quiet-host run. Not run: a limit test with 10,000+ connections, TLS connections, a lower-bound request-only soak.
