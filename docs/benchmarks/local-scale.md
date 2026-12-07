# Local scale and performance measurements (single host, INDICATIVE, NON-AUTHORITATIVE)

**Every number on this page is a single-host, indicative measurement** on a macOS laptop running a colima Linux VM.
The load generator, gateway and upstream are containers on the same VM (docker bridge, disjoint CPU sets). They are
not dedicated-host benchmarks, not comparable to production, and not comparable to NGINX (NGINX was only used as the
fixture upstream; no NGINX-vs-Ferrum comparison was measured, so the PRD "relative to NGINX" targets are NOT MEASURED).

## Topology and CPU split

| container | role | default cpuset | notes |
|---|---|---|---|
| `ferrum-scale-lg` | `tests/scale/loadgen.py` | 0,1 | `--ulimit nofile`, port range 1024-65535 |
| `ferrum-scale-gw` | release `ferrum` (volume `ferrum-scale-bin`) | 2,3 | memory limit 4g, same ulimit and sysctls |
| `ferrum-scale-up` | `nginx:1.27-alpine` fixture, 1 KiB body, keep-alive | 4,5 | used only as a fast upstream |

VM: 6 vCPU, ~11.6 GiB. Host: Apple M4. All native linux/arm64 (no QEMU). Override with `SCALE_CPUS_LG/GW/UP`,
`SCALE_NOFILE`, `SCALE_SYSCTLS`, `SCALE_MEM_*`, `SCALE_LG_NETNS=bridge|gw` (`gw`: loadgen joins the gateway
network namespace, bypassing veth/conntrack for very large connection counts; CPUs stay separate).

## Run

```
tests/linux/run.sh scale up                      # builds release into the target volume, copies the binary
SCALE_BINARY_IMAGE=<image> tests/linux/run.sh scale up   # or use /usr/local/bin/ferrum from an image (commit not implied)
tests/linux/run.sh scale run all --quick         # dry run (small scale)
tests/linux/run.sh scale run conns --levels 10000,20000,50000,100000 --rate 5000 --hold 60
tests/linux/run.sh scale run rss                 # idle RSS, minimal and 1000 routes, 3 fresh starts
tests/linux/run.sh scale run apply --routes 1000 --applies 30 --mode both
tests/linux/run.sh scale run errors --err-rate 2000 --err-duration 300
tests/linux/run.sh scale run sweep               # H1, 1 KiB, TLS off/on, offered rates 1k..12k (short: 1 repetition, 25 s window)
tests/linux/run.sh scale run sweep --protocol tdd16 --rates 1000,2000,4000,8000,12000   # TDD section 16: 60 s warmup, 180 s window, 5 repetitions
tests/linux/run.sh scale run sweep --warmup 10 --duration 60 --reps 3 --sweep-conns 50,200,1000
tests/linux/run.sh scale summary target/scale-results/<run>
tests/linux/run.sh scale down | clean
```

Wrap with `diskguard.sh 12`. Output: `target/scale-results/<UTC>/<scenario>.json`. Every file carries a top-level
`binary_sha256` (sha256 of `/opt/ferrum/ferrum` inside the gateway container, read when the file is written; the run
prints a WARNING if it could not be read) and `meta` (command, git HEAD and dirty product paths, build info,
`binary_sha256`, sha256 of the four harness scripts, host/VM, container limits, ulimits, sysctls, conntrack max).

## Scenarios

- **conns (a)**: per level, a fresh gateway (limits.maxConnections = 1.1x level) with one listener port per 30000
  connections (ephemeral-port limit per destination). The generator ramps and primes every connection, then
  open-loop traffic rotates FIFO over all connections for `--hold` seconds. A level is "held" when >= 99% are
  established and alive at the end. Stepping stops at the first level not held; the record keeps connect errno
  counts, drops, gateway fd count, `/proc/<pid>/limits`, gateway log tail and `ss -s`. The root cause is not
  inferred by the harness. **Default gateway timeouts are used** (header 10 s, keep-alive 30 s, handshake 5 s) now that
  F-031 is fixed; `--long-timeouts` (header 120 s, keep-alive 300 s, handshake 30 s) remains as an optional workaround
  and is recorded in the result (`gateway_timeouts`). With default timeouts a connection that is not visited for 30 s is
  closed by design, and open-loop rotation visits each connection only every `level / rate` seconds, so the generator
  runs with `--touch-idle` (default 15 s since round 6, `scale run conns --touch-idle N`, 0 = off): an unmeasured request on any
  connection idle that long (counted as `connections.keepalive_touches`, excluded from latency and error stats). Round 6: every connection carries its own touch deadline (last activity + N, kept in a heap), so touches are
  spread by the connections' own activity and the worst idle time is N plus timer granularity plus any generator stall, not 1.25 x N as with the former periodic sweep; the result records `touch_gap_max_s`,
  `touches_later_than_touch_idle_plus_0.5s` and the generator's event-loop stalls over 50 ms (`generator.event_loop_stalls_over_50ms`). `--gw-env KEY=VALUE` (repeatable) adds environment to the gateway process.
  Dry-run proof that this is needed: 500 connections, 10 rps (rotation 50 s), 45 s hold, default timeouts: without
  touch `alive_at_end=290` (held=False), with touch `500` (held=True).
- **rss (b)**: VmRSS read from `/proc/<pid>/status` after a 10 s idle settle, minimal config and 1000 routes.
- **apply (c)**: `gwlocal.py apply` inside the gateway container. Clock runs from "apply requested" (admin
  `PUT /v1/config` with If-Match, or atomic file rename + SIGHUP) to the first 200 on a new marker route through the
  data-plane listener (404 before). 3 warmup applies discarded, then >= 20 (default 30). With n < 100, p99 equals max.
- **errors (d)**: a 20 s baseline straight to the upstream, then the fixed-rate run (default 2000 rps, 200 conns,
  300 s) through the gateway. Gateway-caused error = any non-2xx/3xx, reset or timeout seen by the client against
  a healthy upstream; gateway `requests_total` deltas are recorded too.
- **sweep (e)**: H1 GET, 1 KiB, TLS off/on (self-signed P-256), offered rate steps, p50/p95/p99, approximate gateway
  CPU per request from `/proc/<pid>/stat`. Protocol options (docs/TDD.md section 16): `--warmup S` (excluded from
  stats), `--duration S` (the MEASURED WINDOW, excluding the warmup; each loadgen run lasts warmup + window),
  `--reps N` (fresh generator process per repetition against the same gateway), `--sweep-conns a,b,c` (connection
  counts, default `--conns`), and `--protocol tdd16` = warmup 60 s, window 180 s, 5 repetitions (explicit flags
  still win). Defaults without `--protocol` stay short (warmup 5 s, window 30 s, 1 repetition) and the result says so
  (`sweep_protocol.meets_tdd16_timing`, `note`). Each step reports median and min..max over the repetitions of achieved
  rps, p50/p95/p99, error rate and CPU/request, and the **generator floor** next to the latency: dispatch-lag p50/p99
  (intended vs actual send time, from the same generator) plus `p99_minus_generator_lag_p99_ms` and
  `latency_floor_dominated` (true when p99 <= 2x max(lag p99, 1 ms); such latencies are not gateway latency). Files
  made before this change have no `summary` key; `summary.py` still renders them.

## Reading the latency columns: generator floor

The reported p50/p99 values are dominated by the load generator, not by the gateway. At every connection level p99 is 1.93 ms against a generator
dispatch-lag p99 of 1.47-1.50 ms; in the 1000 rps sweep p50 is 1.12 ms against lag p50 0.81 ms. The p99 stays near 2.0 ms from 10k to 100k connections and from 1k to 12k rps,
which looks like the timer granularity of the asyncio generator (a floor of about 1.5 ms), so differences between levels are not interpretable as gateway behaviour.
The only handle on gateway-added latency is the direct-to-upstream baseline (same generator, same rate, p99 1.49-1.70 ms) against the through-gateway p99 (1.9-2.1 ms at 2000 rps):
indicatively about 0.3-0.4 ms at p99 at that rate, which is a difference of two numbers sitting on the same floor, not a measurement of gateway latency.
Sweep steps have a 25 s measured window (5 s warmup) and the medians use only 3 repetitions.

## Load generator and coordinated omission

`loadgen.py` schedules request i at `start + i/rate` and measures latency from that intended time, so a stalled
server cannot slow the client's clock. Requests with no free connection queue (latency keeps growing); overflow is
counted as `skipped`. It reports dispatch lag (intended vs actual send), CPU utilisation of its cores, and
flags runs where the generator is limiting (dispatch lag p99 > 5 ms, CPU > 85%, queue overflow). Check this
flag before trusting any gateway number. Measured generator ceiling against nginx directly on 2 cores
(200 conns, 15 s): 10k rps and 20k rps both achieved with 0 errors, dispatch lag p99 1.5 ms and 1.6 ms, 14% CPU.

## Environment of the measured runs

- Commit under test: `6fe9a74a305400178c2ee26693a0fc2766bb07b7` (working tree identical to HEAD for crates/Cargo files; harness files uncommitted).
  `cargo build --locked --release -p ferrum-bin` inside the Linux container (arm64, Rust per rust-toolchain.toml), binary sha256
  `d3b822aec5d3ba56506bd785b232acb4c3f1809b2ba03853add0dca1153047d6`. Built with `tests/linux/run.sh scale up` (2m48s cold).
- Host: Apple M4, 10 cores, 24 GiB, macOS 15.3.1. VM (colima): 6 vCPU, 11.7 GiB, Ubuntu 24.04.4, kernel 6.8.0-117-generic aarch64, docker 29.5.2.
- Container CPU split: loadgen cpus 0,1 (6g); gateway cpus 2,3 (4g, so every gateway number is for 2 cores);
  nginx 1.27-alpine upstream cpus 4,5 (1g, 1 KiB body). All `nofile` 1048576, `ip_local_port_range 1024-65535`, `somaxconn 65535`, conntrack max 262144.
- Raw JSON (log tails truncated): `docs/benchmarks/results/local-scale/*.json`, each with a `meta` block (command, binary hash, limits).
- Gateway env for conns runs only: `FERRUM_HEADER_TIMEOUT_MS=120000 FERRUM_KEEPALIVE_TIMEOUT_MS=300000 FERRUM_HANDSHAKE_TIMEOUT_MS=30000`
  (workaround for the product bug below). Sweep and errors runs used default timeouts unless named `longtimeouts`/`sweep_high`.

## Commands (wrapped in `diskguard.sh 12`)

```
tests/linux/run.sh scale up
tests/linux/run.sh scale run rss   --starts 3                                   # rss1
tests/linux/run.sh scale run apply --applies 30 --mode both                     # apply1..3 (3 repetitions)
tests/linux/run.sh scale run conns --levels 10000,20000,50000,100000 --rate 5000 --hold 60   # conns1..3
tests/linux/run.sh scale run sweep                                              # sweep1..3 (30 s steps, 5 s warmup, 200 conns)
tests/linux/run.sh scale run errors --err-rate 2000 --err-duration 300          # errors1..3
tests/linux/run.sh scale run errors --err-rate 2000 --err-duration 300 --long-timeouts   # errors_longtimeouts
tests/linux/run.sh scale run sweep --rates 16000,24000,32000 --duration 20 --long-timeouts   # sweep_high (1 run)
```

## Results (median of 3 repetitions, spread = min..max)

### (a) Concurrent connections (target: 10k MVP, 100k stretch) -- all levels held in all 3 repetitions

Each level: fresh gateway, ramp 4000 conn/s, 60 s hold at 5000 rps open-loop rotating over every connection, one listener port per 30000 connections.
Held = at least 99% established and alive at the end; observed 100% and 0 errors in every run. Generator flags: none.

| connections | established / alive | error rate | latency p50 / p99 (ms) | gateway RSS peak | gateway fds | gateway CPU s (whole level) |
|---|---|---|---|---|---|---|
| 10 000 | 10000 / 10000 | 0 | 0.79 / 1.93 (1.92..1.97) | 244-245 MiB | ~20 150 | 27.7-28.1 |
| 20 000 | 20000 / 20000 | 0 | 0.79 / 1.96 (1.94..1.98) | 464 MiB | ~40 150 | 28.2-28.8 |
| 50 000 | 50000 / 50000 | 0 | 0.79 / 1.98 (1.93..1.99) | 1124 MiB | ~100 270 | 33.2-34.0 |
| 100 000 | 100000 / 100000 | 0 | 0.79 / 2.18 (1.93..2.88) | 2224-2225 MiB | ~200 530 | 39.6-42.5 |

Observations: about 22.3 KiB of RSS and 2.0 gateway fds per client connection (see the F-034 section for where the descriptors go). The ceiling was not found: 100k was the largest level asked for, with no failures,
so the stretch target is met at this machine's limits (ulimit raised to 1048576, 4 listener ports, loadgen on the bridge) WITH the timeout workaround. Limits not tested
above 100k. The conns scenario needed the timeout workaround; without it every connection older than 10 s is closed (see bug 1). After F-031 the 100k level at default
timeouts did NOT hold reliably, see "Review: 100k connections at default timeouts" below. (The old remark that each client connection has its own idle upstream
connection is wrong: the 2.0 fds per connection are the connection killer's `dup`, see the F-034 section; the upstream pool is shared.)

### (b) Idle RSS (target <= 50 MiB, minimal config), 3 fresh starts, 10 s settle

| config | RSS | note |
|---|---|---|
| minimal (1 listener, 1 route, 1 upstream) | 22.36 MiB median (all 3 starts identical, 22 900 KiB), 9 threads, 31 fds | |
| 1000 routes | 26.21 MiB (3 starts identical) | |
| after 33 applies of 1000 routes (not idle baseline) | 57.4-58.5 MiB in 5 of 6 runs, 78.1 MiB in one (apply3 admin) | RSS retained after repeated reloads; not shown to be a leak (see unfinished) |

### (c) Config apply, 1000 routes (target p99 <= 1 s), 30 applies per mode after 3 discarded warmups, 3 repetitions

Clock: apply requested to first 200 for the new marker route on the data-plane listener. 0 failures in all 180 applies.
With n=30 the p99 is the max.

| mode | p50 ms | p95 ms | p99 (= max) ms |
|---|---|---|---|
| admin `PUT /v1/config` (reps 1/2/3) | 22.9 / 20.8 / 24.2 | 29.4 / 28.7 / 28.3 | 32.1 / 30.1 / 28.7 |
| file rename + SIGHUP (reps 1/2/3) | 23.8 / 21.4 / 21.7 | 29.9 / 30.8 / 29.9 | 29.9 / 31.5 / 30.6 |

### (d) Gateway-caused errors (target < 0.1%), healthy nginx upstream, 2000 rps, 200 connections, 300 s, default gateway timeouts

| run | requests | gateway 5xx metric | client-observed errors (lost mid-request) | error rate | idle connection drops (transparent reconnect, not counted as errors) |
|---|---|---|---|---|---|
| errors1 | 606 200 | 0 | 62 | 0.0105% | 5938 |
| errors2 | 606 200 | 0 | 71 | 0.0120% | 5929 |
| errors3 | 606 162 | 0 | 79 | 0.0134% | 5886 |
| errors_longtimeouts (workaround) | 600 777 | 0 | 0 | 0% | 578 |

Upstream-direct baseline (same rate, 15 s): 0 errors. These rows are PRE-FIX (before F-031) and are kept only as history; see "Re-measurement after F-031" below for the current numbers.
The residual errors were not upstream or generator noise: they were connections closed by the gateway at the header timeout while a request was in flight (bug 1).
Correction (review): the error definition above ("any ... reset or timeout seen by the client") was not what the "errors" column counted. The column counted only requests lost mid-request;
the roughly 6000 per run idle closes by the gateway (about 1% of requests, retried transparently by the generator and tallied as `conn_dropped_idle`) were excluded. A client without a retry policy
would have seen those as failures too. Also corrected: the 578 idle drops in `errors_longtimeouts` do NOT "vanish with the workaround"; they were unexplained at the time and are explained below
(the gateway recycles a connection after 1000 requests, `keepalive_request_limit`, `crates/ferrum-proxy/src/lib.rs:1665`).

### (e) Throughput/latency sweep (H1, 1 KiB, 200 keep-alive conns, 30 s steps, 3 repetitions, default timeouts); gateway on 2 cores

Offered rate was met within 0.1% at every step. CPU/request = gateway utime+stime over the step per OK request (approximate, includes warmup/connection setup).

| TLS | offered rps | achieved (median) | p50 ms | p99 ms median (min..max) | error rate (median) | gateway CPU us/req |
|---|---|---|---|---|---|---|
| off | 1000 | 999.7 | 1.10 | 2.25 (2.14..2.38) | 0.03% | 166 |
| off | 2000 | 1999.0 | 0.83 | 2.05 (1.97..2.05) | 0.05% | 128 |
| off | 4000 | 3997.2 | 0.81 | 2.04 (2.01..2.06) | 0.07% | 95 |
| off | 8000 | 7995.5 | 0.78 | 2.43 (2.05..2.69) | 0.05% | 66 |
| off | 12000 | 11994.4 | 0.71 | 2.03 (2.02..2.39) | 0.05% | 50 |
| on | 1000 | 998.9 | 1.17 | 2.68 (2.57..2.83) | 0.11% | 197 |
| on | 2000 | 1996.5 | 0.90 | 2.74 (2.45..2.77) | 0.18% | 143 |
| on | 4000 | 3992.4 | 0.86 | 3.35 (2.66..6.79) | 0.19% | 105 |
| on | 8000 | 7988.6 | 0.80 | 2.71 (2.45..8.31) | 0.14% | 70 |
| on | 12000 | 11985.5 | 0.74 | 4.74 (4.18..5.45) | 0.12% | 53 |

These sweep tables are PRE-FIX. Error rates in the TLS rows (0.11-0.19%, 4000 rps rep 1 0.25%) exceeded the 0.1% target and, at default config, the target was NOT met in those runs; the cause is bug 1 (the generator reconnects after the gateway closes at 10 s; TLS reconnects are
more often caught mid-request), and a post-fix re-measurement is below. With long timeouts (one run each, 20 s, `sweep_high`): TLS off 16k/24k/32k offered -> 16.0k/24.0k/32.0k achieved, p99 1.8/1.6/8.7 ms, 0 errors;
TLS on 16k/24k/32k -> 16.0k/24.0k/31.3k achieved, p99 3.2/45.7/3835 ms, 0 errors. **Saturation is NOT established by this probe (independent review, accepted).** All three TLS rows carry generator flags in
`sweep_high.json`: 16k has dispatch-lag p99 108 ms, 24k has 35 ms, and 32k has 3825 ms plus generator queue overflow (9,765 skipped). The harness's own rule
(above) says such a step is generator-limited and its latency must not be read as gateway latency, so the quoted TLS p99 values 3.2 / 45.7 / 3835 ms cannot be
separated from generator or TLS-reconnect stalls. In addition the dispatch-lag statistic covers all sends including the 5 s warmup (n=30000) while latency covers only the
post-warmup window (n=24992), so the flag is partly contaminated by connection ramp-up. What the probe does support: offered rates up to 24k (TLS) and 32k (plaintext) were
accepted with 0 errors; where the gateway's TLS limit is on 2 cores was not measured. The plaintext 32k p99 (8.7 ms) is likewise not attributable. One run each; a saturation study needs a stronger generator or more generator cores.

## Verdict per PRD target (all INDICATIVE, single host)

| PRD target | verdict | evidence / reason |
|---|---|---|
| 10k concurrent connections (MVP) | MET (indicative) | 10k held x3, 0 errors, 245 MiB RSS (round 4, timeout workaround); at default timeouts on the final round-5 binary: 10k, 20k, 50k held x3, 0 errors, 279-281 / 528-530 / 1294-1315 MiB peak RSS ("Round 5 final binary") |
| 100k concurrent connections (stretch, documented OS limits) | HELD 3 of 3, small n, shared host, NOT a demonstrated rate or a pass of the stretch target: at default gateway timeouts the integrated round-6 binary held 100k in 3 of 3 runs, 0 errors (round 5: 0 of 3); with `--long-timeouts` 1 of 1; see "Round 6 re-measurement on the integrated image" | round-6 re-measurement: 3 of 3 held at default timeouts, 2.56-2.57 GiB peak RSS, about 1.0 fd per client connection (F-040), generator stalls up to 1.9 s so latency is not interpreted; earlier history: with raised timeouts held 3 of 3 in round 4 and again in review; at default timeouts before round 6 held in 2 of 12 runs, cause found in round 6 (gateway-to-upstream connect churn, F-041); a dedicated-host repetition is still pending |
| Idle RSS <= 50 MiB, minimal config | MET | 22.4 MiB (26.2 MiB with 1000 routes) |
| Config apply p99 <= 1 s, 1k routes | MET | max 32 ms over 90 applies per mode; excludes distribution |
| Gateway-caused errors < 0.1% | PRE-FIX: NOT MET at default config in the TLS sweep (0.11-0.25%), 0.012% in the 300 s plain run. POST-FIX (F-031): MET (indicative) | post-fix re-measurement: 0 lost requests of 600,779 in each of 3 x 300 s runs at default timeouts, and 0 errors in all 10 sweep steps (TLS off/on); see "Re-measurement after F-031". Final round-5 binary: 0 errors in 590,000 requests (300 s) and in all 42 sweep runs (7 rates x TLS off/on x 3, 60 s windows); see "Round 5 final binary". Idle recycling at 1000 requests/connection is gateway behaviour, not counted as an error, and is reported separately |
| p99 <= 1.10x NGINX, throughput >= 0.90x, CPU/req <= 1.10x NGINX | NOT MEASURABLE HERE | no identically configured NGINX proxy run was done (NGINX only as upstream); absolute numbers above only |
| 72h soak, no monotonic memory growth | NOT MEASURABLE HERE | not run in this task; RSS retention after repeated applies (58-78 MiB) needs a long run to classify |
| Dedicated Linux hosts, matched CPU | NOT MEASURABLE HERE | laptop + VM, generator, gateway and upstream share the machine |

## Re-measurement after F-031 (indicative, single host)

Binary: the `ferrum-gateway:dev` image (id `sha256:06f7f1c02286201926df7d54697580e06a599f6542adb272743a5756372ae787`, built 2026-12-05 21:15 +07 from the tree containing the F-031 fix in
`crates/ferrum-proxy/src/transport.rs`; `tests/linux/run.sh scale up` printed `source commit NOT implied`), binary sha256 `b64943c433d44301c756b9d909a2aa30dfc48097544d92b62d6f737a03f90a2a`,
base commit `6fe9a74`. Same host, VM, CPU split and generator as above; DEFAULT gateway timeouts (no workaround). Raw: `docs/benchmarks/results/local-scale-postfix/`.

```
SCALE_BINARY_IMAGE=ferrum-gateway:dev tests/linux/run.sh scale up
tests/linux/run.sh scale run errors --err-rate 2000 --err-duration 300     # x3: errors1..3
tests/linux/run.sh scale run sweep                                         # sweep1 (1 run, 30 s steps)
tests/linux/run.sh scale clean
```

| run | requests sent | lost / errors | error rate | gateway 5xx delta | p50 / p99 ms (through gateway) | upstream-direct baseline p99 | generator lag p99 | idle recycles (`conn_dropped_idle`) |
|---|---|---|---|---|---|---|---|---|
| errors1 | 600,779 | 0 | 0 | 0 | 0.85 / 2.06 | 1.70 | 1.49 | 579 |
| errors2 | 600,779 | 0 | 0 | 0 | 0.89 / 1.90 | 1.49 | 1.20 | 580 |
| errors3 | 600,778 | 0 | 0 | 0 | 0.89 / 2.00 | 1.68 | 1.22 | 578 |

Compared with the pre-fix runs (62-79 lost requests and about 5.9k idle closes per run), the mid-request losses are gone and the idle closes fell from about 5.9k to about 579 per run.
The remaining ~579 per run (and 200 per 30 s step at 8k/12k rps) are explained: the gateway closes a client connection after 1000 requests (`keepalive_request_limit = Some(1_000)`,
`crates/ferrum-proxy/src/lib.rs:1665`); 600,000 requests / 1000 is about 600, and a 30 s step at 8000 rps over 200 connections is 1200 requests per connection, i.e. one recycle per connection per step.
This is deliberate connection recycling, not an error; the generator reconnects and no request is lost. It also accounts for the 578 drops seen in the pre-fix `errors_longtimeouts` run.

Sweep (1 run per step, 30 s, 5 s warmup, 200 connections, 2 gateway cores): offered rate achieved within 0.1% and 0 errors at every step.

| TLS | offered rps | achieved rps | errors | p50 ms | p99 ms | gen. lag p99 ms | gateway CPU us/req |
|---|---|---|---|---|---|---|---|
| off | 1000 | 1000.0 | 0 | 1.11 | 2.02 | 1.25 | 183 |
| off | 2000 | 1999.9 | 0 | 0.90 | 1.89 | 1.26 | 151 |
| off | 4000 | 3999.9 | 0 | 0.81 | 2.11 | 1.52 | 98 |
| off | 8000 | 7999.8 | 0 | 0.73 | 1.95 | 1.50 | 70 |
| off | 12000 | 11999.9 | 0 | 0.66 | 1.93 | 1.49 | 50 |
| on | 1000 | 1000.0 | 0 | 1.23 | 2.24 | 1.75 | 215 |
| on | 2000 | 1999.9 | 0 | 0.90 | 2.24 | 1.54 | 158 |
| on | 4000 | 4000.0 | 0 | 0.86 | 2.04 | 1.50 | 111 |
| on | 8000 | 7999.7 | 0 | 0.80 | 2.23 | 1.59 | 73 |
| on | 12000 | 11999.6 | 0 | 0.75 | 2.18 | 1.60 | 54 |

Limits: the sweep is a single repetition (the pre-fix sweep had 3), the same generator floor applies to every latency value (see "Reading the latency columns"), and the connection-count levels
(10k-100k) were re-run after the fix at default timeouts: see "Review: 100k connections at default timeouts" (10k, 20k, 50k held; 100k did not hold reliably). The tables in (a) are the earlier workaround runs.
Still single-host, laptop-plus-VM, no NGINX comparison.

## Product bugs found

1. **Keep-alive connections are closed at `FERRUM_HEADER_TIMEOUT_MS` after accept regardless of traffic (confirmed on the HEAD release build).**
   Repro inside the gateway container with `FERRUM_HEADER_TIMEOUT_MS=3000 FERRUM_KEEPALIVE_TIMEOUT_MS=20000`: after one request the connection
   is closed by the gateway at 3.18 s; a connection sending a request every 0.4 s dies at about 3.1 s. `header_timeouts_total` increments.
   Cause (evidence, not a full proof): `RequestContext.conn` is built in `crates/ferrum-proxy/src/lib.rs:628-634` from
   `session.client_addr()` then `Registry::get`. The same `client_addr()` is `None` on the real data path: a route with
   `rateLimit.key = clientIp` shares ONE bucket across two different source IPs (6 requests from one container exhausted it, the next request from another container got 429 immediately).
   So `begin_request` (`crates/ferrum-proxy/src/budget.rs:213`) is never called, `seen_request` stays false, and `monitor` (`budget.rs:253-272`) kills the connection once its age
   reaches the header window. Likely root: `crates/ferrum-proxy/src/transport.rs:161` builds `TcpStream::from(tcp)`, and Pingora's `From<TcpStream> for Stream` (pingora-core 0.9.1 `protocols/l4/stream.rs:645-660`) leaves
   `socket_digest: None`; Pingora's own listener sets it (`l4/listener.rs:97,114`), this custom accept loop does not.
   Proposed fix: after line 161 call `stream.set_socket_digest(SocketDigest::from_raw_fd(fd))` with its `peer_addr` cell set to `peer` (digest.rs:86-98), before the TLS handshake,
   and/or store the peer address in the request path from `ConnState` rather than a registry lookup by peer. Add a test: keep-alive connection with `FERRUM_HEADER_TIMEOUT_MS=200` stays open across requests spaced 100 ms for 1 s,
   and a two-client `clientIp` rate limit test. Side effect to fix at the same time: `clientIp` rate limiting, per-IP policy and anything else using `client_addr()` is silently degraded to one shared bucket.
   Outcome: confirmed. The proposed fix was applied (F-031) and the keep-alive defect disappeared in the re-measurement above; regression tests are named in the status section below.
2. Descriptor exhaustion reached clients as HTTP 400 (`error_class: client`), not 502/503 (dry run observation, not re-verified at HEAD).
   **Re-investigated (F-034), see "Descriptor exhaustion (F-034)" below: the 400 could not be reproduced at HEAD; the real defects found are different.**
3. `admin.persistenceDir` state overrides the config file on restart (harness wipes it).

Harness bugs fixed in this run: the gateway pid lookup picked an unreaped zombie of an earlier gateway (all RSS/fd/CPU samples were 0 in the first conns attempt, discarded);
now zombies are skipped. `--long-timeouts` option added for errors/sweep.

### Status of bug 1 (fixed after these measurements)

Fixed in `crates/ferrum-proxy/src/transport.rs` (the accept loop now sets the Pingora socket digest with the accepted peer, as Pingora's own listener does), tracked as F-031.
Regression tests: Rust `transport::tests::f031_plain_accept_records_peer_in_socket_digest` and `f031_tls_accept_records_peer_in_socket_digest` (`crates/ferrum-proxy/src/transport.rs`, run in `cargo test`; both fail with `None` instead of the client address when the `set_socket_digest` call is removed, verified), plus `f031_keepalive_survives_header_budget` and `f031_client_ip_is_per_connection` in `tests/security/security_suite.py` (the first fails on the old code at ~0.9 s with a 700 ms header budget;
the second needs a second loopback address and runs on Linux only). The error and sweep numbers were re-measured after the fix (section above); the conns levels were not (they still carry the workaround). Items 2 and 3 above remain observations (not changed). The controller 256Mi OOM is addressed by raising the chart default (`limits: 1Gi`, requests 128Mi); the controller's
memory growth at 5k+ routes itself is not profiled or reduced.

## Descriptor exhaustion (F-034) and where the fds go

Method: native linux/arm64 container (`tests/linux/run.sh exec arm64 ...`), gateway debug build, `RLIMIT_NOFILE` set low in
the child before exec (`tests/security/fd_exhaustion_smoke.py`), 4x more client connections than descriptors, python
upstream with 150 ms latency so upstream connections cannot be reused. Single host, indicative.

- **HTTP 400: not reproduced.** Across about a dozen runs at nofile 48 to 300 (plus the container default under a 400-connection burst) no 400 was
  returned. Code reading agrees: the only status-400 mapping for a Pingora error is `fail_to_proxy`
  `(_, ErrorSource::Downstream) => 400` in `crates/ferrum-proxy/src/lib.rs`, and a failed upstream connect is forced to
  `ErrorSource::Upstream` by Pingora (`pingora-proxy-0.9.1/src/lib.rs:480-482`: `e.as_up()`, then `into_up()` on the result of `fail_to_connect`), so a
  connect-time EMFILE can never take the 400 branch. What clients actually saw before the fix: a refused connect surfaced as **502 with
  `error_class: upstream`**, and accept/dup failures as silent closes or resets. The 400 of the round-4 dry run is unexplained (it may have come from
  the generator's own fd or port exhaustion, or a path not exercised here) and is not claimed fixed. A candidate explanation found in review: the failed 100k runs below contain
  gateway access-log lines with `status 400`, `error_class client` (conns1 and conns2 `gateway_log_tail`) while the generator never read a 400 (`error_status` is empty in every
  result), i.e. the 400 appears in the gateway's own log for requests whose client had already gone. A dry-run observation read from that log, not from a client, would look
  exactly like the round-4 report.
  **Resolved in lead verification as F-035 (reproduced, fixed, regression-tested).** Ferrum's `fail_to_proxy` mapped every downstream-source error to 400 and wrote it, unlike
  Pingora's default handler, which answers nothing for `ConnectionClosed`/`ReadError`/`WriteError` ("conn already dead"). A client that hangs up while the upstream is still
  answering makes Pingora's idle probe return `ConnectionClosed`; the 400 went into the half-closed socket, so `session.response_written()` was 400 and the access log and
  `requests_total` counted a client error nobody received. Reproduced on loopback before the fix: `tests/integration/failure_smoke.py` `check_client_abort` sends a held request,
  closes the client, and sees `requests_total{route="regular",method_class="read",status_class="4xx"} 1`. Fix: `failure_status()` in `crates/ferrum-proxy/src/lib.rs` returns 0 for
  those three downstream error types (no response, `status_class="none"`, `error_class=cancelled`); genuine downstream protocol errors still get 400. Tests:
  `f035_dead_client_connection_gets_no_status` (unit) and `check_client_abort` (end to end); both fail with the 400 arm restored. This explains the round-4 observation as a
  logging artefact of abandoned requests; it was not re-run under fd exhaustion itself.
- **Real defect 1 (fixed): EMFILE while connecting was charged to the endpoint.** `fail_to_connect` called
  `record_connection_failure` (passive health ejection) and `report_outcome` gave the circuit breaker a `Failure` for any `Upstream`-sourced error, so a
  process-wide descriptor shortage opened the breaker (pre-fix repro: 2 local failures, then every request answered 503 "circuit open" for the whole
  open duration) and could eject a healthy endpoint. Now `is_local_resource_error` (Pingora `InternalError`, which it uses for a failed `socket()`/`bind()`,
  or an OS error ENOMEM/ENFILE/EMFILE/ENOBUFS anywhere in the cause chain) sets `local_fault` on the request: **503**, `error_class: internal`, breaker
  neutral, no health charge, no retry, counted in the new `upstream_local_errors_total`.
- **Real defect 2 (fixed): accept pressure was invisible.** `accept()` errors slept a flat 50 ms with no metric, and a `dup()` failure for the connection
  killer dropped the socket silently. Now accept errors back off 5 ms doubling to 250 ms (reset on success) and both cases increment
  `accept_errors_total`; connections already accepted keep being served (the survivor check in the test).
- Regression tests: Rust `tests::f034_local_resource_exhaustion_is_not_an_endpoint_fault` (`crates/ferrum-proxy/src/lib.rs`);
  `tests/security/fd_exhaustion_smoke.py` (new; also run by `tests/linux/run.sh gate`): 384 clients at nofile 96, asserts no 400, no 502, local
  failures are 503 and counted, an idle keep-alive connection is still served, and a fresh request after the pressure is 200 with a 2-failure
  breaker. It fails on the HEAD code (502 present, breaker open) and passes after the fix on Linux arm64 (5 runs) and macOS (3 runs). Typical outcome:
  `{503: 10, 200: 21, closed: ~15, TimeoutError: ~340}`, `accept_errors_total` ~220, `upstream_local_errors_total` ~65 (the counter exceeds the
  503s the clients read because connections accepted late are answered after their client gave up).

### Gateway fds per client connection and the upstream pool (measured: 400 client connections, Linux arm64, RELEASE binary of the integrated image)

Reproduce (script `tests/scale/fd_pairing.py`, raw `results/local-scale-r5/fd_pairing.json`, binary sha256 `1504d682205b...e352` = `ferrum-gateway:dev`, run inside the `ferrum-scale:local` container with `nofile=1048576`):

```
tests/linux/run.sh scale up        # with SCALE_BINARY_IMAGE=ferrum-gateway:dev
docker run --rm --user 0 --platform linux/arm64 --ulimit nofile=1048576:1048576 -v ferrum-scale-bin:/opt/ferrum:ro -v "$PWD/tests/scale:/s:ro" \
  --entrypoint python3 ferrum-scale:local /s/fd_pairing.py /opt/ferrum/ferrum --clients 400 --settle 15
```

| step | result (this run) |
|---|---|
| baseline, after one warm-up request | 27 fds (includes the one idle pooled upstream connection that request left) |
| 400 idle client connections, no request | 827 fds: +800 = **2.00 per client connection** |
| one request on each, then 3 more sequential rounds (1600 requests, all 200) | **0 further upstream connections opened** (the warm-up connection was reused), 827 fds |
| 400 concurrent requests, 0.3 s upstream (all 200) | 399 upstream connections opened, peak 1226 fds |
| clients closed, then +15 s and +30 s idle | 154 fds both times = 26 + **128 idle pooled upstream connections**, unchanged |

These numbers replace the first, ad hoc table of lane P (31 / 831 / 1 opened / 330 opened / 158 / 127, debug build, no committed script or raw file); the shape is the same. An early version of the script showed what
not to do: with the nofile limit left at 1024 the burst hit EMFILE (peak 1023 fds, 68 of 400 requests failed, which is F-034 behaviour); with an upstream that wrote headers and body in two
writes, Nagle plus delayed ACK added about 40 ms per request and the idle client connections outlived the gateway's 10 s header timeout. The committed script avoids both.

Findings:

1. **The "2 fds per client connection" of round 4 is not upstream pairing.** It was the connection killer: `crates/ferrum-proxy/src/transport.rs`
   kept a `try_clone()` (dup) of every accepted socket so a deadline could close it under a stalled peer. Every client connection cost two
   descriptors from accept, before any request. **Fixed in round 6 (F-040), see the next subsection: 1.00 per connection.** The table above is the round-5 measurement of the old
   mechanism and is kept as the "before".
2. **Upstream connections are shared across client connections.** The pool key is the peer (address, TLS settings), not the client:
   1600 sequential requests spread over 400 client connections used one upstream connection (the warm-up one). Concurrency opens connections one-for-one with
   in-flight requests (399 for a 400-request burst in the committed run, 330 in the first ad hoc run).
3. **Pool bound (Pingora 0.9.1; round 5 measurement, default raised in round 6 to 1024 per listener via `FERRUM_UPSTREAM_POOL_SIZE`, see F-041):** one global LRU of idle connections per connector, size `upstream_keepalive_pool_size` (Pingora default 128) x `threads`
   (default 1) = 128 (`pingora-core-0.9.1/src/connectors/mod.rs:143-145`, `:184-206`; `pingora-pool-0.9.1/src/connection.rs:195-203`). Each listener has its
   own `HttpProxy` and so its own connector and pool (`pingora-proxy-0.9.1/src/lib.rs:222`); Ferrum sets neither `upstream_keepalive_pool_size` nor
   `threads` (`ServerConf` in `crates/ferrum-proxy/src/lib.rs`). Measured 128 idle after a burst (127 in the first, ad hoc run). Idle connections have **no gateway-side idle
   timeout** (`peer.options.idle_timeout` is `None`, so an idle connection waits for reuse, LRU eviction or the upstream closing it; the nginx fixture
   closes after its `keepalive_timeout` of 3600 s). **In-use** upstream connections have no per-upstream or per-endpoint cap; the bound is the in-flight
   request count, `limits.maxInFlight` (default 10 000) and the tenant `maxInFlight`.
4. **No knob added.** Idle upstream descriptors are already bounded (128 per listener) and active ones by `maxInFlight`; a per-upstream connection cap would
   be a behaviour change (queueing or 503) that needs its own design, tests and ACCEPTANCE entry. Documented instead. Not investigated: HTTP/2 upstreams
   (pool shape differs) and TLS-upstream pool keys.

### Round 6: one descriptor per client connection (F-040)

Mechanism chosen: a killable stream wrapper (`crates/ferrum-proxy/src/killable.rs`) installed by the accept loop between Pingora's L4 `Stream` and the TLS layer. It shares a kill flag and two
wakers (read, write) with the connection's `ConnState`. `kill()` sets the flag and wakes both; every pending and every later `poll_read`/`poll_write`/`poll_flush`/`poll_shutdown` then fails with
`ConnectionAborted`, the session ends and drops its stream, and that closes the single socket. All Pingora `IO` traits are delegated to the wrapped stream (`GetSocketDigest` keeps the F-031 peer address,
timing/proxy digests, `Ssl`, `Peek`, `Shutdown`, `UniqueID`). The fast path costs one atomic load per poll; the waker is registered only when the inner poll returns `Pending`, with a re-check of the flag after
registration so a kill that races a registration is not lost.

Alternatives compared:

| alternative | verdict |
|---|---|
| keep the `dup()` (before) | 2 fds per connection; 100k connections need about 200k descriptors |
| `libc::shutdown(raw_fd)` or `SockRef` over a stored raw fd | needs `unsafe` (`BorrowedFd::borrow_raw`) and races fd reuse after the session closes the socket; `unsafe` is forbidden in product crates |
| share the socket in an `Arc` and do I/O through `&TcpStream` (`try_read`/`try_write`) | single fd and a real `shutdown(2)`, but it replaces Pingora's L4 `Stream` (buffering, digests, timing, rx timestamps) and every IO trait would be reimplemented from scratch; larger blast radius for the same effect |
| **killable wrapper below TLS (chosen)** | safe code, one fd, delegates every Pingora trait, works for plain, TLS and H2 because the failure surfaces at the I/O layer under any protocol |

Semantic difference, stated honestly: the old `shutdown(Both)` sent a FIN at the moment of the kill even if the session task was not polling the socket; the wrapper closes the socket when the session next observes the
failure (immediately for any pending I/O, which includes the downstream idle/read probe Pingora runs while it waits for an upstream response, and the H2 connection driver). A task stuck outside I/O would hold the
socket until it returns; the old code would have FIN-ed the client but not freed the task either.

Tests (names carry the defect id; `cargo test -p ferrum-proxy --all-features`): `f040_one_descriptor_per_client_connection` (200 connections, counts `/dev/fd` entries, client and server share the process so 2.0 = one
per side, the old killer made it 3.0; asserts < 2.5), `f040_kill_interrupts_blocked_read_plain|tls`, `f040_kill_interrupts_blocked_write_plain|tls`, `f040_kill_interrupts_blocked_h2c_preface_peek_plain` (the cleartext HTTP/2 preface peek bypasses `poll_read`; the kill switch races it), (a read that never gets data and a write to a peer that never
reads are failed within 2 s of `ConnState::kill()`, and are provably still blocked 300 ms before), `f040_header_timeout_still_closes_silent_connection_plain|tls` (header budget unchanged: the peer sees the close
within 2 s of a 150 ms budget and `header_timeouts_total` is 1); the existing budget tests (`monitor_closes_silent_connection`, `active_request_defers_idle_close_and_watchdog_kills_stall`) and both F-031 peer tests pass
unchanged in behaviour.

Re-measurement: same script and parameters as the table above (`docs/benchmarks/results/local-scale-r6/lane-a/fd_pairing.json`; binary `/opt/ferrum/ferrum` built from the round-6 working tree, sha256 `275ed57ce495...3755f7` (full value in the file), 400 clients,
`nofile=1048576`, native arm64 Linux, indicative, single host):

| step | round 5 (dup killer) | round 6 (F-040) |
|---|---|---|
| baseline after one warm-up request | 27 fds | 27 fds |
| 400 idle client connections | 827 fds, **2.00 per connection** | 427 fds, **1.00 per connection** (`fds_per_client` 1.0, delta 400) |
| 1600 sequential requests over them | 827 fds, 0 new upstream connections | 427 fds, 0 new upstream connections (all 1600 ok) |
| 400 concurrent requests (0.3 s upstream) | peak 1226 fds, 399 upstream connections | peak 826 fds, 399 upstream connections (all 400 ok) |
| clients closed, +15 s and +30 s | 154 fds (128 idle pooled upstream connections) | 154 fds (same) |

## Review: 100k connections at default timeouts (post-F-031, 2026-12-06)

INDICATIVE, one macOS laptop (M4) with a colima 6 vCPU VM, native arm64; gateway (2 cores), generator (2 cores) and upstream share it. Raw files:
`results/local-scale-r5/conns{1,2,3}/` (found untracked and undocumented at review; binary `6f7bf4c6eabd...`, a pre-integration build of the F-031 tree, run on 2026-12-05 17:07 UTC),
`results/local-scale-r5/errors{1,2,3}/` and `sweep1.log`, and `results/local-scale-r5/followup/` (this review; binary `1504d682205b...` = the integrated `ferrum-gateway:dev`, see its README.txt for commands).

What the earlier untracked runs say, which the docs did not mention: `scale.py conns --levels 10000,20000,50000,100000 --rate 5000 --hold 60` at DEFAULT gateway timeouts (harness default `--touch-idle 10`) held 10k, 20k
and 50k with 0 errors in all 3 runs and did NOT hold 100k in any of the 3 (established 66,036 / 69,208 / 68,236 of 100,000, alive at the end 0, error rate 0.89 / 0.998 / 0.73; error kinds `touch_status_504`, `prime_status_504`, `timeout`, `conn_dropped_idle`;
generator dispatch-lag p99 0.2 to 6 s, `generator_queue_overflow`). `errors1-3` (2000 rps, 200 connections, 300 s, default timeouts, after F-031) were clean in all 3 runs: 589,998 ok, 0 errors, 508 deliberate idle recycles each.

Follow-up on the integrated binary (100k level; every row is one run, all files in `followup/`):

| gateway timeouts | `--touch-idle` | runs | held | what the failures look like |
|---|---|---|---|---|
| raised (`--long-timeouts`: header 120 s, keep-alive 300 s, handshake 30 s) | none | 3 | **3 of 3**, 100,000 alive, 0 errors, 2.54 GiB peak RSS, connect wall 25-35 s | |
| default | 10 s (the harness default) | 3 (one 100k-only, two full 10k..100k) | **0 of 3** (10k, 20k, 50k held in the two full runs) | 67-79k established, alive at end 0, error rate 0.98-1.0, `prime_status_504` and `touch_status_504`, connect wall 108 s, gateway 2 cores saturated (about 2000 jiffies per 10 s), generator dispatch-lag p99 up to 8 s |
| default | 20 s | 3 (one 100k-only, two full) | **1 of 3** | 74-79k alive of 100k, no connect failures, error kinds `conn_dropped_idle` (about 6k) and `touch_status_504` (about 5k) |
| default | 25 s | 3 (all 100k-only) | **1 of 3** | 87-91k alive, `conn_dropped_idle` 9-10k, no 504 |

Reading (a hypothesis, not a finding): with default timeouts the gateway closes a connection that was not visited within its 30 s keep-alive budget, by design. The generator keeps connections alive with
`--touch-idle`, but its toucher sweeps every `touch_idle / 4` seconds, so the worst idle time is 1.25 x `touch_idle` (31 s at 25 s, which exceeds 30 s): that explains the `conn_dropped_idle` failures at 25 s (no 504s there) as a
HARNESS limit. It does NOT explain 20 s (worst idle 25 s, still under 30 s): there the drops come with `touch_status_504`, so the toucher was probably late or the gateway slow under the touch load; undetermined. At 10 s the touches (about 10k per second on top of 5000 rps rotation) push the 2-core gateway to saturation during the connection ramp; the ramp then takes 108 s instead of 25 s, connections idle out, and every
connection is lost. Whether that is simply overload of a shared 2-core host or a gateway weakness (graceful degradation at 100k connections under overload: the run ends with 0 of 100,000 connections alive) was NOT determined; there was no CPU profile. One more observation: a third full-sequence run crashed
before starting (`listener ferrum-l3 at 0.0.0.0:8084: Address already in use`, the previous gateway was still releasing the port), a harness start-up race, not counted above.

Consequences recorded in the verdict table: the 100k stretch target is MET only with the workaround and was NOT demonstrated at default timeouts; no claim is made that the gateway holds 100k connections at default configuration. `--touch-idle` was left at its
default (10 s) because no value was shown to be reliable; use `--long-timeouts` for the 100k level and read `conn_dropped_idle` before calling a level failed.

## Round 5 final binary (lead verification, 2026-12-06)

INDICATIVE, same host and CPU split as above (gateway cpus 2,3; generator 0,1; upstream 4,5; colima 6 vCPU VM on an Apple M4 laptop, native arm64). Binary: `/usr/local/bin/ferrum` of the final
`ferrum-gateway:dev` image (round-5 tree plus F-035), sha256 `73d6ceaea3247b8b8d6e9d9d546d3dc61624aa75ddc7a13a7381e0a66c287253`, copied into the scale volume with
`SCALE_BINARY_IMAGE=ferrum-gateway:dev tests/linux/run.sh scale up`. Default gateway timeouts in every run. The host ran nothing else (k3d idle). Raw: `results/local-scale-r5/final/`.

```sh
tests/linux/run.sh scale run sweep --rates 1000,2000,4000,8000,12000,16000,24000 --warmup 10 --duration 60 --reps 3 --conns 200 --tls both --out $R/sweep
tests/linux/run.sh scale run conns --levels 10000,20000,50000 --rate 5000 --hold 60 --out $R/conns{1,2,3}
tests/linux/run.sh scale run errors --err-rate 2000 --err-duration 300 --out $R/errors1
```

Sweep (H1 keep-alive, 1 KiB, 200 connections, 10 s warmup, 60 s measured window, 3 repetitions; NOT the tdd16 timing). Errors: 0 in every one of the 42 runs. Median of 3 (min..max).
Latency is measured from the intended send time, so every value includes the generator floor (generator lag column); flagged rows are generator-limited and their latency must not be read as gateway latency.

| TLS | offered rps | achieved (median) | p50 ms | p99 ms | generator lag p99 ms | gateway CPU us/req | generator flags |
|---|---|---|---|---|---|---|---|
| off | 1000 | 1000.0 | 0.95 | 2.06 (1.84..2.85) | 1.33 | 109 | - |
| off | 2000 | 2000.0 | 0.86 | 2.00 (1.98..2.05) | 1.53 | 138 | - |
| off | 4000 | 4000.0 | 0.83 | 2.10 (2.03..2.11) | 1.50 | 102 | - |
| off | 8000 | 7999.9 | 0.72 | 1.93 (1.90..1.96) | 1.49 | 66 | - |
| off | 12000 | 11999.9 | 0.64 | 2.00 (1.95..4.22) | 1.52 | 50 | - |
| off | 16000 | 16000.0 | 0.41 | 1.94 (1.84..2.59) | 1.51 | 44 | - |
| off | 24000 | 23999.9 | 0.17 | 2.65 (2.03..50.93) | 86.5 | 42 | dispatch lag p99 60-136 ms in all 3 |
| on | 1000 | 1000.0 | 1.19 | 2.33 (2.31..2.34) | 1.86 | 203 | - |
| on | 2000 | 2000.0 | 0.92 | 2.11 (2.07..2.19) | 1.48 | 160 | - |
| on | 4000 | 4000.0 | 0.87 | 2.23 (2.20..2.37) | 1.50 | 109 | - |
| on | 8000 | 7999.9 | 0.80 | 2.34 (2.32..2.48) | 1.61 | 73 | - |
| on | 12000 | 11999.9 | 0.76 | 5.37 (3.77..82.17) | 1.62 | 55 | dispatch lag p99 54 ms in 1 of 3 |
| on | 16000 | 16000.0 | 0.39 | 87.6 (61.6..121.7) | 47.8 | 53 | dispatch lag p99 43-99 ms in all 3 |
| on | 24000 | 24000.0 | 0.24 | 283 (162..434) | 273 | 47 | dispatch lag p99 144-420 ms in all 3 |

Reading: up to 16k rps without TLS and 8k rps with TLS, p99 stays at 1.9-2.6 ms against a generator floor of 1.3-1.9 ms, i.e. under about 1 ms above the floor. Above that the generator, not the
gateway, is the measured limit (flags), so no saturation point of the gateway is claimed. 0 errors at every rate.

Connections at default timeouts (fresh gateway per level, ramp 5000 conn/s, 60 s hold at 5000 rps, `--touch-idle 10`), 3 runs: 10k, 20k and 50k held in all 3 (100% established and alive, 0 errors, 0 generator
flags); peak RSS (VmHWM) 279-281 MiB, 528-530 MiB, 1294-1315 MiB; gateway fds 20,145-20,151, 40,150-40,156, 100,274-103,413; request p99 2.05-3.10 ms. The 100k level was not repeated here (see the review section:
not held at default timeouts, held with `--long-timeouts`).

Errors (2000 rps, 200 connections, 300 s, default timeouts, healthy nginx): 590,000 ok, 0 errors (client-observed rate 0.0, target < 0.1%), gateway 4xx/5xx metric deltas 0/0, 558 deliberate idle recycles
(`conn_dropped_idle`, the keep-alive request limit of 1000), gateway RSS 25.3 MiB before and 32.2-33.1 MiB during the run.

## Round 6: why 100k connections collapsed at default timeouts (2026-12-06)

INDICATIVE, same host and CPU split as above, native arm64. Unlike the quiet-host numbers of the earlier rounds **these runs shared the macOS host with three other lanes** (cargo builds, a k3d cluster at up to 100% of a
vCPU, host load average 4-8 during the runs), which is visible in the data (generator event-loop stalls of up to 4.2 s, see below). They answer "what breaks and why"; they are not capacity numbers, and the authoritative
re-run belongs on a quiet host. Raw files, one directory per run: `docs/benchmarks/results/local-scale-r6/lane-a/` (`SUMMARY.tsv` has one row per run, `README.txt` the commands and the binary key).

### Facts

1. **A CPU profile of the failing run shows the kernel's outbound `connect()` search, not Ferrum code.** `perf record -F 199 -g` (privileged throwaway container sharing the gateway's pid namespace, no product dependency)
   during the hold phase of a failing 100k run (`profile100k-hold/perf-*.txt`; pool 128, which was the default then): 86.5% of samples in the kernel, 11.8% in the `ferrum` binary; `__inet_check_established` 31.5%,
   `__inet_hash_connect` 12.3%, `tcp_twsk_unique` 4.5%, `inet_ehashfn` 4.1% (the ephemeral-port search for `connect()` walking hash chains full of TIME_WAIT sockets), all four listener threads about equally loaded
   (23-29%). The call stacks lead from `connect()` through Pingora's `inner_connect_with` into the gateway-to-upstream connection path. In the same run nginx saw up to 16,731 established connections from the gateway (`probe.txt`), against about 500 in a healthy one, and the earlier
   `base100k` run's `ss -s` samples (same configuration) show 14k-46k gateway-side TIME_WAIT sockets.
2. **Why the gateway creates TIME_WAIT sockets:** Pingora keeps at most 128 idle upstream connections per listener. A burst of concurrent requests wider than that opens one upstream connection per request and then closes the surplus; the
   side that closes first keeps the TIME_WAIT entry, which is the gateway, and 100k clients over 4 listeners to one upstream address share about 64k ephemeral ports. With a pool of 128 the gateway-side TIME_WAIT count reached 23k-28k in two runs (`ab-pool128-run2`, held anyway; `ab-pool128-run3`, failed). With 1024 the runs that held show 1 to 12.9k (mostly below 1.2k, see `gw_timewait_max` in SUMMARY.tsv); the failing
   1024 runs show 13k-65k (`t25-run3`: 65,536, the whole port range), so at 1024 a high TIME_WAIT count is a symptom of the in-flight surge in Fact 4 rather than its only cause.
3. **Removing the TIME_WAIT cost removes that failure:** `net.ipv4.tcp_tw_reuse=1` on the gateway container (`exp-twreuse`, 1 run) and an upstream pool of 2048 (`exp-pool2048`, 1 run, TIME_WAIT 1) both held 100,000 of
   100,000 connections with 0 errors at default gateway timeouts, where the same configuration with pool 128 and tw_reuse 2 (kernel default) had failed in all 3 runs of this lane on the same build (`base100k`, `profile100k`,
   `profile100k-hold`; `base100k` with the old toucher). Two single runs are an existence proof, not a rate.
4. **A second, different failure remains visible at pool 1024:** a profile of a failing run with the 1024 pool (`profile-pool1024/perf-*.txt`, binary `a0cdd442703c`) has no kernel hotspot (50.6% `ferrum`, 43.5% kernel; the
   top symbols are tokio task wake/drop at 3.4% and 2.1%, `__nf_conntrack_find_get` 3.2%, copy_to_user 3.0%) and nginx still saw 22k established gateway connections: requests were in flight faster than the two gateway cores
   (plus softirq) completed them, each one holding or opening an upstream connection. That run lost all connections (alive at end 1 of 100,000).
5. **Harness limits (fixed, measured):** the former toucher swept every `touch_idle/4` seconds, so the worst idle time was 1.25 x `touch_idle` and touches came in bursts; at the former default of 10 s it also doubled the request
   load at 100k connections (rotation at 5000 rps already visits each connection every 20 s, the extra touches were about 5000 rps on top). 100k connections at a 30 s keep-alive need at least 3.3k requests per second of
   keep-alive traffic by construction. New toucher: per-connection deadlines, `touch_gap_max_s` 15.16 / 18.31 / 18.08 s in the three final runs at `--touch-idle 15` (the excess over 15 s coincides with generator stalls of
   0.16-3.1 s), 25.08-29.2 s at `--touch-idle 25` (limit 30 s: a 4.2 s stall in `t25-run2` pushed a connection to 29.2 s).
6. **The generator stalls:** the new event-loop stall monitor (a 10 ms timer; overshoot over 50 ms counted) recorded 17-231 stalls per run with maxima of 0.16 s in a quiet run and 3-4.2 s in disturbed ones, with generator CPU
   utilisation of only 0.25-0.47 of its two cores. Whether Python's cyclic GC over 100k transports contributed is NOT isolated (the generator now does `gc.collect(); gc.freeze()` after the ramp, so a generation-2 pass cannot
   walk the connection set, but no run without it was compared); the correlation with host load is suggestive, not proven.

### What changed in the gateway and the harness

- **F-041 upstream idle pool bound** (`crates/ferrum-proxy/src/budget.rs`, `lib.rs` `ServerConf`): new knob `FERRUM_UPSTREAM_POOL_SIZE` (1..65535), default raised from Pingora's 128 to **1024 per listener**. Cost: up to 1024 idle upstream
  descriptors per listener (4096 for the 4-listener 100k setup; measured 400 idle upstream connections after a 400-request burst, `fd_pairing.json`). Test `f041_upstream_pool_size_default_and_bounds`. Idle pooled
  connections still have no gateway-side idle timeout (round 5 finding 3, unchanged).
- **F-042 redundant per-request watchdog** (`lib.rs`, request filter): every request armed a default-deadline watchdog task on entry and, after routing, replaced it with the route deadline, spawning and aborting a second timer task per
  request even when the route keeps the default timeout (identical deadline). Now the entry watchdog stays unless the route timeout differs (`route_deadline_differs`, test `f042_default_route_timeout_keeps_the_entry_watchdog`). The
  profile attributes about 5% of gateway CPU to tokio task wake/drop; how much of that was this spawn is NOT measured.
- **Harness** (`tests/scale/loadgen.py`, `scale.py`): per-connection touch deadlines, default `--touch-idle` 15 s, touch gap and stall metrics, `gc.freeze()`, `--gw-env`, insertion-ordered idle set (O(1) removal).
- F-040 (previous section) is not the cause of the 100k collapse and is not claimed to be: fds were never the limit in these runs (`nofile` 1,048,576, 100k connections now cost about 100k descriptors plus upstream).

### Runs (100k level, default gateway timeouts, `--rate 5000 --hold 60`, one row per run; all numbers from `SUMMARY.tsv`)

| configuration (binary key in README.txt) | runs | held | notes |
|---|---|---|---|
| F-040 build, pool 128, old toucher, touch 10 | 1 (`base100k`) | 0 | 49,421 established, 0 alive, gateway at up to about 190 jiffies/s (2 cores = 200) |
| F-040 build, pool 128, new toucher, touch 10 | 2 (`profile100k`, `profile100k-hold`) + 1 tw_reuse | 0 of 2; tw_reuse=1: 1 of 1 | perf runs, see Facts 1 and 3 |
| pool 2048 (knob), touch 10 | 1 | 1 | gateway TIME_WAIT 1, 6.7k jiffies |
| pool 1024 default, touch 10 | 3 (+1 perf) | 0 of 4 | upstream connections 20k-34k in flight at the failure |
| pool 1024, touch 25, before F-042 | 3 | 1 of 3 | stalls up to 4.2 s, TIME_WAIT up to 65,536 in a failing run |
| touch 25, with F-042, pool 128 | 3 | 2 of 3 | the failing run: alive 15,525, stalls 231 / 4.2 s, TIME_WAIT 28k |
| touch 25, with F-042, pool 1024 | 3 | 3 of 3 | TIME_WAIT 0.5k-12.9k |
| **final binary `275ed57ce495`, harness defaults (touch 15, pool 1024)** | **3** | **3 of 3** | 100,000 alive, 0 errors, peak RSS 2551-2585 MiB, gateway 5.5-5.9k jiffies per run, upstream connections 900-4940, TIME_WAIT 1-3.6k |

Reading: the final configuration held 100k at default timeouts in 3 of 3 runs, while earlier configurations on the same host held in 2 of 9 runs at touch 10 (the two single-run experiments, tw_reuse and pool 2048) and 1 of 3 at touch 25 before F-042. The improvement cannot be attributed to a single change from
these data: the pool size, F-042, the slower touch cadence and the host load all changed between groups, and runs were not repeated enough for a rate. Treat "3 of 3 on a disturbed shared host" as encouraging, not as a pass
of the stretch target; the PRD verdict stayed "not demonstrated" until the integrated-image repetition in "Round 6 re-measurement on the integrated image" below (3 of 3 again, less disturbed host, still not a dedicated host). The remaining capacity question, why the same 10k requests per second cost about 100-180 us each
at 100k connections against 40-60 us at 200 connections (RSS about 26 KiB per connection, 2.55 GiB), is open: the profile shows a flat user/kernel mix with no dominant Ferrum function.

## Round 6 re-measurement on the integrated image (2026-12-06)

INDICATIVE, NON-AUTHORITATIVE: one macOS laptop (Apple M4, 10 cores, 24 GiB, macOS 15.3.1), colima Linux VM (6 vCPU), native arm64. Generator (cpus 0,1), gateway (cpus 2,3, so every gateway number is for 2 cores) and nginx 1.27-alpine upstream (cpus 4,5, 1 KiB body) share it. Not a dedicated host, no NGINX-relative claim.

**Binary under test:** `/usr/local/bin/ferrum` of image `ferrum-gateway:dev` (image id `sha256:bcd207b124010a956f03fb76de0f4f523256c6907aa60f71307f518cee94883d`, commit not implied), binary sha256 `6c520ccf28d0271483d7f83b085a9bd54178c4b4c4bacaa3d622b16739f2ca53` (read inside the gateway container and stored in every raw file's `binary_sha256`; it equals the integration round's image binary). This binary contains F-040 (one fd per client connection), F-041 (upstream idle pool 1024 per listener) and F-042 (no redundant watchdog task).

**Host state:** nothing else of ours ran (the k3d cluster `ferrum` was idle and untouched; no cargo builds). It was not a silent machine: at the start `uptime` load averages were 3.8-4.2 and `ps` showed macOS background work (`mediaanalysisd` about 65% of a core, Spotlight `mds_stores` about 42%, the colima VM process about 42%). Round 5 and the round 6 lane A runs had comparable or higher background load, so neither is a dedicated-host result. The generator-limitation flags below are the evidence of how much the host disturbed the 50k and 100k steps.

**Commands** (each under `diskguard.sh 12`; sequential driver, start/end times in `chain.log`; harness defaults left by lane A: `--touch-idle` 15 s, default gateway timeouts header 10 s / keep-alive 30 s / handshake 5 s unless noted):

```
SCALE_BINARY_IMAGE=ferrum-gateway:dev tests/linux/run.sh scale up
docker run --rm --user 0 --platform linux/arm64 --ulimit nofile=1048576:1048576 -v ferrum-scale-bin:/opt/ferrum:ro -v "$PWD/tests/scale:/s:ro" \
  --entrypoint python3 ferrum-scale:local /s/fd_pairing.py /opt/ferrum/ferrum --clients 400 --settle 15      # fd_pairing.json
tests/linux/run.sh scale run conns --levels 10000,20000,50000,100000 --rate 5000 --hold 60 --out docs/benchmarks/results/local-scale-r6/conns-default-run{1,2,3}
tests/linux/run.sh scale run conns --levels 100000 --rate 5000 --hold 60 --long-timeouts --out .../conns-longtimeouts-100k
tests/linux/run.sh scale run sweep --protocol tdd16 --rates 1000,4000,8000 --tls both --conns 200 --out .../sweep-tdd16
tests/linux/run.sh scale run errors --err-rate 2000 --err-duration 300 --out .../errors
tests/linux/run.sh scale clean
```

Raw files: `docs/benchmarks/results/local-scale-r6/` (`fd_pairing.json`, `conns-default-run{1,2,3}/conns.json`, `conns-longtimeouts-100k/conns.json`, `sweep-tdd16/sweep.json`, `errors/errors.json`, `*.log`, `chain.log`). The tables below are generated from those files.

### (a) Descriptors per client connection (400 clients, nofile 1048576)

| step | fds | note |
|---|---|---|
| idle gateway after one warm-up request | 27 | |
| 400 idle clients | 427 | **1.00 fds per client connection** (delta 400); round 5 was 2.00 |
| 1600 sequential requests | 427 | 1600 ok, 0 new upstream connections |
| 400 concurrent requests (upstream answers after 0.3 s) | peak 826 | 400 ok, 399 upstream connections opened |
| after closing all clients (+15 s / +30 s) | 426 / 426 | 400 idle pooled upstream connections (F-041 pool 1024; round 5 kept 128) |

Verdict: one descriptor per client connection is **confirmed** on the integrated binary (equal to lane A's pre-integration measurement, `docs/benchmarks/results/local-scale-r6/lane-a/fd_pairing.json`).

### (b) Concurrent connections at DEFAULT gateway timeouts (3 repetitions), 4000 conn/s ramp, 60 s hold at 5000 rps open-loop rotation, one listener port per 30000 connections

Held = at least 99% established and alive at the end. `peak RSS` is the gateway VmHWM, `peak fds` the largest sampled gateway fd count, `TW` the largest sampled gateway-side TIME_WAIT count, `jiffies` the gateway CPU ticks (1/100 s) over the whole level. Generator columns: event-loop stalls over 50 ms (count / longest), generator CPU utilisation of its 2 cores, dispatch-lag p99, longest gap between keep-alive touches of one connection (limit 30 s).

| run | level | held | established / alive | errors | peak RSS MiB | peak fds | TW | jiffies | latency p50 / p99 ms | stalls (n / max s) | gen util | lag p99 ms | touch gap max s | generator-limited? |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| default 1 | 10000 | yes | 10000 / 10000 | 0 | 281 | 10469 | 1 | 2887 | 0.808 / 2.135 | 0 / 0.00 | 0.145 | 1.513 | 0.0 | no |
| default 1 | 20000 | yes | 20000 / 20000 | 0 | 530 | 20231 | 439 | 2769 | 0.8 / 2.152 | 0 / 0.00 | 0.139 | 1.491 | 0.0 | no |
| default 1 | 50000 | yes | 50000 / 50000 | 0 | 1288 | 50867 | 201 | 3974 | 0.816 / 2.503 | 73 / 1.09 | 0.365 | 1.522 | 16.091 | yes: stalls up to 1.1 s, latency NOT interpreted |
| default 1 | 100000 | yes | 100000 / 100000 | 0 | 2569 | 102892 | 832 | 7447 | 0.932 / 77.945 | 221 / 1.79 | 0.566 | 3.107 | 16.691 | yes: stalls up to 1.8 s, latency NOT interpreted |
| default 2 | 10000 | yes | 10000 / 10000 | 0 | 278 | 10226 | 2847 | 2744 | 0.8 / 1.98 | 0 / 0.00 | 0.14 | 1.508 | 0.0 | no |
| default 2 | 20000 | yes | 20000 / 20000 | 0 | 530 | 20231 | 196 | 2905 | 0.797 / 1.996 | 0 / 0.00 | 0.145 | 1.49 | 0.0 | no |
| default 2 | 50000 | yes | 50000 / 50000 | 0 | 1288 | 51057 | 201 | 3596 | 0.802 / 1.953 | 82 / 0.95 | 0.361 | 1.525 | 15.839 | yes: stalls up to 1.0 s, latency NOT interpreted |
| default 2 | 100000 | yes | 100000 / 100000 | 0 | 2573 | 103459 | 1022 | 7256 | 0.859 / 49.079 | 223 / 1.86 | 0.564 | 2.148 | 16.482 | yes: stalls up to 1.9 s, latency NOT interpreted |
| default 3 | 10000 | yes | 10000 / 10000 | 0 | 279 | 10223 | 3414 | 2540 | 0.744 / 1.798 | 0 / 0.00 | 0.13 | 1.284 | 0.0 | no |
| default 3 | 20000 | yes | 20000 / 20000 | 0 | 530 | 20231 | 193 | 2845 | 0.755 / 1.825 | 0 / 0.00 | 0.142 | 1.298 | 0.0 | no |
| default 3 | 50000 | yes | 50000 / 50000 | 0 | 1289 | 50984 | 201 | 3674 | 0.769 / 2.052 | 83 / 0.82 | 0.357 | 1.322 | 15.766 | yes: stalls up to 0.8 s, latency NOT interpreted |
| default 3 | 100000 | yes | 100000 / 100000 | 0 | 2561 | 102251 | 949 | 6831 | 0.895 / 38.194 | 215 / 1.50 | 0.549 | 2.291 | 16.629 | yes: stalls up to 1.5 s, latency NOT interpreted |

100k level, same load but `--long-timeouts` (header 120 s, keep-alive 300 s, handshake 30 s; no keep-alive touches needed), one run, for comparison:

| run | level | held | established / alive | errors | peak RSS MiB | peak fds | TW | jiffies | latency p50 / p99 ms | stalls (n / max s) | gen util | lag p99 ms | touch gap max s | generator-limited? |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| long-timeouts | 100000 | yes | 100000 / 100000 | 0 | 2548 | 100622 | 2206 | 4395 | 0.848 / 3.186 | 83 / 2.11 | 0.48 | 1.528 | 0.0 | yes: stalls up to 2.1 s, latency NOT interpreted |

The `generator-limited?` column is this report's criterion, not a harness flag (`generator_flags` was empty in every run): yes when the generator's own event-loop stall monitor saw a stall of 0.5 s or more. Those steps are not interpreted beyond held/alive/errors/RSS/fds: the p99 values at 100k (38-78 ms, against 2 ms at 10k and 20k) coincide with generator stalls of 1.5-1.9 s and cannot be attributed to the gateway from these data. (Lead verification, below: the stalls follow the generator's TIME_WAIT carryover from the earlier levels; with a clean generator the 100k p99 was 3.5-12 ms.) The 100k keep-alive touch gap stayed below the 30 s keep-alive (max 16.7 s) in all three runs, so no connection was idle long enough for the gateway to be entitled to close it.

Observations (facts from the files): at default timeouts the gateway used 6.8-7.4k jiffies per 100k level against 4.4k with `--long-timeouts`; the difference is the keep-alive touch traffic the default 30 s keep-alive forces (`keepalive_touches` about 299k in 60 s, i.e. about 5k rps on top of the 5k rps rotation). Descriptors at 100k were 102.3-103.5k (about 1.0 per client connection plus upstream; round 4 had about 200.5k), RSS 2.56-2.57 GiB (about 26 KiB per connection, which includes the pooled upstream sockets). Why the pooled-upstream share is larger at default timeouts than with `--long-timeouts` (100.6k fds) is not investigated.

**100k collapse: gone in these runs.** Round 5 on the same host held 0 of 3 (and the review runs 2 of 12) at default timeouts; the integrated binary held 3 of 3 here, with 0 errors, and every step from 10k to 50k also held 3 of 3. By lane A's findings (section "Round 6: why 100k connections collapsed") the likely mechanism is the removed gateway-to-upstream connection churn (F-041 pool 1024 instead of 128: TIME_WAIT peaked at 1.0k at the 100k level here against 23k-65k in failing earlier runs) plus F-042 and the harness fix. These runs cannot attribute the improvement to one change, and 3 of 3 is not a rate; lane A's earlier 3 of 3 on a disturbed host and this 3 of 3 on a less disturbed one agree but are different binaries.

### (c) TDD section 16 timing subset: H1, 1 KiB body, 200 keep-alive connections, TLS off and on, 60 s warmup, 180 s measured window, 5 repetitions per step (`meets_tdd16_timing: true`), default gateway timeouts

Subset of the TDD section 16 matrix: offered rates 1000, 4000, 8000 rps only (the full list 1000-12000 was not run). Median over 5 repetitions, spread min..max. `cpu us/req` is gateway CPU time per ok request from `/proc` (approximate; it includes the idle baseline, so it falls with rate). Every step is `latency_floor_dominated: true` in the file: p99 minus generator dispatch-lag p99 is 0.44-0.62 ms, so the latency columns are close to the generator/VM floor and are indicative only.

| TLS | offered rps | achieved rps (median) | errors (5 reps) | requests ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | generator lag p99 ms | gateway cpu us/req | generator-limited? |
|---|---|---|---|---|---|---|---|---|---|---|
| off | 1000 | 1000.0 | 0 | 899990 | 1.122 | 1.779 | 2.211 (2.182..2.274) | 1.587 (1.545..1.598) | 189.1 (185.1..192.4) | no (flags 0, generator CPU <= 0.079) |
| off | 4000 | 4000.0 | 0 | 3599980 | 0.822 | 1.707 | 2.048 (2.002..2.094) | 1.48 (1.449..1.54) | 99.5 (98.3..99.9) | no (flags 0, generator CPU <= 0.142) |
| off | 8000 | 8000.0 | 0 | 7199973 | 0.734 | 1.644 | 1.966 (1.933..2.048) | 1.528 (1.433..1.538) | 66.1 (60.8..66.4) | no (flags 0, generator CPU <= 0.185) |
| on | 1000 | 1000.0 | 0 | 899990 | 1.215 | 1.927 | 2.433 (2.39..2.49) | 1.813 (1.709..1.83) | 212.8 (209.7..213.7) | no (flags 0, generator CPU <= 0.096) |
| on | 4000 | 4000.0 | 0 | 3599982 | 0.853 | 1.748 | 2.081 (2.035..2.115) | 1.488 (1.462..1.54) | 107.0 (106.6..110.1) | no (flags 0, generator CPU <= 0.181) |
| on | 8000 | 8000.0 | 0 | 7199986 | 0.785 | 1.85 | 2.192 (2.132..6.192) | 1.589 (1.356..1.596) | 71.2 (67.1..71.9) | no (flags 0, generator CPU <= 0.227) |

Totals: 23,399,901 ok requests over 30 steps, 0 errors, achieved equal to offered in every step up to 8000 rps. The one outlier is TLS on at 8000 rps, repetition 2, p99 6.192 ms (the other four repetitions 2.13-2.37 ms); not explained. Idle recycling of connections after 1000 requests (`dropped_while_open`, 1000/4000/9000 per step group) is gateway behaviour and is not counted as an error. The saturation point was not searched for (8000 rps used about 0.57 of the gateway's two cores).

### (d) Gateway-caused errors: 2000 rps, 200 connections, 300 s, default timeouts, healthy nginx upstream (1 run)

| requests ok via gateway | client-observed errors | error rate | target | gateway 5xx / 4xx delta | generator-limited? | latency p50 / p99 ms | idle recycles (not errors) |
|---|---|---|---|---|---|---|---|
| 590,000 | 0 | 0.0 | < 0.001 (0.1%) | 0 / 0 | no (stalls 0, CPU 0.103) | 0.876 / 2.149 | 574 |

`within_target: true`. A single 300 s run; with 0 errors in 590,000 requests the one-sided 95% upper bound on the error rate is about 5e-6 (rule of three), far below 0.1%, but only for this load shape on this host.

### Verdicts for this round (all INDICATIVE, single host)

| PRD / TDD target | verdict | basis |
|---|---|---|
| One fd per client connection (F-040) | MET (indicative) | 1.00 fds per client, 400 clients, Linux arm64 |
| 10k concurrent connections (MVP), default timeouts | MET (indicative) | 3 of 3 held, 0 errors, 278-281 MiB peak RSS; 20k and 50k also 3 of 3 |
| 100k concurrent connections (stretch), default timeouts | HELD 3 of 3, small n, NOT a demonstrated rate | 3 of 3 held, 0 errors, 2.56-2.57 GiB; the round-5 collapse (0 of 3) did not reproduce. Latency at 100k not interpreted (generator stalls up to 1.9 s). Needs a dedicated host and more repetitions before it is called a rate |
| Gateway-caused errors < 0.1% | MET (indicative) | 0 of 590,000 (300 s run) and 0 of 23,399,901 across the 30 sweep steps |
| TDD section 16 timing (60 s warmup, 180 s window, 5 reps) | MEASURED for 3 rates x TLS off/on at 200 connections; 2000 and 12000 rps and the other dimensions were measured in round 7 (section "Round 7: TDD section 16 timing runs on one host") | achieved = offered up to 8000 rps, p99 about 2.0-2.4 ms at the generator/VM floor |
| Idle RSS <= 50 MiB, config apply p99 <= 1 s | NOT MEASURED this round | earlier results stand (22.4 MiB; 32 ms max) |
| p99 / throughput / CPU per request vs NGINX | NOT MEASURED | no NGINX proxy run; NGINX only as upstream |
| 72h soak, dedicated hosts, amd64 | NOT MEASURED | not run |

Cleanup: `tests/linux/run.sh scale clean` removed the `ferrum-scale-*` containers, network, `ferrum-scale-bin` volume and `ferrum-scale:local` image; nothing else on the Docker daemon or the k3d cluster was touched.


## Round 6 lead verification on the final binary (2026-12-06)

INDICATIVE, NON-AUTHORITATIVE: same laptop, VM, CPU split and harness as the section above (generator cpus 0,1; gateway cpus 2,3; nginx cpus 4,5; default gateway timeouts; `--touch-idle` 15 s). Nothing else of ours ran (no cargo, k3d idle); host load averages 2.8-7.3 from macOS background work (`uptime` lines in `lead-cooldown/sockstat.log`).

**Binaries.** Two test-only source edits by the lead after the measurement above (the misplaced F-035 comment in `ferrum-proxy/src/lib.rs` tests, and a stronger `nfr_nofile_soft_limit_is_raised_to_hard_or_target` that lowers the soft limit first so the raise is exercised even when the runner inherits a high one; the old test passed with the raise removed on this host), then a `cargo fmt` of that test. Production code is identical to the measured `6c520ccf...`, but each image rebuild produced a different `ferrum` sha256, so the lead re-ran the checks on each: `8276da7e49618595b50b68cc2c6593f4430a104acd11fbe7a2fbacc0afa94f23` (before the fmt) and the final `ea6f16990ddecd9f404597508ff756b41d1a2d8b300a38f0872aee4f68bc551f` (committed source). Every raw file below carries its `binary_sha256`.

**Descriptors.** `fd_pairing.py --clients 400 --settle 15` on both binaries: 427 fds with 400 idle clients (baseline 27), **1.00 fds per client connection**; 1600 sequential requests open 0 upstream connections; 426 fds after close (400 idle pooled upstream). Raw: `docs/benchmarks/results/local-scale-r6/lead/fd_pairing.json`, `.../lead-final/fd_pairing.json`.

**100k connections at default timeouts** (`conns --levels 100000 --rate 5000 --hold 60`, one level per invocation). `gen TW at start` is the generator container's `/proc/net/sockstat` TIME_WAIT count (sampled only in the cooldown set; "fresh" = first run after `scale up`, "b2b" = started right after the previous 100k run, not sampled). `gw TW max` is the largest sampled gateway-side TIME_WAIT, `jiffies` the gateway CPU ticks over the level, `stalls` the generator event-loop stalls over 50 ms, `conn wall` the time until all connections were established.

| set (raw dir) | run | binary | gen TW at start | held | errors | peak VmHWM MiB | gw TW max | jiffies | p50 / p99 ms | stalls (n / max s) | gen CPU util | conn wall s | touch gap max s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `lead` | 1 | 8276da7e | fresh | yes | 0 | 2549 | 1 | 3839 | 0.757 / 3.473 | 10 / 0.13 | 0.173 | 25.1 | 15.1 |
| `lead` | 2 | 8276da7e | b2b | yes | 0 | 2569 | 814 | 5443 | 0.846 / 71.543 | 83 / 2.89 | 0.489 | 60.3 | 18.0 |
| `lead` | 3 | 8276da7e | b2b | yes | 0 | 2646 | 12699 | 8892 | 1.094 / 2554.572 | 74 / 5.05 | 0.524 | 58.7 | 21.3 |
| `lead-final` | 1 | ea6f1699 | fresh | yes | 0 | 2552 | 1 | 5145 | 0.877 / 12.046 | 12 / 0.17 | 0.204 | 25.2 | 15.2 |
| `lead-final` | 2 | ea6f1699 | b2b | yes | 0 | 2571 | 1360 | 6401 | 0.891 / 44.543 | 77 / 2.94 | 0.486 | 60.5 | 19.7 |
| `lead-final` | 3 | ea6f1699 | b2b | yes | 0 | 2571 | 4074 | 6540 | 0.884 / 68.481 | 68 / 3.15 | 0.467 | 59.2 | 20.0 |
| `lead-cooldown` | 1 | ea6f1699 | 0 | yes | 0 | 2551 | 1 | 5309 | 0.879 / 7.762 | 11 / 0.13 | 0.209 | 25.1 | 15.1 |
| `lead-cooldown` | 2 (after 90 s pause) | ea6f1699 | 0 | yes | 0 | 2549 | 1 | 4648 | 0.840 / 4.038 | 11 / 0.13 | 0.202 | 25.1 | 15.1 |
| `lead-cooldown` | 3 (after 90 s pause) | ea6f1699 | 0 | yes | 0 | 2549 | 1 | 4851 | 0.854 / 5.753 | 10 / 0.14 | 0.204 | 25.1 | 15.1 |
| `lead-cooldown` | 4 (control, no pause) | ea6f1699 | 65536 | yes | 0 | 2576 | 644 | 6150 | 0.908 / 49.673 | 72 / 2.84 | 0.494 | 58.9 | 17.8 |

Raw: `docs/benchmarks/results/local-scale-r6/{lead,lead-final,lead-cooldown}/conns100k-run*/conns.json`, `lead-cooldown/sockstat.log`.

Findings (facts from the files):
- Every run held 100,000 of 100,000 with 0 errors: 10 of 10 here, 13 of 13 on binaries built from the final production source counting the 3 integrated-image runs above (`6c520ccf`), plus the single `--long-timeouts` run.
- **Generator TIME_WAIT carryover.** After each 100k run the generator holds 65,536 TIME_WAIT sockets (the count is pinned there, consistent with the kernel's `tcp_max_tw_buckets` cap in its network namespace; not checked). After a 90 s pause it is 0 again. Every run that started with that carryover (b2b) took about 60 s instead of 25 s to establish 100k connections, had generator stalls of 2.8-5.1 s at about 0.5 generator CPU utilisation (0.2 in clean runs), and showed p99 45 ms to 2.55 s. Every run that started clean (fresh or after the pause, 5 runs) established in 25 s with stalls of at most 0.17 s and p99 3.5-12 ms. The control (run 4, no pause) reproduced the degradation on the same binary right after three clean runs.
- So the degraded 100k tail latency in back-to-back runs is generator-limited: the generator's own `connect()` against 65,536 TIME_WAIT entries (the same kernel port-search cost F-041 removed from the gateway side; the generator was not profiled, so this is the likely mechanism, not a measured one). The integrated-image runs above (100k p99 38-78 ms with generator stalls up to 1.9 s) ran the 100k level right after the 10k/20k/50k levels of the same invocation, which is consistent with the same carryover; their generator TIME_WAIT was not sampled.
- The gateway side stays clean when the generator does: gateway TIME_WAIT 1 in every clean run. In the worst b2b run (`lead` 3) gateway TIME_WAIT rose to 12,699 and its CPU to 8892 jiffies: the bursts after multi-second generator stalls exceed the 1024-connection upstream pool and re-open the F-041 churn on a smaller scale. That threshold exists by design (a bounded pool); the gateway still held every connection with 0 errors.
- Harness gap (not fixed this round): `scale.py conns` neither waits for the generator's TIME_WAIT to drain between levels and runs nor reports it, so multi-level and back-to-back runs at 100k measure the generator's TIME_WAIT. The fix is a drain wait (or `tcp_tw_reuse` in the generator namespace) plus a sockstat sample per level.

Verdict for the 100k stretch target on this host: **held in 13 of 13 runs at default timeouts on the final production source, 0 errors; with a clean generator, p99 3.5-12 ms at 5000 rps over 100k connections (5 runs).** Documented OS limits: gateway and generator `nofile` 1,048,576, gateway upstream pool 1024 per listener, generator TIME_WAIT carryover must drain between runs. Still INDICATIVE: one shared laptop, not a dedicated host, no NGINX baseline.

Other lead checks on the final binary `ea6f1699` (controller `d20e975150024243bfdcda54dbc6cab6d915f3f7dfb51d296b2befd7e1fb9d3f`): k8s smoke a-q 136/0 and two conformance runs (all Core and Extended suites succeeded; reports `ferrum-20261206-203702.yaml`, `ferrum-20261206-203833.yaml`); the same on `8276da7e` (`ferrum-20261206-202012.yaml`, `ferrum-20261206-202144.yaml`). Details in ACCEPTANCE 15.9.

## Round 7 harness: the TDD section 16 matrix on one host (method; dry runs only)

> INDICATIVE, NON-AUTHORITATIVE like everything on this page: one macOS laptop (Apple M4), colima Linux VM with 6 vCPU, generator, gateway and upstream share it. This section documents the harness options and shows short dry runs that prove each dimension works. **No number in it is a measurement result**; the authoritative run comes later on a quiet host. The dry runs below ran while two other lanes (image builds, profiling) shared the VM CPU, with 2-8 s windows.

What TDD section 16 asks for and what the harness now covers on a single host:

| TDD 16 item | How |
|---|---|
| warm up 60 s, measure >= 180 s, >= 5 repetitions, median and variation, open loop | `sweep --protocol tdd16` (unchanged); `rep_digest`/`step_summary` give median and min..max; the generator is open loop (latency from the intended send time, HTTP/1.1 and HTTP/2) |
| sweep concurrency and offered rps | `--sweep-conns`, `--rates` (unchanged) |
| achieved throughput, errors, p50/p95/p99 | unchanged, plus achieved response-body MB/s (`achieved_ok_body_MBps`) |
| CPU/request, RSS, connection reuse | gateway CPU per ok request (approximation, `/proc/<pid>/stat` jiffies over warmup + window), gateway RSS and HWM, client connections opened and requests per client connection (generator), **new upstream connections opened during the run** (gateway metric `upstream_connect_duration_seconds_count` delta) and requests per upstream connection |
| 1 KiB and 1 MiB responses | `--body-sizes 1k,1m` (nginx fixture serves 1 MiB at `/b1m`; `--rates-1m` sets the offered rps for the 1 MiB rows because rps x 1 MiB is bytes/s) |
| TLS on/off | `--tls on|off|both` (unchanged) |
| H1/H2 | `--protos h1,h2`: h2 over TLS selects ALPN `h2`, with `--tls off` it is prior-knowledge h2c; `--streams N` concurrent streams per connection (default 10, capped by the gateway's SETTINGS, which was 100 in the dry runs) |
| 10/100/1000 routes | `--sweep-routes 10,100,1000` (gateway restarted per count with `common.gateway_config(routes=N)`; the generator rotates uniformly over `/svc00000/ .. /svc<N-1>/`) |
| raw configs and commit hashes | every sweep JSON carries `result.configs` (sha256 -> exact gateway config JSON and the exact nginx.conf), and every row has `binary_sha256`, `harness_git` (HEAD and a dirty flag with the dirty paths), `gateway_config_sha256`, `nginx_conf_sha256`; `meta` also has the nginx version and the python3-h2 package version |

### TIME_WAIT drain (round-6 finding)

Before every conns level and repetition and before every sweep repetition the harness reads `/proc/net/sockstat` in the generator's and the gateway's network namespaces (`docker exec`) and waits (poll every 2 s) until TIME_WAIT (`tcp_tw`) is at most `--tw-threshold` (default 1000, -1 disables the wait) in both, for at most `--tw-timeout` seconds (default 150, longer than the 60 s TIME_WAIT lifetime). On timeout it prints a `[tw] TIMEOUT ...` line and starts the run anyway, flagged `started_above_time_wait_threshold:<namespaces>` in `generator_flags` (conns) or the step's `flags` (sweep). Each run records `time_wait.before_wait`, `.start`, `.end` (both namespaces, plus `generator_shares_gateway_netns` for `SCALE_LG_NETNS=gw`), `waited_s`, `timed_out`, `started_above_threshold`. `conns` also takes `--reps N` (repetitions per level, default 1). Defaults are unchanged except this wait; a 100k run leaves 65,536 TIME_WAIT sockets in the generator and the wait therefore takes up to about a minute before the next level.

### Options (all new; every default keeps the old behaviour)

```
scale.py sweep  --protos h1,h2  --body-sizes 1k,1m  --rates-1m 50,100,200  --sweep-routes 10,100,1000
                --streams 10  --tls both  --sweep-conns 200  --protocol tdd16  [--plan]
scale.py conns  --reps N
both            --tw-threshold 1000  --tw-timeout 150
loadgen.py      --h2 --streams N --h2-window BYTES --route-paths N --path-suffix SUFFIX   (loadgen is driven by scale.py)
tests/linux/run.sh: SCALE_PREFIX=name   names every docker object (containers, network, volume, image) so two harness
                    instances can coexist; scale.py follows via FERRUM_SCALE_PREFIX (exported by run.sh)
```

`--plan` prints the step list and a wall-time estimate without touching docker. The full cross product at TDD timing is 37.8 h for `--protos h1,h2 --body-sizes 1k,1m --sweep-routes 10,100,1000` x TLS on/off x 5 rates (1 KiB) / 4 rates (1 MiB) at one connection count (`--plan`: 108 steps x 5 repetitions x 240 s, without TIME_WAIT waits), so the matrix procedure below varies one axis at a time around a baseline cell instead.

### HTTP/2 generator

`loadgen.py --h2` keeps the open-loop scheduler of the HTTP/1.1 path and speaks HTTP/2 with the Debian package `python3-h2` (4.2.0 in trixie, with its `hpack`/`hyperframe` dependencies; added to `tests/scale/Dockerfile`; imported only for `--h2`, so HTTP/1.1 stays stdlib only). Justification: hand-writing HPACK and flow control would be a larger and less trustworthy tool than the maintained state machine; no closed-loop tool (h2load, wrk) is used for latency. Streams are scheduled at fixed intended times, up to `--streams` per connection (rotated across connections with free slots), latency is intended send to END_STREAM of the response, a stream older than the request timeout aborts its connection and counts as a timeout, a connection lost with streams in flight counts one `conn_lost_midrequest` per measured stream. Stream window 1 MiB (`--h2-window`), connection window 16 MiB, so 1 MiB responses are not window-limited by the generator.

Verification that the gateway really negotiated the protocol (`common.verify_protocol`, stored per repetition as `protocol_verified` / `protocol_verification`, a failure adds a `protocol_not_verified:...` flag to the step): with TLS the generator records the ALPN protocol the gateway selected for every connection (`loadgen.protocol.alpn`; the HTTP/1.1 runs now offer and record `http/1.1`), and for h2 it counts the frames the gateway sent (`loadgen.protocol.frames`: one SETTINGS frame per connection must have arrived, plus headers/data/window_update/rst_stream/goaway counts and any h2 protocol error). The gateway has no per-protocol metric, so this is client-side evidence: ALPN is chosen by the gateway's TLS acceptor, and for h2c a gateway that did not speak h2 could not have produced SETTINGS frames the h2 state machine accepts. Only the client-to-gateway leg is h2; gateway to nginx is HTTP/1.1 (the harness upstream is nginx without h2c).

### Route counts and the gateway's 128-label metric cap

Per repetition the harness records the per-route `requests_total` delta (`gateway_route_requests_delta`, ordered by route index) and a spread summary, and the generator's own per-path ok counts (`loadgen.requests.per_path_ok`). The gateway folds route labels beyond `MAX_ROUTE_LABELS = 128` (`crates/ferrum-telemetry/src/metrics.rs:16`) into `<overflow>`, so with 1000 routes only 128 routes appear in the metric: the harness reports `metric_label_cap_hit` and `overflow_label_requests` and then relies on the generator's per-path counts for coverage (flag `route_spread:...` if a route got no ok response, or the metric shows an unexpected route or fewer routes than configured while it is not capped). This was found in the 1000-route dry run, not assumed.

### Matrix procedure (to run later on a quiet host)

Setup: `SCALE_BINARY_IMAGE=<image> tests/linux/run.sh scale up` (or the working tree build), `FERRUM_LINUX_LOGS` default; check `df -k /System/Volumes/Data` first and wrap long runs in `diskguard.sh 12`. Pick a baseline cell, then vary one axis at a time (each command is `tests/linux/run.sh scale run sweep --protocol tdd16 --out docs/benchmarks/results/<run>/<name> ...`; `--plan` shows the duration):

| axis | command options (rest at baseline: `--tls off --protos h1 --body-sizes 1k --sweep-conns 200`) |
|---|---|
| baseline rates | `--rates 1000,2000,4000,8000,12000` |
| TLS | `--tls both` |
| H1 vs H2 | `--protos h1,h2 --tls both --sweep-conns 50 --streams 10 --rates 1000,4000,8000` |
| body size | `--body-sizes 1k,1m --rates 1000,4000 --rates-1m 50,100,200,400` |
| routes | `--sweep-routes 10,100,1000 --rates 4000` |
| connections | `--sweep-conns 50,200,1000 --rates 4000` |

Report each row with median and min..max over 5 repetitions, the generator floor (dispatch lag p50/p99) beside the latency, and read `flags` before using a row (`generator_cpu>85%`, `dispatch_lag_p99`, `started_above_time_wait_threshold`, `protocol_not_verified`, `route_spread`). For the 1 MiB rows check generator CPU and the MB/s the VM can copy before reading the gateway into the numbers. The upstream-connections-opened number is per run and the upstream pool lives as long as one gateway start (one per TLS mode and route count), so only the first run after a start shows the pool filling; later steps show reuse (0 new connections).

### Dry runs (2-8 s windows, shared CPU: they prove the mechanics, not performance)

Environment: second harness instance (`SCALE_PREFIX=ferrum-scale-a`), binary copied from the local image `ferrum-gateway:dev` (file sha256 `ea6f16990ddecd9f404597508ff756b41d1a2d8b300a38f0872aee4f68bc551f`, source commit not implied), harness commit `fa6bdb21b105eb4ad5844d821b748d3fb9024e48` + uncommitted working tree (`harness_git.dirty: true` in every file), nginx 1.27.5, python3-h2 4.2.0-1. Raw files: `docs/benchmarks/results/r7-harness-dry/`.

1. **Matrix of dimensions** (`matrix-tls-proto-body-10routes/sweep.json`; `scale.py sweep --tls both --protos h1,h2 --body-sizes 1k,1m --sweep-routes 10 --rates 300 --rates-1m 20 --warmup 2 --duration 6 --reps 1 --sweep-conns 20 --streams 5`): 8 steps, every one with 0 errors, all 8 `protocol_verified: true`, all 10 routes hit in every step (per-route gateway delta 242 per route for 1 KiB, 18 for 1 MiB; generator 180 / 12 per path). Evidence of what was spoken:

| TLS | proto | body | achieved rps / MB/s | ALPN selected (20 conns) | SETTINGS frames seen | gateway CPU us/req (approx) | upstream conns opened |
|---|---|---|---|---|---|---|---|
| off | h1 | 1k | 300 / 0.31 | n/a | n/a | 154 | 15 |
| off | h1 | 1m | 20 / 20.97 | n/a | n/a | 1375 | 5 |
| off | h2c | 1k | 300 / 0.31 | n/a | 20 | 158 | 0 |
| off | h2c | 1m | 20 / 20.97 | n/a | 20 | 1500 | 0 |
| on | h1 | 1k | 300 / 0.31 | http/1.1 x 20 | n/a | 246 | 20 |
| on | h1 | 1m | 20 / 20.97 | http/1.1 x 20 | n/a | 2188 | 0 |
| on | h2 | 1k | 300 / 0.31 | h2 x 20 | 20 | 275 | 0 |
| on | h2 | 1m | 20 / 20.97 | h2 x 20 | 20 | 1938 | 0 |

   (20.97 MB/s = 20 rps x 1,048,576 bytes: the 1 MiB body was delivered whole. The server advertised `MAX_CONCURRENT_STREAMS` 100 in every h2 run. CPU per request here is a few-second approximation including connection setup and is not a result.) The `upstream conns opened` zeros are pool reuse from the earlier steps of the same gateway start, as described above.
2. **TIME_WAIT drain** (`conns-tw-drain/conns.json`; `scale.py conns --levels 300 --rate 200 --hold 8 --reps 2 --tw-threshold 20`): rep 1 found generator/gateway TIME_WAIT 80/52 from the earlier runs, waited 48.1 s and started at 0/0; rep 2 found 300/201 (left by rep 1), waited 64.8 s, started at 0/0; both held 300 of 300. The end-of-run sockstat (generator 300) shows why the wait is needed. **Timeout path** (`conns-tw-timeout/conns.json`; `--tw-threshold 0 --tw-timeout 6`): started after 6.2 s with generator/gateway TIME_WAIT 300/163, `timed_out: true`, `generator_flags: ["started_above_time_wait_threshold:gateway+generator"]`.
3. **Route counts** (`routes-100-1000-tls-off/sweep.json`, h1 and h2c, 40 connections, 1000 rps): 100 routes: all 100 hit per gateway metric (100..101 requests each), no flags. 1000 routes: the gateway metric shows 128 labelled routes plus `<overflow>`, the harness reported `metric_label_cap_hit` and, from the generator, 1000 of 1000 paths with 7..8 ok responses each, no flag (before the label-cap handling was added the same run raised a false `route_spread:128/1000` flag; fixed in `common.spread_flags`). `routes-1000-h2-tls-2reps/sweep.json`: h2 over TLS, 1000 routes, 20 streams per connection, 2 repetitions (ALPN h2, 1000/1000 paths with 12 ok responses each, 0 errors, overflow label 13,012 requests in both repetitions).
4. **Unit tests** (`tests/scale/test_harness.py`, names `test_nfr_tdd16_*`): 9 pure tests on the host, plus in the scale image an HTTP/2 loopback test that drives `loadgen.py --h2` against a local h2c server (honours the server's `MAX_CONCURRENT_STREAMS` 4 with `--streams 8`, 0 errors, 100,000-byte bodies counted exactly, 5 of 5 paths covered). Outputs: `unit-tests-host.txt` (10 tests, 1 skipped without python3-h2) and `unit-tests-in-scale-image.txt` (10 tests, OK). Run inside the image with `docker exec <prefix>-lg python3 -B /scale/test_harness.py`.

What the dry runs do NOT show: any throughput, latency or CPU claim; behaviour at TDD timing; behaviour above 1000 connections with h2; the generator's ceiling at 1 MiB (not probed beyond 20 rps); whether `latency_floor_dominated` and the generator CPU flag are sufficient for h2 at high stream counts (the generator was at 0.03-0.08 of its two cores in these runs, at 300 rps only).

## Round 7: TDD section 16 timing runs on one host (2026-12-07)

> INDICATIVE, NON-AUTHORITATIVE: one macOS laptop (Apple M4, 10 cores), colima Linux VM with 6 vCPU, load generator (cpuset 0,1), gateway (cpuset 2,3) and nginx upstream (cpuset 4,5) in three containers on one docker bridge. Not a dedicated host, not comparable to any NGINX or production result, and the host was **not quiet** (see "Host conditions"). Raw files: `docs/benchmarks/results/local-scale-r7/` (tables below are generated from them by `tables.py`; `tables.md` is its output).

### Method and environment

- Gateway binary: `/opt/ferrum/ferrum` from the local image `ferrum-gateway:dev` (sha256 of the file `e22d92feb4c736abe93a10ae1649f08a545546229edd576cc464e466f30888c6`, identical to the round-7 integration image; checked with `sha256sum` in the gateway container after `scale up`, and recorded in every result file). Source commit is not implied: the binary was built from the round-7 working tree on top of `fa6bdb21`.
- Harness: HEAD `fa6bdb21` plus the uncommitted round-7 working tree (`harness_git.dirty: true` in every file); `scale.py` sha256 `c985e945...`, `loadgen.py` sha256 `a0637491...` (full values in each file's `meta.harness_sha256`). nginx 1.27.5, fixture config sha256 `975ef69c...`; gateway configs are embedded in each file under `result.configs`.
- Protocol for every sweep step: `--protocol tdd16` = 60 s warmup, 180 s measured window, 5 repetitions, open-loop generator, default gateway timeouts, TIME_WAIT gate before every repetition (`--tw-threshold 1000`, a start above it would be flagged; none was). `meets_tdd16_timing: true` in all five sweep files.
- Commands (all through `SCALE_BINARY_IMAGE=ferrum-gateway:dev diskguard.sh 12 tests/linux/run.sh scale up`, then `diskguard.sh 12 tests/linux/run.sh scale run ... --out docs/benchmarks/results/local-scale-r7/<dir>`; chain scripts `chain-1.sh`/`chain-2.sh`, logs `chain-2.log`, `failed-vm-restart/chain-1.log`):

| dir | command (after `scale run`) |
|---|---|
| `a-h1-1k` | `sweep --protocol tdd16 --tls both --rates 2000,12000 --sweep-conns 200` |
| `b-h1-1m` | `sweep --protocol tdd16 --tls both --body-sizes 1m --rates 100 --rates-1m 400 --sweep-conns 200` (probe: `b-probe`) |
| `c-h2` | `sweep --protocol tdd16 --tls both --protos h2 --rates 4000 --sweep-conns 50 --streams 10` |
| `d-routes` | `sweep --protocol tdd16 --tls off --sweep-routes 10,100,1000 --rates 4000 --sweep-conns 200` |
| `e-conns1000` | `sweep --protocol tdd16 --tls off --rates 4000 --sweep-conns 1000` |
| `f-100k-run1..3` | `conns --levels 100000 --rate 5000 --hold 60` (default gateway timeouts, one process per run) |
| `g-investigate-12000` | `sweep --tls on|off --rates 12000 --sweep-conns 200 --warmup 20 --duration 80 --reps 1`, A/B/A/B, with a 1 s `/proc/stat` sampler |

- Step (b) probe: `b-probe/sweep.json` (binary `e22d92fe...`, 20 s steps, 1 repetition, run before the host slept on 2026-12-06): 1 MiB at 100, 200, 400, 800, 1200 rps. TLS off was clean up to 1200 rps (1.26 GB/s, generator lag p99 1.3 ms). TLS on was clean at 100-400 rps (generator lag p99 1.5-2.0 ms) and generator-limited from 800 rps (generator lag p99 267 ms at 800, 278 ms at 1200). 400 rps (419 MB/s) was chosen as a rate below saturation for both modes; the true saturation point was not searched.
- Response size: 1 KiB steps use the 1 KiB nginx fixture, (b) uses the 1 MiB file at `/b1m`. h2 is client side only: the gateway-to-nginx leg is HTTP/1.1.

### Validity: sleeps, clock drift, a VM restart (what was discarded)

Every step was bracketed by `date` and the VM `/proc/uptime` (`<dir>/sleepcheck.txt`); a step was to be discarded when wall time exceeded VM uptime by more than 5 s. What happened, all of it kept in the results directory and none of it used in the tables:

- First attempt (earlier, before this session of runs): the Mac slept overnight; that attempt's partial step is invalid and was not kept (the lead killed it).
- `a-h1-1k` first run: wall minus uptime was -16.6 s, i.e. the VM clock ran 16.6 s fast over 80 min; no sleep (pmset shows none, `caffeinate -ims` was holding the machine). My chain script wrongly tested `|gap| > 5`, discarded it and started a repeat; I stopped the repeat after 2 minutes, fixed the test to the one-sided rule, and restored the first run. Later steps show the same drift (-10 to -32 s per 40-80 min), so the 5 s bound is tighter than the VM clock accuracy; I therefore also checked `pmset -g log` for sleep/wake events inside each kept step's window and found none.
- `b-h1-1m.discarded-try1` (wall minus uptime +9.8 s) and `c-h2.discarded-try1` (+25.4 s) overlap real sleeps: `pmset` shows clamshell sleeps at 11:46:22 (17 s, on battery at 15%) and 13:03 / 13:14 (2 s and 42 s) local time. They were re-run. `c-h2.discarded-try2` died when the colima VM restarted at about 13:52 local (not by this work; uptime reset, containers exited 137): no data. `failed-vm-restart/` holds the failed chain's logs. After the restart `scale clean` + `scale up` were repeated and the binary sha256 was re-verified (`e22d92fe...`).
- Kept data: `a-h1-1k` (02:59-04:20Z), `b-h1-1m` try 2, `c-h2` run after the restart, `d-routes`, `e-conns1000`, `f-100k-run1..3`. `a-h1-1k` ran on battery power (66% down to 15%), `b-h1-1m` try 2 on AC (charging), `c` to `g` on battery (87% down to 36%). Whether battery power changes the M4's sustained performance was not tested.

### Host conditions

The host was in use: Microsoft Edge (audio, WebRTC, video wake lock) and IntelliJ were running, and `uptime` load averages at the polls were 2.4-6.4 (the k3d `ferrum` cluster, idle, shares the VM). So the "quiet host" requirement was not met. This matters only where a result is flagged below; the unflagged steps are tight (5 repetitions, p99 spread within about 1 ms).

### Results

#### a-h1-1k (binary e22d92feb4c7, 2026-12-07T04:19:57+00:00, harness HEAD fa6bdb21 dirty=True, meets_tdd16_timing=True)

| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h1 | 1 | 1k | 200 | 2000 | 2000 (2000..2000) | 0 / 1799998 | 0.768 | 1.45 | 2.206 (1.882..4.204) | 1.253 (1.454) | 100.4 (99.6..103.9) | 33.6 | 2.05 | 400..400 | 2403.0 | 0/5  | 5/5 |
| off | h1 | 1 | 1k | 200 | 12000 | 11999.9 (11999.9..12000) | 0 / 10799955 | 0.684 | 1.634 | 17.388 (9.588..112.443) | 14.867 (84.598) | 40.7 (40.4..41.3) | 34.1 | 12.29 | 2800..2800 | None | 3/5 dispatch_lag_p99,dispatch_lag_p99,dispatch_lag_p99 | 5/5 |
| on | h1 | 1 | 1k | 200 | 2000 | 2000 (2000..2000) | 0 / 1799998 | 0.788 | 1.506 | 3.393 (2.43..5.904) | 1.332 (1.522) | 106.4 (105.1..111.5) | 45.2 | 2.05 | 400..400 | 2403.0 | 0/5  | 5/5 |
| on | h1 | 1 | 1k | 200 | 12000 | 12000 (11344.4..12000) | 0 / 10681968 | 0.859 | 260.643 | 853.643 (260.492..16285.637) | 606.388 (16077.548) | 55.4 (50.1..76.9) | 46.2 | 12.29 | 2600..2800 | None | 5/5 dispatch_lag_p99,dispatch_lag_p99,dispatch_lag_p99,dispatch_lag_p99,dispatch_lag_p99,generator_queue_overflow | 5/5 |

#### b-h1-1m (binary e22d92feb4c7, 2026-12-07T05:41:14+00:00, harness HEAD fa6bdb21 dirty=True, meets_tdd16_timing=True)

| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h1 | 1 | 1m | 200 | 400 | 400 (400..400) | 0 / 360000 | 1.857 | 3.126 | 4.077 (3.936..4.123) | 1.941 (1.963) | 672.2 (648.9..680.0) | 39.3 | 419.43 | 0..0 | 481.0 | 0/5  | 5/5 |
| on | h1 | 1 | 1m | 200 | 400 | 400 (400..400) | 0 / 360000 | 2.265 | 3.328 | 3.806 (3.729..3.953) | 1.854 (1.88) | 950.3 (946.7..961.9) | 51.4 | 419.43 | 0..0 | 481.0 | 0/5  | 5/5 |

#### c-h2 (binary e22d92feb4c7, 2026-12-07T07:36:00+00:00, harness HEAD fa6bdb21 dirty=True, meets_tdd16_timing=True)

| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h2/h2c prior knowledge | 1 | 1k | 50 | 4000 | 4000 (4000..4000) | 0 / 3599989 | 0.866 | 1.695 | 2.036 (1.924..2.711) | 1.352 (1.364) | 64.4 (60.3..66.4) | 32.2 | 4.1 | 0..0 | 3779.7 | 0/5  | 5/5 |
| on | h2/h2 over TLS (ALPN) | 1 | 1k | 50 | 4000 | 4000 (4000..4000) | 0 / 3599994 | 0.88 | 1.744 | 2.417 (2.074..3.607) | 1.364 (1.37) | 71.7 (68.3..73.9) | 36.3 | 4.1 | 0..0 | 3779.7 | 0/5  | 5/5 |

#### d-routes (binary e22d92feb4c7, 2026-12-07T08:35:45+00:00, harness HEAD fa6bdb21 dirty=True, meets_tdd16_timing=True)

| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h1 | 10 | 1k | 200 | 4000 | 4000 (4000..4000) | 0 / 3599992 | 0.745 | 1.459 | 1.951 (1.692..2.214) | 1.283 (1.317) | 65.1 (62.3..72.7) | 33.7 | 4.1 | 800..800 | 4805.0 | 0/5  | 5/5 |
| off | h1 | 100 | 1k | 200 | 4000 | 4000 (4000..4000) | 0 / 3599994 | 0.745 | 1.486 | 1.772 (1.636..1.828) | 1.291 (1.305) | 75.0 (70.2..77.5) | 34.1 | 4.1 | 800..800 | 5139.0 | 0/5  | 5/5 |
| off | h1 | 1000 | 1k | 200 | 4000 | 4000 (4000..4000) | 0 / 3599999 | 0.763 | 1.495 | 1.93 (1.711..2.909) | 1.309 (1.33) | 75.2 (65.5..76.4) | 38.0 | 4.1 | 800..800 | 4805.0 | 0/5  | 5/5 |

#### e-conns1000 (binary e22d92feb4c7, 2026-12-07T08:55:42+00:00, harness HEAD fa6bdb21 dirty=True, meets_tdd16_timing=True)

| TLS | proto | routes | body | conns | offered rps | achieved rps | errors / ok (5 reps) | p50 ms | p95 ms | p99 ms median (min..max) | gen lag p99 ms (max) | gw cpu us/req | gw RSS MiB | MB/s | client reconnects / rep | req per upstream conn | flagged reps | protocol verified |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| off | h1 | 1 | 1k | 1000 | 4000 | 4000 (4000..4000) | 0 / 3599994 | 0.75 | 1.485 | 1.898 (1.739..2.332) | 1.295 (1.323) | 77.7 (63.3..81.1) | 54.5 | 4.1 | 0..0 | 9907.2 | 0/5  | 5/5 |

#### 100k connections, default gateway timeouts, `--levels 100000 --rate 5000 --hold 60`

| run | start TIME_WAIT gen/gw (after drain) | waited s | established / alive at end | errors | ok in window | p50 ms | p95 ms | p99 ms | max ms | gen lag p99 ms | gen stalls >50 ms (n, total s) | gw RSS peak MiB | gw cpu jiffies (total) | connect p99 ms | generator flags |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 1000/311 (before drain 1000/311) | 0.0 | 100000 / 100000 | 0 | 299997 | 0.806 | 2.586 | 20.873 | 242.931 | 1.876 | 15, 1.72 | 2554 | 4412 | 27.283 | [] |
| 2 | 0/0 (before drain 65536/898) | 58.4 | 100000 / 100000 | 0 | 299998 | 1.542 | 83.455 | 368.386 | 1140.97 | 27.543 | 43, 4.92 | 2566 | 7256 | 76.769 | ['dispatch_lag_p99=27.543ms'] |
| 3 | 0/0 (before drain 65536/2597) | 56.9 | 100000 / 100000 | 0 | 299998 | 0.877 | 6.224 | 44.204 | 271.49 | 4.069 | 52, 6.13 | 2554 | 6075 | 210.537 | [] |

Notes on the columns: `gw cpu us/req` is gateway CPU per ok request from `/proc` jiffies over warmup and window (approximate, includes the idle baseline); `flagged reps` counts repetitions with a harness flag (`dispatch_lag_p99` = generator dispatch lag p99 above the harness limit, `generator_queue_overflow`); `req per upstream conn` is requests divided by new upstream connections opened in the step, which is only meaningful for the first step after a gateway start (later steps reuse the pool: `n/a`/`None`); `client reconnects / rep` is the generator's reconnect count after the gateway closed a connection (the `keepalive_request_limit = 1000` recycle, `crates/ferrum-proxy/src/lib.rs:1752`, also why the 200-connection steps show 400, 800 or 2800 reconnects per repetition: 2, 4 and 14 recycles per connection at 2000, 4000 and 12000 rps; 1000 connections at 4000 rps send 960 requests per connection and never reach the limit; h2 and the 1 MiB steps do not reach it either). Those recycles are not errors and no request was lost. TLS-off and TLS-on rows of one dir ran back to back with the gateway restarted per TLS mode.

What the tables show (and what they do not):

1. **Errors**: 0 errors in 47,401,881 ok requests over the 12 sweep steps (60 repetitions), plus 0 errors in each of the three 100k runs. In one repetition (TLS on, 12000 rps, rep 3) the generator itself skipped 118,005 sends (`skipped_generator_queue_full`, flagged `generator_queue_overflow`): that is generator back-pressure, not a gateway error.
2. **2000 rps, 1 KiB, 200 connections** (new): achieved = offered, p99 2.2 ms (TLS off) and 3.4 ms (TLS on), generator lag p99 1.3 ms, gateway cpu about 100 us and 106 us per request. Not flagged. Consistent with the round-6 rows at 1000 and 4000 rps.
3. **12000 rps, 1 KiB** (new): achieved = offered in every repetition and 0 errors, but latency is **NOT INTERPRETED** here: 3 of 5 TLS-off and 5 of 5 TLS-on repetitions are flagged (generator dispatch lag p99 15-85 ms off, 226 ms to 16.1 s on; the generator's lag p99 is of the same size as the latency p99, so the delay was before the request left the generator). The first measurement of this step in the invalid overnight attempt (p99 326 and 732 ms) was suspected of being a sleep artefact. **It reproduces on an awake host**, see "12000 rps investigation". The gateway cpu values at 12000 rps (40.7 us TLS off, 55.4 us TLS on) are shown for completeness and are not used for any claim.
4. **1 MiB responses at 400 rps (419.43 MB/s)** (new): achieved = offered, 0 errors, p99 4.1 ms (TLS off) and 3.8 ms (TLS on), generator lag p99 about 1.9 ms, not flagged; gateway cpu about 672 us and 950 us per request; gateway RSS 39 and 51 MiB. 400 rps was one probe-chosen rate; the saturation rate for 1 MiB responses was not determined (see the probe above).
5. **HTTP/2 at 4000 rps, 50 connections x 10 streams** (new): achieved = offered, 0 errors, p99 2.0 ms (h2c prior knowledge) and 2.4 ms (h2 over TLS); gateway cpu 64.4 us and 71.7 us per request, (review fix R7-3: the earlier text compared this with the round-6 H1 rows of 99.5 and 107.0 us, which ran binary `ea6f1699` before the F-045 access-log change, so that comparison is confounded by the binary and by the connection count and is withdrawn. On the same binary `e22d92fe`, H1 TLS off at 4000 rps and 200 connections in step d, 10 routes, costs 65.1 us, essentially equal to h2c at 64.4 us: **no h2 advantage or disadvantage in gateway CPU per request is shown by these data**; no same-binary H1 TLS-on row at 4000 rps exists, so the h2 over TLS figure of 71.7 us has no matching H1 baseline). **h2 was verified negotiated on all 5 repetitions of both rows**: TLS row ALPN `h2` on the 50 connections of each repetition, h2c row 50 SETTINGS and 50 SETTINGS_ACK frames per repetition, server `MAX_CONCURRENT_STREAMS` seen 100 (`c-h2/sweep.json`, `protocol_verified: true`). The clients' request count per connection (19,201) shows no connection recycling on h2.
6. **Route counts 10, 100, 1000 at 4000 rps** (new): achieved = offered, 0 errors, p99 1.95, 1.77 and 1.93 ms, gateway cpu 65.1, 75.0 and 75.2 us, RSS 33.7, 34.1 and 38.0 MiB. Every route received traffic: with 10 and 100 routes the gateway's per-route counters show all routes (min..max requests 96,098..96,100 and 9,609..9,610 per route per repetition); with 1000 routes the gateway metric holds only 128 labelled routes plus `<overflow>` (`MAX_ROUTE_LABELS`, `crates/ferrum-telemetry/src/metrics.rs:16`; 837,908 of 961,000 requests in `<overflow>`), so the per-route proof comes from the generator (review note R7-11: that check proves each path got an ok response, not that each path reached its intended route; it is weaker than the server-side check used with 10 and 100 routes. The harness also gates and records TIME_WAIT only in the generator and gateway namespaces, not in the nginx upstream's, R7-10): 1000 of 1000 paths served, 716..722 ok per path, `paths_with_zero_ok: 0`. The cpu per request differences (65 vs 75 us) are within the 62-77 us spread of repeated steps and are not a demonstrated route-count effect. Route lookup cost is not visible at this resolution.
7. **1000 connections at 4000 rps** (new): achieved = offered, 0 errors, p99 1.9 ms (1.74..2.33), generator lag p99 1.3 ms, gateway cpu 77.7 us (63.3..81.1), RSS 54.5 MiB (200 connections: 33.7 MiB). Not flagged.
8. **100k connections at default gateway timeouts** (3 runs, one process each, `--levels 100000 --rate 5000 --hold 60`, 60 s of open-loop rotation at 5000 rps over 4 listener ports): **100,000 of 100,000 established and alive at the end in 3 of 3 runs, 0 errors**, gateway RSS peak 2,554-2,566 MiB (2.49-2.51 GiB), 100.9k-102.6k gateway fds for 100,000 connections (about one per connection plus listeners and the upstream pool, as in round 6). Runs 2 and 3 waited 58.4 s and 56.9 s for the generator's 65,536 TIME_WAIT sockets of the previous run to drain and started at 0/0. **Run 1 started at generator TIME_WAIT 1000 / gateway 311 (the gate's threshold, not zero; left over from step e)**, so it is not a clean start either. **Run 1 is therefore not interpreted** (review fix R7-4: an earlier version of this note called its tail the lowest; no comparison is drawn from a run that started with carryover, and the gate threshold of 1000 admits a start that is up to 1000 sockets dirty). Its numbers are listed only for completeness. The tail differs a lot between runs (p99 20.9, 368, 44.2 ms; max 243, 1141, 271 ms; gateway cpu 4,412, 7,256 and 6,075 jiffies); run 2 is flagged `dispatch_lag_p99=27.5ms` and its latency is not interpreted. With one run of each kind and 15-52 generator stalls over 50 ms (1.7-6.1 s in total) per run, I cannot say whether the run-to-run spread is gateway behaviour or host/generator noise. It is shown, not explained. Latency at 100k remains not interpreted.

### 12000 rps investigation (the lead asked: does it reproduce on an awake host, and why)

Reproduction: yes. In `a-h1-1k` (host awake, no sleep event) TLS on at 12000 rps had p99 3.3 s, 854 ms, 16.3 s, 262 ms and 260 ms in the five repetitions, and TLS off 17, 22, 9.6, 17 and 112 ms. The gateway-side TIME_WAIT the lead suspected (about 800 at the start of several repetitions) is below the 1000 gate threshold and is the gateway side of the 2800 recycles per repetition, not a limit being hit; it did not correlate with the bad repetitions (TLS on had 2-20 and the worst latencies).

A/B/A/B follow-up, `g-investigate-12000/` (TLS on, off, on, off, 20 s warmup, 60 s window, 1 repetition each, all started below the 1000 TIME_WAIT gate, host on battery at 36-40%, host load average 2.4-5.7), with a 1 s `/proc/stat` sample of every VM cpu (`vm-proc-stat.txt`, summarised by `analyze_steal.py` into `steal-summary.json`):

| run | TLS | p50 / p99 / p99.9 ms | generator lag p99 ms | generator cpu utilisation (fraction of its 2 cores) | gateway cpus 2,3 busy mean / worst 1 s | VM steal |
|---|---|---|---|---|---|---|
| 1 | on | 0.713 / 144.3 / 204.2 | 109.5 | 0.255 | 29.1% / 88.0% | 0.0% |
| 2 | off | 0.658 / 1.78 / 4.43 | 1.34 | 0.185 | 23.7% / 44.1% | 0.0% |
| 3 | on | 0.707 / 78.6 / 238.1 | 161.2 | 0.267 | 28.6% / 95.9% | 0.0% |
| 4 | off | 0.781 / 252.1 / 400.6 | 353.5 | 0.238 | 37.3% / 100% | 0.0% |

Facts: (a) the degradation appears with TLS off too (run 4: p99 252 ms; run 2 clean), so it is not specific to TLS; (b) the generator's dispatch lag p99 is the same size as, or larger than, the latency p99, so requests were waiting before they were sent (the generator's open loop sends at the intended time only while a connection is free; waiting for a free connection is counted as delay); (c) no VM cpu was saturated on average (generator cpus 18-33% busy, gateway cpus 24-37%, upstream cpus 10-21%), the VM reports 0 steal, and the generator's own event-loop stalls over 50 ms total 0-0.33 s; (d) a 1 s peak of 88-100% on the gateway cpus occurs in runs 1, 3 and 4, i.e. in the bad runs; run 2 (clean) peaked at 44%. Hypotheses (not tested): the stalls are scheduling stalls of the whole VM caused by the busy, battery-powered host (Apple's virtualisation does not report steal to the guest), or short gateway bursts at the 1000-request recycle that line up across the 200 connections; the data cannot separate them, and no gateway defect was identified. Not claimed: that 12000 rps is or is not sustainable on this stack. The matching evidence for the claim would be a repeat on a quiet, AC-powered host or a dedicated machine.

### Verdicts for this round (all INDICATIVE, single host)

| PRD / TDD target | verdict | basis |
|---|---|---|
| Gateway-caused errors < 0.1% | MET (indicative) | 0 errors in 47,401,881 ok requests over 12 steps with 60 repetitions at TDD timing, and 0 in three 100k runs; the 300 s error run of round 6 stands |
| 100k concurrent connections (stretch), default timeouts | HELD 3 of 3 on this binary (small n, not a demonstrated rate) | 100,000 alive at the end, 0 errors, 2.49-2.51 GiB; latency at 100k not interpreted; run 1 did not start from a fully drained generator |
| 10k connections (MVP) | MET (indicative), from round 6 | not re-run |
| TDD16 timing, H1 1 KiB, 200 connections, TLS off/on, 1000-8000 rps | MEASURED (rounds 6 and 7); achieved = offered, p99 about 2-3.4 ms at the generator/VM floor | round 6 (1000, 4000, 8000; binary `ea6f1699`, before F-045) and this round (2000; binary `e22d92fe`) |
| TDD16 timing, 12000 rps | THROUGHPUT only (achieved = offered, 0 errors); latency NOT INTERPRETED | 8 of 10 repetitions flagged generator-limited or host-disturbed |
| TDD16 1 MiB responses | MEASURED at one rate (400 rps, 419 MB/s), TLS off and on, p99 about 4 ms; saturation NOT MEASURED | |
| TDD16 H2 | MEASURED at one rate (4000 rps, 50 connections x 10 streams), h2c and h2 over TLS, negotiation verified; other rates and stream counts NOT MEASURED | client side only |
| TDD16 10/100/1000 routes | MEASURED at 4000 rps, TLS off; no route-count effect seen above the noise | 1000-route coverage proven from the generator side because of the 128-label metric cap |
| TDD16 connection counts | 1000 connections at 4000 rps MEASURED (50 and 200 in other steps); 10k to 100k by the conns scenario (round 6, 100k again here) | |
| Idle RSS <= 50 MiB, config apply p99 <= 1 s | NOT MEASURED this round | earlier results stand |
| p99 <= 1.10x, throughput >= 0.90x, CPU per request <= 1.10x of NGINX | NOT MEASURED | no NGINX proxy baseline was run |
| 72h soak, dedicated hosts, amd64 | NOT MEASURED | |

### TDD section 16 coverage statement (what is and is not measured on this host)

Measured on this single, shared, non-quiet host at TDD timing (60 s warmup, 180 s window, 5 repetitions, open loop, median and min..max, raw configs and binary sha256 recorded; review fix R7-5: the 1000, 4000 and 8000 rps rows are from round 6 on binary `ea6f1699` (before F-045), every other row from round 7 on binary `e22d92fe`, so the H1 rate series mixes two binaries): H1 1 KiB at 200 connections for 1000, 2000, 4000, 8000 and 12000 rps (12000: throughput only), TLS off and on; 1 MiB bodies at 400 rps; h2c and h2 over TLS at 4000 rps; 10, 100 and 1000 routes at 4000 rps (TLS off); 1000 connections at 4000 rps; 100k connections three times. **Not measured**: the full cross product (each non-baseline dimension was varied with the others at the baseline and TLS only for the baseline rows, h2 and 1 MiB), a 1 MiB saturation point, h2 at other rates or above 50 connections, TLS with 10/100/1000 routes, **dedicated separate hosts, an NGINX baseline on the same topology, any NGINX-relative p99/throughput/CPU result, and a Linux production-class comparison**. TDD section 16 itself says not to compare Linux production results with macOS development results: these numbers are the latter.

### Cleanup

`tests/linux/run.sh scale clean` removed the `ferrum-scale-*` containers, network, volume and the `ferrum-scale:local` image (checked: 0 containers, 0 images, 0 volumes left); nothing else on the Docker daemon or the k3d cluster was touched. Host free space after the runs: 71.0 GB.

## Round 7 lead verification on the final binary (2026-12-07)

INDICATIVE, NON-AUTHORITATIVE: the same single laptop and colima VM as above, but **on AC power** and after the host had been idle. Raw files: `results/local-scale-r7/lead-final/` (with `tables.py`/`tables.md` built from the raw JSON) and `results/local-scale-r7/lead-ab/`.

**Binary.** After the review-fix pass the lead changed the access-log writer once more (no sleep while a backlog is queued, ACCEPTANCE 16.7), so the final `ferrum` binary is `7d57ec828985e735de4b6ba739bdd29e4f1b9bcda93db3e4678bca70b6ba6533` (image `ferrum-gateway:dev`), not `e22d92fe` (measurement pass) or `1474b373` (review-fix pass). The runs below are the only scale evidence on `7d57ec82`.

**Sweep, short timing (10 s warmup, 60 s window, 3 repetitions; not TDD timing), H1 1 KiB, 200 connections, TLS off, TIME_WAIT gate 200:**

| offered rps | achieved | errors / ok | p99 ms median (min..max) | generator lag p99 ms (max) | gateway CPU us/req | flagged reps |
|---|---|---|---|---|---|---|
| 4000 | 4000 | 0 / 719,999 | 2.243 (2.001..7.647) | 1.451 (2.626) | 62.4 (59.9..68.2) | 0 of 3 |
| 12000 | 12000 | 0 / 2,159,993 | 5.119 (2.495..25.251) | 1.528 (3.693) | 39.7 (39.7..40.2) | 0 of 3 |

At 12000 rps no repetition was flagged generator-limited here, against 3 of 5 (TLS off) in the measurement pass on battery; one repetition still had a 25 ms p99. With 3 short repetitions this does not settle the 12000 rps question; it is consistent with the hypothesis that host state (battery, load) contributed to the stalls in the measurement pass.

**100k connections, default timeouts (`--levels 100000 --rate 5000 --hold 60`, TIME_WAIT gate 0: every run started at 0/0):**

| run | established / alive | errors | p99 ms | max ms | generator lag p99 ms | gateway CPU jiffies | RSS peak MiB |
|---|---|---|---|---|---|---|---|
| 1 | 100000 / 100000 | 0 | 56.850 | 440.375 | 2.682 | 6333 | 2554 |
| 2 | 100000 / 100000 | 0 | 42.942 | 303.473 | 3.071 | 5750 | 2551 |
| 3 | 100000 / 100000 | 0 | 38.591 | 305.456 | 2.413 | 5826 | 2552 |

Held 3 of 3. The tail (p99 39-57 ms) is higher than the round-6 cooldown runs (4-8 ms, binary `ea6f1699`), so the lead checked whether round 7 regressed:

**Interleaved A/B, round-6 source vs round-7 source** (`lead-ab/`). Both binaries built the same way in `ferrum-linux-ci:local-arm64` (`cargo build --locked --release -p ferrum-bin`): A = `git archive fa6bdb2` -> `b38ca5a83922ab1e...` (the same sha as lane C's `ferrum-base`, so the build is reproducible), B = the final working tree -> `f661eef2bd3b3dbe...`; swapped into the scale volume before each run, order A B B A A B, same harness, TIME_WAIT 0/0 at every start, no host sleep (VM uptime advanced with wall time in every run):

| run | binary | p99 ms | max ms | generator lag p99 ms | gateway CPU jiffies | conntrack entries at start |
|---|---|---|---|---|---|---|
| 1 | A (round 6) | 60.269 | 384.739 | 2.179 | 6155 | 433 |
| 2 | B (round 7) | 41.606 | 280.343 | 2.528 | 5796 | 101,470 |
| 3 | B | 15.097 | 176.941 | 1.751 | 5573 | 101,498 |
| 4 | A | 14.077 | 201.378 | 1.805 | 5676 | 100,755 |
| 5 | A | 21.129 | 183.526 | 1.736 | 5718 | 100,823 |
| 6 | B | 15.482 | 267.473 | 1.852 | 5420 | 100,817 |

All 6 held 100,000 connections with 0 errors. Means: A 5850 jiffies, p99 14-60 ms; B 5596 jiffies, p99 15-42 ms. **No regression from round 6 to round 7**; B is equal or slightly lower, inside the run-to-run spread. The 100k tail on this host varies 14-60 ms between consecutive runs of the same binary; the round-6 cooldown runs (4-8 ms) reflect a better host state that this session did not reproduce. A leftover conntrack table (about 100k entries, which outlive the 60 s TIME_WAIT gate) is not the explanation either: run 1 started with 433 entries and had the highest p99. Cause of the spread: undetermined (hypothesis: host and VM scheduling on a busy laptop).

## Unfinished

- Round 7 measurements (section "Round 7: TDD section 16 timing runs on one host", plus "Round 7 lead verification on the final binary": no 100k regression against round 6 in an interleaved A/B, 100k tail 14-60 ms run to run for both binaries): the TDD 16 dimensions a single host can run were measured at TDD timing; still open: a quiet, AC-powered or dedicated host (12000 rps latency and the 100k tail are not interpreted), the 1 MiB saturation point, h2 at other rates, dedicated separate hosts and the NGINX baseline.
- Round 7: the per-request cost growth at 100k connections is analysed in `docs/benchmarks/per-request-cost.md` (profiles, one fixed inefficiency F-045, the rest is first touch of cold per-connection state); the TIME_WAIT carryover of `scale.py conns` is closed by the round-7 TIME_WAIT gate (section "Round 7 harness").
- After the round-6 lead verification: 100k at default timeouts held in 13 of 13 runs on the final production source, and the 100k tail latency and generator stalls in multi-level or back-to-back runs are explained by the generator's own TIME_WAIT carryover (section "Round 6 lead verification"). Still open: the harness drain wait for that carryover, a dedicated-host repetition, a sweep over the remaining TDD section 16 rates (2000, 12000) and connection counts, and the per-request cost growth at 100k connections.

- 72h soak, NGINX comparison, dedicated host, amd64 not done. Round 6 added `perf` profiles of the 100k hold phase (see that section); the sweep rows still use CPU per request from `/proc/<pid>/stat` only.
- RSS grows from 26 MiB (1000 routes idle) to 58-78 MiB after 33 applies; whether it is allocator retention or a leak was not determined.
- Connection ceiling above 100k not investigated. The fd pairing question is answered above (killer dup, not upstream pairing).
- The 100k connection level was re-run at default timeouts (see the review section): it does NOT hold reliably and the cause is undetermined. The sweep was re-run on the
  final binary with 10 s warmup, 60 s windows and 3 repetitions (section "Round 5 final binary" below), which is still short of the `--protocol tdd16` timing (60 s warmup,
  180 s windows, 5 repetitions, about 4.7 h for 7 rates x 2 TLS modes). `results/local-scale-r5/sweep1.log` is a 3-line partial run that was stopped (the host slept, then
  integration work shared the CPU) and is not used.
- The HTTP 400 under fd exhaustion from the round-4 dry run: explained as F-035 (a 400 logged for a client that had gone, see the F-034 section), fixed; not re-run under fd exhaustion.
