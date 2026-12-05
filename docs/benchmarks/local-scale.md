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
tests/linux/run.sh scale run sweep               # H1, 1 KiB, TLS off/on, offered rates 1k..12k
tests/linux/run.sh scale summary target/scale-results/<run>
tests/linux/run.sh scale down | clean
```

Wrap with `diskguard.sh 12`. Output: `target/scale-results/<UTC>/<scenario>.json` (each embeds `meta`: command,
git HEAD, binary sha256, build info, host/VM, container limits, ulimits, sysctls, conntrack max).

## Scenarios

- **conns (a)**: per level, a fresh gateway (limits.maxConnections = 1.1x level) with one listener port per 30000
  connections (ephemeral-port limit per destination). The generator ramps and primes every connection, then
  open-loop traffic rotates FIFO over all connections for `--hold` seconds. A level is "held" when >= 99% are
  established and alive at the end. Stepping stops at the first level not held; the record keeps connect errno
  counts, drops, gateway fd count, `/proc/<pid>/limits`, gateway log tail and `ss -s`. The root cause is not
  inferred by the harness. Gateway timeouts are raised via `FERRUM_HEADER_TIMEOUT_MS=120000` and
  `FERRUM_KEEPALIVE_TIMEOUT_MS=300000` (see Observations): total connection age must stay under 120 s.
- **rss (b)**: VmRSS read from `/proc/<pid>/status` after a 10 s idle settle, minimal config and 1000 routes.
- **apply (c)**: `gwlocal.py apply` inside the gateway container. Clock runs from "apply requested" (admin
  `PUT /v1/config` with If-Match, or atomic file rename + SIGHUP) to the first 200 on a new marker route through the
  data-plane listener (404 before). 3 warmup applies discarded, then >= 20 (default 30). With n < 100, p99 equals max.
- **errors (d)**: a 20 s baseline straight to the upstream, then the fixed-rate run (default 2000 rps, 200 conns,
  300 s) through the gateway. Gateway-caused error = any non-2xx/3xx, reset or timeout seen by the client against
  a healthy upstream; gateway `requests_total` deltas are recorded too.
- **sweep (e)**: H1 GET, 1 KiB, TLS off/on (self-signed P-256), offered rate steps, p50/p95/p99, approximate gateway
  CPU per request from `/proc/<pid>/stat`. Short; not the 60 s warmup / 180 s / 5 repetition protocol.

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

Observations: about 22.3 KiB of RSS and 2.0 gateway fds per client connection (each client connection ends up with its own idle upstream
connection, so nginx held about 100k connections too). The ceiling was not found: 100k was the largest level asked for, with no failures,
so the stretch target is met at this machine's limits (ulimit raised to 1048576, 4 listener ports, loadgen on the bridge). Limits not tested
above 100k. The conns scenario needed the timeout workaround; without it every connection older than 10 s is closed (see bug 1).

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
| 10k concurrent connections (MVP) | MET (indicative) | 10k held x3, 0 errors, 245 MiB RSS |
| 100k concurrent connections (stretch, documented OS limits) | MET (indicative) | 100k held x3, 0 errors, 2.2 GiB RSS; needs ulimit >= ~200k fds (2 fds/conn) and a port per 30k conns; not tested beyond 100k; held only with the timeout workaround (bug 1) |
| Idle RSS <= 50 MiB, minimal config | MET | 22.4 MiB (26.2 MiB with 1000 routes) |
| Config apply p99 <= 1 s, 1k routes | MET | max 32 ms over 90 applies per mode; excludes distribution |
| Gateway-caused errors < 0.1% | PRE-FIX: NOT MET at default config in the TLS sweep (0.11-0.25%), 0.012% in the 300 s plain run. POST-FIX (F-031): MET (indicative) | post-fix re-measurement: 0 lost requests of 600,779 in each of 3 x 300 s runs at default timeouts, and 0 errors in all 10 sweep steps (TLS off/on); see "Re-measurement after F-031". Idle recycling at 1000 requests/connection is gateway behaviour, not counted as an error, and is reported separately |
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
(10k-100k) were NOT re-run after the fix; they still carry the timeout workaround and the F-031 caveat. Nothing was re-run at the old default `FERRUM_HEADER_TIMEOUT_MS=10s` for idle connections other than through these runs.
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
3. `admin.persistenceDir` state overrides the config file on restart (harness wipes it).

Harness bugs fixed in this run: the gateway pid lookup picked an unreaped zombie of an earlier gateway (all RSS/fd/CPU samples were 0 in the first conns attempt, discarded);
now zombies are skipped. `--long-timeouts` option added for errors/sweep.

### Status of bug 1 (fixed after these measurements)

Fixed in `crates/ferrum-proxy/src/transport.rs` (the accept loop now sets the Pingora socket digest with the accepted peer, as Pingora's own listener does), tracked as F-031.
Regression tests: Rust `transport::tests::f031_plain_accept_records_peer_in_socket_digest` and `f031_tls_accept_records_peer_in_socket_digest` (`crates/ferrum-proxy/src/transport.rs`, run in `cargo test`; both fail with `None` instead of the client address when the `set_socket_digest` call is removed, verified), plus `f031_keepalive_survives_header_budget` and `f031_client_ip_is_per_connection` in `tests/security/security_suite.py` (the first fails on the old code at ~0.9 s with a 700 ms header budget;
the second needs a second loopback address and runs on Linux only). The error and sweep numbers were re-measured after the fix (section above); the conns levels were not (they still carry the workaround). Items 2 and 3 above remain observations (not changed). The controller 256Mi OOM is addressed by raising the chart default (`limits: 1Gi`, requests 128Mi); the controller's
memory growth at 5k+ routes itself is not profiled or reduced.

## Unfinished

- 72h soak, NGINX comparison, dedicated host, amd64 not done. No CPU profile: `perf` was not attempted (no profiling run); CPU per request from `/proc/<pid>/stat` only.
- RSS grows from 26 MiB (1000 routes idle) to 58-78 MiB after 33 applies; whether it is allocator retention or a leak was not determined.
- Connection ceiling above 100k, and per-connection upstream fd pairing (2 fds per client connection), not investigated.
- Sweep and errors repetitions: 30 s steps, not the 60 s warmup / 180 s / 5 repetitions protocol of docs/TDD.md section 16.
