# Distributed rate limiting (FR-19): cost, capacity and pilot gates (RL-11)

INDICATIVE, NON-AUTHORITATIVE. One 4-vCPU Linux VM (Intel Xeon @ 2.30 GHz, kernel 6.18.44, no
containers). The load generator, the upstream, three gateway processes and Redis share the host,
each pinned to its own CPU set; Redis (7.0.15, TLS, the RL-08 fixture) is reached over loopback, so
"Redis in the same zone" is here "Redis on the same host", which is the most favourable network
case. Absolute numbers are not capacity numbers for separate hosts; the comparisons that matter
were run interleaved so that both sides saw the same host state.

Correctness review: [`distributed-rate-limit-review.md`](distributed-rate-limit-review.md).

## Short answer

- **Pilot gates (2,000 rps, equal load).** Added p99 with Redis on the same host: **pass**
  (+0.4 to +1.2 ms against the 5 ms target, worst single pairing 2.8 ms). Zero unexpected `busy` or
  fail-open: **pass** (0 of about 3 million checks, and 0 at every capacity point). Disabled-path p99
  and CPU/request regression at most 5% against the base: **inconclusive** (medians +3.4%/+0.6% p99
  and +2.4%/-10.7% CPU, balanced/skewed, but the host's run-to-run spread is 12-30%, more than the
  5% the gate must resolve; no regression is visible at the 10-15% this host can resolve).
- **Capacity envelope (this host).** Three gateways and Redis on two shared vCPUs (CPU set `2,3`)
  serve a distributed check on every request with p99 medians at or below 3.1 ms up to 10,000
  requests per second, 4-6 ms (with outlier runs up to 175 ms) at 12,000-14,000, and saturate at about 14,000-16,000: from
  there the gateways' CPU stops growing (about 1.45 cores, Redis about 0.4 core, so the CPU set is
  full) and p99 goes to tens of milliseconds, then seconds. Achieved throughput stays at the
  offered rate until 20,000 (open loop, requests queue). Without distributed limits the same
  gateways serve 20,000 requests per second at p99 3 ms with 1.3 cores (the generator was then the
  limit). Redis itself is far from saturated: 0.41 core and 14-17 us per `EVALSHA` at 16,000-20,000
  checks per second, consistent with the F-048 spike envelope (about 40,000-54,000 checks per second
  per primary on a shared host). On this host the limit is the gateways' CPU per check, not Redis.
- **Cost of a check.** At equal load a distributed check adds 0.2-1.2 ms to p99 (all runs below
  the 5 ms gate) and about 55-125 us of gateway CPU per request (TLS write and read on the pooled
  connection, the hand-off to the `ferrum-ratelimit` runtime and back), which at low rates roughly
  doubles the gateway's CPU per request (2,000 rps: 223 against 111 us; 10,000 rps: 129 against
  73 us; per-request cost falls with load as wake-ups batch). Redis spends 15-37 us of command
  time per check (`usec_per_call`) and 20-65 us of process CPU (TLS and I/O included).
  `hot` (one key) and `many` (1000 keys) cost the same within noise. RSS grows by about 2-3 MiB per
  gateway (30.5 to 32-34 MiB) and one thread (the `ferrum-ratelimit` runtime).
- **Sustained load: pass.** A 300/s, burst 50 policy under 900 rps (3x, skewed 90/10 over three
  gateways) for 60 s measured by Redis `TIME`: 18,001 upstream hits for 18,000.5 replenished tokens
  (100.0%, at most burst + rate x time), zero backend errors, only 200 and 429.
- **Ten outage/recovery cycles: pass.** Fail-closed route 503, fail-open route served, the breaker
  closed 2.27-2.28 s after every restore, and after every recovery in-flight checks were 0-1, pool
  connections 1 per gateway, fds 37 (one gateway 38 after cycle 10), threads 10 and Redis clients 4:
  no growth.
- **Findings.** F-1 (Low, fixed here): stale connection and breaker gauges after the last entry is
  removed. F-2 (Medium, RL-03, fixed after this report in `740445d` by TCP keepalive, a 30 s idle cap
  and a neutral breaker verdict for a silent loss on a long-idle connection): silently dropped idle
  Redis connections were reused and opened the breaker while Redis was healthy. Details,
  reproduction and the before/after numbers in the review.

## Method

- **Topology.** CPU 0: open-loop generator (`tests/scale/loadgen.py`, intended-send-time latency,
  one process per 6,000 rps, 60 client connections in total, reconnecting when the gateway closes a
  keep-alive connection, which it does after about 1,000 requests). CPU 1: the upstream (two Python
  asyncio processes on one `SO_REUSEPORT` port, 1 KiB keep-alive responses). CPUs 2,3: three
  independent `ferrum run` gateway processes (standalone config, one listener each) and the Redis
  fixture (TLS 1.3, real certificate verification, the design section 4.1 ACL user). Backend
  defaults: `timeoutMs` 50, `maxConnections` 8, breaker 5 failures / `openMs` 5000.
- **Routes.** 1,000 path-prefix routes on every gateway; the generator spreads requests over all of
  them in every mode, so routing work is identical and only the rate-limit binding differs.
- **Modes.** `base`: the base binary (`0c4b4b8`, before FR-19), no limit. `disabled`: the candidate
  binary, the same configuration. `local`: candidate, FR-13 `rateLimit` (1e6/1e6) on every route.
  `hot`: candidate, one distributed entry binding every route (one Redis key). `many`: candidate,
  one entry per route (1,000 keys). Distributed entries use rate = burst = 1e6 and
  `failureMode: closed`, so nothing is denied: they measure the cost of the check.
- **Shapes.** `balanced`: equal connections per gateway. `skewed`: 90% of the connections (and the
  requests) on gateway 0, 5% each on the others.
- **Binaries.** `cargo build --release --locked --offline -p ferrum-bin`, `CARGO_INCREMENTAL=0`.
  Base `0c4b4b8` (from a `git worktree` with its own target directory, both removed afterwards):
  sha256 `2df0166c924996b1a7309d298b200f7c6311186d823065f5ef67a000e7e42f0a`. Candidate `9628a17`:
  sha256 `bc838832c1f0a6cff513e6b0e7dce9d05493dc86fa7eb0d2be4196789b6c73c7`. The review fix F-1
  (gauge publication on apply and reload only) is not in the measured binary.
- **Measures.** Latency, achieved rps and errors from the generator. Gateway CPU per request =
  delta utime+stime of all three gateways (from `/proc`, every second) / delta upstream hits over
  the steady window; `/metrics` is scraped only before and after the window, because rendering it
  costs gateway CPU and the candidate renders more series. Redis CPU from `/proc` and `INFO cpu`,
  `EVALSHA` calls and `usec_per_call` from `INFO commandstats`, connected clients. FR-19 outcomes and
  reasons (`allowed`, `denied`, `busy`, `failed_open`, `failed_closed`, `bypass`) from the gateways'
  `distributed_rate_limit_checks_total` deltas. Host busy and steal fractions from `/proc/stat`
  (steal stayed at 0.4-2.4%).
- **Load levels.** Regression comparison at 2,000 rps (about 0.3 of the gateways' two cores for
  `base`/`disabled`, 0.5 for `hot`/`many`, Redis 0.15 core: well below saturation). Capacity in a
  separate sweep, 2,000 to 20,000 rps.
- **Deviations from the TDD section 16 protocol** (separate hosts; 60 s warm-up, at least 180 s
  measured, at least 5 repetitions): one host (see the banner); comparison runs use a 15 s warm-up
  and a 60 s measured window, 10 (`base`, `disabled`) or 5 (other modes) interleaved repetitions
  (order reversed on every repetition); the sweep uses 5 s + 20 s and 3 repetitions. HTTP/1.1 only, TLS off on the client
  side, 1 KiB responses, 1,000 routes. No NGINX baseline (not a question here).
- **Verdict rules** (`report`): a relative gate needs at least 3 runs per side; it fails when the
  median regression exceeds 5% and even the best candidate run is above the worst base run by more
  than 5%; it is inconclusive when the run-to-run spread (IQR/median with 4 or more runs, else
  range/median) of either side exceeds 10% or the median regression exceeds 5% without that
  separation; else it passes. Per-repetition paired differences (interleaved neighbours) are shown
  next to it, and with 5 or more runs per side a percentile bootstrap 90% interval of the ratio of
  medians (context, not part of the verdict). The added-latency gate compares medians and also
  reports the worst pairing (slowest candidate run minus fastest `disabled` run); it passes when
  both are at most 5 ms.
- **Commands** (from the repository root; `BIN=` the scratch binaries):

  ```
  S=tests/scale/distributed_rate_limit.py; R=docs/benchmarks/results/distributed-rate-limit
  python3 -B $S compare --cand $BIN/ferrum-cand --base $BIN/ferrum-base --out $R/compare --rate 2000 --reps 5 --warmup 15 --duration 75
  python3 -B $S compare ... --reps 10 --modes base,disabled          # resumes; adds repetitions 6-10
  python3 -B $S sustain --cand $BIN/ferrum-cand --out $R/sustain --hold 60
  python3 -B $S outage  --cand $BIN/ferrum-cand --out $R/outage --cycles 10
  python3 -B $S sweep   --cand $BIN/ferrum-cand --out $R/sweep --rates 2000,4000,6000,8000,10000 --reps 3
  python3 -B $S sweep   ... --rates 12000,14000,16000,20000 --reps 3
  python3 -B $S report  $R/compare --out-file $R/compare/tables.md     # likewise for sweep
  ```

## Regression comparison at 2,000 rps

Medians over the repetitions (min..max in brackets); `base` and `disabled` 10 interleaved runs
each, the other modes 5 (repetitions 1-5 ran all five modes interleaved, 6-10 only `base` and
`disabled`). Achieved rate 2,000.0 in every run; zero errors in every run (the generator's
reconnects after the gateway closes a connection at about 1,000 requests are not errors).
FR-19 outcomes: every check `allowed`; zero `busy`, `failed_open`, `failed_closed` or bypass.
Full table with p50/p95, host busy/steal and per-mode spreads: `results/distributed-rate-limit/compare/tables.md`.

| shape | mode | runs | p50 ms | p95 ms | p99 ms | gw CPU us/request | gw RSS MiB | Redis cores | `EVALSHA` us/call | checks |
|---|---|---|---|---|---|---|---|---|---|---|
| balanced | base | 10 | 0.750 | 1.520 | 2.742 (1.933..4.266) | 136.1 (126.6..174.8) | 30.3 | - | - | - |
| balanced | disabled | 10 | 0.768 | 1.621 | 2.837 (2.148..3.950) | 139.4 (126.3..178.3) | 30.6 | - | - | - |
| balanced | local | 5 | 0.793 | 1.719 | 3.112 (2.865..3.885) | 148.0 (137.9..162.5) | 32.6 | - | - | - |
| balanced | hot | 5 | 0.774 | 2.122 | 4.055 (2.754..4.945) | 235.4 (228.9..281.2) | 32.3 | 0.14 | 33.5 | 750,898 allowed |
| balanced | many | 5 | 0.790 | 2.025 | 3.904 (3.257..4.460) | 250.8 (224.0..290.6) | 32.8 | 0.15 | 35.6 | 750,899 allowed |
| skewed | base | 10 | 0.746 | 1.582 | 2.612 (1.990..3.647) | 121.6 (92.7..130.9) | 31.1 | - | - | - |
| skewed | disabled | 10 | 0.722 | 1.491 | 2.627 (1.814..3.704) | 108.6 (95.3..141.2) | 31.5 | - | - | - |
| skewed | local | 5 | 0.774 | 1.621 | 2.920 (2.155..3.679) | 127.1 (107.8..129.2) | 33.5 | - | - | - |
| skewed | hot | 5 | 0.760 | 1.850 | 3.251 (2.705..3.939) | 194.4 (177.3..215.9) | 32.9 | 0.12 | 30.2 | 750,896 allowed |
| skewed | many | 5 | 0.761 | 1.807 | 3.011 (2.761..3.658) | 188.2 (173.1..204.2) | 33.8 | 0.13 | 32.5 | 750,894 allowed |

Other observations from the same runs: the gateways' pools held 7-8 connections each when
balanced (the two lightly loaded gateways 3 when skewed; Redis clients 25 and 15 including the
fixture's admin connection); `EVALSHA` `failed_calls` were 1-5
per run (each run starts a fresh Redis, so the first concurrent checks meet `NOSCRIPT`, load the
script and resend, as designed); the mean check duration from `distributed_rate_limit_check_duration_seconds` was
0.23-0.30 ms. Gateway threads 9 (`base`, `disabled`, `local`) and 10 with a backend.

## Pilot gates

At 2,000 rps (equal sub-saturation load), candidate `9628a17` against base `0c4b4b8`. "Interval"
is a percentile bootstrap 90% interval of the ratio of medians (context only; the verdict follows
the rules under Method).

| gate | shape | base / reference | candidate | delta | verdict | why |
|---|---|---|---|---|---|---|
| disabled-path p99 regression at most 5% | balanced | 2.74 ms (1.93..4.27) | 2.84 ms (2.15..3.95) | +3.4% | **inconclusive** | spread (IQR/median) 15% > 10%; paired median +1.9%; interval -7.6%..+15.0% |
| disabled-path p99 regression at most 5% | skewed | 2.61 ms (1.99..3.65) | 2.63 ms (1.81..3.70) | +0.6% | **inconclusive** | spread 30%; paired median -9.3%; interval -20.9%..+10.3% |
| disabled-path CPU/request regression at most 5% | balanced | 136.1 us (126.6..174.8) | 139.4 us (126.3..178.3) | +2.4% | **inconclusive** | spread 13%; paired median +2.8%; interval -6.6%..+11.7% |
| disabled-path CPU/request regression at most 5% | skewed | 121.6 us (92.7..130.9) | 108.6 us (95.3..141.2) | -10.7% | **inconclusive** | spread 12%; paired median -2.1%; interval -15.4%..+4.2% |
| added p99 at most 5 ms, Redis on the same host (hot) | balanced | 2.84 ms (`disabled`) | 4.05 ms | +1.22 ms | **pass** | worst pairing 2.80 ms |
| added p99 at most 5 ms (many) | balanced | 2.84 ms | 3.90 ms | +1.07 ms | **pass** | worst pairing 2.31 ms |
| added p99 at most 5 ms (hot) | skewed | 2.63 ms | 3.25 ms | +0.62 ms | **pass** | worst pairing 2.12 ms |
| added p99 at most 5 ms (many) | skewed | 2.63 ms | 3.01 ms | +0.38 ms | **pass** | worst pairing 1.84 ms |
| zero unexpected `busy` or fail-open | both | - | 0 of 3,003,587 checks | - | **pass** | every check `allowed`; also 0 at every sweep point up to 20,000 rps |
| added p99 at most 5 ms, sweep | balanced | `disabled` | `hot`/`many` | +0.2..+1.2 ms up to 10,000 rps | **pass** up to 10,000 rps | above about 12,000 rps this host saturates (capacity, not a regression gate) |

Disabled-path verdict: every point estimate is within the 5% target except one that is better
(-10.7%), and no comparison shows a regression, but this host's run-to-run spread (12-30% IQR/median
even with 10 interleaved runs) is larger than the 5% the gate asks to resolve: the bootstrap
intervals exclude regressions above roughly 10-15%, not above 5%. Per the plan, noisy results are
inconclusive. Code reading supports a negligible cost: on a route without a binding the request
path adds a test of the route's `distributed` option (`crates/ferrum-proxy/src/lib.rs`, before the
mirrors) and `None` checks when logging, and the access-log line is byte-identical to the base's
(compared in the runs' kept log heads); every commit between base and candidate is FR-19 work. Closing this gate needs the
TDD section 16 protocol on a quiet dedicated host (separate generator, 180 s windows).

## Capacity sweep (balanced, candidate, 3 repetitions per point)

p99 is the median of the three runs (range in brackets). Gateway cores = all three gateways
together; the gateways and Redis share CPUs 2 and 3 (2 cores). Every run had zero errors and every
distributed check was `allowed`; "lag" marks runs where the generator's dispatch lag p99 exceeded
its threshold, which here is the gateways' backlog (the generator's own CPU stayed at 0.58-0.75 of
CPU 0 in those runs), not a generator limit.

| offered rps | disabled p99 ms | hot p99 ms | many p99 ms | gw cores disabled / hot / many | Redis cores (hot / many) | `EVALSHA` us/call (hot / many) |
|---|---|---|---|---|---|---|
| 2,000 | 1.8 (1.7..2.1) | 2.5 (1.9..2.8) | 3.0 (2.5..3.9) | 0.22 / 0.45 / 0.47 | 0.13 / 0.15 | 29.9 / 37.3 |
| 4,000 | 1.9 (1.9..2.6) | 2.4 (2.3..2.7) | 3.0 (1.8..4.0) | 0.39 / 0.76 / 0.79 | 0.23 / 0.23 | 27.3 / 29.7 |
| 6,000 | 2.3 (1.7..3.7) | 3.1 (2.5..3.7) | 3.1 (1.9..5.8) | 0.55 / 1.06 / 1.09 | 0.27 / 0.29 | 25.1 / 27.9 |
| 8,000 | 1.9 (1.6..3.3) | 2.0 (2.0..2.4) | 2.5 (1.8..2.9) | 0.63 / 1.23 / 1.21 | 0.30 / 0.32 | 21.7 / 23.2 |
| 10,000 | 1.7 (1.7..1.8) | 2.8 (2.6..3.4) | 2.5 (2.4..3.2) | 0.73 / 1.29 / 1.32 | 0.34 / 0.34 | 19.8 / 20.9 |
| 12,000 | 2.3 (1.9..5.0) | 4.1 (3.4..175) lag 1/3 | 6.0 (3.7..6.6) | 0.96 / 1.40 / 1.40 | 0.35 / 0.37 | 17.0 / 18.9 |
| 14,000 | 2.4 (2.0..2.5) | 4.9 (3.3..16.4) lag 1/3 | 4.3 (3.7..54.3) lag 1/3 | 1.05 / 1.42 / 1.45 | 0.37 / 0.39 | 16.0 / 17.3 |
| 16,000 | 1.9 (1.7..4.2) | 15.1 (4.8..54.5) lag 2/3 | 275 (5.1..807) lag 2/3 | 1.25 / 1.48 / 1.44 | 0.39 / 0.40 | 14.4 / 16.6 |
| 20,000 | 3.0 (2.2..3.3) | 4,873 (808..10,042) lag 3/3 | 2,748 (2,169..4,197) lag 3/3 | 1.28 / 1.47 / 1.47 | 0.39 / 0.41 | 15.2 / 16.4 |

Reading:

- Up to 10,000 rps the p99 medians of all three modes stay at or below 3.1 ms (single runs up to
  5.8 ms); the distributed modes use 1.8-2x the gateway CPU of `disabled`.
- At 12,000-14,000 the CPU set approaches its limit (gateways 1.40-1.45 cores + Redis 0.35-0.39):
  p99 medians 4-6 ms, single runs up to 175 ms.
- At 16,000 and above `hot` and `many` are saturated (gateway CPU flat at 1.44-1.51 cores, p99 15 ms
  to 10 s, one `hot` run at 20,000 achieved only 15,090 rps). `disabled` still has headroom at
  20,000 (1.28 cores, p99 3.0 ms; generator CPU 0.91-0.95 of its core, so the generator limits).
- **Planning figure.** On one shared 2-vCPU slice, about 10,000 checked requests per second for
  three gateways at p99 below 3 ms; about 12,000 with p99 around 5 ms. The per-check CPU on the
  gateway (about 55-125 us) is what to budget per data-plane replica: at 1,000 checked rps per replica
  that is 0.06-0.13 of a core. Redis process CPU per check fell from about 65 us at 2,000 checks
  per second to about 20 us at 20,000 (0.13 and 0.41 core), so one Redis core serves roughly
  50,000 checks per second at high load, in line with F-048 (40,000-54,000), and far above what
  one pilot Gateway is expected to send. `busy`, `failed_open` and `failed_closed` stayed at zero at every point
  measured, saturation included: the limit was CPU (gateway threads, the rate-limit runtime and
  Redis share the CPU set), and the pool (8 connections per gateway) never answered `busy`.

## Sustained load (60 s, Redis `TIME`)

| item | value |
|---|---|
| policy | one entry on the gateways' only route, 300/s, burst 50, `failureMode: closed`, shared by three gateways |
| offered | 900 rps for 80 s, one request per connection, 90/5/5 over three gateways; the window starts after 8 s (the bucket has drained) |
| server elapsed (Redis `TIME`) | 60,001,771 us |
| replenished tokens (rate x elapsed) | 18,000.5 |
| upstream hits (= consumed) | 18,001 (100.0%, gate at least 95%) |
| upper bound (burst + rate x elapsed) | 18,050 (not exceeded) |
| `EVALSHA` executions | 54,002 (allowed 18,001 + denied 36,004 + 0 errors) |
| per gateway (allowed / denied) | 16,150 / 32,455; 978 / 1,722; 873 / 1,827 |
| client statuses (whole 80 s) | 200: 24,048, 429: 47,952, nothing else; p99 2.80 ms |
| verdict | **pass** (at least 95% consumed, within the bound, no backend failure, only 200/429) |

The generator opens one connection per request: every 429 closes the client connection
(review observation O-1), so a keep-alive generator turns into a reconnect storm against a denying
policy.

## Ten outage/recovery cycles

Two routes on three gateways, one `failureMode: closed`, one `open`, 300 rps over both. Each cycle:
the shim resets every connection and refuses new ones for 3 s, then lets them through; the driver
waits until all breakers are closed plus 2 s.

| cycle | breaker closed after restore (s) | in-flight after | pool connections after | fds after | threads | Redis clients |
|---|---|---|---|---|---|---|
| 1 | 2.28 | 1/0/0 | 1/1/1 | 37/37/37 | 10/10/10 | 4 |
| 2 | 2.28 | 0/0/0 | 1/1/1 | 37/37/37 | 10/10/10 | 4 |
| 3 | 2.28 | 0/0/0 | 1/1/1 | 37/37/37 | 10/10/10 | 4 |
| 4 | 2.28 | 0/1/0 | 1/1/1 | 37/37/37 | 10/10/10 | 4 |
| 5 | 2.28 | 0/0/0 | 1/1/1 | 37/37/37 | 10/10/10 | 4 |
| 6 | 2.28 | 0/0/0 | 1/1/1 | 37/37/37 | 10/10/10 | 4 |
| 7 | 2.27 | 1/0/0 | 1/1/1 | 37/37/37 | 10/10/10 | 4 |
| 8 | 2.28 | 0/0/0 | 1/1/1 | 37/37/37 | 10/10/10 | 4 |
| 9 | 2.28 | 1/0/0 | 1/1/1 | 37/37/37 | 10/10/10 | 4 |
| 10 | 2.28 | 0/0/0 | 1/1/1 | 38/37/37 | 10/10/10 | 4 |

Baseline before the first cycle: in-flight 0/0/1, 1 connection per gateway, fds 37, threads 10,
Redis clients 4. Totals per gateway over the run: `failed_closed/breaker_open` about 2,500,
`failed_closed/tls` 20 and `/io` 5-7 (the first failures of each cycle that open the breaker; the
fixture's refused connects show up as `tls`, review O-3), the fail-open route the same as
`failed_open`. Client: 200 x 46,431, 503 x 7,569 (only on the closed route), p99 4.15 ms. The breaker
closes about 2.3 s after a restore because it opened at the start of the 3 s outage and `openMs`
is 5 s; recovery came on the first half-open probe every time. Verdict: **pass** (every cycle
recovered, in-flight back to at most 1, connections within `maxConnections`, no fd, thread or
Redis-client growth).

## Unrun checks and limits

- Separate generator, gateway, upstream and Redis hosts, and a real network RTT to Redis (all
  loopback here). The added latency on a real network adds at least one RTT per checked request.
- The full TDD section 16 timing (60 s warm-up, 180 s windows): shortened to keep the runs
  interleaved within one session; the spread is reported instead. This is what leaves the
  disabled-path gates inconclusive: they need a quiet dedicated host to resolve 5%.
- The sweep has no `base` points (the regression question is answered at 2,000 rps) and no
  `skewed` points (the 2,000 rps comparison covers the shape).
- No profile of where the per-check gateway CPU goes (`perf` is not installed on this host).
- HTTP/2 clients, TLS on the client side, larger bodies, 10 or 100 routes.
- Kubernetes (RL-10 ran cases F and G on a cluster).
- A Redis failover or a real idle-timeout middlebox (F-2 was simulated with the fixture shim).

## Raw results

`docs/benchmarks/results/distributed-rate-limit/`: `compare/` (one `run-*.json` and `loadgen-*.json`
per run, `meta.json`, `tables.md`), `sweep/` (same), `sustain/sustain.json` and
`sustain-client.json`, `outage/outage.json` and `outage-client.json`, `review/` (the review's
reproductions). Gateway access logs (one line per request) were deleted after each run; the first
lines of each log are kept in the run JSON.
