# Performance and limits

This page explains what has been measured for Ferrum Gateway, how, and what the numbers do and do not show. It also lists the hard limits of the product and the knobs you can tune. Read it before you size a deployment or compare Ferrum with another proxy.

> **Warning:** Every number on this page is **indicative** and comes from **one shared laptop host** (an Apple M4 running a Linux VM). The load generator, the gateway and the upstream shared that machine. No dedicated-host benchmark exists, and **no NGINX comparison exists**: NGINX was only used as the fixture upstream. Do not read these figures as production capacity or as a claim that Ferrum is faster or slower than anything else.

## Where the evidence is

| Document | What it holds |
|---|---|
| [`docs/benchmarks/local-scale.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/benchmarks/local-scale.md) | Concurrent connections, idle RSS, config apply time, error rate, throughput and latency sweeps, the TDD section 16 runs. |
| [`docs/benchmarks/per-request-cost.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/benchmarks/per-request-cost.md) | Why a request costs more CPU at 100,000 open connections than at 200, with profiles. |
| [`docs/benchmarks/memory.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/benchmarks/memory.md) | Memory retention, data-plane and controller sizing, the effect of a memory limit. |
| [`docs/benchmarks/k8s-scale.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/benchmarks/k8s-scale.md) | 1,000 to 5,000 HTTPRoutes on a k3d cluster, behaviour at the route cap. |
| [`docs/benchmarks/k8s-churn-verify.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/benchmarks/k8s-churn-verify.md) | One-hour endpoint-churn soak and its staleness checks. |
| [`docs/ACCEPTANCE.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/ACCEPTANCE.md) | Sections 13 to 16 summarize rounds 4 to 7, with the exact binaries and what was superseded. |

## Test setup

Single host, three containers on one Docker bridge with disjoint CPU sets: the generator on 2 cores, the **gateway on 2 cores**, an `nginx` fixture upstream on 2 cores (1 KiB body, keep-alive). VM: 6 vCPU, about 11.6 GiB, native arm64 (no emulation). The generator is open loop (it keeps its schedule when the gateway is slow, which avoids coordinated omission). The host was not quiet: other work was running and some runs were on battery power. Results record the binary's SHA-256, the harness version and the gateway configuration.

## What was measured

### Concurrent connections

Held means at least 99% of connections established and alive after a 60 second hold with open-loop traffic over all of them, at **default timeouts**.

| Level | Result (indicative, single shared laptop host) |
|---|---|
| 10,000, 20,000, 50,000 | Held in 3 of 3 runs, 0 errors. Peak RSS about 280, 530 and 1,290 MiB. |
| 100,000 | Held in 3 of 3 runs on two different binaries, 0 errors. Peak RSS 2.49 to 2.57 GiB, about 1.0 descriptor per client connection (about 102,000 gateway descriptors). |

Latency at 100,000 connections is **not interpreted**: the generator itself stalled for up to about 1.9 s, and p99 varied from 14 to 60 ms between runs of the same binary. A level above 100,000 was not tried, so the ceiling was not found. Small sample, shared host: this shows 100k connections can be held, not a sustained rate at that scale. The earlier collapse at 100,000 connections (0 of 3 held) came from connection churn between the gateway and its upstream and was fixed by a larger upstream pool (`FERRUM_UPSTREAM_POOL_SIZE`).

### TDD section 16 matrix, one dimension at a time

The technical design (`docs/TDD.md` section 16) prescribes 60 s warmup, a 180 s window and 5 repetitions per step, open loop, with median and spread reported. These runs follow that protocol, but only **one dimension at a time**, not the full cross product (about 38 hours of runs).

| Dimension | Measured | Result |
|---|---|---|
| HTTP/1.1, 1 KiB, 200 connections, TLS off and on | 1,000 to 8,000 requests/s | Achieved equals offered. p99 about 2 to 3.4 ms, which is close to the generator and VM floor. |
| Same, 12,000 requests/s | one step | Throughput met, 0 errors, but latency not interpreted: most repetitions were flagged as generator-limited or host-disturbed. |
| 1 MiB responses | 400 requests/s (about 419 MB/s), TLS off and on | Achieved equals offered, p99 about 4 ms. Saturation not searched. |
| HTTP/2 (client side) | 4,000 requests/s, 50 connections times 10 streams | Achieved equals offered, p99 2.0 ms (h2c) and 2.4 ms (h2 over TLS). |
| 10, 100, 1,000 routes | 4,000 requests/s | No route-count effect above the noise. |
| 1,000 connections | 4,000 requests/s | Achieved equals offered, p99 about 1.9 ms. |

Across the 12 round-7 sweep steps (60 repetitions) there were **0 errors in 47,401,881 successful requests**, plus 0 errors in each of three 100k-connection runs. A 300 second run at 2,000 requests/s through the gateway (590,000 requests) also had 0 errors. These are results for this load shape on this host.

> **Note:** The HTTP/1.1 rate series mixes two binaries (rounds 6 and 7), and the final shipped binary was only re-checked with shorter runs. See ACCEPTANCE section 16 for which evidence applies to which build.

### CPU, memory and apply time

| Measure | Result (indicative, single shared laptop host) |
|---|---|
| Gateway CPU per 1 KiB request, TLS off | about 100 to 190 microseconds at 1,000 to 2,000 requests/s, 60 to 100 at 4,000 and 40 to 66 at 8,000 to 12,000 (the figure includes idle baseline, so it falls with rate) |
| Gateway CPU per 1 MiB request | about 670 microseconds (TLS off), 950 (TLS on) |
| Idle RSS, one route | 22.4 MiB (26.2 MiB with 1,000 routes) |
| Per held connection | about 22 to 26 KiB of RSS |
| Config apply, 1,000 routes | p99 32 ms over 90 applies per mode (admin `PUT` and SIGHUP), excluding distribution |
| Data plane at the 10,000-compiled-route cap | 67 to 74 MiB steady, 133 to 189 MiB peak while applying a snapshot |
| RSS after repeated applies | Plateaus at about 58 MiB after 1,000-route applies; classified as allocator retention, not a leak, but only over 300 applies |

### Per-request CPU findings

The study in `per-request-cost.md` asked why a request costs more at 100,000 open connections. Findings (single host, shared, interleaved A/B runs):

- At 5,000 requests/s the gateway spent about 64 to 77 microseconds per request at 200 connections and 95 to 103 at 100,000.
- **Idle connections cost almost nothing**: 100,000 idle connections burned about 2 to 3 ms of CPU per second. The extra cost is paid on **cold connections** (first touch of per-connection memory), spread across Pingora, tokio and the kernel. No single Ferrum function grows.
- The access log cost one wake-up and one `write` per request (about 17% of CPU samples at 200 connections). The writer now batches; CPU per request fell about 17% at 200, 10,000 and 50,000 connections, with no measurable gain at 100,000.
- The remaining growth is inherent to Pingora 0.9.1, tokio and the kernel, and is documented with an upstream recommendation. `_RJEM_MALLOC_CONF=thp:always` gave about 5% in two pairs and is not recommended as a default.

### Kubernetes

On a k3d cluster in the same VM (indicative): 1,000 HTTPRoutes were all accepted and serving about 21 s after one `kubectl apply`, and 4,000 about 42 s. The data plane serves up to 10,000 compiled routes (two rules per HTTPRoute, so 5,000 such HTTPRoutes); beyond the cap the newest routes are left out with `Accepted=False`, reason `RouteLimitExceeded`, and the rest keep serving. A one-hour endpoint-churn run (1,196 churn actions, 540,000 requests) had 0 errors, endpoint removals visible in at most 0.21 s, and no restarts. That run has one seed and one hour, so it is control-plane stability evidence, not a soak.

## Limits you will hit

| Limit | Value | Notes |
|---|---|---|
| Routes per configuration | 10,000 | Validation error above it. On Kubernetes the cap is on compiled routes per Gateway (also a 1,000,000-byte Secret cap). |
| Certificates per HTTPS listener | 64 | Including the legacy pair. |
| Config file size | 1 MiB | Admin upload cap defaults to 1 MiB (at most 16 MiB). |
| Concurrent connections | `limits.maxConnections`, default 10,000 | Restart to change. Each needs about one descriptor. |
| Concurrent requests | `limits.maxInFlight`, default 10,000 | Over the cap returns 503. |
| Metric labels | 128 routes, 128 upstreams, 64 tenants (at most 256) | Then `<overflow>`. See [Metrics](../reference/metrics.md#label-cardinality-caps). |
| Tenants | 256 | Tenant routes share the 10,000 route cap. |
| Mirrors | 8 per route, 64 in flight per process | Dropped, never queued. |
| Connection recycling | after 1,000 requests | The gateway closes a keep-alive connection after 1,000 requests; clients must reconnect transparently. |

## Tuning knobs

| Knob | Effect | Guidance |
|---|---|---|
| `limits.maxConnections`, `limits.maxInFlight` | Admission caps | Size from your descriptor limit and memory (22 to 26 KiB per connection). |
| `FERRUM_UPSTREAM_POOL_SIZE` (1024) | Idle upstream connections per listener | Raise it when bursts are wider than the pool and `ss -s` shows TIME_WAIT churn towards upstreams. |
| `FERRUM_KEEPALIVE_TIMEOUT_MS` (30000), `FERRUM_HEADER_TIMEOUT_MS` (10000) | Idle and slow-client budgets | Longer keep-alive lowers reconnect cost for idle-heavy clients but holds memory longer. |
| `retry.budgetPercent`, `backendTimeoutMs` | Retry load and per-attempt time | Keep retries a small fraction of traffic. |
| `limits.maxBodyBytes`, `maxHeaderBytes` | Per-request memory | Header memory is bounded by `maxConnections` times 1 MiB at worst ([Security hardening](security.md#limits-and-slowloris-budgets)). |
| `_RJEM_MALLOC_CONF` | jemalloc behavior (Linux) | `background_thread:true` returns idle memory sooner. |
| Descriptor limit | Connection ceiling | Raise the hard `nofile` limit ([Production checklist](production.md#file-descriptors)). |
| Data-plane memory request/limit (Helm `dataPlane.resources`) | Scheduling and OOM risk | Use the sizing heuristic in the chart; do not set a tight limit. |

## What has not been measured

- Any comparison with NGINX or another gateway (the PRD's relative targets are unmeasured).
- Dedicated hosts, matched CPU, separate load-generator hosts.
- A 72-hour soak (the longest runs are about 36 minutes standalone and one hour on Kubernetes).
- The full TDD section 16 cross product, 1 MiB saturation, HTTP/2 at other rates, latency at 12,000 requests/s and at 100,000 connections.
- linux/amd64 performance (CI only runs the tests there).
- A real leader loss for the controller's admission fix.

## Reproduce

The harness lives in [`tests/scale`](https://github.com/aupv9/ferrum-gateway/tree/main/tests/scale) and runs through [`tests/linux/run.sh`](https://github.com/aupv9/ferrum-gateway/blob/main/tests/linux/run.sh) in a Linux container (it needs Docker, a lot of disk, and a quiet machine). From the repository root:

```sh
tests/linux/run.sh scale up                      # build the release binary into a volume
tests/linux/run.sh scale run all --quick         # small dry run first
tests/linux/run.sh scale run conns --levels 10000,20000,50000,100000 --rate 5000 --hold 60
tests/linux/run.sh scale run sweep --protocol tdd16 --rates 1000,2000,4000,8000 --tls both --sweep-conns 200
tests/linux/run.sh scale run rss                 # idle RSS
tests/linux/run.sh scale run apply --routes 1000 --applies 30 --mode both
tests/linux/run.sh scale summary target/scale-results/<run>
tests/linux/run.sh scale down
```

Results land in `target/scale-results/<UTC>/` as JSON with the binary hash and environment. The Kubernetes scripts are `tests/scale/k8s_churn.sh` and `tests/scale/k8s/churn_verify.py`. For results you can compare with these, keep the generator, the gateway and the upstream on separate hosts, and keep the host idle.
