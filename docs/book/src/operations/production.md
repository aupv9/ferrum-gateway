# Production checklist

This page is a checklist for running Ferrum Gateway in production: topology, resource limits, timeouts, exposure of the admin API, TLS, monitoring and upgrades. Use it before you send real traffic through a deployment, and again when you change its shape.

Ferrum is version 0.1.0 and pre-1.0. The checklist ends with [known limitations](#known-limitations) that you should weigh before depending on it.

## Topology

- [ ] **Run at least two replicas.** The project makes no availability promise for a single instance. Put them behind a load balancer or a Kubernetes Service. The Helm chart defaults to 2 data-plane replicas and 2 controller replicas and ships a PodDisruptionBudget.
- [ ] **Remember that state is per process.** Local rate limits, retry budgets, circuit breakers and health state are local to each replica. With N replicas a `requestsPerSecond: 100` limit admits up to about N times 100 requests per second in total. A [distributed rate limit](../guide/distributed-rate-limiting.md) (pilot) is the exception: it is shared through Redis.
- [ ] **Keep every replica on the same configuration.** In standalone mode there is no distribution layer: apply the same file (or the same admin API call) to every instance. On Kubernetes the controller does this for you through a per-Gateway Secret; see [Data-plane provisioning](../kubernetes/data-plane.md).
- [ ] **Roll the controller and its data planes from the same image tag.** The controller emits fields that an older data-plane image rejects as unknown. The Helm chart does this for you.

## Process and host

### File descriptors

Each proxied client connection holds one descriptor, plus pooled upstream connections and listener sockets. At start the binary raises its own soft `RLIMIT_NOFILE` to the hard limit, capped at 1,048,576, and logs the change. It cannot raise the hard limit.

- [ ] Make sure the **hard** limit is high enough: at least twice your peak connection count plus headroom. In Docker use `--ulimit nofile=1048576:1048576`; in systemd `LimitNOFILE=1048576`; on Kubernetes the node's container runtime default applies (usually high enough, but check `/proc/1/limits` in a pod).
- [ ] Watch the start-up log. A line `open-file limit is N; ... about N/2 concurrent connections will exhaust it` means the hard limit is too low. When descriptors run out the gateway counts `accept_errors_total` and `upstream_local_errors_total` and keeps serving, but new connections fail.
- [ ] Size `limits.maxConnections` below the descriptor limit. A connection over the cap is closed at accept (`connections_rejected_total`).

### CPU and memory

Measured on one shared laptop (indicative, see [Performance and limits](performance.md)): an idle gateway with one route uses about 22 MiB of RSS (26 MiB with 1,000 routes), and every held client connection adds roughly 22 to 26 KiB. 100,000 held connections used about 2.5 GiB. A data plane at the 10,000 compiled-route cap used 67 to 74 MiB steady and 133 to 189 MiB while a new snapshot was applied.

- [ ] Set a memory **request** from your route count and connection count. The Helm chart's starting heuristic for a limit is `1.25 x (30 MiB + 16 KiB x compiled routes + 26 KiB x peak concurrent connections)` plus any tmpfs use. It is a heuristic, not a guarantee: validate it under your own load.
- [ ] Be careful with memory **limits**. A limit that is too small kills the pod when connections spike (a 128 MiB limit was OOM-killed at 5,000 held connections; 256 MiB held them). The chart sets a request and no limit on the data plane for this reason.
- [ ] Plan CPU from the per-request figures in [Performance and limits](performance.md) (about 40 to 110 microseconds of gateway CPU per 1 KiB request on the test host, depending on rate and connection count). Treat them as an order of magnitude, not a capacity plan.

### Container hardening

The image runs as UID 65532 and the example in `deploy/docker/README.md` runs with `--read-only --cap-drop=ALL --security-opt=no-new-privileges`. Mount config and certificates read-only. If you use the admin API with `persistenceDir`, that directory must be writable.

## Timeouts and budgets

Defaults are safe starting points. Review them against your clients and upstreams.

- [ ] **Route deadlines.** `timeoutMs` (default 30,000) bounds the whole request. Set it per route to the longest legitimate request, and `backendTimeoutMs` to bound one attempt so retries fit inside the deadline. WebSocket and gRPC streams need a larger value ([WebSocket and gRPC](../guide/websocket-grpc.md)).
- [ ] **Slow clients.** `FERRUM_HEADER_TIMEOUT_MS` (10 s), `FERRUM_KEEPALIVE_TIMEOUT_MS` (30 s) and `FERRUM_HANDSHAKE_TIMEOUT_MS` (5 s) close idle and slowloris connections. Lower them on internet-facing listeners; raise the keep-alive timeout only if clients genuinely idle longer. See [Environment variables](../reference/environment.md).
- [ ] **Limits.** Set `limits.maxHeaderBytes`, `maxBodyBytes`, `maxInFlight` and `maxConnections` from your workload rather than keeping the defaults (32 KiB, 10 MiB, 10,000, 10,000). `maxInFlight` over the cap returns 503 (`admission_rejected_total`).
- [ ] **Retries.** Keep `retry.budgetPercent` low so a failing upstream is not multiplied (the default budget is 20% of requests inside a `retry` block). Retries never apply to non-replayable requests.
- [ ] **Shutdown.** Keep `FERRUM_SHUTDOWN_GRACE_MS` (30 s) below your orchestrator's termination grace period. Send SIGTERM to stop ([Command line](../reference/cli.md#signals)).
- [ ] **Upstream pool.** `FERRUM_UPSTREAM_POOL_SIZE` (default 1024) matters at high connection counts; see [Performance and limits](performance.md#tuning-knobs).

## Admin API exposure

- [ ] Prefer **no admin API** on edge replicas that only need a static config; reload with SIGHUP instead.
- [ ] If enabled, bind loopback or a unix socket. A non-loopback bind requires mTLS with explicit `identities`. Never publish the admin port through a public load balancer.
- [ ] Store the token in a file with mode 0600 (32 to 4096 bytes), rotate it by replacing the file and restarting (the platform token is read at start), and keep `persistenceDir` on durable storage if you want state to survive restarts. See [Security hardening](security.md).

## TLS

- [ ] Run `ferrum check` (it reads certificates) in CI so an expired or mismatched certificate never reaches a replica.
- [ ] Rotate certificates in place and send SIGHUP, or `PUT` the same config through the admin API. Established connections keep their session; new handshakes use the new certificates. Details and caveats: [Listeners and TLS](../guide/tls.md).
- [ ] Alert on `tls_certificate_expiry_timestamp_seconds`.
- [ ] Use `tls: true` with a `tlsName` (and a `caFile` for private CAs) on upstreams that carry sensitive traffic; verification is always on.

## Observability and alerting

The operations port exists only when `FERRUM_METRICS_ADDR` is set and it is loopback-only. Decide how Prometheus reaches it before go-live (sidecar, or the authenticated admin `/metrics`); see [Metrics](../reference/metrics.md#endpoints). Use `/readyz` for readiness and `/healthz` for liveness; the container image and the provisioned pods already do.

Alert suggestions with the real metric names. The thresholds are starting points and have not been tuned against production traffic.

| Condition | PromQL sketch |
|---|---|
| Elevated 5xx ratio | `sum(rate(requests_total{status_class="5xx"}[5m])) / sum(rate(requests_total[5m])) > 0.01` |
| High latency | `histogram_quantile(0.99, sum by (le) (rate(request_duration_seconds_bucket[5m]))) > 1` |
| Endpoints lost | `healthy_endpoints < <expected total>` |
| Circuit open | `circuit_breaker_state == 2` for several minutes |
| Upstream connects failing | `sum(rate(upstream_connect_failures_total[5m])) > 0` |
| Retry budget exhausted | `sum(rate(retry_budget_total{result="exhausted"}[5m])) > 0` |
| Reload failed | `increase(reload_total{result="failure"}[15m]) > 0` |
| Overload or limits hit | `increase(admission_rejected_total[5m]) > 0` or `increase(connections_rejected_total[5m]) > 0` |
| Descriptor exhaustion | `increase(accept_errors_total[5m]) > 0` or `increase(upstream_local_errors_total[5m]) > 0` |
| Slow or hostile clients | `increase(header_timeouts_total[5m])` and `increase(tls_handshake_failures_total[5m])` against a baseline |
| Certificate expiry | `tls_certificate_expiry_timestamp_seconds - time() < 14 * 86400` |
| Access logs lost | `increase(access_log_dropped_total[5m]) > 0` |
| Trace export failing | `increase(otel_spans_dropped_total[5m]) > 0` |
| Controller not leading | `sum(ferrum_controller_leader) != 1` |
| Data planes behind | `ferrum_controller_ack_lag_revisions > 0` for 5 minutes |
| Controller errors | `increase(ferrum_controller_reconcile_errors_total[15m]) > 0` |
| Routes dropped at the cap | `ferrum_controller_routes_excluded > 0` |
| Distributed rate limits (if used) | breaker open, bypass rate, `busy`, backend errors and convergence: see the [runbook alerts](distributed-rate-limiting.md#alerts) |

The JSON access log goes to standard error (one object per request, with the route, status, timing and config revision). Collect it from the container log driver. If the log queue overflows the gateway drops lines rather than slowing requests, which `access_log_dropped_total` counts. With more than 128 routes the `route` label in metrics collapses into `<overflow>`; use the access log for exact per-route numbers. More in [Observability](../guide/observability.md).

## Changes and upgrades

- [ ] **Validate before you apply.** `ferrum check --deep` on the target host, or `POST /v1/config:validate`. A rejected reload keeps the old config, but a valid config can still be wrong.
- [ ] **Reload, do not restart,** for route, upstream, policy and certificate changes (SIGHUP or the admin API). Changes to listeners, `limits.maxInFlight`, `limits.maxConnections` or `admin` need a restart; do it one replica at a time.
- [ ] **Roll one replica at a time** and wait for `/readyz` before moving on. On SIGTERM a replica goes unready first and drains for up to `FERRUM_SHUTDOWN_GRACE_MS`; requests still running after that are abandoned. The provisioned data planes add a 2 s `preStop` sleep and a 45 s grace period.
- [ ] **Canary new versions,** especially before 1.0: the config schema is `v1alpha1` and breaking changes between 0.x releases are possible ([Building and releasing](release.md#versioning)). Read the [changelog](../project/changelog.md) first.
- [ ] **Keep rollback ready.** With the admin API, `POST /v1/config:rollback` republishes a retained revision (default 20 are kept). On Kubernetes, keep the previous chart and image versions available.

## Known limitations

State these to yourself before you go live.

- **No 72-hour soak.** The release gate in the PRD is a 72-hour soak with no unexplained monotonic memory growth. It has not been run. The longest runs are about 36 minutes of standalone traffic and a one-hour Kubernetes endpoint-churn run.
- **No dedicated-host benchmarks and no NGINX baseline.** Every performance number comes from one shared laptop and is indicative. There is no measurement of Ferrum against NGINX, so any "faster than" or "as fast as" claim is unsupported.
- **Shared-process multi-tenancy is logical isolation only.** Use a dedicated Gateway or process for hostile tenants ([Security hardening](security.md)).
- **gRPC to a TLS upstream, gRPC-Web and HTTP/2 WebSockets are not qualified** ([WebSocket and gRPC](../guide/websocket-grpc.md)).
- **Data-plane metrics are loopback-only** on the operations port; plan the scrape path.
- **Distributed rate limits are a pilot feature.** They depend on one Redis primary, lose state on a Redis restart (a fresh full bucket per target) and have known limitations around platform rollback in delegated mode and downgrades with admin persistence. Use the [runbook](distributed-rate-limiting.md) and its alerts.

For the full picture of what has and has not been verified see [Roadmap and status](../project/roadmap.md).
