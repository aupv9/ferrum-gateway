# Metrics

This page lists every Prometheus metric the Ferrum gateway and the Gateway API controller expose, with type, labels and meaning, and the HTTP endpoints that serve them. Use it to build dashboards and alerts. For how to wire them up see [Observability](../guide/observability.md) and the alert suggestions in the [Production checklist](../operations/production.md#observability-and-alerting).

Metric names carry no `ferrum_` prefix on the gateway (`requests_total`, not `ferrum_requests_total`). Controller metrics are prefixed `ferrum_controller_`. All series use the Prometheus text format, version 0.0.4.

## Endpoints

### Gateway

The gateway serves three kinds of HTTP endpoints. Only the operations port is on by default in the container image.

| Endpoint | Where | Auth | Notes |
|---|---|---|---|
| `GET /healthz` | operations port | none | Always `200 ok` while the process runs. Use for liveness. |
| `GET /readyz` | operations port | none | `200 ready` once every listener accepts connections. `503 starting` before that and `503 draining` after SIGTERM. Use for readiness. |
| `GET /metrics` | operations port | none | The metrics below. |
| `GET /healthz`, `/readyz`, `/metrics` | [admin API](admin-api.md) | `/metrics` needs the bearer token | Same metrics body. Only when the `admin` section is configured. |

The operations port exists only when `FERRUM_METRICS_ADDR` is set, and it must be a loopback address ([Environment variables](environment.md#operations-port)). The container image sets it to `127.0.0.1:9090`. Any other path or method on the operations port answers `404 not found`.

> **Note:** Because the operations port is loopback-only, Prometheus cannot scrape it from another pod or host. Scrape through a sidecar or an exec-based agent in the same network namespace, or use the admin API's `/metrics` (bind it to loopback or a unix socket, or add mTLS for a network bind). The chart's `ServiceMonitor` targets the controller, not the data-plane pods.

### Controller

`ferrum-controller` serves `/healthz` (always `200 ok`), `/readyz` (`200` once the informers have synced, otherwise `503 informers not synced`) and `/metrics` on `--metrics-addr` (default `0.0.0.0:8080`). See [Controller flags and Helm values](controller.md).

## Label cardinality caps

Every label value comes from a closed set or from a capped set of validated identifiers, so a hostile client cannot create series.

| Label | Cap | Beyond the cap |
|---|---|---|
| `route` on `requests_total` | 128 distinct route labels per process lifetime | Further routes count under `route="<overflow>"`. Requests that match no route count under `route="<unmatched>"`. |
| `route` on `rate_limited_total` | 128 | `route="<overflow>"` |
| `upstream` on `circuit_breaker_state` | 128 | `upstream="<overflow>"` (the highest state seen) |
| `listener` on `tls_certificate_expiry_timestamp_seconds` | 128 | Further listeners are not exported. |
| `tenant` | `tenancy.maxTenantLabels`, default 64, at most 256 | `tenant="_overflow"` |
| `route` on `tenant_route_requests_total` (a tenant's own view only) | 32 per tenant | `route="_overflow"` |

The route label is the route's `label` if set, otherwise its `id`. Labels beyond the cap are chosen first come first served. With more than 128 routes, per-route detail is incomplete: use the access log for exact per-route analysis. The cap was exercised with 1,000 routes in the load tests ([Performance and limits](../operations/performance.md)). A removed route keeps its label until the process restarts, but the set never grows past the cap.

Fixed label sets: `method_class` is `read` (GET, HEAD, OPTIONS, TRACE), `write` (POST, PUT, PATCH, DELETE) or `other`. `status_class` is `none` (no response), `1xx` to `5xx`.

## Gateway request metrics

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `requests_total` | counter | `route`, `method_class`, `status_class` | Completed requests. Only non-zero series are printed. Tenant-owned routes are counted as `route="tenant:<id>"`. |
| `request_duration_seconds` | histogram | `le` | Request duration. Buckets: 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 5, 10, 30, +Inf. |
| `upstream_connect_duration_seconds` | histogram | `le` | Time to connect to an upstream. Same buckets. |
| `active_requests` | gauge | none | Requests currently in flight. |
| `healthy_endpoints` | gauge | none | Upstream endpoints currently eligible for traffic, summed over all upstreams. |
| `config_revision` | gauge | none | Applied configuration revision. |
| `reload_total` | counter | `result` = `success`, `failure` | Configuration reload attempts (SIGHUP, admin API, Kubernetes updates). |
| `policy_reject_total` | counter | `reason` | JWT rejections: `missing_credentials`, `invalid_token`, `expired`, `not_yet_valid`, `issuer`, `audience`, `signature`, `algorithm`, `missing_claim`. `signature` includes tokens signed with a key that is not in the key set. Zero series are omitted. |
| `rate_limited_total` | counter | `route` | Requests rejected with 429. |
| `circuit_breaker_state` | gauge | `upstream` | 0 closed, 1 half-open, 2 open. |
| `retry_budget_total` | counter | `result` = `allowed`, `exhausted` | Retry decisions of the retry budget. |
| `upstream_connect_failures_total` | counter | `kind` = `refused`, `timeout`, `unreachable`, `other` | Connects that failed against an endpoint, before any retry decision. A retried request that finally succeeds still counts its failed attempts. No endpoint or route label. |
| `mirror_dispatched_total` | counter | none | Mirror copies sent. |
| `mirror_dropped_total` | counter | `reason` = `process_full`, `budget_slots`, `budget_rate`, `budget_in_flight`, `body_too_large`, `other` | Mirror copies not sent. |
| `mirror_failed_total` | counter | `reason` = `connect`, `timeout`, `io`, `status_4xx`, `status_5xx`, `other` | Mirror copies that failed. |

## Connection and admission metrics

These counters have no labels.

| Metric | Type | Meaning |
|---|---|---|
| `connections_rejected_total` | counter | Connections closed at accept because `limits.maxConnections` was reached. |
| `admission_rejected_total` | counter | Requests answered 503 because `limits.maxInFlight` was reached. |
| `accept_errors_total` | counter | `accept()` failures and sockets dropped for lack of a descriptor (EMFILE/ENFILE). The listener backs off and keeps serving. |
| `upstream_local_errors_total` | counter | Upstream connects that failed on a local resource (descriptors, buffers, memory) and were answered 503. Not charged to the endpoint or its breaker. |
| `header_timeouts_total` | counter | Connections closed because no complete request arrived within the header or keep-alive budget. |
| `tls_handshake_failures_total` | counter | TLS handshakes that failed or exceeded the handshake budget. |
| `deadline_expired_total` | counter | Requests that exceeded their end-to-end route deadline. |
| `deadline_connection_kills_total` | counter | Connections closed forcibly because a request stalled past its deadline plus the kill grace. |

## TLS and telemetry metrics

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `tls_certificate_expiry_timestamp_seconds` | gauge | `listener` | Earliest leaf `notAfter` among the listener's certificates, Unix seconds. One series per HTTPS listener. No hostname labels. |
| `tls_certificate_reloads_total` | counter | none | Applied changes to a listener's served certificate set. |
| `access_log_dropped_total` | counter | none | Access-log lines dropped because the queue was full or the write failed. |
| `otel_spans_exported_total` | counter | none | Spans accepted by the OTLP collector. |
| `otel_spans_dropped_total` | counter | `reason` = `queue_full`, `export_failed`, `shutdown` | Spans dropped before export. |

## Distributed rate limits (FR-19)

Present once the process has a [distributed rate limit](../guide/distributed-rate-limiting.md) binding or has made a check; from then on every series below is always printed, so the series count is fixed. Labels come from closed sets: there is no route, policy, key, endpoint or tenant label (except the tenant family).

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `distributed_rate_limit_checks_total` | counter | `kind` = `route`, `tenant`; `outcome` = `allowed`, `denied`, `failed_open`, `failed_closed`, `deadline`, `cancelled`; `reason` = `none`, `timeout`, `busy`, `connect`, `tls`, `auth`, `reply`, `io`, `breaker_open`, `conflict`, `malformed`, `deadline` | One observation per check. `allowed` and `denied` have `reason="none"`; `failed_open` (the request continued without the shared limit) and `failed_closed` (503) carry the failure reason; `deadline` (504) has `reason="deadline"`; `cancelled` (the client went away while the check was pending) has `reason="none"`. |
| `distributed_rate_limit_stale_generation_total` | counter | none | Decisions made under newer parameters stored in Redis by a process with a higher `generation`. |
| `distributed_rate_limit_check_duration_seconds` | histogram | `le` | Queue wait plus round trip of a check. Same buckets as `request_duration_seconds`. |
| `distributed_rate_limit_in_flight` | gauge | none | Checks waiting or running. |
| `distributed_rate_limit_connections` | gauge | `state` = `idle`, `busy` | Connections to Redis held by the process. |
| `distributed_rate_limit_connects_total` | counter | `result` = `ok`, `connect`, `tls`, `auth` | Connection attempts (TCP, TLS, `AUTH`) by result. |
| `distributed_rate_limit_breaker_state` | gauge | none | The store breaker: **0 closed, 1 half-open, 2 open** (the same order as `circuit_breaker_state`). Reset to 0 when the last entry or the backend is removed. |
| `distributed_rate_limit_policies` | gauge | none | Entries (`distributedRateLimits`) in the active configuration. Equal on every process of a fleet or Gateway once a change has converged. |
| `tenant_distributed_rate_limit_checks_total` | counter | `tenant`, `outcome` | The checks of tenant-owned buckets, per tenant (tenant label cap applies). Also in the tenant's own metrics view. |

The access log adds `rate_limit_distributed` (the outcome) and `rate_limit_distributed_reason` on bound routes; traces carry `ferrum.rate_limit.distributed.outcome` and `.reason`. `rate_limited_total` and `policy_reject_total` count local limits and JWT only, never distributed decisions. Alert examples: [runbook](../operations/distributed-rate-limiting.md#alerts).

## Multi-tenancy metrics

Present only when the config has a `tenancy` section. A tenant's own `GET /v1/tenants/{t}/metrics` view contains only series labelled with its tenant id.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `tenant_requests_total` | counter | `tenant`, `status_class` | Completed requests of the tenant's routes. |
| `tenant_route_requests_total` | counter | `tenant`, `route`, `status_class` | Per-route detail, in the tenant's own view only. At most 32 routes, then `_overflow`. |
| `tenant_in_flight` | gauge | `tenant` | Requests currently admitted for the tenant. |
| `tenant_rejected_total` | counter | `tenant`, `reason` = `in_flight`, `websocket`, `rate`, `pool`, `destination` | Requests rejected by a tenant budget. |
| `tenant_budget_limit` | gauge | `tenant`, `resource` | Configured budget. |
| `tenant_budget_usage` | gauge | `tenant`, `resource` | Current usage. `resource` is `routes`, `upstreams`, `endpoints`, `certificates`, `config_bytes`, `rate_limit_keys` or `jwks_urls`. |
| `tenant_excluded_objects` | gauge | `tenant`, `kind` = `slice`, `route`, `upstream`, `certificate`, `other` | Objects left out of the composed configuration. Zero series are omitted. |
| `tenant_mirror_dispatched_total`, `tenant_mirror_dropped_total`, `tenant_mirror_failed_total` | counter | `tenant` (and `reason`) | The mirror families, per tenant. |
| `tenant_listener_connections` | gauge | `listener`, `tenant` | Connections currently held on a tenant-dedicated listener. |
| `tenant_listener_connection_limit` | gauge | `listener`, `tenant` | Configured listener `maxConnections` (0 when uncapped). |
| `tenant_listener_connections_accepted_total` | counter | `listener`, `tenant` | Connections admitted. |
| `tenant_listener_connections_rejected_cap_total` | counter | `listener`, `tenant` | Refused because the listener cap was reached. |
| `tenant_listener_connections_rejected_global_total` | counter | `listener`, `tenant` | Refused because `limits.maxConnections` was reached. |
| `tenant_connections`, `tenant_connection_limit`, `tenant_connections_rejected_total` | gauge, gauge, counter | `tenant` | Tenant-wide connection budget (`budgets.maxConnections`), for tenants that have one. |

## Controller metrics

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `ferrum_controller_reconcile_total` | counter | none | Reconciles run. |
| `ferrum_controller_reconcile_errors_total` | counter | none | Reconciles that returned an error. |
| `ferrum_controller_reconcile_duration_seconds` | histogram | `le` | Reconcile duration. Buckets: 0.01, 0.05, 0.1, 0.5, 1, 5, 30, +Inf. |
| `ferrum_controller_queue_depth` | gauge | none | Dirty keys waiting. |
| `ferrum_controller_config_revisions_written_total` | counter | none | Config Secret revisions written. |
| `ferrum_controller_status_writes_total` | counter | none | Status patches sent. |
| `ferrum_controller_status_conflicts_total` | counter | none | Status writes rejected with 409. |
| `ferrum_controller_ack_lag_revisions` | gauge | none | Largest desired-minus-applied revision across Gateways. Stays above 0 while data-plane pods have not applied the latest revision. |
| `ferrum_controller_leader` | gauge | none | 1 when this replica holds the leader Lease. |
| `ferrum_controller_routes_excluded` | gauge | none | Route objects left out of Gateways' published config because of the 10,000-route or size limit. |
| `ferrum_controller_tenancy_policy_loaded` | gauge | none | 1 when a multi-tenancy policy is active. Only present then. |
| `ferrum_controller_tenancy_policy_invalid_total` | counter | none | Policy ConfigMap updates rejected (the last good policy stays). Only with a policy. |
| `ferrum_controller_tenant_excluded` | gauge | `tenant` | HTTPRoutes refused by tenancy. Only with a policy. Bounded; unattributable routes use `tenant="_unassigned"`. |
| `ferrum_controller_ratelimit_policy_loaded` | gauge | none | 1 when a distributed rate limit policy was loaded at start (`--rate-limit-policy`), 0 otherwise. Always present. |
| `ferrum_controller_ratelimit_targets` | gauge | `state` = `active`, `pending`, `unmatched`, `no_backend`, `invalid` | Distributed rate limit targets by state, summed over Gateways. Only with a policy. See [target states](../kubernetes/distributed-rate-limiting.md#target-states). |
| `ferrum_controller_jwt_policy_loaded` | gauge | none | 1 when a JWT policy was loaded at start (`--jwt-policy`), 0 otherwise. Always present. |
| `ferrum_controller_jwt_targets` | gauge | `state` = `active`, `refused`, `not_applied`, `unmatched` | JWT policy targets by state, summed over Gateways. Only with a policy. `unmatched` can mean an unprotected route. See [Metrics and alerts](../kubernetes/jwt-authentication.md#metrics-and-alerts). |
