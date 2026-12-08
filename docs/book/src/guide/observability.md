# Observability

This page shows how to watch a running gateway: Prometheus metrics, structured JSON access logs, OpenTelemetry traces and health endpoints. It includes a scrape configuration and a set of PromQL queries built from real metric names. The complete metric list is in the [metrics reference](../reference/metrics.md).

The gateway emits all telemetry without any configuration except two switches: `FERRUM_METRICS_ADDR` for the metrics endpoint and the `telemetry.otel` section for traces. Access logs are always on.

## Metrics endpoint

Set `FERRUM_METRICS_ADDR` to a loopback address and port when you start the gateway:

```sh
FERRUM_METRICS_ADDR=127.0.0.1:9090 ferrum run gateway.yaml
```

The address must be loopback, because the endpoint has no authentication. Scrape it from a sidecar or agent on the same host, or from a Prometheus that reaches the pod network in Kubernetes (the Helm chart exposes it for you, see [Installing with Helm](../kubernetes/helm.md)). The server answers `GET` only:

| Path | Purpose |
|---|---|
| `/metrics` | Prometheus text format. |
| `/healthz` | Liveness: `200 ok` while the process runs. |
| `/readyz` | Readiness: `200 ready`, or `503 starting` / `503 draining`. |

When the [Admin API](admin-api.md) is enabled it serves `/metrics` too (with the token), with the same body.

Example Prometheus scrape configuration:

```yaml
scrape_configs:
  - job_name: ferrum
    scrape_interval: 15s
    metrics_path: /metrics
    static_configs:
      - targets: ['127.0.0.1:9090']
```

### The most useful metrics

All names below are exact. Label values are bounded, so cardinality stays predictable.

| Metric | Type | Labels | Use |
|---|---|---|---|
| `requests_total` | counter | `route`, `method_class` (`read`, `write`, `other`), `status_class` (`2xx`, `4xx`, `5xx`, `none`, ...) | Request rate and error ratio per route. Unmatched requests use `route="<unmatched>"`. |
| `request_duration_seconds` | histogram | `le` | Latency distribution for the whole gateway. |
| `upstream_connect_duration_seconds` | histogram | `le` | Time to open backend connections. |
| `active_requests` | gauge | none | Requests in flight now. |
| `healthy_endpoints` | gauge | none | Endpoints currently eligible for traffic, summed over all upstreams. |
| `circuit_breaker_state` | gauge | `upstream` | Worst endpoint state: 0 closed, 1 half-open, 2 open. |
| `upstream_connect_failures_total` | counter | `kind` (`refused`, `timeout`, `unreachable`, `other`) | Failed connects to endpoints, even when a retry hid them from clients. |
| `retry_budget_total` | counter | `result` (`allowed`, `exhausted`) | Retry decisions. |
| `rate_limited_total` | counter | `route` | Requests rejected with `429`. |
| `policy_reject_total` | counter | `reason` | Requests rejected by authentication. |
| `config_revision` | gauge | none | Applied configuration revision. |
| `reload_total` | counter | `result` (`success`, `failure`) | Configuration apply attempts, from `SIGHUP` and the admin API. |
| `tls_certificate_expiry_timestamp_seconds` | gauge | `listener` | Earliest leaf expiry per HTTPS listener. |
| `admission_rejected_total` | counter | none | `503` because `maxInFlight` was reached. |
| `connections_rejected_total` | counter | none | Connections closed at accept because `maxConnections` was reached. |
| `header_timeouts_total`, `deadline_expired_total` | counter | none | Slow clients and requests that hit their route deadline. |
| `access_log_dropped_total` | counter | none | Access log lines dropped because the log queue was full. |

Route labels use the route `label` (default its `id`). If the number of distinct routes exceeds the cap, the excess is reported as `route="<overflow>"` so a route explosion cannot blow up your time series.

With multi-tenancy on, tenant-labelled series (`tenant_requests_total`, `tenant_rejected_total`, `tenant_route_requests_total` and connection and mirror families) appear too. See [Multi-tenancy](multi-tenancy.md).

### Useful queries

Request rate per route:

```text
sum by (route) (rate(requests_total[5m]))
```

Error ratio (share of requests that ended in a `5xx`):

```text
sum(rate(requests_total{status_class="5xx"}[5m])) / sum(rate(requests_total[5m]))
```

99th percentile latency:

```text
histogram_quantile(0.99, sum by (le) (rate(request_duration_seconds_bucket[5m])))
```

Backends that fail to connect, even when retries hide it from clients:

```text
sum by (kind) (rate(upstream_connect_failures_total[5m])) > 0
```

Retry budget running dry (retries are being refused):

```text
rate(retry_budget_total{result="exhausted"}[5m]) > 0
```

Any open circuit breaker:

```text
max by (upstream) (circuit_breaker_state) == 2
```

No healthy endpoints at all:

```text
healthy_endpoints == 0
```

Authentication rejections by reason, and rate limiting by route:

```text
sum by (reason) (rate(policy_reject_total[5m]))
sum by (route) (rate(rate_limited_total[5m]))
```

A failed configuration apply in the last hour:

```text
increase(reload_total{result="failure"}[1h]) > 0
```

Certificate expiring within 14 days:

```text
tls_certificate_expiry_timestamp_seconds - time() < 14 * 86400
```

Saturation: the gateway is shedding load.

```text
rate(admission_rejected_total[5m]) > 0 or rate(connections_rejected_total[5m]) > 0
```

## Access logs

Every request produces one JSON line on **stderr**. There is no configuration for the format or destination: capture stderr with your supervisor or container runtime. Operational messages such as `Configuration applied (revision 2).` share the stream, so filter for lines that start with `{`.

```json
{"timestamp":1796700369754,"request_id":1,"route":"web","revision":1,"upstream":"web","status":200,"total_ms":1.413083,"upstream_ms":1.274542,"bytes":340,"error_class":null}
{"timestamp":1796700369770,"request_id":2,"route":null,"revision":1,"upstream":null,"status":404,"total_ms":0.0915,"upstream_ms":null,"bytes":0,"error_class":"client"}
```

| Field | Meaning |
|---|---|
| `timestamp` | Unix time in milliseconds when the line was produced. |
| `request_id` | Per-process sequence number. It restarts at 1 on every start. |
| `route` | Route label, or `null` when no route matched. |
| `revision` | Configuration revision that served the request. |
| `upstream` | Upstream id, or `null` when none was chosen. |
| `status` | Response status, or `null` if none was written. |
| `total_ms` | Whole request duration in milliseconds. |
| `upstream_ms` | Time spent against the backend, or `null`. |
| `bytes` | Response body bytes sent. |
| `error_class` | `client`, `upstream`, `timeout`, `internal`, `cancelled`, or `null` for no error. |
| `tenant` | Owning tenant of the route. Present only in multi-tenant mode. |

The log never contains headers, URLs, query strings, client addresses or tokens, which keeps credentials out of it by construction (`tests/integration/policy_smoke.py` checks that). Identifiers are sanitized.

> **Note:** Lines are batched. A writer thread waits up to about 2 ms to group lines before it writes them, so a line can reach stderr up to roughly 2 ms after the request finished. Order is preserved. The queue holds 1,024 lines. If a log consumer stalls and the queue fills, new lines are dropped and counted in `access_log_dropped_total`. Alert on that counter if you depend on the log for auditing.

## Tracing with OpenTelemetry

The gateway can export traces over OTLP/HTTP (JSON). Tracing is off by default.

```yaml
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: public
    bind: '0.0.0.0:8080'
    protocol: http
routes:
  - id: web
    listener: public
    host: '*'
    pathPrefix: /
    upstream: web
upstreams:
  - id: web
    endpoints:
      - address: '127.0.0.1:9001'
        weight: 1
telemetry:
  otel:
    enabled: true
    endpoint: http://127.0.0.1:4318
    samplingRatio: 0.05
    queueSize: 2048
    timeoutMs: 3000
```

| Key | Default | Meaning |
|---|---|---|
| `enabled` | false | Turn export on. |
| `endpoint` | required | Collector base URL, `http://` or `https://`. `/v1/traces` is appended unless the URL already ends with it. |
| `samplingRatio` | 0.01 | Fraction of requests traced, 0 to 1. |
| `queueSize` | 2048 | Spans buffered for export, 1 to 65536. |
| `timeoutMs` | 3000 | Per-export timeout, 1 to 60000. |

How it behaves:

- A valid incoming `traceparent` header keeps its trace id, so the gateway joins the caller's trace. The client's sampled flag does not force sampling: `samplingRatio` decides. A missing, malformed or duplicated header starts a new trace.
- The gateway always sends its own `traceparent` to the backend (the gateway span is the parent) and drops `tracestate`.
- Export runs on its own thread with a bounded queue. A full queue, a slow collector or a dead collector never delays requests. Drops are counted in `otel_spans_dropped_total{reason}` and successful exports in `otel_spans_exported_total`.
- On `SIGTERM` the queue is flushed within the shutdown deadline.
- Spans carry only the route id, configuration revision, upstream id, method, status and timings. They never include headers, URLs or tokens.
- An `https://` collector endpoint has not been tested against a real TLS collector.

Check that traces flow by watching the counters:

```sh
curl -s 127.0.0.1:9090/metrics | grep '^otel_spans'
```

## Health endpoints

Use `/healthz` for liveness probes and `/readyz` for readiness probes. Readiness turns `503` at the start of a drain, so a load balancer stops sending new traffic before connections close. Details are in [Reload, drain and lifecycle](lifecycle.md#operations-endpoints).

## Next steps

- [Metrics reference](../reference/metrics.md)
- [Production checklist](../operations/production.md)
- [Reload, drain and lifecycle](lifecycle.md)
