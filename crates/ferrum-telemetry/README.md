# Standalone telemetry

`Metrics` is shared by listeners. Hold the `ActiveRequest` guard for the request lifetime and record the status and elapsed time at completion. Use the route ID from the compiled configuration and the revision captured by the request.

| Metric | Meaning |
| --- | --- |
| `requests_total` | Completed requests by route, method class and status class |
| `request_duration_seconds` | Request latency histogram across routes |
| `upstream_connect_duration_seconds` | Histogram of upstream connect times supplied by the adapter |
| `active_requests` | Requests with an active guard |
| `healthy_endpoints` | Healthy upstream endpoints supplied to the exporter |
| `config_revision` | Latest published configuration revision |
| `reload_total` | Reload attempts with result `success` or `failure` |
| `access_log_dropped_total` | Access events skipped due to queue or output errors |

The exporter retains up to 128 configured route IDs per process. Requests without a matched route use `<unmatched>`. IDs outside the cap or containing unsupported characters use `<overflow>`. Methods are grouped as `read`, `write` and `other`. Status codes are grouped from `1xx` to `5xx`, with `none` for a missing or unrecognized code. The renderer emits [Prometheus text format 0.0.4](https://prometheus.io/docs/instrumenting/exposition_formats/).

Access events record timestamp in Unix milliseconds, generated request ID, route and upstream IDs, revision, status, total and upstream timing, bytes and error class. IDs accept ASCII letters, digits, dots, hyphens and underscores. Other IDs or those exceeding 80 bytes render as `null`. The event accepts no request URI, query, headers, body or exception text.

`AccessLogger` writes newline-delimited JSON to standard error from a dedicated thread. Its queue holds up to 1,024 events. Workers serialize and try to enqueue each event, and the logger counts an event as dropped when the queue is full, closed or the writer fails.
