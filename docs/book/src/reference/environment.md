# Environment variables

This page lists every environment variable the `ferrum` gateway binary reads: what it does, its default and the accepted range. Use it when you tune timeouts, enable the operations port or run the gateway in a container. The controller (`ferrum-controller`) has its own variables, listed in [Controller flags and Helm values](controller.md).

Each variable is read once at startup. Changing it needs a restart (SIGHUP does not re-read the environment). A value that is not an integer, or is outside its range, makes `ferrum run` exit with code 1 and a message such as `FERRUM_HEADER_TIMEOUT_MS must be between 50 and 120000`. Unset variables use the default.

## Operations port

| Variable | Default | Range | Description |
|---|---|---|---|
| `FERRUM_METRICS_ADDR` | unset (operations port off) | loopback `ip:port`, port not 0 | Address of the operations HTTP server that serves `/healthz`, `/readyz` and `/metrics`. A non-loopback address is a startup error, by design: the endpoints are unauthenticated. |

The container image sets `FERRUM_METRICS_ADDR=127.0.0.1:9090`, uses it for its `HEALTHCHECK`, and the provisioned Kubernetes data planes use it for their exec probes. See [Metrics](metrics.md#endpoints) for the endpoints. Tenants can never reach this address: it is added to the destination deny list.

## Connection budgets and shutdown

These bound the cost of slow or idle clients and set the shutdown deadline. Defaults are what the scale tests ran with.

| Variable | Default | Range (ms) | Description |
|---|---|---|---|
| `FERRUM_HEADER_TIMEOUT_MS` | 10000 | 50 to 120000 | Longest time from accepting a connection (or from the end of the previous request) to a fully parsed first request. Also the HTTP/2 preface budget. A silent or slowloris connection is closed when it expires (counter `header_timeouts_total`). |
| `FERRUM_KEEPALIVE_TIMEOUT_MS` | 30000 | 50 to 600000 | Longest gap between requests on an established HTTP/1.1 keep-alive connection, or with no active stream on HTTP/2. |
| `FERRUM_HANDSHAKE_TIMEOUT_MS` | 5000 | 50 to 60000 | Budget for waiting for a TLS handshake slot (at most 256 at once) and completing the handshake. Failures count in `tls_handshake_failures_total`. |
| `FERRUM_DEADLINE_KILL_GRACE_MS` | 1000 | 10 to 60000 | How long a request may overrun its route deadline (`timeoutMs`) before the gateway closes its connection forcibly (counter `deadline_connection_kills_total`). |
| `FERRUM_SHUTDOWN_GRACE_MS` | 30000 | 100 to 3600000 | The single shutdown deadline, measured from SIGTERM: readiness drops, accepting stops, admitted requests drain, then queued traces are flushed. Keep your orchestrator's termination grace period above it. |

A connection that sends nothing is closed after the header timeout, and one that is idle between requests after the keep-alive timeout, so a load generator holding many idle connections must touch them inside the keep-alive window. See [Performance and limits](../operations/performance.md).

## Upstream connection pool

| Variable | Default | Range | Description |
|---|---|---|---|
| `FERRUM_UPSTREAM_POOL_SIZE` | 1024 | 1 to 65535 | Idle upstream connections kept per listener. Pingora's own default is 128. A burst of concurrent requests wider than the pool opens that many upstream connections and closes the surplus, and every connection the gateway closes leaves a TIME_WAIT entry. At very high client connection counts that churn exhausted the ephemeral port space, so the default was raised. Raise it if `ss -s` shows heavy TIME_WAIT towards your upstreams. |

## Kubernetes mode

Used only by `ferrum run --kubernetes-secret` ([Command line](cli.md#--kubernetes-secret)). The controller sets them in the pods it provisions.

| Variable | Default | Description |
|---|---|---|
| `FERRUM_POD_NAME`, `FERRUM_POD_NAMESPACE`, `FERRUM_POD_UID` | none | Pod identity from the downward API. All three are required with `--kubernetes-status`. The pod writes only its own key (`FERRUM_POD_NAME`) of the status ConfigMap. |
| `FERRUM_K8S_RUN_DIR` | `/run/ferrum` | Directory where the config revisions are materialized (`rev-<n>/ferrum.json` and assets, directory mode 0700, files 0600). The provisioned pods mount an in-memory `emptyDir` here. Only the current and previous revision are kept. |
| `KUBECONFIG` | in-cluster service account | Used by the Kubernetes client outside a cluster. |

## Other variables the process honors

| Variable | Description |
|---|---|
| `_RJEM_MALLOC_CONF` | On Linux the binary uses jemalloc. Set `background_thread:true` to return freed pages to the OS promptly when idle. `thp:always` gave about 5% lower CPU per request at 100,000 connections in two measurements, and is not a default ([Performance and limits](../operations/performance.md)). |

The open-file limit is not an environment variable. The binary raises its own soft `RLIMIT_NOFILE` at start; raise the hard limit in the container or unit file instead ([Production checklist](../operations/production.md#file-descriptors)).
