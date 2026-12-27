# Reload, drain and lifecycle

This page describes the life of a gateway process: how it starts, how a new configuration is applied without dropping traffic, how it shuts down, and which settings control its connection budgets and descriptor usage. It is for operators who run the gateway under systemd, a container runtime or another supervisor. For production advice see the [production checklist](../operations/production.md).

## Start

```sh
ferrum run gateway.yaml
```

At start the gateway loads and validates the configuration (with the same checks as `ferrum check --deep`), binds every listener and then reports ready. It exits with code 1 and names the problem if:

- the configuration or a referenced secret or certificate file is invalid,
- a listener address, the admin address or the operations address is already in use (the message names the address),
- the admin token file is unreadable or too permissive,
- persisted admin state is damaged in every generation.

A gateway that cannot bind a required listener never reports ready.

### Operations endpoints

Set `FERRUM_METRICS_ADDR` to a loopback `host:port` (for example `127.0.0.1:9090`) to enable a small plain-HTTP server for orchestration and monitoring. It accepts `GET` only.

| Path | Response |
|---|---|
| `/healthz` | `200 ok` whenever the process is running. Use for liveness. |
| `/readyz` | `200 ready` once every required listener is accepting. `503 starting` before that. `503 draining` after a shutdown signal. Use for readiness. |
| `/metrics` | Prometheus text. See [Observability](observability.md). |

The address must be a loopback address with a nonzero port, otherwise the gateway refuses to start. Without the variable there is no operations server. The [Admin API](admin-api.md) has its own `/healthz`, `/readyz` and `/metrics` when enabled.

## Reload a configuration

Edit the file, validate it, then send `SIGHUP`:

```sh
ferrum check --deep gateway.yaml && kill -HUP "$(pgrep -f 'ferrum run')"
```

The gateway re-reads the same path it was started with and reports the outcome on stderr:

```text
Configuration applied (revision 2).
```

or, when the candidate is rejected:

```text
Configuration reload rejected: <reason>
```

Every attempt is counted in `reload_total{result="success|failure"}`, and the gauge `config_revision` shows the applied revision.

### What a reload does

1. Loads the file and runs the deep validation.
2. Checks that nothing immutable changed.
3. Compiles the new routing snapshot, upstream state and TLS contexts off to the side.
4. Publishes the snapshot with one atomic swap, then the new certificates.

Requests that are already running finish on the configuration they started with. A request that arrives after the swap uses the new one. No request sees a mixture, and no connection is dropped.

If any step fails, the previous configuration (the last-known-good) stays in effect and the process keeps serving. A bad edit therefore never takes the gateway down. Retry counters and unchanged policy state, such as rate-limit buckets and retry budgets, survive a reload when their settings did not change.

### What needs a restart

A reload that changes any of these is rejected, and the old configuration stays active:

- the set of listeners, or a listener's `name`, `bind`, `protocol`, `tenant` or `maxConnections`,
- `limits.maxInFlight` and `limits.maxConnections`, and the connection budget of a tenant (`budgets.maxConnections`),
- the `admin` section, including adding or removing it. The file it names in `authTokenFile` is also read only at start: replacing its content needs a restart too.

Certificates, routes, upstreams, policies and `limits.maxHeaderBytes` and `limits.maxBodyBytes` all reload live. Environment variables are read once at start and never reload.

### Reload with the admin API enabled

When the config has an `admin` section, `SIGHUP`, `PUT /v1/config` and rollback all go through the same service: validate, persist, publish. `SIGHUP` re-reads the file and submits it as a new revision.

> **Warning:** With `admin.persistenceDir` set, the persisted state wins on restart. If you changed the API configuration since the file was written, restarting with an edited file applies only the settings listed above; routes, upstreams and policies stay as persisted. Send `SIGHUP` (or `PUT /v1/config`) to make the file the new revision. See [Admin API](admin-api.md#last-known-good-and-restart).

## Shut down

Send `SIGTERM` to drain, which is what Kubernetes and systemd send on stop.

On `SIGTERM` the gateway, in order and within one deadline measured from the signal:

1. Starts failing readiness (`/readyz` answers `503 draining`) and refuses new requests.
2. Stops accepting connections.
3. Waits for admitted requests to finish.
4. Flushes queued trace spans.
5. Exits with code 0.

The deadline is `FERRUM_SHUTDOWN_GRACE_MS` (default 30000). Requests still running at the deadline are abandoned, and the gateway prints `Shutdown deadline of ... reached; abandoning N in-flight request(s).` to stderr. `SIGINT` (Ctrl+C) closes admission and stops accepting but does not wait for in-flight requests.

Set your supervisor's stop timeout above the grace period. In Kubernetes, `terminationGracePeriodSeconds` must exceed it, and a `preStop` sleep helps load balancers notice the failing readiness before connections stop.

An example systemd unit:

```ini
[Service]
ExecStart=/usr/local/bin/ferrum run /etc/ferrum/gateway.yaml
ExecReload=/bin/kill -HUP $MAINPID
Environment=FERRUM_METRICS_ADDR=127.0.0.1:9090
Environment=FERRUM_SHUTDOWN_GRACE_MS=30000
TimeoutStopSec=40
LimitNOFILE=1048576
Restart=on-failure
```

Binary upgrades and listener changes need a restart. The gateway does not hand its listening sockets to a new process, so run at least two replicas behind a load balancer and restart them one at a time.

## Runtime budgets

These environment variables set connection-level budgets. They are read once at start. An out-of-range value stops startup with an error that names the variable and the accepted range.

| Variable | Default | Range (ms) | Meaning |
|---|---|---|---|
| `FERRUM_HEADER_TIMEOUT_MS` | 10000 | 50 to 120000 | Time from accept (or from the end of the previous request) to a complete first request on a connection. Also the HTTP/2 preface budget. Defeats slow-header clients. |
| `FERRUM_KEEPALIVE_TIMEOUT_MS` | 30000 | 50 to 600000 | Idle time allowed between requests on an HTTP/1.1 keep-alive connection, or with no active stream on HTTP/2. |
| `FERRUM_HANDSHAKE_TIMEOUT_MS` | 5000 | 50 to 60000 | Time to wait for a TLS handshake slot and complete the handshake. |
| `FERRUM_SHUTDOWN_GRACE_MS` | 30000 | 100 to 3600000 | The single shutdown deadline described above. |
| `FERRUM_DEADLINE_KILL_GRACE_MS` | 1000 | 10 to 60000 | How long a request may overrun its route deadline before its connection is closed forcibly. |
| `FERRUM_UPSTREAM_POOL_SIZE` | 1024 | 1 to 65535 (connections) | Idle backend connections kept per listener. See [Upstreams](upstreams.md#connection-pooling). |
| `FERRUM_METRICS_ADDR` | off | loopback `host:port` | Operations server. |

The budgets work on stalled connections regardless of protocol, so a client that opens a connection and sends nothing cannot hold a descriptor longer than `FERRUM_HEADER_TIMEOUT_MS`. Their effects are visible as `header_timeouts_total`, `tls_handshake_failures_total`, `deadline_expired_total` and `deadline_connection_kills_total`. The full list of variables is in the [environment reference](../reference/environment.md).

## Limits and descriptors

The `limits` section sets request and connection ceilings:

| Key | Default | Effect when reached |
|---|---|---|
| `maxHeaderBytes` | 32768 | `431` |
| `maxBodyBytes` | 10485760 | `413` |
| `maxInFlight` | 10000 | `503`, counted in `admission_rejected_total` |
| `maxConnections` | 10000 | New connections are closed at accept, counted in `connections_rejected_total` |

Admission happens before routing, so even a request for an unknown host holds an in-flight permit while it is rejected.

Each proxied connection needs two file descriptors: one from the client and one to the backend. At start, `ferrum run` raises the soft `RLIMIT_NOFILE` towards the lower of the hard limit and 1,048,576, and prints a line when it does:

```text
ferrum: raised the open-file soft limit from 1024 to 1048576
```

If the resulting limit is below 8192 it warns that about half that many concurrent connections will exhaust it. Raise the hard limit (`ulimit -Hn`, `LimitNOFILE=` in systemd, or the container runtime's ulimit) when you expect many connections.

When the process still runs out of descriptors, it degrades instead of failing. `accept()` errors back off (5 ms doubling up to 250 ms) and the listener keeps serving existing connections (`accept_errors_total`). A failed backend connect caused by a local resource shortage is answered `503`, is counted in `upstream_local_errors_total`, and is never charged to the backend's health or circuit breaker.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success: a clean stop after `SIGTERM`, or `check` passed. |
| 1 | Invalid configuration, failed asset check, startup failure (bind failure, bad admin token, unrecoverable state) or abnormal runtime failure. |
| 2 | Usage error: unknown command or missing argument. |

## Next steps

- [Admin API](admin-api.md) to apply configuration without touching the file
- [Observability](observability.md) to watch reloads, drains and budgets
- [Production checklist](../operations/production.md)
