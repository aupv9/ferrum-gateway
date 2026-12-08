# Quick start: standalone gateway

In about five minutes you validate a configuration, start `ferrum`, proxy a request to a local upstream, read the metrics, reload the configuration and stop the gateway. You need a `ferrum` binary ([Installation](installation.md)), `curl` and `python3`. Everything binds to loopback.

The commands and output below come from a real run of this walkthrough. Paths assume you run from the repository root with a debug build (`target/debug/ferrum`). Substitute `target/release/ferrum` if you built a release binary.

## 1. Start an upstream

Create a directory with one file and serve it on port 9001. Use a second terminal, or run it in the background.

```sh
mkdir -p /tmp/ferrum-quickstart/site
echo "hello from upstream" > /tmp/ferrum-quickstart/site/index.html
cd /tmp/ferrum-quickstart/site && python3 -m http.server 9001 --bind 127.0.0.1
```

## 2. Write a configuration

Save this as `/tmp/ferrum-quickstart/ferrum.yaml`. It has one HTTP listener, one route and one upstream with an active health check. It is adapted from [`config/examples/standalone-http.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/standalone-http.yaml).

```yaml
apiVersion: ferrum.io/v1alpha1
listeners:
  - name: public
    bind: '127.0.0.1:8080'
    protocol: http
routes:
  - id: site
    listener: public
    host: localhost
    pathPrefix: /
    upstream: web
upstreams:
  - id: web
    endpoints:
      - address: '127.0.0.1:9001'
        weight: 1
    healthCheck:
      path: /
      intervalMs: 1000
      timeoutMs: 500
      unhealthyThreshold: 3
      healthyThreshold: 2
```

A route matches on `host` and `pathPrefix` and sends traffic to an `upstream`. Endpoint addresses are literal IP and port pairs, not host names. See [Core concepts](concepts.md).

## 3. Validate it

```sh
target/debug/ferrum check /tmp/ferrum-quickstart/ferrum.yaml
```

```text
Configuration is valid.
```

`check` parses the file and verifies cross-references without binding sockets or reading secrets. It exits 0 on success and 1 on an invalid file. Use `ferrum check --deep` to also validate the files a configuration references (JWKS, secrets, admin material).

## 4. Run the gateway

```sh
FERRUM_METRICS_ADDR=127.0.0.1:9090 target/debug/ferrum run /tmp/ferrum-quickstart/ferrum.yaml
```

`FERRUM_METRICS_ADDR` enables the health and metrics endpoints on a loopback address. Without it, they are off. The process stays in the foreground and writes one JSON access log line per request to standard error.

## 5. Send a request

The route matches the host `localhost`, so use that name:

```sh
curl -si http://localhost:8080/
```

```text
HTTP/1.0 200 OK
Server: SimpleHTTP Python/3.15.2
Date: Tue, 08 Dec 2026 03:26:39 GMT
Content-type: text/html
Content-Length: 20
Last-Modified: Tue, 08 Dec 2026 03:26:35 GMT
Connection: keep-alive

hello from upstream
```

The access log shows the request:

```json
{"timestamp":1796700399405,"request_id":1,"route":"site","revision":1,"upstream":"web","status":200,"total_ms":1.484834,"upstream_ms":1.252834,"bytes":20,"error_class":null}
```

> **Note:** For about two seconds after start, requests return `503`. An upstream starts in an unknown state and becomes eligible after `healthyThreshold` successful health checks. With no healthy endpoint, the gateway answers 503.

A request that matches no route gets a `404`. Try the same server by IP address:

```sh
curl -si http://127.0.0.1:8080/ | head -1
```

```text
HTTP/1.1 404 Not Found
```

The host is `127.0.0.1`, which no route claims.

## 6. Check health and metrics

```sh
curl -s http://127.0.0.1:9090/healthz
curl -s http://127.0.0.1:9090/readyz
curl -s http://127.0.0.1:9090/metrics | grep -E "^(healthy_endpoints|config_revision|requests_total)"
```

```text
ok
ready
requests_total{route="site",method_class="read",status_class="2xx"} 1
requests_total{route="<unmatched>",method_class="read",status_class="4xx"} 1
healthy_endpoints 1
config_revision 1
```

`/healthz` is liveness and `/readyz` is readiness. See [Observability](../guide/observability.md) and the [metrics reference](../reference/metrics.md).

## 7. Reload the configuration

Add a second route that claims the host `127.0.0.1`. Insert it before the `upstreams:` line:

```yaml
  - id: site-loopback
    listener: public
    host: 127.0.0.1
    pathPrefix: /
    upstream: web
```

Validate, then send `SIGHUP` to the gateway process. In a third terminal:

```sh
target/debug/ferrum check /tmp/ferrum-quickstart/ferrum.yaml
kill -HUP "$(pgrep -f 'ferrum run /tmp/ferrum-quickstart')"
```

The gateway logs `Configuration applied (revision 2).` and the new route works without dropping connections:

```sh
curl -si http://127.0.0.1:8080/ | head -1
curl -s http://127.0.0.1:9090/metrics | grep -E "^(reload_total|config_revision)"
```

```text
HTTP/1.0 200 OK
config_revision 2
reload_total{result="success"} 1
reload_total{result="failure"} 0
```

A bad file never replaces a good one. Append a line such as `bogus: 1` and send `SIGHUP` again: the gateway logs `Configuration reload rejected: bogus: unknown field at line 28, column 1`, keeps serving revision 2 and increments `reload_total{result="failure"}`. Remove the line again before you continue.

> **Note:** A reload cannot change listeners (names, bind addresses, protocols). Those changes need a restart. See [Reload, drain and lifecycle](../guide/lifecycle.md).

## 8. Stop the gateway

Press Ctrl+C in the gateway terminal, or send `SIGTERM`:

```sh
kill -TERM "$(pgrep -f 'ferrum run /tmp/ferrum-quickstart')"
```

The gateway stops reporting ready, stops accepting connections and drains in-flight requests for up to 30 seconds (`FERRUM_SHUTDOWN_GRACE_MS`), then exits. Stop the Python server too, and remove `/tmp/ferrum-quickstart` if you like.

## Next steps

- [Core concepts](concepts.md) explains listeners, routes, upstreams and snapshots.
- [Configuration overview](../guide/configuration.md) and [Routing](../guide/routing.md) cover the rest of the schema.
- [Authentication, rate limits and transforms](../guide/policies.md) adds JWT and rate limits.
- The [Admin API](../guide/admin-api.md) applies and rolls back configuration over HTTP.
