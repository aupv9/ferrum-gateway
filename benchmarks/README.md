# F-003 reverse proxy baseline

Compare NGINX and Ferrum under the same offered HTTP request rate. The runner uses k6's open-loop constant-arrival-rate executor, alternates target order between repeats and saves every warm-up and measurement. Scheduled requests that the load generator cannot start are counted as drops. [k6 constant arrival rate](https://grafana.com/docs/k6/latest/using-k6/scenarios/executors/constant-arrival-rate/)

## Topology

Use three dedicated Linux hosts for the load generator, gateway and upstream. Place both gateways under equal CPU and memory limits on the gateway host, with one target under load per measurement. For the paired run, use identical upstream addresses, routes, response size, downstream and upstream protocol, connection reuse, TLS certificates and logging. Record kernel versions, CPU allocation, network topology, tool versions, rendered gateway configs and commit hashes. Omit private keys from the exported artifacts.

The included [NGINX config](nginx.conf) uses a single worker and an HTTP/1.1 upstream, with request and response buffering, retries, compression and access logs disabled. Its idle upstream pool is 128 connections per worker. Match these settings in Ferrum where supported. Use equivalent TLS versions and verify the selected cipher and ALPN with clients against both targets. Review effective defaults before comparing results. [NGINX proxy settings](https://nginx.org/en/docs/http/ngx_http_proxy_module.html), [NGINX upstream settings](https://nginx.org/en/docs/http/ngx_http_upstream_module.html)

## Run one pair

Build the [fixture upstream](upstream.go) with Go on the upstream host. Bind to its lab network address. By default it listens on loopback. Use `-delay 20ms` for a slow-upstream scenario.

```sh
go build -o /tmp/ferrum-bench-upstream benchmarks/upstream.go
/tmp/ferrum-bench-upstream -listen 192.0.2.20:9000
```

On the gateway host, copy the NGINX config to a writable experiment directory. Change its upstream address to the fixture address and put the same benchmark TLS certificate and key used by Ferrum in that directory as `tls.crt` and `tls.key`. Use NGINX 1.25.1 or newer with the SSL and HTTP/2 modules. Start NGINX with `nginx -p "$PWD/" -c "$PWD/nginx.conf"` from that directory. Configure Ferrum with the same fixture and use distinct listener ports for the two targets.

The F-002 example accepts loopback addresses only. Use it with a local fixture for an end-to-end smoke test. The three-host topology requires the deployable Ferrum proxy and route compiler. Use a single route for the F-002 fixture. Record remaining differences between the two proxies, including upstream retry policy, when using the spike.

On the load generator, use Python 3 and a pinned k6 release. The following example uses 60 seconds of warm-up, 180 seconds of measurement and five repeats per target by default.

```sh
python3 benchmarks/run.py \
  --nginx http://gateway.lab:8080 --ferrum http://gateway.lab:8081 \
  --rps 1000 --vus 128 --bytes 1024 --routes 10 \
  --artifact /path/to/nginx-effective.conf \
  --artifact /path/to/ferrum-effective.yaml \
  --artifact /path/to/environment.txt \
  --results benchmarks/results/h1-r1000-v128
```

Use `https://` URLs and `--protocol h2` to test HTTP/2 via ALPN. HTTPS with `--protocol h1` requests HTTP/1.1 via the k6 process's Go HTTP/2 flag. The script checks the actual negotiated protocol on all responses. On Linux, set `SSL_CERT_FILE` to your test CA bundle if it is outside the standard trust store. [k6 HTTP/2 protocol check](https://grafana.com/docs/k6/latest/using-k6/protocols/http-2/)

For a local harness smoke test, set `--rps 12 --vus 8 --duration 1 --warmup 1 --repeat 1` and use `--routes 1`. Each comparison needs a fresh results directory.

## Sweep and report

- Sweep offered RPS and the VU limit separately. Try loads on both sides of saturation and record load-generator and upstream resource usage. An exhausted VU pool can cause drops before the gateway saturates. [k6 dropped iterations](https://grafana.com/docs/k6/latest/using-k6/scenarios/concepts/dropped-iterations/)
- Repeat for 1 KiB and 1 MiB, HTTP/1.1 without TLS, HTTP/1.1 with TLS, HTTP/2 with TLS, and downstream keepalive on and off. Match upstream reuse settings on both gateways. Use 10, 100 and 1000 actual gateway routes when available. Configure identical `/route-N` prefix routes on both targets, numbering from zero. The fixture serves `/route-N/1k` and `/route-N/1m`. The number of URLs sent can differ from the number of configured routes.
- Record each gateway cgroup's `cpu.stat` usage before and after measurement. Compute CPU per successful request as the change in `usage_usec` divided by the number of successful requests. Collect per-process RSS from `/proc/PID/status` for the gateway processes during measurement. Keep cgroup `memory.current` as a separate metric because it also includes non-RSS memory. Capture new upstream connections at the fixture or via socket telemetry on the test network to compare upstream requests per connection.
- Keep `environment.json`, artifacts, raw k6 summaries and logs, per-run `result.json`, and the combined `summary.json`. Report median and min–max across repeats. The latency percentiles use k6's `http_req_duration` and include sending, waiting and receiving. They exclude connection setup. The reported downstream TCP-connect count uses k6's connecting-time signal as a reuse indicator. Warm-up primes the gateway and fixture, then measurement starts with a new k6 client pool. [k6 built-in metrics](https://grafana.com/docs/k6/latest/using-k6/metrics/reference/)
- A successful request returns 200, the expected protocol and the expected content length. The report keeps completed failures and scheduler drops separate. The signed schedule delta is completed plus dropped iterations minus the planned request count and can vary at duration boundaries. Compare throughput, p99 and CPU per request against the PRD at matched offered load below saturation. Interpret the error budget together with drops and resource measurements.

## Verification

Local smoke ran six HTTP/1.1 measurements at 12 offered requests per second across Pingora on macOS arm64 and NGINX in a Linux arm64 container. Both response sizes passed with zero failed or dropped requests. Curl negotiated HTTP/2 over TLS on both proxies with a temporary trusted certificate. k6 v2.4.0 on Linux arm64 also passed the HTTP/1.1-over-TLS and HTTP/2-over-TLS checks against NGINX.

Dedicated Linux measurements on three hosts are pending.

## Local indicative harness (non-authoritative)

`benchmarks/local_docker.py` runs the same comparison with every component in a container on one docker VM (fixture upstream, NGINX, Ferrum, k6 runner) with pinned CPU sets. Results are for relative orders of magnitude only and must not be used for performance claims; see [docs/benchmarks/local-indicative.md](../docs/benchmarks/local-indicative.md). The dedicated three-host measurement above is still pending.
