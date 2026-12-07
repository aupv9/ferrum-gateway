# Ferrum Gateway

Ferrum Gateway is a Rust reverse proxy and API gateway built on Pingora. The `ferrum` binary validates (`check`, `check --deep`) and runs a standalone gateway: routing, TLS, weighted and least-active balancing, health checks, safe retries, circuit breaking, JWT/JWKS auth, local rate limits, header transforms, atomic reload, graceful drain, metrics, access logs, an admin API with persisted last-known-good config, OpenTelemetry tracing, and qualified WebSocket and gRPC proxying.

- [Configuration reference](docs/configuration.md), including CLI exit codes and the FR-15 qualification matrix
- [Admin API](docs/admin-api.md)
- [Roadmap and evidence](docs/ROADMAP.md)

```sh
ferrum check config/examples/api-gateway.yaml          # schema only, no secrets needed
ferrum check --deep config/examples/api-gateway.yaml   # also validates referenced files
ferrum run config/examples/standalone-http.yaml        # SIGHUP reloads, SIGTERM drains
```

## Kubernetes quick start (v0.3)

Ferrum ships a Gateway API controller (`ferrum-controller`) and a Helm chart. The controller provisions one data-plane
Deployment per `Gateway` and distributes compiled config through a per-Gateway Secret. It passes the Gateway API v1.7.0
GATEWAY-HTTP Core and Extended (31 claimed features, including request mirror, CORS, retry and backend timeout) and
GATEWAY-GRPC Core and Extended conformance profiles; the exact claim is `tests/conformance/features.txt`. Design: [docs/v0.3-kubernetes-design.md](docs/v0.3-kubernetes-design.md).
Needs Docker, k3d, kubectl and helm.

```sh
tests/conformance/k3d-up.sh        # k3d cluster "ferrum", Gateway API CRDs, image build + import, helm install
kubectl apply -f - <<'EOF'
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: web, namespace: default}
spec:
  gatewayClassName: ferrum
  listeners: [{name: http, port: 80, protocol: HTTP}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: web, namespace: default}
spec:
  parentRefs: [{name: web}]
  rules: [{backendRefs: [{name: my-service, port: 8080}]}]
EOF
kubectl get gateway web              # PROGRAMMED=True once a pod applied the config; ADDRESS is the Service ClusterIP
tests/k8s/run.sh                     # smoke suite; tests/conformance/run.sh runs the conformance suite
```

See [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md#6-v03-kubernetes-fr-16-reproduce) for evidence, reproduction and limits.

## Develop locally

Install Rust with rustup. Cargo uses the version and components in [rust-toolchain.toml](rust-toolchain.toml).

```sh
cargo build --workspace --all-features --locked
cargo run --locked -- --version
cargo run --locked -- --help
```

## Run the Pingora protocol spike

Install the [native build and smoke test prerequisites](docs/spikes/F-002-pingora.md#reproduce) first. The smoke test starts a local echo server and the proxy on loopback, generates temporary TLS certificates, and checks HTTP/1.1, HTTP/2 and TLS verification.

```sh
cargo build --locked -p ferrum-proxy --example pingora_spike
python3 tests/integration/pingora_smoke.py target/debug/examples/pingora_spike
```

See the [F-002 report](docs/spikes/F-002-pingora.md) for prerequisites, the protocol matrix and the manual proxy command.

## Integration suites

Build the binary, then run each script with its path. CI runs all of them.

```sh
cargo build --workspace --all-features --locked
for t in standalone_smoke health_smoke failure_smoke lifecycle_smoke policy_smoke admin_smoke otel_smoke retry_smoke tls_sni_smoke; do
  python3 -B tests/integration/$t.py target/debug/ferrum
done
python3 -B tests/security/security_suite.py target/debug/ferrum
# v0.4 multi-tenancy (FR-17, F-029, F-030): logical isolation inside one shared process only
for t in tests/integration/tenant_isolation_smoke.py tests/integration/tenant_ssrf_smoke.py tests/security/tenant_security_suite.py tests/pilot/tenant_pilot.py; do
  python3 -B $t target/debug/ferrum
done
cargo test -p ferrum-bin --test fr15   # WebSocket and gRPC against local servers
```

## Workspace checks

Run the same checks configured for Linux amd64 and arm64 in [CI](.github/workflows/ci.yml).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --workspace --all-features --locked
```

## Project layout

- [crates](crates) contains the CLI and library boundaries from the TDD. `ferrum-controller`, `ferrum-gwapi`, `ferrum-k8s-contract` and `ferrum-k8s-provider` implement the v0.3 Kubernetes integration.
- [config/examples](config/examples) contains the proposed YAML contract. The [standalone HTTP example](config/examples/standalone-http.yaml) is a design example until F-004 adds validation.
- [tests/integration](tests/integration) contains the protocol smoke test. `benchmarks/` and `deploy/` reserve paths for the Linux benchmark harness and deployment assets. Indicative single-host scale, fuzzing and churn-soak evidence (not dedicated-host benchmarks, no NGINX comparison): [docs/benchmarks/local-scale.md](docs/benchmarks/local-scale.md), [docs/benchmarks/k8s-scale.md](docs/benchmarks/k8s-scale.md), [docs/fuzzing.md](docs/fuzzing.md), summarized in [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md) sections 13 and 14 (round 5: memory at the route cap in [docs/benchmarks/memory.md](docs/benchmarks/memory.md), the endpoint-correctness churn soak in [docs/benchmarks/k8s-churn-verify.md](docs/benchmarks/k8s-churn-verify.md); round 6, ACCEPTANCE section 15: one fd per connection; 100k connections at default timeouts held in 13 of 13 runs on the final-source binaries, with p99 4-12 ms when the load generator starts without TIME_WAIT carryover, on one shared host, so not a dedicated-host result; round 7, ACCEPTANCE section 16: the TDD section 16 dimensions one host can run (H1 rates, 1 MiB, HTTP/2, 10/100/1000 routes, 1000 connections) at TDD timing with 0 errors in 47.4 million requests, 100k held again, and an interleaved A/B showing no 100k regression against round 6; the per-request cost study is in [docs/benchmarks/per-request-cost.md](docs/benchmarks/per-request-cost.md)).

## Project documents

- [Product requirements](docs/PRD.md)
- [Technical design](docs/TDD.md)
- [Engineering roadmap](docs/ROADMAP.md)
- [Architecture decisions](docs/adr/README.md)
- [Dependency policy](docs/dependencies.md)

## Runtime budgets and shutdown

`ferrum run` reads these optional environment variables once at startup: `FERRUM_HEADER_TIMEOUT_MS` (10000), `FERRUM_KEEPALIVE_TIMEOUT_MS` (30000), `FERRUM_HANDSHAKE_TIMEOUT_MS` (5000), `FERRUM_DEADLINE_KILL_GRACE_MS` (1000) and `FERRUM_SHUTDOWN_GRACE_MS` (30000, the single deadline for unready, stop-accept and drain). See [docs/security-review.md](docs/security-review.md). Security and lifecycle checks: `python3 tests/security/security_suite.py target/debug/ferrum` and `python3 tests/integration/lifecycle_smoke.py target/debug/ferrum`.
