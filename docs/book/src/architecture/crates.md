# Crate map

The repository is a Cargo workspace of 14 crates under `crates/`. This page lists what each crate is responsible for and what it builds on, for contributors and for readers tracing a behavior to its code. `ferrum-bin` is the default workspace member.

| Crate | Responsibility | Main dependencies |
|---|---|---|
| `ferrum-bin` | The `ferrum` command line: `check`, `run`, `version`. Wires the proxy, admin API and, with feature `kubernetes`, the Kubernetes provider. Uses jemalloc on Linux. | `ferrum-proxy`, `ferrum-config`, `ferrum-admin`, `ferrum-model`, `ferrum-tenancy`, `tokio`, optional `ferrum-k8s-provider` |
| `ferrum-model` | Versioned configuration types shared by every provider (the Rust form of the YAML schema). | `serde` only |
| `ferrum-config` | Reads and validates a configuration without binding sockets: strict YAML parsing with field paths, cross-reference checks, TLS file validation, revision handling. | `ferrum-model`, `ferrum-router`, `ferrum-tenancy`, `openssl`, `serde-saphyr` |
| `ferrum-router` | Immutable host and path routing index. | `ferrum-model`, `http` |
| `ferrum-upstream` | Endpoint health state, balancing weights and connection pool identity. | `ferrum-model`, `tokio` |
| `ferrum-policy` | Request policies as a pure library: JWT authentication (JWKS, HMAC) and local rate limiting. | `ferrum-model`, `hyper`, `openssl`, `base64`, `subtle` |
| `ferrum-proxy` | The Pingora adapter and per-request context: listeners, TLS, routing, policy chain, balancing, retries, health checking, mirroring, reload and tenant admission. | `pingora`, `ferrum-router`, `ferrum-policy`, `ferrum-upstream`, `ferrum-telemetry`, `ferrum-config`, `ferrum-tenancy`, `arc-swap` |
| `ferrum-telemetry` | Bounded Prometheus metrics and the batched JSON access log (the `/healthz`, `/readyz` and `/metrics` endpoints are served from `ferrum-proxy`). | `hyper`, `tokio`, `openssl`, `serde` |
| `ferrum-admin` | The admin API: validate, apply, roll back and inspect configuration over a loopback or unix-socket HTTP/1.1 listener, with persisted last-known-good state. | `ferrum-config`, `ferrum-model`, `ferrum-tenancy`, `hyper`, `openssl`, `subtle` |
| `ferrum-tenancy` | Pure building blocks of multi-tenancy: tenant identifiers, destination (SSRF) policy, host-claim algebra and path confinement. | `ferrum-model` |
| `ferrum-gwapi` | A pure translation from Gateway API objects to a Ferrum `Config`. No Kubernetes client. | `ferrum-model`, `ferrum-config`, `ferrum-k8s-contract`, `ferrum-tenancy`, `gateway-api`, `k8s-openapi` |
| `ferrum-k8s-contract` | The interface between controller and data plane: Secret and ACK record formats, resource naming, gzip and SHA-256 helpers. No Kubernetes types. | `ferrum-model`, `flate2`, `openssl`, `serde` |
| `ferrum-k8s-provider` | The data-plane side of Kubernetes mode: boots from the config Secret, watches it, applies revisions through the same preflight and install path, reports ACK/NACK. | `ferrum-proxy`, `ferrum-config`, `ferrum-k8s-contract`, `kube`, `k8s-openapi`, `tokio` |
| `ferrum-controller` | The `ferrum-controller` binary: informers, work queue, per-Gateway reconcile, provisioning of the data plane, status writing, ACK handling, leader election with fencing, health and metrics endpoints. | `ferrum-gwapi`, `ferrum-k8s-contract`, `ferrum-config`, `ferrum-model`, `ferrum-tenancy`, `kube`, `gateway-api`, `tokio`, `tracing` |

## Dependency layers

```text
ferrum-model
   ^
   |-- ferrum-tenancy
   |-- ferrum-router
   |-- ferrum-upstream
   |-- ferrum-policy
   |-- ferrum-config  (model, router, tenancy)
   |-- ferrum-telemetry
   |
ferrum-proxy  (config, router, policy, upstream, telemetry, tenancy, pingora)
   ^
   |-- ferrum-admin    (config, tenancy; not proxy)
   |-- ferrum-bin      (proxy, config, admin, optional k8s-provider)

ferrum-k8s-contract (model)
   ^-- ferrum-gwapi (config, contract) --> ferrum-controller (kube)
   ^-- ferrum-k8s-provider (proxy, config) --> ferrum-bin [feature kubernetes]
```

The `kube` client is built with the OpenSSL TLS backend, so the workspace links a single TLS stack shared with Pingora. Dependency policy: [`docs/dependencies.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/dependencies.md).

## Next steps

- [Architecture overview](overview.md)
- [Contributing](../project/contributing.md)
