# Design decisions

This page summarizes the architecture decision records (ADRs) and points to the longer design documents. It is for readers who want to know why Ferrum works the way it does.

The records live in [`docs/adr/`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/README.md). The status column quotes the repository. ADR-001 and ADR-005 were accepted during the loopback prototype; the others were accepted once their implementation was verified (see the [acceptance guide](https://github.com/aupv9/ferrum-gateway/blob/main/docs/ACCEPTANCE.md)).

| ADR | Title | Status | Decision |
|---|---|---|---|
| [001](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0001-pingora-protocol-adapter.md) | Pingora protocol adapter | Accepted for loopback prototype | Pingora owns protocol parsing, listeners, the proxy lifecycle and upstream pooling. Ferrum owns configuration, routing and policies. `ferrum-proxy` is the adapter boundary. Pingora is pinned to an exact released version. |
| [002](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0002-standalone-runtime.md) | Standalone runtime | Accepted (v0.1) | One multi-threaded process for standalone operation. No database, Redis or synchronous control-plane call on the default request path. The Kubernetes controller is a separate reconciler. |
| [003](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0003-immutable-routing-snapshots.md) | Immutable routing snapshots | Accepted (v0.1) | Compile configuration into immutable snapshots published with `ArcSwap`. Publication is serialized and each request holds one `Arc`. Mutable health, pool and quota state lives outside snapshots with bounded cardinality. |
| [004](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0004-versioned-configuration.md) | Versioned configuration | Accepted | YAML with a versioned, JSON-compatible schema for standalone configuration and JSON for the admin API. Validate and compile before publication. One routing engine for file, admin and Kubernetes sources. |
| [005](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0005-tls-backend-selection.md) | TLS backend selection | OpenSSL selected for loopback prototype | Use Pingora's OpenSSL backend with the host's OpenSSL libraries, keeping host security updates part of dependency review. |
| [006](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0006-kubernetes-config-distribution.md) | Kubernetes configuration distribution | Accepted (v0.3) | One data plane per Gateway. The controller compiles the full configuration into a per-Gateway Secret. Pods pull it through the Kubernetes API and report ACK/NACK in a status ConfigMap. |
| [007](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0007-multi-tenancy.md) | Multi-tenancy (tenant foundations) | Accepted (v0.4-alpha) | Tenancy is an optional additive layer. Tenant identity is derived from the authenticated control-plane identity (admin credential or namespace label), never presented by the tenant. All sources cross one validation choke point. A shared process gives logical isolation only. |
| [008](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0008-config-schema-and-admin-client.md) | Configuration schema and admin client | Accepted | A JSON Schema for each configuration document is derived from the model types and completed by an overlay that takes its limits from the validators; it is advisory, `ferrum check` stays authoritative. `ferrum admin` is an admin API client in the main binary: diff before apply, `If-Match` on every write, no new runtime dependencies. |

## Design documents

| Document | Contents |
|---|---|
| [Technical design (TDD)](https://github.com/aupv9/ferrum-gateway/blob/main/docs/TDD.md) | Architecture, workspace layout, configuration contract, request flow, resilience, policies, threat model, test plan and benchmark protocol. |
| [Kubernetes design (v0.3)](https://github.com/aupv9/ferrum-gateway/blob/main/docs/v0.3-kubernetes-design.md) | Topology, controller and data-plane interface contract, Gateway API mapping, Helm and conformance harness, with amendments from later review rounds. |
| [Multi-tenancy design (v0.4)](https://github.com/aupv9/ferrum-gateway/blob/main/docs/v0.4-multitenancy-design.md) | Tenant model, platform policy, composition of slices, budgets and the threat model. |
| [Product requirements (PRD)](https://github.com/aupv9/ferrum-gateway/blob/main/docs/PRD.md) | Goals, requirements and the scope of each release. |
| [Roadmap](https://github.com/aupv9/ferrum-gateway/blob/main/docs/ROADMAP.md) and [acceptance guide](https://github.com/aupv9/ferrum-gateway/blob/main/docs/ACCEPTANCE.md) | Work items, evidence and reproduction steps. |

> **Note:** These documents are working design records written during development. Where one disagrees with this book or with the code, the code and the book's reference pages win.

## Next steps

- [Architecture overview](overview.md)
- [Crate map](crates.md)
