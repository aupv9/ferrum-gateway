# ADR-006 Kubernetes configuration distribution

**Status** — Accepted (implemented in v0.3; see [v0.3-kubernetes-design.md](../v0.3-kubernetes-design.md) and [ACCEPTANCE](../ACCEPTANCE.md) section 6).

## Context

TDD section 11 left the controller-to-data-plane transport open ("authenticated transport or mounted
config mechanism, the spike chooses") together with the ACK/NACK mechanism. Constraints:

- The admin API binds loopback or a unix socket only; remote mTLS is not implemented.
- Config contains TLS private keys when a Gateway terminates TLS. Keys must not enter general
  snapshots, logs, annotations or ConfigMaps.
- The official Gateway API conformance suite creates many Gateways at once with overlapping listener
  ports, expects a distinct address per Gateway, and waits on status with bounded timeouts.
- Config apply must stay atomic and keep the last good revision on failure (ADR-003, ADR-004).
  Multi-replica rollout is not atomic; convergence is reported, not promised.

## Decision

1. **Per-Gateway data plane.** The controller provisions one Deployment, Service, ServiceAccount, Role,
   RoleBinding, config Secret and status ConfigMap for every Gateway whose class it owns. A shared
   per-class fleet cannot give each Gateway its own address and overlapping ports.
2. **Full desired state, compiled by the controller.** The controller compiles a complete
   `ferrum_model::Config` per Gateway (pure function, no Kubernetes client, crate `ferrum-gwapi`)
   and writes it to the Gateway's config Secret together with the TLS material it needs. The
   Secret carries a monotonic `revision` and a content digest.
3. **Pull over the Kubernetes API.** Each data-plane pod runs `ferrum run --kubernetes-secret ns/name`
   (cargo feature `kubernetes`, crate `ferrum-k8s-provider`). It reads the Secret at boot, watches it
   through the API server (no kubelet volume sync delay), materialises it into a tmpfs directory and
   applies it through `ProxyPlane::preflight` + `ProxyPlane::install`, the same atomic path used by
   SIGHUP and the admin API. The admin API stays disabled in this mode.
4. **ACK/NACK through a status ConfigMap.** Each pod merge-patches its own key in the Gateway's status
   ConfigMap with `{desiredRevision, appliedRevision, result, digest, listenerHash, message}`. The
   controller watches those ConfigMaps and derives the `Programmed` condition from pods that are
   Ready and have applied the desired revision. On NACK the pod keeps serving the last good revision.
5. **Listener changes restart the pod.** Listener name/bind/protocol and `limits.maxInFlight`,
   `limits.maxConnections` are immutable in a running process. The controller puts a `listenerHash`
   into the Deployment pod template annotation, so any such change is a rolling restart. TLS material,
   routes and endpoints change without restart (FR-04 hot swap).
6. **Least privilege per Gateway.** The data-plane ServiceAccount of a Gateway may only `get/list/watch`
   its own config Secret and `get/patch` its own status ConfigMap (Role with `resourceNames`).
   The controller reads Secret data only on demand (metadata-only watch plus `get`) and holds it in
   memory only.
7. **Gateway API v1.7.0, standard channel, profile GATEWAY-HTTP.** Core first, then explicitly listed
   extended features. Only features whose conformance tests pass are advertised in
   `GatewayClass.status.supportedFeatures` and in the committed report.
8. **Conformance runs in-cluster** as a Job on k3d with ClusterIP Gateway addresses, because the colima
   docker network is not routable from the macOS host and per-Gateway LoadBalancer Services with
   overlapping ports collide in k3s ServiceLB.

## Alternatives rejected

- Mounted Secret volume only: kubelet sync delay (up to a minute or more), no ACK. Kept only as the
  documented fallback if the API watch is blocked.
- Controller pushes to pods (HTTP/gRPC with mTLS, xDS-like): needs admin remote mTLS, pod discovery,
  retries and per-pod state. Deferred; the Secret schema is transport-agnostic so a push channel can be
  added later.
- One shared data plane per GatewayClass: breaks per-Gateway addresses and overlapping ports.
- Pod annotation for ACK: needs `patch pods`, which cannot be scoped to the pod's own name with RBAC.

## Consequences

- Every endpoint change produces a new Secret revision for each Gateway that uses the Service. The
  controller debounces (250 ms minimum interval per Gateway) and skips writes when the digest is
  unchanged. Revision cost is O(config size); an EDS-style incremental channel is future work.
- A Secret is limited to 1 MiB. Config is stored gzip-compressed; a Gateway whose compiled config
  exceeds the limit is reported `Programmed=False, reason=Invalid`.
- The data-plane binary links kube-rs behind a feature flag, so the standalone build is unchanged.
- Convergence is observable (`k of n replicas at revision R`) but not atomic across replicas.
- Controller loss does not affect traffic; pods keep serving the last good config.
- Adds the dependency set listed in the design doc (kube, k8s-openapi, gateway-api) and requires
  `cargo audit` review of the new tree.
