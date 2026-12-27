# Data-plane provisioning

This page describes what the controller creates for every `Gateway`, how you size and configure those objects, and how configuration reaches the running pods. Read it when you plan capacity, write network policy or debug a data plane.

## What the controller creates

For a Gateway `<name>` in namespace `<ns>`, the controller creates these objects in `<ns>`. All names are derived from the Gateway: `fg-` plus the Gateway name (lowercased, non-alphanumerics folded to dashes, truncated to 40 characters) plus `-` plus the first 8 hex characters of `sha256("<ns>/<name>")`. Every name stays within 63 characters.

| Object | Name | Purpose |
|---|---|---|
| Deployment | `fg-<name>-<hash>` | The data-plane pods, container `ferrum`. |
| Service | `fg-<name>-<hash>` | One port per merged listener port. Type from `--service-type` (default `ClusterIP`). |
| Secret | `fg-<name>-<hash>-config` | The compiled configuration, TLS certificates and keys, and metadata. |
| ConfigMap | `fg-<name>-<hash>-status` | One ACK key per pod. |
| ServiceAccount, Role, RoleBinding | `fg-<name>-<hash>` | The pod's identity and its minimal permissions. |
| PodDisruptionBudget | `fg-<name>-<hash>` | Only when replicas is 2 or more. `minAvailable: 1`. |

Every object carries these labels, an owner reference to the Gateway (so deleting the Gateway deletes them all), and the annotation `ferrum.io/gateway: <ns>/<name>`:

| Label | Value |
|---|---|
| `app.kubernetes.io/managed-by` | `ferrum-controller` |
| `ferrum.io/gateway-hash` | the 8-hex hash |
| `gateway.networking.k8s.io/gateway-name` | the Gateway name (only if it is 63 characters or shorter) |

Find everything that belongs to a Gateway:

```sh
kubectl -n edge get deploy,svc,secret,cm,sa,role,rolebinding,pdb \
  -l gateway.networking.k8s.io/gateway-name=web
```

Labels and annotations in `Gateway.spec.infrastructure` are copied to these objects (except the config Secret) and to the pod template. See [Conformance and supported features](conformance.md#supported-features).

If every listener of a Gateway is invalid, the controller removes the Deployment and Service until at least one listener is valid.

## The pod

| Setting | Value |
|---|---|
| Image | `--data-plane-image` (chart `dataPlane.image`, default the controller image) |
| Pull secrets | `--data-plane-image-pull-secrets` (chart `dataPlane.imagePullSecrets`, default the names in `imagePullSecrets`), read from the namespace of the Gateway |
| Command | the image entrypoint `ferrum` with `run --kubernetes-secret <ns>/<config> --kubernetes-status <ns>/<status>` |
| Ports | one container port per listener port |
| Update strategy | `RollingUpdate`, `maxUnavailable: 0`, `maxSurge: 1` |
| Security | non-root user 65532, read-only root filesystem, all capabilities dropped, `RuntimeDefault` seccomp, no privilege escalation |
| Sysctl | `net.ipv4.ip_unprivileged_port_start=0`, so listeners may bind ports such as 80 and 443 |
| Volume | memory-backed `emptyDir` of at most 64Mi at `/run/ferrum` for the materialized configuration and keys |
| Operations endpoint | `127.0.0.1:9090` (`/healthz`, `/readyz`, `/metrics`), loopback only |
| Probes | exec `curl` against the loopback endpoint: readiness every 2 s, startup up to 60 s, liveness every 10 s |
| Shutdown | `preStop` sleep of 2 s, `FERRUM_SHUTDOWN_GRACE_MS=30000`, `terminationGracePeriodSeconds: 45` |

The data plane is the same `ferrum` binary documented in [Reload, drain and lifecycle](../guide/lifecycle.md), started from a Secret instead of a file. The image must include the `kubernetes` feature. Release images do; build your own as in [Installing with Helm](helm.md#build-and-load-the-image).

> **Note:** Port `9090` is reserved for the operations endpoint, so a Gateway listener on it reads `Accepted=False/PortUnavailable`. Because the endpoint is loopback only, Prometheus cannot scrape the data planes through the Service. Read data-plane metrics with `kubectl exec` (see [Troubleshooting](troubleshooting.md#controller-and-data-plane-endpoints)).

## Replicas

Every Gateway gets `--default-replicas` replicas (chart `dataPlane.replicas`, default `2`, range 1 to 100). There is no per-Gateway replica setting, because `spec.infrastructure.parametersRef` is not supported. The controller does not autoscale. You may attach a HorizontalPodAutoscaler to a Deployment, but the controller sets `spec.replicas` from `--default-replicas` and may overwrite it. This combination is untested.

With two or more replicas the controller adds a PodDisruptionBudget with `minAvailable: 1`.

## Resources

The default container resources are requests of `25m` CPU and `96Mi` memory, with **no limit**. Set them chart-wide:

```sh
helm upgrade ferrum deploy/helm/ferrum-gateway -n ferrum-system --reuse-values \
  --set dataPlane.resources.requests.memory=128Mi \
  --set dataPlane.resources.limits.memory=512Mi
```

Or with the controller flag `--data-plane-resources` (environment `FERRUM_DATA_PLANE_RESOURCES`), a JSON object:

```json
{"requests": {"cpu": "25m", "memory": "96Mi"}, "limits": {"memory": "512Mi"}}
```

The controller validates the value at start and exits on an error. Only `requests` and `limits` are allowed, with only `cpu`, `memory` and `ephemeral-storage`, positive quantities, and a limit that is not below its request. A change rolls every managed data-plane Deployment.

### Sizing guidance

The numbers below are single-host, indicative measurements (one macOS laptop, k3d in a colima VM, native arm64, generator and cluster sharing the host). They are not a guarantee and not a dedicated-host benchmark. Source: [memory benchmark notes](https://github.com/aupv9/ferrum-gateway/blob/main/docs/benchmarks/memory.md).

| Condition | Measured data-plane memory |
|---|---|
| Idle | 26 to 29 MiB |
| Steady state at the 10,000-compiled-route cap | 67 to 74 MiB |
| Transient peak while a snapshot is applied at the cap | 133 to 189 MiB |
| Each held proxied connection | about 26 KiB (5,000 held: 73 to 201 MiB RSS, cgroup peak 211 MiB) |

The default has no limit because a limit that kills the pod under a connection spike is worse than none: a 128Mi limit was OOM-killed by 5,000 held connections at the route cap, while 256Mi held them. If you set a limit, the project's starting point is a heuristic, not a measured guarantee:

```text
limit = 1.25 * (30 MiB + 16 KiB * compiled routes + 26 KiB * peak concurrent connections) + tmpfs use
```

For 10,000 routes and 5,000 connections this gives about 390 MiB. The memory-backed run directory counts toward the limit. Validate any limit under your own load. TLS connections and routes with heavy shapes were not measured.

## Service type and addresses

`--service-type` accepts `ClusterIP` (default), `NodePort` and `LoadBalancer`. It applies to every Gateway. The chart has no dedicated value, so set it with `controller.extraArgs`:

```sh
helm upgrade ferrum deploy/helm/ferrum-gateway -n ferrum-system --reuse-values \
  --set 'controller.extraArgs={--service-type=LoadBalancer}'
```

`Gateway.status.addresses` always holds the Service ClusterIP. For `LoadBalancer`, read the external address from `kubectl -n <ns> get svc fg-<name>-<hash>`. `Gateway.spec.addresses` is not supported.

## Listener changes and rollouts

The Service ports follow the Gateway's listeners. The listener set of a running process is fixed at boot, so a change to the set of listener names, bind ports or protocols (or to the global in-flight and connection limits) cannot be applied in place. The controller records a hash of those values in the pod template annotation `ferrum.io/listener-hash`. When it changes, the Deployment rolls: new pods start with the new listeners, and old pods stay until the new ones are Ready (`maxUnavailable: 0`). Traffic on unchanged ports continues during the roll.

Everything else is applied without a restart: routes, backends, hostnames, filters, endpoints and TLS certificates.

## How configuration reaches the pods

1. The controller compiles the Gateway, its routes, the Service endpoints (from EndpointSlices) and the referenced TLS Secrets into one configuration.
2. If its digest differs from the published one, the controller writes the config Secret with `revision` plus one. The Secret holds `meta.json` (format, revision, digest, listener hash), `config.json.gz` and `asset.<id>` keys with PEM material. The controller never logs key material.
3. Each pod holds a watch on that one Secret. On a new revision it decodes, validates and materializes the files under `/run/ferrum/rev-<n>/`, then installs the new revision through the same atomic path as an admin API update or `SIGHUP`. Requests in flight finish on the old revision.
4. The pod merge-patches its own key (its pod name) in the status ConfigMap: `applied` or `rejected`, the revision, the digest, its listener hash, and for a rejection a reason (`invalid-config`, `asset-error`, `restart-required` or `internal`) and a short message. It repeats the record every 30 seconds.
5. The controller reads the ConfigMap, decides `Programmed`, and prunes keys of pods that no longer exist.

Endpoint changes (pods scaling, readiness) produce new revisions the same way. In the project's k3d tests, a backend scaling from one to two replicas reached the data plane in a few seconds. A hand-edit of the config Secret is overwritten and, if invalid, rejected by the pod, which keeps serving its last good revision.

## Data-plane RBAC

Each data plane has its own ServiceAccount, Role and RoleBinding, restricted with `resourceNames`:

| Resource | Verbs |
|---|---|
| Its config Secret `fg-<name>-<hash>-config` | `get`, `list`, `watch` |
| Its status ConfigMap `fg-<name>-<hash>-status` | `get`, `patch` |

A pod cannot read any other Secret, including other Gateways' TLS keys. The ServiceAccount token is mounted only in these pods.

One residual risk: Kubernetes cannot restrict `patch` to a single key of a ConfigMap, so a compromised pod could overwrite another pod's ACK key. The controller ignores any ACK that a live Pod does not back (name, UID and listener hash must match). To close the gap with admission control, enable the optional `dataPlane.ackPolicy.enabled` policy (see [Installing with Helm](helm.md#ack-policy)).

## Next steps

- [Multi-tenancy on Kubernetes](multi-tenancy.md)
- [Troubleshooting](troubleshooting.md)
- [Production checklist](../operations/production.md)
