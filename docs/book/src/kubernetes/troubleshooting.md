# Troubleshooting

This page lists common symptoms on Kubernetes, their causes and fixes, plus the kubectl commands and endpoints you need to investigate. Start with the first section, which finds the objects of a Gateway.

## Find the objects of a Gateway

Replace `edge` and `web` with the Gateway's namespace and name:

```sh
kubectl -n edge get gateway web -o yaml
kubectl -n edge get deploy,pod,svc,secret,cm -l gateway.networking.k8s.io/gateway-name=web
kubectl -n ferrum-system logs deploy/ferrum-controller
kubectl -n edge logs deploy/fg-web-<hash>
```

The data-plane objects are named `fg-<name>-<hash>`. Read the exact names from the first `get` above. Never print the config Secret without redacting it, because it holds TLS private keys.

Show all conditions at a glance:

```sh
kubectl -n edge get gateway web \
  -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason}: {.message}{"\n"}{end}'
kubectl -n edge get gateway web \
  -o jsonpath='{range .status.listeners[*]}{.name}: {range .conditions[*]}{.type}={.status}/{.reason} {end}{"\n"}{end}'
kubectl -n app get httproute shop \
  -o jsonpath='{range .status.parents[*].conditions[*]}{.type}={.status}/{.reason}: {.message}{"\n"}{end}'
```

## Nothing happens to a Gateway (no status at all)

| Cause | Fix |
|---|---|
| The `GatewayClass` named by `spec.gatewayClassName` does not exist, or its `controllerName` is not `ferrum.io/gateway-controller`. | `kubectl get gatewayclass`. The controller ignores classes it does not own. |
| The controller is not running or not leader. | `kubectl -n ferrum-system get pods`. Read the logs. See [Leader election](#leader-election). |
| The Gateway API CRDs are missing or a different version. | `kubectl get crd gateways.gateway.networking.k8s.io`. See [Installing with Helm](helm.md#gateway-api-crds). |

## The Gateway is not Programmed

Read `Programmed` reason and message first.

| Reason and message | Cause | Fix |
|---|---|---|
| `Pending`: "waiting for the Service address" | The Service has no ClusterIP yet. | Wait. If it persists, `kubectl get svc fg-...` and check the controller logs for apply errors. |
| `Pending`: "waiting for a ready replica at revision N" | No Ready pod has applied revision N. | `kubectl get pods`. Look at pod events (`ImagePullBackOff`, `CrashLoopBackOff`, failing probes). Check the status ConfigMap for ACKs. |
| `Invalid`: "no listener can be programmed" | Every listener is invalid. The controller removes the Deployment and Service. | Read each listener's `Accepted`, `Conflicted` and `ResolvedRefs` conditions and fix them. |
| `Invalid`: "compiled configuration is invalid and was not published (the last good revision keeps serving): ..." | The compiled configuration failed validation, for example certificates over the size cap. | Fix the cause named in the message. The previous revision keeps serving meanwhile, and `status.addresses` keeps its address. |
| `Invalid`: "data plane rejected revision N: ..." | Every pod rejected the revision (NACK). | See [Data plane rejected the config](#the-data-plane-rejected-the-config). |

`Programmed=True` with a message such as `1 of 2 replicas at revision 5` is healthy but not fully converged. If a "WARNING" about routes left out appears, see `RouteLimitExceeded` below.

## Gateway or listener conditions

| Condition and reason | Meaning and fix |
|---|---|
| Gateway `Accepted=False/UnsupportedAddress` | `spec.addresses` is set. Remove it. |
| Gateway `Accepted=False/InvalidParameters` | `spec.infrastructure.parametersRef` is set. Not supported. Remove it. |
| Gateway `Accepted=True/ListenersNotValid` | The Gateway works, but some listeners are invalid. Check the listener conditions. |
| Listener `Accepted=False/UnsupportedProtocol` | Only `HTTP` and `HTTPS` are supported, and TLS `Passthrough` is not. |
| Listener `Accepted=False/PortUnavailable` | The port is 0 or 9090 (reserved for the data plane's operations endpoint). |
| Listener `Accepted=False/Invalid` | The hostname is not valid. |
| Listener `ResolvedRefs=False/InvalidRouteKinds` | `allowedRoutes.kinds` lists kinds other than `HTTPRoute` and `GRPCRoute`. |
| Listener `Conflicted=True/ProtocolConflict` or `HostnameConflict` | Another listener on the same port uses a different protocol, or the same protocol and hostname. Change the port or hostname. |
| Listener `ResolvedRefs=False/InvalidCertificateRef` | The `certificateRef` is missing, is not a core `Secret`, does not exist, or is not a valid `kubernetes.io/tls` Secret. Also when the data plane could not serve it: the PEM does not parse, the key is encrypted or belongs to another certificate, OpenSSL refuses a weak key, or the certificate has no DNS name and another one is the default of the port. The message says which. Fix the Secret. Only this listener is left out. |
| Listener `ResolvedRefs=False/RefNotPermitted` | The Secret is in another namespace without a `ReferenceGrant`, or (with tenancy) belongs to another tenant. |
| Listener `Programmed=False/Invalid` | The listener cannot be programmed, usually following one of the above. |
| GatewayClass `Accepted=False/InvalidParameters` | `spec.parametersRef` is set. Not supported. |

## Route conditions

For each parent of a route, read `Accepted` and `ResolvedRefs`.

| Condition and reason | Cause | Fix |
|---|---|---|
| `Accepted=False/NoMatchingParent` | `sectionName` or `port` of the `parentRef` matches no listener. | Fix the `parentRef`. |
| `Accepted=False/NotAllowedByListeners` | No listener allows the route's namespace, kind or protocol. | Adjust the listener's `allowedRoutes` (`namespaces.from`, `kinds`). |
| `Accepted=False/NoMatchingListenerHostname` | The route's `hostnames` do not intersect the listener hostname. | Fix hostnames. |
| `Accepted=False/UnsupportedValue` | The route uses something Ferrum cannot honor: a `RegularExpression` match, an unsupported redirect status code, `RequestRedirect` with `URLRewrite`, `ReplacePrefixMatch` without a `PathPrefix` match, a bad duration, more than 8 mirrors, and similar. The message names the cause. | Change the route. Only this route is left out. |
| `Accepted=False/RouteLimitExceeded` | The Gateway is at its limit of 10,000 compiled routes or its config size cap. | Remove routes or split them across Gateways. Routes already admitted keep their slots. See [route admission](overview.md#route-admission-and-limits). |
| `Accepted=False/Pending` | The Gateway configuration is invalid and was not published, and this route is not in the last published revision. | Fix the Gateway first (see "not Programmed"). |
| `Accepted=False/TenantNotPermitted`, `HostNotOwned`, `TenantQuotaExceeded` | Multi-tenancy refused the route. | See [Multi-tenancy on Kubernetes](multi-tenancy.md#status-and-reasons). |
| `ResolvedRefs=False/BackendNotFound` | The Service does not exist or has no such port. Requests to that backend get `500`. | Create the Service or fix the name and port. |
| `ResolvedRefs=False/InvalidKind` | A `backendRef` is not a `Service`, or the rule uses an `ExtensionRef` filter (not supported). Requests to the rule get `500`. | Use a `Service` and remove the `ExtensionRef` filter. |
| `ResolvedRefs=False/RefNotPermitted` | The Service is in another namespace and no `ReferenceGrant` allows this route. | Create a `ReferenceGrant` in the Service's namespace. With tenancy, a platform grant is also needed. |
| `ResolvedRefs=False/UnsupportedProtocol` | The Service port `appProtocol` is not `http`, `kubernetes.io/h2c` or `kubernetes.io/ws`. | Change `appProtocol`. |

> **Note:** If a rule's backends all have weight 0 or a backend is invalid, requests matching it get a `500` response. This follows the Gateway API requirement and does not indicate a data-plane fault.

## The data plane rejected the config

A pod writes a NACK into the status ConfigMap and keeps serving its last good revision. Read the records:

```sh
kubectl -n edge get cm -l gateway.networking.k8s.io/gateway-name=web -o yaml
```

Under `data`, each key is a pod name and each value is JSON with `result` (`applied` or `rejected`), `desiredRevision`, `appliedRevision`, `reason` and `message`. The reasons are:

| Reason | Meaning |
|---|---|
| `invalid-config` | The configuration failed the data plane's validation. The message names the field. |
| `asset-error` | A certificate or key could not be materialized or parsed. |
| `restart-required` | The change needs a different listener set than the running process. The Deployment rolls on its own. If it does not, check that the pod template annotation `ferrum.io/listener-hash` changed. |
| `internal` | An unexpected data-plane error. Read the pod log. |

The Gateway turns `Programmed=False/Invalid` only if every current pod rejected the desired revision. Fix the cause (usually a route or a certificate) and the controller publishes a new revision.

If the controller ignores ACKs, check that pods' names and UIDs match: the controller trusts a record only for a live Pod of the Gateway with the same UID and listener hash. If you enabled `dataPlane.ackPolicy`, ACK writes need a pod-bound ServiceAccount token (Kubernetes 1.30 or newer).

## A pod is in ImagePullBackOff

Provisioned data-plane pods can land on any node, so the image must be present on every node (or pullable from a registry). A message such as `ErrImageNeverPull` means `image.pullPolicy=Never` and the image is missing on that node.

On k3d, import into every node and confirm with `crictl`:

```sh
k3d image import ferrum-gateway:dev --cluster <name> --mode direct
for n in $(docker ps --format '{{.Names}}' | grep '^k3d-<name>-'); do
  echo "$n"; docker exec "$n" crictl images | grep ferrum-gateway
done
```

> **Note:** Imported images can disappear later. When a node's disk is nearly full (about 85 percent), the kubelet garbage-collects unused images (`FreeDiskSpaceFailed` events), and a locally imported image that no pod currently uses can be removed. Re-import it and confirm with `crictl images`. In the project's own testing this caused an `ImagePullBackOff` on one node after an apparently successful import.

For a registry image, check that the tag exists. If the registry needs credentials, check that `imagePullSecrets` is set and that the Secret exists in the namespace of the failing pod: a data-plane pod runs in the namespace of its Gateway, not in the release namespace (see [Private registry](helm.md#private-registry)). The controller and the data planes use the same image unless `dataPlane.image` is set. The data-plane image must be built with `FERRUM_FEATURES=kubernetes`. Otherwise `ferrum run --kubernetes-secret` fails at start with a message that the flags need the `kubernetes` feature, and the pod goes into `CrashLoopBackOff`.

## Data-plane pods are not Ready

- `kubectl -n edge describe pod <pod>` shows probe failures. The probes call `curl` against `127.0.0.1:9090` inside the pod.
- `kubectl -n edge logs <pod>` shows the boot error. A pod retries reading its config Secret for up to 120 seconds at boot.
- A pod that restarts under many held connections may have hit a memory limit. See [Data-plane provisioning](data-plane.md#sizing-guidance).

## Leader election

Two controller replicas run by default. Exactly one is leader (`ferrum_controller_leader` is `1` on it). Standby replicas stay Ready and wait.

| Symptom | Cause and fix |
|---|---|
| Both replicas Ready, nothing reconciled | No leader yet. Check logs for "acquired leadership". The Lease lives in the controller namespace: `kubectl -n ferrum-system get lease ferrum-controller-leader`. |
| Controller restarts with "lost leadership, exiting" | It could not renew the Lease for 10 seconds, or another replica took it. This is by design: the Deployment restarts it. Check API server health and the controller's RBAC for `leases`. |
| Controller logs RBAC "forbidden" errors | The ClusterRole or Role was changed. Reinstall the chart or compare with `helm template`. |
| `/readyz` returns 503 "informers not synced" | The informers have not finished their first list. Wait, or check API access and CRDs. |

After a failover, a new leader takes over within about 15 seconds (the lease duration), and data planes keep serving throughout.

## Controller and data-plane endpoints

The controller serves `/healthz`, `/readyz` and `/metrics` on `--metrics-addr` (the chart uses port 8081):

```sh
kubectl -n ferrum-system port-forward deploy/ferrum-controller 8081:8081
curl -s localhost:8081/metrics | grep ferrum_controller_
```

Controller metrics:

| Metric | Type | Meaning |
|---|---|---|
| `ferrum_controller_leader` | gauge | `1` on the replica holding the Lease. |
| `ferrum_controller_reconcile_total`, `_errors_total` | counter | Reconciles run and failed. |
| `ferrum_controller_reconcile_duration_seconds` | histogram | Reconcile duration. |
| `ferrum_controller_queue_depth` | gauge | Gateways waiting to be reconciled. |
| `ferrum_controller_config_revisions_written_total` | counter | Config Secret revisions written. |
| `ferrum_controller_status_writes_total`, `_status_conflicts_total` | counter | Status patches sent and rejected with 409. |
| `ferrum_controller_ack_lag_revisions` | gauge | Largest desired-minus-applied revision across Gateways. |
| `ferrum_controller_routes_excluded` | gauge | Routes left out because of the route or size limit. |
| `ferrum_controller_tenancy_policy_loaded`, `_invalid_total` | gauge, counter | Present with tenancy only. |
| `ferrum_controller_tenant_excluded{tenant}` | gauge | Routes refused by tenancy, per tenant. |
| `ferrum_controller_ratelimit_policy_loaded`, `ferrum_controller_ratelimit_targets{state}` | gauge | Distributed rate limit policy loaded, and its targets by state. See [Distributed rate limiting on Kubernetes](distributed-rate-limiting.md#target-states). |
| `ferrum_controller_jwt_policy_loaded`, `ferrum_controller_jwt_targets{state}` | gauge | JWT policy loaded, and its targets by state. See [JWT authentication on Kubernetes](jwt-authentication.md#metrics-and-alerts). |

A rising `ferrum_controller_ack_lag_revisions` means pods are not applying revisions. A rising `ferrum_controller_reconcile_errors_total` means reconciles are failing. Read the controller log for the error.

The data plane's endpoint is loopback only (`127.0.0.1:9090`), so read it from inside the pod. The image includes `curl`:

```sh
kubectl -n edge exec deploy/fg-web-<hash> -- curl -s http://127.0.0.1:9090/readyz
kubectl -n edge exec deploy/fg-web-<hash> -- curl -s http://127.0.0.1:9090/metrics | grep reload_total
```

`reload_total{result="failure"}` counts rejected reloads. All data-plane metrics are in [Metrics](../reference/metrics.md).

## Increase log detail

The chart sets `RUST_LOG` from `controller.logLevel` (default `info`):

```sh
helm upgrade ferrum deploy/helm/ferrum-gateway -n ferrum-system --reuse-values --set controller.logLevel=debug
```

Use `--log-format=json` through `controller.extraArgs` for structured logs.

## Next steps

- [Gateway API controller](overview.md)
- [Controller flags and Helm values](../reference/controller.md)
