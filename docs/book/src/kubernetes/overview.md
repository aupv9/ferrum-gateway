# Gateway API controller

Ferrum runs on Kubernetes as a Gateway API controller, `ferrum-controller`. You describe traffic with `Gateway`, `HTTPRoute` and `GRPCRoute` resources. The controller turns them into running Ferrum data planes and keeps them current. Read this page to learn what the controller does, what it creates, and how it behaves when something goes wrong.

> **Note:** Ferrum is version 0.1.0 and pre-1.0. The controller passes the Gateway API v1.7.0 conformance suite (see [Conformance and supported features](conformance.md)), but no container image is published yet. You build the image yourself (see [Installing with Helm](helm.md)).

## What the controller does

The controller owns every `GatewayClass` whose `spec.controllerName` equals `ferrum.io/gateway-controller` (the default of `--controller-name`). For each `Gateway` of such a class it:

1. Provisions a dedicated data plane: one Deployment, one Service, a ServiceAccount, a Role and RoleBinding, and a PodDisruptionBudget when there are two or more replicas. See [Data-plane provisioning](data-plane.md).
2. Compiles the Gateway and every route attached to it into one complete Ferrum configuration and stores it in a per-Gateway config Secret. The Secret also holds the TLS certificates and keys the listeners reference.
3. Reads the acknowledgements the data-plane pods write to a per-Gateway status ConfigMap.
4. Writes status on the `GatewayClass`, the `Gateway` and every attached route.

Each Gateway gets its own data plane. Two Gateways never share a process, a Service address or a config Secret.

## How the pieces fit together

```text
                 Kubernetes API server
   GatewayClass  Gateway  HTTPRoute  GRPCRoute  ReferenceGrant
   Service  EndpointSlice  TLS Secret  Namespace
        |  watch                              ^  status
        v                                     |  (GatewayClass, Gateway, routes)
  +-----------------------------------------------------+
  |  ferrum-controller   (2 replicas, 1 leader)         |
  |  translate -> compile -> publish -> read ACKs       |
  +-----------------------------------------------------+
        | create / patch                      ^
        v                                     |  ACK / NACK per pod
  per Gateway:                                |
   Secret    fg-<name>-<hash>-config          |
   Deployment + Service + SA/Role + PDB       |
   ConfigMap fg-<name>-<hash>-status  <-------+
        |                                     |
        |  watch the Secret                   |
        v                                     |
  data-plane pods (ferrum run --kubernetes-secret ...)
   apply new revision atomically, keep serving the last good one
```

The data planes pull. Each pod watches its own config Secret through the Kubernetes API, validates a new revision, applies it without a restart, and reports the result by patching its own key in the status ConfigMap. Nothing is pushed to the pods.

## Config distribution and acknowledgement

Every published configuration has a monotonically increasing revision number. The controller increments it only when the compiled configuration or its TLS assets change. A pod:

1. Notices the new Secret revision.
2. Validates it with the same checks `ferrum check` runs, then installs it atomically.
3. Writes an ACK record with `result: applied` (or `rejected` with a reason and a short message) into the status ConfigMap. It repeats the record every 30 seconds as a heartbeat.

The controller trusts an ACK only if its key names a live Pod of that Gateway and the recorded pod UID and listener hash match that Pod. It ignores and prunes other keys. See [Data-plane provisioning](data-plane.md#how-configuration-reaches-the-pods) for the details and the optional admission policy that hardens this further.

## Status conditions

| Resource | Condition | Meaning |
|---|---|---|
| GatewayClass | `Accepted=True` | The controller owns the class. `Accepted=False/InvalidParameters` if `spec.parametersRef` is set (not supported). |
| Gateway | `Accepted` | The Gateway spec is usable. `False/UnsupportedAddress` for `spec.addresses`, `False/InvalidParameters` for `spec.infrastructure.parametersRef`, `ListenersNotValid` when listeners are invalid. |
| Gateway | `Programmed=True` | The Service has a ClusterIP and at least one Ready pod runs the current revision. The message reads `k of n replicas at revision R`. |
| Gateway | `Programmed=False` | `Pending` while the Service address or a Ready pod at the current revision is missing. `Invalid` when the configuration cannot be published or every pod rejected the revision. |
| Listener | `Accepted`, `Conflicted`, `ResolvedRefs`, `Programmed` | Per-listener results, for example `UnsupportedProtocol`, `PortUnavailable`, `InvalidCertificateRef`, `RefNotPermitted`. |
| Route (per parent) | `Accepted`, `ResolvedRefs` | Whether the route attached to the parent and whether its backends and references resolved. |

`status.addresses` of a Gateway holds the Service ClusterIP. Programmed does not wait for a load balancer address. See [Troubleshooting](troubleshooting.md) for every reason string and what to do about it.

The controller writes only its own entries in `status.parents` of a route and leaves entries from other controllers untouched.

## Route admission and limits

A Gateway compiles to at most **10,000 routes** (`MAX_ROUTES` in `ferrum-config`). One HTTPRoute with several rules, hostnames or matches compiles to several routes, so the cap is on compiled routes, not on HTTPRoute objects. A second cap applies to the config Secret: **1,000,000 bytes** (`MAX_SECRET_BYTES` in `ferrum-k8s-contract`; the Kubernetes limit for a Secret is 1 MiB).

Reaching a cap does not break the Gateway. The controller publishes as many routes as fit and marks the rest:

- Routes are admitted oldest first, by `creationTimestamp` and then by `namespace/name`.
- Admission is sticky. A route that is already admitted keeps its slot. A newer route never displaces it, even when its timestamp is older or equal. An admitted route that grows keeps its place. If the admitted set no longer fits, the newest admitted routes are shed first.
- A route left out gets `Accepted=False` with reason `RouteLimitExceeded` on every parent. It is published automatically when room frees up.
- The Gateway stays `Programmed=True`, and its message carries a warning with the number of routes left out. The gauge `ferrum_controller_routes_excluded` counts them.
- Invalid routes are filtered out before the cap and use no slot.
- A route that is deleted and recreated gets a new UID and counts as a newcomer.

After a controller restart or a leader change the controller rebuilds the admitted set from the routes in the currently published config Secret and from `Accepted=True` entries in route status.

Evidence: a Gateway with 5,000 two-rule HTTPRoutes (10,000 compiled routes) stayed Programmed and excluded exactly the surplus route in a single-host k3d test (see sections 14 and 15 of [ACCEPTANCE](https://github.com/aupv9/ferrum-gateway/blob/main/docs/ACCEPTANCE.md)). Treat this as indicative.

## Failure behaviour

| Event | What happens |
|---|---|
| The controller cannot compile a Gateway (for example a duplicate listener, or certificates alone over the cap) | The last published Secret stays in place and keeps serving. The Gateway reads `Programmed=False/Invalid`. Routes that are not in the last published revision read `Accepted=False/Pending`. |
| Some routes are invalid | Only those routes are left out (`Accepted=False/UnsupportedValue`), however many there are. The rest is published. |
| A certificate cannot be served | Only its listener is left out (`ResolvedRefs=False/InvalidCertificateRef`). An expired certificate is still served. |
| A pod rejects a revision (NACK) | The pod keeps serving its last good revision. The Gateway turns `Invalid` only when every current pod rejected the desired revision. |
| The config Secret is edited or corrupted by hand | The data plane rejects what fails validation and keeps the last good configuration. The controller rewrites the Secret from the desired state. |
| A TLS Secret changes | The controller recompiles and publishes a new revision. The pods pick it up without a restart or dropped requests. |
| A listener port is added or removed | The pod template annotation `ferrum.io/listener-hash` changes and the Deployment rolls (`maxUnavailable: 0`, `maxSurge: 1`). |
| The controller is down | Data planes keep serving their last good configuration. Changes to Gateways and routes are not applied until a controller runs again. |
| All listeners of a Gateway are invalid | The controller removes the provisioned Deployment and Service. The Gateway reads `Programmed=False/Invalid`. |
| A Gateway is deleted | Kubernetes garbage-collects every provisioned object, including the Secret with the key material, through owner references. |

## Leader election

`ferrum-controller` uses a Lease (default `ferrum-controller-leader` in the controller namespace). The timings are fixed: 15 s lease, 5 s renew, 2 s retry. Every replica runs the informers and answers `/readyz`, so a standby takes over quickly. Only the leader reconciles and writes.

A controller that loses the Lease exits with a non-zero code and the Deployment restarts it. Every write goes through a leadership fence that closes before a standby may take over. In-flight reconciles are dropped when it closes.

The `ferrum_controller_leader` gauge is `1` on the replica that holds the Lease. Disable election with `--leader-election=false` only for a single replica.

## What is not supported

- `GatewayClass.spec.parametersRef` and `Gateway.spec.infrastructure.parametersRef`. Both are rejected. Per-Gateway replicas and resources are therefore chart-wide settings.
- `Gateway.spec.addresses`.
- Listener protocols other than HTTP and HTTPS, and TLS passthrough. TLSRoute, TCPRoute and UDPRoute are not implemented.
- Regular-expression matches, `ExtensionRef` filters and `BackendTLSPolicy`. See [Conformance and supported features](conformance.md#not-supported).

## Next steps

- [Installing with Helm](helm.md)
- [Gateways and routes](routes.md)
- [Controller flags and Helm values](../reference/controller.md)
