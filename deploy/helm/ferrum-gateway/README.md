# ferrum-gateway Helm chart

Installs the Ferrum Gateway API controller (design `docs/v0.3-kubernetes-design.md`, section 8 and 11), its least-privilege RBAC,
a PodDisruptionBudget and the `GatewayClass` `ferrum` (`controllerName: ferrum.io/gateway-controller`). The controller provisions a
data plane (Deployment, Service, ServiceAccount, Role, RoleBinding, config Secret, status ConfigMap) for every Gateway.

```sh
helm install ferrum deploy/helm/ferrum-gateway -n ferrum-system --create-namespace \
  --set image.repository=ghcr.io/example/ferrum-gateway --set image.tag=0.3.0
```

| Value | Default | Meaning |
|---|---|---|
| `image.repository`, `image.tag`, `image.pullPolicy` | `ferrum-gateway`, `dev`, `IfNotPresent` | One image carries `ferrum` and `ferrum-controller` |
| `dataPlane.image` | same as `image` | Image of provisioned data planes |
| `dataPlane.replicas` | 2 | `--default-replicas` (conformance values use 1) |
| `replicaCount` | 2 | Controller replicas (leader election via Lease `controller.leaseName`) |
| `controller.debounceMs`, `leaderElection`, `logLevel`, `extraArgs` | 100, true, info | Controller flags |
| `gatewayClass.create`, `name`, `controllerName` | true, `ferrum`, `ferrum.io/gateway-controller` | |
| `serviceMonitor.enabled` | false | Needs prometheus-operator CRDs |

## Gateway API CRDs

`crds/gateway-api-standard-v1.7.0-crds.yaml` contains the 10 CRDs of the pinned Gateway API v1.7.0 standard channel
(release asset `standard-install.yaml`, SHA-256 `4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1`). Helm installs
`crds/` on `helm install` only; it never upgrades or deletes them. To opt out because the cluster already owns the CRDs use
`helm install --skip-crds` (the design's `gatewayApi.installCRDs` value is not possible with Helm's `crds/` mechanism, see deviations in the work report).
Helm refuses non-CRD objects in `crds/`, so the upstream `safe-upgrades` ValidatingAdmissionPolicy and binding are left out
of the chart copy; clusters that want them apply the full upstream manifest (`tests/conformance/gateway-api-standard-v1.7.0.yaml`
does that for k3d). Regenerate the chart file by keeping only the `kind: CustomResourceDefinition` documents.

## Checks

```sh
helm lint deploy/helm/ferrum-gateway
helm template ferrum deploy/helm/ferrum-gateway -n ferrum-system | kubectl apply --dry-run=server -f -
```

The data plane runs with `ferrum run --kubernetes-secret` (features `kubernetes`) in the same image. The controller flags used by the
chart are `--controller-name --class-name --namespace --leader-election --lease-name --data-plane-image --default-replicas
--metrics-addr --debounce-ms`; it serves `/healthz`, `/readyz`, `/metrics` on `--metrics-addr` (0.0.0.0:8081) for kubelet httpGet probes.
