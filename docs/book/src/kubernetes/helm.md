# Installing with Helm

This page shows how to install the Ferrum controller and its `GatewayClass` into a cluster with the Helm chart in `deploy/helm/ferrum-gateway`. It also covers upgrades, uninstalling and the most common values. You need a Kubernetes 1.30 or newer cluster and `helm` 3.8 or newer (OCI charts).

## Install a release

Each release publishes the chart as `oci://ghcr.io/aupv9/charts/ferrum-gateway`. Its default image is `ghcr.io/aupv9/ferrum-gateway` at the same release, so nothing needs to be built or loaded:

```sh
helm install ferrum oci://ghcr.io/aupv9/charts/ferrum-gateway --version 0.1.0 \
  --namespace ferrum-system --create-namespace
```

The rest of this page installs from a checkout, for a development build: you build the image from source and make it available to your nodes first. Commands below run from the repository root. Every value and check below applies to both.

## Prerequisites

- Kubernetes 1.30 or newer (`kubeVersion: ">=1.30.0-0"` in `Chart.yaml`).
- `helm` and `kubectl` configured for the target cluster.
- Gateway API v1.7.0 standard-channel CRDs. The chart installs them for you by default (see below).
- A Ferrum image with the `kubernetes` cargo feature, reachable from every node: the release image on `ghcr.io`, or one you build.

## Build and load the image

One image carries both binaries: `ferrum-controller` (the controller) and `ferrum` (the data plane). The data plane needs the `kubernetes` feature, which is **off by default** in the Dockerfile, so you must pass the build argument:

```sh
docker build --file deploy/docker/Dockerfile \
  --build-arg FERRUM_FEATURES=kubernetes \
  --tag ferrum-gateway:dev .
```

Then make the image available to the cluster:

- **Registry.** Tag and push it, then set `image.repository` and `image.tag`. For a registry that needs credentials, see [Private registry](#private-registry).
- **k3d.** `k3d image import ferrum-gateway:dev --cluster <name> --mode direct`. This imports the image into every node of the cluster, which matters because data-plane pods can be scheduled on any node. Use `imagePullPolicy: Never` (`--set image.pullPolicy=Never`) so nodes never try to pull.
- **kind.** `kind load docker-image ferrum-gateway:dev`.

> **Warning:** If the image is missing on a node, pods scheduled there stay in `ImagePullBackOff` or `ErrImageNeverPull`. See [Troubleshooting](troubleshooting.md#a-pod-is-in-imagepullbackoff).

The chart passes the same image to provisioned data planes unless you set `dataPlane.image`.

### Private registry

Data-plane pods run in the namespace of their Gateway, and Kubernetes reads a pull Secret only from the pod's own namespace. Create the Secret in the release namespace **and in the namespace of every Gateway**, under the same name:

```sh
for ns in ferrum-system edge; do
  kubectl -n "$ns" create secret docker-registry regcred \
    --docker-server=registry.example.com --docker-username=<user> --docker-password=<token>
done
helm upgrade --install ferrum deploy/helm/ferrum-gateway -n ferrum-system \
  --set image.repository=registry.example.com/ferrum-gateway --set image.tag=<tag> \
  --set 'imagePullSecrets[0].name=regcred'
```

The controller passes the names on to the data-plane pods and never copies the Secret. Set `dataPlane.imagePullSecrets` when the data planes need other names, or `[]` for none.

## Install

```sh
helm install ferrum deploy/helm/ferrum-gateway \
  --namespace ferrum-system --create-namespace \
  --set image.repository=ferrum-gateway \
  --set image.tag=dev
```

The release creates:

- A Deployment `ferrum-controller` with two replicas (one leader).
- A ClusterRole and ClusterRoleBinding, a Role and RoleBinding for the leader Lease, and a ServiceAccount.
- A PodDisruptionBudget for the controller (`minAvailable: 1`).
- A `GatewayClass` named `ferrum` with `controllerName: ferrum.io/gateway-controller`.

Check the result:

```sh
kubectl -n ferrum-system rollout status deploy/ferrum-controller
kubectl get gatewayclass ferrum
```

Expected output (the age differs):

```text
NAME     CONTROLLER                    ACCEPTED   AGE
ferrum   ferrum.io/gateway-controller  True       30s
```

> **Note:** The chart sets `fullnameOverride: ferrum-controller`, so the controller objects have fixed names whatever the release name. Install one release per cluster, because the ClusterRole, ClusterRoleBinding and GatewayClass names are cluster-scoped.

## Gateway API CRDs

The chart ships the 10 standard-channel CRDs of Gateway API v1.7.0 in its `crds/` directory. Helm installs them on `helm install` only. It never upgrades or deletes them.

If the cluster already owns the CRDs (another controller, or your platform team), skip them:

```sh
helm install ferrum deploy/helm/ferrum-gateway -n ferrum-system --create-namespace --skip-crds ...
```

To install the CRDs yourself, with the upstream `safe-upgrades` admission policy that the chart copy leaves out, apply the pinned manifest:

```sh
kubectl apply --server-side -f tests/conformance/gateway-api-standard-v1.7.0.yaml
```

The manifest matches the upstream `standard-install.yaml` release asset (SHA-256 `4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1`). Ferrum reads only the standard channel. It does not need the experimental CRDs.

## Verify with a first Gateway

```sh
kubectl create namespace demo
kubectl -n demo apply -f - <<'YAML'
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: web
spec:
  gatewayClassName: ferrum
  listeners:
    - name: http
      port: 80
      protocol: HTTP
YAML
kubectl -n demo wait --for=condition=Programmed gateway/web --timeout=180s
kubectl -n demo get gateway web
kubectl -n demo get deploy,svc,secret,cm -l gateway.networking.k8s.io/gateway-name=web
```

The controller creates a Deployment, Service, config Secret and status ConfigMap named `fg-web-<hash>`. See [Data-plane provisioning](data-plane.md). Continue with [Gateways and routes](routes.md).

## Upgrade

```sh
helm upgrade ferrum deploy/helm/ferrum-gateway -n ferrum-system \
  --set image.repository=ferrum-gateway --set image.tag=<new-tag>
```

Helm does not touch the CRDs on upgrade. When a new chart pins a newer Gateway API version, apply the new CRDs yourself (`kubectl apply --server-side -f <manifest>`).

Changing `dataPlane.resources`, `dataPlane.replicas`, `dataPlane.image` or the pull secrets makes the controller roll every managed data-plane Deployment. Plan for that when you change them.

## Uninstall

Delete your Gateways first. Deleting a Gateway garbage-collects its Deployment, Service, Secret and ConfigMap:

```sh
kubectl delete gateway --all -A
helm uninstall ferrum -n ferrum-system
```

Helm does not remove the CRDs. Remove them with `kubectl delete crd` only if nothing else in the cluster uses Gateway API.

## Key values

The full list, with defaults, is in [Controller flags and Helm values](../reference/controller.md#helm-values).

| Value | Default | Use |
|---|---|---|
| `image.repository`, `image.tag`, `image.pullPolicy` | `ghcr.io/aupv9/ferrum-gateway`, empty (`v<appVersion>`), `IfNotPresent` | The image for the controller and, by default, the data planes. |
| `imagePullSecrets`, `dataPlane.imagePullSecrets` | `[]`, same as `imagePullSecrets` | Pull secrets of a [private registry](#private-registry). |
| `dataPlane.image` | empty (same as `image`) | A different data-plane image. |
| `dataPlane.replicas` | `2` | Replicas of every provisioned data-plane Deployment. |
| `dataPlane.resources` | requests `25m` / `96Mi`, no limit | Data-plane container resources. Validated at controller start. |
| `replicaCount` | `2` | Controller replicas. |
| `controller.supportedFeatures` | the 31 claimed features | Advertised in `GatewayClass.status.supportedFeatures`. Keep the default. |
| `controller.extraArgs` | `[]` | Extra controller flags, for example `--service-type=LoadBalancer`. |
| `serviceMonitor.enabled` | `false` | Create a Prometheus Operator `ServiceMonitor` for the controller. |
| `podDisruptionBudget.enabled` | `true` | PodDisruptionBudget for the controller. |
| `dataPlane.ackPolicy.enabled` | `false` | Admission policy that restricts ACK writes (Kubernetes 1.30 or newer). |
| `tenancy.enabled`, `tenancy.policy` | `false`, empty | Delegated multi-tenancy. See [Multi-tenancy on Kubernetes](multi-tenancy.md). |
| `gatewayClass.create`, `.name`, `.controllerName` | `true`, `ferrum`, `ferrum.io/gateway-controller` | The GatewayClass the chart creates. |

Example with a memory limit on the data planes and a LoadBalancer Service:

```sh
helm upgrade --install ferrum deploy/helm/ferrum-gateway -n ferrum-system --create-namespace \
  --set image.repository=registry.example.com/ferrum-gateway --set image.tag=0.1.0 \
  --set dataPlane.resources.limits.memory=512Mi \
  --set 'controller.extraArgs={--service-type=LoadBalancer}'
```

> **Note:** The chart has no value for `--service-type` or `--log-format`. Pass them with `controller.extraArgs`.

## ServiceMonitor

Set `serviceMonitor.enabled=true` if the cluster runs the Prometheus Operator. The chart then adds a Service `ferrum-controller-metrics` (port 8081) and a `ServiceMonitor` that scrapes `/metrics` every `serviceMonitor.interval` (default `30s`). The controller metrics are listed in [Troubleshooting](troubleshooting.md#controller-and-data-plane-endpoints).

The chart does not create scrape configuration for the data planes. Their operations port listens on `127.0.0.1:9090` inside each pod by design.

## PodDisruptionBudget

`podDisruptionBudget.enabled` (default `true`) creates a PodDisruptionBudget with `minAvailable: 1` for the controller, only when `replicaCount` is greater than 1. The controller creates a separate PodDisruptionBudget for every data-plane Deployment that has two or more replicas.

## ACK policy

Every data-plane pod of a Gateway shares one ServiceAccount that may patch the Gateway's status ConfigMap. Without extra protection a compromised pod could overwrite the ACK key of another pod. The controller already ignores any ACK that the live Pod object does not back (matching name, UID and listener hash).

`dataPlane.ackPolicy.enabled=true` adds a `ValidatingAdmissionPolicy` and binding that lets a pod write only the key named after the pod its token is bound to. It needs Kubernetes 1.30 or newer. The policy has been exercised in the project's k3d smoke suite, but check it on your cluster first:

```sh
helm template ferrum deploy/helm/ferrum-gateway -n ferrum-system \
  --set dataPlane.ackPolicy.enabled=true | kubectl apply --dry-run=server -f -
```

## RBAC summary

The controller runs with a least-privilege ClusterRole:

| Resources | Verbs |
|---|---|
| Gateway API `gatewayclasses`, `gateways`, `httproutes`, `grpcroutes`, `referencegrants` | `list`, `watch` |
| Their `/status` subresources | `patch` |
| `gateways/finalizers` | `update` (owner references with `blockOwnerDeletion`) |
| `namespaces`, `pods`, EndpointSlices | `list`, `watch` |
| `secrets` | `get`, `list`, `watch`, `create`, `update`, `delete` |
| `configmaps` | `get`, `list`, `watch`, `create`, `patch`, `delete` |
| `services`, `serviceaccounts` | `list`, `watch`, `create`, `patch`, `delete` |
| `deployments`, `poddisruptionbudgets`, `roles`, `rolebindings` | `list`, `watch`, `create`, `patch`, `delete` |

A namespaced Role lets the controller create Leases and `get`/`update` only the Lease named by `controller.leaseName`.

> **Note:** Cluster-wide `secrets` access cannot be narrowed, because a Gateway may reference a TLS Secret in any namespace. Treat the controller's ServiceAccount as highly privileged. See [Security hardening](../operations/security.md).

Each provisioned data plane gets its own minimal Role. See [Data-plane provisioning](data-plane.md#data-plane-rbac).

## Next steps

- [Gateways and routes](routes.md)
- [Data-plane provisioning](data-plane.md)
- [Troubleshooting](troubleshooting.md)
