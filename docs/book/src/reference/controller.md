# Controller flags and Helm values

This page is the reference for every `ferrum-controller` flag and environment variable and every value of the Helm chart in `deploy/helm/ferrum-gateway`. For task-oriented guidance see [Installing with Helm](../kubernetes/helm.md) and [Gateway API controller](../kubernetes/overview.md).

## Controller flags

Usage: `ferrum-controller [flags]`. A flag wins over its environment variable. An empty environment variable counts as unset. Flags accept `--flag value` and `--flag=value`. An unknown flag, a missing value or an invalid value is a usage error (exit code 2). `--help` prints the list.

| Flag | Environment variable | Default | Description |
|---|---|---|---|
| `--controller-name <name>` | `FERRUM_CONTROLLER_NAME` | `ferrum.io/gateway-controller` | The `GatewayClass` `spec.controllerName` the controller owns. |
| `--class-name <name>` | `FERRUM_CLASS_NAME` | `ferrum` | Default class name. Informational. |
| `--namespace <ns>` | `FERRUM_NAMESPACE`, then `POD_NAMESPACE` | the ServiceAccount's namespace file, else `default` | Controller namespace. Holds the leader Lease. |
| `--leader-election <bool>` | `FERRUM_LEADER_ELECTION` | `true` | Lease leader election. Accepts `true`, `1`, `yes`, `on`, `false`, `0`, `no`, `off`. A bare `--leader-election` means `true`. |
| `--lease-name <name>` | `FERRUM_LEASE_NAME` | `ferrum-controller-leader` | Name of the Lease. |
| `--data-plane-image <image>` | `FERRUM_DATA_PLANE_IMAGE` | none, **required** | Image of provisioned data planes. Must contain the `ferrum` binary built with the `kubernetes` feature. |
| `--data-plane-image-pull-secrets <list>` | `FERRUM_DATA_PLANE_IMAGE_PULL_SECRETS` | none | Comma-separated names of image pull Secrets for provisioned data-plane pods. The kubelet looks them up in the namespace of the Gateway; the controller does not copy them. |
| `--default-replicas <n>` | `FERRUM_DEFAULT_REPLICAS` | `2` | Data-plane replicas per Gateway, 1 to 100. |
| `--data-plane-resources <json>` | `FERRUM_DATA_PLANE_RESOURCES` | requests `cpu: 25m`, `memory: 96Mi`, no limit | JSON object with `requests` and `limits` maps. Only `cpu`, `memory` and `ephemeral-storage`, positive string quantities, limit not below request. Invalid input is a usage error. |
| `--service-type <type>` | `FERRUM_SERVICE_TYPE` | `ClusterIP` | Service type of provisioned data planes: `ClusterIP`, `NodePort` or `LoadBalancer`. |
| `--supported-features <list>` | `FERRUM_SUPPORTED_FEATURES` | empty | Comma-separated Gateway API feature names advertised in `GatewayClass.status.supportedFeatures`. |
| `--metrics-addr <addr>` | `FERRUM_METRICS_ADDR` | `0.0.0.0:8080` | Bind address for `/healthz`, `/readyz` and `/metrics`. The chart overrides it to `0.0.0.0:8081`. |
| `--debounce-ms <ms>` | `FERRUM_DEBOUNCE_MS` | `100` | Quiet period of the work queue before a Gateway is reconciled, 0 to 10000. |
| `--log-format <text\|json>` | `FERRUM_LOG_FORMAT` | `text` | Log format. |
| `--tenancy-configmap <ns/name>` | `FERRUM_TENANCY_CONFIGMAP` | off | ConfigMap holding the multi-tenancy policy (key `tenancy.yaml`). Off means single-tenant behavior. See [Multi-tenancy on Kubernetes](../kubernetes/multi-tenancy.md). |
| `--rate-limit-policy <path>` | `FERRUM_RATE_LIMIT_POLICY` | off | Path of the distributed rate limit policy file (`ratelimit.yaml`), read **once at start**. A missing, unreadable, empty or invalid file, or a `tenant:` policy without `--tenancy-configmap`, exits 1. An empty policy (`backends: []`, `policies: []`) is valid and loaded. Off means no FR-19 fields are ever published. The chart sets it to `/etc/ferrum/ratelimit/ratelimit.yaml` when `distributedRateLimit.enabled` is true. See [Distributed rate limiting on Kubernetes](../kubernetes/distributed-rate-limiting.md). |
| `--jwt-policy <path>` | `FERRUM_JWT_POLICY` | off | Path of the JWT policy file (`jwt.yaml`), read **once at start**. A missing, unreadable, empty or invalid file exits 1, because the routes would otherwise be published without authentication. An empty policy (`policies: []`) is valid. The chart sets it to `/etc/ferrum/jwt/jwt.yaml` when `jwt.enabled` is true. See [JWT authentication on Kubernetes](../kubernetes/jwt-authentication.md). |
| `-h`, `--help` | | | Print usage and exit. |

Other environment variables the controller reads:

| Variable | Description |
|---|---|
| `RUST_LOG` | Log filter in `tracing` `EnvFilter` syntax. Default `info`. The chart sets it from `controller.logLevel`. |
| `POD_NAME`, `HOSTNAME` | Leader election identity (`POD_NAME` first). The chart sets `POD_NAME` from the downward API. |
| `POD_NAMESPACE` | Fallback for `--namespace`. The chart sets it from the downward API. |

Exit codes: `0` on a clean shutdown, `2` for a usage error, `1` for a startup failure, an invalid tenancy, distributed rate limit or JWT policy at boot, or loss of the leader Lease.

### Endpoints

The listener on `--metrics-addr` serves:

| Path | Response |
|---|---|
| `/healthz` | `200 ok` always. |
| `/readyz` | `200 ok` once the informers have synced, else `503 informers not synced`. Every replica answers, leader or not. |
| `/metrics` | Prometheus text. See [Troubleshooting](../kubernetes/troubleshooting.md#controller-and-data-plane-endpoints) for the metric names. |

### Fixed behavior

These are not configurable:

| Behavior | Value |
|---|---|
| Lease duration, renew period, retry period | 15 s, 5 s, 2 s. The controller exits after renewals fail for 10 s. |
| Compiled routes per Gateway | 10,000. |
| Config Secret size | 1,000,000 bytes. |
| Tenancy policy document size | 256 KiB. |
| Distributed rate limit policy document size | 256 KiB. At most 1024 targets. |
| JWT policy document size | 256 KiB. At most 1000 targets, 64 KiB per inline key set. |
| Data-plane ACK heartbeat | 30 s. |

## Helm values

Defaults come from `deploy/helm/ferrum-gateway/values.yaml`. Set values with `--set key=value` or `-f values.yaml`. The chart is version 0.1.0 with appVersion 0.1.0 and requires Kubernetes 1.30 or newer.

### Image

| Value | Default | Description |
|---|---|---|
| `image.repository` | `ghcr.io/aupv9/ferrum-gateway` | Image repository. One image holds `ferrum` and `ferrum-controller`. |
| `image.tag` | empty | Image tag. Empty means `v<appVersion>`, the image released with the chart. |
| `image.pullPolicy` | `IfNotPresent` | Pull policy of the controller. The conformance values use `Never`. |
| `imagePullSecrets` | `[]` | Pull secrets of the controller Deployment, for example `[{name: regcred}]`. The data-plane pods use the same names unless `dataPlane.imagePullSecrets` is set. |
| `nameOverride` | `""` | Chart name override. |
| `fullnameOverride` | `ferrum-controller` | Name of the controller objects. |

### Controller

| Value | Default | Description |
|---|---|---|
| `replicaCount` | `2` | Controller replicas. One is leader. All serve `/readyz`. |
| `controller.leaderElection` | `true` | `--leader-election`. |
| `controller.leaseName` | `ferrum-controller-leader` | `--lease-name`. Also names the Lease in the leader Role. |
| `controller.debounceMs` | `100` | `--debounce-ms`. |
| `controller.supportedFeatures` | the 31 claimed features | `--supported-features`. Keep it equal to the list in [Conformance and supported features](../kubernetes/conformance.md#supported-features): the conformance suite infers its feature set from it. |
| `controller.logLevel` | `info` | Sets `RUST_LOG`. |
| `controller.resources` | requests `50m` CPU, `256Mi` memory; limit `512Mi` memory | Controller container resources. Sized from measurements at the 10,000-route cap with the jemalloc build (see the comment in `values.yaml`). Raise the limit to `1Gi` if you use a glibc-allocator build. |
| `controller.extraArgs` | `[]` | Extra controller arguments, for example `--service-type=LoadBalancer`, `--log-format=json`. |

The chart always passes `--controller-name`, `--class-name`, `--namespace`, `--leader-election`, `--lease-name`, `--data-plane-image`, `--default-replicas`, `--metrics-addr=0.0.0.0:8081`, `--debounce-ms` and `--supported-features`. It adds `--data-plane-image-pull-secrets` when pull secrets are set, `--data-plane-resources` when `dataPlane.resources` is set, `--tenancy-configmap` when `tenancy.enabled` is true, `--rate-limit-policy` when `distributedRateLimit.enabled` is true, and `--jwt-policy` when `jwt.enabled` is true.

### Data plane

| Value | Default | Description |
|---|---|---|
| `dataPlane.image` | `""` (same as `image`) | Image of provisioned data planes. |
| `dataPlane.imagePullSecrets` | `null` (same as `imagePullSecrets`) | `--data-plane-image-pull-secrets`. The Secret must exist in the namespace of every Gateway. `[]` means none. A change rolls every managed data-plane Deployment. |
| `dataPlane.replicas` | `2` | `--default-replicas`. The conformance values set `1`. |
| `dataPlane.resources` | `requests: {cpu: 25m, memory: 96Mi}` | `--data-plane-resources`, rendered as JSON. A change rolls every managed data-plane Deployment. Helm merges maps, so remove one default key with `--set dataPlane.resources.requests.cpu=null`. Set `dataPlane.resources=null` to omit the flag and use the controller's built-in default. |
| `dataPlane.ackPolicy.enabled` | `false` | Create a `ValidatingAdmissionPolicy` and binding that lets a data-plane pod write only its own ACK key. Needs Kubernetes 1.30 or newer. |

### Multi-tenancy

| Value | Default | Description |
|---|---|---|
| `tenancy.enabled` | `false` | Write the policy ConfigMap and start the controller with `--tenancy-configmap`. Disabled, the rendered chart does not contain tenancy objects. |
| `tenancy.configMapName` | `ferrum-tenancy` | Name of the policy ConfigMap in the release namespace. Key `tenancy.yaml`. |
| `tenancy.policy` | `""` | The policy document, a YAML string. Required when `tenancy.enabled` is true. |

### JWT authentication

| Value | Default | Description |
|---|---|---|
| `jwt.enabled` | `false` | Render the policy ConfigMap, mount it read-only into the controller at `/etc/ferrum/jwt/`, pass `--jwt-policy` and annotate the controller pod template with `checksum/jwt-policy` (a policy change rolls the controller). Disabled, the rendered chart contains none of this and no route is authenticated. |
| `jwt.configMapName` | `ferrum-jwt` | Name of the policy ConfigMap in the release namespace. Key `jwt.yaml`. |
| `jwt.policy` | `{policies: []}` | The policy document as a map; `apiVersion` and `kind` are added. Fields: [The policy document](../kubernetes/jwt-authentication.md#the-policy-document). |

### Distributed rate limits

| Value | Default | Description |
|---|---|---|
| `distributedRateLimit.enabled` | `false` | Render the policy ConfigMap, mount it read-only into the controller at `/etc/ferrum/ratelimit/`, pass `--rate-limit-policy` and annotate the controller pod template with `checksum/ratelimit-policy` (a policy change rolls the controller). Disabled, the rendered chart contains none of this. |
| `distributedRateLimit.configMapName` | `ferrum-ratelimit` | Name of the policy ConfigMap in the release namespace. Key `ratelimit.yaml`. |
| `distributedRateLimit.policy` | `{backends: [], policies: []}` | The policy document as a map; `apiVersion` and `kind` are added. Rendering fails for a non-map value and for `tenant:` policies without `tenancy.enabled`. Fields: [The policy document](../kubernetes/distributed-rate-limiting.md#the-policy-document). |

The per-Gateway backend Secrets (`backends[].secretName`, keys `ca.crt`, `username`, `password`) are created by the operator in each Gateway's namespace, never by the chart. The controller mounts them into that Gateway's data-plane pods at `/etc/ferrum/ratelimit-backend/` with `defaultMode: 0440` and `fsGroup: 65532`.

### GatewayClass

| Value | Default | Description |
|---|---|---|
| `gatewayClass.create` | `true` | Create the GatewayClass. |
| `gatewayClass.name` | `ferrum` | GatewayClass name. |
| `gatewayClass.controllerName` | `ferrum.io/gateway-controller` | `spec.controllerName` and the controller's `--controller-name`. |

### Availability, monitoring and scheduling

| Value | Default | Description |
|---|---|---|
| `podDisruptionBudget.enabled` | `true` | Controller PodDisruptionBudget. Created only when `replicaCount` is above 1. |
| `podDisruptionBudget.minAvailable` | `1` | `minAvailable` of that budget. |
| `serviceMonitor.enabled` | `false` | Create the Service `ferrum-controller-metrics` and a Prometheus Operator `ServiceMonitor`. Needs the operator CRDs. |
| `serviceMonitor.interval` | `30s` | Scrape interval. |
| `nodeSelector` | `{}` | Node selector of the controller pods. |
| `tolerations` | `[]` | Tolerations of the controller pods. |
| `affinity` | `{}` | Affinity of the controller pods. |

The nodeSelector, tolerations and affinity apply to the controller only. The controller does not copy them to data-plane pods.

### CRDs

The Gateway API v1.7.0 standard CRDs are in the chart's `crds/` directory. Helm installs them on `helm install` and never upgrades or removes them. Use `--skip-crds` to opt out. See [Installing with Helm](../kubernetes/helm.md#gateway-api-crds).

### Controller container

The chart runs the controller as user 65532 (non-root) with a read-only root filesystem, no capabilities and `RuntimeDefault` seccomp. It uses a rolling update with `maxUnavailable: 1` and `maxSurge: 1`, probes `/healthz` (liveness, every 10 s) and `/readyz` (readiness, every 5 s) on port 8081, and a termination grace period of 30 s.
