# ferrum-gateway Helm chart

Installs the Ferrum Gateway API controller (design `docs/v0.3-kubernetes-design.md`, section 8 and 11), its least-privilege RBAC,
a PodDisruptionBudget and the `GatewayClass` `ferrum` (`controllerName: ferrum.io/gateway-controller`). The controller provisions a
data plane (Deployment, Service, ServiceAccount, Role, RoleBinding, config Secret, status ConfigMap) for every Gateway.

```sh
helm install ferrum oci://ghcr.io/aupv9/charts/ferrum-gateway --version 0.1.0 -n ferrum-system --create-namespace   # a release
helm install ferrum deploy/helm/ferrum-gateway -n ferrum-system --create-namespace \
  --set image.repository=ferrum-gateway --set image.tag=dev                                     # a local build
```

| Value | Default | Meaning |
|---|---|---|
| `image.repository`, `image.tag`, `image.pullPolicy` | `ghcr.io/aupv9/ferrum-gateway`, empty (`v<appVersion>`), `IfNotPresent` | One image carries `ferrum` and `ferrum-controller`; the default is the image of the chart's own release |
| `dataPlane.image` | same as `image` | Image of provisioned data planes |
| `imagePullSecrets` | `[]` | Pull secrets (`[{name: regcred}]`) of the controller, in the release namespace |
| `dataPlane.imagePullSecrets` | same names as `imagePullSecrets` | `--data-plane-image-pull-secrets`. The Secret must exist in the namespace of every Gateway; the controller does not copy it |
| `dataPlane.replicas` | 2 | `--default-replicas` (conformance values use 1) |
| `dataPlane.resources` | requests 25m / 96Mi, no limit | `--data-plane-resources` (JSON, validated; a change rolls every data-plane Deployment). Sizing formula in `values.yaml`. Per-Gateway override is not supported: `GatewayInfrastructure.parametersRef` is rejected (Accepted=False/InvalidParameters), so resources are chart-wide. `--set dataPlane.resources=null` omits the flag (controller built-in default); Helm merges maps, so drop a single default key with e.g. `--set dataPlane.resources.requests.cpu=null` |
| `replicaCount` | 2 | Controller replicas (leader election via Lease `controller.leaseName`) |
| `controller.debounceMs`, `leaderElection`, `logLevel`, `extraArgs` | 100, true, info | Controller flags |
| `gatewayClass.create`, `name`, `controllerName` | true, `ferrum`, `ferrum.io/gateway-controller` | |
| `serviceMonitor.enabled` | false | Needs prometheus-operator CRDs |
| `jwt.enabled`, `configMapName`, `policy` | false, `ferrum-jwt`, `{policies: []}` | JWT authentication of HTTPRoutes and GRPCRoutes, see below |
| `distributedRateLimit.enabled`, `configMapName`, `policy` | false, `ferrum-ratelimit`, `{backends: [], policies: []}` | FR-19 distributed rate limiting, see below |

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
--metrics-addr --debounce-ms`, plus `--supported-features` and `--data-plane-resources` (both set by the default values) and
`--data-plane-image-pull-secrets` (when pull secrets are set), `--tenancy-configmap` (when `tenancy.enabled`), `--rate-limit-policy` (when `distributedRateLimit.enabled`) and `--jwt-policy` (when `jwt.enabled`); it serves `/healthz`, `/readyz`, `/metrics` on `--metrics-addr`, which the chart sets to 0.0.0.0:8081 (the
controller's own default is 0.0.0.0:8080), for kubelet httpGet probes. All flags and values: `docs/book/src/reference/controller.md`.

## Hardening notes (RBAC, ACK trust, fencing)

- **Controller ClusterRole**: informer-only kinds have `list, watch` only; status is written with `patch` on `*/status`; `get` is kept
  only on Secrets (on-demand TLS fetch) and ConfigMaps (RBAC escalation prevention: the per-Gateway Role grants `get`+`patch` on its
  status ConfigMap, so the controller must hold them to create it). Cluster-wide Secret `list/watch` cannot be narrowed (TLS Secrets
  may live in any namespace). The leader Role allows `create` on Leases and `get, update` only on `controller.leaseName`.
- **Per-Gateway Role** (created by the controller): `get, list, watch` on its config Secret and `get, patch` on its status ConfigMap, by
  `resourceNames`. Residual: `patch` cannot be limited to the `data` keys, so a pod can touch ConfigMap metadata and other pods' keys.
- **ACK trust**: the controller believes an ACK only if its key is a live Pod of the Gateway, `podUid` equals that Pod's UID and
  `listenerHash` equals the Pod's `ferrum.io/listener-hash` template annotation; other keys are ignored and pruned; revisions are
  clamped per record. Per-pod ConfigMaps do not help: `resourceNames` cannot name pods that a Deployment has not created yet.
  `dataPlane.ackPolicy.enabled=true` adds a ValidatingAdmissionPolicy (Kubernetes >= 1.30) that lets a pod write only the key named after
  the pod its token is bound to. Untested on a live cluster in this change: run `helm template ... --set dataPlane.ackPolicy.enabled=true | kubectl apply --dry-run=server -f -`
  first.
- **Fencing**: every controller write goes through a leadership fence (Lease window ends at renew start + 12 s, before standbys may
  take over at 15 s); in-flight reconciles are dropped when it closes.

## Delegated multi-tenancy (v0.4, FR-17; off by default)

`tenancy.enabled=true` writes the platform policy ConfigMap (`tenancy.configMapName`, key `tenancy.yaml`, a `TenancyConfig` document
from `tenancy.policy`) and starts the controller with `--tenancy-configmap <release namespace>/<name>`. Disabled (the default), the
rendered chart is byte-identical to v0.3 and the controller never reads the ConfigMap.

```sh
helm upgrade --install ferrum deploy/helm/ferrum-gateway -n ferrum-system \
  --set tenancy.enabled=true --set-file tenancy.policy=tenancy.yaml
```

```yaml
# tenancy.yaml
platformNamespaces: [ferrum-system]            # platform-owned: the shared Gateway lives here
tenants:
  - id: acme
    hosts: ['acme.example.com', '*.acme.example.com']   # claims, pairwise disjoint across tenants
    gateways: ['ferrum-system/shared']                  # Gateways its routes may attach to ("ns/name"); a tenant's own Gateway needs no entry
    budgets: {maxRoutes: 50}
    destinations: {allowNetworks: ['10.42.0.0/16']}     # EMPTY = Services of the tenant get NO endpoints (deny by default)
grants:                                                 # cross-tenant Service use also needs a ReferenceGrant
  - {owner: platform, kind: upstream, name: '*', to: acme}
```

- A namespace belongs to the tenant named by its `ferrum.io/tenant` label **only if** the policy lists that tenant; other namespaces
  are unassigned (routes `Accepted=False/TenantNotPermitted`). **Only platform administrators may create or patch Namespaces (labels)
  or write the policy ConfigMap**; the chart cannot enforce that. Check with `kubectl auth can-i patch namespaces --as <tenant user>`.
- Route reasons: `TenantNotPermitted`, `HostNotOwned`, `TenantQuotaExceeded`; backend `RefNotPermitted`. Controller metrics:
  `ferrum_controller_tenant_excluded{tenant}`, `ferrum_controller_tenancy_policy_invalid_total`.
- An invalid policy at boot stops the controller (exit 1); an invalid update keeps the last good policy. Policy changes and relabelled
  namespaces re-translate the affected Gateways.
- Shared Gateways give logical isolation only (one process, shared CPU and memory). A tenant that needs hard isolation owns a Gateway
  (its own data plane, Service, config Secret and ports); the policy still applies to it.
- Gateway API conformance is run with tenancy off (the default).

## JWT authentication (off by default)

`jwt.enabled=true` renders `jwt.policy` (a `JwtPolicy` map; `apiVersion` and `kind` are added) into the ConfigMap
`jwt.configMapName` (key `jwt.yaml`), mounts it read-only into the controller at `/etc/ferrum/jwt/`, passes
`--jwt-policy=/etc/ferrum/jwt/jwt.yaml` and annotates the controller pod template with `checksum/jwt-policy`. The controller
reads the file once at start (a missing, blank or invalid document exits 1), so a policy change rolls the controller. RBAC is
unchanged. Policy fields, key rotation, metrics and **the cases in which a route stays unauthenticated**:
`docs/book/src/kubernetes/jwt-authentication.md`. Render checks: `tests/integration/helm_jwt.py`.

## Distributed rate limiting (FR-19; off by default)

Design: `docs/distributed-rate-limiting-design.md` section 7. `distributedRateLimit.enabled=true` renders
`distributedRateLimit.policy` (a `DistributedRateLimitPolicy` map; `apiVersion` and `kind` are added) into the ConfigMap
`distributedRateLimit.configMapName` (key `ratelimit.yaml`), mounts it read-only into the controller at `/etc/ferrum/ratelimit/`,
passes `--rate-limit-policy=/etc/ferrum/ratelimit/ratelimit.yaml` and annotates the controller pod template with
`checksum/ratelimit-policy`. The controller reads the file once at start (a missing, blank or invalid document, or tenant
budgets without `tenancy.enabled`, exits 1; the render already fails for the last case), so any policy change rolls the
controller. Disabled (the default) the rendered chart is byte-identical to the previous release; enabled with the default
empty policy only the ConfigMap, the flag, the mount and the annotation are added, and the controller's output stays
byte-identical until a policy binds a route. The controller RBAC is unchanged.

```sh
kubectl -n infra create secret generic ferrum-redis-public-v1 \
  --from-file=ca.crt=ca.pem --from-file=username=user.txt --from-file=password=pass.txt   # per Gateway, by the operator
helm upgrade --install ferrum deploy/helm/ferrum-gateway -n ferrum-system \
  --set distributedRateLimit.enabled=true -f ratelimit-values.yaml
```

```yaml
# ratelimit-values.yaml
distributedRateLimit:
  policy:
    backends:
      - gateway: infra/public                     # one entry per Gateway (<namespace>/<name>)
        realm: prod-eu1
        endpoint: redis-primary.cache.svc.cluster.local:6380
        serverName: redis-primary.cache.svc.cluster.local
        secretName: ferrum-redis-public-v1        # versioned; in the Gateway's namespace
    policies:
      - name: orders
        targetRefs: [{kind: HTTPRoute, namespace: shop, name: orders}]
        requestsPerSecond: 100
        burst: 200
        generation: 1                             # raise whenever requestsPerSecond or burst changes
        failureMode: closed                       # required: open | closed
```

- **Backend Secret** (keys `ca.crt`, `username`, `password`): created by the operator, never by the chart. The controller only
  watches its metadata; when a Gateway has a `backends` entry and the Secret exists, its data plane mounts it read-only at
  `/etc/ferrum/ratelimit-backend/` (`defaultMode: 0440`, pod `fsGroup: 65532`). The data-plane Role is not widened. A
  `backends` entry without policies (staging) already mounts it. Without the Secret, routes bound to a policy on that Gateway
  are `Accepted=False/UnsupportedValue` and not served (never served without their limit).
- **Rotation**: create `...-v2`, change `secretName`, upgrade. The controller rolls, the new name changes the data-plane pod
  template and the pods roll; enforcement continues during the rollout. Delete `...-v1` after the rollout.
- **Upgrade order**: upgrade with `enabled=false` first (every data plane rolls to the capable image), create the Secrets, then
  enable. The controller publishes a Gateway's entries only once all of its pods run the configured data-plane image with the
  current backend Secret mounted and `replicas` of them are Ready; until then the targets are `pending`
  (`ferrum_controller_ratelimit_targets{state="pending"}`) and the config is published without them.
- **Downgrade**: disable or empty the policy and wait for every ACK before rolling the data-plane image back.
- Secret contents never appear in controller arguments, annotations, the ConfigMap or the config Secret (only file paths).

