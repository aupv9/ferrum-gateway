# Distributed rate limiting on Kubernetes

This page shows how to give an `HTTPRoute`, a `GRPCRoute` or a delegated tenant one rate limit shared by every data-plane pod of a `Gateway`. It covers the Helm values, the platform policy file, how targets become per-Gateway configuration, the per-Gateway credentials Secret, and the enable, rotation, rollback and disable procedures. Read [Distributed rate limiting](../guide/distributed-rate-limiting.md) first for what the feature does; operate it with the [runbook](../operations/distributed-rate-limiting.md).

> **Status:** pilot, for an isolated canary Gateway first. See the [pilot verdict](https://github.com/aupv9/ferrum-gateway/blob/main/docs/distributed-rate-limiting-pilot.md).

## How it fits together

- The **platform** writes one policy document. Helm renders it into the ConfigMap `ferrum-ratelimit` (key `ratelimit.yaml`) in the release namespace and mounts it read-only into the controller at `/etc/ferrum/ratelimit/`, with `--rate-limit-policy=/etc/ferrum/ratelimit/ratelimit.yaml`. The controller reads it **once at start**; a change rolls the controller through the pod annotation `checksum/ratelimit-policy`. Nothing in a route, a tenant namespace or a CRD can create, change or select a policy.
- For each Gateway the controller resolves the policy's targets against the routes it admitted on that Gateway and writes `rateLimitBackend` and `distributedRateLimits` into the Gateway's config Secret. The data planes apply it like any other revision and ACK or NACK it.
- The Redis credentials live in a **per-Gateway Secret that you create** in the Gateway's namespace. The controller only watches its metadata and mounts it into that Gateway's data-plane pods.

With `distributedRateLimit.enabled: false` (the default) the chart renders no flag, ConfigMap, mount or annotation, and every Gateway's configuration is byte-identical to a release without the feature.

## Helm values

| Value | Default | Description |
|---|---|---|
| `distributedRateLimit.enabled` | `false` | Render the policy ConfigMap, mount it into the controller, pass `--rate-limit-policy` and add the `checksum/ratelimit-policy` annotation. |
| `distributedRateLimit.configMapName` | `ferrum-ratelimit` | Name of the ConfigMap in the release namespace. Key `ratelimit.yaml`. |
| `distributedRateLimit.policy` | `{backends: [], policies: []}` | The policy document as a **map** (not a string). `apiVersion: ferrum.io/v1alpha1` and `kind: DistributedRateLimitPolicy` are added. Rendering fails for a non-map value and for `tenant:` policies without `tenancy.enabled`. The empty default is a valid, loaded policy with no targets. |

The chart never creates the backend Secrets, and no RBAC changes: the controller already watches Secret metadata, and the data-plane Role is not widened (kubelet mounts the Secret).

## The policy document

```yaml
distributedRateLimit:
  enabled: true
  policy:
    backends:                              # at most one entry per Gateway
      - gateway: infra/public              # Gateway <namespace>/<name>
        realm: prod-eu1                    # Redis key prefix and ACL boundary
        endpoint: redis-primary.cache.svc.cluster.local:6380
        serverName: redis-primary.cache.svc.cluster.local
        secretName: ferrum-redis-public-v1 # in the Gateway's namespace: ca.crt, username, password
        timeoutMs: 50                      # optional tunables, same defaults and limits as standalone
        maxConnections: 8
    policies:
      - name: orders                       # DNS label, unique in the document
        targetRefs:                        # one bucket PER listed route object
          - {kind: HTTPRoute, namespace: shop, name: orders}
          - {kind: GRPCRoute, namespace: shop, name: orders}
        requestsPerSecond: 100
        burst: 200
        generation: 1                      # raise it whenever requestsPerSecond or burst changes
        failureMode: closed                # required: open | closed
      - name: acme-total
        tenant: acme                       # delegated tenancy only; exclusive with targetRefs
        requestsPerSecond: 1000
        burst: 2000
        generation: 1
        failureMode: open
```

`backends[]` fields: `gateway`, `realm`, `endpoint`, `secretName` (required), `serverName`, `timeoutMs`, `connectTimeoutMs`, `maxConnections`, `tenantSharePercent`, `platformReservePercent`, `breaker` (optional, with the standalone defaults and limits of the [configuration reference](../reference/configuration.md#ratelimitbackend)). `policies[]` fields: `name`, exactly one of `targetRefs` (`kind` `HTTPRoute` or `GRPCRoute`, optional `group` `gateway.networking.k8s.io`, `namespace`, `name`) and `tenant`, `requestsPerSecond`, `burst`, `generation`, `failureMode`.

The controller parses the document strictly (unknown fields, YAML tags and non-boolean booleans are refused), at most 256 KiB. A missing, unreadable, empty or invalid document, or a `tenant:` policy without `--tenancy-configmap`, makes the controller exit 1 at start with `--rate-limit-policy: <field path>: <reason>`, so an invalid policy never becomes active. Other document rules: a Gateway has at most one backend entry; a route object is bound by at most one policy; a tenant has at most one tenant policy; at most 1024 targets in total.

### Targets and ids

| Policy | Bucket | Entry id |
|---|---|---|
| `targetRefs` entry for an HTTPRoute | every compiled route expanded from that HTTPRoute on that Gateway (all rules, matches, hostnames and listeners), except redirect rules | `<policy>/httproute/<namespace>/<name>` |
| `targetRefs` entry for a GRPCRoute | the same for the GRPCRoute | `<policy>/grpcroute/<namespace>/<name>` |
| `tenant: T` | every route of tenant `T` on that Gateway | `<policy>/tenant` |

- Each `targetRefs` entry is **its own bucket**. Listing two routes in one policy does not make them share a budget; use a tenant policy for that.
- An HTTPRoute and a GRPCRoute with the same name are different targets with different buckets.
- Two Gateways never share a bucket: the Gateway's `<namespace>/<name>` is part of the key.
- The owner is the route's compiled owner (the platform, or with delegated tenancy the tenant of the route's namespace). Moving a namespace to another tenant changes the bucket.

### Target states

The controller exposes `ferrum_controller_ratelimit_targets{state}` (summed over Gateways) and logs every target that is not active, with the policy name and target id:

| State | Meaning | What happens to the route |
|---|---|---|
| `active` | Emitted into the Gateway's configuration. | Enforced by every pod that ACKed the revision. |
| `pending` | The Gateway's data plane has not rolled out yet (below). | Served **without** the shared limit (local limits only) until the rollout completes. |
| `unmatched` | No such route, or it is not attached to a Gateway this controller owns. | Nothing emitted; the route is unaffected. |
| `no_backend` | The route is admitted on a Gateway that has no `backends` entry, or whose `secretName` Secret does not exist. | **Not served** on that Gateway: `Accepted=False`, reason `UnsupportedValue`, message `distributed rate limit "<policy>" has no backend on this Gateway`. Other Gateways and routes are unaffected. |
| `invalid` | The route is bound twice (a route policy and its tenant's budget), or the Gateway's candidate configuration failed validation. | A doubly bound route is refused (`Accepted=False`); a failed candidate is not published and the last good revision keeps serving (`Programmed=False/Invalid`). |

Enforcement is never dropped silently: a bound route is either enforced, refused, or (while `pending`) visibly waiting.

### Readiness

The controller publishes entries for a Gateway only when that is safe. A target is **Ready** when the Gateway's published config Secret already carries distributed entries, or when every pod of the Gateway (terminating ones included) runs the configured data-plane image and mounts the backend Secret under its current name, and at least `replicas` of them are Ready. Until then the Gateway's targets are `Pending` and the revision is published without them. This keeps a pod that cannot enforce (an older image, or no credentials yet) from ever receiving an active policy. Because the check includes "already carries entries", a credential rotation (which rolls the pods) never drops enforcement mid-rollout.

## The backend Secret

Create one Secret per Gateway, in the Gateway's namespace, with three keys. Use a **versioned name**: changing the name is how you rotate.

```sh
kubectl -n infra create secret generic ferrum-redis-public-v1 \
  --from-file=ca.crt=./ca.crt \
  --from-file=username=./username \
  --from-file=password=./password
```

The controller mounts it into the Gateway's data-plane pods as the read-only volume `ratelimit-backend` at `/etc/ferrum/ratelimit-backend/` with `defaultMode: 0440` and pod `fsGroup: 65532` (the pods run as 65532:65532). The files are `root:65532 0440`, which the data plane's password rule accepts (no group write, nothing for others). The configuration points at `/etc/ferrum/ratelimit-backend/{ca.crt,username,password}`. The Secret's contents never appear in controller arguments, annotations, the config Secret, ACKs or logs.

A Gateway with a `backends` entry whose Secret exists gets the mount even when no policy binds one of its routes yet (a **staging backend**), so its pods already have the credentials when a policy arrives. Without the Secret nothing is mounted (a missing Secret volume would keep pods from starting) and bound routes are `no_backend`. The username and password must be accepted by an ACL user scoped to the realm; see [Redis access control](../operations/distributed-rate-limiting.md#redis-access-control).

## Enable on an existing installation

The order matters: never let a pod that cannot enforce receive a policy.

1. **Upgrade the image first, feature off.** `helm upgrade` to a release with FR-19 and `distributedRateLimit.enabled: false`. The controller rolls every Gateway's data plane to the capable image. Configurations are unchanged.
2. **Prepare Redis and the Secret.** Create the ACL user for the realm and the Gateway's backend Secret (above).
3. **Stage the backend.** Enable the feature with the Gateway's `backends` entry and no policies. The controller restarts, the Gateway's pods roll once to mount the Secret (volume `ratelimit-backend`, `defaultMode` 0440), and `ferrum_controller_ratelimit_policy_loaded` reads `1`. The configuration revision does not change yet.

   ```sh
   helm upgrade ferrum <chart> -n ferrum-system --reuse-values -f ratelimit-values.yaml --wait
   ```

4. **Add the policy** with `generation: 1` and upgrade again. Only the controller restarts; the data-plane pods are not replaced, they receive and ACK a new revision.
5. **Verify every pod** before you rely on the limit: the Gateway's status ConfigMap shows each pod `applied` at the new revision, each pod reports `distributed_rate_limit_policies` equal to the number of entries, and the target gauge shows no `pending`, `no_backend` or `invalid`:

   ```sh
   kubectl -n infra get cm -l gateway.networking.k8s.io/gateway-name=public -o yaml | grep -E 'result|appliedRevision'
   for p in $(kubectl -n infra get pod -l gateway.networking.k8s.io/gateway-name=public -o name); do
     kubectl -n infra exec "$p" -c ferrum -- curl -s http://127.0.0.1:9090/metrics \
       | grep -E '^distributed_rate_limit_(policies|breaker_state)'
   done
   for p in $(kubectl -n ferrum-system get pod -l app.kubernetes.io/name=ferrum-controller -o name); do
     kubectl -n ferrum-system exec "$p" -- curl -s http://127.0.0.1:8081/metrics \
       | grep -E '^ferrum_controller_(leader|ratelimit)'
   done
   ```

   Read the target gauge on the replica that prints `ferrum_controller_leader 1`. Only the leader resolves targets; the other replicas load the policy (`ferrum_controller_ratelimit_policy_loaded 1`) but report every target as `unmatched`. `kubectl exec deploy/ferrum-controller` picks any replica, so do not rely on it for the gauge.

Steps 3 and 4 can be one upgrade; splitting them keeps the pod roll (step 3) apart from the policy change (step 4). Data-plane metrics are loopback-only, so they are read with `kubectl exec` as above or through your node-local scrape path ([Metrics](../reference/metrics.md#endpoints)).

## Change a limit, and roll back

Edit `requestsPerSecond` or `burst` **and raise `generation`**, then `helm upgrade`. A change without a higher generation is refused by every data-plane pod (ACK `rejected`, reason `invalid-config`, message `distributedRateLimits[N].generation: requestsPerSecond or burst changed: generation must be higher than G`), the pods keep serving the previous revision, and the Gateway turns `Programmed=False`, reason `Invalid`. Fix it at once: a pod that starts in that state (restart, eviction, scale-up) boots the published, refused revision with no earlier revision to compare against and ACKs it as `applied`. The Gateway then runs two parameter sets under one generation, and the checks of whichever side does not match the parameters stored in Redis answer `conflict` (no decision; 503 on a fail-closed policy) until the generation is raised. See the [runbook](../operations/distributed-rate-limiting.md#known-limitations).

To roll back parameters, **roll forward**: put the old `requestsPerSecond` and `burst` back with a generation higher than any used so far. A `helm rollback` of the values lowers the generation and is refused the same way (message `generation must not decrease (active generation G)`); roll forward from there. `failureMode` changes need no generation bump.

Carried tokens are clamped to the new burst and never topped up. Pods that have not applied the new revision yet obey the newer stored parameters as soon as one pod wrote them (`distributed_rate_limit_stale_generation_total` counts those decisions).

## Rotate the credentials

1. Add the new password to the Redis ACL user, keeping the old one (`ACL SETUSER <user> #<sha256 of new>`), and make the change durable (`ACL SAVE`, or update the source of the ACL file) so a Redis restart does not bring back the old set. For a new CA, put the old and new CA certificates in `ca.crt` (up to 16).
2. Create the next Secret, for example `ferrum-redis-public-v2`.
3. Change `secretName` to the new name and `helm upgrade`. The controller restarts; the Gateway's pod template changes, so its pods roll and mount the new Secret. Enforcement stays on during the rollout because the published config already carries entries.
4. When every pod runs with the new Secret (check the ACKs and `distributed_rate_limit_connects_total{result="auth"}` on each pod), remove the old password (`ACL SETUSER <user> !<sha256 of old>`, made durable the same way) and delete the old Secret.

RL-10 and RL-12 ran this on a cluster (v1 to v2, then revocation of v1) with no authentication failures and no gap in enforcement.

## Turn it off

- **Remove a target:** delete it from `policies` and `helm upgrade`. Its checks stop when the pods apply the revision; the route keeps its local limits. Its Redis key expires once it would have refilled.
- **Turn the feature off:** `distributedRateLimit.enabled=false`. The controller restarts without the flag and publishes configurations without the FR-19 fields. Gateways whose pods mounted a backend Secret roll once more to drop the mount.
- **Downgrade the image** only after every pod ACKed a revision **without** the FR-19 fields. An older data-plane image rejects a configuration that contains them: new pods would fail their boot config and crash-loop.

## Delegated tenants

With [delegated multi-tenancy](multi-tenancy.md), a `tenant: T` policy gives tenant `T` one budget across all of its routes on each Gateway (one bucket per Gateway). A `targetRefs` policy may also bind a route in a tenant's namespace; the bucket then belongs to the tenant (owner) and spends the tenant's share of the Redis connections. A route bound by both its own route policy and its tenant's budget is refused (`invalid`). Tenants cannot see or change policies.

## Troubleshooting

| Symptom | Check |
|---|---|
| Controller in `CrashLoopBackOff` after enabling | `kubectl -n ferrum-system logs deploy/ferrum-controller`: `--rate-limit-policy: <field>: <reason>`. Fix the values and upgrade. |
| Route `Accepted=False`, `UnsupportedValue` | No `backends` entry for that Gateway, or the Secret named by `secretName` does not exist in the Gateway's namespace. |
| Targets stay `pending` | Pods still roll out, or some pod runs another image or lacks the Secret mount. `kubectl -n <ns> get pods -o wide` and the controller log. |
| Pods NACK `invalid-config` with `generation` in the message | A parameter change without a higher generation. Raise it. |
| `distributed_rate_limit_breaker_state` 2 on pods | Redis unreachable, TLS or ACL failure. See the [runbook](../operations/distributed-rate-limiting.md#when-the-breaker-opens). |
| Every check fails with `reason="auth"` after Redis restarted | The ACL change of a rotation was not made durable, and Redis reloaded the old password set from its ACL file. |
| `ferrum_controller_ratelimit_targets{state="unmatched"}` counts every target | You are reading a non-leader controller replica. Use the one with `ferrum_controller_leader 1`. |
| Some requests 503 with `reason="conflict"` after a pod restart | A refused same-generation change is still published (Gateway `Programmed=False`). Raise the generation. |

## Next steps

- [Runbook: operating distributed rate limits](../operations/distributed-rate-limiting.md)
- [Controller flags and Helm values](../reference/controller.md)
- [Metrics](../reference/metrics.md#distributed-rate-limits-fr-19)
