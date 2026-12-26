# Multi-tenancy on Kubernetes

This page explains how to let several teams (tenants) attach their own routes to shared Gateways while the platform team keeps control of hostnames, quotas and backend access. It covers the controller's delegated mode. For the standalone gateway see [Multi-tenancy](../guide/multi-tenancy.md).

> **Note:** Delegated multi-tenancy is alpha and off by default. A shared Gateway gives logical isolation only: tenants share one process, CPU and memory. A tenant that needs hard isolation should own a Gateway, which has its own data plane, Service, config Secret and ports.

## How it works

You give the controller a platform-owned **tenancy policy**. In delegated mode:

- The tenant of a namespace is the value of its `ferrum.io/tenant` label, but only if the policy lists that tenant. A namespace with no label, or a label naming an unknown tenant, is **unassigned**. Its routes read `Accepted=False/TenantNotPermitted`.
- Namespaces in `platformNamespaces` belong to the platform. A label cannot reassign them.
- A tenant's route may attach to a Gateway only if the Gateway is listed in the tenant's `gateways` (as `namespace/name`) or lives in a namespace of the same tenant. Gateway API `allowedRoutes` still applies on top of that.
- A route's effective hostnames must be covered by the tenant's `hosts` claims. Uncovered hostnames are dropped. If none are left, the route reads `Accepted=False/HostNotOwned`. A route that would become a catch-all is denied unless the tenant claims `*`.
- Each tenant has budgets. A route over its budget reads `Accepted=False/TenantQuotaExceeded`, and routes are kept in creation order.
- Backend endpoints must fall inside the tenant's allowed networks.
- Cross-tenant backend references need both a `ReferenceGrant` and a platform grant. Cross-tenant TLS Secret references are always denied.

With tenancy off (the default), the controller behaves exactly as described in [Gateway API controller](overview.md) and never reads the policy ConfigMap.

## Enable it

1. Write the policy to a file, for example `tenancy.yaml`:

   ```yaml
   platformNamespaces: [ferrum-system]
   tenants:
     - id: acme
       hosts: ['acme.example.com', '*.acme.example.com']
       gateways: ['ferrum-system/shared']
       budgets: {maxRoutes: 50}
       destinations: {allowNetworks: ['10.42.0.0/16']}
     - id: globex
       hosts: ['globex.example.com']
       gateways: ['ferrum-system/shared']
       budgets: {maxRoutes: 50}
       destinations: {allowNetworks: ['10.42.0.0/16']}
   grants:
     - {owner: platform, kind: upstream, name: '*', to: acme}
   ```

2. Install or upgrade the chart with it:

   ```sh
   helm upgrade --install ferrum deploy/helm/ferrum-gateway -n ferrum-system \
     --set tenancy.enabled=true --set-file tenancy.policy=tenancy.yaml
   ```

   The chart writes the ConfigMap `ferrum-tenancy` (value `tenancy.configMapName`) in the release namespace, with the key `tenancy.yaml`, and starts the controller with `--tenancy-configmap <namespace>/ferrum-tenancy`. Without Helm, create the ConfigMap yourself and pass the flag.

3. Create the shared Gateway in a platform namespace and label the tenant namespaces:

   ```sh
   kubectl label namespace acme-app ferrum.io/tenant=acme
   kubectl label namespace globex-app ferrum.io/tenant=globex
   ```

The shared Gateway should allow routes from the tenant namespaces, for example with `allowedRoutes.namespaces.from: All` or a selector. The policy decides who may actually use it.

> **Warning:** The trust model depends on Kubernetes RBAC. Whoever can create Namespaces or patch Namespace labels can assign a namespace to any tenant. Whoever can write the policy ConfigMap can change every tenant's hosts, budgets and network rules. Restrict both to platform administrators and check with `kubectl auth can-i patch namespaces --as <tenant user>`, which must answer `no`.

## Policy reference

| Field | Description |
|---|---|
| `tenants[].id` | 1 to 32 characters, lowercase letters, digits and `-`, starting and ending with a letter or digit. Not `platform`, `system`, `ferrum` or `default`, and not starting with `xn--`. At most 256 tenants. |
| `tenants[].hosts` | Hostname claims: exact names, `*.suffix` or `*`. Required, and pairwise disjoint across tenants. |
| `tenants[].gateways` | Gateways the tenant may attach routes to, as `namespace/name`. A Gateway in the tenant's own namespace needs no entry. |
| `tenants[].budgets` | Quotas. See below. |
| `tenants[].destinations` | Which backend addresses the tenant may use. See below. |
| `grants[]` | Platform grants for cross-tenant Service use: `{owner, kind: upstream, name, to}`. `owner` is a tenant id or `platform`. `name` is a Service name or `*`. At most 1,024. |
| `platformNamespaces` | Namespaces owned by the platform, for example the one holding the shared Gateway. |
| `platform.maxTenantRoutes` | Cap on the total routes emitted for all tenants. |
| `platform.denyNetworks` | CIDRs always denied to tenants (for example the cluster API range). |
| `platform.reserveInFlight` | In-flight requests reserved for non-tenant traffic. Default 10 percent of `limits.maxInFlight`. |

The fields `tenants[].listeners`, `tokenFile` and `assetDir` belong to the standalone gateway. They are rejected in Kubernetes mode. Use `gateways` instead.

### Budgets

`budgets` fields and defaults:

| Field | Default |
|---|---|
| `maxRoutes` | 100 |
| `maxUpstreams` | 20 |
| `maxEndpoints` | 200 |
| `maxCertificates` | 8 |
| `maxConfigBytes` | 262144 |
| `maxInFlight` | 256 |
| `maxWebsocketConnections` | 64 |
| `maxRateLimitKeys` | 50000 |
| `maxJwksUrls` | 0 |
| `maxTimeoutMs` | 60000 |
| `maxWritesPerMinute` | 30 |
| `rate` | none (`requestsPerSecond` and `burst` when set) |

In Kubernetes mode the controller enforces route, upstream and endpoint counts when it translates the Gateway (a tenant's Service counts against that tenant whoever's route uses it, platform routes included), and the data plane enforces runtime budgets such as in-flight requests and the rate limit from the policy subset embedded in the configuration. Fields that only concern the standalone admin API, such as `maxWritesPerMinute`, do not apply to Kubernetes tenants.

The platform validates that the tenants' route budgets, added together, fit in the route pool, so one tenant cannot evict another's routes by growing.

### Destinations

`destinations.allowNetworks` is a list of CIDRs. **Empty means the tenant's Services get no endpoints**: deny by default. `destinations.allowPorts` defaults to port 80, 443 and 1024 to 65535. A built-in deny list (for example loopback and cloud metadata addresses) applies even inside allowed networks. Endpoint addresses that fall outside the policy are dropped from the tenant's upstreams.

## Status and reasons

| Reason | Where | Meaning |
|---|---|---|
| `TenantNotPermitted` | route `Accepted=False` | The namespace is unassigned, or the Gateway is not in the tenant's `gateways`. |
| `HostNotOwned` | route `Accepted=False` | No route hostname is covered by the tenant's `hosts`. |
| `TenantQuotaExceeded` | route `Accepted=False` | The tenant is over a route, upstream or endpoint budget, or the route asks for something its policy does not allow, such as a timeout above `maxTimeoutMs` or CORS credentials with origin `*`. The message names the limit. Also when the Gateway has reached 1024 references to Services of other owners. |
| `RefNotPermitted` | route `ResolvedRefs=False` | A cross-tenant Service has no ReferenceGrant plus platform grant. |
| `RefNotPermitted` | listener `ResolvedRefs=False` | A listener references another tenant's TLS Secret (always denied). |

The controller gauge `ferrum_controller_tenant_excluded{tenant="..."}` counts the HTTPRoutes refused per tenant, and `_unassigned` counts those of unassigned namespaces. `ferrum_controller_tenancy_policy_loaded` is `1` when a policy is active. `ferrum_controller_tenancy_policy_invalid_total` counts rejected policy updates.

## Cross-tenant backend example

If `acme` wants to use the Service `echo` in the `globex` tenant's namespace, all three of these are needed:

1. An HTTPRoute in an `acme` namespace with `backendRefs: [{name: echo, namespace: globex-app, port: 8080}]`.
2. A `ReferenceGrant` in `globex-app` that allows `HTTPRoute` from the `acme` namespace to use that Service.
3. A platform grant in the policy: `{owner: globex, kind: upstream, name: echo, to: acme}`.

Either grant alone is not enough. Without both, the route reads `ResolvedRefs=False/RefNotPermitted`. In the project's smoke tests the backend served traffic once both existed and was denied again as soon as one was removed.

## Policy changes and failure behavior

- The controller loads the policy before it translates anything. At boot an absent, unreadable or invalid policy is fatal: the controller exits with code 1, because it never starts in a weaker mode than you asked for.
- After boot the controller watches the ConfigMap. An invalid, truncated or deleted update keeps the last good policy, is logged without document content, and increments `ferrum_controller_tenancy_policy_invalid_total`.
- An accepted policy change re-translates every Gateway. Relabeled namespaces re-translate the affected Gateways.
- The policy document is limited to 256 KiB.

## Limits

- Shared Gateways give logical isolation only. A parser or TLS defect or a panic in the shared process affects every tenant. Compile cost and kernel resources such as file descriptors are shared.
- There is no per-tenant connection cap on shared listeners, because a connection cannot be attributed to a tenant before routing. Tenants there are bounded by `maxInFlight`, the rate budget and the global caps. The dedicated-listener cap from the standalone gateway is not available in Kubernetes mode. Give a tenant its own Gateway when you need isolation.
- Tenants cannot author grants. Only the platform policy can.
- The policy lives in a ConfigMap, not a custom resource.
- The conformance suite runs with tenancy off.

For the design see the [multi-tenancy design document](https://github.com/aupv9/ferrum-gateway/blob/main/docs/v0.4-multitenancy-design.md).
