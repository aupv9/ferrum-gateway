# Multi-tenancy

Multi-tenancy lets several teams share one gateway, each editing only its own routes, upstreams and certificates under limits that the platform sets. This page explains what the model guarantees, what it does not, and how to configure it in standalone mode. Read the guarantees and residual risks before you decide to share a process between parties that do not trust each other. For tenants on Kubernetes see [Multi-tenancy on Kubernetes](../kubernetes/multi-tenancy.md).

## What the model is, and is not

Ferrum's multi-tenancy is **logical isolation inside one shared process**. Tenants share the process, its CPU, memory, file descriptors, and the TLS and HTTP parsers. It is not a security boundary like separate processes or separate Gateways. Use it when the tenants are teams of one organization, or customers you trust to be non-malicious but who may make mistakes. Use a dedicated gateway process (or, on Kubernetes, a dedicated Gateway) for tenants that must be isolated from each other as hostile parties.

### What it guarantees

The design assumes a tenant administrator who holds valid credentials for their own scope and tries to reach beyond it. Against that adversary the model enforces, and the tests in `tests/integration/tenant_*.py`, `tests/security/tenant_security_suite.py` and the Rust suites check:

| Guarantee | How |
|---|---|
| A tenant cannot read or change another tenant's configuration, files or metrics | Scope comes from the credential, never from the request. Another tenant and an unknown tenant answer the same `404`, so tenants cannot enumerate each other. |
| A tenant cannot claim another tenant's hostnames | Tenant host claims must not overlap, and a platform route cannot sit inside a claim. Route hosts are checked against the claim. |
| A tenant cannot make the gateway reach internal networks or cloud metadata | Destination policy (below) is checked at compose, at publish, at connect time, for health probes and for JWKS fetches. |
| A tenant cannot starve the platform or other tenants through normal use | Per-tenant budgets: routes, upstreams, endpoints, certificates, in-flight requests, rate, WebSocket connections, configuration writes. The platform reserves in-flight permits that tenants can never take. |
| One tenant's invalid or oversized configuration does not block others | A submit is checked strictly and refused. A slice that becomes invalid later (a lowered budget, a removed grant) loses only its offending objects, and everyone else keeps publishing. |
| Runtime state is not shared | Connection pools, rate-limit buckets, JWKS stores, circuit breakers and health state are per object and namespaced by tenant. Two tenants with identical backend addresses never reuse each other's connections. |
| Forged identity headers do nothing | A client cannot choose its tenant with `X-Tenant`-style headers, `X-Forwarded-*` or another tenant's `Host` on its own route. The tenant is derived from the matched route. |
| Secrets are not shared | Certificates, keys, JWKS and secret files are tenant files resolved with symlink-safe confinement inside the tenant's asset directory. Certificates and secrets are never shareable between tenants. |

### Residual risks

These are accepted and documented. Plan for them:

- A parser, TLS or HTTP vulnerability, or a panic, in the shared process can affect every tenant.
- Kernel resources (file descriptors, sockets) and CPU are shared. Budgets bound ordinary cases but are not hard resource isolation.
- Every configuration publish recompiles the whole snapshot. That CPU is shared. It is bounded by per-tenant size budgets and by `maxWritesPerMinute`, not eliminated.
- Client connection caps are not attributable to a tenant before routing on shared listeners. A tenant on a shared listener is bounded by `maxInFlight`, `rate` and the global `limits.maxConnections`. Give a tenant a dedicated listener to get a connection budget (see below).
- Traffic that matches no route still takes global permits, so junk traffic can consume capacity before routing.
- Platform-provisioned asset directories are checked at publish, so there is a time-of-check to time-of-use window that matters only if something else can write into them.
- `composedRevision`, visible to tenants, moves on every tenant's write. It is a coarse activity counter of the whole gateway.
- A tenant redirect can name any hostname (an open redirect risk in tenant content).
- Side channels are out of scope.

The design record is [`docs/v0.4-multitenancy-design.md`](https://github.com/aupv9/ferrum-gateway/blob/main/docs/v0.4-multitenancy-design.md) and [ADR-0007](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0007-multi-tenancy.md).

## Turn it on

Multi-tenancy is optional. Without a `tenancy` section nothing changes, and a `tenant` field anywhere else in the file is a validation error. With one, the gateway runs in delegated mode and has three requirements:

- the [Admin API](admin-api.md) must be enabled, because tenants submit their slices through it,
- `admin.persistenceDir` must be set (the slices are stored there), and `ferrum check` fails without it,
- every tenant needs its own token file.

The example below is a platform configuration with two tenants. Tokens live in files, and all tokens (the platform's and each tenant's) must differ.

```yaml
apiVersion: ferrum.io/v1alpha1
listeners:
  - {name: public, bind: '0.0.0.0:8080', protocol: http}
limits:
  maxInFlight: 10000
admin:
  bind: '127.0.0.1:9901'
  authTokenFile: /etc/ferrum/admin.token
  persistenceDir: /var/lib/ferrum
tenancy:
  platform:
    reserveInFlight: 1000
    denyNetworks: ['10.96.0.0/12']
    maxTenantRoutes: 2000
  maxTenantLabels: 64
  tenants:
    - id: acme
      hosts: ['acme.example.com', '*.acme.example.com']
      listeners: [public]
      tokenFile: /etc/ferrum/acme.token
      budgets:
        maxRoutes: 50
        maxUpstreams: 10
        maxEndpoints: 100
        maxInFlight: 500
        maxWebsocketConnections: 16
        maxWritesPerMinute: 30
        rate: {requestsPerSecond: 2000, burst: 4000}
      destinations:
        allowNetworks: ['10.20.0.0/16']
        allowPorts: [{from: 8000, to: 9000}]
    - id: globex
      hosts: ['globex.example.com']
      listeners: [public]
      tokenFile: /etc/ferrum/globex.token
      budgets: {maxRoutes: 20, maxInFlight: 200}
      destinations:
        allowNetworks: ['10.30.0.0/16']
  grants:
    - {owner: platform, kind: upstream, name: auth-backend, to: acme}
upstreams:
  - {id: auth-backend, endpoints: [{address: '10.0.9.1:8080', weight: 1}]}
routes:
  - {id: platform-health, listener: public, host: platform.example.com, pathPrefix: /healthz, upstream: auth-backend}
```

This is [`config/examples/tenancy.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/tenancy.yaml). Only the platform edits this file. Tenants never see it.

### Tenant definition

| Key | Meaning |
|---|---|
| `id` | 1 to 32 characters of `[a-z0-9-]`. The names `platform`, `system`, `ferrum` and `default` are reserved. |
| `hosts` | Required. Hostnames the tenant owns: exact names, `*.suffix` or `*`. Claims of different tenants must not overlap. |
| `listeners` | Platform listeners the tenant may attach routes and certificates to. |
| `tokenFile` | The tenant's admin bearer token (same rules as `admin.authTokenFile`). |
| `budgets` | Limits (below). |
| `destinations` | Where the tenant's endpoints may point (below). |
| `assetDir` | Directory for the tenant's files. Default `<persistenceDir>/tenants/<id>`. |
| `gateways` | Kubernetes only. |

Up to 256 tenants.

### Budgets

All budgets have defaults, so you set only what you want to change:

| Budget | Default | Enforced |
|---|---|---|
| `maxRoutes` | 100 | at submit and compose |
| `maxUpstreams` | 20 | at submit and compose |
| `maxEndpoints` | 200 | at submit and compose |
| `maxCertificates` | 8 | at submit and compose |
| `maxConfigBytes` | 262144 | at submit |
| `maxInFlight` | 256 | at the data plane; over it the tenant gets `429` |
| `maxWebsocketConnections` | 64 | at the data plane (0 forbids WebSocket routes) |
| `maxRateLimitKeys` | 50000 | at compose |
| `maxJwksUrls` | 0 | `0` forbids `jwks.url`; JWKS files only |
| `maxTimeoutMs` | 60000 | caps route timeouts (at least 30000); a tenant route can't use `0` (no deadline) |
| `maxWritesPerMinute` | 30 | admin API writes per tenant |
| `rate` | none | `{requestsPerSecond, burst}` aggregate for the tenant |

Rules that keep the shared pools honest: the sum of `maxRoutes` over tenants must not exceed `min(platform.maxTenantRoutes, 10000 - platform routes)`, and the sum of `maxCertificates` of the tenants on one TLS listener plus the listener's platform certificates must not exceed 64. A platform configuration that oversubscribes is rejected. With the default `maxRoutes` of 100 that allows about 100 tenants, so lower the budgets for larger fleets. `platform.reserveInFlight` (default 10% of `limits.maxInFlight`) is held back from tenants.

### Destination policy (SSRF)

A tenant defines upstream endpoints. The destination policy decides which addresses are acceptable, so a tenant cannot point the gateway at your internal services or at the cloud metadata service.

| Key | Meaning |
|---|---|
| `allowNetworks` | CIDRs endpoints may use. **Empty means the tenant may not define any endpoint.** |
| `allowPorts` | `{from, to}` ranges. Default: 80, 443 and 1024 to 65535. |
| `allowDeniedNetworks` | Narrow opt-outs from the built-in deny list (at most /16 for IPv4, /48 for IPv6). |
| `jwksHosts` | Exact DNS names that `jwks.url` may use. |

A destination is checked in this order: the built-in deny list, then `platform.denyNetworks` and the gateway's own listener and admin addresses (no opt-out), then `allowNetworks`, then the port rule. The built-in list covers `0.0.0.0/8`, loopback, link-local (including the cloud metadata addresses), carrier NAT, multicast, reserved ranges, IPv6 loopback, link-local and unique-local ranges, and IPv4-mapped and NAT64 forms (which are unwrapped and checked again). Private RFC 1918 ranges are **not** built-in denied: a tenant reaches them only if you list them in `allowNetworks`.

The check runs when the slice is composed, when it is published, at connect time, for health probes and for JWKS fetches. A submission with a forbidden endpoint is refused:

```json
{"code":"invalid_slice","field":"upstreams[0].endpoints[0].address","message":"address is in a range that is always denied", ...}
```

### Grants

By default a tenant can reference only its own upstreams. A `grants` entry lets the platform share one upstream with a tenant: `{owner: platform | <tenant>, kind: upstream, name: <local id> | '*', to: <tenant>}`. Grants are written only by the platform, the only kind is `upstream`, and a tenant references the granted object as `platform/<id>` or `<tenant>/<id>`. Certificates and secrets are never shareable.

### Dedicated listeners and connection budgets

A listener with `tenant: <id>` belongs only to that tenant. Only that tenant's routes may attach, and the tenant must list it. A dedicated listener can carry its own `maxConnections`, and a tenant that owns at least one dedicated listener may set `budgets.maxConnections`, counted across all its dedicated listeners at accept time, before TLS and routing. The admission order is the listener cap, then the tenant budget, then global `limits.maxConnections`. Listener caps and connection budgets are fixed at startup, so changing them needs a restart.

## Tenant-scoped admin access

Tenants edit a **slice**: a configuration with `apiVersion`, `routes`, `upstreams` and `certificates` only. Slice ids are local, and the composer qualifies them as `<tenant>/<id>`. A slice cannot define listeners, `tenant` tags, dynamic upstreams or listener scopes. A slice is [`config/examples/tenancy-slice.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/config/examples/tenancy-slice.yaml).

A tenant authenticates with its own token and sees only `/v1/tenants/{its id}/...`.

```sh
export ADMIN=http://127.0.0.1:9901
export TENANT_TOKEN="$(cat /etc/ferrum/acme.token)"

# Read the slice and its revision (ETag)
curl -si -H "Authorization: Bearer $TENANT_TOKEN" $ADMIN/v1/tenants/acme/config

# Dry run the composed result
curl -s -X POST -H "Authorization: Bearer $TENANT_TOKEN" -H 'Content-Type: application/yaml' \
  --data-binary @slice.yaml $ADMIN/v1/tenants/acme/config:validate

# Publish, conditional on the revision you read
curl -s -X PUT -H "Authorization: Bearer $TENANT_TOKEN" -H 'If-Match: "1"' \
  -H 'Content-Type: application/yaml' --data-binary @slice.yaml $ADMIN/v1/tenants/acme/config
```

A successful write returns the new revisions and the usage against the budgets:

```json
{"composedRevision":2,"excluded":[],"tenantRevision":2,"usage":{"certificates":0,"configBytes":325,"endpoints":2,"jwksUrls":0,"rateLimitKeys":0,"routes":1,"upstreams":1}}
```

Other tenant endpoints:

| Endpoint | Purpose |
|---|---|
| `GET /v1/tenants/{t}/status` | Revisions, readiness, usage, budgets, live in-flight and WebSocket counts, excluded objects. |
| `GET /v1/tenants/{t}/audit?limit=N` | The tenant's last N audit records. |
| `GET /v1/tenants/{t}/metrics` | Prometheus series for this tenant only. |
| `PUT /v1/tenants/{t}/assets/{name}` | Upload a PEM certificate or key, a JSON Web Key Set or an HMAC secret (32 to 4096 bytes), at most 1 MiB. Contents can never be read back. |
| `POST /v1/tenants/{t}/config:rollback` | Republish an earlier revision of the tenant's own slice as a new revision. |

Rules to know:

- A tenant cannot call `/v1/config`, `/v1/status`, `/metrics` or `/v1/tenants`. Those answer `403 platform_only`. Another tenant's path answers `404`, the same as any unknown path.
- To rotate a certificate to a new key, upload both files under their existing names, in either order. The first upload answers `202` with `"pending": true` and the old pair stays in service; the second puts both in place at once.
- An upload that would stop a route or certificate from being served, such as a certificate for another host, is refused with `422 asset_unusable` and the old file stays.
- Files in a slice (`caFile`, `jwks.file`, `hmacSecretFile`, certificate and key) are names of assets the tenant uploaded, resolved inside the tenant's asset directory.
- The platform token and every tenant token must be different. Tenant tokens reload without a restart: add, rotate or remove one and it takes effect on the next request. The old token stops working at once. A `chmod` is enough to disable a token (readable by others) or to repair it.
- Each tenant has a write budget (`maxWritesPerMinute`). Over it the API answers `429 write_rate_exceeded` with `Retry-After`.
- With mTLS, a certificate identity may carry `tenant: <id>` and the role `write` or `readOnly`. The bearer token must belong to the same scope as the certificate.
- Platform scope can do everything tenants can, plus read the platform base and all tenants (`GET /v1/tenants`).

The full endpoint table is in the [Admin API reference](../reference/admin-api.md).

## Observability for tenants

- Metrics gain a tenant dimension: `tenant_requests_total`, `tenant_rejected_total{tenant,reason}` (`reason` is `in_flight`, `websocket`, `rate`, `pool` or `destination`), `tenant_in_flight` and others. Tenant series are capped by `maxTenantLabels` (default 64), and the overflow is reported as `tenant="_overflow"`. In `requests_total`, a tenant's routes appear as `route="tenant:<id>"`.
- The platform sees everything on `/metrics`. Each tenant sees only its own series through `/v1/tenants/{t}/metrics`.
- Access log lines gain a `tenant` field. Logs are owned by the platform. Tenants have no log API.
- Objects that were excluded from composition appear in the `excluded` list of the status and write responses, with a reason such as `quotaExceeded`, so a tenant can see why a route is not live.

## Next steps

- [Admin API](admin-api.md)
- [Multi-tenancy on Kubernetes](../kubernetes/multi-tenancy.md)
- [Security hardening](../operations/security.md)
