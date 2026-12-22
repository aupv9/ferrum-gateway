# ADR-009 JWT authentication on Kubernetes

**Status**: Accepted. Requirement FR-12 on the Gateway API path. Operator guide:
[JWT authentication on Kubernetes](../book/src/kubernetes/jwt-authentication.md).

## Context

`auth.jwt` (FR-12) existed for standalone configurations only. Gateway API v1.7.0's standard channel has no JWT
filter, so an HTTPRoute or GRPCRoute behind Ferrum could not ask for authentication. Constraints:

- ADR-006: the controller compiles the whole configuration into a Secret; the data plane validates and applies it.
- ADR-007: tenants cannot select platform policy; everything passes one validator.
- Authentication must never disappear silently: a route is served with its policy or not served.

## Options

| | Platform policy file (as FR-19) | `ExtensionRef` filter to a CRD | Policy CRD with `targetRefs` |
|---|---|---|---|
| Who decides | platform administrators only | route author (can also remove it) | whoever may write the CRD in the namespace |
| New API surface | none (Helm value, one controller flag) | CRD, RBAC, watch, status, conversion | the same, plus policy status and conflict rules |
| Missing policy | the controller does not start | the rule must fail closed | needs ordering between route and policy |
| Change latency | controller rollout (seconds to a minute) | watch | watch |

## Decision

1. A platform-authored `JwtPolicy` document (`jwt.yaml`), rendered by Helm into a ConfigMap, mounted read-only and
   passed with `--jwt-policy`. It is read **once at start**. A missing, blank or invalid document makes the
   controller exit 1: running on would publish the routes without authentication.
2. Policies bind to HTTPRoutes and GRPCRoutes by kind, namespace and name. A route takes at most one policy.
   `auth.jwt` is written on **every** compiled route of the object, on every Gateway it is attached to, redirect rules
   included. Whatever prevents that refuses the route.
3. Keys come from an https URL that the data plane fetches, or from an inline JWKS that travels as an asset of the
   config Secret. No `HS*` algorithms and no private key material: the document is a ConfigMap, not a secret.
   Inline keys are parsed at controller start and each allowed algorithm needs a usable key.
4. Tenant routes stay inside their tenant's `jwksHosts`, `maxJwksUrls` and `maxRateLimitKeys`; otherwise they are
   `Accepted=False/TenantQuotaExceeded`. A platform policy does not widen a tenant's network access.
5. The state of the targets is visible in `ferrum_controller_jwt_targets{state}` and in the controller log.
6. Routes with the same `jwks` block and the same tenant destination policy share one key store in the data plane. One
   HTTPRoute compiles into many routes, and each would otherwise poll the identity provider and start without keys.

A CRD can be added later on top of the same translation input (`ferrum_gwapi::Options::jwt`).

## Consequences

- Without a policy, or on a Gateway without a bound route, the published configuration is byte-identical to before.
- A policy or key change is an ordinary revision: no data-plane restart, no new listener hash.
- **Fail-open cases remain, by construction of an opt-in policy:** a route no target names (a mistyped target
  included), another route object for the same host and path, removing the policy, and rolling back to a controller
  without the feature. The `unmatched` state and the guide's checks exist for these.
- A policy change needs a Helm upgrade and a controller rollout. A rollout with an invalid document stops, and the old
  controller keeps running.
- With a URL a new pod rejects every token until its first fetch succeeds; an identity provider outage at pod start is
  an outage of the bound routes. Inline keys avoid this at the price of a manual rotation.
- No authorization: the policy checks who issued the token and for whom, and which claims exist, not their values.
