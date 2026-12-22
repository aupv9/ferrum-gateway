# JWT authentication on Kubernetes

This page shows how to require a valid JSON Web Token on an `HTTPRoute` or a `GRPCRoute`. It covers the Helm values, the policy document, what clients see, key rotation, and the cases in which a route is **not** protected. What the gateway checks in a token is described in [Authentication, rate limits and transforms](../guide/policies.md#jwt-authentication).

## How it fits together

- The **platform** writes one policy document. Helm renders it into the ConfigMap `ferrum-jwt` (key `jwt.yaml`) in the release namespace, mounts it read-only into the controller and passes `--jwt-policy`. The controller reads it **once at start**; a change rolls the controller.
- A policy names the routes it protects. Nothing in a route, a tenant namespace or a CRD can create, change or remove it.
- The controller writes the policy on every rule of a named route, redirect rules included, on every Gateway the route is attached to. If it cannot, it refuses the route (`Accepted=False`) rather than serve it without the policy.
- The data-plane pods verify the tokens. A policy change reaches them like any other configuration revision, without a restart.

With `jwt.enabled: false` (the default) the chart renders none of this and Ferrum authenticates no route.

## Protect a route

```yaml
# jwt-values.yaml
jwt:
  enabled: true
  policy:
    policies:
      - name: shop                              # DNS label, unique in the document
        targetRefs:
          - {kind: HTTPRoute, namespace: shop, name: orders}
          - {kind: GRPCRoute, namespace: shop, name: orders}
        issuers: [https://idp.example.com]      # exact match of iss
        audiences: [shop]                       # one of them must be in aud
        algorithms: [RS256]
        jwks:
          url: https://idp.example.com/.well-known/jwks.json
          refreshIntervalSecs: 300
        requiredClaims: [sub]
        preAuthRateLimit: {requestsPerSecond: 50, burst: 100}
```

```sh
helm upgrade --install ferrum deploy/helm/ferrum-gateway -n ferrum-system \
  --reset-then-reuse-values -f jwt-values.yaml --wait
```

Then **check that the route is protected**. A request without a token must answer `401`:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: shop.example.com' http://<gateway-address>/
```

and every target must be `active`, on the controller replica that prints `ferrum_controller_leader 1`:

```sh
for pod in $(kubectl -n ferrum-system get pods -l app.kubernetes.io/name=ferrum-controller -o name); do
  kubectl get --raw "/api/v1/namespaces/ferrum-system/${pod}:8081/proxy/metrics" \
    | grep -E '^ferrum_controller_(leader|jwt)'
done
```

## The policy document

| Field | Default | Meaning |
|---|---|---|
| `name` | required | DNS label, unique in the document. Used in logs. |
| `targetRefs` | required | `kind` (`HTTPRoute` or `GRPCRoute`), `namespace`, `name`, and optionally `group: gateway.networking.k8s.io`. A route can be named by one policy only. |
| `issuers`, `audiences` | required | Accepted `iss` and `aud` values, 1 to 16 each. |
| `algorithms` | required | `RS256/384/512`, `PS256/384/512`, `ES256/384`, `EdDSA`. `HS*` is refused: the shared secret would be in a ConfigMap. |
| `jwks` | required | Exactly one of `url` and `inline`, see below. |
| `clockSkewSecs` | 60 | Tolerance for `exp` and `nbf`, at most 300. |
| `requiredClaims` | none | Claims that must be **present**. Their values are not checked. |
| `tokenSource` | `authorization` / `Bearer` | `header` and `prefix` the token is read from. |
| `preAuthRateLimit` | none | Per-client-IP limit before signature verification. It counts per compiled route and per pod, and it sees the peer address, which is the load balancer or node behind source NAT. |

`apiVersion: ferrum.io/v1alpha1` and `kind: JwtPolicy` are added by the chart. Limits: 256 KiB for the document, 1000 targets, 64 KiB per inline key set.

The document is parsed strictly. If it is missing, empty or invalid, the controller exits 1 with `--jwt-policy: <field>: <reason>`. During an upgrade the rollout then stops, and the previous controller keeps running with the previous policy.

### Keys from a URL

`jwks.url` must be `https://`. The optional `refreshIntervalSecs`, `fetchTimeoutMs`, `maxKeys`, `maxBytes` and `maxKeyAgeSecs` work as [in the guide](../guide/policies.md#jwks-sources). Know before you use it:

- The **data-plane pods** fetch the keys, so they need egress and DNS to the identity provider. An HTTP proxy is not supported.
- The server certificate must be trusted by the image's system CA store. For a private CA, including the cluster's own ServiceAccount issuer, use `inline`.
- A new pod has no keys until its first fetch succeeds and answers `401` until then. If the identity provider is down when pods start, the route is down too.
- Without `maxKeyAgeSecs`, keys stay valid while refreshes fail.

### Inline keys

```yaml
jwks:
  inline: |
    {"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": "2026-12", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}
```

The keys are part of the configuration, so pods have them from the start and need no egress. Only public keys are accepted: a document with private or symmetric key material is refused. Each algorithm needs at least one usable key.

To rotate, add the new key next to the old one and upgrade, let the issuer sign with the new key, and remove the old key once its last token has expired.

## What clients see

| Request | HTTP | gRPC clients report |
|---|---|---|
| No token, or one that is malformed, expired, badly signed or of an unknown key | `401` with `WWW-Authenticate` | `UNAUTHENTICATED` |
| Valid signature, but wrong issuer or audience or a required claim is missing | `403` | `PERMISSION_DENIED` |

- The token is forwarded to the backend. Remove it with a `RequestHeaderModifier` filter (`remove: [Authorization]`) if the backend should not see it.
- A CORS preflight is answered before authentication, because browsers send no credentials with it.

## When a route is not protected

The policy is opt-in per route object. These cases serve requests **without** authentication:

- **No target names the route.** A new route is open until you add it. A mistyped kind, namespace or name counts as `unmatched` and leaves the intended route open.
- **Another route object matches the same request**, for example a second HTTPRoute for the same host. Limit who may attach routes with the listener's `allowedRoutes`.
- **The Service is reached directly**, not through the Gateway. Use a NetworkPolicy.
- **The policy is gone:** you remove the entry, set `jwt.enabled: false`, or roll back to a release without this feature. The next revision opens the routes.
- **The policy has not arrived yet.** Protect a route before you attach it: a target may name a route that does not exist yet.

Only platform administrators may write the ConfigMap. Whoever can change it decides which tokens are accepted.

## Multi-tenancy

With [tenancy](multi-tenancy.md) on, a policy may name tenant routes, within the tenant's limits. The host of `jwks.url` must be in the tenant's `destinations.jwksHosts`, and `budgets.maxJwksUrls` (default 0) must cover the number of compiled routes, roughly one per match and hostname. `preAuthRateLimit` counts towards `maxRateLimitKeys`. Otherwise the route is refused with `Accepted=False/TenantQuotaExceeded`. Inline keys need no such allowance.

## Metrics and alerts

`ferrum_controller_jwt_policy_loaded` is 1 when a policy was loaded. `ferrum_controller_jwt_targets{state}` counts targets, summed over Gateways:

| State | Meaning | What to do |
|---|---|---|
| `active` | The published configuration enforces the policy. The Gateway's `Programmed` condition tells whether the pods have applied it. | |
| `refused` | The route is not served, so nothing is open. | Read the route's `Accepted` condition. |
| `not_applied` | The Gateway's new configuration was refused or rejected. The last good one keeps serving, possibly from before the policy. | Read the Gateway's conditions and the controller log. |
| `unmatched` | No Gateway has a route of that name. | **Check the spelling now.** The route you meant may be open. |

Alert on `unmatched` and `not_applied` above 0, and on `ferrum_controller_jwt_policy_loaded == 0` where you expect a policy. Only the leader resolves targets. On other replicas every target reads `unmatched`, so join with `ferrum_controller_leader == 1`:

```promql
sum by (state) (ferrum_controller_jwt_targets{state=~"unmatched|not_applied"} * on (pod) group_left ferrum_controller_leader) > 0
```

On the data plane `policy_reject_total{reason}` counts refused requests.

## Troubleshooting

| Symptom | Check |
|---|---|
| Controller in `CrashLoopBackOff` after an upgrade | `kubectl -n ferrum-system logs <pod>` shows `--jwt-policy: <field>: <reason>`. |
| Requests without a token are served | The cases [above](#when-a-route-is-not-protected), starting with the `unmatched` gauge. |
| Every token gets `401` | With a URL: egress, DNS and certificate of the identity provider, seen from the data-plane pod. The pod log says `JWKS refresh from <host> failed: <reason>`, once per distinct reason. Otherwise the token's `kid` and `alg`. |
| Valid tokens get `403` | Compare the token's `iss` and `aud` with the policy, character by character, and the `requiredClaims`. |
| Route is `Accepted=False/TenantQuotaExceeded` | The tenant's `jwksHosts`, `maxJwksUrls` and `maxRateLimitKeys`. |

## Next steps

- [Authentication, rate limits and transforms](../guide/policies.md)
- [Controller flags and Helm values](../reference/controller.md#jwt-authentication)
- [ADR-009](https://github.com/aupv9/ferrum-gateway/blob/main/docs/adr/0009-kubernetes-jwt-policy.md): why a policy file and not a CRD
