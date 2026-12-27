# Gateways and routes

This page shows working `Gateway`, `HTTPRoute` and `GRPCRoute` manifests for Ferrum and how to read their status. Use it after [Installing with Helm](helm.md). The examples use the `GatewayClass` `ferrum` that the chart creates.

Ferrum implements Gateway API v1.7.0, standard channel. [Conformance and supported features](conformance.md) lists exactly what is supported.

## A Gateway with HTTP and HTTPS listeners

Create a TLS Secret, then a Gateway with two listeners:

```sh
kubectl create namespace edge
kubectl -n edge create secret tls web-cert --cert=tls.crt --key=tls.key
```

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: web
  namespace: edge
spec:
  gatewayClassName: ferrum
  listeners:
    - name: http
      port: 80
      protocol: HTTP
      allowedRoutes:
        namespaces:
          from: All
    - name: https
      port: 443
      protocol: HTTPS
      hostname: "*.example.com"
      tls:
        mode: Terminate
        certificateRefs:
          - name: web-cert
      allowedRoutes:
        namespaces:
          from: All
```

Points to know:

- Only `HTTP` and `HTTPS` listeners are supported. A listener with another protocol gets `Accepted=False/UnsupportedProtocol`. TLS `Passthrough` is rejected the same way.
- An HTTPS listener needs at least one `certificateRef` to a core `Secret` of type `kubernetes.io/tls`. Without one, the listener is `ResolvedRefs=False/InvalidCertificateRef`. So is a listener whose Secret the data plane could not serve: PEM that does not parse, a key that is encrypted or does not match, a key too weak for OpenSSL. The other listeners keep working.
- An expired certificate stays published and served, so that one lapsed certificate does not take the listener away or block other changes. Clients refuse it. Alert on `tls_certificate_expiry_timestamp_seconds` ([metrics](../reference/metrics.md)).
- Certificates on one port are selected by their DNS names. A name that two certificates share goes to the listener with that `hostname`, else to the listener that comes first in the Gateway. A certificate without any DNS name works only as the default of its port: the one of the listener without a `hostname`, else the first.
- Listeners on the same port are merged into one Ferrum listener. They must differ in `hostname`. Two listeners on one port with different protocols read `Conflicted=True/ProtocolConflict`, and two with the same protocol and hostname read `Conflicted=True/HostnameConflict`.
- Port `9090` is reserved for the data plane's operations endpoint (`Accepted=False/PortUnavailable`).
- Ports below 1024 work because the data-plane pod sets the sysctl `net.ipv4.ip_unprivileged_port_start=0`.
- Port, hostname and listener changes are applied by rolling the data-plane Deployment. See [Data-plane provisioning](data-plane.md#listener-changes-and-rollouts).

Wait for the Gateway and read its address:

```sh
kubectl -n edge wait --for=condition=Programmed gateway/web --timeout=180s
kubectl -n edge get gateway web
```

`status.addresses` holds the ClusterIP of the data-plane Service. For external access set `--service-type=LoadBalancer` or `NodePort` (see [Installing with Helm](helm.md#key-values)) and read the address from the Service.

### Cross-namespace certificate Secrets

A listener may reference a Secret in another namespace only if a `ReferenceGrant` in the Secret's namespace allows it:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: ReferenceGrant
metadata:
  name: allow-edge-gateway
  namespace: certs
spec:
  from:
    - group: gateway.networking.k8s.io
      kind: Gateway
      namespace: edge
  to:
    - group: ""
      kind: Secret
      name: web-cert
```

The Gateway then uses `certificateRefs: [{name: web-cert, namespace: certs}]`. Without the grant the listener reads `ResolvedRefs=False/RefNotPermitted`.

The same mechanism lets an HTTPRoute use a Service from another namespace. Use `from.kind: HTTPRoute` (or `GRPCRoute`) and `to.kind: Service`.

### Which namespaces may attach routes

`allowedRoutes.namespaces.from` takes `Same` (default), `All` or `Selector`. `allowedRoutes.kinds` limits route kinds. By default an HTTP or HTTPS listener supports `HTTPRoute`, and also `GRPCRoute` because Ferrum claims that feature. A route that no listener allows reads `Accepted=False/NotAllowedByListeners`.

## HTTPRoute matching

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: shop
  namespace: app
spec:
  parentRefs:
    - name: web
      namespace: edge
      sectionName: https
  hostnames:
    - shop.example.com
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /api
          headers:
            - name: x-version
              value: "2"
          queryParams:
            - name: debug
              value: "1"
          method: GET
      backendRefs:
        - name: api-v2
          port: 8080
    - matches:
        - path:
            type: Exact
            value: /healthz
      backendRefs:
        - name: api-v1
          port: 8080
    - backendRefs:
        - name: frontend
          port: 8080
```

Supported matches:

| Match | Types |
|---|---|
| `path` | `Exact`, `PathPrefix`. `RegularExpression` answers `Accepted=False/UnsupportedValue`. |
| `headers` | `Exact`. `RegularExpression` is unsupported. |
| `queryParams` | `Exact`. `RegularExpression` is unsupported. |
| `method` | Any standard HTTP method. |

Matches inside one rule are ORed. Conditions inside one match are ANDed. A rule may have at most 64 `backendRefs`. Overlapping matches follow Gateway API precedence (exact path before longest prefix, with ties broken by the oldest route and then `namespace/name`), which the conformance suite verifies.

`hostnames` intersect with the listener hostname. A route with no matching listener hostname reads `Accepted=False/NoMatchingListenerHostname`.

Backends must be `Service` references with a port. Other kinds read `ResolvedRefs=False/InvalidKind`. A Service that does not exist or lacks the port reads `BackendNotFound`, and requests to that backend get a `500` response. The Service `appProtocol` may be unset, `http`, `kubernetes.io/h2c` (upstream HTTP/2 without TLS) or `kubernetes.io/ws` (WebSocket). Other values read `UnsupportedProtocol`.

## Filters

These filters are supported on a rule:

| Filter | Notes |
|---|---|
| `RequestHeaderModifier` | `set`, `add`, `remove`. Also allowed on a `backendRef`. |
| `ResponseHeaderModifier` | `set`, `add`, `remove`. |
| `RequestRedirect` | `scheme`, `hostname`, `port`, `path` (`ReplaceFullPath`, `ReplacePrefixMatch`), `statusCode` 301, 302 (default), 303, 307 or 308. |
| `URLRewrite` | `hostname`, `path` (`ReplaceFullPath`, `ReplacePrefixMatch`). Cannot be combined with `RequestRedirect` in one rule. |
| `RequestMirror` | `percent` or `fraction`. Several mirrors per rule are allowed, up to 8. |
| `CORS` | `allowOrigins`, `allowMethods`, `allowHeaders`, `exposeHeaders`, `allowCredentials`, `maxAge`. One per rule. |

Not supported: `ExtensionRef` filters (the rule's backends answer `500` and the route reads `ResolvedRefs=False/InvalidKind`), and any `backendRef` filter other than `RequestHeaderModifier` (that backend answers `500`). `ReplacePrefixMatch` needs `PathPrefix` matches.

Rule-level `timeouts` and `retry` are supported too.

Redirect HTTP to HTTPS:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: https-redirect
  namespace: app
spec:
  parentRefs:
    - name: web
      namespace: edge
      sectionName: http
  hostnames:
    - shop.example.com
  rules:
    - filters:
        - type: RequestRedirect
          requestRedirect:
            scheme: https
            statusCode: 301
```

Rewrite a prefix, add a header and set timeouts and retries:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: api
  namespace: app
spec:
  parentRefs:
    - name: web
      namespace: edge
      sectionName: https
  hostnames:
    - api.example.com
  rules:
    - matches:
        - path:
            type: PathPrefix
            value: /v1
      filters:
        - type: URLRewrite
          urlRewrite:
            path:
              type: ReplacePrefixMatch
              replacePrefixMatch: /
        - type: RequestHeaderModifier
          requestHeaderModifier:
            set:
              - name: x-forwarded-by
                value: ferrum
        - type: RequestMirror
          requestMirror:
            backendRef:
              name: shadow
              port: 8080
            percent: 10
        - type: CORS
          cors:
            allowOrigins:
              - https://app.example.com
            allowMethods:
              - GET
              - POST
            allowHeaders:
              - content-type
            maxAge: 3600
      timeouts:
        request: 10s
        backendRequest: 5s
      retry:
        codes: [502, 503]
        attempts: 2
        backoff: 100ms
      backendRefs:
        - name: api
          port: 8080
```

Timeout and retry behavior:

- `timeouts.request` bounds the whole request. `timeouts.backendRequest` bounds one upstream attempt and is capped by `request`. A value of `0s` disables the timeout. For `request`, that removes the end-to-end deadline, so Server-Sent Events and long streams run as long as they flow; each idle gap (no bytes either way) is still bounded by 5 minutes. A tenant's route can't disable it.
- `retry.codes` takes values from 400 to 599 (at most 32). `retry.attempts` is capped at 3 when `codes` is set, and at 1 when only connection errors trigger retries. `retry.backoff` is capped at 5 seconds.
- Ferrum applies a conservative retry budget to Gateway API retries: a request earns 20 percent of its allowed retries, with a floor of 50 retries per second per upstream. Gateway API itself has no budget concept.

## Traffic splitting

Give each `backendRef` a `weight`. Traffic divides in proportion to the weights:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata:
  name: canary
  namespace: app
spec:
  parentRefs:
    - name: web
      namespace: edge
      sectionName: https
  hostnames:
    - shop.example.com
  rules:
    - backendRefs:
        - name: shop-stable
          port: 8080
          weight: 90
        - name: shop-canary
          port: 8080
          weight: 10
```

A weight of `0` receives no traffic. If every backend of a rule has weight `0`, requests get a `500` response. The default weight is `1`. Weights are relative, not percentages. The largest accepted weight is 1,000,000.

## GRPCRoute

A `GRPCRoute` attaches to the same listeners as an HTTPRoute. Ferrum lowers it to the equivalent HTTP/2 route, and backends speak HTTP/2 without TLS (h2c) even when the Service has no `appProtocol`.

An `HTTPRoute` and a `GRPCRoute` may use the same Service port. The HTTPRoute then reaches it over HTTP/1.1 and the GRPCRoute over HTTP/2, so the server must accept both on that port. With `appProtocol: kubernetes.io/h2c` both use HTTP/2. Without it the gRPC side is a separate upstream named `<namespace>/<service>:<port>-h2c` in metrics and logs, and counts separately towards a tenant's `maxUpstreams` and `maxEndpoints`.

A `GRPCRoute` has no `timeouts`. gRPC clients send their own deadline (`grpc-timeout`), and server-streaming calls last as long as the client listens, so a platform GRPCRoute gets no end-to-end deadline; each idle gap is bounded by 5 minutes. A tenant's GRPCRoute keeps the 30-second default, within its timeout budget.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: GRPCRoute
metadata:
  name: echo
  namespace: app
spec:
  parentRefs:
    - name: web
      namespace: edge
      sectionName: http
  rules:
    - matches:
        - method:
            service: pkg.Echo
            method: Say
      backendRefs:
        - name: echo-grpc
          port: 8080
    - matches:
        - method:
            service: pkg.Other
      backendRefs:
        - name: other-grpc
          port: 8080
```

Supported gRPC matches are `Exact` service and method, `Exact` service only (a prefix on `/<service>`), and header matches. `RegularExpression` method or header matches and method-only matches answer `Accepted=False/UnsupportedValue`. `ExtensionRef` filters are not supported. See [WebSocket and gRPC](../guide/websocket-grpc.md) for the data-plane behavior.

## Inspect status

```sh
kubectl -n edge get gateway web -o yaml
kubectl -n app get httproute shop -o jsonpath='{range .status.parents[*].conditions[*]}{.type}={.status}/{.reason}{"\n"}{end}'
```

Expected output for a healthy route:

```text
Accepted=True/Accepted
ResolvedRefs=True/ResolvedRefs
```

Gateway conditions and the per-listener `attachedRoutes` count are under `status`:

```sh
kubectl -n edge get gateway web \
  -o jsonpath='{range .status.conditions[*]}{.type}={.status}/{.reason}: {.message}{"\n"}{end}'
kubectl -n edge get gateway web \
  -o jsonpath='{range .status.listeners[*]}{.name} attached={.attachedRoutes}{"\n"}{end}'
```

For reason strings and fixes, see [Troubleshooting](troubleshooting.md). For multiple tenants on one Gateway, see [Multi-tenancy on Kubernetes](multi-tenancy.md).
