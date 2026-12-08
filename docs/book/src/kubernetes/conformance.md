# Conformance and supported features

This page states which Gateway API features Ferrum supports, what the conformance results are, what is not supported, and how to reproduce the run. Read it before you depend on a feature.

## Results

Ferrum targets Gateway API **v1.7.0**, standard channel. The official conformance suite at that tag passes completely, with nothing failed or skipped:

| Profile | Core | Extended |
|---|---|---|
| `GATEWAY-HTTP` | 40 passed, 0 failed, 0 skipped | 33 passed, 0 failed, 0 skipped |
| `GATEWAY-GRPC` | 17 passed, 0 failed, 0 skipped | 2 passed, 0 failed, 0 skipped |

The suite summary reads "Core tests succeeded. Extended tests succeeded." for both profiles. The newest committed report is [`ferrum-20261207-220038.yaml`](https://github.com/aupv9/ferrum-gateway/blob/main/tests/conformance/reports/v1.7.0/ferrum-20261207-220038.yaml). Earlier reports are in [`tests/conformance/reports/v1.7.0/`](https://github.com/aupv9/ferrum-gateway/tree/main/tests/conformance/reports/v1.7.0). Four provisional tests also passed: `GatewayPreserveForeignConditions`, `HTTPRoutePreserveForeignStatus`, `HTTPRouteRetryWithBackendTimeout` and `HTTPRouteRetryWithRequestTimeout`.

How the results were produced:

- The run is a single k3d cluster (1 server, 2 agents, k3s v1.35.11) on one arm64 laptop, with one data-plane replica per Gateway. It is the project's own harness, not a shared CI environment.
- The `implementation.version` field in the reports reads `0.3.0`. That is the controller and chart version string the harness reports. The project itself is version 0.1.0 and pre-1.0.
- A feature moved into the supported list only after it passed two consecutive full runs.
- The reports are self-run results committed to this repository. This page does not claim an upstream-certified listing.
- Conformance runs with multi-tenancy off, the default.

## Supported features

The controller advertises these names in `GatewayClass.status.supportedFeatures`. The chart value `controller.supportedFeatures` and `tests/conformance/features.txt` list the same 31 names.

| Area | Features |
|---|---|
| Core resources | `Gateway`, `HTTPRoute`, `ReferenceGrant` |
| Matching | `HTTPRouteQueryParamMatching`, `HTTPRouteMethodMatching`, `HTTPRouteNamedRouteRule`, `HTTPRouteParentRefPort` |
| Header modification | `HTTPRouteResponseHeaderModification`, `HTTPRouteBackendRequestHeaderModification` |
| Redirects | `HTTPRoutePathRedirect`, `HTTPRouteSchemeRedirect`, `HTTPRoutePortRedirect`, `HTTPRoute303RedirectStatusCode`, `HTTPRoute307RedirectStatusCode`, `HTTPRoute308RedirectStatusCode` |
| Rewrites | `HTTPRouteHostRewrite`, `HTTPRoutePathRewrite` |
| Mirroring | `HTTPRouteRequestMirror`, `HTTPRouteRequestMultipleMirrors`, `HTTPRouteRequestPercentageMirror` |
| CORS | `HTTPRouteCORS` |
| Timeouts and retries | `HTTPRouteRequestTimeout`, `HTTPRouteBackendTimeout`, `HTTPRouteRetryCodes`, `HTTPRouteRetryConnectionError` |
| Backend protocols | `HTTPRouteBackendProtocolH2C`, `HTTPRouteBackendProtocolWebSocket` |
| Gateway | `GatewayPort8080`, `GatewayHTTPListenerIsolation`, `GatewayInfrastructure` |
| gRPC | `GRPCRoute` |

`GatewayInfrastructure` means the labels and annotations in `Gateway.spec.infrastructure` are copied to the provisioned Deployment, Service, ServiceAccount, Role, RoleBinding and PodDisruptionBudget (not to the config Secret, which holds TLS keys) and to the pod template. Keys under `ferrum.io/` and `gateway.networking.k8s.io/` are ignored, as are the controller's own labels. `parametersRef` is not supported.

## Not supported

These are reported as unsupported in the conformance report or answered with an explicit status:

| Item | Behavior |
|---|---|
| `RegularExpression` matches (path, header, query for HTTPRoute; method and header for GRPCRoute), and GRPCRoute method-only `Exact` matches | `Accepted=False/UnsupportedValue` on the route. |
| `ExtensionRef` filters | The rule's backends answer `500` and the route reads `ResolvedRefs=False/InvalidKind`. |
| `backendRef` filters other than `RequestHeaderModifier` | The backend answers `500`. |
| `HTTPRouteBackendURLRewrite`, `HTTPRouteDestinationPortMatching` | Not implemented. |
| `BackendTLSPolicy` (and SAN validation), `GatewayBackendClientCertificate` | Not implemented. Upstream TLS to backends from Gateway API is not configurable. |
| Client certificate validation on listeners (`GatewayFrontendClientCertificateValidation`) | Not implemented. |
| `ListenerSet`, `ClusterTrustBundle`, `GatewayListenerFilters` | Not implemented. |
| `GatewayStaticAddresses`, `GatewayAddressEmpty`, `GatewayAddressRoutability*`, `Gateway.spec.addresses` | `Accepted=False/UnsupportedAddress` for `spec.addresses`. |
| `GatewayHTTPSListenerDetectMisdirectedRequests`, `GatewayRouteHostnameIntersectionPrecedence` | Not claimed. |
| TLS passthrough; `TLS`, `TCP`, `UDP` listeners; TLSRoute, TCPRoute, UDPRoute | Listener `Accepted=False/UnsupportedProtocol`. |
| `GatewayClass.spec.parametersRef`, `Gateway.spec.infrastructure.parametersRef` | `Accepted=False/InvalidParameters`. |
| `GRPCRouteNamedRule` | Not exposed by the pinned suite, so not claimed. |

Experimental-channel resources are not served by the chart's CRDs.

## Run the suite

The harness lives in [`tests/conformance`](https://github.com/aupv9/ferrum-gateway/tree/main/tests/conformance). It targets a local k3d cluster named `ferrum` and builds everything in Docker. Nothing is compiled with Go on your host: the suite binary is built inside a `golang` container at the pinned tag and runs as an in-cluster Job.

Prerequisites: Docker, `k3d`, `helm`, `kubectl`, `python3`, and enough disk for the Rust build of the image.

```sh
tests/conformance/k3d-up.sh        # create the cluster, install the pinned CRDs, build and import images, install the chart
tests/conformance/run.sh           # full run of GATEWAY-HTTP and GATEWAY-GRPC; saves reports/v1.7.0/ferrum-<timestamp>.yaml
```

Useful variants:

```sh
tests/conformance/run.sh --help-only                       # check the runner image only
tests/conformance/run.sh --run-test HTTPRouteSimpleSameNamespace --debug --no-cleanup-test-resources
CONFORMANCE_PROFILES=GATEWAY-HTTP tests/conformance/run.sh   # one profile
```

`run.sh` passes the supported features from `tests/conformance/features.txt` and never uses `--all-features` or `--allow-crds-mismatch`. A single-test run (`--run-test`) does not save a report. For a cluster other than k3d `ferrum`, run the upstream suite yourself with `--gateway-class=ferrum` and the same `--supported-features` list.

Delete the cluster with `k3d cluster delete ferrum`. The harness README covers disk hygiene.

## The smoke suite

A separate suite, `tests/k8s/run.sh`, exercises behavior that conformance does not cover: endpoint churn, TLS Secret rotation without restart, rolling restart on listener change, a corrupted config Secret, leader failover, Gateway deletion, RBAC checks, GRPCRoute and multi-tenancy. The last full run passed 136 of 136 checks. It uses the same k3d cluster and is the main evidence for the failure behaviors described in [Gateway API controller](overview.md#failure-behaviour).
