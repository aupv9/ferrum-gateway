# Kubernetes harness: k3d cluster, Helm install, conformance and smoke tests

Implements design section 5 and 11 (`docs/v0.3-kubernetes-design.md`). Everything runs in Docker (colima) and in a k3d
cluster named `ferrum`; nothing is compiled with Go on the macOS host.

| File | Purpose |
|---|---|
| `VERSION` | Pins: Gateway API tag `v1.7.0` + commit SHA, SHA-256 of `standard-install.yaml`, Go image, k3s image, cluster name |
| `gateway-api-standard-v1.7.0.yaml` | The pinned standard-channel install manifest (CRDs plus the `safe-upgrades` ValidatingAdmissionPolicy), SHA-verified before apply |
| `k3d-up.sh` | Create cluster `ferrum` (1 server + 2 agents, k3s v1.35.11, Traefik and ServiceLB disabled), install CRDs, then `build-images.sh` and `install.sh` |
| `build-images.sh` | Build `ferrum-gateway:dev` (`FERRUM_FEATURES=kubernetes`, native arch) and the runner; `k3d image import` both |
| `build-runner.sh`, `Dockerfile.runner` | `go test -c` of the pinned conformance package inside `golang:1.27-trixie` (clone checked against the pinned SHA), packaged on busybox |
| `install.sh`, `values-conformance.yaml` | `helm upgrade --install` into `ferrum-system` (CRDs skipped: `k3d-up.sh` owns them); conformance values: 1 data-plane replica, images `Never` pulled |
| `job.yaml`, `run.sh` | In-cluster Job under a test-only cluster-admin ServiceAccount; report extracted from the log markers |
| `features.txt` | Advertised features (31 names, GRPCRoute included; empty = Core only). Must equal `GatewayClass.status.supportedFeatures` and Helm `controller.supportedFeatures` |
| `known-failures.txt` | `test | owner | reason | link`. Must be empty for Core before FR-16 is met |
| `reports/v1.7.0/` | Committed conformance reports (`ferrum-<timestamp>.yaml`) plus `last-run.log` |
| `../k8s/run.sh` | Smoke suite (see below) |

## Quick start

```sh
tests/conformance/k3d-up.sh              # cluster + CRDs + images + helm install (needs a workspace that compiles)
tests/conformance/k3d-up.sh --no-build --no-helm   # cluster and CRDs only
tests/conformance/build-images.sh --only runner     # just the runner (needs no Rust)
tests/conformance/run.sh --help-only     # harness smoke test: runs the runner image in a Job, prints usage
tests/conformance/run.sh                 # full GATEWAY-HTTP run; saves reports/v1.7.0/ferrum-*.yaml
tests/conformance/run.sh --run-test HTTPRouteSimpleSameNamespace --debug --no-cleanup-test-resources
tests/k8s/run.sh [--keep] [a b c ...]    # smoke suite
```

Environment: `FERRUM_IMAGE_TAG` (default `dev`), `FERRUM_VERSION` (reported implementation version, default `0.3.0`),
`GATEWAY_CLASS` (default `ferrum`).

`run.sh` passes `--conformance-profiles=${CONFORMANCE_PROFILES:-GATEWAY-HTTP,GATEWAY-GRPC}` (the committed default runs both claimed profiles; set `CONFORMANCE_PROFILES` and `FEATURES_FILE=<file>` to try candidates, see `features-candidates.txt`), `--gateway-class`, report/organization/project/url/version/contact flags and
`--supported-features` only when `features.txt` has entries (never `--all-features`, never `--allow-crds-mismatch`). A run
with `--run-test` never saves a report. Timeouts: none overridden. If `--timeout-config-overrides` is ever needed it must be added to
`run.sh` with the justification recorded here.

## Pins and how to bump

`VERSION` holds the tag and SHA (`git ls-remote https://github.com/kubernetes-sigs/gateway-api refs/tags/v1.7.0`
gives `e26d183d...`, a lightweight tag) and the CRD checksum
`4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1`. To bump: change `VERSION`, replace the manifest, regenerate
the chart CRDs file (see `deploy/helm/ferrum-gateway/README.md`), rebuild the runner. Deliberate only.

## Why in-cluster

Gateway addresses are ClusterIPs (the colima docker network is not routable from macOS, and k3s ServiceLB collides on the
overlapping listener ports the suite uses). The Job reaches them directly. Images are imported into k3d (`imagePullPolicy:
Never`); the suite's own echo backends are pulled by the nodes from registry.k8s.io, which needs network.

## Smoke suite (`tests/k8s`)

Bash + kubectl + python3 + openssl on the host; requests run from a `curl` pod inside the cluster. Scenarios (design 14.2):
a basic routing, b endpoint churn within 5 s, c TLS Secret rotation without restart or failed requests, d listener port change
rolling restart with traffic on the unchanged port, e hand-corrupted config Secret (NACK, last good serves, controller restores),
f controller leader failover within 20 s with no duplicate Secret write, g Gateway deletion removes all provisioned objects,
h `kubectl auth can-i --as` for the data-plane ServiceAccount, i two replicas and the `k of n replicas` Programmed message. Later scenarios: j review regressions, k-m extended features, n-p tenant delegation, q GRPCRoute over h2c (it enables `GRPCRoute` through Helm only when the GatewayClass does not already advertise it and restores the defaults). Run `tests/k8s/run.sh` for a-q; `passed=136 failed=0` at the last full run.
Objects are located through the label `ferrum.io/gateway-hash` (first 8 hex of sha256 of `ns/name`), so the suite does not
depend on name sanitising. Scenario e observes the rejected ACK best effort (the controller may restore first) and logs a WARN
instead of failing in that race. Scenario i changes the Helm value `dataPlane.replicas` and restores it. Scenario f restarts a
controller pod, so run it last or alone. `--keep` leaves namespace `ferrum-smoke` for inspection.

## Image build

`deploy/docker/Dockerfile` has `ARG FERRUM_FEATURES` and builds `ferrum` (with those features) and `ferrum-controller`; both end up
in `/usr/local/bin`. The controller binary needs `crates/ferrum-controller/src/main.rs` (package A); until it exists the
`install` step of the Dockerfile fails by design. Multi-arch: `docker buildx build --platform linux/amd64,linux/arm64` (cache ids
carry `TARGETARCH`).

## Disk hygiene (colima has about 24 GB)

The harness only creates `ferrum-gateway:*`, `ferrum-conformance-runner:*` and BuildKit cache entries. Prune with
`docker image prune -f` (dangling) and `docker builder prune --filter until=72h`; never `docker system prune -a`, since other projects share the daemon.
Delete the cluster with `k3d cluster delete ferrum`.

## Triage loop (design 14.2)

`run.sh --run-test <Name> --debug --no-cleanup-test-resources`, then `kubectl --context k3d-ferrum get gateway,httproute -A -o yaml`,
controller logs (`kubectl -n ferrum-system logs deploy/ferrum-controller`), data-plane pod logs, the ACK ConfigMap
(`kubectl get cm -l app.kubernetes.io/managed-by=ferrum-controller -A -o yaml`). Never paste the config Secret without redacting keys.
