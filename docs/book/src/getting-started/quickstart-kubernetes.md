# Quick start: Kubernetes

This page installs the Ferrum controller with Helm, creates a `Gateway` and an `HTTPRoute`, and sends traffic through them. Use it to try the Gateway API integration on a local or test cluster.

> **Note:** This walkthrough builds the image from a checkout and loads it into your cluster. To use the published release instead, skip step 2 and in step 3 install `oci://ghcr.io/aupv9/charts/ferrum-gateway --version 0.1.0` (see [Installing with Helm](../kubernetes/helm.md#install-a-release)). The commands here follow the repository's own test harness ([`tests/conformance/k3d-up.sh`](https://github.com/aupv9/ferrum-gateway/blob/main/tests/conformance/k3d-up.sh) and [`install.sh`](https://github.com/aupv9/ferrum-gateway/blob/main/tests/conformance/install.sh)). The walkthrough as written on this page was not run end to end when the page was written.

## Prerequisites

- A checkout of the repository.
- Docker, `kubectl` and `helm` 3.
- A Kubernetes cluster. The harness uses [k3d](https://k3d.io/) with k3s v1.35. Any cluster that lets you load a local image works.
- A recent cluster. The controller uses the Gateway API v1.7.0 standard channel.

## 1. Create a cluster

With k3d:

```sh
k3d cluster create ferrum --servers 1 --agents 2 --wait \
  --k3s-arg "--disable=traefik@server:*" --k3s-arg "--disable=servicelb@server:*"
```

Ferrum gives each Gateway a `ClusterIP` Service, so no load balancer controller is needed. You reach the gateway from inside the cluster or with `kubectl port-forward`.

> **Note:** The repository script `tests/conformance/k3d-up.sh` does all of steps 1 to 3 in one go (cluster, CRDs, image build and import, Helm install) and names the cluster `ferrum`. It also needs `shasum` and network access to download CRDs unless a local copy exists. Use `--no-build --no-helm` to create only the cluster and CRDs.

## 2. Build and load the image

The data plane needs the `kubernetes` build feature. One image carries both `ferrum` and `ferrum-controller`.

```sh
docker build --file deploy/docker/Dockerfile \
  --build-arg FERRUM_FEATURES=kubernetes \
  --tag ferrum-gateway:dev .
k3d image import ferrum-gateway:dev --cluster ferrum --mode direct
```

On another cluster, load the image the way that cluster expects (`kind load docker-image`, or push to a registry and set `image.repository`).

## 3. Install the chart

The chart installs the controller, its RBAC, a `GatewayClass` named `ferrum`, and the Gateway API v1.7.0 standard CRDs (Helm applies `crds/` on first install). Use `--skip-crds` if your cluster already has the Gateway API CRDs.

```sh
helm install ferrum deploy/helm/ferrum-gateway \
  --namespace ferrum-system --create-namespace \
  --set image.repository=ferrum-gateway \
  --set image.tag=dev \
  --set image.pullPolicy=Never \
  --set dataPlane.replicas=1 \
  --wait --timeout 3m
```

`image.pullPolicy=Never` is for a locally loaded image (the controller Deployment uses it; provisioned data planes use the tag's default pull policy, so an image tagged `dev` that is already on the node is used as is). `dataPlane.replicas=1` keeps the example small (the default is 2). Check the class:

```sh
kubectl get gatewayclass ferrum
```

The class reports `ACCEPTED=True` once the controller runs. If a controller pod is not ready, see [Troubleshooting](../kubernetes/troubleshooting.md).

## 4. Deploy a backend

Any Service works as a backend. This one answers every request with a fixed text:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata: {name: hello, namespace: default}
spec:
  replicas: 1
  selector: {matchLabels: {app: hello}}
  template:
    metadata: {labels: {app: hello}}
    spec:
      containers:
        - name: hello
          image: hashicorp/http-echo:1.0
          args: ["-listen=:8080", "-text=hello from the backend"]
          ports: [{containerPort: 8080}]
---
apiVersion: v1
kind: Service
metadata: {name: hello, namespace: default}
spec:
  selector: {app: hello}
  ports: [{port: 8080, targetPort: 8080}]
```

```sh
kubectl apply -f hello.yaml
```

## 5. Create a Gateway and an HTTPRoute

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: web, namespace: default}
spec:
  gatewayClassName: ferrum
  listeners:
    - {name: http, port: 80, protocol: HTTP}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: hello, namespace: default}
spec:
  parentRefs: [{name: web}]
  rules:
    - backendRefs: [{name: hello, port: 8080}]
```

```sh
kubectl apply -f gateway.yaml
```

The controller provisions a Deployment, Service, ServiceAccount, Role, config Secret and status ConfigMap for the Gateway. They are named `fg-<gateway name>-<8 hex digits>`. For `default/web` that is `fg-web-82b3ade9`.

## 6. Check status

```sh
kubectl get gateway web
kubectl get httproute hello -o jsonpath='{.status.parents[0].conditions}'
kubectl get pods -l app.kubernetes.io/managed-by=ferrum-controller
```

The Gateway shows `PROGRAMMED=True` after a data-plane pod has applied the configuration and acknowledged it. Its `ADDRESS` is the Service `ClusterIP`. The route reports `Accepted=True` and `ResolvedRefs=True` for its parent.

## 7. Send traffic

Run a throwaway client pod and call the Gateway address:

```sh
ADDR=$(kubectl get gateway web -o jsonpath='{.status.addresses[0].value}')
kubectl run curl --rm -it --restart=Never --image=curlimages/curl -- curl -s "http://$ADDR/"
```

```text
hello from the backend
```

Or from your workstation, forward the Service:

```sh
kubectl port-forward svc/fg-web-82b3ade9 8080:80
curl -s http://127.0.0.1:8080/
```

## Clean up

```sh
kubectl delete -f gateway.yaml -f hello.yaml
helm uninstall ferrum -n ferrum-system
k3d cluster delete ferrum
```

Helm does not remove the Gateway API CRDs.

## Next steps

- [Gateway API controller](../kubernetes/overview.md) explains how the controller works.
- [Installing with Helm](../kubernetes/helm.md) lists chart values.
- [Gateways and routes](../kubernetes/routes.md) covers matches, filters, TLS and gRPC.
- [Conformance and supported features](../kubernetes/conformance.md).
