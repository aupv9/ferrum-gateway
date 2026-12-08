# Installation

This page covers how to get a `ferrum` binary, a container image or the Helm chart. Read it before the quick starts.

> **Note:** There are no published binaries or container images yet. The release workflow (signed multi-architecture images on ghcr) exists but has never run. You build from source, or build the image locally.

## Requirements

- **Rust toolchain.** The repository pins the toolchain in [`rust-toolchain.toml`](https://github.com/aupv9/ferrum-gateway/blob/main/rust-toolchain.toml) (currently 1.98.1, with `clippy` and `rustfmt`). Install [rustup](https://rustup.rs/) and Cargo selects the right version when you build inside the repository.
- **Native libraries.** Pingora is built against OpenSSL, so you need a C compiler, CMake, `pkg-config` and the OpenSSL development files.
  - Ubuntu or Debian (the packages CI installs, plus a compiler): `sudo apt-get install --no-install-recommends -y build-essential cmake libssl-dev pkg-config`
  - macOS: install the Xcode command line tools, then `brew install cmake openssl@4` and run `export OPENSSL_DIR="$(brew --prefix openssl@4)"` before building. This is what the Pingora spike report used.
- **Tools used by the quick starts and tests (optional).** `curl`, `python3`, and for Kubernetes: Docker, `kubectl`, `helm` and a cluster such as k3d.

Supported platforms: Linux amd64 and arm64 are built and tested in CI. macOS (arm64) is used for development. Other platforms are untested.

## Build from source

From the repository root:

```sh
git clone https://github.com/aupv9/ferrum-gateway.git
cd ferrum-gateway
cargo build --release --locked -p ferrum-bin
```

The binary is `target/release/ferrum`.

```sh
target/release/ferrum --version
```

```text
ferrum 0.1.0
```

### Cargo features

| Feature | Crate | Effect |
|---|---|---|
| `kubernetes` | `ferrum-bin` | Adds `ferrum run --kubernetes-secret` and `--kubernetes-status`, which boot the process from a Kubernetes config Secret. Needed only for the data plane of a Kubernetes Gateway. |

Without the feature, the binary is a standalone gateway. To build the Kubernetes data plane binary and the controller:

```sh
cargo build --release --locked -p ferrum-bin --features kubernetes -p ferrum-controller
```

This produces `target/release/ferrum` and `target/release/ferrum-controller`.

> **Note:** A full workspace build, as CI does it, needs several GB of disk space: `cargo build --workspace --all-features --locked`. A release build of just `ferrum-bin` is smaller.

Linux builds use jemalloc as the allocator. On Unix, `ferrum` raises its open-file limit to the hard limit at start.

## Build the container image

The Dockerfile at [`deploy/docker/Dockerfile`](https://github.com/aupv9/ferrum-gateway/blob/main/deploy/docker/Dockerfile) builds one image that contains both `ferrum` and `ferrum-controller`. It needs Docker with BuildKit.

For a standalone gateway:

```sh
docker build --file deploy/docker/Dockerfile --tag ferrum-gateway:local .
```

For Kubernetes, build with the `kubernetes` feature so the data plane can read its Secret:

```sh
docker build --file deploy/docker/Dockerfile \
  --build-arg FERRUM_FEATURES=kubernetes \
  --tag ferrum-gateway:dev .
```

The image runs `ferrum run /etc/ferrum/ferrum.yaml` as UID 65532 and exposes port 8080. Mount your configuration at that path. See the [Docker deployment notes](https://github.com/aupv9/ferrum-gateway/blob/main/deploy/docker/README.md) for hardened `docker run` flags, a multi-architecture OCI build and the local smoke test.

## Helm chart

The chart for the Kubernetes controller is in the repository at [`deploy/helm/ferrum-gateway`](https://github.com/aupv9/ferrum-gateway/tree/main/deploy/helm/ferrum-gateway). It is not published to a chart repository, so you install it from a checkout. It carries the Gateway API v1.7.0 standard CRDs. See [Quick start: Kubernetes](quickstart-kubernetes.md) and [Installing with Helm](../kubernetes/helm.md).

## Verify your build

```sh
target/release/ferrum check config/examples/standalone-http.yaml
```

```text
Configuration is valid.
```

## Next steps

- [Quick start: standalone gateway](quickstart-standalone.md)
- [Quick start: Kubernetes](quickstart-kubernetes.md)
- [Building and releasing](../operations/release.md)
