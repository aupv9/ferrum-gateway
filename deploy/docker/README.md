# Ferrum Docker deployment

From the repository root, build the image and run the local smoke test with Docker Engine and BuildKit.

```sh
docker build --file deploy/docker/Dockerfile --tag ferrum-gateway:local .
bash deploy/docker/smoke.sh ferrum-gateway:local
```

The image built this way runs the standalone gateway. For Kubernetes, the data plane must be able to run
`ferrum run --kubernetes-secret`, so build the image with the `kubernetes` feature:
`docker build --file deploy/docker/Dockerfile --build-arg FERRUM_FEATURES=kubernetes --tag ferrum-gateway:dev .`
(this is what `tests/conformance/build-images.sh` does).

The smoke test starts Ferrum and a Python echo fixture on an internal Docker network. It derives the echo IP for the [example configuration](../../config/examples/docker-http.yaml), validates it with `ferrum check`, waits for Docker readiness, and verifies that the proxy preserves an HTTP/1.1 POST, its encoded path, query parameters, and body. It removes the test containers, network, and temporary configuration on exit.

## Run with your configuration

Mount a Ferrum YAML file at the default path. Set endpoint addresses to the upstream IPs reachable from the gateway container. Attach the gateway to the upstream's Docker network as needed. For [HTTPS](../../config/examples/standalone-https.yaml), mount the configuration and its relative TLS files together as a directory at `/etc/ferrum`. Ensure those files are readable by UID/GID `65532`.

```sh
docker run --rm --network none --read-only \
  --mount "type=bind,src=$PWD/ferrum.yaml,dst=/etc/ferrum/ferrum.yaml,readonly" \
  ferrum-gateway:local check /etc/ferrum/ferrum.yaml

docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --mount "type=bind,src=$PWD/ferrum.yaml,dst=/etc/ferrum/ferrum.yaml,readonly" \
  --publish 127.0.0.1:8080:8080 \
  ferrum-gateway:local
```

The image runs `ferrum run /etc/ferrum/ferrum.yaml` as UID/GID `65532` and uses the loopback `/readyz` endpoint at `127.0.0.1:9090`. Keep the readiness and metrics listener on loopback. The data-plane port is controlled by the mounted configuration.

## Build for Linux

The build and runtime stages use digest-pinned multi-platform Rust and Debian images. Rust dependencies are locked, and the running binary uses Debian's system OpenSSL and CA certificates. Rebuild with `--no-cache` to refresh Debian packages after security updates.

For an OCI archive containing both target architectures, use a Buildx builder with amd64 and arm64 support.

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  --file deploy/docker/Dockerfile \
  --output type=oci,dest=ferrum-gateway.oci.tar .
```

## Release rehearsal, SBOM and signing

- `deploy/docker/release-local.sh [tag]` builds the **native platform only** (Kubernetes feature, both binaries; it refuses other platforms, multi-arch is built by the release workflow in CI) into a throwaway local registry, checks the pushed image, signs the digest with an ephemeral cosign key and verifies it (and that a different key is rejected). Keys go outside the repository.
- `deploy/docker/sbom.sh OUT_DIR [IMAGE_REF]` writes CycloneDX 1.5 SBOMs for the workspace crates (cargo-cyclonedx) and, with an image reference, per-platform image SBOMs (syft).
- Published releases are built, signed (keyless) and SBOM-attested by `.github/workflows/release.yml`; see [docs/release.md](../../docs/release.md) for what was and was not exercised.
