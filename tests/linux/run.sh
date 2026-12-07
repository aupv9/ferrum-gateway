#!/usr/bin/env bash
# Linux evidence runner (docker/colima).
#
#   tests/linux/run.sh gate   [arm64|amd64]   fmt + clippy + test + python suites (arm64 default)
#   tests/linux/run.sh amd64-test             cargo test --workspace under emulation, capped by AMD64_TIMEOUT_MIN
#   tests/linux/run.sh release-build          release build into the arm64 target volume
#   tests/linux/run.sh soak SECONDS [RELOAD_SECONDS] [LABEL]
#   tests/linux/run.sh exec ARCH 'command'    run a command in the synced tree
#   tests/linux/run.sh scale up|down|clean|status|sync|run ...   scale/perf harness (tests/scale/, docs/benchmarks/local-scale.md)
#   tests/linux/run.sh clean                  remove the volumes and image created here
#
# The source is streamed into a named volume (never bind-mounted, so the macOS
# target/ is untouched) and every platform has its own target and cargo volumes.
# FERRUM_LINUX_SOURCE=head|tree selects the committed HEAD or the working tree (default).
# Logs go to $FERRUM_LINUX_LOGS (default: ./target/linux-evidence).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE=ferrum-linux-ci:local
LOGS="${FERRUM_LINUX_LOGS:-$ROOT/target/linux-evidence}"
AMD64_TIMEOUT_MIN="${AMD64_TIMEOUT_MIN:-60}"
mkdir -p "$LOGS"

# The colima VM disk grows into host free space; an amd64 QEMU run here once filled the
# host disk and corrupted the docker store. Refuse to start below MIN_FREE_GB (amd64 needs more).
check_disk() {
  local need=${MIN_FREE_GB:-15} free
  [ "${1:-}" = amd64 ] && need=${MIN_FREE_GB:-40}
  free=$(df -Pk "${DISK_CHECK_PATH:-$HOME}" | awk 'NR==2 {print int($4/1048576)}')
  if [ "$free" -lt "$need" ]; then
    echo "only ${free} GB free on the host; this step needs ${need} GB (MIN_FREE_GB). Aborting." >&2
    exit 3
  fi
}
case "${1:-}" in clean) ;; scale) case "${2:-}" in down|clean|status|sync|run) ;; *) check_disk ;; esac ;; amd64-test) check_disk amd64 ;; gate) check_disk "${2:-arm64}" ;; *) check_disk ;; esac

arch_of() { case "${1:-arm64}" in arm64|amd64) echo "$1" ;; *) echo "bad arch" >&2; exit 2 ;; esac; }

build_image() {
  local arch="${1:-arm64}"
  docker build -q --platform "linux/$arch" -t "$IMAGE-$arch" -f "$ROOT/tests/linux/Dockerfile" "$ROOT/tests/linux" >/dev/null
}

# Re-sync source into the src volume; target/ lives in its own volume.
sync_source() {
  local arch="$1"
  docker volume create "ferrum-linux-src-$arch" >/dev/null
  # FERRUM_LINUX_SOURCE=head tests the committed HEAD (git archive) instead of the working tree.
  # In head mode the release-engineering files (this lane's uncommitted edits) are overlaid.
  { if [ "${FERRUM_LINUX_SOURCE:-tree}" = head ]; then
      git -C "$ROOT" archive HEAD > "$LOGS/.src.tar"
      (cd "$ROOT" && tar -rf "$LOGS/.src.tar" tests/integration/soak.py tests/linux benchmarks deploy/docker 2>/dev/null) || true
      cat "$LOGS/.src.tar"
    else (cd "$ROOT" && tar -c --exclude=./target --exclude=./.git --exclude='__pycache__' --exclude=./benchmarks/results .); fi; } |
    docker run --rm -i --platform "linux/$arch" -v "ferrum-linux-src-$arch:/work" "$IMAGE-$arch" \
      sh -c 'find /work -mindepth 1 -maxdepth 1 -exec rm -rf {} + && tar -x -C /work 2>/dev/null'
}

# Shared container options. Debug info is disabled to keep the volume small on
# the 20 GB colima disk; it does not change what is compiled or tested.
run_in() {
  local arch="$1"; shift
  docker run --rm --platform "linux/$arch" \
    -v "ferrum-linux-src-$arch:/work" \
    -v "ferrum-linux-target-$arch:/work/target" \
    -v "ferrum-linux-cargo-$arch:/usr/local/cargo/registry" \
    -e CARGO_INCREMENTAL=0 -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_TERM_COLOR=never \
    -w /work "$@"
}

gate() {
  local arch; arch="$(arch_of "${1:-arm64}")"
  build_image "$arch"; sync_source "$arch"
  run_in "$arch" "$IMAGE-$arch" bash -euo pipefail -c '
    uname -a; rustc -V; cargo -V; python3 -V; openssl version
    step() { echo "=== $*"; "$@"; }
    step cargo fmt --all -- --check
    step cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
    step cargo test --workspace --all-features --locked
    step cargo build --workspace --all-features --locked
    ./target/debug/ferrum --version
    for t in standalone health failure lifecycle policy retry admin otel tls_sni; do
      step python3 -B tests/integration/${t}_smoke.py target/debug/ferrum
    done
    step python3 -B tests/security/security_suite.py target/debug/ferrum
    step python3 -B tests/security/fd_exhaustion_smoke.py target/debug/ferrum
    step python3 -B tests/integration/connect_failure_metric_smoke.py target/debug/ferrum
    step cargo build --locked -p ferrum-proxy --example pingora_spike
    step python3 tests/integration/pingora_smoke.py target/debug/examples/pingora_spike
    [ -f tests/integration/v03_routes_smoke.py ] && step python3 -B tests/integration/v03_routes_smoke.py target/debug/ferrum || true
    echo GATE-OK
  ' 2>&1 | tee "$LOGS/gate-$arch.log"
}

amd64_test() {
  build_image amd64; sync_source amd64
  # No GNU timeout on macOS: the cap is applied inside the container.
  run_in amd64 "$IMAGE-amd64" bash -c "
    uname -m
    start=\$(date +%s)
    timeout ${AMD64_TIMEOUT_MIN}m cargo test --workspace --locked --no-fail-fast; rc=\$?
    echo \"amd64 cargo test exit=\$rc elapsed=\$(( \$(date +%s)-start ))s (124 = time cap hit)\"
    exit \$rc
  " 2>&1 | tee "$LOGS/amd64-test.log"
}

release_build() {
  build_image arm64; sync_source arm64
  run_in arm64 "$IMAGE-arm64" cargo build --locked --release -p ferrum-bin 2>&1 | tee "$LOGS/release-build.log"
}

soak() {
  local seconds="${1:?seconds}" reload="${2:-0}" label="${3:-soak}"
  build_image arm64; sync_source arm64
  run_in arm64 "$IMAGE-arm64" bash -euo pipefail -c "
    cargo build --locked --release -p ferrum-bin
    uname -a
    python3 -B tests/integration/soak.py target/release/ferrum --seconds $seconds --sample-seconds 30 \
      --workers 8 --rate 400 --reload-seconds $reload
  " 2>&1 | tee "$LOGS/$label.jsonl"
}

# Run an arbitrary command in the prepared container (source synced first).
exec_cmd() {
  local arch; arch="$(arch_of "$1")"; shift
  build_image "$arch"; sync_source "$arch"
  run_in "$arch" "$IMAGE-$arch" bash -euo pipefail -c "$*"
}

# ---------------------------------------------------------------------------------------------
# Scale harness: three native-arm64 containers on a private docker network, CPU-pinned apart.
#   ferrum-scale-up  nginx fixture upstream (1 KiB body on /, 1 MiB body on /b1m, keep-alive)
#   ferrum-scale-gw  the release ferrum binary (from the ferrum-scale-bin volume)
#   ferrum-scale-lg  load generator / driver target (tests/scale/loadgen.py)
# Knobs (environment): SCALE_CPUS_LG=0,1 SCALE_CPUS_GW=2,3 SCALE_CPUS_UP=4,5 SCALE_NOFILE=1048576
#   SCALE_SYSCTLS="net.core.somaxconn=65535 ..." (extra, applied to gw and lg) SCALE_MEM_GW=4g
#   SCALE_MEM_LG=6g SCALE_MEM_UP=1g SCALE_BINARY_IMAGE=<image whose /usr/local/bin/ferrum to use
#   instead of building the tree> SCALE_LG_NETNS=bridge|gw (gw: loadgen joins the gateway's network
#   namespace, bypassing veth/conntrack for >60k-connection runs; CPU pinning stays separate).
# ---------------------------------------------------------------------------------------------
# SCALE_PREFIX (default ferrum-scale) names every docker object (containers, network, volume, image), so two
# harness instances can run side by side; scale.py reads the same prefix from FERRUM_SCALE_PREFIX (exported here).
SCALE_PREFIX="${SCALE_PREFIX:-ferrum-scale}"; export FERRUM_SCALE_PREFIX="$SCALE_PREFIX"
SCALE_IMAGE=$SCALE_PREFIX:local
SCALE_NET=$SCALE_PREFIX-net
SCALE_BIN_VOL=$SCALE_PREFIX-bin
SC_GW=$SCALE_PREFIX-gw; SC_LG=$SCALE_PREFIX-lg; SC_UP=$SCALE_PREFIX-up
scale_ctr_exists() { docker inspect "$1" >/dev/null 2>&1; }

scale_sync() {
  for c in "$SC_GW" "$SC_LG"; do
    scale_ctr_exists "$c" || continue
    COPYFILE_DISABLE=1 tar -c -C "$ROOT/tests/scale" --exclude=__pycache__ --exclude=results . |
      docker exec -i "$c" sh -c 'mkdir -p /scale && tar -x -C /scale 2>/dev/null'
  done
}

scale_up() {
  local nofile="${SCALE_NOFILE:-1048576}" lgnet extra=() s
  for s in ${SCALE_SYSCTLS:-}; do extra+=(--sysctl "$s"); done
  docker build -q --platform linux/arm64 -t "$SCALE_IMAGE" -f "$ROOT/tests/scale/Dockerfile" "$ROOT/tests/scale" >/dev/null
  docker volume create "$SCALE_BIN_VOL" >/dev/null
  local info
  if [ -n "${SCALE_BINARY_IMAGE:-}" ]; then
    docker run --rm --user 0 --platform linux/arm64 -v "$SCALE_BIN_VOL:/opt/ferrum" --entrypoint cp "$SCALE_BINARY_IMAGE" /usr/local/bin/ferrum /opt/ferrum/ferrum
    info="binary from image $SCALE_BINARY_IMAGE ($(docker image inspect "$SCALE_BINARY_IMAGE" --format '{{.Id}}')); source commit NOT implied"
  else
    release_build
    docker run --rm --platform linux/arm64 -v ferrum-linux-target-arm64:/t:ro -v "$SCALE_BIN_VOL:/opt/ferrum" "$IMAGE-arm64" cp /t/release/ferrum /opt/ferrum/ferrum
    info="release build of the working tree at $(git -C "$ROOT" rev-parse HEAD)$(git -C "$ROOT" diff --quiet HEAD -- crates Cargo.toml Cargo.lock 2>/dev/null || echo ' (+uncommitted product changes)')"
  fi
  scale_down_containers
  docker network create "$SCALE_NET" >/dev/null 2>&1 || true
  local common=(--platform linux/arm64 --ulimit "nofile=$nofile:$nofile" --sysctl "net.ipv4.ip_local_port_range=1024 65535" --sysctl net.core.somaxconn=65535)
  docker run -d --name "$SC_GW" --network "$SCALE_NET" "${common[@]}" "${extra[@]}" \
    --cpuset-cpus "${SCALE_CPUS_GW:-2,3}" --memory "${SCALE_MEM_GW:-4g}" -v "$SCALE_BIN_VOL:/opt/ferrum:ro" \
    --label scale.cpus="${SCALE_CPUS_GW:-2,3}" "$SCALE_IMAGE" sleep infinity >/dev/null
  lgnet="bridge"
  if [ "${SCALE_LG_NETNS:-bridge}" = gw ]; then
    # network namespace shared with the gateway: sysctls/ulimit come from the gw container
    docker run -d --name "$SC_LG" --network "container:$SC_GW" --platform linux/arm64 --ulimit "nofile=$nofile:$nofile" \
      --cpuset-cpus "${SCALE_CPUS_LG:-0,1}" --memory "${SCALE_MEM_LG:-6g}" --label scale.lg_netns=gw \
      --label scale.cpus="${SCALE_CPUS_LG:-0,1}" "$SCALE_IMAGE" sleep infinity >/dev/null
    lgnet=gw
  else
    docker run -d --name "$SC_LG" --network "$SCALE_NET" "${common[@]}" "${extra[@]}" \
      --cpuset-cpus "${SCALE_CPUS_LG:-0,1}" --memory "${SCALE_MEM_LG:-6g}" --label scale.lg_netns=bridge \
      --label scale.cpus="${SCALE_CPUS_LG:-0,1}" "$SCALE_IMAGE" sleep infinity >/dev/null
  fi
  local workers; workers=$(echo "${SCALE_CPUS_UP:-4,5}" | awk -F, '{print NF}')
  docker create --name "$SC_UP" --network "$SCALE_NET" --platform linux/arm64 --ulimit "nofile=$nofile:$nofile" \
    --cpuset-cpus "${SCALE_CPUS_UP:-4,5}" --memory "${SCALE_MEM_UP:-1g}" --label scale.cpus="${SCALE_CPUS_UP:-4,5}" \
    nginx:1.27-alpine nginx -c /etc/nginx/ferrum-scale.conf -g 'daemon off;' >/dev/null
  python3 "$ROOT/tests/scale/common.py" nginx-conf "$workers" > "$LOGS/.$SCALE_PREFIX-nginx.conf"
  docker cp "$LOGS/.$SCALE_PREFIX-nginx.conf" "$SC_UP:/etc/nginx/ferrum-scale.conf"
  python3 "$ROOT/tests/scale/common.py" body-file > "$LOGS/.$SCALE_PREFIX-body-1m.bin"
  docker cp "$LOGS/.$SCALE_PREFIX-body-1m.bin" "$SC_UP:/usr/share/nginx/html/ferrum-scale-1m.bin"
  docker start "$SC_UP" >/dev/null
  scale_sync
  echo "$info" | docker exec -i "$SC_GW" sh -c 'cat > /scale/BUILD_INFO'
  echo "scale up: gw=$(docker inspect -f '{{index .Config.Labels "scale.cpus"}}' $SC_GW) lg=${SCALE_CPUS_LG:-0,1} up=${SCALE_CPUS_UP:-4,5} lg_netns=$lgnet nofile=$nofile"
  echo "$info"
}

scale_down_containers() { docker rm -f "$SC_GW" "$SC_LG" "$SC_UP" >/dev/null 2>&1 || true; }
scale_down() { scale_down_containers; docker network rm "$SCALE_NET" >/dev/null 2>&1 || true; }
scale_clean() { scale_down; docker volume rm -f "$SCALE_BIN_VOL" >/dev/null 2>&1 || true; docker rmi -f "$SCALE_IMAGE" >/dev/null 2>&1 || true; }
scale_status() { docker ps -a --filter name=$SCALE_PREFIX- --format '{{.Names}} {{.Status}} cpus={{.Label "scale.cpus"}}'; }

scale_cmd() {
  local sub="${1:-}"; shift || true
  case "$sub" in
    up) scale_up ;;
    down) scale_down ;;
    clean) scale_clean ;;
    status) scale_status ;;
    sync) scale_sync ;;
    run) scale_sync; python3 "$ROOT/tests/scale/scale.py" "$@" ;;
    summary) python3 "$ROOT/tests/scale/summary.py" "$@" ;;
    *) echo "usage: run.sh scale up|down|clean|status|sync|run <scenario>|summary <dir>" >&2; exit 2 ;;
  esac
}

clean() {
  for a in arm64 amd64; do
    docker volume rm -f "ferrum-linux-src-$a" "ferrum-linux-target-$a" "ferrum-linux-cargo-$a" >/dev/null 2>&1 || true
  done
  docker rmi -f "$IMAGE-arm64" "$IMAGE-amd64" >/dev/null 2>&1 || true
}

case "${1:-}" in
  gate) shift; gate "$@" ;;
  amd64-test) amd64_test ;;
  release-build) release_build ;;
  soak) shift; soak "$@" ;;
  exec) shift; exec_cmd "$@" ;;
  scale) shift; scale_cmd "$@" ;;
  clean) clean ;;
  *) sed -n 2,12p "$0"; exit 2 ;;
esac
