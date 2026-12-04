#!/usr/bin/env bash
# Linux evidence runner (docker/colima).
#
#   tests/linux/run.sh gate   [arm64|amd64]   fmt + clippy + test + python suites (arm64 default)
#   tests/linux/run.sh amd64-test             cargo test --workspace under emulation, capped by AMD64_TIMEOUT_MIN
#   tests/linux/run.sh release-build          release build into the arm64 target volume
#   tests/linux/run.sh soak SECONDS [RELOAD_SECONDS] [LABEL]
#   tests/linux/run.sh exec ARCH 'command'    run a command in the synced tree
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
case "${1:-}" in clean) ;; amd64-test) check_disk amd64 ;; gate) check_disk "${2:-arm64}" ;; *) check_disk ;; esac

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
    -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_PROFILE_TEST_DEBUG=0 -e CARGO_TERM_COLOR=never \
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
  clean) clean ;;
  *) sed -n 2,12p "$0"; exit 2 ;;
esac
