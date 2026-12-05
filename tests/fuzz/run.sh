#!/usr/bin/env bash
# F-015 fuzz runner (docker, native arch, nightly toolchain inside the container only).
#
#   tests/fuzz/run.sh <target|all> [seconds=30]   build (if needed) and fuzz for <seconds> per target
#   tests/fuzz/run.sh build                       build the runner image and all fuzz binaries
#   tests/fuzz/run.sh clean                       remove the named volumes and the runner image
#
# Targets: see fuzz/fuzz_targets. Seeds come from fuzz/corpus/<target>/ (copied into a volume;
# the grown corpus is NOT written back). Crashes land in fuzz/artifacts/<target>/. Limits:
# rss 2048 MB, per-input timeout 10 s. Environment: FUZZ_MIN_FREE_GB (default 15) host disk guard,
# FUZZ_MEMORY (default 4g), FUZZ_CPUS (default 2) and FUZZ_JOBS (default 3) container limits.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
IMAGE=ferrum-fuzz:local
VOL_TARGET=ferrum-fuzz-target   # cargo target dir and CARGO_HOME registry
VOL_DATA=ferrum-fuzz-data       # working corpora and logs
MIN_FREE_GB="${FUZZ_MIN_FREE_GB:-15}"
TARGETS=$(cd "$ROOT/fuzz/fuzz_targets" && ls ./*.rs | sed 's|^\./||; s|\.rs$||')

free_gb() { df -k "$ROOT" | awk 'NR==2 {print int($4/1048576)}'; }
guard() {
  local free; free=$(free_gb)
  if [ "$free" -lt "$MIN_FREE_GB" ]; then
    echo "refusing to run: ${free} GB free on the host, need ${MIN_FREE_GB}" >&2; exit 99
  fi
}
ensure_image() {
  docker image inspect "$IMAGE" >/dev/null 2>&1 || {
    guard; docker build -t "$IMAGE" -f "$ROOT/tests/fuzz/Dockerfile" "$ROOT/tests/fuzz"; }
}
in_container() { # <name> <script>
  docker run --rm --name "$1" \
    --memory "${FUZZ_MEMORY:-4g}" --cpus "${FUZZ_CPUS:-2}" \
    -v "$ROOT":/work -v "$VOL_TARGET":/cache -v "$VOL_DATA":/data \
    -e CARGO_TARGET_DIR=/cache/target -e CARGO_HOME=/cache/cargo \
    -e CARGO_BUILD_JOBS="${FUZZ_JOBS:-3}" \
    -w /work/fuzz "$IMAGE" bash -c "$2"
}
# CARGO_HOME is the volume (crates.io cache); cargo, rustc and cargo-fuzz stay on PATH.
PATH_FIX='export PATH=/usr/local/cargo/bin:$PATH'

run_one() { # <target> <seconds>
  local t=$1 secs=$2
  echo "=== fuzz $t for ${secs}s ($(date -u +%H:%M:%SZ), host free $(free_gb) GB)"
  mkdir -p "$ROOT/fuzz/artifacts/$t" "$ROOT/fuzz/corpus/$t"
  in_container "ferrum-fuzz-$t" "$PATH_FIX
    mkdir -p /data/corpus/$t
    cp -rn /work/fuzz/corpus/$t/. /data/corpus/$t/ 2>/dev/null || true
    cargo fuzz run $t /data/corpus/$t --release -- \
      -max_total_time=$secs -rss_limit_mb=2048 -timeout=10 -max_len=65536 \
      -artifact_prefix=/work/fuzz/artifacts/$t/ > /data/last-$t.log 2>&1
    status=\$?
    grep -E '^(#[0-9]+[[:space:]]+DONE|stat::(number_of_executed_units|average_exec_per_sec|peak_rss_mb)|SUMMARY|Done [0-9]+ runs)' /data/last-$t.log
    grep -E -B2 -A12 'panicked|ERROR: ' /data/last-$t.log | head -n 40
    echo corpus files: \$(ls /data/corpus/$t | wc -l)
    exit \$status" || {
      local code=$?
      echo "!!! $t exited with $code (a crash is written to fuzz/artifacts/$t/)" >&2
      return "$code"
    }
}

case "${1:-}" in
  ""|-h|--help) sed -n 2,12p "${BASH_SOURCE[0]}"; exit 0 ;;
  clean)
    docker volume rm "$VOL_TARGET" "$VOL_DATA" 2>/dev/null || true
    docker image rm "$IMAGE" 2>/dev/null || true ;;
  build)
    guard; ensure_image
    in_container ferrum-fuzz-build "$PATH_FIX; cargo fuzz build --release" ;;
  *)
    target=$1; secs=${2:-30}
    guard; ensure_image
    if [ "$target" = all ]; then
      list=$TARGETS
    else
      echo "$TARGETS" | grep -qx "$target" || { echo "unknown target $target; have: $(echo $TARGETS)" >&2; exit 2; }
      list=$target
    fi
    rc=0
    for t in $list; do run_one "$t" "$secs" || rc=1; guard; done
    exit $rc ;;
esac
