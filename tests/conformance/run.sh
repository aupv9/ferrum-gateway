#!/usr/bin/env bash
# Run the pinned Gateway API conformance suite as an in-cluster Job (profile GATEWAY-HTTP) and extract the report.
# Profiles: CONFORMANCE_PROFILES (default GATEWAY-HTTP,GATEWAY-GRPC; comma separated, e.g. GATEWAY-HTTP,GATEWAY-GRPC). The supported
# feature list comes from FEATURES_FILE (default features.txt); a GATEWAY-GRPC run additionally needs the GRPCRoute
# feature names in it (candidates are in features-candidates.txt and are NOT claimed until two full runs pass).
# Usage: run.sh [--run-test NAME] [--debug] [--no-cleanup-test-resources] [--help-only] [--keep-job]
#   --run-test NAME   run a single conformance test (iteration loop, design 14.2); no report is committed
#   --help-only       run the runner image with -test.h only (harness smoke test, needs no gateway controller)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
# shellcheck disable=SC1091
. "$HERE/VERSION"
CTX="k3d-$K3D_CLUSTER"; NS=ferrum-conformance
RUN_TEST=""; DEBUG=false; CLEANUP=true; HELP_ONLY=0
while [ $# -gt 0 ]; do case "$1" in
  --run-test) RUN_TEST="$2"; shift 2;;
  --debug) DEBUG=true; shift;;
  --no-cleanup-test-resources) CLEANUP=false; shift;;
  --help-only) HELP_ONLY=1; shift;;
  *) echo "unknown arg $1" >&2; exit 2;; esac; done

SCRIPT='/usr/local/bin/conformance.test "$@" ; rc=$?; echo "----BEGIN REPORT----"; cat /tmp/report.yaml 2>/dev/null; echo "----END REPORT----"; exit $rc'
FEATURES="$(grep -v '^[[:space:]]*\(#\|$\)' "${FEATURES_FILE:-$HERE/features.txt}" | tr -d ' ' | paste -sd, - || true)"
NAME="conformance-$(date +%Y%m%d-%H%M%S)"

if [ "$HELP_ONLY" = 1 ]; then FLAGS=(-test.h); else
  FLAGS=(-test.v -test.timeout=3h "-test.run=^TestConformance\$" "--gateway-class=${GATEWAY_CLASS:-ferrum}" "--conformance-profiles=${CONFORMANCE_PROFILES:-GATEWAY-HTTP,GATEWAY-GRPC}"
    --report-output=/tmp/report.yaml --organization=Ferrum --project=ferrum-gateway
    "--url=https://github.com/ferrum-gateway/ferrum-gateway" "--version=${FERRUM_VERSION:-0.3.0}"
    "--contact=https://github.com/ferrum-gateway/ferrum-gateway/issues"
    "--debug=$DEBUG" "--cleanup-test-resources=$CLEANUP")
  [ -n "$FEATURES" ] && FLAGS+=("--supported-features=$FEATURES")
  [ -n "$RUN_TEST" ] && FLAGS+=("--run-test=$RUN_TEST")
fi
ARGS="$(python3 -I - "$SCRIPT" "${FLAGS[@]}" <<'PY'
import json,sys
print(json.dumps([sys.argv[1],"sh"]+sys.argv[2:]))
PY
)"
sed -e "s|__NAME__|$NAME|" -e "s|__ARGS__|$(printf '%s' "$ARGS" | sed -e 's/[&|\\]/\\&/g')|" "$HERE/job.yaml" | kubectl --context "$CTX" apply -f -
echo "job $NAME started; waiting"
rc=1
for _ in $(seq 1 1080); do   # up to 3 h
  s="$(kubectl --context "$CTX" -n $NS get job "$NAME" -o jsonpath='{.status.succeeded}/{.status.failed}' 2>/dev/null || true)"
  case "$s" in 1/*) rc=0; break;; */1) rc=1; break;; esac
  sleep 10
done
LOG="$(mktemp)"; trap 'rm -f "$LOG"' EXIT
kubectl --context "$CTX" -n $NS logs "job/$NAME" --tail=-1 > "$LOG" 2>&1 || true
if [ "$HELP_ONLY" = 1 ]; then head -5 "$LOG"; grep -q -- "-gateway-class" "$LOG" && { echo "runner help ok"; exit 0; } || exit 1; fi
tail -60 "$LOG"
OUT="$HERE/reports/$GATEWAY_API_TAG"; mkdir -p "$OUT"
if sed -n '/^----BEGIN REPORT----$/,/^----END REPORT----$/p' "$LOG" | sed '1d;$d' > "$OUT/.report.tmp" && [ -s "$OUT/.report.tmp" ] && [ -z "$RUN_TEST" ]; then
  mv "$OUT/.report.tmp" "$OUT/ferrum-$(date +%Y%m%d-%H%M%S).yaml"; echo "report saved under $OUT"
else rm -f "$OUT/.report.tmp"; fi
cp "$LOG" "$OUT/last-run.log" 2>/dev/null || true
echo "result rc=$rc (job $NAME)"; exit "$rc"
