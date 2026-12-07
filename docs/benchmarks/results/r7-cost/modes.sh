#!/usr/bin/env bash
# Interleaved hot vs rotate at one level: modes.sh <outdir> <binary> <level> <reps>
set -u
OUT=$1; BIN=$2; LVL=$3; REPS=$4
cd "$(dirname "$0")/../../../.."
for r in $(seq 1 "$REPS"); do
  if [ $((r % 2)) -eq 1 ]; then ORDER="hot rotate"; else ORDER="rotate hot"; fi
  for m in $ORDER; do
    python3 docs/benchmarks/results/r7-cost/cost_driver.py --binary "$BIN" --mode "$m" --levels "$LVL" --hold 60 --out "$OUT/rep$r" || echo "FAILED $m rep$r"
    uptime
  done
done
echo MODES-DONE
