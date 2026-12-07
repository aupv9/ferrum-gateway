#!/usr/bin/env bash
# Interleaved A/B of two binaries in ferrum-c-bin: ab.sh <outdir> <binA> <binB> <levels> <reps>
set -u
OUT=$1; A=$2; B=$3; LEVELS=$4; REPS=$5
cd "$(dirname "$0")/../../../.."
for lvl in ${LEVELS//,/ }; do
  for r in $(seq 1 "$REPS"); do
    if [ $((r % 2)) -eq 1 ]; then ORDER="$A $B"; else ORDER="$B $A"; fi
    for bin in $ORDER; do
      python3 docs/benchmarks/results/r7-cost/cost_driver.py --binary "$bin" --mode rotate --levels "$lvl" --hold 60 --out "$OUT/rep$r" || echo "FAILED $bin $lvl rep$r"
      cat /proc/loadavg 2>/dev/null || uptime
    done
  done
done
echo AB-DONE
