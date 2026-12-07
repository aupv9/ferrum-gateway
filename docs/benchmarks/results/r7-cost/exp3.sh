#!/usr/bin/env bash
# exp3 (runs after exp2): (a) keep-alive budget 60 s vs 300 s at 100k (monitor wake-up rate), (b) base vs new at 10k and 50k, 2 reps.
set -u
cd "$(dirname "$0")/../../../.."
R=docs/benchmarks/results/r7-cost
D="python3 $R/cost_driver.py --binary ferrum-new --mode rotate --hold 60 --levels 100000"
for r in 1 2; do
  $D --gw-env FERRUM_KEEPALIVE_TIMEOUT_MS=60000 --out $R/exp-ka/ka60-rep$r; uptime
  $D --out $R/exp-ka/ka300-rep$r; uptime
done
$R/ab.sh $R/ab-mid ferrum-base ferrum-new 10000,50000 2
echo EXP3-DONE
