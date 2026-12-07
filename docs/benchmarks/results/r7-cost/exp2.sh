#!/usr/bin/env bash
# exp2: (a) rotate at 200 connections over 4 listener ports, (b) jemalloc THP experiment at 100k, interleaved with the default.
set -u
cd "$(dirname "$0")/../../../.."
R=docs/benchmarks/results/r7-cost
D="python3 $R/cost_driver.py --binary ferrum-new --mode rotate --hold 60"
for r in 1 2 3; do $D --levels 200 --ports 4 --out $R/exp-ports4/rep$r; uptime; done
for r in 1 2; do
  $D --levels 100000 --out $R/exp-thp/default-rep$r; uptime
  $D --levels 100000 --gw-env _RJEM_MALLOC_CONF=thp:always --out $R/exp-thp/thp-rep$r; uptime
done
echo EXP2-DONE
