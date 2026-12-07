#!/bin/bash
export DOCKER_HOST=unix:///Users/auphan/.colima/default/docker.sock
cd /Users/auphan/ferrum-gateway
D=/private/tmp/claude-501/-Users-auphan-ferrum-gateway/3d9b6fd1-e12e-4bef-b0d6-e73d0e125c9b/scratchpad
R=docs/benchmarks/results/local-scale-r7/g-investigate-12000
L=$D/r7i-chain.log
n=0
for mode in on off on off; do
  n=$((n+1)); name=run$n-tls-$mode
  mkdir -p $R/$name
  { echo "start_wall $(date -u +%FT%TZ) host_uptime: $(uptime)"; pmset -g batt | head -2; docker exec ferrum-scale-gw cut -d' ' -f1 /proc/uptime; } > $R/$name/env-start.txt
  docker exec ferrum-scale-gw sh -c 'while true; do echo "T $(date +%s)"; grep -E "^cpu[0-9 ]" /proc/stat; sleep 1; done' > $R/$name/vm-proc-stat.txt 2>/dev/null &
  SP=$!
  /private/tmp/claude-501/-Users-auphan-ferrum-gateway/3d9b6fd1-e12e-4bef-b0d6-e73d0e125c9b/scratchpad/diskguard.sh 12 tests/linux/run.sh scale run sweep --tls $mode --rates 12000 --sweep-conns 200 --warmup 20 --duration 80 --reps 1 --out $R/$name > $D/r7i-$name.log 2>&1
  echo "rc=$? $name $(date -u +%FT%TZ)" >> $L
  kill $SP 2>/dev/null; docker exec ferrum-scale-gw pkill -f "sleep 1" 2>/dev/null; docker exec ferrum-scale-gw pkill -f "while true" 2>/dev/null
  { echo "end_wall $(date -u +%FT%TZ) host: $(uptime)"; pmset -g batt | head -2; } > $R/$name/env-end.txt
done
echo ALLDONE >> $L
