#!/bin/bash
export DOCKER_HOST=unix:///Users/auphan/.colima/default/docker.sock
cd /Users/auphan/ferrum-gateway
D=/private/tmp/claude-501/-Users-auphan-ferrum-gateway/3d9b6fd1-e12e-4bef-b0d6-e73d0e125c9b/scratchpad
R=docs/benchmarks/results/local-scale-r7
L=$D/r7n-chain.log
G="$D/diskguard.sh 12 tests/linux/run.sh scale run"
up() { docker exec ferrum-scale-gw cut -d' ' -f1 /proc/uptime; }
step() { name=$1; shift
  for try in 1 2 3; do
    w0=$(date +%s); u0=$(up); echo "=== START $name try=$try $(date -u +%FT%TZ) vm_uptime=$u0" >> $L
    rm -rf $R/$name; mkdir -p $R/$name
    $G "$@" --out $R/$name > $D/r7n-$name.log 2>&1; rc=$?
    w1=$(date +%s); u1=$(up)
    gap=$(python3 -c "print(round(($w1-$w0)-($u1-$u0),1))")
    echo "=== END $name try=$try rc=$rc $(date -u +%FT%TZ) vm_uptime=$u1 wall_minus_uptime=${gap}s" >> $L
    echo "$name try=$try rc=$rc wall0=$w0 wall1=$w1 up0=$u0 up1=$u1 gap=$gap" > $R/$name/sleepcheck.txt
    df -k /System/Volumes/Data | tail -1 >> $L
    pmset -g log | grep -E "^2026-12-07 [0-9:]+ \+0700 (Sleep|Wake|DarkWake) " | cut -c1-120 > $D/r7n-pmset-$name-$try.txt
    slept=$(python3 -c "print(1 if $gap>5 else 0)")
    if [ "$slept" = 1 ]; then echo "SLEPT: discard $name try=$try" >> $L; mv $R/$name $R/$name.discarded-try$try; continue; fi
    if [ $rc -ne 0 ]; then echo "FAILED rc=$rc $name" >> $L; fi
    break
  done; }
step c-h2 sweep --protocol tdd16 --tls both --protos h2 --rates 4000 --sweep-conns 50 --streams 10
step d-routes sweep --protocol tdd16 --tls off --sweep-routes 10,100,1000 --rates 4000 --sweep-conns 200
step e-conns1000 sweep --protocol tdd16 --tls off --rates 4000 --sweep-conns 1000
for i in 1 2 3; do step f-100k-run$i conns --levels 100000 --rate 5000 --hold 60; done
echo ALLDONE >> $L
