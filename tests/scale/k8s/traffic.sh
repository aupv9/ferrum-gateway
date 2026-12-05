#!/bin/sh
# Runs INSIDE the client pod (busybox sh + curl). usage: traffic.sh <data-plane-clusterIP> ; hosts in /tmp/hosts, one per line.
# ~5 req/s round-robin over the sample hosts; per-minute "epoch ok bad max_ms" in /tmp/traffic.min; each failure in /tmp/traffic.err.
GW=$1; ok=0; bad=0; mx=0; last=$(date +%s); : > /tmp/traffic.err; : > /tmp/traffic.min; rm -f /tmp/stop
while [ ! -e /tmp/stop ]; do
  for h in $(cat /tmp/hosts); do
    out=$(curl -s -o /dev/null -w '%{http_code} %{time_total}' --max-time 3 -H "Host: $h" "http://$GW/" 2>/dev/null)
    c=${out%% *}; t=${out##* }; ms=$(echo "$t" | awk '{printf "%d", $1*1000}')
    [ "${ms:-0}" -gt "$mx" ] && mx=$ms
    if [ "$c" = 200 ]; then ok=$((ok+1)); else bad=$((bad+1)); echo "$(date +%s) $h $c" >> /tmp/traffic.err; fi
    now=$(date +%s)
    if [ $((now-last)) -ge 60 ]; then echo "$now $ok $bad $mx" >> /tmp/traffic.min; ok=0; bad=0; mx=0; last=$now; fi
    sleep 0.2
  done
done
