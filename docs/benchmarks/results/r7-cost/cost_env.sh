#!/usr/bin/env bash
# Lane C private copy of the scale environment (container names ferrum-c-*, so it never collides with
# the shared tests/linux/run.sh scale environment). Usage: cost_env.sh up <binary-name-in-ferrum-c-bin> | down | sync
# Same topology as run.sh scale up: lg cpus 0,1, gw cpus 2,3, nginx cpus 4,5, nofile 1048576, bridge network.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../../../.." && pwd)"
GW=ferrum-c-gw; LG=ferrum-c-lg; UP=ferrum-c-up; NET=ferrum-c-net; IMG=ferrum-c-scale:local; VOL=ferrum-c-bin
SCALE_COPY="${SCALE_COPY:-$ROOT/target/r7-cost-scale}"   # private copy of tests/scale with container names rewritten
sync_copy() {
  rm -rf "$SCALE_COPY"; mkdir -p "$SCALE_COPY"
  (cd "$ROOT/tests/scale" && COPYFILE_DISABLE=1 tar -c --exclude=__pycache__ --exclude=results --exclude=k8s --exclude=mem .) | tar -x -C "$SCALE_COPY"
  sed -i '' 's/ferrum-scale-gw/ferrum-c-gw/; s/ferrum-scale-lg/ferrum-c-lg/; s/ferrum-scale-up/ferrum-c-up/; s/ferrum-scale-net/ferrum-c-net/' "$SCALE_COPY/scale.py"
  for c in $GW $LG; do
    docker inspect $c >/dev/null 2>&1 || continue
    (cd "$SCALE_COPY" && COPYFILE_DISABLE=1 tar -c --exclude=__pycache__ .) | docker exec -i $c sh -c 'mkdir -p /scale && tar -x -C /scale 2>/dev/null'
  done
}
case "${1:-}" in
  up)
    nofile=1048576
    docker rm -f $GW $LG $UP >/dev/null 2>&1 || true
    docker network create $NET >/dev/null 2>&1 || true
    common=(--platform linux/arm64 --ulimit "nofile=$nofile:$nofile" --sysctl "net.ipv4.ip_local_port_range=1024 65535" --sysctl net.core.somaxconn=65535)
    docker run -d --name $GW --network $NET "${common[@]}" --cpuset-cpus 2,3 --memory 4g -v $VOL:/opt/ferrum:ro "$IMG" sleep infinity >/dev/null
    docker run -d --name $LG --network $NET "${common[@]}" --cpuset-cpus 0,1 --memory 6g --label scale.lg_netns=bridge "$IMG" sleep infinity >/dev/null
    docker create --name $UP --network $NET --platform linux/arm64 --ulimit "nofile=$nofile:$nofile" --cpuset-cpus 4,5 --memory 1g nginx:1.27-alpine nginx -c /etc/nginx/ferrum-scale.conf -g 'daemon off;' >/dev/null
    python3 "$ROOT/tests/scale/common.py" nginx-conf 2 > "$SCALE_COPY.nginx.conf" 2>/dev/null || { mkdir -p "$(dirname "$SCALE_COPY")"; python3 "$ROOT/tests/scale/common.py" nginx-conf 2 > "$SCALE_COPY.nginx.conf"; }
    docker cp "$SCALE_COPY.nginx.conf" $UP:/etc/nginx/ferrum-scale.conf
    docker start $UP >/dev/null
    sync_copy
    echo up ;;
  sync) sync_copy ;;
  down) docker rm -f $GW $LG $UP >/dev/null 2>&1 || true; docker network rm $NET >/dev/null 2>&1 || true ;;
  *) echo "usage: cost_env.sh up|sync|down" >&2; exit 2 ;;
esac
