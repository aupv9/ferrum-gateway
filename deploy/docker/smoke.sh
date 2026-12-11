#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
image=${1:-ferrum-gateway:local}
echo_image=python:3.14-slim-trixie@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604
scratch_dir=$(mktemp -d "$root/deploy/docker/.smoke.XXXXXXXXXX")
network="ferrum-docker-${scratch_dir##*.}"
echo_container="$network-echo"
gateway_container="$network-gateway"

cleanup() {
    local status=$?
    if ((status != 0)); then
        if docker inspect --format '{{json .State.Health}}' "$gateway_container" 2>/dev/null; then
            docker logs "$gateway_container" >&2 || true
        fi
        if docker inspect "$echo_container" >/dev/null 2>&1; then
            docker logs "$echo_container" >&2 || true
        fi
    fi
    docker rm -f "$gateway_container" "$echo_container" >/dev/null 2>&1 || true
    docker network rm "$network" >/dev/null 2>&1 || true
    rm -r -- "$scratch_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker network create --internal "$network" >/dev/null
docker run -d --name "$echo_container" --network "$network" \
    --user 65532:65532 --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    --mount "type=bind,src=$root/tests/integration/pingora_smoke.py,dst=/fixture/pingora_smoke.py,readonly" \
    --workdir /fixture "$echo_image" python3 -B -c '
from http.server import ThreadingHTTPServer
from pingora_smoke import Echo

with ThreadingHTTPServer(("0.0.0.0", 9000), Echo) as server:
    server.serve_forever()
' >/dev/null

echo_ip=$(docker inspect --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$echo_container")
if [[ -z $echo_ip ]]; then
    echo "Docker did not assign an IPv4 address to the echo container." >&2
    exit 1
fi
config="$scratch_dir/ferrum.yaml"
sed "s/127\.0\.0\.1:9000/$echo_ip:9000/" "$root/config/examples/docker-http.yaml" > "$config"
chmod 0644 "$config"
config_mount="type=bind,src=$config,dst=/etc/ferrum/ferrum.yaml,readonly"

docker run --rm --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    --mount "$config_mount" "$image" check /etc/ferrum/ferrum.yaml
echo "PASS container config check"

docker run -d --name "$gateway_container" --network "$network" \
    --read-only --cap-drop=ALL --security-opt=no-new-privileges \
    --mount "$config_mount" "$image" >/dev/null

for ((attempt = 0; attempt < 30; attempt++)); do
    state=$(docker inspect --format '{{.State.Status}} {{.State.Health.Status}}' "$gateway_container")
    if [[ $state == 'running healthy' ]]; then
        break
    fi
    if [[ $state != running* ]]; then
        echo "Ferrum exited during startup ($state)." >&2
        exit 1
    fi
    sleep 1
done
if [[ $state != 'running healthy' ]]; then
    echo "Ferrum readiness probe did not pass within 30 seconds." >&2
    exit 1
fi
test "$(docker exec "$gateway_container" id -u)" = 65532
echo "PASS non-root gateway and Docker readiness probe"

docker exec "$gateway_container" curl -q --fail --silent --show-error --noproxy '*' --max-time 5 \
    --data-binary 'ferrum-docker-smoke' 'http://127.0.0.1:8080/echo/%61%20b?item=one&item=two' \
    | docker exec -i "$echo_container" python3 -c '
import json
import sys

reply = json.load(sys.stdin)
assert reply["method"] == "POST", reply
# The gateway forwards the canonical path: %61 is "a", %20 stays encoded.
assert reply["target"] == "/echo/a%20b?item=one&item=two", reply
assert bytes.fromhex(reply["body"]) == b"ferrum-docker-smoke", reply
assert reply["protocol"] == "HTTP/1.1", reply
'
echo "PASS HTTP/1.1 POST, encoded path, repeated query and body through gateway"
