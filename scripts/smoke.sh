#!/bin/sh
# Smoke tvd:dev on this Docker host without touching the live trivy-dashboard stack.
# Containers, networks, and volumes use a private project name and are removed on exit.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"
if ! docker image inspect tvd:dev >/dev/null 2>&1; then
	echo "tvd:dev is not loaded" >&2
	exit 1
fi
command -v curl >/dev/null 2>&1 || { echo "curl is required" >&2; exit 1; }

NAME=tvd-smoke-$$
PORT=${TVD_SMOKE_PORT:-19093}
PPROXY=${TVD_SMOKE_PROXY_PORT:-12375}
SMOKE_UID=${TVD_UID:-$(id -u)}
SMOKE_GID=${TVD_GID:-$(id -g)}
DOCKER_GID=${DOCKER_GID:-$(stat -c %g /var/run/docker.sock)}
BASE=$(mktemp -d)
DASH="${NAME}-dashboard"
PROXY="${NAME}-proxy"

cleanup() {
	docker compose -p "$NAME" -f "$BASE/compose.yml" down --remove-orphans >/dev/null 2>&1 || true
	rm -rf "$BASE"
}
trap cleanup EXIT

fail() { echo "smoke: $*" >&2; exit 1; }

docker run --rm tvd:dev version

mkdir -p "$BASE/data" "$BASE/cache" "$BASE/updater"
cat > "$BASE/compose.yml" <<EOF
services:
  dashboard:
    image: tvd:dev
    container_name: ${DASH}
    user: "${SMOKE_UID}:${SMOKE_GID}"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    stop_grace_period: 20s
    ports: ["127.0.0.1:${PORT}:9093"]
    tmpfs:
      - /run:uid=${SMOKE_UID},gid=${SMOKE_GID},mode=0700
      - /tmp
    environment:
      TZ: UTC
      TVD_HOST_LABEL: 127.0.0.1
      TVD_SCAN_AT: "05:15"
      TVD_DOCKER_HOST: tcp://proxy:2375
    volumes:
      - ${BASE}/data:/data:Z
      - ${BASE}/cache:/cache:Z
      - ${BASE}/updater:/updater:ro,z
    networks: [lan, dock]
    depends_on:
      proxy:
        condition: service_healthy
    mem_limit: 1536m
  proxy:
    image: tvd:dev
    container_name: ${PROXY}
    command: ["proxy"]
    user: "65532:65532"
    group_add: ["${DOCKER_GID}"]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true", "label:disable"]
    ports: ["127.0.0.1:${PPROXY}:2375"]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks: [dock]
    healthcheck:
      test: ["CMD", "/usr/bin/tvd", "proxy-healthcheck"]
      interval: 5s
      timeout: 5s
      retries: 12
networks:
  lan: {}
  dock: {}
EOF

docker compose -p "$NAME" -f "$BASE/compose.yml" up -d

i=0
while [ "$i" -lt 30 ]; do
	if curl -fsS "http://127.0.0.1:${PPROXY}/_ping" | grep -q OK; then
		break
	fi
	i=$((i + 1))
	sleep 1
done
curl -fsS "http://127.0.0.1:${PPROXY}/_ping" | grep -q OK || fail "proxy ping"

code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PPROXY}/info")
[ "$code" = "403" ] || fail "info returned $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${PPROXY}/_ping")
[ "$code" = "403" ] || fail "POST returned $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PPROXY}/images/get?names=repo%2Fname:tag")
[ "$code" != "403" ] || fail "encoded query name was denied"

i=0
while [ "$i" -lt 30 ]; do
	code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT}/")
	if [ "$code" = "200" ]; then
		break
	fi
	i=$((i + 1))
	sleep 1
done
[ "$code" = "200" ] || fail "dashboard returned $code"
body=$(curl -fsS "http://127.0.0.1:${PORT}/")
printf '%s\n' "$body" | grep -q 'class="shell"' || fail "page has no shell"
# A boot gate is HTTP 200 and has no progress poller. Accept it only as the gate.
if ! printf '%s\n' "$body" | grep -q 'id="progress-text"'; then
	printf '%s\n' "$body" | grep -q 'Downloading the vulnerability database' || fail "page is neither the dashboard nor the boot gate"
fi
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:${PORT}/scan")
[ "$code" = "403" ] || fail "POST without a token returned $code"
curl -fsS "http://127.0.0.1:${PORT}/progress" | grep -q '"busy"' || fail "progress payload"
docker exec "$DASH" /usr/bin/tvd scan-now | grep -q 'position=' || fail "scan-now"
curl -fsS "http://127.0.0.1:${PORT}/llms.txt" | grep -q '/api/v1/summary' || fail "llms.txt"
curl -fsS "http://127.0.0.1:${PORT}/api/v1/summary" | grep -q '"schema_version":"v1"' || fail "summary"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{}' "http://127.0.0.1:${PORT}/api/v1/scans")
[ "$code" = "403" ] || fail "scans returned $code"
init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}'
curl -fsS -H 'Content-Type: application/json' -d "$init" "http://127.0.0.1:${PORT}/mcp" | grep -q 'trivy-dashboard' || fail "mcp initialize"
curl -fsS -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' "http://127.0.0.1:${PORT}/mcp" | grep -q 'get_host_summary' || fail "mcp tools"
curl -fsS -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_host_summary","arguments":{}}}' "http://127.0.0.1:${PORT}/mcp" | grep -q 'schema_version' || fail "mcp summary"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT}/mcp")
[ "$code" = "405" ] || fail "GET /mcp returned $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: example.com' -H 'Content-Type: application/json' -d "$init" "http://127.0.0.1:${PORT}/mcp")
[ "$code" = "421" ] || fail "mcp host returned $code"
printf '%s\n' "$init" | docker exec -i "$DASH" /usr/bin/tvd mcp | grep -q 'trivy-dashboard' || fail "stdio mcp"
code=$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: example.com' "http://127.0.0.1:${PORT}/")
[ "$code" = "421" ] || fail "hostname host returned $code"

ro=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$DASH")
[ "$ro" = "true" ] || fail "dashboard rootfs is writable"
ro=$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$PROXY")
[ "$ro" = "true" ] || fail "proxy rootfs is writable"

if [ "${TVD_SMOKE_SCAN:-}" = "1" ]; then
	id=$(docker image inspect -f '{{.Id}}' tvd:dev)
	id=${id#sha256:}
	docker run --rm --network "${NAME}_dock" --read-only --tmpfs /tmp \
		tvd:dev self-test --docker-host tcp://proxy:2375 "$id"
fi

docker stop -t 20 "$DASH" >/dev/null
status=$(docker inspect -f '{{.State.ExitCode}}' "$DASH")
[ "$status" = "0" ] || fail "dashboard exit $status"
echo "smoke ok"
