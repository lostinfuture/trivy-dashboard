#!/bin/sh
# Build and test on a remote Docker host over SSH.
# Set TVD_HOST (for example user@docker-host) in the environment or in a gitignored .env.remote file.
# This script does not stop, remove, or reconfigure any container outside this project.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
if [ -f "$ROOT/.env.remote" ]; then
	# shellcheck source=/dev/null
	. "$ROOT/.env.remote"
fi

HOST="${TVD_HOST:-}"
DEST="${TVD_DEST:-build/trivy-dashboard}"
DEV_PORT="${TVD_DEV_PORT:-19094}"
DEV_TZ="${TVD_DEV_TZ:-${TZ:-UTC}}"
DEV_HOST_LABEL="${TVD_DEV_HOST_LABEL:-dev preview}"

usage() {
	echo "usage: TVD_HOST=user@host scripts/remote.sh {sync|test|build|version|smoke|up|dev-up|dev-down|clean|install-updater|update-now}" >&2
	exit 2
}

require_host() {
	if [ -z "$HOST" ]; then
		echo "error: set TVD_HOST (e.g. user@docker-host) or put TVD_HOST=... in .env.remote" >&2
		exit 2
	fi
}

sync_tree() {
	require_host
	# shellcheck disable=SC2029
	ssh "$HOST" "mkdir -p ~/$DEST"
	if command -v rsync >/dev/null 2>&1; then
		rsync -az --delete --exclude .git --exclude private --exclude '.env' --exclude '.env.*' --exclude data --exclude cache --exclude updater "$ROOT"/ "$HOST:~/$DEST/"
	else
		# shellcheck disable=SC2029
		ssh "$HOST" "rm -rf ~/$DEST && mkdir -p ~/$DEST"
		# shellcheck disable=SC2029
		tar -C "$ROOT" --exclude .git --exclude private --exclude .env --exclude '.env.*' --exclude data --exclude cache --exclude updater -czf - . | ssh "$HOST" "tar -C ~/$DEST -xzf -"
	fi
}

remote() {
	require_host
	# shellcheck disable=SC2029
	ssh "$HOST" "cd ~/$DEST && $*"
}

[ $# -eq 1 ] || usage
case "$1" in
sync)
	sync_tree
	;;
test)
	sync_tree
	# shellcheck disable=SC2016
	remote 'docker run --rm -v "$PWD":/src:z -w /src -e GOTOOLCHAIN=local -e CGO_ENABLED=0 -e GOCACHE=/tmp/gocache -e GOMODCACHE=/tmp/gomodcache golang:1.27-bookworm sh scripts/unit.sh'
	;;
build)
	sync_tree
	remote 'docker buildx build --load --build-arg SUPERVISOR_VERSION=dev -t tvd:dev .'
	;;
version)
	remote 'docker run --rm tvd:dev version'
	;;
smoke)
	remote 'sh scripts/smoke.sh'
	;;
up)
	sync_tree
	remote 'mkdir -p ~/trivy-dashboard/data ~/trivy-dashboard/cache ~/trivy-dashboard/updater && cp docker-compose.yml ~/trivy-dashboard/docker-compose.yml && cd ~/trivy-dashboard && docker compose pull && docker compose up -d'
	;;
dev-up)
	sync_tree
	remote "mkdir -p ~/trivy-dashboard-dev/data ~/trivy-dashboard-dev/cache ~/trivy-dashboard-dev/updater && cp docker-compose.dev.yml ~/trivy-dashboard-dev/docker-compose.yml && cd ~/trivy-dashboard-dev && DOCKER_GID=\"\$(stat -c %g /var/run/docker.sock)\" TVD_UID=\"\$(id -u)\" TVD_GID=\"\$(id -g)\" TZ='${DEV_TZ}' TVD_HOST_LABEL='${DEV_HOST_LABEL}' TVD_DEV_PORT='${DEV_PORT}' docker compose -p trivy-dashboard-dev up -d"
	;;
dev-down)
	require_host
	# shellcheck disable=SC2029
	ssh "$HOST" 'if [ -f ~/trivy-dashboard-dev/docker-compose.yml ]; then cd ~/trivy-dashboard-dev && docker compose -p trivy-dashboard-dev down; fi'
	;;
clean)
	require_host
	# shellcheck disable=SC2029
	ssh "$HOST" "rm -rf ~/$DEST"
	;;
install-updater)
	sync_tree
	# shellcheck disable=SC2016
	remote 'mkdir -p ~/trivy-dashboard/updater ~/.config/systemd/user && cp scripts/host/update.sh ~/trivy-dashboard/update.sh && chmod 0755 ~/trivy-dashboard/update.sh && cp scripts/host/trivy-dashboard-update.service scripts/host/trivy-dashboard-update.timer ~/.config/systemd/user/ && systemctl --user daemon-reload && systemctl --user enable --now trivy-dashboard-update.timer && linger=$(loginctl show-user "$USER" -p Linger --value 2>/dev/null || true) && echo "Linger=${linger:-unknown}" && if [ "$linger" = "no" ]; then echo "Run once on the host: loginctl enable-linger $USER"; fi'
	;;
update-now)
	require_host
	ssh "$HOST" 'systemctl --user start trivy-dashboard-update.service'
	;;
*)
	usage
	;;
esac
