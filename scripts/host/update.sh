#!/bin/sh
# Deploy the published image and roll back when the containers do not become healthy.
# POSIX sh. Control state stays on the host. The display file is never read back.
set -eu

ROOT="${TVD_ROOT:-$HOME/trivy-dashboard}"
cd "$ROOT"
IMAGE="${TVD_IMAGE:-ghcr.io/lostinfuture/trivy-dashboard:edge}"
STATE="$ROOT/updater-state.json"
DISPLAY="$ROOT/updater/host-update.json"
LOCK="$ROOT/.update.lock"
INTERVAL="${TVD_WAIT_INTERVAL:-5}"
LIMIT="${TVD_WAIT_LIMIT:-600}"

mkdir -p "$ROOT/updater"
exec 9>"$LOCK"
if ! flock -n 9; then
	exit 0
fi

if [ ! -f "$STATE" ]; then
	printf '%s\n' '{"rolled_back":[],"prev_tags":[],"last":{"at":"","result":""}}' > "$STATE"
fi

now_stamp() { date -u +%Y-%m-%dT%H:%M:%SZ; }
tag_stamp() { date -u +%Y%m%dT%H%M%S; }

json_escape() {
	printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

dedupe_lines() {
	printf '%s\n' "$1" | awk 'NF && !seen[$0]++'
}

write_display() {
	result=$1
	from=$2
	to=$3
	tmp=$(mktemp "$ROOT/updater/.tmp.XXXXXX")
	printf '{"at":"%s","result":"%s","from":"%s","to":"%s"}\n' "$(now_stamp)" "$(json_escape "$result")" "$(json_escape "$from")" "$(json_escape "$to")" > "$tmp"
	chmod 0644 "$tmp"
	mv -f "$tmp" "$DISPLAY"
}

write_state() {
	rolled=$(dedupe_lines "$1")
	prevs=$(dedupe_lines "$2")
	result=$3
	from=$4
	to=$5
	tmp=$(mktemp "$ROOT/.state.XXXXXX")
	{
		printf '%s\n' '{'
		printf '%s\n' '  "rolled_back": ['
		printf '%s\n' "$rolled" | awk 'NF{printf "    \"%s\",\n", $0}' | sed '$s/,$//'
		printf '%s\n' '  ],'
		printf '%s\n' '  "prev_tags": ['
		printf '%s\n' "$prevs" | awk 'NF{printf "    \"%s\",\n", $0}' | sed '$s/,$//'
		printf '%s\n' '  ],'
		printf '  "last": {"at":"%s","result":"%s","from":"%s","to":"%s"}\n' "$(now_stamp)" "$(json_escape "$result")" "$(json_escape "$from")" "$(json_escape "$to")"
		printf '%s\n' '}'
	} > "$tmp"
	mv -f "$tmp" "$STATE"
	write_display "$result" "$from" "$to"
}

array_of() {
	key=$1
	awk -v key="$key" '
		BEGIN { RS = "" }
		{
			s = $0
			needle = "\"" key "\""
			p = index(s, needle)
			if (p == 0) exit
			s = substr(s, p)
			sub(/^[^[]*\[/, "", s)
			sub(/\].*/, "", s)
			n = split(s, a, ",")
			for (i = 1; i <= n; i++) {
				gsub(/[" \n\t]/, "", a[i])
				if (a[i] != "") print a[i]
			}
		}
	' "$STATE"
}

has_rolled() {
	array_of rolled_back | grep -F -x "$1" >/dev/null 2>&1
}

running_id() {
	docker inspect -f '{{.Image}}' trivy-dashboard 2>/dev/null || true
}

edge_id() {
	docker image inspect -f '{{.Id}}' "$IMAGE" 2>/dev/null || true
}

container_status() {
	docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.RestartCount}}' "$1" 2>/dev/null || echo missing
}

wait_healthy() {
	start=$(date +%s)
	c1=$(container_status trivy-dashboard | awk '{print $3}')
	c2=$(container_status trivy-dashboard-proxy | awk '{print $3}')
	[ -n "$c1" ] || c1=0
	[ -n "$c2" ] || c2=0
	while true; do
		s1=$(container_status trivy-dashboard)
		s2=$(container_status trivy-dashboard-proxy)
		st1=$(printf '%s' "$s1" | awk '{print $1}')
		st2=$(printf '%s' "$s2" | awk '{print $1}')
		h1=$(printf '%s' "$s1" | awk '{print $2}')
		h2=$(printf '%s' "$s2" | awk '{print $2}')
		r1=$(printf '%s' "$s1" | awk '{print $3}')
		r2=$(printf '%s' "$s2" | awk '{print $3}')
		if [ "$st1" = "missing" ] || [ "$st1" = "dead" ] || [ "$st1" = "exited" ] || [ "$st1" = "restarting" ] || [ "$st2" = "missing" ] || [ "$st2" = "dead" ] || [ "$st2" = "exited" ] || [ "$st2" = "restarting" ]; then
			return 1
		fi
		if [ "${r1:-0}" -gt "$c1" ] || [ "${r2:-0}" -gt "$c2" ]; then
			return 1
		fi
		if [ "$h1" = "healthy" ] && [ "$h2" = "healthy" ]; then
			return 0
		fi
		now=$(date +%s)
		if [ $((now - start)) -ge "$LIMIT" ]; then
			return 1
		fi
		sleep "$INTERVAL"
	done
}

rollback() {
	bad=$1
	prev=$2
	running=$3
	kept=$4
	docker tag "$prev" "$IMAGE" || true
	if ! docker compose up -d --pull never; then
		:
	fi
	rolled=$(printf '%s\n%s\n' "$(array_of rolled_back)" "$bad")
	if wait_healthy; then
		write_state "$rolled" "$kept" "rolled back" "$running" "$bad"
	else
		write_state "$rolled" "$kept" "rollback failed" "$running" "$bad"
	fi
	logger -p user.err -- "trivy-dashboard rollback" || true
	exit 1
}

running=$(running_id)
if [ -z "$running" ]; then
	kept_rolled=$(array_of rolled_back)
	kept_prevs=$(array_of prev_tags)
	if ! docker compose up -d; then
		write_state "$kept_rolled" "$kept_prevs" "rollback failed" "" ""
		exit 1
	fi
	write_state "$kept_rolled" "$kept_prevs" "installed" "" "$(edge_id)"
	exit 0
fi

docker compose pull
edge=$(edge_id)
if [ -z "$edge" ]; then
	write_state "$(array_of rolled_back)" "$(array_of prev_tags)" "no image" "$running" ""
	exit 1
fi
if [ "$edge" = "$running" ]; then
	write_state "$(array_of rolled_back)" "$(array_of prev_tags)" "no new image" "$running" "$edge"
	exit 0
fi
if has_rolled "$edge"; then
	docker tag "$running" "$IMAGE"
	write_state "$(array_of rolled_back)" "$(array_of prev_tags)" "skipped $edge, rolled back earlier" "$running" "$edge"
	exit 0
fi

short=$(printf '%s' "$running" | sed 's/^sha256://' | cut -c1-12)
prev="tvd:prev-$(tag_stamp)-$short"
docker tag "$running" "$prev"
prevs=$(printf '%s\n%s\n' "$prev" "$(array_of prev_tags)")
kept=$(printf '%s\n' "$prevs" | awk 'NF' | awk 'NR<=2')
drop=$(printf '%s\n' "$prevs" | awk 'NF' | awk 'NR>2')
printf '%s\n' "$drop" | while read -r old; do
	[ -n "$old" ] || continue
	docker rmi "$old" || true
done

if ! docker compose up -d; then
	rollback "$edge" "$prev" "$running" "$kept"
fi
if ! wait_healthy; then
	rollback "$edge" "$prev" "$running" "$kept"
fi
write_state "$(array_of rolled_back)" "$kept" "updated" "$running" "$edge"
exit 0
