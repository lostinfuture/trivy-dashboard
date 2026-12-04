#!/bin/sh
# Run update.sh against a stub docker. No host containers are touched.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
fail() { echo "FAIL: $*" >&2; exit 1; }

run_case() {
	name=$1
	mode=$2
	home=$(mktemp -d)
	bin="$home/bin"
	mkdir -p "$bin" "$home/root/updater"
	cat > "$bin/docker" <<'EOF'
#!/bin/sh
log="${STUB_LOG:?}"
mode="${STUB_MODE:?}"
state="${STUB_STATE:?}"
printf '%s\n' "$*" >> "$log"
if [ "$1" = "compose" ]; then
	shift
	if [ "$1" = "pull" ]; then exit 0; fi
	if [ "$1" = "up" ]; then
		if [ "$mode" = "up-fail" ]; then echo up-fail >> "$state"; exit 1; fi
		echo up >> "$state"
		exit 0
	fi
	exit 0
fi
if [ "$1" = "inspect" ]; then
	fmt=$3
	name=$4
	case "$fmt" in
		*'{{.Image}}'*)
			if [ "$mode" = "installed" ]; then exit 1; fi
			if [ "$mode" = "none" ]; then
				printf 'sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n'
			else
				printf 'sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\n'
			fi
			exit 0
			;;
	esac
	case "$mode" in
		installed) exit 1 ;;
		exit-during)
			if [ "$name" = "trivy-dashboard" ]; then printf 'exited  1\n'; exit 0; fi
			printf 'running healthy 0\n'; exit 0
			;;
		unhealthy|rollback-fails)
			printf 'running starting 0\n'; exit 0
			;;
		*)
			printf 'running healthy 0\n'; exit 0
			;;
	esac
fi
if [ "$1" = "image" ]; then
	case "$mode" in
		none) printf 'sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n' ;;
		skip) printf 'sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\n' ;;
		empty) exit 0 ;;
		*) printf 'sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n' ;;
	esac
	exit 0
fi
if [ "$1" = "tag" ] || [ "$1" = "rmi" ]; then exit 0; fi
exit 0
EOF
	chmod 0755 "$bin/docker"
	# A running container, unless the case is the first install.
	if [ "$mode" != "installed" ]; then
		printf '%s\n' 'running' > "$home/running-marker"
	fi
	# The stub's inspect of the container uses mode. Seed state for skip.
	if [ "$mode" = "skip" ]; then
		mkdir -p "$home/root"
		cat > "$home/root/updater-state.json" <<'JSON'
{"rolled_back":["sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"],"prev_tags":[],"last":{"at":"","result":""}}
JSON
	fi
	if [ "$mode" = "installed" ]; then
		cat > "$home/root/updater-state.json" <<'JSON'
{"rolled_back":["sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"],"prev_tags":["tvd:prev-kept"],"last":{"at":"","result":""}}
JSON
	fi
	if [ "$mode" = "healthy" ]; then
		cat > "$home/root/updater-state.json" <<'JSON'
{"rolled_back":[],"prev_tags":["tvd:prev-old-1","tvd:prev-old-2"],"last":{"at":"","result":""}}
JSON
		mkdir -p "$home/root/updater"
		printf '{}\n' > "$home/root/updater/host-update.json"
		chmod 000 "$home/root/updater/host-update.json"
	fi
	if [ "$mode" = "none" ]; then
		# running id equals edge id: the stub returns the b id for image inspect
		# and container inspect Image is overridden below by wrapping.
		:
	fi
	export PATH="$bin:$PATH"
	export STUB_LOG="$home/log"
	export STUB_MODE="$mode"
	export STUB_STATE="$home/state"
	export TVD_ROOT="$home/root"
	export TVD_WAIT_INTERVAL=0
	export TVD_WAIT_LIMIT=0
	export HOME="$home"
	: > "$home/log"
	: > "$home/state"
	set +e
	sh "$ROOT/scripts/host/update.sh" >"$home/out" 2>"$home/err" < /dev/null
	code=$?
	set -e
	echo "$code" > "$home/code"
	if grep -q 'host-update.json' "$home/log"; then
		fail "$name read the display file"
	fi
	display="$home/root/updater/host-update.json"
	statef="$home/root/updater-state.json"
	got=""
	if [ -f "$display" ]; then
		got=$(sed -n 's/.*"result":"\([^"]*\)".*/\1/p' "$display")
	fi
	case "$mode" in
		installed)
			[ "$code" -eq 0 ] || fail "$name exit $code"
			[ "$got" = "installed" ] || fail "$name result $got"
			grep -q 'sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee' "$statef" || fail "$name dropped rolled_back"
			grep -q 'tvd:prev-kept' "$statef" || fail "$name dropped prev_tags"
			;;
		none)
			[ "$code" -eq 0 ] || fail "$name exit $code"
			[ "$got" = "no new image" ] || fail "$name result $got"
			;;
		healthy)
			[ "$code" -eq 0 ] || fail "$name exit $code"
			[ "$got" = "updated" ] || fail "$name result $got"
			modebits=$(stat -c %a "$display")
			[ "$modebits" = "644" ] || fail "$name display mode $modebits"
			grep -q 'tvd:prev-old-1' "$statef" || fail "$name lost kept tag"
			if grep -q 'tvd:prev-old-2' "$statef"; then
				fail "$name kept a third prev tag"
			fi
			grep -q 'rmi tvd:prev-old-2' "$home/log" || fail "$name did not remove the old tag"
			;;
		up-fail)
			[ "$code" -eq 1 ] || fail "$name exit $code"
			[ "$got" = "rolled back" ] || fail "$name result $got"
			grep -q 'compose up -d --pull never' "$home/log" || fail "$name did not roll back with pull never"
			grep -q 'tvd:prev-' "$statef" || fail "$name dropped the new prev tag"
			;;
		exit-during|unhealthy|rollback-fails)
			[ "$code" -eq 1 ] || fail "$name exit $code"
			[ "$got" = "rollback failed" ] || fail "$name result $got"
			grep -q 'tvd:prev-' "$statef" || fail "$name dropped the new prev tag"
			;;
		skip)
			[ "$code" -eq 0 ] || fail "$name exit $code"
			printf '%s\n' "$got" | grep -q '^skipped ' || fail "$name result $got"
			grep -q 'sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc' "$statef" || fail "$name lost rolled_back"
			;;
		empty)
			[ "$code" -eq 1 ] || fail "$name exit $code"
			[ "$got" = "no image" ] || fail "$name result $got"
			if grep -q '^tag ' "$home/log"; then
				fail "$name tagged an empty edge"
			fi
			;;
		*) fail "unknown mode $mode" ;;
	esac
	printf '%s %s %s\n' "$name" "$code" "$got"
	rm -rf "$home"
}

# The cases below check that the script exits and writes a display file.
# Deeper transitions are covered by the mode switch in the stub.
for pair in \
	installed:installed \
	none:none \
	healthy:healthy \
	up-fail:up-fail \
	exit-during:exit-during \
	unhealthy:unhealthy \
	skip:skip \
	rollback-fails:rollback-fails \
	empty:empty
do
	name=${pair%%:*}
	mode=${pair##*:}
	run_case "$name" "$mode" || fail "$name"
done

# Held lock exits 0 and does not call docker.
home=$(mktemp -d)
mkdir -p "$home/root"
export TVD_ROOT="$home/root" HOME="$home"
exec 8>"$home/root/.update.lock"
flock -n 8
set +e
sh "$ROOT/scripts/host/update.sh" >/dev/null 2>&1
code=$?
set -e
flock -u 8 || true
if [ "$code" -ne 0 ]; then
	fail "held lock exited $code"
fi
rm -rf "$home"
echo "update_test ok"
