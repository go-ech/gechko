#!/usr/bin/env bash
# Read-only check: is the instance in RUN_DIR worth driving?
set -uo pipefail

run_dir="${1:?usage: doctor.sh RUN_DIR}"
skill="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$skill/../../.." && pwd)"
ok=1

pid="$(cat "$run_dir/pid" 2>/dev/null)" || { echo "FAIL no pid file"; exit 1; }
addr="$(cat "$run_dir/addr" 2>/dev/null)" || { echo "FAIL no addr file"; ok=0; }

if kill -0 "$pid" 2>/dev/null && ps -p "$pid" -o command= | grep -q "$run_dir/bin/server"; then
	echo "ok   process $pid is this run's server"
else
	echo "FAIL process $pid is not running this run's server"; ok=0
fi

port="${addr##*:}"
if lsof -a -p "$pid" -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
	echo "ok   $addr is owned by $pid"
else
	echo "FAIL $addr is not owned by $pid"; ok=0
fi

mode="$(cat "$run_dir/mode" 2>/dev/null || echo baseline)"
files="ca.pem current.b64 retired.b64 removed.b64"
if [ "$mode" = keyring ]; then
	files="ca.pem current.b64 upcoming.b64 keys/previous.pem keys/current.pem keys/next.pem keys/state.json"
	if grep -q '^loaded ' "$run_dir/server.log" && ! grep -q 'load:' "$run_dir/server.log"; then
		echo "ok   server loaded the key files: $(grep '^loaded ' "$run_dir/server.log" | tail -1)"
	else
		echo "FAIL server did not load the key files (see server.log)"; ok=0
	fi
fi

for f in $files; do
	[ -s "$run_dir/$f" ] && echo "ok   $f" || { echo "FAIL missing $f"; ok=0; }
done

now_rev="$(git -C "$repo" rev-parse HEAD)"
now_dirty="$(git -C "$repo" status --porcelain -- . ':!.claude' | shasum | cut -c1-12)"
if [ "$now_rev" = "$(cat "$run_dir/rev")" ] && [ "$now_dirty" = "$(cat "$run_dir/dirty")" ]; then
	echo "ok   built from the current checkout ($now_rev)"
else
	echo "FAIL the checkout changed since launch: relaunch"; ok=0
fi

[ "$ok" = 1 ] && echo "HEALTHY" || { echo "UNHEALTHY"; exit 1; }
