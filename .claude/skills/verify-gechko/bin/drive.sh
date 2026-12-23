#!/usr/bin/env bash
# Run one client command against the instance and record it as evidence.
# usage: drive.sh RUN_DIR EVIDENCE_DIR LABEL connect|inspect -config NAME [-name HOST]
#        drive.sh RUN_DIR EVIDENCE_DIR LABEL rotate -label NAME   (keyring mode)
# rotate runs the guide's steps: rotate and save the keyring, reload the server (SIGHUP), then publish NAME.b64.
set -uo pipefail

run_dir="${1:?RUN_DIR}"; evidence_dir="${2:?EVIDENCE_DIR}"; label="${3:?LABEL}"; shift 3
out="$evidence_dir/$label.txt"

{
	if [ "$1" = rotate ]; then
		echo "\$ rotator -rotate ${*:2} -keys $run_dir/keys -run $run_dir; kill -HUP server"
		before="$(grep -c '^loaded ' "$run_dir/server.log")"
		stdout="$("$run_dir/bin/rotator" -rotate "${@:2}" -keys "$run_dir/keys" -run "$run_dir" 2>"$evidence_dir/.stderr")"
		code=$?
		if [ "$code" = 0 ]; then
			kill -HUP "$(cat "$run_dir/pid")"
			for _ in $(seq 1 50); do
				[ "$(grep -c '^loaded ' "$run_dir/server.log")" -gt "$before" ] && break
				sleep 0.1
			done
			reloaded="$(grep '^loaded ' "$run_dir/server.log" | tail -1)"
			[ "$(grep -c '^loaded ' "$run_dir/server.log")" -gt "$before" ] || { reloaded="server did not reload"; code=1; }
			stdout="$stdout
server: $reloaded"
		fi
	else
		echo "\$ client $* -dir $run_dir"
		stdout="$("$run_dir/bin/client" "$1" -dir "$run_dir" "${@:2}" 2>"$evidence_dir/.stderr")"
		code=$?
	fi
	echo "--- stdout"; echo "$stdout"
	echo "--- stderr"; cat "$evidence_dir/.stderr"
	echo "--- exit $code"
} > "$out"
rm -f "$evidence_dir/.stderr"

cat "$out"
grep -q '^--- exit 0$' "$out"
