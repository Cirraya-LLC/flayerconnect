#!/bin/sh
# Run one local pair and remove its temporary keys when the demo stops.
set -eu
umask 077
flayer=${FLAYER:-flayer}
manifest=${1:-"$(dirname "$0")/pair.conf"}
work=$(mktemp -d "${TMPDIR:-/tmp}/flayer-quickstart.XXXXXXXX")
entry_pid=
exit_pid=

cleanup() {
    trap '' HUP INT TERM
    for pid in "$entry_pid" "$exit_pid"; do
        if [ -n "$pid" ]; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    wait || true
    rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 0' HUP INT TERM

entry_config="$work/tunnel/entry/flayer.local.conf"
exit_config="$work/tunnel/exit/flayer.local.conf"
"$flayer" pair "$manifest" "$work/tunnel"
"$flayer" check "$exit_config"
"$flayer" check "$entry_config"
"$flayer" run "$exit_config" >"$work/exit.log" 2>&1 &
exit_pid=$!
"$flayer" run "$entry_config" >"$work/entry.log" 2>&1 &
entry_pid=$!

# Fail visibly if a port is occupied or the endpoints cannot reach each other.
attempts=60
until [ -s "$work/entry.log" ] && [ -s "$work/exit.log" ] &&
    grep -q '^path-up id=1 ' "$work/entry.log" && grep -q '^path-up id=1 ' "$work/exit.log"; do
    if [ "$attempts" -eq 0 ] ||
        ! kill -0 "$entry_pid" 2>/dev/null || ! kill -0 "$exit_pid" 2>/dev/null; then
        cat "$work/entry.log" "$work/exit.log" >&2
        echo "Tunnel startup failed. Check the local ports in $manifest." >&2
        exit 1
    fi
    attempts=$((attempts - 1))
    sleep 0.1
done
echo "Tunnel ready. Press Ctrl+C to stop."
# POSIX sh has no portable wait-for-either operation. Stop the other process
# and remove private state if one endpoint disappears after startup.
while kill -0 "$entry_pid" 2>/dev/null && kill -0 "$exit_pid" 2>/dev/null; do
    sleep 1
done
echo "A tunnel endpoint stopped unexpectedly. Shutting down the pair." >&2
exit 1
