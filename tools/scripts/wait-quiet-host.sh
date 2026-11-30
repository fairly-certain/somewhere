#!/usr/bin/env bash
# Wait until this Linux host is quiet enough to measure latencies on, or a limit passes.
#
#   wait-quiet-host.sh [MAX_LOAD] [MAX_WAIT_SECONDS]
#
# The quick P7 measurements judge a latency against a limit taken on a quiet host. The
# self-hosted runner is also a workstation: agents, browsers and the Firecracker runtime load
# it, and on 12 November 2026 a load of 14 failed four lines. This waits for the one-minute load average
# to fall below MAX_LOAD (5 unless given), looking every ten seconds for up to
# MAX_WAIT_SECONDS (1200 unless given). It never fails: when the host stays busy it says so
# and the measurements run anyway, so a busy host shows as a failed limit, not a hidden one.
set -euo pipefail

max_load="${1:-5}"
max_wait="${2:-1200}"
waited=0
while :; do
	load="$(cut -d' ' -f1 /proc/loadavg)"
	if awk -v l="$load" -v m="$max_load" 'BEGIN { exit !(l < m) }'; then
		echo "wait-quiet-host: load $load is below $max_load after ${waited}s"
		exit 0
	fi
	if [[ "$waited" -ge "$max_wait" ]]; then
		echo "wait-quiet-host: load $load is still at or above $max_load after ${waited}s; measuring anyway" >&2
		exit 0
	fi
	sleep 10
	waited=$((waited + 10))
done
