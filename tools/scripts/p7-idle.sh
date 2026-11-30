#!/usr/bin/env bash
# Measure one running daemon's idle cost for P7 (docs/proposals/forge/core-platform/rust-workspace.md,
# "Idle cost per component, on both hosts").
#
#   p7-idle.sh [--role authority|catalogue] [--socket PATH] PID MINUTES
#
# Once a minute it reads the process's resident memory, its open file descriptors, its
# threads and how often its threads were woken; CPU is read over 120-second windows. On Linux
# the memory is VmRSS, RssAnon and RssFile from /proc/PID/status, CPU is utime and stime
# from /proc/PID/stat, and the wakeups are every thread's context switches; on the Mac the
# memory is ps's rss and footprint's physical footprint, CPU is ps's cumulative time, and
# the wakeups are top's idle wakeups. With --socket it also reads the daemon View's load
# row at the end. It prints each sample, then appends one scorecard line per measure to
# SOMEWHERE_SCORECARD under the run kind idle, stamped with SOMEWHERE_SCORECARD_COMMIT:
# p7.<role>.idle_rss_mib (the last sample), idle_cpu_percent (the mean of the windows after
# the first ten minutes, or of every window in a shorter run), idle_fds, idle_threads and
# idle_wakeups_per_minute. The role is authority unless named.
set -euo pipefail

role=authority
socket=""
while [[ $# -gt 0 ]]; do
	case "$1" in
	--role)
		role="$2"
		shift 2
		;;
	--socket)
		socket="$2"
		shift 2
		;;
	-*)
		echo "p7-idle.sh: unknown flag $1" >&2
		exit 2
		;;
	*) break ;;
	esac
done
if [[ $# -ne 2 || ! "$1" =~ ^[0-9]+$ || ! "$2" =~ ^[0-9]+$ ]]; then
	echo "usage: p7-idle.sh [--role authority|catalogue] [--socket PATH] PID MINUTES" >&2
	exit 2
fi
case "${role}" in
authority | catalogue) ;;
*)
	echo "p7-idle.sh: the role is authority or catalogue, not ${role}" >&2
	exit 2
	;;
esac
pid="$1"
minutes="$2"
os="$(uname -s)"

alive() { kill -0 "${pid}" 2>/dev/null; }

# cpu_seconds prints the process's CPU time so far, in seconds with three decimals.
cpu_seconds() {
	if [[ "${os}" == Linux ]]; then
		local ticks stat
		ticks="$(getconf CLK_TCK)"
		stat="$(cat "/proc/${pid}/stat")"
		# The fields after the command's closing parenthesis: utime is the 12th, stime the 13th.
		awk -v ticks="${ticks}" '{ printf "%.3f\n", ($12 + $13) / ticks }' <<<"${stat##*) }"
	else
		# [[dd-]hh:]mm:ss.cc
		ps -o time= -p "${pid}" | awk '{
			n = split($1, a, /[-:]/); s = 0
			if (n == 4) s = a[1] * 86400 + a[2] * 3600 + a[3] * 60 + a[4]
			else if (n == 3) s = a[1] * 3600 + a[2] * 60 + a[3]
			else s = a[1] * 60 + a[2]
			printf "%.3f\n", s }'
	fi
}

# memory prints rss_kib, anon_kib, file_kib (Linux) or rss_kib, footprint_kib, 0 (Mac).
memory() {
	if [[ "${os}" == Linux ]]; then
		awk '/^VmRSS:/ { r = $2 } /^RssAnon:/ { a = $2 } /^RssFile:/ { f = $2 } END { print r, a, f }' "/proc/${pid}/status"
	else
		local rss footprint
		rss="$(ps -o rss= -p "${pid}" | tr -d ' ')"
		# footprint prints "phys_footprint: 12 MB" style lines; take the first as KiB.
		footprint="$(footprint "${pid}" 2>/dev/null | awk '/phys_footprint:/ {
			v = $2; u = $3
			if (u == "KB") k = v; else if (u == "MB") k = v * 1024; else if (u == "GB") k = v * 1048576; else k = v / 1024
			printf "%d\n", k; exit }')"
		echo "${rss}" "${footprint:-0}" 0
	fi
}

fds() {
	if [[ "${os}" == Linux ]]; then
		find "/proc/${pid}/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' '
	else
		# lsof's first line is its header.
		lsof -n -P -p "${pid}" 2>/dev/null | awk 'NR > 1 && $4 ~ /^[0-9]+/ { n++ } END { print n + 0 }'
	fi
}

threads() {
	if [[ "${os}" == Linux ]]; then
		awk '/^Threads:/ { print $2 }' "/proc/${pid}/status"
	else
		ps -M -p "${pid}" | awk 'NR > 1 { n++ } END { print n + 0 }'
	fi
}

# wakeups prints how many times the process's threads have been woken so far: every
# thread's voluntary and involuntary context switches on Linux, top's idle wakeups on the
# Mac.
wakeups() {
	if [[ "${os}" == Linux ]]; then
		cat /proc/"${pid}"/task/*/status 2>/dev/null |
			awk '/^(voluntary|nonvoluntary)_ctxt_switches:/ { n += $2 } END { print n + 0 }'
	else
		top -l 1 -pid "${pid}" -stats pid,idlew | awk -v pid="${pid}" '$1 == pid { print $2 + 0; exit }'
	fi
}

alive || {
	echo "p7-idle.sh: no process ${pid}" >&2
	exit 1
}
echo "P7 idle | role ${role} | pid ${pid} | ${minutes} minutes on $(hostname) (${os}) | load $(uptime | sed 's/.*load averages*: //')"
started="$(date +%s)"
cpu_start="$(cpu_seconds)"
wake_start="$(wakeups)"
window_at="${started}"
window_cpu="${cpu_start}"
windows=()
late_windows=()
rss_min=""
rss_max=0
for ((minute = 1; minute <= minutes; minute++)); do
	sleep 60
	alive || {
		echo "p7-idle.sh: process ${pid} ended at minute ${minute}" >&2
		exit 1
	}
	read -r rss second third <<<"$(memory)"
	now="$(date +%s)"
	if ((now - window_at >= 120)); then
		cpu="$(cpu_seconds)"
		percent="$(awk -v c="${cpu}" -v p="${window_cpu}" -v s="$((now - window_at))" 'BEGIN { printf "%.3f", (c - p) * 100 / s }')"
		windows+=("${percent}")
		if ((window_at - started >= 600)); then
			late_windows+=("${percent}")
		fi
		window_at="${now}"
		window_cpu="${cpu}"
	fi
	if [[ -z "${rss_min}" || "${rss}" -lt "${rss_min}" ]]; then rss_min="${rss}"; fi
	if ((rss > rss_max)); then rss_max="${rss}"; fi
	echo "P7 idle | minute ${minute} | rss ${rss} KiB | $([[ "${os}" == Linux ]] && echo "anon ${second} KiB file ${third} KiB" || echo "footprint ${second} KiB") | fds $(fds) | threads $(threads) | load $(uptime | sed 's/.*load averages*: //')"
done
ended="$(date +%s)"
cpu_end="$(cpu_seconds)"
wake_end="$(wakeups)"
fd_count="$(fds)"
thread_count="$(threads)"
read -r rss second third <<<"$(memory)"
if ((${#late_windows[@]} == 0)); then late_windows=("${windows[@]}"); fi
cpu_mean="$(printf '%s\n' "${late_windows[@]}" | awk '{ s += $1; n++ } END { printf "%.3f", n ? s / n : 0 }')"
rss_mib="$(awk -v k="${rss}" 'BEGIN { printf "%.1f", k / 1024 }')"
per_minute="$(awk -v w="$((wake_end - wake_start))" -v s="$((ended - started))" 'BEGIN { printf "%.1f", w * 60 / s }')"
echo "P7 idle | CPU windows of 120 s (percent of one CPU) | ${windows[*]}"
echo "P7 idle | whole run | CPU $(awk -v c="${cpu_end}" -v p="${cpu_start}" -v s="$((ended - started))" 'BEGIN { printf "%.3f", (c - p) * 100 / s }')% over $((ended - started)) s; RSS ${rss_min}..${rss_max} KiB"
echo "P7 idle | result | rss ${rss_mib} MiB | cpu ${cpu_mean}% (mean of ${#late_windows[@]} windows) | fds ${fd_count} | threads ${thread_count} | wakeups ${per_minute} a minute"
if [[ -n "${socket}" ]]; then
	daemon="$(curl -s -H 'X-Sw-API: 1' --unix-socket "${socket}" http://forged/v1/daemon)"
	if command -v jq >/dev/null; then
		daemon="$(jq -c '[.rows[] | select(.load) | .load][0]' <<<"${daemon}")"
	fi
	echo "P7 idle | load row | ${daemon}"
fi

if [[ -n "${SOMEWHERE_SCORECARD:-}" ]]; then
	at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	host="$(hostname)"
	commit="${SOMEWHERE_SCORECARD_COMMIT:-}"
	n="$((minutes))"
	line() { # metric value unit stat n
		printf '{"metric":"p7.%s.%s","value":%s,"unit":"%s","stat":"%s","n":%d,"run":"idle","commit":"%s","host":"%s","at":"%s"}\n' \
			"${role}" "$1" "$2" "$3" "$4" "$5" "${commit}" "${host}" "${at}"
	}
	{
		line idle_rss_mib "${rss_mib}" MiB value 1
		line idle_cpu_percent "${cpu_mean}" percent mean "${#late_windows[@]}"
		line idle_fds "${fd_count}" count value 1
		line idle_threads "${thread_count}" count value 1
		line idle_wakeups_per_minute "${per_minute}" count mean "${n}"
	} >>"${SOMEWHERE_SCORECARD}"
fi
