#!/usr/bin/env bash
# The O6 runtime kills, run by the Linux host's owner with sudo while
# make live-firecracker-runtime-kill waits (unit L3). Each case runs exactly one
# privileged command, or for the pause exactly one pair, and nothing else. See
# docs/proposals/forge/core-platform/evidence/firecracker-runtime-kills.md.
set -euo pipefail

runtime_socket="/run/sw-machined/api.sock"
unit_pattern='^forge-vm-([0-9a-f]{32})-([0-9a-f]{32})\.service$'

usage() {
  cat <<'EOF'
Usage: sudo ./cli/scripts/o6-runtime-kills.sh CASE --marker DIR [UNIT]

Cases, in the order the gate asks for them:
  runtime-kill   systemctl kill --signal=SIGKILL sw-machined.service
  runtime-pause  systemctl kill --signal=SIGSTOP sw-machined.service, 30 s, then SIGCONT
  vm-kill UNIT   systemctl kill --signal=SIGKILL UNIT, where UNIT is forge-vm-<machine>-<attempt>.service
                 of a machine the runtime names o6-test-*

--marker DIR is the directory the waiting gate printed. The script writes CASE.started,
CASE.signalled (the pause also writes CASE.stopped) and CASE.done there with the time of
each signal.
EOF
}

say() { printf '%s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)" "$*"; }
fail() { printf 'o6-runtime-kills: %s\n' "$*" >&2; exit 1; }

case_name="${1:-}"
case "$case_name" in
  -h | --help | "") usage; exit 0 ;;
  runtime-kill | runtime-pause | vm-kill) ;;
  *) fail "unknown case '$case_name': runtime-kill, runtime-pause or vm-kill" ;;
esac
shift

marker=""
unit=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --marker) marker="${2:-}"; shift 2 ;;
    *) unit="$1"; shift ;;
  esac
done
[ -n "$marker" ] && [ -d "$marker" ] || fail "--marker must name the directory the gate printed"

mark() {
  say "$2" | tee -a "$marker/$case_name.$1" >/dev/null
  chmod 0644 "$marker/$case_name.$1"
}

# The machine a VM unit runs, and its name as the runtime records it.
machine_name() {
  curl -fsS --unix-socket "$runtime_socket" -H 'X-Sw-Runtime-Protocol: 1' \
    http://sw-machined/v1/observations |
    python3 -I -c 'import json, sys
want = sys.argv[1]
for m in json.load(sys.stdin)["machines"]:
    if m["machine"]["id"] == want and m.get("attempt_id") == sys.argv[2]:
        print(m["machine"]["spec"]["name"])' "$1" "$2"
}

if [ "$case_name" = vm-kill ]; then
  [[ "$unit" =~ $unit_pattern ]] || fail "'$unit' is not a forge-vm-<machine>-<attempt>.service unit"
  name="$(machine_name "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}")"
  case "$name" in
    o6-test-*) ;;
    *) fail "$unit runs '${name:-no machine the runtime names under that attempt}', not an o6-test- machine: refused" ;;
  esac
  systemctl is-active --quiet "$unit" || fail "$unit is not active"
elif [ -n "$unit" ]; then
  fail "$case_name takes no unit"
fi
# The checks above need no privilege, so a wrong unit is refused before sudo matters.
[ "$(id -u)" = 0 ] || fail "run it with sudo: only the owner sends these signals"

# Base construction: no read-only way names a construction in flight, so look for its signs
# and ask.
owner_home="$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6)"
warnings=()
if [ -f "$owner_home/.local/state/somewhere/application-base-refresh/active.json" ]; then
  warnings+=("an application base refresh is retained in $owner_home/.local/state/somewhere/application-base-refresh (active.json): it may be between stages")
fi
if pgrep -af '(somewhere|sw) (machine refresh base|host runtime (build|capture|seal|certify|publish|prepare))' >/dev/null; then
  warnings+=("a somewhere base or builder command runs now: $(pgrep -af '(somewhere|sw) (machine refresh base|host runtime)' | head -3 | tr '\n' ';')")
fi
running="$(systemctl list-units --no-legend --state=active 'forge-vm-*' | awk '{print $1}' | tr '\n' ' ')"

case "$case_name" in
  runtime-kill) what="systemctl kill --signal=SIGKILL sw-machined.service" ;;
  runtime-pause) what="systemctl kill --signal=SIGSTOP sw-machined.service; sleep 30; systemctl kill --signal=SIGCONT sw-machined.service" ;;
  vm-kill) what="systemctl kill --signal=SIGKILL $unit (machine $name)" ;;
esac
say "about to run: $what"
say "VM units active now: ${running:-none}"
if [ "${#warnings[@]}" -gt 0 ]; then
  for w in "${warnings[@]}"; do say "warning: $w"; done
else
  say "warning: no read-only check can prove no base construction is in flight; none was seen"
fi
printf 'Type %s to go on, anything else to stop: ' "$case_name"
read -r typed
[ "$typed" = "$case_name" ] || fail "not confirmed: nothing was sent"
mark started "confirmed $what"

case "$case_name" in
  runtime-kill)
    systemctl kill --signal=SIGKILL sw-machined.service
    mark signalled "SIGKILL sent to sw-machined.service"
    ;;
  runtime-pause)
    # SIGCONT is sent however the script ends, so the runtime is never left stopped.
    trap 'systemctl kill --signal=SIGCONT sw-machined.service; mark signalled "SIGCONT sent to sw-machined.service"' EXIT
    systemctl kill --signal=SIGSTOP sw-machined.service
    mark stopped "SIGSTOP sent to sw-machined.service"
    sleep 30
    ;;
  vm-kill)
    systemctl kill --signal=SIGKILL "$unit"
    mark signalled "SIGKILL sent to $unit"
    ;;
esac
if [ "$case_name" = runtime-pause ]; then
  trap - EXIT
  systemctl kill --signal=SIGCONT sw-machined.service
  mark signalled "SIGCONT sent to sw-machined.service"
fi
mark "done" "done"
say "done: the gate reads the runtime now"
