# shellcheck shell=bash
# Portable forms of GNU-only tools, for scripts that may run on a Mac. Source it; the
# shell-* rules under lint/ast-grep refuse the GNU-only forms (development-loop-plan.md,
# phase 2). Works in the Mac's bash 3.2.

# sha256 FILE...: sha256sum's output, from shasum -a 256 where there is no sha256sum.
sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  else
    shasum -a 256 "$@"
  fi
}

# bounded GRACE SECONDS COMMAND...: runs COMMAND in a process group of its own, as
# timeout --kill-after=GRACE SECONDS does, and stops the group with TERM after SECONDS and
# with KILL GRACE seconds later. Its status is COMMAND's, 124 when TERM stopped it, or 137
# when it took KILL, as timeout's. The Mac has no timeout(1).
#
# The group of its own keeps a signal to the caller's group, such as the terminal's Ctrl-C,
# from reaching COMMAND. So while COMMAND runs, an INT, TERM or HUP to the caller stops
# COMMAND's group and the watchdog, and the caller exits 130, 143 or 129, running its EXIT
# trap. The caller's own INT, TERM and HUP traps are put back when COMMAND ends.
bounded() {
  local grace=$1 limit=$2 pid watcher stopped status=0 traps
  shift 2
  stopped="$(mktemp "${TMPDIR:-/tmp}/bounded.XXXXXX")"
  traps="$(trap -p INT TERM HUP)"
  # Monitor mode starts the background job in a process group of its own, whose ID is its PID.
  set -m
  "$@" &
  pid=$!
  set +m
  (
    waited=0
    while kill -0 "$pid" 2>/dev/null; do
      if [ "$waited" -ge "$limit" ]; then
        echo term >"$stopped"
        kill -TERM -- "-$pid" 2>/dev/null || true
        waited=0
        while kill -0 "$pid" 2>/dev/null && [ "$waited" -lt "$grace" ]; do
          sleep 1
          waited=$((waited + 1))
        done
        if kill -0 "$pid" 2>/dev/null; then
          echo kill >"$stopped"
          kill -KILL -- "-$pid" 2>/dev/null || true
        fi
        exit 0
      fi
      sleep 1
      waited=$((waited + 1))
    done
  ) &
  watcher=$!
  local stop="kill -TERM -- -$pid 2>/dev/null; kill $watcher 2>/dev/null; rm -f '$stopped'"
  # shellcheck disable=SC2064 # the PIDs and the file are fixed now.
  trap "$stop; exit 130" INT
  # shellcheck disable=SC2064
  trap "$stop; exit 143" TERM
  # shellcheck disable=SC2064
  trap "$stop; exit 129" HUP
  # The shell's own line for a job a signal ended, such as "Killed", goes nowhere.
  wait "$pid" 2>/dev/null || status=$?
  trap - INT TERM HUP
  eval "$traps"
  kill "$watcher" 2>/dev/null || true
  wait "$watcher" 2>/dev/null || true
  case "$(cat "$stopped" 2>/dev/null)" in
    term) status=124 ;;
    kill) status=137 ;;
  esac
  rm -f "$stopped"
  return "$status"
}
