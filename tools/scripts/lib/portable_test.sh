#!/usr/bin/env bash
# Behaviour test for portable.sh, run by make test-installer.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=portable.sh
. "$here/portable.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

# sha256 prints sha256sum's line, whichever tool the host has.
printf 'abc' >"$work/f"
[[ "$(sha256 "$work/f" | cut -d' ' -f1)" == ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad ]] || fail "sha256 of abc: $(sha256 "$work/f")"
# Without sha256sum on PATH it falls back to shasum.
if command -v shasum >/dev/null 2>&1; then
  mkdir "$work/bin"
  for tool in shasum cut perl env; do
    if command -v "$tool" >/dev/null 2>&1; then ln -s "$(command -v "$tool")" "$work/bin/$tool"; fi
  done
  [[ "$(PATH="$work/bin" sha256 "$work/f" | PATH="$work/bin" cut -d' ' -f1)" == ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad ]] || fail "the shasum fallback"
fi

# bounded gives the command's own status when it ends in time.
bounded 1 5 true || fail "bounded true"
status=0
bounded 1 5 sh -c 'exit 3' || status=$?
[[ $status -eq 3 ]] || fail "bounded passes the status on: $status"

# A command past its limit is stopped with its children, and the status is 124.
began=$SECONDS status=0
bounded 1 1 sh -c "sleep 30 & echo \$! >'$work/child'; wait" || status=$?
[[ $status -eq 124 ]] || fail "a stopped command's status is $status, not 124"
[[ $((SECONDS - began)) -lt 10 ]] || fail "the stop took $((SECONDS - began)) s"
sleep 0.2
! kill -0 "$(cat "$work/child")" 2>/dev/null || fail "the command's child outlived the stop"

# One that ignores TERM is killed GRACE seconds later, status 137 as timeout -k gives, and the
# shell's "Killed" line for the job stays off standard error.
began=$SECONDS status=0
bounded 1 1 sh -c 'trap "" TERM; sleep 30' 2>"$work/killed-err" || status=$?
[[ $status -eq 137 ]] || fail "a command that ignores TERM: status $status, not 137"
[[ $((SECONDS - began)) -lt 10 ]] || fail "the kill took $((SECONDS - began)) s"
[[ ! -s "$work/killed-err" ]] || fail "bounded printed: $(cat "$work/killed-err")"

# A TERM to the caller's process group, as a terminal's Ctrl-C reaches it, stops the command,
# which runs in a group of its own, at once, not at its limit; the caller exits 143 and runs
# its EXIT trap. The caller runs in a group of its own here, so the test's shell is not hit.
cat >"$work/caller.sh" <<CALLER
. "$here/portable.sh"
trap 'echo exited >"$work/exit-trap"' EXIT
bounded 1 30 sh -c 'echo \$\$ >"$work/command"; exec sleep 25'
CALLER
set -m
bash "$work/caller.sh" &
caller=$!
set +m
for _ in $(seq 50); do [[ -s "$work/command" ]] && break; sleep 0.1; done
[[ -s "$work/command" ]] || fail "the command did not start"
sleep 1
kill -TERM -- "-$caller"
status=0
wait "$caller" || status=$?
[[ $status -eq 143 ]] || fail "the signalled caller exited $status, not 143"
sleep 0.5
! kill -0 "$(cat "$work/command")" 2>/dev/null || fail "the command outlived a TERM to its caller's group"
[[ "$(cat "$work/exit-trap" 2>/dev/null)" == exited ]] || fail "the caller's EXIT trap did not run"

# The caller's own traps are back once the command ends.
trap 'echo mine' HUP
bounded 1 5 true
[[ "$(trap -p HUP)" == *"echo mine"* ]] || fail "the caller's HUP trap is gone: $(trap -p HUP)"
trap - HUP

# Standard output still reaches the caller.
[[ "$(bounded 1 5 echo hello)" == hello ]] || fail "bounded's output"

echo "portable.sh: ok"
