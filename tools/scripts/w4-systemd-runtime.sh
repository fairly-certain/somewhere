#!/usr/bin/env bash
# Print the runtime directory used by the Wave 4 pack proof, or nothing for an allowed skip.
set -eu

unavailable() {
  local reason="w4_external_org_pack: $1"
  if [[ ${SOMEWHERE_ALLOW_NO_SYSTEMD_SCOPE:-} == 1 && ! ${SOMEWHERE_EXTERNAL_PACK_DIR+x} ]]; then
    echo "$reason; skipping synthetic proof (SOMEWHERE_ALLOW_NO_SYSTEMD_SCOPE=1)" >&2
    exit 0
  fi
  echo "$reason. Run in a systemd user session and check XDG_RUNTIME_DIR and systemctl --user status." >&2
  exit 1
}

[[ $(uname -s) == Linux ]] || unavailable 'systemd user scopes require Linux'
runtime=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
[[ -S "$runtime/bus" ]] || unavailable "no user bus socket at $runtime/bus"
# Match the bus address the daemon passes to systemd-run in its cleared environment.
if ! reason=$(XDG_RUNTIME_DIR="$runtime" DBUS_SESSION_BUS_ADDRESS="unix:path=$runtime/bus" \
  SYSTEMD_BUS_TIMEOUT=10s systemd-run --user --scope --quiet --collect -- true 2>&1); then
  unavailable "cannot start a systemd user scope with XDG_RUNTIME_DIR=$runtime ($reason)"
fi
printf '%s\n' "$runtime"
