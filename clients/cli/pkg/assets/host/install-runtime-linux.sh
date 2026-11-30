#!/usr/bin/env bash
# Install the management service independently of the current VM provider.
# The default is a reviewable dry run. Existing guests are never managed here.
set -euo pipefail
umask 077

apply=false
forge_binary=
operator="${SUDO_USER:-$(id -un)}"
while (($#)); do
  case "$1" in
    --apply) apply=true; shift ;;
    --forge|--binary) forge_binary="${2:?missing Forge runtime executable}"; shift 2 ;;
    --user) operator="${2:?missing administration user}"; shift 2 ;;
    -h|--help)
      echo 'Usage: install-runtime-linux.sh --forge /absolute/path/to/sw-machined [--user USER] [--apply]'
      exit 0 ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done

[[ "$(uname -s)" == Linux ]] || { echo 'the Forge host runtime requires Linux' >&2; exit 2; }
[[ "$forge_binary" == /* && -f "$forge_binary" && -x "$forge_binary" ]] || {
  echo '--forge must name an absolute executable file' >&2; exit 2;
}
[[ "$operator" =~ ^[a-z_][a-z0-9_-]*\$?$ ]] || { echo 'invalid administration username' >&2; exit 2; }
getent passwd "$operator" >/dev/null || { echo 'administration user does not exist' >&2; exit 2; }
case "$(uname -m)" in
  x86_64) platform=linux-amd64 ;;
  aarch64|arm64) platform=linux-arm64 ;;
  *) echo 'unsupported runtime host architecture' >&2; exit 2 ;;
esac
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT
# Copy first, then calculate the identity. Installation never reads the mutable
# active CLI symlink again, and checks the installed copy before activation.
cp -- "$forge_binary" "$stage/sw-machined"
"$stage/sw-machined" internal verify-release-binary "$stage/sw-machined" --platform "$platform"
digest="$(sha256sum "$stage/sw-machined")"
digest="${digest%% *}"
target="/usr/local/lib/somewhere/runtime/$digest/sw-machined"
unit=/etc/systemd/system/sw-machined.service
cat >"$stage/sw-machined.service" <<UNIT
[Unit]
Description=Forge Linux host runtime
After=local-fs.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
User=root
Group=sw-admin
UMask=0077
StateDirectory=sw-machined
StateDirectoryMode=0700
RuntimeDirectory=sw-machined
RuntimeDirectoryMode=0750
ExecStart=$target internal machined
Restart=on-failure
RestartSec=2
TimeoutStopSec=15
NoNewPrivileges=yes
# Storage mounts must outlive this process and reach independent VM units.
# Scratch artifacts already use private directories and restrictive modes.
PrivateTmp=no
PrivateMounts=no

[Install]
WantedBy=multi-user.target
UNIT

printf 'Runtime binary SHA-256: %s\nInstall binary: %s\nAdministration user: %s\nUnit: %s\n' "$digest" "$target" "$operator" "$unit"
cat "$stage/sw-machined.service"
echo 'Packaged runtime contract and embedded installer identities:'
SOMEWHERE_ROLE=host "$stage/sw-machined" host runtime release-info --output json
"$stage/sw-machined" internal host-role
echo 'Publish the explicit host role before service activation; preserve a valid host marker and refuse guest or unsafe markers.'
echo 'Create sw-admin if absent and add the administration user if needed.'
echo 'Install the pinned binary and unit, reload systemd, and start or update sw-machined.'
if ! $apply; then
  echo 'Dry run complete. Add --apply to install the system service.'
  exit 0
fi

root_command=()
if ((EUID != 0)); then
  sudo -v
  root_command=(sudo -n)
fi

# Refuse writable or redirected installation parents. In particular, do not
# promote a user-owned path into a root service executable.
for directory in /usr /usr/local /usr/local/lib /usr/local/lib/somewhere /usr/local/lib/somewhere/runtime "${target%/*}" /etc /etc/systemd /etc/systemd/system; do
  if [[ -e "$directory" || -L "$directory" ]]; then
    [[ -d "$directory" && ! -L "$directory" && "$(stat -c %u "$directory")" == 0 ]] || {
      printf 'unsafe runtime installation directory: %s\n' "$directory" >&2; exit 2;
    }
    directory_mode="$(stat -c %a "$directory")"
    (( (8#$directory_mode & 0022) == 0 )) || {
      printf 'runtime installation directory is writable by another account: %s\n' "$directory" >&2; exit 2;
    }
  else
    "${root_command[@]}" install -d -o root -g root -m 0755 "$directory"
  fi
done
[[ ! -L "$unit" ]] || { echo 'refusing to replace a redirected runtime unit' >&2; exit 2; }
if [[ -e "$unit" ]]; then
  [[ -f "$unit" && "$(stat -c %u "$unit")" == 0 && "$(stat -c %a "$unit")" == 644 ]] || {
    echo 'the runtime unit must be a regular root-owned file with mode 0644' >&2; exit 2;
  }
fi

if [[ -e "$target" || -L "$target" ]]; then
  [[ -f "$target" && ! -L "$target" && "$(stat -c %u "$target")" == 0 && "$(stat -c %a "$target")" == 755 ]] || {
    echo 'the pinned runtime binary has unsafe ownership or type' >&2; exit 2;
  }
  installed_digest="$(sha256sum "$target")"
  [[ "${installed_digest%% *}" == "$digest" ]] || { echo 'the pinned runtime binary differs from its identity' >&2; exit 2; }
else
  binary_temporary="$("${root_command[@]}" mktemp "${target%/*}/.sw-machined.XXXXXX")"
  "${root_command[@]}" install -o root -g root -m 0755 "$stage/sw-machined" "$binary_temporary"
  installed_digest="$(sha256sum "$binary_temporary")"
  if [[ "${installed_digest%% *}" != "$digest" ]]; then
    "${root_command[@]}" rm -f -- "$binary_temporary"
    echo 'installed runtime integrity check failed' >&2; exit 2
  fi
  "${root_command[@]}" mv -T -- "$binary_temporary" "$target"
  "${root_command[@]}" sync -f "$target"
fi
installed_digest="$(sha256sum "$target")"
[[ "${installed_digest%% *}" == "$digest" ]] || { echo 'installed runtime integrity check failed' >&2; exit 2; }

# Privileged helper execution uses only the checked root-owned installed copy.
# Never promote the mutable user-owned staging executable into root execution.
"${root_command[@]}" "$target" internal host-role --apply
if ! getent group sw-admin >/dev/null; then
  "${root_command[@]}" groupadd --system sw-admin
fi
if ! id -nG "$operator" | tr ' ' '\n' | grep -qx sw-admin; then
  "${root_command[@]}" usermod -aG sw-admin -- "$operator"
fi

changed=false
if ! cmp -s "$stage/sw-machined.service" "$unit"; then
  unit_temporary="$("${root_command[@]}" mktemp /etc/systemd/system/.sw-machined.XXXXXX)"
  "${root_command[@]}" install -o root -g root -m 0644 "$stage/sw-machined.service" "$unit_temporary"
  "${root_command[@]}" mv -T -- "$unit_temporary" "$unit"
  "${root_command[@]}" sync -f "$unit"
  "${root_command[@]}" systemctl daemon-reload
  changed=true
fi
"${root_command[@]}" systemctl enable sw-machined.service
if $changed; then
  "${root_command[@]}" systemctl restart sw-machined.service
else
  "${root_command[@]}" systemctl start sw-machined.service
fi
ready=false
for ((attempt=0; attempt<100; attempt++)); do
  if SOMEWHERE_ROLE=host "${root_command[@]}" "$target" host runtime status >"$stage/status" 2>&1; then
    ready=true
    break
  fi
  sleep 0.1
done
cat "$stage/status"
if ! $ready; then
  echo 'runtime did not become ready; inspect journalctl -u sw-machined.service' >&2
  exit 1
fi
echo 'Start a fresh login or agent session if sw-admin is absent from the current process groups.'
echo 'Use forge host runtime status to inspect the installed service and its capabilities.'
