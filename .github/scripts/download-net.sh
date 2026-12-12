#!/usr/bin/env bash
# The deploy key can read only somewhere-net. Keep both SSH and Git settings
# local to this download, and let Go check the pinned version against go.sum.
set -euo pipefail
umask 077
dir="$(mktemp -d)"
trap 'rm -rf -- "$dir"' EXIT
printf '%s\n' "${SOMEWHERE_NET_READ_KEY:?missing SOMEWHERE_NET_READ_KEY}" > "$dir/key"
unset SOMEWHERE_NET_READ_KEY
printf '%s\n' 'github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl' > "$dir/known_hosts"
printf -v GIT_SSH_COMMAND 'ssh -F /dev/null -i %q -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile=%q' "$dir/key" "$dir/known_hosts"
export GIT_SSH_COMMAND
export GIT_CONFIG_COUNT=1
export GIT_CONFIG_KEY_0=url.git@github.com:fairly-certain/somewhere-net.insteadOf
export GIT_CONFIG_VALUE_0=https://github.com/fairly-certain/somewhere-net
go -C runtime mod download github.com/fairly-certain/somewhere-net
git diff --exit-code -- runtime/go.mod runtime/go.sum
