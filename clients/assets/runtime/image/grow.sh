#!/usr/bin/env bash
set -euo pipefail
[[ "$(findmnt --noheadings --output FSTYPE /)" == ext4 ]] || {
  echo 'Forge bootstrap root must use ext4' >&2; exit 1;
}
device="$(findmnt --noheadings --output SOURCE /)"
[[ "$device" == /dev/* && -b "$device" ]] || { echo 'root block device is unavailable' >&2; exit 1; }
# resize2fs 1.47 opens the raw device for writing even for online growth.
# Keep the kernel's mounted-device write protection and resize through ext4.
exec /usr/lib/systemd/systemd-growfs /
