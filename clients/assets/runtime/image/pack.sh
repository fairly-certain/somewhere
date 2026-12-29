#!/usr/bin/env bash
set -euo pipefail
umask 077
image_uuid="${1:?missing image UUID}"
epoch="${2:?missing source epoch}"
owner_uid="${3:?missing output owner}"
owner_gid="${4:?missing output group}"
guest_user="${5:?missing guest user}"
[[ "$image_uuid" =~ ^[a-f0-9-]{36}$ && "$epoch" =~ ^[0-9]+$ && "$owner_uid" =~ ^[0-9]+$ && "$owner_gid" =~ ^[0-9]+$ ]] || exit 2
[[ ! -e /out/rootfs.ext4 ]] || { echo 'refusing to overwrite an image' >&2; exit 2; }
[[ "$(cat /rootfs/etc/somewhere/role)" == guest ]]
[[ -L /rootfs/etc/systemd/system/multi-user.target.wants/sw-guestd.service ]]
[[ -z "$(find /rootfs/etc/ssh -name 'ssh_host_*' -print -quit)" ]]
[[ -z "$(find /rootfs/var/lib/postgresql -mindepth 2 -maxdepth 2 -type d -name main -print -quit)" ]]
[[ "$(awk -F: -v name="$guest_user" '$1 == name { print $3 }' /rootfs/etc/passwd)" == 1000 ]]
truncate -s 8G /out/rootfs.ext4
E2FSPROGS_FAKE_TIME="$epoch" mke2fs -q -t ext4 -b 4096 -U "$image_uuid" -L forge-root \
  -E "lazy_itable_init=0,lazy_journal_init=0,hash_seed=$image_uuid" -d /rootfs /out/rootfs.ext4
e2fsck -fn /out/rootfs.ext4
debugfs -R 'dump /usr/local/libexec/sw-guestd /out/embedded-guestd' /out/rootfs.ext4
debugfs -R 'dump /usr/local/bin/somewhere /out/embedded-somewhere' /out/rootfs.ext4
cmp /rootfs/usr/local/libexec/sw-guestd /out/embedded-guestd
cmp /rootfs/usr/local/bin/somewhere /out/embedded-somewhere
rm /out/embedded-guestd /out/embedded-somewhere
cp /rootfs/usr/share/forge-image-packages.txt /out/packages.txt
printf '{"schema":1,"filesystem":"ext4","guest_user":"%s","uid":1000,"agent_embedded":true,"cli_embedded":true,"ssh_keys_absent":true,"database_cluster_absent":true,"boot_tested":false}\n' "$guest_user" >/out/inspection.json
chown "$owner_uid:$owner_gid" /out/rootfs.ext4 /out/packages.txt /out/inspection.json
