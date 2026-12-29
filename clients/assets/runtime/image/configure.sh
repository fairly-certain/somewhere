#!/usr/bin/env bash
set -euo pipefail
snapshot="${1:?missing archive snapshot}"
guest_user="${2:?missing guest user}"
[[ "$snapshot" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || exit 2
[[ "$guest_user" =~ ^[a-z_][a-z0-9_-]{0,30}$ && "$guest_user" != root ]] || exit 2
rm -f /etc/apt/sources.list.d/ubuntu.sources
printf 'deb [check-valid-until=no] https://snapshot.ubuntu.com/ubuntu/%s noble main universe restricted multiverse\n' "$snapshot" >/etc/apt/sources.list
printf 'deb [check-valid-until=no] https://snapshot.ubuntu.com/ubuntu/%s noble-updates main universe restricted multiverse\n' "$snapshot" >>/etc/apt/sources.list
printf 'deb [check-valid-until=no] https://snapshot.ubuntu.com/ubuntu/%s noble-security main universe restricted multiverse\n' "$snapshot" >>/etc/apt/sources.list
# Keep package post-install scripts from starting daemons in the build container.
printf '#!/bin/sh\nexit 101\n' >/usr/sbin/policy-rc.d
chmod 0755 /usr/sbin/policy-rc.d
apt-get update --error-on=any
apt-get upgrade -y
apt-get install -y --no-install-recommends \
  systemd systemd-sysv systemd-resolved systemd-timesyncd dbus udev \
  openssh-server sudo ca-certificates curl git rsync jq \
  iproute2 iputils-ping procps psmisc netcat-openbsd \
  e2fsprogs util-linux locales tzdata zsh tmux python3 \
  postgresql postgresql-client memcached docker.io podman uidmap fuse-overlayfs slirp4netns apparmor
# Every package the guest provisioning's base phase used to download on each
# build (F113), so a base build makes no request to the archive. provision.sh
# only checks they are present. They keep their recommended packages, as that
# install did, so a base holds what it held before.
apt-get install -y \
  zip unzip xz-utils build-essential python-is-python3 socat docker-compose-v2 \
  fd-find ripgrep silversearcher-ag tree fzf bat neovim direnv zoxide gh glab \
  adb strace sysstat
# Playwright 1.54.1's `install-deps chromium` set for ubuntu24.04 (its tools and
# chromium groups), installed as Playwright installs it, without recommends.
apt-get install -y --no-install-recommends \
  xvfb fonts-noto-color-emoji fonts-unifont libfontconfig1 libfreetype6 \
  xfonts-cyrillic xfonts-scalable fonts-liberation fonts-ipafont-gothic \
  fonts-wqy-zenhei fonts-tlwg-loma-otf fonts-freefont-ttf \
  libasound2t64 libatk-bridge2.0-0t64 libatk1.0-0t64 libatspi2.0-0t64 libcairo2 \
  libcups2t64 libdbus-1-3 libdrm2 libgbm1 libglib2.0-0t64 libnspr4 libnss3 \
  libpango-1.0-0 libx11-6 libxcb1 libxcomposite1 libxdamage1 libxext6 \
  libxfixes3 libxkbcommon0 libxrandr2
rm -f /usr/sbin/policy-rc.d
# A bootstrap image has software, not an initialised database or machine keys.
# Cluster creation happens on its first real guest boot.
while read -r major cluster _; do
  pg_dropcluster --stop "$major" "$cluster"
done < <(pg_lsclusters --no-header)
# Docker stays disabled in the image, which is right for builders: the seal
# requires empty container stores (F112, F114), and an enabled docker would
# initialise /var/lib/docker on a builder's first boot. A clone of a base
# therefore arrives with docker disabled, and the ticket phase's containers
# step in provision.sh unmasks and enables it (F119).
systemctl disable ssh.service ssh.socket postgresql.service memcached.service docker.service docker.socket containerd.service
existing="$(getent passwd 1000 | cut -d: -f1 || true)"
if [[ -n "$existing" && "$existing" != "$guest_user" ]]; then
  [[ "$existing" == ubuntu ]] || { echo 'unexpected uid 1000 in the base image' >&2; exit 1; }
  usermod --login "$guest_user" --home "/home/$guest_user" --move-home ubuntu
  groupmod --new-name "$guest_user" ubuntu
elif [[ -z "$existing" ]]; then
  useradd --create-home --user-group --uid 1000 --shell /bin/bash "$guest_user"
fi
usermod --lock --append --groups sudo,docker "$guest_user"
printf '%s ALL=(ALL) NOPASSWD:ALL\nDefaults:%s closefrom_override\n' "$guest_user" "$guest_user" >/etc/sudoers.d/90-forge-guest
chmod 0440 /etc/sudoers.d/90-forge-guest
printf '%s:100000:65536\n' "$guest_user" >/etc/subuid
printf '%s:100000:65536\n' "$guest_user" >/etc/subgid
install -d /etc/somewhere /etc/systemd/network /etc/ssh/sshd_config.d /etc/systemd/system/ssh.service.d
printf 'guest\n' >/etc/somewhere/role
cat >/etc/systemd/network/10-forge.network <<'NETWORK'
[Match]
Name=eth* en*
[Network]
DHCP=ipv4
LinkLocalAddressing=no
IPv6AcceptRA=no
[DHCPv4]
ClientIdentifier=mac
UseHostname=yes
SendHostname=no
UseDNS=yes
UseDomains=yes
UseRoutes=yes
UseMTU=yes
NETWORK
cat >/etc/ssh/sshd_config.d/90-forge.conf <<'SSH'
PasswordAuthentication no
PermitRootLogin no
AllowTcpForwarding yes
GatewayPorts no
SSH
# Generate keys when SSH is first enabled, so prepared bases need no SSH key.
cat >/etc/systemd/system/ssh.service.d/10-forge-keys.conf <<'UNIT'
[Service]
ExecStartPre=
ExecStartPre=/usr/bin/ssh-keygen -A
ExecStartPre=/usr/sbin/sshd -t
UNIT
locale-gen en_US.UTF-8
dpkg-query -W -f='${binary:Package}\t${Version}\n' | LC_ALL=C sort >/usr/share/forge-image-packages.txt
rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /var/log/*
