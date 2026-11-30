#!/usr/bin/env bash
# Runs only through authenticated SSH stdin. This script contains no credentials.
set -euo pipefail
umask 077
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release
if [[ "$ID" != debian || "$VERSION_ID" != 12 ]]; then
  echo 'The reference gateway installer requires Debian 12.' >&2
  exit 1
fi
apt-get update -qq
apt-get install -y -qq ca-certificates curl openvpn nftables dnsmasq-base
install -d -m 0755 /usr/share/keyrings
curl -fsSL https://pkgs.tailscale.com/stable/debian/bookworm.noarmor.gpg -o /usr/share/keyrings/tailscale-archive-keyring.gpg
chmod 0644 /usr/share/keyrings/tailscale-archive-keyring.gpg
curl -fsSL https://pkgs.tailscale.com/stable/debian/bookworm.tailscale-keyring.list -o /etc/apt/sources.list.d/tailscale.list
chmod 0644 /etc/apt/sources.list.d/tailscale.list
apt-get update -qq
apt-get install -y -qq tailscale
install -d -m 0700 /var/lib/tailscale
chmod 0700 /var/lib/tailscale
systemctl enable --now tailscaled.service
