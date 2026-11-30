#!/bin/sh
# Managed by Forge. Joins this Boat sandbox to the tailnet as tag:forge-boat and keeps
# work names on the work VPN gateway. See docs/vpn/work-vpn-gateway.md, "Boat sandboxes".
#
#   forge-boat-vpn install GATEWAY_DNS SUFFIX...   install Tailscale, the identity check and the DNS guard
#   forge-boat-vpn enrol HOSTNAME                  join with the auth key on stdin
#   forge-boat-vpn check                           run before tailscaled; discards a copied identity
#   forge-boat-vpn remove                          log out of the tailnet; the DNS guard stays
#   forge-boat-vpn status                          print the state as key=value lines
set -eu

state=/var/lib/tailscale
marker=$state/forge-boat-id
network=/etc/systemd/network/90-forge-guard

fail() {
	echo "forge-boat-vpn: $*" >&2
	exit 1
}

# Boat writes the sandbox's ID to this tmpfs file. A fork or a sandbox made from a
# saved snapshot gets a new ID before Boat starts the restored units.
boat_id() {
	tries=0
	while [ "$tries" -lt 30 ]; do
		id=$(sed -n 's/^export BOAT_ID=//p' /run/ascii-secrets/env.sh 2>/dev/null | tr -d "\"'" | head -n 1)
		case $id in
		bx_*)
			echo "$id"
			return 0
			;;
		esac
		tries=$((tries + 1))
		sleep 1
	done
	fail "the Boat sandbox ID is not available"
}

backend() {
	tailscale status --json 2>/dev/null | sed -n 's/^[[:space:]]*"BackendState": "\([A-Za-z]*\)".*/\1/p' | head -n 1
}

check() {
	id=$(boat_id)
	[ -d "$state" ] || return 0
	if [ "$(cat "$marker" 2>/dev/null || true)" != "$id" ] && [ -n "$(ls -A "$state")" ]; then
		# Never log out here: the copied key still belongs to the source sandbox.
		find "$state" -mindepth 1 -delete
		echo "sw-boat-vpn: discarded a Tailscale identity that was not enrolled for $id; run sw vpn boat enrol" >&2
	fi
}

install_tailscale() {
	command -v tailscale >/dev/null 2>&1 && return 0
	# shellcheck disable=SC1091
	. /etc/os-release
	case $ID in ubuntu | debian) ;; *) fail "unsupported distribution $ID" ;; esac
	base=https://pkgs.tailscale.com/stable/$ID/$VERSION_CODENAME
	curl -fsSL "$base.noarmor.gpg" -o /usr/share/keyrings/tailscale-archive-keyring.gpg
	curl -fsSL "$base.tailscale-keyring.list" -o /etc/apt/sources.list.d/tailscale.list
	DEBIAN_FRONTEND=noninteractive apt-get update -qq
	DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tailscale >/dev/null
}

# The dummy link sends rule names to the gateway. Without Tailscale the gateway is
# unreachable, so those names fail instead of resolving through Boat's public resolvers.
# resolved ignores links without a routable address, hence the documentation address.
install_guard() {
	dns=$1
	shift
	domains=
	for suffix in "$@"; do
		domains="$domains ~$suffix"
	done
	printf '[NetDev]\nName=forge-guard\nKind=dummy\n' >"$network.netdev"
	printf '[Match]\nName=forge-guard\n[Link]\nRequiredForOnline=no\n[Network]\nDNS=%s\nDomains=%s\nDNSDefaultRoute=no\nLinkLocalAddressing=no\nAddress=192.0.2.53/32\nConfigureWithoutCarrier=yes\n' "$dns" "${domains# }" >"$network.network"
	networkctl reload
	networkctl reconfigure forge-guard 2>/dev/null || true
}

# Docker gives containers the host's upstream resolvers, which bypass split DNS.
# resolved also listens on docker0, and Docker points containers at it.
install_docker_dns() {
	bridge=$(ip -4 -o addr show docker0 2>/dev/null | awk '{print $4}' | cut -d/ -f1)
	[ -n "$bridge" ] || return 0
	mkdir -p /etc/systemd/resolved.conf.d
	printf '[Resolve]\nDNSStubListenerExtra=%s\n' "$bridge" >/etc/systemd/resolved.conf.d/95-forge-vpn.conf
	systemctl restart systemd-resolved
	if command -v ufw >/dev/null 2>&1 && ufw status | grep -q '^Status: active'; then
		for proto in udp tcp; do
			ufw allow proto "$proto" from 172.16.0.0/12 to "$bridge" port 53 comment forge-vpn-dns >/dev/null
		done
	fi
	changed=$(python3 - "$bridge" <<'EOF'
import json, os, sys
path = "/etc/docker/daemon.json"
config = json.load(open(path)) if os.path.exists(path) else {}
if config.get("dns") != [sys.argv[1]]:
    config["dns"] = [sys.argv[1]]
    tmp = path + ".forge"
    with open(tmp, "w") as f:
        json.dump(config, f, indent=2)
    os.replace(tmp, path)
    print("yes")
EOF
)
	if [ "$changed" = yes ]; then
		echo "forge-boat-vpn: restarting Docker so containers use the guarded resolver" >&2
		systemctl restart docker
	fi
}

install() {
	[ "$#" -ge 2 ] || fail "usage: install GATEWAY_DNS SUFFIX..."
	install_tailscale
	mkdir -p /etc/systemd/system/tailscaled.service.d
	printf '[Service]\nExecStartPre=/usr/local/sbin/forge-boat-vpn check\n' >/etc/systemd/system/tailscaled.service.d/forge-boat.conf
	systemctl daemon-reload
	systemctl enable tailscaled >/dev/null 2>&1
	systemctl restart tailscaled
	install_guard "$@"
	install_docker_dns
}

enrol() {
	[ "$#" -eq 1 ] || fail "usage: enrol HOSTNAME"
	id=$(boat_id)
	if [ "$(cat "$marker" 2>/dev/null || true)" = "$id" ] && [ "$(backend)" = Running ]; then
		cat >/dev/null
		echo "forge-boat-vpn: already enrolled" >&2
		return 0
	fi
	umask 077
	key=$(mktemp /run/forge-boat-key.XXXXXX)
	trap 'rm -f "$key"' EXIT
	head -c 512 | tr -d '\r\n' >"$key"
	[ -s "$key" ] || fail "no auth key on stdin"
	# A fresh identity: drop anything not enrolled for this sandbox, without logging out.
	systemctl stop tailscaled
	find "$state" -mindepth 1 -delete 2>/dev/null || true
	mkdir -p "$state"
	echo "$id" >"$marker"
	systemctl start tailscaled
	tailscale up --reset --auth-key="file:$key" --hostname="$1" --accept-dns=true --accept-routes=true
}

remove() {
	tailscale logout 2>/dev/null || true
	rm -f "$marker"
}

status() {
	id=$(boat_id)
	echo "boat_id=$id"
	echo "enrolled_for=$(cat "$marker" 2>/dev/null || true)"
	echo "tailscale=$(backend)"
	echo "address=$(tailscale ip -4 2>/dev/null | head -n 1)"
	echo "node=$(tailscale status --json 2>/dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin)["Self"]["ID"])' 2>/dev/null || true)"
	echo "guard=$(sed -n 's/^Domains=//p' "$network.network" 2>/dev/null)"
	echo "docker_dns=$(sed -n 's/^DNSStubListenerExtra=//p' /etc/systemd/resolved.conf.d/95-forge-vpn.conf 2>/dev/null)"
}

[ "$(id -u)" -eq 0 ] || fail "run as root"
command=${1:-}
[ "$#" -gt 0 ] && shift
case $command in
install) install "$@" ;;
enrol) enrol "$@" ;;
check) check ;;
remove) remove ;;
status) status ;;
*) fail "usage: forge-boat-vpn install|enrol|check|remove|status" ;;
esac
