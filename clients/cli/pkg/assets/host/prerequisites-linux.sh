#!/usr/bin/env bash
# Prepare missing Ubuntu 24.04 userspace tools, independently of any VM provider.
# Review is the default. Kernel/module changes and networking remain separate.
set -euo pipefail
umask 077
export LC_ALL=C

apply=false
check=false
while (($#)); do
  case "$1" in
    --apply) apply=true; shift ;;
    --check) check=true; shift ;;
    -h|--help)
      echo 'Usage: prerequisites-linux.sh [--check | --apply]'
      exit 0 ;;
    *) printf 'unknown argument: %s\n' "$1" >&2; exit 2 ;;
  esac
done
if $apply && $check; then echo '--check and --apply are mutually exclusive' >&2; exit 2; fi
[[ "$(uname -s)" == Linux ]] || { echo 'Firecracker host packages require Linux' >&2; exit 2; }
case "$(uname -m)" in x86_64|aarch64|arm64) ;; *) echo 'unsupported host architecture' >&2; exit 2 ;; esac
release="$(cat /etc/os-release)"
if ! grep -qx 'ID=ubuntu' <<<"$release" || ! grep -Eq '^VERSION_ID="?24[.]04"?$' <<<"$release"; then
  echo 'automatic package preparation currently supports Ubuntu 24.04 only; review this host manually' >&2; exit 2
fi

packages=(ca-certificates dnsmasq-base e2fsprogs git iproute2 iptables kmod nftables openssh-client procps udev util-linux zfsutils-linux)
missing=()
installed() { dpkg-query -W '-f=${db:Status-Status}\t${Version}\n' "$1" 2>/dev/null; }
for package in "${packages[@]}"; do
  value="$(installed "$package" || true)"
  if [[ "$value" == installed$'\t'* ]]; then
    printf 'Installed %s %s\n' "$package" "${value#*$'\t'}"
  else
    missing+=("$package")
    printf 'Missing %s\n' "$package"
  fi
done

echo 'This checks userspace packages. KVM/TUN, kernel ZFS compatibility, forwarding and live guests require qualification.'
if ((${#missing[@]} == 0)); then
  echo 'Package prerequisites ready. No package changes are needed.'
  exit 0
fi
if $check; then
  echo 'Package prerequisites missing. Review forge host runtime prerequisites before applying.'
  exit 1
fi

# APT owns repository signatures and package verification. Freeze every newly
# selected package version, including dependencies, before invoking installation.
requested=()
for package in "${missing[@]}"; do
  policy="$(apt-cache policy "$package")"
  candidate="$(awk '/^[[:space:]]*Candidate:/ { print $2; exit }' <<<"$policy")"
  [[ "$candidate" =~ ^[0-9][A-Za-z0-9.+:~_-]*$ ]] || {
    printf 'no usable APT candidate for %s; refresh or review package indexes manually\n' "$package" >&2; exit 2;
  }
  requested+=("$package=$candidate")
done
options=(--assume-yes --no-remove --no-upgrade --no-install-recommends)
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT
apt-get --simulate "${options[@]}" install "${requested[@]}" >"$stage/initial"

parse_plan() {
  local file="$1" output="$2" line name version
  : >"${output}.configurations"
  : >"$output"
  while IFS= read -r line; do
    case "$line" in
      Remv\ *|Purg\ *) echo 'refusing an APT transaction that removes packages' >&2; return 2 ;;
      Conf\ *)
        if [[ ! "$line" =~ ^Conf[[:space:]]+([a-z0-9][a-z0-9.+:-]*)[[:space:]]+\(([0-9][A-Za-z0-9.+:~_-]*)[[:space:]] ]]; then
          echo 'refusing an unrecognised APT configuration action' >&2; return 2
        fi
        name="${BASH_REMATCH[1]}"; version="${BASH_REMATCH[2]}"
        printf '%s=%s\n' "$name" "$version" >>"${output}.configurations"
        ;;
      Inst\ *)
        if [[ ! "$line" =~ ^Inst[[:space:]]+([a-z0-9][a-z0-9.+:-]*)[[:space:]]+\(([0-9][A-Za-z0-9.+:~_-]*)[[:space:]] ]]; then
          echo 'refusing an upgrade, downgrade or unrecognised APT install action' >&2; return 2
        fi
        name="${BASH_REMATCH[1]}"; version="${BASH_REMATCH[2]}"
        case "$name" in
          linux-*|dkms*|zfs-dkms*|systemd*|qemu*|docker*|containerd*|network-manager*)
            printf 'APT requires protected package %s; review that change separately\n' "$name" >&2; return 2 ;;
        esac
        if [[ "$(installed "$name" || true)" == installed$'\t'* ]]; then
          printf 'refusing to change existing package %s\n' "$name" >&2; return 2
        fi
        printf '%s=%s\n' "$name" "$version" >>"$output"
        ;;
    esac
  done <"$file"
  LC_ALL=C sort -u "$output" -o "$output"
  LC_ALL=C sort -u "${output}.configurations" -o "${output}.configurations"
  if [[ -n "$(comm -23 "${output}.configurations" "$output")" ]]; then
    echo 'refusing to configure packages outside the reviewed new-package selection' >&2; return 2
  fi
  [[ -s "$output" ]] || { echo 'APT selected no new packages despite missing prerequisites' >&2; return 2; }
}
parse_plan "$stage/initial" "$stage/selected"
mapfile -t selected <"$stage/selected"
# Expanding the complete selection must preserve the same transaction.
apt-get --simulate "${options[@]}" install "${selected[@]}" >"$stage/reviewed"
parse_plan "$stage/reviewed" "$stage/reselected"
cmp -s "$stage/selected" "$stage/reselected" || { echo 'APT package selection changed during review; nothing was installed' >&2; exit 2; }
cat "$stage/reviewed"
echo 'Reviewed new package versions:'
printf '  %s\n' "${selected[@]}"
if ! $apply; then
  echo 'Review complete. Add --apply to install exactly this new-package selection after another review.'
  exit 0
fi
root=()
if ((EUID != 0)); then sudo -v; root=(sudo -n); fi
# Recheck immediately after authentication. This command cannot authorise a
# different dependency set merely because the package indexes changed.
apt-get --simulate "${options[@]}" install "${selected[@]}" >"$stage/final"
parse_plan "$stage/final" "$stage/final-selection"
cmp -s "$stage/selected" "$stage/final-selection" || { echo 'APT package selection changed before apply' >&2; exit 2; }
"${root[@]}" env DEBIAN_FRONTEND=noninteractive apt-get "${options[@]}" install "${selected[@]}"
for item in "${selected[@]}"; do
  name="${item%%=*}"; expected="${item#*=}"
  [[ "$(installed "$name" || true)" == "installed"$'\t'"$expected" ]] || {
    printf 'installed package %s does not match reviewed version; inspect APT state before retrying\n' "$name" >&2; exit 2;
  }
done
echo 'Package prerequisites installed. Kernel and live runtime qualification remain required.'
