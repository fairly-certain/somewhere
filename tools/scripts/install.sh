#!/usr/bin/env bash
set -euo pipefail

repository="fairly-certain/somewhere"
requested_version=""

usage() {
  cat <<'EOF'
Usage: ./tools/scripts/install.sh [--version vX.Y.Z]

Install a verified private GitHub release without sudo: somewhere for every platform,
a non-colliding sw shim beside it, and swd, the daemon, for this host beside it. Run
somewhere daemon install afterwards to start swd behind its socket. This script does
not modify shell startup files.
EOF
}

die() {
  printf 'somewhere installer: %s\n' "$*" >&2
  exit 1
}

valid_version() {
  [[ "$1" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
}

# A local build installed by somewhere update --from: dev-<UTC stamp>-<hex commit>.
# It matches version::is_local_build in the Rust updater.
valid_local_build() {
  [[ "$1" =~ ^dev-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{7,40}$ ]]
}

atomic_link() {
  local target="$1"
  local link="$2"
  local temporary
  temporary="$(mktemp "${link}.new.XXXXXX")" || return 1
  rm -f "$temporary"
  if ! ln -s "$target" "$temporary"; then
    rm -f "$temporary"
    return 1
  fi
  if ! mv -f "$temporary" "$link"; then
    rm -f "$temporary"
    return 1
  fi
}

managed_link_target() {
  local link="$1"
  local target managed_prefix managed_relative managed_version managed_suffix
  target="$(readlink "$link")" || return 1
  managed_prefix="${install_root}/versions/"
  [[ "$target" == "${managed_prefix}"* ]] || return 1
  managed_relative="${target#"$managed_prefix"}"
  managed_version="${managed_relative%%/*}"
  managed_suffix="${managed_relative#*/}"
  valid_version "$managed_version" || valid_local_build "$managed_version" || return 1
  [[ "$managed_suffix" == "${host_os}-${host_arch}/somewhere" ]] || return 1
  [[ ! -L "${install_root}/versions/${managed_version}" && ! -L "${install_root}/versions/${managed_version}/${host_os}-${host_arch}" && ! -L "$target" && -f "$target" && -x "$target" ]] || return 1
  printf '%s\n' "$target"
}

is_managed_sw_link() {
  local link="$1"
  [[ -L "$link" ]] || return 1
  local target
  target="$(readlink "$link")" || return 1
  case "$target" in
    "${install_root}/"*|somewhere|"${bin_dir}/somewhere") return 0 ;;
    *) return 1 ;;
  esac
}

find_shadowed_sw_on_path() {
  local dir candidate
  local IFS=':'
  for dir in $PATH; do
    [[ -n "$dir" ]] || continue
    dir="${dir%/}"
    if [[ "$dir" == "${bin_dir%/}" ]]; then
      return 1
    fi
    candidate="${dir}/sw"
    if [[ -f "$candidate" && -x "$candidate" ]]; then
      if [[ -L "$candidate" ]]; then
        local target
        target="$(readlink "$candidate" 2>/dev/null || true)"
        case "$target" in
          "${install_root}/"*|"${bin_dir}/somewhere") continue ;;
        esac
      fi
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

while (($#)); do
  case "$1" in
    --version)
      (($# >= 2)) || die "--version requires a value"
      requested_version="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1" ;;
  esac
done

host_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
host_arch="$(uname -m)"
case "$host_arch" in
  arm64|aarch64) host_arch="arm64" ;;
esac
case "$host_arch" in
  x86_64) host_arch="amd64" ;;
esac
# Every release ships these binaries: the Mac host plus the Linux guests (Apple arm64, Firecracker amd64/arm64).
platforms=(darwin-arm64 linux-arm64 linux-amd64)
case "${host_os}-${host_arch}" in
  darwin-arm64|linux-arm64|linux-amd64) ;;
  *) die "installation and updates must run on a supported host (${platforms[*]}), not ${host_os}-${host_arch}" ;;
esac

command -v gh >/dev/null 2>&1 || die "gh is required"
gh auth status --hostname github.com >/dev/null 2>&1 || die "authenticate first with: gh auth login --hostname github.com"

if [[ -n "$requested_version" ]]; then
  valid_version "$requested_version" || die "invalid stable release version: $requested_version"
fi
if [[ -n "$requested_version" ]]; then
  release_metadata="$(gh release view "$requested_version" --repo "$repository" --json tagName,isDraft,isPrerelease --jq '[.tagName, .isDraft, .isPrerelease] | @tsv')" \
    || die "cannot resolve a published stable release"
else
  release_metadata="$(gh release view --repo "$repository" --json tagName,isDraft,isPrerelease --jq '[.tagName, .isDraft, .isPrerelease] | @tsv')" \
    || die "cannot resolve a published stable release"
fi
IFS=$'\t' read -r resolved_version release_draft release_prerelease <<<"$release_metadata"
valid_version "$resolved_version" || die "GitHub resolved an invalid stable release version"
[[ "$release_draft" == "false" && "$release_prerelease" == "false" ]] || die "selected release must be published and stable"
if [[ -n "$requested_version" && "$resolved_version" != "$requested_version" ]]; then
  die "GitHub resolved $resolved_version instead of requested release $requested_version"
fi
requested_version="$resolved_version"

install_root="${HOME}/.local/share/somewhere"
bin_dir="${HOME}/.local/bin"
active_path="${bin_dir}/somewhere"
sw_path="${bin_dir}/sw"
version_dir="${install_root}/versions/${requested_version}"

[[ ! -L "${install_root}/versions" && ! -L "$version_dir" ]] \
  || die "refusing to install through an unmanaged versions path"

if [[ -e "$active_path" && ! -L "$active_path" ]]; then
  die "refusing to overwrite unrelated executable: $active_path"
fi
if [[ -L "$active_path" ]]; then
  managed_link_target "$active_path" >/dev/null \
    || die "refusing to trust unmanaged link: $active_path"
fi

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/somewhere-install.XXXXXX")"
trap 'rm -rf "$work_dir"' EXIT

gh release download "$requested_version" \
  --repo "$repository" \
  --dir "$work_dir" \
  --pattern checksums.txt \
  --pattern somewhere_darwin_arm64.tar.gz \
  --pattern somewhere_linux_arm64.tar.gz \
  --pattern somewhere_linux_amd64.tar.gz \
  --pattern daemon-checksums.txt \
  --pattern "swd_${host_os}_${host_arch}.tar.gz"

expected_checksum_assets="$(for platform in "${platforms[@]}"; do printf 'somewhere_%s.tar.gz\n' "${platform//-/_}"; done | LC_ALL=C sort)"
actual_checksum_assets="$(awk '
  NF == 0 { next }
  NF != 2 { exit 2 }
  { name = $2; sub(/^\*/, "", name); print name }
' "$work_dir/checksums.txt" | LC_ALL=C sort)" || die "release checksum manifest is malformed"
[[ "$actual_checksum_assets" == "$expected_checksum_assets" ]] || die "release checksum manifest must identify exactly the ${platforms[*]} archives"

(
  cd "$work_dir"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum --check checksums.txt
  else
    shasum -a 256 --check checksums.txt
  fi
) >/dev/null || die "release checksum verification failed"

for platform in "${platforms[@]}"; do
  archive_platform="${platform//-/_}"
  archive="$work_dir/somewhere_${archive_platform}.tar.gz"
  mkdir -p "$work_dir/extracted/$platform"
  [[ "$(tar -tzf "$archive")" == "somewhere" ]] || die "archive for $platform must contain exactly one somewhere binary"
  member_details="$(LC_ALL=C tar -tvzf "$archive")"
  [[ "${member_details:0:1}" == "-" ]] || die "archive for $platform must contain a regular somewhere binary"
  tar -xzf "$archive" -C "$work_dir/extracted/$platform"
  [[ -f "$work_dir/extracted/$platform/somewhere" && ! -L "$work_dir/extracted/$platform/somewhere" && -s "$work_dir/extracted/$platform/somewhere" ]] \
    || die "archive for $platform does not contain a non-empty regular somewhere binary"
  chmod 0755 "$work_dir/extracted/$platform/somewhere"
done

# swd ships in its own manifest, daemon-checksums.txt, so older updaters that
# expect exactly three rows in checksums.txt keep working. Only this host's is kept.
daemon_archive="swd_${host_os}_${host_arch}.tar.gz"
daemon_row="$(awk -v name="$daemon_archive" '
  NF != 2 { next }
  { file = $2; sub(/^\*/, "", file) }
  file == name { print $1 "  " file }
' "$work_dir/daemon-checksums.txt")"
[[ -n "$daemon_row" ]] || die "daemon checksum manifest does not identify $daemon_archive"
# The row is checked from a file, as the release manifest is: macOS's own sha256sum reads a
# check list from a file and not from standard input.
printf '%s\n' "$daemon_row" >"$work_dir/daemon-row.txt"
(
  cd "$work_dir"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum --check daemon-row.txt
  else
    shasum -a 256 --check daemon-row.txt
  fi
) >/dev/null || die "daemon checksum verification failed"
mkdir -p "$work_dir/daemon"
[[ "$(tar -tzf "$work_dir/$daemon_archive")" == "swd" ]] || die "daemon archive must contain exactly one swd binary"
member_details="$(LC_ALL=C tar -tvzf "$work_dir/$daemon_archive")"
[[ "${member_details:0:1}" == "-" ]] || die "daemon archive must contain a regular swd binary"
tar -xzf "$work_dir/$daemon_archive" -C "$work_dir/daemon"
daemon_binary="$work_dir/daemon/swd"
[[ -f "$daemon_binary" && ! -L "$daemon_binary" && -s "$daemon_binary" ]] || die "daemon archive does not contain a non-empty regular swd binary"
chmod 0755 "$daemon_binary"
daemon_identity="$("$daemon_binary" --version)" || die "downloaded swd failed its smoke test"
grep -Fq '"product":"somewhere"' <<<"$daemon_identity" || die "downloaded swd has the wrong product identity"
grep -Fq '"command":"swd"' <<<"$daemon_identity" || die "downloaded swd has the wrong command identity"
grep -Fq "\"version\":\"${requested_version}\"" <<<"$daemon_identity" || die "downloaded swd has the wrong version"

host_binary="$work_dir/extracted/${host_os}-${host_arch}/somewhere"
identity="$($host_binary version --output json)" || die "downloaded host binary failed its smoke test"
grep -Fq '"product": "somewhere"' <<<"$identity" || die "downloaded binary has the wrong product identity"
grep -Fq '"command": "somewhere"' <<<"$identity" || die "downloaded binary has the wrong command identity"
grep -Fq "\"version\": \"${requested_version}\"" <<<"$identity" || die "downloaded binary has the wrong version"
grep -Fq "\"os\": \"${host_os}\"" <<<"$identity" || die "downloaded binary has the wrong operating system"
grep -Fq "\"arch\": \"${host_arch}\"" <<<"$identity" || die "downloaded binary has the wrong architecture"
for platform in "${platforms[@]}"; do
  "$host_binary" internal verify-release-binary "$work_dir/extracted/$platform/somewhere" --platform "$platform" \
    || die "downloaded $platform binary failed command verification"
done

if [[ ! -d "$version_dir" ]]; then
  mkdir -p "${install_root}/versions"
  stage_dir="$(mktemp -d "${install_root}/versions/.${requested_version}.XXXXXX")"
  for platform in "${platforms[@]}"; do
    mkdir -p "$stage_dir/$platform"
    install -m 0755 "$work_dir/extracted/$platform/somewhere" "$stage_dir/$platform/somewhere"
  done
  install -m 0755 "$daemon_binary" "$stage_dir/${host_os}-${host_arch}/swd"
  mv "$stage_dir" "$version_dir"
else
  for platform in "${platforms[@]}"; do
    cmp -s "$version_dir/$platform/somewhere" "$work_dir/extracted/$platform/somewhere" || die "installed $platform binary differs from the verified release"
  done
  installed_daemon="$version_dir/${host_os}-${host_arch}/swd"
  if [[ -e "$installed_daemon" || -L "$installed_daemon" ]]; then
    if [[ -L "$installed_daemon" ]] || ! cmp -s "$installed_daemon" "$daemon_binary"; then
      die "installed swd differs from the verified release"
    fi
  else
    install -m 0755 "$daemon_binary" "$installed_daemon"
  fi
fi

for platform in "${platforms[@]}"; do
  installed_platform="$version_dir/$platform"
  installed_binary="$installed_platform/somewhere"
  [[ ! -L "${install_root}/versions" && ! -L "$version_dir" && ! -L "$installed_platform" && ! -L "$installed_binary" && -f "$installed_binary" && -x "$installed_binary" ]] \
    || die "refusing to activate unmanaged installed target: $installed_binary"
done

mkdir -p "$bin_dir"
new_target="$version_dir/${host_os}-${host_arch}/somewhere"
previous_path="${install_root}/previous"
previous_changed=false
had_previous=false
old_previous_target=""
if [[ -L "$active_path" ]]; then
  old_target="$(readlink "$active_path")"
  if [[ "$old_target" != "$new_target" ]]; then
    if [[ -e "$previous_path" && ! -L "$previous_path" ]]; then
      die "refusing to replace unrelated rollback path: $previous_path"
    fi
    if [[ -L "$previous_path" ]]; then
      old_previous_target="$(managed_link_target "$previous_path")" \
        || die "refusing to trust unmanaged rollback link: $previous_path"
      had_previous=true
    fi
    atomic_link "$old_target" "$previous_path" || die "cannot stage rollback link"
    previous_changed=true
  fi
fi
if ! atomic_link "$new_target" "$active_path"; then
  if [[ "$previous_changed" == true ]]; then
    if [[ "$had_previous" == true ]]; then
      atomic_link "$old_previous_target" "$previous_path" \
        || die "activation failed and the prior rollback link could not be restored"
    elif [[ -L "$previous_path" && "$(readlink "$previous_path")" == "$old_target" ]]; then
      rm -f "$previous_path"
    else
      die "activation failed and the new rollback link changed unexpectedly"
    fi
  fi
  die "cannot activate Somewhere $requested_version"
fi

# Install the short `sw` shim beside `somewhere` without overwriting an unrelated tool,
# and emit a non-fatal notice if another `sw` conflicts or precedes it on PATH.
if [[ -e "$sw_path" || -L "$sw_path" ]] && ! is_managed_sw_link "$sw_path"; then
  printf 'notice: %s already belongs to another tool and was left untouched; add "alias sw=somewhere" to your shell rc if you want the short name.\n' "$sw_path" >&2
else
  atomic_link "$new_target" "$sw_path" || die "cannot link sw shim at $sw_path"
  if shadow_sw="$(find_shadowed_sw_on_path)"; then
    printf 'notice: another sw executable at %s precedes %s on PATH; add "alias sw=somewhere" to your shell rc to use Somewhere as sw.\n' "$shadow_sw" "$sw_path" >&2
  fi
fi

printf 'Installed Somewhere %s at %s\n' "$requested_version" "$active_path"
printf 'Run somewhere daemon install to start swd %s behind its socket.\n' "$requested_version"
case ":${PATH}:" in
  *":${bin_dir}:"*) ;;
  *) printf 'Add %s to PATH in your shell configuration.\n' "$bin_dir" >&2 ;;
esac
