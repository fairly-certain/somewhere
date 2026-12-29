#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
platform_root="$(mktemp -d "${TMPDIR:-/tmp}/somewhere-install-platform-test.XXXXXX")"
trap 'rm -rf "$platform_root"' EXIT
mkdir -p "$platform_root/bin" "$platform_root/home"
cat >"$platform_root/bin/uname" <<'EOF'
#!/usr/bin/env bash
case "${1:-}" in
  -s) printf 'Linux\n' ;;
  -m) printf 'riscv64\n' ;;
  *) exit 2 ;;
esac
EOF
cat >"$platform_root/bin/gh" <<'EOF'
#!/usr/bin/env bash
: >"$SOMEWHERE_TEST_GH_MARKER"
exit 0
EOF
chmod 0755 "$platform_root/bin/uname" "$platform_root/bin/gh"
platform_error="$platform_root/error"
if HOME="$platform_root/home" SOMEWHERE_TEST_GH_MARKER="$platform_root/gh-called" PATH="$platform_root/bin:$PATH" \
  "$script_dir/install.sh" --version v1.0.0 >/dev/null 2>"$platform_error"; then
  printf 'installer accepted an unsupported host\n' >&2
  exit 1
fi
grep -q 'installation and updates must run on a supported host' "$platform_error"
[[ ! -e "$platform_root/gh-called" ]]
rm -rf "$platform_root"
trap - EXIT

host_os="$(uname -s | tr '[:upper:]' '[:lower:]')"
host_arch="$(uname -m)"
case "$host_arch" in
  arm64|aarch64) host_arch="arm64" ;;
  x86_64) host_arch="amd64" ;;
esac
case "${host_os}-${host_arch}" in
  darwin-arm64|linux-arm64|linux-amd64) ;;
  *)
    printf 'installer integration test skipped on unsupported host %s/%s\n' "$host_os" "$host_arch"
    exit 0
    ;;
esac

repo_root="$(cd "$script_dir/../.." && pwd)"
test_root="$(mktemp -d "${TMPDIR:-/tmp}/somewhere-install-test.XXXXXX")"
trap 'rm -rf "$test_root"' EXIT

version="v9.9.9"
assets="$test_root/assets"
wrong_assets="$test_root/wrong-assets"
symlink_assets="$test_root/symlink-assets"
unrelated_assets="$test_root/unrelated-assets"
ambiguous_assets="$test_root/ambiguous-assets"
mkdir -p "$test_root/build/daemon" "$assets" "$wrong_assets" "$symlink_assets" "$unrelated_assets" "$ambiguous_assets" "$test_root/build/darwin-arm64" "$test_root/build/linux-arm64" "$test_root/build/linux-amd64" "$test_root/build-wrong/$host_os-$host_arch" "$test_root/build-unrelated/linux-arm64" "$test_root/fake-bin"

cargo_target="${CARGO_TARGET_DIR:-$test_root/cargo-target}"
(
  cd "$repo_root"
  SOMEWHERE_VERSION="$version" SOMEWHERE_COMMIT="test" SOMEWHERE_BUILD_DATE="2026-01-01T00:00:00Z" \
    cargo build --locked --target-dir "$cargo_target" -p sw-client-cli --bin somewhere >/dev/null
  cp "$cargo_target/debug/somewhere" "$test_root/build/${host_os}-${host_arch}/somewhere"
  SOMEWHERE_VERSION="v9x9x9" SOMEWHERE_COMMIT="test" SOMEWHERE_BUILD_DATE="2026-01-01T00:00:00Z" \
    cargo build --locked --target-dir "$cargo_target" -p sw-client-cli --bin somewhere >/dev/null
  cp "$cargo_target/debug/somewhere" "$test_root/build-wrong/${host_os}-${host_arch}/somewhere"
)
# Cross-platform companion binaries are verified by executable format, CPU architecture
# headers (Mach-O ARM64 / ELF x86_64 / ELF aarch64), and embedded command identity marker.
python3 - "$test_root" "${host_os}-${host_arch}" <<'PY'
import pathlib, struct, sys

root = pathlib.Path(sys.argv[1])
host = sys.argv[2]

SOMEWHERE_MARKER = b"\x00SW_RELEASE_IDENTITY:v1:somewhere\x00"
MACHINED_MARKER = b"\x00SW_RELEASE_IDENTITY:v1:sw-machined\x00"

def elf64_le(machine: int, marker: bytes = b"") -> bytes:
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # ELFCLASS64
    header[5] = 1  # ELFDATA2LSB
    struct.pack_into("<H", header, 18, machine)
    return bytes(header) + marker

def macho64_arm64(marker: bytes = b"") -> bytes:
    return struct.pack("<II", 0xFEEDFACF, 0x0100000C) + b"\x00" * 24 + marker

payloads = {
    "darwin-arm64": macho64_arm64(SOMEWHERE_MARKER),
    "linux-arm64": elf64_le(183, SOMEWHERE_MARKER),
    "linux-amd64": elf64_le(62, SOMEWHERE_MARKER),
}
for platform, data in payloads.items():
    if platform == host:
        continue
    out = root / "build" / platform / "somewhere"
    out.write_bytes(data)
    out.chmod(0o755)

# Same-architecture wrong-command companion: ELF64 aarch64 carrying sw-machined identity
# packaged as linux-arm64 somewhere must fail offline identity verification.
bad = root / "build-unrelated" / "linux-arm64" / "somewhere"
bad.write_bytes(elf64_le(183, MACHINED_MARKER))
bad.chmod(0o755)
PY

tar -C "$test_root/build/darwin-arm64" -czf "$assets/somewhere_darwin_arm64.tar.gz" somewhere
tar -C "$test_root/build/linux-arm64" -czf "$assets/somewhere_linux_arm64.tar.gz" somewhere
tar -C "$test_root/build/linux-amd64" -czf "$assets/somewhere_linux_amd64.tar.gz" somewhere
(
  cd "$assets"
  shasum -a 256 somewhere_darwin_arm64.tar.gz somewhere_linux_arm64.tar.gz somewhere_linux_amd64.tar.gz > checksums.txt
)
# The daemon is in its own manifest, as the release publishes it. The Rust swd is
# built by cargo, so the test packages a stand-in that answers --version as it does.
cat >"$test_root/build/daemon/swd" <<STUB
#!/bin/sh
echo '{"product":"somewhere","command":"swd","version":"${version}","commit":"test","build_date":"2026-01-01T00:00:00Z","implementation":"rust","os":"${host_os}","arch":"${host_arch}","activation":"none"}'
STUB
chmod 0755 "$test_root/build/daemon/swd"
daemon_archive="swd_${host_os}_${host_arch}.tar.gz"
daemon_assets="$test_root/daemon-assets"
mkdir -p "$daemon_assets"
tar -C "$test_root/build/daemon" -czf "$daemon_assets/$daemon_archive" swd
(
  cd "$daemon_assets"
  shasum -a 256 "$daemon_archive" > daemon-checksums.txt
)
cp "$daemon_assets"/* "$assets/"

cp "$assets"/* "$ambiguous_assets/"
head -n 1 "$assets/checksums.txt" >>"$ambiguous_assets/checksums.txt"

cp "$assets"/somewhere_*.tar.gz "$daemon_assets"/* "$unrelated_assets/"
tar -C "$test_root/build-unrelated/linux-arm64" -czf "$unrelated_assets/somewhere_linux_arm64.tar.gz" somewhere
(
  cd "$unrelated_assets"
  shasum -a 256 somewhere_darwin_arm64.tar.gz somewhere_linux_arm64.tar.gz somewhere_linux_amd64.tar.gz > checksums.txt
)
cp "$assets"/somewhere_*.tar.gz "$daemon_assets"/* "$wrong_assets/"
tar -C "$test_root/build-wrong/$host_os-$host_arch" -czf "$wrong_assets/somewhere_${host_os}_${host_arch}.tar.gz" somewhere
(
  cd "$wrong_assets"
  shasum -a 256 somewhere_darwin_arm64.tar.gz somewhere_linux_arm64.tar.gz somewhere_linux_amd64.tar.gz > checksums.txt
)

cp "$assets"/somewhere_*.tar.gz "$daemon_assets"/* "$symlink_assets/"
symlink_payload="$test_root/symlink-payload"
mkdir -p "$symlink_payload"
ln -s "$test_root/build/$host_os-$host_arch/somewhere" "$symlink_payload/somewhere"
tar -C "$symlink_payload" -czf "$symlink_assets/somewhere_${host_os}_${host_arch}.tar.gz" somewhere
(
  cd "$symlink_assets"
  shasum -a 256 somewhere_darwin_arm64.tar.gz somewhere_linux_arm64.tar.gz somewhere_linux_amd64.tar.gz > checksums.txt
)

cat >"$test_root/fake-bin/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "auth" && "${2:-}" == "status" ]]; then
  exit 0
fi
if [[ "${1:-}" == "release" && "${2:-}" == "view" ]]; then
  case "${SOMEWHERE_TEST_RELEASE_STATE:-stable}" in
    stable) printf 'v9.9.9\tfalse\tfalse\n' ;;
    draft) printf 'v9.9.9\ttrue\tfalse\n' ;;
    prerelease) printf 'v9.9.9\tfalse\ttrue\n' ;;
    mismatch) printf 'v9.9.8\tfalse\tfalse\n' ;;
    *) exit 2 ;;
  esac
  exit 0
fi
if [[ "${1:-}" == "release" && "${2:-}" == "download" ]]; then
  destination=""
  while (($#)); do
    if [[ "$1" == "--dir" ]]; then
      destination="$2"
      break
    fi
    shift
  done
  [[ -n "$destination" ]]
  cp "$SOMEWHERE_TEST_ASSETS"/* "$destination/"
  exit 0
fi
exit 2
EOF
cat >"$test_root/fake-bin/mv" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
destination=""
for argument in "$@"; do
  destination="$argument"
done
if [[ "${SOMEWHERE_TEST_FAIL_ACTIVE_MOVE:-}" == "1" && "$destination" == "$HOME/.local/bin/somewhere" ]]; then
  exit 73
fi
exec /bin/mv "$@"
EOF
chmod 0755 "$test_root/fake-bin/gh" "$test_root/fake-bin/mv"

test_home="$test_root/home"
mkdir -p "$test_home"
HOME="$test_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null

active="$test_home/.local/bin/somewhere"
sw_link="$test_home/.local/bin/sw"
[[ -L "$active" ]]
[[ "$(readlink "$active")" == "$test_home/.local/share/somewhere/versions/$version/${host_os}-${host_arch}/somewhere" ]]
[[ -L "$sw_link" ]]
[[ "$(readlink "$sw_link")" == "$test_home/.local/share/somewhere/versions/$version/${host_os}-${host_arch}/somewhere" ]]
[[ -x "$test_home/.local/share/somewhere/versions/$version/linux-arm64/somewhere" ]]
"$active" version --output json | grep -q "\"version\": \"$version\""
installed_daemon="$test_home/.local/share/somewhere/versions/$version/${host_os}-${host_arch}/swd"
[[ -x "$installed_daemon" && ! -L "$installed_daemon" ]]
"$installed_daemon" --version | grep -q "\"version\":\"$version\""

# An unrelated ~/.local/bin/sw is left untouched and triggers a non-fatal notice.
sw_collision_home="$test_root/sw-collision-home"
mkdir -p "$sw_collision_home/.local/bin"
printf '#!/bin/sh\necho foreign-sw\n' >"$sw_collision_home/.local/bin/sw"
chmod 0755 "$sw_collision_home/.local/bin/sw"
sw_collision_stderr="$test_root/sw-collision.stderr"
HOME="$sw_collision_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$sw_collision_home/.local/bin:$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>"$sw_collision_stderr"
[[ -L "$sw_collision_home/.local/bin/somewhere" ]]
[[ ! -L "$sw_collision_home/.local/bin/sw" ]]
grep -q 'foreign-sw' "$sw_collision_home/.local/bin/sw"
grep -q 'alias sw=somewhere' "$sw_collision_stderr"

# Another `sw` earlier on PATH triggers a non-fatal notice recommending alias sw=somewhere.
sw_shadow_home="$test_root/sw-shadow-home"
sw_shadow_bin="$test_root/sw-shadow-earlier"
mkdir -p "$sw_shadow_home" "$sw_shadow_bin"
printf '#!/bin/sh\necho earlier-sw\n' >"$sw_shadow_bin/sw"
chmod 0755 "$sw_shadow_bin/sw"
sw_shadow_stderr="$test_root/sw-shadow.stderr"
HOME="$sw_shadow_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$sw_shadow_bin:$sw_shadow_home/.local/bin:$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>"$sw_shadow_stderr"
[[ -L "$sw_shadow_home/.local/bin/sw" ]]
grep -q "$sw_shadow_bin/sw" "$sw_shadow_stderr"
grep -q 'alias sw=somewhere' "$sw_shadow_stderr"

# A daemon archive that differs from its manifest row is refused before anything installs.
tampered_assets="$test_root/tampered-assets"
mkdir -p "$tampered_assets"
cp "$assets"/* "$tampered_assets/"
printf 'tampered\n' >>"$tampered_assets/$daemon_archive"
tampered_home="$test_root/tampered-home"
if HOME="$tampered_home" SOMEWHERE_TEST_ASSETS="$tampered_assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer accepted a swd archive that fails its checksum\n' >&2
  exit 1
fi
[[ ! -e "$tampered_home/.local/bin/somewhere" ]]

printf 'unrelated active staging path\n' >"$test_home/.local/bin/.somewhere.new"
printf 'unrelated rollback staging path\n' >"$test_home/.local/share/somewhere/.previous.new"
HOME="$test_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null
grep -q '^unrelated active staging path$' "$test_home/.local/bin/.somewhere.new"
grep -q '^unrelated rollback staging path$' "$test_home/.local/share/somewhere/.previous.new"

latest_home="$test_root/latest-home"
HOME="$latest_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" >/dev/null
[[ "$(readlink "$latest_home/.local/bin/somewhere")" == "$latest_home/.local/share/somewhere/versions/$version/${host_os}-${host_arch}/somewhere" ]]

# A local build (somewhere update --from) is a managed link a release may replace.
dev_home="$test_root/dev-home"
dev_target="$dev_home/.local/share/somewhere/versions/dev-20261011T120000Z-2ca1af9/${host_os}-${host_arch}/somewhere"
mkdir -p "$dev_home/.local/bin" "$(dirname "$dev_target")"
cp "$test_root/build/${host_os}-${host_arch}/somewhere" "$dev_target"
ln -s "$dev_target" "$dev_home/.local/bin/somewhere"
HOME="$dev_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null
[[ "$(readlink "$dev_home/.local/bin/somewhere")" == "$dev_home/.local/share/somewhere/versions/$version/${host_os}-${host_arch}/somewhere" ]]

# A hand-named version directory is still not trusted.
odd_home="$test_root/odd-home"
odd_target="$odd_home/.local/share/somewhere/versions/dev-20261005T083222Z-linux-workbench/${host_os}-${host_arch}/somewhere"
mkdir -p "$odd_home/.local/bin" "$(dirname "$odd_target")"
cp "$test_root/build/${host_os}-${host_arch}/somewhere" "$odd_target"
ln -s "$odd_target" "$odd_home/.local/bin/somewhere"
if HOME="$odd_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer trusted a hand-named version directory\n' >&2
  exit 1
fi

failed_activation_home="$test_root/failed-activation-home"
failed_activation_root="$failed_activation_home/.local/share/somewhere"
failed_active="$failed_activation_home/.local/bin/somewhere"
failed_previous="$failed_activation_root/previous"
old_active_target="$failed_activation_root/versions/v9.9.8/${host_os}-${host_arch}/somewhere"
old_previous_target="$failed_activation_root/versions/v9.9.7/${host_os}-${host_arch}/somewhere"
mkdir -p "$(dirname "$failed_active")" "$(dirname "$old_active_target")" "$(dirname "$old_previous_target")"
cp "$test_root/build/${host_os}-${host_arch}/somewhere" "$old_active_target"
cp "$test_root/build/${host_os}-${host_arch}/somewhere" "$old_previous_target"
ln -s "$old_active_target" "$failed_active"
ln -s "$old_previous_target" "$failed_previous"
if HOME="$failed_activation_home" SOMEWHERE_TEST_ASSETS="$assets" SOMEWHERE_TEST_FAIL_ACTIVE_MOVE=1 PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer accepted an injected activation failure\n' >&2
  exit 1
fi
[[ "$(readlink "$failed_active")" == "$old_active_target" ]]
[[ "$(readlink "$failed_previous")" == "$old_previous_target" ]]

rollback_collision_home="$test_root/rollback-collision-home"
rollback_collision_root="$rollback_collision_home/.local/share/somewhere"
rollback_collision_active="$rollback_collision_home/.local/bin/somewhere"
rollback_collision_target="$rollback_collision_root/versions/v9.9.8/${host_os}-${host_arch}/somewhere"
mkdir -p "$(dirname "$rollback_collision_active")" "$(dirname "$rollback_collision_target")"
cp "$test_root/build/${host_os}-${host_arch}/somewhere" "$rollback_collision_target"
ln -s "$rollback_collision_target" "$rollback_collision_active"
printf 'unrelated rollback path\n' >"$rollback_collision_root/previous"
if HOME="$rollback_collision_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer replaced an unrelated rollback path\n' >&2
  exit 1
fi
[[ "$(readlink "$rollback_collision_active")" == "$rollback_collision_target" ]]
grep -q '^unrelated rollback path$' "$rollback_collision_root/previous"

wrong_identity_home="$test_root/wrong-identity-home"
if HOME="$wrong_identity_home" SOMEWHERE_TEST_ASSETS="$wrong_assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer accepted a wildcard version identity match\n' >&2
  exit 1
fi
[[ ! -e "$wrong_identity_home/.local/bin/somewhere" ]]

unrelated_companion_home="$test_root/unrelated-companion-home"
if HOME="$unrelated_companion_home" SOMEWHERE_TEST_ASSETS="$unrelated_assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer accepted a mismatched Linux ARM64 companion\n' >&2
  exit 1
fi
[[ ! -e "$unrelated_companion_home/.local/bin/somewhere" ]]
[[ ! -e "$unrelated_companion_home/.local/share/somewhere/versions/$version" ]]

ambiguous_checksum_home="$test_root/ambiguous-checksum-home"
if HOME="$ambiguous_checksum_home" SOMEWHERE_TEST_ASSETS="$ambiguous_assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer accepted a duplicate checksum manifest row\n' >&2
  exit 1
fi
[[ ! -e "$ambiguous_checksum_home/.local/bin/somewhere" ]]
[[ ! -e "$ambiguous_checksum_home/.local/share/somewhere/versions/$version" ]]

prerelease_home="$test_root/prerelease-home"
if HOME="$prerelease_home" SOMEWHERE_TEST_ASSETS="$assets" SOMEWHERE_TEST_RELEASE_STATE=prerelease PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer accepted a prerelease marked with a stable tag\n' >&2
  exit 1
fi
[[ ! -e "$prerelease_home/.local/bin/somewhere" ]]
[[ ! -e "$prerelease_home/.local/share/somewhere/versions/$version" ]]

mismatched_release_home="$test_root/mismatched-release-home"
if HOME="$mismatched_release_home" SOMEWHERE_TEST_ASSETS="$assets" SOMEWHERE_TEST_RELEASE_STATE=mismatch PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer accepted release metadata for a different tag\n' >&2
  exit 1
fi
[[ ! -e "$mismatched_release_home/.local/bin/somewhere" ]]
[[ ! -e "$mismatched_release_home/.local/share/somewhere/versions/$version" ]]

symlink_archive_home="$test_root/symlink-archive-home"
if HOME="$symlink_archive_home" SOMEWHERE_TEST_ASSETS="$symlink_assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer accepted a symlink in a release archive\n' >&2
  exit 1
fi
[[ ! -e "$symlink_archive_home/.local/bin/somewhere" ]]

collision_home="$test_root/collision-home"
mkdir -p "$collision_home/.local/bin"
printf 'unrelated\n' >"$collision_home/.local/bin/somewhere"
chmod 0755 "$collision_home/.local/bin/somewhere"
if HOME="$collision_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer overwrote an unrelated executable\n' >&2
  exit 1
fi
grep -q '^unrelated$' "$collision_home/.local/bin/somewhere"

symlink_home="$test_root/symlink-home"
managed_root="$symlink_home/.local/share/somewhere"
managed_platform="${host_os}-${host_arch}"
managed_target="$managed_root/versions/v1.0.0/$managed_platform/somewhere"
outside_platform="$test_root/outside-platform"
mkdir -p "$symlink_home/.local/bin" "$managed_root/versions/v1.0.0" "$outside_platform"
printf 'unrelated\n' >"$outside_platform/somewhere"
chmod 0755 "$outside_platform/somewhere"
ln -s "$outside_platform" "$managed_root/versions/v1.0.0/$managed_platform"
ln -s "$managed_target" "$symlink_home/.local/bin/somewhere"
if HOME="$symlink_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer trusted a managed-looking target through an unrelated symlink\n' >&2
  exit 1
fi
[[ "$(readlink "$symlink_home/.local/bin/somewhere")" == "$managed_target" ]]
grep -q '^unrelated$' "$outside_platform/somewhere"

existing_symlink_home="$test_root/existing-symlink-home"
existing_version="$existing_symlink_home/.local/share/somewhere/versions/$version"
mkdir -p "$existing_version"
for platform in darwin-arm64 linux-arm64 linux-amd64; do
  ln -s "$test_root/build/$platform" "$existing_version/$platform"
done
if HOME="$existing_symlink_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer activated a matching existing version through an unmanaged symlink\n' >&2
  exit 1
fi
[[ ! -e "$existing_symlink_home/.local/bin/somewhere" ]]

versions_symlink_home="$test_root/versions-symlink-home"
versions_symlink_root="$versions_symlink_home/.local/share/somewhere"
outside_versions="$test_root/outside-versions"
mkdir -p "$versions_symlink_root" "$outside_versions"
ln -s "$outside_versions" "$versions_symlink_root/versions"
if HOME="$versions_symlink_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$test_root/fake-bin:$PATH" \
  "$script_dir/install.sh" --version "$version" >/dev/null 2>&1; then
  printf 'installer staged a version through an unmanaged versions symlink\n' >&2
  exit 1
fi
[[ ! -e "$outside_versions/$version" && ! -e "$versions_symlink_home/.local/bin/somewhere" ]]

for invalid_version in v1 v1.2 v01.2.3 v1.2.3-rc.1; do
  invalid_home="$test_root/invalid-${invalid_version//./-}"
  if HOME="$invalid_home" SOMEWHERE_TEST_ASSETS="$assets" PATH="$test_root/fake-bin:$PATH" \
    "$script_dir/install.sh" --version "$invalid_version" >/dev/null 2>&1; then
    printf 'installer accepted invalid stable version %s\n' "$invalid_version" >&2
    exit 1
  fi
done

printf 'installer integration tests passed\n'
