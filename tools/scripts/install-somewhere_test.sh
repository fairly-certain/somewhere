#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
installer="$script_dir/install-somewhere.sh"

fail() {
  printf 'install-somewhere_test: FAIL: %s\n' "$*" >&2
  exit 1
}

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print tolower($1)}'
  else
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  fi
}

test_root="$(mktemp -d "${TMPDIR:-/tmp}/somewhere-install-test.XXXXXX")"
trap 'rm -rf "$test_root"' EXIT

# Build a minimal tool PATH with NO `gh` and NO `sudo` to prove zero-gh / zero-sudo operation.
clean_tools="$test_root/clean-tools"
mkdir -p "$clean_tools"
for tool in sh awk sed tr cat cp mv rm ln mkdir chmod cmp grep cut head basename dirname mktemp pwd tar gzip sort curl ssh-keygen sha256sum shasum readlink wc; do
  if tool_path="$(command -v "$tool" 2>/dev/null)"; then
    ln -sf "$tool_path" "$clean_tools/$tool"
  fi
done

make_uname_mock() {
  local dir="$1" os_name="$2" arch_name="$3"
  mkdir -p "$dir"
  cat >"$dir/uname" <<EOF
#!/bin/sh
case "\${1:-}" in
  -s) printf '%s\n' '${os_name}' ;;
  -m) printf '%s\n' '${arch_name}' ;;
  *) exit 2 ;;
esac
EOF
  chmod 0755 "$dir/uname"
}

# Generate two Ed25519 keys: one trusted, one untrusted.
keys_dir="$test_root/keys"
mkdir -p "$keys_dir"
ssh-keygen -q -t ed25519 -N "" -f "$keys_dir/release_key" >/dev/null
ssh-keygen -q -t ed25519 -N "" -f "$keys_dir/untrusted_key" >/dev/null
trusted_pub="$(cat "$keys_dir/release_key.pub")"
trust_root="$keys_dir/allowed_signers"
printf 'release@fairlycertain.dev namespaces="sw-release" %s\n' "$trusted_pub" >"$trust_root"

# Helper to build a signed fixture release under a mirror root.
build_release_fixture() {
  local mirror="$1" version="$2" channel="$3" platform="$4" sign_key="$5" ns="$6"
  local build_version="${7:-$version}" build_field=""
  if [ -n "${7:-}" ]; then build_field="$(printf '"build_version": "%s",' "$build_version")"; fi
  local arch_plat="${platform//-/_}"
  local rel_dir="$mirror/releases/$version"
  local build_dir="$test_root/build-${version}-${platform}-${RANDOM}"
  mkdir -p "$rel_dir" "$build_dir" "$mirror/channels"

  cat >"$build_dir/somewhere" <<EOF
#!/bin/sh
if [ "\${1:-}" = "--version" ]; then
  printf 'somewhere %s\n' '${build_version}'
  exit 0
fi
if [ "\${1:-}" = "admin" ] && [ "\${2:-}" = "daemon" ] && [ "\${3:-}" = "install" ]; then
  if [ -n "\${SOMEWHERE_TEST_DAEMON_MARKER:-}" ]; then
    printf '%s\n' '${version}' >"\$SOMEWHERE_TEST_DAEMON_MARKER"
  fi
  exit \${SOMEWHERE_TEST_DAEMON_RC:-0}
fi
if [ "\${1:-}" = "doctor" ]; then
  if [ -n "\${SOMEWHERE_TEST_DOCTOR_MARKER:-}" ]; then
    printf '%s\n' '${version}' >"\$SOMEWHERE_TEST_DOCTOR_MARKER"
  fi
  exit \${SOMEWHERE_TEST_DOCTOR_RC:-0}
fi
exit 0
EOF
  cat >"$build_dir/swd" <<EOF
#!/bin/sh
printf '{"product":"somewhere","command":"swd","version":"%s"}\n' '${version}'
EOF
  cat >"$build_dir/sw-broker" <<EOF
#!/bin/sh
printf 'sw-broker %s\n' '${version}'
EOF
  chmod 0755 "$build_dir/somewhere" "$build_dir/swd" "$build_dir/sw-broker"

  local archive_name="somewhere_${arch_plat}.tar.gz"
  tar -C "$build_dir" -czf "$rel_dir/$archive_name" somewhere swd sw-broker

  local archive_sha sw_sha swd_sha broker_sha sw_size swd_size broker_size
  archive_sha="$(sha256_file "$rel_dir/$archive_name")"
  sw_sha="$(sha256_file "$build_dir/somewhere")"
  swd_sha="$(sha256_file "$build_dir/swd")"
  broker_sha="$(sha256_file "$build_dir/sw-broker")"
  sw_size="$(wc -c <"$build_dir/somewhere" | tr -d '[:space:]')"
  swd_size="$(wc -c <"$build_dir/swd" | tr -d '[:space:]')"
  broker_size="$(wc -c <"$build_dir/sw-broker" | tr -d '[:space:]')"

  printf '%s  %s\n' "$archive_sha" "$archive_name" >"$rel_dir/checksums.txt"
  ssh-keygen -q -Y sign -f "$sign_key" -n "$ns" "$rel_dir/checksums.txt"

  cat >"$rel_dir/release-manifest.json" <<EOF
{
  ${build_field}
  "build_date": "2026-11-28T00:00:00Z",
  "channel": "${channel}",
  "commit": "abcdef1",
  "platforms": {
    "${platform}": {
      "components": {
        "somewhere": {
          "archive": "${archive_name}",
          "archive_sha256": "${archive_sha}",
          "binary": "somewhere",
          "binary_sha256": "${sw_sha}",
          "privileged": false,
          "size": ${sw_size}
        },
        "swd": {
          "archive": "${archive_name}",
          "archive_sha256": "${archive_sha}",
          "binary": "swd",
          "binary_sha256": "${swd_sha}",
          "privileged": false,
          "size": ${swd_size}
        },
        "sw-broker": {
          "archive": "${archive_name}",
          "archive_sha256": "${archive_sha}",
          "binary": "sw-broker",
          "binary_sha256": "${broker_sha}",
          "privileged": false,
          "size": ${broker_size}
        }
      }
    }
  },
  "schema_version": 2,
  "version": "${version}"
}
EOF
  ssh-keygen -q -Y sign -f "$sign_key" -n "$ns" "$rel_dir/release-manifest.json"
  mv -f "$rel_dir/release-manifest.json.sig" "$rel_dir/release-manifest.sig"

  cat >"$mirror/channels/${channel}.json" <<EOF
{
  "channel": "${channel}",
  "version": "${version}",
  "manifest_url": "file://${rel_dir}/release-manifest.json",
  "signature_url": "file://${rel_dir}/release-manifest.sig",
  "assets_base_url": "file://${rel_dir}"
}
EOF
}

# 1. Unsupported platform fails fast before invoking curl.
bad_arch_dir="$test_root/case-bad-arch"
make_uname_mock "$bad_arch_dir/bin" "Linux" "riscv64"
cat >"$bad_arch_dir/bin/curl" <<'EOF'
#!/bin/sh
: >"$SOMEWHERE_TEST_CURL_CALLED"
exit 0
EOF
chmod 0755 "$bad_arch_dir/bin/curl"
if HOME="$bad_arch_dir/home" SOMEWHERE_TEST_CURL_CALLED="$bad_arch_dir/curl-called" \
  PATH="$bad_arch_dir/bin:$clean_tools" \
  sh "$installer" --version v0.1.0 --base-url "file://$test_root" >"$bad_arch_dir/out" 2>"$bad_arch_dir/err"; then
  fail "accepted unsupported platform linux-riscv64"
fi
if ! grep -Fq "unsupported host platform" "$bad_arch_dir/err"; then
  fail "missing unsupported platform message"
fi
if [ -e "$bad_arch_dir/curl-called" ]; then
  fail "invoked curl on unsupported host platform"
fi

# 2. Clean install on linux-amd64 via channel resolution + release-manifest.json + SSHSIG + zero gh/sudo.
mirror_v010="$test_root/mirror-v010"
build_release_fixture "$mirror_v010" "v0.1.0" "stable" "linux-amd64" "$keys_dir/release_key" "sw-release"
case_linux="$test_root/case-linux-amd64"
make_uname_mock "$case_linux/uname-bin" "Linux" "x86_64"
mkdir -p "$case_linux/home"
if ! HOME="$case_linux/home" \
  SOMEWHERE_TEST_DAEMON_MARKER="$case_linux/daemon-installed" \
  PATH="$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --base-url "file://$mirror_v010" \
    --trust-root "$trust_root" \
    --install-root "$case_linux/root" \
    --bin-dir "$case_linux/bin" >"$case_linux/out" 2>"$case_linux/err"; then
  cat "$case_linux/err" >&2
  fail "clean linux-amd64 install failed"
fi

if [ "$(readlink "$case_linux/root/current")" != "$case_linux/root/releases/v0.1.0" ]; then
  fail "current symlink does not point to releases/v0.1.0"
fi
if [ "$(readlink "$case_linux/bin/somewhere")" != "$case_linux/root/current/somewhere" ]; then
  fail "somewhere symlink target mismatch"
fi
if [ "$(readlink "$case_linux/bin/sw")" != "$case_linux/root/current/somewhere" ]; then
  fail "sw symlink target mismatch"
fi
if [ ! -x "$case_linux/root/current/swd" ] || [ ! -x "$case_linux/root/current/sw-broker" ]; then
  fail "swd or sw-broker helper missing after install"
fi
if [ "$("$case_linux/bin/somewhere" --version)" != "somewhere v0.1.0" ]; then
  fail "installed somewhere binary returned wrong version"
fi
if [ "$("$case_linux/bin/sw" --version)" != "somewhere v0.1.0" ]; then
  fail "installed sw shim returned wrong version"
fi
if [ ! -f "$case_linux/daemon-installed" ] || [ "$(cat "$case_linux/daemon-installed")" != "v0.1.0" ]; then
  fail "installer did not invoke 'somewhere admin daemon install'"
fi
if ! grep -Fq "is not currently on your PATH" "$case_linux/err"; then
  fail "expected PATH hint on stderr when bin_dir is not on PATH"
fi
if [ -e "$case_linux/home/.bashrc" ] || [ -e "$case_linux/home/.zshrc" ]; then
  fail "installer mutated shell rc files"
fi

# A promotion keeps the canary binary and publishes a newly signed stable manifest.
promoted="$test_root/promoted"
canary_version="v0.1.1-canary.4.abcdef1"
build_release_fixture "$promoted" v0.1.1 stable linux-amd64 "$keys_dir/release_key" sw-release "$canary_version"
HOME="$promoted/home" PATH="$case_linux/uname-bin:$clean_tools" \
  sh "$installer" --base-url "file://$promoted" --trust-root "$trust_root" --skip-daemon >/dev/null
[ "$("$promoted/home/.local/bin/sw" --version)" = "somewhere $canary_version" ] || fail "wrong promoted binary"

# The public workflow publishes channel-stable.json on the latest GitHub release,
# and release-manifest.json, its signature and all archives on the versioned release.
public="$test_root/public"
mkdir -p "$public/bin"
cat >"$public/bin/curl" <<'EOF'
#!/bin/sh
while [ "$1" != -o ]; do shift; done
dest="$2"
case "$3" in
  https://github.com/fairly-certain/somewhere/releases/latest/download/channel-stable.json)
    printf '{"channel":"stable","version":"v0.1.0"}' >"$dest" ;;
  'https://api.github.com/repos/fairly-certain/somewhere/releases?per_page=100&page=1')
    printf '[{"tag_name":"unrelated"},{"tag_name":"v0.1.0"}]' >"$dest" ;;
  https://github.com/fairly-certain/somewhere/releases/download/v0.1.0/*)
    cp "$PUBLIC_FIXTURE/releases/v0.1.0/${3##*/}" "$dest" ;;
  *) exit 22 ;;
esac
EOF
chmod +x "$public/bin/curl"
for channel in stable canary; do
  HOME="$public/$channel" PUBLIC_FIXTURE="$mirror_v010" PATH="$public/bin:$case_linux/uname-bin:$clean_tools" \
    sh "$installer" --channel "$channel" --trust-root "$trust_root" >/dev/null
  [ -x "$public/$channel/.local/bin/sw" ] || fail "public $channel install failed"
done
if HOME="$public/daemon-error" PUBLIC_FIXTURE="$mirror_v010" SOMEWHERE_TEST_DAEMON_RC=17 \
  PATH="$public/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" --version v0.1.0 --trust-root "$trust_root" >"$public/out" 2>"$public/err"; then
  fail "failed daemon install returned success"
fi
grep -Fq 'exited with status 17' "$public/err" || fail "lost daemon install failure"

# 3. Clean install on darwin-arm64 using checksums.txt + checksums.txt.sig + --skip-daemon.
mirror_darwin="$test_root/mirror-darwin"
build_release_fixture "$mirror_darwin" "v0.1.0" "stable" "darwin-arm64" "$keys_dir/release_key" "sw-release"
rm -f "$mirror_darwin/releases/v0.1.0/release-manifest.json" "$mirror_darwin/releases/v0.1.0/release-manifest.sig"
case_darwin="$test_root/case-darwin-arm64"
make_uname_mock "$case_darwin/uname-bin" "Darwin" "arm64"
mkdir -p "$case_darwin/home"
if ! HOME="$case_darwin/home" \
  SOMEWHERE_TEST_DAEMON_MARKER="$case_darwin/daemon-installed" \
  PATH="$case_darwin/bin:$case_darwin/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_darwin" \
    --trust-root "$trust_root" \
    --install-root "$case_darwin/root" \
    --bin-dir "$case_darwin/bin" \
    --skip-daemon >"$case_darwin/out" 2>"$case_darwin/err"; then
  cat "$case_darwin/err" >&2
  fail "clean darwin-arm64 checksums install failed"
fi
if [ "$(readlink "$case_darwin/bin/somewhere")" != "$case_darwin/root/current/somewhere" ]; then
  fail "darwin-arm64 somewhere link mismatch"
fi
if [ "$(readlink "$case_darwin/bin/sw")" != "$case_darwin/root/current/somewhere" ]; then
  fail "darwin-arm64 sw link mismatch"
fi
if [ -e "$case_darwin/daemon-installed" ]; then
  fail "--skip-daemon still invoked daemon install"
fi

# 4. Tampered archive (bad SHA-256) fails closed before touching install_root or bin_dir.
mirror_tampered="$test_root/mirror-tampered-archive"
cp -R "$mirror_v010" "$mirror_tampered"
printf 'corrupted-bytes\n' >>"$mirror_tampered/releases/v0.1.0/somewhere_linux_amd64.tar.gz"
case_tampered="$test_root/case-tampered-archive"
mkdir -p "$case_tampered"
if HOME="$case_tampered/home" PATH="$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_tampered" \
    --trust-root "$trust_root" \
    --install-root "$case_tampered/root" \
    --bin-dir "$case_tampered/bin" \
    --skip-daemon >"$case_tampered/out" 2>"$case_tampered/err"; then
  fail "accepted tampered archive with bad SHA-256"
fi
if ! grep -Fq "SHA-256 verification failed" "$case_tampered/err"; then
  fail "expected SHA-256 failure error for tampered archive"
fi
if [ -e "$case_tampered/root" ] || [ -e "$case_tampered/bin" ]; then
  fail "tampered archive run mutated install_root or bin_dir"
fi

# 5. Bad SSHSIG (signed by untrusted key) fails closed before touching install_root or bin_dir.
mirror_bad_sig="$test_root/mirror-bad-sig"
build_release_fixture "$mirror_bad_sig" "v0.1.0" "stable" "linux-amd64" "$keys_dir/untrusted_key" "sw-release"
case_bad_sig="$test_root/case-bad-sig"
mkdir -p "$case_bad_sig"
if HOME="$case_bad_sig/home" PATH="$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_bad_sig" \
    --trust-root "$trust_root" \
    --install-root "$case_bad_sig/root" \
    --bin-dir "$case_bad_sig/bin" \
    --skip-daemon >"$case_bad_sig/out" 2>"$case_bad_sig/err"; then
  fail "accepted manifest signed by untrusted SSH key"
fi
if [ -e "$case_bad_sig/root" ] || [ -e "$case_bad_sig/bin" ]; then
  fail "bad SSHSIG run mutated install_root or bin_dir"
fi

# 6. Tampered manifest after signing fails closed.
mirror_tampered_manifest="$test_root/mirror-tampered-manifest"
cp -R "$mirror_v010" "$mirror_tampered_manifest"
printf '\n' >>"$mirror_tampered_manifest/releases/v0.1.0/release-manifest.json"
case_tampered_manifest="$test_root/case-tampered-manifest"
mkdir -p "$case_tampered_manifest"
if HOME="$case_tampered_manifest/home" PATH="$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_tampered_manifest" \
    --trust-root "$trust_root" \
    --install-root "$case_tampered_manifest/root" \
    --bin-dir "$case_tampered_manifest/bin" \
    --skip-daemon >"$case_tampered_manifest/out" 2>"$case_tampered_manifest/err"; then
  fail "accepted tampered manifest whose SSHSIG no longer matches"
fi
if ! grep -Fq "SSHSIG verification failed" "$case_tampered_manifest/err"; then
  fail "expected SSHSIG verification failure error"
fi
if [ -e "$case_tampered_manifest/root" ] || [ -e "$case_tampered_manifest/bin" ]; then
  fail "tampered manifest run mutated install_root or bin_dir"
fi

# 7. Archive containing a symlink member is rejected fail-closed.
mirror_symlink="$test_root/mirror-symlink"
mkdir -p "$mirror_symlink/releases/v0.1.0" "$test_root/symlink-stage"
ln -s /bin/sh "$test_root/symlink-stage/somewhere"
tar -C "$test_root/symlink-stage" -czf "$mirror_symlink/releases/v0.1.0/somewhere_linux_amd64.tar.gz" somewhere
symlink_sha="$(sha256_file "$mirror_symlink/releases/v0.1.0/somewhere_linux_amd64.tar.gz")"
printf '%s  somewhere_linux_amd64.tar.gz\n' "$symlink_sha" >"$mirror_symlink/releases/v0.1.0/checksums.txt"
ssh-keygen -q -Y sign -f "$keys_dir/release_key" -n sw-release "$mirror_symlink/releases/v0.1.0/checksums.txt"
case_symlink="$test_root/case-symlink-tar"
mkdir -p "$case_symlink"
if HOME="$case_symlink/home" PATH="$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_symlink" \
    --trust-root "$trust_root" \
    --install-root "$case_symlink/root" \
    --bin-dir "$case_symlink/bin" \
    --skip-daemon >"$case_symlink/out" 2>"$case_symlink/err"; then
  fail "accepted tar archive containing a symlink member"
fi
if [ -e "$case_symlink/root" ] || [ -e "$case_symlink/bin" ]; then
  fail "symlink archive run mutated install_root or bin_dir"
fi

# 8. Conflicting foreign `sw` earlier on $PATH: installs `somewhere`, preserves foreign `sw`, prints loud alias warning.
case_conflict_path="$test_root/case-sw-conflict-path"
mkdir -p "$case_conflict_path/foreign-bin" "$case_conflict_path/bin" "$case_conflict_path/home"
cat >"$case_conflict_path/foreign-bin/sw" <<'EOF'
#!/bin/sh
printf 'foreign-suckless-sw\n'
EOF
chmod 0755 "$case_conflict_path/foreign-bin/sw"
if ! HOME="$case_conflict_path/home" \
  PATH="$case_conflict_path/foreign-bin:$case_conflict_path/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_v010" \
    --trust-root "$trust_root" \
    --install-root "$case_conflict_path/root" \
    --bin-dir "$case_conflict_path/bin" \
    --skip-daemon >"$case_conflict_path/out" 2>"$case_conflict_path/err"; then
  cat "$case_conflict_path/err" >&2
  fail "install failed when foreign sw existed earlier on PATH"
fi
if [ "$(readlink "$case_conflict_path/bin/somewhere")" != "$case_conflict_path/root/current/somewhere" ]; then
  fail "somewhere link not installed during PATH sw conflict"
fi
if [ -e "$case_conflict_path/bin/sw" ] || [ -L "$case_conflict_path/bin/sw" ]; then
  fail "created bin_dir/sw despite earlier foreign sw on PATH"
fi
if [ "$("$case_conflict_path/foreign-bin/sw")" != "foreign-suckless-sw" ]; then
  fail "foreign sw on PATH was modified"
fi
if ! grep -Fq "alias sw=somewhere" "$case_conflict_path/err"; then
  fail "missing loud 'alias sw=somewhere' remediation on PATH sw conflict"
fi
if ! grep -Fq "$case_conflict_path/foreign-bin/sw" "$case_conflict_path/err"; then
  fail "conflict notice did not name the conflicting foreign sw path"
fi

# 9. Unmanaged regular file at `${bin_dir}/sw`: installs `somewhere`, preserves unmanaged `sw`, prints loud alias warning.
case_conflict_bin="$test_root/case-sw-conflict-bindir"
mkdir -p "$case_conflict_bin/bin" "$case_conflict_bin/home"
cat >"$case_conflict_bin/bin/sw" <<'EOF'
#!/bin/sh
printf 'unmanaged-bindir-sw\n'
EOF
chmod 0755 "$case_conflict_bin/bin/sw"
if ! HOME="$case_conflict_bin/home" \
  PATH="$case_conflict_bin/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_v010" \
    --trust-root "$trust_root" \
    --install-root "$case_conflict_bin/root" \
    --bin-dir "$case_conflict_bin/bin" \
    --skip-daemon >"$case_conflict_bin/out" 2>"$case_conflict_bin/err"; then
  cat "$case_conflict_bin/err" >&2
  fail "install failed when unmanaged bin_dir/sw existed"
fi
if [ -L "$case_conflict_bin/bin/sw" ]; then
  fail "overwrote unmanaged bin_dir/sw with a symlink"
fi
if [ "$("$case_conflict_bin/bin/sw")" != "unmanaged-bindir-sw" ]; then
  fail "unmanaged bin_dir/sw contents were modified"
fi
if [ "$(readlink "$case_conflict_bin/bin/somewhere")" != "$case_conflict_bin/root/current/somewhere" ]; then
  fail "somewhere link missing when unmanaged bin_dir/sw existed"
fi
if ! grep -Fq "alias sw=somewhere" "$case_conflict_bin/err"; then
  fail "missing loud 'alias sw=somewhere' warning for unmanaged bin_dir/sw"
fi

# 9b. Unmanaged symlink at `${bin_dir}/sw` pointing outside install_root is preserved with loud warning.
case_conflict_symlink="$test_root/case-sw-conflict-symlink"
mkdir -p "$case_conflict_symlink/bin" "$case_conflict_symlink/home" "$case_conflict_symlink/ext"
printf '#!/bin/sh\nprintf "external-sw-link\\n"\n' >"$case_conflict_symlink/ext/other-sw"
chmod 0755 "$case_conflict_symlink/ext/other-sw"
ln -s "$case_conflict_symlink/ext/other-sw" "$case_conflict_symlink/bin/sw"
if ! HOME="$case_conflict_symlink/home" \
  PATH="$case_conflict_symlink/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_v010" \
    --trust-root "$trust_root" \
    --install-root "$case_conflict_symlink/root" \
    --bin-dir "$case_conflict_symlink/bin" \
    --skip-daemon >"$case_conflict_symlink/out" 2>"$case_conflict_symlink/err"; then
  cat "$case_conflict_symlink/err" >&2
  fail "install failed when unmanaged symlink bin_dir/sw existed"
fi
if [ "$(readlink "$case_conflict_symlink/bin/sw")" != "$case_conflict_symlink/ext/other-sw" ]; then
  fail "overwrote unmanaged symlink at bin_dir/sw"
fi
if ! grep -Fq "alias sw=somewhere" "$case_conflict_symlink/err"; then
  fail "missing loud 'alias sw=somewhere' warning for unmanaged symlink bin_dir/sw"
fi

# 10. Unmanaged file at `${bin_dir}/somewhere` must fail closed without overwriting.
case_unmanaged_somewhere="$test_root/case-unmanaged-somewhere"
mkdir -p "$case_unmanaged_somewhere/bin" "$case_unmanaged_somewhere/home"
printf 'custom-somewhere\n' >"$case_unmanaged_somewhere/bin/somewhere"
chmod 0755 "$case_unmanaged_somewhere/bin/somewhere"
if HOME="$case_unmanaged_somewhere/home" \
  PATH="$case_unmanaged_somewhere/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_v010" \
    --trust-root "$trust_root" \
    --install-root "$case_unmanaged_somewhere/root" \
    --bin-dir "$case_unmanaged_somewhere/bin" \
    --skip-daemon >"$case_unmanaged_somewhere/out" 2>"$case_unmanaged_somewhere/err"; then
  fail "overwrote unmanaged bin_dir/somewhere"
fi
if [ "$(cat "$case_unmanaged_somewhere/bin/somewhere")" != "custom-somewhere" ]; then
  fail "unmanaged bin_dir/somewhere was modified"
fi

# 11. Upgrade from v0.1.0 to v0.1.1 flips `current` atomically while preserving managed `sw` and `somewhere` links.
mirror_v011="$test_root/mirror-v011"
build_release_fixture "$mirror_v011" "v0.1.1" "stable" "linux-amd64" "$keys_dir/release_key" "sw-release"
if ! HOME="$case_linux/home" \
  SOMEWHERE_TEST_DAEMON_MARKER="$case_linux/daemon-upgraded" \
  PATH="$case_linux/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.1 \
    --base-url "file://$mirror_v011" \
    --trust-root "$trust_root" \
    --install-root "$case_linux/root" \
    --bin-dir "$case_linux/bin" >"$case_linux/upgrade.out" 2>"$case_linux/upgrade.err"; then
  cat "$case_linux/upgrade.err" >&2
  fail "upgrade from v0.1.0 to v0.1.1 failed"
fi
if [ "$(readlink "$case_linux/root/current")" != "$case_linux/root/releases/v0.1.1" ]; then
  fail "current symlink did not flip to releases/v0.1.1"
fi
if [ "$(readlink "$case_linux/root/previous")" != "$case_linux/root/releases/v0.1.0" ]; then
  fail "previous symlink does not point to releases/v0.1.0"
fi
if [ "$(readlink "$case_linux/bin/somewhere")" != "$case_linux/root/current/somewhere" ]; then
  fail "somewhere symlink changed unexpectedly on upgrade"
fi
if [ "$(readlink "$case_linux/bin/sw")" != "$case_linux/root/current/somewhere" ]; then
  fail "sw symlink was lost or changed unexpectedly on upgrade"
fi
if [ "$("$case_linux/bin/somewhere" --version)" != "somewhere v0.1.1" ]; then
  fail "upgraded somewhere binary did not report v0.1.1"
fi
if [ "$("$case_linux/bin/sw" --version)" != "somewhere v0.1.1" ]; then
  fail "upgraded sw shim did not report v0.1.1"
fi
# Ensure atomic dir symlink flip did NOT accidentally move a temp symlink into releases/v0.1.0/.
if find "$case_linux/root/releases/v0.1.0" -name 'current.new.*' | grep -q .; then
  fail "atomic dir flip leaked a temp symlink inside releases/v0.1.0"
fi

# 12. Beta channel install succeeds while stable channel rejects beta versions, and http:// is rejected.
mirror_beta="$test_root/mirror-beta"
build_release_fixture "$mirror_beta" "v0.2.0-beta.1" "beta" "linux-amd64" "$keys_dir/release_key" "sw-release"
case_beta="$test_root/case-beta"
mkdir -p "$case_beta/home"
if ! HOME="$case_beta/home" PATH="$case_beta/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --channel beta \
    --version v0.2.0-beta.1 \
    --base-url "file://$mirror_beta" \
    --trust-root "$trust_root" \
    --install-root "$case_beta/root" \
    --bin-dir "$case_beta/bin" \
    --skip-daemon >"$case_beta/out" 2>"$case_beta/err"; then
  cat "$case_beta/err" >&2
  fail "beta channel install failed for v0.2.0-beta.1"
fi
if [ "$("$case_beta/bin/somewhere" --version)" != "somewhere v0.2.0-beta.1" ]; then
  fail "beta somewhere binary did not report v0.2.0-beta.1"
fi
if HOME="$test_root/bad-url-home" PATH="$case_linux/uname-bin:$clean_tools" \
  sh "$installer" --version v0.1.0 --base-url "http://example.com/releases" --skip-daemon >/dev/null 2>&1; then
  fail "accepted insecure http:// base URL"
fi
if HOME="$test_root/bad-ver-home" PATH="$case_linux/uname-bin:$clean_tools" \
  sh "$installer" --channel stable --version v0.2.0-beta.1 --base-url "file://$mirror_beta" --skip-daemon >/dev/null 2>&1; then
  fail "accepted beta version on stable channel"
fi

# 13. Default trust root (NO --trust-root) fails closed on unsigned release-manifest.json and
#     unsigned checksums.txt BEFORE executing any downloaded binary.
mirror_unsigned="$test_root/mirror-unsigned"
cp -R "$mirror_v010" "$mirror_unsigned"
rm -f "$mirror_unsigned/releases/v0.1.0/release-manifest.sig" "$mirror_unsigned/releases/v0.1.0/checksums.txt.sig"
case_unsigned="$test_root/case-unsigned-default"
mkdir -p "$case_unsigned/home"
if HOME="$case_unsigned/home" \
  SOMEWHERE_TEST_DAEMON_MARKER="$case_unsigned/executed-canary" \
  PATH="$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_unsigned" \
    --install-root "$case_unsigned/root" \
    --bin-dir "$case_unsigned/bin" \
    --skip-daemon >"$case_unsigned/out" 2>"$case_unsigned/err"; then
  fail "default trust root accepted unsigned release-manifest.json"
fi
if ! grep -Fq "release-manifest.sig is missing" "$case_unsigned/err"; then
  cat "$case_unsigned/err" >&2
  fail "expected missing release-manifest.sig error under default trust root"
fi
if [ -e "$case_unsigned/root" ] || [ -e "$case_unsigned/bin" ] || [ -e "$case_unsigned/executed-canary" ]; then
  fail "unsigned release-manifest.json mutated state or executed binary"
fi

# Also test unsigned checksums.txt fallback under default trust root.
rm -f "$mirror_unsigned/releases/v0.1.0/release-manifest.json"
case_unsigned_cs="$test_root/case-unsigned-checksums"
mkdir -p "$case_unsigned_cs/home"
if HOME="$case_unsigned_cs/home" \
  PATH="$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_unsigned" \
    --install-root "$case_unsigned_cs/root" \
    --bin-dir "$case_unsigned_cs/bin" \
    --skip-daemon >"$case_unsigned_cs/out" 2>"$case_unsigned_cs/err"; then
  fail "default trust root accepted unsigned checksums.txt"
fi
if ! grep -Fq "checksums.txt.sig is missing" "$case_unsigned_cs/err"; then
  cat "$case_unsigned_cs/err" >&2
  fail "expected missing checksums.txt.sig error under default trust root"
fi

# 14. Conflicting foreign `sw` LATER on $PATH (after bin_dir) is STILL detected so bin_dir/sw
#     never silently shadows it; installs `somewhere` and prints loud alias remediation.
case_conflict_later="$test_root/case-sw-conflict-later"
mkdir -p "$case_conflict_later/bin" "$case_conflict_later/later-bin" "$case_conflict_later/home"
cat >"$case_conflict_later/later-bin/sw" <<'EOF'
#!/bin/sh
printf 'later-foreign-sw\n'
EOF
chmod 0755 "$case_conflict_later/later-bin/sw"
if ! HOME="$case_conflict_later/home" \
  PATH="$case_conflict_later/bin:$case_conflict_later/later-bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_v010" \
    --trust-root "$trust_root" \
    --install-root "$case_conflict_later/root" \
    --bin-dir "$case_conflict_later/bin" \
    --skip-daemon >"$case_conflict_later/out" 2>"$case_conflict_later/err"; then
  cat "$case_conflict_later/err" >&2
  fail "install failed when foreign sw existed later on PATH"
fi
if [ "$(readlink "$case_conflict_later/bin/somewhere")" != "$case_conflict_later/root/current/somewhere" ]; then
  fail "somewhere link not installed during later-PATH sw conflict"
fi
if [ -e "$case_conflict_later/bin/sw" ] || [ -L "$case_conflict_later/bin/sw" ]; then
  fail "created bin_dir/sw which silently shadowed foreign sw later on PATH"
fi
if ! grep -Fq "$case_conflict_later/later-bin/sw" "$case_conflict_later/err" \
  || ! grep -Fq "alias sw=somewhere" "$case_conflict_later/err"; then
  cat "$case_conflict_later/err" >&2
  fail "missing loud conflict notice for foreign sw later on PATH"
fi

# 15. Clean install on darwin-amd64 (Intel macOS).
mirror_darwin_amd64="$test_root/mirror-darwin-amd64"
build_release_fixture "$mirror_darwin_amd64" "v0.1.0" "stable" "darwin-amd64" "$keys_dir/release_key" "sw-release"
case_darwin_amd64="$test_root/case-darwin-amd64"
make_uname_mock "$case_darwin_amd64/uname-bin" "Darwin" "x86_64"
mkdir -p "$case_darwin_amd64/home"
if ! HOME="$case_darwin_amd64/home" \
  PATH="$case_darwin_amd64/bin:$case_darwin_amd64/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_darwin_amd64" \
    --trust-root "$trust_root" \
    --install-root "$case_darwin_amd64/root" \
    --bin-dir "$case_darwin_amd64/bin" \
    --skip-daemon >"$case_darwin_amd64/out" 2>"$case_darwin_amd64/err"; then
  cat "$case_darwin_amd64/err" >&2
  fail "clean darwin-amd64 install failed"
fi
if [ "$("$case_darwin_amd64/bin/somewhere" --version)" != "somewhere v0.1.0" ]; then
  fail "installed darwin-amd64 somewhere binary returned wrong version"
fi

# 16. Trailing empty $PATH component (`PATH="${bin_dir}:"`) means `.` ($PWD) in POSIX and must
#     detect an executable `./sw` in `$PWD` rather than silently dropping the trailing colon.
case_trailing="$test_root/case-sw-conflict-trailing-path"
mkdir -p "$case_trailing/bin" "$case_trailing/cwd" "$case_trailing/home"
for _tool in "$clean_tools"/*; do
  _base="$(basename "$_tool")"
  [ "$_base" = "sw" ] && continue
  ln -s "$_tool" "$case_trailing/bin/$_base"
done
ln -sf "$case_linux/uname-bin/uname" "$case_trailing/bin/uname"
cat >"$case_trailing/cwd/sw" <<'EOF'
#!/bin/sh
printf 'cwd-foreign-sw\n'
EOF
chmod 0755 "$case_trailing/cwd/sw"
if ! (
  cd "$case_trailing/cwd" && \
  HOME="$case_trailing/home" \
  PATH="$case_trailing/bin:" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_v010" \
    --trust-root "$trust_root" \
    --install-root "$case_trailing/root" \
    --bin-dir "$case_trailing/bin" \
    --skip-daemon >"$case_trailing/out" 2>"$case_trailing/err"
); then
  cat "$case_trailing/err" >&2
  fail "install failed when foreign ./sw existed via trailing PATH colon"
fi
if [ "$(readlink "$case_trailing/bin/somewhere")" != "$case_trailing/root/current/somewhere" ]; then
  fail "somewhere link not installed during trailing-PATH ./sw conflict"
fi
if [ -e "$case_trailing/bin/sw" ] || [ -L "$case_trailing/bin/sw" ]; then
  fail "created bin_dir/sw despite foreign ./sw on trailing empty PATH segment"
fi
if ! grep -Fq "./sw" "$case_trailing/err" \
  || ! grep -Fq "alias sw=somewhere" "$case_trailing/err"; then
  cat "$case_trailing/err" >&2
  fail "missing loud conflict notice for ./sw via trailing empty PATH segment"
fi

# 17. Canary channel resolution with canonical tag v0.1.0-canary.42.abcdef1 (mirror & GitHub API).
mirror_canary="$test_root/mirror-canary"
build_release_fixture "$mirror_canary" "v0.1.0-canary.42.abcdef1" "canary" "linux-amd64" "$keys_dir/release_key" "sw-release"
case_canary="$test_root/case-canary-channel"
mkdir -p "$case_canary/home"
if ! HOME="$case_canary/home" \
  PATH="$case_canary/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --channel canary \
    --base-url "file://$mirror_canary" \
    --trust-root "$trust_root" \
    --install-root "$case_canary/root" \
    --bin-dir "$case_canary/bin" \
    --skip-daemon >"$case_canary/out" 2>"$case_canary/err"; then
  cat "$case_canary/err" >&2
  fail "canary channel install failed for v0.1.0-canary.42.abcdef1"
fi
if [ "$("$case_canary/bin/somewhere" --version)" != "somewhere v0.1.0-canary.42.abcdef1" ]; then
  fail "canary somewhere binary returned wrong version"
fi

case_canary_pub="$test_root/case-canary-public"
mkdir -p "$case_canary_pub/bin" "$case_canary_pub/home"
cat >"$case_canary_pub/bin/curl" <<'EOF'
#!/bin/sh
while [ "$1" != -o ]; do shift; done
dest="$2"
case "$3" in
  'https://api.github.com/repos/fairly-certain/somewhere/releases?per_page=100&page=1')
    printf '[{"tag_name":"v0.1.0-canary.42.abcdef1"}]' >"$dest" ;;
  https://github.com/fairly-certain/somewhere/releases/download/v0.1.0-canary.42.abcdef1/*)
    cp "$PUBLIC_FIXTURE/releases/v0.1.0-canary.42.abcdef1/${3##*/}" "$dest" ;;
  *) exit 22 ;;
esac
EOF
chmod 0755 "$case_canary_pub/bin/curl"
if ! HOME="$case_canary_pub/home" PUBLIC_FIXTURE="$mirror_canary" \
  PATH="$case_canary_pub/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" --channel canary --trust-root "$trust_root" --skip-daemon >"$case_canary_pub/out" 2>"$case_canary_pub/err"; then
  cat "$case_canary_pub/err" >&2
  fail "public GitHub canary channel install failed for v0.1.0-canary.42.abcdef1"
fi
if [ "$("$case_canary_pub/home/.local/bin/somewhere" --version)" != "somewhere v0.1.0-canary.42.abcdef1" ]; then
  fail "public canary binary returned wrong version"
fi

# 18. PATH shadow warnings when earlier PATH entry contains another `somewhere` or `swd`.
case_shadow="$test_root/case-path-shadow"
mkdir -p "$case_shadow/shadow-bin" "$case_shadow/bin" "$case_shadow/home"
printf '#!/bin/sh\nexit 0\n' >"$case_shadow/shadow-bin/somewhere"
printf '#!/bin/sh\nexit 0\n' >"$case_shadow/shadow-bin/swd"
chmod 0755 "$case_shadow/shadow-bin/somewhere" "$case_shadow/shadow-bin/swd"
if ! HOME="$case_shadow/home" \
  PATH="$case_shadow/shadow-bin:$case_shadow/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_v010" \
    --trust-root "$trust_root" \
    --install-root "$case_shadow/root" \
    --bin-dir "$case_shadow/bin" \
    --skip-daemon >"$case_shadow/out" 2>"$case_shadow/err"; then
  cat "$case_shadow/err" >&2
  fail "install failed during PATH shadow test"
fi
if ! grep -Fq "WARNING: somewhere at $case_shadow/shadow-bin/somewhere" "$case_shadow/err"; then
  cat "$case_shadow/err" >&2
  fail "missing PATH shadow warning for somewhere"
fi
if ! grep -Fq "WARNING: swd at $case_shadow/shadow-bin/swd" "$case_shadow/err"; then
  cat "$case_shadow/err" >&2
  fail "missing PATH shadow warning for swd"
fi

# 19. Daemon install + --check-doctor (passing and failing closed).
case_doctor_ok="$test_root/case-doctor-ok"
mkdir -p "$case_doctor_ok/home"
if ! HOME="$case_doctor_ok/home" \
  SOMEWHERE_TEST_DAEMON_MARKER="$case_doctor_ok/daemon-installed" \
  SOMEWHERE_TEST_DOCTOR_MARKER="$case_doctor_ok/doctor-ran" \
  PATH="$case_doctor_ok/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_v010" \
    --trust-root "$trust_root" \
    --install-root "$case_doctor_ok/root" \
    --bin-dir "$case_doctor_ok/bin" \
    --check-doctor >"$case_doctor_ok/out" 2>"$case_doctor_ok/err"; then
  cat "$case_doctor_ok/err" >&2
  fail "--check-doctor install failed when doctor exited 0"
fi
if [ ! -f "$case_doctor_ok/daemon-installed" ] || [ ! -f "$case_doctor_ok/doctor-ran" ]; then
  fail "--check-doctor did not run both daemon install and doctor"
fi

case_doctor_fail="$test_root/case-doctor-fail"
mkdir -p "$case_doctor_fail/home"
if HOME="$case_doctor_fail/home" \
  SOMEWHERE_TEST_DOCTOR_RC=23 \
  PATH="$case_doctor_fail/bin:$case_linux/uname-bin:$clean_tools" \
  sh "$installer" \
    --version v0.1.0 \
    --base-url "file://$mirror_v010" \
    --trust-root "$trust_root" \
    --install-root "$case_doctor_fail/root" \
    --bin-dir "$case_doctor_fail/bin" \
    --check-doctor >"$case_doctor_fail/out" 2>"$case_doctor_fail/err"; then
  fail "--check-doctor succeeded even though doctor exited 23"
fi
if ! grep -Fq "exited with status 23" "$case_doctor_fail/err"; then
  cat "$case_doctor_fail/err" >&2
  fail "missing doctor exit status in --check-doctor failure message"
fi

printf 'install-somewhere tests passed\n'
