#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
renderer="$script_dir/render-homebrew-formula.sh"

fail() {
  printf 'render-homebrew-formula_test: FAIL: %s\n' "$*" >&2
  exit 1
}

test_root="$(mktemp -d "${TMPDIR:-/tmp}/somewhere-brew-test.XXXXXX")"
trap 'rm -rf "$test_root"' EXIT

sha_darwin_arm64="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
sha_linux_arm64="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
sha_linux_amd64="cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
base_url="https://github.com/fairly-certain/somewhere/releases/download/v0.1.0"

# 1. Deterministic output across repeated runs.
out1="$test_root/run1.rb"
out2="$test_root/run2.rb"
sh "$renderer" \
  --version v0.1.0 \
  --base-url "$base_url" \
  --darwin-arm64-sha256 "$sha_darwin_arm64" \
  --linux-arm64-sha256 "$sha_linux_arm64" \
  --linux-amd64-sha256 "$sha_linux_amd64" >"$out1"

sh "$renderer" \
  --version v0.1.0 \
  --base-url "${base_url}/" \
  --darwin-arm64-sha256 "$sha_darwin_arm64" \
  --linux-arm64-sha256 "$sha_linux_arm64" \
  --linux-amd64-sha256 "$sha_linux_amd64" >"$out2"

if ! cmp -s "$out1" "$out2"; then
  fail "renderer output is not deterministic"
fi

# 2. --checksums produces identical bytes and --output writes atomically.
checksums="$test_root/checksums.txt"
cat >"$checksums" <<EOF
${sha_darwin_arm64}  somewhere_darwin_arm64.tar.gz
${sha_linux_arm64}  *somewhere_linux_arm64.tar.gz
${sha_linux_amd64}  somewhere_linux_amd64.tar.gz
EOF

out3="$test_root/Formula/somewhere.rb"
sh "$renderer" \
  --version v0.1.0 \
  --base-url "$base_url" \
  --checksums "$checksums" \
  --output "$out3"

if ! cmp -s "$out1" "$out3"; then
  fail "--checksums + --output output differs from explicit SHA-256 flags"
fi

# 3. Verify all required Homebrew formula fields and contracts.
for expected in \
  'class Somewhere < Formula' \
  'homepage "https://somewhere.fairlycertain.dev"' \
  'version "0.1.0"' \
  'license "Apache-2.0"' \
  "url \"${base_url}/somewhere_darwin_arm64.tar.gz\"" \
  "sha256 \"${sha_darwin_arm64}\"" \
  "url \"${base_url}/somewhere_linux_arm64.tar.gz\"" \
  "sha256 \"${sha_linux_arm64}\"" \
  "url \"${base_url}/somewhere_linux_amd64.tar.gz\"" \
  "sha256 \"${sha_linux_amd64}\"" \
  'conflicts_with "sw"' \
  'bin.install "somewhere"' \
  'bin.install "swd" if File.exist?("swd")' \
  'sw-broker' \
  'bin.install_symlink bin/"somewhere" => "sw"' \
  'service do' \
  'run [opt_bin/"swd"]' \
  'alias sw=somewhere' \
  'test do' \
  'system "#{bin}/somewhere", "--version"'; do
  if ! grep -Fq "$expected" "$out3"; then
    fail "rendered formula missing expected snippet: $expected"
  fi
done

# 4. Syntax check with ruby -c when ruby is available.
if command -v ruby >/dev/null 2>&1; then
  if ! ruby -c "$out3" >/dev/null; then
    fail "rendered formula failed ruby -c syntax check"
  fi
else
  # Structural sanity fallback when ruby is absent: verify class/def/do/end counts match outside comments/heredocs.
  open_blocks="$(awk '
    /<<~EOS/ { in_doc = 1; next }
    in_doc && /^[[:space:]]*EOS[[:space:]]*$/ { in_doc = 0; next }
    in_doc || /^[[:space:]]*#/ { next }
    /^[[:space:]]*(class |def |.* do([[:space:]]|$))/ { c++ }
    END { print c + 0 }
  ' "$out3")"
  close_blocks="$(awk '
    /<<~EOS/ { in_doc = 1; next }
    in_doc && /^[[:space:]]*EOS[[:space:]]*$/ { in_doc = 0; next }
    in_doc || /^[[:space:]]*#/ { next }
    /^[[:space:]]*end([[:space:]]|$)/ { c++ }
    END { print c + 0 }
  ' "$out3")"
  if [ "$open_blocks" -ne "$close_blocks" ] || [ "$open_blocks" -lt 8 ]; then
    fail "Ruby block count mismatch (open=${open_blocks}, close=${close_blocks})"
  fi
fi

# 5. Input validation: malformed versions must be rejected.
for bad_ver in "0.1.0" "v1" "v1.2" "v01.2.3" "v1.2.3-rc.1" 'v1.2.3"bad'; do
  if sh "$renderer" \
    --version "$bad_ver" \
    --darwin-arm64-sha256 "$sha_darwin_arm64" \
    --linux-arm64-sha256 "$sha_linux_arm64" \
    --linux-amd64-sha256 "$sha_linux_amd64" >/dev/null 2>&1; then
    fail "accepted malformed version: $bad_ver"
  fi
done

# 6. Input validation: non-64-hex SHA-256 digests must be rejected.
for bad_sha in \
  "abcd" \
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" \
  "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg" \
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; do
  if sh "$renderer" \
    --version v0.1.0 \
    --darwin-arm64-sha256 "$bad_sha" \
    --linux-arm64-sha256 "$sha_linux_arm64" \
    --linux-amd64-sha256 "$sha_linux_amd64" >/dev/null 2>&1; then
    fail "accepted invalid SHA-256: $bad_sha"
  fi
done

# 7. Input validation: missing platform SHA-256 must be rejected.
if sh "$renderer" \
  --version v0.1.0 \
  --darwin-arm64-sha256 "$sha_darwin_arm64" \
  --linux-arm64-sha256 "$sha_linux_arm64" >/dev/null 2>&1; then
  fail "accepted missing linux-amd64 SHA-256"
fi

# 8. Input validation: duplicate checksums rows must be rejected.
dup_checksums="$test_root/dup-checksums.txt"
cat >"$dup_checksums" <<EOF
${sha_darwin_arm64}  somewhere_darwin_arm64.tar.gz
${sha_darwin_arm64}  somewhere_darwin_arm64.tar.gz
${sha_linux_arm64}  somewhere_linux_arm64.tar.gz
${sha_linux_amd64}  somewhere_linux_amd64.tar.gz
EOF
if sh "$renderer" --version v0.1.0 --checksums "$dup_checksums" >/dev/null 2>&1; then
  fail "accepted duplicate row in checksums file"
fi

# 9. Input validation: insecure or Ruby-injecting --base-url must be rejected.
for bad_url in \
  "http://example.com/releases" \
  'https://example.com/#{system("id")}' \
  'https://example.com/"bad' \
  'https://example.com/with space'; do
  if sh "$renderer" \
    --version v0.1.0 \
    --base-url "$bad_url" \
    --darwin-arm64-sha256 "$sha_darwin_arm64" \
    --linux-arm64-sha256 "$sha_linux_arm64" \
    --linux-amd64-sha256 "$sha_linux_amd64" >/dev/null 2>&1; then
    fail "accepted invalid base URL: $bad_url"
  fi
done

# 10. Optional --darwin-amd64-sha256 (and 4-platform --checksums) emits on_intel inside on_macos.
sha_darwin_amd64="dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
out_intel="$test_root/intel.rb"
sh "$renderer" \
  --version v0.1.0 \
  --base-url "$base_url" \
  --darwin-arm64-sha256 "$sha_darwin_arm64" \
  --darwin-amd64-sha256 "$sha_darwin_amd64" \
  --linux-arm64-sha256 "$sha_linux_arm64" \
  --linux-amd64-sha256 "$sha_linux_amd64" >"$out_intel"
for expected in \
  "url \"${base_url}/somewhere_darwin_arm64.tar.gz\"" \
  "url \"${base_url}/somewhere_darwin_amd64.tar.gz\"" \
  "sha256 \"${sha_darwin_amd64}\""; do
  if ! grep -Fq "$expected" "$out_intel"; then
    fail "4-platform formula missing expected snippet: $expected"
  fi
done
checksums_4="$test_root/checksums-4.txt"
cat >"$checksums_4" <<EOF
${sha_darwin_arm64}  somewhere_darwin_arm64.tar.gz
${sha_darwin_amd64}  somewhere_darwin_amd64.tar.gz
${sha_linux_arm64}  somewhere_linux_arm64.tar.gz
${sha_linux_amd64}  somewhere_linux_amd64.tar.gz
EOF
out_intel_cs="$test_root/intel-cs.rb"
sh "$renderer" \
  --version v0.1.0 \
  --base-url "$base_url" \
  --checksums "$checksums_4" >"$out_intel_cs"
if ! cmp -s "$out_intel" "$out_intel_cs"; then
  fail "4-platform --checksums output differs from explicit flags"
fi
if sh "$renderer" \
  --version v0.1.0 \
  --darwin-arm64-sha256 "$sha_darwin_arm64" \
  --darwin-amd64-sha256 "not-a-sha" \
  --linux-arm64-sha256 "$sha_linux_arm64" \
  --linux-amd64-sha256 "$sha_linux_amd64" >/dev/null 2>&1; then
  fail "accepted invalid --darwin-amd64-sha256"
fi

printf 'render-homebrew-formula tests passed\n'
