#!/bin/sh
set -eu

# Deterministic Homebrew Formula renderer for github.com/fairly-certain/homebrew-tap
# (`brew install fairly-certain/tap/somewhere`).

usage() {
  cat <<'EOF'
Usage: render-homebrew-formula.sh --version vX.Y.Z [options]

Deterministically render Formula/somewhere.rb for github.com/fairly-certain/homebrew-tap.

Options:
  --version <vX.Y.Z>              Required release version tag (e.g. v0.1.0)
  --base-url <https://...>        Base URL hosting somewhere_<os>_<arch>.tar.gz
                                  (default: https://github.com/fairly-certain/somewhere/releases/download/<version>)
  --checksums <file>              Read SHA-256 digests from checksums.txt
  --darwin-arm64-sha256 <64-hex>  SHA-256 for somewhere_darwin_arm64.tar.gz
  --darwin-amd64-sha256 <64-hex>  Optional SHA-256 for somewhere_darwin_amd64.tar.gz
  --linux-arm64-sha256 <64-hex>   SHA-256 for somewhere_linux_arm64.tar.gz
  --linux-amd64-sha256 <64-hex>   SHA-256 for somewhere_linux_amd64.tar.gz
  --output <file>                 Write atomically to <file> instead of stdout
  -h, --help                      Show this help
EOF
}

die() {
  printf 'render-homebrew-formula: %s\n' "$*" >&2
  exit 1
}

valid_version() {
  LC_ALL=C awk -v v="$1" 'BEGIN {
    if (v ~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/) exit 0
    exit 1
  }'
}

valid_sha256() {
  LC_ALL=C awk -v h="$1" 'BEGIN {
    if (length(h) == 64 && h ~ /^[0-9a-f]+$/) exit 0
    exit 1
  }'
}

valid_base_url() {
  LC_ALL=C awk -v u="$1" 'BEGIN {
    if (u !~ /^https:\/\/[A-Za-z0-9._~:/@!$&()*+,;=%-]+$/) exit 1
    if (index(u, "#{") > 0) exit 1
    exit 0
  }'
}

version=""
base_url=""
checksums_file=""
darwin_arm64_sha256=""
darwin_amd64_sha256=""
linux_arm64_sha256=""
linux_amd64_sha256=""
output_file=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || die "--version requires a value"
      version="$2"
      shift 2
      ;;
    --version=*)
      version="${1#--version=}"
      shift
      ;;
    --base-url)
      [ "$#" -ge 2 ] || die "--base-url requires a value"
      base_url="$2"
      shift 2
      ;;
    --base-url=*)
      base_url="${1#--base-url=}"
      shift
      ;;
    --checksums)
      [ "$#" -ge 2 ] || die "--checksums requires a value"
      checksums_file="$2"
      shift 2
      ;;
    --checksums=*)
      checksums_file="${1#--checksums=}"
      shift
      ;;
    --darwin-arm64-sha256)
      [ "$#" -ge 2 ] || die "--darwin-arm64-sha256 requires a value"
      darwin_arm64_sha256="$2"
      shift 2
      ;;
    --darwin-arm64-sha256=*)
      darwin_arm64_sha256="${1#--darwin-arm64-sha256=}"
      shift
      ;;
    --darwin-amd64-sha256)
      [ "$#" -ge 2 ] || die "--darwin-amd64-sha256 requires a value"
      darwin_amd64_sha256="$2"
      shift 2
      ;;
    --darwin-amd64-sha256=*)
      darwin_amd64_sha256="${1#--darwin-amd64-sha256=}"
      shift
      ;;
    --linux-arm64-sha256)
      [ "$#" -ge 2 ] || die "--linux-arm64-sha256 requires a value"
      linux_arm64_sha256="$2"
      shift 2
      ;;
    --linux-arm64-sha256=*)
      linux_arm64_sha256="${1#--linux-arm64-sha256=}"
      shift
      ;;
    --linux-amd64-sha256)
      [ "$#" -ge 2 ] || die "--linux-amd64-sha256 requires a value"
      linux_amd64_sha256="$2"
      shift 2
      ;;
    --linux-amd64-sha256=*)
      linux_amd64_sha256="${1#--linux-amd64-sha256=}"
      shift
      ;;
    --output)
      [ "$#" -ge 2 ] || die "--output requires a value"
      output_file="$2"
      shift 2
      ;;
    --output=*)
      output_file="${1#--output=}"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown argument: $1"
      ;;
  esac
done

[ -n "$version" ] || die "--version is required"
valid_version "$version" || die "invalid version '${version}' (expected vX.Y.Z)"
bare_version="${version#v}"

if [ -z "$base_url" ]; then
  base_url="https://github.com/fairly-certain/somewhere/releases/download/${version}"
fi
base_url="$(printf '%s' "$base_url" | sed 's:/*$::')"
valid_base_url "$base_url" || die "invalid --base-url '${base_url}' (must be a clean https:// URL)"

if [ -n "$checksums_file" ]; then
  [ -f "$checksums_file" ] && [ -r "$checksums_file" ] || die "cannot read checksums file: ${checksums_file}"
  parsed_sums="$(LC_ALL=C awk '
    /^[[:space:]]*$/ { next }
    NF != 2 { exit 2 }
    {
      sum = $1
      name = $2
      sub(/^\*/, "", name)
      if (length(sum) != 64 || sum !~ /^[0-9a-f]+$/) exit 3
      if (name in seen) exit 4
      seen[name] = sum
    }
    END {
      printf "%s\t%s\t%s\t%s\n", seen["somewhere_darwin_arm64.tar.gz"], seen["somewhere_darwin_amd64.tar.gz"], seen["somewhere_linux_arm64.tar.gz"], seen["somewhere_linux_amd64.tar.gz"]
    }
  ' "$checksums_file")" || die "checksums file '${checksums_file}' is malformed, has invalid digests, or contains duplicates"

  cs_darwin_arm64="$(printf '%s\n' "$parsed_sums" | awk -F '\t' '{print $1}')"
  cs_darwin_amd64="$(printf '%s\n' "$parsed_sums" | awk -F '\t' '{print $2}')"
  cs_linux_arm64="$(printf '%s\n' "$parsed_sums" | awk -F '\t' '{print $3}')"
  cs_linux_amd64="$(printf '%s\n' "$parsed_sums" | awk -F '\t' '{print $4}')"

  [ -n "$darwin_arm64_sha256" ] || darwin_arm64_sha256="$cs_darwin_arm64"
  [ -n "$darwin_amd64_sha256" ] || darwin_amd64_sha256="$cs_darwin_amd64"
  [ -n "$linux_arm64_sha256" ] || linux_arm64_sha256="$cs_linux_arm64"
  [ -n "$linux_amd64_sha256" ] || linux_amd64_sha256="$cs_linux_amd64"
fi

[ -n "$darwin_arm64_sha256" ] || die "missing SHA-256 for darwin-arm64 (pass --darwin-arm64-sha256 or --checksums)"
[ -n "$linux_arm64_sha256" ] || die "missing SHA-256 for linux-arm64 (pass --linux-arm64-sha256 or --checksums)"
[ -n "$linux_amd64_sha256" ] || die "missing SHA-256 for linux-amd64 (pass --linux-amd64-sha256 or --checksums)"

valid_sha256 "$darwin_arm64_sha256" || die "invalid --darwin-arm64-sha256 (must be 64 lowercase hex characters)"
if [ -n "$darwin_amd64_sha256" ]; then
  valid_sha256 "$darwin_amd64_sha256" || die "invalid --darwin-amd64-sha256 (must be 64 lowercase hex characters)"
fi
valid_sha256 "$linux_arm64_sha256" || die "invalid --linux-arm64-sha256 (must be 64 lowercase hex characters)"
valid_sha256 "$linux_amd64_sha256" || die "invalid --linux-amd64-sha256 (must be 64 lowercase hex characters)"

render_formula() {
  cat <<EOF
# typed: false
# frozen_string_literal: true

# Generated by cli/scripts/render-homebrew-formula.sh — do not hand-edit.
class Somewhere < Formula
  desc "Isolated compute and development environments for people and agents"
  homepage "https://somewhere.fairlycertain.dev"
  version "${bare_version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "${base_url}/somewhere_darwin_arm64.tar.gz"
      sha256 "${darwin_arm64_sha256}"
    end
EOF
  if [ -n "$darwin_amd64_sha256" ]; then
    cat <<EOF

    on_intel do
      url "${base_url}/somewhere_darwin_amd64.tar.gz"
      sha256 "${darwin_amd64_sha256}"
    end
EOF
  fi
  cat <<EOF
  end

  on_linux do
    on_arm do
      url "${base_url}/somewhere_linux_arm64.tar.gz"
      sha256 "${linux_arm64_sha256}"
    end

    on_intel do
      url "${base_url}/somewhere_linux_amd64.tar.gz"
      sha256 "${linux_amd64_sha256}"
    end
  end

  conflicts_with "sw", because: "both install a \`sw\` binary; use \`somewhere\` or \`alias sw=somewhere\` if you keep another \`sw\`"

  def install
    bin.install "somewhere"
    bin.install "swd" if File.exist?("swd")
    %w[
      sw-broker
      sw-conform
      sw-guestd
      sw-machined
      sw-vpn-helper
      sw-vpnd
    ].each do |helper|
      bin.install helper if File.exist?(helper)
    end
    bin.install_symlink bin/"somewhere" => "sw"
  end

  service do
    run [opt_bin/"swd"]
    keep_alive crashed: true
    log_path var/"log/somewhere/swd.log"
    error_log_path var/"log/somewhere/swd.err.log"
  end

  def caveats
    <<~EOS
      Somewhere installs both \`somewhere\` (guaranteed for MCP and agent configs)
      and the \`sw\` CLI shim (\`#{opt_bin}/sw\`).

      If another \`sw\` executable already exists earlier on your PATH, keep it
      untouched and add the following to your shell profile:
        alias sw=somewhere

      Start the background daemon with:
        brew services start somewhere
      or:
        somewhere admin daemon install
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/somewhere --version")
    system "#{bin}/somewhere", "--version"
  end
end
EOF
}

if [ -n "$output_file" ]; then
  out_dir="$(dirname "$output_file")"
  mkdir -p "$out_dir"
  tmp_file="$(mktemp "${output_file}.new.XXXXXX")"
  trap 'rm -f "$tmp_file"' EXIT
  render_formula >"$tmp_file"
  mv -f "$tmp_file" "$output_file"
  trap - EXIT
else
  render_formula
fi
