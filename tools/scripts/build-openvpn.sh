#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: ./tools/scripts/build-openvpn.sh [OUTPUT_DIR]

Build OpenVPN for this Mac with OpenSSL, LZO and LZ4 linked in, so the binary the
native gateway's root helper runs loads only macOS system libraries. Sources are
pinned below by version and SHA-256. OUTPUT_DIR defaults to dist/openvpn.

To update: change a version, put the new release's SHA-256 beside it, and check the
release signature first (see docs/proposals/vpn/work-vpn-installable-gateway-plan.md,
"Bundled OpenVPN").
EOF
}

# Pins. OpenSSL stays on the 3.5 long-term support series, supported to April 2030.
openvpn_version="2.7.8"
openvpn_sha256="c070d1d2440b5a6fca6c2c68645c98cd492116ac36ef4f0946177115532c8e36"
openssl_version="3.5.9"
openssl_sha256="603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a"
lzo_version="2.10"
lzo_sha256="c0f892943208266f9b6543b3ae308fab6284c5c90e627931446fb49b4221a072"
lz4_version="1.10.0"
lz4_sha256="537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b"

case "${1:-}" in
  -h | --help) usage; exit 0 ;;
esac
[ "$(uname -s)" = Darwin ] || { echo "build-openvpn: macOS only" >&2; exit 1; }

repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
output="${1:-$repo_root/dist/openvpn}"
# Outside the repository, or OpenVPN's version string picks up this repository's commit.
work="$(mktemp -d "${TMPDIR:-/tmp}/somewhere-openvpn.XXXXXX")"
trap 'rm -rf "$work"' EXIT
cache="${XDG_CACHE_HOME:-$HOME/.cache}/somewhere/openvpn-sources"
prefix="$work/prefix"
jobs="$(sysctl -n hw.ncpu)"
export MACOSX_DEPLOYMENT_TARGET=14.0

# fetch downloads a source once and refuses it unless it matches its pin.
fetch() {
  local url=$1 file=$2 sha=$3
  mkdir -p "$cache"
  if [ ! -f "$cache/$file" ]; then
    curl -fsSL --retry 3 -o "$cache/$file.part" "$url"
    mv "$cache/$file.part" "$cache/$file"
  fi
  if ! echo "$sha  $cache/$file" | shasum -a 256 -c - >/dev/null; then
    echo "build-openvpn: $file does not match its pinned SHA-256" >&2
    rm -f "$cache/$file"
    exit 1
  fi
}

unpack() {
  rm -rf "${work:?}/$2"
  mkdir -p "$work/$2"
  tar -xzf "$cache/$1" -C "$work/$2" --strip-components 1
}

fetch "https://github.com/openssl/openssl/releases/download/openssl-$openssl_version/openssl-$openssl_version.tar.gz" "openssl-$openssl_version.tar.gz" "$openssl_sha256"
fetch "https://www.oberhumer.com/opensource/lzo/download/lzo-$lzo_version.tar.gz" "lzo-$lzo_version.tar.gz" "$lzo_sha256"
fetch "https://github.com/lz4/lz4/archive/refs/tags/v$lz4_version.tar.gz" "lz4-$lz4_version.tar.gz" "$lz4_sha256"
fetch "https://swupdate.openvpn.net/community/releases/openvpn-$openvpn_version.tar.gz" "openvpn-$openvpn_version.tar.gz" "$openvpn_sha256"

rm -rf "$prefix"
mkdir -p "$prefix"

echo "build-openvpn: OpenSSL $openssl_version" >&2
unpack "openssl-$openssl_version.tar.gz" openssl
(cd "$work/openssl" &&
  ./Configure "darwin64-$(uname -m)-cc" no-shared no-module no-tests no-docs no-apps \
    --prefix="$prefix" --libdir=lib >/dev/null &&
  make -j"$jobs" >/dev/null && make install_sw >/dev/null 2>&1)

echo "build-openvpn: LZO $lzo_version" >&2
unpack "lzo-$lzo_version.tar.gz" lzo
(cd "$work/lzo" &&
  ./configure --prefix="$prefix" --disable-shared --enable-static >/dev/null &&
  make -j"$jobs" >/dev/null && make install >/dev/null)

echo "build-openvpn: LZ4 $lz4_version" >&2
unpack "lz4-$lz4_version.tar.gz" lz4
(cd "$work/lz4" && make -j"$jobs" -C lib liblz4.a >/dev/null &&
  cp lib/liblz4.a "$prefix/lib/" && cp lib/lz4.h lib/lz4hc.h lib/lz4frame.h "$prefix/include/")

# The prefix holds only static libraries, so configure's -llz4 check links one in.
echo "build-openvpn: OpenVPN $openvpn_version" >&2
unpack "openvpn-$openvpn_version.tar.gz" openvpn
(cd "$work/openvpn" &&
  ./configure --disable-plugins --disable-pkcs11 --enable-lzo --enable-lz4 \
    OPENSSL_CFLAGS="-I$prefix/include" OPENSSL_LIBS="$prefix/lib/libssl.a $prefix/lib/libcrypto.a" \
    LZO_CFLAGS="-I$prefix/include" LZO_LIBS="$prefix/lib/liblzo2.a" \
    LZ4_CFLAGS="-I$prefix/include" LZ4_LIBS="-llz4" \
    LDFLAGS="-L$prefix/lib" >/dev/null &&
  make -j"$jobs" >/dev/null)

binary="$work/openvpn/src/openvpn/openvpn"
# Root must never load a library a user could replace.
if otool -L "$binary" | tail -n +2 | awk '{print $1}' | grep -Ev '^/usr/lib/|^/System/Library/' >&2; then
  echo "build-openvpn: the binary links libraries outside macOS" >&2
  exit 1
fi
mkdir -p "$output"
install -m 0755 "$binary" "$output/openvpn"
strip -x "$output/openvpn"
codesign --force --sign - "$output/openvpn"
"$output/openvpn" --version | head -1
echo "openvpn $openvpn_version, OpenSSL $openssl_version, LZO $lzo_version, LZ4 $lz4_version" >"$output/VERSIONS"
echo "build-openvpn: $output/openvpn" >&2
