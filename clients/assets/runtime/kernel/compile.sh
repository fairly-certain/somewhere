#!/usr/bin/env bash
set -euo pipefail
architecture="${1:?missing kernel architecture}"
forge_arch="${2:?missing artifact architecture}"
[[ "$architecture" == x86_64 && "$forge_arch" == amd64 || "$architecture" == arm64 && "$forge_arch" == arm64 ]] || exit 2
mkdir -p /build /artifacts
python3 /inputs/features.py render --features /inputs/features.json --arch "$forge_arch" --config /inputs/forge.config
ARCH="$architecture" scripts/kconfig/merge_config.sh -m -O /build /inputs/upstream.config /inputs/forge.config
make O=/build ARCH="$architecture" olddefconfig
python3 /inputs/features.py check --features /inputs/features.json --arch "$forge_arch" --config /build/.config
if [[ "$architecture" == x86_64 ]]; then
  make O=/build ARCH="$architecture" -j4 vmlinux
  objcopy --strip-debug /build/vmlinux /artifacts/kernel
else
  make O=/build ARCH="$architecture" -j4 Image
  cp /build/arch/arm64/boot/Image /artifacts/kernel
fi
cp /build/.config /artifacts/kernel.config
cp COPYING /artifacts/COPYING
dpkg-query -W -f='${binary:Package}\t${Version}\n' | LC_ALL=C sort >/artifacts/build-packages.txt
make --no-print-directory -s O=/build ARCH="$architecture" kernelrelease >/artifacts/kernel-release.txt
chmod 0755 /artifacts
chmod 0644 /artifacts/*
