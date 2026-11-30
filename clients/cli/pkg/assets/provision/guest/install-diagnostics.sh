#!/usr/bin/env bash
# Pinned tools for guest agents. System Python remains the provisioning interpreter.
set -euo pipefail

uv_version=0.13.5
ruff_version=0.17.2
pyright_version=1.1.414
yq_version=4.54.1
profiler_version=4.6
case "$(dpkg --print-architecture)" in
  amd64)
    uv_arch=x86_64-unknown-linux-gnu
    uv_sha=f68d291c75783122dad58ab77def0e13f3233f358731db5d6d7e8715603b928f
    yq_arch=amd64
    yq_sha=8e34fc298390875de416e6a4afcb8cabeceb25d9aa8506c1a2f9353cf702ea5f
    profiler_arch=x64
    profiler_sha=1e79ed54d8952889a2e74f993d22ee925e3322460d4f37a2ed95bfb88585da36
    ;;
  arm64)
    uv_arch=aarch64-unknown-linux-gnu
    uv_sha=4bb69cf95ed13f23713bb7bc09f241896ea0c75b7c557e615a20604b82f9c403
    yq_arch=arm64
    yq_sha=189088da0c6429ec5178dfaab1a114805f6cab0b61b165ab236efedf1d57a71b
    profiler_arch=arm64
    profiler_sha=e9e26d2aae0d2935a0a676342c2e4612076ef15f04788c82f965d408a6659fbb
    ;;
  *) echo 'Forge diagnostics require an amd64 or arm64 Ubuntu guest' >&2; exit 1 ;;
esac

work=$(mktemp -d "${TMPDIR:-/tmp}/forge-diagnostics.XXXXXX")
trap 'rm -rf "$work"' EXIT
bin="$HOME/.local/bin"
tools="$HOME/.local/share/somewhere/tools"
mkdir -p "$bin" "$tools"
export PATH="$bin:$PATH"

fetch() {
  local url=$1 target=$2 digest=$3
  curl --fail --location --silent --show-error --retry 3 --connect-timeout 15 --max-time 300 "$url" -o "$target"
  printf '%s  %s\n' "$digest" "$target" | sha256sum --check --status
}

# The Apple image ships without APT package lists and provision-apple.sh runs no
# update of its own, so refresh them before the first install.
if ! command -v strace >/dev/null || ! command -v pidstat >/dev/null; then
  sudo -n apt-get -o DPkg::Lock::Timeout=300 update -qq
  sudo -n DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq strace sysstat
fi

if [[ ! -x "$bin/uv" || $("$bin/uv" --version) != "uv $uv_version"* ]]; then
  fetch "https://github.com/astral-sh/uv/releases/download/$uv_version/uv-$uv_arch.tar.gz" "$work/uv.tar.gz" "$uv_sha"
  mkdir "$work/uv"
  tar -xzf "$work/uv.tar.gz" --strip-components=1 -C "$work/uv"
  install -m 755 "$work/uv/uv" "$work/uv/uvx" "$bin/"
fi
# uv checks package-index hashes and installs Ruff in an isolated environment.
uv tool install --python /usr/bin/python3 --force "ruff==$ruff_version"
npm install --global --prefix "$HOME/.local" --force "pyright@$pyright_version"

if [[ ! -x "$bin/yq" || $(sha256sum "$bin/yq" | cut -d ' ' -f 1) != "$yq_sha" ]]; then
  fetch "https://github.com/mikefarah/yq/releases/download/v$yq_version/yq_linux_$yq_arch" "$work/yq" "$yq_sha"
  install -m 755 "$work/yq" "$bin/yq"
fi

profiler_dir="$tools/async-profiler-$profiler_version"
if [[ ! -x "$profiler_dir/bin/asprof" ]]; then
  fetch "https://github.com/async-profiler/async-profiler/releases/download/v$profiler_version/async-profiler-$profiler_version-linux-$profiler_arch.tar.gz" "$work/profiler.tar.gz" "$profiler_sha"
  mkdir "$work/profiler"
  tar -xzf "$work/profiler.tar.gz" --strip-components=1 -C "$work/profiler"
  mkdir -p "$profiler_dir"
  cp -a "$work/profiler/." "$profiler_dir/"
fi
ln -sfn "$profiler_dir/bin/asprof" "$bin/asprof"

for tool in uv ruff pyright yq asprof; do "$tool" --version; done
strace --version | head -n 1
pidstat -V
iostat -V
