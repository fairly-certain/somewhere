#!/usr/bin/env bash
# Builds a check tool of the development loop (sw-lane, sw-land, sw-register) from the
# committed tree of main, never a working tree, and prints the binary's path
# (docs/contributing/README.md, "Requests and grants"). The pre-commit hook, the merge queue and
# make land, land-check and lane-grant run it.
#
#   [GO=go] tools/scripts/lib/check-tool.sh COMMON_GIT_DIR TOOL
#
# When main contains the Rust crate (tools/crates/<crate>/Cargo.toml) and cargo is installed,
# main's committed tree is exported with git archive into somewhere/build/<key> and compiled
# with cargo --locked into a shared cached target directory under somewhere/cargo-target.
# Otherwise (older commits or Go-only synthetic test repositories), main's tools/ (with
# clients/cli/ beside it when present) is built with Go using GOWORK=off, GOFLAGS=-mod=readonly,
# and GOENV=off. git runs with no system or global configuration and no replace objects, so no
# setting changes the tree exported.
set -euo pipefail

common="${1:?usage: check-tool.sh COMMON_GIT_DIR TOOL}"
tool="${2:?usage: check-tool.sh COMMON_GIT_DIR TOOL}"
case "$tool" in
sw-lane) rust_crate="lane" ;;
sw-land) rust_crate="land" ;;
sw-register) rust_crate="register" ;;
*)
  echo "check-tool: $tool is not a check tool" >&2
  exit 2
  ;;
esac
primary="$(dirname "$common")"
safe_git() {
  env -u GIT_DIR -u GIT_WORK_TREE -u GIT_INDEX_FILE -u GIT_COMMON_DIR -u GIT_OBJECT_DIRECTORY \
    -u GIT_ALTERNATE_OBJECT_DIRECTORIES -u GIT_CONFIG -u GIT_CONFIG_PARAMETERS -u GIT_CONFIG_COUNT \
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_NO_REPLACE_OBJECTS=1 \
    git -C "$primary" -c core.attributesFile=/dev/null -c core.fsmonitor=false "$@"
}
main="$(safe_git rev-parse --verify --quiet 'refs/heads/main^{commit}')" || {
  echo "check-tool: the repository $primary has no branch main" >&2
  exit 1
}
cache_root="$common/somewhere"

# Prefer the Rust crate on main when present and cargo is available.
if command -v cargo >/dev/null 2>&1 && safe_git cat-file -e "$main:tools/crates/$rust_crate/Cargo.toml" 2>/dev/null; then
  crates_tree="$(safe_git rev-parse --verify --quiet "$main:tools/crates")"
  lock_blob="$(safe_git rev-parse --verify --quiet "$main:Cargo.lock" 2>/dev/null || printf 'nolock')"
  lanes_blob="$(safe_git rev-parse --verify --quiet "$main:tools/internal/lane/lanes.toml" 2>/dev/null || printf 'nolanes')"
  core_tree="$(safe_git rev-parse --verify --quiet "$main:core" 2>/dev/null || printf 'nocore')"
  key="rs-${crates_tree:0:12}-${lock_blob:0:8}-${lanes_blob:0:8}-${core_tree:0:8}"
  echo "check-tool: $tool (rust) from main at ${main:0:12}" >&2
  build="$cache_root/build/$key"
  bin="$cache_root/bin/$tool-$key"
  if [[ -x "$bin" ]]; then
    printf '%s\n' "$bin"
    exit 0
  fi
  if [[ ! -d "$build" ]]; then
    mkdir -p "$cache_root/build"
    partial="$(mktemp -d "$cache_root/build/.partial.XXXXXX")"
    trap 'rm -rf "$partial"' EXIT
    safe_git archive --format=tar "$main" | tar -x -C "$partial"
    mv "$partial" "$build" 2>/dev/null || rm -rf "$partial"
    trap - EXIT
  fi
  mkdir -p "$cache_root/bin" "$cache_root/cargo-target"
  partial_bin="$bin.partial.$$"
  (
    cd "$build" && env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" \
      CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}" \
      RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}" \
      cargo build --locked --quiet --target-dir "$cache_root/cargo-target" -p "$tool" --bin "$tool"
  ) >&2
  cp "$cache_root/cargo-target/debug/$tool" "$partial_bin"
  chmod 0755 "$partial_bin"
  mv "$partial_bin" "$bin"
  find "$cache_root/build" -mindepth 1 -maxdepth 1 -type d ! -name "$key" ! -name '.partial.*' -mmin +1440 -exec rm -rf {} + 2>/dev/null || true
  printf '%s\n' "$bin"
  exit 0
fi

# Fallback for commits or synthetic repositories with Go-only check tools.
if ! safe_git cat-file -e "$main:tools/cmd/$tool/main.go" 2>/dev/null; then
  echo "check-tool: main ($main) has neither tools/crates/$rust_crate/Cargo.toml nor tools/cmd/$tool/main.go" >&2
  exit 1
fi
tree="$(safe_git rev-parse --verify --quiet "$main:tools")" || {
  echo "check-tool: main ($main) has no tools/" >&2
  exit 1
}
cli_tree="$(safe_git rev-parse --verify --quiet "$main:clients/cli" 2>/dev/null || true)"
key="$tree"
if [[ -n "$cli_tree" ]]; then
  key="${tree:0:20}-${cli_tree:0:20}"
fi
echo "check-tool: $tool from main at ${main:0:12}" >&2
build="$cache_root/build/$key"
bin="$cache_root/bin/$tool-$key"
if [[ -x "$bin" ]]; then
  printf '%s\n' "$bin"
  exit 0
fi
if [[ ! -d "$build" ]]; then
  mkdir -p "$cache_root/build"
  partial="$(mktemp -d "$cache_root/build/.partial.XXXXXX")"
  trap 'rm -rf "$partial"' EXIT
  if [[ -n "$cli_tree" ]]; then
    mkdir -p "$partial/tools" "$partial/clients/cli"
    safe_git archive --format=tar "$tree" | tar -x -C "$partial/tools"
    safe_git archive --format=tar "$cli_tree" | tar -x -C "$partial/clients/cli"
  else
    safe_git archive --format=tar "$tree" | tar -x -C "$partial"
  fi
  mv "$partial" "$build" 2>/dev/null || rm -rf "$partial"
  trap - EXIT
fi
build_dir="$build"
if [[ -n "$cli_tree" ]]; then
  build_dir="$build/tools"
fi
go="${GO:-go}"
gocache="$("$go" env GOCACHE)"
gomodcache="$("$go" env GOMODCACHE)"
gopath="$("$go" env GOPATH)"
mkdir -p "$cache_root/bin"
partial_bin="$bin.partial.$$"
(cd "$build_dir" && env -i PATH="$PATH" HOME="$HOME" TMPDIR="${TMPDIR:-/tmp}" \
  GOCACHE="$gocache" GOMODCACHE="$gomodcache" GOPATH="$gopath" \
  GOWORK=off GOFLAGS=-mod=readonly GOENV=off GOTOOLCHAIN=auto CGO_ENABLED=0 \
  GOPROXY=https://proxy.golang.org,direct GOSUMDB=sum.golang.org \
  "$go" build -buildvcs=false -trimpath -o "$partial_bin" "./cmd/$tool") >&2
mv "$partial_bin" "$bin"
# Keep the newest few trees' sources and binaries; older ones are rebuilt when needed.
find "$cache_root/build" -mindepth 1 -maxdepth 1 -type d ! -name "$key" ! -name '.partial.*' -mmin +1440 -exec rm -rf {} + 2>/dev/null || true
printf '%s\n' "$bin"
