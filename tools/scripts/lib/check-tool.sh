#!/usr/bin/env bash
# Builds a check tool of the development loop (sw-lane, sw-land, sw-register) from the
# committed tree of main, never a working tree, and prints the binary's path
# (docs/contributing/README.md, "Requests and grants"). The pre-commit hook, the merge queue and
# make land, land-check and lane-grant run it.
#
#   [GO=go] tools/scripts/lib/check-tool.sh COMMON_GIT_DIR TOOL
#
# The tree is main's tools/ (with main's clients/cli/ beside it when present, for the local
# replace directive in tools/go.mod), exported with git archive into somewhere/build/<key> of
# the common git directory, so no untracked or modified file, no go.work, no vendor folder can
# enter the build. Go runs with GOWORK=off, GOFLAGS=-mod=readonly, GOENV=off and no other GO*
# setting of the caller's but its caches; the toolchain is the one the committed go.mod selects.
# git runs with no system or global configuration and no replace objects, so no setting changes
# the tree exported.
set -euo pipefail

common="${1:?usage: check-tool.sh COMMON_GIT_DIR TOOL}"
tool="${2:?usage: check-tool.sh COMMON_GIT_DIR TOOL}"
case "$tool" in
sw-lane | sw-land | sw-register) ;;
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
# The commit refs/heads/main names, the one the merge queue fast-forwards, whatever the primary
# checkout has checked out. Resolve commit, tools tree and tool entrypoint in one rev-parse
# on the common happy path, falling back to specific diagnostics on any missing ref/path.
if resolved="$(safe_git rev-parse --verify --quiet 'refs/heads/main^{commit}' 'refs/heads/main:tools' "refs/heads/main:tools/cmd/$tool/main.go" 2>/dev/null)"; then
  {
    IFS= read -r main
    IFS= read -r tree
  } <<<"$resolved"
else
  main="$(safe_git rev-parse --verify --quiet 'refs/heads/main^{commit}')" || {
    echo "check-tool: the repository $primary has no branch main" >&2
    exit 1
  }
  if ! safe_git cat-file -e "$main:tools/cmd/$tool/main.go" 2>/dev/null; then
    echo "check-tool: main ($main) has no tools/cmd/$tool/main.go" >&2
    exit 1
  fi
  tree="$(safe_git rev-parse --verify --quiet "$main:tools")" || {
    echo "check-tool: main ($main) has no tools/" >&2
    exit 1
  }
fi
cli_tree="$(safe_git rev-parse --verify --quiet "$main:clients/cli" 2>/dev/null || true)"
key="$tree"
if [[ -n "$cli_tree" ]]; then
  key="${tree:0:20}-${cli_tree:0:20}"
fi
echo "check-tool: $tool from main at ${main:0:12}" >&2
cache_root="$common/somewhere"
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
