#!/usr/bin/env bash
# Cached runner for make eval-quick (scripted agent evaluation against forged-harness).
# Keyed by the SHA-256 of the compiled sw-eval binary, the swd-harness binary, the task
# files under tools/internal/eval/tasks and the host name/OS/arch. A cache hit rewrites only the
# recorded commit to SCORECARD_COMMIT and appends the lines to SCORECARD, so scorecard-check
# still checks every line against the current thresholds and known-failures files.
# Set SOMEWHERE_EVAL_FRESH=1 or SOMEWHERE_EVAL_HOOK=<hook> to bypass the cache.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cli_dir="$(cd "$script_dir/.." && pwd)"
# shellcheck source=lib/portable.sh
source "$script_dir/lib/portable.sh"

: "${SOMEWHERE_SWD_HARNESS:?SOMEWHERE_SWD_HARNESS must name the swd-harness binary}"
: "${SCORECARD:?SCORECARD must name the output scorecard file}"
: "${SCORECARD_COMMIT:?SCORECARD_COMMIT must name the commit}"
: "${EVAL_STATE:=$cli_dir/bin/eval-state}"
: "${SOMEWHERE_EVAL_HOOK:=}"
: "${SOMEWHERE_EVAL_FRESH:=0}"
: "${SOMEWHERE_EVAL_CACHE_DIR:=${XDG_CACHE_HOME:-$HOME/.cache}/somewhere/scorecard-eval}"

mkdir -p "$EVAL_STATE" "$(dirname "$SCORECARD")" "$cli_dir/bin"

# forged-harness rejects Unix socket paths over 103 bytes, so clamp a deeply nested TMPDIR.
eval_tmpdir="${TMPDIR:-}"
if [ "${#eval_tmpdir}" -gt 40 ]; then
  export TMPDIR=/tmp
fi

repo_root="$(cd "$cli_dir/.." && pwd)"
target_dir="${CARGO_TARGET_DIR:-$repo_root/target}"
[[ "$target_dir" = /* ]] || target_dir="$repo_root/$target_dir"
eval_bin="${SOMEWHERE_EVAL_BIN:-$target_dir/debug/sw-eval}"
cli_bin="${SOMEWHERE_EVAL_CLI_BIN:-$target_dir/debug/somewhere}"
build_pkgs=()
if [ -z "${SOMEWHERE_EVAL_BIN:-}" ]; then
  build_pkgs+=(-p sw-eval --bin sw-eval)
fi
if [ -z "${SOMEWHERE_EVAL_CLI_BIN:-}" ]; then
  build_pkgs+=(-p sw-client-cli --bin somewhere)
fi
if [ "${#build_pkgs[@]}" -gt 0 ]; then
  (cd "$repo_root" && cargo build --locked --quiet "${build_pkgs[@]}")
fi

cli_shim_dir="$(mktemp -d)"
tmp_out=
cleanup() {
  rm -rf "$cli_shim_dir"
  if [ -n "$tmp_out" ]; then
    rm -f "$tmp_out"
  fi
}
trap cleanup EXIT
ln -s "$cli_bin" "$cli_shim_dir/sw"
export PATH="$cli_shim_dir:$PATH"

if [ -n "$SOMEWHERE_EVAL_HOOK" ]; then
  dir="$(
    SOMEWHERE_SCORECARD_COMMIT="$SCORECARD_COMMIT" \
    SOMEWHERE_SWD_HARNESS="$SOMEWHERE_SWD_HARNESS" \
      "$eval_bin" run --all --trials 1 --mode model --hook "$SOMEWHERE_EVAL_HOOK" --state "$EVAL_STATE" --print-dir
  )"
  [ -n "$dir" ]
  SOMEWHERE_SCORECARD_COMMIT="$SCORECARD_COMMIT" "$eval_bin" scorecard --out "$SCORECARD" "$dir"
  exit 0
fi

key_inputs() {
  printf 'v2 %s %s %s\n' "$(uname -s)" "$(uname -m)" "$(hostname)"
  sha256 "$eval_bin" "$cli_bin" "$SOMEWHERE_SWD_HARNESS" | awk '{print $1}'
  for dir_path in "$repo_root/tools/internal/eval/tasks" "$repo_root/clients/assets/skills"; do
    if [ -d "$dir_path" ]; then
      find "$dir_path" -type f | LC_ALL=C sort | while IFS= read -r f; do
        printf '%s ' "${f#"$repo_root"/}"
        sha256 "$f" | awk '{print $1}'
      done
    fi
  done
}

cache_key="$(key_inputs | sha256 | awk '{print $1}')"
cache_file="$SOMEWHERE_EVAL_CACHE_DIR/$cache_key.jsonl"

if [ "$SOMEWHERE_EVAL_FRESH" != "1" ] && [ -s "$cache_file" ]; then
  echo "eval-quick: cached scripted evaluation (${cache_key:0:12}) -> $SCORECARD"
  python3 - "$cache_file" "$SCORECARD" "$SCORECARD_COMMIT" <<'PY'
import json, sys
src, dst, commit = sys.argv[1], sys.argv[2], sys.argv[3]
with open(src, "r", encoding="utf-8") as fin, open(dst, "a", encoding="utf-8") as fout:
    for line in fin:
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        obj["commit"] = commit
        fout.write(json.dumps(obj, separators=(",", ":")) + "\n")
PY
  exit 0
fi

dir="$(
  SOMEWHERE_SCORECARD_COMMIT="$SCORECARD_COMMIT" \
  SOMEWHERE_SWD_HARNESS="$SOMEWHERE_SWD_HARNESS" \
    "$eval_bin" run --all --trials 1 --state "$EVAL_STATE" --print-dir
)"
[ -n "$dir" ]

tmp_out="$(mktemp)"
SOMEWHERE_SCORECARD_COMMIT="$SCORECARD_COMMIT" "$eval_bin" scorecard --out "$tmp_out" "$dir"
cat "$tmp_out" >>"$SCORECARD"

mkdir -p "$SOMEWHERE_EVAL_CACHE_DIR"
tmp_cache="$(mktemp "$SOMEWHERE_EVAL_CACHE_DIR/.tmp.XXXXXX")"
cp "$tmp_out" "$tmp_cache"
mv "$tmp_cache" "$cache_file"
