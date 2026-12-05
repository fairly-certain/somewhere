#!/usr/bin/env bash
# Runs the structural rules under lint/ast-grep (development-loop-plan.md, phase 2) over the
# tree in DIR, by default the repository root, after checking that ast-grep is the version
# cli/Makefile pins or newer. make ast-grep and the git hooks run it.
#
#   AST_GREP_VERSION=0.51.1 [AST_GREP=ast-grep] cli/scripts/ast-grep.sh [--cache FOLDER] [DIR]
#
# A suppression that matches nothing fails, so a mark is removed with its site.
#
# With --cache, as smoke runs it and nothing else does, a file whose bytes the rules passed
# before, at the same path, is not scanned again while the rules, this script and ast-grep are
# the same. Each file is hashed as it is on disk, whatever the index says of it (an entry
# marked assume-unchanged or skip-worktree included). The files to scan are copied, at their
# paths, into a folder of their own with sgconfig.yml and the rule folders, scanned there, and
# recorded by the hash of the copy: the bytes the scan read, so a file edited during the scan
# is never recorded under content that was not scanned. FOLDER holds the list of hashes and
# paths that passed, under a key of the ast-grep binary and version, the scan's arguments,
# this script, sgconfig.yml and every file under lint/ and the folders it names. Every rule
# matches within one file, so the files left out cannot change the result. Without --cache,
# as make ast-grep, both hooks, targeted and pre-push run it, every file is scanned;
# no environment variable turns the cache on.
set -euo pipefail

want="${AST_GREP_VERSION:?AST_GREP_VERSION names the pinned ast-grep version, as cli/Makefile sets it}"
tool="${AST_GREP:-ast-grep}"
self="$(cd "$(dirname "$0")" && pwd -P)/$(basename "$0")"
cache=""
if [[ "${1:-}" == "--cache" ]]; then
  [[ -n "${2:-}" ]] || {
    echo "ast-grep: --cache needs a folder" >&2
    exit 2
  }
  mkdir -p "$2"
  cache="$(cd "$2" && pwd -P)"
  shift 2
fi
dir="${1:-$(cd "$(dirname "$0")/../.." && pwd)}"
install="cargo install --locked ast-grep --version $want, or npm install --global @ast-grep/cli@$want"
# The scan's arguments, the ones passed and the ones in the cache's key.
scan_args=(scan --error=unused-suppression)

if ! tool_path="$(command -v "$tool" 2>/dev/null)"; then
  echo "ast-grep: $tool is not on PATH; install ast-grep $want with: $install" >&2
  exit 1
fi
have_line="$("$tool" --version 2>/dev/null || true)"
have="$(awk '{print $2}' <<<"$have_line")"
# older A B: A is an earlier version than B, compared number by number.
older() {
  awk -v a="$1" -v b="$2" 'BEGIN {
    n = split(a, x, "."); m = split(b, y, "."); if (m > n) n = m
    for (i = 1; i <= n; i++) { if (x[i] + 0 < y[i] + 0) exit 0; if (x[i] + 0 > y[i] + 0) exit 1 }
    exit 1
  }'
}
if [[ -z "$have" ]] || older "$have" "$want"; then
  echo "ast-grep: $tool is version ${have:-unknown}, older than the pinned $want; install it with: $install" >&2
  exit 1
fi
cd "$dir"
# In a git work tree the rules read the files git tracks, and the untracked ones it would add,
# in the languages the rules hold (Rust, Go, Swift, TypeScript, Bash), named one by one: ast-grep honours
# no ignore rule for a file named on its command line, so a line added to .gitignore cannot
# hide tracked code from the rules. A tree that is no git work tree, such as the pre-commit
# hook's snapshot, is walked as before.
git_() { GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git -c core.fsmonitor=false "$@"; }
languages=('*.rs' '*.go' '*.swift' '*.ts' '*.sh' '*.bash')

# rule_dirs prints the folders sgconfig.yml names, one a line, and fails when it names one
# that is not a folder or lists them in a form this does not read.
rule_dirs() {
  local dirs d
  [[ -f sgconfig.yml ]] || return 1
  grep -q '\[' sgconfig.yml && return 1
  dirs="$(sed -n -e 's/^ *- *testDir: *//p' -e 's/^ *- *//p' sgconfig.yml)"
  while IFS= read -r d; do
    [[ -z "$d" || -d "$d" ]] || return 1
  done <<<"$dirs"
  printf '%s\n' "$dirs" | sed '/^$/d'
}

# cache_key prints the key of the cache, or nothing when sgconfig.yml cannot be read.
cache_key() {
  local dirs d
  dirs="$(rule_dirs)" || return 0
  {
    printf '%s\n' "$tool_path"
    printf '%s\n' "$have_line"
    printf '%s\n' "${scan_args[@]}"
    git_ hash-object --no-filters -- "$self"
    git_ hash-object --no-filters -- sgconfig.yml
    {
      [[ -d lint ]] && find lint -type f -print
      while IFS= read -r d; do
        [[ -n "$d" ]] && find "$d" -type f -print
      done <<<"$dirs"
    } | LC_ALL=C sort -u >"$work/rules"
    paste "$work/rules" <(git_ hash-object --no-filters --stdin-paths <"$work/rules")
  } | git_ hash-object --stdin
}

run_rule_tests() {
  if grep -q '^testConfigs:' sgconfig.yml 2>/dev/null; then
    "$tool" test --skip-snapshot-tests >/dev/null || {
      "$tool" test --skip-snapshot-tests >&2
      exit 1
    }
  fi
}

key=""
if git_ rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  git_ ls-files -z --cached --others --exclude-standard --deduplicate -- "${languages[@]}" >"$work/raw"
  # The cache works line by line and hands the paths to tar: a path with a newline or a tab
  # in it, or one that starts with a dash, turns it off.
  if [[ -n "$cache" ]] && ! tr '\0\n\t' '\n\001\001' <"$work/raw" | grep -q -e $'\001' -e '^-'; then
    key="$(cache_key)"
  fi
  if [[ -z "$key" ]]; then
    while IFS= read -r -d '' f; do
      if [[ -f "$f" ]]; then
        printf '%s\0' "$f"
      fi
    done <"$work/raw" >"$work/files"
    # xargs with no input would scan the whole folder once, ignore files and all.
    if [[ -s "$work/files" ]]; then
      xargs -0 "$tool" "${scan_args[@]}" <"$work/files"
    fi
  else
    passed="$cache/passed-$key"
    key_was_cached=0
    if [[ -f "$passed" ]]; then
      key_was_cached=1
    fi
    # Each existing regular file (or symlink to one) hashed as it sits on disk now,
    # parallelised in bounded chunks into per-worker files to avoid stdout interleaving.
    : >"$work/now"
    if [[ -s "$work/raw" ]]; then
      mkdir -p "$work/chunks"
      cat >"$work/hash-chunk.sh" <<'EOF'
set -euo pipefail
chunks="$1"; shift
f=()
for p in "$@"; do
  if [[ -f "$p" ]]; then
    f+=("$p")
  fi
done
[[ ${#f[@]} -gt 0 ]] || exit 0
out="$(mktemp "$chunks/c.XXXXXX")"
list="$out.list"
printf '%s\n' "${f[@]}" >"$list"
GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git -c core.fsmonitor=false hash-object --no-filters --stdin-paths <"$list" | paste - "$list" >"$out"
rm -f "$list"
EOF
      xargs -0 -P 8 -n 256 bash "$work/hash-chunk.sh" "$work/chunks" <"$work/raw"
      for chunk in "$work/chunks"/c.*; do
        [[ -f "$chunk" ]] && cat "$chunk"
      done >"$work/now"
    fi
    : >"$work/kept"
    awk -v passed="$passed" -v kept="$work/kept" '
      BEGIN { while ((getline line < passed) > 0) ok[line] = 1 }
      { if ($0 in ok) { print > kept; next } n = index($0, "\t"); print substr($0, n + 1) }
    ' "$work/now" >"$work/todo"
    : >"$work/scanned"
    if [[ -s "$work/todo" ]]; then
      # The files to scan at their paths, with the configuration and the rules, in a folder
      # of their own; tar -h copies a symbolic link's file.
      mirror="$work/mirror"
      mkdir -p "$mirror"
      { echo sgconfig.yml; rule_dirs; cat "$work/todo"; } | tar -c -h -f - -T - | tar -x -f - -C "$mirror"
      (cd "$mirror" && tr '\n' '\0' <"$work/todo" | xargs -0 "$tool" "${scan_args[@]}")
      (cd "$mirror" && git_ hash-object --no-filters --stdin-paths <"$work/todo") >"$work/copies"
      paste "$work/copies" "$work/todo" >"$work/scanned"
    fi
    # On a new cache key (first run, or any rule/test/config/script/tool change), verify all
    # rule tests before recording the key as passed. An existing passed-$key already proved
    # these exact rule tests passed.
    if [[ "$key_was_cached" -eq 0 ]]; then
      run_rule_tests
    fi
    # Every file scanned passed: record the bytes scanned and the hits, and drop the lists of
    # other keys.
    tmp="$(mktemp "$cache/.passed.XXXXXX")"
    LC_ALL=C sort -u "$work/kept" "$work/scanned" >"$tmp"
    mv "$tmp" "$passed"
    find "$cache" -maxdepth 1 -type f -name 'passed-*' ! -name "passed-$key" -exec rm -f {} +
  fi
else
  "$tool" "${scan_args[@]}"
fi
# Without the cache (make ast-grep, git hooks, targeted, pre-push), always run the rule tests.
if [[ -z "$key" ]]; then
  run_rule_tests
fi
