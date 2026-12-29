#!/usr/bin/env bash
# Forge pre-commit hook. Install with `make hooks`.
#
# 1. Fix: gofmt rewrites staged Go files and re-stages them, but only files
#    with no unstaged changes, so a partial `git add -p` is never widened.
# 2. Check: every check runs on a snapshot of the index, so it judges exactly
#    what will be committed rather than the working tree. The rust check runs
#    in the checkout on its warm target when the index equals the working tree
#    for every file Cargo reads (rust_differs). When a remote sandbox is bound
#    (<git_dir>/sw-remote-dev.env, parsed as plain data) and the entire
#    working tree equals the staged index, heavy compiler checks (rust, vet,
#    lint, tidy) sync once via the primary checkout's remote-dev.sh and run
#    inside the remote sandbox after proving the remote tree hash matches the
#    staged index (unless LOCAL=1 or SOMEWHERE_IN_REMOTE_SANDBOX=1), falling back
#    locally only if remote preflight, sync, or exec transport is unavailable.
#
# Bypass once with `git commit --no-verify`. Skip named checks with, for
# example, SOMEWHERE_HOOK_SKIP="lint secrets". Checks: lane fmt vet lint tidy shell
# workflows rust ast-grep typos secrets. The lane check runs first and alone: in a lane's
# worktree it refuses a staged path that another lane owns (sw-lane check, built from the
# PRIMARY checkout's tools/, with the map tools/internal/lane/lanes.toml). Tool versions come
# from Makefile, so the hook and CI never disagree. The rust check runs cargo fmt and
# clippy for the Rust workspace crates the staged files belong to, or for every member when a
# workspace file changes; tests stay in pre-push. The ast-grep check runs the rules under
# lint/ast-grep over the whole snapshot when a staged file is in a language a rule names, or
# is a rule or sgconfig.yml.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
skip=" ${SOMEWHERE_HOOK_SKIP:-} "
skipped() { [[ "$skip" == *" $1 "* ]]; }
say() { printf 'pre-commit: %s\n' "$*" >&2; }
find_make_var() {
  local f value=""
  for f in "$root/cli/Makefile" "$root/tools/Makefile" "$root/Makefile"; do
    [[ -f "$f" ]] || continue
    value="$(sed -n "s/^$1 ?= //p" "$f" | head -n 1)"
    if [[ -n "$value" ]]; then
      printf '%s' "$value"
      return 0
    fi
  done
  return 1
}
make_var() {
  local value
  value="$(find_make_var "$1")" || { say "cannot read $1 from cli/Makefile, tools/Makefile, or Makefile"; exit 1; }
  printf '%s' "$value"
}
golangci_version="$(make_var GOLANGCI_LINT_VERSION)"
actionlint_version="$(make_var ACTIONLINT_VERSION)"
zizmor_version="$(make_var ZIZMOR_VERSION)"
gitleaks_version="$(make_var GITLEAKS_VERSION)"
typos_version="$(make_var TYPOS_VERSION)"
# Optional: a branch from before the pin has none, and its commits skip the check.
ast_grep_version="$(find_make_var AST_GREP_VERSION || true)"
# The runner beside the hooks, with the version check that names the install command.
ast_grep_runner="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/../ast-grep.sh"
# The toolchain go.mod selects, not a gofmt on PATH from another release.
gofmt=""
for mod_dir in "$root/cli" "$root/tools" "$root/clients/cli" "$root/runtime"; do
  if [[ -f "$mod_dir/go.mod" ]]; then
    gofmt="$(cd "$mod_dir" && go env GOROOT)/bin/gofmt"
    break
  fi
done
if [[ -z "$gofmt" ]]; then
  gofmt="$(go env GOROOT)/bin/gofmt"
fi

[[ -n "$(git diff --cached --name-only)" ]] || exit 0

# --- lane: path ownership, before anything slow ------------------------------
# sw-lane is built from the PRIMARY checkout's committed tools/, the folder above
# the common git directory, with the map lanes.toml built in, whatever checkout this hook file
# was loaded from: a lane's edited copy of the map or the tool cannot loosen its own check.
# (`make hooks` also points core.hooksPath at the primary checkout's hooks, so an edited
# copy of this file is not run either.) A checkout with no lane, neither SOMEWHERE_AGENT_LANE, nor a
# branch under lane/<lane>/ but lane/orchestrator/, nor a sw-lane file in its git directory,
# builds nothing: the owner is never blocked by the primary's Go code. The branch's name counts
# before the file, so emptying the file changes nothing.
common="$(git rev-parse --path-format=absolute --git-common-dir)"
primary_root="$(dirname "$common")"
primary_tools="$primary_root/tools"
lane_tool="$common/somewhere/bin/sw-lane"
has_lane=0
lane_branch="$(git symbolic-ref --quiet --short HEAD || true)"
if [[ -n "${SOMEWHERE_AGENT_LANE:-}" || -s "$(git rev-parse --absolute-git-dir)/sw-lane" ]]; then has_lane=1; fi
if [[ "$lane_branch" == lane/*/* && "$lane_branch" != lane/orchestrator/* ]]; then has_lane=1; fi
# build_lane_tool: 0 built; 1 the primary's tools/ does not build, said with the error; 2 it has
# no sw-lane, as before the check existed.
build_lane_tool() {
  local out
  if [[ ! -f "$primary_tools/cmd/sw-lane/main.go" && ! -f "$primary_tools/crates/lane/Cargo.toml" ]]; then
    say "lane: skipped: the primary checkout's tools/ ($primary_tools) has no sw-lane, as before the check"
    return 2
  fi
  # Built from the primary checkout's committed tree, not its working tree, with no go.work
  # and no caller's Go settings (tools/scripts/lib/check-tool.sh).
  if [[ ! -f "$primary_tools/scripts/lib/check-tool.sh" ]] || ! out="$(bash "$primary_tools/scripts/lib/check-tool.sh" "$common" sw-lane 2>&1)"; then
    say "lane: the primary checkout's tools/ ($primary_tools) does not build sw-lane, so this lane's commit cannot be checked:"
    printf '%s\n' "${out:-no tools/scripts/lib/check-tool.sh}" >&2
    return 1
  fi
  lane_tool="$(printf '%s\n' "$out" | tail -n 1)"
}
if [[ "$has_lane" -eq 0 ]]; then
  skipped lane || say "lane: no lane recorded, as in the primary checkout; not checked"
elif skipped lane; then
  # A skip in a lane's worktree leaves a record for the orchestrator.
  if build_lane_tool; then
    "$lane_tool" skip -C "$root" || say "lane: skipped by SOMEWHERE_HOOK_SKIP; the skip could not be recorded"
  fi
else
  status=0
  build_lane_tool || status=$?
  if [[ "$status" -eq 1 ]] || { [[ "$status" -eq 0 ]] && ! "$lane_tool" check -C "$root"; }; then
    say "failed: lane (bypass once with git commit --no-verify)"
    exit 1
  fi
fi

staged=()
while IFS= read -r -d '' file; do staged+=("$file"); done < <(git diff --cached --name-only --diff-filter=ACMR -z)
[[ ${#staged[@]} -gt 0 ]] || exit 0
# macOS ships bash 3.2: no associative arrays, and empty arrays need ${a[@]+...}.
unstaged="$(git diff --name-only)"
has_unstaged() { grep -Fxq -- "$1" <<<"$unstaged"; }

go_mod_roots=(cli clients/cli runtime tools)
go_files=() shell_files=() workflows=() tidy_mods=()
for file in "${staged[@]}"; do
  case "$file" in
    cli/*.go | clients/cli/*.go | runtime/*.go | tools/*.go) go_files+=("$file") ;;
    *.sh) shell_files+=("$file") ;;
    .github/workflows/*.yml) workflows+=("$file") ;;
  esac
  case "$file" in
    cli/go.mod | cli/go.sum) tidy_mods+=(cli) ;;
    clients/cli/go.mod | clients/cli/go.sum) tidy_mods+=(clients/cli) ;;
    runtime/go.mod | runtime/go.sum) tidy_mods+=(runtime) ;;
    tools/go.mod | tools/go.sum) tidy_mods+=(tools) ;;
  esac
done
if [[ ${#tidy_mods[@]} -gt 1 ]]; then
  dedup_tidy=()
  while IFS= read -r mod_dir; do
    [[ -n "$mod_dir" ]] && dedup_tidy+=("$mod_dir")
  done < <(printf '%s\n' "${tidy_mods[@]}" | LC_ALL=C sort -u)
  tidy_mods=("${dedup_tidy[@]}")
fi

# Rust: the workspace crates whose files are staged, deletions included. A
# workspace-wide file checks every member.
rust_files=() rust_workspace=0 all_staged=()
while IFS= read -r -d '' file; do
  all_staged+=("$file")
  case "$file" in
    Cargo.toml | Cargo.lock | clippy.toml | rustfmt.toml | deny.toml) rust_workspace=1 ;;
    *.rs | */Cargo.toml) rust_files+=("$file") ;;
  esac
done < <(git diff --cached --name-only -z)

# --- fix ------------------------------------------------------------------
if ! skipped fmt; then
  for file in ${go_files[@]+"${go_files[@]}"}; do
    if ! has_unstaged "$file" && [[ -n "$("$gofmt" -l -- "$file")" ]]; then
      "$gofmt" -w -- "$file"
      git add -- "$file"
      say "formatted and re-staged $file"
    fi
  done
fi

# --- check the index as it will be committed -------------------------------
# A stable per-repository path keeps the Go and golangci-lint caches warm.
key="$(git rev-parse --absolute-git-dir | cksum | cut -d' ' -f1)"
snapshot="${XDG_CACHE_HOME:-$HOME/.cache}/somewhere/pre-commit/$key"
rm -rf "$snapshot"
mkdir -p "$snapshot"
# The owner file names the git dir the key is the cksum of, so forge-worktree prune can tell
# an entry whose worktree is gone from one that another clone owns.
git rev-parse --absolute-git-dir >"$snapshot.owner"
# --ignore-skip-worktree-bits: an entry marked skip-worktree is in the index, so in the commit.
git checkout-index --all --ignore-skip-worktree-bits --prefix="$snapshot/"

failures=()
check() {
  local name="$1"
  shift
  skipped "$name" && return 0
  if ! "$@"; then failures+=("$name"); fi
}

# --- remote sandbox offloading (heavy compiler checks only) ---------------
# Fast host checks (lane, fmt, shell, workflows, ast-grep, typos, secrets) stay
# local on $snapshot. Heavy compiler checks (rust, vet, lint, tidy) offload to
# the worktree's bound remote sandbox via the primary checkout's trusted
# remote-dev.sh when the entire working tree equals the staged index and the
# sandbox cryptographically proves its tree hash matches `git write-tree`.

# Validate forge-remote-dev.env as plain data (never sourced): allow only blank
# lines, comments, and the 4 allowlisted KEY=VALUE lines free of shell metacharacters.
validate_remote_env_file() {
  local file="$1"
  awk '
    { sub(/\r$/, "") }
    /^[[:space:]]*$/ || /^[[:space:]]*#/ { next }
    /^(REMOTE_DEV_TARGET|REMOTE_DEV_REPO_DIR|REMOTE_DEV_BASE_SHA|WORKTREE_PATH)='\''[^'\''$`\\]*'\''$/ { next }
    /^(REMOTE_DEV_TARGET|REMOTE_DEV_REPO_DIR|REMOTE_DEV_BASE_SHA|WORKTREE_PATH)="[^"$`\\]*"$/ { next }
    /^(REMOTE_DEV_TARGET|REMOTE_DEV_REPO_DIR|REMOTE_DEV_BASE_SHA|WORKTREE_PATH)=[A-Za-z0-9._\/+-]*$/ { next }
    { exit 1 }
  ' "$file" 2>/dev/null
}

# Read KEY=VALUE from FILE as plain data (never sourced), strip one pair of
# matching surrounding single or double quotes, and validate against
# ^[A-Za-z0-9._/-]+$. Returns: 0 valid, 1 present but invalid, 2 absent.
parse_remote_env_value() {
  local file="$1" key="$2" raw
  raw="$(awk -v k="$key" '
    { sub(/\r$/, "") }
    index($0, k "=") == 1 {
      found = 1
      val = substr($0, length(k) + 2)
    }
    END {
      if (found) printf "%s", val
      else exit 2
    }
  ' "$file" 2>/dev/null)" || return $?
  case "$raw" in
    "'"*"'")
      raw="${raw#\'}"
      raw="${raw%\'}"
      ;;
    '"'*'"')
      raw="${raw#\"}"
      raw="${raw%\"}"
      ;;
  esac
  [[ "$raw" =~ ^[A-Za-z0-9._/-]+$ ]] || return 1
  printf '%s' "$raw"
}

remote_target=""
remote_repo_dir=""
remote_dev_args=()
remote_sync_state="unattempted" # unattempted | ok | failed
remote_expected_tree=""
if [[ "${SOMEWHERE_IN_REMOTE_SANDBOX:-0}" != "1" && "${LOCAL:-0}" != "1" && -f "$primary_tools/scripts/remote-dev.sh" ]]; then
  remote_env_file="$(git rev-parse --absolute-git-dir)/sw-remote-dev.env"
  if [[ -f "$remote_env_file" ]]; then
    if ! validate_remote_env_file "$remote_env_file"; then
      say "remote sandbox config has unexpected syntax; falling back to local checks"
    else
      remote_rc=0
      remote_val="$(parse_remote_env_value "$remote_env_file" REMOTE_DEV_TARGET)" || remote_rc=$?
      if [[ "$remote_rc" -eq 0 ]]; then
        remote_target="$remote_val"
        remote_rc=0
        remote_val="$(parse_remote_env_value "$remote_env_file" REMOTE_DEV_REPO_DIR)" || remote_rc=$?
        if [[ "$remote_rc" -eq 0 ]]; then
          remote_repo_dir="$remote_val"
        elif [[ "$remote_rc" -eq 1 ]]; then
          say "remote sandbox config has invalid REMOTE_DEV_REPO_DIR; falling back to local checks"
          remote_target=""
        fi
      elif [[ "$remote_rc" -eq 1 ]]; then
        say "remote sandbox config has invalid REMOTE_DEV_TARGET; falling back to local checks"
      fi
    fi
  fi
fi
if [[ -n "$remote_target" ]]; then
  remote_dev_args=(--target "$remote_target")
  if [[ -n "$remote_repo_dir" ]]; then
    remote_dev_args+=(--repo-dir "$remote_repo_dir")
  fi
fi

# Portable single-quoting (identical across bash 3.2 and bash 5.x).
shell_quote() {
  local out="'" rest="$1"
  while [[ "$rest" == *"'"* ]]; do
    out+="${rest%%\'*}'\\''"
    rest="${rest#*\'}"
  done
  printf "%s%s'" "$out" "$rest"
}

join_quoted() {
  local out="" arg
  for arg in "$@"; do
    out+="${out:+ }$(shell_quote "$arg")"
  done
  printf '%s' "$out"
}

remote_ensure_synced() {
  [[ -n "$remote_target" ]] || return 1
  case "$remote_sync_state" in
    ok) return 0 ;;
    failed) return 1 ;;
  esac
  if (cd "$root" && unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE && bash "$primary_tools/scripts/remote-dev.sh" sync "${remote_dev_args[@]}" >/dev/null); then
    remote_sync_state="ok"
    return 0
  fi
  remote_sync_state="failed"
  say "remote sandbox sync unavailable; falling back to local checks"
  return 1
}

# remote_exec_check LABEL REQUIRED_TOOL EXPECTED_TREE CMD
# Executes CMD inside the bound remote sandbox via the primary checkout's
# remote-dev.sh exec. Before printing the start marker, verifies that:
#   - REQUIRED_TOOL exists in the sandbox (exit 127 if absent),
#   - the sandbox has no untracked/ignored go.work or go.work.sum (exit 44 if present), and
#   - the sandbox's effective git tree matches EXPECTED_TREE byte-for-byte (exit 43 on mismatch).
# Only after all pass does it print the start marker (via printf format so the
# literal marker does not appear in the command text itself) and run CMD:
#   0: check ran remotely and passed
#   1: check ran remotely and failed (do NOT fall back locally)
#   2: preflight or transport failed before the check started (fall back locally)
remote_exec_check() {
  local label="$1" required_tool="$2" expected_tree="$3" cmd="$4"
  local marker="__SW_REMOTE_CHECK_STARTED=1"
  local quoted_tool quoted_tree remote_cmd log_file rc=0
  quoted_tool="$(shell_quote "$required_tool")"
  quoted_tree="$(shell_quote "$expected_tree")"
  remote_cmd="command -v $quoted_tool >/dev/null 2>&1 || { printf 'remote-check: %s not found in remote sandbox\n' $quoted_tool >&2; exit 127; }; "
  remote_cmd+="[ ! -e go.work ] && [ ! -e go.work.sum ] && [ -z \"\$(git ls-files --others -i --exclude-standard -- 'go.work' 'go.work.sum' '*/go.work' '*/go.work.sum' 'clients/cli/go.work' 'clients/cli/go.work.sum')\" ] || { printf 'remote-check: untracked or ignored go.work present in remote sandbox\n' >&2; exit 44; }; "
  remote_cmd+="tmp_idx=\"\$(mktemp /tmp/sw-idx.XXXXXX)\" || exit 43; "
  remote_cmd+="git_idx=\"\$(git rev-parse --git-path index)\" || { rm -f \"\$tmp_idx\"; exit 43; }; "
  remote_cmd+="cp -p \"\$git_idx\" \"\$tmp_idx\" && GIT_INDEX_FILE=\"\$tmp_idx\" git add -A && remote_tree=\"\$(GIT_INDEX_FILE=\"\$tmp_idx\" git write-tree)\" && rm -f \"\$tmp_idx\" || { rm -f \"\$tmp_idx\"; exit 43; }; "
  remote_cmd+="if [ \"\$remote_tree\" != $quoted_tree ]; then printf 'remote-check: sandbox tree %s does not match staged index %s\n' \"\$remote_tree\" $quoted_tree >&2; exit 43; fi; "
  remote_cmd+="printf '__SW_REMOTE_CHECK_%s=1\n' 'STARTED'; export SOMEWHERE_IN_REMOTE_SANDBOX=1; $cmd"
  log_file="$(mktemp "${TMPDIR:-/tmp}/sw-precommit-remote.XXXXXX")"
  (
    cd "$root" &&
      unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE &&
      bash "$primary_tools/scripts/remote-dev.sh" exec "${remote_dev_args[@]}" --timeout 300 -- "{ $remote_cmd; }"
  ) >"$log_file" 2>&1 || rc=$?
  if grep -Fxq -- "$marker" "$log_file"; then
    grep -Fxv -- "$marker" "$log_file" >&2 || true
    rm -f "$log_file"
    if [[ "$rc" -eq 0 ]]; then
      return 0
    fi
    return 1
  fi
  if [[ -s "$log_file" ]]; then
    cat "$log_file" >&2
  fi
  rm -f "$log_file"
  remote_sync_state="failed"
  say "$label: remote sandbox exec unavailable (exit $rc); falling back to local check"
  return 2
}

# worktree_matches_index_with_tree: true when the entire working tree ($root)
# matches the staged index (no unstaged tracked edits, no untracked files, no
# assume-unchanged or skip-worktree entries, and no ignored go.work overlays),
# and sets remote_expected_tree to `git write-tree` (honoring GIT_INDEX_FILE).
worktree_matches_index_with_tree() {
  remote_expected_tree=""
  git diff --quiet || return 1
  [[ -z "$(git ls-files --others --exclude-standard)" ]] || return 1
  [[ -z "$(git ls-files --others --ignored --exclude-standard -- go.work go.work.sum cli/go.work cli/go.work.sum clients/cli/go.work clients/cli/go.work.sum runtime/go.work runtime/go.work.sum tools/go.work tools/go.work.sum)" ]] || return 1
  local marked tree
  marked="$(git ls-files -v | { grep -E '^([a-z]|S) ' || true; } | sed -n 1p)"
  [[ -z "$marked" ]] || return 1
  tree="$(git write-tree)" || return 1
  [[ "$tree" =~ ^[0-9a-f]{40,64}$ ]] || return 1
  remote_expected_tree="$tree"
  return 0
}

go_packages_for_mod() {
  local mod_dir="$1" file rel
  for file in ${go_files[@]+"${go_files[@]}"}; do
    case "$file" in
      "$mod_dir"/*)
        rel="${file#"$mod_dir"/}"
        if [[ "$rel" == */* ]]; then
          printf './%s\n' "${rel%/*}"
        else
          printf '.\n'
        fi
        ;;
    esac
  done | LC_ALL=C sort -u
}

go_mods=()
for mod_dir in "${go_mod_roots[@]}"; do
  if [[ -n "$(go_packages_for_mod "$mod_dir")" ]]; then
    go_mods+=("$mod_dir")
  fi
done

tool_mod_dir() {
  local base="$1" d
  for d in cli tools; do
    if [[ -d "$base/$d" ]]; then
      printf '%s' "$d"
      return 0
    fi
  done
  printf '%s' "cli"
}

fmt_check() {
  local unformatted file
  unformatted="$(cd "$snapshot" && "$gofmt" -l -- "${go_files[@]}")"
  [[ -z "$unformatted" ]] && return 0
  say "staged content is not gofmt-formatted (partially staged, so not fixed automatically):"
  while IFS= read -r file; do printf '  %s\n' "$file" >&2; done <<<"$unformatted"
  say "run gofmt -w on them and stage the result"
  return 1
}
vet_check() {
  local mod_dir pkg remote_cmd="" quoted_mod quoted_pkgs rc=0 status=0
  local mod_pkgs=()
  if [[ -n "$remote_target" ]] && worktree_matches_index_with_tree && remote_ensure_synced; then
    for mod_dir in ${go_mods[@]+"${go_mods[@]}"}; do
      [[ -f "$snapshot/$mod_dir/go.mod" ]] || continue
      mod_pkgs=()
      while IFS= read -r pkg; do
        [[ -n "$pkg" ]] && mod_pkgs+=("$pkg")
      done < <(go_packages_for_mod "$mod_dir")
      [[ ${#mod_pkgs[@]} -gt 0 ]] || continue
      quoted_mod="$(shell_quote "$mod_dir")"
      quoted_pkgs="$(join_quoted "${mod_pkgs[@]}")"
      remote_cmd+="${remote_cmd:+ && }(cd $quoted_mod && go vet $quoted_pkgs)"
    done
    if [[ -n "$remote_cmd" ]]; then
      say "vet: checking in remote sandbox $remote_target"
      remote_exec_check vet go "$remote_expected_tree" "$remote_cmd" || rc=$?
      if [[ "$rc" -ne 2 ]]; then return "$rc"; fi
    fi
  fi
  for mod_dir in ${go_mods[@]+"${go_mods[@]}"}; do
    [[ -f "$snapshot/$mod_dir/go.mod" ]] || continue
    mod_pkgs=()
    while IFS= read -r pkg; do
      [[ -n "$pkg" ]] && mod_pkgs+=("$pkg")
    done < <(go_packages_for_mod "$mod_dir")
    [[ ${#mod_pkgs[@]} -gt 0 ]] || continue
    (cd "$snapshot/$mod_dir" && go vet "${mod_pkgs[@]}") || status=1
  done
  return "$status"
}
lint_check() {
  local mod_dir pkg remote_cmd="" quoted_mod quoted_pkgs quoted_tool rc=0 status=0
  local mod_pkgs=()
  if [[ -n "$remote_target" ]] && worktree_matches_index_with_tree && remote_ensure_synced; then
    quoted_tool="$(shell_quote "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${golangci_version}")"
    for mod_dir in ${go_mods[@]+"${go_mods[@]}"}; do
      [[ -f "$snapshot/$mod_dir/go.mod" ]] || continue
      mod_pkgs=()
      while IFS= read -r pkg; do
        [[ -n "$pkg" ]] && mod_pkgs+=("$pkg")
      done < <(go_packages_for_mod "$mod_dir")
      [[ ${#mod_pkgs[@]} -gt 0 ]] || continue
      quoted_mod="$(shell_quote "$mod_dir")"
      quoted_pkgs="$(join_quoted "${mod_pkgs[@]}")"
      remote_cmd+="${remote_cmd:+ && }(cd $quoted_mod && go run $quoted_tool run $quoted_pkgs)"
    done
    if [[ -n "$remote_cmd" ]]; then
      say "lint: checking in remote sandbox $remote_target"
      remote_exec_check lint go "$remote_expected_tree" "$remote_cmd" || rc=$?
      if [[ "$rc" -ne 2 ]]; then return "$rc"; fi
    fi
  fi
  for mod_dir in ${go_mods[@]+"${go_mods[@]}"}; do
    [[ -f "$snapshot/$mod_dir/go.mod" ]] || continue
    mod_pkgs=()
    while IFS= read -r pkg; do
      [[ -n "$pkg" ]] && mod_pkgs+=("$pkg")
    done < <(go_packages_for_mod "$mod_dir")
    [[ ${#mod_pkgs[@]} -gt 0 ]] || continue
    (cd "$snapshot/$mod_dir" && go run "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${golangci_version}" run "${mod_pkgs[@]}") || status=1
  done
  return "$status"
}
tidy_check() {
  local mod_dir remote_cmd="" quoted_mod rc=0 status=0
  if [[ -n "$remote_target" ]] && worktree_matches_index_with_tree && remote_ensure_synced; then
    for mod_dir in ${tidy_mods[@]+"${tidy_mods[@]}"}; do
      [[ -f "$snapshot/$mod_dir/go.mod" ]] || continue
      quoted_mod="$(shell_quote "$mod_dir")"
      remote_cmd+="${remote_cmd:+ && }(cd $quoted_mod && go mod tidy -diff)"
    done
    if [[ -n "$remote_cmd" ]]; then
      say "tidy: checking in remote sandbox $remote_target"
      remote_exec_check tidy go "$remote_expected_tree" "$remote_cmd" || rc=$?
      if [[ "$rc" -ne 2 ]]; then return "$rc"; fi
    fi
  fi
  for mod_dir in ${tidy_mods[@]+"${tidy_mods[@]}"}; do
    [[ -f "$snapshot/$mod_dir/go.mod" ]] || continue
    (cd "$snapshot/$mod_dir" && go mod tidy -diff) || status=1
  done
  return "$status"
}
shell_check() {
  local file status=0
  for file in "${shell_files[@]}"; do bash -n "$snapshot/$file" || status=1; done
  if command -v shellcheck >/dev/null 2>&1; then
    (cd "$snapshot" && shellcheck -x -e SC1091 -- "${shell_files[@]}") || status=1
  else
    say "shellcheck not installed; syntax checked only"
  fi
  return "$status"
}
workflows_check() {
  local d
  d="$(tool_mod_dir "$snapshot")"
  (cd "$snapshot/$d" && go run "github.com/rhysd/actionlint/cmd/actionlint@${actionlint_version}" -config-file ../.github/actionlint.yaml "${workflows[@]/#/../}") || return 1
  (cd "$snapshot/$d" && uvx "zizmor@${zizmor_version}" --offline --min-severity low ../.github/workflows)
}
# The Rust package that owns a path: the nearest Cargo.toml with a [package]
# name. The excluded fuzz workspace has its own lock.
rust_package() {
  local dir manifest name
  case "$1" in fuzz/*) return 0 ;; esac
  dir="$(dirname "$1")"
  while [[ "$dir" != "." && "$dir" != "/" ]]; do
    manifest="$snapshot/$dir/Cargo.toml"
    if [[ -f "$manifest" ]]; then
      name="$(sed -n '/^\[package\]/,/^\[/s/^name = "\(.*\)"$/\1/p' "$manifest")"
      if [[ -n "$name" ]]; then
        printf '%s\n' "$name"
        return 0
      fi
    fi
    dir="$(dirname "$dir")"
  done
}
rust_check() {
  local fmt_scope=(--all) clippy_scope=(--workspace) package file
  if [[ "$rust_workspace" -eq 0 ]]; then
    fmt_scope=() clippy_scope=()
    while IFS= read -r package; do
      [[ -n "$package" ]] || continue
      fmt_scope+=(-p "$package")
      clippy_scope+=(-p "$package")
    done < <(for file in "${rust_files[@]}"; do rust_package "$file"; done | LC_ALL=C sort -u)
    [[ ${#clippy_scope[@]} -gt 0 ]] || return 0
  fi
  local where="$snapshot" reason started=$SECONDS status=0 target=() clippy_env=()
  if reason="$(rust_differs)"; then
    # The snapshot keeps a target directory of its own: two copies of the workspace at two
    # paths must never share one, since Cargo judges freshness by mtime and would link the
    # other copy's newer library. It is named with --target-dir, not CARGO_TARGET_DIR: sccache
    # keys every compilation by the CARGO_ variables, so the variable would keep each
    # snapshot's registry crates from every other build's (docs/contributing/README.md,
    # "sccache for every build"). Incremental compilation is off for throwaway snapshots so
    # they stay small on disk and remain cacheable by sccache.
    target=(--target-dir "$snapshot-cargo-target")
    clippy_env=(env CARGO_INCREMENTAL=0)
    say "rust: checking the index snapshot with its own target $snapshot-cargo-target: $reason"
  else
    if [[ -n "$remote_target" ]] && worktree_matches_index_with_tree && remote_ensure_synced; then
      local quoted_fmt quoted_clippy clippy_cmd rc=0
      quoted_fmt="$(join_quoted "${fmt_scope[@]}")"
      if [[ "$rust_workspace" -eq 1 ]]; then
        clippy_cmd="if [ \"\$(uname -s)\" = Linux ]; then cargo clippy --workspace --all-targets --locked --quiet -- -D warnings; else cargo clippy --workspace --exclude sw-guestd --all-targets --locked --quiet -- -D warnings; fi"
      else
        quoted_clippy="$(join_quoted "${clippy_scope[@]}")"
        clippy_cmd="cargo clippy $quoted_clippy --all-targets --locked --quiet -- -D warnings"
      fi
      say "rust: checking in remote sandbox $remote_target ($reason)"
      remote_exec_check rust cargo "$remote_expected_tree" "cargo fmt --check $quoted_fmt && { $clippy_cmd; }" || rc=$?
      if [[ "$rc" -ne 2 ]]; then
        say "rust: took $((SECONDS - started)) s (remote)"
        return "$rc"
      fi
    fi
    where="$root"
    say "rust: checking in the checkout, on its own warm target: the index equals the working tree for every file Cargo reads ($reason)"
  fi
  if ! command -v cargo >/dev/null 2>&1; then
    say "cargo not installed; Rust checks skipped"
    return 0
  fi
  if [[ "$rust_workspace" -eq 1 && "$(uname -s)" != "Linux" ]]; then
    clippy_scope+=(--exclude sw-guestd)
  fi
  # Match Makefile's Ohm auto-wiring: share CARGO_BUILD_BUILD_DIR and, on Linux x86_64,
  # clear RUSTFLAGS so Ohm uses its bundled wild linker instead of .cargo/config.toml's mold.
  local use_wild=0
  if [[ "${RUSTUP_TOOLCHAIN:-}" == "ohm" ]]; then
    export CARGO_BUILD_BUILD_DIR="${CARGO_BUILD_BUILD_DIR:-$HOME/.cache/ohm-build-dir}"
    if [[ "$(uname -sm)" == "Linux x86_64" ]]; then
      export RUSTFLAGS=""
      use_wild=1
    fi
  fi
  # The Cargo configuration links Linux x86_64 builds with mold (docs/contributing/README.md,
  # "The mold linker"): say so here, not in a link error of the first build script.
  if [[ "$use_wild" -eq 0 && "$(uname -sm)" == "Linux x86_64" ]] && grep -qs -- 'link-arg=-fuse-ld=mold' "$where/.cargo/config.toml" &&
    ! command -v ld.mold >/dev/null 2>&1; then
    say "rust: .cargo/config.toml links Linux x86_64 builds with mold, and no ld.mold is on PATH: install it with \`sudo apt install mold\` (docs/contributing/README.md, \"The mold linker\")"
    return 1
  fi
  # A rustc wrapper the user's Cargo configuration names, such as sccache after make -C cli
  # sccache-setup, that no longer runs fails every Cargo build: say so with the ways out.
  if ! wrapper_runs; then
    return 1
  fi
  (cd "$where" && cargo fmt --check "${fmt_scope[@]}") || status=1
  if [[ "$status" -eq 0 ]]; then
    (cd "$where" && ${clippy_env[@]+"${clippy_env[@]}"} cargo clippy "${clippy_scope[@]}" ${target[@]+"${target[@]}"} --all-targets --locked --quiet -- -D warnings) || status=1
  fi
  say "rust: took $((SECONDS - started)) s"
  return "$status"
}
# wrapper_runs: true unless the rustc wrapper Cargo will use does not run: RUSTC_WRAPPER's, or
# else the [build] rustc-wrapper of ${CARGO_HOME:-~/.cargo}/config.toml. An empty RUSTC_WRAPPER
# turns it off. The same check as forge-checks' WrapperPreflight.
wrapper_runs() {
  local wrapper source
  if [[ -n "${RUSTC_WRAPPER+set}" ]]; then
    wrapper="$RUSTC_WRAPPER" source=RUSTC_WRAPPER
  else
    source="${CARGO_HOME:-$HOME/.cargo}/config.toml"
    wrapper="$(sed -n 's/^[[:space:]]*rustc-wrapper[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$source" 2>/dev/null | head -n 1)"
  fi
  [[ -n "$wrapper" ]] || return 0
  if ! command -v "$wrapper" >/dev/null 2>&1 || ! "$wrapper" --version >/dev/null 2>&1; then
    say "rust: $source makes $wrapper the rustc wrapper, and it does not run, so every Cargo build would fail: run make sccache-unset, which needs no cargo, or prefix one build with RUSTC_WRAPPER= (docs/contributing/README.md, \"sccache for every build\")"
    return 1
  fi
}
# rust_inputs: prints tab-tagged pathspecs of every file Cargo reads to check the workspace:
#   S<tab><path>  strict inputs: root Cargo.toml, Cargo.lock, clippy.toml, rustfmt.toml and
#                 toolchain files, .cargo/, each member's folder, and each exact file an
#                 include_str! or include_bytes! in a .rs file names.
#   D<tab><path>  the folder that holds an include_str! or include_bytes! target (so a new
#                 file there is caught, while unrelated Python bytecode caches like
#                 tools/scripts/__pycache__/ do not force a snapshot rebuild).
# A call may span lines, so each such file is read whole. Members and includes are read from
# the index, which is what is being committed.
rust_inputs() {
  local file target part out parts member match is_concat
  for member in Cargo.toml Cargo.lock clippy.toml .clippy.toml rustfmt.toml .rustfmt.toml rust-toolchain rust-toolchain.toml .cargo; do
    printf 'S\t%s\n' "$member"
  done
  while IFS= read -r member; do
    [[ -n "$member" ]] && printf 'S\t%s\n' "$member"
  done < <(sed -n '/^members *= *\[/,/\]/p' "$snapshot/Cargo.toml" 2>/dev/null | grep -o '"[^"]*"' | tr -d '"' || true)
  { git grep --cached -l -z -E 'include_(str|bytes)!' -- '*.rs' || true; } |
    while IFS= read -r -d '' file; do
      {
        git show ":$file" | tr '\n' ' ' | grep -o -E 'include_(str|bytes)![[:space:]]*\([[:space:]]*("[^"]+"|concat![[:space:]]*\([[:space:]]*"[^"]+")' || true
      } |
        while IFS= read -r match; do
          is_concat=0
          case "$match" in
            *concat!*) is_concat=1 ;;
          esac
          target="$(printf '%s\n' "$match" | sed -E 's/.*"([^"]+)"$/\1/')"
          case "$target" in /*) continue ;; esac
          # Resolve the path against the file's folder: each .. drops the element before it,
          # and a path that leaves the repository is skipped.
          out=""
          IFS=/ read -r -a parts <<<"$(dirname "$file")/$target"
          for part in "${parts[@]}"; do
            case "$part" in
              . | '') ;;
              ..)
                [[ -n "$out" ]] || continue 2
                if [[ "$out" == */* ]]; then out="${out%/*}"; else out=""; fi
                ;;
              *) out="${out:+$out/}$part" ;;
            esac
          done
          [[ -n "$out" ]] || continue
          printf 'S\t%s\n' "$out"
          if [[ "$is_concat" -eq 0 && "$out" == */* ]]; then
            printf 'D\t%s\n' "${out%/*}"
          fi
        done
    done
  return 0
}
# rust_differs: prints why the working tree could give Cargo other input than the index, and
# succeeds; or prints how many input pathspecs it compared, and fails. A tracked input with an
# unstaged change, an untracked input, an ignored file present under an input and an input
# marked assume-unchanged or skip-worktree all differ: the snapshot holds none of them.
# Python bytecode caches (__pycache__/, *.pyc, *.pyo) inside an include target's parent folder
# (not a strict input or workspace member) are ignored so running repo scripts never triggers
# a cold snapshot rebuild.
rust_differs() {
  local inputs=() strict_inputs=() include_dirs=() kind input found
  while IFS=$'\t' read -r kind input; do
    [[ -n "$input" ]] || continue
    case "$kind" in
      S) strict_inputs+=("$input") ;;
      D) include_dirs+=("$input") ;;
    esac
  done < <(rust_inputs | LC_ALL=C sort -u)
  while IFS= read -r input; do
    [[ -n "$input" ]] && inputs+=("$input")
  done < <(printf '%s\n' ${strict_inputs[@]+"${strict_inputs[@]}"} ${include_dirs[@]+"${include_dirs[@]}"} | LC_ALL=C sort -u)
  # A tracked input marked assume-unchanged (a lower-case tag) or skip-worktree (S) can differ
  # from the index with git diff saying nothing.
  found="$(git ls-files -v -- "${inputs[@]}" | { grep -E '^([a-z]|S) ' || true; } | sed -n 1p)"
  if [[ -n "$found" ]]; then printf '%s is marked assume-unchanged or skip-worktree' "${found#* }"; return 0; fi
  found="$(git diff --name-only -- "${inputs[@]}" | sed -n 1p)"
  if [[ -n "$found" ]]; then printf '%s has an unstaged change' "$found"; return 0; fi
  found="$(git ls-files --others --exclude-standard -- "${inputs[@]}" | sed -n 1p)"
  if [[ -n "$found" ]]; then printf '%s is untracked' "$found"; return 0; fi
  if [[ ${#strict_inputs[@]} -gt 0 ]]; then
    found="$(git ls-files --others --ignored --exclude-standard --directory -- "${strict_inputs[@]}" | sed -n 1p)"
    if [[ -n "$found" ]]; then printf '%s is ignored but present' "$found"; return 0; fi
  fi
  if [[ ${#include_dirs[@]} -gt 0 ]]; then
    found="$(git ls-files --others --ignored --exclude-standard --directory -- "${include_dirs[@]}" | { grep -Ev '(^|/)__pycache__/$|\.py[co]$' || true; } | sed -n 1p)"
    if [[ -n "$found" ]]; then printf '%s is ignored but present' "$found"; return 0; fi
  fi
  printf '%d input pathspecs compared' "${#inputs[@]}"
  return 1
}
# ast_grep_due: a staged file could change what a rule finds: it is a rule or sgconfig.yml, or
# its extension is one of a language a staged rule names. A language the hook does not know
# runs the rules whatever is staged.
ast_grep_due() {
  local file lang exts=""
  for file in "${all_staged[@]}"; do
    case "$file" in sgconfig.yml | lint/ast-grep/* | lint/ast-grep-tests/*) return 0 ;; esac
  done
  [[ -f "$snapshot/sgconfig.yml" ]] || return 1
  for lang in $(cat "$snapshot"/lint/ast-grep/*.yml 2>/dev/null | sed -n 's/^language: *//p' | tr '[:upper:]' '[:lower:]' | LC_ALL=C sort -u); do
    case "$lang" in
      bash) exts+=" sh bash zsh ksh bats" ;;
      rust) exts+=" rs" ;;
      go) exts+=" go" ;;
      python) exts+=" py pyi" ;;
      yaml) exts+=" yml yaml" ;;
      *) return 0 ;;
    esac
  done
  for file in "${all_staged[@]}"; do
    [[ "$file" == *.* && " $exts " == *" ${file##*.} "* ]] && return 0
  done
  return 1
}
ast_grep_check() { AST_GREP_VERSION="$ast_grep_version" "$ast_grep_runner" "$snapshot"; }
# Spelling of the staged files, with the exclusions in _typos.toml as make spellcheck reads them.
typos_check() {
  if ! command -v uvx >/dev/null 2>&1; then
    say "uvx not installed; spelling not checked"
    return 0
  fi
  (cd "$snapshot" && uvx "typos@${typos_version}" --format brief --force-exclude -- "${staged[@]}")
}
secrets_check() {
  local d
  d="$(tool_mod_dir "$root")"
  (cd "$d" && go run "github.com/zricethezav/gitleaks/v8@${gitleaks_version}" git --pre-commit --staged --redact --no-banner "$root")
}

if [[ ${#go_files[@]} -gt 0 ]]; then
  check fmt fmt_check
  check vet vet_check
  check lint lint_check
fi
[[ ${#tidy_mods[@]} -gt 0 ]] && check tidy tidy_check
[[ ${#shell_files[@]} -gt 0 ]] && check shell shell_check
[[ ${#workflows[@]} -gt 0 ]] && check workflows workflows_check
if [[ ${#rust_files[@]} -gt 0 || "$rust_workspace" -eq 1 ]]; then
  check rust rust_check
fi
if [[ -z "$ast_grep_version" ]]; then
  skipped ast-grep || say "ast-grep: skipped: cli/Makefile pins no AST_GREP_VERSION, as on a branch from before the pin; rebase on main to run it"
elif ast_grep_due; then
  check ast-grep ast_grep_check
fi
check typos typos_check
check secrets secrets_check

if [[ ${#failures[@]} -gt 0 ]]; then
  say "failed: ${failures[*]} (bypass once with git commit --no-verify)"
  exit 1
fi
