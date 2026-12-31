#!/usr/bin/env bash
# Somewhere pre-push hook. Install with `make hooks`.
#
# Git runs it with the remote's name and URL as arguments and a line for each pushed ref on
# standard input: <local ref> <local sha> <remote ref> <remote sha>. Three steps, in order,
# stopping at the first that fails (development-loop-plan.md, phase 1):
#
# 1. red-main: for a push to main on GitHub, main is red when the most recent completed Somewhere
#    CI run, from a release tag or started by hand, concluded failure or timed_out (not
#    cancelled), and the remote main's current commit is that run's head commit or the commit
#    its tag points at. A push onto a red main needs SOMEWHERE_PUSH_ONTO_RED=1; once the remote
#    main has moved on, pushes are not blocked. When gh is missing, signed out, offline or
#    slower than 5 seconds, the hook says so and goes on.
# 2. smoke: make smoke over the commits being pushed. BASE is the remote's old commit,
#    or for a new branch or tag the merge base with the remote's main.
# 3. The cheap whole-tree checks smoke never selects, run at once, each with its time.
#
# It judges each distinct pushed commit once, a tag peeled to its commit, not the working
# tree. With a clean tree whose HEAD is the pushed commit it checks the checkout itself, where
# the caches are warm. Otherwise it says so and checks a new worktree of the pushed commit
# under ~/.cache/somewhere/pre-push, which builds cold and is removed when the hook ends.
# Commit or stash first to use the warm checkout.
#
# Each run appends one JSON line to ~/.local/state/somewhere/dev-loop/pre-push.jsonl: pass,
# or the step that failed, with the date and the time taken. Skip named steps or checks with,
# for example, SOMEWHERE_HOOK_SKIP="smoke dead-code". The project rules forbid --no-verify.
set -euo pipefail

# A URL's user information, such as a token, never reaches the terminal or the record.
redact() {
  if [[ "$1" =~ ^([A-Za-z][A-Za-z0-9+.-]*://)[^/@]*@(.*)$ ]]; then
    printf '%s%s' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}"
  else
    printf '%s' "$1"
  fi
}
remote="$(redact "${1:-}")"
url="$(redact "${2:-}")"
root="$(git rev-parse --show-toplevel)"
cd "$root"
# Git may pass its own location to a hook; the checks find the repository from their folder.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
skip=" ${SOMEWHERE_HOOK_SKIP:-} "
skipped() { [[ "$skip" == *" $1 "* ]]; }
say() { printf 'pre-push: %s\n' "$*" >&2; }
zero=0000000000000000000000000000000000000000

checks=(tidy-check dead-code skills-check names-check doc-links workflow-lint secret-scan path-deps drift-static go-boundary rust-boundary config-reference registers-check ast-grep)

# --- the record and the clean-up -------------------------------------------------
state="${SOMEWHERE_DEV_LOOP_STATE:-$HOME/.local/state/somewhere/dev-loop}"
started=$SECONDS
result=fail step=hook pushed_refs=() failed_checks=() temps=() trees=()
json_string() {
  local s="${1//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\t'/\\t}"
  printf '"%s"' "$s"
}
json_list() {
  local item out="" sep=""
  for item in "$@"; do
    out+="$sep$(json_string "$item")"
    sep=,
  done
  printf '[%s]' "$out"
}
record() {
  mkdir -p "$state" 2>/dev/null || return 0
  printf '{"at":"%s","hook":"pre-push","result":%s,"step":%s,"checks":%s,"seconds":%d,"remote":%s,"refs":%s}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(json_string "$result")" "$(json_string "$step")" \
    "$(json_list ${failed_checks[@]+"${failed_checks[@]}"})" $((SECONDS - started)) "$(json_string "$remote")" \
    "$(json_list ${pushed_refs[@]+"${pushed_refs[@]}"})" >>"$state/pre-push.jsonl" 2>/dev/null || true
}
# kill_tree PID: stops a process and everything it started, such as make's cargo and go.
kill_tree() {
  local child
  for child in $(pgrep -P "$1" 2>/dev/null || true); do kill_tree "$child"; done
  kill "$1" 2>/dev/null || true
}
# run COMMAND...: runs it as a job and waits, so a signal reaches the hook's trap at once
# rather than after the command ends.
run() {
  "$@" &
  wait $!
}
finish() {
  local pid tree
  for pid in $(jobs -p); do kill_tree "$pid"; done
  for tree in ${trees[@]+"${trees[@]}"}; do
    git -C "$root" worktree remove --force "$tree" >/dev/null 2>&1 || true
    rm -rf "$tree"
  done
  [[ ${#trees[@]} -eq 0 ]] || git -C "$root" worktree prune 2>/dev/null || true
  [[ ${#temps[@]} -eq 0 ]] || rm -rf "${temps[@]}"
  record
}
trap finish EXIT
trap 'step=interrupted; say "interrupted"; exit 130' INT TERM HUP

# --- what is pushed ----------------------------------------------------------
to_main=0 main_was="" commits=() bases=()
while read -r local_ref local_sha remote_ref remote_sha; do
  [[ -n "${local_ref:-}" ]] || continue
  pushed_refs+=("$remote_ref")
  if [[ "$remote_ref" == refs/heads/main ]]; then
    to_main=1 main_was="$remote_sha"
  fi
  [[ "$local_sha" == "$zero" ]] && continue # a deletion has nothing to check
  # A tag names a tag object: check the commit it points at.
  commit="$(git rev-parse --verify --quiet "$local_sha^{commit}" || true)"
  if [[ -z "$commit" ]]; then
    say "$remote_ref points at no commit; nothing to check"
    continue
  fi
  empty_tree=4b825dc642cb6eb9a060e54bf8d69288fbee4904
  base=""
  if [[ "$remote_sha" != "$zero" ]] && git cat-file -e "$remote_sha^{commit}" 2>/dev/null; then
    base="$(git rev-parse "$remote_sha^{commit}")"
  elif [[ "$remote_ref" == refs/heads/main ]]; then
    # Creating refs/heads/main on a remote that does not have it yet (e.g. Epoch-0 or a
    # fresh mirror remote): always diff against git's empty tree rather than another remote.
    base="$empty_tree"
  else
    candidates=("refs/remotes/$remote/main" refs/heads/main)
    for ref in "${candidates[@]}"; do
      if git rev-parse --verify --quiet "$ref" >/dev/null; then
        base="$(git merge-base "$commit" "$ref" || true)"
        break
      fi
    done
  fi
  [[ -n "$base" ]] || base="$empty_tree"
  existing_idx=-1
  for idx in "${!commits[@]}"; do
    if [[ "${commits[$idx]}" == "$commit" ]]; then
      existing_idx="$idx"
      break
    fi
  done
  if (( existing_idx >= 0 )); then
    if [[ "$base" == "$empty_tree" ]]; then
      bases[existing_idx]="$empty_tree"
    fi
    continue
  fi
  commits+=("$commit") bases+=("$base")
done

# --- 1. red-main -------------------------------------------------------------
# bounded SECONDS FILE COMMAND...: runs the command with its output in FILE; status 124 when
# it takes longer. Portable: macOS has no timeout(1).
bounded() {
  local limit=$(($1 * 10)) out=$2 pid waited=0 status=0
  shift 2
  "$@" >"$out" 2>/dev/null &
  pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if [[ $waited -ge $limit ]]; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
      return 124
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  wait "$pid" || status=$?
  return "$status"
}
age() {
  local minutes=$1
  if [[ $minutes -lt 120 ]]; then
    printf '%d min' "$minutes"
  elif [[ $minutes -lt 2880 ]]; then
    printf '%d h' $((minutes / 60))
  else
    printf '%d days' $((minutes / 1440))
  fi
}
red_main() {
  local repo answer status=0 conclusion minutes head run_url tag tagged="" on=""
  case "$url" in
    *github.com[:/]*) repo="${url#*github.com[:/]}" repo="${repo%.git}" ;;
    *)
      say "red-main: $remote is not on GitHub, so no CI run is read"
      return 0
      ;;
  esac
  if [[ -z "$main_was" || "$main_was" == "$zero" ]]; then
    say "red-main: the remote has no main yet"
    return 0
  fi
  if ! command -v gh >/dev/null 2>&1; then
    say "red-main: gh is not installed; the last CI run is not checked"
    return 0
  fi
  answer="$(mktemp)"
  temps+=("$answer")
  # The most recent completed run from Somewhere CI's own triggers, a release tag or by hand.
  GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 bounded 5 "$answer" gh run list --repo "$repo" --workflow somewhere-ci.yml \
    --status completed --limit 20 --json conclusion,updatedAt,url,headSha,headBranch,event \
    --jq '[.[] | select(.event == "push" or .event == "workflow_dispatch")][0] // empty
      | "\(.conclusion) \(((now - (.updatedAt | fromdateiso8601)) / 60) | floor) \(.headSha) \(.url) \(.headBranch)"' || status=$?
  if [[ $status -eq 124 ]]; then
    say "red-main: gh did not answer in 5 seconds; the last CI run is not checked"
    return 0
  elif [[ $status -ne 0 || ! -s "$answer" ]]; then
    say "red-main: gh could not read the last CI run (signed out or offline?); not checked"
    return 0
  fi
  read -r conclusion minutes head run_url tag <"$answer"
  if [[ -n "${tag:-}" ]]; then
    tagged="$(git rev-parse --verify --quiet "refs/tags/$tag^{commit}" || true)"
  fi
  if [[ "$conclusion" != failure && "$conclusion" != timed_out ]]; then
    say "red-main: the last finished CI run: $conclusion, $(age "$minutes") ago"
    return 0
  fi
  if [[ "$main_was" == "$head" ]]; then
    on="its head commit"
  elif [[ -n "$tagged" && "$main_was" == "$tagged" ]]; then
    on="the commit its tag $tag points at"
  else
    say "red-main: the last finished CI run concluded $conclusion $(age "$minutes") ago, on ${head:0:8}; the remote main has moved on to ${main_was:0:8}, so it is not red"
    return 0
  fi
  if [[ "${SOMEWHERE_PUSH_ONTO_RED:-}" == 1 ]]; then
    say "red-main: the remote main ${main_was:0:8} is red: the last finished CI run concluded $conclusion $(age "$minutes") ago on $on: $run_url"
    say "red-main: SOMEWHERE_PUSH_ONTO_RED=1 lets this push through; it should be the commit that fixes main"
    return 0
  fi
  say "red-main: refused: the remote main ${main_was:0:8} is red: the last finished Somewhere CI run concluded $conclusion $(age "$minutes") ago on $on: $run_url"
  say "red-main: fix main first. Push the commit that fixes it with SOMEWHERE_PUSH_ONTO_RED=1"
  return 1
}

if [[ $to_main -eq 1 ]] && ! skipped red-main; then
  if ! red_main; then
    step=red-main
    exit 1
  fi
fi
if [[ ${#commits[@]} -eq 0 ]]; then
  result=pass step=none
  exit 0
fi

# --- where the pushed commit is checked --------------------------------------
dirty() {
  git diff --quiet HEAD -- 2>/dev/null || return 0
  local file
  while IFS= read -r file; do
    [[ -f "$file" && ! -L "$file" ]] && return 0
  done < <(git ls-files --others --exclude-standard)
  return 1
}
# use_checkout_of SHA: sets dir to a folder that holds exactly SHA, the checkout itself when
# it can, or a new worktree that the hook removes at its end. It fails unless the folder's
# HEAD is SHA.
use_checkout_of() {
  local sha=$1 parent tree
  if [[ "$(git rev-parse HEAD)" == "$sha" ]] && ! dirty; then
    dir="$root"
    return 0
  fi
  if [[ "$(git rev-parse HEAD)" == "$sha" ]]; then
    say "the working tree has uncommitted changes, which smoke would also see; checking the pushed commit ${sha:0:8} in a worktree of its own"
  else
    say "the pushed commit ${sha:0:8} is not HEAD; checking it in a worktree of its own"
  fi
  parent="${XDG_CACHE_HOME:-$HOME/.cache}/somewhere/pre-push"
  if ! mkdir -p "$parent" 2>/dev/null || ! tree="$(mktemp -d "$parent/tree.XXXXXX" 2>/dev/null)"; then
    say "cannot make a folder under $parent for the worktree"
    return 1
  fi
  trees+=("$tree")
  git worktree add --quiet --detach "$tree" "$sha" >&2 || {
    say "git worktree add failed for ${sha:0:8}"
    return 1
  }
  if [[ "$(git -C "$tree" rev-parse HEAD 2>/dev/null)" != "$sha" ]]; then
    say "the worktree $tree is not at the pushed commit ${sha:0:8}"
    return 1
  fi
  say "the worktree $tree builds cold, with no Rust or Go build of its own yet, so the checks take minutes; it is removed when the hook ends"
  dir="$tree"
}

# --- 2. smoke and 3. the whole-tree checks -----------------------------------
whole_tree() {
  local dir=$1 logs name status seconds reg_file="" reg_status=0 reg_seconds=0 has_registry_target=0 began
  logs="$(mktemp -d)"
  temps+=("$logs")
  # Build swd-debug and dump the registry once before the parallel fan-out so skills-check,
  # names-check, and rust-boundary never duplicate swd-debug or contend on Cargo's lock.
  if ! skipped skills-check || ! skipped names-check; then
    if [[ -f "$dir/Makefile" ]] && grep -q '^skills-registry:' "$dir/Makefile" 2>/dev/null; then
      has_registry_target=1
    elif [[ -f "$dir/tools/mk/rust.mk" ]] && grep -q '^skills-registry:' "$dir/tools/mk/rust.mk" 2>/dev/null; then
      has_registry_target=1
    fi
  fi
  if [[ "$has_registry_target" -eq 1 ]]; then
    reg_file="$logs/registry.json"
    began=$SECONDS
    make -C "$dir" --no-print-directory skills-registry OUT="$reg_file" >"$logs/skills-registry.log" 2>&1 || reg_status=$?
    reg_seconds=$((SECONDS - began))
    if [[ "$reg_status" -eq 0 ]]; then
      say "[whole tree] skills-registry: prepared in ${reg_seconds} s"
    else
      for name in skills-check names-check; do
        skipped "$name" && continue
        cp "$logs/skills-registry.log" "$logs/$name.log"
        printf '%d %d\n' "$reg_status" "$reg_seconds" >"$logs/$name.status"
      done
    fi
  fi
  for name in "${checks[@]}"; do
    skipped "$name" && continue
    if [[ "$reg_status" -ne 0 && ( "$name" == skills-check || "$name" == names-check ) ]]; then
      continue
    fi
    (
      began=$SECONDS
      status=0
      if [[ -n "$reg_file" && ( "$name" == skills-check || "$name" == names-check ) ]]; then
        make -C "$dir" --no-print-directory "$name" SKILLS_REGISTRY="$reg_file" >"$logs/$name.log" 2>&1 || status=$?
      else
        make -C "$dir" --no-print-directory "$name" >"$logs/$name.log" 2>&1 || status=$?
      fi
      printf '%d %d\n' "$status" $((SECONDS - began)) >"$logs/$name.status"
    ) &
  done
  wait
  for name in "${checks[@]}"; do
    if skipped "$name"; then
      say "[whole tree] $name: skipped by SOMEWHERE_HOOK_SKIP"
      continue
    fi
    status=1 seconds=0
    if [[ -s "$logs/$name.status" ]]; then
      read -r status seconds <"$logs/$name.status"
    else
      echo "the check left no status" >>"$logs/$name.log"
    fi
    if [[ $status -eq 0 ]]; then
      say "[whole tree] $name: passed in ${seconds} s"
    else
      say "[whole tree] $name: FAILED in ${seconds} s; the last lines of its output:"
      tail -n 30 "$logs/$name.log" >&2
      failed_checks+=("$name")
    fi
  done
  [[ ${#failed_checks[@]} -eq 0 ]]
}

for i in "${!commits[@]}"; do
  sha="${commits[$i]}" base="${bases[$i]}"
  if ! use_checkout_of "$sha"; then
    step=worktree
    say "failed: the pushed commit ${sha:0:8} could not be checked out, so nothing was checked"
    exit 1
  fi
  if ! skipped smoke; then
    say "smoke over ${base:0:8}..${sha:0:8}"
    # The pre-push hook is the last guard before a push, so smoke here also runs the tests of the
    # slow importers it otherwise leaves to targeted (sw-checks, SOMEWHERE_SMOKE_FULL_IMPORTERS).
    if ! run env SOMEWHERE_SMOKE_FULL_IMPORTERS=1 make -C "$dir" --no-print-directory smoke BASE="$base" >&2; then
      step=smoke
      say "failed: smoke (the step above names the check)"
      exit 1
    fi
  fi
  say "the whole-tree checks smoke never selects, at once: ${checks[*]}"
  if ! whole_tree "$dir"; then
    step=whole-tree
    say "failed: ${failed_checks[*]}"
    exit 1
  fi
done

result=pass step=none
say "passed in $((SECONDS - started)) s"
