#!/usr/bin/env bash
# Tier 0: deterministic workspace micro-benchmarks and contract checks against one machine
# (evals/README.md, "Tier 0"). No model runs and nothing is billed beyond the machine itself.
#
#   evals/scripts/tier0-workspace-bench.sh --machine <machine> [--root <dir under ~> | --repo <repo>]
#       [--out <scorecard.jsonl>] [--environment <label>] [--keep] [--dry-run]
#
# With --root (the default, forge-eval/tier0-<timestamp>), it seeds the public ts-desk-app
# fixture into that directory under the machine's home, runs every probe, and removes the
# directory again unless --keep is given. With --repo it runs only the read-only probes
# against an existing checkout and never writes to it.
#
# Probes, each timed: capsule (workspace.capsule.v1 when the daemon has it), outline, read,
# search, eval in JavaScript and Python, eval rollback of a throwing --write script, run
# --parallel with three distinct step outputs, patch with a failing verify and
# revert_on_verify_failure, patch with a passing verify, and the fixture's whole suite.
#
# It appends one forge-eval.live.v1 row to --out (default evals/results/tier0.jsonl) and
# exits non-zero when any probe failed. --dry-run prints the commands without running them.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
evals_dir=$(cd "$script_dir/.." && pwd)
fixture="$evals_dir/fixtures/ts-desk-app"
SOMEWHERE_BIN=${SOMEWHERE_BIN:-sw}

machine=""
root=""
repo=""
out="$evals_dir/results/tier0.jsonl"
environment=""
keep=0
dry_run=0
probe_file="README.md"
probe_pattern="import"

usage() {
  sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit "${1:-2}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --machine) machine=$2; shift 2 ;;
    --root) root=$2; shift 2 ;;
    --repo) repo=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --environment) environment=$2; shift 2 ;;
    --probe-file) probe_file=$2; shift 2 ;;
    --probe-pattern) probe_pattern=$2; shift 2 ;;
    --keep) keep=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$machine" ]] || { echo "name the machine with --machine" >&2; usage; }
[[ -z "$root" || -z "$repo" ]] || { echo "give --root or --repo, not both" >&2; exit 2; }
if [[ -z "$repo" && -z "$root" ]]; then
  root="forge-eval/tier0-$(date -u +%Y%m%dT%H%M%SZ)"
fi
if [[ -n "$root" ]]; then
  case "$root" in
    /*|~*|.|./|*..*|"") echo "--root must be a relative directory under the home, without '..'" >&2; exit 2 ;;
  esac
fi
[[ -n "$environment" ]] || environment=${machine%%/*}
[[ "$environment" != "$machine" ]] || environment="default"
command -v jq >/dev/null || { echo "tier0 needs jq" >&2; exit 2; }
[[ $dry_run -eq 1 ]] || command -v "$SOMEWHERE_BIN" >/dev/null || { echo "no $SOMEWHERE_BIN on PATH" >&2; exit 2; }

if [[ -n "$repo" ]]; then
  scope=(--repo "$repo")
  scope_json=$(jq -cn --arg m "$machine" --arg r "$repo" '{machine: $m, repository: $r}')
else
  scope=(--root "$root")
  scope_json=$(jq -cn --arg m "$machine" --arg r "$root" '{machine: $m, root: $r}')
fi

now_ms() {
  if [[ -n "${EPOCHREALTIME:-}" ]]; then
    local t=${EPOCHREALTIME/[.,]/}
    echo $((10#$t / 1000))
  else
    perl -MTime::HiRes=time -e 'printf("%d\n", time() * 1000)'
  fi
}

work=$(mktemp -d "${TMPDIR:-/tmp}/forge-eval-tier0.XXXXXX")
trap 'rm -rf "$work"' EXIT

declare -A step_ms=()
declare -a failures=() skipped=()
tool_exec_ms=0

# probe <name> <assertion> -- <command...>: runs the command, times it, and checks its output
# with the assertion, a function of the captured output file. The probe fails when the
# command exits non-zero (unless the assertion begins with '!', which expects failure) or
# the assertion does not hold.
probe() {
  local name=$1 assertion=$2
  shift 3
  local log="$work/${name//[^A-Za-z0-9_.-]/_}.out" status=0 started ended
  if [[ $dry_run -eq 1 ]]; then
    printf '[dry-run] %s:' "$name"
    printf ' %q' "$@"
    printf '\n'
    step_ms[$name]=0
    return 0
  fi
  started=$(now_ms)
  "$@" >"$log" 2>&1 || status=$?
  ended=$(now_ms)
  step_ms[$name]=$((ended - started))
  tool_exec_ms=$((tool_exec_ms + ended - started))
  local expect_fail=0
  if [[ $assertion == !* ]]; then
    expect_fail=1
    assertion=${assertion#!}
  fi
  if { [[ $expect_fail -eq 0 && $status -ne 0 ]] || [[ $expect_fail -eq 1 && $status -eq 0 ]]; } || ! "$assertion" "$log"; then
    failures+=("$name")
    printf 'FAIL %-22s %6d ms (exit %d)\n' "$name" "${step_ms[$name]}" "$status"
    sed -n '1,20p' "$log" | sed 's/^/    /' || true
    return 0
  fi
  printf 'ok   %-22s %6d ms\n' "$name" "${step_ms[$name]}"
}

skip() {
  skipped+=("$1")
  printf 'skip %-22s (%s)\n' "$1" "$2"
}

# Assertions over a probe's captured output.
any_output() { [[ -s "$1" ]]; }
has_desks() { grep -q 'createReturnsDesk' "$1"; }
has_cue_player() { grep -q 'createCuePlayer' "$1"; }
has_six_desk_hits() { [[ $(grep -c 'src/desks/' "$1") -ge 6 ]]; }
has_six() { grep -Eq '(^|[^0-9])6([^0-9]|$)' "$1"; }
has_pattern() { grep -q -- "$probe_pattern" "$1"; }
mentions_error() { grep -qi 'boom\|error\|fail' "$1"; }
always() { true; }
three_distinct_steps() {
  grep -q 'tier0-alpha' "$1" && grep -q 'tier0-beta' "$1" && grep -q 'tier0-gamma' "$1"
}
reverted() { grep -Eq '"reverted"[[:space:]]*:[[:space:]]*true' "$1"; }
verified_ok() {
  grep -Eq '"applied"[[:space:]]*:[[:space:]]*true' "$1" && ! grep -Eq '"reverted"[[:space:]]*:[[:space:]]*true' "$1"
}
original_format() { grep -q 'Math.floor(ms / 1000)' "$1"; }
suite_green() { grep -Eq '(# |ℹ )fail 0' "$1"; }

echo "tier0: $machine (${repo:+repo $repo}${root:+root ~/$root}), environment $environment"
started_all=$(now_ms)

# Setup: seed the fixture under the root.
setup_ms=0
if [[ -n "$root" ]]; then
  setup_started=$(now_ms)
  probe "seed:mkdir" always -- "$SOMEWHERE_BIN" fs run "$machine" -- mkdir -p -- "$root"
  while IFS= read -r -d '' file; do
    rel=${file#"$fixture"/}
    probe "seed:$rel" always -- "$SOMEWHERE_BIN" fs write "$machine" "$rel" "${scope[@]}" --from "$file"
  done < <(find "$fixture" -type f -not -path '*/node_modules/*' -print0 | sort -z)
  setup_ms=$(( $(now_ms) - setup_started ))
  for k in "${!step_ms[@]}"; do
    [[ $k == seed:* ]] && unset "step_ms[$k]"
  done
  tool_exec_ms=0
  read_path="src/shared/cue.ts"
  read_check=has_cue_player
else
  read_path=$probe_file
  read_check=any_output
fi

# capsule: only when the daemon has workspace.capsule.v1.
if [[ $dry_run -eq 1 ]] || "$SOMEWHERE_BIN" mcp read registry --arg capability=workspace.capsule.v1 >/dev/null 2>&1; then
  probe capsule any_output -- "$SOMEWHERE_BIN" mcp call workspace.capsule.v1 "$scope_json"
else
  skip capsule "the daemon has no workspace.capsule.v1"
fi

if [[ -n "$root" ]]; then
  probe outline has_desks -- "$SOMEWHERE_BIN" fs outline "$machine" src "${scope[@]}" --exclude-tests
  probe read "$read_check" -- "$SOMEWHERE_BIN" fs read "$machine" "$read_path" "${scope[@]}"
  probe search has_six_desk_hits -- "$SOMEWHERE_BIN" fs search "$machine" createSession "${scope[@]}" -F --path src/desks
  probe eval_js has_six -- "$SOMEWHERE_BIN" fs eval "$machine" "${scope[@]}" \
    --code "return ws.list('src/desks', { ext: ['ts'] }).length;"
  probe eval_python has_six -- "$SOMEWHERE_BIN" fs eval "$machine" "${scope[@]}" --lang python \
    --code "ws.emit(len(ws.list('src/desks', ext=['ts'])))"
  probe eval_rollback '!mentions_error' -- "$SOMEWHERE_BIN" fs eval "$machine" "${scope[@]}" --write \
    --code "ws.write('TIER0_ROLLBACK.txt', 'should not stay'); throw new Error('boom');"
  probe eval_rollback_gone '!always' -- "$SOMEWHERE_BIN" fs read "$machine" TIER0_ROLLBACK.txt "${scope[@]}"
else
  probe outline any_output -- "$SOMEWHERE_BIN" fs outline "$machine" . "${scope[@]}" --max-files 20 --exclude-tests
  probe read "$read_check" -- "$SOMEWHERE_BIN" fs read "$machine" "$read_path" "${scope[@]}"
  probe search has_pattern -- "$SOMEWHERE_BIN" fs search "$machine" "$probe_pattern" "${scope[@]}" -F --max-matches 20
  probe eval_js any_output -- "$SOMEWHERE_BIN" fs eval "$machine" "${scope[@]}" --code "return ws.list('', { depth: 1 }).length;"
  probe eval_python any_output -- "$SOMEWHERE_BIN" fs eval "$machine" "${scope[@]}" --lang python --code "ws.emit(len(ws.list('', depth=1)))"
  skip eval_rollback "--repo runs read-only probes"
fi

probe run_parallel three_distinct_steps -- "$SOMEWHERE_BIN" fs run "$machine" "${scope[@]}" --parallel \
  --step 'echo tier0-alpha' --step 'echo tier0-beta' --step 'echo tier0-gamma'

if [[ -n "$root" ]]; then
  bad_patch=$(jq -cn --argjson s "$scope_json" '$s + {
    edits: [{path: "src/shared/format.ts", op: "replace_exact", target: "Math.floor(ms / 1000)", replacement: "Math.round(ms / 1000)"}],
    verify: [{command: ["node", "--test", "test/noisy.test.mjs"]}],
    revert_on_verify_failure: true}')
  probe patch_verify_revert reverted -- "$SOMEWHERE_BIN" mcp call workspace.patch.v1 "$bad_patch"
  probe patch_reverted_bytes original_format -- "$SOMEWHERE_BIN" fs read "$machine" src/shared/format.ts "${scope[@]}"
  good_patch=$(jq -cn --argjson s "$scope_json" '$s + {
    edits: [{path: "src/shared/format.ts", op: "replace_exact", target: "// Formatting helpers", replacement: "// Formatting helpers (tier0)"}],
    verify: [{command: ["node", "--test", "test/noisy.test.mjs"]}],
    revert_on_verify_failure: true}')
  probe patch_verify_ok verified_ok -- "$SOMEWHERE_BIN" mcp call workspace.patch.v1 "$good_patch"
  verify_started=$(now_ms)
  probe verify_suite suite_green -- "$SOMEWHERE_BIN" fs run "$machine" "${scope[@]}" --tail 15 -- \
    node --test --test-reporter=tap test/desks.test.mjs test/shared.test.mjs test/noisy.test.mjs
  verify_ms=$(( $(now_ms) - verify_started ))
else
  skip patch "--repo runs read-only probes"
  verify_ms=0
fi

if [[ -n "$root" && $keep -eq 0 ]]; then
  probe cleanup always -- "$SOMEWHERE_BIN" fs run "$machine" -- rm -rf -- "$root"
fi

wall_ms=$(( $(now_ms) - started_all ))
passed=true
[[ ${#failures[@]} -eq 0 ]] || passed=false

steps_json='{}'
for k in "${!step_ms[@]}"; do
  steps_json=$(jq -c --arg k "$k" --argjson v "${step_ms[$k]}" '. + {($k): $v}' <<<"$steps_json")
done
fail_list=$(printf '%s\n' "${failures[@]:-}" | jq -R . | jq -sc 'map(select(. != ""))')
skip_list=$(printf '%s\n' "${skipped[@]:-}" | jq -R . | jq -sc 'map(select(. != ""))')

row=$(jq -cn \
  --arg env "$environment" --arg machine "$machine" --arg date "$(date -u +%Y-%m-%d)" \
  --arg commit "$(git -C "$evals_dir" rev-parse --short HEAD 2>/dev/null || echo unknown)" \
  --argjson passed "$passed" --argjson wall "$wall_ms" --argjson items "${#step_ms[@]}" \
  --argjson setup "$setup_ms" --argjson exec "$tool_exec_ms" --argjson verify "$verify_ms" \
  --argjson errors "${#failures[@]}" --argjson steps "$steps_json" \
  --argjson failed "$fail_list" --argjson skipped "$skip_list" \
  '{schema: "forge-eval.live.v1", suite: "pr-fast", task: "tier0-workspace-bench", environment: $env,
    model: "none", surface: "cli", commit: $commit, date: $date, passed: $passed, wall_ms: $wall,
    items: $items, step_ms: $steps,
    notes: ("machine " + $machine + (if ($failed | length) > 0 then "; failed " + ($failed | join(",")) else "" end)
            + (if ($skipped | length) > 0 then "; skipped " + ($skipped | join(",")) else "" end)),
    workspace: {sandbox_setup_ms: $setup, tool_exec_ms: $exec, verify_wall_ms: $verify,
                tool_error_count: $errors, spill_to_disk_count: 0}}')

if [[ $dry_run -eq 1 ]]; then
  echo "[dry-run] would append to $out:"
  echo "$row"
  exit 0
fi
mkdir -p "$(dirname "$out")"
echo "$row" >>"$out"
echo "tier0: ${#failures[@]} failures, ${#skipped[@]} skipped, wall ${wall_ms} ms; row appended to $out"
[[ ${#failures[@]} -eq 0 ]]
