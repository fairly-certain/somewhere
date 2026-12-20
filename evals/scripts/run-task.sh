#!/usr/bin/env bash
# Tier 2 and Tier 3: run one task pack once through one harness adapter, grade it and append a
# forge-eval.live.v1 row (evals/README.md, "Run a live task").
#
#   evals/scripts/run-task.sh --task <task-dir> --adapter <claude-mcp|opencode-mcp|antigravity-mcp|antigravity-cli|stock-shell|host-baseline|none>
#       [--machine <machine>] [--environment <label>] [--model <model>] [--trial <n>]
#       [--suite <name>] [--round <label>] [--timeout <sec>] [--out <scorecard.jsonl>]
#       [--run-dir <dir>] [--transfer-mode <auto|bulk|per-file>] [--keep] [--dry-run]
#
# A machine adapter gets the task's tree seeded under ~/forge-eval/<task>-<stamp> on the
# machine; after the agent stops the tree is read back and graded on the host, and the
# remote directory is removed unless --keep. Both directions move the tree as one gzipped
# tar (lib/bulk-transfer.sh): one `sw fs run` call to seed, two calls to read back. With
# --transfer-mode auto (the default, or EVAL_TRANSFER_MODE) a machine without tar, or any
# other bulk failure, falls back to one `sw fs write` or `sw fs read` call per file; bulk
# fails the run instead, and per-file never tries the tar. The row's `transfer` member
# records which path each direction took, its calls and the read-back time.
# host-baseline works on a local copy. --adapter none skips the agent: it checks the seed,
# read-back and grader round trip, and the unsolved task must fail its grader.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
evals_dir=$(cd "$script_dir/.." && pwd)
SOMEWHERE_BIN=${SOMEWHERE_BIN:-sw}

task_dir="" adapter="" machine="" environment="" model="" trial=1 suite="adhoc" round="" timeout_s=""
out="$evals_dir/results/live.jsonl" run_dir="" keep=0 dry_run=0
transfer_mode=${EVAL_TRANSFER_MODE:-auto}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --task) task_dir=$2; shift 2 ;;
    --adapter) adapter=$2; shift 2 ;;
    --machine) machine=$2; shift 2 ;;
    --environment) environment=$2; shift 2 ;;
    --model) model=$2; shift 2 ;;
    --trial) trial=$2; shift 2 ;;
    --suite) suite=$2; shift 2 ;;
    --round) round=$2; shift 2 ;;
    --timeout) timeout_s=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --run-dir) run_dir=$2; shift 2 ;;
    --transfer-mode) transfer_mode=$2; shift 2 ;;
    --keep) keep=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -f "$task_dir/task.yaml" ]] || { echo "--task must name a task pack directory" >&2; exit 2; }
task_dir=$(cd "$task_dir" && pwd)
case "$adapter" in
  claude-mcp|opencode-mcp|antigravity-mcp|antigravity-cli|stock-shell) [[ -n "$machine" ]] || { echo "$adapter needs --machine" >&2; exit 2; } ;;
  host-baseline) machine="" ;;
  none) ;;
  *) echo "--adapter is claude-mcp, opencode-mcp, antigravity-mcp, antigravity-cli, stock-shell, host-baseline or none" >&2; exit 2 ;;
esac
case "$transfer_mode" in
  auto|bulk|per-file) ;;
  *) echo "--transfer-mode is auto, bulk or per-file" >&2; exit 2 ;;
esac
command -v jq >/dev/null || { echo "run-task needs jq" >&2; exit 2; }
# shellcheck source=SCRIPTDIR/lib/bulk-transfer.sh
source "$script_dir/lib/bulk-transfer.sh"

task_name=$(sed -n 's/^name:[[:space:]]*//p' "$task_dir/task.yaml" | head -n 1)
stamp=$(date -u +%Y%m%dT%H%M%SZ)
run_dir=${run_dir:-$evals_dir/results/runs/$task_name-$adapter-$stamp-t$trial}
root="forge-eval/$task_name-$stamp"
if [[ -z "$environment" ]]; then
  if [[ -n "$machine" ]]; then environment=${machine%%/*}; else environment="direct-host"; fi
fi
mkdir -p "$run_dir"

# run <command...>: runs it, or with --dry-run prints it. The print goes to stderr because
# the callers send the command's own stdout to /dev/null.
run() {
  if [[ $dry_run -eq 1 ]]; then
    { printf '[dry-run]'; printf ' %q' "$@"; printf '\n'; } >&2
  else
    "$@"
  fi
}

now_ms() {
  if [[ -n "${EPOCHREALTIME:-}" ]]; then
    local t=${EPOCHREALTIME/[.,]/}
    echo $((10#$t / 1000))
  else
    perl -MTime::HiRes=time -e 'printf("%d\n", time() * 1000)'
  fi
}

started=$(now_ms)
seed="$run_dir/seed"
[[ -d "$seed" ]] || "$script_dir/lib/prepare-task.sh" "$task_dir" "$seed"
work="$run_dir/work"

setup_ms=0
remote_seeded=0
cleanup_remote() {
  if [[ $remote_seeded -eq 1 && $keep -eq 0 && $dry_run -eq 0 && -n "$machine" ]]; then
    "$SOMEWHERE_BIN" fs run "$machine" -- rm -rf -- "$root" >/dev/null 2>&1 || true
    "$SOMEWHERE_BIN" fs run "$machine" -- find forge-eval -maxdepth 0 -empty -delete >/dev/null 2>&1 || true
    remote_seeded=0
  fi
}
trap cleanup_remote EXIT
seed_strategy="" seed_calls=0 readback_strategy="" readback_calls=0 readback_ms=0
# seed_per_file: one `sw fs write` call per file, after one mkdir call.
seed_per_file() {
  seed_strategy="per-file" seed_calls=1
  run "$SOMEWHERE_BIN" fs run "$machine" -- mkdir -p -- "$root" >/dev/null
  local file
  while IFS= read -r -d '' file; do
    seed_calls=$((seed_calls + 1))
    run "$SOMEWHERE_BIN" fs write "$machine" "${file#"$seed"/}" --root "$root" --from "$file" >/dev/null
  done < <(find "$seed" -type f -print0 | sort -z)
}
if [[ -n "$machine" ]]; then
  setup_started=$(now_ms)
  remote_seeded=1
  if [[ $transfer_mode == per-file ]]; then
    seed_per_file
  else
    bulk_status=0
    BULK_DRY_RUN=$dry_run bulk_seed "$machine" "$root" "$seed" || bulk_status=$?
    seed_strategy=$bulk_strategy seed_calls=$bulk_calls
    if [[ $bulk_status -ne 0 ]]; then
      [[ $transfer_mode == auto ]] || { echo "run-task: the bulk seed failed (status $bulk_status) and --transfer-mode is bulk" >&2; exit 1; }
      echo "run-task: the bulk seed failed (status $bulk_status); seeding file by file" >&2
      bulk_seed_calls=$seed_calls
      seed_per_file
      seed_strategy="per-file-fallback" seed_calls=$((seed_calls + bulk_seed_calls))
    fi
  fi
  setup_ms=$(( $(now_ms) - setup_started ))
elif [[ $adapter != none ]]; then
  mkdir -p "$run_dir/host"
  cp -R "$seed" "$run_dir/host/work"
fi

status=0
adapter_args=(--task "$task_dir" --out "$run_dir/agent" --trial "$trial")
[[ -n "$model" ]] && adapter_args+=(--model "$model")
[[ -n "$machine" ]] && adapter_args+=(--machine "$machine" --root "$root")
[[ $dry_run -eq 1 ]] && adapter_args+=(--dry-run)
if [[ -n "$timeout_s" ]]; then
  export EVAL_TIMEOUT_SECONDS="$timeout_s"
fi
case "$adapter" in
  none) mkdir -p "$run_dir/agent"; : >"$run_dir/agent/answer.md" ;;
  host-baseline)
    mkdir -p "$run_dir/agent"
    [[ -d "$run_dir/host/work" ]] && mv "$run_dir/host/work" "$run_dir/agent/work"
    "$evals_dir/harnesses/host-baseline.sh" "${adapter_args[@]}" || status=$? ;;
  *) "$evals_dir/harnesses/$adapter.sh" "${adapter_args[@]}" || status=$? ;;
esac
[[ $dry_run -eq 0 ]] || { echo "[dry-run] would grade $work and append a row to $out"; exit 0; }

# Read the tree back.
# readback_per_file: one listing call, then one `sw fs read` call per file. A path the
# machine reports is the agent's: an absolute one or one with a `..` component is refused.
readback_per_file() {
  readback_strategy="per-file" readback_calls=1
  local listing rel
  listing=$("$SOMEWHERE_BIN" fs eval "$machine" --root "$root" \
    --code "return ws.list('', { depth: 12, hidden: true }).filter((e) => e.kind === 'file' && !/(^|\\/)(node_modules|\\.git)\\//.test(e.path) && !/^\\.sw-bulk-/.test(e.path)).map((e) => e.path);")
  while IFS= read -r rel; do
    if [[ $rel == /* || $rel =~ (^|/)\.\.(/|$) ]]; then
      echo "run-task: refusing the unsafe path $rel from $machine" >&2
      exit 1
    fi
    readback_calls=$((readback_calls + 1))
    mkdir -p "$work/$(dirname "$rel")"
    "$SOMEWHERE_BIN" fs read "$machine" "$rel" --root "$root" >"$work/$rel"
  done < <(jq -r '.[]' <<<"$listing")
}
if [[ -n "$machine" ]]; then
  mkdir -p "$work"
  readback_started=$(now_ms)
  if [[ $transfer_mode == per-file ]]; then
    readback_per_file
  else
    bulk_status=0
    bulk_readback "$machine" "$root" "$work" "$keep" node_modules .git || bulk_status=$?
    readback_strategy=$bulk_strategy readback_calls=$bulk_calls
    if [[ $bulk_status -ne 0 ]]; then
      [[ $transfer_mode == auto ]] || { echo "run-task: the bulk read-back failed (status $bulk_status) and --transfer-mode is bulk" >&2; exit 1; }
      echo "run-task: the bulk read-back failed (status $bulk_status); reading file by file" >&2
      bulk_readback_calls=$readback_calls
      rm -rf "$work"
      mkdir -p "$work"
      readback_per_file
      readback_strategy="per-file-fallback" readback_calls=$((readback_calls + bulk_readback_calls))
    fi
  fi
  readback_ms=$(( $(now_ms) - readback_started ))
  cleanup_remote
elif [[ $adapter == host-baseline ]]; then
  work="$run_dir/agent/work"
else
  cp -R "$seed" "$work"
fi

grade_status=0
"$task_dir/$(sed -n 's/^grader:[[:space:]]*//p' "$task_dir/task.yaml" | head -n 1)" \
  --work "$work" --answer "$run_dir/agent/answer.md" >"$run_dir/grade.json" || grade_status=$?
wall_ms=$(( $(now_ms) - started ))
[[ -s "$run_dir/grade.json" ]] || { echo "the grader printed nothing" >&2; exit 1; }

metrics='{}'; meta='{}'
[[ -f "$run_dir/agent/metrics.json" ]] && metrics=$(cat "$run_dir/agent/metrics.json")
[[ -f "$run_dir/agent/meta.json" ]] && meta=$(cat "$run_dir/agent/meta.json")
row=$(jq -cn --slurpfile g "$run_dir/grade.json" --argjson m "$metrics" --argjson meta "$meta" \
  --arg task "$task_name" --arg env "$environment" --arg model "${model:-none}" --arg suite "$suite" \
  --arg round "$round" --arg adapter "$adapter" --argjson trial "$trial" --argjson wall "$wall_ms" --argjson setup "$setup_ms" \
  --arg date "$(date -u +%Y-%m-%d)" --arg commit "$(git -C "$evals_dir" rev-parse --short HEAD 2>/dev/null || echo unknown)" \
  --arg seed_strategy "$seed_strategy" --argjson seed_calls "$seed_calls" --arg readback_strategy "$readback_strategy" \
  --argjson readback_calls "$readback_calls" --argjson readback_ms "$readback_ms" \
  '$g[0] as $g | {schema: "forge-eval.live.v1", suite: $suite, task: $task, environment: $env,
    model: ($meta.model // $model), surface: ($meta.surface // $adapter),
    round: (if $round != "" then $round else null end), trial: $trial, date: $date, commit: $commit,
    passed: $g.passed, wall_ms: ($meta.wall_ms // $wall), items: ($m.items // 0),
    tests_passed: $g.tests_passed, tests_total: $g.tests_total,
    notes: ("adapter " + $adapter + "; grade " + ([$g.checks[] | select(.passed | not) | .name] | if length == 0 then "all checks passed" else "failed: " + join(", ") end)),
    workspace: (($m | del(.items)) + {sandbox_setup_ms: $setup}),
    transfer: (if $seed_strategy == "" then null else {seed: $seed_strategy, seed_calls: $seed_calls,
      readback: $readback_strategy, readback_calls: $readback_calls, readback_ms: $readback_ms} end)}
    | with_entries(select(.value != null))')
mkdir -p "$(dirname "$out")"
echo "$row" >>"$out"
echo "run-task: $task_name via $adapter on $environment: passed=$(jq -r .passed "$run_dir/grade.json"), agent exit $status; row appended to $out"
echo "run-task: run directory $run_dir"
[[ $adapter == none ]] && exit 0
exit "$grade_status"
