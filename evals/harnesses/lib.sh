#!/usr/bin/env bash
# shellcheck disable=SC2034 # the variables parse_adapter_args sets are the sourcing adapter's
# Shared argument parsing and transcript metrics for the harness adapters (README.md).
# Source it; do not run it.

# parse_adapter_args "$@": sets task_dir, machine, root, out, model, trial, dry_run, smoke.
parse_adapter_args() {
  task_dir="" machine="" root="" out="" model="${MODEL:-}" trial=1 dry_run=0 smoke=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --task) task_dir=$2; shift 2 ;;
      --machine) machine=$2; shift 2 ;;
      --root) root=$2; shift 2 ;;
      --out) out=$2; shift 2 ;;
      --model) model=$2; shift 2 ;;
      --trial) trial=$2; shift 2 ;;
      --dry-run) dry_run=1; shift ;;
      --smoke) smoke=1; shift ;;
      -h|--help) adapter_usage; exit 0 ;;
      *) echo "unknown argument: $1" >&2; adapter_usage; exit 2 ;;
    esac
  done
  if [[ $smoke -eq 0 ]]; then
    [[ -n "$task_dir" && -f "$task_dir/task.yaml" ]] || { echo "--task must name a task pack directory" >&2; exit 2; }
    [[ -n "$out" ]] || { echo "--out is required" >&2; exit 2; }
  fi
}

adapter_usage() {
  cat >&2 <<'USAGE'
usage: <adapter> --task <task-dir> --out <run-dir> [--machine <machine> --root <dir under ~>]
                 [--model <model>] [--trial <n>] [--dry-run] [--smoke]
USAGE
}

# task_field <key>: a top-level scalar of the task's task.yaml.
task_field() {
  sed -n "s/^$1:[[:space:]]*//p" "$task_dir/task.yaml" | head -n 1 | sed -e 's/[[:space:]]*#.*$//'
}

now_ms() {
  if [[ -n "${EPOCHREALTIME:-}" ]]; then
    local t=${EPOCHREALTIME/[.,]/}
    echo $((10#$t / 1000))
  else
    perl -MTime::HiRes=time -e 'printf("%d\n", time() * 1000)'
  fi
}

# claude_stream_metrics <stream.jsonl> <metrics.json> <answer.md>: derives WorkspaceMetrics
# (cli/internal/eval/workspace.go) and the final answer from a `claude -p --output-format
# stream-json` transcript. Counts are best-effort readings of the transcript:
#   tool_error_count      tool results with is_error
#   spill_to_disk_count   tool results that say their output was saved to a file
#   jq_unpack_count       Bash calls that pipe through jq
#   patch_attempts        workspace patch calls; patch_first_try_count those not erroring
claude_stream_metrics() {
  local stream=$1 metrics=$2 answer=$3
  jq -rs '[.[] | select(.type == "result")] | last | .result // ""' "$stream" >"$answer"
  jq -s '
    def uses: [.[] | select(.type == "assistant") | .message.content[]? | select(.type == "tool_use")];
    def results: [.[] | select(.type == "user") | .message.content[]? | select(.type == "tool_result")];
    def text: if (.content | type) == "string" then .content else ([.content[]? | .text? // ""] | join("")) end;
    (uses) as $uses | (results) as $results |
    ([$uses[] | select(.name | test("workspace_patch|workspace\\.patch|Edit|MultiEdit"))]) as $patches |
    ([$patches[].id]) as $pids |
    ([$results[] | select(.is_error == true) | .tool_use_id]) as $errids |
    ([.[] | select(.type == "result")] | last) as $r |
    {
      tool_error_count: ($errids | length),
      spill_to_disk_count: ([$results[] | select(text | test("(saved|written) to .*(tool-results|\\.txt|\\.json)|Output too large"; "i"))] | length),
      jq_unpack_count: ([$uses[] | select(.name == "Bash" and ((.input.command // "") | test("\\bjq\\b")))] | length),
      patch_attempts: ($patches | length),
      patch_first_try_count: ([$pids[] | select(. as $id | $errids | index($id) | not)] | length),
      tokens_in: ($r.usage.input_tokens // null),
      tokens_cached: ($r.usage.cache_read_input_tokens // null),
      tokens_out: ($r.usage.output_tokens // null),
      estimated_usd: ($r.total_cost_usd // null),
      items: (($uses | length) + ([.[] | select(.type == "assistant")] | length))
    } | with_entries(select(.value != null))
  ' "$stream" >"$metrics"
}
