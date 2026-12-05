#!/usr/bin/env bash
# Adapter: the Direct Host ceiling. Claude Code works on a local copy of the task's tree with
# its native Read, Edit, Grep and Bash tools and no Forge indirection at all.
#
#   host-baseline.sh --task <task-dir> --out <run-dir> [--model claude-opus-5-5] [--trial <n>] [--dry-run]
#   host-baseline.sh --smoke     # checks claude, node and jq are installed
#
# The work tree is <run-dir>/work, prepared from the task's fixture and overlay; grade it with
# the task's grade.sh --work <run-dir>/work. Writes the same files as claude-mcp.sh.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/lib.sh
source "$here/lib.sh"
parse_adapter_args "$@"
model=${model:-claude-opus-5-5}
CLAUDE=${CLAUDE:-claude}

if [[ $smoke -eq 1 ]]; then
  for bin in "$CLAUDE" node jq; do
    command -v "$bin" >/dev/null || { echo "host-baseline: $bin is not installed" >&2; exit 1; }
  done
  echo "host-baseline: ok ($CLAUDE, node, jq present)"
  exit 0
fi

mkdir -p "$out"
work="$out/work"
if [[ $dry_run -eq 0 && ! -d "$work" ]]; then
  "$here/../scripts/lib/prepare-task.sh" "$task_dir" "$work"
fi
cp "$task_dir/$(task_field prompt)" "$out/prompt.md"
# Isolate from user-global MCP servers (e.g. `somewhere`) so the Direct Host ceiling has zero MCP overhead.
printf '{"mcpServers":{}}\n' >"$out/mcp.json"
cmd=("$CLAUDE" -p --model "$model" --output-format stream-json --verbose
  --mcp-config "$out/mcp.json" --strict-mcp-config
  --allowedTools "Read,Edit,MultiEdit,Write,Grep,Glob,Bash"
  --disallowedTools "WebFetch,WebSearch")
if [[ $dry_run -eq 1 ]]; then
  printf '[dry-run] (cd %q &&' "$work"; printf ' %q' "${cmd[@]}"; printf ' < %q)\n' "$out/prompt.md"
  exit 0
fi
timeout_s=$(task_timeout_seconds)
started=$(now_ms)
status=0
(cd "$work" && run_with_timeout "$timeout_s" "${cmd[@]}" <"$out/prompt.md" >"$out/transcript.jsonl" 2>"$out/stderr.log") || status=$?
wall=$(( $(now_ms) - started ))
claude_stream_metrics "$out/transcript.jsonl" "$out/metrics.json" "$out/answer.md"
jq -n --arg model "$model" --argjson wall "$wall" --argjson trial "$trial" --argjson status "$status" \
  '{harness: "host-baseline", surface: "host", model: $model, wall_ms: $wall, trial: $trial, exit_status: $status}' >"$out/meta.json"
exit "$status"
