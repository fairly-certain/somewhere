#!/usr/bin/env bash
# Adapter: Claude Code driving a Forge machine through the forge MCP server only
# (`forge mcp serve`), with no host file or shell tools. The Tier 2/3 "mcp" surface.
#
#   claude-mcp.sh --task <task-dir> --machine <machine> --root <dir under ~> --out <run-dir>
#                 [--model claude-opus-5-5] [--trial <n>] [--dry-run]
#   claude-mcp.sh --smoke     # checks claude, forge and jq are installed; runs nothing
#
# Writes into <run-dir>: prompt.md, mcp.json, transcript.jsonl, answer.md, metrics.json
# (WorkspaceMetrics plus items) and meta.json. Exits with the agent's status.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/lib.sh
source "$here/lib.sh"
parse_adapter_args "$@"
model=${model:-claude-opus-5-5}
CLAUDE=${CLAUDE:-claude}
SOMEWHERE_BIN=${SOMEWHERE_BIN:-sw}
MCP_PROFILE=${MCP_PROFILE:-coding}

if [[ $smoke -eq 1 ]]; then
  for bin in "$CLAUDE" "$SOMEWHERE_BIN" jq; do
    command -v "$bin" >/dev/null || { echo "claude-mcp: $bin is not installed" >&2; exit 1; }
  done
  echo "claude-mcp: ok ($CLAUDE, $SOMEWHERE_BIN, jq present)"
  exit 0
fi
[[ -n "$machine" && -n "$root" ]] || { echo "claude-mcp needs --machine and --root" >&2; exit 2; }

mkdir -p "$out"
{
  printf "You are working in the repository at ~/%s on the Somewhere machine \`%s\`.\n" "$root" "$machine"
  printf 'Use only the sw workspace tools, passing machine "%s" and root "%s" on every call.\n\n' "$machine" "$root"
  cat "$task_dir/$(task_field prompt)"
} >"$out/prompt.md"
jq -n --arg sw "$SOMEWHERE_BIN" --arg profile "$MCP_PROFILE" \
  '{mcpServers: {sw: {command: $sw, args: ["mcp", "serve", "--profile", $profile]}}}' >"$out/mcp.json"

cmd=("$CLAUDE" -p --model "$model" --output-format stream-json --verbose
  --mcp-config "$out/mcp.json" --strict-mcp-config
  --allowedTools "mcp__sw__workspace_*"
  --disallowedTools "Bash,Read,Edit,Write,MultiEdit,Grep,Glob,WebFetch,WebSearch")
if [[ $dry_run -eq 1 ]]; then
  printf '[dry-run]'; printf ' %q' "${cmd[@]}"; printf ' < %q\n' "$out/prompt.md"
  exit 0
fi

timeout_s=$(task_timeout_seconds)
started=$(now_ms)
status=0
run_with_timeout "$timeout_s" "${cmd[@]}" <"$out/prompt.md" >"$out/transcript.jsonl" 2>"$out/stderr.log" || status=$?
wall=$(( $(now_ms) - started ))
claude_stream_metrics "$out/transcript.jsonl" "$out/metrics.json" "$out/answer.md"
jq -n --arg model "$model" --arg profile "$MCP_PROFILE" --argjson wall "$wall" --argjson trial "$trial" --argjson status "$status" \
  '{harness: "claude-mcp", surface: "mcp", mcp_profile: $profile, model: $model, wall_ms: $wall, trial: $trial, exit_status: $status}' >"$out/meta.json"
exit "$status"
