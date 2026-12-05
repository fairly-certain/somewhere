#!/usr/bin/env bash
# Adapter: Antigravity CLI (`agy -p`) driving a Somewhere machine through the sw MCP server only
# (`sw mcp serve`), with built-in host tools disabled. The Tier 2/3 "mcp" surface.
#
#   antigravity-mcp.sh --task <task-dir> --machine <machine> --root <dir under ~> --out <run-dir>
#                      [--model gemini-4-hydrogen-high] [--trial <n>] [--dry-run]
#   antigravity-mcp.sh --smoke     # checks agy, sw and jq are installed; runs nothing
#
# Isolation: GEMINI_HOME points at a per-run directory (<run-dir>/gemini-home) whose
# config/mcp_config.json defines only the `sw` stdio MCP server (`sw mcp serve --profile
# $MCP_PROFILE`). `--settings <run-dir>/settings.json` (also mirrored under
# gemini-home/antigravity-cli/settings.json) disables built-in host filesystem, shell, web, and
# subagent tools, `--disable-slash-commands` blocks slash/skill expansion, and agy runs inside
# an empty <run-dir>/agy-work working directory with stdin from /dev/null.
#
# Writes into <run-dir>: prompt.md, settings.json, gemini-home/config/mcp_config.json,
# transcript.jsonl, stderr.log, answer.md, metrics.json (WorkspaceMetrics plus items), and
# meta.json. Exits with the agent's status.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/lib.sh
source "$here/lib.sh"
parse_adapter_args "$@"
model=${model:-gemini-4-hydrogen-high}
AGY=${AGY:-agy}
SOMEWHERE_BIN=${SOMEWHERE_BIN:-sw}
MCP_PROFILE=${MCP_PROFILE:-coding}

if [[ $smoke -eq 1 ]]; then
  for bin in "$AGY" "$SOMEWHERE_BIN" jq; do
    command -v "$bin" >/dev/null || { echo "antigravity-mcp: $bin is not installed" >&2; exit 1; }
  done
  echo "antigravity-mcp: ok ($AGY, $SOMEWHERE_BIN, jq present)"
  exit 0
fi
[[ -n "$machine" && -n "$root" ]] || { echo "antigravity-mcp needs --machine and --root" >&2; exit 2; }

mkdir -p "$out/gemini-home/config" "$out/gemini-home/antigravity-cli" "$out/agy-work"
out=$(cd "$out" && pwd)
{
  printf "You are working in the repository at ~/%s on the Somewhere machine \`%s\`.\n" "$root" "$machine"
  printf 'Use only the sw workspace tools, passing machine "%s" and root "%s" on every call.\n\n' "$machine" "$root"
  cat "$task_dir/$(task_field prompt)"
} >"$out/prompt.md"

jq -n --arg sw "$SOMEWHERE_BIN" --arg profile "$MCP_PROFILE" \
  '{mcpServers: {sw: {command: $sw, args: ["mcp", "serve", "--profile", $profile]}}}' \
  >"$out/gemini-home/config/mcp_config.json"

jq -n '{
  disabledTools: [
    "read_file",
    "write_file",
    "edit_file",
    "multi_edit",
    "delete_file",
    "list_dir",
    "find_by_name",
    "grep_search",
    "run_command",
    "manage_task",
    "search_web",
    "read_url_content",
    "browser_subagent",
    "invoke_subagent",
    "define_subagent",
    "manage_subagents",
    "run_workflow",
    "swarm",
    "schedule"
  ]
}' >"$out/settings.json"
cp "$out/settings.json" "$out/gemini-home/antigravity-cli/settings.json"

timeout_s=$(task_timeout_seconds)
cmd=(env "GEMINI_HOME=$out/gemini-home"
  "$AGY" -p --model "$model" --output-format stream-json --mode auto
  --dangerously-skip-permissions --disable-slash-commands
  --settings "$out/settings.json")
if [[ -n "$timeout_s" && "$timeout_s" =~ ^[0-9]+$ && "$timeout_s" -gt 0 ]]; then
  cmd+=(--print-timeout "${timeout_s}s")
fi

if [[ $dry_run -eq 1 ]]; then
  printf '[dry-run] cd %q &&' "$out/agy-work"; printf ' %q' "${cmd[@]}"
  # shellcheck disable=SC2016 # the $(cat ...) is printed for the reader, not expanded
  printf ' "$(cat %q)" < /dev/null\n' "$out/prompt.md"
  exit 0
fi

started=$(now_ms)
status=0
(cd "$out/agy-work" && run_with_timeout "$timeout_s" "${cmd[@]}" "$(cat "$out/prompt.md")") \
  </dev/null >"$out/transcript.jsonl" 2>"$out/stderr.log" || status=$?
wall=$(( $(now_ms) - started ))
antigravity_stream_metrics "$out/transcript.jsonl" "$out/metrics.json" "$out/answer.md"
jq -n --arg model "$model" --arg profile "$MCP_PROFILE" \
  --argjson wall "$wall" --argjson trial "$trial" --argjson status "$status" \
  '{harness: "antigravity-mcp", surface: "mcp", mcp_profile: $profile, model: $model,
    wall_ms: $wall, trial: $trial, exit_status: $status}' >"$out/meta.json"
exit "$status"
