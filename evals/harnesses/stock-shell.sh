#!/usr/bin/env bash
# Adapter: Arm A ("stock-shell") of the Tier 3 Deletion Test (model-upgrade-review.md).
# Runs an agent with ONLY its stock Bash tool against a seeded sandbox, with zero `sw` MCP
# servers and zero `sw fs` workspace helpers — plain POSIX/bash shell access only.
#
#   stock-shell.sh --task <task-dir> --machine <machine> --root <dir under ~> --out <run-dir>
#                  [--model claude-opus-5-5] [--trial <n>] [--dry-run]
#   stock-shell.sh --smoke     # checks claude, sw and jq are installed; runs nothing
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

if [[ $smoke -eq 1 ]]; then
  for bin in "$CLAUDE" "$SOMEWHERE_BIN" jq; do
    command -v "$bin" >/dev/null || { echo "stock-shell: $bin is not installed" >&2; exit 1; }
  done
  echo "stock-shell: ok ($CLAUDE, $SOMEWHERE_BIN, jq present)"
  exit 0
fi
[[ -n "$machine" && -n "$root" ]] || { echo "stock-shell needs --machine and --root" >&2; exit 2; }

mkdir -p "$out" "$out/shell-work"
{
  printf "You are working in the repository at ~/%s on the sandbox machine \`%s\`.\n" "$root" "$machine"
  printf "Reach the sandbox only with plain shell commands via \`%s exec %s -- sh -lc '<command>'\` (start commands with \`cd ~/%s\`).\n" "$SOMEWHERE_BIN" "$machine" "$root"
  # shellcheck disable=SC2016 # literal Markdown backticks in prompt text
  printf 'Do not use `sw fs`, `sw mcp`, or host files; use only standard POSIX/bash shell tools inside the sandbox.\n\n'
  cat "$task_dir/$(task_field prompt)"
} >"$out/prompt.md"
# Isolate from user-global MCP servers so Arm A has zero MCP overhead or workspace helpers.
printf '{"mcpServers":{}}\n' >"$out/mcp.json"

cmd=("$CLAUDE" -p --model "$model" --output-format stream-json --verbose
  --mcp-config "$out/mcp.json" --strict-mcp-config
  --allowedTools "Bash"
  --disallowedTools "Read,Edit,MultiEdit,Write,Grep,Glob,WebFetch,WebSearch")
if [[ $dry_run -eq 1 ]]; then
  printf '[dry-run] (cd %q &&' "$out/shell-work"; printf ' %q' "${cmd[@]}"; printf ' < %q)\n' "$out/prompt.md"
  exit 0
fi

timeout_s=$(task_timeout_seconds)
started=$(now_ms)
status=0
(cd "$out/shell-work" && run_with_timeout "$timeout_s" "${cmd[@]}" <"$out/prompt.md" >"$out/transcript.jsonl" 2>"$out/stderr.log") || status=$?
wall=$(( $(now_ms) - started ))
claude_stream_metrics "$out/transcript.jsonl" "$out/metrics.json" "$out/answer.md"
jq -n --arg model "$model" --argjson wall "$wall" --argjson trial "$trial" --argjson status "$status" \
  '{harness: "stock-shell", surface: "stock-shell", model: $model, wall_ms: $wall, trial: $trial, exit_status: $status}' >"$out/meta.json"
exit "$status"
