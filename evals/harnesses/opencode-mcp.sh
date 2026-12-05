#!/usr/bin/env bash
# Adapter: OpenCode (`opencode run`) driving a Somewhere machine through the sw MCP server only
# (`sw mcp serve`), with every built-in host tool denied. The Tier 2/3 "mcp" surface.
#
#   opencode-mcp.sh --task <task-dir> --machine <machine> --root <dir under ~> --out <run-dir>
#                   [--model opencode-go/deepseek-v4.1-flash] [--trial <n>] [--dry-run]
#   opencode-mcp.sh --smoke     # checks opencode, sw and jq are installed; runs nothing
#
# Isolation: opencode runs with --standalone (a private server, so the per-run environment
# applies instead of the background service's), OPENCODE_CONFIG_DIR set to a per-run directory
# that replaces ~/.config/opencode (no global MCP servers, plugins, agents, skills or
# AGENTS.md), OPENCODE_DISABLE_PROJECT_CONFIG and OPENCODE_DISABLE_CLAUDE_CODE set, and an
# empty per-run working directory. The per-run opencode.json denies every tool and then allows
# only `sw_*`. Provider auth lives in opencode's data directory, which is left alone.
# OpenCode 2.4.1 keeps its `skill` tool registered even when denied; it lists no skills and
# every call to it is refused.
#
# Writes into <run-dir>: prompt.md, opencode-config/opencode.json, transcript.jsonl,
# stderr.log, answer.md, metrics.json (WorkspaceMetrics plus items) and meta.json.
# Exits with the agent's status.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/lib.sh
source "$here/lib.sh"
parse_adapter_args "$@"
model=${model:-opencode-go/deepseek-v4.1-flash}
OPENCODE=${OPENCODE:-opencode}
SOMEWHERE_BIN=${SOMEWHERE_BIN:-sw}
MCP_PROFILE=${MCP_PROFILE:-coding}
# The reasoning variant, appended as <model>#<variant>; empty sends the model's default.
OPENCODE_VARIANT=${OPENCODE_VARIANT-high}

if [[ $smoke -eq 1 ]]; then
  for bin in "$OPENCODE" "$SOMEWHERE_BIN" jq; do
    command -v "$bin" >/dev/null || { echo "opencode-mcp: $bin is not installed" >&2; exit 1; }
  done
  echo "opencode-mcp: ok ($OPENCODE, $SOMEWHERE_BIN, jq present)"
  exit 0
fi
[[ -n "$machine" && -n "$root" ]] || { echo "opencode-mcp needs --machine and --root" >&2; exit 2; }

mkdir -p "$out/opencode-config" "$out/opencode-work"
out=$(cd "$out" && pwd)
{
  printf "You are working in the repository at ~/%s on the Somewhere machine \`%s\`.\n" "$root" "$machine"
  printf 'Use only the sw workspace tools, passing machine "%s" and root "%s" on every call.\n\n' "$machine" "$root"
  cat "$task_dir/$(task_field prompt)"
} >"$out/prompt.md"

timeout_s=$(task_timeout_seconds)
exec_ms=$(( (timeout_s > 0 ? timeout_s : 600) * 1000 ))
# Rules are matched last-first: deny everything, then allow the sw server's tools.
jq -n --arg sw "$SOMEWHERE_BIN" --arg profile "$MCP_PROFILE" --argjson exec_ms "$exec_ms" '{
  "$schema": "https://opencode.ai/config.json",
  permissions: [
    {action: "*", resource: "*", effect: "deny"},
    {action: "sw_*", resource: "*", effect: "allow"}
  ],
  mcp: {servers: {sw: {type: "local", command: [$sw, "mcp", "serve", "--profile", $profile],
    timeout: {startup: 60000, execution: $exec_ms}}}}
}' >"$out/opencode-config/opencode.json"

model_arg=$model
[[ -n "$OPENCODE_VARIANT" && "$model" != *"#"* ]] && model_arg="$model#$OPENCODE_VARIANT"
# What meta.json records is what ran: a --model that carries its own #variant wins over
# OPENCODE_VARIANT.
run_model=${model_arg%%#*}
run_variant=""
[[ "$model_arg" == *"#"* ]] && run_variant=${model_arg#*#}
cmd=(env -u OPENCODE_CONFIG -u OPENCODE_CONFIG_CONTENT -u OPENCODE_CLI_CONFIG_CONTENT
  "OPENCODE_CONFIG_DIR=$out/opencode-config" OPENCODE_DISABLE_PROJECT_CONFIG=1
  OPENCODE_DISABLE_CLAUDE_CODE=1 OPENCODE_DISABLE_AUTOUPDATE=1
  "$OPENCODE" --standalone run --format json --archived --auto -m "$model_arg")
if [[ $dry_run -eq 1 ]]; then
  printf '[dry-run] cd %q &&' "$out/opencode-work"; printf ' %q' "${cmd[@]}"
  # shellcheck disable=SC2016 # the $(cat ...) is printed for the reader, not expanded
  printf ' "$(cat %q)" < /dev/null\n' "$out/prompt.md"
  exit 0
fi

started=$(now_ms)
status=0
(cd "$out/opencode-work" && run_with_timeout "$timeout_s" "${cmd[@]}" "$(cat "$out/prompt.md")") \
  </dev/null >"$out/transcript.jsonl" 2>"$out/stderr.log" || status=$?
wall=$(( $(now_ms) - started ))
opencode_stream_metrics "$out/transcript.jsonl" "$out/metrics.json" "$out/answer.md"
jq -n --arg model "$run_model" --arg variant "$run_variant" --arg profile "$MCP_PROFILE" \
  --argjson wall "$wall" --argjson trial "$trial" --argjson status "$status" \
  '{harness: "opencode-mcp", surface: "mcp", mcp_profile: $profile, model: $model,
    variant: (if $variant != "" then $variant else null end), wall_ms: $wall, trial: $trial,
    exit_status: $status} | with_entries(select(.value != null))' >"$out/meta.json"
exit "$status"
