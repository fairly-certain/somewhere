#!/usr/bin/env bash
# Adapter: Antigravity CLI (`agy -p`) driving a Somewhere machine through the sw MCP server only
# (`sw mcp serve`), with built-in host tools disabled. The Tier 2/3 "mcp" surface.
#
#   antigravity-mcp.sh --task <task-dir> --machine <machine> --root <dir under ~> --out <run-dir>
#                      [--model gemini-4-hydrogen-high] [--trial <n>] [--dry-run]
#   antigravity-mcp.sh --smoke     # checks agy, sw and jq are installed; runs nothing
#
# Isolation: HOME points at a per-run directory (<run-dir>/agy-home) with 0700 permissions whose
# .gemini/config/mcp_config.json defines only the `sw` stdio MCP server (`sw mcp serve --profile
# $MCP_PROFILE --tool-names safe`) with an explicit env block preserving the real HOME, PATH,
# TMPDIR, XDG_* and
# SOMEWHERE_* variables so `sw` reaches the real swd. If $HOME/.gemini/antigravity-cli exists,
# it is symlinked into <run-dir>/agy-home/.gemini/antigravity-cli so cached OAuth credentials
# remain available without copying or reading tokens. `--settings <run-dir>/settings.json` sets
# `toolPermission: "request-review"` with `permissions.deny` blocking host file/shell/web tools
# and `permissions.allow` permitting only `mcp(sw/*)`. `--disable-slash-commands` blocks
# slash/skill expansion, and agy runs inside an empty <run-dir>/agy-work working directory with
# stdin from /dev/null.
#
# Writes into <run-dir>: prompt.md, settings.json, agy-home/.gemini/config/mcp_config.json,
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

mkdir -p "$out/agy-work"
out=$(cd "$out" && pwd)
agy_home="$out/agy-home"
mkdir -p "$agy_home/.gemini/config"
chmod 700 "$agy_home" "$agy_home/.gemini" "$agy_home/.gemini/config"
if [[ -L "$agy_home/.gemini/antigravity-cli" ]]; then
  rm -f "$agy_home/.gemini/antigravity-cli"
fi
if [[ -d "${HOME:-}/.gemini/antigravity-cli" && ! -e "$agy_home/.gemini/antigravity-cli" ]]; then
  ln -s "$HOME/.gemini/antigravity-cli" "$agy_home/.gemini/antigravity-cli"
fi

{
  printf "You are working in the repository at ~/%s on the Somewhere machine \`%s\`.\n" "$root" "$machine"
  printf 'Use only the sw workspace tools, passing machine "%s" and root "%s" on every call.\n\n' "$machine" "$root"
  cat "$task_dir/$(task_field prompt)"
} >"$out/prompt.md"

mcp_env=$(jq -n --arg home "${HOME:-}" --arg path "${PATH:-}" '
  ({HOME: $home, PATH: $path} | with_entries(select(.value != "")))
  + (env | with_entries(
      select(
        (.key == "TMPDIR" or .key == "XDG_CONFIG_HOME" or .key == "XDG_STATE_HOME" or .key == "XDG_RUNTIME_DIR"
         or (.key | startswith("SOMEWHERE_")))
        and (.value != "")
      )
    ))
')
jq -n --arg sw "$SOMEWHERE_BIN" --arg profile "$MCP_PROFILE" --argjson env "$mcp_env" \
  '{mcpServers: {sw: {command: $sw, args: ["mcp", "serve", "--profile", $profile, "--tool-names", "safe"], env: $env}}}' \
  >"$agy_home/.gemini/config/mcp_config.json"

jq -n '{
  agentMode: "",
  toolPermission: "request-review",
  artifactReviewPolicy: "always-proceed",
  permissions: {
    deny: [
      "read_file(*)",
      "write_file(*)",
      "command(*)",
      "read_url(*)",
      "execute_url(*)",
      "download_url(*)"
    ],
    allow: [
      "mcp(sw/*)"
    ]
  }
}' >"$out/settings.json"

timeout_s=$(task_timeout_seconds)
cmd=(env "HOME=$agy_home"
  "$AGY" --model "$model" --output-format stream-json
  --disable-slash-commands
  --settings "$out/settings.json")
if [[ -n "$timeout_s" && "$timeout_s" =~ ^[0-9]+$ && "$timeout_s" -gt 0 ]]; then
  cmd+=(--print-timeout "${timeout_s}s")
fi

if [[ $dry_run -eq 1 ]]; then
  printf '[dry-run] cd %q &&' "$out/agy-work"; printf ' %q' "${cmd[@]}"
  # shellcheck disable=SC2016 # the $(cat ...) is printed for the reader, not expanded
  printf ' -p="$(cat %q)" < /dev/null\n' "$out/prompt.md"
  exit 0
fi

started=$(now_ms)
status=0
(cd "$out/agy-work" && run_with_timeout "$timeout_s" "${cmd[@]}" "-p=$(cat "$out/prompt.md")") \
  </dev/null >"$out/transcript.jsonl" 2>"$out/stderr.log" || status=$?
wall=$(( $(now_ms) - started ))
antigravity_stream_metrics "$out/transcript.jsonl" "$out/metrics.json" "$out/answer.md"
jq -n --arg model "$model" --arg profile "$MCP_PROFILE" \
  --argjson wall "$wall" --argjson trial "$trial" --argjson status "$status" \
  '{harness: "antigravity-mcp", surface: "mcp", mcp_profile: $profile, model: $model,
    wall_ms: $wall, trial: $trial, exit_status: $status}' >"$out/meta.json"
exit "$status"
