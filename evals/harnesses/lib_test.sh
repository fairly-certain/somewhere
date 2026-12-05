#!/usr/bin/env bash
# Hermetic self-tests for evals/harnesses/{lib,claude-mcp,host-baseline}.sh.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
evals_dir=$(cd "$here/.." && pwd)
# shellcheck source=SCRIPTDIR/lib.sh
source "$here/lib.sh"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/harness-lib-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

# 1. Plain-text (--profile coding) transcript metrics: tool_exec_ms, verify_wall_ms,
#    llm_thinking_ms, patch_first_try_rate, and tokens_in (including cache_creation).
cat >"$tmp/coding.jsonl" <<'JSONL'
{"type":"assistant","message":{"content":[{"type":"tool_use","id":"u1","name":"mcp__sw__workspace_eval_v1","input":{"code":"return 1"}}]}}
{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"u1","is_error":false,"content":"op_1 succeeded\n[ok, 45 ms]\n--- result ---\n1"}]}}
{"type":"assistant","message":{"content":[{"type":"tool_use","id":"u2","name":"mcp__sw__workspace_patch_v1","input":{"edits":[],"verify":[{"command":["node","--test","test/a.test.mjs"]}]}}]}}
{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"u2","is_error":false,"content":"op_2 succeeded\n[applied]\n[verify ok, 128 ms]"}]}}
{"type":"assistant","message":{"content":[{"type":"tool_use","id":"u3","name":"mcp__sw__workspace_run_v1","input":{"command":["node","--test","test/*.test.mjs"]}}]}}
{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"u3","is_error":false,"content":"op_3 succeeded\n[ok, 131 ms]\n=== step 1 (exit 0, 130 ms) ==="}]}}
{"type":"result","duration_ms":6000,"duration_api_ms":5120,"total_cost_usd":0.25,"usage":{"input_tokens":10,"cache_creation_input_tokens":1000,"cache_read_input_tokens":5000,"output_tokens":300},"result":"done"}
JSONL

claude_stream_metrics "$tmp/coding.jsonl" "$tmp/coding.metrics.json" "$tmp/coding.answer.md"
jq -e '
  .tool_exec_ms == 304
  and .verify_wall_ms == 259
  and .llm_thinking_ms == 5120
  and .patch_attempts == 1
  and .patch_first_try_count == 1
  and .patch_first_try_rate == 1
  and .tokens_in == 1010
  and .tokens_cached == 5000
  and .tokens_out == 300
  and .tool_error_count == 0
  and .spill_to_disk_count == 0
  and .jq_unpack_count == 0
' "$tmp/coding.metrics.json" >/dev/null || { echo "FAIL: coding metrics mismatch:" >&2; cat "$tmp/coding.metrics.json" >&2; exit 1; }
[[ "$(cat "$tmp/coding.answer.md")" == "done" ]] || { echo "FAIL: coding answer mismatch" >&2; exit 1; }

# 2. JSON (--profile all) transcript: top-level duration_ms must not double-count nested step duration_ms,
#    and failed patch + spill + jq unpack must be counted accurately.
cat >"$tmp/json-profile.jsonl" <<'JSONL'
{"type":"assistant","message":{"content":[{"type":"tool_use","id":"j1","name":"mcp__sw__workspace_run_v1","input":{"command":["node","--test","test/x.test.mjs"]}}]}}
{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"j1","is_error":false,"content":"{\"duration_ms\":131,\"ok\":true,\"steps\":[{\"duration_ms\":130,\"exit_code\":0}]}"}]}}
{"type":"assistant","message":{"content":[{"type":"tool_use","id":"j2","name":"mcp__sw__workspace_patch_v1","input":{"edits":[]}},{"type":"tool_use","id":"j3","name":"mcp__sw__workspace_patch_v1","input":{"edits":[]}},{"type":"tool_use","id":"j4","name":"Bash","input":{"command":"cat out.json | jq .items"}}]}}
{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"j2","is_error":true,"content":"stale_digest"},{"type":"tool_result","tool_use_id":"j3","is_error":false,"content":"{\"applied\":true,\"verify\":{\"duration_ms\":90,\"steps\":[{\"duration_ms\":89}]}}"},{"type":"tool_result","tool_use_id":"j4","is_error":false,"content":"Output too large; saved to /tmp/tool-results/out.txt"}]}}
{"type":"result","duration_ms":4000,"duration_api_ms":3500,"total_cost_usd":0.15,"usage":{"input_tokens":5,"cache_creation_input_tokens":500,"cache_read_input_tokens":2000,"output_tokens":100},"result":"fixed"}
JSONL

claude_stream_metrics "$tmp/json-profile.jsonl" "$tmp/json.metrics.json" "$tmp/json.answer.md"
jq -e '
  .tool_exec_ms == 221
  and .verify_wall_ms == 221
  and .patch_attempts == 2
  and .patch_first_try_count == 1
  and .patch_first_try_rate == 0.5
  and .tool_error_count == 1
  and .spill_to_disk_count == 1
  and .jq_unpack_count == 1
' "$tmp/json.metrics.json" >/dev/null || { echo "FAIL: json-profile metrics mismatch:" >&2; cat "$tmp/json.metrics.json" >&2; exit 1; }

# 3. claude-mcp.sh --dry-run defaults to --profile coding and --strict-mcp-config.
task_dir="$evals_dir/tasks/coding/patch-verify-loop"
mcp_dry=$("$here/claude-mcp.sh" --task "$task_dir" --machine firecracker/test --root forge-eval/t --out "$tmp/mcp-dry" --dry-run)
jq -e '.mcpServers.sw.args == ["mcp", "serve", "--profile", "coding"]' "$tmp/mcp-dry/mcp.json" >/dev/null || { echo "FAIL: claude-mcp did not default to --profile coding" >&2; cat "$tmp/mcp-dry/mcp.json" >&2; exit 1; }
[[ "$mcp_dry" == *"--strict-mcp-config"* ]] || { echo "FAIL: claude-mcp missing --strict-mcp-config" >&2; exit 1; }

# 4. host-baseline.sh --dry-run isolates global MCP servers via empty mcp.json + --strict-mcp-config.
host_dry=$("$here/host-baseline.sh" --task "$task_dir" --out "$tmp/host-dry" --dry-run)
jq -e '.mcpServers == {}' "$tmp/host-dry/mcp.json" >/dev/null || { echo "FAIL: host-baseline mcp.json is not empty" >&2; cat "$tmp/host-dry/mcp.json" >&2; exit 1; }
[[ "$host_dry" == *"--strict-mcp-config"* ]] || { echo "FAIL: host-baseline missing --strict-mcp-config" >&2; exit 1; }

echo "harnesses/lib_test.sh: OK"
