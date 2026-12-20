#!/usr/bin/env bash
# Hermetic self-tests for evals/harnesses/{lib,claude-mcp,opencode-mcp,antigravity-mcp,stock-shell,host-baseline}.sh.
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

# 5. opencode_stream_metrics on a trimmed, sanitised `opencode run --format json` transcript (taken
#    from a live patch-verify-loop run): per-step tokens are summed without folding cache.read into
#    tokens_in, reasoning counts as output, llm_thinking_ms excludes tool windows, and answer.md is
#    the last message's text only (step one's narration is left out).
cat >"$tmp/opencode.jsonl" <<'JSONL'
{"type":"step_start","timestamp":1000,"sessionID":"ses_1","part":{"id":"p1","messageID":"m1","type":"step-start"}}
{"type":"text","timestamp":1500,"sessionID":"ses_1","part":{"id":"p2","messageID":"m1","type":"text","text":"I'll start by orienting in the repo."}}
{"type":"tool_use","timestamp":1900,"sessionID":"ses_1","part":{"id":"c1","messageID":"m1","type":"tool","tool":"sw_workspace_capsule_v1","state":{"status":"completed","input":{"machine":"firecracker/test","root":"forge-eval/t"},"output":"Capsule of ~/forge-eval/t on firecracker/test.","metadata":{"metadata":{"truncated":false}},"time":{"start":1200,"end":1900}}}}
{"type":"step_finish","timestamp":1902,"sessionID":"ses_1","part":{"id":"p3","messageID":"m1","type":"step-finish","reason":"tool-calls","cost":0.00115532,"tokens":{"input":6981,"output":179,"reasoning":0,"cache":{"read":256,"write":0}}}}
{"type":"step_start","timestamp":3000,"sessionID":"ses_1","part":{"id":"p4","messageID":"m2","type":"step-start"}}
{"type":"tool_use","timestamp":5000,"sessionID":"ses_1","part":{"id":"c2","messageID":"m2","type":"tool","tool":"sw_workspace_patch_v1","state":{"status":"completed","input":{"edits":[],"verify":[{"command":["node","--test","test/regressions.test.mjs"]}],"revert_on_verify_failure":true},"output":"op_2 succeeded: Patched 3 files. Verification passed in 148 ms.\n[applied, generation 18]\n[verify ok, 148 ms]\n=== verify 1 (exit 0, 147 ms) === $ node --test test/regressions.test.mjs\nℹ duration_ms 105.2","time":{"start":3500,"end":5000}}}}
{"type":"step_finish","timestamp":5002,"sessionID":"ses_1","part":{"id":"p5","messageID":"m2","type":"step-finish","reason":"tool-calls","cost":0.00140267,"tokens":{"input":5599,"output":536,"reasoning":363,"cache":{"read":7808,"write":0}}}}
{"type":"step_start","timestamp":6000,"sessionID":"ses_1","part":{"id":"p6","messageID":"m3","type":"step-start"}}
{"type":"tool_use","timestamp":6300,"sessionID":"ses_1","part":{"id":"c3","messageID":"m3","type":"tool","tool":"skill","state":{"status":"error","input":{"id":"x"},"error":"Unable to load skill x","time":{"start":6200,"end":6300}}}}
{"type":"tool_use","timestamp":6400,"sessionID":"ses_1","part":{"id":"c4","messageID":"m3","type":"tool","tool":"sw_workspace_run_v1","state":{"status":"completed","input":{"command":["node","--test","test/*.test.mjs"]},"output":"op_3 succeeded\n[ok, 167 ms]\n=== step 1 (exit 0, 167 ms) ===","time":{"start":6100,"end":6400}}}}
{"type":"tool_use","timestamp":6600,"sessionID":"ses_1","part":{"id":"c5","messageID":"m3","type":"tool","tool":"sw_workspace_eval_v1","state":{"status":"completed","input":{"code":"return 1"},"output":"op_4 succeeded\n[ok, 20 ms]\n--- result ---\n1","metadata":{"metadata":{"truncated":true}},"time":{"start":6500,"end":6600}}}}
{"type":"step_finish","timestamp":6602,"sessionID":"ses_1","part":{"id":"p7","messageID":"m3","type":"step-finish","reason":"tool-calls","cost":0.00036064,"tokens":{"input":1450,"output":164,"reasoning":8,"cache":{"read":13312,"write":100}}}}
{"type":"step_start","timestamp":7500,"sessionID":"ses_1","part":{"id":"p8","messageID":"m4","type":"step-start"}}
{"type":"text","timestamp":8000,"sessionID":"ses_1","part":{"id":"p9","messageID":"m4","type":"text","text":"Fixed all three."}}
{"type":"text","timestamp":8001,"sessionID":"ses_1","part":{"id":"p10","messageID":"m4","type":"text","text":"Suite: 19 pass."}}
{"type":"step_finish","timestamp":8010,"sessionID":"ses_1","part":{"id":"p11","messageID":"m4","type":"step-finish","reason":"stop","cost":0.00021651,"tokens":{"input":505,"output":161,"reasoning":0,"cache":{"read":14720,"write":0}}}}
JSONL

opencode_stream_metrics "$tmp/opencode.jsonl" "$tmp/opencode.metrics.json" "$tmp/opencode.answer.md"
jq -e '
  .tool_exec_ms == 335
  and .verify_wall_ms == 315
  and .llm_thinking_ms == 4410
  and .tool_error_count == 1
  and .spill_to_disk_count == 1
  and .jq_unpack_count == 0
  and .patch_attempts == 1
  and .patch_first_try_count == 1
  and .patch_first_try_rate == 1
  and .tokens_in == 14635
  and .tokens_cached == 36096
  and .tokens_out == 1411
  and .estimated_usd == 0.003135
  and .items == 9
' "$tmp/opencode.metrics.json" >/dev/null || { echo "FAIL: opencode metrics mismatch:" >&2; cat "$tmp/opencode.metrics.json" >&2; exit 1; }
[[ "$(cat "$tmp/opencode.answer.md")" == $'Fixed all three.\nSuite: 19 pass.' ]] || { echo "FAIL: opencode answer is not the last message only:" >&2; cat "$tmp/opencode.answer.md" >&2; exit 1; }

# 6. opencode-mcp.sh --smoke checks its programs and runs nothing.
OPENCODE=true SOMEWHERE_BIN=true "$here/opencode-mcp.sh" --smoke >/dev/null || { echo "FAIL: opencode-mcp --smoke with programs present" >&2; exit 1; }
if OPENCODE="$tmp/no-such-opencode" "$here/opencode-mcp.sh" --smoke 2>/dev/null; then
  echo "FAIL: opencode-mcp --smoke passed without opencode" >&2; exit 1
fi

# 7. opencode-mcp.sh --dry-run prints the command, runs nothing, and writes a per-run config that
#    denies every tool but the sw server's and replaces the global config directory.
printf '#!/bin/sh\ntouch "%s/opencode-ran"\n' "$tmp" >"$tmp/fake-opencode"
chmod +x "$tmp/fake-opencode"
oc_dry=$(OPENCODE="$tmp/fake-opencode" "$here/opencode-mcp.sh" --task "$task_dir" --machine firecracker/test --root forge-eval/t --out "$tmp/oc-dry" --dry-run)
[[ ! -e "$tmp/opencode-ran" && ! -e "$tmp/oc-dry/transcript.jsonl" ]] || { echo "FAIL: opencode-mcp --dry-run ran the agent" >&2; exit 1; }
for want in "[dry-run]" "--standalone" "OPENCODE_CONFIG_DIR=$tmp/oc-dry/opencode-config" "OPENCODE_DISABLE_PROJECT_CONFIG=1" \
  "OPENCODE_DISABLE_CLAUDE_CODE=1" "-u OPENCODE_CONFIG " "-m opencode-go/deepseek-v4.1-flash#high" "cd $tmp/oc-dry/opencode-work"; do
  [[ "$oc_dry" == *"$want"* ]] || { echo "FAIL: opencode-mcp --dry-run is missing '$want': $oc_dry" >&2; exit 1; }
done
jq -e '
  .permissions == [{action: "*", resource: "*", effect: "deny"}, {action: "sw_*", resource: "*", effect: "allow"}]
  and (.mcp.servers | keys) == ["sw"]
  and .mcp.servers.sw.command[1:] == ["mcp", "serve", "--profile", "coding"]
  and .mcp.servers.sw.timeout.execution == 600000
' "$tmp/oc-dry/opencode-config/opencode.json" >/dev/null || { echo "FAIL: opencode-mcp per-run config does not isolate host tools:" >&2; cat "$tmp/oc-dry/opencode-config/opencode.json" >&2; exit 1; }
[[ -z "$(ls -A "$tmp/oc-dry/opencode-work")" ]] || { echo "FAIL: opencode-mcp working directory is not empty" >&2; exit 1; }
oc_plain=$(OPENCODE_VARIANT='' OPENCODE="$tmp/fake-opencode" "$here/opencode-mcp.sh" --task "$task_dir" --machine firecracker/test --root forge-eval/t --out "$tmp/oc-dry2" --model mistral/deepseek-v4-1-flash-1017 --dry-run)
[[ "$oc_plain" == *"-m mistral/deepseek-v4-1-flash-1017 "* ]] || { echo "FAIL: opencode-mcp appended a variant when OPENCODE_VARIANT is empty: $oc_plain" >&2; exit 1; }

# 8. A transcript cut in the middle of a line, as a timeout leaves it, and a line that is not
#    JSON do not stop the metrics of the lines that arrived: both parsers read the same numbers.
cp "$tmp/opencode.jsonl" "$tmp/opencode-cut.jsonl"
printf 'Error: provider returned 529\n{"type":"tool_use","timestamp":9000,"part":{"id":"c9","messageID":"m5","type":"to' >>"$tmp/opencode-cut.jsonl"
opencode_stream_metrics "$tmp/opencode-cut.jsonl" "$tmp/opencode-cut.metrics.json" "$tmp/opencode-cut.answer.md"
if ! cmp -s "$tmp/opencode.metrics.json" "$tmp/opencode-cut.metrics.json" || ! cmp -s "$tmp/opencode.answer.md" "$tmp/opencode-cut.answer.md"; then
  echo "FAIL: opencode_stream_metrics changed on a cut transcript" >&2; cat "$tmp/opencode-cut.metrics.json" >&2; exit 1
fi
printf '{"type":"result","result":"done","usage":{"input_tokens":5,"output_tokens":7}}\n{"type":"assist' >"$tmp/claude-cut.jsonl"
claude_stream_metrics "$tmp/claude-cut.jsonl" "$tmp/claude-cut.metrics.json" "$tmp/claude-cut.answer.md"
if [[ "$(cat "$tmp/claude-cut.answer.md")" != "done" ]] || ! jq -e '.tokens_out == 7' "$tmp/claude-cut.metrics.json" >/dev/null; then
  echo "FAIL: claude_stream_metrics failed on a cut transcript" >&2; exit 1
fi

# 9. A real run of opencode-mcp.sh against a fake opencode whose output ends in a cut line:
#    meta.json and metrics.json are still written, the exit status is the agent's, and a
#    --model that carries its own #variant is what meta.json records, not OPENCODE_VARIANT.
cat >"$tmp/fake-opencode-run" <<'FAKE'
#!/bin/sh
printf '%s\n' '{"type":"step_start","timestamp":1000,"part":{"messageID":"m1"}}'
printf '%s\n' '{"type":"text","timestamp":1100,"part":{"messageID":"m1","text":"All done."}}'
printf '%s\n' '{"type":"step_finish","timestamp":1200,"part":{"messageID":"m1","cost":0.001,"tokens":{"input":10,"output":5,"reasoning":0,"cache":{"read":3,"write":0}}}}'
printf '{"type":"tool_use","timestamp":1300,"part":{"messa'
exit 3
FAKE
chmod +x "$tmp/fake-opencode-run"
oc_status=0
OPENCODE="$tmp/fake-opencode-run" "$here/opencode-mcp.sh" --task "$task_dir" --machine firecracker/test --root forge-eval/t \
  --out "$tmp/oc-run" --model some/model#medium >/dev/null 2>&1 || oc_status=$?
[[ $oc_status -eq 3 ]] || { echo "FAIL: opencode-mcp exit status $oc_status is not the agent's 3" >&2; exit 1; }
jq -e '.model == "some/model" and .variant == "medium" and .exit_status == 3 and .harness == "opencode-mcp"' "$tmp/oc-run/meta.json" >/dev/null \
  || { echo "FAIL: opencode-mcp meta.json does not record what ran:" >&2; cat "$tmp/oc-run/meta.json" >&2; exit 1; }
jq -e '.tokens_in == 10 and .tokens_out == 5 and .tokens_cached == 3 and .items == 1' "$tmp/oc-run/metrics.json" >/dev/null \
  || { echo "FAIL: opencode-mcp metrics.json from a cut transcript:" >&2; cat "$tmp/oc-run/metrics.json" >&2; exit 1; }
[[ "$(cat "$tmp/oc-run/answer.md")" == "All done." ]] || { echo "FAIL: opencode-mcp answer.md from a cut transcript" >&2; exit 1; }

# 10. antigravity_stream_metrics on a real-schema agy stream-json transcript (`init`, `step_update`,
#     `result`): server timings, patch first-try rate, tool error (both DONE+error and ERROR states),
#     spill detection, token counts, LLM thinking ms, answer extraction, and normalization of
#     `mcp_sw_` / `sw:` / `sw_` safe (`__`) tool names (e.g. `mcp_sw_workspace__patch__v1` -> `workspace.patch.v1`).
cat >"$tmp/agy.jsonl" <<'JSONL'
{"event":"init","conversation_id":"conv-1","init":{"model":"gemini-4-hydrogen-high","cwd":"/tmp/agy-work","tools":["run_command","mcp_sw_workspace__eval__v1","mcp_sw_workspace__patch__v1","mcp_sw_workspace__run__v1"],"permission_mode":"request-review"}}
{"event":"step_update","step_update":{"conversation_id":"conv-1","step_index":0,"state":"DONE","step_type":"user_input"}}
{"event":"step_update","step_update":{"conversation_id":"conv-1","step_index":1,"state":"DONE","step_type":"agent_response","duration_seconds":1.5,"usage":{"input_tokens":400,"output_tokens":60,"thinking_tokens":20,"cache_read_tokens":0,"total_tokens":460}}}
{"event":"step_update","step_update":{"conversation_id":"conv-1","step_index":2,"state":"ACTIVE","step_type":"tool","tool_name":"mcp_sw_workspace__eval__v1","tool_info":{"name":"mcp_sw_workspace__eval__v1","parameters":{"code":"return 1"}}}}
{"event":"step_update","step_update":{"conversation_id":"conv-1","step_index":2,"state":"DONE","step_type":"tool","tool_name":"mcp_sw_workspace__eval__v1","duration_seconds":0.06,"tool_info":{"name":"mcp_sw_workspace__eval__v1","parameters":{"code":"return 1"},"output":"op_1 succeeded\n[ok, 40 ms]\n--- result ---\n1"}}}
{"event":"step_update","step_update":{"conversation_id":"conv-1","step_index":3,"state":"DONE","step_type":"agent_response","duration_seconds":1.2,"usage":{"input_tokens":220,"output_tokens":90,"thinking_tokens":40,"cache_read_tokens":1000,"total_tokens":310}}}
{"event":"step_update","step_update":{"conversation_id":"conv-1","step_index":4,"state":"ERROR","step_type":"tool","tool_name":"mcp_sw_workspace__patch__v1","duration_seconds":0.05,"tool_info":{"name":"mcp_sw_workspace__patch__v1","parameters":{"edits":[]},"error":{"type":"TOOL_ERROR","message":"stale_digest"}}}}
{"event":"step_update","step_update":{"conversation_id":"conv-1","step_index":5,"state":"DONE","step_type":"tool","tool_name":"call_mcp_tool","duration_seconds":0.14,"tool_info":{"name":"call_mcp_tool","parameters":{"ServerName":"sw","ToolName":"workspace__patch__v1","Arguments":{"edits":[]}},"output":"op_3 succeeded\n[applied]\n[verify ok, 110 ms]"}}}
{"event":"step_update","step_update":{"conversation_id":"conv-1","step_index":6,"state":"DONE","step_type":"tool","tool_name":"sw:workspace__run__v1","duration_seconds":0.12,"tool_info":{"name":"sw:workspace__run__v1","parameters":{"command":["node","--test","test/*.test.mjs"]},"output":"op_4 succeeded\n[ok, 90 ms]\nOutput too large; saved to /tmp/tool-results/out.txt"}}}
{"event":"step_update","step_update":{"conversation_id":"conv-1","step_index":7,"state":"ACTIVE","step_type":"agent_response","text_delta":"hydrogen "}}
{"event":"step_update","step_update":{"conversation_id":"conv-1","step_index":7,"state":"DONE","step_type":"agent_response","text_delta":"done\n","duration_seconds":1.5,"usage":{"input_tokens":200,"output_tokens":100,"thinking_tokens":30,"cache_read_tokens":2000,"total_tokens":300}}}
{"event":"result","result":{"conversation_id":"conv-1","status":"SUCCESS","response":"hydrogen done","duration_seconds":5.0,"num_turns":1,"usage":{"input_tokens":820,"output_tokens":250,"thinking_tokens":90,"cache_read_tokens":3000,"total_tokens":1070}}}
JSONL

antigravity_stream_metrics "$tmp/agy.jsonl" "$tmp/agy.metrics.json" "$tmp/agy.answer.md"
jq -e '
  .tool_exec_ms == 240
  and .verify_wall_ms == 200
  and .llm_thinking_ms == 4200
  and .patch_attempts == 2
  and .patch_first_try_count == 1
  and .patch_first_try_rate == 0.5
  and .tool_error_count == 1
  and .spill_to_disk_count == 1
  and .jq_unpack_count == 0
  and .tokens_in == 820
  and .tokens_cached == 3000
  and .tokens_out == 250
  and .items == 7
' "$tmp/agy.metrics.json" >/dev/null || { echo "FAIL: antigravity metrics mismatch:" >&2; cat "$tmp/agy.metrics.json" >&2; exit 1; }
[[ "$(cat "$tmp/agy.answer.md")" == "hydrogen done" ]] || { echo "FAIL: antigravity answer mismatch" >&2; exit 1; }

# 11. antigravity-mcp.sh --smoke checks its programs and runs nothing.
AGY=true SOMEWHERE_BIN=true "$here/antigravity-mcp.sh" --smoke >/dev/null || { echo "FAIL: antigravity-mcp --smoke with programs present" >&2; exit 1; }
if AGY="$tmp/no-such-agy" "$here/antigravity-mcp.sh" --smoke 2>/dev/null; then
  echo "FAIL: antigravity-mcp --smoke passed without agy" >&2; exit 1
fi

# 12. antigravity-mcp.sh --dry-run isolates HOME, writes mcp_config.json with real HOME/env +
#     valid settings.json permissions, puts -p after all flags, defaults to gemini-4-hydrogen-high,
#     and runs nothing.
printf '#!/bin/sh\ntouch "%s/agy-ran"\n' "$tmp" >"$tmp/fake-agy"
chmod +x "$tmp/fake-agy"
mkdir -p "$tmp/real-home/.gemini/antigravity-cli"
agy_dry=$(HOME="$tmp/real-home" XDG_RUNTIME_DIR="/run/user/9999" SOMEWHERE_TEST_ENV="yes" \
  AGY="$tmp/fake-agy" "$here/antigravity-mcp.sh" --task "$task_dir" --machine firecracker/test --root forge-eval/t --out "$tmp/agy-dry" --dry-run)
[[ ! -e "$tmp/agy-ran" && ! -e "$tmp/agy-dry/transcript.jsonl" ]] || { echo "FAIL: antigravity-mcp --dry-run ran the agent" >&2; exit 1; }
# shellcheck disable=SC2016 # literal substring check on dry-run output
for want in "[dry-run]" "HOME=$tmp/agy-dry/agy-home" "--model gemini-4-hydrogen-high" \
  "--output-format stream-json" "--disable-slash-commands" \
  "--settings $tmp/agy-dry/settings.json" "cd $tmp/agy-dry/agy-work" '-p="$(cat '; do
  [[ "$agy_dry" == *"$want"* ]] || { echo "FAIL: antigravity-mcp --dry-run is missing '$want': $agy_dry" >&2; exit 1; }
done
[[ "$agy_dry" != *"GEMINI_HOME="* ]] || { echo "FAIL: antigravity-mcp --dry-run should not set GEMINI_HOME: $agy_dry" >&2; exit 1; }
[[ "$agy_dry" != *" -p --model"* ]] || { echo "FAIL: antigravity-mcp --dry-run passed -p before --model: $agy_dry" >&2; exit 1; }
[[ -L "$tmp/agy-dry/agy-home/.gemini/antigravity-cli" ]] || { echo "FAIL: antigravity-mcp did not symlink antigravity-cli into agy-home" >&2; exit 1; }
[[ "$(readlink "$tmp/agy-dry/agy-home/.gemini/antigravity-cli")" == "$tmp/real-home/.gemini/antigravity-cli" ]] \
  || { echo "FAIL: antigravity-cli symlink target mismatch" >&2; exit 1; }
jq -e --arg home "$tmp/real-home" '
  (.mcpServers | keys) == ["sw"]
  and .mcpServers.sw.args == ["mcp", "serve", "--profile", "coding", "--tool-names", "safe"]
  and .mcpServers.sw.env.HOME == $home
  and .mcpServers.sw.env.XDG_RUNTIME_DIR == "/run/user/9999"
  and .mcpServers.sw.env.SOMEWHERE_TEST_ENV == "yes"
' "$tmp/agy-dry/agy-home/.gemini/config/mcp_config.json" >/dev/null || { echo "FAIL: antigravity-mcp mcp_config.json mismatch:" >&2; cat "$tmp/agy-dry/agy-home/.gemini/config/mcp_config.json" >&2; exit 1; }
jq -e '
  has("disabledTools") == false
  and .toolPermission == "request-review"
  and (.permissions.deny | index("command(*)")) != null
  and (.permissions.deny | index("read_file(*)")) != null
  and (.permissions.deny | index("write_file(*)")) != null
  and .permissions.allow == ["mcp(sw/*)"]
' "$tmp/agy-dry/settings.json" >/dev/null || { echo "FAIL: antigravity-mcp settings.json permissions mismatch:" >&2; cat "$tmp/agy-dry/settings.json" >&2; exit 1; }
[[ -z "$(ls -A "$tmp/agy-dry/agy-work")" ]] || { echo "FAIL: antigravity-mcp working directory is not empty" >&2; exit 1; }

# 13. A real run of antigravity-mcp.sh against a fake agy whose transcript ends in a cut line:
#     verifies -p=... is passed as the final argument, falls back to the last agent_response
#     step's joined text_deltas for answer.md, aggregates step usage, writes meta.json/metrics.json,
#     and exits with the agent's status.
cat >"$tmp/fake-agy-run" <<'FAKE'
#!/bin/sh
last=""
for arg in "$@"; do
  last=$arg
done
case "$last" in
  -p=*) ;;
  *) echo "expected final arg to start with -p=, got: $last" >&2; exit 99 ;;
esac
printf '%s\n' '{"event":"init","conversation_id":"conv-cut","init":{"model":"gemini-4-hydrogen-medium","cwd":"/tmp","tools":[],"permission_mode":"request-review"}}'
printf '%s\n' '{"event":"step_update","step_update":{"conversation_id":"conv-cut","step_index":1,"state":"ACTIVE","step_type":"agent_response","text_delta":"Partial "}}'
printf '%s\n' '{"event":"step_update","step_update":{"conversation_id":"conv-cut","step_index":1,"state":"DONE","step_type":"agent_response","text_delta":"hydrogen answer.","duration_seconds":1.25,"usage":{"input_tokens":50,"output_tokens":12,"thinking_tokens":4,"cache_read_tokens":10,"total_tokens":62}}}'
printf '{"event":"result","result":{"duration_seconds":2.0'
exit 4
FAKE
chmod +x "$tmp/fake-agy-run"
agy_status=0
AGY="$tmp/fake-agy-run" "$here/antigravity-mcp.sh" --task "$task_dir" --machine firecracker/test --root forge-eval/t \
  --out "$tmp/agy-run" --model gemini-4-hydrogen-medium >/dev/null 2>&1 || agy_status=$?
[[ $agy_status -eq 4 ]] || { echo "FAIL: antigravity-mcp exit status $agy_status is not the agent's 4" >&2; exit 1; }
jq -e '.model == "gemini-4-hydrogen-medium" and .exit_status == 4 and .harness == "antigravity-mcp" and .surface == "mcp"' "$tmp/agy-run/meta.json" >/dev/null \
  || { echo "FAIL: antigravity-mcp meta.json mismatch:" >&2; cat "$tmp/agy-run/meta.json" >&2; exit 1; }
jq -e '.items == 1 and .tool_error_count == 0 and .llm_thinking_ms == 1250 and .tokens_in == 50 and .tokens_out == 12 and .tokens_cached == 10' "$tmp/agy-run/metrics.json" >/dev/null \
  || { echo "FAIL: antigravity-mcp metrics.json mismatch:" >&2; cat "$tmp/agy-run/metrics.json" >&2; exit 1; }
[[ "$(cat "$tmp/agy-run/answer.md")" == "Partial hydrogen answer." ]] || { echo "FAIL: antigravity-mcp answer.md fallback mismatch:" >&2; cat "$tmp/agy-run/answer.md" >&2; exit 1; }

# 14. stock-shell.sh (Arm A of the Deletion Test): --smoke, --dry-run isolation, and fake run.
CLAUDE=true SOMEWHERE_BIN=true "$here/stock-shell.sh" --smoke >/dev/null || { echo "FAIL: stock-shell --smoke with programs present" >&2; exit 1; }
if CLAUDE="$tmp/no-such-claude" "$here/stock-shell.sh" --smoke 2>/dev/null; then
  echo "FAIL: stock-shell --smoke passed without claude" >&2; exit 1
fi
printf '#!/bin/sh\ntouch "%s/stock-shell-ran"\n' "$tmp" >"$tmp/fake-claude-stock"
chmod +x "$tmp/fake-claude-stock"
stock_dry=$(CLAUDE="$tmp/fake-claude-stock" "$here/stock-shell.sh" --task "$task_dir" --machine firecracker/test --root forge-eval/t --out "$tmp/stock-dry" --dry-run)
[[ ! -e "$tmp/stock-shell-ran" && ! -e "$tmp/stock-dry/transcript.jsonl" ]] || { echo "FAIL: stock-shell --dry-run ran the agent" >&2; exit 1; }
jq -e '.mcpServers == {}' "$tmp/stock-dry/mcp.json" >/dev/null || { echo "FAIL: stock-shell mcp.json is not empty" >&2; cat "$tmp/stock-dry/mcp.json" >&2; exit 1; }
for want in "[dry-run]" "--strict-mcp-config" "--allowedTools Bash" "--disallowedTools Read" "cd $tmp/stock-dry/shell-work"; do
  [[ "$stock_dry" == *"$want"* ]] || { echo "FAIL: stock-shell --dry-run missing '$want': $stock_dry" >&2; exit 1; }
done
[[ -z "$(ls -A "$tmp/stock-dry/shell-work")" ]] || { echo "FAIL: stock-shell working directory is not empty" >&2; exit 1; }
# shellcheck disable=SC2016 # literal Markdown backticks in prompt check
grep -Fq 'Do not use `sw fs`, `sw mcp`' "$tmp/stock-dry/prompt.md" || { echo "FAIL: stock-shell prompt missing workspace-helper restriction" >&2; cat "$tmp/stock-dry/prompt.md" >&2; exit 1; }
grep -q 'exec firecracker/test -- sh -lc' "$tmp/stock-dry/prompt.md" || { echo "FAIL: stock-shell prompt missing plain shell transport" >&2; cat "$tmp/stock-dry/prompt.md" >&2; exit 1; }

cat >"$tmp/fake-claude-stock-run" <<'FAKE'
#!/bin/sh
printf '%s\n' '{"type":"assistant","message":{"content":[{"type":"tool_use","id":"b1","name":"Bash","input":{"command":"sw exec firecracker/test -- sh -lc '\''cd ~/forge-eval/t && ls'\''"}}]}}'
printf '%s\n' '{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"b1","is_error":false,"content":"README.md"}]}}'
printf '%s\n' '{"type":"result","duration_ms":2000,"duration_api_ms":1500,"total_cost_usd":0.04,"usage":{"input_tokens":100,"cache_creation_input_tokens":0,"cache_read_input_tokens":50,"output_tokens":25},"result":"stock shell ok"}'
exit 0
FAKE
chmod +x "$tmp/fake-claude-stock-run"
CLAUDE="$tmp/fake-claude-stock-run" "$here/stock-shell.sh" --task "$task_dir" --machine firecracker/test --root forge-eval/t --out "$tmp/stock-run" --model claude-opus-5-5 >/dev/null 2>&1
jq -e '.harness == "stock-shell" and .surface == "stock-shell" and .model == "claude-opus-5-5" and .exit_status == 0' "$tmp/stock-run/meta.json" >/dev/null \
  || { echo "FAIL: stock-shell meta.json mismatch:" >&2; cat "$tmp/stock-run/meta.json" >&2; exit 1; }
jq -e '.tokens_in == 100 and .tokens_out == 25 and .tokens_cached == 50 and .items == 2' "$tmp/stock-run/metrics.json" >/dev/null \
  || { echo "FAIL: stock-shell metrics.json mismatch:" >&2; cat "$tmp/stock-run/metrics.json" >&2; exit 1; }
[[ "$(cat "$tmp/stock-run/answer.md")" == "stock shell ok" ]] || { echo "FAIL: stock-shell answer.md mismatch" >&2; exit 1; }

echo "harnesses/lib_test.sh: OK"
