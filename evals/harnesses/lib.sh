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

# run_with_timeout <seconds> <cmd...>: runs cmd with a portable wall-clock timeout when seconds > 0.
# Uses tools/scripts/lib/portable.sh's `bounded` (macOS-compatible; exits 124 on TERM, 137 on KILL).
run_with_timeout() {
  local secs=$1
  shift
  if [[ -n "$secs" && "$secs" =~ ^[0-9]+$ && "$secs" -gt 0 ]]; then
    local repo_root
    repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
    if [[ -f "$repo_root/tools/scripts/lib/portable.sh" ]]; then
      # shellcheck source=../../tools/scripts/lib/portable.sh
      source "$repo_root/tools/scripts/lib/portable.sh"
      bounded 10 "$secs" "$@"
      return $?
    fi
  fi
  "$@"
}

# task_timeout_seconds: returns EVAL_TIMEOUT_SECONDS if set, else timeout_minutes * 60 from task.yaml.
task_timeout_seconds() {
  if [[ -n "${EVAL_TIMEOUT_SECONDS:-}" ]]; then
    echo "$EVAL_TIMEOUT_SECONDS"
    return
  fi
  local mins
  mins=$(task_field timeout_minutes)
  if [[ -n "$mins" && "$mins" =~ ^[0-9]+$ && "$mins" -gt 0 ]]; then
    echo $(( mins * 60 ))
  else
    echo 0
  fi
}

# json_lines <stream>: the stream's lines that parse as JSON, one per line. A timeout kills an
# agent in the middle of a line, and an agent can print an error that is not JSON; neither
# may stop the metrics of the lines that did arrive.
json_lines() {
  jq -cR 'fromjson? // empty' "$1"
}

# claude_stream_metrics <stream.jsonl> <metrics.json> <answer.md>: derives WorkspaceMetrics
# (tools/internal/eval/workspace.go) and the final answer from a `claude -p --output-format
# stream-json` transcript. Counts are best-effort readings of the transcript:
#   tool_error_count      tool results with is_error
#   spill_to_disk_count   tool results that say their output was saved/spilled to a file
#   jq_unpack_count       Bash calls that pipe through jq
#   patch_attempts        workspace patch / Edit / MultiEdit calls
#   patch_first_try_count those not erroring; patch_first_try_rate = count / attempts
#   tool_exec_ms          sum of server-reported workspace.{run,eval,patch.verify} durations
#   verify_wall_ms        sum of workspace.patch verify durations + workspace.run test commands
#   llm_thinking_ms       Claude stream result.duration_api_ms when reported
#   tokens_in             input_tokens + cache_creation_input_tokens
claude_stream_metrics() {
  local stream=$1 metrics=$2 answer=$3
  json_lines "$stream" | jq -rs '[.[] | select(.type == "result")] | last | .result // ""' >"$answer"
  json_lines "$stream" | jq -s '
    def uses: [.[] | select(.type == "assistant") | .message.content[]? | select(.type == "tool_use")];
    def results: [.[] | select(.type == "user") | .message.content[]? | select(.type == "tool_result")];
    def text: if (.content | type) == "string" then .content else ([.content[]? | .text? // ""] | join("\n")) end;
    def extract_first_ms($re):
      ([scan($re) | .[-1] | tonumber] | first) // 0;
    def run_or_eval_ms($txt):
      ($txt | extract_first_ms("\\[(?:ok|failed(?:, exit -?[0-9]+)?), ([0-9]+) ms(?:,|\\])")) as $plain |
      if $plain > 0 then $plain
      else ($txt | extract_first_ms("\"duration_ms\":\\s*([0-9]+)"))
      end;
    def patch_verify_ms($txt):
      ($txt | extract_first_ms("\\[verify (?:ok|failed(?:, exit -?[0-9]+)?), ([0-9]+) ms\\]")) as $plain |
      if $plain > 0 then $plain
      else ($txt | extract_first_ms("\"verify\":\\{\"duration_ms\":\\s*([0-9]+)"))
      end;
    def is_verify_cmd($input):
      (($input.command // [] | if type == "array" then join(" ") else tostring end) + " " +
       ($input.steps // [] | map(.command // [] | join(" ")) | join(" ")))
      | test("--test|\\btest\\b|\\bvitest\\b|\\bjest\\b|\\bpytest\\b|\\bunittest\\b|\\bverify\\b"; "i");
    (uses) as $uses | (results) as $results |
    (reduce $uses[] as $u ({}; .[$u.id] = $u)) as $use_by_id |
    ([$uses[] | select(.name | test("workspace_patch|workspace\\.patch|Edit|MultiEdit"))]) as $patches |
    ([$patches[].id]) as $pids |
    ([$results[] | select(.is_error == true) | .tool_use_id]) as $errids |
    ([.[] | select(.type == "result")] | last) as $r |
    ([
      $results[] |
      ($use_by_id[.tool_use_id] // {}) as $u |
      (text) as $txt |
      if ($u.name // "" | test("workspace_patch|workspace\\.patch")) then
        (patch_verify_ms($txt)) as $ms | {tool: $ms, verify: $ms}
      elif ($u.name // "" | test("workspace_run|workspace\\.run")) then
        (run_or_eval_ms($txt)) as $ms |
        {tool: $ms, verify: (if is_verify_cmd($u.input // {}) then $ms else 0 end)}
      elif ($u.name // "" | test("workspace_eval|workspace\\.eval")) then
        (run_or_eval_ms($txt)) as $ms | {tool: $ms, verify: 0}
      else
        {tool: 0, verify: 0}
      end
    ]) as $timings |
    ([$timings[].tool] | add // 0) as $tool_ms |
    ([$timings[].verify] | add // 0) as $verify_ms |
    ($patches | length) as $pa |
    ([$pids[] | select(. as $id | $errids | index($id) | not)] | length) as $pft |
    {
      tool_exec_ms: (if $tool_ms > 0 then $tool_ms else null end),
      verify_wall_ms: (if $verify_ms > 0 then $verify_ms else null end),
      llm_thinking_ms: (if (($r.duration_api_ms // 0) > 0) then ($r.duration_api_ms | round) else null end),
      tool_error_count: ($errids | length),
      spill_to_disk_count: ([$results[] | select(text | test("(saved|written|spilled) to .*(tool-results|\\.txt|\\.json)|Output too large"; "i"))] | length),
      jq_unpack_count: ([$uses[] | select(.name == "Bash" and ((.input.command // "") | test("\\bjq\\b")))] | length),
      patch_attempts: $pa,
      patch_first_try_count: $pft,
      patch_first_try_rate: (if $pa > 0 then (($pft / $pa) * 1000 | round / 1000) else null end),
      tokens_in: (if $r.usage != null then (($r.usage.input_tokens // 0) + ($r.usage.cache_creation_input_tokens // 0)) else null end),
      tokens_cached: ($r.usage.cache_read_input_tokens // null),
      tokens_out: ($r.usage.output_tokens // null),
      estimated_usd: ($r.total_cost_usd // null),
      items: (($uses | length) + ([.[] | select(.type == "assistant")] | length))
    } | with_entries(select(.value != null))
  ' >"$metrics"
}

# opencode_stream_metrics <stream.jsonl> <metrics.json> <answer.md>: derives WorkspaceMetrics
# (tools/internal/eval/workspace.go) and the final answer from an `opencode run --format json`
# (OpenCode 2.x) transcript. That stream has one `step_start` / `step_finish` pair per model
# call, each call's parts sharing its messageID; a `tool_use` event per finished tool call
# (`part.tool`, `part.state.{status,input,output,error,time}`); and `text` events. Readings:
#   answer.md             the text parts of the last assistant message that has text, joined;
#                         narration from earlier steps is a different message and is left out
#   tool_error_count      tool calls with state.status "error" (MCP isError lands here too)
#   spill_to_disk_count   tool results OpenCode marked truncated, or whose text says the output
#                         was saved/spilled to a file
#   jq_unpack_count       bash/shell calls that pipe through jq (0 when host tools are denied)
#   patch_attempts        workspace patch calls and built-in edit/multiedit/patch/apply_patch
#   patch_first_try_count those not erroring; patch_first_try_rate = count / attempts
#   tool_exec_ms          sum of server-reported workspace.{run,eval,patch.verify} durations,
#                         the same `[ok, N ms]` / `[verify ok, N ms]` markers as Claude's
#   verify_wall_ms        sum of workspace.patch verify durations + workspace.run test commands
#   llm_thinking_ms       for each step, the time from the previous step_finish (the first
#                         step: its own step_start) to its step_finish, less the union of its
#                         tool calls' state.time windows, summed. step_start fires once the
#                         response starts, so the gap before it is model latency; the reading
#                         includes OpenCode's own small per-step overhead, misses the first
#                         call's latency, and hides model streaming that overlaps a tool call
#   tokens_in             sum over steps of tokens.input + tokens.cache.write; OpenCode's
#                         tokens.input already excludes cache reads, which are reported apart
#   tokens_cached         sum over steps of tokens.cache.read (each call's own cache read, as
#                         Claude's cache_read_input_tokens counts them; never added to tokens_in)
#   tokens_out            sum over steps of tokens.output + tokens.reasoning (reasoning is
#                         reported apart from output, which Claude's output_tokens includes)
#   estimated_usd         sum of step_finish.cost, only when a step reports a numeric cost
#   items                 tool calls + model steps
opencode_stream_metrics() {
  local stream=$1 metrics=$2 answer=$3
  json_lines "$stream" | jq -rs '
    [.[] | select(.type == "text" and ((.part.text // "") != ""))] as $t |
    if ($t | length) == 0 then ""
    else ($t[-1].part.messageID) as $mid | [$t[] | select(.part.messageID == $mid) | .part.text] | join("\n")
    end' >"$answer"
  json_lines "$stream" | jq -s '
    def text: (.state.output // .state.error // "") | if type == "string" then . else tostring end;
    def extract_first_ms($re):
      ([scan($re) | .[-1] | tonumber] | first) // 0;
    def run_or_eval_ms($txt):
      ($txt | extract_first_ms("\\[(?:ok|failed(?:, exit -?[0-9]+)?), ([0-9]+) ms(?:,|\\])")) as $plain |
      if $plain > 0 then $plain
      else ($txt | extract_first_ms("\"duration_ms\":\\s*([0-9]+)"))
      end;
    def patch_verify_ms($txt):
      ($txt | extract_first_ms("\\[verify (?:ok|failed(?:, exit -?[0-9]+)?), ([0-9]+) ms\\]")) as $plain |
      if $plain > 0 then $plain
      else ($txt | extract_first_ms("\"verify\":\\{\"duration_ms\":\\s*([0-9]+)"))
      end;
    def is_verify_cmd($input):
      (($input.command // [] | if type == "array" then join(" ") else tostring end) + " " +
       ($input.steps // [] | map(.command // [] | join(" ")) | join(" ")))
      | test("--test|\\btest\\b|\\bvitest\\b|\\bjest\\b|\\bpytest\\b|\\bunittest\\b|\\bverify\\b"; "i");
    # Length of the union of [start, end] intervals.
    def union_ms:
      sort_by(.[0]) |
      reduce .[] as $i ({end: null, total: 0};
        if .end == null or $i[0] > .end then {end: $i[1], total: (.total + ($i[1] - $i[0]))}
        elif $i[1] > .end then {end: $i[1], total: (.total + ($i[1] - .end))}
        else . end) | .total;
    ([.[] | select(.type == "tool_use") | .part]) as $tools |
    ([.[] | select(.type == "step_finish")]) as $finishes |
    (reduce (.[] | select(.type == "step_start")) as $s ({}; .[$s.part.messageID] = $s.timestamp)) as $starts |
    ([$finishes[].part.tokens // {}]) as $tok |
    ([$finishes[].part.cost | select(type == "number")]) as $costs |
    ([$tools[] | select(.tool | test("workspace_patch|^(edit|multiedit|patch|apply_patch)$"))]) as $patches |
    ([
      $tools[] | (text) as $txt |
      if (.tool | test("workspace_patch")) then
        (patch_verify_ms($txt)) as $ms | {tool: $ms, verify: $ms}
      elif (.tool | test("workspace_run")) then
        (run_or_eval_ms($txt)) as $ms |
        {tool: $ms, verify: (if is_verify_cmd(.state.input // {}) then $ms else 0 end)}
      elif (.tool | test("workspace_eval")) then
        (run_or_eval_ms($txt)) as $ms | {tool: $ms, verify: 0}
      else {tool: 0, verify: 0}
      end
    ]) as $timings |
    ([$timings[].tool] | add // 0) as $tool_ms |
    ([$timings[].verify] | add // 0) as $verify_ms |
    ([
      range(0; $finishes | length) as $k | $finishes[$k] |
      .part.messageID as $mid | .timestamp as $f |
      (if $k > 0 then $finishes[$k - 1].timestamp else ($starts[$mid] // null) end) as $s |
      select($s != null and $f >= $s) |
      ($f - $s) - ([$tools[] | select(.messageID == $mid) | .state.time // {} |
        select(.start != null and .end != null) |
        [([.start, $s] | max), ([.end, $f] | min)] | select(.[1] > .[0])] | union_ms)
    ] | add // 0) as $llm_ms |
    ($patches | length) as $pa |
    ([$patches[] | select(.state.status != "error")] | length) as $pft |
    {
      tool_exec_ms: (if $tool_ms > 0 then $tool_ms else null end),
      verify_wall_ms: (if $verify_ms > 0 then $verify_ms else null end),
      llm_thinking_ms: (if $llm_ms > 0 then $llm_ms else null end),
      tool_error_count: ([$tools[] | select(.state.status == "error")] | length),
      spill_to_disk_count: ([$tools[] | select(
        (.state.metadata.metadata.truncated == true) or (.state.metadata.truncated == true) or
        (text | test("(saved|written|spilled) to .*(tool-results|\\.txt|\\.json)|Output too large"; "i")))] | length),
      jq_unpack_count: ([$tools[] | select((.tool == "bash" or .tool == "shell") and
        ((.state.input.command // "") | tostring | test("\\bjq\\b")))] | length),
      patch_attempts: $pa,
      patch_first_try_count: $pft,
      patch_first_try_rate: (if $pa > 0 then (($pft / $pa) * 1000 | round / 1000) else null end),
      tokens_in: (if ($tok | length) > 0 then ([$tok[] | (.input // 0) + (.cache.write // 0)] | add) else null end),
      tokens_cached: (if ($tok | length) > 0 then ([$tok[] | .cache.read // 0] | add) else null end),
      tokens_out: (if ($tok | length) > 0 then ([$tok[] | (.output // 0) + (.reasoning // 0)] | add) else null end),
      estimated_usd: (if ($costs | length) > 0 then (($costs | add) * 1000000 | round / 1000000) else null end),
      items: (($tools | length) + ($finishes | length))
    } | with_entries(select(.value != null))
  ' >"$metrics"
}

# antigravity_stream_metrics <stream.jsonl> <metrics.json> <answer.md>: derives WorkspaceMetrics
# (tools/internal/eval/workspace.go) and the final answer from an `agy -p --output-format
# stream-json` NDJSON transcript. Handles both nested assistant/user message content blocks and
# top-level tool_use/tool_result events, and falls back to the last assistant text message when
# a cut/timed-out transcript has no final result event.
antigravity_stream_metrics() {
  local stream=$1 metrics=$2 answer=$3
  json_lines "$stream" | jq -rs '
    ([.[] | select(.type == "result")] | last | .result // "") as $res |
    if $res != "" then $res
    else
      ([.[] | select(.type == "assistant") |
        [(.message.content // .content // [])[]? | select(.type == "text") | .text // ""] |
        join("\n") | select(. != "")] | last) // ""
    end' >"$answer"
  json_lines "$stream" | jq -s '
    def uses:
      [.[] |
        if .type == "assistant" then (.message.content // .content // [])[]? | select(.type == "tool_use")
        elif .type == "tool_use" then .
        else empty end];
    def results:
      [.[] |
        if .type == "user" then (.message.content // .content // [])[]? | select(.type == "tool_result")
        elif .type == "tool_result" then .
        else empty end];
    def text:
      (.content // .output // .error // "") |
      if type == "string" then .
      elif type == "array" then ([.[]? | .text? // ""] | join("\n"))
      else tostring end;
    def extract_first_ms($re):
      ([scan($re) | .[-1] | tonumber] | first) // 0;
    def run_or_eval_ms($txt):
      ($txt | extract_first_ms("\\[(?:ok|failed(?:, exit -?[0-9]+)?), ([0-9]+) ms(?:,|\\])")) as $plain |
      if $plain > 0 then $plain
      else ($txt | extract_first_ms("\"duration_ms\":\\s*([0-9]+)"))
      end;
    def patch_verify_ms($txt):
      ($txt | extract_first_ms("\\[verify (?:ok|failed(?:, exit -?[0-9]+)?), ([0-9]+) ms\\]")) as $plain |
      if $plain > 0 then $plain
      else ($txt | extract_first_ms("\"verify\":\\{\"duration_ms\":\\s*([0-9]+)"))
      end;
    def is_verify_cmd($input):
      (($input.command // [] | if type == "array" then join(" ") else tostring end) + " " +
       ($input.steps // [] | map(.command // [] | join(" ")) | join(" ")))
      | test("--test|\\btest\\b|\\bvitest\\b|\\bjest\\b|\\bpytest\\b|\\bunittest\\b|\\bverify\\b"; "i");
    (uses) as $uses | (results) as $results |
    (reduce $uses[] as $u ({}; .[$u.id] = $u)) as $use_by_id |
    ([$uses[] | select((.name // "") | test("workspace_patch|workspace\\.patch|edit_file|multi_edit|Edit|MultiEdit"))]) as $patches |
    ([$patches[].id]) as $pids |
    ([$results[] | select(.is_error == true) | .tool_use_id]) as $errids |
    ([.[] | select(.type == "result")] | last) as $r |
    ([
      $results[] |
      ($use_by_id[.tool_use_id] // {}) as $u |
      (text) as $txt |
      if ($u.name // "" | test("workspace_patch|workspace\\.patch")) then
        (patch_verify_ms($txt)) as $ms | {tool: $ms, verify: $ms}
      elif ($u.name // "" | test("workspace_run|workspace\\.run")) then
        (run_or_eval_ms($txt)) as $ms |
        {tool: $ms, verify: (if is_verify_cmd($u.input // {}) then $ms else 0 end)}
      elif ($u.name // "" | test("workspace_eval|workspace\\.eval")) then
        (run_or_eval_ms($txt)) as $ms | {tool: $ms, verify: 0}
      else
        {tool: 0, verify: 0}
      end
    ]) as $timings |
    ([$timings[].tool] | add // 0) as $tool_ms |
    ([$timings[].verify] | add // 0) as $verify_ms |
    ($patches | length) as $pa |
    ([$pids[] | select(. as $id | $errids | index($id) | not)] | length) as $pft |
    (if (($r.duration_api_ms // 0) > 0) then ($r.duration_api_ms | round)
     elif (($r.duration_ms // 0) > 0) then ([($r.duration_ms - $tool_ms), 0] | max | round)
     else null end) as $llm_ms |
    {
      tool_exec_ms: (if $tool_ms > 0 then $tool_ms else null end),
      verify_wall_ms: (if $verify_ms > 0 then $verify_ms else null end),
      llm_thinking_ms: $llm_ms,
      tool_error_count: ($errids | length),
      spill_to_disk_count: ([$results[] | select(text | test("(saved|written|spilled) to .*(tool-results|\\.txt|\\.json)|Output too large"; "i"))] | length),
      jq_unpack_count: ([$uses[] | select(((.name // "") | test("^(run_command|Bash|bash|shell)$")) and (((.input.command // .input.CommandLine // "") | tostring) | test("\\bjq\\b")))] | length),
      patch_attempts: $pa,
      patch_first_try_count: $pft,
      patch_first_try_rate: (if $pa > 0 then (($pft / $pa) * 1000 | round / 1000) else null end),
      tokens_in: (if $r.usage != null then (($r.usage.input_tokens // 0) + ($r.usage.cache_creation_input_tokens // 0)) else null end),
      tokens_cached: ($r.usage.cache_read_input_tokens // null),
      tokens_out: (if $r.usage != null and (($r.usage.output_tokens != null) or ($r.usage.reasoning_tokens != null)) then (($r.usage.output_tokens // 0) + ($r.usage.reasoning_tokens // 0)) else null end),
      estimated_usd: ($r.total_cost_usd // null),
      items: (($uses | length) + ([.[] | select(.type == "assistant")] | length))
    } | with_entries(select(.value != null))
  ' >"$metrics"
}
