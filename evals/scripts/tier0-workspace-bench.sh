#!/usr/bin/env bash
# Tier 0: deterministic workspace micro-benchmarks and contract checks against one machine
# (evals/README.md, "Tier 0"). No model runs and nothing is billed beyond the machine itself.
#
#   evals/scripts/tier0-workspace-bench.sh --machine <machine> [--root <dir under ~> | --repo <repo>]
#       [--out <scorecard.jsonl>] [--warmup <N>] [--repeat <M>] [--environment <label>]
#       [--probe-file <path>] [--probe-pattern <pattern>]
#       [--transfer-mode <auto|bulk|per-file>] [--keep] [--dry-run]
#
# With --root (the default, forge-eval/tier0-<timestamp>), it seeds the public ts-desk-app
# fixture into that directory under the machine's home, runs every probe, and removes the
# directory again unless --keep is given. With --repo it runs only the read-only probes
# against an existing checkout and never writes to it.
#
# The seed is one gzipped tar sent as the argv of a single `sw fs run` call
# (lib/bulk-transfer.sh). With --transfer-mode auto (the default, or EVAL_TRANSFER_MODE) a
# machine without tar, or any other bulk failure, falls back to one `sw fs write` call per
# file; bulk fails the bench instead, and per-file never tries the tar. The row's `transfer`
# member records the path taken and its calls, and sandbox_setup_ms times whichever ran.
#
# Probes, each timed across --warmup N (default 1) discarded runs and --repeat M (default 3)
# measured samples (recording step_ms=p50_ms alongside p50_ms, p95_ms, min_ms and max_ms):
# mcp_discover (server/discover + tools/list --profile coding), mcp_sse_progress (server/discover
# + tools/call view.read with progressToken ensuring clean NDJSON without raw SSE framing),
# capsule (workspace.capsule.v1
# when the daemon has it), outline, read, read_many (one workspace.read.v1 call for the six
# desk files, each returned sha256 and content checked against the fixture's own bytes, which
# catches a provider that answers a batched read with another file's content), search, eval in
# JavaScript and Python, eval rollback
# of a throwing --write script, run --parallel with three distinct step outputs, patch with a
# failing verify and revert_on_verify_failure, patch with a passing verify (single-shot), and
# the fixture's whole suite.
#
# It appends one forge-eval.live.v1 row to --out (default
# ${XDG_STATE_HOME:-$HOME/.local/state}/somewhere/eval/tier0.jsonl, outside the repository)
# and exits non-zero when any probe failed. --dry-run prints the commands without running them.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
evals_dir=$(cd "$script_dir/.." && pwd)
fixture="$evals_dir/fixtures/ts-desk-app"
SOMEWHERE_BIN=${SOMEWHERE_BIN:-sw}

machine=""
root=""
repo=""
out="${XDG_STATE_HOME:-$HOME/.local/state}/somewhere/eval/tier0.jsonl"
environment=""
warmup=1
repeat=3
keep=0
dry_run=0
probe_file="README.md"
probe_pattern="import"
transfer_mode=${EVAL_TRANSFER_MODE:-auto}

usage() {
  sed -n '2,36p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit "${1:-2}"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --machine) machine=$2; shift 2 ;;
    --root) root=$2; shift 2 ;;
    --repo) repo=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --warmup) warmup=$2; shift 2 ;;
    --repeat) repeat=$2; shift 2 ;;
    --environment) environment=$2; shift 2 ;;
    --probe-file) probe_file=$2; shift 2 ;;
    --probe-pattern) probe_pattern=$2; shift 2 ;;
    --transfer-mode) transfer_mode=$2; shift 2 ;;
    --keep) keep=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

[[ -n "$machine" ]] || { echo "name the machine with --machine" >&2; usage; }
[[ -z "$root" || -z "$repo" ]] || { echo "give --root or --repo, not both" >&2; exit 2; }
[[ "$warmup" =~ ^[0-9]+$ ]] || { echo "--warmup must be a non-negative integer, got: $warmup" >&2; exit 2; }
[[ "$repeat" =~ ^[1-9][0-9]*$ ]] || { echo "--repeat must be a positive integer, got: $repeat" >&2; exit 2; }
if [[ -z "$repo" && -z "$root" ]]; then
  root="forge-eval/tier0-$(date -u +%Y%m%dT%H%M%SZ)"
fi
if [[ -n "$root" ]]; then
  case "$root" in
    /*|~*|.|./|*..*|"") echo "--root must be a relative directory under the home, without '..'" >&2; exit 2 ;;
  esac
fi
case "$transfer_mode" in
  auto|bulk|per-file) ;;
  *) echo "--transfer-mode is auto, bulk or per-file, got: $transfer_mode" >&2; exit 2 ;;
esac
[[ -n "$environment" ]] || environment=${machine%%/*}
[[ "$environment" != "$machine" ]] || environment="default"
command -v jq >/dev/null || { echo "tier0 needs jq" >&2; exit 2; }
[[ $dry_run -eq 1 ]] || command -v "$SOMEWHERE_BIN" >/dev/null || { echo "no $SOMEWHERE_BIN on PATH" >&2; exit 2; }
# shellcheck source=SCRIPTDIR/lib/bulk-transfer.sh
source "$script_dir/lib/bulk-transfer.sh"

if [[ -n "$repo" ]]; then
  scope=(--repo "$repo")
  scope_json=$(jq -cn --arg m "$machine" --arg r "$repo" '{machine: $m, repository: $r}')
else
  scope=(--root "$root")
  scope_json=$(jq -cn --arg m "$machine" --arg r "$root" '{machine: $m, root: $r}')
fi

now_ms() {
  if [[ -n "${EPOCHREALTIME:-}" ]]; then
    local t=${EPOCHREALTIME/[.,]/}
    echo $((10#$t / 1000))
  else
    perl -MTime::HiRes=time -e 'printf("%d\n", time() * 1000)'
  fi
}

work=$(mktemp -d "${TMPDIR:-/tmp}/forge-eval-tier0.XXXXXX")
trap 'rm -rf "$work"' EXIT

# Per-probe stats are recorded as NDJSON in $stats_file (portable to macOS stock bash 3.2,
# which lacks associative arrays and mapfile).
stats_file="$work/probe-stats.jsonl"
: >"$stats_file"
record_stat() {
  jq -cn --arg k "$1" --argjson p50 "$2" --argjson p95 "$3" --argjson min "$4" --argjson max "$5" \
    '{k: $k, p50: $p50, p95: $p95, min: $min, max: $max}' >>"$stats_file"
}
declare -a failures=() skipped=()
tool_exec_ms=0
stat_min=0
stat_p50=0
stat_p95=0
stat_max=0

# Compute nearest-rank min/p50/p95/max from integer millisecond samples.
compute_stats() {
  local -a sorted=()
  local _sample
  while IFS= read -r _sample; do
    [[ -n "$_sample" ]] && sorted+=("$_sample")
  done < <(printf '%s\n' "$@" | sort -n)
  local n=${#sorted[@]}
  local idx50=$(( (50 * n + 99) / 100 - 1 ))
  local idx95=$(( (95 * n + 99) / 100 - 1 ))
  if (( idx50 < 0 )); then idx50=0; fi
  if (( idx50 >= n )); then idx50=$((n - 1)); fi
  if (( idx95 < 0 )); then idx95=0; fi
  if (( idx95 >= n )); then idx95=$((n - 1)); fi
  stat_min=${sorted[0]}
  stat_p50=${sorted[$idx50]}
  stat_p95=${sorted[$idx95]}
  stat_max=${sorted[$((n - 1))]}
}

# run_probe <warmup_runs> <repeat_runs> <name> <assertion> -- <command...>
# Runs <warmup_runs> discarded iterations followed by <repeat_runs> measured samples. The
# probe fails when any iteration exits non-zero (unless assertion begins with '!') or the
# assertion does not hold.
run_probe() {
  local warmups=$1 repeats=$2 name=$3 assertion=$4
  shift 5
  local log="$work/${name//[^A-Za-z0-9_.-]/_}.out"
  if [[ $dry_run -eq 1 ]]; then
    printf '[dry-run] %s (warmup=%d repeat=%d):' "$name" "$warmups" "$repeats"
    printf ' %q' "$@"
    printf '\n'
    record_stat "$name" 0 0 0 0
    return 0
  fi

  local expect_fail=0
  if [[ $assertion == !* ]]; then
    expect_fail=1
    assertion=${assertion#!}
  fi

  local i status started ended elapsed
  local -a samples=()
  local total=$((warmups + repeats))
  for (( i = 1; i <= total; i++ )); do
    status=0
    started=$(now_ms)
    "$@" >"$log" 2>&1 || status=$?
    ended=$(now_ms)
    elapsed=$((ended - started))
    if { [[ $expect_fail -eq 0 && $status -ne 0 ]] || [[ $expect_fail -eq 1 && $status -eq 0 ]]; } || ! "$assertion" "$log"; then
      failures+=("$name")
      record_stat "$name" "$elapsed" "$elapsed" "$elapsed" "$elapsed"
      printf 'FAIL %-22s %6d ms (exit %d, iter %d/%d)\n' "$name" "$elapsed" "$status" "$i" "$total"
      sed -n '1,20p' "$log" | sed 's/^/    /' || true
      return 0
    fi
    if (( i > warmups )); then
      samples+=("$elapsed")
    fi
  done

  compute_stats "${samples[@]}"
  record_stat "$name" "$stat_p50" "$stat_p95" "$stat_min" "$stat_max"
  tool_exec_ms=$((tool_exec_ms + stat_p50))
  if (( repeats > 1 )); then
    printf 'ok   %-22s p50 %5d ms  p95 %5d ms  (min %d / max %d, n=%d)\n' \
      "$name" "$stat_p50" "$stat_p95" "$stat_min" "$stat_max" "$repeats"
  else
    printf 'ok   %-22s %6d ms\n' "$name" "$stat_p50"
  fi
}

# While probe_skip_reason is set, probe and probe_once record a skip in place of a run: the
# probes of a root that could not be seeded would only fail one after another.
probe_skip_reason=""

# Repeatable probe: honors --warmup and --repeat.
probe() {
  if [[ -n "$probe_skip_reason" ]]; then
    skip "$1" "$probe_skip_reason"
    return 0
  fi
  run_probe "$warmup" "$repeat" "$@"
}

# Single-shot probe: setup, teardown, or state-mutating probes that run once.
probe_once() {
  if [[ -n "$probe_skip_reason" ]]; then
    skip "$1" "$probe_skip_reason"
    return 0
  fi
  run_probe 0 1 "$@"
}

skip() {
  skipped+=("$1")
  printf 'skip %-22s (%s)\n' "$1" "$2"
}

# Sends server/discover + tools/list through `sw mcp serve --profile coding`.
mcp_discover_probe() {
  printf '%s\n%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}' \
    | "$SOMEWHERE_BIN" mcp serve --profile coding
}

# Sends server/discover + tools/call(view.read compute-brief) with progressToken to catch raw SSE framing leaks.
mcp_sse_progress_probe() {
  printf '%s\n%s\n' \
    '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}' \
    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"view.read","arguments":{"view":"compute-brief"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","progressToken":7}}}' \
    | "$SOMEWHERE_BIN" mcp serve --profile coding
}

# Assertions over a probe's captured output.
any_output() { [[ -s "$1" ]]; }
has_mcp_discovery() {
  jq -se '
    length >= 2
    and (([.[] | select(.id == 1)] | first) as $d | ($d != null and ($d.result | type == "object") and ($d.error == null)))
    and (([.[] | select(.id == 2)] | first) as $t | ($t != null and ($t.result.tools | type == "array") and (($t.result.tools | length) > 0) and ($t.error == null)))
  ' "$1" >/dev/null 2>&1
}
has_mcp_sse_progress() {
  ! grep -Eq '^(event:|data:)' "$1" && jq -se '
    length >= 2
    and (([.[] | select(.id == 1)] | first) as $d | ($d != null and ($d.result | type == "object") and ($d.error == null)))
    and (([.[] | select(.id == 2)] | first) as $r | ($r != null and ($r.result | type == "object") and ($r.error == null) and ($r.result.isError != true)))
  ' "$1" >/dev/null 2>&1
}
has_desks() { grep -q 'createReturnsDesk' "$1"; }
# The six desk files a single workspace.read.v1 call asks for in the read_many probe.
read_many_paths=(src/desks/identify.ts src/desks/issues.ts src/desks/removal.ts
  src/desks/returns.ts src/desks/staff.ts src/desks/stock.ts)
host_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}
# read_many_probe: one workspace.read.v1 call for the six desk files. Its stderr goes to a
# side file, so that a warning there cannot break the JSON the assertion reads; a failing
# call prints it.
read_many_probe() {
  local status=0
  "$SOMEWHERE_BIN" mcp call workspace.read.v1 "$read_many_json" 2>"$work/read_many.stderr" || status=$?
  [[ $status -eq 0 ]] || cat "$work/read_many.stderr"
  return "$status"
}
# read_many_consistent <log>: the call returned exactly the six requested paths, none
# truncated, each with the sha256 of the fixture file of that name and with content that
# hashes to it. A batched read that returns another file's bytes, or the right digest over
# the wrong bytes, fails here.
read_many_consistent() {
  local path want got content_sha
  [[ $(jq -r '[.structuredContent.items[]?] | length' "$1" 2>/dev/null) == "${#read_many_paths[@]}" ]] || return 1
  for path in "${read_many_paths[@]}"; do
    want=$(host_sha256 "$fixture/$path")
    got=$(jq -r --arg p "$path" '[.structuredContent.items[]? | select(.path == $p and .truncated != true) | .sha256][0] // ""' "$1" 2>/dev/null) || return 1
    [[ "${got#sha256:}" == "$want" ]] || return 1
    jq -j --arg p "$path" '[.structuredContent.items[]? | select(.path == $p) | .content][0] // ""' "$1" >"$work/read_many.content" 2>/dev/null || return 1
    content_sha=$(host_sha256 "$work/read_many.content")
    [[ "$content_sha" == "$want" ]] || return 1
  done
}
has_cue_player() { grep -q 'createCuePlayer' "$1"; }
has_six_desk_hits() { [[ $(grep -c 'src/desks/' "$1") -ge 6 ]]; }
has_six() { grep -Eq '(^|[^0-9])6([^0-9]|$)' "$1"; }
has_pattern() { grep -q -- "$probe_pattern" "$1"; }
mentions_error() { grep -qi 'boom\|error\|fail' "$1"; }
always() { true; }
three_distinct_steps() {
  grep -q 'tier0-alpha' "$1" && grep -q 'tier0-beta' "$1" && grep -q 'tier0-gamma' "$1"
}
reverted() { grep -Eq '"reverted"[[:space:]]*:[[:space:]]*true' "$1"; }
verified_ok() {
  grep -Eq '"applied"[[:space:]]*:[[:space:]]*true' "$1" && ! grep -Eq '"reverted"[[:space:]]*:[[:space:]]*true' "$1"
}
original_format() { grep -q 'Math.floor(ms / 1000)' "$1"; }
suite_green() { grep -Eq '(# |ℹ )fail 0' "$1"; }

echo "tier0: $machine (${repo:+repo $repo}${root:+root ~/$root}), environment $environment, warmup=$warmup repeat=$repeat"
started_all=$(now_ms)

# seed_per_file: one mkdir call, then one `sw fs write` call per fixture file.
seed_per_file() {
  seed_strategy="per-file" seed_calls=1
  probe_once "seed:mkdir" always -- "$SOMEWHERE_BIN" fs run "$machine" -- mkdir -p -- "$root"
  local file rel
  while IFS= read -r -d '' file; do
    rel=${file#"$fixture"/}
    seed_calls=$((seed_calls + 1))
    probe_once "seed:$rel" always -- "$SOMEWHERE_BIN" fs write "$machine" "$rel" "${scope[@]}" --from "$file"
  done < <(find "$fixture" -type f -not -path '*/node_modules/*' -print0 | sort -z)
}

# Setup: seed the fixture under the root.
setup_ms=0
seed_strategy="" seed_calls=0
if [[ -n "$root" ]]; then
  setup_started=$(now_ms)
  if [[ $transfer_mode == per-file ]]; then
    seed_per_file
  else
    failures_before=${#failures[@]}
    probe_once "seed:bulk" always -- bulk_seed "$machine" "$root" "$fixture" node_modules
    seed_strategy=${bulk_strategy:-bulk} seed_calls=$bulk_calls
    if [[ ${#failures[@]} -gt $failures_before && $transfer_mode == auto ]]; then
      # The bulk seed failed (no tar on the machine, or the call itself): forget that failure
      # and seed file by file, which overwrites anything a partial unpack left.
      if [[ ${#failures[@]} -gt 0 ]]; then
        unset "failures[$(( ${#failures[@]} - 1 ))]"
        failures=(${failures[@]+"${failures[@]}"})
      fi
      echo "note seed:bulk failed; seeding file by file (--transfer-mode auto)"
      bulk_seed_calls=$seed_calls
      seed_per_file
      seed_strategy="per-file-fallback" seed_calls=$((seed_calls + bulk_seed_calls))
    fi
  fi
  setup_ms=$(( $(now_ms) - setup_started ))
  jq -c 'select(.k | startswith("seed:") | not)' "$stats_file" >"$stats_file.tmp"
  mv "$stats_file.tmp" "$stats_file"
  tool_exec_ms=0
  read_path="src/shared/cue.ts"
  read_check=has_cue_player
else
  read_path=$probe_file
  read_check=any_output
fi

# MCP discovery + SSE/progressToken regression probes (`sw mcp serve --profile coding`).
if [[ $dry_run -eq 1 ]] || "$SOMEWHERE_BIN" mcp serve --help >/dev/null 2>&1; then
  probe mcp_discover has_mcp_discovery -- mcp_discover_probe
  probe mcp_sse_progress has_mcp_sse_progress -- mcp_sse_progress_probe
else
  skip mcp_discover "$SOMEWHERE_BIN has no mcp serve subcommand"
  skip mcp_sse_progress "$SOMEWHERE_BIN has no mcp serve subcommand"
fi

# A root that could not be seeded has nothing for the workspace probes to read.
if [[ -n "$root" && ${#failures[@]} -gt 0 ]]; then
  probe_skip_reason="the seed failed"
fi

# capsule: only when the daemon has workspace.capsule.v1.
if [[ $dry_run -eq 1 ]] || "$SOMEWHERE_BIN" mcp read registry --arg capability=workspace.capsule.v1 >/dev/null 2>&1; then
  probe capsule any_output -- "$SOMEWHERE_BIN" mcp call workspace.capsule.v1 "$scope_json"
else
  skip capsule "the daemon has no workspace.capsule.v1"
fi

if [[ -n "$root" ]]; then
  probe outline has_desks -- "$SOMEWHERE_BIN" fs outline "$machine" src "${scope[@]}" --exclude-tests
  probe read "$read_check" -- "$SOMEWHERE_BIN" fs read "$machine" "$read_path" "${scope[@]}"
  read_many_json=$(jq -cn --argjson s "$scope_json" '$s + {items: [$ARGS.positional[] | {path: .}]}' --args "${read_many_paths[@]}")
  probe read_many read_many_consistent -- read_many_probe
  probe search has_six_desk_hits -- "$SOMEWHERE_BIN" fs search "$machine" createSession "${scope[@]}" -F --path src/desks
  probe eval_js has_six -- "$SOMEWHERE_BIN" fs eval "$machine" "${scope[@]}" \
    --code "return ws.list('src/desks', { ext: ['ts'] }).length;"
  probe eval_python has_six -- "$SOMEWHERE_BIN" fs eval "$machine" "${scope[@]}" --lang python \
    --code "ws.emit(len(ws.list('src/desks', ext=['ts'])))"
  probe eval_rollback '!mentions_error' -- "$SOMEWHERE_BIN" fs eval "$machine" "${scope[@]}" --write \
    --code "ws.write('TIER0_ROLLBACK.txt', 'should not stay'); throw new Error('boom');"
  probe eval_rollback_gone '!always' -- "$SOMEWHERE_BIN" fs read "$machine" TIER0_ROLLBACK.txt "${scope[@]}"
else
  probe outline any_output -- "$SOMEWHERE_BIN" fs outline "$machine" . "${scope[@]}" --max-files 20 --exclude-tests
  probe read "$read_check" -- "$SOMEWHERE_BIN" fs read "$machine" "$read_path" "${scope[@]}"
  probe search has_pattern -- "$SOMEWHERE_BIN" fs search "$machine" "$probe_pattern" "${scope[@]}" -F --max-matches 20
  probe eval_js any_output -- "$SOMEWHERE_BIN" fs eval "$machine" "${scope[@]}" --code "return ws.list('', { depth: 1 }).length;"
  probe eval_python any_output -- "$SOMEWHERE_BIN" fs eval "$machine" "${scope[@]}" --lang python --code "ws.emit(len(ws.list('', depth=1)))"
  skip eval_rollback "--repo runs read-only probes"
fi

probe run_parallel three_distinct_steps -- "$SOMEWHERE_BIN" fs run "$machine" "${scope[@]}" --parallel \
  --step 'echo tier0-alpha' --step 'echo tier0-beta' --step 'echo tier0-gamma'

if [[ -n "$root" ]]; then
  bad_patch=$(jq -cn --argjson s "$scope_json" '$s + {
    edits: [{path: "src/shared/format.ts", op: "replace_exact", target: "Math.floor(ms / 1000)", replacement: "Math.round(ms / 1000)"}],
    verify: [{command: ["node", "--test", "test/noisy.test.mjs"]}],
    revert_on_verify_failure: true}')
  probe patch_verify_revert reverted -- "$SOMEWHERE_BIN" mcp call workspace.patch.v1 "$bad_patch"
  probe patch_reverted_bytes original_format -- "$SOMEWHERE_BIN" fs read "$machine" src/shared/format.ts "${scope[@]}"
  good_patch=$(jq -cn --argjson s "$scope_json" '$s + {
    edits: [{path: "src/shared/format.ts", op: "replace_exact", target: "// Formatting helpers", replacement: "// Formatting helpers (tier0)"}],
    verify: [{command: ["node", "--test", "test/noisy.test.mjs"]}],
    revert_on_verify_failure: true}')
  probe_once patch_verify_ok verified_ok -- "$SOMEWHERE_BIN" mcp call workspace.patch.v1 "$good_patch"
  probe verify_suite suite_green -- "$SOMEWHERE_BIN" fs run "$machine" "${scope[@]}" --tail 15 -- \
    node --test --test-reporter=tap test/desks.test.mjs test/shared.test.mjs test/noisy.test.mjs
  verify_ms=$(jq -rs '[.[] | select(.k == "verify_suite") | .p50] | last // 0' "$stats_file")
else
  skip patch "--repo runs read-only probes"
  verify_ms=0
fi

probe_skip_reason=""
if [[ -n "$root" && $keep -eq 0 ]]; then
  probe_once cleanup always -- "$SOMEWHERE_BIN" fs run "$machine" -- rm -rf -- "$root"
fi

wall_ms=$(( $(now_ms) - started_all ))
passed=true
[[ ${#failures[@]} -eq 0 ]] || passed=false

stats_dedup=$(jq -cs 'reduce .[] as $r ({}; .[$r.k] = $r)' "$stats_file")
item_count=$(jq -r 'length' <<<"$stats_dedup")
steps_json=$(jq -c 'map_values(.p50)' <<<"$stats_dedup")
p50_json=$(jq -c 'map_values(.p50)' <<<"$stats_dedup")
p95_json=$(jq -c 'map_values(.p95)' <<<"$stats_dedup")
min_json=$(jq -c 'map_values(.min)' <<<"$stats_dedup")
max_json=$(jq -c 'map_values(.max)' <<<"$stats_dedup")
fail_list=$(if [[ ${#failures[@]} -gt 0 ]]; then printf '%s\n' "${failures[@]}" | jq -R . | jq -sc .; else echo '[]'; fi)
skip_list=$(if [[ ${#skipped[@]} -gt 0 ]]; then printf '%s\n' "${skipped[@]}" | jq -R . | jq -sc .; else echo '[]'; fi)

row=$(jq -cn \
  --arg env "$environment" --arg machine "$machine" --arg date "$(date -u +%Y-%m-%d)" \
  --arg commit "$(git -C "$evals_dir" rev-parse --short HEAD 2>/dev/null || echo unknown)" \
  --argjson passed "$passed" --argjson wall "$wall_ms" --argjson items "$item_count" \
  --argjson warmup "$warmup" --argjson repeat "$repeat" \
  --argjson setup "$setup_ms" --argjson exec "$tool_exec_ms" --argjson verify "$verify_ms" \
  --argjson errors "${#failures[@]}" --argjson steps "$steps_json" \
  --argjson p50 "$p50_json" --argjson p95 "$p95_json" \
  --argjson min "$min_json" --argjson max "$max_json" \
  --argjson failed "$fail_list" --argjson skipped "$skip_list" \
  --arg seed_strategy "$seed_strategy" --argjson seed_calls "$seed_calls" \
  '{schema: "forge-eval.live.v1", suite: "pr-fast", task: "tier0-workspace-bench", environment: $env,
    model: "none", surface: "cli", commit: $commit, date: $date, passed: $passed, wall_ms: $wall,
    items: $items, warmup: $warmup, repeat: $repeat,
    step_ms: $steps, p50_ms: $p50, p95_ms: $p95, min_ms: $min, max_ms: $max,
    notes: ("machine " + $machine + (if ($failed | length) > 0 then "; failed " + ($failed | join(",")) else "" end)
            + (if ($skipped | length) > 0 then "; skipped " + ($skipped | join(",")) else "" end)),
    workspace: {sandbox_setup_ms: $setup, tool_exec_ms: $exec, verify_wall_ms: $verify,
                tool_error_count: $errors, spill_to_disk_count: 0},
    transfer: (if $seed_strategy == "" then null else {seed: $seed_strategy, seed_calls: $seed_calls} end)}
    | with_entries(select(.value != null))')

if [[ $dry_run -eq 1 ]]; then
  echo "[dry-run] would append to $out:"
  echo "$row"
  exit 0
fi
mkdir -p "$(dirname "$out")"
echo "$row" >>"$out"
echo "tier0: ${#failures[@]} failures, ${#skipped[@]} skipped, wall ${wall_ms} ms; row appended to $out"
[[ ${#failures[@]} -eq 0 ]]
