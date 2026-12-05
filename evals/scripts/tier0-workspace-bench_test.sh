#!/usr/bin/env bash
# Hermetic tests for evals/scripts/tier0-workspace-bench.sh.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bench="$script_dir/tier0-workspace-bench.sh"

tmp_root=$(mktemp -d "${TMPDIR:-/tmp}/tier0-bench-test.XXXXXX")
trap 'rm -rf "$tmp_root"' EXIT

passed=0
failed=0

make_fake_sw() {
  local bin=$1
  cat >"$bin" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
log="${FAKE_SW_LOG:?}"
printf '%s\n' "$*" >>"$log"

sub1=${1:-}
sub2=${2:-}
case "$sub1 $sub2" in
  "mcp serve")
    if [[ "${3:-}" == "--help" ]]; then
      echo "usage: sw mcp serve [--profile coding]"
      exit 0
    fi
    if [[ "${FAKE_SW_FAIL_MCP:-0}" == "1" ]]; then
      echo '{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"boom"}}'
      exit 0
    fi
    # Verify --profile coding was passed and both JSON-RPC requests carry MCP 2026-07-28 _meta.
    [[ " $* " == *" --profile coding "* ]] || { echo "missing --profile coding: $*" >&2; exit 2; }
    responses=()
    while IFS= read -r line; do
      [[ -n "$line" ]] || continue
      req_id=$(printf '%s' "$line" | jq -r '.id // "null"')
      proto=$(printf '%s' "$line" | jq -r '.params._meta["io.modelcontextprotocol/protocolVersion"] // ""')
      if [[ "$proto" != "2026-07-28" ]]; then
        responses+=("{\"jsonrpc\":\"2.0\",\"id\":${req_id},\"error\":{\"code\":-32020,\"message\":\"Header mismatch: the MCP-Protocol-Version header is missing\"}}")
        continue
      fi
      if [[ "$line" == *'"server/discover"'* ]]; then
        responses+=('{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2026-07-28","capabilities":{"tools":{}}}}')
      elif [[ "$line" == *'"tools/list"'* ]]; then
        responses+=('{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"workspace.read.v1"},{"name":"workspace.patch.v1"}]}}')
      elif [[ "$line" == *'"tools/call"'* ]]; then
        if [[ "${FAKE_SW_LEAK_SSE:-0}" == "1" ]]; then
          responses+=($'event: message\ndata: {"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"brief"}]}}')
        else
          responses+=('{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"brief"}],"isError":false}}')
        fi
      fi
    done
    if [[ "${FAKE_SW_REVERSE_MCP:-0}" == "1" ]]; then
      for ((i = ${#responses[@]} - 1; i >= 0; i--)); do
        printf '%s\n' "${responses[$i]}"
      done
    else
      for resp in "${responses[@]}"; do
        printf '%s\n' "$resp"
      done
    fi
    exit 0
    ;;
  "mcp read")
    echo '{"rows":[{"key":"workspace.capsule.v1"}]}'
    exit 0
    ;;
  "mcp call")
    cap=${3:-}
    payload=${4:-}
    case "$cap" in
      workspace.capsule.v1)
        echo '{"ecosystems":["node"]}'
        exit 0
        ;;
      workspace.read.v1)
        # One item per requested path, with the bytes and the sha256 of the fixture file of
        # that name. FAKE_SW_CROSSWIRE=1 answers every path with the first path's file, as a
        # provider whose batched reads cross over does. FAKE_SW_WRONG_CONTENT=1 keeps the
        # right sha256 over the first path's bytes. FAKE_SW_STDERR_WARNING=1 prints a
        # warning on stderr beside a correct answer.
        fixture_dir="${FAKE_SW_FIXTURE:?}"
        sha_of() {
          if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
        }
        [[ "${FAKE_SW_STDERR_WARNING:-0}" == "1" ]] && echo "warning: a line that is not JSON" >&2
        first=""
        items="[]"
        while IFS= read -r path; do
          [[ -n "$first" ]] || first=$path
          sha_path=$path content_path=$path
          [[ "${FAKE_SW_CROSSWIRE:-0}" == "1" ]] && sha_path=$first content_path=$first
          [[ "${FAKE_SW_WRONG_CONTENT:-0}" == "1" ]] && content_path=$first
          sha=$(sha_of "$fixture_dir/$sha_path")
          items=$(jq -c --arg p "$path" --arg s "sha256:$sha" --rawfile c "$fixture_dir/$content_path" \
            '. + [{path: $p, sha256: $s, content: $c, truncated: false}]' <<<"$items")
        done < <(jq -r '.items[].path' <<<"$payload")
        jq -cn --argjson items "$items" '{content: [{type: "text", text: "Read files"}], structuredContent: {items: $items}}'
        exit 0
        ;;
      workspace.patch.v1)
        if [[ "$payload" == *"Math.round"* ]]; then
          echo '{"applied":false,"reverted":true}'
        else
          echo '{"applied":true,"reverted":false}'
        fi
        exit 0
        ;;
    esac
    ;;
  "fs outline")
    echo "src/desks/returns.ts: createReturnsDesk"
    exit 0
    ;;
  "fs read")
    if [[ "$*" == *"TIER0_ROLLBACK.txt"* ]]; then
      echo "not_found" >&2
      exit 1
    elif [[ "$*" == *"src/shared/cue.ts"* ]]; then
      echo "export function createCuePlayer() {}"
    elif [[ "$*" == *"src/shared/format.ts"* ]]; then
      echo "return Math.floor(ms / 1000);"
    else
      echo "hello README"
    fi
    exit 0
    ;;
  "fs search")
    for d in a b c d e f; do
      echo "src/desks/${d}.ts:1:import { createSession } from '../shared'"
    done
    exit 0
    ;;
  "fs eval")
    if [[ " $* " == *" --write "* ]]; then
      echo "Error: boom" >&2
      exit 1
    fi
    echo "6"
    exit 0
    ;;
  "fs run")
    if [[ "$*" == *"sw-bulk-seed"* && "${FAKE_SW_NO_TAR:-0}" == "1" ]]; then
      exit 67
    fi
    if [[ " $* " == *" --parallel "* ]]; then
      echo "tier0-alpha"
      echo "tier0-beta"
      echo "tier0-gamma"
    elif [[ " $* " == *"node --test"* ]]; then
      echo "# pass 12"
      echo "# fail 0"
    else
      echo "ok"
    fi
    exit 0
    ;;
  "fs write")
    exit 0
    ;;
esac
echo "unexpected fake sw invocation: $*" >&2
exit 1
EOF
  chmod +x "$bin"
}

pass() {
  passed=$((passed + 1))
  echo "PASS: $1"
}

fail() {
  failed=$((failed + 1))
  echo "FAIL: $1" >&2
}

fake_sw="$tmp_root/sw"
make_fake_sw "$fake_sw"
export FAKE_SW_FIXTURE="$script_dir/../fixtures/ts-desk-app"

# Case 1: Default --out writes outside repo under XDG_STATE_HOME, runs warmup=1 + repeat=3,
# records step_ms/p50_ms/p95_ms/min_ms/max_ms, and includes mcp_discover.
case1="$tmp_root/case1"
mkdir -p "$case1/state"
if XDG_STATE_HOME="$case1/state" SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case1/calls.log" \
  "$bench" --machine fake/m1 >"$case1/stdout.log" 2>&1; then
  out_file="$case1/state/somewhere/eval/tier0.jsonl"
  if [[ -f "$out_file" ]] \
    && jq -e '
      .schema == "forge-eval.live.v1"
      and .passed == true
      and .warmup == 1
      and .repeat == 3
      and (.step_ms | has("mcp_discover") and has("mcp_sse_progress") and has("read") and has("read_many") and has("patch_verify_ok"))
      and (.p50_ms | has("mcp_discover") and has("mcp_sse_progress") and has("read"))
      and (.p95_ms | has("mcp_discover") and has("mcp_sse_progress") and has("read"))
      and (.min_ms | has("mcp_discover") and has("mcp_sse_progress") and has("read"))
      and (.max_ms | has("mcp_discover") and has("mcp_sse_progress") and has("read"))
      and (.step_ms.mcp_discover == .p50_ms.mcp_discover)
      and (.min_ms.mcp_discover <= .p50_ms.mcp_discover)
      and (.p50_ms.mcp_discover <= .p95_ms.mcp_discover)
      and (.p95_ms.mcp_discover <= .max_ms.mcp_discover)
    ' "$out_file" >/dev/null; then
    # Repeatable probes `mcp_discover` + `mcp_sse_progress` each run warmup (1) + repeat (3) = 4 times (8 total).
    mcp_count=$(grep -c '^mcp serve --profile coding$' "$case1/calls.log")
    # Single-shot `patch_verify_ok` runs exactly once.
    good_patch_count=$(grep -c 'Formatting helpers (tier0)' "$case1/calls.log")
    if [[ "$mcp_count" -eq 8 && "$good_patch_count" -eq 1 ]]; then
      pass "default out outside repo + warmup/repeat + percentiles + mcp_discover + mcp_sse_progress"
    else
      fail "expected mcp_count=8 good_patch_count=1, got mcp=$mcp_count good_patch=$good_patch_count"
    fi
  else
    cat "$out_file" 2>/dev/null || true
    fail "case1 jsonl assertions failed"
  fi
else
  cat "$case1/stdout.log" >&2
  fail "case1 exited non-zero"
fi

# Case 2: Explicit --warmup 0 --repeat 1 runs fast (1 sample per probe).
case2="$tmp_root/case2"
mkdir -p "$case2"
if SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case2/calls.log" \
  "$bench" --machine fake/m2 --repo app --warmup 0 --repeat 1 --out "$case2/out.jsonl" >"$case2/stdout.log" 2>&1; then
  mcp_count=$(grep -c '^mcp serve --profile coding$' "$case2/calls.log")
  if [[ "$mcp_count" -eq 2 ]] && jq -e '.passed == true and .warmup == 0 and .repeat == 1 and (.min_ms.mcp_discover == .max_ms.mcp_discover)' "$case2/out.jsonl" >/dev/null; then
    pass "--warmup 0 --repeat 1 fast single-sample mode"
  else
    fail "case2 assertions failed (mcp_count=$mcp_count)"
  fi
else
  cat "$case2/stdout.log" >&2
  fail "case2 exited non-zero"
fi

# Case 3: --dry-run prints commands including mcp_discover and writes nothing to --out.
case3="$tmp_root/case3"
mkdir -p "$case3"
if XDG_STATE_HOME="$case3/state" "$bench" --machine fake/m3 --dry-run >"$case3/stdout.log" 2>&1; then
  if grep -q '\[dry-run\] mcp_discover' "$case3/stdout.log" \
    && grep -q '\[dry-run\] mcp_sse_progress' "$case3/stdout.log" \
    && grep -q "$case3/state/somewhere/eval/tier0.jsonl" "$case3/stdout.log" \
    && [[ ! -e "$case3/state/somewhere/eval/tier0.jsonl" ]]; then
    pass "--dry-run prints mcp_discover, mcp_sse_progress, and default out path without writing"
  else
    cat "$case3/stdout.log" >&2
    fail "case3 dry-run output check failed"
  fi
else
  cat "$case3/stdout.log" >&2
  fail "case3 exited non-zero"
fi

# Case 4: Failing MCP discovery probe fails the bench and records mcp_discover in notes.
case4="$tmp_root/case4"
mkdir -p "$case4"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case4/calls.log" FAKE_SW_FAIL_MCP=1 \
  "$bench" --machine fake/m4 --repo app --warmup 0 --repeat 1 --out "$case4/out.jsonl" >"$case4/stdout.log" 2>&1 || status=$?
if [[ "$status" -ne 0 ]] && jq -e '.passed == false and (.notes | contains("mcp_discover"))' "$case4/out.jsonl" >/dev/null; then
  pass "failing mcp_discover fails bench and records failure"
else
  cat "$case4/stdout.log" >&2
  fail "case4 expected failure on broken mcp_discover (status=$status)"
fi

# Case 5: Out-of-order JSON-RPC responses (id=2 before id=1) still satisfy has_mcp_discovery.
case5="$tmp_root/case5"
mkdir -p "$case5"
if SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case5/calls.log" FAKE_SW_REVERSE_MCP=1 \
  "$bench" --machine fake/m5 --repo app --warmup 0 --repeat 1 --out "$case5/out.jsonl" >"$case5/stdout.log" 2>&1; then
  if jq -e '.passed == true' "$case5/out.jsonl" >/dev/null; then
    pass "out-of-order JSON-RPC responses match by .id"
  else
    cat "$case5/out.jsonl" >&2
    fail "case5 expected passed=true"
  fi
else
  cat "$case5/stdout.log" >&2
  fail "case5 exited non-zero on out-of-order MCP responses"
fi

# Case 6: Raw SSE framing leak (event:/data:) on progressToken tools/call fails mcp_sse_progress.
case6="$tmp_root/case6"
mkdir -p "$case6"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case6/calls.log" FAKE_SW_LEAK_SSE=1 \
  "$bench" --machine fake/m6 --repo app --warmup 0 --repeat 1 --out "$case6/out.jsonl" >"$case6/stdout.log" 2>&1 || status=$?
if [[ "$status" -ne 0 ]] && jq -e '.passed == false and (.notes | contains("mcp_sse_progress"))' "$case6/out.jsonl" >/dev/null; then
  pass "raw SSE framing leak on progressToken fails mcp_sse_progress"
else
  cat "$case6/stdout.log" >&2
  fail "case6 expected failure on leaked SSE framing (status=$status)"
fi

# The fixture's files, as the per-file seed counts them.
fixture_files=$(find "$script_dir/../fixtures/ts-desk-app" -type f -not -path '*/node_modules/*' | wc -l | tr -d ' ')
bulk_seed_calls() { grep -c 'sw-bulk-seed' "$1" || true; }
fs_write_calls() { grep -c '^fs write ' "$1" || true; }

# Case 7: The default seed is one bulk `fs run` call and no `fs write` call, recorded in the row.
case7="$tmp_root/case7"
mkdir -p "$case7"
if SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case7/calls.log" \
  "$bench" --machine fake/m7 --warmup 0 --repeat 1 --out "$case7/out.jsonl" >"$case7/stdout.log" 2>&1; then
  if [[ $(bulk_seed_calls "$case7/calls.log") -eq 1 && $(fs_write_calls "$case7/calls.log") -eq 0 ]] \
    && jq -e '.passed == true and .transfer.seed == "bulk-argv" and .transfer.seed_calls == 1
      and (.workspace.sandbox_setup_ms >= 0) and ([.step_ms | keys[] | select(startswith("seed:"))] | length == 0)' \
      "$case7/out.jsonl" >/dev/null; then
    pass "default seed is one bulk fs run call and no fs write"
  else
    cat "$case7/out.jsonl" >&2
    fail "case7 expected one bulk seed call, got bulk=$(bulk_seed_calls "$case7/calls.log") write=$(fs_write_calls "$case7/calls.log")"
  fi
else
  cat "$case7/stdout.log" >&2
  fail "case7 exited non-zero"
fi

# Case 8: A machine without tar (the bulk call exits 67) falls back to one fs write per file and passes.
case8="$tmp_root/case8"
mkdir -p "$case8"
if SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case8/calls.log" FAKE_SW_NO_TAR=1 \
  "$bench" --machine fake/m8 --warmup 0 --repeat 1 --out "$case8/out.jsonl" >"$case8/stdout.log" 2>&1; then
  if [[ $(bulk_seed_calls "$case8/calls.log") -eq 1 && $(fs_write_calls "$case8/calls.log") -eq $fixture_files ]] \
    && jq -e --argjson n "$fixture_files" '.passed == true and .transfer.seed == "per-file-fallback"
      and .transfer.seed_calls == ($n + 2) and (.notes | contains("seed:bulk") | not)' "$case8/out.jsonl" >/dev/null \
    && grep -q 'seeding file by file' "$case8/stdout.log"; then
    pass "a machine without tar falls back to per-file seeding and still passes"
  else
    cat "$case8/out.jsonl" >&2
    fail "case8 expected the per-file fallback, got bulk=$(bulk_seed_calls "$case8/calls.log") write=$(fs_write_calls "$case8/calls.log")"
  fi
else
  cat "$case8/stdout.log" >&2
  fail "case8 exited non-zero"
fi

# Case 9: --transfer-mode per-file never tries the tar.
case9="$tmp_root/case9"
mkdir -p "$case9"
if SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case9/calls.log" \
  "$bench" --machine fake/m9 --warmup 0 --repeat 1 --transfer-mode per-file --out "$case9/out.jsonl" >"$case9/stdout.log" 2>&1; then
  if [[ $(bulk_seed_calls "$case9/calls.log") -eq 0 && $(fs_write_calls "$case9/calls.log") -eq $fixture_files ]] \
    && jq -e --argjson n "$fixture_files" '.passed == true and .transfer.seed == "per-file" and .transfer.seed_calls == ($n + 1)' \
      "$case9/out.jsonl" >/dev/null; then
    pass "--transfer-mode per-file seeds one fs write per file"
  else
    cat "$case9/out.jsonl" >&2
    fail "case9 expected per-file seeding only"
  fi
else
  cat "$case9/stdout.log" >&2
  fail "case9 exited non-zero"
fi

# Case 10: --transfer-mode bulk fails the bench on a machine without tar instead of falling back.
case10="$tmp_root/case10"
mkdir -p "$case10"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case10/calls.log" FAKE_SW_NO_TAR=1 \
  "$bench" --machine fake/m10 --warmup 0 --repeat 1 --transfer-mode bulk --out "$case10/out.jsonl" >"$case10/stdout.log" 2>&1 || status=$?
if [[ "$status" -ne 0 && $(fs_write_calls "$case10/calls.log") -eq 0 ]] \
  && jq -e '.passed == false and (.notes | contains("failed seed:bulk")) and (.notes | contains("skipped"))
    and (.notes | contains("read_many")) and (.step_ms | has("outline") | not) and (.step_ms | has("mcp_discover"))' "$case10/out.jsonl" >/dev/null \
  && ! grep -q '^fs outline ' "$case10/calls.log" && grep -q 'rm -rf' "$case10/calls.log"; then
  pass "--transfer-mode bulk fails on a machine without tar, skips the root's probes and still cleans up"
else
  cat "$case10/stdout.log" >&2
  fail "case10 expected a recorded seed:bulk failure (status=$status)"
fi

# Case 11: an unknown --transfer-mode is refused before anything runs.
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$tmp_root/case11.log" "$bench" --machine fake/m11 --transfer-mode zip >/dev/null 2>&1 || status=$?
if [[ "$status" -eq 2 && ! -s "$tmp_root/case11.log" ]]; then
  pass "an unknown --transfer-mode exits 2 without calling the machine"
else
  fail "case11 expected exit 2 (status=$status)"
fi

# Case 12: a batched read that answers with another file's bytes fails read_many and the bench.
case12="$tmp_root/case12"
mkdir -p "$case12"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case12/calls.log" FAKE_SW_CROSSWIRE=1 \
  "$bench" --machine fake/m12 --warmup 0 --repeat 1 --out "$case12/out.jsonl" >"$case12/stdout.log" 2>&1 || status=$?
if [[ "$status" -ne 0 ]] && jq -e '.passed == false and (.notes | contains("failed read_many"))
    and (.notes | contains("outline") | not)' "$case12/out.jsonl" >/dev/null; then
  pass "a batched read that returns another file's bytes fails read_many"
else
  cat "$case12/stdout.log" >&2
  fail "case12 expected a recorded read_many failure (status=$status)"
fi

# Case 13: the right sha256 over the wrong bytes fails read_many too.
case13="$tmp_root/case13"
mkdir -p "$case13"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case13/calls.log" FAKE_SW_WRONG_CONTENT=1 \
  "$bench" --machine fake/m13 --warmup 0 --repeat 1 --out "$case13/out.jsonl" >"$case13/stdout.log" 2>&1 || status=$?
if [[ "$status" -ne 0 ]] && jq -e '.passed == false and (.notes | contains("failed read_many"))' "$case13/out.jsonl" >/dev/null; then
  pass "a batched read with the right sha256 over the wrong content fails read_many"
else
  cat "$case13/stdout.log" >&2
  fail "case13 expected a recorded read_many failure (status=$status)"
fi

# Case 14: a warning on stderr beside a correct answer does not fail read_many.
case14="$tmp_root/case14"
mkdir -p "$case14"
if SOMEWHERE_BIN="$fake_sw" FAKE_SW_LOG="$case14/calls.log" FAKE_SW_STDERR_WARNING=1 \
  "$bench" --machine fake/m14 --warmup 0 --repeat 1 --out "$case14/out.jsonl" >"$case14/stdout.log" 2>&1 \
  && jq -e '.passed == true and (.step_ms | has("read_many"))' "$case14/out.jsonl" >/dev/null; then
  pass "a stderr warning beside a correct batched read does not fail read_many"
else
  cat "$case14/stdout.log" >&2
  fail "case14 expected read_many to pass with a stderr warning"
fi

echo "tier0-workspace-bench_test: $passed passed, $failed failed"
[[ "$failed" -eq 0 ]]
