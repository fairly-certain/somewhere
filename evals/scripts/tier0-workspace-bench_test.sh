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
      and (.step_ms | has("mcp_discover") and has("mcp_sse_progress") and has("read") and has("patch_verify_ok"))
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

echo "tier0-workspace-bench_test: $passed passed, $failed failed"
[[ "$failed" -eq 0 ]]
