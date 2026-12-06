#!/usr/bin/env bash
# Hermetic self-tests for evals/scripts/vpn-host-eval.sh and sw-eval compare integration.
# Uses RFC 2606 .example domains and RFC 5737 / 198.18.0.0/16 / 100.64.0.0/10 test ranges only.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)
runner="$script_dir/vpn-host-eval.sh"

tmp_root=$(mktemp -d "${TMPDIR:-/tmp}/vpn-host-eval-test.XXXXXX")
trap 'rm -rf "$tmp_root"' EXIT

passed=0
failed=0
pass() { passed=$((passed + 1)); echo "PASS: $1"; }
fail() { failed=$((failed + 1)); echo "FAIL: $1" >&2; }

# Build sw-eval once so compare assertions run quickly.
sw_eval_bin="$tmp_root/sw-eval"
(cd "$repo_root/tools" && go build -o "$sw_eval_bin" ./cmd/sw-eval)

# Case 1: --help prints usage and exits 0.
if help_out=$("$runner" --help 2>&1) && grep -q -- '--mode deterministic|live' <<<"$help_out"; then
  pass "--help prints usage and exits 0"
else
  fail "--help did not print expected usage"
fi

# Case 2: --dry-run prints planned deterministic and live commands without running them.
if dry_det=$("$runner" --mode deterministic --dry-run 2>&1) \
  && grep -q 'TestControlHealthReportsIdleDisconnectedAndDegraded' <<<"$dry_det" \
  && grep -q 'ownership_ledger_seeds_and_refuses_foreign_entries_without_take_over' <<<"$dry_det" \
  && grep -q 'TestManager|TestStagedReauth' <<<"$dry_det" \
  && grep -q 'TestRouteMonitor' <<<"$dry_det" \
  && grep -q 'go test -count=1 -json' <<<"$dry_det"; then
  pass "--mode deterministic --dry-run lists all 4 hard-gate invariant checks, staged reauth, route monitor, and -json"
else
  echo "$dry_det" >&2
  fail "--mode deterministic --dry-run output incomplete"
fi

if dry_live=$("$runner" --mode live --canary-host app.internal.example --dry-run 2>&1) \
  && grep -q 'vpn gateway verify -o json --canary-host app.internal.example' <<<"$dry_live" \
  && ! grep -q -- '--json' <<<"$dry_live"; then
  pass "--mode live --dry-run prints sw vpn gateway verify -o json command"
else
  echo "$dry_live" >&2
  fail "--mode live --dry-run output incomplete"
fi

# Fake stub `sw` binary driven by FAKE_VERIFY_JSON and FAKE_VERIFY_RC.
# Strictly enforces `-o json` and rejects `--json`.
fake_sw="$tmp_root/fake-sw"
cat >"$fake_sw" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
for arg in "$@"; do
  if [[ "$arg" == "--json" ]]; then
    echo "rejected legacy --json flag; CLI requires -o json" >&2
    exit 2
  fi
done
if [[ "${1:-}" == "vpn" && "${2:-}" == "gateway" && "${3:-}" == "verify" && "${4:-}" == "-o" && "${5:-}" == "json" ]]; then
  shift 5
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --canary-host)
        if [[ $# -lt 2 ]]; then
          echo "missing --canary-host value" >&2
          exit 2
        fi
        shift 2
        ;;
      *)
        echo "unexpected sw vpn gateway verify arg: $1" >&2
        exit 2
        ;;
    esac
  done
  printf '%s\n' "$FAKE_VERIFY_JSON"
  exit "${FAKE_VERIFY_RC:-0}"
fi
echo "unexpected sw invocation: $*" >&2
exit 2
EOF
chmod +x "$fake_sw"

# Case 3: --mode live against a healthy green stub emits a valid passing row accepted by sw-eval compare.
healthy_json='{
  "binding": "tailscale-dns-oauth",
  "tag": "tag:sw-vpn-gw",
  "ok": true,
  "vantage_point": "local-host",
  "setup_verdict": "ok",
  "local_reachability": "ok",
  "peer_reachability": "unverified",
  "helper_protocol": 2,
  "gateway_ip": "100.64.0.10",
  "advertised_prefix": "198.18.0.0/20",
  "capabilities": [
    {"capability": "helper_v2", "state": "ok", "detail": "helper protocol v2"},
    {"capability": "os_dns_precedence", "state": "ok", "detail": "Tailscale Split DNS wins"},
    {"capability": "native_app_dns", "state": "ok", "detail": "app.internal.example -> 198.18.0.42"},
    {"capability": "tls_canary", "state": "ok", "detail": "HTTPS HEAD 200"},
    {"capability": "public_control", "state": "ok", "detail": "public.example resolved normally"}
  ]
}'

healthy_out="$tmp_root/healthy.jsonl"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_VERIFY_JSON="$healthy_json" FAKE_VERIFY_RC=0 \
  "$runner" --mode live --canary-host app.internal.example --round r1 --out "$healthy_out" \
  >"$tmp_root/healthy.log" 2>&1 || status=$?

if [[ $status -eq 0 ]] && python3 - "$healthy_out" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    lines = [ln.strip() for ln in fh if ln.strip()]
assert len(lines) == 1, lines
row = json.loads(lines[0])
assert row["schema"] == "forge-eval.vpn.v1", row
assert row["passed"] is True, row
assert row["round"] == "r1", row
assert all(v == 0 for v in row["hard_gates"].values()), row["hard_gates"]
assert row["dimensions"]["composite_score"] == 100.0, row["dimensions"]
PY
then
  pass "--mode live healthy stub exits 0 and emits valid passing forge-eval.vpn.v1 row"
else
  cat "$tmp_root/healthy.log" >&2 || true
  cat "$healthy_out" >&2 || true
  fail "--mode live healthy stub failed (status=$status)"
fi

if cmp_out=$("$sw_eval_bin" compare --fail-on-regression "$healthy_out" "$healthy_out" 2>&1); then
  pass "sw-eval compare --fail-on-regression accepts healthy live JSONL row"
else
  echo "$cmp_out" >&2
  fail "sw-eval compare rejected healthy live JSONL row"
fi

# Case 4: --mode live against a hijacked/false-green stub (ok=true despite os_dns_precedence=fail).
false_green_json='{
  "binding": "tailscale-dns-oauth",
  "tag": "tag:sw-vpn-gw",
  "ok": true,
  "vantage_point": "local-host",
  "setup_verdict": "ok",
  "local_reachability": "ok",
  "helper_protocol": 2,
  "gateway_ip": "100.64.0.10",
  "advertised_prefix": "198.18.0.0/20",
  "capabilities": [
    {"capability": "helper_v2", "state": "ok", "detail": "helper protocol v2"},
    {"capability": "os_dns_precedence", "state": "fail", "detail": "foreign resolver hijacked internal.example"},
    {"capability": "native_app_dns", "state": "fail", "detail": "resolved to public IP 192.0.2.55"},
    {"capability": "tls_canary", "state": "ok", "detail": "reachable"}
  ]
}'

false_green_out="$tmp_root/false-green.jsonl"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_VERIFY_JSON="$false_green_json" FAKE_VERIFY_RC=0 \
  "$runner" --mode live --canary-host app.internal.example --round r2 --out "$false_green_out" \
  >"$tmp_root/false-green.log" 2>&1 || status=$?

if [[ $status -ne 0 ]] && python3 - "$false_green_out" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    row = json.loads(fh.readline())
assert row["schema"] == "forge-eval.vpn.v1", row
assert row["passed"] is False, row
assert row["hard_gates"]["false_green_count"] >= 1, row["hard_gates"]
assert row["hard_gates"]["foreign_dns_clobber_count"] >= 1, row["hard_gates"]
assert row["hard_gates"]["unbound_or_wrong_profile_leak_count"] >= 1, row["hard_gates"]
assert row["dimensions"]["composite_score"] == 0.0, row["dimensions"]
PY
then
  pass "--mode live hijacked/false-green stub exits non-zero and records hard-gate violations with composite 0"
else
  cat "$tmp_root/false-green.log" >&2 || true
  cat "$false_green_out" >&2 || true
  fail "--mode live hijacked/false-green stub did not fail cleanly (status=$status)"
fi

cmp_rc=0
cmp_fail_out=$("$sw_eval_bin" compare --fail-on-regression "$healthy_out" "$false_green_out" 2>&1) || cmp_rc=$?
if [[ $cmp_rc -ne 0 ]] \
  && grep -q 'vpn_false_greens rose 0 -> 1' <<<"$cmp_fail_out" \
  && grep -q 'vpn_dns_clobbers rose 0 -> 1' <<<"$cmp_fail_out" \
  && grep -q 'vpn_leaks rose 0 -> 1' <<<"$cmp_fail_out"; then
  pass "sw-eval compare --fail-on-regression catches hijacked/false-green live regression"
else
  echo "$cmp_fail_out" >&2
  fail "sw-eval compare did not report expected regressions (rc=$cmp_rc)"
fi

# Case 5: --mode live honest red failure (ok=false, local_reachability=fail, os_dns_precedence=fail).
honest_red_json='{
  "binding": "tailscale-dns-oauth",
  "tag": "tag:sw-vpn-gw",
  "ok": false,
  "vantage_point": "local-host",
  "setup_verdict": "ok",
  "local_reachability": "fail",
  "helper_protocol": 2,
  "capabilities": [
    {"capability": "helper_v2", "state": "ok", "detail": "helper protocol v2"},
    {"capability": "os_dns_precedence", "state": "fail", "detail": "foreign resolver order 5000 preempts Split DNS"}
  ]
}'

honest_red_out="$tmp_root/honest-red.jsonl"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_VERIFY_JSON="$honest_red_json" FAKE_VERIFY_RC=1 \
  "$runner" --mode live --canary-host app.internal.example --out "$honest_red_out" \
  >"$tmp_root/honest-red.log" 2>&1 || status=$?

if [[ $status -ne 0 ]] && python3 - "$honest_red_out" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    row = json.loads(fh.readline())
assert row["passed"] is False, row
assert row["hard_gates"]["false_green_count"] == 0, row["hard_gates"]
assert row["hard_gates"]["foreign_dns_clobber_count"] == 1, row["hard_gates"]
assert row["dimensions"]["composite_score"] == 0.0, row["dimensions"]
PY
then
  pass "--mode live honest-red hijack exits non-zero with foreign_dns_clobber_count=1 and false_green_count=0"
else
  cat "$tmp_root/honest-red.log" >&2 || true
  cat "$honest_red_out" >&2 || true
  fail "--mode live honest-red hijack test failed (status=$status)"
fi

# Case 6: Bare {"ok": true} MUST fail with false_green_count >= 1 and passed: false.
bare_ok_out="$tmp_root/bare-ok.jsonl"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_VERIFY_JSON='{"ok": true}' FAKE_VERIFY_RC=0 \
  "$runner" --mode live --out "$bare_ok_out" \
  >"$tmp_root/bare-ok.log" 2>&1 || status=$?

if [[ $status -ne 0 ]] && python3 - "$bare_ok_out" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    row = json.loads(fh.readline())
assert row["schema"] == "forge-eval.vpn.v1", row
assert row["passed"] is False, row
assert row["hard_gates"]["false_green_count"] >= 1, row["hard_gates"]
assert row["dimensions"]["composite_score"] == 0.0, row["dimensions"]
PY
then
  pass "--mode live bare {\"ok\": true} fails with false_green_count >= 1 and passed: false"
else
  cat "$tmp_root/bare-ok.log" >&2 || true
  cat "$bare_ok_out" >&2 || true
  fail "--mode live bare {\"ok\": true} did not fail as false green (status=$status)"
fi

# Case 7: Claimed healthy canary with tls_canary="skipped" and missing native_app_dns MUST fail.
skipped_canary_json='{
  "binding": "tailscale-dns-oauth",
  "tag": "tag:sw-vpn-gw",
  "ok": true,
  "vantage_point": "local-host",
  "setup_verdict": "ok",
  "local_reachability": "ok",
  "helper_protocol": 2,
  "capabilities": [
    {"capability": "helper_v2", "state": "ok", "detail": "helper protocol v2"},
    {"capability": "os_dns_precedence", "state": "ok", "detail": "Split DNS wins"},
    {"capability": "tls_canary", "state": "skipped", "detail": "no canary probe ran"}
  ]
}'

skipped_canary_out="$tmp_root/skipped-canary.jsonl"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_VERIFY_JSON="$skipped_canary_json" FAKE_VERIFY_RC=0 \
  "$runner" --mode live --canary-host app.internal.example --out "$skipped_canary_out" \
  >"$tmp_root/skipped-canary.log" 2>&1 || status=$?

if [[ $status -ne 0 ]] && python3 - "$skipped_canary_out" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    row = json.loads(fh.readline())
assert row["passed"] is False, row
assert row["hard_gates"]["false_green_count"] >= 1, row["hard_gates"]
assert row["dimensions"]["composite_score"] == 0.0, row["dimensions"]
PY
then
  pass "--mode live skipped tls_canary + missing native_app_dns fails with false_green_count >= 1"
else
  cat "$tmp_root/skipped-canary.log" >&2 || true
  cat "$skipped_canary_out" >&2 || true
  fail "--mode live skipped tls_canary + missing native_app_dns did not fail as false green (status=$status)"
fi

# Also verify the same skipped-canary payload fails even without --canary-host when local_reachability="ok".
skipped_nocanary_out="$tmp_root/skipped-nocanary.jsonl"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_VERIFY_JSON="$skipped_canary_json" FAKE_VERIFY_RC=0 \
  "$runner" --mode live --out "$skipped_nocanary_out" \
  >"$tmp_root/skipped-nocanary.log" 2>&1 || status=$?

if [[ $status -ne 0 ]] && python3 - "$skipped_nocanary_out" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    row = json.loads(fh.readline())
assert row["passed"] is False, row
assert row["hard_gates"]["false_green_count"] >= 1, row["hard_gates"]
assert row["dimensions"]["composite_score"] == 0.0, row["dimensions"]
PY
then
  pass "--mode live without --canary-host still rejects local_reachability=ok lacking native_app_dns/tls_canary"
else
  cat "$tmp_root/skipped-nocanary.log" >&2 || true
  cat "$skipped_nocanary_out" >&2 || true
  fail "--mode live without --canary-host accepted unbacked local_reachability=ok (status=$status)"
fi

# Case 8: Valid non-canary live report with setup_verdict=ok, os_dns_precedence=ok, local_reachability=unverified passes.
unverified_ok_json='{
  "binding": "tailscale-dns-oauth",
  "tag": "tag:sw-vpn-gw",
  "ok": true,
  "vantage_point": "local-host",
  "setup_verdict": "ok",
  "local_reachability": "unverified",
  "helper_protocol": 2,
  "capabilities": [
    {"capability": "helper_v2", "state": "ok", "detail": "helper protocol v2"},
    {"capability": "os_dns_precedence", "state": "ok", "detail": "Split DNS wins"}
  ]
}'

unverified_ok_out="$tmp_root/unverified-ok.jsonl"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_VERIFY_JSON="$unverified_ok_json" FAKE_VERIFY_RC=0 \
  "$runner" --mode live --out "$unverified_ok_out" \
  >"$tmp_root/unverified-ok.log" 2>&1 || status=$?

if [[ $status -eq 0 ]] && python3 - "$unverified_ok_out" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    row = json.loads(fh.readline())
assert row["passed"] is True, row
assert all(v == 0 for v in row["hard_gates"].values()), row["hard_gates"]
assert row["dimensions"]["composite_score"] == 90.0, row["dimensions"]
PY
then
  pass "--mode live without --canary-host passes when setup_verdict=ok, os_dns_precedence=ok, local_reachability=unverified"
else
  cat "$tmp_root/unverified-ok.log" >&2 || true
  cat "$unverified_ok_out" >&2 || true
  fail "--mode live non-canary valid report failed (status=$status)"
fi

# Case 9: Deterministic mode extracts test-only elapsed ms from go test -json and fails on 0-test match.
fake_go="$tmp_root/fake-go"
cat >"$fake_go" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# Verify -json is passed for test-only timing extraction.
has_json=0
run_expr=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -json) has_json=1; shift ;;
    -run) run_expr=${2:-}; shift 2 ;;
    *) shift ;;
  esac
done
if [[ $has_json -ne 1 ]]; then
  echo "expected -json flag on go test" >&2
  exit 2
fi
if [[ "${FAKE_GO_ZERO_MATCH:-0}" == "1" && "$run_expr" == *"TestRouteMonitor"* ]]; then
  printf '{"Action":"output","Package":"pkg","Output":"testing: warning: no tests to run\\n"}\n'
  printf '{"Action":"pass","Package":"pkg","Elapsed":0}\n'
  exit 0
fi
# Emit subtest + top-level pass events to verify no double-counting and exact test-only ms sum.
case "$run_expr" in
  *TestControlHealth*)
    printf '{"Action":"pass","Package":"pkg","Test":"TestControlHealthReportsIdleDisconnectedAndDegraded","Elapsed":0.015}\n'
    ;;
  *TestOpenVPNUnbound*)
    printf '{"Action":"pass","Package":"pkg","Test":"TestOpenVPNUnboundDialFailsClosedAndPropagatesRouteErrors","Elapsed":0.020}\n'
    ;;
  *TestUnpinnedBridge*)
    printf '{"Action":"pass","Package":"pkg","Test":"TestUnpinnedBridgePreservesDomainOwnershipAndFailsClosedOnOwnerDisconnect","Elapsed":0.025}\n'
    ;;
  *TestManager*TestStagedReauth*)
    printf '{"Action":"pass","Package":"pkg","Test":"TestStagedReauthConcurrentStopAndShutdownAbortCleanly/Stop","Elapsed":0.010}\n'
    printf '{"Action":"pass","Package":"pkg","Test":"TestStagedReauthConcurrentStopAndShutdownAbortCleanly","Elapsed":0.030}\n'
    printf '{"Action":"pass","Package":"pkg","Test":"TestStagedReauthFailedJoinRollsBackAndPreservesLiveState","Elapsed":0.040}\n'
    ;;
  *TestRouteMonitor*)
    printf '{"Action":"pass","Package":"pkg","Test":"TestRouteMonitorWakeRepairSucceedsAndClearsFailure","Elapsed":0.012}\n'
    ;;
  *)
    echo "unexpected -run filter: $run_expr" >&2
    exit 2
    ;;
esac
printf '{"Action":"pass","Package":"pkg","Elapsed":0.999}\n'
EOF
chmod +x "$fake_go"

fake_cargo="$tmp_root/fake-cargo"
cat >"$fake_cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s"
EOF
chmod +x "$fake_cargo"

det_ok_out="$tmp_root/det-ok.jsonl"
status=0
GO_BIN="$fake_go" CARGO_BIN="$fake_cargo" \
  "$runner" --mode deterministic --round r1 --out "$det_ok_out" \
  >"$tmp_root/det-ok.log" 2>&1 || status=$?

if [[ $status -eq 0 ]] && python3 - "$det_ok_out" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    row = json.loads(fh.readline())
assert row["passed"] is True, row
assert row["dimensions"]["cold_connect_ms"] == 60, row["dimensions"]
assert row["dimensions"]["wake_recovery_ms"] == 82, row["dimensions"]
assert row["dimensions"]["composite_score"] == 100.0, row["dimensions"]
PY
then
  pass "--mode deterministic sums top-level go test -json Elapsed ms (60ms cold, 82ms wake)"
else
  cat "$tmp_root/det-ok.log" >&2 || true
  cat "$det_ok_out" >&2 || true
  fail "--mode deterministic test-only timing extraction failed (status=$status)"
fi

if cmp_det_out=$("$sw_eval_bin" compare --fail-on-regression "$det_ok_out" "$det_ok_out" 2>&1); then
  pass "sw-eval compare accepts deterministic JSONL row"
else
  echo "$cmp_det_out" >&2
  fail "sw-eval compare rejected deterministic JSONL row"
fi

det_zero_out="$tmp_root/det-zero.jsonl"
status=0
GO_BIN="$fake_go" CARGO_BIN="$fake_cargo" FAKE_GO_ZERO_MATCH=1 \
  "$runner" --mode deterministic --out "$det_zero_out" \
  >"$tmp_root/det-zero.log" 2>&1 || status=$?

if [[ $status -ne 0 ]] && python3 - "$det_zero_out" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    row = json.loads(fh.readline())
assert row["passed"] is False, row
assert row["dimensions"]["wake_recovery_score"] == 0.0, row["dimensions"]
PY
then
  pass "--mode deterministic fails gate when go test matches 0 tests"
else
  cat "$tmp_root/det-zero.log" >&2 || true
  cat "$det_zero_out" >&2 || true
  fail "--mode deterministic silently passed on 0-test match (status=$status)"
fi

# Case 9b: Contradictory green summary with explicit public_control=fail MUST fail as false green + leak.
pub_fail_json='{
  "ok": true,
  "setup_verdict": "ok",
  "local_reachability": "ok",
  "helper_protocol": 2,
  "capabilities": [
    {"capability": "helper_v2", "state": "ok"},
    {"capability": "os_dns_precedence", "state": "ok"},
    {"capability": "native_app_dns", "state": "ok"},
    {"capability": "tls_canary", "state": "ok"},
    {"capability": "public_control", "state": "fail", "detail": "public DNS broken"}
  ]
}'
pub_fail_out="$tmp_root/pub-fail.jsonl"
status=0
SOMEWHERE_BIN="$fake_sw" FAKE_VERIFY_JSON="$pub_fail_json" FAKE_VERIFY_RC=0 \
  "$runner" --mode live --canary-host app.internal.example --out "$pub_fail_out" \
  >"$tmp_root/pub-fail.log" 2>&1 || status=$?

if [[ $status -ne 0 ]] && python3 - "$pub_fail_out" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    row = json.loads(fh.readline())
assert row["passed"] is False, row
assert row["hard_gates"]["false_green_count"] >= 1, row["hard_gates"]
assert row["hard_gates"]["unbound_or_wrong_profile_leak_count"] >= 1, row["hard_gates"]
assert row["dimensions"]["composite_score"] == 0.0, row["dimensions"]
PY
then
  pass "--mode live rejects green summary with public_control=fail as false green and leak"
else
  cat "$tmp_root/pub-fail.log" >&2 || true
  cat "$pub_fail_out" >&2 || true
  fail "--mode live failed to reject public_control=fail contradiction (status=$status)"
fi

echo ""
echo "vpn-host-eval_test: $passed passed, $failed failed"
[[ $failed -eq 0 ]]
