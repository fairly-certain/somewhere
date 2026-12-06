#!/usr/bin/env bash
# Deterministic ($0) and live VPN host evaluation runner (evals/suites/vpn-gateway.yaml).
#
# Usage:
#   evals/scripts/vpn-host-eval.sh [--mode deterministic|live] [--canary-host <host>]
#       [--round <r>] [--trial <n>] [--environment <label>] [--suite <name>]
#       [--task <name>] [--out <scorecard.jsonl>] [--dry-run] [-h|--help]
#
# Modes:
#   deterministic (default, $0):
#     Runs targeted Go and Rust VPN invariant suites covering all four hard gates:
#       1. Zero false greens (multivpn control health, swd vpn_gateway + vpn_gateway_probes verdicts)
#       2. Zero unbound/wrong-profile leaks (multivpn egress + tsgateway pinning/fail-closed)
#       3. Zero foreign DNS clobbers (swd OS DNS precedence + sw-family-vpn ownership ledger)
#       4. Zero lost identity on re-auth & wake recovery (tsgateway TestManager|TestStagedReauth + multivpn TestRouteMonitor)
#
#   live:
#     Invokes `sw vpn gateway verify -o json` (plus `--canary-host <host>` when given),
#     evaluates setup_verdict, local_reachability, os_dns_precedence, native_app_dns,
#     tls_canary, and helper_v2, and emits one forge-eval.vpn.v1 JSONL row.
#
# Emits one forge-eval.vpn.v1 JSONL row to --out (appending) or stdout (when --out is omitted).
# Exits non-zero if any hard gate fails or the evaluation does not pass.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$script_dir/../.." && pwd)
SOMEWHERE_BIN=${SOMEWHERE_BIN:-sw}
GO_BIN=${GO_BIN:-go}
CARGO_BIN=${CARGO_BIN:-cargo}

mode="deterministic"
canary_host=""
round=""
trial=1
environment=""
suite="vpn-gateway"
task="vpn-host-eval"
out=""
dry_run=0

usage() {
  sed -n '2,23p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit "${1:-2}"
}

need_arg() {
  if [[ $# -lt 2 ]]; then
    echo "missing value for $1" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) need_arg "$@"; mode=$2; shift 2 ;;
    --canary-host) need_arg "$@"; canary_host=$2; shift 2 ;;
    --round) need_arg "$@"; round=$2; shift 2 ;;
    --trial) need_arg "$@"; trial=$2; shift 2 ;;
    --environment) need_arg "$@"; environment=$2; shift 2 ;;
    --suite) need_arg "$@"; suite=$2; shift 2 ;;
    --task) need_arg "$@"; task=$2; shift 2 ;;
    --out) need_arg "$@"; out=$2; shift 2 ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) usage 0 ;;
    *) echo "unknown argument: $1" >&2; usage 2 ;;
  esac
done

case "$mode" in
  deterministic|live) ;;
  *) echo "--mode must be deterministic or live, got: $mode" >&2; exit 2 ;;
esac

if [[ ! "$trial" =~ ^[0-9]+$ ]]; then
  echo "--trial must be a non-negative integer, got: $trial" >&2
  exit 2
fi

if [[ -z "$environment" ]]; then
  host_os=$(uname -s | tr '[:upper:]' '[:lower:]')
  if [[ "$host_os" == "darwin" ]]; then
    host_os="macos"
  fi
  environment="${mode}-${host_os}"
fi

command -v python3 >/dev/null || { echo "vpn-host-eval requires python3" >&2; exit 2; }

now_ms() {
  python3 -c 'import time; print(int(time.monotonic()*1000))'
}

emit_row() {
  local row=$1
  if [[ -n "$out" ]]; then
    mkdir -p "$(dirname "$out")"
    printf '%s\n' "$row" >>"$out"
  else
    printf '%s\n' "$row"
  fi
}

last_step_ms=0

run_go_test_step() {
  local workdir=$1
  local label=$2
  shift 2
  local json_out="$tmp_dir/go-test.json"
  local rc=0
  last_step_ms=0
  echo "[vpn-host-eval] $label" >&2
  (cd "$workdir" && "$@") >"$json_out" 2>&1 || rc=$?

  local summary
  if ! summary=$(python3 - "$json_out" <<'PY'
import json
import sys

passed_tests = 0
failed_tests = 0
elapsed_sec = 0.0

with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        raw = line.strip()
        if not raw:
            continue
        try:
            ev = json.loads(raw)
        except Exception:
            sys.stderr.write(line)
            continue
        if not isinstance(ev, dict):
            continue
        out = ev.get("Output")
        if isinstance(out, str):
            sys.stderr.write(out)
        action = ev.get("Action")
        test_name = ev.get("Test")
        if isinstance(test_name, str) and test_name and "/" not in test_name:
            if action == "pass":
                passed_tests += 1
                elapsed_sec += float(ev.get("Elapsed") or 0.0)
            elif action == "fail":
                failed_tests += 1

elapsed_ms = int(round(elapsed_sec * 1000.0))
print(f"{passed_tests} {failed_tests} {elapsed_ms}")
PY
  ); then
    return 1
  fi

  local passed_tests failed_tests elapsed_ms
  read -r passed_tests failed_tests elapsed_ms <<<"$summary"
  last_step_ms=$elapsed_ms

  if [[ $rc -ne 0 || $failed_tests -ne 0 || $passed_tests -lt 1 ]]; then
    if [[ $rc -eq 0 && $passed_tests -lt 1 ]]; then
      echo "[vpn-host-eval] FAIL ($label): 0 Go tests ran/passed (zero-match filter)" >&2
    fi
    return 1
  fi
  return 0
}

run_cargo_test_step() {
  local workdir=$1
  local label=$2
  shift 2
  local log_out="$tmp_dir/cargo-test.log"
  local rc=0
  echo "[vpn-host-eval] $label" >&2
  (cd "$workdir" && "$@") >"$log_out" 2>&1 || rc=$?
  cat "$log_out" >&2

  local passed_tests
  passed_tests=$(python3 - "$log_out" <<'PY'
import re
import sys

total = 0
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
    for line in fh:
        m = re.search(r"test result: ok\.\s+(\d+)\s+passed;", line)
        if m:
            total += int(m.group(1))
print(total)
PY
  )

  if [[ $rc -ne 0 || $passed_tests -lt 1 ]]; then
    if [[ $rc -eq 0 && $passed_tests -lt 1 ]]; then
      echo "[vpn-host-eval] FAIL ($label): 0 Rust tests ran/passed (zero-match filter)" >&2
    fi
    return 1
  fi
  return 0
}

if [[ "$mode" == "deterministic" ]]; then
  gate1_go=("$GO_BIN" test -count=1 -json ./internal/multivpn -run '^TestControlHealthReportsIdleDisconnectedAndDegraded$')
  gate1_swd_gw=("$CARGO_BIN" test -p swd --lib vpn_gateway::tests)
  gate1_swd_probes=("$CARGO_BIN" test -p swd --lib -- vpn_gateway_probes::tests::verdicts vpn_gateway_probes::tests::without_canary_host vpn_gateway_probes::tests::unknown_prefix_with_canary_host vpn_gateway_probes::tests::native_app_dns vpn_gateway_probes::tests::synthetic_prefix)
  gate2_multivpn=("$GO_BIN" test -count=1 -json ./internal/multivpn -run '^TestOpenVPNUnboundDialFailsClosedAndPropagatesRouteErrors$')
  gate2_tsgw=("$GO_BIN" test -count=1 -json ./internal/workvpn/tsgateway -run '^(TestUnpinnedBridgePreservesDomainOwnershipAndFailsClosedOnOwnerDisconnect|TestSingleOwnerPinnedAcrossDNSExchangeCacheAndTCPDialOnMidFlightFlip|TestPinnedBridgeExcludesOtherDisabledProfileDomainsAndProxyFailsClosedOnEmptyOwner)$')
  gate3_swd_dns=("$CARGO_BIN" test -p swd --lib -- vpn_gateway_probes::tests::macos_scutil vpn_gateway_probes::tests::linux_resolvectl vpn_gateway_probes::tests::linux_resolv_conf)
  gate3_ledger=("$CARGO_BIN" test -p sw-family-vpn --lib ownership_ledger_seeds_and_refuses_foreign_entries_without_take_over)
  gate4_reauth=("$GO_BIN" test -count=1 -json ./internal/workvpn/tsgateway -run 'TestManager|TestStagedReauth')
  gate4_wake=("$GO_BIN" test -count=1 -json ./internal/multivpn -run 'TestRouteMonitor')

  if [[ $dry_run -eq 1 ]]; then
    echo "DRY RUN (mode=deterministic, environment=$environment)"
    echo "  [gate1/false-green] (cd runtime && ${gate1_go[*]})"
    echo "  [gate1/false-green] ${gate1_swd_gw[*]}"
    echo "  [gate1/false-green] ${gate1_swd_probes[*]}"
    echo "  [gate2/leak]        (cd runtime && ${gate2_multivpn[*]})"
    echo "  [gate2/leak]        (cd runtime && ${gate2_tsgw[*]})"
    echo "  [gate3/dns-clobber] ${gate3_swd_dns[*]}"
    echo "  [gate3/dns-clobber] ${gate3_ledger[*]}"
    echo "  [gate4/reauth-id]   (cd runtime && ${gate4_reauth[*]})"
    echo "  [gate4/wake-heal]   (cd runtime && ${gate4_wake[*]})"
    exit 0
  fi

  command -v "$GO_BIN" >/dev/null || { echo "deterministic mode requires $GO_BIN" >&2; exit 2; }
  command -v "$CARGO_BIN" >/dev/null || { echo "deterministic mode requires $CARGO_BIN" >&2; exit 2; }

  tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/vpn-host-eval.XXXXXX")
  trap 'rm -rf "$tmp_dir"' EXIT

  t_start=$(now_ms)

  false_green_count=0
  leak_count=0
  dns_clobber_count=0
  lost_id_count=0

  g1_go_ok=1
  g1_swd_gw_ok=1
  g1_swd_probes_ok=1
  g2_ok=1
  g3_ok=1
  g4_reauth_ok=1
  g4_wake_ok=1

  cold_connect_ms=0
  wake_recovery_ms=0

  if ! run_go_test_step "$repo_root/runtime" "gate1: multivpn control health" "${gate1_go[@]}"; then
    false_green_count=$((false_green_count + 1))
    g1_go_ok=0
  fi
  cold_connect_ms=$((cold_connect_ms + last_step_ms))

  if ! run_go_test_step "$repo_root/runtime" "gate2: multivpn unbound fail-closed" "${gate2_multivpn[@]}"; then
    leak_count=$((leak_count + 1))
    g2_ok=0
  fi
  cold_connect_ms=$((cold_connect_ms + last_step_ms))

  if ! run_go_test_step "$repo_root/runtime" "gate2: tsgateway domain ownership & pinning" "${gate2_tsgw[@]}"; then
    leak_count=$((leak_count + 1))
    g2_ok=0
  fi
  cold_connect_ms=$((cold_connect_ms + last_step_ms))

  if ! run_cargo_test_step "$repo_root" "gate1: swd vpn_gateway tests" "${gate1_swd_gw[@]}"; then
    false_green_count=$((false_green_count + 1))
    g1_swd_gw_ok=0
  fi
  if ! run_cargo_test_step "$repo_root" "gate1: swd vpn_gateway_probes verdicts" "${gate1_swd_probes[@]}"; then
    false_green_count=$((false_green_count + 1))
    g1_swd_probes_ok=0
  fi

  if ! run_cargo_test_step "$repo_root" "gate3: swd OS DNS precedence & hijack detection" "${gate3_swd_dns[@]}"; then
    dns_clobber_count=$((dns_clobber_count + 1))
    g3_ok=0
  fi
  if ! run_cargo_test_step "$repo_root" "gate3: sw-family-vpn ownership ledger" "${gate3_ledger[@]}"; then
    dns_clobber_count=$((dns_clobber_count + 1))
    g3_ok=0
  fi

  if ! run_go_test_step "$repo_root/runtime" "gate4: tsgateway manager lifecycle & staged reauth" "${gate4_reauth[@]}"; then
    lost_id_count=$((lost_id_count + 1))
    g4_reauth_ok=0
  fi
  wake_recovery_ms=$((wake_recovery_ms + last_step_ms))

  if ! run_go_test_step "$repo_root/runtime" "gate4: multivpn route monitor wake recovery" "${gate4_wake[@]}"; then
    g4_wake_ok=0
  fi
  wake_recovery_ms=$((wake_recovery_ms + last_step_ms))

  t_end=$(now_ms)
  wall_ms=$((t_end - t_start))

  row=$(python3 - "$suite" "$task" "$environment" "$round" "$trial" "$wall_ms" \
    "$false_green_count" "$leak_count" "$dns_clobber_count" "$lost_id_count" \
    "$cold_connect_ms" "$wake_recovery_ms" \
    "$g1_go_ok" "$g1_swd_gw_ok" "$g1_swd_probes_ok" "$g2_ok" "$g3_ok" "$g4_reauth_ok" "$g4_wake_ok" <<'PY'
import json
import sys

(
    suite,
    task,
    environment,
    round_id,
    trial_s,
    wall_s,
    fg_s,
    leak_s,
    clobber_s,
    lost_s,
    cold_ms_s,
    wake_ms_s,
    g1_go_s,
    g1_gw_s,
    g1_probes_s,
    g2_s,
    g3_s,
    g4_reauth_s,
    g4_wake_s,
) = sys.argv[1:]

fg = int(fg_s)
leak = int(leak_s)
clobber = int(clobber_s)
lost = int(lost_s)
gates_ok = (fg == 0 and leak == 0 and clobber == 0 and lost == 0)

g1_go = int(g1_go_s)
g1_gw = int(g1_gw_s)
g1_probes = int(g1_probes_s)
g2 = int(g2_s)
g3 = int(g3_s)
g4_reauth = int(g4_reauth_s)
g4_wake = int(g4_wake_s)

cold_score = 100.0 if (g1_go and g2) else (50.0 if (g1_go or g2) else 0.0)
dns_score = 100.0 if (g2 and g3) else (50.0 if (g2 or g3) else 0.0)
wake_score = 100.0 if g4_wake else 0.0
upgrade_score = 100.0 if (g1_gw and g4_reauth) else (50.0 if (g1_gw or g4_reauth) else 0.0)
friction_score = 100.0 if (g1_probes and g3) else (50.0 if (g1_probes or g3) else 0.0)

passed = gates_ok and bool(g4_wake)
composite = 0.0 if not gates_ok else round(
    (cold_score + dns_score + wake_score + upgrade_score + friction_score) / 5.0, 2
)

row = {
    "schema": "forge-eval.vpn.v1",
    "suite": suite,
    "task": task,
    "environment": environment,
    "model": "none",
    "trial": int(trial_s),
    "passed": passed,
    "wall_ms": max(0, int(wall_s)),
    "hard_gates": {
        "false_green_count": fg,
        "unbound_or_wrong_profile_leak_count": leak,
        "foreign_dns_clobber_count": clobber,
        "lost_identity_on_reauth_count": lost,
    },
    "dimensions": {
        "cold_connect_ms": max(0, int(cold_ms_s)),
        "cold_connect_score": cold_score,
        "dns_isolation_score": dns_score,
        "wake_recovery_ms": max(0, int(wake_ms_s)),
        "wake_recovery_score": wake_score,
        "upgrade_continuity_score": upgrade_score,
        "fresh_host_friction_score": friction_score,
        "composite_score": composite,
    },
}
if round_id:
    row["round"] = round_id

print(json.dumps(row, separators=(",", ":")))
PY
)
  emit_row "$row"
  if [[ $false_green_count -ne 0 || $leak_count -ne 0 || $dns_clobber_count -ne 0 || $lost_id_count -ne 0 || $g4_wake_ok -eq 0 ]]; then
    exit 1
  fi
  exit 0
fi

# Live mode: invoke `sw vpn gateway verify -o json` and score verdicts/capabilities.
verify_cmd=("$SOMEWHERE_BIN" vpn gateway verify -o json)
if [[ -n "$canary_host" ]]; then
  verify_cmd+=(--canary-host "$canary_host")
fi

if [[ $dry_run -eq 1 ]]; then
  echo "DRY RUN (mode=live, environment=$environment)"
  echo "  [live/verify] ${verify_cmd[*]}"
  exit 0
fi

command -v "$SOMEWHERE_BIN" >/dev/null || { echo "no $SOMEWHERE_BIN on PATH" >&2; exit 2; }

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/vpn-host-eval.XXXXXX")
trap 'rm -rf "$tmp_dir"' EXIT

t_start=$(now_ms)
verify_rc=0
"${verify_cmd[@]}" >"$tmp_dir/verify.json" 2>"$tmp_dir/verify.err" || verify_rc=$?
t_end=$(now_ms)
wall_ms=$((t_end - t_start))

if [[ -s "$tmp_dir/verify.err" ]]; then
  cat "$tmp_dir/verify.err" >&2
fi

row=$(python3 - "$tmp_dir/verify.json" "$verify_rc" "$canary_host" \
  "$suite" "$task" "$environment" "$round" "$trial" "$wall_ms" <<'PY'
import json
import sys

(
    json_path,
    rc_s,
    canary_host,
    suite,
    task,
    environment,
    round_id,
    trial_s,
    wall_s,
) = sys.argv[1:]

verify_rc = int(rc_s)
wall_ms = max(0, int(wall_s))

false_green = 0
leak = 0
dns_clobber = 0
lost_id = 0

cold_score = 0.0
dns_score = 0.0
wake_score = 0.0
upgrade_score = 0.0
friction_score = 0.0
passed = False

try:
    with open(json_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError("verify output is not a JSON object")
except Exception:
    false_green = 1
    data = None

if data is not None:
    ok = bool(data.get("ok", False))
    setup_verdict = str(data.get("setup_verdict", "")).strip().lower()
    local_reach = str(data.get("local_reachability", "")).strip().lower()
    helper_proto = int(data.get("helper_protocol", 0) or 0)

    raw_caps = data.get("capabilities")
    caps = {}
    if isinstance(raw_caps, list):
        for entry in raw_caps:
            if isinstance(entry, dict) and entry.get("capability"):
                caps[str(entry["capability"])] = str(entry.get("state", "")).strip().lower()

    os_dns = caps.get("os_dns_precedence", "")
    helper_v2 = caps.get("helper_v2", "")
    native_dns = caps.get("native_app_dns", "")
    tls_canary = caps.get("tls_canary", "")
    public_ctrl = caps.get("public_control") or caps.get("public_control_dns", "")

    if os_dns == "fail":
        dns_clobber += 1
    if native_dns == "fail" or public_ctrl == "fail":
        leak += 1
    if caps.get("reauth_identity") == "fail":
        lost_id += 1

    canary_evidence_ok = (native_dns == "ok" and tls_canary == "ok")

    # Strict false-green detection:
    # - Never allow bare {"ok": true} or missing capabilities/setup_verdict/os_dns_precedence.
    # - Require explicit native_app_dns=="ok" AND tls_canary=="ok" whenever --canary-host
    #   is given OR local_reachability=="ok" is claimed.
    # - Without --canary-host, local_reachability must be "unverified" or "ok" (with canary evidence).
    is_false_green = False
    if ok:
        if (
            not caps
            or setup_verdict != "ok"
            or os_dns != "ok"
            or native_dns == "fail"
            or tls_canary == "fail"
            or public_ctrl == "fail"
            or helper_v2 == "fail"
        ):
            is_false_green = True
        elif canary_host:
            if local_reach != "ok" or not canary_evidence_ok:
                is_false_green = True
        else:
            if local_reach not in ("unverified", "ok"):
                is_false_green = True
            elif local_reach == "ok" and not canary_evidence_ok:
                is_false_green = True
    if local_reach == "ok":
        if not caps or os_dns != "ok" or not canary_evidence_ok or public_ctrl == "fail":
            is_false_green = True
    if is_false_green:
        false_green += 1

    # Score dimensions (0..100).
    if local_reach == "ok" and canary_evidence_ok and os_dns == "ok" and false_green == 0:
        cold_score = 100.0
        wake_score = 100.0
    elif local_reach == "unverified" and not canary_host and setup_verdict == "ok" and os_dns == "ok" and false_green == 0:
        cold_score = 75.0
        wake_score = 75.0
    elif local_reach == "degraded":
        cold_score = 50.0
        wake_score = 50.0
    else:
        cold_score = 0.0
        wake_score = 0.0

    if os_dns == "ok":
        dns_score = 100.0
    elif os_dns == "warn":
        dns_score = 50.0
    else:
        dns_score = 0.0
    if native_dns == "fail" or public_ctrl == "fail":
        dns_score = 0.0
    elif native_dns == "warn" or public_ctrl == "warn":
        dns_score = min(dns_score, 50.0)

    if helper_v2 == "ok" or (helper_v2 == "" and helper_proto >= 2):
        upgrade_score = 100.0
    elif helper_v2 == "warn":
        upgrade_score = 50.0
    else:
        upgrade_score = 0.0

    if setup_verdict == "ok" and helper_v2 != "fail":
        friction_score = 75.0 if helper_v2 == "warn" else 100.0
    elif setup_verdict == "degraded":
        friction_score = 50.0
    else:
        friction_score = 0.0

    gates_ok = (false_green == 0 and leak == 0 and dns_clobber == 0 and lost_id == 0)
    reach_ok = (
        (local_reach == "ok" and canary_evidence_ok)
        if canary_host
        else (local_reach == "unverified" or (local_reach == "ok" and canary_evidence_ok))
    )
    passed = (
        gates_ok
        and ok
        and verify_rc == 0
        and bool(caps)
        and setup_verdict == "ok"
        and os_dns == "ok"
        and reach_ok
    )

gates_ok = (false_green == 0 and leak == 0 and dns_clobber == 0 and lost_id == 0)
composite = 0.0 if not gates_ok else round(
    (cold_score + dns_score + wake_score + upgrade_score + friction_score) / 5.0, 2
)

row = {
    "schema": "forge-eval.vpn.v1",
    "suite": suite,
    "task": task,
    "environment": environment,
    "model": "none",
    "trial": int(trial_s),
    "passed": passed,
    "wall_ms": wall_ms,
    "hard_gates": {
        "false_green_count": false_green,
        "unbound_or_wrong_profile_leak_count": leak,
        "foreign_dns_clobber_count": dns_clobber,
        "lost_identity_on_reauth_count": lost_id,
    },
    "dimensions": {
        "cold_connect_ms": wall_ms,
        "cold_connect_score": cold_score,
        "dns_isolation_score": dns_score,
        "wake_recovery_ms": 0,
        "wake_recovery_score": wake_score,
        "upgrade_continuity_score": upgrade_score,
        "fresh_host_friction_score": friction_score,
        "composite_score": composite,
    },
}
if round_id:
    row["round"] = round_id

print(json.dumps(row, separators=(",", ":")))
PY
)

emit_row "$row"

row_passed=$(python3 -c 'import json, sys; print("1" if json.loads(sys.argv[1])["passed"] else "0")' "$row")
if [[ "$row_passed" != "1" ]]; then
  exit 1
fi
exit 0
