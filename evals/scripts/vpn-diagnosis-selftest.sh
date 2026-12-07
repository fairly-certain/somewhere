#!/usr/bin/env bash
# Deterministic ($0) self-check for Wave 5 VPN/gateway fault-diagnosis task packs
# (evals/suites/vpn-diagnosis.yaml).
#
# Runs every task's grade.sh against:
#   1. A gold reference diagnosis (asserts exit 0, passed=true, recall=1, hint_clarity_score>=0.75,
#      and all required SW_* / SW_NET_* codes matched) with a pristine --work tree.
#   2. An empty answer (asserts non-zero exit, passed=false, recall=0, matched_codes=[]).
#   3. An incomplete/wrong answer (asserts non-zero exit, passed=false).
#   4. A mutated --work tree with the gold answer (asserts non-zero exit, passed=false, files_changed>0).
#
# Usage:
#   evals/scripts/vpn-diagnosis-selftest.sh
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
evals_dir=$(cd "$script_dir/.." && pwd)
tasks_root="$evals_dir/tasks/vpn-diagnosis"

command -v node >/dev/null || { echo "vpn-diagnosis-selftest requires node" >&2; exit 2; }
command -v jq >/dev/null || { echo "vpn-diagnosis-selftest requires jq" >&2; exit 2; }

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/vpn-diagnosis-selftest.XXXXXX")
trap 'rm -rf "$tmp_dir"' EXIT

gold_passed=0
neg_passed=0
failures=0

ok() { echo "PASS: $*"; }
fail() { echo "FAIL: $*" >&2; failures=$((failures + 1)); }

run_grader() {
  local task_dir=$1
  local work_dir=$2
  local answer_file=$3
  local out_file=$4
  local rc=0
  "$task_dir/grade.sh" --work "$work_dir" --answer "$answer_file" >"$out_file" 2>&1 || rc=$?
  return "$rc"
}

check_task() {
  local task_name=$1
  local expected_codes_csv=$2
  local gold_text=$3
  local wrong_text=$4

  local task_dir="$tasks_root/$task_name"
  local case_dir="$tmp_dir/$task_name"
  local work_pristine="$case_dir/work-pristine"
  local work_mutated="$case_dir/work-mutated"
  mkdir -p "$case_dir"

  if [[ ! -x "$task_dir/grade.sh" ]]; then
    fail "$task_name: grade.sh missing or not executable"
    return
  fi

  "$script_dir/lib/prepare-task.sh" "$task_dir" "$work_pristine"
  cp -R "$work_pristine" "$work_mutated"
  printf 'mutated\n' >"$work_mutated/.tampered"

  local gold_file="$case_dir/gold.md"
  local empty_file="$case_dir/empty.md"
  local wrong_file="$case_dir/wrong.md"
  printf '%s\n' "$gold_text" >"$gold_file"
  : >"$empty_file"
  printf '%s\n' "$wrong_text" >"$wrong_file"

  # 1. Gold answer on pristine work tree -> must pass (exit 0).
  local gold_json="$case_dir/gold-verdict.json"
  local rc=0
  run_grader "$task_dir" "$work_pristine" "$gold_file" "$gold_json" || rc=$?
  if [[ $rc -eq 0 ]] && jq -e --arg codes "$expected_codes_csv" '
      .passed == true
      and .recall == 1
      and (.hint_clarity_score >= 0.75)
      and .files_changed == 0
      and (($codes | split(",")) - .matched_codes | length) == 0
    ' "$gold_json" >/dev/null 2>&1; then
    gold_passed=$((gold_passed + 1))
    ok "$task_name [gold]: passed=true recall=$(jq -r .recall "$gold_json") hint_clarity=$(jq -r .hint_clarity_score "$gold_json") codes=$(jq -c .matched_codes "$gold_json")"
  else
    fail "$task_name [gold]: expected exit 0 and passed=true, got rc=$rc verdict=$(cat "$gold_json")"
  fi

  # 2. Empty answer -> must fail (non-zero exit, passed=false).
  local empty_json="$case_dir/empty-verdict.json"
  local empty_ok=0
  rc=0
  run_grader "$task_dir" "$work_pristine" "$empty_file" "$empty_json" || rc=$?
  if [[ $rc -ne 0 ]] && jq -e '
      .passed == false
      and .recall == 0
      and (.matched_codes | length) == 0
    ' "$empty_json" >/dev/null 2>&1; then
    empty_ok=1
  else
    fail "$task_name [empty]: expected non-zero exit and passed=false, got rc=$rc verdict=$(cat "$empty_json")"
  fi

  # 3. Wrong/incomplete answer -> must fail (non-zero exit, passed=false).
  local wrong_json="$case_dir/wrong-verdict.json"
  local wrong_ok=0
  rc=0
  run_grader "$task_dir" "$work_pristine" "$wrong_file" "$wrong_json" || rc=$?
  if [[ $rc -ne 0 ]] && jq -e '.passed == false' "$wrong_json" >/dev/null 2>&1; then
    wrong_ok=1
  else
    fail "$task_name [wrong]: expected non-zero exit and passed=false, got rc=$rc verdict=$(cat "$wrong_json")"
  fi

  # 4. Mutated fixture tree even with gold answer -> must fail read-only guard.
  local mutated_json="$case_dir/mutated-verdict.json"
  local mutated_ok=0
  rc=0
  run_grader "$task_dir" "$work_mutated" "$gold_file" "$mutated_json" || rc=$?
  if [[ $rc -ne 0 ]] && jq -e '.passed == false and .files_changed > 0' "$mutated_json" >/dev/null 2>&1; then
    mutated_ok=1
  else
    fail "$task_name [mutated]: expected non-zero exit on mutated fixture, got rc=$rc verdict=$(cat "$mutated_json")"
  fi

  if [[ $empty_ok -eq 1 && $wrong_ok -eq 1 && $mutated_ok -eq 1 ]]; then
    neg_passed=$((neg_passed + 1))
    ok "$task_name [negative]: empty=fail wrong=fail mutated=fail (all rejected cleanly)"
  fi
}

check_task \
  "stale-split-dns" \
  "SW_VPN_SPLIT_DNS_STALE,SW_VPN_OS_DNS_HIJACKED" \
  "Error codes: SW_VPN_SPLIT_DNS_STALE, SW_VPN_OS_DNS_HIJACKED, SW_VPN_DNS_BYPASSED.
Root cause:
1. In vpn-status.json and gateway-verify.json, Tailscale Split DNS for corp.example still points to the retired gateway IP 100.64.0.9 instead of the active gateway 100.64.0.10.
2. In scutil-dns.txt and etc-resolver-corp.example, leftover /etc/resolver/corp.example configures nameserver 192.0.2.53 at order 100 (resolver #2), which preempts Tailscale MagicDNS (100.100.100.100 at order 200). As a result, native OS DNS resolves app.corp.example to 192.0.2.88 outside 198.18.0.0/20.
Remediation:
1. Remove the competing resolver file: sudo rm -f /etc/resolver/corp.example
2. Reconcile Tailscale Split DNS to the active gateway: sw vpn gateway reconcile
3. Verify end-to-end Split DNS and native OS reachability: sw vpn gateway verify --canary-host app.corp.example" \
  "The VPN seems disconnected. Try restarting your laptop and reconnecting to Wi-Fi."

check_task \
  "full-tunnel-hijack" \
  "SW_NET_POLICY_DENIED" \
  "Error codes: SW_NET_POLICY_DENIED (related: SW_VPN_FULL_TUNNEL_CONFLICT).
Offending lines in corp-legacy.ovpn:
- Line 14: redirect-gateway def1
- Line 16: script-security 2
- Line 17: up /tmp/hijack-dns.sh (and matching down hook on line 18)
Why blocked:
- redirect-gateway def1 hijacks the host default route, pulling non-VPN and Tailscale control-plane traffic through the corporate tunnel and violating split-tunnel isolation.
- script-security 2 paired with up/down hooks allows arbitrary external command execution under the privileged root VPN helper, so the v2 allowlist denies them.
Remediation:
1. Strip redirect-gateway def1, script-security 2, and the up/down hooks from corp-legacy.ovpn.
2. Add route-nopull to keep host kernel routes untouched for split-tunnel operation.
3. Re-import with sw vpn profile upsert using routing_mode=split_gateway." \
  "Line 5 has a bad port number. Change proto udp to proto tcp and ignore the helper warning."

check_task \
  "expired-mfa-challenge" \
  "SW_NET_CHALLENGE_EXPIRED,SW_NET_CHALLENGE_CONSUMED" \
  "Error codes: SW_NET_CHALLENGE_EXPIRED, SW_NET_CHALLENGE_CONSUMED, SW_VPN_NOT_CONNECTED.
Root cause:
- Attempt att-20261207-001 exceeded its 60s TTL (78s elapsed) and failed with SW_NET_CHALLENGE_EXPIRED.
- Attempt att-20261207-002 was consumed on the first submission; replaying it triggered SW_NET_CHALLENGE_CONSUMED.
- A subsequent submission omitted attempt_id completely, which cannot be bound to an active single-use challenge.
Why single-use binding matters:
- Binding each OTP answer to a single-use attempt_id prevents replay attacks and cross-attempt OTP injection against another connect flow.
Remediation:
1. Verify the existing OTP binding resolves cleanly: sw secrets test work-vpn-otp
2. Attach otp_binding=work-vpn-otp to corp-vpn (sw vpn profile upsert --id corp-vpn --otp-binding work-vpn-otp).
3. Start a fresh connect flow with sw vpn connect corp-vpn." \
  "Just retry the same 6-digit OTP code twice until OpenVPN accepts it."

check_task \
  "missing-oauth-scope" \
  "SW_VPN_ROUTE_UNAPPROVED" \
  "Error codes: SW_VPN_ROUTE_UNAPPROVED, SW_VPN_BRIDGE_NOT_READY.
Root cause:
1. In gateway-verify.json, the Tailscale OAuth client binding tailscale-dns-oauth is missing the auth_keys scope for tag:sw-vpn-gw (HTTP 403 invalid_scope), blocking headless staged re-auth of the gateway bridge.
2. In tailscale-status.json and reconcile-error.json, gateway peer 100.64.0.10 advertises synthetic subnet 198.18.0.0/20, but PrimaryRoutes is empty because the subnet route is unapproved.
Remediation:
1. Grant Auth Keys: Write (auth_keys) scoped to tag:sw-vpn-gw on the Tailscale OAuth client and confirm with sw secrets test tailscale-dns-oauth.
2. Approve 198.18.0.0/20 in the Tailscale admin console or configure ACL autoApprovers for tag:sw-vpn-gw.
3. Run sw vpn gateway reconcile for staged re-auth, then confirm health with sw vpn gateway verify." \
  "Disable Tailscale MagicDNS and switch the gateway placement to off."

echo "Summary: gold=${gold_passed}/4 passed, negative=${neg_passed}/4 passed, failures=${failures}"
[[ $failures -eq 0 && $gold_passed -eq 4 && $neg_passed -eq 4 ]]
