#!/usr/bin/env bash
# Regression & contract lint for macOS binary codesigning in Somewhere:
#   1. Verifies detect-codesign-identity.sh enforces the canonical 3-tier certificate priority
#      ("Fairly Certain Dev" -> "Apple Development:" -> "Developer ID Application:") so swd and
#      Plugged-In Agent.app never pick different TeamIdentifiers on the same Mac.
#   2. Verifies tools/mk/go.mk lazily auto-detects SOMEWHERE_CODESIGN_IDENTITY when undefined,
#      respects explicit SOMEWHERE_CODESIGN_IDENTITY= opt-out, and signs + strict-verifies all
#      Darwin binaries (including swd in both swd-dist and non-dist dev-install).
#   3. Cross-checks sibling ../plugged-in seat_lease.rs (when present) so swd's signing identifier
#      (`dev.fairlycertain.somewhere.swd`) can never drift out of ALLOWED_MACOS_SEAT_IDENTIFIERS.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DETECT_SCRIPT="$REPO_ROOT/tools/scripts/detect-codesign-identity.sh"
GO_MK="$REPO_ROOT/tools/mk/go.mk"

fail() {
  printf 'FAIL [codesign_contract_test]: %s\n' "$*" >&2
  exit 1
}

[[ -x "$DETECT_SCRIPT" ]] || fail "$DETECT_SCRIPT must exist and be executable"
[[ -f "$GO_MK" ]] || fail "$GO_MK not found"

TMP_BIN="$(mktemp -d)"
trap 'rm -rf "$TMP_BIN"' EXIT

# Stub `uname` as Darwin so priority tests run identically on Linux CI and macOS hosts.
cat >"$TMP_BIN/uname" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == "-s" ]]; then
  printf 'Darwin\n'
else
  /usr/bin/uname "$@"
fi
EOF
chmod +x "$TMP_BIN/uname"

# Case A: All 3 certificate tiers present -> must pick "Fairly Certain Dev".
cat >"$TMP_BIN/security" <<'EOF'
#!/usr/bin/env bash
cat <<'OUT'
  1) 1111111111111111111111111111111111111111 "Developer ID Application: Fairly Certain (TEAM12345)"
  2) 2222222222222222222222222222222222222222 "Apple Development: dev@example.com (DEV1234567)"
  3) 3333333333333333333333333333333333333333 "Fairly Certain Dev"
     3 valid identities found
OUT
EOF
chmod +x "$TMP_BIN/security"
got="$(PATH="$TMP_BIN:$PATH" bash "$DETECT_SCRIPT")"
[[ "$got" == "Fairly Certain Dev" ]] || fail "expected 'Fairly Certain Dev', got '$got'"

# Case B: Apple Development + Developer ID -> must pick Apple Development.
cat >"$TMP_BIN/security" <<'EOF'
#!/usr/bin/env bash
cat <<'OUT'
  1) 1111111111111111111111111111111111111111 "Developer ID Application: Fairly Certain (TEAM12345)"
  2) 2222222222222222222222222222222222222222 "Apple Development: dev@example.com (DEV1234567)"
     2 valid identities found
OUT
EOF
got="$(PATH="$TMP_BIN:$PATH" bash "$DETECT_SCRIPT")"
[[ "$got" == "Apple Development: dev@example.com (DEV1234567)" ]] || fail "expected Apple Development cert, got '$got'"

# Case C: Only Developer ID -> must pick Developer ID Application.
cat >"$TMP_BIN/security" <<'EOF'
#!/usr/bin/env bash
cat <<'OUT'
  1) 1111111111111111111111111111111111111111 "Developer ID Application: Fairly Certain (TEAM12345)"
     1 valid identities found
OUT
EOF
got="$(PATH="$TMP_BIN:$PATH" bash "$DETECT_SCRIPT")"
[[ "$got" == "Developer ID Application: Fairly Certain (TEAM12345)" ]] || fail "expected Developer ID cert, got '$got'"

# Case D: No matching identities -> empty output, exit 0.
cat >"$TMP_BIN/security" <<'EOF'
#!/usr/bin/env bash
echo "     0 valid identities found"
EOF
got="$(PATH="$TMP_BIN:$PATH" bash "$DETECT_SCRIPT")"
[[ -z "$got" ]] || fail "expected empty output when no cert matches, got '$got'"

# Case E: Non-Darwin host -> empty output, exit 0.
cat >"$TMP_BIN/uname" <<'EOF'
#!/usr/bin/env bash
printf 'Linux\n'
EOF
got="$(PATH="$TMP_BIN:$PATH" bash "$DETECT_SCRIPT")"
[[ -z "$got" ]] || fail "expected empty output on Linux, got '$got'"

# Verify tools/mk/go.mk invariants (literal Makefile $(...) expressions in single quotes).
# shellcheck disable=SC2016
grep -Fq 'ifeq ($(origin SOMEWHERE_CODESIGN_IDENTITY),undefined)' "$GO_MK" \
  || fail "go.mk must guard auto-detection with ifeq (\$(origin SOMEWHERE_CODESIGN_IDENTITY),undefined)"
# shellcheck disable=SC2016
grep -Fq 'SOMEWHERE_CODESIGN_IDENTITY = $(eval SOMEWHERE_CODESIGN_IDENTITY :=' "$GO_MK" \
  || fail "go.mk must lazily evaluate SOMEWHERE_CODESIGN_IDENTITY on first use"
grep -Fq 'detect-codesign-identity.sh' "$GO_MK" \
  || fail "go.mk must delegate identity detection to tools/scripts/detect-codesign-identity.sh"

for bin_id in \
  "dev.fairlycertain.somewhere.somewhere" \
  "dev.fairlycertain.somewhere.sw" \
  "dev.fairlycertain.somewhere.sw-machined" \
  "dev.fairlycertain.somewhere.sw-netd" \
  "dev.fairlycertain.somewhere.sw-vpnd" \
  "dev.fairlycertain.somewhere.sw-openvpn"; do
  grep -Fq -- "--identifier $bin_id" "$GO_MK" \
    || fail "go.mk missing codesign --identifier $bin_id"
done

member_loops="$(grep -Fc 'for member in swd sw-broker sw-conform; do' "$GO_MK" || true)"
[[ "$member_loops" -ge 2 ]] \
  || fail "go.mk must codesign swd, sw-broker, and sw-conform in both swd-dist and non-dist dev-install (found $member_loops)"

verify_calls="$(grep -Fc 'codesign --verify --strict' "$GO_MK" || true)"
[[ "$verify_calls" -ge 8 ]] \
  || fail "every codesign invocation in go.mk must run codesign --verify --strict (found $verify_calls, expected >= 8)"

# Cross-repo check when sibling plugged-in checkout exists.
SEAT_LEASE="$REPO_ROOT/../plugged-in/crates/plugged-in-platform/src/seat_lease.rs"
if [[ -f "$SEAT_LEASE" ]]; then
  grep -Fq '"dev.fairlycertain.somewhere.swd"' "$SEAT_LEASE" \
    || fail "$SEAT_LEASE ALLOWED_MACOS_SEAT_IDENTIFIERS is missing \"dev.fairlycertain.somewhere.swd\""
fi

printf 'ok: macOS codesign contract verified\n'
