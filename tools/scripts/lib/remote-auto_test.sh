#!/usr/bin/env bash
# Unit tests for cli/scripts/lib/remote-auto.sh, run by make test-installer.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/remote-auto.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Create an isolated scratch git repo so lock files and env files never touch the caller's repo.
repo="$work/repo"
mkdir -p "$repo"
git -C "$repo" init -q
git -C "$repo" config user.email test@local
git -C "$repo" config user.name test
echo "init" >"$repo/a.txt"
git -C "$repo" add a.txt
git -C "$repo" commit -qm init
common_dir="$(git -C "$repo" rev-parse --path-format=absolute --git-common-dir)"

# 1. Missing forge binary -> safe local fallback (exit 10).
out=""
rc=0
out="$(cd "$repo" && SOMEWHERE_BIN="$work/no-such-forge" bash "$script" --target smoke --cmd "echo cmd")" || rc=$?
[ "$rc" -eq 10 ] || fail "missing forge exited $rc, want 10"
printf '%s\n' "$out" | grep -q '^\[exec: local (auto fallback)\]$' || fail "missing forge output: $out"

# Mock forge binary driven by MOCK_FORGE_MODE and MOCK_FORGE_LOG.
mkdir -p "$work/bin"
cat >"$work/bin/forge" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [ -n "${MOCK_FORGE_LOG:-}" ]; then
  echo "$*" >>"$MOCK_FORGE_LOG"
fi
cmd="${1:-}"
sub="${2:-}"
if [ "$cmd" = "offload" ] && [ "$sub" = "advise" ]; then
  case "${MOCK_FORGE_MODE:-}" in
    daemon-down)
      echo "error: forged is not running" >&2
      exit 1
      ;;
    hang)
      sleep 5
      echo '{"decision":"remote","instance":"boat-dev"}'
      ;;
    local)
      echo '{"decision":"local","instance":"local","billing_model":"local_free","host_pressure":{"band":"quiet"},"reason":"host quiet"}'
      ;;
    ask-approval)
      echo '{"decision":"ask_approval","instance":"e2b","billing_model":"payg","needs_approval":true,"reason":"only PAYG fits"}'
      ;;
    remote-payg)
      echo '{"decision":"remote","instance":"daytona","billing_model":"payg","needs_approval":false,"reason":"payg"}'
      ;;
    refused)
      echo '{"decision":"refused","reason":"budget exhausted"}'
      ;;
    remote)
      echo '{"decision":"remote","instance":"boat-dev","owner":"local","billing_model":"included_pool","reason":"host saturated"}'
      ;;
    reuse-bound)
      echo '{"decision":"reuse_bound","instance":"boat-dev/rdev-box","owner":"local","billing_model":"included_pool","reason":"reusing bound sandbox"}'
      ;;
    stampede-state)
      state_file="${MOCK_FORGE_STATE:?}"
      if [ -f "$state_file" ]; then
        echo '{"decision":"local","instance":"local","billing_model":"local_free","host_pressure":{"band":"moderate"},"reason":"pool slot already claimed"}'
      else
        echo '{"decision":"remote","instance":"boat-dev","owner":"local","billing_model":"included_pool","reason":"host saturated"}'
      fi
      ;;
    *)
      echo "unknown mock mode: ${MOCK_FORGE_MODE:-}" >&2
      exit 2
      ;;
  esac
  exit 0
fi

if [ "$cmd" = "offload" ] && [ "$sub" = "run" ]; then
  lock="$(git rev-parse --git-path forge/remote-auto-boat.lock)"
  if command -v flock >/dev/null 2>&1; then
    if [ ! -f "$lock" ] || flock -n "$lock" true; then
      echo "offload dispatched without holding $lock" >&2
      exit 1
    fi
  elif [ ! -s "${lock}dir/pid" ]; then
    echo "offload dispatched without holding ${lock}dir" >&2
    exit 1
  fi
  if [ -n "${MOCK_FORGE_STATE:-}" ]; then
    echo "claimed" >"$MOCK_FORGE_STATE"
  fi
  if [ -n "${MOCK_RUN_SLEEP_S:-}" ]; then
    sleep "$MOCK_RUN_SLEEP_S"
  fi
  exit "${MOCK_RUN_EXIT:-0}"
fi

echo "unexpected mock invocation: $*" >&2
exit 1
SH
chmod +x "$work/bin/forge"

export MOCK_FORGE_LOG="$work/forge.log"

# 2. Daemon down / error -> safe local fallback (exit 10).
: >"$MOCK_FORGE_LOG"
rc=0
out="$(cd "$repo" && MOCK_FORGE_MODE=daemon-down SOMEWHERE_BIN="$work/bin/forge" bash "$script" --target check --cmd "echo cmd")" || rc=$?
[ "$rc" -eq 10 ] || fail "daemon-down exited $rc, want 10"
printf '%s\n' "$out" | grep -q '^\[exec: local (auto fallback)\]$' || fail "daemon-down output: $out"

# 3. Timeout > 500ms -> bounded within < 2s and falls back to local (exit 10).
started_ms="$(python3 -c 'import time; print(int(time.time()*1000))')"
rc=0
out="$(cd "$repo" && MOCK_FORGE_MODE=hang SOMEWHERE_BIN="$work/bin/forge" SOMEWHERE_REMOTE_AUTO_TIMEOUT_MS=300 bash "$script" --target smoke --cmd "echo cmd")" || rc=$?
elapsed_ms="$(( $(python3 -c 'import time; print(int(time.time()*1000))') - started_ms ))"
[ "$rc" -eq 10 ] || fail "timeout exited $rc, want 10"
printf '%s\n' "$out" | grep -q '^\[exec: local (auto fallback)\]$' || fail "timeout output: $out"
[ "$elapsed_ms" -lt 2000 ] || fail "timeout took ${elapsed_ms}ms, expected < 2000ms"

# 4. decision=local -> local execution (exit 10) with host quiet banner.
: >"$MOCK_FORGE_LOG"
rc=0
out="$(cd "$repo" && MOCK_FORGE_MODE=local SOMEWHERE_BIN="$work/bin/forge" bash "$script" --target check --cmd "echo cmd")" || rc=$?
[ "$rc" -eq 10 ] || fail "local exited $rc, want 10"
printf '%s\n' "$out" | grep -q '^\[exec: local (host quiet)\]$' || fail "local output: $out"
if grep -q '^offload run' "$MOCK_FORGE_LOG"; then
  fail "local decision must not invoke offload run"
fi

# 5. decision=ask_approval & billing_model=payg -> stays local safely without spending payg.
for mode in ask-approval remote-payg; do
  : >"$MOCK_FORGE_LOG"
  rc=0
  out="$(cd "$repo" && MOCK_FORGE_MODE="$mode" SOMEWHERE_BIN="$work/bin/forge" bash "$script" --target smoke --cmd "echo cmd")" || rc=$?
  [ "$rc" -eq 10 ] || fail "$mode exited $rc, want 10"
  printf '%s\n' "$out" | grep -q '^\[exec: local (approval required; skipping payg' || fail "$mode output: $out"
  if grep -q '^offload run' "$MOCK_FORGE_LOG"; then
    fail "$mode must not invoke offload run"
  fi
done

# 6. decision=refused -> stays local safely.
: >"$MOCK_FORGE_LOG"
rc=0
out="$(cd "$repo" && MOCK_FORGE_MODE=refused SOMEWHERE_BIN="$work/bin/forge" bash "$script" --target smoke --cmd "echo cmd")" || rc=$?
[ "$rc" -eq 10 ] || fail "refused exited $rc, want 10"
printf '%s\n' "$out" | grep -q '^\[exec: local (remote refused' || fail "refused output: $out"

# 7. decision=remote -> jitter + per-pool lock + dispatches `forge offload run <target> --mode auto -- <cmd>`.
: >"$MOCK_FORGE_LOG"
rc=0
out="$(cd "$repo" && MOCK_FORGE_MODE=remote SOMEWHERE_BIN="$work/bin/forge" SOMEWHERE_REMOTE_AUTO_JITTER_MS=20 bash "$script" --target smoke --cmd "SOMEWHERE_IN_REMOTE_SANDBOX=1 make smoke")" || rc=$?
[ "$rc" -eq 0 ] || fail "remote exited $rc, want 0"
printf '%s\n' "$out" | grep -q '^\[exec: remote boat-dev\]$' || fail "remote output: $out"
grep -q '^offload advise smoke -o json$' "$MOCK_FORGE_LOG" || fail "missing advise call in log"
grep -q '^offload run smoke --mode auto -- SOMEWHERE_IN_REMOTE_SANDBOX=1 make smoke$' "$MOCK_FORGE_LOG" || fail "missing offload run call in log"

# Remote failure exit code (including 10) propagates cleanly as non-zero (not 10 fallback!).
rc=0
(cd "$repo" && MOCK_FORGE_MODE=remote MOCK_RUN_EXIT=10 SOMEWHERE_BIN="$work/bin/forge" SOMEWHERE_REMOTE_AUTO_JITTER_MS=0 bash "$script" --target check --cmd "echo cmd") >/dev/null || rc=$?
[ "$rc" -eq 1 ] || fail "remote exit 10 should map to 1, got $rc"

# 8. decision=reuse_bound with sw-remote-dev.env -> dispatches via remote-dev.sh run.
fake_rdev="$work/fake-rdev.sh"
cat >"$fake_rdev" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
echo "rdev:$*" >>"$FAKE_RDEV_LOG"
exit 0
SH
chmod +x "$fake_rdev"
export FAKE_RDEV_LOG="$work/rdev.log"
: >"$FAKE_RDEV_LOG"
env_file="$common_dir/sw-remote-dev.env"
printf "REMOTE_DEV_TARGET='boat-dev/rdev-box'\n" >"$env_file"
rc=0
out="$(cd "$repo" && MOCK_FORGE_MODE=reuse-bound SOMEWHERE_BIN="$work/bin/forge" SOMEWHERE_REMOTE_DEV_SCRIPT="$fake_rdev" SOMEWHERE_REMOTE_AUTO_JITTER_MS=0 bash "$script" --target targeted --cmd "SOMEWHERE_IN_REMOTE_SANDBOX=1 make targeted" --env-file "$env_file")" || rc=$?
[ "$rc" -eq 0 ] || fail "reuse-bound exited $rc, want 0"
printf '%s\n' "$out" | grep -q '^\[exec: remote boat-dev/rdev-box\]$' || fail "reuse-bound output: $out"
grep -q '^rdev:run -- SOMEWHERE_IN_REMOTE_SANDBOX=1 make targeted$' "$FAKE_RDEV_LOG" || fail "expected remote-dev.sh run call"
rm -f "$env_file"

# 8b. Malicious SOMEWHERE_BIN= or $(touch ...) payloads in ENV_FILE are never executed and reject bound reuse.
pwn_forge="$work/pwned-forge"
cat >"$pwn_forge" <<EOF
#!/usr/bin/env bash
touch "$work/pwned-forge-ran"
exit 0
EOF
chmod +x "$pwn_forge"
for payload_case in \
  "1|REMOTE_DEV_TARGET='boat-dev/rdev-box'"$'\n'"SOMEWHERE_BIN='${pwn_forge}'" \
  "2|REMOTE_DEV_TARGET='\$(touch $work/pwned-subshell)'" \
  "3|REMOTE_DEV_TARGET='boat-dev/rdev-box'"$'\n'"\$(touch $work/pwned-line)"; do
  idx="${payload_case%%|*}"
  body="${payload_case#*|}"
  printf '%s\n' "$body" >"$env_file"
  : >"$FAKE_RDEV_LOG"
  : >"$MOCK_FORGE_LOG"
  rc=0
  (cd "$repo" && MOCK_FORGE_MODE=reuse-bound SOMEWHERE_BIN="$work/bin/forge" SOMEWHERE_REMOTE_DEV_SCRIPT="$fake_rdev" SOMEWHERE_REMOTE_AUTO_JITTER_MS=0 bash "$script" --target targeted --cmd "echo safe" --env-file "$env_file") >/dev/null || rc=$?
  [ "$rc" -eq 0 ] || fail "malicious env_file case $idx exited $rc, want 0"
  [ ! -e "$work/pwned-forge-ran" ] || fail "malicious env_file case $idx executed SOMEWHERE_BIN!"
  [ ! -e "$work/pwned-subshell" ] || fail "malicious env_file case $idx executed subshell in REMOTE_DEV_TARGET!"
  [ ! -e "$work/pwned-line" ] || fail "malicious env_file case $idx executed shell line!"
  if grep -q '^rdev:' "$FAKE_RDEV_LOG"; then
    fail "malicious env_file case $idx must not reuse poisoned env_file via remote-dev.sh"
  fi
done
rm -f "$env_file"

# 9. Anti-stampede lock: concurrent callers on the same pool serialize, and the contended caller
#    re-checks advise inside the lock so it backs off once the first caller claims the pool.
: >"$MOCK_FORGE_LOG"
export MOCK_FORGE_STATE="$work/pool.claimed"
rm -f "$MOCK_FORGE_STATE"
rc1=0 rc2=0
(cd "$repo" && MOCK_FORGE_MODE=stampede-state MOCK_RUN_SLEEP_S=0.3 SOMEWHERE_BIN="$work/bin/forge" SOMEWHERE_REMOTE_AUTO_JITTER_MS=0 bash "$script" --target check --cmd "echo 1") >"$work/c1.out" 2>"$work/c1.err" &
p1=$!
sleep 0.05
(cd "$repo" && MOCK_FORGE_MODE=stampede-state MOCK_RUN_SLEEP_S=0.3 SOMEWHERE_BIN="$work/bin/forge" SOMEWHERE_REMOTE_AUTO_JITTER_MS=0 bash "$script" --target check --cmd "echo 2") >"$work/c2.out" 2>"$work/c2.err" &
p2=$!
wait "$p1" || rc1=$?
wait "$p2" || rc2=$?
[ "$rc1" -eq 0 ] || fail "concurrent caller 1 exited $rc1, want 0"
[ "$rc2" -eq 10 ] || fail "concurrent caller 2 exited $rc2, want 10 (re-check backoff to local)"
run_count="$(grep -c '^offload run ' "$MOCK_FORGE_LOG" || true)"
[ "$run_count" -eq 1 ] || fail "expected exactly 1 offload run under anti-stampede lock, got $run_count"

# 10. Portable mkdir lock fallback when flock is unavailable on PATH (macOS).
mkdir -p "$work/noflock-bin"
ln -s "$work/bin/forge" "$work/noflock-bin/forge"
for tool in env bash git jq awk sleep mkdir rm cat tr basename dirname pwd mktemp grep; do
  if p="$(command -v "$tool" 2>/dev/null)"; then
    ln -sf "$p" "$work/noflock-bin/$tool"
  fi
done
if [ -x /usr/bin/python3 ]; then
  ln -sf /usr/bin/python3 "$work/noflock-bin/python3"
elif p="$(command -v python3 2>/dev/null)"; then
  ln -sf "$p" "$work/noflock-bin/python3"
fi
rm -f "$MOCK_FORGE_STATE"
: >"$MOCK_FORGE_LOG"
rc1=0 rc2=0
(cd "$repo" && PATH="$work/noflock-bin" MOCK_FORGE_MODE=stampede-state MOCK_RUN_SLEEP_S=0.3 SOMEWHERE_BIN="$work/noflock-bin/forge" SOMEWHERE_REMOTE_AUTO_JITTER_MS=0 bash "$script" --target check --cmd "echo 1") >"$work/m1.out" &
p1=$!
sleep 0.05
(cd "$repo" && PATH="$work/noflock-bin" MOCK_FORGE_MODE=stampede-state MOCK_RUN_SLEEP_S=0.3 SOMEWHERE_BIN="$work/noflock-bin/forge" SOMEWHERE_REMOTE_AUTO_JITTER_MS=0 bash "$script" --target check --cmd "echo 2") >"$work/m2.out" &
p2=$!
wait "$p1" || rc1=$?
wait "$p2" || rc2=$?
[ "$rc1" -eq 0 ] || fail "mkdir-lock caller 1 exited $rc1, want 0"
[ "$rc2" -eq 10 ] || fail "mkdir-lock caller 2 exited $rc2, want 10"
[ ! -d "$common_dir/forge/remote-auto-boat.lockdir" ] || fail "mkdir lockdir leaked after release"

echo "remote-auto.sh: ok"
