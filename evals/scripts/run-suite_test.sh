#!/usr/bin/env bash
# Hermetic tests for evals/scripts/run-suite.sh resource-identity leak checking.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
run_suite="$script_dir/run-suite.sh"

tmp_root=$(mktemp -d "${TMPDIR:-/tmp}/run-suite-test.XXXXXX")
trap 'rm -rf "$tmp_root"' EXIT

passed=0
failed=0

make_fake_harness() {
  local case_dir=$1
  mkdir -p "$case_dir/bin" "$case_dir/out"

  # Fake forged-harness executable (run-suite only checks -x on it).
  cat >"$case_dir/bin/fake-harness" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "$case_dir/bin/fake-harness"

  # Fake forge-eval that invokes optional HOOK_SCRIPT (simulating sandbox side effects
  # during a suite run) and prints a valid run_dir.
  cat >"$case_dir/bin/fake-forge-eval" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
subcmd=${1:-}
case "$subcmd" in
  run)
    run_dir="${FAKE_RUN_DIR:?}"
    mkdir -p "$run_dir"
    if [[ -n "${HOOK_SCRIPT:-}" && -x "$HOOK_SCRIPT" ]]; then
      "$HOOK_SCRIPT" "$run_dir"
    fi
    echo "$run_dir"
    ;;
  report|scorecard)
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
EOF
  chmod +x "$case_dir/bin/fake-forge-eval"

  # Fake forge reading provider & machine snapshots from $FAKE_STATE_DIR.
  cat >"$case_dir/bin/fake-forge" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
state_dir="${FAKE_STATE_DIR:?}"
case "${1:-} ${2:-}" in
  "provider list")
    cat "$state_dir/providers.txt"
    ;;
  "machine list")
    if [[ " $* " == *" -o json "* ]]; then
      if [[ -f "$state_dir/machines.json" ]]; then
        cat "$state_dir/machines.json"
      else
        exit 1
      fi
    else
      cat "$state_dir/machines.txt"
    fi
    ;;
  *)
    echo "unexpected fake-forge call: $*" >&2
    exit 1
    ;;
esac
EOF
  chmod +x "$case_dir/bin/fake-forge"
}

run_case() {
  local name=$1
  local expect_status=$2
  local expect_pattern=$3
  local case_dir=$4
  local out_file="$case_dir/suite.log"

  local status=0
  SOMEWHERE_BIN="$case_dir/bin/fake-forge" \
  SOMEWHERE_SWD_HARNESS="$case_dir/bin/fake-harness" \
  SOMEWHERE_EVAL="$case_dir/bin/fake-forge-eval" \
  FAKE_STATE_DIR="$case_dir/state" \
  FAKE_RUN_DIR="$case_dir/run" \
  HOOK_SCRIPT="${case_dir}/hook.sh" \
    "$run_suite" --tier 1 --out "$case_dir/out" >"$out_file" 2>&1 || status=$?

  if [[ $status -ne $expect_status ]]; then
    echo "FAIL [$name]: expected exit $expect_status, got $status" >&2
    cat "$out_file" >&2
    failed=$((failed + 1))
    return
  fi
  if [[ -n "$expect_pattern" ]] && ! grep -qF "$expect_pattern" "$out_file"; then
    echo "FAIL [$name]: expected output to contain '$expect_pattern'" >&2
    cat "$out_file" >&2
    failed=$((failed + 1))
    return
  fi
  echo "PASS [$name]"
  passed=$((passed + 1))
}

# Case 1: A stopped cloud sandbox left behind (`boat-forge-dev/eval-123` in `stopped` state)
# fails leak-check even though running count is 0 before and after.
c1="$tmp_root/case1-stopped-leak"
make_fake_harness "$c1"
mkdir -p "$c1/state"
cat >"$c1/state/providers.txt" <<'EOF'
INSTANCE        KIND         HEALTH  LOCALITY  MEMORY        BILLING        ECONOMICS
firecracker*    firecracker  ok      local     4096/8192 MiB local_free     $0.000/h
boat-forge-dev  boat         ok      eu-west   -             included_pool  0/5 running
EOF
cat >"$c1/state/machines.json" <<'EOF'
[
  {"name": "int-9327", "provider": "firecracker", "state": "running"}
]
EOF
cat >"$c1/hook.sh" <<EOF
#!/usr/bin/env bash
cat >"$c1/state/machines.json" <<'JSON'
[
  {"name": "int-9327", "provider": "firecracker", "state": "running"},
  {"name": "eval-123", "provider": "boat-forge-dev", "state": "stopped"}
]
JSON
EOF
chmod +x "$c1/hook.sh"
run_case "stopped-cloud-sandbox-fails-leak-check" 1 "boat-forge-dev/eval-123 (stopped)" "$c1"

# Case 2: A new cloud sandbox masked by an older unrelated sandbox stopping/disappearing
# (`before={a}`, `after={b}`, running count 1 -> 1) still fails leak-check naming `b`.
c2="$tmp_root/case2-masked-swap"
make_fake_harness "$c2"
mkdir -p "$c2/state"
cat >"$c2/state/providers.txt" <<'EOF'
INSTANCE        KIND         HEALTH  LOCALITY  MEMORY  BILLING        ECONOMICS
boat-forge-dev  boat         ok      eu-west   -       included_pool  1/5 running
EOF
cat >"$c2/state/machines.json" <<'EOF'
[
  {"name": "a", "provider": "boat-forge-dev", "state": "running"}
]
EOF
cat >"$c2/hook.sh" <<EOF
#!/usr/bin/env bash
cat >"$c2/state/machines.json" <<'JSON'
[
  {"name": "b", "provider": "boat-forge-dev", "state": "running"}
]
JSON
EOF
chmod +x "$c2/hook.sh"
run_case "masked-new-sandbox-fails-naming-b" 1 "boat-forge-dev/b (running)" "$c2"

# Case 3: Pre-existing cloud sandboxes (`before={user-vm}`, `after={user-vm}`) pass cleanly.
c3="$tmp_root/case3-preexisting-ok"
make_fake_harness "$c3"
mkdir -p "$c3/state"
cat >"$c3/state/providers.txt" <<'EOF'
INSTANCE        KIND         HEALTH  LOCALITY  MEMORY  BILLING        ECONOMICS
boat-forge-dev  boat         ok      eu-west   -       included_pool  1/5 running
EOF
cat >"$c3/state/machines.json" <<'EOF'
[
  {"name": "user-vm", "provider": "boat-forge-dev", "state": "running"}
]
EOF
cat >"$c3/hook.sh" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$c3/hook.sh"
run_case "preexisting-sandbox-passes" 0 "0 leaked cloud sandboxes" "$c3"

# Case 4: Table-output fallback (when `-o json` is absent) + run_owned_resources manifest
# catches an un-destroyed run-owned sandbox even if its name existed beforehand.
c4="$tmp_root/case4-run-owned-manifest"
make_fake_harness "$c4"
mkdir -p "$c4/state"
cat >"$c4/state/providers.txt" <<'EOF'
INSTANCE  KIND  HEALTH  LOCALITY  MEMORY  BILLING  ECONOMICS
exe-dev   exe   ok      us-east   -       payg     0/25 running
EOF
cat >"$c4/state/machines.txt" <<'EOF'
MACHINE           STATE    TICKETS  BRANCHES  TITLE  AGE
exe-dev/owned-vm  paused   -        -         -      1m
EOF
cat >"$c4/hook.sh" <<'EOF'
#!/usr/bin/env bash
run_dir=$1
printf '%s\n' 'exe-dev/owned-vm' >"$run_dir/run_owned_resources"
EOF
chmod +x "$c4/hook.sh"
run_case "run-owned-manifest-catches-undestroyed" 1 "exe-dev/owned-vm (paused, run-owned)" "$c4"

# Case 5: SIGTERM mid-run still triggers the EXIT/TERM trap and reports a leaked sandbox.
c5="$tmp_root/case5-sigterm-trap"
make_fake_harness "$c5"
mkdir -p "$c5/state"
cat >"$c5/state/providers.txt" <<'EOF'
INSTANCE        KIND  HEALTH  LOCALITY  MEMORY  BILLING        ECONOMICS
boat-forge-dev  boat  ok      eu-west   -       included_pool  0/5 running
EOF
cat >"$c5/state/machines.json" <<'EOF'
[]
EOF
cat >"$c5/hook.sh" <<EOF
#!/usr/bin/env bash
cat >"$c5/state/machines.json" <<'JSON'
[
  {"name": "eval-interrupted", "provider": "boat-forge-dev", "state": "stopped"}
]
JSON
# Send SIGTERM to the parent run-suite.sh process group/ancestor via PID file.
kill -TERM "\$SUITE_PID"
sleep 1
EOF
chmod +x "$c5/hook.sh"
c5_log="$c5/suite.log"
c5_status=0
(
  SOMEWHERE_BIN="$c5/bin/fake-forge" \
  SOMEWHERE_SWD_HARNESS="$c5/bin/fake-harness" \
  SOMEWHERE_EVAL="$c5/bin/fake-forge-eval" \
  FAKE_STATE_DIR="$c5/state" \
  FAKE_RUN_DIR="$c5/run" \
  HOOK_SCRIPT="$c5/hook.sh" \
    bash -c 'export SUITE_PID=$$; exec "$@"' _ "$run_suite" --tier 1 --out "$c5/out"
) >"$c5_log" 2>&1 || c5_status=$?
if [[ $c5_status -ne 143 ]]; then
  echo "FAIL [sigterm-trap-runs-leak-check]: expected exit 143, got $c5_status" >&2
  cat "$c5_log" >&2
  failed=$((failed + 1))
elif ! grep -qF "boat-forge-dev/eval-interrupted (stopped)" "$c5_log"; then
  echo "FAIL [sigterm-trap-runs-leak-check]: expected leak output naming boat-forge-dev/eval-interrupted (stopped)" >&2
  cat "$c5_log" >&2
  failed=$((failed + 1))
else
  echo "PASS [sigterm-trap-runs-leak-check]"
  passed=$((passed + 1))
fi

echo "run-suite_test: $passed passed, $failed failed"
[[ $failed -eq 0 ]]
