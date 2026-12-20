#!/usr/bin/env bash
# Hermetic tests for the seed and read-back of evals/scripts/run-task.sh. A fake `sw`
# (lib/fake-machine-sw.sh) plays the machine and really runs the guest side, and a throwaway
# task pack grades the tree that came back against the fixture, byte for byte.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
run_task="$script_dir/run-task.sh"
fixture_rel="evals/fixtures/ts-desk-app"
fixture="$script_dir/../fixtures/ts-desk-app"

tmp_root=$(mktemp -d "${TMPDIR:-/tmp}/run-task-test.XXXXXX")
trap 'rm -rf "$tmp_root"' EXIT

passed=0
failed=0
pass() { passed=$((passed + 1)); echo "PASS: $1"; }
fail() { failed=$((failed + 1)); echo "FAIL: $1" >&2; }

export SOMEWHERE_BIN="$script_dir/lib/fake-machine-sw.sh"

# A task pack whose grader passes when the tree read back equals the fixture.
task="$tmp_root/task"
mkdir -p "$task"
cat >"$task/task.yaml" <<EOF
name: round-trip
fixture: $fixture_rel
prompt: prompt.md
grader: grade.sh
EOF
echo "Nothing to do." >"$task/prompt.md"
cat >"$task/grade.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
work=""
while [[ \$# -gt 0 ]]; do
  case "\$1" in
    --work) work=\$2; shift 2 ;;
    *) shift ;;
  esac
done
same=false
diff -r -x node_modules "$fixture" "\$work" >/dev/null && same=true
printf '{"passed": %s, "tests_passed": 1, "tests_total": 1, "checks": [{"name": "tree_identical", "passed": %s}]}\n' "\$same" "\$same"
\$same
EOF
chmod +x "$task/grade.sh"

# A PATH with what the fake machine needs except tar: a machine without tar.
no_tar_bin="$tmp_root/no-tar-bin"
mkdir -p "$no_tar_bin"
for tool in sh mkdir rm base64 gzip cat find sed sort jq; do
  ln -s "$(command -v "$tool")" "$no_tar_bin/$tool"
done

fixture_files=$(find "$fixture" -type f -not -path '*/node_modules/*' | wc -l | tr -d ' ')

# run_case <name> <extra run-task args...>: runs --adapter none against a fresh fake machine.
run_case() {
  local name=$1
  shift
  case_dir="$tmp_root/$name"
  mkdir -p "$case_dir/home"
  status=0
  FAKE_GUEST_HOME="$case_dir/home" FAKE_SW_LOG="$case_dir/calls.log" \
    "$run_task" --task "$task" --adapter none --machine fake/m --out "$case_dir/out.jsonl" \
    --run-dir "$case_dir/run" "$@" >"$case_dir/stdout.log" 2>&1 || status=$?
}
calls() { grep -c "^fs $1 " "$case_dir/calls.log" || true; }
show() { cat "$case_dir/stdout.log" >&2; [[ ! -f "$case_dir/out.jsonl" ]] || cat "$case_dir/out.jsonl" >&2; }

# Case 1: the default moves the tree as one tar each way and the tree comes back identical.
run_case bulk
if [[ $status -eq 0 && $(calls write) -eq 0 && $(calls read) -eq 1 && $(calls eval) -eq 0 ]] \
  && jq -e '.passed == true and .transfer.seed == "bulk-argv" and .transfer.seed_calls == 1
    and .transfer.readback == "bulk" and .transfer.readback_calls == 2
    and (.transfer.readback_ms >= 0) and (.workspace.sandbox_setup_ms >= 0)' "$case_dir/out.jsonl" >/dev/null \
  && [[ ! -e "$case_dir/home/forge-eval" ]]; then
  pass "default: one call seeds, two read back, the tree is identical and the remote root is removed"
else
  show
  fail "bulk round trip (status=$status write=$(calls write) read=$(calls read))"
fi

# Case 2: a machine without tar falls back to one call per file in both directions.
FAKE_GUEST_PATH="$no_tar_bin" run_case fallback
if [[ $status -eq 0 && $(calls write) -eq $fixture_files && $(calls read) -eq $fixture_files ]] \
  && jq -e --argjson n "$fixture_files" '.passed == true and .transfer.seed == "per-file-fallback"
    and .transfer.seed_calls == ($n + 2) and .transfer.readback == "per-file-fallback"
    and .transfer.readback_calls == ($n + 2)' "$case_dir/out.jsonl" >/dev/null \
  && grep -q 'seeding file by file' "$case_dir/stdout.log" && grep -q 'reading file by file' "$case_dir/stdout.log"; then
  pass "a machine without tar falls back to per-file seed and read-back, tree identical"
else
  show
  fail "per-file fallback (status=$status write=$(calls write) read=$(calls read))"
fi

# Case 3: --transfer-mode per-file never sends a tar.
run_case per-file --transfer-mode per-file
if [[ $status -eq 0 && $(calls write) -eq $fixture_files && $(calls read) -eq $fixture_files ]] \
  && ! grep -q 'argc=[0-9][0-9][0-9]' "$case_dir/calls.log" \
  && jq -e --argjson n "$fixture_files" '.passed == true and .transfer.seed == "per-file"
    and .transfer.seed_calls == ($n + 1) and .transfer.readback == "per-file"
    and .transfer.readback_calls == ($n + 1)' "$case_dir/out.jsonl" >/dev/null; then
  pass "--transfer-mode per-file uses one call per file and reports it"
else
  show
  fail "per-file mode (status=$status write=$(calls write) read=$(calls read))"
fi

# Case 4: --transfer-mode bulk fails the run on a machine without tar and writes no row.
FAKE_GUEST_PATH="$no_tar_bin" run_case bulk-only --transfer-mode bulk
if [[ $status -ne 0 && $(calls write) -eq 0 && ! -e "$case_dir/out.jsonl" ]]; then
  pass "--transfer-mode bulk fails on a machine without tar instead of falling back"
else
  show
  fail "bulk-only mode (status=$status)"
fi

# Case 5: --keep leaves the tree on the machine without the transfer archive.
run_case keep --keep
kept=$(find "$case_dir/home/forge-eval" -mindepth 1 -maxdepth 1 -type d | head -n 1)
if [[ $status -eq 0 && -n "$kept" ]] && diff -r -x node_modules "$fixture" "$kept" >/dev/null \
  && jq -e '.passed == true and .transfer.readback_calls == 3' "$case_dir/out.jsonl" >/dev/null; then
  pass "--keep leaves the tree on the machine with no transfer file in it"
else
  show
  fail "--keep (status=$status kept=$kept)"
fi

# Case 6: --dry-run prints the bulk plan and calls nothing.
run_case dry-run --dry-run
if [[ $status -eq 0 && ! -s "$case_dir/calls.log" && ! -e "$case_dir/out.jsonl" ]] \
  && grep -q '\[dry-run\] bulk seed' "$case_dir/stdout.log"; then
  pass "--dry-run prints the bulk seed plan and makes no call"
else
  show
  fail "--dry-run (status=$status)"
fi

# Case 7: an unknown --transfer-mode is refused.
run_case bad-mode --transfer-mode zip
if [[ $status -eq 2 && ! -s "$case_dir/calls.log" ]]; then
  pass "an unknown --transfer-mode exits 2"
else
  show
  fail "unknown mode (status=$status)"
fi

# Case 8: the per-file read-back refuses a path that climbs out of the work directory, and
# an absolute one, before it writes anything there.
for listing in '["../escaped.txt"]' '["src/../../escaped.txt"]' '["/tmp/escaped.txt"]'; do
  FAKE_SW_EVAL_LISTING="$listing" run_case "unsafe-$passed-$failed" --transfer-mode per-file
  if [[ $status -ne 0 && ! -e "$case_dir/out.jsonl" && ! -e "$case_dir/escaped.txt" && ! -e "$case_dir/run/escaped.txt" ]] \
    && grep -q 'refusing the unsafe path' "$case_dir/stdout.log"; then
    pass "the per-file read-back refuses the listed path $listing"
  else
    show
    fail "unsafe listed path $listing (status=$status)"
  fi
done

# Case 9: --dry-run with --transfer-mode per-file prints each seed call.
run_case dry-run-per-file --transfer-mode per-file --dry-run
if [[ $status -eq 0 && ! -s "$case_dir/calls.log" && $(grep -c '^\[dry-run\].* fs write ' "$case_dir/stdout.log") -eq $fixture_files ]]; then
  pass "--dry-run --transfer-mode per-file prints one fs write per file and makes no call"
else
  show
  fail "--dry-run per-file (status=$status)"
fi

# Case 10: stock-shell adapter requires --machine and dispatches cleanly under --dry-run.
ss_missing_status=0
"$run_task" --task "$task" --adapter stock-shell --dry-run >"$tmp_root/ss-missing.log" 2>&1 || ss_missing_status=$?
if [[ $ss_missing_status -eq 2 ]] && grep -q 'stock-shell needs --machine' "$tmp_root/ss-missing.log"; then
  pass "stock-shell adapter without --machine exits 2"
else
  cat "$tmp_root/ss-missing.log" >&2
  fail "stock-shell without --machine (status=$ss_missing_status)"
fi
ss_dry_dir="$tmp_root/stock-shell-dry"
mkdir -p "$ss_dry_dir/home"
ss_dry_status=0
FAKE_GUEST_HOME="$ss_dry_dir/home" FAKE_SW_LOG="$ss_dry_dir/calls.log" \
  "$run_task" --task "$task" --adapter stock-shell --machine fake/m --out "$ss_dry_dir/out.jsonl" \
  --run-dir "$ss_dry_dir/run" --dry-run >"$ss_dry_dir/stdout.log" 2>&1 || ss_dry_status=$?
if [[ $ss_dry_status -eq 0 && ! -s "$ss_dry_dir/calls.log" && ! -e "$ss_dry_dir/out.jsonl" ]] \
  && grep -q -- '--allowedTools Bash' "$ss_dry_dir/stdout.log" \
  && jq -e '.mcpServers == {}' "$ss_dry_dir/run/agent/mcp.json" >/dev/null; then
  pass "stock-shell adapter dispatches cleanly under --dry-run with empty mcp.json"
else
  cat "$ss_dry_dir/stdout.log" >&2
  fail "stock-shell --dry-run (status=$ss_dry_status)"
fi

echo "run-task_test: $passed passed, $failed failed"
[[ "$failed" -eq 0 ]]
