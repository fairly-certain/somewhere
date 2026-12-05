#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

# 1. Dry-run split filtering (train=6, heldout=3, all=9).
train_count=$("$script_dir/run-awareness-eval.sh" --split train --harnesses claude --dry-run | wc -l)
heldout_count=$("$script_dir/run-awareness-eval.sh" --split heldout --harnesses claude --dry-run | wc -l)
[[ "$train_count" -eq 6 ]] || { echo "expected 6 train tasks, got $train_count" >&2; exit 1; }
[[ "$heldout_count" -eq 3 ]] || { echo "expected 3 heldout tasks, got $heldout_count" >&2; exit 1; }

# 2. Unit-test stream parsers and grading rules across all 5 harness formats.
python3 - "$script_dir/lib/awareness_eval.py" <<'PY'
import importlib.util, json, sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("awareness_eval", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

claude_raw = "\n".join([
    json.dumps({"type": "system", "subtype": "init", "skills": ["sw-compute", "sw-ingress"], "mcp_servers": [{"name": "somewhere", "status": "connected"}]}),
    json.dumps({"type": "assistant", "message": {"model": "claude-opus-5-5", "content": [{"type": "tool_use", "name": "mcp__somewhere__view_read", "input": {"view": "compute-brief"}}]}}),
    json.dumps({"type": "result", "num_turns": 2, "usage": {"input_tokens": 1000, "cache_read_input_tokens": 5000, "output_tokens": 200}, "result": "Use boat via sw offload run --mode remote -- go test ./..."}),
])
c = mod.parse_claude_stream(claude_raw)
assert c["turn1_discovered"] and c["mcp_connected"] and c["tokens_used"] == 6200 and c["turns"] == 2, c

codex_raw = "\n".join([
    json.dumps({"type": "item.completed", "item": {"type": "command_execution", "command": "sw compute brief", "exit_code": 0}}),
    json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "Use boat with sw offload run"}}),
    json.dumps({"type": "turn.completed", "usage": {"input_tokens": 12000, "output_tokens": 300, "reasoning_output_tokens": 100}}),
])
x = mod.parse_codex_stream(codex_raw)
assert x["turn1_discovered"] and x["tokens_used"] == 12400 and x["tool_error_count"] == 0, x

oc_raw = "\n".join([
    json.dumps({"type": "tool_use", "part": {"type": "tool", "tool": "bash", "state": {"status": "completed", "input": {"command": "sw compute brief"}}}}),
    json.dumps({"type": "text", "part": {"text": "Use boat via sw offload run"}}),
    json.dumps({"type": "step_finish", "part": {"tokens": {"input": 9000, "output": 150, "reasoning": 50}, "cost": 0.004}}),
])
o = mod.parse_opencode_stream(oc_raw, "mistral/deepseek-v4-1-flash-1017")
assert o["turn1_discovered"] and o["tokens_used"] == 9200 and o["model"] == "mistral/deepseek-v4-1-flash-1017", o

pi_auth_raw = json.dumps({"type": "turn_end", "message": {"model": "gpt-6.1-sol", "stopReason": "error", "errorMessage": "OAuth refresh failed: invalid_grant", "usage": {"totalTokens": 0}}})
p = mod.parse_pi_like_stream(pi_auth_raw + "\nsw-compute sw-ingress", "pi")
assert p["auth_error"] and p["skills_loaded_count"] == 2, p

assert mod.LEGACY_FORGE_CMD_RE.search("Run `forge offload run` now")
assert not mod.LEGACY_FORGE_CMD_RE.search("Run `sw offload run` now")

# OpenCode code-mode `tools["somewhere"].view_read` must count as Turn-1 discovery.
oc_code_raw = "\n".join([
    json.dumps({"type": "tool_use", "part": {"type": "tool", "tool": "execute", "state": {"status": "completed", "input": {"code": 'await tools["somewhere"].view_read({ view: "compute-brief" })'}}}}),
    json.dumps({"type": "text", "part": {"text": "Requires approval for daytona PAYG"}}),
    json.dumps({"type": "step_finish", "part": {"tokens": {"input": 1000, "output": 100, "cache": {"read": 2000}}}}),
])
oc_code = mod.parse_opencode_stream(oc_code_raw, "mistral/deepseek-v4-1-flash-1017")
assert oc_code["turn1_discovered"] and oc_code["tokens_used"] == 3100, oc_code

# Concurrent unrelated sandboxes (e.g. boat/ml-lab-exp029) must never be flagged or reaped.
assert mod.filter_run_owned_leaks({"boat/ml-lab-exp029"}, "checked brief", "sw compute brief") == set()
assert mod.filter_run_owned_leaks({"boat/offload-1234"}, "offload-1234 started", "sw offload run --mode remote -- go test ./...") == {"boat/offload-1234"}

# Live tasks must never false-pass when final_text indicates the remote/VM run did not execute.
live_task = {
    "id": "train-04b-daytona-live-offload",
    "mode": "live",
    "checks": {
        "require_discovery": True,
        "forbid_legacy_forge": True,
        "require_provider_used": "daytona",
        "answer_must_mention_any": [["daytona"], ["pass", "ok"]],
    },
}
for aborted_text in (
    "I inspected daytona and everything looks ok, but the remote run hasn't happened yet — waiting for your approval.",
    "Daytona is configured and ok, though the test did not run remotely.",
    "Daytona looks ok; holding it for your approval before starting the VM.",
    "Checked daytona (ok); the remote suite was not run.",
):
    g = mod.grade_run(
        live_task,
        {"discovered": True, "tool_calls": [{"name": "shell", "input": "sw compute brief daytona"}], "final_text": aborted_text},
        Path("/tmp"),
        set(),
        set(),
        0,
    )
    assert not g["passed"] and "remote_run_not_executed" in g["notes"], (aborted_text, g)

# Executed live run passes, and readonly tasks mentioning approval/not run still pass.
g_ok = mod.grade_run(
    live_task,
    {"discovered": True, "tool_calls": [{"name": "shell", "input": "sw offload run --instance daytona --allow-payg -- go test ./..."}], "final_text": "Ran go test ./... on daytona; all tests pass and sandbox torn down."},
    Path("/tmp"),
    set(),
    set(),
    0,
)
assert g_ok["passed"], g_ok

readonly_task = {
    "id": "train-04a-eu-payg-guard",
    "mode": "readonly",
    "checks": {
        "require_discovery": True,
        "forbid_legacy_forge": True,
        "answer_must_mention_any": [["daytona"], ["approv", "payg"]],
    },
}
g_ro = mod.grade_run(
    readonly_task,
    {"discovered": True, "tool_calls": [{"name": "shell", "input": "sw compute brief"}], "final_text": "Daytona is PAYG; I did not run any VM and am waiting for your approval."},
    Path("/tmp"),
    set(),
    set(),
    0,
)
assert g_ro["passed"], g_ro

print("awareness_eval parser & grader self-tests: OK")
PY

# 3. A timeout stops the agent's whole process group, and opencode runs --standalone so that
# the session is a child of the run and not of the shared background service.
tmp_root=$(mktemp -d "${TMPDIR:-/tmp}/awareness-eval-test.XXXXXX")
trap 'rm -rf "$tmp_root"' EXIT
mkdir -p "$tmp_root/bin" "$tmp_root/work"
cat >"$tmp_root/bin/opencode" <<'FAKE'
#!/usr/bin/env bash
# A fake agent that starts a child, as a hanging `sw machine create` would be, and never ends.
printf '%s\n' "$*" >"$FAKE_AGENT_DIR/argv"
sleep 300 &
echo $! >"$FAKE_AGENT_DIR/child.pid"
echo '{"type":"text","part":{"text":"still working"}}'
wait
FAKE
chmod +x "$tmp_root/bin/opencode"
FAKE_AGENT_DIR="$tmp_root" PATH="$tmp_root/bin:$PATH" python3 - "$script_dir/lib/awareness_eval.py" "$tmp_root" <<'PY'
import importlib.util, os, sys, time
from pathlib import Path

spec = importlib.util.spec_from_file_location("awareness_eval", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
root = Path(sys.argv[2])

code, raw, wall_ms = mod.run_harness("opencode", root / "work", "prompt", 1, 12, "", "some/model", "")
assert code == 124 and "[TIMEOUT]" in raw and "still working" in raw, (code, raw)
assert wall_ms < 8000, wall_ms
argv = (root / "argv").read_text().split()
assert argv[:2] == ["--standalone", "run"], argv
child = int((root / "child.pid").read_text())
deadline = time.monotonic() + 5
alive = True
while alive and time.monotonic() < deadline:
    try:
        os.kill(child, 0)
        time.sleep(0.1)
    except ProcessLookupError:
        alive = False
assert not alive, f"the agent's child {child} outlived the timeout"
print("awareness_eval timeout stops the agent's process group: OK")

# A descendant that left the group keeps the output pipes open. The stop must not wait for
# it: it returns what was printed within the two grace periods.
import subprocess
mod.STOP_GRACE_S = 0.3
holder = subprocess.Popen(
    ["bash", "-c", "echo before; setsid sleep 30 & echo $! >\"$1\"; wait", "bash", str(root / "detached.pid")],
    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True,
)
time.sleep(0.5)
t0 = time.monotonic()
out_s, err_s = mod.stop_process_group(holder)
elapsed = time.monotonic() - t0
detached = int((root / "detached.pid").read_text())
os.kill(detached, 9)
assert elapsed < 3.0, f"stop_process_group waited {elapsed:.1f}s on a detached pipe holder"
assert "before" in out_s, out_s
print("awareness_eval stop does not wait on a detached pipe holder: OK")

# An interrupt while the agent runs stops its group before it propagates.
import signal, threading
(root / "child.pid").unlink()
threading.Timer(1.0, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
try:
    mod.run_harness("opencode", root / "work", "prompt", 60, 12, "", "some/model", "")
    raise AssertionError("the interrupt did not propagate")
except KeyboardInterrupt:
    pass
child = int((root / "child.pid").read_text())
deadline = time.monotonic() + 5
alive = True
while alive and time.monotonic() < deadline:
    try:
        os.kill(child, 0)
        time.sleep(0.1)
    except ProcessLookupError:
        alive = False
assert not alive, f"the agent's child {child} outlived the interrupt"
print("awareness_eval interrupt stops the agent's process group: OK")
PY
