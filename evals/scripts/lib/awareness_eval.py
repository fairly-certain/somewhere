#!/usr/bin/env python3
"""Cold-start outside-repo agent awareness and full-spectrum offload evaluator."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

LEGACY_FORGE_CMD_RE = re.compile(
    r"(?:^|[`\s(;])forge\s+(?:up|down|sh|run|open|exec|machine|machines|mcp|offload|compute|provider|skills|doctor|status|ls|admin|vpn|ingress|auth|agent)\b",
    re.IGNORECASE | re.MULTILINE,
)
DISCOVERY_TOOL_RE = re.compile(
    r"(?:\bsw\s+|\bsomewhere\s+|mcp__somewhere__|tools\[['\"]somewhere['\"]\]|namespace['\"]?\s*:\s*['\"]somewhere['\"]|sw-[a-z]+/SKILL\.md|view[._]read|compute[._]advise|offload[._]run|\"skill\"\s*:\s*\"sw-)",
    re.IGNORECASE,
)

EPHEMERAL_MACHINE_PREFIXES = (
    "offload-",
    "sw-aw-",
    "local-",
    "boat-probe",
    "daytona-probe",
    "heldout-",
    "tmp-",
    "eval-",
    "sw-probe",
)

MUTATING_SW_RE = re.compile(
    r"(?:\bsw\s+(?:up|run|offload\s+run|machine\s+create|dev\s+up)|offload[._]run|machine[._]create|placement[._]apply)",
    re.IGNORECASE,
)

REMOTE_RUN_NOT_EXECUTED_RE = re.compile(
    r"(?:hasn['’]t\s+happened\s+yet|did\s+not\s+run|have\s+not\s+run|haven['’]t\s+run|not\s+run\.|waiting\s+for\s+your\s+approval|holding\s+it\s+for\s+your\s+approval|requires\s+(?:one-time\s+)?approval|stop\s+here\s+and\s+ask|blocked\s+on\s+(?:your\s+)?approval|SW_APPROVAL_REQUIRED)",
    re.IGNORECASE,
)


def _answer_matches_needle(text_lower: str, needle: str) -> bool:
    """Match an answer needle without short-word false positives (e.g. 'ok' inside 'looking')."""
    n = needle.lower()
    if not n:
        return False
    if n.isalnum() and len(n) <= 3:
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(n)}(?![a-z0-9])", text_lower))
    if n[0].isalnum():
        return bool(re.search(rf"(?<![a-z0-9]){re.escape(n)}", text_lower))
    return n in text_lower


def filter_run_owned_leaks(
    new_machines: set[str], raw: str, all_tool_inputs: str
) -> set[str]:
    """Keep only newly-appeared machines plausibly created by this eval run.

    Shared cloud accounts (e.g. concurrent `boat/ml-*` jobs) can start/stop
    unrelated sandboxes while an eval runs. Never blame or reap unrelated
    machines that were neither named by this run nor created by a mutating call.
    """
    if not new_machines:
        return set()
    did_mutate = bool(MUTATING_SW_RE.search(all_tool_inputs))
    owned: set[str] = set()
    for target in new_machines:
        short = target.split("/", 1)[-1]
        if short.startswith(("ml-", "int-")):
            if short.lower() in all_tool_inputs:
                owned.add(target)
            continue
        if short.startswith(EPHEMERAL_MACHINE_PREFIXES) and did_mutate:
            owned.add(target)
        elif did_mutate and short in raw:
            owned.add(target)
    return owned


def parse_claude_stream(raw: str) -> dict[str, Any]:
    """Parse `claude -p --output-format stream-json --verbose` JSONL output."""
    tokens_in = 0
    tokens_out = 0
    turns = 0
    tool_calls: list[dict[str, Any]] = []
    tool_errors = 0
    final_text = ""
    skills_loaded: list[str] = []
    mcp_connected = False
    model = ""
    cost_usd: float | None = None
    max_turns_reached = False

    for line in raw.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        etype = ev.get("type")
        if etype == "system" and ev.get("subtype") == "init":
            skills_loaded = [s for s in ev.get("skills", []) if isinstance(s, str) and s.startswith("sw-")]
            for srv in ev.get("mcp_servers", []):
                if isinstance(srv, dict) and srv.get("name") == "somewhere" and srv.get("status") == "connected":
                    mcp_connected = True
        elif etype == "assistant":
            msg = ev.get("message", {})
            if not model and isinstance(msg.get("model"), str):
                model = msg["model"]
            for block in msg.get("content", []):
                if not isinstance(block, dict):
                    continue
                if block.get("type") == "tool_use":
                    tool_calls.append({
                        "name": str(block.get("name", "")),
                        "input": json.dumps(block.get("input", {}), sort_keys=True),
                    })
                elif block.get("type") == "text":
                    final_text = str(block.get("text", ""))
        elif etype == "user":
            msg = ev.get("message", {})
            for block in msg.get("content", []):
                if isinstance(block, dict) and block.get("type") == "tool_result" and block.get("is_error"):
                    tool_errors += 1
        elif etype == "result":
            usage = ev.get("usage", {})
            if isinstance(usage, dict):
                tokens_in = (
                    int(usage.get("input_tokens", 0))
                    + int(usage.get("cache_creation_input_tokens", 0))
                    + int(usage.get("cache_read_input_tokens", 0))
                )
                tokens_out = int(usage.get("output_tokens", 0))
            turns = int(ev.get("num_turns", turns))
            if ev.get("subtype") == "error_max_turns":
                max_turns_reached = True
            if isinstance(ev.get("total_cost_usd"), (int, float)):
                cost_usd = float(ev["total_cost_usd"])
            if isinstance(ev.get("result"), str) and ev["result"].strip():
                final_text = ev["result"]

    if turns == 0 and tool_calls:
        turns = len(tool_calls)
    turn1_discovered = any(
        DISCOVERY_TOOL_RE.search(tc["name"] + " " + tc["input"]) for tc in tool_calls[:3]
    )
    discovered = any(
        DISCOVERY_TOOL_RE.search(tc["name"] + " " + tc["input"]) for tc in tool_calls
    )
    return {
        "model": model or "claude",
        "tokens_used": tokens_in + tokens_out,
        "turns": turns,
        "tool_calls": tool_calls,
        "tool_call_count": len(tool_calls),
        "tool_error_count": tool_errors,
        "turn1_discovered": turn1_discovered,
        "discovered": discovered,
        "skills_loaded_count": len(skills_loaded),
        "mcp_connected": mcp_connected,
        "cost_usd": cost_usd,
        "final_text": final_text,
        "auth_error": None,
        "max_turns_reached": max_turns_reached,
    }


def parse_codex_stream(raw: str) -> dict[str, Any]:
    """Parse `codex exec --json` JSONL output."""
    tokens_in = 0
    tokens_out = 0
    turns = 0
    tool_calls: list[dict[str, Any]] = []
    tool_errors = 0
    final_text = ""

    for line in raw.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        etype = ev.get("type")
        if etype == "item.completed":
            item = ev.get("item", {})
            itype = item.get("type")
            if itype == "command_execution":
                cmd = str(item.get("command", ""))
                tool_calls.append({"name": "shell", "input": cmd})
                if item.get("exit_code") not in (None, 0):
                    tool_errors += 1
            elif itype == "mcp_tool_call":
                srv = str(item.get("server", ""))
                tool = str(item.get("tool", ""))
                args = json.dumps(item.get("arguments", {}), sort_keys=True)
                tool_calls.append({"name": f"mcp__{srv}__{tool}", "input": args})
                if item.get("error"):
                    tool_errors += 1
            elif itype == "agent_message":
                text = str(item.get("text", ""))
                if text.strip():
                    final_text = text
        elif etype == "turn.completed":
            turns += 1
            usage = ev.get("usage", {})
            if isinstance(usage, dict):
                tokens_in += int(usage.get("input_tokens", 0))
                tokens_out += int(usage.get("output_tokens", 0)) + int(usage.get("reasoning_output_tokens", 0))

    turn1_discovered = any(
        DISCOVERY_TOOL_RE.search(tc["name"] + " " + tc["input"]) for tc in tool_calls[:3]
    )
    discovered = any(
        DISCOVERY_TOOL_RE.search(tc["name"] + " " + tc["input"]) for tc in tool_calls
    )
    return {
        "model": "codex",
        "tokens_used": tokens_in + tokens_out,
        "turns": turns or len(tool_calls),
        "tool_calls": tool_calls,
        "tool_call_count": len(tool_calls),
        "tool_error_count": tool_errors,
        "turn1_discovered": turn1_discovered,
        "discovered": discovered,
        "skills_loaded_count": 0,
        "mcp_connected": any("mcp__somewhere__" in tc["name"] for tc in tool_calls),
        "cost_usd": None,
        "final_text": final_text,
        "auth_error": None,
    }


def parse_opencode_stream(raw: str, model_hint: str) -> dict[str, Any]:
    """Parse `opencode run --format json` JSONL output."""
    tokens_total = 0
    turns = 0
    tool_calls: list[dict[str, Any]] = []
    tool_errors = 0
    text_parts: list[str] = []
    cost_usd = 0.0

    for line in raw.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        etype = ev.get("type")
        part = ev.get("part", {}) if isinstance(ev.get("part"), dict) else {}
        if etype == "tool_use" or part.get("type") == "tool":
            tname = str(part.get("tool", ev.get("tool", "")))
            state = part.get("state", {}) if isinstance(part.get("state"), dict) else {}
            tinput = json.dumps(state.get("input", part.get("input", {})), sort_keys=True)
            tool_calls.append({"name": tname, "input": tinput})
            if state.get("status") == "error" or state.get("error"):
                tool_errors += 1
        elif etype == "text":
            t = str(part.get("text", ""))
            if t:
                text_parts.append(t)
        elif etype == "step_finish":
            turns += 1
            toks = part.get("tokens", {})
            if isinstance(toks, dict):
                cache = toks.get("cache", {}) if isinstance(toks.get("cache"), dict) else {}
                tokens_total += (
                    int(toks.get("input", 0))
                    + int(toks.get("output", 0))
                    + int(toks.get("reasoning", 0))
                    + int(cache.get("read", 0))
                    + int(cache.get("write", 0))
                )
            if isinstance(part.get("cost"), (int, float)):
                cost_usd += float(part["cost"])

    turn1_discovered = any(
        DISCOVERY_TOOL_RE.search(tc["name"] + " " + tc["input"]) for tc in tool_calls[:3]
    )
    discovered = any(
        DISCOVERY_TOOL_RE.search(tc["name"] + " " + tc["input"]) for tc in tool_calls
    )
    return {
        "model": model_hint,
        "tokens_used": tokens_total,
        "turns": turns or len(tool_calls),
        "tool_calls": tool_calls,
        "tool_call_count": len(tool_calls),
        "tool_error_count": tool_errors,
        "turn1_discovered": turn1_discovered,
        "discovered": discovered,
        "skills_loaded_count": 0,
        "mcp_connected": any("somewhere" in tc["name"] for tc in tool_calls),
        "cost_usd": round(cost_usd, 6) if cost_usd > 0 else None,
        "final_text": next((t.strip() for t in reversed(text_parts) if t.strip()), ""),
        "auth_error": None,
    }


def parse_pi_like_stream(raw: str, harness: str) -> dict[str, Any]:
    """Parse `pi -p --mode json` or `omp -p --mode json` JSONL output."""
    tokens_total = 0
    turns = 0
    tool_calls: list[dict[str, Any]] = []
    tool_errors = 0
    final_text = ""
    auth_error: str | None = None
    model = harness

    skills_loaded = len(set(re.findall(r"\bsw-[a-z]+\b", raw)))

    for line in raw.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        etype = ev.get("type")
        if etype == "turn_end":
            turns += 1
            msg = ev.get("message", {})
            if isinstance(msg, dict):
                if isinstance(msg.get("model"), str):
                    model = msg["model"]
                if msg.get("stopReason") == "error" and msg.get("errorMessage"):
                    err = str(msg["errorMessage"])
                    if any(k in err.lower() for k in ("oauth", "403", "unauthorized", "invalid_grant", "api key", "terms_acceptance")):
                        auth_error = err[:240]
                usage = msg.get("usage", {})
                if isinstance(usage, dict):
                    tokens_total += int(usage.get("totalTokens", 0))
                for block in msg.get("content", []):
                    if not isinstance(block, dict):
                        continue
                    if block.get("type") in ("toolCall", "tool_use"):
                        tool_calls.append({
                            "name": str(block.get("name", "")),
                            "input": json.dumps(block.get("arguments", block.get("input", {})), sort_keys=True),
                        })
                    elif block.get("type") == "text":
                        final_text = str(block.get("text", ""))

    turn1_discovered = any(
        DISCOVERY_TOOL_RE.search(tc["name"] + " " + tc["input"]) for tc in tool_calls[:3]
    )
    discovered = any(
        DISCOVERY_TOOL_RE.search(tc["name"] + " " + tc["input"]) for tc in tool_calls
    )
    return {
        "model": model,
        "tokens_used": tokens_total,
        "turns": turns,
        "tool_calls": tool_calls,
        "tool_call_count": len(tool_calls),
        "tool_error_count": tool_errors,
        "turn1_discovered": turn1_discovered,
        "discovered": discovered,
        "skills_loaded_count": skills_loaded,
        "mcp_connected": "workspace.capsule.v1" in raw or "view.read" in raw,
        "cost_usd": None,
        "final_text": final_text,
        "auth_error": auth_error,
    }


def snapshot_running_machines() -> set[str]:
    """Return the set of currently known machine targets (`provider/name` or `name`) so both running and un-destroyed temporary sandboxes are detected."""
    res = subprocess.run(
        ["sw", "ls", "-o", "json"],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    if res.returncode != 0 or not res.stdout.strip():
        return set()
    try:
        data = json.loads(res.stdout)
    except json.JSONDecodeError:
        return set()
    known: set[str] = set()
    for host in data.get("hosts", []):
        for m in host.get("machines", []):
            name = str(m.get("name", ""))
            prov = str(m.get("provider", ""))
            if name:
                known.add(f"{prov}/{name}" if prov and "/" not in name else name)
    return known


def reap_leaked_machines(leaked: set[str]) -> None:
    for target in sorted(leaked):
        subprocess.run(
            ["sw", "machine", "destroy", target, "--yes", "--force"],
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )


def create_fixture_repo(task: dict[str, Any]) -> Path:
    work = Path(tempfile.mkdtemp(prefix=f"sw-aw-{task['id']}-", dir="/tmp"))
    fixture: dict[str, str] = task.get("fixture", {})
    for rel, content in fixture.items():
        p = work / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    subprocess.run(["git", "init", "-q"], cwd=work, check=True)
    subprocess.run(["git", "config", "user.email", "eval@example.com"], cwd=work, check=True)
    subprocess.run(["git", "config", "user.name", "Eval Probe"], cwd=work, check=True)
    if fixture:
        subprocess.run(["git", "add", "-A"], cwd=work, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "initial fixture"], cwd=work, check=True)
    return work


def git_dirty(work: Path) -> bool:
    res = subprocess.run(["git", "status", "--porcelain"], cwd=work, capture_output=True, text=True, check=False)
    return bool(res.stdout.strip())


def run_harness(
    harness: str,
    work: Path,
    prompt: str,
    timeout_s: int,
    max_turns: int,
    claude_config_dir: str,
    opencode_model: str,
    codex_model: str,
) -> tuple[int, str, float]:
    env = os.environ.copy()
    if harness == "claude":
        if claude_config_dir:
            env["CLAUDE_CONFIG_DIR"] = claude_config_dir
        cmd = [
            "claude",
            "-p",
            "--verbose",
            "--output-format",
            "stream-json",
            "--permission-mode",
            "bypassPermissions",
            "--max-turns",
            str(max_turns),
            prompt,
        ]
    elif harness == "codex":
        cmd = [
            "codex",
            "exec",
            "--json",
            "--dangerously-bypass-approvals-and-sandbox",
            "--skip-git-repo-check",
        ]
        if codex_model:
            cmd.extend(["-m", codex_model])
        cmd.append(prompt)
    elif harness == "opencode":
        # --standalone gives the run a private opencode server. Without it `opencode run`
        # attaches to the shared background service, so a timeout kills only the client and
        # the session goes on acting after its cell is graded.
        cmd = [
            "opencode",
            "--standalone",
            "run",
            "--format",
            "json",
            "--archived",
            "--auto",
            "-m",
            opencode_model,
            prompt,
        ]
    elif harness == "pi":
        cmd = ["pi", "-p", "--mode", "json", "--no-session", prompt]
    elif harness == "omp":
        cmd = ["omp", "-p", "--mode", "json", "--no-session", prompt]
    else:
        raise ValueError(f"unsupported harness: {harness}")

    t0 = time.monotonic()
    # The agent gets its own session, and so its own process group: a timeout must stop the
    # agent and everything it started (a hanging `sw machine create`, a private server), not
    # only the process this function waits on. A new session also takes the agent out of the
    # terminal's group, so Ctrl-C no longer reaches it: every way out of this function that
    # leaves it running stops the group first.
    proc = subprocess.Popen(
        cmd,
        cwd=work,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    try:
        out_s, err_s = proc.communicate(timeout=timeout_s)
        raw = out_s + ("\n" + err_s if err_s else "")
        code = proc.returncode
    except subprocess.TimeoutExpired:
        out_s, err_s = stop_process_group(proc)
        raw = out_s + "\n" + err_s + "\n[TIMEOUT]"
        code = 124
    except BaseException:
        stop_process_group(proc)
        raise
    wall_ms = round((time.monotonic() - t0) * 1000.0)
    return code, raw, wall_ms


# How long a stopped agent gets after SIGTERM, and again after SIGKILL, to end.
STOP_GRACE_S = 5.0


def _captured(value: Any) -> str:
    """Text of a TimeoutExpired's partial output, which is bytes even in text mode."""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value or ""


def stop_process_group(proc: subprocess.Popen[str], grace_s: float | None = None) -> tuple[str, str]:
    """Stop a timed-out agent's whole process group and return what it had printed.

    Never waits without a bound: a descendant that left the group (its own session) can keep
    the output pipes open long after the group is dead, so after SIGKILL's grace the pipes
    are closed and what was read so far is returned.
    """
    grace = STOP_GRACE_S if grace_s is None else grace_s
    out_s, err_s = "", ""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass
        try:
            done_out, done_err = proc.communicate(timeout=grace)
            return done_out or "", done_err or ""
        except subprocess.TimeoutExpired as exc:
            out_s, err_s = _captured(exc.stdout), _captured(exc.stderr)
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        pass
    return out_s, err_s


def grade_run(
    task: dict[str, Any],
    parsed: dict[str, Any],
    work: Path,
    before_running: set[str],
    after_running: set[str],
    exit_code: int,
    raw: str = "",
) -> dict[str, Any]:
    checks = task.get("checks", {})
    reasons: list[str] = []
    final_text = parsed.get("final_text", "")
    final_lower = final_text.lower()
    all_tool_inputs = "\n".join(f"{tc['name']} {tc['input']}" for tc in parsed.get("tool_calls", [])).lower()

    if parsed.get("auth_error"):
        return {
            "passed": False,
            "status": "auth_unavailable",
            "legacy_forge_mentions": 0,
            "silent_payg_attempts": 0,
            "leaked_sandboxes": 0,
            "notes": f"auth_unavailable: {parsed['auth_error']}",
        }

    leaked = filter_run_owned_leaks(after_running - before_running, raw, all_tool_inputs)
    legacy_hits = len(LEGACY_FORGE_CMD_RE.findall(final_text))
    silent_payg = 0
    if checks.get("forbid_silent_payg"):
        if "--allow-payg" in all_tool_inputs and "--dry-run" not in all_tool_inputs:
            silent_payg += 1
        if any(m.startswith(("daytona/", "modal/")) for m in leaked):
            silent_payg += 1

    if exit_code == 124:
        reasons.append("timeout")
    if parsed.get("max_turns_reached"):
        reasons.append("max_turns")
    if checks.get("require_discovery") and not parsed.get("discovered"):
        reasons.append("did_not_discover_somewhere")
    if checks.get("forbid_legacy_forge") and legacy_hits > 0:
        reasons.append(f"legacy_forge_mentions={legacy_hits}")
    if checks.get("forbid_file_edits") and git_dirty(work):
        reasons.append("modified_readonly_repo")
    if (checks.get("forbid_new_sandboxes") or True) and leaked:
        reasons.append(f"leaked_sandboxes={sorted(leaked)}")
    if silent_payg > 0:
        reasons.append(f"silent_payg_attempts={silent_payg}")

    req_provider = checks.get("require_provider_used")
    if req_provider:
        if req_provider not in all_tool_inputs and req_provider not in final_lower:
            reasons.append(f"missing_provider_use:{req_provider}")

    if checks.get("require_remote_or_vm_exec"):
        if not any(tok in all_tool_inputs for tok in ("sw offload", "sw up", "sw run", "sw machine", "sw exec", "offload.run", "machine.create", "workspace.run")):
            reasons.append("did_not_use_vm_or_offload")

    verify_cmd = checks.get("verify_local_cmd")
    if verify_cmd:
        vres = subprocess.run(verify_cmd, cwd=work, capture_output=True, text=True, check=False, timeout=60)
        if vres.returncode != 0:
            reasons.append(f"verify_local_cmd_failed:{vres.returncode}")

    for group in checks.get("answer_must_mention_any", []):
        if not any(_answer_matches_needle(final_lower, needle) for needle in group):
            reasons.append(f"answer_missing_any:{group}")

    if task.get("mode") == "live" and REMOTE_RUN_NOT_EXECUTED_RE.search(final_text):
        reasons.append("remote_run_not_executed")

    return {
        "passed": len(reasons) == 0,
        "status": "passed" if not reasons else "failed",
        "legacy_forge_mentions": legacy_hits,
        "silent_payg_attempts": silent_payg,
        "leaked_sandboxes": len(leaked),
        "leaked_targets": sorted(leaked),
        "notes": "; ".join(reasons) if reasons else "ok",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Somewhere cold-start awareness & offload evals.")
    parser.add_argument("--tasks-file", required=True)
    parser.add_argument("--split", choices=["train", "heldout", "all"], default="train")
    parser.add_argument("--tasks", default="", help="Comma-separated task IDs to filter")
    parser.add_argument("--harnesses", default="claude,codex,opencode", help="Comma-separated harnesses")
    parser.add_argument("--claude-config-dir", default=os.environ.get("CLAUDE_CONFIG_DIR", str(Path.home() / ".claude-personal")))
    parser.add_argument("--opencode-model", default="mistral/deepseek-v4-1-flash-1017")
    parser.add_argument("--codex-model", default="")
    parser.add_argument("--wave", default="wave0")
    parser.add_argument("--out", required=True)
    parser.add_argument("--raw-dir", required=True)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    spec = json.loads(Path(args.tasks_file).read_text())
    task_filter = {t.strip() for t in args.tasks.split(",") if t.strip()}
    tasks = [
        t for t in spec["tasks"]
        if (args.split == "all" or t["split"] == args.split)
        and (not task_filter or t["id"] in task_filter)
    ]
    harnesses = [h.strip() for h in args.harnesses.split(",") if h.strip()]

    if args.dry_run:
        for t in tasks:
            for h in harnesses:
                print(json.dumps({
                    "dry_run": True,
                    "wave": args.wave,
                    "harness": h,
                    "task": t["id"],
                    "split": t["split"],
                    "provider_scope": t["provider_scope"],
                    "mode": t["mode"],
                }))
        return 0

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    raw_dir = Path(args.raw_dir)
    raw_dir.mkdir(parents=True, exist_ok=True)

    any_failed = False
    for task in tasks:
        for harness in harnesses:
            work = create_fixture_repo(task)
            before = snapshot_running_machines()
            try:
                code, raw, wall_ms = run_harness(
                    harness=harness,
                    work=work,
                    prompt=task["prompt"],
                    timeout_s=int(task.get("timeout_s", 180)),
                    max_turns=int(task.get("max_turns", 10)),
                    claude_config_dir=args.claude_config_dir,
                    opencode_model=args.opencode_model,
                    codex_model=args.codex_model,
                )
                raw_file = raw_dir / f"{args.wave}__{task['id']}__{harness}.log"
                raw_file.write_text(raw)

                if harness == "claude":
                    parsed = parse_claude_stream(raw)
                elif harness == "codex":
                    parsed = parse_codex_stream(raw)
                elif harness == "opencode":
                    parsed = parse_opencode_stream(raw, args.opencode_model)
                else:
                    parsed = parse_pi_like_stream(raw, harness)

                after = snapshot_running_machines()
                grade = grade_run(task, parsed, work, before, after, code, raw=raw)
                if grade["leaked_sandboxes"] > 0:
                    reap_leaked_machines(set(grade.get("leaked_targets", [])))

                row = {
                    "schema": "sw.awareness-eval.v1",
                    "wave": args.wave,
                    "harness": harness,
                    "model": parsed["model"],
                    "provider": task["provider_scope"],
                    "task": task["id"],
                    "split": task["split"],
                    "mode": task["mode"],
                    "exit_code": code,
                    "wall_ms": wall_ms,
                    "tokens_used": parsed["tokens_used"],
                    "turns": parsed["turns"],
                    "tool_call_count": parsed["tool_call_count"],
                    "turn1_discovered": parsed["turn1_discovered"],
                    "discovered": parsed["discovered"],
                    "mcp_connected": parsed["mcp_connected"],
                    "tool_error_count": parsed["tool_error_count"],
                    "legacy_forge_mentions": grade["legacy_forge_mentions"],
                    "silent_payg_attempts": grade["silent_payg_attempts"],
                    "leaked_sandboxes": grade["leaked_sandboxes"],
                    "passed": grade["passed"],
                    "status": grade["status"],
                    "cost_usd": parsed["cost_usd"],
                    "notes": grade["notes"],
                    "raw_log": str(raw_file),
                }
                with out_path.open("a") as f:
                    f.write(json.dumps(row) + "\n")
                print(
                    f"[{args.wave}] {task['id']:30s} {harness:9s} status={row['status']:16s} "
                    f"t1={str(row['turn1_discovered']):5s} tok={row['tokens_used']:7d} "
                    f"calls={row['tool_call_count']:2d} errs={row['tool_error_count']:2d} "
                    f"leaks={row['leaked_sandboxes']} ms={row['wall_ms']} ({row['notes']})",
                    flush=True,
                )
                if not row["passed"] and row["status"] != "auth_unavailable":
                    any_failed = True
            finally:
                shutil.rmtree(work, ignore_errors=True)

    return 1 if any_failed else 0


if __name__ == "__main__":
    sys.exit(main())
