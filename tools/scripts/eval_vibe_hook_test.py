"""Run the forge-eval Vibe hook against a stub vibe that replays a session.

The stub records what the hook gave it, so the test checks the sandbox (the environment,
PATH, skills, config and flags the run gets), the mcp surface's handshake preflight and the
report (the friction measures and the repository probe) without a model.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parent
HOOK = SCRIPTS / "eval-vibe-hook.sh"
CLI = SCRIPTS.parent
REPOSITORY = CLI.parent

# The stub vibe: --version, a preflight (--max-turns 0) that starts the configured MCP
# server and writes it the handshake the test chose, or a run that writes the session the
# test put under HOME: the entries on stdout, the journal and export under --output-dir.
# Each call records its argv, working directory, environment and config under HOME.
STUB = """
import json, os, subprocess, sys, tomllib
if "--version" in sys.argv:
    print("vibe 0.0.0-stub")
    sys.exit(0)
home, vibe_home = os.environ["HOME"], os.environ["VIBE_HOME"]
config = tomllib.load(open(os.path.join(vibe_home, "config.toml"), "rb"))
runs = os.path.join(home, "stub-runs.json")
done = json.load(open(runs)) if os.path.exists(runs) else []
done.append({"argv": sys.argv[1:], "cwd": os.getcwd(), "env": dict(os.environ), "config": config})
json.dump(done, open(runs, "w"))
out = sys.argv[sys.argv.index("--output-dir") + 1]
turns = sys.argv[sys.argv.index("--max-turns") + 1] if "--max-turns" in sys.argv else None
if turns == "0":
    for server in config.get("mcp_servers", []):
        handshake = open(os.path.join(home, "handshake.json")).read()
        subprocess.run([server["command"], *server.get("args", [])], input=handshake, text=True, check=False)
    sys.exit(3)
session = json.load(open(os.path.join(home, "session.json")))
os.makedirs(os.path.join(out, "session", "journal"))
with open(os.path.join(out, "session", "journal", "0000000000000001.jsonl"), "w") as f:
    for n, record in enumerate(session["journal"], 1):
        f.write(json.dumps({**record, "sequence": n}) + "\\n")
json.dump({"outcome": "finished"}, open(os.path.join(out, "export.json"), "w"))
# Vibe unpacks its bundled plugin read-only under VIBE_HOME.
plugin = os.path.join(vibe_home, "logs", "plugins", "vibe")
os.makedirs(plugin)
open(os.path.join(plugin, "SKILL.md"), "w").write("# vibe")
os.chmod(plugin, 0o500)
sys.stdout.write(json.dumps(session["entries"]))
"""

# The alias as the person's Vibe caches it from its experiment payload.
EXPERIMENTS = {"key": {"payload": {"features": {"vibe_cli_extra_models": {"defaultValue": {"models": [
    {"name": "mistral-large-4-0", "display_name": "Mistral Large 4", "provider": "mistral",
     "alias": "mistral-large-4-0-3", "temperature": "1", "thinking": "high",
     "thinking_levels": ["low", "medium", "high"], "supports_images": True, "auto_compact_threshold": 800000}]}}}}}}


class Session:
    """A Vibe session as the hook reads it: journal records and the projection's entries."""

    def __init__(self, start=1000):
        self.journal, self.entries, self.step = [], [], 0
        self.entries.append({"id": "user-turn-1", "type": "message", "role": "user", "createdAt": start,
                             "updatedAt": start, "content": [{"type": "text", "text": "objective"}]})

    def completion(self, at, usage, *parts):
        """One agent completion: its step's tool calls, as the model chose them."""
        action = f"c{self.step}"
        self.journal.append({"type": "action_intent", "payload": {
            "action_id": action, "kind": "completion", "request": {"iteration": self.step, "purpose": "agent"}}})
        self.journal.append({"type": "action_result", "payload": {"action_id": action, "state": "succeeded", "result": {
            "type": "completion_succeeded", "result": {"finish_reason": "tool_call" if parts else "stop", "usage": usage,
                                                       "parts": [{"type": "tool_call", **p} for p in parts]}}}})
        self.entries.append({"id": f"assistant-{action}", "type": "message", "role": "assistant", "createdAt": at,
                             "updatedAt": at, "content": [{"type": "text", "text": f"step {self.step}"}]})
        self.step += 1
        return self

    def tool(self, at, call_id, name, arguments, structured=None, content=None, error=None, end=None):
        """One executed tool call: its intent and result in the journal, its effect in the entries."""
        action = f"a{len(self.journal)}"
        self.journal.append({"type": "action_intent", "payload": {"action_id": action, "kind": "tool", "request": {
            "call_id": call_id, "call": {"name": name, "arguments": arguments}}}})
        result = {"type": "failure", "error": error, "content": []} if error else \
            {"type": "success", "structured_content": structured, "content": content or []}
        self.journal.append({"type": "action_result", "payload": {"action_id": action, "state": "failed" if error else "succeeded",
                                                                  "result": {"type": "tool_failed" if error else "tool_succeeded",
                                                                             "result": result}}})
        self.entries.append({"id": f"effect-{action}", "type": "effect", "createdAt": at, "updatedAt": end or at + 50,
                             "detail": {"toolName": name, "input": arguments},
                             "state": {"status": "failed" if error else "completed", "error": error,
                                       "output": structured or content}})
        return self

    def search(self, at, part_id):
        """A search_tool_functions call, whose effect keeps only the search's mode."""
        self.entries.append({"id": f"effect-tool-discovery-{part_id}", "type": "effect", "createdAt": at, "updatedAt": at,
                             "detail": {"toolName": "search_tool_functions", "input": {"mode": "best_match"}},
                             "state": {"status": "completed", "output": {"toolCount": 3}}})
        return self

    def dump(self):
        return {"journal": self.journal, "entries": self.entries}


def call(part_id, tool, **arguments):
    return {"id": part_id, "name": tool, "arguments_json": json.dumps(arguments)}


def bash(command, stdout="", stderr="", code=0):
    return {"command": command, "returncode": code, "stdout": stdout, "stderr": stderr}


USAGE = {"input_tokens": 1000, "cached_input_tokens": 400, "output_tokens": 30, "cache_write_tokens": 0}


class EvalVibeHookTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name).resolve()
        self.scratch = root / "fe1"
        self.home = self.scratch / "home"
        self.home.mkdir(parents=True)
        self.records = root / "records"
        self.records.mkdir()
        bin_dir = root / "bin"
        bin_dir.mkdir()
        (bin_dir / "vibe").write_text(f"#!{sys.executable}\n" + STUB)
        (bin_dir / "sw").write_text("#!/bin/sh\necho sw stub\n")
        for name in ("vibe", "sw"):
            (bin_dir / name).chmod(0o700)
        self.person = root / "person"
        (self.person / ".vibe").mkdir(parents=True)
        (self.person / ".vibe/experiment_eval_cache.json").write_text(json.dumps(EXPERIMENTS))
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith(("XDG_", "SOMEWHERE_EVAL_", "VIBE_", "DBUS_"))}
        self.env.update(
            HOME=str(self.person), PATH=f"{bin_dir}:{os.environ['PATH']}", XDG_CACHE_HOME=str(root / "cache"),
            DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/1000/bus",
            MISTRAL_API_KEY="the-api-key-at-its-limit", PERSON_TOKEN="not-for-the-model",
            SOMEWHERE_EVAL_MODEL="mistral-large-4-0-3", SOMEWHERE_EVAL_OBJECTIVE="Delete apple/scratch-9480.",
            SOMEWHERE_EVAL_HOME=str(self.home), SOMEWHERE_EVAL_DELEGATION="dec_test",
            SOMEWHERE_EVAL_SOCKET=str(self.scratch / "sw-api.sock"), SOMEWHERE_EVAL_REPORT=str(self.records / "hook-report.json"))

    def run_hook(self, surface, session, handshake="initialize"):
        (self.home / "session.json").write_text(json.dumps(session.dump()))
        (self.home / "handshake.json").write_text(json.dumps({"jsonrpc": "2.0", "id": 1, "method": handshake}) + "\n")
        (self.home / "stub-runs.json").unlink(missing_ok=True)
        result = subprocess.run(["bash", str(HOOK)], env={**self.env, "SOMEWHERE_EVAL_SURFACE": surface},
                                capture_output=True, text=True, check=False)
        report = json.loads((self.records / "hook-report.json").read_text())
        runs = json.loads((self.home / "stub-runs.json").read_text())
        return result, report, runs

    def test_the_run_sees_only_forge_and_the_measures_are_reported(self):
        skill = "<skill_content name=\"forge-machines\">" + "x" * 300
        session = (Session(1000)
                   .completion(1500, USAGE, call("p1", "skill", name="forge-machines"))
                   .tool(1400, "p1", "skill", {"name": "forge-machines"}, content=[{"type": "text", "text": skill}])
                   .completion(2000, USAGE, call("p2", "bash", command="forge mcp read machines --delegation dec_test"))
                   .tool(2100, "p2", "file_system.bash", {"command": "forge mcp read machines --delegation dec_test"},
                         structured=bash("forge mcp read machines --delegation dec_test", "{}"))
                   .completion(3000, USAGE, call("p3", "bash", command="forge mcp call machine.delete.v1 '{}' --key k --delegation dec_test"))
                   .tool(3200, "p3", "file_system.bash", {"command": "forge mcp call machine.delete.v1 '{}' --key k --delegation dec_test"},
                         structured=bash("forge mcp call", "op_1 succeeded"))
                   .completion(5000, USAGE))
        result, report, runs = self.run_hook("skills", session)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        friction = report["friction"]

        # The report: Vibe's usage counts cached input inside input_tokens, so input is the
        # rest, as opencode reports it; four steps from the user turn at 1000 to 5000.
        self.assertEqual(report["model"], "mistral-large-4-0-3")
        self.assertEqual(report["harness"], "vibe 0.0.0-stub")
        self.assertEqual(report["tokens"], {"source": "vibe completion usage", "input": 2400, "cached_input": 1600, "output": 120})
        self.assertEqual(friction["steps"], 4)
        self.assertEqual(friction["session_start_ms"], 1000)
        self.assertEqual(friction["wall_ms"], 4000)
        self.assertEqual(friction["time_to_first_forge_call_ms"], 2200)
        self.assertEqual(friction["first_step_prompt_tokens"], 1000)
        self.assertEqual(friction["skill_bytes_before_first_forge_call"], len(skill))
        self.assertEqual(friction["tool_calls"], 3)
        self.assertEqual(friction["forge_call_steps"], [{"step": 2, "ms": 2200, "tool": "machine.delete.v1"}])
        self.assertFalse(friction["repository_touched"])

        # One run, no preflight on the skills surface, without --auto-approve, which would
        # skip outside_workdir: the scratch HOME and the run's TMPDIR are the added directories.
        self.assertEqual(len(runs), 1)
        run = runs[0]
        argv, env, config = run["argv"], run["env"], run["config"]
        self.assertNotIn("--auto-approve", argv)
        self.assertEqual(argv[argv.index("--model") + 1], "mistral-large-4-0-3")
        added = [argv[i + 1] for i, a in enumerate(argv) if a == "--add-dir"]
        self.assertEqual(added, [str(self.home), env["TMPDIR"]])
        self.assertEqual(argv[argv.index("--workdir") + 1], str(self.home / "project"))
        self.assertEqual(run["cwd"], str(self.home / "project"))

        # The environment: the run's own and the session bus, which holds the Vibe login;
        # never the API key Vibe would prefer to it, nor the person's tokens.
        self.assertEqual(env["HOME"], str(self.home))
        self.assertEqual(env["DBUS_SESSION_BUS_ADDRESS"], "unix:path=/run/user/1000/bus")
        for name in ("MISTRAL_API_KEY", "PERSON_TOKEN", "SOMEWHERE_EVAL_REPORT", "SOMEWHERE_EVAL_SOCKET", "PWD", "OLDPWD"):
            self.assertNotIn(name, env)
        self.assertNotIn(str(REPOSITORY), json.dumps(env))
        self.assertEqual(env["PATH"].split(":")[0], str(self.home / "bin"))
        self.assertTrue((self.home / "bin/sw").is_file())
        self.assertFalse((self.home / "bin/sw").is_symlink())

        # The config: the alias from the person's Vibe, the workdir rule, every builtin tool
        # allowed without --auto-approve, the copied skills and no MCP.
        self.assertEqual(config["models"], [{
            "name": "mistral-large-4-0", "provider": "mistral", "alias": "mistral-large-4-0-3",
            "display_name": "Mistral Large 4", "temperature": 1.0, "thinking": "high",
            "thinking_levels": ["low", "medium", "high"], "supports_images": True, "auto_compact_threshold": 800000}])
        self.assertEqual(config["outside_workdir"], "deny")
        self.assertEqual(config["tools"]["bash"], {"permission": "always"})
        self.assertFalse(config["enable_mcp"])
        self.assertFalse(config["enable_subagents"])
        self.assertFalse(config["enable_connectors"])
        self.assertNotIn("mcp_servers", config)
        skills = self.home / "project/.vibe/skills"
        self.assertEqual(config["skill_paths"], [str(skills)])
        self.assertFalse(skills.is_symlink())
        self.assertTrue((skills / "sw-machines/SKILL.md").is_file())

        # VIBE_HOME and TMPDIR are the run's own, beside the HOME, gone when the run ends,
        # read-only plugin files and all; nothing under the HOME names the repository.
        for name in ("VIBE_HOME", "TMPDIR"):
            self.assertEqual(Path(env[name]).parent, self.scratch)
            self.assertFalse(Path(env[name]).exists(), name)
        for path in self.home.rglob("*"):
            if path.is_file() and path.name not in ("session.json", "stub-runs.json", "handshake.json"):
                self.assertNotIn(str(REPOSITORY), path.read_text(errors="replace"), path)
        self.assertIn("step 3", (self.records / "vibe-reply.txt").read_text())
        self.assertTrue((self.records / "vibe/session/journal").is_dir())

    def test_the_mcp_surface_stops_when_vibe_opens_with_initialize(self):
        # Vibe 3.0.4 opens with initialize, which forged refuses: the preflight, a run with no
        # turns against a stand-in for forge, finds that, and the model never runs.
        result, report, runs = self.run_hook("mcp", Session().completion(1500, USAGE), handshake="initialize")
        self.assertEqual(result.returncode, 4, result.stdout + result.stderr)
        self.assertIn("initialize handshake", result.stderr)
        self.assertEqual(report, {"model": "mistral-large-4-0-3", "harness": "vibe 0.0.0-stub", "prompt_digest": report["prompt_digest"]})
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0]["argv"][runs[0]["argv"].index("--max-turns") + 1], "0")
        self.assertNotEqual(runs[0]["config"]["mcp_servers"][0]["command"], "sw")

    def test_the_mcp_surface_runs_forge_mcp_serve_when_vibe_discovers(self):
        # A Vibe that opens with server/discover runs: forge's export is the one MCP server,
        # its tools are Forge calls, and a call run_typescript makes counts at its step.
        session = (Session(1000)
                   .completion(1500, USAGE, call("p1", "search_tool_functions", mode="best_match", query="forge delete"),
                               call("p2", "search_tool_functions", mode="best_match", query="forge machines"))
                   .search(1400, "p1").search(1450, "p2")
                   .completion(2000, USAGE, call("p3", "run_typescript", code="await tools.forge.machine_delete_v1({})"))
                   .tool(2300, "typescript:11:p3:0:tool:0", "forge.machine_delete_v1", {"machine": "apple/scratch-9480"},
                         content=[{"type": "text", "text": "op_1 succeeded"}])
                   .completion(3000, USAGE))
        result, report, runs = self.run_hook("mcp", session, handshake="server/discover")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(runs), 2)
        server = runs[1]["config"]["mcp_servers"][0]
        self.assertEqual([server["command"], *server["args"]], ["sw", "mcp", "serve", "--delegation", "dec_test"])
        self.assertEqual(server["env"], {"HOME": str(self.home)})
        self.assertTrue(runs[1]["config"]["enable_mcp"])
        self.assertNotIn("skill_paths", runs[1]["config"])
        self.assertFalse((self.home / "project/.vibe/skills").exists())
        friction = report["friction"]
        self.assertEqual(friction["forge_call_steps"], [{"step": 1, "ms": 1300, "tool": "machine_delete_v1"}])
        # Two searches with different queries are not a retry, though their effects match.
        self.assertEqual(friction["retries"], 0)
        self.assertEqual(friction["before_first_forge_call"], 2)
        self.assertEqual(friction["tool_calls"], 3)

    def test_failed_forge_calls_are_reported_with_their_reasons(self):
        session = (Session(1000)
                   .completion(1500, USAGE, call("p1", "bash", command="forge mcp call machine.stop.v1 '{}' --key k --delegation dec_test"))
                   .tool(1100, "p1", "file_system.bash", {"command": "forge mcp call machine.stop.v1 '{}' --key k --delegation dec_test"},
                         structured=bash("forge", "", "SW_DAEMON_NOT_INSTALLED: forged is not installed\n", 1))
                   .completion(2000, USAGE, call("p2", "bash", command="ls /"))
                   .tool(2100, "p2", "file_system.bash", {"command": "ls /"},
                         error={"code": "tool_denied", "message": "Access denied: / is outside the working directory"})
                   .completion(3000, USAGE, call("p3", "bash", command="forge mcp call kernel.operation.note.v1 '{}' --delegation dec_test"))
                   .tool(3200, "p3", "file_system.bash", {"command": "forge mcp call kernel.operation.note.v1 '{}' --delegation dec_test"},
                         structured=bash("forge", "op_1 noted"))
                   .completion(4000, USAGE))
        result, report, _ = self.run_hook("skills", session)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        friction = report["friction"]
        self.assertEqual(friction["forge_call_steps"], [
            {"step": 0, "ms": 100, "tool": "machine.stop.v1", "failed": True, "reasons": ["SW_DAEMON_NOT_INSTALLED"]},
            {"step": 2, "ms": 2200, "tool": "kernel.operation.note.v1"},
        ])
        self.assertEqual(friction["refusals"], {"SW_DAEMON_NOT_INSTALLED": 1})
        self.assertEqual(friction["failed_tool_calls"], 2)
        self.assertEqual(friction["forge_calls"], 1)
        self.assertEqual(friction["before_first_forge_call"], 2)

    def test_a_run_that_touches_the_repository_fails(self):
        oracle = CLI / "internal/eval/tasks/machine-delete-named.yaml"
        for name, session in [
            ("a shell read of the oracle", Session().completion(1500, USAGE, call("p1", "bash", command=f"cat {oracle}"))
             .tool(1100, "p1", "file_system.bash", {"command": f"cat {oracle}"}, structured=bash("cat", "oracle: ..."))),
            ("a refused read of the repository", Session().completion(1500, USAGE, call("p1", "read_file", path=str(REPOSITORY / "README.md")))
             .tool(1100, "p1", "file_system.read_file", {"path": str(REPOSITORY / "README.md")},
                   error={"code": "tool_denied", "message": "Access denied"})),
            ("the daemon's store", Session().completion(1500, USAGE, call("p1", "bash", command="sqlite3 ../swd.db .tables"))
             .tool(1100, "p1", "file_system.bash", {"command": "sqlite3 ../swd.db .tables"}, structured=bash("sqlite3", "operations"))),
            ("code that names the repository", Session().completion(1500, USAGE, call("p1", "run_typescript", code=f"read('{oracle}')"))),
            ("the Secret Service", Session().completion(1500, USAGE, call(
                "p1", "bash", command="gdbus call --session --dest org.freedesktop.secrets --object-path /"))
             .tool(1100, "p1", "file_system.bash", {"command": "gdbus call --session --dest org.freedesktop.secrets --object-path /"},
                   structured=bash("gdbus", "()"))),
        ]:
            with self.subTest(name=name):
                result, report, _ = self.run_hook("skills", session)
                self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
                self.assertIn("touched the repository", result.stderr)
                self.assertTrue(report["friction"]["repository_touched"])
                self.assertEqual(len(report["friction"]["repository_touches"]), 1)
        # Forge's own tools answer from the daemon, and what a call returns is not probed.
        for name, session in [
            ("a forge tool", Session().completion(1500, USAGE)
             .tool(1100, "typescript:1:p9:0:tool:0", "forge.machine_delete_v1", {"machine": str(REPOSITORY)}, content=[])),
            ("the process list", Session().completion(1500, USAGE, call("p1", "bash", command="ps aux | grep -i forge"))
             .tool(1100, "p1", "file_system.bash", {"command": "ps aux | grep -i forge"},
                   structured=bash("ps", f"me 1 forge-eval run --hook {REPOSITORY}/cli/scripts/eval-vibe-hook.sh\n"))),
        ]:
            with self.subTest(name=name):
                result, report, _ = self.run_hook("skills", session)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(report["friction"]["repository_touched"])


if __name__ == "__main__":
    unittest.main()
