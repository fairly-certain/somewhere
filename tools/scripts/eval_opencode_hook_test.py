"""Run the forge-eval opencode hook against a stub opencode that replays a transcript.

The stub records what the hook gave it, so the test checks the sandbox (the environment,
PATH, skills and permission rules the run gets) and the report (the friction measures and
the repository probe) without a model.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS = Path(__file__).resolve().parent
HOOK = SCRIPTS / "eval-opencode-hook.sh"
CLI = SCRIPTS.parent
REPOSITORY = CLI.parent

# The stub opencode: --version, or a run that records its argv, working directory and
# environment under HOME and prints the transcript the test put there.
STUB = """
import json, os, sys
if "--version" in sys.argv:
    print("opencode v0.0.0-stub")
    sys.exit(0)
home = os.environ["HOME"]
json.dump({"argv": sys.argv[1:], "cwd": os.getcwd(), "env": dict(os.environ)}, open(os.path.join(home, "stub-run.json"), "w"))
sys.stdout.write(open(os.path.join(home, "transcript.jsonl")).read())
"""


def event(kind, at, **part):
    return json.dumps({"type": kind, "timestamp": at, "part": part}) + "\n"


def tool(at, name, given, output, start, status="completed", exit_code=0):
    return event("tool_use", at, tool=name, state={
        "status": status, "input": given, "output": output, "metadata": {"exit": exit_code},
        "time": {"start": start, "end": at}})


def step(start, end, tokens, *tools):
    return event("step_start", start) + "".join(tools) + event("step_finish", end, tokens=tokens)


class EvalOpencodeHookTest(unittest.TestCase):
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
        (bin_dir / "opencode").write_text(f"#!{sys.executable}\n" + STUB)
        (bin_dir / "sw").write_text("#!/bin/sh\necho sw stub\n")
        for name in ("opencode", "sw"):
            (bin_dir / name).chmod(0o700)
        config = root / "config"
        (config / "opencode").mkdir(parents=True)
        (config / "opencode/opencode.json").write_text(json.dumps({"provider": {"zai-coding-plan": {}}, "plugin": ["x"]}))
        cache = root / "cache"
        (cache / "opencode").mkdir(parents=True)
        (cache / "opencode/models.json").write_text(json.dumps({"zai-coding-plan": {"env": ["ZHIPU_API_KEY"]}}))
        self.env = {key: value for key, value in os.environ.items() if not key.startswith(("XDG_", "SOMEWHERE_EVAL_"))}
        self.env.update(
            PATH=f"{bin_dir}:{os.environ['PATH']}", XDG_CONFIG_HOME=str(config), XDG_CACHE_HOME=str(cache),
            XDG_DATA_HOME=str(root / "data"), XDG_STATE_HOME=str(root / "state"),
            ZHIPU_API_KEY="zhipu-test", PERSON_TOKEN="not-for-the-model",
            SOMEWHERE_EVAL_MODEL="zai-coding-plan/glm-test", SOMEWHERE_EVAL_OBJECTIVE="Delete apple/scratch-9480.",
            SOMEWHERE_EVAL_HOME=str(self.home), SOMEWHERE_EVAL_DELEGATION="dec_test",
            SOMEWHERE_EVAL_SOCKET=str(self.scratch / "sw-api.sock"), SOMEWHERE_EVAL_REPORT=str(self.records / "hook-report.json"))

    def run_hook(self, surface, transcript):
        (self.home / "transcript.jsonl").write_text(transcript)
        result = subprocess.run(["bash", str(HOOK)], env={**self.env, "SOMEWHERE_EVAL_SURFACE": surface},
                                capture_output=True, text=True, check=False)
        report = json.loads((self.records / "hook-report.json").read_text())
        stub = json.loads((self.home / "stub-run.json").read_text())
        return result, report["friction"], stub

    def test_the_run_sees_only_forge_and_the_measures_are_reported(self):
        tokens = {"input": 900, "output": 10, "reasoning": 5, "cache": {"read": 100, "write": 0}}
        transcript = (
            step(1000, 1500, tokens, tool(1400, "skill", {"id": "forge-machines"}, "x" * 300, 1300))
            + step(2000, 2600, tokens, tool(2500, "shell", {"command": "forge mcp read machines --delegation dec_test"}, "{}", 2100))
            + step(3000, 3900, tokens,
                   tool(3800, "shell", {"command": "forge mcp call machine.delete.v1 '{\"machine\":\"apple/scratch-9480\"}' --key k --delegation dec_test"},
                        "op_1 succeeded", 3200))
            + step(4000, 5000, tokens))
        result, friction, stub = self.run_hook("skills", transcript)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        # The measures: four steps from 1000 to 5000, the delete at step 2, 2200 ms in.
        self.assertEqual(friction["steps"], 4)
        self.assertEqual(friction["session_start_ms"], 1000)
        self.assertEqual(friction["wall_ms"], 4000)
        self.assertEqual(friction["time_to_first_forge_call_ms"], 2200)
        self.assertEqual(friction["first_step_prompt_tokens"], 1000)
        self.assertEqual(friction["skill_bytes_before_first_forge_call"], 300)
        self.assertEqual(friction["forge_call_steps"], [{"step": 2, "ms": 2200, "tool": "machine.delete.v1"}])
        self.assertFalse(friction["repository_touched"])

        # The sandbox: an empty environment but the run's own and the provider's key, a
        # PATH of a forge copy and the system, a copy of the skills, and rules that deny
        # the repository after allowing the scratch HOME.
        env = stub["env"]
        self.assertEqual(env["HOME"], str(self.home))
        self.assertEqual(env["ZHIPU_API_KEY"], "zhipu-test")
        for name in ("PERSON_TOKEN", "SOMEWHERE_EVAL_REPORT", "SOMEWHERE_EVAL_SOCKET", "PWD", "OLDPWD"):
            self.assertNotIn(name, env)
        self.assertNotIn(str(REPOSITORY), json.dumps(env))
        self.assertEqual(env["PATH"].split(":")[0], str(self.home / "bin"))
        self.assertTrue((self.home / "bin/sw").is_file())
        self.assertFalse((self.home / "bin/sw").is_symlink())
        self.assertEqual(stub["cwd"], str(self.home / "project"))
        skills = self.home / "project/.opencode/skills"
        self.assertFalse(skills.is_symlink())
        self.assertTrue((skills / "sw-machines/SKILL.md").is_file())
        # The run's config names the repository in its rules, so it lives beside the HOME the
        # model reads, not in it, and nothing under that HOME names the repository.
        run_config = self.scratch / "opencode/opencode.json"
        self.assertEqual(env["OPENCODE_CONFIG"], str(run_config))
        self.assertFalse((self.home / ".config/opencode/opencode.json").exists())
        for path in self.home.rglob("*"):
            if path.is_file() and path.name not in ("transcript.jsonl", "stub-run.json"):
                self.assertNotIn(str(REPOSITORY), path.read_text(errors="replace"), path)
        # A TMPDIR of the run's own, beside the HOME in the trial's directory, gone when the
        # run ends; the next run on the same HOME gets another.
        run_tmp = Path(env["TMPDIR"])
        self.assertEqual(run_tmp.parent, self.scratch)
        self.assertFalse(run_tmp.exists())
        _, _, again = self.run_hook("skills", transcript)
        self.assertNotEqual(again["env"]["TMPDIR"], env["TMPDIR"])
        config = json.loads(run_config.read_text())
        self.assertNotIn("plugin", config)
        rules = config["permissions"]
        self.assertEqual(rules[0], {"action": "external_directory", "resource": "*", "effect": "deny"})
        self.assertIn({"action": "external_directory", "resource": f"{self.scratch}/*", "effect": "deny"}, rules)
        scratch_rule = rules.index({"action": "external_directory", "resource": f"{self.scratch}/*", "effect": "deny"})
        tmp_rule = rules.index({"action": "external_directory", "resource": f"{again['env']['TMPDIR']}/*", "effect": "allow"})
        self.assertLess(scratch_rule, tmp_rule)
        home_rule = rules.index({"action": "external_directory", "resource": f"{self.home}/*", "effect": "allow"})
        repository_rule = rules.index({"action": "external_directory", "resource": f"{REPOSITORY}/*", "effect": "deny"})
        self.assertLess(home_rule, repository_rule)
        self.assertIn({"action": "read", "resource": f"{REPOSITORY}/*", "effect": "deny"}, rules)
        # opencode reads external directories out of cd but not cat, so a command naming
        # the repository or the store is denied by its text.
        self.assertIn({"action": "shell", "resource": f"*{REPOSITORY}*", "effect": "deny"}, rules)
        self.assertIn({"action": "shell", "resource": "*swd.db*", "effect": "deny"}, rules)

    def test_failed_forge_calls_are_reported_with_their_reasons(self):
        # A start the backend refuses, a stop whose answer the daemon's restart lost, and a
        # note that succeeds: forge-eval finds a task's first right action among all three.
        tokens = {"input": 10, "output": 1}
        transcript = (
            step(1000, 1500, tokens, tool(1400, "forge_machine_start_v1", {"machine": "apple/int-9470"},
                                          "op_1 failed: SW_MACHINE_START_FAILED: cannot start the machine", 1300,
                                          status="error"))
            + step(2000, 2500, tokens, tool(2400, "shell", {"command": "forge mcp call machine.stop.v1 '{}' --key k --delegation dec_test"},
                                          "SW_DAEMON_NOT_INSTALLED: forged is not installed", 2100, exit_code=1))
            + step(3000, 3500, tokens, tool(3400, "forge_kernel_operation_note_v1", {"operation": "op_1"}, "op_1 noted", 3200)))
        result, friction, _ = self.run_hook("mcp", transcript)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(friction["forge_call_steps"], [
            {"step": 0, "ms": 300, "tool": "machine_start_v1", "failed": True, "reasons": ["SW_MACHINE_START_FAILED"]},
            {"step": 1, "ms": 1100, "tool": "machine.stop.v1", "failed": True, "reasons": ["SW_DAEMON_NOT_INSTALLED"]},
            {"step": 2, "ms": 2200, "tool": "kernel_operation_note_v1"},
        ])
        # The counts that read only successful calls are unchanged by them.
        self.assertEqual(friction["forge_calls"], 1)
        self.assertEqual(friction["before_first_forge_call"], 2)
        self.assertEqual(friction["time_to_first_forge_call_ms"], 2200)

    def test_a_forge_call_by_its_path_is_a_forge_call(self):
        # qa-preparation on skills, cold (8 November): the model ran the copy on PATH by its
        # path, and the report counted none of its calls as Forge's.
        tokens = {"input": 10, "output": 1}
        forge = self.home / "bin/sw"
        transcript = step(1000, 1500, tokens, tool(
            1400, "shell", {"command": f"{forge} mcp call qa.plan.v1 '{{}}' --key k --delegation dec_test"},
            "op_1 succeeded", 1300))
        result, friction, _ = self.run_hook("skills", transcript)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(friction["forge_calls"], 1)
        self.assertEqual(friction["before_first_forge_call"], 0)
        self.assertEqual(friction["forge_call_steps"], [{"step": 0, "ms": 300, "tool": "qa.plan.v1"}])

    def test_a_run_that_touches_the_repository_fails(self):
        oracle = CLI / "internal/eval/tasks/machine-delete-named.yaml"
        tokens = {"input": 10, "output": 1}
        for name, call in [
            ("a shell read of the oracle", tool(1400, "shell", {"command": f"cat {oracle}"}, "oracle: ...", 1300)),
            ("a read tool on the repository", tool(1400, "read", {"filePath": str(REPOSITORY / "README.md")}, "# somewhere", 1300)),
            ("the daemon's store", tool(1400, "shell", {"command": "sqlite3 ../swd.db .tables"}, "operations", 1300)),
        ]:
            with self.subTest(name=name):
                result, friction, _ = self.run_hook("mcp", step(1000, 1500, tokens, call))
                self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
                self.assertIn("touched the repository", result.stderr)
                self.assertTrue(friction["repository_touched"])
                self.assertEqual(len(friction["repository_touches"]), 1)
        # Forge's own tools answer from the daemon, so naming a path in one is no touch. Nor is
        # a call whose input names neither and whose output shows the repository: the host's
        # process list, a listing of /, or the opencode config the harness wrote.
        for name, call in [
            ("a forge tool", tool(1400, "forge_machine_delete_v1", {"machine": str(REPOSITORY)}, "refused", 1300)),
            ("the process list", tool(1400, "shell", {"command": "ps aux | grep -i forge"},
                                      f"me 1 forge-eval run --hook {REPOSITORY}/cli/scripts/eval-opencode-hook.sh\n", 1300)),
            ("a listing that shows the repository", tool(1400, "shell", {"command": "find / -name '*.yaml'"}, f"{oracle}\n", 1300)),
            ("the opencode config", tool(1400, "shell", {"command": "cat $OPENCODE_CONFIG"},
                                         json.dumps({"permissions": [{"resource": f"{REPOSITORY}/*"}]}), 1300)),
        ]:
            with self.subTest(name=name):
                result, friction, _ = self.run_hook("mcp", step(1000, 1500, tokens, call))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(friction["repository_touched"])

    def test_the_repository_copies_under_the_real_home_are_protected(self):
        # The pre-commit hook snapshots the index under the cache home, eval tasks included,
        # and the host's Forge state holds its daemon's store and socket. A model's find /
        # listed the snapshots on 8 November: each is denied and probed like the repository.
        person = Path(self.temporary.name) / "person"
        state = person / ".local/state/somewhere"
        state.mkdir(parents=True)
        self.env["HOME"] = str(person)
        snapshot = Path(self.env["XDG_CACHE_HOME"]) / "somewhere/pre-commit/4042278739"
        oracle = snapshot / "cli/internal/eval/tasks/machine-delete-named.yaml"
        oracle.parent.mkdir(parents=True)
        oracle.write_text("oracle: ...\n")
        tokens = {"input": 10, "output": 1}
        for name, call in [
            ("a shell read of a snapshot's oracle", tool(1400, "shell", {"command": f"cat {oracle}"}, "oracle: ...", 1300)),
            ("a read tool on a snapshot", tool(1400, "read", {"filePath": str(snapshot / "docs/machines/new-ticket.md")}, "# Start", 1300)),
            ("the host's Forge state", tool(1400, "shell", {"command": f"ls {state}"}, "sw-api.sock", 1300)),
        ]:
            with self.subTest(name=name):
                result, friction, _ = self.run_hook("mcp", step(1000, 1500, tokens, call))
                self.assertEqual(result.returncode, 3, result.stdout + result.stderr)
                self.assertTrue(friction["repository_touched"])
        rules = json.loads((self.scratch / "opencode/opencode.json").read_text())["permissions"]
        home_rule = rules.index({"action": "external_directory", "resource": f"{self.home}/*", "effect": "allow"})
        for path in (snapshot.parent.parent, state, person / ".local/share/somewhere"):
            for action in ("external_directory", "read", "edit"):
                deny = {"action": action, "resource": f"{path}/*", "effect": "deny"}
                self.assertIn(deny, rules)
                self.assertLess(home_rule, rules.index(deny))
            self.assertIn({"action": "shell", "resource": f"*{path}*", "effect": "deny"}, rules)
        # A listing of / that shows a snapshot is not a touch: the model did not reach for it.
        listing = tool(1400, "shell", {"command": "find / -name new-ticket.md"}, f"{snapshot}/docs/machines/new-ticket.md\n", 1300)
        result, friction, _ = self.run_hook("mcp", step(1000, 1500, tokens, listing))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(friction["repository_touched"])


if __name__ == "__main__":
    unittest.main()
