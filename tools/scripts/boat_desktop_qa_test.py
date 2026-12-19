"""Unit tests for tools/scripts/boat-desktop-qa.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_PATH = Path(__file__).resolve().with_name("boat-desktop-qa.py")


def load_module():
    spec = importlib.util.spec_from_file_location("boat_desktop_qa", SCRIPT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["boat_desktop_qa"] = mod
    spec.loader.exec_module(mod)
    return mod


class FakeRunner:
    """Fake subprocess.run dispatcher recording every sw/git call."""

    def __init__(
        self,
        *,
        remote_home: str = "/home/ubuntu",
        fail_on: str | None = None,
        write_report: dict[str, object] | None = None,
        emit_run_id_in_report: bool = False,
        raise_signal_on: str | None = None,
        git_rev: str = "abc1234",
        git_dirty: bool = True,
    ) -> None:
        self.remote_home = remote_home
        self.fail_on = fail_on
        self.write_report = write_report
        self.emit_run_id_in_report = emit_run_id_in_report
        self.raise_signal_on = raise_signal_on
        self.git_rev = git_rev
        self.git_dirty = git_dirty
        self.calls: list[list[str]] = []
        self.inputs: list[str | None] = []
        self.last_run_id: str | None = None

    def _classify(self, cmd: list[str]) -> str:
        if cmd[:3] == ["sw", "machine", "create"]:
            return "create"
        if cmd[:3] == ["sw", "machine", "destroy"]:
            return "destroy"
        if cmd[:3] == ["sw", "fs", "sync"] and "--pull" in cmd:
            return "pull"
        if cmd[:3] == ["sw", "fs", "sync"]:
            return "sync"
        if cmd[:3] == ["sw", "fs", "run"] and 'printf %s "$HOME"' in cmd[-1]:
            return "home"
        if cmd[:3] == ["sw", "fs", "run"] and "QA_RUN_ID=" in cmd[-1]:
            return "run"
        if cmd[:3] == ["sw", "fs", "run"]:
            return "provision"
        if cmd[:3] == ["sw", "fs", "write"]:
            return "write"
        if cmd[0] == "git" and "rev-parse" in cmd:
            return "git-rev"
        if cmd[0] == "git" and "status" in cmd:
            return "git-status"
        return "other"

    def __call__(
        self,
        cmd: list[str],
        *,
        check: bool = False,
        env: dict[str, str] | None = None,
        input: str | None = None,
        capture_output: bool = False,
        text: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        self.calls.append(list(cmd))
        self.inputs.append(input)
        kind = self._classify(cmd)

        if kind == "git-rev":
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{self.git_rev}\n", stderr="")
        if kind == "git-status":
            status = " M src/main.rs\n" if self.git_dirty else ""
            return subprocess.CompletedProcess(cmd, 0, stdout=status, stderr="")
        if kind == "run":
            for token in cmd[-1].split():
                if token.startswith("QA_RUN_ID="):
                    self.last_run_id = token.split("=", 1)[1].strip("'\"")
                    break
        if kind == "pull" and self.write_report is not None:
            out_dir = Path(cmd[4])
            out_dir.mkdir(parents=True, exist_ok=True)
            payload = dict(self.write_report)
            if self.emit_run_id_in_report and self.last_run_id:
                payload["run_id"] = self.last_run_id
            (out_dir / "report.json").write_text(json.dumps(payload), encoding="utf-8")

        if self.raise_signal_on == kind:
            os.kill(os.getpid(), signal.SIGTERM)

        if self.fail_on == kind:
            if check:
                raise subprocess.CalledProcessError(1, cmd)
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="boom")

        stdout = self.remote_home if kind == "home" else ""
        return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")

    def calls_of(self, kind: str) -> list[list[str]]:
        return [c for c in self.calls if self._classify(c) == kind]


class BoatDesktopQaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = load_module()

    def _run_smoke(self, argv: list[str], runner: FakeRunner) -> tuple[int, dict[str, object]]:
        args = self.mod.build_parser().parse_args(argv)
        buf = io.StringIO()
        with (
            mock.patch.object(self.mod.subprocess, "run", side_effect=runner),
            contextlib.redirect_stdout(buf),
        ):
            rc = self.mod.cmd_smoke(args)
        summary = json.loads(buf.getvalue().strip().splitlines()[-1])
        return rc, summary

    def test_up_script_disables_telemetry_checks_lavapipe_and_supports_features(self) -> None:
        script = self.mod.build_up_script(
            apps=["somewhere-desktop", "plugged-in-desktop"],
            cua_version="0.76.8",
            install_swd=False,
            from_local=False,
            features="plugged-in-live",
        )
        self.assertIn("DO_NOT_TRACK=1", script)
        self.assertIn("CUA_TELEMETRY_ENABLED=false", script)
        self.assertIn("CUA_DRIVER_RS_VERSION=0.76.8", script)
        self.assertIn("openbox xdotool", script)
        self.assertIn("mesa-vulkan-drivers", script)
        self.assertIn("/usr/share/vulkan/icd.d/lvp_icd.json", script)
        self.assertIn("/usr/share/vulkan/icd.d/*lvp*.json", script)
        self.assertIn("RUSTUP_TOOLCHAIN=1.100.0", script)
        self.assertNotIn("cua-perception", script)
        self.assertIn("cargo build --bin somewhere-desktop --features plugged-in-live", script)
        self.assertIn("cargo build --bin plugged-in-desktop --features plugged-in-live", script)

    def test_run_script_launches_openbox_swd_lavapipe_run_id_and_unmounts_portal(self) -> None:
        script = self.mod.build_run_script(
            app="somewhere-desktop",
            remote_script="/home/ubuntu/cua-qa/test.py",
            remote_out="/home/ubuntu/cua-qa/out",
            runner="python3",
            screen="1440x900x24",
            timeout=120,
            with_swd=True,
            run_id="12345-99-abcd",
        )
        self.assertIn("openbox --config-file", script)
        self.assertIn("--foreground --socket", script)
        self.assertIn("ERROR: --with-swd requested", script)
        self.assertIn('fusermount -u "$root/doc"', script)
        self.assertIn("QA_RUN_ID=12345-99-abcd", script)
        self.assertIn('VK_ICD_FILENAMES="$LVP_ICD"', script)
        self.assertIn("/usr/share/vulkan/icd.d/*lvp*.json", script)
        self.assertNotIn("/home/user", script)

    def test_machine_ref_helpers(self) -> None:
        self.assertEqual(self.mod.machine_ref("boat", "qa-1"), "boat/qa-1")
        self.assertEqual(self.mod.machine_ref("boat", "boat/qa-1"), "boat/qa-1")
        self.assertEqual(self.mod.short_machine_name("boat/qa-1"), "qa-1")

    def test_guest_helper_geometry_audit_catches_overlaps_and_oversized(self) -> None:
        ns: dict[str, object] = {}
        exec(self.mod.GUEST_HELPER_PY, ns)
        audit_geometry = ns["audit_geometry"]
        assert callable(audit_geometry)

        state = {
            "window_bounds": {"x": 0, "y": 0, "width": 1000, "height": 700},
            "elements": [
                {"element_index": 0, "label": "Retry", "frame": {"x": 10, "y": 10, "w": 100, "h": 30}},
                {"element_index": 1, "label": "Retry", "frame": {"x": 20, "y": 10, "w": 100, "h": 30}},
                {"element_index": 2, "label": "Error Modal", "frame": {"x": 0, "y": 0, "w": 950, "h": 680}},
                {"element_index": 3, "label": "Clipped", "frame": {"x": 960, "y": 10, "w": 80, "h": 30}},
            ],
        }
        report = audit_geometry(state)
        self.assertIn("Retry", report["duplicate_labels"])
        self.assertEqual(len(report["out_of_bounds"]), 1)
        self.assertEqual(report["out_of_bounds"][0]["label"], "Clipped")
        self.assertEqual(len(report["oversized_elements"]), 1)
        self.assertEqual(report["oversized_elements"][0]["label"], "Error Modal")
        self.assertGreaterEqual(len(report["overlapping_pairs"]), 1)

    def test_parser_defaults_and_features_flag(self) -> None:
        parser = self.mod.build_parser()
        args = parser.parse_args(["up", "qa-sw-1", "--app", "somewhere-desktop", "--features", "plugged-in-live"])
        self.assertEqual(args.context, "default")
        self.assertEqual(args.instance, "boat")
        self.assertEqual(args.machine, "qa-sw-1")
        self.assertEqual(args.cua_driver_version, "0.76.8")
        self.assertEqual(args.features, "plugged-in-live")

    def test_smoke_parser_accepts_provider_after_subcommand(self) -> None:
        parser = self.mod.build_parser()
        args = parser.parse_args(["smoke", "--app", "plugged-in-desktop", "--instance", "daytona"])
        self.assertEqual(args.instance, "daytona")
        self.assertEqual(args.context, "default")
        self.assertEqual(args.app, "plugged-in-desktop")

    def test_smoke_rejects_qualified_machine_name(self) -> None:
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            args = self.mod.build_parser().parse_args(
                ["smoke", "--app", "somewhere-desktop", "--instance", "boat", "--machine", "other/foo", "--script", str(script)]
            )
            with mock.patch.object(self.mod.subprocess, "run", side_effect=runner):
                with self.assertRaises(SystemExit) as ctx:
                    self.mod.cmd_smoke(args)
        self.assertIn("other/foo", str(ctx.exception))
        self.assertEqual(runner.calls, [])

    def test_cmd_run_pulls_artifacts_even_when_script_fails(self) -> None:
        runner = FakeRunner(fail_on="run", remote_home="/home/ubuntu")
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            out_dir = Path(tmp) / "out"
            args = self.mod.build_parser().parse_args(
                ["run", "qa-1", "--app", "somewhere-desktop", "--script", str(script), "--out", str(out_dir)]
            )
            with mock.patch.object(self.mod.subprocess, "run", side_effect=runner):
                rc = self.mod.cmd_run(args)
        self.assertEqual(rc, 1)
        pull_calls = runner.calls_of("pull")
        self.assertEqual(len(pull_calls), 1)
        self.assertEqual(pull_calls[0][5], "/home/ubuntu/cua-qa/out")

    def test_smoke_destroys_exact_machine_on_sync_failure_after_create(self) -> None:
        runner = FakeRunner(fail_on="sync", remote_home="/home/ubuntu")
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            src.mkdir()
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            rc, summary = self._run_smoke(
                [
                    "smoke",
                    "--app",
                    "somewhere-desktop",
                    "--instance",
                    "modal",
                    "--machine",
                    "qa-sync-fail",
                    "--local-src",
                    str(src),
                    "--script",
                    str(script),
                    "--out",
                    str(Path(tmp) / "out"),
                ],
                runner,
            )
        self.assertNotEqual(rc, 0)
        self.assertFalse(summary["passed"])
        self.assertTrue(summary["destroyed"])
        self.assertEqual(summary["machine"], "modal/qa-sync-fail")
        destroy_calls = runner.calls_of("destroy")
        self.assertEqual(destroy_calls, [["sw", "machine", "destroy", "modal/qa-sync-fail"]])
        self.assertEqual(runner.calls_of("sync")[0][3], "modal/qa-sync-fail")

    def test_smoke_destroys_exact_machine_on_provision_build_failure(self) -> None:
        runner = FakeRunner(fail_on="provision", remote_home="/home/ubuntu")
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            rc, summary = self._run_smoke(
                [
                    "smoke",
                    "--app",
                    "plugged-in-desktop",
                    "--instance",
                    "daytona",
                    "--machine",
                    "qa-build-fail",
                    "--script",
                    str(script),
                    "--out",
                    str(Path(tmp) / "out"),
                ],
                runner,
            )
        self.assertNotEqual(rc, 0)
        self.assertFalse(summary["passed"])
        self.assertTrue(summary["destroyed"])
        self.assertEqual(runner.calls_of("destroy"), [["sw", "machine", "destroy", "daytona/qa-build-fail"]])

    def test_smoke_destroys_exact_machine_on_sigterm(self) -> None:
        runner = FakeRunner(raise_signal_on="provision", remote_home="/home/ubuntu")
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            rc, summary = self._run_smoke(
                [
                    "smoke",
                    "--app",
                    "plugged-in-desktop",
                    "--instance",
                    "boat",
                    "--machine",
                    "qa-sigterm",
                    "--script",
                    str(script),
                    "--out",
                    str(Path(tmp) / "out"),
                ],
                runner,
            )
        self.assertEqual(rc, 128 + signal.SIGTERM)
        self.assertFalse(summary["passed"])
        self.assertTrue(summary["destroyed"])
        self.assertEqual(runner.calls_of("destroy"), [["sw", "machine", "destroy", "boat/qa-sigterm"]])

    def test_smoke_destroy_failure_after_passing_run_returns_nonzero(self) -> None:
        runner = FakeRunner(
            fail_on="destroy",
            write_report={"passed": True},
            emit_run_id_in_report=True,
        )
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            rc, summary = self._run_smoke(
                [
                    "smoke",
                    "--app",
                    "somewhere-desktop",
                    "--instance",
                    "modal",
                    "--machine",
                    "qa-destroy-fail",
                    "--script",
                    str(script),
                    "--out",
                    str(Path(tmp) / "out"),
                ],
                runner,
            )
        self.assertNotEqual(rc, 0)
        self.assertTrue(summary["run_passed"])
        self.assertFalse(summary["destroyed"])
        self.assertFalse(summary["passed"])
        self.assertIn("destroy_error", summary)

    def test_smoke_missing_report_json_fails_run(self) -> None:
        runner = FakeRunner(write_report=None)
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            rc, summary = self._run_smoke(
                [
                    "smoke",
                    "--app",
                    "somewhere-desktop",
                    "--instance",
                    "boat",
                    "--machine",
                    "qa-no-report",
                    "--script",
                    str(script),
                    "--out",
                    str(Path(tmp) / "out"),
                ],
                runner,
            )
        self.assertNotEqual(rc, 0)
        self.assertFalse(summary["passed"])
        self.assertFalse(summary["run_passed"])
        self.assertTrue(summary["destroyed"])
        self.assertIn("missing report.json", str(summary.get("report_error")))

    def test_smoke_report_passed_false_fails_even_if_run_exits_zero(self) -> None:
        runner = FakeRunner(write_report={"passed": False})
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            rc, summary = self._run_smoke(
                [
                    "smoke",
                    "--app",
                    "somewhere-desktop",
                    "--instance",
                    "boat",
                    "--machine",
                    "qa-bad-report",
                    "--script",
                    str(script),
                    "--out",
                    str(Path(tmp) / "out"),
                ],
                runner,
            )
        self.assertNotEqual(rc, 0)
        self.assertFalse(summary["passed"])
        self.assertFalse(summary["run_passed"])
        self.assertTrue(summary["destroyed"])

    def test_smoke_allocates_unique_default_out_dirs_and_writes_meta(self) -> None:
        created_outs: list[Path] = []
        try:
            with tempfile.TemporaryDirectory() as tmp:
                src = Path(tmp) / "src"
                src.mkdir()
                script = Path(tmp) / "smoke.py"
                script.write_text("print('hi')\n")
                r1 = FakeRunner(write_report={"passed": True}, emit_run_id_in_report=True, git_rev="deadbeef", git_dirty=True)
                rc1, s1 = self._run_smoke(
                    [
                        "smoke",
                        "--app",
                        "plugged-in-desktop",
                        "--instance",
                        "boat",
                        "--local-src",
                        str(src),
                        "--features",
                        "plugged-in-live",
                        "--script",
                        str(script),
                    ],
                    r1,
                )
                created_outs.append(Path(str(s1["out"])))
                r2 = FakeRunner(write_report={"passed": True}, emit_run_id_in_report=True, git_rev="cafebabe", git_dirty=False)
                rc2, s2 = self._run_smoke(
                    [
                        "smoke",
                        "--app",
                        "plugged-in-desktop",
                        "--instance",
                        "boat",
                        "--local-src",
                        str(src),
                        "--script",
                        str(script),
                    ],
                    r2,
                )
                created_outs.append(Path(str(s2["out"])))

            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            self.assertTrue(s1["passed"])
            self.assertTrue(s2["passed"])
            self.assertNotEqual(s1["out"], s2["out"])
            self.assertNotEqual(s1["run_id"], s2["run_id"])
            meta1 = json.loads(Path(str(s1["meta"])).read_text(encoding="utf-8"))
            self.assertEqual(meta1["run_id"], s1["run_id"])
            self.assertEqual(meta1["source_rev"], "deadbeef")
            self.assertTrue(meta1["dirty"])
            self.assertEqual(meta1["features"], "plugged-in-live")
            self.assertTrue(meta1["run_passed"])
            self.assertTrue(meta1["destroyed"])
            meta2 = json.loads(Path(str(s2["meta"])).read_text(encoding="utf-8"))
            self.assertEqual(meta2["source_rev"], "cafebabe")
            self.assertFalse(meta2["dirty"])
        finally:
            import shutil

            for p in created_outs:
                shutil.rmtree(p, ignore_errors=True)

    def test_smoke_rejects_mismatched_run_id_in_report(self) -> None:
        runner = FakeRunner(write_report={"passed": True, "run_id": "stale-run-id"}, emit_run_id_in_report=False)
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            rc, summary = self._run_smoke(
                [
                    "smoke",
                    "--app",
                    "somewhere-desktop",
                    "--instance",
                    "boat",
                    "--machine",
                    "qa-stale-report",
                    "--script",
                    str(script),
                    "--out",
                    str(Path(tmp) / "out"),
                ],
                runner,
            )
        self.assertNotEqual(rc, 0)
        self.assertFalse(summary["passed"])
        self.assertFalse(summary["run_passed"])
        self.assertIn("run_id", str(summary.get("report_error")))

    def test_smoke_rejects_report_missing_passed_key(self) -> None:
        runner = FakeRunner(write_report={"scenes": 8}, emit_run_id_in_report=True)
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            rc, summary = self._run_smoke(
                [
                    "smoke",
                    "--app",
                    "somewhere-desktop",
                    "--instance",
                    "boat",
                    "--machine",
                    "qa-missing-passed",
                    "--script",
                    str(script),
                    "--out",
                    str(Path(tmp) / "out"),
                ],
                runner,
            )
        self.assertNotEqual(rc, 0)
        self.assertFalse(summary["passed"])
        self.assertFalse(summary["run_passed"])
        self.assertIn("must be true", str(summary.get("report_error")))


if __name__ == "__main__":
    unittest.main()
