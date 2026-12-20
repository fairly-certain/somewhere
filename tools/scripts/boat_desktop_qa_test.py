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
        self.assertIn("export AWS_EC2_METADATA_DISABLED=true", script)
        self.assertIn("mbx 2.4.0", script)
        self.assertIn("882ca1c8a2ffe9000ce98048bd4f38b08299a14b84130fb02b972e1b9abae1f5", script)
        self.assertIn("4bbe93b9b5692f461a262c4559d3b3a7458593b125e8f15521793983bb4849f6", script)
        self.assertIn('"$MBX_BIN" setup', script)
        self.assertIn('export PATH="${XDG_DATA_HOME:-$HOME/.local/share}/mbx/bin:$PATH"', script)
        self.assertIn('_mbx_remote_env="${XDG_CONFIG_HOME:-$HOME/.config}/mbx/remote.env"', script)
        self.assertIn('set +x; . "$_mbx_remote_env"; set -x', script)
        self.assertIn('if [ "${MBX_DISABLE:-0}" != "1" ]; then', script)
        # Ensure we invoke cargo through PATH (mbx shim) rather than hardcoding /usr/local/cargo/bin/cargo
        self.assertNotIn("/usr/local/cargo/bin/cargo build", script)
        proc = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_up_script_no_mbx_omits_install_and_remote_env(self) -> None:
        script = self.mod.build_up_script(
            apps=["somewhere-desktop"],
            cua_version="0.76.8",
            install_swd=False,
            from_local=False,
            use_mbx=False,
        )
        self.assertIn("export AWS_EC2_METADATA_DISABLED=true", script)
        self.assertNotIn("mr-boxington", script)
        self.assertNotIn("mbx setup", script)
        self.assertNotIn("mbx/remote.env", script)
        self.assertNotIn("mbx/bin", script)
        proc = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_up_script_per_app_namespace_defaults_and_override(self) -> None:
        script_default = self.mod.build_up_script(
            apps=["somewhere-desktop", "plugged-in-desktop"],
            cua_version="0.76.8",
            install_swd=False,
            from_local=False,
            use_mbx=True,
        )
        self.assertIn("export MBX_REMOTE_NAMESPACE=fairly-certain/somewhere-desktop", script_default)
        self.assertIn("export MBX_REMOTE_NAMESPACE=fairly-certain/plugged-in-desktop", script_default)
        # Each app runs in its own subshell so the first app's namespace cannot leak into the second.
        self.assertGreaterEqual(script_default.count("\n(\n"), 2)

        script_override = self.mod.build_up_script(
            apps=["somewhere-desktop", "plugged-in-desktop"],
            cua_version="0.76.8",
            install_swd=False,
            from_local=False,
            use_mbx=True,
            mbx_remote_namespace_override="custom/shared-ns",
        )
        self.assertEqual(script_override.count("export MBX_REMOTE_NAMESPACE=custom/shared-ns"), 2)
        self.assertNotIn("export MBX_REMOTE_NAMESPACE=fairly-certain/somewhere-desktop", script_override)
        self.assertNotIn("export MBX_REMOTE_NAMESPACE=fairly-certain/plugged-in-desktop", script_override)

    def test_provision_writes_remote_env_0600_via_stdin_without_leaking_secrets_in_argv(self) -> None:
        runner = FakeRunner(remote_home="/home/user")
        secret_key_id = "AKIA-TEST-KEY-ID-123"
        secret_access = "super-secret-access-value-456"
        secret_token = "session-tok-789"
        mbx_token = "mbx-tok-000"
        host_env = {
            "MBX_REMOTE_URL": "s3://mbx-bucket/cache",
            "MBX_REMOTE_S3_ENDPOINT": "https://acct.r2.cloudflarestorage.com",
            "AWS_ACCESS_KEY_ID": secret_key_id,
            "AWS_SECRET_ACCESS_KEY": secret_access,
            "AWS_SESSION_TOKEN": secret_token,
            "MBX_REMOTE_TOKEN": mbx_token,
        }
        with (
            mock.patch.dict(os.environ, host_env, clear=False),
            mock.patch.object(self.mod.subprocess, "run", side_effect=runner),
        ):
            args = self.mod.build_parser().parse_args(
                ["up", "qa-sw-mbx", "--app", "both", "--reuse"]
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = self.mod.cmd_up(args)
        self.assertEqual(rc, 0)
        out = buf.getvalue()

        # Find the remote.env write call
        remote_env_idx = None
        for idx, cmd in enumerate(runner.calls):
            if cmd[:3] == ["sw", "fs", "write"] and cmd[4] == "/home/user/.config/mbx/remote.env":
                remote_env_idx = idx
                break
        self.assertIsNotNone(remote_env_idx, f"expected remote.env write in {runner.calls}")
        assert remote_env_idx is not None
        write_cmd = runner.calls[remote_env_idx]
        self.assertIn("--mode", write_cmd)
        self.assertEqual(write_cmd[write_cmd.index("--mode") + 1], "0600")

        # Directory created with 0700 before writing remote.env
        mkdir_calls = [
            c
            for c in runner.calls[:remote_env_idx]
            if c[:3] == ["sw", "fs", "run"] and "chmod 700" in " ".join(c)
        ]
        self.assertEqual(len(mkdir_calls), 1)
        self.assertEqual(mkdir_calls[0][-1], "/home/user/.config/mbx")

        remote_env_text = runner.inputs[remote_env_idx]
        self.assertIsNotNone(remote_env_text)
        assert remote_env_text is not None
        self.assertIn("export AWS_EC2_METADATA_DISABLED='true'", remote_env_text)
        self.assertIn("export MBX_REMOTE_URL=s3://mbx-bucket/cache", remote_env_text)
        self.assertIn("export MBX_REMOTE_MODE=read-write", remote_env_text)
        self.assertIn("export MBX_REMOTE_S3_ENDPOINT=https://acct.r2.cloudflarestorage.com", remote_env_text)
        self.assertIn("export MBX_REMOTE_S3_REGION=auto", remote_env_text)
        # Namespace must NOT be baked into remote.env when unset so --app both uses per-app defaults
        self.assertNotIn("MBX_REMOTE_NAMESPACE", remote_env_text)
        self.assertIn(f"export AWS_ACCESS_KEY_ID={secret_key_id}", remote_env_text)
        self.assertIn(f"export AWS_SECRET_ACCESS_KEY={secret_access}", remote_env_text)
        self.assertIn(f"export AWS_SESSION_TOKEN={secret_token}", remote_env_text)
        self.assertIn(f"export MBX_REMOTE_TOKEN={mbx_token}", remote_env_text)

        # Ensure NONE of the secrets appear anywhere in subprocess argv or stdout
        all_argv = "\n".join(" ".join(c) for c in runner.calls)
        for secret in (secret_key_id, secret_access, secret_token, mbx_token):
            self.assertNotIn(secret, all_argv)
            self.assertNotIn(secret, out)

    def test_no_mbx_and_mbx_disable_skip_remote_env_write(self) -> None:
        host_env = {
            "MBX_REMOTE_URL": "s3://mbx-bucket/cache",
            "AWS_SECRET_ACCESS_KEY": "should-not-upload",
        }
        for argv, extra_env in (
            (["up", "qa-1", "--app", "somewhere-desktop", "--reuse", "--no-mbx"], {}),
            (["up", "qa-1", "--app", "somewhere-desktop", "--reuse"], {"MBX_DISABLE": "1"}),
        ):
            runner = FakeRunner(remote_home="/home/user")
            with (
                mock.patch.dict(os.environ, {**host_env, **extra_env}, clear=False),
                mock.patch.object(self.mod.subprocess, "run", side_effect=runner),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                args = self.mod.build_parser().parse_args(argv)
                rc = self.mod.cmd_up(args)
            self.assertEqual(rc, 0)
            remote_env_writes = [
                c for c in runner.calls if c[:3] == ["sw", "fs", "write"] and c[4].endswith("/remote.env")
            ]
            self.assertEqual(remote_env_writes, [])
            provision_calls = runner.calls_of("provision")
            self.assertEqual(len(provision_calls), 1)
            self.assertNotIn("mr-boxington", provision_calls[0][-1])

    def test_invalid_mbx_remote_flags_fail_fast_before_creating_machine(self) -> None:
        cases = [
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b", "--mbx-remote-mode", "admin"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b\nexport X=1"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b", "--mbx-remote-namespace", "a\x00b"],
        ]
        for argv in cases:
            runner = FakeRunner()
            with tempfile.TemporaryDirectory() as tmp:
                script = Path(tmp) / "smoke.py"
                script.write_text("print('hi')\n")
                args = self.mod.build_parser().parse_args([*argv, "--script", str(script)])
                with mock.patch.object(self.mod.subprocess, "run", side_effect=runner):
                    with self.assertRaises(SystemExit):
                        self.mod.cmd_smoke(args)
            self.assertEqual(runner.calls, [])

        # Also validate newline in secret env var during render
        with self.assertRaises(SystemExit):
            self.mod.render_mbx_remote_env(
                {"MBX_REMOTE_URL": "s3://b"},
                host_env={"AWS_SECRET_ACCESS_KEY": "bad\nsecret"},
            )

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
