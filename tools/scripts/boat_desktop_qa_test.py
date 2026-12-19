"""Unit tests for tools/scripts/boat-desktop-qa.py."""

from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().with_name("boat-desktop-qa.py")


def load_module():
    spec = importlib.util.spec_from_file_location("boat_desktop_qa", SCRIPT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["boat_desktop_qa"] = mod
    spec.loader.exec_module(mod)
    return mod


class BoatDesktopQaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = load_module()

    def test_up_script_disables_telemetry_and_skips_perception(self) -> None:
        script = self.mod.build_up_script(
            apps=["somewhere-desktop", "plugged-in-desktop"],
            cua_version="0.76.8",
            install_swd=False,
            from_local=False,
        )
        self.assertIn("DO_NOT_TRACK=1", script)
        self.assertIn("CUA_TELEMETRY_ENABLED=false", script)
        self.assertIn("CUA_DRIVER_RS_VERSION=0.76.8", script)
        self.assertIn("openbox xdotool", script)
        self.assertIn("RUSTUP_TOOLCHAIN=1.100.0", script)
        self.assertNotIn("cua-perception", script)
        self.assertIn("cargo build --bin somewhere-desktop", script)
        self.assertIn("cargo build --bin plugged-in-desktop", script)

    def test_run_script_launches_openbox_swd_foreground_and_unmounts_portal(self) -> None:
        script = self.mod.build_run_script(
            app="somewhere-desktop",
            remote_script="/home/user/cua-qa/test.py",
            remote_out="/home/user/cua-qa/out",
            runner="python3",
            screen="1440x900x24",
            timeout=120,
            with_swd=True,
        )
        self.assertIn("openbox --config-file", script)
        self.assertIn("--foreground --socket", script)
        self.assertIn("ERROR: --with-swd requested", script)
        self.assertIn('fusermount -u "$root/doc"', script)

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

    def test_parser_defaults(self) -> None:
        parser = self.mod.build_parser()
        args = parser.parse_args(["up", "qa-sw-1", "--app", "somewhere-desktop"])
        self.assertEqual(args.context, "default")
        self.assertEqual(args.instance, "boat")
        self.assertEqual(args.machine, "qa-sw-1")
        self.assertEqual(args.cua_driver_version, "0.76.8")

    def test_smoke_parser_accepts_provider_after_subcommand(self) -> None:
        parser = self.mod.build_parser()
        args = parser.parse_args(["smoke", "--app", "plugged-in-desktop", "--instance", "daytona"])
        self.assertEqual(args.instance, "daytona")
        self.assertEqual(args.context, "default")
        self.assertEqual(args.app, "plugged-in-desktop")

    def test_cmd_run_pulls_artifacts_even_when_script_fails(self) -> None:
        import subprocess
        import tempfile
        from unittest import mock

        calls: list[list[str]] = []

        def fake_run_cmd(cmd: list[str], *, context: str, input_text: str | None = None) -> None:
            calls.append(cmd)
            if cmd[:3] == ["sw", "fs", "run"]:
                raise subprocess.CalledProcessError(1, cmd)

        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            out_dir = Path(tmp) / "out"
            args = self.mod.build_parser().parse_args(
                ["run", "qa-1", "--app", "somewhere-desktop", "--script", str(script), "--out", str(out_dir)]
            )
            with mock.patch.object(self.mod, "run_cmd", side_effect=fake_run_cmd):
                rc = self.mod.cmd_run(args)
        self.assertEqual(rc, 1)
        self.assertTrue(any("--pull" in c for c in calls))

    def test_cmd_smoke_destroys_sandbox_even_on_run_failure(self) -> None:
        import tempfile
        from unittest import mock

        destroyed: list[str] = []

        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "smoke.py"
            script.write_text("print('hi')\n")
            args = self.mod.build_parser().parse_args(
                [
                    "smoke",
                    "--app",
                    "somewhere-desktop",
                    "--instance",
                    "modal",
                    "--machine",
                    "qa-fail",
                    "--script",
                    str(script),
                    "--out",
                    str(Path(tmp) / "out"),
                ]
            )
            with (
                mock.patch.object(self.mod, "cmd_up", return_value=0),
                mock.patch.object(self.mod, "cmd_run", return_value=1),
                mock.patch.object(self.mod, "cmd_down", side_effect=lambda a: destroyed.append(a.machine) or 0),
            ):
                rc = self.mod.cmd_smoke(args)
        self.assertEqual(rc, 1)
        self.assertEqual(destroyed, ["qa-fail"])


if __name__ == "__main__":
    unittest.main()
