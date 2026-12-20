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
        self.assertIn("cargo build --locked --bin somewhere-desktop --features plugged-in-live", script)
        self.assertIn("cargo build --locked --bin plugged-in-desktop --features plugged-in-live", script)
        self.assertEqual(script.count("cargo build --locked --bin somewhere-desktop"), 2)
        self.assertEqual(script.count("cargo build --locked --bin plugged-in-desktop"), 2)
        self.assertIn("export AWS_EC2_METADATA_DISABLED=true", script)
        self.assertIn("mbx 2.4.0", script)
        self.assertIn("882ca1c8a2ffe9000ce98048bd4f38b08299a14b84130fb02b972e1b9abae1f5", script)
        self.assertIn("4bbe93b9b5692f461a262c4559d3b3a7458593b125e8f15521793983bb4849f6", script)
        self.assertIn('"$MBX_BIN" setup', script)
        self.assertIn('export PATH="${XDG_DATA_HOME:-$HOME/.local/share}/mbx/bin:$PATH"', script)
        self.assertIn('export PATH="/usr/local/cargo/bin:$HOME/.cargo/bin:$PATH"', script)
        self.assertLess(
            script.index('export PATH="/usr/local/cargo/bin:$HOME/.cargo/bin:$PATH"'),
            script.index("command -v cargo"),
        )
        self.assertLess(
            script.index('export PATH="/usr/local/cargo/bin:$HOME/.cargo/bin:$PATH"'),
            script.index('"$MBX_BIN" setup'),
        )
        self.assertIn('qa_remote_env="$HOME/.config/mbx/boat-qa-remote.env"', script)
        self.assertNotIn("XDG_CONFIG_HOME", script)
        self.assertIn('trap \'rm -f "$qa_remote_env"\' EXIT', script)
        self.assertNotIn("mbx/remote.env", script)
        self.assertIn('if [ "${MBX_DISABLE:-0}" != "1" ]; then', script)
        # Ensure we invoke cargo through PATH (mbx shim) rather than hardcoding /usr/local/cargo/bin/cargo
        self.assertNotIn("/usr/local/cargo/bin/cargo build", script)
        proc = subprocess.run(["bash", "-n"], input=script, text=True, capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

        script_with_env = self.mod.build_up_script(
            apps=["somewhere-desktop"],
            cua_version="0.76.8",
            install_swd=False,
            from_local=False,
            has_remote_env=True,
        )
        self.assertIn('trap \'rm -f "$qa_remote_env"\' EXIT', script_with_env)
        self.assertIn("unset MBX_REMOTE_URL", script_with_env)
        self.assertIn('set +x; . "$qa_remote_env"; set -x', script_with_env)
        self.assertLess(
            script_with_env.index("unset MBX_REMOTE_URL"),
            script_with_env.index('set +x; . "$qa_remote_env"; set -x'),
        )
        proc = subprocess.run(["bash", "-n"], input=script_with_env, text=True, capture_output=True)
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
        self.assertIn("export MBX_DISABLE=1", script)
        self.assertIn('trap \'rm -f "$qa_remote_env"\' EXIT', script)
        self.assertIn('rm -f "$qa_remote_env"', script)
        self.assertIn("unset MBX_REMOTE_URL", script)
        self.assertIn('export PATH="/usr/local/cargo/bin:$HOME/.cargo/bin:$PATH"', script)
        self.assertLess(
            script.index('export PATH="/usr/local/cargo/bin:$HOME/.cargo/bin:$PATH"'),
            script.index("command -v cargo"),
        )
        self.assertNotIn("mr-boxington", script)
        self.assertNotIn("mbx setup", script)
        self.assertNotIn('set +x; . "$qa_remote_env"; set -x', script)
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
        ambient_aws_key = "AMBIENT-AWS-KEY-SHOULD-NOT-LEAK"
        host_env = {
            "MBX_REMOTE_URL": "s3://mbx-bucket/cache",
            "MBX_REMOTE_S3_ENDPOINT": "https://acct.r2.cloudflarestorage.com",
            "MBX_REMOTE_S3_ACCESS_KEY_ID": secret_key_id,
            "MBX_REMOTE_S3_SECRET_ACCESS_KEY": secret_access,
            "MBX_REMOTE_S3_SESSION_TOKEN": secret_token,
            "AWS_ACCESS_KEY_ID": ambient_aws_key,
            "MBX_REMOTE_TOKEN": mbx_token,
        }
        with (
            mock.patch.dict(os.environ, host_env, clear=False),
            mock.patch.object(self.mod.subprocess, "run", side_effect=runner),
        ):
            args = self.mod.build_parser().parse_args(
                ["up", "qa-sw-mbx", "--app", "both", "--reuse", "--forward-cache-credentials"]
            )
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = self.mod.cmd_up(args)
        self.assertEqual(rc, 0)
        out = buf.getvalue()

        # Find the harness-managed boat-qa-remote.env write call (never user-managed remote.env)
        remote_env_idx = None
        for idx, cmd in enumerate(runner.calls):
            if cmd[:3] == ["sw", "fs", "write"] and cmd[4] == "/home/user/.config/mbx/boat-qa-remote.env":
                remote_env_idx = idx
                break
        self.assertIsNotNone(remote_env_idx, f"expected boat-qa-remote.env write in {runner.calls}")
        assert remote_env_idx is not None
        self.assertFalse(
            any(c[:3] == ["sw", "fs", "write"] and c[4].endswith("/remote.env") for c in runner.calls)
        )
        write_cmd = runner.calls[remote_env_idx]
        self.assertIn("--mode", write_cmd)
        self.assertEqual(write_cmd[write_cmd.index("--mode") + 1], "0600")
        self.assertIn("--stream", write_cmd)
        # Host-side cleanup removes the uploaded remote env file after setup_script finishes
        rm_calls = [
            c
            for c in runner.calls[remote_env_idx + 1 :]
            if c == ["sw", "fs", "run", "boat/qa-sw-mbx", "--", "rm", "-f", "/home/user/.config/mbx/boat-qa-remote.env"]
        ]
        self.assertEqual(len(rm_calls), 1)
        # Provision script pins the exact uploaded path (immune to custom XDG_CONFIG_HOME) and unsets inherited env
        provision_calls = [c for c in runner.calls_of("provision") if "set -euo pipefail" in c[-1]]
        self.assertEqual(len(provision_calls), 1)
        self.assertIn("qa_remote_env=/home/user/.config/mbx/boat-qa-remote.env", provision_calls[0][-1])
        self.assertNotIn("XDG_CONFIG_HOME", provision_calls[0][-1])
        self.assertIn("unset MBX_REMOTE_URL", provision_calls[0][-1])

        # Directory created with 0700 before writing boat-qa-remote.env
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
        self.assertIn("export MBX_REMOTE_MODE=read-only", remote_env_text)
        self.assertNotIn("MBX_REMOTE_TRUST_WRITES", remote_env_text)
        self.assertIn("export MBX_REMOTE_S3_ENDPOINT=https://acct.r2.cloudflarestorage.com", remote_env_text)
        self.assertIn("export MBX_REMOTE_S3_REGION=auto", remote_env_text)
        # Namespace must NOT be baked into boat-qa-remote.env when unset so --app both uses per-app defaults
        self.assertNotIn("MBX_REMOTE_NAMESPACE", remote_env_text)
        self.assertIn(f"export AWS_ACCESS_KEY_ID={secret_key_id}", remote_env_text)
        self.assertIn(f"export AWS_SECRET_ACCESS_KEY={secret_access}", remote_env_text)
        self.assertIn(f"export AWS_SESSION_TOKEN={secret_token}", remote_env_text)
        # Ambient AWS_ACCESS_KEY_ID and MBX_REMOTE_TOKEN must not leak
        self.assertNotIn(ambient_aws_key, remote_env_text)
        self.assertNotIn("MBX_REMOTE_TOKEN", remote_env_text)
        self.assertNotIn(mbx_token, remote_env_text)

        # Ensure NONE of the secrets appear anywhere in subprocess argv or stdout
        all_argv = "\n".join(" ".join(c) for c in runner.calls)
        for secret in (secret_key_id, secret_access, secret_token, mbx_token, ambient_aws_key):
            self.assertNotIn(secret, all_argv)
            self.assertNotIn(secret, out)

    def test_default_provision_never_forwards_ambient_aws_or_mbx_credentials(self) -> None:
        runner = FakeRunner(remote_home="/home/user")
        host_env = {
            "MBX_REMOTE_URL": "s3://mbx-bucket/cache",
            "MBX_REMOTE_S3_ENDPOINT": "https://acct.r2.cloudflarestorage.com",
            "MBX_REMOTE_S3_ACCESS_KEY_ID": "s3-key-should-not-leak",
            "MBX_REMOTE_S3_SECRET_ACCESS_KEY": "s3-secret-should-not-leak",
            "MBX_REMOTE_S3_SESSION_TOKEN": "s3-token-should-not-leak",
            "AWS_ACCESS_KEY_ID": "aws-key-should-not-leak",
            "AWS_SECRET_ACCESS_KEY": "aws-secret-should-not-leak",
            "AWS_SESSION_TOKEN": "aws-token-should-not-leak",
            "MBX_REMOTE_TOKEN": "mbx-token-should-not-leak",
        }
        with (
            mock.patch.dict(os.environ, host_env, clear=False),
            mock.patch.object(self.mod.subprocess, "run", side_effect=runner),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            args = self.mod.build_parser().parse_args(["up", "qa-sw-nocreds", "--app", "somewhere-desktop", "--reuse"])
            self.assertFalse(args.forward_cache_credentials)
            rc = self.mod.cmd_up(args)
        self.assertEqual(rc, 0)

        remote_env_idx = next(
            idx
            for idx, cmd in enumerate(runner.calls)
            if cmd[:3] == ["sw", "fs", "write"] and cmd[4] == "/home/user/.config/mbx/boat-qa-remote.env"
        )
        remote_env_text = runner.inputs[remote_env_idx]
        assert remote_env_text is not None
        self.assertIn("export MBX_REMOTE_URL=s3://mbx-bucket/cache", remote_env_text)
        for forbidden in (
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "MBX_REMOTE_TOKEN",
            "should-not-leak",
        ):
            self.assertNotIn(forbidden, remote_env_text)

    def test_consecutive_provision_reuse_cleans_up_withdrawn_config_and_no_mbx(self) -> None:
        runner = FakeRunner(remote_home="/home/user")
        with mock.patch.object(self.mod.subprocess, "run", side_effect=runner):
            # 1. Initial up with remote URL
            self.mod.provision_machine(
                ref="boat/qa-reuse",
                apps=["somewhere-desktop"],
                cua_version="0.76.8",
                install_swd=False,
                swd_bin=None,
                local_src=None,
                rust_toolchain="1.100.0",
                context="default",
                use_mbx=True,
                mbx_remote_config={"MBX_REMOTE_URL": "https://cache.example.com/mbx"},
            )
            # 2. Reuse with withdrawn remote URL
            self.mod.provision_machine(
                ref="boat/qa-reuse",
                apps=["somewhere-desktop"],
                cua_version="0.76.8",
                install_swd=False,
                swd_bin=None,
                local_src=None,
                rust_toolchain="1.100.0",
                context="default",
                use_mbx=True,
                mbx_remote_config={},
            )
            # 3. Reuse with --no-mbx
            self.mod.provision_machine(
                ref="boat/qa-reuse",
                apps=["somewhere-desktop"],
                cua_version="0.76.8",
                install_swd=False,
                swd_bin=None,
                local_src=None,
                rust_toolchain="1.100.0",
                context="default",
                use_mbx=False,
                mbx_remote_config={"MBX_REMOTE_URL": "https://cache.example.com/mbx"},
            )

        writes = [
            c for c in runner.calls if c[:3] == ["sw", "fs", "write"] and c[4].endswith("/boat-qa-remote.env")
        ]
        self.assertEqual(len(writes), 1)
        provisions = [c for c in runner.calls_of("provision") if "set -euo pipefail" in c[-1]]
        self.assertEqual(len(provisions), 3)
        first_script, second_script, third_script = (p[-1] for p in provisions)

        # First run sources boat-qa-remote.env and traps EXIT cleanup
        self.assertIn('trap \'rm -f "$qa_remote_env"\' EXIT', first_script)
        self.assertIn('set +x; . "$qa_remote_env"; set -x', first_script)
        self.assertNotIn("export MBX_DISABLE=1", first_script)

        # Second run (withdrawn URL) immediately deletes file and unsets stale vars
        self.assertIn('trap \'rm -f "$qa_remote_env"\' EXIT', second_script)
        self.assertIn('rm -f "$qa_remote_env"', second_script)
        self.assertIn("unset MBX_REMOTE_URL", second_script)
        self.assertNotIn('set +x; . "$qa_remote_env"; set -x', second_script)

        # Third run (--no-mbx) also disables mbx explicitly, deletes file, and unsets stale vars
        self.assertIn("export MBX_DISABLE=1", third_script)
        self.assertIn('rm -f "$qa_remote_env"', third_script)
        self.assertIn("unset MBX_REMOTE_URL", third_script)
        self.assertNotIn('set +x; . "$qa_remote_env"; set -x', third_script)

    def test_scheme_scoped_credentials_and_r2_region_defaults(self) -> None:
        # Default (forward_cache_credentials=False) NEVER forwards MBX_REMOTE_TOKEN, MBX_REMOTE_S3_*, or AWS_*
        default_https = self.mod.render_mbx_remote_env(
            {"MBX_REMOTE_URL": "https://cache.example.com/mbx"},
            host_env={"MBX_REMOTE_TOKEN": "http-tok", "AWS_ACCESS_KEY_ID": "aws-key"},
        )
        self.assertNotIn("MBX_REMOTE_TOKEN", default_https)
        self.assertNotIn("http-tok", default_https)
        self.assertNotIn("AWS_ACCESS_KEY_ID", default_https)

        default_s3 = self.mod.render_mbx_remote_env(
            {"MBX_REMOTE_URL": "s3://aws-bucket/prefix"},
            host_env={
                "MBX_REMOTE_S3_ACCESS_KEY_ID": "s3-key",
                "MBX_REMOTE_S3_SECRET_ACCESS_KEY": "s3-secret",
                "AWS_ACCESS_KEY_ID": "aws-key",
                "AWS_SECRET_ACCESS_KEY": "aws-secret",
            },
            forward_aws_env=True,
        )
        self.assertNotIn("AWS_ACCESS_KEY_ID", default_s3)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", default_s3)
        self.assertNotIn("s3-key", default_s3)
        self.assertNotIn("aws-key", default_s3)

        # https:// with forward_cache_credentials=True forwards MBX_REMOTE_TOKEN only (never AWS_* or MBX_REMOTE_S3_*)
        https_env = self.mod.render_mbx_remote_env(
            {"MBX_REMOTE_URL": "https://cache.example.com/mbx"},
            host_env={
                "AWS_ACCESS_KEY_ID": "aws-key",
                "AWS_SECRET_ACCESS_KEY": "aws-secret",
                "AWS_SESSION_TOKEN": "aws-session",
                "MBX_REMOTE_S3_ACCESS_KEY_ID": "s3-key",
                "MBX_REMOTE_S3_SECRET_ACCESS_KEY": "s3-secret",
                "MBX_REMOTE_TOKEN": "http-tok",
            },
            forward_cache_credentials=True,
            forward_aws_env=True,
        )
        self.assertIn("export MBX_REMOTE_MODE=read-only", https_env)
        self.assertIn("export MBX_REMOTE_TOKEN=http-tok", https_env)
        self.assertNotIn("AWS_ACCESS_KEY_ID", https_env)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", https_env)
        self.assertNotIn("AWS_SESSION_TOKEN", https_env)
        self.assertNotIn("aws-key", https_env)
        self.assertNotIn("s3-key", https_env)

        # s3:// with forward_cache_credentials=True and ambient AWS_* does NOT forward AWS_* unless forward_aws_env=True
        s3_no_forward = self.mod.render_mbx_remote_env(
            {"MBX_REMOTE_URL": "s3://aws-bucket/prefix"},
            host_env={
                "AWS_ACCESS_KEY_ID": "ambient-key",
                "AWS_SECRET_ACCESS_KEY": "ambient-secret",
                "MBX_REMOTE_TOKEN": "http-tok",
            },
            forward_cache_credentials=True,
            forward_aws_env=False,
        )
        self.assertNotIn("AWS_ACCESS_KEY_ID", s3_no_forward)
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", s3_no_forward)
        self.assertNotIn("MBX_REMOTE_TOKEN", s3_no_forward)
        self.assertNotIn("MBX_REMOTE_S3_REGION", s3_no_forward)

        # s3:// with forward_cache_credentials=True and forward_aws_env=True falls back to ambient AWS_* when MBX_REMOTE_S3_* unset
        s3_forward = self.mod.render_mbx_remote_env(
            {"MBX_REMOTE_URL": "s3://aws-bucket/prefix"},
            host_env={
                "AWS_ACCESS_KEY_ID": "ambient-key",
                "AWS_SECRET_ACCESS_KEY": "ambient-secret",
                "MBX_REMOTE_S3_ACCESS_KEY_ID": "explicit-key",
                "MBX_REMOTE_TOKEN": "http-tok",
            },
            forward_cache_credentials=True,
            forward_aws_env=True,
        )
        self.assertIn("export AWS_ACCESS_KEY_ID=explicit-key", s3_forward)
        self.assertNotIn("ambient-key", s3_forward)
        self.assertIn("export AWS_SECRET_ACCESS_KEY=ambient-secret", s3_forward)
        self.assertNotIn("MBX_REMOTE_TOKEN", s3_forward)

        # Non-R2 endpoints must NOT default MBX_REMOTE_S3_REGION=auto
        for non_r2_endpoint in ("https://minio.internal:9000", "http://127.0.0.1:9000"):
            rendered = self.mod.render_mbx_remote_env(
                {
                    "MBX_REMOTE_URL": "s3://minio-bucket/prefix",
                    "MBX_REMOTE_S3_ENDPOINT": non_r2_endpoint,
                },
                host_env={},
            )
            self.assertNotIn("MBX_REMOTE_S3_REGION", rendered)

        # R2 endpoint defaults MBX_REMOTE_S3_REGION=auto unless overridden
        r2_default = self.mod.render_mbx_remote_env(
            {
                "MBX_REMOTE_URL": "s3://r2-bucket/prefix",
                "MBX_REMOTE_S3_ENDPOINT": "https://ACCT.R2.CLOUDFLARESTORAGE.COM",
            },
            host_env={},
        )
        self.assertIn("export MBX_REMOTE_S3_REGION=auto", r2_default)
        r2_override = self.mod.render_mbx_remote_env(
            {
                "MBX_REMOTE_URL": "s3://r2-bucket/prefix",
                "MBX_REMOTE_S3_ENDPOINT": "https://acct.r2.cloudflarestorage.com",
                "MBX_REMOTE_S3_REGION": "weur",
            },
            host_env={},
        )
        self.assertIn("export MBX_REMOTE_S3_REGION=weur", r2_override)

    def test_trust_writes_opt_in_and_fail_fast(self) -> None:
        parser = self.mod.build_parser()

        # Default mode is read-only and trust_writes is rejected when read-only
        args_trust_only = parser.parse_args(
            ["up", "qa-1", "--mbx-remote-url", "s3://b", "--mbx-remote-trust-writes"]
        )
        with self.assertRaises(SystemExit):
            self.mod.resolve_mbx_remote_config(args_trust_only, host_env={})

        args_ro_trust = parser.parse_args(
            [
                "up",
                "qa-1",
                "--mbx-remote-url",
                "s3://b",
                "--mbx-remote-mode",
                "read-only",
                "--mbx-remote-trust-writes",
            ]
        )
        with self.assertRaises(SystemExit):
            self.mod.resolve_mbx_remote_config(args_ro_trust, host_env={})

        # Host MBX_REMOTE_TRUST_WRITES=true/1 with default read-only fails fast
        args_default = parser.parse_args(["up", "qa-1", "--mbx-remote-url", "s3://b"])
        for truthy in ("true", "TRUE", "1"):
            with self.assertRaises(SystemExit):
                self.mod.resolve_mbx_remote_config(
                    args_default,
                    host_env={"MBX_REMOTE_TRUST_WRITES": truthy},
                )

        # read-write without trust_writes omits MBX_REMOTE_TRUST_WRITES
        args_rw = parser.parse_args(
            ["up", "qa-1", "--mbx-remote-url", "s3://b", "--mbx-remote-mode", "read-write"]
        )
        cfg_rw = self.mod.resolve_mbx_remote_config(args_rw, host_env={})
        self.assertNotIn("MBX_REMOTE_TRUST_WRITES", cfg_rw)
        self.assertNotIn("MBX_REMOTE_TRUST_WRITES", self.mod.render_mbx_remote_env(cfg_rw, host_env={}))

        # read-write with flag or host env true/1 emits export MBX_REMOTE_TRUST_WRITES=true
        args_rw_trust = parser.parse_args(
            [
                "up",
                "qa-1",
                "--mbx-remote-url",
                "s3://b",
                "--mbx-remote-mode",
                "read-write",
                "--mbx-remote-trust-writes",
            ]
        )
        cfg_rw_trust = self.mod.resolve_mbx_remote_config(args_rw_trust, host_env={})
        self.assertIn(
            "export MBX_REMOTE_TRUST_WRITES=true",
            self.mod.render_mbx_remote_env(cfg_rw_trust, host_env={}),
        )
        for truthy in ("True", "1"):
            cfg_env_trust = self.mod.resolve_mbx_remote_config(
                args_rw,
                host_env={"MBX_REMOTE_TRUST_WRITES": truthy},
            )
            self.assertIn(
                "export MBX_REMOTE_TRUST_WRITES=true",
                self.mod.render_mbx_remote_env(cfg_env_trust, host_env={}),
            )

    def test_no_mbx_and_mbx_disable_skip_remote_env_write(self) -> None:
        host_env = {
            "MBX_REMOTE_URL": "s3://mbx-bucket/cache",
            "MBX_REMOTE_S3_SECRET_ACCESS_KEY": "should-not-upload",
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
                c
                for c in runner.calls
                if c[:3] == ["sw", "fs", "write"] and c[4].endswith("/boat-qa-remote.env")
            ]
            self.assertEqual(remote_env_writes, [])
            provision_calls = [c for c in runner.calls_of("provision") if "set -euo pipefail" in c[-1]]
            self.assertEqual(len(provision_calls), 1)
            self.assertIn("export MBX_DISABLE=1", provision_calls[0][-1])
            self.assertNotIn("mr-boxington", provision_calls[0][-1])

    def test_no_mbx_ignores_invalid_inherited_mbx_env_and_failed_setup_triggers_host_cleanup(self) -> None:
        # --no-mbx must not fail on invalid inherited MBX_REMOTE_MODE in either up or smoke
        runner = FakeRunner(remote_home="/home/user")
        with (
            mock.patch.dict(
                os.environ,
                {"MBX_REMOTE_URL": "s3://bucket", "MBX_REMOTE_MODE": "invalid-mode"},
                clear=False,
            ),
            mock.patch.object(self.mod.subprocess, "run", side_effect=runner),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            args = self.mod.build_parser().parse_args(
                ["up", "qa-1", "--app", "somewhere-desktop", "--reuse", "--no-mbx"]
            )
            self.assertEqual(self.mod.cmd_up(args), 0)

        # If setup_script dispatch fails after remote env upload, host-side finally removes the credential file
        calls: list[list[str]] = []

        def fail_on_setup(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(cmd))
            if cmd[:3] == ["sw", "fs", "run"] and 'printf %s "$HOME"' in cmd[-1]:
                return subprocess.CompletedProcess(cmd, 0, stdout="/home/user", stderr="")
            if cmd[:3] == ["sw", "fs", "run"] and "set -euo pipefail" in cmd[-1]:
                raise subprocess.CalledProcessError(1, cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(self.mod.subprocess, "run", side_effect=fail_on_setup):
            with self.assertRaises(subprocess.CalledProcessError):
                self.mod.provision_machine(
                    ref="boat/qa-fail",
                    apps=["somewhere-desktop"],
                    cua_version="0.76.8",
                    install_swd=False,
                    swd_bin=None,
                    local_src=None,
                    rust_toolchain="1.100.0",
                    context="default",
                    use_mbx=True,
                    mbx_remote_config={"MBX_REMOTE_URL": "https://cache.example.com/mbx"},
                )
        self.assertIn(
            ["sw", "fs", "run", "boat/qa-fail", "--", "rm", "-f", "/home/user/.config/mbx/boat-qa-remote.env"],
            calls,
        )

    def test_invalid_mbx_remote_flags_fail_fast_before_creating_machine(self) -> None:
        cases = [
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b", "--mbx-remote-mode", "admin"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b", "--mbx-remote-trust-writes"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b\nexport X=1"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b", "--mbx-remote-namespace", "a\x00b"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "https://user:pass@cache.example.com/p"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "https://cache.example.com/p?X-Amz-Signature=abc"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "https://cache.example.com/p#frag"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "http://cache.example.com/p"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b", "--mbx-remote-s3-endpoint", "https://u:p@ep.example.com"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b", "--mbx-remote-s3-endpoint", "https://ep.example.com/?sig=1"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b", "--mbx-remote-s3-endpoint", "https://ep.example.com/#frag"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b", "--mbx-remote-s3-endpoint", "http://minio.internal:9000"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b", "--mbx-remote-s3-endpoint", "s3://bucket"],
            ["smoke", "--app", "somewhere-desktop", "--mbx-remote-url", "s3://b", "--mbx-forward-aws-env"],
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

        # Loopback http:// allowed for both url and s3_endpoint
        for loopback in ("http://localhost:9000/c", "http://127.0.0.1:9000/c", "http://[::1]:9000/c"):
            rendered = self.mod.render_mbx_remote_env(
                {"MBX_REMOTE_URL": loopback},
                host_env={},
            )
            self.assertIn(f"export MBX_REMOTE_URL={self.mod.shlex.quote(loopback)}", rendered)

        # Also validate newline in secret env var during render when credential forwarding is enabled
        with self.assertRaises(SystemExit):
            self.mod.render_mbx_remote_env(
                {"MBX_REMOTE_URL": "s3://b"},
                host_env={"MBX_REMOTE_S3_SECRET_ACCESS_KEY": "bad\nsecret"},
                forward_cache_credentials=True,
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

    def test_validate_report_requires_run_id_and_checks_subresults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "report.json"

            # Bare {"passed": true} must be rejected when expected_run_id is supplied
            report_path.write_text(json.dumps({"passed": True}), encoding="utf-8")
            ok, err = self.mod.validate_report(report_path, expected_run_id="run-123")
            self.assertFalse(ok)
            self.assertIn("run_id", str(err))

            # Explicit matching run_id passes when checks are absent or all passing
            report_path.write_text(
                json.dumps(
                    {
                        "passed": True,
                        "run_id": "run-123",
                        "checks": {"login": True, "render": {"passed": True, "ok": True}},
                    }
                ),
                encoding="utf-8",
            )
            ok, err = self.mod.validate_report(report_path, expected_run_id="run-123")
            self.assertTrue(ok, f"expected pass, got {err}")

            # Dict check with boolean False fails even when top-level passed=true
            report_path.write_text(
                json.dumps({"passed": True, "run_id": "run-123", "checks": {"login": False}}),
                encoding="utf-8",
            )
            ok, err = self.mod.validate_report(report_path, expected_run_id="run-123")
            self.assertFalse(ok)
            self.assertIn("login", str(err))

            # Dict check with nested passed=false or ok=false fails
            for sub in ({"passed": False}, {"ok": False}):
                report_path.write_text(
                    json.dumps({"passed": True, "run_id": "run-123", "checks": {"sync": sub}}),
                    encoding="utf-8",
                )
                ok, err = self.mod.validate_report(report_path, expected_run_id="run-123")
                self.assertFalse(ok)
                self.assertIn("sync", str(err))

            # List checks with item passed=false or ok=false fails
            for item in ({"name": "open_tab", "passed": False}, {"name": "sidebar", "ok": False}):
                report_path.write_text(
                    json.dumps({"passed": True, "run_id": "run-123", "checks": [{"name": "boot", "passed": True}, item]}),
                    encoding="utf-8",
                )
                ok, err = self.mod.validate_report(report_path, expected_run_id="run-123")
                self.assertFalse(ok)
                self.assertIn(item["name"], str(err))

            # List checks with all passing items passes
            report_path.write_text(
                json.dumps(
                    {
                        "passed": True,
                        "run_id": "run-123",
                        "checks": [{"name": "boot", "passed": True}, {"name": "sidebar", "ok": True}],
                    }
                ),
                encoding="utf-8",
            )
            ok, err = self.mod.validate_report(report_path, expected_run_id="run-123")
            self.assertTrue(ok, f"expected pass, got {err}")


if __name__ == "__main__":
    unittest.main()
