#!/usr/bin/env python3
"""Unit tests for cli/scripts/bench-fast-workspace.py (stdlib only, no live VM required)."""

from __future__ import annotations

import http.server
import importlib.util
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import unittest


SCRIPT_PATH = Path(__file__).resolve().parent / "bench-fast-workspace.py"


def _load_bench_module():
    spec = importlib.util.spec_from_file_location("bench_fast_workspace", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["bench_fast_workspace"] = module
    spec.loader.exec_module(module)
    return module


bench = _load_bench_module()


class PercentileAndSummaryTest(unittest.TestCase):
    def test_percentile_edge_cases_and_interpolation(self):
        self.assertIsNone(bench.percentile([], 50))
        self.assertEqual(bench.percentile([42.5], 50), 42.5)
        self.assertEqual(bench.percentile([42.5], 95), 42.5)
        self.assertAlmostEqual(bench.percentile([10.0, 20.0], 50), 15.0)
        # 20 samples: 1..20 -> rank for p95 is 19 * 0.95 = 18.05 -> 19 + 0.05 * (20 - 19) = 19.05
        samples = [float(i) for i in range(20, 0, -1)]
        self.assertAlmostEqual(bench.percentile(samples, 50), 10.5)
        self.assertAlmostEqual(bench.percentile(samples, 95), 19.05)
        with self.assertRaises(ValueError):
            bench.percentile([1.0], 101.0)

    def test_summarize_samples(self):
        empty = bench.summarize_samples([])
        self.assertEqual(empty["count"], 0)
        self.assertIsNone(empty["p50_ms"])
        self.assertIsNone(empty["p95_ms"])

        summary = bench.summarize_samples([4.0, 2.0, 10.0, 6.0, 8.0])
        self.assertEqual(summary["count"], 5)
        self.assertEqual(summary["min_ms"], 2.0)
        self.assertEqual(summary["p50_ms"], 6.0)
        self.assertAlmostEqual(summary["p95_ms"], 9.6)
        self.assertEqual(summary["mean_ms"], 6.0)
        self.assertEqual(summary["max_ms"], 10.0)


class ScratchSafetyGuardrailTest(unittest.TestCase):
    def test_validate_write_target_blocks_repo_and_non_scratch_paths(self):
        scratch = "/tmp/forge-fast-ws-bench-test123"
        self.assertEqual(
            bench.validate_write_target(
                f"{scratch}/src/desk-phase.ts",
                allow_repo_writes=False,
                scratch_root=scratch,
            ),
            f"{scratch}/src/desk-phase.ts",
        )

        blocked_cases = [
            {"target_path": "src/desk-phase.ts", "repo": "frontend", "scratch_root": scratch},
            {"target_path": "/workspace/frontends/web/src/a.ts", "repo": None, "scratch_root": scratch},
            {"target_path": "/tmp/other-dir/file.ts", "repo": None, "scratch_root": scratch},
            {"target_path": "relative/file.ts", "repo": None, "scratch_root": scratch},
            {"target_path": f"{scratch}/../../etc/passwd", "repo": None, "scratch_root": scratch},
            {"target_path": f"{scratch}/a.ts", "repo": None, "scratch_root": "/tmp/not-allowed"},
        ]
        for case in blocked_cases:
            with self.subTest(case=case):
                with self.assertRaises(bench.SafetyGuardrailError):
                    bench.validate_write_target(allow_repo_writes=False, **case)

        # Explicit opt-in allows repo writes.
        self.assertEqual(
            bench.validate_write_target(
                "src/desk-phase.ts",
                allow_repo_writes=True,
                scratch_root=scratch,
                repo="frontend",
            ),
            "src/desk-phase.ts",
        )

    def test_transports_refuse_repo_mutations_without_allow_repo_writes(self):
        scratch = "/tmp/forge-fast-ws-bench-guard"
        for transport in (
            bench.MockTransport(mode_name="baseline", scratch_root=scratch, allow_repo_writes=False),
            bench.MockTransport(mode_name="fast", scratch_root=scratch, allow_repo_writes=False),
            bench.BaselineCliTransport(machine="firecracker/int-9327", scratch_root=scratch, allow_repo_writes=False),
            bench.FastMcpTransport(machine="firecracker/int-9327", scratch_root=scratch, allow_repo_writes=False),
        ):
            try:
                with self.subTest(transport=type(transport).__name__):
                    with self.assertRaises(bench.SafetyGuardrailError):
                        transport.write_file("src/a.ts", "x", repo="frontend")
                    with self.assertRaises(bench.SafetyGuardrailError):
                        transport.patch_file("src/a.ts", old="a", new="b", repo="frontend")
                    with self.assertRaises(bench.SafetyGuardrailError):
                        transport.patch_batch(
                            [{"path": "/workspace/a.ts", "old": "a", "new": "b"}],
                            cwd="/workspace",
                        )
                    with self.assertRaises(bench.SafetyGuardrailError):
                        transport.revert(files=["src/a.ts"], repo="frontend")
                    with self.assertRaises(bench.SafetyGuardrailError):
                        transport.run_cmd(["git", "checkout", "--", "."], repo="frontend", read_only=False)
            finally:
                transport.close()

    def test_cli_rejects_conflicting_scratch_and_repo_write_flags(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--dry-run", "--scratch-only", "--allow-repo-writes"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("--scratch-only and --allow-repo-writes cannot be used together", proc.stderr)


class FastScopeTest(unittest.TestCase):
    def test_fast_mode_names_repositories_and_scratch_trees_as_the_verbs_take_them(self):
        transport = bench.FastMcpTransport(machine="firecracker/int-9327", scratch_root="/tmp/forge-fast-ws-bench-x")
        self.assertEqual(
            transport._scope_args("frontend", None),
            {"machine": "firecracker/int-9327", "repository": "frontends/frontend"},
        )
        self.assertEqual(
            transport._scope_args(None, "/tmp/forge-fast-ws-bench-x"),
            {"machine": "firecracker/int-9327", "repository": ".forge-fast-ws-bench/forge-fast-ws-bench-x"},
        )
        self.assertEqual(transport._scope_args(None, "/tmp"), {"machine": "firecracker/int-9327", "root": "~"})
        self.assertEqual(
            transport._guest_argv(["sh", "-c", "mkdir -p \"$1\"", "setup", "/tmp/forge-fast-ws-bench-x"], "/tmp"),
            ["sh", "-c", "mkdir -p \"$1\"", "setup", "stack/.forge-fast-ws-bench/forge-fast-ws-bench-x"],
        )
        self.assertEqual(
            transport._guest_argv(["cat", "/tmp/forge-fast-ws-bench-x/src/a.ts"], "/tmp/forge-fast-ws-bench-x"),
            ["cat", "src/a.ts"],
        )
        self.assertEqual(transport._guest_argv(["git", "status"], None), ["git", "status"])


class TargetEvaluationTest(unittest.TestCase):
    def _mode_result(self, *, status: str, single_p95: float, search_p95: float, calls: int, wl_ms: float, retry: float, true_p95: float):
        if status != "ok":
            return {"mode": "fast", "status": status}
        return {
            "mode": "fast",
            "status": "ok",
            "microbenchmarks": {
                "single_read": {"p95_ms": single_p95},
                "batch_read_5": {"p95_ms": single_p95 * 1.5},
                "full_repo_search": {"p95_ms": search_p95},
                "warm_command_true": {"p95_ms": true_p95},
                "warm_command_git_status": {"p95_ms": true_p95 * 2.0},
            },
            "workload_a": {
                "tool_calls": calls,
                "transport_ms": wl_ms,
                "edit_retry_rate": retry,
            },
        }

    def test_compare_unsupported_fast_mode(self):
        base = self._mode_result(status="ok", single_p95=980.0, search_p95=1810.0, calls=17, wl_ms=15000.0, retry=0.0, true_p95=941.0)
        fast = self._mode_result(status="unsupported", single_p95=0, search_p95=0, calls=0, wl_ms=0, retry=0, true_p95=0)
        comp = bench.evaluate_comparison(base, fast)
        self.assertFalse(comp["fast_supported"])
        self.assertFalse(comp["all_passed"])
        self.assertTrue(all(t["status"] == "unsupported" for t in comp["targets"]))

    def test_compare_all_targets_pass_and_fail(self):
        base = self._mode_result(status="ok", single_p95=980.0, search_p95=1810.0, calls=17, wl_ms=15000.0, retry=0.0, true_p95=941.0)
        passing_fast = self._mode_result(status="ok", single_p95=2.5, search_p95=21.0, calls=4, wl_ms=30.0, retry=0.0, true_p95=6.0)
        comp_pass = bench.evaluate_comparison(base, passing_fast)
        self.assertTrue(comp_pass["all_passed"])
        self.assertGreater(comp_pass["speedups"]["single_read_p95_ms"], 300.0)

        failing_fast = self._mode_result(status="ok", single_p95=8.5, search_p95=21.0, calls=5, wl_ms=120.0, retry=0.25, true_p95=30.0)
        comp_fail = bench.evaluate_comparison(base, failing_fast)
        self.assertFalse(comp_fail["all_passed"])
        by_id = {t["id"]: t["status"] for t in comp_fail["targets"]}
        self.assertEqual(by_id["single_read_p95_ms"], "fail")
        self.assertEqual(by_id["full_repo_search_p95_ms"], "pass")
        self.assertEqual(by_id["workload_a_tool_calls"], "fail")
        self.assertEqual(by_id["workload_a_transport_ms"], "fail")
        self.assertEqual(by_id["workload_a_edit_retry_rate"], "fail")
        self.assertEqual(by_id["warm_command_overhead_ms"], "fail")


class MockEndToEndWorkloadsTest(unittest.TestCase):
    def test_mock_workloads_a_b_c_and_json_schema(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            json_out = Path(tmpdir) / "report.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--dry-run",
                    "--dry-run-fast-supported",
                    "--mode",
                    "compare",
                    "--iterations",
                    "3",
                    "--json-out",
                    str(json_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("Fast Agent Workspace Benchmark Report", proc.stdout)
            self.assertIn("Comparison & Exit Criteria", proc.stdout)

            report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], bench.SCHEMA_VERSION)
            self.assertEqual(report["mode"], "compare")
            self.assertTrue(report["scratch_only"])
            self.assertFalse(report["allow_repo_writes"])
            self.assertTrue(report["dry_run"])

            for mode_name in ("baseline", "fast"):
                m = report["modes"][mode_name]
                self.assertEqual(m["status"], "ok")
                self.assertEqual(m["microbenchmarks"]["single_read"]["count"], 3)
                self.assertEqual(m["workload_a"]["files_read"], 5)
                self.assertEqual(m["workload_a"]["files_edited"], 4)
                self.assertEqual(m["workload_a"]["edit_retries"], 0)
                self.assertTrue(m["workload_b"]["all_passed"], m["workload_b"])
                self.assertTrue(m["workload_c"]["zero_hung_or_errors"], m["workload_c"])

            self.assertEqual(report["modes"]["fast"]["workload_a"]["tool_calls"], 4)
            self.assertGreater(report["modes"]["baseline"]["workload_a"]["tool_calls"], 4)
            self.assertTrue(report["comparison"]["all_passed"])

    def test_dry_run_pre_phase2_reports_unsupported_fast_mode(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            json_out = Path(tmpdir) / "pre-phase2.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--dry-run",
                    "--mode",
                    "compare",
                    "--iterations",
                    "2",
                    "--json-out",
                    str(json_out),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            report = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertEqual(report["modes"]["baseline"]["status"], "ok")
            self.assertEqual(report["modes"]["fast"]["status"], "unsupported")
            self.assertFalse(report["comparison"]["fast_supported"])
            self.assertFalse(report["comparison"]["all_passed"])

    def test_workload_c_detects_hung_call(self):
        t = bench.MockTransport(mode_name="fast", hang_on_call=2)
        try:
            res = bench.run_workload_c(
                t,
                repo=bench.DEFAULT_REPO,
                single_file=bench.DEFAULT_SINGLE_READ_FILE,
                seq_iters=3,
                conc_iters=0,
                conc_workers=1,
            )
            self.assertEqual(res["sequential"]["hung"], 1)
            self.assertEqual(res["sequential"]["count"], 2)
            self.assertFalse(res["zero_hung_or_errors"])
        finally:
            t.close()


class _UnixThreadingHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class FastMcpUnixSocketTest(unittest.TestCase):
    def test_fast_mcp_transport_reports_missing_phase2_capabilities_over_unix_socket(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                resp = {
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "tools": [
                            {"name": "workspace.edit.v1"},
                            {"name": "workspace.revert.v1"},
                        ]
                    },
                }
                self.wfile.write(json.dumps(resp).encode("utf-8"))

            def log_message(self, *_args):
                pass

        sock_dir_base = "/tmp" if len(tempfile.gettempdir()) > 40 else None
        with tempfile.TemporaryDirectory(prefix="fg-", dir=sock_dir_base) as tmpdir:
            sock_path = Path(tmpdir) / "sw-api.sock"
            server = _UnixThreadingHTTPServer(str(sock_path), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                transport = bench.FastMcpTransport(
                    machine="firecracker/int-9327",
                    socket_path=sock_path,
                    scratch_root="/tmp/forge-fast-ws-bench-socktest",
                )
                try:
                    caps = transport.capabilities()
                    self.assertFalse(caps["supported"])
                    self.assertIn("workspace.read.v1", caps["missing"])
                    self.assertEqual(caps["available_workspace_tools"], ["workspace.edit.v1", "workspace.revert.v1"])
                finally:
                    transport.close()
            finally:
                server.shutdown()
                server.server_close()
                sock_path.unlink(missing_ok=True)


class FastMcpStdioTimeoutAndWorkloadCTest(unittest.TestCase):
    def _write_fake_forge(self, directory: Path, body: str) -> Path:
        script = directory / "forge"
        script.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
        script.chmod(0o755)
        return script

    def test_stalled_stdio_server_times_out_promptly_and_reaps_child(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            pid_file = root / "child.pid"
            fake_forge = self._write_fake_forge(
                root,
                f"""
import os, sys, time
with open({str(pid_file)!r}, "w", encoding="utf-8") as fh:
    fh.write(str(os.getpid()))
# Flood stderr beyond typical pipe buffer capacity, then stall without replying.
sys.stderr.write(("noisy-stderr-line\\n") * 12000)
sys.stderr.flush()
sys.stdin.readline()
sys.stdout.write('{{"jsonrpc":"2.0","id":1')  # partial line without newline
sys.stdout.flush()
time.sleep(60)
""",
            )
            transport = bench.FastMcpTransport(
                machine="firecracker/int-9327",
                fast_transport="mcp-serve",
                forge_bin=str(fake_forge),
                scratch_root="/tmp/forge-fast-ws-bench-stdiotimeout",
                timeout_s=0.3,
            )
            try:
                t0 = time.monotonic()
                res = transport.read_file("a.ts", repo="frontend")
                elapsed = time.monotonic() - t0
                self.assertFalse(res.ok)
                self.assertEqual(res.error_code, "timeout")
                self.assertLess(elapsed, 3.0)
                self.assertIsNone(transport._stdio_proc)
                child_pid = int(pid_file.read_text(encoding="utf-8").strip())
                with self.assertRaises(ProcessLookupError):
                    os.kill(child_pid, 0)
            finally:
                transport.close()

    def test_overall_deadline_caps_stdio_task_polling(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            fake_forge = self._write_fake_forge(
                root,
                """
import json, sys
for line in sys.stdin:
    req = json.loads(line)
    if req["method"] == "tools/call":
        res = {"resultType": "task", "taskId": "task-1", "status": "working", "pollIntervalMs": 10}
    else:
        res = {"taskId": "task-1", "status": "working", "pollIntervalMs": 10}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}) + "\\n")
    sys.stdout.flush()
""",
            )
            transport = bench.FastMcpTransport(
                machine="firecracker/int-9327",
                fast_transport="mcp-serve",
                forge_bin=str(fake_forge),
                scratch_root="/tmp/forge-fast-ws-bench-stdiopoll",
                timeout_s=0.3,
            )
            try:
                t0 = time.monotonic()
                res = transport.read_file("a.ts", repo="frontend")
                elapsed = time.monotonic() - t0
                self.assertFalse(res.ok)
                self.assertEqual(res.error_code, "timeout")
                self.assertLess(elapsed, 3.0)
            finally:
                transport.close()

    def test_stdio_noisy_stderr_does_not_deadlock_healthy_rpc(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            fake_forge = self._write_fake_forge(
                root,
                """
import json, sys
for line in sys.stdin:
    req = json.loads(line)
    sys.stderr.write("x" * 200000)
    sys.stderr.flush()
    resp = {
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "structuredContent": {
                "items": [{"path": "a.ts", "exists": True, "content": "ok", "sha256": "abc"}]
            }
        },
    }
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
            )
            transport = bench.FastMcpTransport(
                machine="firecracker/int-9327",
                fast_transport="mcp-serve",
                forge_bin=str(fake_forge),
                scratch_root="/tmp/forge-fast-ws-bench-stdiodrain",
                timeout_s=2.0,
            )
            try:
                res = transport.read_file("a.ts", repo="frontend")
                self.assertTrue(res.ok, res.error_message)
                self.assertEqual(res.data["content"], "ok")
            finally:
                transport.close()

    def test_workload_c_returns_promptly_when_concurrent_workers_hang(self):
        release = threading.Event()
        self.addCleanup(release.set)

        class _WedgedTransport(bench.MockTransport):
            def read_file(self, path, *, repo=None, cwd=None, start_line=None, end_line=None):
                release.wait(timeout=30.0)
                return bench.CallResult(ok=True, elapsed_ms=1.0, data={"content": ""})

        t = _WedgedTransport(mode_name="fast")
        try:
            t0 = time.monotonic()
            res = bench.run_workload_c(
                t,
                repo=bench.DEFAULT_REPO,
                single_file=bench.DEFAULT_SINGLE_READ_FILE,
                seq_iters=0,
                conc_iters=2,
                conc_workers=2,
                conc_timeout_s=0.2,
            )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 2.0)
            self.assertEqual(res["concurrent"]["hung"], 2)
            self.assertFalse(res["zero_hung_or_errors"])
        finally:
            t.close()


class BaselineLegacyReadAndFastValidationTest(unittest.TestCase):
    def _write_fake_forge(self, directory: Path, body: str) -> Path:
        script = directory / "forge"
        script.write_text("#!/usr/bin/env python3\n" + body, encoding="utf-8")
        script.chmod(0o755)
        return script

    def test_baseline_single_and_batch_reads_use_legacy_forge_exec_cat(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            log_file = root / "invocations.jsonl"
            fake_forge = self._write_fake_forge(
                root,
                f"""
import json, sys
argv = sys.argv[1:]
with open({str(log_file)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(argv) + "\\n")
if "--" in argv:
    guest = argv[argv.index("--") + 1 :]
    if guest[0] == "cat":
        sys.stdout.write("content-of:" + guest[-1] + "\\n")
        sys.exit(0)
    if guest[0] == "sed":
        sys.stdout.write("lines:" + guest[2] + ":" + guest[-1] + "\\n")
        sys.exit(0)
sys.stderr.write("unexpected invocation: " + repr(argv) + "\\n")
sys.exit(1)
""",
            )
            transport = bench.BaselineCliTransport(
                machine="firecracker/int-9327",
                forge_bin=str(fake_forge),
                scratch_root="/tmp/forge-fast-ws-bench-basecat",
            )
            try:
                single = transport.read_file("src/a.ts", repo="frontend")
                self.assertTrue(single.ok, single.error_message)
                self.assertEqual(single.data["content"], "content-of:src/a.ts\n")

                ranged = transport.read_file("src/a.ts", repo="frontend", start_line=2, end_line=4)
                self.assertTrue(ranged.ok, ranged.error_message)
                self.assertEqual(ranged.data["content"], "lines:2,4p:src/a.ts\n")

                batch = transport.read_batch([{"path": "src/a.ts"}, {"path": "src/b.ts"}], repo="frontend")
                self.assertTrue(batch.ok, batch.error_message)
                self.assertEqual(batch.tool_calls, 2)
                self.assertEqual([i["content"] for i in batch.data["items"]], ["content-of:src/a.ts\n", "content-of:src/b.ts\n"])
            finally:
                transport.close()

            calls = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(calls), 4)
            for argv in calls:
                self.assertEqual(argv[0], "exec")
                self.assertNotIn("fs", argv[:3])
                self.assertIn("--repo", argv)
                self.assertIn("--", argv)
            self.assertEqual(calls[0][calls[0].index("--") + 1 :], ["cat", "--", "src/a.ts"])
            self.assertEqual(calls[1][calls[1].index("--") + 1 :], ["sed", "-n", "2,4p", "--", "src/a.ts"])
            self.assertEqual(calls[2][calls[2].index("--") + 1 :], ["cat", "--", "src/a.ts"])
            self.assertEqual(calls[3][calls[3].index("--") + 1 :], ["cat", "--", "src/b.ts"])

    def test_fast_mcp_validates_run_ok_and_patch_applied(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            fake_forge = self._write_fake_forge(
                root,
                """
import json, sys
for line in sys.stdin:
    req = json.loads(line)
    params = req.get("params") or {}
    name = params.get("name")
    args = params.get("arguments") or {}
    if name == "workspace.run.v1":
        cmd = args.get("command") or []
        ok = cmd == ["true"]
        structured = {
            "ok": ok,
            "exit_code": 0 if ok else 2,
            "steps": [{"exit_code": 0 if ok else 2, "stdout": "", "stderr": "" if ok else "boom"}],
            "duration_ms": 1,
        }
    elif name == "workspace.patch.v1":
        edits = args.get("edits") or []
        apply_ok = bool(edits and edits[0].get("path") == "ok.ts")
        structured = {
            "operation": "op_1",
            "applied": apply_ok,
            "touched": [] if not apply_ok else ["ok.ts"],
            **({} if apply_ok else {"error": {"code": "stale_digest", "message": "digest changed"}}),
        }
    else:
        structured = {}
    resp = {"jsonrpc": "2.0", "id": req["id"], "result": {"structuredContent": structured}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
            )
            scratch = "/tmp/forge-fast-ws-bench-validate"
            transport = bench.FastMcpTransport(
                machine="firecracker/int-9327",
                fast_transport="mcp-serve",
                forge_bin=str(fake_forge),
                scratch_root=scratch,
                timeout_s=2.0,
            )
            try:
                good_run = transport.run_cmd(["true"], read_only=True)
                self.assertTrue(good_run.ok, good_run.error_message)

                bad_run = transport.run_cmd(["false"], read_only=True)
                self.assertFalse(bad_run.ok)
                self.assertEqual(bad_run.error_code, "exec_failed")
                self.assertIn("boom", bad_run.error_message or "")

                good_patch = transport.patch_file("ok.ts", old="a", new="b", cwd=scratch)
                self.assertTrue(good_patch.ok, good_patch.error_message)

                bad_patch = transport.patch_file("bad.ts", old="a", new="b", cwd=scratch)
                self.assertFalse(bad_patch.ok)
                self.assertEqual(bad_patch.error_code, "stale_digest")

                bad_write = transport.write_file("bad.ts", "hello", cwd=scratch)
                self.assertFalse(bad_write.ok)
                self.assertEqual(bad_write.error_code, "stale_digest")
            finally:
                transport.close()

    def test_tasks_get_fails_fast_on_pending_decision_meta(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            fake_forge = self._write_fake_forge(
                root,
                """
import json, sys
for line in sys.stdin:
    req = json.loads(line)
    if req["method"] == "tools/call":
        res = {"resultType": "task", "taskId": "op_wait", "status": "working", "pollIntervalMs": 10}
    else:
        res = {
            "taskId": "op_wait",
            "status": "working",
            "statusMessage": "Waiting for person approval in decisions queue.",
            "pollIntervalMs": 1000,
            "_meta": {
                "dev.fairlycertain.somewhere/decision": {
                    "decision": "dec_01TESTAPPROVAL",
                    "addressed_to": "owner@host",
                }
            },
        }
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}) + "\\n")
    sys.stdout.flush()
""",
            )
            transport = bench.FastMcpTransport(
                machine="firecracker/int-9327",
                fast_transport="mcp-serve",
                forge_bin=str(fake_forge),
                scratch_root="/tmp/forge-fast-ws-bench-decision",
                timeout_s=15.0,
            )
            try:
                t0 = time.monotonic()
                res = transport.run_cmd(["true"], read_only=True)
                elapsed = time.monotonic() - t0
                self.assertFalse(res.ok)
                self.assertEqual(res.error_code, "approval_required")
                self.assertIn("dec_01TESTAPPROVAL", res.error_message or "")
                self.assertLess(elapsed, 2.0)
            finally:
                transport.close()


if __name__ == "__main__":
    unittest.main()
