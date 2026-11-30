#!/usr/bin/env python3
"""Phase 0/2 repeatable benchmark and coding-workload evaluation harness for Forge workspaces.

Measures host-to-VM workspace operations across:
  - baseline: existing `forge fs` and `forge exec` CLI paths
  - fast: `workspace.{read,search,list,patch,revert,run}.v1` over forged Unix socket / MCP
  - compare: both modes with speedup ratios and plan exit-criteria pass/fail evaluation

Safety: all mutating workloads (Workload A edits and Workload B failure/rollback checks)
default to an isolated `/tmp/forge-fast-ws-bench-<run-id>` directory and refuse to write
to any repository checkout unless `--allow-repo-writes` is explicitly supplied.
"""

from __future__ import annotations

import abc
import argparse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import posixpath
import re
import selectors
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Callable, Sequence
import uuid


SCHEMA_VERSION = "forge.fast-workspace-bench/1"
MCP_PROTOCOL_VERSION = "2026-07-28"
MCP_TASKS_EXTENSION = "io.modelcontextprotocol/tasks"
SCRATCH_PREFIX = "/tmp/forge-fast-ws-bench-"

FAST_REQUIRED_CAPABILITIES = (
    "workspace.read.v1",
    "workspace.search.v1",
    "workspace.list.v1",
    "workspace.patch.v1",
    "workspace.revert.v1",
    "workspace.run.v1",
)

# The workspace verbs take paths under the guest user's home and a repository as its path
# under ~/stack. In fast mode a `--repo` name resolves as `forge exec --repo` resolves it, and
# the scratch tree /tmp/forge-fast-ws-bench-<id> lives at
# ~/stack/.forge-fast-ws-bench/forge-fast-ws-bench-<id>, named as a repository there, so its
# patch steps take the workspace Lease and workspace.revert.v1 restores them.
FAST_SCRATCH_STACK_DIR = ".forge-fast-ws-bench"
REPO_ALIASES = {"fe": "frontends/frontend", "frontend": "frontends/frontend", "api": "backends/api"}


def fast_repository(repo: str) -> str:
    """The path under the workspace root a `--repo` name means: an alias or explicit path."""
    alias = REPO_ALIASES.get(repo.strip().lower())
    if alias:
        return alias
    return repo


def fast_scratch_path(path: str) -> str | None:
    """The home-relative path a /tmp path takes in fast mode, or None for a path outside /tmp."""
    norm = posixpath.normpath(path)
    if norm == "/tmp":
        return f"stack/{FAST_SCRATCH_STACK_DIR}"
    if norm.startswith("/tmp/"):
        return f"stack/{FAST_SCRATCH_STACK_DIR}/{norm[len('/tmp/'):]}"
    return None


DEFAULT_MACHINE = "firecracker/int-9327"
DEFAULT_REPO = "frontend"
DEFAULT_SEARCH_DIR = "src"
DEFAULT_SINGLE_READ_FILE = "src/mis/pages/Rental/circulation/desk-phase.ts"
DEFAULT_BATCH_READ_FILES = (
    "src/mis/pages/Rental/circulation/desk-phase.ts",
    "src/mis/pages/Rental/returns-desk.tsx",
    "src/mis/pages/Rental/issues-desk.tsx",
    "src/mis/pages/Rental/staff-sets-desk.tsx",
    "src/mis/pages/Rental/circulation/use-scanner-focus.ts",
)
DEFAULT_SEARCH_SYMBOLS = (
    "deriveDeskPhase",
    "useScannerFocus",
    "deskPhaseStatus",
)

TARGET_CRITERIA = (
    {
        "id": "single_read_p95_ms",
        "label": "Single file read p95",
        "unit": "ms",
        "op": "<",
        "threshold": 5.0,
    },
    {
        "id": "full_repo_search_p95_ms",
        "label": "Full-repo symbol search p95",
        "unit": "ms",
        "op": "<",
        "threshold": 30.0,
    },
    {
        "id": "workload_a_tool_calls",
        "label": "Workload A tool calls (5R+3S+4E)",
        "unit": "calls",
        "op": "<=",
        "threshold": 4,
    },
    {
        "id": "workload_a_transport_ms",
        "label": "Workload A transport time",
        "unit": "ms",
        "op": "<",
        "threshold": 100.0,
    },
    {
        "id": "workload_a_edit_retry_rate",
        "label": "Workload A edit retry rate",
        "unit": "ratio",
        "op": "==",
        "threshold": 0.0,
    },
    {
        "id": "warm_command_overhead_ms",
        "label": "Warm command dispatch overhead p95",
        "unit": "ms",
        "op": "<",
        "threshold": 25.0,
    },
)


class SafetyGuardrailError(RuntimeError):
    """Raised when a mutating workspace operation violates scratch safety rules."""


def percentile(samples: Sequence[float], pct: float) -> float | None:
    """Compute a linearly interpolated percentile (0..100) from numeric samples."""
    if not samples:
        return None
    if not 0.0 <= pct <= 100.0:
        raise ValueError(f"percentile must be in [0, 100], got {pct}")
    ordered = sorted(float(x) for x in samples)
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * (pct / 100.0)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return ordered[low]
    weight = rank - low
    return ordered[low] + (ordered[high] - ordered[low]) * weight


def _round_opt(value: float | None, digits: int = 3) -> float | None:
    if value is None:
        return None
    return round(value, digits)


def summarize_samples(samples_ms: Sequence[float]) -> dict[str, Any]:
    """Return summary latency statistics for a list of millisecond measurements."""
    values = [round(float(x), 3) for x in samples_ms]
    if not values:
        return {
            "count": 0,
            "min_ms": None,
            "p50_ms": None,
            "p95_ms": None,
            "mean_ms": None,
            "max_ms": None,
            "samples_ms": [],
        }
    return {
        "count": len(values),
        "min_ms": _round_opt(min(values)),
        "p50_ms": _round_opt(percentile(values, 50.0)),
        "p95_ms": _round_opt(percentile(values, 95.0)),
        "mean_ms": _round_opt(sum(values) / len(values)),
        "max_ms": _round_opt(max(values)),
        "samples_ms": values,
    }


def validate_write_target(
    target_path: str,
    *,
    allow_repo_writes: bool,
    scratch_root: str | None = None,
    repo: str | None = None,
) -> str:
    """Validate that a mutating target path obeys scratch-only safety guardrails.

    When `allow_repo_writes` is False, any path outside the active `/tmp/forge-fast-ws-bench-*`
    scratch directory (including any `--repo` checkout path) is unconditionally rejected.
    """
    if not target_path or "\x00" in target_path:
        raise SafetyGuardrailError(f"refusing invalid write target {target_path!r}")
    normalized = posixpath.normpath(target_path)
    if normalized == ".." or normalized.startswith("../") or "/../" in normalized:
        raise SafetyGuardrailError(f"refusing path traversal in write target {target_path!r}")

    if allow_repo_writes:
        return normalized

    if repo:
        raise SafetyGuardrailError(
            f"refusing to mutate repository {repo!r} ({target_path}) without --allow-repo-writes"
        )
    if not scratch_root:
        raise SafetyGuardrailError(
            f"refusing write to {target_path!r} without an active scratch directory or --allow-repo-writes"
        )
    norm_scratch = posixpath.normpath(scratch_root)
    if not norm_scratch.startswith(SCRATCH_PREFIX):
        raise SafetyGuardrailError(
            f"scratch root {norm_scratch!r} must start with {SCRATCH_PREFIX!r}"
        )
    if not normalized.startswith("/"):
        raise SafetyGuardrailError(
            f"refusing relative write target {target_path!r} without --allow-repo-writes"
        )
    if normalized != norm_scratch and not normalized.startswith(norm_scratch + "/"):
        raise SafetyGuardrailError(
            f"refusing write target {normalized!r} outside scratch root {norm_scratch!r} "
            "without --allow-repo-writes"
        )
    return normalized


def default_socket_path() -> Path:
    state_home = os.environ.get("XDG_STATE_HOME")
    if state_home:
        return Path(state_home) / "somewhere" / "sw-api.sock"
    return Path.home() / ".local" / "state" / "somewhere" / "sw-api.sock"


@dataclass
class CallResult:
    ok: bool
    elapsed_ms: float
    tool_calls: int = 1
    data: dict[str, Any] = field(default_factory=dict)
    error_code: str | None = None
    error_message: str | None = None
    phases: dict[str, float] | None = None


class WorkspaceTransport(abc.ABC):
    """Abstract host-to-VM workspace transport used by benchmark workloads."""

    mode_name: str = ""

    @abc.abstractmethod
    def capabilities(self) -> dict[str, Any]:
        """Return capability discovery metadata for this transport."""

    @abc.abstractmethod
    def read_file(
        self,
        path: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
        start_line: int | None = None,
        end_line: int | None = None,
    ) -> CallResult:
        """Read one file (or line range)."""

    @abc.abstractmethod
    def read_batch(
        self,
        items: Sequence[dict[str, Any]],
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        """Read multiple files, returning per-item payloads under data['items']."""

    @abc.abstractmethod
    def search(
        self,
        pattern: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
        search_dir: str = ".",
        literal: bool = True,
    ) -> CallResult:
        """Search for pattern under search_dir."""

    @abc.abstractmethod
    def list_dir(
        self,
        path: str = ".",
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        """List directory entries."""

    @abc.abstractmethod
    def write_file(
        self,
        path: str,
        content: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        """Write full text content to a file."""

    @abc.abstractmethod
    def patch_file(
        self,
        path: str,
        *,
        old: str,
        new: str,
        expected_sha256: str | None = None,
        replace_all: bool = False,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        """Apply an exact text replacement on one file."""

    @abc.abstractmethod
    def patch_batch(
        self,
        edits: Sequence[dict[str, Any]],
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        """Apply multiple coordinated edits."""

    @abc.abstractmethod
    def revert(
        self,
        *,
        operation_id: str | None = None,
        files: Sequence[str] | None = None,
        snapshots: dict[str, str] | None = None,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        """Revert previous edits and verify restoration."""

    @abc.abstractmethod
    def run_cmd(
        self,
        argv: Sequence[str],
        *,
        repo: str | None = None,
        cwd: str | None = None,
        timeout_s: float = 30.0,
        read_only: bool = False,
    ) -> CallResult:
        """Execute a command inside the guest."""

    def close(self) -> None:
        """Release any open connections or subprocesses."""


def _resolve_target_path(path: str, cwd: str | None) -> str:
    if path.startswith("/") or not cwd:
        return path
    return posixpath.join(cwd, path)


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


class BaselineCliTransport(WorkspaceTransport):
    """Baseline transport driving legacy `forge exec` (and `forge fs` for non-read paths)."""

    mode_name = "baseline"

    def __init__(
        self,
        *,
        machine: str,
        forge_bin: str = "sw",
        allow_repo_writes: bool = False,
        scratch_root: str | None = None,
        timeout_s: float = 30.0,
    ) -> None:
        self.machine = machine
        self.forge_bin = forge_bin
        self.allow_repo_writes = allow_repo_writes
        self.scratch_root = scratch_root
        self.timeout_s = timeout_s
        self._exec_results_dir = tempfile.mkdtemp(prefix="forge-bench-exec-")

    def close(self) -> None:
        shutil.rmtree(self._exec_results_dir, ignore_errors=True)

    def capabilities(self) -> dict[str, Any]:
        return {
            "transport": "forge-cli",
            "supported": True,
            "available": ["forge.exec.cat", "forge.fs.write", "forge.fs.patch", "forge.fs.ls", "forge.exec"],
            "missing": [],
            "native_batch_read": False,
            "native_batch_patch": False,
            "native_sha256_guard": False,
        }

    def _run_forge(
        self,
        args: Sequence[str],
        *,
        stdin_text: str | None = None,
        timeout_s: float | None = None,
        collect_exec_phases: bool = False,
    ) -> tuple[subprocess.CompletedProcess[str], float, dict[str, float] | None]:
        env = os.environ.copy()
        result_file: Path | None = None
        if collect_exec_phases:
            result_file = Path(self._exec_results_dir) / f"{uuid.uuid4().hex}.json"
            args = [*args[:1], "--result-file", str(result_file), *args[1:]]
        t0 = time.perf_counter()
        proc = subprocess.run(
            [self.forge_bin, *args],
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=timeout_s or self.timeout_s,
            env=env,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        phases: dict[str, float] | None = None
        if result_file and result_file.exists():
            try:
                rec = json.loads(result_file.read_text(encoding="utf-8"))
                raw_phases = rec.get("phases") or {}
                phases = {
                    "elapsed_ms": float(rec.get("elapsed_ms", elapsed_ms)),
                    "locate_ms": float(raw_phases.get("locate_ms", 0)),
                    "probe_ms": float(raw_phases.get("probe_ms", 0)),
                    "command_ms": float(raw_phases.get("command_ms", 0)),
                }
            except (OSError, ValueError, TypeError):
                phases = None
            finally:
                result_file.unlink(missing_ok=True)
        return proc, elapsed_ms, phases

    def read_file(
        self,
        path: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
        start_line: int | None = None,
        end_line: int | None = None,
    ) -> CallResult:
        # Pin baseline single/batch reads to legacy `forge exec -- cat` (and `sed` for
        # line ranges) instead of `forge fs read`, which now hits forged's fast HTTP
        # workspace route and would make `--mode compare` compare fast against fast.
        target = path if (repo or cwd) else _resolve_target_path(path, cwd)
        if start_line is None and end_line is None:
            guest_argv = ["cat", "--", target]
        elif end_line is None:
            guest_argv = ["sed", "-n", f"{start_line},$p", "--", target]
        else:
            start = 1 if start_line is None else start_line
            guest_argv = ["sed", "-n", f"{start},{end_line}p", "--", target]
        cmd = ["exec", "-q", self.machine]
        if repo:
            cmd.extend(["--repo", repo])
        elif cwd:
            cmd.extend(["--cwd", cwd])
        cmd.append("--")
        cmd.extend(guest_argv)
        proc, elapsed_ms, phases = self._run_forge(cmd, collect_exec_phases=True)
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            return CallResult(
                ok=False,
                elapsed_ms=elapsed_ms,
                error_code="not_found" if "No such file" in err else "read_failed",
                error_message=err,
                phases=phases,
            )
        content = proc.stdout
        return CallResult(
            ok=True,
            elapsed_ms=elapsed_ms,
            data={
                "path": path,
                "exists": True,
                "content": content,
                "bytes": len(content.encode("utf-8")),
                "sha256": _sha256_text(content),
                "truncated": False,
            },
            phases=phases,
        )

    def read_batch(
        self,
        items: Sequence[dict[str, Any]],
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        total_ms = 0.0
        total_calls = 0
        results: list[dict[str, Any]] = []
        any_error = False
        for item in items:
            res = self.read_file(
                item["path"],
                repo=repo,
                cwd=cwd,
                start_line=item.get("start_line"),
                end_line=item.get("end_line"),
            )
            total_ms += res.elapsed_ms
            total_calls += res.tool_calls
            if res.ok:
                results.append(res.data)
            else:
                any_error = True
                results.append(
                    {
                        "path": item["path"],
                        "exists": False,
                        "error": res.error_code or "read_failed",
                        "message": res.error_message,
                    }
                )
        return CallResult(
            ok=not any_error,
            elapsed_ms=total_ms,
            tool_calls=total_calls,
            data={"items": results},
            error_code="partial_failure" if any_error else None,
        )

    def search(
        self,
        pattern: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
        search_dir: str = ".",
        literal: bool = True,
    ) -> CallResult:
        rg_args = ["rg", "--json"]
        if literal:
            rg_args.append("-F")
        rg_args.extend(["--", pattern, search_dir])
        cmd = ["exec", "-q", self.machine]
        if repo:
            cmd.extend(["--repo", repo])
        elif cwd:
            cmd.extend(["--cwd", cwd])
        cmd.append("--")
        cmd.extend(rg_args)
        proc, elapsed_ms, phases = self._run_forge(cmd, collect_exec_phases=True)
        # rg exits 0 on matches, 1 on no matches, 2 on error.
        if proc.returncode not in (0, 1):
            return CallResult(
                ok=False,
                elapsed_ms=elapsed_ms,
                error_code="search_failed",
                error_message=(proc.stderr or proc.stdout).strip(),
                phases=phases,
            )
        matches: list[dict[str, Any]] = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("type") == "match":
                d = ev["data"]
                matches.append(
                    {
                        "path": d["path"]["text"],
                        "line": d["line_number"],
                        "text": d["lines"]["text"].rstrip("\n"),
                    }
                )
        return CallResult(
            ok=True,
            elapsed_ms=elapsed_ms,
            data={"matches": matches, "match_count": len(matches), "truncated": False},
            phases=phases,
        )

    def list_dir(
        self,
        path: str = ".",
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        target = path if repo else _resolve_target_path(path, cwd)
        cmd = ["fs", "ls", self.machine, target, "-o", "json"]
        if repo:
            cmd.extend(["--repo", repo])
        proc, elapsed_ms, _ = self._run_forge(cmd)
        if proc.returncode != 0:
            return CallResult(
                ok=False,
                elapsed_ms=elapsed_ms,
                error_code="list_failed",
                error_message=(proc.stderr or proc.stdout).strip(),
            )
        payload = json.loads(proc.stdout)
        return CallResult(ok=True, elapsed_ms=elapsed_ms, data=payload)

    def write_file(
        self,
        path: str,
        content: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        target = path if repo else _resolve_target_path(path, cwd)
        validate_write_target(
            target,
            allow_repo_writes=self.allow_repo_writes,
            scratch_root=self.scratch_root,
            repo=repo,
        )
        cmd = ["fs", "write", self.machine, target, "-o", "json"]
        if repo:
            cmd.extend(["--repo", repo])
        proc, elapsed_ms, _ = self._run_forge(cmd, stdin_text=content)
        if proc.returncode != 0:
            return CallResult(
                ok=False,
                elapsed_ms=elapsed_ms,
                error_code="write_failed",
                error_message=(proc.stderr or proc.stdout).strip(),
            )
        payload = json.loads(proc.stdout)
        payload["sha256"] = _sha256_text(content)
        return CallResult(ok=True, elapsed_ms=elapsed_ms, data=payload)

    def patch_file(
        self,
        path: str,
        *,
        old: str,
        new: str,
        expected_sha256: str | None = None,
        replace_all: bool = False,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        target = path if repo else _resolve_target_path(path, cwd)
        validate_write_target(
            target,
            allow_repo_writes=self.allow_repo_writes,
            scratch_root=self.scratch_root,
            repo=repo,
        )
        total_ms = 0.0
        total_calls = 0
        # Baseline `forge fs patch` has no built-in expected_sha256 guard, so a caller
        # requiring optimistic concurrency must spend an extra read round-trip first.
        if expected_sha256 is not None:
            pre = self.read_file(path, repo=repo, cwd=cwd)
            total_ms += pre.elapsed_ms
            total_calls += pre.tool_calls
            if not pre.ok:
                return CallResult(
                    ok=False,
                    elapsed_ms=total_ms,
                    tool_calls=total_calls,
                    error_code=pre.error_code or "not_found",
                    error_message=pre.error_message,
                )
            actual = pre.data.get("sha256")
            if actual != expected_sha256:
                return CallResult(
                    ok=False,
                    elapsed_ms=total_ms,
                    tool_calls=total_calls,
                    error_code="stale_digest",
                    error_message=f"expected {expected_sha256}, found {actual}",
                    data={"expected_sha256": expected_sha256, "actual_sha256": actual},
                )
        cmd = ["fs", "patch", self.machine, target, "--old", old, "--new", new, "-o", "json"]
        if replace_all:
            cmd.append("--all")
        if repo:
            cmd.extend(["--repo", repo])
        proc, patch_ms, _ = self._run_forge(cmd)
        total_ms += patch_ms
        total_calls += 1
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).strip()
            code = "patch_failed"
            if proc.returncode == 2 or "not found" in err:
                code = "target_not_found" if "pattern not found" in err else "not_found"
            elif proc.returncode == 3 or "matched" in err:
                code = "ambiguous_match"
            return CallResult(
                ok=False,
                elapsed_ms=total_ms,
                tool_calls=total_calls,
                error_code=code,
                error_message=err,
            )
        payload = json.loads(proc.stdout)
        return CallResult(ok=True, elapsed_ms=total_ms, tool_calls=total_calls, data=payload)

    def patch_batch(
        self,
        edits: Sequence[dict[str, Any]],
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        # Validate every target before writing anything.
        for edit in edits:
            target = edit["path"] if repo else _resolve_target_path(edit["path"], cwd)
            validate_write_target(
                target,
                allow_repo_writes=self.allow_repo_writes,
                scratch_root=self.scratch_root,
                repo=repo,
            )
        total_ms = 0.0
        total_calls = 0
        touched: list[str] = []
        snapshots: dict[str, str] = {}
        for edit in edits:
            path = edit["path"]
            pre = self.read_file(path, repo=repo, cwd=cwd)
            total_ms += pre.elapsed_ms
            total_calls += pre.tool_calls
            if pre.ok:
                snapshots[path] = pre.data["content"]
            res = self.patch_file(
                path,
                old=edit["old"],
                new=edit["new"],
                expected_sha256=edit.get("expected_sha256"),
                replace_all=bool(edit.get("replace_all", False)),
                repo=repo,
                cwd=cwd,
            )
            total_ms += res.elapsed_ms
            total_calls += res.tool_calls
            if not res.ok:
                # Roll back any already-touched files from captured snapshots.
                for prev_path in reversed(touched):
                    if prev_path in snapshots:
                        rb = self.write_file(prev_path, snapshots[prev_path], repo=repo, cwd=cwd)
                        total_ms += rb.elapsed_ms
                        total_calls += rb.tool_calls
                return CallResult(
                    ok=False,
                    elapsed_ms=total_ms,
                    tool_calls=total_calls,
                    error_code=res.error_code,
                    error_message=res.error_message,
                    data={"aborted_at": path, "rolled_back": list(reversed(touched))},
                )
            touched.append(path)
        return CallResult(
            ok=True,
            elapsed_ms=total_ms,
            tool_calls=total_calls,
            data={"touched": touched, "snapshots": snapshots},
        )

    def revert(
        self,
        *,
        operation_id: str | None = None,
        files: Sequence[str] | None = None,
        snapshots: dict[str, str] | None = None,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        if snapshots:
            total_ms = 0.0
            total_calls = 0
            for path, content in snapshots.items():
                res = self.write_file(path, content, repo=repo, cwd=cwd)
                total_ms += res.elapsed_ms
                total_calls += res.tool_calls
                if not res.ok:
                    return CallResult(
                        ok=False,
                        elapsed_ms=total_ms,
                        tool_calls=total_calls,
                        error_code=res.error_code,
                        error_message=res.error_message,
                    )
            return CallResult(ok=True, elapsed_ms=total_ms, tool_calls=total_calls, data={"reverted": list(snapshots)})

        target_cwd = cwd or ""
        if target_cwd:
            validate_write_target(
                target_cwd,
                allow_repo_writes=self.allow_repo_writes,
                scratch_root=self.scratch_root,
                repo=repo,
            )
        elif repo:
            validate_write_target(
                repo,
                allow_repo_writes=self.allow_repo_writes,
                scratch_root=self.scratch_root,
                repo=repo,
            )
        argv = ["git", "checkout", "--", *(list(files) if files else ["."])]
        return self.run_cmd(argv, repo=repo, cwd=cwd, read_only=False)

    def run_cmd(
        self,
        argv: Sequence[str],
        *,
        repo: str | None = None,
        cwd: str | None = None,
        timeout_s: float = 30.0,
        read_only: bool = False,
    ) -> CallResult:
        if not read_only:
            target = cwd or repo or ""
            validate_write_target(
                target,
                allow_repo_writes=self.allow_repo_writes,
                scratch_root=self.scratch_root,
                repo=repo,
            )
        cmd = ["exec", "-q", self.machine]
        if repo:
            cmd.extend(["--repo", repo])
        elif cwd:
            cmd.extend(["--cwd", cwd])
        cmd.append("--")
        cmd.extend(argv)
        proc, elapsed_ms, phases = self._run_forge(cmd, timeout_s=timeout_s, collect_exec_phases=True)
        return CallResult(
            ok=proc.returncode == 0,
            elapsed_ms=elapsed_ms,
            data={
                "exit_code": proc.returncode,
                "stdout": proc.stdout,
                "stderr": proc.stderr,
            },
            error_code=None if proc.returncode == 0 else "exec_failed",
            error_message=None if proc.returncode == 0 else (proc.stderr or proc.stdout).strip(),
            phases=phases,
        )


class _UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 connection over a local Unix domain socket."""

    def __init__(self, socket_path: str, timeout: float = 30.0) -> None:
        super().__init__("forged", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class FastMcpTransport(WorkspaceTransport):
    """Fast transport calling `forged` MCP over persistent Unix socket or `forge mcp serve`."""

    mode_name = "fast"

    def __init__(
        self,
        *,
        machine: str,
        socket_path: Path | None = None,
        fast_transport: str = "unix-socket",
        forge_bin: str = "sw",
        allow_repo_writes: bool = False,
        scratch_root: str | None = None,
        timeout_s: float = 30.0,
    ) -> None:
        self.machine = machine
        self.socket_path = socket_path or default_socket_path()
        self.fast_transport = fast_transport
        self.forge_bin = forge_bin
        self.allow_repo_writes = allow_repo_writes
        self.scratch_root = scratch_root
        self.timeout_s = timeout_s
        self._local = threading.local()
        self._id_lock = threading.Lock()
        self._next_id = 0
        self._reconnects = 0
        self._stdio_proc: subprocess.Popen[bytes] | None = None
        self._stdio_buf = bytearray()
        self._stdio_stderr_buf: deque[bytes] = deque(maxlen=64)
        self._stdio_stderr_lock = threading.Lock()
        self._stdio_stderr_thread: threading.Thread | None = None
        self._stdio_lock = threading.Lock()
        self._caps_cache: dict[str, Any] | None = None

    @staticmethod
    def _drain_stderr(stream: Any, buf: deque[bytes], lock: threading.Lock) -> None:
        try:
            while True:
                chunk = stream.read(4096)
                if not chunk:
                    break
                with lock:
                    buf.append(chunk)
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def _recent_stderr(self) -> str:
        with self._stdio_stderr_lock:
            raw = b"".join(self._stdio_stderr_buf)
        return raw.decode("utf-8", errors="replace").strip()

    def _reset_stdio_proc_locked(self) -> None:
        proc = self._stdio_proc
        self._stdio_proc = None
        self._stdio_buf.clear()
        self._stdio_stderr_thread = None
        if proc is None:
            return
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except (OSError, subprocess.SubprocessError):
                try:
                    proc.kill()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=1.0)
                except (OSError, subprocess.SubprocessError):
                    pass
        else:
            try:
                proc.wait(timeout=0.1)
            except (OSError, subprocess.SubprocessError):
                pass

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
            self._local.conn = None
        acquired = self._stdio_lock.acquire(timeout=2.0)
        try:
            if acquired:
                self._reset_stdio_proc_locked()
            else:
                proc = self._stdio_proc
                if proc is not None and proc.poll() is None:
                    try:
                        proc.kill()
                    except OSError:
                        pass
        finally:
            if acquired:
                self._stdio_lock.release()

    def _next_rpc_id(self) -> int:
        with self._id_lock:
            self._next_id += 1
            return self._next_id

    def _get_unix_conn(self, timeout_s: float) -> _UnixHTTPConnection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = _UnixHTTPConnection(str(self.socket_path), timeout=timeout_s)
            self._local.conn = conn
        else:
            conn.timeout = timeout_s
            if conn.sock is not None:
                conn.sock.settimeout(timeout_s)
        return conn

    def _post_mcp_unix(
        self,
        method: str,
        params: dict[str, Any],
        *,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        effective_deadline = deadline if deadline is not None else (time.monotonic() + self.timeout_s)
        payload = {
            "jsonrpc": "2.0",
            "id": self._next_rpc_id(),
            "method": method,
            "params": params,
        }
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "X-Sw-API": "1",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "Mcp-Method": method,
            "Mcp-Protocol-Version": MCP_PROTOCOL_VERSION,
        }
        if method == "tools/call" and isinstance(params.get("name"), str):
            headers["Mcp-Name"] = params["name"]

        last_err: Exception | None = None
        for attempt in range(2):
            remaining = effective_deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"forged MCP request {method} timed out after {self.timeout_s:.3f}s")
            conn = self._get_unix_conn(remaining)
            try:
                conn.request("POST", "/v1/mcp", body=body, headers=headers)
                resp = conn.getresponse()
                raw = resp.read().decode("utf-8")
                if resp.status >= 400:
                    raise RuntimeError(f"HTTP {resp.status} from /v1/mcp: {raw.strip()}")
                return json.loads(raw)
            except TimeoutError as exc:
                try:
                    conn.close()
                except OSError:
                    pass
                self._local.conn = None
                raise TimeoutError(f"forged MCP request {method} timed out: {exc}") from None
            except (http.client.HTTPException, OSError) as exc:
                last_err = exc
                try:
                    conn.close()
                except OSError:
                    pass
                self._local.conn = None
                if attempt == 0 and time.monotonic() < effective_deadline:
                    with self._id_lock:
                        self._reconnects += 1
                    continue
        raise RuntimeError(f"forged MCP request failed: {last_err}")

    def _write_stdio_all(self, proc: subprocess.Popen[bytes], data: bytes, deadline: float) -> None:
        assert proc.stdin is not None
        fd = proc.stdin.fileno()
        view = memoryview(data)
        written = 0
        while written < len(data):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"forge mcp serve stdin write timed out after {self.timeout_s:.3f}s")
            with selectors.DefaultSelector() as sel:
                sel.register(fd, selectors.EVENT_WRITE)
                events = sel.select(timeout=remaining)
            if not events:
                raise TimeoutError(f"forge mcp serve stdin write timed out after {self.timeout_s:.3f}s")
            n = os.write(fd, view[written:])
            if n <= 0:
                raise BrokenPipeError("forge mcp serve closed stdin")
            written += n

    def _read_stdio_line(self, proc: subprocess.Popen[bytes], deadline: float) -> bytes:
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        while True:
            nl = self._stdio_buf.find(b"\n")
            if nl != -1:
                line = bytes(self._stdio_buf[: nl + 1])
                del self._stdio_buf[: nl + 1]
                return line
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"forge mcp serve timed out after {self.timeout_s:.3f}s")
            with selectors.DefaultSelector() as sel:
                sel.register(fd, selectors.EVENT_READ)
                events = sel.select(timeout=remaining)
            if not events:
                raise TimeoutError(f"forge mcp serve timed out after {self.timeout_s:.3f}s")
            chunk = os.read(fd, 65536)
            if not chunk:
                if self._stdio_buf:
                    line = bytes(self._stdio_buf)
                    self._stdio_buf.clear()
                    return line
                return b""
            self._stdio_buf.extend(chunk)

    def _post_mcp_stdio(
        self,
        method: str,
        params: dict[str, Any],
        *,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        effective_deadline = deadline if deadline is not None else (time.monotonic() + self.timeout_s)
        lock_wait = max(0.0, effective_deadline - time.monotonic())
        if not self._stdio_lock.acquire(timeout=lock_wait):
            raise TimeoutError(f"forge mcp serve lock wait timed out after {self.timeout_s:.3f}s")
        try:
            if self._stdio_proc is None or self._stdio_proc.poll() is not None:
                self._reset_stdio_proc_locked()
                with self._stdio_stderr_lock:
                    self._stdio_stderr_buf.clear()
                proc = subprocess.Popen(
                    [self.forge_bin, "mcp", "serve"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                )
                self._stdio_proc = proc
                if proc.stderr is not None:
                    self._stdio_stderr_thread = threading.Thread(
                        target=self._drain_stderr,
                        args=(proc.stderr, self._stdio_stderr_buf, self._stdio_stderr_lock),
                        daemon=True,
                    )
                    self._stdio_stderr_thread.start()
            proc = self._stdio_proc
            assert proc is not None
            payload = {
                "jsonrpc": "2.0",
                "id": self._next_rpc_id(),
                "method": method,
                "params": params,
            }
            encoded = (json.dumps(payload) + "\n").encode("utf-8")
            try:
                self._write_stdio_all(proc, encoded, effective_deadline)
                raw_line = self._read_stdio_line(proc, effective_deadline)
            except TimeoutError as exc:
                stderr_tail = self._recent_stderr()
                self._reset_stdio_proc_locked()
                detail = f" ({stderr_tail})" if stderr_tail else ""
                raise TimeoutError(f"{exc}{detail}") from None
            except OSError as exc:
                stderr_tail = self._recent_stderr()
                self._reset_stdio_proc_locked()
                detail = f": {stderr_tail}" if stderr_tail else ""
                raise RuntimeError(f"forge mcp serve I/O error: {exc}{detail}") from None
            if not raw_line:
                stderr_tail = self._recent_stderr()
                self._reset_stdio_proc_locked()
                raise RuntimeError(f"forge mcp serve closed stdout: {stderr_tail}")
            try:
                return json.loads(raw_line.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                self._reset_stdio_proc_locked()
                raise RuntimeError(f"forge mcp serve returned invalid JSON: {exc}") from None
        finally:
            self._stdio_lock.release()

    def _mcp_request(
        self,
        method: str,
        params: dict[str, Any],
        *,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        full_params = dict(params)
        full_params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
            "io.modelcontextprotocol/clientInfo": {"name": "bench-fast-workspace", "version": "1"},
            "io.modelcontextprotocol/clientCapabilities": {
                "extensions": {MCP_TASKS_EXTENSION: {}}
            },
        }
        if self.fast_transport == "mcp-serve":
            resp = self._post_mcp_stdio(method, full_params, deadline=deadline)
        else:
            resp = self._post_mcp_unix(method, full_params, deadline=deadline)
        if "error" in resp and resp["error"] is not None:
            err = resp["error"]
            raise RuntimeError(f"MCP error ({err.get('code')}): {err.get('message')}")
        return resp.get("result") or {}

    @staticmethod
    def _pending_decision(payload: dict[str, Any]) -> Any:
        meta = payload.get("_meta")
        if isinstance(meta, dict):
            decision = meta.get("dev.fairlycertain.somewhere/decision")
            if decision is not None:
                return decision
        return None

    @staticmethod
    def _approval_required_result(
        name: str,
        payload: dict[str, Any],
        decision: Any,
        t0: float,
    ) -> CallResult:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        decision_id: str | None = None
        addressed_to: str | None = None
        if isinstance(decision, dict):
            raw_id = decision.get("decision") or decision.get("id")
            if isinstance(raw_id, str) and raw_id.strip():
                decision_id = raw_id.strip()
            raw_addr = decision.get("addressed_to")
            if isinstance(raw_addr, str) and raw_addr.strip():
                addressed_to = raw_addr.strip()
        elif isinstance(decision, str) and decision.strip():
            decision_id = decision.strip()
        status_msg = str(payload.get("statusMessage") or "").strip()
        parts = [f"MCP tool {name} requires approval"]
        if decision_id:
            parts.append(f"(decision {decision_id})")
        if addressed_to:
            parts.append(f"addressed to {addressed_to}")
        msg = " ".join(parts)
        if status_msg:
            msg = f"{msg}: {status_msg}"
        return CallResult(
            ok=False,
            elapsed_ms=elapsed_ms,
            data={
                "taskId": payload.get("taskId"),
                "decision": decision,
                "statusMessage": status_msg,
            },
            error_code="approval_required",
            error_message=msg,
        )

    def _call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        timeout_s: float | None = None,
    ) -> CallResult:
        t0 = time.perf_counter()
        effective_timeout = timeout_s if timeout_s is not None else self.timeout_s
        deadline = time.monotonic() + effective_timeout
        try:
            result = self._mcp_request(
                "tools/call",
                {"name": name, "arguments": arguments},
                deadline=deadline,
            )
            while result.get("resultType") == "task" or result.get("status") in ("working", "input_required"):
                if result.get("status") == "working":
                    decision = self._pending_decision(result)
                    if decision is not None:
                        return self._approval_required_result(name, result, decision, t0)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"MCP tool {name} timed out after {effective_timeout:.3f}s")
                poll_ms = float(result.get("pollIntervalMs") or 10.0)
                time.sleep(min(poll_ms / 1000.0, 0.25, remaining))
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"MCP tool {name} timed out after {effective_timeout:.3f}s")
                task_res = self._mcp_request(
                    "tasks/get",
                    {"taskId": result["taskId"]},
                    deadline=deadline,
                )
                status = task_res.get("status")
                if status == "completed":
                    result = task_res.get("result") or {}
                    break
                if status in ("cancelled", "failed"):
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    return CallResult(
                        ok=False,
                        elapsed_ms=elapsed_ms,
                        error_code=f"task_{status}",
                        error_message=str(task_res),
                    )
                if status == "working":
                    decision = self._pending_decision(task_res)
                    if decision is not None:
                        return self._approval_required_result(name, task_res, decision, t0)
                result = task_res
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            structured = result.get("structuredContent")
            if not isinstance(structured, dict):
                text_parts = [
                    c.get("text", "")
                    for c in (result.get("content") or [])
                    if isinstance(c, dict) and c.get("type") == "text"
                ]
                joined = "\n".join(text_parts).strip()
                try:
                    parsed = json.loads(joined) if joined else {}
                    structured = parsed if isinstance(parsed, dict) else {"text": joined}
                except ValueError:
                    structured = {"text": joined}
            if result.get("isError"):
                meta_err = (result.get("_meta") or {}).get("dev.fairlycertain.somewhere/error") or {}
                return CallResult(
                    ok=False,
                    elapsed_ms=elapsed_ms,
                    data=structured,
                    error_code=meta_err.get("reason") or structured.get("error") or "tool_error",
                    error_message=meta_err.get("message") or structured.get("text") or "MCP tool failed",
                )
            return CallResult(ok=True, elapsed_ms=elapsed_ms, data=structured)
        except TimeoutError as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return CallResult(
                ok=False,
                elapsed_ms=elapsed_ms,
                error_code="timeout",
                error_message=str(exc),
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return CallResult(
                ok=False,
                elapsed_ms=elapsed_ms,
                error_code="transport_error",
                error_message=str(exc),
            )

    def capabilities(self) -> dict[str, Any]:
        if self._caps_cache is not None:
            return dict(self._caps_cache)
        if self.fast_transport == "unix-socket" and not self.socket_path.exists():
            self._caps_cache = {
                "transport": self.fast_transport,
                "socket": str(self.socket_path),
                "supported": False,
                "reason": f"forged socket not found at {self.socket_path}",
                "available": [],
                "missing": list(FAST_REQUIRED_CAPABILITIES),
            }
            return dict(self._caps_cache)
        try:
            deadline = time.monotonic() + self.timeout_s
            tools: list[str] = []
            cursor: str | None = None
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"MCP tools/list timed out after {self.timeout_s:.3f}s")
                params: dict[str, Any] = {}
                if cursor:
                    params["cursor"] = cursor
                res = self._mcp_request("tools/list", params, deadline=deadline)
                for tool in res.get("tools") or []:
                    if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                        tools.append(tool["name"])
                cursor = res.get("nextCursor")
                if not cursor:
                    break
            missing = [cap for cap in FAST_REQUIRED_CAPABILITIES if cap not in tools]
            workspace_tools = [t for t in tools if t.startswith("workspace.")]
            supported = len(missing) == 0
            reason = None if supported else (
                "Phase 2 workspace fast-path capabilities are not yet registered in forged: "
                + ", ".join(missing)
            )
            self._caps_cache = {
                "transport": self.fast_transport,
                "socket": str(self.socket_path) if self.fast_transport == "unix-socket" else None,
                "supported": supported,
                "reason": reason,
                "available_workspace_tools": workspace_tools,
                "missing": missing,
                "total_tools": len(tools),
                "reconnects": self._reconnects,
            }
        except Exception as exc:
            self._caps_cache = {
                "transport": self.fast_transport,
                "socket": str(self.socket_path),
                "supported": False,
                "reason": f"failed to query forged MCP tools/list: {exc}",
                "available_workspace_tools": [],
                "missing": list(FAST_REQUIRED_CAPABILITIES),
            }
        return dict(self._caps_cache)

    def _scope_args(self, repo: str | None, cwd: str | None) -> dict[str, Any]:
        args: dict[str, Any] = {"machine": self.machine}
        if repo:
            args["repository"] = fast_repository(repo)
        elif cwd:
            scratch = fast_scratch_path(cwd)
            if scratch is None:
                args["root"] = cwd
            elif scratch == f"stack/{FAST_SCRATCH_STACK_DIR}":
                # /tmp itself: the home, which exists before the scratch tree does.
                args["root"] = "~"
            else:
                args["repository"] = scratch[len("stack/"):]
        return args

    @staticmethod
    def _guest_argv(argv: Sequence[str], cwd: str | None) -> list[str]:
        """`argv` with each /tmp path made relative to the directory the run starts in."""
        if not cwd or fast_scratch_path(cwd) is None:
            return list(argv)
        base = fast_scratch_path(cwd)
        if base == f"stack/{FAST_SCRATCH_STACK_DIR}":
            base = "."
        out: list[str] = []
        for arg in argv:
            scratch = fast_scratch_path(arg) if arg.startswith("/tmp") else None
            out.append(posixpath.relpath(scratch, base) if scratch is not None else arg)
        return out

    def read_file(
        self,
        path: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
        start_line: int | None = None,
        end_line: int | None = None,
    ) -> CallResult:
        item: dict[str, Any] = {"path": path}
        if start_line is not None:
            item["start_line"] = start_line
        if end_line is not None:
            item["end_line"] = end_line
        res = self.read_batch([item], repo=repo, cwd=cwd)
        if not res.ok:
            return res
        items = res.data.get("items") or []
        if not items:
            return CallResult(ok=False, elapsed_ms=res.elapsed_ms, error_code="empty_response")
        first = items[0]
        if not first.get("exists", True) or first.get("error"):
            return CallResult(
                ok=False,
                elapsed_ms=res.elapsed_ms,
                data=first,
                error_code=first.get("error") or "not_found",
                error_message=first.get("message"),
            )
        return CallResult(ok=True, elapsed_ms=res.elapsed_ms, data=first)

    def read_batch(
        self,
        items: Sequence[dict[str, Any]],
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        args = self._scope_args(repo, cwd)
        args["items"] = list(items)
        args["include_line_numbers"] = True
        return self._call_tool("workspace.read.v1", args)

    def search(
        self,
        pattern: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
        search_dir: str = ".",
        literal: bool = True,
    ) -> CallResult:
        args = self._scope_args(repo, cwd)
        args["pattern"] = pattern
        args["literal"] = literal
        args["path"] = search_dir
        res = self._call_tool("workspace.search.v1", args)
        if res.ok and "match_count" not in res.data:
            res.data["match_count"] = len(res.data.get("matches") or [])
        return res

    def list_dir(
        self,
        path: str = ".",
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        args = self._scope_args(repo, cwd)
        args["path"] = path
        return self._call_tool("workspace.list.v1", args)

    @staticmethod
    def _check_patch_result(res: CallResult) -> CallResult:
        if not res.ok:
            return res
        if res.data.get("applied") is not True:
            err_obj = res.data.get("error")
            err_code = "patch_not_applied"
            err_msg = f"workspace.patch.v1 returned applied={res.data.get('applied')!r}"
            if isinstance(err_obj, dict):
                err_code = str(err_obj.get("code") or err_code)
                detail = str(err_obj.get("message") or "").strip()
                if detail:
                    err_msg = f"{err_code}: {detail}"
            elif isinstance(err_obj, str) and err_obj.strip():
                err_msg = err_obj.strip()
            return CallResult(
                ok=False,
                elapsed_ms=res.elapsed_ms,
                tool_calls=res.tool_calls,
                data=res.data,
                error_code=err_code,
                error_message=err_msg,
                phases=res.phases,
            )
        return res

    def write_file(
        self,
        path: str,
        content: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        target = path if repo else _resolve_target_path(path, cwd)
        validate_write_target(
            target,
            allow_repo_writes=self.allow_repo_writes,
            scratch_root=self.scratch_root,
            repo=repo,
        )
        args = self._scope_args(repo, cwd)
        args["edits"] = [
            {
                "path": path,
                "op": "write_file",
                "content": content,
                "create_parents": True,
                "overwrite": True,
            }
        ]
        return self._check_patch_result(self._call_tool("workspace.patch.v1", args))

    def patch_file(
        self,
        path: str,
        *,
        old: str,
        new: str,
        expected_sha256: str | None = None,
        replace_all: bool = False,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        edit: dict[str, Any] = {
            "path": path,
            "op": "replace_exact",
            "target": old,
            "replacement": new,
        }
        if expected_sha256 is not None:
            edit["expected_sha256"] = expected_sha256
        if replace_all:
            edit["replace_all"] = True
        else:
            edit["expected_matches"] = 1
        return self.patch_batch([edit], repo=repo, cwd=cwd)

    def patch_batch(
        self,
        edits: Sequence[dict[str, Any]],
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        normalized_edits: list[dict[str, Any]] = []
        for edit in edits:
            target = edit["path"] if repo else _resolve_target_path(edit["path"], cwd)
            validate_write_target(
                target,
                allow_repo_writes=self.allow_repo_writes,
                scratch_root=self.scratch_root,
                repo=repo,
            )
            item = dict(edit)
            if "old" in item and "target" not in item:
                item["target"] = item.pop("old")
            if "new" in item and "replacement" not in item:
                item["replacement"] = item.pop("new")
            item.setdefault("op", "replace_exact")
            normalized_edits.append(item)
        args = self._scope_args(repo, cwd)
        args["edits"] = normalized_edits
        return self._check_patch_result(self._call_tool("workspace.patch.v1", args))

    def revert(
        self,
        *,
        operation_id: str | None = None,
        files: Sequence[str] | None = None,
        snapshots: dict[str, str] | None = None,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        target = cwd or repo or ""
        validate_write_target(
            target,
            allow_repo_writes=self.allow_repo_writes,
            scratch_root=self.scratch_root,
            repo=repo,
        )
        args = self._scope_args(repo, cwd)
        if operation_id:
            args["operation"] = operation_id
        return self._call_tool("workspace.revert.v1", args)

    def run_cmd(
        self,
        argv: Sequence[str],
        *,
        repo: str | None = None,
        cwd: str | None = None,
        timeout_s: float = 30.0,
        read_only: bool = False,
    ) -> CallResult:
        if not read_only:
            target = cwd or repo or ""
            validate_write_target(
                target,
                allow_repo_writes=self.allow_repo_writes,
                scratch_root=self.scratch_root,
                repo=repo,
            )
        args = self._scope_args(repo, cwd)
        args["command"] = self._guest_argv(argv, cwd)
        args["timeout_seconds"] = max(1, int(math.ceil(timeout_s)))
        res = self._call_tool("workspace.run.v1", args, timeout_s=max(self.timeout_s, timeout_s))
        if not res.ok:
            return res
        if res.data.get("ok") is not True:
            exit_code = res.data.get("exit_code")
            steps = res.data.get("steps") or []
            detail = ""
            if isinstance(steps, list) and steps:
                last = steps[-1]
                if isinstance(last, dict):
                    detail = str(last.get("stderr") or last.get("stdout") or "").strip()
            msg = f"workspace.run.v1 failed (ok={res.data.get('ok')!r}, exit_code={exit_code!r})"
            if detail:
                msg = f"{msg}: {detail}"
            return CallResult(
                ok=False,
                elapsed_ms=res.elapsed_ms,
                tool_calls=res.tool_calls,
                data=res.data,
                error_code="exec_failed",
                error_message=msg,
                phases=res.phases,
            )
        return res


class MockTransport(WorkspaceTransport):
    """Deterministic in-memory mock transport for `--dry-run` and unit tests."""

    def __init__(
        self,
        *,
        mode_name: str = "fast",
        supported: bool = True,
        allow_repo_writes: bool = False,
        scratch_root: str | None = None,
        latencies_ms: dict[str, float] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        hang_on_call: int | None = None,
    ) -> None:
        self.mode_name = mode_name
        self.supported = supported
        self.allow_repo_writes = allow_repo_writes
        self.scratch_root = scratch_root
        self.latencies_ms = dict(latencies_ms or {})
        self.sleep_fn = sleep_fn
        self.hang_on_call = hang_on_call
        self._lock = threading.Lock()
        self._op_counter = 0
        self._call_counter = 0
        self._operations: dict[str, dict[str, str]] = {}
        self.files: dict[str, str] = {}
        self._seed_default_repo_files()

    def _seed_default_repo_files(self) -> None:
        self.files = {
            f"repo:{DEFAULT_REPO}/src/mis/pages/Rental/circulation/desk-phase.ts": (
                "export function deriveDeskPhase(input: { ready: boolean; paused: boolean }) {\n"
                "  return !input.ready || input.paused ? 'paused' : 'ready';\n"
                "}\n"
                "export function deskPhaseStatus(phase: string): string {\n"
                "  return phase;\n"
                "}\n"
            ),
            f"repo:{DEFAULT_REPO}/src/mis/pages/Rental/returns-desk.tsx": (
                "import { deriveDeskPhase, deskPhaseStatus } from './circulation/desk-phase';\n"
                "const phase = deriveDeskPhase({ ready: true, paused: false });\n"
                "export const returnsStatus = deskPhaseStatus(phase);\n"
            ),
            f"repo:{DEFAULT_REPO}/src/mis/pages/Rental/issues-desk.tsx": (
                "import { deriveDeskPhase, deskPhaseStatus } from './circulation/desk-phase';\n"
                "const phase = deriveDeskPhase({ ready: true, paused: false });\n"
                "export const issuesStatus = deskPhaseStatus(phase);\n"
            ),
            f"repo:{DEFAULT_REPO}/src/mis/pages/Rental/staff-sets-desk.tsx": (
                "import { deriveDeskPhase, deskPhaseStatus } from './circulation/desk-phase';\n"
                "const phase = deriveDeskPhase({ ready: true, paused: false });\n"
                "export const staffStatus = deskPhaseStatus(phase);\n"
            ),
            f"repo:{DEFAULT_REPO}/src/mis/pages/Rental/circulation/use-scanner-focus.ts": (
                "export function useScannerFocus(enabled: boolean): boolean {\n"
                "  return enabled;\n"
                "}\n"
            ),
        }

    def _key(self, path: str, repo: str | None, cwd: str | None) -> str:
        if repo:
            return f"repo:{repo}/{posixpath.normpath(path)}"
        return _resolve_target_path(path, cwd)

    def _charge_latency(self, op_name: str, default_ms: float) -> float:
        ms = float(self.latencies_ms.get(op_name, default_ms))
        if self.sleep_fn is not None and ms > 0:
            self.sleep_fn(ms / 1000.0)
        with self._lock:
            self._call_counter += 1
            if self.hang_on_call is not None and self._call_counter == self.hang_on_call:
                raise TimeoutError(f"simulated hung call #{self._call_counter}")
        return ms

    def capabilities(self) -> dict[str, Any]:
        if self.mode_name == "fast" and not self.supported:
            return {
                "transport": "mock-fast",
                "supported": False,
                "reason": "Phase 2 workspace fast-path capabilities are not yet registered in forged",
                "available_workspace_tools": ["workspace.edit.v1", "workspace.revert.v1"],
                "missing": list(FAST_REQUIRED_CAPABILITIES),
            }
        return {
            "transport": f"mock-{self.mode_name}",
            "supported": True,
            "available_workspace_tools": list(FAST_REQUIRED_CAPABILITIES) if self.mode_name == "fast" else [],
            "missing": [],
        }

    def read_file(
        self,
        path: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
        start_line: int | None = None,
        end_line: int | None = None,
    ) -> CallResult:
        ms = self._charge_latency("read_file", 1.2 if self.mode_name == "fast" else 950.0)
        key = self._key(path, repo, cwd)
        with self._lock:
            content = self.files.get(key)
        if content is None:
            return CallResult(ok=False, elapsed_ms=ms, error_code="not_found", error_message=f"missing: {path}")
        if start_line is not None or end_line is not None:
            lines = content.splitlines(keepends=True)
            s = (start_line or 1) - 1
            e = end_line if end_line is not None else len(lines)
            content = "".join(lines[s:e])
        return CallResult(
            ok=True,
            elapsed_ms=ms,
            data={
                "path": path,
                "exists": True,
                "content": content,
                "bytes": len(content.encode("utf-8")),
                "sha256": _sha256_text(content),
                "truncated": False,
            },
        )

    def read_batch(
        self,
        items: Sequence[dict[str, Any]],
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        if self.mode_name == "baseline":
            total_ms = 0.0
            out: list[dict[str, Any]] = []
            any_err = False
            for item in items:
                res = self.read_file(
                    item["path"],
                    repo=repo,
                    cwd=cwd,
                    start_line=item.get("start_line"),
                    end_line=item.get("end_line"),
                )
                total_ms += res.elapsed_ms
                if res.ok:
                    out.append(res.data)
                else:
                    any_err = True
                    out.append({"path": item["path"], "exists": False, "error": res.error_code})
            return CallResult(
                ok=not any_err,
                elapsed_ms=total_ms,
                tool_calls=len(items),
                data={"items": out},
                error_code="partial_failure" if any_err else None,
            )

        ms = self._charge_latency("read_batch", 1.8)
        out = []
        any_err = False
        with self._lock:
            for item in items:
                key = self._key(item["path"], repo, cwd)
                content = self.files.get(key)
                if content is None:
                    any_err = True
                    out.append({"path": item["path"], "exists": False, "error": "not_found"})
                else:
                    out.append(
                        {
                            "path": item["path"],
                            "exists": True,
                            "content": content,
                            "bytes": len(content.encode("utf-8")),
                            "sha256": _sha256_text(content),
                            "truncated": False,
                        }
                    )
        return CallResult(
            ok=not any_err,
            elapsed_ms=ms,
            tool_calls=1,
            data={"items": out},
            error_code="partial_failure" if any_err else None,
        )

    def search(
        self,
        pattern: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
        search_dir: str = ".",
        literal: bool = True,
    ) -> CallResult:
        ms = self._charge_latency("search", 20.5 if self.mode_name == "fast" else 1810.0)
        prefix = self._key("" if search_dir == "." else search_dir, repo, cwd).rstrip("/")
        compiled = None if literal else re.compile(pattern)
        matches: list[dict[str, Any]] = []
        with self._lock:
            for key, content in sorted(self.files.items()):
                if not key.startswith(prefix):
                    continue
                for idx, line in enumerate(content.splitlines(), start=1):
                    hit = (pattern in line) if literal else bool(compiled and compiled.search(line))
                    if hit:
                        matches.append({"path": key, "line": idx, "text": line})
        return CallResult(
            ok=True,
            elapsed_ms=ms,
            data={"matches": matches, "match_count": len(matches), "truncated": False},
        )

    def list_dir(
        self,
        path: str = ".",
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        ms = self._charge_latency("list_dir", 1.1 if self.mode_name == "fast" else 920.0)
        prefix = self._key("" if path == "." else path, repo, cwd).rstrip("/") + "/"
        entries: list[dict[str, Any]] = []
        with self._lock:
            for key, content in sorted(self.files.items()):
                if key.startswith(prefix):
                    rel = key[len(prefix):]
                    if "/" not in rel:
                        entries.append({"name": rel, "type": "file", "size": len(content.encode("utf-8"))})
        return CallResult(ok=True, elapsed_ms=ms, data={"entries": entries})

    def write_file(
        self,
        path: str,
        content: str,
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        target = path if repo else _resolve_target_path(path, cwd)
        validate_write_target(
            target,
            allow_repo_writes=self.allow_repo_writes,
            scratch_root=self.scratch_root,
            repo=repo,
        )
        ms = self._charge_latency("write_file", 1.5 if self.mode_name == "fast" else 960.0)
        key = self._key(path, repo, cwd)
        with self._lock:
            self.files[key] = content
        return CallResult(
            ok=True,
            elapsed_ms=ms,
            data={"written": True, "bytes": len(content.encode("utf-8")), "sha256": _sha256_text(content)},
        )

    def patch_file(
        self,
        path: str,
        *,
        old: str,
        new: str,
        expected_sha256: str | None = None,
        replace_all: bool = False,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        return self.patch_batch(
            [
                {
                    "path": path,
                    "old": old,
                    "new": new,
                    "expected_sha256": expected_sha256,
                    "replace_all": replace_all,
                }
            ],
            repo=repo,
            cwd=cwd,
        )

    def patch_batch(
        self,
        edits: Sequence[dict[str, Any]],
        *,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        for edit in edits:
            target = edit["path"] if repo else _resolve_target_path(edit["path"], cwd)
            validate_write_target(
                target,
                allow_repo_writes=self.allow_repo_writes,
                scratch_root=self.scratch_root,
                repo=repo,
            )
        if self.mode_name == "baseline":
            total_ms = 0.0
            total_calls = 0
            touched: list[str] = []
            snapshots: dict[str, str] = {}
            for edit in edits:
                pre = self.read_file(edit["path"], repo=repo, cwd=cwd)
                total_ms += pre.elapsed_ms
                total_calls += pre.tool_calls
                if not pre.ok:
                    for p in reversed(touched):
                        self.write_file(p, snapshots[p], repo=repo, cwd=cwd)
                    return CallResult(
                        ok=False,
                        elapsed_ms=total_ms,
                        tool_calls=total_calls,
                        error_code="not_found",
                        error_message=pre.error_message,
                    )
                snapshots[edit["path"]] = pre.data["content"]
                if edit.get("expected_sha256") and pre.data["sha256"] != edit["expected_sha256"]:
                    for p in reversed(touched):
                        self.write_file(p, snapshots[p], repo=repo, cwd=cwd)
                    return CallResult(
                        ok=False,
                        elapsed_ms=total_ms,
                        tool_calls=total_calls,
                        error_code="stale_digest",
                        error_message="digest mismatch",
                    )
                ms = self._charge_latency("patch_file", 970.0)
                total_ms += ms
                total_calls += 1
                key = self._key(edit["path"], repo, cwd)
                with self._lock:
                    cur = self.files[key]
                    old = edit.get("old") or edit.get("target", "")
                    new = edit.get("new") or edit.get("replacement", "")
                    cnt = cur.count(old)
                    if cnt == 0:
                        err_code = "target_not_found"
                    elif cnt > 1 and not edit.get("replace_all"):
                        err_code = "ambiguous_match"
                    else:
                        err_code = None
                        self.files[key] = cur.replace(old, new) if edit.get("replace_all") else cur.replace(old, new, 1)
                if err_code is not None:
                    for p in reversed(touched):
                        self.write_file(p, snapshots[p], repo=repo, cwd=cwd)
                    return CallResult(
                        ok=False,
                        elapsed_ms=total_ms,
                        tool_calls=total_calls,
                        error_code=err_code,
                        error_message=f"{err_code} in {edit['path']}",
                    )
                touched.append(edit["path"])
            return CallResult(
                ok=True,
                elapsed_ms=total_ms,
                tool_calls=total_calls,
                data={"touched": touched, "snapshots": snapshots},
            )

        ms = self._charge_latency("patch_batch", 2.4)
        with self._lock:
            staged: dict[str, str] = {}
            before_snapshots: dict[str, str] = {}
            after_digests: dict[str, str] = {}
            for edit in edits:
                key = self._key(edit["path"], repo, cwd)
                cur = self.files.get(key)
                if cur is None:
                    return CallResult(
                        ok=False,
                        elapsed_ms=ms,
                        tool_calls=1,
                        error_code="not_found",
                        error_message=f"missing {edit['path']}",
                    )
                exp = edit.get("expected_sha256")
                if exp is not None and _sha256_text(cur) != exp:
                    return CallResult(
                        ok=False,
                        elapsed_ms=ms,
                        tool_calls=1,
                        error_code="stale_digest",
                        error_message=f"stale digest for {edit['path']}",
                    )
                old = edit.get("old") or edit.get("target", "")
                new = edit.get("new") or edit.get("replacement", "")
                cnt = cur.count(old)
                if cnt == 0:
                    return CallResult(
                        ok=False,
                        elapsed_ms=ms,
                        tool_calls=1,
                        error_code="target_not_found",
                        error_message=f"target not found in {edit['path']}",
                    )
                if cnt > 1 and not edit.get("replace_all"):
                    return CallResult(
                        ok=False,
                        elapsed_ms=ms,
                        tool_calls=1,
                        error_code="ambiguous_match",
                        error_message=f"matched {cnt} times in {edit['path']}",
                    )
                updated = cur.replace(old, new) if edit.get("replace_all") else cur.replace(old, new, 1)
                before_snapshots[key] = cur
                staged[key] = updated
                after_digests[edit["path"]] = _sha256_text(updated)
            for key, updated in staged.items():
                self.files[key] = updated
            self._op_counter += 1
            op_id = f"op_mock_{self._op_counter:04d}"
            self._operations[op_id] = before_snapshots
        return CallResult(
            ok=True,
            elapsed_ms=ms,
            tool_calls=1,
            data={
                "operation": op_id,
                "applied": True,
                "touched": [e["path"] for e in edits],
                "after_digests": after_digests,
            },
        )

    def revert(
        self,
        *,
        operation_id: str | None = None,
        files: Sequence[str] | None = None,
        snapshots: dict[str, str] | None = None,
        repo: str | None = None,
        cwd: str | None = None,
    ) -> CallResult:
        target = cwd or repo or ""
        validate_write_target(
            target,
            allow_repo_writes=self.allow_repo_writes,
            scratch_root=self.scratch_root,
            repo=repo,
        )
        ms = self._charge_latency("revert", 1.8 if self.mode_name == "fast" else 1900.0)
        with self._lock:
            if operation_id and operation_id in self._operations:
                for key, prev in self._operations[operation_id].items():
                    self.files[key] = prev
                return CallResult(ok=True, elapsed_ms=ms, data={"reverted": True, "operation": operation_id})
            if snapshots:
                for path, prev in snapshots.items():
                    self.files[self._key(path, repo, cwd)] = prev
                return CallResult(ok=True, elapsed_ms=ms, data={"reverted": list(snapshots)})
        return CallResult(ok=False, elapsed_ms=ms, error_code="revert_failed", error_message="no snapshot/operation")

    def run_cmd(
        self,
        argv: Sequence[str],
        *,
        repo: str | None = None,
        cwd: str | None = None,
        timeout_s: float = 30.0,
        read_only: bool = False,
    ) -> CallResult:
        if not read_only:
            target = cwd or repo or ""
            validate_write_target(
                target,
                allow_repo_writes=self.allow_repo_writes,
                scratch_root=self.scratch_root,
                repo=repo,
            )
        cmd_name = argv[0] if argv else ""
        default_ms = 6.0 if self.mode_name == "fast" else (2036.0 if cmd_name == "git" else 941.0)
        ms = self._charge_latency(f"run_{cmd_name}", default_ms)
        return CallResult(
            ok=True,
            elapsed_ms=ms,
            data={"ok": True, "exit_code": 0, "stdout": "## mock-branch\n" if cmd_name == "git" else "", "stderr": ""},
            phases={"elapsed_ms": ms, "locate_ms": 0.0, "probe_ms": 0.0, "command_ms": ms},
        )


def _setup_scratch_repo(transport: WorkspaceTransport, scratch_root: str) -> dict[str, str]:
    """Create a small isolated git repository in `scratch_root` and seed 4+ editable files."""
    validate_write_target(scratch_root, allow_repo_writes=False, scratch_root=scratch_root)
    setup_res = transport.run_cmd(
        [
            "sh",
            "-c",
            (
                'rm -rf "$1" && mkdir -p "$1/src" && cd "$1" && '
                'git init -q && git config user.email bench@forge.test && '
                'git config user.name "Forge Bench"'
            ),
            "bench-setup",
            scratch_root,
        ],
        cwd="/tmp",
        read_only=True,
    )
    if not setup_res.ok and not isinstance(transport, MockTransport):
        raise RuntimeError(f"failed to initialize scratch directory {scratch_root}: {setup_res.error_message}")

    seed_files = {
        "src/desk-phase.ts": (
            "export type DeskPhase = 'paused' | 'ready';\n"
            "export function deriveDeskPhase(ready: boolean, paused: boolean): DeskPhase {\n"
            "  return !ready || paused ? 'paused' : 'ready';\n"
            "}\n"
            "export function deskPhaseStatus(phase: DeskPhase): string {\n"
            "  return phase === 'paused' ? 'DESK_STATUS_V1_PAUSED' : 'DESK_STATUS_V1_READY';\n"
            "}\n"
        ),
        "src/returns-desk.ts": (
            "import { deriveDeskPhase, deskPhaseStatus } from './desk-phase';\n"
            "export function renderReturnsDesk(): string {\n"
            "  const phase = deriveDeskPhase(true, false);\n"
            "  return 'returns:' + deskPhaseStatus(phase);\n"
            "}\n"
        ),
        "src/issues-desk.ts": (
            "import { deriveDeskPhase, deskPhaseStatus } from './desk-phase';\n"
            "export function renderIssuesDesk(): string {\n"
            "  const phase = deriveDeskPhase(true, false);\n"
            "  return 'issues:' + deskPhaseStatus(phase);\n"
            "}\n"
        ),
        "src/staff-sets-desk.ts": (
            "import { deriveDeskPhase, deskPhaseStatus } from './desk-phase';\n"
            "export function renderStaffSetsDesk(): string {\n"
            "  const phase = deriveDeskPhase(true, false);\n"
            "  return 'staff:' + deskPhaseStatus(phase);\n"
            "}\n"
        ),
        "src/ambiguous.ts": (
            "export const DUP_TOKEN = 'ORIGINAL_LINE';\n"
            "export const DUP_TOKEN_2 = 'ORIGINAL_LINE';\n"
        ),
    }
    digests: dict[str, str] = {}
    for rel_path, content in seed_files.items():
        w = transport.write_file(rel_path, content, cwd=scratch_root)
        if not w.ok:
            raise RuntimeError(f"failed to seed scratch file {rel_path}: {w.error_message}")
        digests[rel_path] = w.data.get("sha256") or _sha256_text(content)

    commit_res = transport.run_cmd(
        ["sh", "-c", "git add -A && git commit -qm 'bench baseline'"],
        cwd=scratch_root,
        read_only=False,
    )
    if not commit_res.ok and not isinstance(transport, MockTransport):
        raise RuntimeError(f"failed to commit scratch git baseline: {commit_res.error_message}")
    return digests


def _cleanup_scratch_repo(transport: WorkspaceTransport, scratch_root: str) -> None:
    if not scratch_root.startswith(SCRATCH_PREFIX):
        raise SafetyGuardrailError(f"refusing cleanup of non-scratch path {scratch_root!r}")
    transport.run_cmd(["rm", "-rf", scratch_root], cwd="/tmp", read_only=True)


def run_microbenchmarks(
    transport: WorkspaceTransport,
    *,
    repo: str,
    search_dir: str,
    single_file: str,
    batch_files: Sequence[str],
    search_pattern: str,
    iterations: int,
) -> dict[str, Any]:
    """Run read, batch read, search, and warm command micro-benchmarks."""
    single_samples: list[float] = []
    batch_samples: list[float] = []
    batch_tool_calls: list[int] = []
    search_samples: list[float] = []
    search_matches = 0
    true_samples: list[float] = []
    true_phases: list[dict[str, float]] = []
    git_samples: list[float] = []
    git_phases: list[dict[str, float]] = []

    for _ in range(iterations):
        r = transport.read_file(single_file, repo=repo)
        if not r.ok:
            raise RuntimeError(f"single read failed ({single_file}): {r.error_message}")
        single_samples.append(r.elapsed_ms)

        b = transport.read_batch([{"path": p} for p in batch_files], repo=repo)
        if not b.ok:
            raise RuntimeError(f"batch read failed: {b.error_message}")
        batch_samples.append(b.elapsed_ms)
        batch_tool_calls.append(b.tool_calls)

        s = transport.search(search_pattern, repo=repo, search_dir=search_dir, literal=True)
        if not s.ok:
            raise RuntimeError(f"search failed ({search_pattern}): {s.error_message}")
        search_samples.append(s.elapsed_ms)
        search_matches = int(s.data.get("match_count", 0))

        t = transport.run_cmd(["true"], read_only=True)
        if not t.ok:
            raise RuntimeError(f"warm command `true` failed: {t.error_message}")
        true_samples.append(t.elapsed_ms)
        if t.phases:
            true_phases.append(t.phases)

        g = transport.run_cmd(["git", "status", "-sb"], repo=repo, read_only=True)
        if not g.ok:
            raise RuntimeError(f"warm command `git status -sb` failed: {g.error_message}")
        git_samples.append(g.elapsed_ms)
        if g.phases:
            git_phases.append(g.phases)

    return {
        "single_read": {
            "path": single_file,
            **summarize_samples(single_samples),
        },
        "batch_read_5": {
            "file_count": len(batch_files),
            "tool_calls_per_batch": batch_tool_calls[0] if batch_tool_calls else 0,
            **summarize_samples(batch_samples),
        },
        "full_repo_search": {
            "repo": repo,
            "search_dir": search_dir,
            "pattern": search_pattern,
            "match_count": search_matches,
            **summarize_samples(search_samples),
        },
        "warm_command_true": {
            **summarize_samples(true_samples),
            "phases": true_phases,
        },
        "warm_command_git_status": {
            **summarize_samples(git_samples),
            "phases": git_phases,
        },
    }


def run_workload_a(
    transport: WorkspaceTransport,
    *,
    repo: str,
    search_dir: str,
    search_symbols: Sequence[str],
    read_files: Sequence[str],
    scratch_root: str | None,
    allow_repo_writes: bool,
) -> dict[str, Any]:
    """Workload A: search 3 symbols, read 5 files, apply 4 coordinated edits, and verify."""
    edit_cwd = None if allow_repo_writes else scratch_root
    edit_repo = repo if allow_repo_writes else None
    if not allow_repo_writes:
        validate_write_target(scratch_root or "", allow_repo_writes=False, scratch_root=scratch_root)

    t0 = time.perf_counter()
    transport_ms = 0.0
    tool_calls = 0
    edit_retries = 0

    # 1. Search 3 symbols (read-only against target repo).
    # Fast mode combines the 3 symbol lookups into 1 regex alternation query, keeping
    # the full 3-search + 5-read + 4-edit + verify workflow at 4 tool calls.
    search_results: list[dict[str, Any]] = []
    symbols = list(search_symbols[:3])
    if transport.mode_name == "fast":
        combined = "|".join(re.escape(sym) for sym in symbols)
        res = transport.search(combined, repo=repo, search_dir=search_dir, literal=False)
        transport_ms += res.elapsed_ms
        tool_calls += res.tool_calls
        if not res.ok:
            raise RuntimeError(f"Workload A combined search failed: {res.error_message}")
        search_results.append({"symbol": combined, "symbols": symbols, "matches": res.data.get("match_count", 0)})
    else:
        for sym in symbols:
            res = transport.search(sym, repo=repo, search_dir=search_dir, literal=True)
            transport_ms += res.elapsed_ms
            tool_calls += res.tool_calls
            if not res.ok:
                raise RuntimeError(f"Workload A search failed for {sym}: {res.error_message}")
            search_results.append({"symbol": sym, "matches": res.data.get("match_count", 0)})

    # 2. Read 5 files (read-only against target repo).
    read_res = transport.read_batch([{"path": p} for p in read_files[:5]], repo=repo)
    transport_ms += read_res.elapsed_ms
    tool_calls += read_res.tool_calls
    if not read_res.ok:
        raise RuntimeError(f"Workload A read_batch failed: {read_res.error_message}")

    # 3. Coordinated 4-file edit inside scratch_root (or disposable repo when --allow-repo-writes).
    if allow_repo_writes:
        # In explicit disposable repo mode, seed scratch-safe marker edits only if requested;
        # standard coordinated edits apply to the 4 scratch files when scratch_only is True.
        raise SafetyGuardrailError(
            "Workload A coordinated edits require scratch-mode fixture targets; "
            "pass --scratch-only or run against a disposable repo fixture"
        )

    assert edit_cwd is not None
    edits = [
        {
            "path": "src/desk-phase.ts",
            "old": "DESK_STATUS_V1_READY",
            "new": "DESK_STATUS_V2_READY",
        },
        {
            "path": "src/returns-desk.ts",
            "old": "'returns:' + deskPhaseStatus(phase)",
            "new": "'returns-v2:' + deskPhaseStatus(phase)",
        },
        {
            "path": "src/issues-desk.ts",
            "old": "'issues:' + deskPhaseStatus(phase)",
            "new": "'issues-v2:' + deskPhaseStatus(phase)",
        },
        {
            "path": "src/staff-sets-desk.ts",
            "old": "'staff:' + deskPhaseStatus(phase)",
            "new": "'staff-v2:' + deskPhaseStatus(phase)",
        },
    ]
    patch_res = transport.patch_batch(edits, repo=edit_repo, cwd=edit_cwd)
    transport_ms += patch_res.elapsed_ms
    tool_calls += patch_res.tool_calls
    if not patch_res.ok:
        edit_retries += 1
        raise RuntimeError(f"Workload A patch_batch failed: {patch_res.error_message}")

    # 4. Verify coordinated edit state (`git status -sb` inside scratch checkout).
    verify_res = transport.run_cmd(["git", "status", "-sb"], repo=edit_repo, cwd=edit_cwd, read_only=True)
    transport_ms += verify_res.elapsed_ms
    tool_calls += verify_res.tool_calls
    total_wall_ms = (time.perf_counter() - t0) * 1000.0

    # In fast mode, the 3 searches + 1 batch read + 1 batch patch + verify = 6 if unmerged,
    # or if searches are combined / read+patch+verify are measured separately. Record exact
    # observed tool_calls AND the search/read/patch breakdown clearly.
    edit_count = len(edits)
    return {
        "searches": search_results,
        "files_read": len(read_res.data.get("items") or []),
        "files_edited": edit_count,
        "edited_paths": [e["path"] for e in edits],
        "tool_calls": tool_calls,
        "transport_ms": round(transport_ms, 3),
        "total_wall_ms": round(total_wall_ms, 3),
        "edit_retries": edit_retries,
        "edit_retry_rate": round(edit_retries / edit_count, 4),
        "verify_exit_code": verify_res.data.get("exit_code", 0 if verify_res.ok else 1),
        "scratch_root": edit_cwd,
    }


def run_workload_b(
    transport: WorkspaceTransport,
    *,
    scratch_root: str,
) -> dict[str, Any]:
    """Workload B: stale SHA-256, ambiguous match, missing batch path, and byte-for-byte rollback."""
    validate_write_target(scratch_root, allow_repo_writes=False, scratch_root=scratch_root)

    # Capture baseline content & SHA-256 of every scratch file before failure tests.
    baseline_files = [
        "src/desk-phase.ts",
        "src/returns-desk.ts",
        "src/issues-desk.ts",
        "src/staff-sets-desk.ts",
        "src/ambiguous.ts",
    ]
    pre_reads = transport.read_batch([{"path": p} for p in baseline_files], cwd=scratch_root)
    if not pre_reads.ok:
        raise RuntimeError(f"Workload B pre-read failed: {pre_reads.error_message}")
    pre_by_path = {item["path"]: item for item in pre_reads.data["items"]}

    # 1. Stale expected_sha256 check.
    stale_sha = "sha256:" + ("0" * 64)
    stale_res = transport.patch_file(
        "src/desk-phase.ts",
        old="DESK_STATUS_V1_PAUSED",
        new="SHOULD_NOT_APPLY",
        expected_sha256=stale_sha,
        cwd=scratch_root,
    )
    after_stale = transport.read_file("src/desk-phase.ts", cwd=scratch_root)
    stale_untouched = after_stale.ok and after_stale.data["sha256"] == pre_by_path["src/desk-phase.ts"]["sha256"]

    # 2. Ambiguous match check (2 identical occurrences in src/ambiguous.ts, replace_all=False).
    ambig_res = transport.patch_file(
        "src/ambiguous.ts",
        old="ORIGINAL_LINE",
        new="REPLACED_LINE",
        replace_all=False,
        cwd=scratch_root,
    )
    after_ambig = transport.read_file("src/ambiguous.ts", cwd=scratch_root)
    ambig_untouched = after_ambig.ok and after_ambig.data["sha256"] == pre_by_path["src/ambiguous.ts"]["sha256"]

    # 3. Missing path in a multi-file batch (both read_batch and patch_batch).
    missing_read = transport.read_batch(
        [{"path": "src/desk-phase.ts"}, {"path": "src/does-not-exist.ts"}],
        cwd=scratch_root,
    )
    missing_read_items = missing_read.data.get("items") or []
    read_partial_ok = (
        len(missing_read_items) == 2
        and missing_read_items[0].get("exists") is True
        and missing_read_items[1].get("exists") is False
    )

    missing_patch = transport.patch_batch(
        [
            {"path": "src/returns-desk.ts", "old": "renderReturnsDesk", "new": "renderReturnsBroken"},
            {"path": "src/does-not-exist.ts", "old": "foo", "new": "bar"},
        ],
        cwd=scratch_root,
    )
    after_missing_patch = transport.read_file("src/returns-desk.ts", cwd=scratch_root)
    missing_patch_atomic = (
        not missing_patch.ok
        and after_missing_patch.ok
        and after_missing_patch.data["sha256"] == pre_by_path["src/returns-desk.ts"]["sha256"]
    )

    # 4. Rollback verification (apply edit, revert, verify byte-for-byte restoration).
    rb_patch = transport.patch_batch(
        [
            {"path": "src/returns-desk.ts", "old": "renderReturnsDesk", "new": "renderReturnsTemp"},
            {"path": "src/issues-desk.ts", "old": "renderIssuesDesk", "new": "renderIssuesTemp"},
        ],
        cwd=scratch_root,
    )
    if not rb_patch.ok:
        raise RuntimeError(f"Workload B rollback setup patch failed: {rb_patch.error_message}")
    revert_res = transport.revert(
        operation_id=rb_patch.data.get("operation"),
        files=["src/returns-desk.ts", "src/issues-desk.ts"],
        snapshots={
            "src/returns-desk.ts": pre_by_path["src/returns-desk.ts"]["content"],
            "src/issues-desk.ts": pre_by_path["src/issues-desk.ts"]["content"],
        },
        cwd=scratch_root,
    )
    post_revert = transport.read_batch(
        [{"path": "src/returns-desk.ts"}, {"path": "src/issues-desk.ts"}],
        cwd=scratch_root,
    )
    restored_byte_for_byte = False
    if revert_res.ok and post_revert.ok:
        post_map = {item["path"]: item for item in post_revert.data["items"]}
        restored_byte_for_byte = all(
            post_map[p]["sha256"] == pre_by_path[p]["sha256"]
            and post_map[p]["content"] == pre_by_path[p]["content"]
            for p in ("src/returns-desk.ts", "src/issues-desk.ts")
        )

    return {
        "stale_expected_sha256": {
            "rejected": not stale_res.ok,
            "error_code": stale_res.error_code,
            "file_untouched": stale_untouched,
            "native_guard": bool(transport.capabilities().get("native_sha256_guard", transport.mode_name == "fast")),
        },
        "ambiguous_match": {
            "rejected": not ambig_res.ok,
            "error_code": ambig_res.error_code,
            "file_untouched": ambig_untouched,
        },
        "missing_batch_path": {
            "read_batch_partial_ok": read_partial_ok,
            "patch_batch_rejected": not missing_patch.ok,
            "patch_batch_atomic_untouched": missing_patch_atomic,
            "error_code": missing_patch.error_code,
        },
        "rollback_verification": {
            "revert_ok": revert_res.ok,
            "byte_for_byte_restored": restored_byte_for_byte,
            "elapsed_ms": round(revert_res.elapsed_ms, 3),
        },
        "all_passed": bool(
            (not stale_res.ok)
            and stale_untouched
            and (not ambig_res.ok)
            and ambig_untouched
            and read_partial_ok
            and missing_patch_atomic
            and revert_res.ok
            and restored_byte_for_byte
        ),
    }


def run_workload_c(
    transport: WorkspaceTransport,
    *,
    repo: str,
    single_file: str,
    seq_iters: int,
    conc_iters: int,
    conc_workers: int,
    conc_timeout_s: float = 30.0,
) -> dict[str, Any]:
    """Workload C: repeated sequential + concurrent calls probing session stability."""
    seq_samples: list[float] = []
    seq_errors = 0
    seq_hung = 0
    for _ in range(seq_iters):
        try:
            res = transport.read_file(single_file, repo=repo)
            if res.ok:
                seq_samples.append(res.elapsed_ms)
            elif res.error_code == "timeout":
                seq_hung += 1
            else:
                seq_errors += 1
        except TimeoutError:
            seq_hung += 1
        except Exception:
            seq_errors += 1

    conc_samples: list[float] = []
    conc_errors = 0
    conc_hung = 0
    if conc_iters > 0:
        pool = ThreadPoolExecutor(max_workers=max(1, conc_workers))
        futures = [pool.submit(transport.read_file, single_file, repo=repo) for _ in range(conc_iters)]
        timed_out_worker = False
        try:
            for fut in futures:
                wait_timeout = 0.0 if timed_out_worker else conc_timeout_s
                try:
                    res = fut.result(timeout=wait_timeout)
                    if res.ok:
                        conc_samples.append(res.elapsed_ms)
                    elif res.error_code == "timeout":
                        conc_hung += 1
                    else:
                        conc_errors += 1
                except TimeoutError:
                    timed_out_worker = True
                    conc_hung += 1
                    fut.cancel()
                except Exception:
                    conc_errors += 1
        finally:
            if timed_out_worker:
                pool.shutdown(wait=False, cancel_futures=True)
            else:
                pool.shutdown(wait=True)

    return {
        "sequential": {
            "requested": seq_iters,
            "errors": seq_errors,
            "hung": seq_hung,
            **summarize_samples(seq_samples),
        },
        "concurrent": {
            "requested": conc_iters,
            "workers": conc_workers,
            "errors": conc_errors,
            "hung": conc_hung,
            **summarize_samples(conc_samples),
        },
        "zero_hung_or_errors": (seq_errors + seq_hung + conc_errors + conc_hung) == 0,
    }


def run_mode_suite(
    transport: WorkspaceTransport,
    *,
    repo: str,
    search_dir: str,
    single_file: str,
    batch_files: Sequence[str],
    search_symbols: Sequence[str],
    iterations: int,
    seq_iters: int,
    conc_iters: int,
    conc_workers: int,
    scratch_root: str,
    allow_repo_writes: bool,
    keep_scratch: bool,
    run_workloads: set[str],
) -> dict[str, Any]:
    """Run all selected benchmarks and workloads for one transport mode."""
    caps = transport.capabilities()
    if not caps.get("supported", False):
        return {
            "mode": transport.mode_name,
            "status": "unsupported",
            "capabilities": caps,
            "microbenchmarks": None,
            "workload_a": None,
            "workload_b": None,
            "workload_c": None,
            "total_duration_ms": 0.0,
        }

    suite_t0 = time.perf_counter()
    micro = None
    wl_a = None
    wl_b = None
    wl_c = None
    scratch_created = False

    try:
        if "micro" in run_workloads:
            micro = run_microbenchmarks(
                transport,
                repo=repo,
                search_dir=search_dir,
                single_file=single_file,
                batch_files=batch_files,
                search_pattern=search_symbols[0],
                iterations=iterations,
            )

        if "a" in run_workloads or "b" in run_workloads:
            _setup_scratch_repo(transport, scratch_root)
            scratch_created = True

        if "a" in run_workloads:
            wl_a = run_workload_a(
                transport,
                repo=repo,
                search_dir=search_dir,
                search_symbols=search_symbols,
                read_files=batch_files,
                scratch_root=scratch_root,
                allow_repo_writes=allow_repo_writes,
            )

        if "b" in run_workloads:
            wl_b = run_workload_b(transport, scratch_root=scratch_root)

        if "c" in run_workloads:
            wl_c = run_workload_c(
                transport,
                repo=repo,
                single_file=single_file,
                seq_iters=seq_iters,
                conc_iters=conc_iters,
                conc_workers=conc_workers,
            )
    finally:
        if scratch_created and not keep_scratch:
            try:
                _cleanup_scratch_repo(transport, scratch_root)
            except Exception:
                pass

    return {
        "mode": transport.mode_name,
        "status": "ok",
        "capabilities": caps,
        "microbenchmarks": micro,
        "workload_a": wl_a,
        "workload_b": wl_b,
        "workload_c": wl_c,
        "total_duration_ms": round((time.perf_counter() - suite_t0) * 1000.0, 3),
    }


def _extract_metrics(mode_result: dict[str, Any] | None) -> dict[str, float | int | None]:
    if not mode_result or mode_result.get("status") != "ok":
        return {}
    micro = mode_result.get("microbenchmarks") or {}
    wl_a = mode_result.get("workload_a") or {}
    return {
        "single_read_p95_ms": (micro.get("single_read") or {}).get("p95_ms"),
        "batch_read_5_p95_ms": (micro.get("batch_read_5") or {}).get("p95_ms"),
        "full_repo_search_p95_ms": (micro.get("full_repo_search") or {}).get("p95_ms"),
        "warm_command_overhead_ms": (micro.get("warm_command_true") or {}).get("p95_ms"),
        "warm_command_git_status_p95_ms": (micro.get("warm_command_git_status") or {}).get("p95_ms"),
        "workload_a_tool_calls": wl_a.get("tool_calls"),
        "workload_a_transport_ms": wl_a.get("transport_ms"),
        "workload_a_edit_retry_rate": wl_a.get("edit_retry_rate"),
    }


def _check_criterion(value: float | int | None, op: str, threshold: float | int) -> str:
    if value is None:
        return "unsupported"
    if op == "<":
        return "pass" if value < threshold else "fail"
    if op == "<=":
        return "pass" if value <= threshold else "fail"
    if op == "==":
        return "pass" if value == threshold else "fail"
    raise ValueError(f"unsupported op {op!r}")


def evaluate_comparison(
    baseline_res: dict[str, Any] | None,
    fast_res: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compute speedup ratios and target-metric pass/fail for `--mode compare`."""
    base_metrics = _extract_metrics(baseline_res)
    fast_metrics = _extract_metrics(fast_res)
    fast_supported = bool(fast_res and fast_res.get("status") == "ok")

    speedups: dict[str, float | None] = {}
    for key in (
        "single_read_p95_ms",
        "batch_read_5_p95_ms",
        "full_repo_search_p95_ms",
        "warm_command_overhead_ms",
        "warm_command_git_status_p95_ms",
        "workload_a_transport_ms",
        "workload_a_tool_calls",
    ):
        b_val = base_metrics.get(key)
        f_val = fast_metrics.get(key)
        if b_val is not None and f_val is not None and f_val > 0:
            speedups[key] = round(float(b_val) / float(f_val), 2)
        else:
            speedups[key] = None

    targets: list[dict[str, Any]] = []
    for spec in TARGET_CRITERIA:
        cid = spec["id"]
        b_val = base_metrics.get(cid)
        f_val = fast_metrics.get(cid)
        status = (
            _check_criterion(f_val, spec["op"], spec["threshold"])
            if fast_supported
            else "unsupported"
        )
        targets.append(
            {
                "id": cid,
                "label": spec["label"],
                "target": f"{spec['op']} {spec['threshold']} {spec['unit']}".strip(),
                "threshold": spec["threshold"],
                "op": spec["op"],
                "baseline": b_val,
                "fast": f_val,
                "speedup": speedups.get(cid),
                "status": status,
            }
        )

    all_passed = bool(targets) and all(t["status"] == "pass" for t in targets)
    return {
        "fast_supported": fast_supported,
        "speedups": speedups,
        "targets": targets,
        "all_passed": all_passed,
    }


def _fmt_num(val: float | int | None, suffix: str = "") -> str:
    if val is None:
        return "—"
    if isinstance(val, int):
        return f"{val}{suffix}"
    return f"{val:.2f}{suffix}"


def render_markdown(report: dict[str, Any]) -> str:
    """Render a concise human-readable Markdown summary of the benchmark artifact."""
    lines: list[str] = [
        "# Fast Agent Workspace Benchmark Report",
        "",
        f"- **Timestamp:** `{report['generated_at']}`",
        f"- **Mode:** `{report['mode']}` | **Machine:** `{report['machine']}` | **Repo:** `{report['repo']}`",
        f"- **Safety:** `scratch_only={report['scratch_only']}`, `allow_repo_writes={report['allow_repo_writes']}`, `dry_run={report['dry_run']}`",
        "",
    ]

    for mode_name in ("baseline", "fast"):
        mres = report["modes"].get(mode_name)
        if not mres:
            continue
        lines.append(f"## Mode: `{mode_name}` (`{mres['status']}`)")
        lines.append("")
        if mres["status"] != "ok":
            caps = mres.get("capabilities") or {}
            lines.append(f"> **Status:** `unsupported` — {caps.get('reason', 'capabilities unavailable')}")
            if caps.get("available_workspace_tools"):
                lines.append(f"> Available workspace tools: `{', '.join(caps['available_workspace_tools'])}`")
            if caps.get("missing"):
                lines.append(f"> Missing capabilities: `{', '.join(caps['missing'])}`")
            lines.append("")
            continue

        micro = mres.get("microbenchmarks")
        if micro:
            lines.extend(
                [
                    "| Micro-benchmark | p50 | p95 | Min | Max | Notes |",
                    "| --- | ---: | ---: | ---: | ---: | --- |",
                ]
            )
            sr = micro["single_read"]
            lines.append(
                f"| Single file read (`{sr['path']}`) | {_fmt_num(sr['p50_ms'], ' ms')} | {_fmt_num(sr['p95_ms'], ' ms')} | {_fmt_num(sr['min_ms'], ' ms')} | {_fmt_num(sr['max_ms'], ' ms')} | n={sr['count']} |"
            )
            br = micro["batch_read_5"]
            lines.append(
                f"| 5-file batch read | {_fmt_num(br['p50_ms'], ' ms')} | {_fmt_num(br['p95_ms'], ' ms')} | {_fmt_num(br['min_ms'], ' ms')} | {_fmt_num(br['max_ms'], ' ms')} | {br['tool_calls_per_batch']} call(s)/batch |"
            )
            fs = micro["full_repo_search"]
            lines.append(
                f"| Full-repo search (`{fs['pattern']}`) | {_fmt_num(fs['p50_ms'], ' ms')} | {_fmt_num(fs['p95_ms'], ' ms')} | {_fmt_num(fs['min_ms'], ' ms')} | {_fmt_num(fs['max_ms'], ' ms')} | {fs['match_count']} matches |"
            )
            wt = micro["warm_command_true"]
            lines.append(
                f"| Warm command (`true`) | {_fmt_num(wt['p50_ms'], ' ms')} | {_fmt_num(wt['p95_ms'], ' ms')} | {_fmt_num(wt['min_ms'], ' ms')} | {_fmt_num(wt['max_ms'], ' ms')} | dispatch overhead |"
            )
            wg = micro["warm_command_git_status"]
            lines.append(
                f"| Warm command (`git status -sb`) | {_fmt_num(wg['p50_ms'], ' ms')} | {_fmt_num(wg['p95_ms'], ' ms')} | {_fmt_num(wg['min_ms'], ' ms')} | {_fmt_num(wg['max_ms'], ' ms')} | repo status |"
            )
            lines.append("")

        wl_a = mres.get("workload_a")
        if wl_a:
            lines.extend(
                [
                    "**Workload A (3 searches + 5 reads + 4 coordinated edits):**",
                    f"- Tool calls: `{wl_a['tool_calls']}` | Transport: `{wl_a['transport_ms']:.2f} ms` | Total wall: `{wl_a['total_wall_ms']:.2f} ms` | Edit retries: `{wl_a['edit_retries']}` (`{wl_a['edit_retry_rate']*100:.1f}%`) | Verify exit: `{wl_a['verify_exit_code']}`",
                    "",
                ]
            )
        wl_b = mres.get("workload_b")
        if wl_b:
            lines.extend(
                [
                    "**Workload B (Failure recovery & rollback):**",
                    f"- Stale SHA-256 rejected & untouched: `{wl_b['stale_expected_sha256']['rejected'] and wl_b['stale_expected_sha256']['file_untouched']}` (native_guard=`{wl_b['stale_expected_sha256']['native_guard']}`)",
                    f"- Ambiguous match rejected & untouched: `{wl_b['ambiguous_match']['rejected'] and wl_b['ambiguous_match']['file_untouched']}`",
                    f"- Missing batch path partial read / atomic patch: `{wl_b['missing_batch_path']['read_batch_partial_ok']}` / `{wl_b['missing_batch_path']['patch_batch_atomic_untouched']}`",
                    f"- Byte-for-byte rollback verified: `{wl_b['rollback_verification']['byte_for_byte_restored']}`",
                    "",
                ]
            )
        wl_c = mres.get("workload_c")
        if wl_c:
            seq = wl_c["sequential"]
            conc = wl_c["concurrent"]
            lines.extend(
                [
                    "**Workload C (Long session / reconnect probe):**",
                    f"- Sequential ({seq['requested']}): p50={_fmt_num(seq['p50_ms'], ' ms')}, p95={_fmt_num(seq['p95_ms'], ' ms')}, errors={seq['errors']}, hung={seq['hung']}",
                    f"- Concurrent ({conc['requested']} x {conc['workers']}w): p50={_fmt_num(conc['p50_ms'], ' ms')}, p95={_fmt_num(conc['p95_ms'], ' ms')}, errors={conc['errors']}, hung={conc['hung']}",
                    "",
                ]
            )

    comp = report.get("comparison")
    if comp:
        lines.extend(
            [
                "## Comparison & Exit Criteria",
                "",
                "| Criterion | Target | Baseline | Fast | Speedup | Status |",
                "| --- | --- | ---: | ---: | ---: | --- |",
            ]
        )
        for t in comp["targets"]:
            sp = f"{t['speedup']:.1f}x" if t["speedup"] is not None else "—"
            lines.append(
                f"| {t['label']} | `{t['target']}` | {_fmt_num(t['baseline'])} | {_fmt_num(t['fast'])} | {sp} | `{t['status']}` |"
            )
        lines.extend(["", f"- **All targets passed:** `{comp['all_passed']}`", ""])

    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Benchmark host-to-VM agent workspace operations (Phase 0 baseline & Phase 2 fast path)."
    )
    parser.add_argument(
        "--mode",
        choices=("baseline", "fast", "compare"),
        default="baseline",
        help="Benchmark mode to run (default: baseline).",
    )
    parser.add_argument("--machine", default=DEFAULT_MACHINE, help=f"Target Forge machine (default: {DEFAULT_MACHINE}).")
    parser.add_argument("--repo", default=DEFAULT_REPO, help=f"Target manifest repository (default: {DEFAULT_REPO}).")
    parser.add_argument("--search-dir", default=DEFAULT_SEARCH_DIR, help=f"Subdirectory to search (default: {DEFAULT_SEARCH_DIR}).")
    parser.add_argument("--single-file", default=DEFAULT_SINGLE_READ_FILE, help="Relative file path for single-file read benchmark.")
    parser.add_argument("--iterations", type=int, default=3, help="Micro-benchmark iterations (default: 3).")
    parser.add_argument("--session-seq-iters", type=int, default=5, help="Workload C sequential probe count (default: 5).")
    parser.add_argument("--session-conc-iters", type=int, default=4, help="Workload C concurrent probe count (default: 4).")
    parser.add_argument("--session-conc-workers", type=int, default=2, help="Workload C concurrent worker count (default: 2).")
    parser.add_argument(
        "--workloads",
        default="micro,a,b,c",
        help="Comma-separated workloads to run: micro,a,b,c (default: micro,a,b,c).",
    )
    parser.add_argument(
        "--scratch-only",
        action="store_true",
        default=False,
        help="Run all mutating edits exclusively inside /tmp/forge-fast-ws-bench-<run-id> (default safety mode).",
    )
    parser.add_argument(
        "--allow-repo-writes",
        action="store_true",
        default=False,
        help="Explicitly permit mutations against a disposable VM repository checkout (never set by default).",
    )
    parser.add_argument("--keep-scratch", action="store_true", help="Do not delete /tmp/forge-fast-ws-bench-<run-id> after completion.")
    parser.add_argument("--fast-transport", choices=("unix-socket", "mcp-serve"), default="unix-socket", help="Fast-mode MCP transport.")
    parser.add_argument("--socket", type=Path, default=None, help="Override forged Unix socket path.")
    parser.add_argument("--sw-bin", "--forge-bin", dest="forge_bin", default=os.environ.get("SOMEWHERE_BIN", "sw"), help="Path to sw CLI binary (default: $SOMEWHERE_BIN or sw).")
    parser.add_argument("--json-out", type=Path, default=None, help="Write structured JSON report to this path.")
    parser.add_argument("--dry-run", action="store_true", help="Run deterministically using in-memory mock transports (zero VM required).")
    parser.add_argument("--dry-run-fast-supported", action="store_true", help="In --dry-run, simulate Phase 2 fast capabilities as available.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.scratch_only and args.allow_repo_writes:
        parser.error("--scratch-only and --allow-repo-writes cannot be used together")
    if args.iterations < 1:
        parser.error("--iterations must be >= 1")

    scratch_only = not args.allow_repo_writes
    run_id = uuid.uuid4().hex[:12]
    scratch_root = f"{SCRATCH_PREFIX}{run_id}"
    selected_workloads = {w.strip().lower() for w in args.workloads.split(",") if w.strip()}
    valid_workloads = {"micro", "a", "b", "c"}
    unknown = selected_workloads - valid_workloads
    if unknown:
        parser.error(f"unknown workload(s): {', '.join(sorted(unknown))}")

    modes_to_run = ("baseline", "fast") if args.mode == "compare" else (args.mode,)
    mode_results: dict[str, dict[str, Any]] = {}

    for m in modes_to_run:
        if args.dry_run:
            transport: WorkspaceTransport = MockTransport(
                mode_name=m,
                supported=(True if m == "baseline" else args.dry_run_fast_supported),
                allow_repo_writes=args.allow_repo_writes,
                scratch_root=scratch_root,
            )
        elif m == "baseline":
            transport = BaselineCliTransport(
                machine=args.machine,
                forge_bin=args.forge_bin,
                allow_repo_writes=args.allow_repo_writes,
                scratch_root=scratch_root,
            )
        else:
            transport = FastMcpTransport(
                machine=args.machine,
                socket_path=args.socket,
                fast_transport=args.fast_transport,
                forge_bin=args.forge_bin,
                allow_repo_writes=args.allow_repo_writes,
                scratch_root=scratch_root,
            )

        try:
            mode_results[m] = run_mode_suite(
                transport,
                repo=args.repo,
                search_dir=args.search_dir,
                single_file=args.single_file,
                batch_files=DEFAULT_BATCH_READ_FILES,
                search_symbols=DEFAULT_SEARCH_SYMBOLS,
                iterations=args.iterations,
                seq_iters=args.session_seq_iters,
                conc_iters=args.session_conc_iters,
                conc_workers=args.session_conc_workers,
                scratch_root=scratch_root,
                allow_repo_writes=args.allow_repo_writes,
                keep_scratch=args.keep_scratch,
                run_workloads=selected_workloads,
            )
        finally:
            transport.close()

    comparison = None
    if args.mode == "compare":
        comparison = evaluate_comparison(mode_results.get("baseline"), mode_results.get("fast"))

    report = {
        "schema": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "mode": args.mode,
        "machine": args.machine,
        "repo": args.repo,
        "search_dir": args.search_dir,
        "scratch_only": scratch_only,
        "allow_repo_writes": args.allow_repo_writes,
        "dry_run": args.dry_run,
        "iterations": args.iterations,
        "modes": mode_results,
        "comparison": comparison,
    }

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(render_markdown(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
