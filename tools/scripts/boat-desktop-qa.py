#!/usr/bin/env python3
"""Provision and run live desktop UI QA for Rune apps on Somewhere sandboxes via MIT cua-driver.

Supports both ``somewhere-desktop`` and ``plugged-in-desktop`` on any Debian/Ubuntu Somewhere
compute provider (``--instance boat``, ``daytona``, ``modal``, ``local``, etc.) without touching
host displays, user daemons, or credentials.

Guest image contract: Debian/Ubuntu with ``apt-get``, ``sudo``, Mesa ``lavapipe`` Vulkan ICD
(``mesa-vulkan-drivers`` / ``/usr/share/vulkan/icd.d/*lvp*.json``), and Rust (``rustup``/``cargo``).
The harness detects the remote user's ``$HOME`` dynamically (e.g. ``/home/user`` on Boat) and uses
Xvfb + openbox + xdotool + Mesa lavapipe + AT-SPI + standalone MIT ``cua-driver`` (no
``cua-perception``, telemetry disabled, ``--no-overlay``).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import secrets
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import SplitResult, urlsplit

DEFAULT_CUA_DRIVER_VERSION = "0.76.8"
DEFAULT_RUST_TOOLCHAIN = "1.100.0"
DEFAULT_MBX_VERSION = "2.4.0"
MBX_SHA256 = {
    "x86_64": "882ca1c8a2ffe9000ce98048bd4f38b08299a14b84130fb02b972e1b9abae1f5",
    "aarch64": "4bbe93b9b5692f461a262c4559d3b3a7458593b125e8f15521793983bb4849f6",
}
VALID_MBX_REMOTE_MODES = ("read-write", "read-only")
LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
S3_CACHE_CREDENTIAL_MAP = (
    ("MBX_REMOTE_S3_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID"),
    ("MBX_REMOTE_S3_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY"),
    ("MBX_REMOTE_S3_SESSION_TOKEN", "AWS_SESSION_TOKEN"),
)
QA_REMOTE_ENV_FILENAME = "boat-qa-remote.env"
STALE_MBX_ENV_VARS = (
    "MBX_REMOTE_URL",
    "MBX_REMOTE_NAMESPACE",
    "MBX_REMOTE_MODE",
    "MBX_REMOTE_TRUST_WRITES",
    "MBX_REMOTE_S3_ENDPOINT",
    "MBX_REMOTE_S3_REGION",
    "MBX_REMOTE_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
)
DEFAULT_CONTEXT = "default"
DEFAULT_INSTANCE = "boat"
DEFAULT_SCREEN = "1440x900x24"
DEFAULT_LOCAL_SWD = Path.home() / ".local/share/somewhere/current/linux-amd64/swd"

APP_REPOS = {
    "somewhere-desktop": "https://github.com/fairly-certain/somewhere-desktop.git",
    "plugged-in-desktop": "https://github.com/fairly-certain/plugged-in-desktop.git",
}

GUEST_HELPER_PY = r'''#!/usr/bin/env python3
"""In-guest helper for driving Rune apps with MIT cua-driver over Xvfb + AT-SPI."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any


def audit_geometry(state: dict[str, Any]) -> dict[str, Any]:
    """Inspect a get_window_state response for overlaps, clipping, and oversized overlays."""
    win = state.get("window_bounds") or {
        "x": 0,
        "y": 0,
        "width": state.get("screenshot_width") or 0,
        "height": state.get("screenshot_height") or 0,
    }
    win_w = int(win.get("width") or 0)
    win_h = int(win.get("height") or 0)
    elements = state.get("elements") or []

    out_of_bounds: list[dict[str, Any]] = []
    overlapping_pairs: list[dict[str, Any]] = []
    duplicate_labels: dict[str, list[dict[str, Any]]] = {}
    oversized: list[dict[str, Any]] = []

    for el in elements:
        frame = el.get("frame") or {}
        x, y, w, h = (
            int(frame.get("x", 0)),
            int(frame.get("y", 0)),
            int(frame.get("w", 0)),
            int(frame.get("h", 0)),
        )
        label = (el.get("label") or "").strip()
        if label:
            duplicate_labels.setdefault(label, []).append(
                {"index": el.get("element_index"), "frame": frame}
            )
        if win_w > 0 and win_h > 0 and w > 0 and h > 0:
            if x < -2 or y < -2 or (x + w) > (win_w + 4) or (y + h) > (win_h + 4):
                out_of_bounds.append(
                    {"index": el.get("element_index"), "label": label, "frame": frame}
                )
            if (w * h) >= int(0.65 * win_w * win_h):
                oversized.append(
                    {"index": el.get("element_index"), "label": label, "frame": frame}
                )

    for i in range(len(elements)):
        a = elements[i]
        fa = a.get("frame") or {}
        ax1, ay1 = int(fa.get("x", 0)), int(fa.get("y", 0))
        aw, ah = int(fa.get("w", 0)), int(fa.get("h", 0))
        if aw <= 0 or ah <= 0:
            continue
        ax2, ay2 = ax1 + aw, ay1 + ah
        for j in range(i + 1, len(elements)):
            b = elements[j]
            fb = b.get("frame") or {}
            bx1, by1 = int(fb.get("x", 0)), int(fb.get("y", 0))
            bw, bh = int(fb.get("w", 0)), int(fb.get("h", 0))
            if bw <= 0 or bh <= 0:
                continue
            bx2, by2 = bx1 + bw, by1 + bh
            overlap_w = max(0, min(ax2, bx2) - max(ax1, bx1))
            overlap_h = max(0, min(ay2, by2) - max(ay1, by1))
            inter = overlap_w * overlap_h
            if inter <= 0:
                continue
            min_area = min(aw * ah, bw * bh)
            if min_area > 0 and (inter / min_area) >= 0.25:
                overlapping_pairs.append(
                    {
                        "a": {"index": a.get("element_index"), "label": a.get("label"), "frame": fa},
                        "b": {"index": b.get("element_index"), "label": b.get("label"), "frame": fb},
                        "overlap_ratio": round(inter / min_area, 3),
                    }
                )

    duplicates = {k: v for k, v in duplicate_labels.items() if len(v) > 1}
    return {
        "window": {"width": win_w, "height": win_h},
        "element_count": len(elements),
        "out_of_bounds": out_of_bounds,
        "overlapping_pairs": overlapping_pairs,
        "duplicate_labels": duplicates,
        "oversized_elements": oversized,
    }


class CuaSession:
    """Thin wrapper over cua-driver CLI using Rune-safe capture_id + @(cx,cy) clicks."""

    def __init__(self, driver: str, session: str = "qa") -> None:
        self.driver = driver
        self.session = session

    def call(
        self,
        tool: str,
        args: dict[str, Any] | None = None,
        screenshot_out: str | None = None,
    ) -> dict[str, Any]:
        cmd = [self.driver, "call", tool, json.dumps(args or {})]
        if screenshot_out:
            Path(screenshot_out).parent.mkdir(parents=True, exist_ok=True)
            cmd.extend(["--screenshot-out-file", screenshot_out])
        env = os.environ.copy()
        env["DO_NOT_TRACK"] = "1"
        env["CUA_TELEMETRY_ENABLED"] = "false"
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env)
        text = proc.stdout.strip() or proc.stderr.strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"raw": text, "returncode": proc.returncode}

    def start(self) -> dict[str, Any]:
        return self.call("start_session", {"session": self.session})

    def end(self) -> dict[str, Any]:
        return self.call("end_session", {"session": self.session})

    def list_windows(self) -> list[dict[str, Any]]:
        res = self.call("list_windows", {})
        return list(res.get("windows") or [])

    def snapshot(
        self,
        pid: int,
        screenshot_out: str | None = None,
        include_screenshot: bool = True,
        tree_format: str = "both",
    ) -> dict[str, Any]:
        return self.call(
            "get_window_state",
            {
                "session": self.session,
                "pid": pid,
                "tree_format": tree_format,
                "include_screenshot": include_screenshot,
            },
            screenshot_out=screenshot_out,
        )

    def click_label(
        self,
        pid: int,
        label: str,
        *,
        match_index: int = 0,
        contains: bool = False,
        screenshot_before: str | None = None,
        settle_s: float = 0.45,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        state = self.snapshot(pid, screenshot_out=screenshot_before, include_screenshot=True)
        elements = state.get("elements") or []
        matches = [
            el
            for el in elements
            if (
                (label in (el.get("label") or ""))
                if contains
                else ((el.get("label") or "") == label)
            )
        ]
        if len(matches) <= match_index:
            return state, {
                "error": "label_not_found",
                "label": label,
                "available": [el.get("label") for el in elements],
            }
        el = matches[match_index]
        frame = el.get("frame") or {}
        cx = int(frame.get("x", 0)) + int(frame.get("w", 0)) // 2
        cy = int(frame.get("y", 0)) + int(frame.get("h", 0)) // 2
        cap = state.get("capture_id")
        res = self.call(
            "click",
            {
                "session": self.session,
                "pid": pid,
                "capture_id": cap,
                "x": cx,
                "y": cy,
            },
        )
        if settle_s > 0:
            time.sleep(settle_s)
        return state, res

    def click_xy(
        self,
        pid: int,
        x: int,
        y: int,
        capture_id: str,
        *,
        settle_s: float = 0.45,
    ) -> dict[str, Any]:
        res = self.call(
            "click",
            {
                "session": self.session,
                "pid": pid,
                "capture_id": capture_id,
                "x": x,
                "y": y,
            },
        )
        if settle_s > 0:
            time.sleep(settle_s)
        return res

    def hotkey(self, pid: int, keys: list[str], *, settle_s: float = 0.4) -> dict[str, Any]:
        res = self.call("hotkey", {"session": self.session, "pid": pid, "keys": keys})
        if settle_s > 0:
            time.sleep(settle_s)
        return res

    def press_key(self, pid: int, key: str, *, settle_s: float = 0.3) -> dict[str, Any]:
        res = self.call("press_key", {"session": self.session, "pid": pid, "key": key})
        if settle_s > 0:
            time.sleep(settle_s)
        return res

    def type_text(self, pid: int, text: str, *, settle_s: float = 0.3) -> dict[str, Any]:
        res = self.call("type_text", {"session": self.session, "pid": pid, "text": text})
        if settle_s > 0:
            time.sleep(settle_s)
        return res

    def set_window_frame(
        self,
        pid: int,
        window_id: int,
        x: int,
        y: int,
        width: int,
        height: int,
        *,
        settle_s: float = 0.5,
    ) -> dict[str, Any]:
        res = self.call(
            "set_window_frame",
            {
                "session": self.session,
                "pid": pid,
                "window_id": window_id,
                "x": x,
                "y": y,
                "width": width,
                "height": height,
            },
        )
        if settle_s > 0:
            time.sleep(settle_s)
        return res
'''


class _Terminated(SystemExit):
    """Raised on SIGTERM/SIGHUP so cmd_smoke always executes finally cleanup."""


def sw_env(context: str) -> dict[str, str]:
    env = os.environ.copy()
    env["SOMEWHERE_CONTEXT"] = context
    return env


def machine_ref(instance: str, name: str) -> str:
    return name if "/" in name else f"{instance}/{name}"


def short_machine_name(name: str) -> str:
    return name.split("/", 1)[-1]


def new_run_id() -> str:
    return f"{int(time.time())}-{os.getpid()}-{secrets.token_hex(4)}"


def _validate_env_value(name: str, value: str) -> str:
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise SystemExit(f"ERROR: {name} must not contain newlines or NUL bytes")
    return value


def _env_truthy(value: str) -> bool:
    return value.strip().lower() in ("true", "1")


def _parse_validated_url(name: str, value: str, *, allow_s3: bool) -> SplitResult:
    _validate_env_value(name, value)
    parsed = urlsplit(value)
    scheme = parsed.scheme.lower()
    allowed_schemes = ("s3", "https", "http") if allow_s3 else ("https", "http")
    if scheme not in allowed_schemes:
        raise SystemExit(
            f"ERROR: {name} scheme must be one of {', '.join(allowed_schemes)} (got {parsed.scheme!r})"
        )
    if not parsed.hostname:
        raise SystemExit(f"ERROR: {name} must include a host")
    if scheme == "http" and parsed.hostname.lower() not in LOOPBACK_HOSTS:
        raise SystemExit(
            f"ERROR: {name} allows http:// only for loopback hosts ({', '.join(sorted(LOOPBACK_HOSTS))})"
        )
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SystemExit(f"ERROR: {name} must not include embedded credentials (userinfo)")
    if parsed.query or "?" in value:
        raise SystemExit(f"ERROR: {name} must not include a query string")
    if parsed.fragment or "#" in value:
        raise SystemExit(f"ERROR: {name} must not include a fragment")
    return parsed


def mbx_enabled(*, no_mbx: bool = False, host_env: Mapping[str, str] | None = None) -> bool:
    if no_mbx:
        return False
    env = os.environ if host_env is None else host_env
    return env.get("MBX_DISABLE") != "1"


def resolve_mbx_remote_config(
    args: argparse.Namespace,
    *,
    host_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    env = os.environ if host_env is None else host_env
    field_map = (
        ("mbx_remote_url", "MBX_REMOTE_URL"),
        ("mbx_remote_namespace", "MBX_REMOTE_NAMESPACE"),
        ("mbx_remote_mode", "MBX_REMOTE_MODE"),
        ("mbx_remote_s3_endpoint", "MBX_REMOTE_S3_ENDPOINT"),
        ("mbx_remote_s3_region", "MBX_REMOTE_S3_REGION"),
    )
    cfg: dict[str, str] = {}
    for attr, env_name in field_map:
        raw = getattr(args, attr, None)
        value = raw if raw is not None else env.get(env_name, "")
        if value:
            cfg[env_name] = _validate_env_value(env_name, value)
    if "MBX_REMOTE_URL" in cfg and not cfg["MBX_REMOTE_URL"].strip():
        del cfg["MBX_REMOTE_URL"]
    if "MBX_REMOTE_URL" in cfg:
        _parse_validated_url("MBX_REMOTE_URL", cfg["MBX_REMOTE_URL"], allow_s3=True)
    if "MBX_REMOTE_S3_ENDPOINT" in cfg:
        _parse_validated_url("MBX_REMOTE_S3_ENDPOINT", cfg["MBX_REMOTE_S3_ENDPOINT"], allow_s3=False)

    mode = cfg.get("MBX_REMOTE_MODE") or "read-only"
    if mode not in VALID_MBX_REMOTE_MODES:
        raise SystemExit(
            f"ERROR: MBX_REMOTE_MODE must be one of {', '.join(VALID_MBX_REMOTE_MODES)} "
            f"(got {mode!r})"
        )
    if "MBX_REMOTE_URL" in cfg or "MBX_REMOTE_MODE" in cfg:
        cfg["MBX_REMOTE_MODE"] = mode

    trust_writes = bool(getattr(args, "mbx_remote_trust_writes", False)) or _env_truthy(
        env.get("MBX_REMOTE_TRUST_WRITES", "")
    )
    if trust_writes and mode == "read-only":
        raise SystemExit("ERROR: MBX_REMOTE_TRUST_WRITES requires MBX_REMOTE_MODE=read-write")
    if trust_writes and mode == "read-write":
        cfg["MBX_REMOTE_TRUST_WRITES"] = "true"
    if getattr(args, "mbx_forward_aws_env", False) and not getattr(args, "forward_cache_credentials", False):
        raise SystemExit("ERROR: --mbx-forward-aws-env requires --forward-cache-credentials")
    return cfg


def render_mbx_remote_env(
    config: Mapping[str, str],
    *,
    host_env: Mapping[str, str] | None = None,
    forward_cache_credentials: bool = False,
    forward_aws_env: bool = False,
) -> str:
    env = os.environ if host_env is None else host_env
    url = config.get("MBX_REMOTE_URL", "")
    if not url or not url.strip():
        return ""
    parsed_url = _parse_validated_url("MBX_REMOTE_URL", url, allow_s3=True)
    scheme = parsed_url.scheme.lower()

    mode = config.get("MBX_REMOTE_MODE") or "read-only"
    _validate_env_value("MBX_REMOTE_MODE", mode)
    if mode not in VALID_MBX_REMOTE_MODES:
        raise SystemExit(
            f"ERROR: MBX_REMOTE_MODE must be one of {', '.join(VALID_MBX_REMOTE_MODES)} (got {mode!r})"
        )
    trust_writes = _env_truthy(config.get("MBX_REMOTE_TRUST_WRITES", ""))
    if trust_writes and mode == "read-only":
        raise SystemExit("ERROR: MBX_REMOTE_TRUST_WRITES requires MBX_REMOTE_MODE=read-write")

    lines = [
        "# Managed by boat-desktop-qa.py (0600)",
        "export AWS_EC2_METADATA_DISABLED='true'",
        f"export MBX_REMOTE_URL={shlex.quote(url)}",
    ]
    namespace = config.get("MBX_REMOTE_NAMESPACE", "")
    if namespace:
        lines.append(
            f"export MBX_REMOTE_NAMESPACE={shlex.quote(_validate_env_value('MBX_REMOTE_NAMESPACE', namespace))}"
        )
    lines.append(f"export MBX_REMOTE_MODE={shlex.quote(mode)}")
    if trust_writes and mode == "read-write":
        lines.append("export MBX_REMOTE_TRUST_WRITES=true")

    s3_endpoint = config.get("MBX_REMOTE_S3_ENDPOINT", "")
    parsed_endpoint: SplitResult | None = None
    if s3_endpoint:
        parsed_endpoint = _parse_validated_url("MBX_REMOTE_S3_ENDPOINT", s3_endpoint, allow_s3=False)
        lines.append(f"export MBX_REMOTE_S3_ENDPOINT={shlex.quote(s3_endpoint)}")

    is_r2_endpoint = bool(
        parsed_endpoint is not None
        and (parsed_endpoint.hostname or "").lower().endswith(".r2.cloudflarestorage.com")
    )
    s3_region = config.get("MBX_REMOTE_S3_REGION", "")
    if not s3_region and is_r2_endpoint:
        s3_region = "auto"
    if s3_region:
        lines.append(
            f"export MBX_REMOTE_S3_REGION={shlex.quote(_validate_env_value('MBX_REMOTE_S3_REGION', s3_region))}"
        )

    if forward_cache_credentials:
        if scheme == "s3":
            for src_var, dst_var in S3_CACHE_CREDENTIAL_MAP:
                explicit_val = env.get(src_var, "")
                if explicit_val:
                    lines.append(f"export {dst_var}={shlex.quote(_validate_env_value(src_var, explicit_val))}")
                elif forward_aws_env:
                    ambient_val = env.get(dst_var, "")
                    if ambient_val:
                        lines.append(f"export {dst_var}={shlex.quote(_validate_env_value(dst_var, ambient_val))}")
        else:
            mbx_token = env.get("MBX_REMOTE_TOKEN", "")
            if mbx_token:
                lines.append(
                    f"export MBX_REMOTE_TOKEN={shlex.quote(_validate_env_value('MBX_REMOTE_TOKEN', mbx_token))}"
                )
    return "\n".join(lines) + "\n"


def build_up_script(
    apps: list[str],
    cua_version: str,
    install_swd: bool,
    from_local: bool,
    rust_toolchain: str = DEFAULT_RUST_TOOLCHAIN,
    swd_uploaded: bool = False,
    features: str | None = None,
    use_mbx: bool = True,
    mbx_remote_namespace_override: str | None = None,
    has_remote_env: bool = False,
    remote_env_path: str | None = None,
) -> str:
    if mbx_remote_namespace_override:
        _validate_env_value("MBX_REMOTE_NAMESPACE", mbx_remote_namespace_override)
    feature_flag = f" --features {shlex.quote(features)}" if features else ""
    remote_env_expr = (
        shlex.quote(remote_env_path)
        if remote_env_path
        else f'"$HOME/.config/mbx/{QA_REMOTE_ENV_FILENAME}"'
    )
    lines = [
        "set -euo pipefail",
        "export AWS_EC2_METADATA_DISABLED=true",
        f"qa_remote_env={remote_env_expr}",
        "trap 'rm -f \"$qa_remote_env\"' EXIT",
        f"unset {' '.join(STALE_MBX_ENV_VARS)}",
    ]
    if not use_mbx:
        lines.append("export MBX_DISABLE=1")
    if not (use_mbx and has_remote_env):
        lines.append('rm -f "$qa_remote_env"')
    lines.extend(
        [
            'export PATH="/usr/local/cargo/bin:$HOME/.cargo/bin:$PATH"',
            'command -v cargo >/dev/null 2>&1 || { echo "ERROR: cargo not found in guest image" >&2; exit 1; }',
            "sudo apt-get update -qq",
            (
                "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "
                "xvfb xauth at-spi2-core zenity openbox xdotool "
                "libpipewire-0.3-dev libxkbcommon-dev libwayland-dev libx11-dev libfontconfig1-dev "
                "libvulkan1 mesa-vulkan-drivers libx11-6 libx11-xcb1 libxcb1 libxcursor1 libxi6 libxrandr2 "
                "libxkbcommon0 libxkbcommon-x11-0 libfontconfig1"
            ),
            (
                'if [ ! -f /usr/share/vulkan/icd.d/lvp_icd.json ] && '
                '! ls /usr/share/vulkan/icd.d/*lvp*.json >/dev/null 2>&1; then '
                'echo "ERROR: Vulkan lavapipe ICD not found under /usr/share/vulkan/icd.d/" >&2; '
                "exit 1; fi"
            ),
            'mkdir -p "$HOME/cua-qa/bin" "$HOME/cua-qa/home" "$HOME/.local/bin"',
            (
                f'DO_NOT_TRACK=1 CUA_TELEMETRY_ENABLED=false '
                f'CUA_DRIVER_RS_HOME="$HOME/cua-qa/home" '
                f'CUA_DRIVER_RS_VERSION={shlex.quote(cua_version)} '
                f'/bin/bash -c "$(curl -fsSL https://cua.ai/driver/install.sh)" cua-driver-install '
                f'--bin-dir "$HOME/cua-qa/bin" --no-modify-path --no-connect --no-test'
            ),
            (
                'DO_NOT_TRACK=1 CUA_TELEMETRY_ENABLED=false '
                'CUA_DRIVER_RS_HOME="$HOME/cua-qa/home" '
                '"$HOME/cua-qa/bin/cua-driver" telemetry disable >/dev/null 2>&1 || true'
            ),
            'rm -rf "$HOME/.cua-driver"',
        ]
    )

    if use_mbx:
        lines.extend(
            [
                'if [ "${MBX_DISABLE:-0}" != "1" ]; then',
                '  export PATH="$HOME/.local/bin:$PATH"',
                '  ARCH="$(uname -m)"',
                f'  if ! (command -v mbx >/dev/null 2>&1 && mbx --version 2>/dev/null | grep -qx "mbx {DEFAULT_MBX_VERSION}"); then',
                '    case "$ARCH" in',
                f'      x86_64) MBX_TARGET="x86_64-unknown-linux-musl"; MBX_SHA256="{MBX_SHA256["x86_64"]}" ;;',
                f'      aarch64|arm64) MBX_TARGET="aarch64-unknown-linux-musl"; MBX_SHA256="{MBX_SHA256["aarch64"]}" ;;',
                '      *) echo "ERROR: unsupported arch for mbx: $ARCH" >&2; exit 1 ;;',
                '    esac',
                '    (',
                '      tmp="$(mktemp -d)"',
                "      trap 'rm -rf \"$tmp\"' EXIT",
                f'      curl -fsSL "https://github.com/jdx/mr-boxington/releases/download/v{DEFAULT_MBX_VERSION}/mbx-${{MBX_TARGET}}.tar.gz" -o "$tmp/mbx.tar.gz"',
                '      echo "${MBX_SHA256}  $tmp/mbx.tar.gz" | sha256sum -c -',
                '      tar -xzf "$tmp/mbx.tar.gz" -C "$tmp" mbx',
                '      install -m 0755 "$tmp/mbx" "$HOME/.local/bin/mbx"',
                '    )',
                '  fi',
                '  MBX_BIN="$(command -v mbx)"',
                '  if [ ! -x "${XDG_DATA_HOME:-$HOME/.local/share}/mbx/bin/cargo" ] || ! "$MBX_BIN" setup --status >/dev/null 2>&1; then',
                '    "$MBX_BIN" setup',
                '  fi',
                '  export PATH="${XDG_DATA_HOME:-$HOME/.local/share}/mbx/bin:$PATH"',
                'fi',
            ]
        )

    if install_swd and not swd_uploaded:
        lines.extend(
            [
                'if ! command -v swd >/dev/null 2>&1 && [ ! -x "$HOME/.local/bin/swd" ]; then',
                '  installer="$(mktemp)"',
                '  curl -fsSL https://raw.githubusercontent.com/fairly-certain/somewhere/main/tools/scripts/install-somewhere.sh -o "$installer"',
                '  sh "$installer" --yes || sh "$installer"',
                '  rm -f "$installer"',
                "fi",
            ]
        )

    if install_swd:
        lines.append(
            'command -v swd >/dev/null 2>&1 || [ -x "$HOME/.local/bin/swd" ] || { echo "swd not installed" >&2; exit 1; }'
        )

    for app in apps:
        repo_url = APP_REPOS[app]
        if not from_local:
            lines.extend(
                [
                    f'rm -rf "$HOME/{app}"',
                    f'git clone --depth 1 {shlex.quote(repo_url)} "$HOME/{app}"',
                ]
            )
        lines.extend(
            [
                "(",
                f'  cd "$HOME/{app}"',
            ]
        )
        if use_mbx:
            lines.append('  if [ "${MBX_DISABLE:-0}" != "1" ]; then')
            if has_remote_env:
                lines.extend(
                    [
                        '    if [ -f "$qa_remote_env" ]; then',
                        '      case "$-" in',
                        '        *x*) set +x; . "$qa_remote_env"; set -x ;;',
                        '        *) . "$qa_remote_env" ;;',
                        '      esac',
                        '    fi',
                    ]
                )
            if mbx_remote_namespace_override:
                lines.append(f'    export MBX_REMOTE_NAMESPACE={shlex.quote(mbx_remote_namespace_override)}')
            else:
                lines.extend(
                    [
                        '    if [ -n "${MBX_REMOTE_URL:-}" ] && [ -z "${MBX_REMOTE_NAMESPACE:-}" ]; then',
                        f'      export MBX_REMOTE_NAMESPACE={shlex.quote(f"fairly-certain/{app}")}',
                        '    fi',
                    ]
                )
            lines.append("  fi")
        lines.extend(
            [
                f'  echo "=== building {app} ($(git rev-parse --short HEAD 2>/dev/null || echo local)) ==="',
                (
                    f'  if [ ! -f rust-toolchain.toml ] && [ -x /usr/local/cargo/bin/rustup ]; then '
                    f'export RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH="$PATH:/usr/local/cargo/bin"; '
                    f'/usr/local/cargo/bin/rustup toolchain list | grep -q "^{shlex.quote(rust_toolchain)}" || '
                    f'/usr/local/cargo/bin/rustup toolchain install {shlex.quote(rust_toolchain)} --profile minimal || true; '
                    f'RUSTUP_TOOLCHAIN={shlex.quote(rust_toolchain)} cargo build --locked --bin {shlex.quote(app)}{feature_flag}; '
                    f'else cargo build --locked --bin {shlex.quote(app)}{feature_flag}; fi'
                ),
                f'  ls -lh "target/debug/{app}"',
                ")",
            ]
        )
    return "\n".join(lines) + "\n"


def build_run_script(
    *,
    app: str,
    remote_script: str,
    remote_out: str,
    runner: str,
    screen: str,
    timeout: int,
    with_swd: bool,
    run_id: str = "",
) -> str:
    with_swd_flag = "1" if with_swd else "0"
    run_id_q = shlex.quote(run_id)
    return f"""set -euo pipefail
LVP_ICD=""
if [ -f /usr/share/vulkan/icd.d/lvp_icd.json ]; then
  LVP_ICD=/usr/share/vulkan/icd.d/lvp_icd.json
else
  for candidate in /usr/share/vulkan/icd.d/*lvp*.json; do
    if [ -f "$candidate" ]; then
      LVP_ICD="$candidate"
      break
    fi
  done
fi
if [ -z "$LVP_ICD" ]; then
  echo "ERROR: Vulkan lavapipe ICD not found under /usr/share/vulkan/icd.d/" >&2
  exit 1
fi
rm -rf {shlex.quote(remote_out)} && mkdir -p {shlex.quote(remote_out)}
root=$(mktemp -d)
SW_SOCK="$root/no-swd.sock"
SWD_PID=""
cleanup_all() {{
  [ -n "$SWD_PID" ] && kill "$SWD_PID" 2>/dev/null || true
  fusermount -u "$root/doc" 2>/dev/null || true
  rm -rf -- "$root" 2>/dev/null || true
}}
trap cleanup_all EXIT

if [ "{with_swd_flag}" = "1" ]; then
  SWD_BIN="$(command -v swd || echo "$HOME/.local/bin/swd")"
  if [ ! -x "$SWD_BIN" ]; then
    echo "ERROR: --with-swd requested but swd is not installed at $SWD_BIN (run 'up --install-swd' first)" >&2
    exit 1
  fi
  SW_SOCK="$root/swd.sock"
  USER="${{USER:-$(id -un)}}" HOME="$root" XDG_STATE_HOME="$root/state" XDG_CONFIG_HOME="$root/cfg" XDG_RUNTIME_DIR="$root" \\
    "$SWD_BIN" --foreground --socket "$SW_SOCK" >"{remote_out}/swd.log" 2>&1 &
  SWD_PID=$!
  for _ in $(seq 1 40); do
    [ -S "$SW_SOCK" ] && break
    sleep 0.1
  done
  if [ ! -S "$SW_SOCK" ]; then
    echo "ERROR: swd failed to create socket $SW_SOCK" >&2
    cat "{remote_out}/swd.log" >&2 || true
    exit 1
  fi
fi

mkdir -p "$root/cfg/openbox"
cat >"$root/cfg/openbox/rc.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<openbox_config xmlns="http://openbox.org/3.4/rc">
  <applications>
    <application class="*"><decor>no</decor></application>
  </applications>
</openbox_config>
EOF

env -i USER="${{USER:-$(id -un)}}" HOME="$root" XDG_RUNTIME_DIR="$root" XDG_CONFIG_HOME="$root/cfg" XDG_STATE_HOME="$root/state" \\
  PATH="$HOME/cua-qa/bin:$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin" LANG=C.UTF-8 \\
  PYTHONPATH="$HOME/cua-qa" \\
  DO_NOT_TRACK=1 CUA_TELEMETRY_ENABLED=false CUA_DRIVER_RS_HOME="$HOME/cua-qa/home" \\
  CUA_DRIVER_BIN="$HOME/cua-qa/bin/cua-driver" \\
  DESKTOP_APP_BIN="$HOME/{app}/target/debug/{app}" \\
  QA_OUT_DIR={shlex.quote(remote_out)} \\
  QA_RUN_ID={run_id_q} \\
  SW_SOCKET="$SW_SOCK" SOMEWHERE_SOCKET="$SW_SOCK" \\
  WINIT_UNIX_BACKEND=x11 VK_ICD_FILENAMES="$LVP_ICD" \\
  GDK_BACKEND=x11 GTK_A11Y=atspi GSK_RENDERER=cairo GIO_USE_VFS=local GSETTINGS_BACKEND=memory \\
  timeout {int(timeout)}s xvfb-run -a -s "-screen 0 {screen}" dbus-run-session -- \\
  bash -euo pipefail -c '
    openbox --config-file "$XDG_CONFIG_HOME/openbox/rc.xml" >"$QA_OUT_DIR/openbox.log" 2>&1 &
    wm_pid=$!
    "$CUA_DRIVER_BIN" serve --no-overlay >"$QA_OUT_DIR/cua-serve.log" 2>&1 &
    srv_pid=$!
    trap "kill $srv_pid $wm_pid 2>/dev/null || true" EXIT
    sleep 1.0
    {runner} {shlex.quote(remote_script)}
  '
"""


def run_cmd(cmd: list[str], *, context: str, input_text: str | None = None) -> None:
    subprocess.run(cmd, check=True, env=sw_env(context), input=input_text, text=True)


def run_cmd_output(cmd: list[str], *, context: str) -> str:
    proc = subprocess.run(cmd, check=True, env=sw_env(context), capture_output=True, text=True)
    return proc.stdout


def detect_remote_home(ref: str, *, context: str) -> str:
    home = run_cmd_output(
        ["sw", "fs", "run", ref, "--", "sh", "-c", 'printf %s "$HOME"'],
        context=context,
    ).strip()
    if not home or not home.startswith("/"):
        raise RuntimeError(f"Could not determine valid remote $HOME for {ref}: {home!r}")
    return home.rstrip("/") or "/"


def collect_source_meta(local_src: str | None) -> dict[str, Any]:
    if not local_src:
        return {"local_src": None, "source_rev": None, "dirty": None}
    src = Path(local_src).resolve()
    rev_proc = subprocess.run(
        ["git", "-C", str(src), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    )
    if rev_proc.returncode != 0:
        return {"local_src": str(src), "source_rev": None, "dirty": None}
    status_proc = subprocess.run(
        ["git", "-C", str(src), "status", "--porcelain"],
        capture_output=True,
        text=True,
    )
    dirty = bool(status_proc.stdout.strip()) if status_proc.returncode == 0 else None
    return {"local_src": str(src), "source_rev": rev_proc.stdout.strip(), "dirty": dirty}


def validate_report(report_path: Path, expected_run_id: str | None = None) -> tuple[bool, str | None]:
    if not report_path.is_file():
        return False, f"missing report.json at {report_path}"
    try:
        data = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"invalid report.json: {exc}"
    if not isinstance(data, dict):
        return False, "report.json must contain a JSON object"
    if data.get("passed") is not True:
        return False, f"report.json reported passed={data.get('passed')!r} (must be true)"
    if expected_run_id:
        actual_run_id = data.get("run_id")
        if actual_run_id != expected_run_id:
            if "run_id" not in data or actual_run_id is None:
                return False, f"report.json missing required run_id (expected {expected_run_id!r})"
            return False, f"report.json run_id={actual_run_id!r} does not match expected {expected_run_id!r}"
    checks = data.get("checks")
    if isinstance(checks, dict):
        for check_name, check_val in checks.items():
            if check_val is False:
                return False, f"report.json check {check_name!r} failed"
            if isinstance(check_val, dict):
                if check_val.get("passed") is False or check_val.get("ok") is False:
                    return False, f"report.json check {check_name!r} failed"
    elif isinstance(checks, list):
        for idx, item in enumerate(checks):
            if item is False:
                return False, f"report.json checks[{idx}] failed"
            if isinstance(item, dict):
                if item.get("passed") is False or item.get("ok") is False:
                    label = item.get("name") or item.get("id") or f"checks[{idx}]"
                    return False, f"report.json check {label!r} failed"
    return True, None


def create_machine(instance: str, name: str, memory_mib: int | None, context: str) -> str:
    short_name = short_machine_name(name)
    create_cmd = [
        "sw",
        "machine",
        "create",
        short_name,
        "--instance",
        instance,
        "--no-credentials",
    ]
    if memory_mib:
        create_cmd.extend(["--memory-mib", str(memory_mib)])
    run_cmd(create_cmd, context=context)
    return machine_ref(instance, short_name)


def provision_machine(
    *,
    ref: str,
    apps: list[str],
    cua_version: str,
    install_swd: bool,
    swd_bin: str | None,
    local_src: str | None,
    rust_toolchain: str,
    context: str,
    features: str | None = None,
    remote_home: str | None = None,
    use_mbx: bool = True,
    mbx_remote_config: Mapping[str, str] | None = None,
    forward_cache_credentials: bool = False,
    forward_aws_env: bool = False,
) -> str:
    if local_src and len(apps) != 1:
        raise SystemExit("--local-src requires a single --app target")

    home = remote_home or detect_remote_home(ref, context=context)
    if local_src:
        app = apps[0]
        src = Path(local_src).resolve()
        run_cmd(
            [
                "sw",
                "fs",
                "sync",
                ref,
                str(src),
                f"{home}/{app}",
                "--exclude",
                "target",
                "--exclude",
                ".git",
            ],
            context=context,
        )

    swd_uploaded = False
    if install_swd:
        local_swd = Path(swd_bin).expanduser() if swd_bin else DEFAULT_LOCAL_SWD
        if local_swd.is_file():
            run_cmd(
                ["sw", "fs", "write", ref, f"{home}/.local/bin/swd", "--from", str(local_swd), "--mode", "0755"],
                context=context,
            )
            swd_uploaded = True

    has_remote_env = False
    remote_env_uploaded_or_attempted = False
    remote_env_path = f"{home}/.config/mbx/{QA_REMOTE_ENV_FILENAME}"
    namespace_override: str | None = None
    try:
        if use_mbx and mbx_remote_config:
            namespace_override = mbx_remote_config.get("MBX_REMOTE_NAMESPACE") or None
            remote_env_text = render_mbx_remote_env(
                mbx_remote_config,
                forward_cache_credentials=forward_cache_credentials,
                forward_aws_env=forward_aws_env,
            )
            if remote_env_text:
                mbx_cfg_dir = f"{home}/.config/mbx"
                run_cmd(
                    ["sw", "fs", "run", ref, "--", "sh", "-c", 'mkdir -p "$1" && chmod 700 "$1"', "_", mbx_cfg_dir],
                    context=context,
                )
                remote_env_uploaded_or_attempted = True
                run_cmd(
                    ["sw", "fs", "write", ref, remote_env_path, "--mode", "0600", "--stream"],
                    context=context,
                    input_text=remote_env_text,
                )
                has_remote_env = True

        setup_script = build_up_script(
            apps=apps,
            cua_version=cua_version,
            install_swd=install_swd,
            from_local=bool(local_src),
            rust_toolchain=rust_toolchain,
            swd_uploaded=swd_uploaded,
            features=features,
            use_mbx=use_mbx,
            mbx_remote_namespace_override=namespace_override,
            has_remote_env=has_remote_env,
            remote_env_path=remote_env_path,
        )
        run_cmd(["sw", "fs", "run", ref, "--", "bash", "-c", setup_script], context=context)
    finally:
        if remote_env_uploaded_or_attempted:
            try:
                run_cmd(["sw", "fs", "run", ref, "--", "rm", "-f", remote_env_path], context=context)
            except BaseException:
                pass
    run_cmd(
        ["sw", "fs", "write", ref, f"{home}/cua-qa/cua_qa.py", "--mode", "0755"],
        context=context,
        input_text=GUEST_HELPER_PY,
    )
    return home


def cmd_up(args: argparse.Namespace) -> int:
    apps = list(APP_REPOS.keys()) if args.app == "both" else [args.app]
    if args.local_src and len(apps) != 1:
        raise SystemExit("--local-src requires a single --app target")

    use_mbx = mbx_enabled(no_mbx=getattr(args, "no_mbx", False))
    mbx_remote_config = resolve_mbx_remote_config(args) if use_mbx else None

    if args.reuse:
        ref = machine_ref(args.instance, args.machine)
    else:
        ref = create_machine(args.instance, args.machine, args.memory_mib, args.context)

    provision_machine(
        ref=ref,
        apps=apps,
        cua_version=args.cua_driver_version,
        install_swd=args.install_swd,
        swd_bin=args.swd_bin,
        local_src=args.local_src,
        rust_toolchain=args.rust_toolchain,
        context=args.context,
        features=getattr(args, "features", None),
        use_mbx=use_mbx,
        mbx_remote_config=mbx_remote_config,
        forward_cache_credentials=bool(getattr(args, "forward_cache_credentials", False)),
        forward_aws_env=bool(getattr(args, "mbx_forward_aws_env", False)),
    )
    print(f"READY {ref} apps={','.join(apps)}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    ref = machine_ref(args.instance, args.machine)
    remote_home = getattr(args, "remote_home", None) or detect_remote_home(ref, context=args.context)
    script_path = Path(args.script).resolve()
    remote_script = f"{remote_home}/cua-qa/{script_path.name}"
    remote_out = args.remote_out or f"{remote_home}/cua-qa/out"
    run_id = getattr(args, "run_id", None) or ""

    run_cmd(
        ["sw", "fs", "write", ref, remote_script, "--from", str(script_path), "--mode", "0755"],
        context=args.context,
    )

    runner = "python3" if script_path.suffix == ".py" else "bash"
    exec_script = build_run_script(
        app=args.app,
        remote_script=remote_script,
        remote_out=remote_out,
        runner=runner,
        screen=args.screen,
        timeout=args.timeout,
        with_swd=bool(args.with_swd),
        run_id=run_id,
    )
    run_rc = 0
    try:
        run_cmd(["sw", "fs", "run", ref, "--", "bash", "-c", exec_script], context=args.context)
    except subprocess.CalledProcessError as exc:
        run_rc = int(exc.returncode or 1)
    finally:
        if args.out:
            out_dir = Path(args.out).resolve()
            out_dir.mkdir(parents=True, exist_ok=True)
            try:
                run_cmd(
                    ["sw", "fs", "sync", ref, str(out_dir), remote_out, "--pull", "--conflict=overwrite"],
                    context=args.context,
                )
            except subprocess.CalledProcessError:
                if run_rc == 0:
                    raise
    return run_rc


def default_smoke_script(app: str, local_src: str | None) -> Path:
    if local_src:
        candidate = Path(local_src).resolve() / "scripts" / "boat-qa-smoke.py"
        if candidate.is_file():
            return candidate
    repo_root = Path(__file__).resolve().parents[3] / app
    candidate = repo_root / "scripts" / "boat-qa-smoke.py"
    if candidate.is_file():
        return candidate
    raise SystemExit(f"Could not find scripts/boat-qa-smoke.py for {app}; pass --script explicitly")


def _install_termination_handlers() -> dict[int, Any]:
    if threading.current_thread() is not threading.main_thread():
        return {}
    previous: dict[int, Any] = {}

    def _handle(signum: int, _frame: Any) -> None:
        raise _Terminated(128 + signum)

    for sig in (signal.SIGTERM, signal.SIGHUP):
        previous[sig] = signal.getsignal(sig)
        signal.signal(sig, _handle)
    return previous


def _restore_signal_handlers(previous: dict[int, Any]) -> None:
    for sig, handler in previous.items():
        signal.signal(sig, handler)


def cmd_smoke(args: argparse.Namespace) -> int:
    """One-shot agent-safe QA run: create -> provision -> run -> pull -> verify -> destroy."""
    if args.machine and "/" in args.machine:
        raise SystemExit(
            f"--machine must be an unqualified name without '/' in smoke mode (got {args.machine!r}); "
            "use --instance to choose the provider"
        )
    use_mbx = mbx_enabled(no_mbx=getattr(args, "no_mbx", False))
    mbx_remote_config = resolve_mbx_remote_config(args) if use_mbx else None
    prefix = "qa-sw" if args.app == "somewhere-desktop" else "qa-pi"
    machine = args.machine or f"{prefix}-{os.getpid()}-{int(time.time()) % 10000}"
    ref = machine_ref(args.instance, machine)
    script_path = Path(args.script).resolve() if args.script else default_smoke_script(args.app, args.local_src)
    with_swd = (args.app == "somewhere-desktop") and not args.no_swd
    run_id = new_run_id()
    if args.out:
        out_dir = Path(args.out).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
    else:
        out_dir = Path(tempfile.mkdtemp(prefix=f"{args.app}-qa-")).resolve()

    source_meta = collect_source_meta(args.local_src)
    started_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    report_path = out_dir / "report.json"
    meta_path = out_dir / "meta.json"
    features = getattr(args, "features", None)

    down_args = argparse.Namespace(
        context=args.context,
        instance=args.instance,
        machine=ref,
    )

    rc = 1
    run_rc: int | None = None
    report_ok = False
    report_error: str | None = None
    created = False
    destroyed = False
    destroy_error: str | None = None
    should_destroy = False
    prev_handlers = _install_termination_handlers()

    try:
        created_ref = create_machine(args.instance, machine, args.memory_mib, args.context)
        ref = created_ref
        down_args.machine = ref
        created = True

        remote_home = provision_machine(
            ref=ref,
            apps=[args.app],
            cua_version=args.cua_driver_version,
            install_swd=with_swd,
            swd_bin=args.swd_bin,
            local_src=args.local_src,
            rust_toolchain=args.rust_toolchain,
            context=args.context,
            features=features,
            use_mbx=use_mbx,
            mbx_remote_config=mbx_remote_config,
            forward_cache_credentials=bool(getattr(args, "forward_cache_credentials", False)),
            forward_aws_env=bool(getattr(args, "mbx_forward_aws_env", False)),
        )

        run_args = argparse.Namespace(
            context=args.context,
            instance=args.instance,
            machine=ref,
            app=args.app,
            script=str(script_path),
            out=str(out_dir),
            remote_out=f"{remote_home}/cua-qa/out",
            remote_home=remote_home,
            run_id=run_id,
            screen=args.screen,
            timeout=args.timeout,
            with_swd=with_swd,
        )
        run_rc = cmd_run(run_args)
        rc = run_rc
    except subprocess.CalledProcessError as exc:
        rc = int(exc.returncode or 1)
    except _Terminated as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 143
    except KeyboardInterrupt:
        rc = 130
    finally:
        should_destroy = created and (rc == 0 or not args.keep_on_failure)
        if should_destroy:
            try:
                cmd_down(down_args)
                destroyed = True
            except Exception as exc:
                destroyed = False
                destroy_error = str(exc)
        _restore_signal_handlers(prev_handlers)

    if run_rc == 0:
        report_ok, report_error = validate_report(report_path, expected_run_id=run_id)
    elif report_path.is_file():
        report_ok, report_error = validate_report(report_path, expected_run_id=run_id)

    run_passed = (run_rc == 0) and report_ok
    if run_rc == 0 and not report_ok and rc == 0:
        rc = 1
    if should_destroy and not destroyed and rc == 0:
        rc = 1
    passed = run_passed and (destroyed if should_destroy else True)

    finished_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    meta = {
        "run_id": run_id,
        "app": args.app,
        "instance": args.instance,
        "machine": ref,
        "features": features,
        "script": str(script_path),
        **source_meta,
        "started_at": started_at,
        "finished_at": finished_at,
        "run_rc": run_rc,
        "run_passed": run_passed,
        "report_valid": report_ok,
        "report_error": report_error,
        "destroyed": destroyed,
        "destroy_error": destroy_error,
        "passed": passed,
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    summary: dict[str, Any] = {
        "passed": passed,
        "run_passed": run_passed,
        "run_id": run_id,
        "app": args.app,
        "instance": args.instance,
        "machine": ref,
        "out": str(out_dir),
        "report": str(report_path),
        "meta": str(meta_path),
        "destroyed": destroyed,
    }
    if report_error:
        summary["report_error"] = report_error
    if destroy_error:
        summary["destroy_error"] = destroy_error
    print(json.dumps(summary))
    return rc


def cmd_pull(args: argparse.Namespace) -> int:
    ref = machine_ref(args.instance, args.machine)
    out_dir = Path(args.local_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    run_cmd(
        ["sw", "fs", "sync", ref, str(out_dir), args.remote_dir, "--pull", "--conflict=overwrite"],
        context=args.context,
    )
    return 0


def cmd_down(args: argparse.Namespace) -> int:
    ref = machine_ref(args.instance, args.machine)
    name = short_machine_name(args.machine)
    run_cmd(
        ["sw", "machine", "destroy", ref],
        context=args.context,
        input_text=f"{name}\n",
    )
    return 0


def _add_mbx_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument("--no-mbx", action="store_true", help="Disable mr-boxington (mbx) compiler caching")
    subparser.add_argument("--mbx-remote-url", help="Remote mbx cache URL (defaults to MBX_REMOTE_URL)")
    subparser.add_argument(
        "--mbx-remote-namespace",
        help="Remote mbx cache namespace (defaults to MBX_REMOTE_NAMESPACE, or fairly-certain/<app>)",
    )
    subparser.add_argument(
        "--mbx-remote-mode",
        help="Remote mbx cache mode: read-only (default) or read-write (defaults to MBX_REMOTE_MODE)",
    )
    subparser.add_argument(
        "--mbx-remote-trust-writes",
        action="store_true",
        help="Allow local (non-CI) shells to write to the remote mbx cache (requires read-write mode)",
    )
    subparser.add_argument(
        "--mbx-remote-s3-endpoint",
        help="S3-compatible endpoint URL for remote mbx cache (defaults to MBX_REMOTE_S3_ENDPOINT)",
    )
    subparser.add_argument(
        "--mbx-remote-s3-region",
        help="S3 region for remote mbx cache (defaults to MBX_REMOTE_S3_REGION or auto for Cloudflare R2)",
    )
    subparser.add_argument(
        "--forward-cache-credentials",
        action="store_true",
        help="Explicitly forward host remote-cache credentials (MBX_REMOTE_S3_* or MBX_REMOTE_TOKEN) into the guest",
    )
    subparser.add_argument(
        "--mbx-forward-aws-env",
        action="store_true",
        help="For s3:// URLs with --forward-cache-credentials, fall back to ambient AWS_* env vars when MBX_REMOTE_S3_* vars are unset",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Provision and run live Rune desktop QA on any Debian/Ubuntu Somewhere compute "
            "provider (--instance boat, daytona, modal, local, etc.) via MIT cua-driver."
        )
    )
    parser.add_argument("--context", default=DEFAULT_CONTEXT, help="Somewhere context (default: default)")
    parser.add_argument("--instance", default=DEFAULT_INSTANCE, help="Somewhere compute provider instance (default: boat)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_up = sub.add_parser("up", help="Provision sandbox, install cua-driver, build desktop app(s)")
    p_up.add_argument("machine", help="Machine name (e.g. qa-sw-1)")
    p_up.add_argument("--instance", default=argparse.SUPPRESS, help="Somewhere compute provider instance")
    p_up.add_argument("--context", default=argparse.SUPPRESS, help="Somewhere context")
    p_up.add_argument("--app", choices=["somewhere-desktop", "plugged-in-desktop", "both"], default="somewhere-desktop")
    p_up.add_argument("--cua-driver-version", default=DEFAULT_CUA_DRIVER_VERSION)
    p_up.add_argument("--rust-toolchain", default=DEFAULT_RUST_TOOLCHAIN, help="Fallback Rust toolchain when repo has no rust-toolchain.toml")
    p_up.add_argument("--install-swd", action="store_true", help="Also install swd inside the sandbox")
    p_up.add_argument("--swd-bin", help="Local linux-amd64 swd binary to upload when --install-swd is set")
    p_up.add_argument("--local-src", help="Sync a local checkout instead of cloning from GitHub")
    p_up.add_argument("--memory-mib", type=int, help="Optional memory override in MiB")
    p_up.add_argument("--features", help="Optional Cargo features passed to cargo build --features (e.g. plugged-in-live)")
    p_up.add_argument("--reuse", action="store_true", help="Reuse an already created sandbox")
    _add_mbx_args(p_up)
    p_up.set_defaults(func=cmd_up)

    p_run = sub.add_parser("run", help="Run a desktop QA script under Xvfb + openbox + lavapipe + cua-driver")
    p_run.add_argument("machine", help="Machine name")
    p_run.add_argument("--instance", default=argparse.SUPPRESS, help="Somewhere compute provider instance")
    p_run.add_argument("--context", default=argparse.SUPPRESS, help="Somewhere context")
    p_run.add_argument("--app", choices=["somewhere-desktop", "plugged-in-desktop"], required=True)
    p_run.add_argument("--script", required=True, help="Local Python or shell QA script to run")
    p_run.add_argument("--out", help="Local directory to pull artifacts into (pulled even on failure)")
    p_run.add_argument("--remote-out", help="Remote output directory (defaults to <remote $HOME>/cua-qa/out)")
    p_run.add_argument("--screen", default=DEFAULT_SCREEN, help="Xvfb screen geometry (default: 1440x900x24)")
    p_run.add_argument("--timeout", type=int, default=180, help="Timeout in seconds (default: 180)")
    p_run.add_argument("--with-swd", action="store_true", help="Start a live swd daemon inside the sandbox")
    p_run.set_defaults(func=cmd_run)

    p_smoke = sub.add_parser(
        "smoke",
        help="One-shot agent-safe QA: create sandbox, build, run smoke script, pull artifacts, destroy sandbox",
    )
    p_smoke.add_argument("--app", choices=["somewhere-desktop", "plugged-in-desktop"], required=True)
    p_smoke.add_argument("--instance", default=argparse.SUPPRESS, help="Somewhere compute provider instance (default: boat)")
    p_smoke.add_argument("--context", default=argparse.SUPPRESS, help="Somewhere context (default: default)")
    p_smoke.add_argument("--machine", help="Optional unqualified sandbox name without '/' (auto-generated if omitted)")
    p_smoke.add_argument("--local-src", help="Local desktop checkout to sync (recommended for uncommitted edits)")
    p_smoke.add_argument("--script", help="QA script path (defaults to <repo>/scripts/boat-qa-smoke.py)")
    p_smoke.add_argument("--out", help="Local directory for pulled artifacts (unique temp dir created if omitted)")
    p_smoke.add_argument("--cua-driver-version", default=DEFAULT_CUA_DRIVER_VERSION)
    p_smoke.add_argument("--rust-toolchain", default=DEFAULT_RUST_TOOLCHAIN)
    p_smoke.add_argument("--features", help="Optional Cargo features passed to cargo build --features (e.g. plugged-in-live)")
    p_smoke.add_argument("--swd-bin", help="Local linux-amd64 swd binary to upload when running somewhere-desktop")
    p_smoke.add_argument("--no-swd", action="store_true", help="Skip installing/starting swd inside the sandbox")
    p_smoke.add_argument("--memory-mib", type=int, help="Optional memory override in MiB")
    p_smoke.add_argument("--screen", default=DEFAULT_SCREEN)
    p_smoke.add_argument("--timeout", type=int, default=210)
    p_smoke.add_argument("--keep-on-failure", action="store_true", help="Keep the sandbox alive if the smoke script fails")
    _add_mbx_args(p_smoke)
    p_smoke.set_defaults(func=cmd_smoke)

    p_pull = sub.add_parser("pull", help="Pull artifacts from a running QA sandbox")
    p_pull.add_argument("machine")
    p_pull.add_argument("remote_dir")
    p_pull.add_argument("local_dir")
    p_pull.add_argument("--instance", default=argparse.SUPPRESS, help="Somewhere compute provider instance")
    p_pull.add_argument("--context", default=argparse.SUPPRESS, help="Somewhere context")
    p_pull.set_defaults(func=cmd_pull)

    p_down = sub.add_parser("down", help="Destroy a temporary QA sandbox")
    p_down.add_argument("machine")
    p_down.add_argument("--instance", default=argparse.SUPPRESS, help="Somewhere compute provider instance")
    p_down.add_argument("--context", default=argparse.SUPPRESS, help="Somewhere context")
    p_down.set_defaults(func=cmd_down)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
