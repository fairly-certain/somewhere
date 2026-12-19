#!/usr/bin/env python3
"""Provision and run live desktop UI QA for Rune apps on Somewhere sandboxes via MIT cua-driver.

Supports both ``somewhere-desktop`` and ``plugged-in-desktop`` on any Debian/Ubuntu Somewhere
compute provider (``--instance boat``, ``daytona``, ``modal``, ``local``, etc.) without touching
host displays, user daemons, or credentials. Uses Xvfb + openbox + xdotool + Mesa lavapipe
software Vulkan + AT-SPI + standalone MIT ``cua-driver`` (no ``cua-perception``, telemetry
disabled, ``--no-overlay``).
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

DEFAULT_CUA_DRIVER_VERSION = "0.76.8"
DEFAULT_RUST_TOOLCHAIN = "1.100.0"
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


def sw_env(context: str) -> dict[str, str]:
    env = os.environ.copy()
    env["SOMEWHERE_CONTEXT"] = context
    return env


def machine_ref(instance: str, name: str) -> str:
    return name if "/" in name else f"{instance}/{name}"


def short_machine_name(name: str) -> str:
    return name.split("/", 1)[-1]


def build_up_script(
    apps: list[str],
    cua_version: str,
    install_swd: bool,
    from_local: bool,
    rust_toolchain: str = DEFAULT_RUST_TOOLCHAIN,
    swd_uploaded: bool = False,
) -> str:
    lines = [
        "set -euo pipefail",
        "sudo apt-get update -qq",
        (
            "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "
            "xvfb xauth at-spi2-core zenity openbox xdotool "
            "libpipewire-0.3-dev libxkbcommon-dev libwayland-dev libx11-dev libfontconfig1-dev "
            "libvulkan1 libx11-6 libx11-xcb1 libxcb1 libxcursor1 libxi6 libxrandr2 "
            "libxkbcommon0 libxkbcommon-x11-0 libfontconfig1"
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
                f'cd "$HOME/{app}"',
                f'echo "=== building {app} ($(git rev-parse --short HEAD 2>/dev/null || echo local)) ==="',
                (
                    f'if [ ! -f rust-toolchain.toml ] && [ -x /usr/local/cargo/bin/rustup ]; then '
                    f'RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo '
                    f'/usr/local/cargo/bin/rustup toolchain list | grep -q "^{shlex.quote(rust_toolchain)}" || '
                    f'RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo '
                    f'/usr/local/cargo/bin/rustup toolchain install {shlex.quote(rust_toolchain)} --profile minimal || true; '
                    f'RUSTUP_TOOLCHAIN={shlex.quote(rust_toolchain)} /usr/local/cargo/bin/cargo build --bin {shlex.quote(app)}; '
                    f'else cargo build --bin {shlex.quote(app)}; fi'
                ),
                f'ls -lh "target/debug/{app}"',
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
) -> str:
    with_swd_flag = "1" if with_swd else "0"
    return f"""set -euo pipefail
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
  USER="${{USER:-user}}" HOME="$root" XDG_STATE_HOME="$root/state" XDG_CONFIG_HOME="$root/cfg" XDG_RUNTIME_DIR="$root" \\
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

env -i USER="${{USER:-user}}" HOME="$root" XDG_RUNTIME_DIR="$root" XDG_CONFIG_HOME="$root/cfg" XDG_STATE_HOME="$root/state" \\
  PATH="$HOME/cua-qa/bin:$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin" LANG=C.UTF-8 \\
  PYTHONPATH="$HOME/cua-qa" \\
  DO_NOT_TRACK=1 CUA_TELEMETRY_ENABLED=false CUA_DRIVER_RS_HOME="$HOME/cua-qa/home" \\
  CUA_DRIVER_BIN="$HOME/cua-qa/bin/cua-driver" \\
  DESKTOP_APP_BIN="$HOME/{app}/target/debug/{app}" \\
  QA_OUT_DIR={shlex.quote(remote_out)} \\
  SW_SOCKET="$SW_SOCK" SOMEWHERE_SOCKET="$SW_SOCK" \\
  WINIT_UNIX_BACKEND=x11 VK_ICD_FILENAMES=/usr/share/vulkan/icd.d/lvp_icd.json \\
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


def cmd_up(args: argparse.Namespace) -> int:
    apps = list(APP_REPOS.keys()) if args.app == "both" else [args.app]
    ref = machine_ref(args.instance, args.machine)
    name = short_machine_name(args.machine)

    if not args.reuse:
        create_cmd = [
            "sw",
            "machine",
            "create",
            name,
            "--instance",
            args.instance,
            "--no-credentials",
        ]
        if args.memory_mib:
            create_cmd.extend(["--memory-mib", str(args.memory_mib)])
        run_cmd(create_cmd, context=args.context)

    if args.local_src:
        if len(apps) != 1:
            raise SystemExit("--local-src requires a single --app target")
        app = apps[0]
        src = Path(args.local_src).resolve()
        run_cmd(
            [
                "sw",
                "fs",
                "sync",
                ref,
                str(src),
                f"/home/user/{app}",
                "--exclude",
                "target",
                "--exclude",
                ".git",
            ],
            context=args.context,
        )

    swd_uploaded = False
    if args.install_swd:
        local_swd = Path(args.swd_bin).expanduser() if args.swd_bin else DEFAULT_LOCAL_SWD
        if local_swd.is_file():
            run_cmd(
                ["sw", "fs", "write", ref, "/home/user/.local/bin/swd", "--from", str(local_swd), "--mode", "0755"],
                context=args.context,
            )
            swd_uploaded = True

    setup_script = build_up_script(
        apps=apps,
        cua_version=args.cua_driver_version,
        install_swd=args.install_swd,
        from_local=bool(args.local_src),
        rust_toolchain=args.rust_toolchain,
        swd_uploaded=swd_uploaded,
    )
    run_cmd(["sw", "fs", "run", ref, "--", "bash", "-c", setup_script], context=args.context)
    run_cmd(
        ["sw", "fs", "write", ref, "/home/user/cua-qa/cua_qa.py", "--mode", "0755"],
        context=args.context,
        input_text=GUEST_HELPER_PY,
    )
    print(f"READY {ref} apps={','.join(apps)}")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    ref = machine_ref(args.instance, args.machine)
    script_path = Path(args.script).resolve()
    remote_script = f"/home/user/cua-qa/{script_path.name}"
    remote_out = args.remote_out or "/home/user/cua-qa/out"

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


def cmd_smoke(args: argparse.Namespace) -> int:
    """One-shot agent-safe QA run: up -> run -> pull (even on failure) -> destroy."""
    prefix = "qa-sw" if args.app == "somewhere-desktop" else "qa-pi"
    machine = args.machine or f"{prefix}-{os.getpid()}-{int(time.time()) % 10000}"
    script_path = Path(args.script).resolve() if args.script else default_smoke_script(args.app, args.local_src)
    with_swd = (args.app == "somewhere-desktop") and not args.no_swd
    out_dir = Path(args.out or f"/tmp/{args.app}-qa").resolve()

    up_args = argparse.Namespace(
        context=args.context,
        instance=args.instance,
        machine=machine,
        app=args.app,
        cua_driver_version=args.cua_driver_version,
        rust_toolchain=args.rust_toolchain,
        install_swd=with_swd,
        swd_bin=args.swd_bin,
        local_src=args.local_src,
        memory_mib=args.memory_mib,
        reuse=False,
    )
    run_args = argparse.Namespace(
        context=args.context,
        instance=args.instance,
        machine=machine,
        app=args.app,
        script=str(script_path),
        out=str(out_dir),
        remote_out="/home/user/cua-qa/out",
        screen=args.screen,
        timeout=args.timeout,
        with_swd=with_swd,
    )
    down_args = argparse.Namespace(
        context=args.context,
        instance=args.instance,
        machine=machine,
    )

    rc = 1
    created = False
    destroyed = False
    try:
        cmd_up(up_args)
        created = True
        rc = cmd_run(run_args)
    finally:
        should_destroy = created and (rc == 0 or not args.keep_on_failure)
        if should_destroy:
            try:
                cmd_down(down_args)
                destroyed = True
            except subprocess.CalledProcessError:
                destroyed = False

    summary = {
        "passed": rc == 0,
        "app": args.app,
        "instance": args.instance,
        "machine": machine_ref(args.instance, machine),
        "out": str(out_dir),
        "report": str(out_dir / "report.json"),
        "destroyed": destroyed,
    }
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
    p_up.add_argument("--reuse", action="store_true", help="Reuse an already created sandbox")
    p_up.set_defaults(func=cmd_up)

    p_run = sub.add_parser("run", help="Run a desktop QA script under Xvfb + openbox + lavapipe + cua-driver")
    p_run.add_argument("machine", help="Machine name")
    p_run.add_argument("--instance", default=argparse.SUPPRESS, help="Somewhere compute provider instance")
    p_run.add_argument("--context", default=argparse.SUPPRESS, help="Somewhere context")
    p_run.add_argument("--app", choices=["somewhere-desktop", "plugged-in-desktop"], required=True)
    p_run.add_argument("--script", required=True, help="Local Python or shell QA script to run")
    p_run.add_argument("--out", help="Local directory to pull artifacts into (pulled even on failure)")
    p_run.add_argument("--remote-out", default="/home/user/cua-qa/out")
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
    p_smoke.add_argument("--machine", help="Optional sandbox name (auto-generated if omitted)")
    p_smoke.add_argument("--local-src", help="Local desktop checkout to sync (recommended for uncommitted edits)")
    p_smoke.add_argument("--script", help="QA script path (defaults to <repo>/scripts/boat-qa-smoke.py)")
    p_smoke.add_argument("--out", help="Local directory for pulled screenshots and report.json")
    p_smoke.add_argument("--cua-driver-version", default=DEFAULT_CUA_DRIVER_VERSION)
    p_smoke.add_argument("--rust-toolchain", default=DEFAULT_RUST_TOOLCHAIN)
    p_smoke.add_argument("--swd-bin", help="Local linux-amd64 swd binary to upload when running somewhere-desktop")
    p_smoke.add_argument("--no-swd", action="store_true", help="Skip installing/starting swd inside the sandbox")
    p_smoke.add_argument("--memory-mib", type=int, help="Optional memory override in MiB")
    p_smoke.add_argument("--screen", default=DEFAULT_SCREEN)
    p_smoke.add_argument("--timeout", type=int, default=210)
    p_smoke.add_argument("--keep-on-failure", action="store_true", help="Keep the sandbox alive if the smoke script fails")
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
