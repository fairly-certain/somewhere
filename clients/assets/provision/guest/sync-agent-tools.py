"""Install a pinned MCP and merge local registrations, preserving shared source files."""

import json
import fcntl
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
try:
    import tomllib
except ImportError:
    print("agent tools: Python 3.11 or newer is required", file=sys.stderr)
    sys.exit(1)


HOME = Path.home()
HERE = Path(__file__).resolve().parent


def read_json(path):
    text = path.read_text() if path.exists() else "{}"
    # OpenCode also accepts JSONC. Keep quoted strings intact while removing comments
    # and trailing commas for the standard JSON decoder. The saved file is plain JSON.
    text = re.sub(r'("(?:\\.|[^"\\])*")|//[^\n]*|/\*[\s\S]*?\*/',
                  lambda match: match[1] if match[1] else " ", text)
    text = re.sub(r'("(?:\\.|[^"\\])*")|,(\s*[}\]])',
                  lambda match: match[1] if match[1] else match[2], text)
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected an object")
    return data


def local_parents(path):
    # A guest may share ~/.pi or ~/.codex with its host. Detach only the directory
    # chain being edited; leave siblings linked to their original shared files.
    current = HOME
    for part in path.relative_to(HOME).parts[:-1]:
        current = current / part
        if current.is_symlink():
            source = current.resolve(strict=True)
            children = list(source.iterdir())
            current.unlink()
            current.mkdir(mode=0o700)
            for child in children:
                (current / child.name).symlink_to(child)
        else:
            current.mkdir(mode=0o700, exist_ok=True)


def write_local(path, content, mode=0o600):
    local_parents(path)
    if not path.is_symlink() and path.exists() and path.read_text() == content:
        path.chmod(mode)
        return
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as staged:
        temporary = Path(staged.name)
        try:
            staged.write(content)
            staged.flush()
            temporary.chmod(mode)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def checked(command, **kwargs):
    # Client config can contain secrets: never relay command stderr or file contents.
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False, timeout=300, **kwargs)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{Path(command[0]).name} timed out; previous launcher remains installed") from None
    if result.returncode:
        raise RuntimeError(f"{Path(command[0]).name} failed (exit {result.returncode}); previous launcher remains installed")
    return result.stdout


def validate_forge_binary(raw):
    if raw is None or raw == "":
        return None
    if any(ch in raw for ch in ("\n", "\r", "\x00")):
        raise ValueError("SOMEWHERE_MCP_BINARY must not contain control characters")
    if raw != raw.strip():
        raise ValueError("SOMEWHERE_MCP_BINARY must not contain leading or trailing whitespace")
    path = Path(raw)
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError("SOMEWHERE_MCP_BINARY must be an absolute path to an executable somewhere binary")
    return raw


def validate_mcp_profile(raw):
    profile = (raw or "").strip() or "coding"
    if profile not in ("coding", "ops", "all"):
        raise ValueError("SOMEWHERE_MCP_PROFILE must be coding, ops, or all")
    return profile


def mcp_server_args(profile):
    if profile == "all":
        return ["mcp", "serve"]
    return ["mcp", "serve", "--profile", profile]


def is_legacy_forge_mcp_entry(entry):
    if not isinstance(entry, dict):
        return False
    cmd = entry.get("command")
    if isinstance(cmd, list) and len(cmd) >= 3 and cmd[1] == "mcp" and cmd[2] == "serve":
        return True
    args = entry.get("args")
    if isinstance(args, list) and len(args) >= 2 and args[0] == "mcp" and args[1] == "serve":
        return True
    return False


def format_codex_value(key, value):
    if key == "args":
        return "[" + ", ".join(json.dumps(arg, ensure_ascii=False) for arg in value) + "]"
    return json.dumps(value, ensure_ascii=False)


def render_codex_table(name, entry):
    return (f"[mcp_servers.{name}]\ncommand = "
            + format_codex_value("command", entry["command"])
            + "\nargs = "
            + format_codex_value("args", entry["args"])
            + "\n")


def update_codex_table(block, entry):
    """Update only command and args in a dedicated [mcp_servers.<name>] block, keeping user keys."""
    first_nl = block.find("\n")
    if first_nl == -1:
        header = block + "\n"
        body = ""
    else:
        header = block[: first_nl + 1]
        body = block[first_nl + 1 :]
    lines = body.splitlines(keepends=True)
    out = []
    seen = set()
    insert_at = 0
    index = 0
    while index < len(lines):
        stripped = lines[index].strip()
        if not stripped or stripped.startswith("#"):
            out.append(lines[index])
            index += 1
            continue
        parsed = None
        end = index
        while end < len(lines):
            try:
                parsed = tomllib.loads("".join(lines[index : end + 1]))
                break
            except tomllib.TOMLDecodeError:
                end += 1
        if parsed is None:
            raise ValueError("cannot update Codex layout safely")
        if len(parsed) == 1:
            key, val = next(iter(parsed.items()))
            if key in entry and not isinstance(val, dict):
                out.append(f"{key} = {format_codex_value(key, entry[key])}\n")
                seen.add(key)
                insert_at = len(out)
                index = end + 1
                continue
        out.extend(lines[index : end + 1])
        index = end + 1
    missing = [f"{key} = {format_codex_value(key, entry[key])}\n" for key in ("command", "args") if key not in seen]
    if missing:
        if insert_at > 0 and not out[insert_at - 1].endswith("\n"):
            out[insert_at - 1] += "\n"
        out[insert_at:insert_at] = missing
    return header + "".join(out)


def codex_registration(source, entries, drop_legacy_forge=False):
    """Change only command and args in our dedicated TOML tables, checking the parsed result independently."""
    # `codex mcp add` rewrites the full MCP map, dropping unknown keys and defaults.
    before = tomllib.loads(source)
    servers = before.setdefault("mcp_servers", {})
    if not isinstance(servers, dict):
        raise ValueError("Codex mcp_servers must be a table")
    remove_names = set()
    if drop_legacy_forge and is_legacy_forge_mcp_entry(servers.get("forge")):
        del servers["forge"]
        remove_names.add("forge")
    managed = dict(entries)
    for name, entry in entries:
        existing = servers.get(name)
        if existing is None:
            servers[name] = dict(entry)
        elif isinstance(existing, dict):
            merged = dict(existing)
            merged.update(entry)
            servers[name] = merged
        else:
            raise ValueError(f"Codex mcp_servers.{name} must be a table")
    headers = []
    for match in re.finditer(r"(?m)^[ \t]*\[[^\n]*\][ \t\r]*(?:#[^\n]*)?$", source):
        try:
            table = tomllib.loads(match[0] + "\n__forge_table_probe__ = true\n")
        except tomllib.TOMLDecodeError:
            continue
        keys = []
        while isinstance(table, dict) and len(table) == 1 and "__forge_table_probe__" not in table:
            key, table = next(iter(table.items()))
            keys.append(key)
        headers.append((match.start(), tuple(keys)))
    chunks = []
    cursor = 0
    replaced = set()
    for index, (start, keys) in enumerate(headers):
        if len(keys) >= 2 and keys[0] == "mcp_servers" and keys[1] in remove_names:
            end = headers[index + 1][0] if index + 1 < len(headers) else len(source)
            chunks.append(source[cursor:start])
            cursor = end
            continue
        if len(keys) != 2 or keys[0] != "mcp_servers" or keys[1] not in managed:
            continue
        name = keys[1]
        end = headers[index + 1][0] if index + 1 < len(headers) else len(source)
        chunks.append(source[cursor:start])
        chunks.append(update_codex_table(source[start:end], managed[name]))
        replaced.add(name)
        cursor = end
    chunks.append(source[cursor:])
    result = "".join(chunks)
    for name, entry in entries:
        if name not in replaced:
            separator = "" if not result or result.endswith("\n\n") else "\n" if result.endswith("\n") else "\n\n"
            result += separator + render_codex_table(name, entry)
    # A header-looking line inside a multiline string or an inline target entry
    # must never cause edits to another setting. Refuse unsupported layouts safely.
    try:
        after = tomllib.loads(result)
    except tomllib.TOMLDecodeError:
        names = ", ".join(f"[mcp_servers.{name}]" for name, _ in entries)
        raise ValueError(f"cannot update Codex layout safely; use dedicated {names} tables") from None
    if after != before:
        raise ValueError("Codex edit would change unrelated settings; configuration was not written")
    return result


def claude_config_paths():
    paths = [HOME / ".claude.json"]
    seen = {paths[0].resolve(strict=False)}
    env_dir = os.environ.get("CLAUDE_CONFIG_DIR", "").strip()
    candidates = []
    if env_dir:
        candidates.append(Path(env_dir) / ".claude.json")
    for entry in sorted(HOME.glob(".claude-*")):
        if entry.is_dir() and not entry.is_symlink():
            config_file = entry / ".claude.json"
            if config_file.exists():
                candidates.append(config_file)
    for candidate in candidates:
        try:
            candidate.relative_to(HOME)
        except ValueError:
            continue
        key = candidate.resolve(strict=False)
        if key not in seen:
            seen.add(key)
            paths.append(candidate)
    return paths


def claude_settings_paths():
    settings = []
    seen = set()
    for cfg in claude_config_paths():
        if cfg == HOME / ".claude.json":
            target = HOME / ".claude/settings.json"
        else:
            target = cfg.parent / "settings.json"
        try:
            target.relative_to(HOME)
        except ValueError:
            continue
        key = target.resolve(strict=False)
        if key not in seen:
            seen.add(key)
            settings.append(target)
    return settings


def merge_offload_hook_settings(path, hook_path):
    data = read_json(path)
    hooks = data.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise ValueError(f"{path}: hooks must be an object")
    pre = hooks.setdefault("PreToolUse", [])
    if not isinstance(pre, list):
        raise ValueError(f"{path}: hooks.PreToolUse must be a list")
    hook_cmd = str(hook_path)
    filtered = []
    for entry in pre:
        if isinstance(entry, dict) and entry.get("matcher") == "Bash":
            sub_hooks = entry.get("hooks")
            if isinstance(sub_hooks, list) and any(
                isinstance(h, dict) and (
                    h.get("command") == hook_cmd
                    or str(h.get("command", "")).endswith("/sw-offload-hook")
                    or str(h.get("command", "")).endswith("/forge-offload-hook")
                )
                for h in sub_hooks
            ):
                continue
        filtered.append(entry)
    filtered.append({
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": hook_cmd}],
    })
    hooks["PreToolUse"] = filtered
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def main(version):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("MCP version must be an exact stable version (x.y.z)")
    forge_binary = validate_forge_binary(os.environ.get("SOMEWHERE_MCP_BINARY", ""))
    mcp_profile = validate_mcp_profile(os.environ.get("SOMEWHERE_MCP_PROFILE", ""))
    mcp_args = mcp_server_args(mcp_profile)
    with_offload_hook = os.environ.get("SOMEWHERE_WITH_OFFLOAD_HOOK", "").strip().lower() in ("1", "true", "yes")
    node = shutil.which("node")
    if not node or not shutil.which("npm"):
        raise RuntimeError("Node.js and npm must be installed before syncing agent tools")
    launcher = HOME / ".local/bin/sw-chrome-devtools-mcp"
    legacy_launcher = HOME / ".local/bin/forge-chrome-devtools-mcp"
    codex_home = Path(os.environ.get("CODEX_HOME", HOME / ".codex"))
    pi_home = Path(os.environ.get("PI_CODING_AGENT_DIR", HOME / ".pi/agent"))
    xdg = Path(os.environ.get("XDG_CONFIG_HOME", HOME / ".config"))
    opencode = xdg / "opencode/opencode.json"
    if opencode.with_suffix(".jsonc").exists():
        opencode = opencode.with_suffix(".jsonc")
    claude_entries = {
        "chrome-devtools": {"command": str(launcher), "args": [], "type": "stdio"},
        **({"somewhere": {"command": forge_binary, "args": mcp_args, "type": "stdio"}} if forge_binary else {}),
    }
    definitions = [
        *((path, "mcpServers", claude_entries) for path in claude_config_paths()),
        (pi_home / "mcp.json", "mcpServers", {
            "chrome-devtools": {"command": str(launcher), "args": []},
            **({"somewhere": {"command": forge_binary, "args": mcp_args}} if forge_binary else {}),
        }),
        (HOME / ".omp/agent/mcp.json", "mcpServers", {
            "chrome-devtools": {"command": str(launcher), "args": [], "type": "stdio"},
            **({"somewhere": {"command": forge_binary, "args": mcp_args, "type": "stdio"}} if forge_binary else {}),
        }),
        (opencode, "mcp", {
            "chrome-devtools": {"type": "local", "command": [str(launcher)], "enabled": True},
            **({"somewhere": {"type": "local", "command": [forge_binary, *mcp_args], "enabled": True}} if forge_binary else {}),
        }),
    ]
    updates = []
    for path, key, managed_entries in definitions:
        data = read_json(path)
        servers = data.setdefault(key, {})
        if not isinstance(servers, dict):
            raise ValueError(f"{path}: {key} must be an object")
        # Somewhere owns these registrations; other server definitions and client settings survive.
        for name, entry in managed_entries.items():
            servers[name] = entry
        if forge_binary and is_legacy_forge_mcp_entry(servers.get("forge")):
            del servers["forge"]
        updates.append((path, json.dumps(data, indent=2, ensure_ascii=False) + "\n"))
    codex_entries = [("chrome-devtools", {"command": str(launcher), "args": []})]
    if forge_binary:
        codex_entries.append(("somewhere", {"command": forge_binary, "args": mcp_args}))
    config = codex_home / "config.toml"
    updates.append((config, codex_registration(config.read_text() if config.exists() else "", codex_entries, drop_legacy_forge=bool(forge_binary))))
    offload_hook_target = HOME / ".local/bin/sw-offload-hook"
    offload_hook_content = None
    if with_offload_hook:
        hook_source = HERE / "sw-offload-hook.sh"
        if not hook_source.is_file():
            raise RuntimeError("sw-offload-hook.sh asset is missing")
        offload_hook_content = hook_source.read_text()
        for settings_path in claude_settings_paths():
            updates.append((settings_path, merge_offload_hook_settings(settings_path, offload_hook_target)))
    for path, _ in updates:
        path.relative_to(HOME)  # Refuse config overrides outside the current user's home.

    root = HOME / ".local/share/somewhere/chrome-devtools-mcp" / version
    root.mkdir(parents=True, exist_ok=True)
    # Install to a fresh directory, then retain it under its version for rollback.
    if not (root / "node_modules/chrome-devtools-mcp/package.json").exists():
        with tempfile.TemporaryDirectory(prefix="install-", dir=root.parent) as temporary:
            checked(["npm", "install", "--prefix", temporary, "--no-audit", "--no-fund",
                     "--save-exact", f"chrome-devtools-mcp@{version}"])
            root.rmdir()
            Path(temporary).rename(root)
    package = root / "node_modules/chrome-devtools-mcp"
    metadata = json.loads((package / "package.json").read_text())
    if metadata["version"] != version:
        raise RuntimeError("installed MCP version does not match the requested pin")
    entry = package / metadata["bin"]["chrome-devtools-mcp"]
    if checked([node, str(entry), "--version"]).strip() != version:
        raise RuntimeError("MCP version check failed")
    body = (HERE / "chrome-devtools-mcp.sh").read_text().split("\n", 1)[1]
    content = ("#!/usr/bin/env bash\n" + f"forge_node={shlex.quote(node)}\n"
               + f"forge_mcp_entry={shlex.quote(str(entry))}\n" + body)
    # Commit registrations before switching the stable launcher to the verified version.
    for path, value in updates:
        write_local(path, value)
    write_local(launcher, content, 0o755)
    legacy_launcher.unlink(missing_ok=True)
    if offload_hook_content is not None:
        write_local(offload_hook_target, offload_hook_content, 0o755)
    if forge_binary:
        print(f"Chrome DevTools MCP {version} and Somewhere MCP ({forge_binary} {' '.join(mcp_args)}): registered for Claude Code, Codex, OpenCode, pi and oh-my-pi")
    else:
        print(f"Chrome DevTools MCP {version}: registered for Claude Code, Codex, OpenCode, pi and oh-my-pi")


if __name__ == "__main__":
    try:
        lock_path = HOME / ".local/state/somewhere/agent-tools.lock"
        local_parents(lock_path)
        with lock_path.open("a") as lock:
            lock_path.chmod(0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            main(sys.argv[1])
    except (OSError, ValueError, KeyError, RuntimeError) as error:
        # Decoder errors may quote credential-bearing input; report only the category.
        if isinstance(error, (json.JSONDecodeError, tomllib.TOMLDecodeError)):
            print("agent tools: invalid JSON/JSONC/TOML configuration; no update applied", file=sys.stderr)
        else:
            print(f"agent tools: {error}", file=sys.stderr)
        sys.exit(1)
