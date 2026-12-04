"""Exercise the guest installer in disposable homes; no downloads or real client config."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import tomllib


GUEST = Path(__file__).resolve().parents[2] / "clients/cli/pkg/assets/provision/guest"


class AgentToolsTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.home = self.root / "guest"
        self.home.mkdir()
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.env = {key: value for key, value in os.environ.items()
                    if key not in ("CODEX_HOME", "PI_CODING_AGENT_DIR", "XDG_CONFIG_HOME", "SOMEWHERE_MCP_BINARY", "SOMEWHERE_MCP_PROFILE")}
        self.env.update(HOME=str(self.home), PATH=f"{self.bin}:{os.environ['PATH']}",
                        SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION="1.2.3")
        self.stub("npm", """
import json, os, pathlib, sys
if os.environ.get('FAIL_NPM'): sys.exit(1)
root = pathlib.Path(sys.argv[sys.argv.index('--prefix') + 1])
package = root / 'node_modules/chrome-devtools-mcp'
package.mkdir(parents=True)
(package / 'package.json').write_text(json.dumps({'version': '1.2.3', 'bin': {'chrome-devtools-mcp': 'server.js'}}))
(package / 'server.js').write_text('')
""")
        # The guest runs the sync through mise; the host running the test need not have it.
        self.stub("mise", """
import os, sys
args = sys.argv[1:]
if args[:3] != ['-C', os.environ['HOME'], 'exec'] or args[3] != '--': sys.exit('mise stub: ' + ' '.join(args))
os.execvp(args[4], args[4:])
""")
        self.stub("node", """
import json, os, sys
print(os.environ.get('MCP_VERSION', '1.2.3') if '--version' in sys.argv else json.dumps(sys.argv[1:]))
""")

    def stub(self, name, body):
        file = self.bin / name
        file.write_text("#!/usr/bin/env python3\n" + body)
        file.chmod(0o700)

    def run_sync(self, success=True):
        result = subprocess.run(["bash", str(GUEST / "sync-agent-tools.sh")], env=self.env,
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result

    def test_merge_shared_configs_and_isolated_launcher(self):
        host = self.root / "host-pi"
        (host / "agent").mkdir(parents=True)
        shared = host / "agent/mcp.json"
        original = '{"otherSetting": true, "mcpServers": {"other": {"command": "keep"}}}\n'
        shared.write_text(original)
        (self.home / ".pi").symlink_to(host)
        opencode = self.home / ".config/opencode/opencode.jsonc"
        opencode.parent.mkdir(parents=True)
        opencode.write_text('{/* comment */ "model": "keep", "mcp": {"other": {"url": "https://example.test/a//b",},},}')
        legacy_launcher = self.home / ".local/bin/forge-chrome-devtools-mcp"
        legacy_launcher.parent.mkdir(parents=True, exist_ok=True)
        legacy_launcher.write_text("#!/bin/sh\n")
        self.run_sync()
        self.assertFalse(legacy_launcher.exists())
        self.assertEqual(shared.read_text(), original)
        pi = json.loads((self.home / ".pi/agent/mcp.json").read_text())
        self.assertTrue(pi["otherSetting"])
        self.assertEqual(pi["mcpServers"]["other"], {"command": "keep"})
        code = json.loads(opencode.read_text())
        self.assertEqual(code["model"], "keep")
        self.assertEqual(code["mcp"]["other"]["url"], "https://example.test/a//b")
        launcher = self.home / ".local/bin/sw-chrome-devtools-mcp"
        for relative, key in [(".claude.json", "mcpServers"), (".omp/agent/mcp.json", "mcpServers"),
                              (".pi/agent/mcp.json", "mcpServers"), (".config/opencode/opencode.jsonc", "mcp")]:
            servers = json.loads((self.home / relative).read_text())[key]
            self.assertIn(str(launcher), servers["chrome-devtools"]["command"])
            self.assertNotIn("forge", servers)
            self.assertNotIn("somewhere", servers)
        codex_servers = tomllib.loads((self.home / ".codex/config.toml").read_text())["mcp_servers"]
        self.assertNotIn("forge", codex_servers)
        self.assertNotIn("somewhere", codex_servers)
        # Runtime flags, browser discovery and forwarding are checked through the launcher.
        browser = self.home / ".cache/ms-playwright/chromium-999/chrome-linux64/chrome"
        browser.parent.mkdir(parents=True)
        browser.touch(mode=0o700)
        self.env["SOMEWHERE_CHROME_EXECUTABLE_PATH"] = str(browser)
        result = subprocess.run([str(launcher), "--log-file", "space in name"], env=self.env,
                                capture_output=True, text=True, check=True)
        args = json.loads(result.stdout)
        for flag in ("--isolated", "--headless", "--no-usage-statistics", "--no-performance-crux"):
            self.assertIn(flag, args)
        self.assertEqual(args[args.index("--executable-path") + 1], str(browser))
        self.assertEqual(args[-2:], ["--log-file", "space in name"])
        first = launcher.read_bytes()
        self.run_sync()
        self.assertEqual(launcher.read_bytes(), first)
        self.assertEqual(shared.read_text(), original)

    def test_failures_preserve_previous_installation(self):
        for failure in ("invalid config", "download", "wrong version", "floating pin"):
            with self.subTest(failure=failure):
                launcher = self.home / ".local/bin/sw-chrome-devtools-mcp"
                launcher.parent.mkdir(parents=True, exist_ok=True)
                launcher.write_text("previous launcher")
                config = self.home / ".claude.json"
                original = "{broken private text" if failure == "invalid config" else '{"keep": true}'
                config.write_text(original)
                env = self.env.copy()
                if failure == "download": self.env["FAIL_NPM"] = "1"
                if failure == "wrong version": self.env["MCP_VERSION"] = "9.9.9"
                if failure == "floating pin": self.env["SOMEWHERE_CHROME_DEVTOOLS_MCP_VERSION"] = "latest"
                result = self.run_sync(success=False)
                self.assertEqual(launcher.read_text(), "previous launcher")
                self.assertEqual(config.read_text(), original)
                self.assertNotIn("private text", result.stderr)
                self.env = env

    def test_codex_preserves_adjacent_headers_and_unrelated_settings(self):
        config = self.home / ".codex/config.toml"
        config.parent.mkdir()
        prefix = ('# user settings\nmodel_reasoning_effort = "high"\n'
                  '[mcp_servers.node_repl]\ncommand = "keep"\nargs = []\n'
                  'startup_timeout_sec = 120\n[mcp_servers.node_repl.env]\n'
                  'CUSTOM_VALUE = "keep"\n\n')
        suffix = ('[mcp_servers.other]\nurl = "https://example.test"\n'
                  '# Preserve unknown settings too.\ncustom_setting = true\n')
        target = ('[mcp_servers."chrome-devtools"]\ncommand = "old"\nenabled = false\n'
                  '[mcp_servers."chrome-devtools".env]\nCUSTOM_CHROME = "keep"\n')
        config.write_text(prefix + target + suffix)
        self.run_sync()
        text = config.read_text()
        self.assertTrue(text.startswith(prefix))
        self.assertTrue(text.endswith(suffix))
        servers = tomllib.loads(text)["mcp_servers"]
        self.assertEqual(servers["chrome-devtools"], {
            "command": str(self.home / ".local/bin/sw-chrome-devtools-mcp"),
            "args": [],
            "enabled": False,
            "env": {"CUSTOM_CHROME": "keep"},
        })
        self.assertEqual(type(servers["node_repl"]["startup_timeout_sec"]), int)
        self.assertEqual(servers["node_repl"]["args"], [])
        self.run_sync()
        self.assertEqual(config.read_text(), text)

    def test_codex_rejects_ambiguous_or_broken_toml_without_writes(self):
        config = self.home / ".codex/config.toml"
        config.parent.mkdir()
        other = self.home / ".claude.json"
        other.write_text('{"keep": true}\n')
        cases = [
            '[mcp_servers]\nchrome-devtools = { command = "old" }\n',
            'note = """\n[mcp_servers.chrome-devtools]\nnot a table\n"""\n',
            '[mcp_servers.node_repl]\nstartup_timeout_sec = 120[mcp_servers.node_repl.env]\n',
        ]
        for source in cases:
            with self.subTest(source=source):
                config.write_text(source)
                self.run_sync(success=False)
                self.assertEqual(config.read_text(), source)
                self.assertEqual(other.read_text(), '{"keep": true}\n')

    def test_host_mode_registers_somewhere_mcp_across_all_clients_idempotently(self):
        self.stub("somewhere", "import sys\n")
        sw_bin = str(self.bin / "somewhere")
        self.env["SOMEWHERE_MCP_BINARY"] = sw_bin

        (self.home / ".claude.json").write_text(json.dumps({
            "theme": "dark",
            "mcpServers": {
                "other": {"command": "keep"},
                "forge": {"command": "/old/forge", "args": ["mcp", "serve"], "type": "stdio"},
            },
        }) + "\n")
        (self.home / ".pi/agent").mkdir(parents=True)
        (self.home / ".pi/agent/mcp.json").write_text('{"mcpServers": {"other": {"command": "keep"}, "forge": {"command": "/usr/bin/my-foundry", "args": ["serve"]}}}\n')
        (self.home / ".omp/agent").mkdir(parents=True)
        (self.home / ".omp/agent/mcp.json").write_text('{"mcpServers": {"other": {"command": "keep"}}}\n')
        (self.home / ".config/opencode").mkdir(parents=True)
        (self.home / ".config/opencode/opencode.json").write_text(json.dumps({
            "model": "keep",
            "mcp": {
                "other": {"type": "local", "command": ["keep"]},
                "forge": {"type": "local", "command": ["/old/forge", "mcp", "serve"], "enabled": True},
            },
        }) + "\n")
        codex_config = self.home / ".codex/config.toml"
        codex_config.parent.mkdir(parents=True)
        codex_config.write_text(
            'model_reasoning_effort = "high"\n'
            '[mcp_servers.other]\ncommand = "keep"\nargs = []\n\n'
            '[mcp_servers.forge]\ncommand = "/old/forge"\nargs = ["mcp", "serve"]\n\n'
            '[mcp_servers.somewhere]\n'
            '# User disabled somewhere MCP locally.\n'
            'enabled = false\n'
            'startup_timeout_sec = 45\n'
            'command = "/old/somewhere"\n'
            'args = [\n  "old",\n]\n'
            '[mcp_servers.somewhere.env]\nCUSTOM = "keep"\n\n'
            '[mcp_servers.tail]\nurl = "https://example.test"\n'
        )

        result = self.run_sync()
        self.assertIn(f"Somewhere MCP ({sw_bin} mcp serve --profile coding)", result.stdout)
        launcher = str(self.home / ".local/bin/sw-chrome-devtools-mcp")
        want_args = ["mcp", "serve", "--profile", "coding"]

        claude = json.loads((self.home / ".claude.json").read_text())
        self.assertEqual(claude["theme"], "dark")
        self.assertEqual(claude["mcpServers"]["other"], {"command": "keep"})
        self.assertNotIn("forge", claude["mcpServers"])
        self.assertEqual(claude["mcpServers"]["chrome-devtools"], {"command": launcher, "args": [], "type": "stdio"})
        self.assertEqual(claude["mcpServers"]["somewhere"], {"command": sw_bin, "args": want_args, "type": "stdio"})

        pi = json.loads((self.home / ".pi/agent/mcp.json").read_text())
        self.assertEqual(pi["mcpServers"]["other"], {"command": "keep"})
        # Unrelated "forge" entry (not running `mcp serve`) must survive.
        self.assertEqual(pi["mcpServers"]["forge"], {"command": "/usr/bin/my-foundry", "args": ["serve"]})
        self.assertEqual(pi["mcpServers"]["somewhere"], {"command": sw_bin, "args": want_args})

        omp = json.loads((self.home / ".omp/agent/mcp.json").read_text())
        self.assertEqual(omp["mcpServers"]["other"], {"command": "keep"})
        self.assertEqual(omp["mcpServers"]["somewhere"], {"command": sw_bin, "args": want_args, "type": "stdio"})

        opencode = json.loads((self.home / ".config/opencode/opencode.json").read_text())
        self.assertEqual(opencode["model"], "keep")
        self.assertEqual(opencode["mcp"]["other"], {"type": "local", "command": ["keep"]})
        self.assertNotIn("forge", opencode["mcp"])
        self.assertEqual(opencode["mcp"]["chrome-devtools"], {"type": "local", "command": [launcher], "enabled": True})
        self.assertEqual(opencode["mcp"]["somewhere"], {"type": "local", "command": [sw_bin, *want_args], "enabled": True})

        codex_text = codex_config.read_text()
        self.assertIn("# User disabled somewhere MCP locally.\n", codex_text)
        codex_parsed = tomllib.loads(codex_text)
        self.assertEqual(codex_parsed["model_reasoning_effort"], "high")
        self.assertEqual(codex_parsed["mcp_servers"]["other"], {"command": "keep", "args": []})
        self.assertEqual(codex_parsed["mcp_servers"]["tail"], {"url": "https://example.test"})
        self.assertEqual(codex_parsed["mcp_servers"]["chrome-devtools"], {"command": launcher, "args": []})
        self.assertNotIn("forge", codex_parsed["mcp_servers"])
        self.assertEqual(codex_parsed["mcp_servers"]["somewhere"], {
            "command": sw_bin,
            "args": want_args,
            "enabled": False,
            "startup_timeout_sec": 45,
            "env": {"CUSTOM": "keep"},
        })

        # Repeat sync must be byte-for-byte idempotent for all five client configs.
        paths = [
            self.home / ".claude.json",
            self.home / ".pi/agent/mcp.json",
            self.home / ".omp/agent/mcp.json",
            self.home / ".config/opencode/opencode.json",
            codex_config,
        ]
        snapshots = {p: p.read_text() for p in paths}
        self.run_sync()
        for p, expected in snapshots.items():
            self.assertEqual(p.read_text(), expected, f"repeat sync changed {p}")

        # Fresh empty Codex config in host mode is also byte-for-byte idempotent.
        codex_config.unlink()
        self.run_sync()
        first_codex = codex_config.read_text()
        self.run_sync()
        self.assertEqual(codex_config.read_text(), first_codex)

        # SOMEWHERE_MCP_PROFILE=all uses ["mcp", "serve"]; invalid profiles fail cleanly.
        self.env["SOMEWHERE_MCP_PROFILE"] = "all"
        self.run_sync()
        claude_all = json.loads((self.home / ".claude.json").read_text())
        self.assertEqual(claude_all["mcpServers"]["somewhere"]["args"], ["mcp", "serve"])
        self.env["SOMEWHERE_MCP_PROFILE"] = "bogus"
        self.run_sync(success=False)

    def test_host_mode_rejects_invalid_somewhere_binary_and_inline_codex_without_writes(self):
        self.stub("somewhere", "import sys\n")
        sw_bin = str(self.bin / "somewhere")
        non_exec = self.root / "not-executable"
        non_exec.write_text("#!/bin/sh\n")
        non_exec.chmod(0o600)
        claude = self.home / ".claude.json"
        claude.write_text('{"keep": true}\n')
        for bad in (
            "somewhere",
            str(self.root / "missing-somewhere"),
            str(non_exec),
            f"{sw_bin}\n",
            f" {sw_bin}",
            f"{sw_bin} ",
            "   ",
        ):
            with self.subTest(bad=bad):
                self.env["SOMEWHERE_MCP_BINARY"] = bad
                self.run_sync(success=False)
                self.assertEqual(claude.read_text(), '{"keep": true}\n')
        self.env["SOMEWHERE_MCP_BINARY"] = sw_bin
        codex_config = self.home / ".codex/config.toml"
        codex_config.parent.mkdir(parents=True, exist_ok=True)
        inline_somewhere = '[mcp_servers]\nsomewhere = { command = "old" }\n'
        codex_config.write_text(inline_somewhere)
        self.run_sync(success=False)
        self.assertEqual(codex_config.read_text(), inline_somewhere)
        self.assertEqual(claude.read_text(), '{"keep": true}\n')

    def test_host_sync_runs_without_mise_when_node_and_npm_are_on_path(self):
        (self.bin / "mise").unlink()
        (self.bin / "python3").symlink_to(sys.executable)
        self.stub("somewhere", "import sys\n")
        self.env["SOMEWHERE_MCP_BINARY"] = str(self.bin / "somewhere")
        self.env["PATH"] = f"{self.bin}:/usr/bin:/bin"
        self.run_sync()
        claude = json.loads((self.home / ".claude.json").read_text())
        self.assertEqual(claude["mcpServers"]["somewhere"]["command"], str(self.bin / "somewhere"))
        self.assertEqual(claude["mcpServers"]["somewhere"]["args"], ["mcp", "serve", "--profile", "coding"])

    def test_with_offload_hook_installs_hook_and_registers_claude_idempotently(self):
        self.stub("forge", "import sys\n")
        self.env["SOMEWHERE_MCP_BINARY"] = str(self.bin / "forge")
        self.env["SOMEWHERE_WITH_OFFLOAD_HOOK"] = "1"
        settings_path = self.home / ".claude/settings.json"
        settings_path.parent.mkdir(parents=True)
        settings_path.write_text(json.dumps({
            "hooks": {
                "PreToolUse": [
                    {"matcher": "Edit", "hooks": [{"type": "command", "command": "/keep/edit-hook"}]}
                ]
            }
        }) + "\n")

        self.run_sync()
        hook_bin = self.home / ".local/bin/sw-offload-hook"
        self.assertTrue(hook_bin.is_file())
        self.assertTrue(os.access(hook_bin, os.X_OK))
        self.assertEqual(hook_bin.read_text(), (GUEST / "sw-offload-hook.sh").read_text())

        settings = json.loads(settings_path.read_text())
        pre_hooks = settings["hooks"]["PreToolUse"]
        self.assertEqual(len(pre_hooks), 2)
        self.assertEqual(pre_hooks[0], {"matcher": "Edit", "hooks": [{"type": "command", "command": "/keep/edit-hook"}]})
        self.assertEqual(pre_hooks[1], {"matcher": "Bash", "hooks": [{"type": "command", "command": str(hook_bin)}]})

        # Repeat sync must stay idempotent without duplicating the Bash hook entry.
        snapshot = settings_path.read_text()
        self.run_sync()
        self.assertEqual(settings_path.read_text(), snapshot)


if __name__ == "__main__":
    unittest.main()
