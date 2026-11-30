#!/usr/bin/env python3
"""Exercise the built CLI without the developer's configuration or services."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    binary = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="forge-smoke-") as directory:
        home = Path(directory)
        env = {
            "HOME": directory,
            "XDG_CONFIG_HOME": str(home / "config"),
            "XDG_STATE_HOME": str(home / "state"),
            "XDG_CACHE_HOME": str(home / "cache"),
            "SOMEWHERE_ROLE": "host",
            "PATH": os.defpath,
        }

        def run(*args, success=True):
            result = subprocess.run(
                [str(binary), *args], cwd=home, env=env,
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10,
            )
            if (result.returncode == 0) != success:
                raise RuntimeError(f"forge {args}: exit {result.returncode}\n{result.stdout}\n{result.stderr}")
            return result

        for command in [[], ["config"], ["machine"]]:
            if "Usage:" not in run(*command, "--help").stdout:
                raise RuntimeError(f"Missing command help: {command}")

        version = json.loads(run("version", "--output", "json").stdout)
        if version["product"] != "somewhere" or not version["version"]:
            raise RuntimeError(f"Invalid version identity: {version}")

        config = home / "fixture.yaml"
        config.write_text("ports:\n  frontend: 30201\n")
        args = ["--config", str(config), "--output", "json", "config"]
        valid = json.loads(run(*args, "validate").stdout)
        if not valid["valid"] or str(config) not in valid["files"]:
            raise RuntimeError(f"Configuration fixture not loaded: {valid}")
        setting = json.loads(run(*args, "explain", "ports.frontend").stdout)
        if setting["value"] != 30201:
            raise RuntimeError(f"Configuration override ignored: {setting}")

        config.write_text("smoke_unknown_key: true\n")
        invalid = run(*args, "validate", success=False)
        if "smoke_unknown_key" not in invalid.stdout + invalid.stderr:
            raise RuntimeError("Invalid configuration failed for the wrong reason")
    print("CLI smoke checks passed")


if __name__ == "__main__":
    main()
