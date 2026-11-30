#!/usr/bin/env python3
"""Check the CLI boundary that gates a resolved kernel configuration."""

import json
import pathlib
import subprocess
import sys
import tempfile
import unittest


CHECKER = pathlib.Path(__file__).resolve().parents[2] / "clients/cli/pkg/assets/runtime/kernel/features.py"


class KernelFeaturesTest(unittest.TestCase):
    def test_resolved_configuration_must_satisfy_every_requirement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            features = root / "features.json"
            config = root / "kernel.config"
            manifest = {"schema": 1, "common": {"containers": {"MEMCG": "y", "OVERLAY_FS": "y", "MODULES": "n"}},
                        "architectures": {"amd64": {}}}
            features.write_text(json.dumps(manifest))
            args = [sys.executable, str(CHECKER), "check", "--features", str(features),
                    "--arch", "amd64", "--config", str(config)]
            for name, text, want in [
                ("valid", "CONFIG_MEMCG=y\nCONFIG_OVERLAY_FS=y\n", None),
                ("module instead of built in", "CONFIG_MEMCG=y\nCONFIG_OVERLAY_FS=m\n", "CONFIG_OVERLAY_FS"),
                ("missing memory controller", "CONFIG_OVERLAY_FS=y\n", "CONFIG_MEMCG"),
                ("modules enabled", "CONFIG_MEMCG=y\nCONFIG_OVERLAY_FS=y\nCONFIG_MODULES=y\n", "CONFIG_MODULES"),
            ]:
                with self.subTest(name=name):
                    config.write_text(text)
                    result = subprocess.run(args, capture_output=True, text=True, check=False)
                    if want:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(want, result.stderr)
                    else:
                        self.assertEqual(result.returncode, 0, result.stderr)
            # New requirements participate automatically, without a second
            # hard-coded inventory in the checker or its caller.
            manifest["common"]["containers"]["BPF"] = "y"
            features.write_text(json.dumps(manifest))
            config.write_text("CONFIG_MEMCG=y\nCONFIG_OVERLAY_FS=y\n")
            result = subprocess.run(args, capture_output=True, text=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("CONFIG_BPF", result.stderr)


if __name__ == "__main__":
    unittest.main()
