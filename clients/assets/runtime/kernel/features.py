#!/usr/bin/env python3
"""Render Forge's required kernel features and check Kconfig's resolved result."""

import argparse
import json
import pathlib
import re


def requirements(path, architecture):
    manifest = json.loads(path.read_text())
    if manifest.get("schema") != 1 or architecture not in manifest.get("architectures", {}):
        raise ValueError("unsupported kernel feature schema or architecture")
    result = {}
    groups = list(manifest["common"].values()) + [manifest["architectures"][architecture]]
    for group in groups:
        for name, value in group.items():
            if name in result or not re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
                raise ValueError("duplicate or invalid kernel feature: " + name)
            if not isinstance(value, str) or not re.fullmatch(r'y|n|[0-9]+|"[a-zA-Z0-9_,. /-]*"', value):
                raise ValueError("invalid kernel feature value: " + name)
            result[name] = value
    if not result:
        raise ValueError("kernel feature set must not be empty")
    return result


def resolved(path):
    result = {}
    for line in path.read_text().splitlines():
        match = re.fullmatch(r"CONFIG_([A-Z0-9_]+)=(.*)", line)
        unset = re.fullmatch(r"# CONFIG_([A-Z0-9_]+) is not set", line)
        if match:
            result[match[1]] = match[2]
        elif unset:
            result[unset[1]] = "n"
    return result


def check(required, actual):
    failures = []
    for name, expected in sorted(required.items()):
        # Disabled symbols may disappear when a parent feature is disabled.
        value = actual.get(name, "n")
        if value != expected:
            failures.append(f"CONFIG_{name}: required {expected}, resolved {value}")
    if failures:
        raise ValueError("kernel does not meet Forge requirements:\n" + "\n".join(failures))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("render", "check"))
    parser.add_argument("--features", type=pathlib.Path, required=True)
    parser.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    parser.add_argument("--config", type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        required = requirements(args.features, args.arch)
        if args.operation == "render":
            lines = [f"# CONFIG_{name} is not set" if value == "n" else f"CONFIG_{name}={value}"
                     for name, value in sorted(required.items())]
            args.config.write_text("\n".join(lines) + "\n")
        else:
            check(required, resolved(args.config))
    except (OSError, ValueError) as error:
        parser.exit(1, str(error) + "\n")


if __name__ == "__main__":
    main()
