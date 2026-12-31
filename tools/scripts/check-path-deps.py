#!/usr/bin/env python3
"""Reject Cargo path dependencies that resolve outside this checkout.

A `path` dependency on a sibling checkout builds against whatever is in that checkout today,
so a manifest that names one builds differently on every machine and on CI. A `git` source
with a `file:` URL, in any case or slash form, is the same thing with an extra step. Both fail
here; a `path` inside the checkout passes.

    python3 tools/scripts/check-path-deps.py            # check the repository
    python3 tools/scripts/check-path-deps.py --self-test  # prove the check fires
"""

import re
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Folders that hold no manifest this check owns: version control, build output, installed JS,
# and the agent worktrees a checkout keeps beside itself.
SKIP = {".git", ".t3", "target", "node_modules"}
# A local git source, however the URL spells its scheme or slashes: `file:///srv/x`,
# `file:/srv/x` and `FILE://...` all name this machine's filesystem.
LOCAL_FILE = re.compile(r"^file:", re.IGNORECASE)


def sources(table):
    """Yield `(kind, value)` for every `path` and `file://` git source under `table`."""
    if isinstance(table, dict):
        for name, value in table.items():
            if name == "path" and isinstance(value, str):
                yield ("path", value)
            elif name == "git" and isinstance(value, str) and LOCAL_FILE.match(value):
                yield ("git", value)
            else:
                yield from sources(value)
    elif isinstance(table, list):
        for item in table:
            yield from sources(item)


def manifests(root):
    """Every Cargo.toml under `root`, minus the skipped folders."""
    for manifest in sorted(root.rglob("Cargo.toml")):
        relative = manifest.relative_to(root)
        if SKIP.intersection(relative.parts):
            continue
        yield manifest


def check(root):
    """The failures for every manifest under `root`: an empty list means the tree passes."""
    failures = []
    for manifest in manifests(root):
        relative = manifest.relative_to(root)
        with manifest.open("rb") as file:
            document = tomllib.load(file)
        for kind, value in sources(document):
            if kind == "git":
                failures.append(f"{relative}: {value} uses a local file: git source")
            elif not (manifest.parent / value).resolve().is_relative_to(root):
                failures.append(f"{relative}: {value} leaves the checkout")
    return failures


def self_test():
    """A planted tree: clean manifests, path escapes and local git sources."""
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve()
        for folder in (
            "crates/inner",
            "clean",
            "escape",
            "localgit",
            "fileurl",
            "fileupper",
            "target/skipped",
        ):
            (root / folder).mkdir(parents=True)
        (root / "crates/inner/Cargo.toml").write_text("[package]\nname = 'inner'\n")
        (root / "clean/Cargo.toml").write_text(
            "[package]\nname = 'clean'\n[dependencies]\ninner = { path = '../crates/inner' }\n"
        )
        (root / "escape/Cargo.toml").write_text(
            "[package]\nname = 'escape'\n[dependencies]\n"
            "elsewhere = { path = '../../../elsewhere' }\n"
        )
        (root / "localgit/Cargo.toml").write_text(
            "[package]\nname = 'localgit'\n[dependencies]\n"
            "elsewhere = { git = 'file:///srv/elsewhere' }\n"
        )
        (root / "fileurl/Cargo.toml").write_text(
            "[package]\nname = 'fileurl'\n[dependencies]\n"
            "elsewhere = { git = 'file:/srv/elsewhere' }\n"
        )
        (root / "fileupper/Cargo.toml").write_text(
            "[package]\nname = 'fileupper'\n[dependencies]\n"
            "elsewhere = { git = 'FILE:///srv/elsewhere' }\n"
        )
        (root / "target/skipped/Cargo.toml").write_text(
            "[package]\nname = 'skipped'\n[dependencies]\n"
            "elsewhere = { path = '/srv/elsewhere' }\n"
        )

        failures = check(root)
        expected = [
            "escape/Cargo.toml: ../../../elsewhere leaves the checkout",
            "fileupper/Cargo.toml: FILE:///srv/elsewhere uses a local file: git source",
            "fileurl/Cargo.toml: file:/srv/elsewhere uses a local file: git source",
            "localgit/Cargo.toml: file:///srv/elsewhere uses a local file: git source",
        ]
        if failures != expected:
            sys.exit(f"self-test: expected {expected}, got {failures}")

        if any("clean/Cargo.toml" in failure for failure in failures):
            sys.exit(f"self-test: a path inside the checkout must pass, got {failures}")
    print(
        "self-test: a path escape, file:, FILE:// and file:/// git sources, and a clean manifest "
        "are told apart"
    )


def main(argv):
    if argv[1:] == ["--self-test"]:
        self_test()
        return
    if argv[1:]:
        sys.exit(f"usage: {Path(__file__).name} [--self-test]")
    failures = check(ROOT)
    if failures:
        sys.exit("\n".join(failures))
    print(f"check-path-deps: every path dependency in {len(list(manifests(ROOT)))} manifests stays in the checkout")


if __name__ == "__main__":
    main(sys.argv)
