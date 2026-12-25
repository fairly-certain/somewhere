#!/usr/bin/env -S uv run --no-project --python 3.14 --with "daytona[v0-sdk]" --with loguru
"""Build or refresh a reusable Daytona Rust snapshot and register it in Somewhere config.

Creates a Daytona snapshot with the Fairly Certain Rust toolchain (`rustup`, `rustc`,
`cargo`, `clippy`, `rustfmt`, `cargo-nextest`) plus native Linux build libraries (`mold`,
`clang`, `cmake`, `pkg-config`, `libpipewire-0.3-dev`, Wayland/X11/Opus/ALSA headers)
installed into `/usr/local` so non-interactive `sw dev run` shells work as any user.

Usage:
  uv run --no-project --python 3.14 --with "daytona[v0-sdk]" --with loguru \
    tools/scripts/daytona-rust-snapshot.py --write-config
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import sys
import tempfile

from loguru import logger

DEFAULT_NAME = "fc-rust-1-100"
DEFAULT_RUST_VERSION = "1.100.0"
DEFAULT_INSTANCE_ID = "daytona-rust"
DEFAULT_CONFIG_PATH = pathlib.Path.home() / ".config" / "somewhere" / "config.toml"
DEFAULT_SECRETS_PATH = pathlib.Path.home() / ".config" / "somewhere" / "secrets.env"


def build_dockerfile(rust_version: str) -> str:
    """Return a slim Debian Bookworm Dockerfile with Rust and Fairly Certain native deps."""
    return f"""FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \\
    RUSTUP_HOME=/usr/local/rustup \\
    CARGO_HOME=/usr/local/cargo \\
    PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN apt-get update && apt-get install -y --no-install-recommends \\
    bash \\
    build-essential \\
    ca-certificates \\
    clang \\
    cmake \\
    curl \\
    git \\
    libasound2-dev \\
    libclang-dev \\
    libopus-dev \\
    libpipewire-0.3-dev \\
    libwayland-dev \\
    libx11-dev \\
    libxkbcommon-dev \\
    mold \\
    pkg-config \\
    rsync \\
    tar \\
    xz-utils \\
 && rm -rf /var/lib/apt/lists/*

RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain {rust_version} \\
 && rustup component add --toolchain {rust_version} clippy rustfmt \\
 && chmod -R a+rX /usr/local/rustup /usr/local/cargo \\
 && for bin in cargo rustc rustup cargo-clippy clippy-driver rustfmt cargo-fmt; do \\
      ln -sf "/usr/local/cargo/bin/$bin" "/usr/local/bin/$bin"; \\
    done

# Create non-root `daytona` user with a writable per-user cargo home while inheriting the
# preinstalled toolchain from /usr/local/rustup.
RUN id -u daytona >/dev/null 2>&1 || useradd -m -s /bin/bash daytona \\
 && mkdir -p /home/daytona/.cargo /home/daytona/workspace \\
 && chown -R daytona:daytona /home/daytona

ENV CARGO_HOME=/home/daytona/.cargo
USER daytona
WORKDIR /home/daytona/workspace
"""


def load_api_key(secrets_path: pathlib.Path) -> str:
    """Read DAYTONA_API_KEY from environment or ~/.config/somewhere/secrets.env."""
    env_key = os.environ.get("DAYTONA_API_KEY", "").strip()
    if env_key:
        return env_key
    if secrets_path.is_file():
        for raw_line in secrets_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == "DAYTONA_API_KEY":
                val = v.strip().strip('"').strip("'")
                if val:
                    return val
    raise RuntimeError(
        f"DAYTONA_API_KEY not found in environment or {secrets_path}"
    )


def upsert_somewhere_instance(
    config_path: pathlib.Path,
    instance_id: str,
    snapshot_name: str,
    region: str,
    size: str,
    auto_stop_minutes: int,
) -> None:
    """Idempotently add or update a [[instances]] block for `instance_id` in config.toml."""
    text = config_path.read_text(encoding="utf-8")
    block = (
        f'[[instances]]\n'
        f'  id = "{instance_id}"\n'
        f'  kind = "daytona"\n'
        f'  [instances.configuration]\n'
        f'    auto_stop_minutes = {auto_stop_minutes}\n'
        f'    region = "{region}"\n'
        f'    size = "{size}"\n'
        f'    snapshot = "{snapshot_name}"\n'
    )
    pattern = re.compile(
        rf'\[\[instances\]\]\n\s*id\s*=\s*"{re.escape(instance_id)}"[\s\S]*?(?=\n\[\[|\n\[[a-zA-Z]|\Z)'
    )
    if pattern.search(text):
        updated = pattern.sub(block.rstrip("\n"), text, count=1)
    else:
        insert_before = re.search(r"\n\[network\]", text)
        if insert_before:
            idx = insert_before.start()
            updated = text[:idx] + "\n\n" + block.rstrip("\n") + text[idx:]
        else:
            updated = text.rstrip("\n") + "\n\n" + block
    tmp = config_path.with_suffix(".toml.tmp")
    tmp.write_text(updated, encoding="utf-8")
    tmp.replace(config_path)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build a warm Daytona Rust snapshot and optionally register it in Somewhere config.toml."
    )
    parser.add_argument("--name", default=DEFAULT_NAME, help=f"Daytona snapshot name (default: {DEFAULT_NAME})")
    parser.add_argument("--rust-version", default=DEFAULT_RUST_VERSION, help=f"Rust toolchain version (default: {DEFAULT_RUST_VERSION})")
    parser.add_argument("--cpu", type=int, default=4, help="Snapshot vCPUs (default: 4)")
    parser.add_argument("--memory-gib", type=int, default=8, help="Snapshot RAM in GiB (default: 8)")
    parser.add_argument("--disk-gib", type=int, default=10, help="Snapshot disk in GiB (default: 10)")
    parser.add_argument("--region", default="eu", choices=["eu", "us"], help="Daytona region (default: eu)")
    parser.add_argument("--size", default="large", choices=["small", "medium", "large"], help="Somewhere Daytona tier label (default: large)")
    parser.add_argument("--auto-stop-minutes", type=int, default=15, help="Auto-stop idle timeout (default: 15)")
    parser.add_argument("--instance-id", default=DEFAULT_INSTANCE_ID, help=f"Somewhere instance id (default: {DEFAULT_INSTANCE_ID})")
    parser.add_argument("--config", type=pathlib.Path, default=DEFAULT_CONFIG_PATH, help="Path to Somewhere config.toml")
    parser.add_argument("--secrets", type=pathlib.Path, default=DEFAULT_SECRETS_PATH, help="Path to Somewhere secrets.env")
    parser.add_argument("--write-config", action="store_true", help="Write/update the [[instances]] profile in Somewhere config.toml")
    parser.add_argument("--replace", action="store_true", help="Delete existing Daytona snapshot with the same name before rebuilding")
    parser.add_argument("--dry-run", action="store_true", help="Print the generated Dockerfile and exit without calling Daytona")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    dockerfile = build_dockerfile(args.rust_version)

    if args.dry_run:
        sys.stdout.write(dockerfile)
        return 0

    api_key = load_api_key(args.secrets)

    from daytona import Daytona, DaytonaConfig
    from daytona.v0 import CreateSnapshotParams, Image, Resources

    client = Daytona(DaytonaConfig(api_key=api_key)).v0

    existing = None
    try:
        existing = client.snapshot.get(args.name)
    except Exception:
        existing = None

    if existing is not None:
        state = getattr(existing, "state", "unknown")
        if not args.replace:
            logger.info("Snapshot '{}' already exists (state={}); reusing it. Pass --replace to rebuild.", args.name, state)
        else:
            logger.info("Deleting existing snapshot '{}' before rebuild...", args.name)
            client.snapshot.delete(existing)
            existing = None

    if existing is None:
        with tempfile.TemporaryDirectory(prefix="daytona-rust-snap-") as tmpdir:
            df_path = pathlib.Path(tmpdir) / "Dockerfile"
            df_path.write_text(dockerfile, encoding="utf-8")
            logger.info(
                "Building Daytona snapshot '{}' (Rust {}, {} vCPU / {} GiB RAM / {} GiB disk, region={})...",
                args.name,
                args.rust_version,
                args.cpu,
                args.memory_gib,
                args.disk_gib,
                args.region,
            )
            params = CreateSnapshotParams(
                name=args.name,
                image=Image.from_dockerfile(str(df_path)),
                resources=Resources(cpu=args.cpu, memory=args.memory_gib, disk=args.disk_gib),
                region_id=args.region,
            )
            snap = client.snapshot.create(
                params,
                on_logs=lambda chunk: sys.stdout.write(chunk),
            )
            logger.info("Created snapshot '{}' (id={}, state={})", snap.name, snap.id, getattr(snap, "state", "unknown"))

    if args.write_config:
        upsert_somewhere_instance(
            config_path=args.config,
            instance_id=args.instance_id,
            snapshot_name=args.name,
            region=args.region,
            size=args.size,
            auto_stop_minutes=args.auto_stop_minutes,
        )
        logger.info("Registered Somewhere instance '{}' -> snapshot '{}' in {}", args.instance_id, args.name, args.config)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
