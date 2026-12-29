#!/usr/bin/env python3
"""Build a credential-free bootstrap filesystem without mounting it on the host."""

import argparse
import datetime
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import uuid
import urllib.request


def run(args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def artifact(path):
    return {"path": path.name, "sha256": sha256(path), "bytes": path.stat().st_size}


def materialize_context(recipe, context, pins):
    catalogue = json.loads((recipe / "context.json").read_text())
    names = catalogue.get("files", [])
    if (catalogue.get("schema") != 1 or not names or len(names) != len(set(names))
            or any(not isinstance(name, str) or pathlib.Path(name).name != name
                   or name in (".", "..") for name in names)):
        raise ValueError("image context catalogue is invalid")
    for name in names:
        shutil.copyfile(recipe / name, context / name)
    # Render the canonical pin into the closed build context.
    containerfile = context / "Containerfile"
    containerfile.write_text(containerfile.read_text().replace(
        "ARG BASE_IMAGE\n", "ARG BASE_IMAGE=" + pins["ubuntu_image"] + "\n", 1
    ))


def pack(image, output, image_uuid, pins, guest_user):
    output.mkdir(mode=0o700)
    # Only this newly created output directory is writable from the packer.
    # No host devices, host root, Docker socket or VM storage is exposed.
    run([
        "docker", "run", "--rm", "--network", "none", "--read-only",
        "--cpus", "4", "--memory", "6g", "--cap-drop", "ALL",
        "--cap-add", "DAC_OVERRIDE", "--cap-add", "CHOWN",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m",
        "--mount", f"type=bind,src={output},dst=/out",
        image, image_uuid, str(pins["source_date_epoch"]),
        str(os.getuid()), str(os.getgid()), guest_user,
    ])


def build(args):
    recipe = pathlib.Path(__file__).resolve().parent
    pins = json.loads((recipe / "pins.json").read_text())
    if pins.get("schema") != 1 or not re.fullmatch(
        r"ubuntu:24\.04@sha256:[a-f0-9]{64}", pins.get("ubuntu_image", "")
    ):
        raise ValueError("image inputs require a pinned Ubuntu digest")
    snapshot = datetime.datetime.strptime(pins["apt_snapshot"], "%Y%m%dT%H%M%SZ")
    if int(snapshot.replace(tzinfo=datetime.timezone.utc).timestamp()) != pins["source_date_epoch"]:
        raise ValueError("archive snapshot and source epoch disagree")
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", args.guest_user) or args.guest_user == "root":
        raise ValueError("guest user must be a non-root Linux login name")
    output = pathlib.Path(args.output).expanduser().absolute()
    if output.exists():
        raise ValueError("refusing to overwrite an existing artifact directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    somewhere = pathlib.Path(args.somewhere).expanduser().resolve(strict=True)
    agent = pathlib.Path(args.agent).expanduser().resolve(strict=True)
    verifier = str(pathlib.Path(args.verifier).expanduser().resolve(strict=True))
    units = pathlib.Path(args.units).expanduser().resolve(strict=True)
    platform = "linux-" + args.arch
    with tempfile.TemporaryDirectory(prefix=".somewhere-image-", dir=output.parent) as temporary:
        stage = pathlib.Path(temporary)
        context = stage / "context"
        context.mkdir(mode=0o700)
        # A closed context prevents private repository files or host homes
        # from entering either a Docker layer or the guest filesystem.
        materialize_context(recipe, context, pins)
        shutil.copyfile(somewhere, context / "somewhere")
        shutil.copyfile(agent, context / "sw-guestd")
        shutil.copyfile(units / "sw-guestd.service", context / "sw-guestd.service")
        for name in ("somewhere", "sw-guestd"):
            (context / name).chmod(0o755)
        run([verifier, "internal", "verify-bootstrap-receiver", str(context / "somewhere"), "--platform", platform])
        run([verifier, "internal", "verify-release-guest-agent", str(context / "sw-guestd"), "--platform", platform])
        server_arch = subprocess.check_output(
            ["docker", "info", "--format", "{{.Architecture}} {{.OSType}}"], text=True
        ).strip().split()
        if len(server_arch) != 2:
            raise ValueError("could not identify the Docker builder OS and architecture")
        architecture = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(server_arch[0])
        if server_arch[1] != "linux" or architecture != args.arch:
            raise ValueError("build the image on a native Linux Docker builder for the requested architecture")
        ca = pins["bootstrap_ca"]
        if not ca["url"].startswith("https://snapshot.ubuntu.com/ubuntu/" + pins["apt_snapshot"] + "/pool/"):
            raise ValueError("certificate bootstrap must come from the pinned archive")
        with urllib.request.urlopen(ca["url"], timeout=60) as source:
            data = source.read(2 * 1024 * 1024)
        if hashlib.sha256(data).hexdigest() != ca["sha256"]:
            raise ValueError("certificate bootstrap checksum mismatch")
        (context / "bootstrap-ca.deb").write_bytes(data)
        inputs = {
            "schema": 1, "architecture": args.arch, "guest_user": args.guest_user,
            "pins": pins,
            "context": {path.name: sha256(path) for path in sorted(context.iterdir())},
        }
        identity = hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()
        image_uuid = str(uuid.UUID(identity[:32]))
        builder = "somewhere-image-builder:" + identity[:24]
        run([
            "docker", "build", "--pull", "--progress", "plain", "--platform", "linux/" + args.arch,
            "--file", str(context / "Containerfile"), "--tag", builder,
            "--build-arg", "BASE_IMAGE=" + pins["ubuntu_image"],
            "--build-arg", "APT_SNAPSHOT=" + pins["apt_snapshot"],
            "--build-arg", "SOURCE_DATE_EPOCH=" + str(pins["source_date_epoch"]),
            "--build-arg", "GUEST_USER=" + args.guest_user,
            "--build-arg", "HTTP_PROXY=", "--build-arg", "HTTPS_PROXY=",
            "--build-arg", "ALL_PROXY=", "--build-arg", "NO_PROXY=",
            str(context),
        ])
        first, second = stage / "first", stage / "second"
        pack(builder, first, image_uuid, pins, args.guest_user)
        pack(builder, second, image_uuid, pins, args.guest_user)
        if sha256(first / "rootfs.ext4") != sha256(second / "rootfs.ext4"):
            raise ValueError("repeated filesystem packing produced different bytes")
        for name in ("somewhere", "sw-guestd"):
            shutil.copyfile(context / name, first / name)
            (first / name).chmod(0o600)
        manifest = {
            "schema": 1, "kind": "somewhere-bootstrap-image", "os": "ubuntu-24.04",
            "architecture": args.arch, "guest_user": args.guest_user, "guest_uid": 1000,
            "guest_protocol": 1, "root_device": "/dev/vda", "filesystem_uuid": image_uuid,
            "inputs": inputs,
            "files": {name: artifact(first / filename) for name, filename in {
                "rootfs": "rootfs.ext4", "somewhere": "somewhere", "agent": "sw-guestd",
                "packages": "packages.txt", "inspection": "inspection.json",
            }.items()},
            "validation": {"filesystem_checked": True, "repeat_pack_matches": True, "boot_tested": False},
        }
        (first / "image.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        for path in first.iterdir():
            path.chmod(0o600)
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
        first.rename(output)
    print("Built bootstrap image:", output / "image.json", flush=True)
    print("Live boot verification is still required.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--somewhere", "--forge", dest="somewhere", required=True, help="Linux sw-machined binary supplying the guest file receivers")
    parser.add_argument("--agent", required=True, help="Linux guest control agent")
    parser.add_argument("--verifier", required=True, help="Native host Somewhere executable")
    parser.add_argument("--units", required=True, help="Directory containing the canonical guest control unit")
    parser.add_argument("--guest-user", required=True)
    parser.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        build(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, "image build failed: " + str(error) + "\n")


if __name__ == "__main__":
    main()
