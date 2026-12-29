#!/usr/bin/env python3
"""Build a native guest kernel from checked source and resolved Forge features."""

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
import time
import urllib.error
import urllib.request


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fetch(pinned, destination):
    if not pinned["url"].startswith("https://") or not re.fullmatch(r"[a-f0-9]{64}", pinned["sha256"]):
        raise ValueError("downloads require HTTPS and a SHA-256 pin")
    for attempt in range(3):
        try:
            with urllib.request.urlopen(pinned["url"], timeout=60) as source, destination.open("wb") as target:
                shutil.copyfileobj(source, target, 256 * 1024)
            break
        except (urllib.error.URLError, TimeoutError) as error:
            if attempt == 2 or (isinstance(error, urllib.error.HTTPError) and error.code not in (429, 500, 502, 503, 504)):
                raise
            time.sleep(2 ** attempt)
    if sha256(destination) != pinned["sha256"]:
        raise ValueError("download checksum mismatch: " + destination.name)


def run(args):
    subprocess.run(args, check=True)


def build(args):
    recipe = pathlib.Path(__file__).resolve().parent
    pins = json.loads((recipe / "pins.json").read_text())
    os_pins = json.loads(pathlib.Path(args.os_pins).read_text())
    if pins["schema"] != 1 or os_pins["schema"] != 1 or not re.fullmatch(
        r"ubuntu:24\.04@sha256:[a-f0-9]{64}", os_pins["ubuntu_image"]
    ):
        raise ValueError("unsupported or unpinned kernel build inputs")
    commit = pins["source"]["commit"]
    if not re.fullmatch(r"[a-f0-9]{40}", commit) or pins["source"]["url"] != "https://codeload.github.com/amazonlinux/linux/tar.gz/" + commit:
        raise ValueError("kernel source must use an immutable Amazon Linux commit")
    snapshot = datetime.datetime.strptime(os_pins["apt_snapshot"], "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc)
    if int(snapshot.timestamp()) != os_pins["source_date_epoch"]:
        raise ValueError("archive snapshot and build epoch disagree")
    server = subprocess.check_output(["docker", "info", "--format", "{{.Architecture}} {{.OSType}}"], text=True).strip().split()
    native = {"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
    if len(server) != 2 or server[1] != "linux" or native.get(server[0]) != args.arch:
        raise ValueError("kernel builds require a native Linux Docker builder for the requested architecture")
    output = pathlib.Path(args.output).expanduser().absolute()
    if os.path.lexists(output):
        raise ValueError("refusing to overwrite an existing artifact directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".forge-kernel-", dir=output.parent) as temporary:
        stage = pathlib.Path(temporary)
        context = stage / "context"
        context.mkdir(mode=0o700)
        for name in ("Containerfile", "compile.sh", "features.json", "features.py", "build.py"):
            shutil.copyfile(recipe / name, context / name)
        containerfile = context / "Containerfile"
        containerfile.write_text(containerfile.read_text().replace("ARG BASE_IMAGE\n", "ARG BASE_IMAGE=" + os_pins["ubuntu_image"] + "\n", 1))
        source = context / "source.tar.gz"
        if args.source_archive:
            shutil.copyfile(pathlib.Path(args.source_archive).expanduser(), source)
            if sha256(source) != pins["source"]["sha256"]:
                raise ValueError("local source archive checksum mismatch")
        else:
            fetch(pins["source"], source)
        fetch(pins["configs"][args.arch], context / "upstream.config")
        ca = os_pins["bootstrap_ca"]
        if not ca["url"].startswith("https://snapshot.ubuntu.com/ubuntu/" + os_pins["apt_snapshot"] + "/pool/"):
            raise ValueError("certificate bootstrap must use the pinned package archive")
        fetch(ca, context / "bootstrap-ca.deb")
        inputs = {
            "schema": 1, "architecture": args.arch, "pins": pins, "os_pins": os_pins,
            "context": {path.name: sha256(path) for path in sorted(context.iterdir())},
        }
        identity = hashlib.sha256(json.dumps(inputs, sort_keys=True).encode()).hexdigest()
        builder = "forge-kernel-builder:" + identity[:24]
        kernel_arch = {"amd64": "x86_64", "arm64": "arm64"}[args.arch]
        run([
            "docker", "build", "--pull", "--progress", "plain", "--platform", "linux/" + args.arch,
            "--file", str(containerfile), "--tag", builder,
            "--build-arg", "BASE_IMAGE=" + os_pins["ubuntu_image"],
            "--build-arg", "APT_SNAPSHOT=" + os_pins["apt_snapshot"],
            "--build-arg", "SOURCE_COMMIT=" + commit,
            "--build-arg", "KERNEL_ARCH=" + kernel_arch,
            "--build-arg", "SOMEWHERE_ARCH=" + args.arch,
            "--build-arg", "BUILD_TIMESTAMP=" + snapshot.strftime("%a %b %d %H:%M:%S UTC %Y"),
            "--build-arg", "HTTP_PROXY=", "--build-arg", "HTTPS_PROXY=",
            "--build-arg", "ALL_PROXY=", "--build-arg", "NO_PROXY=", str(context),
        ])
        artifacts = stage / "artifacts"
        artifacts.mkdir(mode=0o700)
        run([
            "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
            "--user", f"{os.getuid()}:{os.getgid()}", "--cpus", "1", "--memory", "256m",
            "--mount", f"type=bind,src={artifacts},dst=/out", builder,
        ])
        if (artifacts / "kernel-release.txt").read_text().strip() != pins["kernel_release"]:
            raise ValueError("compiled kernel release differs from the selected source")
        shutil.copyfile(source, artifacts / "source.tar.gz")
        shutil.copyfile(context / "features.json", artifacts / "features.json")
        records = {}
        for path in sorted(artifacts.iterdir()):
            path.chmod(0o600)
            records[path.name] = {"path": path.name, "sha256": sha256(path), "bytes": path.stat().st_size}
            with path.open("rb") as stream:
                os.fsync(stream.fileno())
        manifest = {
            "schema": 1, "kind": "forge-guest-kernel", "architecture": args.arch,
            "kernel_release": pins["kernel_release"], "firecracker_min_version": pins["firecracker_min_version"],
            "format": "elf" if args.arch == "amd64" else "arm64-image",
            "inputs": inputs, "files": records,
            "validation": {"resolved_features_checked": True, "boot_tested": False},
        }
        (artifacts / "kernel.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        (artifacts / "kernel.json").chmod(0o600)
        with (artifacts / "kernel.json").open("rb") as stream:
            os.fsync(stream.fileno())
        artifacts.rename(output)
    print("Built kernel artifacts:", output / "kernel.json", flush=True)
    print("Live boot and application validation are still required.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=("amd64", "arm64"), required=True)
    parser.add_argument("--os-pins", required=True, help="Canonical bootstrap image pins.json")
    parser.add_argument("--source-archive", help="Optional local source archive, checked against the pin")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        build(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, "kernel build failed: " + str(error) + "\n")


if __name__ == "__main__":
    main()
