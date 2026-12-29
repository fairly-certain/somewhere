"""Check restored local block devices and declared mounts without repairing them."""

import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def command(*args):
    return subprocess.check_output(args, text=True, timeout=15).strip()


def block_leaves(device, active=None):
    active = set() if active is None else active
    name = str(device)
    if name in active:
        raise ValueError("block ancestry cycle")
    active.add(name)
    path = Path("/sys/dev/block") / name
    resolved = path.resolve(strict=True)
    if (resolved / "partition").exists():
        resolved = resolved.parent
    slaves = list((resolved / "slaves").iterdir())
    if not slaves:
        return {resolved.name}
    result = set()
    for slave in slaves:
        number = (slave / "dev").read_text().strip()
        result.update(block_leaves(number, active.copy()))
    return result


def check(request):
    if request.get("schema") != 2:
        raise ValueError("unknown storage identity format")
    binding = request["binding"]
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if boot != binding["guest_boot_id"]:
        raise ValueError("guest boot changed")
    expected = request["devices"]
    if not 1 <= len(expected) <= 16:
        raise ValueError("invalid disk count")
    serials = [entry["serial"] for entry in expected]
    if any(not isinstance(serial, str) or not re.fullmatch(r"[0-9]{1,20}", serial) for serial in serials) or len(set(serials)) != len(serials):
        raise ValueError("ambiguous disk identity")
    names = {"vd" + chr(ord("a") + i) for i in range(len(expected))}
    present = {p.name for p in Path("/sys/block").iterdir() if p.name.startswith("vd")}
    if names != present:
        raise ValueError("disk set differs")
    for i, entry in enumerate(expected):
        name = "vd" + chr(ord("a") + i)
        size = int((Path("/sys/block") / name / "size").read_text()) * 512
        serial = (Path("/sys/block") / name / "serial").read_text().strip()
        if entry != {"path": "/dev/" + name, "bytes": size, "serial": serial}:
            raise ValueError("disk identity, order or capacity differs")

    mounts = []
    def mounted(target, source=None):
        number = command("/usr/bin/findmnt", "--mountpoint", target, "--noheadings", "--raw", "--output", "MAJ:MIN")
        if not number or not block_leaves(number) <= names:
            raise ValueError("mount is outside the restored disks")
        if source is not None:
            info = os.stat(source)
            if not stat.S_ISBLK(info.st_mode) or number != f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}":
                raise ValueError("declared filesystem is not mounted")
        if target not in mounts:
            mounts.append(target)

    mounted("/")
    command("/usr/bin/findmnt", "--verify", "--tab-file", "/etc/fstab")
    listed = subprocess.run(["/usr/bin/findmnt", "--fstab", "--evaluate", "--json", "--output", "SOURCE,TARGET,FSTYPE,OPTIONS"], text=True, capture_output=True, timeout=15, check=False)
    if listed.returncode not in (0, 1) or listed.returncode == 1 and (listed.stdout or listed.stderr):
        raise ValueError("cannot read declared mounts")
    fstab = json.loads(listed.stdout) if listed.stdout else {}
    for entry in fstab.get("filesystems", []):
        source, target = entry.get("source", ""), entry.get("target", "")
        options = (entry.get("options") or "").split(",")
        if "noauto" in options:
            continue
        if source.startswith(("UUID=", "LABEL=", "PARTUUID=", "PARTLABEL=")):
            raise ValueError("unresolved declared local filesystem")
        if source.startswith("/dev/") and entry.get("fstype") != "swap":
            mounted(target, source)
    if Path("/proc/sys/kernel/random/boot_id").read_text().strip() != boot:
        raise ValueError("guest boot changed")
    return {"schema": 2, "binding": binding, "storage_sha256": request["storage_sha256"], "devices": expected, "mounts": sorted(mounts)}


if __name__ == "__main__":
    try:
        result = check(json.loads(sys.argv[1]))
        print(json.dumps(result, sort_keys=True))
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        print("restored storage check refused", file=sys.stderr)
        sys.exit(1)
