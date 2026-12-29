"""Initialise only a fresh builder's checked, journalled data devices."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import traceback
import uuid


def require(condition):
    if not condition:
        raise ValueError("builder storage refused")


def command(*args, statuses=(0,), timeout=30):
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout, check=False)
    require(result.returncode in statuses)
    return result.returncode, result.stdout.strip()


def owned(path, directory=False, mode=None):
    info = os.lstat(path)
    require(info.st_uid == 0 and info.st_gid == 0)
    require(stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    require(not info.st_mode & 0o022)
    if mode is not None:
        require(stat.S_IMODE(info.st_mode) == mode)
    return info


def mount_target(path):
    """An empty directory about to be mounted over; a package may own it,
    as postgresql owns its data directory in the bootstrap image."""
    info = os.lstat(path)
    require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022)
    require(not list(path.iterdir()))


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_bytes(path, raw, mode, owner_id):
    if os.path.lexists(path):
        owned(path)
    temporary = path.with_name(path.name + ".forge-" + owner_id + ".pending")
    if os.path.lexists(temporary):
        owned(temporary)
        temporary.unlink()
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(raw)
            stream.flush()
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    sync_directory(path.parent)


def save_intent(path, intent):
    atomic_bytes(path, json.dumps(intent, sort_keys=True, separators=(",", ":")).encode(), 0o400, intent["owner_id"])


def read_json(path):
    owned(path, mode=0o400)
    require(path.stat().st_size <= 128 * 1024)
    return json.loads(path.read_text())


def device_set(request):
    devices = request["devices"]
    require(1 <= len(devices) <= 3)
    names = {"vd" + chr(ord("a") + i) for i in range(len(devices))}
    require(names == {p.name for p in Path("/sys/block").iterdir() if p.name.startswith("vd")})
    serials = set()
    numbers = []
    for i, entry in enumerate(devices):
        name = "vd" + chr(ord("a") + i)
        sysfs = Path("/sys/block") / name
        serial = (sysfs / "serial").read_text().strip()
        require(re.fullmatch(r"[0-9]{1,20}", serial) and serial not in serials)
        serials.add(serial)
        require(entry == {"path": "/dev/" + name, "bytes": int((sysfs / "size").read_text()) * 512, "serial": serial})
        require(not any(p.name.startswith(name) and (p / "partition").exists() for p in sysfs.iterdir()))
        require(not list((sysfs / "holders").iterdir()) and not list((sysfs / "slaves").iterdir()))
        info = os.stat(entry["path"])
        require(stat.S_ISBLK(info.st_mode) and (sysfs / "dev").read_text().strip() == f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}")
        numbers.append(info.st_rdev)
    require(len(set(numbers)) == len(numbers))
    return numbers


def exclusive_boot(request, profile):
    require(os.geteuid() == 0 and request["action"] in ("initialize", "verify"))
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(boot == request["binding"]["guest_boot_id"])
    args = Path("/proc/cmdline").read_text().split()
    for token in ["sw.builder_storage=" + request["owner_id"], "sw.builder_layout_sha=" + request["storage_sha256"]]:
        require(args.count(token) == 1)
    for unit in profile["masked_units"]:
        require(args.count("systemd.mask=" + unit) == 1)
        require(command("/usr/bin/systemctl", "is-enabled", "--", unit, statuses=(0, 1))[1] in ("masked", "masked-runtime"))
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        try:
            executable = os.readlink(process / "exe")
            require(Path(executable).name not in profile["writer_names"])
        except (FileNotFoundError, ProcessLookupError):
            continue
    require(command("/usr/bin/findmnt", "-n", "-o", "FSTYPE,SOURCE", "/")[1].split() == ["ext4", "/dev/vda"])
    return boot


def mount_paths(targets):
    mounted = set()
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        fields = line.split()
        target = fields[4]
        if target == "/" or any(target == p or target.startswith(p + "/") for p in ("/proc", "/sys", "/dev", "/run")):
            continue
        require(target in targets and target not in mounted and fields[3] == "/")
        mounted.add(target)
    return mounted


def no_raw_writers(numbers):
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        try:
            for fd in (process / "fd").iterdir():
                try:
                    info = os.stat(fd)
                    require(not stat.S_ISBLK(info.st_mode) or info.st_rdev not in numbers)
                except (FileNotFoundError, ProcessLookupError):
                    continue
        except (FileNotFoundError, ProcessLookupError):
            continue


def filesystem(device):
    status, text = command("/usr/sbin/blkid", "-p", "-o", "export", device, statuses=(0, 2))
    if status == 2:
        require(not text)
        return None
    values = {}
    for line in text.splitlines():
        key, value = line.split("=", 1)
        require(key not in values)
        values[key] = value
    return values


def checked_filesystem(device, fs, clean=False):
    actual = filesystem(device)
    require(actual and actual.get("TYPE") == "ext4" and actual.get("UUID") == str(uuid.UUID(hex=fs["uuid"])))
    if clean:
        command("/usr/sbin/e2fsck", "-fn", device, timeout=240)


def blank_device(device):
    require(filesystem(device) is None)
    signatures = json.loads(command("/usr/sbin/wipefs", "--no-act", "--json", device)[1])
    require(signatures.get("signatures") == [])


def mounted_filesystem(target, number):
    actual = command("/usr/bin/findmnt", "--mountpoint", target, "--noheadings", "--raw", "--output", "MAJ:MIN,FSTYPE")[1].split()
    require(actual == [f"{os.major(number)}:{os.minor(number)}", "ext4"])


def fstab_content(intent, filesystems, original):
    require(len(original) == intent["fstab_bytes"] and hashlib.sha256(original).hexdigest() == intent["fstab_sha256"])
    prefix = b"" if not original or original.endswith(b"\n") else b"\n"
    lines = ["# forge builder storage " + intent["owner_id"]]
    for fs in filesystems:
        lines.append("UUID=" + str(uuid.UUID(hex=fs["uuid"])) + " " + fs["target"] + " ext4 defaults 0 2")
    lines.append("# end forge builder storage " + intent["owner_id"])
    return original + prefix + ("\n".join(lines) + "\n").encode()


def check(request, profile):
    boot = exclusive_boot(request, profile)
    require(re.fullmatch(r"[0-9a-f]{32}", request["owner_id"]) and re.fullmatch(r"[0-9a-f]{64}", request["storage_sha256"]))
    filesystems = request["filesystems"]
    require(len(filesystems) == len(request["devices"]) - 1)
    targets = set()
    uuids = set()
    for i, fs in enumerate(filesystems):
        require(set(fs) == {"volume_id", "key", "bytes", "uuid", "target"})
        require(fs["target"] == profile["roles"][fs["key"]] and fs["target"] not in targets)
        require(re.fullmatch(r"[0-9a-f]{32}", fs["volume_id"]) and re.fullmatch(r"[0-9a-f]{32}", fs["uuid"]) and int(fs["uuid"], 16) != 0 and fs["uuid"] not in uuids)
        require(fs["bytes"] == request["devices"][i + 1]["bytes"])
        targets.add(fs["target"])
        uuids.add(fs["uuid"])
    numbers = device_set(request)
    no_raw_writers(numbers[1:])
    mounted = mount_paths(targets)
    fstab = Path("/etc/fstab")
    fstab_info = owned(fstab)
    require(fstab_info.st_size <= 64 * 1024)
    current_fstab = fstab.read_bytes()
    for ancestor in ("/var", "/var/lib"):
        owned(ancestor, directory=True)
    parent = Path("/var/lib/forge-builder-storage")
    if request["action"] == "initialize" and not parent.exists():
        parent.mkdir(mode=0o700)
        sync_directory(parent.parent)
    owned(parent, directory=True, mode=0o700)
    require({p.name for p in parent.iterdir()} <= {request["owner_id"]})
    directory = parent / request["owner_id"]
    if request["action"] == "initialize" and not directory.exists():
        directory.mkdir(mode=0o700)
        sync_directory(parent)
    owned(directory, directory=True, mode=0o700)
    require({p.name for p in directory.iterdir()} <= {"lock", "intent.json", "intent.json.forge-" + request["owner_id"] + ".pending"})
    lock = directory / "lock"
    fd = os.open(lock, os.O_RDWR | os.O_NOFOLLOW | (os.O_CREAT if request["action"] == "initialize" else 0), 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 0 and info.st_nlink == 1 and info.st_size == 0 and stat.S_IMODE(info.st_mode) == 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        intent_path = directory / "intent.json"
        plan = {"owner_id": request["owner_id"], "machine_id": request["binding"]["machine_id"], "storage_sha256": request["storage_sha256"], "filesystems": filesystems}
        if os.path.lexists(intent_path):
            intent = read_json(intent_path)
            require(set(intent) == {"plan", "fstab_bytes", "fstab_sha256", "stages", "owner_id"} and intent["plan"] == plan and intent["owner_id"] == request["owner_id"])
        else:
            require(request["action"] == "initialize" and not mounted)
            for line in current_fstab.decode().splitlines():
                fields = line.split()
                require(not fields or fields[0].startswith("#") or len(fields) >= 4 and fields[1] not in targets)
            for i, fs in enumerate(filesystems):
                target = Path(fs["target"])
                if os.path.lexists(target):
                    mount_target(target)
                blank_device(request["devices"][i + 1]["path"])
            intent = {"owner_id": request["owner_id"], "plan": plan, "fstab_bytes": len(current_fstab), "fstab_sha256": hashlib.sha256(current_fstab).hexdigest(), "stages": ["planned"] * len(filesystems)}
            save_intent(intent_path, intent)
        require(len(intent["stages"]) == len(filesystems))
        original = current_fstab[:intent["fstab_bytes"]]
        wanted = fstab_content(intent, filesystems, original)
        require(current_fstab == original or current_fstab == wanted)
        for i, fs in enumerate(filesystems):
            device = request["devices"][i + 1]["path"]
            stage = intent["stages"][i]
            require(stage in ("planned", "formatting", "formatted", "mounting", "ready"))
            if request["action"] == "verify":
                require(stage == "ready" and fs["target"] in mounted and current_fstab == wanted)
                continue
            if stage in ("planned", "formatting"):
                require(fs["target"] not in mounted)
            if stage == "formatted" and fs["target"] in mounted:
                require(current_fstab == wanted)
            if stage == "planned":
                target = Path(fs["target"])
                if os.path.lexists(target):
                    mount_target(target)
                blank_device(device)
                intent["stages"][i] = "formatting"
                save_intent(intent_path, intent)
                command("/usr/sbin/mkfs.ext4", "-q", "-U", str(uuid.UUID(hex=fs["uuid"])), "-E", "lazy_itable_init=0,lazy_journal_init=0", device, timeout=240)
                stage = "formatting"
            if stage == "formatting":
                checked_filesystem(device, fs, clean=True)
                intent["stages"][i] = "formatted"
                save_intent(intent_path, intent)
        # Publish all mount declarations only after every filesystem exists.
        # A power loss between disk formats must still leave a bootable fstab.
        if request["action"] == "initialize" and current_fstab != wanted:
            atomic_bytes(fstab, wanted, stat.S_IMODE(fstab_info.st_mode), request["owner_id"])
            current_fstab = wanted
        require(current_fstab == wanted)
        for i, fs in enumerate(filesystems):
            device = request["devices"][i + 1]["path"]
            target = Path(fs["target"])
            if fs["target"] not in mounted:
                require(request["action"] == "initialize")
                checked_filesystem(device, fs, clean=True)
                if not target.exists():
                    target.mkdir(mode=0o755)
                mount_target(target)
                intent["stages"][i] = "mounting"
                save_intent(intent_path, intent)
                command("/usr/bin/mount", "-t", "ext4", device, fs["target"])
                mounted.add(fs["target"])
            mounted_filesystem(fs["target"], numbers[i + 1])
            checked_filesystem(device, fs)
            if request["action"] == "initialize" and intent["stages"][i] == "formatted":
                # The next boot may auto-mount a just-published fstab before
                # the formatter could journal its own mount request.
                intent["stages"][i] = "mounting"
                save_intent(intent_path, intent)
            require(intent["stages"][i] in ("mounting", "ready"))
            marker = target / ".forge-builder-volume.json"
            require({p.name for p in target.iterdir()} <= {"lost+found", marker.name, marker.name + ".forge-" + request["owner_id"] + ".pending"})
            expected_marker = {"owner_id": request["owner_id"], "storage_sha256": request["storage_sha256"], "filesystem": fs}
            if os.path.lexists(marker):
                require(read_json(marker) == expected_marker)
            else:
                require(request["action"] == "initialize" and intent["stages"][i] == "mounting")
                atomic_bytes(marker, json.dumps(expected_marker, sort_keys=True).encode(), 0o400, request["owner_id"])
            if request["action"] == "initialize":
                intent["stages"][i] = "ready"
                save_intent(intent_path, intent)
        require(mount_paths(targets) == targets)
        no_raw_writers(numbers[1:])
        command("/usr/bin/findmnt", "--verify", "--tab-file", "/etc/fstab")
        if request["action"] == "initialize":
            os.sync()
        require(device_set(request) == numbers and Path("/proc/sys/kernel/random/boot_id").read_text().strip() == boot)
        return request
    finally:
        os.close(fd)


if __name__ == "__main__":
    try:
        print(json.dumps(check(json.loads(sys.argv[1]), json.loads(sys.argv[2])), sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        # Only the refusing check's line number leaves the guest: no paths,
        # command output or exception text, which the runtime never retains.
        frames = [f for f in traceback.extract_tb(error.__traceback__) if f.name not in ("require", "command")]
        print("builder storage refused at line %d" % (frames[-1].lineno if frames else 0), file=sys.stderr)
        sys.exit(1)
