"""Run the shipped recipe with real private ext4 images and modelled mounts.

Root ownership, sysfs, systemd and mount effects are guest namespace fixtures.
Filesystem signatures, UUIDs, fsck, lock files and journal bytes are real.
No host devices, mounts, systemd units or global sync operations are changed.
"""

import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import uuid

program = Path(sys.argv[1]).read_text()
profile = json.loads(Path(sys.argv[2]).read_text())
size = 32 << 20


class Guest:
    def __init__(self, directory, count=2, fault=None):
        self.root = Path(directory) / "guest"
        self.root.mkdir()
        self.backing = Path(directory) / "mounted-filesystems"
        self.backing.mkdir()
        self.hidden = Path(directory) / "covered-root-directories"
        self.hidden.mkdir()
        self.owners = {}
        self.fault, self.faulted = fault, False
        self.formats, self.mount_calls, self.syncs = [], [], 0
        self.mounted = {}
        self.request = {"owner_id": "a" * 32, "storage_sha256": "b" * 64, "action": "initialize", "binding": {"machine_id": "c" * 32, "guest_boot_id": "11111111-2222-3333-4444-555555555555"}, "devices": [], "filesystems": []}
        for directory in ("/etc", "/dev", "/var/lib", "/sys/block", "/proc/self", "/proc/sys/kernel/random", "/proc/1/fd"):
            self.path(directory).mkdir(parents=True, exist_ok=True)
        self.path("/proc/1/exe").symlink_to("/usr/sbin/init")
        self.path("/etc/fstab").write_text("# original image fstab\n")
        for i in range(count + 1):
            name = "vd" + chr(ord("a") + i)
            device = self.path("/dev/" + name)
            with device.open("wb") as stream:
                stream.truncate(size)
            sysfs = self.path("/sys/block/" + name)
            (sysfs / "holders").mkdir(parents=True)
            (sysfs / "slaves").mkdir()
            (sysfs / "serial").write_text(str(10000 + i))
            (sysfs / "size").write_text(str(size // 512))
            (sysfs / "dev").write_text(f"252:{i * 16}")
            self.request["devices"].append({"path": "/dev/" + name, "bytes": size, "serial": str(10000 + i)})
            if i:
                key = list(profile["roles"])[i - 1]
                target = profile["roles"][key]
                self.path(target).mkdir()
                (self.backing / key / "lost+found").mkdir(parents=True)
                self.request["filesystems"].append({"volume_id": str(i) * 32, "key": key, "bytes": size, "uuid": str(i + 3) * 32, "target": target})
        for path in self.root.rglob("*"):
            if not path.is_symlink():
                path.chmod(0o755 if path.is_dir() else 0o644)
        self.refresh_boot()
        scope = {"__name__": "fixture"}
        exec(compile(program, sys.argv[1], "exec"), scope)
        scope["Path"] = self.path
        scope["os"] = GuestOS(self)
        scope["subprocess"] = SimpleNamespace(run=self.run, DEVNULL=subprocess.DEVNULL)
        self.check = scope["check"]

    def path(self, value):
        path = Path(value)
        if str(path).startswith(str(self.root)):
            return path
        return self.root / str(value).lstrip("/")

    def refresh_boot(self):
        self.path("/proc/sys/kernel/random/boot_id").write_text(self.request["binding"]["guest_boot_id"])
        args = ["sw.builder_storage=" + self.request["owner_id"], "sw.builder_layout_sha=" + self.request["storage_sha256"]]
        args += ["systemd.mask=" + unit for unit in profile["masked_units"]]
        self.path("/proc/cmdline").write_text(" ".join(args))
        self.refresh_mounts()

    def refresh_mounts(self):
        lines = ["30 1 252:0 / / rw - ext4 /dev/vda rw"]
        for i, target in enumerate(self.mounted):
            number = self.mounted[target]
            lines.append(f"{40 + i} 30 252:{number * 16} / {target} rw - ext4 /dev/vd{chr(ord('a') + number)} rw")
        self.path("/proc/self/mountinfo").write_text("\n".join(lines) + "\n")

    def mount(self, target, number):
        fs = self.request["filesystems"][number - 1]
        actual = self.path(target)
        os.rename(actual, self.hidden / fs["key"])
        actual.symlink_to(self.backing / fs["key"], target_is_directory=True)
        self.mounted[target] = number
        self.refresh_mounts()

    def reboot(self, auto_mount=True):
        for target, number in list(self.mounted.items()):
            fs = self.request["filesystems"][number - 1]
            self.path(target).unlink()
            os.rename(self.hidden / fs["key"], self.path(target))
        self.mounted.clear()
        self.request["binding"]["guest_boot_id"] = str(uuid.uuid4())
        for i, entry in enumerate(self.request["devices"]):
            entry["serial"] = str(int(entry["serial"]) + 10000)
            self.path("/sys/block/vd" + chr(ord("a") + i) + "/serial").write_text(entry["serial"])
        self.refresh_boot()
        if auto_mount:
            for line in self.path("/etc/fstab").read_text().splitlines():
                fields = line.split()
                if not fields or fields[0].startswith("#"):
                    continue
                source, target, kind = fields[:3]
                assert kind == "ext4" and source.startswith("UUID=")
                for i in range(1, len(self.request["devices"])):
                    image = self.path(self.request["devices"][i]["path"])
                    actual = subprocess.check_output(["/usr/sbin/blkid", "-p", "-s", "UUID", "-o", "value", str(image)], text=True).strip()
                    if source == "UUID=" + actual:
                        self.mount(target, i)
                        break
                else:
                    raise AssertionError("fstab refers to an absent filesystem")

    def inject(self, name):
        if self.fault == name and not self.faulted:
            self.faulted = True
            raise OSError("lost acknowledgement: " + name)

    def run(self, args, **kwargs):
        tool = args[0]
        if tool in ("/usr/sbin/mkfs.ext4", "/usr/sbin/e2fsck", "/usr/sbin/blkid", "/usr/sbin/wipefs"):
            if tool.endswith("mkfs.ext4"):
                assert args[-1] != "/dev/vda", "formatter attempted the root device"
                self.formats.append(args[-1])
                self.inject("before-format-" + str(len(self.formats)))
            actual = [str(self.path(value)) if str(value).startswith("/dev/vd") else value for value in args]
            result = subprocess.run(actual, **kwargs)
            if tool.endswith("mkfs.ext4"):
                assert result.returncode == 0, result.stderr
                self.inject("after-format-" + str(len(self.formats)))
            return result
        if tool == "/usr/bin/systemctl":
            return SimpleNamespace(returncode=1, stdout="masked-runtime\n", stderr="")
        if tool == "/usr/bin/findmnt":
            if "--verify" in args:
                # This mount primitive supplies no repair or formatter policy.
                return SimpleNamespace(returncode=0, stdout="", stderr="")
            if "--mountpoint" in args:
                target = args[args.index("--mountpoint") + 1]
                number = self.mounted.get(target)
                return SimpleNamespace(returncode=0 if number else 1, stdout=f"252:{number * 16} ext4\n" if number else "", stderr="")
            return SimpleNamespace(returncode=0, stdout="ext4 /dev/vda\n", stderr="")
        if tool == "/usr/bin/mount":
            self.mount_calls.append(args[-1])
            number = ord(args[-2][-1]) - ord("a")
            self.mount(args[-1], number)
            self.inject("after-mount-" + str(len(self.mount_calls)))
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        raise AssertionError("unexpected guest tool: " + repr(args))

    def execute(self):
        original = copy.deepcopy(self.request)
        result = self.check(self.request, profile)
        assert result == original and self.request == original


class GuestOS:
    def __init__(self, guest):
        self.guest = guest
        self.path = SimpleNamespace(lexists=lambda path: os.path.lexists(guest.path(path)))

    def __getattr__(self, name):
        return getattr(os, name)

    def geteuid(self):
        return 0

    def info(self, info, path=None):
        # A package may own an unmounted target; everything else is root's.
        owner = self.guest.owners.get(str(path), (0, 0)) if str(path) not in self.guest.mounted else (0, 0)
        return SimpleNamespace(**{name: (owner[0] if name == "st_uid" else owner[1] if name == "st_gid" else getattr(info, name)) for name in dir(info) if name.startswith("st_")})

    def stat(self, path, *args, **kwargs):
        text = str(path)
        if text.startswith("/dev/vd"):
            number = ord(text[-1]) - ord("a")
            return SimpleNamespace(st_mode=stat.S_IFBLK | 0o600, st_rdev=os.makedev(252, number * 16))
        return self.info(os.stat(self.guest.path(path), *args, **kwargs), path)

    def lstat(self, path):
        return self.info(os.lstat(self.guest.path(path)), path)

    def fstat(self, fd):
        return self.info(os.fstat(fd))

    def readlink(self, path):
        return os.readlink(self.guest.path(path))

    def open(self, path, *args):
        actual = self.guest.path(path)
        # A real mount remains a directory inode. The fixture uses a symlink
        # to expose its backing directory, so directory opens use that inode.
        for target, number in self.guest.mounted.items():
            if actual == self.guest.path(target):
                actual = self.guest.backing / self.guest.request["filesystems"][number - 1]["key"]
                break
        return os.open(actual, *args)

    def replace(self, source, target):
        os.replace(self.guest.path(source), self.guest.path(target))
        if self.guest.path(target) == self.guest.path("/etc/fstab"):
            self.guest.inject("after-fstab-publication")

    def sync(self):
        self.guest.syncs += 1


def refuses(guest, reason="unsafe or interrupted builder accepted"):
    try:
        guest.execute()
    except (OSError, ValueError, KeyError):
        return
    raise AssertionError(reason)


cases = ["good", "root-only", "after-format-1", "after-mount-1", "after-fstab-publication", "before-format-2", "foreign-signature", "nonempty-second-target", "package-owned-target", "equal-size-swap", "missing-mask", "verify-missing-mount", "changed-intent"]
for case in cases:
    with tempfile.TemporaryDirectory() as directory:
        fault = case if case.startswith(("after-", "before-")) else None
        guest = Guest(directory, count=0 if case == "root-only" else 2, fault=fault)
        original_fstab = guest.path("/etc/fstab").read_bytes()
        if case == "foreign-signature":
            image = guest.path("/dev/vdb")
            subprocess.run(["/usr/sbin/mkfs.ext4", "-q", "-U", "99999999-9999-9999-9999-999999999999", str(image)], check=True, capture_output=True)
            before = hashlib.sha256(image.read_bytes()).hexdigest()
            refuses(guest)
            assert not guest.formats and hashlib.sha256(image.read_bytes()).hexdigest() == before
        elif case == "nonempty-second-target":
            target = guest.path(guest.request["filesystems"][1]["target"]) / "private-data"
            target.write_text("retain inherited data")
            refuses(guest)
            assert not guest.formats and target.read_text() == "retain inherited data"
        elif case == "package-owned-target":
            # The bootstrap image's postgresql package owns its empty data
            # directory; mounting over it is the recipe's purpose.
            guest.owners[guest.request["filesystems"][0]["target"]] = (102, 106)
            guest.execute()
            assert guest.formats == ["/dev/vdb", "/dev/vdc"]
        elif case == "equal-size-swap":
            guest.path("/sys/block/vdb/serial").write_text("10002")
            guest.path("/sys/block/vdc/serial").write_text("10001")
            refuses(guest)
            assert not guest.formats
        elif case == "missing-mask":
            guest.path("/proc/cmdline").write_text("sw.builder_storage=" + guest.request["owner_id"])
            refuses(guest)
            assert not guest.formats
        elif case == "before-format-2":
            refuses(guest)
            assert guest.path("/etc/fstab").read_bytes() == original_fstab, "fstab referenced unfinished filesystems"
            calls = list(guest.formats)
            refuses(guest)
            assert guest.formats == calls and guest.path("/etc/fstab").read_bytes() == original_fstab
        else:
            if fault:
                refuses(guest)
                if case == "after-format-1":
                    assert guest.path("/etc/fstab").read_bytes() == original_fstab, "fstab referenced unfinished filesystems"
                if case == "after-fstab-publication":
                    guest.reboot()
            guest.execute()
            expected_formats = ["/dev/vdb", "/dev/vdc"] if case != "root-only" else []
            assert guest.formats == expected_formats
            # Lost host acknowledgement must return the same result without
            # running mkfs or mount again in the same boot.
            calls = list(guest.mount_calls)
            guest.execute()
            assert guest.formats == expected_formats and guest.mount_calls == calls
            guest.reboot(auto_mount=case != "verify-missing-mount")
            guest.request["action"] = "verify"
            before_syncs = guest.syncs
            if case == "changed-intent":
                guest.request["filesystems"][0]["uuid"] = "d" * 32
                refuses(guest)
            elif case == "verify-missing-mount":
                refuses(guest, "verification repaired a missing mount")
            else:
                guest.execute()
            assert guest.formats == expected_formats and guest.mount_calls == calls and guest.syncs == before_syncs
        print(case, "passed", flush=True)
print(f"builder recipe: {len(cases)} filesystem and recovery cases passed")
