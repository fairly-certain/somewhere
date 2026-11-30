"""Exercise the shipped guest recipe against private sysfs and mount fixtures."""

import copy
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace

program = Path(sys.argv[1]).read_text()
cases = ["missing-mount", "good", "empty-fstab", "extra-disk", "capacity", "wrong-source", "foreign-ancestry", "unresolved-uuid", "boot", "partition", "device-mapper", "root-only", "root-only-extra-disk", "missing-disk", "no-disks", "maximum-disks", "too-many-disks", "equal-size-swap", "serial-collision", "missing-serial", "empty-serial", "invalid-serial", "unknown-schema", "legacy-schema"]
accepted = {"good", "empty-fstab", "partition", "device-mapper", "root-only", "maximum-disks"}
for case in cases:
    scope = {"__name__": "fixture"}
    exec(compile(program, sys.argv[1], "exec"), scope)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        def mapped(value):
            return root / str(value).lstrip("/")
        boot = "11111111-2222-3333-4444-555555555555"
        bootfile = mapped("/proc/sys/kernel/random/boot_id")
        bootfile.parent.mkdir(parents=True)
        bootfile.write_text(boot)
        mapped("/sys/block").mkdir(parents=True)
        mapped("/sys/dev/block").mkdir(parents=True)
        count = {"root-only": 1, "root-only-extra-disk": 1, "no-disks": 0, "maximum-disks": 16, "too-many-disks": 17}.get(case, 3)
        names = ["vd" + chr(ord("a") + i) for i in range(count)]
        for i, name in enumerate(names):
            device = mapped("/sys/block") / name
            device.mkdir()
            (device / "slaves").mkdir()
            (device / "size").write_text(str(32 << 20 >> 9))
            (device / "serial").write_text(str(10000 + i))
            (device / "dev").write_text(f"252:{i * 16}")
            (mapped("/sys/dev/block") / f"252:{i * 16}").symlink_to(device)
        request = {"schema": 2, "binding": {"guest_boot_id": boot}, "storage_sha256": "a" * 64, "devices": [{"path": "/dev/" + name, "bytes": 32 << 20, "serial": str(10000 + i)} for i, name in enumerate(names)], "mounts": None}
        if case == "equal-size-swap":
            mapped("/sys/block/vdb/serial").write_text("10002")
            mapped("/sys/block/vdc/serial").write_text("10001")
        if case == "serial-collision":
            mapped("/sys/block/vdb/serial").write_text("10000")
            request["devices"][1]["serial"] = "10000"
        if case == "missing-serial":
            mapped("/sys/block/vdc/serial").unlink()
        if case == "empty-serial":
            mapped("/sys/block/vdc/serial").write_text("")
        if case == "invalid-serial":
            mapped("/sys/block/vdc/serial").write_text("data-volume")
            request["devices"][2]["serial"] = "data-volume"
        if case == "unknown-schema":
            request["schema"] = 3
        if case == "legacy-schema":
            del request["schema"]
        source, number = "/dev/vdb", "252:16"
        if case == "partition" or case == "device-mapper":
            partition = mapped("/sys/block/vdb/vdb1")
            partition.mkdir()
            (partition / "partition").write_text("1")
            (partition / "dev").write_text("252:17")
            mapped("/sys/dev/block/252:17").symlink_to(partition)
            source, number = "/dev/vdb1", "252:17"
            if case == "device-mapper":
                device = mapped("/sys/block/dm-0")
                (device / "slaves").mkdir(parents=True)
                (device / "slaves/vdb1").symlink_to(partition)
                mapped("/sys/dev/block/253:0").symlink_to(device)
                source, number = "/dev/mapper/database", "253:0"
        if case == "extra-disk":
            mapped("/sys/block/vdd").mkdir()
        if case == "root-only-extra-disk":
            mapped("/sys/block/vdb").mkdir()
        if case == "missing-disk":
            mapped("/sys/block/vdc").rename(mapped("/sys/block/absent"))
        if case == "capacity":
            mapped("/sys/block/vdc/size").write_text("123")
        if case == "boot":
            request["binding"]["guest_boot_id"] = "other-boot"
        entry = {"source": source, "target": "/database", "fstype": "ext4", "options": "defaults,nofail"}
        if case == "unresolved-uuid":
            entry["source"] = "UUID=missing"
        entries = [] if case in ("empty-fstab", "root-only", "root-only-extra-disk", "no-disks") else [entry]

        def command(*args):
            if "--verify" in args:
                return "Success"
            if "/database" in args:
                if case == "missing-mount":
                    raise ValueError("not mounted")
                if case == "wrong-source":
                    return "252:32"
                if case == "foreign-ancestry":
                    return "8:0"
                return number
            return "252:0"

        original_stat = os.stat
        def device_stat(path, *args, **kwargs):
            if str(path) == source:
                major, minor = map(int, number.split(":"))
                return SimpleNamespace(st_mode=stat.S_IFBLK, st_rdev=os.makedev(major, minor))
            return original_stat(path, *args, **kwargs)

        scope["Path"] = lambda value: mapped(value)
        scope["command"] = command
        scope["subprocess"] = SimpleNamespace(run=lambda *args, **kwargs: SimpleNamespace(returncode=0 if entries else 1, stdout=json.dumps({"filesystems": entries}) if entries else "", stderr=""))
        original = copy.deepcopy(request)
        os.stat = device_stat
        try:
            try:
                result = scope["check"](request)
            except (OSError, ValueError):
                if case in accepted:
                    raise
            else:
                if case not in accepted:
                    raise AssertionError("unsafe storage accepted: " + case)
                assert result["devices"] == request["devices"]
                assert "/" in result["mounts"]
                assert ("/database" in result["mounts"]) == bool(entries)
            assert request == original
        finally:
            os.stat = original_stat
print(f"guest storage recipe: {len(cases)} independent filesystem/mount cases passed")
