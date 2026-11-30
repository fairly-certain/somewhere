"""Actual ext4 identities and shipped checks; guest mounts/sysfs are modelled."""
import builtins
import copy
import glob
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types
import uuid

namespace = {'__name__': 'sealing_storage_contract'}
exec(compile(Path(sys.argv[1]).read_text(), 'builder_prepare.py', 'exec'), namespace)
with tempfile.TemporaryDirectory() as temporary:
    root = Path(temporary)
    devices, volumes, filesystems, uuids = [], [], [], []
    images = {}
    for i in range(3):
        name = 'vd' + chr(ord('a') + i)
        image = root / (name + '.ext4')
        with image.open('wb') as stream:
            stream.truncate(32 << 20)
        fs_uuid = str(i + 1) * 32
        subprocess.run(['/usr/sbin/mkfs.ext4', '-q', '-U', str(uuid.UUID(fs_uuid)), '-E', 'lazy_itable_init=0,lazy_journal_init=0', str(image)], check=True, capture_output=True)
        images['/dev/' + name] = image
        uuids.append(fs_uuid)
        sysfs = root / 'sys/block' / name
        for directory in ('holders', 'slaves'):
            (sysfs / directory).mkdir(parents=True)
        for key, value in {'serial': str(90001 + i), 'dev': '252:' + str(i * 16), 'size': str((32 << 20) // 512)}.items():
            (sysfs / key).write_text(value + '\n')
        devices.append({'path': '/dev/' + name, 'bytes': 32 << 20, 'serial': str(90001 + i)})
        volume = {'id': str(i + 1) * 32, 'guid': str(i + 11), 'store_id': 'a' * 32, 'role': 'data' if i else 'root', 'bytes': 32 << 20}
        if i:
            key = ('database', 'containers')[i - 1]
            target = namespace['FORGE_SEAL_STORAGE_PROFILE']['roles'][key]
            volume['key'] = key
            filesystems.append({'volume_id': volume['id'], 'key': key, 'bytes': volume['bytes'], 'uuid': fs_uuid, 'target': target})
            (root / target.lstrip('/')).mkdir(parents=True)
        volumes.append(volume)
    plan = {'binding': {'builder_id': 'b' * 32, 'layout_id': 'c' * 32, 'layout_sha256': 'd' * 64, 'filesystems_sha256': 'e' * 64}, 'layout': {'id': 'c' * 32, 'storage': {'volumes': volumes}}, 'filesystems': filesystems, 'devices': devices}
    mount_lines = ['1 0 252:0 / / rw,relatime - ext4 /dev/vda rw',
                   '2 1 252:16 / /var/lib/postgresql rw,relatime - ext4 /dev/vdb rw',
                   '3 1 252:32 / /var/lib/docker rw,relatime - ext4 /dev/vdc rw',
                   '4 1 0:1 / /run rw - tmpfs tmpfs rw']
    real_os, real_glob, real_open = os, glob.glob, builtins.open
    mounts = list(mount_lines)

    def opened(path, *args, **kwargs):
        if str(path) == '/proc/900/fdinfo/3':
            return real_open(root / 'fdinfo', *args, **kwargs)
        if str(path) == '/proc/self/mountinfo':
            return io.StringIO('\n'.join(mounts) + '\n')
        if str(path).startswith('/sys/block/'):
            path = root / str(path).lstrip('/')
        return real_open(path, *args, **kwargs)

    def globbed(path):
        if path.startswith('/sys/block/'):
            return [str(p).replace(str(root), '', 1) for p in real_glob(str(root / path.lstrip('/')))]
        return real_glob(path)

    def stated(path, *args, **kwargs):
        if path in images:
            i = list(images).index(path)
            return types.SimpleNamespace(st_mode=stat.S_IFBLK | 0o600, st_rdev=os.makedev(252, i * 16))
        return os.stat(path, *args, **kwargs)

    def os_open(path, flags, *args, **kwargs):
        if path == '/':
            path = str(root)
        return os.open(path, flags, *args, **kwargs)

    def command(argv):
        if argv == ['/usr/bin/findmnt', '-n', '-o', 'FSTYPE,SOURCE', '/']:
            return 'ext4 /dev/vda'
        if argv == ['/usr/bin/findmnt', '-n', '-o', 'FSTYPE', '/run']:
            return 'tmpfs'
        assert argv[:4] == ['/usr/sbin/blkid', '-p', '-o', 'export'], argv
        return subprocess.check_output([*argv[:4], str(images[argv[4]])], text=True).strip()

    namespace['open'] = opened
    namespace['glob'] = types.SimpleNamespace(glob=globbed)
    namespace['os'] = types.SimpleNamespace(**{key: getattr(os, key) for key in dir(os)})
    namespace['os'].stat = stated
    namespace['os'].open = os_open
    namespace['run'] = command
    namespace['os'].scandir = lambda path: iter([]) if path == '/proc' else os.scandir(path)
    before = {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in images.values()}
    cases = ['good', 'missing-mount', 'swapped-serials', 'wrong-uuid', 'foreign-mount', 'runtime-block', 'container-mount', 'target-symlink', 'partition', 'holder', 'readonly', 'bind-subtree', 'duplicate-serial', 'extra-disk', 'wrong-role', 'root-only', 'unmanaged-writer', 'open-data-writer', 'open-data-reader']
    for case in cases:
        namespace['STORAGE'] = copy.deepcopy(plan)
        mounts = list(mount_lines)
        cleanup = lambda: None
        namespace['os'].scandir = lambda path: iter([]) if path == '/proc' else os.scandir(path)
        namespace['os'].readlink = os.readlink
        namespace['os'].stat = stated
        if case == 'root-only':
            namespace['STORAGE']['devices'] = copy.deepcopy(devices[:1])
            namespace['STORAGE']['filesystems'] = None
            namespace['STORAGE']['layout']['storage']['volumes'] = copy.deepcopy(volumes[:1])
            mounts = [mount_lines[0], mount_lines[3]]
            moved = []
            for name in ('vdb', 'vdc'):
                source = root / 'sys/block' / name
                target = root / name
                source.rename(target)
                moved.append((source, target))
            def cleanup():
                for source, target in moved:
                    target.rename(source)
        elif case in ('unmanaged-writer', 'open-data-writer', 'open-data-reader'):
            process = types.SimpleNamespace(name='900', path='/proc/900')
            descriptor = types.SimpleNamespace(name='3', path='/proc/900/fd/3')
            namespace['os'].scandir = lambda path: iter([process]) if path == '/proc' else iter([] if case == 'unmanaged-writer' else [descriptor]) if path == '/proc/900/fd' else os.scandir(path)
            namespace['os'].readlink = lambda path: '/usr/bin/postgres' if case == 'unmanaged-writer' else '/usr/bin/unknown-writer'
            namespace['os'].stat = lambda path, *args, **kwargs: types.SimpleNamespace(st_dev=os.makedev(252, 16)) if path == descriptor.path else stated(path, *args, **kwargs)
            (root / 'fdinfo').write_text('flags:\t' + ('0100000' if case == 'open-data-reader' else '0100002') + '\n')
        elif case == 'missing-mount':
            mounts.pop(2)
        elif case == 'swapped-serials':
            namespace['STORAGE']['devices'][1]['serial'], namespace['STORAGE']['devices'][2]['serial'] = devices[2]['serial'], devices[1]['serial']
        elif case == 'wrong-uuid':
            namespace['STORAGE']['filesystems'][1]['uuid'] = 'f' * 32
        elif case == 'foreign-mount':
            mounts.append('5 1 8:1 / /home/guest rw - ext4 /dev/sda rw')
        elif case == 'runtime-block':
            mounts.append('5 1 252:32 / /run/hidden rw - ext4 /dev/vdc rw')
        elif case == 'container-mount':
            mounts.append('5 1 0:22 / /var/lib/docker/overlay2/test/merged rw - overlay overlay rw')
        elif case == 'target-symlink':
            target = root / 'var/lib/postgresql'
            target.rmdir()
            target.symlink_to('docker')
            def cleanup():
                target.unlink()
                target.mkdir()
        elif case == 'partition':
            path = root / 'sys/block/vdc/vdc1/partition'
            path.parent.mkdir()
            path.write_text('1')
            def cleanup():
                path.unlink()
                path.parent.rmdir()
        elif case == 'holder':
            path = root / 'sys/block/vdc/holders/other'
            path.touch()
            cleanup = path.unlink
        elif case == 'readonly':
            mounts[2] = mounts[2].replace('rw,relatime', 'ro,relatime')
        elif case == 'bind-subtree':
            mounts[2] = mounts[2].replace('252:32 / /var', '252:32 /hidden /var')
        elif case == 'duplicate-serial':
            path = root / 'sys/block/vdc/serial'
            path.write_text(devices[1]['serial'])
            cleanup = lambda: path.write_text(devices[2]['serial'])
        elif case == 'extra-disk':
            path = root / 'sys/block/vdd'
            path.mkdir()
            cleanup = path.rmdir
        elif case == 'wrong-role':
            namespace['STORAGE']['filesystems'][1]['target'] = '/home/guest'
        try:
            if case == 'container-mount':
                namespace['mount_contract'](quiesced=False)
            try:
                namespace['mount_contract'](quiesced=True)
            except (ValueError, OSError):
                assert case not in ('good', 'root-only', 'open-data-reader'), 'valid complete mount contract was rejected'
            else:
                assert case in ('good', 'root-only', 'open-data-reader'), 'unsafe complete mount contract was accepted: ' + case
        finally:
            cleanup()
        print(case + ': passed')
    assert before == {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in images.values()}, 'observational sealing check changed disk contents'
