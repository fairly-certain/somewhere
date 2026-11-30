import copy
import importlib.util
import io
import os
import posixpath
import stat
import sys
import types
import unittest

spec = importlib.util.spec_from_file_location('storage_program', sys.argv[1])
program = importlib.util.module_from_spec(spec)
spec.loader.exec_module(program)
sys.argv = [sys.argv[0]]


class StorageContractTest(unittest.TestCase):
    def run_case(self, case, root_only=False):
        volumes = [
            dict(id='1' * 32, guid='101', key='root', bytes=1073741824, uuid='a' * 32, path='/dev/vda', serial='100', target='/'),
            dict(id='2' * 32, guid='102', key='database', bytes=33554432, uuid='b' * 32, path='/dev/vdb', serial='101', target='/var/lib/postgresql'),
            dict(id='3' * 32, guid='103', key='containers', bytes=33554432, uuid='c' * 32, path='/dev/vdc', serial='102', target='/var/lib/docker'),
        ]
        if root_only:
            volumes = volumes[:1]
        storage = dict(layout_id='d' * 32, layout_sha256='e' * 64, volumes=volumes)
        files = {
            '/sys/block/vda/serial': '100\n', '/sys/block/vda/size': '2097152\n', '/sys/block/vda/dev': '253:0\n',
            '/sys/block/vdb/serial': '101\n', '/sys/block/vdb/size': '65536\n', '/sys/block/vdb/dev': '253:16\n',
            '/sys/block/vdc/serial': '102\n', '/sys/block/vdc/size': '65536\n', '/sys/block/vdc/dev': '253:32\n',
            '/etc/fstab': 'UUID=bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb /var/lib/postgresql ext4 defaults 0 2\nUUID=cccccccc-cccc-cccc-cccc-cccccccccccc /var/lib/docker ext4 defaults 0 2\n',
        }
        mounts = ['1 0 253:0 / / rw - ext4 /dev/vda rw', '2 1 0:20 / /run rw - tmpfs tmpfs rw']
        if not root_only:
            mounts += ['3 1 253:16 / /var/lib/postgresql rw - ext4 /dev/vdb rw', '4 1 253:32 / /var/lib/docker rw - ext4 /dev/vdc rw']
        identities = {'/dev/vda': 'TYPE=ext4\nUUID=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '/dev/vdb': 'TYPE=ext4\nUUID=bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '/dev/vdc': 'TYPE=ext4\nUUID=cccccccc-cccc-cccc-cccc-cccccccccccc'}
        disks = ['/sys/block/vda'] if root_only else ['/sys/block/vda', '/sys/block/vdb', '/sys/block/vdc']
        extras = {}
        if case == 'serial': files['/sys/block/vdb/serial'] = '999'
        if case == 'equal-sized-swap': files['/sys/block/vdb/serial'], files['/sys/block/vdc/serial'] = '102', '101'
        if case == 'uuid': identities['/dev/vdb'] = identities['/dev/vdb'].replace('bbbbbbbb', 'dddddddd')
        if case == 'root-uuid': identities['/dev/vda'] = identities['/dev/vda'].replace('aaaaaaaa', 'dddddddd')
        if case == 'capacity': files['/sys/block/vdb/size'] = '131072'
        if case == 'missing-device': disks.pop()
        if case == 'extra-device': disks.append('/sys/block/vdd')
        if case == 'partition': extras['/sys/block/vdb/vdb*/partition'] = ['partition']
        if case == 'holder': extras['/sys/block/vdb/holders/*'] = ['device-mapper']
        if case == 'wrong-role-mount': mounts[2] = mounts[2].replace('/var/lib/postgresql', '/var/lib/elsewhere')
        if case == 'bind-subdirectory': mounts[2] = mounts[2].replace('253:16 / ', '253:16 /other ')
        if case == 'readonly': mounts[2] = mounts[2].replace(' rw ', ' ro ')
        if case == 'extra-persistent-mount': mounts.append('5 1 253:48 / /home rw - ext4 /dev/vdd rw')
        if case == 'duplicate-mount': mounts.append(mounts[2])
        if case == 'non-ext4': identities['/dev/vdb'] = identities['/dev/vdb'].replace('ext4', 'xfs')
        if case == 'fstab-uuid': files['/etc/fstab'] = files['/etc/fstab'].replace('bbbbbbbb', 'dddddddd')
        if case == 'fstab-noauto': files['/etc/fstab'] = files['/etc/fstab'].replace('defaults', 'defaults,noauto')
        if case == 'fstab-duplicate': files['/etc/fstab'] *= 2
        if case == 'container-overlay': mounts.append('5 4 0:31 / /var/lib/docker/overlay2/layer/merged rw - overlay overlay rw')
        files['/proc/self/mountinfo'] = '\n'.join(mounts) + '\n'
        def file_open(path):
            if path not in files: raise AssertionError('unexpected filesystem read ' + path)
            return io.StringIO(files[path])
        def run(argv):
            if argv == ['/usr/bin/findmnt', '-n', '-o', 'FSTYPE', '/run']: return 'tmpfs'
            if argv[:4] != ['/usr/sbin/blkid', '-p', '-o', 'export']: raise AssertionError('unexpected command ' + repr(argv))
            return identities[argv[4]]
        def device(path):
            return types.SimpleNamespace(st_mode=stat.S_IFBLK | 0o600, st_rdev=os.makedev(253, {'/dev/vda': 0, '/dev/vdb': 16, '/dev/vdc': 32}[path]))
        program.open = file_open
        program.run = run
        program.glob = types.SimpleNamespace(glob=lambda pattern: disks if pattern == '/sys/block/vd*' else extras.get(pattern, []))
        program.os = types.SimpleNamespace(path=posixpath, stat=device, major=os.major, minor=os.minor, lstat=lambda path: types.SimpleNamespace(st_mode=(stat.S_IFLNK if case == 'symlink-target' and path == '/var/lib/postgresql' else stat.S_IFDIR) | 0o755), ismount=lambda path: False)
        program.check(copy.deepcopy(storage))

    def test_complete_layout_and_container_runtime_mount(self):
        for case in ('valid', 'container-overlay'):
            with self.subTest(case=case): self.run_case(case)

    def test_root_only_complete_layout(self):
        self.run_case('valid', root_only=True)

    def test_native_observations_refuse_unsafe_storage(self):
        for case in ('serial', 'equal-sized-swap', 'uuid', 'root-uuid', 'capacity', 'missing-device', 'extra-device', 'partition', 'holder', 'wrong-role-mount', 'bind-subdirectory', 'readonly', 'extra-persistent-mount', 'duplicate-mount', 'non-ext4', 'fstab-uuid', 'fstab-noauto', 'fstab-duplicate', 'symlink-target'):
            with self.subTest(case=case):
                with self.assertRaises(ValueError): self.run_case(case)


if __name__ == '__main__': unittest.main()
