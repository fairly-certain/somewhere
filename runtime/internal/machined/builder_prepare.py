# Fixed Linux bootstrap preparation recipe. Invoked only through bound guest
# control, as root. No caller-selected command or filesystem path is accepted.
import ctypes
import errno
import fcntl
import glob
import hashlib
import json
import os
import pwd
import re
import signal
import stat
import subprocess
import sys
import traceback

ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/root'}
GUARD = None
PHASE = 'preflight'
STORAGE = None


def require(condition):
    if not condition:
        raise ValueError('preparation refused')


def run(argv):
    return subprocess.check_output(argv, env=ENV, stderr=subprocess.DEVNULL, timeout=40, text=True).strip()


def directory(parent, name, private=False, create=False):
    if private or create:
        try:
            os.mkdir(name, 0o700 if private else 0o755, dir_fd=parent)
            os.fsync(parent)
        except FileExistsError:
            pass
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    info = os.fstat(fd)
    require(info.st_uid == 0 and not info.st_mode & 0o022)
    if private:
        require(stat.S_IMODE(info.st_mode) == 0o700)
    return fd


def retained(fd, name):
    try:
        file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(file)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o400 and info.st_size <= 16384)
        return json.loads(os.read(file, 16385))
    finally:
        os.close(file)


def publish(fd, name, value):
    data = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    temporary = '.pending-' + os.urandom(16).hex()
    file = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    try:
        with os.fdopen(file, 'wb') as output:
            output.write(data)
            output.flush()
            os.fchmod(output.fileno(), 0o400)
            os.fsync(output.fileno())
        libc = ctypes.CDLL(None, use_errno=True)
        rename = libc.renameat2
        rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
        rename.restype = ctypes.c_int
        if rename(fd, temporary.encode(), fd, name.encode(), 1):
            require(ctypes.get_errno() == errno.EEXIST and retained(fd, name) == value)
        os.fsync(fd)
    finally:
        try:
            os.unlink(temporary, dir_fd=fd)
        except FileNotFoundError:
            pass


def parent_path(path):
    # Directory descriptors prevent a symlink redirect during cleanup. The
    # stopped login processes cannot replace their parents after quiescence.
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for component in path.strip('/').split('/')[:-1]:
            next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def absent(path):
    try:
        parent = parent_path(path)
    except FileNotFoundError:
        return True
    try:
        try:
            os.stat(os.path.basename(path), dir_fd=parent, follow_symlinks=False)
            return False
        except FileNotFoundError:
            return True
    finally:
        os.close(parent)


def remove(path):
    try:
        parent = parent_path(path)
    except FileNotFoundError:
        return
    try:
        name = os.path.basename(path)
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            require(stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode))
            os.unlink(name, dir_fd=parent)
            os.fsync(parent)
        except FileNotFoundError:
            pass
    finally:
        os.close(parent)


def rewrite(path, data):
    parent = parent_path(path)
    try:
        file = os.open(os.path.basename(path), os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(file)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and info.st_dev == os.stat('/').st_dev)
            os.ftruncate(file, 0)
            with os.fdopen(file, 'wb', closefd=False) as output:
                output.write(data)
                output.flush()
                os.fsync(file)
        finally:
            os.close(file)
        os.fsync(parent)
    finally:
        os.close(parent)


def unit_exists(unit):
    return run(['/usr/bin/systemctl', 'show', unit, '--property=LoadState', '--value']) != 'not-found'


def has_loaded_guard(value):
    if not isinstance(value, dict) or value.get('type') != 'a(sbbsi)':
        return False
    entries = value.get('data')
    if not isinstance(entries, list) or len(entries) > 128:
        return False
    return any(isinstance(entry, list) and len(entry) == 5 and entry[0] == 'ConditionPathExists'
               and entry[1] is False and entry[2] is False and entry[3] == GUARD
               and type(entry[4]) is int for entry in entries)


def guarded(unit):
    # systemctl show prints this compound property as [unprintable]. Read its
    # typed D-Bus representation, preserving trigger and negation semantics.
    service = 'org.freedesktop.systemd1'
    # Query the canonical path directly: systemd loads it for this property
    # request. GetUnit fails after an inactive unit has been garbage collected.
    require(re.fullmatch('[A-Za-z0-9@_.-]+', unit))
    escaped = ''.join(c if c.isascii() and c.isalnum() else '_' + format(ord(c), '02x') for c in unit)
    path = '/org/freedesktop/systemd1/unit/' + escaped
    value = json.loads(run(['/usr/bin/busctl', '--system', '--json=short', 'get-property', service,
                           path, service + '.Unit', 'Conditions']))
    return has_loaded_guard(value)


def inhibit(unit):
    require(absent(GUARD))
    parent = os.open('/run', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    for name in ('systemd', 'system', unit + '.d'):
        child = directory(parent, name, create=True)
        os.close(parent)
        parent = child
    data = ('[Unit]\nConditionPathExists=' + GUARD + '\n').encode()
    name = '99-forge-seal.conf'
    try:
        try:
            fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o400, dir_fd=parent)
        except FileExistsError:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            try:
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o400)
                require(os.read(fd, 4096) == data)
            finally:
                os.close(fd)
        else:
            with os.fdopen(fd, 'wb') as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
        os.fsync(parent)
    finally:
        os.close(parent)
    run(['/usr/bin/systemctl', 'daemon-reload'])
    require(guarded(unit))


def stop_unit(unit, disable=True):
    load = run(['/usr/bin/systemctl', 'show', unit, '--property=LoadState', '--value'])
    if load != 'not-found':
        inhibit(unit)
        if disable and load != 'masked':
            run(['/usr/bin/systemctl', 'disable', unit])
        run(['/usr/bin/systemctl', 'stop', unit])


def inactive(unit):
    if unit_exists(unit):
        require(run(['/usr/bin/systemctl', 'show', unit, '--property=ActiveState', '--value']) in ('inactive', 'failed'))


def cluster_details():
    result = []
    text = run(['/usr/bin/pg_lsclusters', '--no-header'])
    for line in text.splitlines():
        fields = line.split()
        require(len(fields) >= 6 and re.fullmatch(r'[0-9]{1,2}', fields[0]) and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}', fields[1]))
        require(fields[2].isdecimal() and 1 <= int(fields[2]) <= 65535)
        result.append((fields[0], fields[1], int(fields[2]), fields[3]))
    require(len(result) <= 64)
    return result


def clusters():
    return [(major, name, status) for major, name, _, status in cluster_details()]


def mount_contract(quiesced=False):
    require(run(['/usr/bin/findmnt', '-n', '-o', 'FSTYPE,SOURCE', '/']).split() == ['ext4', '/dev/vda'])
    # The complete owner supplies current serials, not guest-selected paths or
    # historical initialization markers. Recheck after stopping all writers.
    if STORAGE is not None:
        complete_mount_contract(quiesced)
        return
    # Persistent or masked directories outside the runtime trees would make
    # credential inspection and complete-volume capture ambiguous.
    for line in open('/proc/self/mountinfo'):
        fields = line.split()
        mount = fields[4]
        runtime = mount == '/' or any(mount == p or mount.startswith(p + '/') for p in ('/proc', '/sys', '/dev', '/run'))
        container = not quiesced and mount.startswith('/var/lib/docker/') and fields[fields.index('-') + 1] in ('overlay', 'tmpfs')
        require(runtime or container)
    require(not os.path.ismount('/etc/machine-id'))
    require(run(['/usr/bin/findmnt', '-n', '-o', 'FSTYPE', '/run']) == 'tmpfs')


def complete_mount_contract(quiesced):
    devices, filesystems = STORAGE['devices'], STORAGE['filesystems'] or []
    layout = STORAGE['layout']
    require(1 <= len(devices) <= 3 and len(filesystems) == len(devices) - 1)
    require(len(layout['storage']['volumes']) == len(devices))
    names = {'vd' + chr(ord('a') + i) for i in range(len(devices))}
    require(names == {os.path.basename(p) for p in glob.glob('/sys/block/vd*')})
    expected = {}
    serials, uuids, numbers = set(), set(), set()
    for i, entry in enumerate(devices):
        name = 'vd' + chr(ord('a') + i)
        base = '/sys/block/' + name
        serial = open(base + '/serial').read().strip()
        require(re.fullmatch(r'[0-9]{1,20}', serial) and serial not in serials)
        serials.add(serial)
        require(entry == {'path': '/dev/' + name, 'bytes': int(open(base + '/size').read()) * 512, 'serial': serial})
        require(not glob.glob(base + '/holders/*') and not glob.glob(base + '/slaves/*'))
        require(not glob.glob(base + '/' + name + '*/partition'))
        info = os.stat(entry['path'])
        number = str(os.major(info.st_rdev)) + ':' + str(os.minor(info.st_rdev))
        require(stat.S_ISBLK(info.st_mode) and open(base + '/dev').read().strip() == number and number not in numbers)
        numbers.add(number)
        volume = layout['storage']['volumes'][i]
        require(volume['bytes'] == entry['bytes'])
        identity = dict(line.split('=', 1) for line in run(['/usr/sbin/blkid', '-p', '-o', 'export', entry['path']]).splitlines() if '=' in line)
        require(identity.get('TYPE') == 'ext4')
        uuid = identity.get('UUID', '').replace('-', '')
        require(re.fullmatch('[a-f0-9]{32}', uuid) and uuid != '0' * 32 and uuid not in uuids)
        uuids.add(uuid)
        target = '/'
        if i:
            fs = filesystems[i - 1]
            require(fs['volume_id'] == volume['id'] and fs['key'] == volume['key'] and fs['bytes'] == volume['bytes'])
            require(fs['target'] == FORGE_SEAL_STORAGE_PROFILE['roles'].get(fs['key']) and fs['uuid'] == uuid)
            target = fs['target']
            require(target not in expected)
            # Package installation may change database ownership. Resolve every
            # component without symlinks; do not require historical marker modes.
            parent = parent_path(target + '/.forge-sealing-check')
            os.close(parent)
        expected[target] = (number, entry['path'])
    found = set()
    for line in open('/proc/self/mountinfo'):
        fields = line.split()
        require(len(fields) >= 10 and '-' in fields)
        split = fields.index('-')
        mount, filesystem, source = fields[4], fields[split + 1], fields[split + 2]
        if mount in expected:
            number, path = expected[mount]
            # A direct kernel boot names the root mount's source /dev/root in
            # mountinfo, a name with no device node; the major:minor identifies
            # the device, and findmnt resolves the same pair to /dev/vda.
            source_matches = source == path or (mount == '/' and source == '/dev/root')
            require(mount not in found and fields[3] == '/' and filesystem == 'ext4' and fields[2] == number and source_matches and 'rw' in fields[5].split(','))
            found.add(mount)
            continue
        runtime = any(mount == p or mount.startswith(p + '/') for p in ('/proc', '/sys', '/dev', '/run'))
        # systemd mounts an autofs trigger at /proc/sys/fs/binfmt_misc before the
        # binfmt_misc filesystem itself; both are runtime fixtures.
        runtime = runtime and fields[2] not in numbers and filesystem in ('proc', 'sysfs', 'tmpfs', 'devtmpfs', 'devpts', 'cgroup2', 'securityfs', 'pstore', 'bpf', 'mqueue', 'hugetlbfs', 'tracefs', 'debugfs', 'fusectl', 'configfs', 'binfmt_misc', 'autofs')
        container = not quiesced and mount.startswith('/var/lib/docker/') and filesystem in ('overlay', 'tmpfs') and fields[2] not in numbers
        require(runtime or container)
    require(found == set(expected))
    require(not os.path.ismount('/etc/machine-id'))
    require(run(['/usr/bin/findmnt', '-n', '-o', 'FSTYPE', '/run']) == 'tmpfs')
    if quiesced:
        complete_storage_writers({os.stat(entry['path']).st_rdev for entry in devices[1:]})


def complete_storage_writers(data_devices):
    for process in os.scandir('/proc'):
        if not process.name.isdecimal():
            continue
        try:
            executable = os.path.basename(os.readlink(process.path + '/exe')).removesuffix(' (deleted)')
            require(executable not in FORGE_SEAL_STORAGE_PROFILE['writer_names'])
            for entry in os.scandir(process.path + '/fd'):
                try:
                    info = os.stat(entry.path)
                    if info.st_dev not in data_devices and not (stat.S_ISBLK(info.st_mode) and info.st_rdev in data_devices):
                        continue
                    values = dict(line.split(':', 1) for line in open(process.path + '/fdinfo/' + entry.name) if ':' in line)
                    require(int(values['flags'].strip(), 8) & os.O_ACCMODE == os.O_RDONLY)
                except FileNotFoundError:
                    pass
        except FileNotFoundError:
            pass


def login_processes(uid, kill=False):
    found = False
    for entry in os.scandir('/proc'):
        if not entry.name.isdecimal():
            continue
        try:
            fd = os.pidfd_open(int(entry.name))
        except ProcessLookupError:
            continue
        try:
            try:
                owner = os.stat(entry.path).st_uid
                executable = os.readlink(entry.path + '/exe')
            except FileNotFoundError:
                continue
            target = owner == uid or executable in ('/usr/sbin/sshd', '/usr/lib/openssh/sshd-session')
            if target:
                found = True
                if kill:
                    try:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        finally:
            os.close(fd)
    return found


def credentials(checks):
    for check in checks:
        run([check['name'], *check['args']])


def clean(binding, checks, units):
    credentials(checks)
    mount_contract(quiesced=True)
    for unit in units:
        inactive(unit)
        if unit_exists(unit):
            require(guarded(unit))
    require(absent(GUARD))
    require(not login_processes(1000))
    found = clusters()
    for major, name, _ in found:
        inactive('postgresql@' + major + '-' + name + '.service')
    require(all(status == 'down' or status == 'down,recovery' for _, _, status in found))
    require(os.stat('/etc/machine-id', follow_symlinks=False).st_size == 0)
    require(os.readlink('/var/lib/dbus/machine-id') == '/etc/machine-id')
    require(not glob.glob('/etc/ssh/ssh_host_*'))
    require(absent('/var/lib/systemd/random-seed'))
    require(absent('/home/' + binding['guest_user'] + '/.config/somewhere/machine.env'))
    require(open('/etc/hostname').read() == 'forge-unconfigured\n')
    return [{'major': major, 'name': name} for major, name, _ in found]


def build_lease(home):
    # Data workers inherit the ordinary user's lease. An interrupted parent
    # cannot make a surviving worker disappear from sealing's writer fence.
    parent = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in ('stack', '.forge-base-inputs'):
            try:
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            except FileNotFoundError:
                return None
            os.close(parent)
            parent = child
            info = os.fstat(parent)
            require(info.st_uid == 1000 and info.st_dev == os.stat('/').st_dev)
        lease = os.open('build.lock', os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        info = os.fstat(lease)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 1000 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 0)
        try:
            fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(lease)
            require(False)
        return lease
    finally:
        os.close(parent)


def stop_containers():
    if os.path.exists('/run/docker.sock'):
        info = os.stat('/run/docker.sock', follow_symlinks=False)
        require(stat.S_ISSOCK(info.st_mode) and info.st_uid == 0)
        try:
            ids = run(['/usr/bin/docker', '--host', 'unix:///run/docker.sock', 'ps', '--quiet', '--no-trunc']).splitlines()
        except subprocess.CalledProcessError:
            inactive('docker.service')
            for entry in os.scandir('/proc'):
                if entry.name.isdecimal():
                    try:
                        require(os.path.basename(os.readlink(entry.path + '/exe')) != 'dockerd')
                    except FileNotFoundError:
                        pass
            ids = []
        require(len(ids) <= 128 and all(re.fullmatch('[a-f0-9]{64}', value) for value in ids))
        if ids:
            run(['/usr/bin/docker', '--host', 'unix:///run/docker.sock', 'stop', '--time', '20', *ids])


def inventory():
    return [{'major': major, 'name': name, 'port': port} for major, name, port, _ in cluster_details()]


def data_proof(application, proof):
    review = application['review']
    require(proof['schema'] == 1 and proof['binding'] == application['binding'])
    for key in ('data_plan_sha256', 'data_result_sha256', 'routing_sha256', 'local_version'):
        require(proof[key] == review[key])
    require(isinstance(proof['checked_at'], str) and proof['checked_at'])


def stopped_application(checks, units, expected):
    require(inventory() == expected)
    credentials(checks)
    mount_contract(quiesced=True)
    require(not login_processes(1000))
    for unit in units:
        inactive(unit)
        if unit_exists(unit):
            require(guarded(unit))
    for major, name, status in clusters():
        require(status in ('down', 'down,recovery'))
        unit = 'postgresql@' + major + '-' + name + '.service'
        inactive(unit)
        if unit_exists(unit):
            require(guarded(unit))
    require(absent(GUARD))


def empty_directory_tree(fd, device, owner, depth=0):
    # Bookkeeping directories that hold nothing are not content: podman's
    # tmpfiles entry recreates /var/lib/containers/storage/tmp on every boot.
    # Any file, link, device or foreign-owned entry is content and refuses.
    require(depth <= 4)
    for entry in os.listdir(fd):
        child = os.open(entry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            info = os.fstat(child)
            require(info.st_uid == owner and info.st_dev == device and not info.st_mode & 0o022)
            empty_directory_tree(child, device, owner, depth + 1)
        finally:
            os.close(child)


def empty_container_store(parent, name, marker):
    # Inspect only. Never remove layers, container metadata, or ambiguous files.
    parent_info = os.fstat(parent)
    require(parent_info.st_uid == os.geteuid() and not parent_info.st_mode & 0o022)
    try:
        store = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    except FileNotFoundError:
        require(marker is None)
        return
    try:
        info = os.fstat(store)
        require(info.st_uid == os.geteuid() and not info.st_mode & 0o022)
        expected = set() if marker is None else {'.forge-builder-volume.json'}
        entries = set(os.listdir(store))
        require(expected <= entries)
        for entry in entries - expected - {'lost+found'}:
            # Only an empty directory tree may remain, never a file.
            child = os.open(entry, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=store)
            try:
                child_info = os.fstat(child)
                require(child_info.st_uid == os.geteuid() and child_info.st_dev == info.st_dev and not child_info.st_mode & 0o022)
                empty_directory_tree(child, info.st_dev, os.geteuid())
            finally:
                os.close(child)
        if 'lost+found' in entries:
            lost = os.open('lost+found', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=store)
            try:
                child = os.fstat(lost)
                require(child.st_uid == os.geteuid() and child.st_dev == info.st_dev
                        and not child.st_mode & 0o022 and not os.listdir(lost))
            finally:
                os.close(lost)
        if marker is not None:
            file = os.open('.forge-builder-volume.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=store)
            try:
                child = os.fstat(file)
                expected_bytes = json.dumps(marker, sort_keys=True).encode()
                require(stat.S_ISREG(child.st_mode) and child.st_uid == os.geteuid()
                        and child.st_nlink == 1 and child.st_dev == info.st_dev
                        and stat.S_IMODE(child.st_mode) == 0o400 and child.st_size == len(expected_bytes))
                require(os.read(file, len(expected_bytes) + 1) == expected_bytes)
            finally:
                os.close(file)
    finally:
        os.close(store)


def empty_home_container_stores(home, uid):
    # Configuration can select other roots or retain credentials and contexts.
    # Refuse it as well as default data. This is not an arbitrary-data scanner.
    parent = parent_path(home + '/.forge-container-check')
    try:
        info = os.fstat(parent)
        require(info.st_uid in (0, uid) and not info.st_mode & 0o022)
        stores = ('docker', 'containers', 'buildkit', 'containerd', 'nerdctl')
        paths = ['.docker'] + [prefix + '/' + name for prefix in ('.local/share', '.config') for name in stores]
        for path in paths:
            fd = os.dup(parent)
            try:
                for component in path.split('/'):
                    try:
                        child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    except FileNotFoundError:
                        break
                    os.close(fd)
                    fd = child
                    info = os.fstat(fd)
                    require(info.st_uid in (0, uid) and not info.st_mode & 0o022)
                else:
                    # User stores have no attached-volume marker exception;
                    # empty bookkeeping directories are not content.
                    empty_directory_tree(fd, os.fstat(fd).st_dev, os.fstat(fd).st_uid)
            finally:
                os.close(fd)
    finally:
        os.close(parent)


def reusable_containers(application):
    policy = application.get('container_policy', '')
    if policy == '':
        return  # Historical recipes have no reusable-container proof.
    require(policy in (FORGE_EMPTY_SYSTEM_CONTAINER_POLICY, FORGE_EMPTY_CONTAINER_POLICY) and STORAGE is not None)
    for name in ('docker', 'containerd', 'containers', 'buildkit'):
        target = '/var/lib/' + name
        marker = None
        for filesystem in STORAGE['filesystems']:
            if filesystem['target'] == target:
                require(filesystem['key'] == 'containers' and marker is None)
                marker = {'owner_id': STORAGE['binding']['builder_id'],
                          'storage_sha256': STORAGE['binding']['layout_sha256'], 'filesystem': filesystem}
        # Resolve the fixed parent. Missing, unattached stores remain absent.
        parent = parent_path(target)
        try:
            empty_container_store(parent, name, marker)
        finally:
            os.close(parent)
    if policy == FORGE_EMPTY_CONTAINER_POLICY:
        empty_home_container_stores('/root', 0)
        empty_home_container_stores('/home/' + application['binding']['guest_user'], 1000)


def prepare_application(state, binding, checks, units, application, data_lease):
    global PHASE
    require(application.get('container_policy', '') == binding.get('container_policy', ''))
    require(application['binding']['reservation_id'] == binding['reservation_id'])
    for key in ('machine_id', 'root_id', 'root_guid', 'guest_user', 'guest_boot_id'):
        require(application['binding'][key] == binding[key])
    initial = retained(state, 'application-clusters.json')
    if initial is None:
        initial = {'schema': 1, 'binding': binding, 'clusters': inventory()}
        publish(state, 'application-clusters.json', initial)
    require(initial['schema'] == 1 and initial['binding'] == binding and initial['clusters'] == inventory())
    expected = initial['clusters']
    target = [item for item in expected if item['port'] == application['review']['local_port']]
    require(len(target) == 1)
    stopped = retained(state, 'database-stopped.json')
    if stopped is None:
        PHASE = 'writers'
        # Application roles stop first. PostgreSQL remains available for the
        # final local read-only verification under this inherited lease.
        for unit in FORGE_APPLICATION_UNITS + FORGE_SSH_UNITS:
            stop_unit(unit)
        login_processes(1000, kill=True)
        PHASE = 'containers'
        stop_containers()
        for unit in FORGE_SEAL_LATE_UNITS:
            stop_unit(unit, disable=unit != 'systemd-random-seed.service')
        for unit in FORGE_DATABASE_UNITS:
            if unit_exists(unit):
                inhibit(unit)
        for major, name, _, _ in cluster_details():
            unit = 'postgresql@' + major + '-' + name + '.service'
            if unit_exists(unit):
                inhibit(unit)
        require(not login_processes(1000) and inventory() == expected)
        PHASE = 'database'
        selected = target[0]
        current = [item for item in cluster_details() if item[:3] == (selected['major'], selected['name'], selected['port'])]
        require(len(current) == 1)
        if not current[0][3].startswith('online'):
            require(current[0][3] in ('down', 'down,recovery'))
            run(['/usr/bin/pg_ctlcluster', '--skip-systemctl-redirect', selected['major'], selected['name'], 'start'])
        verifier_fd = application['verifier_fd']
        require(type(verifier_fd) is int and verifier_fd == 3)
        # The selected binary descriptor and workspace lock outlive the parent
        # in every surviving verifier/SQL worker. Never explicitly unlock either.
        result = subprocess.check_output(['/proc/self/fd/3', 'internal', 'prepare-sealing-data', binding['reservation_id'],
                                          '--lease-fd', str(data_lease)], env=ENV, stderr=subprocess.DEVNULL,
                                         pass_fds=(verifier_fd, data_lease), timeout=25 * 60)
        require(len(result) <= 16384)
        proof = json.loads(result)
        data_proof(application, proof)
        credentials(checks)
        require(inventory() == expected)
        for major, name, status in clusters():
            if status.startswith('online'):
                run(['/usr/bin/pg_ctlcluster', '--skip-systemctl-redirect', '--mode', 'fast', major, name, 'stop'])
            # Stop the clusters for the capture but leave them enabled: a
            # clone of the base boots its database from them (F118).
            stop_unit('postgresql@' + major + '-' + name + '.service', disable=False)
        for unit in FORGE_DATABASE_UNITS:
            stop_unit(unit, disable=False)
        stopped_application(checks, units, expected)
        # Identity cleanup may be interrupted. Keep a durable clean-stop proof
        # before the original machine ID becomes empty or partly cleared.
        stopped = {'schema': 1, 'binding': binding, 'data': proof, 'clusters': expected}
        publish(state, 'database-stopped.json', stopped)
    require(stopped['schema'] == 1 and stopped['binding'] == binding and stopped['clusters'] == expected)
    data_proof(application, stopped['data'])
    stopped_application(checks, units, expected)
    reusable_containers(application)
    stopped_sha = hashlib.sha256(json.dumps(stopped, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    previous = retained(state, 'receipt.json')
    if previous is not None:
        require(previous['schema'] == 2 and previous['binding'] == binding and previous['data'] == stopped['data']
                and previous['database_stopped_sha256'] == stopped_sha and previous['clusters'] == clean(binding, checks, units))
        print(json.dumps(previous, sort_keys=True))
        return
    PHASE = 'identity'
    clear_identity(binding)
    PHASE = 'verify'
    result = {'schema': 2, 'binding': binding, 'clusters': clean(binding, checks, units),
              'data': stopped['data'], 'database_stopped_sha256': stopped_sha}
    PHASE = 'receipt'
    os.sync()
    publish(state, 'receipt.json', result)
    print(json.dumps(result, sort_keys=True))


def clear_identity(binding):
    for name in glob.glob('/etc/ssh/ssh_host_*'):
        remove(name)
    for identity_file in ('intent.json', 'receipt.json', 'lock'):
        remove('/var/lib/forge-instance-identity/' + identity_file)
    remove('/var/lib/systemd/random-seed')
    remove('/home/' + binding['guest_user'] + '/.config/somewhere/machine.env')
    remove('/var/lib/systemd/linger/' + binding['guest_user'])
    rewrite('/etc/machine-id', b'')
    remove('/var/lib/dbus/machine-id')
    os.symlink('/etc/machine-id', '/var/lib/dbus/machine-id')
    parent = parent_path('/var/lib/dbus/machine-id')
    os.fsync(parent)
    os.close(parent)
    rewrite('/etc/hostname', b'forge-unconfigured\n')


def main():
    os.umask(0o077)
    global GUARD, PHASE, STORAGE
    binding, checks = json.loads(sys.argv[1]), json.loads(sys.argv[2])
    require(len(sys.argv) in (3, 4, 5))
    application = json.loads(sys.argv[3]) if len(sys.argv) >= 4 else None
    STORAGE = json.loads(sys.argv[4]) if len(sys.argv) == 5 else None
    if STORAGE is None:
        require(not binding.get('storage_layout_id') and not binding.get('storage_sha256'))
    else:
        require(binding['storage_layout_id'] == STORAGE['binding']['layout_id'] == STORAGE['layout']['id'])
        require(hashlib.sha256(json.dumps(STORAGE, separators=(',', ':'), ensure_ascii=False).encode()).hexdigest() == binding['storage_sha256'])
    GUARD = '/run/forge-sealing-allow-' + binding['reservation_id']
    require(os.geteuid() == 0 and os.getpid() != 1)
    require(open('/etc/somewhere/role').read().strip() == 'guest')
    require(open('/proc/sys/kernel/random/boot_id').read().strip() == binding['guest_boot_id'])
    for key in ('reservation_id', 'machine_id', 'root_id', 'attempt_id', 'invocation_id'):
        require(re.fullmatch('[a-f0-9]{32}', binding[key]))
    require(re.fullmatch('[a-f0-9]{64}', binding['recipe_sha256']))
    require(re.fullmatch('[a-z_][a-z0-9_-]{0,30}', binding['guest_user']) and binding['guest_user'] != 'root')
    account = pwd.getpwnam(binding['guest_user'])
    require(account.pw_uid == 1000 and account.pw_dir == '/home/' + binding['guest_user'])
    home = os.stat(account.pw_dir, follow_symlinks=False)
    require(stat.S_ISDIR(home.st_mode) and home.st_uid == 1000 and home.st_dev == os.stat('/').st_dev)
    require(set(os.listdir('/home')) == {binding['guest_user']})
    data_lease = build_lease(account.pw_dir)
    mount_contract()
    # Application preparation owns the exact public npm move. Its unchanged
    # credential checks run after that move, before database/identity cleanup.
    if application is None:
        require(absent(account.pw_dir + '/stack/.forge-base-inputs/data-intent.json'))
        require(absent(account.pw_dir + '/stack/.forge-base-inputs/data-result.json'))
        credentials(checks)
    else:
        require(data_lease is not None)
    parent = os.open('/var/lib', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    state = directory(parent, 'forge-sealing', private=True)
    os.close(parent)
    reservation = directory(state, binding['reservation_id'], private=True)
    os.close(state)
    state = reservation
    lock = os.open('lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=state)
    info = os.fstat(lock)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    intent = retained(state, 'intent.json')
    if intent is None:
        publish(state, 'intent.json', binding)
    else:
        require(intent == binding)
    units = list(FORGE_SEAL_EARLY_UNITS + FORGE_SEAL_LATE_UNITS)
    if application is not None:
        prepare_application(state, binding, checks, units, application, data_lease)
        return
    previous = retained(state, 'receipt.json')
    PHASE = 'verify'
    if previous is not None:
        require(previous['binding'] == binding and previous['clusters'] == clean(binding, checks, units) and previous['schema'] == 1)
        print(json.dumps(previous, sort_keys=True))
        return
    PHASE = 'writers'
    # Stop listeners first, including SSH sessions that outlive ssh.service.
    for unit in FORGE_SEAL_EARLY_UNITS:
        stop_unit(unit)
    login_processes(1000, kill=True)
    PHASE = 'database'
    # Stop every configured PostgreSQL cluster, including manually started ones.
    for major, name, status in clusters():
        if status.startswith('online'):
            run(['/usr/bin/pg_ctlcluster', '--skip-systemctl-redirect', '--mode', 'fast', major, name, 'stop'])
        stop_unit('postgresql@' + major + '-' + name + '.service', disable=False)
    PHASE = 'containers'
    stop_containers()
    for unit in FORGE_SEAL_LATE_UNITS:
        stop_unit(unit, disable=unit != 'systemd-random-seed.service')
    PHASE = 'identity'
    # Verify all declared writers before clearing clone-specific files.
    require(all(status.startswith('down') for _, _, status in clusters()))
    for unit in units:
        inactive(unit)
    mount_contract(quiesced=True)
    clear_identity(binding)
    PHASE = 'verify'
    proof = {'schema': 1, 'binding': binding, 'clusters': clean(binding, checks, units)}
    PHASE = 'receipt'
    os.sync()
    publish(state, 'receipt.json', proof)
    print(json.dumps(proof, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        # The phase is the fixed vocabulary the runtime retains; the line of
        # the refusing check follows it so a refusal can be read without a
        # guest shell. Nothing else leaves the guest.
        frames = [f for f in traceback.extract_tb(error.__traceback__) if f.name not in ('require', 'run')]
        line = frames[-1].lineno if frames else 0
        # The exception's class, errno and this process's open descriptor
        # count are fixed-vocabulary facts, not guest data.
        try:
            descriptors = len(os.listdir('/proc/self/fd'))
        except OSError:
            descriptors = -1
        detail = type(error).__name__ + ' errno ' + str(getattr(error, 'errno', None)) + ' fds ' + str(descriptors)
        print('builder guest preparation refused: ' + PHASE + ' at line ' + str(line) + ' (' + detail + ')', file=sys.stderr)
        sys.exit(1)
