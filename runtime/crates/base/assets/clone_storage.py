# Observational check for the runtime-bound complete application clone storage.
# The selected verifier validates this contract before invoking this fixed code.
import glob
import json
import os
import stat
import subprocess
import sys
import traceback


def require(value, detail=''):
    # detail names the mount the check refused: its path and filesystem type,
    # never its contents, so the refusal says what to look at.
    if not value:
        raise ValueError(detail or 'complete clone storage refused')


def run(argv):
    return subprocess.check_output(argv, text=True, timeout=30).strip()


def check(storage):
    volumes = storage['volumes']
    require(1 <= len(volumes) <= 3)
    names = {'vd' + chr(ord('a') + i) for i in range(len(volumes))}
    require(names == {os.path.basename(p) for p in glob.glob('/sys/block/vd*')})
    expected, numbers, serials, uuids = {}, set(), set(), set()
    for i, volume in enumerate(volumes):
        name = 'vd' + chr(ord('a') + i)
        base = '/sys/block/' + name
        require(volume['path'] == '/dev/' + name)
        serial = open(base + '/serial').read().strip()
        require(serial == volume['serial'] and serial not in serials)
        serials.add(serial)
        require(int(open(base + '/size').read()) * 512 == volume['bytes'])
        require(not glob.glob(base + '/holders/*') and not glob.glob(base + '/slaves/*'))
        require(not glob.glob(base + '/' + name + '*/partition'))
        info = os.stat(volume['path'])
        number = str(os.major(info.st_rdev)) + ':' + str(os.minor(info.st_rdev))
        require(stat.S_ISBLK(info.st_mode) and open(base + '/dev').read().strip() == number and number not in numbers)
        numbers.add(number)
        identity = dict(line.split('=', 1) for line in run(['/usr/sbin/blkid', '-p', '-o', 'export', volume['path']]).splitlines() if '=' in line)
        require(identity.get('TYPE') == 'ext4' and identity.get('UUID', '').replace('-', '') == volume['uuid'] and volume['uuid'] not in uuids)
        uuids.add(volume['uuid'])
        target = volume['target']
        require(target not in expected)
        current = '/'
        for part in target.strip('/').split('/') if target != '/' else []:
            current = os.path.join(current, part)
            info = os.lstat(current)
            require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode))
        expected[target] = (number, volume['path'])
    found = set()
    for line in open('/proc/self/mountinfo'):
        fields = line.split()
        require(len(fields) >= 10 and '-' in fields)
        split = fields.index('-')
        mount, filesystem, source = fields[4], fields[split + 1], fields[split + 2]
        if mount in expected:
            number, path = expected[mount]
            # A direct kernel boot names the root mount's source /dev/root; the
            # major:minor identifies the device, as findmnt resolves it.
            source_matches = source == path or (mount == '/' and source == '/dev/root')
            require(mount not in found and fields[3] == '/' and filesystem == 'ext4' and fields[2] == number and source_matches and 'rw' in fields[5].split(','))
            found.add(mount)
            continue
        runtime = any(mount == p or mount.startswith(p + '/') for p in ('/proc', '/sys', '/dev', '/run'))
        runtime = runtime and fields[2] not in numbers and filesystem in ('proc', 'sysfs', 'tmpfs', 'devtmpfs', 'devpts', 'cgroup2', 'securityfs', 'pstore', 'bpf', 'mqueue', 'hugetlbfs', 'tracefs', 'debugfs', 'fusectl', 'configfs', 'binfmt_misc', 'autofs')
        container = mount.startswith('/var/lib/docker/') and filesystem in ('overlay', 'tmpfs') and fields[2] not in numbers
        require(runtime or container, 'unexpected mount ' + mount + ' of type ' + filesystem)
    require(found == set(expected))
    require(not os.path.ismount('/etc/machine-id'))
    require(run(['/usr/bin/findmnt', '-n', '-o', 'FSTYPE', '/run']) == 'tmpfs')
    entries = [line.split() for line in open('/etc/fstab') if line.strip() and not line.lstrip().startswith('#')]
    for volume in volumes[1:]:
        rows = [row for row in entries if len(row) >= 4 and row[1] == volume['target']]
        uuid = volume['uuid']
        expected_uuid = uuid[:8] + '-' + uuid[8:12] + '-' + uuid[12:16] + '-' + uuid[16:20] + '-' + uuid[20:]
        require(len(rows) == 1 and rows[0][0] == 'UUID=' + expected_uuid and rows[0][2] == 'ext4' and 'ro' not in rows[0][3].split(',') and 'noauto' not in rows[0][3].split(','))


if __name__ == '__main__':
    try:
        check(json.loads(sys.argv[1]))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        # Only the refusing check's line and the exception's class leave the clone.
        frames = [f for f in traceback.extract_tb(error.__traceback__) if f.name not in ('require', 'run')]
        line = frames[-1].lineno if frames else 0
        detail = str(error) if isinstance(error, ValueError) and str(error).startswith('unexpected mount ') else ''
        print('clone storage refused at clone_storage.py line ' + str(line) + ' (' + type(error).__name__ + ')' + (': ' + detail if detail else ''), file=sys.stderr)
        sys.exit(1)
