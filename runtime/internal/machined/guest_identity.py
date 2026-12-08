# Forge private instance identity policy 1
import ctypes
import fcntl
import hashlib
import json
import os
import re
import socket
import stat
import subprocess
import sys

STATE = '/var/lib/forge-instance-identity'
SCRIPT = '/usr/local/libexec/forge-instance-identity.py'
UNIT = 'forge-instance-identity.service'
# Present while this boot was planned from gate text that install_gate then
# replaced. /run is empty at each boot, so a retried activation still knows.
REPLANNED = '/run/forge-instance-identity-replanned'
HEADER = '# Forge private instance identity policy 1\n'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/root'}
UNITS = list(FORGE_IDENTITY_UNITS)
PHASE = 'preflight'


def require(value):
    if not value:
        raise ValueError('identity inspection required')


def run(argv):
    return subprocess.check_output(argv, env=ENV, stderr=subprocess.DEVNULL, timeout=30, text=True).strip()


def show_units(units, props):
    if not units:
        return {}
    raw = run(['/usr/bin/systemctl', 'show', '--property=' + props, '--'] + list(units))
    blocks = [block for block in raw.split('\n\n') if block.strip()]
    require(len(blocks) == len(units))
    result = {}
    for unit, block in zip(units, blocks):
        result[unit] = dict(line.split('=', 1) for line in block.splitlines() if '=' in line)
    return result


def parent(path, create=False):
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for name in path.strip('/').split('/')[:-1]:
            if create:
                try:
                    os.mkdir(name, 0o700 if name == 'forge-instance-identity' else 0o755, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            info = os.fstat(child)
            require(info.st_uid == 0 and not info.st_mode & 0o022)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def read(path, mode, missing=False):
    try:
        directory = parent(path)
    except FileNotFoundError:
        require(missing)
        return None
    try:
        try:
            file = os.open(os.path.basename(path), os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        except FileNotFoundError:
            require(missing)
            return None
        try:
            info = os.fstat(file)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) in ((mode,) if isinstance(mode, int) else mode) and info.st_size <= 32768)
            return os.read(file, 32769)
        finally:
            os.close(file)
    finally:
        os.close(directory)


# Returns whether an existing file with other content was replaced.
def write(path, data, mode, replace=False):
    previous = read(path, mode, missing=True)
    if previous == data:
        return False
    if previous is not None:
        require(replace and previous.startswith(HEADER.encode()))
    directory = parent(path, create=True)
    temporary = '.identity-' + os.urandom(16).hex()
    try:
        file = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        with os.fdopen(file, 'wb') as output:
            output.write(data)
            output.flush()
            os.fchmod(output.fileno(), mode)
            os.fsync(output.fileno())
        if replace:
            os.rename(temporary, os.path.basename(path), src_dir_fd=directory, dst_dir_fd=directory)
        else:
            libc = ctypes.CDLL(None, use_errno=True)
            rename = libc.renameat2
            rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            rename.restype = ctypes.c_int
            require(rename(directory, temporary.encode(), directory, os.path.basename(path).encode(), 1) == 0)
        os.fsync(directory)
        return previous is not None
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass
        os.close(directory)


def kernel_binding(text):
    result = {}
    for token in text.split():
        if token.startswith('sw.'):
            key, separator, value = token.partition('=')
            require(separator and key not in result)
            result[key] = value
    require(set(result) == {'sw.identity', 'sw.machine', 'sw.root', 'sw.guid', 'sw.name'})
    require(result['sw.identity'] == '1' and re.fullmatch('[a-f0-9]{32}', result['sw.machine']) and re.fullmatch('[a-f0-9]{32}', result['sw.root']))
    require(re.fullmatch('[1-9][0-9]{0,19}', result['sw.guid']) and int(result['sw.guid']) < 1 << 64)
    require(re.fullmatch('[a-z0-9][a-z0-9-]{0,62}', result['sw.name']))
    return {'machine_id': result['sw.machine'], 'root_id': result['sw.root'], 'root_guid': result['sw.guid'], 'name': result['sw.name']}


def keys():
    result = {}
    for kind, algorithm in [('rsa', 'ssh-rsa'), ('ecdsa', 'ecdsa-sha2-nistp256'), ('ed25519', 'ssh-ed25519')]:
        path = '/etc/ssh/ssh_host_' + kind + '_key'
        require(read(path, 0o600) is not None)
        public = read(path + '.pub', 0o644).decode().split()
        derived = run(['/usr/bin/ssh-keygen', '-y', '-f', path]).split()
        require(len(public) >= 2 and public[:2] == derived[:2] and public[0] == algorithm)
        result[kind] = hashlib.sha256((' '.join(public[:2])).encode()).hexdigest()
    return result


def current_identity(binding):
    machine_id = read('/etc/machine-id', (0o444, 0o644)).decode().strip()
    require(re.fullmatch('[a-f0-9]{32}', machine_id) and machine_id != '0' * 32)
    require(read('/etc/hostname', 0o644).decode() == binding['name'] + '\n' and socket.gethostname() == binding['name'])
    return {'binding': binding, 'guest_machine_id': machine_id, 'public_keys': keys()}


def check():
    require(os.geteuid() == 0 and os.getpid() != 1)
    require(open('/etc/somewhere/role').read().strip() == 'guest')
    binding = kernel_binding(open('/proc/cmdline').read())
    intent = json.loads(read(STATE + '/intent.json', 0o400))
    receipt = json.loads(read(STATE + '/receipt.json', 0o400))
    require(intent == binding and receipt == current_identity(binding))
    return receipt


def guarded_units():
    units = list(UNITS)
    for line in run(['/usr/bin/pg_lsclusters', '--no-header']).splitlines():
        fields = line.split()
        require(len(fields) >= 6 and re.fullmatch('[0-9]{1,2}', fields[0]) and re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}', fields[1]))
        require(fields[3].startswith('down'))
        units.append('postgresql@' + fields[0] + '-' + fields[1] + '.service')
    require(len(units) <= 80)
    return units


def install_gate(program, units):
    write(SCRIPT, program.encode(), 0o400, replace=True)
    # Guarded sockets start before sockets.target, so this check cannot take
    # the default After=basic.target. sysinit.target keeps mounts, machine-id
    # and the random seed ready, as the default dependencies did.
    service = HEADER + '[Unit]\nDescription=Check Forge instance identity before guest services\nDefaultDependencies=no\nAfter=local-fs.target sysinit.target\nBefore=sockets.target shutdown.target\nConflicts=shutdown.target\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/bin/python3 -I ' + SCRIPT + ' --check\n'
    replaced = write('/etc/systemd/system/' + UNIT, service.encode(), 0o644, replace=True)
    for unit in units:
        content = HEADER + '[Unit]\nRequires=' + UNIT + '\nAfter=' + UNIT + '\n'
        # App units can use an unprivileged User. Only this fixed precheck
        # runs as root; ! preserves the unit's other restrictions.
        if unit == 'ssh.service':
            content += '[Service]\nExecStartPre=\nExecStartPre=!/usr/bin/python3 -I ' + SCRIPT + ' --check\nExecStartPre=/usr/sbin/sshd -t\n'
        elif unit.endswith('.service'):
            content += '[Service]\nExecStartPre=!/usr/bin/python3 -I ' + SCRIPT + ' --check\n'
        replaced = write('/etc/systemd/system/' + unit + '.d/30-forge-identity.conf', content.encode(), 0o644, replace=True) or replaced
    run(['/usr/bin/systemctl', 'daemon-reload'])
    states = show_units(units, 'LoadState,Requires,After')
    for unit in units:
        info = states[unit]
        if info.get('LoadState') == 'not-found':
            continue
        require(UNIT in info.get('Requires', '').split())
        require(UNIT in info.get('After', '').split())
    if replaced:
        write(REPLANNED, b'', 0o600)


def start_check(units):
    run(['/usr/bin/systemctl', 'start', UNIT])
    require(run(['/usr/bin/systemctl', 'show', UNIT, '--property=ActiveState', '--value']) == 'active')
    if read(REPLANNED, 0o600, missing=True) is None:
        return
    # systemd planned this boot from the replaced text, before the reload. An
    # older unit could form an ordering cycle, which systemd breaks by deleting
    # a start job the default target does not require: sockets.target, a
    # guarded socket or this check, with every job that requires it. Queue
    # those starts again. This check is active, so no job waits on it, and
    # --no-block only queues. Enabled but inactive guarded units are the ones
    # whose jobs were lost; a failed, disabled or badly loaded unit is left as
    # it is. The repair is best effort: activation passed before it, and its
    # failure leaves the boot as systemd planned it, so it is never fatal.
    starts = ['sockets.target']
    try:
        states = show_units(units, 'LoadState,UnitFileState,ActiveState')
        for unit in units:
            state = states[unit]
            if state.get('LoadState') == 'loaded' and state.get('UnitFileState') in ('enabled', 'enabled-runtime') and state.get('ActiveState') == 'inactive':
                starts.append(unit)
        run(['/usr/bin/systemctl', 'start', '--no-block'] + starts)
    except (OSError, subprocess.SubprocessError):
        pass


def activate():
    global PHASE
    requested, program = json.loads(sys.argv[1]), sys.argv[2]
    require(hashlib.sha256(program.encode()).hexdigest() == requested['recipe_sha256'])
    require(os.geteuid() == 0 and os.getpid() != 1 and open('/etc/somewhere/role').read().strip() == 'guest')
    require(open('/proc/sys/kernel/random/boot_id').read().strip() == requested['guest_boot_id'])
    binding = kernel_binding(open('/proc/cmdline').read())
    require(all(requested[key] == value for key, value in binding.items()))
    intent = read(STATE + '/intent.json', 0o400, missing=True)
    receipt = read(STATE + '/receipt.json', 0o400, missing=True)
    if intent is not None:
        require(json.loads(intent) == binding)
    if receipt is None:
        units = guarded_units()
        states = show_units(units, 'ActiveState')
        for unit in units:
            require(states[unit].get('ActiveState') in ('inactive', 'failed'))
        if intent is None:
            for kind in ('rsa', 'ecdsa', 'ed25519'):
                require(read('/etc/ssh/ssh_host_' + kind + '_key', 0o600, missing=True) is None)
    else:
        require(json.loads(receipt) == current_identity(binding))
        units = list(UNITS)
    directory = parent(STATE + '/lock', create=True)
    require(stat.S_IMODE(os.fstat(directory).st_mode) == 0o700)
    lock = os.open('lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    os.close(directory)
    info = os.fstat(lock)
    require(info.st_uid == 0 and info.st_nlink == 1 and stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    PHASE = 'gate'
    install_gate(program, units)
    write(STATE + '/intent.json', json.dumps(binding, sort_keys=True).encode(), 0o400)
    if receipt is None:
        PHASE = 'keys'
        run(['/usr/bin/hostnamectl', 'set-hostname', binding['name']])
        run(['/usr/bin/ssh-keygen', '-A'])
        identity = current_identity(binding)
        # Sync generated identities before publishing the immutable receipt.
        for path in ['/etc/machine-id', '/etc/hostname'] + ['/etc/ssh/ssh_host_' + kind + suffix for kind in ('rsa', 'ecdsa', 'ed25519') for suffix in ('_key', '_key.pub')]:
            file = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            os.fsync(file)
            os.close(file)
        for path in ('/etc', '/etc/ssh'):
            file = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            os.fsync(file)
            os.close(file)
        write(STATE + '/receipt.json', json.dumps(identity, sort_keys=True).encode(), 0o400)
    PHASE = 'verify'
    identity = check()
    start_check(units)
    print(json.dumps({'binding': requested, 'identity': identity}, sort_keys=True))


if __name__ == '__main__':
    try:
        if len(sys.argv) == 2 and sys.argv[1] == '--check':
            check()
        else:
            activate()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('guest identity activation refused: ' + PHASE, file=sys.stderr)
        sys.exit(1)
