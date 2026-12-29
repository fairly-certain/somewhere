# Fixed root receiver for one runtime-selected application preparation bundle.
import base64
import ctypes
import fcntl
import hashlib
import json
import os
import re
import stat
import sys


def require(value):
    if not value:
        raise ValueError('application delivery refused')


def directory(parent, name, private=False):
    if private:
        try:
            os.mkdir(name, 0o700, dir_fd=parent)
            os.fsync(parent)
        except FileExistsError:
            pass
    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    info = os.fstat(child)
    require(info.st_uid == 0 and not info.st_mode & 0o022 and info.st_dev == os.stat('/').st_dev)
    if private:
        require(stat.S_IMODE(info.st_mode) == 0o700)
    return child


def existing(parent, name, mode):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except FileNotFoundError:
        return None
    info = os.fstat(fd)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == mode and info.st_dev == os.stat('/').st_dev)
    return fd


def publish(parent, name, data, mode):
    fd = existing(parent, name, mode)
    if fd is not None:
        with os.fdopen(fd, 'rb') as source:
            require(source.read(len(data) + 1) == data)
            os.fsync(source.fileno())
        os.fsync(parent)
        return
    pending = '.delivery-' + name
    try:
        old = os.open(pending, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    except FileNotFoundError:
        pass
    else:
        info = os.fstat(old)
        os.close(old)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) in (0o600, mode))
        os.unlink(pending, dir_fd=parent)
        os.fsync(parent)
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    with os.fdopen(fd, 'wb') as output:
        output.write(data)
        output.flush()
        os.fchmod(output.fileno(), mode)
        os.fsync(output.fileno())
    libc = ctypes.CDLL(None, use_errno=True)
    rename = libc.renameat2
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    require(rename(parent, pending.encode(), parent, name.encode(), 1) == 0)
    os.fsync(parent)


def main():
    os.umask(0o077)
    require(os.geteuid() == 0 and open('/etc/somewhere/role').read().strip() == 'guest')
    header = sys.stdin.buffer.readline((2 << 20) + 1)
    require(len(header) <= 2 << 20 and header.endswith(b'\n'))
    request = json.loads(header)
    envelope = request['envelope']
    binding, inputs, recipe = envelope['binding'], envelope['inputs'], envelope['recipe']
    current = binding['current']
    require(open('/proc/sys/kernel/random/boot_id').read().strip() == current['guest_boot_id'])
    require(re.fullmatch('[a-f0-9]{32}', binding['step_id']))
    require(re.fullmatch('[a-f0-9]{64}', recipe['verifier_sha256']))
    require(recipe['recipe_sha256'] == binding['recipe_sha256'])
    require(recipe['verifier_sha256'] == current['verifier_sha256'])
    payload = base64.b64decode(inputs['payload'], validate=True)
    require(0 < len(payload) <= 1 << 20 and hashlib.sha256(payload).hexdigest() == inputs['sha256'])
    require(recipe['data']['sealing_sha256'] == inputs['sha256'] == current['sealing_sha256'])
    tokens = {}
    for token in open('/proc/cmdline').read().split():
        if token.startswith('sw.'):
            key, separator, value = token.partition('=')
            require(separator and key not in tokens)
            tokens[key] = value
    require(tokens == {'sw.identity': '1', 'sw.machine': current['machine_id'],
                       'sw.root': current['root_id'], 'sw.guid': current['root_guid'], 'sw.name': binding['name']})
    probe = request.get('probe')
    probe_digest = ''
    if probe is not None:
        # A complete-layout probe also names its volume policy; a legacy root probe does not.
        require(set(probe) - {'volume_policy'} == {'challenge', 'phase', 'write_step_id'})
        require(probe.get('volume_policy', 'complete-volumes-v1') == 'complete-volumes-v1')
        challenge = probe['challenge']
        require(set(challenge) == {'schema', 'plan_id', 'generation_id', 'sealing_sha256', 'clones'})
        require(challenge['schema'] == 1 and challenge['plan_id'] == binding['plan_id']
                and challenge['generation_id'] == binding['generation_id']
                and challenge['sealing_sha256'] == inputs['sha256'])
        clones = challenge['clones']
        # One clone is a local gate plan; two are a complete campaign's independent pair.
        require(len(clones) in (1, 2))
        for clone in clones:
            require(set(clone) == {'machine_id', 'root_id', 'root_guid', 'nonce'})
            require(all(re.fullmatch('[a-f0-9]{32}', clone[k]) for k in ('machine_id', 'root_id', 'nonce')))
            require(re.fullmatch('[1-9][0-9]{0,19}', clone['root_guid']) and int(clone['root_guid']) < 1 << 64)
        require(len(clones) == 1 or all(clones[0][k] != clones[1][k] for k in ('machine_id', 'root_id', 'root_guid', 'nonce')))
        own = [clone for clone in clones if clone['machine_id'] == current['machine_id']]
        require(len(own) == 1 and own[0]['root_id'] == current['root_id'] and own[0]['root_guid'] == current['root_guid'])
        require(probe['phase'] in ('write', 'persist') and re.fullmatch('[a-f0-9]{32}', probe['write_step_id']))
        require((probe['phase'] == 'write') == (probe['write_step_id'] == binding['step_id']))
        probe_digest = hashlib.sha256(json.dumps(probe, separators=(',', ':')).encode()).hexdigest()
        require(request['probe_sha256'] == probe_digest)
    length = request['binary_size']
    require(type(length) is int and 0 < length <= 128 << 20)
    binary = sys.stdin.buffer.read(length + 1)
    require(len(binary) == length and hashlib.sha256(binary).hexdigest() == recipe['verifier_sha256'])
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    for part in ('var', 'lib'):
        child = directory(parent, part)
        os.close(parent)
        parent = child
    for part in ('forge-verification', binding['step_id']):
        child = directory(parent, part, private=True)
        os.close(parent)
        parent = child
    lock = os.open('delivery.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
    info = os.fstat(lock)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 0)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    encoded = json.dumps(envelope, sort_keys=True, separators=(',', ':')).encode()
    publish(parent, 'verifier', binary, 0o500)
    publish(parent, 'inspection.json', encoded, 0o400)
    if probe is not None:
        publish(parent, 'probe.json', json.dumps(probe, separators=(',', ':')).encode(), 0o400)
    os.fsync(parent)
    acknowledgement = {'step_id': binding['step_id'], 'verifier_sha256': recipe['verifier_sha256'], 'sealing_sha256': inputs['sha256']}
    if probe is not None:
        acknowledgement['probe_sha256'] = probe_digest
    print(json.dumps(acknowledgement))

if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError):
        print('clone inspection delivery refused', file=sys.stderr)
        sys.exit(1)
