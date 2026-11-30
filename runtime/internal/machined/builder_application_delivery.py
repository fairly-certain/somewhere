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
    binding, app = envelope['binding'], envelope['application']
    inputs, review = app['inputs'], app['review']
    require(open('/proc/sys/kernel/random/boot_id').read().strip() == binding['guest_boot_id'])
    require(re.fullmatch('[a-f0-9]{32}', binding['reservation_id']))
    require(re.fullmatch('[a-f0-9]{64}', review['verifier_sha256']))
    require(review['recipe_sha256'] == binding['recipe_sha256'])
    payload = base64.b64decode(inputs['payload'], validate=True)
    require(0 < len(payload) <= 1 << 20 and hashlib.sha256(payload).hexdigest() == inputs['sha256'])
    require(review['data']['sealing_sha256'] == inputs['sha256'])
    length = request['binary_size']
    require(type(length) is int and 0 < length <= 128 << 20)
    # The payload is bounded, public and immutable. Binary bytes never select paths.
    binary = sys.stdin.buffer.read(length + 1)
    require(len(binary) == length and hashlib.sha256(binary).hexdigest() == review['verifier_sha256'])
    parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    for part in ('var', 'lib'):
        child = directory(parent, part)
        os.close(parent)
        parent = child
    for part in ('forge-sealing', binding['reservation_id']):
        child = directory(parent, part, private=True)
        os.close(parent)
        parent = child
    lock = os.open('delivery.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
    info = os.fstat(lock)
    require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 0)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    data_binding = {key: binding[key] for key in ('reservation_id', 'machine_id', 'root_id', 'root_guid', 'guest_boot_id', 'guest_user')}
    data_binding.update(schema=1, sealing_sha256=inputs['sha256'], verifier_sha256=review['verifier_sha256'])
    encode = lambda value: json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    publish(parent, 'verifier', binary, 0o500)
    publish(parent, 'sealing-plan.json', payload, 0o400)
    publish(parent, 'data-binding.json', encode(data_binding), 0o400)
    publish(parent, 'preparation.json', encode(envelope), 0o400)
    os.fsync(parent)
    print(json.dumps({'reservation_id': binding['reservation_id'], 'verifier_sha256': review['verifier_sha256'], 'sealing_sha256': inputs['sha256']}))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError):
        print('application delivery refused', file=sys.stderr)
        sys.exit(1)
