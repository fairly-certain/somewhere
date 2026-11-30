"""Install only the manager-selected companion in its fixed guest namespace."""
import base64
import fcntl
import hashlib
import json
import os
import pwd
import re
import stat
import sys


def require(condition):
    if not condition:
        raise ValueError('public companion installation refused')


def owned_file(parent, name, mode):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    info = os.fstat(fd)
    if not (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) in ((mode,) if isinstance(mode, int) else mode)
            and info.st_uid == os.geteuid() and info.st_nlink == 1
            and info.st_dev == os.fstat(parent).st_dev):
        os.close(fd)
        raise ValueError('public companion installation refused')
    return fd


def metadata_scratch(name, data):
    return '.' + name + '.' + hashlib.sha256(data).hexdigest() + '.pending'


def publish_bytes(parent, name, data, mode):
    temporary = metadata_scratch(name, data)
    try:
        old = owned_file(parent, temporary, (0o600, mode))
    except FileNotFoundError:
        pass
    else:
        try:
            info = os.fstat(old)
            require(info.st_size <= len(data) and os.read(old, len(data) + 1) == data[:info.st_size])
            require(stat.S_IMODE(info.st_mode) == 0o600 or info.st_size == len(data))
        finally:
            os.close(old)
        os.unlink(temporary, dir_fd=parent)
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
    try:
        with os.fdopen(os.dup(fd), 'wb') as stream:
            stream.write(data)
            stream.flush()
        os.fchmod(fd, mode)
        os.fsync(fd)
        os.rename(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        os.close(fd)


def install(parent, envelope, size, incoming):
    require(0 < size <= 128 << 20)
    digest = envelope['review']['companion_sha256']
    require(re.fullmatch('[a-f0-9]{64}', digest))
    encoded = json.dumps(envelope, sort_keys=True, separators=(',', ':')).encode()
    allowed = {'intent.json', 'envelope.json', 'forge', 'forge.pending', 'lock'}
    allowed.update(metadata_scratch(name, encoded) for name in ('intent.json', 'envelope.json'))
    require(set(os.listdir(parent)) <= allowed)
    try:
        fd = owned_file(parent, 'intent.json', 0o400)
    except FileNotFoundError:
        require(set(os.listdir(parent)) <= {'lock', metadata_scratch('intent.json', encoded)})
        publish_bytes(parent, 'intent.json', encoded, 0o400)
    else:
        try:
            require(os.read(fd, len(encoded) + 1) == encoded)
            require(metadata_scratch('intent.json', encoded) not in os.listdir(parent))
        finally:
            os.close(fd)
    try:
        old = owned_file(parent, 'forge', 0o555)
    except FileNotFoundError:
        old = None
    try:
        # Only this root-private intent's positively identified partial file can
        # be removed. Foreign modes, links, names and existing binaries refuse.
        try:
            pending = owned_file(parent, 'forge.pending', (0o600, 0o555))
        except FileNotFoundError:
            pass
        else:
            try:
                require(old is None and os.fstat(pending).st_size <= size)
            finally:
                os.close(pending)
            os.unlink('forge.pending', dir_fd=parent)
        destination = None
        if old is None:
            destination = os.open('forge.pending', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            current, total = hashlib.sha256(), 0
            while True:
                data = incoming.read(min(1 << 20, size + 1 - total))
                if not data:
                    break
                total += len(data)
                require(total <= size)
                current.update(data)
                if destination is not None:
                    view = memoryview(data)
                    while view:
                        view = view[os.write(destination, view):]
            require(total == size and current.hexdigest() == digest)
            if destination is not None:
                os.fchmod(destination, 0o555)
                os.fsync(destination)
                os.rename('forge.pending', 'forge', src_dir_fd=parent, dst_dir_fd=parent)
                os.fsync(parent)
            else:
                retained, total = hashlib.sha256(), 0
                while True:
                    data = os.read(old, 1 << 20)
                    if not data:
                        break
                    retained.update(data)
                    total += len(data)
                require(total == size and retained.hexdigest() == digest)
        finally:
            if destination is not None:
                os.close(destination)
        try:
            final = owned_file(parent, 'envelope.json', 0o400)
        except FileNotFoundError:
            publish_bytes(parent, 'envelope.json', encoded, 0o400)
        else:
            try:
                require(os.read(final, len(encoded) + 1) == encoded)
                require(metadata_scratch('envelope.json', encoded) not in os.listdir(parent))
            finally:
                os.close(final)
    finally:
        if old is not None:
            os.close(old)


def main():
    require(os.geteuid() == 0 and open('/etc/somewhere/role').read().strip() == 'guest')
    require('sw.builder_profile=' + FORGE_REUSABLE_PROFILE in open('/proc/cmdline').read().split())
    header = sys.stdin.buffer.readline((16 << 20) + 1)
    require(len(header) <= 16 << 20 and header.endswith(b'\n'))
    request = json.loads(header)
    envelope = request['envelope']
    require(envelope['schema'] == 1 and re.fullmatch('[a-f0-9]{32}', envelope['build_id']))
    review = envelope['review']
    target = review['target']
    account = pwd.getpwuid(1000)
    require(target['guest_user'] == account.pw_name and account.pw_dir == '/home/' + account.pw_name)
    require(open('/etc/machine-id').read().strip() == target['guest_machine_id'])
    require(open('/proc/sys/kernel/osrelease').read().strip() == target['kernel_release'])
    require(open('/proc/sys/kernel/random/boot_id').read().strip() == request['guest_boot_id'])
    require(envelope['inputs']['sha256'] == review['inputs_sha256'])
    require(hashlib.sha256(base64.b64decode(envelope['inputs']['payload'], validate=True)).hexdigest() == review['inputs_sha256'])
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        device = os.fstat(fd).st_dev
        for i, name in enumerate(('var', 'lib', 'forge-base-build', envelope['build_id'])):
            if i >= 2:
                try:
                    os.mkdir(name, 0o700, dir_fd=fd)
                    os.fsync(fd)
                except FileExistsError:
                    pass
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            require(info.st_uid == 0 and info.st_dev == device and not info.st_mode & 0o022)
            if i >= 2:
                require(stat.S_IMODE(info.st_mode) == 0o700)
        lock = os.open('lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=fd)
        try:
            info = os.fstat(lock)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                    and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 0 and info.st_dev == device)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            install(fd, envelope, request['binary_bytes'], sys.stdin.buffer)
            print(json.dumps({'build_id': envelope['build_id'], 'inputs_sha256': review['inputs_sha256'],
                              'companion_sha256': review['companion_sha256'], 'guest_boot_id': request['guest_boot_id']}))
        finally:
            os.close(lock)
    finally:
        os.close(fd)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError):
        print('public companion installation refused', file=sys.stderr)
        sys.exit(1)
