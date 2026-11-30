import ctypes
import hashlib
import json
import os
import pwd
import shlex
import stat
import sys


def require(value):
    if not value:
        raise ValueError('instance configuration refused')


def fields(data):
    result = {}
    for line in data.decode().splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        key, separator, raw = line.partition('=')
        value = shlex.split(raw)
        require(separator and key not in result and len(value) == 1)
        result[key] = value[0]
    return result


def directory(home, create=True):
    file = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for name in ('.config', 'somewhere'):
            info = os.fstat(file)
            require(info.st_uid == os.getuid() and not info.st_mode & 0o022)
            if create:
                try:
                    os.mkdir(name, 0o700, dir_fd=file)
                    os.fsync(file)
                except FileExistsError:
                    pass
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=file)
            os.close(file)
            file = child
        info = os.fstat(file)
        require(info.st_uid == os.getuid() and not info.st_mode & 0o022)
        return file
    except BaseException:
        os.close(file)
        raise


def inspect(file, expected):
    try:
        source = os.open('machine.env', os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=file)
    except FileNotFoundError:
        return None
    try:
        info = os.fstat(source)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= 65536)
        data = os.read(source, 65537)
        require(len(data) <= 65536)
        current = fields(data)
        require(all(current.get(key) == value for key, value in expected.items()))
        os.fsync(source)
        return data
    finally:
        os.close(source)


def configure(home, data):
    expected = fields(data)
    file = directory(home)
    temporary = '.sw-instance-env-' + os.urandom(16).hex()
    created = False
    try:
        current = inspect(file, expected)
        if current is None:
            output = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=file)
            with os.fdopen(output, 'wb') as writer:
                writer.write(data)
                writer.flush()
                os.fchmod(writer.fileno(), 0o600)
                os.fsync(writer.fileno())
            rename = ctypes.CDLL(None, use_errno=True).renameat2
            rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            rename.restype = ctypes.c_int
            result = rename(file, temporary.encode(), file, b'machine.env', 1)
            if result == 0:
                created = True
                os.fsync(file)
            else:
                require(ctypes.get_errno() == 17)
            current = inspect(file, expected)
            require(current is not None)
        linked = directory(home, create=False)
        try:
            require(os.fstat(linked).st_ino == os.fstat(file).st_ino and os.fstat(linked).st_dev == os.fstat(file).st_dev)
        finally:
            os.close(linked)
        os.fsync(file)
        return {'core_sha256': hashlib.sha256(data).hexdigest(), 'file_sha256': hashlib.sha256(current).hexdigest(), 'created': created}
    finally:
        try:
            os.unlink(temporary, dir_fd=file)
        except FileNotFoundError:
            pass
        os.close(file)


def main():
    request = json.loads(sys.argv[1])
    binding = request['binding']
    user = pwd.getpwuid(os.getuid())
    require(os.getuid() == 1000 and user.pw_name == binding['user'] and user.pw_dir == '/home/' + user.pw_name)
    require(open('/etc/somewhere/role').read().strip() == 'guest')
    require(open('/proc/sys/kernel/random/boot_id').read().strip() == binding['guest_boot_id'])
    kernel = {}
    for token in open('/proc/cmdline').read().split():
        key, separator, value = token.partition('=')
        if key.startswith('sw.'):
            require(separator and key not in kernel)
            kernel[key] = value
    require(all(kernel.get('sw.' + key) == binding[field] for key, field in [('machine', 'machine_id'), ('root', 'root_id'), ('guid', 'root_guid'), ('name', 'name')]))
    result = configure(user.pw_dir, request['contents'].encode())
    result['binding'] = binding
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError):
        print('instance configuration refused', file=sys.stderr)
        sys.exit(1)
