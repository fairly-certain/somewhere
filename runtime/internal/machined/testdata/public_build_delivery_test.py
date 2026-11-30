"""Exercise the shipped installer on private files, without emulating a guest.

The filesystem publisher runs as the current owner. Guest root, kernel profile,
machine identity, UID switching and native VM transport are not qualified here.
"""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

source = Path(sys.argv[1]).read_text()
binary = b'checked companion bytes\x00\xff' * 1000
envelope = {'review': {'companion_sha256': hashlib.sha256(binary).hexdigest()},
            'build_id': 'a' * 32, 'public_metadata': 'exact approved bytes'}
encoded = json.dumps(envelope, sort_keys=True, separators=(',', ':')).encode()
scope = {'__name__': 'filesystem_fixture'}
exec(compile(source, sys.argv[1], 'exec'), scope)
install = scope['install']


def refuse(action):
    try:
        action()
    except (OSError, ValueError):
        return
    raise AssertionError('unsafe or interrupted installation succeeded')


def check(directory):
    expected = {'intent.json': (encoded, 0o400),
                'envelope.json': (encoded, 0o400), 'forge': (binary, 0o555)}
    assert set(os.listdir(directory)) == set(expected)
    for name, (data, mode) in expected.items():
        path = Path(directory) / name
        assert path.read_bytes() == data
        assert stat.S_IMODE(path.stat().st_mode) == mode
        assert path.stat().st_nlink == 1


def preserved_metadata(info):
    # Reading may update atime, including this fixture's own content read.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_uid, info.st_gid, info.st_rdev, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


class InterruptedOS:
    def __init__(self, target, after):
        self.target, self.after, self.fired = target, after, False

    def __getattr__(self, name):
        return getattr(os, name)

    def rename(self, source, destination, **kwargs):
        hit = destination == self.target and not self.fired
        if hit:
            self.fired = True
        if hit and not self.after:
            raise OSError('declared interruption before rename')
        os.rename(source, destination, **kwargs)
        if hit and self.after:
            raise OSError('declared interruption after rename')


for target in ('intent.json', 'forge', 'envelope.json'):
    for after in (False, True):
        with tempfile.TemporaryDirectory() as directory:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fault = InterruptedOS(target, after)
                scope['os'] = fault
                refuse(lambda: install(fd, envelope, len(binary), io.BytesIO(binary)))
                assert fault.fired, (target, after)
                scope['os'] = os
                install(fd, envelope, len(binary), io.BytesIO(binary))
                check(directory)
                before = {p.name: p.stat().st_ino for p in Path(directory).iterdir()}
                install(fd, envelope, len(binary), io.BytesIO(binary))
                assert before == {p.name: p.stat().st_ino for p in Path(directory).iterdir()}
                check(directory)
            finally:
                scope['os'] = os
                os.close(fd)

for payload in (binary[:101], b'x' * len(binary), binary + b'excess'):
    with tempfile.TemporaryDirectory() as directory:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            refuse(lambda: install(fd, envelope, len(binary), io.BytesIO(payload)))
            assert not (Path(directory) / 'envelope.json').exists()
            install(fd, envelope, len(binary), io.BytesIO(binary))
            check(directory)
        finally:
            os.close(fd)

for kind in ('unknown', 'symlink', 'hardlink', 'fifo', 'mode', 'intent', 'binary', 'partial-metadata'):
    with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as peer:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            # Establish the real immutable intent through the publisher, then
            # interrupt its binary input. Each refusal must preserve all bytes.
            refuse(lambda: install(fd, envelope, len(binary), io.BytesIO(b'')))
            pending = Path(directory) / 'forge.pending'
            pending.unlink()
            name = pending
            if kind == 'unknown':
                name = Path(directory) / 'foreign'
                name.write_bytes(b'private file')
            elif kind == 'symlink':
                (Path(peer) / 'target').write_bytes(b'private peer')
                name.symlink_to(Path(peer) / 'target')
            elif kind == 'hardlink':
                external = Path(peer) / 'target'
                external.write_bytes(b'private peer')
                external.chmod(0o600)
                os.link(external, name)
            elif kind == 'fifo':
                os.mkfifo(name, 0o600)
            elif kind == 'mode':
                name.write_bytes(b'foreign permission')
                name.chmod(0o644)
            elif kind == 'intent':
                name = Path(directory) / 'intent.json'
                name.chmod(0o600)
                name.write_bytes(b'different immutable intent')
                name.chmod(0o400)
            elif kind == 'binary':
                name = Path(directory) / 'forge'
                name.write_bytes(b'wrong selected executable')
                name.chmod(0o555)
            else:
                name = Path(directory) / scope['metadata_scratch']('envelope.json', encoded)
                name.write_bytes(b'foreign metadata prefix')
                name.chmod(0o600)
            initial = name.lstat()
            if stat.S_ISREG(initial.st_mode):
                os.utime(name, ns=(0, initial.st_mtime_ns), follow_symlinks=False)
            info = preserved_metadata(name.lstat())
            data = name.read_bytes() if stat.S_ISREG(initial.st_mode) else None
            refuse(lambda: install(fd, envelope, len(binary), io.BytesIO(binary)))
            assert preserved_metadata(name.lstat()) == info, kind
            if data is not None:
                assert name.read_bytes() == data
            assert not (Path(directory) / 'envelope.json').exists()
            if kind in ('symlink', 'hardlink'):
                assert (Path(peer) / 'target').read_bytes() == b'private peer'
        finally:
            os.close(fd)
