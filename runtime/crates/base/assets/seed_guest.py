"""Inspect and fast-forward a private refresh clone using frozen host inputs."""
import json
import hashlib
import os
from pathlib import Path
import subprocess
import stat
import sys


def git(directory, *args):
    return subprocess.check_output(
        ['git', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false',
         '-C', str(directory), *args], text=True).strip()


def main():
    action, encoded = sys.argv[1:]
    rows = json.loads(encoded)
    home = Path.home()
    if action == 'routing':
        source = home / '.npmrc'
        retained = home / '.local/state/somewhere/seed-public-npmrc'
        selected = source if source.exists() else retained
        if not selected.exists():
            return
        descriptor = os.open(selected, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022 or info.st_size > 4096:
                raise ValueError('npm routing ownership requires inspection')
            data = os.read(descriptor, 4097)
            if data not in [value.encode() for value in rows]:
                raise ValueError('npm configuration contains unexpected or private settings')
            if selected == retained:
                if info.st_nlink != 1:
                    raise ValueError('linked retained npm routing requires inspection')
                return
            retained.parent.mkdir(parents=True, exist_ok=True)
            if retained.exists():
                if not os.path.samefile(source, retained) or info.st_nlink != 2:
                    raise ValueError('conflicting retained public npm routing')
            else:
                if info.st_nlink != 1:
                    raise ValueError('linked npm configuration requires inspection')
                os.link(source, retained, follow_symlinks=False)
            if not os.path.samestat(info, os.stat(source, follow_symlinks=False)):
                raise ValueError('npm routing changed during cleanup')
            source.unlink()
        finally:
            os.close(descriptor)
        return
    if action == 'toolchains':
        digest = hashlib.sha256()
        files = sorted(set((home / '.sdkman/candidates').glob('java/*/bin/java')) |
                       set((home / '.sdkman/candidates').glob('maven/*/lib/maven-core-*.jar')) |
                       set((home / '.local/share/mise/installs/node').glob('*/bin/node')) |
                       set((home / '.local/share/mise/installs/node').glob('*/lib/node_modules/corepack/package.json')) |
                       set((home / '.config/mise').glob('config.toml')) |
                       # provision.sh's pins (toolchains.json) and the digest of each pinned download it installed
                       set((home / '.local/share/somewhere').glob('toolchains.json')) |
                       set((home / '.local/share/somewhere/pins').glob('*')))
        for file in files:
            digest.update(str(file.relative_to(home)).encode())
            digest.update(file.read_bytes())
        print(digest.hexdigest())
        return
    if action == 'outputs':
        outputs = {}
        for row in rows:
            directory = home / 'stack' / row['repository']
            files = sorted({p for pattern in row['outputs'] for p in directory.glob(pattern) if p.is_file()})
            if files:
                digest = hashlib.sha256()
                for file in files:
                    digest.update(str(file.relative_to(directory)).encode())
                    digest.update(file.read_bytes())
                outputs[row['name']] = digest.hexdigest()
        print(json.dumps(outputs))
        return
    if action == 'guides':
        import runpy
        source = home / '.local/share/somewhere/seed-refresh-provision'
        installer = runpy.run_path(str(source / 'guest/sync-guides.py'))
        installer['install'](home / 'stack/docs/somewhere',
                             {p.name: p.read_text() for p in (source / 'docs/somewhere').glob('*.md')}, False)
        target = home / 'stack/AGENTS.md'
        if target.is_symlink():
            raise ValueError('refusing a linked guest brief')
        target.write_bytes((source / 'guest/guest-AGENTS.md').read_bytes())
        return
    if action == 'identity':
        target = home / '.config/somewhere/machine.env'
        retained = home / '.local/state/somewhere/seed-source-machine.env'
        if target.exists():
            retained.parent.mkdir(parents=True, exist_ok=True)
            if retained.exists():
                # The instance owner checks the exact live binding. A lost
                # acknowledgement must not move its newly installed settings.
                return
            target.rename(retained)
        return
    result = []
    for row in rows:
        relative = Path(row['path'])
        if relative.is_absolute() or '..' in relative.parts:
            raise ValueError('invalid repository path')
        directory = home / 'stack' / relative
        if git(directory, 'status', '--porcelain'):
            raise ValueError(f'preserving dirty repository {relative}')
        branch = git(directory, 'branch', '--show-current')
        if branch not in ('master', 'main'):
            raise ValueError(f'preserving unexpected branch in {relative}')
        if git(directory, 'config', '--get', 'remote.origin.url') != row['url']:
            raise ValueError(f'preserving unexpected remote in {relative}')
        if action == 'inspect' and git(directory, 'rev-list', '--count', 'HEAD', '--not', '--remotes=origin') != '0':
            raise ValueError(f'preserving unpublished local commits in {relative}')
        before = git(directory, 'rev-parse', 'HEAD')
        if action == 'update' and before != row['commit']:
            bundle = row['bundle']
            git(directory, 'fetch', '--no-tags', '--', bundle,
                'refs/heads/' + row['branch'] + ':refs/remotes/origin/' + row['branch'])
            git(directory, 'checkout', row['branch'])
            git(directory, 'merge', '--ff-only', row['commit'])
        current = git(directory, 'rev-parse', 'HEAD')
        if action in ('update', 'verify') and (current != row['commit'] or git(directory, 'branch', '--show-current') != row['branch']):
            raise ValueError(f'repository differs from frozen revision: {relative}')
        result.append({'path': row['path'], 'branch': branch, 'commit': current})
    print(json.dumps(result))


if __name__ == '__main__':
    main()
