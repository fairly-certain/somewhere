"""Install Forge's task guides without following documentation symlinks."""
import argparse
import json
import os
from pathlib import Path
import stat
import sys
import tempfile


def install(destination, documents, dry_run):
    for directory in (destination.parent, destination):
        if directory.is_symlink() or (directory.exists() and not directory.is_dir()):
            raise ValueError(f"refusing documentation directory {directory}")
    pending = []
    for name, text in documents.items():
        if Path(name).name != name or not name.endswith('.md'):
            raise ValueError('invalid guide name')
        target = destination / name
        if target.is_symlink() or (target.exists() and not stat.S_ISREG(target.stat().st_mode)):
            raise ValueError(f"refusing documentation file {target}")
        data = text.encode('utf-8')
        if not target.exists() or target.read_bytes() != data:
            pending.append((target, data))
    if not dry_run:
        destination.mkdir(parents=True, exist_ok=True)
        for target, data in pending:
            descriptor, temporary = tempfile.mkstemp(prefix='.forge-guide-', dir=destination)
            try:
                with os.fdopen(descriptor, 'wb') as stream:
                    stream.write(data)
                    os.fchmod(stream.fileno(), 0o644)
                os.replace(temporary, target)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)
    return bool(pending)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--dry-run', action='store_true')
    args = parser.parse_args()
    if args.source:
        documents = {p.name: p.read_text() for p in sorted(args.source.glob('*.md'))}
    else:
        documents = json.load(sys.stdin)
    print(json.dumps({'updated': install(args.destination, documents, args.dry_run)}))


if __name__ == '__main__':
    main()
