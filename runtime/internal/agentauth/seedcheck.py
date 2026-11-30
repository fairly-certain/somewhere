"""Forge's reusable-base credential guard. Reports the first private store present, by path only."""
import json
import os
from pathlib import Path
import sqlite3
import sys


def check_seed(catalog, home, files):
    databases = {str(home / entry['path']) for entry in catalog if entry['kind'] == 'sqlite'}
    for name in files:
        file = Path(name)
        if not os.path.lexists(file):
            continue
        if name in databases and not file.is_symlink():
            try:
                with sqlite3.connect(file.resolve().as_uri() + '?mode=ro', uri=True) as db:
                    present = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='auth_credentials'").fetchone()
                    if not present or not db.execute('SELECT 1 FROM auth_credentials LIMIT 1').fetchone():
                        continue
            except sqlite3.Error:
                pass
        # SQLite sidecars are checked through their owning database, including its WAL.
        if any(name == db + suffix and Path(db).exists() for db in databases for suffix in ('-wal', '-shm', '-journal')):
            continue
        print(name)
        return 1
    return 0


def main():
    os.umask(0o077)
    action, encoded, root, files = sys.argv[1:]
    if action != 'forge-seed-clean':
        return 1
    return check_seed(json.loads(encoded), Path(root), json.loads(files))


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, sqlite3.Error):
        sys.exit(1)
