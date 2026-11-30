"""Forge's private credential transport. Values enter/leave through captured pipes only."""
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

# Static tokens guests load from ~/.stackrc. Forge writes the host copy; host shells never load it.
TOKEN_FILE = '.config/somewhere/agent-tokens.env'
CLAUDE_TOKEN = 'CLAUDE_CODE_OAUTH_TOKEN'
STACKRC_LINE = ('[ -f "${SOMEWHERE_MAC_HOME:-$HOME}/.config/somewhere/agent-tokens.env" ] && '
                '. "${SOMEWHERE_MAC_HOME:-$HOME}/.config/somewhere/agent-tokens.env"')
STATIC_TYPES = ('api', 'api_key')
LOGIN_HINT = 'rotating OAuth login is not copied; log in once in the machine with forge auth login <machine> {agent}'


def source_path(entry, home):
    name = entry['name']
    if name == 'codex' and os.environ.get('CODEX_HOME'):
        return Path(os.environ['CODEX_HOME']) / 'auth.json'
    if name == 'claude':
        return home / TOKEN_FILE
    if name == 'pi' and os.environ.get('PI_CODING_AGENT_DIR'):
        return Path(os.path.expanduser(os.environ['PI_CODING_AGENT_DIR'])) / 'auth.json'
    if name == 'omp':
        root = home / (os.environ.get('PI_CONFIG_DIR') or '.omp')
        profile = os.environ.get('OMP_PROFILE', os.environ.get('PI_PROFILE', ''))
        if profile and profile != 'default':
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', profile) or profile.endswith('.'):
                raise ValueError('invalid profile')
            return root / 'profiles' / profile / 'agent/agent.db'
        if os.environ.get('PI_CODING_AGENT_DIR'):
            return Path(os.path.expanduser(os.environ['PI_CODING_AGENT_DIR'])) / 'agent.db'
        return root / 'agent/agent.db'
    if name == 'opencode' and os.environ.get('XDG_DATA_HOME'):
        return Path(os.environ['XDG_DATA_HOME']) / 'opencode/auth.json'
    return home / entry['path']


def sqlite_credentials(file):
    with sqlite3.connect(file.resolve().as_uri() + '?mode=ro', uri=True) as db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if 'auth_credentials' not in tables:
            return {}
        columns = {row[1] for row in db.execute('PRAGMA table_info(auth_credentials)')}
        condition = ' WHERE disabled_cause IS NULL' if 'disabled_cause' in columns else ''
        data = {}
        for provider, kind, raw in db.execute('SELECT provider,credential_type,data FROM auth_credentials' + condition):
            if kind not in ('api_key', 'oauth'):
                continue
            value = json.loads(raw)
            value['type'] = kind
            data.setdefault(provider, []).append(value)
        return data


def has_token(file):
    return any(line.strip().startswith(('export ' + CLAUDE_TOKEN + '=', CLAUDE_TOKEN + '='))
               for line in file.read_text().splitlines())


def validate(entry, data):
    """Return (static credentials, number of rotating OAuth logins left behind)."""
    if not isinstance(data, dict):
        raise ValueError('expected object')
    if entry['name'] == 'codex':
        tokens = data.get('tokens') or {}
        if not isinstance(tokens, dict):
            raise ValueError('invalid token object')
        key = data.get('OPENAI_API_KEY')
        if data.get('auth_mode') == 'chatgpt' or not (isinstance(key, str) and key):
            return {}, int(bool(tokens.get('refresh_token') or tokens.get('access_token')))
        return {'auth_mode': 'apikey', 'OPENAI_API_KEY': key}, 0
    static, logins = {}, 0
    for provider, values in data.items():
        if not isinstance(provider, str) or not provider:
            raise ValueError('invalid provider')
        entries = values if isinstance(values, list) else [values]
        for value in entries:
            if not isinstance(value, dict) or value.get('type') not in ('api', 'api_key', 'oauth'):
                raise ValueError('invalid credential')
            if not any(isinstance(value.get(key), str) and value[key] for key in ('key', 'access', 'refresh')):
                raise ValueError('empty credential')
        keys = [value for value in entries if value['type'] in STATIC_TYPES]
        logins += len(entries) - len(keys)
        if keys:
            static[provider] = keys if isinstance(values, list) else keys[0]
    return static, logins


def export(catalog, home, selected):
    credentials, results = {}, []
    for entry in catalog:
        agent = entry['name']
        if selected and agent not in selected:
            continue
        state, message = 'skipped', 'no static host credential; keychain and environment-only logins are not exported'
        try:
            file = source_path(entry, home)
            if agent == 'claude':
                if file.is_file() and has_token(file):
                    # The token reaches guests as a pushed file, not on this channel.
                    credentials[agent] = {'token': True}
                    state, message = 'ready', 'host Claude token set'
                else:
                    message = 'no Claude token on the host; run forge auth setup claude'
            elif file.exists():
                if not file.is_file():
                    raise ValueError('not a file')
                raw = sqlite_credentials(file) if entry['kind'] == 'sqlite' else json.loads(file.read_text())
                data, logins = validate(entry, raw)
                if data:
                    credentials[agent] = data
                    state, message = 'ready', 'static host credential available'
                    if logins:
                        message += '; ' + LOGIN_HINT.format(agent=agent)
                elif logins:
                    state, message = 'login', LOGIN_HINT.format(agent=agent)
        except (OSError, ValueError, TypeError, sqlite3.Error):
            state, message = 'failed', 'credential store is unreadable or invalid; existing guest login will be preserved'
        results.append({'agent': agent, 'state': state, 'message': message})
    print(json.dumps({'credentials': credentials, 'results': results}))


def shared_parent(file, home):
    return any(parent.is_symlink() for parent in file.parents if parent != home and home in parent.parents)


def read_destination(file):
    if not file.exists():
        if file.is_symlink():
            raise ValueError('broken shared login')
        return {}
    data = json.loads(file.read_text())
    if not isinstance(data, dict):
        raise ValueError('invalid destination')
    return data


def is_login(value):
    return any(isinstance(item, dict) and item.get('type') == 'oauth' for item in (value if isinstance(value, list) else [value]))


def merge(entry, current, data):
    """Add static credentials; a login made inside this guest always wins.
    Returns the merged store and whether a guest login kept a credential out."""
    if entry['name'] == 'codex':
        own_login = isinstance(current.get('tokens'), dict) and any(current['tokens'].values())
        return (current, True) if own_login else (data, False)
    merged, kept = dict(current), False
    for provider, value in data.items():
        if is_login(current.get(provider)):
            kept = True
        else:
            merged[provider] = value
    return merged, kept


def write_json(entry, data, home):
    file = home / entry['path']
    current = read_destination(file)
    merged, _ = merge(entry, current, data)
    if shared_parent(file, home):
        if current == merged:
            return 'shared'
        raise ValueError('shared directory differs')
    file.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    lock = file.parent / '.forge-agent-auth.lock'
    if lock.is_symlink():
        raise ValueError('unsafe lock')
    with lock.open('a') as held:
        os.fchmod(held.fileno(), 0o600)
        fcntl.flock(held, fcntl.LOCK_EX)
        current = read_destination(file)
        merged, kept = merge(entry, current, data)
        if current == merged:
            if file.is_symlink():
                return 'shared'
            file.chmod(0o600)
            return 'kept' if kept else 'unchanged'
        staged = None
        try:
            fd, staged = tempfile.mkstemp(prefix='.forge-agent-auth-', dir=file.parent)
            with os.fdopen(fd, 'w') as output:
                os.fchmod(output.fileno(), 0o600)
                json.dump(merged, output)
                output.write('\n')
                output.flush()
                os.fsync(output.fileno())
            os.replace(staged, file)
            staged = None
        finally:
            if staged:
                os.unlink(staged)
    return 'synced'


OMP_IMPORT = r"""
import {dirname,resolve} from 'node:path';
import {realpathSync} from 'node:fs';
const [executable,file]=process.argv.slice(-2);
try {
 const module=Bun.resolveSync('@oh-my-pi/pi-ai/auth-storage',dirname(realpathSync(executable)));
 const {AuthStorage}=await import(module);
 const credentials=JSON.parse(await Bun.stdin.text());
 const auth=await AuthStorage.create(resolve(file));
 try { for (const [provider,entries] of Object.entries(credentials)) await auth.set(provider,entries); }
 finally { auth.close(); }
} catch { process.exit(1); }
"""


def write_omp(entry, data, home):
    file = home / entry['path']
    if file.is_symlink() or shared_parent(file, home):
        if file.exists() and all(sqlite_credentials(file).get(k) == v for k, v in data.items()):
            return 'shared'
        raise ValueError('shared database differs')
    if file.exists():
        own = sqlite_credentials(file)
        data = {k: v for k, v in data.items() if not any(item.get('type') == 'oauth' for item in own.get(k, []))}
        if not data:
            return 'kept'
    omp, bun = shutil.which('omp'), shutil.which('bun')
    if not omp or not bun:
        raise ValueError('OMP and Bun required')
    file.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    for private in [file, Path(str(file) + '-wal'), Path(str(file) + '-shm')]:
        if private.is_symlink():
            raise ValueError('shared database sidecar')
        if private.exists():
            private.chmod(0o600)
    result = subprocess.run([bun, '-e', OMP_IMPORT, omp, str(file)],
                            input=json.dumps(data), text=True, capture_output=True, timeout=60)
    if result.returncode:
        raise ValueError('native OMP importer failed')
    file.chmod(0o600)
    installed = sqlite_credentials(file)
    if any(installed.get(k) != v for k, v in data.items()):
        raise ValueError('OMP acknowledgement mismatch')
    return 'synced'


def private_rewrite(file, data):
    fd, staged = tempfile.mkstemp(prefix='.forge-agent-auth-', dir=file.parent)
    try:
        with os.fdopen(fd, 'w') as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(staged, file)
    except BaseException:
        os.unlink(staged)
        raise


def install_claude(home):
    """Load the pushed token in every guest shell and drop a copied OAuth login that would race."""
    token = home / TOKEN_FILE
    if not token.is_file() or not has_token(token):
        raise ValueError('token file missing')
    stackrc = home / '.stackrc'
    if stackrc.is_symlink():
        raise ValueError('shared stackrc')
    current = stackrc.read_text() if stackrc.exists() else ''
    changed = False
    if 'agent-tokens.env' not in current:
        with stackrc.open('a') as output:
            output.write(('' if current.endswith('\n') or not current else '\n') + STACKRC_LINE + '\n')
        changed = True
    login = home / '.claude/.credentials.json'
    if login.is_file() and not login.is_symlink() and not shared_parent(login, home):
        try:
            stored = json.loads(login.read_text())
        except ValueError:
            stored = None  # The token works without this file; leave a broken one for Claude to report.
        if isinstance(stored, dict) and 'claudeAiOauth' in stored:
            del stored['claudeAiOauth']
            private_rewrite(login, json.dumps(stored) + '\n')
            changed = True
    return 'synced' if changed else 'unchanged'


def install(catalog, home, credentials):
    results = []
    for entry in catalog:
        agent = entry['name']
        if agent not in credentials:
            continue
        try:
            if agent == 'claude':
                state = install_claude(home)
                message = 'Claude token installed; restart Claude to load it'
            else:
                data, _ = validate(entry, credentials[agent])
                if not data:
                    raise ValueError('empty source')
                state = write_omp(entry, data, home) if entry['kind'] == 'sqlite' else write_json(entry, data, home)
                message = 'static credential copied privately; restart the agent to load it'
            if state == 'kept':
                message = 'guest has its own login; left unchanged'
        except (OSError, ValueError, TypeError, sqlite3.Error, subprocess.SubprocessError):
            state = 'failed'
            message = {'omp': 'native OMP import failed; check Bun, OMP and shared paths; some providers may be updated',
                       'claude': 'Claude token file is missing in the guest; run forge auth sync again'}.get(
                agent, 'cannot install credential; check destination JSON, permissions and shared directories')
        results.append({'agent': agent, 'state': state, 'message': message})
    print(json.dumps(results))


def status(catalog, home):
    """Describe each guest login by kind only, never by value."""
    results = []
    for entry in catalog:
        agent = entry['name']
        file = home / entry['path']
        try:
            if agent == 'claude':
                token = home / TOKEN_FILE
                stored = json.loads(file.read_text()) if file.is_file() else {}
                stored = stored if isinstance(stored, dict) else {}
                state = 'token' if token.is_file() and has_token(token) else 'login' if stored.get('claudeAiOauth') else 'missing'
            elif not file.exists():
                state = 'missing'
            else:
                raw = sqlite_credentials(file) if entry['kind'] == 'sqlite' else json.loads(file.read_text())
                keys, logins = validate(entry, raw)
                state = 'api-key+login' if keys and logins else 'api-key' if keys else 'login' if logins else 'missing'
            message = {'token': 'static token', 'login': 'OAuth login stored in this machine', 'missing': 'not signed in',
                       'api-key': 'static API key', 'api-key+login': 'static API keys and an OAuth login stored in this machine'}[state]
        except (OSError, ValueError, TypeError, sqlite3.Error):
            state, message = 'failed', 'credential store is unreadable or invalid'
        results.append({'agent': agent, 'state': state, 'message': message})
    print(json.dumps(results))


def main():
    os.umask(0o077)
    action, encoded, root, selected = sys.argv[1:]
    catalog = json.loads(encoded)
    home = Path(root) if root else Path.home()
    if action == 'export':
        export(catalog, home, json.loads(selected))
    elif action == 'import':
        install(catalog, home, json.load(sys.stdin))
    elif action == 'status':
        status(catalog, home)
    else:
        return 1
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, TypeError, sqlite3.Error):
        sys.exit(1)
