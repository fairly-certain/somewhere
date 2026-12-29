# Forge private portable identity preparation policy 1
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys


def prepare():
    requested = json.loads(sys.argv[1])
    program, identity_program = sys.argv[2], sys.argv[3]
    require = lambda value: value or fail()
    require(hashlib.sha256(program.encode()).hexdigest() == requested['binding']['recipe_sha256'])
    library = {'__name__': 'forge_identity_library'}
    exec(compile(identity_program, 'forge_identity_library', 'exec'), library)
    read, write, run, parent = (library[key] for key in ('read', 'write', 'run', 'parent'))
    binding = library['kernel_binding'](open('/proc/cmdline').read())
    expected = requested['binding']
    require(os.geteuid() == 0 and open('/etc/somewhere/role').read().strip() == 'guest')
    require(open('/proc/sys/kernel/random/boot_id').read().strip() == expected['guest_boot_id'])
    require(all(expected[key] == value for key, value in binding.items()))
    require(re.fullmatch('[a-f0-9]{32}', requested['restore_id']))
    state = '/var/lib/forge-portable-restore/' + requested['restore_id']
    # parent() creates only root-owned protected ancestors. These names differ
    # from the identity library's own state, so tighten them explicitly.
    directory = parent(state + '/lock', create=True)
    os.fchmod(directory, 0o700)
    lock = os.open('lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    os.close(directory)
    info = os.fstat(lock)
    require(info.st_uid == 0 and info.st_nlink == 1 and stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    intent_path = state + '/intent.json'
    retained = read(intent_path, 0o400, missing=True)
    if retained is None:
        old_id = read('/etc/machine-id', (0o444, 0o644)).decode().strip()
        require(re.fullmatch('[a-f0-9]{32}', old_id) and old_id != '0' * 32)
        keys = ['/etc/ssh/ssh_host_' + kind + suffix for kind in ('rsa', 'ecdsa', 'ed25519') for suffix in ('_key', '_key.pub')]
        key_data = [read(path, (0o600, 0o644), missing=True) for path in keys]
        require(all(value is None for value in key_data) or all(value is not None for value in key_data))
        public = library['keys']() if all(value is not None for value in key_data) else {}
        source_binding = {'machine_id': requested['source']['source_id'], 'root_id': requested['source_root']['id'], 'root_guid': requested['source_root']['source_guid'], 'name': requested['source']['name']}
        old_intent = read(library['STATE'] + '/intent.json', 0o400, missing=True)
        old_receipt = read(library['STATE'] + '/receipt.json', 0o400, missing=True)
        if old_intent is not None:
            require(json.loads(old_intent) == source_binding)
        if old_receipt is not None:
            require(old_intent is not None and json.loads(old_receipt) == library['current_identity'](source_binding))
        paths = keys + ['/etc/machine-id', library['STATE'] + '/intent.json', library['STATE'] + '/receipt.json']
        dbus = '/var/lib/dbus/machine-id'
        if os.path.islink(dbus):
            require(os.readlink(dbus) == '/etc/machine-id')
        else:
            paths.append(dbus)
        files = {}
        for index, path in enumerate(paths):
            value = read(path, (0o400, 0o444, 0o600, 0o644), missing=True)
            if value is not None:
                files[path] = {'saved': 'identity-' + str(index), 'sha256': hashlib.sha256(value).hexdigest()}
        retained_value = {'request': requested, 'old_machine_id': old_id, 'old_public_keys': public, 'files': files}
        write(intent_path, json.dumps(retained_value, sort_keys=True).encode(), 0o400)
    else:
        retained_value = json.loads(retained)
        require(retained_value['request'] == requested)
    # Install the existing identity checks before stopping writers. Their new
    # kernel binding cannot pass with copied source intent or absent receipts.
    units = list(library['UNITS'])
    if os.path.exists('/usr/bin/pg_lsclusters'):
        for line in run(['/usr/bin/pg_lsclusters', '--no-header']).splitlines():
            fields = line.split()
            require(len(fields) >= 6 and re.fullmatch('[0-9]{1,2}', fields[0]) and re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.-]{0,62}', fields[1]))
            units.append('postgresql@' + fields[0] + '-' + fields[1] + '.service')
    require(len(units) <= 80)
    library['install_gate'](identity_program, units)
    all_units = units + [library['UNIT']]
    states = library['show_units'](all_units, 'LoadState,ActiveState')
    to_stop = [
        unit for unit in all_units
        if states[unit].get('LoadState') != 'not-found'
        and states[unit].get('ActiveState') not in ('inactive', 'failed')
    ]
    if to_stop:
        run(['/usr/bin/systemctl', 'stop', '--'] + to_stop)
        after = library['show_units'](to_stop, 'ActiveState')
        for unit in to_stop:
            require(after[unit].get('ActiveState') in ('inactive', 'failed'))
    # Keep every retired generated file privately. A lost acknowledgement can
    # replay the same intent, including a rename interrupted part-way through.
    for path, retained_file in retained_value['files'].items():
        saved_path = state + '/' + retained_file['saved']
        saved = read(saved_path, (0o400, 0o444, 0o600, 0o644), missing=True)
        if saved is not None and path == '/var/lib/dbus/machine-id' and os.path.islink(path):
            require(os.readlink(path) == '/etc/machine-id')
            value = None
        else:
            value = read(path, (0o400, 0o444, 0o600, 0o644), missing=True)
        if saved is None:
            require(value is not None and hashlib.sha256(value).hexdigest() == retained_file['sha256'])
            source_parent = parent(path)
            target_parent = parent(saved_path)
            try:
                # The target directory and lock are private to this exact intent.
                # Never replace an existing retained source identity file.
                libc = library['ctypes'].CDLL(None, use_errno=True)
                rename = libc.renameat2
                rename.argtypes = [library['ctypes'].c_int, library['ctypes'].c_char_p, library['ctypes'].c_int, library['ctypes'].c_char_p, library['ctypes'].c_uint]
                rename.restype = library['ctypes'].c_int
                require(rename(source_parent, os.path.basename(path).encode(), target_parent, retained_file['saved'].encode(), 1) == 0)
                os.fsync(source_parent)
                os.fsync(target_parent)
            finally:
                os.close(source_parent)
                os.close(target_parent)
        else:
            require(hashlib.sha256(saved).hexdigest() == retained_file['sha256'])
            # machine-id may be an empty replacement created by an earlier retry.
            require(value is None or path == '/etc/machine-id' and value == b'')
    write('/etc/machine-id', b'', 0o444)
    dbus = '/var/lib/dbus/machine-id'
    if not os.path.lexists(dbus) and os.path.isdir('/var/lib/dbus'):
        directory = parent(dbus)
        try:
            os.symlink('/etc/machine-id', os.path.basename(dbus), dir_fd=directory)
            os.fsync(directory)
        finally:
            os.close(directory)
    if os.path.islink(dbus):
        require(os.readlink(dbus) == '/etc/machine-id')
    # No home, user key, credential, database, repository or container path is
    # present in the retirement allowlist. Cold boot must precede activation.
    result = {key: requested[key] for key in ('binding', 'restore_id', 'source', 'source_root')}
    result.update({'old_machine_id': retained_value['old_machine_id'], 'old_public_keys': retained_value['old_public_keys']})
    print(json.dumps(result, sort_keys=True))


def fail():
    raise ValueError('portable identity preparation refused')


if __name__ == '__main__':
    try:
        prepare()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('portable identity preparation refused; retain the isolated boot and its private journal', file=sys.stderr)
        sys.exit(1)
