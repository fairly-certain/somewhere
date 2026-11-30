"""Real private filesystem checks. Quiescence/SQL inputs are declared separately."""
import copy
import json
import os
from pathlib import Path
import sys
import tempfile

namespace = {'__name__': 'reusable_container_contract'}
exec(compile(sys.stdin.read(), 'builder_prepare.py', 'exec'), namespace)
policy = 'empty-container-stores-v2'
filesystem = {'volume_id': '1' * 32, 'key': 'containers', 'bytes': 1 << 30,
              'uuid': '2' * 32, 'target': '/var/lib/docker'}
storage = {'binding': {'builder_id': '3' * 32, 'layout_sha256': '4' * 64},
           'filesystems': [filesystem]}
marker = {'owner_id': '3' * 32, 'storage_sha256': '4' * 64, 'filesystem': filesystem}
checked = []


def refuses(operation):
    try:
        operation()
    except (ValueError, OSError):
        return
    raise AssertionError('private or ambiguous container content was accepted')


with tempfile.TemporaryDirectory() as temporary:
    parent = Path(temporary)
    parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    namespace['STORAGE'] = storage
    homes = {name: parent / name for name in ('root-home', 'login-home')}
    for home in homes.values():
        home.mkdir(mode=0o700)
        for relative in ('.local', '.local/share', '.config'):
            (home / relative).mkdir(mode=0o700)
    home_paths = {'/root': homes['root-home'], '/home/forge': homes['login-home']}

    # Only path resolution is redirected. The policy opens and checks actual
    # directories/files through its production descriptors under our own UID.
    def parent_path(path):
        if path.endswith('/.forge-container-check'):
            return os.open(home_paths[path.removesuffix('/.forge-container-check')], os.O_RDONLY | os.O_DIRECTORY)
        assert path in ['/var/lib/' + name for name in ('docker', 'containerd', 'containers', 'buildkit')]
        checked.append(path)
        return os.dup(parent_fd)

    namespace['parent_path'] = parent_path
    # The guest's two account UIDs are declared. Directory entries, types,
    # permissions and the checks themselves use this process's actual UID.
    home_policy = namespace['empty_home_container_stores']

    def mapped_home_policy(home, uid):
        assert (home, uid) in (('/root', 0), ('/home/forge', 1000))
        home_policy(home, os.geteuid())

    namespace['empty_home_container_stores'] = mapped_home_policy
    inspect = lambda: namespace['reusable_containers']({'container_policy': policy, 'binding': {'guest_user': 'forge'}})
    store = parent / 'docker'
    store.mkdir(mode=0o700)
    marker_path = store / '.forge-builder-volume.json'
    marker_bytes = json.dumps(marker, sort_keys=True).encode()
    marker_path.write_bytes(marker_bytes)
    marker_path.chmod(0o400)
    lost = store / 'lost+found'
    lost.mkdir(mode=0o700)
    inspect()
    assert checked == ['/var/lib/' + name for name in ('docker', 'containerd', 'containers', 'buildkit')]

    def add_file(path, contents=b'private retained state'):
        path.write_bytes(contents)
        refuses(inspect)
        assert path.read_bytes() == contents, 'policy removed or rewrote retained content'
        path.unlink()

    for entry in ('layer.tar', 'volumes.db', 'network.json', '.forge-builder-volume.json.pending'):
        add_file(store / entry)
    add_file(lost / 'recovered-private-data')
    for name in ('containerd', 'containers', 'buildkit'):
        other = parent / name
        other.mkdir(mode=0o700)
        inspect()
        add_file(other / 'retained-metadata.db')
        other.rmdir()

    # Check actual home data/config at every admitted root. Refusal preserves
    # bytes, including empty metadata directories and redirections to elsewhere.
    user_paths = ['.docker'] + [prefix + '/' + name for prefix in ('.local/share', '.config')
                               for name in ('docker', 'containers', 'buildkit', 'containerd', 'nerdctl')]
    for home in homes.values():
        for relative in user_paths:
            destination = home / relative
            destination.mkdir(mode=0o700, parents=True)
            inspect()
            add_file(destination / 'retained-state')
            # An empty owner-only bookkeeping directory is not content; a
            # writable or non-empty one is. Explicit modes keep the umask out.
            bookkeeping = destination / 'lost+found'
            bookkeeping.mkdir(mode=0o700)
            inspect()
            bookkeeping.chmod(0o770)
            refuses(inspect)
            bookkeeping.chmod(0o700)
            add_file(bookkeeping / 'retained-state')
            bookkeeping.rmdir()
            destination.chmod(0o777)
            refuses(inspect)
            destination.chmod(0o700)
            destination.rmdir()
            destination.symlink_to(home)
            refuses(inspect)
            assert destination.is_symlink()
            destination.unlink()
            os.mkfifo(destination, 0o600)
            refuses(inspect)
            destination.unlink()
        # The check walks parents with O_NOFOLLOW as well as the leaf.
        for relative in ('.local/share', '.local', '.config'):
            ancestor = home / relative
            ancestor.chmod(0o777)
            refuses(inspect)
            ancestor.chmod(0o700)
        share = home / '.local/share'
        share.rmdir()
        share.symlink_to(home)
        refuses(inspect)
        share.unlink()
        share.mkdir(mode=0o700)
        home.chmod(0o777)
        refuses(inspect)
        home.chmod(0o700)
        if os.geteuid() == 0:
            other = home / '.docker'
            other.mkdir(mode=0o700)
            os.chown(other, 12345, 12345)
            refuses(inspect)
            os.chown(other, 0, 0)
            other.rmdir()

    # An empty owner-only directory tree is bookkeeping, like the one podman's
    # tmpfiles entry recreates. A writable directory or any file is content.
    extra = store / 'overlay2'
    extra.mkdir(mode=0o700)
    nested = extra / 'l'
    nested.mkdir(mode=0o700)
    inspect()
    nested.chmod(0o770)
    refuses(inspect)
    assert nested.is_dir()
    nested.chmod(0o700)
    add_file(nested / 'layer-link')
    nested.rmdir()
    extra.rmdir()
    for field in ('owner_id', 'storage_sha256', 'filesystem'):
        changed = copy.deepcopy(marker)
        if field == 'filesystem':
            changed[field]['uuid'] = 'f' * 32
        else:
            changed[field] = 'f' * len(marker[field])
        marker_path.chmod(0o600)
        marker_path.write_text(json.dumps(changed, sort_keys=True))
        marker_path.chmod(0o400)
        refuses(inspect)
        assert json.loads(marker_path.read_text()) == changed
    marker_path.chmod(0o600)
    marker_path.write_bytes(marker_bytes)
    marker_path.chmod(0o600)
    refuses(inspect)
    marker_path.chmod(0o400)
    alias = parent / 'linked-marker'
    os.link(marker_path, alias)
    refuses(inspect)
    alias.unlink()
    if os.geteuid() == 0:
        os.chown(marker_path, 1000, 1000)
        refuses(inspect)
        os.chown(marker_path, 0, 0)
        os.chown(store, 1000, 1000)
        refuses(inspect)
        os.chown(store, 0, 0)
    marker_path.unlink()
    alias.write_bytes(marker_bytes)
    alias.chmod(0o400)
    marker_path.symlink_to(alias)
    refuses(inspect)
    assert marker_path.is_symlink() and alias.read_bytes() == marker_bytes
    marker_path.unlink()
    alias.unlink()
    os.mkfifo(marker_path, 0o400)
    refuses(inspect)
    marker_path.unlink()
    refuses(inspect)  # An attached volume must retain its exact marker.
    marker_path.write_bytes(marker_bytes)
    marker_path.chmod(0o400)
    store.chmod(0o777)
    refuses(inspect)
    store.chmod(0o700)
    parent.chmod(0o777)
    refuses(inspect)
    parent.chmod(0o700)
    lost.rmdir()
    lost.symlink_to(parent)
    refuses(inspect)
    lost.unlink()
    refuses(lambda: namespace['reusable_containers']({'container_policy': 'caller-success'}))
    assert marker_path.read_bytes() == marker_bytes

    # The preparation retry entry must enforce the policy before changing guest
    # identity, acknowledging a new receipt or replaying an old receipt. Prior
    # database/quiescence records are component inputs, not SQL qualification.
    binding = {'reservation_id': '5' * 32, 'machine_id': '6' * 32, 'root_id': '7' * 32,
               'root_guid': '101', 'guest_user': 'forge', 'guest_boot_id': 'boot', 'container_policy': policy}
    application = {'binding': binding.copy(), 'review': {'local_port': 5432}, 'container_policy': policy}
    clusters = [{'port': 5432}]
    stopped = {'schema': 1, 'binding': binding, 'clusters': clusters, 'data': {'declared': 'prior SQL proof'}}
    initial = {'schema': 1, 'binding': binding, 'clusters': clusters}
    events, records = [], {'application-clusters.json': initial, 'database-stopped.json': stopped}
    namespace['inventory'] = lambda: copy.deepcopy(clusters)
    namespace['retained'] = lambda state, name: copy.deepcopy(records.get(name))
    namespace['data_proof'] = lambda app, proof: None
    namespace['stopped_application'] = lambda *args: events.append('quiescent')
    namespace['clear_identity'] = lambda *args: events.append('identity')
    namespace['clean'] = lambda *args: []
    namespace['publish'] = lambda state, name, result: (events.append(name), records.update({name: result}))
    # Do not sync the host while testing the recipe's acknowledgement ordering.
    class PrivateOS:
        def __getattr__(self, key):
            return getattr(os, key)

        def sync(self):
            events.append('sync')

    namespace['os'] = PrivateOS()
    mismatched = copy.deepcopy(application)
    mismatched['container_policy'] = ''
    refuses(lambda: namespace['prepare_application'](None, binding, [], [], mismatched, None))
    assert not events and 'receipt.json' not in records
    private = store / 'layer-private'
    private.write_bytes(b'preserve me')
    refuses(lambda: namespace['prepare_application'](None, binding, [], [], application, None))
    assert events == ['quiescent'] and 'receipt.json' not in records
    assert private.read_bytes() == b'preserve me'
    private.unlink()

    # A rootless store must block the first acknowledgement and a completed
    # replay, just like a system store. Retained receipts are never relabelled.
    rootless = homes['login-home'] / '.local/share/containers'
    rootless.mkdir(mode=0o700, parents=True)
    rootless_file = rootless / 'private-layer'
    rootless_file.write_bytes(b'keep rootless data')
    events.clear()
    refuses(lambda: namespace['prepare_application'](None, binding, [], [], application, None))
    assert events == ['quiescent'] and 'receipt.json' not in records
    assert rootless_file.read_bytes() == b'keep rootless data'
    rootless_file.unlink()
    events.clear()
    namespace['prepare_application'](None, binding, [], [], application, None)
    assert events == ['quiescent', 'identity', 'sync', 'receipt.json']
    retained_receipt = copy.deepcopy(records['receipt.json'])
    events.clear()
    private.write_bytes(b'private after acknowledgement')
    refuses(lambda: namespace['prepare_application'](None, binding, [], [], application, None))
    assert events == ['quiescent'] and records['receipt.json'] == retained_receipt
    private.unlink()
    rootless_file.write_bytes(b'private after rootless acknowledgement')
    events.clear()
    refuses(lambda: namespace['prepare_application'](None, binding, [], [], application, None))
    assert events == ['quiescent'] and records['receipt.json'] == retained_receipt
    assert rootless_file.read_bytes() == b'private after rootless acknowledgement'
    rootless_file.unlink()

    # Root-only complete storage has no marker exception. Missing stores are
    # permitted and remain absent. Symlinks never become an empty store.
    namespace['STORAGE'] = {'filesystems': []}
    refuses(inspect)
    marker_path.unlink()
    inspect()
    store.rmdir()
    inspect()
    assert not store.exists()
    store.symlink_to(parent)
    refuses(inspect)
    os.close(parent_fd)
