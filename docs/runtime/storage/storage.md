# Somewhere-owned Linux storage

The host runtime can now prepare a separate ZFS pool for Firecracker storage.
This source implementation has not passed live ZFS or KVM qualification.
[Bootstrap root preparation](disks.md) now has its own journal.
See [application base clones](../bases/application-publication.md#published-ticket-clones) and the [disk and RAM lifecycle](multi-disk-lifecycle.md) for operations that build on this storage. Each guide describes its qualification scope.

## Review and apply

Use an installed management service that advertises `owned-storage` in
`sw-machined host runtime status`. CLI updates do not update that pinned service.
Review the [management installer](../prerequisites.md#inspect-the-candidate-before-installing-it) before an
upgrade. Activate `sw-admin` through a fresh login session when necessary.
The service requires the host mount namespace and native OpenZFS tools.

```sh
sw-machined host runtime storage init --capacity-gib 512 --state-quota-gib 256
sw-machined host runtime storage status --output json
```

The first command reviews the proposed setup without recording intent or
creating resources. Add `--apply` to prepare that reviewed configuration.
A fresh Somewhere registry provisions a ZFS pool named `somewhere` in a private backing directory. Existing Somewhere storage records created before the pool name was recorded keep their `forge` pool. On a host that also ran the legacy Forge runtime, fresh Somewhere storage can be prepared alongside the legacy pool.

Requests cannot select a host path, existing device or another pool. An unrelated pool with the selected name causes setup to fail.

Capacity defaults to 512 GiB. The saved-state quota defaults to half the capacity.
The initial space check requires the full backing capacity plus 64 GiB of host
headroom. The backing file stays sparse. This check reserves no physical space.
Later host writes can reduce available space. Volume and snapshot admission
must check both the pool and its backing filesystem before writing.
This setup step does not change any machine's CPU or RAM limits.

## Ownership and layout

The service generates a storage ID before creating resources. It stores the
backing file beneath its own state directory, outside Incus:

```text
/var/lib/sw-machined/storage/pool-<storage-id>.img
```

The file uses mode `0600`. Its directories use `0700`. The runtime records its
device, inode and apparent size before creating the pool. It rejects redirected,
linked, replaced or unrecognised files. It does not truncate unknown data.

Pool topology checks compare the complete configured backing path with `zpool
status -P`. They leave symbolic-link resolution to the checked filesystem
boundary above. Older [libzfs path resolution](https://github.com/openzfs/zfs/blob/zfs-2.2.2/lib/libzfs/libzfs_pool.c)
can truncate a successfully resolved name to 63 bytes with `-L`.
This appeared during native qualification because the root service could
traverse the private backing directory while an ordinary host user could not.
Somewhere also clears ambient ZFS display flags that could replace paths with
resolved names or GUIDs. Exact file, topology and pool ownership checks remain
required before recovery or preparation.

The pool has a local Somewhere ownership marker. The service checks its GUID and
requires exactly the recorded backing file. It uses no forced create, takeover,
transaction rewind or automatic destruction. Import searches only that file.
A recorded pool imports by GUID. The private pool uses no shared cache file.

The pool contains these owned filesystem datasets:

| Dataset | Purpose | Host mount |
| --- | --- | --- |
| `somewhere/images` | Future immutable image volumes | None |
| `somewhere/machines` | Future writable VM volumes | None |
| `somewhere/states` | Future private saved-state files | Private storage directory |

Each dataset has a local role marker and a recorded GUID. The runtime rejects
a replacement dataset even when it has the same name. It checks the visible
saved-state mount against the kernel's mount ID and expected ZFS source.
An ordinary directory cannot satisfy that check. Existing files beneath an
unmounted path prevent mounting over them.

The pool preserves normal synchronous-write behaviour, enables LZ4 compression, and enables `autotrim=on` for newly created pools so deleted VM and snapshot blocks are reclaimed from the sparse backing file. Existing pools imported by GUID are never mutated automatically; `sw doctor` warns when an existing pool has `autotrim=off` and reports reclaimable host space.
Host execution, device access and set-ID behaviour stay disabled for these
filesystem datasets. Guest ext4 filesystems will remain raw block data.
The host must not mount a converted guest filesystem to inspect its contents.

## Recovery and observation

Setup records `planned`, `backing-ready`, `pool-ready` and `ready` phases.
The journal commits intent before mutation and observed identity before the
next phase. Interrupted setup retains its file and pool for recovery.
A retry keeps the original storage identity and configuration.
Changing that configuration under the same intent fails.

Startup recovery checks the recorded resources and can import or mount them.
It refuses a missing dataset after setup completed. It must not replace lost
saved data with an empty dataset. A failed native operation leaves a stable
error code. A failed journal write prevents further setup effects.

Status reads never import a pool or wake a guest. They distinguish recorded
setup progress from a current pool observation. ZFS free space describes the
pool's internal capacity. It does not guarantee free space on the host.

The current registry schema is 15. The storage journal requires schema 5 or later. The service creates a standalone private
backup before upgrading an older registry. Preserve the complete state and
account for later changes before any [registry rollback](../artifacts.md).
Pool setup is neither a portable VM backup nor proof of source conversion.

## Qualification still required

Tests cover real SQLite recovery and Unix requests. Native filesystem tests
cover private sparse files, link rejection and replaced inodes. Command tests
check the OpenZFS boundary through recorded responses. Those responses do not
prove that a real pool creates, imports or mounts successfully.

Qualify the implementation on disposable native storage before using it for
VMs. Check ownership refusal, interrupted setup, disk pressure and service
restart. Check the host's ZFS import prerequisites and reboot recovery too.
Then test writable image clones, guest flushes and PostgreSQL durability.
Complete the migration gates
before converting or retiring any source machine.
