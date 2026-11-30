# Bootstrap root disks

The Linux runtime now implements an immutable image volume and independent
writable root clones. It journals preparation and checks storage identities.
Native ZFS, block-device and VM boot qualification remain outstanding.
This implementation does not convert existing Incus machines.

## Prepare and inspect

Use a management service that advertises `root-disks`. Prepare
[owned storage](storage.md) and import the checked artifacts first.
Create a [bootstrap definition](../../../runtime/internal/machined/README.md#define-a-bootstrap-machine) with explicit
CPU, RAM and disk limits. Then prepare its root by machine ID:

```sh
sw-machined host runtime prepare-disk "$machine_id"
sw-machined host runtime disks --output json
```

Preparation does not start a VM. It retains the requested disk capacity and
leaves the machine's CPU, RAM, guest account and identity unchanged.
The API accepts no disk path, block device or replacement executable.

The inventory shows image templates and root preparation records. These reads
never create resources, import a pool or wake a guest. A `ready` disk record
means that preparation completed. It does not prove current application health
or a successful guest boot.

## Image copy and clones

The runtime selects the retained image pinned by the machine definition.
It creates one sparse image zvol per pool and image manifest. Its local markers
bind the storage owner, resource ID and image identity.
The runtime records the zvol GUID before copying any bytes.

The copy checks the source hash while writing and checks destination bytes by
readback. It clears and checks alignment padding. Data stays raw block data.
The host never mounts the guest filesystem. A failed copy retains an unfinished
volume and cannot publish a clone source.

New launch configurations explicitly select Firecracker `Writeback` caching,
which advertises guest flush support and translates flushes into host fsync.
The default `Unsafe` mode ignores guest flushes. See the
[pinned block-device contract](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/docs/block.md#caching-strategy).
This configuration choice still needs native guest and database durability checks;
a passing configuration test does not prove durable application writes.

After the checked copy commits, the runtime makes the image volume read-only.
It creates and records the `bootstrap` snapshot. New machines clone that
snapshot with their own writable volume and GUID. The source image remains
immutable. Root clones retain the exact snapshot origin identity.

The runtime records a clone's GUID before expanding its block capacity.
It refuses shrinking, an unexpected GUID, or another snapshot origin.
The [guest growth service](../../../clients/cli/pkg/assets/runtime/image/grow.sh) expands
ext4 inside the guest after boot. Host preparation does not run a guest
filesystem repair or resize command.

Native copying accepts only a whole ZFS block device. It holds the descriptor,
checks capacity and asks the installed OpenZFS `zvol_id` helper for its identity.
It checks the device node again before changing permissions or writing.
The native driver requires `/lib/udev/zvol_id` on the Ubuntu host.
Live qualification must check that host prerequisite too.

## Journal and recovery

| Resource | Preparation phases |
| --- | --- |
| Image template | `planned`, `created`, `copied`, `ready` |
| Root disk | `planned`, `cloned`, `ready` |

Each phase commits observed identity before the next mutation.
Concurrent retries keep one template and one root per machine.
Failures preserve resources and their original IDs.
A failed journal write stops later native effects.

Startup marks unfinished preparations as interrupted. It does not copy or
replace disks before opening the management API. An explicit retry resumes
from recorded progress and checks retained native identities.
Completed templates are never populated again. Completed roots are only
inspected on retry. A lost or changed root is not replaced with an empty disk.

Schema 6 adds template and root records. Foreign keys keep their image artifacts,
pool and machine references alive. An older registry receives a private,
standalone backup before the upgrade. Preserve the full current state before
considering [rollback](../artifacts.md).

These bootstrap records are not suspended disk generations or portable backups.
Application base generations, converted roots and extra writable volumes need
their own checked source and lifecycle operations. RAM snapshots must bind every
persistent disk to the same paused capture boundary.

## Verification limits

Tests cover real SQLite publication, interrupted preparation and Unix requests.
Byte tests cover source changes, padding and independently corrupted readback.
Command tests check ZFS arguments through recorded responses.
They do not prove native clone behaviour or write isolation between real VMs.

No test copies a full-size prepared image; the opt-in test that did was removed on
18 November 2026, since nothing ran it.
Qualify actual zvol creation, copying, cloning, independent writes and restart
recovery on disposable native storage. Check guest growth and PostgreSQL flush
behaviour before moving to the migration gates.
