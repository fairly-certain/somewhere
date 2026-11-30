# Complete disk and RAM lifecycle

Schema 47 adds the Linux runtime capability `multi-disk-lifecycle`.
It connects [published storage layouts](storage-layouts.md) to cold and bootstrap
launch, paired suspension, resume and checked destruction. It uses the existing administration API.
The installed reboot fixtures remain pinned to schema 43. Source checks do not qualify real
additional-volume allocation, KVM guest use, application recovery or host reboot.

## Administration

Prepare the root and every [data volume](data-volumes.md), then publish their complete
ordered layout on a disposable stopped machine. An unselected or incomplete allocation excludes boot.

```sh
sw-machined host runtime storage-head "$machine_id" --output json
sw-machined host runtime start "$machine_id" --request-id "$start_request_id"
sw-machined host runtime suspend "$machine_id" --request-id "$suspend_request_id"
sw-machined host runtime suspensions --output json
sw-machined host runtime disk-generations --output json
sw-machined host runtime resume "$machine_id" --request-id "$resume_request_id"
```

Each operation needs its own stable request ID. Retry an interrupted request unchanged.
The data volumes remain unformatted. These commands do not select filesystems or install guest mounts.
Conversion and provisioning must establish and verify those mounts separately.
No command accepts an arbitrary host device path.

## Frozen launch storage

Launch admission checks the complete ready allocation set and native inventory.
It records the immutable layout reference and a SHA-256 digest in the launch row before execution.
Retained readers compare the payload with those SQL bindings before filtering or lifecycle decisions.
A later layout selection cannot reinterpret an earlier boot. A preparing cold intent may acquire its
first binding while becoming planned; an executable launch cannot replace that selection.

One mapper derives all ordered Firecracker drives, jailed paths, block nodes and unit permissions.
The root remains `root` at `/root.disk`; data drives use `data-<volume-id>` at `/data-<volume-id>.disk`.
Every volume is independently owned, writable and uses the existing Writeback policy.
The native launcher opens each checked volume and verifies its GUID, capacity and ownership.
Every jail node must match that opened device's block identity, exact owner, mode and single link.
Only a matching node left root-owned by interrupted creation can finish its ownership change.
Symlinks, hard links, substituted devices and foreign owners refuse preparation.

## Capture and publication

Suspension reserves its original launch and full layout before pausing and capturing RAM.
The checked Firecracker configuration must contain exactly the original ordered drives and paths.
Complete-layout artifacts use format 2 and bind the layout digest in snapshot compatibility.
Earlier single-root artifacts remain format 1, with their original representation.

After durable RAM capture, the source is terminated and proven inactive. The existing
[complete disk-generation owner](disk-generations.md) reserves and checkpoints every
layout member. Its suspension owner is immutable; a standalone checkpoint request cannot acquire
or replay that progress. Each snapshot GUID is acknowledged before proceeding to another member.
A partial set retains captured RAM and writer exclusion, without publishing a root-only substitute.

Publication rereads the complete ready disk generation and original launch. One SQLite transaction
inserts the saved pair and marks the suspension ready. The saved row references either the earlier
root checkpoint or the complete disk generation, never both. A complete pair must reference a ready
disk generation owned by that same suspension and captured layout. Failed publication and lost
HTTP replies recover the same set; retry does not capture new RAM or repeat acknowledged snapshots.

## Resume and retirement

Resume preserves the complete original attachment order, paths and layout digest.
It checks every volume and snapshot identity, capacity and unchanged block contents before initial
preparation, again before loading RAM, and again before granting CPU execution.
Native inspection checks both newly written and removed referenced blocks. It never rolls back,
repairs or replaces a changed volume. A mismatch retains recovery data and execution exclusion.
There is no automatic cold fallback.

The existing single-consumer execution authority also applies to complete disk/RAM pairs.
A lost execution reply can reattach only that consumer; another request cannot replay consumed RAM.
Clock and guest identity checks remain required before readiness.

Destruction freezes all data allocations, complete and partial disk generations, captures and restore
mappings. Its checked graph removes snapshots before volumes. Jail cleanup accepts only block aliases
declared by that launch's frozen mapping. Earlier root-only launches gain no data-node removal authority.
Historical receipts and execution grants remain readable after physical retirement.

## Verification and remaining work

Source tests use real Unix requests and SQLite with doubled VM and storage effects. They cover
multi-disk cold and bootstrap execution, lost native and HTTP acknowledgements, failed pair publication,
manager restart, one-time execution and destruction of partial disk/RAM captures. Changes to the root
or either data disk at each of the three restoration boundaries prevent CPU execution and retain state.
Schema-46 fixtures retain earlier root/RAM and standalone complete-disk receipts and standalone backups.

A private copy of the installed schema-43 registry upgraded to schema 47 on 30 October 2026.
All 54 earlier tables retained their rows and stored bytes. The new readers accepted 42 machines,
192 launches, 11 suspensions, 15 destruction reservations and 13 storage cleanups. Earlier launch
layout bindings stayed null and saved pairs remained root-only. The standalone schema-43 backup
passed integrity and reference checks. A separately built schema-46 writer refused empty private
schema-47 state without changing database bytes or creating a socket. No service was updated.

Native command-contract checks use a fake runner for per-volume GUIDs, writes, removals and snapshot
replacement. Private filesystem tests also exercise real block-node creation and ownership checks as
root using O_PATH inode handles, without opening any device driver or changing /dev, ZFS or VMs.
These are distinct from real multi-disk guest qualification, which remains required.

Complete clones, application-base publication, portable all-disk export and restoration, generation
retention operations, mount recovery and normal Somewhere backend integration remain unfinished.
The runtime continues to refuse root-only portable accounting for machines with data allocations.
Maximum-volume boot and suspend/resume must also be qualified on the pinned native VMM.
No existing Incus machine has been converted by this source change.
