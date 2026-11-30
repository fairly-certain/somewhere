# Fresh builder storage

Registry schema 54 adds `builder-storage-preparation` to the Linux runtime.
It creates a fresh protected builder, prepares its complete disk set and checks its mounts after a cold reboot.
This is source implementation and test evidence. Actual KVM/ZFS qualification remains pending.
The installed reboot experiment remains pinned to its earlier runtime.

## Create and inspect

Select retained image, kernel and VMM manifests with the explicit resource limits:

```sh
sw-machined host runtime prepare-builder app-builder \
  --request-id "$builder_request_id" \
  --cpus 4 --memory-mib 8192 --disk-gib 30 \
  --image-sha256 "$approved_image_sha" \
  --kernel-sha256 "$approved_kernel_sha" \
  --vmm-sha256 "$approved_vmm_manifest_sha" \
  --data database=30 --data containers=30
sw-machined host runtime builder-storage --output json
```

Omit `--data` for an explicit complete root-only layout.
The supported data roles are `database` at `/var/lib/postgresql` and `containers` at `/var/lib/docker`.
One embedded profile supplies the role paths and service exclusions to the host and guest recipe.
These paths, disk IDs and filesystem UUIDs cannot be supplied independently by callers.

Keep the same request ID and specification for retries.
The operation creates its own machine and refuses an existing machine name, including another protected builder.
It cannot format an existing builder or ticket VM.
The existing root owner clones the selected bootstrap image. The formatter never formats that root device.

## Allocation and exclusive boots

One transaction reserves the machine, complete ordered disk plan and filesystem UUIDs before native allocation.
Existing root/data owners retain every physical acknowledgement, including uncertain creation results.
The operation checks RAM before allocating disks and admits memory again at actual launch.
The first check does not reserve RAM during disk preparation.

Normal execution, public disk preparation and ordinary guest streams remain excluded until the operation completes.
The two preparation boots have no network interface.
Their [systemd kernel arguments](https://www.freedesktop.org/software/systemd/man/latest/kernel-command-line.html)
mask the profile's database and container units from boot.
The guest checks those masks and refuses active writer processes or open data-device writers.
Normal application boots after readiness omit the preparation masks.
The builder purpose continues to block ordinary credential delivery.

The pinned recipe checks [native-to-guest disk identities](../storage/storage-identities.md) before formatting.
It refuses partitions, foreign mounts, existing signatures and nonempty target directories.
A durable guest intent precedes each format command.
Only the retained ext4 UUID and a clean filesystem check can acknowledge an uncertain successful format.
An ambiguous partial format requires inspection or explicit destruction. Retry does not silently run mkfs again.

Every filesystem must exist before the recipe publishes fstab entries.
It then mounts the owned devices and writes checked volume markers.
The second cold boot checks persistent mounts without creating filesystems, mounting missing devices or repairing fstab.
A failed check retains its journal and disks.
Unexpected VM death can create another boot epoch only after positive native inactivity.
Completed replay returns historical metadata without guest or native work.

## Destruction and sealing

Explicit destruction cancels only this builder's active worker and waits for its final acknowledgement.
The existing process, file, network, storage and account owners retire every actual allocation.
This includes uncertain allocations and an isolated VM that has not reached guest control.
Retained requests cannot recreate retired resources.

The legacy sealing path captures only a root checkpoint.
It refuses these builders when they have data disks, even if an administrator unmounts those disks.
Complete application preparation, sealing, candidate verification and publication remain the next owners in the
complete builder plan.
Storage readiness does not certify application builds, local databases or reusable credential-free contents.

## Evidence

Unix/SQLite tests exercise atomic plans, lost acknowledgements, manager restart, distinct cold boots and normal boot admission.
They also exercise cancellation and cleanup while an unrelated VM remains running.
The lifecycle tests double native allocation, VM execution and guest results.
The shipped Python recipe has separate tests using real private ext4 images, fsck, signatures and durable journal files.
Those tests model guest ownership, mounts and systemd behaviour.
They do not qualify actual device mapping, boot masks, storage pressure or application data on KVM/ZFS.


New reusable builders require [image admission](reusable-images.md) before definition or disk allocation.
Schema 66 retains the approved manifest and selected policy in the immutable creation request.
Historical requests remain replayable, but an older builder without image admission cannot start a new public build.
The image producer must still be run and qualified separately. This rule grants no application-base publication authority.
