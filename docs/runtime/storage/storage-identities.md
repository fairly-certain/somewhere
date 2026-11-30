# Guest disk identity checks

Registry schema 53 adds `guest-storage-device-identities` to the Linux runtime.
New complete clone and portable restore activations check each guest disk against its checked native backing node.
This covers an explicit complete root-only layout and layouts with up to fifteen data disks.
It closes the capacity-only check's gap: two equal-sized disks can appear in the wrong order without changing capacity observations.

## Native and guest binding

The launcher uses the existing ordered storage mapper and checks each ZFS volume's owner, GUID, capacity and writable state.
It checks the jailed node against that opened volume.
It also checks the host boot, running VMM, process and systemd invocation.
This observation creates no disks or jail nodes.

The pinned [Firecracker 1.17.0 implementation](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/src/vmm/src/devices/virtio/block/virtio/device.rs)
derives a block serial from its backing file's device, special-device and inode numbers.
It concatenates their decimal values and truncates the result to twenty bytes.
The configured drive identifier is not this serial.
Somewhere therefore inspects the private jail node's metadata.
The host `/dev/zvol` node has a different inode.

These serials can collide and can change between cold launches.
Somewhere refuses repeated serials within the selected set.
It does not use a serial as a persistent volume identifier.
The observer rejects RAM-restored launches because their saved device identity needs a separate binding.
It also refuses an unrecognised VMM version rather than assuming the same serial algorithm.

The fixed guest recipe compares every expected serial with the guest's sysfs value.
Linux exposes this value through the [virtio block serial attribute](https://github.com/torvalds/linux/blob/v6.18/drivers/block/virtio_blk.c).
The recipe still checks the exact disk set, capacities, declared local mounts and their block ancestry.
The host observes native identities again after the guest result.
A changed set, unknown serial or mismatched receipt retains the activation stage for inspection or retry.
It cannot publish readiness.

## Receipts and compatibility

Storage-check receipt format 2 retains the ordered serials alongside the existing layout, guest boot and invocation binding.
New client clone and complete portable restore requests require the capability before creating an operation.
Listing historical records remains available without that new capability.

Schema upgrades preserve earlier receipt bytes and create the existing standalone registry backup.
Historical storage checks omit the format and serial fields.
They remain historical capacity/mount evidence and do not become format-2 proof during replay.
A completed replay performs no guest or native work.
Somewhere refuses unknown receipt formats and mixed legacy/serial representations.
An older service writer must refuse schema 53 before opening its administration socket.

## Qualification and builder work

Source checks exercise the shipped Python recipe against private sysfs and mount fixtures, including equal-sized swaps and serial collisions.
Real Unix/SQLite lifecycle checks use doubled native and guest effects.
They exercise refusal before guest contact, a native identity change during the check, retained retries and legacy receipt recovery.
Metadata vectors check the pinned upstream serial algorithm.
These checks do not qualify actual KVM/ZFS disk mapping or application storage.

Actual equal-sized native disk mapping and complete application builders remain open gates.
The complete builder design describes allocation, formatting, writer exclusion and publication ownership.
This change adds no formatting API and does not update the installed runtime.
