# Complete builder preparation

Registry schema 55 adds `complete-builder-preparation`. It extends the existing held sealing reservation and fixed guest preparation recipe to builders created by [fresh storage preparation](builder-storage.md).

Start the ready builder through its ordinary application boot, then reserve its exact current layout:

```sh
sw host runtime reserve-builder-seal MACHINE_ID \
  --request-id REQUEST_ID --storage-layout-id LAYOUT_ID
sw host runtime prepare-builder-seal RESERVATION_ID
```

Use the existing application preparation command with its checked public sealing inputs when preparing application data. Generic preparation does not certify application data. The request cannot select mount paths, filesystem UUIDs or device serials. The runtime derives those from the retained builder plan and the bound running boot.

The held reservation freezes the builder, complete layout and filesystem plan in one transaction. It excludes guest streams and new boots. The legacy reservation API continues to refuse builders with data disks. A changed expected layout or a replay through the other reservation variant fails.

Before guest effects, preparation retains all current native device serials and the complete mount contract. The fixed recipe checks each whole ext4 device, capacity, serial, filesystem UUID and declared mount role. It rejects missing, foreign, nested, read-only or redirected persistent mounts. It repeats those checks after stopping database and container writers. Unmanaged known writers and writable descriptors on data filesystems also prevent acknowledgement. Declared credential checks run against this checked mounted graph; this is not an exhaustive scan for secrets embedded in arbitrary database or container contents.

Application preparation delivers the same full contract with its pinned verifier. That selected executable binds the contract digest into the parent recipe. Existing database and routing receipts remain child evidence; they do not become complete snapshot certificates. Native identities and boot provenance are checked again before the runtime publishes preparation.

Failed or lost replies retain planned intent and exclusion. Retry keeps the original contract. A completed receipt replays from metadata after a management restart or source upgrade, without running a newer recipe or requiring its stopped guest. Abandonment requires positive inactivity and unchanged ownership of every disk.

The result is a prepared, still-held builder. Schema 56 adds [complete immutable capture](complete-capture.md). Candidate clones, application verification and publication remain unfinished. The root-only capture API refuses these reservations. Do not unmount data disks or manufacture a root checkpoint to bypass that boundary.

Source verification uses real Unix/SQLite, lost acknowledgements and restart recovery with doubled native/guest effects. The shipped mount checker also runs over private ext4 image identities with a modelled guest namespace. These checks do not qualify actual KVM/ZFS mapping, native application preparation or fleet conversion. The installed schema-43 runtime and reboot fixtures remain pinned.
