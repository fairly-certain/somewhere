# Cancelling an unfinished portable restore

Registry schema 51 adds `portable-restore-cancellation` to the Linux host runtime.
Cancellation stops and retires an unfinished destination, removes its owned extraction files and retains the original imported backup.
It also handles restores that failed before defining a machine.
This implementation has source tests. Actual multi-disk native cancellation remains unqualified.
The installed reboot experiment stays pinned to schema 43.

```sh
sw-machined host runtime cancel-portable-restore "$restore_id" \
  --request-id "$cancellation_request_id" --output json
sw-machined host runtime portable-restore-cancellations --output json
```

Use a separate stable cancellation request ID containing 32 lowercase hexadecimal characters.
Retry with the same restore, request and force policy after interruption.
`--force` permits forced retirement of the isolated guest. It does not bypass backup or ownership checks.
The Unix peer supplies the actor. A different actor or request cannot adopt the operation.
The client checks the capability before requesting cancellation.

## Authority and recovery

Cancellation interrupts its own active restore and waits for that owner to save its last acknowledgement.
The operation then retains the original restore bytes and their digest before destructive work.
A database trigger freezes that record. Cancellation never marks an incomplete restore ready or removes its protected purpose.
Ordinary starts, commands and storage preparation remain blocked permanently for that destination.
The original restoration request cannot resume after cancellation starts.

The runtime independently checks the retained imported archive before acknowledging permission to destroy the destination.
A missing or damaged backup keeps the operation pending and preserves its destination and extraction.
The force option cannot change this rule.
Cancellation revokes future allocation reservations because the stopped restore cannot allocate or copy more disks.

The existing destruction owner freezes every actual allocation, including a volume whose creation reply or GUID acknowledgement was lost.
Planned destination IDs without allocation journals are not native objects.
The same cancellation request owns process retirement, jail cleanup, networking, disks, accounts and namespace release.
Its destruction reservation cannot be abandoned. A changed force policy cannot cross the process retirement boundary.
Unknown processes, foreign resources and failed inactivity checks retain the operation for inspection.

## Extraction cleanup

After destination retirement, the file owner reviews the restore's private directory before removing any entry.
The accepted paths come from the extraction producer and original archive members.
They include interrupted metadata initialisation and partial extraction.
No caller supplies a deletion path.

The review records inodes, ownership, permissions, mount identity, file sizes and byte hashes.
It refuses unknown paths, symlinks, hard links, substituted files and objects on another mount.
Each removal rechecks the remaining graph and records its acknowledgement separately.
A lost deletion reply can recover absence after syncing the parent directory.
Changed or unexpected objects remain for inspection.

One cleanup call can retain up to 64 read-only descriptors with kernel read leases.
It reuses a content digest only while the lease remains held and the file identity and change timestamps match.
A pending lease break causes refusal before deletion. Notification ownership is cleared only on that descriptor; the runtime polls its lease state.
Filesystems without lease support retain full byte checks. An existing writable descriptor also forces that fallback.
The namespace is checked again for each removal, and the target receives its own full content check.
All retained descriptors and leases are released when the call ends. Retries and manager restarts begin with a fresh cache.

Cleanup removes only that restore's stage. It preserves the original import, checked artifact store, source VM and sibling destinations.
Before machine creation, the final cancellation transaction releases only its own reserved name.
After machine creation, the normal retirement owner releases that machine's name and numeric identities.
Historical restore names do not prevent a new restore from claiming a released name.
Completed replay checks retained receipts without inspecting identities that a replacement machine may now own.

## Evidence and remaining work

Source checks use real Unix requests, SQLite and private filesystem effects with doubled VM, account, storage and network effects.
The complete flow interrupts an active allocation after its native creation, recovers lost storage removal acknowledgement and restarts the manager owner.
It also retires an isolated boot that never completed identity activation.
The checks preserve the original archive, restore history and a running sibling with its own data volume.
Separate checks cover immutable cancellation, blocked retries, changed request policy, file substitutions, lost file acknowledgements and name reuse.
Private filesystem checks exercise competing writers, pending lease breaks and fresh byte validation after retry, including the writable-descriptor fallback.

Actual ZFS/KVM cancellation, application recovery, storage pressure and coordinated reboot still need native qualification.
Complete independent clones, application bases, normal backend integration and fleet conversion retain their original gates.
This operation does not authorise source retirement or Incus removal.


Portable restoration retains its full source-member check before native copy.
The copy owner receives that approved checksum and hashes the complete flushed destination against it before acknowledgement.
It does not hash the same source a second time inside that copy. Unknown-digest checkpoint and export callers still derive their source digest and verify the complete destination.
All zero-range replacement, short-read, cancellation, ownership and fresh destination verification checks remain in force. The full-size lifecycle fixtures continue exercising real copies and independent content comparisons.
