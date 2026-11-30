# Somewhere VM exit receipts

New VM units retain a private exit receipt after their main process ends.
This preserves evidence that systemd can discard when it unloads an inactive
unit. A missing receipt never means exit zero.

```sh
sw-machined host runtime exit-status "$attempt_id" --output json
```

Install a service advertising `private-exit-status` before using this command.
Updating the CLI alone does not update the management service.
The read starts no VM, probes no unit and changes no retained boot record.
The request identifies one immutable attempt, not a machine's latest boot.

## Capture and identity

The retained unit runs its pinned Somewhere executable through `ExecStopPost`.
The helper receives systemd's service result, main-process exit code and status.
Those fields have separate meanings. A service result of `success` can accompany
signal termination. See [systemd's outcome variables](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#%24SERVICE_RESULT).

The helper checks its system identity, current host boot, exact unit cgroup and
executable checksum. It reads the existing immutable boot invocation outside
the guest jail. The receipt binds the attempt, machine, host boot and systemd
invocation ID. It accepts no command, guest path or caller-supplied environment.

Publication syncs a private temporary file, then renames it without replacing
an existing receipt and syncs its directory. Identical retries preserve the
original contents. A conflicting outcome cannot overwrite the first one.
The final file has mode 0400 and belongs to the system runtime.

Reads check the invocation binding, file ownership, mode, type, link count and
size. Redirected, malformed or foreign receipts fail inspection.
Payloads contain bounded outcome metadata and no guest console or command data.

## Availability and compatibility

`available: false` means the runtime has no receipt for that retained unit.
Units created before this capture path remain unavailable. A new unit that
has not stopped has no receipt either. An interrupted or failed capture cannot
silently become a successful exit.

A recorded receipt can lack main-process code and status if systemd never
identified the process. The API preserves that distinction. `exited` with
status `0`, `killed` with a signal and an unknown outcome remain separate.

Capture belongs to the independent VM unit and survives management restart.
Its read remains useful after systemd discards the inactive unit's live state.
The original exit-capture change used schema 17 and added no durable JSON
fields to the boot journal. Sealing reservations now require schema 18. Existing opaque unit definitions retain their original helper
paths and behaviour.

## Sealing limits

An exit receipt records a process outcome. It does not prove application
consistency or a clean filesystem. Firecracker's [exit-code and vCPU handling](https://github.com/firecracker-microvm/firecracker/blob/v1.17.0/src/vmm/src/lib.rs)
can report a successful VMM exit after a guest reset. Guest shutdown must also
complete the required storage boundary.

[Sealing reservations](../bases/builder-seals.md) now provide durable
command and boot exclusion. [Checked capture](../bases/builder-capture.md)
now requires bound guest preparation, non-forced exit evidence and supported
clean ext4 shutdown metadata before preserving an immutable root checkpoint.
A forced stop, guest connection failure or absent receipt cannot satisfy those
gates. Application-base verification remains open in the
base design.

Source tests exercise atomic publication, conflicting outcomes, invalid values,
the protected Unix read, immutable journal behaviour and rejected foreign or
mutable evidence. Native capture passed on the dedicated disposable builder.
Receipts survived management restart and systemd unit unloading.
An abrupt guest reset produced exit zero while its disk required journal
recovery. A later graceful shutdown cleared that requirement.
The native record
separates those checks from the remaining base-publication gates.
