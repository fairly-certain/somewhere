# Portable VM restoration

The restore owner creates a fresh destination from a retained portable import.
It requires registry schema 31 and the `portable-backup-restores` capability.
Legacy archive schema 1 accepts one root volume aligned to whole GiB.
Registry schema 50 adds [complete restoration](complete-restores.md) for
archive schema 2 through the same owner and commands. Its additional capability is
`portable-complete-restores`. Actual multi-disk native recovery remains unqualified.

```text
sw-machined host runtime review-portable-restore IMPORT --output json
sw-machined host runtime restore-portable-backup IMPORT \
  --name NEW_NAME --request-id REQUEST_ID --output json
sw-machined host runtime portable-restores --output json
sw-machined host runtime stop-portable-restore RESTORE --output json
```

The request ID contains 32 lowercase hexadecimal characters. Retain it and retry
with the same import and name. The runtime scopes requests to the local actor.
The archive stays private and intact throughout restoration.

The runtime records intent before extraction. It checks published extraction
bytes again after a lost acknowledgement. Embedded boot bundles pass through
the existing artifact importer and approved executable catalog.
A checksum alone cannot authorise a host executable.

Machine creation and its restore ownership commit together. The destination keeps
the archived CPU and RAM limits. It has a fresh name and runtime identifiers,
with explicit import provenance. It does not pretend to be a captured base.
Ordinary starts, commands, credentials and checkpoints remain fenced.

The disk owner prepares an owned destination and copies every logical root byte.
A complete readback must match the retained member digest before any boot.
Legacy retries compare the source and destination again. Complete restores retain
per-member copy acknowledgements and inspect the selected destination identities. The host never mounts or parses
the copied guest filesystem.

## Identity and access

The first boot has no NIC. A fixed recipe checks the current boot binding and
archived source identifiers. It installs service gates and stops known writers.
It retains generated source identities in a private guest journal before
retiring them. Its path list excludes homes, user SSH keys, private configuration,
repositories, databases and container storage.

A separate cold boot must follow preparation. The existing identity owner then
creates and checks fresh machine and SSH server identities. The host checks that
the old identities differ. It requires a positive graceful stop before recording
`ready` and releasing ordinary machine operations. Complete restores also require
a boot-bound device and declared local-mount check before the graceful stop.

A ready result proves this controlled restore sequence. Normal networked boot,
application recovery and complete development workflows still need verification.
The archive and extraction remain available for recovery and later checked cleanup.

<a id="normal-forge-workflows"></a>

## Normal Somewhere workflows

Schema 70 adds explicit application admission after the restore reaches `ready`:

```sh
sw-machined host runtime admit-application-restore RESTORE_ID
sw-machined host runtime application-restores --output json
sw --backend firecracker machine list
```

Admission is retained by restore and destination identity. Repeating the same
restore ID is safe. Only the restore owner can admit it. An unfinished restore
cannot enter the application inventory. Completing a recovery test alone leaves
it outside normal provisioning and bulk actions. Admission does not certify
source conversion or application behaviour.

## Failures and recovery limits

The runtime retains an incomplete destination and its archive on failure.
Inspect the stage before retrying the same request. Schema 51 also supports
[explicit cancellation](restore-cancellation.md), retaining the imported backup while retiring the unfinished destination.
The dedicated stop command
can stop an isolated recovery boot. `--force` retains incomplete restoration.
A failed observation does not prove that the guest stopped.

The identity recipe has a retained fingerprint. A pending operation requires a
compatible recipe. A stopped or replaced boot cannot impersonate its predecessor.
Recovery across host reboot, forced interruption, storage pressure and all lost
acknowledgement boundaries still needs complete native qualification.
These remaining gates do not authorise source retirement.

The full replacement plan
also requires real application recovery, complete volumes and lossless conversion.


## Native qualification

The 29 October qualification
records actual incomplete-copy interruption, same-destination recovery, isolated
identity boots and normal networked boot. A separate 50 GiB application restore
preserved 54 repository records and a complete SQL data dump.
Its offline MIS build, frontend dependency installation, TypeScript, browser login,
learner request and actual photo GET passed. Frontend lint kept its existing failures.
The runtime delivered temporary QA credentials only after the initial data comparison.
The checker removed them after testing. Normal credential synchronisation still needs backend integration.
The record retains source-test scope, failed harness assumptions and the remaining
volume, service-profile, workflow and reboot gates.
