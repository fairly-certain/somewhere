# Builder sealing reservations

A sealing reservation excludes new Somewhere guest commands and boots for one dedicated
builder. It binds the current boot and root before guest preparation starts.
It does not certify clean data, complete shutdown or publish an application base.

The service must advertise `builder-seal-reservations`. Updating the CLI alone
does not update the installed service. These diagnostic commands require the
local runtime administration socket.

```sh
sw-machined host runtime reserve-builder-seal "$builder_id" --request-id "$request_id" --output json
sw-machined host runtime builder-seals --output json
sw-machined host runtime stop "$builder_id" --output json
sw-machined host runtime abandon-builder-seal "$reservation_id" --output json
```

The request ID is stable lowercase hexadecimal with 32 characters.
An identical request returns the original reservation. It cannot select a later
boot or re-establish an abandoned reservation. A different builder under that
request is a conflict. An ordinary ticket cannot reserve sealing.

## Exclusion and retained evidence

Reservation requires a recorded ready root and running builder with guest
control readiness. It retains the machine definition, root GUID and capacity,
attempt, host boot, guest boot and systemd invocation. It performs no guest
command, disk write, scrub, shutdown or snapshot.

Command admission reserves a stream before opening its native socket.
Opening or established streams prevent sealing reservation. Failure and close
release admission exactly once. A slow connection does not hold the lifecycle
lock while another machine stops.

The same lock commits sealing exclusion. The held row then rejects new guest
streams, cold preparation and canary activation. Credential delivery also keeps
its existing builder prohibition. Administrative stop uses the runtime's bound
control path and remains available. A manager restart retains the held row.
No passive query starts a machine or releases the reservation.

Schema 18 adds the reservation table and foreign keys to its machine, root and
boot. Upgrade writes a private standalone backup before changing the schema.
Existing definition, root, boot and checkpoint receipts retain their bytes.
Older writers must refuse schema 18. Record readers check JSON identities
against their SQL keys. Damaged evidence for one builder blocks its admissions.
It does not block an unrelated machine's admission.

## Abandoning incomplete work

Abandonment requires a terminal retained attempt and positive native inactivity.
It checks the original boot identities and unchanged machine/root records.
The shared lineage owner checks retained artifacts, sealed template identity
and native root ownership before releasing exclusion.
An unknown process state, changed disk or failed journal update keeps it held.
Native checks do not hold the lifecycle lock while unrelated machines stop.

Abandonment records its operator and preserves history. An identical retry
returns the same abandoned receipt. Further preparation requires a new boot and
reservation request. The current implementation has no completed-seal state.
Committed capture intent now retains permanent exclusion, including during retry.
The [capture operation](builder-capture.md) owns that boundary.
Abandonment applies only before such intent exists.

## Remaining sealing work

Stream closure cannot prove that detached jobs or SSH sessions stopped.
[Bound guest preparation](builder-preparation.md) now stops
declared writers, checks credential stores and clears clone identity. Its
receipt binds the reservation, original boot and root. Checked capture now binds
non-forced exit evidence and clean ext4 shutdown metadata to an immutable
checkpoint. Independent application-base verification remains open.
An [exit receipt](../execution/exit-status.md) alone cannot
establish that boundary. An abrupt guest reset already proved exit zero with a
disk that required journal recovery.

The application-base design
retains preparation, immutable generations, independent clones and publication
as separate requirements. Reservation alone satisfies none of those gates.

## Qualification

The `c1ec1fb` service passed native reservation checks on the retained
disposable builder. A real active guest command prevented reservation.
A held reservation survived management restart without changing the VMM PID or
guest boot. It rejected guest execution before and after restart.
Administrative graceful stop remained available. Both subsequent boot paths
failed without creating a boot intent. Checked abandonment and its retries
passed, then a fresh boot and graceful stop passed.

The live schema-18 upgrade preserved four definitions, four roots, seventeen
boot records and two checkpoint receipts. The standalone schema-17 backup
matched them, and the earlier writer refused schema 18 in an empty probe.
All four disposable guests ended stopped with zero active reservations.
Native roots, checkpoints and the Incus configuration/lifecycle projection
remained unchanged. The pool reported `ONLINE`.

Source tests cover opening and active streams, repeated close and failed
native connections. They also cover retained intent after reopening the
registry, failed abandonment publication, unknown native state and damaged
evidence.
Removing each admission guard or source-boot foreign key fails its intended
regression assertion. The full repository gate passed before installation.
The native record
retains the evidence and remaining application-sealing limits.
