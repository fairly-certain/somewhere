# Machine captures

A machine capture is a named, sealed disk generation of one stopped machine. Somewhere's
Firecracker kind uses it for `machine.checkpoint.v1`, `machine.revert.v1`,
`machine.fork.v1` and `machine.checkpoint.retire.v1`. The runtime lists the capability
`machine-captures` from registry schema 72.

## Requests

| Request | Effect |
| --- | --- |
| `POST /v1/machines/{id}/captures` with `request_id` and `name` | Captures a stopped machine |
| `GET /v1/captures` | Every capture of the caller, retired ones included, oldest first |
| `POST /v1/captures/{id}/restores` with `request_id` and `machine_id` | Puts the stopped machine back to the capture |
| `GET /v1/capture-restores` | Every restore in place of the caller |
| `POST /v1/captures/{id}/retirement` with `request_id` | Removes the capture's snapshots |
| `POST /v1/generation-clones` with the capture's `generation_id` | Makes a new machine from the capture |

Each write is keyed by the caller's request ID. The same request after a lost answer answers
the same capture, restore or retirement. The same request ID with other arguments is refused
`capture-conflict`.

## Rules

- **The record comes first.** A capture's row is committed before the layout, the
  generation or any snapshot. A restore's row is committed before the first rollback. Neither
  row is ever deleted, so an absent request ID was never acted on in this registry.
- **A capture is sealed.** Once ready, its machine, name, request and generation never change.
  Only its retirement moves it.
- **Copy on write.** A capture is one ZFS snapshot of each volume, as a disk generation is. A
  clone is a ZFS clone of those snapshots. A restore in place is `zfs rollback` of each
  volume, never with `-r`, so the volumes keep their identities and nothing is copied.
- **Only the newest snapshot.** ZFS rolls a volume back only to its newest snapshot. A capture
  that a later snapshot supersedes is refused `capture-superseded`, naming the later one,
  before any effect. Retire the later capture, or make a new machine from the older one.
- **A fence.** A machine with a restore in place that has not finished does not start.
- **Dependants.** A retire is refused `capture-retained-by-machine` while a machine cloned
  from the capture stands. Destroying the source machine is refused while such a clone stands,
  as generation clones already require.
- **A capture does not outlive its machine.** Its snapshots are snapshots of the machine's
  volumes. `POST /v1/machines/{id}/destroy` first retires each finished capture of the
  machine, with a request ID derived from the destruction's, so a retry resumes the same
  retirements. A capture that a standing clone needs refuses the destruction with
  `capture-retained-by-machine`. Before 15 November 2026 the destruction was refused
  `machine-backs-generation` instead, as each capture is a live disk generation.

## Not proven

On 15 November 2026 the track D gate ran on the installed runtime and real ZFS, with `swd`
killed at every boundary: 11 capture rows, 20 rows of a restore in place that rolled back the
machine's 3 volumes, 19 retirement rows and 4 rows of a clone of a capture, all passed. The superseded refusal has no live run: the gate
reverts only to the newest capture. The destruction that retires a machine's captures has a
source test only until the runtime that holds it is installed.
