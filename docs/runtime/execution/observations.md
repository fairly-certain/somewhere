# Somewhere runtime observations

Read machine state without waking or repairing guests:

```sh
sw-machined host runtime observations
sw-machined host runtime observations --output json
```

The installed management service must advertise `machine-observations`.
Updating the CLI does not update that pinned service.
The protected Unix API exposes `GET /v1/observations` under protocol 1.
Observation support starts at schema 14. Schema 15 adds pending root checkpoint operations.

The existing `machines` command still reads immutable definitions.
Its `defined` state means that the runtime reserved an identity and specification.
Use observations for current lifecycle information.
Normal backend and dashboard integration remain outstanding.

Each observation keeps these facts separate:

- `machine` contains the definition, resource limits and artifact versions.
- `root_disk` contains the retained disk identity, origin and preparation stage.
  It does not measure physical storage use or recheck ZFS.
- `address` contains the reserved address. It does not prove guest connectivity.
- `state` describes the lifecycle observation. `desired` records retained intent.
- `control_ready` describes the checked guest control connection.
  It does not certify the database, MIS, frontend or browser connections.
- `attempt_id`, `attempt_mode` and `stage` identify the selected generation.
  `error_code` retains its journalled failure separately from the live `reason`.
- `attempt_started_at` and `journal_updated_at` retain journal timestamps.
  The latter is the last journal update, rather than an exact transition start.

`source` identifies the observation method:

| Source | Meaning |
| --- | --- |
| `journal` | No live probe. The machine has no attempt, is preparing, has not activated, or has a terminal attempt. |
| `live` | The supervised observer returned process information during this collection. |
| `unavailable` | Inspection failed, identities differed, or lifecycle changes invalidated the probe. |

A stopped or failed journal entry never causes a guest probe.
Preparing and prepared generations remain `starting`, or `stopping` after stop intent.
An activated generation becomes `running` only with a compatible, checked guest response.
A previously running guest with unavailable control becomes `unknown`.
An inspection error also becomes `unknown`, rather than `stopped`.
A positively inactive process becomes `stopped` after stop intent, or `failed` after unexpected exit.
These observations do not release its journal reservation.
The lifecycle reconciler owns that durable change.

Definitions, roots and leases come from one SQLite statement, one row per machine.
The launches of the machines that are not retired come from a second statement.
Both run in one read transaction, so they share a snapshot.
A retired machine is `destroyed` from its retirement record alone.
Its launches are not read, and it is never probed.
The observer selects the active generation, otherwise the newest terminal generation.
It probes at most four activated generations concurrently.
Each probe has a four-second deadline within a shared fifteen-second budget.
The remaining request budget permits a final journal read and partial results.
Collection has a twenty-second deadline.
Client cancellation can still fail the whole request.
A failed read answers `500 machine-observation-failed`.
Its `detail` names the cause, and says when the caller left before the read completed.

Probes hold no lifecycle or resource locks.
A concurrent stop can complete while an inventory probe waits.
The collector re-reads the journal before returning.
A changed definition, generation, root or lease invalidates the old probe.
That row becomes `unknown` with `lifecycle-changed-during-read` and the latest retained intent.
The next read can obtain fresh observations.

The service shares concurrent collections and caches each result for up to one second.
Every read checks the journal before accepting that cache.
A journal change invalidates it immediately.
Unjournalled process failures can remain cached for that one-second interval.
The returned `started_at` and `completed_at` describe the original collection.
The cache disappears when management restarts.

## One machine's observation

The `machine-observation-filter` capability adds an optional `machine` query
parameter. It does not change the registry schema or the protocol version.

`GET /v1/observations?machine=<id>` observes that machine alone.
It probes at most that machine and does not use the shared cache.
Its row is the same as the row of the whole read.
The totals cover that machine alone, its saved-state files included.
A retired machine is still `destroyed`, and the whole read's totals leave it out too.
An unknown machine has an empty `machines` list.
A malformed machine ID, a repeated parameter or any other parameter is refused with `400 invalid-observation-machine`.

`Client.ObserveMachine` uses the parameter when the runtime lists the capability.
On an older runtime it reads every machine and keeps the one row.
The client refuses a filtered answer that holds another machine.
The live Firecracker gates read their own machine's observation this way.

## Cost

On 16 November 2026 the host held 146 machines, 128 of them retired, and 909 launch records of about 71 MB.
The retired machines held 796 of the records, 66 MB.
Each launch record carries its whole plan, and a networked plan's firewall and lease table make it about 77 KB.
The read before this change decoded every launch record twice and took 1 to 5 s on a quiet host.
A test registry of 142 machines with 853 records of that size gave these times, with no live probe:

| Read | Before | After |
| --- | --- | --- |
| Whole read | 0.91 s | 51 ms |
| One machine | — | 5 ms |

Run `SOMEWHERE_OBSERVATION_SCALE=1 go test -run TestMachineObservationCostAtGateScale ./internal/machined/` in `runtime/` to measure it again.
Live probes add to these times. Each probe has its own four-second deadline.

Memory fields have distinct meanings:

| Field | Meaning |
| --- | --- |
| `machine.spec.memory_mib` | Configured guest RAM. |
| `memory_limit_bytes` | Guest RAM plus the existing 512 MiB VMM allowance. |
| `journal_reservation_bytes` | That allowance while a nonterminal journal entry retains the writer reservation. |
| `memory_current_bytes` | The observed systemd cgroup charge, when available. |

Cgroup charge is separate from guest used memory and host RSS or PSS.
Missing measurements stay absent in JSON and appear as `unknown` in the table.
A measured zero remains an explicit zero.
Terminal journal entries have no new cgroup measurement.
Positive live inactivity reports zero for that checked process.

Totals separate configured CPU/RAM, journal reservations and measured cgroup memory.
`unknown_memory_count` accompanies the measured subtotal.
Do not interpret that subtotal as complete host memory use when measurements are missing.
Journal reservations can temporarily exceed current admission commitments after a host reboot.
Admission independently checks the current host boot and available memory.

Tests exercise the real SQLite journal and protected Unix HTTP API.
They check partial failures, generation changes, independent stop progress and cache ownership.
They check that reads issue no lifecycle effects or database writes.
Native process supervision remains a separate boundary.
Real KVM, cgroup accounting and fleet/dashboard qualification remain outstanding.
