# Bounded launch-history reads

The runtime retains complete launch records after a guest stops or is destroyed.
Each record includes its checked plan and historical process identity. Full
history can exceed the protocol's 8 MiB response limit. The local registry reached
182 records and an 8,884,529-byte response during lifecycle qualification.

The `paged-launch-history` capability adds bounded delivery without changing the
registry schema or protocol version. Read the complete history as before:

```sh
sw-machined host runtime launches --output json
```

The client collects pages automatically and retains stable ID ordering. Callers
of the existing `Client.Launches` method receive the same record type. Provisioning
and instance configuration therefore use the corrected path too.

Each page contains at most 64 records and stays below the existing message limit.
The byte budget includes JSON escaping and leaves room for the envelope and
cursor. One oversized record produces an explicit error. The server never
silently drops records or raises the global message bound.

The first page captures an upper row boundary in the append-only launch history.
Later pages exclude new launches, even when their random IDs sort among earlier
records. The cursor carries that boundary and the last returned ID. Reads may
observe updates to existing records between pages. This is a stable membership
read, not a frozen snapshot of live guest state. A fresh read includes later
launches.

The client rejects a changed boundary, duplicate or unordered IDs, empty progress
and a cursor that does not advance. Failed reads do not return partial history.
Pages read SQLite only. They do not probe, start, stop, resume or repair a guest.

New clients use the legacy route on runtimes without the capability. Histories
within its limit remain compatible. Larger histories require an updated runtime
and CLI. New servers return a useful upgrade error to legacy clients when their
single response would exceed the bound. The client also distinguishes an oversized
legacy response from an unexplained JSON decoding failure.

Source qualification includes the actual Unix client and registry with more than
8 MiB of retained plans. Additional cases cover later insertions, record-count
pages, malformed cursors, legacy delivery, inconsistent server pages and a single
record enlarged by JSON escaping. Deliberate regressions failed when the page
byte budget, insertion boundary or client boundary check was removed.

Normal provider integration, fleet reporting, host reboot, complete lifecycle and
conversion retain the replacement plan's remaining gates.


## One machine's history

The `machine-launch-history` capability adds an optional `machine` query
parameter. It does not change the registry schema or the protocol version.

```sh
sw-machined host runtime launches --machine <machine-id> --output json
```

`GET /v1/launches/page?machine=<id>` returns only that machine's records. Pages,
ordering, the byte budget and the membership boundary are the same as for the
whole history. The boundary still covers every machine, so a later launch of any
machine stays out of a read that has started. The cursor names the machine. A
cursor from one read cannot continue the read of another machine or of the whole
history. A malformed machine ID is refused with `invalid-launch-history-machine`.
An unknown machine has an empty history.

`Client.MachineLaunches` uses the parameter when the runtime lists the
capability. On an older runtime it reads the whole history and keeps that
machine's records. The client refuses a page that holds another machine's record.
Each record still carries its full `plan`.

The live Firecracker kill gates read their own machine's rows before and after
each kill this way. A machine has tens of records, and the whole history had 874
records and about 70 MB on 16 November 2026.

## Installed qualification, 30 October 2026

Pinned source `4f24438` passed against the local 182-record history. Its original
single response contained 8,884,530 bytes. The new client returned every record
unchanged across three pages. The actual responses contained 64, 64 and 54 records,
with 3,169,681, 2,879,864 and 2,835,246 bytes respectively. Each stayed within the
unchanged 8 MiB limit and retained the same membership boundary.

A new client against the older runtime reported the response bound clearly.
After installation, the older client received the explicit upgrade error.
The new client returned identical history after a management-service restart.
The registry remained on schema 42 and protocol 1. All earlier records stayed
unchanged, apart from the checked pool refresh timestamp. Storage, host accounts,
networking and all twelve Incus machine states passed comparison. No guest was
started, stopped or probed by the history requests.

The exact source passed the full pre-push gate and normal commit hooks. This
qualifies bounded launch-history delivery. It does not qualify normal provider
integration, other potentially large inventories or the remaining replacement
gates.
