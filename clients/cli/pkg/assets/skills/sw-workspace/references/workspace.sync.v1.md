# workspace.sync.v1

Synchronise a local directory tree incrementally into a running machine using content-addressed chunks and 3-way conflict checks.

- Effect: non_replayable; holds a workspace Lease.
- Use when: Syncing a local working tree into a workspace while skipping unchanged files and refusing blind overwrites.
- Arguments:
  - `local_root` string, required
  - `machine` string, required
  - `allow_delete` boolean
  - `baseline` object
  - `chunk_size` integer
  - `conflict_policy` string
  - `guest_root` string
  - `instance` string

```sh
sw mcp call workspace.sync.v1 '{"guest_root":"project","local_root":"/home/dev/project","machine":"local/vm-1"}' --key <key>
```
