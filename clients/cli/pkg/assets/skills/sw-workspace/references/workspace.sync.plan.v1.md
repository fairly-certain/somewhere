# workspace.sync.plan.v1

Plan an incremental content-addressed tree sync against a running machine without writing bytes.

- Effect: repeatable_read.
- Use when: Checking which files, chunks, deletes, and conflicts a workspace.sync.v1 call would apply.
- Prerequisite, running machine.
- Arguments:
  - `local_root` string, required: Absolute host directory path without parent traversal.
  - `machine` string, required: Target machine identifier (provider/name).
  - `allow_delete` boolean: Delete baseline-tracked target files removed from source.
  - `baseline` object: Prior synced path-to-SHA-256 baseline map.
  - `chunk_size` integer: Optional content-addressed chunk size in bytes.
  - `conflict_policy` string: Conflict policy: fail, overwrite, or keep_both.
  - `guest_root` string: Guest directory under the user home (defaults to home).
  - `instance` string: Optional provider instance ID.

```sh
sw mcp call workspace.sync.plan.v1 '{"guest_root":"project","local_root":"/home/dev/project","machine":"local/vm-1"}' --key <key>
```
