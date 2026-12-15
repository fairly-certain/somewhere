# workspace.sync.plan.v1

Plan an incremental content-addressed tree sync against a running machine without writing bytes.

- Effect: repeatable_read.
- Use when: Checking which files, chunks, deletes, and conflicts a workspace.sync.v1 call would apply.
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
sw mcp call workspace.sync.plan.v1 '{"guest_root":"project","local_root":"/home/dev/project","machine":"local/vm-1"}' --key <key>
```
